/** @file plugins/upstream.h @brief Fixed-origin HTTP/1.1 client transport. */

#pragma once

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <utility>
#include <vector>

#include "http.h"
#include "runtime/io.h"
#include "runtime/loop.h"
#include "runtime/task.h"

namespace ronfire::upstream {

/**
 * @brief Parsed fixed origin used for one reverse-proxy backend.
 */
struct Url {
  std::string scheme;    ///< Lowercase @c http or @c https.
  std::string host;      ///< Lowercase hostname without IPv6 brackets.
  std::string port;      ///< Explicit port text, or empty for the scheme default.
  std::string host_header; ///< Host header value including brackets and non-default port.
  std::string base_path; ///< Optional origin path prefix, or empty for none.
  std::string base_query; ///< Optional origin query without @c ?, or empty.
};

/**
 * @brief Parses and validates a fixed @c http or @c https origin URL.
 *
 * The URL must contain a host, may contain a numeric port and a base path, and
 * must not contain user information, a query, or a fragment.
 *
 * @param value Origin URL text.
 * @param[out] error Human-readable validation failure.
 * @return Parsed fields, or @c nullopt if the URL is rejected.
 */
std::optional<Url> parse_url(const std::string& value, std::string& error);

/** @brief Upstream connection, TLS, framing, and size failures. */
struct Error {
  /** @brief Failure category used to select a local gateway response. */
  enum class Kind {
    Timeout,  ///< Readiness deadline expired.
    TooLarge, ///< The response exceeded the configured byte limit.
    Protocol, ///< Malformed or unsupported upstream HTTP framing.
    Connect,  ///< DNS, socket, or connection failure.
    Tls,      ///< Handshake, trust, or hostname verification failure.
    Io,       ///< Read or write failure after connection setup.
    Cancelled ///< The downstream writer cancelled the body stream.
  };

  Kind kind = Kind::Io; ///< Failure category.
  std::string detail;   ///< Diagnostic detail for logs and gateway bodies.
  /** @return A concise diagnostic suitable for a 502 or 504 response. */
  std::string message() const;
};

/**
 * @brief One upstream request after hop-by-hop filtering.
 */
struct Request {
  std::string method; ///< HTTP method to send verbatim.
  std::string target; ///< Origin-form path and query.
  std::vector<std::pair<std::string, std::string>> headers; ///< End-to-end headers.
  std::vector<std::uint8_t> body; ///< Buffered request body.
  bool body_framed = false; ///< Whether to send Content-Length, including zero.
  std::size_t max_response_bytes = 0; ///< Maximum decoded response body size.
  runtime::TimePoint deadline; ///< Absolute deadline shared by all waits.
};

/** @brief One buffered upstream response before hop-by-hop filtering. */
struct Response {
  int status = 0; ///< Three-digit status code.
  std::string reason; ///< Validated reason phrase, possibly empty.
  std::vector<std::pair<std::string, std::string>> headers; ///< Wire order.
  std::vector<std::uint8_t> body; ///< Decoded body, empty for HEAD/204/304.

  /**
   * @param name Header name to find.
   * @return The first matching header value, or @c nullopt if absent.
   */
  std::optional<std::string> header(const std::string& name) const;
};

/**
 * @brief Parsed upstream response head plus bytes read after it.
 *
 * @c buffered contains every byte read after the terminating CRLFCRLF. For a
 * @c 101 it is the first upgraded-protocol bytes; for an ordinary response it
 * is the start of the HTTP body and must be passed to
 * @ref Connection::read_response.
 */
struct ResponseHead {
  int status = 0; ///< Three-digit status code.
  std::string reason; ///< Validated reason phrase, possibly empty.
  std::string version; ///< Validated wire version, either HTTP/1.0 or HTTP/1.1.
  std::vector<std::pair<std::string, std::string>> headers; ///< Wire order.
  std::string buffered; ///< Bytes read after the header terminator.
};

/**
 * @brief Owned raw HTTP/1.1 origin connection used for protocol upgrades.
 *
 * Plain connections own the descriptor. HTTPS connections own the descriptor,
 * SSL object, and SSL_CTX and expose only a borrowed session pointer through
 * @ref ssl. The object is move-only and never closes a session handed to a
 * caller after ownership is moved out.
 */
class Connection {
 public:
  /** @brief Creates an unconnected value. */
  Connection() = default;
  /** @brief Releases the owned descriptor and TLS session. */
  ~Connection();
  /**
   * @brief Transfers ownership of the descriptor and optional TLS session.
   * @param other Connection left unconnected.
   */
  Connection(Connection&& other) noexcept;
  /**
   * @brief Releases any current resources and transfers ownership.
   * @param other Connection left unconnected.
   * @return This connection.
   */
  Connection& operator=(Connection&& other) noexcept;
  Connection(const Connection&) = delete;
  Connection& operator=(const Connection&) = delete;

  /** @return Borrowed non-blocking descriptor, or @c -1 when unconnected. */
  int fd() const noexcept { return fd_; }
  /** @return Established TLS session, or @c nullptr for plaintext. */
  struct ssl_st* ssl() const noexcept { return ssl_; }
  /**
   * @brief Returns the owning TLS channel handle for transport internals.
   *
   * This opaque reference exists so streaming body state can share the session
   * without taking over connection ownership. It is empty for plaintext.
   *
   * @return Owning TLS channel handle, or an empty pointer for plaintext.
   */
  std::shared_ptr<void> tls_channel() const noexcept { return tls_; }
  /** @return Whether this value owns a connected descriptor. */
  bool connected() const noexcept { return fd_ >= 0; }

  /**
   * @brief Writes exactly @p bytes to the origin.
   * @param bytes Complete wire bytes.
   * @param deadline Absolute readiness deadline.
   * @return A task yielding success or an I/O or timeout error.
   */
  runtime::Task<runtime::Expected<bool, Error>> write(
      const std::string& bytes, runtime::TimePoint deadline);

  /**
   * @brief Reads one final response head, discarding interim 1xx heads.
   *
   * Bytes after the terminating CRLFCRLF remain in @c ResponseHead::buffered.
   * A @c 101 is returned because upgrade validation, not this transport,
   * decides whether it is acceptable.
   *
   * @param deadline Absolute readiness deadline.
   * @return A task yielding the parsed head or a protocol/I/O/timeout error.
   */
  runtime::Task<runtime::Expected<ResponseHead, Error>> read_head(
      runtime::TimePoint deadline);

  /**
   * @brief Finishes one ordinary response whose head was already read.
   *
   * @p head must come from @ref read_head and its @c buffered field must hold
   * any bytes already read after the head. The response is framed and read
   * according to @p request; the connection remains open for the caller.
   *
   * @param head Parsed response head and buffered body prefix.
   * @param request Method/length/deadline limits for the body.
   * @param[out] unread_tail Set to whether bytes remained buffered after the
   *             declared body, which makes the connection unsafe to reuse.
   * @return A task yielding the complete response or a framing/I/O error.
   */
  runtime::Task<runtime::Expected<Response, Error>> read_response(
      ResponseHead head, const Request& request, bool* unread_tail = nullptr);

 private:
  friend runtime::Task<runtime::Expected<Connection, Error>> open_connection(
      const Url& url, runtime::TimePoint deadline);

  int fd_ = -1; ///< Owned plain descriptor, or descriptor adopted by @c tls_.
  struct ssl_st* ssl_ = nullptr; ///< Borrowed session when @c tls_ is present.
  std::shared_ptr<void> tls_; ///< Owning TLS channel when HTTPS is used.
};

/**
 * @brief Per-origin pool of idle established HTTP/1.1 connections.
 *
 * The pool is intentionally not synchronized. ronfire drives exactly one event
 * loop on one thread, and every transport coroutine runs on that thread, so
 * checkout, return, expiry, and eviction all happen without races. A pool key is
 * only @c scheme, @c host, and effective @c port; routes, instances, and
 * headers are deliberately absent. Connections therefore carry no per-route
 * state and may be shared by any route that targets the same origin. Request
 * headers, including authentication stripping, are rebuilt per request before
 * the connection is borrowed, so pooled reuse cannot leak fields across
 * requests.
 *
 * Idle connections are validated before reuse and pruned lazily at checkout
 * and return. There is no background timer: an expired or dead connection can
 * remain open until the next pool operation, but it is never handed to a
 * caller. A connection is retained only after a response reached a clean
 * HTTP/1.1 message boundary; see @ref perform and @ref perform_stream.
 */
class ConnectionPool {
 public:
  /** @brief Idle retention limits applied to each origin independently. */
  struct Options {
    /** @brief Maximum idle connections kept for one scheme/host/port. */
    std::size_t max_idle_per_origin = 8;
    /** @brief How long an idle connection may remain pooled. */
    std::chrono::milliseconds idle_timeout{std::chrono::seconds(60)};
  };

  /** @brief Counters describing pool activity. */
  struct Stats {
    std::uint64_t hits = 0; ///< Take calls returning a live pooled connection.
    std::uint64_t misses = 0; ///< Take calls that required a fresh connection.
    std::uint64_t stale_discarded = 0; ///< Dead connections discarded at checkout.
    std::uint64_t expired = 0; ///< Idle connections removed by the idle timeout.
    std::uint64_t released = 0; ///< Connections accepted into the idle set.
    std::uint64_t idle_evictions = 0; ///< Oldest idle entries evicted by the bound.
  };

  /** @brief Creates an empty pool with the default idle limits. */
  ConnectionPool();
  /**
   * @brief Creates an empty pool with the supplied limits.
   * @param options Idle bound and timeout.
   */
  explicit ConnectionPool(Options options);
  /** @brief Closes every retained idle connection. */
  ~ConnectionPool();
  ConnectionPool(const ConnectionPool&) = delete;
  ConnectionPool& operator=(const ConnectionPool&) = delete;
  ConnectionPool(ConnectionPool&&) = delete;
  ConnectionPool& operator=(ConnectionPool&&) = delete;

  /** @return A snapshot of the activity counters. */
  Stats stats() const;

  /** @return Number of retained idle connections, including unpruned ones. */
  std::size_t idle_count() const;

  /**
   * @brief Closes idle connections that exceeded the configured timeout.
   * @param now Current monotonic time.
   */
  void prune(runtime::TimePoint now);

  /**
   * @brief Takes one validated idle connection for an origin.
   *
   * Dead connections discovered while scanning are discarded. The caller must
   * open exactly one fresh connection when this returns @c nullopt.
   *
   * @param origin Fixed origin used as the pool key.
   * @param now Current monotonic time used for expiry.
   * @return A live idle connection, or @c nullopt when none is available.
   */
  std::optional<Connection> take(const Url& origin, runtime::TimePoint now);

  /**
   * @brief Retains a connection after a cleanly completed exchange, or closes it.
   *
   * Expired entries are pruned first. Retaining beyond the per-origin bound
   * evicts the oldest idle connection. A disconnected value is ignored.
   *
   * @param origin Fixed origin used as the pool key.
   * @param connection Connection ownership transferred to the pool.
   * @param now Current monotonic time recorded as the idle start.
   */
  void release(const Url& origin, Connection connection, runtime::TimePoint now);

 private:
  struct Impl;
  std::unique_ptr<Impl> impl_; ///< Idle connections and per-origin bookkeeping.
};

/**
 * @brief Returns the process-wide default idle connection pool.
 *
 * Ordinary reverse-proxy requests and ACME fetches use this pool. It is safe
 * without locks because the runtime only calls the transport from its single
 * event-loop thread. Tests may instead construct a local @c ConnectionPool and
 * use the overloads of @c perform and @c perform_stream that accept one.
 *
 * @return The shared pool.
 */
ConnectionPool& default_connection_pool();

/**
 * @brief Opens a raw connection to a fixed origin.
 *
 * TCP connection setup is shared with ordinary reverse-proxy requests. HTTPS
 * performs the same verified TLS handshake, including hostname checks.
 *
 * @param url Fixed origin.
 * @param deadline Absolute readiness deadline.
 * @return A task yielding an owned connection or a connect/TLS/timeout error.
 * @note DNS resolution is synchronous and is not interrupted by the deadline.
 */
runtime::Task<runtime::Expected<Connection, Error>> open_connection(
    const Url& url, runtime::TimePoint deadline);

/**
 * @brief Bounded, cancellable upstream response-body producer.
 *
 * Reads at most a fixed chunk from the upstream per @ref next call. It owns
 * the upstream descriptor/TLS session and closes them when destroyed or
 * cancelled. Content-Length, chunked, and close-delimited upstream framing are
 * decoded and validated incrementally.
 */
class BodyStream final : public HttpResponse::BodyProducer {
 public:
  /** @brief Opaque producer state defined in the implementation. */
  struct Impl;

  /**
   * @brief Adopts initialized producer state.
   * @param impl Opaque state owning the upstream connection.
   */
  explicit BodyStream(std::unique_ptr<Impl> impl);
  ~BodyStream() override;
  BodyStream(const BodyStream&) = delete;
  BodyStream& operator=(const BodyStream&) = delete;

  /**
   * @brief Reads the next bounded decoded body chunk.
   * @return A task yielding bytes or @c end, or a transport or framing error.
   */
  runtime::Task<runtime::Expected<HttpResponse::StreamChunk, std::string>>
  next() override;

  /** @brief Wakes a blocked read and releases the upstream connection. */
  void cancel() override;

 private:
  std::unique_ptr<Impl> impl_; ///< Transport, cancellation state and body decoder.
};

/**
 * @brief Upstream response head plus an optional streaming body.
 */
struct StreamResponse {
  int status = 0; ///< Three-digit status code.
  std::string reason; ///< Validated reason phrase, possibly empty.
  std::vector<std::pair<std::string, std::string>> headers; ///< Wire order.
  bool no_body = false; ///< HEAD, 204, or 304 expected no body.
  bool chunked = false; ///< Upstream used chunked transfer coding.
  bool close_delimited = false; ///< Body ends at upstream EOF.
  std::optional<std::uint64_t> content_length; ///< Declared body size, if any.
  std::shared_ptr<BodyStream> body; ///< Producer, or empty when no body follows.
};

/**
 * @brief Issues one HTTP/1.1 request without redirects or caching.
 *
 * The transport sends @c Connection: @c keep-alive and a fixed @c Host header
 * derived from @p url. It reuses an idle connection from the default pool when
 * the previous exchange ended at a clean HTTP/1.1 message boundary; otherwise
 * it opens one fresh connection. Upstream @c 3xx responses are returned as-is.
 * A pooled connection that is dead at checkout, or that fails before any
 * request body bytes are sent, is discarded and replaced by exactly one fresh
 * connection. A request whose body was partly sent is never retried.
 *
 * For HTTPS, the certificate chain and peer hostname are both verified against
 * the OpenSSL default trust store.
 *
 * @param url Fixed origin.
 * @param request Filtered request fields and bounds.
 * @return A task yielding the buffered response or a transport error.
 * @note DNS resolution is synchronous and is not interrupted by the deadline.
 */
runtime::Task<runtime::Expected<Response, Error>> perform(
    const Url& url, const Request& request);

/**
 * @brief Issues one HTTP/1.1 request using an explicit connection pool.
 * @param url Fixed origin.
 * @param request Filtered request fields and bounds.
 * @param pool Pool to borrow from and return to; it must outlive the task.
 * @return A task yielding the buffered response or a transport error.
 */
runtime::Task<runtime::Expected<Response, Error>> perform(
    const Url& url, const Request& request, ConnectionPool& pool);

/**
 * @brief Issues one HTTP/1.1 request and returns its head plus a body producer.
 *
 * The response head is available before the body completes. Body reads use a
 * per-chunk idle deadline rather than the absolute request deadline, so SSE
 * streams can stay open indefinitely while still detecting a stalled upstream.
 * Streaming ignores @c Request::max_response_bytes; downstream writers apply
 * bounded per-chunk buffering instead of accumulating the whole body.
 *
 * The upstream connection returns to the default pool only after the body
 * completes at a clean, fully consumed message boundary. Cancellation, an
 * upstream error, a close-delimited body, a client disconnect, or a buffered
 * remainder after the body closes the connection instead.
 *
 * @param url Fixed origin.
 * @param request Filtered request fields.
 * @param idle_timeout Maximum wait for the next upstream bytes.
 * @return A task yielding the head and optional body producer, or an error.
 * @note DNS resolution is synchronous and is not interrupted by the deadline.
 */
runtime::Task<runtime::Expected<StreamResponse, Error>> perform_stream(
    const Url& url, const Request& request,
    std::chrono::milliseconds idle_timeout);

/**
 * @brief Issues one streamed HTTP/1.1 request using an explicit connection pool.
 * @param url Fixed origin.
 * @param request Filtered request fields.
 * @param idle_timeout Maximum wait for the next upstream bytes.
 * @param pool Pool to borrow from and return to; it must outlive the producer.
 * @return A task yielding the head and optional body producer, or an error.
 */
runtime::Task<runtime::Expected<StreamResponse, Error>> perform_stream(
    const Url& url, const Request& request,
    std::chrono::milliseconds idle_timeout, ConnectionPool& pool);

}  // namespace ronfire::upstream
