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
   * @return A task yielding the complete response or a framing/I/O error.
   */
  runtime::Task<runtime::Expected<Response, Error>> read_response(
      ResponseHead head, const Request& request);

 private:
  friend runtime::Task<runtime::Expected<Connection, Error>> open_connection(
      const Url& url, runtime::TimePoint deadline);

  int fd_ = -1; ///< Owned plain descriptor, or descriptor adopted by @c tls_.
  struct ssl_st* ssl_ = nullptr; ///< Borrowed session when @c tls_ is present.
  std::shared_ptr<void> tls_; ///< Owning TLS channel when HTTPS is used.
};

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
  std::unique_ptr<Impl> impl_;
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
 * @brief Issues one HTTP/1.1 request without redirects, caching, or pooling.
 *
 * The transport always sends @c Connection: @c close and a fixed @c Host
 * header derived from @p url. Upstream @c 3xx responses are returned as-is.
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
 * @brief Issues one HTTP/1.1 request and returns its head plus a body producer.
 *
 * The response head is available before the body completes. Body reads use a
 * per-chunk idle deadline rather than the absolute request deadline, so SSE
 * streams can stay open indefinitely while still detecting a stalled upstream.
 * Streaming ignores @c Request::max_response_bytes; downstream writers apply
 * bounded per-chunk buffering instead of accumulating the whole body.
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

}  // namespace ronfire::upstream
