/** @file http.h @brief Strict HTTP/1.x parsing, framing, ranges, finalization. */

#pragma once

#include <cstddef>
#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "runtime/io.h"
#include "runtime/loop.h"
#include "runtime/task.h"

struct ssl_st;

namespace ronfire {

/** @brief Buffered response split into consecutive wire segments. */
struct HttpResponse {
  std::string status;            ///< Status line including its closing CRLF.
  std::string headers;           ///< Header lines including the blank terminating line.
  std::vector<std::uint8_t> body; ///< Raw bytes to send; empty for HEAD.

  /** @brief One chunk produced by an optional streaming body. */
  struct StreamChunk {
    std::vector<std::uint8_t> data; ///< Bytes for this chunk; may be empty.
    bool end = false;               ///< Whether this is the final chunk.
  };

  /**
   * @brief Asynchronous, cancellable source for a streamed response body.
   *
   * A producer is pulled one bounded chunk at a time by the protocol writer.
   * It must release its upstream resources when destroyed or cancelled.
   */
  class BodyProducer {
   public:
    virtual ~BodyProducer() = default;
    /**
     * @brief Produces the next bounded body chunk.
     * @return A task yielding a chunk, or an error diagnostic after headers.
     */
    virtual runtime::Task<runtime::Expected<StreamChunk, std::string>>
    next() = 0;
    /** @brief Requests cancellation; must be idempotent and release resources. */
    virtual void cancel() = 0;
  };

  /** @brief Downstream framing required for a streaming body. */
  enum class StreamFraming {
    None,            ///< No streaming body.
    ContentLength,   ///< Exactly @ref stream_content_length bytes.
    Chunked,         ///< HTTP/1.1 chunked transfer coding.
    CloseDelimited   ///< Body ends when the connection closes.
  };

  std::shared_ptr<BodyProducer> stream; ///< Optional streaming body source.
  StreamFraming stream_framing = StreamFraming::None; ///< Framing for @ref stream.
  std::uint64_t stream_content_length = 0; ///< Declared length for ContentLength.
  bool force_close = false; ///< Whether the connection must close after this body.
};

/** @brief One byte range before length resolution. */
struct ByteRangeSpec {
  std::optional<std::uint64_t> start; ///< Inclusive first offset; absent for a suffix.
  std::optional<std::uint64_t> end;   ///< Inclusive last offset, or byte count for a suffix.
};

/** @brief Range header interpretation before the response length is known. */
struct RequestRange {
  /** @brief Distinguishes an absent header from a usable or rejected header. */
  enum class Kind {
    None,    ///< No Range header was supplied.
    Single,  ///< One syntactically valid byte range was supplied.
    Invalid  ///< The header was invalid, repeated, or requested multiple ranges.
  };

  Kind kind = Kind::None;            ///< How to interpret the Range header.
  std::optional<ByteRangeSpec> spec; ///< Present for @c Kind::Single.
};

/**
 * @brief Policy for request body framing while parsing one header block.
 *
 * @c Reject preserves the historical server contract: any request that
 * declares a body with @c Content-Length or @c Transfer-Encoding is malformed.
 * @c Allow accepts well-formed bounded framing so a route that explicitly
 * supports bodies can read it after header parsing.
 */
enum class RequestBodyPolicy {
  Reject, ///< Reject all request body framing.
  Allow   ///< Accept unambiguous Content-Length or chunked framing.
};

/**
 * @brief Request body framing derived from the header block.
 *
 * Framing is validated while parsing, but no body bytes are consumed until
 * @ref BufferedReader::read_body is called. A request with neither
 * @c Content-Length nor @c Transfer-Encoding has @c present equal to false.
 */
struct RequestBodyFraming {
  bool present = false; ///< Whether the request declares a body.
  bool chunked = false; ///< Whether the body uses chunked transfer coding.
  std::optional<std::uint64_t> content_length; ///< Exact byte count, if known.
  bool expects_continue = false; ///< Whether @c Expect: @c 100-continue was sent.
  bool unsupported_expectation = false; ///< Whether another Expect value was sent.
};

/** @brief Parsed HTTP/1.0 or HTTP/1.1 request headers and optional body. */
struct HttpRequest {
  std::string method;  ///< The HTTP method as received.
  std::string target;  ///< Original origin-form target, including the query.
  std::string path;    ///< Routing path before the query string, with escapes left intact.
  std::string version; ///< Accepted HTTP protocol version.
  std::string authority; ///< Raw Host or HTTP/2 :authority value, if unambiguous.
  std::vector<std::pair<std::string, std::string>> headers; ///< Wire order.
  RequestRange range;   ///< Parsed single-range request state.
  RequestBodyFraming framing; ///< Validated body framing, if any.
  std::vector<std::uint8_t> body; ///< Body bytes, populated by the server.

  /**
   * @brief Looks up the first occurrence of a header by ASCII-insensitive name.
   * @param name Header name to find.
   * @return The first matching value, or @c nullopt if absent.
   */
  std::optional<std::string> header(const std::string& name) const;

  /**
   * @return True for HTTP/1.1 or an explicit keep-alive token, unless any
   *         Connection header contains the close token.
   */
  bool keep_alive() const;

  /** @return Whether the method matches @c HEAD case-insensitively. */
  bool is_head() const;
};

/**
 * @brief Extracts a lowercase hostname from a Host or @c :authority value.
 *
 * The value may contain an optional numeric port. Bracketed IPv6 literals are
 * accepted and returned without brackets. OWS is trimmed. Values containing
 * user information, paths, control bytes, or an invalid port are rejected.
 *
 * @param authority Raw Host header or HTTP/2 pseudo-header value.
 * @return A lowercase hostname without a port, or @c nullopt if invalid.
 */
std::optional<std::string> normalize_authority_host(
    const std::string& authority);

/** @brief Read/parse failure for one header block. */
struct RequestReadError {
  /** @brief Reason a header block could not be read or parsed. */
  enum class Kind {
    Io,             ///< Descriptor read failed.
    HeaderTooLarge, ///< The complete header block did not fit within the limit.
    Malformed,      ///< Syntax, framing, or a partial header followed by EOF.
    TimedOut        ///< The header-read wait expired.
  };

  Kind kind = Kind::Malformed; ///< Failure category.
  runtime::IoError io{};       ///< Underlying I/O error for @c Kind::Io.
  std::string message;        ///< Diagnostic text for @c Kind::Malformed.

  /**
   * @param error Descriptor failure to preserve.
   * @return An error with kind @c Kind::Io.
   */
  static RequestReadError io_error(runtime::IoError error);

  /** @return An error with kind @c Kind::HeaderTooLarge. */
  static RequestReadError header_too_large();

  /**
   * @param message Explanation of the invalid header block.
   * @return An error with kind @c Kind::Malformed.
   */
  static RequestReadError malformed(std::string message);

  /** @return An error with kind @c Kind::TimedOut, mapped to HTTP 408 by the server. */
  static RequestReadError timed_out();
};

/** @brief Max request header bytes (incl. delimiters). */
inline constexpr std::size_t kMaxRequestHeaderBytes = 16 * 1024;

/** @brief Max time for one complete header block. */
inline constexpr auto kRequestIdleTimeout = std::chrono::seconds(30);

/**
 * @brief Failure while reading a declared request body.
 */
struct RequestBodyReadError {
  /** @brief Reason a body could not be read completely. */
  enum class Kind {
    Io,        ///< Descriptor read failed.
    TimedOut,  ///< The body-read wait expired.
    TooLarge,  ///< The body exceeded the caller's byte limit.
    Malformed  ///< Invalid framing or premature EOF.
  };

  Kind kind = Kind::Malformed; ///< Failure category.
  runtime::IoError io{};       ///< Underlying I/O error for @c Kind::Io.
  std::string message;         ///< Diagnostic text.

  /**
   * @param error Descriptor failure to preserve.
   * @return An error with kind @c Kind::Io.
   */
  static RequestBodyReadError io_error(runtime::IoError error);
  /** @return An error with kind @c Kind::TimedOut. */
  static RequestBodyReadError timed_out();
  /** @return An error with kind @c Kind::TooLarge. */
  static RequestBodyReadError too_large();
  /**
   * @param message Explanation of invalid or incomplete framing.
   * @return An error with kind @c Kind::Malformed.
   */
  static RequestBodyReadError malformed(std::string message);
};

/** @brief Reads header blocks in order, preserving bytes belonging to later requests. */
class BufferedReader {
 public:
  /**
   * @brief Attaches the reader to an existing plain connection.
   * @param fd Borrowed non-blocking descriptor kept open by the caller.
   */
  explicit BufferedReader(int fd);

  /**
   * @brief Attaches the reader to a TLS connection.
   * @param fd Borrowed non-blocking descriptor associated with @p ssl.
   * @param ssl Borrowed established session kept alive by the caller.
   */
  BufferedReader(int fd, struct ssl_st* ssl);

  /**
   * @brief Consumes one header block and enforces #kMaxRequestHeaderBytes.
   * @param deadline Absolute read deadline, or @c nullopt to wait indefinitely.
   * @return A task yielding a parsed request, @c nullopt for EOF with no
   *         buffered bytes, or an error. EOF mid-header is malformed.
   */
  runtime::Task<runtime::Expected<std::optional<HttpRequest>, RequestReadError>>
  read_next(std::optional<runtime::TimePoint> deadline);

  /**
   * @brief Consumes one header block under an explicit body framing policy.
   * @param deadline Absolute read deadline, or @c nullopt to wait indefinitely.
   * @param policy Whether body framing is accepted or rejected.
   * @return A task yielding a parsed request, @c nullopt for clean EOF, or an
   *         error. With @c RequestBodyPolicy::Allow, body bytes remain
   *         unread for a subsequent @ref read_body call.
   */
  runtime::Task<runtime::Expected<std::optional<HttpRequest>, RequestReadError>>
  read_next(std::optional<runtime::TimePoint> deadline,
            RequestBodyPolicy policy);

  /// @param request Destination reused between reads.
  /// @param deadline Optional read deadline.
  /// @param policy Accepted body framing.
  /// @return True for a request, false for EOF, or a read error.
  /// Reuse the previous request's header storage. Returns false for clean EOF;
  /// only a successful true result leaves a usable request in @p request.
  runtime::Task<runtime::Expected<bool, RequestReadError>> read_next_into(
      HttpRequest& request, std::optional<runtime::TimePoint> deadline,
      RequestBodyPolicy policy);

  /**
   * @brief Reads exactly the body declared by a parsed request.
   *
   * Consumes only the bytes belonging to this request, leaving pipelined bytes
   * in the reader's buffer. Content-Length bodies are read verbatim; chunked
   * bodies are decoded and their trailers discarded.
   *
   * @param request Parsed request carrying validated framing.
   * @param max_bytes Maximum decoded body size.
   * @param deadline Absolute read deadline.
   * @return A task yielding the decoded body, or a framing or read error.
   */
  runtime::Task<runtime::Expected<std::vector<std::uint8_t>,
                                  RequestBodyReadError>>
  read_body(const HttpRequest& request, std::size_t max_bytes,
            runtime::TimePoint deadline);

  /** @return A reference to bytes retained in this reader's buffer. */
  const std::string& buffered() const noexcept { return buffer_; }

  /**
   * @brief Seeds the buffer, for example to test pipelining without a socket.
   * @param bytes Bytes to append after the current buffered data.
   */
  void append(std::string bytes) {
    compact_buffer();
    buffer_ += bytes;
  }

 private:
  /// @return Unconsumed bytes remaining in @ref buffer_.
  std::size_t buffered_size() const noexcept {
    return buffer_.size() - buffer_offset_;
  }

  /// @return A view of the unconsumed bytes remaining in @ref buffer_.
  std::string_view buffered_view() const noexcept {
    return std::string_view(buffer_.data() + buffer_offset_, buffered_size());
  }

  /// @param count Leading unconsumed bytes to mark as read.
  void consume_buffer(std::size_t count) noexcept { buffer_offset_ += count; }

  /** @brief Removes any consumed prefix once, retaining unconsumed bytes. */
  void compact_buffer() {
    if (buffer_offset_ == 0) {
      return;
    }
    if (buffer_offset_ >= buffer_.size()) {
      buffer_.clear();
      buffer_offset_ = 0;
      return;
    }
    buffer_.erase(0, buffer_offset_);
    buffer_offset_ = 0;
  }

  /// @param deadline Optional read deadline.
  /// @return Bytes received, zero at EOF, or a transport error.
  /// Read into connection-owned storage with the correct transport.
  runtime::Task<runtime::Expected<ssize_t>> read_chunk(
      std::optional<runtime::TimePoint> deadline);

  /**
   * @brief Appends the next available bytes to the buffer.
   * @param deadline Absolute deadline for a readiness wait.
   * @return A task yielding @c true for bytes, @c false for clean EOF, or a
   *         read error.
   */
  runtime::Task<runtime::Expected<bool, RequestBodyReadError>> fill_body(
      std::optional<runtime::TimePoint> deadline);

  /**
   * @brief Reads one CRLF-terminated body-framing line.
   * @param deadline Absolute deadline for a readiness wait.
   * @param max_bytes Maximum line bytes, excluding CRLF.
   * @return A task yielding a view of the line without its delimiter, or an
   *         error. The view remains valid until the next buffer operation.
   */
  runtime::Task<runtime::Expected<std::string_view, RequestBodyReadError>>
  read_body_line(std::optional<runtime::TimePoint> deadline,
                 std::size_t max_bytes);

  /**
   * @brief Consumes an exact byte count into a destination.
   * @param count Bytes to consume.
   * @param[out] out Destination appended to as bytes arrive.
   * @param deadline Absolute deadline for readiness waits.
   * @return A task yielding @c true on success, or an I/O or EOF error.
   */
  runtime::Task<runtime::Expected<bool, RequestBodyReadError>> read_exact(
      std::uint64_t count, std::vector<std::uint8_t>& out,
      std::optional<runtime::TimePoint> deadline);

  /**
   * @brief Consumes an exact byte count into a fixed destination.
   * @param count Bytes to consume.
   * @param[out] out Destination filled with exactly @p count bytes.
   * @param deadline Absolute deadline for readiness waits.
   * @return A task yielding @c true on success, or an I/O or EOF error.
   */
  runtime::Task<runtime::Expected<bool, RequestBodyReadError>> read_exact_into(
      std::uint64_t count, std::uint8_t* out,
      std::optional<runtime::TimePoint> deadline);

  int fd_; ///< Borrowed downstream socket.
  struct ssl_st* ssl_ = nullptr; ///< Borrowed TLS session, null for plaintext.
  std::string buffer_; ///< Unread bytes retained across pipelined requests.
  std::size_t buffer_offset_ = 0; ///< Consumed prefix length in @ref buffer_.
  std::unique_ptr<char[]> chunk_; ///< Reused across reads and requests.
};

/**
 * @brief Parses one UTF-8 request header block, including the request line.
 *
 * Accepts HTTP/1.0 and HTTP/1.1 with a slash-prefixed target. Rejects request
 * body framing via Content-Length or Transfer-Encoding, and rejects literal
 * parent directory components. An invalid Range header is recorded on the
 * request, so response handling can return 416 where applicable.
 *
 * @param bytes One complete block ending in CRLF CRLF, without a body.
 * @return A parsed request or a malformed-request error.
 * @see BufferedReader::read_next
 */
runtime::Expected<HttpRequest, RequestReadError> parse_http_request(
    const std::string& bytes);

/**
 * @brief Parses one request header block under an explicit body policy.
 *
 * With @c RequestBodyPolicy::Allow, unambiguous @c Content-Length or chunked
 * framing is recorded in @c request.framing. Conflicting duplicate lengths,
 * transfer codings other than a single @c chunked token, and simultaneous
 * @c Transfer-Encoding and @c Content-Length are always rejected.
 *
 * @param bytes One complete block ending in CRLF CRLF.
 * @param policy Whether body framing is accepted.
 * @return A parsed request or a malformed-request error.
 */
runtime::Expected<HttpRequest, RequestReadError> parse_http_request(
    const std::string& bytes, RequestBodyPolicy policy);

/** @brief Marker for invalid or unsupported byte range syntax. */
struct RangeParseError {};

/**
 * @brief Parses a closed, open-ended, or suffix byte range.
 * @param value Range field value starting with @c bytes=.
 * @return A single range specification, or an error for unsupported or
 *         malformed syntax. Satisfiability depends on the response length.
 */
runtime::Expected<ByteRangeSpec, RangeParseError> parse_range_header(
    const std::string& value);

/**
 * @brief Applies the request's byte range and HEAD semantics.
 *
 * For HTTP/1.1 200 responses, advertises byte ranges and updates the
 * Content-Length. Valid ranges produce 206; invalid or unsatisfiable ranges
 * produce 416. HEAD removes the body after the response headers are computed.
 *
 * @param response Buffered response before finalization.
 * @param request Request that determines range and method handling.
 * @return Response ready for transport after the Connection header is applied.
 */
HttpResponse finalize_response(HttpResponse response,
                               const HttpRequest& request);

}  // namespace ronfire
