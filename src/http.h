/** @file http.h @brief Strict HTTP/1.x parsing, framing, ranges, finalization. */

#pragma once

#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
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

/** @brief Parsed HTTP/1.0 or HTTP/1.1 request headers, without a request body. */
struct HttpRequest {
  std::string method;  ///< The HTTP method as received.
  std::string target;  ///< Original origin-form target, including the query.
  std::string path;    ///< Routing path before the query string, with escapes left intact.
  std::string version; ///< Accepted HTTP protocol version.
  std::vector<std::pair<std::string, std::string>> headers; ///< Wire order.
  RequestRange range;   ///< Parsed single-range request state.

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

  /** @return A reference to bytes retained in this reader's buffer. */
  const std::string& buffered() const noexcept { return buffer_; }

  /**
   * @brief Seeds the buffer, for example to test pipelining without a socket.
   * @param bytes Bytes to append after the current buffered data.
   */
  void append(std::string bytes) { buffer_ += bytes; }

 private:
  int fd_;
  struct ssl_st* ssl_ = nullptr;
  std::string buffer_;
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
