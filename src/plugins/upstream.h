/** @file plugins/upstream.h @brief Fixed-origin HTTP/1.1 client transport. */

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
    Io        ///< Read or write failure after connection setup.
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

}  // namespace ronfire::upstream
