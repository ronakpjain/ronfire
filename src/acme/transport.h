/** @file acme/transport.h @brief Injectable coroutine HTTP transport for ACME. */

#pragma once

#include <cstddef>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "runtime/io.h"
#include "runtime/loop.h"
#include "runtime/task.h"

namespace ronfire::acme {

/**
 * @brief Transport failure categories visible to the protocol client.
 *
 * Implementations should set @ref Kind::Timeout when the request deadline
 * expires and @ref Kind::TooLarge when a response exceeds
 * @ref HttpRequest::max_response_bytes.
 */
struct TransportError {
  /** @brief Broad failure category. */
  enum class Kind {
    Timeout,  ///< The request deadline expired.
    Connect,  ///< DNS, socket, or connection setup failed.
    Tls,      ///< TLS handshake or certificate validation failed.
    Protocol, ///< Malformed HTTP framing or an unusable response.
    TooLarge, ///< The response exceeded the requested byte limit.
    Io        ///< Read or write failure after connection setup.
  };

  Kind kind = Kind::Io; ///< Failure category.
  std::string detail;   ///< Diagnostic text safe for logs.
};

/**
 * @brief One HTTP request supplied to an injected transport.
 *
 * The protocol client sets @c method, @c url, @c headers, @c body, the response
 * bound, and an absolute deadline. The transport owns no part of the request
 * after its coroutine completes and must not follow redirects automatically:
 * redirects would bypass the client's origin checks.
 */
struct HttpRequest {
  std::string method; ///< HTTP method such as @c GET, @c HEAD, or @c POST.
  std::string url;    ///< Absolute lowercase-HTTPS URL.
  std::vector<std::pair<std::string, std::string>> headers; ///< Request headers.
  std::string body; ///< Buffered request body.
  std::size_t max_response_bytes = 0; ///< Maximum body bytes; zero allows none.
  runtime::TimePoint deadline; ///< Absolute expiry on the runtime clock.
};

/** @brief One buffered HTTP response returned by an injected transport. */
struct HttpResponse {
  int status = 0; ///< Three-digit status code.
  std::vector<std::pair<std::string, std::string>> headers; ///< Wire order.
  std::string body; ///< Buffered response body.

  /**
   * @param name Case-insensitive header name.
   * @return The first matching value, or @c nullopt when absent.
   */
  std::optional<std::string> header(std::string_view name) const {
    for (const auto& [key, value] : headers) {
      if (key.size() != name.size()) {
        continue;
      }
      bool equal = true;
      for (std::size_t index = 0; index < key.size(); ++index) {
        char left = key[index];
        char right = name[index];
        if (left >= 'A' && left <= 'Z') {
          left = static_cast<char>(left + ('a' - 'A'));
        }
        if (right >= 'A' && right <= 'Z') {
          right = static_cast<char>(right + ('a' - 'A'));
        }
        if (left != right) {
          equal = false;
          break;
        }
      }
      if (equal) {
        return value;
      }
    }
    return std::nullopt;
  }
};

/**
 * @brief Asynchronous HTTP transport injected into the ACME client.
 *
 * Implementations may use the existing runtime socket/TLS stack, an upstream
 * adapter, or a deterministic fake in tests. The interface intentionally has
 * no redirect, cookie, proxy, or retry behavior: the protocol client controls
 * origin validation, nonce retries, deadlines, and body bounds.
 *
 * The client borrows the transport; it must outlive every client operation.
 */
class HttpTransport {
 public:
  virtual ~HttpTransport() = default;

  /**
   * @brief Performs one bounded HTTP exchange.
   *
   * The returned task must not throw for ordinary network failures; it should
   * yield a @ref TransportError instead. Implementations must honor the
   * request deadline and should enforce @ref HttpRequest::max_response_bytes
   * while reading so a hostile peer cannot grow memory without bound.
   *
   * @param request Request fields whose ownership transfers to the transport.
   * @return A task yielding a response or a transport error.
   */
  virtual runtime::Task<runtime::Expected<HttpResponse, TransportError>> send(
      HttpRequest request) = 0;
};

}  // namespace ronfire::acme
