/** @file redirect.cpp @brief Host validation and redirect response construction. */

#include "redirect.h"

#include <algorithm>
#include <utility>

#include "tls.h"

namespace ronfire {
namespace {

/**
 * @param a First string.
 * @param b Second string.
 * @return Whether both strings match with ASCII case folded.
 */
bool EqIgnoreCase(const std::string& a, const std::string& b) {
  if (a.size() != b.size()) {
    return false;
  }
  for (std::size_t i = 0; i < a.size(); ++i) {
    const char left =
        static_cast<char>((a[i] >= 'A' && a[i] <= 'Z') ? a[i] + ('a' - 'A')
                                                       : a[i]);
    const char right =
        static_cast<char>((b[i] >= 'A' && b[i] <= 'Z') ? b[i] + ('a' - 'A')
                                                       : b[i]);
    if (left != right) {
      return false;
    }
  }
  return true;
}

/**
 * @brief Builds the complete 400 response used for rejected authorities.
 * @param reason Diagnostic stored on the result.
 * @return A result with no Location and a short HTML body.
 */
RedirectResult Reject(std::string reason) {
  RedirectResult result;
  result.reason = std::move(reason);
  const std::string body = "<h1>400 Bad Request</h1>";
  result.response.status = "HTTP/1.1 400 Bad Request\r\n";
  result.response.headers = "Content-Length: " + std::to_string(body.size()) +
                            "\r\nContent-Type: text/html\r\n\r\n";
  result.response.body.assign(body.begin(), body.end());
  return result;
}

/**
 * @param target Origin-form request target.
 * @return Whether the target can be appended safely to a Location header.
 */
bool ValidRedirectTarget(const std::string& target) {
  if (target.empty() || target.front() != '/') {
    return false;
  }
  for (const char raw : target) {
    const unsigned char byte = static_cast<unsigned char>(raw);
    if (byte <= 0x20 || byte == 0x7f || byte == '#' || byte == '\\') {
      return false;
    }
  }
  return true;
}

}  // namespace

RedirectResult MakeHttpsRedirect(const HttpRequest& request,
                                 const RedirectPolicy& policy) {
  const auto finish = [&request](RedirectResult result) {
    if (request.is_head()) {
      result.response.body.clear();
    }
    return result;
  };
  std::size_t host_fields = 0;
  for (const auto& [name, value] : request.headers) {
    (void)value;
    if (EqIgnoreCase(name, "host")) {
      ++host_fields;
    }
  }
  if (host_fields == 0) {
    return finish(Reject("missing Host header"));
  }
  if (host_fields != 1) {
    return finish(Reject("multiple Host headers"));
  }
  auto host = normalize_authority_host(request.authority);
  if (!host.has_value()) {
    return finish(Reject("malformed Host header authority"));
  }
  auto normalized = NormalizeDnsName(host.value());
  if (!normalized.has_value()) {
    return finish(Reject("malformed Host header hostname"));
  }
  if (std::find(policy.allowed_hosts.begin(), policy.allowed_hosts.end(),
                normalized.value()) == policy.allowed_hosts.end()) {
    return finish(Reject("Host header is not a configured HTTPS host"));
  }
  if (!ValidRedirectTarget(request.target)) {
    return finish(Reject("invalid request target"));
  }

  RedirectResult result;
  result.redirected = true;
  result.response.status = "HTTP/1.1 308 Permanent Redirect\r\n";
  std::string location = "https://" + normalized.value();
  if (policy.https_port != 443) {
    location += ":";
    location += std::to_string(policy.https_port);
  }
  location += request.target;
  result.response.headers = "Location: " + location +
                            "\r\nContent-Length: 0\r\n\r\n";
  return finish(std::move(result));
}

}  // namespace ronfire
