/** @file redirect.h @brief Plaintext HTTPS redirect policy and response construction. */

#pragma once

#include <cstdint>
#include <string>
#include <vector>

#include "http.h"

namespace ronfire {

/**
 * @brief Exact hostnames allowed to trigger a plaintext HTTPS redirect.
 *
 * The names are normalized exact DNS names, matching the identities configured
 * for TLS. The client's Host header is never used to construct an authority
 * unless it appears in this list.
 */
struct RedirectPolicy {
  std::vector<std::string> allowed_hosts; ///< Normalized exact DNS names.
  std::uint16_t https_port = 443;         ///< Public TLS port for @c Location.
};

/** @brief Outcome of evaluating one plaintext request for redirection. */
struct RedirectResult {
  HttpResponse response;    ///< Complete 308 redirect or 400 rejection.
  bool redirected = false;  ///< True when @ref response is a 308 with Location.
  std::string reason;       ///< Diagnostic when @ref redirected is false.
};

/**
 * @brief Builds a 308 redirect for an allowed Host or a 400 rejection.
 *
 * Requires exactly one Host header whose DNS name, after lowercasing and
 * removing one trailing dot, is listed in @c allowed_hosts. An optional
 * client-supplied port is validated but replaced by @c https_port, so the
 * redirect cannot be steered to an arbitrary authority. The original
 * origin-form target, including its query, is appended unchanged.
 *
 * Missing, repeated, malformed, unknown, and legacy HTTP/1.0 authority values
 * are rejected rather than copied into @c Location. A future ACME HTTP-01
 * integration should bypass this function only for the exact
 * @c /.well-known/acme-challenge/ prefix; no challenge path is special-cased
 * today.
 *
 * @param request Parsed plaintext request.
 * @param policy Allowed exact hostnames and the public HTTPS port.
 * @return A complete response; @ref RedirectResult::redirected distinguishes a
 *         308 redirect from a 400 rejection.
 */
RedirectResult MakeHttpsRedirect(const HttpRequest& request,
                                 const RedirectPolicy& policy);

}  // namespace ronfire
