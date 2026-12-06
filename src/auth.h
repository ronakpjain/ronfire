/** @file auth.h @brief Strict HTTP Basic parsing and route credential checks. */

#pragma once

#include <array>
#include <cstdint>
#include <map>
#include <optional>
#include <string>
#include <utility>
#include <vector>

#include "http.h"

namespace ronfire::auth {

/**
 * @brief Validated HTTP Basic settings for one protected route.
 *
 * The verifier is a SHA-256 digest of the exact decoded credential bytes,
 * normally the ASCII string @c username:password. Because the password is a
 * generated high-entropy token rather than a human-chosen password, a fast
 * digest is appropriate and no expensive key derivation runs per request.
 */
struct BasicConfig {
  /// SHA-256 of the decoded @c username:password bytes.
  std::array<std::uint8_t, 32> verifier{};
  /// Realm used in the 401 challenge; restricted to safe header characters.
  std::string realm = "restricted";
};

/**
 * @brief Parses the optional authentication fields shared by proxy plugins.
 *
 * @c auth_sha256 must contain exactly 64 hexadecimal digits describing the
 * SHA-256 digest of the decoded Basic credentials. Setting it enables
 * authentication; omitting it leaves the route unprotected. @c auth_realm is
 * an optional printable-ASCII realm name and requires @c auth_sha256.
 *
 * Authentication is only meaningful when credentials travel over TLS, a
 * trusted Unix socket, or another secure transport.
 *
 * @param fields Section key/value fields.
 * @param plugin_name Plugin label used in configuration diagnostics.
 * @return Parsed settings, or @c nullopt when authentication is not enabled.
 * @throws ConfigError On an empty, malformed, or unsupported value.
 */
std::optional<BasicConfig> ParseBasicAuthFields(
    const std::map<std::string, std::string>& fields,
    const std::string& plugin_name);

/**
 * @brief Strictly decodes the request's single Basic Authorization field.
 *
 * The header name is matched case-insensitively, but exactly one occurrence
 * is allowed. The value must use the Basic scheme followed by one token68
 * credential with strict base64 alphabet and padding. The decoded bytes must
 * contain a nonempty username before the first colon and a nonempty password
 * after it.
 *
 * @param headers Wire-order request headers.
 * @return Decoded @c username:password bytes, or @c nullopt for a missing,
 *         repeated, malformed, or non-Basic field.
 */
std::optional<std::string> DecodeCredentials(
    const std::vector<std::pair<std::string, std::string>>& headers);

/**
 * @brief Verifies the single Basic Authorization field in constant time.
 * @param headers Wire-order request headers.
 * @param config Route authentication settings.
 * @return Whether the request carries valid credentials.
 */
bool VerifyRequest(
    const std::vector<std::pair<std::string, std::string>>& headers,
    const BasicConfig& config) noexcept;

/**
 * @brief Builds a final 401 response with a safe Basic challenge.
 *
 * The response carries no credentials or request-derived text. Callers must
 * return it as a complete response and must not run range or HEAD
 * finalization over it.
 *
 * @param config Route authentication settings.
 * @param head Whether the request used HEAD, which suppresses the body.
 * @return A complete @c 401 @c Unauthorized response.
 */
HttpResponse ChallengeResponse(const BasicConfig& config, bool head);

/**
 * @brief Removes all Authorization fields before forwarding a request.
 *
 * Protected routes consume the credential locally; unprotected routes must
 * not call this helper, so their existing forwarding behavior is unchanged.
 *
 * @param headers Wire-order headers to modify in place.
 */
void StripAuthorization(
    std::vector<std::pair<std::string, std::string>>& headers);

}  // namespace ronfire::auth
