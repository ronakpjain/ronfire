/** @file acme/http01.h @brief HTTP-01 key authorization and publication hooks. */

#pragma once

#include <string>
#include <string_view>

#include "acme/crypto.h"
#include "runtime/io.h"

namespace ronfire::acme {

/**
 * @brief Borrowed interface for publishing HTTP-01 challenge responses.
 *
 * An implementation places the key authorization at
 * @c /.well-known/acme-challenge/&lt;token&gt; for the CA to fetch. Publication is
 * synchronous because the protocol client only needs a local state change
 * before the challenge POST. Implementations must not throw from publish() or
 * revoke(); network-facing integration belongs in a later layer.
 */
class Http01Publisher {
 public:
  virtual ~Http01Publisher() = default;

  /**
   * @brief Publishes one token response.
   *
   * @param token Base64url token supplied by the ACME server. The caller has
   *        already validated its alphabet and length.
   * @param key_authorization Exact HTTP body for the challenge path.
   * @return True on success, or a diagnostic for a local publication failure.
   * @note The client revokes the token after the authorization settles,
   *       including on timeout and error paths.
   */
  virtual runtime::Expected<bool, std::string> publish(
      std::string_view token, std::string_view key_authorization) = 0;

  /**
   * @brief Removes a token response if present.
   * @param token Previously published token.
   * @note Must be idempotent and must not throw.
   */
  virtual void revoke(std::string_view token) noexcept = 0;
};

/**
 * @brief Computes the RFC 8555 section 8.1 HTTP-01 key authorization.
 *
 * The result is @c token || '.' || base64url(SHA-256(canonical JWK)), where the
 * thumbprint is the RFC 7638 value from the account key. Tokens are restricted
 * to the base64url alphabet and a finite length so a hostile server cannot
 * smuggle path components or oversized values into a publisher.
 *
 * @param key Borrowed account key.
 * @param token Base64url challenge token.
 * @return The key authorization, or a validation or OpenSSL diagnostic.
 */
runtime::Expected<std::string, std::string> http01_key_authorization(
    const Es256Key& key, std::string_view token);

}  // namespace ronfire::acme
