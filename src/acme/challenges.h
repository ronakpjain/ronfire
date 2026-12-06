/** @file acme/challenges.h @brief In-memory ACME HTTP-01 challenge registry and responder. */

#pragma once

#include <cstddef>
#include <optional>
#include <string>
#include <string_view>
#include <unordered_map>

#include "http.h"
#include "runtime/io.h"
#include "runtime/loop.h"

namespace ronfire::acme {

/** @brief Exact path prefix for HTTP-01 key-authorization requests. */
inline constexpr std::string_view kChallengePathPrefix =
    "/.well-known/acme-challenge/";

/** @brief Maximum accepted opaque token length in bytes. */
inline constexpr std::size_t kMaxChallengeTokenLength = 128;

/** @brief Length of an unpadded base64url SHA-256 JWK thumbprint. */
inline constexpr std::size_t kThumbprintLength = 43;

/** @brief Maximum accepted key-authorization length in bytes. */
inline constexpr std::size_t kMaxKeyAuthorizationLength =
    kMaxChallengeTokenLength + 1 + kThumbprintLength;

/** @brief Default number of live challenge entries a registry may hold. */
inline constexpr std::size_t kDefaultChallengeCapacity = 64;

/**
 * @brief Classification of one origin-form request target for HTTP-01.
 *
 * A target that merely contains or resembles the challenge prefix is not a
 * challenge request. @ref is_challenge is true only when the target starts
 * with #kChallengePathPrefix; @ref token is present only when the remainder is
 * exactly one valid opaque token with no slash, query, or fragment.
 */
struct ChallengeTarget {
  bool is_challenge = false; ///< Target starts with the exact challenge prefix.
  std::optional<std::string> token; ///< Valid token for an exact target.
};

/**
 * @brief Classifies and validates an origin-form request target.
 *
 * The target must be exactly
 * @c /.well-known/acme-challenge/NAME, with no query string, trailing
 * slash, or additional path segment. Tokens are canonical unpadded base64url
 * text no longer than @c kMaxChallengeTokenLength.
 *
 * @param target Original request target, including any query string.
 * @return Prefix classification and the validated token when one is present.
 */
ChallengeTarget parse_challenge_target(std::string_view target);

/**
 * @brief Reports whether text is a usable opaque HTTP-01 token.
 *
 * The token must be nonempty canonical unpadded base64url text no longer than
 * @c kMaxChallengeTokenLength. The existing ACME base64url decoder performs the
 * alphabet, length, and canonical-trailing-bit checks.
 *
 * @param token Borrowed candidate token.
 * @return Whether the token has a valid shape and size.
 */
bool is_valid_challenge_token(std::string_view token);

/**
 * @brief Reports whether a key authorization matches a token and has the
 *        expected SHA-256 thumbprint shape.
 *
 * Key authorization is exactly @c token @c '.' @c thumbprint. The thumbprint
 * must be an unpadded base64url encoding with a length of
 * @c kThumbprintLength bytes of a 32-byte SHA-256 digest. The total length is
 * bounded by @c kMaxKeyAuthorizationLength.
 *
 * @param token Borrowed token the key authorization must begin with.
 * @param key_authorization Borrowed complete key-authorization text.
 * @return Whether both values have valid shapes and agree on the token.
 */
bool is_valid_key_authorization(std::string_view token,
                                std::string_view key_authorization);

/**
 * @brief Bounded in-memory registry of live HTTP-01 key authorizations.
 *
 * Entries are keyed by opaque token and store the exact key-authorization
 * response body. Expiry is evaluated only against caller-provided times, so
 * behavior is deterministic and no background timer or clock is read
 * internally. The registry is intended for the single-threaded event loop and
 * is not synchronized.
 *
 * An insertion first discards entries whose expiry is at or before the
 * supplied @c now. Inserting a token that already exists replaces its key
 * authorization and expiry without increasing the entry count. Reaching the
 * configured capacity with a new token fails instead of evicting a live
 * entry.
 */
class ChallengeRegistry {
 public:
  /**
   * @brief Creates an empty registry with a fixed maximum entry count.
   * @param capacity Maximum live entries; zero disables new insertions.
   */
  explicit ChallengeRegistry(
      std::size_t capacity = kDefaultChallengeCapacity);

  /**
   * @brief Inserts or replaces one token and its key authorization.
   *
   * Expired entries are pruned before a new token is checked against
   * #capacity(). Validation covers the token, the key-authorization shape and
   * token agreement, and an expiry strictly after @p now.
   *
   * @param token Opaque token to store; moved into the registry.
   * @param key_authorization Exact response body to publish for the token.
   * @param expires_at Absolute time at which the entry becomes unusable.
   * @param now Caller-provided current time for pruning and validation.
   * @return @c true for a new entry, @c false for a replacement, or a
   *         diagnostic for invalid input or a full registry.
   */
  runtime::Expected<bool, std::string> insert(
      std::string token, std::string key_authorization,
      runtime::TimePoint expires_at, runtime::TimePoint now);

  /**
   * @brief Looks up a live key authorization.
   * @param token Borrowed opaque token.
   * @param now Caller-provided current time; an entry expiring at this time is
   *        treated as expired.
   * @return A copy of the key authorization, or @c nullopt when the token is
   *         invalid, absent, or expired.
   */
  std::optional<std::string> lookup(std::string_view token,
                                    runtime::TimePoint now) const;

  /**
   * @brief Removes one token explicitly.
   * @param token Borrowed opaque token.
   * @return Whether an entry was removed.
   */
  bool erase(std::string_view token);

  /**
   * @brief Removes every entry expired at or before a caller-provided time.
   * @param now Caller-provided current time.
   * @return Number of entries removed.
   */
  std::size_t erase_expired(runtime::TimePoint now);

  /**
   * @brief Returns the physical entry count.
   * @return Stored entries, including expired entries not yet pruned.
   */
  std::size_t size() const noexcept { return entries_.size(); }

  /** @return Configured maximum live entry count. */
  std::size_t capacity() const noexcept { return capacity_; }

 private:
  /** @brief One stored key authorization and its caller-defined deadline. */
  struct Entry {
    std::string key_authorization; ///< Exact HTTP-01 response body.
    runtime::TimePoint expires_at; ///< Absolute expiry time.
  };

  std::unordered_map<std::string, Entry> entries_; ///< Token to entry.
  std::size_t capacity_ = 0;                       ///< Maximum live entries.
};

/**
 * @brief Produces a response for one exact HTTP-01 challenge request.
 *
 * Non-challenge targets return @c nullopt so the caller can continue to its
 * normal routing or HTTPS redirect path. An exact challenge target returns:
 * - @c 405 with @c Allow: @c GET, @c HEAD for other methods;
 * - @c 404 for a malformed token, missing token, or absent/expired registry
 *   entry;
 * - @c 200 with @c text/plain and an exact @c Content-Length otherwise.
 *
 * @c HEAD has the same headers and length but no body. No filesystem, network,
 * or timer access occurs.
 *
 * @param request Parsed plaintext request.
 * @param registry Live token registry.
 * @param now Caller-provided current time for expiry checks.
 * @return A complete response, or @c nullopt for a target outside the exact
 *         challenge prefix.
 */
std::optional<HttpResponse> make_challenge_response(
    const HttpRequest& request, const ChallengeRegistry& registry,
    runtime::TimePoint now);

}  // namespace ronfire::acme
