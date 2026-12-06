/** @file test_acme_challenges.cpp @brief HTTP-01 registry, target, and responder tests. */

#include <gtest/gtest.h>

#include <chrono>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "acme/challenges.h"
#include "http.h"

using ronfire::HttpRequest;
using ronfire::acme::ChallengeRegistry;
using ronfire::acme::ChallengeTarget;
using ronfire::acme::is_valid_challenge_token;
using ronfire::acme::is_valid_key_authorization;
using ronfire::acme::kChallengePathPrefix;
using ronfire::acme::make_challenge_response;
using ronfire::acme::parse_challenge_target;
using ronfire::runtime::Clock;
using ronfire::runtime::TimePoint;

namespace {

constexpr char kToken[] = "challenge-tokeA";
constexpr char kToken2[] = "second-token";
constexpr char kToken3[] = "third-tokeA";

/** @brief 43-byte unpadded base64url text representing 32 bytes of zeroes. */
constexpr char kThumbprint[] =
    "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

/** @brief Alternative valid thumbprint used to verify replacement. */
constexpr char kThumbprint2[] =
    "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBA";

/** @return Key authorization for @p token and @p thumbprint. */
std::string KeyAuthorization(std::string_view token,
                             std::string_view thumbprint = kThumbprint) {
  return std::string(token) + "." + std::string(thumbprint);
}

/** @return A deterministic base time for expiry tests. */
TimePoint Base() { return Clock::now(); }

/**
 * @brief Parses one request for responder tests.
 * @param method HTTP method.
 * @param target Origin-form request target.
 * @return The parsed request.
 */
HttpRequest Request(const std::string& method, const std::string& target) {
  auto parsed = ronfire::parse_http_request(
      method + " " + target + " HTTP/1.1\r\nHost: example.test\r\n\r\n");
  EXPECT_TRUE(parsed.has_value()) << target;
  return parsed.value();
}

/** @return The challenge path for @p token. */
std::string ChallengePath(std::string_view token) {
  return std::string(kChallengePathPrefix) + std::string(token);
}

}  // namespace

/** @brief Validates exact challenge targets and rejects extra path syntax. */
TEST(AcmeChallenges, TargetParsing) {
  const ChallengeTarget exact =
      parse_challenge_target(ChallengePath(kToken));
  ASSERT_TRUE(exact.is_challenge);
  ASSERT_TRUE(exact.token.has_value());
  EXPECT_EQ(*exact.token, kToken);

  const std::string prefix(kChallengePathPrefix);
  const ChallengeTarget prefix_only = parse_challenge_target(prefix);
  EXPECT_TRUE(prefix_only.is_challenge);
  EXPECT_FALSE(prefix_only.token.has_value());

  const ChallengeTarget trailing =
      parse_challenge_target(ChallengePath(kToken) + "/");
  EXPECT_TRUE(trailing.is_challenge);
  EXPECT_FALSE(trailing.token.has_value());

  const ChallengeTarget query =
      parse_challenge_target(ChallengePath(kToken) + "?x=1");
  EXPECT_TRUE(query.is_challenge);
  EXPECT_FALSE(query.token.has_value());

  const ChallengeTarget slash_twice =
      parse_challenge_target(prefix + "/" + kToken);
  EXPECT_TRUE(slash_twice.is_challenge);
  EXPECT_FALSE(slash_twice.token.has_value());

  const ChallengeTarget invalid_token =
      parse_challenge_target(prefix + "not+base64url");
  EXPECT_TRUE(invalid_token.is_challenge);
  EXPECT_FALSE(invalid_token.token.has_value());

  const ChallengeTarget long_token =
      parse_challenge_target(prefix + std::string(129, 'a'));
  EXPECT_TRUE(long_token.is_challenge);
  EXPECT_FALSE(long_token.token.has_value());

  const ChallengeTarget other = parse_challenge_target("/other/path");
  EXPECT_FALSE(other.is_challenge);
  EXPECT_FALSE(other.token.has_value());

  const ChallengeTarget no_slash =
      parse_challenge_target("/.well-known/acme-challenge");
  EXPECT_FALSE(no_slash.is_challenge);
}

/** @brief Enforces canonical base64url token and key-authorization shapes. */
TEST(AcmeChallenges, Validation) {
  EXPECT_TRUE(is_valid_challenge_token(kToken));
  EXPECT_TRUE(is_valid_challenge_token(std::string(128, 'a')));
  EXPECT_FALSE(is_valid_challenge_token(""));
  EXPECT_FALSE(is_valid_challenge_token("a"));
  EXPECT_FALSE(is_valid_challenge_token("abc="));
  EXPECT_FALSE(is_valid_challenge_token("abc+"));
  EXPECT_FALSE(is_valid_challenge_token("abc/"));
  EXPECT_FALSE(is_valid_challenge_token("abc def"));
  EXPECT_FALSE(is_valid_challenge_token(std::string(129, 'a')));

  const std::string key_authorization = KeyAuthorization(kToken);
  EXPECT_TRUE(is_valid_key_authorization(kToken, key_authorization));
  EXPECT_FALSE(is_valid_key_authorization(kToken, kToken));
  EXPECT_FALSE(is_valid_key_authorization(kToken, std::string(kToken) + "."));
  EXPECT_FALSE(is_valid_key_authorization(
      kToken, std::string(kToken) + "." + std::string(42, 'A')));
  EXPECT_FALSE(is_valid_key_authorization(
      kToken, std::string(kToken) + "." + std::string(44, 'A')));
  EXPECT_FALSE(is_valid_key_authorization(
      kToken, std::string(kToken) + "." + std::string(42, 'A') + "="));
  EXPECT_FALSE(is_valid_key_authorization(
      "other-token", key_authorization));
  EXPECT_FALSE(is_valid_key_authorization(
      kToken, key_authorization + "." + kThumbprint));
}

/** @brief Inserts, looks up, and explicitly erases a live token. */
TEST(AcmeChallenges, InsertLookupErase) {
  const TimePoint base = Base();
  ChallengeRegistry registry(4);
  auto inserted = registry.insert(kToken, KeyAuthorization(kToken),
                                  base + std::chrono::seconds(10), base);
  ASSERT_TRUE(inserted.has_value()) << inserted.error();
  EXPECT_TRUE(inserted.value());
  EXPECT_EQ(registry.size(), 1u);

  const auto live = registry.lookup(kToken, base + std::chrono::seconds(9));
  ASSERT_TRUE(live.has_value());
  EXPECT_EQ(*live, KeyAuthorization(kToken));

  EXPECT_TRUE(registry.erase(kToken));
  EXPECT_FALSE(registry.erase(kToken));
  EXPECT_EQ(registry.lookup(kToken, base).has_value(), false);
  EXPECT_EQ(registry.size(), 0u);
}

/** @brief Expiry is controlled exclusively by the caller-provided time. */
TEST(AcmeChallenges, ExpiryUsesCallerTime) {
  const TimePoint base = Base();
  const TimePoint deadline = base + std::chrono::seconds(5);
  ChallengeRegistry registry(4);
  ASSERT_TRUE(registry
                  .insert(kToken, KeyAuthorization(kToken), deadline, base)
                  .has_value());

  EXPECT_TRUE(registry.lookup(kToken, base + std::chrono::seconds(4))
                  .has_value());
  EXPECT_FALSE(registry.lookup(kToken, deadline).has_value());
  EXPECT_FALSE(registry.lookup(kToken, deadline + std::chrono::seconds(1))
                   .has_value());
  EXPECT_EQ(registry.size(), 1u);
  EXPECT_EQ(registry.erase_expired(deadline), 1u);
  EXPECT_EQ(registry.size(), 0u);
}

/** @brief Capacity is hard and expired entries are pruned before insertion. */
TEST(AcmeChallenges, BoundedCapacityAndPruning) {
  const TimePoint base = Base();
  ChallengeRegistry full(2);
  ASSERT_TRUE(full
                  .insert(kToken, KeyAuthorization(kToken),
                          base + std::chrono::seconds(30), base)
                  .has_value());
  ASSERT_TRUE(full
                  .insert(kToken2, KeyAuthorization(kToken2),
                          base + std::chrono::seconds(30), base)
                  .has_value());
  auto rejected = full.insert(kToken3, KeyAuthorization(kToken3),
                              base + std::chrono::seconds(30), base);
  ASSERT_FALSE(rejected.has_value());
  EXPECT_NE(rejected.error().find("full"), std::string::npos);

  ASSERT_TRUE(full.erase(kToken));
  ASSERT_TRUE(full
                  .insert(kToken3, KeyAuthorization(kToken3),
                          base + std::chrono::seconds(30), base)
                  .has_value());
  EXPECT_EQ(full.size(), 2u);

  ChallengeRegistry prune(1);
  ASSERT_TRUE(prune
                  .insert(kToken, KeyAuthorization(kToken),
                          base + std::chrono::seconds(1), base)
                  .has_value());
  ASSERT_TRUE(prune
                  .insert(kToken2, KeyAuthorization(kToken2),
                          base + std::chrono::seconds(10),
                          base + std::chrono::seconds(2))
                  .has_value());
  EXPECT_EQ(prune.size(), 1u);
  EXPECT_FALSE(prune.lookup(kToken, base + std::chrono::seconds(2))
                   .has_value());
  EXPECT_TRUE(prune.lookup(kToken2, base + std::chrono::seconds(2))
                  .has_value());

  ChallengeRegistry disabled(0);
  EXPECT_FALSE(disabled
                   .insert(kToken, KeyAuthorization(kToken),
                           base + std::chrono::seconds(1), base)
                   .has_value());
}

/** @brief Replacing a token updates its body without growing the registry. */
TEST(AcmeChallenges, Replacement) {
  const TimePoint base = Base();
  ChallengeRegistry registry(2);
  auto first = registry.insert(kToken, KeyAuthorization(kToken),
                               base + std::chrono::seconds(10), base);
  ASSERT_TRUE(first.has_value());
  EXPECT_TRUE(first.value());

  auto second = registry.insert(kToken, KeyAuthorization(kToken, kThumbprint2),
                                base + std::chrono::seconds(20), base);
  ASSERT_TRUE(second.has_value());
  EXPECT_FALSE(second.value());
  EXPECT_EQ(registry.size(), 1u);
  const auto current = registry.lookup(kToken, base);
  ASSERT_TRUE(current.has_value());
  EXPECT_EQ(*current, KeyAuthorization(kToken, kThumbprint2));
}

/** @brief Invalid entries and non-future expiries are rejected atomically. */
TEST(AcmeChallenges, Rejections) {
  const TimePoint base = Base();
  ChallengeRegistry registry(2);
  EXPECT_FALSE(registry
                   .insert("bad+token", KeyAuthorization(kToken),
                           base + std::chrono::seconds(1), base)
                   .has_value());
  EXPECT_FALSE(registry
                   .insert(kToken, "not-a-key-authorization",
                           base + std::chrono::seconds(1), base)
                   .has_value());
  EXPECT_FALSE(registry
                   .insert(kToken, KeyAuthorization(kToken), base, base)
                   .has_value());
  EXPECT_EQ(registry.size(), 0u);
}

/** @brief Exact GET responses publish the key authorization and its length. */
TEST(AcmeChallenges, ResponderGet) {
  const TimePoint base = Base();
  ChallengeRegistry registry(2);
  ASSERT_TRUE(registry
                  .insert(kToken, KeyAuthorization(kToken),
                          base + std::chrono::seconds(10), base)
                  .has_value());

  const auto response =
      make_challenge_response(Request("GET", ChallengePath(kToken)), registry,
                              base);
  ASSERT_TRUE(response.has_value());
  EXPECT_EQ(response->status, "HTTP/1.1 200 OK\r\n");
  const std::string key_authorization = KeyAuthorization(kToken);
  EXPECT_NE(response->headers.find(
                "Content-Length: " + std::to_string(key_authorization.size()) +
                "\r\n"),
            std::string::npos);
  EXPECT_NE(response->headers.find("Content-Type: text/plain\r\n"),
            std::string::npos);
  const std::vector<std::uint8_t> expected(key_authorization.begin(),
                                          key_authorization.end());
  EXPECT_EQ(response->body, expected);
}

/** @brief HEAD keeps the exact length but omits the body. */
TEST(AcmeChallenges, ResponderHead) {
  const TimePoint base = Base();
  ChallengeRegistry registry(2);
  ASSERT_TRUE(registry
                  .insert(kToken, KeyAuthorization(kToken),
                          base + std::chrono::seconds(10), base)
                  .has_value());

  const auto response =
      make_challenge_response(Request("HEAD", ChallengePath(kToken)), registry,
                              base);
  ASSERT_TRUE(response.has_value());
  EXPECT_EQ(response->status, "HTTP/1.1 200 OK\r\n");
  EXPECT_NE(response->headers.find(
                "Content-Length: " +
                std::to_string(KeyAuthorization(kToken).size()) + "\r\n"),
            std::string::npos);
  EXPECT_TRUE(response->body.empty());
}

/** @brief Missing, malformed, expired, and non-exact targets become 404. */
TEST(AcmeChallenges, ResponderNotFound) {
  const TimePoint base = Base();
  ChallengeRegistry registry(2);
  ASSERT_TRUE(registry
                  .insert(kToken, KeyAuthorization(kToken),
                          base + std::chrono::seconds(1), base)
                  .has_value());

  const auto missing = make_challenge_response(
      Request("GET", ChallengePath(kToken2)), registry, base);
  ASSERT_TRUE(missing.has_value());
  EXPECT_EQ(missing->status, "HTTP/1.1 404 Not Found\r\n");
  EXPECT_EQ(missing->headers.find("Location"), std::string::npos);

  const auto malformed = make_challenge_response(
      Request("GET", std::string(kChallengePathPrefix) + "bad+token"),
      registry, base);
  ASSERT_TRUE(malformed.has_value());
  EXPECT_EQ(malformed->status, "HTTP/1.1 404 Not Found\r\n");

  const auto query = make_challenge_response(
      Request("GET", ChallengePath(kToken) + "?x=1"), registry, base);
  ASSERT_TRUE(query.has_value());
  EXPECT_EQ(query->status, "HTTP/1.1 404 Not Found\r\n");

  const auto trailing = make_challenge_response(
      Request("GET", ChallengePath(kToken) + "/"), registry, base);
  ASSERT_TRUE(trailing.has_value());
  EXPECT_EQ(trailing->status, "HTTP/1.1 404 Not Found\r\n");

  const auto expired = make_challenge_response(
      Request("GET", ChallengePath(kToken)), registry,
      base + std::chrono::seconds(1));
  ASSERT_TRUE(expired.has_value());
  EXPECT_EQ(expired->status, "HTTP/1.1 404 Not Found\r\n");
}

/** @brief Non-challenge paths fall through and other methods get 405. */
TEST(AcmeChallenges, ResponderFallthroughAndMethods) {
  const TimePoint base = Base();
  ChallengeRegistry registry(2);
  ASSERT_TRUE(registry
                  .insert(kToken, KeyAuthorization(kToken),
                          base + std::chrono::seconds(10), base)
                  .has_value());

  EXPECT_FALSE(
      make_challenge_response(Request("GET", "/other/path"), registry, base)
          .has_value());

  const auto post =
      make_challenge_response(Request("POST", ChallengePath(kToken)), registry,
                              base);
  ASSERT_TRUE(post.has_value());
  EXPECT_EQ(post->status, "HTTP/1.1 405 Method Not Allowed\r\n");
  EXPECT_NE(post->headers.find("Allow: GET, HEAD\r\n"), std::string::npos);
  EXPECT_TRUE(post->body.empty());
}
