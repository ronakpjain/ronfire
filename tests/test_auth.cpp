/** @file test_auth.cpp @brief Strict HTTP Basic parsing and verification tests. */

#include "auth.h"

#include <string>
#include <utility>
#include <vector>

#include <gtest/gtest.h>

#include "plugins.h"

namespace {

/// SHA-256 of the test-only string below; never use a human password here.
constexpr const char* kVerifier =
    "bf2ce2b5e0808510985713125d440d62d32d6f4ad2a46b929ecb7149cef8b915";
/// Base64 of @c operator:<64 hex chars>, a generated high-entropy test token.
constexpr const char* kCredentials =
    "b3BlcmF0b3I6MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWYwMTIzNDU2Nzg5YWJj"
    "ZGVmMDEyMzQ1Njc4OWFiY2RlZg==";
/// Decoded test credentials matching @ref kVerifier.
constexpr const char* kDecoded =
    "operator:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

using Header = std::pair<std::string, std::string>;

/**
 * @param value Authorization header value.
 * @return A one-field header list.
 */
std::vector<Header> Authorization(const std::string& value) {
  return {Header{"Authorization", value}};
}

/**
 * @param text Candidate verifier.
 * @return A minimal field map containing only @c auth_sha256.
 */
std::map<std::string, std::string> VerifierFields(const std::string& text) {
  return {{"auth_sha256", text}};
}

}  // namespace

/** @brief Accepts only 64 hexadecimal digits and safe optional realm text. */
TEST(Auth, ConfigValidation) {
  auto config =
      ronfire::auth::ParseBasicAuthFields(VerifierFields(kVerifier), "proxy");
  ASSERT_TRUE(config.has_value());
  EXPECT_EQ(config->realm, "restricted");

  auto realm_fields = VerifierFields(kVerifier);
  realm_fields["auth_realm"] = "Private API";
  auto custom =
      ronfire::auth::ParseBasicAuthFields(realm_fields, "reverse_proxy");
  ASSERT_TRUE(custom.has_value());
  EXPECT_EQ(custom->realm, "Private API");

  EXPECT_FALSE(
      ronfire::auth::ParseBasicAuthFields({}, "proxy").has_value());

  const auto bad = [](const std::map<std::string, std::string>& fields) {
    try {
      ronfire::auth::ParseBasicAuthFields(fields, "proxy");
      return false;
    } catch (const ronfire::ConfigError&) {
      return true;
    }
  };
  EXPECT_TRUE(bad(VerifierFields("")));
  EXPECT_TRUE(bad(VerifierFields(std::string(63, 'a'))));
  EXPECT_TRUE(bad(VerifierFields(std::string(64, 'g'))));
  auto realm_without_verifier = std::map<std::string, std::string>{};
  realm_without_verifier["auth_realm"] = "Private";
  EXPECT_TRUE(bad(realm_without_verifier));
  for (const std::string& realm : {std::string(),
                                   std::string("quote\"here"),
                                   std::string("back\\slash"),
                                   std::string(129, 'a'),
                                   std::string("control\nhere")}) {
    auto fields = VerifierFields(kVerifier);
    fields["auth_realm"] = realm;
    EXPECT_TRUE(bad(fields)) << realm;
  }
}

/** @brief Requires exactly one well-formed Basic field and yields its bytes. */
TEST(Auth, StrictDecoding) {
  EXPECT_EQ(ronfire::auth::DecodeCredentials(Authorization(
                "Basic " + std::string(kCredentials))),
            std::optional<std::string>(kDecoded));
  EXPECT_EQ(ronfire::auth::DecodeCredentials(Authorization(
                "basic  " + std::string(kCredentials) + "  ")),
            std::optional<std::string>(kDecoded));
  EXPECT_EQ(ronfire::auth::DecodeCredentials(
                {{"authorization", "Basic " + std::string(kCredentials)}}),
            std::optional<std::string>(kDecoded));

  EXPECT_FALSE(ronfire::auth::DecodeCredentials({}).has_value());
  EXPECT_FALSE(ronfire::auth::DecodeCredentials(
                   Authorization("Bearer " + std::string(kCredentials)))
                   .has_value());
  EXPECT_FALSE(ronfire::auth::DecodeCredentials(Authorization("Basic"))
                   .has_value());
  EXPECT_FALSE(ronfire::auth::DecodeCredentials(Authorization("Basic "))
                   .has_value());
  EXPECT_FALSE(ronfire::auth::DecodeCredentials(
                   Authorization("Basic " + std::string(kCredentials) + " x"))
                   .has_value());
  EXPECT_FALSE(ronfire::auth::DecodeCredentials(
                   Authorization("Basic b3BlcmF0b3I="))
                   .has_value());  // no colon
  EXPECT_FALSE(ronfire::auth::DecodeCredentials(
                   Authorization("Basic Om9wZXJhdG9y"))
                   .has_value());  // empty username
  EXPECT_FALSE(ronfire::auth::DecodeCredentials(
                   Authorization("Basic b3BlcmF0b3I6"))
                   .has_value());  // empty password
  EXPECT_FALSE(ronfire::auth::DecodeCredentials(
                   Authorization("Basic !!!!"))
                   .has_value());
  EXPECT_FALSE(ronfire::auth::DecodeCredentials(
                   Authorization("Basic YQ==="))
                   .has_value());
  EXPECT_FALSE(ronfire::auth::DecodeCredentials(
                   Authorization("Basic YQ=  ="))
                   .has_value());
  EXPECT_FALSE(ronfire::auth::DecodeCredentials(
                   Authorization("Basic YQ==,Yg=="))
                   .has_value());
  EXPECT_FALSE(ronfire::auth::DecodeCredentials(
                   {{"Authorization", "Basic " + std::string(kCredentials)},
                    {"authorization", "Basic " + std::string(kCredentials)}})
                   .has_value());
}

/** @brief Matches only the exact decoded credential bytes. */
TEST(Auth, ConstantTimeVerification) {
  auto config =
      ronfire::auth::ParseBasicAuthFields(VerifierFields(kVerifier), "proxy");
  ASSERT_TRUE(config.has_value());
  EXPECT_TRUE(ronfire::auth::VerifyRequest(
      Authorization("Basic " + std::string(kCredentials)), *config));
  EXPECT_FALSE(ronfire::auth::VerifyRequest(
      Authorization("Basic d3Jvbmc6dG9rZW4="), *config));
  EXPECT_FALSE(ronfire::auth::VerifyRequest(
      Authorization("Basic " + std::string(kCredentials) + "AA=="), *config));
  EXPECT_FALSE(ronfire::auth::VerifyRequest({}, *config));

  auto wrong = *config;
  wrong.verifier[0] ^= 0xff;
  EXPECT_FALSE(ronfire::auth::VerifyRequest(
      Authorization("Basic " + std::string(kCredentials)), wrong));
}

/** @brief Emits a safe challenge without reflecting request credentials. */
TEST(Auth, ChallengeAndStrip) {
  auto config =
      ronfire::auth::ParseBasicAuthFields(VerifierFields(kVerifier), "proxy");
  ASSERT_TRUE(config.has_value());
  config->realm = "Private API";

  const auto response = ronfire::auth::ChallengeResponse(*config, false);
  EXPECT_EQ(response.status, "HTTP/1.1 401 Unauthorized\r\n");
  EXPECT_NE(response.headers.find(
                "WWW-Authenticate: Basic realm=\"Private API\", "
                "charset=\"UTF-8\"\r\n"),
            std::string::npos);
  EXPECT_NE(response.headers.find("Cache-Control: no-store\r\n"),
            std::string::npos);
  EXPECT_NE(response.headers.find("Content-Length: 13\r\n"), std::string::npos);
  EXPECT_EQ(std::string(response.body.begin(), response.body.end()),
            "Unauthorized\n");

  const auto head = ronfire::auth::ChallengeResponse(*config, true);
  EXPECT_TRUE(head.body.empty());
  EXPECT_NE(head.headers.find("Content-Length: 13\r\n"), std::string::npos);

  std::vector<Header> headers = {
      {"Authorization", "Basic abc"}, {"Authorization", "Bearer xyz"},
      {"X-Keep", "yes"}};
  ronfire::auth::StripAuthorization(headers);
  ASSERT_EQ(headers.size(), 1U);
  EXPECT_EQ(headers.front().first, "X-Keep");
  EXPECT_EQ(headers.front().second, "yes");
}

/** @brief Accepts OWS around and between Basic scheme and token68. */
TEST(Auth, WhitespaceAndMixedCase) {
  EXPECT_EQ(ronfire::auth::DecodeCredentials(
                Authorization("  \tbasic\t\t" + std::string(kCredentials) +
                             "\t  ")),
            std::optional<std::string>(kDecoded));
  EXPECT_EQ(ronfire::auth::DecodeCredentials(
                {{"X-Before", "one"},
                 {"AUTHORIZATION", "BASIC " + std::string(kCredentials)},
                 {"X-After", "two"}}),
            std::optional<std::string>(kDecoded));
  EXPECT_FALSE(ronfire::auth::DecodeCredentials(
                   Authorization("Basic\t" + std::string(kCredentials) + " x"))
                   .has_value());
  EXPECT_FALSE(ronfire::auth::DecodeCredentials(
                   Authorization("\t \t"))
                   .has_value());
  EXPECT_FALSE(ronfire::auth::DecodeCredentials(
                   Authorization("Basic " + std::string(kCredentials) + '\0'))
                   .has_value());
  EXPECT_FALSE(ronfire::auth::DecodeCredentials(
                   {{"X-Auth", "Basic " + std::string(kCredentials)},
                    {"Auth", "Basic " + std::string(kCredentials)}})
                   .has_value());
}

/** @brief Strips every authorization variant and preserves other headers. */
TEST(Auth, StripPreservesUnrelatedHeaders) {
  std::vector<Header> headers = {
      {"X-Authorization", "keep-1"},
      {"authorization", "Basic abc"},
      {"AUTHORIZATION", ""},
      {"Authorization-Extra", "keep-2"},
      {"authorization", "Bearer xyz"},
      {"X-Keep", "yes"}};
  ronfire::auth::StripAuthorization(headers);
  ASSERT_EQ(headers.size(), 3U);
  EXPECT_EQ(headers[0].first, "X-Authorization");
  EXPECT_EQ(headers[0].second, "keep-1");
  EXPECT_EQ(headers[1].first, "Authorization-Extra");
  EXPECT_EQ(headers[1].second, "keep-2");
  EXPECT_EQ(headers[2].first, "X-Keep");
  EXPECT_EQ(headers[2].second, "yes");
}
