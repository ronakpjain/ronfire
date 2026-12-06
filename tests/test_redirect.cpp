/** @file test_redirect.cpp @brief Plaintext HTTPS redirect policy tests. */

#include <gtest/gtest.h>

#include <string>

#include "http.h"
#include "redirect.h"

namespace {

using ronfire::HttpRequest;
using ronfire::HttpResponse;
using ronfire::MakeHttpsRedirect;
using ronfire::RedirectPolicy;
using ronfire::RedirectResult;

/** @return A policy allowing the common test hostnames on port 443. */
RedirectPolicy Policy() {
  RedirectPolicy policy;
  policy.allowed_hosts = {"example.test", "www.example.test"};
  return policy;
}

/**
 * @brief Parses a request used by one redirect test.
 * @param wire Complete header block.
 * @return The parsed request.
 */
HttpRequest Request(const std::string& wire) {
  auto parsed = ronfire::parse_http_request(wire);
  EXPECT_TRUE(parsed.has_value());
  return parsed.value();
}

/**
 * @param response Response to inspect.
 * @return Everything before the terminating blank line.
 */
std::string Head(const HttpResponse& response) {
  return response.status + response.headers;
}

}  // namespace

/** @brief Redirects an allowed request and preserves its path and query. */
TEST(Redirect, PathQueryAndDefaultPort) {
  const HttpRequest request = Request(
      "GET /a/b?x=1&y=two HTTP/1.1\r\nHost: example.test\r\n\r\n");
  const RedirectResult result = MakeHttpsRedirect(request, Policy());
  ASSERT_TRUE(result.redirected);
  EXPECT_TRUE(result.reason.empty());
  EXPECT_EQ(result.response.status, "HTTP/1.1 308 Permanent Redirect\r\n");
  EXPECT_NE(Head(result.response).find(
                "Location: https://example.test/a/b?x=1&y=two\r\n"),
            std::string::npos);
  EXPECT_TRUE(result.response.body.empty());
}

/** @brief Uses an explicit non-default HTTPS port in the Location header. */
TEST(Redirect, ConfiguredPort) {
  RedirectPolicy policy = Policy();
  policy.https_port = 8443;
  const HttpRequest request = Request(
      "GET /secure?token=a HTTP/1.1\r\nHost: example.test\r\n\r\n");
  const RedirectResult result = MakeHttpsRedirect(request, policy);
  ASSERT_TRUE(result.redirected);
  EXPECT_NE(result.response.headers.find(
                "Location: https://example.test:8443/secure?token=a\r\n"),
            std::string::npos);
}

/** @brief Normalizes the Host name and ignores its optional client port. */
TEST(Redirect, NormalizesAuthority) {
  RedirectPolicy policy = Policy();
  policy.https_port = 8443;
  const HttpRequest request = Request(
      "GET /x HTTP/1.1\r\nHost: WWW.Example.TEST.:8080\r\n\r\n");
  const RedirectResult result = MakeHttpsRedirect(request, policy);
  ASSERT_TRUE(result.redirected);
  EXPECT_NE(result.response.headers.find(
                "Location: https://www.example.test:8443/x\r\n"),
            std::string::npos);
}

/** @brief Preserves the method semantics of a 308 redirect. */
TEST(Redirect, NonGetMethod) {
  const HttpRequest request = Request(
      "POST /submit?x=1 HTTP/1.1\r\nHost: example.test\r\n\r\n");
  const RedirectResult result = MakeHttpsRedirect(request, Policy());
  ASSERT_TRUE(result.redirected);
  EXPECT_NE(result.response.headers.find(
                "Location: https://example.test/submit?x=1\r\n"),
            std::string::npos);
}

/** @brief Rejects both HTTP/1.1 and legacy HTTP/1.0 requests without Host. */
TEST(Redirect, MissingHost) {
  for (const char* wire : {"GET / HTTP/1.1\r\n\r\n",
                           "GET / HTTP/1.0\r\n\r\n"}) {
    const RedirectResult result = MakeHttpsRedirect(Request(wire), Policy());
    EXPECT_FALSE(result.redirected) << wire;
    EXPECT_EQ(result.response.status, "HTTP/1.1 400 Bad Request\r\n");
    EXPECT_EQ(result.response.headers.find("Location"), std::string::npos);
    EXPECT_NE(result.reason.find("missing Host"), std::string::npos);
  }
}

/** @brief Rejects repeated Host headers instead of choosing one. */
TEST(Redirect, DuplicateHost) {
  const HttpRequest request = Request(
      "GET / HTTP/1.1\r\nHost: example.test\r\nHost: www.example.test\r\n\r\n");
  const RedirectResult result = MakeHttpsRedirect(request, Policy());
  EXPECT_FALSE(result.redirected);
  EXPECT_EQ(result.response.status, "HTTP/1.1 400 Bad Request\r\n");
  EXPECT_NE(result.reason.find("multiple Host"), std::string::npos);
}

/** @brief Rejects malformed authorities without reflecting them. */
TEST(Redirect, MalformedHost) {
  const char* hosts[] = {"",
                         "bad host",
                         "user@example.test",
                         "example.test:",
                         "example.test:99999",
                         "example.test:abc",
                         "[::1]",
                         "example.test/evil",
                         "*.example.test"};
  for (const char* host : hosts) {
    const HttpRequest request = Request(
        "GET / HTTP/1.1\r\nHost: " + std::string(host) + "\r\n\r\n");
    const RedirectResult result = MakeHttpsRedirect(request, Policy());
    EXPECT_FALSE(result.redirected) << host;
    EXPECT_EQ(result.response.status, "HTTP/1.1 400 Bad Request\r\n");
    EXPECT_EQ(result.response.headers.find("Location"), std::string::npos)
        << host;
  }
}

/** @brief Rejects a syntactically valid but unconfigured Host. */
TEST(Redirect, UnknownHost) {
  const HttpRequest request = Request(
      "GET / HTTP/1.1\r\nHost: private.example.test\r\n\r\n");
  const RedirectResult result = MakeHttpsRedirect(request, Policy());
  EXPECT_FALSE(result.redirected);
  EXPECT_EQ(result.response.status, "HTTP/1.1 400 Bad Request\r\n");
  EXPECT_EQ(result.response.headers.find("Location"), std::string::npos);
  EXPECT_EQ(Head(result.response).find("private.example.test"),
            std::string::npos);
  EXPECT_NE(result.reason.find("not a configured HTTPS host"),
            std::string::npos);
}

/** @brief Rejects every authority when the allow-list is empty. */
TEST(Redirect, EmptyPolicy) {
  const HttpRequest request = Request(
      "GET / HTTP/1.1\r\nHost: example.test\r\n\r\n");
  const RedirectResult result = MakeHttpsRedirect(request, RedirectPolicy{});
  EXPECT_FALSE(result.redirected);
  EXPECT_EQ(result.response.status, "HTTP/1.1 400 Bad Request\r\n");
}

/** @brief A rejected HEAD request has no response body but its length remains. */
TEST(Redirect, HeadRejectionHasNoBody) {
  const HttpRequest request =
      Request("HEAD / HTTP/1.1\r\n\r\n");
  const RedirectResult result = MakeHttpsRedirect(request, Policy());
  ASSERT_FALSE(result.redirected);
  EXPECT_TRUE(result.response.body.empty());
  EXPECT_NE(result.response.headers.find("Content-Length: "),
            std::string::npos);
}
