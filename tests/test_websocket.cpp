/** @file test_websocket.cpp @brief RFC 6455 upgrade validation tests. */

#include "websocket.h"

#include <string>
#include <utility>
#include <vector>

#include <gtest/gtest.h>

#include "http.h"

namespace {

using ronfire::HttpRequest;
using ronfire::RequestBodyPolicy;
using ronfire::websocket::RequestError;
using ronfire::websocket::RequestKind;
using ronfire::websocket::RequestValidation;

/// RFC 6455 section 1.3 sample key.
constexpr const char* kRfcKey = "dGhlIHNhbXBsZSBub25jZQ==";
/// RFC 6455 section 1.3 sample response value.
constexpr const char* kRfcAccept = "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=";
/// RFC 6455 second interoperability sample key.
constexpr const char* kSecondKey = "x3JJHMbDL1EzLkh9GBhXDw==";
/// Accept value paired with @ref kSecondKey.
constexpr const char* kSecondAccept = "HSmrc0sMlYUkAGmm5OPpG2HaGWk=";

/**
 * @param wire Complete header block.
 * @return Parsed request, or an empty request when parsing fails.
 */
HttpRequest Parse(const std::string& wire) {
  auto parsed = ronfire::parse_http_request(wire, RequestBodyPolicy::Allow);
  EXPECT_TRUE(parsed.has_value()) << wire;
  return parsed.has_value() ? std::move(parsed.value()) : HttpRequest{};
}

/**
 * @param extra Additional header lines, each ending in CRLF.
 * @return A complete RFC-style handshake using the first sample key.
 */
std::string Handshake(const std::string& extra = std::string()) {
  return "GET /chat HTTP/1.1\r\nHost: server.example.test\r\n"
         "Upgrade: websocket\r\nConnection: Upgrade\r\n"
         "Sec-WebSocket-Key: " +
         std::string(kRfcKey) +
         "\r\nSec-WebSocket-Version: 13\r\n" + extra + "\r\n";
}

/**
 * @param method Request method.
 * @param version HTTP version.
 * @param headers Header block, including its final CRLF.
 * @return A complete request wire block.
 */
std::string Request(const std::string& method, const std::string& version,
                    const std::string& headers) {
  return method + " /chat " + version +
         "\r\nHost: server.example.test\r\n" + headers + "\r\n";
}

/**
 * @param kind Expected classification.
 * @param error Expected diagnostic.
 * @param wire Complete request block.
 */
void ExpectRequest(const RequestValidation& result, RequestKind kind,
                   RequestError error) {
  EXPECT_EQ(result.kind, kind);
  EXPECT_EQ(result.error, error);
  EXPECT_FALSE(result.offer.has_value());
}

}  // namespace

/** @brief Matches both published RFC 6455 example vectors. */
TEST(WebSocket, ComputeAcceptRfcVectors) {
  EXPECT_EQ(ronfire::websocket::ComputeAccept(kRfcKey), kRfcAccept);
  EXPECT_EQ(ronfire::websocket::ComputeAccept(kSecondKey), kSecondAccept);
}

/** @brief Leaves non-upgrade HTTP requests on the ordinary path. */
TEST(WebSocket, OrdinaryRequestsAreNotUpgrades) {
  for (const std::string& wire :
       {std::string("GET / HTTP/1.1\r\nHost: example.test\r\n\r\n"),
        std::string("GET / HTTP/1.1\r\nHost: example.test\r\n"
                    "Connection: keep-alive\r\n\r\n"),
        std::string("POST /submit HTTP/1.1\r\nHost: example.test\r\n"
                    "Content-Length: 0\r\n\r\n")}) {
    const auto result = ronfire::websocket::ValidateRequest(Parse(wire));
    EXPECT_EQ(result.kind, RequestKind::OrdinaryHttp) << wire;
    EXPECT_EQ(result.error, RequestError::None) << wire;
    EXPECT_FALSE(result.offer.has_value()) << wire;
  }
}

/** @brief Accepts the RFC sample and preserves offer order and extension text. */
TEST(WebSocket, AcceptsRfcHandshakeAndOffers) {
  const auto result = ronfire::websocket::ValidateRequest(Parse(Handshake(
      "Connection: keep-alive, Upgrade\r\n"
      "Sec-WebSocket-Protocol: chat, superchat\r\n"
      "Sec-WebSocket-Extensions: permessage-deflate; "
      "client_max_window_bits, foo; bar=\"a,b\"\r\n")));
  ASSERT_EQ(result.kind, RequestKind::WebSocketUpgrade);
  ASSERT_EQ(result.error, RequestError::None);
  ASSERT_TRUE(result.offer.has_value());
  EXPECT_EQ(result.offer->key, kRfcKey);
  EXPECT_EQ(result.offer->subprotocols,
            (std::vector<std::string>{"chat", "superchat"}));
  EXPECT_EQ(result.offer->extensions,
            "permessage-deflate; client_max_window_bits, foo; bar=\"a,b\"");
  EXPECT_EQ(result.offer->extension_names,
            (std::vector<std::string>{"permessage-deflate", "foo"}));
}

/** @brief Accepts case-insensitive upgrade tokens and a zero-length framing. */
TEST(WebSocket, AcceptsTokenCaseAndEmptyContentLength) {
  const auto result = ronfire::websocket::ValidateRequest(Parse(
      "GET /chat HTTP/1.1\r\nHost: example.test\r\n"
      "Upgrade: WebSocket\r\nConnection: keep-alive, Upgrade\r\n"
      "Sec-WebSocket-Key: " +
      std::string(kSecondKey) +
      "\r\nSec-WebSocket-Version: 13\r\nContent-Length: 0\r\n\r\n"));
  ASSERT_EQ(result.kind, RequestKind::WebSocketUpgrade);
  ASSERT_TRUE(result.offer.has_value());
  EXPECT_EQ(result.offer->key, kSecondKey);
}

/** @brief Rejects missing, repeated, or malformed protocol-critical fields. */
TEST(WebSocket, RejectsMalformedUpgradeFields) {
  const std::vector<std::pair<std::string, std::pair<RequestKind, RequestError>>>
      cases = {
          {"POST", {RequestKind::MalformedUpgrade,
                    RequestError::InvalidMethod}},
          {"HTTP/1.0", {RequestKind::MalformedUpgrade,
                        RequestError::InvalidHttpVersion}},
          {"missing-connection",
           {RequestKind::MalformedUpgrade, RequestError::IncompleteUpgrade}},
          {"missing-upgrade",
           {RequestKind::MalformedUpgrade, RequestError::IncompleteUpgrade}},
          {"only-key", {RequestKind::MalformedUpgrade,
                        RequestError::IncompleteUpgrade}},
          {"h2c", {RequestKind::UnsupportedUpgrade,
                   RequestError::UnsupportedUpgradeProtocol}},
          {"mixed-upgrade",
           {RequestKind::MalformedUpgrade, RequestError::InvalidUpgrade}},
          {"duplicate-upgrade",
           {RequestKind::MalformedUpgrade, RequestError::InvalidUpgrade}},
          {"missing-version", {RequestKind::MalformedUpgrade,
                               RequestError::MissingWebSocketVersion}},
          {"duplicate-version", {RequestKind::MalformedUpgrade,
                                 RequestError::DuplicateWebSocketVersion}},
          {"old-version", {RequestKind::UnsupportedUpgrade,
                          RequestError::UnsupportedWebSocketVersion}},
          {"bad-version", {RequestKind::MalformedUpgrade,
                           RequestError::InvalidWebSocketVersion}},
          {"missing-key", {RequestKind::MalformedUpgrade,
                           RequestError::MissingWebSocketKey}},
          {"duplicate-key", {RequestKind::MalformedUpgrade,
                             RequestError::DuplicateWebSocketKey}},
          {"short-key", {RequestKind::MalformedUpgrade,
                         RequestError::InvalidWebSocketKey}},
          {"long-key", {RequestKind::MalformedUpgrade,
                        RequestError::InvalidWebSocketKey}},
          {"noncanonical-key", {RequestKind::MalformedUpgrade,
                                RequestError::InvalidWebSocketKey}},
          {"urlsafe-key", {RequestKind::MalformedUpgrade,
                           RequestError::InvalidWebSocketKey}},
          {"bad-protocol", {RequestKind::MalformedUpgrade,
                            RequestError::InvalidSubprotocol}},
          {"bad-extension", {RequestKind::MalformedUpgrade,
                              RequestError::InvalidExtensions}},
      };

  const auto case_wire = [](const std::string& name) -> std::string {
    if (name == "POST") {
      return Request("POST", "HTTP/1.1",
                     "Upgrade: websocket\r\nConnection: Upgrade\r\n"
                     "Sec-WebSocket-Key: " +
                         std::string(kRfcKey) +
                         "\r\nSec-WebSocket-Version: 13\r\n");
    }
    if (name == "HTTP/1.0") {
      return Request("GET", "HTTP/1.0",
                     "Upgrade: websocket\r\nConnection: Upgrade\r\n"
                     "Sec-WebSocket-Key: " +
                         std::string(kRfcKey) +
                         "\r\nSec-WebSocket-Version: 13\r\n");
    }
    if (name == "missing-connection") {
      return Request("GET", "HTTP/1.1",
                     "Upgrade: websocket\r\nSec-WebSocket-Key: " +
                         std::string(kRfcKey) +
                         "\r\nSec-WebSocket-Version: 13\r\n");
    }
    if (name == "missing-upgrade") {
      return Request("GET", "HTTP/1.1",
                     "Connection: Upgrade\r\nSec-WebSocket-Key: " +
                         std::string(kRfcKey) +
                         "\r\nSec-WebSocket-Version: 13\r\n");
    }
    if (name == "only-key") {
      return Request("GET", "HTTP/1.1", "Sec-WebSocket-Key: " +
                                             std::string(kRfcKey) + "\r\n");
    }
    if (name == "h2c") {
      return Request("GET", "HTTP/1.1",
                     "Upgrade: h2c\r\nConnection: Upgrade\r\n"
                     "Sec-WebSocket-Version: 13\r\n");
    }
    if (name == "mixed-upgrade") {
      return Request("GET", "HTTP/1.1",
                     "Upgrade: websocket, h2c\r\nConnection: Upgrade\r\n"
                     "Sec-WebSocket-Key: " +
                         std::string(kRfcKey) +
                         "\r\nSec-WebSocket-Version: 13\r\n");
    }
    if (name == "duplicate-upgrade") {
      return Request("GET", "HTTP/1.1",
                     "Upgrade: websocket\r\nUpgrade: websocket\r\n"
                     "Connection: Upgrade\r\nSec-WebSocket-Key: " +
                         std::string(kRfcKey) +
                         "\r\nSec-WebSocket-Version: 13\r\n");
    }
    if (name == "missing-version") {
      return Request("GET", "HTTP/1.1",
                     "Upgrade: websocket\r\nConnection: Upgrade\r\n"
                     "Sec-WebSocket-Key: " +
                         std::string(kRfcKey) + "\r\n");
    }
    if (name == "duplicate-version") {
      return Request("GET", "HTTP/1.1",
                     "Upgrade: websocket\r\nConnection: Upgrade\r\n"
                     "Sec-WebSocket-Key: " +
                         std::string(kRfcKey) +
                         "\r\nSec-WebSocket-Version: 13\r\n"
                         "Sec-WebSocket-Version: 13\r\n");
    }
    if (name == "old-version") {
      return Request("GET", "HTTP/1.1",
                     "Upgrade: websocket\r\nConnection: Upgrade\r\n"
                     "Sec-WebSocket-Key: " +
                         std::string(kRfcKey) +
                         "\r\nSec-WebSocket-Version: 8\r\n");
    }
    if (name == "bad-version") {
      return Request("GET", "HTTP/1.1",
                     "Upgrade: websocket\r\nConnection: Upgrade\r\n"
                     "Sec-WebSocket-Key: " +
                         std::string(kRfcKey) +
                         "\r\nSec-WebSocket-Version: thirteen\r\n");
    }
    if (name == "missing-key") {
      return Request("GET", "HTTP/1.1",
                     "Upgrade: websocket\r\nConnection: Upgrade\r\n"
                     "Sec-WebSocket-Version: 13\r\n");
    }
    if (name == "duplicate-key") {
      return Request("GET", "HTTP/1.1",
                     "Upgrade: websocket\r\nConnection: Upgrade\r\n"
                     "Sec-WebSocket-Key: " +
                         std::string(kRfcKey) +
                         "\r\nSec-WebSocket-Key: " + std::string(kRfcKey) +
                         "\r\nSec-WebSocket-Version: 13\r\n");
    }
    if (name == "short-key") {
      return Request("GET", "HTTP/1.1",
                     "Upgrade: websocket\r\nConnection: Upgrade\r\n"
                     "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ\r\n"
                     "Sec-WebSocket-Version: 13\r\n");
    }
    if (name == "long-key") {
      return Request("GET", "HTTP/1.1",
                     "Upgrade: websocket\r\nConnection: Upgrade\r\n"
                     "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ===\r\n"
                     "Sec-WebSocket-Version: 13\r\n");
    }
    if (name == "noncanonical-key") {
      return Request("GET", "HTTP/1.1",
                     "Upgrade: websocket\r\nConnection: Upgrade\r\n"
                     "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZR==\r\n"
                     "Sec-WebSocket-Version: 13\r\n");
    }
    if (name == "urlsafe-key") {
      return Request("GET", "HTTP/1.1",
                     "Upgrade: websocket\r\nConnection: Upgrade\r\n"
                     "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ-_==\r\n"
                     "Sec-WebSocket-Version: 13\r\n");
    }
    if (name == "bad-protocol") {
      return Request("GET", "HTTP/1.1",
                     "Upgrade: websocket\r\nConnection: Upgrade\r\n"
                     "Sec-WebSocket-Key: " +
                         std::string(kRfcKey) +
                         "\r\nSec-WebSocket-Version: 13\r\n"
                         "Sec-WebSocket-Protocol: chat,,superchat\r\n");
    }
    if (name == "bad-extension") {
      return Request("GET", "HTTP/1.1",
                     "Upgrade: websocket\r\nConnection: Upgrade\r\n"
                     "Sec-WebSocket-Key: " +
                         std::string(kRfcKey) +
                         "\r\nSec-WebSocket-Version: 13\r\n"
                         "Sec-WebSocket-Extensions: permessage-deflate;\r\n");
    }
    return std::string();
  };

  for (const auto& [name, expected] : cases) {
    const auto result = ronfire::websocket::ValidateRequest(Parse(case_wire(name)));
    ExpectRequest(result, expected.first, expected.second);
  }
}

/** @brief Rejects declared or buffered request bodies on a handshake. */
TEST(WebSocket, RejectsRequestBody) {
  auto content_length = ronfire::websocket::ValidateRequest(Parse(Request(
      "GET", "HTTP/1.1",
      "Upgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: " +
          std::string(kRfcKey) +
          "\r\nSec-WebSocket-Version: 13\r\nContent-Length: 5\r\n")));
  ExpectRequest(content_length, RequestKind::MalformedUpgrade,
                RequestError::RequestBodyPresent);

  auto chunked = ronfire::websocket::ValidateRequest(Parse(Request(
      "GET", "HTTP/1.1",
      "Upgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: " +
          std::string(kRfcKey) +
          "\r\nSec-WebSocket-Version: 13\r\n"
          "Transfer-Encoding: chunked\r\n")));
  ExpectRequest(chunked, RequestKind::MalformedUpgrade,
                RequestError::RequestBodyPresent);

  HttpRequest buffered = Parse(Handshake());
  buffered.body = {'x'};
  const auto body = ronfire::websocket::ValidateRequest(buffered);
  ExpectRequest(body, RequestKind::MalformedUpgrade,
                RequestError::RequestBodyPresent);
}

/** @brief Rejects extension syntax that is unsafe to preserve opaquely. */
TEST(WebSocket, RejectsMalformedExtensionOffers) {
  for (const std::string& extensions :
       {std::string("permessage-deflate;"),
        std::string("permessage-deflate; x="),
        std::string("permessage-deflate, "),
        std::string("permessage-deflate; x=\"unterminated")}) {
    const auto result = ronfire::websocket::ValidateRequest(Parse(Handshake(
        "Sec-WebSocket-Extensions: " + extensions + "\r\n")));
    ExpectRequest(result, RequestKind::MalformedUpgrade,
                  RequestError::InvalidExtensions);
  }
}
