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
using ronfire::websocket::ResponseError;
using ronfire::websocket::ResponseKind;
using ronfire::websocket::ResponseValidation;
using ronfire::websocket::UpgradeOffer;

using Header = std::pair<std::string, std::string>;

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
 * @param result Validation result.
 */
void ExpectRequest(const RequestValidation& result, RequestKind kind,
                   RequestError error) {
  EXPECT_EQ(result.kind, kind);
  EXPECT_EQ(result.error, error);
  EXPECT_FALSE(result.offer.has_value());
}

/**
 * @param extra Additional handshake header lines.
 * @return A valid offer parsed from a handshake request.
 */
UpgradeOffer Offer(const std::string& extra = std::string()) {
  const auto result = ronfire::websocket::ValidateRequest(Parse(Handshake(extra)));
  EXPECT_EQ(result.kind, RequestKind::WebSocketUpgrade);
  EXPECT_TRUE(result.offer.has_value());
  return result.offer.has_value() ? *result.offer : UpgradeOffer{};
}

/**
 * @param accept Sec-WebSocket-Accept value.
 * @return Minimal valid 101 response headers.
 */
std::vector<Header> ResponseHeaders(const std::string& accept = kRfcAccept) {
  return {{"Upgrade", "websocket"},
          {"Connection", "Upgrade"},
          {"Sec-WebSocket-Accept", accept}};
}

/**
 * @param kind Expected classification.
 * @param error Expected diagnostic.
 * @param result Validation result.
 */
void ExpectResponse(const ResponseValidation& result, ResponseKind kind,
                    ResponseError error) {
  EXPECT_EQ(result.kind, kind);
  EXPECT_EQ(result.error, error);
  EXPECT_FALSE(result.accepted.has_value());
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
                     "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZ-==\r\n"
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

/** @brief Accepts a matching 101 and returns only offered selections. */
TEST(WebSocket, AcceptsBackend101AndPreservesSelections) {
  const auto offer = Offer(
      "Sec-WebSocket-Protocol: chat, superchat\r\n"
      "Sec-WebSocket-Extensions: permessage-deflate; "
      "client_max_window_bits, foo; bar=\"a,b\"\r\n");
  const std::vector<Header> headers = {
      {"Upgrade", "WebSocket"},
      {"Connection", "keep-alive, Upgrade"},
      {"Sec-WebSocket-Accept", kRfcAccept},
      {"Sec-WebSocket-Protocol", "superchat"},
      {"Sec-WebSocket-Extensions",
       "permessage-deflate; server_max_window_bits=10, foo; bar=\"c,d\""},
  };
  const auto result = ronfire::websocket::ValidateResponse(offer, 101, headers);
  ASSERT_EQ(result.kind, ResponseKind::Accepted);
  ASSERT_EQ(result.error, ResponseError::None);
  ASSERT_TRUE(result.accepted.has_value());
  EXPECT_EQ(result.accepted->accept, kRfcAccept);
  EXPECT_EQ(result.accepted->subprotocol,
            std::optional<std::string>("superchat"));
  EXPECT_EQ(result.accepted->extensions,
            std::optional<std::string>(
                "permessage-deflate; server_max_window_bits=10, "
                "foo; bar=\"c,d\""));

  // Extension-name matching is ASCII-case-insensitive; relay text is unchanged.
  auto cased = headers;
  cased.back().second = "PerMessage-Deflate";
  const auto cased_result =
      ronfire::websocket::ValidateResponse(offer, 101, cased);
  ASSERT_EQ(cased_result.kind, ResponseKind::Accepted);
  ASSERT_TRUE(cased_result.accepted.has_value());
  EXPECT_EQ(cased_result.accepted->extensions,
            std::optional<std::string>("PerMessage-Deflate"));

  // No optional selections are required.
  const auto minimal =
      ronfire::websocket::ValidateResponse(Offer(), 101, ResponseHeaders());
  ASSERT_EQ(minimal.kind, ResponseKind::Accepted);
  ASSERT_TRUE(minimal.accepted.has_value());
  EXPECT_FALSE(minimal.accepted->subprotocol.has_value());
  EXPECT_FALSE(minimal.accepted->extensions.has_value());
}

/** @brief Leaves non-101 responses on the ordinary response path. */
TEST(WebSocket, NonSwitchingStatusesRemainOrdinary) {
  for (int status : {200, 204, 400, 426}) {
    const auto result = ronfire::websocket::ValidateResponse(
        Offer(), status, {{"Content-Length", "0"}}, true);
    ExpectResponse(result, ResponseKind::NotSwitchingProtocols,
                   ResponseError::None);
  }
}

/** @brief Handles arbitrary key lengths without relying on stack storage. */
TEST(WebSocket, ComputeAcceptLongKey) {
  EXPECT_EQ(ronfire::websocket::ComputeAccept(std::string(200, 'k')),
            "HXr7Nbki1tHdEVpq+a7G7IV4VJU=");
}

/** @brief Trims optional whitespace and joins repeated extension offers. */
TEST(WebSocket, TrimsFieldsAndJoinsRepeatedHeaders) {
  const auto result = ronfire::websocket::ValidateRequest(Parse(
      "GET /chat HTTP/1.1\r\nHost: server.example.test\r\n"
      "Upgrade: \tWebSocket \r\n"
      "Connection:  keep-alive , Upgrade \r\n"
      "Sec-WebSocket-Key: \t" +
      std::string(kRfcKey) +
      " \r\nSec-WebSocket-Version:  13 \r\n"
      "Sec-WebSocket-Protocol: chat\r\n"
      "Sec-WebSocket-Protocol: superchat\r\n"
      "Sec-WebSocket-Extensions: permessage-deflate; x=1\r\n"
      "Sec-WebSocket-Extensions: foo; bar=\"a,b\"\r\n\r\n"));
  ASSERT_EQ(result.kind, RequestKind::WebSocketUpgrade);
  ASSERT_TRUE(result.offer.has_value());
  EXPECT_EQ(result.offer->key, kRfcKey);
  EXPECT_EQ(result.offer->subprotocols,
            (std::vector<std::string>{"chat", "superchat"}));
  EXPECT_EQ(result.offer->extensions,
            "permessage-deflate; x=1, foo; bar=\"a,b\"");
  EXPECT_EQ(result.offer->extension_names,
            (std::vector<std::string>{"permessage-deflate", "foo"}));
}

/** @brief Validates every repeated signaling field before classifying. */
TEST(WebSocket, RejectsMalformedRepeatedSignalingFields) {
  const auto bad_connection = ronfire::websocket::ValidateRequest(Parse(Request(
      "GET", "HTTP/1.1",
      "Upgrade: websocket\r\nConnection: Upgrade\r\n"
      "Connection: keep-alive, bad token\r\nSec-WebSocket-Key: " +
          std::string(kRfcKey) + "\r\nSec-WebSocket-Version: 13\r\n")));
  ExpectRequest(bad_connection, RequestKind::MalformedUpgrade,
                RequestError::IncompleteUpgrade);

  const auto bad_upgrade = ronfire::websocket::ValidateRequest(Parse(Request(
      "GET", "HTTP/1.1",
      "Upgrade: websocket\r\nUpgrade: bad token\r\n"
      "Connection: Upgrade\r\nSec-WebSocket-Key: " +
          std::string(kRfcKey) + "\r\nSec-WebSocket-Version: 13\r\n")));
  ExpectRequest(bad_upgrade, RequestKind::MalformedUpgrade,
                RequestError::IncompleteUpgrade);

  const auto loose_only = ronfire::websocket::ValidateRequest(Parse(Request(
      "GET", "HTTP/1.1", "Connection: upgrade;foo\r\n")));
  EXPECT_EQ(loose_only.kind, RequestKind::OrdinaryHttp);
  EXPECT_EQ(loose_only.error, RequestError::None);
}

/** @brief Rejects padding bytes anywhere except the canonical suffix. */
TEST(WebSocket, RejectsMisplacedNoncePadding) {
  const auto result = ronfire::websocket::ValidateRequest(Parse(Request(
      "GET", "HTTP/1.1",
      "Upgrade: websocket\r\nConnection: Upgrade\r\n"
      "Sec-WebSocket-Key: dGhlIHNhbX=SBub25jZQ==\r\n"
      "Sec-WebSocket-Version: 13\r\n")));
  ExpectRequest(result, RequestKind::MalformedUpgrade,
                RequestError::InvalidWebSocketKey);
}

/** @brief Trims response fields and validates single selected tokens. */
TEST(WebSocket, TrimsResponseFieldsAndValidatesSelection) {
  const auto offer = Offer(
      "Sec-WebSocket-Protocol: chat, superchat\r\n"
      "Sec-WebSocket-Extensions: permessage-deflate, foo\r\n");
  const std::vector<Header> headers = {
      {"Upgrade", " \twebsocket "},
      {"Connection", " keep-alive , Upgrade "},
      {"Sec-WebSocket-Accept", std::string("  ") + kRfcAccept + " \t"},
      {"Sec-WebSocket-Protocol", "  chat  "},
      {"Sec-WebSocket-Extensions", "PerMessage-Deflate; x=1"},
      {"Sec-WebSocket-Extensions", "foo"},
  };
  const auto accepted =
      ronfire::websocket::ValidateResponse(offer, 101, headers);
  ASSERT_EQ(accepted.kind, ResponseKind::Accepted);
  ASSERT_TRUE(accepted.accepted.has_value());
  EXPECT_EQ(accepted.accepted->accept, kRfcAccept);
  EXPECT_EQ(accepted.accepted->subprotocol,
            std::optional<std::string>("chat"));
  EXPECT_EQ(accepted.accepted->extensions,
            std::optional<std::string>("PerMessage-Deflate; x=1, foo"));

  auto trailing_comma = ResponseHeaders();
  trailing_comma.push_back({"Sec-WebSocket-Protocol", "chat,"});
  ExpectResponse(
      ronfire::websocket::ValidateResponse(offer, 101, trailing_comma),
      ResponseKind::Malformed, ResponseError::InvalidSubprotocol);

  auto inner_space = ResponseHeaders();
  inner_space.push_back({"Sec-WebSocket-Protocol", "chat superchat"});
  ExpectResponse(
      ronfire::websocket::ValidateResponse(offer, 101, inner_space),
      ResponseKind::Malformed, ResponseError::InvalidSubprotocol);
}

/** @brief Rejects malformed or unoffered fields on an upstream 101. */
TEST(WebSocket, RejectsMalformedBackend101) {
  const auto offer = Offer(
      "Sec-WebSocket-Protocol: chat\r\n"
      "Sec-WebSocket-Extensions: permessage-deflate\r\n");

  ExpectResponse(
      ronfire::websocket::ValidateResponse(offer, 101, ResponseHeaders(), true),
      ResponseKind::Malformed, ResponseError::BodyPresent);

  auto missing_accept = ResponseHeaders();
  missing_accept.pop_back();
  ExpectResponse(ronfire::websocket::ValidateResponse(offer, 101, missing_accept),
                 ResponseKind::Malformed, ResponseError::MissingAccept);

  auto duplicate_accept = ResponseHeaders();
  duplicate_accept.push_back({"Sec-WebSocket-Accept", kRfcAccept});
  ExpectResponse(
      ronfire::websocket::ValidateResponse(offer, 101, duplicate_accept),
      ResponseKind::Malformed, ResponseError::DuplicateAccept);

  auto wrong_accept = ResponseHeaders("AAAAAAAAAAAAAAAAAAAAAAAAAAA=");
  ExpectResponse(ronfire::websocket::ValidateResponse(offer, 101, wrong_accept),
                 ResponseKind::Malformed, ResponseError::InvalidAccept);

  ExpectResponse(ronfire::websocket::ValidateResponse(
                     offer, 101,
                     {{"Upgrade", "websocket"},
                      {"Sec-WebSocket-Accept", kRfcAccept}}),
                 ResponseKind::Malformed, ResponseError::IncompleteUpgrade);

  ExpectResponse(ronfire::websocket::ValidateResponse(
                     offer, 101,
                     {{"Connection", "Upgrade"},
                      {"Sec-WebSocket-Accept", kRfcAccept}}),
                 ResponseKind::Malformed, ResponseError::IncompleteUpgrade);

  ExpectResponse(ronfire::websocket::ValidateResponse(
                     offer, 101,
                     {{"Upgrade", "h2c"},
                      {"Connection", "Upgrade"},
                      {"Sec-WebSocket-Accept", kRfcAccept}}),
                 ResponseKind::Unsupported,
                 ResponseError::UnsupportedUpgradeProtocol);

  ExpectResponse(ronfire::websocket::ValidateResponse(
                     offer, 101,
                     {{"Upgrade", "websocket, h2c"},
                      {"Connection", "Upgrade"},
                      {"Sec-WebSocket-Accept", kRfcAccept}}),
                 ResponseKind::Malformed, ResponseError::InvalidUpgrade);

  auto duplicate_protocol = ResponseHeaders();
  duplicate_protocol.push_back({"Sec-WebSocket-Protocol", "chat"});
  duplicate_protocol.push_back({"Sec-WebSocket-Protocol", "chat"});
  ExpectResponse(
      ronfire::websocket::ValidateResponse(offer, 101, duplicate_protocol),
      ResponseKind::Malformed, ResponseError::DuplicateSubprotocol);

  auto list_protocol = ResponseHeaders();
  list_protocol.push_back({"Sec-WebSocket-Protocol", "chat, superchat"});
  ExpectResponse(ronfire::websocket::ValidateResponse(offer, 101, list_protocol),
                 ResponseKind::Malformed, ResponseError::InvalidSubprotocol);

  auto unoffered_protocol = ResponseHeaders();
  unoffered_protocol.push_back({"Sec-WebSocket-Protocol", "superchat"});
  ExpectResponse(
      ronfire::websocket::ValidateResponse(offer, 101, unoffered_protocol),
      ResponseKind::Unsupported, ResponseError::SubprotocolNotOffered);

  auto case_mismatch = ResponseHeaders();
  case_mismatch.push_back({"Sec-WebSocket-Protocol", "Chat"});
  ExpectResponse(
      ronfire::websocket::ValidateResponse(offer, 101, case_mismatch),
      ResponseKind::Unsupported, ResponseError::SubprotocolNotOffered);

  auto invalid_extensions = ResponseHeaders();
  invalid_extensions.push_back(
      {"Sec-WebSocket-Extensions", "permessage-deflate;"});
  ExpectResponse(
      ronfire::websocket::ValidateResponse(offer, 101, invalid_extensions),
      ResponseKind::Malformed, ResponseError::InvalidExtensions);

  auto unoffered_extensions = ResponseHeaders();
  unoffered_extensions.push_back({"Sec-WebSocket-Extensions", "foo"});
  ExpectResponse(
      ronfire::websocket::ValidateResponse(offer, 101, unoffered_extensions),
      ResponseKind::Unsupported, ResponseError::ExtensionNotOffered);

  auto no_offer = ResponseHeaders();
  no_offer.push_back({"Sec-WebSocket-Protocol", "chat"});
  ExpectResponse(
      ronfire::websocket::ValidateResponse(Offer(), 101, no_offer),
      ResponseKind::Unsupported, ResponseError::SubprotocolNotOffered);

  auto no_extension_offer = ResponseHeaders();
  no_extension_offer.push_back(
      {"Sec-WebSocket-Extensions", "permessage-deflate"});
  ExpectResponse(ronfire::websocket::ValidateResponse(Offer(), 101,
                                                       no_extension_offer),
                 ResponseKind::Unsupported,
                 ResponseError::ExtensionNotOffered);
}
