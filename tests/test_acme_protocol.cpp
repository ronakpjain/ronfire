/** @file test_acme_protocol.cpp @brief Mocked RFC 8555 client workflow tests. */

#include <gtest/gtest.h>
#include <openssl/bn.h>
#include <openssl/ecdsa.h>
#include <openssl/evp.h>

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <map>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "acme/client.h"
#include "acme/crypto.h"
#include "acme/json.h"
#include "acme/transport.h"
#include "runtime/loop.h"

namespace {

using ronfire::acme::base64url_decode;
using ronfire::acme::base64url_encode;
using ronfire::acme::Client;
using ronfire::acme::ClientOptions;
using ronfire::acme::Error;
using ronfire::acme::Es256Key;
using ronfire::acme::Http01Publisher;
using ronfire::acme::HttpRequest;
using ronfire::acme::HttpResponse;
using ronfire::acme::HttpTransport;
using ronfire::acme::JsonValue;
using ronfire::acme::make_csr_der;
using ronfire::acme::NewAccountRequest;
using ronfire::acme::parse_json;
using ronfire::acme::TransportError;
using ronfire::runtime::block_on;
using ronfire::runtime::Expected;
using ronfire::runtime::Task;

constexpr char kBase[] = "https://acme.example.test";
const std::string kDirectoryUrl = std::string(kBase) + "/directory";
const std::string kNewNonceUrl = std::string(kBase) + "/new-nonce";
const std::string kNewAccountUrl = std::string(kBase) + "/new-account";
const std::string kNewOrderUrl = std::string(kBase) + "/new-order";
const std::string kAccountUrl = std::string(kBase) + "/account/1";
const std::string kOrderUrl = std::string(kBase) + "/order/1";
const std::string kAuthzUrl = std::string(kBase) + "/authz/1";
const std::string kChallengeUrl = std::string(kBase) + "/challenge/1";
const std::string kFinalizeUrl = std::string(kBase) + "/finalize/1";
const std::string kCertificateUrl = std::string(kBase) + "/certificate/1";
constexpr char kToken[] = "token-1";
constexpr char kPemChain[] =
    "-----BEGIN CERTIFICATE-----\nMIIBexample\n-----END CERTIFICATE-----\n";

using Bytes = std::vector<std::uint8_t>;

/** @brief One scripted transport outcome. */
struct FakeReply {
  HttpResponse response; ///< Response when error is absent.
  std::optional<TransportError> error; ///< Failure when set.
};

/** @return A successful scripted response. */
FakeReply Reply(HttpResponse response) {
  FakeReply reply;
  reply.response = std::move(response);
  return reply;
}

/** @return A failed scripted transport call. */
FakeReply Failure(TransportError::Kind kind, std::string detail) {
  FakeReply reply;
  reply.error = TransportError{kind, std::move(detail)};
  return reply;
}

/** @brief HTTP response builder with case-preserved headers. */
HttpResponse Response(
    int status, std::string body, std::string content_type,
    std::vector<std::pair<std::string, std::string>> headers = {}) {
  HttpResponse response;
  response.status = status;
  response.body = std::move(body);
  if (!content_type.empty()) {
    response.headers.emplace_back("Content-Type", std::move(content_type));
  }
  for (auto& header : headers) {
    response.headers.push_back(std::move(header));
  }
  return response;
}

/** @brief Deterministic transport that records every request. */
class FakeTransport final : public HttpTransport {
 public:
  std::deque<FakeReply> replies; ///< Scripted outcomes in call order.
  std::vector<HttpRequest> calls; ///< Requests observed by the fake.

  Task<Expected<HttpResponse, TransportError>> send(
      HttpRequest request) override {
    using Result = Expected<HttpResponse, TransportError>;
    if (request.url == kCertificateUrl && request.method != "POST") {
      co_return Result::fail(TransportError{
          TransportError::Kind::Protocol,
          "certificate resource requires signed POST-as-GET"});
    }
    calls.push_back(std::move(request));
    if (replies.empty()) {
      co_return Result::fail(
          TransportError{TransportError::Kind::Protocol, "unexpected request"});
    }
    FakeReply reply = std::move(replies.front());
    replies.pop_front();
    if (reply.error.has_value()) {
      co_return Result::fail(*reply.error);
    }
    co_return Result::ok(std::move(reply.response));
  }
};

/** @brief Publication fake that records and validates key authorizations. */
class Publisher final : public Http01Publisher {
 public:
  std::map<std::string, std::string> tokens; ///< Currently published values.
  std::vector<std::string> events; ///< Publish/revoke order.
  std::string last_key_authorization; ///< Most recent published body.
  bool reject = false; ///< Whether publish() should fail.

  Expected<bool, std::string> publish(
      std::string_view token, std::string_view key_authorization) override {
    events.push_back("publish:" + std::string(token));
    last_key_authorization = std::string(key_authorization);
    if (reject) {
      return Expected<bool, std::string>::fail("policy rejected the token");
    }
    tokens[std::string(token)] = std::string(key_authorization);
    return Expected<bool, std::string>::ok(true);
  }

  void revoke(std::string_view token) noexcept override {
    events.push_back("revoke:" + std::string(token));
    tokens.erase(std::string(token));
  }
};

const std::string& DirectoryBody() {
  static const std::string body =
      "{\"newNonce\":\"" + kNewNonceUrl + "\",\"newAccount\":\"" +
      kNewAccountUrl + "\",\"newOrder\":\"" + kNewOrderUrl +
      "\",\"meta\":{\"termsOfService\":\"https://acme.example.test/terms\"}}";
  return body;
}

std::string AccountBody() { return R"({"status":"valid"})"; }

std::string OrderBody(std::string_view status,
                      std::string_view certificate = {}) {
  std::string body = "{\"status\":\"" + std::string(status) +
                     "\",\"authorizations\":[\"" + kAuthzUrl +
                     "\"],\"finalize\":\"" + kFinalizeUrl + "\"";
  if (!certificate.empty()) {
    body += ",\"certificate\":\"" + std::string(certificate) + "\"";
  }
  body += "}";
  return body;
}

std::string AuthorizationBody(std::string_view status,
                              std::string_view challenge_status) {
  return "{\"status\":\"" + std::string(status) +
         "\",\"identifier\":{\"type\":\"dns\",\"value\":\"example.test\"},"
         "\"challenges\":[{\"type\":\"http-01\",\"url\":\"" +
         kChallengeUrl + "\",\"token\":\"" + kToken + "\",\"status\":\"" +
         std::string(challenge_status) + "\"}]}";
}

std::string ChallengeBody() {
  return "{\"type\":\"http-01\",\"url\":\"" + kChallengeUrl +
         "\",\"token\":\"" + kToken + "\",\"status\":\"processing\"}";
}

/** @return Decoded base64url, or @c nullopt for malformed text. */
std::optional<Bytes> Decode(std::string_view text) {
  auto decoded = base64url_decode(text);
  if (!decoded.has_value()) {
    return std::nullopt;
  }
  return std::move(decoded).value();
}

/** @return A string member, or @c nullopt when absent or not a string. */
std::optional<std::string> StringMember(const JsonValue& value,
                                        std::string_view key) {
  const JsonValue* member = value.member(key);
  if (member == nullptr || !member->is_string()) {
    return std::nullopt;
  }
  return std::string(member->string().value());
}

/** @brief Decoded flattened JWS fields used by tests. */
struct JwsView {
  std::string protected_b64; ///< Encoded protected header.
  std::string payload_b64;   ///< Encoded payload.
  std::string signature_b64; ///< Encoded raw signature.
  std::string payload;       ///< Decoded payload bytes.
  JsonValue header;          ///< Parsed protected header.
};

/** @return Parsed JWS fields, or @c nullopt when the body is malformed. */
std::optional<JwsView> ParseJws(std::string_view body) {
  auto document = parse_json(body);
  if (!document.has_value() || !document.value().is_object()) {
    return std::nullopt;
  }
  auto protected_b64 = StringMember(document.value(), "protected");
  auto payload_b64 = StringMember(document.value(), "payload");
  auto signature_b64 = StringMember(document.value(), "signature");
  if (!protected_b64.has_value() || !payload_b64.has_value() ||
      !signature_b64.has_value()) {
    return std::nullopt;
  }
  auto protected_bytes = Decode(*protected_b64);
  auto payload_bytes = Decode(*payload_b64);
  if (!protected_bytes.has_value() || !payload_bytes.has_value()) {
    return std::nullopt;
  }
  auto header = parse_json(std::string_view(
      reinterpret_cast<const char*>(protected_bytes->data()),
      protected_bytes->size()));
  if (!header.has_value() || !header.value().is_object()) {
    return std::nullopt;
  }
  JwsView view;
  view.protected_b64 = std::move(*protected_b64);
  view.payload_b64 = std::move(*payload_b64);
  view.signature_b64 = std::move(*signature_b64);
  if (!payload_bytes->empty()) {
    view.payload.assign(reinterpret_cast<const char*>(payload_bytes->data()),
                        payload_bytes->size());
  }
  view.header = std::move(header).value();
  return view;
}

/** @brief Verifies a raw ES256 signature with OpenSSL. */
bool VerifyRaw(const Es256Key& key, std::string_view input,
               std::string_view signature_b64) {
  const auto raw = Decode(signature_b64);
  if (!raw.has_value() || raw->size() != 64) {
    return false;
  }
  std::unique_ptr<ECDSA_SIG, decltype(&ECDSA_SIG_free)> signature(
      ECDSA_SIG_new(), &ECDSA_SIG_free);
  if (!signature) {
    return false;
  }
  BIGNUM* r = BN_bin2bn(raw->data(), 32, nullptr);
  BIGNUM* s = BN_bin2bn(raw->data() + 32, 32, nullptr);
  if (r == nullptr || s == nullptr) {
    BN_free(r);
    BN_free(s);
    return false;
  }
  if (ECDSA_SIG_set0(signature.get(), r, s) != 1) {
    BN_free(r);
    BN_free(s);
    return false;
  }
  const int der_length = i2d_ECDSA_SIG(signature.get(), nullptr);
  if (der_length <= 0) {
    return false;
  }
  std::vector<unsigned char> der(static_cast<std::size_t>(der_length));
  unsigned char* cursor = der.data();
  if (i2d_ECDSA_SIG(signature.get(), &cursor) != der_length) {
    return false;
  }
  std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)> context(
      EVP_MD_CTX_new(), &EVP_MD_CTX_free);
  if (!context) {
    return false;
  }
  if (EVP_DigestVerifyInit(context.get(), nullptr, EVP_sha256(), nullptr,
                           const_cast<EVP_PKEY*>(key.native_handle())) != 1) {
    return false;
  }
  return EVP_DigestVerify(
             context.get(), der.data(), der.size(),
             reinterpret_cast<const unsigned char*>(input.data()),
             input.size()) == 1;
}

/** @return Whether a request carries an exact header value. */
bool HasHeader(const HttpRequest& request, std::string_view name,
               std::string_view value) {
  for (const auto& [key, header_value] : request.headers) {
    if (key == name && header_value == value) {
      return true;
    }
  }
  return false;
}

/** @brief Asserts that a recorded request is a valid ES256 JWS POST. */
void ExpectJws(const HttpRequest& request, const Es256Key& key) {
  EXPECT_EQ(request.method, "POST");
  EXPECT_TRUE(HasHeader(request, "Content-Type", "application/jose+json"));
  auto view = ParseJws(request.body);
  ASSERT_TRUE(view.has_value());
  EXPECT_EQ(StringMember(view->header, "alg"), "ES256");
  const std::string input = view->protected_b64 + "." + view->payload_b64;
  EXPECT_TRUE(VerifyRaw(key, input, view->signature_b64));
}

/** @brief Checks protected-header identity fields for one request. */
void ExpectHeader(const HttpRequest& request, std::string_view nonce,
                  bool use_jwk, std::string_view kid = {}) {
  auto view = ParseJws(request.body);
  ASSERT_TRUE(view.has_value());
  EXPECT_EQ(StringMember(view->header, "nonce"), nonce);
  EXPECT_EQ(StringMember(view->header, "url"), request.url);
  if (use_jwk) {
    EXPECT_TRUE(view->header.member("jwk") != nullptr);
    EXPECT_TRUE(view->header.member("kid") == nullptr);
  } else {
    EXPECT_EQ(StringMember(view->header, "kid"), kid);
    EXPECT_TRUE(view->header.member("jwk") == nullptr);
  }
}

/** @return Parsed payload object, or @c nullopt when it is not an object. */
std::optional<JsonValue> PayloadObject(const HttpRequest& request) {
  auto view = ParseJws(request.body);
  if (!view.has_value()) {
    return std::nullopt;
  }
  auto payload = parse_json(view->payload);
  if (!payload.has_value() || !payload.value().is_object()) {
    return std::nullopt;
  }
  return std::move(payload).value();
}

/** @brief Queues a directory, nonce, and successful account response. */
void QueueAccount(ClientOptions& options, FakeTransport& transport) {
  options.poll_interval = std::chrono::milliseconds(0);
  transport.replies.push_back(Reply(Response(200, DirectoryBody(),
                                             "application/json",
                                             {{"Replay-Nonce", "n0"}})));
  transport.replies.push_back(
      Reply(Response(200, "", "", {{"Replay-Nonce", "n1"}})));
  transport.replies.push_back(Reply(Response(
      201, AccountBody(), "application/json",
      {{"Location", kAccountUrl}, {"Replay-Nonce", "n2"}})));
}

}  // namespace

TEST(AcmeJson, ParsesNestedValuesAndUnicode) {
  const std::string text =
      R"({"a":[1,-2.5e+3,true,false,null],"b":"x\u00e9\ud83d\ude00\n","c":{}})";
  auto parsed = parse_json(text);
  ASSERT_TRUE(parsed.has_value()) << parsed.error();
  ASSERT_TRUE(parsed.value().is_object());
  const JsonValue* array = parsed.value().member("a");
  ASSERT_TRUE(array != nullptr);
  ASSERT_EQ(array->size(), 5U);
  EXPECT_EQ(array->element(0)->number(), "1");
  EXPECT_EQ(array->element(1)->number(), "-2.5e+3");
  EXPECT_TRUE(array->element(2)->boolean().value());
  EXPECT_FALSE(array->element(3)->boolean().value());
  EXPECT_TRUE(array->element(4)->is_null());
  EXPECT_EQ(parsed.value().member("b")->string(), "xé😀\n");
}

TEST(AcmeJson, RejectsMalformedAndUnboundedInput) {
  EXPECT_FALSE(parse_json("{\"a\":1,\"a\":2}").has_value());
  EXPECT_FALSE(parse_json("{} trailing").has_value());
  EXPECT_FALSE(parse_json("{\"a\":01}").has_value());
  EXPECT_FALSE(parse_json("{\"a\":\"\\q\"}").has_value());
  EXPECT_FALSE(parse_json("{\"a\":\"unterminated}").has_value());
  EXPECT_FALSE(parse_json("[[[0]]]",
                          ronfire::acme::JsonLimits{1024, 2, 100})
                   .has_value());
  EXPECT_FALSE(parse_json(std::string(16, ' '),
                          ronfire::acme::JsonLimits{8, 4, 10})
                   .has_value());
}

TEST(AcmeHttp01, ComputesAndValidatesKeyAuthorization) {
  auto generated = Es256Key::generate();
  ASSERT_TRUE(generated.has_value()) << generated.error();
  auto jwk = generated.value().public_jwk();
  ASSERT_TRUE(jwk.has_value());
  auto thumbprint = jwk.value().thumbprint();
  ASSERT_TRUE(thumbprint.has_value());
  auto authorization =
      ronfire::acme::http01_key_authorization(generated.value(), kToken);
  ASSERT_TRUE(authorization.has_value()) << authorization.error();
  EXPECT_EQ(authorization.value(), std::string(kToken) + "." + thumbprint.value());
  EXPECT_FALSE(ronfire::acme::http01_key_authorization(generated.value(), "")
                   .has_value());
  EXPECT_FALSE(
      ronfire::acme::http01_key_authorization(generated.value(), "../escape")
          .has_value());
  EXPECT_FALSE(ronfire::acme::http01_key_authorization(
                   generated.value(), std::string(1025, 'a'))
                   .has_value());
}

TEST(AcmeProtocol, FullHttp01Workflow) {
  auto generated = Es256Key::generate();
  ASSERT_TRUE(generated.has_value()) << generated.error();
  const Es256Key& key = generated.value();
  FakeTransport transport;
  Publisher publisher;
  ClientOptions options;
  options.poll_interval = std::chrono::milliseconds(0);
  options.max_poll_attempts = 4;
  options.max_bad_nonce_retries = 1;
  Client client(options, key, transport, &publisher);

  transport.replies.push_back(Reply(Response(200, DirectoryBody(),
                                             "application/json")));
  transport.replies.push_back(
      Reply(Response(200, "", "", {{"Replay-Nonce", "n1"}})));
  transport.replies.push_back(Reply(Response(
      201, AccountBody(), "application/json",
      {{"Location", kAccountUrl}, {"Replay-Nonce", "n2"}})));
  transport.replies.push_back(Reply(Response(
      201, OrderBody("pending"), "application/json",
      {{"Location", kOrderUrl}, {"Replay-Nonce", "n3"}})));
  transport.replies.push_back(Reply(Response(
      200, AuthorizationBody("pending", "pending"), "application/json",
      {{"Replay-Nonce", "n4"}})));
  transport.replies.push_back(Reply(Response(
      200, ChallengeBody(), "application/json", {{"Replay-Nonce", "n5"}})));
  transport.replies.push_back(Reply(Response(
      200, AuthorizationBody("pending", "pending"), "application/json",
      {{"Replay-Nonce", "n6"}})));
  transport.replies.push_back(Reply(Response(
      200, AuthorizationBody("valid", "valid"), "application/json",
      {{"Replay-Nonce", "n7"}})));
  transport.replies.push_back(Reply(Response(
      200, OrderBody("processing"), "application/json",
      {{"Replay-Nonce", "n8"}})));
  transport.replies.push_back(Reply(Response(
      200, OrderBody("processing"), "application/json",
      {{"Replay-Nonce", "n9"}})));
  transport.replies.push_back(Reply(Response(
      200, OrderBody("valid", kCertificateUrl), "application/json",
      {{"Replay-Nonce", "n10"}})));
  transport.replies.push_back(Reply(Response(
      200, kPemChain, "application/pem-certificate-chain",
      {{"Replay-Nonce", "n11"}})));

  auto directory = block_on(client.discover(kDirectoryUrl));
  ASSERT_TRUE(directory.has_value()) << directory.error().message();
  EXPECT_EQ(directory.value().new_order, kNewOrderUrl);
  auto account = block_on(client.new_account(
      NewAccountRequest{true, {"mailto:admin@example.test"}, false}));
  ASSERT_TRUE(account.has_value()) << account.error().message();
  EXPECT_EQ(account.value().url, kAccountUrl);
  auto order = block_on(client.new_order({"example.test"}));
  ASSERT_TRUE(order.has_value()) << order.error().message();
  EXPECT_EQ(order.value().url, kOrderUrl);
  ASSERT_EQ(order.value().authorizations.size(), 1U);
  auto authorization =
      block_on(client.authorize_http01(order.value().authorizations.front()));
  ASSERT_TRUE(authorization.has_value()) << authorization.error().message();
  EXPECT_EQ(authorization.value().status, "valid");
  auto csr = make_csr_der(key, {"example.test"});
  ASSERT_TRUE(csr.has_value()) << csr.error();
  auto finalized = block_on(client.finalize(order.value(), csr.value()));
  ASSERT_TRUE(finalized.has_value()) << finalized.error().message();
  auto valid = block_on(client.wait_order(order.value().url));
  ASSERT_TRUE(valid.has_value()) << valid.error().message();
  EXPECT_EQ(valid.value().status, "valid");
  auto chain = block_on(client.certificate(valid.value().certificate));
  ASSERT_TRUE(chain.has_value()) << chain.error().message();
  EXPECT_EQ(chain.value(), kPemChain);

  ASSERT_EQ(transport.calls.size(), 12U);
  EXPECT_EQ(transport.calls[0].method, "GET");
  EXPECT_EQ(transport.calls[0].url, kDirectoryUrl);
  EXPECT_TRUE(HasHeader(transport.calls[0], "Accept", "application/json"));
  EXPECT_EQ(transport.calls[1].method, "HEAD");
  EXPECT_EQ(transport.calls[1].url, kNewNonceUrl);
  for (std::size_t index = 2; index <= 11; ++index) {
    ExpectJws(transport.calls[index], key);
  }
  EXPECT_TRUE(HasHeader(transport.calls[11], "Accept",
                        "application/pem-certificate-chain"));
  EXPECT_EQ(transport.calls[11].method, "POST");
  EXPECT_EQ(transport.calls[11].url, kCertificateUrl);

  ExpectHeader(transport.calls[2], "n1", true);
  ExpectHeader(transport.calls[3], "n2", false, kAccountUrl);
  ExpectHeader(transport.calls[4], "n3", false, kAccountUrl);
  ExpectHeader(transport.calls[5], "n4", false, kAccountUrl);
  ExpectHeader(transport.calls[6], "n5", false, kAccountUrl);
  ExpectHeader(transport.calls[7], "n6", false, kAccountUrl);
  ExpectHeader(transport.calls[8], "n7", false, kAccountUrl);
  ExpectHeader(transport.calls[9], "n8", false, kAccountUrl);
  ExpectHeader(transport.calls[10], "n9", false, kAccountUrl);
  ExpectHeader(transport.calls[11], "n10", false, kAccountUrl);

  auto account_payload = PayloadObject(transport.calls[2]);
  ASSERT_TRUE(account_payload.has_value());
  EXPECT_TRUE(account_payload->member("termsOfServiceAgreed")
                  ->boolean()
                  .value());
  auto order_payload = PayloadObject(transport.calls[3]);
  ASSERT_TRUE(order_payload.has_value());
  const JsonValue* identifiers = order_payload->member("identifiers");
  ASSERT_TRUE(identifiers != nullptr);
  ASSERT_EQ(identifiers->size(), 1U);
  EXPECT_EQ(StringMember(*identifiers->element(0), "type"), "dns");
  EXPECT_EQ(StringMember(*identifiers->element(0), "value"), "example.test");

  auto challenge_view = ParseJws(transport.calls[5].body);
  ASSERT_TRUE(challenge_view.has_value());
  EXPECT_EQ(challenge_view->payload, "{}");
  auto finalize_payload = PayloadObject(transport.calls[8]);
  ASSERT_TRUE(finalize_payload.has_value());
  EXPECT_EQ(StringMember(*finalize_payload, "csr"),
            base64url_encode(csr.value()));
  for (std::size_t index : {4U, 6U, 7U, 9U, 10U, 11U}) {
    auto view = ParseJws(transport.calls[index].body);
    ASSERT_TRUE(view.has_value());
    EXPECT_TRUE(view->payload.empty());
  }

  EXPECT_EQ(publisher.events,
            (std::vector<std::string>{"publish:token-1", "revoke:token-1"}));
  EXPECT_TRUE(publisher.tokens.empty());
  auto expected_key_authorization =
      ronfire::acme::http01_key_authorization(key, kToken);
  ASSERT_TRUE(expected_key_authorization.has_value());
  EXPECT_EQ(publisher.last_key_authorization,
            expected_key_authorization.value());
}

TEST(AcmeProtocol, RetriesBadNonceUsingResponseNonce) {
  auto generated = Es256Key::generate();
  ASSERT_TRUE(generated.has_value()) << generated.error();
  FakeTransport transport;
  ClientOptions options;
  options.poll_interval = std::chrono::milliseconds(0);
  options.max_bad_nonce_retries = 1;
  Client client(options, generated.value(), transport);

  transport.replies.push_back(Reply(Response(200, DirectoryBody(),
                                             "application/json")));
  transport.replies.push_back(
      Reply(Response(200, "", "", {{"Replay-Nonce", "n1"}})));
  transport.replies.push_back(Reply(Response(
      400,
      R"({"type":"urn:ietf:params:acme:error:badNonce","detail":"stale"})",
      "application/problem+json", {{"Replay-Nonce", "n2"}})));
  transport.replies.push_back(Reply(Response(
      201, AccountBody(), "application/json",
      {{"Location", kAccountUrl}, {"Replay-Nonce", "n3"}})));

  ASSERT_TRUE(block_on(client.discover(kDirectoryUrl)).has_value());
  auto account = block_on(client.new_account(NewAccountRequest{true, {}, false}));
  ASSERT_TRUE(account.has_value()) << account.error().message();
  ASSERT_EQ(transport.calls.size(), 4U);
  EXPECT_EQ(transport.calls[1].method, "HEAD");
  ASSERT_EQ(transport.calls[2].method, "POST");
  ASSERT_EQ(transport.calls[3].method, "POST");
  auto first = ParseJws(transport.calls[2].body);
  auto second = ParseJws(transport.calls[3].body);
  ASSERT_TRUE(first.has_value());
  ASSERT_TRUE(second.has_value());
  EXPECT_EQ(StringMember(first->header, "nonce"), "n1");
  EXPECT_EQ(StringMember(second->header, "nonce"), "n2");
}

TEST(AcmeProtocol, EscapesAccountPayloadStrings) {
  auto generated = Es256Key::generate();
  ASSERT_TRUE(generated.has_value()) << generated.error();
  FakeTransport transport;
  transport.replies.push_back(Reply(Response(200, DirectoryBody(),
                                             "application/json")));
  transport.replies.push_back(
      Reply(Response(200, "", "", {{"Replay-Nonce", "n1"}})));
  transport.replies.push_back(Reply(Response(
      201, AccountBody(), "application/json",
      {{"Location", kAccountUrl}, {"Replay-Nonce", "n2"}})));
  Client client(ClientOptions{}, generated.value(), transport);
  const std::string contact = "mailto:user\"quote\\slash\nline@example.test";
  ASSERT_TRUE(block_on(client.discover(kDirectoryUrl)).has_value());
  auto account = block_on(
      client.new_account(NewAccountRequest{true, {contact}, false}));
  ASSERT_TRUE(account.has_value()) << account.error().message();
  ASSERT_EQ(transport.calls.size(), 3U);
  auto payload = PayloadObject(transport.calls[2]);
  ASSERT_TRUE(payload.has_value());
  const JsonValue* contacts = payload->member("contact");
  ASSERT_TRUE(contacts != nullptr);
  ASSERT_EQ(contacts->size(), 1U);
  EXPECT_EQ(contacts->element(0)->string(), contact);
}

TEST(AcmeProtocol, ExhaustsBadNonceRetries) {
  auto generated = Es256Key::generate();
  ASSERT_TRUE(generated.has_value()) << generated.error();
  FakeTransport transport;
  ClientOptions options;
  options.poll_interval = std::chrono::milliseconds(0);
  options.max_bad_nonce_retries = 1;
  Client client(options, generated.value(), transport);

  transport.replies.push_back(Reply(Response(200, DirectoryBody(),
                                             "application/json")));
  transport.replies.push_back(
      Reply(Response(200, "", "", {{"Replay-Nonce", "n1"}})));
  for (int attempt = 0; attempt < 2; ++attempt) {
    transport.replies.push_back(Reply(Response(
        400,
        R"({"type":"urn:ietf:params:acme:error:badNonce"})",
        "application/problem+json",
        {{"Replay-Nonce", attempt == 0 ? "n2" : "n3"}})));
  }

  ASSERT_TRUE(block_on(client.discover(kDirectoryUrl)).has_value());
  auto account = block_on(client.new_account(NewAccountRequest{true, {}, false}));
  ASSERT_FALSE(account.has_value());
  EXPECT_EQ(account.error().kind, Error::Kind::Nonce);
  EXPECT_EQ(account.error().http_status, 400);
  EXPECT_EQ(account.error().detail, "badNonce retries exhausted");
  EXPECT_EQ(transport.calls.size(), 4U);
}

TEST(AcmeProtocol, RejectsNonHttpsAndCrossOriginDirectoryEndpoints) {
  auto generated = Es256Key::generate();
  ASSERT_TRUE(generated.has_value()) << generated.error();
  {
    FakeTransport transport;
    Client client(ClientOptions{}, generated.value(), transport);
    transport.replies.push_back(Reply(Response(
        200,
        "{\"newNonce\":\"http://acme.example.test/new-nonce\","
        "\"newAccount\":\"" + kNewAccountUrl + "\","
        "\"newOrder\":\"" + kNewOrderUrl + "\"}",
        "application/json")));
    auto directory = block_on(client.discover(kDirectoryUrl));
    ASSERT_FALSE(directory.has_value());
    EXPECT_EQ(directory.error().kind, Error::Kind::Url);
  }
  {
    FakeTransport transport;
    Client client(ClientOptions{}, generated.value(), transport);
    transport.replies.push_back(Reply(Response(
        200,
        "{\"newNonce\":\"" + kNewNonceUrl + "\","
        "\"newAccount\":\"https://other.example.test/new-account\","
        "\"newOrder\":\"" + kNewOrderUrl + "\"}",
        "application/json")));
    auto directory = block_on(client.discover(kDirectoryUrl));
    ASSERT_FALSE(directory.has_value());
    EXPECT_EQ(directory.error().kind, Error::Kind::Url);
  }
}

TEST(AcmeProtocol, RejectsMalformedDirectoryAndMissingNonce) {
  auto generated = Es256Key::generate();
  ASSERT_TRUE(generated.has_value()) << generated.error();
  {
    FakeTransport transport;
    Client client(ClientOptions{}, generated.value(), transport);
    transport.replies.push_back(
        Reply(Response(200, "{not-json", "application/json")));
    auto directory = block_on(client.discover(kDirectoryUrl));
    ASSERT_FALSE(directory.has_value());
    EXPECT_EQ(directory.error().kind, Error::Kind::Json);
  }
  {
    FakeTransport transport;
    Client client(ClientOptions{}, generated.value(), transport);
    transport.replies.push_back(Reply(Response(200, DirectoryBody(),
                                               "application/json")));
    transport.replies.push_back(Reply(Response(200, "", "")));
    ASSERT_TRUE(block_on(client.discover(kDirectoryUrl)).has_value());
    auto nonce = block_on(client.new_nonce());
    ASSERT_FALSE(nonce.has_value());
    EXPECT_EQ(nonce.error().kind, Error::Kind::Nonce);
  }
}

TEST(AcmeProtocol, MapsTransportTimeoutAndHttpProblem) {
  auto generated = Es256Key::generate();
  ASSERT_TRUE(generated.has_value()) << generated.error();
  {
    FakeTransport transport;
    Client client(ClientOptions{}, generated.value(), transport);
    transport.replies.push_back(Reply(Response(200, DirectoryBody(),
                                               "application/json")));
    transport.replies.push_back(
        Failure(TransportError::Kind::Timeout, "mock deadline"));
    ASSERT_TRUE(block_on(client.discover(kDirectoryUrl)).has_value());
    auto nonce = block_on(client.new_nonce());
    ASSERT_FALSE(nonce.has_value());
    EXPECT_EQ(nonce.error().kind, Error::Kind::Timeout);
    EXPECT_EQ(nonce.error().detail, "mock deadline");
  }
  {
    FakeTransport transport;
    ClientOptions options;
    options.poll_interval = std::chrono::milliseconds(0);
    Client client(options, generated.value(), transport);
    QueueAccount(options, transport);
    transport.replies.push_back(Reply(Response(
        400,
        R"({"type":"urn:ietf:params:acme:error:rejectedIdentifier","detail":"reserved name"})",
        "application/problem+json")));
    ASSERT_TRUE(block_on(client.discover(kDirectoryUrl)).has_value());
    ASSERT_TRUE(
        block_on(client.new_account(NewAccountRequest{true, {}, false}))
            .has_value());
    auto order = block_on(client.new_order({"example.test"}));
    ASSERT_FALSE(order.has_value());
    EXPECT_EQ(order.error().kind, Error::Kind::HttpStatus);
    EXPECT_EQ(order.error().http_status, 400);
    EXPECT_EQ(order.error().problem_type,
              "urn:ietf:params:acme:error:rejectedIdentifier");
    EXPECT_EQ(order.error().detail, "reserved name");
  }
}

TEST(AcmeProtocol, ParsesRetryAfterDeltaSeconds) {
  auto generated = Es256Key::generate();
  ASSERT_TRUE(generated.has_value()) << generated.error();
  FakeTransport transport;
  ClientOptions options;
  Client client(options, generated.value(), transport);
  QueueAccount(options, transport);
  transport.replies.push_back(Reply(Response(
      200, OrderBody("processing"), "application/json",
      {{"Replay-Nonce", "n3"}, {"Retry-After", "2"}})));
  transport.replies.push_back(Reply(Response(
      200, AuthorizationBody("pending", "pending"), "application/json",
      {{"Replay-Nonce", "n4"},
       {"Retry-After", "Wed, 21 Oct 2015 07:28:00 GMT"}})));
  ASSERT_TRUE(block_on(client.discover(kDirectoryUrl)).has_value());
  ASSERT_TRUE(block_on(client.new_account(NewAccountRequest{true, {}, false}))
                  .has_value());
  auto order = block_on(client.order(kOrderUrl));
  ASSERT_TRUE(order.has_value()) << order.error().message();
  ASSERT_TRUE(order.value().retry_after.has_value());
  EXPECT_EQ(order.value().retry_after->count(), 2);
  auto authorization = block_on(client.authorization(kAuthzUrl));
  ASSERT_TRUE(authorization.has_value()) << authorization.error().message();
  EXPECT_FALSE(authorization.value().retry_after.has_value());
}

TEST(AcmeProtocol, WaitOrderHandlesReadyProcessingAndValid) {
  auto generated = Es256Key::generate();
  ASSERT_TRUE(generated.has_value()) << generated.error();
  FakeTransport transport;
  ClientOptions options;
  options.max_poll_attempts = 3;
  Client client(options, generated.value(), transport);
  QueueAccount(options, transport);
  transport.replies.push_back(Reply(Response(
      200, OrderBody("ready"), "application/json",
      {{"Replay-Nonce", "n3"}, {"Retry-After", "0"}})));
  transport.replies.push_back(Reply(Response(
      200, OrderBody("processing"), "application/json",
      {{"Replay-Nonce", "n4"}, {"Retry-After", "0"}})));
  transport.replies.push_back(Reply(Response(
      200, OrderBody("valid", kCertificateUrl), "application/json",
      {{"Replay-Nonce", "n5"}})));
  ASSERT_TRUE(block_on(client.discover(kDirectoryUrl)).has_value());
  ASSERT_TRUE(block_on(client.new_account(NewAccountRequest{true, {}, false}))
                  .has_value());
  auto order = block_on(client.wait_order(kOrderUrl));
  ASSERT_TRUE(order.has_value()) << order.error().message();
  EXPECT_EQ(order.value().status, "valid");
  EXPECT_EQ(order.value().certificate, kCertificateUrl);
}

TEST(AcmeProtocol, MissingAccountLocationIsRejected) {
  auto generated = Es256Key::generate();
  ASSERT_TRUE(generated.has_value()) << generated.error();
  FakeTransport transport;
  Client client(ClientOptions{}, generated.value(), transport);
  transport.replies.push_back(Reply(Response(200, DirectoryBody(),
                                             "application/json")));
  transport.replies.push_back(
      Reply(Response(200, "", "", {{"Replay-Nonce", "n1"}})));
  transport.replies.push_back(Reply(Response(201, AccountBody(),
                                             "application/json",
                                             {{"Replay-Nonce", "n2"}})));
  ASSERT_TRUE(block_on(client.discover(kDirectoryUrl)).has_value());
  auto account = block_on(client.new_account(NewAccountRequest{true, {}, false}));
  ASSERT_FALSE(account.has_value());
  EXPECT_EQ(account.error().kind, Error::Kind::Protocol);
}

TEST(AcmeProtocol, InvalidAuthorizationRevokesPublishedToken) {
  auto generated = Es256Key::generate();
  ASSERT_TRUE(generated.has_value()) << generated.error();
  FakeTransport transport;
  Publisher publisher;
  ClientOptions options;
  options.poll_interval = std::chrono::milliseconds(0);
  options.max_poll_attempts = 3;
  Client client(options, generated.value(), transport, &publisher);
  transport.replies.push_back(Reply(Response(200, DirectoryBody(),
                                             "application/json")));
  transport.replies.push_back(
      Reply(Response(200, "", "", {{"Replay-Nonce", "n1"}})));
  transport.replies.push_back(Reply(Response(
      201, AccountBody(), "application/json",
      {{"Location", kAccountUrl}, {"Replay-Nonce", "n2"}})));
  transport.replies.push_back(Reply(Response(
      201, OrderBody("pending"), "application/json",
      {{"Location", kOrderUrl}, {"Replay-Nonce", "n3"}})));
  transport.replies.push_back(Reply(Response(
      200, AuthorizationBody("pending", "pending"), "application/json",
      {{"Replay-Nonce", "n4"}})));
  transport.replies.push_back(Reply(Response(
      200, ChallengeBody(), "application/json", {{"Replay-Nonce", "n5"}})));
  transport.replies.push_back(Reply(Response(
      200, AuthorizationBody("invalid", "invalid"), "application/json",
      {{"Replay-Nonce", "n6"}})));

  ASSERT_TRUE(block_on(client.discover(kDirectoryUrl)).has_value());
  ASSERT_TRUE(block_on(client.new_account(NewAccountRequest{true, {}, false}))
                  .has_value());
  auto order = block_on(client.new_order({"example.test"}));
  ASSERT_TRUE(order.has_value()) << order.error().message();
  auto authorization =
      block_on(client.authorize_http01(order.value().authorizations.front()));
  ASSERT_FALSE(authorization.has_value());
  EXPECT_EQ(authorization.error().kind, Error::Kind::Protocol);
  EXPECT_TRUE(publisher.tokens.empty());
  EXPECT_EQ(publisher.events,
            (std::vector<std::string>{"publish:token-1", "revoke:token-1"}));
}

TEST(AcmeProtocol, PollingBoundsTimeoutAndRevokeToken) {
  auto generated = Es256Key::generate();
  ASSERT_TRUE(generated.has_value()) << generated.error();
  FakeTransport transport;
  Publisher publisher;
  ClientOptions options;
  options.poll_interval = std::chrono::milliseconds(0);
  options.max_poll_attempts = 2;
  Client client(options, generated.value(), transport, &publisher);
  transport.replies.push_back(Reply(Response(200, DirectoryBody(),
                                             "application/json")));
  transport.replies.push_back(
      Reply(Response(200, "", "", {{"Replay-Nonce", "n1"}})));
  transport.replies.push_back(Reply(Response(
      201, AccountBody(), "application/json",
      {{"Location", kAccountUrl}, {"Replay-Nonce", "n2"}})));
  transport.replies.push_back(Reply(Response(
      201, OrderBody("pending"), "application/json",
      {{"Location", kOrderUrl}, {"Replay-Nonce", "n3"}})));
  transport.replies.push_back(Reply(Response(
      200, AuthorizationBody("pending", "pending"), "application/json",
      {{"Replay-Nonce", "n4"}})));
  transport.replies.push_back(Reply(Response(
      200, ChallengeBody(), "application/json", {{"Replay-Nonce", "n5"}})));
  for (int attempt = 0; attempt < 2; ++attempt) {
    transport.replies.push_back(Reply(Response(
        200, AuthorizationBody("pending", "pending"), "application/json",
        {{"Replay-Nonce", attempt == 0 ? "n6" : "n7"}})));
  }

  ASSERT_TRUE(block_on(client.discover(kDirectoryUrl)).has_value());
  ASSERT_TRUE(block_on(client.new_account(NewAccountRequest{true, {}, false}))
                  .has_value());
  auto order = block_on(client.new_order({"example.test"}));
  ASSERT_TRUE(order.has_value()) << order.error().message();
  auto authorization =
      block_on(client.authorize_http01(order.value().authorizations.front()));
  ASSERT_FALSE(authorization.has_value());
  EXPECT_EQ(authorization.error().kind, Error::Kind::Timeout);
  EXPECT_TRUE(publisher.tokens.empty());
  EXPECT_EQ(publisher.events,
            (std::vector<std::string>{"publish:token-1", "revoke:token-1"}));
}

TEST(AcmeProtocol, PublisherFailureStopsBeforeChallengePost) {
  auto generated = Es256Key::generate();
  ASSERT_TRUE(generated.has_value()) << generated.error();
  FakeTransport transport;
  Publisher publisher;
  publisher.reject = true;
  Client client(ClientOptions{}, generated.value(), transport, &publisher);
  transport.replies.push_back(Reply(Response(200, DirectoryBody(),
                                             "application/json")));
  transport.replies.push_back(
      Reply(Response(200, "", "", {{"Replay-Nonce", "n1"}})));
  transport.replies.push_back(Reply(Response(
      201, AccountBody(), "application/json",
      {{"Location", kAccountUrl}, {"Replay-Nonce", "n2"}})));
  transport.replies.push_back(Reply(Response(
      200, AuthorizationBody("pending", "pending"), "application/json",
      {{"Replay-Nonce", "n3"}})));
  ASSERT_TRUE(block_on(client.discover(kDirectoryUrl)).has_value());
  ASSERT_TRUE(block_on(client.new_account(NewAccountRequest{true, {}, false}))
                  .has_value());
  auto authorization = block_on(client.authorize_http01(kAuthzUrl));
  ASSERT_FALSE(authorization.has_value());
  EXPECT_EQ(authorization.error().kind, Error::Kind::Publisher);
  EXPECT_EQ(transport.calls.size(), 4U);
  EXPECT_EQ(transport.calls.back().url, kAuthzUrl);
  EXPECT_EQ(publisher.events,
            (std::vector<std::string>{"publish:token-1"}));
  EXPECT_TRUE(publisher.tokens.empty());
}

TEST(AcmeProtocol, ChallengeUrlOriginIsValidated) {
  auto generated = Es256Key::generate();
  ASSERT_TRUE(generated.has_value()) << generated.error();
  FakeTransport transport;
  Client client(ClientOptions{}, generated.value(), transport);
  transport.replies.push_back(Reply(Response(200, DirectoryBody(),
                                             "application/json")));
  transport.replies.push_back(
      Reply(Response(200, "", "", {{"Replay-Nonce", "n1"}})));
  transport.replies.push_back(Reply(Response(
      201, AccountBody(), "application/json",
      {{"Location", kAccountUrl}, {"Replay-Nonce", "n2"}})));
  transport.replies.push_back(Reply(Response(
      200,
      R"({"status":"pending","identifier":{"type":"dns","value":"example.test"},"challenges":[{"type":"http-01","url":"https://other.example.test/challenge/1","token":"token-1","status":"pending"}]})",
      "application/json", {{"Replay-Nonce", "n3"}})));
  ASSERT_TRUE(block_on(client.discover(kDirectoryUrl)).has_value());
  ASSERT_TRUE(block_on(client.new_account(NewAccountRequest{true, {}, false}))
                  .has_value());
  auto authorization = block_on(client.authorization(kAuthzUrl));
  ASSERT_FALSE(authorization.has_value());
  EXPECT_EQ(authorization.error().kind, Error::Kind::Url);
}

TEST(AcmeProtocol, CertificateRequiresSameOriginAndPemBody) {
  auto generated = Es256Key::generate();
  ASSERT_TRUE(generated.has_value()) << generated.error();
  {
    FakeTransport transport;
    Client client(ClientOptions{}, generated.value(), transport);
    transport.replies.push_back(Reply(Response(200, DirectoryBody(),
                                               "application/json")));
    ASSERT_TRUE(block_on(client.discover(kDirectoryUrl)).has_value());
    auto chain =
        block_on(client.certificate("https://other.example.test/cert"));
    ASSERT_FALSE(chain.has_value());
    EXPECT_EQ(chain.error().kind, Error::Kind::Url);
  }
  {
    FakeTransport transport;
    ClientOptions options;
    Client client(options, generated.value(), transport);
    QueueAccount(options, transport);
    transport.replies.push_back(Reply(Response(
        200, "<html>not a certificate</html>", "text/html",
        {{"Replay-Nonce", "n3"}})));
    ASSERT_TRUE(block_on(client.discover(kDirectoryUrl)).has_value());
    ASSERT_TRUE(
        block_on(client.new_account(NewAccountRequest{true, {}, false}))
            .has_value());
    auto chain = block_on(client.certificate(kCertificateUrl));
    ASSERT_FALSE(chain.has_value());
    EXPECT_EQ(chain.error().kind, Error::Kind::Protocol);
  }
  {
    FakeTransport transport;
    ClientOptions options;
    options.max_certificate_bytes = 16;
    Client client(options, generated.value(), transport);
    QueueAccount(options, transport);
    transport.replies.push_back(Reply(Response(
        200, kPemChain, "application/pem-certificate-chain",
        {{"Replay-Nonce", "n3"}})));
    ASSERT_TRUE(block_on(client.discover(kDirectoryUrl)).has_value());
    ASSERT_TRUE(
        block_on(client.new_account(NewAccountRequest{true, {}, false}))
            .has_value());
    auto chain = block_on(client.certificate(kCertificateUrl));
    ASSERT_FALSE(chain.has_value());
    EXPECT_EQ(chain.error().kind, Error::Kind::Protocol);
  }
}
