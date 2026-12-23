/** @file test_reverse_proxy.cpp @brief Reverse-proxy plugin tests. */

#include "test_util.h"

#include <arpa/inet.h>
#include <atomic>
#include <netinet/in.h>

#include "handler.h"
#include "plugins/upstream.h"

using namespace testutil;

namespace {

/// SHA-256 of the test-only decoded credentials below.
constexpr const char* kAuthVerifier =
    "bf2ce2b5e0808510985713125d440d62d32d6f4ad2a46b929ecb7149cef8b915";
/// Base64 Authorization value for @c operator:<generated test token>.
constexpr const char* kAuthValue =
    "Basic "
    "b3BlcmF0b3I6MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWYwMTIzNDU2Nzg5YWJj"
    "ZGVmMDEyMzQ1Njc4OWFiY2RlZg==";

/** @brief Owns an ephemeral loopback TCP listener for canned-response tests. */
struct UpstreamServer {
  int listener = -1;            ///< Owned listening descriptor.
  int port = 0;                 ///< Ephemeral port assigned by the kernel.
  std::atomic<int> accepted{0}; ///< Number of accepted connections.

  UpstreamServer() {
    listener = ::socket(AF_INET, SOCK_STREAM, 0);
    EXPECT_GE(listener, 0);
    sockaddr_in address{};
    address.sin_family = AF_INET;
    address.sin_addr.s_addr = htonl(0x7F000001u);
    address.sin_port = 0;
    EXPECT_TRUE(::bind(listener, reinterpret_cast<const sockaddr*>(&address),
                       sizeof(address)) == 0);
    EXPECT_TRUE(::listen(listener, 16) == 0);
    socklen_t length = sizeof(address);
    EXPECT_TRUE(::getsockname(listener, reinterpret_cast<sockaddr*>(&address),
                              &length) == 0);
    port = ntohs(address.sin_port);
    set_nonblocking(listener);
  }
  ~UpstreamServer() {
    if (listener >= 0) {
      ::close(listener);
    }
  }
  UpstreamServer(const UpstreamServer&) = delete;
  UpstreamServer& operator=(const UpstreamServer&) = delete;

  /** @return A base URL for this listener. */
  std::string url() const {
    return "http://127.0.0.1:" + std::to_string(port);
  }
};

/**
 * @brief Reads one complete request into a capture string.
 * @param fd Borrowed non-blocking descriptor.
 * @return A task yielding the wire request, or an empty string on failure.
 */
Task<std::string> ReadRequest(int fd) {
  std::string captured;
  auto deadline = Clock::now() + std::chrono::seconds(2);
  while (captured.find("\r\n\r\n") == std::string::npos) {
    char buffer[4096];
    auto got = co_await read_once(fd, buffer, sizeof(buffer), deadline);
    if (!got.has_value() || got.value() == 0) {
      co_return captured;
    }
    captured.append(buffer, static_cast<std::size_t>(got.value()));
  }
  const std::size_t head_end = captured.find("\r\n\r\n") + 4;
  std::uint64_t length = 0;
  std::size_t at = 0;
  while (at < head_end) {
    const std::size_t next = captured.find("\r\n", at);
    if (next == std::string::npos || next >= head_end) {
      break;
    }
    const std::string line = captured.substr(at, next - at);
    const std::size_t colon = line.find(':');
    if (colon != std::string::npos) {
      std::string name = line.substr(0, colon);
      for (char& c : name) {
        if (c >= 'A' && c <= 'Z') {
          c = static_cast<char>(c + ('a' - 'A'));
        }
      }
      if (name == "content-length") {
        std::string value = line.substr(colon + 1);
        value.erase(0, value.find_first_not_of(" \t"));
        length = static_cast<std::uint64_t>(std::stoull(value));
      }
    }
    at = next + 2;
  }
  while (captured.size() - head_end < length) {
    char buffer[4096];
    auto got = co_await read_once(fd, buffer, sizeof(buffer), deadline);
    if (!got.has_value() || got.value() == 0) {
      break;
    }
    captured.append(buffer, static_cast<std::size_t>(got.value()));
  }
  co_return captured;
}

/**
 * @brief Accepts one connection, captures its request, and writes a response.
 * @param server Listener state and accept counter.
 * @param response Raw response bytes.
 * @param[out] captured Receives the request wire bytes.
 * @param hold_open If true, keep the connection open briefly after writing.
 * @return A task completing after the exchange.
 */
Task<void> ServeOnce(UpstreamServer* server, std::string response,
                     std::string* captured, bool hold_open = false) {
  auto connection = co_await ronfire::accept_once(server->listener, std::nullopt);
  if (!connection.has_value()) {
    co_return;
  }
  server->accepted.fetch_add(1);
  *captured = co_await ReadRequest(connection.value());
  co_await write_all(connection.value(), response.data(), response.size(),
                     std::nullopt);
  if (hold_open) {
    co_await sleep(std::chrono::milliseconds(400));
  }
  ::close(connection.value());
  co_return;
}

/**
 * @brief Sends two scripted response pieces separated by a short delay.
 * @param server Listener state.
 * @param first First response bytes, including the head.
 * @param second Later response bytes.
 * @param[out] finished Set after the second write.
 * @return A task completing after the exchange.
 */
Task<void> ServeScripted(UpstreamServer* server, std::string first,
                         std::string second, bool* finished,
                         std::string* captured_out = nullptr) {
  auto connection = co_await ronfire::accept_once(server->listener, std::nullopt);
  if (!connection.has_value()) {
    co_return;
  }
  server->accepted.fetch_add(1);
  std::string captured = co_await ReadRequest(connection.value());
  if (captured_out != nullptr) {
    *captured_out = captured;
  }
  co_await write_all(connection.value(), first.data(), first.size(),
                     std::nullopt);
  co_await sleep(std::chrono::milliseconds(150));
  co_await write_all(connection.value(), second.data(), second.size(),
                     std::nullopt);
  *finished = true;
  ::close(connection.value());
  co_return;
}

/**
 * @brief Builds one reverse-proxy config document.
 * @param prefix Local prefix.
 * @param host Optional host value.
 * @param url Upstream origin.
 * @param extra Additional field lines.
 * @return Config text.
 */
std::string ConfigText(const std::string& prefix, const std::string& host,
                       const std::string& url,
                       const std::string& max_response = "1048576",
                       bool streaming = false) {
  std::string text = "[plugin.reverse_proxy.api]\nprefix = " + prefix + "\n";
  if (!host.empty()) {
    text += "host = " + host + "\n";
  }
  text += "url = " + url + "\n";
  text += "timeout_seconds = 2\n";
  text += "max_request_body_bytes = 1048576\n";
  text += "max_response_bytes = " + max_response + "\n";
  if (streaming) {
    text += "streaming = true\n";
  }
  return text;
}

/**
 * @brief Dispatches a request through a freshly parsed config.
 * @param config Config text.
 * @param request Raw request header block.
 * @param body Body bytes to attach to the parsed request.
 * @return The response, or @c nullopt if no route matched.
 */
Task<std::optional<ronfire::HttpResponse>> Dispatch(
    const std::string& config, const std::string& request,
    std::vector<std::uint8_t> body = {}) {
  auto routes = ronfire::RouteConfig::parse(config);
  auto parsed = ronfire::parse_http_request(
      request, ronfire::RequestBodyPolicy::Allow);
  EXPECT_TRUE(parsed.has_value());
  if (!parsed.has_value()) {
    co_return std::nullopt;
  }
  parsed.value().body = std::move(body);
  ronfire::TtlCache cache;
  co_return co_await ronfire::dispatch_request(routes, parsed.value(), cache);
}

/**
 * @brief Dispatches an already parsed request through a fresh config.
 * @param config Config text.
 * @param request Parsed request, including any body.
 * @return The response, or @c nullopt if no route matched.
 */
Task<std::optional<ronfire::HttpResponse>> DispatchParsed(
    const std::string& config, ronfire::HttpRequest request) {
  auto routes = ronfire::RouteConfig::parse(config);
  ronfire::TtlCache cache;
  co_return co_await ronfire::dispatch_request(routes, request, cache);
}

/**
 * @brief Dispatches a request while preserving an accepted upgrade handoff.
 * @param config Config text.
 * @param request Raw request header block.
 * @return The dispatch result, or @c nullopt if no route matched.
 */
Task<std::optional<ronfire::PluginDispatchResult>> DispatchResult(
    const std::string& config, const std::string& request) {
  auto routes = ronfire::RouteConfig::parse(config);
  auto parsed =
      ronfire::parse_http_request(request, ronfire::RequestBodyPolicy::Allow);
  EXPECT_TRUE(parsed.has_value());
  if (!parsed.has_value()) {
    co_return std::nullopt;
  }
  ronfire::TtlCache cache;
  co_return co_await ronfire::dispatch_request_result(
      routes, parsed.value(), cache);
}

/**
 * @brief Builds an RFC 6455 client handshake for the proxy tests.
 * @param path Request path.
 * @param extra Additional header lines, each ending in CRLF.
 * @return Complete request header block.
 */
std::string WebSocketRequest(const std::string& path,
                             const std::string& extra = std::string()) {
  return "GET " + path +
         " HTTP/1.1\r\nHost: local\r\nUpgrade: websocket\r\n"
         "Connection: Upgrade\r\n"
         "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
         "Sec-WebSocket-Version: 13\r\n" +
         extra + "\r\n";
}

/**
 * @brief Exercises one streaming upstream framing and proves the first chunk
 *        arrives before the upstream finishes.
 * @param first First response bytes.
 * @param second Later response bytes.
 * @return A task yielding true when ordering and decoded bytes match.
 */
Task<bool> CheckUpstreamStream(std::string first, std::string second) {
  UpstreamServer server;
  bool finished = false;
  EventLoop::current()->spawn(
      ServeScripted(&server, std::move(first), std::move(second), &finished));
  std::string error;
  auto url = ronfire::upstream::parse_url(server.url(), error);
  if (!url.has_value()) {
    co_return false;
  }
  ronfire::upstream::Request request;
  request.method = "GET";
  request.target = "/stream";
  request.deadline = Clock::now() + std::chrono::seconds(2);
  request.max_response_bytes = 1024;
  auto response = co_await ronfire::upstream::perform_stream(
      *url, request, std::chrono::milliseconds(1000));
  if (!response.has_value() || response.value().body == nullptr) {
    co_return false;
  }
  auto first_chunk = co_await response.value().body->next();
  if (!first_chunk.has_value() ||
      std::string(first_chunk.value().data.begin(),
                  first_chunk.value().data.end()) != "one\n" ||
      finished) {
    co_return false;
  }
  co_await sleep(std::chrono::milliseconds(250));
  std::string body = "one\n";
  for (;;) {
    auto chunk = co_await response.value().body->next();
    if (!chunk.has_value()) {
      co_return false;
    }
    body.append(chunk.value().data.begin(), chunk.value().data.end());
    if (chunk.value().end) {
      break;
    }
  }
  co_return finished && body == "one\ntwo\n";
}

/**
 * @brief Streams one proxied response and checks framing and first-chunk timing.
 * @param first First upstream response bytes.
 * @param second Later upstream response bytes.
 * @param version Downstream request version.
 * @param expect_content_length Whether downstream must use Content-Length.
 * @param expect_chunked Whether downstream must use chunked coding.
 * @param expect_close Whether downstream must close after the body.
 * @return A task yielding true when the expectations hold.
 */
Task<bool> CheckProxyStream(std::string first, std::string second,
                            std::string version,
                            bool expect_content_length, bool expect_chunked,
                            bool expect_close) {
  UpstreamServer server;
  bool finished = false;
  EventLoop::current()->spawn(
      ServeScripted(&server, std::move(first), std::move(second), &finished));
  auto result = co_await Dispatch(
      ConfigText("/", "", server.url(), "1048576", true),
      "GET /stream " + version + "\r\nHost: local\r\n\r\n");
  if (!result.has_value() || result->stream == nullptr || finished) {
    co_return false;
  }
  if ((result->headers.find("Content-Length: 8") != std::string::npos) !=
          expect_content_length ||
      (result->headers.find("Transfer-Encoding: chunked") != std::string::npos) !=
          expect_chunked ||
      result->force_close != expect_close) {
    co_return false;
  }
  auto first_chunk = co_await result->stream->next();
  if (!first_chunk.has_value() ||
      std::string(first_chunk.value().data.begin(),
                  first_chunk.value().data.end()) != "one\n" ||
      finished) {
    co_return false;
  }
  co_await sleep(std::chrono::milliseconds(250));
  std::string body = "one\n";
  for (;;) {
    auto chunk = co_await result->stream->next();
    if (!chunk.has_value()) {
      co_return false;
    }
    body.append(chunk.value().data.begin(), chunk.value().data.end());
    if (chunk.value().end) {
      break;
    }
  }
  co_return finished && body == "one\ntwo\n";
}

/**
 * @brief Waits for one producer pull and records its outcome.
 * @param body Producer to pull.
 * @param[out] done Set after the pull returns.
 * @param[out] failed Set when the pull returned an error.
 * @return A task completing after one pull.
 */
Task<void> WaitProducer(std::shared_ptr<ronfire::upstream::BodyStream> body,
                        bool* done, bool* failed) {
  auto chunk = co_await body->next();
  *done = true;
  *failed = !chunk.has_value();
}

/**
 * @brief Sends a response head and holds the body open.
 * @param server Listener state.
 * @return A task completing after the hold or accept failure.
 */
Task<void> ServeHeadAndHold(UpstreamServer* server) {
  auto connection = co_await ronfire::accept_once(server->listener, std::nullopt);
  if (!connection.has_value()) {
    co_return;
  }
  server->accepted.fetch_add(1);
  std::string captured = co_await ReadRequest(connection.value());
  (void)captured;
  const std::string head =
      "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\n";
  co_await write_all(connection.value(), head.data(), head.size(),
                     std::nullopt);
  co_await sleep(std::chrono::milliseconds(500));
  ::close(connection.value());
}

/**
 * @brief Verifies cancellation wakes a producer blocked on an idle upstream.
 * @return A task yielding true when cancellation completes the pending pull.
 */
Task<bool> CheckProducerCancellation() {
  UpstreamServer server;
  EventLoop::current()->spawn(ServeHeadAndHold(&server));
  std::string error;
  auto url = ronfire::upstream::parse_url(server.url(), error);
  if (!url.has_value()) {
    co_return false;
  }
  ronfire::upstream::Request request;
  request.method = "GET";
  request.target = "/hold";
  request.deadline = Clock::now() + std::chrono::seconds(3);
  auto response = co_await ronfire::upstream::perform_stream(
      *url, request, std::chrono::seconds(2));
  if (!response.has_value() || response.value().body == nullptr) {
    co_return false;
  }
  bool done = false;
  bool failed = false;
  EventLoop::current()->spawn(
      WaitProducer(response.value().body, &done, &failed));
  co_await sleep(std::chrono::milliseconds(50));
  if (done) {
    co_return false;
  }
  response.value().body->cancel();
  co_await sleep(std::chrono::milliseconds(50));
  co_return done && failed;
}

}  // namespace

/** @brief Validates required fields, URL shape, host, prefix, and limits. */
TEST(ReverseProxy, ConfigValidation) {
  const std::string base =
      "[plugin.reverse_proxy.api]\nprefix = /api\nurl = http://127.0.0.1:9/\n"
      "timeout_seconds = 1\nmax_request_body_bytes = 10\n"
      "max_response_bytes = 10\n";
  EXPECT_NO_THROW(ronfire::RouteConfig::parse(base));
  EXPECT_NO_THROW(ronfire::RouteConfig::parse(
      "[plugin.reverse_proxy.api]\nprefix = /\nhost = Example.COM\n"
      "url = https://example.com/base?origin=1\ntimeout_seconds = 1\n"
      "max_request_body_bytes = 1\nmax_response_bytes = 1\n"
      "streaming = true\ncache_control = public, max-age=60\n"
      "vary = Accept-Encoding\n"));
  const auto bad = [](const std::string& text) {
    try {
      ronfire::RouteConfig::parse(text);
      return false;
    } catch (const ronfire::ConfigError&) {
      return true;
    }
  };
  EXPECT_TRUE(bad("[plugin.reverse_proxy.api]\nprefix = /api\n"
                  "url = http://127.0.0.1:9/\ntimeout_seconds = 1\n"
                  "max_request_body_bytes = 1\nmax_response_bytes = 1\n"
                  "unknown = x\n"));
  EXPECT_TRUE(bad("[plugin.reverse_proxy.api]\nprefix = /api/\n"
                  "url = http://127.0.0.1:9/\ntimeout_seconds = 1\n"
                  "max_request_body_bytes = 1\nmax_response_bytes = 1\n"));
  EXPECT_TRUE(bad("[plugin.reverse_proxy.api]\nprefix = /api\n"
                  "url = http://user@127.0.0.1/\ntimeout_seconds = 1\n"
                  "max_request_body_bytes = 1\nmax_response_bytes = 1\n"));
  EXPECT_TRUE(bad("[plugin.reverse_proxy.api]\nprefix = /api\n"
                  "url = http://127.0.0.1:/\ntimeout_seconds = 1\n"
                  "max_request_body_bytes = 1\nmax_response_bytes = 1\n"));
  EXPECT_TRUE(bad("[plugin.reverse_proxy.api]\nprefix = /api\n"
                  "url = http://::1/\ntimeout_seconds = 1\n"
                  "max_request_body_bytes = 1\nmax_response_bytes = 1\n"));
  EXPECT_TRUE(bad("[plugin.reverse_proxy.api]\nprefix = /api\n"
                  "url = http://127.0.0.1/#fragment\ntimeout_seconds = 1\n"
                  "max_request_body_bytes = 1\nmax_response_bytes = 1\n"));
  EXPECT_TRUE(bad("[plugin.reverse_proxy.api]\nprefix = /api\n"
                  "host = example.com:8080\nurl = http://127.0.0.1/\n"
                  "timeout_seconds = 1\nmax_request_body_bytes = 1\n"
                  "max_response_bytes = 1\n"));
  EXPECT_TRUE(bad("[plugin.reverse_proxy.api]\nprefix = /api\n"
                  "url = http://127.0.0.1/\ntimeout_seconds = 0\n"
                  "max_request_body_bytes = 1\nmax_response_bytes = 1\n"));
  EXPECT_TRUE(bad("[plugin.reverse_proxy.api]\nprefix = /api\n"
                  "url = http://127.0.0.1/\ntimeout_seconds = 1\n"
                  "max_request_body_bytes = 1\nmax_response_bytes = 1\n"
                  "cache_control =\n"));
  EXPECT_TRUE(bad("[plugin.reverse_proxy.api]\nprefix = /api\n"
                  "url = http://127.0.0.1/\ntimeout_seconds = 1\n"
                  "max_request_body_bytes = 1\nmax_response_bytes = 1\n"
                  "vary =\n"));
}

/** @brief Validates auth verifier, realm, and opt-in field combinations. */
TEST(ReverseProxy, BasicAuthConfigValidation) {
  const std::string base = ConfigText("/", "", "http://127.0.0.1:9");
  EXPECT_NO_THROW(ronfire::RouteConfig::parse(
      base + "auth_sha256 = " + kAuthVerifier + "\nauth_realm = Private API\n"));
  EXPECT_NO_THROW(ronfire::RouteConfig::parse(base));

  const auto bad = [&base](const std::string& extra) {
    try {
      ronfire::RouteConfig::parse(base + extra);
      return false;
    } catch (const ronfire::ConfigError&) {
      return true;
    }
  };
  EXPECT_TRUE(bad("auth_realm = Private API\n"));
  EXPECT_TRUE(bad("auth_sha256 =\n"));
  EXPECT_TRUE(bad("auth_sha256 = " + std::string(63, 'a') + "\n"));
  EXPECT_TRUE(bad("auth_sha256 = " + std::string(64, 'g') + "\n"));
  EXPECT_TRUE(bad("auth_sha256 = " + std::string(kAuthVerifier) +
                  "\nauth_realm = quote\"here\n"));
  EXPECT_TRUE(bad("auth_sha256 = " + std::string(kAuthVerifier) +
                  "\nauth_realm = back\\slash\n"));
}

/** @brief Rejects missing or malformed credentials without opening upstream. */
TEST(ReverseProxy, BasicAuthRejectsBeforeUpstream) {
  const std::vector<std::string> requests = {
      "GET /private HTTP/1.1\r\nHost: local\r\n\r\n",
      "GET /private HTTP/1.1\r\nHost: local\r\nAuthorization: Bearer token\r\n\r\n",
      "GET /private HTTP/1.1\r\nHost: local\r\nAuthorization: Basic !!!!\r\n\r\n",
      "GET /private HTTP/1.1\r\nHost: local\r\nAuthorization: Basic d3Jvbmc6dG9rZW4=\r\n\r\n",
      "GET /private HTTP/1.1\r\nHost: local\r\nAuthorization: Basic abc\r\n"
      "Authorization: Basic def\r\n\r\n"};
  for (const auto& request : requests) {
    UpstreamServer server;
    std::string captured;
    const std::string config =
        ConfigText("/", "", server.url()) + "auth_sha256 = " + kAuthVerifier +
        "\nauth_realm = Private API\n";
    auto scenario = [&]() -> Task<std::optional<ronfire::HttpResponse>> {
      EventLoop::current()->spawn(ServeOnce(
          &server, "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n", &captured));
      co_return co_await Dispatch(config, request);
    };
    const auto response = block_on(scenario());
    ASSERT_TRUE(response.has_value()) << request;
    EXPECT_EQ(response->status, "HTTP/1.1 401 Unauthorized\r\n") << request;
    EXPECT_NE(response->headers.find(
                  "WWW-Authenticate: Basic realm=\"Private API\", "
                  "charset=\"UTF-8\"\r\n"),
              std::string::npos)
        << request;
    EXPECT_EQ(std::string(response->body.begin(), response->body.end()),
              "Unauthorized\n")
        << request;
    EXPECT_EQ(response->headers.find("operator"), std::string::npos);
    EXPECT_EQ(response->headers.find("0123456789abcdef"), std::string::npos);
    EXPECT_EQ(server.accepted.load(), 0) << request;
    EXPECT_TRUE(captured.empty()) << request;
  }

  // HEAD receives the challenge headers without a body.
  UpstreamServer server;
  std::string captured;
  const std::string config =
      ConfigText("/", "", server.url()) + "auth_sha256 = " + kAuthVerifier +
      "\n";
  auto head_scenario = [&]() -> Task<std::optional<ronfire::HttpResponse>> {
    EventLoop::current()->spawn(ServeOnce(
        &server, "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n", &captured));
    co_return co_await Dispatch(
        config, "HEAD /private HTTP/1.1\r\nHost: local\r\n\r\n");
  };
  const auto head = block_on(head_scenario());
  ASSERT_TRUE(head.has_value());
  EXPECT_EQ(head->status, "HTTP/1.1 401 Unauthorized\r\n");
  EXPECT_TRUE(head->body.empty());
  EXPECT_NE(head->headers.find("Content-Length: 13\r\n"), std::string::npos);
  EXPECT_EQ(server.accepted.load(), 0);
}

/** @brief Accepts valid credentials, then consumes them before forwarding. */
TEST(ReverseProxy, BasicAuthAcceptsAndStripsAuthorization) {
  UpstreamServer server;
  std::string captured;
  const std::string config =
      ConfigText("/", "", server.url()) + "auth_sha256 = " + kAuthVerifier +
      "\nauth_realm = Private API\n";
  auto scenario = [&]() -> Task<std::string> {
    EventLoop::current()->spawn(ServeOnce(
        &server, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok", &captured));
    const std::string request = "GET /private HTTP/1.1\r\nHost: local\r\n" +
                                std::string("Authorization: ") + kAuthValue +
                                "\r\nX-Keep: yes\r\n\r\n";
    auto result = co_await Dispatch(config, request);
    if (!result.has_value()) {
      co_return std::string();
    }
    co_return result->status + result->headers +
              std::string(result->body.begin(), result->body.end());
  };
  const std::string result = block_on(scenario());
  EXPECT_NE(result.find("HTTP/1.1 200 OK"), std::string::npos);
  EXPECT_NE(result.find("ok"), std::string::npos);
  EXPECT_NE(captured.find("X-Keep: yes"), std::string::npos);
  EXPECT_EQ(captured.find("Authorization"), std::string::npos);
  EXPECT_EQ(captured.find("operator"), std::string::npos);
  EXPECT_EQ(captured.find("0123456789abcdef"), std::string::npos);
  EXPECT_EQ(server.accepted.load(), 1);
}

/** @brief Leaves unprotected routes' existing Authorization forwarding intact. */
TEST(ReverseProxy, UnprotectedRoutePreservesAuthorization) {
  UpstreamServer server;
  std::string captured;
  auto scenario = [&]() -> Task<bool> {
    EventLoop::current()->spawn(ServeOnce(
        &server, "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n", &captured));
    auto result = co_await Dispatch(
        ConfigText("/", "", server.url()),
        "GET /open HTTP/1.1\r\nHost: local\r\n"
        "Authorization: Basic b3Blbjp0b2tlbg==\r\n\r\n");
    co_return result.has_value();
  };
  EXPECT_TRUE(block_on(scenario()));
  EXPECT_NE(captured.find("Authorization: Basic b3Blbjp0b2tlbg==\r\n"),
            std::string::npos);
  EXPECT_EQ(server.accepted.load(), 1);
}

/**
 * @brief Exercises a real HTTP/1.1 parse followed by the shared handler.
 *
 * The same dispatch path serves HTTP/2, so a denial here also proves the
 * credential check precedes any route's upstream work for both front ends.
 */
TEST(ReverseProxy, BasicAuthHttp1SharedHandler) {
  UpstreamServer server;
  std::string captured;
  const std::string config =
      ConfigText("/", "", server.url()) + "auth_sha256 = " + kAuthVerifier +
      "\n";
  auto root = ronfire::DocumentRoot::make(".", std::nullopt);
  ASSERT_TRUE(root.has_value()) << root.error();

  auto scenario = [&]() -> Task<std::pair<std::string, std::string>> {
    SocketPair pair;
    ronfire::BufferedReader reader(pair.first());
    auto write_request = [&](const std::string& request) -> Task<bool> {
      auto written = co_await write_all(pair.second(), request.data(),
                                        request.size(), std::nullopt);
      co_return written.has_value();
    };
    auto read_request =
        [&]() -> Task<std::optional<ronfire::HttpRequest>> {
      auto parsed = co_await reader.read_next(
          std::nullopt, ronfire::RequestBodyPolicy::Allow);
      if (!parsed.has_value() || !parsed.value().has_value()) {
        co_return std::nullopt;
      }
      co_return std::move(*parsed.value());
    };

    auto routes = ronfire::RouteConfig::parse(config);
    ronfire::TtlCache cache;
    if (!co_await write_request(
            "GET /private HTTP/1.1\r\nHost: local\r\n\r\n")) {
      co_return std::make_pair(std::string(), std::string());
    }
    auto denied_request = co_await read_request();
    if (!denied_request.has_value()) {
      co_return std::make_pair(std::string(), std::string());
    }
    auto denied = co_await ronfire::handle_request(
        *denied_request, routes, root.value(), cache);

    EventLoop::current()->spawn(ServeOnce(
        &server, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok", &captured));
    const std::string valid = "GET /private HTTP/1.1\r\nHost: local\r\n" +
                              std::string("Authorization: ") + kAuthValue +
                              "\r\n\r\n";
    if (!co_await write_request(valid)) {
      co_return std::make_pair(denied.status, std::string());
    }
    auto allowed_request = co_await read_request();
    if (!allowed_request.has_value()) {
      co_return std::make_pair(denied.status, std::string());
    }
    auto allowed = co_await ronfire::handle_request(
        *allowed_request, routes, root.value(), cache);
    co_return std::make_pair(
        denied.status + std::string(denied.body.begin(), denied.body.end()),
        allowed.status + std::string(allowed.body.begin(), allowed.body.end()));
  };

  const auto result = block_on(scenario());
  EXPECT_NE(result.first.find("HTTP/1.1 401 Unauthorized"), std::string::npos);
  EXPECT_NE(result.first.find("Unauthorized"), std::string::npos);
  EXPECT_NE(result.second.find("HTTP/1.1 200 OK"), std::string::npos);
  EXPECT_NE(result.second.find("ok"), std::string::npos);
  EXPECT_EQ(captured.find("Authorization"), std::string::npos);
  EXPECT_EQ(server.accepted.load(), 1);
}

/** @brief Preserves path/query, forwards bounded bodies, and filters headers. */
TEST(ReverseProxy, ForwardsRequestAndResponse) {
  UpstreamServer server;
  std::string captured;
  const std::string response =
      "HTTP/1.1 201 Created\r\nContent-Length: 5\r\nContent-Type: text/plain\r\n"
      "Connection: X-Remove\r\nX-Remove: secret\r\nKeep-Alive: timeout=5\r\n"
      "Set-Cookie: a=1\r\nSet-Cookie: b=2\r\n\r\nhello";
  auto scenario = [&]() -> Task<std::string> {
    EventLoop::current()->spawn(ServeOnce(&server, response, &captured));
    auto result = co_await Dispatch(
        ConfigText("/api", "api.example", server.url() + "/base?origin=1"),
        "POST /api/items?q=1 HTTP/1.1\r\nHost: API.EXAMPLE:8080\r\n"
        "Content-Length: 7\r\nConnection: X-Hop\r\nX-Hop: nope\r\n"
        "X-Forwarded-For: 1.2.3.4\r\nX-Keep: yes\r\n"
        "Content-Type: text/plain\r\n\r\n",
        {'p', 'a', 'y', 'l', 'o', 'a', 'd'});
    if (!result.has_value()) {
      co_return std::string();
    }
    const std::string body(result->body.begin(), result->body.end());
    co_return result->status + result->headers + body;
  };
  const std::string result = block_on(scenario());
  EXPECT_NE(result.find("HTTP/1.1 201 Created"), std::string::npos);
  EXPECT_NE(result.find("Content-Length: 5"), std::string::npos);
  EXPECT_NE(result.find("Set-Cookie: a=1\r\nSet-Cookie: b=2"), std::string::npos);
  EXPECT_EQ(result.find("X-Remove"), std::string::npos);
  EXPECT_EQ(result.find("Keep-Alive"), std::string::npos);
  EXPECT_NE(result.find("hello"), std::string::npos);

  EXPECT_NE(captured.find("POST /base/api/items?origin=1&q=1 HTTP/1.1\r\n"),
            std::string::npos);
  EXPECT_NE(captured.find("Host: 127.0.0.1:" + std::to_string(server.port)),
            std::string::npos);
  EXPECT_NE(captured.find("X-Keep: yes"), std::string::npos);
  EXPECT_NE(captured.find("Content-Length: 7"), std::string::npos);
  EXPECT_NE(captured.find("Connection: keep-alive"), std::string::npos);
  EXPECT_EQ(captured.find("X-Hop"), std::string::npos);
  EXPECT_EQ(captured.find("X-Forwarded-For"), std::string::npos);
  EXPECT_NE(captured.find("payload"), std::string::npos);
  EXPECT_EQ(server.accepted.load(), 1);
}

/** @brief Matches hop-by-hop and framing fields case-insensitively. */
TEST(ReverseProxy, MixedCaseHeadersFilterAndTransform) {
  UpstreamServer server;
  std::string captured;
  const std::string response =
      "HTTP/1.1 200 OK\r\ncOnTeNt-LeNgTh: 5\r\n"
      "cOnNeCtIoN: X-HoP, x-Second\r\nx-hop: drop1\r\n"
      "X-SECOND: drop2\r\nKeEp-AlIvE: timeout=5\r\n"
      "cAcHe-CoNtRoL: private\r\nvArY: Origin\r\n"
      "X-Order: first\r\nX-Order: second\r\n\r\nhello";
  auto scenario = [&]() -> Task<std::pair<std::string, std::string>> {
    EventLoop::current()->spawn(ServeOnce(&server, response, &captured));
    auto result = co_await Dispatch(
        ConfigText("/", "", server.url()) +
            "cache_control = public, max-age=60\n"
            "vary = Accept-Encoding\n",
        "POST /mix HTTP/1.1\r\nhOsT: local\r\n"
        "cOnNeCtIoN: X-HoP , x-Second, x-HoP\r\n"
        "x-HOP: nope\r\nX-Second: nope2\r\n"
        "X-Forwarded-For: 1.2.3.4\r\n"
        "x-original-forwarded-For: 5.6.7.8\r\n"
        "ForWaRdEd: for=1.2.3.4\r\n"
        "PrOxY-AuThOrIzAtIoN: Basic abc\r\n"
        "pRoXy-CoNnEcTiOn: keep-alive\r\n"
        "Te: trailers\r\nTrailer: X-Trailer\r\n"
        "Keep-Alive: timeout=1\r\n"
        "Content-Length: 7\r\nExpect: 100-continue\r\n"
        "X-Mixed-Case: Kept\r\n\r\n",
        {'p', 'a', 'y', 'l', 'o', 'a', 'd'});
    if (!result.has_value()) {
      co_return std::make_pair(std::string(), std::string());
    }
    co_return std::make_pair(
        result->status + result->headers +
            std::string(result->body.begin(), result->body.end()),
        captured);
  };
  const auto result = block_on(scenario());
  EXPECT_NE(result.first.find("HTTP/1.1 200 OK\r\n"), std::string::npos);
  EXPECT_NE(result.first.find("Content-Length: 5\r\n"), std::string::npos);
  EXPECT_NE(result.first.find("X-Order: first\r\nX-Order: second\r\n"),
            std::string::npos);
  EXPECT_NE(result.first.find("Cache-Control: public, max-age=60\r\n"),
            std::string::npos);
  EXPECT_NE(result.first.find("Vary: Accept-Encoding\r\n"),
            std::string::npos);
  EXPECT_EQ(result.first.find("x-hop"), std::string::npos);
  EXPECT_EQ(result.first.find("X-SECOND"), std::string::npos);
  EXPECT_EQ(result.first.find("KeEp-AlIvE"), std::string::npos);
  EXPECT_EQ(result.first.find("cAcHe-CoNtRoL"), std::string::npos);
  EXPECT_EQ(result.first.find("vArY"), std::string::npos);
  EXPECT_EQ(result.first.find("Connection:"), std::string::npos);
  EXPECT_NE(result.first.find("hello"), std::string::npos);

  EXPECT_NE(result.second.find("POST /mix HTTP/1.1\r\n"),
            std::string::npos);
  EXPECT_NE(result.second.find("Host: 127.0.0.1:" +
                               std::to_string(server.port) + "\r\n"),
            std::string::npos);
  EXPECT_NE(result.second.find("X-Mixed-Case: Kept\r\n"),
            std::string::npos);
  EXPECT_EQ(result.second.find("hOsT:"), std::string::npos);
  EXPECT_EQ(result.second.find("x-HOP:"), std::string::npos);
  EXPECT_EQ(result.second.find("X-Second:"), std::string::npos);
  EXPECT_EQ(result.second.find("X-Forwarded-For:"), std::string::npos);
  EXPECT_EQ(result.second.find("x-original-forwarded-For:"),
            std::string::npos);
  EXPECT_EQ(result.second.find("ForWaRdEd:"), std::string::npos);
  EXPECT_EQ(result.second.find("PrOxY-AuThOrIzAtIoN:"), std::string::npos);
  EXPECT_EQ(result.second.find("pRoXy-CoNnEcTiOn:"), std::string::npos);
  EXPECT_EQ(result.second.find("\r\nTe:"), std::string::npos);
  EXPECT_EQ(result.second.find("\r\nTrailer:"), std::string::npos);
  EXPECT_EQ(result.second.find("\r\nKeep-Alive:"), std::string::npos);
  EXPECT_EQ(result.second.find("\r\nExpect:"), std::string::npos);
  EXPECT_NE(result.second.find("Content-Length: 7\r\n"), std::string::npos);
  EXPECT_NE(result.second.find("payload"), std::string::npos);
  EXPECT_EQ(server.accepted.load(), 1);
}

/** @brief Replaces upstream cache headers with configured values. */
TEST(ReverseProxy, CacheHeadersOverrideUpstream) {
  UpstreamServer server;
  std::string captured;
  const std::string response =
      "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n"
      "Cache-Control: private, max-age=1\r\nVary: Origin\r\n\r\nok";
  auto scenario = [&]() -> Task<std::string> {
    EventLoop::current()->spawn(ServeOnce(&server, response, &captured));
    auto result = co_await Dispatch(
        ConfigText("/", "", server.url()) +
            "cache_control = public, max-age=600\n"
            "vary = Accept-Encoding\n",
        "GET /asset HTTP/1.1\r\nHost: local\r\n\r\n");
    if (!result.has_value()) {
      co_return std::string();
    }
    co_return result->headers;
  };
  const std::string headers = block_on(scenario());
  EXPECT_NE(headers.find("Cache-Control: public, max-age=600\r\n"),
            std::string::npos);
  EXPECT_NE(headers.find("Vary: Accept-Encoding\r\n"), std::string::npos);
  EXPECT_EQ(headers.find("private, max-age=1"), std::string::npos);
  EXPECT_EQ(headers.find("Vary: Origin"), std::string::npos);
}

/** @brief Replaces cache headers while streaming an upstream body. */
TEST(ReverseProxy, StreamingCacheHeadersOverrideUpstream) {
  UpstreamServer server;
  std::string captured;
  const std::string response =
      "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n"
      "Cache-Control: private\r\nVary: Origin\r\n\r\nok";
  auto scenario = [&]() -> Task<bool> {
    EventLoop::current()->spawn(ServeOnce(&server, response, &captured));
    auto result = co_await Dispatch(
        ConfigText("/", "", server.url(), "1048576", true) +
            "cache_control = no-store\nvary = Accept-Encoding\n",
        "GET /asset HTTP/1.1\r\nHost: local\r\n\r\n");
    if (!result.has_value() || result->stream == nullptr ||
        result->headers.find("Cache-Control: no-store\r\n") ==
            std::string::npos ||
        result->headers.find("Vary: Accept-Encoding\r\n") == std::string::npos ||
        result->headers.find("private") != std::string::npos ||
        result->headers.find("Vary: Origin") != std::string::npos) {
      co_return false;
    }
    for (;;) {
      auto chunk = co_await result->stream->next();
      if (!chunk.has_value()) co_return false;
      if (chunk.value().end) break;
    }
    co_return true;
  };
  EXPECT_TRUE(block_on(scenario()));
}

/** @brief Preserves configured origin query parameters when the client sends none. */
TEST(ReverseProxy, OriginQueryIsNeverDropped) {
  UpstreamServer server;
  std::string captured;
  auto scenario = [&]() -> Task<bool> {
    EventLoop::current()->spawn(ServeOnce(
        &server, "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n", &captured));
    auto result = co_await Dispatch(
        ConfigText("/", "", server.url() + "/base?origin=1"),
        "GET /items HTTP/1.1\r\nHost: local\r\n\r\n");
    co_return result.has_value();
  };
  EXPECT_TRUE(block_on(scenario()));
  EXPECT_NE(captured.find("GET /base/items?origin=1 HTTP/1.1\r\n"),
            std::string::npos);
}

/** @brief Selects distinct backends by strict host for the same prefix. */
TEST(ReverseProxy, HostRoutesPickDifferentBackends) {
  UpstreamServer first;
  UpstreamServer second;
  std::string first_capture;
  std::string second_capture;
  const auto response = [](const std::string& body) {
    return "HTTP/1.1 200 OK\r\nContent-Length: " +
           std::to_string(body.size()) + "\r\n\r\n" + body;
  };
  auto scenario = [&]() -> Task<std::pair<std::string, std::string>> {
    EventLoop::current()->spawn(
        ServeOnce(&first, response("one"), &first_capture));
    EventLoop::current()->spawn(
        ServeOnce(&second, response("two"), &second_capture));
    const std::string config =
        "[plugin.reverse_proxy.one]\nprefix = /\nhost = one.example\n"
        "url = " + first.url() + "\ntimeout_seconds = 2\n"
        "max_request_body_bytes = 10\nmax_response_bytes = 10\n"
        "[plugin.reverse_proxy.two]\nprefix = /\nhost = two.example\n"
        "url = " + second.url() + "\ntimeout_seconds = 2\n"
        "max_request_body_bytes = 10\nmax_response_bytes = 10\n";
    auto one = co_await Dispatch(
        config, "GET /same HTTP/1.1\r\nHost: one.example\r\n\r\n");
    auto two = co_await Dispatch(
        config, "GET /same HTTP/1.1\r\nHost: two.example:443\r\n\r\n");
    co_return std::make_pair(
        one.has_value() ? std::string(one->body.begin(), one->body.end())
                        : std::string(),
        two.has_value() ? std::string(two->body.begin(), two->body.end())
                        : std::string());
  };
  const auto result = block_on(scenario());
  EXPECT_EQ(result.first, "one");
  EXPECT_EQ(result.second, "two");
  EXPECT_EQ(first.accepted.load(), 1);
  EXPECT_EQ(second.accepted.load(), 1);
  EXPECT_NE(first_capture.find("Host: 127.0.0.1:" +
                               std::to_string(first.port)),
            std::string::npos);
  EXPECT_EQ(first_capture.find("Host: one.example"), std::string::npos);
}

/** @brief Forwards redirects without following them. */
TEST(ReverseProxy, DoesNotFollowRedirects) {
  UpstreamServer server;
  std::string captured;
  auto scenario = [&]() -> Task<std::string> {
    EventLoop::current()->spawn(ServeOnce(
        &server,
        "HTTP/1.1 302 Found\r\nLocation: http://example.invalid/\r\n"
        "Content-Length: 0\r\n\r\n",
        &captured));
    auto result = co_await Dispatch(
        ConfigText("/", "", server.url()),
        "GET /start HTTP/1.1\r\nHost: local\r\n\r\n");
    co_return result.has_value() ? result->status : std::string();
  };
  EXPECT_EQ(block_on(scenario()), "HTTP/1.1 302 Found\r\n");
  EXPECT_EQ(server.accepted.load(), 1);
}

/** @brief Does not wait for bodies that HEAD, 204, and 304 never carry. */
TEST(ReverseProxy, NoBodyStatusesAndHeadDoNotWait) {
  const auto run = [](const std::string& request,
                      const std::string& response) -> Task<std::string> {
    UpstreamServer server;
    std::string captured;
    EventLoop::current()->spawn(
        ServeOnce(&server, response, &captured, /*hold_open=*/true));
    auto result = co_await Dispatch(ConfigText("/", "", server.url()), request);
    if (!result.has_value()) {
      co_return std::string();
    }
    co_return result->status + result->headers;
  };

  const std::string head = block_on(run(
      "HEAD /head HTTP/1.1\r\nHost: local\r\n\r\n",
      "HTTP/1.1 200 OK\r\nContent-Length: 42\r\nX-Representation: yes\r\n\r\n"));
  EXPECT_NE(head.find("HTTP/1.1 200 OK"), std::string::npos);
  EXPECT_NE(head.find("Content-Length: 42"), std::string::npos);
  EXPECT_NE(head.find("X-Representation: yes"), std::string::npos);

  const std::string no_content = block_on(run(
      "GET /nc HTTP/1.1\r\nHost: local\r\n\r\n",
      "HTTP/1.1 204 No Content\r\nContent-Length: 42\r\n\r\n"));
  EXPECT_NE(no_content.find("HTTP/1.1 204 No Content"), std::string::npos);
  EXPECT_EQ(no_content.find("Content-Length"), std::string::npos);

  const std::string not_modified = block_on(run(
      "GET /nm HTTP/1.1\r\nHost: local\r\n\r\n",
      "HTTP/1.1 304 Not Modified\r\nContent-Length: 42\r\n\r\n"));
  EXPECT_NE(not_modified.find("HTTP/1.1 304 Not Modified"), std::string::npos);
  EXPECT_NE(not_modified.find("Content-Length: 42"), std::string::npos);
}

/** @brief Maps connect failures and oversized bodies to Bad Gateway. */
TEST(ReverseProxy, UpstreamFailuresBecomeBadGateway) {
  auto scenario = [&]() -> Task<std::string> {
    auto result = co_await Dispatch(
        ConfigText("/", "", "http://127.0.0.1:1"),
        "GET /x HTTP/1.1\r\nHost: local\r\n\r\n");
    co_return result.has_value() ? result->status : std::string();
  };
  EXPECT_EQ(block_on(scenario()), "HTTP/1.1 502 Bad Gateway\r\n");

  UpstreamServer server;
  std::string captured;
  auto oversize = [&]() -> Task<std::string> {
    EventLoop::current()->spawn(ServeOnce(
        &server,
        "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello", &captured));
    auto result = co_await Dispatch(
        ConfigText("/", "", server.url(), "3"),
        "GET /x HTTP/1.1\r\nHost: local\r\n\r\n");
    co_return result.has_value() ? result->status : std::string();
  };
  // The later max_response_bytes value replaces the default.
  EXPECT_EQ(block_on(oversize()), "HTTP/1.1 502 Bad Gateway\r\n");
}

/** @brief Decodes chunked input and reframes chunked upstream responses. */
TEST(ReverseProxy, ChunkedBodiesAreReframed) {
  UpstreamServer server;
  std::string captured;
  SocketPair client;
  auto scenario = [&]() -> Task<std::string> {
    EventLoop::current()->spawn(ServeOnce(
        &server,
        "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nX-Test: yes\r\n\r\n"
        "5\r\nhello\r\n6\r\n world\r\n0\r\nX-Trailer: ignored\r\n\r\n",
        &captured));
    const std::string wire =
        "POST /chunk HTTP/1.1\r\nHost: local\r\n"
        "Transfer-Encoding: chunked\r\n\r\n"
        "7\r\npayload\r\n0\r\n\r\n";
    auto written = co_await write_all(client.second(), wire.data(), wire.size(),
                                      std::nullopt);
    if (!written.has_value()) co_return std::string();
    ronfire::BufferedReader reader(client.first());
    auto parsed = co_await reader.read_next(
        std::nullopt, ronfire::RequestBodyPolicy::Allow);
    if (!(parsed.has_value() && parsed.value().has_value())) {
      co_return std::string();
    }
    auto body = co_await reader.read_body(
        *parsed.value(), 1024, Clock::now() + std::chrono::seconds(2));
    if (!body.has_value()) co_return std::string();
    parsed.value()->body = std::move(body.value());
    auto result = co_await DispatchParsed(
        ConfigText("/", "", server.url()), std::move(*parsed.value()));
    if (!result.has_value()) co_return std::string();
    co_return result->status + result->headers +
              std::string(result->body.begin(), result->body.end());
  };
  const std::string result = block_on(scenario());
  EXPECT_NE(result.find("HTTP/1.1 200 OK"), std::string::npos);
  EXPECT_NE(result.find("Content-Length: 11"), std::string::npos);
  EXPECT_NE(result.find("X-Test: yes"), std::string::npos);
  EXPECT_NE(result.find("hello world"), std::string::npos);
  EXPECT_EQ(result.find("Transfer-Encoding"), std::string::npos);
  EXPECT_NE(captured.find("Content-Length: 7"), std::string::npos);
  EXPECT_EQ(captured.find("Transfer-Encoding"), std::string::npos);
  EXPECT_NE(captured.find("payload"), std::string::npos);
}

/** @brief Refuses protocol upgrades instead of tunnelling. */
TEST(ReverseProxy, RejectsUpgrade) {
  UpstreamServer server;
  std::string captured;
  auto scenario = [&]() -> Task<std::string> {
    EventLoop::current()->spawn(ServeOnce(
        &server,
        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n"
        "Connection: Upgrade\r\n\r\n",
        &captured));
    auto result = co_await Dispatch(
        ConfigText("/", "", server.url()),
        "GET /ws HTTP/1.1\r\nHost: local\r\nConnection: Upgrade\r\n"
        "Upgrade: websocket\r\n\r\n");
    co_return result.has_value() ? result->status : std::string();
  };
  EXPECT_EQ(block_on(scenario()), "HTTP/1.1 502 Bad Gateway\r\n");
  EXPECT_EQ(captured.find("Upgrade:"), std::string::npos);
  EXPECT_NE(captured.find("Connection: keep-alive"), std::string::npos);
}

/** @brief Leaves a non-101 backend answer on the ordinary response path. */
TEST(ReverseProxy, WebSocketNonSwitchingResponsePassesThrough) {
  UpstreamServer server;
  std::string captured;
  auto scenario = [&]() -> Task<std::optional<ronfire::PluginDispatchResult>> {
    EventLoop::current()->spawn(ServeOnce(
        &server,
        "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n"
        "Content-Type: text/plain\r\n\r\nok",
        &captured));
    co_return co_await DispatchResult(
        ConfigText("/ws", "", server.url()),
        WebSocketRequest("/ws",
                         "Sec-WebSocket-Protocol: chat\r\nX-Keep: yes\r\n"));
  };
  const auto result = block_on(scenario());
  ASSERT_TRUE(result.has_value());
  EXPECT_FALSE(result->upgrade.has_value());
  EXPECT_EQ(result->response.status, "HTTP/1.1 200 OK\r\n");
  EXPECT_EQ(std::string(result->response.body.begin(),
                        result->response.body.end()),
            "ok");
  EXPECT_NE(captured.find("Upgrade: websocket\r\n"), std::string::npos);
  EXPECT_NE(captured.find("Connection: Upgrade\r\n"), std::string::npos);
  EXPECT_NE(captured.find("Sec-WebSocket-Protocol: chat\r\n"),
            std::string::npos);
  EXPECT_NE(captured.find("X-Keep: yes\r\n"), std::string::npos);
  EXPECT_NE(captured.find("Host: 127.0.0.1:" +
                          std::to_string(server.port) + "\r\n"),
            std::string::npos);
  EXPECT_EQ(captured.find("Host: local\r\n"), std::string::npos);
  EXPECT_EQ(server.accepted.load(), 1);
}

/** @brief Leaves an accepted upgrade connection outside the idle pool. */
TEST(ReverseProxy, WebSocketUpgradeNeverPools) {
  UpstreamServer server;
  std::string captured;
  const auto before = ronfire::upstream::default_connection_pool().stats();
  const std::size_t idle_before =
      ronfire::upstream::default_connection_pool().idle_count();
  auto scenario = [&]() -> Task<std::optional<ronfire::PluginDispatchResult>> {
    EventLoop::current()->spawn(ServeOnce(
        &server,
        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n"
        "Connection: Upgrade\r\n"
        "Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n",
        &captured));
    co_return co_await DispatchResult(
        ConfigText("/ws", "", server.url()), WebSocketRequest("/ws"));
  };
  const auto result = block_on(scenario());
  ASSERT_TRUE(result.has_value());
  EXPECT_TRUE(result->upgrade.has_value());
  const auto after = ronfire::upstream::default_connection_pool().stats();
  EXPECT_EQ(after.released, before.released);
  EXPECT_EQ(ronfire::upstream::default_connection_pool().idle_count(),
            idle_before);
  EXPECT_EQ(server.accepted.load(), 1);
}

/** @brief Rejects a malformed backend 101 instead of starting a relay. */
TEST(ReverseProxy, WebSocketMalformedBackend101BecomesBadGateway) {
  UpstreamServer server;
  std::string captured;
  auto scenario = [&]() -> Task<std::optional<ronfire::PluginDispatchResult>> {
    EventLoop::current()->spawn(ServeOnce(
        &server,
        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n"
        "Connection: Upgrade\r\n"
        "Sec-WebSocket-Accept: AAAAAAAAAAAAAAAAAAAAAAAAAAA=\r\n\r\n",
        &captured));
    co_return co_await DispatchResult(
        ConfigText("/ws", "", server.url()), WebSocketRequest("/ws"));
  };
  const auto result = block_on(scenario());
  ASSERT_TRUE(result.has_value());
  EXPECT_FALSE(result->upgrade.has_value());
  EXPECT_EQ(result->response.status, "HTTP/1.1 502 Bad Gateway\r\n");
  EXPECT_EQ(server.accepted.load(), 1);
}

/** @brief Requires route authentication before any WebSocket probe. */
TEST(ReverseProxy, WebSocketAuthGatesBeforeUpstreamContact) {
  UpstreamServer server;
  std::string captured;
  const std::string config =
      ConfigText("/ws", "", server.url()) + "auth_sha256 = " + kAuthVerifier +
      "\nauth_realm = Private API\n";
  auto scenario = [&]() -> Task<std::optional<ronfire::PluginDispatchResult>> {
    co_return co_await DispatchResult(config, WebSocketRequest("/ws"));
  };
  const auto result = block_on(scenario());
  ASSERT_TRUE(result.has_value());
  EXPECT_FALSE(result->upgrade.has_value());
  EXPECT_EQ(result->response.status, "HTTP/1.1 401 Unauthorized\r\n");
  EXPECT_EQ(server.accepted.load(), 0);
  EXPECT_TRUE(captured.empty());
}

/** @brief Rejects CONNECT and invalid local targets. */
TEST(ReverseProxy, RejectsUnsupportedMethodsAndTargets) {
  UpstreamServer server;
  std::string captured;
  auto scenario = [&]() -> Task<bool> {
    auto routes = ronfire::RouteConfig::parse(
        ConfigText("/", "", server.url()));
    auto handler = routes.match_for("/x", "local");
    if (!handler.has_value()) {
      co_return false;
    }
    co_return !(*handler)->accepts_method("CONNECT") &&
              (*handler)->accepts_method("PATCH") &&
              (*handler)->accepts_method("DELETE");
  };
  EXPECT_TRUE(block_on(scenario()));
}

/** @brief Decodes and streams a chunked upstream body before completion. */
TEST(ReverseProxy, StreamsChunkedUpstreamFirstChunk) {
  EXPECT_TRUE(block_on(CheckUpstreamStream(
      "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n"
      "Transfer-Encoding: chunked\r\n\r\n4\r\none\n\r\n",
      "4\r\ntwo\n\r\n0\r\n\r\n")));
}

/** @brief Streams a known-length upstream body before completion. */
TEST(ReverseProxy, StreamsContentLengthUpstreamFirstChunk) {
  EXPECT_TRUE(block_on(CheckUpstreamStream(
      "HTTP/1.1 200 OK\r\nContent-Length: 8\r\n\r\none\n", "two\n")));
}

/** @brief Streams a close-delimited HTTP/1.0 upstream body. */
TEST(ReverseProxy, StreamsCloseDelimitedUpstreamFirstChunk) {
  EXPECT_TRUE(block_on(CheckUpstreamStream(
      "HTTP/1.0 200 OK\r\n\r\none\n", "two\n")));
}

/** @brief Streams chunked SSE bytes through the plugin before completion. */
TEST(ReverseProxy, StreamsChunkedProxyFirstChunk) {
  EXPECT_TRUE(block_on(CheckProxyStream(
      "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n"
      "Transfer-Encoding: chunked\r\n\r\n4\r\none\n\r\n",
      "4\r\ntwo\n\r\n0\r\n\r\n", "HTTP/1.1", false, true, false)));
}

/** @brief Preserves a known upstream length in streaming mode. */
TEST(ReverseProxy, StreamsContentLengthProxyFirstChunk) {
  EXPECT_TRUE(block_on(CheckProxyStream(
      "HTTP/1.1 200 OK\r\nContent-Length: 8\r\n\r\none\n", "two\n",
      "HTTP/1.1", true, false, false)));
}

/** @brief Uses close-delimited downstream framing for an HTTP/1.0 client. */
TEST(ReverseProxy, StreamsCloseDelimitedToHttp10) {
  EXPECT_TRUE(block_on(CheckProxyStream(
      "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\none\n\r\n",
      "4\r\ntwo\n\r\n0\r\n\r\n", "HTTP/1.0", false, false, true)));
}

/** @brief Cancellation wakes a producer blocked on an idle upstream. */
TEST(ReverseProxy, CancelsIdleUpstreamStream) {
  EXPECT_TRUE(block_on(CheckProducerCancellation()));
}

/** @brief Streaming keeps the auth gate and strips the credential upstream. */
TEST(ReverseProxy, StreamingAuthChecksAndStripsBeforeUpstream) {
  UpstreamServer server;
  bool finished = false;
  std::string captured;
  const std::string config =
      ConfigText("/", "", server.url(), "1048576", true) +
      "auth_sha256 = " + kAuthVerifier + "\nauth_realm = Private API\n";
  auto scenario = [&]() -> Task<bool> {
    auto denied = co_await Dispatch(
        config, "GET /private HTTP/1.1\r\nHost: local\r\n\r\n");
    if (!denied.has_value() ||
        denied->status != "HTTP/1.1 401 Unauthorized\r\n" ||
        server.accepted.load() != 0) {
      co_return false;
    }
    EventLoop::current()->spawn(ServeScripted(
        &server,
        "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\none\n\r\n",
        "4\r\ntwo\n\r\n0\r\n\r\n", &finished, &captured));
    auto accepted = co_await Dispatch(
        config, "GET /private HTTP/1.1\r\nHost: local\r\nAuthorization: " +
                    std::string(kAuthValue) + "\r\n\r\n");
    if (!accepted.has_value() || accepted->stream == nullptr || finished) {
      co_return false;
    }
    auto first = co_await accepted->stream->next();
    if (!first.has_value() ||
        std::string(first.value().data.begin(), first.value().data.end()) !=
            "one\n") {
      co_return false;
    }
    co_await sleep(std::chrono::milliseconds(250));
    std::string body = "one\n";
    for (;;) {
      auto chunk = co_await accepted->stream->next();
      if (!chunk.has_value()) {
        co_return false;
      }
      body.append(chunk.value().data.begin(), chunk.value().data.end());
      if (chunk.value().end) {
        break;
      }
    }
    co_return finished && body == "one\ntwo\n" &&
              captured.find("Authorization") == std::string::npos;
  };
  EXPECT_TRUE(block_on(scenario()));
}
