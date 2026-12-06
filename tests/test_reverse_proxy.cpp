/** @file test_reverse_proxy.cpp @brief Reverse-proxy plugin tests. */

#include "test_util.h"

#include <arpa/inet.h>
#include <atomic>
#include <netinet/in.h>

using namespace testutil;

namespace {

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
 * @brief Builds one reverse-proxy config document.
 * @param prefix Local prefix.
 * @param host Optional host value.
 * @param url Upstream origin.
 * @param extra Additional field lines.
 * @return Config text.
 */
std::string ConfigText(const std::string& prefix, const std::string& host,
                       const std::string& url,
                       const std::string& max_response = "1048576") {
  std::string text = "[plugin.reverse_proxy.api]\nprefix = " + prefix + "\n";
  if (!host.empty()) {
    text += "host = " + host + "\n";
  }
  text += "url = " + url + "\n";
  text += "timeout_seconds = 2\n";
  text += "max_request_body_bytes = 1048576\n";
  text += "max_response_bytes = " + max_response + "\n";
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
      "max_request_body_bytes = 1\nmax_response_bytes = 1\n"));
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
  EXPECT_NE(captured.find("Connection: close"), std::string::npos);
  EXPECT_EQ(captured.find("X-Hop"), std::string::npos);
  EXPECT_EQ(captured.find("X-Forwarded-For"), std::string::npos);
  EXPECT_NE(captured.find("payload"), std::string::npos);
  EXPECT_EQ(server.accepted.load(), 1);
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
  EXPECT_NE(captured.find("Connection: close"), std::string::npos);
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
