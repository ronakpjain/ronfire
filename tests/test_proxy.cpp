/** @file test_proxy.cpp @brief Proxy plugin tests. */

#include "test_util.h"

#include <arpa/inet.h>
#include <atomic>
#include <netinet/in.h>

using namespace testutil;

namespace {

/** @brief Owns an ephemeral loopback TCP listener for canned-response tests. */
struct UpstreamServer {
  int listener = -1;           ///< Owned listening descriptor.
  int port = 0;                ///< Ephemeral port assigned by the kernel.
  std::atomic<int> accepted{0}; ///< Number of accepted connections.
  UpstreamServer() {
    listener = ::socket(AF_INET, SOCK_STREAM, 0);
    EXPECT_GE(listener, 0);
    sockaddr_in address{};
    address.sin_family = AF_INET;
    address.sin_addr.s_addr = htonl(0x7F000001u);  // 127.0.0.1
    address.sin_port = 0;
    EXPECT_TRUE(::bind(listener, reinterpret_cast<const sockaddr*>(&address),
                       sizeof(address)) == 0);
    EXPECT_TRUE(::listen(listener, 16) == 0);
    socklen_t len = sizeof(address);
    EXPECT_TRUE(
        ::getsockname(listener, reinterpret_cast<sockaddr*>(&address), &len) ==
        0);
    port = ntohs(address.sin_port);
    set_nonblocking(listener);
  }
  ~UpstreamServer() {
    if (listener >= 0) ::close(listener);
  }
  UpstreamServer(const UpstreamServer&) = delete;
  UpstreamServer& operator=(const UpstreamServer&) = delete;
};

/**
 * @brief Serves canned responses in sequence, using a new connection for each.
 * @param listener Borrowed loopback listener.
 * @param responses Raw HTTP responses to write in order.
 * @param accepted Counter incremented for each accepted connection.
 * @param good_paths Optional counter for requests starting with @c GET followed
 *                   by a slash-prefixed target.
 * @param requests Optional capture of the actual upstream requests.
 * @return A task that ends after the responses are sent or accept fails.
 */
Task<void> ServeMany(int listener, std::vector<std::string> responses,
                     std::atomic<int>* accepted,
                     std::atomic<int>* good_paths = nullptr,
                     std::vector<std::string>* requests = nullptr) {
  for (const auto& response : responses) {
    auto connection = co_await ronfire::accept_once(listener, std::nullopt);
    if (!connection.has_value()) {
      co_return;
    }
    accepted->fetch_add(1);
    char buffer[4096];
    std::string discarded;
    auto deadline = Clock::now() + std::chrono::seconds(2);
    while (discarded.find("\r\n\r\n") == std::string::npos) {
      auto got = co_await read_once(connection.value(), buffer, sizeof(buffer),
                                   deadline);
      if (!got.has_value() || got.value() == 0) {
        break;
      }
      discarded.append(buffer, static_cast<std::size_t>(got.value()));
    }
    // Count well-formed targets so a broken fetch (empty path) fails loudly.
    if (good_paths != nullptr && discarded.rfind("GET /", 0) == 0) {
      good_paths->fetch_add(1);
    }
    if (requests) requests->push_back(discarded);
    co_await write_all(connection.value(), response.data(), response.size(),
                       std::nullopt);
    ::close(connection.value());
  }
  co_return;
}

/**
 * @brief Builds a proxy route for a loopback test.
 * @param url Fixed upstream URL.
 * @param cache_seconds TTL as a config value; defaults to disabled caching.
 * @return Route configuration with a proxy at @c /api/item.
 */
ronfire::RouteConfig LoadProxyConfig(
    const std::string& url, const std::string& cache_seconds = "0") {
  const std::string contents = "[plugin.proxy.one]\n"
                               "route = /api/item\n"
                               "url = " +
                               url +
                               "\n"
                               "content_type = application/json\n"
                               "cache_seconds = " +
                               cache_seconds +
                               "\n"
                               "timeout_seconds = 5\n"
                               "max_bytes = 1048576\n";
  return ronfire::RouteConfig::parse(contents);
}

/**
 * @brief Sends one canned upstream response through a fresh proxy route.
 * @param server Loopback upstream server.
 * @param response Raw HTTP response to write.
 * @param max_bytes Configured body limit as decimal text.
 * @return A task yielding the local status line and response body.
 */
Task<std::pair<std::string, std::string>> FetchCanned(
    UpstreamServer& server, std::string response,
    const std::string& max_bytes = "1048576") {
  EventLoop::current()->spawn(ServeMany(
      server.listener, std::vector<std::string>{std::move(response)},
      &server.accepted));
  const std::string contents =
      "[plugin.proxy.one]\nroute = /api/item\nurl = http://127.0.0.1:" +
      std::to_string(server.port) +
      "/item\ncontent_type = text/plain\ncache_seconds = 0\n"
      "timeout_seconds = 5\nmax_bytes = " +
      max_bytes + "\n";
  auto routes = ronfire::RouteConfig::parse(contents);
  ronfire::TtlCache cache;
  auto result = co_await ronfire::dispatch_request(
      routes, parse_http_request("GET /api/item HTTP/1.1\r\n\r\n").value(),
      cache);
  if (!result) co_return std::make_pair(std::string(), std::string());
  co_return std::make_pair(
      result->status, std::string(result->body.begin(), result->body.end()));
}

}  // namespace
/** @brief Accepts a complete config and rejects invalid routes, URLs, and fields. */
TEST(Proxy, FactoryValidation) {
  const std::string valid =
      "[plugin.proxy.one]\n"
      "route = /api/item\n"
      "url = http://127.0.0.1/item\n"
      "content_type = text/plain\n"
      "cache_seconds = 0\n"
      "timeout_seconds = 1\n"
      "max_bytes = 10\n";
  EXPECT_NO_THROW(ronfire::RouteConfig::parse(valid));
  const auto bad = [](const std::string& contents) {
    try {
      ronfire::RouteConfig::parse(contents);
      return false;
    } catch (const ronfire::ConfigError&) {
      return true;
    }
  };
  EXPECT_TRUE(bad("[plugin.proxy.one]\nroute=/a\nurl=http://x/\n"
                  "content_type=text/plain\ncache_seconds=0\n"
                  "timeout_seconds=1\nmax_bytes=10\nunknown=1\n"));
  EXPECT_TRUE(bad("[plugin.proxy.one]\nroute=/a\nurl=ftp://x/\n"
                  "content_type=text/plain\ncache_seconds=0\n"
                  "timeout_seconds=1\nmax_bytes=10\n"));
  EXPECT_TRUE(bad("[plugin.proxy.one]\nroute=/a\nurl=http://user@x/\n"
                  "content_type=text/plain\ncache_seconds=0\n"
                  "timeout_seconds=1\nmax_bytes=10\n"));
  EXPECT_TRUE(bad("[plugin.proxy.one]\nroute=/a\nurl=http://x/\n"
                  "content_type=text/plain\ncache_seconds=0\n"
                  "timeout_seconds=0\nmax_bytes=10\n"));
  EXPECT_TRUE(bad("[plugin.proxy.one]\nroute=relative\nurl=http://x/\n"
                  "content_type=text/plain\ncache_seconds=0\n"
                  "timeout_seconds=1\nmax_bytes=10\n"));
  EXPECT_TRUE(bad("[plugin.proxy.one]\nroute=/a\nurl=http://x/\n"
                  "content_type=text/plain\ncache_seconds=0\n"
                  "validators=true\ntimeout_seconds=1\nmax_bytes=10\n"));
  EXPECT_TRUE(bad("[plugin.proxy.one]\nroute=/a\nurl=http://x/\n"
                  "content_type=text/plain\ncache_seconds=10\n"
                  "validators=yes\ntimeout_seconds=1\nmax_bytes=10\n"));
  EXPECT_TRUE(bad("[plugin.proxy.one]\nroute=/a\nurl=http://x/\n"
                  "content_type=text/plain\ncache_seconds=0\n"
                  "cache_control=\ntimeout_seconds=1\nmax_bytes=10\n"));
  EXPECT_TRUE(bad("[plugin.proxy.one]\nroute=/a\nurl=http://x/\n"
                  "content_type=text/plain\ncache_seconds=0\n"
                  "vary=\ntimeout_seconds=1\nmax_bytes=10\n"));
}

/** @brief Requires configured credentials before cache use or an upstream fetch. */
TEST(Proxy, BasicAuthProtectsRoute) {
  UpstreamServer server;
  const std::string url =
      "http://127.0.0.1:" + std::to_string(server.port) + "/item";
  const std::string contents =
      "[plugin.proxy.one]\nroute = /api/item\nurl = " + url +
      "\ncontent_type = text/plain\ncache_seconds = 60\n"
      "timeout_seconds = 5\nmax_bytes = 1024\n"
      "auth_sha256 = "
      "bf2ce2b5e0808510985713125d440d62d32d6f4ad2a46b929ecb7149cef8b915\n";
  const std::string authorization =
      "Authorization: Basic "
      "b3BlcmF0b3I6MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWYwMTIzNDU2Nzg5YWJj"
      "ZGVmMDEyMzQ1Njc4OWFiY2RlZg==";

  auto scenario = [&]() -> Task<std::pair<std::string, std::string>> {
    EventLoop::current()->spawn(ServeMany(
        server.listener,
        {"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"},
        &server.accepted));
    auto routes = ronfire::RouteConfig::parse(contents);
    ronfire::TtlCache cache;
    auto denied = co_await ronfire::dispatch_request(
        routes, parse_http_request("GET /api/item HTTP/1.1\r\n\r\n").value(),
        cache);
    auto allowed = co_await ronfire::dispatch_request(
        routes,
        parse_http_request("GET /api/item HTTP/1.1\r\n" + authorization +
                           "\r\n\r\n")
            .value(),
        cache);
    co_return std::make_pair(denied->status, allowed->status);
  };

  const auto result = block_on(scenario());
  EXPECT_EQ(result.first, "HTTP/1.1 401 Unauthorized\r\n");
  EXPECT_EQ(result.second, "HTTP/1.1 200 OK\r\n");
  EXPECT_EQ(server.accepted.load(), 1);
}

/** @brief Checks the first fetch, a fresh cache hit, and 502 for an uncached 404. */
TEST(Proxy, LoopbackFetchCacheAndErrors) {
  UpstreamServer server;
  std::atomic<int> good_paths{0};
  const std::string body = "{\"ok\":true}";
  const std::string canned = "HTTP/1.1 200 OK\r\nContent-Length: " +
                             std::to_string(body.size()) +
                             "\r\nContent-Type: application/json\r\n\r\n" + body;
  const std::string url =
      "http://127.0.0.1:" + std::to_string(server.port) + "/item";
  auto scenario = [&]() -> Task<std::pair<std::string, int>> {
    EventLoop::current()->spawn(
        ServeMany(server.listener, {canned}, &server.accepted, &good_paths));
    auto routes = LoadProxyConfig(url, "60");
    ronfire::TtlCache cache;
    auto first = co_await ronfire::dispatch_request(
        routes, parse_http_request("GET /api/item HTTP/1.1\r\n\r\n").value(),
        cache);
    // Upstream is exhausted after one connection; the second hit must come
    // from the cache.
    auto second = co_await ronfire::dispatch_request(
        routes, parse_http_request("GET /api/item HTTP/1.1\r\n\r\n").value(),
        cache);
    const std::string text = std::string(first->body.begin(), first->body.end());
    co_return std::make_pair(text, server.accepted.load());
  };
  const auto result = block_on(scenario());
  EXPECT_EQ(result.first, body);
  EXPECT_EQ(result.second, 1);
  EXPECT_EQ(good_paths.load(), 1);

  // Upstream 404 without cache maps to 502.
  UpstreamServer missing;
  auto missing_scenario = [&]() -> Task<bool> {
    EventLoop::current()->spawn(ServeMany(
        missing.listener,
        {"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n"},
        &missing.accepted));
    auto routes = LoadProxyConfig(
        "http://127.0.0.1:" + std::to_string(missing.port) + "/nope", "0");
    ronfire::TtlCache cache;
    auto response = co_await ronfire::dispatch_request(
        routes, parse_http_request("GET /api/item HTTP/1.1\r\n\r\n").value(),
        cache);
    co_return response.has_value() &&
              response->status.rfind("HTTP/1.1 502", 0) == 0;
  };
  EXPECT_TRUE(block_on(missing_scenario()));

}

/** @brief Serves configured cache headers and local conditional 304s. */
TEST(Proxy, DownstreamCacheControlsAndValidators) {
  UpstreamServer server;
  const std::string url =
      "http://127.0.0.1:" + std::to_string(server.port) + "/item";
  const std::string contents =
      "[plugin.proxy.one]\nroute = /api/item\nurl = " + url +
      "\ncontent_type = text/plain\ncache_seconds = 60\n"
      "cache_control = public, max-age=60\nvary = Accept-Encoding\n"
      "validators = true\ntimeout_seconds = 5\nmax_bytes = 1024\n";
  const std::string date = "Wed, 21 Oct 2015 07:28:00 GMT";
  auto scenario = [&]() -> Task<bool> {
    EventLoop::current()->spawn(ServeMany(
        server.listener,
        {"HTTP/1.1 200 OK\r\nETag: \"v1\"\r\nLast-Modified: " + date +
         "\r\nContent-Length: 3\r\n\r\nold"},
        &server.accepted));
    auto routes = ronfire::RouteConfig::parse(contents);
    ronfire::TtlCache cache;
    auto first = co_await ronfire::dispatch_request(
        routes, parse_http_request("GET /api/item HTTP/1.1\r\n\r\n").value(),
        cache);
    if (!first || first->status != "HTTP/1.1 200 OK\r\n") co_return false;
    if (first->headers.find("Cache-Control: public, max-age=60\r\n") ==
            std::string::npos ||
        first->headers.find("Vary: Accept-Encoding\r\n") == std::string::npos ||
        first->headers.find("ETag: \"v1\"\r\n") == std::string::npos ||
        first->headers.find("Last-Modified: " + date + "\r\n") ==
            std::string::npos) {
      co_return false;
    }

    auto etag_hit = co_await ronfire::dispatch_request(
        routes,
        parse_http_request("GET /api/item HTTP/1.1\r\nIf-None-Match: \"v1\""
                           "\r\n\r\n")
            .value(),
        cache);
    if (!etag_hit || etag_hit->status != "HTTP/1.1 304 Not Modified\r\n" ||
        !etag_hit->body.empty() ||
        etag_hit->headers.find("ETag: \"v1\"\r\n") == std::string::npos ||
        etag_hit->headers.find("Cache-Control: public, max-age=60\r\n") ==
            std::string::npos) {
      co_return false;
    }

    auto date_hit = co_await ronfire::dispatch_request(
        routes,
        parse_http_request("GET /api/item HTTP/1.1\r\nIf-Modified-Since: " +
                           date + "\r\n\r\n")
            .value(),
        cache);
    if (!date_hit || date_hit->status != "HTTP/1.1 304 Not Modified\r\n") {
      co_return false;
    }

    auto miss = co_await ronfire::dispatch_request(
        routes,
        parse_http_request("GET /api/item HTTP/1.1\r\nIf-None-Match: \"v0\""
                           "\r\n\r\n")
            .value(),
        cache);
    co_return miss && miss->status == "HTTP/1.1 200 OK\r\n" &&
              std::string(miss->body.begin(), miss->body.end()) == "old" &&
              server.accepted.load() == 1;
  };
  EXPECT_TRUE(block_on(scenario()));
}

/** @brief Simulate TTL expiry without sleeping or losing validators. */
void ExpireItem(ronfire::TtlCache& cache) {
  auto current = cache.lookup("/api/item");
  ASSERT_TRUE(current);
  auto expired = std::make_shared<ronfire::TtlCache::Entry>(*current);
  expired->expires_at = Clock::now();
  cache.replace("/api/item", current, expired);
}

TEST(Proxy, RevalidatesExpiredEntriesAndEvictsRemovedFiles) {
  UpstreamServer server;
  std::vector<std::string> requests;
  const std::string url = "http://127.0.0.1:" + std::to_string(server.port) + "/latest";
  const std::string config = "[plugin.proxy.one]\nroute=/api/item\nurl=" + url +
      "\ncontent_type=text/plain\ntimeout_seconds=2\nmax_bytes=64\nrevalidate=true\n";
  EXPECT_THROW(ronfire::RouteConfig::parse(config + "cache_seconds=0\n"), ronfire::ConfigError);
  const std::string date = "Wed, 21 Oct 2015 07:28:00 GMT";
  const std::string unchanged = "HTTP/1.1 304 Not Modified\r\n\r\n";
  const std::string failure = "HTTP/1.1 503 Unavailable\r\nContent-Length: 0\r\n\r\n";
  auto scenario = [&]() -> Task<bool> {
    EventLoop::current()->spawn(ServeMany(server.listener, {
        "HTTP/1.1 200 OK\r\nETag: \"v1\"\r\nContent-Length: 3\r\n\r\nold",
        unchanged,
        "HTTP/1.1 200 OK\r\nLast-Modified: " + date + "\r\nContent-Length: 3\r\n\r\nnew",
        unchanged, failure,
        "HTTP/1.1 410 Gone\r\nContent-Length: 0\r\n\r\n", failure},
        &server.accepted, nullptr, &requests));
    auto routes = ronfire::RouteConfig::parse(config + "cache_seconds=300\n");
    ronfire::TtlCache cache;
    const auto request = parse_http_request("GET /api/item HTTP/1.1\r\n\r\n").value();
    int count = 0;
    for (const auto* expected : {"old", "old", "new", "new", "new", "", ""}) {
      if (cache.lookup("/api/item")) ExpireItem(cache);
      auto response = co_await ronfire::dispatch_request(routes, request, cache);
      if (!response) co_return false;
      ++count;
      if (*expected) {
        EXPECT_EQ(std::string(response->body.begin(), response->body.end()), expected);
        EXPECT_NE(response->headers.find("Cache-Control: no-cache"), std::string::npos);
        if (count <= 4) {
          auto hit = co_await ronfire::dispatch_request(routes, request, cache);
          if (!hit || hit->body != response->body || server.accepted != count) co_return false;
        }
      } else {
        EXPECT_TRUE(response->status.starts_with("HTTP/1.1 502"));
        EXPECT_FALSE(cache.lookup("/api/item"));
      }
    }
    co_return true;
  };
  ASSERT_TRUE(block_on(scenario()));
  ASSERT_EQ(requests.size(), 7u);
  EXPECT_NE(requests[1].find("If-None-Match: \"v1\"\r\n"), std::string::npos);
  EXPECT_NE(requests[3].find("If-Modified-Since: " + date), std::string::npos);
  EXPECT_EQ(requests[3].find("If-None-Match"), std::string::npos);
  EXPECT_EQ(requests[6].find("If-Modified-Since"), std::string::npos);
}

TEST(Proxy, ConcurrentRefreshUsesOneUpstreamRequest) {
  UpstreamServer server;
  auto routes = ronfire::RouteConfig::parse(
      "[plugin.proxy.one]\nroute=/api/item\nurl=http://127.0.0.1:" +
      std::to_string(server.port) + "/latest\ncontent_type=text/plain\n"
      "cache_seconds=15\nrevalidate=true\ntimeout_seconds=2\nmax_bytes=64\n");
  ronfire::TtlCache cache;
  cache.put("/api/item", {'o', 'l', 'd'}, std::chrono::seconds(0));
  const auto request = parse_http_request("GET /api/item HTTP/1.1\r\n\r\n").value();
  int finished = 0;
  auto get = [&]() -> Task<void> {
    auto response = co_await ronfire::dispatch_request(routes, request, cache);
    if (response) {
      EXPECT_EQ(std::string(response->body.begin(), response->body.end()), "new");
    } else {
      ADD_FAILURE() << "missing proxy response";
    }
    ++finished;
  };
  auto scenario = [&]() -> Task<bool> {
    EventLoop::current()->spawn(ServeMany(server.listener,
        {"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nnew"}, &server.accepted));
    for (int i = 0; i < 8; ++i) EventLoop::current()->spawn(get());
    while (finished < 8) co_await ronfire::runtime::sleep(std::chrono::milliseconds(5));
    co_return server.accepted == 1;
  };
  EXPECT_TRUE(block_on(scenario()));
}

TEST(Proxy, ChangedRedirectDoesNotReuseOldValidator) {
  UpstreamServer server;
  std::vector<std::string> requests;
  const std::string origin = "http://127.0.0.1:" + std::to_string(server.port);
  const std::string redirect = "HTTP/1.1 302 Found\r\nLocation: " + origin;
  const std::string body = "HTTP/1.1 200 OK\r\nETag: \"1\"\r\nContent-Length: 1\r\n\r\n";
  auto scenario = [&]() -> Task<bool> {
    EventLoop::current()->spawn(ServeMany(server.listener, {
        redirect + "/v1\r\n\r\n", body + "a", redirect + "/v2\r\n\r\n", body + "b"},
        &server.accepted, nullptr, &requests));
    auto routes = ronfire::RouteConfig::parse(
        "[plugin.proxy.one]\nroute=/api/item\nurl=" + origin + "/latest\n"
        "content_type=text/plain\ncache_seconds=300\nrevalidate=true\n"
        "timeout_seconds=2\nmax_bytes=64\n");
    ronfire::TtlCache cache;
    const auto request = parse_http_request("GET /api/item HTTP/1.1\r\n\r\n").value();
    for (char expected : {'a', 'b'}) {
      if (expected == 'b') ExpireItem(cache);
      auto result = co_await ronfire::dispatch_request(routes, request, cache);
      if (!result || result->body.size() != 1 || result->body.front() != expected) {
        co_return false;
      }
    }
    co_return true;
  };
  ASSERT_TRUE(block_on(scenario()));
  ASSERT_EQ(requests.size(), 4u);
  for (auto& request : requests) EXPECT_EQ(request.find("If-None-Match"), std::string::npos);
}

/** @brief Follows a redirect to the original host, allowed by default. */
TEST(Proxy, RedirectFollowsAllowlistedHost) {
  UpstreamServer server;
  std::atomic<int> good_paths{0};
  const std::string final_url =
      "http://127.0.0.1:" + std::to_string(server.port) + "/final";
  const std::string redirect = "HTTP/1.1 302 Found\r\nLocation: " + final_url +
                               "\r\nContent-Length: 0\r\n\r\n";
  const std::string done = "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nfinal";
  auto scenario = [&]() -> Task<std::string> {
    EventLoop::current()->spawn(
        ServeMany(server.listener, {redirect, done}, &server.accepted,
                  &good_paths));
    auto routes = LoadProxyConfig(
        "http://127.0.0.1:" + std::to_string(server.port) + "/start", "0");
    ronfire::TtlCache cache;
    auto response = co_await ronfire::dispatch_request(
        routes, parse_http_request("GET /api/item HTTP/1.1\r\n\r\n").value(),
        cache);
    co_return std::string(response->body.begin(), response->body.end());
  };
  EXPECT_EQ(block_on(scenario()), "final");
  EXPECT_EQ(server.accepted.load(), 2);
  EXPECT_EQ(good_paths.load(), 2);
}

/** @brief Returns 502 when the body exceeds the configured byte limit. */
TEST(Proxy, OversizeBecomesBadGateway) {
  UpstreamServer server;
  auto scenario = [&]() -> Task<bool> {
    EventLoop::current()->spawn(ServeMany(
        server.listener,
        {"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello"},
        &server.accepted));
    const std::string url =
        "http://127.0.0.1:" + std::to_string(server.port) + "/x";
    const std::string contents = "[plugin.proxy.one]\n"
                                 "route = /api/item\n"
                                 "url = " +
                                 url +
                                 "\n"
                                 "content_type = text/plain\n"
                                 "cache_seconds = 0\n"
                                 "timeout_seconds = 5\n"
                                 "max_bytes = 3\n";
    auto routes = ronfire::RouteConfig::parse(contents);
    ronfire::TtlCache cache;
    auto response = co_await ronfire::dispatch_request(
        routes, parse_http_request("GET /api/item HTTP/1.1\r\n\r\n").value(),
        cache);
    co_return response.has_value() &&
              response->status.rfind("HTTP/1.1 502", 0) == 0;
  };
  EXPECT_TRUE(block_on(scenario()));
}

/** @brief Returns an expired cached body after an upstream failure. */
TEST(Proxy, StaleServedWhenUpstreamFails) {
  UpstreamServer server;
  auto scenario = [&]() -> Task<bool> {
    EventLoop::current()->spawn(ServeMany(
        server.listener,
        {"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n"},
        &server.accepted));
    auto routes = LoadProxyConfig(
        "http://127.0.0.1:" + std::to_string(server.port) + "/gone", "60");
    ronfire::TtlCache cache;
    cache.put("/api/item", {'s', 't', 'a', 'l', 'e'}, std::chrono::seconds(0));
    auto response = co_await ronfire::dispatch_request(
        routes, parse_http_request("GET /api/item HTTP/1.1\r\n\r\n").value(),
        cache);
    co_return response.has_value() &&
              response->status.rfind("HTTP/1.1 200", 0) == 0 &&
              std::string(response->body.begin(), response->body.end()) == "stale";
  };
  EXPECT_TRUE(block_on(scenario()));
}

/** @brief Returns 502 for a redirect outside the configured host list. */
TEST(Proxy, DisallowedRedirectHostBecomesBadGateway) {
  UpstreamServer server;
  auto scenario = [&]() -> Task<bool> {
    const std::string final_url =
        "http://evil.invalid/final";
    EventLoop::current()->spawn(ServeMany(
        server.listener,
        {"HTTP/1.1 302 Found\r\nLocation: " + final_url +
             "\r\nContent-Length: 0\r\n\r\n"},
        &server.accepted));
    const std::string url =
        "http://127.0.0.1:" + std::to_string(server.port) + "/start";
    const std::string contents = "[plugin.proxy.one]\n"
                                 "route = /api/item\n"
                                 "url = " +
                                 url +
                                 "\n"
                                 "content_type = text/plain\n"
                                 "redirect_hosts = allowed.invalid\n"
                                 "cache_seconds = 0\n"
                                 "timeout_seconds = 5\n"
                                 "max_bytes = 1048576\n";
    auto routes = ronfire::RouteConfig::parse(contents);
    ronfire::TtlCache cache;
    auto response = co_await ronfire::dispatch_request(
        routes, parse_http_request("GET /api/item HTTP/1.1\r\n\r\n").value(),
        cache);
    co_return response.has_value() &&
              response->status.rfind("HTTP/1.1 502", 0) == 0;
  };
  EXPECT_TRUE(block_on(scenario()));
}

/** @brief Buffers large fixed-length and chunked bodies across refills. */
TEST(Proxy, BuffersLargeFixedAndChunkedBodies) {
  std::string body;
  for (int i = 0; i < 2000; ++i) {
    body += "0123456789";
  }
  {
    UpstreamServer server;
    auto result = block_on(FetchCanned(
        server,
        "HTTP/1.1 200 OK\r\nContent-Length: " +
            std::to_string(body.size()) + "\r\n\r\n" + body));
    EXPECT_EQ(result.first, "HTTP/1.1 200 OK\r\n");
    EXPECT_EQ(result.second, body);
  }
  {
    UpstreamServer server;
    auto result = block_on(FetchCanned(
        server,
        "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"
        "2710\r\n" + body.substr(0, 10000) + "\r\n"
        "2710\r\n" + body.substr(10000) + "\r\n"
        "0\r\n\r\n"));
    EXPECT_EQ(result.first, "HTTP/1.1 200 OK\r\n");
    EXPECT_EQ(result.second, body);
  }
}
