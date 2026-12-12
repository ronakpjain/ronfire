/** @file test_plugins.cpp @brief Plugin config tests. */

#include "test_util.h"

using namespace testutil;

namespace {

/** @brief Test factory accepting a route field without other configuration. */
class TestFactory : public ronfire::PluginFactory {
 public:
  std::shared_ptr<ronfire::PluginHandler> build(
      const std::string&, const std::map<std::string, std::string>& fields)
      override;
};

/** @brief Test handler returning a fixed two-byte body on its configured path. */
class TestHandler : public ronfire::PluginHandler {
 public:
  /**
   * @brief Sets the test handler's route.
   * @param path Exact path or path prefix to match.
   * @param prefix Whether @p path is a prefix route.
   * @param host Optional host restriction.
   */
  explicit TestHandler(std::string path, bool prefix = false,
                       std::optional<std::string> host = std::nullopt)
      : path_(std::move(path)), prefix_(prefix), host_(std::move(host)) {}
  std::string route() const override { return path_; }
  std::optional<std::string> host() const override { return host_; }
  bool is_prefix_route() const override { return prefix_; }
  Task<ronfire::HttpResponse> dispatch(const ronfire::PluginRequest&,
                                       ronfire::TtlCache&) override {
    ronfire::HttpResponse response;
    response.status = "HTTP/1.1 200 OK\r\n";
    response.headers = "Content-Length: 2\r\n\r\n";
    response.body = {'o', 'k'};
    co_return response;
  }

 private:
  std::string path_;
  bool prefix_;
  std::optional<std::string> host_;
};

std::shared_ptr<ronfire::PluginHandler> TestFactory::build(
    const std::string&, const std::map<std::string, std::string>& fields) {
  const auto prefix = fields.find("prefix");
  const auto route = fields.find("route");
  if (prefix == fields.end() && route == fields.end()) {
    throw ronfire::ConfigError("missing route");
  }
  const auto host = fields.find("host");
  std::optional<std::string> host_value;
  if (host != fields.end()) {
    std::string normalized = host->second;
    for (char& c : normalized) {
      if (c >= 'A' && c <= 'Z') {
        c = static_cast<char>(c + ('a' - 'A'));
      }
    }
    host_value = std::move(normalized);
  }
  if (prefix != fields.end()) {
    return std::make_shared<TestHandler>(prefix->second, true, host_value);
  }
  return std::make_shared<TestHandler>(route->second, false, host_value);
}

}  // namespace

/** @brief Checks factory registration and query-free exact route dispatch. */
TEST(Plugins, ParseAndExactDispatch) {
  ronfire::PluginRegistry registry;
  registry.register_plugin("test", std::make_shared<TestFactory>());
  auto routes = ronfire::RouteConfig::parse_with_registry(
      "# comment\n[plugin.test.one]\nroute = /exact\n", registry);
  EXPECT_EQ(routes.route_count(), 1);
  EXPECT_TRUE(routes.route_for("/exact").has_value());
  EXPECT_FALSE(routes.route_for("/exact/x").has_value());
  ronfire::TtlCache cache;
  const auto hit = block_on(ronfire::dispatch_request(
      routes,
      parse_http_request("GET /exact?ignored=1 HTTP/1.1\r\n\r\n").value(),
      cache));
  ASSERT_TRUE(hit.has_value());
  EXPECT_EQ(hit->body.size(), 2u);
  const auto miss = block_on(ronfire::dispatch_request(
      routes, parse_http_request("GET /other HTTP/1.1\r\n\r\n").value(),
      cache));
  EXPECT_FALSE(miss.has_value());
}

/** @brief Checks longest-prefix, host, and exact-route precedence. */
TEST(Plugins, PrefixAndHostSelection) {
  ronfire::PluginRegistry registry;
  registry.register_plugin("test", std::make_shared<TestFactory>());
  const std::string contents =
      "[plugin.test.a]\nprefix = /api\nhost = A.Example\n"
      "[plugin.test.b]\nprefix = /api\nhost = b.example\n"
      "[plugin.test.c]\nprefix = /api\n"
      "[plugin.test.d]\nprefix = /\nhost = d.example\n"
      "[plugin.test.exact]\nroute = /api/health\n"
      "[plugin.test.long]\nprefix = /api/v2\nhost = a.example\n";
  auto routes =
      ronfire::RouteConfig::parse_with_registry(contents, registry);
  EXPECT_EQ(routes.route_count(), 6);
  auto match = routes.match_for("/api/items", "a.example:8443");
  ASSERT_TRUE(match.has_value());
  EXPECT_EQ((*match)->host(), std::optional<std::string>("a.example"));
  EXPECT_EQ((*match)->route(), "/api");

  match = routes.match_for("/api/items", "B.EXAMPLE");
  ASSERT_TRUE(match.has_value());
  EXPECT_EQ((*match)->host(), std::optional<std::string>("b.example"));

  // A matching host-specific prefix beats a host-agnostic route at equal length.
  match = routes.match_for("/api/items", "a.example");
  ASSERT_TRUE(match.has_value());
  EXPECT_EQ((*match)->route(), "/api");

  // Longest prefix wins even over the shorter host-specific route.
  match = routes.match_for("/api/v2/items", "a.example");
  ASSERT_TRUE(match.has_value());
  EXPECT_EQ((*match)->route(), "/api/v2");

  // Exact routes take precedence, and remain host-agnostic.
  match = routes.match_for("/api/health", "other.example");
  ASSERT_TRUE(match.has_value());
  EXPECT_FALSE((*match)->host().has_value());
  EXPECT_EQ((*match)->route(), "/api/health");

  // Segment boundaries: /apix is not under /api; it falls to the catchall.
  match = routes.match_for("/apix", "d.example");
  ASSERT_TRUE(match.has_value());
  EXPECT_EQ((*match)->route(), "/");

  // A missing or unrelated host falls back to the host-agnostic prefix.
  match = routes.match_for("/api/items", "");
  ASSERT_TRUE(match.has_value());
  EXPECT_FALSE((*match)->host().has_value());
  EXPECT_EQ((*match)->route(), "/api");
  match = routes.match_for("/api/items", "c.example");
  ASSERT_TRUE(match.has_value());
  EXPECT_EQ((*match)->route(), "/api");
  match = routes.match_for("/other", "d.example");
  ASSERT_TRUE(match.has_value());
  EXPECT_EQ((*match)->route(), "/");

  // Without a host-agnostic fallback, a host-specific route is strict.
  auto strict = ronfire::RouteConfig::parse_with_registry(
      "[plugin.test.s]\nprefix = /strict\nhost = s.example\n", registry);
  EXPECT_FALSE(strict.match_for("/strict/x", "").has_value());
  EXPECT_FALSE(strict.match_for("/strict/x", "other.example").has_value());
  EXPECT_FALSE(strict.match_for("/strict/x", "s.example:99999").has_value());
  EXPECT_TRUE(strict.match_for("/strict/x", "S.EXAMPLE:80").has_value());

  // Same prefix and host is ambiguous configuration.
  const auto bad = [&registry](const std::string& text) {
    try {
      ronfire::RouteConfig::parse_with_registry(text, registry);
      return false;
    } catch (const ronfire::ConfigError&) {
      return true;
    }
  };
  EXPECT_TRUE(bad("[plugin.test.a]\nprefix = /x\nhost = h.example\n"
                  "[plugin.test.b]\nprefix = /x\nhost = h.example\n"));
  // Same prefix on different hosts is valid.
  EXPECT_NO_THROW(ronfire::RouteConfig::parse_with_registry(
      "[plugin.test.a]\nprefix = /x\nhost = h1.example\n"
      "[plugin.test.b]\nprefix = /x\nhost = h2.example\n",
      registry));
}

/** @brief Rejects malformed settings, unknown plugins, and duplicate entries. */
TEST(Plugins, Rejections) {
  ronfire::PluginRegistry registry;
  registry.register_plugin("test", std::make_shared<TestFactory>());
  const auto bad = [
    &registry](const std::string& contents) {
        try {
          ronfire::RouteConfig::parse_with_registry(contents, registry);
          return false;
        } catch (const ronfire::ConfigError&) {
          return true;
        }
      };
  EXPECT_TRUE(bad("[plugin.unknown.one]\nroute=/a"));
  EXPECT_TRUE(bad("[plugin.test.one]\nroute=/a\n[plugin.test.one]\nroute=/b"));
  EXPECT_TRUE(bad("[plugin.test.one]\nroute=/a\n[plugin.test.two]\nroute=/a"));
  EXPECT_TRUE(bad("[plugin.test.one]\nroute=/a\nroute=/b"));
  EXPECT_TRUE(bad("route=/a"));
  EXPECT_TRUE(bad("[plugin.test.one]\nnoequals"));
}

/** @brief Checks cache expiry without eviction. */
TEST(Plugins, TtlCacheFreshAndStale) {
  ronfire::TtlCache cache;
  EXPECT_FALSE(cache.stale("/r").has_value());
  cache.put("/r", {1, 2}, std::chrono::seconds(60));
  EXPECT_TRUE(cache.fresh("/r").has_value());
  auto previous = cache.lookup("/r");
  cache.put("/r", {3}, std::chrono::seconds(0));
  // A late failure must not evict a concurrent refresh.
  EXPECT_EQ(cache.replace("/r", previous, nullptr)->body.front(), 3);
  EXPECT_FALSE(cache.fresh("/r").has_value());
  EXPECT_TRUE(cache.stale("/r").has_value());
}


/** @brief Checks that a missing config is allowed only when requested. */
TEST(Plugins, MissingConfigPolicy) {
  ronfire::PluginRegistry registry;
  registry.register_plugin("test", std::make_shared<TestFactory>());
  std::string missing =
      (std::filesystem::temp_directory_path() / "ronfire-missing-xxxx.conf")
          .string();
  auto allowed = ronfire::RouteConfig::load(missing, registry, true);
  EXPECT_EQ(allowed.route_count(), 0);
  EXPECT_THROW(ronfire::RouteConfig::load(missing, registry, false),
               ronfire::ConfigError);
}
