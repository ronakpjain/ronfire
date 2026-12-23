/** @file test_plugins.cpp @brief Plugin config tests. */

#include "test_util.h"

#include <algorithm>
#include <cstdint>
#include <functional>
#include <span>
#include <stdexcept>

#include "hpack.h"
#include "http2.h"
#include "server.h"

using namespace testutil;

namespace {

/** @brief Records every observation for assertions. */
class RecordingObserver : public ronfire::RequestObserver {
 public:
  void observe(const ronfire::RequestObservation& observation) override {
    observations.push_back(observation);
  }

  std::vector<ronfire::RequestObservation> observations;
};

/** @brief Observer that always throws, to check failure containment. */
class ThrowingObserver : public ronfire::RequestObserver {
 public:
  void observe(const ronfire::RequestObservation&) override {
    throw std::runtime_error("observer failure");
  }
};

/** @brief Observer-only factory delegating to a test builder. */
class ObserverFactory : public ronfire::PluginFactory {
 public:
  using Builder = std::function<std::shared_ptr<ronfire::RequestObserver>(
      const std::map<std::string, std::string>&)>;

  /** @param builder Callable that produces the observer or throws. */
  explicit ObserverFactory(Builder builder) : builder_(std::move(builder)) {}

  bool observer_only() const override { return true; }

  std::shared_ptr<ronfire::RequestObserver> build_observer(
      const std::string&, const std::map<std::string, std::string>& fields)
      override {
    return builder_(fields);
  }

 private:
  Builder builder_;
};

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

/** @brief Runs one HTTP/1 test connection to completion. */
Task<void> RunHttp1(int fd, ronfire::RouteConfig* routes,
                    const ronfire::DocumentRoot* root, ronfire::TtlCache* cache,
                    const ronfire::AsyncLogger* logger,
                    const ronfire::RedirectPolicy* redirect, bool* done) {
  co_await ronfire::serve_http1(fd, nullptr, *routes, *root, *cache, redirect,
                                *logger);
  *done = true;
}

/** @brief Runs one HTTP/2 test connection to completion. */
Task<void> RunHttp2(int fd, ronfire::RouteConfig* routes,
                    const ronfire::DocumentRoot* root, ronfire::TtlCache* cache,
                    const ronfire::AsyncLogger* logger, bool* done) {
  co_await ronfire::serve_http2(fd, nullptr, *routes, *root, *cache, *logger);
  *done = true;
}

/** @brief Waits for a test server flag with a bounded spin. */
Task<void> WaitUntil(bool* flag) {
  for (int spins = 0; spins < 2000 && !*flag; ++spins) {
    co_await sleep(std::chrono::milliseconds(1));
  }
}

/** @brief Sends one request and reads until the server closes. */
Task<std::string> ExchangeHttp1(int fd, std::string request) {
  const auto deadline = Clock::now() + std::chrono::seconds(5);
  co_await write_all(fd, request.data(), request.size(), deadline);
  std::string response;
  char chunk[4096];
  for (;;) {
    auto got = co_await read_once(fd, chunk, sizeof(chunk), deadline);
    if (!got.has_value() || got.value() == 0) {
      break;
    }
    response.append(chunk, static_cast<std::size_t>(got.value()));
  }
  co_return response;
}

/** @brief Appends one HTTP/2 frame. */
void AppendH2Frame(std::string& out, std::uint8_t type, std::uint8_t flags,
                   std::uint32_t stream, std::string_view payload) {
  const auto length = static_cast<std::uint32_t>(payload.size());
  out.push_back(static_cast<char>((length >> 16) & 0xff));
  out.push_back(static_cast<char>((length >> 8) & 0xff));
  out.push_back(static_cast<char>(length & 0xff));
  out.push_back(static_cast<char>(type));
  out.push_back(static_cast<char>(flags));
  out.push_back(static_cast<char>((stream >> 24) & 0xff));
  out.push_back(static_cast<char>((stream >> 16) & 0xff));
  out.push_back(static_cast<char>((stream >> 8) & 0xff));
  out.push_back(static_cast<char>(stream & 0xff));
  out.append(payload.data(), payload.size());
}

/** @brief Reads exactly @p count bytes or reports failure. */
Task<bool> ReadExact(int fd, std::size_t count, std::string* out) {
  const auto deadline = Clock::now() + std::chrono::seconds(5);
  char chunk[4096];
  while (out->size() < count) {
    const std::size_t want = std::min(count - out->size(), sizeof(chunk));
    auto got = co_await read_once(fd, chunk, want, deadline);
    if (!got.has_value() || got.value() == 0) {
      co_return false;
    }
    out->append(chunk, static_cast<std::size_t>(got.value()));
  }
  co_return true;
}

/** @brief Result of one HTTP/2 test request. */
struct H2Result {
  int status = 0; ///< Decoded @c :status value, or 0.
  bool ended = false; ///< Whether the stream ended.
};

/** @brief Sends one HTTP/2 request and collects its status. */
Task<H2Result> ExchangeHttp2(int fd, const ronfire::HpackHeaders& fields) {
  constexpr std::string_view kPreface = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
  std::string bytes(kPreface);
  AppendH2Frame(bytes, 4, 0, 0, {});
  const auto encoded = ronfire::encode_hpack(fields);
  AppendH2Frame(bytes, 1, 0x4 | 0x1, 1,
                std::string_view(reinterpret_cast<const char*>(encoded.data()),
                                 encoded.size()));
  const auto deadline = Clock::now() + std::chrono::seconds(5);
  auto written = co_await write_all(fd, bytes.data(), bytes.size(), deadline);
  if (!written.has_value()) {
    co_return H2Result{};
  }

  H2Result result;
  ronfire::HpackDecoder decoder;
  std::string header_block;
  while (!result.ended) {
    std::string head;
    if (!co_await ReadExact(fd, 9, &head)) {
      break;
    }
    const auto* raw = reinterpret_cast<const unsigned char*>(head.data());
    const std::uint32_t length = (static_cast<std::uint32_t>(raw[0]) << 16) |
                                 (static_cast<std::uint32_t>(raw[1]) << 8) |
                                 static_cast<std::uint32_t>(raw[2]);
    const auto type = static_cast<std::uint8_t>(raw[3]);
    const auto flags = static_cast<std::uint8_t>(raw[4]);
    const std::uint32_t stream = ((static_cast<std::uint32_t>(raw[5]) << 24) |
                                  (static_cast<std::uint32_t>(raw[6]) << 16) |
                                  (static_cast<std::uint32_t>(raw[7]) << 8) |
                                  static_cast<std::uint32_t>(raw[8])) &
                                 0x7fffffffu;
    std::string payload;
    if (!co_await ReadExact(fd, length, &payload)) {
      break;
    }
    if (stream != 1) {
      continue;
    }
    if (type == 1 || type == 9) {
      header_block += payload;
      if ((flags & 0x4) != 0) {
        ronfire::HpackHeaders decoded;
        const auto* block =
            reinterpret_cast<const std::uint8_t*>(header_block.data());
        if (decoder.decode(
                std::span<const std::uint8_t>(block, header_block.size()),
                decoded, 1u << 20u) == ronfire::HpackDecodeResult::Ok) {
          for (const auto& [name, value] : decoded) {
            if (name == ":status") {
              result.status = std::stoi(value);
            }
          }
        }
      }
    }
    if ((flags & 0x1) != 0) {
      result.ended = true;
    }
  }
  co_return result;
}

/** @brief Fresh temporary document root removed at scope exit. */
class TempDirectory {
 public:
  explicit TempDirectory(const std::string& name) {
    path_ = std::filesystem::temp_directory_path() /
            ("ronfire-plugins-" + name + "-" + std::to_string(::getpid()));
    std::error_code ec;
    std::filesystem::remove_all(path_, ec);
    std::filesystem::create_directories(path_);
  }

  ~TempDirectory() {
    std::error_code ec;
    std::filesystem::remove_all(path_, ec);
  }

  TempDirectory(const TempDirectory&) = delete;
  TempDirectory& operator=(const TempDirectory&) = delete;

  const std::filesystem::path& path() const { return path_; }

 private:
  std::filesystem::path path_;
};

/** @brief Writes one fixture file. */
void WriteFile(const std::filesystem::path& path, const std::string& data) {
  std::ofstream(path, std::ios::binary) << data;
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

/** @brief Checks static cache defaults, ordered rules, and policy rendering. */
TEST(Plugins, StaticCacheConfiguration) {
  const std::string contents =
      "[cache.static]\n"
      "max_age = 60\n"
      "etag = true\n"
      "[cache.static.assets]\n"
      "prefix = /assets/\n"
      "extensions = CSS, .js\n"
      "max_age = 31536000\n"
      "public = true\n"
      "immutable = true\n"
      "[cache.static.images]\n"
      "extensions = png, jpg\n"
      "max_age = 300\n"
      "stale_while_revalidate = 30\n"
      "[cache.static.private]\n"
      "prefix = /account\n"
      "private = true\n"
      "no_cache = true\n";
  auto parsed = ronfire::RouteConfig::parse(contents);
  const auto& config = parsed.static_cache();
  EXPECT_EQ(config.defaults.policy.max_age, std::optional<std::uint64_t>(60));
  EXPECT_TRUE(config.defaults.etag);
  EXPECT_FALSE(config.defaults.last_modified);

  const auto& assets = config.Match("/assets/app.css");
  ASSERT_TRUE(assets.prefix.has_value());
  EXPECT_EQ(*assets.prefix, "/assets");
  EXPECT_EQ(assets.policy.CacheControlValue(),
            "public, max-age=31536000, immutable");
  EXPECT_EQ(config.Match("/assets/app.js").policy.CacheControlValue(),
            "public, max-age=31536000, immutable");

  const auto& image = config.Match("/pictures/photo.JPG");
  EXPECT_EQ(image.extensions.size(), 2u);
  EXPECT_EQ(image.policy.CacheControlValue(),
            "max-age=300, stale-while-revalidate=30");

  const auto& account = config.Match("/account/secret");
  EXPECT_EQ(account.policy.CacheControlValue(), "private, no-cache");

  const auto& fallback = config.Match("/notes.txt");
  EXPECT_EQ(fallback.policy.CacheControlValue(), "max-age=60");
  EXPECT_TRUE(fallback.etag);
}

/** @brief Rejects contradictory or ambiguous static cache configuration. */
TEST(Plugins, StaticCacheConfigurationRejections) {
  const auto rejects = [](const std::string& contents) {
    EXPECT_THROW(ronfire::RouteConfig::parse(contents), ronfire::ConfigError)
        << contents;
  };
  rejects("[cache.static]\npublic = true\nprivate = true\n");
  rejects("[cache.static]\nunknown = 1\n");
  rejects("[cache.static]\nmax_age = -1\n");
  rejects("[cache.static]\nmax_age = 1.5\n");
  rejects("[cache.static]\netag = yes\n");
  rejects("[cache.static]\nprefix = /assets\n");
  rejects("[cache.static.one]\nmax_age = 60\n");
  rejects("[cache.static.one]\nextensions = css,,js\n");
  rejects("[cache.static.one]\nprefix = relative\n");
  rejects(
      "[cache.static]\nmax_age = 1\n"
      "[cache.static]\nmax_age = 2\n");
  rejects(
      "[cache.static.one]\nprefix = /a\n"
      "[cache.static.one]\nprefix = /b\n");
  rejects("[cache.other]\nmax_age = 1\n");
}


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

/** @brief Checks indexed selection across a large exact and prefix route table. */
TEST(Plugins, LargeRouteTableIndexedSelection) {
  ronfire::PluginRegistry registry;
  registry.register_plugin("test", std::make_shared<TestFactory>());
  constexpr int kExact = 400;
  constexpr int kPrefixes = 200;
  std::string contents;
  for (int i = 0; i < kExact; ++i) {
    contents += "[plugin.test.e" + std::to_string(i) + "]\nroute = /items/" +
                std::to_string(i) + "\n";
  }
  for (int i = 0; i < kPrefixes; ++i) {
    contents += "[plugin.test.p" + std::to_string(i) + "]\nprefix = /bulk/" +
                std::to_string(i) + "\n";
  }
  contents +=
      "[plugin.test.hosted_first]\nroute = /shared\nhost = first.example\n"
      "[plugin.test.hosted_second]\nroute = /shared\nhost = second.example\n"
      "[plugin.test.agnostic]\nroute = /shared\n"
      "[plugin.test.items_host]\nprefix = /svc/v1/items\nhost = api.example\n"
      "[plugin.test.items_any]\nprefix = /svc/v1/items\n"
      "[plugin.test.v1]\nprefix = /svc/v1\n"
      "[plugin.test.svc]\nprefix = /svc\n"
      "[plugin.test.root]\nprefix = /\nhost = catch.example\n";

  auto routes =
      ronfire::RouteConfig::parse_with_registry(contents, registry);
  EXPECT_EQ(routes.route_count(),
            static_cast<std::size_t>(kExact + kPrefixes + 8));

  for (int i = 0; i < kExact; ++i) {
    auto match = routes.match_for("/items/" + std::to_string(i), "");
    ASSERT_TRUE(match.has_value()) << i;
    EXPECT_EQ((*match)->route(), "/items/" + std::to_string(i));
  }
  for (int i = 0; i < kPrefixes; ++i) {
    auto match =
        routes.match_for("/bulk/" + std::to_string(i) + "/entry", "");
    ASSERT_TRUE(match.has_value()) << i;
    EXPECT_EQ((*match)->route(), "/bulk/" + std::to_string(i));
  }
  EXPECT_FALSE(routes.match_for("/items", "first.example").has_value());
  EXPECT_FALSE(routes.match_for("/items/9999", "first.example").has_value());

  // route_for ignores host restrictions and keeps registration order.
  auto exact = routes.route_for("/shared");
  ASSERT_TRUE(exact.has_value());
  EXPECT_EQ((*exact)->host(), std::optional<std::string>("first.example"));
  auto first =
      routes.match_for("/shared", "FIRST.EXAMPLE:8443");
  ASSERT_TRUE(first.has_value());
  EXPECT_EQ((*first)->host(), std::optional<std::string>("first.example"));
  auto second = routes.match_for("/shared", "second.example");
  ASSERT_TRUE(second.has_value());
  EXPECT_EQ((*second)->host(), std::optional<std::string>("second.example"));
  auto fallback = routes.match_for("/shared", "other.example");
  ASSERT_TRUE(fallback.has_value());
  EXPECT_FALSE((*fallback)->host().has_value());

  // Host-specific ties win, then longer prefixes, then segment boundaries.
  auto hosted = routes.match_for("/svc/v1/items/42", "api.example:443");
  ASSERT_TRUE(hosted.has_value());
  EXPECT_EQ((*hosted)->route(), "/svc/v1/items");
  EXPECT_EQ((*hosted)->host(), std::optional<std::string>("api.example"));
  auto agnostic = routes.match_for("/svc/v1/items/42", "other.example");
  ASSERT_TRUE(agnostic.has_value());
  EXPECT_EQ((*agnostic)->route(), "/svc/v1/items");
  EXPECT_FALSE((*agnostic)->host().has_value());
  auto v1 = routes.match_for("/svc/v1/other", "api.example");
  ASSERT_TRUE(v1.has_value());
  EXPECT_EQ((*v1)->route(), "/svc/v1");
  auto boundary = routes.match_for("/svcx", "catch.example");
  ASSERT_TRUE(boundary.has_value());
  EXPECT_EQ((*boundary)->route(), "/");
  EXPECT_FALSE(routes.match_for("/svcx", "other.example").has_value());

  // Dispatch still reaches indexed handlers through exact lookup.
  ronfire::TtlCache cache;
  const auto request = parse_http_request(
      "GET /items/399 HTTP/1.1\r\nHost: first.example\r\n\r\n");
  ASSERT_TRUE(request.has_value());
  const auto response =
      block_on(ronfire::dispatch_request(routes, request.value(), cache));
  ASSERT_TRUE(response.has_value());
  EXPECT_EQ(response->body, (std::vector<std::uint8_t>{'o', 'k'}));
}

/** @brief Checks bounded prefix lookup on long slash-heavy and double-slash paths. */
TEST(Plugins, LongSlashHeavyPrefixSelection) {
  ronfire::PluginRegistry registry;
  registry.register_plugin("test", std::make_shared<TestFactory>());
  auto routes = ronfire::RouteConfig::parse_with_registry(
      "[plugin.test.root]\nprefix = /\nhost = root.example\n"
      "[plugin.test.a]\nprefix = /a\n"
      "[plugin.test.a_slash]\nprefix = /a/\n"
      "[plugin.test.aa]\nprefix = /a//b\n",
      registry);

  // Many slashes must not turn prefix selection quadratic; only configured
  // lengths are considered. Root still applies to any slash-prefixed path.
  const std::string long_path = "/" + std::string(20000, '/');
  auto match = routes.match_for(long_path, "root.example");
  ASSERT_TRUE(match.has_value());
  EXPECT_EQ((*match)->route(), "/");
  EXPECT_FALSE(routes.match_for(long_path, "other.example").has_value());

  // Double-slash paths retain exact, trailing-slash, and boundary semantics.
  match = routes.match_for("/a//b/c", "other.example");
  ASSERT_TRUE(match.has_value());
  EXPECT_EQ((*match)->route(), "/a//b");
  match = routes.match_for("/a//c", "other.example");
  ASSERT_TRUE(match.has_value());
  EXPECT_EQ((*match)->route(), "/a/");
  match = routes.match_for("/a/b", "other.example");
  ASSERT_TRUE(match.has_value());
  EXPECT_EQ((*match)->route(), "/a");
  match = routes.match_for("/a/", "other.example");
  ASSERT_TRUE(match.has_value());
  EXPECT_EQ((*match)->route(), "/a/");
  match = routes.match_for("/ab", "root.example");
  ASSERT_TRUE(match.has_value());
  EXPECT_EQ((*match)->route(), "/");
  EXPECT_FALSE(routes.match_for("/ab", "other.example").has_value());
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
  cache.clear();
  EXPECT_FALSE(cache.stale("/r").has_value());
}


/** @brief Checks observer config parsing and sanitized observation fields. */
TEST(Plugins, ObserverConfigurationAndFields) {
  auto observer = std::make_shared<RecordingObserver>();
  ronfire::PluginRegistry registry;
  registry.register_plugin(
      "observer", std::make_shared<ObserverFactory>(
                      [observer](const std::map<std::string, std::string>&) {
                        return observer;
                      }));
  auto routes = ronfire::RouteConfig::parse_with_registry(
      "[plugin.observer.main]\n", registry);
  EXPECT_EQ(routes.route_count(), 0);
  EXPECT_EQ(routes.observer_count(), 1);

  const auto request = parse_http_request(
      "GET /file?token=secret HTTP/1.1\r\n"
      "Host: Example.COM:8443\r\n"
      "User-Agent: TestAgent/1.0\r\n"
      "Referer: https://Example.ORG:8443/private?q=1#frag\r\n"
      "CF-Connecting-IP: 203.0.113.7\r\n"
      "CF-IPCountry: US\r\n"
      "Authorization: Bearer secret\r\n\r\n");
  ASSERT_TRUE(request.has_value());
  const auto started = Clock::now() - std::chrono::milliseconds(2);
  const auto observation = ronfire::make_request_observation(
      request.value(), request.value().version, 200, started, false, "192.0.2.9");
  routes.observe(observation);

  ASSERT_EQ(observer->observations.size(), 1u);
  const auto& seen = observer->observations.front();
  EXPECT_EQ(seen.method, "GET");
  EXPECT_EQ(seen.path, "/file");
  EXPECT_EQ(seen.host, "example.com");
  EXPECT_EQ(seen.protocol, "HTTP/1.1");
  EXPECT_EQ(seen.status, 200);
  EXPECT_FALSE(seen.upgrade);
  EXPECT_EQ(seen.source.peer_ip, "192.0.2.9");
  EXPECT_EQ(seen.source.user_agent, "TestAgent/1.0");
  EXPECT_EQ(seen.source.referrer_host, "example.org");
  EXPECT_EQ(seen.source.cf_connecting_ip, "203.0.113.7");
  EXPECT_EQ(seen.source.cf_ipcountry, "US");
  EXPECT_GE(seen.elapsed, std::chrono::milliseconds(2));
  EXPECT_GT(seen.timestamp.time_since_epoch().count(), 0);
}

/** @brief Checks source-hint sanitization and duplicate rejection. */
TEST(Plugins, RequestSourceSanitization) {
  const auto request = parse_http_request(
      "GET / HTTP/1.1\r\n"
      "User-Agent: first\r\n"
      "User-Agent: second\r\n"
      "Referer: http://User@Example.NET:8080/a?b=1\r\n"
      "CF-Connecting-IP: 203.0.113.7\r\n"
      "CF-Connecting-IP: 203.0.113.8\r\n"
      "CF-IPCountry: US\r\n"
      "CF-IPCountry: CA\r\n\r\n");
  ASSERT_TRUE(request.has_value());
  const auto source =
      ronfire::make_request_source(request.value(), "2001:db8::1");
  EXPECT_EQ(source.peer_ip, "2001:db8::1");
  EXPECT_EQ(source.user_agent, "first");
  EXPECT_EQ(source.referrer_host, "");  // User information is rejected.
  EXPECT_EQ(source.cf_connecting_ip, "");
  EXPECT_EQ(source.cf_ipcountry, "");

  const auto plain = parse_http_request(
      "GET / HTTP/1.1\r\n"
      "Referer: HTTPS://Example.ORG:8443/private?q=1\r\n\r\n");
  ASSERT_TRUE(plain.has_value());
  const auto plain_source = ronfire::make_request_source(plain.value(), "");
  EXPECT_EQ(plain_source.referrer_host, "example.org");

  for (const std::string referer :
       {"ftp://example.org/file", "example.org/path", "https:///path",
        "https://example.org"}) {
    const auto parsed = parse_http_request(
        "GET / HTTP/1.1\r\nReferer: " + referer + "\r\n\r\n");
    ASSERT_TRUE(parsed.has_value()) << referer;
    const auto value = ronfire::make_request_source(parsed.value(), "");
    if (referer == "https://example.org") {
      EXPECT_EQ(value.referrer_host, "example.org");
    } else {
      EXPECT_EQ(value.referrer_host, "") << referer;
    }
  }
}

/** @brief Checks unparsed-request placeholders and status-line parsing. */
TEST(Plugins, ObservationFallbacksAndStatusParsing) {
  ronfire::RequestSource source;
  source.peer_ip = "203.0.113.9";
  const auto unparsed = ronfire::make_request_observation(
      "", "", "", "", 400, Clock::now(), false, source);
  EXPECT_EQ(unparsed.method, "-");
  EXPECT_EQ(unparsed.path, "-");
  EXPECT_EQ(unparsed.host, "");
  EXPECT_EQ(unparsed.protocol, "-");
  EXPECT_EQ(unparsed.status, 400);
  EXPECT_EQ(unparsed.source.peer_ip, "203.0.113.9");
  EXPECT_EQ(unparsed.source.user_agent, "");
  EXPECT_EQ(unparsed.source.referrer_host, "");
  EXPECT_EQ(unparsed.source.cf_connecting_ip, "");
  EXPECT_EQ(unparsed.source.cf_ipcountry, "");

  EXPECT_EQ(ronfire::response_status_code("HTTP/1.1 200 OK\r\n"), 200);
  EXPECT_EQ(ronfire::response_status_code("HTTP/1.0 101 Switching Protocols"),
            101);
  EXPECT_EQ(ronfire::response_status_code("HTTP/1.1 404"), 404);
  EXPECT_EQ(ronfire::response_status_code("HTTP/1.1 2001"), 0);
  EXPECT_EQ(ronfire::response_status_code("HTTP/1.1 20"), 0);
  EXPECT_EQ(ronfire::response_status_code(""), 0);
}

/** @brief Checks observer factory rejection and contained observer failures. */
TEST(Plugins, ObserverValidationAndFailureContainment) {
  auto recording = std::make_shared<RecordingObserver>();
  ronfire::PluginRegistry registry;
  registry.register_plugin(
      "observer", std::make_shared<ObserverFactory>(
                      [recording](const std::map<std::string, std::string>&) {
                        return recording;
                      }));
  registry.register_plugin(
      "throwing", std::make_shared<ObserverFactory>(
                      [](const std::map<std::string, std::string>&) {
                        return std::make_shared<ThrowingObserver>();
                      }));
  registry.register_plugin(
      "empty", std::make_shared<ObserverFactory>(
                   [](const std::map<std::string, std::string>&)
                       -> std::shared_ptr<ronfire::RequestObserver> {
                     return nullptr;
                   }));
  registry.register_plugin(
      "rejecting", std::make_shared<ObserverFactory>(
                       [](const std::map<std::string, std::string>&)
                           -> std::shared_ptr<ronfire::RequestObserver> {
                         throw ronfire::ConfigError("bad observer field");
                       }));

  const auto bad = [&registry](const std::string& contents) {
    try {
      ronfire::RouteConfig::parse_with_registry(contents, registry);
      return false;
    } catch (const ronfire::ConfigError&) {
      return true;
    }
  };
  EXPECT_TRUE(bad("[plugin.observer.main]\n[plugin.observer.main]\n"));
  EXPECT_TRUE(bad("[plugin.empty.main]\n"));
  EXPECT_TRUE(bad("[plugin.rejecting.main]\n"));

  auto routes = ronfire::RouteConfig::parse_with_registry(
      "[plugin.throwing.main]\n[plugin.observer.main]\n", registry);
  EXPECT_EQ(routes.observer_count(), 2);
  EXPECT_NO_THROW(routes.observe(ronfire::make_request_observation(
      "GET", "/", "", "HTTP/1.1", 200, Clock::now())));
  ASSERT_EQ(recording->observations.size(), 1u);
  EXPECT_EQ(recording->observations.front().status, 200);
}

/** @brief Records one static HTTP/1 response with a sanitized host and path. */
TEST(Plugins, ObservesHttp1StaticResponse) {
  TempDirectory base("h1-static");
  WriteFile(base.path() / "hello.txt", "hi");
  auto root = ronfire::DocumentRoot::make(base.path().string(), std::nullopt);
  ASSERT_TRUE(root.has_value()) << root.error();
  auto observer = std::make_shared<RecordingObserver>();
  ronfire::PluginRegistry registry;
  registry.register_plugin(
      "observer", std::make_shared<ObserverFactory>(
                      [observer](const std::map<std::string, std::string>&) {
                        return observer;
                      }));
  auto routes = ronfire::RouteConfig::parse_with_registry(
      "[plugin.observer.main]\n", registry);
  ronfire::TtlCache cache;
  const ronfire::AsyncLogger logger;
  SocketPair pair;
  const int server_fd = pair.release_first();
  const int client_fd = pair.second();
  bool server_done = false;
  std::string response;

  auto scenario = [&]() -> Task<void> {
    EventLoop::current()->spawn(RunHttp1(server_fd, &routes, &root.value(),
                                         &cache, &logger, nullptr,
                                         &server_done));
    response = co_await ExchangeHttp1(
        client_fd,
        "GET /hello.txt?secret=1 HTTP/1.1\r\nHost: EXAMPLE.com:8443\r\n"
        "User-Agent: HttpOne/1.0\r\n"
        "Referer: https://ref.example/from?q=1\r\n"
        "CF-Connecting-IP: 198.51.100.4\r\n"
        "CF-IPCountry: DE\r\n"
        "Authorization: Bearer secret\r\nConnection: close\r\n\r\n");
    co_await WaitUntil(&server_done);
  };
  block_on(scenario());

  EXPECT_EQ(response.rfind("HTTP/1.1 200", 0), 0);
  ASSERT_EQ(observer->observations.size(), 1u);
  const auto& seen = observer->observations.front();
  EXPECT_EQ(seen.method, "GET");
  EXPECT_EQ(seen.path, "/hello.txt");
  EXPECT_EQ(seen.host, "example.com");
  EXPECT_EQ(seen.protocol, "HTTP/1.1");
  EXPECT_EQ(seen.status, 200);
  EXPECT_FALSE(seen.upgrade);
  EXPECT_EQ(seen.source.peer_ip, "");  // Unix socket peers have no IP address.
  EXPECT_EQ(seen.source.user_agent, "HttpOne/1.0");
  EXPECT_EQ(seen.source.referrer_host, "ref.example");
  EXPECT_EQ(seen.source.cf_connecting_ip, "198.51.100.4");
  EXPECT_EQ(seen.source.cf_ipcountry, "DE");
}

/** @brief Records an early method rejection before handler dispatch. */
TEST(Plugins, ObservesHttp1MethodRejection) {
  TempDirectory base("h1-method");
  auto root = ronfire::DocumentRoot::make(base.path().string(),
                                          std::nullopt);
  ASSERT_TRUE(root.has_value()) << root.error();
  auto observer = std::make_shared<RecordingObserver>();
  ronfire::PluginRegistry registry;
  registry.register_plugin(
      "observer", std::make_shared<ObserverFactory>(
                      [observer](const std::map<std::string, std::string>&) {
                        return observer;
                      }));
  auto routes = ronfire::RouteConfig::parse_with_registry(
      "[plugin.observer.main]\n", registry);
  ronfire::TtlCache cache;
  const ronfire::AsyncLogger logger;
  SocketPair pair;
  const int server_fd = pair.release_first();
  const int client_fd = pair.second();
  bool server_done = false;
  std::string response;

  auto scenario = [&]() -> Task<void> {
    EventLoop::current()->spawn(RunHttp1(server_fd, &routes, &root.value(),
                                         &cache, &logger, nullptr,
                                         &server_done));
    response = co_await ExchangeHttp1(
        client_fd,
        "POST /missing HTTP/1.1\r\nHost: h.example\r\n"
        "Connection: close\r\n\r\n");
    co_await WaitUntil(&server_done);
  };
  block_on(scenario());

  EXPECT_EQ(response.rfind("HTTP/1.1 405", 0), 0);
  ASSERT_EQ(observer->observations.size(), 1u);
  EXPECT_EQ(observer->observations.front().method, "POST");
  EXPECT_EQ(observer->observations.front().path, "/missing");
  EXPECT_EQ(observer->observations.front().host, "h.example");
  EXPECT_EQ(observer->observations.front().status, 405);
}

/** @brief Records a plaintext HTTP-to-HTTPS redirect for an allowed host. */
TEST(Plugins, ObservesHttp1Redirect) {
  TempDirectory base("h1-redirect");
  auto root = ronfire::DocumentRoot::make(base.path().string(),
                                          std::nullopt);
  ASSERT_TRUE(root.has_value()) << root.error();
  auto observer = std::make_shared<RecordingObserver>();
  ronfire::PluginRegistry registry;
  registry.register_plugin(
      "observer", std::make_shared<ObserverFactory>(
                      [observer](const std::map<std::string, std::string>&) {
                        return observer;
                      }));
  auto routes = ronfire::RouteConfig::parse_with_registry(
      "[plugin.observer.main]\n", registry);
  const ronfire::RedirectPolicy policy{{"example.test"}, 8443};
  ronfire::TtlCache cache;
  const ronfire::AsyncLogger logger;
  SocketPair pair;
  const int server_fd = pair.release_first();
  const int client_fd = pair.second();
  bool server_done = false;
  std::string response;

  auto scenario = [&]() -> Task<void> {
    EventLoop::current()->spawn(RunHttp1(server_fd, &routes, &root.value(),
                                         &cache, &logger, &policy,
                                         &server_done));
    response = co_await ExchangeHttp1(
        client_fd,
        "GET /old?x=1 HTTP/1.1\r\nHost: example.test\r\n"
        "User-Agent: RedirectAgent/2.0\r\n"
        "Referer: http://From.Example/path\r\n"
        "CF-Connecting-IP: 198.51.100.9\r\n"
        "CF-IPCountry: NL\r\n"
        "Connection: close\r\n\r\n");
    co_await WaitUntil(&server_done);
  };
  block_on(scenario());

  EXPECT_EQ(response.rfind("HTTP/1.1 308", 0), 0);
  ASSERT_EQ(observer->observations.size(), 1u);
  EXPECT_EQ(observer->observations.front().path, "/old");
  EXPECT_EQ(observer->observations.front().host, "example.test");
  EXPECT_EQ(observer->observations.front().status, 308);
  EXPECT_EQ(observer->observations.front().source.user_agent, "RedirectAgent/2.0");
  EXPECT_EQ(observer->observations.front().source.referrer_host, "from.example");
  EXPECT_EQ(observer->observations.front().source.cf_connecting_ip, "198.51.100.9");
  EXPECT_EQ(observer->observations.front().source.cf_ipcountry, "NL");
}

/** @brief Records a malformed request that never produced a parsed request. */
TEST(Plugins, ObservesHttp1MalformedRequest) {
  TempDirectory base("h1-malformed");
  auto root = ronfire::DocumentRoot::make(base.path().string(),
                                          std::nullopt);
  ASSERT_TRUE(root.has_value()) << root.error();
  auto observer = std::make_shared<RecordingObserver>();
  ronfire::PluginRegistry registry;
  registry.register_plugin(
      "observer", std::make_shared<ObserverFactory>(
                      [observer](const std::map<std::string, std::string>&) {
                        return observer;
                      }));
  auto routes = ronfire::RouteConfig::parse_with_registry(
      "[plugin.observer.main]\n", registry);
  ronfire::TtlCache cache;
  const ronfire::AsyncLogger logger;
  SocketPair pair;
  const int server_fd = pair.release_first();
  const int client_fd = pair.second();
  bool server_done = false;
  std::string response;

  auto scenario = [&]() -> Task<void> {
    EventLoop::current()->spawn(RunHttp1(server_fd, &routes, &root.value(),
                                         &cache, &logger, nullptr,
                                         &server_done));
    response =
        co_await ExchangeHttp1(client_fd, "GET / HTTP/9.9\r\n\r\n");
    co_await WaitUntil(&server_done);
  };
  block_on(scenario());

  EXPECT_EQ(response.rfind("HTTP/1.1 400", 0), 0);
  ASSERT_EQ(observer->observations.size(), 1u);
  EXPECT_EQ(observer->observations.front().method, "-");
  EXPECT_EQ(observer->observations.front().path, "-");
  EXPECT_EQ(observer->observations.front().host, "");
  EXPECT_EQ(observer->observations.front().status, 400);
}

/** @brief Records one translated HTTP/2 static response exactly once. */
TEST(Plugins, ObservesHttp2StaticResponse) {
  TempDirectory base("h2-static");
  auto root = ronfire::DocumentRoot::make(base.path().string(),
                                          std::nullopt);
  ASSERT_TRUE(root.has_value()) << root.error();
  auto observer = std::make_shared<RecordingObserver>();
  ronfire::PluginRegistry registry;
  registry.register_plugin(
      "observer", std::make_shared<ObserverFactory>(
                      [observer](const std::map<std::string, std::string>&) {
                        return observer;
                      }));
  auto routes = ronfire::RouteConfig::parse_with_registry(
      "[plugin.observer.main]\n", registry);
  ronfire::TtlCache cache;
  const ronfire::AsyncLogger logger;
  SocketPair pair;
  const int server_fd = pair.release_first();
  const int client_fd = pair.second();
  bool server_done = false;
  H2Result result;

  auto scenario = [&]() -> Task<void> {
    EventLoop::current()->spawn(RunHttp2(server_fd, &routes, &root.value(),
                                         &cache, &logger, &server_done));
    const ronfire::HpackHeaders fields = {
        {":method", "GET"},
        {":scheme", "https"},
        {":authority", "H2.Example"},
        {":path", "/missing?secret=1"},
        {"user-agent", "HttpTwo/3.0"},
        {"referer", "https://ref.h2/from?q=1"},
        {"cf-connecting-ip", "192.0.2.44"},
        {"cf-ipcountry", "JP"}};
    result = co_await ExchangeHttp2(client_fd, fields);
    ::shutdown(client_fd, SHUT_RDWR);
    co_await WaitUntil(&server_done);
  };
  block_on(scenario());

  EXPECT_EQ(result.status, 404);
  ASSERT_EQ(observer->observations.size(), 1u);
  const auto& seen = observer->observations.front();
  EXPECT_EQ(seen.method, "GET");
  EXPECT_EQ(seen.path, "/missing");
  EXPECT_EQ(seen.host, "h2.example");
  EXPECT_EQ(seen.protocol, "HTTP/2");
  EXPECT_EQ(seen.status, 404);
  EXPECT_FALSE(seen.upgrade);
  EXPECT_EQ(seen.source.peer_ip, "");  // Unix socket peers have no IP address.
  EXPECT_EQ(seen.source.user_agent, "HttpTwo/3.0");
  EXPECT_EQ(seen.source.referrer_host, "ref.h2");
  EXPECT_EQ(seen.source.cf_connecting_ip, "192.0.2.44");
  EXPECT_EQ(seen.source.cf_ipcountry, "JP");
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
