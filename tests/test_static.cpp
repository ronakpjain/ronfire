/** @file test_static.cpp @brief Static file tests. */

#include "test_util.h"

#include <fcntl.h>
#include <sys/stat.h>

#include <chrono>

using namespace testutil;

/**
 * @brief Creates or replaces a test fixture file.
 * @param path Fixture path in an existing directory.
 * @param text Contents to write.
 */
void WriteFile(const std::filesystem::path& path, const std::string& text) {
  std::ofstream out(path);
  out << text;
}

TEST(Static, CachedGetPinsWireAndHonorsPolicy) {
  namespace fs = std::filesystem;
  const auto base = fs::temp_directory_path() /
                    ("ronfire-wire-" + std::to_string(::getpid()));
  fs::create_directories(base);
  WriteFile(base / "index.html", "first");
  ronfire::StaticCacheConfig config;
  config.defaults.etag = true;
  auto root = ronfire::DocumentRoot::make(base.string(), std::nullopt, config);
  ASSERT_TRUE(root.has_value());
  const auto get = parse_http_request("GET / HTTP/1.1\r\n\r\n").value();
  const auto response = ronfire::serve_static_request(get, root.value());
  const auto wire = root.value().cached_get(get);
  ASSERT_NE(wire, nullptr);
  EXPECT_EQ(*wire, response.status + "Connection: keep-alive\r\n" +
                       response.headers + "first");
  for (const auto* request : {"HEAD / HTTP/1.1\r\n\r\n",
                              "GET / HTTP/1.1\r\nRange: bytes=1-2\r\n\r\n",
                              "GET / HTTP/1.1\r\nIf-None-Match: *\r\n\r\n"}) {
    EXPECT_FALSE(root.value().cached_get(parse_http_request(request).value()));
  }
  config.defaults.memory_max_bytes = 1;
  auto limited = ronfire::DocumentRoot::make(base.string(), std::nullopt, config);
  ASSERT_TRUE(limited.has_value());
  ASSERT_TRUE(limited.value().resolve("/"));
  EXPECT_FALSE(limited.value().cached_get(get));
  WriteFile(base / "index.html", "second");
  EXPECT_FALSE(root.value().cached_get(get));
  ronfire::serve_static_request(get, root.value());
  const auto updated = root.value().cached_get(get);
  ASSERT_NE(updated, nullptr);
  ronfire::clear_static_cache();
  EXPECT_FALSE(root.value().cached_get(get));
  EXPECT_TRUE(wire->ends_with("\r\n\r\nfirst"));
  EXPECT_TRUE(updated->ends_with("\r\n\r\nsecond"));
  fs::remove_all(base);
}

/** @brief Applies configured cache headers by path and extension. */
TEST(Static, ConfiguredCacheHeaders) {
  namespace fs = std::filesystem;
  const fs::path base = fs::temp_directory_path() /
                        ("ronfire-cache-" + std::to_string(::getpid()));
  fs::remove_all(base);
  fs::create_directories(base / "assets");
  WriteFile(base / "index.html", "index");
  WriteFile(base / "assets" / "app.css", "body{}");

  ronfire::StaticCacheConfig cache;
  cache.defaults.policy.max_age = 60;
  ronfire::StaticCacheRule assets;
  assets.prefix = "/assets";
  assets.policy.max_age = 31536000;
  assets.policy.public_cache = true;
  assets.policy.immutable = true;
  cache.rules.push_back(std::move(assets));

  auto root = ronfire::DocumentRoot::make(base.string(), std::nullopt, cache);
  ASSERT_TRUE(root.has_value()) << root.error();
  const auto asset = ronfire::serve_static_request(
      parse_http_request("GET /assets/app.css HTTP/1.1\r\n\r\n").value(),
      root.value());
  EXPECT_NE(asset.headers.find("Cache-Control: public, max-age=31536000, "
                               "immutable\r\n"),
            std::string::npos);
  const auto page = ronfire::serve_static_request(
      parse_http_request("GET /index.html HTTP/1.1\r\n\r\n").value(),
      root.value());
  EXPECT_NE(page.headers.find("Cache-Control: max-age=60\r\n"),
            std::string::npos);
  fs::remove_all(base);
}

/** @brief Returns one header value from a raw response header block. */
std::string ResponseHeader(const std::string& headers, const std::string& name) {
  std::size_t at = 0;
  while (at < headers.size()) {
    const std::size_t end = headers.find("\r\n", at);
    const std::string line =
        headers.substr(at, end == std::string::npos ? end : end - at);
    if (line.rfind(name + ": ", 0) == 0) {
      return line.substr(name.size() + 2);
    }
    if (end == std::string::npos) break;
    at = end + 2;
  }
  return {};
}

/** @brief Exercises ETag, Last-Modified, and conditional 304 responses. */
TEST(Static, ConditionalRequests) {
  namespace fs = std::filesystem;
  const fs::path base = fs::temp_directory_path() /
                        ("ronfire-validators-" + std::to_string(::getpid()));
  fs::remove_all(base);
  fs::create_directories(base);
  WriteFile(base / "page.html", "hello");

  ronfire::StaticCacheConfig cache;
  cache.defaults.policy.max_age = 30;
  cache.defaults.etag = true;
  cache.defaults.last_modified = true;
  auto root = ronfire::DocumentRoot::make(base.string(), std::nullopt, cache);
  ASSERT_TRUE(root.has_value()) << root.error();
  const auto& document_root = root.value();

  const auto first = ronfire::serve_static_request(
      parse_http_request("GET /page.html HTTP/1.1\r\n\r\n").value(),
      document_root);
  ASSERT_EQ(first.status, "HTTP/1.1 200 OK\r\n");
  const std::string etag = ResponseHeader(first.headers, "ETag");
  const std::string modified = ResponseHeader(first.headers, "Last-Modified");
  EXPECT_FALSE(etag.empty());
  EXPECT_FALSE(modified.empty());
  EXPECT_NE(first.headers.find("Cache-Control: max-age=30\r\n"),
            std::string::npos);

  const auto matching = ronfire::serve_static_request(
      parse_http_request("GET /page.html HTTP/1.1\r\nIf-None-Match: " + etag +
                         "\r\n\r\n")
          .value(),
      document_root);
  EXPECT_EQ(matching.status, "HTTP/1.1 304 Not Modified\r\n");
  EXPECT_TRUE(matching.body.empty());
  EXPECT_NE(matching.headers.find("ETag: " + etag + "\r\n"),
            std::string::npos);
  EXPECT_NE(matching.headers.find("Cache-Control: max-age=30\r\n"),
            std::string::npos);

  // Weak comparison accepts a weak form of the same opaque tag.
  const auto weak = ronfire::serve_static_request(
      parse_http_request("GET /page.html HTTP/1.1\r\nIf-None-Match: W/" +
                         etag + "\r\n\r\n")
          .value(),
      document_root);
  EXPECT_EQ(weak.status, "HTTP/1.1 304 Not Modified\r\n");

  const auto date_hit = ronfire::serve_static_request(
      parse_http_request("GET /page.html HTTP/1.1\r\nIf-Modified-Since: " +
                         modified + "\r\n\r\n")
          .value(),
      document_root);
  EXPECT_EQ(date_hit.status, "HTTP/1.1 304 Not Modified\r\n");

  // A present If-None-Match suppresses If-Modified-Since even on a mismatch.
  const auto precedence = ronfire::serve_static_request(
      parse_http_request("GET /page.html HTTP/1.1\r\nIf-None-Match: \"other\""
                         "\r\nIf-Modified-Since: " +
                         modified + "\r\n\r\n")
          .value(),
      document_root);
  EXPECT_EQ(precedence.status, "HTTP/1.1 200 OK\r\n");

  const auto head = ronfire::serve_static_request(
      parse_http_request("HEAD /page.html HTTP/1.1\r\nIf-None-Match: " + etag +
                         "\r\n\r\n")
          .value(),
      document_root);
  EXPECT_EQ(head.status, "HTTP/1.1 304 Not Modified\r\n");
  EXPECT_TRUE(head.body.empty());
  fs::remove_all(base);
}

/** @brief Leaves responses unchanged when validators are not configured. */
TEST(Static, ConditionalRequestsDisabled) {
  namespace fs = std::filesystem;
  const fs::path base = fs::temp_directory_path() /
                        ("ronfire-novalidators-" + std::to_string(::getpid()));
  fs::remove_all(base);
  fs::create_directories(base);
  WriteFile(base / "page.html", "hello");
  auto root = ronfire::DocumentRoot::make(base.string(), std::nullopt);
  ASSERT_TRUE(root.has_value());
  const auto response = ronfire::serve_static_request(
      parse_http_request("GET /page.html HTTP/1.1\r\n"
                         "If-None-Match: *\r\n\r\n")
          .value(),
      root.value());
  EXPECT_EQ(response.status, "HTTP/1.1 200 OK\r\n");
  EXPECT_EQ(response.headers.find("ETag:"), std::string::npos);
  EXPECT_EQ(response.headers.find("Last-Modified:"), std::string::npos);
  fs::remove_all(base);
}


TEST(Static, MemoryCachePolicy) {
  namespace fs = std::filesystem;
  const fs::path base = fs::temp_directory_path() /
                        ("ronfire-memory-" + std::to_string(::getpid()));
  fs::remove_all(base);
  fs::create_directories(base);
  const fs::path cached_path = base / "cached.bin";
  const fs::path live_path = base / "live.bin";
  const fs::path limited_path = base / "limited.bin";
  WriteFile(cached_path, "first");
  WriteFile(live_path, "first");
  WriteFile(limited_path, "first");

  struct stat cached_info {};
  struct stat live_info {};
  struct stat limited_info {};
  ASSERT_EQ(::stat(cached_path.c_str(), &cached_info), 0);
  ASSERT_EQ(::stat(live_path.c_str(), &live_info), 0);
  ASSERT_EQ(::stat(limited_path.c_str(), &limited_info), 0);

  ronfire::StaticCacheRule cached_rule;
  ronfire::StaticCacheRule live_rule;
  live_rule.memory = false;
  ronfire::StaticCacheRule limited_rule;
  limited_rule.memory_max_bytes = 4;

  // Prime the cache, then change same-sized contents while restoring mtime so
  // only the in-memory policy can distinguish the responses.
  ASSERT_EQ(ronfire::generate_response(cached_path.string(), cached_rule)
                .body.size(),
            5u);
  ASSERT_EQ(ronfire::generate_response(live_path.string(), live_rule)
                .body.size(),
            5u);
  ASSERT_EQ(ronfire::generate_response(limited_path.string(), limited_rule)
                .body.size(),
            5u);
  WriteFile(cached_path, "other");
  WriteFile(live_path, "other");
  WriteFile(limited_path, "other");
  const auto restore = [](const fs::path& path, const struct stat& info) {
    timespec times[2];
#if defined(__APPLE__)
    times[0] = timespec{info.st_atime, info.st_atimensec};
    times[1] = timespec{info.st_mtime, info.st_mtimensec};
#else
    times[0] = info.st_atim;
    times[1] = info.st_mtim;
#endif
    ASSERT_EQ(::utimensat(AT_FDCWD, path.c_str(), times, 0), 0);
  };
  restore(cached_path, cached_info);
  restore(live_path, live_info);
  restore(limited_path, limited_info);

  const auto cached_after =
      ronfire::generate_response(cached_path.string(), cached_rule);
  EXPECT_EQ(std::string(cached_after.body.begin(), cached_after.body.end()),
            "first");
  const auto live_after =
      ronfire::generate_response(live_path.string(), live_rule);
  EXPECT_EQ(std::string(live_after.body.begin(), live_after.body.end()),
            "other");
  const auto limited_after =
      ronfire::generate_response(limited_path.string(), limited_rule);
  EXPECT_EQ(std::string(limited_after.body.begin(), limited_after.body.end()),
            "other");
  ronfire::clear_static_cache();
  const auto cleared =
      ronfire::generate_response(cached_path.string(), cached_rule);
  EXPECT_EQ(std::string(cleared.body.begin(), cleared.body.end()), "other");
  fs::remove_all(base);
}


TEST(Static, DocumentRootContainment) {
  namespace fs = std::filesystem;
  const fs::path base = fs::temp_directory_path() /
                        ("ronfire-test-" + std::to_string(::getpid()));
  const fs::path root = base / "root";
  std::error_code ec;
  fs::remove_all(base, ec);
  fs::create_directories(root / "sub");
  fs::create_directories(root / ".git");
  WriteFile(root / "index.html", "<h1>root</h1>");
  WriteFile(root / "page.html", "<h1>page</h1>");
  WriteFile(root / "sub" / "index.html", "<h1>sub</h1>");
  WriteFile(root / "app.log", "secret");
  WriteFile(root / ".git" / "config", "secret");
  WriteFile(root / "denied.txt", "denied");
  WriteFile(base / "outside.txt", "outside");
  fs::create_symlink(base / "outside.txt", root / "link.txt");

  const auto docroot = ronfire::DocumentRoot::make(
      root.string(), (root / "denied.txt").string());
  ASSERT_TRUE(docroot.has_value()) << docroot.error();
  const auto& root_ref = docroot.value();
  EXPECT_TRUE(root_ref.resolve("/").has_value());
  EXPECT_TRUE(root_ref.resolve("/page").has_value());
  EXPECT_TRUE(root_ref.resolve("/sub/").has_value());
  EXPECT_FALSE(root_ref.resolve("/app.log").has_value());
  EXPECT_FALSE(root_ref.resolve("/.git/config").has_value());
  EXPECT_FALSE(root_ref.resolve("/../outside.txt").has_value());
  EXPECT_FALSE(root_ref.resolve("/denied.txt").has_value());
  EXPECT_FALSE(root_ref.resolve("/link.txt").has_value());
  EXPECT_FALSE(root_ref.resolve("/missing.html").has_value());
  const auto page = root_ref.resolve("/page");
  ASSERT_TRUE(page.has_value());
  const auto response = ronfire::generate_response(*page);
  EXPECT_EQ(response.status, "HTTP/1.1 200 OK\r\n");
  EXPECT_NE(response.headers.find("Content-Type: text/html"),
            std::string::npos);
  EXPECT_EQ(ronfire::guess_mime_type("/x/Resume.pdf"), "application/pdf");
  EXPECT_EQ(ronfire::guess_mime_type("/x/sitemap.xml"), "application/xml");

  // Every configured deny path is excluded, including a TLS key under the root.
  WriteFile(root / "tls-key.pem", "private");
  const auto denied_many = ronfire::DocumentRoot::make(
      root.string(),
      std::vector<std::string>{(root / "denied.txt").string(),
                               (root / "tls-key.pem").string()});
  ASSERT_TRUE(denied_many.has_value());
  EXPECT_FALSE(denied_many.value().resolve("/denied.txt").has_value());
  EXPECT_FALSE(denied_many.value().resolve("/tls-key.pem").has_value());
  fs::remove_all(base, ec);
}

/** @brief Verifies optimized HEAD/range replies match finalized full-read replies. */
TEST(Static, HeadAndRangesPreserveSemantics) {
  namespace fs = std::filesystem;
  const fs::path base = fs::temp_directory_path() /
                        ("ronfire-partial-" + std::to_string(::getpid()));
  fs::remove_all(base);
  fs::create_directories(base);
  WriteFile(base / "data.txt", "0123456789abcdefghijklmnopqrstuvwxyz");

  ronfire::StaticCacheConfig cache;
  cache.defaults.policy.max_age = 45;
  cache.defaults.etag = true;
  cache.defaults.last_modified = true;
  auto root_result =
      ronfire::DocumentRoot::make(base.string(), std::nullopt, cache);
  ASSERT_TRUE(root_result.has_value()) << root_result.error();
  const auto& root = root_result.value();
  const auto full_path = root.resolve("/data.txt");
  ASSERT_TRUE(full_path.has_value());
  const ronfire::StaticCacheRule& rule =
      root.cache_config().Match("/data.txt");
  const auto get =
      parse_http_request("GET /data.txt HTTP/1.1\r\n\r\n").value();

  for (const char* raw : {
           "HEAD /data.txt HTTP/1.1\r\n\r\n",
           "GET /data.txt HTTP/1.1\r\nRange: bytes=2-5\r\n\r\n",
           "GET /data.txt HTTP/1.1\r\nRange: bytes=-4\r\n\r\n",
           "GET /data.txt HTTP/1.1\r\nRange: bytes=30-\r\n\r\n",
           "HEAD /data.txt HTTP/1.1\r\nRange: bytes=2-5\r\n\r\n",
           "GET /data.txt HTTP/1.1\r\nRange: bytes=999-1000\r\n\r\n",
           "HEAD /data.txt HTTP/1.1\r\nRange: bytes=999-1000\r\n\r\n",
           "GET /data.txt HTTP/1.1\r\nRange: bytes=0-1,4-5\r\n\r\n",
           "HEAD /data.txt HTTP/1.1\r\nRange: bytes=0-1,4-5\r\n\r\n",
       }) {
    const auto request = parse_http_request(raw).value();
    auto reference = ronfire::generate_response(*full_path, rule);
    const auto expected =
        ronfire::finalize_response(std::move(reference), request);
    ronfire::clear_static_cache();
    const auto uncached = ronfire::serve_static_request(request, root);
    EXPECT_EQ(uncached.status, expected.status) << raw;
    EXPECT_EQ(uncached.headers, expected.headers) << raw;
    EXPECT_EQ(uncached.body, expected.body) << raw;

    // Prime the process cache with a full GET and verify partial reuse too.
    const auto primed = ronfire::serve_static_request(get, root);
    EXPECT_EQ(primed.status, "HTTP/1.1 200 OK\r\n");
    const auto cached = ronfire::serve_static_request(request, root);
    EXPECT_EQ(cached.status, expected.status) << raw;
    EXPECT_EQ(cached.headers, expected.headers) << raw;
    EXPECT_EQ(cached.body, expected.body) << raw;
    ronfire::clear_static_cache();
  }
  fs::remove_all(base);
}

/** @brief Serves HEAD and tiny ranges from a large sparse file by offset. */
TEST(Static, HeadAndSmallRangeOnLargeFile) {
  namespace fs = std::filesystem;
  const fs::path base = fs::temp_directory_path() /
                        ("ronfire-large-" + std::to_string(::getpid()));
  fs::remove_all(base);
  fs::create_directories(base);
  const fs::path big = base / "big.bin";
  const off_t size = static_cast<off_t>(64) * 1024 * 1024;
  const std::string tail = "0123456789ABCDEF";
  const int fd = ::open(big.c_str(), O_RDWR | O_CREAT | O_TRUNC, 0644);
  ASSERT_GE(fd, 0);
  ASSERT_EQ(::ftruncate(fd, size), 0);
  ASSERT_EQ(::pwrite(fd, tail.data(), tail.size(), size - tail.size()),
            static_cast<ssize_t>(tail.size()));
  ASSERT_EQ(::close(fd), 0);
  WriteFile(base / "empty.txt", "");
  ronfire::clear_static_cache();

  auto root_result = ronfire::DocumentRoot::make(base.string(), std::nullopt);
  ASSERT_TRUE(root_result.has_value()) << root_result.error();
  const auto& root = root_result.value();

  const auto head = ronfire::serve_static_request(
      parse_http_request("HEAD /big.bin HTTP/1.1\r\n\r\n").value(), root);
  EXPECT_EQ(head.status, "HTTP/1.1 200 OK\r\n");
  EXPECT_TRUE(head.body.empty());
  EXPECT_EQ(ResponseHeader(head.headers, "Content-Length"),
            std::to_string(static_cast<long long>(size)));
  EXPECT_EQ(ResponseHeader(head.headers, "Accept-Ranges"), "bytes");

  const auto tail_range = ronfire::serve_static_request(
      parse_http_request("GET /big.bin HTTP/1.1\r\nRange: bytes=" +
                         std::to_string(static_cast<long long>(size - 8)) +
                         "-" + std::to_string(static_cast<long long>(size - 1)) +
                         "\r\n\r\n")
          .value(),
      root);
  EXPECT_EQ(tail_range.status, "HTTP/1.1 206 Partial Content\r\n");
  EXPECT_EQ(std::string(tail_range.body.begin(), tail_range.body.end()),
            "89ABCDEF");
  EXPECT_EQ(ResponseHeader(tail_range.headers, "Content-Range"),
            "bytes " + std::to_string(static_cast<long long>(size - 8)) + "-" +
                std::to_string(static_cast<long long>(size - 1)) + "/" +
                std::to_string(static_cast<long long>(size)));
  EXPECT_EQ(ResponseHeader(tail_range.headers, "Content-Length"), "8");

  const auto suffix = ronfire::serve_static_request(
      parse_http_request("GET /big.bin HTTP/1.1\r\nRange: bytes=-4\r\n\r\n")
          .value(),
      root);
  EXPECT_EQ(suffix.status, "HTTP/1.1 206 Partial Content\r\n");
  EXPECT_EQ(std::string(suffix.body.begin(), suffix.body.end()), "CDEF");

  const auto head_range = ronfire::serve_static_request(
      parse_http_request("HEAD /big.bin HTTP/1.1\r\nRange: bytes=-4\r\n\r\n")
          .value(),
      root);
  EXPECT_EQ(head_range.status, "HTTP/1.1 206 Partial Content\r\n");
  EXPECT_TRUE(head_range.body.empty());
  EXPECT_EQ(ResponseHeader(head_range.headers, "Content-Length"), "4");

  const auto unsat = ronfire::serve_static_request(
      parse_http_request("GET /big.bin HTTP/1.1\r\nRange: bytes=" +
                         std::to_string(static_cast<long long>(size)) +
                         "-\r\n\r\n")
          .value(),
      root);
  EXPECT_EQ(unsat.status, "HTTP/1.1 416 Range Not Satisfiable\r\n");
  EXPECT_EQ(ResponseHeader(unsat.headers, "Content-Range"),
            "bytes */" + std::to_string(static_cast<long long>(size)));

  const auto empty_head = ronfire::serve_static_request(
      parse_http_request("HEAD /empty.txt HTTP/1.1\r\n\r\n").value(), root);
  EXPECT_EQ(empty_head.status, "HTTP/1.1 200 OK\r\n");
  EXPECT_TRUE(empty_head.body.empty());
  EXPECT_EQ(ResponseHeader(empty_head.headers, "Content-Length"), "0");
  const auto empty_range = ronfire::serve_static_request(
      parse_http_request("GET /empty.txt HTTP/1.1\r\nRange: bytes=0-0\r\n\r\n")
          .value(),
      root);
  EXPECT_EQ(empty_range.status, "HTTP/1.1 416 Range Not Satisfiable\r\n");
  EXPECT_EQ(ResponseHeader(empty_range.headers, "Content-Range"), "bytes */0");
  ronfire::clear_static_cache();
  fs::remove_all(base);
}

/** @brief Rejects a cached path replaced by a symlink after resolution. */
TEST(Static, SymlinkSwapAfterResolveRejected) {
  namespace fs = std::filesystem;
  const fs::path base = fs::temp_directory_path() /
                        ("ronfire-swap-" + std::to_string(::getpid()));
  const fs::path root = base / "root";
  std::error_code ec;
  fs::remove_all(base, ec);
  fs::create_directories(root);
  WriteFile(root / "page.html", "inside");
  WriteFile(base / "outside.txt", "secret");
  auto docroot = ronfire::DocumentRoot::make(root.string(), std::nullopt);
  ASSERT_TRUE(docroot.has_value()) << docroot.error();
  const auto& root_ref = docroot.value();
  ASSERT_TRUE(root_ref.resolve("/page.html").has_value());
  fs::remove(root / "page.html");
  fs::create_symlink(base / "outside.txt", root / "page.html");
  ronfire::clear_static_cache();

  const auto get = ronfire::serve_static_request(
      parse_http_request("GET /page.html HTTP/1.1\r\n\r\n").value(), root_ref);
  EXPECT_EQ(get.status, "HTTP/1.1 404 Not Found\r\n");
  EXPECT_EQ(std::string(get.body.begin(), get.body.end()),
            "<h1>404 Not Found</h1>");
  const auto head = ronfire::serve_static_request(
      parse_http_request("HEAD /page.html HTTP/1.1\r\n\r\n").value(),
      root_ref);
  EXPECT_EQ(head.status, "HTTP/1.1 404 Not Found\r\n");
  EXPECT_TRUE(head.body.empty());
  fs::remove_all(base, ec);
}

