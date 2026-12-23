/** @file test_thread_safety.cpp @brief Concurrent access to shared server state. */

#include "test_util.h"

#include <sys/socket.h>
#include <unistd.h>

#include <atomic>
#include <cstdlib>
#include <fstream>
#include <string>
#include <thread>
#include <vector>

#include "config_store.h"
#include "plugins/upstream.h"
#include "static_files.h"

namespace {

using namespace ronfire;

/** @brief Creates and returns a unique temporary directory. */
std::string MakeTempDir(const std::string& prefix) {
  static std::atomic<int> counter{0};
  const auto base = std::filesystem::temp_directory_path() /
                    (prefix + std::to_string(::getpid()) + "-" +
                     std::to_string(counter.fetch_add(1)));
  EXPECT_TRUE(std::filesystem::create_directory(base));
  return base.string();
}

/** @brief Writes @p contents to @p path, replacing it atomically. */
void WriteConfig(const std::string& path, const std::string& contents) {
  const std::string temp = path + ".tmp";
  {
    std::ofstream file(temp);
    file << contents;
  }
  std::filesystem::rename(temp, path);
}

}  // namespace

/** @brief Checks that reloads and reader snapshots can run concurrently. */
TEST(ThreadSafety, ConfigStoreConcurrentReadersAndReload) {
  const std::string dir = MakeTempDir("ronfire-config-");
  const std::string path = dir + "/ronfire.conf";
  WriteConfig(path, "[cache.static]\nmax_age = 10\n");
  ConfigStore store(path, PluginRegistry::with_builtins(), false, dir, {path});
  store.LoadInitial();

  std::atomic<bool> stop{false};
  std::atomic<int> reads{0};
  std::vector<std::thread> readers;
  for (int i = 0; i < 4; ++i) {
    readers.emplace_back([&] {
      while (!stop.load(std::memory_order_relaxed)) {
        auto snapshot = store.current();
        ASSERT_NE(snapshot, nullptr);
        EXPECT_GE(snapshot->routes().static_cache().defaults.policy.max_age, 10);
        ++reads;
      }
    });
  }
  for (int i = 0; i < 30; ++i) {
    WriteConfig(path, "[cache.static]\nmax_age = " + std::to_string(10 + i) +
                          "\n");
    std::filesystem::last_write_time(
        path, std::filesystem::file_time_type::clock::now() +
                  std::chrono::seconds(5 + i));
    std::string error;
    EXPECT_NE(store.ReloadIfChanged(&error), ConfigStore::ReloadStatus::Failed)
        << error;
  }
  stop.store(true);
  for (auto& reader : readers) reader.join();
  EXPECT_GT(reads.load(), 0);
  std::filesystem::remove_all(dir);
}

/** @brief Checks that static path resolution and cache reads work concurrently. */
TEST(ThreadSafety, DocumentRootConcurrentResolve) {
  const std::string dir = MakeTempDir("ronfire-root-");
  {
    std::ofstream file(dir + "/index.html");
    file << "hello";
  }
  auto root = DocumentRoot::make(dir, std::nullopt);
  ASSERT_TRUE(root.has_value());
  StaticCacheConfig config;
  config.defaults.policy.max_age = 60;
  auto cached = DocumentRoot::make(dir, std::nullopt, config);
  ASSERT_TRUE(cached.has_value());

  std::vector<std::thread> workers;
  for (int i = 0; i < 4; ++i) {
    workers.emplace_back([&] {
      for (int j = 0; j < 50; ++j) {
        auto resolved = root.value().resolve("/index.html");
        ASSERT_TRUE(resolved.has_value());
        EXPECT_EQ(*resolved,
                  (std::filesystem::canonical(dir) / "index.html").string());
        auto response = serve_static_request(
            parse_http_request("GET /index.html HTTP/1.1\r\nHost: x\r\n\r\n")
                .value(),
            cached.value());
        EXPECT_NE(response.status.find("200"), std::string::npos);
      }
    });
  }
  for (auto& worker : workers) worker.join();
  clear_static_cache();
  std::filesystem::remove_all(dir);
}

/** @brief Checks that pool counters and pruning can be called concurrently. */
TEST(ThreadSafety, ConnectionPoolConcurrentStats) {
  upstream::ConnectionPool pool;
  const auto now = runtime::Clock::now();
  std::vector<std::thread> workers;
  for (int i = 0; i < 4; ++i) {
    workers.emplace_back([&] {
      for (int j = 0; j < 200; ++j) {
        pool.prune(now);
        EXPECT_EQ(pool.idle_count(), 0u);
        EXPECT_EQ(pool.stats().hits, 0u);
      }
    });
  }
  for (auto& worker : workers) worker.join();
}
