/** @file test_config_store.cpp @brief Configuration snapshot and reload tests. */

#include "test_util.h"

#include <chrono>
#include <filesystem>
#include <fstream>
#include <string>

#include "config_store.h"

namespace {

/** @brief Writes one static fixture file. */
void WriteFile(const std::filesystem::path& path, const std::string& text) {
  std::ofstream out(path);
  out << text;
}

/** @brief Writes one configuration file. */
void WriteConfig(const std::filesystem::path& path, const std::string& text) {
  std::ofstream out(path, std::ios::trunc);
  out << text;
}

/** @brief Forces a distinct timestamp so reload detection is deterministic. */
void Touch(const std::filesystem::path& path) {
  std::filesystem::last_write_time(
      path, std::filesystem::file_time_type::clock::now() +
                std::chrono::seconds(5));
}

}  // namespace

/** @brief Reloads a changed file and keeps the old snapshot on errors. */
TEST(ConfigStore, ReloadsValidChangesAndKeepsLastGood) {
  namespace fs = std::filesystem;
  const fs::path base = fs::temp_directory_path() /
                        ("ronfire-config-" + std::to_string(::getpid()));
  fs::remove_all(base);
  fs::create_directories(base);
  WriteFile(base / "index.html", "ok");
  const fs::path config = base / "ronfire.conf";
  WriteConfig(config, "[cache.static]\nmax_age = 10\netag = true\n");
  Touch(config);

  ronfire::ConfigStore store(config.string(),
                             ronfire::PluginRegistry::with_builtins(), false,
                             base.string(), {config.string()});
  store.LoadInitial();
  ASSERT_TRUE(store.current() != nullptr);
  EXPECT_EQ(store.current()->routes().static_cache().defaults.policy.max_age,
            std::optional<std::uint64_t>(10));
  EXPECT_EQ(store.current()
                ->document_root()
                .cache_config()
                .defaults.policy.max_age,
            std::optional<std::uint64_t>(10));
  EXPECT_EQ(store.ReloadIfChanged(),
            ronfire::ConfigStore::ReloadStatus::Unchanged);

  WriteConfig(config, "[cache.static]\nmax_age = 20\netag = true\n");
  Touch(config);
  EXPECT_EQ(store.ReloadIfChanged(),
            ronfire::ConfigStore::ReloadStatus::Reloaded);
  EXPECT_EQ(store.current()->routes().static_cache().defaults.policy.max_age,
            std::optional<std::uint64_t>(20));

  WriteConfig(config, "[cache.static]\nmax_age = nope\n");
  Touch(config);
  std::string error;
  EXPECT_EQ(store.ReloadIfChanged(&error),
            ronfire::ConfigStore::ReloadStatus::Failed);
  EXPECT_FALSE(error.empty());
  EXPECT_EQ(store.current()->routes().static_cache().defaults.policy.max_age,
            std::optional<std::uint64_t>(20));

  // A failed version is reported once, not on every tick.
  EXPECT_EQ(store.ReloadIfChanged(),
            ronfire::ConfigStore::ReloadStatus::Unchanged);

  // Removing the file keeps the last valid snapshot.
  fs::remove(config);
  EXPECT_EQ(store.ReloadIfChanged(),
            ronfire::ConfigStore::ReloadStatus::Unchanged);
  EXPECT_EQ(store.current()->routes().static_cache().defaults.policy.max_age,
            std::optional<std::uint64_t>(20));
  fs::remove_all(base);
}

/** @brief Picks up a file created after an allowed missing start. */
TEST(ConfigStore, AllowsMissingFileThenLoadsIt) {
  namespace fs = std::filesystem;
  const fs::path base = fs::temp_directory_path() /
                        ("ronfire-config-missing-" +
                         std::to_string(::getpid()));
  fs::remove_all(base);
  fs::create_directories(base);
  const fs::path config = base / "ronfire.conf";

  ronfire::ConfigStore store(config.string(),
                             ronfire::PluginRegistry::with_builtins(), true,
                             base.string(), {});
  store.LoadInitial();
  ASSERT_TRUE(store.current() != nullptr);
  EXPECT_EQ(store.current()->routes().route_count(), 0u);
  EXPECT_FALSE(
      store.current()->routes().static_cache().defaults.policy.max_age
          .has_value());

  WriteConfig(config, "[cache.static]\nmax_age = 30\n");
  Touch(config);
  EXPECT_EQ(store.ReloadIfChanged(),
            ronfire::ConfigStore::ReloadStatus::Reloaded);
  EXPECT_EQ(store.current()->routes().static_cache().defaults.policy.max_age,
            std::optional<std::uint64_t>(30));
  fs::remove_all(base);
}

/** @brief Requires an explicitly configured file at startup. */
TEST(ConfigStore, RejectsMissingRequiredFile) {
  namespace fs = std::filesystem;
  const fs::path base = fs::temp_directory_path() /
                        ("ronfire-config-required-" +
                         std::to_string(::getpid()));
  fs::remove_all(base);
  fs::create_directories(base);
  ronfire::ConfigStore store((base / "missing.conf").string(),
                             ronfire::PluginRegistry::with_builtins(), false,
                             base.string(), {});
  EXPECT_THROW(store.LoadInitial(), ronfire::ConfigError);
  fs::remove_all(base);
}
