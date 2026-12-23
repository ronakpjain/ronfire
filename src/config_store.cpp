/** @file config_store.cpp @brief Atomic configuration snapshot loading. */

#include "config_store.h"

#include <sys/stat.h>

#include <fstream>
#include <iterator>
#include <optional>
#include <utility>

namespace ronfire {
namespace {

/**
 * @param info File metadata returned by @c stat.
 * @return Modification time including its subsecond component.
 */
std::pair<std::int64_t, std::int64_t> MtimeOf(const struct stat& info) {
#if defined(__APPLE__)
  return {info.st_mtime, info.st_mtimensec};
#else
  return {info.st_mtim.tv_sec, info.st_mtim.tv_nsec};
#endif
}

}  // namespace

ConfigStore::ConfigStore(std::string path, PluginRegistry registry,
                         bool missing_allowed, std::string root_path,
                         std::vector<std::string> denied)
    : path_(std::move(path)),
      registry_(std::move(registry)),
      missing_allowed_(missing_allowed),
      root_path_(std::move(root_path)),
      denied_(std::move(denied)) {}

std::shared_ptr<ConfigSnapshot> ConfigStore::Load(
    bool allow_missing) const {
  std::ifstream file(path_);
  if (!file) {
    if (allow_missing && missing_allowed_) {
      RouteConfig routes;
      auto document_root =
          DocumentRoot::make(root_path_, denied_, routes.static_cache());
      if (!document_root.has_value()) {
        throw ConfigError(document_root.error());
      }
      return std::make_shared<ConfigSnapshot>(
          std::move(routes), std::move(document_root.value()));
    }
    throw ConfigError("cannot read config " + path_ + ": cannot open file");
  }
  const std::string contents((std::istreambuf_iterator<char>(file)),
                             std::istreambuf_iterator<char>());
  RouteConfig routes =
      RouteConfig::parse_with_registry(contents, registry_);
  auto document_root =
      DocumentRoot::make(root_path_, denied_, routes.static_cache());
  if (!document_root.has_value()) {
    throw ConfigError(document_root.error());
  }
  return std::make_shared<ConfigSnapshot>(
      std::move(routes), std::move(document_root.value()));
}

void ConfigStore::LoadInitial() {
  std::lock_guard<std::mutex> guard(reload_mutex_);
  struct stat info {};
  if (::stat(path_.c_str(), &info) == 0) {
    const auto mtime = MtimeOf(info);
    observed_ = Signature{static_cast<std::uint64_t>(info.st_dev),
                          static_cast<std::uint64_t>(info.st_ino),
                          static_cast<std::uint64_t>(info.st_size),
                          mtime.first, mtime.second};
    observed_valid_ = true;
  } else {
    observed_valid_ = false;
  }
  auto snapshot = Load(/*allow_missing=*/true);
  {
    std::lock_guard<std::mutex> guard(current_mutex_);
    current_ = std::move(snapshot);
  }
}

ConfigStore::ReloadStatus ConfigStore::ReloadIfChanged(std::string* error) {
  if (error != nullptr) {
    error->clear();
  }
  std::lock_guard<std::mutex> guard(reload_mutex_);
  struct stat info {};
  if (::stat(path_.c_str(), &info) != 0) {
    // A temporary disappearance keeps the last valid snapshot. A later
    // creation produces a new signature and is picked up normally.
    return ReloadStatus::Unchanged;
  }
  const auto mtime = MtimeOf(info);
  const Signature signature{static_cast<std::uint64_t>(info.st_dev),
                            static_cast<std::uint64_t>(info.st_ino),
                            static_cast<std::uint64_t>(info.st_size),
                            mtime.first, mtime.second};
  if (observed_valid_ && signature == observed_) {
    return ReloadStatus::Unchanged;
  }
  // Record the attempt so an invalid file is reported once, not every tick.
  observed_ = signature;
  observed_valid_ = true;
  try {
    auto snapshot = Load(/*allow_missing=*/false);
    {
      std::lock_guard<std::mutex> guard(current_mutex_);
      current_ = std::move(snapshot);
    }
  } catch (const std::exception& failure) {
    if (error != nullptr) {
      *error = failure.what();
    }
    return ReloadStatus::Failed;
  }
  return ReloadStatus::Reloaded;
}

}  // namespace ronfire
