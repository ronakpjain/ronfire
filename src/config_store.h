/** @file config_store.h @brief Immutable runtime configuration and file reload. */

#pragma once

#include <cstdint>
#include <memory>
#include <mutex>
#include <string>
#include <utility>
#include <vector>

#include "plugins.h"
#include "static_files.h"

namespace ronfire {

/**
 * @brief Immutable routes and static root from one successfully loaded config.
 *
 * A connection keeps the snapshot it started with, so replacing the current
 * snapshot never invalidates handler state that an in-flight request uses.
 */
class ConfigSnapshot {
 public:
  /**
   * @param routes Parsed plugin routes and static cache rules.
   * @param document_root Canonical root sharing the same static cache rules.
   */
  ConfigSnapshot(RouteConfig routes, DocumentRoot document_root)
      : routes_(std::move(routes)), document_root_(std::move(document_root)) {}

  /** @return The route table and observers for this generation. */
  RouteConfig& routes() { return routes_; }
  /** @return The route table and observers for this generation. */
  const RouteConfig& routes() const { return routes_; }
  /** @return The document root with this generation's static cache policy. */
  const DocumentRoot& document_root() const { return document_root_; }

 private:
  RouteConfig routes_; ///< Routes and observers for this generation.
  DocumentRoot document_root_; ///< Root and path cache shared by connections using this generation.
};

/**
 * @brief Owns the active configuration and reloads it when the file changes.
 *
 * Reloads are atomic at the snapshot level: a file is parsed and its document
 * root is validated before it replaces the current snapshot. A failed reload
 * leaves the previous snapshot active. Readers on any worker thread see a
 * complete snapshot, and reload attempts are serialized internally.
 *
 * Listener, TLS, and document-root command-line settings are not part of the
 * file and do not change on reload.
 */
class ConfigStore {
 public:
  /** @brief Result of one change check. */
  enum class ReloadStatus {
    Unchanged, ///< The file signature did not change, or cannot be read.
    Reloaded,  ///< A new valid snapshot replaced the current one.
    Failed     ///< The file changed but did not produce a valid snapshot.
  };

  /**
   * @param path Configuration file path.
   * @param registry Factories used to build plugin instances.
   * @param missing_allowed Whether an absent initial file means empty config.
   * @param root_path Document root command-line value.
   * @param denied Static paths to exclude, such as the config and private keys.
   */
  ConfigStore(std::string path, PluginRegistry registry, bool missing_allowed,
              std::string root_path, std::vector<std::string> denied);

  /**
   * @brief Loads the initial snapshot.
   * @throws ConfigError If the file is required and unreadable, or invalid.
   */
  void LoadInitial();

  /**
   * @brief Reloads the file if its identity, size, or timestamp changed.
   * @param[out] error Set to a diagnostic when the result is @c Failed.
   * @return Whether the file was unchanged, reloaded, or rejected.
   */
  ReloadStatus ReloadIfChanged(std::string* error = nullptr);

  /** @return The active snapshot, never null after #LoadInitial succeeds. */
  std::shared_ptr<ConfigSnapshot> current() const {
    std::lock_guard<std::mutex> guard(current_mutex_);
    return current_;
  }

 private:
  /** @brief File identity and metadata used to detect a new generation. */
  struct Signature {
    std::uint64_t device = 0; ///< Device number.
    std::uint64_t inode = 0;  ///< Inode number.
    std::uint64_t size = 0;   ///< File size in bytes.
    std::int64_t mtime_sec = 0;  ///< Modification time, seconds.
    std::int64_t mtime_nsec = 0; ///< Modification time, nanoseconds.

    /** @param other Signature to compare. @return Whether all fields match. */
    bool operator==(const Signature& other) const {
      return device == other.device && inode == other.inode &&
             size == other.size && mtime_sec == other.mtime_sec &&
             mtime_nsec == other.mtime_nsec;
    }
  };

  /**
   * @brief Parses one configuration generation.
   * @param allow_missing Whether an absent file may mean empty configuration.
   * @return A non-null snapshot.
   * @throws ConfigError If the file is unreadable or any section is invalid.
   */
  std::shared_ptr<ConfigSnapshot> Load(bool allow_missing) const;

  std::string path_;              ///< Configuration file path.
  PluginRegistry registry_;       ///< Factories used for every generation.
  bool missing_allowed_ = false;  ///< Whether the initial file may be absent.
  std::string root_path_;         ///< Document root command-line value.
  std::vector<std::string> denied_; ///< Static paths excluded at startup.
  /// Guards current_ for readers on worker threads.
  mutable std::mutex current_mutex_;
  std::shared_ptr<ConfigSnapshot> current_; ///< Active generation.
  std::mutex reload_mutex_;       ///< Serializes LoadInitial and ReloadIfChanged.
  Signature observed_{};          ///< Last file signature considered.
  bool observed_valid_ = false;   ///< Whether observed_ is populated.
};

}  // namespace ronfire
