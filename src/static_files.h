/** @file static_files.h @brief Static path resolution, file responses, and MIME types. */

#pragma once

#include <array>
#include <memory>
#include <mutex>
#include <optional>
#include <shared_mutex>
#include <string>
#include <unordered_map>
#include <vector>

#include "cache_config.h"
#include "http.h"
#include "runtime/io.h"
#include "transport.h"

namespace ronfire {

/**
 * @brief Resolves request paths against a canonical directory.
 *
 * On a cache miss, resolves symlinks and requires that the resulting regular
 * file be within the root. The path cache is synchronized for concurrent
 * worker threads.
 */
class DocumentRoot {
 public:
  /**
   * @brief Canonicalizes an existing directory.
   * @param root Existing document root directory.
   * @param denied Paths to exclude if they can be canonicalized at startup,
   *        such as the plugin configuration and TLS private key.
   * @param cache Static cache policy applied to resolved files.
   * @return An initialized resolver, or an error if the root is not a directory.
   */
  static runtime::Expected<DocumentRoot, std::string> make(
      const std::string& root, const std::vector<std::string>& denied,
      StaticCacheConfig cache = {});

  /**
   * @brief Single-path compatibility overload for #make.
   * @param root Existing document root directory.
   * @param denied Optional path to exclude.
   * @param cache Static cache policy applied to resolved files.
   * @return An initialized resolver, or an error if the root is not a directory.
   */
  static runtime::Expected<DocumentRoot, std::string> make(
      const std::string& root, const std::optional<std::string>& denied,
      StaticCacheConfig cache = {});

  /** @brief Constructs an empty root; callers should use @ref make. */
  DocumentRoot() = default;
  /// @param other Root whose canonical state and path cache move here.
  DocumentRoot(DocumentRoot&& other);
  /// @param other Root whose canonical state and path cache move here.
  /// @return This root.
  DocumentRoot& operator=(DocumentRoot&& other);
  DocumentRoot(const DocumentRoot&) = delete;
  DocumentRoot& operator=(const DocumentRoot&) = delete;

  /**
   * @brief Maps a request path to a static file or directory index.
   *
   * The root and slash-terminated paths use @c index.html. An extensionless
   * path tries the same name with @c .html, then an index under that name.
   * Dot-prefixed request components and files named @c app.log are excluded,
   * as is the optional denied file.
   *
   * @param path Query-free request path.
   * @return A cached or newly resolved canonical path, or @c nullopt for no match.
   * @note Successful mappings persist for this resolver's lifetime. Only
   *       paths with no cached mapping go through filesystem resolution.
   */
  std::optional<std::string> resolve(const std::string& path) const;

  /// @param request Validated static request.
  /// @return Pinned response bytes or null on a miss.
  /// A complete HTTP/1.x keep-alive reply, pinned across asynchronous writes.
  /// Returns null on misses and for requests requiring response finalization.
  std::shared_ptr<const std::string> cached_get(const HttpRequest& request) const;

  /** @return The static cache policy used for responses from this root. */
  const StaticCacheConfig& cache_config() const { return cache_config_; }

 private:
  std::string canonical_root_; ///< Resolved boundary for static lookups.
  std::vector<std::string> denied_; ///< Canonical files excluded from serving.
  StaticCacheConfig cache_config_; ///< Ordered policies for request paths.
  /** @brief One shard of the resolved-path cache. */
  struct PathShard {
    mutable std::shared_mutex mutex; ///< Guards entries.
    std::unordered_map<std::string, std::string> entries; ///< Path to file.
  };

  /// Number of resolved-path shards.
  static constexpr std::size_t kPathShards = 16;
  /// Sharded successful URL to canonical file mappings.
  mutable std::array<PathShard, kPathShards> cache_shards_;
  /** @param path Request path. @return Shard owning its cached resolution. */
  PathShard& path_shard(const std::string& path) const;
  /**
   * @brief Checks candidates without consulting or updating the cache.
   * @param path Query-free request path.
   * @return The first permitted canonical file, or @c nullopt.
   */
  std::optional<std::string> ResolveOnce(const std::string& path) const;
};

/**
 * @brief Reads a static file into a buffered response under a cache policy.
 *
 * Cached responses are reused when the file's modification time and size
 * still match and the rule allows in-memory reuse. This process-wide cache is
 * used from the event-loop thread.
 *
 * @param full_path Canonical file path obtained from DocumentRoot::resolve().
 * @param rule Cache policy selected for the request path.
 * @return A 200 response with the file bytes read, or a 404 if the path is
 *         no longer a regular file or cannot be opened.
 */
HttpResponse generate_response(const std::string& full_path,
                               const StaticCacheRule& rule);

/**
 * @brief Reads a static file into a buffered response with default caching.
 * @param full_path Canonical file path obtained from DocumentRoot::resolve().
 * @return A 200 response with the file bytes read, or a 404 if the path is
 *         no longer a regular file or cannot be opened.
 */
HttpResponse generate_response(const std::string& full_path);

/**
 * @brief Drops every response retained by the process-wide static cache.
 *
 * Cache policy and request handlers can change on a configuration reload.
 * Clearing avoids serving headers or bytes selected by the previous policy.
 */
void clear_static_cache();

/**
 * @brief Serves a static website request after routing and method checks.
 * @param request Parsed GET or HEAD request.
 * @param document_root Root used to resolve the request path.
 * @return A file or 404 response with range and HEAD semantics applied.
 */
HttpResponse serve_static_request(const HttpRequest& request,
                                  const DocumentRoot& document_root);

/**
 * @brief Looks up Content-Type by case-sensitive filename extension.
 * @param path File path.
 * @return MIME type (application/octet-stream when unknown).
 */
std::string guess_mime_type(const std::string& path);

/**
 * @brief Extracts the path from a raw GET or HEAD request for legacy callers.
 * @param request Complete request header block.
 * @param logger Optional logger for a parsed but unsupported method.
 * @return The path without the query string, or @c nullopt if rejected.
 */
std::optional<std::string> parse_request_path(
    const std::string& request, const AsyncLogger* logger = nullptr);

/**
 * @brief Resolves a legacy GET or HEAD request relative to the current directory.
 * @param request Complete request header block.
 * @param logger Optional logger for a parsed but unsupported method.
 * @return A canonical file path, or @c nullopt if parsing or resolution fails.
 */
std::optional<std::string> parse_request(const std::string& request,
                                         const AsyncLogger* logger = nullptr);

}  // namespace ronfire
