/** @file cache_config.h @brief Shared cache policy and static cache rule model. */

#pragma once

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <optional>
#include <string>
#include <utility>
#include <vector>

namespace ronfire {

namespace cache_detail {

/** @param value Input byte.
 * @return ASCII lowercase equivalent or the original byte. */
inline char CacheLowerAscii(char value) {
  return (value >= 'A' && value <= 'Z')
             ? static_cast<char>(value + ('a' - 'A'))
             : value;
}

/**
 * @brief Tests a path slice against an extension without constructing a suffix.
 * @param path Start of the path slice of length @p text.size().
 * @param text Extension text.
 * @return Whether both strings match after ASCII case folding.
 */
inline bool CacheEqualsIgnoreCase(const char* path, const std::string& text) {
  if (text.empty()) return true;
  if (path[0] != text[0] &&
      CacheLowerAscii(path[0]) != CacheLowerAscii(text[0])) {
    return false;
  }
  if (std::memcmp(path, text.data(), text.size()) == 0) return true;
  for (std::size_t i = 1; i < text.size(); ++i) {
    if (CacheLowerAscii(path[i]) != CacheLowerAscii(text[i])) return false;
  }
  return true;
}

/** @brief Per-path offsets shared by every static rule match for that path. */
struct StaticPathContext {
  /// @param path Borrowed query-free request path.
  explicit StaticPathContext(const std::string& path)
      : data(path.data()), size(path.size()) {
    const std::size_t dot = path.rfind('.');
    if (dot != std::string::npos) {
      has_extension = true;
      extension_offset = dot + 1;
      extension_size = size - extension_offset;
    }
  }

  /// Path bytes.
  const char* data;
  /// Path length.
  std::size_t size;
  /// Start of the last extension.
  std::size_t extension_offset = 0;
  /// Length of the last extension.
  std::size_t extension_size = 0;
  /// Whether the path contains an extension.
  bool has_extension = false;
};

}  // namespace cache_detail

/**
 * @brief Cache-Control directives produced for a buffered response.
 *
 * Every directive is optional so an empty policy emits no header at all. The
 * fields mirror the standard HTTP response directives; conflicting values are
 * rejected by the configuration parser rather than here.
 */
struct CachePolicy {
  /// @return Whether every cache policy field matches.
  bool operator==(const CachePolicy&) const = default;
  std::optional<std::uint64_t> max_age;        ///< Freshness lifetime in seconds.
  std::optional<std::uint64_t> s_maxage;       ///< Shared-cache lifetime in seconds.
  std::optional<std::uint64_t> stale_while_revalidate; ///< Background refresh window.
  std::optional<std::uint64_t> stale_if_error; ///< Error fallback window.
  bool public_cache = false;                   ///< Allow shared caches.
  bool private_cache = false;                  ///< Restrict to private caches.
  bool no_cache = false;                       ///< Require revalidation before reuse.
  bool no_store = false;                       ///< Forbid storing any copy.
  bool must_revalidate = false;                ///< Require revalidation once stale.
  bool proxy_revalidate = false;               ///< Same, for shared caches only.
  bool immutable = false;                      ///< Body will never change during freshness.

  /** @return Whether no Cache-Control directives are configured. */
  bool empty() const {
    return !max_age.has_value() && !s_maxage.has_value() &&
           !stale_while_revalidate.has_value() &&
           !stale_if_error.has_value() && !public_cache && !private_cache &&
           !no_cache && !no_store && !must_revalidate && !proxy_revalidate &&
           !immutable;
  }

  /**
   * @brief Renders the configured directives into a Cache-Control value.
   * @return Comma-separated directives, or an empty string for an empty policy.
   */
  std::string CacheControlValue() const {
    if (empty()) return {};
    std::string value;
    value.reserve(96);
    const auto append_directive = [&value](const char* directive) {
      if (!value.empty()) value += ", ";
      value += directive;
    };
    const auto append_numeric = [&value](const char* directive,
                                         std::uint64_t number) {
      if (!value.empty()) value += ", ";
      value += directive;
      value += std::to_string(number);
    };
    if (public_cache) append_directive("public");
    if (private_cache) append_directive("private");
    if (no_store) append_directive("no-store");
    if (no_cache) append_directive("no-cache");
    if (must_revalidate) append_directive("must-revalidate");
    if (proxy_revalidate) append_directive("proxy-revalidate");
    if (max_age.has_value()) append_numeric("max-age=", *max_age);
    if (s_maxage.has_value()) append_numeric("s-maxage=", *s_maxage);
    if (immutable) append_directive("immutable");
    if (stale_while_revalidate.has_value()) {
      append_numeric("stale-while-revalidate=", *stale_while_revalidate);
    }
    if (stale_if_error.has_value()) {
      append_numeric("stale-if-error=", *stale_if_error);
    }
    return value;
  }
};

/**
 * @brief One static-file cache rule and its path selectors.
 *
 * A rule without selectors is the default policy. A rule matches when every
 * configured selector matches: an optional path prefix and an optional list of
 * case-insensitive filename extensions.
 */
struct StaticCacheRule {
  std::optional<std::string> prefix; ///< Path prefix on a segment boundary.
  std::vector<std::string> extensions; ///< Lowercase extensions without dots.
  CachePolicy policy;                  ///< Downstream Cache-Control directives.
  bool etag = false;                   ///< Emit and honor a strong ETag.
  bool last_modified = false;          ///< Emit and honor Last-Modified.
  bool memory = true;                  ///< Keep file bodies in the process cache.
  std::optional<std::size_t> memory_max_bytes; ///< Largest body to keep in memory.

  /**
   * @param path Query-free request path.
   * @return Whether this rule's selectors match the path.
   */
  bool Matches(const std::string& path) const {
    const cache_detail::StaticPathContext context(path);
    return MatchesWithContext(path, context);
  }

 private:
  /**
   * @param path Query-free request path.
   * @param path_size Size of @p path.
   * @return Whether the configured prefix matches on a segment boundary.
   */
  bool PrefixMatches(const char* path, std::size_t path_size) const {
    if (!prefix.has_value()) return true;
    const std::string& value = *prefix;
    if (value.size() == 1 && value[0] == '/') {
      return path_size != 0 && path[0] == '/';
    }
    const std::size_t prefix_size = value.size();
    if (path_size < prefix_size) return false;
    if (prefix_size != 0 &&
        (path[0] != value[0] ||
         (prefix_size > 1 &&
          path[prefix_size - 1] != value[prefix_size - 1]) ||
         std::memcmp(path, value.data(), prefix_size) != 0)) {
      return false;
    }
    return path_size == prefix_size || path[prefix_size] == '/';
  }

  /**
   * @param path Query-free request path.
   * @param context Precomputed path length and final extension offsets.
   * @return Whether the configured selectors match the path.
   */
  bool MatchesWithContext(const std::string& path,
                          const cache_detail::StaticPathContext& context) const {
    if (!PrefixMatches(path.data(), path.size())) return false;
    if (extensions.empty()) return true;
    if (!context.has_extension) return false;
    for (const auto& extension : extensions) {
      if (extension.size() == context.extension_size) {
        if (cache_detail::CacheEqualsIgnoreCase(
                context.data + context.extension_offset, extension)) {
          return true;
        }
        continue;
      }
      const std::size_t suffix_size = extension.size() + 1;
      if (context.size < suffix_size) continue;
      const std::size_t dot = context.size - suffix_size;
      if (context.data[dot] != '.') continue;
      if (cache_detail::CacheEqualsIgnoreCase(context.data + dot + 1, extension)) {
        return true;
      }
    }
    return false;
  }

  friend struct StaticCacheConfig;
};

/** @brief Default policy plus ordered static-file rule overrides. */
struct StaticCacheConfig {
  StaticCacheRule defaults;            ///< Applied when no rule matches.
  std::vector<StaticCacheRule> rules;  ///< Evaluated in configuration order.

  /**
   * @param path Query-free request path.
   * @return The first matching rule, or the default policy.
   */
  const StaticCacheRule& Match(const std::string& path) const {
    const cache_detail::StaticPathContext context(path);
    for (const auto& rule : rules) {
      if (rule.MatchesWithContext(path, context)) return rule;
    }
    return defaults;
  }
};

}  // namespace ronfire
