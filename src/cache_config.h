/** @file cache_config.h @brief Shared cache policy and static cache rule model. */

#pragma once

#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <utility>
#include <vector>

namespace ronfire {

/**
 * @brief Cache-Control directives produced for a buffered response.
 *
 * Every directive is optional so an empty policy emits no header at all. The
 * fields mirror the standard HTTP response directives; conflicting values are
 * rejected by the configuration parser rather than here.
 */
struct CachePolicy {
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
    std::vector<std::string> parts;
    if (public_cache) parts.emplace_back("public");
    if (private_cache) parts.emplace_back("private");
    if (no_store) parts.emplace_back("no-store");
    if (no_cache) parts.emplace_back("no-cache");
    if (must_revalidate) parts.emplace_back("must-revalidate");
    if (proxy_revalidate) parts.emplace_back("proxy-revalidate");
    if (max_age.has_value()) parts.push_back("max-age=" + std::to_string(*max_age));
    if (s_maxage.has_value()) parts.push_back("s-maxage=" + std::to_string(*s_maxage));
    if (immutable) parts.emplace_back("immutable");
    if (stale_while_revalidate.has_value()) {
      parts.push_back("stale-while-revalidate=" +
                      std::to_string(*stale_while_revalidate));
    }
    if (stale_if_error.has_value()) {
      parts.push_back("stale-if-error=" + std::to_string(*stale_if_error));
    }
    std::string value;
    for (const auto& part : parts) {
      if (!value.empty()) value += ", ";
      value += part;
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
    if (prefix.has_value()) {
      const std::string& value = *prefix;
      if (value == "/") {
        if (path.empty() || path.front() != '/') return false;
      } else if (path != value) {
        if (path.size() <= value.size() ||
            path.compare(0, value.size(), value) != 0 ||
            path[value.size()] != '/') {
          return false;
        }
      }
    }
    if (!extensions.empty()) {
      bool found = false;
      for (const auto& extension : extensions) {
        const std::string suffix = "." + extension;
        if (path.size() < suffix.size()) continue;
        const std::size_t offset = path.size() - suffix.size();
        bool equal = true;
        for (std::size_t i = 0; i < suffix.size(); ++i) {
          char a = path[offset + i];
          char b = suffix[i];
          if (a >= 'A' && a <= 'Z') a = static_cast<char>(a + ('a' - 'A'));
          if (b >= 'A' && b <= 'Z') b = static_cast<char>(b + ('a' - 'A'));
          if (a != b) {
            equal = false;
            break;
          }
        }
        if (equal) {
          found = true;
          break;
        }
      }
      if (!found) return false;
    }
    return true;
  }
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
    for (const auto& rule : rules) {
      if (rule.Matches(path)) return rule;
    }
    return defaults;
  }
};

}  // namespace ronfire
