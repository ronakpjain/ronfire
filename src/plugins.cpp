/** @file plugins.cpp @brief Plugin registration, config parsing, and exact-route dispatch. */

#include "plugins.h"

#include <algorithm>
#include <fstream>
#include <functional>
#include <limits>
#include <map>
#include <set>
#include <tuple>
#include <utility>

namespace ronfire {
namespace {

/**
 * @param value Candidate plugin, instance, or field name.
 * @return Whether the name is nonempty and uses only ASCII letters, digits,
 *         underscores, or hyphens.
 */
bool ValidIdentifier(const std::string& value) {
  if (value.empty()) {
    return false;
  }
  for (char c : value) {
    const bool ok = (c >= '0' && c <= '9') || (c >= 'A' && c <= 'Z') ||
                    (c >= 'a' && c <= 'z') || c == '_' || c == '-';
    if (!ok) {
      return false;
    }
  }
  return true;
}

/**
 * @param s Config text to trim.
 * @return The text without leading or trailing space, tab, or carriage return.
 */
std::string TrimAscii(std::string s) {
  std::size_t start = 0;
  while (start < s.size() && (s[start] == ' ' || s[start] == '\t' ||
                              s[start] == '\r')) {
    ++start;
  }
  std::size_t end = s.size();
  while (end > start && (s[end - 1] == ' ' || s[end - 1] == '\t' ||
                         s[end - 1] == '\r')) {
    --end;
  }
  return s.substr(start, end - start);
}

/**
 * @param referer Raw Referer field value.
 * @return Lowercase host for an @c http or @c https URL, ignoring user
 *         information, port, path, and query; empty for any other value.
 */
std::string ReferrerHost(const std::string& referer) {
  const std::string value = TrimAscii(referer);
  const std::size_t scheme_end = value.find("://");
  if (scheme_end == std::string::npos) {
    return {};
  }
  std::string scheme = value.substr(0, scheme_end);
  for (char& c : scheme) {
    if (c >= 'A' && c <= 'Z') {
      c = static_cast<char>(c + ('a' - 'A'));
    }
  }
  if (scheme != "http" && scheme != "https") {
    return {};
  }
  const std::size_t authority_start = scheme_end + 3;
  const std::size_t authority_end =
      value.find_first_of("/?#", authority_start);
  const std::string authority =
      value.substr(authority_start, authority_end == std::string::npos
                                        ? std::string::npos
                                        : authority_end - authority_start);
  return normalize_authority_host(authority).value_or(std::string());
}

/**
 * @brief Reports a configuration error with its source line.
 * @param line One-based line number in the input.
 * @param message Explanation of the error.
 * @throws ConfigError Always, with the line number prepended.
 */
[[noreturn]] void ThrowLine(std::size_t line, const std::string& message) {
  throw ConfigError("line " + std::to_string(line) + ": " + message);
}

/** @brief Parsed section with its source line, before factory validation. */
struct RawSection {
  /** @brief Which configuration family owns the section. */
  enum class Kind {
    Plugin,       ///< @c [plugin.NAME.INSTANCE]
    CacheDefault, ///< @c [cache.static]
    CacheRule     ///< @c [cache.static.INSTANCE]
  };
  Kind kind = Kind::Plugin;                  ///< Section family.
  std::string plugin;                        ///< Registry lookup name.
  std::string instance;                      ///< Name distinguishing sections.
  std::size_t line;                           ///< One-based line of the section header.
  std::map<std::string, std::string> fields;  ///< Parsed keys and their trimmed values.
};

/**
 * @param value Text to fold.
 * @return A copy with ASCII uppercase letters mapped to lowercase.
 */
std::string LowerAscii(std::string value) {
  for (char& c : value) {
    if (c >= 'A' && c <= 'Z') {
      c = static_cast<char>(c + ('a' - 'A'));
    }
  }
  return value;
}

/**
 * @brief Reads one optional boolean cache field.
 * @param fields Section fields.
 * @param name Field to read.
 * @param fallback Value used when the field is absent.
 * @return The configured boolean.
 * @throws ConfigError If the value is not @c true or @c false.
 */
bool ParseCacheBool(const std::map<std::string, std::string>& fields,
                    const std::string& name, bool fallback) {
  const auto it = fields.find(name);
  if (it == fields.end()) {
    return fallback;
  }
  if (it->second == "true") {
    return true;
  }
  if (it->second == "false") {
    return false;
  }
  throw ConfigError("cache field " + name + " must be true or false");
}

/**
 * @brief Reads one optional non-negative decimal cache field.
 * @param fields Section fields.
 * @param name Field to read.
 * @return The parsed value, or @c nullopt when the field is absent.
 * @throws ConfigError If the value is malformed or too large.
 */
std::optional<std::uint64_t> ParseCacheInteger(
    const std::map<std::string, std::string>& fields, const std::string& name) {
  const auto it = fields.find(name);
  if (it == fields.end()) {
    return std::nullopt;
  }
  const std::string& text = it->second;
  if (text.empty() ||
      text.find_first_not_of("0123456789") != std::string::npos) {
    throw ConfigError("cache field " + name +
                      " must be a non-negative integer");
  }
  std::uint64_t value = 0;
  for (char c : text) {
    const std::uint64_t digit = static_cast<std::uint64_t>(c - '0');
    if (value > (std::numeric_limits<std::uint64_t>::max() - digit) / 10) {
      throw ConfigError("cache field " + name + " is too large");
    }
    value = value * 10 + digit;
  }
  return value;
}

/**
 * @brief Parses the Cache-Control directives shared by static and plugin rules.
 * @param fields Section fields.
 * @return The parsed policy.
 * @throws ConfigError If a directive value is malformed or contradictory.
 */
CachePolicy ParseCachePolicy(
    const std::map<std::string, std::string>& fields) {
  CachePolicy policy;
  policy.max_age = ParseCacheInteger(fields, "max_age");
  policy.s_maxage = ParseCacheInteger(fields, "s_maxage");
  policy.stale_while_revalidate =
      ParseCacheInteger(fields, "stale_while_revalidate");
  policy.stale_if_error = ParseCacheInteger(fields, "stale_if_error");
  policy.public_cache = ParseCacheBool(fields, "public", false);
  policy.private_cache = ParseCacheBool(fields, "private", false);
  policy.no_cache = ParseCacheBool(fields, "no_cache", false);
  policy.no_store = ParseCacheBool(fields, "no_store", false);
  policy.must_revalidate = ParseCacheBool(fields, "must_revalidate", false);
  policy.proxy_revalidate = ParseCacheBool(fields, "proxy_revalidate", false);
  policy.immutable = ParseCacheBool(fields, "immutable", false);
  if (policy.public_cache && policy.private_cache) {
    throw ConfigError("cache policy cannot be both public and private");
  }
  return policy;
}

/**
 * @brief Parses one comma-separated extension list for a static cache rule.
 * @param value Raw field value.
 * @return Unique lowercase suffixes without a leading dot.
 * @throws ConfigError If a suffix is empty or contains invalid characters.
 */
std::vector<std::string> ParseExtensions(const std::string& value) {
  std::vector<std::string> extensions;
  std::size_t at = 0;
  while (at <= value.size()) {
    const std::size_t comma = value.find(',', at);
    std::string piece = TrimAscii(value.substr(
        at, comma == std::string::npos ? comma : comma - at));
    if (piece.empty()) {
      if (comma == std::string::npos) break;
      throw ConfigError("cache extensions must not contain empty entries");
    }
    while (!piece.empty() && piece.front() == '.') {
      piece.erase(piece.begin());
    }
    if (piece.empty()) {
      throw ConfigError("cache extension must not be empty");
    }
    for (char c : piece) {
      const bool ok = (c >= '0' && c <= '9') || (c >= 'A' && c <= 'Z') ||
                      (c >= 'a' && c <= 'z') || c == '+' || c == '-' ||
                      c == '_' || c == '.';
      if (!ok) {
        throw ConfigError("invalid cache extension: " + piece);
      }
    }
    piece = LowerAscii(std::move(piece));
    if (std::find(extensions.begin(), extensions.end(), piece) ==
        extensions.end()) {
      extensions.push_back(std::move(piece));
    }
    if (comma == std::string::npos) break;
    at = comma + 1;
  }
  return extensions;
}

/**
 * @brief Builds a static cache rule from one @c [cache.static.*] section.
 * @param fields Section fields.
 * @param is_default Whether this is the selector-free default section.
 * @return The validated rule.
 * @throws ConfigError If a field is unknown, malformed, or has no selector.
 */
StaticCacheRule ParseStaticCacheRule(
    const std::map<std::string, std::string>& fields, bool is_default) {
  static const std::set<std::string> kPolicyFields = {
      "max_age", "s_maxage", "stale_while_revalidate", "stale_if_error",
      "public", "private", "no_cache", "no_store", "must_revalidate",
      "proxy_revalidate", "immutable"};
  static const std::set<std::string> kRuleOnly = {"prefix", "extensions"};
  for (const auto& [field, value] : fields) {
    (void)value;
    if (kPolicyFields.contains(field)) continue;
    if (field == "etag" || field == "last_modified" || field == "memory" ||
        field == "memory_max_bytes") {
      continue;
    }
    if (kRuleOnly.contains(field)) {
      if (is_default) {
        throw ConfigError("cache default must not define " + field);
      }
      continue;
    }
    throw ConfigError("unknown cache field: " + field);
  }
  StaticCacheRule rule;
  rule.policy = ParseCachePolicy(fields);
  rule.etag = ParseCacheBool(fields, "etag", rule.etag);
  rule.last_modified =
      ParseCacheBool(fields, "last_modified", rule.last_modified);
  rule.memory = ParseCacheBool(fields, "memory", rule.memory);
  if (const auto limit = ParseCacheInteger(fields, "memory_max_bytes");
      limit.has_value()) {
    if (*limit >
        static_cast<std::uint64_t>(std::numeric_limits<std::size_t>::max())) {
      throw ConfigError("cache field memory_max_bytes is too large");
    }
    rule.memory_max_bytes = static_cast<std::size_t>(*limit);
  }
  if (is_default) {
    return rule;
  }
  if (const auto it = fields.find("prefix"); it != fields.end()) {
    const std::string& prefix = it->second;
    validate_route_path(prefix);
    rule.prefix = prefix;
    while (rule.prefix->size() > 1 && rule.prefix->back() == '/') {
      rule.prefix->pop_back();
    }
  }
  if (const auto it = fields.find("extensions"); it != fields.end()) {
    rule.extensions = ParseExtensions(it->second);
  }
  if (!rule.prefix.has_value() && rule.extensions.empty()) {
    throw ConfigError("cache rule requires prefix or extensions");
  }
  return rule;
}


/**
 * @param a First string.
 * @param b Second string.
 * @return Whether both strings match after ASCII case folding.
 */
bool EqIgnoreCase(const std::string& a, const std::string& b) {
  if (a.size() != b.size()) {
    return false;
  }
  for (std::size_t i = 0; i < a.size(); ++i) {
    const char x = (a[i] >= 'A' && a[i] <= 'Z')
                       ? static_cast<char>(a[i] + ('a' - 'A'))
                       : a[i];
    const char y = (b[i] >= 'A' && b[i] <= 'Z')
                       ? static_cast<char>(b[i] + ('a' - 'A'))
                       : b[i];
    if (x != y) {
      return false;
    }
  }
  return true;
}

}  // namespace

// --- cache -------------------------------------------------------------------

TtlCache::Snapshot TtlCache::lookup(const std::string& key) const {
  std::lock_guard<std::mutex> guard(mutex_);
  const auto it = entries_.find(key);
  return it == entries_.end() ? nullptr : it->second;
}

TtlCache::Snapshot TtlCache::replace(const std::string& key,
                                     const Snapshot& expected, Snapshot updated) {
  std::lock_guard<std::mutex> guard(mutex_);
  const auto it = entries_.find(key);
  const Snapshot current = it == entries_.end() ? nullptr : it->second;
  if (current != expected) return current;
  if (updated) {
    entries_[key] = updated;
  } else {
    entries_.erase(key);
  }
  return updated;
}

std::optional<std::vector<std::uint8_t>> TtlCache::fresh(
    const std::string& key) const {
  auto entry = lookup(key);
  if (!entry || runtime::Clock::now() >= entry->expires_at) {
    return std::nullopt;
  }
  return entry->body;
}

std::optional<std::vector<std::uint8_t>> TtlCache::stale(
    const std::string& key) const {
  auto entry = lookup(key);
  if (!entry) {
    return std::nullopt;
  }
  return entry->body;
}

void TtlCache::put(std::string key, std::vector<std::uint8_t> body,
                   std::chrono::seconds ttl) {
  auto entry = std::make_shared<Entry>();
  entry->body = std::move(body);
  entry->expires_at = runtime::Clock::now() + ttl;
  std::lock_guard<std::mutex> guard(mutex_);
  entries_[std::move(key)] = std::move(entry);
}

void TtlCache::clear() {
  std::lock_guard<std::mutex> guard(mutex_);
  entries_.clear();
}

// --- registry ----------------------------------------------------------------

void PluginRegistry::register_plugin(
    std::string name, std::shared_ptr<PluginFactory> factory) {
  if (!ValidIdentifier(name)) {
    throw ConfigError("invalid plugin name \"" + name + "\"");
  }
  if (!factories_.emplace(name, std::move(factory)).second) {
    throw ConfigError("duplicate plugin registration: " + name);
  }
}

std::optional<std::shared_ptr<PluginFactory>> PluginRegistry::factory(
    const std::string& name) const {
  const auto it = factories_.find(name);
  if (it == factories_.end()) {
    return std::nullopt;
  }
  return it->second;
}

// --- observations ------------------------------------------------------------

int response_status_code(const std::string& status) {
  const std::size_t space = status.find(' ');
  if (space == std::string::npos) {
    return 0;
  }
  const std::size_t at = space + 1;
  if (at + 3 > status.size()) {
    return 0;
  }
  int code = 0;
  for (std::size_t i = 0; i < 3; ++i) {
    const char c = status[at + i];
    if (c < '0' || c > '9') {
      return 0;
    }
    code = code * 10 + (c - '0');
  }
  if (at + 3 < status.size() && status[at + 3] >= '0' &&
      status[at + 3] <= '9') {
    return 0;
  }
  return code;
}

RequestSource make_request_source(const HttpRequest& request,
                                  std::string peer_ip) {
  RequestSource source;
  source.peer_ip = std::move(peer_ip);
  struct Hint {
    const char* name;
    std::string RequestSource::*field;
    bool seen = false;
  };
  Hint hints[] = {
      {"cf-connecting-ip", &RequestSource::cf_connecting_ip},
      {"cf-ipcountry", &RequestSource::cf_ipcountry},
  };
  bool have_user_agent = false;
  bool have_referer = false;
  for (const auto& [name, value] : request.headers) {
    if (!have_user_agent && EqIgnoreCase(name, "user-agent")) {
      source.user_agent = value;
      have_user_agent = true;
      continue;
    }
    if (!have_referer && EqIgnoreCase(name, "referer")) {
      source.referrer_host = ReferrerHost(value);
      have_referer = true;
      continue;
    }
    for (Hint& hint : hints) {
      if (!EqIgnoreCase(name, hint.name)) {
        continue;
      }
      // Conflicting hints are worse than no hint, so drop duplicates entirely.
      std::string& slot = source.*(hint.field);
      if (hint.seen) {
        slot.clear();
      } else {
        slot = value;
        hint.seen = true;
      }
      break;
    }
  }
  return source;
}

RequestObservation make_request_observation(
    const std::string& method, const std::string& path,
    const std::string& authority, std::string protocol, int status,
    runtime::TimePoint started, bool upgrade, const RequestSource& source) {
  RequestObservation observation;
  observation.timestamp = std::chrono::system_clock::now();
  observation.method = method.empty() ? "-" : method;
  observation.path = path.empty() ? "-" : path;
  if (!authority.empty()) {
    if (const auto host = normalize_authority_host(authority);
        host.has_value()) {
      observation.host = *host;
    }
  }
  observation.protocol = protocol.empty() ? "-" : std::move(protocol);
  observation.status = status;
  const auto elapsed = runtime::Clock::now() - started;
  if (elapsed > decltype(elapsed)::zero()) {
    observation.elapsed =
        std::chrono::duration_cast<std::chrono::nanoseconds>(elapsed);
  }
  observation.upgrade = upgrade;
  observation.source = source;
  return observation;
}

RequestObservation make_request_observation(
    const HttpRequest& request, std::string protocol, int status,
    runtime::TimePoint started, bool upgrade, std::string peer_ip) {
  return make_request_observation(
      request.method, request.path, request.authority, std::move(protocol),
      status, started, upgrade, make_request_source(request, std::move(peer_ip)));
}

void RouteConfig::observe(const RequestObservation& observation) const {
  for (const auto& observer : observers_) {
    try {
      observer->observe(observation);
    } catch (...) {
      // Observers must not affect serving; a failing logger is contained here.
    }
  }
}

// --- validators --------------------------------------------------------------

void validate_route_path(const std::string& path) {
  if (path.empty() || path.front() != '/') {
    throw ConfigError("route must start with /");
  }
  if (path.find_first_of("?#\\\0") != std::string::npos) {
    throw ConfigError("route contains an invalid character or traversal component");
  }
  std::size_t at = 0;
  while (at <= path.size()) {
    const std::size_t slash = path.find('/', at);
    const std::string part =
        path.substr(at, slash == std::string::npos ? slash : slash - at);
    if (part == "..") {
      throw ConfigError(
          "route contains an invalid character or traversal component");
    }
    for (char c : part) {
      const auto byte = static_cast<unsigned char>(c);
      if (byte <= 0x20 || byte == 0x7f) {
        throw ConfigError(
            "route contains an invalid character or traversal component");
      }
    }
    if (slash == std::string::npos) {
      break;
    }
    at = slash + 1;
  }
}

void validate_header_value(const std::string& value) {
  for (char c : value) {
    const auto byte = static_cast<unsigned char>(c);
    if (byte < 0x20 || byte == 0x7f) {
      throw ConfigError("response header values must not contain control characters");
    }
  }
}

// --- config parsing ----------------------------------------------------------

RouteConfig RouteConfig::parse_with_registry(
    const std::string& contents, const PluginRegistry& registry) {
  std::vector<RawSection> sections;
  std::optional<RawSection> current;
  std::size_t line_number = 0;
  std::size_t at = 0;
  while (at <= contents.size()) {
    const std::size_t newline = contents.find('\n', at);
    ++line_number;
    std::string raw = contents.substr(
        at, newline == std::string::npos ? newline : newline - at);
    at = newline == std::string::npos ? contents.size() + 1 : newline + 1;
    if (!raw.empty() && raw.back() == '\r') {
      raw.pop_back();
    }
    const std::string trimmed = TrimAscii(raw);
    if (trimmed.empty() || trimmed.front() == '#' || trimmed.front() == ';') {
      continue;
    }
    if (trimmed.front() == '[') {
      if (trimmed.size() < 2 || trimmed.back() != ']') {
        ThrowLine(line_number, "malformed section header");
      }
      if (current.has_value()) {
        sections.push_back(std::move(*current));
        current.reset();
      }
      const std::string section = trimmed.substr(1, trimmed.size() - 2);
      constexpr std::string_view kPluginPrefix = "plugin.";
      constexpr std::string_view kCacheSection = "cache.static";
      if (section == kCacheSection) {
        RawSection cache;
        cache.kind = RawSection::Kind::CacheDefault;
        cache.instance = "static";
        cache.line = line_number;
        current = std::move(cache);
        continue;
      }
      if (section.rfind("cache.static.", 0) == 0) {
        const std::string name = section.substr(kCacheSection.size() + 1);
        if (!ValidIdentifier(name)) {
          ThrowLine(line_number,
                    "cache rule names must be simple identifiers");
        }
        RawSection cache;
        cache.kind = RawSection::Kind::CacheRule;
        cache.instance = name;
        cache.line = line_number;
        current = std::move(cache);
        continue;
      }
      if (section.rfind(kPluginPrefix, 0) != 0) {
        ThrowLine(line_number,
                  "section must use [plugin.NAME.INSTANCE] or "
                  "[cache.static[.NAME]]");
      }
      const std::string rest = section.substr(kPluginPrefix.size());
      std::vector<std::string> names;
      std::size_t p = 0;
      for (;;) {
        const std::size_t dot = rest.find('.', p);
        names.push_back(rest.substr(
            p, dot == std::string::npos ? dot : dot - p));
        if (dot == std::string::npos) {
          break;
        }
        p = dot + 1;
      }
      if (names.size() != 2 || names[0].empty() || names[1].empty()) {
        if (names.size() < 2 || names[0].empty()) {
          ThrowLine(line_number, "missing plugin name");
        }
        if (names.size() < 2 || names[1].empty()) {
          ThrowLine(line_number, "missing plugin instance");
        }
        ThrowLine(line_number,
                  "plugin and instance names must be simple identifiers");
      }
      if (!ValidIdentifier(names[0]) || !ValidIdentifier(names[1])) {
        ThrowLine(line_number,
                  "plugin and instance names must be simple identifiers");
      }
      RawSection plugin;
      plugin.kind = RawSection::Kind::Plugin;
      plugin.plugin = names[0];
      plugin.instance = names[1];
      plugin.line = line_number;
      current = std::move(plugin);
      continue;
    }
    if (!current.has_value()) {
      ThrowLine(line_number, "key/value appears before a section header");
    }
    const std::size_t equals = raw.find('=');
    if (equals == std::string::npos) {
      ThrowLine(line_number, "expected key = value");
    }
    const std::string key = TrimAscii(raw.substr(0, equals));
    const std::string value = TrimAscii(raw.substr(equals + 1));
    if (!ValidIdentifier(key)) {
      ThrowLine(line_number, "malformed field name");
    }
    if (current->fields.contains(key)) {
      ThrowLine(line_number, "duplicate field: " + key);
    }
    current->fields[key] = value;
  }
  if (current.has_value()) {
    sections.push_back(std::move(*current));
  }

  RouteConfig result;
  std::set<std::pair<std::string, std::string>> instances;
  bool have_cache_default = false;
  std::set<std::string> cache_rules;
  std::set<std::tuple<bool, std::string, std::optional<std::string>>> route_keys;
  for (auto& section : sections) {
    if (section.kind != RawSection::Kind::Plugin) {
      if (section.kind == RawSection::Kind::CacheDefault) {
        if (have_cache_default) {
          ThrowLine(section.line, "duplicate [cache.static] section");
        }
        have_cache_default = true;
        try {
          result.static_cache_.defaults =
              ParseStaticCacheRule(section.fields, /*is_default=*/true);
        } catch (const ConfigError& error) {
          ThrowLine(section.line, error.what());
        }
      } else {
        if (!cache_rules.insert(section.instance).second) {
          ThrowLine(section.line,
                    "duplicate cache rule: " + section.instance);
        }
        try {
          result.static_cache_.rules.push_back(
              ParseStaticCacheRule(section.fields, /*is_default=*/false));
        } catch (const ConfigError& error) {
          ThrowLine(section.line, error.what());
        }
      }
      continue;
    }
    if (!instances.insert({section.plugin, section.instance}).second) {
      ThrowLine(section.line, "duplicate plugin instance");
    }
    auto factory = registry.factory(section.plugin);
    if (!factory.has_value()) {
      ThrowLine(section.line, "unknown plugin: " + section.plugin);
    }
    if ((*factory)->observer_only()) {
      std::shared_ptr<RequestObserver> observer;
      try {
        observer = (*factory)->build_observer(section.instance, section.fields);
      } catch (const ConfigError& error) {
        ThrowLine(section.line, error.what());
      }
      if (observer == nullptr) {
        ThrowLine(section.line, "observer factory returned no observer");
      }
      result.observers_.push_back(std::move(observer));
      continue;
    }
    std::shared_ptr<PluginHandler> handler;
    try {
      handler = (*factory)->build(section.instance, section.fields);
    } catch (const ConfigError& error) {
      ThrowLine(section.line, error.what());
    }
    const std::string path = handler->route();
    std::optional<std::string> host = handler->host();
    if (host.has_value()) {
      const auto normalized = normalize_authority_host(*host);
      if (!normalized.has_value()) {
        ThrowLine(section.line, "invalid route host: " + *host);
      }
      host = *normalized;
    }
    const bool is_prefix = handler->is_prefix_route();
    if (!route_keys.emplace(is_prefix, path, host).second) {
      ThrowLine(section.line, "duplicate route: " + path);
    }
    auto& table = is_prefix ? result.prefix_routes_ : result.exact_routes_;
    table.push_back(RegisteredRoute{path, std::move(host), std::move(handler)});
  }
  result.BuildLookupIndexes();
  return result;
}

void RouteConfig::BuildLookupIndexes() {
  exact_index_.clear();
  prefix_index_.clear();
  prefix_lengths_.clear();
  has_host_restricted_ = false;
  for (const auto& route : exact_routes_) {
    auto& bucket = exact_index_[route.path];
    if (!bucket.first) {
      bucket.first = route.handler;
    }
    if (route.host.has_value()) {
      has_host_restricted_ = true;
      bucket.by_host.emplace(*route.host, route.handler);
    } else {
      bucket.any_host = route.handler;
    }
  }
  for (const auto& route : prefix_routes_) {
    auto& bucket = prefix_index_[route.path];
    if (route.host.has_value()) {
      has_host_restricted_ = true;
      bucket.by_host.emplace(*route.host, route.handler);
    } else {
      bucket.any_host = route.handler;
    }
  }
  prefix_lengths_.reserve(prefix_index_.size());
  for (const auto& [prefix, bucket] : prefix_index_) {
    (void)bucket;
    prefix_lengths_.push_back(prefix.size());
  }
  std::sort(prefix_lengths_.begin(), prefix_lengths_.end(),
            std::greater<>());
  prefix_lengths_.erase(
      std::unique(prefix_lengths_.begin(), prefix_lengths_.end()),
      prefix_lengths_.end());
}

RouteConfig RouteConfig::load(const std::string& path,
                              const PluginRegistry& registry,
                              bool missing_allowed) {
  std::ifstream file(path);
  if (!file) {
    if (missing_allowed) {
      return RouteConfig{};
    }
    throw ConfigError("cannot read config " + path + ": cannot open file");
  }
  const std::string contents((std::istreambuf_iterator<char>(file)),
                             std::istreambuf_iterator<char>());
  return parse_with_registry(contents, registry);
}

std::optional<std::shared_ptr<PluginHandler>> RouteConfig::route_for(
    const std::string& path) const {
  const auto it = exact_index_.find(path);
  if (it == exact_index_.end()) {
    return std::nullopt;
  }
  return it->second.first;
}

std::optional<std::shared_ptr<PluginHandler>> RouteConfig::match_for(
    const std::string& path, const std::string& authority) const {
  if (exact_index_.empty() && prefix_index_.empty()) return std::nullopt;
  std::optional<std::string> request_host;
  if (has_host_restricted_) {
    request_host = normalize_authority_host(authority);
  }
  const auto pick_handler =
      [&request_host](const HandlerPtr& any_host,
                      const HostHandlerMap& by_host) -> HandlerPtr {
    if (request_host.has_value() && !by_host.empty()) {
      const auto hosted = by_host.find(*request_host);
      if (hosted != by_host.end()) {
        return hosted->second;
      }
    }
    return any_host;
  };
  const auto exact = exact_index_.find(path);
  if (exact != exact_index_.end()) {
    const HandlerPtr handler = pick_handler(exact->second.any_host,
                                            exact->second.by_host);
    if (handler) {
      return handler;
    }
  }
  if (path.empty() || path.front() != '/' || prefix_index_.empty()) {
    return std::nullopt;
  }
  // Check only configured prefix lengths, longest first. This is independent
  // of how many slashes the request path contains, avoiding quadratic scans on
  // slash-heavy paths. "/" still matches every slash-prefixed path.
  const auto first_length = std::lower_bound(
      prefix_lengths_.begin(), prefix_lengths_.end(), path.size(),
      std::greater<>());
  for (auto length = first_length; length != prefix_lengths_.end();
       ++length) {
    const std::size_t size = *length;
    if (size < path.size() && path[size] != '/' && size != 1) {
      continue;
    }
    const auto it = prefix_index_.find(std::string_view(path).substr(0, size));
    if (it == prefix_index_.end()) {
      continue;
    }
    if (HandlerPtr handler =
            pick_handler(it->second.any_host, it->second.by_host)) {
      return handler;
    }
  }
  return std::nullopt;
}

runtime::Task<std::optional<PluginDispatchResult>> dispatch_request_result(
    RouteConfig& routes, const HttpRequest& request, TtlCache& cache) {
  auto handler = routes.match_for(request.path, request.authority);
  if (!handler.has_value()) {
    co_return std::nullopt;
  }
  PluginRequest plugin_request;
  plugin_request.method = request.method;
  plugin_request.target = request.target;
  plugin_request.path = request.path;
  plugin_request.authority = request.authority;
  plugin_request.version = request.version;
  plugin_request.headers = request.headers;
  plugin_request.range = request.range;
  plugin_request.body = request.body;
  plugin_request.body_framed = request.framing.present;
  PluginDispatchResult result =
      co_await (*handler)->dispatch_result(plugin_request, cache);
  if (result.upgrade.has_value() || (*handler)->response_is_final()) {
    co_return std::optional<PluginDispatchResult>(std::move(result));
  }
  result.response = finalize_response(std::move(result.response), request);
  co_return std::optional<PluginDispatchResult>(std::move(result));
}

runtime::Task<std::optional<HttpResponse>> dispatch_request(
    RouteConfig& routes, const HttpRequest& request, TtlCache& cache) {
  auto result = co_await dispatch_request_result(routes, request, cache);
  if (!result.has_value() || result->upgrade.has_value()) {
    co_return std::nullopt;
  }
  co_return std::optional<HttpResponse>(std::move(result->response));
}

}  // namespace ronfire
