/** @file plugins.cpp @brief Plugin registration, config parsing, and exact-route dispatch. */

#include "plugins.h"

#include <fstream>
#include <map>
#include <set>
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
  std::string plugin;                        ///< Registry lookup name.
  std::string instance;                      ///< Name distinguishing instances of the plugin.
  std::size_t line;                           ///< One-based line of the section header.
  std::map<std::string, std::string> fields;  ///< Parsed keys and their trimmed values.
};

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

/**
 * @brief Tests a configured path prefix on segment boundaries.
 * @param path Query-free request path.
 * @param prefix Configured prefix such as @c / or @c /api.
 * @return Whether @p path equals the prefix or continues it after a slash.
 */
bool PrefixMatches(const std::string& path, const std::string& prefix) {
  if (prefix == "/") {
    return !path.empty() && path.front() == '/';
  }
  if (path == prefix) {
    return true;
  }
  return path.size() > prefix.size() &&
         path.compare(0, prefix.size(), prefix) == 0 &&
         path[prefix.size()] == '/';
}

/**
 * @param configured Optional route host restriction.
 * @param request_host Normalized request hostname, or empty if unavailable.
 * @return Whether the route accepts this request host.
 */
bool HostMatches(const std::optional<std::string>& configured,
                 const std::optional<std::string>& request_host) {
  if (!configured.has_value()) {
    return true;
  }
  if (!request_host.has_value()) {
    return false;
  }
  return EqIgnoreCase(*configured, *request_host);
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
  bool have_user_agent = false;
  bool have_referer = false;
  bool have_cf_connecting_ip = false;
  bool have_cf_ipcountry = false;
  for (const auto& [name, value] : request.headers) {
    if (!have_user_agent && EqIgnoreCase(name, "user-agent")) {
      source.user_agent = value;
      have_user_agent = true;
    } else if (!have_referer && EqIgnoreCase(name, "referer")) {
      source.referrer_host = ReferrerHost(value);
      have_referer = true;
    } else if (EqIgnoreCase(name, "cf-connecting-ip")) {
      // Conflicting hints are worse than no hint, so drop duplicates entirely.
      if (have_cf_connecting_ip) {
        source.cf_connecting_ip.clear();
      } else {
        source.cf_connecting_ip = value;
        have_cf_connecting_ip = true;
      }
    } else if (EqIgnoreCase(name, "cf-ipcountry")) {
      if (have_cf_ipcountry) {
        source.cf_ipcountry.clear();
      } else {
        source.cf_ipcountry = value;
        have_cf_ipcountry = true;
      }
    }
  }
  return source;
}

RequestObservation make_request_observation(
    const std::string& method, const std::string& path,
    const std::string& authority, std::string protocol, int status,
    runtime::TimePoint started, const RequestSource& source, bool upgrade) {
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
  observation.peer_ip = source.peer_ip;
  observation.user_agent = source.user_agent;
  observation.referrer_host = source.referrer_host;
  observation.cf_connecting_ip = source.cf_connecting_ip;
  observation.cf_ipcountry = source.cf_ipcountry;
  return observation;
}

RequestObservation make_request_observation(
    const HttpRequest& request, std::string protocol, int status,
    runtime::TimePoint started, std::string peer_ip, bool upgrade) {
  return make_request_observation(
      request.method, request.path, request.authority, std::move(protocol),
      status, started, make_request_source(request, std::move(peer_ip)),
      upgrade);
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
      constexpr std::string_view kPrefix = "plugin.";
      if (section.rfind(kPrefix, 0) != 0) {
        ThrowLine(line_number, "section must use [plugin.NAME.INSTANCE]");
      }
      const std::string rest = section.substr(kPrefix.size());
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
      current = RawSection{names[0], names[1], line_number, {}};
      continue;
    }
    if (!current.has_value()) {
      ThrowLine(line_number, "key/value appears before a plugin section");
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
  for (auto& section : sections) {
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
    auto& table = handler->is_prefix_route() ? result.prefix_routes_
                                             : result.exact_routes_;
    for (const auto& route : table) {
      if (route.path == path && route.host == host) {
        ThrowLine(section.line, "duplicate route: " + path);
      }
    }
    table.push_back(RegisteredRoute{path, std::move(host), std::move(handler)});
  }
  return result;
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
  for (const auto& route : exact_routes_) {
    if (route.path == path) {
      return route.handler;
    }
  }
  return std::nullopt;
}

std::optional<std::shared_ptr<PluginHandler>> RouteConfig::match_for(
    const std::string& path, const std::string& authority) const {
  const auto request_host = normalize_authority_host(authority);
  const RegisteredRoute* best = nullptr;
  for (const auto& route : exact_routes_) {
    if (route.path != path || !HostMatches(route.host, request_host)) {
      continue;
    }
    if (best == nullptr || (route.host.has_value() && !best->host.has_value())) {
      best = &route;
    }
  }
  if (best != nullptr) {
    return best->handler;
  }
  for (const auto& route : prefix_routes_) {
    if (!PrefixMatches(path, route.path) ||
        !HostMatches(route.host, request_host)) {
      continue;
    }
    if (best == nullptr) {
      best = &route;
      continue;
    }
    const bool longer = route.path.size() > best->path.size();
    const bool tie_breaks_to_host =
        route.path.size() == best->path.size() && route.host.has_value() &&
        !best->host.has_value();
    if (longer || tie_breaks_to_host) {
      best = &route;
    }
  }
  if (best != nullptr) {
    return best->handler;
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
