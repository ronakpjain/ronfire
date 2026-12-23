/** @file plugins.h @brief Compiled plugin interfaces, route configuration, and body caching. */

#pragma once

#include <chrono>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <unordered_map>
#include <utility>
#include <vector>

#include "cache_config.h"
#include "http.h"
#include "runtime/io.h"
#include "runtime/loop.h"
#include "runtime/task.h"

struct ssl_st;

namespace ronfire {

/**
 * @brief Error loading or validating plugin configuration.
 *
 * The route parser adds line context to syntax and factory errors.
 */
class ConfigError : public std::exception {
 public:
  /**
   * @brief Creates a configuration error.
   * @param message Diagnostic text to retain.
   */
  explicit ConfigError(std::string message) : message_(std::move(message)) {}
  /** @return A null-terminated diagnostic, valid for this exception's lifetime. */
  const char* what() const noexcept override { return message_.c_str(); }

 private:
  std::string message_; ///< Diagnostic retained for what().
};

/**
 * @brief Sanitized client-source facts attached to one observation.
 *
 * Values come from the connected TCP peer and an allowlist of request
 * headers. The @c cf_ fields are unvalidated, client-supplied hints; never use
 * them for authorization, routing, or rate limiting, and trust them only when
 * @ref peer_ip belongs to the proxy that sets them. No other headers are
 * retained.
 */
struct RequestSource {
  std::string peer_ip;          ///< Numeric TCP peer address, or empty for Unix sockets.
  std::string user_agent;       ///< First User-Agent value, or empty.
  std::string referrer_host;    ///< Normalized http(s) Referer host, or empty.
  std::string cf_connecting_ip; ///< First CF-Connecting-IP hint; empty on duplicates.
  std::string cf_ipcountry;     ///< First CF-IPCountry hint; empty on duplicates.
};

/**
 * @brief Sanitized facts reported once for a finalized request.
 *
 * The structure deliberately omits the query string, request bodies,
 * credentials, upstream URLs, and all headers except the allowlisted source
 * hints in @ref RequestSource. @ref host is passed through
 * @ref normalize_authority_host, so it is a lowercase hostname without a port;
 * unparsed requests leave it empty. @ref method and @ref path use @c "-" when
 * the request could not be parsed.
 */
struct RequestObservation {
  std::chrono::system_clock::time_point timestamp; ///< Wall-clock decision time.
  std::string method;        ///< Request method, or @c "-" when unparsed.
  std::string path;          ///< Query-free request path, or @c "-" when unparsed.
  std::string host;          ///< Normalized hostname, or empty when unavailable.
  std::string protocol;      ///< @c HTTP/1.0, @c HTTP/1.1, or @c HTTP/2.
  int status = 0;            ///< Numeric final response status, or 0 if unknown.
  std::chrono::nanoseconds elapsed{0}; ///< Elapsed request handling time.
  bool upgrade = false;      ///< Whether the final decision is a protocol upgrade.
  RequestSource source;      ///< Sanitized peer and request-header hints.
};

/**
 * @brief Receives one sanitized observation per final response decision.
 *
 * Server code invokes observers after choosing the response (including local
 * errors, static files, proxy results, and accepted upgrades), before sending
 * it. Implementations must not throw and must be safe to call from every
 * serving thread. A process may run several listeners, and observers are
 * shared by all of them.
 */
class RequestObserver {
 public:
  virtual ~RequestObserver() = default;
  /**
   * @brief Consumes one final request observation.
   * @param observation Sanitized request and response facts.
   */
  virtual void observe(const RequestObservation& observation) = 0;
};

/**
 * @brief Parsed request data passed to a compiled handler.
 */
struct PluginRequest {
  std::string method;                 ///< Request method.
  std::string target;                 ///< Original target incl. query.
  std::string path;                   ///< Query-free path for route lookup.
  std::string authority;              ///< Raw Host or HTTP/2 :authority value.
  std::string version;                ///< Wire version, or HTTP/1.1 for HTTP/2.
  std::vector<std::pair<std::string, std::string>> headers; ///< Wire headers.
  RequestRange range;                 ///< Parsed range state.
  std::vector<std::uint8_t> body;     ///< Buffered request body, if any.
  bool body_framed = false;           ///< Whether the request declared a body.
};

/**
 * @brief Accepted protocol upgrade handed from a plugin to the HTTP/1.x loop.
 *
 * The plugin has already validated both handshakes and read the response head.
 * @c upstream_owner keeps the upstream descriptor and TLS session alive for
 * the relay; the connection loop borrows @c upstream_fd and @c upstream_ssl
 * only until it releases this value. The plugin never owns the client
 * descriptor. The HTTP/1.x loop appends any client bytes it buffered after the
 * request header to @c client_initial_bytes before relaying.
 */
struct UpgradeHandoff {
  int upstream_fd = -1; ///< Borrowed upstream descriptor owned by @ref upstream_owner.
  struct ssl_st* upstream_ssl = nullptr; ///< Established upstream TLS session, or @c nullptr.
  std::shared_ptr<void> upstream_owner; ///< Keeps the upstream connection alive.
  std::string client_initial_bytes; ///< Buffered client bytes to send upstream first.
  std::string upstream_initial_bytes; ///< Buffered upstream bytes to send client first.
  std::string response_head; ///< Complete downstream 101 header block.
  std::chrono::milliseconds idle_timeout{0}; ///< Relay no-progress timeout.
};

/**
 * @brief Result of one plugin dispatch.
 *
 * Exactly one of @c response or @c upgrade is meaningful. Ordinary handlers
 * populate @c response through their @ref PluginHandler::dispatch override;
 * upgrade-capable handlers may return @c upgrade instead.
 */
struct PluginDispatchResult {
  HttpResponse response; ///< Ordinary buffered response.
  std::optional<UpgradeHandoff> upgrade; ///< Accepted upgrade for a byte relay.
};

/**
 * @brief Thread-safe, in-memory response body cache shared by plugin handlers.
 *
 * Successful bodies are keyed by route; expired entries stay available as
 * stale data when upstream requests fail. Expiry alone does not evict an entry.
 */
class TtlCache {
 public:
  /** @brief One representation and the validators supplied by its final origin. */
  struct Entry {
    std::vector<std::uint8_t> body; ///< Decoded response bytes.
    runtime::TimePoint expires_at; ///< Monotonic freshness cutoff.
    std::string source_url; ///< Final URL eligible for a conditional GET.
    std::string etag; ///< Upstream entity tag, if present.
    std::string last_modified; ///< Upstream modification date, if present.
  };
  /** @brief Pins an immutable entry across suspension and cache replacement. */
  using Snapshot = std::shared_ptr<const Entry>;

  /**
   * @param key Route whose current entry is needed.
   * @return A snapshot even if stale, or null on a miss.
   */
  Snapshot lookup(const std::string& key) const;

  /**
   * @brief Publish a refresh only if the entry has not changed during I/O.
   * @param key Route to update.
   * @param expected Snapshot seen before fetching, or null for a miss.
   * @param updated Replacement, or null to evict.
   * @return Current snapshot after the attempt, including a competing update.
   */
  Snapshot replace(const std::string& key, const Snapshot& expected,
                   Snapshot updated);
  /**
   * @brief Looks up an unexpired cache entry.
   * @param key Cache key, typically the local route.
   * @return A copy of the body, or @c nullopt if missing or expired.
   */
  std::optional<std::vector<std::uint8_t>> fresh(const std::string& key) const;
  /**
   * @brief Looks up a cache entry without checking its expiry.
   * @param key Cache key, typically the local route.
   * @return A copy of the body, or @c nullopt if missing.
   */
  std::optional<std::vector<std::uint8_t>> stale(const std::string& key) const;
  /**
   * @brief Inserts or replaces a body and sets its expiry from the current time.
   * @param key Cache key, typically the local route.
   * @param body Bytes to store.
   * @param ttl Duration for which a fresh lookup can use the entry.
   */
  void put(std::string key, std::vector<std::uint8_t> body,
           std::chrono::seconds ttl);
  /** @brief Drops every cached body, for example after a config reload. */
  void clear();

 private:
  mutable std::mutex mutex_; ///< Protects the entry map, never held across upstream I/O.
  std::map<std::string, Snapshot> entries_; ///< Current snapshot per cache key.
};

/**
 * @brief Trusted, in-process handler for one exact route.
 */
class PluginHandler {
 public:
  virtual ~PluginHandler() = default;
  /** @return The case-sensitive, absolute request path owned by this instance. */
  virtual std::string route() const = 0;
  /**
   * @return The optional lowercase hostname this route is restricted to.
   *
   * An empty value makes the route host-agnostic. The built-in reverse proxy
   * exposes a normalized explicit host here; existing plugins remain
   * host-agnostic by default.
   */
  virtual std::optional<std::string> host() const { return std::nullopt; }
  /** @return Whether route() is a path prefix rather than an exact path. */
  virtual bool is_prefix_route() const { return false; }
  /**
   * @brief Checks whether the handler accepts a request method.
   * @param method Request method as received.
   * @return Whether the method may be dispatched to this handler.
   */
  virtual bool accepts_method(const std::string& method) const {
    return method == "GET" || method == "HEAD";
  }
  /** @return Whether the server should buffer a request body for this handler. */
  virtual bool accepts_request_body() const { return false; }
  /** @return Maximum decoded request body bytes; ignored without body support. */
  virtual std::size_t max_request_body_bytes() const { return 0; }
  /**
   * @return Whether the handler already produced a complete final response.
   *
   * Final responses bypass local range and HEAD finalization, which lets the
   * reverse proxy preserve upstream status, headers, and representation
   * metadata exactly.
   */
  virtual bool response_is_final() const { return false; }
  /**
   * @brief Handles a request routed to this instance.
   * @param request Parsed request data, including any buffered body.
   * @param cache Process-wide body cache shared with other handlers.
   * @return A task yielding a buffered response before optional finalization.
   */
  virtual runtime::Task<HttpResponse> dispatch(const PluginRequest& request,
                                               TtlCache& cache) = 0;
  /**
   * @brief Dispatches one request and optionally negotiates a protocol upgrade.
   *
   * The default implementation delegates to @ref dispatch and returns an
   * ordinary response, preserving the behavior of handlers that do not relay
   * upgraded connections. Upgrade-capable handlers override this method.
   *
   * @param request Parsed request data, including any buffered body.
   * @param cache Process-wide body cache shared with other handlers.
   * @return A task yielding either a buffered response or an accepted upgrade.
   */
  virtual runtime::Task<PluginDispatchResult> dispatch_result(
      const PluginRequest& request, TtlCache& cache) {
    PluginDispatchResult result;
    result.response = co_await dispatch(request, cache);
    co_return result;
  }
};

/**
 * @brief Builds configured plugin instances from section fields.
 */
class PluginFactory {
 public:
  virtual ~PluginFactory() = default;
  /**
   * @brief Builds one handler from an instance name and its fields.
   * @param instance Instance identifier from the section header.
   * @param fields Parsed key/value pairs for this instance.
   * @return A non-null handler for the configured route.
   * @throws ConfigError If the fields cannot configure a handler.
   * @note Observer-only factories never have this method called.
   */
  virtual std::shared_ptr<PluginHandler> build(
      const std::string& instance,
      const std::map<std::string, std::string>& fields) {
    (void)instance;
    (void)fields;
    throw ConfigError("plugin does not build route handlers");
  }
  /**
   * @return Whether this factory creates observers instead of route handlers.
   *
   * An observer-only section opts a process-wide observer into request
   * reporting. It owns no route, so it cannot conflict with route paths.
   */
  virtual bool observer_only() const { return false; }
  /**
   * @brief Builds one observer from an instance name and its fields.
   *
   * This is called only when @ref observer_only returns true.
   *
   * @param instance Instance identifier from the section header.
   * @param fields Parsed key/value pairs for this instance.
   * @return A non-null observer retained for the process lifetime.
   * @throws ConfigError If the fields cannot configure an observer.
   */
  virtual std::shared_ptr<RequestObserver> build_observer(
      const std::string& instance,
      const std::map<std::string, std::string>& fields) {
    (void)instance;
    (void)fields;
    return nullptr;
  }
};

/**
 * @brief Registry of compiled plugin factories keyed by config name.
 */
class PluginRegistry {
 public:
  /**
   * @brief Registers one compiled factory under a plugin name.
   * @param name Case-sensitive config identifier consisting of ASCII letters,
   *             digits, underscores, or hyphens.
   * @param factory Non-null factory to retain in the registry.
   * @throws ConfigError If the name is invalid or already registered.
   */
  void register_plugin(std::string name,
                       std::shared_ptr<PluginFactory> factory);
  /**
   * @return A registry containing the built-in factories compiled into the server.
   */
  static PluginRegistry with_builtins();
  /**
   * @brief Looks up a factory by name.
   * @param name Case-sensitive plugin identifier.
   * @return The registered factory, or @c nullopt if unregistered.
   */
  std::optional<std::shared_ptr<PluginFactory>> factory(
      const std::string& name) const;

 private:
  std::map<std::string, std::shared_ptr<PluginFactory>> factories_; ///< Factories keyed by plugin type.
};

/**
 * @brief Looks up the request path and dispatches to its exact-match handler.
 *
 * Applies HTTP range and HEAD finalization to the handler's response. Method
 * eligibility is checked by the server before calling this function.
 * @param routes Compiled route table.
 * @param request Parsed request.
 * @param cache Shared cache.
 * @return A task yielding the finalized response, or @c nullopt when no
 *         route owns the path.
 */
runtime::Task<std::optional<HttpResponse>> dispatch_request(
    class RouteConfig& routes, const HttpRequest& request, TtlCache& cache);

/**
 * @brief Looks up a route and dispatches while preserving an upgrade handoff.
 *
 * Applies the same method-independent finalization as @c dispatch_request
 * to ordinary responses. An accepted upgrade is returned unchanged so the
 * HTTP/1.x connection loop can send the 101 and start a byte relay.
 *
 * @param routes Compiled route table.
 * @param request Parsed request.
 * @param cache Shared cache.
 * @return A task yielding the dispatch result, or @c nullopt when no route
 *         owns the path.
 */
runtime::Task<std::optional<PluginDispatchResult>> dispatch_request_result(
    class RouteConfig& routes, const HttpRequest& request, TtlCache& cache);

/**
 * @brief Compiled route table produced by the registry.
 */
class RouteConfig {
 public:
  /**
   * @brief Parses configuration using the built-in factories.
   * @param contents Text of the configuration file.
   * @return The configured routes, possibly empty.
   * @throws ConfigError For configuration errors, with line context.
   */
  static RouteConfig parse(const std::string& contents);
  /**
   * @brief Parses named plugin instances and delegates their fields to factories.
   *
   * Sections use the form @c [plugin.NAME.INSTANCE]. Instances must be
   * distinct within a plugin, and route paths must be unique across plugins.
   *
   * @param contents Text of the configuration file.
   * @param registry Factories available to this configuration.
   * @return A route table owning the configured handlers.
   * @throws ConfigError For invalid syntax or configuration, with line context.
   */
  static RouteConfig parse_with_registry(
      const std::string& contents, const PluginRegistry& registry);
  /**
   * @brief Opens a configuration file and parses it using the given registry.
   * @param path Filesystem path to the configuration file.
   * @param registry Factories available to this configuration.
   * @param missing_allowed If true, treat a failure to open the file as empty
   *                        configuration.
   * @return The parsed route table, or an empty table for an allowed open failure.
   * @throws ConfigError If the file cannot be opened and is required, or if
   *         parsing reports a configuration error.
   */
  static RouteConfig load(const std::string& path,
                          const PluginRegistry& registry,
                          bool missing_allowed);
  /**
   * @brief Finds a route by exact path, ignoring any host restriction.
   * @param path Query-free, case-sensitive request path.
   * @return The first registered exact handler, or @c nullopt for no match.
   */
  std::optional<std::shared_ptr<PluginHandler>> route_for(
      const std::string& path) const;
  /**
   * @brief Selects the most specific route for a path and authority.
   *
   * Exact routes take precedence over prefix routes. Among matching prefix
   * routes, the longest path prefix wins; a host-restricted route wins over a
   * host-agnostic route at the same prefix length. Host comparisons use a
   * normalized lowercase hostname and ignore ports.
   *
   * @param path Query-free, case-sensitive request path.
   * @param authority Raw Host or HTTP/2 :authority value.
   * @return The unambiguous handler, or @c nullopt if none matches.
   */
  std::optional<std::shared_ptr<PluginHandler>> match_for(
      const std::string& path, const std::string& authority) const;
  /** @return Number of registered routes. */
  std::size_t route_count() const {
    return exact_routes_.size() + prefix_routes_.size();
  }
  /** @return Number of configured request observers. */
  std::size_t observer_count() const { return observers_.size(); }
  /** @return Static-file cache policy parsed from @c [cache.static] sections. */
  const StaticCacheConfig& static_cache() const { return static_cache_; }
  /**
   * @brief Reports one final request decision to every configured observer.
   *
   * Observer failures are contained and never affect request serving.
   * @param observation Sanitized request and response facts.
   */
  void observe(const RequestObservation& observation) const;

 private:
  /** @brief Validated routing selectors and their shared handler. */
  struct RegisteredRoute {
    std::string path; ///< Exact path or segment prefix.
    std::optional<std::string> host; ///< Optional normalized host constraint.
    std::shared_ptr<PluginHandler> handler; ///< Handler retained for this configuration.
  };
  /** @brief Transparent hashing for string-view lookup without allocation. */
  struct TransparentStringHash {
    /// Enable heterogeneous hashing.
    using is_transparent = void;
    /// @param value Lookup key.
    /// @return Hash of the key bytes.
    std::size_t operator()(std::string_view value) const noexcept {
      return std::hash<std::string_view>{}(value);
    }
  };
  /** @brief Transparent equality for string-view lookup without allocation. */
  struct TransparentStringEqual {
    /// Enable heterogeneous comparisons.
    using is_transparent = void;
    /// @param a First token.
    /// @param b Second token.
    /// @return Whether the tokens match exactly.
    bool operator()(std::string_view a, std::string_view b) const noexcept {
      return a == b;
    }
  };
  /// Shared route handler ownership.
  using HandlerPtr = std::shared_ptr<PluginHandler>;
  /// Handlers indexed by normalized hostname.
  using HostHandlerMap =
      std::unordered_map<std::string, HandlerPtr, TransparentStringHash,
                         TransparentStringEqual>;
  /** @brief Indexed exact routes sharing one path across host constraints. */
  struct ExactRouteBucket {
    HandlerPtr first;    ///< First registered handler, returned by route_for().
    HandlerPtr any_host; ///< Host-agnostic handler, if configured.
    HostHandlerMap by_host; ///< Host-restricted handlers by normalized hostname.
  };
  /** @brief Indexed prefix routes sharing one path across host constraints. */
  struct PrefixRouteBucket {
    HandlerPtr any_host; ///< Host-agnostic handler, if configured.
    HostHandlerMap by_host; ///< Host-restricted handlers by normalized hostname.
  };
  /** @brief Builds lookup indexes from the ordered route vectors. */
  void BuildLookupIndexes();

  std::vector<RegisteredRoute> exact_routes_; ///< Paths checked before prefix selection.
  std::vector<RegisteredRoute> prefix_routes_; ///< Candidates for longest segment-prefix matching.
  std::unordered_map<std::string, ExactRouteBucket, TransparentStringHash,
                     TransparentStringEqual>
      exact_index_; ///< Exact paths and their host variants.
  std::unordered_map<std::string, PrefixRouteBucket, TransparentStringHash,
                     TransparentStringEqual>
      prefix_index_; ///< Prefix paths and their host variants.
  std::vector<std::size_t> prefix_lengths_; ///< Unique configured prefix lengths, descending.
  bool has_host_restricted_ = false; ///< Whether any route constrains the host.
  std::vector<std::shared_ptr<RequestObserver>> observers_; ///< Recipients of final request decisions.
  StaticCacheConfig static_cache_; ///< Static defaults and ordered overrides.
  friend runtime::Task<std::optional<HttpResponse>> dispatch_request(
      RouteConfig&, const HttpRequest&, TtlCache&);
};

/**
 * @brief Extracts the numeric status from an HTTP/1-style status line.
 * @param status Complete status line, optionally followed by more headers.
 * @return The three-digit status code, or 0 when no code is present.
 */
int response_status_code(const std::string& status);

/**
 * @brief Extracts sanitized source hints from an already parsed request.
 *
 * Only @c User-Agent, the host of an @c http/@c https @c Referer, and the
 * @c CF-Connecting-IP and @c CF-IPCountry hints are retained. Duplicate
 * Cloudflare hints are dropped rather than choosing one.
 * The Referer value
 * contributes only its lowercase host: user information, port, query, and path
 * are discarded, and other schemes or malformed values yield an empty host.
 *
 * @param request Parsed request whose headers are still available.
 * @param peer_ip Numeric TCP peer address from @ref ronfire::peer_ip_address().
 * @return Sanitized source facts; missing or invalid values stay empty.
 */
RequestSource make_request_source(const HttpRequest& request,
                                  std::string peer_ip = {});

/**
 * @brief Builds one sanitized observation from low-level request fields.
 *
 * @param method Request method, or @c "-" for an unparsed request.
 * @param path Query-free request path, or @c "-" for an unparsed request.
 * @param authority Raw Host or @c :authority value; normalized for the result.
 * @param protocol Wire protocol label.
 * @param status Numeric final response status, or 0 if unavailable.
 * @param started Monotonic time at which request handling began.
 * @param source Sanitized peer and request-header hints.
 * @param upgrade Whether the final decision accepted a protocol upgrade.
 * @return Observation with an immutable timestamp and non-negative elapsed time.
 */
RequestObservation make_request_observation(
    const std::string& method, const std::string& path,
    const std::string& authority, std::string protocol, int status,
    runtime::TimePoint started, bool upgrade = false,
    const RequestSource& source = {});

/**
 * @brief Builds one sanitized observation from a parsed request.
 *
 * Extracts the source hints from @p request before the caller can move it.
 *
 * @param request Parsed request. Its @ref ronfire::HttpRequest::path excludes the query.
 * @param protocol Wire protocol label, e.g. @c HTTP/2 for translated requests.
 * @param status Numeric final response status.
 * @param started Monotonic time at which request handling began.
 * @param peer_ip Numeric TCP peer address from @ref ronfire::peer_ip_address().
 * @param upgrade Whether the final decision accepted a protocol upgrade.
 * @return Observation with an immutable timestamp and non-negative elapsed time.
 */
RequestObservation make_request_observation(
    const HttpRequest& request, std::string protocol, int status,
    runtime::TimePoint started, bool upgrade = false, std::string peer_ip = {});

/**
 * @brief Validates a route as a slash-prefixed path without query or fragment.
 * @param path Route path.
 * @throws ConfigError For a query or fragment, parent directory components,
 *         backslashes, spaces, control characters, or a missing leading slash.
 */
void validate_route_path(const std::string& path);

/**
 * @brief Validates a response header value (no control characters).
 * @param value Header value.
 * @throws ConfigError If the value contains an ASCII control character.
 */
void validate_header_value(const std::string& value);

}  // namespace ronfire
