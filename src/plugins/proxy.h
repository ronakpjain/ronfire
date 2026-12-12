/** @file plugins/proxy.h @brief Fixed-target HTTP and HTTPS proxy plugin. */

#pragma once

#include <cstddef>
#include <cstdint>
#include <map>
#include <optional>
#include <string>
#include <vector>

#include "auth.h"
#include "plugins.h"
#include "runtime/io.h"
#include "runtime/task.h"

namespace ronfire::proxy {

/**
 * @brief Validated fixed-target settings for one proxy instance.
 */
struct ProxyConfig {
  std::string route;                        ///< Exact local route path.
  std::string url;                          ///< Fixed http(s) upstream URL.
  std::string content_type;                 ///< Response Content-Type.
  std::optional<std::string> content_disposition; ///< Optional Content-Disposition.
  std::vector<std::string> redirect_hosts; ///< Allowed redirect hostnames.
  std::uint64_t cache_seconds = 0;         ///< Fresh body lifetime; zero disables caching.
  bool revalidate = false;                 ///< Conditionally refresh expired entries.
  std::optional<std::string> cache_control; ///< Downstream Cache-Control override.
  std::optional<std::string> vary;          ///< Downstream Vary value.
  bool validators = false;                 ///< Expose cached ETag/Last-Modified.
  std::uint64_t timeout_seconds = 0;       ///< Readiness deadline budget shared across hops.
  std::size_t max_bytes = 0;               ///< Maximum bytes in a successful upstream body.
  std::optional<auth::BasicConfig> auth;   ///< Optional HTTP Basic protection.
};

/**
 * @brief Upstream timeout, size, status, and transport failures.
 */
struct ProxyError {
  /** @brief Failure category used to select the local response. */
  enum class Kind {
    Timeout,  ///< Readiness deadline expired.
    Oversize, ///< Response body exceeded the configured limit.
    Request,  ///< URL, transport, TLS, or response framing failure.
    Status    ///< Non-success upstream status, including an unhandled redirect.
  };
  Kind kind = Kind::Request; ///< Failure category.
  std::string detail;       ///< Explanation, used for @c Kind::Request.
  int status_code = 0;      ///< Upstream code for @c Kind::Status.
  std::string status_text;  ///< Local reason phrase for @c Kind::Status.
  /** @return The diagnostic text used in a local 502 or 504 response. */
  std::string message() const;
};

/**
 * @brief Fetches a successful body by GET over HTTP or HTTPS.
 *
 * Follows at most ten redirects, matching each destination host against the
 * allowlist. For TLS, OpenSSL checks the certificate chain against its
 * default trust store. The host is sent as SNI; hostname verification is
 * not configured.
 *
 * @param url Initial upstream URL.
 * @param redirect_hosts Allowed destination hostnames, compared without ASCII case.
 * @param max_bytes Maximum response body size in bytes.
 * @param deadline Absolute readiness deadline shared across hops. DNS resolution
 *                 is synchronous and is not interrupted by the deadline.
 * @return A task yielding the buffered body of a 2xx response or an upstream error.
 * @throws std::out_of_range If parsing an explicit port overflows @c long.
 */
runtime::Task<runtime::Expected<std::vector<std::uint8_t>, ProxyError>>
fetch(const std::string& url,
      const std::vector<std::string>& redirect_hosts, std::size_t max_bytes,
      runtime::TimePoint deadline);

/**
 * @brief Compiled proxy factory (registered as "proxy").
 */
class ProxyFactory : public PluginFactory {
 public:
  /**
   * @brief Validates one proxy section and builds its handler.
   * @param instance Instance identifier; proxy handlers use the route as their cache key.
   * @param fields Parsed key/value pairs for the instance.
   * @return A handler for the exact local route specified in the fields.
   * @throws ConfigError If required fields are missing or proxy validation fails.
   * @throws std::out_of_range If parsing an explicit port overflows @c long.
   */
  std::shared_ptr<PluginHandler> build(
      const std::string& instance,
      const std::map<std::string, std::string>& fields) override;
};

}  // namespace ronfire::proxy
