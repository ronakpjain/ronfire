/** @file plugins/reverse_proxy.h @brief Configurable host/path reverse proxy plugin. */

#pragma once

#include <cstddef>
#include <cstdint>
#include <map>
#include <optional>
#include <string>

#include "auth.h"
#include "plugins.h"

namespace ronfire::reverse_proxy {

/**
 * @brief Validated reverse-proxy settings for one fixed backend.
 */
struct ReverseProxyConfig {
  std::string prefix; ///< Local path prefix, normalized to no trailing slash.
  std::optional<std::string> host; ///< Optional lowercase request hostname.
  std::string origin_url; ///< Validated fixed http(s) origin URL.
  std::uint64_t timeout_seconds = 0; ///< Positive readiness/idle budget for one request.
  std::size_t max_request_body_bytes = 0; ///< Maximum buffered request body.
  std::size_t max_response_bytes = 0; ///< Maximum buffered upstream body; ignored when streaming.
  bool streaming = false; ///< Whether to stream response bodies instead of buffering.
  std::optional<std::string> cache_control; ///< Downstream Cache-Control override.
  std::optional<std::string> vary;          ///< Downstream Vary override.
  std::optional<auth::BasicConfig> auth; ///< Optional HTTP Basic protection.
};

/**
 * @brief Compiled reverse-proxy factory (registered as "reverse_proxy").
 */
class ReverseProxyFactory : public PluginFactory {
 public:
  /**
   * @brief Validates one reverse-proxy section and builds its handler.
   * @param instance Instance identifier from the section header.
   * @param fields Parsed key/value pairs for the instance.
   * @return A prefix-routed handler for the configured origin.
   * @throws ConfigError If a field is missing, unknown, or invalid.
   */
  std::shared_ptr<PluginHandler> build(
      const std::string& instance,
      const std::map<std::string, std::string>& fields) override;
};

}  // namespace ronfire::reverse_proxy
