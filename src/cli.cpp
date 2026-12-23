/** @file cli.cpp @brief Command-line argument parsing. */

#include "cli.h"

#include <algorithm>
#include <optional>
#include <string_view>
#include <utility>

#include "tls.h"

namespace ronfire {
namespace {

/** @brief A named identity still waiting for its certificate and key. */
struct PendingTlsIdentity {
  std::string hostname; ///< Exact SNI name being assembled.
  std::optional<std::string> cert_path; ///< Chain supplied after the host flag.
  std::optional<std::string> key_path; ///< Matching key supplied after the host flag.
};

/**
 * @brief Parses a decimal TCP port.
 * @param text Port text without a sign.
 * @param[out] port Parsed port, unchanged on failure.
 * @return Whether the text is a decimal port in the range 0-65535.
 */
bool ParsePort(const std::string& text, int& port) {
  if (text.empty() || text.size() > 5) {
    return false;
  }
  int value = 0;
  for (char c : text) {
    if (c < '0' || c > '9') {
      return false;
    }
    value = value * 10 + (c - '0');
  }
  if (value > 65535) {
    return false;
  }
  port = value;
  return true;
}

/**
 * @brief Parses a decimal worker-thread count.
 * @param text Count text without a sign.
 * @param[out] count Parsed count, unchanged on failure.
 * @return Whether the text is a decimal count in the range 0-64.
 */
bool ParseThreadCount(const std::string& text, int& count) {
  if (text.empty() || text.size() > 2) {
    return false;
  }
  int value = 0;
  for (char c : text) {
    if (c < '0' || c > '9') {
      return false;
    }
    value = value * 10 + (c - '0');
  }
  if (value > 64) {
    return false;
  }
  count = value;
  return true;
}

}  // namespace

runtime::Expected<Args, std::string> parse_args(
    const std::vector<std::string>& args) {
  using Result = runtime::Expected<Args, std::string>;
  Args parsed;
  bool have_socket = false;
  std::optional<PendingTlsIdentity> pending;
  const auto finish_identity = [&parsed, &pending]() -> std::optional<std::string> {
    if (!pending.has_value()) {
      return std::nullopt;
    }
    if (!pending->cert_path.has_value()) {
      return "TLS hostname " + pending->hostname + " requires --tls-cert";
    }
    if (!pending->key_path.has_value()) {
      return "TLS hostname " + pending->hostname + " requires --tls-key";
    }
    parsed.tls_identities.push_back(
        {std::move(pending->hostname), std::move(*pending->cert_path),
         std::move(*pending->key_path)});
    pending.reset();
    return std::nullopt;
  };
  for (std::size_t i = 1; i < args.size(); ++i) {
    const std::string& arg = args[i];
    const auto equals = arg.find('=');
    const auto flag = std::string_view(arg).substr(0, equals);
    const bool is_config = flag == "--config";
    const bool is_root = flag == "--root";
    const bool is_port = flag == "--port";
    const bool is_http_port = flag == "--http-port";
    const bool is_cert = flag == "--tls-cert";
    const bool is_key = flag == "--tls-key";
    const bool is_host = flag == "--tls-host";
    const bool is_redirect_host = flag == "--redirect-host";
    const bool is_threads = flag == "--threads";
    if (flag == "--redirect-to-https") {
      if (equals != std::string::npos) {
        return Result::fail("--redirect-to-https does not take a value");
      }
      parsed.redirect_to_https = true;
      continue;
    }
    if (flag == "--io-uring") {
      if (equals != std::string::npos) {
        return Result::fail("--io-uring does not take a value");
      }
      parsed.io_uring = true;
      continue;
    }
    if (is_config || is_root || is_port || is_http_port || is_cert || is_key ||
        is_host || is_redirect_host || is_threads) {
      std::string value;
      if (equals == std::string::npos && i + 1 < args.size()) {
        value = args[++i];
      } else if (equals != std::string::npos && equals + 1 < arg.size()) {
        value = arg.substr(equals + 1);
      } else {
        return Result::fail(
            std::string(flag) +
            (is_port || is_http_port
                 ? " requires a port"
                 : is_threads
                       ? " requires a worker count"
                       : (is_host || is_redirect_host) ? " requires a hostname"
                                                       : " requires a path"));
      }
      if (is_threads) {
        int count = 0;
        if (!ParseThreadCount(value, count)) {
          return Result::fail("invalid worker count: " + value);
        }
        parsed.threads = count;
        continue;
      }
      if (is_port || is_http_port) {
        int port = 0;
        if (!ParsePort(value, port)) {
          return Result::fail("invalid port: " + value);
        }
        if (is_port) {
          parsed.port = port;
        } else {
          parsed.http_port = port;
        }
        continue;
      }
      if (is_redirect_host) {
        auto normalized = NormalizeDnsName(value);
        if (!normalized.has_value()) {
          return Result::fail(normalized.error());
        }
        if (std::find(parsed.redirect_hosts.begin(),
                      parsed.redirect_hosts.end(),
                      normalized.value()) != parsed.redirect_hosts.end()) {
          return Result::fail("duplicate redirect hostname: " +
                              normalized.value());
        }
        parsed.redirect_hosts.push_back(std::move(normalized.value()));
        continue;
      }
      if (is_host) {
        if (auto error = finish_identity()) {
          return Result::fail(std::move(*error));
        }
        auto normalized = NormalizeDnsName(value);
        if (!normalized.has_value()) {
          return Result::fail(normalized.error());
        }
        const std::string& hostname = normalized.value();
        for (const auto& identity : parsed.tls_identities) {
          if (identity.hostname == hostname) {
            return Result::fail("duplicate TLS hostname: " + hostname);
          }
        }
        pending = PendingTlsIdentity{std::move(normalized.value()), {}, {}};
        continue;
      }
      if (is_cert) {
        if (!pending.has_value()) {
          parsed.tls_cert_path = std::move(value);
        } else if (pending->cert_path.has_value()) {
          return Result::fail("duplicate --tls-cert for TLS hostname: " +
                              pending->hostname);
        } else {
          pending->cert_path = std::move(value);
        }
        continue;
      }
      if (is_key) {
        if (!pending.has_value()) {
          parsed.tls_key_path = std::move(value);
        } else if (pending->key_path.has_value()) {
          return Result::fail("duplicate --tls-key for TLS hostname: " +
                              pending->hostname);
        } else {
          pending->key_path = std::move(value);
        }
        continue;
      }
      std::string& path = is_config ? parsed.config_path : parsed.root_path;
      path = std::move(value);
      if (is_config) {
        parsed.config_explicit = true;
      }
    } else if (!arg.empty() && arg.front() == '-') {
      return Result::fail("unknown option: " + arg);
    } else if (have_socket) {
      return Result::fail("only one socket path may be specified");
    } else {
      parsed.socket_path = arg;
      have_socket = true;
    }
  }
  if (auto error = finish_identity()) {
    return Result::fail(std::move(*error));
  }
  if (parsed.redirect_to_https && parsed.redirect_hosts.empty()) {
    return Result::fail("--redirect-to-https requires --redirect-host");
  }
  if (!parsed.redirect_to_https && !parsed.redirect_hosts.empty()) {
    return Result::fail("--redirect-host requires --redirect-to-https");
  }
  if (parsed.redirect_to_https && !parsed.http_port.has_value()) {
    return Result::fail("--redirect-to-https requires --http-port");
  }
  if (parsed.http_port.has_value() && !parsed.port.has_value()) {
    return Result::fail("cannot combine --http-port without --port");
  }
  if (parsed.http_port.has_value() && parsed.port.has_value() &&
      *parsed.http_port != 0 && *parsed.http_port == *parsed.port) {
    return Result::fail("--http-port must differ from --port");
  }
  if (have_socket && parsed.port.has_value()) {
    return Result::fail("cannot combine a socket path with --port");
  }
  return Result::ok(std::move(parsed));
}

}  // namespace ronfire
