/** @file cli.cpp @brief Command-line argument parsing. */

#include "cli.h"

#include <string_view>
#include <utility>

namespace ronfire {
namespace {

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

}  // namespace

runtime::Expected<Args, std::string> parse_args(
    const std::vector<std::string>& args) {
  using Result = runtime::Expected<Args, std::string>;
  Args parsed;
  bool have_socket = false;
  for (std::size_t i = 1; i < args.size(); ++i) {
    const std::string& arg = args[i];
    const auto equals = arg.find('=');
    const auto flag = std::string_view(arg).substr(0, equals);
    const bool is_config = flag == "--config";
    const bool is_root = flag == "--root";
    const bool is_port = flag == "--port";
    const bool is_cert = flag == "--tls-cert";
    const bool is_key = flag == "--tls-key";
    if (is_config || is_root || is_port || is_cert || is_key) {
      std::string value;
      if (equals == std::string::npos && i + 1 < args.size()) {
        value = args[++i];
      } else if (equals != std::string::npos && equals + 1 < arg.size()) {
        value = arg.substr(equals + 1);
      } else {
        return Result::fail(std::string(flag) +
                            (is_port ? " requires a port" : " requires a path"));
      }
      if (is_port) {
        int port = 0;
        if (!ParsePort(value, port)) {
          return Result::fail("invalid port: " + value);
        }
        parsed.port = port;
        continue;
      }
      if (is_cert) {
        parsed.tls_cert_path = std::move(value);
        continue;
      }
      if (is_key) {
        parsed.tls_key_path = std::move(value);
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
  if (have_socket && parsed.port.has_value()) {
    return Result::fail("cannot combine a socket path with --port");
  }
  return Result::ok(std::move(parsed));
}

}  // namespace ronfire
