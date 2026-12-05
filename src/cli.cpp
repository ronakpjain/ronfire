/** @file cli.cpp @brief Command-line argument parsing. */

#include "cli.h"

#include <string_view>
#include <utility>

namespace ronfire {

runtime::Expected<Args, std::string> parse_args(
    const std::vector<std::string>& args) {
  using Result = runtime::Expected<Args, std::string>;
  Args parsed;
  bool have_socket = false;
  for (std::size_t i = 1; i < args.size(); ++i) {
    const std::string& arg = args[i];
    const auto equals = arg.find('=');
    const auto flag = std::string_view(arg).substr(0, equals);
    if (flag == "--config" || flag == "--root") {
      const bool is_config = flag == "--config";
      std::string& path = is_config ? parsed.config_path : parsed.root_path;
      if (equals == std::string::npos && i + 1 < args.size()) {
        path = args[++i];
      } else if (equals != std::string::npos && equals + 1 < arg.size()) {
        path = arg.substr(equals + 1);
      } else {
        return Result::fail(std::string(flag) + " requires a path");
      }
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
  return Result::ok(std::move(parsed));
}

}  // namespace ronfire
