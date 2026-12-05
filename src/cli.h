/** @file cli.h @brief CLI argument parsing. */

#pragma once

#include <string>
#include <vector>

#include "runtime/io.h"

namespace ronfire {

/** @brief Server options, initialized to their command-line defaults. */
struct Args {
  std::string socket_path = "/tmp/ronfire.sock"; ///< Unix socket to bind.
  std::string config_path = "ronfire.conf";      ///< Config file path.
  bool config_explicit = false;                  ///< True when --config given.
  std::string root_path = ".";                   ///< Document root.
};

/**
 * @brief Parses one optional socket path and the @c --root and @c --config options.
 *
 * Path options accept a separate argument or an equals sign, such as
 * @c --root=public. If an option appears more than once, its last value wins.
 *
 * @param args Process arguments, with the program name at index zero when present.
 * @return Parsed options, or an error explaining an unknown option, missing
 *         path argument, or extra positional argument.
 */
runtime::Expected<Args, std::string> parse_args(
    const std::vector<std::string>& args);

}  // namespace ronfire
