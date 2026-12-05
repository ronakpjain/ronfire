/** @file server.h @brief Startup and connection-task composition. */

#pragma once

#include <string>
#include <vector>

#include "runtime/task.h"

namespace ronfire {

/**
 * @brief Starts the server and dispatches accepted Unix socket connections.
 *
 * Loads the plugin configuration and initializes the document root before
 * binding. Accepted connections run as detached tasks on the current loop,
 * sharing the route table, caches, and logger.
 *
 * @param args Process arguments including the program name.
 * @return The main server task, which normally runs for the process lifetime.
 * @throws std::runtime_error On invalid arguments, errors reported as
 *         ConfigError, an invalid document root, or a listener failure.
 */
runtime::Task<void> run(std::vector<std::string> args);

}  // namespace ronfire
