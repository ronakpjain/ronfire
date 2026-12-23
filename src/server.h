/** @file server.h @brief Startup and connection-task composition. */

#pragma once

#include <string>
#include <vector>

#include "plugins.h"
#include "redirect.h"
#include "runtime/task.h"
#include "static_files.h"
#include "transport.h"

struct ssl_st;

namespace ronfire {

/**
 * @brief Serves one accepted HTTP/1.x connection until it closes.
 *
 * Reads requests in order, applies the shared handler, sends ordinary
 * responses, and handles a validated protocol upgrade by sending the 101 and
 * relaying bytes until both sides close or the route idle timeout expires.
 * The function owns @p fd and closes it before returning; it never frees
 * @p ssl.
 *
 * @param fd Accepted non-blocking descriptor.
 * @param ssl Established TLS session, or @c nullptr for plain transport.
 * @param routes Plugin route table.
 * @param document_root Shared document root.
 * @param cache Shared plugin cache.
 * @param redirect Plaintext-to-HTTPS policy, or @c nullptr to serve normally.
 * @param logger Logger for read, write, and relay failures.
 * @return A task that finishes after the connection closes.
 */
runtime::Task<void> serve_http1(int fd, struct ssl_st* ssl,
                                RouteConfig& routes,
                                const DocumentRoot& document_root,
                                TtlCache& cache,
                                const RedirectPolicy* redirect,
                                const AsyncLogger& logger);

/**
 * @brief Starts the Unix or TCP listeners and dispatches accepted connections.
 *
 * Validates TLS identities, redirect policy, routes and the document root
 * before accepting connections. Both TCP listeners must bind when a separate
 * plaintext port is requested. Each detached connection retains the route
 * and document-root snapshot current at accept time. Workers accept directly
 * from the shared listeners on their own event loops from an `EventLoopPool`
 * sized by `--threads`. The configuration watcher publishes successful reloads
 * for subsequent connections.
 *
 * @param args Process arguments including the program name.
 * @return The main server task, which normally runs for the process lifetime.
 * @throws std::runtime_error On invalid arguments, errors reported as
 *         ConfigError, an invalid document root, or a listener failure.
 */
runtime::Task<void> run(std::vector<std::string> args);

}  // namespace ronfire
