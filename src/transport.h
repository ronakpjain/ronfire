/** @file transport.h @brief Unix and TCP listeners, response writes, and logging. */

#pragma once

#include <cstddef>
#include <mutex>
#include <optional>
#include <string>

#include "http.h"
#include "runtime/io.h"
#include "runtime/loop.h"
#include "runtime/task.h"

namespace ronfire {

/** @brief Synchronous stderr logger with serialized writes per instance. */
class AsyncLogger {
 public:
  /**
   * @brief Writes and flushes a message prefixed by seconds since the Unix epoch.
   * @param message Text to write before the terminating newline.
   */
  void log(const std::string& message) const;

 private:
  mutable std::mutex mutex_; ///< Serializes log writes.
};

/**
 * @brief Opens, binds, and listens on a Unix stream socket.
 *
 * Attempts to unlink the supplied path before binding, regardless of the
 * existing entry's type. The listener is set to non-blocking mode on a
 * best-effort basis.
 *
 * @param socket_path Filesystem path in an existing parent directory.
 * @return A listener descriptor owned by the caller, or an I/O error.
 */
runtime::Expected<int> create_socket(const std::string& socket_path);

/**
 * @brief Opens, binds, and listens on a TCP socket.
 *
 * Prefers a dual-stack IPv6 wildcard listener so both IPv6 and IPv4 clients
 * can connect, falling back to an IPv4 wildcard listener when IPv6 is
 * unavailable. The listener is set to non-blocking mode on a best-effort
 * basis.
 *
 * @param port TCP port in the range 0-65535, where zero asks the kernel to
 *             choose an ephemeral port.
 * @return A listener descriptor owned by the caller, or an I/O error.
 */
runtime::Expected<int> create_tcp_socket(int port);

/**
 * @brief Reports the numeric IP address of a connected socket's peer.
 *
 * Uses @c getpeername(2) and formats the address without a port, brackets, or
 * zone identifier. IPv4-mapped IPv6 peers are reported as IPv4. Unix-domain
 * sockets, unconnected descriptors, and failures all yield an empty string.
 *
 * @param fd Borrowed connected descriptor.
 * @return The numeric peer address, or empty when unavailable.
 */
std::string peer_ip_address(int fd);

/**
 * @brief Accepts one connection, waiting for readiness if needed.
 * @param listener_fd Borrowed non-blocking listener.
 * @param deadline Absolute readiness deadline, or @c nullopt to wait indefinitely.
 * @return A task yielding a descriptor owned by the caller, or an I/O error
 *         or timeout. Non-blocking mode is requested for the new descriptor.
 */
runtime::Task<runtime::Expected<int>> accept_once(
    int listener_fd, std::optional<runtime::TimePoint> deadline);

/**
 * @brief Writes the status, headers, and body with vectored I/O.
 *
 * Retries partial writes and waits for writable readiness without a send
 * deadline. An error can be reported after part of the response was sent.
 *
 * @param fd Borrowed non-blocking client descriptor.
 * @param response Wire-ready response, kept alive until the task finishes.
 * @param logger Optional logger kept alive for the same period; failures go
 *               directly to stderr when this is @c nullptr.
 * @return A task yielding @c true once all segments are written, or an I/O error.
 */
runtime::Task<runtime::Expected<bool>> send_response(
    int fd, const HttpResponse& response,
    const AsyncLogger* logger = nullptr);

/**
 * @brief Writes a response through an established TLS session.
 *
 * Segments are concatenated before encryption because OpenSSL has no
 * scatter/gather equivalent to @c writev. Readiness waits have no send
 * deadline, matching the plain transport.
 *
 * @param fd Borrowed non-blocking client descriptor associated with @p ssl.
 * @param ssl Borrowed session kept alive until the task finishes.
 * @param response Wire-ready response, kept alive until the task finishes.
 * @param logger Optional logger for failures; stderr is used when @c nullptr.
 * @return A task yielding @c true once all bytes are written, or an I/O error.
 */
runtime::Task<runtime::Expected<bool>> send_response(
    int fd, struct ssl_st* ssl, const HttpResponse& response,
    const AsyncLogger* logger = nullptr);

}  // namespace ronfire
