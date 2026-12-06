/** @file tunnel.h @brief Bounded bidirectional byte relay for upgraded connections. */

#pragma once

#include <chrono>
#include <cstddef>
#include <string>

#include "runtime/task.h"

struct ssl_st;

namespace ronfire::tunnel {

/**
 * @brief One already-open non-blocking endpoint of a tunnel.
 *
 * The relay never closes or shuts down the descriptor and never performs a
 * handshake. When @c ssl is non-null it must already be established and must
 * not be used by another coroutine while the relay runs.
 */
struct Endpoint {
  int fd = -1;              ///< Borrowed non-blocking descriptor.
  struct ssl_st* ssl = nullptr; ///< Optional established session for this descriptor.
};

/** @brief Options controlling one bounded relay run. */
struct RelayOptions {
  Endpoint client;  ///< Borrowed client-side endpoint.
  Endpoint upstream; ///< Borrowed upstream-side endpoint.
  std::string client_initial_bytes; ///< Buffered client bytes to send upstream.
  std::string upstream_initial_bytes; ///< Buffered upstream bytes to send client.
  /// Per-direction cap for newly read bytes. Supplied initial strings are
  /// already allocated and are forwarded even if they exceed this value.
  std::size_t max_buffered_bytes = 64 * 1024;
  std::chrono::milliseconds idle_timeout{60000}; ///< No-progress timeout.
};

/** @brief Terminal outcome of one relay run. */
enum class RelayStatus {
  Completed,      ///< Both directions reached EOF and all buffered bytes drained.
  IdleTimeout,    ///< No application-level progress before the idle deadline.
  Error,          ///< A descriptor or TLS operation failed.
  InvalidArgument ///< Endpoint, buffer, or timeout configuration was invalid.
};

/** @brief Counters and lifecycle flags available after a relay run. */
struct RelayResult {
  RelayStatus status = RelayStatus::Completed; ///< Terminal outcome.
  int error = 0; ///< POSIX error or @c EIO for a failed operation; zero otherwise.
  bool client_eof = false; ///< Client endpoint supplied EOF or was already closed.
  bool upstream_eof = false; ///< Upstream endpoint supplied EOF or was already closed.
  std::size_t client_to_upstream_bytes = 0; ///< Bytes delivered upstream.
  std::size_t upstream_to_client_bytes = 0; ///< Bytes delivered to the client.
};

/**
 * @brief Relays bytes in both directions between two upgraded endpoints.
 *
 * Initial buffers are sent before any new reads. Each direction has its own
 * bounded buffer: the relay stops reading a source while its destination
 * buffer is full, then waits for writability instead of growing memory.
 *
 * A single relay coroutine owns one readiness wait per descriptor. After any
 * wake it retries all runnable operations, so an SSL operation blocked waiting
 * for @c WANT_READ or @c WANT_WRITE on one endpoint does not stop progress on
 * the other endpoint or in the opposite direction. Partial writes retain the
 * unsent suffix and are retried later. For borrowed TLS sessions the relay
 * enables partial-write and moving-write-buffer modes so buffered bytes remain
 * valid across retries.
 *
 * EOF on one side stops reads from that side; the other direction continues
 * and the tunnel completes once both sides have reached EOF and both buffers
 * are empty. A failed operation ends the tunnel immediately. The relay never
 * closes, shuts down, or frees either endpoint, so the caller retains
 * ownership and decides how to tear down descriptors and TLS sessions.
 *
 * @param options Borrowed endpoints, initial bytes, bounds, and timeout.
 * @return Counters and a terminal status; safe to inspect after a timeout or
 *         error. The @c RelayResult::error field remains zero for clean
 *         completion and idle timeout.
 */
runtime::Task<RelayResult> Relay(RelayOptions options);

}  // namespace ronfire::tunnel
