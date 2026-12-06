/** @file http2.h @brief HTTP/2 connection owner for framed request multiplexing. */

#pragma once

#include <openssl/ssl.h>

#include "http.h"
#include "plugins.h"
#include "runtime/task.h"
#include "static_files.h"
#include "transport.h"

namespace ronfire {

/**
 * @brief Runs one HTTP/2 connection over TLS or a plain descriptor.
 *
 * The connection coroutine is the only reader and writer for @p fd. It parses
 * the client preface, SETTINGS, HEADERS/CONTINUATION, DATA, WINDOW_UPDATE,
 * PING, RST_STREAM, and GOAWAY frames, feeds complete header blocks to one
 * stateful HPACK decoder, and multiplexes response HEADERS/DATA frames back to
 * the client within stream and connection flow-control windows. Request
 * handlers run as detached tasks and report completions through an internal
 * notification pipe, so no handler waits on the client descriptor.
 *
 * The function takes ownership of @p fd and closes it before returning. It
 * does not free @p ssl; the caller retains that session. The caller must have
 * negotiated @c h2 with ALPN when TLS is used.
 *
 * @param fd Accepted non-blocking descriptor.
 * @param ssl Established TLS session, or @c nullptr for plain transport tests.
 * @param routes Plugin route table.
 * @param document_root Shared document root.
 * @param cache Shared plugin response cache.
 * @param logger Logger for connection errors and handler failures.
 * @return A task that finishes after the connection closes or fails.
 */
runtime::Task<void> serve_http2(int fd, SSL* ssl, RouteConfig& routes,
                                const DocumentRoot& document_root,
                                TtlCache& cache, const AsyncLogger& logger);

}  // namespace ronfire
