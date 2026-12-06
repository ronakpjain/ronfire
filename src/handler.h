/** @file handler.h @brief Shared request dispatch for HTTP/1.x and HTTP/2. */

#pragma once

#include "http.h"
#include "plugins.h"
#include "runtime/task.h"
#include "static_files.h"

namespace ronfire {

/**
 * @brief Dispatches an already parsed request to a plugin or static files.
 *
 * Applies the method policy, then gives exact upstream routes precedence over
 * the document tree. Range and HEAD finalization is applied here, so both
 * protocol front ends share identical response semantics.
 *
 * @param request Parsed request. HTTP/2 callers supply an HTTP/1.1-shaped
 *        request whose headers have already passed protocol validation.
 * @param routes Exact routes that take precedence over static files.
 * @param document_root Root for static file lookup.
 * @param cache Body cache shared by plugin handlers.
 * @return A task yielding the finalized response before the protocol-specific
 *         connection header or HTTP/2 pseudo-header conversion.
 */
runtime::Task<HttpResponse> handle_request(const HttpRequest& request,
                                           RouteConfig& routes,
                                           const DocumentRoot& document_root,
                                           TtlCache& cache);

/**
 * @brief Dispatches a request while preserving an accepted upgrade handoff.
 *
 * Ordinary requests receive exactly the same dispatch, method policy, and
 * finalization as @c handle_request. A plugin may instead return a validated
 * upgrade carrying an upstream connection and a downstream 101 head; the
 * HTTP/1.x connection loop then sends the 101 and relays bytes without the
 * plugin layer touching the client descriptor.
 *
 * @param request Parsed request.
 * @param routes Exact routes that take precedence over static files.
 * @param document_root Root for static file lookup.
 * @param cache Body cache shared by plugin handlers.
 * @return A task yielding a buffered response or an accepted upgrade.
 */
runtime::Task<PluginDispatchResult> handle_request_result(
    const HttpRequest& request, RouteConfig& routes,
    const DocumentRoot& document_root, TtlCache& cache);

}  // namespace ronfire
