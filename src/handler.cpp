/** @file handler.cpp @brief Method policy and plugin/static request dispatch. */

#include "handler.h"

#include <string>
#include <utility>

namespace ronfire {

runtime::Task<PluginDispatchResult> handle_request_result(
    const HttpRequest& request, RouteConfig& routes,
    const DocumentRoot& document_root, TtlCache& cache) {
  PluginDispatchResult result;
  auto plugin = routes.match_for(request.path, request.authority);
  if (plugin.has_value()) {
    if (!(*plugin)->accepts_method(request.method)) {
      result.response.status = "HTTP/1.1 405 Method Not Allowed\r\n";
      result.response.headers = "Allow: GET, HEAD\r\nContent-Length: 0\r\n\r\n";
      co_return result;
    }
    auto dispatched = co_await dispatch_request_result(routes, request, cache);
    if (dispatched.has_value()) {
      co_return std::move(*dispatched);
    }
  }
  if (request.method != "GET" && request.method != "HEAD") {
    result.response.status = "HTTP/1.1 405 Method Not Allowed\r\n";
    result.response.headers = "Allow: GET, HEAD\r\nContent-Length: 0\r\n\r\n";
    co_return result;
  }
  if (auto full_path = document_root.resolve(request.path)) {
    result.response =
        finalize_response(generate_response(*full_path), request);
    co_return result;
  }
  const std::string body = "<h1>404 Not Found</h1>";
  result.response.status = "HTTP/1.1 404 Not Found\r\n";
  result.response.headers = "Content-Length: " + std::to_string(body.size()) +
                            "\r\nContent-Type: text/html\r\n\r\n";
  result.response.body.assign(body.begin(), body.end());
  result.response = finalize_response(std::move(result.response), request);
  co_return result;
}

runtime::Task<HttpResponse> handle_request(const HttpRequest& request,
                                           RouteConfig& routes,
                                           const DocumentRoot& document_root,
                                           TtlCache& cache) {
  auto result =
      co_await handle_request_result(request, routes, document_root, cache);
  if (result.upgrade.has_value()) {
    // Callers of this compatibility wrapper cannot relay an upgraded
    // connection (HTTP/2 rejects upgrade headers before dispatch).
    HttpResponse response;
    response.status = "HTTP/1.1 502 Bad Gateway\r\n";
    response.headers = "Content-Length: 0\r\n\r\n";
    co_return response;
  }
  co_return std::move(result.response);
}

}  // namespace ronfire
