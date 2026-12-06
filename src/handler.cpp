/** @file handler.cpp @brief Method policy and plugin/static request dispatch. */

#include "handler.h"

#include <string>
#include <utility>

namespace ronfire {

runtime::Task<HttpResponse> handle_request(const HttpRequest& request,
                                           RouteConfig& routes,
                                           const DocumentRoot& document_root,
                                           TtlCache& cache) {
  auto plugin = routes.match_for(request.path, request.authority);
  if (plugin.has_value()) {
    if (!(*plugin)->accepts_method(request.method)) {
      HttpResponse response;
      response.status = "HTTP/1.1 405 Method Not Allowed\r\n";
      response.headers = "Allow: GET, HEAD\r\nContent-Length: 0\r\n\r\n";
      co_return response;
    }
    auto response = co_await dispatch_request(routes, request, cache);
    if (response.has_value()) {
      co_return std::move(*response);
    }
  }
  if (request.method != "GET" && request.method != "HEAD") {
    HttpResponse response;
    response.status = "HTTP/1.1 405 Method Not Allowed\r\n";
    response.headers = "Allow: GET, HEAD\r\nContent-Length: 0\r\n\r\n";
    co_return response;
  }
  if (auto full_path = document_root.resolve(request.path)) {
    co_return finalize_response(generate_response(*full_path), request);
  }
  const std::string body = "<h1>404 Not Found</h1>";
  HttpResponse response;
  response.status = "HTTP/1.1 404 Not Found\r\n";
  response.headers = "Content-Length: " + std::to_string(body.size()) +
                     "\r\nContent-Type: text/html\r\n\r\n";
  response.body.assign(body.begin(), body.end());
  co_return finalize_response(std::move(response), request);
}

}  // namespace ronfire
