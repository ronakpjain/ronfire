/** @file server.cpp @brief Server startup and the per-connection request loop. */

#include "server.h"

#include <unistd.h>

#include <cstring>
#include <memory>
#include <optional>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

#include "cli.h"
#include "http.h"
#include "plugins.h"
#include "static_files.h"
#include "tls.h"
#include "transport.h"

namespace ronfire {
namespace {

/**
 * @brief Adds the server's connection policy before the existing headers.
 * @param response Buffered response to update.
 * @param keep_alive Whether another request may reuse the connection.
 */
void PrependConnection(HttpResponse& response, bool keep_alive) {
  response.headers = std::string(keep_alive ? "Connection: keep-alive\r\n"
                                            : "Connection: close\r\n") +
                     response.headers;
}

/**
 * @brief Writes an HTML error that advertises @c Connection: @c close.
 * @param fd Borrowed client descriptor; the caller closes it.
 * @param ssl Established TLS session, or @c nullptr for plain transport.
 * @param status Complete status line including CRLF.
 * @param body HTML payload.
 * @return A task that completes after the send attempt.
 */
runtime::Task<void> SendSimple(int fd, SSL* ssl, const std::string& status,
                               const std::string& body) {
  HttpResponse response;
  response.status = status;
  response.headers = "Connection: close\r\nContent-Length: " +
                     std::to_string(body.size()) +
                     "\r\nContent-Type: text/html\r\n\r\n";
  response.body.assign(body.begin(), body.end());
  co_await send_response(fd, ssl, response, nullptr);
}

/**
 * @brief Dispatches GET and HEAD to a plugin or the static document tree.
 * @param request Parsed request; other methods get a 405 response.
 * @param routes Exact routes that take precedence over static files.
 * @param document_root Root for static file lookup.
 * @param cache Body cache shared by plugin handlers.
 * @return A task yielding the finalized response before adding the
 *         Connection header.
 */
runtime::Task<HttpResponse> HandleRequest(const HttpRequest& request,
                                          RouteConfig& routes,
                                          const DocumentRoot& document_root,
                                          TtlCache& cache) {
  if (request.method != "GET" && request.method != "HEAD") {
    HttpResponse response;
    response.status = "HTTP/1.1 405 Method Not Allowed\r\n";
    response.headers = "Allow: GET, HEAD\r\nContent-Length: 0\r\n\r\n";
    co_return response;
  }
  if (auto plugin = co_await dispatch_request(routes, request, cache)) {
    co_return std::move(*plugin);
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

/**
 * @brief Reads and serves HTTP/1.x requests in order on one connection.
 * @param fd Accepted descriptor, closed when the request loop exits normally.
 * @param ssl Established TLS session, or @c nullptr for plain transport.
 * @param routes Plugin route table.
 * @param document_root Shared document root.
 * @param cache Shared cache.
 * @param logger Logger for read and write failures.
 * @return A task that finishes when the request loop ends.
 */
runtime::Task<void> HandleConnection(int fd, SSL* ssl, RouteConfig& routes,
                                     const DocumentRoot& document_root,
                                     TtlCache& cache,
                                     const AsyncLogger& logger) {
  BufferedReader reader(fd, ssl);
  for (;;) {
    auto deadline = runtime::Clock::now() + kRequestIdleTimeout;
    auto request = co_await reader.read_next(deadline);
    if (!request.has_value()) {
      switch (request.error().kind) {
        case RequestReadError::Kind::HeaderTooLarge: {
          co_await SendSimple(fd, ssl,
                              "HTTP/1.1 431 Request Header Fields Too Large\r\n",
                              "<h1>431 Request Header Fields Too Large</h1>");
          break;
        }
        case RequestReadError::Kind::Malformed: {
          logger.log("Malformed request: " + request.error().message);
          co_await SendSimple(fd, ssl, "HTTP/1.1 400 Bad Request\r\n",
                              "<h1>400 Bad Request</h1>");
          break;
        }
        case RequestReadError::Kind::Io: {
          logger.log("Request read failed: " +
                     std::string(std::strerror(request.error().io.err)));
          break;
        }
        case RequestReadError::Kind::TimedOut: {
          co_await SendSimple(fd, ssl, "HTTP/1.1 408 Request Timeout\r\n",
                              "<h1>408 Request Timeout</h1>");
          break;
        }
      }
      break;
    }
    if (!request.value().has_value()) {
      break;
    }
    const HttpRequest& parsed = *request.value();
    const bool keep_alive = parsed.keep_alive();
    HttpResponse response =
        co_await HandleRequest(parsed, routes, document_root, cache);
    PrependConnection(response, keep_alive);
    co_await send_response(fd, ssl, response, &logger);
    if (!keep_alive) {
      break;
    }
  }
  ::close(fd);
}

/**
 * @brief Performs an optional TLS handshake and dispatches the connection.
 *
 * One coroutine owns the descriptor and SSL session for the whole connection.
 * HTTP/2 multiplexing is driven from the same owner in a later layer so no
 * two coroutines ever wait on the same descriptor.
 *
 * @param fd Accepted non-blocking descriptor, closed on every path.
 * @param tls Shared server context, or @c nullptr for plain TCP/Unix.
 * @param routes Plugin route table.
 * @param document_root Shared document root.
 * @param cache Shared cache.
 * @param logger Logger for handshake and request failures.
 * @return A task that finishes when the connection closes.
 */
runtime::Task<void> ServeConnection(int fd, const TlsContext* tls,
                                    RouteConfig& routes,
                                    const DocumentRoot& document_root,
                                    TtlCache& cache,
                                    const AsyncLogger& logger) {
  if (tls == nullptr) {
    co_await HandleConnection(fd, nullptr, routes, document_root, cache,
                              logger);
    co_return;
  }
  SSL* ssl = SSL_new(tls->context());
  if (ssl == nullptr) {
    logger.log("TLS session setup failed");
    ::close(fd);
    co_return;
  }
  SSL_set_fd(ssl, fd);
  SSL_set_accept_state(ssl);
  auto handshake =
      co_await tls_accept(ssl, fd, runtime::Clock::now() + kRequestIdleTimeout);
  if (!handshake.has_value()) {
    logger.log(handshake.error());
    SSL_free(ssl);
    ::close(fd);
    co_return;
  }
  co_await HandleConnection(fd, ssl, routes, document_root, cache, logger);
  SSL_free(ssl);
}

}  // namespace

runtime::Task<void> run(std::vector<std::string> args) {
  auto parsed = parse_args(args);
  if (!parsed.has_value()) {
    throw std::runtime_error(parsed.error());
  }
  const Args& options = parsed.value();
  const bool have_cert = options.tls_cert_path.has_value();
  const bool have_key = options.tls_key_path.has_value();
  if (have_cert != have_key) {
    throw std::runtime_error("--tls-cert and --tls-key must be used together");
  }
  if (have_cert && !options.port.has_value()) {
    throw std::runtime_error("TLS requires --port");
  }
  std::shared_ptr<TlsContext> tls;
  if (have_cert) {
    auto created = TlsContext::make(*options.tls_cert_path,
                                    *options.tls_key_path,
                                    /*enable_http2=*/false);
    if (!created.has_value()) {
      throw std::runtime_error(created.error());
    }
    tls = std::move(created.value());
  }
  const PluginRegistry registry = PluginRegistry::with_builtins();
  RouteConfig routes;
  try {
    routes = RouteConfig::load(options.config_path, registry,
                               !options.config_explicit);
  } catch (const ConfigError& error) {
    throw std::runtime_error(error.what());
  }
  TtlCache cache;
  std::vector<std::string> denied{options.config_path};
  if (options.tls_key_path.has_value()) {
    denied.push_back(*options.tls_key_path);
  }
  auto document_root = DocumentRoot::make(options.root_path, denied);
  if (!document_root.has_value()) {
    throw std::runtime_error(document_root.error());
  }
  const AsyncLogger logger;
  auto listener = options.port.has_value()
                      ? create_tcp_socket(*options.port)
                      : create_socket(options.socket_path);
  if (!listener.has_value()) {
    throw std::runtime_error(
        std::string("could not create ronfire listener: ") +
        std::strerror(listener.error().err));
  }
  for (;;) {
    auto accepted = co_await accept_once(listener.value(), std::nullopt);
    if (!accepted.has_value()) {
      if (accepted.error().timed_out) {
        throw std::runtime_error("accept timed out");
      }
      throw std::runtime_error(std::strerror(accepted.error().err));
    }
    runtime::EventLoop::current()->spawn(ServeConnection(
        accepted.value(), tls.get(), routes, document_root.value(), cache,
        logger));
  }
}

}  // namespace ronfire
