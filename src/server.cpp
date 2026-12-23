/** @file server.cpp @brief Server startup and the per-connection request loop. */

#include "server.h"

#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

#include <cerrno>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <algorithm>
#include <memory>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <thread>
#include <utility>
#include <vector>

#include "cli.h"
#include "config_store.h"
#include "handler.h"
#include "http.h"
#include "http2.h"
#include "plugins.h"
#include "redirect.h"
#include "runtime/pool.h"
#include "static_files.h"
#include "tls.h"
#include "transport.h"
#include "tunnel.h"

namespace ronfire {
namespace {

/**
 * @brief Adds the server's connection policy before the existing headers.
 * @param response Buffered response to update.
 * @param keep_alive Whether another request may reuse the connection.
 */
void PrependConnection(HttpResponse& response, bool keep_alive) {
  if (response.force_close) {
    keep_alive = false;
  }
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
 * @brief Sends a 100 Continue interim response before reading a body.
 * @param fd Borrowed client descriptor.
 * @param ssl Established TLS session, or @c nullptr for plain transport.
 * @return A task yielding @c false if the interim response could not be written.
 */
runtime::Task<bool> SendContinue(int fd, SSL* ssl) {
  constexpr std::string_view kContinue = "HTTP/1.1 100 Continue\r\n\r\n";
  if (ssl != nullptr) {
    auto sent = co_await tls_write_all(ssl, fd, kContinue.data(),
                                       kContinue.size(), std::nullopt);
    co_return sent.has_value();
  }
  auto sent = co_await runtime::write_all(fd, kContinue.data(), kContinue.size(),
                                          std::nullopt);
  co_return sent.has_value();
}

/**
 * @brief Publish the final HTTP/1.x decision when observers are installed.
 * @param routes Configuration retained by this connection.
 * @param request Parsed request, or null on parse failure.
 * @param protocol Wire protocol label.
 * @param status Numeric response status.
 * @param started Monotonic request start time.
 * @param peer_ip Numeric peer address when available.
 * @param upgrade Whether the connection is switching protocols.
 */
void ObserveResponse(RouteConfig& routes, const HttpRequest* request,
                     const std::string& protocol, int status,
                     runtime::TimePoint started, const std::string& peer_ip,
                     bool upgrade = false) {
  if (routes.observer_count() == 0) {
    return;
  }
  if (request != nullptr) {
    routes.observe(make_request_observation(*request, protocol, status,
                                            started, upgrade, peer_ip));
  } else {
    RequestSource source;
    source.peer_ip = peer_ip;
    routes.observe(make_request_observation("-", "-", "", protocol, status,
                                            started, upgrade, source));
  }
}

/**
 * @brief Polls the configuration file and publishes valid replacements.
 *
 * Polling keeps reload independent of signals and works on every supported
 * platform. Invalid files leave the previous snapshot active and are reported
 * once per observed file version.
 *
 * @param config_store Store owning the active snapshot.
 * @param cache Plugin body cache shared by every generation.
 * @param logger Logger for successful and rejected reloads.
 * @return A task that only finishes when cancelled.
 */
runtime::Task<void> WatchConfig(ConfigStore& config_store, TtlCache& cache,
                                const AsyncLogger& logger) {
  for (;;) {
    co_await runtime::sleep(std::chrono::seconds(1));
    std::string error;
    switch (config_store.ReloadIfChanged(&error)) {
      case ConfigStore::ReloadStatus::Reloaded:
        // Handler identities and cache policy may have changed. Old entries
        // could otherwise leak bodies or headers across generations.
        cache.clear();
        clear_static_cache();
        logger.log("Reloaded configuration");
        break;
      case ConfigStore::ReloadStatus::Failed:
        logger.log("Configuration reload failed: " + error);
        break;
      case ConfigStore::ReloadStatus::Unchanged:
        break;
    }
  }
}

/**
 * @brief Reads and serves requests in order on one connection.
 * @param fd Accepted descriptor, closed when the request loop exits normally.
 * @param ssl Established TLS session, or @c nullptr for plain transport.
 * @param routes Plugin route table.
 * @param document_root Shared document root.
 * @param cache Shared cache.
 * @param redirect Plaintext-to-HTTPS policy, or @c nullptr to serve normally.
 * @param logger Logger for read and write failures.
 * @return A task that finishes when the request loop ends.
 */
runtime::Task<void> HandleConnection(int fd, SSL* ssl, RouteConfig& routes,
                                     const DocumentRoot& document_root,
                                     TtlCache& cache,
                                     const RedirectPolicy* redirect,
                                     const AsyncLogger& logger) {
  BufferedReader reader(fd, ssl);
  HttpRequest parsed;
  // Observers are optional; derive the peer once per connection only then.
  const std::string peer_ip =
      routes.observer_count() == 0 ? std::string() : peer_ip_address(fd);
  for (;;) {
    const auto read_started = runtime::Clock::now();
    auto deadline = read_started + kRequestIdleTimeout;
    auto request = co_await reader.read_next_into(
        parsed, deadline, RequestBodyPolicy::Allow);
    if (!request.has_value()) {
      switch (request.error().kind) {
        case RequestReadError::Kind::HeaderTooLarge: {
          ObserveResponse(routes, nullptr, "HTTP/1.1", 431, read_started, peer_ip);
          co_await SendSimple(fd, ssl,
                              "HTTP/1.1 431 Request Header Fields Too Large\r\n",
                              "<h1>431 Request Header Fields Too Large</h1>");
          break;
        }
        case RequestReadError::Kind::Malformed: {
          ObserveResponse(routes, nullptr, "HTTP/1.1", 400, read_started, peer_ip);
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
          ObserveResponse(routes, nullptr, "HTTP/1.1", 408, read_started, peer_ip);
          co_await SendSimple(fd, ssl, "HTTP/1.1 408 Request Timeout\r\n",
                              "<h1>408 Request Timeout</h1>");
          break;
        }
      }
      break;
    }
    if (!request.value()) {
      break;
    }
    const auto request_started =
        routes.observer_count() ? runtime::Clock::now() : read_started;
    bool keep_alive = parsed.keep_alive();
    if (redirect != nullptr) {
      RedirectResult redirected = MakeHttpsRedirect(parsed, *redirect);
      if (!redirected.redirected) {
        logger.log("Rejected plaintext request without HTTPS redirect: " +
                   redirected.reason);
        keep_alive = false;
      } else if (parsed.framing.present) {
        // Redirect mode does not consume bodies; close after the response.
        keep_alive = false;
      }
      PrependConnection(redirected.response, keep_alive);
      ObserveResponse(routes, &parsed, parsed.version,
                      response_status_code(redirected.response.status),
                      request_started, peer_ip);
      co_await send_response(fd, ssl, redirected.response, &logger);
      if (!keep_alive) {
        break;
      }
      continue;
    }

    const auto handler = routes.match_for(parsed.path, parsed.authority);
    const bool body_capable =
        handler.has_value() && (*handler)->accepts_request_body();
    const bool method_allowed =
        handler.has_value()
            ? (*handler)->accepts_method(parsed.method)
            : (parsed.method == "GET" || parsed.method == "HEAD");

    if (parsed.framing.unsupported_expectation) {
      ObserveResponse(routes, &parsed, parsed.version, 417, request_started,
                      peer_ip);
      co_await SendSimple(fd, ssl, "HTTP/1.1 417 Expectation Failed\r\n",
                          "<h1>417 Expectation Failed</h1>");
      break;
    }
    if (!method_allowed) {
      if (parsed.framing.present || parsed.framing.expects_continue) {
        keep_alive = false;
      }
      HttpResponse response;
      response.status = "HTTP/1.1 405 Method Not Allowed\r\n";
      response.headers = "Allow: GET, HEAD\r\nContent-Length: 0\r\n\r\n";
      PrependConnection(response, keep_alive);
      ObserveResponse(routes, &parsed, parsed.version, 405, request_started,
                      peer_ip);
      auto sent = co_await send_response(fd, ssl, response, &logger);
      if (!sent.has_value() || !sent.value()) {
        break;
      }
      if (!keep_alive) {
        break;
      }
      continue;
    }

    if (body_capable) {
      if (parsed.framing.present) {
        const std::size_t max_bytes = (*handler)->max_request_body_bytes();
        if (max_bytes == 0 ||
            (parsed.framing.content_length.has_value() &&
             *parsed.framing.content_length >
                 static_cast<std::uint64_t>(max_bytes))) {
          ObserveResponse(routes, &parsed, parsed.version, 413,
                          request_started, peer_ip);
          co_await SendSimple(fd, ssl, "HTTP/1.1 413 Content Too Large\r\n",
                              "<h1>413 Content Too Large</h1>");
          break;
        }
        if (parsed.framing.expects_continue) {
          if (!co_await SendContinue(fd, ssl)) {
            break;
          }
        }
        auto body_deadline = runtime::Clock::now() + kRequestIdleTimeout;
        auto body = co_await reader.read_body(parsed, max_bytes, body_deadline);
        if (!body.has_value()) {
          switch (body.error().kind) {
            case RequestBodyReadError::Kind::TooLarge:
              ObserveResponse(routes, &parsed, parsed.version, 413,
                              request_started, peer_ip);
              co_await SendSimple(fd, ssl, "HTTP/1.1 413 Content Too Large\r\n",
                                  "<h1>413 Content Too Large</h1>");
              break;
            case RequestBodyReadError::Kind::TimedOut:
              ObserveResponse(routes, &parsed, parsed.version, 408,
                              request_started, peer_ip);
              co_await SendSimple(fd, ssl, "HTTP/1.1 408 Request Timeout\r\n",
                                  "<h1>408 Request Timeout</h1>");
              break;
            case RequestBodyReadError::Kind::Malformed:
              ObserveResponse(routes, &parsed, parsed.version, 400,
                              request_started, peer_ip);
              logger.log("Malformed request body: " + body.error().message);
              co_await SendSimple(fd, ssl, "HTTP/1.1 400 Bad Request\r\n",
                                  "<h1>400 Bad Request</h1>");
              break;
            case RequestBodyReadError::Kind::Io:
              logger.log("Request body read failed: " +
                         std::string(std::strerror(body.error().io.err)));
              break;
          }
          break;
        }
        parsed.body = std::move(body.value());
      } else if (parsed.framing.expects_continue) {
        ObserveResponse(routes, &parsed, parsed.version, 417, request_started,
                        peer_ip);
        co_await SendSimple(fd, ssl, "HTTP/1.1 417 Expectation Failed\r\n",
                            "<h1>417 Expectation Failed</h1>");
        break;
      }
    } else {
      if (parsed.framing.present) {
        ObserveResponse(routes, &parsed, parsed.version, 400, request_started,
                        peer_ip);
        co_await SendSimple(fd, ssl, "HTTP/1.1 400 Bad Request\r\n",
                            "<h1>400 Bad Request</h1>");
        break;
      }
      if (parsed.framing.expects_continue) {
        ObserveResponse(routes, &parsed, parsed.version, 417, request_started,
                        peer_ip);
        co_await SendSimple(fd, ssl, "HTTP/1.1 417 Expectation Failed\r\n",
                            "<h1>417 Expectation Failed</h1>");
        break;
      }
    }

    // Route and framing checks above must precede any static cache lookup.
    // Keep the immutable buffer alive even if a reload invalidates the cache
    // while the socket is waiting for space.
    if (!handler && keep_alive) {
      if (auto wire = document_root.cached_get(parsed)) {
        ObserveResponse(routes, &parsed, parsed.version, 200, request_started,
                        peer_ip);
        // With io_uring, submit the response as a batched SQE instead of a
        // direct write syscall so reads and writes share one kernel cycle.
        if (!ssl && runtime::EventLoop::current() != nullptr &&
            runtime::EventLoop::current()->has_uring()) {
          auto sent = co_await runtime::write_all(fd, wire->data(), wire->size(),
                                                  std::nullopt);
          if (!sent.has_value() || !sent.value()) {
            logger.log("Failed to write cached static response");
            break;
          }
          continue;
        }
        // Most nonblocking HTTP writes complete without a suspension.
        std::size_t offset = 0;
        bool wait_writable = false;
        if (!ssl) {
          const auto n = ::write(fd, wire->data(), wire->size());
          if (n > 0) {
            offset = static_cast<std::size_t>(n);
            if (offset == wire->size()) continue;
          } else if (n == 0) {
            logger.log("Failed to write cached static response");
            break;
          } else {
            const int err = errno;
            if (err == EAGAIN || err == EWOULDBLOCK) {
              wait_writable = true;
            } else if (err != EINTR) {
              logger.log("Failed to write cached static response");
              break;
            }
          }
        }
        if (wait_writable &&
            co_await runtime::ReadyAwaitable{fd, POLLOUT, std::nullopt}) {
          logger.log("Failed to write cached static response");
          break;
        }
        auto sent = ssl ? co_await tls_write_all(ssl, fd, wire->data(),
                                                 wire->size(), std::nullopt)
                        : co_await runtime::write_all(fd, wire->data() + offset,
                                                     wire->size() - offset,
                                                     std::nullopt);
        if (!sent.has_value() || !sent.value()) {
          logger.log("Failed to write cached static response");
          break;
        }
        continue;
      }
    }
    PluginDispatchResult result;
    if (handler) {
      result = co_await handle_request_result(parsed, routes, document_root, cache);
    } else {
      result.response = serve_static_request(parsed, document_root);
    }
    if (result.upgrade.has_value()) {
      UpgradeHandoff& handoff = *result.upgrade;
      ObserveResponse(routes, &parsed, parsed.version,
                      response_status_code(handoff.response_head),
                      request_started, peer_ip, true);
      // Bytes buffered after the request head may already be WebSocket frames.
      if (!reader.buffered().empty()) {
        handoff.client_initial_bytes =
            reader.buffered() + std::move(handoff.client_initial_bytes);
      }
      auto sent = ssl != nullptr
                      ? co_await tls_write_all(
                            ssl, fd, handoff.response_head.data(),
                            handoff.response_head.size(), std::nullopt)
                      : co_await runtime::write_all(
                            fd, handoff.response_head.data(),
                            handoff.response_head.size(), std::nullopt);
      if (!sent.has_value()) {
        break;
      }
      tunnel::RelayOptions options;
      options.client = tunnel::Endpoint{fd, ssl};
      options.upstream =
          tunnel::Endpoint{handoff.upstream_fd, handoff.upstream_ssl};
      options.client_initial_bytes =
          std::move(handoff.client_initial_bytes);
      options.upstream_initial_bytes =
          std::move(handoff.upstream_initial_bytes);
      options.idle_timeout = handoff.idle_timeout;
      const tunnel::RelayResult relay =
          co_await tunnel::Relay(std::move(options));
      if (relay.status == tunnel::RelayStatus::Error) {
        logger.log("WebSocket relay failed: " + std::to_string(relay.error));
      }
      // An upgraded connection is never reused for another HTTP request.
      break;
    }
    HttpResponse response = std::move(result.response);
    if (response.force_close) {
      keep_alive = false;
    }
    PrependConnection(response, keep_alive);
    ObserveResponse(routes, &parsed, parsed.version,
                    response_status_code(response.status), request_started,
                    peer_ip);
    auto sent = co_await send_response(fd, ssl, response, &logger);
    if (!sent.has_value() || !sent.value()) {
      break;
    }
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
 * ALPN selects HTTP/2 or HTTP/1.x. HTTP/2 multiplexing is driven from that same
 * owner, so no two coroutines ever wait on the same client descriptor.
 *
 * @param fd Accepted non-blocking descriptor, closed on every path.
 * @param tls Shared identity store, or @c nullptr for plain TCP/Unix.
 * @param config Configuration snapshot held for the connection lifetime.
 * @param cache Shared cache.
 * @param redirect Plaintext-to-HTTPS policy, or @c nullptr to serve normally.
 * @param logger Logger for handshake and request failures.
 * @return A task that finishes when the connection closes.
 */
runtime::Task<void> ServeConnection(
    int fd, const TlsContextStore* tls,
    std::shared_ptr<ConfigSnapshot> config, TtlCache& cache,
    const RedirectPolicy* redirect, const AsyncLogger& logger) {
  if (tls == nullptr) {
    co_await HandleConnection(fd, nullptr, config->routes(),
                              config->document_root(), cache, redirect, logger);
    co_return;
  }
  SSL* ssl = SSL_new(tls->initial_context()->context());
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
  if (tls_selected_protocol(ssl) == "h2") {
    co_await serve_http2(fd, ssl, config->routes(), config->document_root(),
                         cache, logger);
  } else {
    co_await HandleConnection(fd, ssl, config->routes(),
                              config->document_root(), cache, nullptr, logger);
  }
  SSL_free(ssl);
}

/**
 * @brief Accepts connections on one listener until an accept call fails.
 *
 * One instance runs on each worker's event loop and accepts directly from the
 * shared listening descriptor. Connections are served on the accepting
 * worker without a cross-thread handoff or wake-up; the kernel distributes
 * incoming connections among the workers racing on the non-blocking accept.
 * That worker owns the connection for its whole lifetime, including HTTP/2
 * handler tasks, so per-connection state stays on one event loop. Shared
 * caches, configuration snapshots, and the logger are synchronized across
 * workers.
 *
 * @param listener Borrowed listening descriptor.
 * @param tls Identity store for HTTPS, or @c nullptr for plain HTTP.
 * @param config_store Store providing the snapshot for each new connection.
 * @param cache Shared cache.
 * @param redirect Plaintext-to-HTTPS policy, or @c nullptr to serve normally.
 * @param logger Logger for connection failures.
 * @return A task that only finishes when accepting fails.
 */
runtime::Task<void> AcceptLoop(int listener, const TlsContextStore* tls,
                               ConfigStore& config_store, TtlCache& cache,
                               const RedirectPolicy* redirect,
                               const AsyncLogger& logger) {
  /// Maximum descriptors drained from one listener per readiness wake-up.
  constexpr int kBatch = 4;
  /// How long one worker reuses its configuration snapshot before rechecking.
  constexpr auto kConfigCheckInterval = std::chrono::milliseconds(250);
  std::vector<int> batch;
  batch.reserve(kBatch);
  std::shared_ptr<ConfigSnapshot> config = config_store.current();
  auto next_config_check = runtime::Clock::now() + kConfigCheckInterval;
  for (;;) {
    batch.clear();
    for (int i = 0; i < kBatch; ++i) {
      const int fd = ::accept(listener, nullptr, nullptr);
      if (fd >= 0) {
        runtime::set_nonblocking(fd);
        int one = 1;
        // Ignored on Unix-domain listeners, where IPPROTO_TCP does not apply.
        ::setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
        batch.push_back(fd);
        continue;
      }
      const int error = errno;
      if (error == EINTR) {
        --i;
        continue;
      }
      if (error == EAGAIN || error == EWOULDBLOCK) {
        if (batch.empty()) {
          // No queued connection: suspend until the listener is readable.
          if (co_await runtime::ReadyAwaitable{listener, POLLIN, std::nullopt}) {
            throw std::runtime_error("accept timed out");
          }
          --i;
          continue;
        }
        break;
      }
      for (int accepted : batch) ::close(accepted);
      throw std::runtime_error(std::strerror(error));
    }
    if (batch.empty()) continue;
    const auto now = runtime::Clock::now();
    if (now >= next_config_check) {
      config = config_store.current();
      next_config_check = now + kConfigCheckInterval;
    }
    for (const int fd : batch) {
      runtime::EventLoop::current()->spawn(
          ServeConnection(fd, tls, config, cache, redirect, logger));
    }
  }
}

}  // namespace

runtime::Task<void> serve_http1(int fd, struct ssl_st* ssl,
                                RouteConfig& routes,
                                const DocumentRoot& document_root,
                                TtlCache& cache,
                                const RedirectPolicy* redirect,
                                const AsyncLogger& logger) {
  co_await HandleConnection(fd, ssl, routes, document_root, cache, redirect,
                            logger);
}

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
  const bool tls_configured = have_cert || !options.tls_identities.empty();
  if (tls_configured && !options.port.has_value()) {
    throw std::runtime_error("TLS requires --port");
  }
  if (options.http_port.has_value() && !tls_configured) {
    throw std::runtime_error("--http-port requires TLS on --port");
  }
  std::shared_ptr<TlsContextStore> tls;
  if (tls_configured) {
    std::vector<TlsIdentity> identities;
    identities.reserve(options.tls_identities.size() + (have_cert ? 1 : 0));
    if (have_cert) {
      identities.push_back(
          {"", *options.tls_cert_path, *options.tls_key_path});
    }
    for (const auto& identity : options.tls_identities) {
      identities.push_back(
          {identity.hostname, identity.cert_path, identity.key_path});
    }
    auto created = TlsContextStore::make(identities, /*enable_http2=*/true);
    if (!created.has_value()) {
      throw std::runtime_error(created.error());
    }
    tls = std::move(created.value());
  }
  std::optional<RedirectPolicy> redirect;
  if (options.redirect_to_https) {
    if (!tls_configured) {
      throw std::runtime_error("--redirect-to-https requires TLS");
    }
    if (!options.http_port.has_value()) {
      throw std::runtime_error("--redirect-to-https requires --http-port");
    }
    if (!options.port.has_value() || *options.port == 0) {
      throw std::runtime_error(
          "--redirect-to-https requires a fixed --port");
    }
    if (options.redirect_hosts.empty()) {
      throw std::runtime_error(
          "--redirect-to-https requires at least one --redirect-host");
    }
    for (const auto& host : options.redirect_hosts) {
      if (!tls->serves_hostname(host)) {
        throw std::runtime_error(
            "redirect host is not covered by a TLS certificate: " + host);
      }
    }
    redirect = RedirectPolicy{
        options.redirect_hosts, static_cast<std::uint16_t>(*options.port)};
  }
  std::vector<std::string> denied{options.config_path};
  if (options.tls_key_path.has_value()) {
    denied.push_back(*options.tls_key_path);
  }
  for (const auto& identity : options.tls_identities) {
    denied.push_back(identity.key_path);
  }
  ConfigStore config_store(options.config_path,
                           PluginRegistry::with_builtins(),
                           !options.config_explicit, options.root_path, denied);
  try {
    config_store.LoadInitial();
  } catch (const ConfigError& error) {
    throw std::runtime_error(error.what());
  }
  TtlCache cache;
  const AsyncLogger logger;
  std::size_t workers = static_cast<std::size_t>(options.threads);
  if (workers == 0) {
    const unsigned detected = std::thread::hardware_concurrency();
    workers = detected == 0 ? 1 : std::min<unsigned>(detected, 32);
  }
  runtime::EventLoopPool pool(workers, options.io_uring);
  auto listener = options.port.has_value()
                      ? create_tcp_socket(*options.port)
                      : create_socket(options.socket_path);
  if (!listener.has_value()) {
    throw std::runtime_error(
        std::string("could not create ronfire listener: ") +
        std::strerror(listener.error().err));
  }
  int http_listener = -1;
  if (options.http_port.has_value()) {
    auto plain = create_tcp_socket(*options.http_port);
    if (!plain.has_value()) {
      const int error = plain.error().err;
      ::close(listener.value());
      throw std::runtime_error(
          std::string("could not create plain HTTP listener: ") +
          std::strerror(error));
    }
    http_listener = plain.value();
  }
  for (std::size_t i = 0; i < pool.size(); ++i) {
    if (http_listener >= 0) {
      pool.spawn(AcceptLoop(http_listener, nullptr, config_store, cache,
                            redirect ? &*redirect : nullptr, logger));
    }
    pool.spawn(AcceptLoop(listener.value(), tls.get(), config_store, cache,
                          nullptr, logger));
  }
  // The main loop owns configuration reloads while workers accept and serve.
  co_await WatchConfig(config_store, cache, logger);
}

}  // namespace ronfire
