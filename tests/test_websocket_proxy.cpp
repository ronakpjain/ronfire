/** @file test_websocket_proxy.cpp @brief End-to-end WebSocket reverse-proxy tests. */

#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>

#include <atomic>
#include <chrono>
#include <cstddef>
#include <optional>
#include <string>
#include <utility>

#include <gtest/gtest.h>

#include "plugins.h"
#include "server.h"
#include "test_util.h"
#include "websocket.h"

using namespace testutil;

namespace {

/// RFC 6455 sample client key used by the handshake helpers.
constexpr const char* kWsKey = "dGhlIHNhbXBsZSBub25jZQ==";
/// Mask applied to the client text frame in the relay test.
constexpr unsigned char kMask[4] = {0x37, 0xfa, 0x21, 0x3d};

/** @brief Owns an ephemeral loopback TCP listener for the echo backend. */
struct LoopbackListener {
  int listener = -1;            ///< Owned listening descriptor.
  int port = 0;                 ///< Ephemeral port assigned by the kernel.
  std::atomic<int> accepted{0}; ///< Number of accepted connections.

  LoopbackListener() {
    listener = ::socket(AF_INET, SOCK_STREAM, 0);
    EXPECT_GE(listener, 0);
    sockaddr_in address{};
    address.sin_family = AF_INET;
    address.sin_addr.s_addr = htonl(0x7F000001u);
    address.sin_port = 0;
    EXPECT_TRUE(::bind(listener, reinterpret_cast<const sockaddr*>(&address),
                       sizeof(address)) == 0);
    EXPECT_TRUE(::listen(listener, 8) == 0);
    socklen_t length = sizeof(address);
    EXPECT_TRUE(::getsockname(listener, reinterpret_cast<sockaddr*>(&address),
                              &length) == 0);
    port = ntohs(address.sin_port);
    set_nonblocking(listener);
  }
  ~LoopbackListener() {
    if (listener >= 0) {
      ::close(listener);
    }
  }
  LoopbackListener(const LoopbackListener&) = delete;
  LoopbackListener& operator=(const LoopbackListener&) = delete;

  /** @return A fixed origin URL for the echo backend. */
  std::string url() const {
    return "http://127.0.0.1:" + std::to_string(port);
  }
};

/**
 * @brief Reads until a complete header block is buffered.
 * @param fd Borrowed non-blocking descriptor.
 * @param[in,out] buffer Bytes read so far, updated in place.
 * @param[out] head Complete header block including CRLF CRLF.
 * @param[out] rest Bytes read after the header terminator.
 * @param deadline Absolute read deadline.
 * @return A task yielding whether a complete header block was read.
 */
Task<bool> ReadHead(int fd, std::string* buffer, std::string* head,
                    std::string* rest, TimePoint deadline) {
  for (;;) {
    const std::size_t end = buffer->find("\r\n\r\n");
    if (end != std::string::npos) {
      *head = buffer->substr(0, end + 4);
      *rest = buffer->substr(end + 4);
      co_return true;
    }
    char chunk[4096];
    auto got = co_await read_once(fd, chunk, sizeof(chunk), deadline);
    if (!got.has_value() || got.value() == 0) {
      co_return false;
    }
    buffer->append(chunk, static_cast<std::size_t>(got.value()));
  }
}

/**
 * @brief Builds one masked client text frame.
 * @param text Payload bytes.
 * @return Complete RFC 6455 client frame.
 */
std::string MaskedTextFrame(const std::string& text) {
  std::string frame;
  frame.push_back(static_cast<char>(0x81)); // FIN + text.
  frame.push_back(static_cast<char>(0x80 |
                                    static_cast<unsigned char>(text.size())));
  for (unsigned char byte : kMask) {
    frame.push_back(static_cast<char>(byte));
  }
  for (std::size_t i = 0; i < text.size(); ++i) {
    frame.push_back(static_cast<char>(
        static_cast<unsigned char>(text[i]) ^ kMask[i % 4]));
  }
  return frame;
}

/**
 * @brief Builds one reverse-proxy config for the echo backend.
 * @param url Backend origin.
 * @param timeout_seconds Route timeout used for probe and relay idle waits.
 * @return Config text.
 */
std::string ConfigText(const std::string& url, int timeout_seconds) {
  return "[plugin.reverse_proxy.ws]\nprefix = /ws\nurl = " + url +
         "\ntimeout_seconds = " + std::to_string(timeout_seconds) +
         "\nmax_request_body_bytes = 65536\n"
         "max_response_bytes = 1048576\n";
}

/**
 * @brief Echoes the 101 handshake and every subsequent byte.
 * @param server Listener state.
 * @param close_after_bytes Shut down after echoing this many data bytes; zero
 *                          keeps the backend open until the relay closes.
 * @param[out] handshake_ok Whether Host replacement and offer forwarding held.
 * @param[out] done Completion flag.
 * @return A task completing after the backend connection closes.
 */
Task<void> EchoBackend(LoopbackListener* server, std::size_t close_after_bytes,
                       bool* handshake_ok, bool* done) {
  auto accepted = co_await ronfire::accept_once(server->listener, std::nullopt);
  if (!accepted.has_value()) {
    *done = true;
    co_return;
  }
  server->accepted.fetch_add(1);
  const int fd = accepted.value();
  const auto deadline = Clock::now() + std::chrono::seconds(5);
  std::string buffer;
  std::string head;
  std::string rest;
  if (!co_await ReadHead(fd, &buffer, &head, &rest, deadline)) {
    ::close(fd);
    *done = true;
    co_return;
  }
  auto request =
      ronfire::parse_http_request(head, ronfire::RequestBodyPolicy::Allow);
  if (!request.has_value()) {
    ::close(fd);
    *done = true;
    co_return;
  }
  const auto validation = ronfire::websocket::ValidateRequest(request.value());
  if (validation.kind != ronfire::websocket::RequestKind::WebSocketUpgrade ||
      !validation.offer.has_value()) {
    const std::string bad = "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n";
    (void)co_await write_all(fd, bad.data(), bad.size(), deadline);
    ::close(fd);
    *done = true;
    co_return;
  }
  const std::string host =
      "Host: 127.0.0.1:" + std::to_string(server->port) + "\r\n";
  *handshake_ok =
      head.find(host) != std::string::npos &&
      head.find("Host: local\r\n") == std::string::npos &&
      head.find("Upgrade: websocket\r\n") != std::string::npos &&
      head.find("Sec-WebSocket-Protocol: chat\r\n") != std::string::npos &&
      head.find("Authorization:") == std::string::npos;
  std::string response =
      "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n"
      "Connection: Upgrade\r\nSec-WebSocket-Accept: " +
      ronfire::websocket::ComputeAccept(validation.offer->key) + "\r\n";
  if (!validation.offer->subprotocols.empty()) {
    response += "Sec-WebSocket-Protocol: " +
                validation.offer->subprotocols.front() + "\r\n";
  }
  response += "\r\n";
  auto sent = co_await write_all(fd, response.data(), response.size(), deadline);
  if (!sent.has_value()) {
    ::close(fd);
    *done = true;
    co_return;
  }
  std::size_t echoed = 0;
  if (!rest.empty()) {
    sent = co_await write_all(fd, rest.data(), rest.size(), deadline);
    echoed = rest.size();
  }
  while (sent.has_value() &&
         (close_after_bytes == 0 || echoed < close_after_bytes)) {
    char chunk[4096];
    auto got = co_await read_once(fd, chunk, sizeof(chunk), deadline);
    if (!got.has_value() || got.value() == 0) {
      break;
    }
    const auto count = static_cast<std::size_t>(got.value());
    sent = co_await write_all(fd, chunk, count, deadline);
    echoed += count;
  }
  ::shutdown(fd, SHUT_WR);
  ::close(fd);
  *done = true;
  co_return;
}

/**
 * @brief Sends a handshake plus one masked frame and checks the echo.
 * @param fd Borrowed client descriptor.
 * @param[out] switching_ok Whether the 101 fields and selection were correct.
 * @param[out] echo_ok Whether the masked frame came back unchanged.
 * @param[out] closed_ok Whether the server closed after the relay.
 * @param[out] done Completion flag.
 * @return A task completing after EOF or a read failure.
 */
Task<void> ClientExchange(int fd, bool* switching_ok, bool* echo_ok,
                          bool* closed_ok, bool* done) {
  const auto deadline = Clock::now() + std::chrono::seconds(5);
  const std::string handshake =
      "GET /ws HTTP/1.1\r\nHost: local\r\nUpgrade: websocket\r\n"
      "Connection: Upgrade\r\nSec-WebSocket-Key: " +
      std::string(kWsKey) +
      "\r\nSec-WebSocket-Version: 13\r\n"
      "Sec-WebSocket-Protocol: chat\r\n\r\n";
  const std::string frame = MaskedTextFrame("hello");
  const std::string wire = handshake + frame;
  auto written = co_await write_all(fd, wire.data(), wire.size(), deadline);
  if (!written.has_value()) {
    *done = true;
    co_return;
  }
  std::string buffer;
  std::string head;
  std::string rest;
  if (!co_await ReadHead(fd, &buffer, &head, &rest, deadline)) {
    *done = true;
    co_return;
  }
  *switching_ok =
      head.rfind("HTTP/1.1 101 Switching Protocols\r\n", 0) == 0 &&
      head.find("Upgrade: websocket\r\n") != std::string::npos &&
      head.find("Connection: Upgrade\r\n") != std::string::npos &&
      head.find("Sec-WebSocket-Accept: " +
                ronfire::websocket::ComputeAccept(kWsKey) + "\r\n") !=
          std::string::npos &&
      head.find("Sec-WebSocket-Protocol: chat\r\n") != std::string::npos;

  while (rest.size() < frame.size()) {
    char chunk[4096];
    auto got = co_await read_once(fd, chunk, sizeof(chunk), deadline);
    if (!got.has_value() || got.value() == 0) {
      break;
    }
    rest.append(chunk, static_cast<std::size_t>(got.value()));
  }
  *echo_ok = rest == frame;

  ::shutdown(fd, SHUT_WR);
  for (;;) {
    char chunk[64];
    auto got = co_await read_once(fd, chunk, sizeof(chunk), deadline);
    if (!got.has_value()) {
      break;
    }
    if (got.value() == 0) {
      *closed_ok = true;
      break;
    }
  }
  *done = true;
  co_return;
}

/**
 * @brief Waits briefly for detached peers to finish.
 * @param first First completion flag.
 * @param second Second completion flag.
 * @return A task that finishes after both flags are set or a short timeout.
 */
Task<void> WaitForPeers(bool* first, bool* second) {
  for (int spins = 0; spins < 3000 && !(*first && *second); ++spins) {
    co_await sleep(std::chrono::milliseconds(1));
  }
  co_return;
}

}  // namespace

/** @brief Relays a masked client frame through the real HTTP/1.x connection loop. */
TEST(WebSocketProxy, EchoesMaskedFrameThroughServer) {
  LoopbackListener upstream;
  auto root = ronfire::DocumentRoot::make(".", std::nullopt);
  ASSERT_TRUE(root.has_value()) << root.error();
  auto routes = ronfire::RouteConfig::parse(ConfigText(upstream.url(), 2));
  ronfire::TtlCache cache;
  const ronfire::AsyncLogger logger;
  SocketPair downstream;
  const int server_fd = downstream.release_first();
  const int client_fd = downstream.second();

  bool handshake_ok = false;
  bool upstream_done = false;
  bool switching_ok = false;
  bool echo_ok = false;
  bool closed_ok = false;
  bool client_done = false;

  auto scenario = [&]() -> Task<void> {
    EventLoop::current()->spawn(EchoBackend(
        &upstream, MaskedTextFrame("hello").size(), &handshake_ok,
        &upstream_done));
    EventLoop::current()->spawn(ClientExchange(client_fd, &switching_ok,
                                               &echo_ok, &closed_ok,
                                               &client_done));
    co_await ronfire::serve_http1(server_fd, nullptr, routes, root.value(),
                                  cache, nullptr, logger);
    co_await WaitForPeers(&client_done, &upstream_done);
  };
  block_on(scenario());

  EXPECT_TRUE(switching_ok);
  EXPECT_TRUE(echo_ok);
  EXPECT_TRUE(closed_ok);
  EXPECT_TRUE(handshake_ok);
  EXPECT_TRUE(upstream_done);
  EXPECT_EQ(upstream.accepted.load(), 1);
}

/** @brief Closes an upgraded connection after the route idle timeout. */
TEST(WebSocketProxy, IdleUpgradeClosesAfterRouteTimeout) {
  LoopbackListener upstream;
  auto root = ronfire::DocumentRoot::make(".", std::nullopt);
  ASSERT_TRUE(root.has_value()) << root.error();
  auto routes = ronfire::RouteConfig::parse(ConfigText(upstream.url(), 1));
  ronfire::TtlCache cache;
  const ronfire::AsyncLogger logger;
  SocketPair downstream;
  const int server_fd = downstream.release_first();
  const int client_fd = downstream.second();

  bool handshake_ok = false;
  bool upstream_done = false;
  bool switching_ok = false;
  bool closed_ok = false;
  bool client_done = false;

  auto silent_client = [&]() -> Task<void> {
    const auto deadline = Clock::now() + std::chrono::seconds(5);
    const std::string handshake =
        "GET /ws HTTP/1.1\r\nHost: local\r\nUpgrade: websocket\r\n"
        "Connection: Upgrade\r\nSec-WebSocket-Key: " +
        std::string(kWsKey) +
        "\r\nSec-WebSocket-Version: 13\r\n"
        "Sec-WebSocket-Protocol: chat\r\n\r\n";
    auto written = co_await write_all(client_fd, handshake.data(),
                                      handshake.size(), deadline);
    if (!written.has_value()) {
      client_done = true;
      co_return;
    }
    std::string buffer;
    std::string head;
    std::string rest;
    if (!co_await ReadHead(client_fd, &buffer, &head, &rest, deadline)) {
      client_done = true;
      co_return;
    }
    switching_ok =
        head.rfind("HTTP/1.1 101 Switching Protocols\r\n", 0) == 0;
    for (;;) {
      char chunk[64];
      auto got = co_await read_once(client_fd, chunk, sizeof(chunk), deadline);
      if (!got.has_value()) {
        break;
      }
      if (got.value() == 0) {
        closed_ok = true;
        break;
      }
    }
    client_done = true;
    co_return;
  };

  auto scenario = [&]() -> Task<void> {
    EventLoop::current()->spawn(
        EchoBackend(&upstream, 0, &handshake_ok, &upstream_done));
    EventLoop::current()->spawn(silent_client());
    co_await ronfire::serve_http1(server_fd, nullptr, routes, root.value(),
                                  cache, nullptr, logger);
    co_await WaitForPeers(&client_done, &upstream_done);
  };
  const auto started = Clock::now();
  block_on(scenario());
  const auto elapsed = Clock::now() - started;

  EXPECT_TRUE(switching_ok);
  EXPECT_TRUE(closed_ok);
  EXPECT_TRUE(handshake_ok);
  EXPECT_GE(elapsed, std::chrono::milliseconds(900));
  EXPECT_EQ(upstream.accepted.load(), 1);
}
