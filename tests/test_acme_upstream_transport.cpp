/** @file test_acme_upstream_transport.cpp @brief Loopback adapter tests. */

#include <gtest/gtest.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>

#include <chrono>
#include <cstddef>
#include <memory>
#include <string>
#include <string_view>
#include <utility>

#include "acme/upstream_transport.h"
#include "runtime/io.h"
#include "runtime/loop.h"
#include "runtime/task.h"
#include "transport.h"

namespace {

using ronfire::acme::HttpRequest;
using ronfire::acme::HttpResponse;
using ronfire::acme::TransportError;
using ronfire::acme::UpstreamHttpTransport;
using ronfire::acme::UpstreamTransportOptions;
using ronfire::runtime::block_on;
using ronfire::runtime::Clock;
using ronfire::runtime::Task;

/** @brief Owns an ephemeral loopback IPv4 listener. */
struct LoopbackListener {
  int fd = -1;  ///< Owned listening descriptor.
  int port = 0; ///< Kernel-assigned port.

  LoopbackListener() {
    fd = ::socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) {
      return;
    }
    sockaddr_in address{};
    address.sin_family = AF_INET;
    address.sin_addr.s_addr = htonl(0x7F000001u);
    address.sin_port = 0;
    if (::bind(fd, reinterpret_cast<const sockaddr*>(&address),
               sizeof(address)) != 0 ||
        ::listen(fd, 4) != 0) {
      ::close(fd);
      fd = -1;
      return;
    }
    socklen_t length = sizeof(address);
    if (::getsockname(fd, reinterpret_cast<sockaddr*>(&address), &length) != 0) {
      ::close(fd);
      fd = -1;
      return;
    }
    port = ntohs(address.sin_port);
    ronfire::runtime::set_nonblocking(fd);
  }

  ~LoopbackListener() {
    if (fd >= 0) {
      ::close(fd);
    }
  }
  LoopbackListener(const LoopbackListener&) = delete;
  LoopbackListener& operator=(const LoopbackListener&) = delete;
};

/** @return Declared Content-Length in a raw request head, or zero. */
std::size_t ContentLength(std::string_view head) {
  const std::size_t at = head.find("Content-Length: ");
  if (at == std::string_view::npos) {
    return 0;
  }
  std::size_t value = 0;
  for (std::size_t index = at + 16; index < head.size(); ++index) {
    const char character = head[index];
    if (character < '0' || character > '9') {
      break;
    }
    value = value * 10 + static_cast<std::size_t>(character - '0');
  }
  return value;
}

/**
 * @brief Accepts one connection, records the request, and writes a response.
 * @param listener Borrowed loopback listener.
 * @param response Raw HTTP response to send.
 * @param seen Receives the complete request bytes.
 * @return A task that ends after one exchange or an early failure.
 */
Task<void> ServeOne(int listener, std::string response,
                    std::shared_ptr<std::string> seen) {
  auto accepted = co_await ronfire::accept_once(listener, std::nullopt);
  if (!accepted.has_value()) {
    co_return;
  }
  const int fd = accepted.value();
  const auto deadline = Clock::now() + std::chrono::seconds(2);
  std::string request;
  char buffer[4096];
  while (request.find("\r\n\r\n") == std::string::npos) {
    auto got = co_await ronfire::runtime::read_once(fd, buffer, sizeof(buffer),
                                                   deadline);
    if (!got.has_value() || got.value() == 0) {
      break;
    }
    request.append(buffer, static_cast<std::size_t>(got.value()));
  }
  const std::size_t head_end = request.find("\r\n\r\n");
  if (head_end != std::string::npos) {
    const std::size_t wanted =
        head_end + 4 + ContentLength(std::string_view(request).substr(0, head_end));
    while (request.size() < wanted) {
      auto got = co_await ronfire::runtime::read_once(fd, buffer, sizeof(buffer),
                                                     deadline);
      if (!got.has_value() || got.value() == 0) {
        break;
      }
      request.append(buffer, static_cast<std::size_t>(got.value()));
    }
  }
  *seen = request;
  co_await ronfire::runtime::write_all(fd, response.data(), response.size(),
                                      deadline);
  ::close(fd);
}

}  // namespace

TEST(AcmeUpstreamTransport, RejectsPlaintextByDefault) {
  UpstreamHttpTransport transport;
  HttpRequest request;
  request.method = "GET";
  request.url = "http://127.0.0.1:1/acme/resource";
  request.max_response_bytes = 16;
  request.deadline = Clock::now() + std::chrono::seconds(1);
  auto result = block_on(transport.send(std::move(request)));
  ASSERT_FALSE(result.has_value());
  EXPECT_EQ(result.error().kind, TransportError::Kind::Protocol);
}

TEST(AcmeUpstreamTransport, RejectsOversizedRequestBeforeNetworking) {
  UpstreamTransportOptions options;
  options.allow_plaintext = true;
  options.max_request_bytes = 2;
  UpstreamHttpTransport transport(options);
  HttpRequest request;
  request.method = "POST";
  request.url = "http://127.0.0.1:1/acme/resource";
  request.body = "abc";
  request.max_response_bytes = 16;
  request.deadline = Clock::now() + std::chrono::seconds(1);
  auto result = block_on(transport.send(std::move(request)));
  ASSERT_FALSE(result.has_value());
  EXPECT_EQ(result.error().kind, TransportError::Kind::TooLarge);
}

TEST(AcmeUpstreamTransport, SendsBoundedPostAndMapsResponse) {
  LoopbackListener listener;
  ASSERT_GE(listener.fd, 0);
  auto seen = std::make_shared<std::string>();
  UpstreamTransportOptions options;
  options.allow_plaintext = true;
  UpstreamHttpTransport transport(options);

  HttpRequest request;
  request.method = "POST";
  request.url = "http://127.0.0.1:" + std::to_string(listener.port) +
                "/acme/resource?x=1";
  request.headers.emplace_back("Accept", "application/pem-certificate-chain");
  request.headers.emplace_back("Content-Type", "application/jose+json");
  request.body = "abc";
  request.max_response_bytes = 64;
  request.deadline = Clock::now() + std::chrono::seconds(2);

  auto scenario = [&]() -> Task<bool> {
    ronfire::runtime::EventLoop::current()->spawn(ServeOne(
        listener.fd,
        "HTTP/1.1 200 OK\r\nContent-Length: 7\r\nX-Test: yes\r\n\r\npayload",
        seen));
    auto result = co_await transport.send(std::move(request));
    if (!result.has_value()) {
      co_return false;
    }
    const HttpResponse& response = result.value();
    co_return response.status == 200 && response.body == "payload" &&
              response.header("x-test").value_or("") == "yes";
  };
  EXPECT_TRUE(block_on(scenario()));

  ASSERT_FALSE(seen->empty());
  EXPECT_NE(seen->find("POST /acme/resource?x=1 HTTP/1.1\r\n"),
            std::string::npos);
  EXPECT_NE(seen->find("Host: 127.0.0.1:" + std::to_string(listener.port) +
                       "\r\n"),
            std::string::npos);
  EXPECT_NE(seen->find("Accept: application/pem-certificate-chain\r\n"),
            std::string::npos);
  EXPECT_NE(seen->find("Content-Type: application/jose+json\r\n"),
            std::string::npos);
  EXPECT_NE(seen->find("Content-Length: 3\r\n"), std::string::npos);
  EXPECT_NE(seen->find("\r\n\r\nabc"), std::string::npos);
}
