/** @file transport.cpp @brief Unix and TCP socket setup and vectored response output. */

#include "transport.h"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <netinet/tcp.h>

#include <poll.h>
#include <sys/socket.h>
#include <sys/uio.h>
#include <sys/un.h>
#include <unistd.h>

#include <cerrno>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <algorithm>
#include <string_view>
#include <utility>

#include "tls_io.h"

namespace ronfire {

void AsyncLogger::log(const std::string& message) const {
  std::lock_guard<std::mutex> guard(mutex_);
  const auto seconds = std::chrono::duration_cast<std::chrono::seconds>(
                           std::chrono::system_clock::now().time_since_epoch())
                           .count();
  std::fprintf(stderr, "[%lld] %s\n", static_cast<long long>(seconds),
               message.c_str());
  std::fflush(stderr);
}

std::string peer_ip_address(int fd) {
  sockaddr_storage address{};
  socklen_t length = sizeof(address);
  if (::getpeername(fd, reinterpret_cast<sockaddr*>(&address), &length) != 0) {
    return {};
  }
  char text[INET6_ADDRSTRLEN] = {};
  if (address.ss_family == AF_INET) {
    const auto* ipv4 = reinterpret_cast<const sockaddr_in*>(&address);
    if (::inet_ntop(AF_INET, &ipv4->sin_addr, text, sizeof(text)) == nullptr) {
      return {};
    }
    return text;
  }
  if (address.ss_family != AF_INET6) {
    return {};
  }
  const auto* ipv6 = reinterpret_cast<const sockaddr_in6*>(&address);
  const void* bytes = &ipv6->sin6_addr;
  int family = AF_INET6;
  // A dual-stack IPv6 listener reports IPv4 clients as mapped addresses.
  if (IN6_IS_ADDR_V4MAPPED(&ipv6->sin6_addr)) {
    bytes = &ipv6->sin6_addr.s6_addr[12];
    family = AF_INET;
  }
  if (::inet_ntop(family, bytes, text, sizeof(text)) == nullptr) {
    return {};
  }
  return text;
}

runtime::Expected<int> create_socket(const std::string& socket_path) {  ::unlink(socket_path.c_str());
  const int fd = ::socket(AF_UNIX, SOCK_STREAM, 0);
  if (fd < 0) {
    return runtime::Expected<int>::fail(runtime::IoError{errno, false});
  }
  sockaddr_un address{};
  address.sun_family = AF_UNIX;
  const std::size_t needed = socket_path.size() + 1;
  if (needed > sizeof(address.sun_path)) {
    ::close(fd);
    return runtime::Expected<int>::fail(runtime::IoError{ENAMETOOLONG, false});
  }
  socket_path.copy(address.sun_path, socket_path.size());
  address.sun_path[socket_path.size()] = '\0';
  if (::bind(fd, reinterpret_cast<const sockaddr*>(&address),
             sizeof(address)) != 0) {
    const int error = errno;
    ::close(fd);
    return runtime::Expected<int>::fail(runtime::IoError{error, false});
  }
  if (::listen(fd, SOMAXCONN) != 0) {
    const int error = errno;
    ::close(fd);
    return runtime::Expected<int>::fail(runtime::IoError{error, false});
  }
  runtime::set_nonblocking(fd);
  return runtime::Expected<int>::ok(fd);
}

namespace {

/**
 * @brief Creates, binds, and listens on one wildcard TCP address family.
 * @param family Address family, @c AF_INET6 or @c AF_INET.
 * @param port TCP port to bind.
 * @param[out] error Last system error on failure.
 * @return A configured listener descriptor, or -1 on failure.
 */
int BindTcpWildcard(int family, int port, int& error) {
  const int fd = ::socket(family, SOCK_STREAM, 0);
  if (fd < 0) {
    error = errno;
    return -1;
  }
  int one = 1;
  ::setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
  if (family == AF_INET6) {
    // Accept IPv4-mapped clients where the platform supports dual stacking.
    int zero = 0;
    ::setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &zero, sizeof(zero));
  }
  sockaddr_storage storage{};
  socklen_t length = 0;
  if (family == AF_INET6) {
    auto& address = reinterpret_cast<sockaddr_in6&>(storage);
    address.sin6_family = AF_INET6;
    address.sin6_addr = in6addr_any;
    address.sin6_port = htons(static_cast<std::uint16_t>(port));
    length = sizeof(address);
  } else {
    auto& address = reinterpret_cast<sockaddr_in&>(storage);
    address.sin_family = AF_INET;
    address.sin_addr.s_addr = htonl(INADDR_ANY);
    address.sin_port = htons(static_cast<std::uint16_t>(port));
    length = sizeof(address);
  }
  if (::bind(fd, reinterpret_cast<const sockaddr*>(&storage), length) != 0) {
    error = errno;
    ::close(fd);
    return -1;
  }
  if (::listen(fd, SOMAXCONN) != 0) {
    error = errno;
    ::close(fd);
    return -1;
  }
  runtime::set_nonblocking(fd);
  return fd;
}

}  // namespace

runtime::Expected<int> create_tcp_socket(int port) {
  int error = EAFNOSUPPORT;
  const int dual_stack = BindTcpWildcard(AF_INET6, port, error);
  if (dual_stack >= 0) {
    return runtime::Expected<int>::ok(dual_stack);
  }
  const int ipv4 = BindTcpWildcard(AF_INET, port, error);
  if (ipv4 >= 0) {
    return runtime::Expected<int>::ok(ipv4);
  }
  return runtime::Expected<int>::fail(runtime::IoError{error, false});
}

runtime::Task<runtime::Expected<int>> accept_once(
    int listener_fd, std::optional<runtime::TimePoint> deadline) {
  using Result = runtime::Expected<int>;
  for (;;) {
    const int fd = ::accept(listener_fd, nullptr, nullptr);
    if (fd >= 0) {
      runtime::set_nonblocking(fd);
      int one = 1;
      // Ignored on Unix-domain listeners, where IPPROTO_TCP does not apply.
      ::setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
      co_return Result::ok(fd);
    }
    const int error = errno;
    if (error == EINTR) {
      continue;
    }
    if (error == EAGAIN || error == EWOULDBLOCK) {
      const bool timed_out =
          co_await runtime::ReadyAwaitable{listener_fd, POLLIN, deadline};
      if (timed_out) {
        co_return Result::fail(runtime::IoError{0, true});
      }
      continue;
    }
    co_return Result::fail(runtime::IoError{error, false});
  }
}

namespace {

/// Maximum segments per writev call.
constexpr std::size_t kMaxWriteVectors = 4;

/**
 * @brief Writes segments with vectored I/O, retrying partial writes.
 *
 * Segment bytes must stay valid across suspension points. Backpressure waits
 * for writable readiness without a deadline.
 *
 * @param fd Borrowed non-blocking descriptor.
 * @param segments Segment views to write in order.
 * @param count Number of segments.
 * @return A task yielding true once all bytes are written, or an I/O error.
 */
runtime::Task<runtime::Expected<bool>> WritePlainVectors(
    int fd, const std::string_view* segments, std::size_t count) {
  using Result = runtime::Expected<bool>;
  std::size_t index = 0;
  std::size_t offset = 0;
  for (;;) {
    while (index < count && offset == segments[index].size()) {
      ++index;
      offset = 0;
    }
    if (index == count) {
      co_return Result::ok(true);
    }
    struct iovec parts[kMaxWriteVectors];
    std::size_t part_count = 0;
    for (std::size_t k = index;
         k < count && part_count < kMaxWriteVectors; ++k) {
      const std::size_t begin = (k == index) ? offset : 0;
      const std::size_t length = segments[k].size() - begin;
      if (length == 0) {
        continue;
      }
      parts[part_count].iov_base =
          const_cast<char*>(segments[k].data() + begin);
      parts[part_count].iov_len = length;
      ++part_count;
    }
    const ssize_t sent =
        ::writev(fd, parts, static_cast<int>(part_count));
    if (sent > 0) {
      std::size_t left = static_cast<std::size_t>(sent);
      while (left > 0 && index < count) {
        const std::size_t remaining = segments[index].size() - offset;
        if (remaining == 0) {
          ++index;
          offset = 0;
        } else if (left < remaining) {
          offset += left;
          left = 0;
        } else {
          left -= remaining;
          ++index;
          offset = 0;
        }
      }
      continue;
    }
    if (sent == 0) {
      co_return Result::fail(runtime::IoError{EIO, false});
    }
    const int error = errno;
    if (error == EINTR) {
      continue;
    }
    if (error == EAGAIN || error == EWOULDBLOCK) {
      const bool timed_out =
          co_await runtime::ReadyAwaitable{fd, POLLOUT, std::nullopt};
      if (timed_out) {
        co_return Result::fail(runtime::IoError{0, true});
      }
      continue;
    }
    co_return Result::fail(runtime::IoError{error, false});
  }
}

/**
 * @brief Writes segments over plain TCP/Unix or an established TLS session.
 *
 * Plain transports use a single vectored write per attempt. TLS concatenates
 * non-empty segments because OpenSSL has no scatter/gather write, while a
 * single live segment is passed through without copying.
 *
 * @param fd Borrowed non-blocking descriptor.
 * @param ssl Established session, or @c nullptr for plain transport.
 * @param segments Segment views to write in order.
 * @param count Number of segments.
 * @return A task yielding true on success or an I/O error.
 */
runtime::Task<runtime::Expected<bool>> WriteVectors(
    int fd, struct ssl_st* ssl, const std::string_view* segments,
    std::size_t count) {
  if (ssl == nullptr) {
    co_return co_await WritePlainVectors(fd, segments, count);
  }
  std::size_t total = 0;
  const std::string_view* single = nullptr;
  std::size_t live = 0;
  for (std::size_t i = 0; i < count; ++i) {
    if (segments[i].empty()) {
      continue;
    }
    total += segments[i].size();
    single = &segments[i];
    ++live;
  }
  if (live == 0) {
    co_return runtime::Expected<bool>::ok(true);
  }
  if (live == 1) {
    co_return co_await tls_write_all(ssl, fd, single->data(), single->size(),
                                     std::nullopt);
  }
  std::string wire;
  wire.reserve(total);
  for (std::size_t i = 0; i < count; ++i) {
    if (!segments[i].empty()) {
      wire.append(segments[i].data(), segments[i].size());
    }
  }
  co_return co_await tls_write_all(ssl, fd, wire.data(), wire.size(),
                                   std::nullopt);
}

/**
 * @brief Formats a chunk size line into caller-owned storage.
 * @param value Nonzero chunk size.
 * @param[out] buffer Storage for up to 16 hex digits plus CRLF.
 * @return Lowercase hexadecimal size followed by CRLF.
 */
std::string_view ChunkSizeLine(std::size_t value, char (&buffer)[18]) {
  constexpr char kHex[] = "0123456789abcdef";
  std::size_t digit_count = 0;
  do {
    buffer[digit_count++] = kHex[value & 0xf];
    value >>= 4;
  } while (value > 0);
  std::reverse(buffer, buffer + digit_count);
  buffer[digit_count++] = '\r';
  buffer[digit_count++] = '\n';
  return std::string_view(buffer, digit_count);
}

/**
 * @brief Streams status, headers, then bounded body chunks.
 *
 * Headers are written before the first producer pull, so a long-lived SSE
 * response reaches the client immediately. Backpressure comes from awaiting
 * each socket write before pulling the next upstream chunk. A failed write or
 * producer error cancels the producer and closes the connection.
 *
 * @param fd Borrowed descriptor.
 * @param ssl TLS session, or @c nullptr.
 * @param response Response with a non-null streaming producer.
 * @param logger Optional failure logger.
 * @return A task yielding true only after the framed stream completes.
 */
runtime::Task<runtime::Expected<bool>> SendStream(
    int fd, struct ssl_st* ssl, const HttpResponse& response,
    const AsyncLogger* logger) {
  using Result = runtime::Expected<bool>;
  const auto report = [logger](const std::string& message) {
    if (logger != nullptr) {
      logger->log(message);
    } else {
      std::fprintf(stderr, "%s\n", message.c_str());
    }
  };
  if (response.stream == nullptr ||
      response.stream_framing == HttpResponse::StreamFraming::None) {
    report("Streaming response has no body producer or framing");
    co_return Result::fail(runtime::IoError{EINVAL, false});
  }

  const std::string_view head[2] = {response.status, response.headers};
  auto sent = co_await WriteVectors(fd, ssl, head, 2);
  if (!sent.has_value()) {
    response.stream->cancel();
    report("Failed to write streaming response headers");
    co_return Result::fail(sent.error());
  }

  bool sent_chunked_terminator = false;
  std::uint64_t body_bytes = 0;
  for (;;) {
    auto chunk = co_await response.stream->next();
    if (!chunk.has_value()) {
      response.stream->cancel();
      report("Streaming response failed: " + chunk.error());
      co_return Result::fail(runtime::IoError{EIO, false});
    }
    HttpResponse::StreamChunk& piece = chunk.value();
    if (response.stream_framing ==
            HttpResponse::StreamFraming::ContentLength &&
        body_bytes + piece.data.size() > response.stream_content_length) {
      response.stream->cancel();
      report("Streaming response exceeded Content-Length");
      co_return Result::fail(runtime::IoError{EIO, false});
    }

    if (!piece.data.empty()) {
      const std::string_view bytes(
          reinterpret_cast<const char*>(piece.data.data()), piece.data.size());
      if (response.stream_framing ==
          HttpResponse::StreamFraming::Chunked) {
        char size_line[18];
        const std::string_view size =
            ChunkSizeLine(piece.data.size(), size_line);
        const bool final_chunk = piece.end;
        const std::string_view tail =
            final_chunk ? std::string_view("\r\n0\r\n\r\n", 7)
                        : std::string_view("\r\n", 2);
        const std::string_view segments[3] = {size, bytes, tail};
        auto result = co_await WriteVectors(fd, ssl, segments, 3);
        if (!result.has_value()) {
          response.stream->cancel();
          report("Failed to write streaming response body");
          co_return Result::fail(result.error());
        }
        sent_chunked_terminator = final_chunk;
      } else {
        const std::string_view segments[1] = {bytes};
        auto result = co_await WriteVectors(fd, ssl, segments, 1);
        if (!result.has_value()) {
          response.stream->cancel();
          report("Failed to write streaming response body");
          co_return Result::fail(result.error());
        }
      }
      body_bytes += piece.data.size();
    }
    if (piece.end) {
      break;
    }
  }

  if (response.stream_framing == HttpResponse::StreamFraming::ContentLength &&
      body_bytes != response.stream_content_length) {
    report("Streaming response ended before Content-Length");
    co_return Result::fail(runtime::IoError{EIO, false});
  }
  if (response.stream_framing == HttpResponse::StreamFraming::Chunked &&
      !sent_chunked_terminator) {
    const std::string_view segments[1] = {"0\r\n\r\n"};
    auto wrote = co_await WriteVectors(fd, ssl, segments, 1);
    if (!wrote.has_value()) {
      report("Failed to finish chunked streaming response");
      co_return Result::fail(wrote.error());
    }
  }
  co_return Result::ok(true);
}

/**
 * @brief Sends response segments over plain TCP/Unix or an established TLS session.
 * @param fd Borrowed non-blocking client descriptor.
 * @param ssl Established session, or @c nullptr for plain transport.
 * @param response Response segments to send.
 * @param logger Optional failure logger.
 * @return A task yielding true on success or an I/O error.
 */
runtime::Task<runtime::Expected<bool>> SendResponse(
    int fd, struct ssl_st* ssl, const HttpResponse& response,
    const AsyncLogger* logger) {
  using Result = runtime::Expected<bool>;
  const auto report = [logger](const std::string& message) {
    if (logger != nullptr) {
      logger->log(message);
    } else {
      std::fprintf(stderr, "%s\n", message.c_str());
    }
  };
  const char* body_data =
      response.body.empty()
          ? ""
          : reinterpret_cast<const char*>(response.body.data());
  const std::string_view body(body_data, response.body.size());
  const std::string_view segments[3] = {response.status, response.headers,
                                        body};
  auto sent = co_await WriteVectors(fd, ssl, segments, 3);
  if (!sent.has_value()) {
    const int error = sent.error().err;
    if (ssl != nullptr) {
      report(std::string("Failed to write TLS response: ") +
             (error != 0 ? std::strerror(error) : "connection closed"));
    } else if (!sent.error().timed_out) {
      report(std::string("Failed to write response: ") + std::strerror(error));
    }
    co_return Result::fail(sent.error());
  }
  co_return Result::ok(true);
}

}  // namespace

runtime::Task<runtime::Expected<bool>> send_response(
    int fd, const HttpResponse& response, const AsyncLogger* logger) {
  if (response.stream != nullptr) {
    co_return co_await SendStream(fd, nullptr, response, logger);
  }
  co_return co_await SendResponse(fd, nullptr, response, logger);
}

runtime::Task<runtime::Expected<bool>> send_response(
    int fd, struct ssl_st* ssl, const HttpResponse& response,
    const AsyncLogger* logger) {
  if (response.stream != nullptr) {
    co_return co_await SendStream(fd, ssl, response, logger);
  }
  co_return co_await SendResponse(fd, ssl, response, logger);
}

}  // namespace ronfire
