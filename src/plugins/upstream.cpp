/** @file plugins/upstream.cpp @brief Fixed-origin HTTP/1.1 client transport. */

#include "plugins/upstream.h"

#include <arpa/inet.h>
#include <netdb.h>
#include <netinet/in.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

#include <algorithm>
#include <cerrno>
#include <cstring>
#include <deque>
#include <limits>
#include <memory>
#include <string_view>
#include <unordered_map>
#include <utility>

#include "runtime/io.h"

namespace ronfire::upstream {
namespace {

/** @brief Maximum upstream status-line and header bytes. */
constexpr std::size_t kMaxResponseHeaderBytes = 64 * 1024;

/**
 * @param c Character to fold.
 * @return The ASCII lowercase equivalent, or the original byte.
 */
char ToLowerAscii(char c) {
  return static_cast<char>((c >= 'A' && c <= 'Z') ? c + ('a' - 'A') : c);
}

/**
 * @param s Input text.
 * @return A copy with ASCII uppercase letters folded to lowercase.
 */
std::string ToLower(std::string s) {
  for (char& c : s) {
    c = ToLowerAscii(c);
  }
  return s;
}

/**
 * @param a First string.
 * @param b Second string.
 * @return Whether both strings match with ASCII case folded.
 */
bool EqIgnoreCase(const std::string& a, const std::string& b) {
  if (a.size() != b.size()) {
    return false;
  }
  for (std::size_t i = 0; i < a.size(); ++i) {
    if (ToLowerAscii(a[i]) != ToLowerAscii(b[i])) {
      return false;
    }
  }
  return true;
}

/**
 * @param s Text to trim.
 * @return @p s without leading or trailing space, tab, or carriage return.
 */
std::string Trim(std::string s) {
  std::size_t start = 0;
  while (start < s.size() &&
         (s[start] == ' ' || s[start] == '\t' || s[start] == '\r')) {
    ++start;
  }
  std::size_t end = s.size();
  while (end > start &&
         (s[end - 1] == ' ' || s[end - 1] == '\t' || s[end - 1] == '\r')) {
    --end;
  }
  return s.substr(start, end - start);
}

/**
 * @param value Candidate header name.
 * @return Whether the value is a nonempty HTTP token.
 */
bool IsHeaderToken(const std::string& value) {
  if (value.empty()) {
    return false;
  }
  static constexpr std::string_view kSpecials = "!#$%&'*+-.^_`|~";
  for (char c : value) {
    const bool alnum = (c >= '0' && c <= '9') || (c >= 'A' && c <= 'Z') ||
                       (c >= 'a' && c <= 'z');
    if (!alnum && kSpecials.find(c) == std::string_view::npos) {
      return false;
    }
  }
  return true;
}

/**
 * @param digits Nonempty unsigned decimal text.
 * @param[out] out Parsed value, unchanged on failure.
 * @return Whether the digits fit in 64 bits.
 */
bool ParseU64(const std::string& digits, std::uint64_t& out) {
  if (digits.empty()) {
    return false;
  }
  std::uint64_t value = 0;
  for (char c : digits) {
    if (c < '0' || c > '9') {
      return false;
    }
    const std::uint64_t digit = static_cast<std::uint64_t>(c - '0');
    if (value > (std::numeric_limits<std::uint64_t>::max() - digit) / 10) {
      return false;
    }
    value = value * 10 + digit;
  }
  out = value;
  return true;
}

/**
 * @param kind Failure category.
 * @param detail Diagnostic text.
 * @return An error carrying both fields.
 */
Error MakeError(Error::Kind kind, std::string detail) {
  Error error;
  error.kind = kind;
  error.detail = std::move(detail);
  return error;
}

/**
 * @brief Owns the OpenSSL session, its context, and the adopted TCP descriptor.
 */
struct TlsChannel {
  int fd = -1;            ///< Adopted descriptor, or -1 before adoption.
  SSL_CTX* ctx = nullptr; ///< OpenSSL client configuration.
  SSL* ssl = nullptr;     ///< TLS state for this connection.

  /** @brief Shut down the TLS session and release both OpenSSL handles. */
  ~TlsChannel() {
    if (ssl != nullptr) {
      SSL_shutdown(ssl);
      SSL_free(ssl);
    }
    if (ctx != nullptr) {
      SSL_CTX_free(ctx);
    }
    if (fd >= 0) {
      ::close(fd);
    }
  }
  TlsChannel() = default;
  TlsChannel(const TlsChannel&) = delete;
  TlsChannel& operator=(const TlsChannel&) = delete;
  /** @param other Channel transferring its session and context. */
  TlsChannel(TlsChannel&& other) noexcept
      : fd(std::exchange(other.fd, -1)),
        ctx(std::exchange(other.ctx, nullptr)),
        ssl(std::exchange(other.ssl, nullptr)) {}
};

/**
 * @brief Connects to one resolved upstream address.
 * @param url Fixed origin.
 * @param deadline Absolute readiness deadline.
 * @return A task yielding an owned descriptor or a connection error.
 */
runtime::Task<runtime::Expected<int, Error>> Connect(
    const Url& url, runtime::TimePoint deadline) {
  using Result = runtime::Expected<int, Error>;
  addrinfo hints{};
  hints.ai_family = AF_UNSPEC;
  hints.ai_socktype = SOCK_STREAM;
  addrinfo* list = nullptr;
  const std::string port =
      url.port.empty() ? (url.scheme == "https" ? "443" : "80") : url.port;
  if (::getaddrinfo(url.host.c_str(), port.c_str(), &hints, &list) != 0) {
    co_return Result::fail(MakeError(
        Error::Kind::Connect, "cannot resolve upstream host: " + url.host));
  }
  int last_error = ECONNREFUSED;
  for (const addrinfo* item = list; item != nullptr; item = item->ai_next) {
    const int fd =
        ::socket(item->ai_family, item->ai_socktype, item->ai_protocol);
    if (fd < 0) {
      last_error = errno;
      continue;
    }
    runtime::set_nonblocking(fd);
    if (::connect(fd, item->ai_addr, item->ai_addrlen) == 0) {
      ::freeaddrinfo(list);
      co_return Result::ok(fd);
    }
    if (errno != EINPROGRESS) {
      last_error = errno;
      ::close(fd);
      continue;
    }
    const bool timed_out =
        co_await runtime::ReadyAwaitable{fd, POLLOUT, deadline};
    if (timed_out) {
      ::close(fd);
      ::freeaddrinfo(list);
      co_return Result::fail(
          MakeError(Error::Kind::Timeout, "upstream connect timed out"));
    }
    int sock_error = 0;
    socklen_t length = sizeof(sock_error);
    if (::getsockopt(fd, SOL_SOCKET, SO_ERROR, &sock_error, &length) == 0 &&
        sock_error == 0) {
      ::freeaddrinfo(list);
      co_return Result::ok(fd);
    }
    if (sock_error != 0) {
      last_error = sock_error;
    }
    ::close(fd);
  }
  ::freeaddrinfo(list);
  co_return Result::fail(
      MakeError(Error::Kind::Connect,
                std::string("connect failed: ") + std::strerror(last_error)));
}

/**
 * @brief Opens TLS and verifies both the chain and the peer hostname.
 * @param fd Connected descriptor. Ownership transfers on success.
 * @param url Fixed origin whose host is used for SNI and verification.
 * @param deadline Absolute readiness deadline.
 * @return A task yielding an owning channel or a TLS error.
 */
runtime::Task<runtime::Expected<std::shared_ptr<TlsChannel>, Error>>
OpenTlsChannel(int fd, const Url& url, runtime::TimePoint deadline) {
  using Result = runtime::Expected<std::shared_ptr<TlsChannel>, Error>;
  auto channel = std::make_shared<TlsChannel>();
  channel->ctx = SSL_CTX_new(TLS_client_method());
  if (channel->ctx == nullptr) {
    co_return Result::fail(
        MakeError(Error::Kind::Tls, "TLS context setup failed"));
  }
  SSL_CTX_set_verify(channel->ctx, SSL_VERIFY_PEER, nullptr);
  SSL_CTX_set_min_proto_version(channel->ctx, TLS1_2_VERSION);
  if (SSL_CTX_set_default_verify_paths(channel->ctx) != 1) {
    co_return Result::fail(
        MakeError(Error::Kind::Tls, "TLS trust store setup failed"));
  }
  channel->ssl = SSL_new(channel->ctx);
  if (channel->ssl == nullptr) {
    co_return Result::fail(
        MakeError(Error::Kind::Tls, "TLS session setup failed"));
  }
  SSL_set_fd(channel->ssl, fd);
  X509_VERIFY_PARAM* const verification = SSL_get0_param(channel->ssl);
  X509_VERIFY_PARAM_set_hostflags(verification,
                                  X509_CHECK_FLAG_NO_PARTIAL_WILDCARDS);
  in_addr ipv4{};
  in6_addr ipv6{};
  const bool is_ip = ::inet_pton(AF_INET, url.host.c_str(), &ipv4) == 1 ||
                     ::inet_pton(AF_INET6, url.host.c_str(), &ipv6) == 1;
  if (is_ip) {
    if (X509_VERIFY_PARAM_set1_ip_asc(verification, url.host.c_str()) != 1) {
      co_return Result::fail(
          MakeError(Error::Kind::Tls, "TLS host verification setup failed"));
    }
  } else {
    if (SSL_set_tlsext_host_name(channel->ssl, url.host.c_str()) != 1 ||
        X509_VERIFY_PARAM_set1_host(verification, url.host.c_str(),
                                   url.host.size()) != 1) {
      co_return Result::fail(
          MakeError(Error::Kind::Tls, "TLS host verification setup failed"));
    }
  }
  for (;;) {
    const int rc = SSL_connect(channel->ssl);
    if (rc == 1) {
      break;
    }
    const int error = SSL_get_error(channel->ssl, rc);
    if (error == SSL_ERROR_WANT_READ || error == SSL_ERROR_WANT_WRITE) {
      const bool timed_out = co_await runtime::ReadyAwaitable{
          fd,
          static_cast<short>(error == SSL_ERROR_WANT_READ ? POLLIN : POLLOUT),
          deadline};
      if (timed_out) {
        co_return Result::fail(
            MakeError(Error::Kind::Timeout, "TLS handshake timed out"));
      }
      continue;
    }
    co_return Result::fail(
        MakeError(Error::Kind::Tls, "TLS handshake failed"));
  }
  if (SSL_get_verify_result(channel->ssl) != X509_V_OK) {
    co_return Result::fail(MakeError(
        Error::Kind::Tls, "TLS certificate verification failed"));
  }
  channel->fd = fd;
  co_return Result::ok(channel);
}

/** @brief Outcome of one complete request write, including partial progress. */
struct WriteOutcome {
  std::size_t written = 0; ///< Bytes accepted before success or failure.
  std::optional<Error> error; ///< Failure, or empty on success.
  /** @return Whether every byte was written. */
  bool ok() const noexcept { return !error.has_value(); }
};

/**
 * @brief Writes all request bytes over plain TCP or TLS.
 * @param fd Borrowed descriptor.
 * @param channel TLS channel, or @c nullptr for plain transport.
 * @param bytes Bytes to write.
 * @param deadline Absolute readiness deadline.
 * @return A task yielding the byte count on success or a partial count and an
 *         I/O or timeout error on failure.
 */
runtime::Task<WriteOutcome> WriteAll(
    int fd, const std::shared_ptr<TlsChannel>& channel, const std::string& bytes,
    runtime::TimePoint deadline) {
  WriteOutcome outcome;
  if (!channel) {
    while (outcome.written < bytes.size()) {
      const ssize_t n =
          ::write(fd, bytes.data() + outcome.written,
                  bytes.size() - outcome.written);
      if (n > 0) {
        outcome.written += static_cast<std::size_t>(n);
        continue;
      }
      if (n == 0) {
        outcome.error =
            MakeError(Error::Kind::Io, "upstream write failed: " +
                                           std::string(std::strerror(EIO)));
        co_return outcome;
      }
      const int error = errno;
      if (error == EINTR) {
        continue;
      }
      if (error == EAGAIN || error == EWOULDBLOCK) {
        const bool timed_out = co_await runtime::ReadyAwaitable{
            fd, POLLOUT, deadline};
        if (timed_out) {
          outcome.error =
              MakeError(Error::Kind::Timeout, "upstream write timed out");
          co_return outcome;
        }
        continue;
      }
      outcome.error = MakeError(
          Error::Kind::Io,
          std::string("upstream write failed: ") + std::strerror(error));
      co_return outcome;
    }
    co_return outcome;
  }
  while (outcome.written < bytes.size()) {
    const int rc =
        SSL_write(channel->ssl, bytes.data() + outcome.written,
                  static_cast<int>(bytes.size() - outcome.written));
    if (rc > 0) {
      outcome.written += static_cast<std::size_t>(rc);
      continue;
    }
    const int error = SSL_get_error(channel->ssl, rc);
    if (error == SSL_ERROR_WANT_READ || error == SSL_ERROR_WANT_WRITE) {
      const bool timed_out = co_await runtime::ReadyAwaitable{
          fd,
          static_cast<short>(error == SSL_ERROR_WANT_READ ? POLLIN : POLLOUT),
          deadline};
      if (timed_out) {
        outcome.error =
            MakeError(Error::Kind::Timeout, "upstream write timed out");
        co_return outcome;
      }
      continue;
    }
    outcome.error = MakeError(Error::Kind::Io, "TLS write failed");
    co_return outcome;
  }
  co_return outcome;
}

/**
 * @brief Buffers upstream bytes across reads, over plain TCP or TLS.
 */
struct Reader {
  int fd;                          ///< Borrowed descriptor.
  runtime::TimePoint deadline;     ///< Absolute deadline for waits.
  std::string buffer;              ///< Bytes read, including a consumed prefix.
  std::shared_ptr<TlsChannel> tls; ///< TLS session, or empty for plain transport.
  int cancel_fd = -1;              ///< Optional cancellation-notification descriptor.
  std::size_t offset = 0;          ///< First unconsumed byte in @ref buffer.

  /** @return Bytes read but not yet consumed. */
  std::size_t pending() const noexcept { return buffer.size() - offset; }

  /** @return Whether no unread bytes remain buffered. */
  bool empty() const noexcept { return offset == buffer.size(); }

  /** @return A view of the unread bytes; valid until the next mutation. */
  std::string_view peek() const noexcept {
    return std::string_view(buffer.data() + offset, pending());
  }

  /**
   * @brief Advances past @p count buffered bytes and compacts opportunistically.
   * @param count Number of unread bytes to consume.
   */
  void consume(std::size_t count) {
    offset += count;
    if (offset == buffer.size()) {
      buffer.clear();
      offset = 0;
      return;
    }
    if (offset >= 4096 && offset * 2 >= buffer.size()) {
      buffer.erase(0, offset);
      offset = 0;
    }
  }

  /**
   * @brief Moves up to @p count unread bytes into @p out.
   * @param[in,out] out Destination appended to.
   * @param count Number of unread bytes to move.
   */
  void take_into(std::vector<std::uint8_t>& out, std::size_t count) {
    const std::string_view data = peek();
    out.insert(out.end(), data.begin(),
               data.begin() + static_cast<std::ptrdiff_t>(count));
    consume(count);
  }

  /**
   * @brief Waits for descriptor readiness or cancellation.
   * @param events Poll events for the upstream descriptor.
   * @return A task yielding @c true for upstream readiness, or a timeout or
   *         cancellation error.
   */
  runtime::Task<runtime::Expected<bool, Error>> wait_ready(short events) {
    using Result = runtime::Expected<bool, Error>;
    if (cancel_fd < 0) {
      const bool timed_out =
          co_await runtime::ReadyAwaitable{fd, events, deadline};
      if (timed_out) {
        co_return Result::fail(
            MakeError(Error::Kind::Timeout, "upstream read timed out"));
      }
      co_return Result::ok(true);
    }
    runtime::ReadyAnyAwaitable wait;
    wait.watches = {{fd, events}, {cancel_fd, POLLIN}};
    wait.deadline = deadline;
    co_await wait;
    if (wait.state->timed_out) {
      co_return Result::fail(
          MakeError(Error::Kind::Timeout, "upstream read timed out"));
    }
    if (wait.state->ready_fd == cancel_fd) {
      co_return Result::fail(
          MakeError(Error::Kind::Cancelled, "response stream cancelled"));
    }
    co_return Result::ok(true);
  }

  /**
   * @brief Appends the next available bytes.
   * @return A task yielding @c true for bytes, @c false for EOF, or an error.
   */
  runtime::Task<runtime::Expected<bool, Error>> fill() {
    using Result = runtime::Expected<bool, Error>;
    char chunk[8192];
    if (tls != nullptr) {
      for (;;) {
        const int rc = SSL_read(tls->ssl, chunk, sizeof(chunk));
        if (rc > 0) {
          buffer.append(chunk, static_cast<std::size_t>(rc));
          co_return Result::ok(true);
        }
        const int error = SSL_get_error(tls->ssl, rc);
        if (error == SSL_ERROR_WANT_READ || error == SSL_ERROR_WANT_WRITE) {
          auto ready = co_await wait_ready(
              static_cast<short>(error == SSL_ERROR_WANT_READ ? POLLIN
                                                              : POLLOUT));
          if (!ready.has_value()) {
            co_return Result::fail(ready.error());
          }
          continue;
        }
        if (error == SSL_ERROR_ZERO_RETURN) {
          co_return Result::ok(false);
        }
        if (error == SSL_ERROR_SYSCALL) {
          co_return Result::ok(false);
        }
        co_return Result::fail(
            MakeError(Error::Kind::Io, "TLS read failed"));
      }
    }
    if (cancel_fd >= 0) {
      for (;;) {
        const ssize_t n = ::read(fd, chunk, sizeof(chunk));
        if (n > 0) {
          buffer.append(chunk, static_cast<std::size_t>(n));
          co_return Result::ok(true);
        }
        if (n == 0) {
          co_return Result::ok(false);
        }
        const int error = errno;
        if (error == EINTR) {
          continue;
        }
        if (error == EAGAIN || error == EWOULDBLOCK) {
          auto ready = co_await wait_ready(POLLIN);
          if (!ready.has_value()) {
            co_return Result::fail(ready.error());
          }
          continue;
        }
        co_return Result::fail(MakeError(
            Error::Kind::Io,
            std::string("upstream read failed: ") + std::strerror(error)));
      }
    }
    auto got =
        co_await runtime::read_once(fd, chunk, sizeof(chunk), deadline);
    if (!got.has_value()) {
      if (got.error().timed_out) {
        co_return Result::fail(
            MakeError(Error::Kind::Timeout, "upstream read timed out"));
      }
      co_return Result::fail(MakeError(
          Error::Kind::Io,
          std::string("upstream read failed: ") +
              std::strerror(got.error().err)));
    }
    if (got.value() == 0) {
      co_return Result::ok(false);
    }
    buffer.append(chunk, static_cast<std::size_t>(got.value()));
    co_return Result::ok(true);
  }

  /**
   * @brief Consumes bytes until CRLFCRLF without consuming the delimiter.
   * @return A task yielding the header-block length, or an error.
   */
  runtime::Task<runtime::Expected<std::size_t, Error>> find_headers() {
    using Result = runtime::Expected<std::size_t, Error>;
    for (;;) {
      const std::size_t pos = peek().find("\r\n\r\n");
      if (pos != std::string_view::npos) {
        co_return Result::ok(pos);
      }
      if (pending() > kMaxResponseHeaderBytes) {
        co_return Result::fail(
            MakeError(Error::Kind::Protocol, "upstream response headers too large"));
      }
      auto more = co_await fill();
      if (!more.has_value()) {
        co_return Result::fail(more.error());
      }
      if (!more.value()) {
        co_return Result::fail(MakeError(
            Error::Kind::Protocol,
            "connection closed before upstream response headers completed"));
      }
    }
  }

  /**
   * @brief Consumes exactly @p count bytes into @p out.
   * @param count Bytes to read.
   * @param[out] out Destination appended to.
   * @param max_bytes Maximum size for @p out, checked incrementally.
   * @return A task yielding success or a framing or I/O error.
   */
  runtime::Task<runtime::Expected<bool, Error>> read_exact(
      std::uint64_t count, std::vector<std::uint8_t>& out,
      std::size_t max_bytes) {
    using Result = runtime::Expected<bool, Error>;
    while (count > 0) {
      if (empty()) {
        auto more = co_await fill();
        if (!more.has_value()) {
          co_return Result::fail(more.error());
        }
        if (!more.value()) {
          co_return Result::fail(MakeError(
              Error::Kind::Protocol,
              "connection closed before upstream response body completed"));
        }
        continue;
      }
      const std::uint64_t take =
          std::min<std::uint64_t>(count, pending());
      if (out.size() + take > max_bytes) {
        co_return Result::fail(
            MakeError(Error::Kind::TooLarge, "upstream response exceeded limit"));
      }
      take_into(out, static_cast<std::size_t>(take));
      count -= take;
    }
    co_return Result::ok(true);
  }

  /**
   * @brief Consumes one CRLF delimiter, waiting for more bytes if needed.
   * @return A task yielding success or a framing error.
   */
  runtime::Task<runtime::Expected<bool, Error>> read_crlf() {
    using Result = runtime::Expected<bool, Error>;
    while (pending() < 2) {
      auto more = co_await fill();
      if (!more.has_value()) {
        co_return Result::fail(more.error());
      }
      if (!more.value()) {
        co_return Result::fail(MakeError(
            Error::Kind::Protocol,
            "connection closed before upstream chunk delimiter"));
      }
    }
    const std::string_view data = peek();
    if (data[0] != '\r' || data[1] != '\n') {
      co_return Result::fail(
          MakeError(Error::Kind::Protocol, "malformed upstream chunk delimiter"));
    }
    consume(2);
    co_return Result::ok(true);
  }

  /**
   * @brief Consumes bytes until EOF, enforcing a maximum size.
   * @param[out] out Destination appended to.
   * @param max_bytes Maximum response size.
   * @return A task yielding success or a read or size error.
   */
  runtime::Task<runtime::Expected<bool, Error>> read_to_eof(
      std::vector<std::uint8_t>& out, std::size_t max_bytes) {
    using Result = runtime::Expected<bool, Error>;
    for (;;) {
      if (!empty()) {
        const std::size_t available = pending();
        if (out.size() + available > max_bytes) {
          co_return Result::fail(MakeError(
              Error::Kind::TooLarge, "upstream response exceeded limit"));
        }
        take_into(out, available);
      }
      auto more = co_await fill();
      if (!more.has_value()) {
        co_return Result::fail(more.error());
      }
      if (!more.value()) {
        co_return Result::ok(true);
      }
    }
  }

  /**
   * @brief Reads one CRLF-terminated framing line.
   * @param max_bytes Maximum line length excluding CRLF.
   * @return A task yielding the line or a protocol error.
   */
  runtime::Task<runtime::Expected<std::string, Error>> read_line(
      std::size_t max_bytes) {
    using Result = runtime::Expected<std::string, Error>;
    for (;;) {
      const std::string_view data = peek();
      const std::size_t pos = data.find("\r\n");
      if (pos != std::string_view::npos) {
        if (pos > max_bytes) {
          co_return Result::fail(MakeError(
              Error::Kind::Protocol, "upstream framing line too long"));
        }
        std::string line(data.substr(0, pos));
        consume(pos + 2);
        co_return Result::ok(std::move(line));
      }
      if (pending() > max_bytes) {
        co_return Result::fail(MakeError(
            Error::Kind::Protocol, "upstream framing line too long"));
      }
      auto more = co_await fill();
      if (!more.has_value()) {
        co_return Result::fail(more.error());
      }
      if (!more.value()) {
        co_return Result::fail(MakeError(
            Error::Kind::Protocol,
            "connection closed before upstream chunked body completed"));
      }
    }
  }

  /**
   * @brief Decodes a chunked response body and discards its trailers.
   * @param[out] out Destination appended to.
   * @param max_bytes Maximum decoded body size.
   * @return A task yielding success or a protocol or size error.
   */
  runtime::Task<runtime::Expected<bool, Error>> read_chunked(
      std::vector<std::uint8_t>& out, std::size_t max_bytes) {
    using Result = runtime::Expected<bool, Error>;
    for (;;) {
      auto size_line = co_await read_line(4096);
      if (!size_line.has_value()) {
        co_return Result::fail(size_line.error());
      }
      const std::string& raw = size_line.value();
      const std::size_t semicolon = raw.find(';');
      const std::string hex = Trim(raw.substr(0, semicolon));
      if (hex.empty() ||
          hex.find_first_not_of("0123456789abcdefABCDEF") !=
              std::string::npos) {
        co_return Result::fail(MakeError(
            Error::Kind::Protocol, "malformed upstream chunked body"));
      }
      std::uint64_t chunk_size = 0;
      for (char c : hex) {
        const std::uint64_t digit =
            (c >= '0' && c <= '9')
                ? static_cast<std::uint64_t>(c - '0')
                : static_cast<std::uint64_t>(ToLowerAscii(c) - 'a' + 10);
        if (chunk_size >
            (std::numeric_limits<std::uint64_t>::max() - digit) / 16) {
          co_return Result::fail(MakeError(
              Error::Kind::TooLarge, "upstream response exceeded limit"));
        }
        chunk_size = chunk_size * 16 + digit;
      }
      if (chunk_size == 0) {
        std::size_t trailer_bytes = 0;
        for (;;) {
          auto trailer = co_await read_line(8192);
          if (!trailer.has_value()) {
            co_return Result::fail(trailer.error());
          }
          trailer_bytes += trailer.value().size() + 2;
          if (trailer_bytes > kMaxResponseHeaderBytes) {
            co_return Result::fail(MakeError(
                Error::Kind::Protocol, "upstream chunked trailers too large"));
          }
          if (trailer.value().empty()) {
            break;
          }
        }
        co_return Result::ok(true);
      }
      if (chunk_size >
          static_cast<std::uint64_t>(max_bytes) - out.size()) {
        co_return Result::fail(MakeError(
            Error::Kind::TooLarge, "upstream response exceeded limit"));
      }
      auto got = co_await read_exact(chunk_size, out, max_bytes);
      if (!got.has_value()) {
        co_return Result::fail(got.error());
      }
      std::vector<std::uint8_t> delimiter;
      auto terminator = co_await read_exact(2, delimiter, max_bytes);
      if (!terminator.has_value()) {
        co_return Result::fail(terminator.error());
      }
      if (delimiter.size() != 2 || delimiter[0] != '\r' ||
          delimiter[1] != '\n') {
        co_return Result::fail(MakeError(
            Error::Kind::Protocol, "malformed upstream chunked body"));
      }
    }
  }
};

/** @brief Parsed upstream status line and header fields. */
struct ParsedHead {
  int status = 0; ///< Three-digit status code.
  std::string reason; ///< Reason phrase, possibly empty.
  std::string version; ///< Validated wire version, either HTTP/1.0 or HTTP/1.1.
  std::vector<std::pair<std::string, std::string>> headers; ///< Wire order.
};

/**
 * @brief Parses one complete response head.
 * @param head Wire bytes without the terminating CRLFCRLF.
 * @return Parsed fields, or a framing error.
 */
runtime::Expected<ParsedHead, Error> ParseResponseHead(const std::string& head) {
  using Result = runtime::Expected<ParsedHead, Error>;
  const std::size_t line_end = head.find("\r\n");
  const std::string status_line =
      head.substr(0, line_end == std::string::npos ? head.size() : line_end);
  const std::size_t first_space = status_line.find(' ');
  if (first_space == std::string::npos) {
    return Result::fail(
        MakeError(Error::Kind::Protocol, "malformed upstream status line"));
  }
  const std::string version = status_line.substr(0, first_space);
  if (version != "HTTP/1.0" && version != "HTTP/1.1") {
    return Result::fail(
        MakeError(Error::Kind::Protocol, "unsupported upstream HTTP version"));
  }
  if (first_space + 4 > status_line.size()) {
    return Result::fail(
        MakeError(Error::Kind::Protocol, "malformed upstream status line"));
  }
  const std::string code_text = status_line.substr(first_space + 1, 3);
  std::uint64_t code = 0;
  if (!ParseU64(code_text, code) || code < 100 || code > 599 ||
      (status_line.size() > first_space + 4 &&
       status_line[first_space + 4] != ' ')) {
    return Result::fail(
        MakeError(Error::Kind::Protocol, "malformed upstream status line"));
  }
  ParsedHead result;
  result.status = static_cast<int>(code);
  result.version = version;
  if (status_line.size() > first_space + 5) {
    result.reason = status_line.substr(first_space + 5);
    for (char c : result.reason) {
      const auto byte = static_cast<unsigned char>(c);
      if (byte < 0x20 || byte == 0x7f) {
        return Result::fail(
            MakeError(Error::Kind::Protocol, "invalid upstream reason phrase"));
      }
    }
  }

  std::size_t at = line_end == std::string::npos ? head.size() : line_end + 2;
  while (at < head.size()) {
    const std::size_t next = head.find("\r\n", at);
    const std::size_t end = next == std::string::npos ? head.size() : next;
    const std::string line = head.substr(at, end - at);
    if (!line.empty() && (line.front() == ' ' || line.front() == '\t')) {
      return Result::fail(MakeError(
          Error::Kind::Protocol, "obs-fold in upstream response headers"));
    }
    const std::size_t colon = line.find(':');
    if (colon == std::string::npos) {
      return Result::fail(
          MakeError(Error::Kind::Protocol, "malformed upstream header"));
    }
    const std::string name = Trim(line.substr(0, colon));
    const std::string value = Trim(line.substr(colon + 1));
    if (!IsHeaderToken(name)) {
      return Result::fail(
          MakeError(Error::Kind::Protocol, "malformed upstream header name"));
    }
    for (char c : value) {
      const auto byte = static_cast<unsigned char>(c);
      if (byte < 0x20 && byte != '\t') {
        return Result::fail(
            MakeError(Error::Kind::Protocol, "invalid upstream header value"));
      }
    }
    result.headers.emplace_back(name, value);
    if (next == std::string::npos) {
      break;
    }
    at = next + 2;
  }
  return Result::ok(std::move(result));
}

/**
 * @brief Reads the body of an already parsed ordinary response.
 *
 * Header framing is validated before any body bytes are consumed. The caller
 * owns the descriptor and decides when to close it.
 *
 * @param reader Reader positioned after the response head.
 * @param request Request limits and method.
 * @param[in,out] response Head fields already populated; body is appended.
 * @return A task yielding success or a framing, size, I/O, or timeout error.
 */
runtime::Task<runtime::Expected<bool, Error>> ReadResponseBody(
    Reader& reader, const Request& request, Response& response) {
  using Result = runtime::Expected<bool, Error>;
  const bool no_body = EqIgnoreCase(request.method, "HEAD") ||
                       response.status == 204 || response.status == 304;
  std::optional<std::uint64_t> content_length;
  bool transfer_encoding = false;
  bool chunked = false;
  for (const auto& [name, value] : response.headers) {
    if (EqIgnoreCase(name, "transfer-encoding")) {
      transfer_encoding = true;
      std::size_t at = 0;
      for (;;) {
        const std::size_t comma = value.find(',', at);
        const std::string coding = Trim(value.substr(
            at, comma == std::string::npos ? std::string::npos : comma - at));
        if (coding.empty() || !EqIgnoreCase(coding, "chunked")) {
          co_return Result::fail(MakeError(
              Error::Kind::Protocol,
              "unsupported upstream transfer-encoding"));
        }
        if (chunked) {
          co_return Result::fail(MakeError(
              Error::Kind::Protocol,
              "multiple upstream transfer codings are not supported"));
        }
        chunked = true;
        if (comma == std::string::npos) {
          break;
        }
        at = comma + 1;
      }
    } else if (EqIgnoreCase(name, "content-length")) {
      std::uint64_t parsed = 0;
      if (!ParseU64(Trim(value), parsed)) {
        co_return Result::fail(MakeError(
            Error::Kind::Protocol, "invalid upstream Content-Length"));
      }
      if (content_length.has_value() && *content_length != parsed) {
        co_return Result::fail(MakeError(
            Error::Kind::Protocol, "ambiguous upstream Content-Length"));
      }
      content_length = parsed;
    }
  }
  if (transfer_encoding && content_length.has_value()) {
    co_return Result::fail(MakeError(
        Error::Kind::Protocol,
        "upstream response has both transfer-encoding and content-length"));
  }
  if (!no_body) {
    if (chunked) {
      auto got = co_await reader.read_chunked(response.body,
                                              request.max_response_bytes);
      if (!got.has_value()) {
        co_return Result::fail(got.error());
      }
    } else if (transfer_encoding) {
      co_return Result::fail(MakeError(
          Error::Kind::Protocol, "upstream transfer-encoding is not supported"));
    } else if (content_length.has_value()) {
      auto got =
          co_await reader.read_exact(*content_length, response.body,
                                     request.max_response_bytes);
      if (!got.has_value()) {
        co_return Result::fail(got.error());
      }
    } else {
      auto got = co_await reader.read_to_eof(response.body,
                                             request.max_response_bytes);
      if (!got.has_value()) {
        co_return Result::fail(got.error());
      }
    }
  } else if (chunked) {
    // A HEAD/204/304 response must not carry a chunked body. The connection is
    // closed by the caller, so any claimed body is ignored rather than awaited.
    response.headers.erase(
        std::remove_if(response.headers.begin(), response.headers.end(),
                       [](const auto& field) {
                         return EqIgnoreCase(field.first, "transfer-encoding");
                       }),
        response.headers.end());
  }
  co_return Result::ok(true);
}

}  // namespace

Connection::~Connection() {
  if (tls_ == nullptr && fd_ >= 0) {
    ::close(fd_);
  }
}

Connection::Connection(Connection&& other) noexcept
    : fd_(std::exchange(other.fd_, -1)),
      ssl_(std::exchange(other.ssl_, nullptr)),
      tls_(std::move(other.tls_)) {}

Connection& Connection::operator=(Connection&& other) noexcept {
  if (this == &other) {
    return *this;
  }
  if (tls_ != nullptr) {
    tls_.reset();
  } else if (fd_ >= 0) {
    ::close(fd_);
  }
  fd_ = std::exchange(other.fd_, -1);
  ssl_ = std::exchange(other.ssl_, nullptr);
  tls_ = std::move(other.tls_);
  return *this;
}

runtime::Task<runtime::Expected<bool, Error>> Connection::write(
    const std::string& bytes, runtime::TimePoint deadline) {
  auto channel = std::static_pointer_cast<TlsChannel>(tls_);
  auto outcome = co_await WriteAll(fd_, channel, bytes, deadline);
  if (!outcome.ok()) {
    co_return runtime::Expected<bool, Error>::fail(*outcome.error);
  }
  co_return runtime::Expected<bool, Error>::ok(true);
}

runtime::Task<runtime::Expected<ResponseHead, Error>> Connection::read_head(
    runtime::TimePoint deadline) {
  using Result = runtime::Expected<ResponseHead, Error>;
  auto channel = std::static_pointer_cast<TlsChannel>(tls_);
  Reader reader{fd_, deadline, "", channel, -1};
  ParsedHead parsed;
  for (;;) {
    auto header_end = co_await reader.find_headers();
    if (!header_end.has_value()) {
      co_return Result::fail(header_end.error());
    }
    const std::string head_block(
        reader.peek().substr(0, header_end.value()));
    reader.consume(header_end.value() + 4);
    auto head = ParseResponseHead(head_block);
    if (!head.has_value()) {
      co_return Result::fail(head.error());
    }
    parsed = std::move(head.value());
    if (parsed.status >= 100 && parsed.status < 200 && parsed.status != 101) {
      continue; // Discard interim responses.
    }
    break;
  }
  ResponseHead result;
  result.status = parsed.status;
  result.reason = std::move(parsed.reason);
  result.version = std::move(parsed.version);
  result.headers = std::move(parsed.headers);
  if (!reader.empty()) {
    result.buffered = std::string(reader.peek());
  }
  co_return Result::ok(std::move(result));
}

runtime::Task<runtime::Expected<Response, Error>> Connection::read_response(
    ResponseHead head, const Request& request, bool* unread_tail) {
  using Result = runtime::Expected<Response, Error>;
  if (head.status == 101) {
    co_return Result::fail(MakeError(
        Error::Kind::Protocol,
        "upstream protocol upgrades cannot be read as ordinary responses"));
  }
  auto channel = std::static_pointer_cast<TlsChannel>(tls_);
  Reader reader{fd_, request.deadline, std::move(head.buffered), channel, -1};
  Response response;
  response.status = head.status;
  response.reason = std::move(head.reason);
  response.headers = std::move(head.headers);
  auto got = co_await ReadResponseBody(reader, request, response);
  if (!got.has_value()) {
    co_return Result::fail(got.error());
  }
  if (unread_tail != nullptr) {
    *unread_tail = !reader.empty();
  }
  co_return Result::ok(std::move(response));
}

runtime::Task<runtime::Expected<Connection, Error>> open_connection(
    const Url& url, runtime::TimePoint deadline) {
  using Result = runtime::Expected<Connection, Error>;
  auto connected = co_await Connect(url, deadline);
  if (!connected.has_value()) {
    co_return Result::fail(connected.error());
  }
  Connection result;
  result.fd_ = connected.value();
  if (url.scheme == "https") {
    auto opened = co_await OpenTlsChannel(result.fd_, url, deadline);
    if (!opened.has_value()) {
      ::close(result.fd_);
      result.fd_ = -1;
      co_return Result::fail(opened.error());
    }
    result.ssl_ = opened.value()->ssl;
    result.tls_ = opened.value();
  }
  co_return Result::ok(std::move(result));
}

namespace {

/**
 * @brief Builds the collision-free key used to group idle connections.
 * @param url Fixed origin.
 * @return Scheme, host, and effective port in one key.
 */
std::string PoolKey(const Url& url) {
  const std::string port =
      url.port.empty() ? (url.scheme == "https" ? "443" : "80") : url.port;
  return url.scheme + "\n" + url.host + "\n" + port;
}

/**
 * @brief Checks that an idle connection is still open and carries no stray data.
 *
 * Plain sockets are probed with a non-blocking peek. TLS sessions use
 * @c SSL_peek so post-handshake control records such as session tickets are
 * processed instead of being mistaken for pipelined response bytes.
 *
 * @param connection Idle connection to validate.
 * @return Whether the connection can safely carry another request.
 */
bool IdleConnectionIsUsable(const Connection& connection) {
  if (!connection.connected()) {
    return false;
  }
  char byte = 0;
  if (connection.ssl() != nullptr) {
    if (SSL_pending(connection.ssl()) > 0) {
      return false;
    }
    const int rc = SSL_peek(connection.ssl(), &byte, 1);
    if (rc > 0) {
      return false; // Unexpected application data before the next response.
    }
    if (rc == 0) {
      return false; // Clean TLS shutdown.
    }
    const int error = SSL_get_error(connection.ssl(), rc);
    if (error == SSL_ERROR_WANT_READ || error == SSL_ERROR_WANT_WRITE) {
      return true;
    }
    if (error == SSL_ERROR_SYSCALL) {
      return errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR;
    }
    return false;
  }
  const ssize_t n = ::recv(connection.fd(), &byte, 1, MSG_PEEK);
  if (n == 0) {
    return false; // Peer closed the idle connection.
  }
  if (n > 0) {
    return false; // Unexpected bytes make the message boundary unsafe.
  }
  return errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR;
}

/**
 * @brief Collects connection-control tokens from response headers.
 * @param headers Wire-order response fields.
 * @param[out] close Set when a @c close token is present.
 * @param[out] keep_alive Set when a @c keep-alive token is present.
 * @param[out] upgrade Set when an @c upgrade token is present.
 */
void ConnectionTokens(const std::vector<std::pair<std::string, std::string>>&
                          headers,
                      bool& close, bool& keep_alive, bool& upgrade) {
  close = false;
  keep_alive = false;
  upgrade = false;
  for (const auto& [name, value] : headers) {
    if (!EqIgnoreCase(name, "connection")) {
      continue;
    }
    std::size_t at = 0;
    for (;;) {
      const std::size_t comma = value.find(',', at);
      const std::string token = Trim(value.substr(
          at, comma == std::string::npos ? std::string::npos : comma - at));
      if (EqIgnoreCase(token, "close")) {
        close = true;
      } else if (EqIgnoreCase(token, "keep-alive")) {
        keep_alive = true;
      } else if (EqIgnoreCase(token, "upgrade")) {
        upgrade = true;
      }
      if (comma == std::string::npos) {
        break;
      }
      at = comma + 1;
    }
  }
}

/**
 * @brief Decides whether a completed response left the connection reusable.
 * @param version Response wire version.
 * @param headers Response headers in wire order.
 * @param close_delimited Whether the body ended at upstream EOF.
 * @param unread_tail Whether bytes remained buffered after the declared body.
 * @return Whether the connection ended at a clean HTTP/1.1 message boundary.
 */
bool ResponseAllowsReuse(
    const std::string& version,
    const std::vector<std::pair<std::string, std::string>>& headers,
    bool close_delimited, bool unread_tail) {
  if (close_delimited || unread_tail) {
    return false;
  }
  bool close = false;
  bool keep_alive = false;
  bool upgrade = false;
  ConnectionTokens(headers, close, keep_alive, upgrade);
  if (upgrade) {
    return false;
  }
  if (version == "HTTP/1.1") {
    return !close;
  }
  if (version == "HTTP/1.0") {
    return keep_alive && !close;
  }
  return false;
}

/**
 * @brief Builds the complete request head for one upstream exchange.
 *
 * @c Host is always fixed from the origin. Hop-by-hop and framing fields from
 * the caller are replaced with transport-controlled values.
 *
 * @param url Fixed origin.
 * @param request Filtered request fields.
 * @return Request head ending in CRLFCRLF.
 */
std::string BuildRequestHead(const Url& url, const Request& request) {
  std::string head = request.method + " " + request.target + " HTTP/1.1\r\n";
  head += "Host: " + url.host_header + "\r\n";
  for (const auto& [name, value] : request.headers) {
    if (EqIgnoreCase(name, "host") || EqIgnoreCase(name, "content-length") ||
        EqIgnoreCase(name, "transfer-encoding") ||
        EqIgnoreCase(name, "connection")) {
      continue;
    }
    head += name;
    head += ": ";
    head += value;
    head += "\r\n";
  }
  if (request.body_framed || !request.body.empty()) {
    head += "Content-Length: " + std::to_string(request.body.size()) + "\r\n";
  }
  head += "Connection: keep-alive\r\n\r\n";
  return head;
}

/** @brief Result of writing one request, including body progress. */
struct RequestWrite {
  std::optional<Error> error; ///< Failure, or empty when fully sent.
  std::size_t body_written = 0; ///< Request body bytes accepted before failure.
  /** @return Whether the complete request was written. */
  bool ok() const noexcept { return !error.has_value(); }
};

/**
 * @brief Writes one complete request over an established connection.
 * @param connection Borrowed established connection.
 * @param url Fixed origin used for the head.
 * @param request Filtered request fields.
 * @return A task yielding success or an error plus body progress.
 */
runtime::Task<RequestWrite> WriteRequest(Connection& connection, const Url& url,
                                         const Request& request) {
  RequestWrite result;
  const auto channel =
      std::static_pointer_cast<TlsChannel>(connection.tls_channel());
  const std::string head = BuildRequestHead(url, request);
  auto sent_head = co_await WriteAll(connection.fd(), channel, head,
                                     request.deadline);
  if (!sent_head.ok()) {
    result.error = sent_head.error;
    co_return result;
  }
  if (!request.body.empty()) {
    const std::string body(request.body.begin(), request.body.end());
    auto sent_body = co_await WriteAll(connection.fd(), channel, body,
                                       request.deadline);
    result.body_written = sent_body.written;
    if (!sent_body.ok()) {
      result.error = sent_body.error;
      co_return result;
    }
  }
  co_return result;
}

}  // namespace

/** @brief Private per-origin idle storage for one connection pool. */
struct ConnectionPool::Impl {
  /** @brief One idle connection and the time it was returned. */
  struct Entry {
    Connection connection; ///< Owned idle connection.
    runtime::TimePoint idle_since; ///< Return time used for expiry.
  };

  /**
   * @brief Creates origin storage with the configured idle limits.
   * @param limits Idle bound and timeout copied for later operations.
   */
  explicit Impl(Options limits) : options(limits) {}

  /**
   * @brief Removes expired idle connections from every origin.
   * @param now Current monotonic time.
   */
  void PruneExpired(runtime::TimePoint now) {
    for (auto it = origins.begin(); it != origins.end();) {
      auto& queue = it->second;
      while (!queue.empty() &&
             now - queue.front().idle_since >= options.idle_timeout) {
        queue.pop_front();
        ++counters.expired;
      }
      if (queue.empty()) {
        it = origins.erase(it);
      } else {
        ++it;
      }
    }
  }

  std::mutex mutex; ///< Guards all idle connections and counters.
  Options options; ///< Idle bound and timeout.
  std::unordered_map<std::string, std::deque<Entry>> origins; ///< Idle queues.
  Stats counters; ///< Activity counters.
};

ConnectionPool::ConnectionPool() : ConnectionPool(Options{}) {}

ConnectionPool::ConnectionPool(Options options)
    : impl_(std::make_unique<Impl>(options)) {}

ConnectionPool::~ConnectionPool() = default;

ConnectionPool::Stats ConnectionPool::stats() const {
  std::lock_guard<std::mutex> guard(impl_->mutex);
  return impl_->counters;
}

std::size_t ConnectionPool::idle_count() const {
  std::lock_guard<std::mutex> guard(impl_->mutex);
  std::size_t count = 0;
  for (const auto& [key, queue] : impl_->origins) {
    (void)key;
    count += queue.size();
  }
  return count;
}

void ConnectionPool::prune(runtime::TimePoint now) {
  std::lock_guard<std::mutex> guard(impl_->mutex);
  impl_->PruneExpired(now);
}

std::optional<Connection> ConnectionPool::take(const Url& origin,
                                               runtime::TimePoint now) {
  std::lock_guard<std::mutex> guard(impl_->mutex);
  impl_->PruneExpired(now);
  auto it = impl_->origins.find(PoolKey(origin));
  if (it == impl_->origins.end()) {
    ++impl_->counters.misses;
    return std::nullopt;
  }
  auto& queue = it->second;
  while (!queue.empty()) {
    Connection candidate = std::move(queue.back().connection);
    queue.pop_back();
    if (IdleConnectionIsUsable(candidate)) {
      ++impl_->counters.hits;
      if (queue.empty()) {
        impl_->origins.erase(it);
      }
      return std::optional<Connection>(std::move(candidate));
    }
    ++impl_->counters.stale_discarded;
    // The candidate leaves scope here and its destructor closes it.
  }
  impl_->origins.erase(it);
  ++impl_->counters.misses;
  return std::nullopt;
}

void ConnectionPool::release(const Url& origin, Connection connection,
                             runtime::TimePoint now) {
  if (!connection.connected()) {
    return;
  }
  std::lock_guard<std::mutex> guard(impl_->mutex);
  impl_->PruneExpired(now);
  if (impl_->options.max_idle_per_origin == 0) {
    return; // Connection closes when this parameter is destroyed.
  }
  auto& queue = impl_->origins[PoolKey(origin)];
  while (queue.size() >= impl_->options.max_idle_per_origin) {
    queue.pop_front();
    ++impl_->counters.idle_evictions;
  }
  queue.push_back(Impl::Entry{std::move(connection), now});
  ++impl_->counters.released;
}

ConnectionPool& default_connection_pool() {
  static ConnectionPool pool;
  return pool;
}

/** @brief Maximum decoded bytes returned by one producer pull. */
constexpr std::size_t kStreamChunkBytes = 16 * 1024;

/** @brief Private state for one streaming upstream body. */
struct BodyStream::Impl {
  /** @brief Upstream body framing. */
  enum class Framing { ContentLength, Chunked, CloseDelimited };

  Connection connection; ///< Owned upstream connection.
  ConnectionPool* pool = nullptr; ///< Pool receiving the connection on success.
  Url origin; ///< Fixed origin used as the pool key.
  bool poolable = false; ///< Whether the response boundary permits reuse.
  bool returned = false; ///< Whether ownership already moved to the pool.
  Reader reader; ///< Buffered upstream reader.
  Framing framing = Framing::CloseDelimited; ///< Framing to decode.
  std::optional<std::uint64_t> remaining; ///< Bytes left for ContentLength.
  std::uint64_t chunk_remaining = 0; ///< Bytes left in the current chunk.
  bool need_chunk_crlf = false; ///< Whether a chunk's trailing CRLF is pending.
  bool done = false; ///< Whether the body reached its logical end.
  bool cancelled = false; ///< Whether the writer cancelled the stream.
  std::chrono::milliseconds idle_timeout{0}; ///< Per-read idle deadline.
  int cancel_pipe[2] = {-1, -1}; ///< Self-pipe used to wake a blocked read.

  /**
   * @brief Adopts the upstream connection and creates the cancellation pipe.
   * @param upstream_connection Owned established connection.
   * @param connection_pool Pool to return to after a clean completion.
   * @param upstream_origin Fixed origin used as the pool key.
   * @param reusable Whether the response framing permits reuse.
   * @param upstream_reader Buffered reader after the response head.
   * @param body_framing Framing to decode.
   * @param content_length Remaining byte count for known-length bodies.
   * @param idle Per-chunk read timeout.
   */
  Impl(Connection upstream_connection, ConnectionPool* connection_pool,
       Url upstream_origin, bool reusable, Reader upstream_reader,
       Framing body_framing, std::optional<std::uint64_t> content_length,
       std::chrono::milliseconds idle)
      : connection(std::move(upstream_connection)),
        pool(connection_pool),
        origin(std::move(upstream_origin)),
        poolable(reusable),
        reader(std::move(upstream_reader)),
        framing(body_framing),
        remaining(content_length),
        idle_timeout(idle) {
    if (::pipe(cancel_pipe) == 0) {
      runtime::set_nonblocking(cancel_pipe[0]);
      runtime::set_nonblocking(cancel_pipe[1]);
      reader.cancel_fd = cancel_pipe[0];
    }
  }

  /** @brief Try to recycle a finished connection and close cancellation descriptors. */
  ~Impl() {
    TryReturnToPool();
    if (cancel_pipe[0] >= 0) {
      ::close(cancel_pipe[0]);
    }
    if (cancel_pipe[1] >= 0) {
      ::close(cancel_pipe[1]);
    }
  }

  /**
   * @brief Returns the connection to its pool once the body ends cleanly.
   *
   * Cancellation, an upstream error, an unread tail, and close-delimited
   * bodies all leave @ref poolable or @ref done false, so the owned connection
   * closes instead of being retained.
   */
  void TryReturnToPool() {
    if (returned || !poolable || pool == nullptr || !done || cancelled) {
      return;
    }
    if (!reader.empty()) {
      return;
    }
    returned = true;
    pool->release(origin, std::move(connection), runtime::Clock::now());
  }
};

BodyStream::BodyStream(std::unique_ptr<Impl> impl) : impl_(std::move(impl)) {}

BodyStream::~BodyStream() = default;

void BodyStream::cancel() {
  if (impl_ == nullptr || impl_->cancelled) {
    return;
  }
  impl_->cancelled = true;
  if (impl_->cancel_pipe[1] >= 0) {
    const char byte = 1;
    for (;;) {
      const ssize_t written = ::write(impl_->cancel_pipe[1], &byte, 1);
      if (written >= 0 || errno != EINTR) {
        break;
      }
    }
  }
}

runtime::Task<runtime::Expected<HttpResponse::StreamChunk, std::string>>
BodyStream::next() {
  using Result = runtime::Expected<HttpResponse::StreamChunk, std::string>;
  if (impl_ == nullptr) {
    co_return Result::fail("response stream is uninitialized");
  }
  Impl& state = *impl_;
  if (state.cancelled) {
    co_return Result::fail("response stream cancelled");
  }
  if (state.done) {
    state.TryReturnToPool();
    HttpResponse::StreamChunk chunk;
    chunk.end = true;
    co_return Result::ok(std::move(chunk));
  }
  state.reader.deadline = runtime::Clock::now() + state.idle_timeout;

  auto fill_one = [&state]() -> runtime::Task<runtime::Expected<bool, Error>> {
    co_return co_await state.reader.fill();
  };

  HttpResponse::StreamChunk chunk;
  if (state.framing == Impl::Framing::ContentLength) {
    if (!state.remaining.has_value() || *state.remaining == 0) {
      state.done = true;
      state.TryReturnToPool();
      chunk.end = true;
      co_return Result::ok(std::move(chunk));
    }
    while (state.reader.empty()) {
      auto more = co_await fill_one();
      if (!more.has_value()) {
        co_return Result::fail(more.error().message());
      }
      if (!more.value()) {
        co_return Result::fail(
            "upstream closed before Content-Length completed");
      }
    }
    const std::uint64_t take = std::min<std::uint64_t>(
        {*state.remaining, state.reader.pending(), kStreamChunkBytes});
    state.reader.take_into(chunk.data, static_cast<std::size_t>(take));
    *state.remaining -= take;
    if (*state.remaining == 0) {
      state.done = true;
      state.TryReturnToPool();
      chunk.end = true;
    }
    co_return Result::ok(std::move(chunk));
  }

  if (state.framing == Impl::Framing::CloseDelimited) {
    if (state.reader.empty()) {
      auto more = co_await fill_one();
      if (!more.has_value()) {
        co_return Result::fail(more.error().message());
      }
      if (!more.value()) {
        state.done = true;
        chunk.end = true;
        co_return Result::ok(std::move(chunk));
      }
    }
    const std::size_t take =
        std::min<std::size_t>(state.reader.pending(), kStreamChunkBytes);
    state.reader.take_into(chunk.data, take);
    co_return Result::ok(std::move(chunk));
  }

  // Chunked transfer coding.
  if (state.need_chunk_crlf) {
    auto crlf = co_await state.reader.read_crlf();
    if (!crlf.has_value()) {
      co_return Result::fail(crlf.error().message());
    }
    state.need_chunk_crlf = false;
  }
  if (state.chunk_remaining == 0) {
    auto line = co_await state.reader.read_line(4096);
    if (!line.has_value()) {
      co_return Result::fail(line.error().message());
    }
    const std::string& raw = line.value();
    const std::size_t semicolon = raw.find(';');
    const std::string hex = Trim(raw.substr(0, semicolon));
    if (hex.empty() ||
        hex.find_first_not_of("0123456789abcdefABCDEF") != std::string::npos) {
      co_return Result::fail("malformed upstream chunk size");
    }
    std::uint64_t size = 0;
    for (char c : hex) {
      const std::uint64_t digit =
          (c >= '0' && c <= '9')
              ? static_cast<std::uint64_t>(c - '0')
              : static_cast<std::uint64_t>(ToLowerAscii(c) - 'a' + 10);
      if (size > (std::numeric_limits<std::uint64_t>::max() - digit) / 16) {
        co_return Result::fail("upstream chunk size overflow");
      }
      size = size * 16 + digit;
    }
    if (size == 0) {
      std::size_t trailer_bytes = 0;
      for (;;) {
        auto trailer = co_await state.reader.read_line(8192);
        if (!trailer.has_value()) {
          co_return Result::fail(trailer.error().message());
        }
        trailer_bytes += trailer.value().size() + 2;
        if (trailer_bytes > kMaxResponseHeaderBytes) {
          co_return Result::fail("upstream chunked trailers too large");
        }
        if (trailer.value().empty()) {
          break;
        }
      }
      state.done = true;
      state.TryReturnToPool();
      chunk.end = true;
      co_return Result::ok(std::move(chunk));
    }
    state.chunk_remaining = size;
  }
  while (state.reader.empty()) {
    auto more = co_await fill_one();
    if (!more.has_value()) {
      co_return Result::fail(more.error().message());
    }
    if (!more.value()) {
      co_return Result::fail(
          "upstream closed before chunked body completed");
    }
  }
  const std::uint64_t take = std::min<std::uint64_t>(
      {state.chunk_remaining, state.reader.pending(), kStreamChunkBytes});
  state.reader.take_into(chunk.data, static_cast<std::size_t>(take));
  state.chunk_remaining -= take;
  if (state.chunk_remaining == 0) {
    state.need_chunk_crlf = true;
  }
  co_return Result::ok(std::move(chunk));
}

runtime::Task<runtime::Expected<StreamResponse, Error>> perform_stream(
    const Url& url, const Request& request,
    std::chrono::milliseconds idle_timeout) {
  co_return co_await perform_stream(url, request, idle_timeout,
                                    default_connection_pool());
}

runtime::Task<runtime::Expected<StreamResponse, Error>> perform_stream(
    const Url& url, const Request& request,
    std::chrono::milliseconds idle_timeout, ConnectionPool& pool) {
  using Result = runtime::Expected<StreamResponse, Error>;
  bool retried = false;
  bool force_fresh = false;
  for (;;) {
    Connection connection;
    bool from_pool = false;
    if (!force_fresh) {
      if (auto pooled = pool.take(url, runtime::Clock::now())) {
        connection = std::move(*pooled);
        from_pool = true;
      }
    }
    if (!connection.connected()) {
      auto opened = co_await open_connection(url, request.deadline);
      if (!opened.has_value()) {
        co_return Result::fail(opened.error());
      }
      connection = std::move(opened.value());
      force_fresh = true;
    }
    auto sent = co_await WriteRequest(connection, url, request);
    if (!sent.ok()) {
      if (from_pool && !retried && sent.body_written == 0) {
        retried = true;
        force_fresh = true;
        continue; // The pooled connection closes; one fresh attempt follows.
      }
      co_return Result::fail(*sent.error);
    }

    auto channel =
        std::static_pointer_cast<TlsChannel>(connection.tls_channel());
    Reader reader{connection.fd(), request.deadline, "", channel, -1};
    StreamResponse response;
    std::string version;
    for (;;) {
      auto header_end = co_await reader.find_headers();
      if (!header_end.has_value()) {
        co_return Result::fail(header_end.error());
      }
      const std::string head_block(
          reader.peek().substr(0, header_end.value()));
      reader.consume(header_end.value() + 4);
      auto parsed = ParseResponseHead(head_block);
      if (!parsed.has_value()) {
        co_return Result::fail(parsed.error());
      }
      response.status = parsed.value().status;
      response.reason = std::move(parsed.value().reason);
      version = std::move(parsed.value().version);
      response.headers = std::move(parsed.value().headers);
      if (response.status >= 100 && response.status < 200 &&
          response.status != 101) {
        continue;
      }
      break;
    }
    if (response.status == 101) {
      co_return Result::fail(MakeError(
          Error::Kind::Protocol,
          "upstream protocol upgrades are not supported"));
    }

    std::optional<std::uint64_t> content_length;
    bool transfer_encoding = false;
    bool chunked = false;
    for (const auto& [name, value] : response.headers) {
      if (EqIgnoreCase(name, "transfer-encoding")) {
        transfer_encoding = true;
        std::size_t at = 0;
        for (;;) {
          const std::size_t comma = value.find(',', at);
          const std::string coding = Trim(value.substr(
              at, comma == std::string::npos ? std::string::npos : comma - at));
          if (coding.empty() || !EqIgnoreCase(coding, "chunked") || chunked) {
            co_return Result::fail(MakeError(
                Error::Kind::Protocol,
                "unsupported upstream transfer-encoding"));
          }
          chunked = true;
          if (comma == std::string::npos) {
            break;
          }
          at = comma + 1;
        }
      } else if (EqIgnoreCase(name, "content-length")) {
        std::uint64_t parsed = 0;
        if (!ParseU64(Trim(value), parsed)) {
          co_return Result::fail(MakeError(
              Error::Kind::Protocol, "invalid upstream Content-Length"));
        }
        if (content_length.has_value() && *content_length != parsed) {
          co_return Result::fail(MakeError(
              Error::Kind::Protocol, "ambiguous upstream Content-Length"));
        }
        content_length = parsed;
      }
    }
    if (transfer_encoding && content_length.has_value()) {
      co_return Result::fail(MakeError(
          Error::Kind::Protocol,
          "upstream response has both transfer-encoding and content-length"));
    }

    response.no_body = EqIgnoreCase(request.method, "HEAD") ||
                       response.status == 204 || response.status == 304;
    response.chunked = chunked;
    response.content_length = content_length;
    response.close_delimited =
        !response.no_body && !chunked && !content_length.has_value();
    const bool reusable =
        ResponseAllowsReuse(version, response.headers, response.close_delimited,
                            response.no_body && !reader.empty());
    if (response.no_body) {
      if (reusable) {
        pool.release(url, std::move(connection), runtime::Clock::now());
      }
      co_return Result::ok(std::move(response));
    }

    BodyStream::Impl::Framing framing =
        BodyStream::Impl::Framing::CloseDelimited;
    if (chunked) {
      framing = BodyStream::Impl::Framing::Chunked;
    } else if (content_length.has_value()) {
      framing = BodyStream::Impl::Framing::ContentLength;
    }
    auto impl = std::make_unique<BodyStream::Impl>(
        std::move(connection), &pool, url, reusable, std::move(reader), framing,
        content_length, idle_timeout);
    response.body = std::make_shared<BodyStream>(std::move(impl));
    co_return Result::ok(std::move(response));
  }
}

std::optional<Url> parse_url(const std::string& value, std::string& error) {
  for (char c : value) {
    const auto byte = static_cast<unsigned char>(c);
    if (byte <= 0x20 || byte == 0x7f) {
      error = "origin URL contains an invalid character";
      return std::nullopt;
    }
  }
  const std::size_t scheme_end = value.find("://");
  if (scheme_end == std::string::npos) {
    error = "origin URL must be absolute";
    return std::nullopt;
  }
  Url url;
  url.scheme = ToLower(value.substr(0, scheme_end));
  if (url.scheme != "http" && url.scheme != "https") {
    error = "origin URL must use http or https";
    return std::nullopt;
  }
  const std::string rest = value.substr(scheme_end + 3);
  const std::size_t authority_end = rest.find_first_of("/?#");
  const std::string authority =
      rest.substr(0, authority_end == std::string::npos ? rest.size()
                                                         : authority_end);
  if (authority.empty() || authority.find('@') != std::string::npos) {
    error = "origin URL must contain a host and no user information";
    return std::nullopt;
  }
  std::string port;
  if (authority.front() == '[') {
    const std::size_t close = authority.find(']');
    if (close == std::string::npos || close == 1) {
      error = "origin URL contains an invalid IPv6 host";
      return std::nullopt;
    }
    url.host = ToLower(authority.substr(1, close - 1));
    const std::string tail = authority.substr(close + 1);
    if (!tail.empty()) {
      if (tail.front() != ':') {
        error = "origin URL contains an invalid authority";
        return std::nullopt;
      }
      port = tail.substr(1);
      if (port.empty()) {
        error = "origin URL contains an empty port";
        return std::nullopt;
      }
    }
  } else {
    const std::size_t first_colon = authority.find(':');
    if (first_colon != std::string::npos) {
      if (authority.find(':', first_colon + 1) != std::string::npos) {
        error = "origin URL IPv6 hosts must use brackets";
        return std::nullopt;
      }
      url.host = ToLower(authority.substr(0, first_colon));
      port = authority.substr(first_colon + 1);
      if (port.empty()) {
        error = "origin URL contains an empty port";
        return std::nullopt;
      }
    } else {
      url.host = ToLower(authority);
    }
  }
  if (url.host.empty()) {
    error = "origin URL must contain a host";
    return std::nullopt;
  }
  if (!port.empty()) {
    std::uint64_t parsed = 0;
    if (!ParseU64(port, parsed) || parsed == 0 || parsed > 65535) {
      error = "origin URL contains an invalid port";
      return std::nullopt;
    }
    url.port = port;
  }
  const std::string default_port = url.scheme == "https" ? "443" : "80";
  const bool bracket_host = authority.front() == '[';
  url.host_header = bracket_host ? "[" + url.host + "]" : url.host;
  if (!url.port.empty() && url.port != default_port) {
    url.host_header += ":" + url.port;
  }
  if (authority_end != std::string::npos) {
    const std::string tail = rest.substr(authority_end);
    if (tail.find('#') != std::string::npos) {
      error = "origin URL fragments are not supported";
      return std::nullopt;
    }
    std::string path = tail;
    std::string query;
    const std::size_t question = tail.find('?');
    if (question != std::string::npos) {
      path = tail.substr(0, question);
      query = tail.substr(question + 1);
      if (query.empty()) {
        error = "origin URL contains an empty query";
        return std::nullopt;
      }
    }
    if (!path.empty() && path.front() != '/') {
      error = "origin URL contains an invalid path";
      return std::nullopt;
    }
    url.base_path = path;
    if (url.base_path == "/") {
      url.base_path.clear();
    }
    url.base_query = std::move(query);
  }
  return url;
}

std::string Error::message() const {
  switch (kind) {
    case Kind::Timeout:
      return "upstream request timed out";
    case Kind::TooLarge:
      return "upstream response exceeded max_response_bytes";
    case Kind::Protocol:
      return "upstream response was malformed: " + detail;
    case Kind::Connect:
      return "upstream connection failed: " + detail;
    case Kind::Tls:
      return "upstream TLS failed: " + detail;
    case Kind::Io:
      return "upstream I/O failed: " + detail;
    case Kind::Cancelled:
      return "upstream response stream cancelled";
  }
  return "upstream request failed";
}

std::optional<std::string> Response::header(const std::string& name) const {
  for (const auto& [key, value] : headers) {
    if (EqIgnoreCase(key, name)) {
      return value;
    }
  }
  return std::nullopt;
}

runtime::Task<runtime::Expected<Response, Error>> perform(
    const Url& url, const Request& request) {
  co_return co_await perform(url, request, default_connection_pool());
}

runtime::Task<runtime::Expected<Response, Error>> perform(
    const Url& url, const Request& request, ConnectionPool& pool) {
  using Result = runtime::Expected<Response, Error>;
  bool retried = false;
  bool force_fresh = false;
  for (;;) {
    Connection connection;
    bool from_pool = false;
    if (!force_fresh) {
      if (auto pooled = pool.take(url, runtime::Clock::now())) {
        connection = std::move(*pooled);
        from_pool = true;
      }
    }
    if (!connection.connected()) {
      auto opened = co_await open_connection(url, request.deadline);
      if (!opened.has_value()) {
        co_return Result::fail(opened.error());
      }
      connection = std::move(opened.value());
      force_fresh = true;
    }
    auto sent = co_await WriteRequest(connection, url, request);
    if (!sent.ok()) {
      if (from_pool && !retried && sent.body_written == 0) {
        retried = true;
        force_fresh = true;
        continue; // The pooled connection closes; one fresh attempt follows.
      }
      co_return Result::fail(*sent.error);
    }

    auto head = co_await connection.read_head(request.deadline);
    if (!head.has_value()) {
      co_return Result::fail(head.error());
    }
    if (head.value().status == 101) {
      co_return Result::fail(MakeError(
          Error::Kind::Protocol,
          "upstream protocol upgrades are not supported"));
    }
    const std::string version = head.value().version;
    bool unread_tail = false;
    auto response = co_await connection.read_response(
        std::move(head.value()), request, &unread_tail);
    if (!response.has_value()) {
      co_return Result::fail(response.error());
    }

    const bool no_body = EqIgnoreCase(request.method, "HEAD") ||
                         response.value().status == 204 ||
                         response.value().status == 304;
    bool has_transfer_encoding = false;
    bool has_content_length = false;
    for (const auto& [name, value] : response.value().headers) {
      (void)value;
      if (EqIgnoreCase(name, "transfer-encoding")) {
        has_transfer_encoding = true;
      } else if (EqIgnoreCase(name, "content-length")) {
        has_content_length = true;
      }
    }
    const bool close_delimited =
        !no_body && !has_transfer_encoding && !has_content_length;
    if (ResponseAllowsReuse(version, response.value().headers, close_delimited,
                            unread_tail)) {
      pool.release(url, std::move(connection), runtime::Clock::now());
    }
    co_return Result::ok(std::move(response.value()));
  }
}

}  // namespace ronfire::upstream
