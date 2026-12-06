/** @file tls_io.cpp @brief ALPN selection and non-blocking SSL coroutine I/O. */

#include "tls_io.h"

#include <poll.h>

#include <algorithm>
#include <cerrno>
#include <climits>
#include <cstddef>
#include <optional>
#include <string>

#include "tls_internal.h"

namespace ronfire {
namespace {

using internal::TlsError;

/**
 * @brief Waits for the readiness direction requested by an SSL operation.
 * @param fd Descriptor associated with the session.
 * @param error Result of SSL_get_error.
 * @param deadline Absolute readiness deadline.
 * @return A task yielding true when the wait timed out.
 */
runtime::Task<bool> WaitForSsl(int fd, int error,
                               std::optional<runtime::TimePoint> deadline) {
  const short events =
      static_cast<short>(error == SSL_ERROR_WANT_READ ? POLLIN : POLLOUT);
  co_return co_await runtime::ReadyAwaitable{fd, events, deadline};
}

}  // namespace

std::string tls_selected_protocol(SSL* ssl) {
  const unsigned char* protocol = nullptr;
  unsigned int length = 0;
  SSL_get0_alpn_selected(ssl, &protocol, &length);
  if (protocol == nullptr || length == 0) {
    return {};
  }
  return std::string(reinterpret_cast<const char*>(protocol), length);
}

runtime::Task<runtime::Expected<bool, std::string>> tls_accept(
    SSL* ssl, int fd, runtime::TimePoint deadline) {
  using Result = runtime::Expected<bool, std::string>;
  ERR_clear_error();
  for (;;) {
    const int rc = SSL_accept(ssl);
    if (rc == 1) {
      co_return Result::ok(true);
    }
    const int error = SSL_get_error(ssl, rc);
    if (error == SSL_ERROR_WANT_READ || error == SSL_ERROR_WANT_WRITE) {
      if (co_await WaitForSsl(fd, error, deadline)) {
        co_return Result::fail("TLS handshake timed out");
      }
      continue;
    }
    co_return Result::fail(TlsError("TLS handshake failed"));
  }
}

runtime::Task<runtime::Expected<ssize_t>> tls_read(
    SSL* ssl, int fd, char* buffer, std::size_t capacity,
    std::optional<runtime::TimePoint> deadline) {
  using Result = runtime::Expected<ssize_t>;
  ERR_clear_error();
  for (;;) {
    const int wanted = static_cast<int>(
        std::min<std::size_t>(capacity, static_cast<std::size_t>(INT_MAX)));
    const int n = SSL_read(ssl, buffer, wanted);
    if (n > 0) {
      co_return Result::ok(static_cast<ssize_t>(n));
    }
    const int error = SSL_get_error(ssl, n);
    if (error == SSL_ERROR_WANT_READ || error == SSL_ERROR_WANT_WRITE) {
      if (co_await WaitForSsl(fd, error, deadline)) {
        co_return Result::fail(runtime::IoError{0, true});
      }
      continue;
    }
    if (error == SSL_ERROR_ZERO_RETURN) {
      co_return Result::ok(0);
    }
    if (error == SSL_ERROR_SYSCALL && n == 0 && errno == 0) {
      co_return Result::ok(0);
    }
    co_return Result::fail(
        runtime::IoError{error == SSL_ERROR_SYSCALL ? errno : EIO, false});
  }
}

runtime::Task<runtime::Expected<bool>> tls_write_all(
    SSL* ssl, int fd, const char* buffer, std::size_t length,
    std::optional<runtime::TimePoint> deadline) {
  using Result = runtime::Expected<bool>;
  ERR_clear_error();
  std::size_t sent = 0;
  while (sent < length) {
    const int wanted = static_cast<int>(std::min<std::size_t>(
        length - sent, static_cast<std::size_t>(INT_MAX)));
    const int n = SSL_write(ssl, buffer + sent, wanted);
    if (n > 0) {
      sent += static_cast<std::size_t>(n);
      continue;
    }
    const int error = SSL_get_error(ssl, n);
    if (error == SSL_ERROR_WANT_READ || error == SSL_ERROR_WANT_WRITE) {
      if (co_await WaitForSsl(fd, error, deadline)) {
        co_return Result::fail(runtime::IoError{0, true});
      }
      continue;
    }
    co_return Result::fail(
        runtime::IoError{error == SSL_ERROR_SYSCALL ? errno : EIO, false});
  }
  co_return Result::ok(true);
}

}  // namespace ronfire
