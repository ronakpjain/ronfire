/** @file tls.cpp @brief PEM context setup, ALPN selection, and SSL coroutine I/O. */

#include "tls.h"

#include <openssl/err.h>
#include <poll.h>

#include <algorithm>
#include <cerrno>
#include <climits>
#include <cstdint>
#include <optional>
#include <string>
#include <utility>

namespace ronfire {
namespace {

/**
 * @param prefix Operation description for the diagnostic.
 * @return A message containing the next queued OpenSSL error, if any.
 */
std::string TlsError(const std::string& prefix) {
  const unsigned long code = ERR_get_error();
  if (code == 0) {
    return prefix;
  }
  char text[256];
  ERR_error_string_n(code, text, sizeof(text));
  return prefix + ": " + text;
}

/**
 * @brief Selects the first server-preferred protocol also offered by the client.
 * @param selected Receives the selected wire protocol.
 * @param selected_length Receives its length in bytes.
 * @param wire Length-prefixed server protocol list held by TlsContext.
 * @param offered Length-prefixed client protocol list.
 * @param offered_length Client list size.
 * @return Whether a protocol was selected.
 */
bool SelectAlpn(const unsigned char** selected, unsigned char* selected_length,
                const std::string& wire, const unsigned char* offered,
                unsigned int offered_length) {
  unsigned char* chosen = nullptr;
  if (SSL_select_next_proto(
          &chosen, selected_length,
          reinterpret_cast<const unsigned char*>(wire.data()),
          static_cast<unsigned int>(wire.size()), offered, offered_length) !=
      OPENSSL_NPN_NEGOTIATED) {
    return false;
  }
  *selected = chosen;
  return true;
}

/**
 * @brief OpenSSL ALPN callback that leaves an unsupported client list alone.
 */
int AlpnSelect(SSL* /*ssl*/, const unsigned char** out,
               unsigned char* outlen, const unsigned char* in,
               unsigned int inlen, void* arg) {
  const auto* wire = static_cast<const std::string*>(arg);
  if (wire == nullptr || !SelectAlpn(out, outlen, *wire, in, inlen)) {
    // No overlap: complete without an ALPN result so HTTP/1.x can continue.
    return SSL_TLSEXT_ERR_NOACK;
  }
  return SSL_TLSEXT_ERR_OK;
}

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

runtime::Expected<std::shared_ptr<TlsContext>, std::string> TlsContext::make(
    const std::string& cert_path, const std::string& key_path,
    bool enable_http2) {
  using Result = runtime::Expected<std::shared_ptr<TlsContext>, std::string>;
  auto result = std::shared_ptr<TlsContext>(new TlsContext());
  result->context_ = SSL_CTX_new(TLS_server_method());
  if (result->context_ == nullptr) {
    return Result::fail(TlsError("TLS context setup failed"));
  }
  ERR_clear_error();
  if (SSL_CTX_set_min_proto_version(result->context_, TLS1_2_VERSION) != 1) {
    return Result::fail(TlsError("TLS version setup failed"));
  }
  SSL_CTX_set_options(result->context_,
                      SSL_OP_NO_COMPRESSION | SSL_OP_CIPHER_SERVER_PREFERENCE);
  SSL_CTX_set_mode(result->context_,
                   SSL_MODE_ENABLE_PARTIAL_WRITE |
                       SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER);
  if (SSL_CTX_use_certificate_chain_file(result->context_,
                                         cert_path.c_str()) != 1) {
    return Result::fail(TlsError("cannot load TLS certificate"));
  }
  if (SSL_CTX_use_PrivateKey_file(result->context_, key_path.c_str(),
                                  SSL_FILETYPE_PEM) != 1) {
    return Result::fail(TlsError("cannot load TLS private key"));
  }
  if (SSL_CTX_check_private_key(result->context_) != 1) {
    return Result::fail(TlsError("TLS private key does not match certificate"));
  }

  const auto add = [&result](const char* protocol) {
    result->alpn_wire_.push_back(static_cast<char>(std::char_traits<char>::length(protocol)));
    result->alpn_wire_.append(protocol);
  };
  if (enable_http2) {
    add("h2");
  }
  add("http/1.1");
  SSL_CTX_set_alpn_select_cb(result->context_, AlpnSelect, &result->alpn_wire_);
  return Result::ok(std::move(result));
}

TlsContext::~TlsContext() {
  if (context_ != nullptr) {
    SSL_CTX_free(context_);
  }
}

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
