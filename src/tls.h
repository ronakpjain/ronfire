/** @file tls.h @brief Server-side TLS contexts and non-blocking SSL I/O. */

#pragma once

#include <openssl/ssl.h>

#include <memory>
#include <optional>
#include <string>

#include "runtime/io.h"
#include "runtime/loop.h"
#include "runtime/task.h"

namespace ronfire {

/**
 * @brief Owns a server TLS configuration loaded from PEM files.
 *
 * The context negotiates TLS 1.2 or newer and advertises HTTP/2 through ALPN
 * when enabled. Instances are immutable after construction and may be shared
 * by all accepted connections on the event-loop thread.
 */
class TlsContext {
 public:
  /**
   * @brief Loads a certificate chain and private key and configures ALPN.
   * @param cert_path PEM certificate chain file.
   * @param key_path PEM private key file; the key must match the certificate.
   * @param enable_http2 Whether to advertise and accept the @c h2 protocol.
   * @return An owning context, or a diagnostic naming the failed operation.
   */
  static runtime::Expected<std::shared_ptr<TlsContext>, std::string> make(
      const std::string& cert_path, const std::string& key_path,
      bool enable_http2);

  ~TlsContext();
  TlsContext(const TlsContext&) = delete;
  TlsContext& operator=(const TlsContext&) = delete;

  /** @return The OpenSSL context borrowed by new server sessions. */
  SSL_CTX* context() const noexcept { return context_; }

 private:
  TlsContext() = default;

  SSL_CTX* context_ = nullptr;
  std::string alpn_wire_; ///< Length-prefixed protocol list for OpenSSL.
};

/**
 * @brief Returns the ALPN protocol selected during a completed handshake.
 * @param ssl Session owned by the connection.
 * @return @c h2, @c http/1.1, or an empty string when no protocol was chosen.
 */
std::string tls_selected_protocol(SSL* ssl);

/**
 * @brief Runs a non-blocking server handshake.
 *
 * Waits for socket readiness without blocking the event loop. Does not take
 * ownership of the descriptor or session.
 *
 * @param ssl Server session previously associated with @p fd.
 * @param fd Connected non-blocking TCP descriptor.
 * @param deadline Absolute handshake deadline.
 * @return True on success, or a diagnostic for a TLS or timeout failure.
 */
runtime::Task<runtime::Expected<bool, std::string>> tls_accept(
    SSL* ssl, int fd, runtime::TimePoint deadline);

/**
 * @brief Reads decrypted bytes, retrying when OpenSSL needs socket readiness.
 * @param ssl Established session.
 * @param fd Borrowed non-blocking descriptor associated with @p ssl.
 * @param buffer Destination that must remain valid until the task completes.
 * @param capacity Maximum plaintext bytes to read.
 * @param deadline Absolute readiness deadline, or @c nullopt to wait forever.
 * @return A task yielding the byte count (zero at end of stream) or an error.
 */
runtime::Task<runtime::Expected<ssize_t>> tls_read(
    SSL* ssl, int fd, char* buffer, std::size_t capacity,
    std::optional<runtime::TimePoint> deadline);

/**
 * @brief Writes all plaintext bytes through an established TLS session.
 * @param ssl Established session.
 * @param fd Borrowed non-blocking descriptor associated with @p ssl.
 * @param buffer Source bytes that must remain valid until the task completes.
 * @param length Number of plaintext bytes to write.
 * @param deadline Absolute readiness deadline, or @c nullopt to wait forever.
 * @return A task yielding true on success or an error; a failed write may have
 *         sent part of the input.
 */
runtime::Task<runtime::Expected<bool>> tls_write_all(
    SSL* ssl, int fd, const char* buffer, std::size_t length,
    std::optional<runtime::TimePoint> deadline);

}  // namespace ronfire
