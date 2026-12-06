/** @file tls.h @brief Server-side TLS contexts and non-blocking SSL I/O. */

#pragma once

#include <openssl/ssl.h>

#include <map>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "runtime/io.h"
#include "runtime/loop.h"
#include "runtime/task.h"

namespace ronfire {

/**
 * @brief One PEM certificate/key pair and the exact DNS name it serves.
 *
 * An empty @ref hostname denotes the default identity used when a client sends
 * no Server Name Indication (SNI) or requests an unknown name. At most one
 * default identity may be configured.
 */
struct TlsIdentity {
  std::string hostname;      ///< Exact DNS name, or empty for the default.
  std::string cert_path;     ///< PEM certificate chain file.
  std::string key_path;      ///< PEM private key file.
};

/**
 * @brief One in-memory PEM certificate/key pair and its exact DNS name.
 *
 * An empty @ref hostname denotes the default identity used when a client sends
 * no Server Name Indication (SNI) or requests an unknown name. At most one
 * default identity may be configured. The certificate chain must start with
 * the leaf certificate and the private key must be unencrypted PEM.
 */
struct TlsPemIdentity {
  std::string hostname; ///< Exact DNS name, or empty for the default.
  std::string cert_pem; ///< PEM certificate chain bytes.
  std::string key_pem;  ///< PEM private key bytes.
};

/**
 * @brief Validates and normalizes an exact DNS name used for SNI selection.
 *
 * ASCII letters are lowercased and one trailing dot is removed. Wildcards,
 * whitespace, empty labels, labels longer than 63 bytes, names longer than 253
 * bytes, and characters outside letters, digits, and hyphens are rejected.
 * This intentionally matches exact hostnames only; configure a concrete name
 * even when the certificate itself contains a wildcard subject alternative
 * name.
 *
 * @param name Hostname supplied on the command line or in a TLS ClientHello.
 * @return The normalized name, or a diagnostic describing why it is rejected.
 */
runtime::Expected<std::string, std::string> NormalizeDnsName(
    std::string_view name);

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

  /**
   * @brief Loads a PEM chain and private key from memory and configures ALPN.
   *
   * The certificate text must contain only PEM certificate blocks, with the
   * leaf first. Every certificate is installed so the complete chain is sent.
   * The key must be an unencrypted PEM private key matching the leaf.
   *
   * @param cert_chain_pem PEM certificate chain bytes.
   * @param private_key_pem PEM private key bytes.
   * @param enable_http2 Whether to advertise and accept the @c h2 protocol.
   * @return An owning context, or a diagnostic naming the failed operation.
   */
  static runtime::Expected<std::shared_ptr<TlsContext>, std::string>
  make_from_pem(const std::string& cert_chain_pem,
                const std::string& private_key_pem, bool enable_http2);

  ~TlsContext();
  TlsContext(const TlsContext&) = delete;
  TlsContext& operator=(const TlsContext&) = delete;

  /** @return The OpenSSL context borrowed by new server sessions. */
  SSL_CTX* context() const noexcept { return context_; }

  /**
   * @brief Checks the loaded leaf certificate against an exact DNS name.
   *
   * Matching uses subject alternative names only and permits a standard
   * whole-label wildcard but not partial wildcards. The subject common name is
   * deliberately ignored so configured certificate checks do not depend on
   * legacy CN fallback behavior.
   *
   * @param hostname Normalized DNS name without a trailing dot.
   * @return Whether a certificate subject alternative name matches
   *         @p hostname.
   */
  bool matches_hostname(const std::string& hostname) const;

 private:
  TlsContext() = default;

  /**
   * @brief Creates an empty context with the shared TLS and ALPN defaults.
   * @param enable_http2 Whether to advertise and accept the @c h2 protocol.
   * @return A configured context before certificate material is installed.
   */
  static runtime::Expected<std::shared_ptr<TlsContext>, std::string> create(
      bool enable_http2);

  SSL_CTX* context_ = nullptr;
  std::string alpn_wire_; ///< Length-prefixed protocol list for OpenSSL.
};

/**
 * @brief Owns the default and per-host TLS identities selected by SNI.
 *
 * Every identity gets its own @c SSL_CTX with the same TLS version, options,
 * and ALPN offer, so switching contexts during a handshake does not change
 * protocol negotiation. The store must outlive every @c SSL created from
 * @ref initial_context because the SNI callback receives a borrowed pointer to
 * it.
 *
 * A client that sends no SNI, or a name that is not configured, uses the
 * default identity when one exists. When only named identities are configured,
 * such handshakes fail instead of presenting an unrelated certificate.
 */
class TlsContextStore {
 public:
  /**
   * @brief Loads every configured identity and installs the SNI selector.
   * @param identities Default and named PEM identities. Hostnames are
   *                   normalized; duplicate names are rejected.
   * @param enable_http2 Whether every context advertises and accepts @c h2.
   * @return An owning store, or a diagnostic naming the failed operation.
   */
  static runtime::Expected<std::shared_ptr<TlsContextStore>, std::string> make(
      const std::vector<TlsIdentity>& identities, bool enable_http2);

  /**
   * @brief Builds every identity from in-memory PEM bytes and installs SNI.
   *
   * Hostname normalization, duplicate rejection, certificate-hostname checks,
   * and ALPN configuration are identical to the file-backed overload.
   *
   * @param identities Default and named PEM identities. Hostnames are
   *                   normalized; duplicate names are rejected.
   * @param enable_http2 Whether every context advertises and accepts @c h2.
   * @return An owning store, or a diagnostic naming the failed operation.
   */
  static runtime::Expected<std::shared_ptr<TlsContextStore>, std::string>
  make_from_pem(const std::vector<TlsPemIdentity>& identities,
                bool enable_http2);

  TlsContextStore(const TlsContextStore&) = delete;
  TlsContextStore& operator=(const TlsContextStore&) = delete;

  /** @return The context new sessions start with, or @c nullptr when empty. */
  const TlsContext* initial_context() const noexcept { return initial_.get(); }

  /**
   * @brief Selects the configured identity for an SNI hostname.
   * @param hostname Raw ClientHello name; normalization is applied here.
   * @return The matching context, or @c nullptr for an absent or unknown name.
   */
  const TlsContext* find(std::string_view hostname) const;

  /**
   * @brief Reports whether a certificate is configured for an exact hostname.
   *
   * Named identities are matched directly. The default identity is matched
   * against its certificate subject alternative names, so a hostname covered
   * by a SAN counts as served. Common-name matching is not used.
   *
   * @param hostname Raw DNS name; normalization is applied here.
   * @return Whether the store can present a certificate for @p hostname.
   */
  bool serves_hostname(std::string_view hostname) const;

  /** @return Whether a context exists for clients that send no usable SNI. */
  bool has_default() const noexcept { return default_ != nullptr; }

 private:
  TlsContextStore() = default;

  /** @brief One loaded context paired with its unnormalized hostname. */
  struct LoadedIdentity {
    std::string hostname;                ///< Empty for the default identity.
    std::shared_ptr<TlsContext> context; ///< Loaded certificate context.
  };

  /**
   * @brief Validates loaded identities, installs SNI, and selects defaults.
   * @param identities Loaded contexts with raw hostnames.
   * @return An owning store, or a diagnostic for duplicate or mismatched
   *         identities.
   */
  static runtime::Expected<std::shared_ptr<TlsContextStore>, std::string>
  assemble(std::vector<LoadedIdentity> identities);

  std::shared_ptr<TlsContext> initial_; ///< Context borrowed by @c SSL_new.
  std::shared_ptr<TlsContext> default_; ///< Fallback for unknown or absent SNI.
  std::map<std::string, std::shared_ptr<TlsContext>> named_; ///< Exact names.
};

/**
 * @brief Event-loop-local holder for the current TLS identity snapshot.
 *
 * A connection acceptor copies @ref current() and keeps that shared pointer in
 * its connection task. Renewal can then call @ref swap with a newly built
 * store: already accepted connections retain the old store for the lifetime of
 * their handshake and session, while newly accepted connections observe the
 * replacement. No locking is provided; all calls must occur on the event-loop
 * thread.
 */
class TlsContextSnapshot {
 public:
  /** @param initial Initial store, or an empty snapshot when null. */
  explicit TlsContextSnapshot(
      std::shared_ptr<const TlsContextStore> initial = nullptr);

  /**
   * @brief Copies the currently visible store.
   * @return The current shared owner, or an empty pointer for no TLS store.
   */
  std::shared_ptr<const TlsContextStore> current() const noexcept;

  /**
   * @brief Replaces the visible store and returns the previous owner.
   * @param next New store to publish; null clears the snapshot.
   * @return The previously visible store.
   */
  std::shared_ptr<const TlsContextStore> swap(
      std::shared_ptr<const TlsContextStore> next) noexcept;

 private:
  std::shared_ptr<const TlsContextStore> current_; ///< Visible store owner.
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
