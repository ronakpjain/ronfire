/** @file tls.cpp @brief PEM context setup, ALPN selection, and SSL coroutine I/O. */

#include "tls.h"

#include <openssl/err.h>
#include <openssl/x509_vfy.h>
#include <openssl/x509v3.h>
#include <poll.h>

#include <algorithm>
#include <cerrno>
#include <climits>
#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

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
 * @brief OpenSSL SNI callback that switches to a configured host context.
 *
 * Every named context carries the same ALPN list, so a context change does not
 * alter protocol negotiation. Unknown names fall back to the default identity
 * when one is configured; otherwise the handshake is rejected rather than
 * presenting an unrelated certificate.
 *
 * @param ssl Session whose ClientHello is being processed.
 * @param alert Receives an optional alert code when returning a fatal error.
 * @param arg Borrowed #TlsContextStore that owns the configured contexts.
 * @return An OpenSSL extension result.
 */
int SelectSni(SSL* ssl, int* /*alert*/, void* arg) {
  const auto* store = static_cast<const TlsContextStore*>(arg);
  const char* name = SSL_get_servername(ssl, TLSEXT_NAMETYPE_host_name);
  const TlsContext* selected =
      name != nullptr ? store->find(name) : nullptr;
  if (selected == nullptr) {
    return store->has_default() ? SSL_TLSEXT_ERR_OK
                                : SSL_TLSEXT_ERR_ALERT_FATAL;
  }
  if (SSL_set_SSL_CTX(ssl, selected->context()) == nullptr) {
    return SSL_TLSEXT_ERR_ALERT_FATAL;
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

runtime::Expected<std::string, std::string> NormalizeDnsName(
    std::string_view name) {
  using Result = runtime::Expected<std::string, std::string>;
  if (name.empty()) {
    return Result::fail("TLS hostname is empty");
  }
  std::string normalized;
  normalized.reserve(name.size());
  for (const char raw : name) {
    const unsigned char byte = static_cast<unsigned char>(raw);
    if (byte <= 0x20 || byte == 0x7f) {
      return Result::fail("TLS hostname contains whitespace or a control byte");
    }
    normalized.push_back(raw >= 'A' && raw <= 'Z'
                             ? static_cast<char>(raw + ('a' - 'A'))
                             : raw);
  }
  if (normalized.back() == '.') {
    normalized.pop_back();
  }
  if (normalized.empty()) {
    return Result::fail("TLS hostname is empty");
  }
  if (normalized.size() > 253) {
    return Result::fail("TLS hostname is longer than 253 bytes");
  }
  if (normalized.find('*') != std::string::npos) {
    return Result::fail(
        "TLS hostname must be an exact DNS name without a wildcard");
  }
  std::size_t label_begin = 0;
  for (;;) {
    const std::size_t dot = normalized.find('.', label_begin);
    const std::size_t label_end =
        dot == std::string::npos ? normalized.size() : dot;
    const std::size_t length = label_end - label_begin;
    if (length == 0 || length > 63) {
      return Result::fail("TLS hostname has an empty or oversized label: " +
                          normalized);
    }
    for (std::size_t i = label_begin; i < label_end; ++i) {
      const char c = normalized[i];
      const bool alnum = (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9');
      if (!alnum && c != '-') {
        return Result::fail("TLS hostname has an invalid character: " +
                            normalized);
      }
      if (c == '-' && (i == label_begin || i + 1 == label_end)) {
        return Result::fail("TLS hostname label starts or ends with '-': " +
                            normalized);
      }
    }
    if (dot == std::string::npos) {
      break;
    }
    label_begin = dot + 1;
  }
  return Result::ok(std::move(normalized));
}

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

bool TlsContext::matches_hostname(const std::string& hostname) const {
  X509* certificate = SSL_CTX_get0_certificate(context_);
  if (certificate == nullptr) {
    return false;
  }
  std::unique_ptr<X509_STORE, decltype(&X509_STORE_free)> store(
      X509_STORE_new(), &X509_STORE_free);
  if (!store) {
    return false;
  }
  if (X509_STORE_add_cert(store.get(), certificate) != 1) {
    return false;
  }
  std::unique_ptr<X509_STORE_CTX, decltype(&X509_STORE_CTX_free)> verify(
      X509_STORE_CTX_new(), &X509_STORE_CTX_free);
  if (!verify) {
    return false;
  }
  if (X509_STORE_CTX_init(verify.get(), store.get(), certificate, nullptr) !=
      1) {
    return false;
  }
  X509_VERIFY_PARAM* param = X509_STORE_CTX_get0_param(verify.get());
  if (param == nullptr) {
    return false;
  }
  if (X509_VERIFY_PARAM_set_flags(
          param, X509_V_FLAG_PARTIAL_CHAIN | X509_V_FLAG_NO_CHECK_TIME) != 1) {
    return false;
  }
  X509_VERIFY_PARAM_set_hostflags(
      param, X509_CHECK_FLAG_NO_PARTIAL_WILDCARDS |
                 X509_CHECK_FLAG_NEVER_CHECK_SUBJECT);
  if (X509_VERIFY_PARAM_set1_host(param, hostname.c_str(), hostname.size()) !=
      1) {
    return false;
  }
  return X509_verify_cert(verify.get()) == 1;
}

runtime::Expected<std::shared_ptr<TlsContextStore>, std::string>
TlsContextStore::make(const std::vector<TlsIdentity>& identities,
                      bool enable_http2) {
  using Result = runtime::Expected<std::shared_ptr<TlsContextStore>, std::string>;
  auto store = std::shared_ptr<TlsContextStore>(new TlsContextStore());
  for (const TlsIdentity& identity : identities) {
    const bool is_default = identity.hostname.empty();
    std::string hostname;
    if (!is_default) {
      auto normalized = NormalizeDnsName(identity.hostname);
      if (!normalized.has_value()) {
        return Result::fail(normalized.error());
      }
      hostname = std::move(normalized.value());
      if (store->named_.find(hostname) != store->named_.end()) {
        return Result::fail("duplicate TLS hostname: " + hostname);
      }
    } else if (store->default_ != nullptr) {
      return Result::fail("duplicate default TLS identity");
    }

    auto created =
        TlsContext::make(identity.cert_path, identity.key_path, enable_http2);
    if (!created.has_value()) {
      return Result::fail(
          (is_default ? std::string() : "TLS identity for " + hostname + ": ") +
          created.error());
    }
    auto context = std::move(created.value());
    if (!is_default && !context->matches_hostname(hostname)) {
      return Result::fail("TLS certificate does not match hostname: " +
                          hostname);
    }

    if (is_default) {
      store->default_ = context;
      store->initial_ = std::move(context);
    } else {
      if (store->initial_ == nullptr) {
        store->initial_ = context;
      }
      store->named_.emplace(std::move(hostname), std::move(context));
    }
  }
  if (store->initial_ == nullptr) {
    return Result::fail("no TLS certificate configured");
  }
  const auto install = [&store](const TlsContext& context) {
    SSL_CTX_set_tlsext_servername_callback(context.context(), SelectSni);
    SSL_CTX_set_tlsext_servername_arg(context.context(), store.get());
  };
  if (store->default_ != nullptr) {
    install(*store->default_);
  }
  for (const auto& entry : store->named_) {
    install(*entry.second);
  }
  return Result::ok(std::move(store));
}

const TlsContext* TlsContextStore::find(std::string_view hostname) const {
  auto normalized = NormalizeDnsName(hostname);
  if (!normalized.has_value()) {
    return nullptr;
  }
  const auto entry = named_.find(normalized.value());
  return entry == named_.end() ? nullptr : entry->second.get();
}

bool TlsContextStore::serves_hostname(std::string_view hostname) const {
  auto normalized = NormalizeDnsName(hostname);
  if (!normalized.has_value()) {
    return false;
  }
  if (named_.find(normalized.value()) != named_.end()) {
    return true;
  }
  return default_ != nullptr && default_->matches_hostname(normalized.value());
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
