/** @file tls_internal.h @brief Shared implementation details for TLS sources. */

#pragma once

#include <openssl/err.h>

#include <string>

namespace ronfire {
namespace internal {

/**
 * @param prefix Operation description for the diagnostic.
 * @return A message containing the next queued OpenSSL error, if any.
 */
inline std::string TlsError(const std::string& prefix) {
  const unsigned long code = ERR_get_error();
  if (code == 0) {
    return prefix;
  }
  char text[256];
  ERR_error_string_n(code, text, sizeof(text));
  return prefix + ": " + text;
}

}  // namespace internal
}  // namespace ronfire
