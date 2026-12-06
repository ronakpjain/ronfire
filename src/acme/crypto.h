/** @file acme/crypto.h @brief ES256 key material and encoding primitives for ACME. */

#pragma once

#include <openssl/evp.h>

#include <cstdint>
#include <memory>
#include <string>
#include <string_view>
#include <vector>

#include "runtime/io.h"

namespace ronfire::acme {

/**
 * @brief Encodes bytes as unpadded base64url per RFC 4648 section 5.
 *
 * The input is treated as opaque bytes, so binary values such as JWK
 * coordinates and JWS signatures are encoded without ambiguity.
 *
 * @param bytes Borrowed byte sequence; it may contain NUL bytes.
 * @return Canonical unpadded base64url text.
 */
std::string base64url_encode(std::string_view bytes);

/**
 * @brief Decodes unpadded base64url text per RFC 4648 section 5.
 *
 * Padding is rejected: JOSE values omit it, and accepting both forms would
 * make encodings non-canonical. This function does not interpret the bytes.
 *
 * @param text Borrowed ASCII text.
 * @return Decoded bytes, or a diagnostic for padding, alphabet, or length
 *         errors.
 */
runtime::Expected<std::vector<std::uint8_t>, std::string> base64url_decode(
    std::string_view text);

/**
 * @brief Owns an ES256 (ECDSA P-256) private key through shared ownership.
 *
 * The key is always P-256 and is suitable for ES256 JWS signing and ACME
 * finalize CSRs. Copies share the same immutable key material and keep it
 * alive; the last copy releases it. The native handle is borrowed from the
 * owning object. PEM import accepts the first unencrypted private key in the
 * input and rejects keys on any other curve so a caller cannot accidentally
 * label a non-ES256 key as ES256.
 */
class Es256Key {
 public:
  /**
   * @brief Generates a fresh P-256 private key.
   * @return An owned key, or an OpenSSL diagnostic.
   */
  static runtime::Expected<Es256Key, std::string> generate();

  /**
   * @brief Loads the first private key from unencrypted PEM text.
   *
   * PKCS#8 and traditional EC private-key PEM blocks are accepted because
   * OpenSSL performs the parsing. Encrypted or non-P-256 keys are rejected.
   *
   * @param pem Borrowed PEM text remaining valid only for the call.
   * @return An owned key, or a diagnostic for malformed or unsupported input.
   */
  static runtime::Expected<Es256Key, std::string> from_pem(std::string_view pem);

  Es256Key(const Es256Key&) = default;
  Es256Key& operator=(const Es256Key&) = default;
  Es256Key(Es256Key&&) noexcept = default;
  Es256Key& operator=(Es256Key&&) noexcept = default;
  ~Es256Key() = default;

  /**
   * @brief Serializes the private key as unencrypted PKCS#8 PEM.
   *
   * The returned text contains private key material and must be protected by
   * the caller. The writer uses the existing OpenSSL PEM APIs and adds no
   * passphrase or file handling of its own.
   *
   * @return PEM text, or an OpenSSL diagnostic.
   */
  runtime::Expected<std::string, std::string> to_pem() const;

  /**
   * @return The borrowed OpenSSL key owned by this object; never freed by the
   *         caller and valid only while this object is alive.
   */
  const EVP_PKEY* native_handle() const noexcept { return key_.get(); }

 private:
  Es256Key() = default;

  std::shared_ptr<EVP_PKEY> key_;
};

}  // namespace ronfire::acme
