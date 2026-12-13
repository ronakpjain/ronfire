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
 * @brief Public P-256 coordinates for an ES256 JSON Web Key.
 *
 * Only the members required by RFC 7638 are retained. Coordinates are always
 * encoded from fixed-width 32-byte values so JWKs interoperate with strict
 * peers that reject shortened integers.
 */
struct EcPublicJwk {
  std::string x; ///< Base64url X coordinate; 32 bytes when decoded.
  std::string y; ///< Base64url Y coordinate; 32 bytes when decoded.

  /**
   * @brief Returns the RFC 7638 canonical JSON for this public key.
   *
   * Members appear in lexicographic order (@c crv, @c kty, @c x, @c y) with no
   * whitespace and no optional members. This exact byte sequence, not a
   * re-serialization that adds @c alg or @c kid, is what RFC 7638 hashes.
   *
   * @return Canonical JSON text.
   */
  std::string canonical_json() const;

  /**
   * @brief Computes the RFC 7638 JWK thumbprint.
   * @return Base64url(SHA-256(canonical_json())), or an OpenSSL diagnostic.
   */
  runtime::Expected<std::string, std::string> thumbprint() const;
};

/**
 * @brief Flattened JWS parts for an RFC 8555 request body.
 *
 * All three members are base64url text, so json() can concatenate them
 * without JSON escaping. The protected header itself is supplied by the
 * caller and is not parsed or replayed here.
 */
struct FlattenedJws {
  std::string protected_b64; ///< Base64url of the caller's protected header.
  std::string payload_b64;   ///< Base64url payload; empty for POST-as-GET.
  std::string signature_b64; ///< Base64url raw 64-byte R||S signature.

  /**
   * @brief Returns the flattened JWS JSON object used as an ACME body.
   * @return JSON text containing @c protected, @c payload, and @c signature.
   */
  std::string json() const;
};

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

  /** @param other Key whose ownership is shared. */
  Es256Key(const Es256Key& other) = default;

  /**
   * @param other Key whose ownership is shared after releasing the old key.
   * @return This key handle.
   */
  Es256Key& operator=(const Es256Key& other) = default;

  /** @param other Key handle to take ownership from. */
  Es256Key(Es256Key&& other) noexcept = default;

  /**
   * @param other Key handle to take ownership from after releasing the old key.
   * @return This key handle.
   */
  Es256Key& operator=(Es256Key&& other) noexcept = default;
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
   * @brief Extracts the fixed-width public coordinates for a JWK.
   * @return The public JWK, or an OpenSSL diagnostic.
   */
  runtime::Expected<EcPublicJwk, std::string> public_jwk() const;

  /**
   * @brief Signs a payload as a flattened ES256 JWS.
   *
   * The signature input is exactly
   * @c base64url(protected)||'.'||base64url(payload), as required by RFC 7515.
   * OpenSSL produces a DER ECDSA signature internally; this function converts
   * it to the raw 64-byte R||S form that RFC 7518 and RFC 8555 require.
   *
   * The caller owns the protected header contents and must include the ACME
   * fields for the request (for example @c alg=ES256, @c nonce, @c url, and
   * exactly one of @c jwk or @c kid). This function only base64url-encodes the
   * header; it deliberately does not depend on a general JSON parser. An empty
   * payload is valid and represents a POST-as-GET request.
   *
   * @param protected_header_json Borrowed JSON object text for the protected
   *        header; it must remain valid only for the call.
   * @param payload Borrowed payload bytes; may be empty.
   * @return JWS parts, or an OpenSSL diagnostic.
   */
  runtime::Expected<FlattenedJws, std::string> sign_jws(
      std::string_view protected_header_json, std::string_view payload) const;

  /**
   * @return The borrowed OpenSSL key owned by this object; never freed by the
   *         caller and valid only while this object is alive.
   */
  const EVP_PKEY* native_handle() const noexcept { return key_.get(); }

 private:
  Es256Key() = default;

  friend runtime::Expected<std::string, std::string> make_csr_der(
      const Es256Key& key, const std::vector<std::string>& dns_names);

  std::shared_ptr<EVP_PKEY> key_; ///< Account or certificate signing key reference.
};

/**
 * @brief Creates a DER-encoded PKCS#10 certificate request for ACME finalize.
 *
 * The request has an empty subject and carries every name as a @c dNSName in
 * a critical-free subjectAltName extension, which is how RFC 8555 section 7.4
 * communicates the identifiers being authorized. The request is signed with
 * the key using ECDSA/SHA-256. An empty name list is rejected, as are
 * duplicate or syntactically unusable DNS names; a single leading @c *. label
 * is allowed for wildcard certificates.
 *
 * The caller owns the returned DER bytes. No ACME order state is stored or
 * derived here, so the same helper can be used for any finalize request.
 *
 * @param key Borrowed ES256 key that signs the request and is not retained.
 * @param dns_names Borrowed identifiers in the order they should be encoded.
 * @return DER bytes, or a diagnostic for invalid names or OpenSSL failures.
 */
runtime::Expected<std::string, std::string> make_csr_der(
    const Es256Key& key, const std::vector<std::string>& dns_names);

}  // namespace ronfire::acme
