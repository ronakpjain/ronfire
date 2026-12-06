/** @file acme/crypto.cpp @brief ES256 key material and encoding primitives. */

#include "acme/crypto.h"

#include <openssl/bio.h>
#include <openssl/bn.h>
#include <openssl/core_names.h>
#include <openssl/ec.h>
#include <openssl/ecdsa.h>
#include <openssl/err.h>
#include <openssl/pem.h>

#include <climits>
#include <string>
#include <utility>
#include <vector>

namespace ronfire::acme {
namespace {

using BytesResult = runtime::Expected<std::vector<std::uint8_t>, std::string>;
using StringResult = runtime::Expected<std::string, std::string>;

/** @return The first queued OpenSSL error appended to @p prefix. */
std::string CryptoError(const std::string& prefix) {
  const unsigned long code = ERR_get_error();
  if (code == 0) {
    return prefix;
  }
  char text[256];
  ERR_error_string_n(code, text, sizeof(text));
  return prefix + ": " + text;
}

/**
 * @brief Confirms that a key is an EC key on the NIST P-256 curve.
 * @param key Borrowed OpenSSL key.
 * @param error Receives a diagnostic when the key is unsuitable.
 * @return True when the key can be used for ES256.
 */
bool IsP256(EVP_PKEY* key, std::string* error) {
  if (key == nullptr) {
    *error = "key is empty";
    return false;
  }
  if (EVP_PKEY_base_id(key) != EVP_PKEY_EC) {
    *error = "key is not an EC key";
    return false;
  }
  char group[80];
  std::size_t group_length = 0;
  if (EVP_PKEY_get_group_name(key, group, sizeof(group), &group_length) != 1) {
    *error = CryptoError("cannot determine EC group");
    return false;
  }
  const std::string_view name(group, group_length);
  if (name != "prime256v1" && name != "P-256") {
    *error = "key is not on the P-256 curve";
    return false;
  }
  return true;
}

/**
 * @brief Computes a SHA-256 digest over arbitrary bytes.
 * @param data Borrowed bytes that may contain NUL values.
 * @return The 32-byte digest, or an OpenSSL diagnostic.
 */
StringResult Sha256(std::string_view data) {
  unsigned char digest[EVP_MAX_MD_SIZE];
  unsigned int length = 0;
  const void* input = data.empty() ? "" : data.data();
  if (EVP_Digest(input, data.size(), digest, &length, EVP_sha256(), nullptr) !=
      1) {
    return StringResult::fail(CryptoError("cannot compute SHA-256"));
  }
  return StringResult::ok(
      std::string(reinterpret_cast<const char*>(digest), length));
}

/**
 * @brief Converts an OpenSSL DER ECDSA signature to raw fixed-width R||S.
 * @param der Borrowed DER signature.
 * @param length DER length in bytes.
 * @return 64 bytes for P-256, or a diagnostic.
 */
StringResult EncodeRawSignature(const unsigned char* der, std::size_t length) {
  if (length > static_cast<std::size_t>(LONG_MAX)) {
    return StringResult::fail("ECDSA signature is too large");
  }
  const unsigned char* cursor = der;
  std::unique_ptr<ECDSA_SIG, decltype(&ECDSA_SIG_free)> signature(
      d2i_ECDSA_SIG(nullptr, &cursor, static_cast<long>(length)),
      &ECDSA_SIG_free);
  if (!signature || cursor != der + length) {
    return StringResult::fail("cannot parse the ECDSA signature");
  }
  const BIGNUM* r = nullptr;
  const BIGNUM* s = nullptr;
  ECDSA_SIG_get0(signature.get(), &r, &s);
  if (r == nullptr || s == nullptr) {
    return StringResult::fail("ECDSA signature has no R or S value");
  }
  unsigned char raw[64];
  if (BN_bn2binpad(r, raw, 32) != 32 ||
      BN_bn2binpad(s, raw + 32, 32) != 32) {
    return StringResult::fail("ECDSA signature does not fit P-256");
  }
  return StringResult::ok(
      std::string(reinterpret_cast<const char*>(raw), sizeof(raw)));
}

}  // namespace

std::string base64url_encode(std::string_view bytes) {
  static constexpr char kAlphabet[] =
      "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
  const auto* data = reinterpret_cast<const unsigned char*>(bytes.data());
  const std::size_t length = bytes.size();
  std::string encoded;
  encoded.reserve((length * 4 + 2) / 3);
  std::size_t offset = 0;
  while (offset + 3 <= length) {
    const std::uint32_t value = (static_cast<std::uint32_t>(data[offset]) << 16) |
                                (static_cast<std::uint32_t>(data[offset + 1]) << 8) |
                                static_cast<std::uint32_t>(data[offset + 2]);
    encoded.push_back(kAlphabet[(value >> 18) & 0x3F]);
    encoded.push_back(kAlphabet[(value >> 12) & 0x3F]);
    encoded.push_back(kAlphabet[(value >> 6) & 0x3F]);
    encoded.push_back(kAlphabet[value & 0x3F]);
    offset += 3;
  }
  const std::size_t remaining = length - offset;
  if (remaining == 1) {
    const std::uint32_t value = static_cast<std::uint32_t>(data[offset]) << 16;
    encoded.push_back(kAlphabet[(value >> 18) & 0x3F]);
    encoded.push_back(kAlphabet[(value >> 12) & 0x3F]);
  } else if (remaining == 2) {
    const std::uint32_t value =
        (static_cast<std::uint32_t>(data[offset]) << 16) |
        (static_cast<std::uint32_t>(data[offset + 1]) << 8);
    encoded.push_back(kAlphabet[(value >> 18) & 0x3F]);
    encoded.push_back(kAlphabet[(value >> 12) & 0x3F]);
    encoded.push_back(kAlphabet[(value >> 6) & 0x3F]);
  }
  return encoded;
}

BytesResult base64url_decode(std::string_view text) {
  if (text.size() % 4 == 1) {
    return BytesResult::fail("invalid base64url length");
  }
  std::vector<std::uint8_t> decoded;
  decoded.reserve((text.size() * 3) / 4);
  std::uint32_t accumulator = 0;
  int bits = 0;
  for (const char character : text) {
    int value = -1;
    if (character >= 'A' && character <= 'Z') {
      value = character - 'A';
    } else if (character >= 'a' && character <= 'z') {
      value = character - 'a' + 26;
    } else if (character >= '0' && character <= '9') {
      value = character - '0' + 52;
    } else if (character == '-') {
      value = 62;
    } else if (character == '_') {
      value = 63;
    } else {
      return BytesResult::fail("invalid base64url character");
    }
    accumulator = (accumulator << 6) | static_cast<std::uint32_t>(value);
    bits += 6;
    if (bits >= 8) {
      bits -= 8;
      decoded.push_back(static_cast<std::uint8_t>((accumulator >> bits) & 0xFF));
      accumulator &= (1U << bits) - 1U;
    }
  }
  if (bits != 0 && accumulator != 0) {
    return BytesResult::fail("non-canonical base64url trailing bits");
  }
  return BytesResult::ok(std::move(decoded));
}

std::string EcPublicJwk::canonical_json() const {
  return "{\"crv\":\"P-256\",\"kty\":\"EC\",\"x\":\"" + x + "\",\"y\":\"" +
         y + "\"}";
}

runtime::Expected<std::string, std::string> EcPublicJwk::thumbprint() const {
  const std::string canonical = canonical_json();
  auto digest = Sha256(canonical);
  if (!digest.has_value()) {
    return runtime::Expected<std::string, std::string>::fail(digest.error());
  }
  return runtime::Expected<std::string, std::string>::ok(
      base64url_encode(digest.value()));
}

std::string FlattenedJws::json() const {
  return "{\"protected\":\"" + protected_b64 + "\",\"payload\":\"" +
         payload_b64 + "\",\"signature\":\"" + signature_b64 + "\"}";
}

runtime::Expected<Es256Key, std::string> Es256Key::generate() {
  ERR_clear_error();
  using Result = runtime::Expected<Es256Key, std::string>;
  std::unique_ptr<EVP_PKEY_CTX, decltype(&EVP_PKEY_CTX_free)> context(
      EVP_PKEY_CTX_new_id(EVP_PKEY_EC, nullptr), &EVP_PKEY_CTX_free);
  if (!context) {
    return Result::fail(CryptoError("cannot create key generation context"));
  }
  if (EVP_PKEY_keygen_init(context.get()) <= 0) {
    return Result::fail(CryptoError("cannot initialize key generation"));
  }
  if (EVP_PKEY_CTX_set_ec_paramgen_curve_nid(
          context.get(), NID_X9_62_prime256v1) <= 0) {
    return Result::fail(CryptoError("cannot select the P-256 curve"));
  }
  EVP_PKEY* generated = nullptr;
  if (EVP_PKEY_keygen(context.get(), &generated) <= 0) {
    return Result::fail(CryptoError("cannot generate the P-256 key"));
  }
  Es256Key key;
  key.key_ = std::shared_ptr<EVP_PKEY>(generated, &EVP_PKEY_free);
  std::string error;
  if (!IsP256(key.key_.get(), &error)) {
    return Result::fail(std::move(error));
  }
  return Result::ok(std::move(key));
}

runtime::Expected<Es256Key, std::string> Es256Key::from_pem(
    std::string_view pem) {
  ERR_clear_error();
  using Result = runtime::Expected<Es256Key, std::string>;
  if (pem.empty()) {
    return Result::fail("PEM input is empty");
  }
  if (pem.size() > static_cast<std::size_t>(INT_MAX)) {
    return Result::fail("PEM input is too large");
  }
  std::unique_ptr<BIO, decltype(&BIO_free)> bio(
      BIO_new_mem_buf(pem.data(), static_cast<int>(pem.size())), &BIO_free);
  if (!bio) {
    return Result::fail(CryptoError("cannot open PEM input"));
  }
  EVP_PKEY* loaded =
      PEM_read_bio_PrivateKey(bio.get(), nullptr, nullptr, nullptr);
  if (loaded == nullptr) {
    return Result::fail(CryptoError("cannot parse the private key PEM"));
  }
  Es256Key key;
  key.key_ = std::shared_ptr<EVP_PKEY>(loaded, &EVP_PKEY_free);
  std::string error;
  if (!IsP256(key.key_.get(), &error)) {
    return Result::fail(std::move(error));
  }
  return Result::ok(std::move(key));
}

runtime::Expected<std::string, std::string> Es256Key::to_pem() const {
  ERR_clear_error();
  using Result = runtime::Expected<std::string, std::string>;
  if (!key_) {
    return Result::fail("key is empty");
  }
  std::unique_ptr<BIO, decltype(&BIO_free)> bio(BIO_new(BIO_s_mem()), &BIO_free);
  if (!bio) {
    return Result::fail(CryptoError("cannot allocate a PEM buffer"));
  }
  if (PEM_write_bio_PrivateKey(bio.get(), key_.get(), nullptr, nullptr, 0,
                               nullptr, nullptr) != 1) {
    return Result::fail(CryptoError("cannot serialize the private key"));
  }
  BUF_MEM* memory = nullptr;
  BIO_get_mem_ptr(bio.get(), &memory);
  if (memory == nullptr) {
    return Result::fail("PEM output is unavailable");
  }
  return Result::ok(std::string(memory->data, memory->length));
}

runtime::Expected<EcPublicJwk, std::string> Es256Key::public_jwk() const {
  ERR_clear_error();
  using Result = runtime::Expected<EcPublicJwk, std::string>;
  if (!key_) {
    return Result::fail("key is empty");
  }
  BIGNUM* x_raw = nullptr;
  if (EVP_PKEY_get_bn_param(key_.get(), OSSL_PKEY_PARAM_EC_PUB_X, &x_raw) !=
      1) {
    return Result::fail(CryptoError("cannot read the P-256 X coordinate"));
  }
  std::unique_ptr<BIGNUM, decltype(&BN_free)> x(x_raw, &BN_free);
  BIGNUM* y_raw = nullptr;
  if (EVP_PKEY_get_bn_param(key_.get(), OSSL_PKEY_PARAM_EC_PUB_Y, &y_raw) !=
      1) {
    return Result::fail(CryptoError("cannot read the P-256 Y coordinate"));
  }
  std::unique_ptr<BIGNUM, decltype(&BN_free)> y(y_raw, &BN_free);
  unsigned char x_bytes[32];
  unsigned char y_bytes[32];
  if (BN_bn2binpad(x.get(), x_bytes, sizeof(x_bytes)) !=
          static_cast<int>(sizeof(x_bytes)) ||
      BN_bn2binpad(y.get(), y_bytes, sizeof(y_bytes)) !=
          static_cast<int>(sizeof(y_bytes))) {
    return Result::fail("P-256 coordinate does not fit 32 bytes");
  }
  EcPublicJwk jwk;
  jwk.x = base64url_encode(std::string_view(
      reinterpret_cast<const char*>(x_bytes), sizeof(x_bytes)));
  jwk.y = base64url_encode(std::string_view(
      reinterpret_cast<const char*>(y_bytes), sizeof(y_bytes)));
  return Result::ok(std::move(jwk));
}

runtime::Expected<FlattenedJws, std::string> Es256Key::sign_jws(
    std::string_view protected_header_json, std::string_view payload) const {
  ERR_clear_error();
  using Result = runtime::Expected<FlattenedJws, std::string>;
  if (!key_) {
    return Result::fail("key is empty");
  }
  FlattenedJws jws;
  jws.protected_b64 = base64url_encode(protected_header_json);
  jws.payload_b64 = base64url_encode(payload);
  std::string signing_input;
  signing_input.reserve(jws.protected_b64.size() + 1 +
                        jws.payload_b64.size());
  signing_input += jws.protected_b64;
  signing_input.push_back('.');
  signing_input += jws.payload_b64;

  std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)> context(
      EVP_MD_CTX_new(), &EVP_MD_CTX_free);
  if (!context) {
    return Result::fail(CryptoError("cannot create a signing context"));
  }
  if (EVP_DigestSignInit(context.get(), nullptr, EVP_sha256(), nullptr,
                         key_.get()) != 1) {
    return Result::fail(CryptoError("cannot initialize ES256 signing"));
  }
  const auto* input =
      reinterpret_cast<const unsigned char*>(signing_input.data());
  std::size_t der_length = 0;
  if (EVP_DigestSign(context.get(), nullptr, &der_length, input,
                     signing_input.size()) != 1) {
    return Result::fail(CryptoError("cannot size the ES256 signature"));
  }
  std::vector<unsigned char> der(der_length);
  if (EVP_DigestSign(context.get(), der.data(), &der_length, input,
                     signing_input.size()) != 1) {
    return Result::fail(CryptoError("cannot produce the ES256 signature"));
  }
  der.resize(der_length);
  auto raw = EncodeRawSignature(der.data(), der.size());
  if (!raw.has_value()) {
    return Result::fail(raw.error());
  }
  jws.signature_b64 = base64url_encode(raw.value());
  return Result::ok(std::move(jws));
}

}  // namespace ronfire::acme
