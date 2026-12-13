/** @file acme/crypto.cpp @brief ES256 key material and encoding primitives. */

#include "acme/crypto.h"

#include <openssl/bio.h>
#include <openssl/bn.h>
#include <openssl/core_names.h>
#include <openssl/ec.h>
#include <openssl/ecdsa.h>
#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/pem.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>

#include <climits>
#include <set>
#include <string>
#include <utility>
#include <vector>

namespace ronfire::acme {
namespace {

using BytesResult = runtime::Expected<std::vector<std::uint8_t>, std::string>; ///< Binary output or a diagnostic.
using StringResult = runtime::Expected<std::string, std::string>; ///< Encoded text or a diagnostic.

/**
 * @param prefix Context for the failed operation.
 * @return The first queued OpenSSL error appended to @p prefix.
 */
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

/** @brief Frees a buffer returned by an OpenSSL DER encoder. */
struct OpenSslBufferDeleter {
  /** @param data OpenSSL-allocated byte buffer to free. */
  void operator()(unsigned char* data) const noexcept { OPENSSL_free(data); }
};

/** @brief Frees a stack of X.509 extensions and each extension it owns. */
struct ExtensionStackDeleter {
  /** @param extensions Stack to free including each X.509 extension. */
  void operator()(STACK_OF(X509_EXTENSION) * extensions) const {
    sk_X509_EXTENSION_pop_free(extensions, X509_EXTENSION_free);
  }
};

/**
 * @param character Candidate identifier byte.
 * @return Whether @p character is an ASCII letter or digit.
 */
bool IsAsciiAlphanumeric(char character) {
  return (character >= 'a' && character <= 'z') ||
         (character >= 'A' && character <= 'Z') ||
         (character >= '0' && character <= '9');
}

/**
 * @brief Validates one DNS identifier before it is encoded as a SAN.
 *
 * The rules are deliberately conservative and ASCII-only: ACME identifiers
 * are A-labels, not Unicode host names. A wildcard may only occupy the entire
 * leftmost label. Empty labels, overlong labels, and leading or trailing
 * hyphens are rejected so a malformed request fails before signing.
 *
 * @param name Borrowed DNS identifier.
 * @param error Receives a diagnostic when the name is unusable.
 * @return True when the name can be placed in a dNSName SAN.
 */
bool ValidateDnsName(std::string_view name, std::string* error) {
  if (name.empty()) {
    *error = "DNS name is empty";
    return false;
  }
  if (name.size() > 253) {
    *error = "DNS name exceeds 253 characters";
    return false;
  }
  std::string_view host = name;
  if (host.size() >= 2 && host[0] == '*' && host[1] == '.') {
    host.remove_prefix(2);
  }
  if (host.empty()) {
    *error = "DNS name has no label after the wildcard";
    return false;
  }
  if (host.find('*') != std::string_view::npos) {
    *error = "DNS name has a wildcard outside the first label";
    return false;
  }
  std::size_t label_length = 0;
  char previous = '\0';
  for (const char character : host) {
    if (character == '.') {
      if (label_length == 0 || previous == '-') {
        *error = "DNS name has an empty or malformed label";
        return false;
      }
      label_length = 0;
      previous = character;
      continue;
    }
    if (!IsAsciiAlphanumeric(character) && character != '-') {
      *error = "DNS name contains a non-ASCII or unsupported character";
      return false;
    }
    if (label_length == 0 && character == '-') {
      *error = "DNS label starts with a hyphen";
      return false;
    }
    if (++label_length > 63) {
      *error = "DNS label exceeds 63 characters";
      return false;
    }
    previous = character;
  }
  if (label_length == 0 || previous == '-') {
    *error = "DNS name has an empty or malformed final label";
    return false;
  }
  return true;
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

runtime::Expected<std::string, std::string> make_csr_der(
    const Es256Key& key, const std::vector<std::string>& dns_names) {
  ERR_clear_error();
  using Result = runtime::Expected<std::string, std::string>;
  if (key.key_ == nullptr) {
    return Result::fail("CSR signing key is empty");
  }
  if (dns_names.empty()) {
    return Result::fail("CSR requires at least one DNS name");
  }
  std::set<std::string> seen;
  for (const std::string& name : dns_names) {
    std::string error;
    if (!ValidateDnsName(name, &error)) {
      return Result::fail(std::move(error));
    }
    if (!seen.insert(name).second) {
      return Result::fail("CSR contains a duplicate DNS name");
    }
  }

  std::unique_ptr<X509_REQ, decltype(&X509_REQ_free)> request(X509_REQ_new(),
                                                             &X509_REQ_free);
  if (!request) {
    return Result::fail(CryptoError("cannot allocate a certificate request"));
  }
  if (X509_REQ_set_version(request.get(), 0) != 1) {
    return Result::fail(CryptoError("cannot set the certificate request version"));
  }

  std::unique_ptr<GENERAL_NAMES, decltype(&GENERAL_NAMES_free)> names(
      sk_GENERAL_NAME_new_null(), &GENERAL_NAMES_free);
  if (!names) {
    return Result::fail(CryptoError("cannot allocate subjectAltName entries"));
  }
  for (const std::string& name : dns_names) {
    GENERAL_NAME* entry = GENERAL_NAME_new();
    if (entry == nullptr) {
      return Result::fail(CryptoError("cannot allocate a subjectAltName"));
    }
    ASN1_IA5STRING* text = ASN1_IA5STRING_new();
    if (text == nullptr) {
      GENERAL_NAME_free(entry);
      return Result::fail(CryptoError("cannot allocate a DNS name value"));
    }
    char* const dns_name = OPENSSL_strdup(name.c_str());
    if (dns_name == nullptr) {
      ASN1_IA5STRING_free(text);
      GENERAL_NAME_free(entry);
      return Result::fail(CryptoError("cannot set a DNS name value"));
    }
    ASN1_STRING_set0(text, dns_name, static_cast<int>(name.size()));
    GENERAL_NAME_set0_value(entry, GEN_DNS, text);
    if (sk_GENERAL_NAME_push(names.get(), entry) <= 0) {
      GENERAL_NAME_free(entry);
      return Result::fail(CryptoError("cannot add a subjectAltName"));
    }
  }

  X509_EXTENSION* raw_extension =
      X509V3_EXT_i2d(NID_subject_alt_name, 0, names.get());
  if (raw_extension == nullptr) {
    return Result::fail(CryptoError("cannot encode subjectAltName"));
  }
  std::unique_ptr<X509_EXTENSION, decltype(&X509_EXTENSION_free)> extension(
      raw_extension, &X509_EXTENSION_free);
  std::unique_ptr<STACK_OF(X509_EXTENSION), ExtensionStackDeleter> extensions(
      sk_X509_EXTENSION_new_null());
  if (!extensions) {
    return Result::fail(CryptoError("cannot allocate an extension stack"));
  }
  if (sk_X509_EXTENSION_push(extensions.get(), extension.release()) <= 0) {
    return Result::fail(CryptoError("cannot add the subjectAltName extension"));
  }
  if (X509_REQ_add_extensions(request.get(), extensions.get()) != 1) {
    return Result::fail(
        CryptoError("cannot attach extensions to the certificate request"));
  }
  if (X509_REQ_set_pubkey(request.get(), key.key_.get()) != 1) {
    return Result::fail(
        CryptoError("cannot attach the public key to the certificate request"));
  }
  if (X509_REQ_sign(request.get(), key.key_.get(), EVP_sha256()) <= 0) {
    return Result::fail(CryptoError("cannot sign the certificate request"));
  }

  unsigned char* encoded = nullptr;
  const int length = i2d_X509_REQ(request.get(), &encoded);
  if (length <= 0) {
    return Result::fail(CryptoError("cannot encode the certificate request"));
  }
  std::unique_ptr<unsigned char, OpenSslBufferDeleter> der(encoded);
  return Result::ok(std::string(reinterpret_cast<const char*>(encoded),
                                static_cast<std::size_t>(length)));
}

}  // namespace ronfire::acme
