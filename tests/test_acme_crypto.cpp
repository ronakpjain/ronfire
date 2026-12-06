/** @file test_acme_crypto.cpp @brief ES256, JWK/JWS, and finalize CSR tests. */

#include <gtest/gtest.h>
#include <openssl/bio.h>
#include <openssl/bn.h>
#include <openssl/core_names.h>
#include <openssl/ec.h>
#include <openssl/ecdsa.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>

#include <climits>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <string>
#include <string_view>
#include <vector>

#include "acme/crypto.h"

using ronfire::acme::base64url_decode;
using ronfire::acme::base64url_encode;
using ronfire::acme::Es256Key;
using ronfire::acme::make_csr_der;

namespace {

using Bytes = std::vector<std::uint8_t>;

/** @return Decoded base64url text; an empty vector when decoding fails. */
Bytes Decode(std::string_view text) {
  auto decoded = base64url_decode(text);
  if (!decoded.has_value()) {
    return {};
  }
  return std::move(decoded).value();
}

/**
 * @brief Verifies a raw ES256 signature with OpenSSL.
 * @param key Borrowed public key.
 * @param input Exact JWS signing input.
 * @param signature_b64 Base64url raw 64-byte R||S signature.
 * @return Whether OpenSSL accepts the signature.
 */
bool VerifyRawSignature(const Es256Key& key, std::string_view input,
                        std::string_view signature_b64) {
  const Bytes raw = Decode(signature_b64);
  if (raw.size() != 64) {
    return false;
  }
  std::unique_ptr<ECDSA_SIG, decltype(&ECDSA_SIG_free)> signature(
      ECDSA_SIG_new(), &ECDSA_SIG_free);
  if (!signature) {
    return false;
  }
  BIGNUM* r = BN_bin2bn(raw.data(), 32, nullptr);
  BIGNUM* s = BN_bin2bn(raw.data() + 32, 32, nullptr);
  if (r == nullptr || s == nullptr) {
    BN_free(r);
    BN_free(s);
    return false;
  }
  if (ECDSA_SIG_set0(signature.get(), r, s) != 1) {
    BN_free(r);
    BN_free(s);
    return false;
  }
  const int der_length = i2d_ECDSA_SIG(signature.get(), nullptr);
  if (der_length <= 0) {
    return false;
  }
  std::vector<unsigned char> der(static_cast<std::size_t>(der_length));
  unsigned char* cursor = der.data();
  if (i2d_ECDSA_SIG(signature.get(), &cursor) != der_length) {
    return false;
  }
  std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)> context(
      EVP_MD_CTX_new(), &EVP_MD_CTX_free);
  if (!context) {
    return false;
  }
  if (EVP_DigestVerifyInit(context.get(), nullptr, EVP_sha256(), nullptr,
                           const_cast<EVP_PKEY*>(key.native_handle())) != 1) {
    return false;
  }
  return EVP_DigestVerify(
             context.get(), der.data(), der.size(),
             reinterpret_cast<const unsigned char*>(input.data()),
             input.size()) == 1;
}

/** @brief Serializes a generated EC private key as unencrypted PKCS#8 PEM. */
std::string MakeEcPem(int curve_nid) {
  std::unique_ptr<EVP_PKEY_CTX, decltype(&EVP_PKEY_CTX_free)> context(
      EVP_PKEY_CTX_new_id(EVP_PKEY_EC, nullptr), &EVP_PKEY_CTX_free);
  if (!context) {
    return {};
  }
  if (EVP_PKEY_keygen_init(context.get()) <= 0 ||
      EVP_PKEY_CTX_set_ec_paramgen_curve_nid(context.get(), curve_nid) <= 0) {
    return {};
  }
  EVP_PKEY* generated = nullptr;
  if (EVP_PKEY_keygen(context.get(), &generated) <= 0) {
    return {};
  }
  std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)> key(generated,
                                                          &EVP_PKEY_free);
  std::unique_ptr<BIO, decltype(&BIO_free)> bio(BIO_new(BIO_s_mem()), &BIO_free);
  if (!bio ||
      PEM_write_bio_PrivateKey(bio.get(), key.get(), nullptr, nullptr, 0,
                               nullptr, nullptr) != 1) {
    return {};
  }
  BUF_MEM* memory = nullptr;
  BIO_get_mem_ptr(bio.get(), &memory);
  if (memory == nullptr) {
    return {};
  }
  return std::string(memory->data, memory->length);
}

}  // namespace

TEST(AcmeCrypto, Base64UrlIsUnpaddedAndCanonical) {
  EXPECT_EQ(base64url_encode(""), "");
  EXPECT_EQ(base64url_encode("f"), "Zg");
  EXPECT_EQ(base64url_encode("fo"), "Zm8");
  EXPECT_EQ(base64url_encode("foo"), "Zm9v");
  const char binary[] = {static_cast<char>(0xFB), static_cast<char>(0xFF)};
  EXPECT_EQ(base64url_encode(std::string_view(binary, sizeof(binary))), "-_8");

  EXPECT_EQ(Decode("Zg"), (Bytes{'f'}));
  EXPECT_EQ(Decode("Zm8"), (Bytes{'f', 'o'}));
  EXPECT_EQ(Decode("-_8"), (Bytes{0xFB, 0xFF}));
  EXPECT_FALSE(base64url_decode("Zg==").has_value());
  EXPECT_FALSE(base64url_decode("A").has_value());
  EXPECT_FALSE(base64url_decode("Z*").has_value());
  EXPECT_FALSE(base64url_decode("Zh").has_value());
}

TEST(AcmeCrypto, GeneratesAndLoadsP256Pem) {
  auto generated = Es256Key::generate();
  ASSERT_TRUE(generated.has_value()) << generated.error();
  const Es256Key& key = generated.value();
  ASSERT_NE(key.native_handle(), nullptr);
  EXPECT_EQ(EVP_PKEY_base_id(key.native_handle()), EVP_PKEY_EC);
  EXPECT_EQ(EVP_PKEY_get_bits(key.native_handle()), 256);

  auto pem = key.to_pem();
  ASSERT_TRUE(pem.has_value()) << pem.error();
  EXPECT_NE(pem.value().find("-----BEGIN PRIVATE KEY-----"),
            std::string::npos);
  EXPECT_EQ(pem.value().find("ENCRYPTED"), std::string::npos);

  auto loaded = Es256Key::from_pem(pem.value());
  ASSERT_TRUE(loaded.has_value()) << loaded.error();
  ASSERT_NE(loaded.value().native_handle(), nullptr);

  auto original_jwk = key.public_jwk();
  auto loaded_jwk = loaded.value().public_jwk();
  ASSERT_TRUE(original_jwk.has_value()) << original_jwk.error();
  ASSERT_TRUE(loaded_jwk.has_value()) << loaded_jwk.error();
  EXPECT_EQ(original_jwk.value().x, loaded_jwk.value().x);
  EXPECT_EQ(original_jwk.value().y, loaded_jwk.value().y);
  auto original_thumbprint = original_jwk.value().thumbprint();
  auto loaded_thumbprint = loaded_jwk.value().thumbprint();
  ASSERT_TRUE(original_thumbprint.has_value());
  ASSERT_TRUE(loaded_thumbprint.has_value());
  EXPECT_EQ(original_thumbprint.value(), loaded_thumbprint.value());

  EXPECT_FALSE(Es256Key::from_pem("not a private key").has_value());
  EXPECT_FALSE(Es256Key::from_pem("").has_value());

  const std::string p384 = MakeEcPem(NID_secp384r1);
  ASSERT_FALSE(p384.empty());
  EXPECT_FALSE(Es256Key::from_pem(p384).has_value());
}

TEST(AcmeCrypto, PublicJwkUsesFixedWidthCoordinates) {
  for (int iteration = 0; iteration < 8; ++iteration) {
    auto generated = Es256Key::generate();
    ASSERT_TRUE(generated.has_value()) << generated.error();
    auto jwk = generated.value().public_jwk();
    ASSERT_TRUE(jwk.has_value()) << jwk.error();

    const Bytes x = Decode(jwk.value().x);
    const Bytes y = Decode(jwk.value().y);
    EXPECT_EQ(x.size(), 32U);
    EXPECT_EQ(y.size(), 32U);

    unsigned char point[65];
    std::size_t point_length = 0;
    ASSERT_EQ(EVP_PKEY_get_octet_string_param(
                  generated.value().native_handle(), OSSL_PKEY_PARAM_PUB_KEY,
                  point, sizeof(point), &point_length),
              1);
    ASSERT_EQ(point_length, sizeof(point));
    EXPECT_EQ(point[0], 0x04);
    EXPECT_EQ(x, Bytes(point + 1, point + 33));
    EXPECT_EQ(y, Bytes(point + 33, point + 65));

    const std::string canonical = "{\"crv\":\"P-256\",\"kty\":\"EC\",\"x\":\"" +
                                  jwk.value().x + "\",\"y\":\"" +
                                  jwk.value().y + "\"}";
    EXPECT_EQ(jwk.value().canonical_json(), canonical);

    auto thumbprint = jwk.value().thumbprint();
    ASSERT_TRUE(thumbprint.has_value()) << thumbprint.error();
    unsigned char digest[EVP_MAX_MD_SIZE];
    unsigned int digest_length = 0;
    ASSERT_EQ(EVP_Digest(canonical.data(), canonical.size(), digest,
                         &digest_length, EVP_sha256(), nullptr),
              1);
    EXPECT_EQ(thumbprint.value(),
              base64url_encode(std::string_view(
                  reinterpret_cast<const char*>(digest), digest_length)));
  }
}

TEST(AcmeCrypto, Es256JwsSignatureVerifies) {
  auto generated = Es256Key::generate();
  ASSERT_TRUE(generated.has_value()) << generated.error();
  const Es256Key& key = generated.value();
  const std::string header =
      R"({"alg":"ES256","nonce":"example-nonce","url":"https://acme.example.test/new-order"})";
  const std::string payload =
      R"({"identifiers":[{"type":"dns","value":"example.test"}]})";

  auto jws = key.sign_jws(header, payload);
  ASSERT_TRUE(jws.has_value()) << jws.error();
  EXPECT_EQ(jws.value().json(),
            "{\"protected\":\"" + jws.value().protected_b64 +
                "\",\"payload\":\"" + jws.value().payload_b64 +
                "\",\"signature\":\"" + jws.value().signature_b64 + "\"}");

  const Bytes protected_bytes = Decode(jws.value().protected_b64);
  EXPECT_EQ(std::string(reinterpret_cast<const char*>(protected_bytes.data()),
                        protected_bytes.size()),
            header);
  const Bytes payload_bytes = Decode(jws.value().payload_b64);
  EXPECT_EQ(std::string(reinterpret_cast<const char*>(payload_bytes.data()),
                        payload_bytes.size()),
            payload);
  EXPECT_EQ(Decode(jws.value().signature_b64).size(), 64U);

  const std::string signing_input =
      jws.value().protected_b64 + "." + jws.value().payload_b64;
  EXPECT_TRUE(
      VerifyRawSignature(key, signing_input, jws.value().signature_b64));

  std::string tampered_payload = jws.value().payload_b64;
  ASSERT_FALSE(tampered_payload.empty());
  tampered_payload.front() = tampered_payload.front() == 'A' ? 'B' : 'A';
  EXPECT_FALSE(VerifyRawSignature(
      key, jws.value().protected_b64 + "." + tampered_payload,
      jws.value().signature_b64));

  auto other = Es256Key::generate();
  ASSERT_TRUE(other.has_value()) << other.error();
  EXPECT_FALSE(
      VerifyRawSignature(other.value(), signing_input, jws.value().signature_b64));
}

TEST(AcmeCrypto, EmptyPayloadRepresentsPostAsGet) {
  auto generated = Es256Key::generate();
  ASSERT_TRUE(generated.has_value()) << generated.error();
  const std::string header =
      R"({"alg":"ES256","nonce":"example-nonce","url":"https://acme.example.test/certificate/1"})";

  auto jws = generated.value().sign_jws(header, "");
  ASSERT_TRUE(jws.has_value()) << jws.error();
  EXPECT_TRUE(jws.value().payload_b64.empty());
  EXPECT_NE(jws.value().json().find("\"payload\":\"\""), std::string::npos);
  const std::string signing_input = jws.value().protected_b64 + ".";
  EXPECT_TRUE(
      VerifyRawSignature(generated.value(), signing_input,
                         jws.value().signature_b64));
}

TEST(AcmeCrypto, CsrContainsDnsSubjectAltNamesAndVerifies) {
  auto generated = Es256Key::generate();
  ASSERT_TRUE(generated.has_value()) << generated.error();
  const std::vector<std::string> names = {
      "example.test", "www.example.test", "*.api.example.test"};

  auto der = make_csr_der(generated.value(), names);
  ASSERT_TRUE(der.has_value()) << der.error();
  ASSERT_FALSE(der.value().empty());
  ASSERT_LE(der.value().size(), static_cast<std::size_t>(LONG_MAX));

  const unsigned char* begin =
      reinterpret_cast<const unsigned char*>(der.value().data());
  const unsigned char* cursor = begin;
  std::unique_ptr<X509_REQ, decltype(&X509_REQ_free)> request(
      d2i_X509_REQ(nullptr, &cursor, static_cast<long>(der.value().size())),
      &X509_REQ_free);
  ASSERT_TRUE(request != nullptr);
  EXPECT_EQ(cursor, begin + der.value().size());
  EXPECT_EQ(X509_REQ_verify(request.get(),
                            const_cast<EVP_PKEY*>(generated.value().native_handle())),
            1);
  EXPECT_EQ(X509_REQ_get_version(request.get()), X509_REQ_VERSION_1);
  EXPECT_EQ(X509_NAME_entry_count(X509_REQ_get_subject_name(request.get())), 0);
  EXPECT_EQ(X509_REQ_get_signature_nid(request.get()), NID_ecdsa_with_SHA256);

  STACK_OF(X509_EXTENSION)* extensions =
      X509_REQ_get_extensions(request.get());
  ASSERT_TRUE(extensions != nullptr);
  const int index =
      X509v3_get_ext_by_NID(extensions, NID_subject_alt_name, -1);
  ASSERT_GE(index, 0);
  X509_EXTENSION* extension = sk_X509_EXTENSION_value(extensions, index);
  ASSERT_TRUE(extension != nullptr);
  GENERAL_NAMES* subject_alt_names =
      static_cast<GENERAL_NAMES*>(X509V3_EXT_d2i(extension));
  ASSERT_TRUE(subject_alt_names != nullptr);

  std::vector<std::string> found;
  const int count = sk_GENERAL_NAME_num(subject_alt_names);
  for (int entry_index = 0; entry_index < count; ++entry_index) {
    const GENERAL_NAME* entry =
        sk_GENERAL_NAME_value(subject_alt_names, entry_index);
    ASSERT_TRUE(entry != nullptr);
    int type = 0;
    const ASN1_STRING* value = static_cast<const ASN1_STRING*>(
        GENERAL_NAME_get0_value(entry, &type));
    EXPECT_EQ(type, GEN_DNS);
    ASSERT_TRUE(value != nullptr);
#if OPENSSL_VERSION_NUMBER >= 0x40100000L
    const std::size_t length = ASN1_STRING_get_length(value);
#else
    const auto length = static_cast<std::size_t>(ASN1_STRING_length(value));
#endif
    found.emplace_back(
        reinterpret_cast<const char*>(ASN1_STRING_get0_data(value)), length);
  }
  GENERAL_NAMES_free(subject_alt_names);
  sk_X509_EXTENSION_pop_free(extensions, X509_EXTENSION_free);
  EXPECT_EQ(found, names);
}

TEST(AcmeCrypto, CsrRejectsInvalidDnsNames) {
  auto generated = Es256Key::generate();
  ASSERT_TRUE(generated.has_value()) << generated.error();
  const std::vector<std::vector<std::string>> invalid = {
      {},
      {""},
      {"example.test", "example.test"},
      {"bad name.test"},
      {"*bad.example.test"},
      {"a..example.test"},
      {"-bad.example.test"},
      {"bad-.example.test"},
      {std::string(64, 'a') + ".example.test"},
      {std::string(254, 'a')},
      {"ex\xc3\xa4mple.test"},
  };
  for (const std::vector<std::string>& names : invalid) {
    EXPECT_FALSE(make_csr_der(generated.value(), names).has_value());
  }
}
