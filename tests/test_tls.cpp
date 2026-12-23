/** @file test_tls.cpp @brief TLS context, ALPN, and encrypted request tests. */

#include <openssl/bio.h>
#include <openssl/err.h>
#include <openssl/pem.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>

#include <arpa/inet.h>
#include <netinet/in.h>

#include <atomic>
#include <chrono>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <memory>
#include <string>
#include <vector>

#include "plugins/upstream.h"
#include "test_util.h"
#include "tls.h"

using namespace testutil;

namespace {

/**
 * @brief Parses one null-terminated PEM certificate.
 * @param pem Complete PEM certificate text.
 * @return An owned certificate, or a null pointer with the deleter installed.
 */
std::unique_ptr<X509, decltype(&X509_free)> ReadCertificate(const char* pem) {
  BIO* raw = BIO_new_mem_buf(pem, -1);
  if (raw == nullptr) {
    return {nullptr, &X509_free};
  }
  std::unique_ptr<BIO, decltype(&BIO_free)> bio(raw, &BIO_free);
  return {PEM_read_bio_X509(bio.get(), nullptr, nullptr, nullptr), &X509_free};
}

constexpr char kCertificate[] = R"CERT(-----BEGIN CERTIFICATE-----
MIIDBDCCAeygAwIBAgIUAWYVgolSTb4/P5+KRd1Eu9HWRrkwDQYJKoZIhvcNAQEL
BQAwFDESMBAGA1UEAwwJbG9jYWxob3N0MB4XDTI2MTIwNjAwMTgxM1oXDTM2MTIw
MzAwMTgxM1owFDESMBAGA1UEAwwJbG9jYWxob3N0MIIBIjANBgkqhkiG9w0BAQEF
AAOCAQ8AMIIBCgKCAQEAnDinZYoAAOzrRRbyJD9+aPiiADeyP/rya9w+2DrloN4L
PQ5F1IAlCd5BhLjPRByd2cu9QczL+prE7gu0X/+mxfzN+gT141JGaZFV8+JpibiW
WKYdA2GyxhQYy0uurqjsmFQC8w0VZXna/ebkaqWFKZv9MwpNPwKArIQXSKi3nV+R
NSHiEozpCkDN04hP9N1N5zst7X7+NSUv7qLGUdeQ3JxoBbs0TrA0Iz6hcVpGrT7x
YrYdzZtYmTT5ZwQn8CqDjVSg7XTCzG9FgOZ5o60Ss2+DKSlePJun5hNuF+1R2gY7
oxxFfv0GwjTFFLQwttl4AU9ylHnan5he6PVugubIuQIDAQABo04wTDAdBgNVHQ4E
FgQUnPRb8daQye9VZwE+QPBlngTQYp0wDwYDVR0TAQH/BAUwAwEB/zAaBgNVHREE
EzARgglsb2NhbGhvc3SHBH8AAAEwDQYJKoZIhvcNAQELBQADggEBAFUECDFzHNMa
+BVliNisxkvogBaA187WS0AE+GLoQgCXIn6kbWxRbFCOmTdmUvrodXcDbyMFbxgI
c1Br9tqURf6tHA5snqM/Ehz/cgVSDwkmsp/gvf6eUTYsx3oYynM7agKxE5cyR+ll
Jm0l1nwbNYU66LNSg/w8QQavviTWdij62DV7r+aH2N7LWtZkKTEI+WuUOjfsJdcd
WT3zfZFPzx8rYflWiqNlQuyb7Yc06KSJgAGBuxQeBI5AT/9b2WM4DKGmAlVI4Meg
XXtXtn5Rb/9Z0Y3tDDwJV4cHvfzGnb195LMNghe8QhTpVlXAPZtWuYv0NnscK3Ku
ZM+zaVeh1NE=
-----END CERTIFICATE-----
)CERT";

constexpr char kPrivateKey[] = R"KEY(-----BEGIN PRIVATE KEY-----
MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQCcOKdligAA7OtF
FvIkP35o+KIAN7I/+vJr3D7YOuWg3gs9DkXUgCUJ3kGEuM9EHJ3Zy71BzMv6msTu
C7Rf/6bF/M36BPXjUkZpkVXz4mmJuJZYph0DYbLGFBjLS66uqOyYVALzDRVledr9
5uRqpYUpm/0zCk0/AoCshBdIqLedX5E1IeISjOkKQM3TiE/03U3nOy3tfv41JS/u
osZR15DcnGgFuzROsDQjPqFxWkatPvFith3Nm1iZNPlnBCfwKoONVKDtdMLMb0WA
5nmjrRKzb4MpKV48m6fmE24X7VHaBjujHEV+/QbCNMUUtDC22XgBT3KUedqfmF7o
9W6C5si5AgMBAAECggEADloyHuUHzQ33K3jJNEVVEsXM9GIpkTE39mrcpzb6A8aC
l9Bo3/YJ8RcnQ89K04IhinHqaFItZ0+yyf/vSWaOZuAr+E1eXc0gRPCiSe7CLXH0
9h4Eylu+de5AvOSuHsPMQM5vGu9XyOPiF7OPxrCARGtdXsQShrhvI+pazUUa4W1S
WT6YeC+Aw1tveAOuhTCObnFmJJSvjsCpA7mCOJ9LK/AQXP2HJt5KxwAwzx5WcHiQ
lRgVDLl/8yQsKb8Iaw4blNbLycJ7RdNT5w8z0Tlnby7Lv/RgGMIO7plF+bSEdFvt
HlRo1oX0d3G54orH7SpI8sDvZZ2VrH1z6yBEg9ONtQKBgQDcc0NzhqQTDfuVZ9B4
3PeZqlClKid4YD5WcQZnE1GRcHI6eS4rl+6BHHgwbc08jOCgeiPY35vRreZGJLFr
Flb4l/vXSbg2PX8ofXPKzknZf3c9SrSY8Tad4AZlE12B81uwUBB6BcbIlB0SM+gD
dfOsbHkP6ZCQ9KsfoYYfX38sgwKBgQC1adv6WsKSbjW1clgx39sBc02++WOtT+WK
mosR0EuWRBpZNmoUDJ+zOgKyhU8nARM6LQoUFbqekwkAIoLyKh7FuGcW6dZFXtMg
sjEgKwJW+6qYfeSMRbu0JvN1JEJWea0+vSXvqLaP7MbmnGaKB536To91kI0N4mg7
5UDPU1ypEwKBgHdzQU4823Szs+mt2elTmho6jf4gzEhOphiCn7yEXENZUZvbg6f9
aC+vdHSRWo7/qstpwzjFWRIRj1/cjAIBldiXyc9K07UYN2mCKJbwllVy2vJsI1Vo
BncfJ3fnOViru7faekMUFDUlBGeTlpkhdYqtMB/uJ/ZTjNHT3O/s9+TvAoGBAKDE
2qTIkAwyzTgqyEwSxURIycqHurUZzCOEB+DWhlX5rpwHJAT2lwS/USqiB15ajo6M
4ZShGQx045ISA5fWigTRAdMFkdVSTqp4IB8Q3nb1et6/Gq7REaJ6rmDOrFd0Z3rl
J1x3WKq9vBsc2aZTT8ZGns4iN07pqVQDO+dASiqvAoGAPzZwn5odMmSl1NXukBqu
llvW9otXVw8deDSwRpWN4uCIfIBQZzzPLXq26iqmUvIWLTWO3qoocEDIIiLuTfKa
ZGjjbLjUx++VVBlEIE8/klmRWwI/HKTclIwxVX6wR5oBsBNtQpxoMkH1f31HrQ+y
oHWSpjApVor+qZFnCakn9ww=
-----END PRIVATE KEY-----
)KEY";

constexpr char kAlphaCertificate[] = R"CERT(-----BEGIN CERTIFICATE-----
MIIBjTCCATOgAwIBAgIUL631S7dyzQBYpF+tMLX3mDd8KBcwCgYIKoZIzj0EAwIw
HTEbMBkGA1UEAwwSYWxwaGEuZXhhbXBsZS50ZXN0MB4XDTI2MTIwNjAwMzkzOVoX
DTM2MTIwMzAwMzkzOVowHTEbMBkGA1UEAwwSYWxwaGEuZXhhbXBsZS50ZXN0MFkw
EwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEaqHGpMZjLGC60Fz1gG8ywTWkxeq5x6tJ
48heuZgYH9DiFNsfP79zesy+rs6HrIomBgXmHJ9i1a8aGtn+I+gCj6NRME8wHQYD
VR0OBBYEFFSp2SRhmiXl8/9jI/G1XyNYYcpQMA8GA1UdEwEB/wQFMAMBAf8wHQYD
VR0RBBYwFIISYWxwaGEuZXhhbXBsZS50ZXN0MAoGCCqGSM49BAMCA0gAMEUCIQDP
ERM7DYFlhuZc8F58WbSPhlygtRh6biEuWIZD9ngnNwIgGnXe9a8OXxyda6XwWco4
HZ4gPXHaWKOAKtWpphZZ1Q4=
-----END CERTIFICATE-----
)CERT";

constexpr char kAlphaPrivateKey[] = R"KEY(-----BEGIN PRIVATE KEY-----
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQggcFJLhdioKXj5bXz
aRj45qlWFh2HrupaSolmvyJ+V/GhRANCAARqocakxmMsYLrQXPWAbzLBNaTF6rnH
q0njyF65mBgf0OIU2x8/v3N6zL6uzoesiiYGBeYcn2LVrxoa2f4j6AKP
-----END PRIVATE KEY-----
)KEY";

constexpr char kBetaCertificate[] = R"CERT(-----BEGIN CERTIFICATE-----
MIIBijCCATCgAwIBAgIULMi4wjR6NCl7TIA/7VsGv7jjcqAwCgYIKoZIzj0EAwIw
HDEaMBgGA1UEAwwRYmV0YS5leGFtcGxlLnRlc3QwHhcNMjYxMjA2MDAzOTM5WhcN
MzYxMjAzMDAzOTM5WjAcMRowGAYDVQQDDBFiZXRhLmV4YW1wbGUudGVzdDBZMBMG
ByqGSM49AgEGCCqGSM49AwEHA0IABNdkWIcG6EANDQ2cI2JaKPau61NQs1f2zvsm
CcT6vRZpjFz8VLCWM7pe0HHnP6q00qwBfxyO1OlpsWcqj/sLVGKjUDBOMB0GA1Ud
DgQWBBRhFZ99bOAIBBI72c7WBPWcnazUnDAPBgNVHRMBAf8EBTADAQH/MBwGA1Ud
EQQVMBOCEWJldGEuZXhhbXBsZS50ZXN0MAoGCCqGSM49BAMCA0gAMEUCIQClm43X
6fzVznjSDhr/F5ScdnpehF/aQP7MPrX2bV5FhAIgBn6D+D3G0saqewE0P2vYOQn2
+jq50JrnsaCoUEgpVkE=
-----END CERTIFICATE-----
)CERT";

constexpr char kBetaPrivateKey[] = R"KEY(-----BEGIN PRIVATE KEY-----
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgC8pEDsvgDyhhIo4Q
ULuCv/qjmaez/kw6Fim5toE53amhRANCAATXZFiHBuhADQ0NnCNiWij2rutTULNX
9s77JgnE+r0WaYxc/FSwljO6XtBx5z+qtNKsAX8cjtTpabFnKo/7C1Ri
-----END PRIVATE KEY-----
)KEY";

/** @brief Temporary PEM files shared by one test. */
struct PemFiles {
  explicit PemFiles(const std::string& name) {
    const auto base = std::filesystem::temp_directory_path() /
                      ("ronfire-" + name + "-" + std::to_string(::getpid()));
    std::error_code ec;
    std::filesystem::remove_all(base, ec);
    std::filesystem::create_directories(base);
    cert = base / "cert.pem";
    key = base / "key.pem";
    std::ofstream(cert) << kCertificate;
    std::ofstream(key) << kPrivateKey;
  }
  ~PemFiles() {
    std::error_code ec;
    std::filesystem::remove_all(cert.parent_path(), ec);
  }
  /**
   * @brief Writes an additional PEM fixture next to the default certificate.
   * @param name File name below the temporary directory.
   * @param contents Complete PEM text.
   * @return Path of the written file.
   */
  std::filesystem::path Add(const std::string& name,
                            const char* contents) const {
    const std::filesystem::path path = cert.parent_path() / name;
    std::ofstream(path) << contents;
    return path;
  }
  std::filesystem::path cert;
  std::filesystem::path key;
};

/**
 * @brief Performs a non-blocking client TLS handshake on the test loop.
 * @param ssl Client session associated with @p fd.
 * @param fd Borrowed non-blocking descriptor.
 * @return A task yielding true on success.
 */
Task<bool> ClientHandshake(SSL* ssl, int fd) {
  for (;;) {
    const int rc = SSL_connect(ssl);
    if (rc == 1) {
      co_return true;
    }
    const int error = SSL_get_error(ssl, rc);
    if (error != SSL_ERROR_WANT_READ && error != SSL_ERROR_WANT_WRITE) {
      co_return false;
    }
    const bool timed_out = co_await ReadyAwaitable{
        fd, static_cast<short>(error == SSL_ERROR_WANT_READ ? POLLIN : POLLOUT),
        Clock::now() + std::chrono::seconds(2)};
    if (timed_out) {
      co_return false;
    }
  }
}

/**
 * @brief Reads an HTTP response over TLS until the body length is satisfied.
 * @param ssl Established client session.
 * @param fd Borrowed descriptor.
 * @return A task yielding the decrypted wire response.
 */
Task<std::string> ClientRead(SSL* ssl, int fd) {
  std::string response;
  char buffer[1024];
  for (;;) {
    auto got = co_await ronfire::tls_read(
        ssl, fd, buffer, sizeof(buffer), Clock::now() + std::chrono::seconds(2));
    if (!got.has_value() || got.value() == 0) {
      break;
    }
    response.append(buffer, static_cast<std::size_t>(got.value()));
    if (response.find("\r\n\r\n") != std::string::npos &&
        response.find("hello") != std::string::npos) {
      break;
    }
  }
  co_return response;
}

/** @brief State shared with the detached test server coroutine. */
struct TlsScenarioState {
  SSL* server_ssl = nullptr;
  bool handshake_ok = false;
  bool request_ok = false;
  bool response_ok = false;
  bool server_done = false;
};

/**
 * @brief Accepts TLS, reads one request, and writes a fixed response.
 * @param state Shared session and outcome storage.
 * @param fd Borrowed server socket.
 * @return A task that finishes after the server frees its session.
 */
Task<void> ServeTlsRequest(std::shared_ptr<TlsScenarioState> state, int fd) {
  auto accepted = co_await ronfire::tls_accept(
      state->server_ssl, fd, Clock::now() + std::chrono::seconds(2));
  state->handshake_ok = accepted.has_value();
  if (state->handshake_ok) {
    ronfire::BufferedReader reader(fd, state->server_ssl);
    auto request =
        co_await reader.read_next(Clock::now() + std::chrono::seconds(2));
    state->request_ok = request.has_value() &&
                        request.value().has_value() &&
                        request.value()->path == "/secure";
    if (state->request_ok) {
      ronfire::HttpResponse response;
      response.status = "HTTP/1.1 200 OK\r\n";
      response.headers = "Content-Length: 5\r\n\r\n";
      response.body.assign({'h', 'e', 'l', 'l', 'o'});
      auto sent = co_await ronfire::send_response(fd, state->server_ssl,
                                                  response, nullptr);
      state->response_ok = sent.has_value();
    }
  }
  SSL_free(state->server_ssl);
  state->server_ssl = nullptr;
  state->server_done = true;
}

}  // namespace

/** @brief Normalizes exact hostnames and rejects wildcard or malformed names. */
TEST(Tls, HostnameNormalization) {
  const auto normalized = ronfire::NormalizeDnsName("Alpha.Example.Test.");
  ASSERT_TRUE(normalized.has_value()) << normalized.error();
  EXPECT_EQ(normalized.value(), "alpha.example.test");
  const auto localhost = ronfire::NormalizeDnsName("localhost");
  ASSERT_TRUE(localhost.has_value()) << localhost.error();
  EXPECT_EQ(localhost.value(), "localhost");

  const char* rejected[] = {"",       ".",          "example..test",
                            "*.example.test", " example.test", "example.test ",
                            "a_b.example.test", "a/example.test",
                            "-a.example.test", "a-.example.test"};
  for (const char* name : rejected) {
    EXPECT_FALSE(ronfire::NormalizeDnsName(name).has_value()) << name;
  }
}

/** @brief Enforces label and total-length limits around normalized names. */
TEST(Tls, HostnameNormalizationBoundaries) {
  std::string max_name;
  for (int i = 0; i < 3; ++i) {
    max_name += std::string(63, 'A') + ".";
  }
  max_name += std::string(61, 'b');
  ASSERT_EQ(max_name.size(), 253u);
  const auto normalized = ronfire::NormalizeDnsName(max_name);
  ASSERT_TRUE(normalized.has_value()) << normalized.error();
  EXPECT_EQ(normalized.value().size(), 253u);
  EXPECT_EQ(normalized.value().find('A'), std::string::npos);

  const auto dotted = ronfire::NormalizeDnsName(max_name + ".");
  ASSERT_TRUE(dotted.has_value()) << dotted.error();
  EXPECT_EQ(dotted.value(), normalized.value());
  EXPECT_FALSE(ronfire::NormalizeDnsName(max_name + "c").has_value());

  const auto label63 = ronfire::NormalizeDnsName(std::string(63, 'a'));
  ASSERT_TRUE(label63.has_value()) << label63.error();
  EXPECT_EQ(label63.value(), std::string(63, 'a'));
  EXPECT_FALSE(ronfire::NormalizeDnsName(std::string(64, 'a')).has_value());
  EXPECT_FALSE(ronfire::NormalizeDnsName(".").has_value());
  EXPECT_FALSE(ronfire::NormalizeDnsName("..").has_value());
  EXPECT_FALSE(
      ronfire::NormalizeDnsName("alpha.example.test..").has_value());
  EXPECT_FALSE(
      ronfire::NormalizeDnsName(std::string_view("a\x7f""b", 3)).has_value());
}

/** @brief Loads default and named identities and resolves exact SNI names. */
TEST(Tls, ContextStoreSelection) {
  PemFiles files("tls-store");
  const std::string alpha_cert = files.Add("alpha.crt", kAlphaCertificate).string();
  const std::string alpha_key = files.Add("alpha.key", kAlphaPrivateKey).string();
  const std::string beta_cert = files.Add("beta.crt", kBetaCertificate).string();
  const std::string beta_key = files.Add("beta.key", kBetaPrivateKey).string();

  const std::vector<ronfire::TlsIdentity> identities = {
      {"", files.cert.string(), files.key.string()},
      {"Alpha.Example.Test.", alpha_cert, alpha_key},
      {"beta.example.test", beta_cert, beta_key},
  };
  auto store = ronfire::TlsContextStore::make(identities, /*enable_http2=*/true);
  ASSERT_TRUE(store.has_value()) << store.error();
  EXPECT_TRUE(store.value()->has_default());
  EXPECT_NE(store.value()->initial_context(), nullptr);
  const ronfire::TlsContext* alpha = store.value()->find("alpha.example.test");
  ASSERT_NE(alpha, nullptr);
  EXPECT_EQ(store.value()->find("ALPHA.EXAMPLE.TEST."), alpha);
  ASSERT_NE(store.value()->find("beta.example.test"), nullptr);
  EXPECT_EQ(store.value()->find("unknown.example.test"), nullptr);
  EXPECT_EQ(store.value()->find(""), nullptr);
  EXPECT_EQ(store.value()->find("."), nullptr);
  EXPECT_EQ(store.value()->find("alpha.example.test.."), nullptr);
  EXPECT_EQ(store.value()->find("*.example.test"), nullptr);
  EXPECT_EQ(store.value()->find(" alpha.example.test"), nullptr);
  EXPECT_TRUE(store.value()->serves_hostname("alpha.example.test"));
  EXPECT_TRUE(store.value()->serves_hostname("ALPHA.EXAMPLE.TEST."));
  EXPECT_TRUE(store.value()->serves_hostname("localhost"));
  EXPECT_FALSE(store.value()->serves_hostname("unknown.example.test"));
  EXPECT_FALSE(store.value()->serves_hostname("alpha.example.test.."));
  EXPECT_FALSE(store.value()->serves_hostname("a_b.example.test"));

  auto named_only = ronfire::TlsContextStore::make(
      {{"alpha.example.test", alpha_cert, alpha_key}}, /*enable_http2=*/false);
  ASSERT_TRUE(named_only.has_value()) << named_only.error();
  EXPECT_FALSE(named_only.value()->has_default());
  EXPECT_NE(named_only.value()->initial_context(), nullptr);
  EXPECT_FALSE(named_only.value()->serves_hostname("localhost"));
}

/** @brief Rejects duplicate, malformed, and certificate-mismatched identities. */
TEST(Tls, ContextStoreRejections) {
  PemFiles files("tls-store-reject");
  const std::string alpha_cert = files.Add("alpha.crt", kAlphaCertificate);
  const std::string alpha_key = files.Add("alpha.key", kAlphaPrivateKey);

  const auto duplicate = ronfire::TlsContextStore::make(
      {{"alpha.example.test", alpha_cert, alpha_key},
       {"ALPHA.EXAMPLE.TEST.", alpha_cert, alpha_key}},
      false);
  ASSERT_FALSE(duplicate.has_value());
  EXPECT_NE(duplicate.error().find("duplicate TLS hostname"), std::string::npos);

  const auto mismatch = ronfire::TlsContextStore::make(
      {{"beta.example.test", alpha_cert, alpha_key}}, false);
  ASSERT_FALSE(mismatch.has_value());
  EXPECT_NE(mismatch.error().find("does not match hostname"),
            std::string::npos);

  const auto wildcard = ronfire::TlsContextStore::make(
      {{"*.example.test", alpha_cert, alpha_key}}, false);
  ASSERT_FALSE(wildcard.has_value());
  EXPECT_NE(wildcard.error().find("wildcard"), std::string::npos);

  const auto two_defaults = ronfire::TlsContextStore::make(
      {{"", files.cert.string(), files.key.string()},
       {"", files.cert.string(), files.key.string()}},
      false);
  ASSERT_FALSE(two_defaults.has_value());
  EXPECT_NE(two_defaults.error().find("duplicate default"),
            std::string::npos);

  EXPECT_FALSE(
      ronfire::TlsContextStore::make({}, false).has_value());
}

/** @brief Loads PEM files and rejects a mismatched or missing key. */
TEST(Tls, ContextValidation) {
  PemFiles files("tls-context");
  auto context = ronfire::TlsContext::make(files.cert.string(),
                                           files.key.string(), false);
  ASSERT_TRUE(context.has_value()) << context.error();
  EXPECT_NE(context.value()->context(), nullptr);

  const auto missing = ronfire::TlsContext::make(
      (files.cert.parent_path() / "missing.pem").string(), files.key.string(),
      false);
  EXPECT_FALSE(missing.has_value());
}

/** @brief Loads in-memory PEM chains and rejects malformed or mismatched input. */
TEST(Tls, PemContextValidation) {
  auto context = ronfire::TlsContext::make_from_pem(
      kCertificate, kPrivateKey, /*enable_http2=*/false);
  ASSERT_TRUE(context.has_value()) << context.error();

  const std::string chain = std::string(kCertificate) + kAlphaCertificate;
  auto chained = ronfire::TlsContext::make_from_pem(
      chain, kPrivateKey, /*enable_http2=*/false);
  ASSERT_TRUE(chained.has_value()) << chained.error();
  STACK_OF(X509)* extra = nullptr;
  SSL_CTX_get_extra_chain_certs(chained.value()->context(), &extra);
  ASSERT_NE(extra, nullptr);
  EXPECT_EQ(sk_X509_num(extra), 1);

  EXPECT_FALSE(
      ronfire::TlsContext::make_from_pem("", kPrivateKey, false).has_value());
  EXPECT_FALSE(ronfire::TlsContext::make_from_pem(kCertificate, "", false)
                   .has_value());
  EXPECT_FALSE(ronfire::TlsContext::make_from_pem("not a certificate",
                                                  kPrivateKey, false)
                   .has_value());
  EXPECT_FALSE(ronfire::TlsContext::make_from_pem(kCertificate, "not a key",
                                                  false)
                   .has_value());
  EXPECT_FALSE(ronfire::TlsContext::make_from_pem(kCertificate,
                                                  kAlphaPrivateKey, false)
                   .has_value());
  EXPECT_FALSE(ronfire::TlsContext::make_from_pem(chain + "trailing",
                                                  kPrivateKey, false)
                   .has_value());
  EXPECT_FALSE(ronfire::TlsContext::make_from_pem(
                   kCertificate, std::string(kPrivateKey) + "trailing", false)
                   .has_value());
}

/** @brief Applies PEM-store hostname validation and duplicate rejection. */
TEST(Tls, PemContextStoreValidation) {
  auto store = ronfire::TlsContextStore::make_from_pem(
      {{"", kCertificate, kPrivateKey},
       {"Alpha.Example.Test.", kAlphaCertificate, kAlphaPrivateKey}},
      /*enable_http2=*/true);
  ASSERT_TRUE(store.has_value()) << store.error();
  EXPECT_TRUE(store.value()->has_default());
  ASSERT_NE(store.value()->find("alpha.example.test"), nullptr);
  EXPECT_TRUE(store.value()->serves_hostname("localhost"));

  const auto mismatch = ronfire::TlsContextStore::make_from_pem(
      {{"beta.example.test", kAlphaCertificate, kAlphaPrivateKey}}, false);
  ASSERT_FALSE(mismatch.has_value());
  EXPECT_NE(mismatch.error().find("does not match hostname"),
            std::string::npos);

  const auto duplicate = ronfire::TlsContextStore::make_from_pem(
      {{"alpha.example.test", kAlphaCertificate, kAlphaPrivateKey},
       {"ALPHA.EXAMPLE.TEST.", kAlphaCertificate, kAlphaPrivateKey}},
      false);
  ASSERT_FALSE(duplicate.has_value());
  EXPECT_NE(duplicate.error().find("duplicate TLS hostname"),
            std::string::npos);
}

/** @brief Completes an ALPN-negotiated TLS hello and serves one HTTP request. */
TEST(Tls, AlpnHttp11Request) {
  PemFiles files("tls-request");
  auto context = ronfire::TlsContext::make(files.cert.string(),
                                           files.key.string(), false);
  ASSERT_TRUE(context.has_value()) << context.error();

  SocketPair pair;
  auto state = std::make_shared<TlsScenarioState>();
  state->server_ssl = SSL_new(context.value()->context());
  ASSERT_NE(state->server_ssl, nullptr);
  SSL_set_fd(state->server_ssl, pair.first());
  SSL_set_accept_state(state->server_ssl);
  const int server_fd = pair.first();
  const int client_fd = pair.second();

  auto scenario = [&, state]() -> Task<bool> {
    EventLoop::current()->spawn(ServeTlsRequest(state, server_fd));

    SSL_CTX* client_context = SSL_CTX_new(TLS_client_method());
    if (client_context == nullptr) co_return false;
    SSL_CTX_set_verify(client_context, SSL_VERIFY_NONE, nullptr);
    SSL* client = SSL_new(client_context);
    if (client == nullptr) {
      SSL_CTX_free(client_context);
      co_return false;
    }
    SSL_set_fd(client, client_fd);
    const unsigned char protocols[] = {8, 'h', 't', 't', 'p', '/', '1', '.', '1'};
    SSL_set_alpn_protos(client, protocols, sizeof(protocols));
    const bool connected = co_await ClientHandshake(client, client_fd);
    const std::string selected =
        connected ? ronfire::tls_selected_protocol(client) : std::string();
    const std::string request = "GET /secure HTTP/1.1\r\nHost: localhost\r\n"
                                "Connection: close\r\n\r\n";
    bool wrote = false;
    if (connected) {
      auto sent = co_await ronfire::tls_write_all(
          client, client_fd, request.data(), request.size(),
          Clock::now() + std::chrono::seconds(2));
      wrote = sent.has_value();
    }
    std::string response;
    if (wrote) {
      response = co_await ClientRead(client, client_fd);
    }
    SSL_free(client);
    SSL_CTX_free(client_context);
    for (int spins = 0; spins < 100 && !state->server_done; ++spins) {
      co_await sleep(std::chrono::milliseconds(1));
    }
    EXPECT_EQ(selected, "http/1.1");
    EXPECT_NE(response.find("HTTP/1.1 200 OK"), std::string::npos);
    EXPECT_NE(response.find("hello"), std::string::npos);
    co_return connected && wrote && state->server_done;
  };
  EXPECT_TRUE(block_on(scenario()));
  EXPECT_TRUE(state->handshake_ok);
  EXPECT_TRUE(state->request_ok);
  EXPECT_TRUE(state->response_ok);
}

/**
 * @brief Selects a PEM host certificate by SNI while preserving h2 ALPN.
 */
TEST(Tls, SniSelectsCertificateAndAlpn) {
  auto store = ronfire::TlsContextStore::make_from_pem(
      {{"", kCertificate, kPrivateKey},
       {"alpha.example.test", kAlphaCertificate, kAlphaPrivateKey}},
      /*enable_http2=*/true);
  ASSERT_TRUE(store.has_value()) << store.error();
  const auto expected_certificate = ReadCertificate(kAlphaCertificate);
  ASSERT_NE(expected_certificate.get(), nullptr);

  SocketPair pair;
  auto state = std::make_shared<TlsScenarioState>();
  state->server_ssl = SSL_new(store.value()->initial_context()->context());
  ASSERT_NE(state->server_ssl, nullptr);
  SSL_set_fd(state->server_ssl, pair.first());
  SSL_set_accept_state(state->server_ssl);
  const int server_fd = pair.first();
  const int client_fd = pair.second();

  auto scenario = [&, state]() -> Task<bool> {
    EventLoop::current()->spawn(ServeTlsRequest(state, server_fd));

    SSL_CTX* client_context = SSL_CTX_new(TLS_client_method());
    if (client_context == nullptr) co_return false;
    SSL_CTX_set_verify(client_context, SSL_VERIFY_NONE, nullptr);
    SSL* client = SSL_new(client_context);
    if (client == nullptr) {
      SSL_CTX_free(client_context);
      co_return false;
    }
    SSL_set_fd(client, client_fd);
    const bool named =
        SSL_set_tlsext_host_name(client, "alpha.example.test") == 1;
    const unsigned char protocols[] = {
        2, 'h', '2', 8, 'h', 't', 't', 'p', '/', '1', '.', '1'};
    const bool offered =
        SSL_set_alpn_protos(client, protocols, sizeof(protocols)) == 0;
    const bool connected =
        named && offered && co_await ClientHandshake(client, client_fd);
    const std::string selected =
        connected ? ronfire::tls_selected_protocol(client) : std::string();
    bool certificate_ok = false;
    if (connected) {
      X509* peer = SSL_get1_peer_certificate(client);
      certificate_ok =
          peer != nullptr && expected_certificate != nullptr &&
          X509_cmp(peer, expected_certificate.get()) == 0;
      X509_free(peer);
    }
    const std::string request = "GET /secure HTTP/1.1\r\nHost: alpha.example.test\r\n"
                                "Connection: close\r\n\r\n";
    bool wrote = false;
    if (connected) {
      auto sent = co_await ronfire::tls_write_all(
          client, client_fd, request.data(), request.size(),
          Clock::now() + std::chrono::seconds(2));
      wrote = sent.has_value();
    }
    std::string response;
    if (wrote) {
      response = co_await ClientRead(client, client_fd);
    }
    SSL_free(client);
    SSL_CTX_free(client_context);
    for (int spins = 0; spins < 100 && !state->server_done; ++spins) {
      co_await sleep(std::chrono::milliseconds(1));
    }
    EXPECT_EQ(selected, "h2");
    EXPECT_TRUE(certificate_ok);
    EXPECT_NE(response.find("HTTP/1.1 200 OK"), std::string::npos);
    EXPECT_NE(response.find("hello"), std::string::npos);
    co_return connected && wrote && certificate_ok &&
              state->server_done;
  };
  EXPECT_TRUE(block_on(scenario()));
  EXPECT_TRUE(state->handshake_ok);
  EXPECT_TRUE(state->request_ok);
  EXPECT_TRUE(state->response_ok);
}

/**
 * @brief Swapping a snapshot keeps an already accepted connection's store
 *        and SNI callback alive while new connections see the replacement.
 */
TEST(Tls, SnapshotSwapKeepsAcceptedContext) {
  auto old_store = ronfire::TlsContextStore::make_from_pem(
      {{"", kCertificate, kPrivateKey}}, /*enable_http2=*/false);
  auto new_store = ronfire::TlsContextStore::make_from_pem(
      {{"", kAlphaCertificate, kAlphaPrivateKey}}, /*enable_http2=*/false);
  ASSERT_TRUE(old_store.has_value()) << old_store.error();
  ASSERT_TRUE(new_store.has_value()) << new_store.error();

  ronfire::TlsContextSnapshot snapshot(old_store.value());
  auto accepted = snapshot.current();
  ASSERT_EQ(accepted, old_store.value());
  const auto expected_old = ReadCertificate(kCertificate);
  const auto expected_new = ReadCertificate(kAlphaCertificate);
  ASSERT_NE(expected_old.get(), nullptr);
  ASSERT_NE(expected_new.get(), nullptr);

  SocketPair pair;
  auto state = std::make_shared<TlsScenarioState>();
  state->server_ssl = SSL_new(accepted->initial_context()->context());
  ASSERT_NE(state->server_ssl, nullptr);
  SSL_set_fd(state->server_ssl, pair.first());
  SSL_set_accept_state(state->server_ssl);
  const int server_fd = pair.first();
  const int client_fd = pair.second();

  const auto previous = snapshot.swap(new_store.value());
  EXPECT_EQ(previous, old_store.value());
  EXPECT_EQ(snapshot.current(), new_store.value());
  ASSERT_NE(snapshot.current()->initial_context(), nullptr);
  EXPECT_EQ(X509_cmp(
                SSL_CTX_get0_certificate(
                    snapshot.current()->initial_context()->context()),
                expected_new.get()),
            0);

  auto scenario = [&, state]() -> Task<bool> {
    EventLoop::current()->spawn(ServeTlsRequest(state, server_fd));

    SSL_CTX* client_context = SSL_CTX_new(TLS_client_method());
    if (client_context == nullptr) co_return false;
    SSL_CTX_set_verify(client_context, SSL_VERIFY_NONE, nullptr);
    SSL* client = SSL_new(client_context);
    if (client == nullptr) {
      SSL_CTX_free(client_context);
      co_return false;
    }
    SSL_set_fd(client, client_fd);
    const bool connected = co_await ClientHandshake(client, client_fd);
    bool certificate_ok = false;
    if (connected) {
      X509* peer = SSL_get1_peer_certificate(client);
      certificate_ok =
          peer != nullptr && X509_cmp(peer, expected_old.get()) == 0;
      X509_free(peer);
    }
    const std::string request = "GET /secure HTTP/1.1\r\nHost: localhost\r\n"
                                "Connection: close\r\n\r\n";
    bool wrote = false;
    if (connected) {
      auto sent = co_await ronfire::tls_write_all(
          client, client_fd, request.data(), request.size(),
          Clock::now() + std::chrono::seconds(2));
      wrote = sent.has_value();
    }
    std::string response;
    if (wrote) {
      response = co_await ClientRead(client, client_fd);
    }
    SSL_free(client);
    SSL_CTX_free(client_context);
    for (int spins = 0; spins < 100 && !state->server_done; ++spins) {
      co_await sleep(std::chrono::milliseconds(1));
    }
    EXPECT_TRUE(certificate_ok);
    EXPECT_NE(response.find("HTTP/1.1 200 OK"), std::string::npos);
    co_return connected && wrote && certificate_ok && state->server_done;
  };
  EXPECT_TRUE(block_on(scenario()));
  EXPECT_TRUE(state->handshake_ok);
  EXPECT_TRUE(state->request_ok);
  EXPECT_TRUE(state->response_ok);

  ronfire::TlsContextSnapshot empty;
  EXPECT_FALSE(empty.current());
  EXPECT_FALSE(empty.swap(old_store.value()));
  EXPECT_EQ(empty.current(), old_store.value());
}

namespace {

/** @brief Owns an ephemeral loopback HTTPS listener for pool reuse tests. */
struct TlsPoolListener {
  int fd = -1;  ///< Owned listening descriptor.
  int port = 0; ///< Ephemeral port assigned by the kernel.

  TlsPoolListener() {
    fd = ::socket(AF_INET, SOCK_STREAM, 0);
    EXPECT_GE(fd, 0);
    sockaddr_in address{};
    address.sin_family = AF_INET;
    address.sin_addr.s_addr = htonl(0x7F000001u);
    address.sin_port = 0;
    EXPECT_TRUE(::bind(fd, reinterpret_cast<const sockaddr*>(&address),
                       sizeof(address)) == 0);
    EXPECT_TRUE(::listen(fd, 8) == 0);
    socklen_t length = sizeof(address);
    EXPECT_TRUE(::getsockname(fd, reinterpret_cast<sockaddr*>(&address),
                              &length) == 0);
    port = ntohs(address.sin_port);
    set_nonblocking(fd);
  }
  ~TlsPoolListener() {
    if (fd >= 0) {
      ::close(fd);
    }
  }
  TlsPoolListener(const TlsPoolListener&) = delete;
  TlsPoolListener& operator=(const TlsPoolListener&) = delete;

  /** @return An HTTPS origin for this listener. */
  std::string url() const {
    return "https://127.0.0.1:" + std::to_string(port);
  }
};

/** @brief State shared with the detached TLS pool server. */
struct TlsPoolState {
  SSL_CTX* context = nullptr; ///< Borrowed server context.
  int listener = -1; ///< Borrowed listening descriptor.
  std::atomic<int> accepted{0}; ///< Number of accepted connections.
  std::atomic<int> requests{0}; ///< Number of served requests.
  bool done = false; ///< Set after the exchange finishes.
};

/**
 * @brief Serves several keep-alive requests on one TLS connection.
 * @param state Shared server state.
 * @param request_count Number of requests to serve before closing.
 * @return A task completing after the connection closes.
 */
Task<void> ServeTlsPool(TlsPoolState* state, int request_count) {
  auto fd = co_await ronfire::accept_once(state->listener, std::nullopt);
  if (!fd.has_value()) {
    state->done = true;
    co_return;
  }
  state->accepted.fetch_add(1);
  SSL* ssl = SSL_new(state->context);
  if (ssl == nullptr) {
    ::close(fd.value());
    state->done = true;
    co_return;
  }
  SSL_set_fd(ssl, fd.value());
  auto accepted = co_await ronfire::tls_accept(
      ssl, fd.value(), Clock::now() + std::chrono::seconds(3));
  if (accepted.has_value()) {
    ronfire::BufferedReader reader(fd.value(), ssl);
    for (int i = 0; i < request_count; ++i) {
      auto request = co_await reader.read_next(
          Clock::now() + std::chrono::seconds(3));
      if (!request.has_value() || !request.value().has_value()) {
        break;
      }
      state->requests.fetch_add(1);
      ronfire::HttpResponse response;
      response.status = "HTTP/1.1 200 OK\r\n";
      response.headers = "Content-Length: 5\r\n\r\n";
      response.body = {'h', 'e', 'l', 'l', 'o'};
      auto sent = co_await ronfire::send_response(fd.value(), ssl, response,
                                                  nullptr);
      if (!sent.has_value()) {
        break;
      }
    }
  }
  SSL_free(ssl);
  ::close(fd.value());
  state->done = true;
}

}  // namespace

/** @brief Reuses one verified TLS connection for a second upstream request. */
TEST(Tls, UpstreamPoolReusesTlsConnection) {
  PemFiles files("tls-upstream-pool");
  auto context = ronfire::TlsContext::make(files.cert.string(),
                                           files.key.string(), false);
  ASSERT_TRUE(context.has_value()) << context.error();
  TlsPoolListener listener;
  TlsPoolState state;
  state.context = context.value()->context();
  state.listener = listener.fd;

  const char* previous = std::getenv("SSL_CERT_FILE");
  const std::string previous_value = previous == nullptr ? "" : previous;
  ASSERT_EQ(::setenv("SSL_CERT_FILE", files.cert.c_str(), 1), 0);
  struct EnvironmentGuard {
    bool had_previous = false;
    std::string value;
    ~EnvironmentGuard() {
      if (had_previous) {
        ::setenv("SSL_CERT_FILE", value.c_str(), 1);
      } else {
        ::unsetenv("SSL_CERT_FILE");
      }
    }
  } guard{previous != nullptr, previous_value};

  auto scenario = [&]() -> Task<bool> {
    EventLoop::current()->spawn(ServeTlsPool(&state, 2));
    std::string error;
    auto url = ronfire::upstream::parse_url(listener.url(), error);
    if (!url.has_value()) {
      co_return false;
    }
    ronfire::upstream::ConnectionPool pool;
    ronfire::upstream::Request request;
    request.method = "GET";
    request.target = "/one";
    request.deadline = Clock::now() + std::chrono::seconds(3);
    request.max_response_bytes = 1024;
    auto first =
        co_await ronfire::upstream::perform(*url, request, pool);
    request.target = "/two";
    auto second =
        co_await ronfire::upstream::perform(*url, request, pool);
    for (int i = 0; i < 100 && !state.done; ++i) {
      co_await sleep(std::chrono::milliseconds(5));
    }
    co_return first.has_value() && second.has_value() &&
        state.accepted.load() == 1 && state.requests.load() == 2 &&
        pool.stats().hits == 1 && pool.stats().released == 2;
  };
  EXPECT_TRUE(block_on(scenario()));
}
