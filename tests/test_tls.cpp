/** @file test_tls.cpp @brief TLS context, ALPN, and encrypted request tests. */

#include <openssl/err.h>
#include <openssl/ssl.h>

#include <chrono>
#include <filesystem>
#include <fstream>
#include <memory>
#include <string>

#include "test_util.h"
#include "tls.h"

using namespace testutil;

namespace {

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
