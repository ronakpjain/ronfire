/** @file test_tunnel.cpp @brief Bounded upgraded-connection relay tests. */

#include "tunnel.h"

#include <openssl/evp.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

#include <chrono>
#include <cstddef>
#include <memory>
#include <string>
#include <utility>

#include <gtest/gtest.h>

#include "test_util.h"
#include "tls.h"

using namespace testutil;
using ronfire::tunnel::RelayOptions;
using ronfire::tunnel::RelayResult;
using ronfire::tunnel::RelayStatus;

namespace {

/** @brief Bytes exchanged with one relay peer. */
struct PeerOutcome {
  std::string received; ///< Bytes read before the peer closed its write side.
  bool write_ok = false; ///< Whether the peer wrote its complete payload.
  bool read_ok = false;  ///< Whether the peer read its expected payload.
  bool done = false;     ///< Whether the peer task finished.
};

/**
 * @brief Writes a payload, reads an expected payload, then half-closes.
 * @param fd Borrowed peer descriptor.
 * @param send Payload to write.
 * @param expect Exact payload to read.
 * @param[out] outcome Exchange state.
 * @return A task completing after the peer half-closes.
 */
Task<void> Exchange(int fd, std::string send, std::string expect,
                    PeerOutcome* outcome) {
  const auto deadline = Clock::now() + std::chrono::seconds(10);
  auto written = co_await write_all(fd, send.data(), send.size(), deadline);
  outcome->write_ok = written.has_value();

  std::string received;
  char buffer[8192];
  while (received.size() < expect.size()) {
    auto got = co_await read_once(fd, buffer, sizeof(buffer), deadline);
    if (!got.has_value() || got.value() == 0) {
      break;
    }
    received.append(buffer, static_cast<std::size_t>(got.value()));
  }
  outcome->received = std::move(received);
  outcome->read_ok = outcome->received == expect;
  ::shutdown(fd, SHUT_WR);
  outcome->done = true;
  co_return;
}

/**
 * @brief Writes a payload and half-closes.
 * @param fd Borrowed peer descriptor.
 * @param payload Payload to write.
 * @param[out] outcome Write state.
 * @return A task completing after the write and half-close.
 */
Task<void> WritePeer(int fd, std::string payload, PeerOutcome* outcome) {
  const auto deadline = Clock::now() + std::chrono::seconds(10);
  auto written =
      co_await write_all(fd, payload.data(), payload.size(), deadline);
  outcome->write_ok = written.has_value();
  ::shutdown(fd, SHUT_WR);
  outcome->done = true;
  co_return;
}

/**
 * @brief Reads an exact payload and half-closes.
 * @param fd Borrowed peer descriptor.
 * @param expected Expected byte count.
 * @param[out] outcome Read state.
 * @return A task completing after the read and half-close.
 */
Task<void> ReadPeer(int fd, std::size_t expected, PeerOutcome* outcome) {
  const auto deadline = Clock::now() + std::chrono::seconds(10);
  std::string received;
  char buffer[8192];
  while (received.size() < expected) {
    auto got = co_await read_once(fd, buffer, sizeof(buffer), deadline);
    if (!got.has_value() || got.value() == 0) {
      break;
    }
    received.append(buffer, static_cast<std::size_t>(got.value()));
  }
  outcome->received = std::move(received);
  outcome->read_ok = outcome->received.size() == expected;
  ::shutdown(fd, SHUT_WR);
  outcome->done = true;
  co_return;
}

/**
 * @brief Half-closes a peer without sending data.
 * @param fd Borrowed peer descriptor.
 * @param[out] outcome Completion flag.
 * @return A task that finishes after the half-close.
 */
Task<void> CloseWrite(int fd, PeerOutcome* outcome) {
  ::shutdown(fd, SHUT_WR);
  outcome->done = true;
  co_return;
}

/**
 * @param first First completion flag.
 * @param second Second completion flag.
 * @return A task that waits briefly for both detached peers.
 */
Task<void> WaitForPeers(bool* first, bool* second) {
  for (int spins = 0; spins < 2000 && !(*first && *second); ++spins) {
    co_await sleep(std::chrono::milliseconds(1));
  }
  co_return;
}

/**
 * @param pair Pair whose relay-side endpoint should be used.
 * @return A borrowed endpoint without TLS.
 */
ronfire::tunnel::Endpoint PlainEndpoint(const SocketPair& pair) {
  ronfire::tunnel::Endpoint endpoint;
  endpoint.fd = pair.first();
  return endpoint;
}

/** @brief Self-signed TLS sessions for one relay endpoint test. */
struct TlsFixture {
  SSL_CTX* server_context = nullptr; ///< Server-side context.
  SSL_CTX* client_context = nullptr; ///< Client-side context.
  SSL* server = nullptr;             ///< Relay-side server session.
  SSL* client = nullptr;             ///< Test-peer client session.
  EVP_PKEY* key = nullptr;           ///< Self-signed certificate key.
  X509* certificate = nullptr;       ///< Self-signed leaf certificate.

  ~TlsFixture() {
    if (server != nullptr) {
      SSL_free(server);
    }
    if (client != nullptr) {
      SSL_free(client);
    }
    if (server_context != nullptr) {
      SSL_CTX_free(server_context);
    }
    if (client_context != nullptr) {
      SSL_CTX_free(client_context);
    }
    if (key != nullptr) {
      EVP_PKEY_free(key);
    }
    if (certificate != nullptr) {
      X509_free(certificate);
    }
  }
  TlsFixture(const TlsFixture&) = delete;
  TlsFixture& operator=(const TlsFixture&) = delete;
  TlsFixture() = default;
};

/**
 * @brief Generates a throwaway self-signed certificate and session pair.
 * @param fixture Fixture receiving every owned object.
 * @param server_fd Relay-side descriptor.
 * @param client_fd Test-peer descriptor.
 * @return Whether all OpenSSL setup succeeded.
 */
bool MakeTlsFixture(TlsFixture* fixture, int server_fd, int client_fd) {
  EVP_PKEY_CTX* raw_context = EVP_PKEY_CTX_new_id(EVP_PKEY_EC, nullptr);
  if (raw_context == nullptr) {
    return false;
  }
  std::unique_ptr<EVP_PKEY_CTX, decltype(&EVP_PKEY_CTX_free)> context(
      raw_context, &EVP_PKEY_CTX_free);
  if (EVP_PKEY_keygen_init(context.get()) <= 0 ||
      EVP_PKEY_CTX_set_ec_paramgen_curve_nid(
          context.get(), NID_X9_62_prime256v1) <= 0 ||
      EVP_PKEY_keygen(context.get(), &fixture->key) <= 0) {
    return false;
  }
  fixture->certificate = X509_new();
  if (fixture->certificate == nullptr ||
      X509_set_version(fixture->certificate, 2) != 1 ||
      ASN1_INTEGER_set(X509_get_serialNumber(fixture->certificate), 1) != 1 ||
      X509_gmtime_adj(X509_getm_notBefore(fixture->certificate), 0) ==
          nullptr ||
      X509_gmtime_adj(X509_getm_notAfter(fixture->certificate), 3600) ==
          nullptr ||
      X509_set_pubkey(fixture->certificate, fixture->key) != 1) {
    return false;
  }
  std::unique_ptr<X509_NAME, decltype(&X509_NAME_free)> name(
      X509_NAME_new(), &X509_NAME_free);
  const auto* common_name =
      reinterpret_cast<const unsigned char*>("localhost");
  if (name == nullptr ||
      X509_NAME_add_entry_by_txt(name.get(), "CN", MBSTRING_ASC, common_name,
                                 -1, -1, 0) != 1 ||
      X509_set_subject_name(fixture->certificate, name.get()) != 1 ||
      X509_set_issuer_name(fixture->certificate, name.get()) != 1 ||
      X509_sign(fixture->certificate, fixture->key, EVP_sha256()) <= 0) {
    return false;
  }

  fixture->server_context = SSL_CTX_new(TLS_server_method());
  fixture->client_context = SSL_CTX_new(TLS_client_method());
  if (fixture->server_context == nullptr ||
      fixture->client_context == nullptr ||
      SSL_CTX_set_min_proto_version(fixture->server_context,
                                    TLS1_2_VERSION) != 1 ||
      SSL_CTX_set_min_proto_version(fixture->client_context,
                                    TLS1_2_VERSION) != 1 ||
      SSL_CTX_use_certificate(fixture->server_context,
                              fixture->certificate) != 1 ||
      SSL_CTX_use_PrivateKey(fixture->server_context, fixture->key) != 1) {
    return false;
  }
  SSL_CTX_set_verify(fixture->client_context, SSL_VERIFY_NONE, nullptr);
  const long modes =
      SSL_MODE_ENABLE_PARTIAL_WRITE | SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER;
  SSL_CTX_set_mode(fixture->server_context, modes);
  SSL_CTX_set_mode(fixture->client_context, modes);

  fixture->server = SSL_new(fixture->server_context);
  fixture->client = SSL_new(fixture->client_context);
  if (fixture->server == nullptr || fixture->client == nullptr) {
    return false;
  }
  SSL_set_fd(fixture->server, server_fd);
  SSL_set_accept_state(fixture->server);
  SSL_set_fd(fixture->client, client_fd);
  SSL_set_connect_state(fixture->client);
  return true;
}

/**
 * @brief Drives a non-blocking client handshake on the event loop.
 * @param ssl Client session.
 * @param fd Borrowed descriptor.
 * @return A task yielding whether the handshake completed.
 */
Task<bool> ClientHandshake(SSL* ssl, int fd) {
  const auto deadline = Clock::now() + std::chrono::seconds(5);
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
        deadline};
    if (timed_out) {
      co_return false;
    }
  }
}

/**
 * @brief Drives a non-blocking server handshake on the event loop.
 * @param ssl Server session.
 * @param fd Borrowed descriptor.
 * @return A task yielding whether the handshake completed.
 */
Task<bool> ServerHandshake(SSL* ssl, int fd) {
  const auto deadline = Clock::now() + std::chrono::seconds(5);
  for (;;) {
    const int rc = SSL_accept(ssl);
    if (rc == 1) {
      co_return true;
    }
    const int error = SSL_get_error(ssl, rc);
    if (error != SSL_ERROR_WANT_READ && error != SSL_ERROR_WANT_WRITE) {
      co_return false;
    }
    const bool timed_out = co_await ReadyAwaitable{
        fd, static_cast<short>(error == SSL_ERROR_WANT_READ ? POLLIN : POLLOUT),
        deadline};
    if (timed_out) {
      co_return false;
    }
  }
}

/**
 * @brief Runs a client handshake and stores its outcome.
 * @param ssl Client session.
 * @param fd Borrowed descriptor.
 * @param[out] done Completion flag.
 * @return A task that finishes after the handshake attempt.
 */
Task<void> RunClientHandshake(SSL* ssl, int fd, bool* done) {
  *done = co_await ClientHandshake(ssl, fd);
  co_return;
}

/**
 * @brief Exchanges payloads over an established TLS peer session.
 * @param ssl Peer session.
 * @param fd Peer descriptor.
 * @param send Payload to write.
 * @param expect Exact payload to read.
 * @param[out] outcome Exchange state.
 * @return A task completing after a best-effort TLS close.
 */
Task<void> ExchangeTls(SSL* ssl, int fd, std::string send, std::string expect,
                       PeerOutcome* outcome) {
  const auto deadline = Clock::now() + std::chrono::seconds(10);
  auto written =
      co_await ronfire::tls_write_all(ssl, fd, send.data(), send.size(), deadline);
  outcome->write_ok = written.has_value();

  std::string received;
  char buffer[8192];
  while (received.size() < expect.size()) {
    auto got = co_await ronfire::tls_read(ssl, fd, buffer, sizeof(buffer),
                                          deadline);
    if (!got.has_value() || got.value() == 0) {
      break;
    }
    received.append(buffer, static_cast<std::size_t>(got.value()));
  }
  outcome->received = std::move(received);
  outcome->read_ok = outcome->received == expect;

  for (;;) {
    const int rc = SSL_shutdown(ssl);
    if (rc >= 0) {
      break;
    }
    const int error = SSL_get_error(ssl, rc);
    if (error != SSL_ERROR_WANT_READ && error != SSL_ERROR_WANT_WRITE) {
      break;
    }
    const bool timed_out = co_await ReadyAwaitable{
        fd, static_cast<short>(error == SSL_ERROR_WANT_READ ? POLLIN : POLLOUT),
        deadline};
    if (timed_out) {
      break;
    }
  }
  ::shutdown(fd, SHUT_WR);
  outcome->done = true;
  co_return;
}

}  // namespace

/** @brief Forwards both directions concurrently through bounded buffers. */
TEST(Tunnel, SimultaneousBidirectionalTransfer) {
  SocketPair client;
  SocketPair upstream;
  PeerOutcome client_out;
  PeerOutcome upstream_out;
  const std::string client_send = "client-to-upstream/" + std::string(3000, 'c');
  const std::string upstream_send =
      "upstream-to-client/" + std::string(3000, 'u');

  RelayOptions options;
  options.client = PlainEndpoint(client);
  options.upstream = PlainEndpoint(upstream);
  options.max_buffered_bytes = 1024;
  options.idle_timeout = std::chrono::seconds(2);

  auto scenario = [&]() -> Task<RelayResult> {
    EventLoop::current()->spawn(
        Exchange(client.second(), client_send, upstream_send, &client_out));
    EventLoop::current()->spawn(
        Exchange(upstream.second(), upstream_send, client_send, &upstream_out));
    auto result = co_await ronfire::tunnel::Relay(std::move(options));
    co_await WaitForPeers(&client_out.done, &upstream_out.done);
    co_return result;
  };

  const RelayResult result = block_on(scenario());
  EXPECT_EQ(result.status, RelayStatus::Completed);
  EXPECT_EQ(result.error, 0);
  EXPECT_TRUE(result.client_eof);
  EXPECT_TRUE(result.upstream_eof);
  EXPECT_EQ(result.client_to_upstream_bytes, client_send.size());
  EXPECT_EQ(result.upstream_to_client_bytes, upstream_send.size());
  EXPECT_TRUE(client_out.write_ok);
  EXPECT_TRUE(upstream_out.write_ok);
  EXPECT_TRUE(client_out.read_ok);
  EXPECT_TRUE(upstream_out.read_ok);
  EXPECT_EQ(client_out.received, upstream_send);
  EXPECT_EQ(upstream_out.received, client_send);
}

/** @brief Sends already-buffered bytes before either endpoint supplies data. */
TEST(Tunnel, ForwardsInitialBytesBothDirections) {
  SocketPair client;
  SocketPair upstream;
  PeerOutcome client_out;
  PeerOutcome upstream_out;
  const std::string client_initial = "buffered-client-bytes";
  const std::string upstream_initial = "buffered-upstream-bytes";

  RelayOptions options;
  options.client = PlainEndpoint(client);
  options.upstream = PlainEndpoint(upstream);
  options.client_initial_bytes = client_initial;
  options.upstream_initial_bytes = upstream_initial;
  options.max_buffered_bytes = 1024;
  options.idle_timeout = std::chrono::seconds(2);

  auto scenario = [&]() -> Task<RelayResult> {
    EventLoop::current()->spawn(
        Exchange(client.second(), std::string(), upstream_initial, &client_out));
    EventLoop::current()->spawn(Exchange(upstream.second(), std::string(),
                                         client_initial, &upstream_out));
    auto result = co_await ronfire::tunnel::Relay(std::move(options));
    co_await WaitForPeers(&client_out.done, &upstream_out.done);
    co_return result;
  };

  const RelayResult result = block_on(scenario());
  EXPECT_EQ(result.status, RelayStatus::Completed);
  EXPECT_EQ(result.client_to_upstream_bytes, client_initial.size());
  EXPECT_EQ(result.upstream_to_client_bytes, upstream_initial.size());
  EXPECT_EQ(client_out.received, upstream_initial);
  EXPECT_EQ(upstream_out.received, client_initial);
  EXPECT_TRUE(client_out.read_ok);
  EXPECT_TRUE(upstream_out.read_ok);
}

/** @brief Applies backpressure to a large transfer without losing bytes. */
TEST(Tunnel, LargeTransferBackpressure) {
  SocketPair client;
  SocketPair upstream;
  PeerOutcome client_out;
  PeerOutcome upstream_out;
  std::string payload(512 * 1024, 'x');
  for (std::size_t i = 0; i < payload.size(); ++i) {
    payload[i] = static_cast<char>('A' + (i % 26));
  }

  RelayOptions options;
  options.client = PlainEndpoint(client);
  options.upstream = PlainEndpoint(upstream);
  options.max_buffered_bytes = 2048;
  options.idle_timeout = std::chrono::seconds(5);

  auto scenario = [&]() -> Task<RelayResult> {
    EventLoop::current()->spawn(WritePeer(client.second(), payload, &client_out));
    EventLoop::current()->spawn(
        ReadPeer(upstream.second(), payload.size(), &upstream_out));
    auto result = co_await ronfire::tunnel::Relay(std::move(options));
    co_await WaitForPeers(&client_out.done, &upstream_out.done);
    co_return result;
  };

  const RelayResult result = block_on(scenario());
  EXPECT_EQ(result.status, RelayStatus::Completed);
  EXPECT_EQ(result.client_to_upstream_bytes, payload.size());
  EXPECT_EQ(result.upstream_to_client_bytes, 0U);
  EXPECT_TRUE(client_out.write_ok);
  EXPECT_TRUE(upstream_out.read_ok);
  EXPECT_EQ(upstream_out.received, payload);
}

/** @brief Reports idle timeout without closing caller-owned endpoints. */
TEST(Tunnel, IdleTimeout) {
  SocketPair client;
  SocketPair upstream;
  RelayOptions options;
  options.client = PlainEndpoint(client);
  options.upstream = PlainEndpoint(upstream);
  options.max_buffered_bytes = 1024;
  options.idle_timeout = std::chrono::milliseconds(30);

  const RelayResult result = block_on(ronfire::tunnel::Relay(std::move(options)));
  EXPECT_EQ(result.status, RelayStatus::IdleTimeout);
  EXPECT_EQ(result.error, 0);
  EXPECT_FALSE(result.client_eof);
  EXPECT_FALSE(result.upstream_eof);
  EXPECT_EQ(result.client_to_upstream_bytes, 0U);
  EXPECT_EQ(result.upstream_to_client_bytes, 0U);
}

/** @brief Completes cleanly when both peers half-close without sending. */
TEST(Tunnel, CleanEofLifecycle) {
  SocketPair client;
  SocketPair upstream;
  PeerOutcome client_out;
  PeerOutcome upstream_out;
  RelayOptions options;
  options.client = PlainEndpoint(client);
  options.upstream = PlainEndpoint(upstream);
  options.max_buffered_bytes = 1024;
  options.idle_timeout = std::chrono::seconds(2);

  auto scenario = [&]() -> Task<RelayResult> {
    EventLoop::current()->spawn(CloseWrite(client.second(), &client_out));
    EventLoop::current()->spawn(CloseWrite(upstream.second(), &upstream_out));
    auto result = co_await ronfire::tunnel::Relay(std::move(options));
    co_await WaitForPeers(&client_out.done, &upstream_out.done);
    co_return result;
  };

  const RelayResult result = block_on(scenario());
  EXPECT_EQ(result.status, RelayStatus::Completed);
  EXPECT_TRUE(result.client_eof);
  EXPECT_TRUE(result.upstream_eof);
  EXPECT_EQ(result.client_to_upstream_bytes, 0U);
  EXPECT_EQ(result.upstream_to_client_bytes, 0U);
}

/** @brief Relays through one plain and one established TLS endpoint. */
TEST(Tunnel, TlsEndpointRelay) {
  SocketPair client;
  SocketPair upstream;
  TlsFixture tls;
  ASSERT_TRUE(MakeTlsFixture(&tls, upstream.first(), upstream.second()));

  bool client_handshake = false;
  bool server_handshake = false;
  auto handshake = [&]() -> Task<bool> {
    EventLoop::current()->spawn(
        RunClientHandshake(tls.client, upstream.second(), &client_handshake));
    server_handshake = co_await ServerHandshake(tls.server, upstream.first());
    for (int spins = 0; spins < 2000 && !client_handshake; ++spins) {
      co_await sleep(std::chrono::milliseconds(1));
    }
    co_return client_handshake && server_handshake;
  };
  ASSERT_TRUE(block_on(handshake()));

  PeerOutcome client_out;
  PeerOutcome upstream_out;
  const std::string client_send = "plain-client-to-tls-upstream/" +
                                  std::string(4000, 'p');
  const std::string upstream_send = "tls-upstream-to-plain-client/" +
                                    std::string(4000, 't');

  RelayOptions options;
  options.client = PlainEndpoint(client);
  options.upstream.fd = upstream.first();
  options.upstream.ssl = tls.server;
  options.max_buffered_bytes = 1024;
  options.idle_timeout = std::chrono::seconds(5);

  auto scenario = [&]() -> Task<RelayResult> {
    EventLoop::current()->spawn(
        Exchange(client.second(), client_send, upstream_send, &client_out));
    EventLoop::current()->spawn(ExchangeTls(tls.client, upstream.second(),
                                            upstream_send, client_send,
                                            &upstream_out));
    auto result = co_await ronfire::tunnel::Relay(std::move(options));
    co_await WaitForPeers(&client_out.done, &upstream_out.done);
    co_return result;
  };

  const RelayResult result = block_on(scenario());
  EXPECT_EQ(result.status, RelayStatus::Completed);
  EXPECT_EQ(result.client_to_upstream_bytes, client_send.size());
  EXPECT_EQ(result.upstream_to_client_bytes, upstream_send.size());
  EXPECT_TRUE(client_out.read_ok);
  EXPECT_TRUE(upstream_out.read_ok);
  EXPECT_EQ(client_out.received, upstream_send);
  EXPECT_EQ(upstream_out.received, client_send);
}

/** @brief Exercises ring growth and wrapping under the default buffer bound. */
TEST(Tunnel, DefaultBufferLargeTransfer) {
  SocketPair client;
  SocketPair upstream;
  PeerOutcome client_out;
  PeerOutcome upstream_out;
  std::string payload(300 * 1024, 'd');
  for (std::size_t i = 0; i < payload.size(); ++i) {
    payload[i] = static_cast<char>('a' + (i % 23));
  }

  RelayOptions options;
  options.client = PlainEndpoint(client);
  options.upstream = PlainEndpoint(upstream);
  options.idle_timeout = std::chrono::seconds(5);

  auto scenario = [&]() -> Task<RelayResult> {
    EventLoop::current()->spawn(WritePeer(client.second(), payload, &client_out));
    EventLoop::current()->spawn(
        ReadPeer(upstream.second(), payload.size(), &upstream_out));
    auto result = co_await ronfire::tunnel::Relay(std::move(options));
    co_await WaitForPeers(&client_out.done, &upstream_out.done);
    co_return result;
  };

  const RelayResult result = block_on(scenario());
  EXPECT_EQ(result.status, RelayStatus::Completed);
  EXPECT_EQ(result.client_to_upstream_bytes, payload.size());
  EXPECT_EQ(result.upstream_to_client_bytes, 0U);
  EXPECT_TRUE(result.client_eof);
  EXPECT_TRUE(result.upstream_eof);
  EXPECT_TRUE(client_out.write_ok);
  EXPECT_TRUE(upstream_out.read_ok);
  EXPECT_EQ(upstream_out.received, payload);
}

/** @brief Forwards already-buffered bytes even when they exceed the cap. */
TEST(Tunnel, InitialBytesAboveBufferBound) {
  SocketPair client;
  SocketPair upstream;
  PeerOutcome client_out;
  PeerOutcome upstream_out;
  std::string client_initial(20 * 1024, 'c');
  std::string upstream_initial(12 * 1024, 'u');
  for (std::size_t i = 0; i < client_initial.size(); ++i) {
    client_initial[i] = static_cast<char>('A' + (i % 19));
  }
  for (std::size_t i = 0; i < upstream_initial.size(); ++i) {
    upstream_initial[i] = static_cast<char>('a' + (i % 17));
  }

  RelayOptions options;
  options.client = PlainEndpoint(client);
  options.upstream = PlainEndpoint(upstream);
  options.client_initial_bytes = client_initial;
  options.upstream_initial_bytes = upstream_initial;
  options.max_buffered_bytes = 1024;
  options.idle_timeout = std::chrono::seconds(2);

  auto scenario = [&]() -> Task<RelayResult> {
    EventLoop::current()->spawn(Exchange(client.second(), std::string(),
                                         upstream_initial, &client_out));
    EventLoop::current()->spawn(Exchange(upstream.second(), std::string(),
                                         client_initial, &upstream_out));
    auto result = co_await ronfire::tunnel::Relay(std::move(options));
    co_await WaitForPeers(&client_out.done, &upstream_out.done);
    co_return result;
  };

  const RelayResult result = block_on(scenario());
  EXPECT_EQ(result.status, RelayStatus::Completed);
  EXPECT_EQ(result.client_to_upstream_bytes, client_initial.size());
  EXPECT_EQ(result.upstream_to_client_bytes, upstream_initial.size());
  EXPECT_TRUE(result.client_eof);
  EXPECT_TRUE(result.upstream_eof);
  EXPECT_TRUE(client_out.read_ok);
  EXPECT_TRUE(upstream_out.read_ok);
  EXPECT_EQ(client_out.received, upstream_initial);
  EXPECT_EQ(upstream_out.received, client_initial);
}

/** @brief Wraps a one-byte ring without dropping or reordering bytes. */
TEST(Tunnel, TinyBufferForwarding) {
  SocketPair client;
  SocketPair upstream;
  PeerOutcome client_out;
  PeerOutcome upstream_out;
  std::string payload(512, 't');
  for (std::size_t i = 0; i < payload.size(); ++i) {
    payload[i] = static_cast<char>(i % 251);
  }

  RelayOptions options;
  options.client = PlainEndpoint(client);
  options.upstream = PlainEndpoint(upstream);
  options.max_buffered_bytes = 1;
  options.idle_timeout = std::chrono::seconds(2);

  auto scenario = [&]() -> Task<RelayResult> {
    EventLoop::current()->spawn(WritePeer(client.second(), payload, &client_out));
    EventLoop::current()->spawn(
        ReadPeer(upstream.second(), payload.size(), &upstream_out));
    auto result = co_await ronfire::tunnel::Relay(std::move(options));
    co_await WaitForPeers(&client_out.done, &upstream_out.done);
    co_return result;
  };

  const RelayResult result = block_on(scenario());
  EXPECT_EQ(result.status, RelayStatus::Completed);
  EXPECT_EQ(result.client_to_upstream_bytes, payload.size());
  EXPECT_EQ(result.upstream_to_client_bytes, 0U);
  EXPECT_TRUE(client_out.write_ok);
  EXPECT_TRUE(upstream_out.read_ok);
  EXPECT_EQ(upstream_out.received, payload);
}

/** @brief Rejects missing descriptors and unbounded or nonpositive options. */
TEST(Tunnel, InvalidArguments) {
  const RelayOptions missing;
  const RelayResult missing_result =
      block_on(ronfire::tunnel::Relay(missing));
  EXPECT_EQ(missing_result.status, RelayStatus::InvalidArgument);
  EXPECT_EQ(missing_result.error, EINVAL);

  SocketPair client;
  SocketPair upstream;
  RelayOptions no_buffer;
  no_buffer.client = PlainEndpoint(client);
  no_buffer.upstream = PlainEndpoint(upstream);
  no_buffer.max_buffered_bytes = 0;
  const RelayResult no_buffer_result =
      block_on(ronfire::tunnel::Relay(std::move(no_buffer)));
  EXPECT_EQ(no_buffer_result.status, RelayStatus::InvalidArgument);

  RelayOptions no_timeout;
  no_timeout.client = PlainEndpoint(client);
  no_timeout.upstream = PlainEndpoint(upstream);
  no_timeout.idle_timeout = std::chrono::milliseconds(0);
  const RelayResult no_timeout_result =
      block_on(ronfire::tunnel::Relay(std::move(no_timeout)));
  EXPECT_EQ(no_timeout_result.status, RelayStatus::InvalidArgument);
}
