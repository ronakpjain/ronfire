/** @file test_transport.cpp @brief Transport tests. */

#include <arpa/inet.h>
#include <netinet/in.h>

#include <cstring>
#include <memory>
#include <utility>
#include <vector>

#include "test_util.h"

using namespace testutil;

namespace {

/** @brief Sends one byte immediately, then another after a delay. */
class DelayedProducer : public ronfire::HttpResponse::BodyProducer {
 public:
  /** @return The next delayed chunk. */
  Task<ronfire::runtime::Expected<ronfire::HttpResponse::StreamChunk,
                                  std::string>>
  next() override {
    if (cancelled_) {
      co_return ronfire::runtime::Expected<
          ronfire::HttpResponse::StreamChunk, std::string>::fail("cancelled");
    }
    if (step_ == 0) {
      ++step_;
      ronfire::HttpResponse::StreamChunk chunk;
      chunk.data.push_back('x');
      co_return ronfire::runtime::Expected<
          ronfire::HttpResponse::StreamChunk, std::string>::ok(
          std::move(chunk));
    }
    if (step_ == 1) {
      ++step_;
      co_await sleep(std::chrono::milliseconds(120));
      ronfire::HttpResponse::StreamChunk chunk;
      chunk.data.push_back('y');
      chunk.end = true;
      co_return ronfire::runtime::Expected<
          ronfire::HttpResponse::StreamChunk, std::string>::ok(
          std::move(chunk));
    }
    co_return ronfire::runtime::Expected<ronfire::HttpResponse::StreamChunk,
                                         std::string>::fail("exhausted");
  }

  /** @brief Records cancellation. */
  void cancel() override { cancelled_ = true; }

 private:
  int step_ = 0;        ///< Producer state.
  bool cancelled_ = false; ///< Whether the writer cancelled the stream.
};

/** @brief Emits a scripted sequence of body chunks. */
class ScriptedProducer : public ronfire::HttpResponse::BodyProducer {
 public:
  /** @brief One scripted chunk and whether it ends the stream. */
  struct Piece {
    std::string bytes;
    bool end = false;
  };

  /** @param pieces Ordered chunks returned by successive pulls. */
  explicit ScriptedProducer(std::vector<Piece> pieces)
      : pieces_(std::move(pieces)) {}

  /** @return The next scripted chunk, or a failure after cancellation. */
  Task<ronfire::runtime::Expected<ronfire::HttpResponse::StreamChunk,
                                  std::string>>
  next() override {
    using Result = ronfire::runtime::Expected<ronfire::HttpResponse::StreamChunk,
                                             std::string>;
    if (cancelled_) {
      co_return Result::fail("cancelled");
    }
    if (index_ >= pieces_.size()) {
      co_return Result::fail("exhausted");
    }
    const Piece& piece = pieces_[index_++];
    ronfire::HttpResponse::StreamChunk chunk;
    chunk.data.assign(piece.bytes.begin(), piece.bytes.end());
    chunk.end = piece.end;
    co_return Result::ok(std::move(chunk));
  }

  /** @brief Records cancellation. */
  void cancel() override { cancelled_ = true; }

 private:
  std::vector<Piece> pieces_; ///< Remaining scripted chunks.
  std::size_t index_ = 0;     ///< Next chunk index.
  bool cancelled_ = false;    ///< Whether the writer cancelled the stream.
};

/** @brief Completion state shared with a spawned response sender. */
struct SendOutcome {
  bool done = false; ///< Whether the send attempt returned.
  bool ok = false;   ///< Whether the send attempt succeeded.
};

/**
 * @brief Sends one plain response and records its completion.
 * @param fd Borrowed descriptor.
 * @param response Response kept alive by the task.
 * @param outcome Shared completion state.
 * @return A task completing after the send attempt.
 */
Task<void> SendPlainAndRecord(int fd,
                              std::shared_ptr<ronfire::HttpResponse> response,
                              std::shared_ptr<SendOutcome> outcome) {
  auto sent = co_await ronfire::send_response(fd, *response, nullptr);
  outcome->ok = sent.has_value();
  outcome->done = true;
  co_return;
}

/**
 * @brief Reads from one socket end until the expected text appears or timeout.
 * @param fd Borrowed non-blocking descriptor.
 * @param expected Text to wait for.
 * @param timeout Absolute wait budget.
 * @return Accumulated bytes, including any bytes past the match.
 */
Task<std::string> ReadUntil(int fd, const std::string& expected,
                            std::chrono::milliseconds timeout) {
  std::string seen;
  const auto deadline = Clock::now() + timeout;
  while (seen.find(expected) == std::string::npos) {
    char buffer[512];
    auto got = co_await read_once(fd, buffer, sizeof(buffer), deadline);
    if (!got.has_value() || got.value() == 0) {
      break;
    }
    seen.append(buffer, static_cast<std::size_t>(got.value()));
  }
  co_return seen;
}

/**
 * @brief Reads until the expected byte count is collected or timeout.
 * @param fd Borrowed non-blocking descriptor.
 * @param expected Desired byte count.
 * @param timeout Absolute wait budget.
 * @return Accumulated bytes, possibly fewer than requested on failure.
 */
Task<std::string> ReadBytes(int fd, std::size_t expected,
                            std::chrono::milliseconds timeout) {
  std::string seen;
  const auto deadline = Clock::now() + timeout;
  char buffer[8192];
  while (seen.size() < expected) {
    auto got = co_await read_once(fd, buffer, sizeof(buffer), deadline);
    if (!got.has_value() || got.value() == 0) {
      break;
    }
    seen.append(buffer, static_cast<std::size_t>(got.value()));
  }
  co_return seen;
}

/**
 * @brief Sends one streaming response and discards its completion value.
 * @param fd Borrowed descriptor.
 * @param response Response kept alive by the task.
 * @return A task completing after the send attempt.
 */
Task<void> SendStreaming(int fd, std::shared_ptr<ronfire::HttpResponse> response) {
  co_await ronfire::send_response(fd, *response, nullptr);
}

/**
 * @brief Verifies one streaming framing mode sends headers and the first chunk
 *        before the producer finishes.
 * @param framing Downstream framing mode.
 * @param headers Wire headers for that mode.
 * @param expected_tail Bytes expected after the first read.
 */
void CheckStreamingFirstByte(ronfire::HttpResponse::StreamFraming framing,
                             std::string headers,
                             const std::string& expected_tail) {
  SocketPair pair;
  auto scenario = [&]() -> Task<bool> {
    auto response = std::make_shared<ronfire::HttpResponse>();
    response->status = "HTTP/1.1 200 OK\r\n";
    response->headers = std::move(headers);
    response->stream_framing = framing;
    response->stream_content_length =
        framing == ronfire::HttpResponse::StreamFraming::ContentLength ? 2 : 0;
    response->stream = std::make_shared<DelayedProducer>();
    EventLoop::current()->spawn(SendStreaming(pair.first(), response));
    const std::string first =
        co_await ReadUntil(pair.second(), "x", std::chrono::milliseconds(80));
    if (first.find("HTTP/1.1 200 OK") == std::string::npos ||
        first.find("x") == std::string::npos ||
        first.find("y") != std::string::npos) {
      co_return false;
    }
    co_await sleep(std::chrono::milliseconds(250));
    const std::string tail =
        co_await ReadUntil(pair.second(), expected_tail,
                           std::chrono::milliseconds(200));
    co_return tail.find(expected_tail) != std::string::npos;
  };
  EXPECT_TRUE(block_on(scenario()));
}

}  // namespace

/** @brief Binds a real Unix listener, accepts a client, and sends an HTTP response. */
TEST(Transport, BindSendReceive) {
  namespace transport = ronfire;
  const std::string path =
      "/tmp/ronfire-transport-test-" + std::to_string(::getpid()) + ".sock";
  auto listener = transport::create_socket(path);
  ASSERT_TRUE(listener.has_value()) << "bind failed";
  // Blocking client connecting to the bound path.
  const int client = ::socket(AF_UNIX, SOCK_STREAM, 0);
  ASSERT_GE(client, 0);
  sockaddr_un address{};
  address.sun_family = AF_UNIX;
  path.copy(address.sun_path, path.size());
  address.sun_path[path.size()] = '\0';
  ASSERT_EQ(::connect(client,
                      reinterpret_cast<const sockaddr*>(&address),
                      sizeof(address)), 0);
  // Accept + send via the runtime; client reads back synchronously.
  auto scenario = [&]() -> Task<bool> {
    auto accepted = co_await transport::accept_once(listener.value(),
                                                    std::nullopt);
    if (!accepted.has_value()) co_return false;
    ronfire::HttpResponse response;
    response.status = "HTTP/1.1 200 OK\r\n";
    response.headers = "Content-Length: 2\r\n\r\n";
    response.body = {'h', 'i'};
    auto sent = co_await transport::send_response(
        accepted.value(), response, nullptr);
    ::close(accepted.value());
    co_return sent.has_value();
  };
  EXPECT_TRUE(block_on(scenario()));
  char buffer[128];
  const ssize_t n = ::read(client, buffer, sizeof(buffer));
  EXPECT_GT(n, 0);
  EXPECT_NE(std::string(buffer, static_cast<std::size_t>(n))
                .find("HTTP/1.1 200 OK"),
            std::string::npos);
  ::close(client);
  ::close(listener.value());
  ::unlink(path.c_str());
}

/** @brief Resolves numeric IPv4/IPv6 peer addresses and empty Unix peers. */
TEST(Transport, PeerIpAddress) {
  SocketPair pair;
  EXPECT_EQ(ronfire::peer_ip_address(pair.first()), "");

  auto listener = ronfire::create_tcp_socket(0);
  ASSERT_TRUE(listener.has_value()) << std::strerror(listener.error().err);
  sockaddr_storage bound{};
  socklen_t bound_length = sizeof(bound);
  ASSERT_EQ(::getsockname(listener.value(),
                          reinterpret_cast<sockaddr*>(&bound), &bound_length),
            0);
  const int client = ::socket(bound.ss_family, SOCK_STREAM, 0);
  ASSERT_GE(client, 0);
  if (bound.ss_family == AF_INET6) {
    auto address = reinterpret_cast<sockaddr_in6&>(bound);
    address.sin6_addr = in6addr_loopback;
    ASSERT_EQ(::connect(client, reinterpret_cast<sockaddr*>(&address),
                        sizeof(address)), 0);
  } else {
    auto address = reinterpret_cast<sockaddr_in&>(bound);
    address.sin_addr.s_addr = htonl(0x7f000001u);
    ASSERT_EQ(::connect(client, reinterpret_cast<sockaddr*>(&address),
                        sizeof(address)), 0);
  }
  const int accepted = block_on([&]() -> Task<int> {
    auto result = co_await ronfire::accept_once(listener.value(),
                                                std::nullopt);
    co_return result.has_value() ? result.value() : -1;
  }());
  ASSERT_GE(accepted, 0);
  EXPECT_EQ(ronfire::peer_ip_address(accepted),
            bound.ss_family == AF_INET6 ? "::1" : "127.0.0.1");
  ::close(accepted);
  ::close(client);
  ::close(listener.value());

  EXPECT_EQ(ronfire::peer_ip_address(-1), "");
}

/** @brief Binds a TCP listener on an ephemeral port and serves one response. */
TEST(Transport, TcpBindSendReceive) {
  auto listener = ronfire::create_tcp_socket(0);
  ASSERT_TRUE(listener.has_value()) << std::strerror(listener.error().err);
  sockaddr_storage bound{};
  socklen_t bound_length = sizeof(bound);
  ASSERT_EQ(::getsockname(listener.value(),
                          reinterpret_cast<sockaddr*>(&bound), &bound_length),
            0);
  const int client = ::socket(bound.ss_family, SOCK_STREAM, 0);
  ASSERT_GE(client, 0);
  if (bound.ss_family == AF_INET6) {
    auto address = reinterpret_cast<sockaddr_in6&>(bound);
    address.sin6_addr = in6addr_loopback;
    ASSERT_EQ(::connect(client, reinterpret_cast<sockaddr*>(&address),
                        sizeof(address)), 0);
  } else {
    auto address = reinterpret_cast<sockaddr_in&>(bound);
    address.sin_addr.s_addr = htonl(0x7f000001u);  // 127.0.0.1
    ASSERT_EQ(::connect(client, reinterpret_cast<sockaddr*>(&address),
                        sizeof(address)), 0);
  }
  auto scenario = [&]() -> Task<bool> {
    auto accepted = co_await ronfire::accept_once(listener.value(),
                                                  std::nullopt);
    if (!accepted.has_value()) co_return false;
    ronfire::HttpResponse response;
    response.status = "HTTP/1.1 200 OK\r\n";
    response.headers = "Content-Length: 2\r\n\r\n";
    response.body = {'h', 'i'};
    auto sent = co_await ronfire::send_response(
        accepted.value(), response, nullptr);
    ::close(accepted.value());
    co_return sent.has_value();
  };
  EXPECT_TRUE(block_on(scenario()));
  char buffer[128];
  const ssize_t n = ::read(client, buffer, sizeof(buffer));
  EXPECT_GT(n, 0);
  EXPECT_NE(std::string(buffer, static_cast<std::size_t>(n))
                .find("HTTP/1.1 200 OK"),
            std::string::npos);
  ::close(client);
  ::close(listener.value());
}

/** @brief Verifies chunked streaming sends headers and first bytes early. */
TEST(Transport, StreamsChunkedFirstByte) {
  CheckStreamingFirstByte(
      ronfire::HttpResponse::StreamFraming::Chunked,
      "Transfer-Encoding: chunked\r\n\r\n", "0\r\n\r\n");
}

/** @brief Verifies known-length streaming sends headers and first bytes early. */
TEST(Transport, StreamsContentLengthFirstByte) {
  CheckStreamingFirstByte(
      ronfire::HttpResponse::StreamFraming::ContentLength,
      "Content-Length: 2\r\n\r\n", "y");
}

/** @brief Verifies close-delimited streaming sends headers and first bytes early. */
TEST(Transport, StreamsCloseDelimitedFirstByte) {
  CheckStreamingFirstByte(
      ronfire::HttpResponse::StreamFraming::CloseDelimited, "\r\n", "y");
}

/** @brief Verifies chunked streaming preserves boundaries and merges terminator. */
TEST(Transport, StreamsChunkedExactFraming) {
  auto scenario = []() -> Task<bool> {
    SocketPair pair;
    ronfire::HttpResponse response;
    response.status = "HTTP/1.1 200 OK\r\n";
    response.headers = "Transfer-Encoding: chunked\r\n\r\n";
    response.stream_framing = ronfire::HttpResponse::StreamFraming::Chunked;
    response.stream = std::make_shared<ScriptedProducer>(
        std::vector<ScriptedProducer::Piece>{
            {"hello", false}, {"", false}, {"!", false}, {"world!", true}});
    auto sent = co_await ronfire::send_response(pair.first(), response, nullptr);
    if (!sent.has_value()) {
      co_return false;
    }
    const std::string expected =
        "HTTP/1.1 200 OK\r\n"
        "Transfer-Encoding: chunked\r\n\r\n"
        "5\r\nhello\r\n"
        "1\r\n!\r\n"
        "6\r\nworld!\r\n"
        "0\r\n\r\n";
    const std::string got = co_await ReadBytes(
        pair.second(), expected.size(), std::chrono::milliseconds(200));
    char extra = 0;
    auto more = co_await read_once(pair.second(), &extra, 1,
                                   Clock::now() + std::chrono::milliseconds(10));
    co_return got == expected && !more.has_value();
  };
  EXPECT_TRUE(block_on(scenario()));
}

/** @brief Verifies an empty final chunk still emits the chunked terminator. */
TEST(Transport, StreamsChunkedEmptyFinalChunk) {
  auto scenario = []() -> Task<bool> {
    SocketPair pair;
    ronfire::HttpResponse response;
    response.status = "HTTP/1.1 200 OK\r\n";
    response.headers = "Transfer-Encoding: chunked\r\n\r\n";
    response.stream_framing = ronfire::HttpResponse::StreamFraming::Chunked;
    response.stream = std::make_shared<ScriptedProducer>(
        std::vector<ScriptedProducer::Piece>{{"ok", false}, {"", true}});
    auto sent = co_await ronfire::send_response(pair.first(), response, nullptr);
    if (!sent.has_value()) {
      co_return false;
    }
    const std::string expected =
        "HTTP/1.1 200 OK\r\n"
        "Transfer-Encoding: chunked\r\n\r\n"
        "2\r\nok\r\n"
        "0\r\n\r\n";
    const std::string got = co_await ReadBytes(
        pair.second(), expected.size(), std::chrono::milliseconds(200));
    co_return got == expected;
  };
  EXPECT_TRUE(block_on(scenario()));
}

/** @brief Verifies content-length streaming concatenates chunks without framing. */
TEST(Transport, StreamsContentLengthExactFraming) {
  auto scenario = []() -> Task<bool> {
    SocketPair pair;
    ronfire::HttpResponse response;
    response.status = "HTTP/1.1 200 OK\r\n";
    response.headers = "Content-Length: 5\r\n\r\n";
    response.stream_framing = ronfire::HttpResponse::StreamFraming::ContentLength;
    response.stream_content_length = 5;
    response.stream = std::make_shared<ScriptedProducer>(
        std::vector<ScriptedProducer::Piece>{{"ab", false}, {"cde", true}});
    auto sent = co_await ronfire::send_response(pair.first(), response, nullptr);
    if (!sent.has_value()) {
      co_return false;
    }
    const std::string expected =
        "HTTP/1.1 200 OK\r\n"
        "Content-Length: 5\r\n\r\n"
        "abcde";
    const std::string got = co_await ReadBytes(
        pair.second(), expected.size(), std::chrono::milliseconds(200));
    co_return got == expected;
  };
  EXPECT_TRUE(block_on(scenario()));
}

/** @brief Verifies a large response waits for writability and writes exact bytes. */
TEST(Transport, LargeResponseBackpressureExactWire) {
  constexpr std::size_t kBodySize = 262144;
  auto scenario = [&]() -> Task<bool> {
    SocketPair pair;
    int send_buffer = 4096;
    ::setsockopt(pair.first(), SOL_SOCKET, SO_SNDBUF, &send_buffer,
                 sizeof(send_buffer));
    auto response = std::make_shared<ronfire::HttpResponse>();
    response->status = "HTTP/1.1 200 OK\r\n";
    response->headers = "Content-Length: 262144\r\n\r\n";
    response->body.assign(kBodySize, 'z');
    auto outcome = std::make_shared<SendOutcome>();
    EventLoop::current()->spawn(
        SendPlainAndRecord(pair.first(), response, outcome));
    co_await sleep(std::chrono::milliseconds(20));
    const std::string expected = response->status + response->headers +
                                 std::string(kBodySize, 'z');
    const std::string got = co_await ReadBytes(
        pair.second(), expected.size(), std::chrono::milliseconds(2000));
    const auto deadline = Clock::now() + std::chrono::milliseconds(1000);
    while (!outcome->done && Clock::now() < deadline) {
      co_await sleep(std::chrono::milliseconds(1));
    }
    co_return outcome->done && outcome->ok && got == expected;
  };
  EXPECT_TRUE(block_on(scenario()));
}

/** @brief Verifies backpressure and exact wire framing for a large chunked stream. */
TEST(Transport, LargeChunkedStreamBackpressureExactWire) {
  constexpr std::size_t kChunkSize = 262144;
  auto scenario = [&]() -> Task<bool> {
    SocketPair pair;
    int send_buffer = 4096;
    ::setsockopt(pair.first(), SOL_SOCKET, SO_SNDBUF, &send_buffer,
                 sizeof(send_buffer));
    auto response = std::make_shared<ronfire::HttpResponse>();
    response->status = "HTTP/1.1 200 OK\r\n";
    response->headers = "Transfer-Encoding: chunked\r\n\r\n";
    response->stream_framing = ronfire::HttpResponse::StreamFraming::Chunked;
    response->stream = std::make_shared<ScriptedProducer>(
        std::vector<ScriptedProducer::Piece>{
            {std::string(kChunkSize, 'q'), true}});
    auto outcome = std::make_shared<SendOutcome>();
    EventLoop::current()->spawn(
        SendPlainAndRecord(pair.first(), response, outcome));
    co_await sleep(std::chrono::milliseconds(20));
    const std::string expected = response->status + response->headers +
                                 "40000\r\n" + std::string(kChunkSize, 'q') +
                                 "\r\n0\r\n\r\n";
    const std::string got = co_await ReadBytes(
        pair.second(), expected.size(), std::chrono::milliseconds(2000));
    const auto deadline = Clock::now() + std::chrono::milliseconds(1000);
    while (!outcome->done && Clock::now() < deadline) {
      co_await sleep(std::chrono::milliseconds(1));
    }
    co_return outcome->done && outcome->ok && got == expected;
  };
  EXPECT_TRUE(block_on(scenario()));
}

