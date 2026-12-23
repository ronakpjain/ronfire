/** @file test_upstream_pool.cpp @brief Upstream HTTP/1.1 idle connection pool tests. */

#include "test_util.h"

#include <arpa/inet.h>
#include <netinet/in.h>

#include <atomic>
#include <chrono>
#include <string>
#include <utility>

#include "plugins/upstream.h"

using namespace testutil;

namespace {

/** @brief Owns an ephemeral loopback listener for pool tests. */
struct Listener {
  int fd = -1;  ///< Owned listening descriptor.
  int port = 0; ///< Ephemeral port assigned by the kernel.

  Listener() {
    fd = ::socket(AF_INET, SOCK_STREAM, 0);
    EXPECT_GE(fd, 0);
    sockaddr_in address{};
    address.sin_family = AF_INET;
    address.sin_addr.s_addr = htonl(0x7F000001u);
    address.sin_port = 0;
    EXPECT_TRUE(::bind(fd, reinterpret_cast<const sockaddr*>(&address),
                       sizeof(address)) == 0);
    EXPECT_TRUE(::listen(fd, 16) == 0);
    socklen_t length = sizeof(address);
    EXPECT_TRUE(::getsockname(fd, reinterpret_cast<sockaddr*>(&address),
                              &length) == 0);
    port = ntohs(address.sin_port);
    set_nonblocking(fd);
  }
  ~Listener() {
    if (fd >= 0) {
      ::close(fd);
    }
  }
  Listener(const Listener&) = delete;
  Listener& operator=(const Listener&) = delete;

  /** @return A plain HTTP origin for this listener. */
  std::string url() const {
    return "http://127.0.0.1:" + std::to_string(port);
  }
};

/**
 * @brief Reads one complete HTTP request, including any Content-Length body.
 * @param fd Borrowed non-blocking descriptor.
 * @return A task yielding the request bytes, or an empty string on failure.
 */
Task<std::string> ReadRequest(int fd) {
  std::string captured;
  const auto deadline = Clock::now() + std::chrono::seconds(2);
  while (captured.find("\r\n\r\n") == std::string::npos) {
    char buffer[4096];
    auto got = co_await read_once(fd, buffer, sizeof(buffer), deadline);
    if (!got.has_value() || got.value() == 0) {
      co_return captured;
    }
    captured.append(buffer, static_cast<std::size_t>(got.value()));
  }
  const std::size_t head_end = captured.find("\r\n\r\n") + 4;
  std::uint64_t length = 0;
  std::size_t at = 0;
  while (at < head_end) {
    const std::size_t next = captured.find("\r\n", at);
    if (next == std::string::npos || next >= head_end) {
      break;
    }
    const std::string line = captured.substr(at, next - at);
    const std::size_t colon = line.find(':');
    if (colon != std::string::npos) {
      std::string name = line.substr(0, colon);
      for (char& c : name) {
        if (c >= 'A' && c <= 'Z') {
          c = static_cast<char>(c + ('a' - 'A'));
        }
      }
      if (name == "content-length") {
        std::string value = line.substr(colon + 1);
        value.erase(0, value.find_first_not_of(" \t"));
        length = static_cast<std::uint64_t>(std::stoull(value));
      }
    }
    at = next + 2;
  }
  while (captured.size() - head_end < length) {
    char buffer[4096];
    auto got = co_await read_once(fd, buffer, sizeof(buffer), deadline);
    if (!got.has_value() || got.value() == 0) {
      break;
    }
    captured.append(buffer, static_cast<std::size_t>(got.value()));
  }
  co_return captured;
}

/**
 * @brief Serves scripted keep-alive exchanges on one or more connections.
 *
 * @param server Listener used for accepts.
 * @param connections Number of connections to accept.
 * @param requests_per_connection Requests to serve on each connection.
 * @param response Raw response bytes written for every request.
 * @param hold_ms Delay after each response before the connection is closed.
 * @param[out] accepted Accept counter.
 * @param[out] requests Request counter.
 * @param[out] done Set after the final close.
 * @return A task completing after the scripted exchanges.
 */
Task<void> ServeScripted(Listener* server, int connections,
                         int requests_per_connection, std::string response,
                         int hold_ms, std::atomic<int>* accepted,
                         std::atomic<int>* requests, bool* done) {
  for (int connection = 0; connection < connections; ++connection) {
    auto fd = co_await ronfire::accept_once(server->fd, std::nullopt);
    if (!fd.has_value()) {
      break;
    }
    accepted->fetch_add(1);
    for (int request = 0; request < requests_per_connection; ++request) {
      const std::string captured = co_await ReadRequest(fd.value());
      if (captured.empty()) {
        break;
      }
      requests->fetch_add(1);
      auto written = co_await write_all(fd.value(), response.data(),
                                        response.size(), std::nullopt);
      if (!written.has_value()) {
        break;
      }
    }
    if (hold_ms > 0) {
      co_await sleep(std::chrono::milliseconds(hold_ms));
    }
    ::close(fd.value());
  }
  *done = true;
}

/**
 * @brief Sends a response head, then holds the body open before closing.
 * @param server Listener used for one accept.
 * @param head Response head to send.
 * @param hold_ms Delay before the connection is closed.
 * @param[out] done Set after the close.
 * @return A task completing after the scripted exchange.
 */
Task<void> ServeHeadAndHold(Listener* server, std::string head, int hold_ms,
                            bool* done) {
  auto fd = co_await ronfire::accept_once(server->fd, std::nullopt);
  if (!fd.has_value()) {
    *done = true;
    co_return;
  }
  const std::string captured = co_await ReadRequest(fd.value());
  (void)captured;
  auto written =
      co_await write_all(fd.value(), head.data(), head.size(), std::nullopt);
  if (written.has_value()) {
    co_await sleep(std::chrono::milliseconds(hold_ms));
  }
  ::close(fd.value());
  *done = true;
}

/**
 * @brief Pulls one producer chunk and records its outcome.
 * @param body Producer to pull.
 * @param[out] done Set after the pull returns.
 * @param[out] failed Set when the pull returned an error.
 * @return A task completing after one pull.
 */
Task<void> WaitProducer(std::shared_ptr<ronfire::upstream::BodyStream> body,
                        bool* done, bool* failed) {
  auto chunk = co_await body->next();
  *done = true;
  *failed = !chunk.has_value();
}

/**
 * @brief Builds one ordinary upstream request.
 * @param target Origin-form target.
 * @return Request fields used by the pool tests.
 */
ronfire::upstream::Request MakeRequest(const std::string& target) {
  ronfire::upstream::Request request;
  request.method = "GET";
  request.target = target;
  request.deadline = Clock::now() + std::chrono::seconds(2);
  request.max_response_bytes = 1024;
  return request;
}

/**
 * @brief Waits briefly for a server completion flag.
 * @param done Flag updated by the server coroutine.
 * @return A task completing once the flag is set or the wait expires.
 */
Task<void> WaitFor(bool* done) {
  for (int i = 0; i < 100 && !*done; ++i) {
    co_await sleep(std::chrono::milliseconds(10));
  }
}

/**
 * @brief Builds a patterned payload large enough to cross reader refills.
 * @return Deterministic payload bytes.
 */
std::string TinyChunkPayload() {
  std::string payload;
  payload.reserve(16384);
  for (std::size_t i = 0; i < 16384; ++i) {
    payload.push_back(static_cast<char>('a' + (i % 26)));
  }
  return payload;
}

/**
 * @brief Encodes @p payload as many one-byte HTTP/1.1 chunks.
 * @param payload Decoded body bytes.
 * @return Complete raw chunked response bytes.
 */
std::string BuildTinyChunkedResponse(const std::string& payload) {
  std::string response =
      "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n";
  response.reserve(response.size() + payload.size() * 7 + 5);
  for (char c : payload) {
    response += "1\r\n";
    response.push_back(c);
    response += "\r\n";
  }
  response += "0\r\n\r\n";
  return response;
}

/**
 * @brief Builds one upstream request that admits the tiny-chunk payload.
 * @param target Origin-form target.
 * @return Request fields with a larger response bound.
 */
ronfire::upstream::Request MakeTinyChunkRequest(const std::string& target) {
  ronfire::upstream::Request request = MakeRequest(target);
  request.max_response_bytes = 32768;
  return request;
}

/**
 * @brief Issues two buffered requests and checks that one connection was reused.
 * @return A task yielding true when the pool reused the connection.
 */
Task<bool> CheckBufferedReuse() {
  Listener server;
  std::string error;
  auto url = ronfire::upstream::parse_url(server.url(), error);
  if (!url.has_value()) {
    co_return false;
  }
  std::atomic<int> accepted{0};
  std::atomic<int> requests{0};
  bool done = false;
  EventLoop::current()->spawn(ServeScripted(
      &server, 1, 2, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok", 0,
      &accepted, &requests, &done));
  ronfire::upstream::ConnectionPool pool;
  auto first =
      co_await ronfire::upstream::perform(*url, MakeRequest("/one"), pool);
  auto second =
      co_await ronfire::upstream::perform(*url, MakeRequest("/two"), pool);
  co_await WaitFor(&done);
  const auto stats = pool.stats();
  co_return first.has_value() && second.has_value() &&
      accepted.load() == 1 && requests.load() == 2 && stats.hits == 1 &&
      stats.misses == 1 && stats.released == 2 && pool.idle_count() == 1;
}

/**
 * @brief Verifies that close-delimited responses are never retained.
 * @return A task yielding true when two fresh connections were used.
 */
Task<bool> CheckCloseDelimitedExcluded() {
  Listener server;
  std::string error;
  auto url = ronfire::upstream::parse_url(server.url(), error);
  if (!url.has_value()) {
    co_return false;
  }
  std::atomic<int> accepted{0};
  std::atomic<int> requests{0};
  bool done = false;
  EventLoop::current()->spawn(ServeScripted(
      &server, 2, 1, "HTTP/1.1 200 OK\r\n\r\nbody", 0, &accepted, &requests,
      &done));
  ronfire::upstream::ConnectionPool pool;
  auto first =
      co_await ronfire::upstream::perform(*url, MakeRequest("/one"), pool);
  auto second =
      co_await ronfire::upstream::perform(*url, MakeRequest("/two"), pool);
  co_await WaitFor(&done);
  const auto stats = pool.stats();
  co_return first.has_value() && second.has_value() &&
      accepted.load() == 2 && stats.released == 0 && pool.idle_count() == 0;
}

/**
 * @brief Verifies that a backend Connection: close response is not retained.
 * @return A task yielding true when two fresh connections were used.
 */
Task<bool> CheckConnectionCloseExcluded() {
  Listener server;
  std::string error;
  auto url = ronfire::upstream::parse_url(server.url(), error);
  if (!url.has_value()) {
    co_return false;
  }
  std::atomic<int> accepted{0};
  std::atomic<int> requests{0};
  bool done = false;
  EventLoop::current()->spawn(ServeScripted(
      &server, 2, 1,
      "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok", 0,
      &accepted, &requests, &done));
  ronfire::upstream::ConnectionPool pool;
  auto first =
      co_await ronfire::upstream::perform(*url, MakeRequest("/one"), pool);
  auto second =
      co_await ronfire::upstream::perform(*url, MakeRequest("/two"), pool);
  co_await WaitFor(&done);
  const auto stats = pool.stats();
  co_return first.has_value() && second.has_value() &&
      accepted.load() == 2 && stats.released == 0 && pool.idle_count() == 0;
}

/**
 * @brief Verifies lazy idle expiry before the next checkout.
 * @return A task yielding true when the expired connection was not reused.
 */
Task<bool> CheckIdleExpiry() {
  Listener server;
  std::string error;
  auto url = ronfire::upstream::parse_url(server.url(), error);
  if (!url.has_value()) {
    co_return false;
  }
  std::atomic<int> accepted{0};
  std::atomic<int> requests{0};
  bool done = false;
  EventLoop::current()->spawn(ServeScripted(
      &server, 2, 1, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok", 100,
      &accepted, &requests, &done));
  ronfire::upstream::ConnectionPool::Options options;
  options.idle_timeout = std::chrono::milliseconds(50);
  ronfire::upstream::ConnectionPool pool(options);
  auto first =
      co_await ronfire::upstream::perform(*url, MakeRequest("/one"), pool);
  if (!first.has_value() || pool.idle_count() != 1) {
    co_return false;
  }
  co_await sleep(std::chrono::milliseconds(80));
  pool.prune(Clock::now());
  const auto expired = pool.stats().expired;
  auto second =
      co_await ronfire::upstream::perform(*url, MakeRequest("/two"), pool);
  co_await WaitFor(&done);
  co_return expired == 1 && second.has_value() && accepted.load() == 2 &&
      pool.stats().hits == 0;
}

/**
 * @brief Verifies the per-origin idle bound and oldest-first eviction.
 * @return A task yielding true when only the newest entries were retained.
 */
Task<bool> CheckBoundEviction() {
  Listener server;
  std::string error;
  auto url = ronfire::upstream::parse_url(server.url(), error);
  if (!url.has_value()) {
    co_return false;
  }
  ronfire::upstream::ConnectionPool::Options options;
  options.max_idle_per_origin = 2;
  ronfire::upstream::ConnectionPool pool(options);
  for (int i = 0; i < 3; ++i) {
    auto connection = co_await ronfire::upstream::open_connection(
        *url, Clock::now() + std::chrono::seconds(2));
    if (!connection.has_value()) {
      co_return false;
    }
    pool.release(*url, std::move(connection.value()), Clock::now());
  }
  const auto stats = pool.stats();
  co_return stats.released == 3 && stats.idle_evictions == 1 &&
      pool.idle_count() == 2;
}

/**
 * @brief Verifies that a dead pooled connection is discarded and replaced.
 * @return A task yielding true when the retried request succeeded on a new link.
 */
Task<bool> CheckStaleConnectionIsDiscarded() {
  Listener server;
  std::string error;
  auto url = ronfire::upstream::parse_url(server.url(), error);
  if (!url.has_value()) {
    co_return false;
  }
  std::atomic<int> accepted{0};
  std::atomic<int> requests{0};
  bool done = false;
  EventLoop::current()->spawn(ServeScripted(
      &server, 2, 1, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok", 50,
      &accepted, &requests, &done));
  ronfire::upstream::ConnectionPool pool;
  auto first =
      co_await ronfire::upstream::perform(*url, MakeRequest("/one"), pool);
  if (!first.has_value() || pool.idle_count() != 1) {
    co_return false;
  }
  co_await sleep(std::chrono::milliseconds(120));
  auto second =
      co_await ronfire::upstream::perform(*url, MakeRequest("/two"), pool);
  co_await WaitFor(&done);
  const auto stats = pool.stats();
  co_return second.has_value() && accepted.load() == 2 &&
      requests.load() == 2 && stats.stale_discarded >= 1 && stats.hits == 0;
}

/**
 * @brief Verifies that a streamed body returns its connection after completion.
 * @return A task yielding true when the second request reused the connection.
 */
Task<bool> CheckStreamCompletionReturnsToPool() {
  Listener server;
  std::string error;
  auto url = ronfire::upstream::parse_url(server.url(), error);
  if (!url.has_value()) {
    co_return false;
  }
  std::atomic<int> accepted{0};
  std::atomic<int> requests{0};
  bool done = false;
  EventLoop::current()->spawn(ServeScripted(
      &server, 1, 2, "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello", 0,
      &accepted, &requests, &done));
  ronfire::upstream::ConnectionPool pool;
  auto stream = co_await ronfire::upstream::perform_stream(
      *url, MakeRequest("/stream"), std::chrono::milliseconds(1000), pool);
  if (!stream.has_value() || stream.value().body == nullptr) {
    co_return false;
  }
  std::string body;
  for (;;) {
    auto chunk = co_await stream.value().body->next();
    if (!chunk.has_value()) {
      co_return false;
    }
    body.append(chunk.value().data.begin(), chunk.value().data.end());
    if (chunk.value().end) {
      break;
    }
  }
  if (body != "hello" || pool.idle_count() != 1) {
    co_return false;
  }
  auto second =
      co_await ronfire::upstream::perform(*url, MakeRequest("/next"), pool);
  co_await WaitFor(&done);
  co_return second.has_value() && accepted.load() == 1 &&
      requests.load() == 2 && pool.stats().hits == 1;
}

/**
 * @brief Verifies buffered decoding of a chunked body split into tiny chunks.
 * @return A task yielding true when the body matched and the connection pooled.
 */
Task<bool> CheckTinyChunkedBuffered() {
  Listener server;
  std::string error;
  auto url = ronfire::upstream::parse_url(server.url(), error);
  if (!url.has_value()) {
    co_return false;
  }
  const std::string payload = TinyChunkPayload();
  const std::string response = BuildTinyChunkedResponse(payload);
  std::atomic<int> accepted{0};
  std::atomic<int> requests{0};
  bool done = false;
  EventLoop::current()->spawn(ServeScripted(&server, 1, 2, response, 0,
                                           &accepted, &requests, &done));
  ronfire::upstream::ConnectionPool pool;
  auto first = co_await ronfire::upstream::perform(
      *url, MakeTinyChunkRequest("/tiny"), pool);
  if (!first.has_value() || first.value().status != 200) {
    co_return false;
  }
  const std::string body(first.value().body.begin(), first.value().body.end());
  if (body != payload) {
    co_return false;
  }
  auto second = co_await ronfire::upstream::perform(
      *url, MakeTinyChunkRequest("/again"), pool);
  co_await WaitFor(&done);
  const auto stats = pool.stats();
  co_return second.has_value() && accepted.load() == 1 &&
      requests.load() == 2 && stats.hits == 1 && pool.idle_count() == 1;
}

/**
 * @brief Verifies streamed decoding of a chunked body split into tiny chunks.
 * @return A task yielding true when the body matched and the connection pooled.
 */
Task<bool> CheckTinyChunkedStreamed() {
  Listener server;
  std::string error;
  auto url = ronfire::upstream::parse_url(server.url(), error);
  if (!url.has_value()) {
    co_return false;
  }
  const std::string payload = TinyChunkPayload();
  const std::string response = BuildTinyChunkedResponse(payload);
  std::atomic<int> accepted{0};
  std::atomic<int> requests{0};
  bool done = false;
  EventLoop::current()->spawn(ServeScripted(&server, 1, 2, response, 0,
                                           &accepted, &requests, &done));
  ronfire::upstream::ConnectionPool pool;
  auto stream = co_await ronfire::upstream::perform_stream(
      *url, MakeTinyChunkRequest("/tiny"), std::chrono::milliseconds(1000),
      pool);
  if (!stream.has_value() || stream.value().body == nullptr) {
    co_return false;
  }
  std::string body;
  for (;;) {
    auto chunk = co_await stream.value().body->next();
    if (!chunk.has_value()) {
      co_return false;
    }
    body.append(chunk.value().data.begin(), chunk.value().data.end());
    if (chunk.value().end) {
      break;
    }
  }
  if (body != payload || pool.idle_count() != 1) {
    co_return false;
  }
  auto second = co_await ronfire::upstream::perform(
      *url, MakeTinyChunkRequest("/again"), pool);
  co_await WaitFor(&done);
  co_return second.has_value() && accepted.load() == 1 &&
      requests.load() == 2 && pool.stats().hits == 1;
}

/**
 * @brief Verifies that cancelling an incomplete stream closes the connection.
 * @return A task yielding true when the cancelled connection was not pooled.
 */
Task<bool> CheckCancelledStreamExcluded() {
  Listener server;
  std::string error;
  auto url = ronfire::upstream::parse_url(server.url(), error);
  if (!url.has_value()) {
    co_return false;
  }
  bool done = false;
  EventLoop::current()->spawn(ServeHeadAndHold(
      &server, "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\n", 200, &done));
  ronfire::upstream::ConnectionPool pool;
  auto stream = co_await ronfire::upstream::perform_stream(
      *url, MakeRequest("/hold"), std::chrono::milliseconds(2000), pool);
  if (!stream.has_value() || stream.value().body == nullptr) {
    co_return false;
  }
  bool pulled = false;
  bool failed = false;
  EventLoop::current()->spawn(
      WaitProducer(stream.value().body, &pulled, &failed));
  co_await sleep(std::chrono::milliseconds(50));
  if (pulled) {
    co_return false;
  }
  stream.value().body->cancel();
  co_await sleep(std::chrono::milliseconds(50));
  co_await WaitFor(&done);
  co_return pulled && failed && pool.idle_count() == 0 &&
      pool.stats().released == 0;
}

}  // namespace

/** @brief Buffered requests reuse one pooled origin connection. */
TEST(UpstreamPool, BufferedReuse) { EXPECT_TRUE(block_on(CheckBufferedReuse())); }

/** @brief Close-delimited responses close instead of returning to the pool. */
TEST(UpstreamPool, CloseDelimitedExcluded) {
  EXPECT_TRUE(block_on(CheckCloseDelimitedExcluded()));
}

/** @brief Backend Connection: close responses close instead of pooling. */
TEST(UpstreamPool, ConnectionCloseExcluded) {
  EXPECT_TRUE(block_on(CheckConnectionCloseExcluded()));
}

/** @brief Idle connections expire lazily before the next checkout. */
TEST(UpstreamPool, IdleExpiry) { EXPECT_TRUE(block_on(CheckIdleExpiry())); }

/** @brief The per-origin bound evicts the oldest idle connection. */
TEST(UpstreamPool, BoundEviction) {
  EXPECT_TRUE(block_on(CheckBoundEviction()));
}

/** @brief A connection closed while idle is discarded and replaced once. */
TEST(UpstreamPool, StaleConnectionIsDiscarded) {
  EXPECT_TRUE(block_on(CheckStaleConnectionIsDiscarded()));
}

/** @brief A fully consumed streamed body returns its connection to the pool. */
TEST(UpstreamPool, StreamCompletionReturnsToPool) {
  EXPECT_TRUE(block_on(CheckStreamCompletionReturnsToPool()));
}

/** @brief Tiny chunked bodies decode in linear time and remain poolable. */
TEST(UpstreamPool, TinyChunkedBuffered) {
  EXPECT_TRUE(block_on(CheckTinyChunkedBuffered()));
}

/** @brief Tiny streamed chunks decode in linear time and remain poolable. */
TEST(UpstreamPool, TinyChunkedStreamed) {
  EXPECT_TRUE(block_on(CheckTinyChunkedStreamed()));
}

/** @brief Cancelling an incomplete stream closes instead of pooling. */
TEST(UpstreamPool, CancelledStreamExcluded) {
  EXPECT_TRUE(block_on(CheckCancelledStreamExcluded()));
}
