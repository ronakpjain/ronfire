/** @file test_http2.cpp @brief HTTP/2 framing, multiplexing, and flow-control tests. */

#include <unistd.h>

#include <chrono>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <unordered_map>
#include <utility>
#include <vector>

#include "hpack.h"
#include "http2.h"
#include "test_util.h"

using namespace testutil;

namespace {

constexpr std::string_view kPreface = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

/** @brief One parsed HTTP/2 frame from the server. */
struct Frame {
  std::uint8_t type = 0;   ///< Frame type.
  std::uint8_t flags = 0;  ///< Frame flags.
  std::uint32_t stream = 0; ///< Stream identifier.
  std::string payload;     ///< Frame payload.
};

/**
 * @param out Destination buffer.
 * @param value Value to append big-endian.
 */
void AppendUint32(std::string& out, std::uint32_t value) {
  out.push_back(static_cast<char>((value >> 24) & 0xff));
  out.push_back(static_cast<char>((value >> 16) & 0xff));
  out.push_back(static_cast<char>((value >> 8) & 0xff));
  out.push_back(static_cast<char>(value & 0xff));
}

/**
 * @param out Destination buffer.
 * @param type Frame type.
 * @param flags Frame flags.
 * @param stream Stream identifier.
 * @param payload Frame payload.
 */
void AppendFrame(std::string& out, std::uint8_t type, std::uint8_t flags,
                 std::uint32_t stream, std::string_view payload) {
  const auto length = static_cast<std::uint32_t>(payload.size());
  out.push_back(static_cast<char>((length >> 16) & 0xff));
  out.push_back(static_cast<char>((length >> 8) & 0xff));
  out.push_back(static_cast<char>(length & 0xff));
  out.push_back(static_cast<char>(type));
  out.push_back(static_cast<char>(flags));
  AppendUint32(out, stream);
  out.append(payload.data(), payload.size());
}

/** @brief Minimal client-side frame writer and reader for one socket. */
class H2Client {
 public:
  /** @param fd Borrowed non-blocking client descriptor. */
  explicit H2Client(int fd) : fd_(fd) {}

  /** @return The borrowed descriptor. */
  int fd() const noexcept { return fd_; }

  /**
   * @brief Sends the client preface and an optional initial-window setting.
   * @param initial_window Optional SETTINGS_INITIAL_WINDOW_SIZE value.
   * @return A task yielding true on success.
   */
  Task<bool> Start(std::optional<std::uint32_t> initial_window = std::nullopt) {
    std::string bytes(kPreface);
    std::string settings;
    if (initial_window.has_value()) {
      settings.push_back(0);
      settings.push_back(4);
      AppendUint32(settings, *initial_window);
    }
    AppendFrame(bytes, 4, 0, 0, settings);
    co_return co_await Write(bytes);
  }

  /**
   * @brief Sends one request HEADERS frame.
   * @param stream Odd client stream identifier.
   * @param headers HPACK-encoded header fields.
   * @param end_stream Whether the request ends with these headers.
   * @return A task yielding true on success.
   */
  Task<bool> SendRequest(std::uint32_t stream,
                         const ronfire::HpackHeaders& headers,
                         bool end_stream) {
    const std::vector<std::uint8_t> block = ronfire::encode_hpack(headers);
    std::string frame;
    AppendFrame(frame, 1,
                static_cast<std::uint8_t>((end_stream ? 1 : 0) | 4), stream,
                std::string_view(reinterpret_cast<const char*>(block.data()),
                                 block.size()));
    co_return co_await Write(frame);
  }

  /**
   * @brief Sends a WINDOW_UPDATE frame.
   * @param stream Zero for the connection or a stream identifier.
   * @param increment Positive increment.
   * @return A task yielding true on success.
   */
  Task<bool> SendWindowUpdate(std::uint32_t stream,
                              std::uint32_t increment) {
    std::string payload;
    AppendUint32(payload, increment);
    std::string frame;
    AppendFrame(frame, 8, 0, stream, payload);
    co_return co_await Write(frame);
  }

  /**
   * @brief Sends raw protocol bytes for malformed-frame tests.
   * @param bytes Exact bytes to write.
   * @return A task yielding true on success.
   */
  Task<bool> SendBytes(const std::string& bytes) {
    co_return co_await Write(bytes);
  }

  /**
   * @brief Reads one complete frame, buffering partial input.
   * @param[out] frame Parsed frame.
   * @return A task yielding false on EOF or error.
   */
  Task<bool> ReadFrame(Frame& frame) {
    for (;;) {
      if (buffer_.size() >= 9) {
        const auto length =
            (static_cast<std::uint32_t>(
                 static_cast<unsigned char>(buffer_[0]))
             << 16) |
            (static_cast<std::uint32_t>(
                 static_cast<unsigned char>(buffer_[1]))
             << 8) |
            static_cast<std::uint32_t>(static_cast<unsigned char>(buffer_[2]));
        if (buffer_.size() >= 9 + length) {
          frame.type = static_cast<std::uint8_t>(buffer_[3]);
          frame.flags = static_cast<std::uint8_t>(buffer_[4]);
          frame.stream =
              ((static_cast<std::uint32_t>(static_cast<unsigned char>(buffer_[5]))
                << 24) |
               (static_cast<std::uint32_t>(
                    static_cast<unsigned char>(buffer_[6]))
                << 16) |
               (static_cast<std::uint32_t>(
                    static_cast<unsigned char>(buffer_[7]))
                << 8) |
               static_cast<std::uint32_t>(
                   static_cast<unsigned char>(buffer_[8]))) &
              0x7fffffffu;
          frame.payload = buffer_.substr(9, length);
          buffer_.erase(0, 9 + length);
          co_return true;
        }
      }
      char chunk[16384];
      auto got = co_await read_once(fd_, chunk, sizeof(chunk),
                                    Clock::now() + std::chrono::seconds(5));
      if (!got.has_value() || got.value() == 0) {
        co_return false;
      }
      buffer_.append(chunk, static_cast<std::size_t>(got.value()));
    }
  }

 private:
  Task<bool> Write(const std::string& bytes) {
    auto sent = co_await write_all(fd_, bytes.data(), bytes.size(),
                                   Clock::now() + std::chrono::seconds(5));
    co_return sent.has_value();
  }

  int fd_;
  std::string buffer_;
};

/** @brief One stream's decoded response while a test reads frames. */
struct ResponseState {
  std::string header_block;    ///< Partial HEADERS/CONTINUATION block.
  std::string body;            ///< DATA payload bytes.
  ronfire::HpackHeaders headers; ///< Decoded response fields.
  bool ended = false;          ///< END_STREAM observed.
};

/**
 * @param headers Decoded fields.
 * @param name Lowercase field name.
 * @return The first matching value, or an empty string.
 */
std::string HeaderValue(const ronfire::HpackHeaders& headers,
                        const std::string& name) {
  for (const auto& [key, value] : headers) {
    if (key == name) {
      return value;
    }
  }
  return {};
}

/**
 * @param state Response state to update.
 * @param frame Server frame.
 * @param decoder Client HPACK decoder shared by the connection.
 * @param[out] errors Accumulates decode failures.
 */
void ApplyFrame(ResponseState& state, const Frame& frame,
                ronfire::HpackDecoder& decoder, bool& errors) {
  constexpr std::uint8_t kEndStream = 0x1;
  constexpr std::uint8_t kEndHeaders = 0x4;
  if (frame.type == 1 || frame.type == 9) {
    state.header_block += frame.payload;
    if ((frame.flags & kEndHeaders) != 0) {
      const auto* bytes = reinterpret_cast<const std::uint8_t*>(
          state.header_block.data());
      if (decoder.decode(
              std::span<const std::uint8_t>(bytes, state.header_block.size()),
              state.headers, 1U << 20U) != ronfire::HpackDecodeResult::Ok) {
        errors = true;
      }
    }
  } else if (frame.type == 0) {
    state.body += frame.payload;
  }
  if ((frame.flags & kEndStream) != 0) {
    state.ended = true;
  }
}

/** @brief Writes a fixture file. */
void WriteFile(const std::filesystem::path& path, const std::string& data) {
  std::ofstream(path, std::ios::binary) << data;
}

/**
 * @brief Runs the HTTP/2 server and records completion for the test.
 */
Task<void> RunServer(int fd, ronfire::RouteConfig* routes,
                     const ronfire::DocumentRoot* root,
                     ronfire::TtlCache* cache,
                     const ronfire::AsyncLogger* logger, bool* done) {
  co_await ronfire::serve_http2(fd, nullptr, *routes, *root, *cache, *logger);
  *done = true;
}

/**
 * @brief Reads and decodes one stream's response until END_STREAM.
 * @param client Frame reader for the connection.
 * @param stream Stream identifier to collect.
 * @param decoder Connection HPACK decoder shared across responses.
 * @param[out] state Decoded headers and body.
 * @return A task yielding false on EOF, decode failure, or timeout.
 */
Task<bool> ReadResponse(H2Client& client, std::uint32_t stream,
                        ronfire::HpackDecoder& decoder,
                        ResponseState& state) {
  bool decode_error = false;
  while (!state.ended) {
    Frame frame;
    if (!co_await client.ReadFrame(frame)) {
      co_return false;
    }
    if (frame.stream != stream) {
      continue;
    }
    if (frame.type != 0 && frame.type != 1 && frame.type != 9) {
      continue;
    }
    ApplyFrame(state, frame, decoder, decode_error);
  }
  co_return !decode_error;
}

/**
 * @brief Polls until a detached server coroutine reports completion.
 * @param done Live completion flag on the event-loop thread.
 * @return A task that finishes after the server closes or the timeout expires.
 */
Task<bool> WaitForServer(bool* done) {
  for (int spins = 0; spins < 2000 && !*done; ++spins) {
    co_await sleep(std::chrono::milliseconds(1));
  }
  co_return *done;
}

}  // namespace

/** @brief Serves three concurrent streams with ordinary, range, and 404 results. */
TEST(Http2, MultiplexedRequests) {
  namespace fs = std::filesystem;
  const fs::path base = fs::temp_directory_path() /
                        ("ronfire-h2-mux-" + std::to_string(::getpid()));
  std::error_code ec;
  fs::remove_all(base, ec);
  fs::create_directories(base);
  WriteFile(base / "index.html", "<h1>root</h1>");
  WriteFile(base / "page.html", "<h1>page</h1>");
  auto root_result = ronfire::DocumentRoot::make(base.string(), std::nullopt);
  ASSERT_TRUE(root_result.has_value()) << root_result.error();
  const auto& root = root_result.value();
  ronfire::RouteConfig routes;
  ronfire::TtlCache cache;
  const ronfire::AsyncLogger logger;

  SocketPair pair;
  const int server_fd = pair.release_first();
  const int client_fd = pair.second();
  bool server_done = false;

  auto scenario = [&]() -> Task<bool> {
    EventLoop::current()->spawn(
        RunServer(server_fd, &routes, &root, &cache, &logger, &server_done));
    H2Client client(client_fd);
    if (!co_await client.Start()) co_return false;
    const ronfire::HpackHeaders common = {
        {":method", "GET"}, {":scheme", "https"}, {":authority", "localhost"}};
    auto request = [&](std::string path,
                       bool range) -> ronfire::HpackHeaders {
      auto headers = common;
      headers.emplace_back(":path", std::move(path));
      if (range) {
        headers.emplace_back("range", "bytes=0-3");
      }
      return headers;
    };
    if (!co_await client.SendRequest(1, request("/", false), true) ||
        !co_await client.SendRequest(3, request("/page", false), true) ||
        !co_await client.SendRequest(5, request("/", true), true)) {
      co_return false;
    }

    ronfire::HpackDecoder decoder;
    std::unordered_map<std::uint32_t, ResponseState> responses;
    bool decode_error = false;
    int ended = 0;
    while (ended < 3) {
      Frame frame;
      if (!co_await client.ReadFrame(frame)) {
        break;
      }
      if (frame.type == 4 || frame.type == 6 || frame.type == 8 ||
          frame.type == 7) {
        continue;
      }
      if (frame.type != 0 && frame.type != 1 && frame.type != 9) {
        continue;
      }
      ResponseState& state = responses[frame.stream];
      const bool was_ended = state.ended;
      ApplyFrame(state, frame, decoder, decode_error);
      if (!was_ended && state.ended) {
        ++ended;
      }
    }
    ::shutdown(client_fd, SHUT_WR);
    const bool stopped = co_await WaitForServer(&server_done);
    const bool root_ok =
        HeaderValue(responses[1].headers, ":status") == "200" &&
        responses[1].body == "<h1>root</h1>";
    const bool page_ok =
        HeaderValue(responses[3].headers, ":status") == "200" &&
        responses[3].body == "<h1>page</h1>";
    const bool range_ok =
        HeaderValue(responses[5].headers, ":status") == "206" &&
        responses[5].body == "<h1>";
    co_return !decode_error && ended == 3 && stopped && root_ok && page_ok &&
              range_ok;
  };
  EXPECT_TRUE(block_on(scenario()));
  fs::remove_all(base, ec);
}

/**
 * @brief Serves consecutive requests separated by full response completion.
 *
 * This leaves no pending inbound bytes or output when the next HEADERS frame
 * arrives, so the connection owner must wake from the handler-completion pipe
 * rather than relying on socket readability.
 */
TEST(Http2, RequestAfterIdleResponse) {
  namespace fs = std::filesystem;
  const fs::path base = fs::temp_directory_path() /
                        ("ronfire-h2-idle-" + std::to_string(::getpid()));
  std::error_code ec;
  fs::remove_all(base, ec);
  fs::create_directories(base);
  WriteFile(base / "index.html", "<h1>idle</h1>");
  auto root_result = ronfire::DocumentRoot::make(base.string(), std::nullopt);
  ASSERT_TRUE(root_result.has_value()) << root_result.error();
  const auto& root = root_result.value();
  ronfire::RouteConfig routes;
  ronfire::TtlCache cache;
  const ronfire::AsyncLogger logger;

  SocketPair pair;
  const int server_fd = pair.release_first();
  const int client_fd = pair.second();
  bool server_done = false;

  auto scenario = [&]() -> Task<bool> {
    EventLoop::current()->spawn(
        RunServer(server_fd, &routes, &root, &cache, &logger, &server_done));
    H2Client client(client_fd);
    if (!co_await client.Start()) co_return false;
    ronfire::HpackDecoder decoder;
    const ronfire::HpackHeaders request = {
        {":method", "GET"}, {":scheme", "https"}, {":authority", "localhost"},
        {":path", "/"}};
    for (std::uint32_t stream : {1u, 3u, 5u}) {
      if (!co_await client.SendRequest(stream, request, true)) {
        co_return false;
      }
      ResponseState state;
      if (!co_await ReadResponse(client, stream, decoder, state) ||
          HeaderValue(state.headers, ":status") != "200" ||
          state.body != "<h1>idle</h1>") {
        co_return false;
      }
    }
    ::shutdown(client_fd, SHUT_WR);
    co_return co_await WaitForServer(&server_done);
  };
  EXPECT_TRUE(block_on(scenario()));
  fs::remove_all(base, ec);
}

/** @brief Rejects an inbound frame whose declared length exceeds the limit. */
TEST(Http2, RejectsOversizedFrame) {
  namespace fs = std::filesystem;
  const fs::path base = fs::temp_directory_path() /
                        ("ronfire-h2-bounds-" + std::to_string(::getpid()));
  std::error_code ec;
  fs::remove_all(base, ec);
  fs::create_directories(base);
  auto root_result = ronfire::DocumentRoot::make(base.string(), std::nullopt);
  ASSERT_TRUE(root_result.has_value()) << root_result.error();
  const auto& root = root_result.value();
  ronfire::RouteConfig routes;
  ronfire::TtlCache cache;
  const ronfire::AsyncLogger logger;

  SocketPair pair;
  const int server_fd = pair.release_first();
  const int client_fd = pair.second();
  bool server_done = false;

  auto scenario = [&]() -> Task<bool> {
    EventLoop::current()->spawn(
        RunServer(server_fd, &routes, &root, &cache, &logger, &server_done));
    H2Client client(client_fd);
    if (!co_await client.Start()) co_return false;
    // 16385-byte declared length, HEADERS type, stream 1, no payload needed:
    // the server rejects the length as soon as the frame header is complete.
    const std::string oversized("\x00\x40\x01\x01\x00\x00\x00\x00\x01", 9);
    if (!co_await client.SendBytes(oversized)) co_return false;
    bool saw_goaway = false;
    std::uint32_t error_code = 0;
    for (int frames = 0; frames < 8 && !saw_goaway; ++frames) {
      Frame frame;
      if (!co_await client.ReadFrame(frame)) {
        break;
      }
      if (frame.type == 7 && frame.payload.size() >= 8) {
        saw_goaway = true;
        error_code = (static_cast<std::uint32_t>(
                          static_cast<unsigned char>(frame.payload[4]))
                      << 24) |
                     (static_cast<std::uint32_t>(
                          static_cast<unsigned char>(frame.payload[5]))
                      << 16) |
                     (static_cast<std::uint32_t>(
                          static_cast<unsigned char>(frame.payload[6]))
                      << 8) |
                     static_cast<std::uint32_t>(
                         static_cast<unsigned char>(frame.payload[7]));
      }
    }
    ::shutdown(client_fd, SHUT_WR);
    const bool stopped = co_await WaitForServer(&server_done);
    co_return stopped && saw_goaway && error_code == 6;  // FRAME_SIZE_ERROR
  };
  EXPECT_TRUE(block_on(scenario()));
  fs::remove_all(base, ec);
}

/** @brief Streams two large responses while replenishing both flow windows. */
TEST(Http2, FlowControlLargeBodies) {
  namespace fs = std::filesystem;
  const fs::path base = fs::temp_directory_path() /
                        ("ronfire-h2-flow-" + std::to_string(::getpid()));
  std::error_code ec;
  fs::remove_all(base, ec);
  fs::create_directories(base);
  std::string large(200000, 'x');
  for (std::size_t i = 0; i < large.size(); i += 997) {
    large[i] = static_cast<char>('a' + (i % 26));
  }
  WriteFile(base / "big.bin", large);
  WriteFile(base / "other.bin", large);
  auto root_result = ronfire::DocumentRoot::make(base.string(), std::nullopt);
  ASSERT_TRUE(root_result.has_value()) << root_result.error();
  const auto& root = root_result.value();
  ronfire::RouteConfig routes;
  ronfire::TtlCache cache;
  const ronfire::AsyncLogger logger;

  SocketPair pair;
  const int server_fd = pair.release_first();
  const int client_fd = pair.second();
  bool server_done = false;

  auto scenario = [&]() -> Task<bool> {
    EventLoop::current()->spawn(
        RunServer(server_fd, &routes, &root, &cache, &logger, &server_done));
    H2Client client(client_fd);
    if (!co_await client.Start()) co_return false;
    const ronfire::HpackHeaders common = {
        {":method", "GET"}, {":scheme", "https"}, {":authority", "localhost"}};
    auto headers = [&](std::string path) {
      auto fields = common;
      fields.emplace_back(":path", std::move(path));
      return fields;
    };
    if (!co_await client.SendRequest(1, headers("/big.bin"), true) ||
        !co_await client.SendRequest(3, headers("/other.bin"), true)) {
      co_return false;
    }

    ronfire::HpackDecoder decoder;
    std::unordered_map<std::uint32_t, ResponseState> responses;
    bool decode_error = false;
    int ended = 0;
    while (ended < 2) {
      Frame frame;
      if (!co_await client.ReadFrame(frame)) {
        break;
      }
      if (frame.type == 4 || frame.type == 6 || frame.type == 8 ||
          frame.type == 7) {
        continue;
      }
      if (frame.type != 0 && frame.type != 1 && frame.type != 9) {
        continue;
      }
      ResponseState& state = responses[frame.stream];
      const bool was_ended = state.ended;
      ApplyFrame(state, frame, decoder, decode_error);
      if (!was_ended && state.ended) {
        ++ended;
      }
      if (frame.type == 0 && (frame.flags & 1) == 0) {
        const auto count = static_cast<std::uint32_t>(frame.payload.size());
        if (!co_await client.SendWindowUpdate(0, count) ||
            !co_await client.SendWindowUpdate(frame.stream, count)) {
          co_return false;
        }
      }
    }
    ::shutdown(client_fd, SHUT_WR);
    const bool stopped = co_await WaitForServer(&server_done);
    const bool first_ok = responses[1].body == large;
    const bool second_ok = responses[3].body == large;
    co_return !decode_error && ended == 2 && stopped && first_ok &&
              second_ok;
  };
  EXPECT_TRUE(block_on(scenario()));
  fs::remove_all(base, ec);
}
