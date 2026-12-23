/** @file http2.cpp @brief Hand-written HTTP/2 framing, stream state, and flow control. */

#include "http2.h"

#include <unistd.h>

#include <algorithm>
#include <cerrno>
#include <chrono>
#include <cstdint>
#include <deque>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <unordered_map>
#include <utility>
#include <vector>

#include "handler.h"
#include "hpack.h"
#include "tls_io.h"

namespace ronfire {
namespace {

/** @brief Client connection preface bytes required before the first frame. */
constexpr std::string_view kClientPreface = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
constexpr std::size_t kFrameHeaderBytes = 9; ///< Fixed frame prefix excluding payload.
constexpr std::uint32_t kMaxInboundFrameBytes = 16384; ///< Largest accepted payload per frame.
constexpr std::size_t kMaxHeaderBlockBytes = 64 * 1024; ///< Compressed HEADERS and CONTINUATION budget.
constexpr std::size_t kMaxOutputBytes = 256 * 1024; ///< Stop scheduling DATA once the output queue reaches this threshold.
constexpr std::size_t kMaxConcurrentStreams = 100; ///< Advertised concurrent client stream limit.
constexpr std::int64_t kMaxFlowWindow = 0x7fffffff; ///< Largest legal flow-control window.

/** @brief HTTP/2 frame types used by the connection owner. */
enum FrameType : std::uint8_t {
  kData = 0,
  kHeaders = 1,
  kPriority = 2,
  kRstStream = 3,
  kSettings = 4,
  kPushPromise = 5,
  kPing = 6,
  kGoAway = 7,
  kWindowUpdate = 8,
  kContinuation = 9,
};

/** @brief Frame flags with shared or context-specific meanings. */
enum FrameFlag : std::uint8_t {
  kFlagEndStream = 0x1,
  kFlagAck = 0x1,
  kFlagEndHeaders = 0x4,
  kFlagPadded = 0x8,
  kFlagPriority = 0x20,
};

/** @brief HTTP/2 error codes used in GOAWAY and RST_STREAM frames. */
enum ErrorCode : std::uint32_t {
  kNoError = 0,
  kProtocolError = 1,
  kInternalError = 2,
  kFlowControlError = 3,
  kStreamClosed = 5,
  kFrameSizeError = 6,
  kRefusedStream = 7,
  kCancel = 8,
  kCompressionError = 9,
  kEnhanceYourCalm = 11,
};

/** @brief Settings identifiers understood by the server. */
enum SettingId : std::uint16_t {
  kSettingHeaderTableSize = 1,
  kSettingEnablePush = 2,
  kSettingMaxConcurrentStreams = 3,
  kSettingInitialWindowSize = 4,
  kSettingMaxFrameSize = 5,
  kSettingMaxHeaderListSize = 6,
};

/**
 * @param out Destination buffer.
 * @param value Host-order value to append big-endian.
 */
void AppendUint16(std::string& out, std::uint16_t value) {
  out.push_back(static_cast<char>((value >> 8) & 0xff));
  out.push_back(static_cast<char>(value & 0xff));
}

/**
 * @param out Destination buffer.
 * @param value Host-order value to append big-endian.
 */
void AppendUint32(std::string& out, std::uint32_t value) {
  out.push_back(static_cast<char>((value >> 24) & 0xff));
  out.push_back(static_cast<char>((value >> 16) & 0xff));
  out.push_back(static_cast<char>((value >> 8) & 0xff));
  out.push_back(static_cast<char>(value & 0xff));
}

/**
 * @param data Big-endian bytes.
 * @param offset Start offset.
 * @return The 32-bit value at @p offset.
 */
std::uint32_t ReadUint32(std::string_view data, std::size_t offset) {
  return (static_cast<std::uint32_t>(
              static_cast<unsigned char>(data[offset]))
          << 24) |
         (static_cast<std::uint32_t>(
              static_cast<unsigned char>(data[offset + 1]))
          << 16) |
         (static_cast<std::uint32_t>(
              static_cast<unsigned char>(data[offset + 2]))
          << 8) |
         static_cast<std::uint32_t>(
             static_cast<unsigned char>(data[offset + 3]));
}

/**
 * @brief Appends one complete frame header and payload.
 * @param out Destination buffer.
 * @param type Frame type.
 * @param flags Frame flags.
 * @param stream_id Stream identifier; the reserved bit is cleared.
 * @param payload Frame payload bytes.
 */
void AppendFrame(std::string& out, std::uint8_t type, std::uint8_t flags,
                 std::uint32_t stream_id, std::string_view payload) {
  const std::uint32_t length = static_cast<std::uint32_t>(payload.size());
  out.push_back(static_cast<char>((length >> 16) & 0xff));
  out.push_back(static_cast<char>((length >> 8) & 0xff));
  out.push_back(static_cast<char>(length & 0xff));
  out.push_back(static_cast<char>(type));
  out.push_back(static_cast<char>(flags));
  AppendUint32(out, stream_id & 0x7fffffffu);
  out.append(payload.data(), payload.size());
}

/**
 * @param text ASCII text to fold.
 * @return Lowercased ASCII text.
 */
std::string LowerAscii(std::string text) {
  for (char& c : text) {
    if (c >= 'A' && c <= 'Z') {
      c = static_cast<char>(c + ('a' - 'A'));
    }
  }
  return text;
}

/**
 * @param value Header name to validate.
 * @return Whether the name is a lowercase HTTP/2 field name.
 */
bool IsLowerHeaderName(const std::string& value) {
  if (value.empty()) {
    return false;
  }
  static constexpr std::string_view kSpecials = "!#$%&'*+-.^_`|~";
  for (char c : value) {
    const bool lower = c >= 'a' && c <= 'z';
    const bool digit = c >= '0' && c <= '9';
    if (!lower && !digit && kSpecials.find(c) == std::string_view::npos) {
      return false;
    }
  }
  return true;
}

/**
 * @param value Header value to validate.
 * @return Whether the value is free of CR, LF, and NUL.
 */
bool IsValidHeaderValue(const std::string& value) {
  return value.find_first_of(std::string("\r\n\0", 3)) == std::string::npos;
}

/**
 * @param status HTTP/1.1 status line produced by the shared handlers.
 * @return A three-digit status code for the @c :status pseudo header.
 */
std::string H2Status(const std::string& status) {
  if (status.size() < 12 || status.compare(0, 9, "HTTP/1.1 ") != 0) {
    return "500";
  }
  const std::string code = status.substr(9, 3);
  for (char c : code) {
    if (c < '0' || c > '9') {
      return "500";
    }
  }
  return code;
}

/**
 * @brief Builds a small HTML response for a protocol or policy error.
 * @param status Complete HTTP/1.1 status line.
 * @param body HTML payload.
 * @return Response ready for HTTP/2 header conversion.
 */
HttpResponse SimpleResponse(const std::string& status, const std::string& body) {
  HttpResponse response;
  response.status = status;
  response.headers = "Content-Length: " + std::to_string(body.size()) +
                     "\r\nContent-Type: text/html\r\n\r\n";
  response.body.assign(body.begin(), body.end());
  return response;
}

/** @brief Bounded per-stream queue between a producer task and the owner. */
struct StreamSink {
  static constexpr std::size_t kMaxBufferedBytes = 64 * 1024; ///< Pause the producer when queued bytes reach this threshold.

  std::deque<std::vector<std::uint8_t>> chunks; ///< Buffered decoded chunk bytes.
  std::size_t buffered = 0; ///< Sum of @ref chunks sizes.
  bool ended = false;       ///< Producer reached its logical end.
  bool failed = false;      ///< Producer reported an error after headers.
  bool closed = false;      ///< Connection closed; producer must stop.
};

/** @brief One request stream's response and send-window state. */
struct Stream {
  std::uint32_t id = 0;           ///< Client stream identifier.
  bool headers_sent = false;      ///< Response HEADERS have been queued.
  std::vector<std::uint8_t> body; ///< Buffered response body or current chunk.
  std::size_t offset = 0;         ///< Bytes of @c body already queued.
  std::int64_t send_window = 65535; ///< Peer receive window for this stream.

  std::shared_ptr<StreamSink> sink; ///< Non-null for a streaming response.
  std::shared_ptr<HttpResponse::BodyProducer> producer; ///< Cancellable source.
  bool failed = false; ///< Streaming producer failed after headers.

  // Sanitized request facts retained for one final observation report.
  runtime::TimePoint started{}; ///< Time the request HEADERS arrived.
  std::string method = "-";     ///< Parsed method, or a placeholder.
  std::string path = "-";       ///< Query-free parsed path, or a placeholder.
  std::string authority;        ///< Raw authority for host normalization.
  RequestSource source;         ///< Peer and allowlisted header hints.
  bool observed = false;        ///< Whether the final decision was reported.

  // Opt-in request-body state. Reverse-proxy routes buffer a bounded body
  // until END_STREAM; legacy routes discard it after sending an error.
  std::optional<HttpRequest> pending_request; ///< Request awaiting its body.
  std::vector<std::uint8_t> request_body; ///< Decoded DATA bytes so far.
  bool awaiting_request_body = false; ///< HEADERS arrived without END_STREAM.
  bool discard_request_body = false; ///< Consume and ignore until END_STREAM.
  std::optional<std::uint64_t> request_content_length; ///< Declared body size.
  std::size_t request_max_bytes = 0; ///< Handler limit for this request.
  std::optional<runtime::TimePoint> request_deadline; ///< Body completion deadline.
};

/** @brief Response produced by a detached handler task. */
struct Completion {
  /** @brief Completion kinds understood by the connection owner. */
  enum class Kind {
    Response,    ///< Fully buffered response.
    StreamStart  ///< Response headers plus a streaming sink.
  };

  Kind kind = Kind::Response; ///< Event kind.
  std::uint32_t stream_id = 0; ///< Stream that produced the response.
  HttpResponse response;       ///< Response headers/body.
  std::shared_ptr<StreamSink> sink; ///< Streaming queue for @c StreamStart.
  std::shared_ptr<HttpResponse::BodyProducer> producer; ///< Cancellable source.
};

/**
 * @brief Completion queue shared with handler tasks.
 *
 * All access happens on the event-loop thread. A pipe makes queued responses
 * wake the connection owner without registering a second waiter on the client
 * descriptor. Closing the queue prevents later handlers from writing to a
 * descriptor that may have been reused.
 */
class CompletionQueue {
 public:
  /**
   * @param read_fd Non-blocking read end watched by the connection owner.
   * @param write_fd Non-blocking write end used by handler tasks.
   */
  CompletionQueue(int read_fd, int write_fd)
      : read_fd_(read_fd), write_fd_(write_fd) {}

  /**
   * @param stream_id Source stream.
   * @param response Response to hand to the connection owner.
   */
  void push(std::uint32_t stream_id, HttpResponse response) {
    if (!open_) {
      return;
    }
    Completion item;
    item.kind = Completion::Kind::Response;
    item.stream_id = stream_id;
    item.response = std::move(response);
    items_.push_back(std::move(item));
    notify();
  }

  /**
   * @param stream_id Source stream.
   * @param response Response headers with a non-null body producer.
   * @param sink Bounded queue shared with the producer task.
   * @param producer Cancellable body source.
   */
  void push_stream(std::uint32_t stream_id, HttpResponse response,
                   std::shared_ptr<StreamSink> sink,
                   std::shared_ptr<HttpResponse::BodyProducer> producer) {
    if (!open_) {
      return;
    }
    Completion item;
    item.kind = Completion::Kind::StreamStart;
    item.stream_id = stream_id;
    item.response = std::move(response);
    item.sink = std::move(sink);
    item.producer = std::move(producer);
    items_.push_back(std::move(item));
    notify();
  }

  /** @brief Wakes the connection owner without adding a completion item. */
  void notify() {
    if (!open_) {
      return;
    }
    const char byte = 1;
    for (;;) {
      const ssize_t written = ::write(write_fd_, &byte, 1);
      if (written >= 0 || errno != EINTR) {
        break;
      }
    }
  }

  /** @return Whether handler tasks may still publish results. */
  bool open() const noexcept { return open_; }

  /** @brief Prevents future pushes and drains the queue. */
  void close() {
    open_ = false;
    items_.clear();
  }

  /** @return The notification pipe's read descriptor. */
  int notify_read_fd() const noexcept { return read_fd_; }

  /** @return Pending completions in handler completion order. */
  std::deque<Completion>& items() noexcept { return items_; }

 private:
  int read_fd_ = -1; ///< Read end watched by the connection owner.
  int write_fd_ = -1; ///< Wake-up pipe used by handlers.
  bool open_ = true; ///< Whether the owner still accepts completions.
  std::deque<Completion> items_; ///< Pending handler results.
};

/**
 * @brief Runs the shared handler for one stream and reports its completion.
 * @param queue Queue retained after the connection may close.
 * @param stream_id Source stream.
 * @param request Parsed request.
 * @param routes Shared route table.
 * @param document_root Shared document root.
 * @param cache Shared plugin cache.
 * @return A task that finishes after pushing one response.
 */
runtime::Task<void> DispatchRequest(std::shared_ptr<CompletionQueue> queue,
                                    std::uint32_t stream_id,
                                    HttpRequest request, RouteConfig* routes,
                                    const DocumentRoot* document_root,
                                    TtlCache* cache) {
  HttpResponse response;
  try {
    response = co_await handle_request(request, *routes, *document_root, *cache);
  } catch (...) {
    response = SimpleResponse("HTTP/1.1 500 Internal Server Error\r\n",
                              "<h1>500 Internal Server Error</h1>");
  }
  if (response.stream == nullptr) {
    queue->push(stream_id, std::move(response));
    co_return;
  }
  auto producer = response.stream;
  auto sink = std::make_shared<StreamSink>();
  queue->push_stream(stream_id, std::move(response), sink, producer);
  for (;;) {
    while (queue->open() && !sink->closed &&
           sink->buffered >= StreamSink::kMaxBufferedBytes) {
      // Bound per-stream memory. The connection owner drains the sink as the
      // client's flow-control windows allow.
      co_await runtime::sleep(std::chrono::milliseconds(1));
    }
    if (!queue->open() || sink->closed) {
      producer->cancel();
      co_return;
    }
    auto chunk = co_await producer->next();
    if (!chunk.has_value()) {
      sink->failed = true;
      sink->ended = true;
      queue->notify();
      co_return;
    }
    if (!chunk.value().data.empty()) {
      sink->buffered += chunk.value().data.size();
      sink->chunks.push_back(std::move(chunk.value().data));
      queue->notify();
    }
    if (chunk.value().end) {
      sink->ended = true;
      queue->notify();
      co_return;
    }
  }
}

/**
 * @brief Owns the framing state machine for one HTTP/2 connection.
 *
 * Only #Run touches @c ssl_ and @c fd_. Handler tasks receive route pointers
 * and the completion queue, never the client descriptor.
 */
class Http2Connection {
 public:
  /**
   * @param fd Accepted non-blocking descriptor, borrowed for the connection.
   * @param ssl Established TLS session, or @c nullptr for plain transport.
   * @param logger Connection logger kept alive by the server.
   */
  Http2Connection(int fd, SSL* ssl, const AsyncLogger& logger)
      : fd_(fd), ssl_(ssl), logger_(logger) {}

  /** @brief Cancels any outstanding response producers before destruction. */
  ~Http2Connection() {
    for (auto& [ignored, stream] : streams_) {
      (void)ignored;
      if (stream.producer != nullptr) {
        stream.producer->cancel();
      }
      if (stream.sink != nullptr) {
        stream.sink->closed = true;
      }
    }
  }

  /**
   * @brief Runs the preface handshake and frame loop to completion.
   * @param completions Shared handler completion queue.
   * @param routes Shared route table.
   * @param document_root Shared document root.
   * @param cache Shared plugin cache.
   * @return A task that finishes when the connection closes or fails.
   */
  runtime::Task<void> Run(std::shared_ptr<CompletionQueue> completions,
                          RouteConfig& routes,
                          const DocumentRoot& document_root, TtlCache& cache) {
    completions_ = std::move(completions);
    notify_fd_ = completions_->notify_read_fd();
    routes_ = &routes;
    document_root_ = &document_root;
    cache_ = &cache;
    if (routes.observer_count() != 0) {
      // Observers are optional; derive the peer once per connection only then.
      peer_ip_ = peer_ip_address(fd_);
    }
    if (!co_await ReadPreface()) {
      co_return;
    }
    AppendSettings();
    for (;;) {
      if (!out_.empty()) {
        auto sent = co_await WriteAll(out_);
        if (!sent.has_value()) {
          co_return;
        }
        out_.clear();
      }
      if (fatal_ || close_after_flush_) {
        co_return;
      }
      while (!completions_->items().empty()) {
        Completion completion = std::move(completions_->items().front());
        completions_->items().pop_front();
        if (completion.kind == Completion::Kind::StreamStart) {
          SubmitStream(completion.stream_id, std::move(completion.response),
                       std::move(completion.sink),
                       std::move(completion.producer));
        } else {
          SubmitResponse(completion.stream_id, std::move(completion.response));
        }
      }
      PumpData();
      if (!out_.empty()) {
        continue;
      }
      if (!ProcessFrames()) {
        continue;
      }
      // Processing WINDOW_UPDATE can unlock queued response bodies without
      // producing any other output, so pump again before waiting.
      PumpData();
      if (!out_.empty() || fatal_ || close_after_flush_) {
        continue;
      }
      // One TCP read can deliver several TLS records. SSL_read may return one
      // record's plaintext while leaving later records decrypted in OpenSSL's
      // buffer, and the kernel descriptor is then not readable. Drain that
      // buffered plaintext before polling or a client burst can stall the
      // entire connection.
      if (ssl_ != nullptr && SSL_has_pending(ssl_) != 0) {
        if (!co_await FillInput()) {
          close_after_flush_ = true;
        }
        continue;
      }
      runtime::ReadyAnyAwaitable wait;
      wait.watches = {{fd_, POLLIN}, {notify_fd_, POLLIN}};
      wait.deadline = NextDeadline();
      co_await wait;
      if (wait.state->timed_out) {
        if (continuation_active_) {
          FailConnection(kEnhanceYourCalm, "header block timed out");
        } else {
          ExpireRequestBodies();
        }
        continue;
      }
      const int ready = wait.state->ready_fd;
      if (ready == notify_fd_) {
        DrainNotifications();
      }
      if (ready == fd_) {
        if (!co_await FillInput()) {
          close_after_flush_ = true;
        }
      }
    }
  }

 private:
  /** @return True after consuming the client preface, retaining any following frames. */
  runtime::Task<bool> ReadPreface() {
    while (in_.size() < kClientPreface.size()) {
      char chunk[4096];
      auto got = co_await ReadSome(chunk, sizeof(chunk));
      if (!got.has_value() || got.value() == 0) {
        co_return false;
      }
      in_.append(chunk, static_cast<std::size_t>(got.value()));
    }
    if (in_.compare(0, kClientPreface.size(), kClientPreface) != 0) {
      co_return false;
    }
    in_.erase(0, kClientPreface.size());
    in_offset_ = 0;
    co_return true;
  }

  /**
   * @param[out] buffer Storage for plaintext request bytes.
   * @param capacity Writable bytes available.
   * @return Bytes read, zero on EOF, or a transport error.
   */
  runtime::Task<runtime::Expected<ssize_t>> ReadSome(char* buffer,
                                                     std::size_t capacity) {
    if (ssl_ != nullptr) {
      co_return co_await tls_read(ssl_, fd_, buffer, capacity, std::nullopt);
    }
    co_return co_await runtime::read_once(fd_, buffer, capacity, std::nullopt);
  }

  /**
   * @param bytes Serialized frames kept alive until the write completes.
   * @return Success after all bytes are sent, or a transport error.
   */
  runtime::Task<runtime::Expected<bool>> WriteAll(const std::string& bytes) {
    if (ssl_ != nullptr) {
      co_return co_await tls_write_all(ssl_, fd_, bytes.data(), bytes.size(),
                                       std::nullopt);
    }
    co_return co_await runtime::write_all(fd_, bytes.data(), bytes.size(),
                                          std::nullopt);
  }

  /** @return True if one read appended bytes to the frame parser input. */
  runtime::Task<bool> FillInput() {
    char chunk[16384];
    auto got = co_await ReadSome(chunk, sizeof(chunk));
    if (!got.has_value() || got.value() == 0) {
      co_return false;
    }
    in_.append(chunk, static_cast<std::size_t>(got.value()));
    co_return true;
  }

  /** @brief Consume wake-up bytes without removing queued handler results. */
  void DrainNotifications() {
    char bytes[256];
    for (;;) {
      const ssize_t n = ::read(notify_fd_, bytes, sizeof(bytes));
      if (n > 0) {
        continue;
      }
      if (n < 0 && errno == EINTR) {
        continue;
      }
      break;
    }
  }

  /** @brief Queues the server SETTINGS frame. */
  void AppendSettings() {
    std::string payload;
    AppendUint16(payload, kSettingEnablePush);
    AppendUint32(payload, 0);
    AppendUint16(payload, kSettingMaxConcurrentStreams);
    AppendUint32(payload, static_cast<std::uint32_t>(kMaxConcurrentStreams));
    AppendUint16(payload, kSettingMaxHeaderListSize);
    AppendUint32(payload, static_cast<std::uint32_t>(kMaxRequestHeaderBytes));
    AppendFrame(out_, kSettings, 0, 0, payload);
  }

  /**
   * @param error_code Connection error to report.
   * @param detail Diagnostic logged to stderr.
   */
  void FailConnection(std::uint32_t error_code, const std::string& detail) {
    if (fatal_) {
      return;
    }
    logger_.log("HTTP/2 connection error: " + detail);
    std::string payload;
    AppendUint32(payload, last_stream_id_);
    AppendUint32(payload, error_code);
    AppendFrame(out_, kGoAway, 0, 0, payload);
    fatal_ = true;
  }

  /**
   * @param stream_id Stream to reset.
   * @param error_code Stream error code.
   */
  void SendRstStream(std::uint32_t stream_id, std::uint32_t error_code) {
    std::string payload;
    AppendUint32(payload, error_code);
    AppendFrame(out_, kRstStream, 0, stream_id, payload);
    CloseStream(stream_id);
  }

  /**
   * @brief Cancels a stream's producer and releases its buffered state.
   * @param stream_id Stream to close.
   */
  void CloseStream(std::uint32_t stream_id) {
    const auto it = streams_.find(stream_id);
    if (it == streams_.end()) {
      return;
    }
    if (it->second.producer != nullptr) {
      it->second.producer->cancel();
    }
    if (it->second.sink != nullptr) {
      it->second.sink->closed = true;
    }
    streams_.erase(it);
  }

  /**
   * @brief Queues a WINDOW_UPDATE.
   * @param stream_id Zero for the connection window, or a stream identifier.
   * @param increment Positive byte count consumed.
   */
  void SendWindowUpdate(std::uint32_t stream_id, std::uint32_t increment) {
    if (increment == 0) {
      return;
    }
    std::string payload;
    AppendUint32(payload, increment);
    AppendFrame(out_, kWindowUpdate, 0, stream_id, payload);
  }

  /**
   * @param stream_id Client stream identifier.
   * @return The existing or newly inserted stream state.
   */
  Stream& EnsureStream(std::uint32_t stream_id) {
    auto [it, inserted] = streams_.try_emplace(stream_id);
    if (inserted) {
      it->second.id = stream_id;
      it->second.send_window = peer_initial_window_;
      it->second.started = runtime::Clock::now();
      if (routes_ != nullptr && routes_->observer_count() != 0) {
        // Keep the peer known even if HEADERS fail before a full capture.
        it->second.source.peer_ip = peer_ip_;
      }
    }
    return it->second;
  }

  /**
   * @return The earliest active header or request-body deadline, if any.
   */
  std::optional<runtime::TimePoint> NextDeadline() const {
    std::optional<runtime::TimePoint> deadline = header_deadline_;
    for (const auto& [ignored, stream] : streams_) {
      (void)ignored;
      if (!stream.awaiting_request_body ||
          !stream.request_deadline.has_value()) {
        continue;
      }
      if (!deadline.has_value() || *stream.request_deadline < *deadline) {
        deadline = stream.request_deadline;
      }
    }
    return deadline;
  }

  /**
   * @brief Responds 408 to request bodies that missed their completion deadline.
   *
   * Remaining DATA for each timed-out stream is discarded but still consumed
   * for flow control, so one slow upload cannot stall other streams.
   */
  void ExpireRequestBodies() {
    const auto now = runtime::Clock::now();
    for (auto& [ignored, stream] : streams_) {
      (void)ignored;
      if (!stream.awaiting_request_body ||
          !stream.request_deadline.has_value() ||
          now < *stream.request_deadline) {
        continue;
      }
      stream.awaiting_request_body = false;
      stream.discard_request_body = true;
      stream.request_deadline.reset();
      stream.pending_request.reset();
      stream.request_body.clear();
      SubmitResponse(stream.id,
                     SimpleResponse("HTTP/1.1 408 Request Timeout\r\n",
                                    "<h1>408 Request Timeout</h1>"));
    }
  }

  /** @return False on a connection error; partial frames stay buffered. */
  bool ProcessFrames() {
    const auto flush_consumed = [this]() {
      if (in_offset_ == in_.size()) {
        in_.clear();
        in_offset_ = 0;
      } else if (in_offset_ != 0) {
        in_.erase(0, in_offset_);
        in_offset_ = 0;
      }
    };
    while (in_.size() - in_offset_ >= kFrameHeaderBytes) {
      const char* const frame = in_.data() + in_offset_;
      const auto* const bytes =
          reinterpret_cast<const unsigned char*>(frame);
      const std::uint32_t length =
          (static_cast<std::uint32_t>(bytes[0]) << 16) |
          (static_cast<std::uint32_t>(bytes[1]) << 8) |
          static_cast<std::uint32_t>(bytes[2]);
      if (length > kMaxInboundFrameBytes) {
        FailConnection(kFrameSizeError, "inbound frame exceeds 16384 bytes");
        return false;
      }
      if (in_.size() - in_offset_ < kFrameHeaderBytes + length) {
        break;
      }
      const auto type = static_cast<std::uint8_t>(bytes[3]);
      const auto flags = static_cast<std::uint8_t>(bytes[4]);
      const std::uint32_t stream_id =
          (static_cast<std::uint32_t>(bytes[5]) << 24) |
          (static_cast<std::uint32_t>(bytes[6]) << 16) |
          (static_cast<std::uint32_t>(bytes[7]) << 8) |
          static_cast<std::uint32_t>(bytes[8]);
      const std::string_view payload(frame + kFrameHeaderBytes, length);
      in_offset_ += kFrameHeaderBytes + length;
      if (!HandleFrame(type, flags, stream_id & 0x7fffffffu, payload)) {
        return false;
      }
      if (fatal_ || close_after_flush_) {
        flush_consumed();
        return true;
      }
    }
    flush_consumed();
    return true;
  }

  /**
   * @brief Dispatch a complete frame, ignoring unknown frame types.
   * @param type Frame type byte.
   * @param flags Frame flags from the wire.
   * @param stream_id Stream identifier with the reserved bit removed.
   * @param payload Frame bytes following the nine-byte header.
   * @return False on a connection error; stream-local errors allow processing to continue.
   */
  bool HandleFrame(std::uint8_t type, std::uint8_t flags,
                   std::uint32_t stream_id, std::string_view payload) {
    switch (type) {
      case kData:
        return HandleData(flags, stream_id, payload);
      case kHeaders:
        return HandleHeaders(flags, stream_id, payload);
      case kPriority:
        if (stream_id == 0 || payload.size() != 5) {
          FailConnection(kFrameSizeError, "malformed PRIORITY frame");
          return false;
        }
        return true;
      case kRstStream:
        if (payload.size() != 4) {
          FailConnection(kFrameSizeError, "malformed RST_STREAM frame");
          return false;
        }
        if (stream_id == 0) {
          FailConnection(kProtocolError, "RST_STREAM on the connection");
          return false;
        }
        CloseStream(stream_id);
        return true;
      case kSettings:
        return HandleSettings(flags, stream_id, payload);
      case kPushPromise:
        FailConnection(kProtocolError, "clients cannot send PUSH_PROMISE");
        return false;
      case kPing:
        if (stream_id != 0 || payload.size() != 8) {
          FailConnection(kFrameSizeError, "malformed PING frame");
          return false;
        }
        if ((flags & kFlagAck) == 0) {
          AppendFrame(out_, kPing, kFlagAck, 0, payload);
        }
        return true;
      case kGoAway:
        if (stream_id != 0 || payload.size() < 8) {
          FailConnection(kFrameSizeError, "malformed GOAWAY frame");
          return false;
        }
        close_after_flush_ = true;
        return true;
      case kWindowUpdate:
        return HandleWindowUpdate(stream_id, payload);
      case kContinuation:
        return HandleContinuation(flags, stream_id, payload);
      default:
        return true;
    }
  }

  /**
   * @brief Validate SETTINGS, update peer limits and acknowledge non-ACK frames.
   * @param flags Frame flags from the wire.
   * @param stream_id Stream identifier with the reserved bit removed.
   * @param payload Frame bytes following the nine-byte header.
   * @return False on a connection error; stream-local errors allow processing to continue.
   */
  bool HandleSettings(std::uint8_t flags, std::uint32_t stream_id,
                      std::string_view payload) {
    if (stream_id != 0) {
      FailConnection(kProtocolError, "SETTINGS on a stream");
      return false;
    }
    if ((flags & kFlagAck) != 0) {
      if (!payload.empty()) {
        FailConnection(kFrameSizeError, "SETTINGS ACK with payload");
        return false;
      }
      return true;
    }
    if (payload.size() % 6 != 0) {
      FailConnection(kFrameSizeError, "SETTINGS length is not a multiple of 6");
      return false;
    }
    for (std::size_t at = 0; at < payload.size(); at += 6) {
      const std::uint16_t id = static_cast<std::uint16_t>(
          (static_cast<unsigned char>(payload[at]) << 8) |
          static_cast<unsigned char>(payload[at + 1]));
      const std::uint32_t value = ReadUint32(payload, at + 2);
      if (id == kSettingInitialWindowSize) {
        if (value > static_cast<std::uint32_t>(kMaxFlowWindow)) {
          FailConnection(kFlowControlError, "SETTINGS window is too large");
          return false;
        }
        const std::int64_t delta =
            static_cast<std::int64_t>(value) - peer_initial_window_;
        peer_initial_window_ = value;
        for (auto& [ignored, stream] : streams_) {
          (void)ignored;
          stream.send_window += delta;
        }
      } else if (id == kSettingMaxFrameSize) {
        if (value < 16384 || value > 16777215) {
          FailConnection(kProtocolError, "invalid SETTINGS_MAX_FRAME_SIZE");
          return false;
        }
        peer_max_frame_size_ = value;
      }
      // Header table size is irrelevant because responses use literals.
      // Enable-push, max-concurrent-streams, and max-header-list are peer limits.
    }
    AppendFrame(out_, kSettings, kFlagAck, 0, {});
    return true;
  }

  /**
   * @brief Apply send credit to the connection or a single stream.
   * @param stream_id Stream identifier with the reserved bit removed.
   * @param payload Frame bytes following the nine-byte header.
   * @return False on a connection error; stream-local errors allow processing to continue.
   */
  bool HandleWindowUpdate(std::uint32_t stream_id, std::string_view payload) {
    if (payload.size() != 4) {
      FailConnection(kFrameSizeError, "malformed WINDOW_UPDATE frame");
      return false;
    }
    const std::uint32_t increment = ReadUint32(payload, 0) & 0x7fffffffu;
    if (increment == 0) {
      if (stream_id == 0) {
        FailConnection(kProtocolError, "zero connection WINDOW_UPDATE");
        return false;
      }
      SendRstStream(stream_id, kProtocolError);
      return true;
    }
    if (stream_id == 0) {
      if (connection_window_ > kMaxFlowWindow - increment) {
        FailConnection(kFlowControlError, "connection window overflow");
        return false;
      }
      connection_window_ += increment;
      return true;
    }
    const auto it = streams_.find(stream_id);
    if (it != streams_.end()) {
      if (it->second.send_window > kMaxFlowWindow - increment) {
        SendRstStream(stream_id, kFlowControlError);
        return true;
      }
      it->second.send_window += increment;
    }
    return true;
  }

  /**
   * @brief Account for padding and buffer decoded bytes under the route limit.
   * @param flags Frame flags from the wire.
   * @param stream_id Stream identifier with the reserved bit removed.
   * @param payload Frame bytes following the nine-byte header.
   * @return False on a connection error; stream-local errors allow processing to continue.
   */
  bool HandleData(std::uint8_t flags, std::uint32_t stream_id,
                  std::string_view payload) {
    if (stream_id == 0) {
      FailConnection(kProtocolError, "DATA on the connection");
      return false;
    }
    std::size_t padding = 0;
    const bool padded = (flags & kFlagPadded) != 0;
    if (padded) {
      if (payload.empty()) {
        FailConnection(kProtocolError, "padded DATA without pad length");
        return false;
      }
      padding = static_cast<unsigned char>(payload.front());
      if (padding + 1 > payload.size()) {
        FailConnection(kProtocolError, "DATA padding exceeds payload");
        return false;
      }
    }
    // The entire payload, including the pad-length byte and trailing padding,
    // consumes flow-control credit. Replenish both windows even when the body
    // is being discarded or the stream is already closed.
    SendWindowUpdate(0, static_cast<std::uint32_t>(payload.size()));
    const auto it = streams_.find(stream_id);
    if (it == streams_.end()) {
      SendRstStream(stream_id, kStreamClosed);
      return true;
    }
    SendWindowUpdate(stream_id, static_cast<std::uint32_t>(payload.size()));

    const std::size_t data_begin = padded ? 1 : 0;
    const std::size_t data_end = payload.size() - padding;
    const std::size_t data_size = data_end - data_begin;
    const bool end_stream = (flags & kFlagEndStream) != 0;
    Stream& stream = it->second;

    if (stream.awaiting_request_body) {
      if (!stream.discard_request_body &&
          data_size > stream.request_max_bytes - stream.request_body.size()) {
        stream.awaiting_request_body = false;
        stream.discard_request_body = true;
        stream.request_body.clear();
        stream.request_deadline.reset();
        stream.pending_request.reset();
        SubmitResponse(stream_id,
                       SimpleResponse("HTTP/1.1 413 Content Too Large\r\n",
                                      "<h1>413 Content Too Large</h1>"));
        if (!end_stream) {
          return true;
        }
      } else if (!stream.discard_request_body) {
        stream.request_body.insert(
            stream.request_body.end(),
            payload.begin() + static_cast<std::ptrdiff_t>(data_begin),
            payload.begin() + static_cast<std::ptrdiff_t>(data_end));
      }
      if (!end_stream) {
        return true;
      }
      stream.request_deadline.reset();
      if (stream.discard_request_body) {
        stream.awaiting_request_body = false;
        stream.discard_request_body = false;
        stream.pending_request.reset();
        return true;
      }
      if (stream.pending_request.has_value()) {
        if (stream.request_content_length.has_value() &&
            stream.request_body.size() != *stream.request_content_length) {
          stream.awaiting_request_body = false;
          stream.request_body.clear();
          stream.pending_request.reset();
          SubmitResponse(stream_id,
                         SimpleResponse("HTTP/1.1 400 Bad Request\r\n",
                                        "<h1>400 Bad Request</h1>"));
          return true;
        }
        HttpRequest request = std::move(*stream.pending_request);
        request.body = std::move(stream.request_body);
        stream.awaiting_request_body = false;
        stream.pending_request.reset();
        runtime::EventLoop::current()->spawn(DispatchRequest(
            completions_, stream_id, std::move(request), routes_,
            document_root_, cache_));
      }
      return true;
    }

    if (stream.discard_request_body) {
      if (end_stream) {
        stream.discard_request_body = false;
      }
      return true;
    }

    // DATA after the request ended is a stream error, not a connection error.
    SendRstStream(stream_id, kStreamClosed);
    return true;
  }

  /**
   * @brief Start a client stream and decode or retain its first header fragment.
   * @param flags Frame flags from the wire.
   * @param stream_id Stream identifier with the reserved bit removed.
   * @param payload Frame bytes following the nine-byte header.
   * @return False on a connection error; stream-local errors allow processing to continue.
   */
  bool HandleHeaders(std::uint8_t flags, std::uint32_t stream_id,
                     std::string_view payload) {
    if (stream_id == 0 || (stream_id & 1u) == 0 ||
        stream_id <= last_stream_id_) {
      FailConnection(kProtocolError,
                     "invalid client stream identifier " +
                         std::to_string(stream_id) + " after " +
                         std::to_string(last_stream_id_));
      return false;
    }
    if (continuation_active_) {
      FailConnection(kProtocolError, "HEADERS interrupted CONTINUATION");
      return false;
    }
    last_stream_id_ = stream_id;
    if (streams_.size() >= kMaxConcurrentStreams) {
      SendRstStream(stream_id, kRefusedStream);
      return true;
    }
    EnsureStream(stream_id);
    std::size_t offset = 0;
    std::size_t padding = 0;
    if ((flags & kFlagPadded) != 0) {
      if (payload.empty()) {
        FailConnection(kProtocolError, "padded HEADERS without pad length");
        return false;
      }
      padding = static_cast<unsigned char>(payload[offset]);
      ++offset;
      if (padding > payload.size() - offset) {
        FailConnection(kProtocolError, "HEADERS padding exceeds payload");
        return false;
      }
    }
    if ((flags & kFlagPriority) != 0) {
      if (payload.size() - offset < 5) {
        FailConnection(kFrameSizeError, "HEADERS priority is truncated");
        return false;
      }
      offset += 5;
    }
    if (offset > payload.size() - padding) {
      FailConnection(kProtocolError, "HEADERS payload is truncated");
      return false;
    }
    const std::size_t end = payload.size() - padding;
    const bool end_stream = (flags & kFlagEndStream) != 0;
    const bool end_headers = (flags & kFlagEndHeaders) != 0;
    if (!end_headers) {
      continuation_active_ = true;
      continuation_stream_ = stream_id;
      continuation_end_stream_ = end_stream;
      header_deadline_ = runtime::Clock::now() + kRequestIdleTimeout;
      header_block_.assign(payload.data() + offset, end - offset);
      if (header_block_.size() > kMaxHeaderBlockBytes) {
        FailConnection(kEnhanceYourCalm, "header block is too large");
        return false;
      }
      return true;
    }
    return ProcessHeaderBlock(stream_id, end_stream,
                              payload.substr(offset, end - offset));
  }

  /**
   * @brief Append to the pending header block and decode it on END_HEADERS.
   * @param flags Frame flags from the wire.
   * @param stream_id Stream identifier with the reserved bit removed.
   * @param payload Frame bytes following the nine-byte header.
   * @return False on a connection error; stream-local errors allow processing to continue.
   */
  bool HandleContinuation(std::uint8_t flags, std::uint32_t stream_id,
                          std::string_view payload) {
    if (!continuation_active_ || stream_id != continuation_stream_) {
      FailConnection(kProtocolError, "unexpected CONTINUATION");
      return false;
    }
    header_block_.append(payload.data(), payload.size());
    if (header_block_.size() > kMaxHeaderBlockBytes) {
      FailConnection(kEnhanceYourCalm, "header block is too large");
      return false;
    }
    if ((flags & kFlagEndHeaders) == 0) {
      return true;
    }
    continuation_active_ = false;
    header_deadline_.reset();
    const bool processed =
        ProcessHeaderBlock(stream_id, continuation_end_stream_, header_block_);
    header_block_.clear();
    return processed;
  }

  /**
   * @brief Decode HPACK and prepare the request for upload or dispatch.
   * @param stream_id Client stream owning the block.
   * @param end_stream END_STREAM from the initial HEADERS frame.
   * @param block Complete compressed header block.
   * @return False on a connection error, true for stream-local responses.
   */
  bool ProcessHeaderBlock(std::uint32_t stream_id, bool end_stream,
                          std::string_view block) {
    HpackHeaders headers;
    const auto* bytes = reinterpret_cast<const std::uint8_t*>(block.data());
    const HpackDecodeResult decoded = decoder_.decode(
        std::span<const std::uint8_t>(bytes, block.size()), headers,
        kMaxRequestHeaderBytes);
    if (decoded == HpackDecodeResult::CompressionError) {
      FailConnection(kCompressionError, "HPACK decoding failed");
      return false;
    }
    if (decoded == HpackDecodeResult::HeaderListTooLarge) {
      SubmitResponse(stream_id,
                     SimpleResponse("HTTP/1.1 431 Request Header Fields Too Large\r\n",
                                    "<h1>431 Request Header Fields Too Large</h1>"));
      return true;
    }
    std::string wire;
    if (!BuildRequest(headers, wire)) {
      SubmitResponse(stream_id, SimpleResponse("HTTP/1.1 400 Bad Request\r\n",
                                               "<h1>400 Bad Request</h1>"));
      return true;
    }
    auto request = parse_http_request(wire, RequestBodyPolicy::Allow);
    if (!request.has_value()) {
      SubmitResponse(stream_id, SimpleResponse("HTTP/1.1 400 Bad Request\r\n",
                                               "<h1>400 Bad Request</h1>"));
      return true;
    }
    const auto handler =
        routes_->match_for(request.value().path, request.value().authority);
    const bool method_allowed =
        handler.has_value()
            ? (*handler)->accepts_method(request.value().method)
            : (request.value().method == "GET" ||
               request.value().method == "HEAD");
    const bool body_capable =
        handler.has_value() && (*handler)->accepts_request_body();
    const auto it = streams_.find(stream_id);
    if (it == streams_.end()) {
      return true;
    }
    Stream& stream = it->second;
    if (routes_->observer_count() != 0) {
      stream.method = request.value().method;
      stream.path = request.value().path;
      stream.authority = request.value().authority;
      // Capture hints now: the request is moved into the handler below.
      stream.source = make_request_source(request.value(), peer_ip_);
    }

    if (end_stream) {
      if (!method_allowed) {
        SubmitResponse(stream_id,
                       SimpleResponse("HTTP/1.1 405 Method Not Allowed\r\n",
                                      "<h1>405 Method Not Allowed</h1>"));
        return true;
      }
      if (request.value().framing.chunked ||
          request.value().framing.content_length.value_or(0) > 0) {
        SubmitResponse(stream_id,
                       SimpleResponse("HTTP/1.1 400 Bad Request\r\n",
                                      "<h1>Incomplete request body</h1>"));
        return true;
      }
      runtime::EventLoop::current()->spawn(DispatchRequest(
          completions_, stream_id, std::move(request.value()), routes_,
          document_root_, cache_));
      return true;
    }

    if (!method_allowed) {
      stream.discard_request_body = true;
      SubmitResponse(stream_id,
                     SimpleResponse("HTTP/1.1 405 Method Not Allowed\r\n",
                                    "<h1>405 Method Not Allowed</h1>"));
      return true;
    }
    if (!body_capable || request.value().framing.chunked) {
      stream.discard_request_body = true;
      SubmitResponse(stream_id,
                     SimpleResponse("HTTP/1.1 400 Bad Request\r\n",
                                    "<h1>Request bodies are not supported</h1>"));
      return true;
    }
    if (request.value().framing.unsupported_expectation) {
      stream.discard_request_body = true;
      SubmitResponse(stream_id,
                     SimpleResponse("HTTP/1.1 417 Expectation Failed\r\n",
                                    "<h1>417 Expectation Failed</h1>"));
      return true;
    }
    const std::size_t max_bytes = (*handler)->max_request_body_bytes();
    if (max_bytes == 0 ||
        (request.value().framing.content_length.has_value() &&
         *request.value().framing.content_length >
             static_cast<std::uint64_t>(max_bytes))) {
      stream.discard_request_body = true;
      SubmitResponse(stream_id,
                     SimpleResponse("HTTP/1.1 413 Content Too Large\r\n",
                                    "<h1>413 Content Too Large</h1>"));
      return true;
    }
    stream.awaiting_request_body = true;
    stream.discard_request_body = false;
    stream.request_content_length = request.value().framing.content_length;
    stream.request_max_bytes = max_bytes;
    stream.request_body.clear();
    stream.pending_request = std::move(request.value());
    stream.request_deadline =
        runtime::Clock::now() + kRequestIdleTimeout;
    return true;
  }

  /**
   * @brief Validates HTTP/2 pseudo-header and field rules, then builds a
   *        temporary HTTP/1.1 header block for the shared parser.
   * @param headers Decoded HPACK fields.
   * @param[out] wire Synthesized request block.
   * @return Whether the field list can be handled as one GET/HEAD request.
   */
  bool BuildRequest(const HpackHeaders& headers, std::string& wire) {
    std::string method;
    std::string path;
    std::string scheme;
    std::string authority;
    bool seen_regular = false;
    bool have_method = false;
    bool have_path = false;
    bool have_scheme = false;
    bool have_authority = false;
    std::vector<std::pair<std::string, std::string>> regular;
    for (const auto& [name, value] : headers) {
      if (!IsValidHeaderValue(value) || name.empty()) {
        return false;
      }
      if (name.front() == ':') {
        if (seen_regular) {
          return false;
        }
        if (name == ":method" && !have_method) {
          method = value;
          have_method = true;
        } else if (name == ":path" && !have_path) {
          path = value;
          have_path = true;
        } else if (name == ":scheme" && !have_scheme) {
          scheme = value;
          have_scheme = true;
        } else if (name == ":authority" && !have_authority) {
          authority = value;
          have_authority = true;
        } else {
          return false;
        }
        continue;
      }
      seen_regular = true;
      if (!IsLowerHeaderName(name)) {
        return false;
      }
      const std::string lower = LowerAscii(name);
      if (lower == "connection" || lower == "keep-alive" ||
          lower == "proxy-connection" || lower == "transfer-encoding" ||
          lower == "upgrade") {
        return false;
      }
      if (lower == "te" && LowerAscii(value) != "trailers") {
        return false;
      }
      regular.emplace_back(name, value);
    }
    if (!have_method || !have_path || !have_scheme || method == "CONNECT" ||
        (path != "*" && (path.empty() || path.front() != '/'))) {
      return false;
    }
    wire = method + " " + path + " HTTP/1.1\r\n";
    if (!authority.empty()) {
      wire += "Host: " + authority + "\r\n";
    }
    for (const auto& [name, value] : regular) {
      wire += name;
      wire += ": ";
      wire += value;
      wire += "\r\n";
    }
    wire += "\r\n";
    return wire.size() <= kMaxRequestHeaderBytes;
  }

  /**
   * @brief Encodes response fields for one HPACK header block.
   * @param response Finalized or streaming response head.
   * @return Encoded field block.
   */
  std::vector<std::uint8_t> EncodeResponseHeaders(
      const HttpResponse& response) {
    HpackHeaders fields;
    fields.emplace_back(":status", H2Status(response.status));
    std::size_t at = 0;
    while (at < response.headers.size()) {
      const std::size_t end = response.headers.find("\r\n", at);
      const std::string line = response.headers.substr(
          at, end == std::string::npos ? std::string::npos : end - at);
      if (!line.empty()) {
        const std::size_t colon = line.find(':');
        if (colon != std::string::npos) {
          const std::string name = LowerAscii(line.substr(0, colon));
          std::size_t value_at = colon + 1;
          while (value_at < line.size() &&
                 (line[value_at] == ' ' || line[value_at] == '\t')) {
            ++value_at;
          }
          const std::string value = line.substr(value_at);
          if (!name.empty() && name != "connection" && name != "keep-alive" &&
              name != "proxy-connection" && name != "transfer-encoding" &&
              name != "upgrade" && IsValidHeaderValue(value)) {
            fields.emplace_back(name, value);
          }
        }
      }
      if (end == std::string::npos) {
        break;
      }
      at = end + 2;
    }
    return encode_hpack(fields);
  }

  /**
   * @brief Queues one HEADERS/CONTINUATION sequence.
   * @param stream_id Target stream.
   * @param encoded HPACK field block.
   * @param end_stream Whether END_STREAM belongs on the last HEADERS frame.
   */
  void AppendHeaderFrames(std::uint32_t stream_id,
                          const std::vector<std::uint8_t>& encoded,
                          bool end_stream) {
    std::size_t offset = 0;
    bool first = true;
    do {
      const std::size_t count = std::min<std::size_t>(
          peer_max_frame_size_, encoded.size() - offset);
      const bool last = offset + count == encoded.size();
      std::uint8_t flags = 0;
      if (last) {
        flags = static_cast<std::uint8_t>(flags | kFlagEndHeaders);
      }
      if (end_stream && last) {
        flags = static_cast<std::uint8_t>(flags | kFlagEndStream);
      }
      const auto* data = reinterpret_cast<const char*>(encoded.data() + offset);
      AppendFrame(out_, first ? kHeaders : kContinuation, flags, stream_id,
                  std::string_view(data, count));
      offset += count;
      first = false;
    } while (offset < encoded.size());
  }

  /**
   * @brief Report the first final response decision to configured observers.
   * @param[in,out] stream Stream carrying request facts and the observation guard.
   * @param status Numeric HTTP response status.
   */
  void ObserveStream(Stream& stream, int status) {
    if (stream.observed || routes_->observer_count() == 0) {
      return;
    }
    stream.observed = true;
    routes_->observe(make_request_observation(
        stream.method, stream.path, stream.authority, "HTTP/2", status,
        stream.started, false, stream.source));
  }

  /**
   * @brief Converts a shared handler response into HEADERS and queued DATA.
   * @param stream_id Target stream.
   * @param response Finalized response.
   */
  void SubmitResponse(std::uint32_t stream_id, HttpResponse response) {
    const auto it = streams_.find(stream_id);
    if (it == streams_.end() || it->second.headers_sent) {
      return;
    }
    ObserveStream(it->second, response_status_code(response.status));
    const std::vector<std::uint8_t> encoded = EncodeResponseHeaders(response);
    const bool has_body = !response.body.empty();
    AppendHeaderFrames(stream_id, encoded, !has_body);
    if (!has_body) {
      streams_.erase(it);
      return;
    }
    it->second.headers_sent = true;
    it->second.body = std::move(response.body);
    it->second.offset = 0;
  }

  /**
   * @brief Sends response headers for a streamed body without END_STREAM.
   * @param stream_id Target stream.
   * @param response Response head.
   * @param sink Bounded body queue.
   * @param producer Cancellable upstream source.
   */
  void SubmitStream(std::uint32_t stream_id, HttpResponse response,
                    std::shared_ptr<StreamSink> sink,
                    std::shared_ptr<HttpResponse::BodyProducer> producer) {
    const auto it = streams_.find(stream_id);
    if (it == streams_.end() || it->second.headers_sent) {
      if (sink != nullptr) {
        sink->closed = true;
      }
      producer->cancel();
      return;
    }
    ObserveStream(it->second, response_status_code(response.status));
    const std::vector<std::uint8_t> encoded = EncodeResponseHeaders(response);
    AppendHeaderFrames(stream_id, encoded, false);
    it->second.headers_sent = true;
    it->second.sink = std::move(sink);
    it->second.producer = std::move(producer);
    it->second.body.clear();
    it->second.offset = 0;
  }

  /**
   * @brief Queues fair DATA frames for ready streams within both windows.
   *
   * Each pass gives every stream at most one frame, so a large response cannot
   * starve a smaller stream sharing the connection. The total buffer is capped
   * to bound memory; remaining body bytes are generated after the next flush.
   */
  void PumpData() {
    bool progress = true;
    while (progress && out_.size() < kMaxOutputBytes &&
           connection_window_ > 0) {
      progress = false;
      for (auto& [id, stream] : streams_) {
        if (out_.size() >= kMaxOutputBytes || connection_window_ <= 0) {
          break;
        }
        if (!stream.headers_sent) {
          continue;
        }
        if (stream.sink != nullptr && stream.sink->failed) {
          stream.failed = true;
          continue;
        }
        const std::int64_t available =
            std::min(connection_window_, stream.send_window);
        if (available <= 0) {
          continue;
        }

        if (stream.sink != nullptr) {
          if (stream.offset >= stream.body.size()) {
            stream.body.clear();
            stream.offset = 0;
            if (!stream.sink->chunks.empty()) {
              stream.body = std::move(stream.sink->chunks.front());
              stream.sink->chunks.pop_front();
              stream.sink->buffered -= stream.body.size();
            } else if (stream.sink->ended) {
              AppendFrame(out_, kData, kFlagEndStream, id, {});
              stream.body.clear();
              stream.offset = 0;
              stream.sink.reset();
              stream.producer.reset();
              progress = true;
              continue;
            } else {
              continue;
            }
          }
          const std::size_t remaining = stream.body.size() - stream.offset;
          const std::size_t count = std::min<std::size_t>(
              remaining, static_cast<std::size_t>(std::min<std::int64_t>(
                             available, static_cast<std::int64_t>(
                                            peer_max_frame_size_))));
          if (count == 0) {
            continue;
          }
          const bool last =
              stream.sink->ended && stream.sink->chunks.empty() &&
              stream.offset + count == stream.body.size();
          const auto* data = reinterpret_cast<const char*>(
              stream.body.data() + stream.offset);
          AppendFrame(out_, kData,
                      static_cast<std::uint8_t>(last ? kFlagEndStream : 0), id,
                      std::string_view(data, count));
          stream.offset += count;
          connection_window_ -= static_cast<std::int64_t>(count);
          stream.send_window -= static_cast<std::int64_t>(count);
          if (last) {
            stream.body.clear();
            stream.offset = 0;
            stream.sink.reset();
            stream.producer.reset();
          }
          progress = true;
          continue;
        }

        if (stream.offset >= stream.body.size()) {
          continue;
        }
        const std::size_t remaining = stream.body.size() - stream.offset;
        const std::size_t count = std::min<std::size_t>(
            remaining, static_cast<std::size_t>(std::min<std::int64_t>(
                           available, static_cast<std::int64_t>(
                                          peer_max_frame_size_))));
        if (count == 0) {
          continue;
        }
        const bool last = stream.offset + count == stream.body.size();
        const auto* data = reinterpret_cast<const char*>(
            stream.body.data() + stream.offset);
        AppendFrame(out_, kData,
                    static_cast<std::uint8_t>(last ? kFlagEndStream : 0), id,
                    std::string_view(data, count));
        stream.offset += count;
        connection_window_ -= static_cast<std::int64_t>(count);
        stream.send_window -= static_cast<std::int64_t>(count);
        progress = true;
      }
    }
    for (auto it = streams_.begin(); it != streams_.end();) {
      if (it->second.failed) {
        if (it->second.producer != nullptr) {
          it->second.producer->cancel();
        }
        if (it->second.sink != nullptr) {
          it->second.sink->closed = true;
        }
        std::string payload;
        AppendUint32(payload, kInternalError);
        AppendFrame(out_, kRstStream, 0, it->first, payload);
        it = streams_.erase(it);
      } else if (it->second.headers_sent && it->second.sink == nullptr &&
                 it->second.offset >= it->second.body.size()) {
        it = streams_.erase(it);
      } else {
        ++it;
      }
    }
  }

  int fd_; ///< Client socket owned by serve_http2 for this connection.
  SSL* ssl_; ///< Borrowed session, null on plaintext test transports.
  const AsyncLogger& logger_; ///< Request diagnostics.
  std::shared_ptr<CompletionQueue> completions_; ///< Completion queue shared with detached handlers.
  RouteConfig* routes_ = nullptr; ///< Route table used for matching and observation.
  const DocumentRoot* document_root_ = nullptr; ///< Static fallback for this connection.
  TtlCache* cache_ = nullptr; ///< Shared plugin body cache.
  int notify_fd_ = -1; ///< Completion notification descriptor.
  std::string peer_ip_; ///< Numeric peer address, or empty without observers.

  HpackDecoder decoder_; ///< Connection-wide dynamic header table.
  std::string in_; ///< Wire bytes, including any consumed prefix before @ref in_offset_.
  std::size_t in_offset_ = 0; ///< Consumed prefix length in @ref in_.
  std::string out_; ///< Frames waiting for transport writes.
  std::unordered_map<std::uint32_t, Stream> streams_; ///< Live streams keyed by client ID.
  std::uint32_t last_stream_id_ = 0; ///< Highest accepted client stream ID.
  std::int64_t connection_window_ = 65535; ///< Remaining connection-wide send credit.
  std::int64_t peer_initial_window_ = 65535; ///< Starting send credit from peer SETTINGS.
  std::uint32_t peer_max_frame_size_ = 16384; ///< Peer limit on outbound frame payloads.
  bool fatal_ = false; ///< Connection failure recorded.
  bool close_after_flush_ = false; ///< Stop after sending pending frames.
  bool continuation_active_ = false; ///< A split header block awaits CONTINUATION.
  std::uint32_t continuation_stream_ = 0; ///< Stream that started the pending block.
  bool continuation_end_stream_ = false; ///< END_STREAM bit saved from HEADERS.
  std::optional<runtime::TimePoint> header_deadline_; ///< Deadline for completing a split block.
  std::string header_block_; ///< Compressed fragments awaiting END_HEADERS.
};

}  // namespace

runtime::Task<void> serve_http2(int fd, SSL* ssl, RouteConfig& routes,
                                const DocumentRoot& document_root,
                                TtlCache& cache, const AsyncLogger& logger) {
  int notify[2] = {-1, -1};
  if (::pipe(notify) != 0) {
    logger.log("HTTP/2 notification pipe failed");
    ::close(fd);
    co_return;
  }
  runtime::set_nonblocking(notify[0]);
  runtime::set_nonblocking(notify[1]);
  auto completions = std::make_shared<CompletionQueue>(notify[0], notify[1]);
  Http2Connection connection(fd, ssl, logger);
  co_await connection.Run(completions, routes, document_root, cache);
  completions->close();
  ::close(notify[0]);
  ::close(notify[1]);
  ::close(fd);
}

}  // namespace ronfire
