/** @file tunnel.cpp @brief Bounded directional buffering and upgraded byte relay. */

#include "tunnel.h"

#include <openssl/err.h>
#include <openssl/ssl.h>
#include <poll.h>
#include <unistd.h>

#include <algorithm>
#include <cerrno>
#include <climits>
#include <cstddef>
#include <cstring>
#include <optional>
#include <string>
#include <utility>

#include "runtime/io.h"
#include "runtime/loop.h"

namespace ronfire::tunnel {
namespace {

/** @brief Maximum bytes requested from one readiness-triggered read. */
constexpr std::size_t kReadChunk = 64 * 1024;

/** @brief Initial ring capacity while ramping up to a larger configured cap. */
constexpr std::size_t kInitialCapacity = 8 * 1024;

/** @brief Result of one non-blocking attempt on one endpoint. */
enum class IoState {
  Progress, ///< Bytes were read or written.
  WantRead, ///< Retry after the descriptor becomes readable.
  WantWrite, ///< Retry after the descriptor becomes writable.
  Eof,      ///< The peer closed its write side.
  Error     ///< A terminal descriptor or TLS error.
};

/** @brief One non-blocking I/O attempt with byte count or error. */
struct IoAttempt {
  IoState state = IoState::Error; ///< Attempt classification.
  std::size_t bytes = 0;          ///< Bytes transferred for @ref IoState::Progress.
  int error = 0;                  ///< POSIX/EIO code for @ref IoState::Error.
};

/**
 * @param state Attempt classification.
 * @return Poll events to wait for, or zero when no wait applies.
 */
short EventsFor(IoState state) {
  switch (state) {
    case IoState::WantRead:
      return POLLIN;
    case IoState::WantWrite:
      return POLLOUT;
    default:
      return 0;
  }
}

/**
 * @param fd Borrowed non-blocking descriptor.
 * @param buffer Destination retained by the caller.
 * @param capacity Maximum bytes to read.
 * @return One read attempt or the readiness direction needed to retry.
 */
IoAttempt ReadPlain(int fd, char* buffer, std::size_t capacity) {
  for (;;) {
    const ssize_t count = ::read(fd, buffer, capacity);
    if (count > 0) {
      return IoAttempt{IoState::Progress, static_cast<std::size_t>(count), 0};
    }
    if (count == 0) {
      return IoAttempt{IoState::Eof, 0, 0};
    }
    const int error = errno;
    if (error == EINTR) {
      continue;
    }
    if (error == EAGAIN || error == EWOULDBLOCK) {
      return IoAttempt{IoState::WantRead, 0, 0};
    }
    return IoAttempt{IoState::Error, 0, error};
  }
}

/**
 * @param fd Borrowed non-blocking descriptor.
 * @param data Unsent suffix retained by the caller.
 * @param length Maximum bytes to write.
 * @return One write attempt or the readiness direction needed to retry.
 */
IoAttempt WritePlain(int fd, const char* data, std::size_t length) {
  for (;;) {
    const ssize_t count = ::write(fd, data, length);
    if (count > 0) {
      return IoAttempt{IoState::Progress, static_cast<std::size_t>(count), 0};
    }
    if (count == 0) {
      return IoAttempt{IoState::Error, 0, EIO};
    }
    const int error = errno;
    if (error == EINTR) {
      continue;
    }
    if (error == EAGAIN || error == EWOULDBLOCK) {
      return IoAttempt{IoState::WantWrite, 0, 0};
    }
    return IoAttempt{IoState::Error, 0, error};
  }
}

/**
 * @param ssl Established borrowed session.
 * @param buffer Destination retained by the caller.
 * @param capacity Maximum plaintext bytes to read.
 * @return One read attempt or the readiness direction OpenSSL requested.
 */
IoAttempt ReadTls(SSL* ssl, char* buffer, std::size_t capacity) {
  ERR_clear_error();
  const int wanted = static_cast<int>(
      std::min<std::size_t>(capacity, static_cast<std::size_t>(INT_MAX)));
  const int count = SSL_read(ssl, buffer, wanted);
  if (count > 0) {
    return IoAttempt{IoState::Progress, static_cast<std::size_t>(count), 0};
  }
  const int error = SSL_get_error(ssl, count);
  if (error == SSL_ERROR_WANT_READ) {
    return IoAttempt{IoState::WantRead, 0, 0};
  }
  if (error == SSL_ERROR_WANT_WRITE) {
    return IoAttempt{IoState::WantWrite, 0, 0};
  }
  if (error == SSL_ERROR_ZERO_RETURN) {
    return IoAttempt{IoState::Eof, 0, 0};
  }
  if (error == SSL_ERROR_SYSCALL && count == 0 && errno == 0) {
    return IoAttempt{IoState::Eof, 0, 0};
  }
  return IoAttempt{IoState::Error, 0,
                   error == SSL_ERROR_SYSCALL && errno != 0 ? errno : EIO};
}

/**
 * @param ssl Established borrowed session.
 * @param data Unsent suffix retained by the caller.
 * @param length Maximum plaintext bytes to write.
 * @return One write attempt or the readiness direction OpenSSL requested.
 */
IoAttempt WriteTls(SSL* ssl, const char* data, std::size_t length) {
  ERR_clear_error();
  const int wanted = static_cast<int>(
      std::min<std::size_t>(length, static_cast<std::size_t>(INT_MAX)));
  const int count = SSL_write(ssl, data, wanted);
  if (count > 0) {
    return IoAttempt{IoState::Progress, static_cast<std::size_t>(count), 0};
  }
  const int error = SSL_get_error(ssl, count);
  if (error == SSL_ERROR_WANT_READ) {
    return IoAttempt{IoState::WantRead, 0, 0};
  }
  if (error == SSL_ERROR_WANT_WRITE) {
    return IoAttempt{IoState::WantWrite, 0, 0};
  }
  return IoAttempt{IoState::Error, 0,
                   error == SSL_ERROR_SYSCALL && errno != 0 ? errno : EIO};
}

/**
 * @brief Allows safe partial and moving-buffer retries on a borrowed session.
 * @param ssl Session associated with one endpoint, or @c nullptr.
 */
void PrepareTls(SSL* ssl) {
  if (ssl != nullptr) {
    (void)SSL_set_mode(ssl, SSL_MODE_ENABLE_PARTIAL_WRITE |
                               SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER);
  }
}

/** @brief Retained bytes for one tunnel direction plus its read lifecycle. */
struct Direction {
  std::string storage;       ///< Ring bytes; size() is the ring capacity.
  std::size_t head = 0;      ///< Index of the next byte to write out.
  std::size_t tail = 0;      ///< Index of the next free byte to read into.
  std::size_t count = 0;     ///< Unwritten retained bytes.
  bool read_open = true;     ///< Whether the source can still produce bytes.
  std::size_t delivered = 0; ///< Bytes successfully written to the destination.

  /**
   * @param initial Already-buffered bytes moved into the ring.
   */
  explicit Direction(std::string initial = {})
      : storage(std::move(initial)) {
    count = storage.size();
    tail = count == storage.size() ? 0 : count;
  }

  /** @return Unwritten retained bytes. */
  std::size_t pending() const { return count; }

  /** @return Pointer to the next unwritten byte. */
  const char* data() const { return storage.data() + head; }

  /** @return Contiguous unwritten bytes available at data(). */
  std::size_t contiguous() const {
    return std::min(count, storage.size() - head);
  }

  /** @return Contiguous free bytes available at write_data(). */
  std::size_t free_contiguous() const {
    const std::size_t capacity = storage.size();
    if (count == 0) {
      return capacity;
    }
    if (head == tail) {
      return 0;
    }
    return head > tail ? head - tail : capacity - tail;
  }

  /**
   * @param room Desired bytes to read.
   * @param max_buffered Per-direction cap for newly read bytes.
   * @return Contiguous bytes writable at write_data().
   */
  std::size_t prepare_read(std::size_t room, std::size_t max_buffered) {
    if (room == 0) {
      return 0;
    }
    const std::size_t capacity = storage.size();
    if (capacity < max_buffered && count + room > capacity) {
      const std::size_t doubled =
          capacity == 0 ? kInitialCapacity : capacity * 2;
      const std::size_t target =
          std::min(max_buffered, std::max(kInitialCapacity, doubled));
      grow(target);
    }
    return std::min(room, free_contiguous());
  }

  /** @return Pointer to the next contiguous free byte. */
  char* write_data() { return storage.data() + tail; }

  /**
   * @param length Bytes read directly into write_data().
   */
  void wrote(std::size_t length) {
    tail += length;
    if (tail >= storage.size()) {
      tail -= storage.size();
    }
    count += length;
  }

  /**
   * @param capacity New ring capacity, at least pending().
   */
  void grow(std::size_t capacity) {
    std::string grown;
    grown.resize(capacity);
    if (count > 0) {
      const std::size_t first = std::min(count, storage.size() - head);
      std::memcpy(grown.data(), storage.data() + head, first);
      if (count > first) {
        std::memcpy(grown.data() + first, storage.data(), count - first);
      }
    }
    storage = std::move(grown);
    head = 0;
    tail = count == capacity ? 0 : count;
  }

  /**
   * @param length Bytes written successfully.
   */
  void consume(std::size_t length) {
    const std::size_t taken = std::min(length, count);
    if (taken == 0) {
      return;
    }
    head += taken;
    if (head >= storage.size()) {
      head -= storage.size();
    }
    count -= taken;
    delivered += taken;
    if (count == 0) {
      head = 0;
      tail = 0;
    }
  }
};

/**
 * @brief Records terminal counters and lifecycle flags on a result.
 * @param result Result being completed.
 * @param client Client-to-upstream direction.
 * @param upstream Upstream-to-client direction.
 */
void Finish(RelayResult& result, const Direction& client,
            const Direction& upstream) {
  result.client_eof = !client.read_open;
  result.upstream_eof = !upstream.read_open;
  result.client_to_upstream_bytes = client.delivered;
  result.upstream_to_client_bytes = upstream.delivered;
}

}  // namespace

runtime::Task<RelayResult> Relay(RelayOptions options) {
  RelayResult result;
  if (options.client.fd < 0 || options.upstream.fd < 0 ||
      options.client.fd == options.upstream.fd ||
      options.max_buffered_bytes == 0 ||
      options.idle_timeout.count() <= 0) {
    result.status = RelayStatus::InvalidArgument;
    result.error = EINVAL;
    co_return result;
  }

  PrepareTls(options.client.ssl);
  PrepareTls(options.upstream.ssl);

  Direction client_to_upstream(std::move(options.client_initial_bytes));
  Direction upstream_to_client(std::move(options.upstream_initial_bytes));

  std::optional<runtime::ReadyAnyAwaitable> multi_wait;
  for (;;) {
    if (!client_to_upstream.read_open && !upstream_to_client.read_open &&
        client_to_upstream.pending() == 0 &&
        upstream_to_client.pending() == 0) {
      result.status = RelayStatus::Completed;
      break;
    }

    bool progress = false;
    short client_read_events = 0;
    short client_write_events = 0;
    short upstream_read_events = 0;
    short upstream_write_events = 0;

    // SSL_write retries require the identical byte range. Do not extend or
    // relocate a ring while its TLS destination still has a pending write.
    if (client_to_upstream.read_open &&
        (!options.upstream.ssl || !client_to_upstream.pending()) &&
        client_to_upstream.pending() < options.max_buffered_bytes) {
      const std::size_t room =
          std::min(kReadChunk,
                   options.max_buffered_bytes - client_to_upstream.pending());
      const std::size_t grant =
          client_to_upstream.prepare_read(room, options.max_buffered_bytes);
      const IoAttempt attempt =
          options.client.ssl != nullptr
              ? ReadTls(options.client.ssl, client_to_upstream.write_data(),
                        grant)
              : ReadPlain(options.client.fd, client_to_upstream.write_data(),
                          grant);
      if (attempt.state == IoState::Progress) {
        client_to_upstream.wrote(attempt.bytes);
        progress = true;
      } else if (attempt.state == IoState::Eof) {
        client_to_upstream.read_open = false;
        progress = true;
      } else if (attempt.state == IoState::Error) {
        result.status = RelayStatus::Error;
        result.error = attempt.error;
        break;
      } else {
        client_read_events = EventsFor(attempt.state);
      }
    }

    if (upstream_to_client.read_open &&
        (!options.client.ssl || !upstream_to_client.pending()) &&
        upstream_to_client.pending() < options.max_buffered_bytes) {
      const std::size_t room =
          std::min(kReadChunk,
                   options.max_buffered_bytes - upstream_to_client.pending());
      const std::size_t grant =
          upstream_to_client.prepare_read(room, options.max_buffered_bytes);
      const IoAttempt attempt =
          options.upstream.ssl != nullptr
              ? ReadTls(options.upstream.ssl, upstream_to_client.write_data(),
                        grant)
              : ReadPlain(options.upstream.fd,
                          upstream_to_client.write_data(), grant);
      if (attempt.state == IoState::Progress) {
        upstream_to_client.wrote(attempt.bytes);
        progress = true;
      } else if (attempt.state == IoState::Eof) {
        upstream_to_client.read_open = false;
        progress = true;
      } else if (attempt.state == IoState::Error) {
        result.status = RelayStatus::Error;
        result.error = attempt.error;
        break;
      } else {
        upstream_read_events = EventsFor(attempt.state);
      }
    }

    if (client_to_upstream.pending() > 0) {
      const std::size_t length = client_to_upstream.contiguous();
      const IoAttempt attempt =
          options.upstream.ssl != nullptr
              ? WriteTls(options.upstream.ssl, client_to_upstream.data(),
                         length)
              : WritePlain(options.upstream.fd, client_to_upstream.data(),
                           length);
      if (attempt.state == IoState::Progress) {
        client_to_upstream.consume(attempt.bytes);
        progress = true;
      } else if (attempt.state == IoState::Error ||
                 attempt.state == IoState::Eof) {
        result.status = RelayStatus::Error;
        result.error = attempt.state == IoState::Error ? attempt.error : EIO;
        break;
      } else {
        upstream_write_events = EventsFor(attempt.state);
      }
    }

    if (upstream_to_client.pending() > 0) {
      const std::size_t length = upstream_to_client.contiguous();
      const IoAttempt attempt =
          options.client.ssl != nullptr
              ? WriteTls(options.client.ssl, upstream_to_client.data(),
                         length)
              : WritePlain(options.client.fd, upstream_to_client.data(),
                           length);
      if (attempt.state == IoState::Progress) {
        upstream_to_client.consume(attempt.bytes);
        progress = true;
      } else if (attempt.state == IoState::Error ||
                 attempt.state == IoState::Eof) {
        result.status = RelayStatus::Error;
        result.error = attempt.state == IoState::Error ? attempt.error : EIO;
        break;
      } else {
        client_write_events = EventsFor(attempt.state);
      }
    }

    if (progress) {
      continue;
    }

    const short client_events =
        static_cast<short>(client_read_events | client_write_events);
    const short upstream_events =
        static_cast<short>(upstream_read_events | upstream_write_events);
    if (client_events == 0 && upstream_events == 0) {
      result.status = RelayStatus::Error;
      result.error = EIO;
      break;
    }

    const auto deadline = runtime::Clock::now() + options.idle_timeout;
    bool timed_out = false;
    if (client_events != 0 && upstream_events != 0) {
      if (!multi_wait.has_value()) {
        multi_wait.emplace();
        multi_wait->watches.reserve(2);
      }
      runtime::ReadyAnyAwaitable& wait = *multi_wait;
      wait.watches.clear();
      wait.watches.push_back(
          runtime::FdWatch{options.client.fd, client_events});
      wait.watches.push_back(
          runtime::FdWatch{options.upstream.fd, upstream_events});
      wait.deadline = deadline;
      timed_out = co_await wait;
    } else if (client_events != 0) {
      timed_out =
          co_await runtime::ReadyAwaitable{options.client.fd, client_events,
                                           deadline};
    } else {
      timed_out =
          co_await runtime::ReadyAwaitable{options.upstream.fd, upstream_events,
                                           deadline};
    }
    if (timed_out) {
      result.status = RelayStatus::IdleTimeout;
      break;
    }
  }

  Finish(result, client_to_upstream, upstream_to_client);
  co_return result;
}

}  // namespace ronfire::tunnel
