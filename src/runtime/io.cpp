/** @file io.cpp @brief Retry loops for non-blocking descriptor I/O and timers. */

#include "runtime/io.h"

#include <fcntl.h>
#include <sys/ioctl.h>
#include <unistd.h>

#include <cerrno>
#include <utility>

#if defined(__linux__)
#include "runtime/loop.h"
#endif

namespace ronfire::runtime {

#if defined(__linux__)
namespace {

/** @brief Suspends a coroutine on one batched io_uring read SQE. */
struct UringReadAwaitable {
  int fd;
  char* buffer;
  std::size_t capacity;
  std::optional<TimePoint> deadline;
  int* result;
  bool* timed_out;
  bool* fallback;

  bool await_ready() const noexcept { return false; }
  std::coroutine_handle<> await_suspend(std::coroutine_handle<> h) {
    // Deadline is enforced on the paired readiness wait after EAGAIN.
    if (!EventLoop::current()->submit_uring_read(fd, buffer, capacity,
                                                 std::nullopt, h, result,
                                                 timed_out)) {
      *fallback = true;
      return h;
    }
    return std::noop_coroutine();
  }
  void await_resume() const noexcept {}
};

/** @brief Suspends a coroutine on one batched io_uring writev SQE. */
struct UringWritevAwaitable {
  int fd;
  const struct iovec* iov;
  int count;
  int* result;
  bool* fallback;

  bool await_ready() const noexcept { return false; }
  std::coroutine_handle<> await_suspend(std::coroutine_handle<> h) {
    if (!EventLoop::current()->submit_uring_writev(fd, iov, count, h, result)) {
      *fallback = true;
      return h;
    }
    return std::noop_coroutine();
  }
  void await_resume() const noexcept {}
};

}  // namespace
#endif

void set_nonblocking(int fd) {
  // FIONBIO updates only non-blocking state in one call, preserving other
  // status flags. Fall back to the two-call fcntl path where unsupported.
  int one = 1;
  if (::ioctl(fd, FIONBIO, &one) == 0) {
    return;
  }
  const int flags = ::fcntl(fd, F_GETFL, 0);
  if (flags >= 0) {
    ::fcntl(fd, F_SETFL, flags | O_NONBLOCK);
  }
}

Task<Expected<ssize_t>> read_once(int fd, char* buffer, std::size_t capacity,
                                  std::optional<TimePoint> deadline) {
#if defined(__linux__)
  if (auto* loop = EventLoop::current(); loop != nullptr && loop->has_uring()) {
    for (;;) {
      int result = 0;
      bool timed_out = false;
      bool fallback = false;
      co_await UringReadAwaitable{fd, buffer, capacity, deadline, &result,
                                  &timed_out, &fallback};
      if (fallback) break;
      if (timed_out) co_return Expected<ssize_t>::fail(IoError{0, true});
      if (result >= 0) co_return Expected<ssize_t>::ok(result);
      if (result == -EINTR) continue;
      if (result == -EAGAIN || result == -EWOULDBLOCK) {
        const bool timed_out = co_await ReadyAwaitable{fd, POLLIN, deadline};
        if (timed_out) co_return Expected<ssize_t>::fail(IoError{0, true});
        continue;
      }
      co_return Expected<ssize_t>::fail(IoError{-result, false});
    }
  }
#endif
  for (;;) {
    // Try first: data is usually already buffered, avoiding a poll cycle.
    const ssize_t n = ::read(fd, buffer, capacity);
    if (n >= 0) {
      co_return Expected<ssize_t>::ok(n);
    }
    const int err = errno;
    if (err == EINTR) {
      continue;
    }
    if (err == EAGAIN || err == EWOULDBLOCK) {
      const bool timed_out = co_await ReadyAwaitable{fd, POLLIN, deadline};
      if (timed_out) {
        co_return Expected<ssize_t>::fail(IoError{0, true});
      }
      continue;
    }
    co_return Expected<ssize_t>::fail(IoError{err, false});
  }
}

Task<Expected<bool>> write_all(int fd, const char* buffer, std::size_t length,
                               std::optional<TimePoint> deadline) {
  std::size_t sent = 0;
#if defined(__linux__)
  if (auto* loop = EventLoop::current();
      loop != nullptr && loop->has_uring() && !deadline.has_value()) {
    while (sent < length) {
      struct iovec iov{const_cast<char*>(buffer + sent), length - sent};
      int result = 0;
      bool fallback = false;
      co_await UringWritevAwaitable{fd, &iov, 1, &result, &fallback};
      if (fallback) break;
      if (result > 0) {
        sent += static_cast<std::size_t>(result);
        continue;
      }
      if (result == 0) co_return Expected<bool>::fail(IoError{EIO, false});
      if (result == -EINTR) continue;
      if (result == -EAGAIN || result == -EWOULDBLOCK) {
        const bool timed_out = co_await ReadyAwaitable{fd, POLLOUT, deadline};
        if (timed_out) co_return Expected<bool>::fail(IoError{0, true});
        continue;
      }
      co_return Expected<bool>::fail(IoError{-result, false});
    }
    if (sent == length) co_return Expected<bool>::ok(true);
  }
#endif
  while (sent < length) {
    const ssize_t n = ::write(fd, buffer + sent, length - sent);
    if (n > 0) {
      sent += static_cast<std::size_t>(n);
      continue;
    }
    if (n == 0) {
      co_return Expected<bool>::fail(IoError{EIO, false});
    }
    const int err = errno;
    if (err == EINTR) {
      continue;
    }
    if (err == EAGAIN || err == EWOULDBLOCK) {
      const bool timed_out = co_await ReadyAwaitable{fd, POLLOUT, deadline};
      if (timed_out) {
        co_return Expected<bool>::fail(IoError{0, true});
      }
      continue;
    }
    co_return Expected<bool>::fail(IoError{err, false});
  }
  co_return Expected<bool>::ok(true);
}

Task<void> sleep(std::chrono::steady_clock::duration duration) {
  co_await SleepAwaitable{duration};
  co_return;
}

}  // namespace ronfire::runtime
