/** @file io.h @brief Non-blocking descriptor I/O and coroutine timers. */

#pragma once

#include <poll.h>

#include <chrono>
#include <cstddef>
#include <coroutine>
#include <memory>
#include <optional>
#include <utility>

#include "runtime/loop.h"
#include "runtime/task.h"

namespace ronfire::runtime {

/** @brief Failure reported by an I/O operation or a readiness wait. */
struct IoError {
  int err = 0;             ///< POSIX error number for a system call failure.
  bool timed_out = false;  ///< True if the operation returned a timeout instead.
};

/**
 * @brief Result holding a success value or an error.
 * @tparam T Success value type.
 * @tparam E Error type, defaulting to a POSIX I/O error.
 */
template <typename T, typename E = IoError>
class Expected {
 public:
  /**
   * @brief Builds a successful result.
   * @param value Value to store.
   * @return A result containing the value.
   */
  static Expected ok(T value) {
    Expected result;
    result.value_ = std::move(value);
    return result;
  }

  /**
   * @brief Builds a failed result.
   * @param error Error to store.
   * @return A result for which has_value() is false.
   */
  static Expected fail(E error) {
    Expected result;
    result.error_ = std::move(error);
    return result;
  }

  /** @return Whether the result holds a success value. */
  bool has_value() const noexcept { return value_.has_value(); }

  /**
   * @return A read-only reference to the success value.
   * @throws std::bad_optional_access If the result is a failure.
   */
  const T& value() const& { return value_.value(); }
  /**
   * @return A writable reference to the success value.
   * @throws std::bad_optional_access If the result is a failure.
   */
  T& value() & { return value_.value(); }
  /**
   * @return An rvalue reference to the stored value, valid while the result lives.
   * @throws std::bad_optional_access If the result is a failure.
   */
  T&& value() && { return std::move(value_).value(); }

  /** @return A copy of the error, or the default-initialized error on success. */
  E error() const { return error_; }

 private:
  std::optional<T> value_{}; ///< Present on success.
  E error_{}; ///< Diagnostic on failure.
};

/**
 * @brief Waits for descriptor readiness, a poll error or hangup, or a deadline.
 *
 * Await this on a thread running an EventLoop. Readiness is advisory; the
 * caller still needs to retry the system call and handle its result.
 */
struct ReadyAwaitable {
  int fd;     ///< File descriptor to watch.
  short events; ///< poll() events to wait for.
  std::optional<TimePoint> deadline; ///< Absolute deadline, if any.
  std::shared_ptr<WaiterState> state = std::make_shared<WaiterState>(); ///< Wait result.

  /** @return False; readiness is checked by the event loop after suspension. */
  bool await_ready() const noexcept { return false; }

  /**
   * @brief Registers the descriptor wait with the current loop.
   * @param h Coroutine to resume when the wait settles.
   */
  void await_suspend(std::coroutine_handle<> h) {
    EventLoop::current()->add_waiter(fd, events, h, deadline, state);
  }

  /** @return True if the wait expired before the loop reported a descriptor event. */
  bool await_resume() const { return state->timed_out; }
};

/** @brief Schedules a timer on the current EventLoop without watching a descriptor. */
struct SleepAwaitable {
  std::chrono::steady_clock::duration duration; ///< Delay to wait.
  std::shared_ptr<WaiterState> state = std::make_shared<WaiterState>(); ///< Timer result.

  /** @return False; the event loop handles even an already-due timer. */
  bool await_ready() const noexcept { return false; }

  /**
   * @brief Registers a timer starting at the time of suspension.
   * @param h Coroutine to resume when the timer fires.
   */
  void await_suspend(std::coroutine_handle<> h) {
    EventLoop::current()->add_waiter(-1, 0, h, Clock::now() + duration, state);
  }

  /** @return True when the timer expires. */
  bool await_resume() const { return state->timed_out; }
};

/**
 * @brief Attempts to add @c O_NONBLOCK without changing other status flags.
 * @param fd Open descriptor to update.
 * @note Errors from @c fcntl are ignored.
 */
void set_nonblocking(int fd);

/**
 * @brief Reads from a non-blocking descriptor, waiting only when it would block.
 * @param fd Open non-blocking descriptor.
 * @param buffer Destination that must remain valid until the task completes.
 * @param capacity Maximum bytes to read.
 * @param deadline Absolute readiness deadline, or @c nullopt to wait indefinitely.
 * @return A task yielding the byte count (possibly short; zero on EOF for
 *         a nonzero capacity) or an I/O error or timeout.
 */
Task<Expected<ssize_t>> read_once(int fd, char* buffer, std::size_t capacity,
                                  std::optional<TimePoint> deadline);

/**
 * @brief Retries short writes until all bytes are written or an error occurs.
 * @param fd Open non-blocking descriptor.
 * @param buffer Source bytes that must remain valid until the task completes.
 * @param length Number of bytes to write.
 * @param deadline Absolute readiness deadline, or @c nullopt to wait indefinitely.
 * @return A task yielding @c true on success or an I/O error or timeout. A
 *         failed write may already have sent some bytes.
 */
Task<Expected<bool>> write_all(int fd, const char* buffer, std::size_t length,
                               std::optional<TimePoint> deadline);

/**
 * @brief Suspends the caller without blocking the event-loop thread.
 * @param duration Delay measured by the steady clock from when the task runs.
 * @return A task that completes when the timer expires.
 */
Task<void> sleep(std::chrono::steady_clock::duration duration);

}  // namespace ronfire::runtime
