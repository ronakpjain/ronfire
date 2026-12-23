/** @file loop.h @brief Single-threaded readiness and deadline dispatch. */

#pragma once

#include <poll.h>

#include <chrono>
#include <coroutine>
#include <memory>
#include <optional>
#include <type_traits>
#include <unordered_map>
#include <utility>
#include <vector>

#include "runtime/task.h"

namespace ronfire::runtime {

class NativeQueue;

/** @brief Monotonic clock for I/O deadlines and timers. */
using Clock = std::chrono::steady_clock;
/** @brief Absolute deadline on the event loop's monotonic clock. */
using TimePoint = Clock::time_point;

/** @brief Result shared by the event loop and a suspended awaitable. */
struct WaiterState {
  bool timed_out = false; ///< Set before resuming a waiter whose deadline expired.
  int ready_fd = -1;      ///< Descriptor that became ready, if any.
};

/** @brief One descriptor/event pair registered by #ReadyAnyAwaitable. */
struct FdWatch {
  int fd = -1;     ///< Descriptor to watch, or a negative value to skip it.
  short events = 0; ///< Poll events requested for this descriptor.
};

/**
 * @brief Resumes coroutines on descriptor events and timer expiry.
 *
 * The loop and its tasks run on one thread. Each descriptor can have one
 * active readiness waiter. The loop owns detached tasks until they finish
 * or until it is destroyed; wait registrations do not own their descriptors.
 */
class EventLoop {
 public:
  EventLoop();
  ~EventLoop();
  EventLoop(const EventLoop&) = delete;
  EventLoop& operator=(const EventLoop&) = delete;

  /**
   * @brief Takes ownership of a detached task and resumes it immediately.
   * @param task Valid, unstarted coroutine to run. Failure is logged when the
   *             loop reaps the task rather than propagated to the caller.
   */
  void spawn(Task<void> task);

  /**
   * @brief Registers one suspension with the event loop.
   * @param fd Descriptor to watch, or a negative value for a timer only.
   * @param events Poll event mask, ignored for a timer-only wait.
   * @param handle Suspended coroutine to resume; it must remain alive.
   * @param deadline Absolute expiry time, or @c nullopt for a descriptor wait
   *                 with no time limit.
   * @param state Wait result to update before resuming the coroutine.
   */
  void add_waiter(int fd, short events, std::coroutine_handle<> handle,
                  std::optional<TimePoint> deadline,
                  std::shared_ptr<WaiterState> state);

  /// The suspended coroutine owns this result until resumption.
  void add_waiter(int fd, short events, std::coroutine_handle<> handle,
                  std::optional<TimePoint> deadline, WaiterState& state);

  /**
   * @brief Registers one suspension watching several descriptors at once.
   *
   * The set resumes the coroutine once, when any descriptor becomes ready or
   * the deadline expires. Distinct descriptors must not have another active
   * waiter on this loop.
   *
   * @param watches Descriptors and their poll event masks.
   * @param handle Suspended coroutine to resume; it must remain alive.
   * @param deadline Absolute expiry time, or @c nullopt for no time limit.
   * @param state Wait result updated with the ready descriptor before resuming.
   */
  void add_waiter_any(const std::vector<FdWatch>& watches,
                      std::coroutine_handle<> handle,
                      std::optional<TimePoint> deadline,
                      std::shared_ptr<WaiterState> state);

  /**
   * @brief Drives pending waits until the caller's completion flag becomes true.
   * @param done Live flag updated by a coroutine running on this thread.
   * @throws std::runtime_error If no waiters remain before completion.
   * @throws std::system_error If polling fails other than by interruption.
   */
  void run_until(bool* done);

  /** @return The current thread's event loop, or @c nullptr if none is installed. */
  static EventLoop* current() noexcept;

  /**
   * @brief Sets the loop used by awaitables on the calling thread.
   * @param loop Borrowed loop pointer, or @c nullptr to clear it.
   */
  static void set_current(EventLoop* loop) noexcept;

 private:
  static constexpr std::size_t kNone = static_cast<std::size_t>(-1);

  /** @brief One suspended coroutine and its alternative wake-up conditions. */
  struct Waiter {
    FdWatch first; ///< Single socket registrations require no vector allocation.
    std::vector<FdWatch> additional;
    std::size_t position = kNone; ///< Index in active_, or next free slot.
    std::size_t timer = kNone; ///< Index in the deadline heap.
    std::coroutine_handle<> handle{}; ///< Borrowed continuation resumed at most once.
    std::optional<TimePoint> deadline{}; ///< Optional monotonic timeout.
    WaiterState* state = nullptr;
    std::shared_ptr<WaiterState> owner; ///< Only for shared result registrations.
    bool ready = false;

    template <typename F>
    void each_watch(F visit) const {
      if (first.fd >= 0) visit(first);
      for (auto watch : additional) {
        if (watch.fd >= 0) visit(watch);
      }
    }
  };

  Waiter& acquire(std::coroutine_handle<> handle, std::optional<TimePoint> deadline,
                  WaiterState& state);
  void place_timer(std::size_t index, std::size_t slot);
  void remove_timer(std::size_t index);
  void mark_ready(std::size_t slot, int fd);
  void settle(std::size_t slot);
  void poll_once(int timeout_ms);
  bool wait_native(int timeout_ms);

  /** @brief Destroys finished detached frames. */
  void sweep_finished();

  std::vector<Waiter> waiters_; ///< Reusable slots; indices survive vector growth.
  std::size_t free_ = kNone;
  std::vector<std::size_t> active_;
  std::vector<std::size_t> timers_;
  std::unordered_map<void*, Task<void>> detached_;
  std::vector<std::coroutine_handle<>> finished_; ///< Completed frames awaiting reclamation.
  std::vector<struct pollfd> pollfds_;
  std::vector<std::size_t> poll_slots_;
  std::vector<std::size_t> ready_;
  std::vector<std::coroutine_handle<>> settled_;
  std::unique_ptr<NativeQueue> native_;
  std::size_t registered_ = 0; ///< Prefix of active_ installed in the kernel.
  bool native_unavailable_ = false;
};

/**
 * @brief Waits until any watched descriptor is ready or the deadline expires.
 *
 * All descriptors are registered as one logical waiter, so a resume happens at
 * most once even when several become ready in the same poll cycle. The caller
 * must not also have a #ReadyAwaitable registered for one of these descriptors
 * on the same thread. Inspect @c state->ready_fd after resuming to learn
 * which descriptor woke the coroutine; on timeout it is -1.
 */
struct ReadyAnyAwaitable {
  std::vector<FdWatch> watches; ///< Descriptors and requested event masks.
  std::optional<TimePoint> deadline; ///< Absolute deadline, if any.
  std::shared_ptr<WaiterState> state =
      std::make_shared<WaiterState>(); ///< Wait result.

  /** @return False; readiness is checked by the event loop after suspension. */
  bool await_ready() const noexcept { return false; }

  /**
   * @brief Registers the descriptor set with the current loop.
   * @param h Coroutine to resume when the wait settles.
   */
  void await_suspend(std::coroutine_handle<> h) {
    EventLoop::current()->add_waiter_any(watches, h, deadline, state);
  }

  /** @return True if the wait expired before any descriptor became ready. */
  bool await_resume() const { return state->timed_out; }
};

/**
 * @brief Drives an unstarted coroutine to completion on a new event loop.
 *
 * Uses the calling thread and clears its current loop on exit. Detached
 * tasks only run while the main task is active.
 *
 * @tparam T Task result type, or @c void.
 * @param task Main task whose frame is transferred into this call.
 * @return The main task's value, if any.
 * @pre No event loop is active on this thread.
 * @throws std::runtime_error If the loop runs out of waiters before completion.
 * @throws std::system_error If polling fails other than by interruption.
 * @note Exceptions captured by the main task are rethrown.
 */
template <typename T>
T block_on(Task<T> task) {
  EventLoop loop;
  EventLoop::set_current(&loop);
  struct CurrentGuard {
    ~CurrentGuard() { EventLoop::set_current(nullptr); }
  } guard;
  bool main_done = false;
  task.set_on_done([&main_done] { main_done = true; });
  task.handle().resume();
  if (!task.done()) {
    loop.run_until(&main_done);
  }
  if constexpr (std::is_void_v<T>) {
    task.result();
    return;
  } else {
    return task.result();
  }
}

}  // namespace ronfire::runtime
