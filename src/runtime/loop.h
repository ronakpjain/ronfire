/** @file loop.h @brief Readiness and deadline dispatch for one thread. */

#pragma once

#include <poll.h>
#include <sys/uio.h>

#include <atomic>
#include <chrono>
#include <memory>
#include <coroutine>
#include <memory>
#include <mutex>
#include <optional>
#include <type_traits>
#include <unordered_map>
#include <utility>
#include <vector>

#include "runtime/task.h"
#if defined(__linux__)
#include "runtime/uring.h"
#endif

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
 * active readiness waiter on that loop. The loop owns detached tasks until
 * they finish or until it is destroyed; wait registrations do not own their
 * descriptors. Other threads may hand tasks to the loop through
 * @ref schedule, which wakes the loop via an internal non-blocking pipe.
 */
class EventLoop {
 public:
  /**
   * @param enable_uring Opt in to the experimental Linux io_uring backend.
   */
  explicit EventLoop(bool enable_uring = false);
  ~EventLoop();
  EventLoop(const EventLoop&) = delete;
  EventLoop& operator=(const EventLoop&) = delete;

  /**
   * @brief Takes ownership of a detached task and resumes it immediately.
   * @param task Valid, unstarted coroutine to run. Failure is logged when the
   *             loop reaps the task rather than propagated to the caller.
   * @pre Called on this loop's thread.
   */
  void spawn(Task<void> task);

  /**
   * @brief Queues a detached task from any thread and wakes this loop.
   * @param task Valid, unstarted coroutine to run on this loop's thread.
   * @note The task runs after @ref run installs the wake pipe; tasks queued
   *       before that are dispatched when @ref run starts.
   */
  void schedule(Task<void> task);

  /**
   * @brief Runs this loop until @ref request_stop is called.
   * @pre No event loop is active on this thread; installs this loop as current
   *      for the duration of the call.
   */
  void run();

  /** @brief Asks @ref run to exit, waking the loop if it is waiting. */
  void request_stop();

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

  /// @param fd Watched descriptor or -1 for timers.
  /// @param events Requested poll flags.
  /// @param handle Suspended coroutine.
  /// @param deadline Optional wake time.
  /// @param state Result stored in the coroutine frame.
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

  /** @return Whether this loop uses an io_uring backend (Linux only). */
  bool has_uring() const noexcept {
#if defined(__linux__)
    return uring_ != nullptr;
#else
    return false;
#endif
  }

#if defined(__linux__)
  /**
   * @brief Submits an io_uring read on behalf of a suspended coroutine.
   * @param result Receives the CQE result (byte count or negative errno).
   * @param timed_out Set when the deadline expires before the CQE arrives.
   * @return False when the ring is full, so the caller can retry.
   */
  bool submit_uring_read(int fd, char* buffer, std::size_t length,
                         std::optional<TimePoint> deadline,
                         std::coroutine_handle<> handle, int* result,
                         bool* timed_out);
  /// @brief Submits an io_uring vectored write on behalf of a coroutine.
  bool submit_uring_writev(int fd, const struct iovec* iov, int count,
                           std::coroutine_handle<> handle, int* result);
#endif

  /** @return The current thread's event loop, or @c nullptr if none is installed. */
  static EventLoop* current() noexcept;

  /**
   * @brief Sets the loop used by awaitables on the calling thread.
   * @param loop Borrowed loop pointer, or @c nullptr to clear it.
   */
  static void set_current(EventLoop* loop) noexcept;

 private:
  /// Absent slot or heap position.
  static constexpr std::size_t kNone = static_cast<std::size_t>(-1);
  /// Reserved registration index for the internal wake-up pipe.
  static constexpr std::size_t kWakeSlot = kNone - 1;

  /** @brief One suspended coroutine and its alternative wake-up conditions. */
  struct Waiter {
    FdWatch first; ///< Single socket registrations require no vector allocation.
    /// Watches after the first descriptor.
    std::vector<FdWatch> additional;
    std::size_t position = kNone; ///< Index in active_, or next free slot.
    std::size_t timer = kNone; ///< Index in the deadline heap.
    std::coroutine_handle<> handle{}; ///< Borrowed continuation resumed at most once.
    std::optional<TimePoint> deadline{}; ///< Optional monotonic timeout.
    /// Borrowed wake result.
    WaiterState* state = nullptr;
    std::shared_ptr<WaiterState> owner; ///< Only for shared result registrations.
    /// Already selected in this dispatch batch.
    bool ready = false;

    /// @tparam F Callback type.
    /// @param visit Called for each valid descriptor watch.
    template <typename F>
    void each_watch(F visit) const {
      if (first.fd >= 0) visit(first);
      for (auto watch : additional) {
        if (watch.fd >= 0) visit(watch);
      }
    }

    /** @return Whether this waiter watches @p fd for @p events. */
    bool has_watch(int fd, short events) const {
      bool found = false;
      each_watch([&](FdWatch watch) {
        if (watch.fd == fd && (watch.events & events)) found = true;
      });
      return found;
    }
  };

  /// @param handle Suspended coroutine.
  /// @param deadline Optional wake time.
  /// @param state Result stored in the coroutine frame.
  /// @return Initialized registration slot.
  Waiter& acquire(std::coroutine_handle<> handle, std::optional<TimePoint> deadline,
                  WaiterState& state);
  /// @param index Heap hole to fill.
  /// @param slot Registration to insert.
  void place_timer(std::size_t index, std::size_t slot);
  /// @param index Heap position to retire, or kNone.
  void remove_timer(std::size_t index);
  /// @param slot Registration to wake.
  /// @param fd Descriptor reporting readiness.
  void mark_ready(std::size_t slot, int fd);
  /// @param slot Registration to detach before resuming.
  void settle(std::size_t slot);
  /// @param timeout_ms Maximum wait in milliseconds, or -1.
  void poll_once(int timeout_ms);
  /// @param timeout_ms Maximum wait in milliseconds, or -1.
  /// @return Whether the native queue handled the batch.
  bool wait_native(int timeout_ms);
#if defined(__linux__)
  /** @brief Expires poll-path deadlines and queues their continuations. */
  void expire_timers();
  /** @brief Drives one io_uring batch when the uring backend is active. */
  void wait_uring(int timeout_ms);
  /** @brief Dispatches one io_uring completion to its suspended coroutine. */
  void on_uring_complete(std::uint64_t id, int res);
  /// @brief Registers a logical wait (descriptors and optional deadline) in uring.
  bool submit_uring_wait(const std::vector<FdWatch>& watches,
                         std::optional<TimePoint> deadline,
                         std::coroutine_handle<> handle, WaiterState* state,
                         std::shared_ptr<WaiterState> owner);
  /** @brief Registers a deadline for an in-flight uring read operation. */
  void add_uring_deadline(std::uint64_t id, TimePoint deadline,
                          std::coroutine_handle<> handle, int* result,
                          bool* timed_out);
#endif

  /** @brief Destroys finished detached frames. */
  void sweep_finished();
  /** @brief Drains the wake pipe and resumes tasks submitted from other threads. */
  void drain_wake();

  std::vector<Waiter> waiters_; ///< Reusable slots; indices survive vector growth.
  /// Head of the free slot list.
  std::size_t free_ = kNone;
  /// Live registration indices.
  std::vector<std::size_t> active_;
  /// Min-heap of registrations by deadline.
  std::vector<std::size_t> timers_;
  /// Spawned tasks keyed by frame address.
  std::unordered_map<void*, Task<void>> detached_;
  std::vector<std::coroutine_handle<>> finished_; ///< Completed frames awaiting reclamation.
  /// Reusable poll descriptor array.
  std::vector<struct pollfd> pollfds_;
  /// Slot owning each poll descriptor.
  std::vector<std::size_t> poll_slots_;
  /// Slots selected by readiness.
  std::vector<std::size_t> ready_;
  /// Coroutines awaiting batch dispatch.
  std::vector<std::coroutine_handle<>> settled_;
  /// Persistent kernel readiness queue.
  std::unique_ptr<NativeQueue> native_;
  std::size_t registered_ = 0; ///< Prefix of active_ installed in the kernel.
  /// Queue creation failed on this platform.
  bool native_unavailable_ = false;
  int wake_read_ = -1;  ///< Read end of the cross-thread wake-up pipe.
  int wake_write_ = -1; ///< Write end of the cross-thread wake-up pipe.
  /// Tasks submitted from other threads, guarded by pending_mutex_.
  std::vector<Task<void>> pending_;
  std::mutex pending_mutex_; ///< Guards pending_ and wake-pipe production.
  std::atomic<bool> stopping_{false}; ///< Set by request_stop().
  bool wake_enabled_ = false; ///< Whether the wake pipe is watched by this loop.
  bool wake_armed_ = false;   ///< Wake descriptor is installed in native_.
  bool wake_signaled_ = false; ///< Wake pipe was ready in the latest wait batch.
#if defined(__linux__)
  /** @brief One suspended io_uring operation and its completion target. */
  struct UringOp {
    std::coroutine_handle<> handle{};
    int* result = nullptr;     ///< Receives the read/write CQE result.
    bool* timed_out = nullptr; ///< Set when the deadline expires first.
    WaiterState* state = nullptr; ///< Poll readiness result, if any.
    std::shared_ptr<WaiterState> owner;
    int fd = -1;                  ///< Descriptor for poll completions.
    TimePoint deadline{};      ///< Deadline for read operations.
    bool has_deadline = false;
    bool settled = false;
    bool is_timeout = false; ///< Came from an IORING_OP_TIMEOUT SQE.
    std::vector<std::uint64_t> siblings; ///< Paired SQEs for one logical wait.
    std::shared_ptr<std::atomic<bool>> done; ///< First completion wins.
  };
  std::unique_ptr<UringQueue> uring_; ///< Linux io_uring backend, if available.
  std::unordered_map<std::uint64_t, UringOp> uring_ops_; ///< Live operations.
  std::uint64_t next_uring_id_ = 1; ///< Monotonic io_uring user_data.
  /// Active uring read user_data ids carrying deadlines.
  std::vector<std::uint64_t> uring_timers_;
  std::uint64_t wake_timeout_id_ = 0; ///< Single in-flight loop wake timeout.
#endif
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
