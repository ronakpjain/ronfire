/** @file pool.h @brief Fixed-size pool of event-loop worker threads. */

#pragma once

#include <atomic>
#include <cstddef>
#include <memory>
#include <thread>
#include <vector>

#include "runtime/loop.h"
#include "runtime/task.h"

namespace ronfire::runtime {

/**
 * @brief Owns one thread and EventLoop per worker and distributes tasks to them.
 *
 * Each worker runs its own cooperative readiness loop on a dedicated thread.
 * Tasks submitted through @ref spawn are handed to the next worker in
 * round-robin order and resumed on that worker's thread. A single connection
 * submitted to the pool stays on one worker for its whole lifetime, so its
 * coroutines observe a single EventLoop::current().
 */
class EventLoopPool {
 public:
  /**
   * @brief Starts @p threads worker threads immediately.
   * @param threads Desired worker count; zero or fewer starts one worker.
   */
  explicit EventLoopPool(std::size_t threads, bool enable_uring = false);
  ~EventLoopPool();
  EventLoopPool(const EventLoopPool&) = delete;
  EventLoopPool& operator=(const EventLoopPool&) = delete;

  /** @return Number of worker loops in this pool. */
  std::size_t size() const noexcept { return workers_.size(); }

  /** @return The next worker in round-robin order. */
  EventLoop& next() noexcept;

  /**
   * @brief Submits a detached task to the next worker from any thread.
   * @param task Valid, unstarted coroutine to run on a worker thread.
   */
  void spawn(Task<void> task);

  /** @brief Stops every worker and joins its thread. Safe to call repeatedly. */
  void shutdown();

 private:
  /** @brief One worker's loop and its owning thread. */
  struct Worker {
    std::unique_ptr<EventLoop> loop; ///< Loop owned by this worker.
    std::thread thread;             ///< Thread running the loop.
  };

  std::vector<std::unique_ptr<Worker>> workers_; ///< Stable worker addresses.
  std::atomic<std::size_t> cursor_{0};           ///< Round-robin position.
  std::atomic<bool> stopped_{false};             ///< Guards shutdown().
};

}  // namespace ronfire::runtime
