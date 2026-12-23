/** @file uring.h @brief Linux io_uring submission and completion queue. */

#pragma once

#if defined(__linux__)

#include <sys/uio.h>
#include <time.h>

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <unordered_map>
#include <vector>

struct io_uring_sqe;
struct io_uring_cqe;

namespace ronfire::runtime {

/**
 * @brief Batched kernel I/O queue backed by raw io_uring syscalls.
 *
 * Readiness, timers, reads, and vectored writes are submitted as SQEs and
 * reaped in batches by a single io_uring_enter() syscall per event-loop cycle.
 * Returns null on kernels without io_uring so the loop can fall back to poll.
 */
class UringQueue {
 public:
  /// Number of ring entries (power of two).
  static constexpr std::size_t kEntries = 512;
  /// A completion result: user data identifying the waiter and syscall result.
  using Completion = std::function<void(std::uint64_t, int)>;

  /** @return A configured ring, or null when io_uring is unavailable. */
  static std::unique_ptr<UringQueue> create();
  ~UringQueue();
  UringQueue(const UringQueue&) = delete;
  UringQueue& operator=(const UringQueue&) = delete;

  bool submit_read(int fd, char* buffer, std::size_t length,
                   std::uint64_t user_data);
  bool submit_writev(int fd, const struct iovec* iov, int count,
                     std::uint64_t user_data);
  bool submit_poll(int fd, short events, std::uint64_t user_data);
  bool submit_timeout(std::chrono::steady_clock::time_point deadline,
                      std::uint64_t user_data);
  /// @brief Cancels a previously submitted io_uring timeout by user_data.
  bool submit_timeout_remove(std::uint64_t target_id, std::uint64_t user_data);
  /// @brief Removes a level-triggered io_uring poll request by user_data.
  bool submit_poll_remove(std::uint64_t target_id, std::uint64_t user_data);

  /**
   * @brief Submits queued SQEs and reaps completions.
   * @param min_complete Minimum CQEs to wait for, or zero for non-blocking.
   * @param on_complete Invoked for each reaped completion.
   * @return Number of completions reaped.
   */
  int wait(int min_complete, const Completion& on_complete);

 private:
  UringQueue() = default;
  bool init();
  ::io_uring_sqe* next_sqe();
  void commit_sqe();

  int fd_ = -1;
  void* sq_ring_ = nullptr;
  void* cq_ring_ = nullptr;
  ::io_uring_sqe* sqes_ = nullptr;
  ::io_uring_cqe* cqes_ = nullptr;
  std::uint32_t* sq_array_ = nullptr;
  std::uint32_t sq_mask_ = 0;
  std::uint32_t cq_mask_ = 0;
  std::size_t sq_ring_size_ = 0;
  std::size_t cq_ring_size_ = 0;
  /// Offsets of SQ and CQ head/tail fields within their mapped rings.
  std::size_t sq_head_off_ = 0;
  std::size_t sq_tail_off_ = 0;
  std::size_t cq_head_off_ = 0;
  std::size_t cq_tail_off_ = 0;
  std::uint32_t pending_submissions_ = 0;
  /// Stable per-id timeout specs until io_uring_enter submits them.
  std::unordered_map<std::uint64_t, std::unique_ptr<struct timespec>> timeouts_;
};

}  // namespace ronfire::runtime

#endif  // defined(__linux__)
