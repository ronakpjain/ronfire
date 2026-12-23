/** @file native_queue.h @brief Persistent readiness registrations for large wait sets. */
#pragma once

#include <cstddef>
#include <memory>
#include <mutex>
#include <span>
#include <vector>

#include "runtime/loop.h"

namespace ronfire::runtime {

/// Internal to the loop. Unsupported watches and registration errors fall
/// back to poll for the whole batch, including already registered sockets.
class NativeQueue {
 public:
  /// One notification returned by the kernel.
  struct Event {
    /// Registration index.
    std::size_t slot;
    /// Ready descriptor.
    int fd;
    /// Poll event flag that fired (POLLIN or POLLOUT).
    short events;
  };

  /// @return A kernel queue or null when unavailable.
  static std::unique_ptr<NativeQueue> create();
  /// Close the kernel queue.
  ~NativeQueue();
  NativeQueue(const NativeQueue&) = delete;
  NativeQueue& operator=(const NativeQueue&) = delete;

  /// @param slot Loop registration index.
  /// @param watch Descriptor and requested events.
  /// @return Whether the registration was accepted for submission.
  bool arm(std::size_t slot, FdWatch watch);
  /// @param watch Registration to remove.
  /// @param ready_fd Descriptor that fired, or -1 on timeout.
  void disarm(FdWatch watch, int ready_fd);
  /// @param timeout_ms Maximum wait, negative for indefinite.
  /// @param count Maximum notifications in this batch.
  /// @return False if the loop must fall back to poll.
  bool wait(int timeout_ms, std::size_t count);
  /// @return Notifications valid until the next wait.
  std::span<const Event> events() const { return events_; }

 private:
  /// @param fd Owned kernel queue descriptor.
  explicit NativeQueue(int fd);
  struct Storage;
  /// Guards changes and kernel queue modifications across workers.
  std::mutex mutex_;
  /// Reusable platform event buffers.
  std::unique_ptr<Storage> storage_;
  /// Notifications from the latest wait.
  std::vector<Event> events_;
  /// Owned kernel queue descriptor.
  int fd_;
};

}  // namespace ronfire::runtime
