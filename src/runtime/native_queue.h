/** @file native_queue.h @brief Persistent readiness registrations for large wait sets. */
#pragma once

#include <cstddef>
#include <memory>
#include <span>
#include <vector>

#include "runtime/loop.h"

namespace ronfire::runtime {

/// Internal to the loop. Unsupported watches and registration errors fall
/// back to poll for the whole batch, including already registered sockets.
class NativeQueue {
 public:
  struct Event {
    std::size_t slot;
    int fd;
  };

  static std::unique_ptr<NativeQueue> create();
  ~NativeQueue();
  NativeQueue(const NativeQueue&) = delete;
  NativeQueue& operator=(const NativeQueue&) = delete;

  bool arm(std::size_t slot, FdWatch watch);
  void disarm(FdWatch watch, int ready_fd);
  bool wait(int timeout_ms, std::size_t count);
  std::span<const Event> events() const { return events_; }

 private:
  explicit NativeQueue(int fd);
  struct Storage;
  std::unique_ptr<Storage> storage_;
  std::vector<Event> events_;
  int fd_;
};

}  // namespace ronfire::runtime
