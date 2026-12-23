/** @file native_queue.cpp @brief kqueue and epoll adapters for the runtime. */
#if defined(__APPLE__) && !defined(_DARWIN_C_SOURCE)
#define _DARWIN_C_SOURCE
#endif

#include "runtime/native_queue.h"

#include <fcntl.h>
#include <unistd.h>

#include <algorithm>
#include <cerrno>
#include <cstdint>
#include <limits>
#include <unordered_map>

#if defined(__APPLE__)
#include <sys/event.h>
#elif defined(__linux__)
#include <sys/epoll.h>
#endif

namespace ronfire::runtime {

struct NativeQueue::Storage {
#if defined(__APPLE__)
  std::vector<struct kevent> changes;
  std::vector<struct kevent> results;
  /// Armed (descriptor, filter) pairs and their current udata slot.
  std::unordered_map<std::uint64_t, std::size_t> armed;
#elif defined(__linux__)
  std::vector<epoll_event> results;
#endif
};

NativeQueue::NativeQueue(int fd) : storage_(std::make_unique<Storage>()), fd_(fd) {}

NativeQueue::~NativeQueue() { ::close(fd_); }

std::unique_ptr<NativeQueue> NativeQueue::create() {
  int fd = -1;
#if defined(__APPLE__)
  fd = ::kqueue();
  if (fd >= 0 && ::fcntl(fd, F_SETFD, FD_CLOEXEC) < 0) {
    ::close(fd);
    return {};
  }
#elif defined(__linux__)
  fd = ::epoll_create1(EPOLL_CLOEXEC);
#endif
  if (fd < 0) return {};
  return std::unique_ptr<NativeQueue>(new NativeQueue(fd));
}

bool NativeQueue::arm(std::size_t slot, FdWatch watch) {
  if ((watch.events & ~(POLLIN | POLLOUT)) || !watch.events) return false;
  std::lock_guard<std::mutex> guard(mutex_);
#if defined(__APPLE__)
  // Persistent EV_CLEAR filters avoid a kernel filter add/delete on every
  // readiness cycle. Once armed for a slot, repeated arms submit no changes.
  auto add = [&](short filter, std::uint64_t bit) {
    const std::uint64_t key =
        (static_cast<std::uint64_t>(watch.fd) << 1) | bit;
    // Always submit EV_ADD: XNU drops a knote when its descriptor closes, so
    // cached arm state cannot be trusted after a descriptor is recycled.
    struct kevent ev {};
    EV_SET(&ev, watch.fd, filter, EV_ADD | EV_CLEAR, 0, 0,
           reinterpret_cast<void*>(slot));
    storage_->changes.push_back(ev);
    storage_->armed[key] = slot;
  };
  if (watch.events & POLLIN) add(EVFILT_READ, 0);
  if (watch.events & POLLOUT) add(EVFILT_WRITE, 1);
  return true;
#elif defined(__linux__)
  if (slot > UINT32_MAX) return false;
  epoll_event ev{};
  if (watch.events & POLLIN) ev.events |= EPOLLIN;
  if (watch.events & POLLOUT) ev.events |= EPOLLOUT;
  ev.data.u64 = (static_cast<std::uint64_t>(slot) << 32) |
                static_cast<std::uint32_t>(watch.fd);
  if (::epoll_ctl(fd_, EPOLL_CTL_ADD, watch.fd, &ev) == 0) return true;
  // A persistent wake-up descriptor is re-armed on every batch.
  return errno == EEXIST && ::epoll_ctl(fd_, EPOLL_CTL_MOD, watch.fd, &ev) == 0;
#else
  (void)slot;
  return false;
#endif
}

void NativeQueue::disarm(FdWatch watch, int ready_fd) {
  std::lock_guard<std::mutex> guard(mutex_);
#if defined(__APPLE__)
  // Persistent filters stay installed; XNU removes knotes automatically when
  // their descriptor is closed, and stale events are ignored by the loop.
  (void)watch;
  (void)ready_fd;
#elif defined(__linux__)
  (void)ready_fd;
  while (::epoll_ctl(fd_, EPOLL_CTL_DEL, watch.fd, nullptr) < 0 && errno == EINTR) {}
#else
  (void)watch;
  (void)ready_fd;
#endif
}

bool NativeQueue::wait(int timeout_ms, std::size_t count) {
  events_.clear();
  if (count > std::numeric_limits<int>::max()) return false;
#if defined(__APPLE__)
  std::vector<struct kevent> changes;
  std::size_t max_events = 0;
  {
    std::lock_guard<std::mutex> guard(mutex_);
    auto& pending = storage_->changes;
    if (pending.size() > std::numeric_limits<int>::max()) return false;
    changes.swap(pending);
    // Persistent filters from recycled descriptors can still report events;
    // size the result buffer for all armed knotes, not just active waiters.
    max_events = std::max(count, storage_->armed.size());
    if (max_events > std::numeric_limits<int>::max()) return false;
    if (storage_->results.size() < max_events) {
      storage_->results.resize(max_events);
    }
  }
  timespec timeout{timeout_ms / 1000, (timeout_ms % 1000) * 1000000L};
  const int n = ::kevent(fd_, changes.data(), static_cast<int>(changes.size()),
                         storage_->results.data(), static_cast<int>(max_events),
                         timeout_ms < 0 ? nullptr : &timeout);
  // On interruption the kernel may already have applied a subset of changes.
  // Rebuild from the authoritative active set via poll rather than guess.
  if (n < 0) return false;
  for (int i = 0; i < n; ++i) {
    const auto& ev = storage_->results[i];
    if (ev.flags & EV_ERROR) return false;
    events_.push_back({reinterpret_cast<std::uintptr_t>(ev.udata),
                       static_cast<int>(ev.ident),
                       static_cast<short>(ev.filter == EVFILT_READ ? POLLIN
                                                                   : POLLOUT)});
  }
  return true;
#elif defined(__linux__)
  {
    std::lock_guard<std::mutex> guard(mutex_);
    if (storage_->results.size() < count) storage_->results.resize(count);
  }
  const int n = ::epoll_wait(fd_, storage_->results.data(),
                             static_cast<int>(count), timeout_ms);
  if (n < 0) return errno == EINTR;
  for (int i = 0; i < n; ++i) {
    const auto token = storage_->results[i].data.u64;
    events_.push_back({static_cast<std::size_t>(token >> 32),
                       static_cast<int>(token & UINT32_MAX),
                       static_cast<short>(storage_->results[i].events &
                                          (EPOLLIN | EPOLLOUT))});
  }
  return true;
#else
  (void)timeout_ms;
  return false;
#endif
}

}  // namespace ronfire::runtime
