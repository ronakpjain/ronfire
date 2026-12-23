/** @file native_queue.cpp @brief kqueue and epoll adapters for the runtime. */
#if defined(__APPLE__) && !defined(_DARWIN_C_SOURCE)
#define _DARWIN_C_SOURCE
#endif

#include "runtime/native_queue.h"

#include <fcntl.h>
#include <unistd.h>

#include <cerrno>
#include <cstdint>
#include <limits>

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
#if defined(__APPLE__)
  // Batch the changes with the next wait. Slots are stable until all events
  // in that batch have been classified; no coroutine addresses escape.
  auto add = [&](short filter) {
    struct kevent ev {};
    EV_SET(&ev, watch.fd, filter, EV_ADD | EV_ONESHOT, 0, 0,
           reinterpret_cast<void*>(slot));
    storage_->changes.push_back(ev);
  };
  if (watch.events & POLLIN) add(EVFILT_READ);
  if (watch.events & POLLOUT) add(EVFILT_WRITE);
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
#if defined(__APPLE__)
  // A fired one-shot is already gone. Drop sibling watches and timers'
  // registrations before the coroutine can close or reuse any descriptor.
  if (watch.fd == ready_fd && watch.events != (POLLIN | POLLOUT)) return;
  auto drop = [&](short filter) {
    struct kevent ev {};
    EV_SET(&ev, watch.fd, filter, EV_DELETE, 0, 0, nullptr);
    while (::kevent(fd_, &ev, 1, nullptr, 0, nullptr) < 0 && errno == EINTR) {}
  };
  if (watch.events & POLLIN) drop(EVFILT_READ);
  if (watch.events & POLLOUT) drop(EVFILT_WRITE);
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
  auto& changes = storage_->changes;
  auto& results = storage_->results;
  if (changes.size() > std::numeric_limits<int>::max()) return false;
  if (results.size() < count) results.resize(count);
  timespec timeout{timeout_ms / 1000, (timeout_ms % 1000) * 1000000L};
  const int n = ::kevent(fd_, changes.data(), static_cast<int>(changes.size()),
                         results.data(), static_cast<int>(count),
                         timeout_ms < 0 ? nullptr : &timeout);
  changes.clear();
  // On interruption the kernel may already have applied a subset of changes.
  // Rebuild from the authoritative active set via poll rather than guess.
  if (n < 0) return false;
  for (int i = 0; i < n; ++i) {
    const auto& ev = results[i];
    if (ev.flags & EV_ERROR) return false;
    events_.push_back({reinterpret_cast<std::uintptr_t>(ev.udata),
                       static_cast<int>(ev.ident)});
  }
  return true;
#elif defined(__linux__)
  auto& results = storage_->results;
  if (results.size() < count) results.resize(count);
  const int n = ::epoll_wait(fd_, results.data(), static_cast<int>(count), timeout_ms);
  if (n < 0) return errno == EINTR;
  for (int i = 0; i < n; ++i) {
    const auto token = results[i].data.u64;
    events_.push_back({static_cast<std::size_t>(token >> 32),
                       static_cast<int>(token & UINT32_MAX)});
  }
  return true;
#else
  (void)timeout_ms;
  return false;
#endif
}

}  // namespace ronfire::runtime
