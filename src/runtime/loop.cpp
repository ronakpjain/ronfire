/** @file loop.cpp @brief Polling, deadline dispatch, and detached task cleanup. */

#include "runtime/loop.h"
#include "runtime/native_queue.h"

#include <fcntl.h>
#include <poll.h>
#include <unistd.h>

#include <cerrno>
#include <chrono>
#include <climits>
#include <cstdio>
#include <stdexcept>
#include <system_error>
#include <utility>
#include <vector>

namespace ronfire::runtime {
namespace {

/** @brief Loop used by awaitables on this thread, if one is installed. */
thread_local EventLoop* g_current = nullptr;

// On macOS poll() registers its descriptors through kqueue on every call, so
// even modest wait sets are cheaper on the persistent native queue. Hysteresis
// keeps sets near the crossover from repeatedly rebuilding the queue.
/// Threshold to enable the native queue.
constexpr std::size_t kNativeStart = 8;
/// Lower threshold for returning to poll.
constexpr std::size_t kNativeStop = 4;

/// @param deadline Next timer expiration.
/// @param now Current monotonic time.
/// @return Rounded-up poll timeout, saturated to int.
int MillisecondsUntil(TimePoint deadline, TimePoint now) {
  if (deadline <= now) return 0;
  const auto ms = std::chrono::ceil<std::chrono::milliseconds>(deadline - now);
  return ms.count() > INT_MAX ? INT_MAX : static_cast<int>(ms.count());
}

/**
 * @brief Marks a descriptor close-on-exec and non-blocking.
 * @param fd Descriptor to configure; negative values are ignored.
 */
void PrepareWakeFd(int fd) {
  if (fd < 0) return;
  ::fcntl(fd, F_SETFD, FD_CLOEXEC);
  int flags = ::fcntl(fd, F_GETFL, 0);
  if (flags >= 0) ::fcntl(fd, F_SETFL, flags | O_NONBLOCK);
}

/// @brief Wakes a loop by writing one byte, ignoring a full pipe.
/// @param fd Write end of a wake pipe.
void WakePipe(int fd) {
  const char byte = 'w';
  while (::write(fd, &byte, 1) < 0 && errno == EINTR) {}
}

}  // namespace

EventLoop::EventLoop(bool enable_uring) {
#if defined(__linux__)
  if (enable_uring) uring_ = UringQueue::create();
#else
  (void)enable_uring;
#endif
  int fds[2] = {-1, -1};
  if (::pipe(fds) == 0) {
    PrepareWakeFd(fds[0]);
    PrepareWakeFd(fds[1]);
    wake_read_ = fds[0];
    wake_write_ = fds[1];
  }
}

EventLoop::~EventLoop() {
  if (wake_read_ >= 0) ::close(wake_read_);
  if (wake_write_ >= 0) ::close(wake_write_);
}

EventLoop* EventLoop::current() noexcept { return g_current; }

void EventLoop::set_current(EventLoop* loop) noexcept { g_current = loop; }

void EventLoop::spawn(Task<void> task) {
  const auto handle = task.handle();
  task.set_on_done([this, handle] { finished_.push_back(handle); });
  detached_.emplace(handle.address(), std::move(task));
  handle.resume();
}

void EventLoop::schedule(Task<void> task) {
  {
    std::lock_guard<std::mutex> guard(pending_mutex_);
    pending_.push_back(std::move(task));
    if (wake_write_ >= 0) WakePipe(wake_write_);
  }
}

void EventLoop::request_stop() {
  stopping_.store(true, std::memory_order_release);
  if (wake_write_ >= 0) WakePipe(wake_write_);
}

void EventLoop::drain_wake() {
  std::vector<Task<void>> incoming;
  {
    std::lock_guard<std::mutex> guard(pending_mutex_);
    char buffer[256];
    while (wake_read_ >= 0 && ::read(wake_read_, buffer, sizeof(buffer)) > 0) {}
    incoming.swap(pending_);
  }
  for (auto& task : incoming) {
    spawn(std::move(task));
  }
}

void EventLoop::run() {
  EventLoop* previous = g_current;
  g_current = this;
  struct CurrentGuard {
    EventLoop* prior;
    ~CurrentGuard() { g_current = prior; }
  } guard{previous};
  wake_enabled_ = wake_read_ >= 0 && wake_write_ >= 0;
  drain_wake();
  while (!stopping_.load(std::memory_order_acquire)) {
    sweep_finished();
    if (stopping_.load(std::memory_order_acquire)) break;
    const auto timeout = [this] {
      return timers_.empty() ? -1 :
          MillisecondsUntil(*waiters_[timers_.front()].deadline, Clock::now());
    };
    const int wait_ms = wake_enabled_ ? timeout() :
        (timeout() < 0 || timeout() > 10 ? 10 : timeout());
    ready_.clear();
    wake_signaled_ = false;
    settled_.clear();
#if defined(__linux__)
    if (uring_) {
      wait_uring(wait_ms);
      for (auto slot : ready_) settle(slot);
      expire_timers();
      registered_ = active_.size();
      if (wake_signaled_) drain_wake();
      for (auto handle : settled_) handle.resume();
      continue;
    }
#endif
    if (!wait_native(wait_ms)) poll_once(wait_ms);
    // Detach every settled registration before callbacks can close or recycle
    // descriptors, then dispatch tasks submitted from other threads.
    for (auto slot : ready_) settle(slot);
    const auto now = Clock::now();
    while (!timers_.empty()) {
      auto slot = timers_.front();
      if (*waiters_[slot].deadline > now) break;
      waiters_[slot].state->timed_out = true;
      settle(slot);
    }
    registered_ = active_.size();
    if (wake_signaled_) drain_wake();
    for (auto handle : settled_) handle.resume();
  }
  sweep_finished();
}

EventLoop::Waiter& EventLoop::acquire(std::coroutine_handle<> handle,
                                      std::optional<TimePoint> deadline,
                                      WaiterState& state) {
  std::size_t slot = free_;
  if (slot == kNone) {
    slot = waiters_.size();
    waiters_.emplace_back();
  } else {
    free_ = waiters_[slot].position;
  }
  auto& waiter = waiters_[slot];
  waiter.position = active_.size();
  active_.push_back(slot);
  waiter.handle = handle;
  waiter.deadline = deadline;
  state = {};
  waiter.state = &state;
  waiter.ready = false;
  if (deadline) {
    timers_.push_back(slot);
    place_timer(timers_.size() - 1, slot);
  }
  return waiter;
}

void EventLoop::add_waiter(int fd, short events, std::coroutine_handle<> handle,
                           std::optional<TimePoint> deadline, WaiterState& state) {
#if defined(__linux__)
  if (uring_ &&
      submit_uring_wait({{fd, events}}, deadline, handle, &state, {})) {
    return;
  }
#endif
  acquire(handle, deadline, state).first = {fd, events};
}

void EventLoop::add_waiter(int fd, short events, std::coroutine_handle<> handle,
                           std::optional<TimePoint> deadline,
                           std::shared_ptr<WaiterState> state) {
#if defined(__linux__)
  if (uring_) {
    WaiterState* raw = state.get();
    if (submit_uring_wait({{fd, events}}, deadline, handle, raw,
                          std::move(state))) {
      return;
    }
  }
#endif
  auto& waiter = acquire(handle, deadline, *state);
  waiter.first = {fd, events};
  waiter.owner = std::move(state);
}

void EventLoop::add_waiter_any(const std::vector<FdWatch>& watches,
                               std::coroutine_handle<> handle,
                               std::optional<TimePoint> deadline,
                               std::shared_ptr<WaiterState> state) {
#if defined(__linux__)
  if (uring_) {
    WaiterState* raw = state.get();
    if (submit_uring_wait(watches, deadline, handle, raw, std::move(state))) {
      return;
    }
  }
#endif
  auto& waiter = acquire(handle, deadline, *state);
  waiter.first = {};
  if (!watches.empty()) {
    waiter.first = watches.front();
    waiter.additional.assign(watches.begin() + 1, watches.end());
  }
  waiter.owner = std::move(state);
}

void EventLoop::sweep_finished() {
  for (auto finished : finished_) {
    const auto it = detached_.find(finished.address());
    if (it->second.handle().promise().exception) {
      std::fprintf(stderr, "unhandled exception in detached task\n");
    }
    detached_.erase(it);
  }
  finished_.clear();
}

// Fill one hole in the heap, updating the reverse index on every move.
// Removing a completed wait immediately bounds storage by live deadlines.
void EventLoop::place_timer(std::size_t index, std::size_t slot) {
  const auto put = [this](std::size_t at, std::size_t id) {
    timers_[at] = id;
    waiters_[id].timer = at;
  };
  const auto earlier = [this](std::size_t a, std::size_t b) {
    return *waiters_[a].deadline < *waiters_[b].deadline;
  };
  while (index > 0) {
    const auto parent = (index - 1) / 2;
    if (!earlier(slot, timers_[parent])) break;
    put(index, timers_[parent]);
    index = parent;
  }
  while (index * 2 + 1 < timers_.size()) {
    auto child = index * 2 + 1;
    if (child + 1 < timers_.size() && earlier(timers_[child + 1], timers_[child]))
      ++child;
    if (!earlier(timers_[child], slot)) break;
    put(index, timers_[child]);
    index = child;
  }
  put(index, slot);
}

void EventLoop::remove_timer(std::size_t index) {
  if (index == kNone) return;
  waiters_[timers_[index]].timer = kNone;
  const auto last = timers_.back();
  timers_.pop_back();
  if (index != timers_.size()) place_timer(index, last);
}

void EventLoop::mark_ready(std::size_t slot, int fd) {
  auto& waiter = waiters_[slot];
  waiter.state->ready_fd = fd;
  if (!waiter.ready) ready_.push_back(slot);
  waiter.ready = true;
}

void EventLoop::settle(std::size_t slot) {
  auto& waiter = waiters_[slot];
  if (native_) {
    waiter.each_watch([&](FdWatch watch) {
      native_->disarm(watch, waiter.state->ready_fd);
    });
  }
  remove_timer(waiter.timer);
  const auto last = active_.back();
  active_[waiter.position] = last;
  waiters_[last].position = waiter.position;
  active_.pop_back();
  settled_.push_back(waiter.handle);
  waiter.owner.reset();
  waiter.additional.clear();
  waiter.position = free_;
  free_ = slot;
}

void EventLoop::poll_once(int timeout_ms) {
  pollfds_.clear();
  poll_slots_.clear();
  for (const auto slot : active_) {
    waiters_[slot].each_watch([&](FdWatch watch) {
      pollfds_.push_back({watch.fd, watch.events, 0});
      poll_slots_.push_back(slot);
    });
  }
  if (wake_enabled_) {
    pollfds_.push_back({wake_read_, POLLIN, 0});
    poll_slots_.push_back(kWakeSlot);
  }
  int n = ::poll(pollfds_.data(), static_cast<nfds_t>(pollfds_.size()), timeout_ms);
  if (n < 0 && errno != EINTR) {
    throw std::system_error(errno, std::generic_category(), "poll");
  }
  for (std::size_t i = 0; n > 0 && i < pollfds_.size(); ++i) {
    const auto& pfd = pollfds_[i];
    if (pfd.revents == 0) continue;
    --n;
    if (pfd.revents & (pfd.events | POLLHUP | POLLERR | POLLNVAL)) {
      if (poll_slots_[i] == kWakeSlot) {
        wake_signaled_ = true;
      } else {
        mark_ready(poll_slots_[i], pfd.fd);
      }
    }
  }
}

bool EventLoop::wait_native(int timeout_ms) {
  if (!native_) {
    if (native_unavailable_ || active_.size() < kNativeStart) return false;
    native_ = NativeQueue::create();
    native_unavailable_ = !native_;
    if (!native_) return false;
    registered_ = 0;
    wake_armed_ = false;
  } else if (active_.size() < kNativeStop) {
    native_.reset();
    wake_armed_ = false;
    return false;
  }
  for (auto i = registered_; i < active_.size(); ++i) {
    const auto slot = active_[i];
    bool ok = true;
    waiters_[slot].each_watch([&](FdWatch watch) {
      if (!native_->arm(slot, watch)) ok = false;
    });
    if (!ok) {
      native_.reset();
      wake_armed_ = false;
      return false;
    }
  }
  // The one-shot kevent watch on macOS is removed when it fires, so only
  // re-arm the wake pipe when a submission actually woke this loop.
  if (wake_enabled_ && !wake_armed_) {
    if (!native_->arm(kWakeSlot, {wake_read_, POLLIN})) {
      native_.reset();
      wake_armed_ = false;
      return false;
    }
    wake_armed_ = true;
  }
  if (!native_->wait(timeout_ms, active_.size() + (wake_enabled_ ? 1 : 0))) {
    native_.reset();
    wake_armed_ = false;
    return false;
  }
  for (const auto& event : native_->events()) {
    if (event.slot == kWakeSlot) {
      wake_signaled_ = true;
      wake_armed_ = false;
    } else if (event.slot < waiters_.size() &&
               waiters_[event.slot].has_watch(event.fd, event.events)) {
      mark_ready(event.slot, event.fd);
    }
  }
  return true;
}

#if defined(__linux__)
bool EventLoop::submit_uring_read(int fd, char* buffer, std::size_t length,
                                  std::optional<TimePoint> deadline,
                                  std::coroutine_handle<> handle, int* result,
                                  bool* timed_out) {
  if (!uring_) return false;
  const auto id = next_uring_id_++;
  if (!uring_->submit_read(fd, buffer, length, id)) return false;
  UringOp op;
  op.handle = handle;
  op.result = result;
  op.timed_out = timed_out;
  op.deadline = deadline.value_or(TimePoint{});
  op.has_deadline = deadline.has_value();
  uring_ops_.emplace(id, std::move(op));
  if (deadline.has_value()) {
    uring_timers_.push_back(id);
  }
  return true;
}

bool EventLoop::submit_uring_writev(int fd, const struct iovec* iov, int count,
                                    std::coroutine_handle<> handle,
                                    int* result) {
  if (!uring_) return false;
  const auto id = next_uring_id_++;
  if (!uring_->submit_writev(fd, iov, count, id)) return false;
  UringOp op;
  op.handle = handle;
  op.result = result;
  uring_ops_.emplace(id, std::move(op));
  return true;
}

bool EventLoop::submit_uring_wait(const std::vector<FdWatch>& watches,
                                  std::optional<TimePoint> deadline,
                                  std::coroutine_handle<> handle,
                                  WaiterState* state,
                                  std::shared_ptr<WaiterState> owner) {
  std::vector<std::pair<std::uint64_t, int>> entries;
  for (const auto watch : watches) {
    if (watch.fd < 0) continue;
    const auto id = next_uring_id_++;
    if (!uring_->submit_poll(watch.fd, watch.events, id)) return false;
    entries.emplace_back(id, watch.fd);
  }
  if (entries.empty() && !deadline.has_value()) return false;
  if (deadline.has_value()) {
    const auto id = next_uring_id_++;
    if (!uring_->submit_timeout(*deadline, id)) return false;
    entries.emplace_back(id, -1);
  }
  std::vector<std::uint64_t> ids;
  ids.reserve(entries.size());
  for (const auto& [id, fd] : entries) ids.push_back(id);
  auto done = std::make_shared<std::atomic<bool>>(false);
  for (std::size_t i = 0; i < entries.size(); ++i) {
    UringOp op;
    op.handle = handle;
    op.state = state;
    op.owner = owner;
    op.fd = entries[i].second;
    op.is_timeout = entries[i].second < 0;
    op.siblings = ids;
    op.done = done;
    uring_ops_.emplace(entries[i].first, std::move(op));
  }
  return true;
}

void EventLoop::on_uring_complete(std::uint64_t id, int res) {
  const auto it = uring_ops_.find(id);
  if (it == uring_ops_.end()) return;
  UringOp op = std::move(it->second);
  uring_ops_.erase(it);
  if (!op.is_timeout && op.fd >= 0) {
    // IORING_OP_POLL_ADD is level-triggered; remove it once consumed,
    // whether it completed alone or as part of a paired wait.
    uring_->submit_poll_remove(id, next_uring_id_++);
  }
  if (op.done != nullptr) {
    if (op.done->exchange(true)) return;
    for (auto sibling : op.siblings) {
      const auto sib = uring_ops_.find(sibling);
      if (sib != uring_ops_.end()) {
        // Cancel the remaining kernel request, not just our registration.
        if (sib->second.is_timeout) {
          uring_->submit_timeout_remove(sibling, next_uring_id_++);
        } else if (sib->second.fd >= 0) {
          uring_->submit_poll_remove(sibling, next_uring_id_++);
        }
      }
      uring_ops_.erase(sibling);
    }
  }
  if (op.settled) return;
  op.settled = true;
  if (op.result != nullptr) *op.result = res;
  if (op.state != nullptr) {
    if (op.is_timeout) {
      op.state->timed_out = true;
      op.state->ready_fd = -1;
    } else {
      op.state->ready_fd = op.fd;
    }
  }
  if (op.handle) settled_.push_back(op.handle);
}

void EventLoop::wait_uring(int timeout_ms) {
  // A periodic timeout SQE guarantees io_uring_enter() returns even with no
  // descriptor activity; explicit deadlines are handled by uring_timers_.
  int wake_ms = timeout_ms >= 0 ? timeout_ms : 1000;
  for (std::size_t i = 0; i < uring_timers_.size();) {
    const auto it = uring_ops_.find(uring_timers_[i]);
    if (it == uring_ops_.end() || !it->second.has_deadline ||
        it->second.settled) {
      uring_timers_[i] = uring_timers_.back();
      uring_timers_.pop_back();
      continue;
    }
    const int read_ms = MillisecondsUntil(it->second.deadline, Clock::now());
    if (wake_ms < 0 || read_ms < wake_ms) wake_ms = read_ms;
    ++i;
  }
  if (wake_timeout_id_ == 0 || uring_ops_.find(wake_timeout_id_) == uring_ops_.end()) {
    const auto wake_id = next_uring_id_++;
    if (!uring_->submit_timeout(
            Clock::now() + std::chrono::milliseconds(wake_ms), wake_id)) {
      // Ring full: check fallback waiters without blocking, then retry next cycle.
      poll_once(0);
      return;
    }
    uring_ops_.emplace(wake_id, UringOp{});
    wake_timeout_id_ = wake_id;
  }
  const int reaped = uring_->wait(1, [this](std::uint64_t id, int res) {
    on_uring_complete(id, res);
  });
  if (reaped == 0) {
    // No CQE arrived (e.g. stale wake timer): re-arm on the next cycle.
    wake_timeout_id_ = 0;
  }
  if (uring_ops_.find(wake_timeout_id_) == uring_ops_.end()) {
    wake_timeout_id_ = 0;
  }
  // Settle expired read deadlines whose CQEs did not arrive in time.
  const auto now = Clock::now();
  for (std::size_t i = 0; i < uring_timers_.size();) {
    const auto it = uring_ops_.find(uring_timers_[i]);
    if (it == uring_ops_.end() || !it->second.has_deadline ||
        it->second.settled) {
      uring_timers_[i] = uring_timers_.back();
      uring_timers_.pop_back();
      continue;
    }
    if (it->second.deadline > now) {
      ++i;
      continue;
    }
    UringOp op = std::move(it->second);
    uring_ops_.erase(it);
    op.settled = true;
    if (op.timed_out != nullptr) *op.timed_out = true;
    if (op.handle) settled_.push_back(op.handle);
    uring_timers_[i] = uring_timers_.back();
    uring_timers_.pop_back();
  }
  // Fallback waiters and cross-thread wake pipe are checked without blocking.
  if (wake_enabled_ || !active_.empty()) {
    poll_once(0);
  }
}
#endif

#if defined(__linux__)
void EventLoop::expire_timers() {
  const auto now = Clock::now();
  while (!timers_.empty()) {
    auto slot = timers_.front();
    if (*waiters_[slot].deadline > now) break;
    waiters_[slot].state->timed_out = true;
    settle(slot);
  }
}
#endif

void EventLoop::run_until(bool* done) {
  while (!*done) {
    sweep_finished();
#if defined(__linux__)
    if (uring_) {
      if (active_.empty() && uring_ops_.empty()) {
        throw std::runtime_error("event loop deadlock: no waiters and main task incomplete");
      }
      const auto timeout = [this] {
        return timers_.empty() ? -1 :
            MillisecondsUntil(*waiters_[timers_.front()].deadline, Clock::now());
      };
      ready_.clear();
      settled_.clear();
      wait_uring(timeout());
      for (auto slot : ready_) settle(slot);
      expire_timers();
      for (auto handle : settled_) handle.resume();
      continue;
    }
#endif
    if (active_.empty()) {
      throw std::runtime_error("event loop deadlock: no waiters and main task incomplete");
    }
    const auto timeout = [this] {
      return timers_.empty() ? -1 :
          MillisecondsUntil(*waiters_[timers_.front()].deadline, Clock::now());
    };
    ready_.clear();
    if (!wait_native(timeout())) poll_once(timeout());
    settled_.clear();
    // Remove all associations before callbacks can close or recycle descriptors.
    // Readiness wins over a deadline observed in the same batch.
    for (auto slot : ready_) settle(slot);
    const auto now = Clock::now();
    while (!timers_.empty()) {
      auto slot = timers_.front();
      if (*waiters_[slot].deadline > now) break;
      waiters_[slot].state->timed_out = true;
      settle(slot);
    }
    registered_ = active_.size();
    for (auto handle : settled_) handle.resume();
  }
  sweep_finished();
}

}  // namespace ronfire::runtime
