/** @file loop.cpp @brief Polling, deadline dispatch, and detached task cleanup. */

#include "runtime/loop.h"

#include <poll.h>

#include <cerrno>
#include <chrono>
#include <cstdio>
#include <stdexcept>
#include <system_error>
#include <utility>
#include <vector>

namespace ronfire::runtime {
namespace {

/** @brief Loop used by awaitables on this thread, if one is installed. */
thread_local EventLoop* g_current = nullptr;

}  // namespace

EventLoop* EventLoop::current() noexcept { return g_current; }

void EventLoop::set_current(EventLoop* loop) noexcept { g_current = loop; }

void EventLoop::spawn(Task<void> task) {
  const auto handle = task.handle();
  task.set_on_done([this, handle] { finished_.push_back(handle); });
  detached_.push_back(std::make_unique<Task<void>>(std::move(task)));
  detached_.back()->handle().resume();
}

void EventLoop::add_waiter(int fd, short events, std::coroutine_handle<> handle,
                           std::optional<TimePoint> deadline,
                           std::shared_ptr<WaiterState> state) {
  waiters_.push_back(Waiter{{fd, events}, {}, 0, handle, deadline, std::move(state)});
}

void EventLoop::add_waiter_any(const std::vector<FdWatch>& watches,
                               std::coroutine_handle<> handle,
                               std::optional<TimePoint> deadline,
                               std::shared_ptr<WaiterState> state) {
  Waiter waiter;
  if (!watches.empty()) {
    waiter.first = watches.front();
    waiter.additional.assign(watches.begin() + 1, watches.end());
  }
  waiter.handle = handle;
  waiter.deadline = deadline;
  waiter.state = std::move(state);
  waiters_.push_back(std::move(waiter));
}

void EventLoop::sweep_finished() {
  if (finished_.empty()) {
    return;
  }
  for (auto finished : finished_) {
    for (auto it = detached_.begin(); it != detached_.end(); ++it) {
      if ((*it)->handle().address() == finished.address()) {
        if ((*it)->handle().promise().exception) {
          std::fprintf(stderr, "unhandled exception in detached task\n");
        }
        detached_.erase(it);
        break;
      }
    }
  }
  finished_.clear();
}

void EventLoop::run_until(bool* done) {
  while (!*done) {
    sweep_finished();

    pollfds_.clear();
    pollfds_.reserve(waiters_.size());
    int timeout_ms = -1;
    auto now = Clock::now();
    const auto append = [this](FdWatch watch) {
      if (watch.fd >= 0) pollfds_.push_back({watch.fd, watch.events, 0});
    };
    for (auto& waiter : waiters_) {
      append(waiter.first);
      for (auto watch : waiter.additional) append(watch);
      waiter.poll_end = pollfds_.size();
      if (waiter.deadline.has_value()) {
        const auto ms =
            std::chrono::duration_cast<std::chrono::milliseconds>(*waiter.deadline - now)
                .count();
        const int clamped = ms < 0 ? 0 : static_cast<int>(ms);
        if (timeout_ms < 0 || clamped < timeout_ms) {
          timeout_ms = clamped;
        }
      }
    }

    if (waiters_.empty()) {
      throw std::runtime_error("event loop deadlock: no waiters and main task incomplete");
    }

    const int ready = ::poll(pollfds_.data(), static_cast<nfds_t>(pollfds_.size()), timeout_ms);
    if (ready < 0 && errno != EINTR) {
      throw std::system_error(errno, std::generic_category(), "poll");
    }
    now = Clock::now();

    settled_.clear();
    pending_.clear();
    settled_.reserve(16);
    pending_.reserve(waiters_.size());
    auto& settled = settled_;
    auto& pending = pending_;
    // poll preserves input order. Each waiter owns a contiguous range, empty
    // for timers. Finish classifying all ranges before resuming any coroutine.
    std::size_t cursor = 0;
    for (auto& waiter : waiters_) {
      bool settle = false;
      if (ready > 0) {
        for (; cursor < waiter.poll_end; ++cursor) {
          const auto& pfd = pollfds_[cursor];
          if (pfd.revents & (pfd.events | POLLHUP | POLLERR | POLLNVAL)) {
            settle = true;
            waiter.state->ready_fd = pfd.fd;
          }
        }
      }
      if (!settle && waiter.deadline.has_value() && *waiter.deadline <= now) {
        waiter.state->timed_out = true;
        settle = true;
      }
      if (settle) {
        settled.push_back(std::move(waiter));
      } else {
        pending.push_back(std::move(waiter));
      }
    }
    waiters_.swap(pending);

    for (auto& waiter : settled) {
      waiter.handle.resume();
    }
    sweep_finished();
  }
  sweep_finished();
}

}  // namespace ronfire::runtime
