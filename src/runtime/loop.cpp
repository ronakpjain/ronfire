/** @file loop.cpp @brief Polling, deadline dispatch, and detached task cleanup. */

#include "runtime/loop.h"

#include <poll.h>

#include <cerrno>
#include <chrono>
#include <cstdio>
#include <stdexcept>
#include <system_error>
#include <unordered_map>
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
  add_waiter_any({{fd, events}}, handle, deadline, std::move(state));
}

void EventLoop::add_waiter_any(const std::vector<FdWatch>& watches,
                               std::coroutine_handle<> handle,
                               std::optional<TimePoint> deadline,
                               std::shared_ptr<WaiterState> state) {
  Waiter waiter;
  waiter.fds.reserve(watches.size());
  waiter.events.reserve(watches.size());
  for (const auto& watch : watches) {
    waiter.fds.push_back(watch.fd);
    waiter.events.push_back(watch.events);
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
    for (const auto& waiter : waiters_) {
      for (std::size_t i = 0; i < waiter.fds.size(); ++i) {
        if (waiter.fds[i] >= 0) {
          pollfds_.push_back(pollfd{waiter.fds[i], waiter.events[i], 0});
        }
      }
    }
    const struct pollfd* fds = pollfds_.data();
    const std::size_t fds_size = pollfds_.size();

    int timeout_ms = -1;
    auto now = Clock::now();
    for (const auto& waiter : waiters_) {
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
    std::vector<char> settle_mark(waiters_.size(), 0);
    if (ready > 0) {
      // Index descriptor/event pairs once, then settle each ready fd in O(1).
      struct WatchIndex {
        std::size_t waiter = 0;
        short events = 0;
      };
      std::unordered_map<int, WatchIndex> by_fd;
      by_fd.reserve(waiters_.size() * 2);
      for (std::size_t i = 0; i < waiters_.size(); ++i) {
        for (std::size_t k = 0; k < waiters_[i].fds.size(); ++k) {
          if (waiters_[i].fds[k] >= 0) {
            by_fd.emplace(waiters_[i].fds[k],
                          WatchIndex{i, waiters_[i].events[k]});
          }
        }
      }
      for (std::size_t j = 0; j < fds_size; ++j) {
        const auto& pfd = fds[j];
        const auto it = by_fd.find(pfd.fd);
        if (it == by_fd.end() || pfd.revents == 0) {
          continue;
        }
        if ((pfd.revents &
             (it->second.events | POLLHUP | POLLERR | POLLNVAL)) != 0) {
          settle_mark[it->second.waiter] = 1;
          waiters_[it->second.waiter].state->ready_fd = pfd.fd;
        }
      }
    }
    settled_.reserve(16);
    pending_.reserve(waiters_.size());
    auto& settled = settled_;
    auto& pending = pending_;
    for (std::size_t i = 0; i < waiters_.size(); ++i) {
      auto& waiter = waiters_[i];
      bool settle = settle_mark[i] != 0;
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
