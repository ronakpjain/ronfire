/** @file pool.cpp @brief Event-loop worker thread lifecycle. */

#include "runtime/pool.h"

#include <utility>

namespace ronfire::runtime {

EventLoopPool::EventLoopPool(std::size_t threads, bool enable_uring) {
  if (threads == 0) threads = 1;
  workers_.reserve(threads);
  for (std::size_t i = 0; i < threads; ++i) {
    auto worker = std::make_unique<Worker>();
    worker->loop = std::make_unique<EventLoop>(enable_uring);
    EventLoop* loop = worker->loop.get();
    worker->thread = std::thread([loop] {
      EventLoop::set_current(loop);
      struct CurrentGuard {
        ~CurrentGuard() { EventLoop::set_current(nullptr); }
      } guard;
      loop->run();
    });
    workers_.push_back(std::move(worker));
  }
}

EventLoopPool::~EventLoopPool() { shutdown(); }

EventLoop& EventLoopPool::next() noexcept {
  const auto index =
      cursor_.fetch_add(1, std::memory_order_relaxed) % workers_.size();
  return *workers_[index]->loop;
}

void EventLoopPool::spawn(Task<void> task) { next().schedule(std::move(task)); }

void EventLoopPool::shutdown() {
  if (stopped_.exchange(true, std::memory_order_acq_rel)) return;
  for (auto& worker : workers_) worker->loop->request_stop();
  for (auto& worker : workers_) {
    if (worker->thread.joinable()) worker->thread.join();
  }
}

}  // namespace ronfire::runtime
