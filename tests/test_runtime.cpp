/** @file test_runtime.cpp @brief Runtime tests. */

#include "test_util.h"

#include <fcntl.h>

#include <array>
#include <future>
#include <mutex>
#include <set>
#include <thread>

#include "runtime/pool.h"

using namespace testutil;

/** @brief Checks return values from a main task and an awaited child. */
TEST(Runtime, TaskValuesAndNesting) {
  EXPECT_EQ(block_on([]() -> Task<int> { co_return 42; }()), 42);
  EXPECT_EQ(block_on([]() -> Task<int> {
    auto inner = []() -> Task<int> { co_return 21; }();
    co_return co_await inner * 2;
  }()), 42);
}

/** @brief Checks propagation of a coroutine exception through block_on(). */
TEST(Runtime, TaskExceptionsPropagate) {
  EXPECT_THROW(block_on([]() -> Task<int> {
    throw std::runtime_error("boom");
    co_return 0;
  }()), std::runtime_error);
}

/** @brief Checks that a detached writer can feed the main task. */
TEST(Runtime, SpawnInterleaving) {
  SocketPair pair;
  auto scenario = [&]() -> Task<std::string> {
    EventLoop::current()->spawn(Writer("hello", pair.second()));
    std::string out;
    char buffer[16];
    while (out.size() < 5) {
      auto got =
          co_await read_once(pair.first(), buffer, sizeof(buffer), std::nullopt);
      EXPECT_TRUE(got.has_value());
      if (!got.has_value()) break;
      out.append(buffer, static_cast<std::size_t>(got.value()));
    }
    co_return out;
  };
  EXPECT_EQ(block_on(scenario()), "hello");
}

/** @brief Checks that a large transfer drains across repeated reads. */
TEST(Runtime, BackpressureLargeTransfer) {
  SocketPair pair;
  const std::string payload(100'000, 'x');
  auto scenario = [&]() -> Task<std::size_t> {
    EventLoop::current()->spawn(BigWriter(pair.second(), payload));
    co_return co_await Drain(pair.first(), payload.size());
  };
  EXPECT_EQ(block_on(scenario()), payload.size());
}

/** @brief Checks that one waiter can wake for any of several descriptors. */
TEST(Runtime, ReadyAnyAcrossDescriptors) {
  SocketPair active;
  SocketPair idle;
  auto scenario = [&]() -> Task<bool> {
    auto written = co_await write_all(active.second(), "x", 1, std::nullopt);
    if (!written.has_value()) co_return false;
    ReadyAnyAwaitable wait;
    wait.watches = {{idle.first(), POLLIN}, {active.first(), POLLIN}};
    wait.deadline = Clock::now() + std::chrono::seconds(2);
    const bool timed_out = co_await wait;
    if (timed_out || wait.state->ready_fd != active.first()) {
      co_return false;
    }
    char byte = '\0';
    auto got = co_await read_once(active.first(), &byte, 1, std::nullopt);
    co_return got.has_value() && got.value() == 1 && byte == 'x';
  };
  EXPECT_TRUE(block_on(scenario()));

  SocketPair also_idle;
  auto timeout = [&]() -> Task<bool> {
    ReadyAnyAwaitable wait;
    wait.watches = {{idle.first(), POLLIN}, {also_idle.first(), POLLIN}};
    wait.deadline = Clock::now() + std::chrono::milliseconds(20);
    const bool timed_out = co_await wait;
    co_return timed_out && wait.state->ready_fd == -1;
  };
  EXPECT_TRUE(block_on(timeout()));
}

/** @brief Checks a descriptor wait that times out and a timer-only sleep. */
TEST(Runtime, DeadlineAndSleep) {
  SocketPair pair;
  const auto start = Clock::now();
  const bool timed_out = block_on([&]() -> Task<bool> {
    char buffer[8];
    auto got = co_await read_once(pair.first(), buffer, sizeof(buffer),
                                  start + std::chrono::milliseconds(50));
    co_return !got.has_value() && got.error().timed_out;
  }());
  EXPECT_TRUE(timed_out);
  EXPECT_GE(Clock::now() - start, std::chrono::milliseconds(50));
  EXPECT_LT(Clock::now() - start, std::chrono::seconds(5));
  EXPECT_NO_THROW(block_on(sleep(std::chrono::milliseconds(10))));
}

/** @brief Checks that setting non-blocking mode leaves other status flags alone. */
TEST(Runtime, SetNonblockingPreservesStatusFlags) {
  SocketPair pair;
  const int fd = pair.first();
  const int flags = ::fcntl(fd, F_GETFL, 0);
  ASSERT_GE(flags, 0);
  ASSERT_EQ(::fcntl(fd, F_SETFL, (flags & ~O_NONBLOCK) | O_APPEND), 0);
  set_nonblocking(fd);
  const int updated = ::fcntl(fd, F_GETFL, 0);
  ASSERT_GE(updated, 0);
  EXPECT_NE(updated & O_NONBLOCK, 0);
  EXPECT_NE(updated & O_APPEND, 0);
}

TEST(Runtime, LargeBatchRearmTimeoutAndReturnToSmallSet) {
  // Cross both backend thresholds. Keep most descriptors idle while another
  // coroutine repeatedly rearms a multi-fd wait, then drain all of them.
  std::array<SocketPair, 72> sockets;
  SocketPair first;
  SocketPair second;
  int completed = 0;
  auto reader = [&](int fd) -> Task<void> {
    char ch = 0;
    auto result = co_await read_once(fd, &ch, 1, Clock::now() + std::chrono::seconds(5));
    EXPECT_TRUE(result.has_value());
    EXPECT_EQ(ch, 'x');
    ++completed;
  };
  auto scenario = [&]() -> Task<void> {
    for (auto& pair : sockets) EventLoop::current()->spawn(reader(pair.first()));
    for (int i = 0; i < 12; ++i) {
      ReadyAnyAwaitable wait;
      wait.watches = {{first.first(), POLLIN}, {second.first(), POLLIN}};
      wait.deadline = Clock::now() + std::chrono::milliseconds(10);
      if (i % 3 == 0) {
        EXPECT_TRUE(co_await wait);
      } else {
        auto& pair = i % 3 == 1 ? first : second;
        EXPECT_EQ(::write(pair.second(), "y", 1), 1);
        EXPECT_FALSE(co_await wait);
        EXPECT_EQ(wait.state->ready_fd, pair.first());
        char byte;
        EXPECT_EQ(::read(pair.first(), &byte, 1), 1);
      }
    }
    for (auto& pair : sockets) EXPECT_EQ(::write(pair.second(), "x", 1), 1);
    const auto until = Clock::now() + std::chrono::seconds(2);
    while (completed < static_cast<int>(sockets.size()) && Clock::now() < until)
      co_await sleep(std::chrono::milliseconds(1));
    EXPECT_EQ(completed, static_cast<int>(sockets.size()));
    EXPECT_EQ(::write(first.second(), "x", 1), 1);
    co_await reader(first.first());
  };
  block_on(scenario());
  EXPECT_EQ(completed, 73);
}

TEST(Runtime, DeadlineHeapAndSimultaneousReadiness) {
  SocketPair pair;
  std::array<int, 96> seen{};
  auto timer = [&](int i) -> Task<void> {
    const auto delay = std::chrono::milliseconds((i * 17) % 13);
    const auto due = Clock::now() + delay;
    co_await sleep(delay);
    EXPECT_GE(Clock::now(), due);
    ++seen[i];
  };
  auto scenario = [&]() -> Task<void> {
    for (int i = 0; i < static_cast<int>(seen.size()); ++i)
      EventLoop::current()->spawn(timer(i));
    EXPECT_EQ(::write(pair.second(), "x", 1), 1);
    const bool expired = co_await ReadyAwaitable{pair.first(), POLLIN, Clock::now()};
    EXPECT_FALSE(expired);
    co_await sleep(std::chrono::milliseconds(25));
  };
  block_on(scenario());
  for (int count : seen) EXPECT_EQ(count, 1);
}

TEST(Runtime, LongSynchronousTaskChain) {
  auto one = []() -> Task<int> { co_return 1; };
  auto scenario = [&]() -> Task<int> {
    int sum = 0;
    for (int i = 0; i < 100000; ++i) sum += co_await one();
    co_return sum;
  };
  EXPECT_EQ(block_on(scenario()), 100000);
}

/** @brief Reads one byte on the loop thread and reports the executing thread. */
Task<void> ReadAndReport(int fd,
                         std::promise<std::pair<std::thread::id, char>>& result) {
  char byte = 0;
  auto got = co_await read_once(fd, &byte, 1, Clock::now() + std::chrono::seconds(5));
  if (got.has_value() && got.value() == 1) {
    result.set_value({std::this_thread::get_id(), byte});
  } else {
    result.set_value({std::this_thread::get_id(), '!'});
  }
}

/** @brief Increments a counter after a sleep and reports the final value. */
Task<void> SleepAndCount(std::atomic<int>& done, int total,
                         std::promise<int>& result) {
  co_await sleep(std::chrono::milliseconds(1));
  if (++done == total) result.set_value(done.load());
}

/** @brief Records the executing thread after a readiness wait. */
Task<void> RecordWorker(int fd, std::mutex& mutex,
                        std::set<std::thread::id>& threads,
                        std::atomic<int>& done, int total,
                        std::promise<int>& result) {
  char byte = 0;
  auto got = co_await read_once(fd, &byte, 1, Clock::now() + std::chrono::seconds(5));
  EXPECT_TRUE(got.has_value());
  {
    std::lock_guard<std::mutex> guard(mutex);
    threads.insert(std::this_thread::get_id());
  }
  if (++done == total) result.set_value(done.load());
}

/** @brief Checks that a task scheduled from another thread runs on the loop thread. */
TEST(Runtime, ScheduleFromAnotherThread) {
  EventLoop loop;
  const auto caller = std::this_thread::get_id();
  std::promise<std::pair<std::thread::id, char>> result;
  auto future = result.get_future();
  std::thread worker([&] { loop.run(); });
  SocketPair pair;
  loop.schedule(ReadAndReport(pair.first(), result));
  ASSERT_EQ(::write(pair.second(), "z", 1), 1);
  ASSERT_EQ(future.wait_for(std::chrono::seconds(5)), std::future_status::ready);
  const auto observed = future.get();
  EXPECT_NE(observed.first, caller);
  EXPECT_EQ(observed.first, worker.get_id());
  EXPECT_EQ(observed.second, 'z');
  loop.request_stop();
  worker.join();
}

/** @brief Checks that repeated cross-thread scheduling wakes a waiting loop. */
TEST(Runtime, ScheduleManyFromAnotherThread) {
  EventLoop loop;
  std::thread worker([&] { loop.run(); });
  constexpr int kCount = 40;
  std::promise<int> result;
  auto future = result.get_future();
  std::atomic<int> done{0};
  for (int i = 0; i < kCount; ++i) {
    loop.schedule(SleepAndCount(done, kCount, result));
  }
  ASSERT_EQ(future.wait_for(std::chrono::seconds(5)), std::future_status::ready);
  EXPECT_EQ(future.get(), kCount);
  loop.request_stop();
  worker.join();
}

/** @brief Checks that a pool distributes connections across worker threads. */
TEST(Runtime, EventLoopPoolDistributesWork) {
  constexpr int kWorkers = 4;
  constexpr int kCount = 16;
  EventLoopPool pool(kWorkers);
  EXPECT_EQ(pool.size(), kWorkers);
  std::mutex mutex;
  std::set<std::thread::id> threads;
  std::atomic<int> done{0};
  std::promise<int> result;
  auto future = result.get_future();
  std::vector<std::unique_ptr<SocketPair>> pairs;
  pairs.reserve(kCount);
  for (int i = 0; i < kCount; ++i) {
    pairs.push_back(std::make_unique<SocketPair>());
    pool.spawn(RecordWorker(pairs.back()->first(), mutex, threads, done, kCount,
                            result));
  }
  for (auto& pair : pairs) {
    ASSERT_EQ(::write(pair->second(), "x", 1), 1);
  }
  ASSERT_EQ(future.wait_for(std::chrono::seconds(5)), std::future_status::ready);
  EXPECT_EQ(future.get(), kCount);
  EXPECT_GT(threads.size(), 1u);
  EXPECT_EQ(threads.count(std::this_thread::get_id()), 0u);
  EXPECT_LE(threads.size(), static_cast<std::size_t>(kWorkers));
  pool.shutdown();
  EXPECT_NO_THROW(pool.shutdown());
}

/** @brief Checks that concurrent producers can spawn tasks on a pool. */
TEST(Runtime, EventLoopPoolConcurrentProducers) {
  EventLoopPool pool(3);
  constexpr int kProducers = 3;
  constexpr int kEach = 20;
  std::atomic<int> done{0};
  std::promise<int> result;
  auto future = result.get_future();
  std::vector<std::thread> producers;
  producers.reserve(kProducers);
  for (int i = 0; i < kProducers; ++i) {
    producers.emplace_back([&] {
      for (int j = 0; j < kEach; ++j) {
        pool.spawn(SleepAndCount(done, kProducers * kEach, result));
      }
    });
  }
  for (auto& producer : producers) producer.join();
  ASSERT_EQ(future.wait_for(std::chrono::seconds(5)), std::future_status::ready);
  EXPECT_EQ(future.get(), kProducers * kEach);
}

