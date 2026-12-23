/** @file uring.cpp @brief Linux io_uring submission and completion queue. */

#if defined(__linux__)

#include "runtime/uring.h"

#include <linux/io_uring.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <unistd.h>

#include <atomic>
#include <cerrno>
#include <cstring>

namespace ronfire::runtime {
namespace {

/** @brief Reads an atomic 32-bit field at @p base + @p offset. */
std::uint32_t load_u32(const void* base, std::size_t offset) {
  return reinterpret_cast<const std::atomic<std::uint32_t>*>(
      static_cast<const char*>(base) + offset)->load(std::memory_order_acquire);
}

/** @brief Stores an atomic 32-bit field at @p base + @p offset. */
void store_u32(void* base, std::size_t offset, std::uint32_t value) {
  reinterpret_cast<std::atomic<std::uint32_t>*>(
      static_cast<char*>(base) + offset)->store(value, std::memory_order_release);
}

int enter(int fd, unsigned to_submit, unsigned min_complete, unsigned flags) {
  return static_cast<int>(::syscall(SYS_io_uring_enter, fd, to_submit,
                                    min_complete, flags, nullptr, 0));
}

}  // namespace

std::unique_ptr<UringQueue> UringQueue::create() {
  auto queue = std::unique_ptr<UringQueue>(new UringQueue());
  return queue->init() ? std::move(queue) : nullptr;
}

bool UringQueue::init() {
  io_uring_params params{};
  fd_ = static_cast<int>(::syscall(SYS_io_uring_setup, kEntries, &params));
  if (fd_ < 0) return false;
  sq_ring_size_ = params.sq_off.array + params.sq_entries * sizeof(std::uint32_t);
  cq_ring_size_ = params.cq_off.cqes + params.cq_entries * sizeof(::io_uring_cqe);
  sq_ring_ = ::mmap(nullptr, sq_ring_size_, PROT_READ | PROT_WRITE,
                    MAP_SHARED | MAP_POPULATE, fd_, IORING_OFF_SQ_RING);
  if (sq_ring_ == MAP_FAILED) return false;
  cq_ring_ = ::mmap(nullptr, cq_ring_size_, PROT_READ | PROT_WRITE,
                    MAP_SHARED | MAP_POPULATE, fd_, IORING_OFF_CQ_RING);
  if (cq_ring_ == MAP_FAILED) return false;
  sqes_ = static_cast<::io_uring_sqe*>(
      ::mmap(nullptr, params.sq_entries * sizeof(::io_uring_sqe),
             PROT_READ | PROT_WRITE, MAP_SHARED | MAP_POPULATE, fd_,
             IORING_OFF_SQES));
  if (sqes_ == MAP_FAILED) return false;

  sq_array_ = reinterpret_cast<std::uint32_t*>(
      static_cast<char*>(sq_ring_) + params.sq_off.array);
  sq_mask_ = *reinterpret_cast<const std::uint32_t*>(
      static_cast<const char*>(sq_ring_) + params.sq_off.ring_mask);
  cq_mask_ = *reinterpret_cast<const std::uint32_t*>(
      static_cast<const char*>(cq_ring_) + params.sq_off.ring_mask);
  cqes_ = reinterpret_cast<::io_uring_cqe*>(
      static_cast<char*>(cq_ring_) + params.cq_off.cqes);
  sq_head_off_ = params.sq_off.head;
  sq_tail_off_ = params.sq_off.tail;
  cq_head_off_ = params.cq_off.head;
  cq_tail_off_ = params.cq_off.tail;
  return true;
}

UringQueue::~UringQueue() {
  if (sqes_ != nullptr) ::munmap(sqes_, kEntries * sizeof(::io_uring_sqe));
  if (cq_ring_ != nullptr) ::munmap(cq_ring_, cq_ring_size_);
  if (sq_ring_ != nullptr) ::munmap(sq_ring_, sq_ring_size_);
  if (fd_ >= 0) ::close(fd_);
}

::io_uring_sqe* UringQueue::next_sqe() {
  const std::uint32_t head = load_u32(sq_ring_, sq_head_off_);
  const std::uint32_t tail = load_u32(sq_ring_, sq_tail_off_);
  if (tail - head >= sq_mask_ + 1) return nullptr;
  ::io_uring_sqe* sqe = &sqes_[tail & sq_mask_];
  std::memset(sqe, 0, sizeof(*sqe));
  return sqe;
}

void UringQueue::commit_sqe() {
  const std::uint32_t tail = load_u32(sq_ring_, sq_tail_off_);
  sq_array_[tail & sq_mask_] = tail & sq_mask_;
  store_u32(sq_ring_, sq_tail_off_, tail + 1);
  ++pending_submissions_;
}

bool UringQueue::submit_read(int fd, char* buffer, std::size_t length,
                             std::uint64_t user_data) {
  auto* sqe = next_sqe();
  if (!sqe) return false;
  sqe->opcode = IORING_OP_READ;
  sqe->fd = fd;
  sqe->addr = reinterpret_cast<std::uint64_t>(buffer);
  sqe->len = static_cast<unsigned>(length);
  sqe->off = static_cast<std::uint64_t>(-1);
  sqe->user_data = user_data;
  commit_sqe();
  return true;
}

bool UringQueue::submit_writev(int fd, const struct iovec* iov, int count,
                               std::uint64_t user_data) {
  auto* sqe = next_sqe();
  if (!sqe) return false;
  sqe->opcode = IORING_OP_WRITEV;
  sqe->fd = fd;
  sqe->addr = reinterpret_cast<std::uint64_t>(iov);
  sqe->len = static_cast<unsigned>(count);
  sqe->off = static_cast<std::uint64_t>(-1);
  sqe->user_data = user_data;
  commit_sqe();
  return true;
}

bool UringQueue::submit_poll(int fd, short events, std::uint64_t user_data) {
  auto* sqe = next_sqe();
  if (!sqe) return false;
  sqe->opcode = IORING_OP_POLL_ADD;
  sqe->fd = fd;
  sqe->poll32_events = static_cast<unsigned>(events);
  sqe->user_data = user_data;
  commit_sqe();
  return true;
}

bool UringQueue::submit_timeout(std::chrono::steady_clock::time_point deadline,
                                std::uint64_t user_data) {
  auto* sqe = next_sqe();
  if (!sqe) return false;
  const auto remaining = deadline - std::chrono::steady_clock::now();
  const auto ns = std::chrono::duration_cast<std::chrono::nanoseconds>(remaining);
  struct timespec spec{};
  if (ns.count() > 0) {
    spec.tv_sec = static_cast<time_t>(
        std::chrono::duration_cast<std::chrono::seconds>(ns).count());
    spec.tv_nsec = static_cast<long>(ns.count() % 1000000000LL);
  }
  auto spec_ptr = std::make_unique<struct timespec>(spec);
  const auto addr = reinterpret_cast<std::uint64_t>(spec_ptr.get());
  timeouts_.emplace(user_data, std::move(spec_ptr));
  sqe->opcode = IORING_OP_TIMEOUT;
  sqe->addr = addr;
  sqe->len = 1;
  sqe->user_data = user_data;
  commit_sqe();
  return true;
}

bool UringQueue::submit_timeout_remove(std::uint64_t target_id,
                                       std::uint64_t user_data) {
  auto* sqe = next_sqe();
  if (!sqe) return false;
  sqe->opcode = IORING_OP_TIMEOUT_REMOVE;
  sqe->addr = target_id;
  sqe->user_data = user_data;
  commit_sqe();
  return true;
}

bool UringQueue::submit_poll_remove(std::uint64_t target_id,
                                    std::uint64_t user_data) {
  auto* sqe = next_sqe();
  if (!sqe) return false;
  sqe->opcode = IORING_OP_POLL_REMOVE;
  sqe->addr = target_id;
  sqe->user_data = user_data;
  commit_sqe();
  return true;
}

int UringQueue::wait(int min_complete, const Completion& on_complete) {
  const auto to_submit = load_u32(sq_ring_, sq_tail_off_) -
                         load_u32(sq_ring_, sq_head_off_);
  int rc = enter(fd_, to_submit, static_cast<unsigned>(min_complete),
                 IORING_ENTER_GETEVENTS);
  if (rc < 0 && errno == EINTR) return 0;
  if (rc < 0) return -1;
  pending_submissions_ = 0;
  const std::uint32_t head = load_u32(cq_ring_, cq_head_off_);
  const std::uint32_t tail = load_u32(cq_ring_, cq_tail_off_);
  int count = 0;
  for (std::uint32_t i = head; i != tail; ++i) {
    const auto& cqe = cqes_[i & cq_mask_];
    timeouts_.erase(cqe.user_data);
    on_complete(cqe.user_data, cqe.res);
    ++count;
  }
  if (head != tail) store_u32(cq_ring_, cq_head_off_, tail);
  return count;
}

}  // namespace ronfire::runtime

#endif  // defined(__linux__)
