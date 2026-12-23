/** @file task.h @brief Move-only ownership and composition of lazy coroutines. */

#pragma once

#include <coroutine>
#include <exception>
#include <functional>
#include <optional>
#include <stdexcept>
#include <utility>

namespace ronfire::runtime {

/**
 * @brief A lazy coroutine producing a value of type T.
 *
 * A task owns its coroutine frame. Run a fresh task with @c co_await or
 * @ref block_on, and consume its result once. Keep its frame alive while a
 * suspended task has a pending event-loop wait.
 *
 * @tparam T The value produced by co_return.
 */
template <typename T>
struct Task {
  /** @brief Coroutine state holding the continuation and completion outcome. */
  struct promise_type {
    std::coroutine_handle<> parent{}; ///< Awaiting coroutine, if any.
    bool done = false;               ///< Set on entry to final suspension.
    std::optional<T> value{};        ///< Value stored by @c co_return.
    std::exception_ptr exception{};  ///< Unhandled exception from the coroutine.
    std::function<void()> on_done{}; ///< Optional completion notification.

    /** @return The task that owns this coroutine frame. */
    Task get_return_object();
    /** @return An awaitable that suspends before the body starts. */
    std::suspend_always initial_suspend() noexcept { return {}; }

    /** @brief Reports completion and resumes the continuation. */
    struct FinalAwaitable {
      /** @return False, so completion is reported during suspension. */
      bool await_ready() const noexcept { return false; }
      /**
       * @brief Marks completion, runs the callback, then resumes the parent.
       * @return Parent continuation or a no-op handle.
       * @param h Handle of the completing coroutine.
       */
      std::coroutine_handle<> await_suspend(
          std::coroutine_handle<promise_type> h) const noexcept {
        h.promise().done = true;
        if (h.promise().on_done) {
          h.promise().on_done();
        }
        const auto parent = h.promise().parent;
        return parent ? parent : std::noop_coroutine();
      }
      /** @brief No operation; the frame is destroyed by its owner. */
      void await_resume() const noexcept {}
    };

    /** @return An awaitable that completes the task and suspends its frame. */
    FinalAwaitable final_suspend() noexcept { return {}; }
    /**
     * @brief Stores the value yielded by @c co_return.
     * @param v Value to move into the promise.
     */
    void return_value(T v) { value = std::move(v); }
    /** @brief Saves an unhandled exception for the result consumer. */
    void unhandled_exception() noexcept {
      exception = std::current_exception();
    }
  };

  /** @brief Typed handle for the owned coroutine frame. */
  using handle_type = std::coroutine_handle<promise_type>;

  /** @brief Constructs an empty task with no frame. */
  Task() = default;
  /**
   * @brief Adopts the coroutine frame.
   * @param h Handle whose frame ownership transfers to this task.
   */
  explicit Task(handle_type h) noexcept : handle_(h) {}
  /**
   * @brief Moves the frame into this task.
   * @param other Source task, which becomes empty.
   */
  Task(Task&& other) noexcept : handle_(std::exchange(other.handle_, nullptr)) {}
  Task(const Task&) = delete;
  Task& operator=(const Task&) = delete;
  /**
   * @brief Replaces the current frame with the source task's frame.
   * @param other Source task, which becomes empty unless this is self-assignment.
   * @return This task.
   * @pre The replaced frame, if any, has no outstanding wait registration.
   */
  Task& operator=(Task&& other) noexcept {
    if (this != &other) {
      destroy();
      handle_ = std::exchange(other.handle_, nullptr);
    }
    return *this;
  }
  /** @brief Destroys the owned frame without unregistering outstanding I/O waits. */
  ~Task() { destroy(); }

  /** @return A borrowed handle, or an empty handle if the task owns no frame. */
  handle_type handle() const noexcept { return handle_; }
  /** @return Whether this task has a frame and reached final suspension. */
  bool done() const noexcept { return handle_ != nullptr && handle_.promise().done; }
  /**
   * @brief Installs or replaces the completion callback on an unfinished task.
   * @param cb Non-throwing callback, invoked before resuming the parent.
   * @pre This task owns a frame.
   */
  void set_on_done(std::function<void()> cb) { handle_.promise().on_done = std::move(cb); }

  /**
   * @brief Consumes the result after a task has completed.
   * @return The value moved out of the promise.
   * @throws std::logic_error If the task is empty or incomplete.
   * @note Rethrows any exception captured by the coroutine.
   */
  T result() {
    if (!done()) {
      throw std::logic_error("Task::result called on incomplete task");
    }
    if (handle_.promise().exception) {
      std::rethrow_exception(handle_.promise().exception);
    }
    return std::move(handle_.promise().value).value();
  }

  /**
   * @brief Releases the coroutine frame and leaves the task empty.
   * @pre The frame has no outstanding wait registration or awaiting parent.
   */
  void destroy() noexcept {
    if (handle_ != nullptr) {
      handle_.destroy();
      handle_ = nullptr;
    }
  }

  /** @brief Starts a child task and hands its outcome to the awaiting coroutine. */
  struct Awaiter {
    Task* task; ///< Borrowed task that owns the child frame.
    /** @return False; awaiting a fresh task starts it during suspension. */
    bool await_ready() const noexcept { return false; }
    /**
     * @brief Stores the parent continuation and starts the child coroutine.
     * @return Child coroutine to resume.
     * @tparam P Awaiting coroutine's promise type.
     * @param parent Handle to resume when the child completes.
     */
    template <typename P>
    std::coroutine_handle<> await_suspend(std::coroutine_handle<P> parent) const noexcept {
      task->handle_.promise().parent = parent;
      return task->handle_;
    }
    /**
     * @return The value moved out of the child task.
     * @note Rethrows any exception captured by the child coroutine.
     */
    T await_resume() {
      if (task->handle_.promise().exception) {
        std::rethrow_exception(task->handle_.promise().exception);
      }
      return std::move(task->handle_.promise().value).value();
    }
  };

  /** @return An awaiter borrowing this unstarted task, which must outlive the wait. */
  Awaiter operator co_await() & noexcept { return Awaiter{this}; }
  /** @return An awaiter borrowing the unstarted task temporary for this expression. */
  Awaiter operator co_await() && noexcept { return Awaiter{this}; }

 private:
  handle_type handle_ = nullptr; ///< Owned coroutine frame, empty after a move.
};

template <typename T>
Task<T> Task<T>::promise_type::get_return_object() {
  return Task{handle_type::from_promise(*this)};
}

/**
 * @brief A move-only lazy coroutine that reports completion without a value.
 *
 * The frame and continuation have the same lifetime requirements as for a
 * value-returning Task.
 */
template <>
struct Task<void> {
  /** @brief Coroutine state holding a continuation and completion status. */
  struct promise_type {
    std::coroutine_handle<> parent{}; ///< Awaiting coroutine, if any.
    bool done = false;               ///< Set on entry to final suspension.
    std::exception_ptr exception{};  ///< Unhandled exception from the coroutine.
    std::function<void()> on_done{}; ///< Optional completion notification.

    /** @return The task that owns this coroutine frame. */
    Task get_return_object();
    /** @return An awaitable that suspends before the body starts. */
    std::suspend_always initial_suspend() noexcept { return {}; }

    /** @brief Reports completion and resumes the continuation. */
    struct FinalAwaitable {
      /** @return False, so completion is reported during suspension. */
      bool await_ready() const noexcept { return false; }
      /**
       * @brief Marks completion, runs the callback, then resumes the parent.
       * @return Parent continuation or a no-op handle.
       * @param h Handle of the completing coroutine.
       */
      std::coroutine_handle<> await_suspend(
          std::coroutine_handle<promise_type> h) const noexcept {
        h.promise().done = true;
        if (h.promise().on_done) {
          h.promise().on_done();
        }
        const auto parent = h.promise().parent;
        return parent ? parent : std::noop_coroutine();
      }
      /** @brief No operation; the frame is destroyed by its owner. */
      void await_resume() const noexcept {}
    };

    /** @return An awaitable that completes the task and suspends its frame. */
    FinalAwaitable final_suspend() noexcept { return {}; }
    /** @brief Handles completion without storing a result value. */
    void return_void() noexcept {}
    /** @brief Saves an unhandled exception for the result consumer. */
    void unhandled_exception() noexcept {
      exception = std::current_exception();
    }
  };

  /** @brief Typed handle for the owned coroutine frame. */
  using handle_type = std::coroutine_handle<promise_type>;

  /** @brief Constructs an empty task with no frame. */
  Task() = default;
  /**
   * @brief Adopts the coroutine frame.
   * @param h Handle whose frame ownership transfers to this task.
   */
  explicit Task(handle_type h) noexcept : handle_(h) {}
  /**
   * @brief Moves the frame into this task.
   * @param other Source task, which becomes empty.
   */
  Task(Task&& other) noexcept : handle_(std::exchange(other.handle_, nullptr)) {}
  Task(const Task&) = delete;
  Task& operator=(const Task&) = delete;
  /**
   * @brief Replaces the current frame with the source task's frame.
   * @param other Source task, which becomes empty unless this is self-assignment.
   * @return This task.
   * @pre The replaced frame, if any, has no outstanding wait registration.
   */
  Task& operator=(Task&& other) noexcept {
    if (this != &other) {
      destroy();
      handle_ = std::exchange(other.handle_, nullptr);
    }
    return *this;
  }
  /** @brief Destroys the owned frame without unregistering outstanding I/O waits. */
  ~Task() { destroy(); }

  /** @return A borrowed handle, or an empty handle if the task owns no frame. */
  handle_type handle() const noexcept { return handle_; }
  /** @return Whether this task has a frame and reached final suspension. */
  bool done() const noexcept { return handle_ != nullptr && handle_.promise().done; }
  /**
   * @brief Installs or replaces the completion callback on an unfinished task.
   * @param cb Non-throwing callback, invoked before resuming the parent.
   * @pre This task owns a frame.
   */
  void set_on_done(std::function<void()> cb) { handle_.promise().on_done = std::move(cb); }

  /**
   * @brief Checks that the task completed successfully.
   * @throws std::logic_error If the task is empty or incomplete.
   * @note Rethrows any exception captured by the coroutine.
   */
  void result() {
    if (!done()) {
      throw std::logic_error("Task::result called on incomplete task");
    }
    if (handle_.promise().exception) {
      std::rethrow_exception(handle_.promise().exception);
    }
  }

  /**
   * @brief Releases the coroutine frame and leaves the task empty.
   * @pre The frame has no outstanding wait registration or awaiting parent.
   */
  void destroy() noexcept {
    if (handle_ != nullptr) {
      handle_.destroy();
      handle_ = nullptr;
    }
  }

  /** @brief Starts a child task and joins it without producing a value. */
  struct Awaiter {
    Task* task; ///< Borrowed task that owns the child frame.
    /** @return False; awaiting a fresh task starts it during suspension. */
    bool await_ready() const noexcept { return false; }
    /**
     * @brief Stores the parent continuation and starts the child coroutine.
     * @return Child coroutine to resume.
     * @tparam P Awaiting coroutine's promise type.
     * @param parent Handle to resume when the child completes.
     */
    template <typename P>
    std::coroutine_handle<> await_suspend(std::coroutine_handle<P> parent) const noexcept {
      task->handle_.promise().parent = parent;
      return task->handle_;
    }
    /** @brief Rethrows any exception captured by the child coroutine. */
    void await_resume() {
      if (task->handle_.promise().exception) {
        std::rethrow_exception(task->handle_.promise().exception);
      }
    }
  };

  /** @return An awaiter borrowing this unstarted task, which must outlive the wait. */
  Awaiter operator co_await() & noexcept { return Awaiter{this}; }
  /** @return An awaiter borrowing the unstarted task temporary for this expression. */
  Awaiter operator co_await() && noexcept { return Awaiter{this}; }

 private:
  handle_type handle_ = nullptr; ///< Owned coroutine frame, empty after a move.
};

inline Task<void> Task<void>::promise_type::get_return_object() {
  return Task{handle_type::from_promise(*this)};
}

}  // namespace ronfire::runtime
