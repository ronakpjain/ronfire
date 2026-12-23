# Coroutine runtime

ronfire runs its server on a custom **C++20 coroutine runtime** in
[`src/runtime/`](../src/runtime/). Each `EventLoop` is a single-threaded
readiness loop that multiplexes socket I/O and timers for the coroutines
assigned to it. There is no thread per connection: a fixed pool of worker
threads (one `EventLoop` per thread) shares the accepted connections, with
`--threads` selecting the count and `0` using hardware concurrency. All
coroutines for one connection stay on the same worker for its whole lifetime.

## From process startup to a response

1. [`main()`](../src/main.cpp) calls `block_on(run(args))`. `block_on` installs
   an `EventLoop` on the calling thread and starts the main server task.
2. The server task creates an `EventLoopPool` with one worker thread per loop,
   binds its Unix socket or TCP listener plus an optional plaintext listener,
   and starts the configuration watcher on the main loop.
3. The main loop awaits `accept_once()` independently for each listener. If a
   listener has no queued connection, that loop suspends until the listener
   becomes readable.
4. For each accepted socket, the server takes the current
   [configuration snapshot](plugins.md#live-reload) and submits a connection
   task to `EventLoopPool::spawn()`, which picks the next worker in round-robin
   order. `EventLoop::schedule()` queues the task under a mutex and writes one
   byte to a non-blocking wake pipe so the worker's `poll()` or native queue
   wakes immediately. When the task suspends or finishes, the accept loop can
   continue.
5. For HTTP/1.x the connection task reads one request, dispatches it to a plugin or the
   static file handler, and sends the response. Requests on a persistent
   connection are handled in order. While a socket operation waits for
   readiness, the worker can resume its other connections. For HTTP/2, all
   handler tasks and the completion queue for a connection live on that same
   worker, so no cross-thread synchronization is needed for stream state.

The accept and connection loops are in [`src/server.cpp`](../src/server.cpp).
[`src/transport.cpp`](../src/transport.cpp) implements Unix and TCP listener
setup plus socket I/O, including vectored response writes using `writev()`.
With `--tls-cert` and `--tls-key`, `ServeConnection` runs the non-blocking
OpenSSL handshake and then selects HTTP/2 or HTTP/1.x from ALPN. A
`TlsContextStore` keeps one `SSL_CTX` per configured identity and switches
contexts from the SNI callback. Every context carries the same ALPN offer, and
the store outlives each session it creates.
[`src/tls_io.cpp`](../src/tls_io.cpp) maps `SSL_ERROR_WANT_READ` and
`SSL_ERROR_WANT_WRITE` onto runtime readiness waits; one coroutine owns the
descriptor and `SSL` object so the runtime never registers two waiters for the
same socket. TLS response segments are concatenated before encryption because
OpenSSL has no `writev()` equivalent.

For HTTP/2, the same connection coroutine owns the socket, TLS session, frame
parser, HPACK decoder, stream table, and flow-control windows. Request handlers
run as detached tasks and push completed responses into a queue backed by a
non-blocking pipe. `ReadyAnyAwaitable` registers the client descriptor and the
pipe as one logical waiter, so the owner wakes for either inbound frames or a
finished handler without ever putting two waiters on one descriptor. The
[HTTP/2 guide](http2.md) describes framing limits, stream state, and flow
control in detail.

The [proxy plugin](../src/plugins/proxy.cpp) uses the same runtime for upstream
TCP connections and for OpenSSL operations waiting on a socket.

With `--redirect-to-https`, the plaintext listener validates the single Host
header against its allow-list before routing and returns either a `308` with an
absolute HTTPS `Location` or a `400`. The TLS listener and plaintext listeners
without the flag continue through the normal request dispatcher. The
[HTTP-01 responder](acme.md#challenge-registry-and-disk-state) is not installed.

## Tasks and ownership

[`Task<T>`](../src/runtime/task.h) owns a coroutine frame and is move-only.
Calling a function that returns a task creates the frame but does not run the
function body. A task starts when it is awaited, spawned, or passed to
`block_on()`.

| Operation | Behavior |
| --- | --- |
| `co_await task` | Starts a fresh child task. When it finishes, it resumes the parent with the value or rethrows the child's exception. |
| `EventLoop::current()->spawn(task)` | Transfers a `Task<void>` to the loop and starts it immediately. The loop destroys completed detached frames and logs uncaught exceptions from them. |
| `block_on(task)` | Runs a fresh top-level task on the calling thread and returns its result. It rethrows an uncaught exception from that task. |

Use `co_await` when the caller needs the task's result or depends on it
finishing. `spawn()` provides no join handle. When the top-level task
finishes, `block_on()` exits and any remaining detached frames are destroyed;
the loop does not wait for them to finish. Call `block_on()` from synchronous
code, outside an existing event loop.

## How readiness and timers work

The [I/O helpers](../src/runtime/io.cpp) try the system call before asking the
loop to wait. If the call succeeds immediately, there is no poll cycle for
that operation. `read_once()` may return a short read or zero at EOF.
`write_all()` keeps track of partial writes and retries until all bytes have
been sent or an error occurs.

When a call would block, `ReadyAwaitable` registers the descriptor, event
mask, optional deadline, and suspended coroutine with the current loop.
The [event loop](../src/runtime/loop.cpp) uses `poll()` for very small sets.
At 8 active waits it switches to a persistent kqueue on macOS or epoll on
Linux. It switches back below 4 waits or falls back to `poll()` if
registration fails. An indexed min-heap tracks deadlines. The loop chooses a timeout
from the nearest deadline and resumes waiters whose
descriptors are ready or whose deadlines have expired. It also wakes socket
waiters for hangups and errors so the next system call can report the
outcome. A descriptor event takes precedence when the same poll cycle also
observes an expired deadline for that waiter.

The runtime uses `std::chrono::steady_clock` for deadlines. To give a sequence
of reads a shared wait budget, pass the same absolute `TimePoint` to each
read. `read_once()` and `write_all()` return an `IoError` with `timed_out`
set when the readiness wait expires, or a POSIX error code when the system
call fails. `runtime::sleep()` registers a timer without a descriptor and
suspends the current task without blocking the thread.

## Example: a timer and a socket wait

The writer waits 20 ms before sending a byte. While it waits, the reader
suspends on the socket. The timer wakes the writer, and the resulting
readable event wakes the reader. Both tasks run on the same thread.

```cpp
#include <sys/socket.h>
#include <unistd.h>

#include <chrono>
#include <iostream>

#include "runtime/io.h"

namespace rt = ronfire::runtime;
using namespace std::chrono_literals;

rt::Task<void> WriteLater(int fd) {
  co_await rt::sleep(20ms);
  const char byte = 'x';
  auto sent = co_await rt::write_all(fd, &byte, 1, rt::Clock::now() + 2s);
  if (!sent.has_value()) {
    std::cerr << "write failed\n";
  }
}

rt::Task<bool> ReadFromPeer(int reader, int writer) {
  rt::EventLoop::current()->spawn(WriteLater(writer));
  char byte = '\0';
  auto read = co_await rt::read_once(reader, &byte, 1, rt::Clock::now() + 2s);
  if (!read.has_value()) {
    std::cerr << (read.error().timed_out ? "read timed out\n" : "read failed\n");
    co_return false;
  }
  co_return read.value() == 1 && byte == 'x';
}

int main() {
  int sockets[2];
  if (::socketpair(AF_UNIX, SOCK_STREAM, 0, sockets) != 0) {
    return 1;
  }
  rt::set_nonblocking(sockets[0]);
  rt::set_nonblocking(sockets[1]);
  const bool received = rt::block_on(ReadFromPeer(sockets[0], sockets[1]));
  ::close(sockets[0]);
  ::close(sockets[1]);
  if (received) {
    std::cout << "Received x\n";
  }
  return received ? 0 : 1;
}
```

Save the example as `runtime_demo.cpp`. From the repository root, compile it
with the two runtime implementation files and run it:

```sh
c++ -std=c++20 -Isrc runtime_demo.cpp \
  src/runtime/io.cpp src/runtime/loop.cpp -o runtime_demo
./runtime_demo
```

## Constraints when extending the runtime

- **Keep every worker's event-loop thread available.** Scheduling is
  cooperative: a coroutine that does lengthy computation or blocking I/O
  delays all other connections assigned to that worker. Static file access and
  upstream DNS resolution currently run synchronously on the serving thread.
  Deadlines govern readiness waits; they cannot interrupt synchronous work.
- **Synchronize shared state across workers.** Configuration snapshots,
  `DocumentRoot` resolution, the static response cache, `TtlCache`, the
  upstream `ConnectionPool`, and `AsyncLogger` are shared by all workers and
  synchronized internally. Per-connection state (including HTTP/2 streams and
  the completion queue) must stay on its owning worker. Custom plugins and
  request observers must be safe to call concurrently.
- **Register one readiness wait per descriptor.** The loop associates each
  ready descriptor with one waiter. Use `ReadyAnyAwaitable` when one coroutine
  must watch several descriptors at once; it still creates one logical waiter
  rather than one waiter per descriptor. Keep borrowed descriptors and buffers
  alive until the operation completes.
- **Keep suspended frames alive.** A wait registration holds a coroutine
  handle but does not own the frame. The runtime provides no general-purpose
  task cancellation API; destroying a task yourself does not unregister
  its pending wait.

[`tests/test_runtime.cpp`](../tests/test_runtime.cpp) covers nested tasks,
exception propagation, detached tasks, large transfers, deadlines, and
timer-only waits.
