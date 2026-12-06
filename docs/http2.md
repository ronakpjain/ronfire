# HTTP/2

ronfire implements HTTP/2 directly on top of its coroutine runtime. There is no
HTTP/2 library: framing, stream state, flow-control accounting, and connection
management live in [`src/http2.cpp`](../src/http2.cpp). Header compression is a
separate in-tree HPACK implementation in [`src/hpack.cpp`](../src/hpack.cpp).

HTTP/2 is available only on TLS listeners created with `--port` and
`--tls-cert`/`--tls-key`. The `h2` protocol is advertised through ALPN after
TLS 1.2 or newer; clients that offer `http/1.1` instead keep the existing
HTTP/1.x path. Cleartext `h2c` and the HTTP/2 prior-knowledge preface on the
Unix socket are not advertised, although the connection owner itself is
transport-agnostic and is exercised over a socket pair in tests.

## Scope

Supported:

- The client connection preface and SETTINGS negotiation, including ACK.
- HEADERS and CONTINUATION with the 16 KiB decoded header-list limit.
- Requests with `:method`, `:path`, `:scheme`, and `:authority`, followed by
  ordinary request fields.
- Multiple concurrent client streams (up to 100 open streams) with the same
  GET/HEAD, routing, plugin, range, and HEAD behavior as HTTP/1.x.
- DATA validation, connection and stream WINDOW_UPDATE accounting, PING,
  RST_STREAM, and GOAWAY.
- One HPACK decoder per connection, preserving the dynamic table across header
  blocks.

Not supported:

- Request bodies or trailers. A HEADERS frame without `END_STREAM` receives a
  400 response; later DATA bytes are discarded. A `content-length` other than
  zero is rejected.
- Server push, PRIORITY scheduling, extended CONNECT, and request
  prioritization.
- Dynamic-table-based response compression or Huffman-coded output. Responses
  use valid HPACK literals without indexing, so no encoder context is kept.
- `h2c` upgrades and the prior-knowledge preface on a cleartext listener.

## Framing and limits

The server accepts frames whose length is at most 16 KiB, matching the initial
HTTP/2 maximum frame size. SETTINGS may raise the peer's receive frame size up
to 16 MiB; response HEADERS, CONTINUATION, and DATA frames are split at that
limit. Header blocks are capped at 64 KiB on the wire and 16 KiB after HPACK
accounting (`name + value + 32` per field), mirroring the HTTP/1.x limit.

A header block split across CONTINUATION frames must finish within the 30
second request idle timeout. A stream identifier must be odd, strictly
increasing, and nonzero. Duplicate or misplaced pseudo-headers, uppercase field
names, connection-specific fields, and control bytes in values are rejected.

An HPACK compression error is fatal for the connection and produces GOAWAY
with `COMPRESSION_ERROR`. An oversized decoded header list still consumes the
whole block so the decoder stays synchronized, then receives a 431 response.
Both behaviors are provided by [`src/hpack.h`](../src/hpack.h).

## Streams, handlers, and lifetime

`serve_http2()` runs as one connection coroutine and is the only code that
reads or writes the client descriptor and its TLS session. When a complete
request arrives, the connection owner spawns a detached handler task through
the shared [`handle_request()`](../src/handler.h) path. The handler never
touches the client socket.

Handler completions go into a shared queue and write one byte to a non-blocking
per-connection pipe. The connection owner uses `ReadyAnyAwaitable` to wait on
the client descriptor and that pipe as one logical waiter. This preserves the
runtime rule that a descriptor has one waiter at a time, allows multiple
streams to make progress, and wakes the owner immediately when a response is
ready. Handlers that finish after the connection closes drop their result
instead of touching a closed descriptor.

Response headers are encoded immediately. Response bodies are retained by
stream and emitted in DATA frames as flow-control windows allow. Each pump pass
gives every ready stream at most one frame, so a large response cannot starve a
smaller concurrent response. The pending output buffer is capped at 256 KiB and
refilled after each socket write. A blocked write suspends only the connection
coroutine; other connections continue on the event loop.

## Flow control

The connection send window starts at 65,535 octets and is increased only by
peer WINDOW_UPDATE frames. Each stream starts at the peer's
SETTINGS_INITIAL_WINDOW_SIZE; later SETTINGS changes adjust every open stream by
the delta, including into a negative window. DATA frames respect the
connection window, the stream window, the peer's maximum frame size, and the
output cap.

Received DATA is consumed immediately and replenished with connection and
stream WINDOW_UPDATE frames, including padding bytes. Request body bytes are
discarded because bodies are unsupported, but their flow-control cost is still
returned so a client cannot deadlock the connection window.

## Testing

[`tests/test_http2.cpp`](../tests/test_http2.cpp) drives the connection owner
over a non-blocking socket pair. It covers concurrent streams with 200/206/404
responses, range handling, response HEADERS/DATA decoding, and two 200 KB
bodies that require WINDOW_UPDATE replenishment. [`tests/test_hpack.cpp`](../tests/test_hpack.cpp)
covers RFC 7541 representations, dynamic-table updates, size limits, malformed
blocks, and encoder round trips.

The ALPN and encrypted transport path is covered by
[`tests/test_tls.cpp`](../tests/test_tls.cpp), and `curl --http2` can exercise a
running TLS listener:

```sh
curl --fail --insecure --http2 https://localhost:8443/
```
