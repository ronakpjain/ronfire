# Reverse proxy

`reverse_proxy` is a separate plugin for forwarding ordinary HTTP requests to
one configured `http://` or `https://` URL. It is not an open proxy:
the backend comes only from configuration, never from the request target or
headers. Unlike the cached `proxy` plugin, it sends the client's method, path,
query, headers, and body, and returns the upstream status, headers, and body
without following redirects or caching.

## Example

Save this as `ronfire.conf` with a backend listening on port 9000:

```ini
[plugin.reverse_proxy.api]
host = api.example.test
prefix = /api
url = http://127.0.0.1:9000
timeout_seconds = 10
max_request_body_bytes = 1048576
max_response_bytes = 10485760
```

```sh
./build/ronfire --root ./static --config ./ronfire.conf
```

In another terminal:

```sh
curl --unix-socket /tmp/ronfire.sock \
  -H 'Host: api.example.test' \
  -H 'Content-Type: application/json' \
  --data '{"ok":true}' \
  'http://localhost/api/items?limit=10'
```

Use one section per virtual host or backend. A host and prefix pair must be
unique; the same prefix may be reused on different hosts, and distinct hosts
may share a path.

```ini
# Two virtual hosts sharing the same path prefix.
[plugin.reverse_proxy.one]
host = one.example.test
prefix = /
url = http://127.0.0.1:9000
timeout_seconds = 10
max_request_body_bytes = 1048576
max_response_bytes = 10485760

[plugin.reverse_proxy.two]
host = two.example.test
prefix = /
url = https://backend.example.test
timeout_seconds = 10
max_request_body_bytes = 1048576
max_response_bytes = 10485760
```

## Fields

| Field | Required | Meaning |
| --- | --- | --- |
| `prefix` | Yes | Case-sensitive local path prefix beginning with `/`. `/` is the catchall. Other values match only on segment boundaries, so `/api` matches `/api` and `/api/x`, not `/apix`. No trailing slash except `/`. |
| `host` | No | Exact virtual host. Matching is ASCII-case-insensitive and ignores an optional request port. Wildcards, ports in the configured value, and host-agnostic fallback from a mismatched host are not supported. Omit it for a host-agnostic route. |
| `url` | Yes | Fixed `http://` or `https://` origin with a hostname, IPv4/IPv6 address, or `localhost`, an optional numeric port, an optional base path, and an optional query. User information and fragments are rejected. |
| `timeout_seconds` | Yes | Positive upstream connect/head budget. In streaming mode the same value is also the per-chunk idle timeout; for a WebSocket upgrade it is the relay no-progress timeout. DNS resolution is synchronous. |
| `max_request_body_bytes` | Yes | Positive maximum decoded request body size. |
| `max_response_bytes` | Yes | Positive limit for buffered bodies, including a declined WebSocket upgrade. Ordinary streamed responses are bounded per chunk instead. |
| `streaming` | No | Set to `true` to stream response bodies instead of buffering. Defaults to `false`. |
| `cache_control` | No | Replaces the upstream `Cache-Control` header on ordinary responses with this value. |
| `vary` | No | Replaces the upstream `Vary` header on ordinary responses with this value. |
| `auth_sha256` | No | Enables HTTP Basic authentication with a 64-digit SHA-256 verifier. See [protect a route](plugins.md#protect-a-route-with-http-basic-authentication). |
| `auth_realm` | No | Optional challenge realm, up to 128 printable ASCII characters without quotes or backslashes. Requires `auth_sha256`; defaults to `restricted`. |

When `cache_control` or `vary` is set, the configured value replaces every
upstream occurrence of that field in both buffered and streaming responses.
Other upstream response fields pass through unchanged. Local gateway and
authentication errors are not cache-controlled by these fields.

## Request forwarding

See [route selection](plugins.md#route-selection) for host and prefix precedence.

The plugin preserves the original path and query. If `url` contains a base
path or query, they are joined deterministically; nothing is stripped:

```ini
url = http://backend.example.test:8080/base?origin=1
# client /api/items?q=1 -> upstream /base/api/items?origin=1&q=1
# client /api/items       -> upstream /base/api/items?origin=1
```

Origin query parameters come first, then incoming parameters, separated by
`&`. A present-but-empty incoming query is preserved. The client never chooses
the upstream authority: `Host` is fixed from `url`, and request targets remain
origin-form paths.

Forwarding behavior:

- Ordinary methods are forwarded; `CONNECT` is rejected with `405`.
- `Content-Length` bodies are read exactly. Chunked request bodies are decoded,
  bounded, and sent upstream with an exact `Content-Length`.
- HTTP/2 downstream bodies for this route are buffered by the HTTP/2 connection
  owner and handed to the plugin through the same request body field; padding,
  `END_STREAM`, `content-length`, the route limit, and the request timeout are
  enforced before dispatch.
- `Expect: 100-continue` receives an interim response only after valid bounded
  framing is known. Unsupported expectations get `417` and the connection is
  closed.
- `Host` is replaced with the configured origin authority. All end-to-end
  fields are forwarded except hop-by-hop fields, fields nominated by
  `Connection`, and inbound forwarding metadata (`Forwarded`,
  `X-Forwarded-*`, `X-Real-IP`, and similar). The plugin does not add
  forwarding headers.
- For ordinary requests, `Transfer-Encoding`, `Connection`, `Keep-Alive`,
  `Proxy-*`, `TE`, `Trailer`, and `Upgrade` are never forwarded. A valid
  WebSocket handshake is the exception described below; `CONNECT` tunnels are
  not supported.
- A fixed origin is always used; request targets are origin-form paths and
  cannot select a different host.

Responses preserve the upstream status code, reason phrase, end-to-end
headers, repeated headers such as `Set-Cookie`, and body. Chunked upstream
bodies in buffered mode are decoded and sent downstream with `Content-Length`. `HEAD`, `204`,
and `304` responses never wait for a body; `HEAD` and `304` preserve the
upstream representation `Content-Length`. Redirects are returned unchanged.
On the ordinary path, an upstream `101 Switching Protocols` is rejected with
`502`; a validated WebSocket handshake takes the upgrade path instead.

## Upstream connection reuse

Ordinary upstream requests use HTTP/1.1 keep-alive. ronfire keeps a small idle
pool keyed only by origin scheme, host, and effective port. Every
`reverse_proxy` instance that points at the same origin shares those
connections, and so do ACME fetches. No route, instance, or request state is
stored with a pooled connection: `Host` is rebuilt from the configured origin,
and all end-to-end headers (including any `Authorization` removed by a route's
authentication gate) are rebuilt per request before checkout. That per-request
construction is why sharing a pool across routes on one origin cannot leak
credentials or route-specific fields.

The defaults are eight idle connections per origin and a 60-second idle
timeout. Expiry is lazy: there is no background timer, so expired or dead
connections may stay open until the next checkout or return, but they are
never handed to a request. The oldest idle connection is evicted when the
per-origin bound is exceeded.

A connection returns to the pool only after a response reaches a clean message
boundary:

- The complete body was consumed, with either `Content-Length` or chunked
  framing.
- No `Connection: close` token was sent by the backend and no unexpected bytes
  remain buffered.
- The response was HTTP/1.1, or HTTP/1.0 with an explicit
  `Connection: keep-alive`.
- The exchange was not a protocol upgrade.

Close-delimited bodies, `Connection: close`, an unread body remainder, stream
cancellation, an upstream error, a timeout, and WebSocket upgrade handoffs all
close the connection instead. Buffered responses return their connection when
the response is complete; streamed responses return it when the body producer
reaches its final chunk.

Before reuse, the pooled connection is checked for EOF, reset, or stray bytes.
A dead connection is discarded and one fresh connection is opened. If a pooled
connection fails while the request is still being written, the transport also
discards it and tries one fresh connection, but only when no request body bytes
were sent. A request whose body was partly written is never retried.

## WebSocket upgrades

An HTTP/1.1 upgrade uses the same route and authentication settings. After
a valid `101` the connection becomes a [two-way byte relay](websocket.md).
This does not require `streaming = true`.

## Streamed responses

Set `streaming = true` on a route when the client needs the first bytes before
the upstream response completes, such as Server-Sent Events:

```ini
[plugin.reverse_proxy.events]
prefix = /events
url = http://127.0.0.1:9000
timeout_seconds = 30
max_request_body_bytes = 1048576
max_response_bytes = 1
streaming = true
```

With streaming enabled:

- Response headers are sent as soon as the upstream head is parsed, before the
  body completes.
- HTTP/1.1 uses `Content-Length` when the upstream declares it, otherwise
  chunked transfer coding. HTTP/1.0 clients receive a close-delimited body.
- HTTP/2 sends response HEADERS first, then DATA as stream and connection
  flow-control windows allow. Each stream is buffered to a bounded queue, so a
  slow client applies backpressure rather than growing memory without limit.
- Known-length, chunked, and close-delimited upstream bodies are decoded
  incrementally in bounded chunks.
- `timeout_seconds` becomes the idle timeout for each upstream read; a
  long-lived SSE stream can remain open while still failing a stalled upstream.
- A downstream write failure, stream reset, or connection close cancels the
  producer and closes the upstream connection. A fully consumed, cleanly framed
  body instead returns the connection to the idle pool described above.
- `max_response_bytes` is not used in this mode. Buffering is bounded by the
  per-chunk and per-stream queues, not by a total response size.

Streaming still applies the same status, header, redirect, security, and
request-body behavior as buffered mode. WebSocket upgrades work regardless of
the `streaming` value. A valid handshake is probed directly; if the backend
answers with a non-`101`, that ordinary response is buffered under
`max_response_bytes` rather than streamed.

HTTPS upstreams verify both the certificate chain and peer hostname against
OpenSSL's default trust store. There is no option to disable verification.

## Limitations

- Buffered mode (the default) accumulates the complete response. Streaming
  mode streams ordinary responses; WebSocket upgrades use the bounded byte
  relay instead of response streaming.
- There is no caching, compression handling, or redirect following. The only
  automatic retry is replacing a failed pooled connection before any request
  body bytes are sent, as described under upstream connection reuse.
- HTTP/1.1 is used to the upstream; HTTP/2 upstreams are not supported.
- Path rewriting is limited to the configured origin base path/query.
  WebSocket proxying is a pure byte relay with no frame or Close handling.
  Per-route Basic authentication is opt-in via `auth_sha256`; configure it
  before exposing a backend that previously relied on ingress authentication.
- DNS resolution is synchronous on the serving worker's event-loop thread.

See [`websocket.md`](websocket.md) for the WebSocket relay's framing and idle
timeout semantics.
