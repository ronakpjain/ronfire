# Compiled-in plugins

ronfire loads plugin instances and static-file cache rules from an INI-style
config file at startup. Plugins are compiled into the server; `proxy` and
`reverse_proxy` are the built-in plugins, and additional plugins are built from
external source directories listed in `RONFIRE_PLUGIN_DIRS` without forking
ronfire. Use `[plugin.NAME.INSTANCE]` for each instance, `[cache.static]` for
static cache defaults, `[cache.static.NAME]` for ordered overrides, and
`key = value` for their fields. Blank lines and whole-line comments starting
with `#` or `;` are allowed. Names and keys can contain ASCII letters, digits,
underscores, and hyphens. Unknown plugins, fields, or cache keys and duplicate
instances, routes, fields, cache rules, or defaults are configuration errors.

## Live reload

ronfire checks the configuration file once per second. A changed file is
parsed and validated completely before it replaces the active configuration,
so a syntax error or invalid route leaves the previous configuration serving.
Successful reloads apply to new connections and clear both the static response
cache and the plugin body cache, so no body or header from the previous
generation survives. Existing keep-alive connections finish with the snapshot
they started with.

Command-line settings are fixed at startup: listeners, TLS identities,
redirect policy, and the document root still require a restart. On startup an
explicitly supplied file must be readable; the default `./ronfire.conf` may be
missing and is picked up if it appears later.

## Configure static caching

The `[cache.static]` section sets the default policy for files served from the
document root. `[cache.static.NAME]` sections add rules that are evaluated in
file order; the first matching rule wins, and the default applies when none
match. A rule matches when every configured selector matches: `prefix` uses
segment boundaries, while `extensions` compares case-insensitive filename
suffixes. Either selector may be omitted, but a rule needs at least one.

```ini
# Default: cache HTML and everything else for five minutes.
[cache.static]
max_age = 300
etag = true
last_modified = true
memory = true
memory_max_bytes = 1048576

# Fingerprinted assets can be cached forever.
[cache.static.assets]
prefix = /assets
extensions = css, js, png, svg, woff2
max_age = 31536000
public = true
immutable = true

# Account pages must revalidate on every use.
[cache.static.account]
prefix = /account
private = true
no_cache = true
```

| Field | Meaning |
| --- | --- |
| `prefix` | Path prefix matched on segment boundaries. Trailing slashes are ignored. Rules only. |
| `extensions` | Comma-separated, case-insensitive suffixes without a required dot. For example `css` matches `/app.CSS` and `tar.gz` matches `/backup.tar.gz`. Rules only. |
| `max_age` | `Cache-Control: max-age=N` client freshness lifetime in seconds. |
| `s_maxage` | Shared-cache freshness lifetime in seconds. |
| `public` | Adds `public` to `Cache-Control`. |
| `private` | Adds `private` to `Cache-Control`. Mutually exclusive with `public`. |
| `no_cache` | Adds `no-cache`, requiring revalidation before reuse. |
| `no_store` | Adds `no-store`, forbidding any stored copy. |
| `must_revalidate` | Adds `must-revalidate` once the response is stale. |
| `proxy_revalidate` | Adds `proxy-revalidate` for shared caches. |
| `stale_while_revalidate` | Background-refresh window in seconds. |
| `stale_if_error` | Error-fallback window in seconds. |
| `immutable` | States that the body will not change while fresh. |
| `etag` | Emits a strong `ETag` derived from file size and modification time and honors `If-None-Match`. Default: `false`. |
| `last_modified` | Emits `Last-Modified` and honors `If-Modified-Since`. Default: `false`. |
| `memory` | Keeps file bodies in the process cache. Default: `true`. |
| `memory_max_bytes` | Largest response body kept in memory. Omit for no limit. |

Directives render into one `Cache-Control` header only when at least one is
configured; otherwise static responses keep their historical no-header
behavior. `If-None-Match` uses weak comparison and suppresses
`If-Modified-Since` when present, as required by HTTP. A configured validator
produces a bodyless `304 Not Modified` with the same cache directives and
validators. `memory = false` or an exceeded `memory_max_bytes` disables only
server-side body reuse; it does not change client cache headers.

## Configure the proxy

Save the following as `ronfire.conf`:

```ini
[plugin.proxy.example]
route = /example
url = https://example.com/
content_type = text/html; charset=utf-8
cache_seconds = 60
timeout_seconds = 5
max_bytes = 1048576
```

```sh
./build/ronfire --root ./static --config ./ronfire.conf
```

From another terminal:

```sh
curl --unix-socket /tmp/ronfire.sock http://localhost/example
```

| Field | Required | Meaning |
| --- | --- | --- |
| `route` | Yes | Exact, case-sensitive local path beginning with `/`. Queries are ignored for route matching. |
| `url` | Yes | Fixed `http://` or `https://` upstream URL with a host and no user credentials. Include any upstream query in this value. |
| `content_type` | Yes | `Content-Type` of the successful local response. |
| `cache_seconds` | Yes | How long a successful body stays fresh in memory. Set to `0` to disable caching. |
| `revalidate` | No | `true` enables conditional GETs after expiry. Requires positive `cache_seconds`. Default: `false`. |
| `cache_control` | No | Complete downstream `Cache-Control` value. When set, it replaces the automatic `no-cache` emitted for `revalidate = true`. |
| `vary` | No | Downstream `Vary` value, such as `Accept-Encoding`. |
| `validators` | No | `true` exposes the cached upstream `ETag` and `Last-Modified` and answers matching client validators locally with `304`. Requires positive `cache_seconds`. Default: `false`. |
| `timeout_seconds` | Yes | Positive number of seconds for the upstream fetch, including redirects. DNS resolution is synchronous. |
| `max_bytes` | Yes | Positive maximum number of bytes accepted in the upstream body. |
| `content_disposition` | No | Optional `Content-Disposition`, such as `attachment; filename=example.html`. |
| `redirect_hosts` | No | Comma-separated list of allowed redirect hosts. Omit it to allow only the original upstream host. When supplied, the list replaces that default. |
| `auth_sha256` | No | Enables HTTP Basic authentication with a 64-digit SHA-256 verifier. See [protect a route](#protect-a-route-with-http-basic-authentication). |
| `auth_realm` | No | Optional challenge realm, up to 128 printable ASCII characters without quotes or backslashes. Requires `auth_sha256`; defaults to `restricted`. |

The plugin issues an upstream `GET` for either a local `GET` or `HEAD`. The
client's path, query, and headers aren't forwarded. ronfire builds the local
response from the fetched body and the configured headers, and applies `HEAD`
and range handling locally. HTTPS uses OpenSSL and its default trust paths.
The proxy follows up to ten redirects and checks each destination's hostname
against `redirect_hosts`.

Each route has its own in-memory cache entry. While fresh, the cached body
avoids an upstream fetch. Once it expires, ronfire tries the upstream again
and serves the stale body if the fetch fails. With no cached body to fall
back on, timeouts return `504 Gateway Timeout`; other upstream failures,
including rejected redirects and oversized responses, return
`502 Bad Gateway`.

For a file that can change between releases, set `revalidate = true` and
`cache_seconds = 15`. Fresh hits stay local. The first GET or HEAD after
15 seconds follows the redirect chain again, without a background poller.
Overlapping requests for that route share the refresh.
Ronfire sends `If-None-Match` (or
`If-Modified-Since` when only `Last-Modified` is available) **only to the
exact URL that supplied the cached body**. A `304` renews the cached body
for another 15 seconds. A changed URL or missing validator requires a full GET. A successful
download replaces the old body and validators together. `404` and `410` evict
the entry instead of serving a removed file. Other failures retain the stale
fallback. Local responses include `Cache-Control: no-cache` so clients check
again before reuse. This trades an upstream round trip for freshness.

Set `validators = true` to pass the cached upstream validators through to
clients. While the entry is fresh, a matching `If-None-Match` or
`If-Modified-Since` returns a local `304 Not Modified` without contacting the
upstream. After expiry the proxy refreshes as usual, and only the fresh
replacement can produce a local `304`. Upstream `304` handling is unchanged.
Use `cache_control` for an exact downstream policy and `vary` for representation
selection. For example:

```ini
[plugin.proxy.releases]
route = /releases/latest
url = https://example.test/releases/latest.json
content_type = application/json
cache_seconds = 60
cache_control = public, max-age=60, stale-if-error=86400
vary = Accept-Encoding
validators = true
timeout_seconds = 5
max_bytes = 1048576
```

An explicit `cache_control` always wins over the automatic `no-cache` emitted
by `revalidate = true`. The internal freshness window remains controlled by
`cache_seconds`; client directives do not extend or shorten it.

## Configure the reverse proxy

`reverse_proxy` is a separate plugin for forwarding ordinary HTTP requests to
one startup-configured `http://` or `https://` URL. It is not an open proxy:
the backend comes only from configuration, never from the request target or
headers. Unlike the cached `proxy` plugin, it sends the client's method, path,
query, headers, and body, and returns the upstream status, headers, and body
without following redirects or caching.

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
curl --unix-socket /tmp/ronfire.sock \
  -H 'Host: api.example.test' \
  -H 'Content-Type: application/json' \
  --data '{"ok":true}' \
  http://localhost/api/items?limit=10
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

| Field | Required | Meaning |
| --- | --- | --- |
| `prefix` | Yes | Case-sensitive local path prefix beginning with `/`. `/` is the catchall. Other values match only on segment boundaries, so `/api` matches `/api` and `/api/x`, not `/apix`. No trailing slash except `/`. |
| `host` | No | Exact virtual host. Matching is ASCII-case-insensitive and ignores an optional request port. Wildcards, ports in the configured value, and host-agnostic fallback from a mismatched host are not supported. Omit it for a host-agnostic route. |
| `url` | Yes | Fixed `http://` or `https://` origin with a hostname, IPv4/IPv6 address, or `localhost`, an optional numeric port, an optional base path, and an optional query. User information and fragments are rejected. |
| `timeout_seconds` | Yes | Positive upstream connect/head budget. In streaming mode the same value is also the per-chunk idle timeout; for a WebSocket upgrade it is the relay no-progress timeout. DNS resolution is synchronous. |
| `max_request_body_bytes` | Yes | Positive maximum decoded request body size. |
| `max_response_bytes` | Yes | Positive maximum decoded upstream body when buffering. Ignored when `streaming = true`; streaming memory is bounded per chunk instead. |
| `streaming` | No | Set to `true` to stream response bodies instead of buffering. Defaults to `false`. |
| `cache_control` | No | Replaces the upstream `Cache-Control` header on ordinary responses with this value. |
| `vary` | No | Replaces the upstream `Vary` header on ordinary responses with this value. |
| `auth_sha256` | No | Enables HTTP Basic authentication with a 64-digit SHA-256 verifier. See [protect a route](#protect-a-route-with-http-basic-authentication). |
| `auth_realm` | No | Optional challenge realm, up to 128 printable ASCII characters without quotes or backslashes. Requires `auth_sha256`; defaults to `restricted`. |

When `cache_control` or `vary` is set, the configured value replaces every
upstream occurrence of that field in both buffered and streaming responses.
Other upstream response fields pass through unchanged. Local gateway and
authentication errors are not cache-controlled by these fields.

Route selection is deterministic:

1. An exact plugin route owns its exact path and wins over every prefix.
2. Otherwise the longest matching prefix wins, measured on segment boundaries.
3. For equal prefixes, a route whose `host` matches wins over a host-agnostic
   route. A host-specific route does not match a missing or different `Host`.
4. Duplicate `(host, prefix)` pairs are configuration errors. The same prefix
   on different hosts is valid.

The HTTP/1.x parser fills `HttpRequest::authority` from an unambiguous `Host`
header. An HTTP/2 front end should map `:authority` into the same field before
dispatch; routing and the plugin do not depend on the wire protocol. Multiple
`Host` fields are treated as ambiguous and cannot select a host-specific route.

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
bodies are decoded and sent downstream with `Content-Length`. `HEAD`, `204`,
and `304` responses never wait for a body; `HEAD` and `304` preserve the
upstream representation `Content-Length`. Redirects are returned unchanged.
On the ordinary path, an upstream `101 Switching Protocols` is rejected with
`502`; a validated WebSocket handshake takes the upgrade path instead.

### Upstream connection reuse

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

### WebSocket upgrades

A valid RFC 6455 handshake on a `reverse_proxy` route is relayed to the fixed
origin and, when the backend accepts it, becomes a raw two-way byte tunnel:

- The route's `auth_sha256` gate runs before any upstream connection. A denied
  request receives `401` and the backend is not contacted. On an authenticated
  route the consumed `Authorization` field is stripped from the forwarded
  handshake; unprotected routes keep forwarding it.
- The request line uses the same origin base-path/query joining as ordinary
  requests. The client handshake fields are preserved, including
  `Sec-WebSocket-Protocol`, `Sec-WebSocket-Extensions`, `Upgrade`, and
  `Connection`; `Host` is replaced with the configured origin authority.
- The backend response head is validated. A non-`101` response is returned as
  an ordinary response. A valid `101` must carry the matching
  `Sec-WebSocket-Accept` and may select only offered subprotocols and
  top-level extension names.
- Downstream receives a locally built `101` with the computed
  `Sec-WebSocket-Accept` and the validated selections. Bytes already buffered
  after either handshake head are forwarded before new reads.
- The connection then relays bytes with bounded per-direction buffers. It is
  closed when both directions reach EOF, on relay error, or after
  `timeout_seconds` with no progress. It is never reused for another request.
  No WebSocket Close frame, ping/pong, frame parsing, or Close grace period is
  added.

Malformed or unsupported upgrade attempts keep the previous ordinary-path
behavior; they are not tunnelled. WebSocket upgrades are HTTP/1.x only:
HTTP/2 rejects `Connection` and `Upgrade` fields before dispatch and has no
extended `CONNECT` support.

See [`websocket.md`](websocket.md) for validation details and relay limits.

### Streamed responses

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

### Protect a route with HTTP Basic authentication

Both `proxy` and `reverse_proxy` accept the optional `auth_sha256` field.
Presence of the field makes that route require HTTP Basic credentials before
it reads a cached body or contacts an upstream. Omitting it preserves the
route's previous behavior, including forwarding `Authorization` on
`reverse_proxy` routes.

The verifier is SHA-256 over the exact decoded `username:password` bytes.
Each verified request performs one SHA-256 digest and a constant-time
comparison; no slow key-derivation work runs on the event loop. This fast
check is safe only because the password must be a generated high-entropy
token, not a human-chosen or reused password. Use a fresh 32-byte token (256
bits of entropy, rendered as 64 hexadecimal characters below) for each
route. Generate the token and its verifier without writing the token to shell
history:

```sh
token=$(openssl rand -hex 32)
printf '%s' "operator:$token" | openssl dgst -sha256 -r
```

Configure the resulting 64 hexadecimal digits and an optional realm:

```ini
[plugin.reverse_proxy.api]
host = api.example.test
prefix = /api
url = https://backend.example.test
timeout_seconds = 10
max_request_body_bytes = 1048576
max_response_bytes = 10485760
auth_realm = Private API
# Replace with the 64-digit output of the command above.
auth_sha256 = 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef
```

The token is the password half of the Basic credentials. Supply it through a
secret store or an environment-specific client configuration, for example:

```sh
curl --user "operator:$token" https://example.test/api/items
```

A request must carry exactly one `Authorization` field using the `Basic`
scheme. A missing, repeated, malformed, or non-matching field receives
`401 Unauthorized` with:

```http
WWW-Authenticate: Basic realm="Private API", charset="UTF-8"
Cache-Control: no-store
```

The upstream is not called for a denied request. On an authenticated
`reverse_proxy` request, the consumed `Authorization` field is removed before
forwarding; other end-to-end headers are unchanged. On an unprotected
`reverse_proxy` route, `Authorization` continues to be forwarded as before.
The same gate runs before a streaming upstream request is opened, and the
field is stripped before the request is sent.
The `proxy` plugin never forwarded client headers, and authentication remains
purely a local gate there.

Do not use this mode for low-entropy or reused passwords: there is no
salted password-hash work factor. If human passwords are required, keep
authentication in a dedicated ingress component that performs a slow password
KDF, or move users to high-entropy tokens.

HTTP Basic transmits credentials in a reversible encoding. Configure
authentication only on a TLS listener, behind a TLS-terminating reverse proxy
that preserves the field, or on a trusted Unix socket. Plain HTTP from an
untrusted network exposes both the username and token. This is per-route
protection, not a replacement for transport security or network access
controls.

Limitations:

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
- DNS resolution is synchronous on the event-loop thread.

See [`websocket.md`](websocket.md) for the WebSocket relay's framing and idle
timeout semantics.

## Add a compiled-in plugin

Keep your plugin in its own repository and pass its directory to
`RONFIRE_PLUGIN_DIRS`. Rebuild ronfire when the plugin changes.

Each plugin directory needs a `CMakeLists.txt` using the `ronfire_plugin()`
helper:

```cmake
ronfire_plugin(ronfire_hello_plugin
  SOURCES hello_plugin.cpp
  REGISTER ronfire_plugin_register_hello)
```

`SOURCES` and `REGISTER` are required. `REGISTER` must be a unique C
identifier, target names must be unique, and `LIBRARIES` optionally adds link
targets. The helper links `ronfire_routes` for the plugin API.

Implement `PluginFactory` from [`src/plugins.h`](../src/plugins.h):

- For a route, return a `PluginHandler` from `build()`.
- To observe requests without owning a route, return `true` from
  `observer_only()` and a `RequestObserver` from `build_observer()`.
  `observe()` runs on the serving thread when ronfire chooses a final
  response, including redirects and errors. Keep it fast. Each event includes
  the numeric TCP peer, `User-Agent`, the normalized host of an `http` or
  `https` `Referer`, and the raw `CF-Connecting-IP` and `CF-IPCountry` hints.
  The peer is empty for Unix sockets, and duplicate Cloudflare fields are
  dropped. Those two Cloudflare values are client-controlled: never use them
  for access control, routing, or rate limiting. The event excludes query
  strings, bodies, credentials, and all other headers. Nothing is collected
  when no observer is configured, and an event does not confirm delivery.

Register the factory under the name used in `[plugin.NAME.INSTANCE]`:

```cpp
extern "C" void ronfire_plugin_register_hello(
    ronfire::PluginRegistry& registry) {
  registry.register_plugin("hello", std::make_shared<HelloFactory>());
}
```

CMake generates the declarations and calls every registration function in list
order. [`examples/hello_plugin`](../examples/hello_plugin) is a working
`/hello` example.

Build from the ronfire tree. Paths may be relative or absolute and are
semicolon-separated:

```sh
cmake -S . -B build-plugins \
  -DCMAKE_BUILD_TYPE=Release \
  -DRONFIRE_PLUGIN_DIRS=examples/hello_plugin
cmake --build build-plugins --parallel
```

Every entry must contain a `CMakeLists.txt`; configuration fails otherwise.
Use a separate build tree per plugin set.

```ini
# ronfire-hello.conf
[plugin.hello.example]
route = /hello
message = Hello from the example plugin!
```

```sh
./build-plugins/ronfire --root ./static --config ./ronfire-hello.conf
curl --fail --unix-socket /tmp/ronfire.sock http://localhost/hello
```

Shared dispatch applies range and `HEAD` to ordinary responses. Override
`response_is_final()`, `host()`, or `is_prefix_route()` when needed.

[`src/plugins/proxy.cpp`](../src/plugins/proxy.cpp) shows a full built-in
plugin; [`tests/test_plugins.cpp`](../tests/test_plugins.cpp) shows registry
and config tests.

## Build a container image with plugins

[`docker/plugins.Dockerfile`](../docker/plugins.Dockerfile) compiles plugins
into the runtime image. The build context holds both checkouts, either as a
Git archive or as working copies:

```text
context/
  ronfire/   ronfire source root
  plugins/   one directory per plugin, each with a CMakeLists.txt
```

```sh
docker build -f context/ronfire/docker/plugins.Dockerfile \
  --build-arg RONFIRE_PLUGIN_DIRS=/src/plugins \
  --build-arg BUILD_JOBS=2 \
  --build-arg RONFIRE_VERSION="$(git -C ronfire describe --tags --always)" \
  --build-arg RONFIRE_REVISION="$(git -C ronfire rev-parse HEAD)" \
  -t ronfire:with-plugins context
```

`BUILD_JOBS` bounds compile parallelism and defaults to `1`, which keeps the
build inside small hosts; raise it on machines with more memory.

Paths are relative to the context root: `/src/plugins` is the whole plugin
directory, `/src/plugins/name` selects one entry inside it. The build fails
when `RONFIRE_PLUGIN_DIRS` is empty. `RONFIRE_VERSION`, `RONFIRE_REVISION`,
`PLUGIN_VERSION`, and `PLUGIN_REVISION` are optional labels that record what
went into the image.
