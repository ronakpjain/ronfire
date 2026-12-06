# Compiled-in plugins

ronfire loads plugin instances from an INI-style config file at startup.
Plugins are compiled into the server; `proxy` is the built-in plugin. Use
`[plugin.NAME.INSTANCE]` for each instance and `key = value` for its fields.
Blank lines and whole-line comments starting with `#` or `;` are allowed.
Names and keys can contain ASCII letters, digits, underscores, and hyphens.
Unknown plugins or fields and duplicate instances, routes, or fields are
configuration errors. Restart ronfire to apply changes.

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
| `timeout_seconds` | Yes | Positive number of seconds for the upstream fetch, including redirects. DNS resolution is synchronous. |
| `max_bytes` | Yes | Positive maximum number of bytes accepted in the upstream body. |
| `content_disposition` | No | Optional `Content-Disposition`, such as `attachment; filename=example.html`. |
| `redirect_hosts` | No | Comma-separated list of allowed redirect hosts. Omit it to allow only the original upstream host. When supplied, the list replaces that default. |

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
| `timeout_seconds` | Yes | Positive readiness budget for one upstream request. DNS resolution is synchronous. |
| `max_request_body_bytes` | Yes | Positive maximum decoded request body size. |
| `max_response_bytes` | Yes | Positive maximum decoded upstream response body size. |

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
- `Transfer-Encoding`, `Connection`, `Keep-Alive`, `Proxy-*`, `TE`, `Trailer`,
  and `Upgrade` are never forwarded. WebSocket upgrades and `CONNECT` tunnels
  are not supported.
- A fixed origin is always used; request targets are origin-form paths and
  cannot select a different host.

Responses preserve the upstream status code, reason phrase, end-to-end
headers, repeated headers such as `Set-Cookie`, and body. Chunked upstream
bodies are decoded and sent downstream with `Content-Length`. `HEAD`, `204`,
and `304` responses never wait for a body; `HEAD` and `304` preserve the
upstream representation `Content-Length`. Redirects are returned unchanged.
Upstream `101 Switching Protocols` is rejected with `502`.

HTTPS upstreams verify both the certificate chain and peer hostname against
OpenSSL's default trust store. There is no option to disable verification.

Limitations:

- Requests and responses are fully buffered; there is no streaming.
- There is no automatic retry, connection reuse, caching, compression
  handling, or redirect following.
- HTTP/1.1 is used to the upstream; HTTP/2 upstreams are not supported.
- HTTP Basic authentication, path rewriting, and WebSocket proxying are not
  part of this plugin. Do not expose an admin backend that relied on a front
  proxy's authentication until replacement authentication is configured.
- DNS resolution is synchronous on the event-loop thread.

## Add a compiled-in plugin

1. Implement `PluginFactory` and `PluginHandler` from
   [`src/plugins.h`](../src/plugins.h). The factory validates the fields for
   one instance and returns a handler. The handler exposes an exact route and
   returns a buffered `HttpResponse` from its `dispatch()` coroutine.
2. Add the implementation to `ronfire_lib` in
   [`CMakeLists.txt`](../CMakeLists.txt) and register the factory by name in
   `PluginRegistry::with_builtins()` in [`src/plugins.cpp`](../src/plugins.cpp).
3. Rebuild the server and configure an instance using
   `[plugin.NAME.INSTANCE]`. The server dispatches matching requests to the
   handler before it attempts static file resolution. The shared dispatch
   code applies range and `HEAD` handling to the handler's response.

[`src/plugins/proxy.cpp`](../src/plugins/proxy.cpp) shows how the built-in
factory and handler work. [`tests/test_plugins.cpp`](../tests/test_plugins.cpp)
shows how to exercise a factory through the registry and route configuration.
