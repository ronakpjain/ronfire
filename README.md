# ronfire

[![CI](https://github.com/ronakpjain/ronfire/actions/workflows/ci.yml/badge.svg?branch=master)](https://github.com/ronakpjain/ronfire/actions/workflows/ci.yml)
[![Latest release](https://img.shields.io/github/v/release/ronakpjain/ronfire)](https://github.com/ronakpjain/ronfire/releases/latest)

**A Unix socket web server for static sites and fixed upstream routes.**

ronfire runs on Linux and macOS and is built with C++20. It listens on a Unix
socket by default, or directly on a TCP port with `--port`. Add a PEM
certificate and key to terminate TLS itself, or put a reverse proxy such as
Caddy in front.

[Quick start](#quick-start) · [Configuration](#configuration) ·
[Deployment](#deployment) · [Development](#development)

## Features

- **Static sites:** directory indexes, extensionless URLs, MIME types,
  configurable cache headers, validators, and in-memory file caching.
- **Listeners:** Unix stream socket by default, or a direct TCP port with
  `--port`.
- **TLS:** native HTTPS with PEM certificate chains and private keys, TLS 1.2
  or newer, ALPN, and Server Name Indication (SNI) selection across multiple
  configured hostnames. Every private key is excluded from static routing.
- **Redirects:** opt-in `308` redirects from the plaintext listener using an
  explicit, certificate-backed hostname allow-list.
- **HTTP:** HTTP/2 over TLS with multiplexed streams and flow control, plus
  HTTP/1.0 and HTTP/1.1 fallback, `GET` and `HEAD`, persistent connections,
  and single byte-range responses.
- **Upstream routes:** a cached fixed-destination plugin and a host/path
  reverse proxy for ordinary HTTP methods, with bounded bodies, HTTPS
  upstream verification, and opt-in per-route HTTP Basic authentication.
- **Live reload:** route, plugin, and static cache changes are detected and
  applied atomically to new connections without restarting.

## Quick start

Build with CMake 3.20 or newer, a C++20 compiler with coroutine support, and
OpenSSL. GoogleTest is optional; install it to run the test suite.

```sh
# Ubuntu 24.04
sudo apt-get update
sudo apt-get install build-essential cmake libssl-dev libgtest-dev curl
```

```sh
# macOS with Xcode Command Line Tools and Homebrew
brew install cmake openssl googletest
```

Clone the repository, build ronfire, and start it with the included sample site:

```sh
git clone https://github.com/ronakpjain/ronfire.git
cd ronfire
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build --parallel
./build/ronfire --root ./static
```

In another terminal, request the sample page over the socket:

```sh
curl --fail --unix-socket /tmp/ronfire.sock http://localhost/
```

To serve the same site directly on a TCP port instead, replace the socket
path with `--port`:

```sh
./build/ronfire --port 8080 --root ./static
curl --fail http://localhost:8080/
```

The TCP listener binds the wildcard address on all interfaces. Use a firewall
or a loopback-only reverse proxy when the site should not be reachable from
other hosts.

### HTTPS

Pass a PEM certificate chain and its matching private key with `--port`.
For a local self-signed certificate:

```sh
openssl req -x509 -newkey rsa:2048 -nodes -days 365 \
  -keyout key.pem -out cert.pem -subj '/CN=localhost' \
  -addext 'subjectAltName=DNS:localhost,IP:127.0.0.1'
./build/ronfire --port 8443 --tls-cert cert.pem --tls-key key.pem --root ./static
curl --fail --cacert cert.pem https://localhost:8443/
```

The certificate file may contain a chain, with the leaf first. The key must be
unencrypted PEM and match the certificate. TLS 1.2 is the minimum version.
ALPN offers `h2` first and then `http/1.1`; a client that does not offer `h2`,
or sends no ALPN extension, uses HTTP/1.x. The sample uses `--cacert` to
trust the local self-signed certificate while still verifying the hostname.
TLS and HTTP/2 are available only with `--port`, not the Unix socket.

Ask curl for HTTP/2 explicitly and confirm the negotiated version:

```sh
curl --cacert cert.pem --http2 -o /dev/null \
  -w 'HTTP/%{http_version} %{http_code}\n' https://localhost:8443/
```

To serve several hostnames from one listener, keep the default pair for clients
that send no SNI and add a repeatable `--tls-host` group for each hostname:

```sh
./build/ronfire --port 8443 \
  --tls-cert default.pem --tls-key default.key \
  --tls-host example.test --tls-cert example.pem --tls-key example.key \
  --tls-host www.example.test --tls-cert www.pem --tls-key www.key \
  --root ./static
```

The default pair must come before the first `--tls-host`. Each named identity
starts with `--tls-host NAME` and is completed by the following
`--tls-cert`/`--tls-key` pair. Names are exact DNS names: they are lowercased,
one trailing dot is removed, and wildcards or malformed labels are rejected.
The leaf certificate for a named identity must match its hostname. A client
that requests an unknown name falls back to the default certificate, or the
handshake fails when no default was configured.

When TLS is active on `--port`, `--http-port` adds a simultaneous plaintext TCP
listener. By default it serves the same routes over plain HTTP. Add
`--redirect-to-https` with one or more `--redirect-host` names to redirect
instead; without that flag the listener keeps serving normally. Both listeners
must bind successfully before ronfire accepts connections, so a port conflict
is reported at startup.

```sh
./build/ronfire --port 8443 --http-port 8080 \
  --tls-cert cert.pem --tls-key key.pem --root ./static
curl --fail http://localhost:8080/
curl --fail --insecure https://localhost:8443/
```

### HTTPS redirects

Redirects are opt-in and use an explicit allow-list. Each `--redirect-host`
must be an exact DNS name covered by a configured TLS certificate; startup
fails if a listed name is not served by the configured identities. Only a
single, valid `Host` header matching that list is redirected. The response is
`308 Permanent Redirect`, preserving the method, path, and query. The
configured `--port` is used in `Location` and omitted when it is 443.

```sh
./build/ronfire --port 8443 --http-port 8080 \
  --tls-cert example.pem --tls-key example.key \
  --redirect-to-https --redirect-host example.test \
  --root ./static
curl -sI -H 'Host: example.test' 'http://localhost:8080/a?x=1'
# Location: https://example.test:8443/a?x=1
```

Missing, repeated, malformed, or unconfigured `Host` values, including legacy
HTTP/1.0 requests without Host, receive 400 instead of a redirect. An arbitrary
client `Host` can never choose the redirect destination. Without
`--redirect-to-https`, the plaintext listener keeps serving content directly.

Native ACME is not implemented. A future HTTP-01 integration should bypass the
redirect only for the exact `/.well-known/acme-challenge/` prefix on the
plaintext listener and redirect every other request. No challenge path is
special-cased today.

Keep every private key outside the document root. ronfire also denies each
configured key's canonical path during static resolution, so a request for the
exact file returns 404, but not placing keys under `--root` is the primary
protection.

For a prebuilt Linux x86-64 binary, see the [latest release](https://github.com/ronakpjain/ronfire/releases/latest).

## Configuration

### Command line

```text
ronfire [socket-path] [--port PORT [--http-port PORT]]
        [--redirect-to-https --redirect-host NAME]...
        [--tls-cert PATH --tls-key PATH
         [--tls-host NAME --tls-cert PATH --tls-key PATH]...]
        [--root PATH] [--config PATH]
```

| Argument | Default | Description |
| --- | --- | --- |
| `socket-path` | `/tmp/ronfire.sock` | Unix socket to bind. Its parent directory must exist. Startup unlinks any existing entry at this path. |
| `--port PORT` | Off | Bind a TCP listener on this port instead of a Unix socket. The wildcard address accepts IPv6 and, through a dual-stack listener, IPv4 clients. |
| `--http-port PORT` | Off | Add a plaintext TCP listener beside the TLS listener on `--port`. Requires TLS and a different port. Both listeners bind before serving. |
| `--redirect-to-https` | Off | Redirect allowed plaintext requests to HTTPS with `308`. Requires `--http-port` and at least one `--redirect-host`. |
| `--redirect-host NAME` | Off | Repeatable exact hostname allowed to redirect. It must be covered by a configured TLS certificate. |
| `--tls-cert PATH` | Off | PEM certificate chain for HTTPS. Requires `--port` and `--tls-key`. Before the first `--tls-host`, this is the default identity; afterwards it belongs to the current hostname. |
| `--tls-key PATH` | Off | Unencrypted PEM private key matching the certificate. Keep it outside the document root. |
| `--tls-host NAME` | Off | Starts a repeatable named identity selected by exact SNI. Names are lowercased and one trailing dot is removed; wildcards and malformed names are rejected. |
| `--root PATH` | Current directory | Document root for static files. Use a directory containing only files intended for serving. |
| `--config PATH` | `./ronfire.conf` | Plugin and static cache configuration loaded at startup and watched for live reload. The default file is optional; an explicitly supplied file must be readable. |

Path and port options also accept `--option=VALUE`. A positional socket path
and `--port` are mutually exclusive. The default TLS pair must be supplied
together, and each `--tls-host` must be followed by a certificate and key.
Every `--redirect-host` must be covered by a configured certificate.

### Static files

| Request path | Lookup relative to `--root` |
| --- | --- |
| `/` | `index.html` |
| `/guide/` | `guide/index.html` |
| `/guide` | `guide.html`, then `guide/index.html` |
| `/assets/site.css` | `assets/site.css` |

Routing ignores the query string. Static resolution excludes dot-prefixed
request components, `app.log`, and the configuration file when it resolves
at startup. File contents refresh when the file's modification time or size
changes. Successful URL-to-file mappings persist until restart, so restart
ronfire after moving files or changing which file a URL should resolve to.

The same configuration file controls static cache headers, validators, and the
in-process body cache. `[cache.static]` sets defaults and
`[cache.static.NAME]` adds ordered path/extension rules:

```ini
[cache.static]
max_age = 300
etag = true
last_modified = true

[cache.static.assets]
prefix = /assets
extensions = css, js, png, woff2
max_age = 31536000
public = true
immutable = true
```

`ETag` and `Last-Modified` enable conditional `304` responses. `memory = false`
or `memory_max_bytes` limits only server-side reuse. Cache sections are hot
reloaded along with plugin routes; a successful reload clears both response
caches. See the
[plugin guide](docs/plugins.md#configure-static-caching) for every field,
selector, and precedence rule.

### Upstream routes

The `proxy` plugin maps an exact local path to a configured upstream URL
and takes precedence over static files. ronfire fetches the fixed URL
without forwarding the client's path, query, or headers. For HTTPS
upstreams, OpenSSL verifies the certificate chain; ronfire does not verify
the certificate's hostname. See the
[plugin guide](docs/plugins.md#configure-the-proxy) for a runnable config,
all supported fields, and cache and redirect behavior. Cached routes can
also emit an explicit downstream `Cache-Control`, a `Vary` value, and cached
upstream validators for local `304` responses.

The separate `reverse_proxy` plugin forwards ordinary HTTP requests to a
fixed origin selected by an optional exact `host` and a path `prefix`.
It preserves the client's method, path, query, headers, and bounded body,
then returns the upstream status, headers, and body without redirects or
caching. HTTPS upstreams verify both the certificate chain and hostname.
Both upstream plugins support opt-in per-route HTTP Basic authentication with
high-entropy tokens. Set `streaming = true` to forward Server-Sent Events and
other long-lived responses with early headers, bounded chunks, and HTTP/1.x or
HTTP/2 backpressure. See the
[reverse proxy guide](docs/plugins.md#configure-the-reverse-proxy) and the
[authentication guide](docs/plugins.md#protect-a-route-with-http-basic-authentication).

### HTTP limits

Requests are limited to 16 KiB of headers. HTTP/1.x allows 30 seconds to read
each complete header block; HTTP/2 requires a split header block to finish
within the same 30 seconds and caps a single encoded block at 64 KiB. By
default HTTP/1.x request bodies are unsupported: `Content-Length` and
`Transfer-Encoding` are rejected. A `reverse_proxy` route opts in to bounded
`Content-Length` and chunked bodies up to its configured limit. HTTP/2
likewise accepts bodies only for opt-in routes, buffering DATA up to the same
limit and honoring `content-length`, `END_STREAM`, padding-aware flow control,
and the request idle timeout; legacy routes still receive 400 for a body.
HTTP/2 allows up to 100 concurrent client streams and keeps separate
connection and per-stream flow-control windows.

HTTP/1.1 connections persist by default; HTTP/1.0 requires
`Connection: keep-alive`. `Connection: close` takes priority in either version.
A valid single range on a `200 OK` response yields `206 Partial Content`.
Invalid or unsatisfiable ranges yield `416 Range Not Satisfiable`. `HEAD`
returns headers without the body. HTTP/2 adds no server push or PRIORITY
scheduling; see the [HTTP/2 guide](docs/http2.md) for the complete supported
frame set.

## Deployment

### Caddy

With ronfire running on `/tmp/ronfire.sock`, start Caddy using the included
[Caddyfile](Caddyfile).

```sh
caddy run --config Caddyfile
```

Open `https://localhost` from a client that trusts Caddy's local CA. The
Caddy process needs permission to connect to the socket. If you change the
socket path, update Caddy's `reverse_proxy` address to match:
`unix//absolute/path/to/ronfire.sock`.

### Docker

On Linux with Docker Engine, build the image and bind-mount a directory for
the Unix socket. Run these commands from the repository root:

```sh
socket_dir=$(mktemp -d /tmp/ronfire-docker.XXXXXX)
docker build -t ronfire .
docker run --rm -d --name ronfire \
  --mount "type=bind,source=$PWD/static,target=/app,readonly" \
  --mount "type=bind,source=$socket_dir,target=/run/ronfire" \
  ronfire /run/ronfire/ronfire.sock --root /app
```

Once the socket appears, try a request and then stop the container:

```sh
curl --unix-socket "$socket_dir/ronfire.sock" http://localhost/
docker stop ronfire
rm -f "$socket_dir/ronfire.sock"
rmdir "$socket_dir"
```

To load plugins in the container, mount the config file read-only and pass
its container path with `--config`.

## Development

After building with GoogleTest available, run CTest from the repository
root. The smoke test also requires Bash and `curl`.

```sh
ctest --test-dir build --output-on-failure --no-tests=error
```

Configure with `-DBUILD_TESTING=OFF` for a binary-only build. You can still
run `sh tests/smoke.sh ./build/ronfire` directly.

[`src/server.cpp`](src/server.cpp) wires the listeners and
[HTTP/2 connection handling](docs/http2.md) to
[`src/handler.cpp`](src/handler.cpp), which dispatches to the configured plugins
before falling back to the website. The build separates these responsibilities:

- `ronfire_runtime`: the single-threaded [coroutine scheduler and I/O](docs/runtime.md).
- `ronfire_tls` and `ronfire_http`: TLS identities and session I/O, HTTP parsing
  and framing, HPACK, and downstream transport.
- `ronfire_reverse_proxy`: the built-in proxy plugins, using `ronfire_routes`
  for configuration and dispatch and `ronfire_http_client` for pooled upstream
  HTTP. The ACME adapter also uses that HTTP client.
- `ronfire_website`: [static file resolution and responses](src/static_files.cpp),
  including indexes, MIME types, file caching, and range and HEAD handling.

See [`tests/`](tests/) for test and benchmark code, the
[plugin guide](docs/plugins.md#add-a-compiled-in-plugin) for extension points,
and the [ACME protocol guide](docs/acme.md) for the offline client layers and
their current limits.

Use a single-line commit message in the form `type(scope): describe the change`,
for example `docs(readme): clarify socket setup`. Leave the message body empty.
Enable the local `commit-msg` hook from the repository root:

```sh
git config --local core.hooksPath "$(git rev-parse --show-toplevel)/.githooks"
```
