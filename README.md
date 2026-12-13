# ronfire

[![CI](https://github.com/ronakpjain/ronfire/actions/workflows/ci.yml/badge.svg?branch=master)](https://github.com/ronakpjain/ronfire/actions/workflows/ci.yml)
[![Latest release](https://img.shields.io/github/v/release/ronakpjain/ronfire)](https://github.com/ronakpjain/ronfire/releases/latest)

ronfire is a C++20 web server for Linux and macOS. Serve static files, cache
a remote file at a local URL, or forward part of a site to an application.
One process handles connections on a single coroutine event loop.

The default listener is a Unix socket. Use TCP for direct HTTP or HTTPS,
including HTTP/2 over TLS. Reverse proxy routes also support Server-Sent
Events and HTTP/1.1 WebSocket upgrades.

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

From a fresh checkout:

```sh
git clone https://github.com/ronakpjain/ronfire.git
cd ronfire
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build --parallel
./build/ronfire --root ./static
```

Leave the server running. In another terminal, request the sample page:

```sh
curl --fail --unix-socket /tmp/ronfire.sock http://localhost/
```

To open the site in a browser, stop the server with Ctrl-C and run:

```sh
./build/ronfire --port 8080 --root ./static
```

Visit [http://localhost:8080/](http://localhost:8080/). **TCP listens on all
interfaces.** Keep the Unix socket if only a local proxy should reach ronfire.

For a prebuilt Linux x86-64 binary, see the [latest release](https://github.com/ronakpjain/ronfire/releases/latest).

## Serve a site and an API

Suppose an app already serves `/api/items` on port 9000. Save this as
`ronfire.conf` in the directory where you started ronfire:

```ini
[plugin.reverse_proxy.api]
prefix = /api
url = http://127.0.0.1:9000
timeout_seconds = 10
max_request_body_bytes = 1048576
max_response_bytes = 10485760
```

After the next reload check (about one second), try a fresh connection:

```sh
curl -i 'http://localhost:8080/api/items?limit=10'
```

The app receives `/api/items?limit=10`. The prefix stays in the path.
`/` and `/apiary` still go to the static site. If the app is offline,
`/api/items` returns a gateway error rather than a static file.

## Documentation

| Task | Guide |
| --- | --- |
| Choose a listener, configure TLS and redirects, run Caddy or Docker | [Deployment](docs/deployment.md) |
| Match URLs to files, set cache headers, handle ranges | [Static sites](docs/static.md) |
| Choose a route, reload configuration, require Basic auth | [Configuration](docs/plugins.md) |
| Fetch one fixed URL and revalidate cached content | [Cached proxy](docs/proxy.md) |
| Forward an API, stream events, or upgrade a connection | [Reverse proxy](docs/reverse-proxy.md) · [WebSockets](docs/websocket.md) |
| Run tests, find the code, or add a plugin | [Development](docs/development.md) · [Plugin development](docs/plugin-development.md) |
| Understand connection handling and certificate support | [Runtime](docs/runtime.md) · [HTTP/2](docs/http2.md) · [ACME](docs/acme.md) |
