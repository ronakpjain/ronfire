# ronfire

ronfire is a C++20 HTTP/1.x origin server for Linux and macOS. It serves static
files and can expose a fixed HTTP or HTTPS upstream at a local route. It
listens on a Unix domain socket, so clients can connect directly over the
socket or through a front end such as Caddy.

## Build and run

You'll need CMake 3.20 or later, a C++20 compiler with coroutine support, and
OpenSSL development headers and libraries. Install GoogleTest to build the
test suite; the integration smoke test also uses Bash and `curl`.

```sh
# Ubuntu
sudo apt-get install build-essential cmake libssl-dev libgtest-dev curl

# macOS (with Xcode Command Line Tools and Homebrew)
brew install cmake openssl googletest
```

```sh
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build --parallel
./build/ronfire --root ./static
```

From another terminal, request the bundled example page:

```sh
curl --unix-socket /tmp/ronfire.sock http://localhost/
```

### Command-line options

```text
ronfire [socket-path] [--root PATH] [--config PATH]
```

| Argument | Default | Purpose |
| --- | --- | --- |
| `socket-path` | `/tmp/ronfire.sock` | Unix socket to bind. The parent directory must already exist. ronfire removes any existing entry at this path before binding. |
| `--root PATH` | `.` | Directory containing the files to serve. |
| `--config PATH` | `ronfire.conf` in the working directory | Plugin configuration read at startup. The default file is optional; an explicitly supplied file must be readable. |

Both options also accept `--option=PATH`. For fixed-target proxy configuration,
see the [plugin guide](docs/plugins.md).

## Request and file handling

- ronfire accepts `GET` and `HEAD` over HTTP/1.0 and HTTP/1.1. It rejects
  requests with `Content-Length` or `Transfer-Encoding`, limits request
  headers to 16 KiB, and allows 30 seconds to read each complete header block.
- HTTP/1.1 connections persist by default. HTTP/1.0 requires an explicit
  `Connection: keep-alive`. `Connection: close` takes priority in either version.
- `HEAD` returns headers without a body. A valid single byte range on a
  successful response yields `206 Partial Content`; invalid or unsatisfiable
  ranges yield `416 Range Not Satisfiable`.
- The query string is excluded from routing. Exact plugin routes take
  precedence over static files.
- Static `/` serves `index.html`; `/guide/` serves `guide/index.html`;
  `/guide` tries `guide.html` and then `guide/index.html`. A path with an
  extension addresses the file directly.
- Static paths are resolved under the document root. Dot-prefixed path
  components, `app.log`, and the loaded configuration file are excluded.
  Use a dedicated document root containing only files intended for serving.
- Successful path lookups are cached for the life of the process. File bodies
  are cached in memory and refreshed when the file's modification time or size
  changes. Restart after moving files or changing which file a URL resolves to.

## Deployment

### Caddy

With ronfire running on `/tmp/ronfire.sock`, start Caddy using the checked-in
[Caddyfile](Caddyfile):

```sh
caddy run --config Caddyfile
```

The example serves `https://localhost` using Caddy's local CA. The client
must trust that CA, and the Caddy process must have permission to connect to
the Unix socket. For a different socket path, update the `reverse_proxy`
target to match (`unix//absolute/path/to/ronfire.sock`).

### Docker

Build the binary-only image and share its Unix socket with a host client or
reverse proxy. Run from the repository root:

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

Unix socket sharing with a host client requires a Docker setup that supports
Unix sockets across bind mounts, such as Docker Engine on Linux. To enable
plugins, mount the config file read-only and pass its container path with
`--config`.

## Development

```sh
ctest --test-dir build --output-on-failure --no-tests=error
```

CTest discovers individual GoogleTest cases and runs an end-to-end Unix
socket smoke test. If GoogleTest is missing, CMake reports that tests are
disabled. Pass `-DBUILD_TESTING=OFF` when configuring a binary-only build;
you can still run `sh tests/smoke.sh ./build/ronfire` directly.

| Path | Responsibility |
| --- | --- |
| [`src/main.cpp`](src/main.cpp), [`src/server.cpp`](src/server.cpp) | Process startup, connection handling, and request dispatch |
| [`src/cli.cpp`](src/cli.cpp), [`src/transport.cpp`](src/transport.cpp) | Command-line parsing and Unix socket I/O |
| [`src/http.cpp`](src/http.cpp), [`src/static_files.cpp`](src/static_files.cpp) | HTTP parsing and response finalization, static path resolution and caching |
| [`src/runtime/`](src/runtime/) | Single-threaded `poll()` event loop and coroutine I/O; DNS and file reads are synchronous |
| [`src/plugins.cpp`](src/plugins.cpp), [`src/plugins/proxy.cpp`](src/plugins/proxy.cpp) | Plugin registration, configuration, and upstream requests |
| [`tests/`](tests/) | Unit and integration coverage, smoke test, and local benchmark scripts |

Use `type(scope): describe the change` for commit subjects, such as
`fix(proxy): handle upstream timeouts`.
