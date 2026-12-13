# Development

Start with the [build instructions](../README.md#quick-start). Install
GoogleTest before configuring CMake; without it CMake skips test registration.

## Run the tests

After building with GoogleTest available, run CTest from the repository
root. The smoke test also requires Bash and `curl`.

```sh
ctest --test-dir build --output-on-failure --no-tests=error
```

Configure with `-DBUILD_TESTING=OFF` for a binary-only build. You can still
run `bash tests/smoke.sh ./build/ronfire` directly.

## Generate the C++ reference

Run `doxygen Doxyfile` from the repository root. Open
`build/doxygen/html/index.html` to browse the server and example plugin.
The command fails on documentation warnings, including missing parameter
descriptions and broken references. Document ownership across coroutine
suspension, timeout units, and error returns alongside the declarations.

## Request path

[`src/server.cpp`](../src/server.cpp) wires the listeners and
[HTTP/2 connection handling](http2.md) to
[`src/handler.cpp`](../src/handler.cpp), which dispatches to the configured plugins
before falling back to the website. The build separates these responsibilities:

- `ronfire_runtime`: the single-threaded [coroutine scheduler and I/O](runtime.md).
- `ronfire_tls` and `ronfire_http`: TLS identities and session I/O, HTTP parsing
  and framing, HPACK, and downstream transport.
- `ronfire_reverse_proxy`: the built-in proxy plugins, using `ronfire_routes`
  for configuration and dispatch and `ronfire_http_client` for pooled upstream
  HTTP. The ACME adapter also uses that HTTP client.
- `ronfire_website`: [static file resolution and responses](../src/static_files.cpp),
  including indexes, MIME types, file caching, and range and HEAD handling.

See [`tests/`](../tests/) for test and benchmark code, the
[plugin guide](plugin-development.md) for extension points,
and the [ACME protocol guide](acme.md) for the client layers and
their current limits.

## Commits

Use a single-line commit message in the form `type(scope): describe the change`,
for example `docs(readme): clarify socket setup`. Leave the message body empty.
Enable the local `commit-msg` hook from the repository root:

```sh
git config --local core.hooksPath "$(git rev-parse --show-toplevel)/.githooks"
```
