# Plugin development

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
  `observe()` runs on the serving worker thread when ronfire chooses a final
  response, including redirects and errors, so it may be called concurrently
  across workers. Keep it fast and synchronized. Each event includes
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
```

In another terminal:

```sh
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
  plugins/
    hello/   plugin source including CMakeLists.txt
```

```sh
docker build -f context/ronfire/docker/plugins.Dockerfile \
  --build-arg RONFIRE_PLUGIN_DIRS=/src/plugins/hello \
  --build-arg BUILD_JOBS=2 \
  --build-arg RONFIRE_VERSION="$(git -C context/ronfire describe --tags --always)" \
  --build-arg RONFIRE_REVISION="$(git -C context/ronfire rev-parse HEAD)" \
  -t ronfire:with-plugins context
```

`BUILD_JOBS` bounds compile parallelism and defaults to `1`, which keeps the
build inside small hosts; raise it on machines with more memory.

The builder copies `context/plugins/` to `/src/plugins/`. List each plugin
explicitly, for example `--build-arg 'RONFIRE_PLUGIN_DIRS=/src/plugins/hello;/src/plugins/metrics'`.
CMake does not scan child directories. Omit the two `git` label arguments
when building from an archive without `.git`. The build fails
when `RONFIRE_PLUGIN_DIRS` is empty. `RONFIRE_VERSION`, `RONFIRE_REVISION`,
`PLUGIN_VERSION`, and `PLUGIN_REVISION` are optional labels that record what
went into the image.
