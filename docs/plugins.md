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
