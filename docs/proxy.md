# Cached proxy

Use `proxy` to publish one remote resource at an exact local path. For
client-specific responses or an API, use [reverse_proxy](reverse-proxy.md).

**HTTPS:** this plugin validates the certificate chain but does not verify
the upstream hostname. The reverse proxy checks both.

## Example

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

## Fields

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
| `auth_sha256` | No | Enables HTTP Basic authentication with a 64-digit SHA-256 verifier. See [protect a route](plugins.md#protect-a-route-with-http-basic-authentication). |
| `auth_realm` | No | Optional challenge realm, up to 128 printable ASCII characters without quotes or backslashes. Requires `auth_sha256`; defaults to `restricted`. |

## Fetch and redirect policy

The plugin issues an upstream `GET` for either a local `GET` or `HEAD`. The
client's path, query, and headers aren't forwarded. ronfire builds the local
response from the fetched body and the configured headers, and applies `HEAD`
and range handling locally. HTTPS uses OpenSSL and its default trust paths.
The proxy follows up to ten redirects and checks each destination's hostname
against `redirect_hosts`.

## Expiry and revalidation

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
