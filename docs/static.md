# Static sites

Point `--root` at a directory of public files. A [matching plugin](plugins.md#route-selection)
takes precedence over a file, even if the upstream fails.

## URL lookup

| Request path | Lookup relative to `--root` |
| --- | --- |
| `/` | `index.html` |
| `/guide/` | `guide/index.html` |
| `/guide` | `guide.html`, then `guide/index.html` |
| `/assets/site.css` | `assets/site.css` |

Routing ignores the query string. Static resolution excludes dot-prefixed
request components and `app.log`. When loading a configuration snapshot,
ronfire also excludes the canonical paths it can resolve for the config
file and configured private keys.

File contents refresh when the modification time or size changes. Successful
URL-to-file mappings live for the lifetime of the snapshot. Restart ronfire
after moving files or changing which file a URL should resolve to.

With the [sample site](../static/) on the default socket, try a header-only
request and then fetch the first 16 bytes:

```sh
curl -I --unix-socket /tmp/ronfire.sock http://localhost/hello
curl -i --unix-socket /tmp/ronfire.sock -H 'Range: bytes=0-15' http://localhost/hello
```

Expect `200` with no body for `HEAD` and `206` with `Content-Range` for
the second request. Paths that escape the document root, including through
symlinks, are rejected. Keep private keys and configuration outside the root.

## Configure static caching

The `[cache.static]` section sets the default policy for files served from the
document root. `[cache.static.NAME]` sections add rules that are evaluated in
file order; the first matching rule wins, and the default applies when none
match. A rule matches when every configured selector matches: `prefix` uses
segment boundaries, while `extensions` compares case-insensitive filename
suffixes on the request path. Either selector may be omitted, but a rule
needs at least one. A match selects the entire rule. Repeat any settings
you need from the default section, including validators and memory limits.

```ini
# Default: cache HTML and everything else for five minutes.
[cache.static]
max_age = 300
etag = true
last_modified = true
memory = true
memory_max_bytes = 1048576

# Fingerprinted assets can be cached for a year.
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

## HTTP limits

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
scheduling; see the [HTTP/2 guide](http2.md) for the complete supported
frame set.
