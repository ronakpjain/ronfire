# Configuration

Use `./ronfire.conf` in the working directory or pass `--config PATH`.
For listener flags and document roots, see [deployment](deployment.md).

| Section | Use it for | Example |
| --- | --- | --- |
| [`[cache.static]`](static.md#configure-static-caching) | Response headers and in-memory file caching | Give fingerprinted assets a long lifetime |
| [`[plugin.proxy.NAME]`](proxy.md) | Fetch a fixed URL with a local cache | Publish `/release.zip` |
| [`[plugin.reverse_proxy.NAME]`](reverse-proxy.md) | Forward a path prefix to an app | Send `/api` and `/api/items` to the same origin |

## File format

Each plugin instance needs a name. Use `[cache.static.NAME]` for ordered
overrides. Write one `key = value` per line. Blank lines and whole-line
comments starting with `#` or `;` are allowed. Names and keys can contain ASCII letters, digits,
underscores, and hyphens. Unknown plugins, fields, or cache keys and duplicate
instances, routes, fields, cache rules, or defaults are configuration errors.

## Route selection

1. An exact plugin route wins over every prefix for the same path.
2. Otherwise the longest matching prefix wins, measured on segment boundaries.
3. For equal prefixes, a route whose `host` matches wins over a host-agnostic
   route. A host-specific route does not match a missing or different `Host`.
4. Duplicate `(host, prefix)` pairs are configuration errors. The same prefix
   on different hosts is valid.

If no plugin matches, ronfire tries the [static site](static.md). HTTP/1.x
uses `Host`; HTTP/2 maps `:authority` to the request host. An ambiguous
host cannot select a host-specific route.

For example, an exact `/api/version` route beats a prefix `/api`.
The prefix matches `/api/users` but not `/apix`. A prefix of `/` catches
every otherwise unmatched path for that host, including static assets.

## Live reload

ronfire checks the configuration file once per second. A changed file is
parsed and validated completely before it replaces the active configuration,
so a syntax error or invalid route leaves the previous configuration serving.
Successful reloads apply to new connections and clear both the static response
cache and the plugin body cache. Existing keep-alive connections finish with the snapshot
they started with.

Command-line settings are fixed at startup: listeners, TLS identities,
redirect policy, and the document root still require a restart. On startup an
explicitly supplied file must be readable; the default `./ronfire.conf` may be
missing and is picked up if it appears later.

To verify a change, check the log for `Reloaded configuration` and make a new
connection with curl. `Configuration reload failed` means the previous rules
are still active. Correct the file and save it again. Removing the file also
leaves the previous rules active; save an empty file to remove all routes
and cache overrides.

## Protect a route with HTTP Basic authentication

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
curl --user "operator:$token" https://api.example.test/api/items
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

## Custom plugins

Plugins are compiled into the binary. Follow [plugin development](plugin-development.md)
to register a factory and build the example plugin.
