# Deployment

Run these examples from the repository root after [building ronfire](../README.md#quick-start).
Each server command runs in the foreground. Run client commands in a second
terminal and stop the previous server before reusing its port or socket.

| If you want… | Start with |
| --- | --- |
| A local front end to handle HTTPS | [Unix socket and Caddy](#caddy) |
| Plain HTTP on all interfaces | `./build/ronfire --port 8080 --root ./static` |
| ronfire to terminate TLS | [HTTPS](#https) |
| HTTP clients to switch to HTTPS | [HTTPS redirects](#https-redirects) |
| A container sharing a socket with the host | [Docker](#docker) |

## Command line

```text
ronfire [socket-path] [--root PATH] [--config PATH]
ronfire --port PORT [--root PATH] [--config PATH]
        [--tls-cert PATH --tls-key PATH]
        [--tls-host NAME --tls-cert PATH --tls-key PATH]...
        [--http-port PORT [--redirect-to-https --redirect-host NAME ...]]
        [--threads N] [--io-uring]
```

| Argument | Default | Description |
| --- | --- | --- |
| `socket-path` | `/tmp/ronfire.sock` | Unix socket to bind. Its parent directory must exist. Startup unlinks any existing entry at this path. |
| `--port PORT` | Off | Listen on all interfaces. ronfire tries dual-stack IPv6 first and falls back to IPv4. |
| `--http-port PORT` | Off | Add a plaintext TCP listener beside the TLS listener on `--port`. Requires TLS and a different port. Both listeners bind before serving. |
| `--redirect-to-https` | Off | Redirect allowed plaintext requests to HTTPS with `308`. Requires `--http-port` and at least one `--redirect-host`. |
| `--redirect-host NAME` | Off | Repeatable exact hostname allowed to redirect. It must be covered by a configured TLS certificate. |
| `--tls-cert PATH` | Off | PEM certificate chain for HTTPS. Requires `--port` and `--tls-key`. Before the first `--tls-host`, this is the default identity; afterwards it belongs to the current hostname. |
| `--tls-key PATH` | Off | Unencrypted PEM private key matching the certificate. Keep it outside the document root. |
| `--tls-host NAME` | Off | Starts a repeatable named identity selected by exact SNI. Names are lowercased and one trailing dot is removed; wildcards and malformed names are rejected. |
| `--root PATH` | Current directory | Document root for static files. Use a directory containing only files intended for serving. |
| `--io-uring` | Off | Experimental Linux `io_uring` batching backend (ignored on macOS). Requires a kernel with `io_uring` enabled. |
| `--threads N` | `2` | Number of event-loop worker threads; `0` uses the detected core count (capped at 32), and `1` keeps a single worker. Accepted connections are distributed round-robin and each stays on one worker. More workers help CPU-heavy TLS/proxy loads but can add kernel readiness contention on I/O-bound traffic. |
| `--config PATH` | `./ronfire.conf` | Plugin and static cache configuration loaded at startup and watched for live reload. The default file is optional; an explicitly supplied file must be readable. |

Path and port options also accept `--option=VALUE`. A positional socket path
and `--port` are mutually exclusive. The default TLS pair must be supplied
together, and each `--tls-host` must be followed by a certificate and key.
Every `--redirect-host` must be covered by a configured certificate.
Ports accept one to five decimal digits from `0` through `65535`. Port `0`
requests an OS-assigned port; redirects require a fixed HTTPS port.

## HTTPS

Pass a PEM certificate chain and its matching private key with `--port`.
For a local self-signed certificate:

```sh
openssl req -x509 -newkey rsa:2048 -nodes -days 365 \
  -keyout key.pem -out cert.pem -subj '/CN=localhost' \
  -addext 'subjectAltName=DNS:localhost,IP:127.0.0.1'
./build/ronfire --port 8443 --tls-cert cert.pem --tls-key key.pem --root ./static
```

In another terminal:

```sh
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
```

```sh
curl --fail http://localhost:8080/
curl --fail --cacert cert.pem https://localhost:8443/
```

## HTTPS redirects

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
```

```sh
curl -sI -H 'Host: example.test' 'http://localhost:8080/a?x=1'
# Location: https://example.test:8443/a?x=1
```

Missing, repeated, malformed, or unconfigured `Host` values, including legacy
HTTP/1.0 requests without Host, receive 400 instead of a redirect. An arbitrary
client `Host` can never choose the redirect destination. Without
`--redirect-to-https`, the plaintext listener keeps serving content directly.

ronfire does not issue or renew certificates at startup. Supply PEM files
and restart after replacing them, or terminate TLS with Caddy. The
[ACME library](acme.md) is not wired into the listeners. Redirects apply
to challenge paths too.

Keep every private key outside the document root. ronfire also denies each
configured key's canonical path during static resolution, so a request for the
exact file returns 404, but not placing keys under `--root` is the primary
protection.

## Caddy

With ronfire running on `/tmp/ronfire.sock`, start Caddy using the included
[Caddyfile](../Caddyfile).

```sh
caddy run --config Caddyfile
```

Open `https://localhost` from a client that trusts Caddy's local CA. The
Caddy process needs permission to connect to the socket. If you change the
socket path, update Caddy's `reverse_proxy` address to match:
`unix//absolute/path/to/ronfire.sock`.

## Docker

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

For an image with external plugins, see [the plugin build guide](plugin-development.md#build-a-container-image-with-plugins).
