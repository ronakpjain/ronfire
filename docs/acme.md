# ACME protocol client

This document describes the in-tree ACME building blocks. The code is an
RFC 8555 client library with an injected HTTP transport and an injected
HTTP-01 publisher. It does not contact a certificate authority on its own,
store account state on disk, run a renewal scheduler, or expose a CLI.

The implementation is split into four layers:

- [`src/acme/json.h`](../src/acme/json.h): a bounded JSON parser for ACME
  control messages.
- [`src/acme/transport.h`](../src/acme/transport.h): the asynchronous HTTP
  transport interface and buffered request/response types.
- [`src/acme/http01.h`](../src/acme/http01.h): HTTP-01 key authorization and
  the borrowed publisher interface.
- [`src/acme/client.h`](../src/acme/client.h): directory discovery, nonce and
  account management, orders, authorizations, challenges, finalize, and
  certificate download.

The ES256 key, JWK, JWS, and CSR primitives are in
[`src/acme/crypto.h`](../src/acme/crypto.h).

## Protocol coverage

Implemented:

- Directory retrieval and required endpoint validation (`newNonce`,
  `newAccount`, `newOrder`), plus validation of optional `revokeCert` and
  `keyChange` URLs when present.
- `newNonce` with `HEAD` and Replay-Nonce capture.
- `newAccount` with a protected-header JWK, optional contact URIs, terms
  agreement, and `onlyReturnExisting`.
- `newOrder` with DNS identifiers.
- Order and authorization retrieval with POST-as-GET (an empty JWS payload).
- HTTP-01 challenge response publication through an injected publisher,
  authorization polling, and token revocation on every exit path.
- Finalize with a DER CSR encoded as base64url in the JWS payload.
- Order polling and PEM certificate-chain retrieval with `GET`.
- Bounded `badNonce` retries using the response nonce or a fresh `newNonce`
  request.
- Absolute HTTPS endpoint checks with a same-origin policy relative to the
  directory.
- ES256 signing with a fixed-width P-256 JWK, RFC 7638 thumbprint, and raw
  `R||S` JWS signatures.

Not implemented here:

- Account key persistence, account lookup by external account binding, or
  external account binding itself.
- DNS-01, TLS-ALPN-01, or other challenge types.
- Revocation, key rollover, orders with `notBefore`/`notAfter`, or
  authorization deactivation.
- Renewal scheduling, certificate storage, deployment, CLI integration, or
  live server state.
- A concrete network transport adapter. Tests use a fake transport and never
  open sockets or contact a CA.
- Automatic redirect following. Redirects are intentionally left to a future
  layer because following them blindly would bypass the endpoint origin policy.

The existing `upstream::perform` HTTP/1.1 client is a candidate for a later,
separate transport adapter. It is not wired into this layer, so protocol tests
remain offline and deterministic.

## Security and origin policy

Every URL used by the client must be an absolute, lowercase-HTTPS URL:

- No `http://`, user information, fragment, backslash, whitespace, or control
  bytes are accepted.
- The host must be a DNS name or a bracketed IPv6 literal; a port must be
  numeric and in range.
- The canonical origin is `https://host` with the default port 443 omitted.
- Directory endpoints and all URLs returned in accounts, orders,
  authorizations, challenges, finalize responses, and certificate objects must
  share the directory origin.
- Redirects are not followed by the protocol layer.

Replay-Nonces are single-use. Each POST consumes the current nonce and adopts
the next valid `Replay-Nonce` response header. A `badNonce` problem is retried
only up to the configured bound and then fails with a nonce error.

The client never writes nonce, key, account, or challenge values with ad-hoc
string interpolation. Payloads are built with explicit JSON escaping, and JWS
bodies contain only base64url fields.

## HTTP-01 publication

The protocol layer is provider-neutral and listener-neutral. A publisher
implementation receives:

- the exact base64url challenge token, and
- the key authorization `token || "." || base64url(SHA-256(canonical JWK))`.

It must make that body available at the exact RFC 8555 path
`/.well-known/acme-challenge/<token>` for the CA to fetch. The same interface
can back a plaintext listener, an HTTPS listener, or a shared internal store.
If a deployment edge forces HTTPS or follows redirects, the challenge path must
still be reachable through that path, or a staging host without the forced
behavior must be used. The client itself does not make assumptions about
listeners, proxies, or edge configuration.

The token alphabet and length are validated before publication so a hostile
server cannot inject path components or oversized values. The client revokes
the token after the authorization becomes valid or invalid, and on timeout or
transport failure.

## Bounds

Defaults are intentionally finite:

| Bound | Default |
| --- | --- |
| JSON body | 64 KiB |
| JSON nesting depth | 16 |
| JSON values | 1024 |
| Certificate chain body | 1 MiB |
| Per-request deadline | 30 seconds |
| Polling deadline | 120 seconds |
| Poll attempts | 30 |
| Poll interval | 1 second |
| `badNonce` retries | 2 |
| URL length | 4096 bytes |
| Replay-Nonce length | 1024 bytes |
| HTTP-01 token length | 1024 bytes |

The parser rejects duplicate object keys, trailing content, malformed escapes,
invalid numbers, over-limit input, and excessive nesting. Response body limits
are checked by the client in addition to the transport contract.

## Testing

[`tests/test_acme_protocol.cpp`](../tests/test_acme_protocol.cpp) scripts a
complete mocked workflow using reserved generic hostnames: directory,
`newNonce`, account creation, order creation, authorization and challenge
polling, finalize, order polling, and certificate download. Every POST is
parsed and its ES256 signature is verified with OpenSSL. Follow-up tests cover
badNonce retry and exhaustion, transport timeout mapping, missing nonces,
cross-origin URLs, malformed JSON, HTTP problem documents, invalid
authorizations, polling bounds, publisher failure, and certificate body
validation.
