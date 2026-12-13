# WebSocket upgrades

Use a [reverse proxy route](reverse-proxy.md#example) with a WebSocket
backend. The client must send an HTTP/1.1 `GET` with WebSocket version `13`.
There is no separate upgrade flag. [Handshake validation](../src/websocket.cpp)
and the [byte relay](../src/tunnel.cpp) run on the HTTP/1.x connection loop, so a
valid upgrade becomes a two-way byte tunnel after authentication and both
handshakes succeed.

Use WebSocket routes only on a secure transport such as TLS or a trusted Unix
socket when the selected backend or credentials are private.

## Request classification

```cpp
const auto validation = ronfire::websocket::ValidateRequest(request);
switch (validation.kind) {
  case ronfire::websocket::RequestKind::OrdinaryHttp:
    // Continue with the normal route handling path.
    break;
  case ronfire::websocket::RequestKind::WebSocketUpgrade:
    // Forward the handshake using validation.offer.
    break;
  case ronfire::websocket::RequestKind::MalformedUpgrade:
    // Reject locally, or keep the route's existing ordinary-path behavior.
    break;
  case ronfire::websocket::RequestKind::UnsupportedUpgrade:
    // Reject or answer with an explicit upgrade-required response.
    break;
}
```

A valid offer contains:

- `key`: the canonical 16-byte `Sec-WebSocket-Key` text.
- `subprotocols`: offered subprotocol tokens in order.
- `extensions`: the raw offered extension list.
- `extension_names`: parsed top-level extension names.

`ComputeAccept(key)` returns the RFC 6455 `Sec-WebSocket-Accept` value.

## Backend response validation

```cpp
const auto response = ronfire::websocket::ValidateResponse(
    validation.offer.value(), upstream_status, upstream_headers,
    /*body_present=*/false);
switch (response.kind) {
  case ronfire::websocket::ResponseKind::NotSwitchingProtocols:
    // Relay the ordinary upstream response unchanged.
    break;
  case ronfire::websocket::ResponseKind::Accepted:
    // Emit a 101 using response.accepted->accept and the selected optional
    // subprotocol/extensions, then start a byte relay.
    break;
  case ronfire::websocket::ResponseKind::Malformed:
  case ronfire::websocket::ResponseKind::Unsupported:
    // Treat as a failed gateway upgrade.
    break;
}
```

A `101` is accepted only when it has exactly one `websocket` upgrade token,
`Connection: Upgrade`, the matching `Sec-WebSocket-Accept`, no body, a selected
subprotocol that was offered case-sensitively, and extension selections whose
top-level names were offered. Extension text is returned unchanged so a
byte-preserving relay can retain its semantics.

## Reverse-proxy behavior

A `reverse_proxy` route handles a WebSocket request as follows:

1. The route's Basic authentication gate runs first. A denied request receives
   the normal `401` challenge and never opens an upstream connection.
2. `ValidateRequest` classifies the local request. Ordinary requests, malformed
   upgrade attempts, and unsupported protocols keep the previous behavior: the
   hop-by-hop `Upgrade` and `Connection` fields are stripped and the request is
   sent as ordinary HTTP. A backend `101` on that path still becomes
   `502 Bad Gateway`.
3. For a valid offer, the plugin opens a raw connection to the configured
   origin using the same TCP connect and verified TLS path as ordinary
   requests. It forwards the handshake request line (using the configured
   origin base path/query joining) and the client's handshake fields verbatim,
   except that `Host` is replaced with the fixed origin authority and
   `Authorization` is removed when the route consumed it. Offered
   `Sec-WebSocket-Protocol` and `Sec-WebSocket-Extensions` values are preserved.
4. The plugin reads the upstream response head and validates it with
   `ValidateResponse`. A non-`101` response is completed on the same connection
   and returned as an ordinary downstream response. An accepted `101` becomes
   an upgrade handoff carrying the upstream descriptor, optional TLS session,
   already-read upstream bytes, and the downstream `101` head.
5. The HTTP/1.x connection loop sends the downstream `101` with the computed
   `Sec-WebSocket-Accept` and any validated subprotocol/extension selection,
   then calls `tunnel::Relay`. Bytes already buffered after the client request
   head and after the upstream response head are forwarded in both directions
   before new reads. The connection is closed after the relay and is never
   reused for another HTTP request.

The route `timeout_seconds` value is both the handshake/probe budget and the
relay's no-progress idle timeout. A relay timeout closes the connection without
injecting a WebSocket Close frame.

Upgrades require HTTP/1.1. HTTP/2 rejects `Connection` and
`Upgrade` fields before dispatch; HTTP/2 extended `CONNECT` is not implemented.

## Framing and relay limits

The tunnel is a pure byte relay. It does not parse WebSocket frames, validate
masks, reassemble fragments, answer ping/pong, or perform a Close handshake.
Any bytes the client or backend sends after the `101` are forwarded unchanged.

- Each direction keeps at most `tunnel::RelayOptions::max_buffered_bytes`
  (64 KiB by default) of newly read data. The relay stops reading a source
  while its destination buffer is full, then waits for writability instead of
  growing memory. Initial strings supplied with the handoff are already
  allocated and are forwarded even if they exceed the per-read cap.
- EOF is tracked per direction. The other direction may keep flowing, and the
  tunnel completes only when both sides reached EOF and both buffers drained.
  The relay never closes, shuts down, or frees an endpoint; the caller owns the
  client descriptor and the upstream connection.
- The route timeout is a no-progress timeout. A long-lived connection stays
  open while either direction makes progress; a fully idle connection closes
  after the configured interval.

## Deferred limitations

- No WebSocket frame parsing, masking enforcement, fragmentation, ping/pong,
  close-code handling, or Close grace period.
- No permessage-deflate negotiation or extension parameter matching; only
  top-level extension names are checked before the raw selection is exposed.
- No HTTP/2 extended CONNECT or other upgrade transports.
- No Origin allowlist or per-upgrade policy beyond the existing route host,
  path, and Basic authentication gates.
- A valid handshake request on a `streaming = true` route is still probed and,
  when the backend answers with a non-`101`, that ordinary response is buffered
  under `max_response_bytes` rather than streamed.
