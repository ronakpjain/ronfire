# WebSocket upgrade validation

`src/websocket.h` provides the protocol checks needed before a reverse proxy
can relay an RFC 6455 WebSocket connection. It deliberately does not open a
backend connection, buffer frames, or own a client descriptor. The parent
integration layer calls these helpers around its existing upstream request
and response path.

Use it only on a secure transport such as TLS or a trusted Unix socket when
the selected backend or credentials are private.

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
    // Reject the local request without contacting the backend.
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

## Deferred limitations

- No frame parsing, masking, fragmentation, ping/pong, or close handling.
- No permessage-deflate negotiation or extension parameter matching; only
  top-level extension names are checked before the raw selection is exposed.
- No HTTP/2 extended CONNECT or other upgrade transports.
- No Origin allowlist, authentication integration, or policy decisions.
- No relay, backend connection, buffering, or response-body handling is wired
  here; the parent transport must add it once its streaming path is stable.
