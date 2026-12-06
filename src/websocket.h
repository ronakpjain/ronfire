/** @file websocket.h @brief RFC 6455 upgrade request validation for proxy ingress. */

#pragma once

#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "http.h"

namespace ronfire::websocket {

/**
 * @brief Classification of a parsed request at a WebSocket-capable route.
 *
 * The validator runs before any backend contact so ordinary HTTP requests,
 * valid handshakes, and broken upgrade attempts take different paths.
 */
enum class RequestKind {
  OrdinaryHttp,       ///< No upgrade signal; handle as ordinary HTTP.
  WebSocketUpgrade,   ///< Valid RFC 6455 GET handshake.
  MalformedUpgrade,   ///< Upgrade attempted but protocol-critical fields are invalid.
  UnsupportedUpgrade  ///< Upgrade attempted with a non-WebSocket protocol or version.
};

/** @brief Safe, non-reflective diagnostic category for a rejected handshake. */
enum class RequestError {
  None,                    ///< No error.
  InvalidMethod,           ///< The handshake method is not exactly @c GET.
  InvalidHttpVersion,      ///< The request is not HTTP/1.1.
  IncompleteUpgrade,       ///< Connection/Upgrade signaling is missing or inconsistent.
  InvalidUpgrade,          ///< The Upgrade token list is empty, duplicated, or mixed.
  UnsupportedUpgradeProtocol, ///< The Upgrade protocol is not @c websocket.
  MissingWebSocketVersion, ///< Sec-WebSocket-Version is absent.
  DuplicateWebSocketVersion, ///< Sec-WebSocket-Version is repeated.
  UnsupportedWebSocketVersion, ///< The version is not 13.
  InvalidWebSocketVersion, ///< The version is not decimal digits.
  MissingWebSocketKey,     ///< Sec-WebSocket-Key is absent.
  DuplicateWebSocketKey,   ///< Sec-WebSocket-Key is repeated.
  InvalidWebSocketKey,     ///< The key is not a canonical base64 16-byte nonce.
  RequestBodyPresent,      ///< The request declares or carries a body.
  InvalidSubprotocol,      ///< The offered subprotocol list is malformed.
  InvalidExtensions        ///< The extension offer list is malformed.
};

/**
 * @brief Client handshake values needed to forward and validate a 101.
 *
 * @c key is the canonical Sec-WebSocket-Key text exactly as received after
 * surrounding optional whitespace. @c subprotocols preserves offer order and
 * case. @c extensions is the trimmed, comma-joined raw offer text; it is
 * exposed unchanged so a relay can preserve offered extension semantics.
 * @c extension_names contains only the parsed top-level extension names for
 * conservative response matching.
 */
struct UpgradeOffer {
  std::string key;                        ///< Canonical nonce text.
  std::vector<std::string> subprotocols;  ///< Offered subprotocol tokens.
  std::string extensions;                 ///< Raw offered extension list.
  std::vector<std::string> extension_names; ///< Parsed extension names.
};

/** @brief Result of validating one request for a WebSocket upgrade. */
struct RequestValidation {
  RequestKind kind = RequestKind::OrdinaryHttp; ///< Dispatch classification.
  RequestError error = RequestError::None;      ///< Safe failure category.
  std::optional<UpgradeOffer> offer;             ///< Present only for a valid upgrade.
};

/**
 * @brief Validates an RFC 6455 client upgrade request.
 *
 * A request is ordinary unless it carries an @c Upgrade header, a
 * @c Connection: @c Upgrade token, or a WebSocket-specific field. An upgrade
 * attempt must be an HTTP/1.1 @c GET with no body (a declared
 * @c Content-Length: @c 0 is tolerated), a single
 * @c Connection: @c Upgrade token set and exactly one @c websocket Upgrade
 * token, exactly one decimal @c Sec-WebSocket-Version: @c 13, and exactly one
 * canonical base64 16-byte @c Sec-WebSocket-Key. Offered subprotocols must be
 * valid HTTP tokens. Extension offers are parsed only far enough to reject
 * malformed lists and retain their raw text and top-level names; no extension
 * is negotiated here.
 *
 * The function never reads a body and never reflects attacker-controlled text
 * in the validation result's @c error field.
 *
 * @param request Parsed HTTP/1.x request, including validated body framing.
 * @return Classification and, for a valid handshake, its offer values.
 */
RequestValidation ValidateRequest(const HttpRequest& request);

/**
 * @brief Computes the RFC 6455 Sec-WebSocket-Accept value for a client key.
 * @param key Canonical Sec-WebSocket-Key text (normally 16 base64 bytes).
 * @return Base64 SHA-1 of @p key concatenated with the RFC GUID, or an empty
 *         string if the digest operation fails.
 */
std::string ComputeAccept(std::string_view key);

/** @brief Classification of a configured backend's response to a handshake. */
enum class ResponseKind {
  NotSwitchingProtocols, ///< Status was not 101; relay the ordinary response.
  Accepted,              ///< Valid 101 handshake ready for a byte relay.
  Malformed,             ///< 101 response omitted or corrupted required fields.
  Unsupported            ///< 101 selected an unoffered protocol, subprotocol, or extension.
};

/** @brief Safe diagnostic category for a rejected 101 response. */
enum class ResponseError {
  None,                       ///< No error.
  BodyPresent,                ///< A 101 response carried a body.
  IncompleteUpgrade,          ///< Connection/Upgrade signaling is missing.
  InvalidUpgrade,             ///< The Upgrade token list is empty, duplicated, or mixed.
  UnsupportedUpgradeProtocol, ///< The Upgrade protocol is not @c websocket.
  MissingAccept,              ///< Sec-WebSocket-Accept is absent.
  DuplicateAccept,            ///< Sec-WebSocket-Accept is repeated.
  InvalidAccept,              ///< Sec-WebSocket-Accept does not match the client key.
  DuplicateSubprotocol,       ///< Sec-WebSocket-Protocol was sent more than once.
  InvalidSubprotocol,         ///< The selected subprotocol is not a single token.
  SubprotocolNotOffered,      ///< The selected subprotocol was not offered.
  InvalidExtensions,          ///< The selected extension list is malformed.
  ExtensionNotOffered         ///< The backend selected an extension not offered.
};

/**
 * @brief Validated handshake values to return downstream after a 101.
 *
 * @c accept is the canonical Sec-WebSocket-Accept value computed from the
 * client key. @c subprotocol and @c extensions are exactly the selections the
 * backend made after validation; @c extensions remains opaque text for a
 * byte-preserving relay.
 */
struct UpgradeResponse {
  std::string accept;                    ///< Verified Accept header value.
  std::optional<std::string> subprotocol; ///< Selected subprotocol, if any.
  std::optional<std::string> extensions;  ///< Selected extension list, if any.
};

/** @brief Result of validating a backend response to a handshake offer. */
struct ResponseValidation {
  ResponseKind kind = ResponseKind::NotSwitchingProtocols; ///< Classification.
  ResponseError error = ResponseError::None; ///< Safe failure category.
  std::optional<UpgradeResponse> accepted; ///< Present only for a valid 101.
};

/**
 * @brief Validates a backend response against a client upgrade offer.
 *
 * A status other than @c 101 is reported as @c ResponseKind::NotSwitchingProtocols
 * so the caller can relay the ordinary response unchanged. A @c 101 must carry
 * exactly one @c websocket Upgrade token with @c Connection: @c Upgrade, a
 * single Sec-WebSocket-Accept equal to the value computed from the offer, and
 * no body. A selected subprotocol must be one of the offered tokens and is
 * case-sensitive. An extension selection is accepted only when every selected
 * top-level extension name was offered; the selected text is returned
 * unmodified because this layer does not negotiate extension parameters.
 *
 * @param offer Offer produced by @c ValidateRequest.
 * @param status Upstream status code.
 * @param headers Upstream response headers in wire order.
 * @param body_present Whether the upstream response carries body bytes.
 * @return The validated selection, or a safe error classification.
 */
ResponseValidation ValidateResponse(
    const UpgradeOffer& offer, int status,
    const std::vector<std::pair<std::string, std::string>>& headers,
    bool body_present = false);

}  // namespace ronfire::websocket
