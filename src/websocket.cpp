/** @file websocket.cpp @brief RFC 6455 handshake validation helpers. */

#include "websocket.h"

#include <openssl/evp.h>

#include <algorithm>
#include <cstddef>
#include <string_view>

namespace ronfire::websocket {
namespace {

/**
 * @param c Character to fold.
 * @return The ASCII lowercase equivalent, or the original byte.
 */
char ToLowerAscii(char c) {
  return static_cast<char>((c >= 'A' && c <= 'Z') ? c + ('a' - 'A') : c);
}

/**
 * @param a First string view.
 * @param b Second string view.
 * @return Whether both views match with ASCII case folded.
 */
bool EqIgnoreCase(std::string_view a, std::string_view b) {
  if (a.size() != b.size()) {
    return false;
  }
  for (std::size_t i = 0; i < a.size(); ++i) {
    if (ToLowerAscii(a[i]) != ToLowerAscii(b[i])) {
      return false;
    }
  }
  return true;
}

/**
 * @param c Candidate optional-whitespace byte.
 * @return Whether @p c is SP or HTAB.
 */
bool IsOws(char c) { return c == ' ' || c == '\t'; }

/**
 * @param text Input field text.
 * @return A copy without surrounding SP or HTAB bytes.
 */
std::string TrimOws(std::string_view text) {
  std::size_t begin = 0;
  while (begin < text.size() && IsOws(text[begin])) {
    ++begin;
  }
  std::size_t end = text.size();
  while (end > begin && IsOws(text[end - 1])) {
    --end;
  }
  return std::string(text.substr(begin, end - begin));
}

/**
 * @param c Candidate HTTP token byte.
 * @return Whether @p c is an RFC 7230 @c tchar.
 */
bool IsTokenChar(char c) {
  static constexpr std::string_view kSpecials = "!#$%&'*+-.^_`|~";
  const bool alnum = (c >= '0' && c <= '9') || (c >= 'A' && c <= 'Z') ||
                     (c >= 'a' && c <= 'z');
  return alnum || kSpecials.find(c) != std::string_view::npos;
}

/**
 * @param text Candidate HTTP token.
 * @return Whether @p text is a nonempty sequence of @c tchar bytes.
 */
bool IsHttpToken(std::string_view text) {
  if (text.empty()) {
    return false;
  }
  for (char c : text) {
    if (!IsTokenChar(c)) {
      return false;
    }
  }
  return true;
}

/**
 * @param headers Wire-order fields.
 * @param name ASCII-case-insensitive field name.
 * @return Trimmed values in wire order, including empty values.
 */
std::vector<std::string> HeaderValues(
    const std::vector<std::pair<std::string, std::string>>& headers,
    std::string_view name) {
  std::vector<std::string> values;
  for (const auto& [field, value] : headers) {
    if (EqIgnoreCase(field, name)) {
      values.push_back(TrimOws(value));
    }
  }
  return values;
}

/**
 * @param headers Wire-order fields.
 * @param name ASCII-case-insensitive field name.
 * @return Whether at least one field with that name is present.
 */
bool HasHeader(const std::vector<std::pair<std::string, std::string>>& headers,
               std::string_view name) {
  return std::any_of(headers.begin(), headers.end(),
                     [name](const std::pair<std::string, std::string>& field) {
                       return EqIgnoreCase(field.first, name);
                     });
}

/**
 * @brief Splits a comma-separated token list strictly.
 * @param value Field value.
 * @param[out] tokens Parsed tokens in order.
 * @return Whether every list element is a nonempty HTTP token.
 */
bool SplitTokenList(std::string_view value, std::vector<std::string>& tokens) {
  std::size_t at = 0;
  for (;;) {
    const std::size_t comma = value.find(',', at);
    const std::string token = TrimOws(value.substr(
        at, comma == std::string_view::npos ? std::string_view::npos
                                           : comma - at));
    if (!IsHttpToken(token)) {
      return false;
    }
    tokens.push_back(token);
    if (comma == std::string_view::npos) {
      return true;
    }
    at = comma + 1;
  }
}

/**
 * @brief Collects all values of one comma-separated token-list field.
 * @param headers Wire-order fields.
 * @param name ASCII-case-insensitive field name.
 * @param[out] tokens Parsed tokens across repeated fields.
 * @return Whether every present field contains only valid tokens.
 */
bool CollectTokens(
    const std::vector<std::pair<std::string, std::string>>& headers,
    std::string_view name, std::vector<std::string>& tokens) {
  for (const auto& [field, value] : headers) {
    if (EqIgnoreCase(field, name) &&
        !SplitTokenList(TrimOws(value), tokens)) {
      return false;
    }
  }
  return true;
}

/**
 * @param headers Wire-order fields.
 * @param token Case-insensitive Connection token to find.
 * @return Whether any Connection field carries @p token.
 */
bool ConnectionHas(const std::vector<std::pair<std::string, std::string>>& headers,
                   std::string_view token) {
  for (const auto& [field, value] : headers) {
    if (!EqIgnoreCase(field, "connection")) {
      continue;
    }
    std::size_t at = 0;
    for (;;) {
      const std::size_t comma = value.find(',', at);
      const std::string piece = TrimOws(value.substr(
          at, comma == std::string::npos ? std::string::npos : comma - at));
      if (EqIgnoreCase(piece, token)) {
        return true;
      }
      if (comma == std::string::npos) {
        break;
      }
      at = comma + 1;
    }
  }
  return false;
}

/**
 * @param c Base64 alphabet character.
 * @return Its six-bit value, or -1 if the character is not in the alphabet.
 */
int Base64Value(char c) {
  if (c >= 'A' && c <= 'Z') {
    return c - 'A';
  }
  if (c >= 'a' && c <= 'z') {
    return c - 'a' + 26;
  }
  if (c >= '0' && c <= '9') {
    return c - '0' + 52;
  }
  if (c == '+') {
    return 62;
  }
  if (c == '/') {
    return 63;
  }
  return -1;
}

/**
 * @brief Decodes canonical padded base64 without accepting whitespace.
 * @param text Encoded text.
 * @param[out] out Decoded bytes, appended only on success.
 * @return Whether the input is well-formed and canonically padded.
 */
bool DecodeBase64(std::string_view text, std::string& out) {
  if (text.empty() || text.size() % 4 != 0) {
    return false;
  }
  std::size_t padding = 0;
  if (text.back() == '=') {
    ++padding;
  }
  if (text.size() >= 2 && text[text.size() - 2] == '=') {
    ++padding;
  }
  for (std::size_t i = 0; i + padding < text.size(); ++i) {
    if (text[i] == '=') {
      return false;
    }
  }
  std::string decoded;
  decoded.reserve((text.size() / 4) * 3);
  for (std::size_t i = 0; i < text.size(); i += 4) {
    const bool third_padding = text[i + 2] == '=';
    const bool fourth_padding = text[i + 3] == '=';
    if (third_padding && !fourth_padding) {
      return false;
    }
    int value[4] = {0, 0, 0, 0};
    for (std::size_t j = 0; j < 4; ++j) {
      const char c = text[i + j];
      if (c == '=') {
        if (i + 4 != text.size()) {
          return false;
        }
        continue;
      }
      value[j] = Base64Value(c);
      if (value[j] < 0) {
        return false;
      }
    }
    if (third_padding && (value[1] & 0x0f) != 0) {
      return false;
    }
    if (fourth_padding && !third_padding && (value[2] & 0x03) != 0) {
      return false;
    }
    decoded.push_back(static_cast<char>((value[0] << 2) | (value[1] >> 4)));
    if (!third_padding) {
      decoded.push_back(
          static_cast<char>(((value[1] & 0x0f) << 4) | (value[2] >> 2)));
    }
    if (!fourth_padding) {
      decoded.push_back(static_cast<char>(((value[2] & 0x03) << 6) | value[3]));
    }
  }
  out += decoded;
  return true;
}

/**
 * @brief Checks that a nonce is a canonical base64 encoding of 16 bytes.
 * @param text Sec-WebSocket-Key value.
 * @return Whether @p text is exactly 24 canonical base64 characters for 16 bytes.
 */
bool IsCanonicalNonce(std::string_view text) {
  if (text.size() != 24) {
    return false;
  }
  std::string decoded;
  return DecodeBase64(text, decoded) && decoded.size() == 16;
}

/**
 * @brief Parses an extension-list just far enough to retain names safely.
 *
 * The parser validates token and quoted-string structure so a response cannot
 * smuggle an unoffered extension name through malformed lists. It does not
 * interpret extension parameters or perform negotiation.
 */
class ExtensionListParser {
 public:
  /**
   * @param text Combined Sec-WebSocket-Extensions field value.
   */
  explicit ExtensionListParser(std::string_view text) : text_(text) {}

  /**
   * @param[out] names Top-level extension names in order.
   * @return Whether the complete list is syntactically valid.
   */
  bool Parse(std::vector<std::string>& names) {
    SkipOws();
    if (AtEnd()) {
      return false;
    }
    for (;;) {
      std::string name;
      if (!ParseToken(name)) {
        return false;
      }
      names.push_back(name);
      for (;;) {
        SkipOws();
        if (AtEnd() || Peek() == ',') {
          break;
        }
        if (Peek() != ';') {
          return false;
        }
        ++position_;
        SkipOws();
        std::string parameter;
        if (!ParseToken(parameter)) {
          return false;
        }
        SkipOws();
        if (!AtEnd() && Peek() == '=') {
          ++position_;
          SkipOws();
          if (AtEnd()) {
            return false;
          }
          if (Peek() == '"') {
            if (!ParseQuotedString()) {
              return false;
            }
          } else {
            std::string value;
            if (!ParseToken(value)) {
              return false;
            }
          }
        }
      }
      if (AtEnd()) {
        return true;
      }
      if (Peek() != ',') {
        return false;
      }
      ++position_;
      SkipOws();
      if (AtEnd()) {
        return false;
      }
    }
  }

 private:
  /** @return Whether the whole input was consumed. */
  bool AtEnd() const { return position_ >= text_.size(); }
  /** @return The current byte; valid only when not at the end. */
  char Peek() const { return text_[position_]; }

  /** @brief Skips SP and HTAB. */
  void SkipOws() {
    while (!AtEnd() && IsOws(Peek())) {
      ++position_;
    }
  }

  /**
   * @brief Consumes one HTTP token.
   * @param[out] out Token text.
   * @return Whether a nonempty token was present.
   */
  bool ParseToken(std::string& out) {
    const std::size_t start = position_;
    while (!AtEnd() && IsTokenChar(Peek())) {
      ++position_;
    }
    if (position_ == start) {
      return false;
    }
    out.assign(text_.substr(start, position_ - start));
    return true;
  }

  /**
   * @brief Consumes one quoted-string.
   * @return Whether a complete, control-free quoted string was present.
   */
  bool ParseQuotedString() {
    if (AtEnd() || Peek() != '"') {
      return false;
    }
    ++position_;
    while (!AtEnd()) {
      const auto byte = static_cast<unsigned char>(Peek());
      if (Peek() == '"') {
        ++position_;
        return true;
      }
      if (Peek() == '\\') {
        ++position_;
        if (AtEnd()) {
          return false;
        }
        const auto escaped = static_cast<unsigned char>(Peek());
        const bool allowed = escaped == '\t' || escaped == ' ' ||
                             (escaped >= 0x21 && escaped <= 0x7e) ||
                             escaped >= 0x80;
        if (!allowed) {
          return false;
        }
        ++position_;
        continue;
      }
      const bool qdtext = byte == '\t' || byte == ' ' || byte == 0x21 ||
                          (byte >= 0x23 && byte <= 0x5b) ||
                          (byte >= 0x5d && byte <= 0x7e) || byte >= 0x80;
      if (!qdtext) {
        return false;
      }
      ++position_;
    }
    return false;
  }

  std::string_view text_; ///< Extension list under validation.
  std::size_t position_ = 0; ///< Offset of the next unconsumed byte.
};

}  // namespace

std::string ComputeAccept(std::string_view key) {
  static constexpr std::string_view kGuid =
      "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
  std::string input(key);
  input += kGuid;
  unsigned char digest[EVP_MAX_MD_SIZE] = {};
  unsigned int length = 0;
  if (EVP_Digest(input.data(), input.size(), digest, &length, EVP_sha1(),
                 nullptr) != 1 ||
      length != 20) {
    return std::string();
  }
  unsigned char encoded[64] = {};
  const int encoded_length =
      EVP_EncodeBlock(encoded, digest, static_cast<int>(length));
  if (encoded_length <= 0) {
    return std::string();
  }
  return std::string(reinterpret_cast<const char*>(encoded),
                     static_cast<std::size_t>(encoded_length));
}

RequestValidation ValidateRequest(const HttpRequest& request) {
  const bool has_upgrade_header = HasHeader(request.headers, "upgrade");
  const bool connection_upgrade =
      ConnectionHas(request.headers, "upgrade");
  const bool has_websocket_field =
      HasHeader(request.headers, "sec-websocket-key") ||
      HasHeader(request.headers, "sec-websocket-version") ||
      HasHeader(request.headers, "sec-websocket-protocol") ||
      HasHeader(request.headers, "sec-websocket-extensions");
  if (!has_upgrade_header && !connection_upgrade && !has_websocket_field) {
    return RequestValidation{};
  }

  const auto malformed = [](RequestError error) {
    RequestValidation result;
    result.kind = RequestKind::MalformedUpgrade;
    result.error = error;
    return result;
  };
  const auto unsupported = [](RequestError error) {
    RequestValidation result;
    result.kind = RequestKind::UnsupportedUpgrade;
    result.error = error;
    return result;
  };

  if (!has_upgrade_header || !connection_upgrade) {
    return malformed(RequestError::IncompleteUpgrade);
  }
  if (request.method != "GET") {
    return malformed(RequestError::InvalidMethod);
  }
  if (request.version != "HTTP/1.1") {
    return malformed(RequestError::InvalidHttpVersion);
  }
  if (request.framing.chunked ||
      (request.framing.content_length.has_value() &&
       *request.framing.content_length > 0) ||
      !request.body.empty()) {
    return malformed(RequestError::RequestBodyPresent);
  }

  std::vector<std::string> connection_tokens;
  if (!CollectTokens(request.headers, "connection", connection_tokens) ||
      std::none_of(connection_tokens.begin(), connection_tokens.end(),
                   [](const std::string& token) {
                     return EqIgnoreCase(token, "upgrade");
                   })) {
    return malformed(RequestError::IncompleteUpgrade);
  }

  std::vector<std::string> upgrade_tokens;
  if (!CollectTokens(request.headers, "upgrade", upgrade_tokens) ||
      upgrade_tokens.empty()) {
    return malformed(RequestError::IncompleteUpgrade);
  }
  const bool has_websocket =
      std::any_of(upgrade_tokens.begin(), upgrade_tokens.end(),
                  [](const std::string& token) {
                    return EqIgnoreCase(token, "websocket");
                  });
  if (!has_websocket) {
    return unsupported(RequestError::UnsupportedUpgradeProtocol);
  }
  if (upgrade_tokens.size() != 1) {
    return malformed(RequestError::InvalidUpgrade);
  }

  const auto versions = HeaderValues(request.headers, "sec-websocket-version");
  if (versions.empty()) {
    return malformed(RequestError::MissingWebSocketVersion);
  }
  if (versions.size() != 1) {
    return malformed(RequestError::DuplicateWebSocketVersion);
  }
  const std::string& version = versions.front();
  if (version.empty() ||
      version.find_first_not_of("0123456789") != std::string::npos) {
    return malformed(RequestError::InvalidWebSocketVersion);
  }
  if (version != "13") {
    return unsupported(RequestError::UnsupportedWebSocketVersion);
  }

  const auto keys = HeaderValues(request.headers, "sec-websocket-key");
  if (keys.empty()) {
    return malformed(RequestError::MissingWebSocketKey);
  }
  if (keys.size() != 1) {
    return malformed(RequestError::DuplicateWebSocketKey);
  }
  if (!IsCanonicalNonce(keys.front())) {
    return malformed(RequestError::InvalidWebSocketKey);
  }

  UpgradeOffer offer;
  offer.key = keys.front();
  if (!CollectTokens(request.headers, "sec-websocket-protocol",
                     offer.subprotocols)) {
    return malformed(RequestError::InvalidSubprotocol);
  }

  const auto extension_values =
      HeaderValues(request.headers, "sec-websocket-extensions");
  if (!extension_values.empty()) {
    for (const std::string& value : extension_values) {
      if (value.empty()) {
        return malformed(RequestError::InvalidExtensions);
      }
      if (!offer.extensions.empty()) {
        offer.extensions += ", ";
      }
      offer.extensions += value;
    }
    if (!ExtensionListParser(offer.extensions).Parse(offer.extension_names)) {
      return malformed(RequestError::InvalidExtensions);
    }
  }

  RequestValidation result;
  result.kind = RequestKind::WebSocketUpgrade;
  result.offer = std::move(offer);
  return result;
}

ResponseValidation ValidateResponse(
    const UpgradeOffer& offer, int status,
    const std::vector<std::pair<std::string, std::string>>& headers,
    bool body_present) {
  if (status != 101) {
    return ResponseValidation{};
  }

  const auto malformed = [](ResponseError error) {
    ResponseValidation result;
    result.kind = ResponseKind::Malformed;
    result.error = error;
    return result;
  };
  const auto unsupported = [](ResponseError error) {
    ResponseValidation result;
    result.kind = ResponseKind::Unsupported;
    result.error = error;
    return result;
  };

  if (body_present) {
    return malformed(ResponseError::BodyPresent);
  }

  std::vector<std::string> connection_tokens;
  if (!CollectTokens(headers, "connection", connection_tokens) ||
      std::none_of(connection_tokens.begin(), connection_tokens.end(),
                   [](const std::string& token) {
                     return EqIgnoreCase(token, "upgrade");
                   })) {
    return malformed(ResponseError::IncompleteUpgrade);
  }

  std::vector<std::string> upgrade_tokens;
  if (!CollectTokens(headers, "upgrade", upgrade_tokens) ||
      upgrade_tokens.empty()) {
    return malformed(ResponseError::IncompleteUpgrade);
  }
  const bool has_websocket =
      std::any_of(upgrade_tokens.begin(), upgrade_tokens.end(),
                  [](const std::string& token) {
                    return EqIgnoreCase(token, "websocket");
                  });
  if (!has_websocket) {
    return unsupported(ResponseError::UnsupportedUpgradeProtocol);
  }
  if (upgrade_tokens.size() != 1) {
    return malformed(ResponseError::InvalidUpgrade);
  }

  const auto accepts = HeaderValues(headers, "sec-websocket-accept");
  if (accepts.empty()) {
    return malformed(ResponseError::MissingAccept);
  }
  if (accepts.size() != 1) {
    return malformed(ResponseError::DuplicateAccept);
  }
  const std::string expected = ComputeAccept(offer.key);
  if (expected.empty() || accepts.front() != expected) {
    return malformed(ResponseError::InvalidAccept);
  }

  std::optional<std::string> subprotocol;
  const auto protocols = HeaderValues(headers, "sec-websocket-protocol");
  if (!protocols.empty()) {
    if (protocols.size() != 1) {
      return malformed(ResponseError::DuplicateSubprotocol);
    }
    std::vector<std::string> selected;
    if (!SplitTokenList(protocols.front(), selected) || selected.size() != 1) {
      return malformed(ResponseError::InvalidSubprotocol);
    }
    if (std::find(offer.subprotocols.begin(), offer.subprotocols.end(),
                  selected.front()) == offer.subprotocols.end()) {
      return unsupported(ResponseError::SubprotocolNotOffered);
    }
    subprotocol = selected.front();
  }

  std::optional<std::string> extensions;
  const auto extension_values =
      HeaderValues(headers, "sec-websocket-extensions");
  if (!extension_values.empty()) {
    std::string selected_text;
    for (const std::string& value : extension_values) {
      if (value.empty()) {
        return malformed(ResponseError::InvalidExtensions);
      }
      if (!selected_text.empty()) {
        selected_text += ", ";
      }
      selected_text += value;
    }
    std::vector<std::string> selected_names;
    if (!ExtensionListParser(selected_text).Parse(selected_names)) {
      return malformed(ResponseError::InvalidExtensions);
    }
    for (const std::string& name : selected_names) {
      const bool offered = std::any_of(
          offer.extension_names.begin(), offer.extension_names.end(),
          [&name](const std::string& candidate) {
            return EqIgnoreCase(candidate, name);
          });
      if (!offered) {
        return unsupported(ResponseError::ExtensionNotOffered);
      }
    }
    extensions = std::move(selected_text);
  }

  ResponseValidation result;
  result.kind = ResponseKind::Accepted;
  result.accepted = UpgradeResponse{expected, std::move(subprotocol),
                                    std::move(extensions)};
  return result;
}

}  // namespace ronfire::websocket
