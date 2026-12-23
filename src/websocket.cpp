/** @file websocket.cpp @brief RFC 6455 handshake validation helpers. */

#include "websocket.h"

#include <openssl/evp.h>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstring>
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
 * @return A view without surrounding SP or HTAB bytes.
 */
std::string_view TrimOwsView(std::string_view text) {
  std::size_t begin = 0;
  while (begin < text.size() && IsOws(text[begin])) {
    ++begin;
  }
  std::size_t end = text.size();
  while (end > begin && IsOws(text[end - 1])) {
    --end;
  }
  return text.substr(begin, end - begin);
}

/**
 * @param c Candidate HTTP token byte.
 * @return Whether @p c is an RFC 7230 @c tchar.
 */
bool IsTokenChar(char c) {
  static constexpr std::array<bool, 256> kTokenChars = [] {
    std::array<bool, 256> table{};
    for (int i = '0'; i <= '9'; ++i) {
      table[static_cast<unsigned char>(i)] = true;
    }
    for (int i = 'A'; i <= 'Z'; ++i) {
      table[static_cast<unsigned char>(i)] = true;
    }
    for (int i = 'a'; i <= 'z'; ++i) {
      table[static_cast<unsigned char>(i)] = true;
    }
    for (char special : "!#$%&'*+-.^_`|~") {
      table[static_cast<unsigned char>(special)] = true;
    }
    return table;
  }();
  return kTokenChars[static_cast<unsigned char>(c)];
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
 * @brief Splits a trimmed comma-separated token list without allocating.
 * @param value Trimmed field value.
 * @param callback Invoked with each trimmed element view.
 * @return Whether every list element is a nonempty HTTP token.
 */
template <typename Callback>
bool VisitTokenList(std::string_view value, Callback&& callback) {
  std::size_t at = 0;
  for (;;) {
    const std::size_t comma = value.find(',', at);
    const std::string_view token = TrimOwsView(value.substr(
        at, comma == std::string_view::npos ? std::string_view::npos
                                           : comma - at));
    if (!IsHttpToken(token)) {
      return false;
    }
    callback(token);
    if (comma == std::string_view::npos) {
      return true;
    }
    at = comma + 1;
  }
}

/**
 * @brief Validates every Connection field and looks for the Upgrade token.
 * @param values Trimmed Connection values in wire order.
 * @return Whether all token lists are valid and include @c upgrade.
 */
bool ConnectionHasValidUpgrade(
    const std::vector<std::string_view>& values) {
  bool found = false;
  for (std::string_view value : values) {
    if (!VisitTokenList(value, [&found](std::string_view token) {
          if (EqIgnoreCase(token, "upgrade")) {
            found = true;
          }
        })) {
      return false;
    }
  }
  return found;
}

/**
 * @brief Validates every Upgrade field and summarizes its tokens.
 * @param values Trimmed Upgrade values in wire order.
 * @param[out] count Total number of tokens across fields.
 * @param[out] has_websocket Whether any token is @c websocket.
 * @return Whether every field contains only valid tokens.
 */
bool SummarizeUpgradeTokens(const std::vector<std::string_view>& values,
                            std::size_t& count, bool& has_websocket) {
  count = 0;
  has_websocket = false;
  for (std::string_view value : values) {
    if (!VisitTokenList(value, [&count, &has_websocket](
                                   std::string_view token) {
          ++count;
          if (EqIgnoreCase(token, "websocket")) {
            has_websocket = true;
          }
        })) {
      return false;
    }
  }
  return true;
}

/**
 * @param value Trimmed Connection field value.
 * @return Whether any comma-separated token is @c upgrade, ignoring syntax.
 */
bool ConnectionValueHasUpgrade(std::string_view value) {
  std::size_t at = 0;
  for (;;) {
    const std::size_t comma = value.find(',', at);
    const std::string_view piece = TrimOwsView(value.substr(
        at, comma == std::string_view::npos ? std::string_view::npos
                                           : comma - at));
    if (EqIgnoreCase(piece, "upgrade")) {
      return true;
    }
    if (comma == std::string_view::npos) {
      return false;
    }
    at = comma + 1;
  }
}

/** @brief Relevant handshake fields classified in one header pass. */
enum class HeaderField {
  Other,
  Connection,
  Upgrade,
  Accept,
  Version,
  Key,
  Protocol,
  Extensions,
};

/**
 * @param name Field name.
 * @return Handshake field category, matching names case-insensitively.
 */
HeaderField ClassifyHeaderField(std::string_view name) {
  switch (name.size()) {
    case 7:
      if (EqIgnoreCase(name, "upgrade")) {
        return HeaderField::Upgrade;
      }
      break;
    case 10:
      if (EqIgnoreCase(name, "connection")) {
        return HeaderField::Connection;
      }
      break;
    case 17:
      if (EqIgnoreCase(name, "sec-websocket-key")) {
        return HeaderField::Key;
      }
      break;
    case 20:
      if (EqIgnoreCase(name, "sec-websocket-accept")) {
        return HeaderField::Accept;
      }
      break;
    case 21:
      if (EqIgnoreCase(name, "sec-websocket-version")) {
        return HeaderField::Version;
      }
      break;
    case 22:
      if (EqIgnoreCase(name, "sec-websocket-protocol")) {
        return HeaderField::Protocol;
      }
      break;
    case 24:
      if (EqIgnoreCase(name, "sec-websocket-extensions")) {
        return HeaderField::Extensions;
      }
      break;
    default:
      break;
  }
  return HeaderField::Other;
}

/**
 * @brief Trimmed handshake fields collected in wire order.
 */
struct HeaderFields {
  /// Connection field values.
  std::vector<std::string_view> connection;
  /// Upgrade field values.
  std::vector<std::string_view> upgrade;
  /// Server handshake proofs.
  std::vector<std::string_view> accept;
  /// Advertised WebSocket versions.
  std::vector<std::string_view> version;
  /// Client handshake nonces.
  std::vector<std::string_view> key;
  /// Subprotocol field values.
  std::vector<std::string_view> protocol;
  /// Extension field values.
  std::vector<std::string_view> extensions;
  /// Upgrade field present.
  bool has_upgrade_header = false;
  /// Connection names the upgrade token.
  bool connection_has_upgrade = false;
  /// Request includes WebSocket negotiation fields.
  bool has_websocket_field = false;
};

/**
 * @brief Collects handshake-relevant headers in a single wire-order pass.
 * @param headers Wire-order fields.
 * @param[out] fields Trimmed views and request classification flags.
 */
void CollectHeaderFields(
    const std::vector<std::pair<std::string, std::string>>& headers,
    HeaderFields& fields) {
  for (const auto& [name, raw_value] : headers) {
    const std::string_view value = TrimOwsView(raw_value);
    switch (ClassifyHeaderField(name)) {
      case HeaderField::Connection:
        fields.connection.push_back(value);
        if (!fields.connection_has_upgrade &&
            ConnectionValueHasUpgrade(value)) {
          fields.connection_has_upgrade = true;
        }
        break;
      case HeaderField::Upgrade:
        fields.has_upgrade_header = true;
        fields.upgrade.push_back(value);
        break;
      case HeaderField::Accept:
        fields.accept.push_back(value);
        break;
      case HeaderField::Version:
        fields.has_websocket_field = true;
        fields.version.push_back(value);
        break;
      case HeaderField::Key:
        fields.has_websocket_field = true;
        fields.key.push_back(value);
        break;
      case HeaderField::Protocol:
        fields.has_websocket_field = true;
        fields.protocol.push_back(value);
        break;
      case HeaderField::Extensions:
        fields.has_websocket_field = true;
        fields.extensions.push_back(value);
        break;
      case HeaderField::Other:
        break;
    }
  }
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
 * @brief Checks that a nonce is a canonical base64 encoding of 16 bytes.
 * @param text Sec-WebSocket-Key value.
 * @return Whether @p text is exactly 24 canonical base64 characters for 16 bytes.
 */
bool IsCanonicalNonce(std::string_view text) {
  if (text.size() != 24 || text[22] != '=' || text[23] != '=') {
    return false;
  }
  int last = 0;
  for (std::size_t i = 0; i < 22; ++i) {
    const int value = Base64Value(text[i]);
    if (value < 0) {
      return false;
    }
    last = value;
  }
  // The final data character carries only two bits; canonical padding zeroes
  // the remaining four.
  return (last & 0x0f) == 0;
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
      std::string_view name;
      if (!ParseToken(name)) {
        return false;
      }
      names.emplace_back(name);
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
        std::string_view parameter;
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
            std::string_view value;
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
  bool ParseToken(std::string_view& out) {
    const std::size_t start = position_;
    while (!AtEnd() && IsTokenChar(Peek())) {
      ++position_;
    }
    if (position_ == start) {
      return false;
    }
    out = text_.substr(start, position_ - start);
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

/**
 * @brief Joins trimmed field values with comma separators.
 * @param values Trimmed field values in wire order.
 * @param[out] out Joined text.
 */
void JoinCommaSeparated(const std::vector<std::string_view>& values,
                        std::string& out) {
  std::size_t total = values.size() > 1 ? (values.size() - 1) * 2 : 0;
  for (std::string_view value : values) {
    total += value.size();
  }
  out.reserve(out.size() + total);
  for (std::size_t i = 0; i < values.size(); ++i) {
    if (i != 0) {
      out += ", ";
    }
    out += values[i];
  }
}

}  // namespace

std::string ComputeAccept(std::string_view key) {
  static constexpr std::string_view kGuid =
      "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
  static constexpr std::size_t kStackCapacity = 128;
  std::array<char, kStackCapacity> combined;
  std::string heap;
  const char* data = nullptr;
  std::size_t size = 0;
  if (key.size() <= kStackCapacity - kGuid.size()) {
    if (!key.empty()) {
      std::memcpy(combined.data(), key.data(), key.size());
    }
    std::memcpy(combined.data() + key.size(), kGuid.data(), kGuid.size());
    data = combined.data();
    size = key.size() + kGuid.size();
  } else {
    heap.reserve(key.size() + kGuid.size());
    heap.append(key);
    heap += kGuid;
    data = heap.data();
    size = heap.size();
  }
  unsigned char digest[EVP_MAX_MD_SIZE] = {};
  unsigned int length = 0;
  if (EVP_Digest(data, size, digest, &length, EVP_sha1(), nullptr) != 1 ||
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
  HeaderFields fields;
  CollectHeaderFields(request.headers, fields);
  if (!fields.has_upgrade_header && !fields.connection_has_upgrade &&
      !fields.has_websocket_field) {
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

  if (!fields.has_upgrade_header || !fields.connection_has_upgrade) {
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

  if (!ConnectionHasValidUpgrade(fields.connection)) {
    return malformed(RequestError::IncompleteUpgrade);
  }

  std::size_t upgrade_count = 0;
  bool has_websocket = false;
  if (!SummarizeUpgradeTokens(fields.upgrade, upgrade_count, has_websocket) ||
      upgrade_count == 0) {
    return malformed(RequestError::IncompleteUpgrade);
  }
  if (!has_websocket) {
    return unsupported(RequestError::UnsupportedUpgradeProtocol);
  }
  if (upgrade_count != 1) {
    return malformed(RequestError::InvalidUpgrade);
  }

  if (fields.version.empty()) {
    return malformed(RequestError::MissingWebSocketVersion);
  }
  if (fields.version.size() != 1) {
    return malformed(RequestError::DuplicateWebSocketVersion);
  }
  const std::string_view version = fields.version.front();
  if (version.empty() ||
      version.find_first_not_of("0123456789") != std::string_view::npos) {
    return malformed(RequestError::InvalidWebSocketVersion);
  }
  if (version != "13") {
    return unsupported(RequestError::UnsupportedWebSocketVersion);
  }

  if (fields.key.empty()) {
    return malformed(RequestError::MissingWebSocketKey);
  }
  if (fields.key.size() != 1) {
    return malformed(RequestError::DuplicateWebSocketKey);
  }
  if (!IsCanonicalNonce(fields.key.front())) {
    return malformed(RequestError::InvalidWebSocketKey);
  }

  UpgradeOffer offer;
  offer.key.assign(fields.key.front());
  offer.subprotocols.reserve(fields.protocol.size());
  for (std::string_view value : fields.protocol) {
    if (!VisitTokenList(value, [&offer](std::string_view token) {
          offer.subprotocols.emplace_back(token);
        })) {
      return malformed(RequestError::InvalidSubprotocol);
    }
  }

  if (!fields.extensions.empty()) {
    for (std::string_view value : fields.extensions) {
      if (value.empty()) {
        return malformed(RequestError::InvalidExtensions);
      }
    }
    JoinCommaSeparated(fields.extensions, offer.extensions);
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

  HeaderFields fields;
  CollectHeaderFields(headers, fields);

  if (!ConnectionHasValidUpgrade(fields.connection)) {
    return malformed(ResponseError::IncompleteUpgrade);
  }

  std::size_t upgrade_count = 0;
  bool has_websocket = false;
  if (!SummarizeUpgradeTokens(fields.upgrade, upgrade_count, has_websocket) ||
      upgrade_count == 0) {
    return malformed(ResponseError::IncompleteUpgrade);
  }
  if (!has_websocket) {
    return unsupported(ResponseError::UnsupportedUpgradeProtocol);
  }
  if (upgrade_count != 1) {
    return malformed(ResponseError::InvalidUpgrade);
  }

  if (fields.accept.empty()) {
    return malformed(ResponseError::MissingAccept);
  }
  if (fields.accept.size() != 1) {
    return malformed(ResponseError::DuplicateAccept);
  }
  const std::string expected = ComputeAccept(offer.key);
  if (expected.empty() || fields.accept.front() != expected) {
    return malformed(ResponseError::InvalidAccept);
  }

  std::optional<std::string> subprotocol;
  if (!fields.protocol.empty()) {
    if (fields.protocol.size() != 1) {
      return malformed(ResponseError::DuplicateSubprotocol);
    }
    const std::string_view selected = fields.protocol.front();
    if (!IsHttpToken(selected)) {
      return malformed(ResponseError::InvalidSubprotocol);
    }
    if (std::find(offer.subprotocols.begin(), offer.subprotocols.end(),
                  selected) == offer.subprotocols.end()) {
      return unsupported(ResponseError::SubprotocolNotOffered);
    }
    subprotocol = std::string(selected);
  }

  std::optional<std::string> extensions;
  if (!fields.extensions.empty()) {
    for (std::string_view value : fields.extensions) {
      if (value.empty()) {
        return malformed(ResponseError::InvalidExtensions);
      }
    }
    std::string selected_text;
    JoinCommaSeparated(fields.extensions, selected_text);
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
