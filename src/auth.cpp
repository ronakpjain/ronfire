/** @file auth.cpp @brief Strict Basic parsing, hashing, and challenge responses. */

#include "auth.h"

#include <openssl/crypto.h>
#include <openssl/evp.h>

#include <algorithm>
#include <cstddef>
#include <string_view>

#include "plugins.h"

namespace ronfire::auth {
namespace {

/**
 * @param c Character to fold.
 * @return The ASCII lowercase equivalent, or the original byte.
 */
char ToLowerAscii(char c) {
  return static_cast<char>((c >= 'A' && c <= 'Z') ? c + ('a' - 'A') : c);
}

/**
 * @param a First string.
 * @param b Second string.
 * @return Whether both strings match with ASCII case folded.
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
 * @param text Input header value.
 * @return The value without surrounding SP or HTAB bytes.
 */
std::string_view TrimOws(std::string_view text) {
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
  const std::size_t initial_size = out.size();
  struct Rollback {
    std::string& out;
    std::size_t size;
    bool active = true;
    ~Rollback() {
      if (active) {
        out.resize(size);
      }
    }
  } rollback{out, initial_size};
  out.reserve(initial_size + (text.size() / 4) * 3);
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
    out.push_back(static_cast<char>((value[0] << 2) | (value[1] >> 4)));
    if (!third_padding) {
      out.push_back(
          static_cast<char>(((value[1] & 0x0f) << 4) | (value[2] >> 2)));
    }
    if (!fourth_padding) {
      out.push_back(static_cast<char>(((value[2] & 0x03) << 6) | value[3]));
    }
  }
  rollback.active = false;
  return true;
}

/**
 * @param c Candidate hexadecimal digit.
 * @return Its nibble value, or -1 if the byte is not a hex digit.
 */
int HexValue(char c) {
  if (c >= '0' && c <= '9') {
    return c - '0';
  }
  if (c >= 'a' && c <= 'f') {
    return c - 'a' + 10;
  }
  if (c >= 'A' && c <= 'F') {
    return c - 'A' + 10;
  }
  return -1;
}

/**
 * @brief Parses a 64-digit SHA-256 verifier without echoing its value.
 * @param text Configured verifier text.
 * @param plugin_name Plugin label used in diagnostics.
 * @return Parsed digest.
 * @throws ConfigError If the text is not exactly 64 hexadecimal digits.
 */
std::array<std::uint8_t, 32> ParseVerifier(
    const std::string& text, const std::string& plugin_name) {
  if (text.size() != 64) {
    throw ConfigError(plugin_name +
                      " auth_sha256 must be 64 hexadecimal characters");
  }
  std::array<std::uint8_t, 32> verifier{};
  for (std::size_t i = 0; i < verifier.size(); ++i) {
    const int high = HexValue(text[i * 2]);
    const int low = HexValue(text[i * 2 + 1]);
    if (high < 0 || low < 0) {
      throw ConfigError(plugin_name +
                        " auth_sha256 must be 64 hexadecimal characters");
    }
    verifier[i] = static_cast<std::uint8_t>((high << 4) | low);
  }
  return verifier;
}

/**
 * @brief Validates a configured realm before it enters a response header.
 * @param realm Realm text from configuration.
 * @param plugin_name Plugin label used in diagnostics.
 * @throws ConfigError If the realm is empty, overlong, or unsafe in a quoted
 *         header value.
 */
void ValidateRealm(const std::string& realm, const std::string& plugin_name) {
  if (realm.empty() || realm.size() > 128) {
    throw ConfigError(
        plugin_name +
        " auth_realm must be 1 to 128 printable ASCII characters");
  }
  for (char c : realm) {
    const auto byte = static_cast<unsigned char>(c);
    if (byte < 0x20 || byte > 0x7e || c == '"' || c == '\\') {
      throw ConfigError(plugin_name +
                        " auth_realm must be printable ASCII without quotes or "
                        "backslashes");
    }
  }
}

/**
 * @param text Nonempty header value.
 * @return Whether every byte is a legal base64 alphabet or padding character.
 */
bool IsBase64Text(std::string_view text) {
  for (char c : text) {
    if (c != '=' && Base64Value(c) < 0) {
      return false;
    }
  }
  return true;
}

}  // namespace

std::optional<BasicConfig> ParseBasicAuthFields(
    const std::map<std::string, std::string>& fields,
    const std::string& plugin_name) {
  const auto verifier = fields.find("auth_sha256");
  const auto realm = fields.find("auth_realm");
  if (verifier == fields.end()) {
    if (realm != fields.end()) {
      throw ConfigError(plugin_name + " auth_realm requires auth_sha256");
    }
    return std::nullopt;
  }
  if (verifier->second.empty()) {
    throw ConfigError(plugin_name + " auth_sha256 must not be empty");
  }
  BasicConfig config;
  config.verifier = ParseVerifier(verifier->second, plugin_name);
  if (realm != fields.end()) {
    ValidateRealm(realm->second, plugin_name);
    config.realm = realm->second;
  }
  return config;
}

std::optional<std::string> DecodeCredentials(
    const std::vector<std::pair<std::string, std::string>>& headers) {
  const std::pair<std::string, std::string>* field = nullptr;
  for (const auto& header : headers) {
    if (!EqIgnoreCase(header.first, "authorization")) {
      continue;
    }
    if (field != nullptr) {
      return std::nullopt;
    }
    field = &header;
  }
  if (field == nullptr) {
    return std::nullopt;
  }
  const std::string_view value = TrimOws(field->second);
  const std::size_t separator = value.find_first_of(" \t");
  if (separator == std::string_view::npos) {
    return std::nullopt;
  }
  const std::string_view scheme = value.substr(0, separator);
  if (!EqIgnoreCase(scheme, "Basic")) {
    return std::nullopt;
  }
  std::size_t at = separator;
  while (at < value.size() && IsOws(value[at])) {
    ++at;
  }
  if (at == value.size()) {
    return std::nullopt;
  }
  const std::string_view token = value.substr(at);
  if (!IsBase64Text(token)) {
    return std::nullopt;
  }
  std::string decoded;
  decoded.reserve((token.size() / 4) * 3);
  if (!DecodeBase64(token, decoded)) {
    return std::nullopt;
  }
  const std::size_t colon = decoded.find(':');
  if (colon == std::string::npos || colon == 0 || colon + 1 == decoded.size()) {
    return std::nullopt;
  }
  return decoded;
}

bool VerifyRequest(
    const std::vector<std::pair<std::string, std::string>>& headers,
    const BasicConfig& config) noexcept {
  try {
    const auto credentials = DecodeCredentials(headers);
    if (!credentials.has_value()) {
      return false;
    }
    unsigned char digest[EVP_MAX_MD_SIZE] = {};
    unsigned int length = 0;
    if (EVP_Digest(credentials->data(), credentials->size(), digest, &length,
                   EVP_sha256(), nullptr) != 1 ||
        length != config.verifier.size()) {
      return false;
    }
    return CRYPTO_memcmp(digest, config.verifier.data(),
                         config.verifier.size()) == 0;
  } catch (...) {
    return false;
  }
}

HttpResponse ChallengeResponse(const BasicConfig& config, bool head) {
  constexpr std::string_view kBody = "Unauthorized\n";
  HttpResponse response;
  response.status = "HTTP/1.1 401 Unauthorized\r\n";
  response.headers = "WWW-Authenticate: Basic realm=\"" + config.realm +
                     "\", charset=\"UTF-8\"\r\nCache-Control: no-store\r\n"
                     "Content-Type: text/plain; charset=utf-8\r\n"
                     "Content-Length: " +
                     std::to_string(kBody.size()) + "\r\n\r\n";
  if (!head) {
    response.body.assign(kBody.begin(), kBody.end());
  }
  return response;
}

void StripAuthorization(
    std::vector<std::pair<std::string, std::string>>& headers) {
  headers.erase(
      std::remove_if(headers.begin(), headers.end(),
                     [](const std::pair<std::string, std::string>& header) {
                       return EqIgnoreCase(header.first, "authorization");
                     }),
      headers.end());
}

}  // namespace ronfire::auth
