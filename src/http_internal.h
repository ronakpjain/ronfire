/** @file http_internal.h @brief Helpers shared by HTTP parsing and body reads. */

#pragma once

#include <cstddef>
#include <optional>
#include <string>
#include <string_view>
#include <utility>

#include "http.h"

namespace ronfire {
namespace http_internal {

/// @param bytes Complete header block.
/// @param policy Accepted request framing.
/// @param request Empty destination.
/// @return True on success or a parse error.
/// Parse into an empty request. All retained fields are owned by the request.
runtime::Expected<bool, RequestReadError> ParseRequestBlock(
    std::string_view bytes, RequestBodyPolicy policy, HttpRequest& request);

/**
 * @brief Replaces all case-insensitive matches for a response header.
 * @param headers Existing CRLF-delimited header block.
 * @param name Header name to set.
 * @param value New value to append after the other headers.
 * @return Updated block including its terminating blank line.
 */
std::string SetHeader(std::string_view headers, std::string_view name,
                      std::string_view value);

/**
 * @brief Converts a parsed range into inclusive offsets for a body.
 * @param spec Range from the request.
 * @param length Full body size in bytes.
 * @return Inclusive first and last offsets, or @c nullopt if unsatisfiable.
 */
std::optional<std::pair<std::size_t, std::size_t>> ResolveRange(
    const ByteRangeSpec& spec, std::size_t length);

/**
 * @brief Constructs a 416 response using the original representation length.
 * @param headers Headers to carry forward with range and length updates.
 * @param original_length Byte count of the original response body.
 * @param head Whether to omit the error body.
 * @return The response with an unsatisfied Content-Range value.
 */
HttpResponse RangeError(const std::string& headers, std::size_t original_length,
                        bool head);

/** @brief End-of-headers delimiter on the wire. */
inline constexpr std::string_view kTerminator = "\r\n\r\n";

/**
 * @param c Character to fold.
 * @return The ASCII lowercase equivalent, or the original byte.
 */
inline char ToLowerAscii(char c) {
  return static_cast<char>((c >= 'A' && c <= 'Z') ? c + ('a' - 'A') : c);
}

/**
 * @param c Character to classify.
 * @return Whether the character is an ASCII whitespace byte.
 */
inline bool IsAsciiWs(char c) {
  return c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\f' ||
         c == '\v';
}

/**
 * @param s Input string.
 * @return A copy without leading or trailing ASCII whitespace.
 */
inline std::string Trim(const std::string& s) {
  std::size_t start = 0;
  while (start < s.size() && IsAsciiWs(s[start])) {
    ++start;
  }
  std::size_t end = s.size();
  while (end > start && IsAsciiWs(s[end - 1])) {
    --end;
  }
  return s.substr(start, end - start);
}

}  // namespace http_internal
}  // namespace ronfire
