/** @file http_internal.h @brief Helpers shared by HTTP parsing and body reads. */

#pragma once

#include <cstddef>
#include <string>
#include <string_view>

#include "http.h"

namespace ronfire {
namespace http_internal {

/// Parse into an empty request. All retained fields are owned by the request.
runtime::Expected<bool, RequestReadError> ParseRequestBlock(
    std::string_view bytes, RequestBodyPolicy policy, HttpRequest& request);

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
