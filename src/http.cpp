/** @file http.cpp @brief HTTP header parsing, connection persistence, and byte range handling. */

#include "http.h"

#include <algorithm>
#include <cstring>
#include <limits>
#include <string_view>
#include <utility>

#include "http_internal.h"

namespace ronfire {
namespace {

using http_internal::IsAsciiWs;
using http_internal::kTerminator;
using http_internal::ToLowerAscii;

/**
 * @param s Input text.
 * @return A view without leading or trailing ASCII whitespace.
 */
std::string_view TrimView(std::string_view s) {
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
    const auto left = static_cast<unsigned char>(a[i]);
    const auto right = static_cast<unsigned char>(b[i]);
    const unsigned char diff = left ^ right;
    if (diff == 0) {
      continue;
    }
    if (diff != 0x20) {
      return false;
    }
    const unsigned char lower = left | 0x20;
    if (lower < 'a' || lower > 'z') {
      return false;
    }
  }
  return true;
}

/**
 * @param s Bytes to validate.
 * @return Whether all bytes form valid UTF-8 scalar values.
 */
bool IsValidUtf8(std::string_view s) {
  const auto* bytes = reinterpret_cast<const std::uint8_t*>(s.data());
  std::size_t i = 0;
  while (i < s.size()) {
    // Validate runs of ASCII thirty-two bytes at a time, without an alignment
    // requirement or reading beyond the header block.
    if (s.size() - i >= 32) {
      std::uint64_t words[4];
      std::memcpy(words, bytes + i, sizeof(words));
      if (((words[0] | words[1] | words[2] | words[3]) &
           0x8080808080808080ULL) == 0) {
        i += 32;
        continue;
      }
    }
    if (s.size() - i >= sizeof(std::uint64_t)) {
      std::uint64_t word;
      std::memcpy(&word, bytes + i, sizeof(word));
      if ((word & 0x8080808080808080ULL) == 0) {
        i += sizeof(word);
        continue;
      }
    }
    const std::uint8_t lead = bytes[i];
    if (lead < 0x80) {
      ++i;
      continue;
    }
    std::size_t length = 0;
    std::uint32_t minimum = 0;
    std::uint32_t codepoint = 0;
    if (lead >= 0xC2 && lead <= 0xDF) {
      length = 2;
      minimum = 0x80;
      codepoint = lead & 0x1F;
    } else if (lead >= 0xE0 && lead <= 0xEF) {
      length = 3;
      minimum = 0x800;
      codepoint = lead & 0x0F;
    } else if (lead >= 0xF0 && lead <= 0xF4) {
      length = 4;
      minimum = 0x10000;
      codepoint = lead & 0x07;
    } else {
      return false;
    }
    if (i + length > s.size()) {
      return false;
    }
    for (std::size_t k = 1; k < length; ++k) {
      const std::uint8_t cont = bytes[i + k];
      if (cont < 0x80 || cont > 0xBF) {
        return false;
      }
      codepoint = (codepoint << 6) | (cont & 0x3F);
    }
    if (codepoint < minimum || codepoint > 0x10FFFF ||
        (codepoint >= 0xD800 && codepoint <= 0xDFFF)) {
      return false;
    }
    i += length;
  }
  return true;
}

/**
 * @param c Byte to classify.
 * @return Whether the byte may appear in an HTTP field name.
 */
bool IsHeaderTokenChar(unsigned char c) {
  if ((c >= '0' && c <= '9') || (c >= 'A' && c <= 'Z') ||
      (c >= 'a' && c <= 'z')) {
    return true;
  }
  switch (c) {
    case '!':
    case '#':
    case '$':
    case '%':
    case '&':
    case '\'':
    case '*':
    case '+':
    case '-':
    case '.':
    case '^':
    case '_':
    case '`':
    case '|':
    case '~':
      return true;
    default:
      return false;
  }
}

/**
 * @param value Candidate HTTP field name.
 * @return Whether the value is a nonempty HTTP token.
 */
bool IsHeaderToken(std::string_view value) {
  if (value.empty()) {
    return false;
  }
  for (char c : value) {
    if (!IsHeaderTokenChar(static_cast<unsigned char>(c))) {
      return false;
    }
  }
  return true;
}

/**
 * @param value Trimmed header field value.
 * @return Whether the value contains a control byte other than tab.
 */
bool HasInvalidHeaderValueByte(std::string_view value) {
  const auto* bytes = reinterpret_cast<const std::uint8_t*>(value.data());
  constexpr std::uint64_t kHighBits = 0x8080808080808080ULL;
  constexpr std::uint64_t kLow7Bits = 0x7f7f7f7f7f7f7f7fULL;
  constexpr std::uint64_t kBias = 0x6060606060606060ULL;
  std::size_t i = 0;
  while (i < value.size()) {
    if (value.size() - i >= sizeof(std::uint64_t)) {
      std::uint64_t word;
      std::memcpy(&word, bytes + i, sizeof(word));
      // Low seven bits below 0x20 plus 0x60 leave bit 7 clear. Mask out
      // high-bit bytes, which belong to UTF-8 sequences rather than controls.
      const std::uint64_t biased = (word & kLow7Bits) + kBias;
      if (((~biased) & kHighBits & ~word) == 0) {
        i += sizeof(word);
        continue;
      }
      const std::size_t end = i + sizeof(word);
      for (; i < end; ++i) {
        if (bytes[i] < 0x20 && bytes[i] != '\t') {
          return true;
        }
      }
      continue;
    }
    if (bytes[i] < 0x20 && bytes[i] != '\t') {
      return true;
    }
    ++i;
  }
  return false;
}

/**
 * @param digits Nonempty unsigned decimal text.
 * @param[out] out Parsed value, unchanged on failure.
 * @return Whether the digits form a value that fits in 64 bits.
 */
bool ParseU64(std::string_view digits, std::uint64_t& out) {
  if (digits.empty()) {
    return false;
  }
  std::uint64_t value = 0;
  for (char c : digits) {
    if (c < '0' || c > '9') {
      return false;
    }
    const std::uint64_t digit = static_cast<std::uint64_t>(c - '0');
    if (value > (std::numeric_limits<std::uint64_t>::max() - digit) / 10) {
      return false;
    }
    value = value * 10 + digit;
  }
  out = value;
  return true;
}

/**
 * @brief Replaces all case-insensitive matches for a response header.
 * @param headers Existing CRLF-delimited header block.
 * @param name Header name to set.
 * @param value New value to append after the other headers.
 * @return Updated block including its terminating blank line.
 */
std::string SetHeaderImpl(std::string_view headers, std::string_view name,
                          std::string_view value) {
  std::string joined;
  joined.reserve(headers.size() + name.size() + value.size() + 6);
  bool first = true;
  std::size_t at = 0;
  for (;;) {
    const std::size_t found = headers.find("\r\n", at);
    const std::size_t end = found == std::string_view::npos ? headers.size()
                                                            : found;
    const std::string_view line = headers.substr(at, end - at);
    bool keep = !line.empty();
    if (keep) {
      const std::size_t colon = line.find(':');
      if (colon != std::string_view::npos &&
          EqIgnoreCase(TrimView(line.substr(0, colon)), name)) {
        keep = false;
      }
    }
    if (keep) {
      if (!first) {
        joined += "\r\n";
      }
      joined.append(line.data(), line.size());
      first = false;
    }
    if (found == std::string_view::npos) {
      break;
    }
    at = found + 2;
  }
  if (!first) {
    joined += "\r\n";
  }
  joined.append(name.data(), name.size());
  joined += ": ";
  joined.append(value.data(), value.size());
  joined += "\r\n\r\n";
  return joined;
}

/**
 * @param s Text to copy.
 * @return The text's bytes without a trailing null terminator.
 */
std::vector<std::uint8_t> ToBytes(const std::string& s) {
  return std::vector<std::uint8_t>(s.begin(), s.end());
}

/**
 * @brief Splits a request line into its three whitespace-delimited tokens.
 * @param line Request line without its CRLF.
 * @param[out] method First token.
 * @param[out] target Second token.
 * @param[out] version Third token.
 * @return Whether the line has exactly three tokens.
 */
bool SplitRequestLine(std::string_view line, std::string_view& method,
                      std::string_view& target, std::string_view& version) {
  std::string_view tokens[3];
  std::size_t count = 0;
  std::size_t i = 0;
  while (i < line.size()) {
    while (i < line.size() && IsAsciiWs(line[i])) {
      ++i;
    }
    if (i >= line.size()) {
      break;
    }
    std::size_t end = i;
    while (end < line.size() && !IsAsciiWs(line[end])) {
      ++end;
    }
    if (count == 3) {
      return false;
    }
    tokens[count++] = line.substr(i, end - i);
    i = end;
  }
  if (count != 3) {
    return false;
  }
  method = tokens[0];
  target = tokens[1];
  version = tokens[2];
  return true;
}

/**
 * @param raw One Transfer-Encoding field value.
 * @param[in,out] coding_count Number of codings accumulated so far.
 * @param[in,out] single_is_chunked Whether the first coding is chunked.
 * @return Whether every coding is a nonempty token without parameters.
 */
bool AccumulateTransferCodings(std::string_view raw,
                               std::size_t& coding_count,
                               bool& single_is_chunked) {
  std::size_t at = 0;
  for (;;) {
    const std::size_t comma = raw.find(',', at);
    const std::size_t end =
        comma == std::string_view::npos ? raw.size() : comma;
    const std::string_view coding = TrimView(raw.substr(at, end - at));
    if (coding.empty() || coding.find(';') != std::string_view::npos) {
      return false;
    }
    ++coding_count;
    if (coding_count == 1) {
      single_is_chunked = EqIgnoreCase(coding, "chunked");
    } else {
      single_is_chunked = false;
    }
    if (comma == std::string_view::npos) {
      break;
    }
    at = comma + 1;
  }
  return true;
}

/**
 * @brief Validates and records request body framing from parsed headers.
 * @param headers Wire-order headers.
 * @param policy Whether body framing is accepted.
 * @param transfer_encoding_count Number of Transfer-Encoding headers.
 * @param first_transfer_encoding_index Index of the first Transfer-Encoding
 *        header.
 * @param content_length_count Number of Content-Length headers.
 * @param first_content_length_index Index of the first Content-Length header.
 * @param expect_count Number of Expect headers.
 * @param first_expect_index Index of the first Expect header.
 * @param[out] framing Framing fields populated on success.
 * @return A diagnostic when framing is unsupported or ambiguous, otherwise
 *         @c nullopt.
 */
std::optional<std::string> ParseRequestBodyFraming(
    const std::vector<std::pair<std::string, std::string>>& headers,
    RequestBodyPolicy policy, std::size_t transfer_encoding_count,
    std::size_t first_transfer_encoding_index,
    std::size_t content_length_count,
    std::size_t first_content_length_index, std::size_t expect_count,
    std::size_t first_expect_index, RequestBodyFraming& framing) {
  if (expect_count != 0) {
    if (expect_count != 1) {
      framing.unsupported_expectation = true;
    } else {
      const std::string_view value =
          TrimView(headers[first_expect_index].second);
      if (EqIgnoreCase(value, "100-continue")) {
        framing.expects_continue = true;
      } else {
        framing.unsupported_expectation = true;
      }
    }
  }

  if (transfer_encoding_count != 0 && content_length_count != 0) {
    return "ambiguous request framing: both transfer-encoding and content-length";
  }

  if (transfer_encoding_count != 0) {
    std::size_t coding_count = 0;
    bool single_is_chunked = false;
    if (transfer_encoding_count == 1) {
      if (!AccumulateTransferCodings(
              headers[first_transfer_encoding_index].second, coding_count,
              single_is_chunked)) {
        return "unsupported transfer-encoding";
      }
    } else {
      for (std::size_t i = first_transfer_encoding_index;
           i < headers.size(); ++i) {
        if (!EqIgnoreCase(headers[i].first, "transfer-encoding")) {
          continue;
        }
        if (!AccumulateTransferCodings(headers[i].second, coding_count,
                                       single_is_chunked)) {
          return "unsupported transfer-encoding";
        }
      }
    }
    if (coding_count != 1 || !single_is_chunked) {
      return "unsupported transfer-encoding";
    }
    if (policy == RequestBodyPolicy::Reject) {
      return "transfer-encoding is not supported";
    }
    framing.chunked = true;
    framing.present = true;
  }

  if (content_length_count != 0) {
    std::optional<std::uint64_t> length;
    auto consume = [&](std::string_view raw) -> std::optional<std::string> {
      std::uint64_t parsed = 0;
      if (!ParseU64(TrimView(raw), parsed)) {
        return "invalid Content-Length header";
      }
      if (length.has_value() && *length != parsed) {
        return "ambiguous Content-Length headers";
      }
      length = parsed;
      return std::nullopt;
    };
    if (content_length_count == 1) {
      if (auto error = consume(headers[first_content_length_index].second);
          error.has_value()) {
        return error;
      }
    } else {
      for (std::size_t i = first_content_length_index; i < headers.size();
           ++i) {
        if (!EqIgnoreCase(headers[i].first, "content-length")) {
          continue;
        }
        if (auto error = consume(headers[i].second); error.has_value()) {
          return error;
        }
      }
    }
    if (policy == RequestBodyPolicy::Reject) {
      return "GET and HEAD bodies or content-length framing are not supported";
    }
    framing.content_length = length;
    framing.present = true;
  }
  return std::nullopt;
}

}  // namespace

std::optional<std::string> HttpRequest::header(const std::string& name) const {
  for (const auto& [key, value] : headers) {
    if (EqIgnoreCase(key, name)) {
      return value;
    }
  }
  return std::nullopt;
}

std::optional<std::string> normalize_authority_host(
    const std::string& authority) {
  const std::string_view value = TrimView(authority);
  if (value.empty()) {
    return std::nullopt;
  }
  for (char c : value) {
    const auto byte = static_cast<unsigned char>(c);
    if (byte <= 0x20 || byte == 0x7f || c == '@' || c == '/' || c == '\\' ||
        c == '?' || c == '#' || c == ',') {
      return std::nullopt;
    }
  }
  std::string_view host;
  if (value.front() == '[') {
    const std::size_t close = value.find(']');
    if (close == std::string_view::npos || close == 1) {
      return std::nullopt;
    }
    host = value.substr(1, close - 1);
    const std::string_view tail = value.substr(close + 1);
    if (!tail.empty()) {
      if (tail.front() != ':' || tail.size() == 1) {
        return std::nullopt;
      }
      std::uint64_t parsed = 0;
      if (!ParseU64(tail.substr(1), parsed) || parsed > 65535) {
        return std::nullopt;
      }
    }
  } else {
    const std::size_t first_colon = value.find(':');
    if (first_colon != std::string_view::npos) {
      if (value.find(':', first_colon + 1) != std::string_view::npos) {
        return std::nullopt;
      }
      const std::string_view port = value.substr(first_colon + 1);
      std::uint64_t parsed = 0;
      if (port.empty() || !ParseU64(port, parsed) || parsed > 65535) {
        return std::nullopt;
      }
      host = value.substr(0, first_colon);
    } else {
      host = value;
    }
  }
  if (host.empty()) {
    return std::nullopt;
  }
  std::string result(host);
  for (char& c : result) {
    c = ToLowerAscii(c);
  }
  return result;
}

bool HttpRequest::keep_alive() const {
  bool has_close = false;
  bool has_keep_alive = false;
  for (const auto& [key, value] : headers) {
    if (!EqIgnoreCase(key, "connection")) {
      continue;
    }
    const std::string_view raw = value;
    std::size_t at = 0;
    for (;;) {
      const std::size_t comma = raw.find(',', at);
      const std::size_t end =
          comma == std::string_view::npos ? raw.size() : comma;
      const std::string_view token = TrimView(raw.substr(at, end - at));
      if (EqIgnoreCase(token, "close")) {
        has_close = true;
      } else if (EqIgnoreCase(token, "keep-alive")) {
        has_keep_alive = true;
      }
      if (comma == std::string_view::npos) {
        break;
      }
      at = comma + 1;
    }
  }
  if (has_close) {
    return false;
  }
  return has_keep_alive || version == "HTTP/1.1";
}

bool HttpRequest::is_head() const { return EqIgnoreCase(method, "HEAD"); }

RequestReadError RequestReadError::io_error(runtime::IoError error) {
  RequestReadError result;
  result.kind = Kind::Io;
  result.io = error;
  return result;
}

RequestReadError RequestReadError::header_too_large() {
  RequestReadError result;
  result.kind = Kind::HeaderTooLarge;
  return result;
}

RequestReadError RequestReadError::malformed(std::string message) {
  RequestReadError result;
  result.kind = Kind::Malformed;
  result.message = std::move(message);
  return result;
}

RequestReadError RequestReadError::timed_out() {
  RequestReadError result;
  result.kind = Kind::TimedOut;
  return result;
}

namespace http_internal {

runtime::Expected<bool, RequestReadError> ParseRequestBlock(
    std::string_view bytes, RequestBodyPolicy policy, HttpRequest& request) {
  using Result = runtime::Expected<bool, RequestReadError>;
  if (!IsValidUtf8(bytes)) {
    return Result::fail(
        RequestReadError::malformed("request is not UTF-8 headers"));
  }
  if (bytes.size() < kTerminator.size() ||
      bytes.substr(bytes.size() - kTerminator.size()) != kTerminator) {
    return Result::fail(RequestReadError::malformed(
        "request headers must end with CRLFCRLF"));
  }
  const std::string_view header_block =
      bytes.substr(0, bytes.size() - kTerminator.size());
  const std::size_t first_eol = header_block.find("\r\n");
  const std::size_t request_line_end =
      first_eol == std::string_view::npos ? header_block.size() : first_eol;
  const std::string_view request_line =
      header_block.substr(0, request_line_end);
  if (request_line.empty()) {
    return Result::fail(
        RequestReadError::malformed("missing request line"));
  }
  std::string_view method;
  std::string_view target;
  std::string_view version;
  if (!SplitRequestLine(request_line, method, target, version)) {
    return Result::fail(
        RequestReadError::malformed("malformed request line"));
  }
  request.method.assign(method.data(), method.size());
  request.target.assign(target.data(), target.size());
  request.version.assign(version.data(), version.size());
  if (request.version != "HTTP/1.0" && request.version != "HTTP/1.1") {
    return Result::fail(
        RequestReadError::malformed("unsupported HTTP version"));
  }
  if (target.empty() || target.front() != '/' ||
      target.find_first_of("#\\\0", 0, 3) != std::string_view::npos) {
    return Result::fail(
        RequestReadError::malformed("invalid request target"));
  }
  const std::size_t query = target.find('?');
  const std::string_view path =
      query == std::string_view::npos ? target : target.substr(0, query);
  if (path.empty()) {
    return Result::fail(
        RequestReadError::malformed("invalid or traversing path"));
  }
  for (std::size_t at = 0;;) {
    const std::size_t slash = path.find('/', at);
    const std::size_t end = slash == std::string_view::npos ? path.size()
                                                            : slash;
    if (path.substr(at, end - at) == "..") {
      return Result::fail(
          RequestReadError::malformed("invalid or traversing path"));
    }
    if (slash == std::string_view::npos) {
      break;
    }
    at = slash + 1;
  }
  request.path.assign(path.data(), path.size());

  std::size_t host_fields = 0;
  std::size_t range_count = 0;
  std::size_t first_range_index = 0;
  std::size_t transfer_encoding_count = 0;
  std::size_t first_transfer_encoding_index = 0;
  std::size_t content_length_count = 0;
  std::size_t first_content_length_index = 0;
  std::size_t expect_count = 0;
  std::size_t first_expect_index = 0;

  if (first_eol != std::string_view::npos) {
    const std::size_t header_start = first_eol + 2;
    request.headers.reserve(8);
    for (std::size_t at = header_start;;) {
      const std::size_t eol = header_block.find("\r\n", at);
      const std::size_t end =
          eol == std::string_view::npos ? header_block.size() : eol;
      const std::string_view line = header_block.substr(at, end - at);
      const std::size_t colon = line.find(':');
      if (colon == std::string_view::npos) {
        return Result::fail(
            RequestReadError::malformed("malformed header"));
      }
      const std::string_view name = TrimView(line.substr(0, colon));
      const std::string_view value = TrimView(line.substr(colon + 1));
      if (!IsHeaderToken(name) || HasInvalidHeaderValueByte(value)) {
        return Result::fail(
            RequestReadError::malformed("invalid header"));
      }
      request.headers.emplace_back(name, value);
      const std::size_t header_index = request.headers.size() - 1;
      switch (ToLowerAscii(name.front())) {
        case 'c':
          if (EqIgnoreCase(name, "content-length")) {
            if (content_length_count == 0) {
              first_content_length_index = header_index;
            }
            ++content_length_count;
          }
          break;
        case 'e':
          if (EqIgnoreCase(name, "expect")) {
            if (expect_count == 0) {
              first_expect_index = header_index;
            }
            ++expect_count;
          }
          break;
        case 'h':
          if (EqIgnoreCase(name, "host")) {
            ++host_fields;
            if (host_fields == 1) {
              request.authority.assign(value.data(), value.size());
            } else if (host_fields == 2) {
              request.authority.clear();
            }
          }
          break;
        case 'r':
          if (EqIgnoreCase(name, "range")) {
            if (range_count == 0) {
              first_range_index = header_index;
            }
            ++range_count;
          }
          break;
        case 't':
          if (EqIgnoreCase(name, "transfer-encoding")) {
            if (transfer_encoding_count == 0) {
              first_transfer_encoding_index = header_index;
            }
            ++transfer_encoding_count;
          }
          break;
        default:
          break;
      }
      if (eol == std::string_view::npos) {
        break;
      }
      at = eol + 2;
    }
  }
  if (host_fields > 1) {
    request.authority.clear();
  }

  if (range_count == 0) {
    request.range.kind = RequestRange::Kind::None;
  } else if (range_count == 1) {
    auto parsed = parse_range_header(request.headers[first_range_index].second);
    if (parsed.has_value()) {
      request.range.kind = RequestRange::Kind::Single;
      request.range.spec = parsed.value();
    } else {
      request.range.kind = RequestRange::Kind::Invalid;
    }
  } else {
    request.range.kind = RequestRange::Kind::Invalid;
  }

  if (auto framing_error = ParseRequestBodyFraming(
          request.headers, policy, transfer_encoding_count,
          first_transfer_encoding_index, content_length_count,
          first_content_length_index, expect_count, first_expect_index,
          request.framing);
      framing_error.has_value()) {
    return Result::fail(RequestReadError::malformed(*framing_error));
  }
  return Result::ok(true);
}

}  // namespace http_internal

runtime::Expected<HttpRequest, RequestReadError> parse_http_request(
    const std::string& bytes) {
  return parse_http_request(bytes, RequestBodyPolicy::Reject);
}

runtime::Expected<HttpRequest, RequestReadError> parse_http_request(
    const std::string& bytes, RequestBodyPolicy policy) {
  using Result = runtime::Expected<HttpRequest, RequestReadError>;
  HttpRequest request;
  auto parsed = http_internal::ParseRequestBlock(bytes, policy, request);
  if (!parsed.has_value()) return Result::fail(parsed.error());
  return Result::ok(std::move(request));
}

runtime::Expected<ByteRangeSpec, RangeParseError> parse_range_header(
    const std::string& value) {
  using Result = runtime::Expected<ByteRangeSpec, RangeParseError>;
  constexpr std::string_view kPrefix = "bytes=";
  const std::string_view raw = value;
  if (raw.rfind(kPrefix, 0) != 0) {
    return Result::fail(RangeParseError{});
  }
  const std::string_view rest = raw.substr(kPrefix.size());
  if (rest.empty() || rest.find(',') != std::string_view::npos) {
    return Result::fail(RangeParseError{});
  }
  for (char c : rest) {
    if (IsAsciiWs(c)) {
      return Result::fail(RangeParseError{});
    }
  }
  const std::size_t dash = rest.find('-');
  if (dash == std::string_view::npos) {
    return Result::fail(RangeParseError{});
  }
  const std::string_view start = rest.substr(0, dash);
  const std::string_view end = rest.substr(dash + 1);
  if (start.empty() && end.empty()) {
    return Result::fail(RangeParseError{});
  }
  ByteRangeSpec spec;
  if (start.empty()) {
    std::uint64_t suffix = 0;
    if (!ParseU64(end, suffix) || suffix == 0) {
      return Result::fail(RangeParseError{});
    }
    spec.start = std::nullopt;
    spec.end = suffix;
    return Result::ok(spec);
  }
  std::uint64_t parsed_start = 0;
  if (!ParseU64(start, parsed_start)) {
    return Result::fail(RangeParseError{});
  }
  spec.start = parsed_start;
  if (end.empty()) {
    spec.end = std::nullopt;
    return Result::ok(spec);
  }
  std::uint64_t parsed_end = 0;
  if (!ParseU64(end, parsed_end) || parsed_end < parsed_start) {
    return Result::fail(RangeParseError{});
  }
  spec.end = parsed_end;
  return Result::ok(spec);
}

namespace {

/**
 * @brief Converts a parsed range into inclusive offsets for a body.
 * @param spec Range from the request.
 * @param length Full body size in bytes.
 * @return Inclusive first and last offsets, or @c nullopt if unsatisfiable.
 */
std::optional<std::pair<std::size_t, std::size_t>> ResolvedRange(
    const ByteRangeSpec& spec, std::size_t length) {
  if (length == 0) {
    return std::nullopt;
  }
  const std::uint64_t len = static_cast<std::uint64_t>(length);
  std::uint64_t start = 0;
  std::uint64_t end = 0;
  if (spec.start.has_value() && spec.end.has_value()) {
    start = *spec.start;
    end = std::min<std::uint64_t>(*spec.end, len - 1);
  } else if (spec.start.has_value()) {
    start = *spec.start;
    end = len - 1;
  } else if (spec.end.has_value()) {
    const std::uint64_t suffix = *spec.end;
    start = suffix < len ? len - suffix : 0;
    end = len - 1;
  } else {
    return std::nullopt;
  }
  if (start >= len || start > end) {
    return std::nullopt;
  }
  return std::make_pair(static_cast<std::size_t>(start),
                        static_cast<std::size_t>(end));
}

/**
 * @brief Constructs a 416 response using the original representation length.
 * @param headers Headers to carry forward with range and length updates.
 * @param original_length Byte count of the original response body.
 * @param head Whether to omit the error body.
 * @return The response with an unsatisfied Content-Range value.
 */
HttpResponse RangeErrorImpl(const std::string& headers,
                            std::size_t original_length, bool head) {
  HttpResponse response;
  response.status = "HTTP/1.1 416 Range Not Satisfiable\r\n";
  response.body = ToBytes("<h1>416 Range Not Satisfiable</h1>");
  response.headers = SetHeaderImpl(
      headers, "Content-Range", "bytes */" + std::to_string(original_length));
  response.headers = SetHeaderImpl(response.headers, "Content-Length",
                                   std::to_string(response.body.size()));
  if (head) {
    response.body.clear();
  }
  return response;
}

}  // namespace

namespace http_internal {

std::string SetHeader(std::string_view headers, std::string_view name,
                      std::string_view value) {
  return SetHeaderImpl(headers, name, value);
}

std::optional<std::pair<std::size_t, std::size_t>> ResolveRange(
    const ByteRangeSpec& spec, std::size_t length) {
  return ResolvedRange(spec, length);
}

HttpResponse RangeError(const std::string& headers, std::size_t original_length,
                        bool head) {
  return RangeErrorImpl(headers, original_length, head);
}

}  // namespace http_internal

HttpResponse finalize_response(HttpResponse response,
                               const HttpRequest& request) {
  const std::size_t original_length = response.body.size();
  const bool successful = response.status.rfind("HTTP/1.1 200 ", 0) == 0;
  if (successful) {
    response.headers =
        SetHeaderImpl(response.headers, "Accept-Ranges", "bytes");
  }
  if (successful) {
    if (request.range.kind == RequestRange::Kind::Invalid) {
      HttpResponse error =
          RangeErrorImpl(response.headers, original_length, false);
      response.headers = error.headers;
      response.status = error.status;
      response.body = error.body;
      // The shared HEAD handling below clears the body for HEAD.
    } else if (request.range.kind == RequestRange::Kind::Single &&
               request.range.spec.has_value()) {
      const auto resolved = ResolvedRange(*request.range.spec, original_length);
      if (!resolved.has_value()) {
        return RangeErrorImpl(response.headers, original_length,
                              request.is_head());
      }
      const auto [start, end] = *resolved;
      response.status = "HTTP/1.1 206 Partial Content\r\n";
      response.body = std::vector<std::uint8_t>(
          response.body.begin() + static_cast<std::ptrdiff_t>(start),
          response.body.begin() + static_cast<std::ptrdiff_t>(end) + 1);
      response.headers =
          SetHeaderImpl(response.headers, "Content-Range",
                        "bytes " + std::to_string(start) + "-" +
                            std::to_string(end) + "/" +
                            std::to_string(original_length));
      response.headers = SetHeaderImpl(response.headers, "Content-Length",
                                       std::to_string(response.body.size()));
    } else {
      response.headers = SetHeaderImpl(response.headers, "Content-Length",
                                       std::to_string(original_length));
    }
  }
  if (request.is_head()) {
    response.body.clear();
  }
  return response;
}

}  // namespace ronfire
