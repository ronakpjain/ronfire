/** @file plugins/reverse_proxy.cpp @brief Host/path reverse proxy with fixed origins. */

#include "plugins/reverse_proxy.h"

#include <algorithm>
#include <chrono>
#include <limits>
#include <set>
#include <string_view>
#include <utility>
#include <vector>

#include "auth.h"
#include "plugins/upstream.h"
#include "runtime/loop.h"
#include "websocket.h"

namespace ronfire::reverse_proxy {
namespace {

/**
 * @param value Candidate plugin, instance, or field name.
 * @return Whether the value is a nonempty HTTP token.
 */
bool IsHttpToken(const std::string& value) {
  if (value.empty()) {
    return false;
  }
  static constexpr std::string_view kSpecials = "!#$%&'*+-.^_`|~";
  for (char c : value) {
    const bool alnum = (c >= '0' && c <= '9') || (c >= 'A' && c <= 'Z') ||
                       (c >= 'a' && c <= 'z');
    if (!alnum && kSpecials.find(c) == std::string_view::npos) {
      return false;
    }
  }
  return true;
}

/**
 * @param c Character to fold.
 * @return The ASCII lowercase equivalent, or the original byte.
 */
char ToLowerAscii(char c) {
  return static_cast<char>((c >= 'A' && c <= 'Z') ? c + ('a' - 'A') : c);
}

/**
 * @param a First text.
 * @param b Second text.
 * @return Whether both texts match with ASCII case folded.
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
 * @param text Text to inspect.
 * @param prefix Candidate prefix.
 * @return Whether @p text starts with @p prefix, ASCII case folded.
 */
bool StartsWithIgnoreCase(std::string_view text, std::string_view prefix) {
  return text.size() >= prefix.size() &&
         EqIgnoreCase(text.substr(0, prefix.size()), prefix);
}

/**
 * @param s Input text.
 * @return A copy with ASCII uppercase letters folded to lowercase.
 */
std::string ToLower(std::string s) {
  for (char& c : s) {
    c = ToLowerAscii(c);
  }
  return s;
}

/**
 * @param text Text to trim.
 * @return @p text without leading or trailing space, tab, or carriage return.
 */
std::string_view TrimView(std::string_view text) {
  std::size_t start = 0;
  while (start < text.size() &&
         (text[start] == ' ' || text[start] == '\t' || text[start] == '\r')) {
    ++start;
  }
  std::size_t end = text.size();
  while (end > start &&
         (text[end - 1] == ' ' || text[end - 1] == '\t' ||
          text[end - 1] == '\r')) {
    --end;
  }
  return text.substr(start, end - start);
}

/**
 * @param text Text to trim.
 * @return @p text without leading or trailing optional whitespace.
 */
std::string_view TrimOwsView(std::string_view text) {
  std::size_t start = 0;
  while (start < text.size() &&
         (text[start] == ' ' || text[start] == '\t')) {
    ++start;
  }
  std::size_t end = text.size();
  while (end > start && (text[end - 1] == ' ' || text[end - 1] == '\t')) {
    --end;
  }
  return text.substr(start, end - start);
}

/** @brief ASCII-case-insensitive ordering for header names and tokens. */
struct CaseInsensitiveLess {
  /// @param a First token.
  /// @param b Second token.
  /// @return Whether a sorts before b ignoring ASCII case.
  bool operator()(std::string_view a, std::string_view b) const {
    const std::size_t count = std::min(a.size(), b.size());
    for (std::size_t i = 0; i < count; ++i) {
      const char left = ToLowerAscii(a[i]);
      const char right = ToLowerAscii(b[i]);
      if (left != right) {
        return left < right;
      }
    }
    return a.size() < b.size();
  }
};

/**
 * @brief Reads a required unsigned decimal config field.
 * @param fields Section fields.
 * @param name Field to read.
 * @param allow_zero Whether zero is permitted.
 * @return Parsed 64-bit value.
 * @throws ConfigError If missing, malformed, or out of range.
 */
std::uint64_t ParseInteger(const std::map<std::string, std::string>& fields,
                           const std::string& name, bool allow_zero) {
  const auto it = fields.find(name);
  if (it == fields.end()) {
    throw ConfigError("missing reverse_proxy field: " + name);
  }
  const std::string& text = it->second;
  if (text.empty() ||
      text.find_first_not_of("0123456789") != std::string::npos) {
    throw ConfigError("reverse_proxy field " + name +
                      " must be a non-negative integer");
  }
  std::uint64_t value = 0;
  for (char c : text) {
    const std::uint64_t digit = static_cast<std::uint64_t>(c - '0');
    if (value > (std::numeric_limits<std::uint64_t>::max() - digit) / 10) {
      throw ConfigError("reverse_proxy field " + name + " is too large");
    }
    value = value * 10 + digit;
  }
  if (!allow_zero && value == 0) {
    throw ConfigError("reverse_proxy field " + name +
                      " must be greater than zero");
  }
  return value;
}

/**
 * @brief Validates and normalizes a configured virtual-host name.
 * @param host Raw host field, which must not include a port.
 * @return Lowercase hostname without brackets for IPv6 literals.
 * @throws ConfigError If the host is empty or contains invalid characters.
 */
std::string ValidateConfiguredHost(const std::string& host) {
  if (host.empty()) {
    throw ConfigError("reverse_proxy host must not be empty");
  }
  if (host.size() > 253) {
    throw ConfigError("reverse_proxy host is too long");
  }
  const bool bracketed = host.front() == '[' && host.back() == ']';
  const std::string inner =
      bracketed ? host.substr(1, host.size() - 2) : host;
  if (inner.empty()) {
    throw ConfigError("invalid reverse_proxy host: \"" + host + "\"");
  }
  for (char c : inner) {
    const bool ok = (c >= '0' && c <= '9') || (c >= 'A' && c <= 'Z') ||
                    (c >= 'a' && c <= 'z') || c == '.' || c == '-' ||
                    (bracketed && c == ':');
    if (!ok) {
      throw ConfigError("invalid reverse_proxy host: \"" + host + "\"");
    }
  }
  if (!bracketed &&
      (inner.front() == '.' || inner.back() == '.' ||
       inner.find("..") != std::string::npos)) {
    throw ConfigError("invalid reverse_proxy host: \"" + host + "\"");
  }
  return ToLower(inner);
}

/**
 * @brief Validates a prefix as a slash-prefixed path without a trailing slash.
 * @param prefix Raw configured prefix.
 * @return The normalized prefix, keeping @c / as the catchall.
 * @throws ConfigError If the path is invalid or has a trailing slash.
 */
std::string ValidatePrefix(const std::string& prefix) {
  validate_route_path(prefix);
  if (prefix.size() > 1 && prefix.back() == '/') {
    throw ConfigError(
        "reverse_proxy prefix must not end with / (except the catchall /)");
  }
  return prefix;
}

/**
 * @param code Upstream or local status code.
 * @return A standard reason phrase, or a generic diagnostic.
 */
std::string_view ReasonPhrase(int code) {
  switch (code) {
    case 200: return "OK";
    case 201: return "Created";
    case 202: return "Accepted";
    case 204: return "No Content";
    case 206: return "Partial Content";
    case 301: return "Moved Permanently";
    case 302: return "Found";
    case 303: return "See Other";
    case 304: return "Not Modified";
    case 307: return "Temporary Redirect";
    case 308: return "Permanent Redirect";
    case 400: return "Bad Request";
    case 401: return "Unauthorized";
    case 403: return "Forbidden";
    case 404: return "Not Found";
    case 405: return "Method Not Allowed";
    case 410: return "Gone";
    case 413: return "Content Too Large";
    case 417: return "Expectation Failed";
    case 429: return "Too Many Requests";
    case 500: return "Internal Server Error";
    case 502: return "Bad Gateway";
    case 503: return "Service Unavailable";
    case 504: return "Gateway Timeout";
    default: return "<unknown status code>";
  }
}

/**
 * @param name Header name.
 * @return Whether the field is hop-by-hop and must not be forwarded.
 */
bool IsHopByHop(std::string_view name) {
  return EqIgnoreCase(name, "connection") ||
         EqIgnoreCase(name, "keep-alive") ||
         EqIgnoreCase(name, "proxy-authenticate") ||
         EqIgnoreCase(name, "proxy-authorization") ||
         EqIgnoreCase(name, "te") || EqIgnoreCase(name, "trailer") ||
         EqIgnoreCase(name, "transfer-encoding") ||
         EqIgnoreCase(name, "upgrade") ||
         EqIgnoreCase(name, "proxy-connection");
}

/**
 * @param name Header name.
 * @return Whether the field carries forwarding metadata supplied by the client.
 */
bool IsForwardingMetadata(std::string_view name) {
  return EqIgnoreCase(name, "forwarded") ||
         EqIgnoreCase(name, "x-real-ip") ||
         EqIgnoreCase(name, "x-client-ip") ||
         EqIgnoreCase(name, "true-client-ip") ||
         EqIgnoreCase(name, "cf-connecting-ip") ||
         StartsWithIgnoreCase(name, "x-forwarded-") ||
         StartsWithIgnoreCase(name, "x-original-forwarded-");
}

/**
 * @brief Collects tokens nominated by Connection headers.
 * @param headers Wire-order header fields.
 * @return Case-insensitive token views referencing @p headers values.
 */
class ConnectionTokens {
 public:
  /**
   * @param headers Wire-order header fields.
   * @return Deduplicated tokens nominated by all Connection fields.
   */
  static ConnectionTokens Parse(
      const std::vector<std::pair<std::string, std::string>>& headers) {
    ConnectionTokens result;
    for (const auto& [name, value] : headers) {
      if (!EqIgnoreCase(name, "connection")) {
        continue;
      }
      const std::string_view text = value;
      std::size_t at = 0;
      for (;;) {
        const std::size_t comma = text.find(',', at);
        const std::string_view piece = TrimView(text.substr(
            at, comma == std::string_view::npos ? std::string_view::npos
                                                : comma - at));
        if (!piece.empty()) {
          result.tokens_.push_back(piece);
        }
        if (comma == std::string_view::npos) {
          break;
        }
        at = comma + 1;
      }
    }
    std::sort(result.tokens_.begin(), result.tokens_.end(),
              CaseInsensitiveLess{});
    result.tokens_.erase(
        std::unique(result.tokens_.begin(), result.tokens_.end(),
                    [](std::string_view a, std::string_view b) {
                      return EqIgnoreCase(a, b);
                    }),
        result.tokens_.end());
    return result;
  }

  /**
   * @param name Header name to look up.
   * @return Whether any Connection token names @p name.
   */
  bool Contains(std::string_view name) const {
    return std::binary_search(tokens_.begin(), tokens_.end(), name,
                              CaseInsensitiveLess{});
  }

 private:
  std::vector<std::string_view> tokens_; ///< Sorted unique token views.
};

/**
 * @brief Validates an origin-form target before forwarding it.
 * @param target Original local target including query.
 * @return Whether the target is safe to place in an upstream request line.
 */
bool IsSafeTarget(const std::string& target) {
  if (target.empty() || target.front() != '/') {
    return false;
  }
  for (char c : target) {
    const auto byte = static_cast<unsigned char>(c);
    if (byte < 0x21 || byte == 0x7f || c == '#' || c == '\\') {
      return false;
    }
  }
  return true;
}

/**
 * @brief Joins an origin base path/query with the preserved local target.
 *
 * The incoming path is appended to the base path. Query strings are merged
 * deterministically: origin parameters come first, then incoming parameters,
 * separated by @c &. A present-but-empty incoming query is preserved.
 *
 * @param origin Fixed origin.
 * @param target Original local target including query.
 * @return The upstream origin-form target.
 */
std::string JoinTarget(const upstream::Url& origin,
                       const std::string& target) {
  const std::size_t question = target.find('?');
  const std::string incoming_path =
      question == std::string::npos ? target : target.substr(0, question);
  const bool incoming_has_query = question != std::string::npos;
  const std::string incoming_query =
      incoming_has_query ? target.substr(question + 1) : std::string();

  std::string path = incoming_path;
  if (!origin.base_path.empty()) {
    std::string base = origin.base_path;
    while (base.size() > 1 && base.back() == '/') {
      base.pop_back();
    }
    if (path == "/") {
      path = base + "/";
    } else if (path.front() == '/') {
      path = base + path;
    } else {
      path = base + "/" + path;
    }
  }
  if (origin.base_query.empty() && !incoming_has_query) {
    return path;
  }
  std::string query = origin.base_query;
  if (incoming_has_query) {
    if (!query.empty()) {
      query += '&';
    }
    query += incoming_query;
  }
  return path + "?" + query;
}

/**
 * @brief Builds a complete final local error response.
 * @param status Complete status line with CRLF.
 * @param message Plain-text diagnostic body.
 * @param head Whether to suppress the body for a HEAD request.
 * @return Response with matching Content-Length and text content type.
 */
HttpResponse ErrorResponse(const std::string& status, const std::string& message,
                           bool head) {
  HttpResponse response;
  response.status = status;
  response.headers = "Content-Length: " + std::to_string(message.size()) +
                     "\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n";
  if (!head) {
    response.body.assign(message.begin(), message.end());
  }
  return response;
}

/**
 * @brief Builds an upstream request from the local request.
 * @param config Validated backend settings.
 * @param request Local plugin request.
 * @param target Joined upstream target.
 * @param deadline Absolute request deadline.
 * @return Request fields with hop-by-hop and spoofed metadata removed.
 */
upstream::Request BuildUpstreamRequest(const ReverseProxyConfig& config,
                                       const PluginRequest& request,
                                       std::string target,
                                       runtime::TimePoint deadline) {
  const auto nominated = ConnectionTokens::Parse(request.headers);
  upstream::Request out;
  out.method = request.method;
  out.target = std::move(target);
  out.headers.reserve(request.headers.size());
  const bool consumes_authorization = config.auth.has_value();
  for (const auto& [name, value] : request.headers) {
    if (IsHopByHop(name) || nominated.Contains(name) ||
        IsForwardingMetadata(name) || EqIgnoreCase(name, "host") ||
        EqIgnoreCase(name, "content-length") ||
        EqIgnoreCase(name, "transfer-encoding") ||
        EqIgnoreCase(name, "expect") ||
        (consumes_authorization && EqIgnoreCase(name, "authorization"))) {
      continue;
    }
    out.headers.emplace_back(name, value);
  }
  out.body = request.body;
  out.body_framed = request.body_framed;
  out.max_response_bytes = config.max_response_bytes;
  out.deadline = deadline;
  return out;
}

/**
 * @param headers Wire-order fields.
 * @return An upper bound on the wire size of all field lines.
 */
std::size_t HeaderWireCapacity(
    const std::vector<std::pair<std::string, std::string>>& headers) {
  std::size_t total = 0;
  for (const auto& [name, value] : headers) {
    total += name.size() + value.size() + 4;
  }
  return total;
}

/**
 * @param status Upstream status code.
 * @param reason Upstream reason phrase, possibly empty.
 * @return A complete HTTP/1.1 status line.
 */
std::string BuildStatusLine(int status, std::string_view reason) {
  std::string line;
  line.reserve(16 + reason.size());
  line.append("HTTP/1.1 ");
  line += std::to_string(status);
  line.push_back(' ');
  line.append(reason);
  line.append("\r\n");
  return line;
}

/**
 * @brief Builds the final downstream response from an upstream response.
 * @param config Validated backend settings, including cache header overrides.
 * @param request Original local request.
 * @param upstream_response Buffered upstream response.
 * @return Response preserving status and end-to-end fields, with local framing.
 */
HttpResponse BuildDownstreamResponse(const ReverseProxyConfig& config,
                                     const PluginRequest& request,
                                     upstream::Response& upstream_response) {
  const bool head = EqIgnoreCase(request.method, "head");
  const bool no_body = upstream_response.status == 204 ||
                       upstream_response.status == 304;
  const auto nominated = ConnectionTokens::Parse(upstream_response.headers);

  HttpResponse response;
  std::string_view reason = upstream_response.reason;
  if (reason.empty()) {
    reason = ReasonPhrase(upstream_response.status);
  }
  response.status = BuildStatusLine(upstream_response.status, reason);
  std::string headers;
  std::size_t capacity =
      HeaderWireCapacity(upstream_response.headers) + 64 + 2;
  if (config.cache_control.has_value()) {
    capacity += 15 + config.cache_control->size() + 2;
  }
  if (config.vary.has_value()) {
    capacity += 6 + config.vary->size() + 2;
  }
  headers.reserve(capacity);
  std::optional<std::string_view> content_length;
  for (const auto& [name, value] : upstream_response.headers) {
    if (EqIgnoreCase(name, "content-length")) {
      if (!content_length.has_value()) {
        content_length = value;
      }
      continue;
    }
    if (IsHopByHop(name) || nominated.Contains(name) ||
        (config.cache_control.has_value() &&
         EqIgnoreCase(name, "cache-control")) ||
        (config.vary.has_value() && EqIgnoreCase(name, "vary"))) {
      continue;
    }
    headers.append(name);
    headers.append(": ");
    headers.append(value);
    headers.append("\r\n");
  }
  if (config.cache_control.has_value()) {
    headers.append("Cache-Control: ");
    headers.append(*config.cache_control);
    headers.append("\r\n");
  }
  if (config.vary.has_value()) {
    headers.append("Vary: ");
    headers.append(*config.vary);
    headers.append("\r\n");
  }
  if (head || upstream_response.status == 304) {
    // Preserve the representation length while sending no body.
    if (content_length.has_value()) {
      headers.append("Content-Length: ");
      headers.append(*content_length);
      headers.append("\r\n");
    }
  } else if (!no_body) {
    headers.append("Content-Length: ");
    headers += std::to_string(upstream_response.body.size());
    headers.append("\r\n");
  }
  headers.append("\r\n");
  response.headers = std::move(headers);
  if (!head && !no_body) {
    response.body = std::move(upstream_response.body);
  }
  return response;
}

/**
 * @brief Builds response headers for an upstream body that will be streamed.
 * @param config Validated backend settings, including cache header overrides.
 * @param request Original local request.
 * @param upstream_response Upstream head and body producer.
 * @return Response with early headers and framing metadata.
 */
HttpResponse BuildDownstreamStreamResponse(
    const ReverseProxyConfig& config, const PluginRequest& request,
    const upstream::StreamResponse& upstream_response) {
  const bool head = EqIgnoreCase(request.method, "head");
  const auto nominated = ConnectionTokens::Parse(upstream_response.headers);

  HttpResponse response;
  std::string_view reason = upstream_response.reason;
  if (reason.empty()) {
    reason = ReasonPhrase(upstream_response.status);
  }
  response.status = BuildStatusLine(upstream_response.status, reason);
  std::string headers;
  std::size_t capacity =
      HeaderWireCapacity(upstream_response.headers) + 64 + 2;
  if (config.cache_control.has_value()) {
    capacity += 15 + config.cache_control->size() + 2;
  }
  if (config.vary.has_value()) {
    capacity += 6 + config.vary->size() + 2;
  }
  headers.reserve(capacity);
  for (const auto& [name, value] : upstream_response.headers) {
    if (IsHopByHop(name) || nominated.Contains(name) ||
        EqIgnoreCase(name, "content-length") ||
        (config.cache_control.has_value() &&
         EqIgnoreCase(name, "cache-control")) ||
        (config.vary.has_value() && EqIgnoreCase(name, "vary"))) {
      continue;
    }
    headers.append(name);
    headers.append(": ");
    headers.append(value);
    headers.append("\r\n");
  }
  if (config.cache_control.has_value()) {
    headers.append("Cache-Control: ");
    headers.append(*config.cache_control);
    headers.append("\r\n");
  }
  if (config.vary.has_value()) {
    headers.append("Vary: ");
    headers.append(*config.vary);
    headers.append("\r\n");
  }

  if (upstream_response.no_body) {
    if ((head || upstream_response.status == 304) &&
        upstream_response.content_length.has_value()) {
      headers.append("Content-Length: ");
      headers += std::to_string(*upstream_response.content_length);
      headers.append("\r\n");
    }
    headers.append("\r\n");
    response.headers = std::move(headers);
    return response;
  }

  if (upstream_response.body == nullptr) {
    headers.append("\r\n");
    response.headers = std::move(headers);
    return response;
  }

  if (upstream_response.content_length.has_value()) {
    headers.append("Content-Length: ");
    headers += std::to_string(*upstream_response.content_length);
    headers.append("\r\n");
    response.stream_framing = HttpResponse::StreamFraming::ContentLength;
    response.stream_content_length = *upstream_response.content_length;
  } else if (request.version == "HTTP/1.1") {
    headers.append("Transfer-Encoding: chunked\r\n");
    response.stream_framing = HttpResponse::StreamFraming::Chunked;
  } else {
    response.stream_framing = HttpResponse::StreamFraming::CloseDelimited;
    response.force_close = true;
  }
  headers.append("\r\n");
  response.headers = std::move(headers);
  response.stream = upstream_response.body;
  return response;
}

/**
 * @brief Builds the request view needed by the WebSocket handshake validator.
 *
 * PluginRequest carries the parsed body and a boolean framing flag but not the
 * full HTTP/1.x framing struct, so content-length and transfer-encoding are
 * recovered from the already-validated headers. Body bytes themselves are
 * copied only for the classification call; a valid handshake has none.
 *
 * @param request Plugin request received after body buffering.
 * @return A request suitable for @c websocket::ValidateRequest.
 */
HttpRequest HandshakeView(const PluginRequest& request) {
  HttpRequest view;
  view.method = request.method;
  view.target = request.target;
  view.path = request.path;
  view.version = request.version;
  view.authority = request.authority;
  view.headers = request.headers;
  view.body = request.body;
  view.framing.present = request.body_framed;
  for (const auto& [name, value] : request.headers) {
    if (EqIgnoreCase(name, "content-length")) {
      view.framing.present = true;
      const std::string_view text = TrimView(value);
      if (!text.empty() &&
          text.find_first_not_of("0123456789") == std::string_view::npos) {
        std::uint64_t length = 0;
        bool overflow = false;
        for (char c : text) {
          const std::uint64_t digit = static_cast<std::uint64_t>(c - '0');
          if (length > (std::numeric_limits<std::uint64_t>::max() - digit) /
                           10) {
            overflow = true;
            break;
          }
          length = length * 10 + digit;
        }
        if (!overflow) {
          view.framing.content_length = length;
        }
      }
    } else if (EqIgnoreCase(name, "transfer-encoding")) {
      view.framing.present = true;
      view.framing.chunked = EqIgnoreCase(TrimView(value), "chunked");
    }
  }
  return view;
}

/**
 * @param headers Wire-order request fields.
 * @return Whether any field signals a protocol upgrade for WebSocket validation.
 */
bool NeedsHandshakeValidation(
    const std::vector<std::pair<std::string, std::string>>& headers) {
  for (const auto& [name, value] : headers) {
    if (EqIgnoreCase(name, "upgrade") ||
        EqIgnoreCase(name, "sec-websocket-key") ||
        EqIgnoreCase(name, "sec-websocket-version") ||
        EqIgnoreCase(name, "sec-websocket-protocol") ||
        EqIgnoreCase(name, "sec-websocket-extensions")) {
      return true;
    }
    if (!EqIgnoreCase(name, "connection")) {
      continue;
    }
    const std::string_view text = value;
    std::size_t at = 0;
    for (;;) {
      const std::size_t comma = text.find(',', at);
      const std::string_view piece = TrimOwsView(text.substr(
          at, comma == std::string_view::npos ? std::string_view::npos
                                              : comma - at));
      if (EqIgnoreCase(piece, "upgrade")) {
        return true;
      }
      if (comma == std::string_view::npos) {
        break;
      }
      at = comma + 1;
    }
  }
  return false;
}

/**
 * @brief Builds a verbatim client handshake for the fixed origin.
 *
 * The request target uses the same origin base-path/query joining as ordinary
 * proxied requests. Every client field is preserved except @c Host, which is
 * replaced by the configured origin authority, and @c Authorization when the
 * route consumed it for local authentication. That keeps the offered
 * subprotocol/extension lists and upgrade signaling intact.
 *
 * @param config Route settings, used for the auth-consumption decision.
 * @param origin Fixed origin whose authority replaces @c Host.
 * @param request Client request.
 * @param target Joined origin-form request target.
 * @return Complete HTTP/1.1 upgrade request wire bytes.
 */
std::string BuildUpgradeRequest(const ReverseProxyConfig& config,
                                const upstream::Url& origin,
                                const PluginRequest& request,
                                const std::string& target) {
  std::string out;
  out.reserve(request.method.size() + target.size() + 16 + 6 +
              origin.host_header.size() + 2 +
              HeaderWireCapacity(request.headers) + 2);
  out.append(request.method);
  out.push_back(' ');
  out.append(target);
  out.append(" HTTP/1.1\r\nHost: ");
  out.append(origin.host_header);
  out.append("\r\n");
  const bool consumes_authorization = config.auth.has_value();
  for (const auto& [name, value] : request.headers) {
    if (EqIgnoreCase(name, "host") ||
        (consumes_authorization && EqIgnoreCase(name, "authorization"))) {
      continue;
    }
    out.append(name);
    out.append(": ");
    out.append(value);
    out.append("\r\n");
  }
  out.append("\r\n");
  return out;
}

/**
 * @brief Builds the downstream 101 using only validated selection values.
 * @param accepted Validated accept value and optional selections.
 * @return Complete HTTP/1.1 switching-protocols header block.
 */
std::string BuildSwitchingResponse(
    const websocket::UpgradeResponse& accepted) {
  std::string out =
      "HTTP/1.1 101 Switching Protocols\r\n"
      "Upgrade: websocket\r\nConnection: Upgrade\r\n"
      "Sec-WebSocket-Accept: " +
      accepted.accept + "\r\n";
  if (accepted.subprotocol.has_value()) {
    out += "Sec-WebSocket-Protocol: " + *accepted.subprotocol + "\r\n";
  }
  if (accepted.extensions.has_value()) {
    out += "Sec-WebSocket-Extensions: " + *accepted.extensions + "\r\n";
  }
  out += "\r\n";
  return out;
}

/**
 * @param headers Upstream response fields.
 * @return Whether a 101 response declares HTTP body framing.
 */
bool DeclaresBody(
    const std::vector<std::pair<std::string, std::string>>& headers) {
  for (const auto& [name, value] : headers) {
    if (EqIgnoreCase(name, "transfer-encoding")) {
      return true;
    }
    if (EqIgnoreCase(name, "content-length") && TrimView(value) != "0") {
      return true;
    }
  }
  return false;
}

/**
 * @param error Upstream probe failure.
 * @param head Whether to suppress the local error body.
 * @return A 504 for timeouts, otherwise a 502 gateway response.
 */
HttpResponse GatewayError(const upstream::Error& error, bool head) {
  if (error.kind == upstream::Error::Kind::Timeout) {
    return ErrorResponse("HTTP/1.1 504 Gateway Timeout\r\n",
                         error.message(), head);
  }
  return ErrorResponse("HTTP/1.1 502 Bad Gateway\r\n", error.message(), head);
}

/** @brief Serves one fixed origin under a host/path prefix. */
class ReverseProxyHandler final : public PluginHandler {
 public:
  /**
   * @brief Stores validated settings and the parsed origin.
   * @param config Validated section values.
   * @param origin Parsed fixed upstream origin.
   */
  ReverseProxyHandler(ReverseProxyConfig config, upstream::Url origin)
      : config_(std::move(config)), origin_(std::move(origin)) {}

  std::string route() const override { return config_.prefix; }
  std::optional<std::string> host() const override { return config_.host; }
  bool is_prefix_route() const override { return true; }
  bool accepts_request_body() const override { return true; }
  std::size_t max_request_body_bytes() const override {
    return config_.max_request_body_bytes;
  }
  bool response_is_final() const override { return true; }
  bool accepts_method(const std::string& method) const override {
    return method != "CONNECT" && IsHttpToken(method);
  }

  runtime::Task<HttpResponse> dispatch(const PluginRequest& request,
                                       TtlCache& /*cache*/) override {
    const bool head = EqIgnoreCase(request.method, "head");
    if (config_.auth.has_value() &&
        !auth::VerifyRequest(request.headers, *config_.auth)) {
      co_return auth::ChallengeResponse(*config_.auth, head);
    }
    if (!IsSafeTarget(request.target)) {
      co_return ErrorResponse("HTTP/1.1 400 Bad Request\r\n",
                              "invalid request target", head);
    }
    const std::string target = JoinTarget(origin_, request.target);
    if (!IsSafeTarget(target)) {
      co_return ErrorResponse("HTTP/1.1 400 Bad Request\r\n",
                              "invalid upstream request target", head);
    }
    co_return co_await DispatchOrdinary(request, target, head);
  }

  runtime::Task<PluginDispatchResult> dispatch_result(
      const PluginRequest& request, TtlCache& /*cache*/) override {
    PluginDispatchResult result;
    const bool head = EqIgnoreCase(request.method, "head");
    if (config_.auth.has_value() &&
        !auth::VerifyRequest(request.headers, *config_.auth)) {
      result.response = auth::ChallengeResponse(*config_.auth, head);
      co_return result;
    }
    if (!IsSafeTarget(request.target)) {
      result.response = ErrorResponse("HTTP/1.1 400 Bad Request\r\n",
                                      "invalid request target", head);
      co_return result;
    }
    const std::string target = JoinTarget(origin_, request.target);
    if (!IsSafeTarget(target)) {
      result.response = ErrorResponse("HTTP/1.1 400 Bad Request\r\n",
                                      "invalid upstream request target", head);
      co_return result;
    }

    if (NeedsHandshakeValidation(request.headers)) {
      const auto validation =
          websocket::ValidateRequest(HandshakeView(request));
      if (validation.kind == websocket::RequestKind::WebSocketUpgrade &&
          validation.offer.has_value()) {
        co_return co_await AttemptUpgrade(request, target, *validation.offer);
      }
    }

    result.response = co_await DispatchOrdinary(request, target, head);
    co_return result;
  }

 private:
  /**
   * @brief Serves an ordinary request through the existing buffered/streaming path.
   * @param request Client request.
   * @param target Joined origin-form target.
   * @param head Whether the request method is HEAD.
   * @return The ordinary downstream response.
   */
  runtime::Task<HttpResponse> DispatchOrdinary(const PluginRequest& request,
                                               const std::string& target,
                                               bool head) {
    const auto deadline = runtime::Clock::now() +
                          std::chrono::seconds(config_.timeout_seconds);
    auto upstream_request =
        BuildUpstreamRequest(config_, request, target, deadline);
    if (config_.streaming) {
      auto result = co_await upstream::perform_stream(
          origin_, upstream_request,
          std::chrono::seconds(config_.timeout_seconds));
      if (!result.has_value()) {
        co_return GatewayError(result.error(), head);
      }
      co_return BuildDownstreamStreamResponse(config_, request, result.value());
    }
    auto result = co_await upstream::perform(origin_, upstream_request);
    if (!result.has_value()) {
      co_return GatewayError(result.error(), head);
    }
    co_return BuildDownstreamResponse(config_, request, result.value());
  }

  /**
   * @brief Probes one backend with the client handshake and either accepts or
   *        finishes an ordinary response on the same connection.
   * @param request Client request.
   * @param target Joined origin-form target.
   * @param offer Validated client offer.
   * @return An accepted upgrade handoff, or an ordinary/gateway response.
   */
  runtime::Task<PluginDispatchResult> AttemptUpgrade(
      const PluginRequest& request, const std::string& target,
      const websocket::UpgradeOffer& offer) {
    PluginDispatchResult result;
    const bool head = EqIgnoreCase(request.method, "head");
    const auto timeout = std::chrono::seconds(config_.timeout_seconds);
    const auto deadline = runtime::Clock::now() + timeout;
    auto opened = co_await upstream::open_connection(origin_, deadline);
    if (!opened.has_value()) {
      result.response = GatewayError(opened.error(), head);
      co_return result;
    }
    upstream::Connection connection = std::move(opened.value());
    const std::string handshake =
        BuildUpgradeRequest(config_, origin_, request, target);
    auto sent = co_await connection.write(handshake, deadline);
    if (!sent.has_value()) {
      result.response = GatewayError(sent.error(), head);
      co_return result;
    }
    auto head_result = co_await connection.read_head(deadline);
    if (!head_result.has_value()) {
      result.response = GatewayError(head_result.error(), head);
      co_return result;
    }
    auto validated = websocket::ValidateResponse(
        offer, head_result.value().status, head_result.value().headers,
        DeclaresBody(head_result.value().headers));
    if (validated.kind == websocket::ResponseKind::Accepted &&
        validated.accepted.has_value()) {
      auto owner =
          std::make_shared<upstream::Connection>(std::move(connection));
      UpgradeHandoff handoff;
      handoff.upstream_fd = owner->fd();
      handoff.upstream_ssl = owner->ssl();
      handoff.upstream_owner = owner;
      handoff.upstream_initial_bytes = std::move(head_result.value().buffered);
      handoff.response_head = BuildSwitchingResponse(*validated.accepted);
      handoff.idle_timeout = timeout;
      result.upgrade = std::move(handoff);
      co_return result;
    }
    if (validated.kind ==
        websocket::ResponseKind::NotSwitchingProtocols) {
      upstream::Request probe_request;
      probe_request.method = request.method;
      probe_request.max_response_bytes = config_.max_response_bytes;
      probe_request.deadline = deadline;
      auto response = co_await connection.read_response(
          std::move(head_result.value()), probe_request);
      if (!response.has_value()) {
        result.response = GatewayError(response.error(), head);
        co_return result;
      }
      result.response = BuildDownstreamResponse(config_, request, response.value());
      co_return result;
    }
    result.response = ErrorResponse(
        "HTTP/1.1 502 Bad Gateway\r\n",
        "invalid upstream WebSocket handshake", head);
    co_return result;
  }

  ReverseProxyConfig config_; ///< Validated route policy and limits.
  upstream::Url origin_; ///< Parsed upstream destination independent of client headers.
};

}  // namespace

std::shared_ptr<PluginHandler> ReverseProxyFactory::build(
    const std::string& /*instance*/,
    const std::map<std::string, std::string>& fields) {
  static const std::set<std::string> kAllowed = {
      "prefix", "host", "url", "timeout_seconds", "max_request_body_bytes",
      "max_response_bytes", "streaming", "auth_sha256", "auth_realm",
      "cache_control", "vary"};
  for (const auto& [field, value] : fields) {
    (void)value;
    if (!kAllowed.contains(field)) {
      throw ConfigError("unknown reverse_proxy field: " + field);
    }
  }
  const auto required = [&fields](const std::string& name) -> std::string {
    const auto it = fields.find(name);
    if (it == fields.end() || it->second.empty()) {
      throw ConfigError("missing reverse_proxy field: " + name);
    }
    return it->second;
  };

  ReverseProxyConfig config;
  config.prefix = ValidatePrefix(required("prefix"));
  if (const auto it = fields.find("host");
      it != fields.end() && !it->second.empty()) {
    config.host = ValidateConfiguredHost(it->second);
  }
  config.origin_url = required("url");
  std::string url_error;
  auto origin = upstream::parse_url(config.origin_url, url_error);
  if (!origin.has_value()) {
    throw ConfigError("reverse_proxy url is invalid: " + url_error);
  }
  config.timeout_seconds = ParseInteger(fields, "timeout_seconds", false);
  if (config.timeout_seconds >
      static_cast<std::uint64_t>(
          std::chrono::seconds::max().count())) {
    throw ConfigError("reverse_proxy timeout_seconds is too large");
  }
  const std::uint64_t body_limit =
      ParseInteger(fields, "max_request_body_bytes", false);
  const std::uint64_t response_limit =
      ParseInteger(fields, "max_response_bytes", false);
  if (body_limit >
          static_cast<std::uint64_t>(std::numeric_limits<std::size_t>::max()) ||
      response_limit >
          static_cast<std::uint64_t>(std::numeric_limits<std::size_t>::max())) {
    throw ConfigError("reverse_proxy byte limit is too large");
  }
  config.max_request_body_bytes = static_cast<std::size_t>(body_limit);
  config.max_response_bytes = static_cast<std::size_t>(response_limit);
  if (const auto it = fields.find("streaming"); it != fields.end()) {
    if (it->second == "true") {
      config.streaming = true;
    } else if (it->second == "false") {
      config.streaming = false;
    } else {
      throw ConfigError("reverse_proxy streaming must be true or false");
    }
  }
  if (const auto it = fields.find("cache_control"); it != fields.end()) {
    if (it->second.empty()) {
      throw ConfigError("reverse_proxy cache_control must not be empty");
    }
    validate_header_value(it->second);
    config.cache_control = it->second;
  }
  if (const auto it = fields.find("vary"); it != fields.end()) {
    if (it->second.empty()) {
      throw ConfigError("reverse_proxy vary must not be empty");
    }
    validate_header_value(it->second);
    config.vary = it->second;
  }
  config.auth = auth::ParseBasicAuthFields(fields, "reverse_proxy");
  return std::make_shared<ReverseProxyHandler>(std::move(config),
                                               std::move(*origin));
}

}  // namespace ronfire::reverse_proxy
