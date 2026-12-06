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
 * @param s Input text.
 * @return A copy with ASCII uppercase letters folded to lowercase.
 */
std::string ToLower(std::string s) {
  for (char& c : s) {
    if (c >= 'A' && c <= 'Z') {
      c = static_cast<char>(c + ('a' - 'A'));
    }
  }
  return s;
}

/**
 * @param s Text to trim.
 * @return @p s without leading or trailing space, tab, or carriage return.
 */
std::string Trim(std::string s) {
  std::size_t start = 0;
  while (start < s.size() &&
         (s[start] == ' ' || s[start] == '\t' || s[start] == '\r')) {
    ++start;
  }
  std::size_t end = s.size();
  while (end > start &&
         (s[end - 1] == ' ' || s[end - 1] == '\t' || s[end - 1] == '\r')) {
    --end;
  }
  return s.substr(start, end - start);
}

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
std::string ReasonPhrase(int code) {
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
 * @param name Lowercase header name.
 * @return Whether the field is hop-by-hop and must not be forwarded.
 */
bool IsHopByHop(const std::string& name) {
  static const std::set<std::string> kHop = {
      "connection",         "keep-alive",  "proxy-authenticate",
      "proxy-authorization", "te",          "trailer",
      "transfer-encoding",  "upgrade",     "proxy-connection"};
  return kHop.contains(name);
}

/**
 * @param name Lowercase header name.
 * @return Whether the field carries forwarding metadata supplied by the client.
 */
bool IsForwardingMetadata(const std::string& name) {
  return name == "forwarded" || name == "x-real-ip" ||
         name == "x-client-ip" || name == "true-client-ip" ||
         name == "cf-connecting-ip" ||
         name.rfind("x-forwarded-", 0) == 0 ||
         name.rfind("x-original-forwarded-", 0) == 0;
}

/**
 * @brief Collects lowercased tokens nominated by Connection headers.
 * @param headers Wire-order header fields.
 * @return Tokens that name additional hop-by-hop fields.
 */
std::set<std::string> ConnectionTokens(
    const std::vector<std::pair<std::string, std::string>>& headers) {
  std::set<std::string> tokens;
  for (const auto& [name, value] : headers) {
    if (ToLower(name) != "connection") {
      continue;
    }
    std::size_t at = 0;
    for (;;) {
      const std::size_t comma = value.find(',', at);
      const std::string piece = Trim(value.substr(
          at, comma == std::string::npos ? std::string::npos : comma - at));
      if (!piece.empty()) {
        tokens.insert(ToLower(piece));
      }
      if (comma == std::string::npos) {
        break;
      }
      at = comma + 1;
    }
  }
  return tokens;
}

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
  const auto nominated = ConnectionTokens(request.headers);
  upstream::Request out;
  out.method = request.method;
  out.target = std::move(target);
  const bool consumes_authorization = config.auth.has_value();
  for (const auto& [name, value] : request.headers) {
    const std::string lower = ToLower(name);
    if (IsHopByHop(lower) || nominated.contains(lower) ||
        IsForwardingMetadata(lower) || lower == "host" ||
        lower == "content-length" || lower == "transfer-encoding" ||
        lower == "expect" ||
        (consumes_authorization && lower == "authorization")) {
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
 * @brief Builds the final downstream response from an upstream response.
 * @param request Original local request.
 * @param upstream_response Buffered upstream response.
 * @return Response preserving status and end-to-end fields, with local framing.
 */
HttpResponse BuildDownstreamResponse(const PluginRequest& request,
                                     const upstream::Response& upstream_response) {
  const std::string method = ToLower(request.method);
  const bool head = method == "head";
  const bool no_body = upstream_response.status == 204 ||
                       upstream_response.status == 304;
  const auto nominated = ConnectionTokens(upstream_response.headers);

  HttpResponse response;
  const std::string reason = upstream_response.reason.empty()
                                 ? ReasonPhrase(upstream_response.status)
                                 : upstream_response.reason;
  response.status = "HTTP/1.1 " + std::to_string(upstream_response.status) +
                    " " + reason + "\r\n";
  std::string headers;
  for (const auto& [name, value] : upstream_response.headers) {
    const std::string lower = ToLower(name);
    if (IsHopByHop(lower) || nominated.contains(lower) ||
        lower == "content-length") {
      continue;
    }
    headers += name;
    headers += ": ";
    headers += value;
    headers += "\r\n";
  }
  if (head || upstream_response.status == 304) {
    // Preserve the representation length while sending no body.
    if (const auto length = upstream_response.header("content-length");
        length.has_value()) {
      headers += "Content-Length: " + *length + "\r\n";
    }
  } else if (!no_body) {
    headers += "Content-Length: " +
               std::to_string(upstream_response.body.size()) + "\r\n";
  }
  headers += "\r\n";
  response.headers = std::move(headers);
  if (!head && !no_body) {
    response.body = upstream_response.body;
  }
  return response;
}

/**
 * @brief Builds response headers for an upstream body that will be streamed.
 * @param request Original local request.
 * @param upstream_response Upstream head and body producer.
 * @return Response with early headers and framing metadata.
 */
HttpResponse BuildDownstreamStreamResponse(
    const PluginRequest& request,
    const upstream::StreamResponse& upstream_response) {
  const std::string method = ToLower(request.method);
  const bool head = method == "head";
  const auto nominated = ConnectionTokens(upstream_response.headers);

  HttpResponse response;
  const std::string reason = upstream_response.reason.empty()
                                 ? ReasonPhrase(upstream_response.status)
                                 : upstream_response.reason;
  response.status = "HTTP/1.1 " + std::to_string(upstream_response.status) +
                    " " + reason + "\r\n";
  std::string headers;
  for (const auto& [name, value] : upstream_response.headers) {
    const std::string lower = ToLower(name);
    if (IsHopByHop(lower) || nominated.contains(lower) ||
        lower == "content-length") {
      continue;
    }
    headers += name;
    headers += ": ";
    headers += value;
    headers += "\r\n";
  }

  if (upstream_response.no_body) {
    if ((head || upstream_response.status == 304) &&
        upstream_response.content_length.has_value()) {
      headers += "Content-Length: " +
                 std::to_string(*upstream_response.content_length) + "\r\n";
    }
    headers += "\r\n";
    response.headers = std::move(headers);
    return response;
  }

  if (upstream_response.body == nullptr) {
    headers += "\r\n";
    response.headers = std::move(headers);
    return response;
  }

  if (upstream_response.content_length.has_value()) {
    headers += "Content-Length: " +
               std::to_string(*upstream_response.content_length) + "\r\n";
    response.stream_framing = HttpResponse::StreamFraming::ContentLength;
    response.stream_content_length = *upstream_response.content_length;
  } else if (request.version == "HTTP/1.1") {
    headers += "Transfer-Encoding: chunked\r\n";
    response.stream_framing = HttpResponse::StreamFraming::Chunked;
  } else {
    response.stream_framing = HttpResponse::StreamFraming::CloseDelimited;
    response.force_close = true;
  }
  headers += "\r\n";
  response.headers = std::move(headers);
  response.stream = upstream_response.body;
  return response;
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
    const bool head = ToLower(request.method) == "head";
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
    const auto deadline = runtime::Clock::now() +
                          std::chrono::seconds(config_.timeout_seconds);
    auto upstream_request =
        BuildUpstreamRequest(config_, request, target, deadline);
    if (config_.streaming) {
      auto result = co_await upstream::perform_stream(
          origin_, upstream_request,
          std::chrono::seconds(config_.timeout_seconds));
      if (!result.has_value()) {
        if (result.error().kind == upstream::Error::Kind::Timeout) {
          co_return ErrorResponse("HTTP/1.1 504 Gateway Timeout\r\n",
                                  result.error().message(), head);
        }
        co_return ErrorResponse("HTTP/1.1 502 Bad Gateway\r\n",
                                result.error().message(), head);
      }
      co_return BuildDownstreamStreamResponse(request, result.value());
    }
    auto result = co_await upstream::perform(origin_, upstream_request);
    if (!result.has_value()) {
      if (result.error().kind == upstream::Error::Kind::Timeout) {
        co_return ErrorResponse("HTTP/1.1 504 Gateway Timeout\r\n",
                                result.error().message(), head);
      }
      co_return ErrorResponse("HTTP/1.1 502 Bad Gateway\r\n",
                              result.error().message(), head);
    }
    co_return BuildDownstreamResponse(request, result.value());
  }

 private:
  ReverseProxyConfig config_;
  upstream::Url origin_;
};

}  // namespace

std::shared_ptr<PluginHandler> ReverseProxyFactory::build(
    const std::string& /*instance*/,
    const std::map<std::string, std::string>& fields) {
  static const std::set<std::string> kAllowed = {
      "prefix", "host", "url", "timeout_seconds", "max_request_body_bytes",
      "max_response_bytes", "streaming", "auth_sha256", "auth_realm"};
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
  config.auth = auth::ParseBasicAuthFields(fields, "reverse_proxy");
  return std::make_shared<ReverseProxyHandler>(std::move(config),
                                               std::move(*origin));
}

}  // namespace ronfire::reverse_proxy
