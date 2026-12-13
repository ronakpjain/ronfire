/** @file acme/client.cpp @brief RFC 8555 directory, nonce, and account client. */

#include "acme/client.h"

#include <algorithm>
#include <cstdint>
#include <optional>
#include <string>
#include <utility>

namespace ronfire::acme {
namespace {

/** @brief Maximum accepted absolute URL length. */
constexpr std::size_t kMaxUrlBytes = 4096;

/** @brief Maximum accepted Replay-Nonce length. */
constexpr std::size_t kMaxNonceBytes = 1024;

/** @brief Parsed endpoint origin and the fields needed to compare it. */
struct AcmeUrl {
  std::string origin; ///< Canonical @c https://host[:port] origin.
};

/**
 * @param status HTTP status code.
 * @return Whether the status is in the 2xx range.
 */
bool IsSuccess(int status) { return status >= 200 && status < 300; }

/**
 * @param kind Error category.
 * @param detail Diagnostic text.
 * @return An error carrying both fields.
 */
Error MakeError(Error::Kind kind, std::string detail) {
  Error error;
  error.kind = kind;
  error.detail = std::move(detail);
  return error;
}

/**
 * @param character Byte to fold.
 * @return A fold of one ASCII letter to lowercase.
 */
char ToLowerAscii(char character) {
  return (character >= 'A' && character <= 'Z')
             ? static_cast<char>(character + ('a' - 'A'))
             : character;
}

/**
 * @brief Validates one hostname label or bracketed IPv6 literal.
 * @param host Host text, including brackets for IPv6.
 * @return Whether the host is restricted to characters valid in ACME URLs.
 */
bool IsValidHost(std::string_view host) {
  if (host.empty()) {
    return false;
  }
  if (host.front() == '[') {
    if (host.size() < 3 || host.back() != ']') {
      return false;
    }
    for (std::size_t index = 1; index + 1 < host.size(); ++index) {
      const char character = host[index];
      const bool hex = (character >= '0' && character <= '9') ||
                       (character >= 'a' && character <= 'f') ||
                       (character >= 'A' && character <= 'F');
      if (!hex && character != ':' && character != '.') {
        return false;
      }
    }
    return true;
  }
  for (const char character : host) {
    const bool allowed = (character >= '0' && character <= '9') ||
                         (character >= 'a' && character <= 'z') ||
                         (character >= 'A' && character <= 'Z') ||
                         character == '-' || character == '.';
    if (!allowed) {
      return false;
    }
  }
  return true;
}

/**
 * @brief Parses an absolute lowercase-HTTPS URL and normalizes its origin.
 *
 * User information, fragments, whitespace, control bytes, backslashes,
 * unbracketed IPv6 literals, and non-HTTPS schemes are rejected. The default
 * port is omitted from the canonical origin so equivalent spellings compare
 * equal.
 *
 * @param value Borrowed URL text.
 * @param[out] parsed Receives the canonical origin on success.
 * @param[out] error Receives a diagnostic on failure.
 * @return Whether the URL is acceptable.
 */
bool ParseAcmeUrl(std::string_view value, AcmeUrl& parsed, std::string& error) {
  if (value.empty()) {
    error = "URL is empty";
    return false;
  }
  if (value.size() > kMaxUrlBytes) {
    error = "URL exceeds the byte limit";
    return false;
  }
  if (value.substr(0, 8) != "https://") {
    error = "URL must use lowercase https://";
    return false;
  }
  if (value.find('#') != std::string_view::npos) {
    error = "URL must not contain a fragment";
    return false;
  }
  if (value.find('\\') != std::string_view::npos) {
    error = "URL must not contain a backslash";
    return false;
  }
  for (const char character : value) {
    const unsigned char byte = static_cast<unsigned char>(character);
    if (byte <= 0x20 || byte == 0x7F) {
      error = "URL contains whitespace or a control byte";
      return false;
    }
  }
  const std::string_view remainder = value.substr(8);
  const std::size_t authority_end = remainder.find_first_of("/?");
  const std::string_view authority =
      remainder.substr(0, authority_end == std::string_view::npos
                              ? remainder.size()
                              : authority_end);
  if (authority.empty()) {
    error = "URL has no authority";
    return false;
  }
  if (authority.find('@') != std::string_view::npos) {
    error = "URL must not contain user information";
    return false;
  }

  std::string_view host;
  std::string_view port;
  if (authority.front() == '[') {
    const std::size_t close = authority.find(']');
    if (close == std::string_view::npos || close == 1) {
      error = "URL has an invalid IPv6 literal";
      return false;
    }
    host = authority.substr(0, close + 1);
    if (close + 1 < authority.size()) {
      if (authority[close + 1] != ':') {
        error = "URL has trailing authority text";
        return false;
      }
      port = authority.substr(close + 2);
      if (port.empty()) {
        error = "URL has an empty port";
        return false;
      }
    }
  } else {
    const std::size_t colon = authority.rfind(':');
    if (colon != std::string_view::npos) {
      if (authority.find(':') != colon) {
        error = "URL has an unbracketed IPv6 literal";
        return false;
      }
      host = authority.substr(0, colon);
      port = authority.substr(colon + 1);
      if (port.empty()) {
        error = "URL has an empty port";
        return false;
      }
    } else {
      host = authority;
    }
  }
  if (!IsValidHost(host) || host.size() > 253) {
    error = "URL has an invalid host";
    return false;
  }

  std::string normalized_port = "443";
  if (!port.empty()) {
    std::uint32_t port_value = 0;
    for (const char character : port) {
      if (character < '0' || character > '9') {
        error = "URL port is not numeric";
        return false;
      }
      port_value = port_value * 10 + static_cast<std::uint32_t>(character - '0');
      if (port_value > 65535) {
        error = "URL port is out of range";
        return false;
      }
    }
    if (port_value == 0) {
      error = "URL port is out of range";
      return false;
    }
    normalized_port = std::to_string(port_value);
  }
  std::string normalized_host(host);
  for (char& character : normalized_host) {
    character = ToLowerAscii(character);
  }
  parsed.origin = "https://" + normalized_host;
  if (normalized_port != "443") {
    parsed.origin += ":" + normalized_port;
  }
  return true;
}

/**
 * @brief Appends a quoted JSON string using RFC 8259 escaping.
 *
 * Only the escapes required by JSON are produced. UTF-8 bytes are passed
 * through unchanged; callers only supply URLs, nonces, identifiers, and
 * contact URIs, never arbitrary binary data.
 *
 * @param[out] output Destination text.
 * @param value Borrowed string bytes.
 */
void AppendJsonString(std::string& output, std::string_view value) {
  static constexpr char kHex[] = "0123456789abcdef";
  output.push_back('"');
  for (const char character : value) {
    const unsigned char byte = static_cast<unsigned char>(character);
    switch (character) {
      case '"':
        output += "\\\"";
        break;
      case '\\':
        output += "\\\\";
        break;
      case '\b':
        output += "\\b";
        break;
      case '\f':
        output += "\\f";
        break;
      case '\n':
        output += "\\n";
        break;
      case '\r':
        output += "\\r";
        break;
      case '\t':
        output += "\\t";
        break;
      default:
        if (byte < 0x20) {
          output += "\\u00";
          output.push_back(kHex[(byte >> 4) & 0x0F]);
          output.push_back(kHex[byte & 0x0F]);
        } else {
          output.push_back(character);
        }
        break;
    }
  }
  output.push_back('"');
}

/** @brief Parsed ACME problem document fields used by this client. */
struct ProblemInfo {
  std::string type;   ///< Problem type URN.
  std::string detail; ///< Human-readable detail, or empty.
};

/**
 * @param body Bounded response body.
 * @param max_bytes Parser limit.
 * @return Problem fields when the body is a JSON object with a string type.
 */
std::optional<ProblemInfo> ParseProblem(std::string_view body,
                                        std::size_t max_bytes) {
  if (body.empty() || body.size() > max_bytes) {
    return std::nullopt;
  }
  JsonLimits limits;
  limits.max_bytes = max_bytes;
  auto parsed = parse_json(body, limits);
  if (!parsed.has_value() || !parsed.value().is_object()) {
    return std::nullopt;
  }
  const JsonValue* type = parsed.value().member("type");
  if (type == nullptr || !type->is_string()) {
    return std::nullopt;
  }
  ProblemInfo problem;
  problem.type = std::string(type->string().value());
  const JsonValue* detail = parsed.value().member("detail");
  if (detail != nullptr && detail->is_string()) {
    problem.detail = std::string(detail->string().value());
  }
  return problem;
}

/**
 * @param response Non-success response.
 * @param max_bytes JSON body limit.
 * @return A status error enriched with any ACME problem document.
 */
Error StatusError(const HttpResponse& response, std::size_t max_bytes) {
  Error error;
  error.kind = Error::Kind::HttpStatus;
  error.http_status = response.status;
  if (auto problem = ParseProblem(response.body, max_bytes)) {
    error.problem_type = std::move(problem->type);
    error.detail = problem->detail.empty() ? "ACME request failed"
                                           : std::move(problem->detail);
  } else {
    error.detail = "unexpected HTTP status";
  }
  return error;
}

/**
 * @param nonce Candidate Replay-Nonce header value.
 * @return Whether the value is nonempty, bounded, and printable ASCII.
 */
bool IsValidNonce(std::string_view nonce) {
  if (nonce.empty() || nonce.size() > kMaxNonceBytes) {
    return false;
  }
  for (const char character : nonce) {
    const unsigned char byte = static_cast<unsigned char>(character);
    if (byte <= 0x20 || byte >= 0x7F) {
      return false;
    }
  }
  return true;
}

/**
 * @brief Parses a bounded delta-seconds Retry-After hint.
 *
 * HTTP-date values are deliberately ignored: polling then falls back to the
 * bounded exponential backoff. Hints longer than one day are also ignored so a
 * hostile or mistaken server cannot stall a renewal indefinitely.
 *
 * @param response Response that may carry Retry-After.
 * @return Whole seconds when the header is a bounded decimal value.
 */
std::optional<std::chrono::seconds> ParseRetryAfter(
    const HttpResponse& response) {
  const auto header = response.header("Retry-After");
  if (!header.has_value() || header->empty() || header->size() > 12) {
    return std::nullopt;
  }
  std::uint64_t seconds = 0;
  for (const char character : *header) {
    if (character < '0' || character > '9') {
      return std::nullopt;
    }
    seconds = seconds * 10 + static_cast<std::uint64_t>(character - '0');
  }
  if (seconds > 86400) {
    return std::nullopt;
  }
  return std::chrono::seconds(seconds);
}

/**
 * @brief Selects the next polling delay from a hint or bounded backoff.
 *
 * A Retry-After hint takes precedence over exponential backoff. The result is
 * always capped by the remaining polling deadline and by
 * @c ClientOptions::max_poll_interval for backoff-only delays.
 *
 * @param options Client bounds.
 * @param attempt Zero-based poll attempt after the first resource fetch.
 * @param retry_after Optional server hint.
 * @param now Current runtime time.
 * @param deadline Absolute polling deadline.
 * @return Delay to sleep before the next poll; zero means poll immediately.
 */
std::chrono::milliseconds PollDelay(
    const ClientOptions& options, std::size_t attempt,
    std::optional<std::chrono::seconds> retry_after, runtime::TimePoint now,
    runtime::TimePoint deadline) {
  std::chrono::milliseconds delay = options.poll_interval;
  if (retry_after.has_value()) {
    delay = std::chrono::duration_cast<std::chrono::milliseconds>(*retry_after);
  } else {
    const std::size_t shift = std::min<std::size_t>(attempt, 6);
    const std::uint64_t factor = std::uint64_t{1} << shift;
    const auto max_delay = options.max_poll_interval;
    if (delay > max_delay ||
        static_cast<std::uint64_t>(delay.count()) * factor >
            static_cast<std::uint64_t>(max_delay.count())) {
      delay = max_delay;
    } else {
      delay = std::chrono::milliseconds(
          static_cast<std::chrono::milliseconds::rep>(
              static_cast<std::uint64_t>(delay.count()) * factor));
    }
  }
  const auto remaining =
      std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now);
  if (remaining.count() <= 0) {
    return std::chrono::milliseconds(0);
  }
  return std::min(delay, remaining);
}

/**
 * @param kind Transport failure category.
 * @return The protocol client category used for that failure.
 */
Error::Kind MapTransportKind(TransportError::Kind kind) {
  switch (kind) {
    case TransportError::Kind::Timeout:
      return Error::Kind::Timeout;
    case TransportError::Kind::Protocol:
    case TransportError::Kind::TooLarge:
      return Error::Kind::Protocol;
    case TransportError::Kind::Connect:
    case TransportError::Kind::Tls:
    case TransportError::Kind::Io:
      return Error::Kind::Transport;
  }
  return Error::Kind::Transport;
}

/**
 * @param body Bounded JSON body.
 * @param max_bytes Parser limit.
 * @return Parsed JSON or a client error.
 */
runtime::Expected<JsonValue, Error> ParseJsonBody(std::string_view body,
                                                 std::size_t max_bytes) {
  using Result = runtime::Expected<JsonValue, Error>;
  if (body.size() > max_bytes) {
    return Result::fail(
        MakeError(Error::Kind::Protocol, "response body exceeds the JSON limit"));
  }
  JsonLimits limits;
  limits.max_bytes = max_bytes;
  auto parsed = parse_json(body, limits);
  if (!parsed.has_value()) {
    return Result::fail(
        MakeError(Error::Kind::Json, parsed.error()));
  }
  return Result::ok(std::move(parsed).value());
}

/**
 * @param object Parsed JSON object.
 * @param key Required member name.
 * @param context Field description for diagnostics.
 * @return The string value or a protocol error.
 */
runtime::Expected<std::string, Error> RequiredString(const JsonValue& object,
                                                     std::string_view key,
                                                     const char* context) {
  using Result = runtime::Expected<std::string, Error>;
  const JsonValue* member = object.member(key);
  if (member == nullptr || !member->is_string()) {
    return Result::fail(MakeError(
        Error::Kind::Protocol,
        std::string(context) + " is missing or not a string"));
  }
  return Result::ok(std::string(member->string().value()));
}

/**
 * @param character Candidate identifier byte.
 * @return Whether @p character is an ASCII letter or digit.
 */
bool IsAsciiAlphanumeric(char character) {
  return (character >= 'a' && character <= 'z') ||
         (character >= 'A' && character <= 'Z') ||
         (character >= '0' && character <= '9');
}

/**
 * @brief Rejects DNS identifiers that cannot be safely sent to newOrder.
 *
 * This mirrors the CSR validator's ASCII-only rules. A leading wildcard label
 * is allowed because wildcard orders are valid ACME identifiers.
 *
 * @param name Borrowed identifier.
 * @param[out] error Diagnostic when the name is unusable.
 * @return Whether the identifier has usable DNS label syntax.
 */
bool ValidateDnsIdentifier(std::string_view name, std::string& error) {
  if (name.empty()) {
    error = "DNS identifier is empty";
    return false;
  }
  if (name.size() > 253) {
    error = "DNS identifier exceeds 253 characters";
    return false;
  }
  std::string_view host = name;
  if (host.size() >= 2 && host[0] == '*' && host[1] == '.') {
    host.remove_prefix(2);
  }
  if (host.empty()) {
    error = "DNS identifier has no label after the wildcard";
    return false;
  }
  if (host.find('*') != std::string_view::npos) {
    error = "DNS identifier has a wildcard outside the first label";
    return false;
  }
  std::size_t label_length = 0;
  char previous = '\0';
  for (const char character : host) {
    if (character == '.') {
      if (label_length == 0 || previous == '-') {
        error = "DNS identifier has an empty or malformed label";
        return false;
      }
      label_length = 0;
      previous = character;
      continue;
    }
    if (!IsAsciiAlphanumeric(character) && character != '-') {
      error = "DNS identifier contains an unsupported character";
      return false;
    }
    if (label_length == 0 && character == '-') {
      error = "DNS label starts with a hyphen";
      return false;
    }
    if (++label_length > 63) {
      error = "DNS label exceeds 63 characters";
      return false;
    }
    previous = character;
  }
  if (label_length == 0 || previous == '-') {
    error = "DNS identifier has an empty or malformed final label";
    return false;
  }
  return true;
}

/**
 * @brief Parses the order fields used by this client.
 * @param document Parsed JSON response.
 * @param[out] order Order fields to populate.
 * @return @c nullopt on success, or a protocol error.
 */
std::optional<Error> ParseOrderDocument(const JsonValue& document,
                                        Order& order) {
  if (!document.is_object()) {
    return MakeError(Error::Kind::Protocol, "order is not a JSON object");
  }
  const JsonValue* status = document.member("status");
  if (status == nullptr || !status->is_string()) {
    return MakeError(Error::Kind::Protocol,
                     "order status is missing or not a string");
  }
  const JsonValue* finalize = document.member("finalize");
  if (finalize == nullptr || !finalize->is_string()) {
    return MakeError(Error::Kind::Protocol,
                     "order finalize URL is missing or not a string");
  }
  const JsonValue* authorizations = document.member("authorizations");
  if (authorizations == nullptr || !authorizations->is_array()) {
    return MakeError(
        Error::Kind::Protocol,
        "order authorizations are missing or not an array");
  }
  std::vector<std::string> authorization_urls;
  authorization_urls.reserve(authorizations->size());
  for (std::size_t index = 0; index < authorizations->size(); ++index) {
    const JsonValue* element = authorizations->element(index);
    if (element == nullptr || !element->is_string()) {
      return MakeError(Error::Kind::Protocol,
                       "order authorization URL is not a string");
    }
    authorization_urls.emplace_back(element->string().value());
  }
  const JsonValue* certificate = document.member("certificate");
  if (certificate != nullptr && !certificate->is_string()) {
    return MakeError(Error::Kind::Protocol,
                     "order certificate URL is not a string");
  }

  order.status = std::string(status->string().value());
  order.finalize = std::string(finalize->string().value());
  order.authorizations = std::move(authorization_urls);
  order.certificate =
      certificate == nullptr ? std::string() : std::string(certificate->string().value());
  return std::nullopt;
}

/**
 * @brief Parses the authorization and challenge fields used by this client.
 * @param document Parsed JSON response.
 * @param[out] authorization Authorization fields to populate.
 * @return @c nullopt on success, or a protocol error.
 */
std::optional<Error> ParseAuthorizationDocument(const JsonValue& document,
                                                Authorization& authorization) {
  if (!document.is_object()) {
    return MakeError(Error::Kind::Protocol,
                     "authorization is not a JSON object");
  }
  const JsonValue* status = document.member("status");
  if (status == nullptr || !status->is_string()) {
    return MakeError(Error::Kind::Protocol,
                     "authorization status is missing or not a string");
  }
  const JsonValue* identifier = document.member("identifier");
  if (identifier == nullptr || !identifier->is_object()) {
    return MakeError(Error::Kind::Protocol,
                     "authorization identifier is missing or not an object");
  }
  const JsonValue* identifier_type = identifier->member("type");
  const JsonValue* identifier_value = identifier->member("value");
  if (identifier_type == nullptr || !identifier_type->is_string() ||
      identifier_value == nullptr || !identifier_value->is_string()) {
    return MakeError(
        Error::Kind::Protocol,
        "authorization identifier type or value is missing or not a string");
  }
  const JsonValue* wildcard = document.member("wildcard");
  if (wildcard != nullptr && !wildcard->is_boolean()) {
    return MakeError(Error::Kind::Protocol,
                     "authorization wildcard flag is not a boolean");
  }
  const JsonValue* challenges = document.member("challenges");
  if (challenges == nullptr || !challenges->is_array()) {
    return MakeError(Error::Kind::Protocol,
                     "authorization challenges are missing or not an array");
  }
  std::vector<Challenge> parsed_challenges;
  parsed_challenges.reserve(challenges->size());
  for (std::size_t index = 0; index < challenges->size(); ++index) {
    const JsonValue* entry = challenges->element(index);
    if (entry == nullptr || !entry->is_object()) {
      return MakeError(Error::Kind::Protocol,
                       "authorization challenge is not an object");
    }
    const JsonValue* type = entry->member("type");
    const JsonValue* url = entry->member("url");
    const JsonValue* challenge_status = entry->member("status");
    if (type == nullptr || !type->is_string() || url == nullptr ||
        !url->is_string() || challenge_status == nullptr ||
        !challenge_status->is_string()) {
      return MakeError(Error::Kind::Protocol,
                       "authorization challenge fields are malformed");
    }
    const JsonValue* token = entry->member("token");
    if (token != nullptr && !token->is_string()) {
      return MakeError(Error::Kind::Protocol,
                       "authorization challenge token is not a string");
    }
    Challenge challenge;
    challenge.type = std::string(type->string().value());
    challenge.url = std::string(url->string().value());
    challenge.status = std::string(challenge_status->string().value());
    if (token != nullptr) {
      challenge.token = std::string(token->string().value());
    }
    parsed_challenges.push_back(std::move(challenge));
  }

  authorization.status = std::string(status->string().value());
  authorization.identifier_type = std::string(identifier_type->string().value());
  authorization.identifier_value =
      std::string(identifier_value->string().value());
  authorization.wildcard = wildcard != nullptr && wildcard->boolean().value();
  authorization.challenges = std::move(parsed_challenges);
  return std::nullopt;
}

}  // namespace

std::string Error::message() const {
  std::string result;
  switch (kind) {
    case Kind::InvalidInput:
      result = "invalid input";
      break;
    case Kind::Url:
      result = "URL policy";
      break;
    case Kind::Transport:
      result = "transport";
      break;
    case Kind::Timeout:
      result = "timeout";
      break;
    case Kind::HttpStatus:
      result = "HTTP status";
      break;
    case Kind::Json:
      result = "JSON";
      break;
    case Kind::Protocol:
      result = "protocol";
      break;
    case Kind::Nonce:
      result = "nonce";
      break;
    case Kind::Publisher:
      result = "HTTP-01 publisher";
      break;
  }
  if (http_status != 0) {
    result += " " + std::to_string(http_status);
  }
  if (!problem_type.empty()) {
    result += " " + problem_type;
  }
  if (!detail.empty()) {
    result += ": " + detail;
  }
  return result;
}

Client::Client(ClientOptions options, Es256Key account_key,
               HttpTransport& transport, Http01Publisher* publisher)
    : options_(options),
      key_(std::move(account_key)),
      transport_(&transport),
      publisher_(publisher) {}

bool Client::validate_endpoint(std::string_view url, std::string& error) const {
  AcmeUrl parsed;
  if (!ParseAcmeUrl(url, parsed, error)) {
    return false;
  }
  if (!origin_.empty() && parsed.origin != origin_) {
    error = "endpoint origin does not match the directory origin";
    return false;
  }
  return true;
}

bool Client::validate_order_urls(const Order& order, std::string& error) const {
  if (!order.url.empty() && !validate_endpoint(order.url, error)) {
    return false;
  }
  if (!validate_endpoint(order.finalize, error)) {
    return false;
  }
  for (const std::string& authorization : order.authorizations) {
    if (!validate_endpoint(authorization, error)) {
      return false;
    }
  }
  if (!order.certificate.empty() &&
      !validate_endpoint(order.certificate, error)) {
    return false;
  }
  return true;
}

bool Client::validate_authorization_urls(const Authorization& authorization,
                                         std::string& error) const {
  if (!authorization.url.empty() &&
      !validate_endpoint(authorization.url, error)) {
    return false;
  }
  for (const Challenge& challenge : authorization.challenges) {
    if (!validate_endpoint(challenge.url, error)) {
      return false;
    }
  }
  return true;
}

runtime::Task<runtime::Expected<HttpResponse, Error>> Client::send(
    HttpRequest request) {
  using Result = runtime::Expected<HttpResponse, Error>;
  if (transport_ == nullptr) {
    co_return Result::fail(MakeError(Error::Kind::Transport,
                                     "HTTP transport is not configured"));
  }
  auto transported = co_await transport_->send(std::move(request));
  if (!transported.has_value()) {
    const TransportError& failure = transported.error();
    co_return Result::fail(
        Error{MapTransportKind(failure.kind), 0, {}, failure.detail});
  }
  HttpResponse response = std::move(transported).value();
  if (auto nonce = response.header("Replay-Nonce")) {
    if (IsValidNonce(*nonce)) {
      nonce_ = std::move(*nonce);
    }
  }
  co_return Result::ok(std::move(response));
}

runtime::Task<runtime::Expected<HttpResponse, Error>> Client::get(
    std::string_view url, std::string_view accept, std::size_t max_body,
    runtime::TimePoint deadline) {
  using Result = runtime::Expected<HttpResponse, Error>;
  std::string error;
  if (!validate_endpoint(url, error)) {
    co_return Result::fail(MakeError(Error::Kind::Url, std::move(error)));
  }
  HttpRequest request;
  request.method = "GET";
  request.url = std::string(url);
  if (!accept.empty()) {
    request.headers.emplace_back("Accept", std::string(accept));
  }
  request.max_response_bytes = max_body;
  request.deadline = deadline;
  auto response = co_await send(std::move(request));
  if (!response.has_value()) {
    co_return Result::fail(response.error());
  }
  if (response.value().body.size() > max_body) {
    co_return Result::fail(MakeError(
        Error::Kind::Protocol, "response body exceeds the requested limit"));
  }
  co_return Result::ok(std::move(response).value());
}

runtime::Task<runtime::Expected<HttpResponse, Error>> Client::head(
    std::string_view url, runtime::TimePoint deadline) {
  using Result = runtime::Expected<HttpResponse, Error>;
  std::string error;
  if (!validate_endpoint(url, error)) {
    co_return Result::fail(MakeError(Error::Kind::Url, std::move(error)));
  }
  HttpRequest request;
  request.method = "HEAD";
  request.url = std::string(url);
  request.deadline = deadline;
  co_return co_await send(std::move(request));
}

runtime::Task<runtime::Expected<HttpResponse, Error>> Client::post(
    std::string_view url, std::string_view payload, bool use_jwk,
    runtime::TimePoint deadline, std::string_view accept,
    std::size_t max_response_bytes) {
  using Result = runtime::Expected<HttpResponse, Error>;
  const std::size_t response_limit =
      max_response_bytes == 0 ? options_.max_json_bytes : max_response_bytes;
  std::string error;
  if (!validate_endpoint(url, error)) {
    co_return Result::fail(MakeError(Error::Kind::Url, std::move(error)));
  }
  if (!use_jwk && account_url_.empty()) {
    co_return Result::fail(
        MakeError(Error::Kind::InvalidInput, "account URL is not available"));
  }
  for (std::size_t attempt = 0;; ++attempt) {
    if (nonce_.empty()) {
      auto fetched = co_await fetch_nonce(deadline);
      if (!fetched.has_value()) {
        co_return Result::fail(fetched.error());
      }
    }
    std::string protected_header;
    auto jwk = use_jwk ? key_.public_jwk()
                       : runtime::Expected<EcPublicJwk, std::string>::ok(
                             EcPublicJwk{});
    if (use_jwk && !jwk.has_value()) {
      co_return Result::fail(
          MakeError(Error::Kind::InvalidInput, jwk.error()));
    }
    protected_header = "{\"alg\":\"ES256\",";
    if (use_jwk) {
      protected_header += "\"jwk\":";
      protected_header += jwk.value().canonical_json();
    } else {
      protected_header += "\"kid\":";
      AppendJsonString(protected_header, account_url_);
    }
    protected_header += ",\"nonce\":";
    AppendJsonString(protected_header, nonce_);
    protected_header += ",\"url\":";
    AppendJsonString(protected_header, url);
    protected_header += "}";

    auto jws = key_.sign_jws(protected_header, payload);
    if (!jws.has_value()) {
      co_return Result::fail(
          MakeError(Error::Kind::InvalidInput, jws.error()));
    }
    HttpRequest request;
    request.method = "POST";
    request.url = std::string(url);
    request.headers.emplace_back("Content-Type", "application/jose+json");
    if (!accept.empty()) {
      request.headers.emplace_back("Accept", std::string(accept));
    }
    request.body = jws.value().json();
    request.max_response_bytes = response_limit;
    request.deadline = deadline;
    nonce_.clear();
    auto response = co_await send(std::move(request));
    if (!response.has_value()) {
      co_return Result::fail(response.error());
    }
    if (response.value().body.size() > response_limit) {
      co_return Result::fail(MakeError(
          Error::Kind::Protocol, "response body exceeds the requested limit"));
    }
    if (!IsSuccess(response.value().status)) {
      auto problem = ParseProblem(response.value().body, options_.max_json_bytes);
      if (problem.has_value() &&
          problem->type == "urn:ietf:params:acme:error:badNonce") {
        if (attempt < options_.max_bad_nonce_retries) {
          continue;
        }
        Error error;
        error.kind = Error::Kind::Nonce;
        error.http_status = response.value().status;
        error.problem_type = std::move(problem->type);
        error.detail = "badNonce retries exhausted";
        co_return Result::fail(std::move(error));
      }
    }
    co_return response;
  }
}

runtime::Task<runtime::Expected<std::string, Error>> Client::fetch_nonce(
    runtime::TimePoint deadline) {
  using Result = runtime::Expected<std::string, Error>;
  if (!discovered_) {
    co_return Result::fail(
        MakeError(Error::Kind::InvalidInput, "directory is not available"));
  }
  auto response = co_await head(directory_.new_nonce, deadline);
  if (!response.has_value()) {
    co_return Result::fail(response.error());
  }
  if (!IsSuccess(response.value().status)) {
    co_return Result::fail(
        StatusError(response.value(), options_.max_json_bytes));
  }
  const auto nonce = response.value().header("Replay-Nonce");
  if (!nonce.has_value() || !IsValidNonce(*nonce)) {
    co_return Result::fail(
        MakeError(Error::Kind::Nonce, "newNonce response has no usable nonce"));
  }
  nonce_ = *nonce;
  co_return Result::ok(nonce_);
}

runtime::Task<runtime::Expected<Directory, Error>> Client::discover(
    std::string_view directory_url) {
  using Result = runtime::Expected<Directory, Error>;
  // A new discovery starts a fresh session: drop the old origin and nonce
  // before validating the new directory URL.
  origin_.clear();
  directory_ = Directory{};
  account_url_.clear();
  nonce_.clear();
  discovered_ = false;
  AcmeUrl parsed;
  std::string error;
  if (!ParseAcmeUrl(directory_url, parsed, error)) {
    co_return Result::fail(MakeError(Error::Kind::Url, std::move(error)));
  }
  const auto deadline = runtime::Clock::now() + options_.request_timeout;
  auto response =
      co_await get(directory_url, "application/json", options_.max_json_bytes,
                   deadline);
  if (!response.has_value()) {
    co_return Result::fail(response.error());
  }
  if (!IsSuccess(response.value().status)) {
    co_return Result::fail(
        StatusError(response.value(), options_.max_json_bytes));
  }
  auto document =
      ParseJsonBody(response.value().body, options_.max_json_bytes);
  if (!document.has_value()) {
    co_return Result::fail(document.error());
  }
  if (!document.value().is_object()) {
    co_return Result::fail(
        MakeError(Error::Kind::Protocol, "directory is not a JSON object"));
  }

  const auto endpoint = [&](std::string_view key,
                            bool required) -> runtime::Expected<std::string, Error> {
    using EndpointResult = runtime::Expected<std::string, Error>;
    const JsonValue* member = document.value().member(key);
    if (member == nullptr) {
      if (required) {
        return EndpointResult::fail(MakeError(
            Error::Kind::Protocol,
            "directory is missing " + std::string(key)));
      }
      return EndpointResult::ok(std::string());
    }
    if (!member->is_string()) {
      return EndpointResult::fail(MakeError(
          Error::Kind::Protocol,
          "directory endpoint " + std::string(key) + " is not a string"));
    }
    std::string value(member->string().value());
    AcmeUrl endpoint_url;
    std::string url_error;
    if (!ParseAcmeUrl(value, endpoint_url, url_error)) {
      return EndpointResult::fail(MakeError(Error::Kind::Url, url_error));
    }
    if (endpoint_url.origin != parsed.origin) {
      return EndpointResult::fail(MakeError(
          Error::Kind::Url,
          "directory endpoint does not share the directory origin"));
    }
    return EndpointResult::ok(std::move(value));
  };

  Directory directory;
  auto new_nonce = endpoint("newNonce", true);
  if (!new_nonce.has_value()) {
    co_return Result::fail(new_nonce.error());
  }
  auto new_account = endpoint("newAccount", true);
  if (!new_account.has_value()) {
    co_return Result::fail(new_account.error());
  }
  auto new_order = endpoint("newOrder", true);
  if (!new_order.has_value()) {
    co_return Result::fail(new_order.error());
  }
  auto revoke_cert = endpoint("revokeCert", false);
  if (!revoke_cert.has_value()) {
    co_return Result::fail(revoke_cert.error());
  }
  auto key_change = endpoint("keyChange", false);
  if (!key_change.has_value()) {
    co_return Result::fail(key_change.error());
  }
  directory.new_nonce = std::move(new_nonce).value();
  directory.new_account = std::move(new_account).value();
  directory.new_order = std::move(new_order).value();
  directory.revoke_cert = std::move(revoke_cert).value();
  directory.key_change = std::move(key_change).value();

  origin_ = parsed.origin;
  directory_ = directory;
  account_url_.clear();
  nonce_.clear();
  discovered_ = true;
  co_return Result::ok(std::move(directory));
}

runtime::Task<runtime::Expected<std::string, Error>> Client::new_nonce() {
  const auto deadline = runtime::Clock::now() + options_.request_timeout;
  co_return co_await fetch_nonce(deadline);
}

runtime::Task<runtime::Expected<Account, Error>> Client::new_account(
    const NewAccountRequest& request) {
  using Result = runtime::Expected<Account, Error>;
  if (!discovered_) {
    co_return Result::fail(
        MakeError(Error::Kind::InvalidInput, "directory is not available"));
  }
  std::string payload = "{";
  bool first = true;
  if (request.terms_of_service_agreed) {
    payload += "\"termsOfServiceAgreed\":true";
    first = false;
  }
  if (!request.contacts.empty()) {
    if (!first) {
      payload.push_back(',');
    }
    payload += "\"contact\":[";
    for (std::size_t index = 0; index < request.contacts.size(); ++index) {
      if (index != 0) {
        payload.push_back(',');
      }
      AppendJsonString(payload, request.contacts[index]);
    }
    payload.push_back(']');
    first = false;
  }
  if (request.only_return_existing) {
    if (!first) {
      payload.push_back(',');
    }
    payload += "\"onlyReturnExisting\":true";
  }
  payload.push_back('}');

  const auto deadline = runtime::Clock::now() + options_.request_timeout;
  auto response = co_await post(directory_.new_account, payload, true, deadline);
  if (!response.has_value()) {
    co_return Result::fail(response.error());
  }
  if (response.value().status != 200 && response.value().status != 201) {
    co_return Result::fail(
        StatusError(response.value(), options_.max_json_bytes));
  }
  const auto location = response.value().header("Location");
  if (!location.has_value()) {
    co_return Result::fail(
        MakeError(Error::Kind::Protocol, "newAccount response has no Location"));
  }
  std::string location_error;
  if (!validate_endpoint(*location, location_error)) {
    co_return Result::fail(
        MakeError(Error::Kind::Url, std::move(location_error)));
  }
  auto document =
      ParseJsonBody(response.value().body, options_.max_json_bytes);
  if (!document.has_value()) {
    co_return Result::fail(document.error());
  }
  if (!document.value().is_object()) {
    co_return Result::fail(
        MakeError(Error::Kind::Protocol, "account is not a JSON object"));
  }
  auto status = RequiredString(document.value(), "status", "account status");
  if (!status.has_value()) {
    co_return Result::fail(status.error());
  }
  account_url_ = *location;
  Account account;
  account.url = *location;
  account.status = std::move(status).value();
  co_return Result::ok(std::move(account));
}

runtime::Task<runtime::Expected<Order, Error>> Client::new_order(
    const std::vector<std::string>& dns_names) {
  using Result = runtime::Expected<Order, Error>;
  if (!discovered_ || account_url_.empty()) {
    co_return Result::fail(MakeError(Error::Kind::InvalidInput,
                                     "account is not available"));
  }
  if (dns_names.empty()) {
    co_return Result::fail(MakeError(
        Error::Kind::InvalidInput, "newOrder requires at least one identifier"));
  }
  for (const std::string& name : dns_names) {
    std::string error;
    if (!ValidateDnsIdentifier(name, error)) {
      co_return Result::fail(
          MakeError(Error::Kind::InvalidInput, std::move(error)));
    }
  }
  std::string payload = "{\"identifiers\":[";
  for (std::size_t index = 0; index < dns_names.size(); ++index) {
    if (index != 0) {
      payload.push_back(',');
    }
    payload += "{\"type\":\"dns\",\"value\":";
    AppendJsonString(payload, dns_names[index]);
    payload.push_back('}');
  }
  payload += "]}";

  const auto deadline = runtime::Clock::now() + options_.request_timeout;
  auto response =
      co_await post(directory_.new_order, payload, false, deadline);
  if (!response.has_value()) {
    co_return Result::fail(response.error());
  }
  if (response.value().status != 201) {
    co_return Result::fail(
        StatusError(response.value(), options_.max_json_bytes));
  }
  const auto location = response.value().header("Location");
  if (!location.has_value()) {
    co_return Result::fail(
        MakeError(Error::Kind::Protocol, "newOrder response has no Location"));
  }
  std::string url_error;
  if (!validate_endpoint(*location, url_error)) {
    co_return Result::fail(
        MakeError(Error::Kind::Url, std::move(url_error)));
  }
  auto document =
      ParseJsonBody(response.value().body, options_.max_json_bytes);
  if (!document.has_value()) {
    co_return Result::fail(document.error());
  }
  Order order;
  if (auto error = ParseOrderDocument(document.value(), order)) {
    co_return Result::fail(std::move(*error));
  }
  order.url = *location;
  order.retry_after = ParseRetryAfter(response.value());
  if (!validate_order_urls(order, url_error)) {
    co_return Result::fail(
        MakeError(Error::Kind::Url, std::move(url_error)));
  }
  co_return Result::ok(std::move(order));
}

runtime::Task<runtime::Expected<Order, Error>> Client::order(
    std::string_view url) {
  using Result = runtime::Expected<Order, Error>;
  if (!discovered_) {
    co_return Result::fail(
        MakeError(Error::Kind::InvalidInput, "directory is not available"));
  }
  const auto deadline = runtime::Clock::now() + options_.request_timeout;
  auto response = co_await post(url, "", false, deadline);
  if (!response.has_value()) {
    co_return Result::fail(response.error());
  }
  if (response.value().status != 200) {
    co_return Result::fail(
        StatusError(response.value(), options_.max_json_bytes));
  }
  auto document =
      ParseJsonBody(response.value().body, options_.max_json_bytes);
  if (!document.has_value()) {
    co_return Result::fail(document.error());
  }
  Order order;
  if (auto error = ParseOrderDocument(document.value(), order)) {
    co_return Result::fail(std::move(*error));
  }
  order.url = std::string(url);
  order.retry_after = ParseRetryAfter(response.value());
  std::string url_error;
  if (!validate_order_urls(order, url_error)) {
    co_return Result::fail(
        MakeError(Error::Kind::Url, std::move(url_error)));
  }
  co_return Result::ok(std::move(order));
}

runtime::Task<runtime::Expected<Authorization, Error>> Client::authorization(
    std::string_view url) {
  using Result = runtime::Expected<Authorization, Error>;
  if (!discovered_) {
    co_return Result::fail(
        MakeError(Error::Kind::InvalidInput, "directory is not available"));
  }
  const auto deadline = runtime::Clock::now() + options_.request_timeout;
  auto response = co_await post(url, "", false, deadline);
  if (!response.has_value()) {
    co_return Result::fail(response.error());
  }
  if (response.value().status != 200) {
    co_return Result::fail(
        StatusError(response.value(), options_.max_json_bytes));
  }
  auto document =
      ParseJsonBody(response.value().body, options_.max_json_bytes);
  if (!document.has_value()) {
    co_return Result::fail(document.error());
  }
  Authorization authorization;
  if (auto error = ParseAuthorizationDocument(document.value(), authorization)) {
    co_return Result::fail(std::move(*error));
  }
  authorization.url = std::string(url);
  authorization.retry_after = ParseRetryAfter(response.value());
  std::string url_error;
  if (!validate_authorization_urls(authorization, url_error)) {
    co_return Result::fail(
        MakeError(Error::Kind::Url, std::move(url_error)));
  }
  co_return Result::ok(std::move(authorization));
}

runtime::Task<runtime::Expected<Authorization, Error>>
Client::authorize_http01(std::string_view authorization_url) {
  using Result = runtime::Expected<Authorization, Error>;
  if (!discovered_) {
    co_return Result::fail(
        MakeError(Error::Kind::InvalidInput, "directory is not available"));
  }
  if (publisher_ == nullptr) {
    co_return Result::fail(
        MakeError(Error::Kind::InvalidInput, "HTTP-01 publisher is not set"));
  }
  const auto deadline = runtime::Clock::now() + options_.poll_timeout;
  auto current = co_await authorization(authorization_url);
  if (!current.has_value()) {
    co_return Result::fail(current.error());
  }
  if (current.value().status == "valid") {
    co_return current;
  }
  if (current.value().status != "pending") {
    co_return Result::fail(MakeError(
        Error::Kind::Protocol,
        "authorization cannot accept an HTTP-01 response in status '" +
            current.value().status + "'"));
  }
  const Challenge* http01 = nullptr;
  for (const Challenge& challenge : current.value().challenges) {
    if (challenge.type == "http-01") {
      http01 = &challenge;
      break;
    }
  }
  if (http01 == nullptr) {
    co_return Result::fail(
        MakeError(Error::Kind::Protocol, "authorization has no http-01 challenge"));
  }
  if (http01->status == "invalid") {
    co_return Result::fail(
        MakeError(Error::Kind::Protocol, "http-01 challenge is invalid"));
  }
  if (http01->token.empty()) {
    co_return Result::fail(
        MakeError(Error::Kind::Protocol, "http-01 challenge has no token"));
  }
  auto key_authorization = http01_key_authorization(key_, http01->token);
  if (!key_authorization.has_value()) {
    co_return Result::fail(
        MakeError(Error::Kind::InvalidInput, key_authorization.error()));
  }
  auto published =
      publisher_->publish(http01->token, key_authorization.value());
  if (!published.has_value()) {
    co_return Result::fail(
        MakeError(Error::Kind::Publisher, published.error()));
  }
  if (!published.value()) {
    co_return Result::fail(
        MakeError(Error::Kind::Publisher, "publisher rejected the token"));
  }

  struct RevokeGuard {
    Http01Publisher* publisher;
    std::string token;
    ~RevokeGuard() {
      if (publisher != nullptr) {
        publisher->revoke(token);
      }
    }
  } guard{publisher_, http01->token};

  if (http01->status != "valid") {
    auto response = co_await post(http01->url, "{}", false, deadline);
    if (!response.has_value()) {
      co_return Result::fail(response.error());
    }
    if (response.value().status != 200) {
      co_return Result::fail(
          StatusError(response.value(), options_.max_json_bytes));
    }
  }

  for (std::size_t attempt = 0; attempt < options_.max_poll_attempts;
       ++attempt) {
    const auto now = runtime::Clock::now();
    if (now >= deadline) {
      co_return Result::fail(MakeError(
          Error::Kind::Timeout, "HTTP-01 authorization polling timed out"));
    }
    auto settled = co_await authorization(authorization_url);
    if (!settled.has_value()) {
      co_return Result::fail(settled.error());
    }
    if (settled.value().status == "valid") {
      co_return settled;
    }
    if (settled.value().status == "invalid") {
      co_return Result::fail(MakeError(
          Error::Kind::Protocol, "HTTP-01 authorization became invalid"));
    }
    if (settled.value().status != "pending") {
      co_return Result::fail(MakeError(
          Error::Kind::Protocol,
          "authorization entered unexpected status '" +
              settled.value().status + "'"));
    }
    if (attempt + 1 < options_.max_poll_attempts) {
      const auto after_fetch = runtime::Clock::now();
      if (after_fetch >= deadline) {
        break;
      }
      const auto delay = PollDelay(options_, attempt,
                                   current.value().retry_after, after_fetch,
                                   deadline);
      if (delay.count() > 0) {
        co_await runtime::sleep(delay);
      }
    }
  }
  co_return Result::fail(MakeError(
      Error::Kind::Timeout, "HTTP-01 authorization polling exhausted"));
}

runtime::Task<runtime::Expected<Order, Error>> Client::wait_order(
    std::string_view url) {
  using Result = runtime::Expected<Order, Error>;
  if (!discovered_) {
    co_return Result::fail(
        MakeError(Error::Kind::InvalidInput, "directory is not available"));
  }
  const auto deadline = runtime::Clock::now() + options_.poll_timeout;
  for (std::size_t attempt = 0; attempt < options_.max_poll_attempts;
       ++attempt) {
    const auto now = runtime::Clock::now();
    if (now >= deadline) {
      co_return Result::fail(
          MakeError(Error::Kind::Timeout, "order polling timed out"));
    }
    auto current = co_await order(url);
    if (!current.has_value()) {
      co_return Result::fail(current.error());
    }
    if (current.value().status == "valid") {
      if (current.value().certificate.empty()) {
        co_return Result::fail(MakeError(
            Error::Kind::Protocol,
            "valid order has no certificate URL"));
      }
      co_return current;
    }
    if (current.value().status == "invalid") {
      co_return Result::fail(
          MakeError(Error::Kind::Protocol, "order became invalid"));
    }
    if (current.value().status != "pending" &&
        current.value().status != "ready" &&
        current.value().status != "processing") {
      co_return Result::fail(MakeError(
          Error::Kind::Protocol,
          "order entered unexpected status '" + current.value().status + "'"));
    }
    if (attempt + 1 < options_.max_poll_attempts) {
      const auto after_fetch = runtime::Clock::now();
      if (after_fetch >= deadline) {
        break;
      }
      const auto delay = PollDelay(options_, attempt,
                                   current.value().retry_after, after_fetch,
                                   deadline);
      if (delay.count() > 0) {
        co_await runtime::sleep(delay);
      }
    }
  }
  co_return Result::fail(
      MakeError(Error::Kind::Timeout, "order polling exhausted"));
}

runtime::Task<runtime::Expected<Order, Error>> Client::finalize(
    const Order& order, std::string_view csr_der) {
  using Result = runtime::Expected<Order, Error>;
  if (!discovered_) {
    co_return Result::fail(
        MakeError(Error::Kind::InvalidInput, "directory is not available"));
  }
  if (order.url.empty()) {
    co_return Result::fail(
        MakeError(Error::Kind::InvalidInput, "order URL is empty"));
  }
  std::string url_error;
  if (!validate_endpoint(order.url, url_error) ||
      !validate_endpoint(order.finalize, url_error)) {
    co_return Result::fail(
        MakeError(Error::Kind::Url, std::move(url_error)));
  }
  if (csr_der.empty()) {
    co_return Result::fail(
        MakeError(Error::Kind::InvalidInput, "CSR is empty"));
  }
  std::string payload = "{\"csr\":\"";
  payload += base64url_encode(csr_der);
  payload += "\"}";
  const auto deadline = runtime::Clock::now() + options_.request_timeout;
  auto response = co_await post(order.finalize, payload, false, deadline);
  if (!response.has_value()) {
    co_return Result::fail(response.error());
  }
  if (response.value().status != 200) {
    co_return Result::fail(
        StatusError(response.value(), options_.max_json_bytes));
  }
  auto document =
      ParseJsonBody(response.value().body, options_.max_json_bytes);
  if (!document.has_value()) {
    co_return Result::fail(document.error());
  }
  Order updated;
  if (auto error = ParseOrderDocument(document.value(), updated)) {
    co_return Result::fail(std::move(*error));
  }
  updated.url = order.url;
  updated.retry_after = ParseRetryAfter(response.value());
  if (!validate_order_urls(updated, url_error)) {
    co_return Result::fail(
        MakeError(Error::Kind::Url, std::move(url_error)));
  }
  co_return Result::ok(std::move(updated));
}

runtime::Task<runtime::Expected<std::string, Error>> Client::certificate(
    std::string_view url) {
  using Result = runtime::Expected<std::string, Error>;
  if (!discovered_) {
    co_return Result::fail(
        MakeError(Error::Kind::InvalidInput, "directory is not available"));
  }
  const auto deadline = runtime::Clock::now() + options_.request_timeout;
  auto response =
      co_await post(url, "", false, deadline,
                    "application/pem-certificate-chain",
                    options_.max_certificate_bytes);
  if (!response.has_value()) {
    co_return Result::fail(response.error());
  }
  if (response.value().status != 200) {
    co_return Result::fail(
        StatusError(response.value(), options_.max_json_bytes));
  }
  if (response.value().body.empty()) {
    co_return Result::fail(
        MakeError(Error::Kind::Protocol, "certificate response body is empty"));
  }
  if (response.value().body.rfind("-----BEGIN CERTIFICATE-----", 0) != 0) {
    co_return Result::fail(MakeError(
        Error::Kind::Protocol,
        "certificate response is not a PEM certificate chain"));
  }
  co_return Result::ok(std::move(response).value().body);
}

}  // namespace ronfire::acme
