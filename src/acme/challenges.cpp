/** @file acme/challenges.cpp @brief HTTP-01 token storage and response construction. */

#include "acme/challenges.h"

#include <string>
#include <string_view>
#include <utility>

#include "acme/crypto.h"

namespace ronfire::acme {
namespace {

/**
 * @param prefix Stable HTTP status line including CRLF.
 * @param headers Complete header block including the terminating blank line.
 * @return A bodiless response with no Location.
 */
HttpResponse EmptyResponse(std::string status, std::string headers) {
  HttpResponse response;
  response.status = std::move(status);
  response.headers = std::move(headers);
  return response;
}

/** @return A 404 response for an invalid, absent, or expired challenge token. */
HttpResponse NotFound() {
  return EmptyResponse("HTTP/1.1 404 Not Found\r\n", "Content-Length: 0\r\n\r\n");
}

/** @return A 405 response advertising the only supported challenge methods. */
HttpResponse MethodNotAllowed() {
  return EmptyResponse("HTTP/1.1 405 Method Not Allowed\r\n",
                       "Allow: GET, HEAD\r\nContent-Length: 0\r\n\r\n");
}

}  // namespace

bool is_valid_challenge_token(std::string_view token) {
  if (token.empty() || token.size() > kMaxChallengeTokenLength) {
    return false;
  }
  return base64url_decode(token).has_value();
}

bool is_valid_key_authorization(std::string_view token,
                                std::string_view key_authorization) {
  if (!is_valid_challenge_token(token) ||
      key_authorization.size() > kMaxKeyAuthorizationLength) {
    return false;
  }
  const std::size_t dot = key_authorization.find('.');
  if (dot == std::string_view::npos || dot != key_authorization.rfind('.') ||
      key_authorization.substr(0, dot) != token) {
    return false;
  }
  const std::string_view thumbprint = key_authorization.substr(dot + 1);
  if (thumbprint.size() != kThumbprintLength) {
    return false;
  }
  const auto decoded = base64url_decode(thumbprint);
  return decoded.has_value() && decoded.value().size() == 32;
}

ChallengeTarget parse_challenge_target(std::string_view target) {
  ChallengeTarget result;
  if (target.rfind(kChallengePathPrefix, 0) != 0) {
    return result;
  }
  result.is_challenge = true;
  const std::string_view remainder = target.substr(kChallengePathPrefix.size());
  if (remainder.empty() || remainder.find_first_of("/?#") != std::string_view::npos ||
      !is_valid_challenge_token(remainder)) {
    return result;
  }
  result.token = std::string(remainder);
  return result;
}

ChallengeRegistry::ChallengeRegistry(std::size_t capacity)
    : capacity_(capacity) {}

runtime::Expected<bool, std::string> ChallengeRegistry::insert(
    std::string token, std::string key_authorization,
    runtime::TimePoint expires_at, runtime::TimePoint now) {
  using Result = runtime::Expected<bool, std::string>;
  if (!is_valid_challenge_token(token)) {
    return Result::fail("invalid HTTP-01 challenge token");
  }
  if (!is_valid_key_authorization(token, key_authorization)) {
    return Result::fail("invalid HTTP-01 key authorization");
  }
  if (expires_at <= now) {
    return Result::fail("HTTP-01 challenge expiry must be in the future");
  }

  const bool replacing = entries_.find(token) != entries_.end();
  if (!replacing) {
    erase_expired(now);
    if (entries_.size() >= capacity_) {
      return Result::fail("HTTP-01 challenge registry is full");
    }
  }
  entries_.insert_or_assign(
      std::move(token), Entry{std::move(key_authorization), expires_at});
  return Result::ok(!replacing);
}

std::optional<std::string> ChallengeRegistry::lookup(
    std::string_view token, runtime::TimePoint now) const {
  if (!is_valid_challenge_token(token)) {
    return std::nullopt;
  }
  const auto entry = entries_.find(std::string(token));
  if (entry == entries_.end() || now >= entry->second.expires_at) {
    return std::nullopt;
  }
  return entry->second.key_authorization;
}

bool ChallengeRegistry::erase(std::string_view token) {
  return entries_.erase(std::string(token)) != 0;
}

std::size_t ChallengeRegistry::erase_expired(runtime::TimePoint now) {
  std::size_t removed = 0;
  for (auto entry = entries_.begin(); entry != entries_.end();) {
    if (now >= entry->second.expires_at) {
      entry = entries_.erase(entry);
      ++removed;
    } else {
      ++entry;
    }
  }
  return removed;
}

std::optional<HttpResponse> make_challenge_response(
    const HttpRequest& request, const ChallengeRegistry& registry,
    runtime::TimePoint now) {
  const ChallengeTarget target = parse_challenge_target(request.target);
  if (!target.is_challenge) {
    return std::nullopt;
  }
  if (request.method != "GET" && request.method != "HEAD") {
    return MethodNotAllowed();
  }
  if (!target.token.has_value()) {
    return NotFound();
  }
  const auto key_authorization = registry.lookup(*target.token, now);
  if (!key_authorization.has_value()) {
    return NotFound();
  }

  HttpResponse response;
  response.status = "HTTP/1.1 200 OK\r\n";
  response.headers =
      "Content-Length: " + std::to_string(key_authorization->size()) +
      "\r\nContent-Type: text/plain\r\n\r\n";
  if (!request.is_head()) {
    response.body.assign(key_authorization->begin(), key_authorization->end());
  }
  return response;
}

}  // namespace ronfire::acme
