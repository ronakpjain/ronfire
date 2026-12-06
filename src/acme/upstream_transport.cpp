/** @file acme/upstream_transport.cpp @brief ACME transport backed by upstream HTTP. */

#include "acme/upstream_transport.h"

#include <string>
#include <utility>
#include <vector>

#include "plugins/upstream.h"

namespace ronfire::acme {
namespace {

/** @brief Maximum accepted absolute URL length before parsing. */
constexpr std::size_t kMaxUrlBytes = 4096;

/**
 * @param error Upstream failure.
 * @return The equivalent ACME transport failure.
 */
TransportError MapError(const upstream::Error& error) {
  TransportError mapped;
  switch (error.kind) {
    case upstream::Error::Kind::Timeout:
      mapped.kind = TransportError::Kind::Timeout;
      break;
    case upstream::Error::Kind::TooLarge:
      mapped.kind = TransportError::Kind::TooLarge;
      break;
    case upstream::Error::Kind::Protocol:
      mapped.kind = TransportError::Kind::Protocol;
      break;
    case upstream::Error::Kind::Connect:
      mapped.kind = TransportError::Kind::Connect;
      break;
    case upstream::Error::Kind::Tls:
      mapped.kind = TransportError::Kind::Tls;
      break;
    case upstream::Error::Kind::Io:
    case upstream::Error::Kind::Cancelled:
      mapped.kind = TransportError::Kind::Io;
      break;
  }
  mapped.detail = error.detail;
  return mapped;
}

}  // namespace

UpstreamHttpTransport::UpstreamHttpTransport(UpstreamTransportOptions options)
    : options_(options) {}

runtime::Task<runtime::Expected<HttpResponse, TransportError>>
UpstreamHttpTransport::send(HttpRequest request) {
  using Result = runtime::Expected<HttpResponse, TransportError>;
  if (request.method != "GET" && request.method != "HEAD" &&
      request.method != "POST") {
    co_return Result::fail(TransportError{
        TransportError::Kind::Protocol, "unsupported ACME HTTP method"});
  }
  if (request.url.size() > kMaxUrlBytes) {
    co_return Result::fail(TransportError{
        TransportError::Kind::Protocol, "ACME URL exceeds the byte limit"});
  }
  if (request.body.size() > options_.max_request_bytes) {
    co_return Result::fail(TransportError{
        TransportError::Kind::TooLarge, "ACME request body exceeds the limit"});
  }
  std::string url_error;
  auto parsed = upstream::parse_url(request.url, url_error);
  if (!parsed.has_value()) {
    co_return Result::fail(
        TransportError{TransportError::Kind::Protocol, std::move(url_error)});
  }
  if (parsed->scheme != "https" && !options_.allow_plaintext) {
    co_return Result::fail(TransportError{
        TransportError::Kind::Protocol,
        "ACME transport requires HTTPS"});
  }

  upstream::Request upstream_request;
  upstream_request.method = request.method;
  upstream_request.target = parsed->base_path;
  if (!parsed->base_query.empty()) {
    if (upstream_request.target.empty()) {
      upstream_request.target = "/";
    }
    upstream_request.target.push_back('?');
    upstream_request.target += parsed->base_query;
  }
  if (upstream_request.target.empty()) {
    upstream_request.target = "/";
  }
  upstream_request.headers = std::move(request.headers);
  upstream_request.body.assign(request.body.begin(), request.body.end());
  upstream_request.body_framed =
      request.method == "POST" || !upstream_request.body.empty();
  upstream_request.max_response_bytes = request.max_response_bytes;
  upstream_request.deadline = request.deadline;

  auto response = co_await upstream::perform(*parsed, upstream_request);
  if (!response.has_value()) {
    co_return Result::fail(MapError(response.error()));
  }
  if (response.value().body.size() > request.max_response_bytes) {
    co_return Result::fail(TransportError{
        TransportError::Kind::TooLarge,
        "upstream response exceeded the ACME body limit"});
  }
  HttpResponse mapped;
  mapped.status = response.value().status;
  mapped.headers = std::move(response.value().headers);
  mapped.body.assign(response.value().body.begin(), response.value().body.end());
  co_return Result::ok(std::move(mapped));
}

}  // namespace ronfire::acme
