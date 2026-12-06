/** @file acme/upstream_transport.h @brief ACME transport backed by upstream HTTP. */

#pragma once

#include <cstddef>

#include "acme/transport.h"

namespace ronfire::acme {

/** @brief Bounds and test-only policy for the upstream transport adapter. */
struct UpstreamTransportOptions {
  std::size_t max_request_bytes = 1024 * 1024; ///< Buffered request body limit.
  /**
   * @brief Permit @c http URLs for loopback tests.
   *
   * Production ACME use must leave this false. The protocol client already
   * rejects non-HTTPS endpoints; this is defense in depth for direct adapter
   * use.
   */
  bool allow_plaintext = false;
};

/**
 * @brief Concrete ACME transport using the verified upstream HTTP client.
 *
 * The adapter performs one fixed-origin request through
 * @c upstream::perform. It does not follow redirects or bypass the upstream
 * TLS trust and hostname checks, and it owns no connection state. A completed
 * request may return its connection to the shared per-origin idle pool. The
 * caller supplies an absolute URL; its path and query become the HTTP target
 * and its authority is used for @c Host and TLS verification.
 *
 * The adapter is stateless and may be shared by one event-loop thread. It does
 * not own the request body after the coroutine completes.
 */
class UpstreamHttpTransport final : public HttpTransport {
 public:
  /**
   * @param options Borrowed limits copied into the adapter.
   */
  explicit UpstreamHttpTransport(UpstreamTransportOptions options = {});

  /**
   * @brief Executes one bounded ACME HTTP request.
   *
   * Only @c GET, @c HEAD, and @c POST are accepted. HTTPS is required unless
   * @c UpstreamTransportOptions::allow_plaintext is set. Request bodies and
   * response bodies are bounded by the options and
   * @c HttpRequest::max_response_bytes respectively.
   *
   * @param request Request whose fields are consumed by the call.
   * @return A buffered response or a mapped transport error.
   */
  runtime::Task<runtime::Expected<HttpResponse, TransportError>> send(
      HttpRequest request) override;

 private:
  UpstreamTransportOptions options_; ///< Copied request and plaintext policy.
};

}  // namespace ronfire::acme
