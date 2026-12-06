/** @file acme/client.h @brief RFC 8555 protocol client with injected transport. */

#pragma once

#include <chrono>
#include <cstddef>
#include <string>
#include <string_view>
#include <vector>

#include "acme/crypto.h"
#include "acme/http01.h"
#include "acme/json.h"
#include "acme/transport.h"
#include "runtime/io.h"
#include "runtime/loop.h"
#include "runtime/task.h"

namespace ronfire::acme {

/** @brief Protocol client failure categories. */
struct Error {
  /** @brief Coarse failure category for callers and tests. */
  enum class Kind {
    InvalidInput, ///< Local input or client state is unusable.
    Url,          ///< A URL or origin violated the transport policy.
    Transport,    ///< The injected transport failed.
    Timeout,      ///< A request or polling bound expired.
    HttpStatus,   ///< The server returned an unexpected HTTP status.
    Json,         ///< A bounded JSON response was malformed.
    Protocol,     ///< The response violated the ACME protocol shape.
    Nonce         ///< Replay-Nonce handling or badNonce retries failed.
  };

  Kind kind = Kind::Protocol; ///< Failure category.
  int http_status = 0;        ///< HTTP status when one was received.
  std::string problem_type;   ///< ACME problem URN when the body supplied one.
  std::string detail;         ///< Diagnostic text safe for logs.

  /** @return A concise diagnostic including the category and status. */
  std::string message() const;
};

/** @brief Bounds and retry policy for one client instance. */
struct ClientOptions {
  std::chrono::milliseconds request_timeout{30'000}; ///< Per-request deadline.
  std::chrono::milliseconds poll_interval{1'000};    ///< Delay between polls.
  std::chrono::milliseconds poll_timeout{120'000};   ///< Overall polling bound.
  std::size_t max_poll_attempts = 30;                ///< Poll fetch limit.
  std::size_t max_bad_nonce_retries = 2; ///< Extra attempts after badNonce.
  std::size_t max_json_bytes = 64 * 1024; ///< JSON response body limit.
  std::size_t max_certificate_bytes = 1024 * 1024; ///< Certificate body limit.
};

/** @brief Directory endpoints required by this client. */
struct Directory {
  std::string new_nonce;  ///< newNonce endpoint.
  std::string new_account; ///< newAccount endpoint.
  std::string new_order;  ///< newOrder endpoint.
  std::string revoke_cert; ///< Optional revokeCert endpoint, or empty.
  std::string key_change;  ///< Optional keyChange endpoint, or empty.
};

/** @brief New-account request fields built into an RFC 8555 payload. */
struct NewAccountRequest {
  bool terms_of_service_agreed = false; ///< Whether to assert ToS agreement.
  std::vector<std::string> contacts;    ///< Contact URIs such as mailto:.
  bool only_return_existing = false;    ///< Whether only an existing account is acceptable.
};

/** @brief Account identity returned by newAccount. */
struct Account {
  std::string url;    ///< Account URL from the Location header.
  std::string status; ///< Account status supplied by the server.
};

/**
 * @brief Minimal RFC 8555 client over an injected asynchronous transport.
 *
 * The client owns no sockets and performs no DNS, TLS, redirects, persistence,
 * or scheduling. Callers supply an @ref HttpTransport implementation and a
 * borrowed @ref Http01Publisher. Every endpoint returned by the directory or
 * by a resource response must be absolute HTTPS on the directory's origin.
 *
 * Replay-Nonce values are single-use. Each POST consumes the current nonce and
 * adopts the next one from the response. A @c badNonce problem is retried at
 * most @ref ClientOptions::max_bad_nonce_retries times before the operation
 * fails. POST-as-GET is used for resources that RFC 8555 does not define as
 * top-level POST operations; directory and certificate retrieval use GET, and
 * newNonce uses HEAD.
 */
class Client {
 public:
  /**
   * @brief Creates a client for one account key and transport.
   * @param options Borrowed bounds copied into the client.
   * @param account_key ES256 key copied into the client.
   * @param transport Borrowed transport that must outlive the client.
   * @param publisher Optional borrowed HTTP-01 publisher.
   */
  Client(ClientOptions options, Es256Key account_key,
         HttpTransport& transport);

  /**
   * @brief Fetches and validates the directory.
   *
   * Resets any discovered directory, account URL, and nonce. Required
   * @c newNonce, @c newAccount, and @c newOrder endpoints must be absolute
   * HTTPS URLs on the directory origin. Optional endpoints are validated when
   * present. The @c meta member is ignored.
   *
   * @param directory_url Absolute lowercase-HTTPS directory URL.
   * @return The validated directory, or a diagnostic.
   */
  runtime::Task<runtime::Expected<Directory, Error>> discover(
      std::string_view directory_url);

  /**
   * @brief Requests a fresh nonce with HEAD and stores it for the next POST.
   * @return The nonce, or a diagnostic.
   */
  runtime::Task<runtime::Expected<std::string, Error>> new_nonce();

  /**
   * @brief Creates or returns an existing account using the account key JWK.
   *
   * The protected header contains @c jwk rather than @c kid, as required for
   * newAccount. A successful response must provide an absolute same-origin
   * @c Location URL; it becomes the @c kid for later requests.
   *
   * @param request Account fields to send.
   * @return The account identity, or a diagnostic.
   */
  runtime::Task<runtime::Expected<Account, Error>> new_account(
      const NewAccountRequest& request);

 private:
  runtime::Task<runtime::Expected<HttpResponse, Error>> get(
      std::string_view url, std::string_view accept, std::size_t max_body,
      runtime::TimePoint deadline);
  runtime::Task<runtime::Expected<HttpResponse, Error>> head(
      std::string_view url, runtime::TimePoint deadline);
  runtime::Task<runtime::Expected<HttpResponse, Error>> post(
      std::string_view url, std::string_view payload, bool use_jwk,
      runtime::TimePoint deadline);
  runtime::Task<runtime::Expected<HttpResponse, Error>> send(
      HttpRequest request);
  runtime::Task<runtime::Expected<std::string, Error>> fetch_nonce(
      runtime::TimePoint deadline);

  /**
   * @param url Absolute endpoint candidate.
   * @param[out] error Diagnostic when the URL is rejected.
   * @return Whether @p url is HTTPS and shares the directory origin.
   */
  bool validate_endpoint(std::string_view url, std::string& error) const;

  ClientOptions options_;
  Es256Key key_;
  HttpTransport* transport_ = nullptr;
  std::string origin_;       ///< Canonical directory origin.
  Directory directory_;      ///< Last discovered directory.
  std::string account_url_;  ///< Account kid from newAccount.
  std::string nonce_;        ///< Unused Replay-Nonce, or empty.
  bool discovered_ = false;  ///< Whether directory_ is usable.
};

}  // namespace ronfire::acme
