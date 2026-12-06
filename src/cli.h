/** @file cli.h @brief CLI argument parsing. */

#pragma once

#include <optional>
#include <string>
#include <vector>

#include "runtime/io.h"

namespace ronfire {

/**
 * @brief One explicit hostname/certificate/key identity from the command line.
 *
 * Hostnames are normalized to lowercase and must be exact DNS names. The
 * certificate chain and private key paths are required together.
 */
struct TlsIdentityArgs {
  std::string hostname;  ///< Normalized exact DNS name.
  std::string cert_path; ///< PEM certificate chain for this hostname.
  std::string key_path;  ///< PEM private key for this hostname.
};

/** @brief Server options, initialized to their command-line defaults. */
struct Args {
  std::string socket_path = "/tmp/ronfire.sock"; ///< Unix socket to bind.
  std::string config_path = "ronfire.conf";      ///< Config file path.
  bool config_explicit = false;                  ///< True when --config given.
  std::string root_path = ".";                   ///< Document root.
  std::optional<int> port;                       ///< TCP port instead of a Unix socket.
  std::optional<int> http_port;                  ///< Additional plain HTTP port next to TLS.
  std::optional<std::string> tls_cert_path;      ///< PEM certificate chain for HTTPS.
  std::optional<std::string> tls_key_path;       ///< PEM private key for HTTPS.
  std::vector<TlsIdentityArgs> tls_identities;   ///< Explicit SNI identities.
};

/**
 * @brief Parses one optional socket path and the @c --root, @c --config,
 *        @c --port, @c --http-port, @c --tls-cert, @c --tls-key, and
 *        @c --tls-host options.
 *
 * Path options accept a separate argument or an equals sign, such as
 * @c --root=public. If a path option appears more than once, its last value
 * wins, except that @c --tls-cert and @c --tls-key may appear once per
 * @c --tls-host group. A positional socket path and @c --port are mutually
 * exclusive. TLS flags are validated as a pair and require @c --port at
 * startup.
 *
 * The default certificate and key for clients that send no SNI are supplied
 * with @c --tls-cert and @c --tls-key before the first @c --tls-host. Each
 * @c --tls-host @c NAME starts a named identity; the following
 * @c --tls-cert and @c --tls-key belong to that name. Names are lowercased,
 * one trailing dot is removed, and duplicates or wildcards are rejected.
 *
 * @c --http-port adds a plaintext TCP listener beside the TLS listener on
 * @c --port. It requires @c --port with TLS and must name a different port.
 *
 * @param args Process arguments, with the program name at index zero when present.
 * @return Parsed options, or an error explaining an unknown option, missing
 *         option argument, invalid port, invalid TLS hostname, duplicate
 *         hostname, incomplete identity, or extra positional argument.
 */
runtime::Expected<Args, std::string> parse_args(
    const std::vector<std::string>& args);

}  // namespace ronfire
