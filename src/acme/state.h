/** @file acme/state.h @brief Verified ACME state directory and atomic certificate bundles. */

#pragma once

#include <cstddef>
#include <memory>
#include <string>

#include "runtime/io.h"

namespace ronfire::acme {

/** @brief Installed certificate-bundle file name inside a state directory. */
inline constexpr char kCertificateBundleName[] = "certificate.bundle";

/** @brief Maximum PEM certificate-chain plus private-key bytes in a bundle. */
inline constexpr std::size_t kMaxCertificateBundleBytes = 1024 * 1024;

/** @brief PEM certificate chain and its matching unencrypted private key. */
struct CertificateBundle {
  std::string certificate_chain_pem; ///< Leaf certificate first, then issuers.
  std::string private_key_pem;       ///< Unencrypted PEM private key.
};

/**
 * @brief Admin-supplied directory for ACME issuance data.
 *
 * The directory must already exist as a directory with mode @c 0700. Its
 * canonical path must be outside the canonical document root. Comparing
 * canonical paths resolves symbolic links, @c . and @c .. components, so an
 * alias cannot place the state directory inside the served tree.
 *
 * The object owns a directory descriptor. Bundle reads and atomic replacements
 * use @c openat and @c renameat relative to that descriptor, with
 * @c O_NOFOLLOW where the platform provides it. No configuration or
 * environment-derived location is used.
 *
 * Account metadata persistence, including directory-URL-scoped subdirectories,
 * is intentionally a separate follow-on. This foundation owns only verified
 * certificate-bundle state.
 */
class StateDirectory {
 public:
  /**
   * @brief Validates and opens an existing state directory.
   * @param state_path Admin-supplied state-directory path.
   * @param document_root Served document-root path.
   * @return An owning directory handle, or a diagnostic for a missing,
   *         non-directory, non-private, or document-root-contained path.
   */
  static runtime::Expected<std::shared_ptr<StateDirectory>, std::string> open(
      const std::string& state_path, const std::string& document_root);

  ~StateDirectory();
  StateDirectory(const StateDirectory&) = delete;
  StateDirectory& operator=(const StateDirectory&) = delete;

  /** @param other State directory whose open descriptor is transferred. */
  StateDirectory(StateDirectory&& other) noexcept;

  /**
   * @param other State directory whose descriptor replaces the current one.
   * @return This directory handle.
   */
  StateDirectory& operator=(StateDirectory&& other) noexcept;

  /** @return Canonical state-directory path. */
  const std::string& path() const noexcept { return path_; }

  /**
   * @brief Loads and verifies the installed certificate bundle.
   *
   * The file must be a regular @c 0600 file without symbolic-link following.
   * Its certificate chain and private key must parse and the key must match the
   * leaf certificate.
   *
   * @return The verified bundle, or a diagnostic for missing, malformed,
   *         torn, oversized, or mismatched state.
   */
  runtime::Expected<CertificateBundle, std::string> load_certificate_bundle()
      const;

  /**
   * @brief Verifies and atomically replaces the installed certificate bundle.
   *
   * The new chain and key are verified before any file is created. A private
   * temporary file in the same directory is written, synced, and renamed over
   * #kCertificateBundleName only after the complete bundle is durable. A
   * failure before the rename leaves any previous usable bundle untouched.
   *
   * @param bundle New leaf chain and matching private key.
   * @return @c true after the new bundle is installed, or a diagnostic for
   *         invalid key material or an I/O failure.
   */
  runtime::Expected<bool, std::string> commit_certificate_bundle(
      const CertificateBundle& bundle);

 private:
  /**
   * @param directory_fd Owned directory descriptor.
   * @param path Canonical directory path.
   */
  StateDirectory(int directory_fd, std::string path);

  int directory_fd_ = -1; ///< Owned canonical state-directory descriptor.
  std::string path_;      ///< Canonical state-directory path.
};

}  // namespace ronfire::acme
