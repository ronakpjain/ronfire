/** @file acme/state.h @brief Verified ACME state directory and atomic certificate bundles. */

#pragma once

#include <cstddef>
#include <memory>
#include <string>
#include <string_view>

#include "acme/crypto.h"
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
 * Account keys are scoped by the SHA-256 fingerprint of the exact configured
 * ACME directory URL and stored as private @c account-&lt;hex&gt;.key files.
 * The future manager obtains an identity with
 * @ref load_or_create_account_key. Creation is atomic create-if-absent, so
 * concurrent startup issuers cannot silently replace each other's account
 * key; an order-state mutation should still be serialized by a separate
 * advisory issuance lock. Persisted @c kid metadata is optional because an
 * idempotent @c newAccount request can recover it from the stored key.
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

  /** @brief Close the directory descriptor without deleting persisted keys or bundles. */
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

  /**
   * @brief Derives the account-key file name for an exact directory URL.
   *
   * The name is @c account-HHH.key where @c HHH is the lowercase hexadecimal
   * SHA-256 digest of the supplied bytes. The URL is used verbatim; callers
   * must pass the exact configured ACME directory URL rather than a normalized
   * or environment-derived substitute.
   *
   * @param directory_url Exact configured ACME directory URL.
   * @return A state-directory file name, or a diagnostic for an empty URL or
   *         digest failure.
   */
  static runtime::Expected<std::string, std::string> account_key_name(
      std::string_view directory_url);

  /**
   * @brief Loads the persisted ES256 account key for one directory URL.
   *
   * The file must be a regular @c 0600 file without symbolic-link following.
   * A missing file reports @c "account key is not installed"; malformed,
   * oversized, wrong-mode, or unsupported-key content reports a distinct
   * corruption diagnostic.
   *
   * @param directory_url Exact configured ACME directory URL.
   * @return The stored key, or a diagnostic distinguishing missing from
   *         corrupt state.
   */
  runtime::Expected<Es256Key, std::string> load_account_key(
      std::string_view directory_url) const;

  /**
   * @brief Loads or atomically creates the ES256 account key for one URL.
   *
   * A missing key is generated, serialized with the existing ES256 helpers,
   * and installed with an exclusive create-if-absent operation. An existing
   * file is never overwritten: if another process wins the creation race, its
   * key is loaded instead. Corrupt or unreadable existing state fails without
   * replacing it. No advisory lock is required for account-key identity; the
   * future issuance manager should serialize order-state mutations with its
   * own advisory lock.
   *
   * @param directory_url Exact configured ACME directory URL.
   * @return The existing or newly created key, or a diagnostic for corrupt
   *         state, generation failure, or storage failure.
   */
  runtime::Expected<Es256Key, std::string> load_or_create_account_key(
      std::string_view directory_url);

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
