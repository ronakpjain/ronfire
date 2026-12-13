/** @file acme/state.cpp @brief State-directory validation and atomic certificate bundles. */

#if defined(__APPLE__) && !defined(_DARWIN_C_SOURCE)
// macOS exposes O_NOFOLLOW only at the full Darwin feature level.
#define _DARWIN_C_SOURCE
#endif

#include "acme/state.h"

#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include <openssl/bio.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/x509.h>

#include <atomic>
#include <cerrno>
#include <climits>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <limits>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <utility>

namespace ronfire::acme {
namespace {

/** @brief Bundle header written before the two length fields. */
constexpr std::string_view kBundleMagic = "RONFIRE-ACME-BUNDLE 1\n";

/** @brief Upper bound for a complete serialized bundle including its header. */
constexpr std::size_t kMaxSerializedBundleBytes =
    kMaxCertificateBundleBytes + 256;

/** @brief Upper bound for one persisted PEM account key. */
constexpr std::size_t kMaxAccountKeyBytes = 16 * 1024;

/** @brief Prefix and suffix for directory-URL-scoped account key files. */
constexpr std::string_view kAccountKeyPrefix = "account-";
constexpr std::string_view kAccountKeySuffix = ".key"; ///< Filename suffix for per-directory account keys.

/** @brief Owns a file descriptor and closes it on scope exit. */
class ScopedFd {
 public:
  /** @param fd Descriptor to own, or -1 for an empty handle. */
  explicit ScopedFd(int fd = -1) noexcept : fd_(fd) {}
  /** @brief Close the owned descriptor, if any. */
  ~ScopedFd() { reset(); }
  ScopedFd(const ScopedFd&) = delete;
  ScopedFd& operator=(const ScopedFd&) = delete;

  /** @return Borrowed descriptor. */
  int get() const noexcept { return fd_; }

  /** @return The descriptor while releasing ownership. */
  int release() noexcept {
    const int fd = fd_;
    fd_ = -1;
    return fd;
  }

  /** @param fd New owned descriptor, or -1 to only close the old one. */
  void reset(int fd = -1) noexcept {
    if (fd_ >= 0) {
      ::close(fd_);
    }
    fd_ = fd;
  }

 private:
  int fd_; ///< Owned descriptor or -1.
};

/** @brief Frees an OpenSSL BIO. */
struct BioDeleter {
  /** @param bio BIO chain to release. */
  void operator()(BIO* bio) const noexcept { BIO_free(bio); }
};

/** @brief Frees an OpenSSL X.509 certificate. */
struct X509Deleter {
  /** @param certificate Certificate reference to release. */
  void operator()(X509* certificate) const noexcept { X509_free(certificate); }
};

/** @brief Frees an OpenSSL private key. */
struct PkeyDeleter {
  /** @param key Private key reference to release. */
  void operator()(EVP_PKEY* key) const noexcept { EVP_PKEY_free(key); }
};

using BioPtr = std::unique_ptr<BIO, BioDeleter>; ///< Owned memory BIO.
using X509Ptr = std::unique_ptr<X509, X509Deleter>; ///< Owned certificate reference.
using PkeyPtr = std::unique_ptr<EVP_PKEY, PkeyDeleter>; ///< Owned key reference.

/**
 * @param prefix Operation description for the diagnostic.
 * @return A message containing the next queued OpenSSL error, if any.
 */
std::string OpenSslError(const std::string& prefix) {
  const unsigned long code = ERR_get_error();
  if (code == 0) {
    return prefix;
  }
  char text[256];
  ERR_error_string_n(code, text, sizeof(text));
  return prefix + ": " + text;
}

/**
 * @param prefix Operation description for the diagnostic.
 * @param error POSIX error number.
 * @return A message containing the system error text.
 */
std::string SystemError(const std::string& prefix, int error) {
  return prefix + ": " + std::strerror(error);
}

/**
 * @brief Rejects an encrypted private key instead of prompting.
 * @return Zero so OpenSSL aborts key parsing.
 */
int RejectPassword(char* /*buffer*/, int /*size*/, int /*writing*/,
                   void* /*userdata*/) {
  return 0;
}

/**
 * @param path Candidate directory path.
 * @return The canonical path when it names an existing directory.
 */
std::optional<std::string> CanonicalDirectory(const std::string& path) {
  char buffer[PATH_MAX];
  if (::realpath(path.c_str(), buffer) == nullptr) {
    return std::nullopt;
  }
  struct stat info {};
  if (::stat(buffer, &info) != 0 || !S_ISDIR(info.st_mode)) {
    return std::nullopt;
  }
  return std::string(buffer);
}

/**
 * @param path Canonical candidate path.
 * @param root Canonical document root.
 * @return Whether @p path is the root or lies beneath it on a path boundary.
 */
bool IsInside(const std::string& path, const std::string& root) {
  if (path == root || root == "/") {
    return true;
  }
  if (path.size() <= root.size() ||
      path.compare(0, root.size(), root) != 0) {
    return false;
  }
  return path[root.size()] == '/';
}

/**
 * @brief Parses one decimal length line from a serialized bundle.
 * @param data Complete serialized bundle.
 * @param[in,out] offset Read position advanced past the newline on success.
 * @param[out] value Parsed length.
 * @return Whether a valid bounded decimal line was present.
 */
bool ParseLength(std::string_view data, std::size_t& offset,
                 std::size_t& value) {
  const std::size_t newline = data.find('\n', offset);
  if (newline == std::string_view::npos) {
    return false;
  }
  const std::string_view digits = data.substr(offset, newline - offset);
  if (digits.empty()) {
    return false;
  }
  std::size_t parsed = 0;
  for (const char character : digits) {
    if (character < '0' || character > '9') {
      return false;
    }
    const std::size_t digit = static_cast<std::size_t>(character - '0');
    if (parsed > (std::numeric_limits<std::size_t>::max() - digit) / 10) {
      return false;
    }
    parsed = parsed * 10 + digit;
  }
  value = parsed;
  offset = newline + 1;
  return true;
}

/**
 * @brief Parses and verifies a serialized certificate bundle.
 * @param data Complete serialized bundle.
 * @return The verified bundle, or a diagnostic for malformed or torn state.
 */
runtime::Expected<CertificateBundle, std::string> DeserializeBundle(
    std::string_view data) {
  using Result = runtime::Expected<CertificateBundle, std::string>;
  if (data.size() < kBundleMagic.size() ||
      data.substr(0, kBundleMagic.size()) != kBundleMagic) {
    return Result::fail("invalid certificate-bundle header");
  }
  std::size_t offset = kBundleMagic.size();
  std::size_t certificate_size = 0;
  std::size_t key_size = 0;
  if (!ParseLength(data, offset, certificate_size) ||
      !ParseLength(data, offset, key_size)) {
    return Result::fail("invalid certificate-bundle lengths");
  }
  if (certificate_size == 0 || key_size == 0 ||
      certificate_size > kMaxCertificateBundleBytes ||
      key_size > kMaxCertificateBundleBytes - certificate_size) {
    return Result::fail("certificate bundle is empty or too large");
  }
  if (data.size() - offset != certificate_size + key_size) {
    return Result::fail(
        "certificate bundle is truncated or has trailing data");
  }

  CertificateBundle bundle;
  bundle.certificate_chain_pem =
      std::string(data.substr(offset, certificate_size));
  bundle.private_key_pem =
      std::string(data.substr(offset + certificate_size, key_size));

  ERR_clear_error();
  BioPtr certificate_bio(BIO_new_mem_buf(
      bundle.certificate_chain_pem.data(),
      static_cast<int>(bundle.certificate_chain_pem.size())));
  if (!certificate_bio) {
    return Result::fail(OpenSslError("cannot read certificate chain"));
  }
  X509Ptr leaf(PEM_read_bio_X509(certificate_bio.get(), nullptr, nullptr,
                                 nullptr));
  if (!leaf) {
    return Result::fail(OpenSslError("cannot parse leaf certificate"));
  }
  for (;;) {
    ERR_clear_error();
    X509* issuer =
        PEM_read_bio_X509(certificate_bio.get(), nullptr, nullptr, nullptr);
    if (issuer == nullptr) {
      break;
    }
    X509_free(issuer);
  }

  ERR_clear_error();
  BioPtr key_bio(BIO_new_mem_buf(
      bundle.private_key_pem.data(),
      static_cast<int>(bundle.private_key_pem.size())));
  if (!key_bio) {
    return Result::fail(OpenSslError("cannot read private key"));
  }
  PkeyPtr key(PEM_read_bio_PrivateKey(key_bio.get(), nullptr, RejectPassword,
                                      nullptr));
  if (!key) {
    return Result::fail(
        OpenSslError("cannot parse unencrypted private key"));
  }
  if (X509_check_private_key(leaf.get(), key.get()) != 1) {
    return Result::fail(
        OpenSslError("private key does not match leaf certificate"));
  }
  return Result::ok(std::move(bundle));
}

/**
 * @brief Serializes a verified certificate bundle.
 * @param bundle Bundle whose exact PEM strings should be stored.
 * @return Header, decimal lengths, and the two PEM byte sequences.
 */
std::string SerializeBundle(const CertificateBundle& bundle) {
  std::string serialized;
  serialized.reserve(kBundleMagic.size() + 64 +
                     bundle.certificate_chain_pem.size() +
                     bundle.private_key_pem.size());
  serialized.append(kBundleMagic);
  serialized.append(std::to_string(bundle.certificate_chain_pem.size()));
  serialized.push_back('\n');
  serialized.append(std::to_string(bundle.private_key_pem.size()));
  serialized.push_back('\n');
  serialized.append(bundle.certificate_chain_pem);
  serialized.append(bundle.private_key_pem);
  return serialized;
}

/**
 * @param stem Human-readable temporary-file stem.
 * @return A unique private temporary name in the state directory.
 */
std::string TemporaryName(std::string_view stem) {
  static std::atomic<unsigned long long> sequence{0};
  return std::string(stem) + ".tmp." +
         std::to_string(static_cast<long long>(::getpid())) + "." +
         std::to_string(sequence.fetch_add(1));
}

/**
 * @brief Writes all bytes, retrying interrupted calls.
 * @param fd Borrowed descriptor.
 * @param data Bytes to write.
 * @param[out] error Receives a diagnostic on failure.
 * @return Whether the complete sequence was written.
 */
bool WriteAll(int fd, std::string_view data, std::string& error) {
  std::size_t written = 0;
  while (written < data.size()) {
    const ssize_t result =
        ::write(fd, data.data() + written, data.size() - written);
    if (result > 0) {
      written += static_cast<std::size_t>(result);
      continue;
    }
    if (result < 0 && errno == EINTR) {
      continue;
    }
    error = SystemError("cannot write state file", errno);
    return false;
  }
  return true;
}

/**
 * @brief Writes a durable private temporary file in a state directory.
 * @param directory_fd Borrowed state-directory descriptor.
 * @param stem Human-readable temporary-file stem.
 * @param data Complete bytes to write.
 * @return The temporary file name, or a diagnostic after cleaning up.
 */
runtime::Expected<std::string, std::string> WriteTemporaryFile(
    int directory_fd, std::string_view stem, std::string_view data) {
  using Result = runtime::Expected<std::string, std::string>;
  std::string temporary;
  ScopedFd file;
  for (int attempt = 0; attempt < 16; ++attempt) {
    temporary = TemporaryName(stem);
    file.reset(::openat(directory_fd, temporary.c_str(),
                        O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC |
                            O_NOFOLLOW,
                        0600));
    if (file.get() >= 0) {
      break;
    }
    if (errno != EEXIST) {
      return Result::fail(
          SystemError("cannot create temporary state file", errno));
    }
  }
  if (file.get() < 0) {
    return Result::fail("cannot allocate a temporary state file");
  }
  if (::fchmod(file.get(), 0600) != 0) {
    const int error = errno;
    file.reset();
    ::unlinkat(directory_fd, temporary.c_str(), 0);
    return Result::fail(
        SystemError("cannot set state-file permissions", error));
  }

  std::string error;
  if (!WriteAll(file.get(), data, error)) {
    file.reset();
    ::unlinkat(directory_fd, temporary.c_str(), 0);
    return Result::fail(std::move(error));
  }
  if (::fsync(file.get()) != 0) {
    const int sync_error = errno;
    file.reset();
    ::unlinkat(directory_fd, temporary.c_str(), 0);
    return Result::fail(
        SystemError("cannot sync state file", sync_error));
  }

  const int raw_fd = file.release();
  if (::close(raw_fd) != 0) {
    const int close_error = errno;
    ::unlinkat(directory_fd, temporary.c_str(), 0);
    return Result::fail(
        SystemError("cannot close state file", close_error));
  }
  return Result::ok(std::move(temporary));
}

/**
 * @brief Atomically replaces #kCertificateBundleName in a directory.
 * @param directory_fd Borrowed state-directory descriptor.
 * @param data Complete serialized bundle.
 * @return True on success, or a diagnostic; the previous file is untouched on
 *         any failure before the final rename.
 */
runtime::Expected<bool, std::string> AtomicWrite(
    int directory_fd, std::string_view data) {
  using Result = runtime::Expected<bool, std::string>;
  auto temporary = WriteTemporaryFile(
      directory_fd, kCertificateBundleName, data);
  if (!temporary.has_value()) {
    return Result::fail(temporary.error());
  }
  if (::renameat(directory_fd, temporary.value().c_str(), directory_fd,
                 kCertificateBundleName) != 0) {
    const int rename_error = errno;
    ::unlinkat(directory_fd, temporary.value().c_str(), 0);
    return Result::fail(
        SystemError("cannot install certificate bundle", rename_error));
  }
  // The rename is the atomic visibility point. Directory fsync is best effort
  // because some supported filesystems reject it.
  (void)::fsync(directory_fd);
  return Result::ok(true);
}

/**
 * @brief Atomically creates a state file only when the target is absent.
 * @param directory_fd Borrowed state-directory descriptor.
 * @param stem Human-readable temporary-file stem.
 * @param target Existing target name to preserve on collision.
 * @param data Complete bytes to write.
 * @return @c true when created, @c false when @p target already existed, or a
 *         diagnostic for another failure.
 */
runtime::Expected<bool, std::string> AtomicCreateIfAbsent(
    int directory_fd, std::string_view stem, const std::string& target,
    std::string_view data) {
  using Result = runtime::Expected<bool, std::string>;
  auto temporary = WriteTemporaryFile(directory_fd, stem, data);
  if (!temporary.has_value()) {
    return Result::fail(temporary.error());
  }
  if (::linkat(directory_fd, temporary.value().c_str(), directory_fd,
               target.c_str(), 0) != 0) {
    const int link_error = errno;
    ::unlinkat(directory_fd, temporary.value().c_str(), 0);
    if (link_error == EEXIST) {
      return Result::ok(false);
    }
    return Result::fail(
        SystemError("cannot create account key", link_error));
  }
  ::unlinkat(directory_fd, temporary.value().c_str(), 0);
  (void)::fsync(directory_fd);
  return Result::ok(true);
}

/**
 * @brief Derives the account-key file name from an exact directory URL.
 * @param directory_url Exact configured ACME directory URL.
 * @return A private state-file name, or a diagnostic for empty input or a
 *         digest failure.
 */
runtime::Expected<std::string, std::string> AccountKeyFileName(
    std::string_view directory_url) {
  using Result = runtime::Expected<std::string, std::string>;
  if (directory_url.empty()) {
    return Result::fail("ACME directory URL is empty");
  }
  unsigned char digest[EVP_MAX_MD_SIZE];
  unsigned int length = 0;
  if (EVP_Digest(directory_url.data(), directory_url.size(), digest, &length,
                 EVP_sha256(), nullptr) != 1) {
    return Result::fail(
        OpenSslError("cannot fingerprint the ACME directory URL"));
  }
  if (length != 32) {
    return Result::fail("unexpected ACME directory URL digest length");
  }
  static constexpr char kHex[] = "0123456789abcdef";
  std::string name(kAccountKeyPrefix);
  name.reserve(name.size() + length * 2 + kAccountKeySuffix.size());
  for (unsigned int index = 0; index < length; ++index) {
    name.push_back(kHex[digest[index] >> 4]);
    name.push_back(kHex[digest[index] & 0x0f]);
  }
  name.append(kAccountKeySuffix);
  return Result::ok(std::move(name));
}

/**
 * @brief Loads one account key file without following symbolic links.
 * @param directory_fd Borrowed state-directory descriptor.
 * @param name Account-key file name.
 * @param[out] missing Set when the file does not exist.
 * @return The parsed ES256 key, or a distinct corruption diagnostic.
 */
runtime::Expected<Es256Key, std::string> LoadAccountKeyFile(
    int directory_fd, const std::string& name, bool& missing) {
  using Result = runtime::Expected<Es256Key, std::string>;
  missing = false;
  ScopedFd file(::openat(directory_fd, name.c_str(),
                         O_RDONLY | O_CLOEXEC | O_NOFOLLOW));
  if (file.get() < 0) {
    if (errno == ENOENT) {
      missing = true;
      return Result::fail("account key is not installed");
    }
    return Result::fail(
        SystemError("cannot open account key", errno));
  }
  struct stat info {};
  if (::fstat(file.get(), &info) != 0) {
    return Result::fail(
        SystemError("cannot inspect account key", errno));
  }
  if (!S_ISREG(info.st_mode)) {
    return Result::fail("account key is corrupt: not a regular file");
  }
  if ((info.st_mode & 0777) != 0600) {
    return Result::fail("account key is corrupt: permissions must be 0600");
  }
  if (info.st_size <= 0 ||
      static_cast<std::uint64_t>(info.st_size) > kMaxAccountKeyBytes) {
    return Result::fail("account key is corrupt: invalid size");
  }

  std::string data(static_cast<std::size_t>(info.st_size), '\0');
  std::size_t consumed = 0;
  while (consumed < data.size()) {
    const ssize_t result =
        ::read(file.get(), data.data() + consumed, data.size() - consumed);
    if (result > 0) {
      consumed += static_cast<std::size_t>(result);
      continue;
    }
    if (result < 0 && errno == EINTR) {
      continue;
    }
    if (result == 0) {
      return Result::fail("account key is corrupt: truncated");
    }
    return Result::fail(
        SystemError("cannot read account key", errno));
  }
  auto key = Es256Key::from_pem(data);
  if (!key.has_value()) {
    return Result::fail("account key is corrupt: " + key.error());
  }
  return Result::ok(std::move(key.value()));
}

}  // namespace

StateDirectory::StateDirectory(int directory_fd, std::string path)
    : directory_fd_(directory_fd), path_(std::move(path)) {}

StateDirectory::~StateDirectory() {
  if (directory_fd_ >= 0) {
    ::close(directory_fd_);
  }
}

StateDirectory::StateDirectory(StateDirectory&& other) noexcept
    : directory_fd_(other.directory_fd_), path_(std::move(other.path_)) {
  other.directory_fd_ = -1;
}

StateDirectory& StateDirectory::operator=(StateDirectory&& other) noexcept {
  if (this != &other) {
    if (directory_fd_ >= 0) {
      ::close(directory_fd_);
    }
    directory_fd_ = other.directory_fd_;
    path_ = std::move(other.path_);
    other.directory_fd_ = -1;
  }
  return *this;
}

runtime::Expected<std::shared_ptr<StateDirectory>, std::string>
StateDirectory::open(const std::string& state_path,
                     const std::string& document_root) {
  using Result =
      runtime::Expected<std::shared_ptr<StateDirectory>, std::string>;
  const auto root = CanonicalDirectory(document_root);
  if (!root.has_value()) {
    return Result::fail("document root is not a directory");
  }
  const auto state = CanonicalDirectory(state_path);
  if (!state.has_value()) {
    return Result::fail("state directory is not a directory");
  }
  if (IsInside(*state, *root)) {
    return Result::fail("state directory must be outside the document root");
  }

  ScopedFd descriptor(
      ::open(state->c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW));
  if (descriptor.get() < 0) {
    return Result::fail(
        SystemError("cannot open state directory", errno));
  }
  struct stat info {};
  if (::fstat(descriptor.get(), &info) != 0) {
    return Result::fail(
        SystemError("cannot inspect state directory", errno));
  }
  if (!S_ISDIR(info.st_mode)) {
    return Result::fail("state path is not a directory");
  }
  if ((info.st_mode & 0777) != 0700) {
    return Result::fail("state directory permissions must be 0700");
  }

  auto directory = std::shared_ptr<StateDirectory>(
      new StateDirectory(descriptor.release(), *state));
  return Result::ok(std::move(directory));
}

runtime::Expected<CertificateBundle, std::string>
StateDirectory::load_certificate_bundle() const {
  using Result = runtime::Expected<CertificateBundle, std::string>;
  ScopedFd file(::openat(directory_fd_, kCertificateBundleName,
                         O_RDONLY | O_CLOEXEC | O_NOFOLLOW));
  if (file.get() < 0) {
    if (errno == ENOENT) {
      return Result::fail("certificate bundle is not installed");
    }
    return Result::fail(
        SystemError("cannot open certificate bundle", errno));
  }
  struct stat info {};
  if (::fstat(file.get(), &info) != 0) {
    return Result::fail(
        SystemError("cannot inspect certificate bundle", errno));
  }
  if (!S_ISREG(info.st_mode)) {
    return Result::fail("certificate bundle is not a regular file");
  }
  if ((info.st_mode & 0777) != 0600) {
    return Result::fail("certificate bundle permissions must be 0600");
  }
  if (info.st_size <= 0 ||
      static_cast<std::uint64_t>(info.st_size) > kMaxSerializedBundleBytes) {
    return Result::fail("certificate bundle has an invalid size");
  }

  std::string data(static_cast<std::size_t>(info.st_size), '\0');
  std::size_t consumed = 0;
  while (consumed < data.size()) {
    const ssize_t result =
        ::read(file.get(), data.data() + consumed, data.size() - consumed);
    if (result > 0) {
      consumed += static_cast<std::size_t>(result);
      continue;
    }
    if (result < 0 && errno == EINTR) {
      continue;
    }
    if (result == 0) {
      return Result::fail("certificate bundle is truncated");
    }
    return Result::fail(
        SystemError("cannot read certificate bundle", errno));
  }
  return DeserializeBundle(data);
}

runtime::Expected<bool, std::string>
StateDirectory::commit_certificate_bundle(const CertificateBundle& bundle) {
  using Result = runtime::Expected<bool, std::string>;
  const std::size_t certificate_size = bundle.certificate_chain_pem.size();
  const std::size_t key_size = bundle.private_key_pem.size();
  if (certificate_size == 0 || key_size == 0 ||
      certificate_size > kMaxCertificateBundleBytes ||
      key_size > kMaxCertificateBundleBytes - certificate_size) {
    return Result::fail("certificate bundle is empty or too large");
  }
  // Verify before creating a temporary file so invalid material cannot replace
  // a previously usable bundle.
  auto verified = DeserializeBundle(SerializeBundle(bundle));
  if (!verified.has_value()) {
    return Result::fail(verified.error());
  }
  return AtomicWrite(directory_fd_,
                     SerializeBundle(verified.value()));
}

runtime::Expected<std::string, std::string> StateDirectory::account_key_name(
    std::string_view directory_url) {
  return AccountKeyFileName(directory_url);
}

runtime::Expected<Es256Key, std::string> StateDirectory::load_account_key(
    std::string_view directory_url) const {
  using Result = runtime::Expected<Es256Key, std::string>;
  auto name = AccountKeyFileName(directory_url);
  if (!name.has_value()) {
    return Result::fail(name.error());
  }
  bool missing = false;
  return LoadAccountKeyFile(directory_fd_, name.value(), missing);
}

runtime::Expected<Es256Key, std::string>
StateDirectory::load_or_create_account_key(std::string_view directory_url) {
  using Result = runtime::Expected<Es256Key, std::string>;
  auto name = AccountKeyFileName(directory_url);
  if (!name.has_value()) {
    return Result::fail(name.error());
  }

  bool missing = false;
  auto loaded = LoadAccountKeyFile(directory_fd_, name.value(), missing);
  if (loaded.has_value()) {
    return loaded;
  }
  if (!missing) {
    // Existing but unreadable or corrupt state must never be replaced.
    return Result::fail(loaded.error());
  }

  auto generated = Es256Key::generate();
  if (!generated.has_value()) {
    return Result::fail(generated.error());
  }
  auto pem = generated.value().to_pem();
  if (!pem.has_value()) {
    return Result::fail(pem.error());
  }
  auto created = AtomicCreateIfAbsent(directory_fd_, name.value(),
                                      name.value(), pem.value());
  if (!created.has_value()) {
    return Result::fail(created.error());
  }
  if (created.value()) {
    return Result::ok(std::move(generated.value()));
  }

  // Another issuer won the exclusive create. Load that identity instead of
  // replacing it with our discarded local key.
  bool ignored_missing = false;
  auto raced = LoadAccountKeyFile(directory_fd_, name.value(), ignored_missing);
  if (raced.has_value()) {
    return raced;
  }
  return Result::fail(
      "account key creation race did not produce readable state: " +
      raced.error());
}

}  // namespace ronfire::acme
