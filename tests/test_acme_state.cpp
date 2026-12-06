/** @file test_acme_state.cpp @brief ACME state-directory and certificate-bundle tests. */

#include <gtest/gtest.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include <cerrno>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <memory>
#include <string>
#include <string_view>
#include <utility>

#include "acme/state.h"

using ronfire::acme::CertificateBundle;
using ronfire::acme::Es256Key;
using ronfire::acme::kCertificateBundleName;
using ronfire::acme::StateDirectory;

namespace {

constexpr char kAlphaCertificate[] = R"CERT(-----BEGIN CERTIFICATE-----
MIIBjTCCATOgAwIBAgIUL631S7dyzQBYpF+tMLX3mDd8KBcwCgYIKoZIzj0EAwIw
HTEbMBkGA1UEAwwSYWxwaGEuZXhhbXBsZS50ZXN0MB4XDTI2MTIwNjAwMzkzOVoX
DTM2MTIwMzAwMzkzOVowHTEbMBkGA1UEAwwSYWxwaGEuZXhhbXBsZS50ZXN0MFkw
EwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEaqHGpMZjLGC60Fz1gG8ywTWkxeq5x6tJ
48heuZgYH9DiFNsfP79zesy+rs6HrIomBgXmHJ9i1a8aGtn+I+gCj6NRME8wHQYD
VR0OBBYEFFSp2SRhmiXl8/9jI/G1XyNYYcpQMA8GA1UdEwEB/wQFMAMBAf8wHQYD
VR0RBBYwFIISYWxwaGEuZXhhbXBsZS50ZXN0MAoGCCqGSM49BAMCA0gAMEUCIQDP
ERM7DYFlhuZc8F58WbSPhlygtRh6biEuWIZD9ngnNwIgGnXe9a8OXxyda6XwWco4
HZ4gPXHaWKOAKtWpphZZ1Q4=
-----END CERTIFICATE-----
)CERT";

constexpr char kAlphaPrivateKey[] = R"KEY(-----BEGIN PRIVATE KEY-----
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQggcFJLhdioKXj5bXz
aRj45qlWFh2HrupaSolmvyJ+V/GhRANCAARqocakxmMsYLrQXPWAbzLBNaTF6rnH
q0njyF65mBgf0OIU2x8/v3N6zL6uzoesiiYGBeYcn2LVrxoa2f4j6AKP
-----END PRIVATE KEY-----
)KEY";

constexpr char kBetaCertificate[] = R"CERT(-----BEGIN CERTIFICATE-----
MIIBijCCATCgAwIBAgIULMi4wjR6NCl7TIA/7VsGv7jjcqAwCgYIKoZIzj0EAwIw
HDEaMBgGA1UEAwwRYmV0YS5leGFtcGxlLnRlc3QwHhcNMjYxMjA2MDAzOTM5WhcN
MzYxMjAzMDAzOTM5WjAcMRowGAYDVQQDDBFiZXRhLmV4YW1wbGUudGVzdDBZMBMG
ByqGSM49AgEGCCqGSM49AwEHA0IABNdkWIcG6EANDQ2cI2JaKPau61NQs1f2zvsm
CcT6vRZpjFz8VLCWM7pe0HHnP6q00qwBfxyO1OlpsWcqj/sLVGKjUDBOMB0GA1Ud
DgQWBBRhFZ99bOAIBBI72c7WBPWcnazUnDAPBgNVHRMBAf8EBTADAQH/MBwGA1Ud
EQQVMBOCEWJldGEuZXhhbXBsZS50ZXN0MAoGCCqGSM49BAMCA0gAMEUCIQClm43X
6fzVznjSDhr/F5ScdnpehF/aQP7MPrX2bV5FhAIgBn6D+D3G0saqewE0P2vYOQn2
+jq50JrnsaCoUEgpVkE=
-----END CERTIFICATE-----
)CERT";

constexpr char kBetaPrivateKey[] = R"KEY(-----BEGIN PRIVATE KEY-----
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgC8pEDsvgDyhhIo4Q
ULuCv/qjmaez/kw6Fim5toE53amhRANCAATXZFiHBuhADQ0NnCNiWij2rutTULNX
9s77JgnE+r0WaYxc/FSwljO6XtBx5z+qtNKsAX8cjtTpabFnKo/7C1Ri
-----END PRIVATE KEY-----
)KEY";

namespace fs = std::filesystem;

/** @brief Temporary document root and private state directory for one test. */
struct StateFixture {
  StateFixture() {
    base = fs::temp_directory_path() /
           ("ronfire-acme-state-" + std::to_string(::getpid()));
    std::error_code ec;
    fs::remove_all(base, ec);
    fs::create_directories(base);
    root = base / "root";
    state = base / "state";
    outside = base / "outside";
    fs::create_directories(root);
    fs::create_directories(state);
    fs::create_directories(outside);
    ::chmod(root.c_str(), 0755);
    ::chmod(state.c_str(), 0700);
    ::chmod(outside.c_str(), 0700);
  }
  ~StateFixture() {
    std::error_code ec;
    ::chmod(state.c_str(), 0700);
    fs::remove_all(base, ec);
  }

  /** @return Root directory used as the served document root. */
  std::string root_path() const { return root.string(); }
  /** @return Existing private state directory. */
  std::string state_path() const { return state.string(); }
  /** @return Canonical installed bundle path. */
  fs::path bundle_path() const {
    return fs::path(state) / kCertificateBundleName;
  }

  fs::path base;
  fs::path root;
  fs::path state;
  fs::path outside;
};

/** @return A bundle containing the supplied PEM blocks. */
CertificateBundle Bundle(const char* certificate, const char* key) {
  return CertificateBundle{certificate, key};
}

/**
 * @brief Writes raw test data with an exact mode.
 * @param path Destination file.
 * @param data Complete bytes to write.
 * @param mode Requested permission bits.
 */
void WriteRaw(const fs::path& path, std::string_view data, mode_t mode) {
  const int fd =
      ::open(path.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, mode);
  ASSERT_GE(fd, 0) << std::strerror(errno);
  std::size_t written = 0;
  while (written < data.size()) {
    const ssize_t result =
        ::write(fd, data.data() + written, data.size() - written);
    ASSERT_GT(result, 0) << std::strerror(errno);
    written += static_cast<std::size_t>(result);
  }
  ASSERT_EQ(::close(fd), 0);
  ASSERT_EQ(::chmod(path.c_str(), mode), 0);
}

/**
 * @brief Builds the on-disk container used to exercise malformed input.
 * @param certificate Certificate-chain bytes.
 * @param key Private-key bytes.
 * @return Serialized bundle bytes.
 */
std::string SerializeForTest(std::string_view certificate,
                             std::string_view key) {
  std::string data = "RONFIRE-ACME-BUNDLE 1\n";
  data += std::to_string(certificate.size());
  data += '\n';
  data += std::to_string(key.size());
  data += '\n';
  data += certificate;
  data += key;
  return data;
}

/**
 * @brief Serializes a test account key.
 * @param key Key to serialize.
 * @return Unencrypted PKCS#8 PEM.
 */
std::string Pem(const Es256Key& key) {
  auto pem = key.to_pem();
  EXPECT_TRUE(pem.has_value()) << pem.error();
  return pem.has_value() ? pem.value() : std::string();
}

/**
 * @brief Reads one small test file.
 * @param path File to read.
 * @return Complete contents.
 */
std::string ReadRaw(const fs::path& path) {
  std::ifstream input(path, std::ios::binary);
  return std::string(std::istreambuf_iterator<char>(input),
                     std::istreambuf_iterator<char>());
}

/**
 * @brief Opens the fixture state directory.
 * @param fixture Test fixture.
 * @return The opened directory or a failure.
 */
ronfire::runtime::Expected<std::shared_ptr<StateDirectory>, std::string>
Open(StateFixture& fixture) {
  return StateDirectory::open(fixture.state_path(), fixture.root_path());
}

}  // namespace

/** @brief Rejects document-root containment, aliases, and non-private dirs. */
TEST(AcmeState, DirectoryValidation) {
  StateFixture fixture;
  auto valid = Open(fixture);
  ASSERT_TRUE(valid.has_value()) << valid.error();
  EXPECT_EQ(valid.value()->path(), fs::canonical(fixture.state).string());

  const fs::path inside = fixture.root / "inside";
  fs::create_directories(inside);
  ASSERT_EQ(::chmod(inside.c_str(), 0700), 0);
  EXPECT_FALSE(StateDirectory::open(inside.string(), fixture.root_path())
                   .has_value());

  EXPECT_FALSE(StateDirectory::open(fixture.root_path(), fixture.root_path())
                   .has_value());

  fs::create_directories(fixture.root / "child");
  const fs::path dot_alias = fixture.root / "child" / ".." / "inside";
  EXPECT_FALSE(
      StateDirectory::open(dot_alias.string(), fixture.root_path()).has_value());

  const fs::path outside_alias = fixture.outside / "inside-link";
  fs::create_directory_symlink(inside, outside_alias);
  EXPECT_FALSE(StateDirectory::open(outside_alias.string(),
                                    fixture.root_path())
                   .has_value());

  ASSERT_EQ(::chmod(fixture.state.c_str(), 0755), 0);
  EXPECT_FALSE(Open(fixture).has_value());
  ASSERT_EQ(::chmod(fixture.state.c_str(), 0700), 0);

  EXPECT_FALSE(
      StateDirectory::open((fixture.base / "missing").string(),
                           fixture.root_path())
          .has_value());
}

/** @brief Commits private bundles, reloads them, and leaves no temp files. */
TEST(AcmeState, CommitReloadAndPermissions) {
  StateFixture fixture;
  auto state = Open(fixture);
  ASSERT_TRUE(state.has_value()) << state.error();

  auto committed = state.value()->commit_certificate_bundle(
      Bundle(kAlphaCertificate, kAlphaPrivateKey));
  ASSERT_TRUE(committed.has_value()) << committed.error();
  EXPECT_TRUE(committed.value());

  struct stat info {};
  ASSERT_EQ(::stat(fixture.bundle_path().c_str(), &info), 0);
  EXPECT_EQ(info.st_mode & 0777, 0600);

  auto loaded = state.value()->load_certificate_bundle();
  ASSERT_TRUE(loaded.has_value()) << loaded.error();
  EXPECT_EQ(loaded.value().certificate_chain_pem, kAlphaCertificate);
  EXPECT_EQ(loaded.value().private_key_pem, kAlphaPrivateKey);

  auto replaced = state.value()->commit_certificate_bundle(
      Bundle(kBetaCertificate, kBetaPrivateKey));
  ASSERT_TRUE(replaced.has_value()) << replaced.error();
  loaded = state.value()->load_certificate_bundle();
  ASSERT_TRUE(loaded.has_value()) << loaded.error();
  EXPECT_EQ(loaded.value().certificate_chain_pem, kBetaCertificate);
  EXPECT_EQ(loaded.value().private_key_pem, kBetaPrivateKey);

  std::size_t files = 0;
  for (const auto& entry : fs::directory_iterator(fixture.state)) {
    (void)entry;
    ++files;
  }
  EXPECT_EQ(files, 1u);
}

/** @brief Invalid material cannot replace a previously usable bundle. */
TEST(AcmeState, InvalidCommitPreservesOldBundle) {
  StateFixture fixture;
  auto state = Open(fixture);
  ASSERT_TRUE(state.has_value()) << state.error();
  ASSERT_TRUE(state.value()
                  ->commit_certificate_bundle(
                      Bundle(kAlphaCertificate, kAlphaPrivateKey))
                  .has_value());

  auto mismatch = state.value()->commit_certificate_bundle(
      Bundle(kAlphaCertificate, kBetaPrivateKey));
  ASSERT_FALSE(mismatch.has_value());
  EXPECT_NE(mismatch.error().find("match"), std::string::npos);

  auto empty = state.value()->commit_certificate_bundle(CertificateBundle{});
  ASSERT_FALSE(empty.has_value());

  auto loaded = state.value()->load_certificate_bundle();
  ASSERT_TRUE(loaded.has_value()) << loaded.error();
  EXPECT_EQ(loaded.value().certificate_chain_pem, kAlphaCertificate);
  EXPECT_EQ(loaded.value().private_key_pem, kAlphaPrivateKey);
}

/** @brief Torn containers and malformed PEM are rejected, then repairable. */
TEST(AcmeState, MalformedAndTornData) {
  StateFixture fixture;
  auto state = Open(fixture);
  ASSERT_TRUE(state.has_value()) << state.error();

  WriteRaw(fixture.bundle_path(), "RONFIRE-ACME-BUNDLE 1\n", 0600);
  EXPECT_FALSE(state.value()->load_certificate_bundle().has_value());

  WriteRaw(fixture.bundle_path(),
           SerializeForTest(kAlphaCertificate, kAlphaPrivateKey) + "x", 0600);
  EXPECT_FALSE(state.value()->load_certificate_bundle().has_value());

  WriteRaw(fixture.bundle_path(),
           "RONFIRE-ACME-BUNDLE 1\n999999\n1\nshort", 0600);
  EXPECT_FALSE(state.value()->load_certificate_bundle().has_value());

  WriteRaw(fixture.bundle_path(), SerializeForTest("not-a-cert", "not-a-key"),
           0600);
  EXPECT_FALSE(state.value()->load_certificate_bundle().has_value());

  WriteRaw(fixture.bundle_path(),
           SerializeForTest(kAlphaCertificate, kAlphaPrivateKey), 0644);
  EXPECT_FALSE(state.value()->load_certificate_bundle().has_value());
  ASSERT_EQ(::chmod(fixture.bundle_path().c_str(), 0600), 0);

  auto repaired = state.value()->commit_certificate_bundle(
      Bundle(kBetaCertificate, kBetaPrivateKey));
  ASSERT_TRUE(repaired.has_value()) << repaired.error();
  auto loaded = state.value()->load_certificate_bundle();
  ASSERT_TRUE(loaded.has_value()) << loaded.error();
  EXPECT_EQ(loaded.value().certificate_chain_pem, kBetaCertificate);
}

/** @brief A directory write failure leaves the previous bundle loadable. */
TEST(AcmeState, FailedWritePreservesOldBundle) {
  if (::geteuid() == 0) {
    GTEST_SKIP() << "permission failure cannot be simulated as root";
  }
  StateFixture fixture;
  auto state = Open(fixture);
  ASSERT_TRUE(state.has_value()) << state.error();
  ASSERT_TRUE(state.value()
                  ->commit_certificate_bundle(
                      Bundle(kAlphaCertificate, kAlphaPrivateKey))
                  .has_value());

  ASSERT_EQ(::chmod(fixture.state.c_str(), 0500), 0);
  auto failed = state.value()->commit_certificate_bundle(
      Bundle(kBetaCertificate, kBetaPrivateKey));
  EXPECT_FALSE(failed.has_value());
  ASSERT_EQ(::chmod(fixture.state.c_str(), 0700), 0);

  auto loaded = state.value()->load_certificate_bundle();
  ASSERT_TRUE(loaded.has_value()) << loaded.error();
  EXPECT_EQ(loaded.value().certificate_chain_pem, kAlphaCertificate);
  EXPECT_EQ(loaded.value().private_key_pem, kAlphaPrivateKey);
}

/** @brief An empty state directory reports a missing bundle. */
TEST(AcmeState, MissingBundle) {
  StateFixture fixture;
  auto state = Open(fixture);
  ASSERT_TRUE(state.has_value()) << state.error();
  auto loaded = state.value()->load_certificate_bundle();
  ASSERT_FALSE(loaded.has_value());
  EXPECT_NE(loaded.error().find("not installed"), std::string::npos);
}

/** @brief Account keys are stable, URL-scoped, private, and reloadable. */
TEST(AcmeState, AccountKeyCreateReloadAndScope) {
  StateFixture fixture;
  auto state = Open(fixture);
  ASSERT_TRUE(state.has_value()) << state.error();
  const std::string first_url = "https://acme.example.test/directory";
  const std::string second_url = "https://acme.example.test/other";

  auto first_name = StateDirectory::account_key_name(first_url);
  ASSERT_TRUE(first_name.has_value()) << first_name.error();
  EXPECT_EQ(first_name.value().size(), 76u);
  EXPECT_EQ(first_name.value().rfind("account-", 0), 0u);
  EXPECT_EQ(StateDirectory::account_key_name(first_url).value(),
            first_name.value());
  EXPECT_NE(StateDirectory::account_key_name(second_url).value(),
            first_name.value());
  EXPECT_FALSE(StateDirectory::account_key_name("").has_value());

  auto first = state.value()->load_or_create_account_key(first_url);
  ASSERT_TRUE(first.has_value()) << first.error();
  const std::string first_pem = Pem(first.value());
  ASSERT_FALSE(first_pem.empty());

  const fs::path account_path = fixture.state / first_name.value();
  struct stat info {};
  ASSERT_EQ(::stat(account_path.c_str(), &info), 0);
  EXPECT_EQ(info.st_mode & 0777, 0600);

  auto loaded = state.value()->load_account_key(first_url);
  ASSERT_TRUE(loaded.has_value()) << loaded.error();
  EXPECT_EQ(Pem(loaded.value()), first_pem);

  auto again = state.value()->load_or_create_account_key(first_url);
  ASSERT_TRUE(again.has_value()) << again.error();
  EXPECT_EQ(Pem(again.value()), first_pem);

  auto second = state.value()->load_or_create_account_key(second_url);
  ASSERT_TRUE(second.has_value()) << second.error();
  EXPECT_NE(Pem(second.value()), first_pem);

  std::size_t account_files = 0;
  for (const auto& entry : fs::directory_iterator(fixture.state)) {
    if (entry.path().filename().string().rfind("account-", 0) == 0) {
      ++account_files;
    }
  }
  EXPECT_EQ(account_files, 2u);
}

/** @brief Missing account state is distinct from corruption and is not replaced. */
TEST(AcmeState, AccountKeyMissingVersusCorruption) {
  StateFixture fixture;
  auto state = Open(fixture);
  ASSERT_TRUE(state.has_value()) << state.error();
  const std::string url = "https://acme.example.test/directory";
  auto name = StateDirectory::account_key_name(url);
  ASSERT_TRUE(name.has_value());
  const fs::path account_path = fixture.state / name.value();

  auto missing = state.value()->load_account_key(url);
  ASSERT_FALSE(missing.has_value());
  EXPECT_NE(missing.error().find("not installed"), std::string::npos);

  WriteRaw(account_path, "not an account key", 0600);
  auto corrupt = state.value()->load_account_key(url);
  ASSERT_FALSE(corrupt.has_value());
  EXPECT_EQ(corrupt.error().find("not installed"), std::string::npos);
  EXPECT_NE(corrupt.error().find("corrupt"), std::string::npos);

  auto refused = state.value()->load_or_create_account_key(url);
  ASSERT_FALSE(refused.has_value());
  EXPECT_EQ(ReadRaw(account_path), "not an account key");

  ASSERT_EQ(::chmod(account_path.c_str(), 0644), 0);
  auto wrong_mode = state.value()->load_account_key(url);
  ASSERT_FALSE(wrong_mode.has_value());
  EXPECT_NE(wrong_mode.error().find("permissions"), std::string::npos);
  EXPECT_EQ(ReadRaw(account_path), "not an account key");
}

/** @brief An existing valid account key is never replaced by get-or-create. */
TEST(AcmeState, AccountKeyCreateIfAbsentPreservesExisting) {
  StateFixture fixture;
  auto state = Open(fixture);
  ASSERT_TRUE(state.has_value()) << state.error();
  const std::string url = "https://acme.example.test/directory";
  auto name = StateDirectory::account_key_name(url);
  ASSERT_TRUE(name.has_value());
  const fs::path account_path = fixture.state / name.value();

  auto replacement = Es256Key::generate();
  ASSERT_TRUE(replacement.has_value()) << replacement.error();
  const std::string replacement_pem = Pem(replacement.value());
  WriteRaw(account_path, replacement_pem, 0600);

  auto loaded = state.value()->load_or_create_account_key(url);
  ASSERT_TRUE(loaded.has_value()) << loaded.error();
  EXPECT_EQ(Pem(loaded.value()), replacement_pem);
  EXPECT_EQ(ReadRaw(account_path), replacement_pem);
}

/** @brief A storage failure does not leave a partial account key behind. */
TEST(AcmeState, AccountKeyStorageFailureCreatesNothing) {
  if (::geteuid() == 0) {
    GTEST_SKIP() << "permission failure cannot be simulated as root";
  }
  StateFixture fixture;
  auto state = Open(fixture);
  ASSERT_TRUE(state.has_value()) << state.error();
  const std::string url = "https://acme.example.test/directory";
  auto name = StateDirectory::account_key_name(url);
  ASSERT_TRUE(name.has_value());
  const fs::path account_path = fixture.state / name.value();

  ASSERT_EQ(::chmod(fixture.state.c_str(), 0500), 0);
  auto failed = state.value()->load_or_create_account_key(url);
  EXPECT_FALSE(failed.has_value());
  ASSERT_EQ(::chmod(fixture.state.c_str(), 0700), 0);
  EXPECT_FALSE(fs::exists(account_path));
}
