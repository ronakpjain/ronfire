/** @file acme/http01.cpp @brief HTTP-01 key authorization validation. */

#include "acme/http01.h"

#include <string>
#include <utility>

namespace ronfire::acme {
namespace {

/** @brief Maximum accepted ACME challenge token length. */
constexpr std::size_t kMaxTokenBytes = 1024;

/**
 * @param character Candidate token byte.
 * @return Whether @p character belongs to the unpadded base64url alphabet.
 */
bool IsBase64UrlCharacter(char character) {
  return (character >= 'A' && character <= 'Z') ||
         (character >= 'a' && character <= 'z') ||
         (character >= '0' && character <= '9') || character == '-' ||
         character == '_';
}

}  // namespace

runtime::Expected<std::string, std::string> http01_key_authorization(
    const Es256Key& key, std::string_view token) {
  using Result = runtime::Expected<std::string, std::string>;
  if (token.empty()) {
    return Result::fail("HTTP-01 token is empty");
  }
  if (token.size() > kMaxTokenBytes) {
    return Result::fail("HTTP-01 token exceeds the byte limit");
  }
  for (const char character : token) {
    if (!IsBase64UrlCharacter(character)) {
      return Result::fail("HTTP-01 token is not base64url");
    }
  }
  auto jwk = key.public_jwk();
  if (!jwk.has_value()) {
    return Result::fail(jwk.error());
  }
  auto thumbprint = jwk.value().thumbprint();
  if (!thumbprint.has_value()) {
    return Result::fail(thumbprint.error());
  }
  std::string authorization;
  authorization.reserve(token.size() + 1 + thumbprint.value().size());
  authorization.append(token);
  authorization.push_back('.');
  authorization.append(thumbprint.value());
  return Result::ok(std::move(authorization));
}

}  // namespace ronfire::acme
