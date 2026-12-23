/** @file plugins/proxy.cpp @brief Fixed-target requests, upstream framing, and proxy responses. */

#include <openssl/err.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>

#include "plugins/proxy.h"

#include <arpa/inet.h>
#include <netdb.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

#include <algorithm>
#include <atomic>
#include <cerrno>
#include <cstring>
#include <limits>
#include <set>
#include <utility>

namespace ronfire::proxy {
namespace {

/** @brief Limit checked while an upstream header block or line is unterminated. */
constexpr std::size_t kMaxHeaderBytes = 64 * 1024;

/**
 * @param s Input string.
 * @return The string with only its ASCII uppercase letters folded.
 */
std::string ToLower(std::string s) {
  for (char& c : s) {
    if (c >= 'A' && c <= 'Z') {
      c = static_cast<char>(c + ('a' - 'A'));
    }
  }
  return s;
}

/**
 * @param a First string.
 * @param b Second string.
 * @return Whether the strings match after ASCII case folding.
 */
bool EqIgnoreCase(const std::string& a, const std::string& b) {
  return ToLower(a) == ToLower(b);
}

/**
 * @param value Header value to trim.
 * @return The value without leading or trailing ASCII whitespace.
 */
std::string TrimAscii(const std::string& value) {
  const std::size_t start = value.find_first_not_of(" \t");
  if (start == std::string::npos) {
    return {};
  }
  const std::size_t end = value.find_last_not_of(" \t");
  return value.substr(start, end - start + 1);
}

/**
 * @param value One If-None-Match field value.
 * @param etag Current entity tag including quotes.
 * @return Whether a weak comparison matches the current representation.
 */
bool EtagListMatches(const std::string& value, const std::string& etag) {
  std::size_t at = 0;
  while (at <= value.size()) {
    const std::size_t comma = value.find(',', at);
    std::string token = TrimAscii(value.substr(
        at, comma == std::string::npos ? comma : comma - at));
    if (token == "*") {
      return true;
    }
    if (token.rfind("W/", 0) == 0 || token.rfind("w/", 0) == 0) {
      token.erase(0, 2);
    }
    if (token == etag) {
      return true;
    }
    if (comma == std::string::npos) {
      break;
    }
    at = comma + 1;
  }
  return false;
}

/** @brief The pieces of an upstream URL used for connection setup and GET. */
struct UrlParts {
  std::string scheme;   ///< Lowercase HTTP or HTTPS scheme.
  std::string host;     ///< Lowercase host with any surrounding brackets removed.
  std::string port_str; ///< Explicit port text, or empty for the scheme default.
  std::string target;   ///< Path and optional query, without the fragment.
};

/**
 * @brief Extracts connection and request fields from an upstream URL.
 * @param value Absolute HTTP or HTTPS URL with a host and no user information.
 * @return Parsed fields, or @c nullopt if the URL is rejected.
 * @throws std::out_of_range If the explicit port does not fit in @c long.
 */
std::optional<UrlParts> ParseUrl(const std::string& value) {
  for (char c : value) {
    const auto byte = static_cast<unsigned char>(c);
    if (byte <= 0x20 || byte == 0x7f) {
      return std::nullopt;
    }
  }
  const std::size_t scheme_end = value.find("://");
  if (scheme_end == std::string::npos) {
    return std::nullopt;
  }
  UrlParts parts;
  parts.scheme = ToLower(value.substr(0, scheme_end));
  if (parts.scheme != "http" && parts.scheme != "https") {
    return std::nullopt;
  }
  const std::string rest = value.substr(scheme_end + 3);
  const std::size_t authority_end = rest.find_first_of("/?#");
  const std::string authority =
      rest.substr(0, authority_end == std::string::npos ? rest.size()
                                                         : authority_end);
  if (authority.empty() || authority.find('@') != std::string::npos) {
    return std::nullopt;
  }
  std::string hostport;
  if (authority.front() == '[') {
    const std::size_t close = authority.find(']');
    if (close == std::string::npos) {
      return std::nullopt;
    }
    parts.host = ToLower(authority.substr(1, close - 1));
    hostport = authority.substr(close + 1);
    if (!hostport.empty() && hostport.front() != ':') {
      return std::nullopt;
    }
  } else {
    const std::size_t colon = authority.rfind(':');
    if (colon == std::string::npos) {
      parts.host = ToLower(authority);
    } else {
      parts.host = ToLower(authority.substr(0, colon));
      hostport = authority.substr(colon);
    }
  }
  if (parts.host.empty()) {
    return std::nullopt;
  }
  if (!hostport.empty()) {
    parts.port_str = hostport.substr(1);
    if (parts.port_str.empty() ||
        parts.port_str.find_first_not_of("0123456789") != std::string::npos) {
      return std::nullopt;
    }
    const long port = std::stol(parts.port_str);
    if (port < 0 || port > 65535) {
      return std::nullopt;
    }
  }
  std::string target = "/";
  if (authority_end != std::string::npos) {
    const std::string tail = rest.substr(authority_end);
    if (tail.front() == '/') {
      const std::size_t hash = tail.find('#');
      target = tail.substr(0, hash == std::string::npos ? tail.size() : hash);
    } else if (tail.front() == '?') {
      const std::size_t hash = tail.find('#');
      const std::string query =
          tail.substr(0, hash == std::string::npos ? tail.size() : hash);
      target = "/" + query;
    }
  }
  if (target.empty()) {
    target = "/";
  }
  parts.target = target;
  return parts;
}

/**
 * @param scheme Lowercase HTTP or HTTPS scheme.
 * @return The default TCP port as decimal text.
 */
std::string DefaultPort(const std::string& scheme) {
  return scheme == "https" ? "443" : "80";
}

/**
 * @param code Upstream status code.
 * @return A locally known reason phrase, or a generic diagnostic.
 */
std::string ReasonPhrase(int code) {
  switch (code) {
    case 200: return "OK";
    case 204: return "No Content";
    case 301: return "Moved Permanently";
    case 302: return "Found";
    case 303: return "See Other";
    case 304: return "Not Modified";
    case 307: return "Temporary Redirect";
    case 308: return "Permanent Redirect";
    case 400: return "Bad Request";
    case 401: return "Unauthorized";
    case 403: return "Forbidden";
    case 404: return "Not Found";
    case 405: return "Method Not Allowed";
    case 410: return "Gone";
    case 429: return "Too Many Requests";
    case 500: return "Internal Server Error";
    case 502: return "Bad Gateway";
    case 503: return "Service Unavailable";
    case 504: return "Gateway Timeout";
    default: return "<unknown status code>";
  }
}

/**
 * @param detail Cause of a request or transport failure.
 * @return A proxy error preserving the diagnostic.
 */
ProxyError RequestFailed(const std::string& detail) {
  ProxyError error;
  error.kind = ProxyError::Kind::Request;
  error.detail = detail;
  return error;
}

/**
 * @param code Upstream status code rejected by the fetch.
 * @return A proxy error containing the code and a local reason phrase.
 */
ProxyError StatusFailed(int code) {
  ProxyError error;
  error.kind = ProxyError::Kind::Status;
  error.status_code = code;
  error.status_text = ReasonPhrase(code);
  return error;
}

/**
 * @brief Reads a required unsigned decimal config field.
 * @param fields All fields in the proxy section.
 * @param name Field to read.
 * @param allow_zero Whether zero is permitted.
 * @return The parsed 64-bit unsigned value.
 * @throws ConfigError If the value is missing, malformed, or out of range.
 */
std::uint64_t ParseInteger(const std::map<std::string, std::string>& fields,
                           const std::string& name, bool allow_zero) {
  const auto it = fields.find(name);
  if (it == fields.end()) {
    throw ConfigError("missing proxy field: " + name);
  }
  const std::string& text = it->second;
  if (text.empty() ||
      text.find_first_not_of("0123456789") != std::string::npos) {
    throw ConfigError("proxy field " + name +
                      " must be a non-negative integer");
  }
  std::uint64_t value = 0;
  for (char c : text) {
    const std::uint64_t digit = static_cast<std::uint64_t>(c - '0');
    if (value > (std::numeric_limits<std::uint64_t>::max() - digit) / 10) {
      throw ConfigError("proxy field " + name + " is too large");
    }
    value = value * 10 + digit;
  }
  if (!allow_zero && value == 0) {
    throw ConfigError("proxy field " + name + " must be greater than zero");
  }
  return value;
}

/**
 * @brief Checks the syntax of one redirect allowlist entry.
 * @param host Host-only entry without a port, scheme, or path.
 * @return The ASCII-lowercased hostname.
 * @throws ConfigError If the value is empty, overlong, or contains invalid
 *         characters or empty labels.
 */
std::string ValidateHost(const std::string& host) {
  if (host.empty() || host.size() > 253) {
    throw ConfigError("invalid redirect host: \"" + host + "\"");
  }
  for (char c : host) {
    const bool ok = (c >= '0' && c <= '9') || (c >= 'A' && c <= 'Z') ||
                    (c >= 'a' && c <= 'z') || c == '.' || c == '-';
    if (!ok) {
      throw ConfigError("invalid redirect host: \"" + host + "\"");
    }
  }
  if (host.front() == '.' || host.back() == '.' ||
      host.find("..") != std::string::npos) {
    throw ConfigError("invalid redirect host: \"" + host + "\"");
  }
  return ToLower(host);
}

/**
 * @brief Reads the comma-separated redirect host allowlist.
 * @param fields All fields in the proxy section.
 * @param original_host Host from the initial upstream URL.
 * @return A lowercase host list, defaulting to the original host if the
 *         field is missing or empty.
 * @throws ConfigError If an explicitly listed entry is invalid.
 */
std::vector<std::string> ParseRedirectHosts(
    const std::map<std::string, std::string>& fields,
    const std::string& original_host) {
  const auto it = fields.find("redirect_hosts");
  if (it == fields.end() || it->second.empty()) {
    return {ToLower(original_host)};
  }
  std::vector<std::string> hosts;
  std::size_t at = 0;
  for (;;) {
    const std::size_t comma = it->second.find(',', at);
    std::string piece = it->second.substr(
        at, comma == std::string::npos ? comma : comma - at);
    // Trim ASCII spaces.
    const std::size_t start = piece.find_first_not_of(" \t");
    piece = start == std::string::npos ? std::string() : piece.substr(start);
    const std::size_t end = piece.find_last_not_of(" \t");
    if (end != std::string::npos) {
      piece = piece.substr(0, end + 1);
    }
    hosts.push_back(ValidateHost(piece));
    if (comma == std::string::npos) {
      break;
    }
    at = comma + 1;
  }
  if (hosts.empty()) {
    throw ConfigError("redirect_hosts must not be empty");
  }
  return hosts;
}

/** @brief Outcome of one upstream request before redirect policy is applied. */
struct FetchResult {
  int status = 0;                 ///< HTTP status code from the upstream.
  std::string location;          ///< Location header value, if present.
  std::vector<std::uint8_t> body; ///< Buffered body for a 2xx response.
  std::string source_url; ///< Final URL after allowed redirects.
  std::string etag; ///< Entity tag for conditional requests.
  std::string last_modified; ///< Fallback validator if the tag is absent.
};

/**
 * @brief Owns the OpenSSL session, its context, and the adopted TCP descriptor.
 */
struct TlsChannel {
  int fd = -1;            ///< Adopted descriptor, or -1 before adoption.
  SSL_CTX* ctx = nullptr; ///< OpenSSL client configuration.
  SSL* ssl = nullptr;     ///< TLS state for this connection.
  /** @brief Release the client session and its TLS context. */
  ~TlsChannel() {
    if (ssl != nullptr) {
      SSL_shutdown(ssl);
      SSL_free(ssl);
    }
    if (ctx != nullptr) {
      SSL_CTX_free(ctx);
    }
    if (fd >= 0) {
      ::close(fd);
    }
  }
  TlsChannel() = default;
  TlsChannel(const TlsChannel&) = delete;
  TlsChannel& operator=(const TlsChannel&) = delete;
  /**
   * @brief Transfers the channel's owned resources.
   * @param other Channel left without a descriptor, context, or session.
   */
  TlsChannel(TlsChannel&& other) noexcept
      : fd(std::exchange(other.fd, -1)),
        ctx(std::exchange(other.ctx, nullptr)),
        ssl(std::exchange(other.ssl, nullptr)) {}
};

/**
 * @brief Opens a TLS session and verifies the peer certificate chain.
 * @param fd Connected descriptor. Ownership transfers to the channel on success;
 *           the caller keeps ownership on failure.
 * @param parts Upstream URL parts, including the hostname sent as SNI.
 * @param deadline Absolute readiness deadline for the handshake.
 * @return A task yielding an owning channel, a TLS error, or a timeout.
 */
runtime::Task<runtime::Expected<std::shared_ptr<TlsChannel>, ProxyError>>
OpenTlsChannel(int fd, const UrlParts& parts, runtime::TimePoint deadline) {
  using Result = runtime::Expected<std::shared_ptr<TlsChannel>, ProxyError>;
  auto channel = std::make_shared<TlsChannel>();
  channel->ctx = SSL_CTX_new(TLS_client_method());
  if (channel->ctx == nullptr) {
    channel->fd = -1;
    co_return Result::fail(RequestFailed("TLS context setup failed"));
  }
  SSL_CTX_set_verify(channel->ctx, SSL_VERIFY_PEER, nullptr);
  if (SSL_CTX_set_default_verify_paths(channel->ctx) != 1) {
    channel->fd = -1;
    co_return Result::fail(RequestFailed("TLS trust store setup failed"));
  }
  channel->ssl = SSL_new(channel->ctx);
  if (channel->ssl == nullptr) {
    channel->fd = -1;
    co_return Result::fail(RequestFailed("TLS session setup failed"));
  }
  SSL_set_fd(channel->ssl, fd);
  SSL_set_tlsext_host_name(channel->ssl, parts.host.c_str());
  for (;;) {
    const int rc = SSL_connect(channel->ssl);
    if (rc == 1) {
      break;
    }
    const int err = SSL_get_error(channel->ssl, rc);
    if (err == SSL_ERROR_WANT_READ || err == SSL_ERROR_WANT_WRITE) {
      const bool timed_out = co_await runtime::ReadyAwaitable{
          fd, static_cast<short>(err == SSL_ERROR_WANT_READ ? POLLIN : POLLOUT), deadline};
      if (timed_out) {
        ProxyError error;
        error.kind = ProxyError::Kind::Timeout;
        channel->fd = -1;
        co_return Result::fail(error);
      }
      continue;
    }
    channel->fd = -1;
    co_return Result::fail(RequestFailed("TLS handshake failed"));
  }
  if (SSL_get_verify_result(channel->ssl) != X509_V_OK) {
    channel->fd = -1;
  co_return Result::fail(RequestFailed("TLS certificate verification failed"));
  }
  channel->fd = fd;
  co_return Result::ok(channel);
}

/**
 * @brief Buffers upstream bytes across reads, over TCP or a TLS session.
 */
struct FetchReader {
  int fd;                          ///< Borrowed upstream descriptor.
  runtime::TimePoint deadline;     ///< Absolute deadline for readiness waits.
  std::string buffer;              ///< Already-read bytes, including consumed prefix.
  std::size_t start = 0;           ///< First unconsumed offset in @c buffer.
  std::shared_ptr<TlsChannel> tls; ///< Session shared with the fetch, empty for HTTP.

  /** @return Number of unconsumed bytes currently buffered. */
  std::size_t available() const { return buffer.size() - start; }

  /** @return Pointer to the first unconsumed buffered byte. */
  const char* data() const { return buffer.data() + start; }

  /**
   * @brief Advances past consumed bytes, compacting only when worthwhile.
   * @param count Number of buffered bytes to consume.
   */
  void consume(std::size_t count) {
    start += count;
    if (start == buffer.size()) {
      buffer.clear();
      start = 0;
    } else if (start >= 16384) {
      buffer.erase(0, start);
      start = 0;
    }
  }

  /** @brief Discards all buffered bytes. */
  void clear() {
    buffer.clear();
    start = 0;
  }

  /**
   * @brief Appends the next available bytes to the buffer.
   * @return A task yielding @c true if bytes were appended, @c false for EOF,
   *         or a read error or timeout.
   */
  runtime::Task<runtime::Expected<bool, ProxyError>> fill() {
    using Result = runtime::Expected<bool, ProxyError>;
    char chunk[4096];
    if (tls != nullptr) {
      for (;;) {
        const int n = SSL_read(tls->ssl, chunk, sizeof(chunk));
        if (n > 0) {
          buffer.append(chunk, static_cast<std::size_t>(n));
          co_return Result::ok(true);
        }
        const int err = SSL_get_error(tls->ssl, n);
        if (err == SSL_ERROR_WANT_READ || err == SSL_ERROR_WANT_WRITE) {
          const bool timed_out = co_await runtime::ReadyAwaitable{
              fd, static_cast<short>(err == SSL_ERROR_WANT_READ ? POLLIN : POLLOUT), deadline};
          if (timed_out) {
            ProxyError error;
            error.kind = ProxyError::Kind::Timeout;
            co_return Result::fail(error);
          }
          continue;
        }
        if (err == SSL_ERROR_ZERO_RETURN) {
          co_return Result::ok(false);
        }
        co_return Result::fail(RequestFailed("TLS read failed"));
      }
    }
    auto got = co_await runtime::read_once(fd, chunk, sizeof(chunk), deadline);
    if (!got.has_value()) {
      if (got.error().timed_out) {
        ProxyError error;
        error.kind = ProxyError::Kind::Timeout;
        co_return runtime::Expected<bool, ProxyError>::fail(error);
      }
      co_return runtime::Expected<bool, ProxyError>::fail(
          RequestFailed(std::strerror(got.error().err)));
    }
    if (got.value() == 0) {
      co_return runtime::Expected<bool, ProxyError>::ok(false);
    }
    buffer.append(chunk, static_cast<std::size_t>(got.value()));
    co_return runtime::Expected<bool, ProxyError>::ok(true);
  }

  /**
   * @brief Finds the header terminator without consuming buffered bytes.
   * @return A task yielding the header block length before CRLF CRLF, or an
   *         error for read failure, premature EOF, or an unterminated header
   *         buffer over the limit.
   */
  runtime::Task<runtime::Expected<std::size_t, ProxyError>> find_headers() {
    using Result = runtime::Expected<std::size_t, ProxyError>;
    for (;;) {
      const std::size_t pos = buffer.find("\r\n\r\n", start);
      if (pos != std::string::npos) {
        co_return Result::ok(pos - start);
      }
      if (available() > kMaxHeaderBytes) {
        co_return Result::fail(
            RequestFailed("upstream response headers too large"));
      }
      auto more = co_await fill();
      if (!more.has_value()) {
        co_return Result::fail(more.error());
      }
      if (!more.value()) {
        co_return Result::fail(RequestFailed(
            "connection closed before response headers completed"));
      }
    }
  }

  /**
   * @brief Consumes one CRLF-terminated line from the buffer and stream.
   * @return A task yielding the line without the delimiter, or an error if
   *         a complete line cannot be read.
   */
  runtime::Task<runtime::Expected<std::string, ProxyError>> read_line() {
    using Result = runtime::Expected<std::string, ProxyError>;
    for (;;) {
      const std::size_t pos = buffer.find("\r\n", start);
      if (pos != std::string::npos) {
        std::string line = buffer.substr(start, pos - start);
        consume(pos - start + 2);
        co_return Result::ok(line);
      }
      if (available() > kMaxHeaderBytes) {
        co_return Result::fail(
            RequestFailed("upstream response headers too large"));
      }
      auto more = co_await fill();
      if (!more.has_value()) {
        co_return Result::fail(more.error());
      }
      if (!more.value()) {
        co_return Result::fail(
            RequestFailed("connection closed before response body completed"));
      }
    }
  }
};

/**
 * @brief Resolves the upstream synchronously and attempts its TCP addresses.
 * @param parts Upstream host, port, and scheme for the default port.
 * @param deadline Absolute readiness deadline shared by the connect attempts.
 * @return A task yielding a connected descriptor owned by the caller
 *         or an upstream connection error or timeout.
 */
runtime::Task<runtime::Expected<int, ProxyError>> Connect(
    const UrlParts& parts, runtime::TimePoint deadline) {
  using Result = runtime::Expected<int, ProxyError>;
  addrinfo hints{};
  hints.ai_family = AF_UNSPEC;
  hints.ai_socktype = SOCK_STREAM;
  addrinfo* list = nullptr;
  const std::string port =
      parts.port_str.empty() ? DefaultPort(parts.scheme) : parts.port_str;
  if (::getaddrinfo(parts.host.c_str(), port.c_str(), &hints, &list) != 0) {
    co_return Result::fail(
        RequestFailed("cannot resolve upstream host: " + parts.host));
  }
  int last_error = ECONNREFUSED;
  for (const addrinfo* item = list; item != nullptr; item = item->ai_next) {
    const int fd = ::socket(item->ai_family, item->ai_socktype, item->ai_protocol);
    if (fd < 0) {
      last_error = errno;
      continue;
    }
    runtime::set_nonblocking(fd);
    if (::connect(fd, item->ai_addr, item->ai_addrlen) == 0) {
      ::freeaddrinfo(list);
      co_return Result::ok(fd);
    }
    if (errno != EINPROGRESS) {
      last_error = errno;
      ::close(fd);
      continue;
    }
    const bool timed_out = co_await runtime::ReadyAwaitable{fd, POLLOUT, deadline};
    if (timed_out) {
      ::close(fd);
      ::freeaddrinfo(list);
      ProxyError error;
      error.kind = ProxyError::Kind::Timeout;
      co_return Result::fail(error);
    }
    int sock_error = 0;
    socklen_t len = sizeof(sock_error);
    if (::getsockopt(fd, SOL_SOCKET, SO_ERROR, &sock_error, &len) == 0 &&
        sock_error == 0) {
      ::freeaddrinfo(list);
      co_return Result::ok(fd);
    }
    if (sock_error != 0) {
      last_error = sock_error;
    }
    ::close(fd);
  }
  ::freeaddrinfo(list);
  co_return Result::fail(
      RequestFailed(std::string("connect failed: ") + std::strerror(last_error)));
}

/**
 * @brief Closes a plain TCP descriptor; a TLS channel owns its descriptor.
 * @param fd Descriptor to close when it is not managed by a channel.
 * @param channel Owning TLS channel, or @c nullptr for manual cleanup.
 */
void CloseFetchFd(int fd, const std::shared_ptr<TlsChannel>& channel) {
  if (!channel) {
    ::close(fd);
  }
}

/**
 * @brief Issues one upstream GET without following redirects.
 * @param parts URL fields for the connection and request.
 * @param max_bytes Maximum body bytes allowed after removing transfer framing.
 * @param deadline Shared deadline for connection and readiness waits.
 * @param cached Validators for this exact URL, if available.
 * @return A task yielding status and Location metadata, plus the body for
 *         a 2xx response, or an upstream error.
 */
runtime::Task<runtime::Expected<FetchResult, ProxyError>> FetchOnce(
    const UrlParts& parts, std::size_t max_bytes, runtime::TimePoint deadline,
    const TtlCache::Entry* cached) {
  using Result = runtime::Expected<FetchResult, ProxyError>;
  auto connected = co_await Connect(parts, deadline);
  if (!connected.has_value()) {
    co_return Result::fail(connected.error());
  }
  const int fd = connected.value();
  std::shared_ptr<TlsChannel> channel;
  if (parts.scheme == "https") {
    auto opened = co_await OpenTlsChannel(fd, parts, deadline);
    if (!opened.has_value()) {
      CloseFetchFd(fd, channel);
      co_return Result::fail(opened.error());
    }
    channel = opened.value();
  }
  const std::string port =
      parts.port_str.empty() ? DefaultPort(parts.scheme) : parts.port_str;
  const std::string host_header = (port == DefaultPort(parts.scheme))
                                      ? parts.host
                                      : parts.host + ":" + port;
  std::string request = "GET " + parts.target + " HTTP/1.1\r\n";
  request += "Host: " + host_header + "\r\n";
  request += "Accept-Encoding: identity\r\n";
  if (cached && !cached->etag.empty()) {
    request += "If-None-Match: " + cached->etag + "\r\n";
  } else if (cached && !cached->last_modified.empty()) {
    request += "If-Modified-Since: " + cached->last_modified + "\r\n";
  }
  request += "Connection: close\r\n\r\n";
  if (channel != nullptr) {
    std::size_t sent_total = 0;
    while (sent_total < request.size()) {
      const int n = SSL_write(channel->ssl, request.data() + sent_total,
                             static_cast<int>(request.size() - sent_total));
      if (n > 0) {
        sent_total += static_cast<std::size_t>(n);
        continue;
      }
      const int err = SSL_get_error(channel->ssl, n);
      if (err == SSL_ERROR_WANT_READ || err == SSL_ERROR_WANT_WRITE) {
        const bool timed_out = co_await runtime::ReadyAwaitable{
            fd, static_cast<short>(err == SSL_ERROR_WANT_READ ? POLLIN : POLLOUT), deadline};
        if (timed_out) {
          ProxyError error;
          error.kind = ProxyError::Kind::Timeout;
          co_return Result::fail(error);
        }
        continue;
      }
      co_return Result::fail(RequestFailed("TLS write failed"));
    }
  } else {
    auto sent =
        co_await runtime::write_all(fd, request.data(), request.size(), deadline);
    if (!sent.has_value()) {
      CloseFetchFd(fd, channel);
      if (sent.error().timed_out) {
        ProxyError error;
        error.kind = ProxyError::Kind::Timeout;
        co_return Result::fail(error);
      }
      co_return Result::fail(RequestFailed(std::strerror(sent.error().err)));
    }
  }
  FetchReader reader{fd, deadline, "", 0, channel};
  auto header_end = co_await reader.find_headers();
  if (!header_end.has_value()) {
    CloseFetchFd(fd, channel);
    co_return Result::fail(header_end.error());
  }
  const std::size_t header_length = header_end.value();
  const std::string head = reader.buffer.substr(reader.start, header_length);
  reader.consume(header_length + 4);
  // Status line.
  const std::size_t line_end = head.find("\r\n");
  const std::string status_line = head.substr(0, line_end);
  const std::size_t sp1 = status_line.find(' ');
  const std::size_t sp2 =
      sp1 == std::string::npos ? std::string::npos : status_line.find(' ', sp1 + 1);
  if (sp1 == std::string::npos) {
    CloseFetchFd(fd, channel);
    co_return Result::fail(RequestFailed("malformed upstream status line"));
  }
  const std::string code_text = status_line.substr(
      sp1 + 1, sp2 == std::string::npos ? sp2 : sp2 - sp1 - 1);
  int status = 0;
  try {
    status = std::stoi(code_text);
  } catch (...) {
    CloseFetchFd(fd, channel);
    co_return Result::fail(RequestFailed("malformed upstream status line"));
  }
  FetchResult result;
  result.status = status;
  // Headers: Location, Content-Length, chunked detection.
  std::optional<std::uint64_t> content_length;
  bool chunked = false;
  std::size_t at = line_end + 2;
  while (at < head.size()) {
    const std::size_t next = head.find("\r\n", at);
    const std::string line = head.substr(
        at, next == std::string::npos ? next : next - at);
    const std::size_t colon = line.find(':');
    if (colon != std::string::npos) {
      const std::string name = ToLower(line.substr(0, colon));
      std::string value = line.substr(colon + 1);
      const std::size_t first = value.find_first_not_of(" \t");
      value = first == std::string::npos ? std::string() : value.substr(first);
      const std::size_t last = value.find_last_not_of(" \t");
      value = last == std::string::npos ? std::string() : value.substr(0, last + 1);
      if (name == "location") {
        result.location = value;
      } else if ((name == "etag" || name == "last-modified") &&
                 value.size() <= 4096 && !value.empty() &&
                 std::all_of(value.begin(), value.end(), [](unsigned char c) {
                   return c >= 0x20 && c < 0x7f;
                 })) {
        // Never replay controls or a wildcard condition from an upstream.
        if (name == "last-modified") {
          result.last_modified = value;
        } else if ((value.starts_with('"') || value.starts_with("W/\"")) &&
                   value.ends_with('"') && std::count(value.begin(), value.end(), '"') == 2) {
          result.etag = value;
        }
      } else if (name == "content-length") {
        // Use the first successfully parsed Content-Length.
        if (!content_length.has_value()) {
          const bool digits = !value.empty() &&
              value.find_first_not_of("0123456789") == std::string::npos;
          if (digits) {
            try {
              content_length = std::stoull(value);
            } catch (...) {
              CloseFetchFd(fd, channel);
              co_return Result::fail(
                  RequestFailed("invalid Content-Length header"));
            }
          }
        }
      } else if (name == "transfer-encoding" &&
                 ToLower(value).find("chunked") != std::string::npos) {
        chunked = true;
      }
    }
    if (next == std::string::npos) {
      break;
    }
    at = next + 2;
  }
  if (status < 200 || status >= 300) {
    CloseFetchFd(fd, channel);
    co_return Result::ok(result);
  }
  // Read the body, enforcing max_bytes incrementally.
  std::vector<std::uint8_t> body;
  auto feed = [&body, max_bytes](const char* data, std::size_t count) {
    if (body.size() + count > max_bytes) {
      return false;
    }
    body.insert(body.end(), data, data + count);
    return true;
  };
  if (chunked) {
    for (;;) {
      auto size_line = co_await reader.read_line();
      if (!size_line.has_value()) {
        CloseFetchFd(fd, channel);
        co_return Result::fail(size_line.error());
      }
      const std::string& raw = size_line.value();
      const std::size_t semi = raw.find(';');
      const std::string hex = raw.substr(0, semi);
      std::uint64_t chunk_size = 0;
      if (hex.empty() || hex.find_first_not_of("0123456789abcdefABCDEF") !=
                             std::string::npos) {
        CloseFetchFd(fd, channel);
        co_return Result::fail(RequestFailed("malformed chunked encoding"));
      }
      for (char c : hex) {
        chunk_size *= 16;
        const char lower = (c >= 'A' && c <= 'F') ? static_cast<char>(c + ('a' - 'A'))
                                                   : c;
        chunk_size += (lower <= '9')
                          ? static_cast<std::uint64_t>(lower - '0')
                          : static_cast<std::uint64_t>(lower - 'a' + 10);
      }
      if (chunk_size == 0) {
        // Consume trailers until an empty line.
        for (;;) {
          auto trailer = co_await reader.read_line();
          if (!trailer.has_value()) {
            CloseFetchFd(fd, channel);
            co_return Result::fail(trailer.error());
          }
          if (trailer.value().empty()) {
            break;
          }
        }
        break;
      }
      std::uint64_t remaining = chunk_size;
      while (remaining > 0) {
        if (reader.available() == 0) {
          auto more = co_await reader.fill();
          if (!more.has_value()) {
            CloseFetchFd(fd, channel);
            co_return Result::fail(more.error());
          }
          if (!more.value()) {
            CloseFetchFd(fd, channel);
            co_return Result::fail(RequestFailed(
                "connection closed before response body completed"));
          }
          continue;
        }
        const std::size_t take = static_cast<std::size_t>(
            std::min<std::uint64_t>(remaining, reader.available()));
        if (!feed(reader.data(), take)) {
          CloseFetchFd(fd, channel);
          ProxyError error;
          error.kind = ProxyError::Kind::Oversize;
          co_return Result::fail(error);
        }
        reader.consume(take);
        remaining -= take;
      }
      // Trailing CRLF after chunk data.
      // Consume the two bytes (they may span fills).
      while (reader.available() < 2) {
        auto more = co_await reader.fill();
        if (!more.has_value()) {
          CloseFetchFd(fd, channel);
          co_return Result::fail(more.error());
        }
        if (!more.value()) {
          CloseFetchFd(fd, channel);
          co_return Result::fail(RequestFailed(
              "connection closed before response body completed"));
        }
      }
      reader.consume(2);
    }
  } else if (content_length.has_value()) {
    std::uint64_t remaining = *content_length;
    while (remaining > 0) {
      if (reader.available() == 0) {
        auto more = co_await reader.fill();
        if (!more.has_value()) {
          CloseFetchFd(fd, channel);
          co_return Result::fail(more.error());
        }
        if (!more.value()) {
          CloseFetchFd(fd, channel);
          co_return Result::fail(RequestFailed(
              "connection closed before response body completed"));
        }
        continue;
      }
      const std::size_t take = static_cast<std::size_t>(
          std::min<std::uint64_t>(remaining, reader.available()));
      if (!feed(reader.data(), take)) {
        CloseFetchFd(fd, channel);
        ProxyError error;
        error.kind = ProxyError::Kind::Oversize;
        co_return Result::fail(error);
      }
      reader.consume(take);
      remaining -= take;
    }
  } else {
    for (;;) {
      if (reader.available() != 0) {
        const std::size_t take = reader.available();
        if (!feed(reader.data(), take)) {
          CloseFetchFd(fd, channel);
          ProxyError error;
          error.kind = ProxyError::Kind::Oversize;
          co_return Result::fail(error);
        }
        reader.consume(take);
      }
      auto more = co_await reader.fill();
      if (!more.has_value()) {
        CloseFetchFd(fd, channel);
        co_return Result::fail(more.error());
      }
      if (!more.value()) {
        break;
      }
    }
  }
  result.body = std::move(body);
  CloseFetchFd(fd, channel);
  co_return Result::ok(result);
}

runtime::Task<runtime::Expected<FetchResult, ProxyError>> FetchResource(
    const std::string& url, const std::vector<std::string>& redirect_hosts,
    std::size_t max_bytes, runtime::TimePoint deadline, const TtlCache::Entry* cached);

/** @brief Serves a fixed upstream, reusing a fresh body or falling back to stale data. */
class ProxyPlugin final : public PluginHandler {
 public:
  /**
   * @brief Stores the validated settings for a proxy route.
   * @param config Settings produced by the proxy factory.
   */
  explicit ProxyPlugin(ProxyConfig config) : config_(std::move(config)) {}

  std::string route() const override { return config_.route; }

  runtime::Task<HttpResponse> dispatch(const PluginRequest& request,
                                       TtlCache& cache) override {
    if (config_.auth.has_value() &&
        !auth::VerifyRequest(request.headers, *config_.auth)) {
      co_return auth::ChallengeResponse(*config_.auth,
                                        ToLower(request.method) == "head");
    }
    auto cached = cache.lookup(config_.route);
    const bool fresh = cached && runtime::Clock::now() < cached->expires_at;
    if (config_.cache_seconds && fresh) {
      co_return CachedResponse(config_, request, *cached);
    }
    auto deadline = runtime::Clock::now() +
                    std::chrono::seconds(config_.timeout_seconds);
    // A burst at expiry should issue only one upstream GET. Never block the
    // event loop or hold the cache mutex while a different request does I/O.
    if (config_.revalidate && refreshing_.test_and_set()) {
      while (refreshing_.test() && runtime::Clock::now() < deadline) {
        co_await runtime::sleep(std::chrono::milliseconds(10));
      }
      if (auto current = cache.lookup(config_.route)) {
        co_return CachedResponse(config_, request, *current);
      }
      co_return ErrorResponse("HTTP/1.1 502 Bad Gateway\r\n", "upstream refresh failed");
    }
    struct RefreshGuard {
      std::atomic_flag* flag;
      ~RefreshGuard() {
        if (flag) flag->clear();
      }
    } guard{config_.revalidate ? &refreshing_ : nullptr};
    auto fetched = co_await FetchResource(config_.url, config_.redirect_hosts,
                                         config_.max_bytes, deadline,
                                         config_.revalidate ? cached.get() : nullptr);
    if (fetched.has_value()) {
      auto& result = fetched.value();
      if (!config_.cache_seconds) {
        co_return ProxyResponse(config_, result.body);
      }
      auto entry = std::make_shared<TtlCache::Entry>();
      if (result.status == 304) {
        *entry = *cached;
        if (!result.etag.empty()) entry->etag = std::move(result.etag);
        if (!result.last_modified.empty()) entry->last_modified = std::move(result.last_modified);
      } else {
        entry->body = std::move(result.body);
        entry->source_url = std::move(result.source_url);
        entry->etag = std::move(result.etag);
        entry->last_modified = std::move(result.last_modified);
      }
      entry->expires_at = runtime::Clock::now() +
                          std::chrono::seconds(config_.cache_seconds);
      auto current = cache.replace(config_.route, cached, std::move(entry));
      if (current) co_return CachedResponse(config_, request, *current);
      co_return ErrorResponse("HTTP/1.1 502 Bad Gateway\r\n", "upstream resource removed");
    }
    const auto& error = fetched.error();
    if (config_.revalidate && error.kind == ProxyError::Kind::Status &&
        (error.status_code == 404 || error.status_code == 410)) {
      cache.replace(config_.route, cached, nullptr);
    } else if (auto stale = cache.lookup(config_.route)) {
      co_return ProxyResponse(config_, stale->body, stale.get());
    }
    if (fetched.error().kind == ProxyError::Kind::Timeout) {
      co_return ErrorResponse("HTTP/1.1 504 Gateway Timeout\r\n",
                              fetched.error().message());
    }
    co_return ErrorResponse("HTTP/1.1 502 Bad Gateway\r\n",
                            fetched.error().message());
  }

 private:
  /**
   * @brief Builds cache-related response headers for a configured proxy route.
   * @param config Validated route settings.
   * @param entry Cached representation validators, or @c nullptr when absent.
   * @return Header lines without a terminating blank line.
   */
  static std::string CacheHeaders(const ProxyConfig& config,
                                  const TtlCache::Entry* entry) {
    std::string headers;
    if (config.cache_control.has_value()) {
      headers += "Cache-Control: " + *config.cache_control + "\r\n";
    } else if (config.revalidate) {
      headers += "Cache-Control: no-cache\r\n";
    }
    if (config.vary.has_value()) {
      headers += "Vary: " + *config.vary + "\r\n";
    }
    if (config.validators && entry != nullptr) {
      if (!entry->etag.empty()) {
        headers += "ETag: " + entry->etag + "\r\n";
      }
      if (!entry->last_modified.empty()) {
        headers += "Last-Modified: " + entry->last_modified + "\r\n";
      }
    }
    return headers;
  }

  /**
   * @brief Checks client validators against one cached representation.
   * @param request Local request carrying conditional headers.
   * @param entry Cached body metadata.
   * @return Whether the client already holds this representation.
   */
  static bool ClientValidatorsMatch(const PluginRequest& request,
                                    const TtlCache::Entry& entry) {
    if (!entry.etag.empty()) {
      bool saw_if_none_match = false;
      for (const auto& [name, value] : request.headers) {
        if (!EqIgnoreCase(name, "if-none-match")) continue;
        saw_if_none_match = true;
        if (EtagListMatches(value, entry.etag)) {
          return true;
        }
      }
      if (saw_if_none_match) {
        return false;
      }
    }
    if (!entry.last_modified.empty()) {
      for (const auto& [name, value] : request.headers) {
        if (!EqIgnoreCase(name, "if-modified-since")) continue;
        if (TrimAscii(value) == TrimAscii(entry.last_modified)) {
          return true;
        }
      }
    }
    return false;
  }

  /**
   * @brief Builds a bodyless 304 for a fresh cached representation.
   * @param config Validated route settings.
   * @param entry Cached body metadata.
   * @return A final 304 response.
   */
  static HttpResponse NotModifiedResponse(const ProxyConfig& config,
                                          const TtlCache::Entry& entry) {
    HttpResponse response;
    response.status = "HTTP/1.1 304 Not Modified\r\n";
    response.headers = CacheHeaders(config, &entry) + "\r\n";
    return response;
  }

  /**
   * @brief Serves one fresh cache entry, or a 304 when the client matches.
   * @param config Validated route settings.
   * @param request Local request carrying conditional headers.
   * @param entry Fresh cached representation.
   * @return A 200 or 304 response.
   */
  static HttpResponse CachedResponse(const ProxyConfig& config,
                                     const PluginRequest& request,
                                     const TtlCache::Entry& entry) {
    if (config.validators && ClientValidatorsMatch(request, entry)) {
      return NotModifiedResponse(config, entry);
    }
    return ProxyResponse(config, entry.body, &entry);
  }

  /**
   * @param config Local response metadata and cache policy.
   * @param body Representation to copy into the response.
   * @param entry Optional upstream validators.
   * @return Local 200 response before range and HEAD processing.
   */
  static HttpResponse ProxyResponse(const ProxyConfig& config,
                                    const std::vector<std::uint8_t>& body,
                                    const TtlCache::Entry* entry = nullptr) {
    HttpResponse response;
    response.status = "HTTP/1.1 200 OK\r\n";
    std::string headers = "Content-Length: " + std::to_string(body.size()) +
                          "\r\nContent-Type: " + config.content_type + "\r\n";
    if (config.content_disposition.has_value()) {
      headers += "Content-Disposition: " + *config.content_disposition + "\r\n";
    }
    headers += CacheHeaders(config, entry);
    headers += "\r\n";
    response.headers = std::move(headers);
    response.body = body;
    return response;
  }

  /**
   * @param status HTTP status line including CRLF.
   * @param message Local diagnostic for the response body.
   * @return A buffered error with an explicit content length.
   */
  static HttpResponse ErrorResponse(const std::string& status,
                                    const std::string& message) {
    const std::string body = "<h1>" + message + "</h1>";
    HttpResponse response;
    response.status = status;
    response.headers = "Content-Length: " + std::to_string(body.size()) +
                       "\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n";
    response.body.assign(body.begin(), body.end());
    return response;
  }

  ProxyConfig config_; ///< Fixed URL and route-specific policy.
  std::atomic_flag refreshing_{}; ///< Serializes concurrent refresh attempts for this instance.
};

}  // namespace

std::string ProxyError::message() const {
  switch (kind) {
    case Kind::Timeout:
      return "upstream request timed out";
    case Kind::Oversize:
      return "upstream response exceeded max_bytes";
    case Kind::Request:
      return "upstream request failed: " + detail;
    case Kind::Status:
      return "upstream returned HTTP " + std::to_string(status_code) + " " +
             status_text;
  }
  return "upstream request failed";
}

namespace {
/**
 * @brief Fetch a resource, sending validators only to their original URL.
 * @param url Initial absolute URL.
 * @param redirect_hosts Allowed destination hosts for redirects.
 * @param max_bytes Maximum accepted body size.
 * @param deadline Absolute timeout shared by all hops.
 * @param cached Optional representation eligible for revalidation.
 * @return Final response including a conditional 304, or an upstream error.
 */
runtime::Task<runtime::Expected<FetchResult, ProxyError>> FetchResource(
    const std::string& url, const std::vector<std::string>& redirect_hosts,
    std::size_t max_bytes, runtime::TimePoint deadline, const TtlCache::Entry* cached) {
  using Result = runtime::Expected<FetchResult, ProxyError>;
  auto parts = ParseUrl(url);
  if (!parts.has_value()) {
    co_return Result::fail(RequestFailed("invalid upstream URL"));
  }
  UrlParts current = *parts;
  std::string current_url = url;
  int previous = 0;
  for (;;) {
    // A redirect can point to a different release or host on every request.
    const bool conditional = cached && current_url == cached->source_url &&
                             (!cached->etag.empty() || !cached->last_modified.empty());
    auto outcome = co_await FetchOnce(current, max_bytes, deadline,
                                     conditional ? cached : nullptr);
    if (!outcome.has_value()) {
      co_return Result::fail(outcome.error());
    }
    FetchResult& result = outcome.value();
    if ((result.status >= 200 && result.status < 300) ||
        (result.status == 304 && conditional)) {
      result.source_url = std::move(current_url);
      co_return Result::ok(std::move(result));
    }
    if (result.status >= 300 && result.status < 400 && result.status != 304 &&
        !result.location.empty() && previous < 10) {
      // Resolve the next URL (absolute, or absolute-path).
      std::string next_url = result.location;
      std::optional<UrlParts> next_parts;
      if (next_url.find("://") != std::string::npos) {
        next_parts = ParseUrl(next_url);
      } else {
        std::string joined;
        if (!next_url.empty() && next_url.front() == '/') {
          joined = next_url;
        } else {
          joined = "/" + next_url;
        }
        const std::string port =
            current.port_str.empty() ? ""
                                     : ":" + current.port_str;
        next_url = current.scheme + "://" + current.host + port + joined;
        next_parts = ParseUrl(next_url);
      }
      if (!next_parts.has_value()) {
        co_return Result::fail(StatusFailed(result.status));
      }
      bool allowed = false;
      for (const auto& host : redirect_hosts) {
        if (EqIgnoreCase(host, next_parts->host)) {
          allowed = true;
          break;
        }
      }
      if (!allowed) {
        co_return Result::fail(StatusFailed(result.status));
      }
      current = *next_parts;
      current_url = std::move(next_url);
      ++previous;
      continue;
    }
    co_return Result::fail(StatusFailed(result.status));
  }
}
}  // namespace

runtime::Task<runtime::Expected<std::vector<std::uint8_t>, ProxyError>> fetch(
    const std::string& url, const std::vector<std::string>& redirect_hosts,
    std::size_t max_bytes, runtime::TimePoint deadline) {
  using Result = runtime::Expected<std::vector<std::uint8_t>, ProxyError>;
  auto result = co_await FetchResource(url, redirect_hosts, max_bytes, deadline, nullptr);
  if (!result.has_value()) co_return Result::fail(result.error());
  co_return Result::ok(std::move(result.value().body));
}

std::shared_ptr<PluginHandler> ProxyFactory::build(
    const std::string& /*instance*/,
    const std::map<std::string, std::string>& fields) {
  static const std::set<std::string> kAllowed = {
      "route",          "url",                "content_type",
      "content_disposition", "redirect_hosts", "cache_seconds",
      "timeout_seconds", "max_bytes",         "auth_sha256",
      "auth_realm", "revalidate", "cache_control", "vary", "validators"};
  for (const auto& [field, value] : fields) {
    (void)value;
    if (!kAllowed.contains(field)) {
      throw ConfigError("unknown proxy field: " + field);
    }
  }
  const auto required = [&fields](const std::string& name) -> std::string {
    const auto it = fields.find(name);
    if (it == fields.end() || it->second.empty()) {
      throw ConfigError("missing proxy field: " + name);
    }
    return it->second;
  };
  ProxyConfig config;
  config.route = required("route");
  validate_route_path(config.route);
  config.url = required("url");
  const std::size_t scheme_end = config.url.find("://");
  if (scheme_end == std::string::npos) {
    throw ConfigError("proxy url must be a valid URL");
  }
  const std::string scheme = ToLower(config.url.substr(0, scheme_end));
  if (scheme != "http" && scheme != "https") {
    throw ConfigError("proxy url must use http or https");
  }
  {
    const std::string rest = config.url.substr(scheme_end + 3);
    const std::string authority =
        rest.substr(0, rest.find_first_of("/?#"));
    if (authority.empty() || authority.find('@') != std::string::npos) {
      throw ConfigError("proxy url must contain a host and no userinfo");
    }
  }
  auto parts = ParseUrl(config.url);
  if (!parts.has_value()) {
    throw ConfigError("proxy url must be a valid URL");
  }
  config.content_type = required("content_type");
  validate_header_value(config.content_type);
  if (const auto it = fields.find("content_disposition");
      it != fields.end() && !it->second.empty()) {
    validate_header_value(it->second);
    config.content_disposition = it->second;
  }
  config.redirect_hosts = ParseRedirectHosts(fields, parts->host);
  config.cache_seconds = ParseInteger(fields, "cache_seconds", true);
  if (auto it = fields.find("revalidate"); it != fields.end()) {
    if (it->second != "true" && it->second != "false") {
      throw ConfigError("revalidate must be true or false");
    }
    config.revalidate = it->second == "true";
    if (config.revalidate && !config.cache_seconds) {
      throw ConfigError("revalidate requires a positive cache_seconds");
    }
  }
  if (const auto it = fields.find("cache_control"); it != fields.end()) {
    if (it->second.empty()) {
      throw ConfigError("proxy cache_control must not be empty");
    }
    validate_header_value(it->second);
    config.cache_control = it->second;
  }
  if (const auto it = fields.find("vary"); it != fields.end()) {
    if (it->second.empty()) {
      throw ConfigError("proxy vary must not be empty");
    }
    validate_header_value(it->second);
    config.vary = it->second;
  }
  if (const auto it = fields.find("validators"); it != fields.end()) {
    if (it->second != "true" && it->second != "false") {
      throw ConfigError("validators must be true or false");
    }
    config.validators = it->second == "true";
    if (config.validators && !config.cache_seconds) {
      throw ConfigError("validators requires a positive cache_seconds");
    }
  }
  config.timeout_seconds = ParseInteger(fields, "timeout_seconds", false);
  const std::uint64_t max_bytes = ParseInteger(fields, "max_bytes", false);
  if (max_bytes >
      static_cast<std::uint64_t>(std::numeric_limits<std::size_t>::max())) {
    throw ConfigError("max_bytes is too large");
  }
  config.max_bytes = static_cast<std::size_t>(max_bytes);
  config.auth = auth::ParseBasicAuthFields(fields, "proxy");
  return std::make_shared<ProxyPlugin>(std::move(config));
}

}  // namespace ronfire::proxy
