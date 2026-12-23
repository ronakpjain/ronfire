/** @file static_files.cpp @brief Static path candidates and response caching. */

#if defined(__APPLE__) && !defined(_DARWIN_C_SOURCE)
// macOS exposes O_NOFOLLOW only at the full Darwin feature level.
#define _DARWIN_C_SOURCE
#endif

#include "static_files.h"

#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <cerrno>
#include <climits>
#include <cstdlib>
#include <ctime>
#include <functional>
#include <iomanip>
#include <locale>
#include <mutex>
#include <sstream>
#include <unordered_map>
#include <utility>

#include "http_internal.h"
#include "transport.h"

namespace ronfire {
namespace {

/**
 * @param path Existing path to resolve with @c realpath.
 * @return The absolute path after resolving symlinks, or @c nullopt on failure.
 */
std::optional<std::string> Canonicalize(const std::string& path) {
  char buffer[PATH_MAX];
  if (::realpath(path.c_str(), buffer) == nullptr) {
    return std::nullopt;
  }
  return std::string(buffer);
}

/**
 * @param value Path to check.
 * @param prefix Candidate textual prefix.
 * @return Whether the path begins with the given bytes.
 */
bool StartsWith(const std::string& value, const std::string& prefix) {
  return value.size() >= prefix.size() &&
         value.compare(0, prefix.size(), prefix) == 0;
}

/**
 * @param candidate Canonical path to check.
 * @param root Canonical document root.
 * @return Whether the path is the root or is beneath it on a path boundary.
 */
bool IsInsideRoot(const std::string& candidate, const std::string& root) {
  if (candidate == root) {
    return true;
  }
  if (!StartsWith(candidate, root)) {
    return false;
  }
  return root.back() == '/' || candidate[root.size()] == '/';
}

/**
 * @param root Canonical document root.
 * @param suffix Relative path to append.
 * @return Full path with a single separator at the join.
 */
std::string Join(const std::string& root, const std::string& suffix) {
  if (root == "/") {
    return "/" + suffix;
  }
  return root + "/" + suffix;
}

/**
 * @param path Filesystem path to inspect.
 * @return Whether @c stat reports a regular file.
 */
bool IsRegularFile(const std::string& path) {
  struct stat info {};
  return ::stat(path.c_str(), &info) == 0 && S_ISREG(info.st_mode);
}

/** @brief Full file response with metadata for reuse checks. */
struct CachedResponse {
  /// Complete keep-alive response.
  std::shared_ptr<const std::string> wire;
  /// Response headers before connection framing.
  std::string headers;
  /// Cache policy used at creation.
  CachePolicy policy;
  /// Whether the response includes an entity tag.
  bool etag = false;
  /// Whether the response includes a modification date.
  bool last_modified = false;
  timespec mtime{};       ///< Modification timestamp observed at lookup.
  off_t size = 0;         ///< File size observed at lookup in bytes.
};

/**
 * @param info File metadata returned by @c stat.
 * @return Modification time including its subsecond component.
 */
timespec MtimeOf(const struct stat& info) {
#if defined(__APPLE__) && defined(_DARWIN_C_SOURCE)
  return info.st_mtimespec;
#elif defined(__APPLE__)
  return timespec{info.st_mtime, info.st_mtimensec};
#else
  return info.st_mtim;
#endif
}

/**
 * @param key Cache key.
 * @param shards Number of shards.
 * @return Shard index for this key.
 */
std::size_t ShardIndex(const std::string& key, std::size_t shards) {
  return std::hash<std::string>{}(key) % shards;
}

/** @brief One independent shard of the process-wide response cache. */
struct CacheShard {
  mutable std::shared_mutex mutex; ///< Guards entries.
  std::unordered_map<std::string, CachedResponse> entries; ///< Cached by path.
};

/// Number of response cache shards; enough to keep worker contention low.
constexpr std::size_t kCacheShards = 16;

/** @return All response cache shards. */
std::array<CacheShard, kCacheShards>& ResponseShards() {
  static std::array<CacheShard, kCacheShards> shards;
  return shards;
}

/** @param path Canonical file path. @return Shard owning this path. */
CacheShard& ResponseShard(const std::string& path) {
  return ResponseShards()[ShardIndex(path, kCacheShards)];
}

/**
 * @tparam Entry Cached response or local cache entry with validation metadata.
 * @param rule Active caching and validator settings.
 * @param entry Cached response and the metadata used to populate it.
 * @param info Current file metadata.
 * @return Whether both size and modification timestamp match.
 */
template <typename Entry>
bool CacheValid(const Entry& entry, const struct stat& info,
                const StaticCacheRule& rule) {
  const timespec mtime = MtimeOf(info);
  return entry.size == info.st_size && entry.mtime.tv_sec == mtime.tv_sec &&
         entry.mtime.tv_nsec == mtime.tv_nsec && entry.policy == rule.policy &&
         entry.etag == rule.etag && entry.last_modified == rule.last_modified &&
         (!rule.memory_max_bytes ||
          static_cast<std::size_t>(info.st_size) <= *rule.memory_max_bytes);
}

/** @return Generation bumped whenever the shared static caches are cleared. */
std::atomic<std::uint64_t>& CacheGeneration() {
  static std::atomic<std::uint64_t> generation{0};
  return generation;
}

/** @brief One pinned response cached on the serving thread. */
struct LocalCacheEntry {
  std::string full_path; ///< Canonical file path used for revalidation.
  std::shared_ptr<const std::string> wire; ///< Pinned HTTP/1.x keep-alive reply.
  timespec mtime{};      ///< Modification timestamp observed at insertion.
  off_t size = 0;        ///< File size observed at insertion.
  CachePolicy policy;    ///< Cache-Control policy at insertion.
  bool etag = false;     ///< Whether ETag was enabled at insertion.
  bool last_modified = false; ///< Whether Last-Modified was enabled.
};

/** @brief Lock-free per-thread cache of hot static responses. */
struct LocalCache {
  std::uint64_t generation = 0; ///< Generation this cache was built for.
  const DocumentRoot* root = nullptr; ///< Document root this cache belongs to.
  std::unordered_map<std::string, LocalCacheEntry> entries; ///< By request path.
};

/// Maximum hot responses kept per serving thread.
constexpr std::size_t kLocalMaxEntries = 256;

/** @return Cache belonging to the calling serving thread. */
LocalCache& LocalResponseCache() {
  thread_local LocalCache cache;
  return cache;
}

/**
 * @param text Header fragment to trim.
 * @return The text without leading or trailing ASCII whitespace.
 */
std::string TrimHttpWhitespace(std::string text) {
  const std::size_t start = text.find_first_not_of(" \t");
  if (start == std::string::npos) {
    return {};
  }
  const std::size_t end = text.find_last_not_of(" \t");
  return text.substr(start, end - start + 1);
}

/**
 * @param a First header name.
 * @param b Second header name.
 * @return Whether both names match with ASCII case folded.
 */
bool HeaderNameEquals(const std::string& a, const std::string& b) {
  if (a.size() != b.size()) return false;
  for (std::size_t i = 0; i < a.size(); ++i) {
    char x = a[i];
    char y = b[i];
    if (x >= 'A' && x <= 'Z') x = static_cast<char>(x + ('a' - 'A'));
    if (y >= 'A' && y <= 'Z') y = static_cast<char>(y + ('a' - 'A'));
    if (x != y) return false;
  }
  return true;
}

/**
 * @param info Current file metadata.
 * @return A strong quoted entity tag derived from size and modification time.
 */
std::string MakeEtag(const struct stat& info) {
  const timespec mtime = MtimeOf(info);
  return "\"" + std::to_string(static_cast<long long>(info.st_size)) + "-" +
         std::to_string(static_cast<long long>(mtime.tv_sec)) + "-" +
         std::to_string(static_cast<long long>(mtime.tv_nsec)) + "\"";
}

/**
 * @param seconds Unix timestamp to format.
 * @return An IMF-fixdate value, or an empty string on failure.
 */
std::string FormatHttpDate(std::time_t seconds) {
  std::tm tm{};
  if (::gmtime_r(&seconds, &tm) == nullptr) {
    return {};
  }
  char buffer[64];
  if (std::strftime(buffer, sizeof(buffer), "%a, %d %b %Y %H:%M:%S GMT",
                    &tm) == 0) {
    return {};
  }
  return buffer;
}

/**
 * @param year Civil year.
 * @param month Civil month in the range 1-12.
 * @param day Civil day in the range 1-31.
 * @return Days since 1970-01-01 in the proleptic Gregorian calendar.
 */
std::int64_t DaysFromCivil(std::int64_t year, unsigned month, unsigned day) {
  year -= month <= 2;
  const std::int64_t era = (year >= 0 ? year : year - 399) / 400;
  const unsigned yoe = static_cast<unsigned>(year - era * 400);
  const unsigned adjusted = month > 2 ? month - 3 : month + 9;
  const unsigned doy = (153 * adjusted + 2) / 5 + day - 1;
  const unsigned doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
  return era * 146097 + static_cast<std::int64_t>(doe) - 719468;
}

/**
 * @param value IMF-fixdate value to parse.
 * @return The represented Unix timestamp, or @c nullopt for another format.
 */
std::optional<std::time_t> ParseHttpDate(const std::string& value) {
  std::tm tm{};
  std::istringstream input(value);
  input.imbue(std::locale::classic());
  input >> std::get_time(&tm, "%a, %d %b %Y %H:%M:%S GMT");
  if (input.fail() || tm.tm_mon < 0 || tm.tm_mon > 11 || tm.tm_mday < 1 ||
      tm.tm_mday > 31 || tm.tm_hour < 0 || tm.tm_hour > 23 ||
      tm.tm_min < 0 || tm.tm_min > 59 || tm.tm_sec < 0 || tm.tm_sec > 60) {
    return std::nullopt;
  }
  const std::int64_t seconds =
      DaysFromCivil(static_cast<std::int64_t>(tm.tm_year) + 1900,
                    static_cast<unsigned>(tm.tm_mon + 1),
                    static_cast<unsigned>(tm.tm_mday)) *
          86400 +
      static_cast<std::int64_t>(tm.tm_hour) * 3600 +
      static_cast<std::int64_t>(tm.tm_min) * 60 +
      static_cast<std::int64_t>(tm.tm_sec > 59 ? 59 : tm.tm_sec);
  return static_cast<std::time_t>(seconds);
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
    std::string token = TrimHttpWhitespace(value.substr(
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

/**
 * @param request Parsed client request.
 * @param info Current file metadata.
 * @param etag Current entity tag, or empty when disabled.
 * @param last_modified Current Last-Modified value, or empty when disabled.
 * @return Whether a configured validator makes the request conditional-hit.
 */
bool IsNotModified(const HttpRequest& request, const struct stat& info,
                   const std::string& etag,
                   const std::string& last_modified) {
  if (!etag.empty()) {
    bool saw_if_none_match = false;
    for (const auto& [name, value] : request.headers) {
      if (!HeaderNameEquals(name, "If-None-Match")) continue;
      saw_if_none_match = true;
      if (EtagListMatches(value, etag)) {
        return true;
      }
    }
    // RFC 9110: If-Modified-Since is ignored when If-None-Match is present.
    if (saw_if_none_match) {
      return false;
    }
  }
  if (!last_modified.empty()) {
    for (const auto& [name, value] : request.headers) {
      if (!HeaderNameEquals(name, "If-Modified-Since")) continue;
      const auto since = ParseHttpDate(TrimHttpWhitespace(value));
      if (since.has_value() && MtimeOf(info).tv_sec <= *since) {
        return true;
      }
    }
  }
  return false;
}

/**
 * @brief Builds a 304 carrying the validators and cache directives.
 * @param rule Policy selected for the request path.
 * @param info Current file metadata.
 * @return A bodyless Not Modified response.
 */
HttpResponse NotModifiedResponse(const StaticCacheRule& rule,
                                 const struct stat& info) {
  HttpResponse response;
  response.status = "HTTP/1.1 304 Not Modified\r\n";
  const std::string cache_control = rule.policy.CacheControlValue();
  if (!cache_control.empty()) {
    response.headers += "Cache-Control: " + cache_control + "\r\n";
  }
  if (rule.etag) {
    response.headers += "ETag: " + MakeEtag(info) + "\r\n";
  }
  if (rule.last_modified) {
    const std::string date = FormatHttpDate(MtimeOf(info).tv_sec);
    if (!date.empty()) {
      response.headers += "Last-Modified: " + date + "\r\n";
    }
  }
  response.headers += "\r\n";
  return response;
}

/** @return The website's response for a missing or unreadable resource. */
HttpResponse NotFoundResponse() {
  HttpResponse response;
  response.status = "HTTP/1.1 404 Not Found\r\n";
  const std::string body = "<h1>404 Not Found</h1>";
  response.headers = "Content-Length: " + std::to_string(body.size()) +
                     "\r\nContent-Type: text/html\r\n\r\n";
  response.body.assign(body.begin(), body.end());
  return response;
}

}  // namespace

std::optional<std::string> parse_request_path(const std::string& request,
                                              const AsyncLogger* logger) {
  auto parsed = parse_http_request(request);
  if (!parsed.has_value()) {
    return std::nullopt;
  }
  if (parsed.value().method != "GET" && parsed.value().method != "HEAD") {
    if (logger != nullptr) {
      logger->log("Unsupported HTTP Method: " + parsed.value().method);
    }
    return std::nullopt;
  }
  return parsed.value().path;
}

std::optional<std::string> parse_request(const std::string& request,
                                         const AsyncLogger* logger) {
  auto path = parse_request_path(request, logger);
  if (!path.has_value()) {
    return std::nullopt;
  }
  auto root = DocumentRoot::make(".", std::nullopt);
  if (!root.has_value()) {
    return std::nullopt;
  }
  return root.value().resolve(*path);
}

runtime::Expected<DocumentRoot, std::string> DocumentRoot::make(
    const std::string& root, const std::vector<std::string>& denied,
    StaticCacheConfig cache) {
  using Result = runtime::Expected<DocumentRoot, std::string>;
  auto canonical = Canonicalize(root);
  struct stat info {};
  if (!canonical.has_value() ||
      ::stat(canonical->c_str(), &info) != 0 || !S_ISDIR(info.st_mode)) {
    return Result::fail("document root is not a directory");
  }
  DocumentRoot result;
  result.canonical_root_ = *canonical;
  result.cache_config_ = std::move(cache);
  for (const auto& path : denied) {
    if (auto canonical_denied = Canonicalize(path)) {
      result.denied_.push_back(std::move(*canonical_denied));
    }
  }
  return Result::ok(std::move(result));
}

runtime::Expected<DocumentRoot, std::string> DocumentRoot::make(
    const std::string& root, const std::optional<std::string>& denied,
    StaticCacheConfig cache) {
  std::vector<std::string> paths;
  if (denied.has_value()) {
    paths.push_back(*denied);
  }
  return make(root, paths, std::move(cache));
}

DocumentRoot::DocumentRoot(DocumentRoot&& other) {
  canonical_root_ = std::move(other.canonical_root_);
  denied_ = std::move(other.denied_);
  cache_config_ = std::move(other.cache_config_);
  for (std::size_t i = 0; i < kPathShards; ++i) {
    std::unique_lock<std::shared_mutex> guard(other.cache_shards_[i].mutex);
    cache_shards_[i].entries = std::move(other.cache_shards_[i].entries);
  }
}

DocumentRoot& DocumentRoot::operator=(DocumentRoot&& other) {
  if (this != &other) {
    canonical_root_ = std::move(other.canonical_root_);
    denied_ = std::move(other.denied_);
    cache_config_ = std::move(other.cache_config_);
    for (std::size_t i = 0; i < kPathShards; ++i) {
      std::unique_lock<std::shared_mutex> dst(cache_shards_[i].mutex);
      std::unique_lock<std::shared_mutex> src(other.cache_shards_[i].mutex);
      cache_shards_[i].entries = std::move(other.cache_shards_[i].entries);
    }
  }
  return *this;
}

/** @param path Request path. @return Shard owning the cached resolution. */
DocumentRoot::PathShard& DocumentRoot::path_shard(
    const std::string& path) const {
  return cache_shards_[ShardIndex(path, kPathShards)];
}

std::optional<std::string> DocumentRoot::resolve(const std::string& path) const {
  auto& shard = path_shard(path);
  {
    std::shared_lock<std::shared_mutex> guard(shard.mutex);
    const auto cached = shard.entries.find(path);
    if (cached != shard.entries.end()) {
      return cached->second;
    }
  }
  const std::optional<std::string> resolved = ResolveOnce(path);
  if (resolved.has_value()) {
    std::unique_lock<std::shared_mutex> guard(shard.mutex);
    shard.entries.emplace(path, *resolved);
  }
  return resolved;
}

std::optional<std::string> DocumentRoot::ResolveOnce(const std::string& path) const {
  std::size_t first = 0;
  while (first < path.size() && path[first] == '/') {
    ++first;
  }
  const std::string relative = path.substr(first);
  if (!relative.empty()) {
    if (relative.find("//") != std::string::npos) {
      return std::nullopt;
    }
    std::size_t at = 0;
    while (at <= relative.size()) {
      const std::size_t slash = relative.find('/', at);
      const std::string part = relative.substr(
          at, slash == std::string::npos ? slash : slash - at);
      if (!part.empty() && part.front() == '.') {
        return std::nullopt;
      }
      if (slash == std::string::npos) {
        break;
      }
      at = slash + 1;
    }
  }
  std::vector<std::string> candidates;
  const bool trailing_slash = !relative.empty() && relative.back() == '/';
  if (relative.empty()) {
    candidates.push_back(Join(canonical_root_, "index.html"));
  } else if (trailing_slash) {
    candidates.push_back(Join(canonical_root_, relative + "index.html"));
  } else {
    const std::size_t slash = relative.rfind('/');
    const std::string last = relative.substr(
        slash == std::string::npos ? 0 : slash + 1);
    const std::size_t dot = last.rfind('.');
    const bool has_extension = dot != std::string::npos && dot != 0;
    if (!has_extension) {
      candidates.push_back(Join(canonical_root_, relative + ".html"));
      candidates.push_back(Join(canonical_root_, relative + "/index.html"));
    } else {
      candidates.push_back(Join(canonical_root_, relative));
    }
  }
  for (const auto& candidate : candidates) {
    auto canonical = Canonicalize(candidate);
    if (!canonical.has_value()) {
      continue;
    }
    const std::size_t slash = canonical->rfind('/');
    const std::string name =
        slash == std::string::npos ? *canonical : canonical->substr(slash + 1);
    const bool denied =
        std::find(denied_.begin(), denied_.end(), *canonical) != denied_.end();
    if (!IsInsideRoot(*canonical, canonical_root_) || denied ||
        name == "app.log" || !IsRegularFile(*canonical)) {
      continue;
    }
    return canonical;
  }
  return std::nullopt;
}

namespace {

/**
 * @brief Builds the header block for a successful static file response.
 * @param full_path Canonical regular file path.
 * @param info File metadata observed for the response.
 * @param rule Policy selected for the request path.
 * @param content_length Representation length advertised to the client.
 * @return CRLF-delimited headers ending in a blank line.
 */
std::string BuildFileHeaders(const std::string& full_path,
                             const struct stat& info,
                             const StaticCacheRule& rule,
                             std::size_t content_length) {
  std::string headers = "Content-Length: " + std::to_string(content_length) +
                        "\r\nContent-Type: " + guess_mime_type(full_path) +
                        "\r\nAccept-Ranges: bytes\r\n";
  const std::string cache_control = rule.policy.CacheControlValue();
  if (!cache_control.empty()) {
    headers += "Cache-Control: " + cache_control + "\r\n";
  }
  if (rule.etag) {
    headers += "ETag: " + MakeEtag(info) + "\r\n";
  }
  if (rule.last_modified) {
    const std::string date = FormatHttpDate(MtimeOf(info).tv_sec);
    if (!date.empty()) {
      headers += "Last-Modified: " + date + "\r\n";
    }
  }
  headers += "\r\n";
  return headers;
}

/**
 * @param observed Metadata returned by @c stat before opening.
 * @param opened Metadata returned by @c fstat for the opened descriptor.
 * @return Whether both describe the same regular file version.
 */
bool SameFileMetadata(const struct stat& observed, const struct stat& opened) {
  const timespec observed_mtime = MtimeOf(observed);
  const timespec opened_mtime = MtimeOf(opened);
  return S_ISREG(opened.st_mode) && observed.st_dev == opened.st_dev &&
         observed.st_ino == opened.st_ino &&
         observed.st_size == opened.st_size &&
         observed_mtime.tv_sec == opened_mtime.tv_sec &&
         observed_mtime.tv_nsec == opened_mtime.tv_nsec;
}

/**
 * @brief Opens a regular file without following links and verifies its metadata.
 * @param full_path Canonical regular file path.
 * @param observed Metadata returned by @c stat for the path.
 * @return An open descriptor, or -1 when the file is unavailable or changed.
 */
int OpenVerifiedRegularFile(const std::string& full_path,
                            const struct stat& observed) {
  const int fd =
      ::open(full_path.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
  if (fd < 0) {
    return -1;
  }
  struct stat opened {};
  if (::fstat(fd, &opened) != 0 || !SameFileMetadata(observed, opened)) {
    ::close(fd);
    return -1;
  }
  return fd;
}

/** @brief Owns a file descriptor for the duration of a response build. */
class ScopedFd {
 public:
  /// @param fd Descriptor to adopt, or -1.
  explicit ScopedFd(int fd = -1) : fd_(fd) {}
  /// Close the owned descriptor.
  ~ScopedFd() { close(); }
  ScopedFd(const ScopedFd&) = delete;
  ScopedFd& operator=(const ScopedFd&) = delete;

  /** @return The owned descriptor, or -1 when closed. */
  int get() const { return fd_; }

  /** @param fd Replacement descriptor to adopt after closing the old one. */
  void reset(int fd) {
    close();
    fd_ = fd;
  }

  /** Closes the descriptor if still open. */
  void close() {
    if (fd_ >= 0) {
      ::close(fd_);
      fd_ = -1;
    }
  }

 private:
  /// Owned descriptor or -1.
  int fd_;
};

/**
 * @brief Reads exactly one byte range using positional reads.
 * @param fd Open file descriptor.
 * @param offset Inclusive first offset.
 * @param length Number of bytes to read.
 * @param[out] ok Whether the complete range was read.
 * @return The bytes read; partial on failure.
 */
std::vector<std::uint8_t> ReadFileRange(int fd, std::uint64_t offset,
                                        std::size_t length, bool& ok) {
  std::vector<std::uint8_t> body(length);
  std::size_t done = 0;
  ok = true;
  while (done < length) {
    const std::size_t chunk =
        std::min<std::size_t>(length - done, 1u << 20);
    const ssize_t n =
        ::pread(fd, body.data() + done, chunk,
                static_cast<off_t>(offset + static_cast<std::uint64_t>(done)));
    if (n > 0) {
      done += static_cast<std::size_t>(n);
    } else if (n == 0) {
      ok = false;
      break;
    } else if (errno == EINTR) {
      continue;
    } else {
      ok = false;
      break;
    }
  }
  if (!ok) {
    body.resize(done);
  }
  return body;
}

/**
 * @brief Builds a HEAD or byte-range response without reading the whole file.
 * @param full_path Canonical regular file path.
 * @param info Metadata observed immediately before the response.
 * @param rule Policy selected for the request path.
 * @param request Request with HEAD or range semantics requiring finalization.
 * @return A response matching @c finalize_response of a fully read file.
 */
HttpResponse BuildHeadOrRangeResponse(const std::string& full_path,
                                      const struct stat& info,
                                      const StaticCacheRule& rule,
                                      const HttpRequest& request) {
  std::optional<CachedResponse> cached;
  if (rule.memory) {
    auto& shard = ResponseShard(full_path);
    std::shared_lock<std::shared_mutex> guard(shard.mutex);
    const auto it = shard.entries.find(full_path);
    if (it != shard.entries.end() && CacheValid(it->second, info, rule)) {
      cached = it->second;
    }
  }
  ScopedFd fd;
  if (!cached.has_value()) {
    const int opened = OpenVerifiedRegularFile(full_path, info);
    if (opened < 0) {
      return finalize_response(NotFoundResponse(), request);
    }
    fd.reset(opened);
  }
  const std::size_t original_length = static_cast<std::size_t>(info.st_size);
  std::string headers =
      cached.has_value()
          ? cached->headers
          : BuildFileHeaders(full_path, info, rule, original_length);
  headers = http_internal::SetHeader(headers, "Accept-Ranges", "bytes");
  if (request.range.kind == RequestRange::Kind::Invalid) {
    return http_internal::RangeError(headers, original_length,
                                     request.is_head());
  }
  if (request.range.kind == RequestRange::Kind::Single &&
      request.range.spec.has_value()) {
    const auto resolved =
        http_internal::ResolveRange(*request.range.spec, original_length);
    if (!resolved.has_value()) {
      return http_internal::RangeError(headers, original_length,
                                       request.is_head());
    }
    const auto [start, end] = *resolved;
    const std::size_t length = end - start + 1;
    HttpResponse response;
    response.status = "HTTP/1.1 206 Partial Content\r\n";
    response.headers = http_internal::SetHeader(
        headers, "Content-Range",
        "bytes " + std::to_string(start) + "-" + std::to_string(end) + "/" +
            std::to_string(original_length));
    response.headers = http_internal::SetHeader(
        response.headers, "Content-Length", std::to_string(length));
    if (!request.is_head()) {
      if (cached.has_value()) {
        const std::size_t body_offset =
            cached->wire->size() - static_cast<std::size_t>(cached->size);
        response.body.assign(
            cached->wire->begin() + static_cast<std::ptrdiff_t>(body_offset +
                                                                start),
            cached->wire->begin() +
                static_cast<std::ptrdiff_t>(body_offset + end + 1));
      } else {
        bool ok = false;
        response.body = ReadFileRange(fd.get(), start, length, ok);
        if (!ok) {
          // The file changed after metadata validation; never fall back to
          // reading it in full or emitting a truncated range body.
          return finalize_response(NotFoundResponse(), request);
        }
      }
    }
    return response;
  }
  HttpResponse response;
  response.status = "HTTP/1.1 200 OK\r\n";
  response.headers = http_internal::SetHeader(
      headers, "Content-Length", std::to_string(original_length));
  return response;
}

/**
 * @brief Reads one regular file into a response under a static cache rule.
 * @param full_path Canonical regular file path.
 * @param info Metadata observed immediately before the read.
 * @param rule Policy selected for the request path.
 * @return A 200 response, or 404 when the file cannot be opened.
 */
HttpResponse BuildFileResponse(const std::string& full_path,
                               const struct stat& info,
                               const StaticCacheRule& rule) {
  auto& shard = ResponseShard(full_path);
  if (rule.memory) {
    std::shared_lock<std::shared_mutex> guard(shard.mutex);
    const auto it = shard.entries.find(full_path);
    if (it != shard.entries.end() && CacheValid(it->second, info, rule)) {
      // HEAD, ranges and HTTP/2 need an independently mutable response.
      HttpResponse response;
      response.status = "HTTP/1.1 200 OK\r\n";
      response.headers = it->second.headers;
      const auto& wire = *it->second.wire;
      response.body.assign(wire.end() - info.st_size, wire.end());
      return response;
    }
  }
  const int fd = OpenVerifiedRegularFile(full_path, info);
  if (fd < 0) {
    return NotFoundResponse();
  }
  std::vector<std::uint8_t> contents;
  contents.reserve(static_cast<std::size_t>(info.st_size));
  std::uint8_t chunk[16384];
  while (true) {
    const ssize_t n = ::read(fd, chunk, sizeof(chunk));
    if (n > 0) {
      contents.insert(contents.end(), chunk, chunk + n);
    } else if (n == 0) {
      break;
    } else if (errno == EINTR) {
      continue;
    } else {
      break;
    }
  }
  ::close(fd);
  HttpResponse response;
  response.status = "HTTP/1.1 200 OK\r\n";
  response.headers =
      BuildFileHeaders(full_path, info, rule, contents.size());
  response.body = std::move(contents);
  const bool within_limit =
      !rule.memory_max_bytes.has_value() ||
      response.body.size() <= *rule.memory_max_bytes;
  if (rule.memory && within_limit &&
      response.body.size() == static_cast<std::size_t>(info.st_size)) {
    CachedResponse entry;
    auto wire = std::make_shared<std::string>();
    wire->reserve(response.status.size() + 24 + response.headers.size() +
                  response.body.size());
    wire->append(response.status).append("Connection: keep-alive\r\n");
    wire->append(response.headers);
    wire->append(response.body.begin(), response.body.end());
    entry.wire = std::move(wire);
    entry.headers = response.headers;
    entry.policy = rule.policy;
    entry.etag = rule.etag;
    entry.last_modified = rule.last_modified;
    entry.mtime = MtimeOf(info);
    entry.size = info.st_size;
    std::unique_lock<std::shared_mutex> guard(shard.mutex);
    shard.entries[full_path] = std::move(entry);
  }
  return response;
}

}  // namespace

HttpResponse generate_response(const std::string& full_path,
                               const StaticCacheRule& rule) {
  struct stat info {};
  if (::stat(full_path.c_str(), &info) != 0 || !S_ISREG(info.st_mode)) {
    return NotFoundResponse();
  }
  return BuildFileResponse(full_path, info, rule);
}

HttpResponse generate_response(const std::string& full_path) {
  return generate_response(full_path, StaticCacheRule{});
}

void clear_static_cache() {
  for (auto& shard : ResponseShards()) {
    std::unique_lock<std::shared_mutex> guard(shard.mutex);
    shard.entries.clear();
  }
  // Publish the invalidation only after every shared shard is empty, so no
  // worker can repopulate its local cache with an old-generation entry.
  CacheGeneration().fetch_add(1, std::memory_order_release);
}

std::shared_ptr<const std::string> DocumentRoot::cached_get(
    const HttpRequest& request) const {
  if (request.method != "GET" || request.range.kind != RequestRange::Kind::None)
    return {};
  const auto& rule = cache_config_.Match(request.path);
  if (!rule.memory || (rule.etag && request.header("If-None-Match")) ||
      (rule.last_modified && request.header("If-Modified-Since")))
    return {};

  // A per-thread cache keeps repeated hits on one hot file free of shared
  // lock traffic. Revalidation still stats the file on every use.
  auto& local = LocalResponseCache();
  const auto generation = CacheGeneration().load(std::memory_order_acquire);
  if (local.generation != generation || local.root != this) {
    local.entries.clear();
    local.generation = generation;
    local.root = this;
  }
  std::string full_path;
  const auto local_it = local.entries.find(request.path);
  if (local_it != local.entries.end()) {
    full_path = local_it->second.full_path;
  } else {
    auto& shard = path_shard(request.path);
    std::shared_lock<std::shared_mutex> guard(shard.mutex);
    const auto path = shard.entries.find(request.path);
    if (path == shard.entries.end()) return {};
    full_path = path->second;
  }
  struct stat info {};
  if (::stat(full_path.c_str(), &info) != 0 || !S_ISREG(info.st_mode)) {
    return {};
  }
  if (local_it != local.entries.end() &&
      CacheValid(local_it->second, info, rule)) {
    return local_it->second.wire;
  }
  auto& shard = ResponseShard(full_path);
  std::shared_lock<std::shared_mutex> guard(shard.mutex);
  const auto found = shard.entries.find(full_path);
  if (found == shard.entries.end() || !CacheValid(found->second, info, rule)) {
    return {};
  }
  LocalCacheEntry entry{std::move(full_path), found->second.wire,
                        found->second.mtime, found->second.size,
                        found->second.policy, found->second.etag,
                        found->second.last_modified};
  guard.unlock();
  auto wire = entry.wire;
  if (local.entries.size() >= kLocalMaxEntries) local.entries.clear();
  local.entries[request.path] = std::move(entry);
  return wire;
}

HttpResponse serve_static_request(const HttpRequest& request,
                                  const DocumentRoot& document_root) {
  const auto full_path = document_root.resolve(request.path);
  if (!full_path.has_value()) {
    return finalize_response(NotFoundResponse(), request);
  }
  struct stat info {};
  if (::stat(full_path->c_str(), &info) != 0 || !S_ISREG(info.st_mode)) {
    return finalize_response(NotFoundResponse(), request);
  }
  const StaticCacheRule& rule =
      document_root.cache_config().Match(request.path);
  const std::string etag = rule.etag ? MakeEtag(info) : std::string();
  const std::string last_modified =
      rule.last_modified ? FormatHttpDate(MtimeOf(info).tv_sec) : std::string();
  if (IsNotModified(request, info, etag, last_modified)) {
    return finalize_response(NotModifiedResponse(rule, info), request);
  }
  if (request.is_head() || request.range.kind != RequestRange::Kind::None) {
    return BuildHeadOrRangeResponse(*full_path, info, rule, request);
  }
  auto response = BuildFileResponse(*full_path, info, rule);
  // BuildFileResponse already supplies Content-Length and Accept-Ranges.
  if (request.method == "GET" && request.range.kind == RequestRange::Kind::None)
    return response;
  return finalize_response(std::move(response), request);
}

std::string guess_mime_type(const std::string& path) {
  const std::size_t slash = path.rfind('/');
  const std::string last =
      slash == std::string::npos ? path : path.substr(slash + 1);
  const std::size_t dot = last.rfind('.');
  if (dot == std::string::npos) {
    return "application/octet-stream";
  }
  const std::string ext = last.substr(dot + 1);
  if (ext == "html" || ext == "htm") return "text/html";
  if (ext == "css") return "text/css";
  if (ext == "js") return "application/javascript";
  if (ext == "json") return "application/json";
  if (ext == "xml") return "application/xml";
  if (ext == "pdf") return "application/pdf";
  if (ext == "png") return "image/png";
  if (ext == "jpg" || ext == "jpeg") return "image/jpeg";
  if (ext == "webp") return "image/webp";
  if (ext == "gif") return "image/gif";
  if (ext == "svg") return "image/svg+xml";
  if (ext == "ico") return "image/x-icon";
  if (ext == "txt") return "text/plain";
  if (ext == "wasm") return "application/wasm";
  if (ext == "woff") return "font/woff";
  if (ext == "woff2") return "font/woff2";
  if (ext == "ttf") return "font/ttf";
  if (ext == "otf") return "font/otf";
  if (ext == "mp4") return "video/mp4";
  if (ext == "webm") return "video/webm";
  if (ext == "ogg") return "audio/ogg";
  if (ext == "mp3") return "audio/mpeg";
  return "application/octet-stream";
}

}  // namespace ronfire
