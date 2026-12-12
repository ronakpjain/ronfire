/** @file static_files.cpp @brief Static path candidates and response caching. */

#include "static_files.h"

#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <cerrno>
#include <climits>
#include <cstdlib>
#include <unordered_map>
#include <utility>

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
  HttpResponse response; ///< Unfinalized response containing the full file body.
  timespec mtime{};       ///< Modification timestamp observed at lookup.
  off_t size = 0;         ///< File size observed at lookup in bytes.
};

/**
 * @param info File metadata returned by @c stat.
 * @return Modification time including its subsecond component.
 */
timespec MtimeOf(const struct stat& info) {
#if defined(__APPLE__)
  return timespec{info.st_mtime, info.st_mtimensec};
#else
  return info.st_mtim;
#endif
}

/** @return The process-wide response cache keyed by canonical path. */
std::unordered_map<std::string, CachedResponse>& ResponseCache() {
  static std::unordered_map<std::string, CachedResponse> cache;
  return cache;
}

/**
 * @param entry Cached response and the metadata used to populate it.
 * @param info Current file metadata.
 * @return Whether both size and modification timestamp match.
 */
bool CacheValid(const CachedResponse& entry, const struct stat& info) {
  const timespec mtime = MtimeOf(info);
  return entry.size == info.st_size && entry.mtime.tv_sec == mtime.tv_sec &&
         entry.mtime.tv_nsec == mtime.tv_nsec;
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

std::optional<std::string> DocumentRoot::resolve(const std::string& path) const {
  {
    const auto cached = cache_.find(path);
    if (cached != cache_.end()) {
      return cached->second;
    }
  }
  const std::optional<std::string> resolved = ResolveOnce(path);
  if (resolved.has_value()) {
    cache_.emplace(path, *resolved);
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

HttpResponse generate_response(const std::string& full_path,
                               const StaticCacheRule& rule) {
  HttpResponse response;
  struct stat info {};
  if (::stat(full_path.c_str(), &info) == 0 && S_ISREG(info.st_mode)) {
    auto& cache = ResponseCache();
    if (rule.memory) {
      const auto it = cache.find(full_path);
      if (it != cache.end() && CacheValid(it->second, info)) {
        return it->second.response;
      }
    }
    const int fd = ::open(full_path.c_str(), O_RDONLY | O_CLOEXEC);
    if (fd >= 0) {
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
      response.status = "HTTP/1.1 200 OK\r\n";
      response.headers = "Content-Length: " + std::to_string(contents.size()) +
                         "\r\nContent-Type: " + guess_mime_type(full_path) +
                         "\r\nAccept-Ranges: bytes\r\n";
      const std::string cache_control = rule.policy.CacheControlValue();
      if (!cache_control.empty()) {
        response.headers += "Cache-Control: " + cache_control + "\r\n";
      }
      response.headers += "\r\n";
      response.body = contents;
      const bool within_limit =
          !rule.memory_max_bytes.has_value() ||
          contents.size() <= *rule.memory_max_bytes;
      if (rule.memory && within_limit) {
        CachedResponse entry;
        entry.response = response;
        entry.mtime = MtimeOf(info);
        entry.size = info.st_size;
        cache[full_path] = std::move(entry);
      }
      return response;
    }
  }
  return NotFoundResponse();
}

HttpResponse generate_response(const std::string& full_path) {
  return generate_response(full_path, StaticCacheRule{});
}

HttpResponse serve_static_request(const HttpRequest& request,
                                  const DocumentRoot& document_root) {
  const auto full_path = document_root.resolve(request.path);
  if (!full_path.has_value()) {
    return finalize_response(NotFoundResponse(), request);
  }
  const StaticCacheRule& rule =
      document_root.cache_config().Match(request.path);
  return finalize_response(generate_response(*full_path, rule), request);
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
