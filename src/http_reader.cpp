/** @file http_reader.cpp @brief Buffered HTTP/1.x header and body reads. */

#include "http.h"

#include <algorithm>
#include <cstdint>
#include <limits>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "http_internal.h"
#include "tls_io.h"

namespace ronfire {

using http_internal::kTerminator;
using http_internal::ToLowerAscii;
using http_internal::Trim;

RequestBodyReadError RequestBodyReadError::io_error(runtime::IoError error) {
  RequestBodyReadError result;
  result.kind = Kind::Io;
  result.io = error;
  return result;
}

RequestBodyReadError RequestBodyReadError::timed_out() {
  RequestBodyReadError result;
  result.kind = Kind::TimedOut;
  return result;
}

RequestBodyReadError RequestBodyReadError::too_large() {
  RequestBodyReadError result;
  result.kind = Kind::TooLarge;
  return result;
}

RequestBodyReadError RequestBodyReadError::malformed(std::string message) {
  RequestBodyReadError result;
  result.kind = Kind::Malformed;
  result.message = std::move(message);
  return result;
}

BufferedReader::BufferedReader(int fd) : fd_(fd) {}

BufferedReader::BufferedReader(int fd, struct ssl_st* ssl)
    : fd_(fd), ssl_(ssl) {}

runtime::Task<runtime::Expected<std::optional<HttpRequest>, RequestReadError>>
BufferedReader::read_next(std::optional<runtime::TimePoint> deadline) {
  return read_next(deadline, RequestBodyPolicy::Reject);
}

runtime::Task<runtime::Expected<std::optional<HttpRequest>, RequestReadError>>
BufferedReader::read_next(std::optional<runtime::TimePoint> deadline,
                          RequestBodyPolicy policy) {
  using Result =
      runtime::Expected<std::optional<HttpRequest>, RequestReadError>;
  HttpRequest request;
  auto got = co_await read_next_into(request, deadline, policy);
  if (!got.has_value()) co_return Result::fail(got.error());
  if (!got.value()) co_return Result::ok(std::nullopt);
  co_return Result::ok(std::move(request));
}

runtime::Task<runtime::Expected<ssize_t>> BufferedReader::read_chunk(
    std::optional<runtime::TimePoint> deadline) {
  if (!chunk_) chunk_ = std::make_unique_for_overwrite<char[]>(kMaxRequestHeaderBytes);
  if (ssl_) return tls_read(ssl_, fd_, chunk_.get(), kMaxRequestHeaderBytes, deadline);
  return runtime::read_once(fd_, chunk_.get(), kMaxRequestHeaderBytes, deadline);
}

runtime::Task<runtime::Expected<bool, RequestReadError>>
BufferedReader::read_next_into(HttpRequest& request,
                               std::optional<runtime::TimePoint> deadline,
                               RequestBodyPolicy policy) {
  using Result = runtime::Expected<bool, RequestReadError>;
  // Release the old body, credentials and framing before waiting for input.
  // Don't hold an exceptionally large header allocation on an idle connection.
  auto headers = std::move(request.headers);
  headers.clear();
  request = {};
  if (headers.capacity() <= 128) request.headers = std::move(headers);
  else decltype(headers){}.swap(headers);
  std::size_t scan_from = 0;
  for (;;) {
    // Count the terminating blank line toward the header budget.
    const auto pos = buffer_.empty() ? std::string::npos :
        buffer_.find(kTerminator, scan_from);
    if (pos != std::string::npos &&
        pos + kTerminator.size() <= kMaxRequestHeaderBytes) {
      const std::size_t block_size = pos + kTerminator.size();
      auto parsed = http_internal::ParseRequestBlock(
          std::string_view(buffer_.data(), block_size), policy, request);
      buffer_.erase(0, block_size);
      co_return parsed;
    }
    if (buffer_.size() >= kMaxRequestHeaderBytes) {
      co_return Result::fail(RequestReadError::header_too_large());
    }
    auto got = co_await read_chunk(deadline);
    if (!got.has_value()) {
      if (got.error().timed_out) {
        co_return Result::fail(RequestReadError::timed_out());
      }
      co_return Result::fail(RequestReadError::io_error(got.error()));
    }
    if (got.value() == 0) {
      if (buffer_.empty()) {
        co_return Result::ok(false);
      }
      co_return Result::fail(RequestReadError::malformed(
          "connection closed before request headers completed"));
    }
    const std::size_t before = buffer_.size();
    const std::string_view chunk(chunk_.get(), static_cast<std::size_t>(got.value()));
    if (before == 0) {
      const auto end = chunk.find(kTerminator);
      if (end != std::string_view::npos) {
        const auto size = end + kTerminator.size();
        // The chunk fits the header budget. Copy only a body or a pipelined
        // successor; the parser takes ownership of everything it retains.
        if (size < chunk.size()) buffer_.assign(chunk.substr(size));
        co_return http_internal::ParseRequestBlock(chunk.substr(0, size), policy,
                                                   request);
      }
    }
    buffer_.append(chunk);
    scan_from = before > kTerminator.size() - 1
                    ? before - (kTerminator.size() - 1)
                    : 0;
  }
}

runtime::Task<runtime::Expected<bool, RequestBodyReadError>>
BufferedReader::fill_body(std::optional<runtime::TimePoint> deadline) {
  using Result = runtime::Expected<bool, RequestBodyReadError>;
  auto got = co_await read_chunk(deadline);
  if (!got.has_value()) {
    if (got.error().timed_out) {
      co_return Result::fail(RequestBodyReadError::timed_out());
    }
    co_return Result::fail(RequestBodyReadError::io_error(got.error()));
  }
  if (got.value() == 0) {
    co_return Result::ok(false);
  }
  buffer_.append(chunk_.get(), static_cast<std::size_t>(got.value()));
  co_return Result::ok(true);
}

runtime::Task<runtime::Expected<std::string, RequestBodyReadError>>
BufferedReader::read_body_line(std::optional<runtime::TimePoint> deadline,
                               std::size_t max_bytes) {
  using Result = runtime::Expected<std::string, RequestBodyReadError>;
  for (;;) {
    const std::size_t pos = buffer_.find("\r\n");
    if (pos != std::string::npos) {
      if (pos > max_bytes) {
        co_return Result::fail(RequestBodyReadError::malformed(
            "request body framing line too long"));
      }
      std::string line = buffer_.substr(0, pos);
      buffer_.erase(0, pos + 2);
      co_return Result::ok(std::move(line));
    }
    if (buffer_.size() > max_bytes) {
      co_return Result::fail(RequestBodyReadError::malformed(
          "request body framing line too long"));
    }
    auto more = co_await fill_body(deadline);
    if (!more.has_value()) {
      co_return Result::fail(more.error());
    }
    if (!more.value()) {
      co_return Result::fail(RequestBodyReadError::malformed(
          "connection closed before request body completed"));
    }
  }
}

runtime::Task<runtime::Expected<bool, RequestBodyReadError>>
BufferedReader::read_exact(std::uint64_t count,
                           std::vector<std::uint8_t>& out,
                           std::optional<runtime::TimePoint> deadline) {
  using Result = runtime::Expected<bool, RequestBodyReadError>;
  while (count > 0) {
    if (buffer_.empty()) {
      auto more = co_await fill_body(deadline);
      if (!more.has_value()) {
        co_return Result::fail(more.error());
      }
      if (!more.value()) {
        co_return Result::fail(RequestBodyReadError::malformed(
            "connection closed before request body completed"));
      }
      continue;
    }
    const std::uint64_t take = std::min<std::uint64_t>(count, buffer_.size());
    out.insert(out.end(), buffer_.begin(),
               buffer_.begin() + static_cast<std::ptrdiff_t>(take));
    if (take == buffer_.size()) {
      buffer_.clear();
    } else {
      buffer_.erase(0, static_cast<std::size_t>(take));
    }
    count -= take;
  }
  co_return Result::ok(true);
}

runtime::Task<runtime::Expected<std::vector<std::uint8_t>,
                                RequestBodyReadError>>
BufferedReader::read_body(const HttpRequest& request, std::size_t max_bytes,
                          runtime::TimePoint deadline) {
  using Result =
      runtime::Expected<std::vector<std::uint8_t>, RequestBodyReadError>;
  std::vector<std::uint8_t> body;
  if (!request.framing.present) {
    co_return Result::ok(std::move(body));
  }
  if (!request.framing.chunked) {
    const std::uint64_t length = request.framing.content_length.value_or(0);
    if (length > static_cast<std::uint64_t>(max_bytes)) {
      co_return Result::fail(RequestBodyReadError::too_large());
    }
    // Don't allocate the entire advertised body before receiving its bytes.
    body.reserve(std::min<std::size_t>(static_cast<std::size_t>(length), 16384));
    auto got = co_await read_exact(length, body, deadline);
    if (!got.has_value()) {
      co_return Result::fail(got.error());
    }
    co_return Result::ok(std::move(body));
  }

  for (;;) {
    auto size_line = co_await read_body_line(deadline, 4096);
    if (!size_line.has_value()) {
      co_return Result::fail(size_line.error());
    }
    const std::string& raw = size_line.value();
    const std::size_t semicolon = raw.find(';');
    std::string hex = Trim(raw.substr(0, semicolon));
    if (hex.empty() ||
        hex.find_first_not_of("0123456789abcdefABCDEF") != std::string::npos) {
      co_return Result::fail(
          RequestBodyReadError::malformed("malformed chunked request body"));
    }
    std::uint64_t chunk_size = 0;
    for (char c : hex) {
      const std::uint64_t digit =
          (c >= '0' && c <= '9')
              ? static_cast<std::uint64_t>(c - '0')
              : static_cast<std::uint64_t>(ToLowerAscii(c) - 'a' + 10);
      if (chunk_size >
          (std::numeric_limits<std::uint64_t>::max() - digit) / 16) {
        co_return Result::fail(RequestBodyReadError::too_large());
      }
      chunk_size = chunk_size * 16 + digit;
    }
    if (chunk_size == 0) {
      std::size_t trailer_bytes = 0;
      for (;;) {
        auto trailer = co_await read_body_line(deadline, 8192);
        if (!trailer.has_value()) {
          co_return Result::fail(trailer.error());
        }
        trailer_bytes += trailer.value().size() + 2;
        if (trailer_bytes > kMaxRequestHeaderBytes) {
          co_return Result::fail(RequestBodyReadError::malformed(
              "chunked request trailers too large"));
        }
        if (trailer.value().empty()) {
          break;
        }
      }
      co_return Result::ok(std::move(body));
    }
    if (chunk_size > static_cast<std::uint64_t>(max_bytes) - body.size()) {
      co_return Result::fail(RequestBodyReadError::too_large());
    }
    auto got = co_await read_exact(chunk_size, body, deadline);
    if (!got.has_value()) {
      co_return Result::fail(got.error());
    }
    std::vector<std::uint8_t> delimiter;
    auto terminator = co_await read_exact(2, delimiter, deadline);
    if (!terminator.has_value()) {
      co_return Result::fail(terminator.error());
    }
    if (delimiter.size() != 2 || delimiter[0] != '\r' ||
        delimiter[1] != '\n') {
      co_return Result::fail(
          RequestBodyReadError::malformed("malformed chunked request body"));
    }
  }
}

}  // namespace ronfire
