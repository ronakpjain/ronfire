/** @file test_http.cpp @brief HTTP tests. */

#include "test_util.h"

using namespace testutil;

TEST(Http, ReusedRequestClearsCredentialsBodyAndFraming) {
  SocketPair pair;
  auto scenario = [&]() -> Task<bool> {
    ronfire::BufferedReader reader(pair.first());
    reader.append("GET /one HTTP/1.1\r\nHost: first\r\nAuthorization: secret\r\n"
                  "Content-Length: 0\r\n\r\nGET /two HTTP/1.1\r\nHost: second\r\n\r\n");
    ronfire::HttpRequest req;
    const auto policy = ronfire::RequestBodyPolicy::Allow;
    auto first = co_await reader.read_next_into(req, std::nullopt, policy);
    if (!first.has_value() || !first.value() || !req.framing.present ||
        !req.header("authorization")) co_return false;
    req.body.push_back(42);
    auto next = co_await reader.read_next_into(req, std::nullopt, policy);
    co_return next.has_value() && next.value() && req.path == "/two" &&
        req.authority == "second" && !req.header("authorization") &&
        !req.framing.present && req.body.empty();
  };
  EXPECT_TRUE(block_on(scenario()));
}

/** @brief Checks query stripping, header lookup, and rejection of invalid requests. */
TEST(Http, StrictParsing) {
  const auto ok =
      parse_http_request("GET /a/b?x=1 HTTP/1.1\r\nHost: example\r\n\r\n");
  ASSERT_TRUE(ok.has_value());
  EXPECT_EQ(ok.value().path, "/a/b");
  EXPECT_EQ(ok.value().header("host"),
            std::optional<std::string>("example"));
  // Lowercasing must not confuse same-length header names: a 17-char
  // X-Forwarded-Proto must not match Transfer-Encoding.
  const auto forwarded = parse_http_request(
      "GET / HTTP/1.1\r\nX-Forwarded-Proto: http\r\nAccept-Encoding: gzip\r\n\r\n");
  ASSERT_TRUE(forwarded.has_value());
  EXPECT_FALSE(forwarded.value().header("transfer-encoding").has_value());
  EXPECT_EQ(forwarded.value().header("x-forwarded-proto"),
            std::optional<std::string>("http"));
  ExpectRejected("GET /../secret HTTP/1.1\r\n\r\n");  // traversal
  ExpectRejected(std::string("GET /a") + '\0' + "b HTTP/1.1\r\n\r\n");
  ExpectRejected("GET /x HTTP/2\r\n\r\n");            // unknown version
  ExpectRejected("GET /x HTTP/1.1\r\nContent-Length: 0\r\n\r\n");
  ExpectRejected("GET /x HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n");
  ExpectRejected("GET /x HTTP/1.1\r\nNoColon\r\n\r\n");
  ExpectRejected("GET /x HTTP/1.1");  // missing CRLFCRLF
}

/** @brief Checks version defaults and precedence of Connection: close. */
TEST(Http, KeepAlive) {
  const auto both = parse_http_request(
      "GET / HTTP/1.1\r\nConnection: keep-alive\r\nConnection: close\r\n\r\n");
  ASSERT_TRUE(both.has_value());
  EXPECT_FALSE(both.value().keep_alive());
  const auto v11 = parse_http_request("GET / HTTP/1.1\r\n\r\n");
  ASSERT_TRUE(v11.has_value());
  EXPECT_TRUE(v11.value().keep_alive());
  const auto v10 = parse_http_request("GET / HTTP/1.0\r\n\r\n");
  ASSERT_TRUE(v10.has_value());
  EXPECT_FALSE(v10.value().keep_alive());
}

/** @brief Checks partial responses, range errors, and body suppression for HEAD. */
TEST(Http, RangesAndHead) {
  ronfire::HttpResponse base;
  base.status = "HTTP/1.1 200 OK\r\n";
  base.headers = "Content-Length: 6\r\nContent-Type: application/pdf\r\n\r\n";
  base.body = {'a', 'b', 'c', 'd', 'e', 'f'};

  const auto ranged = finalize_response(
      base, parse_http_request("GET /f HTTP/1.1\r\nRange: bytes=1-3\r\n\r\n")
                .value());
  EXPECT_EQ(ranged.status, "HTTP/1.1 206 Partial Content\r\n");
  EXPECT_EQ(ranged.body, (std::vector<std::uint8_t>{'b', 'c', 'd'}));
  EXPECT_NE(ranged.headers.find("\r\nContent-Range: bytes 1-3/6"),
            std::string::npos);

  const auto head = finalize_response(
      base, parse_http_request("HEAD /f HTTP/1.1\r\nRange: bytes=1-3\r\n\r\n")
                .value());
  EXPECT_TRUE(head.body.empty());
  EXPECT_NE(head.headers.find("\r\nContent-Length: 3"), std::string::npos);

  const auto unsat = finalize_response(
      base, parse_http_request("GET /f HTTP/1.1\r\nRange: bytes=99-100\r\n\r\n")
                .value());
  EXPECT_EQ(unsat.status.rfind("HTTP/1.1 416", 0), 0);
  EXPECT_NE(unsat.headers.find("\r\nContent-Range: bytes */6"),
            std::string::npos);
  const auto suffix = finalize_response(
      base, parse_http_request("GET /f HTTP/1.1\r\nRange: bytes=-3\r\n\r\n")
                .value());
  EXPECT_EQ(suffix.status, "HTTP/1.1 206 Partial Content\r\n");
  EXPECT_EQ((suffix.body == std::vector<std::uint8_t>{'d', 'e', 'f'}), true);
  const auto open = finalize_response(
      base, parse_http_request("GET /f HTTP/1.1\r\nRange: bytes=4-\r\n\r\n")
                .value());
  EXPECT_EQ((open.body == std::vector<std::uint8_t>{'e', 'f'}), true);
  EXPECT_FALSE(parse_range_header("bytes=0-1,2-3").has_value());
  const auto ctrl = parse_http_request(std::string("GET / HTTP/1.1\r\nX: a") +
                                       '\x01' + "b\r\n\r\n");
  EXPECT_FALSE(ctrl.has_value());
  std::string not_utf8 = "GET / HTTP/1.1\r\n";
  not_utf8 += '\xff';
  not_utf8 += "\r\n\r\n";
  EXPECT_FALSE(parse_http_request(not_utf8).has_value());
}

/** @brief Checks pipelining, the header cap, timeouts, and both forms of EOF. */
TEST(Http, Framing) {
  SocketPair pair;
  // Two requests in one write must parse in order.
  auto scenario = [&]() -> Task<bool> {
    const std::string wire =
        "GET /one HTTP/1.1\r\nHost: ex"
        "ample\r\n\r\nGET /two HTTP/1.1\r\n\r\n";
    auto written = co_await write_all(pair.second(), wire.data(), wire.size(),
                                      std::nullopt);
    if (!written.has_value()) co_return false;
    ronfire::BufferedReader reader(pair.first());
    auto first = co_await reader.read_next(std::nullopt);
    if (!(first.has_value() && first.value().has_value() &&
          first.value()->path == "/one")) {
      co_return false;
    }
    auto second = co_await reader.read_next(std::nullopt);
    co_return second.has_value() && second.value().has_value() &&
              second.value()->path == "/two";
  };
  EXPECT_TRUE(block_on(scenario()));

  // Header cap: oversized block without a terminator.
  SocketPair capped;
  auto capped_scenario = [&]() -> Task<bool> {
    const std::string payload(ronfire::kMaxRequestHeaderBytes, 'a');
    EventLoop::current()->spawn(BigWriter(capped.second(), payload));
    ronfire::BufferedReader reader(capped.first());
    auto got = co_await reader.read_next(std::nullopt);
    co_return !got.has_value() &&
              got.error().kind ==
                  ronfire::RequestReadError::Kind::HeaderTooLarge;
  };
  EXPECT_TRUE(block_on(capped_scenario()));

  // Idle deadline.
  SocketPair idle;
  auto idle_scenario = [&]() -> Task<bool> {
    ronfire::BufferedReader reader(idle.first());
    auto got = co_await reader.read_next(
        Clock::now() + std::chrono::milliseconds(50));
    co_return !got.has_value() &&
              got.error().kind == ronfire::RequestReadError::Kind::TimedOut;
  };
  EXPECT_TRUE(block_on(idle_scenario()));

  // Clean EOF vs partial EOF.
  SocketPair eof;
  ::shutdown(eof.second(), SHUT_WR);
  EXPECT_TRUE(block_on([&]() -> Task<bool> {
    ronfire::BufferedReader reader(eof.first());
    auto got = co_await reader.read_next(std::nullopt);
    co_return got.has_value() && !got.value().has_value();
  }()));
  SocketPair partial;
  auto partial_scenario = [&]() -> Task<bool> {
    const std::string wire = "GET /one HTTP/1.1\r\n";
    auto written = co_await write_all(partial.second(), wire.data(), wire.size(),
                                      std::nullopt);
    if (!written.has_value()) co_return false;
    ::shutdown(partial.second(), SHUT_WR);
    ronfire::BufferedReader reader(partial.first());
    auto got = co_await reader.read_next(std::nullopt);
    co_return !got.has_value() &&
              got.error().kind == ronfire::RequestReadError::Kind::Malformed;
  };
  EXPECT_TRUE(block_on(partial_scenario()));
}

/** @brief Checks opt-in body framing, exact reads, and pipelined preservation. */
TEST(Http, BodyFramingAndPipelining) {
  const auto cl = parse_http_request(
      "POST /x HTTP/1.1\r\nContent-Length: 5\r\n\r\n",
      ronfire::RequestBodyPolicy::Allow);
  ASSERT_TRUE(cl.has_value());
  EXPECT_TRUE(cl.value().framing.present);
  EXPECT_FALSE(cl.value().framing.chunked);
  EXPECT_EQ(cl.value().framing.content_length,
            std::optional<std::uint64_t>(5));
  // The default policy remains body-free.
  EXPECT_FALSE(parse_http_request(
                   "POST /x HTTP/1.1\r\nContent-Length: 5\r\n\r\n")
                   .has_value());
  EXPECT_FALSE(parse_http_request(
                   "POST /x HTTP/1.1\r\nTransfer-Encoding: gzip\r\n\r\n",
                   ronfire::RequestBodyPolicy::Allow)
                   .has_value());
  EXPECT_FALSE(parse_http_request(
                   "POST /x HTTP/1.1\r\nContent-Length: 1\r\n"
                   "Transfer-Encoding: chunked\r\n\r\n",
                   ronfire::RequestBodyPolicy::Allow)
                   .has_value());
  EXPECT_FALSE(parse_http_request(
                   "POST /x HTTP/1.1\r\nContent-Length: 1\r\n"
                   "Content-Length: 2\r\n\r\n",
                   ronfire::RequestBodyPolicy::Allow)
                   .has_value());
  EXPECT_TRUE(parse_http_request(
                  "POST /x HTTP/1.1\r\nContent-Length: 1\r\n"
                  "Content-Length: 1\r\n\r\n",
                  ronfire::RequestBodyPolicy::Allow)
                  .has_value());
  const auto expect = parse_http_request(
      "POST /x HTTP/1.1\r\nExpect: 100-continue\r\nContent-Length: 0\r\n\r\n",
      ronfire::RequestBodyPolicy::Allow);
  ASSERT_TRUE(expect.has_value());
  EXPECT_TRUE(expect.value().framing.expects_continue);
  EXPECT_FALSE(expect.value().framing.unsupported_expectation);
  const auto unknown_expect = parse_http_request(
      "POST /x HTTP/1.1\r\nExpect: something\r\n\r\n",
      ronfire::RequestBodyPolicy::Allow);
  ASSERT_TRUE(unknown_expect.has_value());
  EXPECT_TRUE(unknown_expect.value().framing.unsupported_expectation);

  SocketPair pair;
  auto scenario = [&]() -> Task<bool> {
    const std::string wire =
        "POST /one HTTP/1.1\r\nContent-Length: 5\r\n\r\nhello"
        "GET /two HTTP/1.1\r\n\r\n";
    auto written =
        co_await write_all(pair.second(), wire.data(), wire.size(), std::nullopt);
    if (!written.has_value()) co_return false;
    ronfire::BufferedReader reader(pair.first());
    auto first = co_await reader.read_next(
        std::nullopt, ronfire::RequestBodyPolicy::Allow);
    if (!(first.has_value() && first.value().has_value())) co_return false;
    auto body = co_await reader.read_body(
        *first.value(), 64, Clock::now() + std::chrono::seconds(2));
    if (!body.has_value() ||
        std::string(body.value().begin(), body.value().end()) != "hello") {
      co_return false;
    }
    auto second = co_await reader.read_next(std::nullopt);
    co_return second.has_value() && second.value().has_value() &&
              second.value()->path == "/two";
  };
  EXPECT_TRUE(block_on(scenario()));

  SocketPair chunked;
  auto chunked_scenario = [&]() -> Task<bool> {
    const std::string wire =
        "POST /c HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n"
        "4\r\nWiki\r\n5\r\npedia\r\n0\r\nX-Trailer: v\r\n\r\n"
        "GET /after HTTP/1.1\r\n\r\n";
    auto written = co_await write_all(chunked.second(), wire.data(), wire.size(),
                                      std::nullopt);
    if (!written.has_value()) co_return false;
    ronfire::BufferedReader reader(chunked.first());
    auto first = co_await reader.read_next(
        std::nullopt, ronfire::RequestBodyPolicy::Allow);
    if (!(first.has_value() && first.value().has_value() &&
          first.value()->framing.chunked)) {
      co_return false;
    }
    auto body = co_await reader.read_body(
        *first.value(), 64, Clock::now() + std::chrono::seconds(2));
    if (!body.has_value() ||
        std::string(body.value().begin(), body.value().end()) != "Wikipedia") {
      co_return false;
    }
    auto second = co_await reader.read_next(std::nullopt);
    co_return second.has_value() && second.value().has_value() &&
              second.value()->path == "/after";
  };
  EXPECT_TRUE(block_on(chunked_scenario()));

  // A declared body shorter than its Content-Length is rejected.
  SocketPair truncated;
  auto truncated_scenario = [&]() -> Task<bool> {
    const std::string wire =
        "POST /t HTTP/1.1\r\nContent-Length: 5\r\n\r\nhi";
    auto written = co_await write_all(truncated.second(), wire.data(),
                                      wire.size(), std::nullopt);
    if (!written.has_value()) co_return false;
    ::shutdown(truncated.second(), SHUT_WR);
    ronfire::BufferedReader reader(truncated.first());
    auto first = co_await reader.read_next(
        std::nullopt, ronfire::RequestBodyPolicy::Allow);
    if (!(first.has_value() && first.value().has_value())) co_return false;
    auto body = co_await reader.read_body(
        *first.value(), 64, Clock::now() + std::chrono::seconds(2));
    co_return !body.has_value() &&
              body.error().kind ==
                  ronfire::RequestBodyReadError::Kind::Malformed;
  };
  EXPECT_TRUE(block_on(truncated_scenario()));
}

/** @brief Checks mixed-case dispatch, strict folding, and value byte rules. */
TEST(Http, HeaderValidationAndLookupEdges) {
  const auto mixed = parse_http_request(
      "GET / HTTP/1.1\r\nhOsT: Example.COM\r\nX^Y: one\r\nx~y: two\r\n"
      "ExPeCt: 100-Continue\r\n\r\n",
      ronfire::RequestBodyPolicy::Allow);
  ASSERT_TRUE(mixed.has_value());
  EXPECT_EQ(mixed.value().authority, "Example.COM");
  EXPECT_EQ(mixed.value().header("HOST"),
            std::optional<std::string>("Example.COM"));
  EXPECT_EQ(mixed.value().header("x^y"), std::optional<std::string>("one"));
  EXPECT_EQ(mixed.value().header("X~Y"), std::optional<std::string>("two"));
  EXPECT_TRUE(mixed.value().framing.expects_continue);
  EXPECT_FALSE(mixed.value().framing.unsupported_expectation);

  const auto caret_only =
      parse_http_request("GET / HTTP/1.1\r\nX^Y: one\r\n\r\n");
  ASSERT_TRUE(caret_only.has_value());
  EXPECT_EQ(caret_only.value().header("x^y"),
            std::optional<std::string>("one"));
  EXPECT_FALSE(caret_only.value().header("X~Y").has_value());

  const auto duplicate = parse_http_request(
      "GET / HTTP/1.1\r\nX-Dup: one\r\nx-dup: two\r\n\r\n");
  ASSERT_TRUE(duplicate.has_value());
  EXPECT_EQ(duplicate.value().header("X-DUP"),
            std::optional<std::string>("one"));

  const auto utf8 = parse_http_request(
      "GET / HTTP/1.1\r\nX-Text: \xc3\xa9\xc2\x85 value\twith-tab\r\n\r\n");
  ASSERT_TRUE(utf8.has_value());
  EXPECT_EQ(utf8.value().header("x-text"),
            std::optional<std::string>(
                "\xc3\xa9\xc2\x85 value\twith-tab"));

  for (std::size_t lead : {std::size_t{0}, std::size_t{7}, std::size_t{8},
                           std::size_t{31}}) {
    std::string bad = "GET / HTTP/1.1\r\nX: " + std::string(lead, 'a') +
                      '\x01' + "b\r\n\r\n";
    EXPECT_FALSE(parse_http_request(bad).has_value());
    std::string tabbed = "GET / HTTP/1.1\r\nX: " + std::string(lead, 'a') +
                         '\t' + "b\r\n\r\n";
    EXPECT_TRUE(parse_http_request(tabbed).has_value());
  }
}

/** @brief Checks tracked framing positions across repeated mixed-case fields. */
TEST(Http, FramingUsesTrackedHeaderPositions) {
  const auto repeated = parse_http_request(
      "POST /x HTTP/1.1\r\nX-First: a\r\ncOnTeNt-LeNgTh: 5\r\n"
      "Content-Length: 5\r\n\r\n",
      ronfire::RequestBodyPolicy::Allow);
  ASSERT_TRUE(repeated.has_value());
  EXPECT_TRUE(repeated.value().framing.present);
  EXPECT_EQ(repeated.value().framing.content_length,
            std::optional<std::uint64_t>(5));
  EXPECT_FALSE(parse_http_request(
                   "POST /x HTTP/1.1\r\nContent-Length: 5\r\nX: y\r\n"
                   "content-length: 6\r\n\r\n",
                   ronfire::RequestBodyPolicy::Allow)
                   .has_value());

  const auto similar = parse_http_request(
      "POST /x HTTP/1.1\r\nContent-Lengths: 99\r\n"
      "Transfer-Encodings: gzip\r\nX: y\r\nContent-Length: 0\r\n\r\n",
      ronfire::RequestBodyPolicy::Allow);
  ASSERT_TRUE(similar.has_value());
  EXPECT_EQ(similar.value().framing.content_length,
            std::optional<std::uint64_t>(0));
  EXPECT_FALSE(similar.value().framing.chunked);

  const auto chunked = parse_http_request(
      "POST /x HTTP/1.1\r\nHost: example\r\nX: y\r\n"
      "tRaNsFeR-eNcOdInG: ChUnKeD\r\n\r\n",
      ronfire::RequestBodyPolicy::Allow);
  ASSERT_TRUE(chunked.has_value());
  EXPECT_TRUE(chunked.value().framing.present);
  EXPECT_TRUE(chunked.value().framing.chunked);
  EXPECT_FALSE(parse_http_request(
                   "POST /x HTTP/1.1\r\nTransfer-Encoding: chunked\r\nX: y\r\n"
                   "transfer-encoding: chunked\r\n\r\n",
                   ronfire::RequestBodyPolicy::Allow)
                   .has_value());
  EXPECT_FALSE(parse_http_request(
                   "POST /x HTTP/1.1\r\nTransfer-Encoding: chunked\r\nX: y\r\n"
                   "Transfer-Encoding: gzip\r\n\r\n",
                   ronfire::RequestBodyPolicy::Allow)
                   .has_value());

  const auto expects = parse_http_request(
      "POST /x HTTP/1.1\r\nExpect: 100-continue\r\nX: y\r\n"
      "Expect: 100-continue\r\n\r\n",
      ronfire::RequestBodyPolicy::Allow);
  ASSERT_TRUE(expects.has_value());
  EXPECT_TRUE(expects.value().framing.unsupported_expectation);
  EXPECT_FALSE(expects.value().framing.expects_continue);
}

/** @brief Decodes many small chunks and leaves pipelined bytes intact. */
TEST(Http, ChunkedManyChunksAndPipelinedBytes) {
  SocketPair pair;
  auto scenario = [&]() -> Task<bool> {
    const std::string next = "GET /after HTTP/1.1\r\nHost: example\r\n\r\n";
    constexpr std::size_t kChunkCount = 4096;
    std::string wire =
        "POST /many HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n";
    for (std::size_t i = 0; i < kChunkCount; ++i) {
      wire += "1\r\nx\r\n";
    }
    wire += "0\r\n\r\n";
    wire += next;
    ronfire::BufferedReader reader(pair.first());
    reader.append(wire);
    auto parsed = co_await reader.read_next(
        std::nullopt, ronfire::RequestBodyPolicy::Allow);
    if (!(parsed.has_value() && parsed.value().has_value() &&
          parsed.value()->framing.chunked)) {
      co_return false;
    }
    auto body = co_await reader.read_body(
        *parsed.value(), 1U << 20U, Clock::now() + std::chrono::seconds(2));
    if (!body.has_value() || body.value().size() != kChunkCount ||
        reader.buffered() != next) {
      co_return false;
    }
    for (std::uint8_t byte : body.value()) {
      if (byte != static_cast<std::uint8_t>('x')) {
        co_return false;
      }
    }
    auto after = co_await reader.read_next(std::nullopt);
    co_return after.has_value() && after.value().has_value() &&
              after.value()->path == "/after";
  };
  EXPECT_TRUE(block_on(scenario()));
}

/** @brief Reassembles chunked framing split across reads, including extensions. */
TEST(Http, ChunkedFramingSplitAcrossReads) {
  SocketPair pair;
  auto scenario = [&]() -> Task<bool> {
    const std::vector<std::string> parts = {
        "POST /split HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n",
        "c;ext=fo",
        "o\r\nhe",
        "llo wor",
        "ld!\r",
        "\n0\r\nX-Trailer: v\r",
        "\n\r",
        "\nGET /after HTTP/1.1\r\nHost: example\r\n\r\n"};
    bool writer_done = false;
    auto writer = [&](const std::vector<std::string>& pieces) -> Task<void> {
      for (std::size_t i = 0; i < pieces.size(); ++i) {
        auto wrote = co_await write_all(
            pair.second(), pieces[i].data(), pieces[i].size(),
            Clock::now() + std::chrono::seconds(2));
        if (!wrote.has_value()) {
          break;
        }
        if (i + 1 < pieces.size()) {
          co_await sleep(std::chrono::milliseconds(2));
        }
      }
      writer_done = true;
    };
    EventLoop::current()->spawn(writer(parts));

    bool ok = false;
    ronfire::BufferedReader reader(pair.first());
    const auto deadline = Clock::now() + std::chrono::seconds(3);
    auto parsed = co_await reader.read_next(
        deadline, ronfire::RequestBodyPolicy::Allow);
    if (parsed.has_value() && parsed.value().has_value() &&
        parsed.value()->framing.chunked) {
      auto body = co_await reader.read_body(*parsed.value(), 64, deadline);
      ok = body.has_value() &&
           std::string(body.value().begin(), body.value().end()) ==
               "hello world!";
    }
    while (!writer_done) {
      co_await sleep(std::chrono::milliseconds(1));
    }
    if (ok) {
      auto after = co_await reader.read_next(deadline);
      ok = after.has_value() && after.value().has_value() &&
           after.value()->path == "/after";
    }
    co_return ok;
  };
  EXPECT_TRUE(block_on(scenario()));
}

/** @brief Rejects malformed chunk sizes, delimiters, and overflowing sizes. */
TEST(Http, ChunkedRejectsMalformedFraming) {
  SocketPair pair;
  auto scenario = [&]() -> Task<bool> {
    struct Case {
      std::string suffix;
      ronfire::RequestBodyReadError::Kind kind;
    };
    const std::vector<Case> cases = {
        {"Z\r\n", ronfire::RequestBodyReadError::Kind::Malformed},
        {"1\r\nxX\r\n", ronfire::RequestBodyReadError::Kind::Malformed},
        {"fffffffffffffffff\r\n",
         ronfire::RequestBodyReadError::Kind::TooLarge}};
    for (const auto& entry : cases) {
      ronfire::BufferedReader reader(pair.first());
      reader.append(
          "POST /bad HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n" +
          entry.suffix);
      auto parsed = co_await reader.read_next(
          std::nullopt, ronfire::RequestBodyPolicy::Allow);
      if (!(parsed.has_value() && parsed.value().has_value())) {
        co_return false;
      }
      auto body = co_await reader.read_body(
          *parsed.value(), 64, Clock::now() + std::chrono::seconds(2));
      if (body.has_value() || body.error().kind != entry.kind) {
        co_return false;
      }
    }
    co_return true;
  };
  EXPECT_TRUE(block_on(scenario()));
}
