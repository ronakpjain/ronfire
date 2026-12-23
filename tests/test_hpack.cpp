/** @file test_hpack.cpp @brief RFC 7541 HPACK tests. */

#include <gtest/gtest.h>

#include <cstddef>
#include <cstdint>
#include <initializer_list>
#include <iterator>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "hpack.h"

namespace {

using ronfire::HpackDecodeResult;
using ronfire::HpackDecoder;
using ronfire::HpackHeaders;

/** @brief Converts a hexadecimal dump, ignoring whitespace, into octets. */
std::vector<std::uint8_t> Bytes(std::string_view hex) {
  std::vector<std::uint8_t> out;
  int high = -1;
  for (const char character : hex) {
    int value = 0;
    if (character >= '0' && character <= '9') {
      value = character - '0';
    } else if (character >= 'a' && character <= 'f') {
      value = character - 'a' + 10;
    } else if (character >= 'A' && character <= 'F') {
      value = character - 'A' + 10;
    } else {
      continue;
    }
    if (high < 0) {
      high = value;
    } else {
      out.push_back(static_cast<std::uint8_t>(high * 16 + value));
      high = -1;
    }
  }
  return out;
}

/** @brief Builds an ordered header list from literals. */
HpackHeaders Headers(
    std::initializer_list<std::pair<std::string, std::string>> entries) {
  return HpackHeaders(entries);
}

/** @brief Decodes a hex dump with a generous default list limit. */
HpackDecodeResult Decode(HpackDecoder& decoder, std::string_view hex,
                         HpackHeaders& headers,
                         std::size_t max_header_list_size = 1U << 20U) {
  const std::vector<std::uint8_t> bytes = Bytes(hex);
  return decoder.decode(bytes, headers, max_header_list_size);
}

/** @brief Expected output of RFC 7541 Appendix C.3.1 / C.4.1. */
HpackHeaders RequestOne() {
  return Headers({
      {":method", "GET"},
      {":scheme", "http"},
      {":path", "/"},
      {":authority", "www.example.com"},
  });
}

/** @brief Expected output of RFC 7541 Appendix C.3.2 / C.4.2. */
HpackHeaders RequestTwo() {
  HpackHeaders headers = RequestOne();
  headers.emplace_back("cache-control", "no-cache");
  return headers;
}

/** @brief Expected output of RFC 7541 Appendix C.3.3 / C.4.3. */
HpackHeaders RequestThree() {
  return Headers({
      {":method", "GET"},
      {":scheme", "https"},
      {":path", "/index.html"},
      {":authority", "www.example.com"},
      {"custom-key", "custom-value"},
  });
}

/** @brief Expected output of RFC 7541 Appendix C.5.1 / C.6.1. */
HpackHeaders ResponseOne() {
  return Headers({
      {":status", "302"},
      {"cache-control", "private"},
      {"date", "Mon, 21 Oct 2013 20:13:21 GMT"},
      {"location", "https://www.example.com"},
  });
}

/** @brief Expected output of RFC 7541 Appendix C.5.2 / C.6.2. */
HpackHeaders ResponseTwo() {
  return Headers({
      {":status", "307"},
      {"cache-control", "private"},
      {"date", "Mon, 21 Oct 2013 20:13:21 GMT"},
      {"location", "https://www.example.com"},
  });
}

/** @brief Expected output of RFC 7541 Appendix C.5.3 / C.6.3. */
HpackHeaders ResponseThree() {
  return Headers({
      {":status", "200"},
      {"cache-control", "private"},
      {"date", "Mon, 21 Oct 2013 20:13:22 GMT"},
      {"location", "https://www.example.com"},
      {"content-encoding", "gzip"},
      {"set-cookie",
       "foo=ASDJKHQKBZXOQWEOPIUAXQWEOIU; max-age=3600; version=1"},
  });
}

/** @brief Checks all representations from RFC 7541 Appendix C.2. */
TEST(Hpack, RfcHeaderRepresentations) {
  HpackDecoder decoder;
  HpackHeaders headers;

  EXPECT_EQ(Decode(decoder,
                   "400a637573746f6d2d6b65790d637573746f6d2d686561646572",
                   headers),
            HpackDecodeResult::Ok);
  EXPECT_EQ(headers, Headers({{"custom-key", "custom-header"}}));

  EXPECT_EQ(Decode(decoder, "040c2f73616d706c652f70617468", headers),
            HpackDecodeResult::Ok);
  EXPECT_EQ(headers, Headers({{":path", "/sample/path"}}));

  EXPECT_EQ(Decode(decoder, "100870617373776f726406736563726574", headers),
            HpackDecodeResult::Ok);
  EXPECT_EQ(headers, Headers({{"password", "secret"}}));

  EXPECT_EQ(Decode(decoder, "82", headers), HpackDecodeResult::Ok);
  EXPECT_EQ(headers, Headers({{":method", "GET"}}));
}

/** @brief Checks the dynamic-indexed request sequence without Huffman. */
TEST(Hpack, RfcRequestsWithoutHuffman) {
  HpackDecoder decoder;
  HpackHeaders headers;

  EXPECT_EQ(Decode(decoder, "828684410f7777772e6578616d706c652e636f6d",
                   headers),
            HpackDecodeResult::Ok);
  EXPECT_EQ(headers, RequestOne());

  EXPECT_EQ(Decode(decoder, "828684be58086e6f2d6361636865", headers),
            HpackDecodeResult::Ok);
  EXPECT_EQ(headers, RequestTwo());

  EXPECT_EQ(Decode(decoder,
                   "828785bf400a637573746f6d2d6b65790c637573746f6d2d76616c"
                   "7565",
                   headers),
            HpackDecodeResult::Ok);
  EXPECT_EQ(headers, RequestThree());
}

/** @brief Checks the Huffman-coded request sequence from Appendix C.4. */
TEST(Hpack, RfcRequestsWithHuffman) {
  HpackDecoder decoder;
  HpackHeaders headers;

  EXPECT_EQ(Decode(decoder, "828684418cf1e3c2e5f23a6ba0ab90f4ff", headers),
            HpackDecodeResult::Ok);
  EXPECT_EQ(headers, RequestOne());

  EXPECT_EQ(Decode(decoder, "828684be5886a8eb10649cbf", headers),
            HpackDecodeResult::Ok);
  EXPECT_EQ(headers, RequestTwo());

  EXPECT_EQ(Decode(decoder,
                   "828785bf408825a849e95ba97d7f8925a849e95bb8e8b4bf",
                   headers),
            HpackDecodeResult::Ok);
  EXPECT_EQ(headers, RequestThree());
}

/** @brief Checks 256-octet eviction from RFC 7541 Appendix C.5. */
TEST(Hpack, RfcResponsesWithoutHuffman) {
  HpackDecoder decoder(256);
  HpackHeaders headers;

  EXPECT_EQ(Decode(decoder,
                   "4803333032580770726976617465611d4d6f6e2c203231204f63"
                   "7420323031332032303a31333a323120474d546e1768747470733a"
                   "2f2f7777772e6578616d706c652e636f6d",
                   headers),
            HpackDecodeResult::Ok);
  EXPECT_EQ(headers, ResponseOne());

  EXPECT_EQ(Decode(decoder, "4803333037c1c0bf", headers),
            HpackDecodeResult::Ok);
  EXPECT_EQ(headers, ResponseTwo());

  EXPECT_EQ(Decode(decoder,
                   "88c1611d4d6f6e2c203231204f637420323031332032303a3133"
                   "3a323220474d54c05a04677a69707738666f6f3d4153444a4b4851"
                   "4b425a584f5157454f50495541585157454f49553b206d61782d61"
                   "67653d333630303b2076657273696f6e3d31",
                   headers),
            HpackDecodeResult::Ok);
  EXPECT_EQ(headers, ResponseThree());
}

/** @brief Checks 256-octet eviction with Huffman from Appendix C.6. */
TEST(Hpack, RfcResponsesWithHuffman) {
  HpackDecoder decoder(256);
  HpackHeaders headers;

  EXPECT_EQ(Decode(decoder,
                   "488264025885aec3771a4b6196d07abe941054d444a8200595"
                   "040b8166e082a62d1bff6e919d29ad171863c78f0b97c8e9ae"
                   "82ae43d3",
                   headers),
            HpackDecodeResult::Ok);
  EXPECT_EQ(headers, ResponseOne());

  EXPECT_EQ(Decode(decoder, "4883640effc1c0bf", headers),
            HpackDecodeResult::Ok);
  EXPECT_EQ(headers, ResponseTwo());

  EXPECT_EQ(Decode(decoder,
                   "88c16196d07abe941054d444a8200595040b8166e084a62d1b"
                   "ffc05a839bd9ab77ad94e7821dd7f2e6c7b335dfdfcd5b3960d5"
                   "af27087f3672c1ab270fb5291f9587316065c003ed4ee5b1063d"
                   "5007",
                   headers),
            HpackDecodeResult::Ok);
  EXPECT_EQ(headers, ResponseThree());
}

/** @brief Checks every static-table entry through an indexed representation. */
TEST(Hpack, StaticTable) {
  const HpackHeaders expected = Headers({
      {":authority", ""},
      {":method", "GET"},
      {":method", "POST"},
      {":path", "/"},
      {":path", "/index.html"},
      {":scheme", "http"},
      {":scheme", "https"},
      {":status", "200"},
      {":status", "204"},
      {":status", "206"},
      {":status", "304"},
      {":status", "400"},
      {":status", "404"},
      {":status", "500"},
      {"accept-charset", ""},
      {"accept-encoding", "gzip, deflate"},
      {"accept-language", ""},
      {"accept-ranges", ""},
      {"accept", ""},
      {"access-control-allow-origin", ""},
      {"age", ""},
      {"allow", ""},
      {"authorization", ""},
      {"cache-control", ""},
      {"content-disposition", ""},
      {"content-encoding", ""},
      {"content-language", ""},
      {"content-length", ""},
      {"content-location", ""},
      {"content-range", ""},
      {"content-type", ""},
      {"cookie", ""},
      {"date", ""},
      {"etag", ""},
      {"expect", ""},
      {"expires", ""},
      {"from", ""},
      {"host", ""},
      {"if-match", ""},
      {"if-modified-since", ""},
      {"if-none-match", ""},
      {"if-range", ""},
      {"if-unmodified-since", ""},
      {"last-modified", ""},
      {"link", ""},
      {"location", ""},
      {"max-forwards", ""},
      {"proxy-authenticate", ""},
      {"proxy-authorization", ""},
      {"range", ""},
      {"referer", ""},
      {"refresh", ""},
      {"retry-after", ""},
      {"server", ""},
      {"set-cookie", ""},
      {"strict-transport-security", ""},
      {"transfer-encoding", ""},
      {"user-agent", ""},
      {"vary", ""},
      {"via", ""},
      {"www-authenticate", ""},
  });

  std::vector<std::uint8_t> block;
  for (std::uint8_t index = 1; index <= 61; ++index) {
    block.push_back(static_cast<std::uint8_t>(0x80U | index));
  }

  HpackDecoder decoder;
  HpackHeaders headers;
  EXPECT_EQ(decoder.decode(block, headers, 1U << 20U),
            HpackDecodeResult::Ok);
  EXPECT_EQ(headers, expected);
}

/** @brief Checks size updates, eviction, and the protocol capacity bound. */
TEST(Hpack, DynamicTableSizeUpdates) {
  HpackHeaders headers;

  HpackDecoder zero(4096);
  EXPECT_EQ(Decode(zero, "204001610162", headers), HpackDecodeResult::Ok);
  EXPECT_EQ(headers, Headers({{"a", "b"}}));
  // The entry was too large for a zero-capacity table and was not inserted.
  EXPECT_EQ(Decode(zero, "be", headers), HpackDecodeResult::CompressionError);

  HpackDecoder restored(4096);
  EXPECT_EQ(Decode(restored, "3fe11f4001610162", headers),
            HpackDecodeResult::Ok);
  EXPECT_EQ(Decode(restored, "be", headers), HpackDecodeResult::Ok);
  EXPECT_EQ(headers, Headers({{"a", "b"}}));

  HpackDecoder bounded(4096);
  // 4097 exceeds the default SETTINGS_HEADER_TABLE_SIZE maximum.
  EXPECT_EQ(Decode(bounded, "3fe21f", headers),
            HpackDecodeResult::CompressionError);

  HpackDecoder late(4096);
  // Indexed :method GET followed by a size update is not block-leading.
  EXPECT_EQ(Decode(late, "8220", headers),
            HpackDecodeResult::CompressionError);
}

/** @brief Checks that an over-limit list still updates the compression state. */
TEST(Hpack, HeaderListLimitKeepsState) {
  HpackDecoder decoder;
  HpackHeaders headers;

  // The first request costs 42 + 43 + 38 + 57 = 180 accounting octets.
  EXPECT_EQ(Decode(decoder, "828684410f7777772e6578616d706c652e636f6d",
                   headers, 100),
            HpackDecodeResult::HeaderListTooLarge);

  // :authority was inserted before the limit was crossed, so dynamic index 62
  // remains usable even though the caller discarded the oversized list.
  EXPECT_EQ(Decode(decoder, "be", headers, 100), HpackDecodeResult::Ok);
  EXPECT_EQ(headers, Headers({{":authority", "www.example.com"}}));

  HpackDecoder exact;
  EXPECT_EQ(Decode(exact, "82", headers, 42), HpackDecodeResult::Ok);
  EXPECT_EQ(headers, Headers({{":method", "GET"}}));
  EXPECT_EQ(Decode(exact, "82", headers, 41),
            HpackDecodeResult::HeaderListTooLarge);
}

/** @brief Checks indexed fields still validate past the list limit. */
TEST(Hpack, HeaderListLimitStillValidates) {
  HpackDecoder decoder;
  HpackHeaders headers;

  // The first indexed field crosses the limit; the zero index that follows is
  // still a fatal compression error rather than a skipped field.
  EXPECT_EQ(Decode(decoder, "8280", headers, 1),
            HpackDecodeResult::CompressionError);
}

/** @brief Checks an empty block, including a zero header-list limit. */
TEST(Hpack, EmptyBlock) {
  HpackDecoder decoder;
  HpackHeaders headers;

  EXPECT_EQ(Decode(decoder, "", headers, 0), HpackDecodeResult::Ok);
  EXPECT_TRUE(headers.empty());
}

/** @brief Checks multi-octet dynamic indices and exact-capacity retention. */
TEST(Hpack, LargeDynamicIndex) {
  HpackDecoder decoder;
  HpackHeaders headers;
  std::vector<std::uint8_t> block;
  for (int count = 0; count < 67; ++count) {
    const std::uint8_t field[] = {0x40, 0x01, 'a', 0x01, 'b'};
    block.insert(block.end(), std::begin(field), std::end(field));
  }

  EXPECT_EQ(decoder.decode(block, headers, 1U << 20U),
            HpackDecodeResult::Ok);
  EXPECT_EQ(headers.size(), 67U);

  // Index 128 is the oldest of 67 entries. The 7-bit prefix overflows, so the
  // index is encoded as 0xff 0x01.
  const std::vector<std::uint8_t> indexed = {0xff, 0x01};
  EXPECT_EQ(decoder.decode(indexed, headers, 1U << 20U),
            HpackDecodeResult::Ok);
  EXPECT_EQ(headers, Headers({{"a", "b"}}));
}

/** @brief Checks that an entry larger than the table clears it. */
TEST(Hpack, OversizedEntryClearsTable) {
  HpackDecoder decoder(256);
  HpackHeaders headers;

  EXPECT_EQ(Decode(decoder, "4001610162", headers), HpackDecodeResult::Ok);
  EXPECT_EQ(headers, Headers({{"a", "b"}}));

  // Incremental literal "a" with a 300-octet value costs 333 accounting
  // octets, more than the 256-octet capacity.
  std::vector<std::uint8_t> block = {0x40, 0x01, 'a', 0x7f, 0xad, 0x01};
  block.insert(block.end(), 300, static_cast<std::uint8_t>('v'));
  EXPECT_EQ(decoder.decode(block, headers, 1U << 20U),
            HpackDecodeResult::Ok);
  ASSERT_EQ(headers.size(), 1U);
  EXPECT_EQ(headers.front().first, "a");
  EXPECT_EQ(headers.front().second, std::string(300, 'v'));

  // Both the old "a: b" entry and the oversized insertion are gone.
  EXPECT_EQ(Decode(decoder, "be", headers), HpackDecodeResult::CompressionError);
}

/** @brief Checks valid Huffman strings, including legal EOS padding. */
TEST(Hpack, HuffmanPaddingValid) {
  HpackDecoder decoder;
  HpackHeaders headers;

  // "1f" is the 5-bit code for 'a' followed by three legal one-bit pad bits.
  EXPECT_EQ(Decode(decoder, "000178811f", headers), HpackDecodeResult::Ok);
  EXPECT_EQ(headers, Headers({{"x", "a"}}));

  // An empty Huffman string is valid.
  EXPECT_EQ(Decode(decoder, "00017880", headers), HpackDecodeResult::Ok);
  EXPECT_EQ(headers, Headers({{"x", ""}}));
}

/** @brief Checks every legal EOS-prefix padding length across nibble states. */
TEST(Hpack, HuffmanPaddingLengths) {
  HpackDecoder decoder;
  HpackHeaders headers;
  const std::pair<const char*, const char*> cases[] = {
      {"00017881e9", "j"},    // 1 pad bit
      {"000178818f", "b"},    // 2 pad bits
      {"000178811f", "a"},    // 3 pad bits
      {"000178821f4f", "aj"}, // 4 pad bits
      {"000178821c7f", "ab"}, // 5 pad bits
      {"00017882fe3f", "!"},  // 6 pad bits
      {"00017883e9fc7f", "j!"}, // 7 pad bits
  };
  for (const auto& [block, expected] : cases) {
    EXPECT_EQ(Decode(decoder, block, headers), HpackDecodeResult::Ok)
        << block;
    EXPECT_EQ(headers, Headers({{"x", expected}})) << block;
  }
}

/** @brief Checks long Huffman values and all 256 symbol values. */
TEST(Hpack, HuffmanLongAndAllSymbols) {
  HpackDecoder decoder;
  HpackHeaders headers;

  // "the quick brown fox jumps over the lazy dog 0123456789"
  EXPECT_EQ(Decode(decoder,
                   "000178a84ce553b5a6275523b0fe2a5253f953a5b4d6850fdcb6"
                   "2899caa503f7e9490f3280089969b71d79ff",
                   headers),
            HpackDecodeResult::Ok);
  EXPECT_EQ(headers,
            Headers({{"x", "the quick brown fox jumps over the lazy dog "
                           "0123456789"}}));

  // Every octet value, including 20..30-bit codes, in one Huffman string.
  EXPECT_EQ(Decode(decoder,
                   "000178ffc803ffc7fffd8fffffe2fffffe3fffffe4fffffe5fffffe6"
                   "fffffe7fffffe8ffffeafffffff3fffffa7fffffabffffffdfffffebf"
                   "ffffecfffffedfffffeefffffefffffff0ffffff1ffffff2fffffffbff"
                   "fffcffffffd3fffffd7fffffdbfffffdffffffe3fffffe7fffffebffff"
                   "fed4fe3f9ffaffcabf1febfafefe7fdfd2cbb00089969b71d79fb9f7"
                   "fff20ffbff3ff50ddbd7f061c58f265cd9f469d5af66dddbf871e5f9"
                   "cff7ff7fffc3ff9ffe45fff4719242cb34e6e9d68a6a3d7dac426def"
                   "e3cfaf7fffbfe7ffbffdffffffcfffe6ffff4bfff9ffffa3fffd3fff"
                   "f53fffd5ffffb3fffeb7fffdaffffb7ffff73fffeeffffdeffffebff"
                   "ffbfffffd9ffffdbfffebffffe0ffffeeffffc3ffff8bffff1ffffe4f"
                   "ffee7fffb1ffff97fffd9ffffcdffff9fffffbffffdafffeeffff4ff"
                   "ffb7fffee7fffe8ffffd3fffdeffffd5fffeeffffbdffffe1fffdffff"
                   "f7fffff5ffffecffff07fff87fffe0ffff17fffedffff87ffff77fffe"
                   "ffffeaffff8bfffe3ffff93ffff87fffcbffff37ffff1fffff83ffff"
                   "e1fffebfffe3ffff3fffff2ffffa3ffffd9fffff17ffffc7fffff27ff"
                   "ffdefffffbffffff2fffff8fffffb7fff97fff8fffffe6fffffc1ffff"
                   "f87ffffe7fffffc5ffffe5fffe4ffff2fffffd1fffff4ffffffefffff"
                   "e3fffffc9fffff97fffb3ffffcffffb7fffcdffff4ffff9ffffd1fff"
                   "fcffffeaffffafffffddffffeffffff4fffff5fffffabffffa7ffffd7"
                   "fffff9bffffecfffffb7fffff3fffffe8fffffd3fffffabfffff5ffff"
                   "fff7ffffecfffffdbfffffbbfffff7ffffff0fffffbbf",
                   headers),
            HpackDecodeResult::Ok);
  ASSERT_EQ(headers.size(), 1U);
  EXPECT_EQ(headers[0].first, "x");
  std::string all_bytes;
  for (int value = 0; value < 256; ++value) {
    all_bytes.push_back(static_cast<char>(value));
  }
  EXPECT_EQ(headers[0].second, all_bytes);
}

/** @brief Checks EOS and padding rejection in Huffman string literals. */
TEST(Hpack, HuffmanErrors) {
  HpackDecoder decoder;
  HpackHeaders headers;

  // Four all-ones octets contain the 30-bit EOS symbol.
  EXPECT_EQ(Decode(decoder, "00017884ffffffff", headers),
            HpackDecodeResult::CompressionError);

  // Eight all-ones bits are padding longer than the seven-bit limit.
  EXPECT_EQ(Decode(decoder, "00017881ff", headers),
            HpackDecodeResult::CompressionError);

  // "00" completes '0' (00000) and leaves non-EOS padding 000.
  EXPECT_EQ(Decode(decoder, "0001788100", headers),
            HpackDecodeResult::CompressionError);

  // Non-all-ones three-bit tails after '0' are also rejected.
  EXPECT_EQ(Decode(decoder, "0001788101", headers),
            HpackDecodeResult::CompressionError);
  EXPECT_EQ(Decode(decoder, "0001788106", headers),
            HpackDecodeResult::CompressionError);
}

/** @brief Checks malformed indices, prefixes, and truncated literals. */
TEST(Hpack, MalformedBlocks) {
  HpackDecoder decoder;
  HpackHeaders headers;

  EXPECT_EQ(Decode(decoder, "80", headers),
            HpackDecodeResult::CompressionError); // index zero
  EXPECT_EQ(Decode(decoder, "be", headers),
            HpackDecodeResult::CompressionError); // index 62 with empty table
  EXPECT_EQ(Decode(decoder, "ff", headers),
            HpackDecodeResult::CompressionError); // index 127
  EXPECT_EQ(Decode(decoder, "40", headers),
            HpackDecodeResult::CompressionError); // missing literal name
  EXPECT_EQ(Decode(decoder, "400161", headers),
            HpackDecodeResult::CompressionError); // missing literal value
  EXPECT_EQ(Decode(decoder, "000561", headers),
            HpackDecodeResult::CompressionError); // truncated string
  EXPECT_EQ(Decode(decoder, "00ffffffffffffffffffffffffffffffffffff",
                   headers),
            HpackDecodeResult::CompressionError); // unbounded/overflowing length
}

/** @brief Checks duplicate entries are legal in the dynamic table. */
TEST(Hpack, DuplicateDynamicEntries) {
  HpackDecoder decoder;
  HpackHeaders headers;

  EXPECT_EQ(Decode(decoder, "40016101624001610162", headers),
            HpackDecodeResult::Ok);
  EXPECT_EQ(headers, Headers({{"a", "b"}, {"a", "b"}}));

  // Newest duplicate is index 62; the previous identical entry is index 63.
  EXPECT_EQ(Decode(decoder, "bebf", headers), HpackDecodeResult::Ok);
  EXPECT_EQ(headers, Headers({{"a", "b"}, {"a", "b"}}));
}

/** @brief Checks encoder integer boundaries and exact output sizing. */
TEST(Hpack, EncodeIntegerBoundaries) {
  {
    const std::string value(126, 'v');
    const std::vector<std::uint8_t> encoded =
        ronfire::encode_hpack(Headers({{"x", value}}));
    ASSERT_EQ(encoded.size(), 1U + 2U + 1U + 126U);
    EXPECT_EQ(encoded[0], 0x00U);
    EXPECT_EQ(encoded[1], 0x01U);
    EXPECT_EQ(encoded[2], static_cast<std::uint8_t>('x'));
    EXPECT_EQ(encoded[3], 0x7eU);
    EXPECT_EQ(encoded[4], static_cast<std::uint8_t>('v'));
    EXPECT_EQ(encoded.back(), static_cast<std::uint8_t>('v'));
  }
  {
    const std::string value(127, 'v');
    const std::vector<std::uint8_t> encoded =
        ronfire::encode_hpack(Headers({{"x", value}}));
    ASSERT_EQ(encoded.size(), 1U + 2U + 2U + 127U);
    EXPECT_EQ(encoded[3], 0x7fU);
    EXPECT_EQ(encoded[4], 0x00U);
    EXPECT_EQ(encoded[5], static_cast<std::uint8_t>('v'));
    EXPECT_EQ(encoded.back(), static_cast<std::uint8_t>('v'));
  }
  {
    const std::string value(128, 'v');
    const std::vector<std::uint8_t> encoded =
        ronfire::encode_hpack(Headers({{"x", value}}));
    ASSERT_EQ(encoded.size(), 1U + 2U + 2U + 128U);
    EXPECT_EQ(encoded[3], 0x7fU);
    EXPECT_EQ(encoded[4], 0x01U);
    EXPECT_EQ(encoded[5], static_cast<std::uint8_t>('v'));
    EXPECT_EQ(encoded.back(), static_cast<std::uint8_t>('v'));
  }
  {
    const std::string value(16384, 'v');
    const std::vector<std::uint8_t> encoded =
        ronfire::encode_hpack(Headers({{"x", value}}));
    ASSERT_EQ(encoded.size(), 1U + 2U + 3U + 16384U);
    EXPECT_EQ(encoded[3], 0x7fU);
    EXPECT_EQ(encoded[4], 0x81U);
    EXPECT_EQ(encoded[5], 0x7fU);
    EXPECT_EQ(encoded[6], static_cast<std::uint8_t>('v'));
    EXPECT_EQ(encoded.back(), static_cast<std::uint8_t>('v'));
  }
}

/** @brief Checks encoder round trips, long lengths, and byte transparency. */
TEST(Hpack, EncodeRoundTrip) {
  const std::string long_value(300, 'v');
  const std::string binary_value("\x00\x01\x7f\x80\xff", 5);
  const HpackHeaders input = Headers({
      {":method", "GET"},
      {":path", "/index.html"},
      {"custom-key", "custom-value"},
      {"x-empty", ""},
      {"x-long", long_value},
      {"x-binary", binary_value},
  });

  const std::vector<std::uint8_t> encoded = ronfire::encode_hpack(input);
  ASSERT_FALSE(encoded.empty());
  EXPECT_EQ(encoded.front(), 0x00U); // literal without indexing, new name

  HpackDecoder decoder;
  HpackHeaders decoded;
  EXPECT_EQ(decoder.decode(encoded, decoded, 1U << 20U),
            HpackDecodeResult::Ok);
  EXPECT_EQ(decoded, input);

  EXPECT_TRUE(ronfire::encode_hpack(HpackHeaders{}).empty());
}

}  // namespace
