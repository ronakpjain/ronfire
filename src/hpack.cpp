/** @file hpack.cpp @brief RFC 7541 HPACK decoder and literal encoder. */

#include "hpack.h"

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <limits>
#include <stdexcept>
#include <string_view>
#include <utility>
#include <vector>

namespace ronfire {
namespace {

constexpr std::size_t kEntryOverhead = 32; ///< RFC 7541 per-entry cost beyond name and value bytes.
constexpr std::size_t kDefaultDynamicTableSize = 4096; ///< Initial decoder table budget in bytes.
constexpr int kHuffmanEos = 256; ///< Reserved symbol forbidden within a string.
constexpr int kMaxHuffmanBits = 30; ///< Longest code in the HPACK alphabet.

/** @brief One row of the RFC 7541 Appendix A static table. */
struct StaticTableEntry {
  std::string_view name; ///< Lowercase field name.
  std::string_view value; ///< Preset value, possibly empty.
};

/**
 * @brief The 61-entry static table, addressed by index - 1.
 *
 * RFC 7541 Appendix A is immutable and shared by all HPACK contexts. Dynamic
 * indices 62 and above are offset by this table's size.
 */
constexpr std::array<StaticTableEntry, 61> kStaticTable = {{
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
}};

/** @brief One row of the RFC 7541 Appendix B Huffman table. */
struct HuffmanCode {
  std::uint32_t code; ///< Code aligned to its least-significant bit.
  std::uint8_t bits;  ///< Number of significant bits in @c code.
};

/**
 * @brief Huffman codes for symbols 0..255 plus EOS at index 256.
 *
 * Codes are stored right-aligned in an integer (`code`) with their length in
 * `bits`, exactly as listed in RFC 7541 Appendix B. The longest symbol is 30
 * bits; EOS is 30 set bits and is never valid inside a string literal.
 */
constexpr std::array<HuffmanCode, 257> kHuffmanCodes = {{
    {0x1ff8U, 13},     {0x7fffd8U, 23},   {0xfffffe2U, 28},
    {0xfffffe3U, 28},  {0xfffffe4U, 28},  {0xfffffe5U, 28},
    {0xfffffe6U, 28},  {0xfffffe7U, 28},  {0xfffffe8U, 28},
    {0xffffeaU, 24},   {0x3ffffffcU, 30}, {0xfffffe9U, 28},
    {0xfffffeaU, 28},  {0x3ffffffdU, 30}, {0xfffffebU, 28},
    {0xfffffecU, 28},  {0xfffffedU, 28},  {0xfffffeeU, 28},
    {0xfffffefU, 28},  {0xffffff0U, 28},  {0xffffff1U, 28},
    {0xffffff2U, 28},  {0x3ffffffeU, 30}, {0xffffff3U, 28},
    {0xffffff4U, 28},  {0xffffff5U, 28},  {0xffffff6U, 28},
    {0xffffff7U, 28},  {0xffffff8U, 28},  {0xffffff9U, 28},
    {0xffffffaU, 28},  {0xffffffbU, 28},  {0x14U, 6},
    {0x3f8U, 10},      {0x3f9U, 10},      {0xffaU, 12},
    {0x1ff9U, 13},     {0x15U, 6},        {0xf8U, 8},
    {0x7faU, 11},      {0x3faU, 10},      {0x3fbU, 10},
    {0xf9U, 8},        {0x7fbU, 11},      {0xfaU, 8},
    {0x16U, 6},        {0x17U, 6},        {0x18U, 6},
    {0x0U, 5},         {0x1U, 5},         {0x2U, 5},
    {0x19U, 6},        {0x1aU, 6},        {0x1bU, 6},
    {0x1cU, 6},        {0x1dU, 6},        {0x1eU, 6},
    {0x1fU, 6},        {0x5cU, 7},        {0xfbU, 8},
    {0x7ffcU, 15},     {0x20U, 6},        {0xffbU, 12},
    {0x3fcU, 10},      {0x1ffaU, 13},     {0x21U, 6},
    {0x5dU, 7},        {0x5eU, 7},        {0x5fU, 7},
    {0x60U, 7},        {0x61U, 7},        {0x62U, 7},
    {0x63U, 7},        {0x64U, 7},        {0x65U, 7},
    {0x66U, 7},        {0x67U, 7},        {0x68U, 7},
    {0x69U, 7},        {0x6aU, 7},        {0x6bU, 7},
    {0x6cU, 7},        {0x6dU, 7},        {0x6eU, 7},
    {0x6fU, 7},        {0x70U, 7},        {0x71U, 7},
    {0x72U, 7},        {0xfcU, 8},        {0x73U, 7},
    {0xfdU, 8},        {0x1ffbU, 13},     {0x7fff0U, 19},
    {0x1ffcU, 13},     {0x3ffcU, 14},     {0x22U, 6},
    {0x7ffdU, 15},     {0x3U, 5},         {0x23U, 6},
    {0x4U, 5},         {0x24U, 6},        {0x5U, 5},
    {0x25U, 6},        {0x26U, 6},        {0x27U, 6},
    {0x6U, 5},         {0x74U, 7},        {0x75U, 7},
    {0x28U, 6},        {0x29U, 6},        {0x2aU, 6},
    {0x7U, 5},         {0x2bU, 6},        {0x76U, 7},
    {0x2cU, 6},        {0x8U, 5},         {0x9U, 5},
    {0x2dU, 6},        {0x77U, 7},        {0x78U, 7},
    {0x79U, 7},        {0x7aU, 7},        {0x7bU, 7},
    {0x7ffeU, 15},     {0x7fcU, 11},      {0x3ffdU, 14},
    {0x1ffdU, 13},     {0xffffffcU, 28},  {0xfffe6U, 20},
    {0x3fffd2U, 22},   {0xfffe7U, 20},    {0xfffe8U, 20},
    {0x3fffd3U, 22},   {0x3fffd4U, 22},   {0x3fffd5U, 22},
    {0x7fffd9U, 23},   {0x3fffd6U, 22},   {0x7fffdaU, 23},
    {0x7fffdbU, 23},   {0x7fffdcU, 23},   {0x7fffddU, 23},
    {0x7fffdeU, 23},   {0xffffebU, 24},   {0x7fffdfU, 23},
    {0xffffecU, 24},   {0xffffedU, 24},   {0x3fffd7U, 22},
    {0x7fffe0U, 23},   {0xffffeeU, 24},   {0x7fffe1U, 23},
    {0x7fffe2U, 23},   {0x7fffe3U, 23},   {0x7fffe4U, 23},
    {0x1fffdcU, 21},   {0x3fffd8U, 22},   {0x7fffe5U, 23},
    {0x3fffd9U, 22},   {0x7fffe6U, 23},   {0x7fffe7U, 23},
    {0xffffefU, 24},   {0x3fffdaU, 22},   {0x1fffddU, 21},
    {0xfffe9U, 20},    {0x3fffdbU, 22},   {0x3fffdcU, 22},
    {0x7fffe8U, 23},   {0x7fffe9U, 23},   {0x1fffdeU, 21},
    {0x7fffeaU, 23},   {0x3fffddU, 22},   {0x3fffdeU, 22},
    {0xfffff0U, 24},   {0x1fffdfU, 21},   {0x3fffdfU, 22},
    {0x7fffebU, 23},   {0x7fffecU, 23},   {0x1fffe0U, 21},
    {0x1fffe1U, 21},   {0x3fffe0U, 22},   {0x1fffe2U, 21},
    {0x7fffedU, 23},   {0x3fffe1U, 22},   {0x7fffeeU, 23},
    {0x7fffefU, 23},   {0xfffeaU, 20},    {0x3fffe2U, 22},
    {0x3fffe3U, 22},   {0x3fffe4U, 22},   {0x7ffff0U, 23},
    {0x3fffe5U, 22},   {0x3fffe6U, 22},   {0x7ffff1U, 23},
    {0x3ffffe0U, 26},  {0x3ffffe1U, 26},  {0xfffebU, 20},
    {0x7fff1U, 19},    {0x3fffe7U, 22},   {0x7ffff2U, 23},
    {0x3fffe8U, 22},   {0x1ffffecU, 25},  {0x3ffffe2U, 26},
    {0x3ffffe3U, 26},  {0x3ffffe4U, 26},  {0x7ffffdeU, 27},
    {0x7ffffdfU, 27},  {0x3ffffe5U, 26},  {0xfffff1U, 24},
    {0x1ffffedU, 25},  {0x7fff2U, 19},    {0x1fffe3U, 21},
    {0x3ffffe6U, 26},  {0x7ffffe0U, 27},  {0x7ffffe1U, 27},
    {0x3ffffe7U, 26},  {0x7ffffe2U, 27},  {0xfffff2U, 24},
    {0x1fffe4U, 21},   {0x1fffe5U, 21},   {0x3ffffe8U, 26},
    {0x3ffffe9U, 26},  {0xffffffdU, 28},  {0x7ffffe3U, 27},
    {0x7ffffe4U, 27},  {0x7ffffe5U, 27},  {0xfffecU, 20},
    {0xfffff3U, 24},   {0xfffedU, 20},    {0x1fffe6U, 21},
    {0x3fffe9U, 22},   {0x1fffe7U, 21},   {0x1fffe8U, 21},
    {0x7ffff3U, 23},   {0x3fffeaU, 22},   {0x3fffebU, 22},
    {0x1ffffeeU, 25},  {0x1ffffefU, 25},  {0xfffff4U, 24},
    {0xfffff5U, 24},   {0x3ffffeaU, 26},  {0x7ffff4U, 23},
    {0x3ffffebU, 26},  {0x7ffffe6U, 27},  {0x3ffffecU, 26},
    {0x3ffffedU, 26},  {0x7ffffe7U, 27},  {0x7ffffe8U, 27},
    {0x7ffffe9U, 27},  {0x7ffffeaU, 27},  {0x7ffffebU, 27},
    {0xffffffeU, 28},  {0x7ffffecU, 27},  {0x7ffffedU, 27},
    {0x7ffffeeU, 27},  {0x7ffffefU, 27},  {0x7fffff0U, 27},
    {0x3ffffeeU, 26},  {0x3fffffffU, 30},
}};

/** @brief Binary tree node used to decode the static Huffman code. */
struct HuffmanNode {
  int child[2] = {-1, -1}; ///< Child node indexes, or -1.
  int symbol = -1;         ///< Symbol index for a leaf, or -1.
};

/** @brief One four-bit transition in the Huffman decoding state machine. */
struct HuffmanTransition {
  std::uint16_t next; ///< Tree node after consuming the nibble.
  std::int16_t symbol; ///< Decoded symbol, or a kHuffman* sentinel.
};

/// Transition without a completed symbol.
constexpr std::int16_t kHuffmanNoSymbol = -1;
/// Invalid Huffman transition.
constexpr std::int16_t kHuffmanInvalid = -2;

/** @brief Immutable Huffman decoding tree plus its nibble lookup table. */
struct HuffmanDecoder {
  std::vector<HuffmanNode> tree;           ///< Prefix tree rooted at node zero.
  std::vector<HuffmanTransition> table;    ///< Node x 16 nibble transitions.
  std::vector<std::uint8_t> padding_depth; ///< Valid EOS-prefix padding depth.
};

/**
 * @brief Builds the Huffman decoding tables exactly once.
 *
 * The nibble table turns eight input bits into two table lookups instead of
 * eight tree walks. Each nibble can complete at most one symbol because the
 * shortest HPACK code is five bits, so one output symbol and the next state
 * fully describe every transition. EOS and missing branches map to
 * kHuffmanInvalid.
 *
 * @return Immutable decoder state with the root at index zero.
 */
const HuffmanDecoder& huffman_decoder() {
  static const HuffmanDecoder decoder = [] {
    HuffmanDecoder built;
    std::vector<std::uint8_t> depths;
    built.tree.emplace_back();
    depths.push_back(0);
    for (std::size_t symbol = 0; symbol < kHuffmanCodes.size(); ++symbol) {
      const HuffmanCode& code = kHuffmanCodes[symbol];
      std::size_t node = 0;
      for (int bit = static_cast<int>(code.bits) - 1; bit >= 0; --bit) {
        const int branch = static_cast<int>((code.code >> bit) & 1U);
        int child = built.tree[node].child[branch];
        if (child < 0) {
          child = static_cast<int>(built.tree.size());
          built.tree[node].child[branch] = child;
          // Growing may reallocate, so the child index is copied locally
          // instead of holding a reference into the tree.
          built.tree.emplace_back();
          depths.push_back(static_cast<std::uint8_t>(depths[node] + 1));
        }
        node = static_cast<std::size_t>(child);
      }
      built.tree[node].symbol = static_cast<int>(symbol);
    }

    const std::size_t node_count = built.tree.size();
    built.table.resize(node_count * 16);
    for (std::size_t start = 0; start < node_count; ++start) {
      for (int nibble = 0; nibble < 16; ++nibble) {
        HuffmanTransition transition{
            static_cast<std::uint16_t>(start), kHuffmanNoSymbol};
        std::size_t node = start;
        int bits = depths[start];
        bool invalid = false;
        bool emitted = false;
        for (int shift = 3; shift >= 0; --shift) {
          const int branch = (nibble >> shift) & 1;
          const int child = built.tree[node].child[branch];
          if (child < 0) {
            invalid = true;
            break;
          }
          node = static_cast<std::size_t>(child);
          ++bits;
          if (bits > kMaxHuffmanBits) {
            invalid = true;
            break;
          }
          const int symbol = built.tree[node].symbol;
          if (symbol < 0) continue;
          if (symbol == kHuffmanEos || emitted) {
            invalid = true;
            break;
          }
          transition.symbol = static_cast<std::int16_t>(symbol);
          emitted = true;
          node = 0;
          bits = 0;
        }
        if (invalid) {
          transition.symbol = kHuffmanInvalid;
          transition.next = 0;
        } else {
          transition.next = static_cast<std::uint16_t>(node);
        }
        built.table[start * 16 + static_cast<std::size_t>(nibble)] = transition;
      }
    }

    // RFC 7541 Section 5.2 permits only a 1..7 bit all-ones tail, which is a
    // prefix of the EOS code. Record which tree nodes correspond to those
    // legal tail lengths.
    built.padding_depth.assign(node_count, 0);
    std::size_t node = 0;
    for (int depth = 1; depth <= 7; ++depth) {
      const int child = built.tree[node].child[1];
      if (child < 0) break;
      node = static_cast<std::size_t>(child);
      if (built.tree[node].symbol >= 0) break;
      built.padding_depth[node] = static_cast<std::uint8_t>(depth);
    }
    return built;
  }();
  return decoder;
}

/**
 * @brief Decodes one RFC 7541 Huffman string with padding validation.
 *
 * Input octets are consumed two nibbles at a time through the lookup table.
 * Every complete symbol is emitted immediately; symbol 256 (EOS) is rejected.
 * After the last octet the remaining bits must be an incomplete code no longer
 * than 7 bits and must consist entirely of ones, the most-significant prefix
 * of the EOS code (RFC 7541 Section 5.2). Any other tail, an 8-bit-or-longer
 * tail, an invalid branch, or an embedded EOS returns false.
 *
 * @param encoded Huffman-coded octets.
 * @param out Receives decoded octets, cleared first.
 * @return False for EOS, invalid padding, or an invalid code.
 */
bool decode_huffman(std::span<const std::uint8_t> encoded, std::string& out) {
  const HuffmanDecoder& decoder = huffman_decoder();
  const HuffmanTransition* table = decoder.table.data();
  out.clear();
  if (encoded.empty()) return true;
  if (encoded.size() <= std::numeric_limits<std::size_t>::max() / 8) {
    out.reserve(encoded.size() * 8 / 5 + 1);
  }
  std::size_t node = 0;

  for (const std::uint8_t byte : encoded) {
    const HuffmanTransition& high =
        table[(node << 4) | static_cast<std::size_t>(byte >> 4)];
    if (high.symbol == kHuffmanInvalid) return false;
    if (high.symbol >= 0) {
      out.push_back(static_cast<char>(static_cast<unsigned char>(high.symbol)));
    }
    node = high.next;

    const HuffmanTransition& low =
        table[(node << 4) | static_cast<std::size_t>(byte & 0x0fU)];
    if (low.symbol == kHuffmanInvalid) return false;
    if (low.symbol >= 0) {
      out.push_back(static_cast<char>(static_cast<unsigned char>(low.symbol)));
    }
    node = low.next;
  }

  if (node == 0) return true;
  return decoder.padding_depth[node] != 0;
}

/**
 * @brief Decodes an HPACK variable-length integer.
 *
 * The first octet contributes @p prefix_bits value bits. If all of them are
 * set, base-128 continuation octets follow, least-significant group first.
 * The accumulation is checked against @p max_value before each shift so that a
 * long run of continuation octets cannot overflow, and a value above the
 * caller's limit is rejected rather than wrapped. This implements RFC 7541
 * Section 5.1 while enforcing the implementation limits required by
 * Section 7.4.
 *
 * @param block Source block.
 * @param pos Read cursor, advanced on success.
 * @param prefix_bits Number of integer bits in the first octet.
 * @param max_value Largest accepted value.
 * @param out Receives the decoded value.
 * @return False for truncation, overflow, or a value above @p max_value.
 */
bool decode_integer(std::span<const std::uint8_t> block, std::size_t& pos,
                    int prefix_bits, std::uint64_t max_value,
                    std::uint64_t& out) {
  if (pos >= block.size()) return false;

  const std::uint64_t prefix_max =
      (std::uint64_t{1} << prefix_bits) - 1U;
  std::uint64_t value =
      static_cast<std::uint64_t>(block[pos]) & prefix_max;
  ++pos;
  if (value < prefix_max) {
    if (value > max_value) return false;
    out = value;
    return true;
  }

  int shift = 0;
  while (true) {
    if (pos >= block.size()) return false;
    const std::uint8_t byte = block[pos];
    ++pos;
    const std::uint64_t chunk = static_cast<std::uint64_t>(byte & 0x7fU);
    if (shift >= 64 || value > max_value) return false;
    const std::uint64_t room = max_value - value;
    if (chunk > (room >> shift)) return false;
    value += chunk << shift;
    if ((byte & 0x80U) == 0) break;
    shift += 7;
    if (shift >= 64) return false;
  }

  out = value;
  return true;
}

/**
 * @brief Decodes one HPACK string literal.
 *
 * The high bit selects Huffman coding and the 7-bit prefix carries the encoded
 * byte count. The length is limited to the bytes actually remaining in the
 * block before any buffer is sized, bounding allocation by the input size.
 * Raw strings are copied verbatim; Huffman strings are validated fully by
 * #decode_huffman.
 *
 * @param block Source block.
 * @param pos Read cursor, advanced on success.
 * @param out Receives the raw or Huffman-decoded string.
 * @return False for an invalid length or Huffman payload.
 */
bool decode_string(std::span<const std::uint8_t> block, std::size_t& pos,
                   std::string& out) {
  if (pos >= block.size()) return false;
  const bool huffman = (block[pos] & 0x80U) != 0;
  std::uint64_t length = 0;
  if (!decode_integer(block, pos, 7,
                      static_cast<std::uint64_t>(block.size()), length)) {
    return false;
  }
  if (length > block.size() - pos) return false;

  const std::size_t size = static_cast<std::size_t>(length);
  const std::span<const std::uint8_t> data = block.subspan(pos, size);
  pos += size;
  if (huffman) return decode_huffman(data, out);

  out.clear();
  if (!data.empty()) {
    out.assign(reinterpret_cast<const char*>(data.data()), data.size());
  }
  return true;
}

/**
 * @brief Checked size addition.
 * @param a First addend.
 * @param b Second addend.
 * @param out Receives the sum on success.
 * @return False when the sum does not fit in size_t.
 */
bool add_size(std::size_t a, std::size_t b, std::size_t& out) {
  if (a > std::numeric_limits<std::size_t>::max() - b) return false;
  out = a + b;
  return true;
}

/**
 * @brief Computes the RFC 7541 header-list entry size.
 * @param name Decoded header name.
 * @param value Decoded header value.
 * @param out Receives name length + value length + 32.
 * @return False when the entry size is not representable.
 */
bool compute_entry_size(std::string_view name, std::string_view value,
                        std::size_t& out) {
  std::size_t joined = 0;
  if (!add_size(name.size(), value.size(), joined)) return false;
  return add_size(joined, kEntryOverhead, out);
}

/**
 * @brief Computes the octet length of an HPACK variable-length integer.
 * @param value Value to encode.
 * @param prefix_bits Number of integer bits in the first octet.
 * @return Number of octets the encoding occupies.
 */
std::size_t encoded_integer_size(std::uint64_t value, int prefix_bits) {
  const std::uint64_t prefix_max =
      (std::uint64_t{1} << prefix_bits) - 1U;
  if (value < prefix_max) return 1;
  value -= prefix_max;
  std::size_t size = 2;
  while (value >= 128U) {
    value /= 128U;
    ++size;
  }
  return size;
}

/**
 * @brief Writes an HPACK integer with a caller-supplied pattern byte.
 * @param out Destination cursor, advanced past the encoded octets.
 * @param pattern High bits of the first octet.
 * @param prefix_bits Number of integer bits in the first octet.
 * @param value Value to encode.
 * @return Updated destination cursor.
 */
std::uint8_t* write_integer(std::uint8_t* out, std::uint8_t pattern,
                            int prefix_bits, std::uint64_t value) {
  const std::uint64_t prefix_max =
      (std::uint64_t{1} << prefix_bits) - 1U;
  if (value < prefix_max) {
    *out++ = static_cast<std::uint8_t>(pattern | value);
    return out;
  }

  *out++ = static_cast<std::uint8_t>(pattern | prefix_max);
  value -= prefix_max;
  while (value >= 128U) {
    *out++ = static_cast<std::uint8_t>((value & 0x7fU) | 0x80U);
    value >>= 7U;
  }
  *out++ = static_cast<std::uint8_t>(value);
  return out;
}

/**
 * @brief Appends an uncompressed HPACK string literal to a sized buffer.
 * @param out Destination cursor, advanced past the encoded string.
 * @param value String octets.
 * @return Updated destination cursor.
 */
std::uint8_t* write_string(std::uint8_t* out, std::string_view value) {
  out = write_integer(out, 0x00U, 7, static_cast<std::uint64_t>(value.size()));
  if (!value.empty()) {
    std::memcpy(out, value.data(), value.size());
    out += value.size();
  }
  return out;
}

}  // namespace

HpackDecoder::HpackDecoder() : HpackDecoder(kDefaultDynamicTableSize) {}

HpackDecoder::HpackDecoder(std::size_t max_dynamic_table_size)
    : max_dynamic_size_(max_dynamic_table_size),
      allowed_dynamic_size_(max_dynamic_table_size) {}

bool HpackDecoder::resolve_name(std::uint64_t index,
                                std::string& name) const {
  if (index == 0) return false;

  if (index <= kStaticTable.size()) {
    const StaticTableEntry& entry =
        kStaticTable[static_cast<std::size_t>(index - 1)];
    name.assign(entry.name);
    return true;
  }

  const std::uint64_t dynamic_index =
      index - static_cast<std::uint64_t>(kStaticTable.size()) - 1U;
  if (dynamic_index >= dynamic_.size()) return false;
  name = dynamic_[static_cast<std::size_t>(dynamic_index)].name;
  return true;
}

void HpackDecoder::insert_dynamic(std::string name, std::string value,
                                  std::size_t size) {
  if (size > max_dynamic_size_) {
    // RFC 7541 Section 4.4: an oversized insertion empties the table and the
    // new entry is not added. It is not a decoding error.
    dynamic_.clear();
    dynamic_size_ = 0;
    return;
  }

  // Evict oldest entries first. The subtraction is safe because size fits.
  while (!dynamic_.empty() && dynamic_size_ > max_dynamic_size_ - size) {
    dynamic_size_ -= dynamic_.back().size;
    dynamic_.pop_back();
  }

  dynamic_.push_front(Entry{std::move(name), std::move(value), size});
  dynamic_size_ += size;
}

void HpackDecoder::set_dynamic_table_size(std::size_t size) {
  max_dynamic_size_ = size;
  while (!dynamic_.empty() && dynamic_size_ > max_dynamic_size_) {
    dynamic_size_ -= dynamic_.back().size;
    dynamic_.pop_back();
  }
}

HpackDecodeResult HpackDecoder::decode(std::span<const std::uint8_t> block,
                                       HpackHeaders& headers,
                                       std::size_t max_header_list_size) {
  headers.clear();
  std::size_t header_list_size = 0;
  bool header_list_too_large = false;
  bool saw_header_field = false;
  std::size_t pos = 0;

  // RFC 7541 Section 4.1: every field costs its decoded name length, value
  // length, and 32 octets of accounting overhead. Both the per-field sum and
  // the running total are checked before use. Once the limit is crossed the
  // output stops growing, but decoding continues so dynamic-table state stays
  // aligned with the peer.
  const auto count_field = [&](std::size_t entry_size) {
    if (header_list_too_large) return;
    if (entry_size > max_header_list_size ||
        header_list_size > max_header_list_size - entry_size) {
      header_list_too_large = true;
      return;
    }
    header_list_size += entry_size;
  };

  std::string name;
  std::string value;
  while (pos < block.size()) {
    const std::uint8_t first = block[pos];

    if ((first & 0xe0U) == 0x20U) {
      // Dynamic Table Size Update (001xxxxx). RFC 7541 Section 4.2 requires
      // updates at the start of the block; accepting one later would change
      // eviction semantics after fields were already emitted.
      if (saw_header_field) return HpackDecodeResult::CompressionError;
      std::uint64_t new_size = 0;
      if (!decode_integer(block, pos, 5,
                          static_cast<std::uint64_t>(allowed_dynamic_size_),
                          new_size)) {
        return HpackDecodeResult::CompressionError;
      }
      set_dynamic_table_size(static_cast<std::size_t>(new_size));
      continue;
    }

    saw_header_field = true;
    const std::uint64_t max_index =
        static_cast<std::uint64_t>(kStaticTable.size()) + dynamic_.size();

    if ((first & 0x80U) != 0) {
      // Indexed Header Field (1xxxxxxx). Copy directly from the referenced
      // table entry only when the field will be emitted, and use the stored
      // dynamic entry size instead of recomputing it from temporary strings.
      std::uint64_t index = 0;
      if (!decode_integer(block, pos, 7, max_index, index) || index == 0) {
        return HpackDecodeResult::CompressionError;
      }
      if (index <= kStaticTable.size()) {
        const StaticTableEntry& entry =
            kStaticTable[static_cast<std::size_t>(index - 1)];
        std::size_t entry_size = 0;
        if (!compute_entry_size(entry.name, entry.value, entry_size)) {
          header_list_too_large = true;
          continue;
        }
        count_field(entry_size);
        if (!header_list_too_large) {
          headers.emplace_back(entry.name, entry.value);
        }
        continue;
      }
      const std::uint64_t dynamic_index =
          index - static_cast<std::uint64_t>(kStaticTable.size()) - 1U;
      if (dynamic_index >= dynamic_.size()) {
        return HpackDecodeResult::CompressionError;
      }
      const Entry& entry = dynamic_[static_cast<std::size_t>(dynamic_index)];
      count_field(entry.size);
      if (!header_list_too_large) {
        headers.emplace_back(entry.name, entry.value);
      }
      continue;
    }

    const bool incremental = (first & 0x40U) != 0;
    // Literal without indexing (0000xxxx) and never indexed (0001xxxx) decode
    // identically. The distinction only constrains how an intermediary may
    // re-encode the field, so no decoder-side table change is made here.
    const int name_prefix = incremental ? 6 : 4;
    std::uint64_t name_index = 0;
    if (!decode_integer(block, pos, name_prefix, max_index, name_index)) {
      return HpackDecodeResult::CompressionError;
    }

    if (name_index == 0) {
      if (!decode_string(block, pos, name)) {
        return HpackDecodeResult::CompressionError;
      }
    } else if (!resolve_name(name_index, name)) {
      return HpackDecodeResult::CompressionError;
    }
    value.clear();
    if (!decode_string(block, pos, value)) {
      return HpackDecodeResult::CompressionError;
    }

    std::size_t entry_size = 0;
    if (!compute_entry_size(name, value, entry_size)) {
      header_list_too_large = true;
      if (incremental) {
        dynamic_.clear();
        dynamic_size_ = 0;
      }
      continue;
    }

    count_field(entry_size);
    if (!header_list_too_large) {
      if (incremental) {
        headers.emplace_back(name, value);
      } else {
        headers.emplace_back(std::move(name), std::move(value));
      }
    }
    if (incremental) {
      insert_dynamic(std::move(name), std::move(value), entry_size);
    }
  }

  return header_list_too_large ? HpackDecodeResult::HeaderListTooLarge
                               : HpackDecodeResult::Ok;
}

std::vector<std::uint8_t> encode_hpack(const HpackHeaders& headers) {
  std::size_t total = 0;
  const auto add = [&](std::size_t part) {
    if (part > std::numeric_limits<std::size_t>::max() - total) {
      throw std::length_error("HPACK header block too large");
    }
    total += part;
  };
  for (const auto& [name, value] : headers) {
    // Literal Header Field without Indexing, New Name (0000).
    add(1);
    add(encoded_integer_size(name.size(), 7));
    add(name.size());
    add(encoded_integer_size(value.size(), 7));
    add(value.size());
  }

  std::vector<std::uint8_t> out(total);
  std::uint8_t* cursor = out.data();
  for (const auto& [name, value] : headers) {
    *cursor++ = 0x00U;
    cursor = write_string(cursor, name);
    cursor = write_string(cursor, value);
  }
  return out;
}

}  // namespace ronfire
