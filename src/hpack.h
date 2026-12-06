/** @file hpack.h @brief RFC 7541 HPACK header compression for HTTP/2. */

#pragma once

#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <utility>
#include <vector>

namespace ronfire {

/**
 * @brief Ordered header name/value pairs used by the HTTP/2 header codec.
 *
 * HPACK preserves both wire order and duplicate fields, so this is a vector
 * rather than a map. Names and values are opaque octet sequences; HTTP/2
 * semantic validation (for example lower-case names and pseudo-header rules)
 * is the caller's responsibility.
 */
using HpackHeaders = std::vector<std::pair<std::string, std::string>>;

/** @brief Outcome of decoding one HPACK header block. */
enum class HpackDecodeResult {
  /**
   * @brief The complete block decoded successfully.
   *
   * @c headers contains the full list and every dynamic-table insertion and
   * size update in the block has been applied.
   */
  Ok,

  /**
   * @brief The decoded list exceeded the caller's size limit.
   *
   * The complete block has still been parsed and every dynamic-table update
   * has been applied, so the compression context stays synchronized with the
   * encoder. @c headers may contain only the fields accepted before the limit
   * was crossed and should be discarded. The connection can continue decoding
   * subsequent blocks with the same decoder.
   */
  HeaderListTooLarge,

  /**
   * @brief The block was malformed or violated an HPACK limit.
   *
   * This is a fatal compression-context error. The block may have been only
   * partially processed, so the dynamic table is in an unspecified state and
   * the decoder must not be reused. HTTP/2 callers should treat this as a
   * connection error of type COMPRESSION_ERROR.
   */
  CompressionError
};

/**
 * @brief Stateful HPACK decoder with a bounded dynamic table.
 *
 * An instance owns only the decoding dynamic table. A connection should keep
 * one decoder per compression direction; request and response contexts are
 * independent. The decoder is not thread-safe and must be externally
 * serialized when shared.
 *
 * The dynamic table starts at the configured capacity (4096 octets by
 * default). Updates can lower or restore the capacity up to that maximum.
 * Each entry costs its name and value lengths plus 32 octets (RFC 7541 §4.1).
 */
class HpackDecoder {
 public:
  /**
   * @brief Creates a decoder with the default 4096-octet table limit.
   *
   * 4096 is the HTTP/2 default SETTINGS_HEADER_TABLE_SIZE. The initial table
   * capacity and the maximum permitted by a Dynamic Table Size Update are both
   * 4096.
   */
  HpackDecoder();

  /**
   * @brief Creates a decoder with a protocol-specific table limit.
   *
   * Use this when the local endpoint advertised a non-default
   * SETTINGS_HEADER_TABLE_SIZE. The value is both the initial dynamic-table
   * capacity and the hard upper bound accepted in a Dynamic Table Size Update.
   *
   * @param max_dynamic_table_size Maximum table size allowed by SETTINGS.
   */
  explicit HpackDecoder(std::size_t max_dynamic_table_size);

  /**
   * @brief Decodes one complete HPACK header block.
   *
   * After exceeding the decoded list limit, the decoder still processes the
   * rest of the block to keep the dynamic table synchronized. Malformed
   * representations, including size updates after a field, are fatal even if
   * the decoded list has already exceeded its limit.
   *
   * @param block Encoded header block, consumed in full on success or when the
   *        list is merely too large.
   * @param headers Receives the decoded header list; cleared before decoding.
   *        On @c HpackDecodeResult::HeaderListTooLarge it may hold a prefix
   *        that the caller must discard.
   * @param max_header_list_size Maximum RFC 7541 header-list size, counting
   *        each name and value length plus 32 octets of per-field overhead.
   *        An empty block is valid even when this value is zero.
   * @return Ok, HeaderListTooLarge, or CompressionError.
   * @see HpackDecodeResult
   */
  HpackDecodeResult decode(std::span<const std::uint8_t> block,
                           HpackHeaders& headers,
                           std::size_t max_header_list_size);

 private:
  /** @brief One dynamic-table entry including its RFC-defined size. */
  struct Entry {
    std::string name;  ///< Header name in decoded form.
    std::string value; ///< Header value in decoded form.
    std::size_t size;  ///< Name length + value length + 32.
  };

  /**
   * @brief Resolves an HPACK address-space index.
   *
   * Indices 1..61 address the static table; larger indices address dynamic
   * entries with index 62 being the newest. Index zero and out-of-range values
   * are invalid.
   *
   * @param index One-based static or dynamic table index.
   * @param name Receives the referenced name.
   * @param value Receives the referenced value.
   * @return False when the index is zero or outside both tables.
   */
  bool resolve_index(std::uint64_t index, std::string& name,
                     std::string& value) const;

  /**
   * @brief Evicts entries and installs a new dynamic-table entry.
   *
   * The name is passed by value so it remains valid even when the referenced
   * dynamic entry is evicted while making room. Entries are removed from the
   * oldest end until the new entry fits. If the entry is larger than the whole
   * table, all entries are evicted and the new one is omitted (RFC 7541
   * Section 4.4).
   *
   * @param name Entry name, copied before any eviction that might affect it.
   * @param value Entry value.
   * @param size Precomputed RFC entry size.
   */
  void insert_dynamic(std::string name, std::string value, std::size_t size);

  /**
   * @brief Changes the current dynamic table capacity and evicts as needed.
   *
   * The new size is assumed to have already been checked against the protocol
   * maximum and to fit in size_t. Eviction proceeds from the oldest entry
   * until the total table size is at most the new capacity.
   *
   * @param size New capacity.
   */
  void set_dynamic_table_size(std::size_t size);

  std::vector<Entry> dynamic_;              ///< Newest entry first.
  std::size_t dynamic_size_ = 0;            ///< Sum of current entry sizes.
  std::size_t max_dynamic_size_ = 4096;     ///< Current table capacity.
  std::size_t allowed_dynamic_size_ = 4096; ///< Protocol maximum capacity.
};

/**
 * @brief Encodes a header list using literals without indexing.
 *
 * This is a deliberately simple, always-valid encoder: every field uses the
 * Literal Header Field without Indexing representation with a new literal name
 * and a raw (non-Huffman) value. It never inserts into a dynamic table, so the
 * output does not depend on encoder state and leaves any peer decoder table
 * unchanged. Header names and values are emitted as opaque octets; HTTP/2
 * semantic validation is the caller's responsibility.
 *
 * @param headers Header list to encode in order. Duplicate fields are kept.
 * @return Encoded header block; empty for an empty list.
 */
std::vector<std::uint8_t> encode_hpack(const HpackHeaders& headers);

}  // namespace ronfire
