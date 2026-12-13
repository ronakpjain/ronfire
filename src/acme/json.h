/** @file acme/json.h @brief Minimal bounded JSON parsing for ACME messages. */

#pragma once

#include <cstddef>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "runtime/io.h"

namespace ronfire::acme {

/**
 * @brief Hard limits applied before and during JSON parsing.
 *
 * ACME messages are small control messages, so the parser refuses large or
 * deeply nested input rather than relying on callers to inspect a value tree
 * recursively. Limits are deliberately independent of transport limits.
 */
struct JsonLimits {
  std::size_t max_bytes = 64 * 1024; ///< Maximum input size in bytes.
  std::size_t max_depth = 16;        ///< Maximum object/array nesting depth.
  std::size_t max_values = 1024;     ///< Maximum values including scalars.
};

/**
 * @brief A copyable, bounded JSON value.
 *
 * Objects preserve member order and are searched linearly. The parser rejects
 * duplicate object keys so member() is unambiguous. Strings are stored as
 * UTF-8; numbers are retained as their original token because ACME does not
 * require numeric arithmetic.
 */
class JsonValue {
 public:
  /** @brief JSON value categories. */
  enum class Type {
    Null,    ///< JSON null.
    Boolean, ///< JSON true or false.
    Number,  ///< Original JSON number token.
    String,  ///< Decoded UTF-8 string.
    Array,   ///< Ordered values.
    Object   ///< Ordered unique member names and values.
  };

  /** @brief Creates a JSON null value. */
  JsonValue() = default;

  /** @return The stored value category. */
  Type type() const noexcept { return type_; }
  /** @return Whether this is JSON null. */
  bool is_null() const noexcept { return type_ == Type::Null; }
  /** @return Whether this is a boolean. */
  bool is_boolean() const noexcept { return type_ == Type::Boolean; }
  /** @return Whether this is a number. */
  bool is_number() const noexcept { return type_ == Type::Number; }
  /** @return Whether this is a string. */
  bool is_string() const noexcept { return type_ == Type::String; }
  /** @return Whether this is an array. */
  bool is_array() const noexcept { return type_ == Type::Array; }
  /** @return Whether this is an object. */
  bool is_object() const noexcept { return type_ == Type::Object; }

  /** @return The boolean value, or @c nullopt for another category. */
  std::optional<bool> boolean() const noexcept;
  /** @return Decoded string bytes, or @c nullopt for another category. */
  std::optional<std::string_view> string() const noexcept;
  /** @return Original number token, or @c nullopt for another category. */
  std::optional<std::string_view> number() const noexcept;

  /** @return Array element count, object member count, or zero. */
  std::size_t size() const noexcept;
  /**
   * @param index Zero-based array index.
   * @return Borrowed element, or @c nullptr when out of range or not an array.
   */
  const JsonValue* element(std::size_t index) const noexcept;
  /**
   * @param key Exact object member name.
   * @return Borrowed member value, or @c nullptr when absent.
   */
  const JsonValue* member(std::string_view key) const noexcept;
  /** @return Borrowed array elements; empty unless this is an array. */
  const std::vector<JsonValue>& elements() const noexcept { return array_; }
  /**
   * @param index Zero-based object member index.
   * @return Borrowed member name, or an empty string when out of range.
   */
  std::string_view member_name(std::size_t index) const noexcept;
  /**
   * @param index Zero-based object member index.
   * @return Borrowed member value, or @c nullptr when out of range.
   */
  const JsonValue* member_value(std::size_t index) const noexcept;

 private:
  friend class JsonParser;

  Type type_ = Type::Null; ///< Active JSON value kind.
  bool boolean_ = false; ///< Literal value for a boolean.
  std::string text_; ///< String value or number token.
  std::vector<JsonValue> array_; ///< Elements in document order.
  std::vector<std::string> keys_; ///< Object keys parallel to object_values_.
  std::vector<JsonValue> object_values_; ///< Values at the corresponding key indices.
};

/**
 * @brief Parses exactly one JSON value from @p text.
 *
 * Leading and trailing JSON whitespace is accepted, but any other trailing
 * content is rejected. Input larger than @c JsonLimits::max_bytes, nesting
 * deeper than @c JsonLimits::max_depth, too many values, duplicate object
 * keys, malformed escapes, and non-canonical number grammar are rejected.
 *
 * @param text Borrowed JSON text; it may contain NUL bytes, which are invalid
 *        outside strings.
 * @param limits Borrowed limits copied for the duration of the call.
 * @return The value, or a diagnostic including the byte offset of the error.
 */
runtime::Expected<JsonValue, std::string> parse_json(
    std::string_view text, const JsonLimits& limits = JsonLimits{});

}  // namespace ronfire::acme
