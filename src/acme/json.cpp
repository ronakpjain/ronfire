/** @file acme/json.cpp @brief Minimal bounded JSON parser for ACME messages. */

#include "acme/json.h"

#include <cstdint>
#include <utility>

namespace ronfire::acme {

std::optional<bool> JsonValue::boolean() const noexcept {
  if (type_ != Type::Boolean) {
    return std::nullopt;
  }
  return boolean_;
}

std::optional<std::string_view> JsonValue::string() const noexcept {
  if (type_ != Type::String) {
    return std::nullopt;
  }
  return text_;
}

std::optional<std::string_view> JsonValue::number() const noexcept {
  if (type_ != Type::Number) {
    return std::nullopt;
  }
  return text_;
}

std::size_t JsonValue::size() const noexcept {
  if (type_ == Type::Array) {
    return array_.size();
  }
  if (type_ == Type::Object) {
    return keys_.size();
  }
  return 0;
}

const JsonValue* JsonValue::element(std::size_t index) const noexcept {
  if (type_ != Type::Array || index >= array_.size()) {
    return nullptr;
  }
  return &array_[index];
}

const JsonValue* JsonValue::member(std::string_view key) const noexcept {
  if (type_ != Type::Object) {
    return nullptr;
  }
  for (std::size_t index = 0; index < keys_.size(); ++index) {
    if (keys_[index] == key) {
      return &object_values_[index];
    }
  }
  return nullptr;
}

std::string_view JsonValue::member_name(std::size_t index) const noexcept {
  if (type_ != Type::Object || index >= keys_.size()) {
    return {};
  }
  return keys_[index];
}

const JsonValue* JsonValue::member_value(std::size_t index) const noexcept {
  if (type_ != Type::Object || index >= object_values_.size()) {
    return nullptr;
  }
  return &object_values_[index];
}

/**
 * @brief Recursive-descent parser with hard depth and value-count bounds.
 *
 * The parser is intentionally single-purpose: it does not convert numbers,
 * normalize Unicode, or build an unbounded DOM. It keeps offsets in errors so
 * malformed ACME server responses are diagnosable without exposing bodies.
 */
class JsonParser {
 public:
  /**
   * @param input Borrowed JSON text validated against @p limits by Run().
   * @param limits Byte, depth, and value-count bounds for this parse.
   */
  JsonParser(std::string_view input, const JsonLimits& limits)
      : input_(input), limits_(limits) {}

  /**
   * @return Parsed value, or a diagnostic with the failing byte offset.
   */
  runtime::Expected<JsonValue, std::string> Run() {
    if (input_.size() > limits_.max_bytes) {
      return runtime::Expected<JsonValue, std::string>::fail(
          "JSON input exceeds the byte limit");
    }
    SkipWhitespace();
    JsonValue value;
    if (!ParseValue(value, 1)) {
      return runtime::Expected<JsonValue, std::string>::fail(error_);
    }
    SkipWhitespace();
    if (position_ != input_.size()) {
      return runtime::Expected<JsonValue, std::string>::fail(
          "trailing content at byte " + std::to_string(position_));
    }
    return runtime::Expected<JsonValue, std::string>::ok(std::move(value));
  }

 private:
  /**
   * @param message Diagnostic text.
   * @return False after recording @p message with the current byte offset.
   */
  bool Fail(const std::string& message) {
    error_ = message + " at byte " + std::to_string(position_);
    return false;
  }

  /**
   * @param expected Byte to test without advancing.
   * @return Whether the current byte equals @p expected.
   */
  bool Peek(char expected) const noexcept {
    return position_ < input_.size() && input_[position_] == expected;
  }

  /**
   * @param expected Byte to consume.
   * @return Whether the byte matched and was consumed.
   */
  bool Consume(char expected) noexcept {
    if (!Peek(expected)) {
      return false;
    }
    ++position_;
    return true;
  }

  /** @return Whether the current byte is an ASCII JSON digit. */
  bool PeekDigit() const noexcept {
    return position_ < input_.size() && input_[position_] >= '0' &&
           input_[position_] <= '9';
  }

  /** @brief Skips JSON whitespace. */
  void SkipWhitespace() noexcept {
    while (position_ < input_.size()) {
      const char character = input_[position_];
      if (character != ' ' && character != '\t' && character != '\r' &&
          character != '\n') {
        break;
      }
      ++position_;
    }
  }

  /**
   * @brief Parses one value.
   * @param[out] value Value to populate.
   * @param depth One-based nesting depth of the value.
   * @return False on malformed input or a limit violation.
   */
  bool ParseValue(JsonValue& value, std::size_t depth) {
    if (++value_count_ > limits_.max_values) {
      return Fail("too many JSON values");
    }
    if (depth > limits_.max_depth) {
      return Fail("JSON nesting exceeds the depth limit");
    }
    if (position_ >= input_.size()) {
      return Fail("unexpected end of JSON input");
    }
    const char character = input_[position_];
    if (character == '{') {
      return ParseObject(value, depth);
    }
    if (character == '[') {
      return ParseArray(value, depth);
    }
    if (character == '"') {
      value.type_ = JsonValue::Type::String;
      return ParseString(value.text_);
    }
    if (character == 't' || character == 'f') {
      return ParseBoolean(value);
    }
    if (character == 'n') {
      return ParseNull(value);
    }
    if (character == '-' || (character >= '0' && character <= '9')) {
      return ParseNumber(value);
    }
    return Fail("unexpected JSON token");
  }

  /**
   * @param[out] value Object to populate.
   * @param depth Nesting depth of the object.
   * @return False on malformed input or a limit violation.
   */
  bool ParseObject(JsonValue& value, std::size_t depth) {
    ++position_;  // '{'
    value.type_ = JsonValue::Type::Object;
    SkipWhitespace();
    if (Consume('}')) {
      return true;
    }
    for (;;) {
      if (position_ >= input_.size() || input_[position_] != '"') {
        return Fail("object key must be a string");
      }
      std::string key;
      if (!ParseString(key)) {
        return false;
      }
      if (value.member(key) != nullptr) {
        return Fail("duplicate object key");
      }
      SkipWhitespace();
      if (!Consume(':')) {
        return Fail("expected ':' after an object key");
      }
      SkipWhitespace();
      JsonValue member;
      if (!ParseValue(member, depth + 1)) {
        return false;
      }
      value.keys_.push_back(std::move(key));
      value.object_values_.push_back(std::move(member));
      SkipWhitespace();
      if (Consume('}')) {
        return true;
      }
      if (!Consume(',')) {
        return Fail("expected ',' or '}' in an object");
      }
      SkipWhitespace();
    }
  }

  /**
   * @param[out] value Array to populate.
   * @param depth Nesting depth of the array.
   * @return False on malformed input or a limit violation.
   */
  bool ParseArray(JsonValue& value, std::size_t depth) {
    ++position_;  // '['
    value.type_ = JsonValue::Type::Array;
    SkipWhitespace();
    if (Consume(']')) {
      return true;
    }
    for (;;) {
      JsonValue element;
      if (!ParseValue(element, depth + 1)) {
        return false;
      }
      value.array_.push_back(std::move(element));
      SkipWhitespace();
      if (Consume(']')) {
        return true;
      }
      if (!Consume(',')) {
        return Fail("expected ',' or ']' in an array");
      }
      SkipWhitespace();
    }
  }

  /**
   * @param[out] value Boolean to populate.
   * @return False when the literal is truncated or malformed.
   */
  bool ParseBoolean(JsonValue& value) {
    if (input_.substr(position_, 4) == "true") {
      position_ += 4;
      value.type_ = JsonValue::Type::Boolean;
      value.boolean_ = true;
      return true;
    }
    if (input_.substr(position_, 5) == "false") {
      position_ += 5;
      value.type_ = JsonValue::Type::Boolean;
      value.boolean_ = false;
      return true;
    }
    return Fail("invalid boolean literal");
  }

  /**
   * @param[out] value Null value to populate.
   * @return False when the literal is truncated or malformed.
   */
  bool ParseNull(JsonValue& value) {
    if (input_.substr(position_, 4) != "null") {
      return Fail("invalid null literal");
    }
    position_ += 4;
    value.type_ = JsonValue::Type::Null;
    return true;
  }

  /**
   * @param[out] value Number token to populate.
   * @return False when the token does not follow JSON number grammar.
   */
  bool ParseNumber(JsonValue& value) {
    const std::size_t start = position_;
    if (Consume('-') && position_ == input_.size()) {
      return Fail("truncated number");
    }
    if (Consume('0')) {
      // A leading zero cannot be followed by another integer digit.
    } else {
      if (!PeekDigit() || input_[position_] == '0') {
        return Fail("invalid number");
      }
      while (PeekDigit()) {
        ++position_;
      }
    }
    if (Consume('.')) {
      if (!PeekDigit()) {
        return Fail("number has no fraction digits");
      }
      while (PeekDigit()) {
        ++position_;
      }
    }
    if (Peek('e') || Peek('E')) {
      ++position_;
      if (Peek('+') || Peek('-')) {
        ++position_;
      }
      if (!PeekDigit()) {
        return Fail("number has no exponent digits");
      }
      while (PeekDigit()) {
        ++position_;
      }
    }
    value.type_ = JsonValue::Type::Number;
    value.text_ = input_.substr(start, position_ - start);
    return true;
  }

  /**
   * @param[out] value Decoded string to populate.
   * @return False on a malformed escape or an unterminated string.
   */
  bool ParseString(std::string& value) {
    if (!Consume('"')) {
      return Fail("expected a string");
    }
    while (position_ < input_.size()) {
      const unsigned char character =
          static_cast<unsigned char>(input_[position_++]);
      if (character == '"') {
        return true;
      }
      if (character < 0x20) {
        return Fail("unescaped control character in a string");
      }
      if (character != '\\') {
        value.push_back(static_cast<char>(character));
        continue;
      }
      if (position_ >= input_.size()) {
        return Fail("truncated string escape");
      }
      const char escape = input_[position_++];
      switch (escape) {
        case '"':
        case '\\':
        case '/':
          value.push_back(escape);
          break;
        case 'b':
          value.push_back('\b');
          break;
        case 'f':
          value.push_back('\f');
          break;
        case 'n':
          value.push_back('\n');
          break;
        case 'r':
          value.push_back('\r');
          break;
        case 't':
          value.push_back('\t');
          break;
        case 'u': {
          std::uint32_t code_point = 0;
          if (!ParseHex4(code_point)) {
            return false;
          }
          if (code_point >= 0xD800 && code_point <= 0xDBFF) {
            if (position_ + 1 >= input_.size() || input_[position_] != '\\' ||
                input_[position_ + 1] != 'u') {
              return Fail("high surrogate is not followed by a low surrogate");
            }
            position_ += 2;
            std::uint32_t low = 0;
            if (!ParseHex4(low)) {
              return false;
            }
            if (low < 0xDC00 || low > 0xDFFF) {
              return Fail("invalid low surrogate");
            }
            code_point =
                0x10000 + ((code_point - 0xD800) << 10) + (low - 0xDC00);
          } else if (code_point >= 0xDC00 && code_point <= 0xDFFF) {
            return Fail("unpaired low surrogate");
          }
          AppendUtf8(code_point, value);
          break;
        }
        default:
          return Fail("invalid string escape");
      }
    }
    return Fail("unterminated string");
  }

  /**
   * @param[out] value Parsed 16-bit code unit.
   * @return False when fewer than four hexadecimal digits remain.
   */
  bool ParseHex4(std::uint32_t& value) {
    if (position_ + 4 > input_.size()) {
      return Fail("truncated Unicode escape");
    }
    std::uint32_t parsed = 0;
    for (int index = 0; index < 4; ++index) {
      const char digit = input_[position_++];
      parsed <<= 4;
      if (digit >= '0' && digit <= '9') {
        parsed |= static_cast<std::uint32_t>(digit - '0');
      } else if (digit >= 'a' && digit <= 'f') {
        parsed |= static_cast<std::uint32_t>(digit - 'a' + 10);
      } else if (digit >= 'A' && digit <= 'F') {
        parsed |= static_cast<std::uint32_t>(digit - 'A' + 10);
      } else {
        return Fail("invalid hexadecimal digit in a Unicode escape");
      }
    }
    value = parsed;
    return true;
  }

  /**
   * @param code_point Unicode scalar value.
   * @param[out] output UTF-8 destination.
   */
  static void AppendUtf8(std::uint32_t code_point, std::string& output) {
    if (code_point <= 0x7F) {
      output.push_back(static_cast<char>(code_point));
    } else if (code_point <= 0x7FF) {
      output.push_back(static_cast<char>(0xC0 | (code_point >> 6)));
      output.push_back(static_cast<char>(0x80 | (code_point & 0x3F)));
    } else if (code_point <= 0xFFFF) {
      output.push_back(static_cast<char>(0xE0 | (code_point >> 12)));
      output.push_back(static_cast<char>(0x80 | ((code_point >> 6) & 0x3F)));
      output.push_back(static_cast<char>(0x80 | (code_point & 0x3F)));
    } else {
      output.push_back(static_cast<char>(0xF0 | (code_point >> 18)));
      output.push_back(static_cast<char>(0x80 | ((code_point >> 12) & 0x3F)));
      output.push_back(static_cast<char>(0x80 | ((code_point >> 6) & 0x3F)));
      output.push_back(static_cast<char>(0x80 | (code_point & 0x3F)));
    }
  }

  std::string_view input_; ///< Borrowed input text.
  const JsonLimits& limits_; ///< Borrowed limits for this parse.
  std::size_t position_ = 0; ///< Current byte offset.
  std::size_t value_count_ = 0; ///< Values parsed so far.
  std::string error_; ///< First diagnostic.
};

runtime::Expected<JsonValue, std::string> parse_json(
    std::string_view text, const JsonLimits& limits) {
  JsonParser parser(text, limits);
  return parser.Run();
}

}  // namespace ronfire::acme
