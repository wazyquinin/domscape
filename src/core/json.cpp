#include "core/json.hpp"
#include "core/utf8.hpp"

#include <charconv>
#include <cmath>
#include <cstdlib>
#include <cstring>

namespace aib {

namespace {

constexpr int kMaxJsonDepth = 128;

const std::string& empty_string_singleton() noexcept {
  static const std::string kEmpty;
  return kEmpty;
}

const Json::Array& empty_array_singleton() noexcept {
  static const Json::Array kEmpty;
  return kEmpty;
}

const Json::Object& empty_object_singleton() noexcept {
  static const Json::Object kEmpty;
  return kEmpty;
}

void append_utf8(std::string& out, uint32_t cp) {
  if (cp < 0x80) {
    out.push_back(static_cast<char>(cp));
  } else if (cp < 0x800) {
    out.push_back(static_cast<char>(0xC0 | (cp >> 6)));
    out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
  } else if (cp < 0x10000) {
    out.push_back(static_cast<char>(0xE0 | (cp >> 12)));
    out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
    out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
  } else if (cp <= 0x10FFFF) {
    out.push_back(static_cast<char>(0xF0 | (cp >> 18)));
    out.push_back(static_cast<char>(0x80 | ((cp >> 12) & 0x3F)));
    out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
    out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
  }
}

int hex_digit(char c) noexcept {
  if (c >= '0' && c <= '9') return c - '0';
  if (c >= 'a' && c <= 'f') return c - 'a' + 10;
  if (c >= 'A' && c <= 'F') return c - 'A' + 10;
  return -1;
}

struct Parser {
  std::string_view s;
  size_t pos = 0;
  std::string* err = nullptr;

  void fail(const char* msg) {
    if (err && err->empty()) *err = msg;
  }

  void skip_ws() noexcept {
    while (pos < s.size()) {
      char c = s[pos];
      if (c == ' ' || c == '\t' || c == '\n' || c == '\r') {
        ++pos;
      } else {
        break;
      }
    }
  }

  bool match_lit(std::string_view lit) noexcept {
    if (s.size() - pos < lit.size()) return false;
    if (std::memcmp(s.data() + pos, lit.data(), lit.size()) != 0) return false;
    pos += lit.size();
    return true;
  }

  bool parse_hex4(uint32_t* out) noexcept {
    if (s.size() - pos < 4) return false;
    uint32_t v = 0;
    for (int i = 0; i < 4; ++i) {
      int d = hex_digit(s[pos + i]);
      if (d < 0) return false;
      v = (v << 4) | static_cast<uint32_t>(d);
    }
    pos += 4;
    *out = v;
    return true;
  }

  bool parse_string(std::string& out) {
    if (pos >= s.size() || s[pos] != '"') {
      fail("expected '\"'");
      return false;
    }
    ++pos;
    out.clear();
    size_t chunk_start = pos;
    while (pos < s.size()) {
      unsigned char uc = static_cast<unsigned char>(s[pos]);
      if (uc == '"') {
        if (pos > chunk_start) out.append(s.data() + chunk_start, pos - chunk_start);
        ++pos;
        return true;
      }
      if (uc == '\\') {
        if (pos > chunk_start) out.append(s.data() + chunk_start, pos - chunk_start);
        ++pos;
        if (pos >= s.size()) {
          fail("unterminated escape");
          return false;
        }
        char esc = s[pos++];
        switch (esc) {
          case '"': out.push_back('"'); break;
          case '\\': out.push_back('\\'); break;
          case '/': out.push_back('/'); break;
          case 'b': out.push_back('\b'); break;
          case 'f': out.push_back('\f'); break;
          case 'n': out.push_back('\n'); break;
          case 'r': out.push_back('\r'); break;
          case 't': out.push_back('\t'); break;
          case 'u': {
            uint32_t cp = 0;
            if (!parse_hex4(&cp)) {
              fail("invalid \\u escape");
              return false;
            }
            if (cp >= 0xD800 && cp <= 0xDBFF) {
              if (s.size() - pos >= 2 && s[pos] == '\\' && s[pos + 1] == 'u') {
                size_t save = pos;
                pos += 2;
                uint32_t low = 0;
                if (parse_hex4(&low) && low >= 0xDC00 && low <= 0xDFFF) {
                  cp = 0x10000 + (((cp - 0xD800) << 10) | (low - 0xDC00));
                } else {
                  pos = save;
                  cp = 0xFFFD;
                }
              } else {
                cp = 0xFFFD;
              }
            } else if (cp >= 0xDC00 && cp <= 0xDFFF) {
              cp = 0xFFFD;
            }
            append_utf8(out, cp);
            break;
          }
          default:
            fail("invalid escape character");
            return false;
        }
        chunk_start = pos;
        continue;
      }
      if (uc < 0x20) {
        fail("unescaped control character in string");
        return false;
      }
      ++pos;
    }
    fail("unterminated string");
    return false;
  }

  std::optional<Json> parse_number() {
    size_t start = pos;
    if (pos < s.size() && s[pos] == '-') ++pos;
    if (pos >= s.size()) {
      fail("invalid number");
      return std::nullopt;
    }
    if (s[pos] == '0') {
      ++pos;
    } else if (s[pos] >= '1' && s[pos] <= '9') {
      while (pos < s.size() && s[pos] >= '0' && s[pos] <= '9') ++pos;
    } else {
      fail("invalid number");
      return std::nullopt;
    }
    bool is_float = false;
    if (pos < s.size() && s[pos] == '.') {
      is_float = true;
      ++pos;
      if (pos >= s.size() || s[pos] < '0' || s[pos] > '9') {
        fail("invalid fraction");
        return std::nullopt;
      }
      while (pos < s.size() && s[pos] >= '0' && s[pos] <= '9') ++pos;
    }
    if (pos < s.size() && (s[pos] == 'e' || s[pos] == 'E')) {
      is_float = true;
      ++pos;
      if (pos < s.size() && (s[pos] == '+' || s[pos] == '-')) ++pos;
      if (pos >= s.size() || s[pos] < '0' || s[pos] > '9') {
        fail("invalid exponent");
        return std::nullopt;
      }
      while (pos < s.size() && s[pos] >= '0' && s[pos] <= '9') ++pos;
    }

    const char* begin = s.data() + start;
    const char* end = s.data() + pos;
    if (!is_float) {
      int64_t iv = 0;
      auto res = std::from_chars(begin, end, iv);
      if (res.ec == std::errc() && res.ptr == end) {
        return Json(iv);
      }
    }
    double dv = 0.0;
    auto dres = std::from_chars(begin, end, dv);
    if (dres.ec == std::errc() && dres.ptr == end) {
      return Json(dv);
    }
    std::string tmp(begin, static_cast<size_t>(end - begin));
    char* endp = nullptr;
    dv = std::strtod(tmp.c_str(), &endp);
    if (endp == tmp.c_str() + tmp.size()) {
      return Json(dv);
    }
    fail("number out of range");
    return std::nullopt;
  }

  std::optional<Json> parse_value(int depth) {
    if (depth > kMaxJsonDepth) {
      fail("max nesting depth exceeded");
      return std::nullopt;
    }
    skip_ws();
    if (pos >= s.size()) {
      fail("unexpected end of input");
      return std::nullopt;
    }
    char c = s[pos];
    if (c == '"') {
      std::string str;
      if (!parse_string(str)) return std::nullopt;
      return Json(std::move(str));
    }
    if (c == '{') {
      ++pos;
      Json::Object obj;
      skip_ws();
      if (pos < s.size() && s[pos] == '}') {
        ++pos;
        return Json(std::move(obj));
      }
      while (true) {
        skip_ws();
        std::string key;
        if (!parse_string(key)) return std::nullopt;
        skip_ws();
        if (pos >= s.size() || s[pos] != ':') {
          fail("expected ':'");
          return std::nullopt;
        }
        ++pos;
        auto val = parse_value(depth + 1);
        if (!val) return std::nullopt;
        // Preserve last-key-wins semantics cleanly without O(n^2) cost on huge objects
        if (obj.size() < 16) {
          bool replaced = false;
          for (auto& kv : obj) {
            if (kv.first == key) {
              kv.second = std::move(*val);
              replaced = true;
              break;
            }
          }
          if (!replaced) obj.emplace_back(std::move(key), std::move(*val));
        } else {
          obj.emplace_back(std::move(key), std::move(*val));
        }
        skip_ws();
        if (pos >= s.size()) {
          fail("unterminated object");
          return std::nullopt;
        }
        if (s[pos] == ',') {
          ++pos;
          continue;
        }
        if (s[pos] == '}') {
          ++pos;
          return Json(std::move(obj));
        }
        fail("expected ',' or '}'");
        return std::nullopt;
      }
    }
    if (c == '[') {
      ++pos;
      Json::Array arr;
      skip_ws();
      if (pos < s.size() && s[pos] == ']') {
        ++pos;
        return Json(std::move(arr));
      }
      while (true) {
        auto val = parse_value(depth + 1);
        if (!val) return std::nullopt;
        arr.push_back(std::move(*val));
        skip_ws();
        if (pos >= s.size()) {
          fail("unterminated array");
          return std::nullopt;
        }
        if (s[pos] == ',') {
          ++pos;
          continue;
        }
        if (s[pos] == ']') {
          ++pos;
          return Json(std::move(arr));
        }
        fail("expected ',' or ']'");
        return std::nullopt;
      }
    }
    if (c == 't') {
      if (match_lit("true")) return Json(true);
      fail("invalid literal");
      return std::nullopt;
    }
    if (c == 'f') {
      if (match_lit("false")) return Json(false);
      fail("invalid literal");
      return std::nullopt;
    }
    if (c == 'n') {
      if (match_lit("null")) return Json(nullptr);
      fail("invalid literal");
      return std::nullopt;
    }
    if (c == '-' || (c >= '0' && c <= '9')) {
      return parse_number();
    }
    fail("unexpected token");
    return std::nullopt;
  }
};

void write_escaped_string(std::string& out, std::string_view s) {
  static constexpr char kHex[] = "0123456789abcdef";
  out.push_back('"');
  for (size_t i = 0; i < s.size(); ++i) {
    const unsigned char c = static_cast<unsigned char>(s[i]);
    switch (c) {
      case '"': out += "\\\""; break;
      case '\\': out += "\\\\"; break;
      case '\b': out += "\\b"; break;
      case '\f': out += "\\f"; break;
      case '\n': out += "\\n"; break;
      case '\r': out += "\\r"; break;
      case '\t': out += "\\t"; break;
      default:
        if (c < 0x20) {
          out += "\\u00";
          out.push_back(kHex[(c >> 4) & 0xF]);
          out.push_back(kHex[c & 0xF]);
        } else if (c < 0x80) {
          out.push_back(static_cast<char>(c));
        } else if (const size_t len = utf8_sequence_length(s, i); len != 0) {
          out.append(s.substr(i, len));
          i += len - 1;
        } else {
          out += "\xEF\xBF\xBD";  // never emit invalid UTF-8 to a client
        }
        break;
    }
  }
  out.push_back('"');
}

void write_indent(std::string& out, int level, int indent) {
  if (indent > 0 && level > 0) {
    out.append(static_cast<size_t>(level) * static_cast<size_t>(indent), ' ');
  }
}

void dump_node(std::string& out, const Json& j, int indent, int level) {
  switch (j.type()) {
    case Json::Type::Null:
      out += "null";
      return;
    case Json::Type::Bool:
      out += j.as_bool() ? "true" : "false";
      return;
    case Json::Type::Int: {
      char buf[32];
      auto r = std::to_chars(buf, buf + sizeof(buf), j.as_int());
      out.append(buf, static_cast<size_t>(r.ptr - buf));
      return;
    }
    case Json::Type::Double: {
      double d = j.as_double();
      if (!std::isfinite(d)) {
        out += "null";
        return;
      }
      char buf[64];
      auto r = std::to_chars(buf, buf + sizeof(buf), d);
      if (r.ec == std::errc()) {
        out.append(buf, static_cast<size_t>(r.ptr - buf));
      } else {
        out += "0";
      }
      return;
    }
    case Json::Type::String:
      write_escaped_string(out, j.as_string_ref());
      return;
    case Json::Type::Array: {
      const auto& arr = j.as_array();
      if (arr.empty()) {
        out += "[]";
        return;
      }
      out.push_back('[');
      if (indent >= 0) out.push_back('\n');
      for (size_t i = 0; i < arr.size(); ++i) {
        if (indent >= 0) write_indent(out, level + 1, indent);
        dump_node(out, arr[i], indent, level + 1);
        if (i + 1 < arr.size()) out.push_back(',');
        if (indent >= 0) out.push_back('\n');
      }
      if (indent >= 0) write_indent(out, level, indent);
      out.push_back(']');
      return;
    }
    case Json::Type::Object: {
      const auto& obj = j.as_object();
      if (obj.empty()) {
        out += "{}";
        return;
      }
      out.push_back('{');
      if (indent >= 0) out.push_back('\n');
      for (size_t i = 0; i < obj.size(); ++i) {
        if (indent >= 0) write_indent(out, level + 1, indent);
        write_escaped_string(out, obj[i].first);
        out += (indent >= 0) ? ": " : ":";
        dump_node(out, obj[i].second, indent, level + 1);
        if (i + 1 < obj.size()) out.push_back(',');
        if (indent >= 0) out.push_back('\n');
      }
      if (indent >= 0) write_indent(out, level, indent);
      out.push_back('}');
      return;
    }
  }
}

}  // namespace

const Json& Json::null_singleton() noexcept {
  static const Json kNull;
  return kNull;
}

bool Json::empty() const noexcept {
  switch (type()) {
    case Type::Null: return true;
    case Type::String: return std::get<std::string>(data_).empty();
    case Type::Array: return std::get<Array>(data_).empty();
    case Type::Object: return std::get<Object>(data_).empty();
    default: return false;
  }
}

size_t Json::size() const noexcept {
  switch (type()) {
    case Type::Array: return std::get<Array>(data_).size();
    case Type::Object: return std::get<Object>(data_).size();
    case Type::String: return std::get<std::string>(data_).size();
    default: return 0;
  }
}

bool Json::as_bool(bool def) const noexcept {
  if (is_boolean()) return std::get<bool>(data_);
  return def;
}

int64_t Json::as_int(int64_t def) const noexcept {
  if (is_number_integer()) return std::get<int64_t>(data_);
  if (is_number_float()) return static_cast<int64_t>(std::get<double>(data_));
  return def;
}

double Json::as_double(double def) const noexcept {
  if (is_number_float()) return std::get<double>(data_);
  if (is_number_integer()) return static_cast<double>(std::get<int64_t>(data_));
  return def;
}

const std::string& Json::as_string_ref() const noexcept {
  if (is_string()) return std::get<std::string>(data_);
  return empty_string_singleton();
}

std::string Json::as_string(std::string_view def) const {
  if (is_string()) return std::get<std::string>(data_);
  return std::string(def);
}

const Json::Array& Json::as_array() const noexcept {
  if (is_array()) return std::get<Array>(data_);
  return empty_array_singleton();
}

Json::Array& Json::as_array_mut() {
  if (!is_array()) data_ = Array{};
  return std::get<Array>(data_);
}

const Json::Object& Json::as_object() const noexcept {
  if (is_object()) return std::get<Object>(data_);
  return empty_object_singleton();
}

Json::Object& Json::as_object_mut() {
  if (!is_object()) data_ = Object{};
  return std::get<Object>(data_);
}

bool Json::contains(std::string_view key) const noexcept {
  return find(key) != nullptr;
}

const Json* Json::find(std::string_view key) const noexcept {
  if (!is_object()) return nullptr;
  const auto& obj = std::get<Object>(data_);
  // Reverse scan honors last-key-wins for large objects with potential duplicate keys
  for (size_t i = obj.size(); i > 0; --i) {
    if (obj[i - 1].first == key) return &obj[i - 1].second;
  }
  return nullptr;
}

Json* Json::find_mut(std::string_view key) noexcept {
  if (!is_object()) return nullptr;
  auto& obj = std::get<Object>(data_);
  for (size_t i = obj.size(); i > 0; --i) {
    if (obj[i - 1].first == key) return &obj[i - 1].second;
  }
  return nullptr;
}

const Json& Json::operator[](std::string_view key) const noexcept {
  const Json* p = find(key);
  return p ? *p : null_singleton();
}

Json& Json::operator[](std::string_view key) {
  auto& obj = as_object_mut();
  for (size_t i = obj.size(); i > 0; --i) {
    if (obj[i - 1].first == key) return obj[i - 1].second;
  }
  obj.emplace_back(std::string(key), Json{});
  return obj.back().second;
}

const Json& Json::operator[](size_t idx) const noexcept {
  if (!is_array()) return null_singleton();
  const auto& arr = std::get<Array>(data_);
  return idx < arr.size() ? arr[idx] : null_singleton();
}

Json& Json::operator[](size_t idx) {
  auto& arr = as_array_mut();
  if (idx >= arr.size()) arr.resize(idx + 1);
  return arr[idx];
}

std::string Json::value_str(std::string_view key, std::string_view def) const {
  const Json* p = find(key);
  if (p && p->is_string()) return p->as_string_ref();
  return std::string(def);
}

int64_t Json::value_int(std::string_view key, int64_t def) const noexcept {
  const Json* p = find(key);
  if (p && p->is_number()) return p->as_int(def);
  return def;
}

double Json::value_double(std::string_view key, double def) const noexcept {
  const Json* p = find(key);
  if (p && p->is_number()) return p->as_double(def);
  return def;
}

bool Json::value_bool(std::string_view key, bool def) const noexcept {
  const Json* p = find(key);
  if (p && p->is_boolean()) return p->as_bool(def);
  return def;
}

void Json::push_back(Json v) {
  as_array_mut().push_back(std::move(v));
}

void Json::set(std::string_view key, Json v) {
  (*this)[key] = std::move(v);
}

bool Json::operator==(const Json& o) const noexcept {
  if (type() != o.type()) return false;
  switch (type()) {
    case Type::Null: return true;
    case Type::Bool: return std::get<bool>(data_) == std::get<bool>(o.data_);
    case Type::Int: return std::get<int64_t>(data_) == std::get<int64_t>(o.data_);
    case Type::Double: return std::get<double>(data_) == std::get<double>(o.data_);
    case Type::String: return std::get<std::string>(data_) == std::get<std::string>(o.data_);
    case Type::Array: return std::get<Array>(data_) == std::get<Array>(o.data_);
    case Type::Object: return std::get<Object>(data_) == std::get<Object>(o.data_);
  }
  return false;
}

std::optional<Json> Json::parse(std::string_view input, std::string* err) {
  Parser p{input, 0, err};
  auto val = p.parse_value(0);
  if (!val) return std::nullopt;
  p.skip_ws();
  if (p.pos != p.s.size()) {
    p.fail("trailing characters after JSON value");
    return std::nullopt;
  }
  return val;
}

std::string Json::dump(int indent) const {
  std::string out;
  out.reserve(64);
  dump_node(out, *this, indent, 0);
  return out;
}

}  // namespace aib
