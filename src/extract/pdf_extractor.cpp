#include "extract/pdf_extractor.hpp"

#include "extract/native_ocr.hpp"

#include "core/security.hpp"

#include <dirent.h>
#include <fcntl.h>
#include <poll.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>
#include <zlib.h>

#include <algorithm>
#include <cctype>
#include <cerrno>
#include <chrono>
#include <cmath>
#include <csignal>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <vector>

namespace aib {

namespace {

constexpr size_t kMaxInflatedStreamBytes = 16 * 1024 * 1024;
constexpr size_t kMaxExternalOutBytes = 2 * 1024 * 1024;
constexpr int kPdftotextTimeoutMs = 3000;
constexpr int kOcrTimeoutMs = 10000;
constexpr int kMaxPagesWalk = 500;
constexpr int kMaxTreeDepth = 32;

std::string to_lower_p(std::string_view s) {
  std::string out(s);
  std::transform(out.begin(), out.end(), out.begin(),
                 [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
  return out;
}

std::string_view trim_p(std::string_view s) {
  while (!s.empty() && std::isspace(static_cast<unsigned char>(s.front()))) s.remove_prefix(1);
  while (!s.empty() && std::isspace(static_cast<unsigned char>(s.back()))) s.remove_suffix(1);
  return s;
}

inline bool is_pdf_ws(unsigned char c) {
  return c == 0 || c == '\t' || c == '\n' || c == '\f' || c == '\r' || c == ' ';
}

inline bool is_pdf_delim(unsigned char c) {
  return c == '(' || c == ')' || c == '<' || c == '>' || c == '[' || c == ']' ||
         c == '{' || c == '}' || c == '/' || c == '%';
}

inline void skip_pdf_ws(std::string_view s, size_t& pos) {
  while (pos < s.size()) {
    unsigned char c = static_cast<unsigned char>(s[pos]);
    if (is_pdf_ws(c)) {
      ++pos;
    } else if (c == '%') {
      while (pos < s.size() && s[pos] != '\n' && s[pos] != '\r') ++pos;
    } else {
      break;
    }
  }
}

void append_utf8_cp(std::string& out, uint32_t cp) {
  if (cp == 0 || cp > 0x10FFFF) return;
  if (cp <= 0x7F) {
    out.push_back(static_cast<char>(cp));
  } else if (cp <= 0x7FF) {
    out.push_back(static_cast<char>(0xC0 | (cp >> 6)));
    out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
  } else if (cp <= 0xFFFF) {
    out.push_back(static_cast<char>(0xE0 | (cp >> 12)));
    out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
    out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
  } else {
    out.push_back(static_cast<char>(0xF0 | (cp >> 18)));
    out.push_back(static_cast<char>(0x80 | ((cp >> 12) & 0x3F)));
    out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
    out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
  }
}

std::string utf16be_to_utf8(std::string_view bytes) {
  std::string out;
  out.reserve(bytes.size());
  for (size_t i = 0; i + 1 < bytes.size(); i += 2) {
    uint32_t u = (static_cast<uint8_t>(bytes[i]) << 8) | static_cast<uint8_t>(bytes[i + 1]);
    if (u >= 0xD800 && u <= 0xDBFF && i + 3 < bytes.size()) {
      uint32_t lo = (static_cast<uint8_t>(bytes[i + 2]) << 8) | static_cast<uint8_t>(bytes[i + 3]);
      if (lo >= 0xDC00 && lo <= 0xDFFF) {
        u = 0x10000 + (((u - 0xD800) << 10) | (lo - 0xDC00));
        i += 2;
      }
    }
    append_utf8_cp(out, u);
  }
  return out;
}

using ToUnicodeMap = std::unordered_map<uint32_t, std::string>;

std::string decode_pdf_bytes(std::string_view raw, const ToUnicodeMap* tounicode = nullptr) {
  if (raw.size() >= 2 && static_cast<uint8_t>(raw[0]) == 0xFE &&
      static_cast<uint8_t>(raw[1]) == 0xFF) {
    return utf16be_to_utf8(raw.substr(2));
  }
  std::string out;
  out.reserve(raw.size());
  if (tounicode && !tounicode->empty()) {
    size_t i = 0;
    while (i < raw.size()) {
      bool matched = false;
      if (i + 1 < raw.size()) {
        uint32_t k2 = (static_cast<uint8_t>(raw[i]) << 8) | static_cast<uint8_t>(raw[i + 1]);
        if (auto it = tounicode->find(k2); it != tounicode->end()) {
          out += it->second;
          i += 2;
          matched = true;
        }
      }
      if (!matched) {
        uint32_t k1 = static_cast<uint8_t>(raw[i]);
        if (auto it = tounicode->find(k1); it != tounicode->end()) {
          out += it->second;
        } else {
          unsigned char c = static_cast<unsigned char>(raw[i]);
          if (c == '\r' || c == '\n' || c == '\t' || (c >= 0x20 && c < 0x7F)) {
            out.push_back(static_cast<char>(c));
          } else if (c >= 0xA0) {
            append_utf8_cp(out, c);
          }
        }
        ++i;
      }
    }
    return out;
  }
  for (unsigned char c : raw) {
    if (c == '\r' || c == '\n' || c == '\t' || (c >= 0x20 && c < 0x7F)) {
      out.push_back(static_cast<char>(c));
    } else if (c >= 0xA0) {
      append_utf8_cp(out, c);
    }
  }
  return out;
}

std::string parse_pdf_literal_string(std::string_view s, size_t& pos) {
  std::string out;
  if (pos >= s.size() || s[pos] != '(') return out;
  ++pos;
  int depth = 1;
  while (pos < s.size() && depth > 0) {
    char c = s[pos++];
    if (c == '\\' && pos < s.size()) {
      char e = s[pos++];
      switch (e) {
        case 'n': out.push_back('\n'); break;
        case 'r': out.push_back('\r'); break;
        case 't': out.push_back('\t'); break;
        case 'b': out.push_back('\b'); break;
        case 'f': out.push_back('\f'); break;
        case '(': out.push_back('('); break;
        case ')': out.push_back(')'); break;
        case '\\': out.push_back('\\'); break;
        case '\r':
          if (pos < s.size() && s[pos] == '\n') ++pos;
          break;
        case '\n': break;
        default:
          if (e >= '0' && e <= '7') {
            int val = e - '0';
            for (int k = 0; k < 2 && pos < s.size() && s[pos] >= '0' && s[pos] <= '7'; ++k) {
              val = val * 8 + (s[pos++] - '0');
            }
            out.push_back(static_cast<char>(val & 0xFF));
          } else {
            out.push_back(e);
          }
          break;
      }
    } else if (c == '(') {
      ++depth;
      out.push_back(c);
    } else if (c == ')') {
      --depth;
      if (depth > 0) out.push_back(c);
    } else {
      out.push_back(c);
    }
  }
  return out;
}

int hex_val_p(char c) {
  if (c >= '0' && c <= '9') return c - '0';
  if (c >= 'a' && c <= 'f') return c - 'a' + 10;
  if (c >= 'A' && c <= 'F') return c - 'A' + 10;
  return -1;
}

std::string parse_pdf_hex_string(std::string_view s, size_t& pos) {
  std::string out;
  if (pos >= s.size() || s[pos] != '<') return out;
  ++pos;
  int hi = -1;
  while (pos < s.size()) {
    char c = s[pos++];
    if (c == '>') break;
    if (std::isspace(static_cast<unsigned char>(c))) continue;
    int v = hex_val_p(c);
    if (v < 0) continue;
    if (hi < 0) hi = v;
    else {
      out.push_back(static_cast<char>((hi << 4) | v));
      hi = -1;
    }
  }
  if (hi >= 0) out.push_back(static_cast<char>(hi << 4));
  return out;
}

bool inflate_zlib_bounded(std::string_view src, std::string& dst, size_t max_out) {
  z_stream zs{};
  zs.next_in = reinterpret_cast<Bytef*>(const_cast<char*>(src.data()));
  zs.avail_in = static_cast<uInt>(std::min<size_t>(src.size(), UINT32_MAX));
  if (inflateInit(&zs) != Z_OK) return false;
  char buf[16384];
  dst.clear();
  int rc = Z_OK;
  while (rc == Z_OK) {
    zs.next_out = reinterpret_cast<Bytef*>(buf);
    zs.avail_out = sizeof(buf);
    rc = inflate(&zs, 0);
    size_t got = sizeof(buf) - zs.avail_out;
    if (got > 0) {
      if (dst.size() + got > max_out) {
        inflateEnd(&zs);
        return false;
      }
      dst.append(buf, got);
    }
  }
  inflateEnd(&zs);
  return rc == Z_STREAM_END || !dst.empty();
}

bool decode_ascii_hex(std::string_view src, std::string& dst, size_t max_out) {
  dst.clear();
  int hi = -1;
  for (char c : src) {
    if (c == '>') break;
    if (is_pdf_ws(static_cast<unsigned char>(c))) continue;
    int v = hex_val_p(c);
    if (v < 0) continue;
    if (hi < 0) hi = v;
    else {
      if (dst.size() >= max_out) return false;
      dst.push_back(static_cast<char>((hi << 4) | v));
      hi = -1;
    }
  }
  if (hi >= 0 && dst.size() < max_out) dst.push_back(static_cast<char>(hi << 4));
  return true;
}

bool decode_ascii85(std::string_view src, std::string& dst, size_t max_out) {
  dst.clear();
  uint32_t tuple = 0;
  int count = 0;
  for (size_t i = 0; i < src.size(); ++i) {
    unsigned char c = static_cast<unsigned char>(src[i]);
    if (is_pdf_ws(c)) continue;
    if (c == '~') break;
    if (c == 'z' && count == 0) {
      if (dst.size() + 4 > max_out) return false;
      dst.append(4, '\0');
      continue;
    }
    if (c < '!' || c > 'u') continue;
    tuple = tuple * 85u + static_cast<uint32_t>(c - '!');
    if (++count == 5) {
      if (dst.size() + 4 > max_out) return false;
      dst.push_back(static_cast<char>((tuple >> 24) & 0xFF));
      dst.push_back(static_cast<char>((tuple >> 16) & 0xFF));
      dst.push_back(static_cast<char>((tuple >> 8) & 0xFF));
      dst.push_back(static_cast<char>(tuple & 0xFF));
      tuple = 0;
      count = 0;
    }
  }
  if (count > 1) {
    for (int k = count; k < 5; ++k) tuple = tuple * 85u + 84u;
    int emit = count - 1;
    if (dst.size() + static_cast<size_t>(emit) > max_out) return false;
    for (int k = 0; k < emit; ++k) {
      dst.push_back(static_cast<char>((tuple >> (24 - 8 * k)) & 0xFF));
    }
  }
  return true;
}

bool unfilter_png_rows(std::string& data, size_t columns) {
  if (columns == 0 || columns > (1u << 20)) return false;
  size_t stride = columns + 1;
  if (data.size() < stride) return false;
  size_t rows = data.size() / stride;
  std::string out;
  out.resize(rows * columns);
  auto paeth = [](uint8_t a, uint8_t b, uint8_t c) -> uint8_t {
    int p = static_cast<int>(a) + static_cast<int>(b) - static_cast<int>(c);
    int pa = std::abs(p - static_cast<int>(a));
    int pb = std::abs(p - static_cast<int>(b));
    int pc = std::abs(p - static_cast<int>(c));
    if (pa <= pb && pa <= pc) return a;
    if (pb <= pc) return b;
    return c;
  };
  for (size_t r = 0; r < rows; ++r) {
    uint8_t ft = static_cast<uint8_t>(data[r * stride]);
    const uint8_t* src = reinterpret_cast<const uint8_t*>(data.data() + r * stride + 1);
    uint8_t* dst = reinterpret_cast<uint8_t*>(out.data() + r * columns);
    const uint8_t* prev = r > 0 ? reinterpret_cast<const uint8_t*>(out.data() + (r - 1) * columns) : nullptr;
    for (size_t x = 0; x < columns; ++x) {
      uint8_t a = x > 0 ? dst[x - 1] : 0;
      uint8_t b = prev ? prev[x] : 0;
      uint8_t c = (prev && x > 0) ? prev[x - 1] : 0;
      uint8_t v = src[x];
      switch (ft) {
        case 0: dst[x] = v; break;
        case 1: dst[x] = static_cast<uint8_t>(v + a); break;
        case 2: dst[x] = static_cast<uint8_t>(v + b); break;
        case 3: dst[x] = static_cast<uint8_t>(v + ((static_cast<int>(a) + static_cast<int>(b)) >> 1)); break;
        case 4: dst[x] = static_cast<uint8_t>(v + paeth(a, b, c)); break;
        default: dst[x] = v; break;
      }
    }
  }
  data.swap(out);
  return true;
}

// Finds "/Key" in a PDF dictionary ensuring exact key boundary (so /Page != /Pages).
size_t find_dict_key_value_pos(std::string_view dict, std::string_view key) {
  size_t pos = 0;
  int nested = 0;
  while (pos < dict.size()) {
    char c = dict[pos];
    if (c == '(') {
      parse_pdf_literal_string(dict, pos);
      continue;
    }
    if (c == '<') {
      if (pos + 1 < dict.size() && dict[pos + 1] == '<') {
        ++nested;
        pos += 2;
        continue;
      }
      parse_pdf_hex_string(dict, pos);
      continue;
    }
    if (c == '>' && pos + 1 < dict.size() && dict[pos + 1] == '>') {
      if (nested > 0) --nested;
      pos += 2;
      continue;
    }
    if (nested == 1 && c == '/' && dict.substr(pos).starts_with(key)) {
      size_t after = pos + key.size();
      if (after >= dict.size() || is_pdf_ws(static_cast<unsigned char>(dict[after])) ||
          is_pdf_delim(static_cast<unsigned char>(dict[after]))) {
        skip_pdf_ws(dict, after);
        return after;
      }
    }
    ++pos;
  }
  return std::string_view::npos;
}

bool parse_uint64_at(std::string_view s, size_t& pos, uint64_t& out) {
  skip_pdf_ws(s, pos);
  if (pos >= s.size() || !std::isdigit(static_cast<unsigned char>(s[pos]))) return false;
  uint64_t v = 0;
  while (pos < s.size() && std::isdigit(static_cast<unsigned char>(s[pos]))) {
    v = v * 10 + static_cast<uint64_t>(s[pos] - '0');
    ++pos;
  }
  out = v;
  return true;
}

bool parse_indirect_ref_at(std::string_view s, size_t& pos, uint32_t& out_num) {
  size_t save = pos;
  uint64_t num = 0, gen = 0;
  if (!parse_uint64_at(s, pos, num)) { pos = save; return false; }
  if (!parse_uint64_at(s, pos, gen)) { pos = save; return false; }
  skip_pdf_ws(s, pos);
  if (pos < s.size() && s[pos] == 'R' &&
      (pos + 1 >= s.size() || is_pdf_ws(static_cast<unsigned char>(s[pos + 1])) ||
       is_pdf_delim(static_cast<unsigned char>(s[pos + 1])))) {
    ++pos;
    if (num == 0 || num > UINT32_MAX) { pos = save; return false; }
    out_num = static_cast<uint32_t>(num);
    return true;
  }
  pos = save;
  return false;
}

// Extract balanced top-level << ... >> dictionary slice starting at/after start_pos.
std::string_view extract_dict_slice(std::string_view s, size_t start_pos = 0) {
  size_t open = s.find("<<", start_pos);
  if (open == std::string_view::npos) return {};
  int depth = 0;
  size_t i = open;
  while (i < s.size()) {
    char c = s[i];
    if (c == '(') {
      parse_pdf_literal_string(s, i);
      continue;
    }
    if (c == '<' && i + 1 < s.size() && s[i + 1] == '<') {
      ++depth;
      i += 2;
      continue;
    }
    if (c == '<') {
      parse_pdf_hex_string(s, i);
      continue;
    }
    if (c == '>' && i + 1 < s.size() && s[i + 1] == '>') {
      --depth;
      i += 2;
      if (depth == 0) return s.substr(open, i - open);
      continue;
    }
    ++i;
  }
  return s.substr(open);
}

std::string_view extract_array_slice(std::string_view s, size_t pos) {
  skip_pdf_ws(s, pos);
  if (pos >= s.size() || s[pos] != '[') return {};
  size_t start = pos;
  int depth = 0;
  while (pos < s.size()) {
    char c = s[pos];
    if (c == '(') { parse_pdf_literal_string(s, pos); continue; }
    if (c == '[') { ++depth; ++pos; continue; }
    if (c == ']') {
      --depth;
      ++pos;
      if (depth == 0) return s.substr(start, pos - start);
      continue;
    }
    ++pos;
  }
  return {};
}

uint32_t dict_find_ref(std::string_view dict, std::string_view key) {
  size_t p = find_dict_key_value_pos(dict, key);
  if (p == std::string_view::npos) return 0;
  uint32_t ref = 0;
  return parse_indirect_ref_at(dict, p, ref) ? ref : 0;
}

std::string_view dict_find_name(std::string_view dict, std::string_view key) {
  size_t p = find_dict_key_value_pos(dict, key);
  if (p == std::string_view::npos || p >= dict.size() || dict[p] != '/') return {};
  size_t s = p + 1;
  size_t e = s;
  while (e < dict.size() && !is_pdf_ws(static_cast<unsigned char>(dict[e])) &&
         !is_pdf_delim(static_cast<unsigned char>(dict[e]))) {
    ++e;
  }
  return dict.substr(s, e - s);
}

bool dict_find_uint(std::string_view dict, std::string_view key, uint64_t& out) {
  size_t p = find_dict_key_value_pos(dict, key);
  if (p == std::string_view::npos) return false;
  // Ensure it's not an indirect ref N G R
  size_t save = p;
  uint32_t dummy_ref = 0;
  if (parse_indirect_ref_at(dict, p, dummy_ref)) return false;
  p = save;
  return parse_uint64_at(dict, p, out);
}

std::vector<uint64_t> parse_uint_array(std::string_view arr) {
  std::vector<uint64_t> out;
  size_t p = 0;
  skip_pdf_ws(arr, p);
  if (p >= arr.size() || arr[p] != '[') return out;
  ++p;
  while (p < arr.size() && out.size() < 256) {
    skip_pdf_ws(arr, p);
    if (p >= arr.size() || arr[p] == ']') break;
    uint64_t v = 0;
    if (!parse_uint64_at(arr, p, v)) break;
    out.push_back(v);
  }
  return out;
}

std::string extract_string_from_dict(std::string_view dict, std::string_view key) {
  size_t i = find_dict_key_value_pos(dict, key);
  if (i == std::string_view::npos || i >= dict.size()) return {};
  if (dict[i] == '(') {
    return SecurityPolicy::sanitize_untrusted_text(
        decode_pdf_bytes(parse_pdf_literal_string(dict, i)), true);
  }
  if (dict[i] == '<' && (i + 1 >= dict.size() || dict[i + 1] != '<')) {
    return SecurityPolicy::sanitize_untrusted_text(
        decode_pdf_bytes(parse_pdf_hex_string(dict, i)), true);
  }
  return {};
}

std::string extract_info_field_fallback(std::string_view raw_pdf, std::string_view key) {
  size_t pos = 0;
  while ((pos = raw_pdf.find(key, pos)) != std::string_view::npos) {
    size_t i = pos + key.size();
    if (i < raw_pdf.size() && (std::isalpha(static_cast<unsigned char>(raw_pdf[i])) || raw_pdf[i] == '_')) {
      pos = i;
      continue;
    }
    while (i < raw_pdf.size() && std::isspace(static_cast<unsigned char>(raw_pdf[i]))) ++i;
    if (i < raw_pdf.size() && raw_pdf[i] == '(') {
      std::string raw = parse_pdf_literal_string(raw_pdf, i);
      return SecurityPolicy::sanitize_untrusted_text(decode_pdf_bytes(raw), true);
    }
    if (i < raw_pdf.size() && raw_pdf[i] == '<' && (i + 1 >= raw_pdf.size() || raw_pdf[i + 1] != '<')) {
      std::string raw = parse_pdf_hex_string(raw_pdf, i);
      return SecurityPolicy::sanitize_untrusted_text(decode_pdf_bytes(raw), true);
    }
    pos = i;
  }
  return {};
}

int count_pdf_pages_fallback(std::string_view raw_pdf) {
  int pages = 0;
  size_t pos = 0;
  while ((pos = raw_pdf.find("/Type", pos)) != std::string_view::npos) {
    size_t i = pos + 5;
    while (i < raw_pdf.size() && std::isspace(static_cast<unsigned char>(raw_pdf[i]))) ++i;
    if (raw_pdf.substr(i, 5) == "/Page") {
      size_t after = i + 5;
      if (after >= raw_pdf.size() ||
          (!std::isalnum(static_cast<unsigned char>(raw_pdf[after])) && raw_pdf[after] != '_')) {
        ++pages;
      }
    }
    pos = i;
  }
  return pages;
}

uint32_t hex_to_u32(std::string_view bytes) {
  uint32_t v = 0;
  for (unsigned char c : bytes) v = (v << 8) | c;
  return v;
}

void parse_tounicode_cmap(std::string_view cmap, ToUnicodeMap& out_map) {
  size_t pos = 0;
  while ((pos = cmap.find("beginbfchar", pos)) != std::string_view::npos) {
    pos += 11;
    size_t end = cmap.find("endbfchar", pos);
    if (end == std::string_view::npos) break;
    std::string_view blk = cmap.substr(pos, end - pos);
    size_t i = 0;
    while (i < blk.size()) {
      size_t k0 = blk.find('<', i);
      if (k0 == std::string_view::npos) break;
      std::string kbytes = parse_pdf_hex_string(blk, k0);
      size_t v0 = blk.find('<', k0);
      if (v0 == std::string_view::npos) break;
      std::string vbytes = parse_pdf_hex_string(blk, v0);
      i = v0;
      if (!kbytes.empty() && !vbytes.empty() && out_map.size() < 4096) {
        out_map[hex_to_u32(kbytes)] = utf16be_to_utf8(vbytes);
      }
    }
    pos = end + 9;
  }
  pos = 0;
  while ((pos = cmap.find("beginbfrange", pos)) != std::string_view::npos) {
    pos += 12;
    size_t end = cmap.find("endbfrange", pos);
    if (end == std::string_view::npos) break;
    std::string_view blk = cmap.substr(pos, end - pos);
    size_t i = 0;
    while (i < blk.size()) {
      size_t a0 = blk.find('<', i);
      if (a0 == std::string_view::npos) break;
      std::string abytes = parse_pdf_hex_string(blk, a0);
      size_t b0 = blk.find('<', a0);
      if (b0 == std::string_view::npos) break;
      std::string bbytes = parse_pdf_hex_string(blk, b0);
      skip_pdf_ws(blk, b0);
      uint32_t start = hex_to_u32(abytes);
      uint32_t stop = hex_to_u32(bbytes);
      if (b0 < blk.size() && blk[b0] == '<') {
        std::string vbytes = parse_pdf_hex_string(blk, b0);
        uint32_t u = hex_to_u32(vbytes);
        if (stop >= start && stop - start <= 512) {
          for (uint32_t code = start; code <= stop && out_map.size() < 4096; ++code) {
            std::string utf;
            append_utf8_cp(utf, u + (code - start));
            out_map[code] = std::move(utf);
          }
        }
        i = b0;
      } else if (b0 < blk.size() && blk[b0] == '[') {
        // Array form: <start> <end> [ <u1> <u2> ... ]
        ++b0;
        uint32_t code = start;
        while (b0 < blk.size() && blk[b0] != ']' && code <= stop && out_map.size() < 4096) {
          skip_pdf_ws(blk, b0);
          if (b0 < blk.size() && blk[b0] == '<') {
            std::string vbytes = parse_pdf_hex_string(blk, b0);
            if (!vbytes.empty()) out_map[code] = utf16be_to_utf8(vbytes);
            ++code;
          } else {
            break;
          }
        }
        size_t close_br = blk.find(']', b0);
        i = close_br == std::string_view::npos ? blk.size() : (close_br + 1);
      } else {
        i = b0;
      }
    }
    pos = end + 10;
  }
}

struct PdfDocIndex {
  std::string_view raw;
  std::unordered_map<uint32_t, std::string_view> raw_objs;
  std::unordered_map<uint32_t, std::string> unpacked_objs;
  std::unordered_map<uint32_t, uint32_t> compressed_in_objstm;  // obj_num -> objstm_num
  std::unordered_set<uint32_t> objstm_ids;
  uint32_t root_obj = 0;
  uint32_t info_obj = 0;
  bool has_images = false;
  size_t total_inflated = 0;

  std::string_view get_obj(uint32_t num) const {
    if (auto it = unpacked_objs.find(num); it != unpacked_objs.end()) return it->second;
    if (auto it = raw_objs.find(num); it != raw_objs.end()) return it->second;
    return {};
  }

  std::string_view slice_indirect_obj_at(size_t offset, uint32_t* out_obj_num = nullptr) const {
    if (offset >= raw.size()) return {};
    size_t p = offset;
    skip_pdf_ws(raw, p);
    uint64_t onum = 0, gen = 0;
    if (!parse_uint64_at(raw, p, onum) || !parse_uint64_at(raw, p, gen)) return {};
    skip_pdf_ws(raw, p);
    if (!raw.substr(p).starts_with("obj")) return {};
    p += 3;
    if (p < raw.size() && !is_pdf_ws(static_cast<unsigned char>(raw[p])) &&
        !is_pdf_delim(static_cast<unsigned char>(raw[p]))) {
      return {};
    }
    skip_pdf_ws(raw, p);
    if (out_obj_num && onum <= UINT32_MAX) *out_obj_num = static_cast<uint32_t>(onum);
    size_t body_start = p;
    // If dict has stream with direct /Length, jump past binary stream payload before searching endobj
    size_t end_pos = std::string_view::npos;
    if (p < raw.size() && raw[p] == '<' && p + 1 < raw.size() && raw[p + 1] == '<') {
      std::string_view d = extract_dict_slice(raw, p);
      size_t after_d = p + d.size();
      skip_pdf_ws(raw, after_d);
      if (raw.substr(after_d).starts_with("stream")) {
        size_t s0 = after_d + 6;
        if (s0 < raw.size() && raw[s0] == '\r') ++s0;
        if (s0 < raw.size() && raw[s0] == '\n') ++s0;
        uint64_t len = 0;
        if (dict_find_uint(d, "/Length", len) && s0 + len <= raw.size()) {
          size_t es = s0 + static_cast<size_t>(len);
          skip_pdf_ws(raw, es);
          if (raw.substr(es).starts_with("endstream")) {
            end_pos = raw.find("endobj", es + 9);
          }
        }
        if (end_pos == std::string_view::npos) {
          size_t es = raw.find("endstream", s0);
          if (es != std::string_view::npos) end_pos = raw.find("endobj", es + 9);
        }
      }
    }
    if (end_pos == std::string_view::npos) end_pos = raw.find("endobj", body_start);
    if (end_pos == std::string_view::npos) end_pos = raw.size();
    return trim_p(raw.substr(body_start, end_pos - body_start));
  }

  bool extract_stream_data(std::string_view obj_body, std::string& out_decoded) {
    out_decoded.clear();
    if (total_inflated >= kMaxInflatedStreamBytes) return false;
    std::string_view dict = extract_dict_slice(obj_body, 0);
    if (dict.empty()) return false;
    size_t pos = static_cast<size_t>(dict.data() - obj_body.data()) + dict.size();
    skip_pdf_ws(obj_body, pos);
    if (!obj_body.substr(pos).starts_with("stream")) return false;
    size_t data_start = pos + 6;
    if (data_start < obj_body.size() && obj_body[data_start] == '\r') ++data_start;
    if (data_start < obj_body.size() && obj_body[data_start] == '\n') ++data_start;
    else return false;

    size_t data_end = std::string_view::npos;
    uint64_t len = 0;
    if (dict_find_uint(dict, "/Length", len) && data_start + len <= obj_body.size()) {
      size_t cand = data_start + static_cast<size_t>(len);
      size_t chk = cand;
      while (chk < obj_body.size() && (obj_body[chk] == '\r' || obj_body[chk] == '\n')) ++chk;
      if (obj_body.substr(chk).starts_with("endstream")) {
        data_end = cand;
      }
    }
    if (data_end == std::string_view::npos) {
      size_t es = obj_body.find("endstream", data_start);
      if (es == std::string_view::npos) return false;
      data_end = es;
      while (data_end > data_start &&
             (obj_body[data_end - 1] == '\n' || obj_body[data_end - 1] == '\r')) {
        --data_end;
      }
    }
    std::string_view stream_bytes = obj_body.substr(data_start, data_end - data_start);
    bool is_flate = (dict.find("/FlateDecode") != std::string_view::npos ||
                     dict.find("/Fl") != std::string_view::npos);
    bool is_ahex = (dict.find("/ASCIIHexDecode") != std::string_view::npos);
    bool is_a85 = (dict.find("/ASCII85Decode") != std::string_view::npos);

    size_t remain = kMaxInflatedStreamBytes - total_inflated;
    std::string cur;
    if (is_ahex) {
      if (!decode_ascii_hex(stream_bytes, cur, remain)) return false;
      stream_bytes = cur;
    } else if (is_a85) {
      if (!decode_ascii85(stream_bytes, cur, remain)) return false;
      stream_bytes = cur;
    }
    if (is_flate) {
      std::string inf;
      if (!inflate_zlib_bounded(stream_bytes, inf, remain)) return false;
      out_decoded.swap(inf);
    } else {
      if (stream_bytes.size() > remain) return false;
      out_decoded.assign(stream_bytes.data(), stream_bytes.size());
    }
    total_inflated += out_decoded.size();

    // Optional PNG predictor unfiltering from /DecodeParms << /Predictor N /Columns C >>
    size_t dp_pos = find_dict_key_value_pos(dict, "/DecodeParms");
    if (dp_pos != std::string_view::npos && dp_pos < dict.size() && dict[dp_pos] == '<') {
      std::string_view dp = extract_dict_slice(dict, dp_pos);
      uint64_t pred = 0, cols = 1;
      dict_find_uint(dp, "/Predictor", pred);
      dict_find_uint(dp, "/Columns", cols);
      if (pred >= 10 && cols > 0) {
        unfilter_png_rows(out_decoded, static_cast<size_t>(cols));
      }
    }
    return true;
  }

  void parse_xref_at(size_t offset, std::unordered_set<size_t>& visited, int depth) {
    if (depth >= 8 || offset >= raw.size() || !visited.insert(offset).second) return;
    size_t p = offset;
    skip_pdf_ws(raw, p);
    if (raw.substr(p).starts_with("xref")) {
      p += 4;
      while (p < raw.size()) {
        skip_pdf_ws(raw, p);
        if (raw.substr(p).starts_with("trailer")) {
          p += 7;
          std::string_view tr = extract_dict_slice(raw, p);
          if (root_obj == 0) root_obj = dict_find_ref(tr, "/Root");
          if (info_obj == 0) info_obj = dict_find_ref(tr, "/Info");
          uint64_t prev = 0;
          if (dict_find_uint(tr, "/Prev", prev)) parse_xref_at(static_cast<size_t>(prev), visited, depth + 1);
          break;
        }
        uint64_t first = 0, count = 0;
        if (!parse_uint64_at(raw, p, first) || !parse_uint64_at(raw, p, count)) break;
        if (count > 200000) break;
        for (uint64_t k = 0; k < count; ++k) {
          uint64_t off = 0, gen = 0;
          if (!parse_uint64_at(raw, p, off) || !parse_uint64_at(raw, p, gen)) return;
          skip_pdf_ws(raw, p);
          if (p >= raw.size()) return;
          char flag = raw[p++];
          uint64_t id = first + k;
          if (flag == 'n' && id > 0 && id <= UINT32_MAX && off > 0 && off < raw.size()) {
            uint32_t oid = static_cast<uint32_t>(id);
            if (!raw_objs.count(oid)) {
              auto body = slice_indirect_obj_at(static_cast<size_t>(off));
              if (!body.empty()) raw_objs[oid] = body;
            }
          }
        }
      }
      return;
    }
    // Compressed /Type /XRef stream
    uint32_t xref_oid = 0;
    std::string_view body = slice_indirect_obj_at(offset, &xref_oid);
    if (body.empty()) return;
    std::string_view dict = extract_dict_slice(body, 0);
    if (dict_find_name(dict, "/Type") != "XRef") return;
    if (root_obj == 0) root_obj = dict_find_ref(dict, "/Root");
    if (info_obj == 0) info_obj = dict_find_ref(dict, "/Info");
    uint64_t size_val = 0;
    dict_find_uint(dict, "/Size", size_val);
    size_t wp = find_dict_key_value_pos(dict, "/W");
    auto w = (wp != std::string_view::npos) ? parse_uint_array(extract_array_slice(dict, wp)) : std::vector<uint64_t>{};
    if (w.size() == 3) {
      size_t w0 = static_cast<size_t>(w[0]);
      size_t w1 = static_cast<size_t>(w[1]);
      size_t w2 = static_cast<size_t>(w[2]);
      size_t ent_sz = w0 + w1 + w2;
      if (ent_sz > 0 && ent_sz <= 32) {
        std::vector<uint64_t> idx_arr;
        size_t ip = find_dict_key_value_pos(dict, "/Index");
        if (ip != std::string_view::npos) {
          idx_arr = parse_uint_array(extract_array_slice(dict, ip));
        }
        if (idx_arr.size() < 2) {
          idx_arr = {0, size_val};
        }
        std::string decoded;
        if (extract_stream_data(body, decoded)) {
          auto read_be = [&](size_t off, size_t len) -> uint64_t {
            uint64_t v = 0;
            for (size_t i = 0; i < len && off + i < decoded.size(); ++i) {
              v = (v << 8) | static_cast<uint8_t>(decoded[off + i]);
            }
            return v;
          };
          size_t cursor = 0;
          for (size_t s = 0; s + 1 < idx_arr.size(); s += 2) {
            uint64_t first = idx_arr[s];
            uint64_t count = idx_arr[s + 1];
            for (uint64_t k = 0; k < count && cursor + ent_sz <= decoded.size(); ++k) {
              uint64_t f0 = (w0 == 0) ? 1 : read_be(cursor, w0);
              uint64_t f1 = read_be(cursor + w0, w1);
              (void)read_be(cursor + w0 + w1, w2);
              cursor += ent_sz;
              uint64_t id = first + k;
              if (id == 0 || id > UINT32_MAX) continue;
              uint32_t oid = static_cast<uint32_t>(id);
              if (f0 == 1 && f1 > 0 && f1 < raw.size() && !raw_objs.count(oid)) {
                auto obody = slice_indirect_obj_at(static_cast<size_t>(f1));
                if (!obody.empty()) raw_objs[oid] = obody;
              } else if (f0 == 2 && f1 > 0 && f1 <= UINT32_MAX && !compressed_in_objstm.count(oid)) {
                uint32_t stm_id = static_cast<uint32_t>(f1);
                compressed_in_objstm[oid] = stm_id;
                objstm_ids.insert(stm_id);
              }
            }
          }
        }
      }
    }
    uint64_t prev = 0;
    if (dict_find_uint(dict, "/Prev", prev)) {
      parse_xref_at(static_cast<size_t>(prev), visited, depth + 1);
    }
  }

  void linear_fallback_scan() {
    size_t pos = 0;
    while (pos < raw.size() && raw_objs.size() < 50000) {
      size_t obj_kw = raw.find(" obj", pos);
      if (obj_kw == std::string_view::npos) break;
      // Walk backward to find "N G"
      size_t back = obj_kw;
      while (back > 0 && (raw[back - 1] == ' ' || raw[back - 1] == '\t')) --back;
      size_t gen_end = back;
      while (back > 0 && std::isdigit(static_cast<unsigned char>(raw[back - 1]))) --back;
      if (back == gen_end) { pos = obj_kw + 4; continue; }
      while (back > 0 && (raw[back - 1] == ' ' || raw[back - 1] == '\t')) --back;
      size_t num_end = back;
      while (back > 0 && std::isdigit(static_cast<unsigned char>(raw[back - 1]))) --back;
      if (back == num_end) { pos = obj_kw + 4; continue; }
      if (back > 0 && !is_pdf_ws(static_cast<unsigned char>(raw[back - 1]))) {
        pos = obj_kw + 4;
        continue;
      }
      uint32_t oid = 0;
      auto body = slice_indirect_obj_at(back, &oid);
      if (!body.empty() && oid > 0 && !raw_objs.count(oid)) {
        raw_objs[oid] = body;
        std::string_view dict = extract_dict_slice(body, 0);
        if (dict_find_name(dict, "/Type") == "ObjStm") objstm_ids.insert(oid);
        if (root_obj == 0 && dict_find_name(dict, "/Type") == "Catalog") root_obj = oid;
      }
      pos = obj_kw + 4;
    }
  }

  void unpack_objstms() {
    // Also discover any raw_objs tagged /Type /ObjStm
    for (const auto& [oid, body] : raw_objs) {
      if (body.size() >= 12 && body[0] == '<' && body[1] == '<') {
        std::string_view d = extract_dict_slice(body, 0);
        if (dict_find_name(d, "/Type") == "ObjStm") objstm_ids.insert(oid);
      }
    }
    for (uint32_t stm_id : objstm_ids) {
      auto it = raw_objs.find(stm_id);
      if (it == raw_objs.end()) continue;
      std::string_view dict = extract_dict_slice(it->second, 0);
      uint64_t n = 0, first = 0;
      if (!dict_find_uint(dict, "/N", n) || !dict_find_uint(dict, "/First", first)) continue;
      if (n == 0 || n > 10000) continue;
      std::string decoded;
      if (!extract_stream_data(it->second, decoded)) continue;
      if (first > decoded.size()) continue;
      std::string_view hdr(decoded.data(), static_cast<size_t>(first));
      std::vector<std::pair<uint32_t, size_t>> entries;
      entries.reserve(static_cast<size_t>(n));
      size_t hp = 0;
      for (uint64_t k = 0; k < n; ++k) {
        uint64_t on = 0, off = 0;
        if (!parse_uint64_at(hdr, hp, on) || !parse_uint64_at(hdr, hp, off)) break;
        if (on > 0 && on <= UINT32_MAX && static_cast<size_t>(first) + static_cast<size_t>(off) <= decoded.size()) {
          entries.emplace_back(static_cast<uint32_t>(on), static_cast<size_t>(first) + static_cast<size_t>(off));
        }
      }
      for (size_t k = 0; k < entries.size(); ++k) {
        uint32_t on = entries[k].first;
        size_t s = entries[k].second;
        size_t e = (k + 1 < entries.size() && entries[k + 1].second >= s)
                       ? entries[k + 1].second
                       : decoded.size();
        if (!unpacked_objs.count(on) && e >= s && e <= decoded.size()) {
          unpacked_objs[on] = std::string(trim_p(std::string_view(decoded).substr(s, e - s)));
        }
      }
    }
  }

  void build() {
    size_t tail_off = raw.size() > 2048 ? (raw.size() - 2048) : 0;
    size_t sx = raw.rfind("startxref", std::string_view::npos);
    if (sx != std::string_view::npos && sx >= tail_off) {
      size_t p = sx + 9;
      uint64_t off = 0;
      if (parse_uint64_at(raw, p, off)) {
        std::unordered_set<size_t> vis;
        parse_xref_at(static_cast<size_t>(off), vis, 0);
      }
    }
    if (raw_objs.empty() || root_obj == 0) {
      linear_fallback_scan();
    }
    unpack_objstms();
    if (root_obj == 0) {
      for (const auto& [oid, body] : unpacked_objs) {
        if (!body.empty() && body[0] == '<' && dict_find_name(extract_dict_slice(body, 0), "/Type") == "Catalog") {
          root_obj = oid;
          break;
        }
      }
    }
    if (root_obj == 0) {
      for (const auto& [oid, body] : raw_objs) {
        if (!body.empty() && body[0] == '<' && dict_find_name(extract_dict_slice(body, 0), "/Type") == "Catalog") {
          root_obj = oid;
          break;
        }
      }
    }
  }

  std::vector<uint32_t> resolve_ref_list(std::string_view dict, std::string_view key) const {
    std::vector<uint32_t> out;
    size_t p = find_dict_key_value_pos(dict, key);
    if (p == std::string_view::npos || p >= dict.size()) return out;
    uint32_t single_ref = 0;
    size_t save = p;
    if (parse_indirect_ref_at(dict, p, single_ref)) {
      std::string_view target = get_obj(single_ref);
      if (!target.empty() && target.front() == '[') {
        size_t ap = 1;
        while (ap < target.size() && out.size() < 512) {
          uint32_t r = 0;
          if (parse_indirect_ref_at(target, ap, r)) out.push_back(r);
          else {
            skip_pdf_ws(target, ap);
            if (ap >= target.size() || target[ap] == ']') break;
            ++ap;
          }
        }
        return out;
      }
      out.push_back(single_ref);
      return out;
    }
    p = save;
    std::string_view arr = extract_array_slice(dict, p);
    if (!arr.empty()) {
      size_t ap = 1;
      while (ap < arr.size() && out.size() < 512) {
        uint32_t r = 0;
        if (parse_indirect_ref_at(arr, ap, r)) out.push_back(r);
        else {
          skip_pdf_ws(arr, ap);
          if (ap >= arr.size() || arr[ap] == ']') break;
          ++ap;
        }
      }
    }
    return out;
  }

  std::string_view resolve_subdict(std::string_view parent_dict, std::string_view key) const {
    size_t p = find_dict_key_value_pos(parent_dict, key);
    if (p == std::string_view::npos || p >= parent_dict.size()) return {};
    if (parent_dict[p] == '<' && p + 1 < parent_dict.size() && parent_dict[p + 1] == '<') {
      return extract_dict_slice(parent_dict, p);
    }
    uint32_t ref = 0;
    if (parse_indirect_ref_at(parent_dict, p, ref)) {
      std::string_view t = get_obj(ref);
      if (!t.empty() && t.front() == '<') return extract_dict_slice(t, 0);
    }
    return {};
  }
};

struct PageEntry {
  std::vector<uint32_t> content_ids;
  std::string_view resources_dict;
};

void collect_pages_dfs(const PdfDocIndex& idx,
                       uint32_t node_id,
                       std::string_view inherited_res,
                       std::unordered_set<uint32_t>& visited,
                       std::vector<PageEntry>& out_pages,
                       int depth) {
  if (depth > kMaxTreeDepth || out_pages.size() >= kMaxPagesWalk || node_id == 0) return;
  if (!visited.insert(node_id).second) return;
  std::string_view body = idx.get_obj(node_id);
  if (body.empty()) return;
  std::string_view dict = extract_dict_slice(body, 0);
  if (dict.empty()) return;

  std::string_view res = idx.resolve_subdict(dict, "/Resources");
  if (res.empty()) res = inherited_res;

  std::string_view type = dict_find_name(dict, "/Type");
  if (type == "Page") {
    PageEntry pe;
    pe.content_ids = idx.resolve_ref_list(dict, "/Contents");
    pe.resources_dict = res;
    out_pages.push_back(std::move(pe));
    return;
  }
  auto kids = idx.resolve_ref_list(dict, "/Kids");
  for (uint32_t k : kids) {
    collect_pages_dfs(idx, k, res, visited, out_pages, depth + 1);
    if (out_pages.size() >= kMaxPagesWalk) break;
  }
}

void parse_font_dict_refs(std::string_view font_dict,
                          std::vector<std::pair<std::string, uint32_t>>& out) {
  if (font_dict.size() < 4 || !font_dict.starts_with("<<")) return;
  size_t pos = 2;
  int nested = 0;
  while (pos < font_dict.size()) {
    skip_pdf_ws(font_dict, pos);
    if (pos >= font_dict.size()) break;
    if (font_dict[pos] == '>' && pos + 1 < font_dict.size() && font_dict[pos + 1] == '>') {
      if (nested == 0) break;
      --nested;
      pos += 2;
      continue;
    }
    if (nested == 0 && font_dict[pos] == '/') {
      size_t ns = pos + 1;
      size_t ne = ns;
      while (ne < font_dict.size() && !is_pdf_ws(static_cast<unsigned char>(font_dict[ne])) &&
             !is_pdf_delim(static_cast<unsigned char>(font_dict[ne]))) {
        ++ne;
      }
      std::string fname(font_dict.substr(ns, ne - ns));
      pos = ne;
      uint32_t fref = 0;
      if (parse_indirect_ref_at(font_dict, pos, fref)) {
        out.emplace_back(std::move(fname), fref);
        continue;
      }
    }
    if (font_dict[pos] == '<' && pos + 1 < font_dict.size() && font_dict[pos + 1] == '<') {
      ++nested;
      pos += 2;
      continue;
    }
    ++pos;
  }
}

void extract_text_from_content_stream(
    std::string_view data,
    const std::unordered_map<std::string, const ToUnicodeMap*>& per_font_maps,
    const ToUnicodeMap* fallback_map,
    std::string& out,
    size_t max_chars) {
  size_t pos = 0;
  const ToUnicodeMap* cur_map = fallback_map;
  double cur_x = 0.0;
  double cur_y = 0.0;
  bool has_pos = false;

  while (pos < data.size() && out.size() < max_chars) {
    size_t bt = data.find("BT", pos);
    if (bt == std::string_view::npos) break;
    bool valid_bt = (bt == 0 || !std::isalpha(static_cast<unsigned char>(data[bt - 1]))) &&
                    (bt + 2 >= data.size() || !std::isalpha(static_cast<unsigned char>(data[bt + 2])));
    if (!valid_bt) {
      pos = bt + 2;
      continue;
    }
    size_t et = data.find("ET", bt + 2);
    if (et == std::string_view::npos) et = data.size();
    std::string_view blk = data.substr(bt + 2, et - (bt + 2));
    pos = (et < data.size()) ? (et + 2) : et;

    std::string last_str;
    std::string last_name;
    std::vector<double> nums;
    std::vector<std::string> arr_strs;
    bool in_array = false;
    size_t i = 0;
    while (i < blk.size() && out.size() < max_chars) {
      char c = blk[i];
      if (std::isspace(static_cast<unsigned char>(c))) {
        ++i;
        continue;
      }
      if (c == '%') {
        while (i < blk.size() && blk[i] != '\n' && blk[i] != '\r') ++i;
        continue;
      }
      if (c == '/') {
        size_t ns = ++i;
        while (i < blk.size() && !is_pdf_ws(static_cast<unsigned char>(blk[i])) &&
               !is_pdf_delim(static_cast<unsigned char>(blk[i]))) {
          ++i;
        }
        last_name.assign(blk.substr(ns, i - ns));
        continue;
      }
      if (c == '(') {
        std::string s = decode_pdf_bytes(parse_pdf_literal_string(blk, i), cur_map);
        if (in_array) arr_strs.push_back(std::move(s));
        else last_str = std::move(s);
        continue;
      }
      if (c == '<') {
        if (i + 1 < blk.size() && blk[i + 1] == '<') { i += 2; continue; }
        std::string s = decode_pdf_bytes(parse_pdf_hex_string(blk, i), cur_map);
        if (in_array) arr_strs.push_back(std::move(s));
        else last_str = std::move(s);
        continue;
      }
      if (c == '[') {
        in_array = true;
        arr_strs.clear();
        ++i;
        continue;
      }
      if (c == ']') {
        in_array = false;
        ++i;
        continue;
      }
      if (c == '\'' || c == '"') {
        if (!out.empty() && out.back() != '\n') out.push_back('\n');
        out += last_str;
        last_str.clear();
        ++i;
        continue;
      }
      if (c == '-' || c == '+' || c == '.' || std::isdigit(static_cast<unsigned char>(c))) {
        size_t n0 = i;
        ++i;
        while (i < blk.size() &&
               (blk[i] == '.' || std::isdigit(static_cast<unsigned char>(blk[i])))) {
          ++i;
        }
        double val = std::strtod(std::string(blk.substr(n0, i - n0)).c_str(), nullptr);
        if (in_array) {
          if (val <= -120.0) arr_strs.emplace_back(" ");
        } else {
          if (nums.size() >= 8) nums.erase(nums.begin());
          nums.push_back(val);
        }
        continue;
      }
      if (std::isalpha(static_cast<unsigned char>(c)) || c == '*') {
        size_t op0 = i;
        while (i < blk.size() &&
               (std::isalpha(static_cast<unsigned char>(blk[i])) || blk[i] == '*')) {
          ++i;
        }
        std::string_view op = blk.substr(op0, i - op0);
        if (op == "Tf") {
          if (auto it = per_font_maps.find(last_name); it != per_font_maps.end()) {
            cur_map = it->second;
          } else {
            cur_map = fallback_map;
          }
          nums.clear();
        } else if (op == "Tj") {
          out += last_str;
          last_str.clear();
        } else if (op == "TJ") {
          for (const auto& part : arr_strs) out += part;
          arr_strs.clear();
        } else if (op == "Td" || op == "TD") {
          if (nums.size() >= 2) {
            double dx = nums[nums.size() - 2];
            double dy = nums[nums.size() - 1];
            if (std::fabs(dy) > 2.0) {
              if (!out.empty() && out.back() != '\n') out.push_back('\n');
            } else if (dx > 2.0) {
              if (!out.empty() && out.back() != '\n' && out.back() != ' ') out.push_back(' ');
            }
            cur_x += dx;
            cur_y += dy;
            has_pos = true;
          } else if (!out.empty() && out.back() != '\n') {
            out.push_back('\n');
          }
          nums.clear();
        } else if (op == "Tm") {
          if (nums.size() >= 6) {
            double nx = nums[nums.size() - 2];
            double ny = nums[nums.size() - 1];
            if (has_pos) {
              if (std::fabs(ny - cur_y) > 2.0) {
                if (!out.empty() && out.back() != '\n') out.push_back('\n');
              } else if (nx - cur_x > 2.0) {
                if (!out.empty() && out.back() != '\n' && out.back() != ' ') out.push_back(' ');
              }
            }
            cur_x = nx;
            cur_y = ny;
            has_pos = true;
          }
          nums.clear();
        } else if (op == "T*") {
          if (!out.empty() && out.back() != '\n') out.push_back('\n');
          nums.clear();
        } else {
          nums.clear();
        }
        continue;
      }
      ++i;
    }
    if (!out.empty() && out.back() != '\n') out.push_back('\n');
  }
}

bool is_good_extracted_text(std::string_view text) {
  size_t printable = 0;
  size_t non_ws = 0;
  for (unsigned char c : text) {
    if (std::isspace(c)) continue;
    ++non_ws;
    if ((c >= 0x20 && c < 0x7F) || c >= 0x80) ++printable;
  }
  if (printable < 48) return false;
  return (static_cast<double>(printable) / static_cast<double>(non_ws)) >= 0.70;
}

bool find_executable_in_path(std::string_view name) {
  if (name.empty()) return false;
  if (name.find('/') != std::string_view::npos) {
    std::string p(name);
    return ::access(p.c_str(), X_OK) == 0;
  }
  const char* path_env = std::getenv("PATH");
  if (!path_env || !*path_env) return false;
  std::string_view pv(path_env);
  size_t pos = 0;
  while (pos <= pv.size()) {
    size_t colon = pv.find(':', pos);
    std::string_view dir = (colon == std::string_view::npos) ? pv.substr(pos) : pv.substr(pos, colon - pos);
    if (!dir.empty()) {
      std::string full(dir);
      if (full.back() != '/') full.push_back('/');
      full.append(name.data(), name.size());
      if (::access(full.c_str(), X_OK) == 0) return true;
    }
    if (colon == std::string_view::npos) break;
    pos = colon + 1;
  }
  return false;
}

bool run_cmd_capture_stdout(const std::vector<std::string>& args,
                            std::string_view stdin_data,
                            std::string& out_text,
                            int timeout_ms,
                            size_t max_bytes) {
  if (args.empty()) return false;
  int in_pipe[2] = {-1, -1};
  int out_pipe[2] = {-1, -1};
  if (!stdin_data.empty() && ::pipe(in_pipe) != 0) return false;
  if (::pipe(out_pipe) != 0) {
    if (in_pipe[0] >= 0) { ::close(in_pipe[0]); ::close(in_pipe[1]); }
    return false;
  }
  pid_t pid = ::fork();
  if (pid < 0) {
    if (in_pipe[0] >= 0) { ::close(in_pipe[0]); ::close(in_pipe[1]); }
    ::close(out_pipe[0]); ::close(out_pipe[1]);
    return false;
  }
  if (pid == 0) {
    if (in_pipe[0] >= 0) {
      ::dup2(in_pipe[0], STDIN_FILENO);
      ::close(in_pipe[0]);
      ::close(in_pipe[1]);
    } else {
      int dn = ::open("/dev/null", O_RDONLY);
      if (dn >= 0) { ::dup2(dn, STDIN_FILENO); ::close(dn); }
    }
    ::dup2(out_pipe[1], STDOUT_FILENO);
    int devnull = ::open("/dev/null", O_WRONLY);
    if (devnull >= 0) { ::dup2(devnull, STDERR_FILENO); ::close(devnull); }
    ::close(out_pipe[0]); ::close(out_pipe[1]);
    std::vector<char*> argv;
    argv.reserve(args.size() + 1);
    for (const auto& s : args) argv.push_back(const_cast<char*>(s.c_str()));
    argv.push_back(nullptr);
    ::execvp(argv[0], argv.data());
    ::_exit(127);
  }

  if (in_pipe[0] >= 0) {
    ::close(in_pipe[0]);
    ::fcntl(in_pipe[1], F_SETFL, O_NONBLOCK);
  }
  ::close(out_pipe[1]);
  ::fcntl(out_pipe[0], F_SETFL, O_NONBLOCK);

  size_t write_off = 0;
  bool write_open = (in_pipe[1] >= 0);
  bool read_open = true;
  bool saw_eof = false;
  out_text.clear();
  auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(std::max(100, timeout_ms));
  char buf[16384];

  while ((write_open || read_open) && std::chrono::steady_clock::now() < deadline) {
    struct pollfd pfds[2];
    nfds_t nfds = 0;
    int widx = -1, ridx = -1;
    if (write_open) {
      widx = static_cast<int>(nfds);
      pfds[nfds++] = {in_pipe[1], POLLOUT, 0};
    }
    if (read_open) {
      ridx = static_cast<int>(nfds);
      pfds[nfds++] = {out_pipe[0], POLLIN, 0};
    }
    if (::poll(pfds, nfds, 50) <= 0) continue;
    if (widx >= 0 && (pfds[widx].revents & (POLLOUT | POLLERR | POLLHUP))) {
      if (pfds[widx].revents & (POLLERR | POLLHUP)) {
        ::close(in_pipe[1]);
        write_open = false;
      } else {
        size_t chunk = std::min<size_t>(stdin_data.size() - write_off, 65536);
        ssize_t n = ::write(in_pipe[1], stdin_data.data() + write_off, chunk);
        if (n > 0) {
          write_off += static_cast<size_t>(n);
          if (write_off >= stdin_data.size()) {
            ::close(in_pipe[1]);
            write_open = false;
          }
        } else if (n < 0 && errno != EAGAIN && errno != EWOULDBLOCK) {
          ::close(in_pipe[1]);
          write_open = false;
        }
      }
    }
    if (ridx >= 0 && (pfds[ridx].revents & (POLLIN | POLLERR | POLLHUP))) {
      ssize_t n = ::read(out_pipe[0], buf, sizeof(buf));
      if (n > 0) {
        size_t take = std::min<size_t>(static_cast<size_t>(n), max_bytes - out_text.size());
        out_text.append(buf, take);
        if (out_text.size() >= max_bytes) {
          ::close(out_pipe[0]);
          read_open = false;
        }
      } else if (n == 0 || (n < 0 && errno != EAGAIN && errno != EWOULDBLOCK)) {
        ::close(out_pipe[0]);
        read_open = false;
        saw_eof = true;
      }
    }
  }
  if (write_open) ::close(in_pipe[1]);
  if (read_open) ::close(out_pipe[0]);

  int status = 0;
  pid_t wr = ::waitpid(pid, &status, WNOHANG);
  // Output can close just before the exit code is available. Wait for it, so a failed command's output is not used.
  while (wr == 0 && saw_eof && std::chrono::steady_clock::now() < deadline) {
    ::poll(nullptr, 0, 1);
    wr = ::waitpid(pid, &status, WNOHANG);
  }
  if (wr == 0) {
    ::kill(pid, SIGKILL);
    ::waitpid(pid, &status, 0);
    return !out_text.empty();
  }
  return (WIFEXITED(status) && WEXITSTATUS(status) == 0 && !out_text.empty());
}

struct ScopedTempDir {
  std::string path;
  ScopedTempDir() {
    char tmpl[] = "/tmp/domscape-ocr-XXXXXX";
    if (char* p = ::mkdtemp(tmpl)) path = p;
  }
  ~ScopedTempDir() {
    if (path.empty()) return;
    if (DIR* d = ::opendir(path.c_str())) {
      while (struct dirent* ent = ::readdir(d)) {
        std::string nm(ent->d_name);
        if (nm == "." || nm == "..") continue;
        ::unlink((path + "/" + nm).c_str());
      }
      ::closedir(d);
    }
    ::rmdir(path.c_str());
  }
};

std::string normalize_pdf_text(std::string_view raw) {
  std::string out;
  out.reserve(raw.size());
  int blank_streak = 0;
  size_t pos = 0;
  while (pos < raw.size()) {
    size_t nl = raw.find('\n', pos);
    if (nl == std::string_view::npos) nl = raw.size();
    std::string_view line = raw.substr(pos, nl - pos);
    pos = nl + 1;
    std::string clean;
    clean.reserve(line.size());
    for (char c : line) {
      if (c == '\r') continue;
      if (c == '\f') {
        if (!clean.empty()) {
          out += std::string(trim_p(clean)) + "\n\n";
          clean.clear();
        }
        continue;
      }
      clean.push_back(c);
    }
    std::string_view tr = trim_p(clean);
    if (tr.empty()) {
      if (!out.empty() && blank_streak < 1) {
        out.push_back('\n');
        ++blank_streak;
      }
    } else {
      out.append(tr.data(), tr.size());
      out.push_back('\n');
      blank_streak = 0;
    }
  }
  return SecurityPolicy::sanitize_untrusted_text(trim_p(out), /*collapse_ws=*/false);
}

}  // namespace

bool PdfExtractor::is_pdf(std::string_view content_type, std::string_view body) {
  std::string ct = to_lower_p(content_type);
  if (ct.find("application/pdf") != std::string::npos || ct.find("application/x-pdf") != std::string::npos) {
    return true;
  }
  std::string_view head = body.substr(0, std::min<size_t>(body.size(), 1024));
  return head.find("%PDF-") != std::string_view::npos;
}

PdfExtractResult PdfExtractor::extract(std::string_view raw_pdf,
                                       int max_tokens,
                                       std::string_view source_url) {
  PdfExtractResult res;
  if (raw_pdf.empty()) {
    res.error = "empty PDF payload";
    return res;
  }

  const char* ocr_env = std::getenv("DOMSCAPE_OCR_CMD");
  bool has_custom_ocr = (ocr_env && *ocr_env != '\0');
  bool has_tess = !has_custom_ocr && find_executable_in_path("pdftoppm") &&
                  find_executable_in_path("tesseract");
  res.ocr_available = true;  // Built-in pure-C++ NativeOcr is always available (even with PATH="")

  const size_t max_chars = max_tokens > 0 ? static_cast<size_t>(max_tokens) * 4 : (512 * 1024);

  // Stage 1: pure-C++ xref + /ObjStm + /Pages tree traversal (Page 1 -> N order!)
  PdfDocIndex idx;
  idx.raw = raw_pdf;
  idx.build();

  if (idx.info_obj != 0) {
    std::string_view info_body = idx.get_obj(idx.info_obj);
    if (!info_body.empty()) {
      std::string_view idict = extract_dict_slice(info_body, 0);
      res.title = extract_string_from_dict(idict, "/Title");
      res.author = extract_string_from_dict(idict, "/Author");
    }
  }
  if (res.title.empty()) res.title = extract_info_field_fallback(raw_pdf, "/Title");
  if (res.author.empty()) res.author = extract_info_field_fallback(raw_pdf, "/Author");

  std::vector<PageEntry> pages;
  if (idx.root_obj != 0) {
    std::string_view cat = idx.get_obj(idx.root_obj);
    uint32_t pages_root = dict_find_ref(extract_dict_slice(cat, 0), "/Pages");
    if (pages_root != 0) {
      std::unordered_set<uint32_t> visited;
      collect_pages_dfs(idx, pages_root, {}, visited, pages, 0);
    }
  }

  std::string raw_text;
  std::unordered_map<uint32_t, ToUnicodeMap> cmap_cache;
  ToUnicodeMap empty_map;

  if (!pages.empty()) {
    res.page_count = static_cast<int>(pages.size());
    std::string stream_buf;
    for (size_t pi = 0; pi < pages.size() && raw_text.size() < max_chars * 2; ++pi) {
      const PageEntry& pe = pages[pi];
      std::unordered_map<std::string, const ToUnicodeMap*> font_maps;
      if (!pe.resources_dict.empty()) {
        std::string_view fdict = idx.resolve_subdict(pe.resources_dict, "/Font");
        std::vector<std::pair<std::string, uint32_t>> frefs;
        parse_font_dict_refs(fdict, frefs);
        for (const auto& [fname, foid] : frefs) {
          std::string_view fobj = idx.get_obj(foid);
          uint32_t tu_ref = dict_find_ref(extract_dict_slice(fobj, 0), "/ToUnicode");
          if (tu_ref != 0) {
            auto cit = cmap_cache.find(tu_ref);
            if (cit == cmap_cache.end()) {
              std::string cmap_data;
              ToUnicodeMap parsed;
              if (idx.extract_stream_data(idx.get_obj(tu_ref), cmap_data)) {
                parse_tounicode_cmap(cmap_data, parsed);
              }
              cit = cmap_cache.emplace(tu_ref, std::move(parsed)).first;
            }
            font_maps[fname] = &cit->second;
          }
        }
        std::string_view xobj = idx.resolve_subdict(pe.resources_dict, "/XObject");
        if (!xobj.empty()) idx.has_images = true;
      }

      size_t before_page = raw_text.size();
      for (uint32_t cid : pe.content_ids) {
        if (raw_text.size() >= max_chars * 2) break;
        std::string_view cbody = idx.get_obj(cid);
        if (cbody.empty()) continue;
        if (!idx.extract_stream_data(cbody, stream_buf)) continue;
        if (stream_buf.find("BT") != std::string_view::npos) {
          extract_text_from_content_stream(stream_buf, font_maps, &empty_map, raw_text, max_chars * 2);
        }
      }
      if (pi + 1 < pages.size() && raw_text.size() > before_page) {
        raw_text += "\n";
      }
    }
  } else {
    // Minimal/stream-only PDF fallback (no /Catalog tree)
    res.page_count = count_pdf_pages_fallback(raw_pdf);
    ToUnicodeMap doc_cmap;
    std::string inflated;
    size_t total_inflated = 0;
    size_t pos = 0;
    while (pos < raw_pdf.size() && raw_text.size() < max_chars * 2) {
      size_t st = raw_pdf.find("stream", pos);
      if (st == std::string_view::npos) break;
      if (st > 0 && std::isalpha(static_cast<unsigned char>(raw_pdf[st - 1]))) {
        pos = st + 6;
        continue;
      }
      size_t hdr_start = (st > 512) ? (st - 512) : 0;
      size_t dict_open = raw_pdf.rfind("<<", st);
      std::string_view dict = (dict_open != std::string_view::npos && dict_open >= hdr_start)
                                  ? raw_pdf.substr(dict_open, st - dict_open)
                                  : raw_pdf.substr(hdr_start, st - hdr_start);
      bool is_flate = (dict.find("/FlateDecode") != std::string_view::npos ||
                       dict.find("/Fl") != std::string_view::npos);
      size_t data_start = st + 6;
      if (data_start < raw_pdf.size() && raw_pdf[data_start] == '\r') ++data_start;
      if (data_start < raw_pdf.size() && raw_pdf[data_start] == '\n') ++data_start;
      else { pos = st + 6; continue; }
      size_t end_st = raw_pdf.find("endstream", data_start);
      if (end_st == std::string_view::npos) break;
      size_t data_end = end_st;
      while (data_end > data_start && (raw_pdf[data_end - 1] == '\n' || raw_pdf[data_end - 1] == '\r')) {
        --data_end;
      }
      std::string_view stream_bytes = raw_pdf.substr(data_start, data_end - data_start);
      pos = end_st + 9;
      std::string_view decoded = stream_bytes;
      if (is_flate) {
        if (total_inflated >= kMaxInflatedStreamBytes) continue;
        if (!inflate_zlib_bounded(stream_bytes, inflated, kMaxInflatedStreamBytes - total_inflated)) continue;
        total_inflated += inflated.size();
        decoded = inflated;
      }
      if (decoded.find("beginbfchar") != std::string_view::npos ||
          decoded.find("beginbfrange") != std::string_view::npos) {
        parse_tounicode_cmap(decoded, doc_cmap);
      } else if (decoded.find("BT") != std::string_view::npos) {
        std::unordered_map<std::string, const ToUnicodeMap*> none;
        extract_text_from_content_stream(decoded, none, &doc_cmap, raw_text, max_chars * 2);
      }
    }
  }

  std::string norm = normalize_pdf_text(raw_text);
  res.extraction_stage = "native_cpp";

  // Stage 2: anonymous-pipe `pdftotext` fallback ONLY when Stage 1 yields sparse/unreadable text
  if (!is_good_extracted_text(norm)) {
    std::string pdftxt;
    if (run_cmd_capture_stdout({"pdftotext", "-layout", "-", "-"}, raw_pdf, pdftxt,
                               kPdftotextTimeoutMs, kMaxExternalOutBytes)) {
      std::string alt = normalize_pdf_text(pdftxt);
      if (alt.size() > norm.size()) {
        norm = std::move(alt);
        res.extraction_stage = "pdftotext";
      }
    }
  }

  // Stage 3: Scanned image-only detection + bounded OCR hook (no shell injection!) + built-in NativeOcr fallback
  if (norm.size() < 24 && (idx.has_images || raw_pdf.find("/Image") != std::string_view::npos)) {
    res.is_scanned = true;
    if (has_custom_ocr || has_tess) {
      ScopedTempDir td;
      if (!td.path.empty()) {
        std::string pdf_path = td.path + "/in.pdf";
        {
          std::ofstream wf(pdf_path, std::ios::binary | std::ios::trunc);
          wf.write(raw_pdf.data(), static_cast<std::streamsize>(raw_pdf.size()));
        }
        std::string ocr_raw;
        if (has_custom_ocr) {
          run_cmd_capture_stdout({std::string(ocr_env), pdf_path}, {}, ocr_raw,
                                 kOcrTimeoutMs, kMaxExternalOutBytes);
        } else {
          auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(kOcrTimeoutMs);
          std::string prefix = td.path + "/p";
          std::string dummy;
          run_cmd_capture_stdout(
              {"pdftoppm", "-png", "-f", "1", "-l", "10", "-r", "150", pdf_path, prefix},
              {}, dummy, 5000, 65536);
          std::vector<std::string> pngs;
          if (DIR* d = ::opendir(td.path.c_str())) {
            while (struct dirent* ent = ::readdir(d)) {
              std::string nm(ent->d_name);
              if (nm.starts_with("p-") && nm.ends_with(".png")) {
                pngs.push_back(td.path + "/" + nm);
              }
            }
            ::closedir(d);
          }
          std::sort(pngs.begin(), pngs.end());
          if (pngs.size() > 10) pngs.resize(10);
          for (const auto& png : pngs) {
            int rem = static_cast<int>(std::chrono::duration_cast<std::chrono::milliseconds>(
                                           deadline - std::chrono::steady_clock::now())
                                           .count());
            if (rem <= 100 || ocr_raw.size() >= kMaxExternalOutBytes) break;
            std::string page_txt;
            if (run_cmd_capture_stdout({"tesseract", png, "stdout", "--oem", "1"}, {}, page_txt,
                                       rem, kMaxExternalOutBytes - ocr_raw.size())) {
              if (!ocr_raw.empty()) ocr_raw += "\n\n";
              ocr_raw += page_txt;
            }
          }
        }
        std::string ocr_norm = normalize_pdf_text(ocr_raw);
        if (!ocr_norm.empty()) {
          norm = std::move(ocr_norm);
          res.ocr_used = true;
          res.extraction_stage = "ocr";
        }
      }
    }
    if (!res.ocr_used) {
      std::string native_ocr_raw = NativeOcr::ocr_pdf_images(raw_pdf, 10);
      std::string ocr_norm = normalize_pdf_text(native_ocr_raw);
      if (!ocr_norm.empty()) {
        norm = std::move(ocr_norm);
        res.ocr_used = true;
        res.extraction_stage = "native_ocr";
      }
    }
  }

  if (res.title.empty()) {
    if (!source_url.empty()) {
      size_t sl = source_url.rfind('/');
      res.title = (sl != std::string_view::npos && sl + 1 < source_url.size())
                      ? std::string(source_url.substr(sl + 1))
                      : std::string(source_url);
    } else {
      res.title = "PDF Document";
    }
  }

  if (norm.empty()) {
    res.error = res.is_scanned
                    ? "PDF appears scanned/image-only (no extractable text; install tesseract+pdftoppm or set DOMSCAPE_OCR_CMD to enable OCR)"
                    : "PDF contained no extractable text (may be scanned/image-only)";
    return res;
  }

  if (max_tokens > 0 && norm.size() > max_chars) {
    norm.resize(max_chars);
    norm += "\n... [truncated]";
  }
  res.text = norm;
  std::string md;
  md.reserve(norm.size() + 192);
  md += "# " + res.title + "\n\n";
  md += "> PDF Document";
  if (res.page_count > 0) md += " | " + std::to_string(res.page_count) + " page(s)";
  if (!res.author.empty()) md += " | Author: " + res.author;
  if (!res.extraction_stage.empty()) md += " | Engine: " + res.extraction_stage;
  if (res.ocr_used) md += " | OCR: used";
  md += "\n\n";
  md += norm;
  res.markdown = std::move(md);
  res.ok = true;
  return res;
}

}  // namespace aib
