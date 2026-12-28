#include "net/charset.hpp"

#include <iconv.h>

#include <cctype>
#include <cerrno>

#include "core/utf8.hpp"

namespace aib {
namespace {

std::string lower(std::string_view s) {
  std::string out(s);
  for (char& c : out) {
    if (c >= 'A' && c <= 'Z') c = static_cast<char>(c + 32);
  }
  return out;
}

// Value following "charset=" in a Content-Type header or a <meta> tag.
std::string charset_param(std::string_view text) {
  size_t at = text.find("charset");
  if (at == std::string_view::npos) return "";
  at += 7;
  while (at < text.size() && (text[at] == ' ' || text[at] == '=' || text[at] == '"' || text[at] == '\'')) ++at;
  size_t end = at;
  while (end < text.size() && (std::isalnum(static_cast<unsigned char>(text[end])) ||
                               text[end] == '-' || text[end] == '_')) {
    ++end;
  }
  return std::string(text.substr(at, end - at));
}

bool convert(std::string_view in, const char* from, std::string& out) {
  iconv_t cd = iconv_open("UTF-8", from);
  if (cd == reinterpret_cast<iconv_t>(-1)) return false;
  char* src = const_cast<char*>(in.data());
  size_t src_left = in.size();
  char buf[4096];
  out.reserve(in.size() + in.size() / 4);
  while (src_left > 0) {
    char* dst = buf;
    size_t dst_left = sizeof(buf);
    const size_t rc = iconv(cd, &src, &src_left, &dst, &dst_left);
    out.append(buf, sizeof(buf) - dst_left);
    if (rc == static_cast<size_t>(-1) && errno != E2BIG) {
      // Undefined or truncated sequence: mark it and keep going.
      out += "\xEF\xBF\xBD";
      ++src;
      --src_left;
    }
  }
  iconv_close(cd);
  return true;
}

}  // namespace

const HttpResponse& as_utf8_document(const HttpResponse& in, HttpResponse& storage) {
  const std::string type = lower(in.content_type());
  const bool textual = type.empty() || type.starts_with("text/") ||
                       type.find("xml") != std::string::npos || type.find("json") != std::string::npos;
  if (!textual || in.body.empty()) return in;

  std::string_view body = in.body;
  std::string charset;
  if (body.starts_with("\xEF\xBB\xBF")) return in;
  if (body.starts_with("\xFF\xFE")) {
    charset = "utf-16le";
    body.remove_prefix(2);
  } else if (body.starts_with("\xFE\xFF")) {
    charset = "utf-16be";
    body.remove_prefix(2);
  } else {
    charset = charset_param(type);
    if (charset.empty()) charset = charset_param(lower(body.substr(0, 1024)));
    if (charset.empty()) {
      // Undeclared: keep UTF-8, otherwise assume the web's legacy default.
      if (is_valid_utf8(body) || body.find('\0') != std::string_view::npos) return in;
      charset = "windows-1252";
    }
  }
  if (charset == "utf-8" || charset == "utf8") return in;
  // Same mappings browsers use: these labels mean the wider Windows/GB code pages.
  if (charset == "iso-8859-1" || charset == "latin1" || charset == "us-ascii") charset = "windows-1252";
  if (charset == "gb2312" || charset == "gbk") charset = "gb18030";
  if (charset == "shift_jis" || charset == "shift-jis" || charset == "sjis") charset = "cp932";
  if (charset == "euc-kr") charset = "cp949";

  std::string out;
  if (!convert(body, charset.c_str(), out)) return in;  // unknown label
  storage = in;
  storage.body = std::move(out);
  return storage;
}

}  // namespace aib
