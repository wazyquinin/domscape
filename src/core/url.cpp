#include "core/url.hpp"

#include <ada.h>
#include <algorithm>
#include <cctype>
#include <charconv>

namespace aib {

namespace {

ParsedUrl from_ada(const ada::url_aggregator& u) {
  ParsedUrl out;
  out.href = std::string(u.get_href());
  std::string_view proto = u.get_protocol();
  if (!proto.empty() && proto.back() == ':') {
    proto.remove_suffix(1);
  }
  out.scheme = std::string(proto);
  std::transform(out.scheme.begin(), out.scheme.end(), out.scheme.begin(),
                 [](unsigned char c) { return static_cast<char>(std::tolower(c)); });

  out.host_raw = std::string(u.get_hostname());
  out.host = out.host_raw;
  if (out.host.size() >= 2 && out.host.front() == '[' && out.host.back() == ']') {
    out.host = out.host.substr(1, out.host.size() - 2);
  }
  std::transform(out.host.begin(), out.host.end(), out.host.begin(),
                 [](unsigned char c) { return static_cast<char>(std::tolower(c)); });

  std::string_view port_str = u.get_port();
  if (!port_str.empty()) {
    uint16_t p = 0;
    auto res = std::from_chars(port_str.data(), port_str.data() + port_str.size(), p);
    if (res.ec == std::errc()) {
      out.port = p;
      out.has_explicit_port = true;
    }
  }
  if (out.port == 0) {
    if (out.scheme == "https") out.port = 443;
    else if (out.scheme == "http") out.port = 80;
    else if (out.scheme == "ws") out.port = 80;
    else if (out.scheme == "wss") out.port = 443;
  }

  out.origin = std::string(u.get_origin());
  out.path = std::string(u.get_pathname());
  if (out.path.empty()) out.path = "/";

  std::string_view search = u.get_search();
  if (!search.empty() && search.front() == '?') search.remove_prefix(1);
  out.query = std::string(search);

  out.target = out.query.empty() ? out.path : (out.path + "?" + out.query);

  std::string_view hash = u.get_hash();
  if (!hash.empty() && hash.front() == '#') hash.remove_prefix(1);
  out.hash = std::string(hash);

  return out;
}

}  // namespace

std::string ParsedUrl::host_header() const {
  bool is_default = (scheme == "http" && port == 80) || (scheme == "https" && port == 443);
  if (is_default || port == 0) return host_raw;
  return host_raw + ":" + std::to_string(port);
}

std::optional<ParsedUrl> parse_url(std::string_view input) {
  auto u = ada::parse<ada::url_aggregator>(input);
  if (!u) return std::nullopt;
  return from_ada(*u);
}

std::optional<ParsedUrl> resolve_url(std::string_view base, std::string_view relative) {
  auto b = ada::parse<ada::url_aggregator>(base);
  if (!b) return parse_url(relative);
  auto r = ada::parse<ada::url_aggregator>(relative, &(*b));
  if (!r) return std::nullopt;
  return from_ada(*r);
}

std::string normalize_url(std::string_view input) {
  auto u = parse_url(input);
  if (!u) return std::string(input);
  return u->href;
}

std::string url_encode_component(std::string_view input) {
  static constexpr char kHex[] = "0123456789ABCDEF";
  std::string out;
  out.reserve(input.size() * 2);
  for (unsigned char c : input) {
    if (std::isalnum(c) || c == '-' || c == '_' || c == '.' || c == '~') {
      out.push_back(static_cast<char>(c));
    } else if (c == ' ') {
      out.push_back('+');
    } else {
      out.push_back('%');
      out.push_back(kHex[(c >> 4) & 0xF]);
      out.push_back(kHex[c & 0xF]);
    }
  }
  return out;
}

std::string url_decode_component(std::string_view input) {
  std::string out;
  out.reserve(input.size());
  auto hex_val = [](char c) -> int {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
  };
  for (size_t i = 0; i < input.size(); ++i) {
    if (input[i] == '+') {
      out.push_back(' ');
    } else if (input[i] == '%' && i + 2 < input.size()) {
      int hi = hex_val(input[i + 1]);
      int lo = hex_val(input[i + 2]);
      if (hi >= 0 && lo >= 0) {
        out.push_back(static_cast<char>((hi << 4) | lo));
        i += 2;
      } else {
        out.push_back(input[i]);
      }
    } else {
      out.push_back(input[i]);
    }
  }
  return out;
}

}  // namespace aib
