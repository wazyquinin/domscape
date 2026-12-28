#pragma once

#include <cstdint>
#include <optional>
#include <string>
#include <string_view>

namespace aib {

struct ParsedUrl {
  std::string href;
  std::string scheme;    // without trailing ':' (e.g. "https")
  std::string host;      // hostname without port or brackets for IPv6
  std::string host_raw;  // hostname as returned by ada (IPv6 may have [])
  std::string origin;
  std::string path;      // pathname (starts with '/')
  std::string query;     // search without leading '?'
  std::string target;    // path + (?query if non-empty)
  std::string hash;      // without leading '#'
  uint16_t port = 0;
  bool has_explicit_port = false;

  bool is_http() const { return scheme == "http" || scheme == "https"; }
  bool is_secure() const { return scheme == "https"; }
  std::string host_header() const;
};

std::optional<ParsedUrl> parse_url(std::string_view input);
std::optional<ParsedUrl> resolve_url(std::string_view base, std::string_view relative);
std::string normalize_url(std::string_view input);
std::string url_encode_component(std::string_view input);
std::string url_decode_component(std::string_view input);

}  // namespace aib
