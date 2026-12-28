#pragma once

#include "core/json.hpp"

#include <cstdint>
#include <map>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace aib {

// RFC 9110 Retry-After parser: delta-seconds or IMF-fixdate HTTP date, clamped 0..3600.
int parse_retry_after_seconds(std::string_view header_val);

struct SessionInspectReport {
  bool ok = false;
  std::string error;
  std::string path;
  size_t cookie_count = 0;
  size_t expired_cookies = 0;
  size_t expiring_soon_cookies = 0;  // within 3600s
  bool jwt_checked = false;
  bool jwt_expired = false;
  bool jwt_expiring_soon = false;
  int64_t min_ttl_sec = -1;
  std::vector<std::string> origins;
  size_t local_storage_keys = 0;
  std::vector<std::string> warnings;

  Json to_json() const;
  std::string to_text() const;
};

// Inspects a DOMScape session JSON file for cookie/JWT expiration without EVER returning
// raw cookie values, JWT strings, or secret header values.
SessionInspectReport inspect_session_file(const std::string& path);

struct AuthCheckReport {
  bool ok = false;
  std::string error;
  std::string path;
  size_t origin_count = 0;
  size_t header_count = 0;
  std::vector<std::string> origins;
  std::vector<std::string> env_vars_referenced;
  std::vector<std::string> env_vars_present;
  std::vector<std::string> env_vars_missing;

  Json to_json() const;
  std::string to_text() const;
};

// Validates an auth profile JSON and checks ${ENV_VAR} presence without EVER exposing secret values.
AuthCheckReport check_auth_profile(const std::string& path);

struct AuthProfile {
  std::map<std::string, std::vector<std::pair<std::string, std::string>>> origin_headers;

  std::vector<std::pair<std::string, std::string>> headers_for_origin(std::string_view host_or_origin) const;
  bool empty() const noexcept { return origin_headers.empty(); }
};

// Loads user-supplied JSON auth profile:
// {"origins": {"api.example.com": {"headers": {"Authorization": "Bearer ${TOKEN}"}}}}
bool load_auth_profile(const std::string& path, AuthProfile& out, std::string* err = nullptr);

}  // namespace aib
