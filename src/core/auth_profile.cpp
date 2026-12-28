#include "core/auth_profile.hpp"

#include "core/url.hpp"

#include <algorithm>
#include <cctype>
#include <cstdlib>
#include <ctime>
#include <fstream>
#include <set>
#include <sstream>

namespace aib {

namespace {

std::string trim_ap(std::string_view s) {
  while (!s.empty() && std::isspace(static_cast<unsigned char>(s.front()))) s.remove_prefix(1);
  while (!s.empty() && std::isspace(static_cast<unsigned char>(s.back()))) s.remove_suffix(1);
  return std::string(s);
}

std::string lower_ap(std::string_view s) {
  std::string out;
  out.reserve(s.size());
  for (char c : s) out.push_back(static_cast<char>(std::tolower(static_cast<unsigned char>(c))));
  return out;
}

std::string base64url_decode(std::string_view in) {
  auto val = [](char c) -> int {
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return c - 'a' + 26;
    if (c >= '0' && c <= '9') return c - '0' + 52;
    if (c == '-' || c == '+') return 62;
    if (c == '_' || c == '/') return 63;
    return -1;
  };
  std::string out;
  out.reserve((in.size() * 3) / 4);
  int buf = 0, bits = -8;
  for (char c : in) {
    if (c == '=') break;
    int v = val(c);
    if (v < 0) continue;
    buf = (buf << 6) | v;
    bits += 6;
    if (bits >= 0) {
      out.push_back(static_cast<char>((buf >> bits) & 0xFF));
      bits -= 8;
    }
  }
  return out;
}

int64_t extract_jwt_exp(std::string_view token) {
  size_t d1 = token.find('.');
  if (d1 == std::string_view::npos) return -1;
  size_t d2 = token.find('.', d1 + 1);
  if (d2 == std::string_view::npos || d2 <= d1 + 1) return -1;
  if (token.find('.', d2 + 1) != std::string_view::npos) return -1;
  std::string payload = base64url_decode(token.substr(d1 + 1, d2 - d1 - 1));
  if (payload.empty() || payload.front() != '{') return -1;
  auto pj = Json::parse(payload);
  if (!pj || !pj->is_object()) return -1;
  const Json* exp = pj->find("exp");
  if (!exp || !exp->is_number()) return -1;
  return static_cast<int64_t>(exp->as_double());
}

std::string expand_env_vars(std::string_view val) {
  std::string out;
  out.reserve(val.size());
  size_t i = 0;
  while (i < val.size()) {
    if (val[i] == '$' && i + 2 < val.size() && val[i + 1] == '{') {
      size_t end = val.find('}', i + 2);
      if (end != std::string_view::npos) {
        std::string var(val.substr(i + 2, end - i - 2));
        if (const char* ev = std::getenv(var.c_str())) out += ev;
        i = end + 1;
        continue;
      }
    }
    out.push_back(val[i++]);
  }
  return out;
}

void collect_env_var_refs(std::string_view val, std::set<std::string>& out_vars) {
  size_t i = 0;
  while (i < val.size()) {
    if (val[i] == '$' && i + 2 < val.size() && val[i + 1] == '{') {
      size_t end = val.find('}', i + 2);
      if (end != std::string_view::npos && end > i + 2) {
        out_vars.emplace(val.substr(i + 2, end - i - 2));
        i = end + 1;
        continue;
      }
    }
    ++i;
  }
}

bool match_origin_pattern(std::string_view pattern_lc, std::string_view host_lc) {
  if (pattern_lc.empty() || host_lc.empty()) return false;
  if (pattern_lc == host_lc) return true;
  if (pattern_lc.starts_with("*.")) {
    std::string_view suffix = pattern_lc.substr(1);  // ".example.com"
    return host_lc.size() > suffix.size() && host_lc.ends_with(suffix);
  }
  if (pattern_lc.starts_with('.')) {
    return host_lc.size() > pattern_lc.size() && host_lc.ends_with(pattern_lc);
  }
  return false;
}

}  // namespace

int parse_retry_after_seconds(std::string_view header_val) {
  std::string s = trim_ap(header_val);
  if (s.empty()) return 0;
  bool all_digits = true;
  for (unsigned char c : s) {
    if (!std::isdigit(c)) { all_digits = false; break; }
  }
  if (all_digits) {
    long long v = std::strtoll(s.c_str(), nullptr, 10);
    return static_cast<int>(std::clamp<long long>(v, 0, 3600));
  }
  // IMF-fixdate: "Wed, 21 Oct 2015 07:28:00 GMT"
  struct tm tm_v{};
  if (strptime(s.c_str(), "%a, %d %b %Y %H:%M:%S GMT", &tm_v) != nullptr ||
      strptime(s.c_str(), "%d %b %Y %H:%M:%S GMT", &tm_v) != nullptr) {
    time_t target = timegm(&tm_v);
    time_t now = std::time(nullptr);
    long long diff = static_cast<long long>(target - now);
    return static_cast<int>(std::clamp<long long>(diff, 0, 3600));
  }
  return 0;
}

Json SessionInspectReport::to_json() const {
  Json oarr = Json::array();
  for (const auto& o : origins) oarr.push_back(o);
  Json warr = Json::array();
  for (const auto& w : warnings) warr.push_back(w);
  return Json::object({
      {"ok", ok},
      {"error", error},
      {"path", path},
      {"cookie_count", static_cast<int64_t>(cookie_count)},
      {"expired_cookies", static_cast<int64_t>(expired_cookies)},
      {"expiring_soon_cookies", static_cast<int64_t>(expiring_soon_cookies)},
      {"jwt_checked", jwt_checked},
      {"jwt_expired", jwt_expired},
      {"jwt_expiring_soon", jwt_expiring_soon},
      {"min_ttl_sec", min_ttl_sec},
      {"origins", std::move(oarr)},
      {"local_storage_keys", static_cast<int64_t>(local_storage_keys)},
      {"warnings", std::move(warr)},
  });
}

std::string SessionInspectReport::to_text() const {
  std::ostringstream oss;
  if (!ok) {
    oss << "ERROR: " << error << "\n";
    return oss.str();
  }
  oss << "Session: " << path << "\n"
      << "  cookies: " << cookie_count << " (expired=" << expired_cookies
      << ", expiring_soon=" << expiring_soon_cookies << ")\n"
      << "  jwt_checked: " << (jwt_checked ? "yes" : "no")
      << " (expired=" << (jwt_expired ? "yes" : "no")
      << ", expiring_soon=" << (jwt_expiring_soon ? "yes" : "no") << ")\n"
      << "  min_ttl_sec: " << min_ttl_sec << "\n"
      << "  local_storage_keys: " << local_storage_keys << "\n";
  if (!origins.empty()) {
    oss << "  origins:";
    for (const auto& o : origins) oss << " " << o;
    oss << "\n";
  }
  for (const auto& w : warnings) oss << "  warning: " << w << "\n";
  return oss.str();
}

SessionInspectReport inspect_session_file(const std::string& path) {
  SessionInspectReport rep;
  rep.path = path;
  std::ifstream ifs(path);
  if (!ifs.is_open()) {
    rep.error = "Failed to open session file: " + path;
    return rep;
  }
  std::ostringstream buf;
  buf << ifs.rdbuf();
  auto j = Json::parse(buf.str());
  if (!j || !j->is_object()) {
    rep.error = "Invalid session JSON";
    return rep;
  }
  const int64_t now = static_cast<int64_t>(std::time(nullptr));
  std::set<std::string> origin_set;

  auto check_ttl = [&](int64_t exp_ts, bool is_jwt, std::string_view label) {
    int64_t ttl = exp_ts - now;
    if (rep.min_ttl_sec < 0 || ttl < rep.min_ttl_sec) rep.min_ttl_sec = ttl;
    if (is_jwt) {
      rep.jwt_checked = true;
      if (ttl <= 0) {
        rep.jwt_expired = true;
        rep.warnings.push_back("JWT expired in " + std::string(label));
      } else if (ttl <= 3600) {
        rep.jwt_expiring_soon = true;
        rep.warnings.push_back("JWT expiring soon in " + std::string(label));
      }
    } else {
      if (ttl <= 0) ++rep.expired_cookies;
      else if (ttl <= 3600) ++rep.expiring_soon_cookies;
    }
  };

  if (const Json* cks = j->find("cookies"); cks && cks->is_array()) {
    for (const auto& ck : cks->as_array()) {
      if (!ck.is_object()) continue;
      ++rep.cookie_count;
      if (const Json* dom = ck.find("domain"); dom && dom->is_string() && !dom->as_string_ref().empty()) {
        origin_set.insert(dom->as_string_ref());
      }
      if (const Json* exp = ck.find("expires"); exp && exp->is_number()) {
        int64_t ev = static_cast<int64_t>(exp->as_double());
        if (ev > 0) check_ttl(ev, false, "cookie");
      }
      if (const Json* val = ck.find("value"); val && val->is_string()) {
        int64_t jexp = extract_jwt_exp(val->as_string_ref());
        if (jexp > 0) check_ttl(jexp, true, "cookie");
      }
    }
  }
  if (const Json* hdrs = j->find("headers"); hdrs && hdrs->is_object()) {
    for (const auto& [k, v] : hdrs->as_object()) {
      if (!v.is_string()) continue;
      std::string_view sv = v.as_string_ref();
      if (sv.starts_with("Bearer ") || sv.starts_with("bearer ")) sv.remove_prefix(7);
      int64_t jexp = extract_jwt_exp(trim_ap(sv));
      if (jexp > 0) check_ttl(jexp, true, "header:" + k);
    }
  }
  if (const Json* ls = j->find("local_storage"); ls && ls->is_object()) {
    rep.local_storage_keys = ls->as_object().size();
  }
  if (rep.expired_cookies > 0) {
    rep.warnings.push_back(std::to_string(rep.expired_cookies) + " expired cookie(s)");
  }
  if (rep.expiring_soon_cookies > 0) {
    rep.warnings.push_back(std::to_string(rep.expiring_soon_cookies) + " cookie(s) expiring within 1 hour");
  }
  rep.origins.assign(origin_set.begin(), origin_set.end());
  rep.ok = true;
  return rep;
}

Json AuthCheckReport::to_json() const {
  auto to_arr = [](const std::vector<std::string>& v) {
    Json a = Json::array();
    for (const auto& s : v) a.push_back(s);
    return a;
  };
  return Json::object({
      {"ok", ok},
      {"error", error},
      {"path", path},
      {"origin_count", static_cast<int64_t>(origin_count)},
      {"header_count", static_cast<int64_t>(header_count)},
      {"origins", to_arr(origins)},
      {"env_vars_referenced", to_arr(env_vars_referenced)},
      {"env_vars_present", to_arr(env_vars_present)},
      {"env_vars_missing", to_arr(env_vars_missing)},
  });
}

std::string AuthCheckReport::to_text() const {
  std::ostringstream oss;
  if (!ok && !error.empty()) {
    oss << "ERROR: " << error << "\n";
    return oss.str();
  }
  oss << "Auth Profile: " << path << "\n"
      << "  origins: " << origin_count << ", headers: " << header_count << "\n"
      << "  env_vars_present: " << env_vars_present.size()
      << ", env_vars_missing: " << env_vars_missing.size() << "\n";
  if (!origins.empty()) {
    oss << "  configured:";
    for (const auto& o : origins) oss << " " << o;
    oss << "\n";
  }
  if (!env_vars_missing.empty()) {
    oss << "  missing:";
    for (const auto& m : env_vars_missing) oss << " " << m;
    oss << "\n";
  }
  return oss.str();
}

AuthCheckReport check_auth_profile(const std::string& path) {
  AuthCheckReport rep;
  rep.path = path;
  std::ifstream ifs(path);
  if (!ifs.is_open()) {
    rep.error = "Failed to open auth profile: " + path;
    return rep;
  }
  std::ostringstream buf;
  buf << ifs.rdbuf();
  auto j = Json::parse(buf.str());
  if (!j || !j->is_object()) {
    rep.error = "Invalid auth profile JSON";
    return rep;
  }
  const Json* origins = j->find("origins");
  if (!origins || !origins->is_object()) {
    rep.error = "Auth profile missing 'origins' object";
    return rep;
  }
  std::set<std::string> vars;
  std::set<std::string> orig_set;
  for (const auto& [orig, cfg_j] : origins->as_object()) {
    if (!cfg_j.is_object()) continue;
    orig_set.insert(lower_ap(orig));
    const Json* hdrs = cfg_j.find("headers");
    if (!hdrs || !hdrs->is_object()) continue;
    for (const auto& [hk, hv] : hdrs->as_object()) {
      (void)hk;
      if (hv.is_string()) {
        ++rep.header_count;
        collect_env_var_refs(hv.as_string_ref(), vars);
      }
    }
  }
  rep.origins.assign(orig_set.begin(), orig_set.end());
  rep.origin_count = rep.origins.size();
  rep.env_vars_referenced.assign(vars.begin(), vars.end());
  for (const auto& v : rep.env_vars_referenced) {
    const char* ev = std::getenv(v.c_str());
    if (ev && *ev != '\0') rep.env_vars_present.push_back(v);
    else rep.env_vars_missing.push_back(v);
  }
  rep.ok = rep.env_vars_missing.empty();
  return rep;
}

std::vector<std::pair<std::string, std::string>> AuthProfile::headers_for_origin(
    std::string_view host_or_origin) const {
  std::string key = lower_ap(host_or_origin);
  std::string host_k = key;
  if (auto pu = parse_url(host_or_origin)) {
    host_k = lower_ap(pu->host);
  } else {
    size_t sl = host_k.find('/');
    if (sl != std::string::npos) host_k.resize(sl);
    size_t col = host_k.rfind(':');
    if (col != std::string::npos && host_k.find(']') == std::string::npos) host_k.resize(col);
  }
  std::vector<std::pair<std::string, std::string>> out;
  std::set<std::string> seen_headers;
  auto append_vec = [&](const std::vector<std::pair<std::string, std::string>>& vec) {
    for (const auto& kv : vec) {
      std::string lk = lower_ap(kv.first);
      if (seen_headers.insert(lk).second) out.push_back(kv);
    }
  };
  if (auto it = origin_headers.find(key); it != origin_headers.end()) {
    append_vec(it->second);
  }
  if (host_k != key) {
    if (auto hit = origin_headers.find(host_k); hit != origin_headers.end()) {
      append_vec(hit->second);
    }
  }
  for (const auto& [pat, vec] : origin_headers) {
    if (pat == key || pat == host_k) continue;
    if ((pat.starts_with("*.") || pat.starts_with('.')) && match_origin_pattern(pat, host_k)) {
      append_vec(vec);
    }
  }
  return out;
}

bool load_auth_profile(const std::string& path, AuthProfile& out, std::string* err) {
  std::ifstream ifs(path);
  if (!ifs.is_open()) {
    if (err) *err = "Failed to open auth profile: " + path;
    return false;
  }
  std::ostringstream buf;
  buf << ifs.rdbuf();
  auto j = Json::parse(buf.str());
  if (!j || !j->is_object()) {
    if (err) *err = "Invalid auth profile JSON";
    return false;
  }
  out.origin_headers.clear();
  const Json* origins = j->find("origins");
  if (!origins || !origins->is_object()) {
    if (err) *err = "Auth profile missing 'origins' object";
    return false;
  }
  for (const auto& [orig, cfg_j] : origins->as_object()) {
    if (!cfg_j.is_object()) continue;
    const Json* hdrs = cfg_j.find("headers");
    if (!hdrs || !hdrs->is_object()) continue;
    auto& vec = out.origin_headers[lower_ap(orig)];
    for (const auto& [hk, hv] : hdrs->as_object()) {
      if (hv.is_string()) {
        vec.emplace_back(hk, expand_env_vars(hv.as_string_ref()));
      }
    }
  }
  return true;
}

void collect_env_var_refs(std::string_view val, std::set<std::string>& out_vars) {
  size_t i = 0;
  while (i < val.size()) {
    if (val[i] == '$' && i + 2 < val.size() && val[i + 1] == '{') {
      size_t end = val.find('}', i + 2);
      if (end != std::string_view::npos && end > i + 2) {
        out_vars.emplace(val.substr(i + 2, end - i - 2));
        i = end + 1;
        continue;
      }
    }
    ++i;
  }
}

bool match_origin_pattern(std::string_view pattern_lc, std::string_view host_lc) {
  if (pattern_lc.empty() || host_lc.empty()) return false;
  if (pattern_lc == host_lc) return true;
  if (pattern_lc.starts_with("*.")) {
    std::string_view suffix = pattern_lc.substr(1);  // ".example.com"
    return host_lc.size() > suffix.size() && host_lc.ends_with(suffix);
  }
  if (pattern_lc.starts_with('.')) {
    return host_lc.size() > pattern_lc.size() && host_lc.ends_with(pattern_lc);
  }
  return false;
}

}  // namespace aib
