#include "core/cookies.hpp"

#include <algorithm>
#include <cctype>
#include <chrono>
#include <ctime>
#include <iomanip>
#include <sstream>

namespace aib {

namespace {

std::string_view trim_sv(std::string_view s) {
  while (!s.empty() && std::isspace(static_cast<unsigned char>(s.front()))) {
    s.remove_prefix(1);
  }
  while (!s.empty() && std::isspace(static_cast<unsigned char>(s.back()))) {
    s.remove_suffix(1);
  }
  return s;
}

std::string to_lower(std::string_view s) {
  std::string out(s);
  std::transform(out.begin(), out.end(), out.begin(),
                 [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
  return out;
}

bool is_ip_literal(std::string_view host) {
  if (host.find(':') != std::string_view::npos) return true;
  bool all_digits_dots = !host.empty();
  for (char c : host) {
    if (!std::isdigit(static_cast<unsigned char>(c)) && c != '.') {
      all_digits_dots = false;
      break;
    }
  }
  return all_digits_dots;
}

}  // namespace

int64_t CookieJar::now_epoch_s() {
  using namespace std::chrono;
  return duration_cast<seconds>(system_clock::now().time_since_epoch()).count();
}

std::string CookieJar::default_path(std::string_view uri_path) {
  if (uri_path.empty() || uri_path.front() != '/') return "/";
  size_t last_slash = uri_path.rfind('/');
  if (last_slash == 0) return "/";
  return std::string(uri_path.substr(0, last_slash));
}

bool CookieJar::domain_matches(std::string_view host, const Cookie& c) {
  std::string h = to_lower(host);
  if (h == c.domain) return true;
  if (c.host_only) return false;
  if (is_ip_literal(h)) return false;
  if (h.size() <= c.domain.size()) return false;
  if (!h.ends_with(c.domain)) return false;
  return h[h.size() - c.domain.size() - 1] == '.';
}

bool CookieJar::path_matches(std::string_view req_path, std::string_view cookie_path) {
  if (cookie_path.empty()) return true;
  if (req_path == cookie_path) return true;
  if (req_path.starts_with(cookie_path)) {
    if (cookie_path.back() == '/') return true;
    if (req_path.size() > cookie_path.size() && req_path[cookie_path.size()] == '/') {
      return true;
    }
  }
  return false;
}

int64_t CookieJar::parse_http_date(std::string_view date_str) {
  // Support common RFC 1123/RFC 850/cookie formats
  std::string s(trim_sv(date_str));
  // Strip weekday prefix if present
  size_t comma = s.find(',');
  if (comma != std::string::npos) {
    s = std::string(trim_sv(std::string_view(s).substr(comma + 1)));
  }
  // Replace dashes with spaces (e.g. 09-Nov-2026 00:00:00 GMT)
  for (char& c : s) {
    if (c == '-') c = ' ';
  }
  static constexpr const char* kFormats[] = {
      "%d %b %Y %H:%M:%S GMT",
      "%d %b %Y %H:%M:%S UTC",
      "%d %b %Y %H:%M:%S",
      "%b %d %H:%M:%S %Y",
  };
  for (const char* fmt : kFormats) {
    std::tm tm{};
    std::istringstream iss(s);
    iss >> std::get_time(&tm, fmt);
    if (!iss.fail()) {
      return static_cast<int64_t>(timegm(&tm));
    }
  }
  return 0;
}

void CookieJar::prune_expired_locked(int64_t now) {
  cookies_.erase(
      std::remove_if(cookies_.begin(), cookies_.end(),
                     [now](const Cookie& c) { return c.persistent && c.expires_epoch_s <= now; }),
      cookies_.end());
}

void CookieJar::set_from_header(const ParsedUrl& url, std::string_view header) {
  size_t semi = header.find(';');
  std::string_view name_val = trim_sv(semi == std::string_view::npos ? header : header.substr(0, semi));
  size_t eq = name_val.find('=');
  if (eq == std::string_view::npos) return;

  std::string_view name = trim_sv(name_val.substr(0, eq));
  std::string_view value = trim_sv(name_val.substr(eq + 1));
  if (name.empty()) return;

  Cookie c;
  c.name = std::string(name);
  c.value = std::string(value);
  c.domain = to_lower(url.host);
  c.host_only = true;
  c.path = default_path(url.path);

  bool has_max_age = false;
  int64_t now = now_epoch_s();

  size_t pos = semi;
  while (pos != std::string_view::npos && pos < header.size()) {
    size_t start = pos + 1;
    size_t next = header.find(';', start);
    std::string_view attr = trim_sv(next == std::string_view::npos
                                        ? header.substr(start)
                                        : header.substr(start, next - start));
    pos = next;
    if (attr.empty()) continue;

    size_t aeq = attr.find('=');
    std::string aname = to_lower(trim_sv(aeq == std::string_view::npos ? attr : attr.substr(0, aeq)));
    std::string_view aval = aeq == std::string_view::npos ? std::string_view{} : trim_sv(attr.substr(aeq + 1));

    if (aname == "domain" && !aval.empty()) {
      std::string d = to_lower(aval);
      if (!d.empty() && d.front() == '.') d.erase(d.begin());
      // Validate cookie domain matches request host (RFC 6265 5.3)
      Cookie probe;
      probe.domain = d;
      probe.host_only = false;
      if (!d.empty() && domain_matches(url.host, probe)) {
        c.domain = d;
        c.host_only = false;
      } else {
        return;  // Reject cross-domain cookie injection
      }
    } else if (aname == "path" && !aval.empty() && aval.front() == '/') {
      c.path = std::string(aval);
    } else if (aname == "secure") {
      c.secure = true;
    } else if (aname == "httponly") {
      c.http_only = true;
    } else if (aname == "samesite") {
      std::string ss = to_lower(aval);
      if (ss == "strict") c.same_site = "Strict";
      else if (ss == "lax") c.same_site = "Lax";
      else if (ss == "none") c.same_site = "None";
    } else if (aname == "max-age" && !aval.empty()) {
      try {
        int64_t delta = std::stoll(std::string(aval));
        c.persistent = true;
        c.expires_epoch_s = delta <= 0 ? 0 : now + delta;
        has_max_age = true;
      } catch (...) {
      }
    } else if (aname == "expires" && !has_max_age && !aval.empty()) {
      int64_t ts = parse_http_date(aval);
      if (ts > 0) {
        c.persistent = true;
        c.expires_epoch_s = ts;
      }
    }
  }

  set_cookie(c);
}

void CookieJar::set_cookie(const Cookie& cookie) {
  std::lock_guard<std::mutex> lock(mu_);
  set_cookie_locked(cookie);
}

void CookieJar::set_cookie_locked(const Cookie& cookie) {
  Cookie c = cookie;
  c.domain = to_lower(c.domain);
  if (!c.domain.empty() && c.domain.front() == '.') c.domain.erase(c.domain.begin());
  if (c.path.empty()) c.path = "/";

  auto it = std::find_if(cookies_.begin(), cookies_.end(), [&](const Cookie& existing) {
    return existing.name == c.name && existing.domain == c.domain && existing.path == c.path;
  });

  int64_t now = now_epoch_s();
  if (c.persistent && c.expires_epoch_s <= now) {
    if (it != cookies_.end()) cookies_.erase(it);
    return;
  }

  if (it != cookies_.end()) {
    *it = std::move(c);
  } else {
    if (cookies_.size() >= kMaxCookies) {
      prune_expired_locked(now);
      if (cookies_.size() >= kMaxCookies) {
        size_t drop = std::min<size_t>(128, cookies_.size());
        cookies_.erase(cookies_.begin(), cookies_.begin() + static_cast<std::ptrdiff_t>(drop));
      }
    }
    cookies_.push_back(std::move(c));
  }
}

std::string CookieJar::cookie_header_for(const ParsedUrl& url, bool include_http_only,
                                         CookieContext context) const {
  std::lock_guard<std::mutex> lock(mu_);
  int64_t now = now_epoch_s();
  std::vector<const Cookie*> matched;
  for (const auto& c : cookies_) {
    if (c.persistent && c.expires_epoch_s <= now) continue;
    if (c.secure && !url.is_secure()) continue;
    if (!include_http_only && c.http_only) continue;
    if (!domain_matches(url.host, c)) continue;
    if (!path_matches(url.path, c.path)) continue;
    if (context != CookieContext::SameSite) {
      const char ss = c.same_site.empty() ? 'l' : static_cast<char>(c.same_site[0] | 0x20);
      if (ss == 's') continue;
      if (ss != 'n' && context == CookieContext::CrossSite) continue;  // unset counts as Lax
    }
    matched.push_back(&c);
  }
  std::sort(matched.begin(), matched.end(), [](const Cookie* a, const Cookie* b) {
    return a->path.size() > b->path.size();
  });
  std::string out;
  for (size_t i = 0; i < matched.size(); ++i) {
    if (i > 0) out += "; ";
    out += matched[i]->name;
    out += '=';
    out += matched[i]->value;
  }
  return out;
}

std::vector<Cookie> CookieJar::export_for_origin(const ParsedUrl& url) const {
  std::lock_guard<std::mutex> lock(mu_);
  int64_t now = now_epoch_s();
  std::vector<Cookie> out;
  for (const auto& c : cookies_) {
    if (c.persistent && c.expires_epoch_s <= now) continue;
    if (domain_matches(url.host, c)) {
      out.push_back(c);
    }
  }
  return out;
}

std::vector<Cookie> CookieJar::export_all() const {
  std::lock_guard<std::mutex> lock(mu_);
  int64_t now = now_epoch_s();
  std::vector<Cookie> out;
  for (const auto& c : cookies_) {
    if (c.persistent && c.expires_epoch_s <= now) continue;
    out.push_back(c);
  }
  return out;
}

void CookieJar::import_cookies(const std::vector<Cookie>& cookies) {
  std::lock_guard<std::mutex> lock(mu_);
  for (const auto& c : cookies) {
    set_cookie_locked(c);
  }
}

void CookieJar::clear() {
  std::lock_guard<std::mutex> lock(mu_);
  std::vector<Cookie>().swap(cookies_);
}

size_t CookieJar::size() const {
  std::lock_guard<std::mutex> lock(mu_);
  return cookies_.size();
}

bool CookieJar::empty() const {
  std::lock_guard<std::mutex> lock(mu_);
  return cookies_.empty();
}

}  // namespace aib
