#include "core/site_isolation.hpp"

#include <algorithm>
#include <array>
#include <cctype>

namespace aib {

namespace {

std::string lower(std::string_view s) {
  std::string out(s);
  std::transform(out.begin(), out.end(), out.begin(),
                 [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
  return out;
}

bool is_ip_host(std::string_view h) {
  if (h.find(':') != std::string_view::npos) return true;
  return !h.empty() && std::all_of(h.begin(), h.end(), [](unsigned char c) {
    return std::isdigit(c) || c == '.';
  });
}

constexpr std::array<std::string_view, 64> kMultiPartSuffixes = {
    "co.uk", "org.uk", "ac.uk", "gov.uk", "me.uk", "net.uk", "co.in", "org.in",
    "net.in", "gov.in", "ac.in", "nic.in", "firm.in", "gen.in", "edu.in", "res.in",
    "com.au", "net.au", "org.au", "edu.au", "gov.au", "co.nz", "org.nz", "co.jp",
    "ne.jp", "or.jp", "ac.jp", "co.kr", "or.kr", "com.br", "com.cn", "net.cn",
    "org.cn", "com.hk", "com.tw", "com.sg", "com.my", "co.id", "co.th", "com.ph",
    "com.vn", "co.za", "com.tr", "com.mx", "com.ar", "co.il", "com.sa", "com.ua",
    "github.io", "gitlab.io", "pages.dev", "workers.dev", "vercel.app", "netlify.app",
    "herokuapp.com", "web.app", "firebaseapp.com", "azurewebsites.net", "cloudfront.net",
    "blogspot.com", "onrender.com", "fly.dev", "amazonaws.com", "ngrok.io"};

// Exact origin, except that "www." and an http -> https upgrade on default ports are ignored,
// because opening example.com commonly lands on https://www.example.com.
bool origin_matches(const std::string& scoped, const ParsedUrl& url) {
  if (scoped == url.origin) return true;
  auto s = parse_url(scoped);
  if (!s || s->has_explicit_port || url.has_explicit_port) return false;
  if (s->scheme == "https" && url.scheme != "https") return false;
  auto bare = [](std::string_view h) { return h.starts_with("www.") ? h.substr(4) : h; };
  return bare(s->host) == bare(url.host);
}

}  // namespace

std::string registrable_domain(std::string_view host) {
  std::string h = lower(host);
  while (!h.empty() && h.back() == '.') h.pop_back();
  if (h.empty() || is_ip_host(h)) return h;
  size_t p1 = h.rfind('.');
  if (p1 == std::string::npos || p1 == 0) return h;
  size_t p2 = h.rfind('.', p1 - 1);
  if (p2 == std::string::npos) return h;
  std::string last2 = h.substr(p2 + 1);
  if (std::find(kMultiPartSuffixes.begin(), kMultiPartSuffixes.end(), last2) ==
      kMultiPartSuffixes.end()) {
    return last2;
  }
  size_t p3 = p2 == 0 ? std::string::npos : h.rfind('.', p2 - 1);
  return p3 == std::string::npos ? h : h.substr(p3 + 1);
}

bool same_site(const ParsedUrl& a, const ParsedUrl& b) {
  if (a.host.empty() || b.host.empty()) return a.origin == b.origin && a.origin != "null";
  return registrable_domain(a.host) == registrable_domain(b.host);
}

bool is_safelisted_header(std::string_view name) {
  static constexpr std::array<std::string_view, 14> kSafe = {
      "accept", "accept-language", "accept-encoding", "user-agent", "cache-control",
      "pragma", "dnt", "content-type", "content-language", "upgrade-insecure-requests",
      "range", "if-none-match", "if-modified-since", "priority"};
  std::string n = lower(name);
  return n.starts_with("sec-") || std::find(kSafe.begin(), kSafe.end(), n) != kSafe.end();
}

bool is_forbidden_js_header(std::string_view name) {
  static constexpr std::array<std::string_view, 18> kForbidden = {
      "accept-charset", "accept-encoding", "access-control-request-headers",
      "access-control-request-method", "connection", "content-length", "cookie", "cookie2",
      "date", "expect", "host", "keep-alive", "origin", "referer", "te", "trailer",
      "transfer-encoding", "upgrade"};
  std::string n = lower(name);
  return n.starts_with("sec-") || n.starts_with("proxy-") || n == "via" || n == "x-aib-absproxy" ||
         std::find(kForbidden.begin(), kForbidden.end(), n) != kForbidden.end();
}

void HeaderScope::reset(const std::vector<std::string>& origins) {
  std::lock_guard<std::mutex> lk(mu_);
  origins_.clear();
  for (const auto& o : origins) {
    auto u = parse_url(o.find("://") == std::string::npos ? "https://" + o : o);
    if (u && u->is_http()) origins_.push_back(u->origin);
  }
  // Explicit but unusable origins must not fall back to "first site opened".
  pending_ = origins.empty();
}

void HeaderScope::claim(const ParsedUrl& agent_opened) {
  std::lock_guard<std::mutex> lk(mu_);
  if (!pending_ || !agent_opened.is_http()) return;
  origins_.push_back(agent_opened.origin);
  pending_ = false;
}

bool HeaderScope::allows(const ParsedUrl& url) const {
  std::lock_guard<std::mutex> lk(mu_);
  return std::any_of(origins_.begin(), origins_.end(),
                     [&](const std::string& o) { return origin_matches(o, url); });
}

std::vector<std::string> HeaderScope::origins() const {
  std::lock_guard<std::mutex> lk(mu_);
  return origins_;
}

OriginStorage::Items OriginStorage::get(const std::string& origin) const {
  auto it = by_origin_.find(origin);
  return it == by_origin_.end() ? Items{} : it->second;
}

void OriginStorage::put(const std::string& origin, Items items) {
  if (origin.empty() || origin == "null") return;
  if (items.empty()) by_origin_.erase(origin);
  else by_origin_[origin] = std::move(items);
}

void OriginStorage::merge(const std::string& origin, const Items& items) {
  if (origin.empty() || origin == "null" || items.empty()) return;
  auto& dst = by_origin_[origin];
  for (const auto& [k, v] : items) dst[k] = v;
}

void OriginStorage::claim(const std::string& origin) {
  if (unclaimed_.empty() || origin.empty() || origin == "null") return;
  merge(origin, unclaimed_);
  unclaimed_.clear();
}

void OriginStorage::clear() {
  by_origin_.clear();
  unclaimed_.clear();
}

OriginStorage::Items OriginStorage::flattened() const {
  if (by_origin_.empty()) return unclaimed_;
  if (by_origin_.size() != 1 || !unclaimed_.empty()) return {};
  return by_origin_.begin()->second;
}

}  // namespace aib
