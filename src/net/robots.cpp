#include "net/robots.hpp"

#include <algorithm>
#include <cctype>
#include <chrono>
#include <cstdlib>
#include <mutex>
#include <unordered_map>

namespace aib {

namespace {

std::string to_lower_rb(std::string_view s) {
  std::string out(s);
  std::transform(out.begin(), out.end(), out.begin(),
                 [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
  return out;
}

std::string_view trim_rb(std::string_view s) {
  while (!s.empty() && std::isspace(static_cast<unsigned char>(s.front()))) s.remove_prefix(1);
  while (!s.empty() && std::isspace(static_cast<unsigned char>(s.back()))) s.remove_suffix(1);
  return s;
}

bool match_robots_pattern(std::string_view pattern, std::string_view path) {
  bool end_anchor = false;
  if (!pattern.empty() && pattern.back() == '$') {
    end_anchor = true;
    pattern.remove_suffix(1);
  }
  size_t pi = 0, ti = 0;
  size_t star_p = std::string_view::npos;
  size_t star_t = 0;
  while (ti < path.size()) {
    if (pi < pattern.size() && pattern[pi] == '*') {
      star_p = pi++;
      star_t = ti;
    } else if (pi < pattern.size() && pattern[pi] == path[ti]) {
      ++pi;
      ++ti;
    } else if (star_p != std::string_view::npos) {
      pi = star_p + 1;
      ti = ++star_t;
    } else {
      break;
    }
  }
  while (pi < pattern.size() && pattern[pi] == '*') ++pi;
  if (pi != pattern.size()) return false;
  if (end_anchor) return ti == path.size();
  return true;
}

struct CachedRobots {
  RobotsRules rules;
  std::chrono::steady_clock::time_point expires;
};

std::mutex& robots_mu() {
  static std::mutex mu;
  return mu;
}

std::unordered_map<std::string, CachedRobots>& robots_map() {
  static std::unordered_map<std::string, CachedRobots> mp;
  return mp;
}

}  // namespace

RobotsRules RobotsCache::parse(std::string_view body, std::string_view agent_token) {
  std::string want = to_lower_rb(agent_token);
  RobotsRules specific;
  RobotsRules wildcard;
  bool found_specific = false;

  bool in_specific = false;
  bool in_wildcard = false;
  bool saw_rule_since_ua = false;

  size_t pos = 0;
  while (pos < body.size()) {
    size_t nl = body.find('\n', pos);
    if (nl == std::string_view::npos) nl = body.size();
    std::string_view line = body.substr(pos, nl - pos);
    pos = nl + 1;
    if (size_t hash = line.find('#'); hash != std::string_view::npos) line = line.substr(0, hash);
    line = trim_rb(line);
    if (line.empty()) continue;

    size_t col = line.find(':');
    if (col == std::string_view::npos) continue;
    std::string field = to_lower_rb(trim_rb(line.substr(0, col)));
    std::string_view val = trim_rb(line.substr(col + 1));

    if (field == "user-agent") {
      if (saw_rule_since_ua) {
        in_specific = false;
        in_wildcard = false;
        saw_rule_since_ua = false;
      }
      std::string ua = to_lower_rb(val);
      if (ua == "*") {
        in_wildcard = true;
      } else if (!want.empty() && ua.find(want) != std::string::npos) {
        in_specific = true;
        found_specific = true;
      }
    } else if (field == "allow" || field == "disallow") {
      saw_rule_since_ua = true;
      if (val.empty()) continue;  // RFC 9309: empty Disallow means allow all
      bool is_allow = (field == "allow");
      if (in_specific && specific.rules.size() < 256) {
        specific.rules.emplace_back(std::string(val), is_allow);
      }
      if (in_wildcard && wildcard.rules.size() < 256) {
        wildcard.rules.emplace_back(std::string(val), is_allow);
      }
    } else if (field == "crawl-delay") {
      saw_rule_since_ua = true;
      double secs = std::strtod(std::string(val).c_str(), nullptr);
      int ms = std::clamp(static_cast<int>(secs * 1000.0), 0, 10000);
      if (in_specific) specific.crawl_delay_ms = ms;
      if (in_wildcard) wildcard.crawl_delay_ms = ms;
    }
  }
  return found_specific ? specific : wildcard;
}

bool RobotsCache::is_allowed(const RobotsRules& rules, std::string_view path_and_query) {
  if (rules.rules.empty()) return true;
  std::string pq = path_and_query.empty() ? "/" : std::string(path_and_query);
  size_t best_len = 0;
  bool best_allow = true;
  bool matched = false;
  for (const auto& [pat, allow] : rules.rules) {
    if (match_robots_pattern(pat, pq)) {
      if (!matched || pat.size() > best_len || (pat.size() == best_len && allow)) {
        matched = true;
        best_len = pat.size();
        best_allow = allow;
      }
    }
  }
  return best_allow;
}

void RobotsCache::clear_cache() {
  std::lock_guard<std::mutex> lk(robots_mu());
  std::unordered_map<std::string, CachedRobots>().swap(robots_map());
}

bool RobotsCache::check_allowed(const ParsedUrl& url,
                                HttpClient& http,
                                const SecurityPolicy& policy,
                                CookieJar& cookies,
                                std::shared_ptr<const FirewallContext> firewall) {
  std::string origin_key = to_lower_rb(url.origin);
  std::string pq = url.path.empty() ? "/" : url.path;
  if (!url.query.empty()) pq += "?" + url.query;

  auto now = std::chrono::steady_clock::now();
  {
    std::lock_guard<std::mutex> lk(robots_mu());
    auto& mp = robots_map();
    auto it = mp.find(origin_key);
    if (it != mp.end() && now < it->second.expires) {
      return is_allowed(it->second.rules, pq);
    }
  }

  RobotsRules parsed;
  auto rurl = parse_url(url.origin + "/robots.txt");
  if (rurl && policy.check_url(*rurl, /*resolve_dns=*/false).allowed) {
    HttpRequest req;
    req.method = "GET";
    req.url = rurl->href;
    req.accept = "text/plain,*/*;q=0.1";
    req.timeout_ms = 2500;
    req.max_response_bytes = 256 * 1024;
    req.firewall = std::move(firewall);
    auto resp = http.request(req, cookies);
    if (resp.ok && resp.status_code >= 200 && resp.status_code < 300) {
      parsed = parse(resp.body, "domscape");
    }
  }

  {
    std::lock_guard<std::mutex> lk(robots_mu());
    auto& mp = robots_map();
    if (mp.size() >= 512) {
      for (auto it = mp.begin(); it != mp.end();) {
        if (it->second.expires <= now) it = mp.erase(it);
        else ++it;
      }
      if (mp.size() >= 512) {
        size_t drop = mp.size() / 2;
        for (auto it = mp.begin(); it != mp.end() && drop > 0; --drop) it = mp.erase(it);
      }
    }
    mp[origin_key] = {parsed, now + std::chrono::seconds(600)};
  }
  return is_allowed(parsed, pq);
}

}  // namespace aib
