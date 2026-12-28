#pragma once

#include "core/cookies.hpp"
#include "core/security.hpp"
#include "core/url.hpp"
#include "net/http_client.hpp"

#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace aib {

struct RobotsRules {
  // (pattern, is_allow)
  std::vector<std::pair<std::string, bool>> rules;
  int crawl_delay_ms = 0;
};

// RFC 9309 robots.txt parser + bounded 512-origin cache (10-min TTL)
class RobotsCache {
 public:
  static RobotsRules parse(std::string_view body, std::string_view agent_token = "domscape");
  static bool is_allowed(const RobotsRules& rules, std::string_view path_and_query);
  static void clear_cache();

  bool check_allowed(const ParsedUrl& url,
                     HttpClient& http,
                     const SecurityPolicy& policy,
                     CookieJar& cookies,
                     std::shared_ptr<const FirewallContext> firewall = nullptr);
};

}  // namespace aib
