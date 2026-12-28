#pragma once

#include "core/url.hpp"

#include <cstdint>
#include <mutex>
#include <string>
#include <string_view>
#include <vector>

namespace aib {

struct Cookie {
  std::string name;
  std::string value;
  std::string domain;       // normalized lowercase, no leading '.'
  std::string path = "/";
  bool host_only = true;
  bool secure = false;
  bool http_only = false;
  std::string same_site;    // "Strict", "Lax", "None", or ""
  bool persistent = false;
  int64_t expires_epoch_s = 0;  // Unix seconds when persistent
};

// How a request relates to the page that caused it, for SameSite enforcement.
enum class CookieContext {
  SameSite,            // agent-initiated, or the target shares the page's site
  CrossSiteNavigation, // top-level GET from another site: Lax cookies allowed
  CrossSite,           // any other cross-site request: only SameSite=None
};

class CookieJar {
 public:
  static constexpr size_t kMaxCookies = 2048;

  void set_from_header(const ParsedUrl& url, std::string_view set_cookie_header);
  void set_cookie(const Cookie& cookie);
  std::string cookie_header_for(const ParsedUrl& url, bool include_http_only = true,
                                CookieContext context = CookieContext::SameSite) const;
  std::vector<Cookie> export_for_origin(const ParsedUrl& url) const;
  std::vector<Cookie> export_all() const;
  void import_cookies(const std::vector<Cookie>& cookies);
  void clear();
  size_t size() const;
  bool empty() const;

 private:
  static bool domain_matches(std::string_view host, const Cookie& c);
  static bool path_matches(std::string_view req_path, std::string_view cookie_path);
  static std::string default_path(std::string_view uri_path);
  static int64_t now_epoch_s();
  static int64_t parse_http_date(std::string_view date_str);
  void set_cookie_locked(const Cookie& cookie);
  void prune_expired_locked(int64_t now);

  mutable std::mutex mu_;
  std::vector<Cookie> cookies_;
};

}  // namespace aib
