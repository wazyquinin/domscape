#pragma once

#include "core/types.hpp"
#include "core/url.hpp"

#include <map>
#include <memory>
#include <mutex>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace aib {

using HeaderList = std::vector<std::pair<std::string, std::string>>;

// Registrable domain ("shop.example.co.uk" -> "example.co.uk"). Uses a short list of common
// multi-part suffixes, not the full Public Suffix List. IPs and single labels are returned as is.
std::string registrable_domain(std::string_view host);
bool same_site(const ParsedUrl& a, const ParsedUrl& b);

// Headers that carry no credentials and may follow a request to any origin.
bool is_safelisted_header(std::string_view name);
// Request headers page JavaScript is never allowed to set (Fetch spec "forbidden request header").
bool is_forbidden_js_header(std::string_view name);

// Which origins the session's custom headers (API keys, Authorization) may be sent to.
// With no explicit origins it binds to the first site the agent itself opens.
class HeaderScope {
 public:
  void reset(const std::vector<std::string>& origins);
  void claim(const ParsedUrl& agent_opened);
  bool allows(const ParsedUrl& url) const;
  std::vector<std::string> origins() const;

 private:
  mutable std::mutex mu_;
  std::vector<std::string> origins_;
  bool pending_ = true;
};

// Egress rules enforced by HttpClient on every hop, redirects included.
struct FirewallContext {
  std::vector<std::string> allowed_domains;
  EgressDlpPolicy dlp;
  bool read_only = false;
  HeaderList session_headers;
  std::shared_ptr<HeaderScope> header_scope;
};

// Origin-keyed web storage. Legacy flat imports are parked until the agent opens a site.
class OriginStorage {
 public:
  using Items = std::map<std::string, std::string>;

  friend class SharedLocalStorage;
  Items get(const std::string& origin) const;
  void put(const std::string& origin, Items items);
  void merge(const std::string& origin, const Items& items);
  void set_unclaimed(Items items) { unclaimed_ = std::move(items); }
  void claim(const std::string& origin);
  bool empty() const { return by_origin_.empty() && unclaimed_.empty(); }
  void clear();
  const std::map<std::string, Items>& by_origin() const { return by_origin_; }
  const Items& unclaimed() const { return unclaimed_; }
  // Legacy readers can represent a single origin only.
  Items flattened() const;

 private:
  std::map<std::string, Items> by_origin_;
  Items unclaimed_;
};

// Shared by live tabs only. Never retain a reference to an origin's map across a call.
class SharedLocalStorage {
 public:
  OriginStorage snapshot() const {
    std::lock_guard lock(mu_);
    return data_;
  }
  void replace(OriginStorage state) {
    std::lock_guard lock(mu_);
    data_ = std::move(state);
  }
  void claim(const std::string& origin) {
    std::lock_guard lock(mu_);
    data_.claim(origin);
  }
  void set_origin(const std::string& origin, OriginStorage::Items items) {
    std::lock_guard lock(mu_);
    data_.put(origin, std::move(items));
  }
  template<class F>
  void access(const std::string& origin, F fn) {
    std::lock_guard lock(mu_);
    auto& items = data_.by_origin_[origin];
    fn(items);
    if (items.empty()) data_.by_origin_.erase(origin);
  }

 private:
  mutable std::mutex mu_;
  OriginStorage data_;
};

}  // namespace aib
