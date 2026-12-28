#pragma once

#include "core/cookies.hpp"
#include "core/security.hpp"
#include "net/http_client.hpp"

#include <cstddef>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace aib {

struct CachedPageEntry {
  std::string url;
  std::string title;
  std::string etag;
  std::string last_modified;
  std::string state_hash;
  std::string content;
  std::string final_url;
  std::string variant;
};

struct MonitorDiffResult {
  bool ok = true;
  std::string error;
  std::string url;
  std::string final_url;
  int http_status = 0;
  bool changed = false;
  bool first_visit = false;
  bool not_modified_304 = false;
  std::string state_hash;
  std::string prev_state_hash;
  size_t added_lines = 0;
  size_t removed_lines = 0;
  std::string diff_text;
  size_t est_tokens = 0;
};

class PageCache {
 public:
  static constexpr size_t kDefaultMaxEntries = 4096;

  static std::optional<CachedPageEntry> load_entry(const std::string& cache_dir,
                                                   std::string_view canonical_url,
                                                   std::string_view variant = {});
  static bool store_entry(const std::string& cache_dir,
                          const CachedPageEntry& entry,
                          size_t max_entries = kDefaultMaxEntries);
  static void touch_entry(const std::string& cache_dir, std::string_view canonical_url,
                          std::string_view variant = {});

  static MonitorDiffResult monitor_diff(
      const std::string& url,
      const std::string& cache_dir,
      HttpClient& http,
      const SecurityPolicy& policy,
      CookieJar& cookies,
      std::shared_ptr<const FirewallContext> firewall = nullptr,
      int max_tokens = 1500);
};

}  // namespace aib
