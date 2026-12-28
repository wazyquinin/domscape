#pragma once

#include "core/cookies.hpp"
#include "core/security.hpp"
#include "core/types.hpp"
#include "net/http_client.hpp"

#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <unordered_map>
#include <vector>

struct JSRuntime;
struct JSContext;

namespace aib {

struct SwRegInfo {
  std::string origin;
  std::string scope_url;
  std::string script_url;
  std::string state;  // "activated"
};

struct CachedSwResponse {
  int status_code = 200;
  std::vector<std::pair<std::string, std::string>> headers;
  std::string body;
};

// Thread-safe native ServiceWorker network proxy & per-origin CacheStorage.
// Uses a dedicated lazy QuickJS JSRuntime (0 bytes when no SW is registered; never locks
// SharedJsRuntime::mutex(), avoiding deadlocks with worker fetch threads or navigation).
class ServiceWorkerManager {
 public:
  static constexpr size_t kMaxOrigins = 16u;
  static constexpr size_t kMaxCachesPerOrigin = 16u;
  static constexpr size_t kMaxEntriesPerCache = 128u;
  static constexpr size_t kMaxEntryBytes = 2u * 1024u * 1024u;
  static constexpr size_t kMaxRegistrations = 16u;

  struct Registration;

  ServiceWorkerManager();
  ~ServiceWorkerManager();

  ServiceWorkerManager(const ServiceWorkerManager&) = delete;
  ServiceWorkerManager& operator=(const ServiceWorkerManager&) = delete;

  bool has_registrations() const noexcept;

  bool register_sw(const std::string& doc_url,
                   const std::string& script_url_in,
                   const std::string& scope_in,
                   HttpClient& http,
                   const SecurityPolicy& policy,
                   CookieJar& cookies,
                   const std::vector<std::string>& allowed_domains,
                   const EgressDlpPolicy& dlp_policy,
                   bool read_only,
                   SwRegInfo* out_info,
                   std::string* err_out);

  std::optional<HttpResponse> intercept_fetch(const HttpRequest& req,
                                              HttpClient& http,
                                              const SecurityPolicy& policy,
                                              CookieJar& cookies,
                                              const std::vector<std::string>& allowed_domains,
                                              const EgressDlpPolicy& dlp_policy,
                                              bool read_only);

  std::string post_message(const std::string& scope_url, const std::string& payload_json);
  bool unregister(const std::string& scope_url);
  std::optional<SwRegInfo> get_registration(const std::string& doc_url) const;
  std::vector<SwRegInfo> list_registrations(const std::string& origin = {}) const;

  // Internal cache accessors used by SW JS bindings
  void cache_put(const std::string& origin,
                 const std::string& cache_name,
                 const std::string& url,
                 CachedSwResponse resp);
  std::optional<CachedSwResponse> cache_match(const std::string& origin,
                                              const std::string& cache_name,
                                              const std::string& url) const;
  bool cache_delete_entry(const std::string& origin,
                          const std::string& cache_name,
                          const std::string& url);
  std::vector<std::string> cache_keys(const std::string& origin,
                                      const std::string& cache_name) const;
  bool cache_delete(const std::string& origin, const std::string& cache_name);
  std::vector<std::string> cache_names(const std::string& origin) const;

 private:
  void teardown_rt_locked();
  JSRuntime* ensure_rt_locked();

  mutable std::recursive_mutex mu_;
  JSRuntime* sw_rt_ = nullptr;
  std::vector<std::unique_ptr<Registration>> regs_;
  // origin -> cache_name -> url -> response
  std::unordered_map<std::string,
                     std::unordered_map<std::string,
                                        std::unordered_map<std::string, CachedSwResponse>>>
      caches_;
};

}  // namespace aib
