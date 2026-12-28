#pragma once

#include "core/cookies.hpp"
#include "core/security.hpp"
#include "core/site_isolation.hpp"
#include "core/types.hpp"
#include "net/tls_socket.hpp"

#include <algorithm>
#include <atomic>
#include <future>
#include <memory>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace aib {

enum class RequestMode {
  Navigate,    // top-level document load
  Subframe,    // iframe document
  NoCors,      // script/style/image/font tags: response is never readable by the page
  Cors,        // fetch/XHR/modules: cross-origin reads need the server's CORS approval
  SameOrigin,  // fetch(mode: 'same-origin')
};

enum class CredentialsMode { Include, SameOrigin, Omit };

struct HttpRequest {
  std::string method = "GET";
  std::string url;
  std::vector<std::pair<std::string, std::string>> headers;
  std::string body;
  std::string content_type;
  std::string referer;
  std::string accept =
      "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8";
  int timeout_ms = 0;  // 0 => use config default
  bool follow_redirects = true;
  int max_redirects = 0;  // 0 => use config default
  size_t max_response_bytes = 0;  // 0 => use config default
  bool verify_tls = true;
  bool allow_h2 = true;
  // URL of the page that caused this request. Empty means the agent asked for it directly.
  std::string initiator;
  RequestMode mode = RequestMode::Navigate;
  CredentialsMode credentials = CredentialsMode::Include;
  bool block_trackers = false;
  // Session egress rules, applied on every hop. Null means only the global policy applies.
  std::shared_ptr<const FirewallContext> firewall;
};

struct HttpResponse {
  bool ok = false;
  bool blocked_by_policy = false;
  bool opaque = false;  // cross-origin no-cors response: page scripts must not read it
  std::string error;
  int status_code = 0;
  std::string final_url;
  std::string protocol;  // "http/1.1" or "h2"
  std::vector<std::pair<std::string, std::string>> headers;  // lowercased names
  std::string body;
  size_t raw_bytes = 0;
  double elapsed_ms = 0;
  std::vector<std::string> redirect_chain;

  std::string get_header(std::string_view name_lower) const;
  std::vector<std::string> get_headers(std::string_view name_lower) const;
  std::string content_type() const;
};

class HttpClient {
 public:
  HttpClient(const BrowserConfig& cfg, const SecurityPolicy& policy);
  ~HttpClient();

  HttpResponse request(const HttpRequest& req, CookieJar& cookies);
  void clear_pool();

 private:
  struct H2Session;
  struct H2Pool;

  // CORS preflight. Returns an error message, or empty when the server allows the request.
  std::string preflight(const HttpRequest& req,
                        const ParsedUrl& url,
                        const std::string& origin,
                        bool credentialed,
                        int timeout_ms);

  HttpResponse execute_single(const HttpRequest& req,
                              const ParsedUrl& url,
                              const std::string& cookie_header,
                              int timeout_ms,
                              size_t max_bytes);

  HttpResponse execute_http1(TlsSocket& sock,
                             const HttpRequest& req,
                             const ParsedUrl& url,
                             const std::string& cookie_header,
                             int timeout_ms,
                             size_t max_bytes,
                             bool* keep_alive_out,
                             bool* retryable_out = nullptr);

  HttpResponse execute_http2(H2Session& h2,
                             const HttpRequest& req,
                             const ParsedUrl& url,
                             const std::string& cookie_header,
                             int timeout_ms,
                             size_t max_bytes,
                             bool* retryable_out = nullptr);

  const BrowserConfig& cfg_;
  const SecurityPolicy& policy_;
  ConnectionPool pool_;
  std::unique_ptr<H2Pool> h2_pool_;
};

// Fetch every URL with at most `limit` requests at a time. Results are in the order of `urls`.
template <typename Fetch>
std::vector<HttpResponse> fetch_all(const std::vector<std::string>& urls, size_t limit, Fetch fetch) {
  std::vector<HttpResponse> results(urls.size());
  if (urls.size() == 1) {
    results[0] = fetch(urls[0]);
    return results;
  }
  std::atomic<size_t> next{0};
  std::vector<std::future<void>> workers;
  for (size_t w = 0; w < std::min(limit, urls.size()); ++w) {
    workers.push_back(std::async(std::launch::async, [&] {
      for (size_t i; (i = next++) < urls.size();) results[i] = fetch(urls[i]);
    }));
  }
  for (auto& w : workers) w.get();
  return results;
}

}  // namespace aib
