#pragma once

#include "core/security.hpp"
#include "net/http_client.hpp"

#include <cstddef>
#include <functional>
#include <memory>
#include <string>
#include <utility>
#include <vector>

namespace aib {

struct AsyncFetchItem {
  size_t id = 0;
  std::string url;
  std::vector<std::pair<std::string, std::string>> headers;
  std::string cookie_header;
};

struct AsyncFetchConfig {
  size_t max_concurrent = 64;
  size_t max_per_host = 8;
  int timeout_ms = 6000;
  int connect_timeout_ms = 4000;
  int max_redirects = 10;
  size_t max_response_bytes = 4 * 1024 * 1024;
  bool verify_tls = true;
  bool allow_h2 = true;
  std::string user_agent;
  std::string proxy_url;
  std::string no_proxy;
  std::shared_ptr<const FirewallContext> firewall;  // same per-hop rules as HttpClient
};

struct AsyncFetchStats {
  size_t h2_requests = 0;
  size_t h1_requests = 0;
  size_t reused_connections = 0;
  size_t redirects_followed = 0;
  size_t retries_429_503 = 0;
};

// Single-reactor Linux epoll bulk fetcher with:
// - non-blocking UDP RFC 1035 AsyncDns + singleflight coalescing
// - non-blocking OpenSSL TLS with ALPN + session ticket resumption
// - true multiplexed HTTP/2 streams (nghttp2) + HTTP/1.1 keep-alive pooling
// - adaptive per-host concurrency throttling on 429/503 + SSRF checks on redirects
// Guarantees on_complete(item.id, resp) fires exactly once for every item.
AsyncFetchStats run_async_batch(
    const std::vector<AsyncFetchItem>& items,
    const AsyncFetchConfig& cfg,
    const SecurityPolicy& policy,
    std::function<void(size_t item_id, HttpResponse&& resp)> on_complete);

}  // namespace aib
