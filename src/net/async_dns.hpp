#pragma once

#include <sys/socket.h>

#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <deque>
#include <functional>
#include <mutex>
#include <string>
#include <string_view>
#include <thread>
#include <unordered_map>
#include <vector>

namespace aib {

struct ResolvedAddr {
  int family = 0;
  struct sockaddr_storage addr{};
  socklen_t addrlen = 0;
  std::string ip_literal;
};

struct DnsResult {
  bool ok = false;
  bool blocked_by_policy = false;
  std::string error;
  std::vector<ResolvedAddr> addrs;
};

// Native non-blocking UDP RFC 1035 DNS resolver with:
// - /etc/hosts & /etc/resolv.conf support
// - singleflight coalescing across duplicate host lookups
// - bounded 1,024-entry process-wide TTL cache (expired-first eviction)
// - SSRF validation on every IP (literal, /etc/hosts, cache, UDP, and fallback)
// - tiny 2-thread getaddrinfo() fallback ONLY on TC=1 truncation, missing UDP NS, or timeout
class AsyncDns {
 public:
  explicit AsyncDns(bool allow_localhost);
  ~AsyncDns();

  AsyncDns(const AsyncDns&) = delete;
  AsyncDns& operator=(const AsyncDns&) = delete;

  int udp4_fd() const { return udp4_fd_; }
  int udp6_fd() const { return udp6_fd_; }
  int wakeup_fd() const { return wakeup_fd_; }

  void resolve(const std::string& host, std::function<void(DnsResult)> cb);
  void on_udp_readable(int fd);
  void on_wakeup_readable();
  void on_timer_tick();
  size_t pending_count() const { return inflight_.size(); }

  static std::vector<uint8_t> build_query_packet(uint16_t txid,
                                                 std::string_view host,
                                                 uint16_t qtype = 1);
  static bool parse_response_packet(const uint8_t* data,
                                    size_t len,
                                    uint16_t expected_txid,
                                    std::vector<std::string>& out_ips,
                                    uint32_t* out_ttl,
                                    bool* truncated_out,
                                    uint8_t* rcode_out = nullptr);
  static void clear_cache();

 private:
  struct Nameserver {
    int family = 0;
    struct sockaddr_storage addr{};
    socklen_t addrlen = 0;
  };

  struct InflightQuery {
    std::string host;
    uint16_t txid = 0;
    size_t ns_idx = 0;
    int retries = 0;
    bool using_fallback = false;
    std::chrono::steady_clock::time_point deadline{};
    std::chrono::steady_clock::time_point overall_deadline{};
    std::vector<std::function<void(DnsResult)>> waiters;
  };

  struct FallbackRequest {
    std::string host;
  };
  struct FallbackDone {
    std::string host;
    DnsResult result;
    uint32_t ttl_s = 60;
  };

  void load_hosts_file();
  void load_resolv_conf();
  bool send_udp_query(const std::string& host, uint16_t txid, size_t ns_idx);
  void enqueue_fallback(const std::string& host);
  void finish_host(const std::string& host, const DnsResult& res, bool cache_it, uint32_t ttl_s);
  DnsResult build_result_from_ips(const std::string& host, const std::vector<std::string>& ips);
  void ensure_fallback_threads();

  bool allow_localhost_ = false;
  int udp4_fd_ = -1;
  int udp6_fd_ = -1;
  int wakeup_fd_ = -1;
  int wakeup_write_fd_ = -1;
  uint16_t next_txid_ = 1;

  std::vector<Nameserver> nameservers_;
  std::unordered_map<std::string, std::vector<std::string>> etc_hosts_;
  std::unordered_map<std::string, InflightQuery> inflight_;
  std::unordered_map<uint16_t, std::string> txid_to_host_;

  std::mutex fb_mu_;
  std::condition_variable fb_cv_;
  std::deque<FallbackRequest> fb_queue_;
  std::deque<FallbackDone> fb_done_;
  std::vector<std::thread> fb_threads_;
  bool fb_stop_ = false;
};

}  // namespace aib
