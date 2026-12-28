#include "net/async_dns.hpp"

#include "core/security.hpp"

#include <arpa/inet.h>
#include <netdb.h>
#include <openssl/rand.h>
#include "net/socket_utils.hpp"
#ifdef __linux__
#include <sys/eventfd.h>
#endif
#include <unistd.h>

#include <algorithm>
#include <cctype>
#include <cerrno>
#include <cstring>
#include <fstream>
#include <sstream>

namespace aib {

namespace {

struct CacheEntry {
  std::vector<std::string> ips;
  std::chrono::steady_clock::time_point expires;
};

std::mutex& async_dns_cache_mu() {
  static std::mutex mu;
  return mu;
}

std::unordered_map<std::string, CacheEntry>& async_dns_cache_map() {
  static std::unordered_map<std::string, CacheEntry> mp;
  return mp;
}

std::string to_lower_dns(std::string_view s) {
  std::string out(s);
  std::transform(out.begin(), out.end(), out.begin(),
                 [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
  return out;
}

bool make_resolved_addr(const std::string& ip, ResolvedAddr& out) {
  out = ResolvedAddr{};
  struct in_addr v4{};
  if (inet_pton(AF_INET, ip.c_str(), &v4) == 1) {
    auto* sin = reinterpret_cast<struct sockaddr_in*>(&out.addr);
    sin->sin_family = AF_INET;
    sin->sin_addr = v4;
    out.family = AF_INET;
    out.addrlen = sizeof(struct sockaddr_in);
    out.ip_literal = ip;
    return true;
  }
  struct in6_addr v6{};
  if (inet_pton(AF_INET6, ip.c_str(), &v6) == 1) {
    auto* sin6 = reinterpret_cast<struct sockaddr_in6*>(&out.addr);
    sin6->sin6_family = AF_INET6;
    sin6->sin6_addr = v6;
    out.family = AF_INET6;
    out.addrlen = sizeof(struct sockaddr_in6);
    out.ip_literal = ip;
    return true;
  }
  return false;
}

bool skip_dns_name(const uint8_t* data, size_t len, size_t& offset) {
  size_t pos = offset;
  int jumps = 0;
  bool jumped = false;
  while (pos < len) {
    uint8_t lab = data[pos];
    if (lab == 0) {
      if (!jumped) offset = pos + 1;
      return true;
    }
    if ((lab & 0xC0) == 0xC0) {
      if (pos + 1 >= len) return false;
      if (++jumps > 16) return false;
      uint16_t ptr = static_cast<uint16_t>(((lab & 0x3F) << 8) | data[pos + 1]);
      if (ptr >= len) return false;
      if (!jumped) {
        offset = pos + 2;
        jumped = true;
      }
      pos = ptr;
      continue;
    }
    if (lab > 63) return false;
    pos += 1 + lab;
    if (pos > len) return false;
  }
  return false;
}

uint16_t read_be16(const uint8_t* p) {
  return static_cast<uint16_t>((static_cast<uint16_t>(p[0]) << 8) | p[1]);
}

uint32_t read_be32(const uint8_t* p) {
  return (static_cast<uint32_t>(p[0]) << 24) |
         (static_cast<uint32_t>(p[1]) << 16) |
         (static_cast<uint32_t>(p[2]) << 8) |
         static_cast<uint32_t>(p[3]);
}

}  // namespace

AsyncDns::AsyncDns(bool allow_localhost) : allow_localhost_(allow_localhost) {
  uint16_t seed = 0;
  if (RAND_bytes(reinterpret_cast<unsigned char*>(&seed), sizeof(seed)) == 1 && seed != 0) {
    next_txid_ = seed;
  }
  load_hosts_file();
  load_resolv_conf();

  udp4_fd_ = open_async_socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
  udp6_fd_ = open_async_socket(AF_INET6, SOCK_DGRAM, IPPROTO_UDP);
#ifdef __linux__
  wakeup_fd_ = wakeup_write_fd_ = ::eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
#else
  int ends[2];
  if (::pipe(ends) == 0) {
    if (configure_async_fd(ends[0]) && configure_async_fd(ends[1])) {
      wakeup_fd_ = ends[0];
      wakeup_write_fd_ = ends[1];
    } else {
      ::close(ends[0]);
      ::close(ends[1]);
    }
  }
#endif
}

AsyncDns::~AsyncDns() {
  {
    std::lock_guard<std::mutex> lk(fb_mu_);
    fb_stop_ = true;
  }
  fb_cv_.notify_all();
  for (auto& th : fb_threads_) {
    if (th.joinable()) th.join();
  }
  if (udp4_fd_ >= 0) ::close(udp4_fd_);
  if (udp6_fd_ >= 0) ::close(udp6_fd_);
  if (wakeup_write_fd_ >= 0 && wakeup_write_fd_ != wakeup_fd_) ::close(wakeup_write_fd_);
  if (wakeup_fd_ >= 0) ::close(wakeup_fd_);
}

void AsyncDns::clear_cache() {
  std::lock_guard<std::mutex> lk(async_dns_cache_mu());
  std::unordered_map<std::string, CacheEntry>().swap(async_dns_cache_map());
}

void AsyncDns::load_hosts_file() {
  std::ifstream f("/etc/hosts");
  if (!f.is_open()) return;
  std::string line;
  while (std::getline(f, line)) {
    size_t hash = line.find('#');
    if (hash != std::string::npos) line.resize(hash);
    std::istringstream iss(line);
    std::string ip;
    if (!(iss >> ip)) continue;
    ResolvedAddr ra;
    if (!make_resolved_addr(ip, ra)) continue;
    std::string alias;
    while (iss >> alias) {
      etc_hosts_[to_lower_dns(alias)].push_back(ip);
    }
  }
}

void AsyncDns::load_resolv_conf() {
  std::ifstream f("/etc/resolv.conf");
  if (!f.is_open()) return;
  std::string line;
  while (std::getline(f, line) && nameservers_.size() < 4) {
    size_t hash = line.find('#');
    if (hash != std::string::npos) line.resize(hash);
    size_t semi = line.find(';');
    if (semi != std::string::npos) line.resize(semi);
    std::istringstream iss(line);
    std::string kw, ip;
    if (!(iss >> kw >> ip) || kw != "nameserver") continue;
    Nameserver ns;
    struct in_addr v4{};
    struct in6_addr v6{};
    if (inet_pton(AF_INET, ip.c_str(), &v4) == 1) {
      auto* sin = reinterpret_cast<struct sockaddr_in*>(&ns.addr);
      sin->sin_family = AF_INET;
      sin->sin_port = htons(53);
      sin->sin_addr = v4;
      ns.family = AF_INET;
      ns.addrlen = sizeof(struct sockaddr_in);
      nameservers_.push_back(ns);
    } else if (inet_pton(AF_INET6, ip.c_str(), &v6) == 1) {
      auto* sin6 = reinterpret_cast<struct sockaddr_in6*>(&ns.addr);
      sin6->sin6_family = AF_INET6;
      sin6->sin6_port = htons(53);
      sin6->sin6_addr = v6;
      ns.family = AF_INET6;
      ns.addrlen = sizeof(struct sockaddr_in6);
      nameservers_.push_back(ns);
    }
  }
}

std::vector<uint8_t> AsyncDns::build_query_packet(uint16_t txid,
                                                  std::string_view host,
                                                  uint16_t qtype) {
  std::vector<uint8_t> pkt;
  pkt.reserve(18 + host.size());
  // Header: ID, Flags (RD=1), QDCOUNT=1, AN=0, NS=0, AR=0
  pkt.push_back(static_cast<uint8_t>((txid >> 8) & 0xFF));
  pkt.push_back(static_cast<uint8_t>(txid & 0xFF));
  pkt.push_back(0x01); pkt.push_back(0x00);
  pkt.push_back(0x00); pkt.push_back(0x01);
  pkt.push_back(0x00); pkt.push_back(0x00);
  pkt.push_back(0x00); pkt.push_back(0x00);
  pkt.push_back(0x00); pkt.push_back(0x00);

  // QNAME labels
  size_t pos = 0;
  while (pos < host.size()) {
    size_t dot = host.find('.', pos);
    if (dot == std::string_view::npos) dot = host.size();
    size_t lab_len = dot - pos;
    if (lab_len == 0 || lab_len > 63) return {};
    pkt.push_back(static_cast<uint8_t>(lab_len));
    for (size_t i = pos; i < dot; ++i) pkt.push_back(static_cast<uint8_t>(host[i]));
    pos = dot + 1;
  }
  pkt.push_back(0x00);
  // QTYPE, QCLASS=IN (1)
  pkt.push_back(static_cast<uint8_t>((qtype >> 8) & 0xFF));
  pkt.push_back(static_cast<uint8_t>(qtype & 0xFF));
  pkt.push_back(0x00);
  pkt.push_back(0x01);
  return pkt;
}

bool AsyncDns::parse_response_packet(const uint8_t* data,
                                     size_t len,
                                     uint16_t expected_txid,
                                     std::vector<std::string>& out_ips,
                                     uint32_t* out_ttl,
                                     bool* truncated_out,
                                     uint8_t* rcode_out) {
  out_ips.clear();
  if (truncated_out) *truncated_out = false;
  if (rcode_out) *rcode_out = 0;
  if (!data || len < 12) return false;
  uint16_t txid = read_be16(data);
  if (txid != expected_txid) return false;
  uint16_t flags = read_be16(data + 2);
  if ((flags & 0x8000) == 0) return false;  // Not a response
  if (truncated_out) *truncated_out = ((flags & 0x0200) != 0);
  if (rcode_out) *rcode_out = static_cast<uint8_t>(flags & 0x000F);

  uint16_t qdcount = read_be16(data + 4);
  uint16_t ancount = read_be16(data + 6);
  size_t off = 12;
  for (uint16_t i = 0; i < qdcount; ++i) {
    if (!skip_dns_name(data, len, off) || off + 4 > len) return false;
    off += 4;
  }
  uint32_t min_ttl = 300;
  bool got_ttl = false;
  for (uint16_t i = 0; i < ancount; ++i) {
    if (!skip_dns_name(data, len, off) || off + 10 > len) return false;
    uint16_t rtype = read_be16(data + off);
    uint16_t rclass = read_be16(data + off + 2);
    uint32_t ttl = read_be32(data + off + 4);
    uint16_t rdlen = read_be16(data + off + 8);
    off += 10;
    if (off + rdlen > len) return false;
    if (rclass == 1 && rtype == 1 && rdlen == 4) {
      char ipbuf[INET_ADDRSTRLEN] = {};
      if (inet_ntop(AF_INET, data + off, ipbuf, sizeof(ipbuf))) {
        out_ips.emplace_back(ipbuf);
        min_ttl = got_ttl ? std::min(min_ttl, ttl) : ttl;
        got_ttl = true;
      }
    } else if (rclass == 1 && rtype == 28 && rdlen == 16) {
      char ipbuf[INET6_ADDRSTRLEN] = {};
      if (inet_ntop(AF_INET6, data + off, ipbuf, sizeof(ipbuf))) {
        out_ips.emplace_back(ipbuf);
        min_ttl = got_ttl ? std::min(min_ttl, ttl) : ttl;
        got_ttl = true;
      }
    }
    off += rdlen;
  }
  if (out_ttl) {
    uint32_t t = got_ttl ? min_ttl : 60;
    *out_ttl = std::clamp<uint32_t>(t, 30, 300);
  }
  return true;
}

DnsResult AsyncDns::build_result_from_ips(const std::string& host,
                                          const std::vector<std::string>& ips) {
  DnsResult res;
  if (ips.empty()) {
    res.error = "DNS resolution failed for host: " + host;
    return res;
  }
  for (const auto& ip : ips) {
    if (SecurityPolicy::is_blocked_ip_literal(ip, allow_localhost_)) {
      bool is_v6 = (ip.find(':') != std::string::npos);
      res.blocked_by_policy = true;
      res.error = std::string(is_v6 ? "resolved IPv6" : "resolved IPv4") +
                  " blocked by SSRF policy: " + ip;
      return res;
    }
    ResolvedAddr ra;
    if (make_resolved_addr(ip, ra)) {
      res.addrs.push_back(std::move(ra));
    }
  }
  if (res.addrs.empty()) {
    res.error = "DNS error: no usable addresses";
    return res;
  }
  res.ok = true;
  return res;
}

void AsyncDns::resolve(const std::string& host, std::function<void(DnsResult)> cb) {
  std::string h_lc = to_lower_dns(host);
  if (h_lc.empty()) {
    DnsResult r;
    r.error = "empty host";
    cb(std::move(r));
    return;
  }

  // 1. Direct IP literal fast-path
  ResolvedAddr lit;
  if (make_resolved_addr(h_lc, lit)) {
    cb(build_result_from_ips(h_lc, {h_lc}));
    return;
  }

  // 2. /etc/hosts fast-path
  if (auto hit = etc_hosts_.find(h_lc); hit != etc_hosts_.end()) {
    cb(build_result_from_ips(h_lc, hit->second));
    return;
  }

  // 3. Shared bounded 1,024-entry TTL cache fast-path
  {
    std::vector<std::string> cached_ips;
    {
      std::lock_guard<std::mutex> lk(async_dns_cache_mu());
      auto& mp = async_dns_cache_map();
      auto it = mp.find(h_lc);
      if (it != mp.end() && std::chrono::steady_clock::now() < it->second.expires) {
        cached_ips = it->second.ips;
      }
    }
    if (!cached_ips.empty()) {
      cb(build_result_from_ips(h_lc, cached_ips));
      return;
    }
  }

  // 4. Singleflight coalescing
  if (auto iit = inflight_.find(h_lc); iit != inflight_.end()) {
    iit->second.waiters.push_back(std::move(cb));
    return;
  }

  auto now = std::chrono::steady_clock::now();
  InflightQuery iq;
  iq.host = h_lc;
  iq.deadline = now + std::chrono::milliseconds(1200);
  iq.overall_deadline = now + std::chrono::milliseconds(3500);
  iq.waiters.push_back(std::move(cb));

  bool sent = false;
  if (!nameservers_.empty()) {
    for (int tries = 0; tries < 4; ++tries) {
      uint16_t tx = next_txid_++;
      if (tx == 0) tx = next_txid_++;
      if (txid_to_host_.find(tx) == txid_to_host_.end()) {
        iq.txid = tx;
        break;
      }
    }
    if (iq.txid != 0 && send_udp_query(h_lc, iq.txid, 0)) {
      txid_to_host_[iq.txid] = h_lc;
      sent = true;
    }
  }

  if (!sent) {
    iq.using_fallback = true;
    inflight_[h_lc] = std::move(iq);
    enqueue_fallback(h_lc);
  } else {
    inflight_[h_lc] = std::move(iq);
  }
}

bool AsyncDns::send_udp_query(const std::string& host, uint16_t txid, size_t ns_idx) {
  if (ns_idx >= nameservers_.size()) return false;
  auto pkt = build_query_packet(txid, host, /*qtype=*/1);
  if (pkt.empty()) return false;
  const auto& ns = nameservers_[ns_idx];
  int fd = (ns.family == AF_INET6) ? udp6_fd_ : udp4_fd_;
  if (fd < 0) return false;
  ssize_t n = ::sendto(fd, pkt.data(), pkt.size(), 0,
                       reinterpret_cast<const struct sockaddr*>(&ns.addr), ns.addrlen);
  return n == static_cast<ssize_t>(pkt.size());
}

void AsyncDns::ensure_fallback_threads() {
  if (!fb_threads_.empty()) return;
  for (int i = 0; i < 2; ++i) {
    fb_threads_.emplace_back([this]() {
      while (true) {
        FallbackRequest req;
        {
          std::unique_lock<std::mutex> lk(fb_mu_);
          fb_cv_.wait(lk, [&]() { return fb_stop_ || !fb_queue_.empty(); });
          if (fb_stop_ && fb_queue_.empty()) return;
          req = std::move(fb_queue_.front());
          fb_queue_.pop_front();
        }
        struct addrinfo hints{};
        hints.ai_family = AF_UNSPEC;
        hints.ai_socktype = SOCK_STREAM;
        struct addrinfo* res = nullptr;
        int rc = getaddrinfo(req.host.c_str(), nullptr, &hints, &res);
        std::vector<std::string> ips;
        if (rc == 0 && res) {
          for (struct addrinfo* p = res; p != nullptr; p = p->ai_next) {
            char ipbuf[INET6_ADDRSTRLEN] = {};
            if (p->ai_family == AF_INET) {
              auto* sin = reinterpret_cast<struct sockaddr_in*>(p->ai_addr);
              if (inet_ntop(AF_INET, &sin->sin_addr, ipbuf, sizeof(ipbuf))) ips.emplace_back(ipbuf);
            } else if (p->ai_family == AF_INET6) {
              auto* sin6 = reinterpret_cast<struct sockaddr_in6*>(p->ai_addr);
              if (inet_ntop(AF_INET6, &sin6->sin6_addr, ipbuf, sizeof(ipbuf))) ips.emplace_back(ipbuf);
            }
          }
          freeaddrinfo(res);
        }
        FallbackDone done;
        done.host = std::move(req.host);
        done.result = build_result_from_ips(done.host, ips);
        done.ttl_s = 60;
        {
          std::lock_guard<std::mutex> lk(fb_mu_);
          fb_done_.push_back(std::move(done));
        }
        if (wakeup_fd_ >= 0) {
          uint64_t one = 1;
          ssize_t ignored = ::write(wakeup_write_fd_, &one, sizeof(one));
          (void)ignored;
        }
      }
    });
  }
}

void AsyncDns::enqueue_fallback(const std::string& host) {
  ensure_fallback_threads();
  {
    std::lock_guard<std::mutex> lk(fb_mu_);
    fb_queue_.push_back({host});
  }
  fb_cv_.notify_one();
}

void AsyncDns::finish_host(const std::string& host,
                           const DnsResult& res,
                           bool cache_it,
                           uint32_t ttl_s) {
  if (cache_it && !res.addrs.empty()) {
    std::lock_guard<std::mutex> lk(async_dns_cache_mu());
    auto& mp = async_dns_cache_map();
    auto now = std::chrono::steady_clock::now();
    if (mp.size() >= 1024) {
      for (auto it = mp.begin(); it != mp.end();) {
        if (it->second.expires <= now) it = mp.erase(it);
        else ++it;
      }
      if (mp.size() >= 1024) {
        size_t drop = mp.size() / 2;
        for (auto it = mp.begin(); it != mp.end() && drop > 0; --drop) it = mp.erase(it);
      }
    }
    std::vector<std::string> ips;
    ips.reserve(res.addrs.size());
    for (const auto& a : res.addrs) ips.push_back(a.ip_literal);
    mp[host] = {std::move(ips), now + std::chrono::seconds(std::clamp<uint32_t>(ttl_s, 30, 300))};
  }

  auto it = inflight_.find(host);
  if (it == inflight_.end()) return;
  if (it->second.txid != 0) txid_to_host_.erase(it->second.txid);
  auto waiters = std::move(it->second.waiters);
  inflight_.erase(it);
  for (auto& cb : waiters) {
    cb(res);
  }
}

void AsyncDns::on_udp_readable(int fd) {
  if (fd < 0) return;
  uint8_t buf[2048];
  while (true) {
    ssize_t n = ::recvfrom(fd, buf, sizeof(buf), 0, nullptr, nullptr);
    if (n < 0) {
      if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) break;
      break;
    }
    if (n < 12) continue;
    uint16_t txid = read_be16(buf);
    auto tit = txid_to_host_.find(txid);
    if (tit == txid_to_host_.end()) continue;
    std::string host = tit->second;
    auto iit = inflight_.find(host);
    if (iit == inflight_.end()) {
      txid_to_host_.erase(tit);
      continue;
    }

    std::vector<std::string> ips;
    uint32_t ttl_s = 60;
    bool truncated = false;
    uint8_t rcode = 0;
    if (!parse_response_packet(buf, static_cast<size_t>(n), txid, ips, &ttl_s, &truncated, &rcode)) {
      continue;
    }
    if (truncated) {
      txid_to_host_.erase(tit);
      iit->second.txid = 0;
      if (!iit->second.using_fallback) {
        iit->second.using_fallback = true;
        enqueue_fallback(host);
      }
      continue;
    }
    if (!ips.empty()) {
      DnsResult res = build_result_from_ips(host, ips);
      // Cache only non-SSRF-blocked IPs (still re-checked on lookup against allow_localhost_)
      finish_host(host, res, /*cache_it=*/true, ttl_s);
      continue;
    }
    // No A record or error: try secondary NS or fallback (handles IPv6-only / search domains)
    txid_to_host_.erase(tit);
    iit->second.txid = 0;
    if (rcode == 0 || rcode == 3) {
      if (!iit->second.using_fallback) {
        iit->second.using_fallback = true;
        enqueue_fallback(host);
      }
    } else if (iit->second.ns_idx + 1 < nameservers_.size()) {
      ++iit->second.ns_idx;
      uint16_t new_tx = next_txid_++;
      if (new_tx == 0) new_tx = next_txid_++;
      if (send_udp_query(host, new_tx, iit->second.ns_idx)) {
        iit->second.txid = new_tx;
        iit->second.deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(1200);
        txid_to_host_[new_tx] = host;
      } else if (!iit->second.using_fallback) {
        iit->second.using_fallback = true;
        enqueue_fallback(host);
      }
    } else if (!iit->second.using_fallback) {
      iit->second.using_fallback = true;
      enqueue_fallback(host);
    }
  }
}

void AsyncDns::on_wakeup_readable() {
  if (wakeup_fd_ >= 0) {
    uint64_t val = 0;
    while (::read(wakeup_fd_, &val, sizeof(val)) > 0) {}
  }
  std::deque<FallbackDone> done_list;
  {
    std::lock_guard<std::mutex> lk(fb_mu_);
    done_list.swap(fb_done_);
  }
  for (auto& d : done_list) {
    finish_host(d.host, d.result, d.result.ok, d.ttl_s);
  }
}

void AsyncDns::on_timer_tick() {
  auto now = std::chrono::steady_clock::now();
  std::vector<std::string> to_fail;
  std::vector<std::string> to_fallback;

  for (auto& [host, iq] : inflight_) {
    if (now >= iq.overall_deadline) {
      to_fail.push_back(host);
      continue;
    }
    if (iq.using_fallback || now < iq.deadline) continue;
    if (iq.txid != 0) {
      txid_to_host_.erase(iq.txid);
      iq.txid = 0;
    }
    if (iq.retries < 1 && !nameservers_.empty()) {
      ++iq.retries;
      if (iq.ns_idx + 1 < nameservers_.size()) ++iq.ns_idx;
      uint16_t tx = next_txid_++;
      if (tx == 0) tx = next_txid_++;
      if (send_udp_query(host, tx, iq.ns_idx)) {
        iq.txid = tx;
        iq.deadline = now + std::chrono::milliseconds(1200);
        txid_to_host_[tx] = host;
      } else {
        iq.using_fallback = true;
        to_fallback.push_back(host);
      }
    } else {
      iq.using_fallback = true;
      to_fallback.push_back(host);
    }
  }

  for (const auto& h : to_fallback) enqueue_fallback(h);
  for (const auto& h : to_fail) {
    DnsResult r;
    r.error = "DNS timeout for host: " + h;
    finish_host(h, r, /*cache_it=*/false, 0);
  }
}

}  // namespace aib
