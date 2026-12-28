#include "core/cancellation.hpp"
#include "net/async_fetcher.hpp"
#include "net/socket_utils.hpp"

#include "core/auth_profile.hpp"

#include "core/url.hpp"
#include "net/async_dns.hpp"
#include "net/decompression.hpp"
#include "net/poller.hpp"
#include "net/proxy.hpp"
#include "net/tls_socket.hpp"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <nghttp2/nghttp2.h>
#include <openssl/err.h>
#include <openssl/ssl.h>
#include <sys/socket.h>
#include <unistd.h>

#include <algorithm>
#include <cctype>
#include <cerrno>
#include <chrono>
#include <csignal>
#include <cstring>
#include <deque>
#include <map>
#include <memory>
#include <unordered_map>

namespace aib {

namespace {

using SteadyClock = std::chrono::steady_clock;
using TimePoint = SteadyClock::time_point;
using HostKey = std::tuple<std::string, std::string, uint16_t>;

std::string to_lower_f(std::string_view s) {
  std::string out(s);
  std::transform(out.begin(), out.end(), out.begin(),
                 [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
  return out;
}

std::string_view trim_f(std::string_view s) {
  while (!s.empty() && std::isspace(static_cast<unsigned char>(s.front()))) s.remove_prefix(1);
  while (!s.empty() && std::isspace(static_cast<unsigned char>(s.back()))) s.remove_suffix(1);
  return s;
}

std::string sanitize_hdr_val(std::string_view s) {
  std::string out;
  out.reserve(s.size());
  for (unsigned char c : s) {
    if (c == '\r' || c == '\n' || c == '\0') continue;
    out.push_back(static_cast<char>(c));
  }
  return out;
}

bool is_interim_1xx_f(std::string_view buf) {
  if (buf.size() < 12) return false;
  if (!buf.starts_with("HTTP/1.1 1") && !buf.starts_with("HTTP/1.0 1")) return false;
  char d1 = buf[10], d2 = buf[11];
  if (d1 < '0' || d1 > '9' || d2 < '0' || d2 > '9') return false;
  return !(d1 == '0' && d2 == '1');
}

bool is_redirect_status(int code) {
  return code == 301 || code == 302 || code == 303 || code == 307 || code == 308;
}

nghttp2_nv make_h2_nv(const std::string& name, const std::string& val) {
  nghttp2_nv nv;
  nv.name = reinterpret_cast<uint8_t*>(const_cast<char*>(name.data()));
  nv.value = reinterpret_cast<uint8_t*>(const_cast<char*>(val.data()));
  nv.namelen = name.size();
  nv.valuelen = val.size();
  nv.flags = NGHTTP2_NV_FLAG_NONE;
  return nv;
}

class StreamChunkDecoder {
 public:
  explicit StreamChunkDecoder(size_t max_bytes) : max_bytes_(max_bytes) {}

  bool feed(std::string_view data, std::string* err) {
    buf_.append(data.data(), data.size());
    raw_total_ += data.size();
    if (raw_total_ > max_bytes_ * 2 + 131072) {
      if (err) *err = "chunked response exceeds size limit";
      return false;
    }
    while (true) {
      if (state_ == State::SizeLine) {
        size_t crlf = buf_.find("\r\n");
        if (crlf == std::string::npos) {
          if (buf_.size() > 8192) {
            if (err) *err = "malformed chunked size line";
            return false;
          }
          return true;
        }
        std::string_view line(buf_.data(), crlf);
        if (size_t semi = line.find(';'); semi != std::string_view::npos) line = line.substr(0, semi);
        line = trim_f(line);
        size_t chunk_size = 0;
        if (line.empty()) {
          if (err) *err = "empty chunk size";
          return false;
        }
        for (char c : line) {
          size_t v = 0;
          if (c >= '0' && c <= '9') v = static_cast<size_t>(c - '0');
          else if (c >= 'a' && c <= 'f') v = static_cast<size_t>(c - 'a' + 10);
          else if (c >= 'A' && c <= 'F') v = static_cast<size_t>(c - 'A' + 10);
          else {
            if (err) *err = "invalid hex chunk size";
            return false;
          }
          if (chunk_size > (max_bytes_ >> 4) + 1024) {
            if (err) *err = "chunk exceeds limit";
            return false;
          }
          chunk_size = (chunk_size << 4) | v;
        }
        buf_.erase(0, crlf + 2);
        if (chunk_size == 0) {
          state_ = State::Trailers;
        } else {
          if (decoded_.size() + chunk_size > max_bytes_) {
            if (err) *err = "response body exceeds size limit";
            return false;
          }
          remaining_ = chunk_size;
          state_ = State::Data;
        }
      } else if (state_ == State::Data) {
        if (buf_.empty()) return true;
        size_t take = std::min(remaining_, buf_.size());
        decoded_.append(buf_.data(), take);
        buf_.erase(0, take);
        remaining_ -= take;
        if (remaining_ == 0) state_ = State::DataCrlf;
      } else if (state_ == State::DataCrlf) {
        if (buf_.size() < 2) return true;
        if (buf_[0] != '\r' || buf_[1] != '\n') {
          if (err) *err = "missing chunk data CRLF";
          return false;
        }
        buf_.erase(0, 2);
        state_ = State::SizeLine;
      } else if (state_ == State::Trailers) {
        while (true) {
          size_t crlf = buf_.find("\r\n");
          if (crlf == std::string::npos) {
            if (buf_.size() > 65536) {
              if (err) *err = "chunked trailers too large";
              return false;
            }
            return true;
          }
          if (crlf == 0) {
            buf_.erase(0, 2);
            state_ = State::Done;
            return true;
          }
          buf_.erase(0, crlf + 2);
        }
      } else {
        return true;
      }
    }
  }

  bool done() const { return state_ == State::Done; }
  std::string take_decoded() { return std::move(decoded_); }

 private:
  enum class State { SizeLine, Data, DataCrlf, Trailers, Done };
  size_t max_bytes_ = 0;
  size_t remaining_ = 0;
  size_t raw_total_ = 0;
  State state_ = State::SizeLine;
  std::string buf_;
  std::string decoded_;
};

struct ActiveReq {
  size_t id = 0;
  std::string orig_url;
  ParsedUrl parsed;
  HostKey hkey;
  std::vector<std::pair<std::string, std::string>> headers;
  HeaderList own_headers;  // from the caller; session headers are added per hop
  std::string cookie_header;
  std::string referer;
  std::vector<std::string> redirect_chain;
  int hops = 0;
  bool retried_stale = false;
  bool retried_backoff = false;
  TimePoint start_time{};
  TimePoint deadline{};
};

struct H1ParseState {
  bool headers_done = false;
  int status_code = 0;
  std::vector<std::pair<std::string, std::string>> headers;
  bool is_chunked = false;
  bool has_content_length = false;
  size_t content_length = 0;
  bool conn_close = false;
  std::string raw_buf;
  std::string body;
  std::unique_ptr<StreamChunkDecoder> chunker;
  bool received_any_byte = false;

  void reset() {
    headers_done = false;
    status_code = 0;
    headers.clear();
    is_chunked = false;
    has_content_length = false;
    content_length = 0;
    conn_close = false;
    raw_buf.clear();
    body.clear();
    chunker.reset();
    received_any_byte = false;
  }
};

struct H2StreamStateA {
  std::unique_ptr<ActiveReq> req;
  int status_code = 0;
  bool in_interim_1xx = false;
  std::vector<std::pair<std::string, std::string>> headers;
  std::string body;
  bool overflow = false;
  bool received_any_frame = false;
};

struct AsyncConn {
  enum class State {
    Connecting,
    ProxyHttpConnect,
    ProxySocks5Greet,
    ProxySocks5Auth,
    ProxySocks5Connect,
    TlsHandshake,
    H1Active,
    H1Idle,
    H2Active,
    Closed,
  };

  int fd = -1;
  SSL* ssl = nullptr;
  bool use_tls = false;
  bool attempted_resumption = false;
  bool reused = false;
  ProxySpec proxy;
  std::string proxy_in_buf;
  size_t socks5_drain = 0;
  HostKey hkey;
  std::string host;
  uint16_t port = 0;
  State state = State::Closed;
  TimePoint last_used = SteadyClock::now();
  TimePoint connect_deadline{};
  std::string out_buf;
  size_t out_off = 0;

  // HTTP/1.1 active state
  std::unique_ptr<ActiveReq> h1_req;
  H1ParseState h1;

  // HTTP/2 active state
  nghttp2_session* h2 = nullptr;
  bool h2_goaway = false;
  bool h2_broken = false;
  uint32_t h2_max_streams = 32;
  std::unordered_map<int32_t, H2StreamStateA> h2_streams;

  ~AsyncConn() {
    if (h2) {
      nghttp2_session_del(h2);
      h2 = nullptr;
    }
    if (ssl) {
      SSL_free(ssl);
      ssl = nullptr;
    }
    if (fd >= 0) {
      ::close(fd);
      fd = -1;
    }
  }
};

struct Reactor;

struct H2CallbackCtx {
  Reactor* reactor = nullptr;
  int fd = -1;
  std::vector<std::pair<int32_t, uint32_t>> closed_streams;
  bool goaway = false;
};

struct HostState {
  std::deque<std::unique_ptr<ActiveReq>> queue;
  size_t active_reqs = 0;
  size_t connecting_conns = 0;
  size_t limit = 8;
  bool saw_h1_only = false;
  TimePoint cooldown_until{};
  bool dns_pending = false;
  std::vector<ResolvedAddr> last_addrs;
  TimePoint addrs_expires{};
};

struct Reactor {
  const AsyncFetchConfig& cfg;
  const SecurityPolicy& policy;
  std::function<void(size_t, HttpResponse&&)> on_complete;
  AsyncDns dns;
  std::unique_ptr<AsyncDns> proxy_dns;
  AsyncFetchStats stats;

  Poller poller;
  size_t total_expected = 0;
  size_t completed = 0;
  size_t total_active_reqs = 0;

  std::unordered_map<int, std::unique_ptr<AsyncConn>> conns;
  std::unordered_map<int, std::unique_ptr<H2CallbackCtx>> h2_ctxs;
  std::map<HostKey, HostState> hosts;
  std::map<HostKey, std::vector<int>> h1_idle;
  std::map<HostKey, std::vector<int>> h2_conns;
  std::deque<HostKey> runnable_hosts;
  std::map<HostKey, bool> in_runnable;

  Reactor(const AsyncFetchConfig& c,
          const SecurityPolicy& p,
          std::function<void(size_t, HttpResponse&&)> cb)
      : cfg(c), policy(p), on_complete(std::move(cb)), dns(p.allow_localhost()) {}

  ~Reactor() {
    conns.clear();
    h2_ctxs.clear();
    poller.close();
  }

  void mark_runnable(const HostKey& hk) {
    if (in_runnable[hk]) return;
    auto hit = hosts.find(hk);
    if (hit == hosts.end() || hit->second.queue.empty()) return;
    in_runnable[hk] = true;
    runnable_hosts.push_back(hk);
  }

  void poll_add(int fd, uint32_t events) { poller.add(fd, events); }
  void poll_mod(int fd, uint32_t events) { poller.mod(fd, events); }
  void poll_del(int fd) { poller.del(fd); }

  void update_conn_interest(AsyncConn& conn) {
    if (conn.fd < 0 || conn.state == AsyncConn::State::Closed) return;
    uint32_t ev = Poller::kRead;
    if (conn.state == AsyncConn::State::Connecting) {
      ev = Poller::kWrite;
    } else if (conn.out_off < conn.out_buf.size()) {
      ev |= Poller::kWrite;
    }
    poll_mod(conn.fd, ev);
  }

  void finish_req(std::unique_ptr<ActiveReq> req, HttpResponse resp) {
    if (!req) return;
    auto now = SteadyClock::now();
    resp.elapsed_ms = std::chrono::duration<double, std::milli>(now - req->start_time).count();
    if (resp.final_url.empty()) resp.final_url = req->parsed.href;
    resp.redirect_chain = req->redirect_chain;
    size_t id = req->id;
    ++completed;
    on_complete(id, std::move(resp));
  }

  void fail_req(std::unique_ptr<ActiveReq> req, const std::string& err, bool blocked = false) {
    HttpResponse r;
    r.ok = false;
    r.blocked_by_policy = blocked;
    r.error = err;
    finish_req(std::move(req), std::move(r));
  }

  void enqueue_req(std::unique_ptr<ActiveReq> req) {
    auto pol = policy.check_url(req->parsed, /*resolve_dns=*/false);
    if (!pol.allowed) {
      fail_req(std::move(req), pol.reason, /*blocked=*/true);
      return;
    }
    req->headers = req->own_headers;
    if (const FirewallContext* fw = cfg.firewall.get()) {
      if (!fw->allowed_domains.empty() &&
          !SecurityPolicy::matches_domain_list_static(req->parsed.host, fw->allowed_domains)) {
        std::string reason =
            "domain blocked by session allowed_domains policy: " + req->parsed.href;
        fail_req(std::move(req), reason, /*blocked=*/true);
        return;
      }
      const bool in_scope = fw->header_scope && fw->header_scope->allows(req->parsed);
      for (const auto& [k, v] : fw->session_headers) {
        const std::string kl = to_lower_f(k);
        const bool own = std::any_of(req->own_headers.begin(), req->own_headers.end(),
                                     [&](const auto& kv) { return to_lower_f(kv.first) == kl; });
        if (!own && (in_scope || is_safelisted_header(k))) req->headers.emplace_back(k, v);
      }
      if (fw->dlp.enabled) {
        auto dlp = SecurityPolicy::check_egress_dlp(req->parsed, "", req->headers, {}, &fw->dlp);
        if (!dlp.allowed) {
          fail_req(std::move(req), "exfiltration_blocked: " + dlp.reason, /*blocked=*/true);
          return;
        }
      }
    }
    HostKey hk = req->hkey;
    auto& hs = hosts[hk];
    if (hs.limit == 0) hs.limit = std::max<size_t>(1, cfg.max_per_host);
    hs.queue.push_back(std::move(req));
    mark_runnable(hk);
  }

  void remove_from_vec(std::map<HostKey, std::vector<int>>& mp, const HostKey& hk, int fd) {
    auto it = mp.find(hk);
    if (it == mp.end()) return;
    auto& v = it->second;
    v.erase(std::remove(v.begin(), v.end(), fd), v.end());
    if (v.empty()) mp.erase(it);
  }

  size_t count_idle_conns() const {
    size_t cnt = 0;
    for (const auto& [k, v] : h1_idle) cnt += v.size();
    return cnt;
  }

  void evict_idle_if_needed() {
    size_t max_idle = 48;
    size_t max_total = cfg.max_concurrent + 48;
    while (count_idle_conns() > max_idle || conns.size() > max_total) {
      int victim_fd = -1;
      TimePoint oldest = TimePoint::max();
      for (const auto& [hk, vec] : h1_idle) {
        for (int fd : vec) {
          auto cit = conns.find(fd);
          if (cit != conns.end() && cit->second->last_used < oldest) {
            oldest = cit->second->last_used;
            victim_fd = fd;
          }
        }
      }
      if (victim_fd < 0) {
        for (const auto& [hk, vec] : h2_conns) {
          for (int fd : vec) {
            auto cit = conns.find(fd);
            if (cit != conns.end() && cit->second->h2_streams.empty() &&
                cit->second->last_used < oldest) {
              oldest = cit->second->last_used;
              victim_fd = fd;
            }
          }
        }
      }
      if (victim_fd < 0) break;
      close_conn(victim_fd, "evicted idle");
    }
  }

  void handle_completed_http(std::unique_ptr<ActiveReq> req, HttpResponse resp) {
    HostKey orig_hk = req->hkey;
    auto& hs = hosts[orig_hk];
    if (hs.active_reqs > 0) --hs.active_reqs;
    if (total_active_reqs > 0) --total_active_reqs;

    if (resp.status_code == 429 || resp.status_code == 503) {
      int ra_sec = parse_retry_after_seconds(resp.get_header("retry-after"));
      int delay_ms = (ra_sec > 0) ? std::clamp(ra_sec * 1000, 200, 10000) : 600;
      hs.limit = 1;
      hs.cooldown_until = SteadyClock::now() + std::chrono::milliseconds(delay_ms);
      if (!req->retried_backoff && SteadyClock::now() + std::chrono::milliseconds(delay_ms + 50) < req->deadline) {
        req->retried_backoff = true;
        ++stats.retries_429_503;
        hs.queue.push_back(std::move(req));
        mark_runnable(orig_hk);
        return;
      }
    }

    std::string location = resp.get_header("location");
    if (is_redirect_status(resp.status_code) && !location.empty()) {
      if (req->hops >= cfg.max_redirects) {
        resp.ok = false;
        resp.error = "too many redirects";
        finish_req(std::move(req), std::move(resp));
        mark_runnable(orig_hk);
        return;
      }
      auto next_url = resolve_url(req->parsed.href, location);
      if (!next_url) {
        resp.ok = false;
        resp.error = "invalid redirect location: " + location;
        finish_req(std::move(req), std::move(resp));
        return;
      }
      auto pol = policy.check_url(*next_url, /*resolve_dns=*/false);
      if (!pol.allowed) {
        resp.ok = false;
        resp.blocked_by_policy = true;
        resp.error = pol.reason;
        finish_req(std::move(req), std::move(resp));
        return;
      }
      if (next_url->origin != req->parsed.origin) {
        std::erase_if(req->own_headers,
                      [](const auto& kv) { return !is_safelisted_header(kv.first); });
        req->cookie_header.clear();
      }
      req->redirect_chain.push_back(req->parsed.href);
      req->referer = req->parsed.href;
      req->parsed = *next_url;
      req->hkey = {next_url->scheme, to_lower_f(next_url->host), next_url->port};
      ++req->hops;
      req->retried_stale = false;
      ++stats.redirects_followed;
      enqueue_req(std::move(req));
      return;
    }

    std::string enc = resp.get_header("content-encoding");
    if (!enc.empty() && !resp.body.empty()) {
      auto dec = decompress_body(enc, resp.body, cfg.max_response_bytes);
      if (!dec.ok) {
        resp.ok = false;
        resp.error = dec.error;
        finish_req(std::move(req), std::move(resp));
        return;
      }
      resp.body = std::move(dec.data);
    }

    mark_runnable(orig_hk);
    finish_req(std::move(req), std::move(resp));
  }

  void requeue_or_fail_req(std::unique_ptr<ActiveReq> req, bool allow_stale_retry, const std::string& err) {
    HostKey hk = req->hkey;
    auto& hs = hosts[hk];
    if (hs.active_reqs > 0) --hs.active_reqs;
    if (total_active_reqs > 0) --total_active_reqs;
    if (allow_stale_retry && !req->retried_stale && SteadyClock::now() < req->deadline) {
      req->retried_stale = true;
      hs.queue.push_front(std::move(req));
      mark_runnable(hk);
      return;
    }
    fail_req(std::move(req), err, /*blocked=*/false);
    mark_runnable(hk);
  }

  void close_conn(int fd, const std::string& reason) {
    auto it = conns.find(fd);
    if (it == conns.end()) return;
    std::unique_ptr<AsyncConn> conn = std::move(it->second);
    conns.erase(it);
    h2_ctxs.erase(fd);

    HostKey hk = conn->hkey;
    auto hit = hosts.find(hk);
    if (conn->state == AsyncConn::State::Connecting ||
        conn->state == AsyncConn::State::ProxyHttpConnect ||
        conn->state == AsyncConn::State::ProxySocks5Greet ||
        conn->state == AsyncConn::State::ProxySocks5Auth ||
        conn->state == AsyncConn::State::ProxySocks5Connect ||
        conn->state == AsyncConn::State::TlsHandshake) {
      if (hit != hosts.end() && hit->second.connecting_conns > 0) {
        --hit->second.connecting_conns;
      }
    }
    remove_from_vec(h1_idle, hk, fd);
    remove_from_vec(h2_conns, hk, fd);
    poll_del(fd);
    conn->state = AsyncConn::State::Closed;

    if (conn->h1_req) {
      bool retry = conn->reused && !conn->h1.received_any_byte;
      requeue_or_fail_req(std::move(conn->h1_req), retry, reason);
    }
    for (auto& [sid, st] : conn->h2_streams) {
      if (st.req) {
        bool retry = conn->reused && !st.received_any_frame;
        requeue_or_fail_req(std::move(st.req), retry, reason);
      }
    }
    conn->h2_streams.clear();
    if (hit != hosts.end() && !hit->second.queue.empty()) {
      mark_runnable(hk);
    }
  }

  std::string build_h1_request(const AsyncConn& conn, const ActiveReq& req) const {
    const auto& url = req.parsed;
    std::string target = url.path.empty() ? "/" : url.path;
    if (!url.query.empty()) target += "?" + url.query;
    bool abs_proxy = conn.proxy.active() && conn.proxy.is_http() && !conn.use_tls;
    std::string req_target = abs_proxy ? (url.origin + target) : target;
    std::string host_hdr = url.host;
    if ((url.scheme == "http" && url.port != 80) || (url.scheme == "https" && url.port != 443)) {
      host_hdr += ":" + std::to_string(url.port);
    }
    std::string out;
    out.reserve(256 + req_target.size());
    out += "GET " + req_target + " HTTP/1.1\r\n";
    out += "Host: " + host_hdr + "\r\n";
    out += "User-Agent: " + sanitize_hdr_val(cfg.user_agent) + "\r\n";
    out += "Accept: text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8\r\n";
    out += "Accept-Encoding: zstd, br, gzip, deflate\r\n";
    out += "Connection: keep-alive\r\n";
    if (abs_proxy) out += proxy_basic_auth_header(conn.proxy);
    if (!req.referer.empty()) out += "Referer: " + sanitize_hdr_val(req.referer) + "\r\n";
    if (!req.cookie_header.empty()) out += "Cookie: " + sanitize_hdr_val(req.cookie_header) + "\r\n";
    for (const auto& [k, v] : req.headers) {
      out += sanitize_hdr_val(k) + ": " + sanitize_hdr_val(v) + "\r\n";
    }
    out += "\r\n";
    return out;
  }

  void start_h1_req_on_conn(AsyncConn& conn, std::unique_ptr<ActiveReq> req, bool reused) {
    conn.state = AsyncConn::State::H1Active;
    conn.reused = reused;
    conn.h1.reset();
    conn.h1_req = std::move(req);
    conn.out_buf = build_h1_request(conn, *conn.h1_req);
    conn.out_off = 0;
    conn.last_used = SteadyClock::now();
    ++stats.h1_requests;
    if (reused) ++stats.reused_connections;
    flush_write(conn);
    if (conns.count(conn.fd)) update_conn_interest(conn);
  }

  bool submit_h2_stream(AsyncConn& conn, std::unique_ptr<ActiveReq>& req, bool reused) {
    if (!conn.h2 || conn.h2_goaway || conn.h2_broken) return false;
    const auto& url = req->parsed;
    std::string target = url.path.empty() ? "/" : url.path;
    if (!url.query.empty()) target += "?" + url.query;
    std::string authority = url.host;
    if ((url.scheme == "http" && url.port != 80) || (url.scheme == "https" && url.port != 443)) {
      authority += ":" + std::to_string(url.port);
    }

    std::vector<std::pair<std::string, std::string>> kv;
    kv.reserve(8 + req->headers.size());
    kv.emplace_back(":method", "GET");
    kv.emplace_back(":scheme", url.scheme);
    kv.emplace_back(":authority", authority);
    kv.emplace_back(":path", target);
    kv.emplace_back("user-agent", sanitize_hdr_val(cfg.user_agent));
    kv.emplace_back("accept", "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8");
    kv.emplace_back("accept-encoding", "zstd, br, gzip, deflate");
    if (!req->referer.empty()) kv.emplace_back("referer", sanitize_hdr_val(req->referer));
    if (!req->cookie_header.empty()) kv.emplace_back("cookie", sanitize_hdr_val(req->cookie_header));
    for (const auto& [k, v] : req->headers) {
      std::string kl = to_lower_f(k);
      if (kl == "connection" || kl == "host" || kl == "keep-alive" || kl == "transfer-encoding") {
        continue;
      }
      kv.emplace_back(kl, sanitize_hdr_val(v));
    }

    std::vector<nghttp2_nv> nva;
    nva.reserve(kv.size());
    for (const auto& [k, v] : kv) nva.push_back(make_h2_nv(k, v));

    int32_t sid = nghttp2_submit_request(conn.h2, nullptr, nva.data(), nva.size(), nullptr, nullptr);
    if (sid <= 0) return false;

    H2StreamStateA st;
    st.req = std::move(req);
    conn.h2_streams[sid] = std::move(st);
    conn.last_used = SteadyClock::now();
    ++stats.h2_requests;
    if (reused) ++stats.reused_connections;
    drain_h2_send(conn);
    flush_write(conn);
    if (conns.count(conn.fd)) update_conn_interest(conn);
    return true;
  }

  void drain_h2_send(AsyncConn& conn) {
    if (!conn.h2) return;
    while (true) {
      const uint8_t* data = nullptr;
      ssize_t len = nghttp2_session_mem_send(conn.h2, &data);
      if (len < 0) {
        conn.h2_broken = true;
        return;
      }
      if (len == 0) break;
      if (conn.out_off == conn.out_buf.size()) {
        conn.out_buf.clear();
        conn.out_off = 0;
      }
      conn.out_buf.append(reinterpret_cast<const char*>(data), static_cast<size_t>(len));
    }
  }

  bool init_h2_session(AsyncConn& conn) {
    nghttp2_session_callbacks* cbs = nullptr;
    if (nghttp2_session_callbacks_new(&cbs) != 0) return false;

    nghttp2_session_callbacks_set_on_header_callback(
        cbs, [](nghttp2_session*, const nghttp2_frame* frame, const uint8_t* name, size_t namelen,
                const uint8_t* value, size_t valuelen, uint8_t, void* ud) -> int {
          auto* ctx = static_cast<H2CallbackCtx*>(ud);
          auto cit = ctx->reactor->conns.find(ctx->fd);
          if (cit == ctx->reactor->conns.end()) return 0;
          auto sit = cit->second->h2_streams.find(frame->hd.stream_id);
          if (sit == cit->second->h2_streams.end()) return 0;
          auto& st = sit->second;
          st.received_any_frame = true;
          std::string n(reinterpret_cast<const char*>(name), namelen);
          std::string v(reinterpret_cast<const char*>(value), valuelen);
          if (n == ":status") {
            int code = std::atoi(v.c_str());
            if (code >= 100 && code < 200 && code != 101) {
              st.in_interim_1xx = true;
            } else {
              st.in_interim_1xx = false;
              st.status_code = code;
              st.headers.clear();
            }
          } else if (!st.in_interim_1xx && !n.empty() && n[0] != ':') {
            st.headers.emplace_back(to_lower_f(n), std::move(v));
          }
          return 0;
        });

    nghttp2_session_callbacks_set_on_data_chunk_recv_callback(
        cbs, [](nghttp2_session*, uint8_t, int32_t stream_id, const uint8_t* data, size_t len,
                void* ud) -> int {
          auto* ctx = static_cast<H2CallbackCtx*>(ud);
          auto cit = ctx->reactor->conns.find(ctx->fd);
          if (cit == ctx->reactor->conns.end()) return 0;
          auto sit = cit->second->h2_streams.find(stream_id);
          if (sit == cit->second->h2_streams.end()) return 0;
          auto& st = sit->second;
          st.received_any_frame = true;
          if (st.body.size() + len > ctx->reactor->cfg.max_response_bytes) {
            st.overflow = true;
            return NGHTTP2_ERR_TEMPORAL_CALLBACK_FAILURE;
          }
          st.body.append(reinterpret_cast<const char*>(data), len);
          return 0;
        });

    nghttp2_session_callbacks_set_on_stream_close_callback(
        cbs, [](nghttp2_session*, int32_t stream_id, uint32_t error_code, void* ud) -> int {
          auto* ctx = static_cast<H2CallbackCtx*>(ud);
          ctx->closed_streams.emplace_back(stream_id, error_code);
          return 0;
        });

    nghttp2_session_callbacks_set_on_frame_recv_callback(
        cbs, [](nghttp2_session*, const nghttp2_frame* frame, void* ud) -> int {
          auto* ctx = static_cast<H2CallbackCtx*>(ud);
          if (frame && frame->hd.type == NGHTTP2_GOAWAY) {
            ctx->goaway = true;
          } else if (frame && frame->hd.type == NGHTTP2_SETTINGS &&
                     (frame->hd.flags & NGHTTP2_FLAG_ACK) == 0) {
            auto cit = ctx->reactor->conns.find(ctx->fd);
            if (cit != ctx->reactor->conns.end()) {
              for (size_t i = 0; i < frame->settings.niv; ++i) {
                if (frame->settings.iv[i].settings_id == NGHTTP2_SETTINGS_MAX_CONCURRENT_STREAMS) {
                  uint32_t v = frame->settings.iv[i].value;
                  cit->second->h2_max_streams = std::clamp<uint32_t>(v, 1, 64);
                }
              }
            }
          }
          return 0;
        });

    auto ctx = std::make_unique<H2CallbackCtx>();
    ctx->reactor = this;
    ctx->fd = conn.fd;
    nghttp2_option* opt = nullptr;
    nghttp2_option_new(&opt);
    if (opt) {
      nghttp2_option_set_no_recv_client_magic(opt, 1);
      nghttp2_option_set_max_deflate_dynamic_table_size(opt, 4096);
    }
    int rc = nghttp2_session_client_new2(&conn.h2, cbs, ctx.get(), opt);
    if (opt) nghttp2_option_del(opt);
    nghttp2_session_callbacks_del(cbs);
    if (rc != 0) return false;

    h2_ctxs[conn.fd] = std::move(ctx);
    nghttp2_settings_entry settings[] = {
        {NGHTTP2_SETTINGS_ENABLE_PUSH, 0},
        {NGHTTP2_SETTINGS_MAX_CONCURRENT_STREAMS, 32},
        {NGHTTP2_SETTINGS_INITIAL_WINDOW_SIZE, 512 * 1024},
    };
    nghttp2_submit_settings(conn.h2, NGHTTP2_FLAG_NONE, settings, 3);
    nghttp2_session_set_local_window_size(conn.h2, NGHTTP2_FLAG_NONE, 0, 512 * 1024);
    conn.state = AsyncConn::State::H2Active;
    h2_conns[conn.hkey].push_back(conn.fd);
    drain_h2_send(conn);
    return !conn.h2_broken;
  }

  void process_h2_closed_streams(int fd) {
    auto ctx_it = h2_ctxs.find(fd);
    if (ctx_it == h2_ctxs.end()) return;
    if (ctx_it->second->goaway) {
      auto cit = conns.find(fd);
      if (cit != conns.end()) cit->second->h2_goaway = true;
    }
    auto closed = std::move(ctx_it->second->closed_streams);
    ctx_it->second->closed_streams.clear();
    for (const auto& [sid, err_code] : closed) {
      auto cit = conns.find(fd);
      if (cit == conns.end()) return;
      auto sit = cit->second->h2_streams.find(sid);
      if (sit == cit->second->h2_streams.end()) continue;
      H2StreamStateA st = std::move(sit->second);
      cit->second->h2_streams.erase(sit);
      if (st.overflow) {
        auto& hs = hosts[st.req->hkey];
        if (hs.active_reqs > 0) --hs.active_reqs;
        if (total_active_reqs > 0) --total_active_reqs;
        fail_req(std::move(st.req), "response body exceeds size limit");
      } else if (err_code != NGHTTP2_NO_ERROR) {
        bool retry = (err_code == NGHTTP2_REFUSED_STREAM || !st.received_any_frame);
        requeue_or_fail_req(std::move(st.req), retry,
                            "HTTP/2 stream error " + std::to_string(err_code));
      } else {
        HttpResponse resp;
        resp.ok = true;
        resp.protocol = "h2";
        resp.status_code = st.status_code;
        resp.headers = std::move(st.headers);
        resp.raw_bytes = st.body.size();
        resp.body = std::move(st.body);
        handle_completed_http(std::move(st.req), std::move(resp));
      }
    }
  }

  void flush_write(AsyncConn& conn) {
    while (conn.out_off < conn.out_buf.size()) {
      const char* p = conn.out_buf.data() + conn.out_off;
      size_t rem = std::min<size_t>(conn.out_buf.size() - conn.out_off, 65536);
      ssize_t n = 0;
      if (conn.ssl) {
        n = SSL_write(conn.ssl, p, static_cast<int>(rem));
        if (n <= 0) {
          int err = SSL_get_error(conn.ssl, static_cast<int>(n));
          if (err == SSL_ERROR_WANT_READ || err == SSL_ERROR_WANT_WRITE) return;
          close_conn(conn.fd, "TLS write failed");
          return;
        }
      } else {
        n = ::send(conn.fd, p, rem, MSG_NOSIGNAL);
        if (n < 0) {
          if (errno == EINTR) continue;
          if (errno == EAGAIN || errno == EWOULDBLOCK) return;
          close_conn(conn.fd, "TCP write failed");
          return;
        }
        if (n == 0) {
          close_conn(conn.fd, "peer closed on write");
          return;
        }
      }
      conn.out_off += static_cast<size_t>(n);
      conn.last_used = SteadyClock::now();
    }
    if (conn.out_off >= conn.out_buf.size()) {
      conn.out_buf.clear();
      conn.out_off = 0;
    }
  }

  bool parse_h1_headers(AsyncConn& conn, size_t hdr_end, std::string* err) {
    std::string_view hdr_block(conn.h1.raw_buf.data(), hdr_end);
    size_t line_end = hdr_block.find("\r\n");
    std::string_view status_line = (line_end == std::string_view::npos)
                                       ? hdr_block
                                       : hdr_block.substr(0, line_end);
    size_t sp = status_line.find(' ');
    if (sp == std::string_view::npos) {
      if (err) *err = "malformed HTTP status line";
      return false;
    }
    conn.h1.status_code = std::atoi(std::string(trim_f(status_line.substr(sp + 1))).c_str());
    conn.h1.headers.clear();
    conn.h1.is_chunked = false;
    conn.h1.has_content_length = false;
    conn.h1.content_length = 0;
    conn.h1.conn_close = status_line.starts_with("HTTP/1.0");

    size_t pos = (line_end == std::string_view::npos) ? hdr_block.size() : (line_end + 2);
    while (pos < hdr_block.size()) {
      size_t le = hdr_block.find("\r\n", pos);
      std::string_view ln = (le == std::string_view::npos)
                                ? hdr_block.substr(pos)
                                : hdr_block.substr(pos, le - pos);
      pos = (le == std::string_view::npos) ? hdr_block.size() : (le + 2);
      size_t col = ln.find(':');
      if (col == std::string_view::npos) continue;
      std::string name = to_lower_f(trim_f(ln.substr(0, col)));
      std::string val(trim_f(ln.substr(col + 1)));
      if (name == "transfer-encoding" && to_lower_f(val).find("chunked") != std::string::npos) {
        conn.h1.is_chunked = true;
      } else if (name == "content-length") {
        conn.h1.has_content_length = true;
        conn.h1.content_length = static_cast<size_t>(std::strtoull(val.c_str(), nullptr, 10));
      } else if (name == "connection" && to_lower_f(val).find("close") != std::string::npos) {
        conn.h1.conn_close = true;
      }
      conn.h1.headers.emplace_back(std::move(name), std::move(val));
    }
    if (conn.h1.has_content_length && conn.h1.content_length > cfg.max_response_bytes) {
      if (err) *err = "response exceeds max_response_bytes";
      return false;
    }
    conn.h1.headers_done = true;
    if (conn.h1.is_chunked) {
      conn.h1.chunker = std::make_unique<StreamChunkDecoder>(cfg.max_response_bytes);
    }
    return true;
  }

  void finish_h1_response(int fd, bool can_keep_alive) {
    auto cit = conns.find(fd);
    if (cit == conns.end() || !cit->second->h1_req) return;
    AsyncConn& conn = *cit->second;

    HttpResponse resp;
    resp.ok = true;
    resp.protocol = "http/1.1";
    resp.status_code = conn.h1.status_code;
    resp.headers = std::move(conn.h1.headers);
    if (conn.h1.is_chunked && conn.h1.chunker) {
      resp.body = conn.h1.chunker->take_decoded();
    } else {
      resp.body = std::move(conn.h1.body);
    }
    resp.raw_bytes = resp.body.size();

    std::unique_ptr<ActiveReq> req = std::move(conn.h1_req);
    HostKey hk = conn.hkey;
    if (can_keep_alive && !conn.h1.conn_close) {
      conn.h1.reset();
      conn.state = AsyncConn::State::H1Idle;
      conn.last_used = SteadyClock::now();
      h1_idle[hk].push_back(fd);
      update_conn_interest(conn);
    } else {
      close_conn(fd, "connection close");
    }
    handle_completed_http(std::move(req), std::move(resp));
    evict_idle_if_needed();
  }

  void handle_h1_bytes(int fd, const char* data, size_t len, bool eof) {
    auto cit = conns.find(fd);
    if (cit == conns.end()) return;
    AsyncConn& conn = *cit->second;
    if (conn.state == AsyncConn::State::H1Idle) {
      if (eof || len > 0) close_conn(fd, "idle socket closed");
      return;
    }
    if (len > 0) {
      conn.h1.received_any_byte = true;
      conn.last_used = SteadyClock::now();
    }
    if (!conn.h1.headers_done) {
      conn.h1.raw_buf.append(data, len);
      while (!conn.h1.headers_done) {
        size_t hdr_end = conn.h1.raw_buf.find("\r\n\r\n");
        if (hdr_end == std::string::npos) {
          if (conn.h1.raw_buf.size() > 65536) {
            close_conn(fd, "HTTP headers too large");
            return;
          }
          if (eof) {
            close_conn(fd, "unexpected EOF reading headers");
          }
          return;
        }
        if (is_interim_1xx_f(conn.h1.raw_buf)) {
          conn.h1.raw_buf.erase(0, hdr_end + 4);
          continue;
        }
        std::string err;
        if (!parse_h1_headers(conn, hdr_end, &err)) {
          close_conn(fd, err);
          return;
        }
        std::string leftover = conn.h1.raw_buf.substr(hdr_end + 4);
        conn.h1.raw_buf.clear();
        if (conn.h1.status_code == 204 || conn.h1.status_code == 304) {
          finish_h1_response(fd, /*can_keep_alive=*/true);
          return;
        }
        if (!leftover.empty()) {
          if (conn.h1.is_chunked) {
            std::string cerr;
            if (!conn.h1.chunker->feed(leftover, &cerr)) {
              close_conn(fd, cerr);
              return;
            }
            if (conn.h1.chunker->done()) {
              finish_h1_response(fd, true);
              return;
            }
          } else {
            if (leftover.size() > cfg.max_response_bytes) {
              close_conn(fd, "response exceeds size limit");
              return;
            }
            conn.h1.body.append(leftover);
            if (conn.h1.has_content_length && conn.h1.body.size() >= conn.h1.content_length) {
              conn.h1.body.resize(conn.h1.content_length);
              finish_h1_response(fd, true);
              return;
            }
          }
        } else if (conn.h1.has_content_length && conn.h1.content_length == 0) {
          finish_h1_response(fd, true);
          return;
        }
      }
      if (eof) {
        if (!conn.h1.is_chunked && !conn.h1.has_content_length) {
          finish_h1_response(fd, false);
        } else {
          close_conn(fd, "unexpected EOF reading body");
        }
      }
      return;
    }

    if (len > 0) {
      if (conn.h1.is_chunked) {
        std::string cerr;
        if (!conn.h1.chunker->feed(std::string_view(data, len), &cerr)) {
          close_conn(fd, cerr);
          return;
        }
        if (conn.h1.chunker->done()) {
          finish_h1_response(fd, true);
          return;
        }
      } else {
        if (conn.h1.body.size() + len > cfg.max_response_bytes) {
          close_conn(fd, "response exceeds size limit");
          return;
        }
        conn.h1.body.append(data, len);
        if (conn.h1.has_content_length && conn.h1.body.size() >= conn.h1.content_length) {
          conn.h1.body.resize(conn.h1.content_length);
          finish_h1_response(fd, true);
          return;
        }
      }
    }
    if (eof) {
      if (!conn.h1.is_chunked && !conn.h1.has_content_length) {
        finish_h1_response(fd, false);
      } else if (conn.h1.is_chunked && conn.h1.chunker && conn.h1.chunker->done()) {
        finish_h1_response(fd, false);
      } else {
        close_conn(fd, "unexpected EOF reading body");
      }
    }
  }

  void handle_readable(int fd) {
    char buf[32768];
    while (true) {
      auto cit = conns.find(fd);
      if (cit == conns.end()) return;
      AsyncConn& conn = *cit->second;
      ssize_t n = 0;
      bool eof = false;
      if (conn.ssl) {
        n = SSL_read(conn.ssl, buf, sizeof(buf));
        if (n <= 0) {
          int err = SSL_get_error(conn.ssl, static_cast<int>(n));
          if (err == SSL_ERROR_WANT_READ || err == SSL_ERROR_WANT_WRITE) break;
          if (err == SSL_ERROR_ZERO_RETURN) eof = true;
          else {
            close_conn(fd, "TLS read error");
            return;
          }
        }
      } else {
        n = ::recv(fd, buf, sizeof(buf), 0);
        if (n > 0) {
#ifdef TCP_QUICKACK
          int one = 1;
          setsockopt(fd, IPPROTO_TCP, TCP_QUICKACK, &one, sizeof(one));
#endif
        }
        if (n < 0) {
          if (errno == EINTR) continue;
          if (errno == EAGAIN || errno == EWOULDBLOCK) break;
          close_conn(fd, "TCP read error");
          return;
        }
        if (n == 0) eof = true;
      }

      if (conn.state == AsyncConn::State::H2Active) {
        if (n > 0) {
          conn.last_used = SteadyClock::now();
          ssize_t consumed = nghttp2_session_mem_recv(
              conn.h2, reinterpret_cast<const uint8_t*>(buf), static_cast<size_t>(n));
          if (consumed < 0) {
            close_conn(fd, "HTTP/2 recv error");
            return;
          }
          drain_h2_send(conn);
          process_h2_closed_streams(fd);
          if (!conns.count(fd)) return;
          AsyncConn& c2 = *conns[fd];
          flush_write(c2);
          if (!conns.count(fd)) return;
          if (c2.h2_broken || (c2.h2_goaway && c2.h2_streams.empty())) {
            close_conn(fd, "HTTP/2 session closed");
            return;
          }
          update_conn_interest(c2);
        }
        if (eof) {
          close_conn(fd, "HTTP/2 peer closed");
          return;
        }
      } else {
        handle_h1_bytes(fd, buf, n > 0 ? static_cast<size_t>(n) : 0, eof);
        if (eof || !conns.count(fd)) return;
      }

      if (conn.ssl && SSL_pending(conn.ssl) == 0 && n < static_cast<ssize_t>(sizeof(buf))) {
        break;
      }
      if (!conn.ssl && n < static_cast<ssize_t>(sizeof(buf))) {
        break;
      }
    }
  }

  void advance_tls_handshake(int fd) {
    auto cit = conns.find(fd);
    if (cit == conns.end()) return;
    AsyncConn& conn = *cit->second;
    int rc = SSL_connect(conn.ssl);
    if (rc == 1) {
      HostKey hk = conn.hkey;
      auto& hs = hosts[hk];
      if (hs.connecting_conns > 0) --hs.connecting_conns;
      const unsigned char* proto = nullptr;
      unsigned int plen = 0;
      SSL_get0_alpn_selected(conn.ssl, &proto, &plen);
      bool is_h2 = cfg.allow_h2 && proto && plen == 2 && proto[0] == 'h' && proto[1] == '2';
      if (is_h2 && init_h2_session(conn)) {
        update_conn_interest(conn);
        mark_runnable(hk);
      } else {
        hs.saw_h1_only = true;
        conn.state = AsyncConn::State::H1Idle;
        h1_idle[hk].push_back(fd);
        update_conn_interest(conn);
        mark_runnable(hk);
      }
      return;
    }
    int err = SSL_get_error(conn.ssl, rc);
    if (err == SSL_ERROR_WANT_READ) {
      poll_mod(fd, Poller::kRead);
      return;
    }
    if (err == SSL_ERROR_WANT_WRITE) {
      poll_mod(fd, Poller::kWrite | Poller::kRead);
      return;
    }
    if (conn.attempted_resumption) {
      TlsSocket::evict_cached_session(conn.host, conn.port);
    }
    close_conn(fd, "TLS handshake failed");
  }

  void begin_post_tunnel(int fd) {
    auto cit = conns.find(fd);
    if (cit == conns.end()) return;
    AsyncConn& conn = *cit->second;
    conn.proxy_in_buf.clear();
    if (conn.use_tls) {
      bool attempted_res = false;
      conn.ssl = TlsSocket::create_client_ssl(fd, conn.host, conn.port, cfg.verify_tls, &attempted_res);
      conn.attempted_resumption = attempted_res;
      if (!conn.ssl) {
        close_conn(fd, "SSL_new failed");
        return;
      }
      conn.state = AsyncConn::State::TlsHandshake;
      advance_tls_handshake(fd);
    } else {
      HostKey hk = conn.hkey;
      auto& hs = hosts[hk];
      if (hs.connecting_conns > 0) --hs.connecting_conns;
      hs.saw_h1_only = true;
      conn.state = AsyncConn::State::H1Idle;
      h1_idle[hk].push_back(fd);
      update_conn_interest(conn);
      mark_runnable(hk);
    }
  }

  void send_socks5_connect_frame(AsyncConn& conn) {
    std::string req;
    req.push_back(0x05);
    req.push_back(0x01);
    req.push_back(0x00);
    struct in_addr v4{};
    struct in6_addr v6{};
    if (inet_pton(AF_INET, conn.host.c_str(), &v4) == 1) {
      req.push_back(0x01);
      req.append(reinterpret_cast<const char*>(&v4), 4);
    } else if (inet_pton(AF_INET6, conn.host.c_str(), &v6) == 1) {
      req.push_back(0x04);
      req.append(reinterpret_cast<const char*>(&v6), 16);
    } else {
      req.push_back(0x03);
      req.push_back(static_cast<char>(std::min<size_t>(conn.host.size(), 255)));
      req.append(conn.host.data(), std::min<size_t>(conn.host.size(), 255));
    }
    req.push_back(static_cast<char>((conn.port >> 8) & 0xFF));
    req.push_back(static_cast<char>(conn.port & 0xFF));
    conn.out_buf = std::move(req);
    conn.out_off = 0;
    conn.proxy_in_buf.clear();
    conn.socks5_drain = 0;
    conn.state = AsyncConn::State::ProxySocks5Connect;
    flush_write(conn);
    if (conns.count(conn.fd)) update_conn_interest(conn);
  }

  void handle_proxy_readable(int fd) {
    auto cit = conns.find(fd);
    if (cit == conns.end()) return;
    AsyncConn& conn = *cit->second;
    char buf[1024];
    ssize_t n = ::recv(fd, buf, sizeof(buf), 0);
    if (n < 0) {
      if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) return;
      close_conn(fd, "proxy tunnel read error");
      return;
    }
    if (n == 0) {
      close_conn(fd, "proxy closed tunnel early");
      return;
    }
    conn.proxy_in_buf.append(buf, static_cast<size_t>(n));
    if (conn.proxy_in_buf.size() > 16384) {
      close_conn(fd, "proxy response too large");
      return;
    }
    if (conn.state == AsyncConn::State::ProxyHttpConnect) {
      if (conn.proxy_in_buf.find("\r\n\r\n") == std::string::npos) return;
      size_t sp = conn.proxy_in_buf.find(' ');
      int code = (sp != std::string::npos) ? std::atoi(conn.proxy_in_buf.c_str() + sp + 1) : 0;
      if (code < 200 || code >= 300) {
        close_conn(fd, "proxy CONNECT rejected HTTP " + std::to_string(code));
        return;
      }
      begin_post_tunnel(fd);
    } else if (conn.state == AsyncConn::State::ProxySocks5Greet) {
      if (conn.proxy_in_buf.size() < 2) return;
      uint8_t ver = static_cast<uint8_t>(conn.proxy_in_buf[0]);
      uint8_t meth = static_cast<uint8_t>(conn.proxy_in_buf[1]);
      if (ver != 0x05) {
        close_conn(fd, "SOCKS5 bad version");
        return;
      }
      if (meth == 0x02) {
        std::string auth;
        auth.push_back(0x01);
        auth.push_back(static_cast<char>(std::min<size_t>(conn.proxy.username.size(), 255)));
        auth.append(conn.proxy.username.data(), std::min<size_t>(conn.proxy.username.size(), 255));
        auth.push_back(static_cast<char>(std::min<size_t>(conn.proxy.password.size(), 255)));
        auth.append(conn.proxy.password.data(), std::min<size_t>(conn.proxy.password.size(), 255));
        conn.out_buf = std::move(auth);
        conn.out_off = 0;
        conn.proxy_in_buf.clear();
        conn.state = AsyncConn::State::ProxySocks5Auth;
        flush_write(conn);
        if (conns.count(fd)) update_conn_interest(conn);
      } else if (meth == 0x00) {
        send_socks5_connect_frame(conn);
      } else {
        close_conn(fd, "SOCKS5 no acceptable auth method");
      }
    } else if (conn.state == AsyncConn::State::ProxySocks5Auth) {
      if (conn.proxy_in_buf.size() < 2) return;
      if (static_cast<uint8_t>(conn.proxy_in_buf[1]) != 0x00) {
        close_conn(fd, "SOCKS5 auth failed");
        return;
      }
      send_socks5_connect_frame(conn);
    } else if (conn.state == AsyncConn::State::ProxySocks5Connect) {
      if (conn.proxy_in_buf.size() < 4) return;
      if (static_cast<uint8_t>(conn.proxy_in_buf[0]) != 0x05 ||
          static_cast<uint8_t>(conn.proxy_in_buf[1]) != 0x00) {
        close_conn(fd, "SOCKS5 CONNECT failed");
        return;
      }
      uint8_t atyp = static_cast<uint8_t>(conn.proxy_in_buf[3]);
      size_t need = 0;
      if (atyp == 0x01) need = 4 + 6;
      else if (atyp == 0x04) need = 4 + 18;
      else if (atyp == 0x03) {
        if (conn.proxy_in_buf.size() < 5) return;
        need = 5 + static_cast<uint8_t>(conn.proxy_in_buf[4]) + 2;
      } else {
        close_conn(fd, "SOCKS5 unknown ATYP");
        return;
      }
      if (conn.proxy_in_buf.size() < need) return;
      begin_post_tunnel(fd);
    }
  }

  void on_connect_writable(int fd) {
    auto cit = conns.find(fd);
    if (cit == conns.end()) return;
    AsyncConn& conn = *cit->second;
    int so_err = 0;
    socklen_t slen = sizeof(so_err);
    if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &so_err, &slen) != 0 || so_err != 0) {
      close_conn(fd, "connect failed");
      return;
    }
    if (conn.proxy.active() && conn.proxy.is_http() && conn.use_tls) {
      conn.out_buf = "CONNECT " + conn.host + ":" + std::to_string(conn.port) +
                     " HTTP/1.1\r\nHost: " + conn.host + ":" + std::to_string(conn.port) +
                     "\r\n" + proxy_basic_auth_header(conn.proxy) + "\r\n";
      conn.out_off = 0;
      conn.state = AsyncConn::State::ProxyHttpConnect;
      flush_write(conn);
      if (conns.count(fd)) update_conn_interest(conn);
      return;
    }
    if (conn.proxy.active() && conn.proxy.is_socks5()) {
      bool has_auth = !conn.proxy.username.empty() || !conn.proxy.password.empty();
      conn.out_buf.assign(has_auth ? "\x05\x02\x00\x02" : "\x05\x01\x00", has_auth ? 4 : 3);
      conn.out_off = 0;
      conn.state = AsyncConn::State::ProxySocks5Greet;
      flush_write(conn);
      if (conns.count(fd)) update_conn_interest(conn);
      return;
    }
    begin_post_tunnel(fd);
  }

  void open_conn_with_addrs(const HostKey& hk,
                            const std::vector<ResolvedAddr>& addrs,
                            const ProxySpec& proxy) {
    const auto& [scheme, host, port] = hk;
    uint16_t connect_port = proxy.active() ? proxy.port : port;
    auto& hs = hosts[hk];
    if (hs.queue.empty()) return;
    if (addrs.empty()) {
      while (!hs.queue.empty()) {
        auto r = std::move(hs.queue.front());
        hs.queue.pop_front();
        fail_req(std::move(r), "DNS error: no usable addresses");
      }
      return;
    }

    int fd = -1;
    for (const auto& ra : addrs) {
      fd = open_async_socket(ra.family, SOCK_STREAM, 0);
      if (fd < 0) continue;
      int one = 1;
      setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
      struct sockaddr_storage sa = ra.addr;
      if (ra.family == AF_INET) {
        reinterpret_cast<struct sockaddr_in*>(&sa)->sin_port = htons(connect_port);
      } else if (ra.family == AF_INET6) {
        reinterpret_cast<struct sockaddr_in6*>(&sa)->sin6_port = htons(connect_port);
      }
      int rc = ::connect(fd, reinterpret_cast<struct sockaddr*>(&sa), ra.addrlen);
      if (rc == 0 || errno == EINPROGRESS) break;
      ::close(fd);
      fd = -1;
    }
    if (fd < 0) {
      auto r = std::move(hs.queue.front());
      hs.queue.pop_front();
      fail_req(std::move(r), "failed to initiate TCP connect to " + (proxy.active() ? proxy.host : host));
      if (!hs.queue.empty()) mark_runnable(hk);
      return;
    }

    auto conn = std::make_unique<AsyncConn>();
    conn->fd = fd;
    conn->use_tls = (scheme == "https");
    conn->proxy = proxy;
    conn->hkey = hk;
    conn->host = host;
    conn->port = port;
    conn->state = AsyncConn::State::Connecting;
    conn->connect_deadline = SteadyClock::now() + std::chrono::milliseconds(cfg.connect_timeout_ms);
    ++hs.connecting_conns;
    conns[fd] = std::move(conn);
    poll_add(fd, Poller::kWrite);
  }

  int find_reusable_h2(const HostKey& hk) {
    auto it = h2_conns.find(hk);
    if (it == h2_conns.end()) return -1;
    for (int fd : it->second) {
      auto cit = conns.find(fd);
      if (cit == conns.end()) continue;
      AsyncConn& c = *cit->second;
      if (c.state == AsyncConn::State::H2Active && !c.h2_goaway && !c.h2_broken &&
          c.h2_streams.size() < std::min<size_t>(c.h2_max_streams, cfg.max_per_host)) {
        return fd;
      }
    }
    return -1;
  }

  int pop_idle_h1(const HostKey& hk) {
    auto it = h1_idle.find(hk);
    if (it == h1_idle.end() || it->second.empty()) return -1;
    int fd = it->second.back();
    it->second.pop_back();
    if (it->second.empty()) h1_idle.erase(it);
    return fd;
  }

  void pump_scheduler() {
    auto now = SteadyClock::now();
    size_t spins = runnable_hosts.size();
    while (!runnable_hosts.empty() && total_active_reqs < cfg.max_concurrent && spins-- > 0) {
      HostKey hk = runnable_hosts.front();
      runnable_hosts.pop_front();
      in_runnable[hk] = false;

      auto hit = hosts.find(hk);
      if (hit == hosts.end() || hit->second.queue.empty()) continue;
      HostState& hs = hit->second;
      if (now < hs.cooldown_until) continue;
      if (hs.active_reqs >= hs.limit) continue;

      // 1. Prefer multiplexing directly onto an active HTTP/2 connection
      int h2_fd = find_reusable_h2(hk);
      if (h2_fd >= 0) {
        auto req = std::move(hs.queue.front());
        hs.queue.pop_front();
        ++hs.active_reqs;
        ++total_active_reqs;
        if (!submit_h2_stream(*conns[h2_fd], req, /*reused=*/true)) {
          requeue_or_fail_req(std::move(req), false, "HTTP/2 submit failed");
        }
        if (!hs.queue.empty() && hs.active_reqs < hs.limit) {
          mark_runnable(hk);
          ++spins;
        }
        continue;
      }

      // 2. Reuse an idle HTTP/1.1 keep-alive connection
      int h1_fd = pop_idle_h1(hk);
      if (h1_fd >= 0) {
        auto cit = conns.find(h1_fd);
        if (cit != conns.end()) {
          auto req = std::move(hs.queue.front());
          hs.queue.pop_front();
          ++hs.active_reqs;
          ++total_active_reqs;
          start_h1_req_on_conn(*cit->second, std::move(req), /*reused=*/true);
          if (!hs.queue.empty() && hs.active_reqs < hs.limit) {
            mark_runnable(hk);
            ++spins;
          }
          continue;
        }
      }

      // 3. Open a new connection (for TLS+h2, wait for 1st handshake before opening extras!)
      bool is_https = (std::get<0>(hk) == "https");
      if (is_https && cfg.allow_h2 && !hs.saw_h1_only && hs.connecting_conns > 0) {
        continue;
      }
      if (hs.active_reqs + hs.connecting_conns >= hs.limit) continue;
      if (conns.size() >= cfg.max_concurrent + 48) {
        evict_idle_if_needed();
        if (conns.size() >= cfg.max_concurrent + 48) break;
      }
      if (hs.dns_pending) continue;
      ProxySpec proxy = resolve_proxy_for_url(cfg.proxy_url, cfg.no_proxy, hs.queue.front()->parsed);
      std::string resolve_host = proxy.active() ? proxy.host : std::get<1>(hk);
      if (!hs.last_addrs.empty() && now < hs.addrs_expires) {
        open_conn_with_addrs(hk, hs.last_addrs, proxy);
        if (!hs.queue.empty() && (!is_https || hs.saw_h1_only)) {
          mark_runnable(hk);
        }
        continue;
      }
      hs.dns_pending = true;
      AsyncDns* resolver = &dns;
      if (proxy.active()) {
        if (!proxy_dns) {
          proxy_dns = std::make_unique<AsyncDns>(/*allow_localhost=*/true);
          if (proxy_dns->udp4_fd() >= 0) poll_add(proxy_dns->udp4_fd(), Poller::kRead);
          if (proxy_dns->udp6_fd() >= 0) poll_add(proxy_dns->udp6_fd(), Poller::kRead);
          if (proxy_dns->wakeup_fd() >= 0) poll_add(proxy_dns->wakeup_fd(), Poller::kRead);
        }
        resolver = proxy_dns.get();
      }
      resolver->resolve(resolve_host, [this, hk, proxy](DnsResult dr) {
        auto it2 = hosts.find(hk);
        if (it2 == hosts.end()) return;
        HostState& h2 = it2->second;
        h2.dns_pending = false;
        if (!dr.ok) {
          while (!h2.queue.empty()) {
            auto r = std::move(h2.queue.front());
            h2.queue.pop_front();
            fail_req(std::move(r), dr.error, dr.blocked_by_policy);
          }
          return;
        }
        h2.last_addrs = std::move(dr.addrs);
        h2.addrs_expires = SteadyClock::now() + std::chrono::seconds(60);
        open_conn_with_addrs(hk, h2.last_addrs, proxy);
        if (!h2.queue.empty()) mark_runnable(hk);
      });
    }
  }

  void check_timers() {
    auto now = SteadyClock::now();
    std::vector<int> dead_conns;
    for (auto& [fd, conn] : conns) {
      if ((conn->state == AsyncConn::State::Connecting ||
           conn->state == AsyncConn::State::ProxyHttpConnect ||
           conn->state == AsyncConn::State::ProxySocks5Greet ||
           conn->state == AsyncConn::State::ProxySocks5Auth ||
           conn->state == AsyncConn::State::ProxySocks5Connect ||
           conn->state == AsyncConn::State::TlsHandshake) &&
          now >= conn->connect_deadline) {
        dead_conns.push_back(fd);
      } else if (conn->state == AsyncConn::State::H1Active && conn->h1_req &&
                 now >= conn->h1_req->deadline) {
        dead_conns.push_back(fd);
      } else if (conn->state == AsyncConn::State::H2Active) {
        std::vector<int32_t> timed_out_sids;
        for (const auto& [sid, st] : conn->h2_streams) {
          if (st.req && now >= st.req->deadline) timed_out_sids.push_back(sid);
        }
        for (int32_t sid : timed_out_sids) {
          auto sit = conn->h2_streams.find(sid);
          if (sit == conn->h2_streams.end()) continue;
          auto req = std::move(sit->second.req);
          conn->h2_streams.erase(sit);
          if (conn->h2) nghttp2_submit_rst_stream(conn->h2, NGHTTP2_FLAG_NONE, sid, NGHTTP2_CANCEL);
          auto& hs = hosts[req->hkey];
          if (hs.active_reqs > 0) --hs.active_reqs;
          if (total_active_reqs > 0) --total_active_reqs;
          fail_req(std::move(req), "request timeout");
        }
        if (!timed_out_sids.empty()) {
          drain_h2_send(*conn);
          flush_write(*conn);
        }
      }
    }
    for (int fd : dead_conns) {
      close_conn(fd, "request/connect timeout");
    }
    for (auto& [hk, hs] : hosts) {
      if (!hs.queue.empty() && now >= hs.cooldown_until && hs.active_reqs < hs.limit) {
        mark_runnable(hk);
      }
    }
  }
};

}  // namespace

AsyncFetchStats run_async_batch(
    const std::vector<AsyncFetchItem>& items,
    const AsyncFetchConfig& cfg,
    const SecurityPolicy& policy,
    std::function<void(size_t item_id, HttpResponse&& resp)> on_complete) {
  std::signal(SIGPIPE, SIG_IGN);
  if (items.empty()) return {};

  Reactor r(cfg, policy, std::move(on_complete));
  if (!r.poller.open()) {
    for (const auto& it : items) {
      HttpResponse resp;
      resp.ok = false;
      resp.error = "poller open failed";
      r.on_complete(it.id, std::move(resp));
    }
    return {};
  }
  if (r.dns.udp4_fd() >= 0) r.poll_add(r.dns.udp4_fd(), Poller::kRead);
  if (r.dns.udp6_fd() >= 0) r.poll_add(r.dns.udp6_fd(), Poller::kRead);
  if (r.dns.wakeup_fd() >= 0) r.poll_add(r.dns.wakeup_fd(), Poller::kRead);

  r.total_expected = items.size();
  auto now = SteadyClock::now();
  for (const auto& it : items) {
    auto pu = parse_url(it.url);
    if (!pu) {
      HttpResponse resp;
      resp.ok = false;
      resp.error = "invalid URL: " + it.url;
      ++r.completed;
      r.on_complete(it.id, std::move(resp));
      continue;
    }
    auto req = std::make_unique<ActiveReq>();
    req->id = it.id;
    req->orig_url = it.url;
    req->parsed = *pu;
    req->hkey = {pu->scheme, to_lower_f(pu->host), pu->port};
    req->own_headers = it.headers;
    req->cookie_header = it.cookie_header;
    req->start_time = now;
    req->deadline = now + std::chrono::milliseconds(std::max(1000, cfg.timeout_ms));
    r.enqueue_req(std::move(req));
  }

  r.pump_scheduler();
  constexpr int kMaxEvents = 64;
  std::vector<Poller::ReadyEvent> events;
  events.reserve(kMaxEvents);

  while (!cancelled() && r.completed < r.total_expected) {
    int n = r.poller.wait(events, kMaxEvents, 50);
    for (int i = 0; i < n; ++i) {
      int fd = events[static_cast<size_t>(i)].fd;
      uint32_t ev = events[static_cast<size_t>(i)].events;
      if (fd == r.dns.udp4_fd() || fd == r.dns.udp6_fd()) {
        r.dns.on_udp_readable(fd);
        continue;
      }
      if (fd == r.dns.wakeup_fd()) {
        r.dns.on_wakeup_readable();
        continue;
      }
      if (r.proxy_dns && (fd == r.proxy_dns->udp4_fd() || fd == r.proxy_dns->udp6_fd())) {
        r.proxy_dns->on_udp_readable(fd);
        continue;
      }
      if (r.proxy_dns && fd == r.proxy_dns->wakeup_fd()) {
        r.proxy_dns->on_wakeup_readable();
        continue;
      }
      auto cit = r.conns.find(fd);
      if (cit == r.conns.end()) continue;
      if (ev & Poller::kError) {
        r.close_conn(fd, "socket error");
        continue;
      }
      auto st = cit->second->state;
      if (st == AsyncConn::State::Connecting) {
        if (ev & (Poller::kWrite | Poller::kHangup)) r.on_connect_writable(fd);
      } else if (st == AsyncConn::State::ProxyHttpConnect ||
                 st == AsyncConn::State::ProxySocks5Greet ||
                 st == AsyncConn::State::ProxySocks5Auth ||
                 st == AsyncConn::State::ProxySocks5Connect) {
        if ((ev & Poller::kWrite) && r.conns.count(fd)) {
          r.flush_write(*r.conns[fd]);
          if (r.conns.count(fd)) r.update_conn_interest(*r.conns[fd]);
        }
        if ((ev & (Poller::kRead | Poller::kHangup)) && r.conns.count(fd)) {
          r.handle_proxy_readable(fd);
        }
      } else if (st == AsyncConn::State::TlsHandshake) {
        r.advance_tls_handshake(fd);
      } else {
        if ((ev & Poller::kWrite) && r.conns.count(fd)) {
          r.flush_write(*r.conns[fd]);
          if (r.conns.count(fd) && r.conns[fd]->state == AsyncConn::State::H2Active) {
            r.drain_h2_send(*r.conns[fd]);
            r.flush_write(*r.conns[fd]);
            if (r.conns.count(fd)) r.update_conn_interest(*r.conns[fd]);
          } else if (r.conns.count(fd)) {
            r.update_conn_interest(*r.conns[fd]);
          }
        }
        if ((ev & (Poller::kRead | Poller::kHangup)) && r.conns.count(fd)) {
          r.handle_readable(fd);
        }
      }
    }
    r.dns.on_timer_tick();
    if (r.proxy_dns) r.proxy_dns->on_timer_tick();
    r.check_timers();
    r.pump_scheduler();
  }
  return r.stats;
}

}  // namespace aib
