#include "core/cancellation.hpp"
#include "net/tls_socket.hpp"
#include "net/socket_utils.hpp"

#include "core/security.hpp"
#include "net/proxy.hpp"

#include <arpa/inet.h>
#include <csignal>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/tcp.h>
#include <openssl/err.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

#include <algorithm>
#include <cerrno>
#include <chrono>
#include <cstring>
#include <unordered_map>

namespace aib {

namespace {

struct CachedAddr {
  int family = 0;
  int socktype = 0;
  int protocol = 0;
  struct sockaddr_storage addr{};
  socklen_t addrlen = 0;
  std::string ip_literal;
};

struct DnsCacheEntry {
  std::vector<CachedAddr> addrs;
  std::chrono::steady_clock::time_point expires;
};

std::mutex& dns_cache_mutex() {
  static std::mutex mu;
  return mu;
}

std::unordered_map<std::string, DnsCacheEntry>& dns_cache_map() {
  static std::unordered_map<std::string, DnsCacheEntry> mp;
  return mp;
}

struct SslSessionDeleter {
  void operator()(SSL_SESSION* s) const {
    if (s) SSL_SESSION_free(s);
  }
};
using SslSessionPtr = std::unique_ptr<SSL_SESSION, SslSessionDeleter>;

std::mutex& tls_sess_mutex() {
  static std::mutex mu;
  return mu;
}

std::unordered_map<std::string, SslSessionPtr>& tls_sess_map() {
  static std::unordered_map<std::string, SslSessionPtr> mp;
  return mp;
}

void free_ssl_host_key(void*, void* ptr, CRYPTO_EX_DATA*, int, long, void*) {
  delete static_cast<std::string*>(ptr);
}

int ssl_host_key_ex_index() {
  static int idx = SSL_get_ex_new_index(0, nullptr, nullptr, nullptr, free_ssl_host_key);
  return idx;
}

int on_new_tls_session(SSL* ssl, SSL_SESSION* sess) {
  auto* key = static_cast<std::string*>(SSL_get_ex_data(ssl, ssl_host_key_ex_index()));
  if (!key || key->empty() || !sess) return 0;
  std::lock_guard<std::mutex> lk(tls_sess_mutex());
  auto& mp = tls_sess_map();
  if (mp.size() >= 128 && mp.find(*key) == mp.end()) {
    mp.erase(mp.begin());
  }
  mp[*key] = SslSessionPtr(sess);
  return 1;  // Ownership of sess transferred to our RAII cache
}

SSL_SESSION* lookup_tls_session(const std::string& key) {
  std::lock_guard<std::mutex> lk(tls_sess_mutex());
  auto& mp = tls_sess_map();
  auto it = mp.find(key);
  if (it == mp.end() || !it->second) return nullptr;
  SSL_SESSION_up_ref(it->second.get());
  return it->second.get();
}

void evict_tls_session(const std::string& key) {
  std::lock_guard<std::mutex> lk(tls_sess_mutex());
  tls_sess_map().erase(key);
}

std::string ssl_last_error() {
  unsigned long err = ERR_get_error();
  if (err == 0) return "unknown TLS error";
  char buf[256];
  ERR_error_string_n(err, buf, sizeof(buf));
  return std::string(buf);
}

bool set_fd_nonblocking(int fd, bool nb) {
  int flags = fcntl(fd, F_GETFL, 0);
  if (flags < 0) return false;
  if (nb) flags |= O_NONBLOCK;
  else flags &= ~O_NONBLOCK;
  return fcntl(fd, F_SETFL, flags) == 0;
}

bool wait_fd(int fd, short events, int timeout_ms) {
  struct pollfd pfd{};
  pfd.fd = fd;
  pfd.events = events;
  while (true) {
    int rc = poll(&pfd, 1, timeout_ms);
    if (rc < 0 && errno == EINTR) continue;
    return rc > 0 && (pfd.revents & (events | POLLERR | POLLHUP));
  }
}

// Waits until a non-blocking TLS call that returned `rc` can continue; false on error or timeout.
bool wait_ssl(SSL* ssl, int rc, int timeout_ms) {
  const int err = SSL_get_error(ssl, rc);
  if (err != SSL_ERROR_WANT_READ && err != SSL_ERROR_WANT_WRITE) return false;
  if (cancelled() || request_expired()) return false;
  const auto left = std::chrono::ceil<std::chrono::milliseconds>(request_deadline - std::chrono::steady_clock::now());
  // Twice the plain-socket wait: some HTTPS pages take 15-30 s to answer. request_deadline still applies.
  timeout_ms = static_cast<int>(std::min<long long>(2LL * timeout_ms, left.count()));
  return wait_fd(SSL_get_fd(ssl), err == SSL_ERROR_WANT_READ ? POLLIN : POLLOUT, timeout_ms);
}

int tls_handshake(SSL* ssl, int timeout_ms) {
  DeadlineScope limit(std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms));
  set_fd_nonblocking(SSL_get_fd(ssl), true);
  int rc = 0;
  do {
    ERR_clear_error();  // SSL_get_error also looks at errors left by earlier connections
    rc = SSL_connect(ssl);
  } while (rc != 1 && wait_ssl(ssl, rc, timeout_ms));
  return rc;
}

}  // namespace

SSL_CTX* TlsSocket::shared_ssl_ctx() {
  static SSL_CTX* ctx = []() {
    // Prevent SIGPIPE process termination when OpenSSL writes/shuts down on a peer-closed socket
    std::signal(SIGPIPE, SIG_IGN);
    SSL_CTX* c = SSL_CTX_new(TLS_client_method());
    if (c) {
      SSL_CTX_set_default_verify_paths(c);
      SSL_CTX_set_min_proto_version(c, TLS1_2_VERSION);
      // Advertise h2 and http/1.1
      static const unsigned char kAlpn[] = {2, 'h', '2', 8, 'h', 't', 't', 'p', '/', '1', '.', '1'};
      SSL_CTX_set_alpn_protos(c, kAlpn, sizeof(kAlpn));
      // Enable client-side TLS 1.2/1.3 session ticket caching for fast parallel/repeat handshakes
      SSL_CTX_set_session_cache_mode(c, SSL_SESS_CACHE_CLIENT | SSL_SESS_CACHE_NO_INTERNAL_STORE);
      SSL_CTX_sess_set_new_cb(c, on_new_tls_session);
    }
    return c;
  }();
  return ctx;
}

TlsSocket::~TlsSocket() {
  close();
}

TlsSocket::TlsSocket(TlsSocket&& other) noexcept
    : fd_(other.fd_),
      ssl_(other.ssl_),
      host_(std::move(other.host_)),
      port_(other.port_),
      alpn_(std::move(other.alpn_)),
      last_used_(other.last_used_) {
  other.fd_ = -1;
  other.ssl_ = nullptr;
}

TlsSocket& TlsSocket::operator=(TlsSocket&& other) noexcept {
  if (this != &other) {
    close();
    fd_ = other.fd_;
    ssl_ = other.ssl_;
    host_ = std::move(other.host_);
    port_ = other.port_;
    alpn_ = std::move(other.alpn_);
    last_used_ = other.last_used_;
    other.fd_ = -1;
    other.ssl_ = nullptr;
  }
  return *this;
}

void TlsSocket::close() {
  if (ssl_) {
    SSL_shutdown(ssl_);
    SSL_free(ssl_);
    ssl_ = nullptr;
  }
  if (fd_ >= 0) {
    ::close(fd_);
    fd_ = -1;
  }
  alpn_.clear();
}

void TlsSocket::set_io_timeout(int timeout_ms) {
  if (fd_ < 0 || timeout_ms <= 0) return;
  struct timeval tv{};
  tv.tv_sec = timeout_ms / 1000;
  tv.tv_usec = (timeout_ms % 1000) * 1000;
  setsockopt(fd_, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
  setsockopt(fd_, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
}

bool TlsSocket::is_alive() const {
  if (fd_ < 0) return false;
  struct pollfd pfd{};
  pfd.fd = fd_;
  pfd.events = POLLIN;
  int rc = poll(&pfd, 1, 0);
  if (rc < 0) return false;
  if (rc == 0) return true;  // Nothing readable/closed
  if (pfd.revents & (POLLERR | POLLHUP | POLLNVAL)) return false;
  if (pfd.revents & POLLIN) {
    // Check if peer sent FIN
    char byte = 0;
    ssize_t n = recv(fd_, &byte, 1, MSG_PEEK | MSG_DONTWAIT);
    if (n == 0) return false;
    if (n < 0 && errno != EAGAIN && errno != EWOULDBLOCK) return false;
  }
  return true;
}

SSL_CTX* TlsSocket::client_ssl_ctx() {
  return shared_ssl_ctx();
}

SSL* TlsSocket::create_client_ssl(int fd,
                                  const std::string& host,
                                  uint16_t port,
                                  bool verify_tls,
                                  bool* attempted_resumption_out) {
  if (attempted_resumption_out) *attempted_resumption_out = false;
  SSL_CTX* ctx = shared_ssl_ctx();
  if (!ctx) return nullptr;
  SSL* ssl = SSL_new(ctx);
  if (!ssl) return nullptr;
  SSL_set_fd(ssl, fd);
  SSL_set_tlsext_host_name(ssl, host.c_str());

  std::string host_port_key = host + ":" + std::to_string(port);
  if (verify_tls) {
    // ONLY cache/resume TLS sessions for certificate-verified connections!
    SSL_set_ex_data(ssl, ssl_host_key_ex_index(), new std::string(host_port_key));
    SSL_set_verify(ssl, SSL_VERIFY_PEER, nullptr);
    X509_VERIFY_PARAM* param = SSL_get0_param(ssl);
    struct in_addr v4{};
    struct in6_addr v6{};
    if (inet_pton(AF_INET, host.c_str(), &v4) == 1 ||
        inet_pton(AF_INET6, host.c_str(), &v6) == 1) {
      X509_VERIFY_PARAM_set1_ip_asc(param, host.c_str());
    } else {
      X509_VERIFY_PARAM_set1_host(param, host.c_str(), host.size());
    }
    if (SSL_SESSION* cached_sess = lookup_tls_session(host_port_key)) {
      SSL_set_session(ssl, cached_sess);
      SSL_SESSION_free(cached_sess);
      if (attempted_resumption_out) *attempted_resumption_out = true;
    }
  } else {
    SSL_set_verify(ssl, SSL_VERIFY_NONE, nullptr);
  }
  return ssl;
}

void TlsSocket::evict_cached_session(const std::string& host, uint16_t port) {
  evict_tls_session(host + ":" + std::to_string(port));
}

bool TlsSocket::connect(const std::string& host,
                        uint16_t port,
                        bool use_tls,
                        int connect_timeout_ms,
                        int io_timeout_ms,
                        bool verify_tls,
                        std::string* error_out,
                        bool enforce_ssrf,
                        bool allow_localhost) {
  close();
  if (cancelled()) return false;
  host_ = host;
  port_ = port;

  std::string port_str = std::to_string(port);
  std::string host_port_key = host + ":" + port_str;

  auto resolve_addrs = [&](bool bypass_cache, std::vector<CachedAddr>& out_addrs, bool* from_cache_out) -> bool {
    out_addrs.clear();
    if (from_cache_out) *from_cache_out = false;
    if (!bypass_cache) {
      std::lock_guard<std::mutex> lk(dns_cache_mutex());
      auto& mp = dns_cache_map();
      auto it = mp.find(host_port_key);
      if (it != mp.end() && std::chrono::steady_clock::now() < it->second.expires) {
        out_addrs = it->second.addrs;
        if (from_cache_out) *from_cache_out = true;
        return true;
      }
    }
    struct addrinfo hints{};
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    struct addrinfo* res = nullptr;
    int rc = getaddrinfo(host.c_str(), port_str.c_str(), &hints, &res);
    if (rc != 0 || !res) {
      if (error_out) *error_out = std::string("DNS error: ") + gai_strerror(rc);
      return false;
    }
    for (struct addrinfo* p = res; p != nullptr; p = p->ai_next) {
      if (p->ai_addrlen > sizeof(struct sockaddr_storage)) continue;
      CachedAddr ca;
      ca.family = p->ai_family;
      ca.socktype = p->ai_socktype;
      ca.protocol = p->ai_protocol;
      std::memcpy(&ca.addr, p->ai_addr, p->ai_addrlen);
      ca.addrlen = p->ai_addrlen;
      char ipbuf[INET6_ADDRSTRLEN] = {};
      if (p->ai_family == AF_INET) {
        auto* sin = reinterpret_cast<struct sockaddr_in*>(p->ai_addr);
        if (inet_ntop(AF_INET, &sin->sin_addr, ipbuf, sizeof(ipbuf))) ca.ip_literal = ipbuf;
      } else if (p->ai_family == AF_INET6) {
        auto* sin6 = reinterpret_cast<struct sockaddr_in6*>(p->ai_addr);
        if (inet_ntop(AF_INET6, &sin6->sin6_addr, ipbuf, sizeof(ipbuf))) ca.ip_literal = ipbuf;
      }
      out_addrs.push_back(std::move(ca));
    }
    freeaddrinfo(res);
    if (out_addrs.empty()) {
      if (error_out) *error_out = "DNS error: no usable addresses";
      return false;
    }
    std::lock_guard<std::mutex> lk(dns_cache_mutex());
    auto& mp = dns_cache_map();
    auto now = std::chrono::steady_clock::now();
    if (mp.size() >= 512) {
      for (auto it = mp.begin(); it != mp.end();) {
        if (it->second.expires <= now) it = mp.erase(it);
        else ++it;
      }
      if (mp.size() >= 512) {
        size_t drop = mp.size() / 2;
        for (auto it = mp.begin(); it != mp.end() && drop > 0; --drop) {
          it = mp.erase(it);
        }
      }
    }
    mp[host_port_key] = {out_addrs, now + std::chrono::seconds(60)};
    return true;
  };

  std::chrono::steady_clock::time_point connect_end;
  int sock = -1;
  for (int attempt = 0; attempt < 2 && sock < 0; ++attempt) {
    std::vector<CachedAddr> resolved_addrs;
    bool from_cache = false;
    if (!resolve_addrs(attempt > 0, resolved_addrs, &from_cache)) {
      return false;
    }
    // The limit covers all addresses together: a dead host can have a dozen, and closing a tab waits for this.
    if (attempt == 0) {
      connect_end = std::min(
          request_deadline, std::chrono::steady_clock::now() + std::chrono::milliseconds(connect_timeout_ms));
    }

    // DNS rebinding SSRF defense: verify every resolved sockaddr IP right before ::connect()!
    if (enforce_ssrf) {
      for (const auto& ca : resolved_addrs) {
        if (!ca.ip_literal.empty() &&
            SecurityPolicy::is_blocked_ip_literal(ca.ip_literal, allow_localhost)) {
          if (error_out) {
            *error_out = std::string(ca.family == AF_INET6 ? "resolved IPv6" : "resolved IPv4") +
                         " blocked by SSRF policy: " + ca.ip_literal;
          }
          return false;
        }
      }
    }

    for (const auto& ca : resolved_addrs) {
      const auto left = std::chrono::duration_cast<std::chrono::milliseconds>(
          connect_end - std::chrono::steady_clock::now()).count();
      if (left <= 0) break;
      // Half of what is left, so that an unreachable IPv6 address leaves time for the IPv4 one.
      const int wait_ms = static_cast<int>(&ca == &resolved_addrs.back() ? left : (left + 1) / 2);
      sock = open_async_socket(ca.family, ca.socktype, ca.protocol);
      if (sock < 0) continue;

      int one = 1;
      setsockopt(sock, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
      set_fd_nonblocking(sock, true);

      bool connected = false;
      {
        // Gone before the socket is closed, so it can never touch a reused descriptor.
        std::stop_callback interrupt(request_stop, [sock] { ::shutdown(sock, SHUT_RDWR); });
        int crc = ::connect(sock, reinterpret_cast<const struct sockaddr*>(&ca.addr), ca.addrlen);
        if (crc == 0) {
          connected = true;
        } else if (errno == EINPROGRESS && wait_fd(sock, POLLOUT, wait_ms)) {
          int so_err = 0;
          socklen_t slen = sizeof(so_err);
          connected = getsockopt(sock, SOL_SOCKET, SO_ERROR, &so_err, &slen) == 0 && so_err == 0;
        }
      }
      if (connected && !cancelled()) {
        set_fd_nonblocking(sock, false);
        break;
      }
      ::close(sock);
      sock = -1;
      if (cancelled()) return false;
    }

    if (sock < 0) {
      // Evict stale DNS cache entry if cached IPs failed to connect, then retry fresh DNS once!
      if (from_cache) {
        std::lock_guard<std::mutex> lk(dns_cache_mutex());
        dns_cache_map().erase(host_port_key);
        continue;
      }
      break;
    }
  }

  if (sock < 0) {
    if (error_out) *error_out = "failed to connect to " + host + ":" + port_str;
    return false;
  }

  fd_ = sock;
  set_io_timeout(io_timeout_ms);

  if (use_tls) {
    bool attempted_resumption = false;
    ssl_ = create_client_ssl(fd_, host, port, verify_tls, &attempted_resumption);
    if (!ssl_) {
      if (error_out) *error_out = "SSL initialization failed";
      close();
      return false;
    }

    int handshake = 0;
    {
      std::stop_callback interrupt(request_stop, [sock] { ::shutdown(sock, SHUT_RDWR); });
      handshake = tls_handshake(ssl_, io_timeout_ms);
    }
    if (handshake != 1) {
      if (attempted_resumption) {
        evict_cached_session(host, port);
      }
      if (error_out) *error_out = "TLS handshake failed: " + ssl_last_error();
      close();
      return false;
    }

    const unsigned char* proto = nullptr;
    unsigned int proto_len = 0;
    SSL_get0_alpn_selected(ssl_, &proto, &proto_len);
    if (proto && proto_len > 0) {
      alpn_.assign(reinterpret_cast<const char*>(proto), proto_len);
    } else {
      alpn_ = "http/1.1";
    }
  } else {
    alpn_ = "http/1.1";
  }

  touch();
  return true;
}

bool TlsSocket::connect_via_proxy(const ProxySpec& proxy,
                                  const std::string& target_host,
                                  uint16_t target_port,
                                  bool use_tls,
                                  int connect_timeout_ms,
                                  int io_timeout_ms,
                                  bool verify_tls,
                                  std::string* error_out) {
  // Connect TCP to the user-configured proxy hop itself (target URL SSRF is already enforced upstream).
  if (!connect(proxy.host, proxy.port, /*use_tls=*/false, connect_timeout_ms, io_timeout_ms,
               /*verify_tls=*/false, error_out, /*enforce_ssrf=*/false, /*allow_localhost=*/true)) {
    return false;
  }
  host_ = target_host;
  port_ = target_port;

  bool need_tunnel = proxy.is_socks5() || (proxy.is_http() && use_tls);
  if (need_tunnel) {
    bool ok = proxy.is_socks5()
                  ? establish_socks5_tunnel(fd_, proxy, target_host, target_port, connect_timeout_ms, error_out)
                  : establish_http_connect_tunnel(fd_, proxy, target_host, target_port, connect_timeout_ms, error_out);
    if (!ok) {
      close();
      return false;
    }
  }
  if (use_tls) {
    bool attempted_resumption = false;
    ssl_ = create_client_ssl(fd_, target_host, target_port, verify_tls, &attempted_resumption);
    if (!ssl_) {
      if (error_out) *error_out = "SSL initialization failed (via proxy)";
      close();
      return false;
    }
    if (tls_handshake(ssl_, io_timeout_ms) != 1) {
      if (attempted_resumption) evict_cached_session(target_host, target_port);
      if (error_out) *error_out = "TLS handshake failed (via proxy): " + ssl_last_error();
      close();
      return false;
    }
    const unsigned char* proto = nullptr;
    unsigned int proto_len = 0;
    SSL_get0_alpn_selected(ssl_, &proto, &proto_len);
    alpn_ = (proto && proto_len > 0)
                ? std::string(reinterpret_cast<const char*>(proto), proto_len)
                : "http/1.1";
  } else {
    alpn_ = "http/1.1";
  }
  touch();
  return true;
}

ssize_t TlsSocket::send_all(const void* data, size_t len, int timeout_ms) {
  if (fd_ < 0) return -1;
  if (cancelled()) return -1;
  // The callback unregisters before the socket can be closed or returned to the pool.
  std::stop_callback interrupt(request_stop, [fd = fd_] { ::shutdown(fd, SHUT_RDWR); });
  set_io_timeout(timeout_ms);
  const uint8_t* p = static_cast<const uint8_t*>(data);
  size_t sent = 0;
  while (sent < len) {
    if (request_expired()) return -1;
    ssize_t n = 0;
    if (ssl_) {
      int step = static_cast<int>(std::min<size_t>(len - sent, 65536));
      ERR_clear_error();
      n = SSL_write(ssl_, p + sent, step);
      if (n <= 0) {
        if (wait_ssl(ssl_, static_cast<int>(n), timeout_ms)) continue;
        return -1;
      }
    } else {
      n = ::send(fd_, p + sent, len - sent, MSG_NOSIGNAL);
      if (n < 0) {
        if (errno == EINTR) continue;
        return -1;
      }
      if (n == 0) return -1;
    }
    sent += static_cast<size_t>(n);
  }
  touch();
  return static_cast<ssize_t>(sent);
}

ssize_t TlsSocket::recv_some(void* buf, size_t max_len, int timeout_ms) {
  if (fd_ < 0) return -1;
  if (cancelled() || request_expired()) return -1;
  // The callback unregisters before the socket can be closed or returned to the pool.
  std::stop_callback interrupt(request_stop, [fd = fd_] { ::shutdown(fd, SHUT_RDWR); });
  if (!ssl_) set_io_timeout(timeout_ms);
  while (true) {
    if (ssl_) {
      ERR_clear_error();
      int n = SSL_read(ssl_, buf, static_cast<int>(max_len));
      if (n > 0) {
        touch();
        return n;
      }
      if (SSL_get_error(ssl_, n) == SSL_ERROR_ZERO_RETURN) return 0;
      if (!wait_ssl(ssl_, n, timeout_ms)) return -1;
    } else {
      ssize_t n = ::recv(fd_, buf, max_len, 0);
      if (n < 0 && errno == EINTR) continue;
      if (n >= 0) touch();
      return n;
    }
  }
}

std::unique_ptr<TlsSocket> ConnectionPool::acquire(const std::string& scheme,
                                                   const std::string& host,
                                                   uint16_t port,
                                                   bool verify_tls) {
  std::lock_guard<std::mutex> lock(mu_);
  Key key{scheme, host, port, verify_tls};
  auto it = pool_.find(key);
  if (it == pool_.end()) return nullptr;
  auto now = std::chrono::steady_clock::now();
  while (!it->second.empty()) {
    auto sock = std::move(it->second.back());
    it->second.pop_back();
    if (!sock) continue;
    auto age = std::chrono::duration_cast<std::chrono::seconds>(now - sock->last_used()).count();
    if (age <= max_idle_seconds_ && sock->is_alive()) {
      if (it->second.empty()) pool_.erase(it);
      return sock;
    }
  }
  pool_.erase(it);
  return nullptr;
}

void ConnectionPool::release(const std::string& scheme,
                             const std::string& host,
                             uint16_t port,
                             std::unique_ptr<TlsSocket> sock,
                             bool verify_tls) {
  if (!sock || !sock->is_open()) return;
  std::lock_guard<std::mutex> lock(mu_);
  size_t total = 0;
  for (const auto& [k, vec] : pool_) total += vec.size();
  if (total >= max_idle_conns_) {
    auto now = std::chrono::steady_clock::now();
    total = 0;
    for (auto it = pool_.begin(); it != pool_.end();) {
      auto& vec = it->second;
      vec.erase(
          std::remove_if(vec.begin(), vec.end(),
                         [&](const std::unique_ptr<TlsSocket>& s) {
                           if (!s || !s->is_open()) return true;
                           auto age = std::chrono::duration_cast<std::chrono::seconds>(
                                          now - s->last_used())
                                          .count();
                           return age > max_idle_seconds_ || !s->is_alive();
                         }),
          vec.end());
      if (vec.empty()) {
        it = pool_.erase(it);
      } else {
        total += vec.size();
        ++it;
      }
    }
    if (total >= max_idle_conns_) {
      auto oldest_map = pool_.end();
      size_t oldest_idx = 0;
      std::chrono::steady_clock::time_point oldest_ts = std::chrono::steady_clock::time_point::max();
      for (auto it = pool_.begin(); it != pool_.end(); ++it) {
        for (size_t i = 0; i < it->second.size(); ++i) {
          if (it->second[i] && it->second[i]->last_used() < oldest_ts) {
            oldest_ts = it->second[i]->last_used();
            oldest_map = it;
            oldest_idx = i;
          }
        }
      }
      if (oldest_map != pool_.end()) {
        oldest_map->second.erase(oldest_map->second.begin() + static_cast<std::ptrdiff_t>(oldest_idx));
        if (oldest_map->second.empty()) pool_.erase(oldest_map);
      } else {
        return;
      }
    }
  }
  sock->touch();
  pool_[Key{scheme, host, port, verify_tls}].push_back(std::move(sock));
}

void TlsSocket::clear_caches() {
  {
    std::lock_guard<std::mutex> lk(dns_cache_mutex());
    std::unordered_map<std::string, DnsCacheEntry>().swap(dns_cache_map());
  }
  {
    std::lock_guard<std::mutex> lk(tls_sess_mutex());
    std::unordered_map<std::string, SslSessionPtr>().swap(tls_sess_map());
  }
}

void ConnectionPool::clear() {
  std::lock_guard<std::mutex> lock(mu_);
  std::map<Key, std::vector<std::unique_ptr<TlsSocket>>>().swap(pool_);
}

bool TlsSocket::set_nonblocking(bool enabled) {
  if (fd_ < 0) return false;
  return set_fd_nonblocking(fd_, enabled);
}

ssize_t TlsSocket::nb_send(const void* data, size_t len) {
  if (fd_ < 0) return -1;
  if (len == 0) return 0;
  if (ssl_) {
    ERR_clear_error();
    int n = SSL_write(ssl_, data, static_cast<int>(std::min<size_t>(len, 16384)));
    if (n > 0) return n;
    int e = SSL_get_error(ssl_, n);
    if (e == SSL_ERROR_WANT_READ || e == SSL_ERROR_WANT_WRITE) return -2;
    return -1;
  }
#ifdef MSG_NOSIGNAL
  ssize_t n = ::send(fd_, data, len, MSG_NOSIGNAL);
#else
  ssize_t n = ::send(fd_, data, len, 0);
#endif
  if (n > 0) return n;
  if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)) return -2;
  return -1;
}

ssize_t TlsSocket::nb_recv(void* buf, size_t max_len) {
  if (fd_ < 0) return -1;
  if (ssl_) {
    ERR_clear_error();
    int n = SSL_read(ssl_, buf, static_cast<int>(std::min<size_t>(max_len, 16384)));
    if (n > 0) return n;
    int e = SSL_get_error(ssl_, n);
    if (e == SSL_ERROR_ZERO_RETURN) return 0;
    if (e == SSL_ERROR_WANT_READ || e == SSL_ERROR_WANT_WRITE) return -2;
    return -1;
  }
  ssize_t n = ::recv(fd_, buf, max_len, 0);
  if (n > 0) return n;
  if (n == 0) return 0;
  if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) return -2;
  return -1;
}

}  // namespace aib
