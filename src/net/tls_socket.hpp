#pragma once

#include <openssl/ssl.h>

#include <chrono>
#include <cstdint>
#include <map>
#include <memory>
#include <mutex>
#include <string>
#include <vector>

namespace aib {

struct ProxySpec;

class TlsSocket {
 public:
  TlsSocket() = default;
  ~TlsSocket();

  TlsSocket(const TlsSocket&) = delete;
  TlsSocket& operator=(const TlsSocket&) = delete;
  TlsSocket(TlsSocket&& other) noexcept;
  TlsSocket& operator=(TlsSocket&& other) noexcept;

  bool connect(const std::string& host,
               uint16_t port,
               bool use_tls,
               int connect_timeout_ms,
               int io_timeout_ms,
               bool verify_tls,
               std::string* error_out,
               bool enforce_ssrf = false,
               bool allow_localhost = false);

  bool connect_via_proxy(const ProxySpec& proxy,
                         const std::string& target_host,
                         uint16_t target_port,
                         bool use_tls,
                         int connect_timeout_ms,
                         int io_timeout_ms,
                         bool verify_tls,
                         std::string* error_out);

  ssize_t send_all(const void* data, size_t len, int timeout_ms);
  ssize_t recv_some(void* buf, size_t max_len, int timeout_ms);
  bool set_nonblocking(bool enabled);
  // Non-blocking I/O: returns >0 bytes, 0 on EOF (recv), -2 on would-block, -1 on error.
  ssize_t nb_send(const void* data, size_t len);
  ssize_t nb_recv(void* buf, size_t max_len);
  int native_fd() const noexcept { return fd_; }
  void close();

  bool is_open() const { return fd_ >= 0; }
  bool is_tls() const { return ssl_ != nullptr; }
  bool is_alive() const;
  const std::string& alpn() const { return alpn_; }
  const std::string& host() const { return host_; }
  uint16_t port() const { return port_; }
  std::chrono::steady_clock::time_point last_used() const { return last_used_; }
  void touch() { last_used_ = std::chrono::steady_clock::now(); }

  void set_io_timeout(int timeout_ms);
  static SSL_CTX* client_ssl_ctx();
  static SSL* create_client_ssl(int fd,
                                const std::string& host,
                                uint16_t port,
                                bool verify_tls,
                                bool* attempted_resumption_out = nullptr);
  static void evict_cached_session(const std::string& host, uint16_t port);
  static void clear_caches();

 private:
  static SSL_CTX* shared_ssl_ctx();

  int fd_ = -1;
  SSL* ssl_ = nullptr;
  std::string host_;
  uint16_t port_ = 0;
  std::string alpn_;
  std::chrono::steady_clock::time_point last_used_ = std::chrono::steady_clock::now();
};

class ConnectionPool {
 public:
  explicit ConnectionPool(size_t max_idle_conns = 48, int max_idle_seconds = 30)
      : max_idle_conns_(max_idle_conns), max_idle_seconds_(max_idle_seconds) {}

  std::unique_ptr<TlsSocket> acquire(const std::string& scheme,
                                     const std::string& host,
                                     uint16_t port,
                                     bool verify_tls = true);
  void release(const std::string& scheme,
               const std::string& host,
               uint16_t port,
               std::unique_ptr<TlsSocket> sock,
               bool verify_tls = true);
  void clear();

 private:
  using Key = std::tuple<std::string, std::string, uint16_t, bool>;
  size_t max_idle_conns_;
  int max_idle_seconds_;
  std::mutex mu_;
  std::map<Key, std::vector<std::unique_ptr<TlsSocket>>> pool_;
};

}  // namespace aib
