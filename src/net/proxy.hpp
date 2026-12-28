#pragma once

#include "core/types.hpp"
#include "core/url.hpp"

#include <cstdint>
#include <string>
#include <string_view>

namespace aib {

struct ProxySpec {
  enum class Kind { None, Http, Socks5, Socks5h };
  Kind kind = Kind::None;
  std::string host;
  uint16_t port = 0;
  std::string username;
  std::string password;

  bool active() const { return kind != Kind::None && !host.empty() && port > 0; }
  bool is_http() const { return kind == Kind::Http; }
  bool is_socks5() const { return kind == Kind::Socks5 || kind == Kind::Socks5h; }
  std::string key() const {
    return std::to_string(static_cast<int>(kind)) + ":" + host + ":" + std::to_string(port);
  }
};

// Parse http://, https://, socks5://, socks5h:// proxy URL (optional user:pass@)
ProxySpec parse_proxy_url(std::string_view url);

// Check if target host matches comma-separated no_proxy rules (suffix, IP, "*", or host:port)
bool host_bypasses_proxy(std::string_view host, uint16_t port, std::string_view no_proxy_list);

// Resolve effective proxy from BrowserConfig or env (DOMSCAPE_PROXY, HTTPS_PROXY, HTTP_PROXY, ALL_PROXY)
ProxySpec resolve_proxy_for_url(const std::string& cfg_proxy_url,
                                const std::string& cfg_no_proxy,
                                const ParsedUrl& target);

// Build "Proxy-Authorization: Basic <b64>\r\n" if proxy has credentials (empty otherwise)
std::string proxy_basic_auth_header(const ProxySpec& proxy);
std::string proxy_basic_auth_value(const ProxySpec& proxy);

// Blocking tunnel establishment helpers (used by TlsSocket::connect_via_proxy)
bool establish_http_connect_tunnel(int fd,
                                   const ProxySpec& proxy,
                                   const std::string& target_host,
                                   uint16_t target_port,
                                   int timeout_ms,
                                   std::string* err_out);

bool establish_socks5_tunnel(int fd,
                             const ProxySpec& proxy,
                             const std::string& target_host,
                             uint16_t target_port,
                             int timeout_ms,
                             std::string* err_out);

}  // namespace aib
