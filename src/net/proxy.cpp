#include "net/proxy.hpp"

#include <arpa/inet.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

#include <algorithm>
#include <cctype>
#include <cerrno>
#include <cstdlib>
#include <cstring>

namespace aib {

namespace {

std::string to_lower_px(std::string_view s) {
  std::string out(s);
  std::transform(out.begin(), out.end(), out.begin(),
                 [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
  return out;
}

std::string_view trim_px(std::string_view s) {
  while (!s.empty() && std::isspace(static_cast<unsigned char>(s.front()))) s.remove_prefix(1);
  while (!s.empty() && std::isspace(static_cast<unsigned char>(s.back()))) s.remove_suffix(1);
  return s;
}

std::string base64_encode(std::string_view in) {
  static constexpr char kTbl[] =
      "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
  std::string out;
  out.reserve(((in.size() + 2) / 3) * 4);
  uint32_t val = 0;
  int valb = -6;
  for (unsigned char c : in) {
    val = (val << 8) + c;
    valb += 8;
    while (valb >= 0) {
      out.push_back(kTbl[(val >> valb) & 0x3F]);
      valb -= 6;
    }
  }
  if (valb > -6) out.push_back(kTbl[((val << 8) >> (valb + 8)) & 0x3F]);
  while (out.size() % 4) out.push_back('=');
  return out;
}

bool wait_rw(int fd, short ev, int timeout_ms) {
  struct pollfd pfd{fd, ev, 0};
  while (true) {
    int rc = ::poll(&pfd, 1, timeout_ms);
    if (rc < 0 && errno == EINTR) continue;
    return rc > 0 && (pfd.revents & (ev | POLLERR | POLLHUP));
  }
}

bool send_raw_all(int fd, const void* data, size_t len, int timeout_ms) {
  const uint8_t* p = static_cast<const uint8_t*>(data);
  size_t off = 0;
  while (off < len) {
    if (!wait_rw(fd, POLLOUT, timeout_ms)) return false;
    ssize_t n = ::send(fd, p + off, len - off, MSG_NOSIGNAL);
    if (n < 0) {
      if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) continue;
      return false;
    }
    if (n == 0) return false;
    off += static_cast<size_t>(n);
  }
  return true;
}

bool recv_raw_exact(int fd, uint8_t* buf, size_t len, int timeout_ms) {
  size_t off = 0;
  while (off < len) {
    if (!wait_rw(fd, POLLIN, timeout_ms)) return false;
    ssize_t n = ::recv(fd, buf + off, len - off, 0);
    if (n < 0) {
      if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) continue;
      return false;
    }
    if (n == 0) return false;
    off += static_cast<size_t>(n);
  }
  return true;
}

std::string url_decode_simple(std::string_view s) {
  std::string out;
  out.reserve(s.size());
  for (size_t i = 0; i < s.size(); ++i) {
    if (s[i] == '%' && i + 2 < s.size()) {
      auto hex = [](char c) -> int {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        if (c >= 'A' && c <= 'F') return c - 'A' + 10;
        return -1;
      };
      int hi = hex(s[i + 1]), lo = hex(s[i + 2]);
      if (hi >= 0 && lo >= 0) {
        out.push_back(static_cast<char>((hi << 4) | lo));
        i += 2;
        continue;
      }
    }
    out.push_back(s[i]);
  }
  return out;
}

std::string get_env_str(const char* name) {
  const char* v = std::getenv(name);
  return (v && *v) ? std::string(v) : std::string();
}

}  // namespace

ProxySpec parse_proxy_url(std::string_view raw) {
  ProxySpec ps;
  raw = trim_px(raw);
  if (raw.empty()) return ps;

  size_t scheme_end = raw.find("://");
  std::string scheme = "http";
  std::string_view rest = raw;
  if (scheme_end != std::string_view::npos) {
    scheme = to_lower_px(raw.substr(0, scheme_end));
    rest = raw.substr(scheme_end + 3);
  }
  if (scheme == "http" || scheme == "https") {
    ps.kind = ProxySpec::Kind::Http;
    ps.port = 8080;
  } else if (scheme == "socks5") {
    ps.kind = ProxySpec::Kind::Socks5;
    ps.port = 1080;
  } else if (scheme == "socks5h") {
    ps.kind = ProxySpec::Kind::Socks5h;
    ps.port = 1080;
  } else {
    return ProxySpec{};
  }

  // Strip any trailing path
  size_t slash = rest.find('/');
  if (slash != std::string_view::npos) rest = rest.substr(0, slash);

  // Optional user:pass@
  size_t at = rest.rfind('@');
  if (at != std::string_view::npos) {
    std::string_view auth = rest.substr(0, at);
    rest = rest.substr(at + 1);
    size_t col = auth.find(':');
    if (col != std::string_view::npos) {
      ps.username = url_decode_simple(auth.substr(0, col));
      ps.password = url_decode_simple(auth.substr(col + 1));
    } else {
      ps.username = url_decode_simple(auth);
    }
  }

  if (rest.empty()) return ProxySpec{};
  if (rest.front() == '[') {
    size_t rb = rest.find(']');
    if (rb == std::string_view::npos) return ProxySpec{};
    ps.host = std::string(rest.substr(1, rb - 1));
    if (rb + 1 < rest.size() && rest[rb + 1] == ':') {
      int p = std::atoi(std::string(rest.substr(rb + 2)).c_str());
      if (p > 0 && p <= 65535) ps.port = static_cast<uint16_t>(p);
    }
  } else {
    size_t col = rest.rfind(':');
    if (col != std::string_view::npos) {
      ps.host = std::string(rest.substr(0, col));
      int p = std::atoi(std::string(rest.substr(col + 1)).c_str());
      if (p > 0 && p <= 65535) ps.port = static_cast<uint16_t>(p);
    } else {
      ps.host = std::string(rest);
    }
  }
  return ps.active() ? ps : ProxySpec{};
}

bool host_bypasses_proxy(std::string_view host, uint16_t port, std::string_view no_proxy_list) {
  if (no_proxy_list.empty()) return false;
  std::string h = to_lower_px(host);
  size_t pos = 0;
  while (pos < no_proxy_list.size()) {
    size_t comma = no_proxy_list.find(',', pos);
    if (comma == std::string_view::npos) comma = no_proxy_list.size();
    std::string_view item = trim_px(no_proxy_list.substr(pos, comma - pos));
    pos = comma + 1;
    if (item.empty()) continue;
    if (item == "*") return true;
    std::string pat = to_lower_px(item);
    uint16_t pat_port = 0;
    if (size_t col = pat.rfind(':'); col != std::string::npos && pat.find(':') == col) {
      int p = std::atoi(pat.substr(col + 1).c_str());
      if (p > 0 && p <= 65535) {
        pat_port = static_cast<uint16_t>(p);
        pat.resize(col);
      }
    }
    if (pat_port != 0 && pat_port != port) continue;
    if (!pat.empty() && pat.front() == '.') pat.erase(pat.begin());
    if (h == pat) return true;
    if (h.size() > pat.size() && h.ends_with(pat) && h[h.size() - pat.size() - 1] == '.') {
      return true;
    }
  }
  return false;
}

ProxySpec resolve_proxy_for_url(const std::string& cfg_proxy_url,
                                const std::string& cfg_no_proxy,
                                const ParsedUrl& target) {
  std::string np = cfg_no_proxy;
  if (np.empty()) np = get_env_str("NO_PROXY");
  if (np.empty()) np = get_env_str("no_proxy");
  if (host_bypasses_proxy(target.host, target.port, np)) return ProxySpec{};

  std::string p_url = cfg_proxy_url;
  if (p_url.empty()) p_url = get_env_str("DOMSCAPE_PROXY");
  if (p_url.empty()) {
    if (target.is_secure()) {
      p_url = get_env_str("HTTPS_PROXY");
      if (p_url.empty()) p_url = get_env_str("https_proxy");
    } else {
      p_url = get_env_str("HTTP_PROXY");
      if (p_url.empty()) p_url = get_env_str("http_proxy");
    }
  }
  if (p_url.empty()) p_url = get_env_str("ALL_PROXY");
  if (p_url.empty()) p_url = get_env_str("all_proxy");
  return parse_proxy_url(p_url);
}

std::string proxy_basic_auth_value(const ProxySpec& proxy) {
  if (proxy.username.empty() && proxy.password.empty()) return {};
  return "Basic " + base64_encode(proxy.username + ":" + proxy.password);
}

std::string proxy_basic_auth_header(const ProxySpec& proxy) {
  std::string v = proxy_basic_auth_value(proxy);
  return v.empty() ? std::string() : ("Proxy-Authorization: " + v + "\r\n");
}

bool establish_http_connect_tunnel(int fd,
                                   const ProxySpec& proxy,
                                   const std::string& target_host,
                                   uint16_t target_port,
                                   int timeout_ms,
                                   std::string* err_out) {
  std::string req = "CONNECT " + target_host + ":" + std::to_string(target_port) +
                    " HTTP/1.1\r\nHost: " + target_host + ":" + std::to_string(target_port) +
                    "\r\n" + proxy_basic_auth_header(proxy) + "\r\n";
  if (!send_raw_all(fd, req.data(), req.size(), timeout_ms)) {
    if (err_out) *err_out = "proxy CONNECT send failed";
    return false;
  }
  std::string resp;
  resp.reserve(512);
  char ch[1024];
  while (resp.find("\r\n\r\n") == std::string::npos) {
    if (!wait_rw(fd, POLLIN, timeout_ms)) {
      if (err_out) *err_out = "proxy CONNECT timeout";
      return false;
    }
    ssize_t n = ::recv(fd, ch, sizeof(ch), 0);
    if (n <= 0) {
      if (err_out) *err_out = "proxy CONNECT closed early";
      return false;
    }
    resp.append(ch, static_cast<size_t>(n));
    if (resp.size() > 16384) {
      if (err_out) *err_out = "proxy CONNECT headers too large";
      return false;
    }
  }
  size_t sp = resp.find(' ');
  int code = (sp != std::string::npos) ? std::atoi(resp.c_str() + sp + 1) : 0;
  if (code < 200 || code >= 300) {
    if (err_out) *err_out = "proxy CONNECT rejected with HTTP " + std::to_string(code);
    return false;
  }
  return true;
}

bool establish_socks5_tunnel(int fd,
                             const ProxySpec& proxy,
                             const std::string& target_host,
                             uint16_t target_port,
                             int timeout_ms,
                             std::string* err_out) {
  bool has_auth = !proxy.username.empty() || !proxy.password.empty();
  uint8_t greet[4] = {0x05, static_cast<uint8_t>(has_auth ? 2 : 1), 0x00, 0x02};
  size_t glen = has_auth ? 4 : 3;
  if (!send_raw_all(fd, greet, glen, timeout_ms)) {
    if (err_out) *err_out = "SOCKS5 greeting send failed";
    return false;
  }
  uint8_t gresp[2] = {};
  if (!recv_raw_exact(fd, gresp, 2, timeout_ms) || gresp[0] != 0x05) {
    if (err_out) *err_out = "SOCKS5 invalid greeting response";
    return false;
  }
  if (gresp[1] == 0x02) {
    if (proxy.username.size() > 255 || proxy.password.size() > 255) {
      if (err_out) *err_out = "SOCKS5 credentials too long";
      return false;
    }
    std::string auth;
    auth.push_back(0x01);
    auth.push_back(static_cast<char>(proxy.username.size()));
    auth += proxy.username;
    auth.push_back(static_cast<char>(proxy.password.size()));
    auth += proxy.password;
    if (!send_raw_all(fd, auth.data(), auth.size(), timeout_ms)) {
      if (err_out) *err_out = "SOCKS5 auth send failed";
      return false;
    }
    uint8_t aresp[2] = {};
    if (!recv_raw_exact(fd, aresp, 2, timeout_ms) || aresp[1] != 0x00) {
      if (err_out) *err_out = "SOCKS5 authentication failed";
      return false;
    }
  } else if (gresp[1] != 0x00) {
    if (err_out) *err_out = "SOCKS5 no acceptable auth method";
    return false;
  }

  std::vector<uint8_t> req;
  req.push_back(0x05);
  req.push_back(0x01);  // CONNECT
  req.push_back(0x00);
  struct in_addr v4{};
  struct in6_addr v6{};
  if (inet_pton(AF_INET, target_host.c_str(), &v4) == 1) {
    req.push_back(0x01);
    const uint8_t* p = reinterpret_cast<const uint8_t*>(&v4);
    req.insert(req.end(), p, p + 4);
  } else if (inet_pton(AF_INET6, target_host.c_str(), &v6) == 1) {
    req.push_back(0x04);
    const uint8_t* p = reinterpret_cast<const uint8_t*>(&v6);
    req.insert(req.end(), p, p + 16);
  } else {
    if (target_host.size() > 255) {
      if (err_out) *err_out = "SOCKS5 target hostname too long";
      return false;
    }
    req.push_back(0x03);
    req.push_back(static_cast<uint8_t>(target_host.size()));
    req.insert(req.end(), target_host.begin(), target_host.end());
  }
  req.push_back(static_cast<uint8_t>((target_port >> 8) & 0xFF));
  req.push_back(static_cast<uint8_t>(target_port & 0xFF));

  if (!send_raw_all(fd, req.data(), req.size(), timeout_ms)) {
    if (err_out) *err_out = "SOCKS5 CONNECT send failed";
    return false;
  }
  uint8_t rhead[4] = {};
  if (!recv_raw_exact(fd, rhead, 4, timeout_ms) || rhead[0] != 0x05) {
    if (err_out) *err_out = "SOCKS5 invalid CONNECT reply";
    return false;
  }
  if (rhead[1] != 0x00) {
    if (err_out) *err_out = "SOCKS5 CONNECT failed with code " + std::to_string(rhead[1]);
    return false;
  }
  size_t skip = 0;
  if (rhead[3] == 0x01) skip = 6;
  else if (rhead[3] == 0x04) skip = 18;
  else if (rhead[3] == 0x03) {
    uint8_t lenb = 0;
    if (!recv_raw_exact(fd, &lenb, 1, timeout_ms)) return false;
    skip = static_cast<size_t>(lenb) + 2;
  } else {
    if (err_out) *err_out = "SOCKS5 unknown reply ATYP";
    return false;
  }
  std::vector<uint8_t> drain(skip);
  if (!recv_raw_exact(fd, drain.data(), drain.size(), timeout_ms)) {
    if (err_out) *err_out = "SOCKS5 truncated reply";
    return false;
  }
  return true;
}

}  // namespace aib
