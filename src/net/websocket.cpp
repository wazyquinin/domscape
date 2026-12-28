#include "net/websocket.hpp"

#include "core/site_isolation.hpp"

#include "core/url.hpp"
#include "net/proxy.hpp"

#include <openssl/rand.h>
#include <openssl/sha.h>

#include <algorithm>
#include <cctype>
#include <cstring>

namespace aib {

namespace {

constexpr std::string_view kWsGuid = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
constexpr size_t kMaxWsMessageBytes = 4u * 1024u * 1024u;

std::string b64_encode(const uint8_t* data, size_t len) {
  static constexpr char kTab[] =
      "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
  std::string out;
  out.reserve(((len + 2) / 3) * 4);
  for (size_t i = 0; i < len; i += 3) {
    uint32_t v = static_cast<uint32_t>(data[i]) << 16;
    if (i + 1 < len) v |= static_cast<uint32_t>(data[i + 1]) << 8;
    if (i + 2 < len) v |= static_cast<uint32_t>(data[i + 2]);
    out.push_back(kTab[(v >> 18) & 0x3F]);
    out.push_back(kTab[(v >> 12) & 0x3F]);
    out.push_back(i + 1 < len ? kTab[(v >> 6) & 0x3F] : '=');
    out.push_back(i + 2 < len ? kTab[v & 0x3F] : '=');
  }
  return out;
}

std::string to_lower_ws(std::string_view s) {
  std::string out(s);
  std::transform(out.begin(), out.end(), out.begin(),
                 [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
  return out;
}

std::string_view trim_ws(std::string_view s) {
  while (!s.empty() && std::isspace(static_cast<unsigned char>(s.front()))) s.remove_prefix(1);
  while (!s.empty() && std::isspace(static_cast<unsigned char>(s.back()))) s.remove_suffix(1);
  return s;
}

std::string sanitize_ws_hdr(std::string_view s) {
  std::string out;
  out.reserve(s.size());
  for (unsigned char c : s) {
    if (c == '\r' || c == '\n' || c == '\0') continue;
    out.push_back(static_cast<char>(c));
  }
  return out;
}

}  // namespace

std::string ws_compute_accept_key(std::string_view client_key) {
  std::string combined;
  combined.reserve(client_key.size() + kWsGuid.size());
  combined.append(client_key);
  combined.append(kWsGuid);
  unsigned char digest[SHA_DIGEST_LENGTH];
  SHA1(reinterpret_cast<const unsigned char*>(combined.data()), combined.size(), digest);
  return b64_encode(digest, SHA_DIGEST_LENGTH);
}

std::string ws_encode_frame(uint8_t opcode,
                            std::string_view payload,
                            bool mask,
                            bool fin) {
  std::string out;
  out.reserve(payload.size() + 14);
  out.push_back(static_cast<char>((fin ? 0x80u : 0x00u) | (opcode & 0x0Fu)));

  uint8_t mask_bit = mask ? 0x80u : 0x00u;
  size_t len = payload.size();
  if (len <= 125) {
    out.push_back(static_cast<char>(mask_bit | static_cast<uint8_t>(len)));
  } else if (len <= 0xFFFFu) {
    out.push_back(static_cast<char>(mask_bit | 126u));
    out.push_back(static_cast<char>((len >> 8) & 0xFFu));
    out.push_back(static_cast<char>(len & 0xFFu));
  } else {
    out.push_back(static_cast<char>(mask_bit | 127u));
    uint64_t l64 = static_cast<uint64_t>(len);
    for (int shift = 56; shift >= 0; shift -= 8) {
      out.push_back(static_cast<char>((l64 >> shift) & 0xFFu));
    }
  }

  if (mask) {
    uint8_t mkey[4] = {};
    if (RAND_bytes(mkey, 4) != 1) {
      mkey[0] = 0x37;
      mkey[1] = 0xFA;
      mkey[2] = 0x21;
      mkey[3] = 0x3D;
    }
    out.append(reinterpret_cast<const char*>(mkey), 4);
    size_t base = out.size();
    out.resize(base + len);
    for (size_t i = 0; i < len; ++i) {
      out[base + i] = static_cast<char>(static_cast<uint8_t>(payload[i]) ^ mkey[i & 3u]);
    }
  } else if (len > 0) {
    out.append(payload.data(), len);
  }
  return out;
}

WsDecodeStatus ws_decode_frame(std::string& in_buf,
                               WsFrame& out,
                               size_t max_payload) {
  if (in_buf.size() < 2) return WsDecodeStatus::Incomplete;
  const auto* p = reinterpret_cast<const uint8_t*>(in_buf.data());
  bool fin = (p[0] & 0x80u) != 0;
  uint8_t opcode = p[0] & 0x0Fu;
  bool masked = (p[1] & 0x80u) != 0;
  uint64_t len = p[1] & 0x7Fu;
  size_t off = 2;

  if (len == 126) {
    if (in_buf.size() < off + 2) return WsDecodeStatus::Incomplete;
    len = (static_cast<uint64_t>(p[off]) << 8) | static_cast<uint64_t>(p[off + 1]);
    off += 2;
  } else if (len == 127) {
    if (in_buf.size() < off + 8) return WsDecodeStatus::Incomplete;
    len = 0;
    for (int i = 0; i < 8; ++i) len = (len << 8) | static_cast<uint64_t>(p[off + i]);
    if (len & (1ULL << 63)) return WsDecodeStatus::Error;
    off += 8;
  }

  if (len > max_payload) return WsDecodeStatus::Error;
  uint8_t mkey[4] = {};
  if (masked) {
    if (in_buf.size() < off + 4) return WsDecodeStatus::Incomplete;
    std::memcpy(mkey, p + off, 4);
    off += 4;
  }
  if (in_buf.size() < off + static_cast<size_t>(len)) return WsDecodeStatus::Incomplete;

  out.fin = fin;
  out.opcode = opcode;
  out.payload.resize(static_cast<size_t>(len));
  if (masked) {
    for (size_t i = 0; i < static_cast<size_t>(len); ++i) {
      out.payload[i] = static_cast<char>(p[off + i] ^ mkey[i & 3u]);
    }
  } else if (len > 0) {
    std::memcpy(out.payload.data(), p + off, static_cast<size_t>(len));
  }
  in_buf.erase(0, off + static_cast<size_t>(len));
  return WsDecodeStatus::Ok;
}

bool WebSocketClient::connect(const std::string& url,
                              const std::string& origin,
                              const std::vector<std::pair<std::string, std::string>>& extra_headers,
                              const CookieJar& cookies,
                              const BrowserConfig& cfg,
                              const SecurityPolicy& policy,
                              const std::vector<std::string>& allowed_domains,
                              bool egress_dlp,
                              std::string* err_out,
                              const EgressDlpPolicy* dlp_policy) {
  close(1000, {});
  auto pu = parse_url(url);
  if (!pu || (pu->scheme != "ws" && pu->scheme != "wss")) {
    if (err_out) *err_out = "invalid WebSocket URL: " + url;
    return false;
  }
  bool use_tls = (pu->scheme == "wss");
  uint16_t port = pu->port ? pu->port : (use_tls ? 443 : 80);

  std::string http_equiv = (use_tls ? "https://" : "http://") + pu->host_header() + pu->target;
  auto hpu = parse_url(http_equiv);
  if (!hpu) {
    if (err_out) *err_out = "invalid WebSocket target URL";
    return false;
  }
  auto pol = policy.check_url(*hpu, true);
  if (!pol.allowed) {
    if (err_out) *err_out = pol.reason;
    return false;
  }
  if (!allowed_domains.empty() && !SecurityPolicy::matches_domain_list_static(hpu->host, allowed_domains)) {
    if (err_out) *err_out = "blocked by allowed_domains policy: " + hpu->host;
    return false;
  }

  std::vector<std::pair<std::string, std::string>> hdrs = extra_headers;
  auto page = parse_url(origin);
  const bool cross_site = !origin.empty() && !(page && same_site(*page, *hpu));
  std::string ck = cookies.cookie_header_for(
      *hpu, true, cross_site ? CookieContext::CrossSite : CookieContext::SameSite);
  if (!ck.empty()) hdrs.emplace_back("Cookie", ck);
  if (!origin.empty()) hdrs.emplace_back("Origin", origin);

  if (egress_dlp) {
    auto dlp = SecurityPolicy::check_egress_dlp(*hpu, {}, hdrs, cookies.export_all(), dlp_policy);
    if (!dlp.allowed) {
      if (err_out) *err_out = "exfiltration_blocked: " + dlp.reason;
      return false;
    }
  }

  auto sock = std::make_unique<TlsSocket>();
  ProxySpec proxy = resolve_proxy_for_url(cfg.proxy_url, cfg.no_proxy, *hpu);
  std::string conn_err;
  bool connected = proxy.active()
                       ? sock->connect_via_proxy(proxy, hpu->host, port, use_tls,
                                                 cfg.connect_timeout_ms, cfg.request_timeout_ms,
                                                 true, &conn_err)
                       : sock->connect(hpu->host, port, use_tls,
                                       cfg.connect_timeout_ms, cfg.request_timeout_ms,
                                       true, &conn_err, true, policy.allow_localhost());
  if (!connected) {
    if (err_out) *err_out = conn_err.empty() ? "WebSocket connect failed" : conn_err;
    return false;
  }

  uint8_t key_raw[16] = {};
  if (RAND_bytes(key_raw, 16) != 1) {
    if (err_out) *err_out = "RAND_bytes failed";
    return false;
  }
  std::string ws_key = b64_encode(key_raw, 16);
  std::string expected_accept = ws_compute_accept_key(ws_key);

  std::string req;
  req.reserve(512);
  req += "GET " + pu->target + " HTTP/1.1\r\n";
  req += "Host: " + pu->host_header() + "\r\n";
  req += "Upgrade: websocket\r\n";
  req += "Connection: Upgrade\r\n";
  req += "Sec-WebSocket-Key: " + ws_key + "\r\n";
  req += "Sec-WebSocket-Version: 13\r\n";
  if (!cfg.user_agent.empty()) req += "User-Agent: " + sanitize_ws_hdr(cfg.user_agent) + "\r\n";
  for (const auto& [k, v] : hdrs) {
    std::string kl = to_lower_ws(k);
    if (kl == "host" || kl == "upgrade" || kl == "connection" ||
        kl == "sec-websocket-key" || kl == "sec-websocket-version") {
      continue;
    }
    req += sanitize_ws_hdr(k) + ": " + sanitize_ws_hdr(v) + "\r\n";
  }
  req += "\r\n";

  if (sock->send_all(req.data(), req.size(), cfg.request_timeout_ms) !=
      static_cast<ssize_t>(req.size())) {
    if (err_out) *err_out = "WebSocket handshake write failed";
    return false;
  }

  std::string hbuf;
  hbuf.reserve(1024);
  char tmp[1024];
  size_t hdr_end = std::string::npos;
  while (hdr_end == std::string::npos && hbuf.size() < 16384) {
    ssize_t n = sock->recv_some(tmp, sizeof(tmp), cfg.request_timeout_ms);
    if (n <= 0) {
      if (err_out) *err_out = "WebSocket handshake read failed";
      return false;
    }
    hbuf.append(tmp, static_cast<size_t>(n));
    hdr_end = hbuf.find("\r\n\r\n");
  }
  if (hdr_end == std::string::npos) {
    if (err_out) *err_out = "WebSocket handshake header too large";
    return false;
  }

  std::string_view hdr_view(hbuf.data(), hdr_end);
  size_t first_eol = hdr_view.find("\r\n");
  std::string_view status_line = (first_eol == std::string_view::npos) ? hdr_view : hdr_view.substr(0, first_eol);
  if (status_line.find(" 101 ") == std::string_view::npos && !status_line.ends_with(" 101")) {
    if (err_out) *err_out = "WebSocket upgrade rejected: " + std::string(status_line);
    return false;
  }

  std::string accept_val;
  if (first_eol != std::string_view::npos) {
    size_t pos = first_eol + 2;
    while (pos < hdr_view.size()) {
      size_t eol = hdr_view.find("\r\n", pos);
      std::string_view line = (eol == std::string_view::npos) ? hdr_view.substr(pos) : hdr_view.substr(pos, eol - pos);
      if (size_t col = line.find(':'); col != std::string_view::npos) {
        if (to_lower_ws(trim_ws(line.substr(0, col))) == "sec-websocket-accept") {
          accept_val = std::string(trim_ws(line.substr(col + 1)));
        }
      }
      if (eol == std::string_view::npos) break;
      pos = eol + 2;
    }
  }
  if (accept_val != expected_accept) {
    if (err_out) *err_out = "WebSocket Sec-WebSocket-Accept mismatch";
    return false;
  }

  if (!sock->set_nonblocking(true)) {
    if (err_out) *err_out = "WebSocket failed to enable non-blocking mode";
    return false;
  }

  in_buf_ = hbuf.substr(hdr_end + 4);
  out_buf_.clear();
  frag_buf_.clear();
  frag_active_ = false;
  close_emitted_ = false;
  url_ = url;
  sock_ = std::move(sock);
  open_ = true;
  return true;
}

bool WebSocketClient::send(std::string_view payload,
                           bool binary,
                           const SecurityPolicy& policy,
                           const CookieJar& cookies,
                           bool egress_dlp,
                           std::string* err_out,
                           const EgressDlpPolicy* dlp_policy) {
  (void)policy;
  if (!open_ || !sock_) {
    if (err_out) *err_out = "WebSocket is not open";
    return false;
  }
  if (egress_dlp && !payload.empty()) {
    auto pu = parse_url(url_);
    std::string http_equiv = pu ? ((pu->scheme == "wss" ? "https://" : "http://") + pu->host_header() + pu->target)
                                : std::string("http://localhost/");
    auto hpu = parse_url(http_equiv);
    if (hpu) {
      auto dlp = SecurityPolicy::check_egress_dlp(*hpu, payload, {}, cookies.export_all(), dlp_policy);
      if (!dlp.allowed) {
        if (err_out) *err_out = "exfiltration_blocked: " + dlp.reason;
        return false;
      }
    }
  }
  out_buf_ += ws_encode_frame(binary ? 0x2u : 0x1u, payload, /*mask=*/true, /*fin=*/true);
  flush_out();
  return true;
}

void WebSocketClient::flush_out() {
  if (!sock_ || out_buf_.empty()) return;
  size_t off = 0;
  while (off < out_buf_.size()) {
    ssize_t n = sock_->nb_send(out_buf_.data() + off, out_buf_.size() - off);
    if (n > 0) {
      off += static_cast<size_t>(n);
    } else if (n == -2) {
      break;
    } else {
      open_ = false;
      sock_->close();
      sock_.reset();
      out_buf_.clear();
      return;
    }
  }
  if (off > 0) out_buf_.erase(0, off);
}

void WebSocketClient::poll(std::vector<WsEvent>& out) {
  if (!sock_) return;
  flush_out();
  if (!sock_) {
    if (!close_emitted_) {
      close_emitted_ = true;
      out.push_back({WsEvent::Kind::Close, false, "connection lost", 1006});
    }
    return;
  }

  char buf[4096];
  bool saw_eof = false;
  bool saw_err = false;
  for (int i = 0; i < 16; ++i) {
    ssize_t n = sock_->nb_recv(buf, sizeof(buf));
    if (n > 0) {
      in_buf_.append(buf, static_cast<size_t>(n));
      if (in_buf_.size() > kMaxWsMessageBytes + 1024) {
        saw_err = true;
        break;
      }
    } else if (n == 0) {
      saw_eof = true;
      break;
    } else if (n == -2) {
      break;
    } else {
      saw_err = true;
      break;
    }
  }

  WsFrame frame;
  while (true) {
    WsDecodeStatus st = ws_decode_frame(in_buf_, frame, kMaxWsMessageBytes);
    if (st == WsDecodeStatus::Incomplete) break;
    if (st == WsDecodeStatus::Error) {
      saw_err = true;
      break;
    }
    if (frame.opcode == 0x9u) {  // Ping -> auto Pong
      out_buf_ += ws_encode_frame(0xAu, frame.payload, /*mask=*/true, /*fin=*/true);
      flush_out();
    } else if (frame.opcode == 0xAu) {
      // Pong ignored
    } else if (frame.opcode == 0x8u) {  // Close
      int code = 1000;
      std::string reason;
      if (frame.payload.size() >= 2) {
        code = (static_cast<uint8_t>(frame.payload[0]) << 8) |
               static_cast<uint8_t>(frame.payload[1]);
        reason = frame.payload.substr(2);
      }
      open_ = false;
      sock_->close();
      sock_.reset();
      if (!close_emitted_) {
        close_emitted_ = true;
        out.push_back({WsEvent::Kind::Close, false, std::move(reason), code});
      }
      return;
    } else if (frame.opcode == 0x1u || frame.opcode == 0x2u) {
      if (frame.fin) {
        out.push_back({WsEvent::Kind::Message, frame.opcode == 0x2u, std::move(frame.payload), 1000});
      } else {
        frag_active_ = true;
        frag_opcode_ = frame.opcode;
        frag_buf_ = std::move(frame.payload);
      }
    } else if (frame.opcode == 0x0u && frag_active_) {
      if (frag_buf_.size() + frame.payload.size() > kMaxWsMessageBytes) {
        saw_err = true;
        break;
      }
      frag_buf_ += frame.payload;
      if (frame.fin) {
        out.push_back({WsEvent::Kind::Message, frag_opcode_ == 0x2u, std::move(frag_buf_), 1000});
        frag_buf_.clear();
        frag_active_ = false;
      }
    }
  }

  if (saw_err || saw_eof) {
    open_ = false;
    sock_->close();
    sock_.reset();
    if (!close_emitted_) {
      close_emitted_ = true;
      if (saw_err) out.push_back({WsEvent::Kind::Error, false, "WebSocket error", 1006});
      out.push_back({WsEvent::Kind::Close, false, saw_err ? "error" : "eof", saw_err ? 1006 : 1000});
    }
  }
}

void WebSocketClient::close(int code, std::string_view reason) {
  if (open_ && sock_) {
    std::string payload;
    payload.push_back(static_cast<char>((code >> 8) & 0xFF));
    payload.push_back(static_cast<char>(code & 0xFF));
    if (!reason.empty()) payload.append(reason.data(), std::min<size_t>(reason.size(), 123));
    out_buf_ += ws_encode_frame(0x8u, payload, /*mask=*/true, /*fin=*/true);
    flush_out();
  }
  open_ = false;
  if (sock_) {
    sock_->close();
    sock_.reset();
  }
  in_buf_.clear();
  out_buf_.clear();
  frag_buf_.clear();
  frag_active_ = false;
}

}  // namespace aib
