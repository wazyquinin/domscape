#pragma once

#include "core/cookies.hpp"
#include "core/security.hpp"
#include "core/types.hpp"
#include "net/tls_socket.hpp"

#include <cstdint>
#include <memory>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace aib {

// RFC 6455 frame helpers (reused by both WebSocketClient and native CDP server).
std::string ws_compute_accept_key(std::string_view client_key);

struct WsFrame {
  uint8_t opcode = 0;  // 0x0 cont, 0x1 text, 0x2 bin, 0x8 close, 0x9 ping, 0xA pong
  bool fin = true;
  std::string payload;
};

std::string ws_encode_frame(uint8_t opcode,
                            std::string_view payload,
                            bool mask,
                            bool fin = true);

enum class WsDecodeStatus : uint8_t { Incomplete, Ok, Error };

WsDecodeStatus ws_decode_frame(std::string& in_buf,
                               WsFrame& out,
                               size_t max_payload = 4u * 1024u * 1024u);

// Lightweight non-blocking RFC 6455 WebSocket client backed by TlsSocket (ws:// and wss://).
// Enforces SSRF, allowed_domains, and Egress DLP on both handshake and outbound messages.
class WebSocketClient {
 public:
  struct WsEvent {
    enum class Kind : uint8_t { Message, Close, Error };
    Kind kind = Kind::Message;
    bool binary = false;
    std::string data;
    int code = 1000;
  };

  WebSocketClient() = default;
  ~WebSocketClient() { close(1000, {}); }

  WebSocketClient(const WebSocketClient&) = delete;
  WebSocketClient& operator=(const WebSocketClient&) = delete;

  bool connect(const std::string& url,
               const std::string& origin,
               const std::vector<std::pair<std::string, std::string>>& extra_headers,
               const CookieJar& cookies,
               const BrowserConfig& cfg,
               const SecurityPolicy& policy,
               const std::vector<std::string>& allowed_domains,
               bool egress_dlp,
               std::string* err_out,
               const EgressDlpPolicy* dlp_policy = nullptr);

  bool send(std::string_view payload,
            bool binary,
            const SecurityPolicy& policy,
            const CookieJar& cookies,
            bool egress_dlp,
            std::string* err_out,
            const EgressDlpPolicy* dlp_policy = nullptr);

  void poll(std::vector<WsEvent>& out);
  void close(int code = 1000, std::string_view reason = {});
  bool is_open() const noexcept { return open_; }
  const std::string& url() const noexcept { return url_; }

 private:
  void flush_out();

  std::unique_ptr<TlsSocket> sock_;
  std::string url_;
  std::string in_buf_;
  std::string out_buf_;
  std::string frag_buf_;
  uint8_t frag_opcode_ = 0;
  bool frag_active_ = false;
  bool open_ = false;
  bool close_emitted_ = false;
};

}  // namespace aib
