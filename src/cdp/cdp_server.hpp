#pragma once

#include "engine/browser_engine.hpp"

#include <atomic>
#include <cstdint>
#include <string>

namespace aib {

struct CdpServerConfig {
  std::string host = "127.0.0.1";
  uint16_t port = 9222;  // 0 = OS-assigned ephemeral port
  bool print_ready_line = false;
  std::string token;  // required from every client when set, and always needed off loopback
};

// Lightweight native Chrome DevTools Protocol (CDP) HTTP + RFC 6455 WebSocket server.
// Binds strictly to loopback by default and multiplexes flat Target sessionIds onto
// zero-pixel native AiTab instances (Playwright / Puppeteer / chromedp compatible).
class CdpServer {
 public:
  explicit CdpServer(BrowserEngine& engine, CdpServerConfig cfg = {});
  ~CdpServer();

  CdpServer(const CdpServer&) = delete;
  CdpServer& operator=(const CdpServer&) = delete;

  bool start(std::string* err_out = nullptr);
  int run();
  void stop();

  uint16_t bound_port() const noexcept { return bound_port_; }
  std::string ws_browser_url() const;

 private:
  void close_fds() noexcept;

  BrowserEngine& engine_;
  CdpServerConfig cfg_;
  int listen_fd_ = -1;
  int wake_r_ = -1;
  int wake_w_ = -1;
  uint16_t bound_port_ = 0;
  std::atomic<bool> stop_flag_{false};
};

}  // namespace aib
