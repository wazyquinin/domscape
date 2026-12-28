#pragma once

#include "core/cookies.hpp"
#include "core/security.hpp"
#include "core/site_isolation.hpp"
#include "core/types.hpp"

#include <map>
#include <memory>
#include <string>
#include <utility>
#include <vector>

namespace aib {

class VisualSession {
 public:
  static std::unique_ptr<VisualSession> open(
      const VisualSessionOptions& opts,
      const BrowserConfig& cfg,
      const SecurityPolicy& policy,
      GpuPreference default_gpu,
      const std::vector<Cookie>& cookies = {},
      const FirewallContext& firewall = {},
      const std::map<std::string, std::string>& local_storage = {},
      VisualActionResult* out_result = nullptr);

  ~VisualSession();
  VisualSession(const VisualSession&) = delete;
  VisualSession& operator=(const VisualSession&) = delete;

  VisualActionResult act(const VisualActionRequest& req);
  void export_state(std::vector<Cookie>& cookies_out,
                    std::map<std::string, std::string>& ls_out,
                    std::string& ls_origin_out);
  const std::string& gpu_selected() const;
  const std::string& gpu_device_name() const;

 private:
  struct Impl;
  explicit VisualSession(std::unique_ptr<Impl> impl);
  std::unique_ptr<Impl> impl_;
};

class VisualWorker {
 public:
  static ScreenshotResult capture(
      const ScreenshotOptions& opts,
      const BrowserConfig& cfg,
      const SecurityPolicy& policy,
      GpuPreference default_gpu,
      const std::vector<Cookie>& cookies = {},
      const FirewallContext& firewall = {},
      const std::map<std::string, std::string>& local_storage = {});

  static InteractiveLoginResult interactive_login(
      const InteractiveLoginOptions& opts,
      const BrowserConfig& cfg,
      const SecurityPolicy& policy,
      GpuPreference default_gpu,
      const std::vector<Cookie>& existing_cookies = {},
      const FirewallContext& firewall = {});
};

}  // namespace aib
