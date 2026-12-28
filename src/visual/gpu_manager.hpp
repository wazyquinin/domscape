#pragma once

#include "core/json.hpp"
#include "core/types.hpp"

#include <string>
#include <utility>
#include <vector>

namespace aib {

struct GpuDeviceInfo {
  std::string vendor;       // "nvidia", "amd", "intel", "cpu"
  std::string card_name;    // e.g. "card0"
  std::string pci_slot;     // e.g. "0000:04:00.0"
  std::string pci_id;       // e.g. "10DE:2D98"
  std::string driver;       // e.g. "nvidia", "amdgpu", "i915", "xe", "swiftshader"
  std::string model_name;
  std::string vulkan_icd_path;
  std::string egl_vendor_path;
  bool hardware_accelerated = false;
};

struct GpuLaunchSpec {
  bool ok = false;
  std::string error;
  std::string selected_vendor;
  std::string device_name;
  std::string backend;  // "vulkan" or "swiftshader"
  std::vector<std::pair<std::string, std::string>> env_overrides;
  std::vector<std::string> chrome_flags;
};

class GpuManager {
 public:
  static std::vector<GpuDeviceInfo> detect_gpus();
  static GpuLaunchSpec build_launch_spec(GpuPreference pref,
                                         const std::vector<GpuDeviceInfo>& gpus);
  static std::string find_browser_binary();
  static std::string find_cloudflared_binary();
  static Json to_json(GpuPreference default_gpu,
                      const std::vector<GpuDeviceInfo>& gpus,
                      const std::string& browser_bin);
  static std::string format_summary(GpuPreference default_gpu,
                                    const std::vector<GpuDeviceInfo>& gpus,
                                    const std::string& browser_bin);
};

}  // namespace aib
