#include "visual/gpu_manager.hpp"

#include <algorithm>
#include <cctype>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <sstream>
#include <unistd.h>

namespace fs = std::filesystem;

namespace aib {
namespace {

std::string to_lower(std::string_view s) {
  std::string out;
  out.reserve(s.size());
  for (char c : s) {
    out.push_back(static_cast<char>(std::tolower(static_cast<unsigned char>(c))));
  }
  return out;
}

std::string trim(std::string_view s) {
  while (!s.empty() && std::isspace(static_cast<unsigned char>(s.front()))) s.remove_prefix(1);
  while (!s.empty() && std::isspace(static_cast<unsigned char>(s.back()))) s.remove_suffix(1);
  return std::string(s);
}

std::string read_small_file(const fs::path& p) {
  std::ifstream ifs(p);
  if (!ifs.is_open()) return {};
  std::string line;
  std::getline(ifs, line);
  return trim(line);
}

std::string find_first_existing(const std::vector<std::string>& dirs,
                                const std::vector<std::string>& names) {
  for (const auto& dir : dirs) {
    for (const auto& name : names) {
      fs::path p = fs::path(dir) / name;
      std::error_code ec;
      if (fs::is_regular_file(p, ec)) return p.string();
    }
  }
  return {};
}

std::string find_egl_vendor(const std::string& needle) {
  const std::vector<std::string> dirs = {"/usr/share/glvnd/egl_vendor.d", "/etc/glvnd/egl_vendor.d"};
  std::vector<std::string> matches;
  for (const auto& dir : dirs) {
    std::error_code ec;
    if (!fs::is_directory(dir, ec)) continue;
    for (const auto& entry : fs::directory_iterator(dir, ec)) {
      if (ec) break;
      if (!entry.is_regular_file(ec)) continue;
      std::string fname = to_lower(entry.path().filename().string());
      if (fname.ends_with(".json") && fname.find(needle) != std::string::npos) {
        matches.push_back(entry.path().string());
      }
    }
  }
  std::sort(matches.begin(), matches.end());
  return matches.empty() ? std::string{} : matches.front();
}

std::string find_vulkan_icd(const std::string& vendor) {
  const std::vector<std::string> dirs = {"/usr/share/vulkan/icd.d", "/etc/vulkan/icd.d"};
  if (vendor == "nvidia") {
    return find_first_existing(dirs, {"nvidia_icd.x86_64.json", "nvidia_icd.json"});
  }
  if (vendor == "amd") {
    return find_first_existing(dirs, {"radeon_icd.x86_64.json", "radeon_icd.json"});
  }
  if (vendor == "intel") {
    return find_first_existing(
        dirs, {"intel_icd.x86_64.json", "intel_hasvk_icd.x86_64.json", "intel_icd.json"});
  }
  return {};
}

std::string read_nvidia_model(const std::string& pci_slot) {
  if (pci_slot.empty()) return {};
  fs::path p = fs::path("/proc/driver/nvidia/gpus") / pci_slot / "information";
  std::ifstream ifs(p);
  if (!ifs.is_open()) return {};
  std::string line;
  while (std::getline(ifs, line)) {
    if (line.starts_with("Model:")) {
      return trim(std::string_view(line).substr(6));
    }
  }
  return {};
}

std::string format_dri_prime_pci(const std::string& pci_slot) {
  if (pci_slot.empty()) return "1";
  std::string out = "pci-";
  out.reserve(4 + pci_slot.size());
  for (char c : pci_slot) {
    out.push_back((c == ':' || c == '.') ? '_' : c);
  }
  return out;
}

bool is_card_name(std::string_view name) {
  if (!name.starts_with("card") || name.size() <= 4) return false;
  for (size_t i = 4; i < name.size(); ++i) {
    if (!std::isdigit(static_cast<unsigned char>(name[i]))) return false;
  }
  return true;
}

std::string vendor_from_hex(std::string_view hex) {
  std::string lc = to_lower(hex);
  if (lc == "0x10de") return "nvidia";
  if (lc == "0x1002") return "amd";
  if (lc == "0x8086") return "intel";
  return {};
}

std::vector<std::pair<std::string, std::string>> build_vulkan_env(const GpuDeviceInfo& gpu) {
  std::vector<std::pair<std::string, std::string>> env;
  if (!gpu.vulkan_icd_path.empty()) {
    env.emplace_back("VK_DRIVER_FILES", gpu.vulkan_icd_path);
    env.emplace_back("VK_ICD_FILENAMES", gpu.vulkan_icd_path);
  }
  if (!gpu.egl_vendor_path.empty()) {
    env.emplace_back("__EGL_VENDOR_LIBRARY_FILENAMES", gpu.egl_vendor_path);
  }
  if (gpu.vendor == "nvidia") {
    env.emplace_back("__NV_PRIME_RENDER_OFFLOAD", "1");
    env.emplace_back("__GLX_VENDOR_LIBRARY_NAME", "nvidia");
  } else if (gpu.vendor == "amd" || gpu.vendor == "intel") {
    env.emplace_back("DRI_PRIME", format_dri_prime_pci(gpu.pci_slot));
  }
  return env;
}

std::vector<std::string> build_vulkan_flags() {
  return {
      "--use-gl=angle",
      "--use-angle=vulkan",
      "--enable-features=Vulkan",
      "--ignore-gpu-blocklist",
  };
}

std::string available_vendors_list(const std::vector<GpuDeviceInfo>& gpus) {
  std::string out;
  for (size_t i = 0; i < gpus.size(); ++i) {
    if (i > 0) out += ", ";
    out += gpus[i].vendor;
  }
  return out;
}

}  // namespace

std::vector<GpuDeviceInfo> GpuManager::detect_gpus() {
  std::vector<GpuDeviceInfo> gpus;
  const fs::path drm_root("/sys/class/drm");
  std::error_code ec;
  if (fs::is_directory(drm_root, ec)) {
    std::vector<fs::path> cards;
    for (const auto& entry : fs::directory_iterator(drm_root, ec)) {
      if (ec) break;
      std::string name = entry.path().filename().string();
      if (is_card_name(name)) cards.push_back(entry.path());
    }
    std::sort(cards.begin(), cards.end());

    for (const auto& card_path : cards) {
      fs::path dev = card_path / "device";
      std::string vendor_hex = read_small_file(dev / "vendor");
      std::string vendor = vendor_from_hex(vendor_hex);
      if (vendor.empty()) continue;

      GpuDeviceInfo info;
      info.vendor = vendor;
      info.card_name = card_path.filename().string();
      info.hardware_accelerated = true;

      std::ifstream uevent(dev / "uevent");
      std::string line;
      while (std::getline(uevent, line)) {
        if (line.starts_with("DRIVER=")) {
          info.driver = trim(std::string_view(line).substr(7));
        } else if (line.starts_with("PCI_SLOT_NAME=")) {
          info.pci_slot = trim(std::string_view(line).substr(14));
        } else if (line.starts_with("PCI_ID=")) {
          info.pci_id = trim(std::string_view(line).substr(7));
        }
      }

      if (vendor == "nvidia") {
        info.model_name = read_nvidia_model(info.pci_slot);
        if (info.model_name.empty()) {
          info.model_name = "NVIDIA GPU" + (info.pci_id.empty() ? "" : (" (" + info.pci_id + ")"));
        }
        info.egl_vendor_path = find_egl_vendor("nvidia");
      } else {
        info.model_name = read_small_file(dev / "product_name");
        if (info.model_name.empty()) {
          std::string base = (vendor == "amd") ? "AMD Radeon GPU" : "Intel GPU";
          info.model_name = base + (info.pci_id.empty() ? "" : (" (" + info.pci_id + ")"));
        }
        info.egl_vendor_path = find_egl_vendor("mesa");
      }
      info.vulkan_icd_path = find_vulkan_icd(vendor);
      gpus.push_back(std::move(info));
    }
  }

  GpuDeviceInfo cpu;
  cpu.vendor = "cpu";
  cpu.driver = "swiftshader";
  cpu.model_name = "SwiftShader Software WebGL";
  cpu.hardware_accelerated = false;
  gpus.push_back(std::move(cpu));
  return gpus;
}

GpuLaunchSpec GpuManager::build_launch_spec(GpuPreference pref,
                                            const std::vector<GpuDeviceInfo>& gpus) {
  GpuLaunchSpec spec;

  auto find_vendor = [&](std::string_view v) -> const GpuDeviceInfo* {
    for (const auto& g : gpus) {
      if (g.vendor == v) return &g;
    }
    return nullptr;
  };

  auto fill_hw = [&](const GpuDeviceInfo& g) {
    spec.ok = true;
    spec.selected_vendor = g.vendor;
    spec.device_name = g.model_name;
    spec.backend = "vulkan";
    spec.env_overrides = build_vulkan_env(g);
    spec.chrome_flags = build_vulkan_flags();
  };

  auto fill_cpu = [&]() {
    spec.ok = true;
    spec.selected_vendor = "cpu";
    spec.device_name = "SwiftShader Software WebGL";
    spec.backend = "swiftshader";
    spec.chrome_flags = {
        "--use-gl=angle",
        "--use-angle=swiftshader",
        "--enable-unsafe-swiftshader",
    };
  };

  if (pref == GpuPreference::Cpu) {
    fill_cpu();
    return spec;
  }

  if (pref == GpuPreference::Auto) {
    if (const auto* amd = find_vendor("amd"); amd && !amd->vulkan_icd_path.empty()) {
      fill_hw(*amd);
      return spec;
    }
    if (const auto* intel = find_vendor("intel"); intel && !intel->vulkan_icd_path.empty()) {
      fill_hw(*intel);
      return spec;
    }
    if (const auto* nv = find_vendor("nvidia"); nv && !nv->vulkan_icd_path.empty()) {
      fill_hw(*nv);
      return spec;
    }
    fill_cpu();
    return spec;
  }

  const std::string want = gpu_preference_to_string(pref);
  const auto* match = find_vendor(want);
  if (!match) {
    spec.ok = false;
    spec.error = "Requested GPU '" + want + "' not detected. Available: " +
                 available_vendors_list(gpus);
    return spec;
  }
  fill_hw(*match);
  return spec;
}

std::string GpuManager::find_browser_binary() {
  if (const char* override_bin = std::getenv("DOMSCAPE_CHROME_BIN"); override_bin && *override_bin) {
    std::error_code ec;
    if (fs::is_regular_file(override_bin, ec) && ::access(override_bin, X_OK) == 0) {
      return override_bin;
    }
  }

  const std::vector<std::string> candidates = {
      "google-chrome",
      "google-chrome-stable",
      "chromium",
      "chromium-browser",
      "brave-browser",
      "microsoft-edge",
  };
  const std::vector<std::string> std_dirs = {"/usr/bin", "/usr/local/bin", "/opt/google/chrome"};

  if (const char* path_env = std::getenv("PATH"); path_env && *path_env) {
    std::string_view pv(path_env);
    size_t pos = 0;
    while (pos <= pv.size()) {
      size_t colon = pv.find(':', pos);
      std::string_view dir = (colon == std::string_view::npos) ? pv.substr(pos) : pv.substr(pos, colon - pos);
      if (!dir.empty()) {
        for (const auto& name : candidates) {
          fs::path p = fs::path(dir) / name;
          std::error_code ec;
          if (fs::is_regular_file(p, ec) && ::access(p.c_str(), X_OK) == 0) {
            return p.string();
          }
        }
      }
      if (colon == std::string_view::npos) break;
      pos = colon + 1;
    }
  }

#if defined(__APPLE__)
  const std::vector<std::string> mac_paths = {
      "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
      "/Applications/Chromium.app/Contents/MacOS/Chromium",
      "/Applications/Brave Browser.app/Contents/MacOS/Brave Browser",
  };
  for (const auto& mp : mac_paths) {
    std::error_code ec;
    if (fs::is_regular_file(mp, ec) && ::access(mp.c_str(), X_OK) == 0) {
      return mp;
    }
  }
#endif
  for (const auto& dir : std_dirs) {
    for (const auto& name : candidates) {
      fs::path p = fs::path(dir) / name;
      std::error_code ec;
      if (fs::is_regular_file(p, ec) && ::access(p.c_str(), X_OK) == 0) {
        return p.string();
      }
    }
  }
  return {};
}

std::string GpuManager::find_cloudflared_binary() {
  if (const char* override_bin = std::getenv("DOMSCAPE_CLOUDFLARED_BIN"); override_bin && *override_bin) {
    std::error_code ec;
    if (fs::is_regular_file(override_bin, ec) && ::access(override_bin, X_OK) == 0) {
      return override_bin;
    }
    return {};
  }

  if (const char* path_env = std::getenv("PATH"); path_env && *path_env) {
    std::string_view pv(path_env);
    size_t pos = 0;
    while (pos <= pv.size()) {
      size_t colon = pv.find(':', pos);
      std::string_view dir = (colon == std::string_view::npos) ? pv.substr(pos) : pv.substr(pos, colon - pos);
      if (!dir.empty()) {
        fs::path p = fs::path(dir) / "cloudflared";
        std::error_code ec;
        if (fs::is_regular_file(p, ec) && ::access(p.c_str(), X_OK) == 0) {
          return p.string();
        }
      }
      if (colon == std::string_view::npos) break;
      pos = colon + 1;
    }
  }

  std::vector<std::string> fallbacks;
  if (const char* home = std::getenv("HOME"); home && *home) {
    fallbacks.push_back((fs::path(home) / ".local" / "bin" / "cloudflared").string());
  }
  fallbacks.push_back("/usr/local/bin/cloudflared");
  fallbacks.push_back("/usr/bin/cloudflared");
  for (const auto& f : fallbacks) {
    std::error_code ec;
    if (fs::is_regular_file(f, ec) && ::access(f.c_str(), X_OK) == 0) {
      return f;
    }
  }
  return {};
}

Json GpuManager::to_json(GpuPreference default_gpu,
                         const std::vector<GpuDeviceInfo>& gpus,
                         const std::string& browser_bin) {
  auto spec = build_launch_spec(default_gpu, gpus);
  Json arr = Json::array();
  for (const auto& g : gpus) {
    arr.push_back(Json::object({
        {"vendor", g.vendor},
        {"card", g.card_name},
        {"pci_slot", g.pci_slot},
        {"pci_id", g.pci_id},
        {"driver", g.driver},
        {"model", g.model_name},
        {"vulkan_icd", g.vulkan_icd_path},
        {"egl_vendor", g.egl_vendor_path},
        {"hardware_accelerated", g.hardware_accelerated},
    }));
  }
  return Json::object({
      {"default_gpu", gpu_preference_to_string(default_gpu)},
      {"active_backend", spec.backend},
      {"active_vendor", spec.selected_vendor},
      {"active_device", spec.device_name},
      {"browser_binary", browser_bin},
      {"idle_chrome_ram_mb", 0},
      {"gpus", std::move(arr)},
  });
}

std::string GpuManager::format_summary(GpuPreference default_gpu,
                                       const std::vector<GpuDeviceInfo>& gpus,
                                       const std::string& browser_bin) {
  auto spec = build_launch_spec(default_gpu, gpus);
  std::ostringstream oss;
  oss << "Visual/WebGL Worker (on-demand, 0 MB idle RAM)\n";
  oss << "  default_gpu: " << gpu_preference_to_string(default_gpu)
      << " -> active: " << spec.selected_vendor << " (" << spec.backend << ", " << spec.device_name << ")\n";
  oss << "  browser_binary: " << (browser_bin.empty() ? "(not found)" : browser_bin) << "\n";
  oss << "  detected_gpus (" << gpus.size() << "):\n";
  for (const auto& g : gpus) {
    oss << "    - [" << g.vendor << "] " << g.model_name;
    if (!g.card_name.empty()) oss << " (" << g.card_name;
    if (!g.pci_slot.empty()) oss << " " << g.pci_slot;
    if (!g.card_name.empty()) oss << ")";
    if (!g.driver.empty()) oss << " driver=" << g.driver;
    if (!g.vulkan_icd_path.empty()) oss << " icd=" << fs::path(g.vulkan_icd_path).filename().string();
    oss << "\n";
  }
  return oss.str();
}

}  // namespace aib
