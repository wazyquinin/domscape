#pragma once

#include "core/cookies.hpp"

#include <cstdint>
#include <fstream>
#include <map>
#include <optional>
#include <string>
#include <string_view>
#include <unistd.h>
#include <vector>
#if defined(__APPLE__)
#include <mach/mach.h>
#elif !defined(__linux__)
#include <sys/resource.h>
#endif

namespace aib {

enum class SnapshotMode {
  Interactive,
  Markdown,
  Diff,
  Forms,
  Outline,
  Structured,
  Social,
  Transcript,
};

enum class ExtractFormat {
  Markdown,
  Text,
  Links,
  Tables,
  Forms,
  Structured,
  Social,
  Transcript,
  Outline,
  Code,
  Media,
  Network,
  Console,
  Schema,
  Apis,
};

enum class JsMode {
  Auto,
  Always,
  Never,
};

enum class GpuPreference {
  Auto,
  Amd,
  Nvidia,
  Intel,
  Cpu,
  Native,
};

using RefId = uint32_t;
using SessionId = std::string;
using TabId = std::string;

inline std::string format_ref(RefId ref) {
  return "@e" + std::to_string(ref);
}

inline std::optional<RefId> parse_ref(std::string_view s) {
  if (s.size() < 3 || s[0] != '@' || s[1] != 'e') {
    return std::nullopt;
  }
  uint32_t val = 0;
  for (size_t i = 2; i < s.size(); ++i) {
    char c = s[i];
    if (c < '0' || c > '9') return std::nullopt;
    val = val * 10 + static_cast<uint32_t>(c - '0');
  }
  if (val == 0) return std::nullopt;
  return val;
}

inline SnapshotMode parse_snapshot_mode(std::string_view s) {
  if (s == "markdown") return SnapshotMode::Markdown;
  if (s == "diff") return SnapshotMode::Diff;
  if (s == "forms") return SnapshotMode::Forms;
  if (s == "outline") return SnapshotMode::Outline;
  if (s == "structured") return SnapshotMode::Structured;
  if (s == "social" || s == "research") return SnapshotMode::Social;
  if (s == "transcript") return SnapshotMode::Transcript;
  return SnapshotMode::Interactive;
}

inline std::string snapshot_mode_to_string(SnapshotMode m) {
  switch (m) {
    case SnapshotMode::Interactive: return "interactive";
    case SnapshotMode::Markdown: return "markdown";
    case SnapshotMode::Diff: return "diff";
    case SnapshotMode::Forms: return "forms";
    case SnapshotMode::Outline: return "outline";
    case SnapshotMode::Structured: return "structured";
    case SnapshotMode::Social: return "social";
    case SnapshotMode::Transcript: return "transcript";
  }
  return "interactive";
}

inline ExtractFormat parse_extract_format(std::string_view s) {
  if (s == "text") return ExtractFormat::Text;
  if (s == "links") return ExtractFormat::Links;
  if (s == "tables") return ExtractFormat::Tables;
  if (s == "forms") return ExtractFormat::Forms;
  if (s == "structured") return ExtractFormat::Structured;
  if (s == "social" || s == "research") return ExtractFormat::Social;
  if (s == "transcript") return ExtractFormat::Transcript;
  if (s == "outline") return ExtractFormat::Outline;
  if (s == "code") return ExtractFormat::Code;
  if (s == "media") return ExtractFormat::Media;
  if (s == "network") return ExtractFormat::Network;
  if (s == "console") return ExtractFormat::Console;
  if (s == "schema") return ExtractFormat::Schema;
  if (s == "apis" || s == "api") return ExtractFormat::Apis;
  return ExtractFormat::Markdown;
}

inline std::string extract_format_to_string(ExtractFormat f) {
  switch (f) {
    case ExtractFormat::Markdown: return "markdown";
    case ExtractFormat::Text: return "text";
    case ExtractFormat::Links: return "links";
    case ExtractFormat::Tables: return "tables";
    case ExtractFormat::Forms: return "forms";
    case ExtractFormat::Structured: return "structured";
    case ExtractFormat::Social: return "social";
    case ExtractFormat::Transcript: return "transcript";
    case ExtractFormat::Outline: return "outline";
    case ExtractFormat::Code: return "code";
    case ExtractFormat::Media: return "media";
    case ExtractFormat::Network: return "network";
    case ExtractFormat::Console: return "console";
    case ExtractFormat::Schema: return "schema";
    case ExtractFormat::Apis: return "apis";
  }
  return "markdown";
}

inline JsMode parse_js_mode(std::string_view s) {
  if (s == "never" || s == "off" || s == "false") return JsMode::Never;
  if (s == "always" || s == "on" || s == "true") return JsMode::Always;
  return JsMode::Auto;
}

inline GpuPreference parse_gpu_preference(std::string_view s) {
  std::string lc;
  lc.reserve(s.size());
  for (char c : s) {
    lc.push_back(static_cast<char>((c >= 'A' && c <= 'Z') ? (c - 'A' + 'a') : c));
  }
  if (lc == "amd" || lc == "radeon" || lc == "igpu") return GpuPreference::Amd;
  if (lc == "nvidia" || lc == "cuda" || lc == "dgpu") return GpuPreference::Nvidia;
  if (lc == "intel") return GpuPreference::Intel;
  if (lc == "cpu" || lc == "software" || lc == "swiftshader") return GpuPreference::Cpu;
  if (lc == "native" || lc == "pseudo" || lc == "wireframe" || lc == "som" || lc == "zero-chrome") {
    return GpuPreference::Native;
  }
  return GpuPreference::Auto;
}

inline std::string gpu_preference_to_string(GpuPreference g) {
  switch (g) {
    case GpuPreference::Auto: return "auto";
    case GpuPreference::Amd: return "amd";
    case GpuPreference::Nvidia: return "nvidia";
    case GpuPreference::Intel: return "intel";
    case GpuPreference::Cpu: return "cpu";
    case GpuPreference::Native: return "native";
  }
  return "auto";
}

struct EgressDlpPolicy {
  bool enabled = true;
  bool block_pii = false;
  std::vector<std::string> custom_secrets;
  std::vector<std::string> custom_patterns;
};

struct BrowserConfig {
  size_t max_tabs = 128;
  size_t max_session_tabs = 64;  // beyond this, open closes the least recently used tab
  size_t max_sessions = 64;
  size_t max_rss_mb = 0;
  size_t max_index_entries = 2000000;
  size_t hybrid_buffer_mb = 64;
  bool log_requests = false;
  std::string output_dir = "domscape-output";  // MCP tool file paths stay inside this
  int connect_timeout_ms = 8000;
  int request_timeout_ms = 15000;
  int js_timeout_ms = 2000;
  int max_page_js_budget_ms = 3500;
  size_t js_memory_limit_bytes = 96 * 1024 * 1024;
  size_t js_stack_limit_bytes = 512 * 1024;
  size_t max_response_bytes = 10 * 1024 * 1024;
  int max_redirects = 10;
  int max_iframe_depth = 3;
  int max_concurrent_fetches = 8;
  int max_external_scripts = 32;
  int max_external_styles = 24;
  int settle_timeout_ms = 5000;
  int settle_quiet_ms = 120;
  int default_max_tokens = 2000;
  bool allow_localhost = false;
  GpuPreference default_gpu = GpuPreference::Auto;
  std::string session_file;
  std::string user_agent = "DOMScape/" DOMSCAPE_VERSION;
  std::string proxy_url;
  std::string no_proxy;
  bool read_only = false;
  bool quarantine_injections = true;
  bool auto_taint_read_only = false;
  bool egress_dlp = true;
  bool block_pii = false;
  std::vector<std::string> dlp_secrets;
  std::vector<std::string> dlp_patterns;
  std::string cache_dir;
  std::string bytecode_cache_dir;
  std::string auth_profile_path;
  std::string ocr_model_path;
  std::vector<std::string> domain_allowlist;
  std::vector<std::string> domain_denylist;
};

struct ScreenshotOptions {
  std::string url;
  std::string output_path;
  std::string format = "png";
  int quality = 85;
  int width = 1280;
  int height = 720;
  double scale = 1.0;
  bool full_page = false;
  std::string selector;
  int wait_ms = 150;
  std::string wait_for_selector;
  std::string eval_js;
  bool webgl_info = true;
  bool return_base64 = true;
  bool som_overlay = true;
  bool headless_dom = false;
  std::optional<GpuPreference> gpu;
  int timeout_ms = 20000;
};

struct WebGlInfo {
  bool available = false;
  std::string version;
  std::string vendor;
  std::string renderer;
  std::string unmasked_vendor;
  std::string unmasked_renderer;
};

struct ScreenshotResult {
  bool ok = false;
  std::string error;
  std::string url;
  std::string final_url;
  std::string format = "png";
  std::string mime_type = "image/png";
  int width = 0;
  int height = 0;
  size_t image_bytes = 0;
  std::string base64_data;
  std::string saved_path;
  std::string gpu_requested;
  std::string gpu_selected;
  std::string gpu_device_name;
  std::string browser_binary;
  WebGlInfo webgl;
  std::string eval_result;
  std::string page_text;
  double elapsed_ms = 0.0;
};

struct VisualSessionOptions {
  std::string url;
  int width = 1280;
  int height = 720;
  double scale = 1.0;
  std::optional<GpuPreference> gpu;
  int timeout_ms = 20000;
  int wait_ms = 150;
  bool return_screenshot = false;
  int idle_timeout_ms = 300000;
};

struct VisualActionRequest {
  std::string visual_session_id;
  std::string op;  // click, drag, type, press_key, scroll, navigate, eval, snapshot, screenshot
  std::string selector;
  double x = 0.0;
  double y = 0.0;
  bool has_coords = false;
  double to_x = 0.0;
  double to_y = 0.0;
  std::string value;
  std::string key;
  double delta_x = 0.0;
  double delta_y = 0.0;
  std::string url;
  std::string expression;
  std::string output_path;
  std::string format = "png";
  int quality = 85;
  bool full_page = false;
  int wait_ms = 150;
  bool return_base64 = false;
};

struct VisualActionResult {
  bool ok = false;
  std::string error;
  std::string visual_session_id;
  std::string url;
  std::string title;
  std::string text;
  std::string eval_result;
  std::string gpu_selected;
  std::string gpu_device_name;
  size_t image_bytes = 0;
  int width = 0;
  int height = 0;
  std::string format = "png";
  std::string mime_type = "image/png";
  std::string base64_data;
  std::string saved_path;
  size_t cookies_synced = 0;
  double elapsed_ms = 0.0;
};

struct InteractiveLoginOptions {
  std::string url;
  std::string save_session_path;
  std::string success_url_contains;
  std::string success_cookie_name;
  std::string wait_for_selector;
  int timeout_ms = 180000;
  int settle_ms = 1000;
  bool headless_auto_test = false;
  bool via_cloudflared = false;
  std::optional<GpuPreference> gpu;
};

struct InteractiveLoginResult {
  bool ok = false;
  std::string error;
  std::string url;
  std::string final_url;
  std::string session_id;
  std::string saved_session_path;
  size_t cookies_captured = 0;
  size_t local_storage_keys = 0;
  size_t session_storage_keys = 0;
  std::vector<Cookie> cookies;
  std::vector<std::pair<std::string, std::string>> headers;
  std::map<std::string, std::string> local_storage;
  std::map<std::string, std::string> session_storage;
  double elapsed_ms = 0.0;
};

struct VirtualFilePayload {
  std::string filename;
  std::string content_type = "text/plain";
  std::string content;
};

struct FormFillEntry {
  std::string target;  // @eN ref, CSS selector, name, id, label, or placeholder
  std::string value;
  std::string action;  // optional explicit override: "type", "select", "check", "file"
  bool clear_first = true;
  std::optional<VirtualFilePayload> file;
};

struct NetworkEntry {
  std::string kind;  // "navigate", "subresource", "fetch", "xhr", "form", "api"
  std::string method;
  std::string url;
  int status_code = 0;
  std::string content_type;
  size_t bytes = 0;
  double elapsed_ms = 0;
  bool ok = true;
  bool blocked = false;
  std::string error;
  std::string body_preview;  // capped preview for JSON/text API responses
};

struct OpenOptions {
  SnapshotMode mode = SnapshotMode::Interactive;
  JsMode js_mode = JsMode::Auto;
  int max_tokens = 0;
  std::string lang = "en";  // preferred transcript/content language
  std::vector<std::pair<std::string, std::string>> headers;
  std::string wait_for_selector;
  std::string wait_for_text;
  int wait_timeout_ms = 0;
  bool skip_snapshot = false;  // only load the page: leaves the page text and hints empty
};

struct ExtractOptions {
  ExtractFormat format = ExtractFormat::Markdown;
  std::string selector;
  std::string query;  // semantic search / filter substring
  std::string role;   // optional ARIA role filter
  std::string lang = "en";
  bool include_timestamps = true;
  bool json_output = false;
  int max_tokens = 0;
  int offset = 0;
  std::string output_path;  // optional destination file path for saving complete output
  std::string schema_json;  // optional JSON schema for ExtractFormat::Schema
  int follow_next = 0;      // optional pagination follow count for CLI extract
  bool include_nav = false; // markdown/text: keep menus and the page footer
};

struct ResearchOptions {
  std::vector<std::string> urls;
  std::string urls_file;
  std::istream* urls_stream = nullptr;  // CLI stdin only, never MCP transport
  ExtractFormat format = ExtractFormat::Social;
  JsMode js_mode = JsMode::Auto;
  bool js_mode_explicit = false;
  bool fast = false;                // sets js_mode=Never (if !js_mode_explicit), skip_external_styles=true, skip_iframes=true, timeout_ms=6000 (if 0)
  bool hybrid = false;              // Pass 1 async_epoll + Pass 2 bounded QuickJS-ng hydration for blank app_shell SPAs
  bool skip_external_styles = false;
  int concurrency = 16;             // clamped 1..RLIMIT_NOFILE/2 (up to 1024)
  bool concurrency_explicit = false;
  int max_per_host = 4;             // clamped 1..64
  int timeout_ms = 0;               // per-URL timeout override
  int max_tokens = 4000;            // inline combined_content budget
  int per_url_tokens = 0;           // per-URL extraction cap (0 => auto: 800 when streaming, else total/count)
  bool keep_tabs = false;           // keep open tabs (capped at 32)
  bool stateless_cookies = true;    // isolate worker CookieJar when !keep_tabs
  bool deduplicate = true;          // canonical URL dedup before fetching
  bool dedup_content = false;       // 64-bit SimHash near-duplicate content filtering
  bool snippet_only = false;        // extract query-focused snippets for inline top_k results
  bool respect_robots = false;      // respect RFC 9309 robots.txt per origin
  bool resume = false;              // if output_path (.jsonl) exists, skip already-captured URLs and append
  std::string cache_dir;            // optional persistent ETag/Last-Modified cache directory
  std::string query;                // optional term relevance query for ranking top_k inline results
  int top_k = 10;                   // max inline results kept in RAM when streaming/large batch (clamped 1..50)
  std::string output_path;          // optional streaming output file (.jsonl or .md)
  std::string output_format;        // "jsonl" | "markdown" | "" (auto from output_path ext, default jsonl)
  std::string lang = "en";
  std::vector<std::pair<std::string, std::string>> extra_headers;
};

struct CaptureMarkdownOptions {
  std::string url;
  std::string output_path;
  int max_pages = 50;
  int max_depth = 3;
  std::string path_prefix;
  int concurrency = 4;
  JsMode js_mode = JsMode::Auto;
  bool fast = false;
  bool skip_external_styles = false;
  int timeout_ms = 0;
  bool include_nav = false;
  bool include_images = false;
  bool same_origin_only = true;
  bool use_sitemap = true;
  bool respect_robots = false;
  std::string selector;
  size_t max_bytes = 20 * 1024 * 1024;
  std::vector<std::pair<std::string, std::string>> headers;
};

struct CapturePageSummary {
  std::string url;
  std::string final_url;
  std::string title;
  int depth = 0;
  int http_status = 0;
  std::string access_status;
  bool ok = true;
  std::string error;
  size_t bytes = 0;
  double elapsed_ms = 0.0;
};

struct CaptureMarkdownResult {
  bool ok = false;
  std::string error;
  std::string start_url;
  std::string output_path;
  size_t pages_captured = 0;
  size_t pages_failed = 0;
  size_t links_discovered = 0;
  size_t total_bytes = 0;
  size_t est_tokens = 0;
  bool truncated_by_max_bytes = false;
  bool css_not_checked = false;  // hidden text may be in the file
  double elapsed_ms = 0.0;
  std::vector<CapturePageSummary> pages;
};

struct ActionRequest {
  std::string action;  // click, type, select, check, press_key, scroll, back, forward, reload, wait,
                       // fill_form, check_form, reset_form, batch, wait_for, dismiss_overlays, fetch
  std::string ref;
  std::string selector;  // optional CSS selector target fallback
  std::string label;     // optional semantic label target fallback
  std::string value;
  std::string direction;  // down, up, top, bottom, page_down, page_up
  bool clear_first = true;
  bool submit = false;
  bool skip_validation = false;
  bool stop_on_error = true;
  bool dry_run = false;
  bool accept_dialogs = false;  // answer OK to confirm()/prompt() during this action
  int max_pages = 5;
  std::string paginate_format = "markdown";
  bool include_nav = false;
  std::string schema_json;
  int wait_ms = 250;
  int max_tokens = 2000;

  // Form filling / inspection options
  std::string form_target;  // optional form index ("0"), #id, name, or selector
  std::string submit_ref;   // optional specific submit button ref
  std::vector<FormFillEntry> fields;
  std::optional<VirtualFilePayload> file;

  // Batch pipeline steps
  std::vector<ActionRequest> steps;

  // wait_for condition options
  std::string wait_for_selector;
  std::string wait_for_text;
  std::string wait_for_url;

  // Authenticated direct fetch options
  std::string fetch_url;
  std::string fetch_method = "GET";
  std::string fetch_body;
  std::string fetch_content_type;
  std::vector<std::pair<std::string, std::string>> fetch_headers;

  // Native task constraints, rechecked after page event handlers run.
  std::string expected_form_method;
  std::string expected_form_url;
};

struct DialogInfo {
  std::string type;
  std::string message;
  bool accepted = false;  // answer given to confirm()/prompt()
};

struct ScrollInfo {
  double scroll_y = 0;
  double scroll_height = 0;
  double viewport_height = 0;
};

struct SnapshotResult {
  bool ok = true;
  std::string error;
  TabId tab_id;
  SessionId session_id;
  std::string url;
  std::string title;
  int http_status = 200;
  std::string access_status;
  std::string tier_used = "native";
  double elapsed_ms = 0;
  bool settled = true;
  int pending_network = 0;
  bool truncated = false;
  int next_offset = 0;
  size_t raw_html_bytes = 0;
  size_t est_tokens = 0;
  size_t blocked_assets_count = 0;
  std::vector<std::string> injection_warnings;
  std::string content;
  std::string mode;
  std::string state_hash;
  std::string page_type;
  std::string next_hints_json;
  std::string security_json;
};

struct ActionResult {
  bool ok = true;
  std::string error;
  std::string error_code;  // e.g. "occluded", "not_found", "disabled", "blocked", "timeout", "validation_failed"
  TabId tab_id;
  SessionId session_id;
  std::string url;
  std::string tier_used = "native";
  double elapsed_ms = 0;
  bool settled = true;
  std::string opened_tab_id;
  std::vector<DialogInfo> dialogs;
  std::optional<ScrollInfo> scroll;
  std::string diff;
  std::string extra_json;  // structured JSON payload for fill_form/check_form/batch/fetch/dismiss_overlays
  std::string state_hash;
  bool no_op = false;
  size_t est_tokens = 0;
  bool truncated = false;
};

struct TabInfo {
  TabId tab_id;
  SessionId session_id;
  std::string url;
  std::string title;
  int http_status = 200;
  uint64_t document_id = 0;
  bool js_active = false;
  size_t iframe_count = 0;
  size_t blocked_assets_count = 0;
  int64_t last_active_ms = 0;
};

struct EngineStats {
  size_t self_rss_kb = 0;
  size_t total_tabs = 0;
  size_t js_active_tabs = 0;
  size_t static_tabs = 0;
  size_t iframe_count = 0;
  size_t blocked_assets_count = 0;
};

inline size_t read_process_rss_kb(int pid) {
#if defined(__linux__)
  if (pid <= 0) return 0;
  std::string path = "/proc/" + std::to_string(pid) + "/statm";
  std::ifstream f(path);
  if (!f.is_open()) return 0;
  size_t size_pages = 0;
  size_t resident_pages = 0;
  f >> size_pages >> resident_pages;
  if (!f) return 0;
  long page_size = sysconf(_SC_PAGESIZE);
  if (page_size <= 0) page_size = 4096;
  return (resident_pages * static_cast<size_t>(page_size)) / 1024;
#elif defined(__APPLE__)
  (void)pid;
  mach_task_basic_info_data_t info{};
  mach_msg_type_number_t count = MACH_TASK_BASIC_INFO_COUNT;
  if (task_info(mach_task_self(), MACH_TASK_BASIC_INFO,
                reinterpret_cast<task_info_t>(&info), &count) == KERN_SUCCESS) {
    return static_cast<size_t>(info.resident_size / 1024);
  }
  return 0;
#else
  (void)pid;
  struct rusage ru{};
  if (getrusage(RUSAGE_SELF, &ru) == 0) {
    return ru.ru_maxrss > 0 ? static_cast<size_t>(ru.ru_maxrss) : 0;
  }
  return 0;
#endif
}

inline size_t read_self_rss_kb() {
  return read_process_rss_kb(static_cast<int>(getpid()));
}

inline bool rss_limit_reached(const BrowserConfig& cfg) {
  return cfg.max_rss_mb && read_self_rss_kb() / 1024 >= cfg.max_rss_mb;
}

}  // namespace aib
