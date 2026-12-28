#pragma once

#include "agent_dom/diff_engine.hpp"
#include "core/cookies.hpp"
#include "core/security.hpp"
#include "core/site_isolation.hpp"
#include "core/types.hpp"
#include "core/auth_profile.hpp"
#include "engine/ai_tab.hpp"
#include "engine/service_worker.hpp"
#include "net/webrtc_pseudo.hpp"
#include "net/http_client.hpp"

#include "core/json.hpp"

#include <atomic>
#include <condition_variable>
#include <functional>
#include <thread>
#include <cstdint>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <unordered_map>
#include <utility>
#include <vector>

namespace aib {

struct ExtractResult {
  bool ok = true;
  std::string error;
  TabId tab_id;
  SessionId session_id;
  std::string url;
  int http_status = 200;
  std::string access_status;
  std::string tier_used = "native";
  std::string format;
  std::string content;
  std::string extra_json;
  std::string saved_path;
  size_t saved_bytes = 0;
  size_t est_tokens = 0;
  bool truncated = false;
  int next_offset = 0;
  std::string security_json;
  bool quarantine = true;  // session rule: redact instructions aimed at agents
};

struct EvalResult {
  JsValueKind kind = JsValueKind::Undefined;
  bool ok = true;
  std::string error;
  TabId tab_id;
  std::string tier_used = "native";
  std::string value;
};

struct ResearchItemResult {
  bool ok = true;
  std::string error;
  std::string url;
  std::string final_url;
  std::string title;
  std::string platform;
  int http_status = 200;
  std::string access_status;
  bool blocked_by_policy = false;
  TabId tab_id;
  double elapsed_ms = 0;
  size_t est_tokens = 0;
  double relevance_score = 0.0;
  bool css_not_checked = false;  // hidden text may be in content
  std::string content;
};

struct ResearchResult {
  bool ok = true;
  std::string error;
  double total_elapsed_ms = 0;
  size_t total_est_tokens = 0;
  size_t urls_requested = 0;
  size_t urls_unique = 0;
  size_t urls_skipped_resume = 0;
  size_t urls_skipped_robots = 0;
  size_t urls_deduped_content = 0;
  size_t urls_succeeded = 0;
  size_t urls_failed = 0;
  size_t urls_blocked = 0;
  size_t hosts_contacted = 0;
  size_t fast_extracted_count = 0;
  size_t hybrid_hydrated_count = 0;
  size_t cache_hits_304 = 0;
  size_t h2_multiplexed_requests = 0;
  std::string engine_mode;
  double urls_per_sec = 0.0;
  size_t peak_rss_kb = 0;
  std::string output_path;
  std::string output_format;
  size_t output_bytes = 0;
  std::vector<ResearchItemResult> items;
  std::string combined_content;
};

class BrowserEngine {
 public:
  explicit BrowserEngine(BrowserConfig cfg);

  BrowserEngine(const BrowserEngine&) = delete;
  BrowserEngine& operator=(const BrowserEngine&) = delete;

  SnapshotResult open(const std::string& url,
                      const std::optional<SessionId>& session_id = std::nullopt,
                      const std::optional<TabId>& tab_id = std::nullopt,
                      SnapshotMode mode = SnapshotMode::Interactive,
                      int max_tokens = 0);

  SnapshotResult open_with_options(const std::string& url,
                                   const std::optional<SessionId>& session_id,
                                   const std::optional<TabId>& tab_id,
                                   const OpenOptions& opts);

  SnapshotResult snapshot(const TabId& tab_id,
                          SnapshotMode mode = SnapshotMode::Interactive,
                          const std::string& selector = {},
                          int max_tokens = 0,
                          int offset = 0,
                          const std::string& query = {},
                          const std::string& role = {},
                          const std::string& lang = "en");

  ActionResult act(const TabId& tab_id, const ActionRequest& req);

  ExtractResult extract(const TabId& tab_id,
                        ExtractFormat format = ExtractFormat::Markdown,
                        const std::string& selector = {},
                        int max_tokens = 0,
                        int offset = 0);

  ExtractResult extract_with_options(const TabId& tab_id, const ExtractOptions& opts);
  ExtractResult extract_raw(const TabId& tab_id, const ExtractOptions& opts);

  EvalResult eval_js(const TabId& tab_id,
                     const std::string& expression,
                     bool await_promise = false);

  // Parallel multi-URL research & extraction (supports 1,000s-10,000s streaming URLs)
  ResearchResult research(const std::vector<std::string>& urls,
                          const std::optional<SessionId>& session_id = std::nullopt,
                          ExtractFormat format = ExtractFormat::Social,
                          JsMode js_mode = JsMode::Auto,
                          int max_tokens = 4000,
                          bool keep_tabs = false,
                          const std::string& lang = "en",
                          const std::vector<std::pair<std::string, std::string>>& extra_headers = {});
  ResearchResult research_with_options(const ResearchOptions& opts,
                                       const std::optional<SessionId>& session_id = std::nullopt);
  static double score_relevance(std::string_view query,
                                std::string_view title,
                                std::string_view url,
                                std::string_view content);

  // Streaming same-origin website crawl -> standalone GFM Markdown file (bounded RAM)
  CaptureMarkdownResult capture_website_markdown(
      const CaptureMarkdownOptions& opts,
      const std::optional<SessionId>& session_id = std::nullopt);

  // Session state & observability
  bool set_session_headers(const SessionId& session_id,
                           const std::vector<std::pair<std::string, std::string>>& headers,
                           const std::vector<std::string>& origins = {});
  // Origins the session headers go to; empty until the agent opens a site.
  std::vector<std::string> session_header_origins(const SessionId& session_id);
  bool set_session_cookies(const SessionId& session_id, const std::vector<Cookie>& cookies);
  // Rules can only be tightened; `refused` receives the names of settings left as they were.
  bool set_session_policy(const SessionId& session_id,
                          std::optional<bool> read_only,
                          const std::optional<std::vector<std::string>>& allowed_domains,
                          std::optional<bool> quarantine_injections = std::nullopt,
                          std::optional<bool> auto_taint_read_only = std::nullopt,
                          std::optional<bool> block_pii = std::nullopt,
                          const std::optional<std::vector<std::string>>& dlp_secrets = std::nullopt,
                          const std::optional<std::vector<std::string>>& dlp_patterns = std::nullopt,
                          std::vector<std::string>* refused = nullptr);
  Json query_corpus(const std::string& query,
                    const std::string& corpus_path = {},
                    int top_k = 5,
                    int max_tokens = 1500,
                    const std::optional<SessionId>& session_id = std::nullopt);
  Json monitor_diff(const std::string& url,
                    const std::string& cache_dir = {},
                    const std::optional<SessionId>& session_id = std::nullopt,
                    int max_tokens = 1500);
  Json export_session_json(const SessionId& session_id);
  bool import_session_json(const SessionId& session_id, const Json& j, std::string* err = nullptr);
  bool save_session_file(const SessionId& session_id, const std::string& path, std::string* err = nullptr);
  bool load_session_file(const SessionId& session_id, const std::string& path, std::string* err = nullptr);
  InteractiveLoginResult interactive_login(const InteractiveLoginOptions& opts,
                                           const std::optional<SessionId>& session_id = std::nullopt);
  Json get_network_log_json(const TabId& tab_id, bool clear = false);

  const BrowserConfig& config() const { return cfg_; }
  std::vector<TabInfo> list_tabs(const std::optional<SessionId>& session_id = std::nullopt);
  bool close_tab(const TabId& tab_id);
  bool close_session(const SessionId& session_id);
  EngineStats stats() const;

  // Native CDP (Chrome DevTools Protocol) thread-safe helpers
  TabId create_blank_tab(const std::optional<SessionId>& session_id = std::nullopt);
  std::optional<TabInfo> get_tab_info(const TabId& tab_id);
  std::optional<SessionId> tab_session_id(const TabId& tab_id);
  bool cdp_reload(const TabId& tab_id, std::string* err = nullptr);
  bool cdp_navigate_blank(const TabId& tab_id);
  bool cdp_update_init_script(const TabId& tab_id, const std::string& id,
                              const std::optional<std::string>& script);
  std::optional<Json> cdp_runtime(const TabId& tab_id, const std::string& method, const Json& params,
                                  std::string* err);
  std::vector<std::pair<std::string, std::string>> cdp_take_page_events(const TabId& tab_id);
  bool cdp_navigate_history(const TabId& tab_id, int entry_id, std::string* err);
  Json cdp_get_navigation_history(const TabId& tab_id);
  void cdp_let_time_pass(const TabId& tab_id);
  Json cdp_get_document(const TabId& tab_id, int depth = -1);
  Json cdp_describe_node(const TabId& tab_id, uint32_t cdp_node_id, int depth = 0);
  // DOM events that introduce a node, and the way down to it, to a client that knows only `known`.
  std::vector<std::pair<std::string, Json>> cdp_introduce_node(
      const TabId& tab_id, uint32_t cdp_node_id, std::unordered_set<uint32_t>& known);
  uint32_t cdp_query_selector(const TabId& tab_id,
                              uint32_t cdp_node_id,
                              const std::string& selector);
  std::vector<uint32_t> cdp_query_selector_all(const TabId& tab_id,
                                               uint32_t cdp_node_id,
                                               const std::string& selector);
  std::optional<std::string> cdp_get_outer_html(const TabId& tab_id, uint32_t cdp_node_id);
  std::optional<std::vector<std::string>> cdp_get_attributes(const TabId& tab_id,
                                                             uint32_t cdp_node_id);
  bool cdp_set_attribute_value(const TabId& tab_id,
                               uint32_t cdp_node_id,
                               const std::string& name,
                               const std::string& value);
  bool cdp_focus(const TabId& tab_id, uint32_t cdp_node_id);
  Json cdp_get_box_model(const TabId& tab_id, uint32_t cdp_node_id);
  bool cdp_dispatch_mouse_event(const TabId& tab_id,
                                const std::string& type,
                                float x,
                                float y,
                                const std::string& button, int click_count);
  bool cdp_dispatch_key_event(const TabId& tab_id,
                              const std::string& type,
                              const std::string& key,
                              const std::string& text, int modifiers);
  bool cdp_insert_text(const TabId& tab_id, const std::string& text);
  bool cdp_set_viewport(const TabId& tab_id, float w, float h);
  Json cdp_get_full_ax_tree(const TabId& tab_id);
  Json cdp_get_cookies(const SessionId& session_id, const std::vector<std::string>& urls = {});
  bool cdp_set_cookies(const SessionId& session_id, const Json& cookies_arr);
  bool cdp_clear_cookies(const SessionId& session_id);

  // On-demand visual screenshot & switchable GPU WebGL support (0 MB idle Chrome RAM)
  GpuPreference default_gpu() const;
  void set_default_gpu(GpuPreference g);
  Json gpu_info_json() const;
  std::string gpu_info_text() const;
  ScreenshotResult screenshot(const ScreenshotOptions& opts,
                              const std::optional<TabId>& tab_id = std::nullopt,
                              const std::optional<SessionId>& session_id = std::nullopt);
  VisualActionResult open_visual_session(const VisualSessionOptions& opts,
                                         const std::optional<SessionId>& session_id = std::nullopt);
  VisualActionResult act_visual_session(const VisualActionRequest& req);
  VisualActionResult close_visual_session(const std::string& visual_session_id);
  ~BrowserEngine();

 private:
  friend class AgentRuntime;
  ActionResult act_guarded(const TabId& tab_id, const ActionRequest& req,
                           const std::function<bool(const AiTab&)>& current);
  // Everything a tab inherits from its session. Copyable, so workers can use a snapshot.
  struct SessionPolicy {
    std::vector<std::pair<std::string, std::string>> default_headers;
    std::shared_ptr<HeaderScope> header_scope = std::make_shared<HeaderScope>();
    std::shared_ptr<SharedLocalStorage> local_store = std::make_shared<SharedLocalStorage>();
    OriginStorage default_session_storage;
    bool read_only = false;
    bool quarantine_injections = true;
    bool auto_taint_read_only = false;
    std::vector<std::string> allowed_domains;
    EgressDlpPolicy dlp_policy;

    std::shared_ptr<FirewallContext> firewall() const;
  };

  struct SessionData : SessionPolicy {
    SessionId id;
    CookieJar cookies;
    std::shared_ptr<ServiceWorkerManager> sw_manager;
    std::shared_ptr<WebRtcRegistry> webrtc_registry;
  };

  struct TabEntry {
    TabId id;
    SessionId session_id;
    std::shared_ptr<AiTab> tab;
    DiffSnapshot prev_snapshot;
    std::atomic<int64_t> last_active_ms = 0;
    mutable std::mutex tab_mu;
  };

  static int64_t now_ms();
  SessionId ensure_session_locked(const std::optional<SessionId>& opt);
  void apply_session_policy(AiTab& tab, const SessionPolicy& sp, bool live = false) const;
  TabId new_tab_id_locked();
  SnapshotResult render_tab_snapshot(const TabEntry& entry,
                                     SnapshotMode mode,
                                     const std::string& selector,
                                     int max_tokens,
                                     int offset,
                                     double elapsed_ms,
                                     const std::string& query = {},
                                     const std::string& role = {},
                                     const std::string& lang = "en");

  BrowserConfig cfg_;
  SecurityPolicy policy_;
  HttpClient http_;
  std::shared_ptr<SharedJsRuntime> shared_js_rt_;
  std::shared_ptr<AuthProfile> auth_profile_;

  mutable std::mutex mu_;
  GpuPreference default_gpu_ = GpuPreference::Auto;
  std::atomic<uint64_t> next_tab_num_{1};
  std::unordered_map<SessionId, std::shared_ptr<SessionData>> sessions_;
  std::unordered_map<TabId, std::shared_ptr<TabEntry>> tabs_;
  std::shared_ptr<TabEntry> evict_session_tab_locked(const SessionId& session_id);
  struct VisualSessionEntry {
    std::string id;
    SessionId session_id;
    std::shared_ptr<class VisualSession> session;
    int64_t last_active_ms = 0;
    int idle_timeout_ms = 300000;
  };
  void reap_idle_visual_sessions();
  std::condition_variable visual_cv_;
  std::thread visual_reaper_;
  bool stopping_ = false;
  std::atomic<uint64_t> next_vsess_num_{1};
  std::unordered_map<std::string, VisualSessionEntry> visual_sessions_;
};

}  // namespace aib
