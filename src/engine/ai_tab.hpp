#pragma once

#include "agent_dom/ir.hpp"
#include "core/auth_profile.hpp"
#include "core/cookies.hpp"
#include "core/security.hpp"
#include "core/types.hpp"
#include "core/url.hpp"
#include "engine/canvas_engine.hpp"
#include "engine/dom_tree.hpp"
#include "engine/form_engine.hpp"
#include "engine/js_engine.hpp"
#include "engine/layout_engine.hpp"
#include "engine/service_worker.hpp"
#include "engine/style_engine.hpp"
#include "net/webrtc_pseudo.hpp"
#include "extract/agent_tools.hpp"
#include "extract/research_extractor.hpp"
#include "net/http_client.hpp"

#include <deque>
#include <map>
#include <memory>
#include <mutex>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <vector>

namespace aib {

struct TabActionOutcome {
  bool ok = true;
  std::string error;
  std::string error_code;
  bool navigated = false;
  bool settled = true;
  double elapsed_ms = 0;
  std::vector<DialogInfo> dialogs;
  std::vector<std::string> popup_urls;
  std::string diff;
  std::string extra_json;
  std::string state_hash;
  bool no_op = false;
  size_t est_tokens = 0;
  bool truncated = false;
};

struct TabNavigateOptions {
  bool push_history = true;
  JsMode js_mode = JsMode::Auto;
  std::vector<std::pair<std::string, std::string>> extra_headers;
  bool skip_external_styles = false;
  bool skip_iframes = false;
  bool ephemeral = false;
  int timeout_ms = 0;
  size_t max_response_bytes = 0;
  // URL of the page that triggered this load. Empty means the agent asked for it.
  std::string initiator;
  bool subframe = false;
};

class AiTab {
 public:
  AiTab(const BrowserConfig& cfg,
        const SecurityPolicy& policy,
        HttpClient& http,
        CookieJar& cookies,
        int iframe_depth = 0,
        std::shared_ptr<SharedJsRuntime> shared_js_rt = nullptr);
  // Fetch threads write to the network log, so the engine that joins them goes first.
  ~AiTab() { js_.reset(); }

  bool navigate(const std::string& url,
                bool push_history = true,
                std::string* error_out = nullptr,
                bool* blocked_out = nullptr,
                JsMode js_mode = JsMode::Auto,
                const std::vector<std::pair<std::string, std::string>>& extra_headers = {});
  bool navigate_with_options(const std::string& url,
                             const TabNavigateOptions& opts,
                             std::string* error_out = nullptr,
                             bool* blocked_out = nullptr);
  bool load_prefetched_response(const HttpResponse& resp, const TabNavigateOptions& opts);
  bool submit_request(const HttpRequest& req, std::string* error_out = nullptr);

  TabActionOutcome act(const ActionRequest& req);
  std::optional<Json> cdp_runtime(const std::string& method, const Json& params, std::string* err);
  // Console calls and document rewrites since the last call; nothing is kept before the first one.
  std::vector<std::pair<std::string, std::string>> take_page_events();
  // Changes with every page load.
  uint64_t document_id() const { return document_id_; }
  std::string eval_js(std::string_view expression,
                      std::string* error_out = nullptr,
                      bool await_promise = false,
                      JsValueKind* kind = nullptr);

  void rebuild_document(double elapsed_ms = 0);
  // Finds notes that the text links to, so they can be shown when their part of the page is left out.
  void link_footnotes(AgentDocument& doc) const;
  AgentDocument compile_scoped_document(std::string_view selector) const;

  const AgentDocument& current_doc() const { return current_doc_; }
  const StructuredPageData& structured_data() const { return structured_; }
  std::vector<FormSummary> inspect_forms() const;
  std::vector<std::string> collect_links() const;
  PageHints analyze_page() const;
  Json extract_schema(const Json& schema) const;
  Json discover_apis() const;
  TranscriptResult fetch_transcript(std::string_view lang = "en",
                                    bool include_timestamps = true);

  const ParsedUrl& url() const { return url_; }
  std::string base_url() const { return dom_.base_url(url_.href); }
  const DomTree& dom() const { return dom_; }
  DomTree& dom() { return dom_; }
  const StyleEngine& style() const { return style_; }
  LayoutEngine& layout() { return layout_; }
  CanvasEngine& canvas_engine() { return canvas_; }
  const CanvasEngine& canvas_engine() const { return canvas_; }
  void load_render_fonts();
  void set_viewport(float w, float h);
  // Runs the page's timers that are due.
  void let_time_pass() { if (js_) apply_script_effects(0); }
  const std::vector<std::string>& history() const { return history_; }
  int history_index() const { return history_idx_; }
  bool add_init_script(std::string id, std::string script) {
    if (init_scripts_.size() >= 32 || script.empty()) return false;
    init_scripts_.emplace_back(std::move(id), std::move(script));
    return true;
  }
  bool remove_init_script(const std::string& id) {
    return std::erase_if(init_scripts_, [&](const auto& item) { return item.first == id; }) != 0;
  }
  bool load_blank(bool push_history = true);
  bool reload(std::string* error_out = nullptr);
  bool go_to_history_entry(int index, std::string* error_out);
  bool focus_dom_node(uint32_t dom_id);
  void move_pointer(float x, float y);
  void hover_dom_node(uint32_t dom_id);
  void press_dom_node(uint32_t dom_id, int click_count);
  TabActionOutcome click_dom_node(uint32_t dom_id);
  bool insert_text_focused(std::string_view text);
  bool dispatch_key_focused(std::string_view type, std::string_view key, std::string_view text,
                            int modifiers);
  int http_status() const { return http_status_; }
  size_t raw_html_bytes() const { return raw_html_bytes_; }
  bool js_active() const { return js_ != nullptr; }
  bool settled() const { return settled_; }
  int pending_network() const { return pending_network_; }
  double last_load_ms() const { return last_load_ms_; }
  size_t iframe_count() const;
  size_t blocked_assets_count() const;
  bool can_go_back() const { return history_idx_ > 0; }
  bool can_go_forward() const { return history_idx_ + 1 < static_cast<int>(history_.size()); }

  std::vector<NetworkEntry> network_log() const;
  void clear_network_log();
  std::vector<std::string> console_logs() const;
  const std::vector<std::string>& injection_warnings() const { return injection_warnings_; }
  const InjectionAudit& security_audit() const { return security_audit_; }

  void set_default_headers(std::vector<std::pair<std::string, std::string>> hdrs);
  // Shared by all tabs of a session so the session headers bind to one set of origins.
  void set_header_scope(std::shared_ptr<HeaderScope> scope);
  const std::shared_ptr<HeaderScope>& header_scope() const { return header_scope_; }
  std::shared_ptr<const FirewallContext> firewall_context() const;
  // Copies headers, allowlist, DLP, read-only and quarantine settings from another tab.
  void inherit_policy(const AiTab& parent);
  void set_read_only(bool ro) {
    read_only_ = ro;
    if (!ro) {
      tainted_read_only_ = false;
      security_audit_.tainted_read_only = false;
    }
    for (auto& [nid, slot] : iframes_) {
      if (slot.tab) slot.tab->set_read_only(ro);
    }
  }
  void set_quarantine_injections(bool q) { quarantine_injections_ = q; }
  void set_auto_taint_read_only(bool a) { auto_taint_read_only_ = a; }
  void set_egress_dlp(bool e) {
    egress_dlp_ = e;
    dlp_policy_.enabled = e;
    if (js_) js_->set_dlp_policy(dlp_policy_);
  }
  void set_dlp_policy(EgressDlpPolicy p) {
    egress_dlp_ = p.enabled;
    dlp_policy_ = std::move(p);
    if (js_) js_->set_dlp_policy(dlp_policy_);
    for (auto& [nid, slot] : iframes_) {
      if (slot.tab) slot.tab->set_dlp_policy(dlp_policy_);
    }
  }
  const EgressDlpPolicy& dlp_policy() const { return dlp_policy_; }
  void set_accept_dialogs(bool accept) {
    if (js_) js_->set_accept_dialogs(accept);
    for (auto& [nid, frame] : iframes_) {
      if (frame.tab) frame.tab->set_accept_dialogs(accept);
    }
  }
  void set_allowed_domains(std::vector<std::string> domains) {
    allowed_domains_ = std::move(domains);
    if (js_) js_->set_allowed_domains(allowed_domains_);
    for (auto& [nid, slot] : iframes_) {
      if (slot.tab) slot.tab->set_allowed_domains(allowed_domains_);
    }
  }
  void set_service_worker_manager(std::shared_ptr<ServiceWorkerManager> sw) {
    sw_manager_ = std::move(sw);
    if (js_) js_->set_service_worker_manager(sw_manager_);
  }
  void set_webrtc_registry(std::shared_ptr<WebRtcRegistry> rtc) {
    webrtc_registry_ = std::move(rtc);
    if (js_) js_->set_webrtc_registry(webrtc_registry_);
  }
  void set_auth_profile(std::shared_ptr<const AuthProfile> ap) {
    auth_profile_ = std::move(ap);
  }
  bool read_only() const { return read_only_ || tainted_read_only_; }
  bool quarantine_injections() const { return quarantine_injections_; }
  bool tainted_read_only() const { return tainted_read_only_; }
  const std::vector<std::string>& allowed_domains() const { return allowed_domains_; }
  std::map<std::string, std::string> export_local_storage() const;
  std::map<std::string, std::string> export_session_storage() const;
  void import_storage(const std::map<std::string, std::string>& local_s,
                      const std::map<std::string, std::string>& session_s);
  void import_storage(const OriginStorage& local_s, const OriginStorage& session_s);
  void share_local_storage(std::shared_ptr<SharedLocalStorage> store) {
    local_store_ = std::move(store);
    if (js_) js_->bind_local_storage(local_store_, url_.origin);
  }
  OriginStorage local_storage_by_origin() const;
  OriginStorage session_storage_by_origin() const;

 private:
  bool load_response(const HttpResponse& resp,
                     bool push_history,
                     JsMode js_mode,
                     bool skip_external_styles = false,
                     bool skip_iframes = false,
                     bool ephemeral = false);
  void record_network_entry(NetworkEntry entry);
  // keep_sources saves the downloaded text, so that a second pass during loading needs no download.
  void sync_stylesheets(bool skip_external = false, bool keep_sources = false);
  void execute_scripts();
  bool script_redirect_pending() const;
  void sync_iframes();
  void scan_hidden_injections();
  std::shared_ptr<AiTab> find_frame_tab(std::string_view frame_id) const;
  void collect_forms_recursive(std::vector<FormSummary>& out,
                               const AgentDocument& root_doc,
                               const std::string& frame_prefix) const;
  void settle_after_child_action(TabActionOutcome& parent_out);
  void compile_into_doc(AgentDocument& doc,
                        uint32_t parent_idx,
                        const std::string& frame_id,
                        bool is_iframe,
                        uint32_t root_dom_id = 0) const;
  bool trigger_form_submit(uint32_t form_id,
                           uint32_t submitter_id,
                           bool skip_validation,
                           TabActionOutcome& out,
                           const ActionRequest* request = nullptr);
  uint32_t resolve_action_target(const ActionRequest& req,
                                 std::string* out_frame_id,
                                 std::string* err_code,
                                 std::string* err_msg) const;
  TabActionOutcome act_on_dom_node(uint32_t dom_id, const ActionRequest& req);
  TabActionOutcome handle_fill_form(const ActionRequest& req);
  TabActionOutcome handle_check_form(const ActionRequest& req);
  TabActionOutcome handle_reset_form(const ActionRequest& req);
  TabActionOutcome handle_dismiss_overlays();
  TabActionOutcome handle_wait_for(const ActionRequest& req);
  TabActionOutcome handle_direct_fetch(const ActionRequest& req);
  TabActionOutcome handle_paginate(const ActionRequest& req);
  bool is_domain_allowed(const ParsedUrl& u) const;
  bool navigate_from_page(const std::string& url, std::string* error_out);
  void configure_js();
  void ensure_js();
  // Applies what a script did to the page: timers, submitted forms, navigation, styles.
  void apply_script_effects(int quiet_ms);
  void apply_firewall(HttpRequest& req, RequestMode mode) const;

  const BrowserConfig& cfg_;
  const SecurityPolicy& policy_;
  HttpClient& http_;
  CookieJar& cookies_;
  int iframe_depth_ = 0;
  std::shared_ptr<SharedJsRuntime> shared_js_rt_;
  bool read_only_ = false;
  bool quarantine_injections_ = true;
  bool auto_taint_read_only_ = false;
  bool accept_dialogs_ = false;
  bool egress_dlp_ = true;
  EgressDlpPolicy dlp_policy_;
  bool tainted_read_only_ = false;
  std::vector<std::string> allowed_domains_;
  std::shared_ptr<ServiceWorkerManager> sw_manager_;
  std::shared_ptr<WebRtcRegistry> webrtc_registry_;
  std::shared_ptr<const AuthProfile> auth_profile_;
  int last_retry_after_sec_ = 0;

  ParsedUrl url_;
  int http_status_ = 200;
  uint64_t document_id_ = 0;
  std::vector<std::string> redirect_chain_;
  size_t raw_html_bytes_ = 0;
  uint64_t current_doc_version_ = 0;
  JsMode last_js_mode_ = JsMode::Auto;
  std::vector<std::pair<std::string, std::string>> default_headers_;
  std::shared_ptr<HeaderScope> header_scope_ = std::make_shared<HeaderScope>();
  DomTree dom_;
  StyleEngine style_;
  LayoutEngine layout_;
  CanvasEngine canvas_;
  uint32_t hovered_dom_id_ = 0;
  std::vector<std::pair<std::string, std::string>> init_scripts_;
  bool record_page_events_ = false;
  std::unique_ptr<JsEngine> js_;
  std::shared_ptr<SharedLocalStorage> local_store_;
  OriginStorage persisted_local_storage_;
  OriginStorage persisted_session_storage_;
  std::vector<std::string> removed_comments_;  // from raw Markdown, scored as hidden text
  std::string agent_opened_url_;  // set while loading a page the agent asked for
  struct SheetSource {
    std::string css;
    std::string base;  // address its own imports are relative to
  };
  std::unordered_map<std::string, SheetSource> css_cache_;  // only filled while a page is loading
  size_t css_skipped_ = 0;  // stylesheets left out because they failed to load or went over the CSS limits
  int script_redirects_ = 0;  // depth of the script redirect chain being followed
  bool scripts_failed_ = false;  // scripts broke the page, so it was put back to what the server sent
  std::unordered_map<std::string, std::string> js_cache_;
  size_t js_cache_bytes_ = 0;
  std::unordered_set<std::string> attempted_font_urls_;
  struct IframeSlot {
    std::string frame_id;
    std::string initial_src;
    std::shared_ptr<AiTab> tab;
  };
  std::unordered_map<uint32_t, IframeSlot> iframes_;
  int next_frame_num_ = 1;
  size_t blocked_assets_ = 0;

  StructuredPageData structured_;
  AgentDocument current_doc_;
  std::vector<std::string> injection_warnings_;
  InjectionAudit security_audit_;
  bool settled_ = true;
  int pending_network_ = 0;
  double last_load_ms_ = 0;

  mutable std::mutex net_mu_;
  std::deque<NetworkEntry> network_log_;

  std::vector<std::string> history_;
  int history_idx_ = -1;
};

}  // namespace aib
