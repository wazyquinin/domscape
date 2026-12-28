#pragma once

#include "core/cookies.hpp"
#include "core/site_isolation.hpp"
#include "core/json.hpp"
#include "core/types.hpp"
#include "core/url.hpp"
#include "engine/canvas_engine.hpp"
#include "engine/dom_tree.hpp"
#include "engine/layout_engine.hpp"
#include "engine/service_worker.hpp"
#include "engine/style_engine.hpp"
#include "engine/wasm_runtime.hpp"
#include "net/http_client.hpp"
#include "net/webrtc_pseudo.hpp"
#include "net/websocket.hpp"

#include <quickjs.h>

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <deque>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <stop_token>
#include <string>
#include <thread>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <vector>

namespace aib {

class JsEngine;

// Lazily-initialized, thread-safe shared QuickJS JSRuntime + precompiled stripped ROM bytecode.
// Eliminates per-tab JSRuntime & atom-table duplication (~116 KB saved per JS tab) while keeping
// each tab isolated in its own minimal JSContext with strict per-tab memory & timeout limits.
class SharedJsRuntime {
 public:
  explicit SharedJsRuntime(size_t stack_limit_bytes = 512 * 1024);
  ~SharedJsRuntime();

  SharedJsRuntime(const SharedJsRuntime&) = delete;
  SharedJsRuntime& operator=(const SharedJsRuntime&) = delete;

  static std::shared_ptr<SharedJsRuntime> acquire_default(size_t stack_limit_bytes);

  JSRuntime* ensure_runtime();
  JSContext* create_context();
  void free_context(JSContext* ctx);
  size_t alloc_bytes() const noexcept { return alloc_bytes_.load(std::memory_order_relaxed); }
  size_t active_contexts() const noexcept { return active_contexts_; }

  void set_bytecode_cache_dir(std::string dir) {
    std::lock_guard<std::recursive_mutex> lk(mu_);
    bytecode_cache_dir_ = std::move(dir);
  }
  JSValue get_or_compile_script_bytecode(JSContext* ctx,
                                         std::string_view code,
                                         std::string_view filename);

  // Bytecode group ids: 0=core, 1=net, 2=url, 3=obs, 4=stubs, 5=platform, 6=compat
  const std::vector<uint8_t>& bytecode_group(int group_id) const noexcept;
  static const char* source_group(int group_id) noexcept;
  std::string bytecode_cache_dir() const {
    std::lock_guard<std::recursive_mutex> lk(mu_);
    return bytecode_cache_dir_;
  }

  std::recursive_mutex& mutex() noexcept { return mu_; }

 private:
  void precompile_all_locked();

  mutable std::recursive_mutex mu_;
  JSRuntime* rt_ = nullptr;
  size_t active_contexts_ = 0;
  std::atomic<size_t> alloc_bytes_{0};
  size_t stack_limit_bytes_ = 512 * 1024;
  std::vector<uint8_t> boot_core_;
  std::vector<uint8_t> boot_net_;
  std::vector<uint8_t> boot_url_;
  std::vector<uint8_t> boot_obs_;
  std::vector<uint8_t> boot_stubs_;
  std::vector<uint8_t> boot_platform_;
  std::vector<uint8_t> boot_compat_;
  std::vector<uint8_t> boot_intl_;
  std::unordered_map<std::string, std::vector<uint8_t>> script_bc_cache_;
  size_t script_bc_cache_bytes_ = 0;
  std::string bytecode_cache_dir_;
};

enum class JsValueKind { Undefined, Null, String, Number, Boolean, BigInt, Object, Function, Symbol };

struct JsExecResult {
  JsValueKind kind = JsValueKind::Undefined;
  bool ok = true;
  std::string value_str;
  std::string error;
  bool timed_out = false;
  bool dom_mutated = false;
  bool url_changed = false;
  bool default_prevented = false;
  std::string new_url;
  std::vector<std::string> console_logs;
};

struct SettleOutcome {
  bool settled = true;
  double elapsed_ms = 0;
  int pending_fetches = 0;
};

class JsEngine {
 public:
  JsEngine(const BrowserConfig& cfg,
           const SecurityPolicy& policy,
           DomTree& dom,
           StyleEngine& style,
           ParsedUrl& page_url,
           HttpClient& http,
           CookieJar& cookies,
           std::shared_ptr<SharedJsRuntime> shared_rt = nullptr,
           LayoutEngine* external_layout = nullptr,
           CanvasEngine* external_canvas = nullptr);
  ~JsEngine();

  JsEngine(const JsEngine&) = delete;
  JsEngine& operator=(const JsEngine&) = delete;

  void reset();
  void load_import_map(std::string_view json_str);
  bool load_ext_group(JSContext* ctx, int group_id);

  JsExecResult eval_script(std::string_view code,
                           std::string_view filename = "<script>",
                           bool await_promise = false);
  JsExecResult eval_module(std::string_view code, std::string_view module_url);
  // Answers a CDP Runtime method, or fills `err`. `doc_id` marks the handles as this page's.
  std::optional<Json> cdp_runtime(const std::string& method, const Json& params, uint64_t doc_id,
                                  std::string* err);

  JsExecResult dispatch_trusted_event(uint32_t node_id,
                                      std::string_view event_type,
                                      std::string_view key = {},
                                      uint32_t submitter_id = 0);
  void fire_dom_content_loaded();

  SettleOutcome drain_until_settled(int timeout_ms = 5000,
                                    int quiet_ms = 120,
                                    JSValueConst wait_promise = JS_UNDEFINED);

  // Accessors consumed by AiTab
  bool consume_url_changed(std::string* out_url);
  bool url_changed() const { return url_changed_; }
  const std::string& pending_url() const { return new_url_; }
  bool consume_form_submit_request(uint32_t* out_form_id, uint32_t* out_submitter_id);
  std::vector<DialogInfo> consume_dialogs();
  std::vector<std::string> consume_popups();
  bool consume_styles_dirty();
  size_t blocked_assets_count() const { return blocked_assets_.load(); }
  const std::vector<std::string>& console_logs() const { return console_logs_; }
  bool has_script_errors() const { return script_errors_; }

  void set_network_callback(std::function<void(NetworkEntry)> cb) { net_cb_ = std::move(cb); }
  void set_default_headers(std::vector<std::pair<std::string, std::string>> hdrs) {
    default_headers_ = std::move(hdrs);
  }
  const std::vector<std::pair<std::string, std::string>>& default_headers() const {
    return default_headers_;
  }
  void set_header_scope(std::shared_ptr<HeaderScope> scope) { header_scope_ = std::move(scope); }
  std::shared_ptr<const FirewallContext> firewall_context() const;
  void record_network(NetworkEntry entry) {
    if (net_cb_) net_cb_(std::move(entry));
  }
  void request_form_submit(uint32_t form_id, uint32_t submitter_id = 0) {
    pending_submit_form_id_ = form_id;
    pending_submit_submitter_id_ = submitter_id;
  }

  // Host callback surface
  DomTree& dom() { return dom_; }
  StyleEngine& style() { return style_; }
  LayoutEngine& layout() { return *layout_ptr_; }
  CanvasEngine& canvas() { return *canvas_ptr_; }
  uint32_t next_offscreen_canvas_id() { return next_offscreen_id_++; }
  void set_viewport(float w, float h) { layout_ptr_->set_viewport(w, h); }
  void scroll_to(float x, float y) { layout_ptr_->set_scroll(x, y); }
  void set_allowed_domains(std::vector<std::string> domains) {
    allowed_domains_ = std::move(domains);
  }
  void set_read_only(bool ro) { read_only_ = ro; }
  bool read_only() const { return read_only_; }
  void set_service_worker_manager(std::shared_ptr<ServiceWorkerManager> sw) {
    sw_manager_ = std::move(sw);
  }
  ServiceWorkerManager& ensure_sw_manager() {
    if (!sw_manager_) sw_manager_ = std::make_shared<ServiceWorkerManager>();
    return *sw_manager_;
  }
  void set_webrtc_registry(std::shared_ptr<WebRtcRegistry> rtc) {
    webrtc_registry_ = std::move(rtc);
  }
  WebRtcRegistry& ensure_webrtc_registry() {
    if (!webrtc_registry_) webrtc_registry_ = std::make_shared<WebRtcRegistry>();
    return *webrtc_registry_;
  }
  const std::vector<std::string>& allowed_domains() const { return allowed_domains_; }
  const EgressDlpPolicy& dlp_policy() const { return dlp_policy_; }
  void track_rtc_peer(uint32_t id) { owned_rtc_peers_.push_back(id); }
  struct PseudoWorkerSlot;
  void untrack_rtc_peer(uint32_t id);
  void poll_webrtc();
  uint32_t spawn_worker(std::string_view script_or_url, bool is_inline, std::string* err_out);
  bool post_worker(uint32_t id, std::string_view json_msg);
  void poll_workers();
  void terminate_worker(uint32_t id);
  const std::string& clipboard_text() const { return clipboard_text_; }
  void set_clipboard_text(std::string s) {
    if (s.size() <= 1024 * 1024) clipboard_text_ = std::move(s);
  }
  void set_egress_dlp(bool e) {
    egress_dlp_ = e;
    dlp_policy_.enabled = e;
  }
  void set_dlp_policy(EgressDlpPolicy p) {
    egress_dlp_ = p.enabled;
    dlp_policy_ = std::move(p);
  }
  ParsedUrl& page_url() { return page_url_; }
  std::string base_url() const { return dom_.base_url(page_url_.href); }
  HttpClient& http() { return http_; }
  CookieJar& cookies() { return cookies_; }
  const SecurityPolicy& policy() const { return policy_; }
  const BrowserConfig& cfg() const { return cfg_; }
  uint32_t open_websocket(const std::string& url, std::string* err_out);
  bool send_websocket(uint32_t ws_id, std::string_view payload, bool binary, std::string* err_out);
  void close_websocket(uint32_t ws_id, int code, std::string_view reason);
  void poll_websockets();
  bool has_open_websockets() const;
  struct WasmSlot {
    std::unique_ptr<WasmInstance> inst;
    std::vector<uint8_t> shared_mem;
    std::unordered_map<std::string, JSValue> js_imports;
  };
  uint32_t next_wasm_id() { return next_wasm_id_++; }
  std::unordered_map<uint32_t, WasmSlot>& wasm_slots() { return wasm_slots_; }
  void free_wasm_slot(uint32_t id);

  void mark_dom_mutated() { dom_mutated_ = true; }
  void mark_styles_dirty() { styles_dirty_ = true; }
  void set_has_buffered_obs_records(bool v) { has_buffered_obs_records_ = v; }
  void inc_blocked_assets() { blocked_assets_.fetch_add(1); }
  void request_navigation(const std::string& url) {
    url_changed_ = true;
    new_url_ = url;
  }
  void set_accept_dialogs(bool accept) { accept_dialogs_ = accept; }
  bool push_dialog(const std::string& type, const std::string& msg) {
    const bool accepted = type != "alert" && accept_dialogs_;
    if (pending_dialogs_.size() < 32) pending_dialogs_.push_back({type, msg, accepted});
    return accepted;
  }
  void push_popup(const std::string& url) {
    if (pending_popups_.size() < 16) pending_popups_.push_back(url);
  }
  void add_console_log(std::string msg) {
    if (msg.starts_with("[js error]") || msg.starts_with("[error]") || msg.starts_with("[timer]")) {
      script_errors_ = true;
    }
    if (console_logs_.size() < 200) console_logs_.push_back(std::move(msg));
  }
  // What a CDP client hears about: console calls by level, and "rewritten" for document.close().
  void add_page_event(std::string type, std::string text) {
    if (record_page_events_ && page_events_.size() < 200) {
      page_events_.emplace_back(std::move(type), std::move(text));
    }
  }
  uint32_t focused_node() const { return focused_node_; }
  void set_focused_node(uint32_t node_id) { focused_node_ = node_id; }
  void set_record_page_events(bool on) { record_page_events_ = on; }
  std::vector<std::pair<std::string, std::string>> take_page_events() {
    return std::exchange(page_events_, {});
  }
  void register_listener_flag(uint32_t node_id) {
    if (auto* n = dom_.node(node_id)) n->has_event_listener = true;
  }
  void bind_local_storage(std::shared_ptr<SharedLocalStorage> store, const std::string& origin) {
    local_store_ = std::move(store);
    storage_origin_ = origin;
  }
  template<class F>
  void access_storage(bool session, F fn) {
    if (session) fn(session_storage_);
    else if (local_store_ && !storage_origin_.empty() && storage_origin_ != "null")
      local_store_->access(storage_origin_, fn);
    else fn(local_storage_);
  }
  std::map<std::string, std::string>& local_storage() { return local_storage_; }
  std::map<std::string, std::string>& session_storage() { return session_storage_; }
  std::string resolve_import_specifier(std::string_view base, std::string_view specifier) const;
  std::string fetch_module_source(const std::string& module_url, std::string* err_out);
  size_t module_limit() const;

  // Non-blocking fetch() queue (worker threads NEVER touch QuickJS!)
  void enqueue_async_fetch(uint64_t req_id, HttpRequest req, std::string kind = "fetch");
  HttpResponse execute_sync_xhr(HttpRequest req);
  // Scripts the page inserts into the document itself.
  bool fetch_added_script(uint64_t req_id, const std::string& url, uint32_t node_id, bool is_module);
  void run_added_inline_script(uint32_t node_id, const std::string& code, bool is_module);

 private:
  struct CompletedFetch {
    uint64_t req_id = 0;
    HttpResponse resp;
  };
  struct AddedScript {
    uint32_t node_id = 0;
    bool is_module = false;
  };
  void finish_added_script(const CompletedFetch& cf, uint32_t node_id, bool is_module);
  struct FetchWorker {
    std::thread thread;
    std::shared_ptr<std::atomic<bool>> done;
  };
  class RuntimeScope;

  void init_runtime();
  void destroy_runtime();
  void reap_finished_fetch_threads();
  void stop_fetch_workers();
  void deliver_completed_fetches();
  void deliver_mutation_records();
  void flush_microtasks(int max_jobs = 128);
  bool drain_macrotasks_and_timers(int64_t now_ms);
  bool run_frames(int* frames_left, double* ms_left);
  int active_fetch_count() const;
  std::string extract_exception_string();
  void track_module_promise(JSValue val);
  JSValue eval_bytecode_group(JSContext* ctx, int group_id);

  static int interrupt_handler(JSContext* ctx, void* opaque);
  static char* module_normalize_cb(JSContext* ctx,
                                   const char* base_name,
                                   const char* name,
                                   void* opaque);
  static JSModuleDef* module_loader_cb(JSContext* ctx,
                                       const char* module_name,
                                       void* opaque);

  const BrowserConfig& cfg_;
  const SecurityPolicy& policy_;
  DomTree& dom_;
  StyleEngine& style_;
  ParsedUrl& page_url_;
  HttpClient& http_;
  CookieJar& cookies_;

  std::shared_ptr<SharedJsRuntime> shared_rt_;
  JSRuntime* rt_ = nullptr;
  JSContext* ctx_ = nullptr;
  uint8_t loaded_ext_mask_ = 0;
  size_t tab_alloc_bytes_ = 0;
  int scope_depth_ = 0;
  size_t active_mem_limit_ = 0;
  bool has_buffered_obs_records_ = false;

  std::chrono::steady_clock::time_point deadline_{};
  // A script run on behalf of another cannot outlast it.
  std::chrono::steady_clock::time_point deadline_cap_ = std::chrono::steady_clock::time_point::max();
  // Time each page may spend waiting for modules on top of its running time.
  static constexpr std::chrono::steady_clock::duration kModuleWait = std::chrono::seconds(4);
  std::chrono::steady_clock::duration module_wait_left_ = kModuleWait;
  std::chrono::steady_clock::duration module_wait_credit_{};
  bool timed_out_ = false;
  bool dom_mutated_ = false;
  bool styles_dirty_ = false;
  bool url_changed_ = false;
  std::string new_url_;
  uint32_t pending_submit_form_id_ = 0;
  uint32_t pending_submit_submitter_id_ = 0;
  std::function<void(NetworkEntry)> net_cb_;
  std::vector<std::pair<std::string, std::string>> default_headers_;
  std::shared_ptr<HeaderScope> header_scope_;
  std::vector<DialogInfo> pending_dialogs_;
  bool accept_dialogs_ = false;
  std::vector<std::string> pending_popups_;
  std::vector<std::string> console_logs_;
  bool record_page_events_ = false;
  uint32_t focused_node_ = 0;
  std::vector<std::pair<std::string, std::string>> page_events_;
  bool script_errors_ = false;
  std::atomic<size_t> blocked_assets_{0};
  std::shared_ptr<SharedLocalStorage> local_store_;
  std::string storage_origin_;
  std::map<std::string, std::string> local_storage_;
  std::map<std::string, std::string> session_storage_;
  std::unordered_map<std::string, std::string> import_map_;
  std::unordered_map<std::string, std::string> module_cache_;
  std::unordered_set<std::string> loaded_module_urls_;
  std::unordered_map<uint64_t, AddedScript> added_scripts_;
  int added_script_count_ = 0;

  // Async fetch worker state
  std::atomic<bool> shutting_down_{false};
  std::stop_source fetch_stop_;  // ends unfinished downloads when the page goes away
  mutable std::mutex fetch_mu_;
  std::condition_variable fetch_cv_;
  std::unordered_map<uint64_t, std::chrono::steady_clock::time_point> inflight_fetches_;
  std::deque<CompletedFetch> completed_fetches_;
  std::vector<FetchWorker> fetch_threads_;

  JSValue cdp_bridge_ = JS_UNDEFINED;

  // Live module promises (for top-level await tracking)
  std::vector<JSValue> pending_module_promises_;

  // Phase 1 platform engines (lazy; 0 bytes when unused)
  LayoutEngine owned_layout_;
  LayoutEngine* layout_ptr_ = &owned_layout_;
  CanvasEngine owned_canvas_;
  CanvasEngine* canvas_ptr_ = &owned_canvas_;
  uint32_t next_offscreen_id_ = 0x80000001u;
  std::vector<std::string> allowed_domains_;
  bool read_only_ = false;
  bool egress_dlp_ = true;
  EgressDlpPolicy dlp_policy_;
  std::shared_ptr<ServiceWorkerManager> sw_manager_;
  std::shared_ptr<WebRtcRegistry> webrtc_registry_;
  std::vector<uint32_t> owned_rtc_peers_;
  uint32_t next_worker_id_ = 1;
  std::unordered_map<uint32_t, std::unique_ptr<PseudoWorkerSlot>> workers_;
  std::string clipboard_text_;
  uint32_t next_ws_id_ = 1;
  std::unordered_map<uint32_t, std::unique_ptr<WebSocketClient>> ws_clients_;
  uint32_t next_wasm_id_ = 1;
  std::unordered_map<uint32_t, WasmSlot> wasm_slots_;
};

}  // namespace aib
