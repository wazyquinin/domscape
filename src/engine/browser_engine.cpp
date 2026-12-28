#include "core/cancellation.hpp"
#include "engine/browser_engine.hpp"

#include "agent_dom/compiler.hpp"
#include "agent_dom/diff_engine.hpp"
#include "core/memory.hpp"
#include "core/worker_thread.hpp"
#include "engine/form_engine.hpp"
#include "extract/agent_tools.hpp"
#include "extract/fast_html_extractor.hpp"
#include "extract/native_ocr.hpp"
#include "extract/official_api_adapter.hpp"
#include "extract/research_extractor.hpp"
#include "net/async_dns.hpp"
#include "net/async_fetcher.hpp"
#include "net/page_cache.hpp"
#include "net/robots.hpp"
#include "visual/gpu_manager.hpp"
#include "visual/native_renderer.hpp"
#include "visual/visual_worker.hpp"

#include <algorithm>
#include <cctype>
#include <chrono>
#include <cmath>
#include <cerrno>
#include <ctime>
#include <deque>
#include <filesystem>
#include <fstream>
#include <future>
#include <iomanip>
#include <sstream>
#include <unistd.h>
#include <sys/stat.h>
#include <thread>
#include <unordered_set>

namespace aib {

BrowserEngine::BrowserEngine(BrowserConfig cfg)
    : cfg_(std::move(cfg)),
      policy_(cfg_),
      http_(cfg_, policy_),
      shared_js_rt_(std::make_shared<SharedJsRuntime>(cfg_.js_stack_limit_bytes)),
      default_gpu_(cfg_.default_gpu) {
  configure_process_allocator();
  if (!cfg_.bytecode_cache_dir.empty()) {
    shared_js_rt_->set_bytecode_cache_dir(cfg_.bytecode_cache_dir);
  }
  if (!cfg_.auth_profile_path.empty()) {
    auto ap = std::make_shared<AuthProfile>();
    std::string aerr;
    if (load_auth_profile(cfg_.auth_profile_path, *ap, &aerr)) {
      auth_profile_ = std::move(ap);
    }
  }
  if (!cfg_.ocr_model_path.empty()) {
    NativeOcr::set_default_model_path(cfg_.ocr_model_path);
  }
}

BrowserEngine::~BrowserEngine() {
  {
    std::lock_guard lock(mu_);
    stopping_ = true;
  }
  visual_cv_.notify_all();
  if (visual_reaper_.joinable()) visual_reaper_.join();
  std::vector<std::shared_ptr<VisualSession>> vs_drop;
  {
    std::lock_guard<std::mutex> lk(mu_);
    for (auto& [id, entry] : visual_sessions_) vs_drop.push_back(std::move(entry.session));
    visual_sessions_.clear();
  }
  vs_drop.clear();
}

int64_t BrowserEngine::now_ms() {
  return std::chrono::duration_cast<std::chrono::milliseconds>(
             std::chrono::system_clock::now().time_since_epoch())
      .count();
}

SessionId BrowserEngine::ensure_session_locked(const std::optional<SessionId>& opt) {
  SessionId sid = (opt && !opt->empty()) ? *opt : "default";
  if (sessions_.find(sid) == sessions_.end()) {
    if (sessions_.size() >= cfg_.max_sessions) throw std::length_error("session limit reached");
    if (rss_limit_reached(cfg_)) throw std::length_error("process RSS limit reached");
    auto sd = std::make_shared<SessionData>();
    sd->id = sid;
    sd->read_only = cfg_.read_only;
    sd->quarantine_injections = cfg_.quarantine_injections;
    sd->auto_taint_read_only = cfg_.auto_taint_read_only;
    sd->allowed_domains = cfg_.domain_allowlist;
    sd->dlp_policy.enabled = cfg_.egress_dlp;
    sd->dlp_policy.block_pii = cfg_.block_pii;
    sd->dlp_policy.custom_secrets = cfg_.dlp_secrets;
    sd->dlp_policy.custom_patterns = cfg_.dlp_patterns;
    sd->sw_manager = std::make_shared<ServiceWorkerManager>();
    sd->webrtc_registry = std::make_shared<WebRtcRegistry>();
    sessions_[sid] = std::move(sd);
  }
  return sid;
}

std::shared_ptr<FirewallContext> BrowserEngine::SessionPolicy::firewall() const {
  auto fw = std::make_shared<FirewallContext>();
  fw->allowed_domains = allowed_domains;
  fw->dlp = dlp_policy;
  fw->read_only = read_only;
  fw->session_headers = default_headers;
  fw->header_scope = header_scope;
  return fw;
}

void BrowserEngine::apply_session_policy(AiTab& tab, const SessionPolicy& sp, bool live) const {
  tab.set_auth_profile(auth_profile_);
  tab.set_default_headers(sp.default_headers);
  tab.set_header_scope(sp.header_scope);
  tab.set_read_only(sp.read_only);
  tab.set_quarantine_injections(sp.quarantine_injections);
  tab.set_auto_taint_read_only(sp.auto_taint_read_only);
  tab.set_allowed_domains(sp.allowed_domains);
  tab.set_dlp_policy(sp.dlp_policy);
  if (live) tab.share_local_storage(sp.local_store);
  tab.import_storage(live ? OriginStorage{} : sp.local_store->snapshot(), sp.default_session_storage);
}

std::shared_ptr<BrowserEngine::TabEntry> BrowserEngine::evict_session_tab_locked(
    const SessionId& session_id) {
  // Least recently used; tabs touched in the same millisecond fall back to age.
  auto age = [](const TabEntry& e) {
    return std::make_pair(e.last_active_ms.load(), std::stoull(e.id.substr(1)));
  };
  size_t count = 0;
  auto oldest = tabs_.end();
  for (auto it = tabs_.begin(); it != tabs_.end(); ++it) {
    if (it->second->session_id != session_id) continue;
    ++count;
    if (oldest == tabs_.end() || age(*it->second) < age(*oldest->second)) {
      oldest = it;
    }
  }
  if (count < cfg_.max_session_tabs || oldest == tabs_.end()) return nullptr;
  auto dropped = std::move(oldest->second);
  tabs_.erase(oldest);
  return dropped;
}

TabId BrowserEngine::new_tab_id_locked() {
  if (tabs_.size() >= cfg_.max_tabs) throw std::length_error("tab limit reached");
  if (rss_limit_reached(cfg_)) throw std::length_error("process RSS limit reached");
  return "t" + std::to_string(next_tab_num_.fetch_add(1));
}

namespace {

std::string format_github_blob_markdown(const GitHubBlobData& blob) {
  std::string out;
  out.reserve(blob.code.size() + 256);
  out += "# " + (blob.path.empty() ? "file" : blob.path) + "\n\n";
  out += "> Language: " + (blob.language.empty() ? "text" : blob.language);
  if (blob.line_count > 0) out += " | Lines: " + std::to_string(blob.line_count);
  if (!blob.raw_url.empty()) out += " | Raw: " + blob.raw_url;
  out += "\n\n";
  std::string fence = (blob.code.find("```") != std::string::npos) ? "~~~~" : "```";
  out += fence + blob.language + "\n";
  out += blob.code;
  if (!blob.code.empty() && blob.code.back() != '\n') out.push_back('\n');
  out += fence;
  return out;
}

}  // namespace

SnapshotResult BrowserEngine::render_tab_snapshot(const TabEntry& entry,
                                                  SnapshotMode mode,
                                                  const std::string& selector,
                                                  int max_tokens,
                                                  int offset,
                                                  double elapsed_ms,
                                                  const std::string& query,
                                                  const std::string& role,
                                                  const std::string& lang) {
  SnapshotResult out;
  int budget = max_tokens > 0 ? max_tokens : cfg_.default_max_tokens;
  const AgentDocument& root_doc = entry.tab->current_doc();

  std::optional<AgentDocument> scoped_doc;
  if (!selector.empty()) {
    scoped_doc = entry.tab->compile_scoped_document(selector);
  }
  const AgentDocument& doc = scoped_doc ? *scoped_doc : root_doc;

  out.ok = true;
  out.tab_id = entry.id;
  out.session_id = entry.session_id;
  out.url = root_doc.url;
  out.title = root_doc.title;
  out.http_status = entry.tab->http_status();
  out.access_status = entry.tab->structured_data().access_status;
  out.tier_used = "native";
  out.elapsed_ms = elapsed_ms > 0 ? elapsed_ms : root_doc.elapsed_ms;
  out.settled = root_doc.settled;
  out.pending_network = root_doc.pending_network;
  out.raw_html_bytes = root_doc.raw_html_bytes;
  out.blocked_assets_count = entry.tab->blocked_assets_count();
  out.injection_warnings = entry.tab->injection_warnings();
  if (!entry.tab->security_audit().is_clean()) {
    out.security_json = entry.tab->security_audit().to_compact_json();
  }
  out.mode = snapshot_mode_to_string(mode);
  auto hints = entry.tab->analyze_page();
  out.state_hash = hints.state_hash;
  out.page_type = hints.page_type;
  out.next_hints_json = hints.to_json().dump();

  // Semantic find filter overrides interactive snapshot when query/role given!
  if (!query.empty() || !role.empty()) {
    auto r = AgentDomCompiler::render_filtered(doc, query, role, budget, offset);
    out.content = std::move(r.text);
    out.est_tokens = r.est_tokens;
    out.truncated = r.truncated;
    out.next_offset = r.next_offset;
    out.mode = "find";
    return out;
  }

  if (mode == SnapshotMode::Markdown) {
    const auto& sd = entry.tab->structured_data();
    if (selector.empty() && sd.gh_blob.has_value() && !sd.gh_blob->code.empty()) {
      std::string hdr = "[page:markdown] " + SecurityPolicy::sanitize_untrusted_text(root_doc.title, true) +
                        " (" + root_doc.url + ") [tier:native " +
                        std::to_string(static_cast<int>(elapsed_ms)) + "ms]";
      auto r = AgentDomCompiler::render_fenced_text(hdr, format_github_blob_markdown(*sd.gh_blob),
                                                    budget, offset);
      out.content = std::move(r.text);
      out.est_tokens = r.est_tokens;
      out.truncated = r.truncated;
      out.next_offset = r.next_offset;
    } else {
      auto r = AgentDomCompiler::render_markdown(doc, budget, offset);
      out.content = std::move(r.text);
      out.est_tokens = r.est_tokens;
      out.truncated = r.truncated;
      out.next_offset = r.next_offset;
    }
  } else if (mode == SnapshotMode::Diff) {
    auto d = DiffEngine::compute(entry.prev_snapshot, root_doc, budget);
    out.content = std::move(d.text);
    out.est_tokens = d.est_tokens;
    out.truncated = d.truncated;
  } else if (mode == SnapshotMode::Outline) {
    auto r = AgentDomCompiler::render_outline(doc, budget, offset);
    out.content = std::move(r.text);
    out.est_tokens = r.est_tokens;
    out.truncated = r.truncated;
    out.next_offset = r.next_offset;
  } else if (mode == SnapshotMode::Forms) {
    auto forms = entry.tab->inspect_forms();
    std::string body = FormEngine::render_forms_text(forms);
    auto r = AgentDomCompiler::render_fenced_text(
        "[page:forms] (" + root_doc.url + ") [forms:" + std::to_string(forms.size()) + "]",
        body, budget, offset);
    out.content = std::move(r.text);
    out.est_tokens = r.est_tokens;
    out.truncated = r.truncated;
    out.next_offset = r.next_offset;
  } else if (mode == SnapshotMode::Structured) {
    const auto& sd = entry.tab->structured_data();
    std::string body = ResearchExtractor::render_structured(sd, entry.tab->url(), false);
    std::string hdr = "[page:structured] (" + root_doc.url + ") [platform:" + sd.detected_platform;
    if (sd.http_status >= 400) hdr += " http:" + std::to_string(sd.http_status);
    if (!sd.access_status.empty()) hdr += " access:" + sd.access_status;
    hdr += "]";
    auto r = AgentDomCompiler::render_fenced_text(hdr, body, budget, offset);
    out.content = std::move(r.text);
    out.est_tokens = r.est_tokens;
    out.truncated = r.truncated;
    out.next_offset = r.next_offset;
  } else if (mode == SnapshotMode::Social) {
    const auto& sd = entry.tab->structured_data();
    std::string body = ResearchExtractor::render_social(sd, entry.tab->url(), false);
    std::string hdr = "[page:social] (" + root_doc.url + ") [platform:" + sd.detected_platform;
    if (sd.http_status >= 400) hdr += " http:" + std::to_string(sd.http_status);
    if (!sd.access_status.empty()) hdr += " access:" + sd.access_status;
    hdr += "]";
    auto r = AgentDomCompiler::render_fenced_text(hdr, body, budget, offset);
    out.content = std::move(r.text);
    out.est_tokens = r.est_tokens;
    out.truncated = r.truncated;
    out.next_offset = r.next_offset;
  } else if (mode == SnapshotMode::Transcript) {
    auto tr = entry.tab->fetch_transcript(lang, true);
    if (!tr.ok) {
      out.content = "[page:transcript] (" + root_doc.url + ")\n" + tr.error;
      out.est_tokens = AgentDomCompiler::estimate_tokens(out.content);
    } else {
      auto r = AgentDomCompiler::render_fenced_text(
          "[page:transcript] (" + root_doc.url + ") [lang:" + tr.language +
              (tr.auto_generated ? " auto" : "") + " cues:" + std::to_string(tr.cues.size()) + "]",
          tr.formatted_text, budget, offset);
      out.content = std::move(r.text);
      out.est_tokens = r.est_tokens;
      out.truncated = r.truncated;
      out.next_offset = r.next_offset;
    }
  } else {
    std::string scope_note = selector.empty() ? "" : ("scope=" + selector);
    auto r = AgentDomCompiler::render_interactive(doc, budget, offset, scope_note);
    out.content = std::move(r.text);
    out.est_tokens = r.est_tokens;
    out.truncated = r.truncated;
    out.next_offset = r.next_offset;
  }
  return out;
}

SnapshotResult BrowserEngine::open(const std::string& url,
                                   const std::optional<SessionId>& session_id,
                                   const std::optional<TabId>& tab_id,
                                   SnapshotMode mode,
                                   int max_tokens) {
  OpenOptions opts;
  opts.mode = mode;
  opts.max_tokens = max_tokens;
  return open_with_options(url, session_id, tab_id, opts);
}

SnapshotResult BrowserEngine::open_with_options(const std::string& url,
                                                const std::optional<SessionId>& session_id,
                                                const std::optional<TabId>& tab_id,
                                                const OpenOptions& opts) {
  auto t0 = std::chrono::steady_clock::now();
  SnapshotResult out;

  auto parsed = parse_url(url);
  if (!parsed) {
    out.ok = false;
    out.error = "invalid URL: " + url;
    return out;
  }
  auto pol = policy_.check_url(*parsed, true);
  if (!pol.allowed) {
    out.ok = false;
    out.error = pol.reason;
    return out;
  }

  std::shared_ptr<SessionData> sd;
  std::shared_ptr<TabEntry> entry;
  EgressDlpPolicy dlp_copy;
  bool new_tab = false;
  {
    std::lock_guard<std::mutex> lk(mu_);
    if (tab_id && !tab_id->empty()) {
      auto it = tabs_.find(*tab_id);
      if (it == tabs_.end() || (session_id && !session_id->empty() &&
                               *session_id != it->second->session_id)) {
        out.ok = false;
        out.error = "tab not found in session";
        return out;
      }
      entry = it->second;
    }
    SessionId sid = entry ? entry->session_id : ensure_session_locked(session_id);
    sd = sessions_.at(sid);
    if (parsed->is_http()) {
      sd->local_store->claim(parsed->origin);
      sd->default_session_storage.claim(parsed->origin);
    }
    if (!entry) {
      entry = std::make_shared<TabEntry>();
      entry->id = new_tab_id_locked();
      entry->session_id = sid;
      entry->tab = std::make_shared<AiTab>(cfg_, policy_, http_, sd->cookies, 0, shared_js_rt_);
      entry->tab->set_service_worker_manager(sd->sw_manager);
      entry->tab->set_webrtc_registry(sd->webrtc_registry);
      apply_session_policy(*entry->tab, *sd, true);
      new_tab = true;
    }
    dlp_copy = sd->dlp_policy;
  }
  if (dlp_copy.enabled) {
    auto dlp = SecurityPolicy::check_egress_dlp(*parsed, "", opts.headers,
                                                sd->cookies.export_all(), &dlp_copy);
    if (!dlp.allowed) {
      out.ok = false;
      out.error = "exfiltration_blocked: " + dlp.reason;
      return out;
    }
  }

  std::lock_guard<std::mutex> tab_lk(entry->tab_mu);
  std::string err;
  bool blocked = false;
  if (!entry->tab->navigate(parsed->href, true, &err, &blocked, opts.js_mode, opts.headers)) {
    out.ok = false;
    out.error = err;
    return out;
  }

  if (cancelled()) {
    out.ok = false;
    out.error = "cancelled";
    return out;
  }

  // Publish only after navigation succeeds. A failed open must not leave an empty tab.
  std::shared_ptr<TabEntry> evicted;  // destroyed after mu_ is released
  if (new_tab) {
    std::lock_guard<std::mutex> lk(mu_);
    auto session = sessions_.find(entry->session_id);
    if (tabs_.size() >= cfg_.max_tabs || rss_limit_reached(cfg_)) {
      out.ok = false;
      out.error = "tab or process RSS limit reached";
      return out;
    }
    if (session == sessions_.end() || session->second != sd) {
      out.ok = false;
      out.error = "session closed during navigation";
      return out;
    }
    evicted = evict_session_tab_locked(entry->session_id);
    entry->last_active_ms = now_ms();
    tabs_[entry->id] = entry;
  }

  if (!opts.wait_for_selector.empty() || !opts.wait_for_text.empty()) {
    ActionRequest wreq;
    wreq.action = "wait_for";
    wreq.wait_for_selector = opts.wait_for_selector;
    wreq.wait_for_text = opts.wait_for_text;
    wreq.wait_ms = opts.wait_timeout_ms > 0 ? opts.wait_timeout_ms : cfg_.settle_timeout_ms;
    auto wr = entry->tab->act(wreq);
    if (!wr.ok) {
      out.ok = false;
      out.tab_id = entry->id;
      out.session_id = entry->session_id;
      out.error = wr.error;
      return out;
    }
  }

  double total_ms = std::chrono::duration<double, std::milli>(
                        std::chrono::steady_clock::now() - t0)
                        .count();
  entry->last_active_ms = now_ms();
  entry->prev_snapshot = DiffEngine::capture_snapshot(entry->tab->current_doc());
  if (opts.skip_snapshot) {
    out.ok = true;
    out.tab_id = entry->id;
    out.session_id = entry->session_id;
    if (!entry->tab->security_audit().is_clean()) {
      out.security_json = entry->tab->security_audit().to_compact_json();
    }
    return out;
  }
  return render_tab_snapshot(*entry, opts.mode, {}, opts.max_tokens, 0, total_ms, {}, {}, opts.lang);
}

SnapshotResult BrowserEngine::snapshot(const TabId& tab_id,
                                       SnapshotMode mode,
                                       const std::string& selector,
                                       int max_tokens,
                                       int offset,
                                       const std::string& query,
                                       const std::string& role,
                                       const std::string& lang) {
  std::shared_ptr<TabEntry> entry;
  {
    std::lock_guard<std::mutex> lk(mu_);
    auto it = tabs_.find(tab_id);
    if (it != tabs_.end()) entry = it->second;
  }
  if (!entry) {
    SnapshotResult out;
    out.ok = false;
    out.error = "tab not found: " + tab_id;
    return out;
  }
  std::lock_guard<std::mutex> tab_lk(entry->tab_mu);
  auto res = render_tab_snapshot(*entry, mode, selector, max_tokens, offset, 0, query, role, lang);
  entry->last_active_ms = now_ms();
  entry->prev_snapshot = DiffEngine::capture_snapshot(entry->tab->current_doc());
  return res;
}

ActionResult BrowserEngine::act(const TabId& tab_id, const ActionRequest& req) {
  return act_guarded(tab_id, req, {});
}

ActionResult BrowserEngine::act_guarded(const TabId& tab_id, const ActionRequest& req,
                                        const std::function<bool(const AiTab&)>& current) {
  ActionResult out;
  out.tab_id = tab_id;

  std::shared_ptr<TabEntry> entry;
  std::shared_ptr<SessionData> sd;
  {
    std::lock_guard<std::mutex> lk(mu_);
    auto it = tabs_.find(tab_id);
    if (it != tabs_.end()) {
      entry = it->second;
      auto sit = sessions_.find(entry->session_id);
      if (sit != sessions_.end()) sd = sit->second;
    }
  }
  if (!entry || !sd) {
    out.ok = false;
    out.error_code = "not_found";
    out.error = "tab not found: " + tab_id;
    return out;
  }
  out.session_id = entry->session_id;

  std::vector<std::string> popup_urls;
  std::string opener_url;
  {
    std::lock_guard<std::mutex> tab_lk(entry->tab_mu);
    if (current && !current(*entry->tab)) {
      out.ok = false;
      out.error_code = "stale_state";
      return out;
    }
    opener_url = entry->tab->url().href;
    auto ar = entry->tab->act(req);
    out.ok = ar.ok;
    out.error = ar.error;
    out.error_code = ar.error_code;
    out.tier_used = "native";
    out.url = entry->tab->url().href;
    out.settled = ar.settled;
    out.dialogs = std::move(ar.dialogs);
    out.diff = std::move(ar.diff);
    out.extra_json = std::move(ar.extra_json);
    out.state_hash = std::move(ar.state_hash);
    out.no_op = ar.no_op;
    out.est_tokens = ar.est_tokens;
    out.truncated = ar.truncated;
    out.elapsed_ms = ar.elapsed_ms;
    popup_urls = std::move(ar.popup_urls);
    entry->last_active_ms = now_ms();
    entry->prev_snapshot = DiffEngine::capture_snapshot(entry->tab->current_doc());
  }

  // Open any target="_blank" or window.open() popups as native child tabs in the same session!
  SessionPolicy popup_policy;
  if (!popup_urls.empty()) {
    std::lock_guard<std::mutex> lk(mu_);
    popup_policy = *sd;
  }
  for (const auto& purl : popup_urls) {
    auto popup_tab = std::make_shared<AiTab>(cfg_, policy_, http_, sd->cookies, 0, shared_js_rt_);
    popup_tab->set_service_worker_manager(sd->sw_manager);
    popup_tab->set_webrtc_registry(sd->webrtc_registry);
    apply_session_policy(*popup_tab, popup_policy, true);
    TabNavigateOptions popts;
    popts.initiator = opener_url;
    {
      // Also carries over a read-only taint the opener picked up on its own.
      std::lock_guard<std::mutex> tab_lk(entry->tab_mu);
      popup_tab->inherit_policy(*entry->tab);
    }
    std::string perr;
    if (popup_tab->navigate_with_options(purl, popts, &perr, nullptr)) {
      auto new_entry = std::make_shared<TabEntry>();
      std::lock_guard<std::mutex> lk(mu_);
      new_entry->id = new_tab_id_locked();
      new_entry->session_id = entry->session_id;
      new_entry->tab = popup_tab;
      new_entry->prev_snapshot = DiffEngine::capture_snapshot(popup_tab->current_doc());
      new_entry->last_active_ms = now_ms();
      auto old = evict_session_tab_locked(new_entry->session_id);
      tabs_[new_entry->id] = new_entry;
      if (out.opened_tab_id.empty()) out.opened_tab_id = new_entry->id;
    }
  }

  return out;
}

ExtractResult BrowserEngine::extract(const TabId& tab_id,
                                     ExtractFormat format,
                                     const std::string& selector,
                                     int max_tokens,
                                     int offset) {
  ExtractOptions opts;
  opts.format = format;
  opts.selector = selector;
  opts.max_tokens = max_tokens;
  opts.offset = offset;
  return extract_with_options(tab_id, opts);
}

ExtractResult BrowserEngine::extract_with_options(const TabId& tab_id, const ExtractOptions& opts) {
  // Social, structured and media formats read the raw response, not the quarantined document.
  ExtractResult out = extract_raw(tab_id, opts);
  if (out.quarantine && out.saved_path.empty()) {
    out.content = SecurityPolicy::quarantine_text(out.content, true);
  }
  return out;
}

ExtractResult BrowserEngine::extract_raw(const TabId& tab_id, const ExtractOptions& opts) {
  ExtractResult out;
  out.tab_id = tab_id;
  std::shared_ptr<TabEntry> entry;
  {
    std::lock_guard<std::mutex> lk(mu_);
    auto it = tabs_.find(tab_id);
    if (it != tabs_.end()) {
      entry = it->second;
      entry->last_active_ms = now_ms();
    }
  }
  if (!entry) {
    out.ok = false;
    out.error = "tab not found: " + tab_id;
    return out;
  }

  std::lock_guard<std::mutex> tab_lk(entry->tab_mu);
  const AgentDocument& root_doc = entry->tab->current_doc();
  bool save_file = !opts.output_path.empty();
  int budget = opts.max_tokens > 0 ? opts.max_tokens
                                   : (save_file ? 2000000 : cfg_.default_max_tokens);
  out.ok = true;
  out.session_id = entry->session_id;
  out.url = root_doc.url;
  out.http_status = entry->tab->http_status();
  out.access_status = entry->tab->structured_data().access_status;
  out.tier_used = "native";
  out.quarantine = entry->tab->quarantine_injections();
  out.format = extract_format_to_string(opts.format);
  if (!entry->tab->security_audit().is_clean()) {
    out.security_json = entry->tab->security_audit().to_compact_json();
  }

  auto finish_save = [&](const std::string& raw) -> ExtractResult {
    const std::string payload =
        out.quarantine ? SecurityPolicy::quarantine_text(raw, true) : raw;
    namespace fs = std::filesystem;
    std::error_code ec;
    fs::path p(opts.output_path);
    if (p.has_parent_path()) fs::create_directories(p.parent_path(), ec);
    std::ofstream ofs(opts.output_path, std::ios::binary | std::ios::trunc);
    if (!ofs.is_open()) {
      out.ok = false;
      out.error = "failed to open output file: " + opts.output_path;
      return out;
    }
    ofs.write(payload.data(), static_cast<std::streamsize>(payload.size()));
    ofs.flush();
    if (!ofs.good()) {
      out.ok = false;
      out.error = "failed to write output file: " + opts.output_path;
      return out;
    }
    out.saved_path = opts.output_path;
    out.saved_bytes = payload.size();
    out.est_tokens = AgentDomCompiler::estimate_tokens(payload);
    out.truncated = false;
    out.next_offset = 0;
    out.content = "Saved " + out.format + " (" + std::to_string(out.saved_bytes) +
                  " bytes) to " + out.saved_path;
    return out;
  };

  if (save_file && opts.format == ExtractFormat::Markdown &&
      opts.query.empty() && opts.role.empty()) {
    std::optional<AgentDocument> scoped;
    if (!opts.selector.empty()) {
      scoped = entry->tab->compile_scoped_document(opts.selector);
    }
    const AgentDocument& doc = scoped ? *scoped : root_doc;
    std::time_t now_t = std::time(nullptr);
    std::tm utc_tm{};
    gmtime_r(&now_t, &utc_tm);
    char ts_buf[32] = {};
    std::strftime(ts_buf, sizeof(ts_buf), "%Y-%m-%dT%H:%M:%SZ", &utc_tm);
    auto yaml_esc = [](std::string_view s) {
      std::string o = "\"";
      for (char c : s) {
        if (c == '"' || c == '\\') { o.push_back('\\'); o.push_back(c); }
        else if (c == '\n' || c == '\r') o.push_back(' ');
        else o.push_back(c);
      }
      o.push_back('"');
      return o;
    };
    std::string title = doc.title.empty() ? doc.url : doc.title;
    const auto& sd = entry->tab->structured_data();
    std::string md_body = (opts.selector.empty() && !opts.include_nav && sd.gh_blob.has_value() && !sd.gh_blob->code.empty())
                              ? format_github_blob_markdown(*sd.gh_blob)
                              : AgentDomCompiler::render_clean_markdown(doc, {.include_nav = opts.include_nav});
    std::string full;
    full.reserve(md_body.size() + 256);
    full += "---\n";
    full += "title: " + yaml_esc(title) + "\n";
    full += "source: " + yaml_esc(doc.url) + "\n";
    full += "captured_at: " + yaml_esc(ts_buf) + "\n";
    full += "---\n\n";
    if (!md_body.starts_with("# ")) {
      full += "# " + SecurityPolicy::sanitize_untrusted_text(title, true) + "\n\n";
    }
    full += md_body;
    return finish_save(full);
  }

  if (opts.format == ExtractFormat::Forms) {
    auto forms = entry->tab->inspect_forms();
    out.extra_json = FormEngine::forms_to_json(forms).dump();
    std::string body = opts.json_output ? FormEngine::forms_to_json(forms).dump(2)
                                        : FormEngine::render_forms_text(forms);
    if (save_file) return finish_save(body);
    auto r = AgentDomCompiler::render_fenced_text(
        "[extract:forms] (" + root_doc.url + ") [count:" + std::to_string(forms.size()) + "]",
        body, budget, opts.offset);
    out.content = std::move(r.text);
    out.est_tokens = r.est_tokens;
    out.truncated = r.truncated;
    out.next_offset = r.next_offset;
    return out;
  }

  if (opts.format == ExtractFormat::Structured) {
    const auto& sd = entry->tab->structured_data();
    std::string body = ResearchExtractor::render_structured(sd, entry->tab->url(), opts.json_output);
    if (save_file) return finish_save(body);
    std::string hdr = "[extract:structured] (" + root_doc.url + ") [platform:" + sd.detected_platform;
    if (sd.http_status >= 400) hdr += " http:" + std::to_string(sd.http_status);
    if (!sd.access_status.empty()) hdr += " access:" + sd.access_status;
    hdr += "]";
    auto r = AgentDomCompiler::render_fenced_text(hdr, body, budget, opts.offset);
    out.content = std::move(r.text);
    out.est_tokens = r.est_tokens;
    out.truncated = r.truncated;
    out.next_offset = r.next_offset;
    return out;
  }

  if (opts.format == ExtractFormat::Social) {
    const auto& sd = entry->tab->structured_data();
    std::string body = ResearchExtractor::render_social(sd, entry->tab->url(), opts.json_output);
    if (save_file) return finish_save(body);
    std::string hdr = "[extract:social] (" + root_doc.url + ") [platform:" + sd.detected_platform;
    if (sd.http_status >= 400) hdr += " http:" + std::to_string(sd.http_status);
    if (!sd.access_status.empty()) hdr += " access:" + sd.access_status;
    hdr += "]";
    auto r = AgentDomCompiler::render_fenced_text(hdr, body, budget, opts.offset);
    out.content = std::move(r.text);
    out.est_tokens = r.est_tokens;
    out.truncated = r.truncated;
    out.next_offset = r.next_offset;
    return out;
  }

  if (opts.format == ExtractFormat::Media && entry->tab->structured_data().media_info.has_value()) {
    const auto& minfo = *entry->tab->structured_data().media_info;
    out.extra_json = minfo.to_json(root_doc.url).dump();
    std::string body = opts.json_output ? minfo.to_json(root_doc.url).dump(2)
                                        : minfo.to_markdown(root_doc.url);
    if (save_file) return finish_save(body);
    auto r = AgentDomCompiler::render_fenced_text(
        "[extract:media] (" + root_doc.url + ") [" + minfo.format + " " +
            std::to_string(minfo.width) + "x" + std::to_string(minfo.height) + "]",
        body, budget, opts.offset);
    out.content = std::move(r.text);
    out.est_tokens = r.est_tokens;
    out.truncated = r.truncated;
    out.next_offset = r.next_offset;
    return out;
  }
  if (opts.format == ExtractFormat::Media && entry->tab->canvas_engine().has_canvases()) {
    Json cj = entry->tab->canvas_engine().to_json(entry->tab->dom());
    out.extra_json = cj.dump();
    std::string body = opts.json_output ? cj.dump(2)
                                        : entry->tab->canvas_engine().to_markdown(entry->tab->dom());
    if (save_file) return finish_save(body);
    auto r = AgentDomCompiler::render_fenced_text(
        "[extract:media] (" + root_doc.url + ") [canvas x" +
            std::to_string(entry->tab->canvas_engine().canvas_count()) + "]",
        body, budget, opts.offset);
    out.content = std::move(r.text);
    out.est_tokens = r.est_tokens;
    out.truncated = r.truncated;
    out.next_offset = r.next_offset;
    return out;
  }

  if (opts.format == ExtractFormat::Transcript) {
    auto tr = entry->tab->fetch_transcript(opts.lang, opts.include_timestamps);
    if (!tr.ok) {
      out.ok = false;
      out.error = tr.error;
      return out;
    }
    out.extra_json = Json::object({
        {"language", tr.language},
        {"track_name", tr.track_name},
        {"auto_generated", tr.auto_generated},
        {"cues_count", tr.cues.size()},
    }).dump();
    if (save_file) return finish_save(tr.formatted_text);
    auto r = AgentDomCompiler::render_fenced_text(
        "[extract:transcript] (" + root_doc.url + ") [lang:" + tr.language +
            (tr.auto_generated ? " auto" : "") + " cues:" + std::to_string(tr.cues.size()) + "]",
        tr.formatted_text, budget, opts.offset);
    out.content = std::move(r.text);
    out.est_tokens = r.est_tokens;
    out.truncated = r.truncated;
    out.next_offset = r.next_offset;
    return out;
  }

  if (opts.format == ExtractFormat::Network) {
    auto log = entry->tab->network_log();
    Json arr = Json::array();
    std::ostringstream oss;
    for (const auto& e : log) {
      arr.push_back(Json::object({
          {"kind", e.kind}, {"method", e.method}, {"url", e.url}, {"status", e.status_code},
          {"content_type", e.content_type}, {"bytes", e.bytes}, {"elapsed_ms", e.elapsed_ms},
          {"ok", e.ok}, {"blocked", e.blocked}, {"error", e.error},
          {"body_preview", e.body_preview},
      }));
      oss << "[" << e.kind << "] " << e.method << " " << e.status_code << " " << e.url
          << " (" << e.bytes << "B, " << static_cast<int>(e.elapsed_ms) << "ms)";
      if (!e.content_type.empty()) oss << " ct=" << e.content_type;
      if (e.blocked) oss << " BLOCKED";
      if (!e.error.empty()) oss << " err=" << e.error;
      oss << "\n";
      if (!e.body_preview.empty()) {
        std::string pv = e.body_preview.substr(0, std::min<size_t>(e.body_preview.size(), 400));
        oss << "  preview: " << SecurityPolicy::sanitize_untrusted_text(pv, true) << "\n";
      }
    }
    out.extra_json = arr.dump();
    std::string body = opts.json_output ? arr.dump(2) : (log.empty() ? "(no network requests recorded)\n" : oss.str());
    if (save_file) return finish_save(body);
    auto r = AgentDomCompiler::render_fenced_text(
        "[extract:network] (" + root_doc.url + ") [requests:" + std::to_string(log.size()) + "]",
        body, budget, opts.offset);
    out.content = std::move(r.text);
    out.est_tokens = r.est_tokens;
    out.truncated = r.truncated;
    out.next_offset = r.next_offset;
    return out;
  }

  if (opts.format == ExtractFormat::Console) {
    auto logs = entry->tab->console_logs();
    std::ostringstream oss;
    for (const auto& l : logs) oss << l << "\n";
    std::string body = logs.empty() ? "(no console logs)\n" : oss.str();
    if (save_file) return finish_save(body);
    auto r = AgentDomCompiler::render_fenced_text(
        "[extract:console] (" + root_doc.url + ") [lines:" + std::to_string(logs.size()) + "]",
        body, budget, opts.offset);
    out.content = std::move(r.text);
    out.est_tokens = r.est_tokens;
    out.truncated = r.truncated;
    out.next_offset = r.next_offset;
    return out;
  }

  if (opts.format == ExtractFormat::Schema) {
    std::string perr;
    auto schema_j = Json::parse(opts.schema_json, &perr);
    if (!schema_j || !schema_j->is_object()) {
      out.ok = false;
      out.error = "schema extract requires valid JSON object: " + perr;
      return out;
    }
    Json res = entry->tab->extract_schema(*schema_j);
    out.extra_json = res.dump();
    std::string body = res.dump(opts.json_output ? 2 : -1);
    if (save_file) return finish_save(res.dump(2));
    auto r = AgentDomCompiler::render_fenced_text(
        "[extract:schema] (" + root_doc.url + ")", body, budget, opts.offset);
    out.content = std::move(r.text);
    out.est_tokens = r.est_tokens;
    out.truncated = r.truncated;
    out.next_offset = r.next_offset;
    return out;
  }

  if (opts.format == ExtractFormat::Apis) {
    Json apis = entry->tab->discover_apis();
    out.extra_json = apis.dump();
    std::string body = ApiDiscovery::render_apis(apis, opts.json_output);
    if (save_file) return finish_save(body);
    auto r = AgentDomCompiler::render_fenced_text(
        "[extract:apis] (" + root_doc.url + ") [endpoints:" +
            std::to_string(apis.value_int("endpoint_count", 0)) + "]",
        body, budget, opts.offset);
    out.content = std::move(r.text);
    out.est_tokens = r.est_tokens;
    out.truncated = r.truncated;
    out.next_offset = r.next_offset;
    return out;
  }

  std::optional<AgentDocument> scoped;
  if (!opts.selector.empty()) {
    scoped = entry->tab->compile_scoped_document(opts.selector);
  }
  const AgentDocument& doc = scoped ? *scoped : root_doc;
  const auto& sd_ext = entry->tab->structured_data();
  if (!save_file && opts.format == ExtractFormat::Markdown &&
      opts.selector.empty() && opts.query.empty() && opts.role.empty() && !opts.include_nav &&
      sd_ext.gh_blob.has_value() && !sd_ext.gh_blob->code.empty()) {
    std::string hdr = "[extract:markdown] (" + root_doc.url + ") [platform:github_blob]";
    auto r = AgentDomCompiler::render_fenced_text(hdr, format_github_blob_markdown(*sd_ext.gh_blob),
                                                  budget, opts.offset);
    out.content = std::move(r.text);
    out.est_tokens = r.est_tokens;
    out.truncated = r.truncated;
    out.next_offset = r.next_offset;
    return out;
  }
  auto r = AgentDomCompiler::render_extract(doc, opts.format, budget, opts.offset, opts.query, opts.role,
                                            opts.include_nav);
  if (save_file) return finish_save(r.text);
  out.content = std::move(r.text);
  out.est_tokens = r.est_tokens;
  out.truncated = r.truncated;
  out.next_offset = r.next_offset;
  return out;
}

EvalResult BrowserEngine::eval_js(const TabId& tab_id,
                                  const std::string& expression,
                                  bool await_promise) {
  EvalResult out;
  out.tab_id = tab_id;
  std::shared_ptr<TabEntry> entry;
  {
    std::lock_guard<std::mutex> lk(mu_);
    auto it = tabs_.find(tab_id);
    if (it != tabs_.end()) {
      entry = it->second;
      entry->last_active_ms = now_ms();
    }
  }
  if (!entry) {
    out.ok = false;
    out.error = "tab not found: " + tab_id;
    return out;
  }
  std::lock_guard<std::mutex> tab_lk(entry->tab_mu);
  std::string err;
  out.value = entry->tab->eval_js(expression, &err, await_promise, &out.kind);
  if (!err.empty()) {
    out.ok = false;
    out.error = err;
  }
  return out;
}

bool BrowserEngine::set_session_headers(
    const SessionId& session_id,
    const std::vector<std::pair<std::string, std::string>>& headers,
    const std::vector<std::string>& origins) {
  std::vector<std::shared_ptr<TabEntry>> matching_tabs;
  {
    std::lock_guard<std::mutex> lk(mu_);
    SessionId sid = ensure_session_locked(session_id);
    auto& sd = sessions_[sid];
    sd->default_headers = headers;
    sd->header_scope->reset(origins);
    for (auto& [tid, entry] : tabs_) {
      if (entry->session_id == sid) matching_tabs.push_back(entry);
    }
  }
  for (auto& entry : matching_tabs) {
    std::lock_guard<std::mutex> tab_lk(entry->tab_mu);
    entry->tab->set_default_headers(headers);
  }
  return true;
}

std::vector<std::string> BrowserEngine::session_header_origins(const SessionId& session_id) {
  std::lock_guard<std::mutex> lk(mu_);
  return sessions_[ensure_session_locked(session_id)]->header_scope->origins();
}

bool BrowserEngine::set_session_cookies(const SessionId& session_id,
                                        const std::vector<Cookie>& cookies) {
  std::lock_guard<std::mutex> lk(mu_);
  SessionId sid = ensure_session_locked(session_id);
  sessions_[sid]->cookies.import_cookies(cookies);
  return true;
}

bool BrowserEngine::set_session_policy(
    const SessionId& session_id,
    std::optional<bool> read_only,
    const std::optional<std::vector<std::string>>& allowed_domains,
    std::optional<bool> quarantine_injections,
    std::optional<bool> auto_taint_read_only,
    std::optional<bool> block_pii,
    const std::optional<std::vector<std::string>>& dlp_secrets,
    const std::optional<std::vector<std::string>>& dlp_patterns,
    std::vector<std::string>* refused) {
  std::vector<std::shared_ptr<TabEntry>> matching;
  bool eff_ro = false;
  bool eff_qi = cfg_.quarantine_injections;
  bool eff_at = cfg_.auto_taint_read_only;
  std::vector<std::string> eff_doms;
  EgressDlpPolicy eff_dlp;
  // Rules only get stricter. The caller is an agent that may be following a hidden instruction
  // from a page, so it must not be able to switch its own protection off.
  auto refuse = [&](const char* name) {
    if (refused) refused->push_back(name);
  };
  auto tighten = [&](bool& cur, std::optional<bool> want, bool strict, const char* name) {
    if (!want.has_value()) return;
    if (*want == strict) cur = strict;
    else if (cur == strict) refuse(name);
  };
  auto add_all = [](std::vector<std::string>& cur, const std::vector<std::string>& extra) {
    for (const auto& e : extra) {
      if (std::find(cur.begin(), cur.end(), e) == cur.end()) cur.push_back(e);
    }
  };
  {
    std::lock_guard<std::mutex> lk(mu_);
    SessionId sid = ensure_session_locked(session_id);
    auto& sd = sessions_[sid];
    tighten(sd->read_only, read_only, true, "read_only");
    tighten(sd->quarantine_injections, quarantine_injections, true, "quarantine_injections");
    tighten(sd->auto_taint_read_only, auto_taint_read_only, true, "auto_taint");
    tighten(sd->dlp_policy.block_pii, block_pii, true, "block_pii");
    if (allowed_domains.has_value()) {
      if (sd->allowed_domains.empty()) {
        sd->allowed_domains = *allowed_domains;
      } else {
        std::vector<std::string> narrowed;
        for (const auto& want : *allowed_domains) {
          if (SecurityPolicy::matches_domain_list_static(want, sd->allowed_domains)) {
            add_all(narrowed, {want});
            continue;
          }
          bool covers = false;
          for (const auto& cur : sd->allowed_domains) {
            if (SecurityPolicy::matches_domain_list_static(cur, {want})) {
              add_all(narrowed, {cur});
              covers = true;
            }
          }
          if (!covers) refuse("allowed_domains");
        }
        if (narrowed.empty()) refuse("allowed_domains");
        else sd->allowed_domains = std::move(narrowed);
      }
    }
    if (dlp_secrets.has_value()) add_all(sd->dlp_policy.custom_secrets, *dlp_secrets);
    if (dlp_patterns.has_value()) add_all(sd->dlp_policy.custom_patterns, *dlp_patterns);
    eff_ro = sd->read_only;
    eff_qi = sd->quarantine_injections;
    eff_at = sd->auto_taint_read_only;
    eff_doms = sd->allowed_domains;
    eff_dlp = sd->dlp_policy;
    for (auto& [tid, entry] : tabs_) {
      if (entry->session_id == sid) matching.push_back(entry);
    }
  }
  for (auto& entry : matching) {
    std::lock_guard<std::mutex> tab_lk(entry->tab_mu);
    if (read_only.has_value()) entry->tab->set_read_only(eff_ro);
    if (quarantine_injections.has_value()) entry->tab->set_quarantine_injections(eff_qi);
    if (auto_taint_read_only.has_value()) entry->tab->set_auto_taint_read_only(eff_at);
    entry->tab->set_allowed_domains(eff_doms);
    entry->tab->set_dlp_policy(eff_dlp);
  }
  return true;
}

Json BrowserEngine::query_corpus(const std::string& query,
                                 const std::string& corpus_path,
                                 int top_k,
                                 int max_tokens,
                                 const std::optional<SessionId>& session_id) {
  CorpusQueryResult qr;
  if (!corpus_path.empty()) {
    qr = CorpusQueryEngine::query_jsonl(corpus_path, query, top_k, max_tokens);
  } else {
    std::vector<std::shared_ptr<TabEntry>> snap_tabs;
    {
      std::lock_guard<std::mutex> lk(mu_);
      for (const auto& [tid, entry] : tabs_) {
        if (session_id && !session_id->empty() && entry->session_id != *session_id) continue;
        snap_tabs.push_back(entry);
      }
    }
    std::vector<std::tuple<std::string, std::string, std::string>> docs;
    docs.reserve(snap_tabs.size());
    for (const auto& entry : snap_tabs) {
      std::lock_guard<std::mutex> tab_lk(entry->tab_mu);
      const auto& doc = entry->tab->current_doc();
      docs.emplace_back(doc.url, doc.title, AgentDomCompiler::render_clean_markdown(doc));
    }
    qr = CorpusQueryEngine::query_documents(docs, query, top_k, max_tokens);
  }
  Json hits_j = Json::array();
  for (const auto& h : qr.hits) {
    hits_j.push_back(Json::object({
        {"url", h.url}, {"title", h.title}, {"score", h.score}, {"passage", h.passage},
    }));
  }
  return Json::object({
      {"ok", qr.ok},
      {"error", qr.error},
      {"docs_scanned", qr.docs_scanned},
      {"passages_scanned", qr.passages_scanned},
      {"est_tokens", qr.est_tokens},
      {"formatted", qr.formatted},
      {"hits", std::move(hits_j)},
  });
}

Json BrowserEngine::monitor_diff(const std::string& url,
                                 const std::string& cache_dir,
                                 const std::optional<SessionId>& session_id,
                                 int max_tokens) {
  std::shared_ptr<SessionData> sd;
  std::shared_ptr<const FirewallContext> firewall;
  {
    std::lock_guard<std::mutex> lk(mu_);
    SessionId sid = ensure_session_locked(session_id);
    sd = sessions_[sid];
    if (auto pu = parse_url(url); pu && !sd->default_headers.empty()) sd->header_scope->claim(*pu);
    firewall = sd->firewall();
  }
  std::string eff_dir = cache_dir.empty() ? cfg_.cache_dir : cache_dir;
  auto r = PageCache::monitor_diff(url, eff_dir, http_, policy_, sd->cookies, firewall, max_tokens);
  return Json::object({
      {"ok", r.ok},
      {"error", r.error},
      {"url", r.url},
      {"final_url", r.final_url},
      {"http_status", r.http_status},
      {"changed", r.changed},
      {"first_visit", r.first_visit},
      {"not_modified_304", r.not_modified_304},
      {"state_hash", r.state_hash},
      {"prev_state_hash", r.prev_state_hash},
      {"added_lines", r.added_lines},
      {"removed_lines", r.removed_lines},
      {"est_tokens", r.est_tokens},
      {"diff_text", r.diff_text},
  });
}

void BrowserEngine::reap_idle_visual_sessions() {
  int64_t now = now_ms();
  std::vector<std::shared_ptr<VisualSession>> expired;
  {
    std::lock_guard<std::mutex> lk(mu_);
    for (auto it = visual_sessions_.begin(); it != visual_sessions_.end();) {
      if (it->second.session.use_count() == 1 && it->second.idle_timeout_ms > 0 &&
          now - it->second.last_active_ms >= it->second.idle_timeout_ms) {
        expired.push_back(std::move(it->second.session));
        it = visual_sessions_.erase(it);
      } else {
        ++it;
      }
    }
  }
  expired.clear();
}

namespace {

Json items_to_json(const OriginStorage::Items& items) {
  Json j = Json::object();
  for (const auto& [k, v] : items) j[k] = v;
  return j;
}

Json storage_to_json(const OriginStorage& st) {
  Json j = Json::object();
  for (const auto& [origin, items] : st.by_origin()) j[origin] = items_to_json(items);
  // Imported items that no site has claimed yet have no origin.
  if (!st.unclaimed().empty()) j[""] = items_to_json(st.unclaimed());
  return j;
}

OriginStorage::Items items_from_json(const Json& j) {
  OriginStorage::Items items;
  for (const auto& [k, v] : j.as_object()) {
    if (v.is_string()) items[k] = v.as_string_ref();
  }
  return items;
}

// Old session files have no origins: their items wait for the first site the agent opens.
void import_storage_json(const Json& j, const char* flat_key, OriginStorage& st) {
  auto add_unclaimed = [&st](const Json& src) {
    auto items = st.unclaimed();
    for (auto& [k, v] : items_from_json(src)) items[k] = v;
    st.set_unclaimed(std::move(items));
  };
  const std::string by_origin_key = std::string(flat_key) + "_by_origin";
  if (j.contains(by_origin_key) && j[by_origin_key].is_object()) {
    for (const auto& [origin, items] : j[by_origin_key].as_object()) {
      if (!items.is_object()) continue;
      if (origin.empty()) {
        add_unclaimed(items);
        continue;
      }
      auto pu = parse_url(origin);
      if (pu) st.merge(pu->origin, items_from_json(items));
    }
  } else if (j.contains(flat_key) && j[flat_key].is_object()) {
    add_unclaimed(j[flat_key]);
  }
}

}  // namespace

Json BrowserEngine::export_session_json(const SessionId& session_id) {
  SessionId sid;
  std::shared_ptr<SessionData> sd;
  std::vector<std::pair<std::string, std::string>> hdrs_copy;
  OriginStorage ls;
  OriginStorage ss;
  std::vector<std::shared_ptr<TabEntry>> matching_tabs;
  {
    std::lock_guard<std::mutex> lk(mu_);
    sid = ensure_session_locked(session_id);
    sd = sessions_[sid];
    hdrs_copy = sd->default_headers;
    ls = sd->local_store->snapshot();
    ss = sd->default_session_storage;
    for (const auto& [tid, entry] : tabs_) {
      if (entry->session_id == sid) matching_tabs.push_back(entry);
    }
  }

  Json cookies_j = Json::array();
  for (const auto& c : sd->cookies.export_all()) {
    cookies_j.push_back(Json::object({
        {"name", c.name}, {"value", c.value}, {"domain", c.domain}, {"path", c.path},
        {"host_only", c.host_only}, {"secure", c.secure}, {"http_only", c.http_only},
        {"same_site", c.same_site}, {"persistent", c.persistent},
        {"expires_epoch_s", c.expires_epoch_s},
    }));
  }
  Json headers_j = Json::object();
  for (const auto& [k, v] : hdrs_copy) headers_j[k] = v;
  std::map<std::string, int64_t> latest;

  for (const auto& entry : matching_tabs) {
    std::lock_guard<std::mutex> tab_lk(entry->tab_mu);
    const auto tab_ss = entry->tab->session_storage_by_origin();
    // A session snapshot can restore one tab per origin. Never combine tab-private keys.
    for (const auto& [origin, items] : tab_ss.by_origin()) {
      if (!latest.contains(origin) || entry->last_active_ms >= latest.at(origin)) {
        ss.put(origin, items);
        latest[origin] = entry->last_active_ms;
      }
    }
  }
  Json origins_j = Json::array();
  for (const auto& o : sd->header_scope->origins()) origins_j.push_back(o);

  // The flat fields are for older readers; import prefers the per-origin ones.
  return Json::object({
      {"session_id", sid},
      {"cookies", std::move(cookies_j)},
      {"headers", std::move(headers_j)},
      {"header_origins", std::move(origins_j)},
      {"local_storage", items_to_json(ls.flattened())},
      {"session_storage", items_to_json(ss.flattened())},
      {"local_storage_by_origin", storage_to_json(ls)},
      {"session_storage_by_origin", storage_to_json(ss)},
  });
}

bool BrowserEngine::import_session_json(const SessionId& session_id,
                                        const Json& j,
                                        std::string* err) {
  if (!j.is_object()) {
    if (err) *err = "session state must be a JSON object";
    return false;
  }
  std::vector<std::pair<std::string, std::string>> new_hdrs;
  bool update_hdrs = false;
  OriginStorage new_ls;
  OriginStorage new_ss;
  bool update_storage = false;
  std::vector<std::shared_ptr<TabEntry>> matching_tabs;
  {
    std::lock_guard<std::mutex> lk(mu_);
    SessionId sid = ensure_session_locked(session_id);
    auto& sd = sessions_[sid];

    if (j.contains("cookies") && j["cookies"].is_array()) {
      std::vector<Cookie> cks;
      for (const auto& cj : j["cookies"].as_array()) {
        if (!cj.is_object()) continue;
        Cookie c;
        c.name = cj.value_str("name");
        c.value = cj.value_str("value");
        c.domain = cj.value_str("domain");
        c.path = cj.value_str("path", "/");
        c.host_only = cj.value_bool("host_only", true);
        c.secure = cj.value_bool("secure", false);
        c.http_only = cj.value_bool("http_only", false);
        c.same_site = cj.value_str("same_site");
        c.persistent = cj.value_bool("persistent", false);
        c.expires_epoch_s = cj.value_int("expires_epoch_s", 0);
        if (!c.name.empty() && !c.domain.empty()) cks.push_back(std::move(c));
      }
      sd->cookies.import_cookies(cks);
    }

    if (j.contains("headers") && j["headers"].is_object()) {
      sd->default_headers.clear();
      for (const auto& [k, v] : j["headers"].as_object()) {
        if (v.is_string()) sd->default_headers.emplace_back(k, v.as_string_ref());
      }
      std::vector<std::string> origins;
      if (j.contains("header_origins") && j["header_origins"].is_array()) {
        for (const auto& o : j["header_origins"].as_array()) {
          if (o.is_string()) origins.push_back(o.as_string_ref());
        }
      }
      sd->header_scope->reset(origins);
      new_hdrs = sd->default_headers;
      update_hdrs = true;
    }

    if (j.contains("local_storage_by_origin") || j.contains("local_storage")) {
      import_storage_json(j, "local_storage", new_ls);
      sd->local_store->replace(std::move(new_ls));
    }
    import_storage_json(j, "session_storage", sd->default_session_storage);
    if (j.contains("session_storage_by_origin") || j.contains("session_storage")) {
      new_ss = sd->default_session_storage;
      update_storage = true;
    }
    if (update_hdrs || update_storage) {
      for (auto& [tid, entry] : tabs_) {
        if (entry->session_id == sid) matching_tabs.push_back(entry);
      }
    }
  }
  for (auto& entry : matching_tabs) {
    std::lock_guard<std::mutex> tab_lk(entry->tab_mu);
    if (update_hdrs) entry->tab->set_default_headers(new_hdrs);
    if (update_storage) entry->tab->import_storage(new_ls, new_ss);
  }
  return true;
}

bool BrowserEngine::save_session_file(const SessionId& session_id,
                                      const std::string& path,
                                      std::string* err) {
  if (path.empty()) {
    if (err) *err = "session file path is empty";
    return false;
  }
  std::error_code ec;
  std::filesystem::path p(path);
  if (p.has_parent_path()) std::filesystem::create_directories(p.parent_path(), ec);
  std::string data = export_session_json(session_id).dump(2);
  // Create privately and replace only after a complete write.
  std::string temp = path + ".tmp.XXXXXX";
  const int fd = ::mkstemp(temp.data());
  if (fd < 0) {
    if (err) *err = "failed to create session file: " + path;
    return false;
  }
  size_t written = 0;
  while (written < data.size()) {
    const auto n = ::write(fd, data.data() + written, data.size() - written);
    if (n < 0 && errno == EINTR) continue;
    if (n <= 0) break;
    written += static_cast<size_t>(n);
  }
  if (::close(fd) != 0 || written != data.size() || ::rename(temp.c_str(), path.c_str()) != 0) {
    ::unlink(temp.c_str());
    if (err) *err = "failed writing session file: " + path;
    return false;
  }
  return true;
}

bool BrowserEngine::load_session_file(const SessionId& session_id,
                                      const std::string& path,
                                      std::string* err) {
  if (path.empty()) {
    if (err) *err = "session file path is empty";
    return false;
  }
  std::ifstream ifs(path, std::ios::binary);
  if (!ifs.is_open()) {
    if (err) *err = "failed to open session file: " + path;
    return false;
  }
  std::ostringstream oss;
  oss << ifs.rdbuf();
  std::string perr;
  auto parsed = Json::parse(oss.str(), &perr);
  if (!parsed) {
    if (err) *err = "invalid session JSON (" + path + "): " + perr;
    return false;
  }
  return import_session_json(session_id, *parsed, err);
}

InteractiveLoginResult BrowserEngine::interactive_login(
    const InteractiveLoginOptions& opts,
    const std::optional<SessionId>& session_id) {
  SessionId sid;
  std::vector<Cookie> existing_cookies;
  std::vector<std::pair<std::string, std::string>> headers;
  std::shared_ptr<FirewallContext> firewall;
  GpuPreference def_gpu = GpuPreference::Auto;
  std::shared_ptr<SessionData> sd;
  {
    std::lock_guard<std::mutex> lk(mu_);
    sid = ensure_session_locked(session_id);
    sd = sessions_[sid];
    headers = sd->default_headers;
    if (auto pu = parse_url(opts.url); pu && !headers.empty()) sd->header_scope->claim(*pu);
    firewall = sd->firewall();
    firewall->read_only = false;  // a person is signing in, which needs form posts
    def_gpu = default_gpu_;
  }
  existing_cookies = sd->cookies.export_all();

  auto res = VisualWorker::interactive_login(opts, cfg_, policy_, def_gpu, existing_cookies, *firewall);
  res.session_id = sid;
  if (!res.ok) return res;

  Json cookies_j = Json::array();
  for (const auto& c : res.cookies) {
    cookies_j.push_back(Json::object({
        {"name", c.name}, {"value", c.value}, {"domain", c.domain}, {"path", c.path},
        {"host_only", c.host_only}, {"secure", c.secure}, {"http_only", c.http_only},
        {"same_site", c.same_site}, {"persistent", c.persistent},
        {"expires_epoch_s", c.expires_epoch_s},
    }));
  }
  OriginStorage ls;
  OriginStorage ss;
  if (auto fu = parse_url(res.final_url); fu && fu->is_http()) {
    ls.put(fu->origin, res.local_storage);
    ss.put(fu->origin, res.session_storage);
  }

  Json state = Json::object({
      {"cookies", std::move(cookies_j)},
      {"local_storage_by_origin", storage_to_json(ls)},
      {"session_storage_by_origin", storage_to_json(ss)},
  });
  if (!res.headers.empty()) {
    auto lc_eq = [](std::string_view a, std::string_view b) {
      if (a.size() != b.size()) return false;
      for (size_t i = 0; i < a.size(); ++i) {
        char ca = static_cast<char>((a[i] >= 'A' && a[i] <= 'Z') ? (a[i] - 'A' + 'a') : a[i]);
        char cb = static_cast<char>((b[i] >= 'A' && b[i] <= 'Z') ? (b[i] - 'A' + 'a') : b[i]);
        if (ca != cb) return false;
      }
      return true;
    };
    auto merged = headers;
    for (const auto& [nk, nv] : res.headers) {
      bool replaced = false;
      for (auto& [ek, ev] : merged) {
        if (lc_eq(ek, nk)) {
          ev = nv;
          replaced = true;
          break;
        }
      }
      if (!replaced) merged.emplace_back(nk, nv);
    }
    Json hdrs_j = Json::object();
    for (const auto& [k, v] : merged) hdrs_j.set(k, v);
    state["headers"] = std::move(hdrs_j);
    Json origins_j = Json::array();
    for (const auto& o : sd->header_scope->origins()) origins_j.push_back(o);
    if (auto pu = parse_url(opts.url)) origins_j.push_back(pu->origin);
    state["header_origins"] = std::move(origins_j);
  }
  std::string imp_err;
  if (!import_session_json(sid, state, &imp_err)) {
    res.ok = false;
    res.error = "Captured login state but failed to import into session: " + imp_err;
    return res;
  }

  if (!opts.save_session_path.empty()) {
    std::string save_err;
    if (!save_session_file(sid, opts.save_session_path, &save_err)) {
      res.ok = false;
      res.error = "Authenticated and imported into session, but failed saving file: " + save_err;
      return res;
    }
    res.saved_session_path = opts.save_session_path;
  }
  return res;
}

Json BrowserEngine::get_network_log_json(const TabId& tab_id, bool clear) {
  std::shared_ptr<TabEntry> entry;
  {
    std::lock_guard<std::mutex> lk(mu_);
    auto it = tabs_.find(tab_id);
    if (it != tabs_.end()) entry = it->second;
  }
  if (!entry) return Json::object({{"ok", false}, {"error", "tab not found: " + tab_id}});
  auto log = entry->tab->network_log();
  if (clear) entry->tab->clear_network_log();
  Json arr = Json::array();
  for (const auto& e : log) {
    arr.push_back(Json::object({
        {"kind", e.kind}, {"method", e.method}, {"url", e.url}, {"status", e.status_code},
        {"content_type", e.content_type}, {"bytes", e.bytes}, {"elapsed_ms", e.elapsed_ms},
        {"ok", e.ok}, {"blocked", e.blocked}, {"error", e.error},
        {"body_preview", e.body_preview},
    }));
  }
  size_t cnt = arr.size();
  return Json::object({{"ok", true}, {"tab_id", tab_id}, {"count", cnt}, {"requests", std::move(arr)}});
}

std::vector<TabInfo> BrowserEngine::list_tabs(const std::optional<SessionId>& session_id) {
  reap_idle_visual_sessions();
  std::vector<std::shared_ptr<TabEntry>> snapshot_tabs;
  {
    std::lock_guard<std::mutex> lk(mu_);
    for (const auto& [tid, entry] : tabs_) {
      if (session_id && !session_id->empty() && entry->session_id != *session_id) continue;
      snapshot_tabs.push_back(entry);
    }
  }
  std::vector<TabInfo> out;
  out.reserve(snapshot_tabs.size());
  for (const auto& entry : snapshot_tabs) {
    std::lock_guard<std::mutex> tab_lk(entry->tab_mu);
    TabInfo ti;
    ti.tab_id = entry->id;
    ti.session_id = entry->session_id;
    ti.url = entry->tab->url().href;
    ti.title = entry->tab->current_doc().title;
    ti.http_status = entry->tab->http_status();
    ti.document_id = entry->tab->document_id();
    ti.js_active = entry->tab->js_active();
    ti.iframe_count = entry->tab->iframe_count();
    ti.blocked_assets_count = entry->tab->blocked_assets_count();
    ti.last_active_ms = entry->last_active_ms;
    out.push_back(std::move(ti));
  }
  return out;
}

bool BrowserEngine::close_tab(const TabId& tab_id) {
  std::shared_ptr<TabEntry> dropped;
  bool no_tabs = false;
  {
    std::lock_guard<std::mutex> lk(mu_);
    auto it = tabs_.find(tab_id);
    if (it == tabs_.end()) return false;
    dropped = std::move(it->second);
    tabs_.erase(it);
    no_tabs = tabs_.empty();
  }
  dropped.reset();
  if (no_tabs) {
    http_.clear_pool();
    TlsSocket::clear_caches();
    SecurityPolicy::clear_caches();
    AsyncDns::clear_cache();
    RobotsCache::clear_cache();
  }
  trim_process_heap();
  return true;
}

bool BrowserEngine::close_session(const SessionId& session_id) {
  std::vector<std::shared_ptr<TabEntry>> dropped;
  std::vector<std::shared_ptr<VisualSession>> visual;
  bool existed = false;
  bool no_tabs = false;
  {
    std::lock_guard<std::mutex> lk(mu_);
    existed = (sessions_.erase(session_id) > 0);
    for (auto it = visual_sessions_.begin(); it != visual_sessions_.end();) {
      if (it->second.session_id == session_id) {
        visual.push_back(std::move(it->second.session));
        it = visual_sessions_.erase(it);
      } else ++it;
    }
    for (auto it = tabs_.begin(); it != tabs_.end();) {
      if (it->second->session_id == session_id) {
        dropped.push_back(std::move(it->second));
        it = tabs_.erase(it);
      } else {
        ++it;
      }
    }
    no_tabs = tabs_.empty();
  }
  dropped.clear();
  if (no_tabs) {
    http_.clear_pool();
    TlsSocket::clear_caches();
    SecurityPolicy::clear_caches();
    AsyncDns::clear_cache();
    RobotsCache::clear_cache();
  }
  trim_process_heap();
  return existed;
}

VisualActionResult BrowserEngine::open_visual_session(
    const VisualSessionOptions& opts,
    const std::optional<SessionId>& session_id) {
  reap_idle_visual_sessions();
  VisualActionResult out;
  SessionId sid;
  std::shared_ptr<SessionData> sd;
  std::vector<Cookie> cookies;
  std::shared_ptr<const FirewallContext> firewall;
  std::map<std::string, std::string> ls;
  GpuPreference def_gpu;
  {
    std::lock_guard<std::mutex> lk(mu_);
    if (visual_sessions_.size() >= 2) {
      out.error = "Maximum of 2 concurrent interactive visual sessions already open (close one first)";
      return out;
    }
    sid = ensure_session_locked(session_id);
    sd = sessions_[sid];
    if (auto pu = parse_url(opts.url); pu && pu->is_http()) {
      if (!sd->default_headers.empty()) sd->header_scope->claim(*pu);
      sd->local_store->claim(pu->origin);
      ls = sd->local_store->snapshot().get(pu->origin);
    }
    firewall = sd->firewall();
    def_gpu = default_gpu_;
  }
  if (auto pu = parse_url(opts.url)) cookies = sd->cookies.export_for_origin(*pu);
  auto vs = VisualSession::open(opts, cfg_, policy_, def_gpu, cookies, *firewall, ls, &out);
  if (!vs) return out;
  std::string vsid = "vs" + std::to_string(next_vsess_num_.fetch_add(1));
  out.visual_session_id = vsid;
  {
    std::lock_guard<std::mutex> lk(mu_);
    if (!visual_reaper_.joinable()) {
      visual_reaper_ = std::thread([this] {
        std::unique_lock lock(mu_);
        while (!stopping_) {
          if (visual_sessions_.empty()) {
            visual_cv_.wait(lock, [this] { return stopping_ || !visual_sessions_.empty(); });
          } else {
            visual_cv_.wait_for(lock, std::chrono::milliseconds(100));
          }
          if (stopping_) break;
          lock.unlock();
          reap_idle_visual_sessions();
          lock.lock();
        }
      });
    }
    visual_sessions_[vsid] = {vsid, sid, std::shared_ptr<VisualSession>(std::move(vs)),
                              now_ms(), opts.idle_timeout_ms > 0 ? opts.idle_timeout_ms : 300000};
    visual_cv_.notify_one();
  }
  return out;
}

VisualActionResult BrowserEngine::act_visual_session(const VisualActionRequest& req) {
  std::shared_ptr<VisualSession> vs;
  {
    std::lock_guard<std::mutex> lk(mu_);
    auto it = visual_sessions_.find(req.visual_session_id);
    if (it == visual_sessions_.end()) {
      VisualActionResult r;
      r.error = "Visual session not found: " + req.visual_session_id;
      return r;
    }
    it->second.last_active_ms = now_ms();
    vs = it->second.session;
  }
  auto result = vs->act(req);
  std::lock_guard lock(mu_);
  if (auto it = visual_sessions_.find(req.visual_session_id); it != visual_sessions_.end())
    it->second.last_active_ms = now_ms();
  return result;
}

VisualActionResult BrowserEngine::close_visual_session(const std::string& visual_session_id) {
  VisualActionResult out;
  VisualSessionEntry entry;
  {
    std::lock_guard<std::mutex> lk(mu_);
    auto it = visual_sessions_.find(visual_session_id);
    if (it == visual_sessions_.end()) {
      out.error = "Visual session not found: " + visual_session_id;
      return out;
    }
    entry = std::move(it->second);
    visual_sessions_.erase(it);
  }
  std::vector<Cookie> cks;
  std::map<std::string, std::string> ls;
  std::string ls_origin;
  if (entry.session) {
    entry.session->export_state(cks, ls, ls_origin);
    entry.session.reset();  // Immediate Chromium teardown back to 0 MB!
  }
  {
    std::lock_guard<std::mutex> lk(mu_);
    auto sit = sessions_.find(entry.session_id);
    if (sit != sessions_.end()) {
      if (!cks.empty()) sit->second->cookies.import_cookies(cks);
      if (auto pu = parse_url(ls_origin); pu && pu->is_http()) {
        sit->second->local_store->set_origin(pu->origin, std::move(ls));
      }
    }
  }
  trim_process_heap();
  out.ok = true;
  out.visual_session_id = visual_session_id;
  out.cookies_synced = cks.size();
  return out;
}

EngineStats BrowserEngine::stats() const {
  EngineStats st;
  st.self_rss_kb = read_self_rss_kb();
  std::vector<std::shared_ptr<TabEntry>> snapshot_tabs;
  {
    std::lock_guard<std::mutex> lk(mu_);
    snapshot_tabs.reserve(tabs_.size());
    for (const auto& [id, entry] : tabs_) snapshot_tabs.push_back(entry);
  }
  st.total_tabs = snapshot_tabs.size();
  for (const auto& entry : snapshot_tabs) {
    // Never wait for a tab that is mid-navigation; it only counts towards total_tabs.
    std::unique_lock<std::mutex> tab_lk(entry->tab_mu, std::try_to_lock);
    if (!tab_lk) continue;
    if (entry->tab->js_active()) ++st.js_active_tabs;
    else ++st.static_tabs;
    st.iframe_count += entry->tab->iframe_count();
    st.blocked_assets_count += entry->tab->blocked_assets_count();
  }
  return st;
}

GpuPreference BrowserEngine::default_gpu() const {
  std::lock_guard<std::mutex> lk(mu_);
  return default_gpu_;
}

void BrowserEngine::set_default_gpu(GpuPreference g) {
  std::lock_guard<std::mutex> lk(mu_);
  default_gpu_ = g;
}

Json BrowserEngine::gpu_info_json() const {
  auto gpus = GpuManager::detect_gpus();
  auto bin = GpuManager::find_browser_binary();
  return GpuManager::to_json(default_gpu(), gpus, bin);
}

std::string BrowserEngine::gpu_info_text() const {
  auto gpus = GpuManager::detect_gpus();
  auto bin = GpuManager::find_browser_binary();
  return GpuManager::format_summary(default_gpu(), gpus, bin);
}

ScreenshotResult BrowserEngine::screenshot(const ScreenshotOptions& opts,
                                           const std::optional<TabId>& tab_id,
                                           const std::optional<SessionId>& session_id) {
  ScreenshotOptions eff_opts = opts;
  std::vector<Cookie> cookies;
  std::vector<std::pair<std::string, std::string>> headers;
  std::map<std::string, std::string> local_storage;
  GpuPreference def_gpu = GpuPreference::Auto;

  std::shared_ptr<TabEntry> tab_entry;
  std::shared_ptr<SessionData> sess;
  {
    std::lock_guard<std::mutex> lk(mu_);
    def_gpu = default_gpu_;
    if (tab_id && !tab_id->empty()) {
      auto it = tabs_.find(*tab_id);
      if (it == tabs_.end()) {
        ScreenshotResult err;
        err.ok = false;
        err.error = "Tab not found: " + *tab_id;
        return err;
      }
      tab_entry = it->second;
      auto sit = sessions_.find(tab_entry->session_id);
      if (sit != sessions_.end()) sess = sit->second;
    } else if (session_id && !session_id->empty()) {
      auto sit = sessions_.find(*session_id);
      if (sit != sessions_.end()) sess = sit->second;
    }
  }

  if (tab_entry && eff_opts.url.empty()) {
    std::lock_guard<std::mutex> tab_lk(tab_entry->tab_mu);
    eff_opts.url = tab_entry->tab->url().href;
  }
  const auto target = parse_url(eff_opts.url);
  SessionPolicy sp;
  {
    std::lock_guard<std::mutex> lk(mu_);
    if (sess) {
      if (target && target->is_http()) {
        if (!sess->default_headers.empty()) sess->header_scope->claim(*target);
        sess->local_store->claim(target->origin);
      }
      sp = *sess;
    } else {
      // No session given: no credentials, but the default session's rules still apply.
      sp = *sessions_[ensure_session_locked(std::nullopt)];
      sp.default_headers.clear();
      sp.local_store = std::make_shared<SharedLocalStorage>();
      sp.default_session_storage.clear();
    }
  }
  if (sess) cookies = sess->cookies.export_all();
  if (tab_entry) {
    std::lock_guard<std::mutex> tab_lk(tab_entry->tab_mu);
    sp.read_only = tab_entry->tab->read_only();
  }

  GpuPreference eff_gpu = eff_opts.gpu.value_or(def_gpu);
  if (eff_gpu == GpuPreference::Native) {
    if (tab_entry) {
      std::lock_guard<std::mutex> tab_lk(tab_entry->tab_mu);
      if (eff_opts.url.empty() || eff_opts.url == tab_entry->tab->url().href) {
        if (!eff_opts.eval_js.empty()) {
          std::string eerr;
          std::string er = tab_entry->tab->eval_js(eff_opts.eval_js, &eerr, false);
          auto nr = NativeRenderer::render(*tab_entry->tab, eff_opts);
          nr.eval_result = eerr.empty() ? er : ("error: " + eerr);
          return nr;
        }
        return NativeRenderer::render(*tab_entry->tab, eff_opts);
      }
    }
    if (eff_opts.url.empty()) {
      ScreenshotResult err;
      err.ok = false;
      err.error = "Missing URL for native screenshot";
      return err;
    }
    auto dec = policy_.check_url_string(eff_opts.url, true);
    if (!dec.allowed) {
      ScreenshotResult err;
      err.ok = false;
      err.error = dec.reason;
      return err;
    }
    CookieJar temp_jar;
    temp_jar.import_cookies(cookies);
    AiTab temp_tab(cfg_, policy_, http_, temp_jar, 0, shared_js_rt_);
    apply_session_policy(temp_tab, sp);
    std::string nerr;
    bool blocked = false;
    if (!temp_tab.navigate(eff_opts.url, true, &nerr, &blocked, JsMode::Auto)) {
      ScreenshotResult err;
      err.ok = false;
      err.error = nerr.empty() ? "Navigation failed" : nerr;
      return err;
    }
    std::string er;
    if (!eff_opts.eval_js.empty()) {
      std::string eerr;
      er = temp_tab.eval_js(eff_opts.eval_js, &eerr, false);
      if (!eerr.empty()) er = "error: " + eerr;
    }
    auto nr = NativeRenderer::render(temp_tab, eff_opts);
    nr.eval_result = std::move(er);
    return nr;
  }

  return VisualWorker::capture(eff_opts, cfg_, policy_, def_gpu, cookies, *sp.firewall(),
                               target ? sp.local_store->snapshot().get(target->origin)
                                      : OriginStorage::Items{});
}

namespace {

std::string to_lower_ascii(std::string_view s) {
  std::string out(s);
  std::transform(out.begin(), out.end(), out.begin(),
                 [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
  return out;
}

std::string yaml_quote_str(std::string_view s) {
  std::string out;
  out.reserve(s.size() + 2);
  out.push_back('"');
  for (char c : s) {
    if (c == '"' || c == '\\') {
      out.push_back('\\');
      out.push_back(c);
    } else if (c == '\r' || c == '\n') {
      out.push_back(' ');
    } else {
      out.push_back(c);
    }
  }
  out.push_back('"');
  return out;
}

std::string iso_utc_now() {
  std::time_t now_t = std::time(nullptr);
  std::tm utc_tm{};
  gmtime_r(&now_t, &utc_tm);
  char buf[32] = {};
  std::strftime(buf, sizeof(buf), "%Y-%m-%dT%H:%M:%SZ", &utc_tm);
  return buf;
}

std::string canonical_crawl_key(const ParsedUrl& u) {
  std::string origin = to_lower_ascii(u.origin);
  std::string path = u.path.empty() ? "/" : u.path;
  while (path.size() > 1 && path.back() == '/') path.pop_back();
  std::string key = origin + path;
  if (!u.query.empty()) key += "?" + u.query;
  return key;
}

bool has_non_html_extension(std::string_view path) {
  static constexpr std::string_view kSkipExts[] = {
      ".png", ".jpg", ".jpeg", ".gif", ".webp", ".svg", ".ico", ".bmp", ".avif",
      ".pdf", ".zip", ".tar", ".gz", ".bz2", ".xz", ".7z", ".rar",
      ".mp3", ".mp4", ".webm", ".ogg", ".wav", ".mov", ".avi", ".mkv", ".flac",
      ".woff", ".woff2", ".ttf", ".otf", ".eot",
      ".css", ".js", ".mjs", ".cjs", ".map", ".wasm", ".bin", ".exe", ".dmg", ".rpm", ".deb",
  };
  std::string lc = to_lower_ascii(path);
  for (std::string_view ext : kSkipExts) {
    if (lc.size() >= ext.size() && lc.ends_with(ext)) return true;
  }
  return false;
}

bool is_crawlable_url(const ParsedUrl& u,
                      const std::string& start_origin_lc,
                      const std::string& path_prefix,
                      bool same_origin_only,
                      const SecurityPolicy& policy) {
  if (u.scheme != "http" && u.scheme != "https") return false;
  if (same_origin_only && to_lower_ascii(u.origin) != start_origin_lc) return false;
  if (!path_prefix.empty()) {
    std::string p = u.path.empty() ? "/" : u.path;
    if (!p.starts_with(path_prefix)) return false;
  }
  if (has_non_html_extension(u.path)) return false;
  return policy.check_url(u, true).allowed;
}

std::string xml_unescape_basic(std::string_view s) {
  std::string out;
  out.reserve(s.size());
  for (size_t i = 0; i < s.size(); ++i) {
    if (s[i] == '&') {
      if (s.substr(i, 5) == "&amp;") { out.push_back('&'); i += 4; continue; }
      if (s.substr(i, 4) == "&lt;") { out.push_back('<'); i += 3; continue; }
      if (s.substr(i, 4) == "&gt;") { out.push_back('>'); i += 3; continue; }
      if (s.substr(i, 6) == "&quot;") { out.push_back('"'); i += 5; continue; }
      if (s.substr(i, 6) == "&apos;") { out.push_back('\''); i += 5; continue; }
    }
    out.push_back(s[i]);
  }
  return out;
}

std::vector<std::string> extract_sitemap_locs(std::string_view xml) {
  std::vector<std::string> out;
  std::string lc = to_lower_ascii(xml);
  size_t pos = 0;
  while (pos < lc.size() && out.size() < 1000) {
    size_t open = lc.find("<loc", pos);
    if (open == std::string::npos) break;
    size_t gt = lc.find('>', open + 4);
    if (gt == std::string::npos) break;
    size_t close = lc.find("</loc>", gt + 1);
    if (close == std::string::npos) break;
    std::string_view raw = xml.substr(gt + 1, close - (gt + 1));
    while (!raw.empty() && std::isspace(static_cast<unsigned char>(raw.front()))) raw.remove_prefix(1);
    while (!raw.empty() && std::isspace(static_cast<unsigned char>(raw.back()))) raw.remove_suffix(1);
    if (!raw.empty()) out.push_back(xml_unescape_basic(raw));
    pos = close + 6;
  }
  return out;
}

std::string make_anchor_slug(const std::string& title, size_t index) {
  std::string slug = "page-" + std::to_string(index) + "-";
  bool prev_dash = true;
  for (unsigned char c : title) {
    if (slug.size() >= 64) break;
    if (std::isalnum(c)) {
      slug.push_back(static_cast<char>(std::tolower(c)));
      prev_dash = false;
    } else if (!prev_dash) {
      slug.push_back('-');
      prev_dash = true;
    }
  }
  while (slug.size() > 1 && slug.back() == '-') slug.pop_back();
  return slug;
}

struct TempFileGuard {
  std::string path;
  ~TempFileGuard() {
    if (!path.empty()) {
      std::error_code ec;
      std::filesystem::remove(path, ec);
    }
  }
};

}  // namespace

CaptureMarkdownResult BrowserEngine::capture_website_markdown(
    const CaptureMarkdownOptions& opts,
    const std::optional<SessionId>& session_id) {
  auto t0 = std::chrono::steady_clock::now();
  CaptureMarkdownResult out;
  out.output_path = opts.output_path;

  if (opts.url.empty()) {
    out.error = "missing URL";
    return out;
  }
  if (opts.output_path.empty()) {
    out.error = "missing output_path";
    return out;
  }
  auto start_u = parse_url(opts.url);
  if (!start_u) {
    out.error = "invalid URL: " + opts.url;
    return out;
  }
  auto start_pol = policy_.check_url(*start_u, true);
  if (!start_pol.allowed) {
    out.error = start_pol.reason;
    return out;
  }
  out.start_url = start_u->href;

  const int max_pages = std::clamp(opts.max_pages, 1, 10000);
  const int max_depth = std::clamp(opts.max_depth, 0, 10);
  const int concurrency = std::clamp(opts.concurrency, 1, 32);
  const bool eff_skip_css = opts.skip_external_styles || opts.fast;
  const bool eff_skip_iframes = opts.fast && opts.js_mode == JsMode::Never;
  const int eff_timeout_ms = opts.timeout_ms > 0 ? opts.timeout_ms : (opts.fast ? 6000 : 0);
  const size_t max_bytes = std::min<size_t>(opts.max_bytes > 0 ? opts.max_bytes : (20u * 1024u * 1024u),
                                            200u * 1024u * 1024u);
  const std::string start_origin_lc = to_lower_ascii(start_u->origin);

  namespace fs = std::filesystem;
  {
    std::error_code ec;
    fs::path p(opts.output_path);
    if (p.has_parent_path()) fs::create_directories(p.parent_path(), ec);
  }

  std::shared_ptr<SessionData> sd;
  SessionId sid;
  SessionPolicy session_policy;
  {
    std::lock_guard<std::mutex> lk(mu_);
    sid = ensure_session_locked(session_id);
    sd = sessions_[sid];
    sd->local_store->claim(start_u->origin);
    sd->default_session_storage.claim(start_u->origin);
    session_policy = *sd;
  }
  const auto& session_allowed_domains = session_policy.allowed_domains;
  if (!session_policy.default_headers.empty()) session_policy.header_scope->claim(*start_u);
  auto firewall = session_policy.firewall();

  if (!session_allowed_domains.empty() &&
      !SecurityPolicy::matches_domain_list_static(start_u->host, session_allowed_domains)) {
    out.error = "domain blocked by session allowed_domains policy: " + start_u->href;
    return out;
  }
  if (session_policy.dlp_policy.enabled) {
    auto dlp = SecurityPolicy::check_egress_dlp(
        *start_u, "", opts.headers, sd->cookies.export_all(), &session_policy.dlp_policy);
    if (!dlp.allowed) {
      out.error = "exfiltration_blocked: " + dlp.reason;
      return out;
    }
  }

  struct QueueItem {
    std::string url;
    int depth = 0;
  };
  std::deque<QueueItem> queue;
  std::unordered_set<std::string> queued_keys;
  std::unordered_set<std::string> captured_final_keys;
  RobotsCache robots;

  auto enqueue_url = [&](const std::string& raw, int depth, bool ignore_prefix_for_root = false) {
    if (depth > max_depth) return;
    if (queued_keys.size() >= static_cast<size_t>(max_pages) * 4 + 32) return;
    auto pu = parse_url(raw);
    if (!pu) return;
    std::string pfx = ignore_prefix_for_root ? std::string{} : opts.path_prefix;
    if (!is_crawlable_url(*pu, start_origin_lc, pfx, opts.same_origin_only, policy_)) return;
    if (!session_allowed_domains.empty() &&
        !SecurityPolicy::matches_domain_list_static(pu->host, session_allowed_domains)) return;
    if (opts.respect_robots && !robots.check_allowed(*pu, http_, policy_, sd->cookies, firewall)) return;
    std::string key = canonical_crawl_key(*pu);
    if (queued_keys.insert(key).second) {
      queue.push_back({pu->href, depth});
      ++out.links_discovered;
    }
  };

  enqueue_url(start_u->href, 0, /*ignore_prefix_for_root=*/true);

  // Optional /sitemap.xml seeding for multi-page crawls
  if (max_pages > 1 && opts.use_sitemap && max_depth >= 1) {
    auto sm_url = parse_url(start_u->origin + "/sitemap.xml");
    if (sm_url && policy_.check_url(*sm_url, true).allowed) {
      HttpRequest sreq;
      sreq.method = "GET";
      sreq.url = sm_url->href;
      sreq.accept = "application/xml,text/xml,*/*;q=0.1";
      sreq.timeout_ms = 2500;
      sreq.headers = opts.headers;
      sreq.firewall = firewall;
      auto sresp = http_.request(sreq, sd->cookies);
      if (sresp.ok && sresp.status_code == 200 && !sresp.body.empty()) {
        auto locs = extract_sitemap_locs(sresp.body);
        size_t added = 0;
        size_t cap = static_cast<size_t>(max_pages) * 2;
        for (const auto& loc : locs) {
          if (added >= cap) break;
          size_t before = queued_keys.size();
          enqueue_url(loc, 1);
          if (queued_keys.size() > before) ++added;
        }
      }
    }
  }

  static std::atomic<uint64_t> g_capture_tmp_seq{1};
  const std::string uniq_suffix = std::to_string(::getpid()) + "." +
                                  std::to_string(g_capture_tmp_seq.fetch_add(1, std::memory_order_relaxed));
  const std::string tmp_path = opts.output_path + ".body.tmp." + uniq_suffix;
  TempFileGuard tmp_guard{tmp_path};
  std::ofstream tmp_out(tmp_path, std::ios::binary | std::ios::trunc);
  if (!tmp_out.is_open()) {
    out.error = "failed to open temp file for writing: " + tmp_path;
    return out;
  }

  struct TocEntry {
    std::string title;
    std::string slug;
    std::string url;
  };
  struct SkippedEntry {
    std::string url;
    int http_status = 0;
    std::string access_status;
    std::string reason;
  };
  std::vector<TocEntry> toc;
  std::vector<SkippedEntry> skipped;
  std::string root_title;
  size_t body_bytes = 0;

  struct WorkerResult {
    QueueItem req;
    CapturePageSummary summary;
    std::string final_key;
    std::string md_body;
    std::vector<std::string> links;
    bool skip_cross_origin_redirect = false;
    bool css_not_checked = false;
  };

  auto fetch_one = [&](const QueueItem& item, std::shared_ptr<SharedJsRuntime> rt_override) -> WorkerResult {
    WorkerResult wr;
    wr.req = item;
    wr.summary.url = item.url;
    wr.summary.depth = item.depth;
    auto wt0 = std::chrono::steady_clock::now();

    auto tab = std::make_shared<AiTab>(cfg_, policy_, http_, sd->cookies, 0,
                                       rt_override ? rt_override : shared_js_rt_);
    apply_session_policy(*tab, session_policy);

    TabNavigateOptions nopts;
    if (auto iu = parse_url(item.url); iu && iu->origin == start_u->origin) {
      nopts.extra_headers = opts.headers;
    }
    nopts.push_history = false;
    nopts.js_mode = opts.js_mode;
    nopts.skip_external_styles = eff_skip_css;
    nopts.skip_iframes = eff_skip_iframes;
    nopts.ephemeral = true;
    nopts.timeout_ms = eff_timeout_ms;

    std::string err;
    bool nav_ok = tab->navigate_with_options(item.url, nopts, &err, nullptr);
    wr.summary.elapsed_ms = std::chrono::duration<double, std::milli>(
                                std::chrono::steady_clock::now() - wt0)
                                .count();
    if (!nav_ok) {
      wr.summary.ok = false;
      wr.summary.error = err.empty() ? "navigation failed" : err;
      tab.reset();
      return wr;
    }

    wr.summary.final_url = tab->url().href;
    wr.summary.http_status = tab->http_status();
    wr.summary.access_status = tab->structured_data().access_status;
    wr.final_key = canonical_crawl_key(tab->url());

    if (opts.same_origin_only && item.depth > 0 &&
        to_lower_ascii(tab->url().origin) != start_origin_lc) {
      wr.skip_cross_origin_redirect = true;
      wr.summary.ok = false;
      wr.summary.error = "redirected cross-origin";
      tab.reset();
      return wr;
    }

    std::optional<AgentDocument> scoped;
    if (!opts.selector.empty()) {
      scoped = tab->compile_scoped_document(opts.selector);
    }
    const AgentDocument& doc = scoped ? *scoped : tab->current_doc();
    wr.summary.title = doc.title.empty() ? wr.summary.final_url : doc.title;

    CleanMarkdownOptions mopts;
    mopts.include_nav = opts.include_nav;
    mopts.include_images = opts.include_images;
    mopts.heading_shift = (max_pages > 1) ? 1 : 0;
    wr.md_body = AgentDomCompiler::render_clean_markdown(doc, mopts);
    wr.css_not_checked = tab->security_audit().stylesheets_skipped > 0;
    wr.summary.bytes = wr.md_body.size();

    if (wr.summary.http_status >= 400 || !wr.summary.access_status.empty()) {
      wr.summary.ok = false;
      if (!wr.summary.access_status.empty()) {
        wr.summary.error = "access:" + wr.summary.access_status;
      } else {
        wr.summary.error = "HTTP " + std::to_string(wr.summary.http_status);
      }
    }

    if (item.depth < max_depth && wr.summary.ok) {
      wr.links = tab->collect_links();
    }

    // Explicitly release ephemeral AiTab before returning so RAM stays bounded per wave.
    tab.reset();
    return wr;
  };

  while (!queue.empty() && out.pages_captured < static_cast<size_t>(max_pages) &&
         !out.truncated_by_max_bytes) {
    size_t remaining = static_cast<size_t>(max_pages) - out.pages_captured;
    size_t wave_size = std::min({queue.size(), static_cast<size_t>(concurrency), remaining});
    std::vector<QueueItem> wave;
    wave.reserve(wave_size);
    for (size_t i = 0; i < wave_size; ++i) {
      wave.push_back(std::move(queue.front()));
      queue.pop_front();
    }

    std::vector<WorkerResult> results;
    if (wave.size() == 1) {
      results.push_back(fetch_one(wave[0], shared_js_rt_));
    } else {
      std::string bc_dir_copy;
      if (shared_js_rt_) {
        std::lock_guard<std::recursive_mutex> lk(shared_js_rt_->mutex());
        bc_dir_copy = shared_js_rt_->bytecode_cache_dir();
      }
      std::vector<std::future<WorkerResult>> futs;
      futs.reserve(wave.size());
      std::vector<WorkerThread> workers;
      workers.reserve(wave.size());
      for (const auto& item : wave) {
        auto task_rt = std::make_shared<SharedJsRuntime>(cfg_.js_stack_limit_bytes);
        if (!bc_dir_copy.empty()) task_rt->set_bytecode_cache_dir(bc_dir_copy);
        std::packaged_task<WorkerResult()> task(
            [&fetch_one, &item, rt = std::move(task_rt)] { return fetch_one(item, rt); });
        futs.push_back(task.get_future());
        workers.emplace_back(std::move(task));
      }
      results.reserve(futs.size());
      for (auto& f : futs) results.push_back(f.get());
    }

    for (auto& wr : results) {
      if (wr.skip_cross_origin_redirect) {
        skipped.push_back({wr.summary.url, wr.summary.http_status, wr.summary.access_status, wr.summary.error});
        ++out.pages_failed;
        out.pages.push_back(std::move(wr.summary));
        continue;
      }
      if (!wr.summary.ok) {
        skipped.push_back({wr.summary.final_url.empty() ? wr.summary.url : wr.summary.final_url,
                           wr.summary.http_status, wr.summary.access_status, wr.summary.error});
        ++out.pages_failed;
        out.pages.push_back(std::move(wr.summary));
        continue;
      }
      if (!wr.final_key.empty() && !captured_final_keys.insert(wr.final_key).second) {
        continue;  // Post-redirect duplicate
      }
      if (out.pages_captured >= static_cast<size_t>(max_pages)) break;

      if (body_bytes + wr.md_body.size() > max_bytes && out.pages_captured > 0) {
        out.truncated_by_max_bytes = true;
        break;
      }

      if (root_title.empty()) root_title = wr.summary.title;
      size_t page_idx = out.pages_captured + 1;
      std::string slug = make_anchor_slug(wr.summary.title, page_idx);
      std::string chunk;
      if (max_pages > 1) {
        chunk.reserve(wr.md_body.size() + 256);
        chunk += "\n---\n\n<a id=\"" + slug + "\"></a>\n";
        chunk += "## " + SecurityPolicy::sanitize_untrusted_text(wr.summary.title, true) + "\n\n";
        chunk += "> Source: " + wr.summary.final_url + "\n\n";
        chunk += wr.md_body;
        if (!chunk.empty() && chunk.back() != '\n') chunk.push_back('\n');
        toc.push_back({wr.summary.title, slug, wr.summary.final_url});
      } else {
        chunk = wr.md_body;
        if (!chunk.empty() && chunk.back() != '\n') chunk.push_back('\n');
      }

      if (body_bytes + chunk.size() > max_bytes && out.pages_captured == 0) {
        size_t keep = max_bytes > 0 ? std::min(chunk.size(), max_bytes) : chunk.size();
        tmp_out.write(chunk.data(), static_cast<std::streamsize>(keep));
        body_bytes += keep;
        out.truncated_by_max_bytes = true;
      } else {
        tmp_out.write(chunk.data(), static_cast<std::streamsize>(chunk.size()));
        body_bytes += chunk.size();
      }
      if (!tmp_out.good()) {
        out.error = "failed while writing temporary capture file: " + tmp_path;
        return out;
      }

      ++out.pages_captured;
      out.css_not_checked |= wr.css_not_checked;
      out.pages.push_back(std::move(wr.summary));

      if (!out.truncated_by_max_bytes) {
        for (const auto& link : wr.links) {
          enqueue_url(link, wr.req.depth + 1);
        }
      }
      if ((out.pages_captured & 31) == 0) {
        trim_process_heap();
      }
    }
  }

  tmp_out.flush();
  tmp_out.close();

  if (out.pages_captured == 0) {
    out.ok = false;
    out.error = (!out.pages.empty() && !out.pages[0].error.empty())
                    ? out.pages[0].error
                    : "failed to capture any pages";
    out.elapsed_ms = std::chrono::duration<double, std::milli>(
                         std::chrono::steady_clock::now() - t0)
                         .count();
    trim_process_heap();
    return out;
  }

  // Assemble final Markdown file into a unique temp path and atomically rename into place.
  const std::string final_tmp_path = opts.output_path + ".out.tmp." + uniq_suffix;
  TempFileGuard final_tmp_guard{final_tmp_path};
  std::ofstream final_out(final_tmp_path, std::ios::binary | std::ios::trunc);
  if (!final_out.is_open()) {
    out.error = "failed to open temp output file: " + final_tmp_path;
    return out;
  }

  if (root_title.empty()) root_title = start_u->href;
  std::ostringstream hdr;
  hdr << "---\n"
      << "title: " << yaml_quote_str(root_title) << "\n"
      << "source: " << yaml_quote_str(start_u->href) << "\n"
      << "pages_captured: " << out.pages_captured << "\n"
      << "max_depth: " << max_depth << "\n"
      << "captured_at: " << yaml_quote_str(iso_utc_now()) << "\n"
      << "---\n\n";
  if (out.css_not_checked) hdr << kCssNotCheckedNotice << "\n\n";
  if (max_pages > 1) {
    hdr << "# " << SecurityPolicy::sanitize_untrusted_text(root_title, true) << "\n\n";
    hdr << "> Source: " << start_u->href << "\n\n";
    if (toc.size() > 1) {
      hdr << "## Table of Contents\n\n";
      for (size_t i = 0; i < toc.size(); ++i) {
        hdr << (i + 1) << ". [" << SecurityPolicy::sanitize_untrusted_text(toc[i].title, true)
            << "](#" << toc[i].slug << ") — " << toc[i].url << "\n";
      }
      hdr << "\n";
    }
  }
  std::string hdr_str = hdr.str();
  final_out.write(hdr_str.data(), static_cast<std::streamsize>(hdr_str.size()));
  out.total_bytes += hdr_str.size();

  {
    std::ifstream tmp_in(tmp_path, std::ios::binary);
    char buf[65536];
    while (tmp_in) {
      tmp_in.read(buf, sizeof(buf));
      std::streamsize n = tmp_in.gcount();
      if (n > 0) {
        final_out.write(buf, n);
        out.total_bytes += static_cast<size_t>(n);
      }
    }
  }

  if (!skipped.empty()) {
    std::ostringstream sk;
    sk << "\n---\n\n## Skipped / Restricted Pages\n\n";
    for (const auto& s : skipped) {
      sk << "- " << s.url;
      if (s.http_status > 0) sk << " (HTTP " << s.http_status << ")";
      if (!s.access_status.empty()) sk << " [access:" << s.access_status << "]";
      if (!s.reason.empty()) sk << " — " << s.reason;
      sk << "\n";
    }
    std::string sk_str = sk.str();
    final_out.write(sk_str.data(), static_cast<std::streamsize>(sk_str.size()));
    out.total_bytes += sk_str.size();
  }

  final_out.flush();
  final_out.close();
  if (!final_out.good()) {
    out.error = "failed to finalize output file: " + opts.output_path;
    return out;
  }
  {
    std::error_code rec;
    fs::rename(final_tmp_path, opts.output_path, rec);
    if (rec) {
      out.error = "failed to rename output file: " + rec.message();
      return out;
    }
    final_tmp_guard.path.clear();
  }

  out.ok = true;
  out.est_tokens = AgentDomCompiler::estimate_tokens(std::string_view("", 0)) + (out.total_bytes + 3) / 4;
  out.elapsed_ms = std::chrono::duration<double, std::milli>(
                       std::chrono::steady_clock::now() - t0)
                       .count();
  {
    bool no_tabs = false;
    {
      std::lock_guard<std::mutex> lk(mu_);
      no_tabs = tabs_.empty();
    }
    if (no_tabs) {
      http_.clear_pool();
      TlsSocket::clear_caches();
      SecurityPolicy::clear_caches();
      AsyncDns::clear_cache();
      RobotsCache::clear_cache();
    }
  }
  trim_process_heap();
  return out;
}

namespace {

std::string upper_ascii_cdp(std::string_view s) {
  std::string out(s);
  for (char& c : out) {
    if (c >= 'a' && c <= 'z') c = static_cast<char>(c - 'a' + 'A');
  }
  return out;
}

Json serialize_cdp_dom_node(const DomTree& dom,
                            uint32_t dom_id,
                            int remaining_depth,
                            std::string_view doc_url,
                            size_t& node_budget) {
  const DomNode* n = dom.node(dom_id);
  if (!n || node_budget == 0) return Json(nullptr);
  --node_budget;

  Json j = Json::object();
  uint32_t cdp_id = dom_id + 1;
  j.set("nodeId", static_cast<int64_t>(cdp_id));
  j.set("backendNodeId", static_cast<int64_t>(cdp_id));

  int node_type = 1;
  std::string node_name;
  std::string local_name;
  std::string node_value;
  switch (n->type) {
    case DomNodeType::Document:
      node_type = 9;
      node_name = "#document";
      j.set("documentURL", std::string(doc_url));
      j.set("baseURL", std::string(doc_url));
      break;
    case DomNodeType::Element:
      node_type = 1;
      node_name = upper_ascii_cdp(n->tag);
      local_name = n->tag;
      break;
    case DomNodeType::Text:
      node_type = 3;
      node_name = "#text";
      node_value = n->text;
      break;
    case DomNodeType::Comment:
      node_type = 8;
      node_name = "#comment";
      node_value = n->text;
      break;
    case DomNodeType::DocumentFragment:
      node_type = 11;
      node_name = "#document-fragment";
      break;
    case DomNodeType::ShadowRoot:
      node_type = 11;
      node_name = "#shadow-root";
      break;
  }
  j.set("nodeType", node_type);
  j.set("nodeName", node_name);
  j.set("localName", local_name);
  j.set("nodeValue", node_value);

  if (n->type == DomNodeType::Element) {
    Json attrs = Json::array();
    for (const auto& a : n->attrs) {
      attrs.push_back(a.name);
      attrs.push_back(a.value);
    }
    j.set("attributes", std::move(attrs));
  }

  int child_count = 0;
  for (uint32_t c = n->first_child; c != 0; c = dom.node(c)->next_sibling) {
    ++child_count;
  }
  j.set("childNodeCount", child_count);

  if (remaining_depth != 0 && child_count > 0 && node_budget > 0) {
    Json children = Json::array();
    int next_depth = remaining_depth > 0 ? (remaining_depth - 1) : (remaining_depth == -1 ? 31 : 0);
    for (uint32_t c = n->first_child; c != 0 && node_budget > 0; c = dom.node(c)->next_sibling) {
      Json cj = serialize_cdp_dom_node(dom, c, next_depth, doc_url, node_budget);
      if (!cj.is_null()) children.push_back(std::move(cj));
    }
    j.set("children", std::move(children));
  }
  return j;
}

}  // namespace

TabId BrowserEngine::create_blank_tab(const std::optional<SessionId>& session_id) {
  std::shared_ptr<TabEntry> entry;
  {
    std::lock_guard<std::mutex> lk(mu_);
    SessionId sid = ensure_session_locked(session_id);
    auto sd = sessions_[sid];
    entry = std::make_shared<TabEntry>();
    entry->id = new_tab_id_locked();
    entry->session_id = sid;
    entry->tab = std::make_shared<AiTab>(cfg_, policy_, http_, sd->cookies, 0, shared_js_rt_);
    entry->tab->set_service_worker_manager(sd->sw_manager);
    entry->tab->set_webrtc_registry(sd->webrtc_registry);
    apply_session_policy(*entry->tab, *sd, true);
    entry->last_active_ms = now_ms();
    tabs_[entry->id] = entry;
  }
  {
    std::lock_guard<std::mutex> tab_lk(entry->tab_mu);
    entry->tab->load_blank();
  }
  return entry->id;
}

std::optional<TabInfo> BrowserEngine::get_tab_info(const TabId& tab_id) {
  std::shared_ptr<TabEntry> entry;
  {
    std::lock_guard<std::mutex> lk(mu_);
    auto it = tabs_.find(tab_id);
    if (it == tabs_.end()) return std::nullopt;
    entry = it->second;
  }
  std::lock_guard<std::mutex> tab_lk(entry->tab_mu);
  TabInfo ti;
  ti.tab_id = entry->id;
  ti.session_id = entry->session_id;
  ti.url = entry->tab->url().href;
  ti.title = entry->tab->current_doc().title;
  ti.http_status = entry->tab->http_status();
  ti.document_id = entry->tab->document_id();
  ti.js_active = entry->tab->js_active();
  ti.iframe_count = entry->tab->iframe_count();
  ti.blocked_assets_count = entry->tab->blocked_assets_count();
  ti.last_active_ms = entry->last_active_ms;
  return ti;
}

std::optional<SessionId> BrowserEngine::tab_session_id(const TabId& tab_id) {
  std::lock_guard<std::mutex> lk(mu_);
  auto it = tabs_.find(tab_id);
  if (it == tabs_.end()) return std::nullopt;
  return it->second->session_id;
}

bool BrowserEngine::cdp_reload(const TabId& tab_id, std::string* err) {
  std::shared_ptr<TabEntry> entry;
  {
    std::lock_guard<std::mutex> lk(mu_);
    auto it = tabs_.find(tab_id);
    if (it == tabs_.end()) {
      if (err) *err = "tab not found";
      return false;
    }
    entry = it->second;
  }
  std::lock_guard<std::mutex> tab_lk(entry->tab_mu);
  return entry->tab->reload(err);
}

bool BrowserEngine::cdp_navigate_blank(const TabId& tab_id) {
  std::shared_ptr<TabEntry> entry;
  {
    std::lock_guard<std::mutex> lk(mu_);
    auto it = tabs_.find(tab_id);
    if (it == tabs_.end()) return false;
    entry = it->second;
  }
  std::lock_guard<std::mutex> tab_lk(entry->tab_mu);
  return entry->tab->load_blank();
}

bool BrowserEngine::cdp_update_init_script(const TabId& tab_id, const std::string& id,
                              const std::optional<std::string>& script) {
  std::shared_ptr<TabEntry> entry;
  {
    std::lock_guard<std::mutex> lk(mu_);
    auto it = tabs_.find(tab_id);
    if (it == tabs_.end()) return false;
    entry = it->second;
  }
  std::lock_guard<std::mutex> tab_lk(entry->tab_mu);
  return script ? entry->tab->add_init_script(id, *script) : entry->tab->remove_init_script(id);
}

std::optional<Json> BrowserEngine::cdp_runtime(const TabId& tab_id, const std::string& method,
                                               const Json& params, std::string* err) {
  std::shared_ptr<TabEntry> entry;
  {
    std::lock_guard<std::mutex> lk(mu_);
    auto it = tabs_.find(tab_id);
    if (it == tabs_.end()) {
      *err = "Tab not found";
      return std::nullopt;
    }
    entry = it->second;
    entry->last_active_ms = now_ms();
  }
  std::lock_guard<std::mutex> tab_lk(entry->tab_mu);
  return entry->tab->cdp_runtime(method, params, err);
}

std::vector<std::pair<std::string, std::string>> BrowserEngine::cdp_take_page_events(
    const TabId& tab_id) {
  std::shared_ptr<TabEntry> entry;
  {
    std::lock_guard<std::mutex> lk(mu_);
    auto it = tabs_.find(tab_id);
    if (it == tabs_.end()) return {};
    entry = it->second;
  }
  std::lock_guard<std::mutex> tab_lk(entry->tab_mu);
  return entry->tab->take_page_events();
}

bool BrowserEngine::cdp_navigate_history(const TabId& tab_id, int entry_id, std::string* err) {
  std::shared_ptr<TabEntry> entry;
  {
    std::lock_guard<std::mutex> lk(mu_);
    auto it = tabs_.find(tab_id);
    if (it == tabs_.end()) {
      *err = "Tab not found";
      return false;
    }
    entry = it->second;
  }
  std::lock_guard<std::mutex> tab_lk(entry->tab_mu);
  return entry->tab->go_to_history_entry(entry_id - 1, err);
}

Json BrowserEngine::cdp_get_navigation_history(const TabId& tab_id) {
  std::shared_ptr<TabEntry> entry;
  {
    std::lock_guard<std::mutex> lk(mu_);
    auto it = tabs_.find(tab_id);
    if (it == tabs_.end()) return Json(nullptr);
    entry = it->second;
  }
  std::lock_guard<std::mutex> tab_lk(entry->tab_mu);
  const auto& hist = entry->tab->history();
  int idx = entry->tab->history_index();
  Json entries = Json::array();
  std::string cur_title = entry->tab->current_doc().title;
  for (size_t i = 0; i < hist.size(); ++i) {
    Json e = Json::object();
    e.set("id", static_cast<int64_t>(i + 1));
    e.set("url", hist[i]);
    e.set("userTypedURL", hist[i]);
    e.set("title", static_cast<int>(i) == idx ? cur_title : std::string{});
    e.set("transitionType", "typed");
    entries.push_back(std::move(e));
  }
  return Json::object({
      {"currentIndex", static_cast<int64_t>(idx)},
      {"entries", std::move(entries)},
  });
}

void BrowserEngine::cdp_let_time_pass(const TabId& tab_id) {
  std::shared_ptr<TabEntry> entry;
  {
    std::lock_guard<std::mutex> lk(mu_);
    auto it = tabs_.find(tab_id);
    if (it == tabs_.end()) return;
    entry = it->second;
  }
  std::lock_guard<std::mutex> tab_lk(entry->tab_mu);
  entry->tab->let_time_pass();
}

Json BrowserEngine::cdp_get_document(const TabId& tab_id, int depth) {
  std::shared_ptr<TabEntry> entry;
  {
    std::lock_guard<std::mutex> lk(mu_);
    auto it = tabs_.find(tab_id);
    if (it == tabs_.end()) return Json(nullptr);
    entry = it->second;
  }
  std::lock_guard<std::mutex> tab_lk(entry->tab_mu);
  size_t budget = 4000;
  int eff_depth = depth < 0 ? 32 : std::min(depth, 32);
  Json root = serialize_cdp_dom_node(entry->tab->dom(), 0, eff_depth, entry->tab->url().href, budget);
  return Json::object({{"root", std::move(root)}});
}

Json BrowserEngine::cdp_describe_node(const TabId& tab_id, uint32_t cdp_node_id, int depth) {
  if (cdp_node_id == 0) return Json(nullptr);
  std::shared_ptr<TabEntry> entry;
  {
    std::lock_guard<std::mutex> lk(mu_);
    auto it = tabs_.find(tab_id);
    if (it == tabs_.end()) return Json(nullptr);
    entry = it->second;
  }
  std::lock_guard<std::mutex> tab_lk(entry->tab_mu);
  uint32_t dom_id = cdp_node_id - 1;
  if (!entry->tab->dom().node(dom_id)) return Json(nullptr);
  size_t budget = 4000;
  int eff_depth = depth < 0 ? 32 : std::min(depth, 32);
  Json node = serialize_cdp_dom_node(entry->tab->dom(), dom_id, eff_depth, entry->tab->url().href, budget);
  return Json::object({{"node", std::move(node)}});
}

std::vector<std::pair<std::string, Json>> BrowserEngine::cdp_introduce_node(
    const TabId& tab_id, uint32_t cdp_node_id, std::unordered_set<uint32_t>& known) {
  std::vector<std::pair<std::string, Json>> events;
  if (cdp_node_id == 0 || known.contains(cdp_node_id)) return events;
  std::shared_ptr<TabEntry> entry;
  {
    std::lock_guard<std::mutex> lk(mu_);
    auto it = tabs_.find(tab_id);
    if (it == tabs_.end()) return events;
    entry = it->second;
  }
  std::lock_guard<std::mutex> tab_lk(entry->tab_mu);
  const DomTree& dom = entry->tab->dom();
  std::vector<uint32_t> path;
  for (uint32_t id = cdp_node_id - 1; !known.contains(id + 1); id = dom.node(id)->parent) {
    if (id == 0 || !dom.node(id)) return events;  // detached, or the client never asked for the document
    path.push_back(id);
  }
  auto describe = [&](uint32_t id) {
    size_t budget = 1;
    return serialize_cdp_dom_node(dom, id, 0, {}, budget);
  };
  for (auto it = path.rbegin(); it != path.rend(); ++it) {
    if (known.contains(*it + 1)) continue;
    const uint32_t parent = dom.node(*it)->parent;
    std::vector<uint32_t> children;
    bool has_known = false;
    for (uint32_t id = dom.node(parent)->first_child; id != 0; id = dom.node(id)->next_sibling) {
      children.push_back(id);
      has_known = has_known || known.contains(id + 1);
    }
    const auto parent_id = static_cast<int64_t>(parent + 1);
    if (!has_known) {
      Json nodes = Json::array();
      for (uint32_t id : children) {
        nodes.push_back(describe(id));
        known.insert(id + 1);
      }
      events.emplace_back("DOM.setChildNodes",
                          Json::object({{"parentId", parent_id}, {"nodes", std::move(nodes)}}));
      continue;
    }
    int64_t previous = 0;
    for (uint32_t id : children) {
      if (id == *it) break;
      if (known.contains(id + 1)) previous = id + 1;
    }
    events.emplace_back("DOM.childNodeInserted", Json::object({
        {"parentNodeId", parent_id}, {"previousNodeId", previous}, {"node", describe(*it)}}));
    known.insert(*it + 1);
  }
  return events;
}

uint32_t BrowserEngine::cdp_query_selector(const TabId& tab_id,
                                           uint32_t cdp_node_id,
                                           const std::string& selector) {
  std::shared_ptr<TabEntry> entry;
  {
    std::lock_guard<std::mutex> lk(mu_);
    auto it = tabs_.find(tab_id);
    if (it == tabs_.end()) return 0;
    entry = it->second;
  }
  std::lock_guard<std::mutex> tab_lk(entry->tab_mu);
  uint32_t root_dom = cdp_node_id > 0 ? (cdp_node_id - 1) : 0;
  uint32_t hit = entry->tab->dom().query_selector(root_dom, selector);
  return hit != 0 ? (hit + 1) : 0;
}

std::vector<uint32_t> BrowserEngine::cdp_query_selector_all(const TabId& tab_id,
                                                            uint32_t cdp_node_id,
                                                            const std::string& selector) {
  std::vector<uint32_t> out;
  std::shared_ptr<TabEntry> entry;
  {
    std::lock_guard<std::mutex> lk(mu_);
    auto it = tabs_.find(tab_id);
    if (it == tabs_.end()) return out;
    entry = it->second;
  }
  std::lock_guard<std::mutex> tab_lk(entry->tab_mu);
  uint32_t root_dom = cdp_node_id > 0 ? (cdp_node_id - 1) : 0;
  auto hits = entry->tab->dom().query_selector_all(root_dom, selector);
  out.reserve(hits.size());
  for (uint32_t h : hits) out.push_back(h + 1);
  return out;
}

std::optional<std::string> BrowserEngine::cdp_get_outer_html(const TabId& tab_id,
                                                             uint32_t cdp_node_id) {
  if (cdp_node_id == 0) return std::nullopt;
  std::shared_ptr<TabEntry> entry;
  {
    std::lock_guard<std::mutex> lk(mu_);
    auto it = tabs_.find(tab_id);
    if (it == tabs_.end()) return std::nullopt;
    entry = it->second;
  }
  std::lock_guard<std::mutex> tab_lk(entry->tab_mu);
  uint32_t dom_id = cdp_node_id - 1;
  if (!entry->tab->dom().node(dom_id)) return std::nullopt;
  return entry->tab->dom().outer_html(dom_id);
}

std::optional<std::vector<std::string>> BrowserEngine::cdp_get_attributes(const TabId& tab_id,
                                                                          uint32_t cdp_node_id) {
  if (cdp_node_id == 0) return std::nullopt;
  std::shared_ptr<TabEntry> entry;
  {
    std::lock_guard<std::mutex> lk(mu_);
    auto it = tabs_.find(tab_id);
    if (it == tabs_.end()) return std::nullopt;
    entry = it->second;
  }
  std::lock_guard<std::mutex> tab_lk(entry->tab_mu);
  const DomNode* n = entry->tab->dom().node(cdp_node_id - 1);
  if (!n || n->type != DomNodeType::Element) return std::nullopt;
  std::vector<std::string> attrs;
  attrs.reserve(n->attrs.size() * 2);
  for (const auto& a : n->attrs) {
    attrs.push_back(a.name);
    attrs.push_back(a.value);
  }
  return attrs;
}

bool BrowserEngine::cdp_set_attribute_value(const TabId& tab_id,
                                            uint32_t cdp_node_id,
                                            const std::string& name,
                                            const std::string& value) {
  if (cdp_node_id == 0) return false;
  std::shared_ptr<TabEntry> entry;
  {
    std::lock_guard<std::mutex> lk(mu_);
    auto it = tabs_.find(tab_id);
    if (it == tabs_.end()) return false;
    entry = it->second;
  }
  std::lock_guard<std::mutex> tab_lk(entry->tab_mu);
  uint32_t dom_id = cdp_node_id - 1;
  if (!entry->tab->dom().node(dom_id)) return false;
  entry->tab->dom().set_attr(dom_id, name, value);
  entry->tab->rebuild_document(0);
  return true;
}

bool BrowserEngine::cdp_focus(const TabId& tab_id, uint32_t cdp_node_id) {
  if (cdp_node_id == 0) return false;
  std::shared_ptr<TabEntry> entry;
  {
    std::lock_guard<std::mutex> lk(mu_);
    auto it = tabs_.find(tab_id);
    if (it == tabs_.end()) return false;
    entry = it->second;
  }
  std::lock_guard<std::mutex> tab_lk(entry->tab_mu);
  return entry->tab->focus_dom_node(cdp_node_id - 1);
}

Json BrowserEngine::cdp_get_box_model(const TabId& tab_id, uint32_t cdp_node_id) {
  if (cdp_node_id == 0) return Json(nullptr);
  std::shared_ptr<TabEntry> entry;
  {
    std::lock_guard<std::mutex> lk(mu_);
    auto it = tabs_.find(tab_id);
    if (it == tabs_.end()) return Json(nullptr);
    entry = it->second;
  }
  std::lock_guard<std::mutex> tab_lk(entry->tab_mu);
  uint32_t dom_id = cdp_node_id - 1;
  if (!entry->tab->dom().node(dom_id)) return Json(nullptr);
  LayoutRect r = entry->tab->layout().rect_for(entry->tab->dom(), entry->tab->style(), dom_id);
  double x1 = r.x;
  double y1 = r.y;
  double x2 = r.x + r.width;
  double y2 = r.y + r.height;
  auto make_quad = [&]() {
    Json q = Json::array();
    q.push_back(x1);
    q.push_back(y1);
    q.push_back(x2);
    q.push_back(y1);
    q.push_back(x2);
    q.push_back(y2);
    q.push_back(x1);
    q.push_back(y2);
    return q;
  };
  return Json::object({
      {"model", Json::object({
                    {"content", make_quad()},
                    {"padding", make_quad()},
                    {"border", make_quad()},
                    {"margin", make_quad()},
                    {"width", static_cast<int64_t>(r.width)},
                    {"height", static_cast<int64_t>(r.height)},
                })},
  });
}

bool BrowserEngine::cdp_dispatch_mouse_event(const TabId& tab_id,
                                             const std::string& type,
                                             float x,
                                             float y,
                                             const std::string& button, int click_count) {
  std::shared_ptr<TabEntry> entry;
  {
    std::lock_guard<std::mutex> lk(mu_);
    auto it = tabs_.find(tab_id);
    if (it == tabs_.end()) return false;
    entry = it->second;
  }
  std::lock_guard<std::mutex> tab_lk(entry->tab_mu);
  if (type == "mouseWheel") return true;  // nothing is clipped to a viewport, so nothing scrolls
  entry->tab->move_pointer(x, y);
  uint32_t hit = entry->tab->layout().element_from_point(entry->tab->dom(), entry->tab->style(), x, y);
  if (type == "mouseMoved") {
    if (hit != 0) entry->tab->hover_dom_node(hit);
    return true;
  }
  if (!button.empty() && button != "left" && button != "none") return false;
  if (type == "mousePressed") {
    if (hit != 0) entry->tab->press_dom_node(hit, click_count);
    return true;
  }
  if (type == "mouseReleased") return hit == 0 || entry->tab->click_dom_node(hit).ok;
  return false;
}

bool BrowserEngine::cdp_dispatch_key_event(const TabId& tab_id,
                                           const std::string& type,
                                           const std::string& key,
                                           const std::string& text, int modifiers) {
  std::shared_ptr<TabEntry> entry;
  {
    std::lock_guard<std::mutex> lk(mu_);
    auto it = tabs_.find(tab_id);
    if (it == tabs_.end()) return false;
    entry = it->second;
  }
  std::lock_guard<std::mutex> tab_lk(entry->tab_mu);
  return entry->tab->dispatch_key_focused(type, key, text, modifiers);
}

bool BrowserEngine::cdp_insert_text(const TabId& tab_id, const std::string& text) {
  std::shared_ptr<TabEntry> entry;
  {
    std::lock_guard<std::mutex> lk(mu_);
    auto it = tabs_.find(tab_id);
    if (it == tabs_.end()) return false;
    entry = it->second;
  }
  std::lock_guard<std::mutex> tab_lk(entry->tab_mu);
  return entry->tab->insert_text_focused(text);
}

bool BrowserEngine::cdp_set_viewport(const TabId& tab_id, float w, float h) {
  std::shared_ptr<TabEntry> entry;
  {
    std::lock_guard<std::mutex> lk(mu_);
    auto it = tabs_.find(tab_id);
    if (it == tabs_.end()) return false;
    entry = it->second;
  }
  std::lock_guard<std::mutex> tab_lk(entry->tab_mu);
  entry->tab->set_viewport(w, h);
  return true;
}

Json BrowserEngine::cdp_get_full_ax_tree(const TabId& tab_id) {
  std::shared_ptr<TabEntry> entry;
  {
    std::lock_guard<std::mutex> lk(mu_);
    auto it = tabs_.find(tab_id);
    if (it == tabs_.end()) return Json(nullptr);
    entry = it->second;
  }
  std::lock_guard<std::mutex> tab_lk(entry->tab_mu);
  const AgentDocument& doc = entry->tab->current_doc();
  Json nodes = Json::array();
  for (size_t i = 0; i < doc.nodes.size(); ++i) {
    const auto& n = doc.nodes[i];
    Json ax = Json::object();
    ax.set("nodeId", std::to_string(i + 1));
    ax.set("ignored", false);
    ax.set("role", Json::object({{"type", "role"}, {"value", role_to_string(n.role)}}));
    ax.set("name", Json::object({{"type", "computedString"}, {"value", n.name}}));
    if (!n.value.empty()) {
      ax.set("value", Json::object({{"type", "string"}, {"value", n.value}}));
    }
    if (n.binding.dom_node_id > 0) {
      ax.set("backendDOMNodeId", static_cast<int64_t>(n.binding.dom_node_id + 1));
    }
    if (!n.children.empty()) {
      Json cids = Json::array();
      for (uint32_t c : n.children) cids.push_back(std::to_string(static_cast<size_t>(c) + 1));
      ax.set("childIds", std::move(cids));
    }
    nodes.push_back(std::move(ax));
  }
  return Json::object({{"nodes", std::move(nodes)}});
}

Json BrowserEngine::cdp_get_cookies(const SessionId& session_id, const std::vector<std::string>& urls) {
  std::shared_ptr<SessionData> sd;
  {
    std::lock_guard<std::mutex> lk(mu_);
    if (auto it = sessions_.find(session_id); it != sessions_.end()) sd = it->second;
  }
  Json arr = Json::array();
  if (sd) {
    std::vector<Cookie> cookies;
    if (urls.empty()) {
      cookies = sd->cookies.export_all();
    } else {
      for (const auto& u : urls) {
        if (auto pu = parse_url(u)) {
          auto part = sd->cookies.export_for_origin(*pu);
          cookies.insert(cookies.end(), part.begin(), part.end());
        }
      }
    }
    for (const auto& c : cookies) {
      Json cj = Json::object();
      cj.set("name", c.name);
      cj.set("value", c.value);
      cj.set("domain", c.domain);
      cj.set("path", c.path);
      cj.set("secure", c.secure);
      cj.set("httpOnly", c.http_only);
      cj.set("expires", c.persistent ? static_cast<double>(c.expires_epoch_s) : -1.0);
      cj.set("session", !c.persistent);
      cj.set("size", static_cast<int64_t>(c.name.size() + c.value.size()));
      if (!c.same_site.empty()) cj.set("sameSite", c.same_site);
      arr.push_back(std::move(cj));
    }
  }
  return Json::object({{"cookies", std::move(arr)}});
}

bool BrowserEngine::cdp_set_cookies(const SessionId& session_id, const Json& cookies_arr) {
  if (!cookies_arr.is_array()) return false;
  std::vector<Cookie> parsed;
  for (const auto& cj : cookies_arr.as_array()) {
    if (!cj.is_object()) continue;
    Cookie c;
    c.name = cj.value_str("name");
    c.value = cj.value_str("value");
    c.domain = cj.value_str("domain");
    if (c.domain.empty()) {
      if (auto pu = parse_url(cj.value_str("url"))) c.domain = pu->host;
    }
    if (!c.domain.empty() && c.domain.front() == '.') {
      c.domain.erase(0, 1);
      c.host_only = false;
    }
    c.path = cj.value_str("path", "/");
    c.secure = cj.value_bool("secure", false);
    c.http_only = cj.value_bool("httpOnly", false);
    c.same_site = cj.value_str("sameSite");
    if (const Json* exp = cj.find("expires"); exp && exp->is_number() && exp->as_double() > 0) {
      c.persistent = true;
      c.expires_epoch_s = static_cast<int64_t>(exp->as_double());
    }
    if (!c.name.empty() && !c.domain.empty()) parsed.push_back(std::move(c));
  }
  return set_session_cookies(session_id, parsed);
}

bool BrowserEngine::cdp_clear_cookies(const SessionId& session_id) {
  std::lock_guard<std::mutex> lk(mu_);
  if (auto it = sessions_.find(session_id); it != sessions_.end()) it->second->cookies.clear();
  return true;
}

}  // namespace aib
