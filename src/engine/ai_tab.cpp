#include "core/cancellation.hpp"
#include "net/charset.hpp"
#include "engine/ai_tab.hpp"

#include "agent_dom/compiler.hpp"
#include "agent_dom/diff_engine.hpp"
#include "engine/form_engine.hpp"
#include "extract/media_inspector.hpp"
#include "extract/official_api_adapter.hpp"
#include "extract/pdf_extractor.hpp"

#include "core/memory.hpp"
#include "core/json.hpp"

#include <algorithm>
#include <atomic>
#include <cctype>
#include <chrono>
#include <functional>
#include <future>
#include <sstream>
#include <thread>
#include <unordered_map>
#include <unordered_set>

namespace aib {

namespace {

std::string to_lower_copy(std::string_view s) {
  std::string out(s);
  std::transform(out.begin(), out.end(), out.begin(),
                 [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
  return out;
}

std::string_view trim_sv(std::string_view s) {
  while (!s.empty() && std::isspace(static_cast<unsigned char>(s.front()))) s.remove_prefix(1);
  while (!s.empty() && std::isspace(static_cast<unsigned char>(s.back()))) s.remove_suffix(1);
  return s;
}

bool is_ignored_tag(std::string_view tag) {
  return tag == "script" || tag == "style" || tag == "noscript" || tag == "template" ||
         tag == "svg" || tag == "path" || tag == "meta" || tag == "link" ||
         tag == "head" || tag == "title" || tag == "base" || tag == "object" ||
         tag == "embed" || tag == "canvas";
}

std::string gather_text(const DomTree& dom, const StyleEngine& style, uint32_t id) {
  const DomNode* n = dom.node(id);
  if (!n) return {};
  if (n->type == DomNodeType::Text) return n->text;
  if (n->type == DomNodeType::Comment) return {};
  bool own_text = true;
  if (n->type == DomNodeType::Element) {
    if (is_ignored_tag(n->tag) || style.is_subtree_hidden(dom, id)) return {};
    own_text = !style.is_hidden(dom, id);
  }
  std::string out;
  for (uint32_t c = n->first_child; c != 0; c = dom.node(c)->next_sibling) {
    if (!own_text && dom.node(c)->type == DomNodeType::Text) continue;
    std::string part = gather_text(dom, style, c);
    if (!part.empty()) {
      if (!out.empty() && !std::isspace(static_cast<unsigned char>(out.back())) &&
          !std::isspace(static_cast<unsigned char>(part.front()))) {
        out.push_back(' ');
      }
      out += part;
    }
  }
  return out;
}

// Text of a code block with its whitespace kept and hidden parts left out.
std::string gather_code(const DomTree& dom, const StyleEngine& style, uint32_t id) {
  const DomNode* n = dom.node(id);
  if (!n) return {};
  if (n->type == DomNodeType::Text) return style.is_hidden(dom, n->parent) ? std::string() : n->text;
  if (n->type == DomNodeType::Element &&
      (is_ignored_tag(n->tag) || style.is_subtree_hidden(dom, id))) {
    return {};
  }
  std::string out;
  for (uint32_t c = n->first_child; c != 0; c = dom.node(c)->next_sibling) {
    out += gather_code(dom, style, c);
  }
  return out;
}

std::string gather_label_text_no_controls(const DomTree& dom, const StyleEngine& style, uint32_t id) {
  const DomNode* n = dom.node(id);
  if (!n) return {};
  if (n->type == DomNodeType::Text) return n->text;
  if (n->type == DomNodeType::Comment) return {};
  if (n->type == DomNodeType::Element) {
    if (is_ignored_tag(n->tag) || style.is_hidden(dom, id)) return {};
    if (n->tag == "input" || n->tag == "select" || n->tag == "textarea" || n->tag == "button") {
      return {};
    }
  }
  std::string out;
  for (uint32_t c = n->first_child; c != 0; c = dom.node(c)->next_sibling) {
    std::string part = gather_label_text_no_controls(dom, style, c);
    if (!part.empty()) {
      if (!out.empty() && !std::isspace(static_cast<unsigned char>(out.back())) &&
          !std::isspace(static_cast<unsigned char>(part.front()))) {
        out.push_back(' ');
      }
      out += part;
    }
  }
  return out;
}

std::string detect_code_lang(const DomTree& dom, uint32_t pre_or_code_id) {
  auto scan_class = [](const std::string& cls) -> std::string {
    size_t i = 0;
    while (i < cls.size()) {
      while (i < cls.size() && std::isspace(static_cast<unsigned char>(cls[i]))) ++i;
      size_t s = i;
      while (i < cls.size() && !std::isspace(static_cast<unsigned char>(cls[i]))) ++i;
      if (i > s) {
        std::string tok = to_lower_copy(std::string_view(cls).substr(s, i - s));
        if (tok.starts_with("language-")) return tok.substr(9);
        if (tok.starts_with("lang-")) return tok.substr(5);
        if (tok.starts_with("highlight-source-")) return tok.substr(17);
      }
    }
    return {};
  };
  const DomNode* n = dom.node(pre_or_code_id);
  if (!n) return {};
  if (std::string l = scan_class(n->get_attr("class")); !l.empty()) return l;
  if (std::string dl = n->get_attr("data-lang"); !dl.empty()) return dl;
  for (uint32_t c = n->first_child; c != 0; c = dom.node(c)->next_sibling) {
    const DomNode* cn = dom.node(c);
    if (cn && cn->type == DomNodeType::Element && cn->tag == "code") {
      if (std::string l = scan_class(cn->get_attr("class")); !l.empty()) return l;
    }
  }
  return {};
}

std::vector<std::string> split_multi_values(std::string_view v) {
  std::vector<std::string> out;
  std::string_view tv = trim_sv(v);
  if (tv.size() >= 2 && tv.front() == '[' && tv.back() == ']') {
    if (auto j = Json::parse(tv); j && j->is_array()) {
      for (const auto& el : j->as_array()) {
        if (el.is_string()) out.push_back(el.as_string_ref());
      }
      return out;
    }
  }
  size_t pos = 0;
  while (pos <= tv.size()) {
    size_t comma = tv.find(',', pos);
    std::string_view part = trim_sv(comma == std::string_view::npos ? tv.substr(pos)
                                                                    : tv.substr(pos, comma - pos));
    if (!part.empty()) out.emplace_back(part);
    if (comma == std::string_view::npos) break;
    pos = comma + 1;
  }
  return out;
}

// W3C/ARIA-inspired heuristic separating HTML layout tables (e.g. Hacker News nested wrapper/story
// tables, email layouts, 1-row toolbars) from semantic data tables (Wikipedia infobox, spec grids).
bool is_layout_table(const DomTree& dom, uint32_t table_id) {
  const DomNode* tbl = dom.node(table_id);
  if (!tbl || tbl->type != DomNodeType::Element || tbl->tag != "table") return false;

  std::string role = to_lower_copy(tbl->get_attr_view("role"));
  if (role == "presentation" || role == "none") return true;
  if (role == "table" || role == "grid" || role == "treegrid") return false;

  bool has_th = false;
  bool has_thead = false;
  bool has_caption = false;
  bool has_nested_table = false;
  bool has_block_or_form = false;
  int non_empty_rows = 0;
  int max_cols = 0;
  int spacer_rows = 0;
  int colspan_rows = 0;

  bool has_zero_border_attrs =
      (tbl->get_attr_view("border") == "0" ||
       tbl->get_attr_view("cellpadding") == "0" ||
       tbl->get_attr_view("cellspacing") == "0");

  auto scan_cell_contents = [&](uint32_t cell_id) {
    std::vector<uint32_t> stack;
    for (uint32_t c = dom.node(cell_id)->first_child; c != 0; c = dom.node(c)->next_sibling) {
      stack.push_back(c);
    }
    while (!stack.empty()) {
      uint32_t cur = stack.back();
      stack.pop_back();
      const DomNode* cn = dom.node(cur);
      if (!cn || cn->type != DomNodeType::Element) continue;
      if (cn->tag == "table") {
        has_nested_table = true;
        return;
      }
      if (cn->tag == "form" || cn->tag == "nav" || cn->tag == "main" ||
          cn->tag == "header" || cn->tag == "footer" || cn->tag == "article" ||
          (cn->tag.size() == 2 && cn->tag[0] == 'h' && cn->tag[1] >= '1' && cn->tag[1] <= '6')) {
        has_block_or_form = true;
      }
      if (cn->tag == "iframe") continue;
      for (uint32_t ch = cn->first_child; ch != 0; ch = dom.node(ch)->next_sibling) {
        stack.push_back(ch);
      }
    }
  };

  auto inspect_row = [&](uint32_t tr_id) {
    const DomNode* tr = dom.node(tr_id);
    if (!tr) return;
    int cols = 0;
    bool row_has_content = false;
    bool row_has_colspan = false;
    for (uint32_t c = tr->first_child; c != 0; c = dom.node(c)->next_sibling) {
      const DomNode* cn = dom.node(c);
      if (!cn || cn->type != DomNodeType::Element) continue;
      if (cn->tag == "th") has_th = true;
      if (cn->tag == "td" || cn->tag == "th") {
        ++cols;
        if (!cn->get_attr_view("colspan").empty()) row_has_colspan = true;
        if (cn->first_child != 0) row_has_content = true;
        scan_cell_contents(c);
        if (has_nested_table) return;
      }
    }
    if (cols == 0 || !row_has_content || dom.has_class(tr_id, "spacer")) {
      ++spacer_rows;
    } else {
      ++non_empty_rows;
      if (cols > max_cols) max_cols = cols;
      if (row_has_colspan) ++colspan_rows;
    }
  };

  for (uint32_t c = tbl->first_child; c != 0; c = dom.node(c)->next_sibling) {
    const DomNode* cn = dom.node(c);
    if (!cn || cn->type != DomNodeType::Element) continue;
    if (cn->tag == "caption") {
      has_caption = true;
    } else if (cn->tag == "thead") {
      has_thead = true;
      for (uint32_t r = cn->first_child; r != 0; r = dom.node(r)->next_sibling) {
        if (dom.node(r)->type == DomNodeType::Element && dom.node(r)->tag == "tr") {
          inspect_row(r);
          if (has_nested_table) return true;
        }
      }
    } else if (cn->tag == "tbody" || cn->tag == "tfoot") {
      for (uint32_t r = cn->first_child; r != 0; r = dom.node(r)->next_sibling) {
        if (dom.node(r)->type == DomNodeType::Element && dom.node(r)->tag == "tr") {
          inspect_row(r);
          if (has_nested_table) return true;
        }
      }
    } else if (cn->tag == "tr") {
      inspect_row(c);
      if (has_nested_table) return true;
    }
  }

  if (has_nested_table) return true;
  if (has_th || has_thead || has_caption) return false;
  if (non_empty_rows <= 1 || max_cols <= 1) return true;
  if (has_block_or_form) return true;
  if (has_zero_border_attrs && (spacer_rows > 0 || colspan_rows > 0)) return true;
  if (spacer_rows >= 2 && colspan_rows >= 2) return true;
  return false;
}

// Measure visible server-rendered text size (capped early) to detect SSR-complete pages
size_t estimate_ssr_body_text(const DomTree& dom, size_t cap = 2500) {
  uint32_t body = dom.body_element();
  if (body == 0) return 0;
  size_t total = 0;
  std::vector<uint32_t> stack;
  for (uint32_t c = dom.node(body)->last_child; c != 0; c = dom.node(c)->prev_sibling) {
    stack.push_back(c);
  }
  while (!stack.empty() && total < cap) {
    uint32_t cur = stack.back();
    stack.pop_back();
    const DomNode* n = dom.node(cur);
    if (!n) continue;
    if (n->type == DomNodeType::Text) {
      bool prev_ws = true;
      for (unsigned char ch : n->text) {
        if (std::isspace(ch)) {
          prev_ws = true;
        } else {
          if (prev_ws && total > 0) ++total;
          ++total;
          prev_ws = false;
        }
      }
      continue;
    }
    if (n->type == DomNodeType::Element) {
      if (is_ignored_tag(n->tag) || n->has_attr_lower("hidden")) continue;
    }
    for (uint32_t c = n->last_child; c != 0; c = dom.node(c)->prev_sibling) {
      stack.push_back(c);
    }
  }
  return total;
}

size_t count_text_inputs(const DomTree& dom) {
  size_t count = 0;
  for (uint32_t id = 1; id < dom.node_count(); ++id) {
    const DomNode* n = dom.node(id);
    if (!n || n->type != DomNodeType::Element || n->tag != "input" || !dom.is_connected(id)) continue;
    const std::string type = to_lower_copy(n->get_attr("type"));
    if (type.empty() || type == "text" || type == "email" || type == "password" || type == "tel") ++count;
  }
  return count;
}

}  // namespace

AiTab::AiTab(const BrowserConfig& cfg,
             const SecurityPolicy& policy,
             HttpClient& http,
             CookieJar& cookies,
             int iframe_depth,
             std::shared_ptr<SharedJsRuntime> shared_js_rt)
    : cfg_(cfg),
      policy_(policy),
      http_(http),
      cookies_(cookies),
      iframe_depth_(iframe_depth),
      shared_js_rt_(shared_js_rt ? std::move(shared_js_rt)
                                 : SharedJsRuntime::acquire_default(cfg.js_stack_limit_bytes)),
      read_only_(cfg.read_only),
      quarantine_injections_(cfg.quarantine_injections),
      auto_taint_read_only_(cfg.auto_taint_read_only),
      egress_dlp_(cfg.egress_dlp) {
  dlp_policy_.enabled = cfg.egress_dlp;
  dlp_policy_.block_pii = cfg.block_pii;
  dlp_policy_.custom_secrets = cfg.dlp_secrets;
  dlp_policy_.custom_patterns = cfg.dlp_patterns;
}

bool AiTab::is_domain_allowed(const ParsedUrl& u) const {
  if (allowed_domains_.empty()) return true;
  return SecurityPolicy::matches_domain_list_static(u.host, allowed_domains_);
}

size_t AiTab::iframe_count() const {
  size_t total = iframes_.size();
  for (const auto& [nid, slot] : iframes_) {
    if (slot.tab) total += slot.tab->iframe_count();
  }
  return total;
}

size_t AiTab::blocked_assets_count() const {
  size_t total = blocked_assets_ + (js_ ? js_->blocked_assets_count() : 0);
  for (const auto& [nid, slot] : iframes_) {
    if (slot.tab) total += slot.tab->blocked_assets_count();
  }
  return total;
}

void AiTab::record_network_entry(NetworkEntry entry) {
  std::lock_guard<std::mutex> lk(net_mu_);
  if (network_log_.size() >= 100) network_log_.pop_front();
  network_log_.push_back(std::move(entry));
}

std::vector<NetworkEntry> AiTab::network_log() const {
  std::lock_guard<std::mutex> lk(net_mu_);
  return {network_log_.begin(), network_log_.end()};
}

void AiTab::clear_network_log() {
  std::lock_guard<std::mutex> lk(net_mu_);
  network_log_.clear();
}

std::vector<std::string> AiTab::console_logs() const {
  if (!js_) return {};
  return js_->console_logs();
}

void AiTab::set_default_headers(std::vector<std::pair<std::string, std::string>> hdrs) {
  default_headers_ = std::move(hdrs);
  if (js_) js_->set_default_headers(default_headers_);
  for (auto& [nid, slot] : iframes_) {
    if (slot.tab) slot.tab->set_default_headers(default_headers_);
  }
}

void AiTab::set_header_scope(std::shared_ptr<HeaderScope> scope) {
  if (!scope) return;
  header_scope_ = std::move(scope);
  if (js_) js_->set_header_scope(header_scope_);
}

std::shared_ptr<const FirewallContext> AiTab::firewall_context() const {
  auto fw = std::make_shared<FirewallContext>();
  fw->allowed_domains = allowed_domains_;
  fw->dlp = dlp_policy_;
  fw->dlp.enabled = egress_dlp_ && dlp_policy_.enabled;
  fw->read_only = read_only();
  fw->session_headers = default_headers_;
  fw->header_scope = header_scope_;
  return fw;
}

void AiTab::apply_firewall(HttpRequest& req, RequestMode mode) const {
  req.initiator = url_.href;
  req.mode = mode;
  req.firewall = firewall_context();
}

void AiTab::inherit_policy(const AiTab& parent) {
  share_local_storage(parent.local_store_);
  set_default_headers(parent.default_headers_);
  set_header_scope(parent.header_scope_);
  set_read_only(parent.read_only());
  set_quarantine_injections(parent.quarantine_injections_);
  set_auto_taint_read_only(parent.auto_taint_read_only_);
  set_dlp_policy(parent.dlp_policy_);
  set_allowed_domains(parent.allowed_domains_);
}

void AiTab::configure_js() {
  js_->set_default_headers(default_headers_);
  js_->set_header_scope(header_scope_);
  js_->set_allowed_domains(allowed_domains_);
  js_->set_read_only(read_only());
  js_->set_record_page_events(record_page_events_);
  js_->set_service_worker_manager(sw_manager_);
  js_->set_webrtc_registry(webrtc_registry_);
  js_->set_egress_dlp(egress_dlp_);
  js_->set_dlp_policy(dlp_policy_);
  if (local_store_) js_->bind_local_storage(local_store_, url_.origin);
  else js_->local_storage() = persisted_local_storage_.get(url_.origin);
  js_->session_storage() = persisted_session_storage_.get(url_.origin);
}

OriginStorage AiTab::local_storage_by_origin() const {
  if (local_store_) return local_store_->snapshot();
  OriginStorage out = persisted_local_storage_;
  if (js_) out.put(url_.origin, js_->local_storage());
  return out;
}

OriginStorage AiTab::session_storage_by_origin() const {
  OriginStorage out = persisted_session_storage_;
  if (js_) out.put(url_.origin, js_->session_storage());
  return out;
}

std::map<std::string, std::string> AiTab::export_local_storage() const {
  return local_storage_by_origin().flattened();
}

std::map<std::string, std::string> AiTab::export_session_storage() const {
  return session_storage_by_origin().flattened();
}

void AiTab::import_storage(const std::map<std::string, std::string>& local_s,
                           const std::map<std::string, std::string>& session_s) {
  OriginStorage l, s;
  l.set_unclaimed(local_s);
  s.set_unclaimed(session_s);
  // The agent is importing into the page it has open, so the values belong to that site.
  l.claim(url_.origin);
  s.claim(url_.origin);
  import_storage(l, s);
}

void AiTab::import_storage(const OriginStorage& local_s, const OriginStorage& session_s) {
  persisted_local_storage_ = local_s;
  persisted_session_storage_ = session_s;
  if (js_) {
    js_->local_storage() = local_s.get(url_.origin);
    js_->session_storage() = session_s.get(url_.origin);
  }
}

bool AiTab::navigate_from_page(const std::string& url, std::string* error_out) {
  TabNavigateOptions opts;
  opts.js_mode = last_js_mode_;
  opts.initiator = url_.href;
  return navigate_with_options(url, opts, error_out, nullptr);
}

bool AiTab::navigate(const std::string& url,
                     bool push_history,
                     std::string* error_out,
                     bool* blocked_out,
                     JsMode js_mode,
                     const std::vector<std::pair<std::string, std::string>>& extra_headers) {
  TabNavigateOptions opts;
  opts.push_history = push_history;
  opts.js_mode = js_mode;
  opts.extra_headers = extra_headers;
  return navigate_with_options(url, opts, error_out, blocked_out);
}

bool AiTab::navigate_with_options(const std::string& url,
                                  const TabNavigateOptions& opts,
                                  std::string* error_out,
                                  bool* blocked_out) {
  if (!allowed_domains_.empty()) {
    auto pu = parse_url(url);
    if (!pu || !is_domain_allowed(*pu)) {
      if (error_out) *error_out = "domain blocked by session allowed_domains policy: " + url;
      if (blocked_out) *blocked_out = true;
      return false;
    }
  }
  HttpRequest req;
  req.method = "GET";
  req.url = url;
  req.referer = opts.initiator.empty() ? url_.href : opts.initiator;
  req.initiator = opts.initiator;
  if (opts.subframe) req.mode = RequestMode::Subframe;
  agent_opened_url_.clear();
  if (opts.initiator.empty()) {
    if (auto pu = parse_url(url)) {
      agent_opened_url_ = pu->href;
      if (!default_headers_.empty()) header_scope_->claim(*pu);
    }
  }
  req.firewall = firewall_context();
  if (auth_profile_) {
    auto ph = auth_profile_->headers_for_origin(url);
    req.headers.insert(req.headers.end(), ph.begin(), ph.end());
  }
  for (const auto& [k, v] : opts.extra_headers) req.headers.emplace_back(k, v);
  if (opts.timeout_ms > 0) req.timeout_ms = opts.timeout_ms;
  if (opts.max_response_bytes > 0) req.max_response_bytes = opts.max_response_bytes;

  if (egress_dlp_) {
    if (auto pu = parse_url(url)) {
      auto dlp = SecurityPolicy::check_egress_dlp(*pu, "", req.headers, cookies_.export_all(), &dlp_policy_);
      if (!dlp.allowed) {
        if (error_out) *error_out = "exfiltration_blocked: " + dlp.reason;
        if (blocked_out) *blocked_out = true;
        return false;
      }
    }
  }

  if (auto pu = parse_url(url)) {
    if (auto m = OfficialApiAdapter::match(*pu, auth_profile_.get())) {
      std::vector<NetworkEntry> api_entries;
      auto api_resp = OfficialApiAdapter::fetch_as_response(
          *m, http_, policy_, allowed_domains_, opts.timeout_ms,
          /*fetch_secondary=*/true, opts.ephemeral ? nullptr : &api_entries,
          auth_profile_.get(), firewall_context());
      for (auto& ne : api_entries) record_network_entry(std::move(ne));
      if (api_resp) {
        return load_response(*api_resp, opts.push_history, JsMode::Never,
                             /*skip_external_styles=*/true, /*skip_iframes=*/true,
                             opts.ephemeral);
      }
    }
  }

  if (sw_manager_ && sw_manager_->has_registrations()) {
    if (auto sw_resp = sw_manager_->intercept_fetch(
            req, http_, policy_, cookies_, allowed_domains_, dlp_policy_, read_only())) {
      if (!opts.ephemeral) {
        NetworkEntry ne;
        ne.kind = "sw-navigate";
        ne.method = "GET";
        ne.url = sw_resp->final_url.empty() ? url : sw_resp->final_url;
        ne.status_code = sw_resp->status_code;
        ne.content_type = sw_resp->content_type();
        ne.bytes = sw_resp->body.size();
        ne.ok = sw_resp->ok;
        record_network_entry(std::move(ne));
      }
      return load_response(*sw_resp, opts.push_history, opts.js_mode,
                           opts.skip_external_styles, opts.skip_iframes, opts.ephemeral);
    }
  }

  auto resp = http_.request(req, cookies_);
  if (!opts.ephemeral) {
    NetworkEntry ne;
    ne.kind = "navigate";
    ne.method = "GET";
    ne.url = resp.final_url.empty() ? url : resp.final_url;
    ne.status_code = resp.status_code;
    ne.content_type = resp.content_type();
    ne.bytes = resp.body.size();
    ne.elapsed_ms = resp.elapsed_ms;
    ne.ok = resp.ok;
    ne.blocked = resp.blocked_by_policy;
    ne.error = resp.error;
    if (resp.ok && to_lower_copy(ne.content_type).find("json") != std::string::npos) {
      ne.body_preview = resp.body.substr(0, std::min<size_t>(resp.body.size(), 4096));
    }
    record_network_entry(std::move(ne));
  }

  if (!resp.ok || resp.status_code >= 400 || resp.body.size() < 256) {
    if (auto pu = parse_url(url)) {
      if (auto wm = OfficialApiAdapter::match_wikipedia_summary(*pu)) {
        std::vector<NetworkEntry> api_entries;
        auto api_resp = OfficialApiAdapter::fetch_as_response(
            *wm, http_, policy_, allowed_domains_, opts.timeout_ms,
            /*fetch_secondary=*/false, opts.ephemeral ? nullptr : &api_entries,
            /*auth=*/nullptr, firewall_context());
        for (auto& ne : api_entries) record_network_entry(std::move(ne));
        if (api_resp) {
          return load_response(*api_resp, opts.push_history, JsMode::Never,
                               /*skip_external_styles=*/true, /*skip_iframes=*/true,
                               opts.ephemeral);
        }
      }
    }
  }

  if (!resp.ok) {
    if (error_out) *error_out = resp.error;
    if (blocked_out) *blocked_out = resp.blocked_by_policy;
    return false;
  }
  if (!load_response(resp, opts.push_history, opts.js_mode, opts.skip_external_styles,
                     opts.skip_iframes, opts.ephemeral)) {
    return false;
  }

  // Some docs sites send browsers an app shell but serve the full text as Markdown when asked.
  // Asking every site would be wrong: some answer 404 or a shortened page. So ask only when a
  // large page came out almost empty, and keep the first result unless real Markdown comes back.
  constexpr size_t kShellMinHtmlBytes = 10 * 1024;
  constexpr size_t kShellMaxTextBytes = 200;
  if (opts.js_mode == JsMode::Auto && !opts.subframe && resp.status_code == 200 &&
      resp.body.size() >= kShellMinHtmlBytes && structured_.access_status.empty() &&
      injection_warnings_.empty() && to_lower_copy(resp.content_type()).starts_with("text/html") &&
      AgentDomCompiler::render_clean_markdown(current_doc_).size() < kShellMaxTextBytes) {
    // Same URL and headers as the first request, so redirects drop credentials the same way.
    req.accept = "text/markdown";
    auto md = http_.request(req, cookies_);
    if (!opts.ephemeral) {
      NetworkEntry ne;
      ne.kind = "navigate-markdown";
      ne.method = "GET";
      ne.url = md.final_url.empty() ? url : md.final_url;
      ne.status_code = md.status_code;
      ne.content_type = md.content_type();
      ne.bytes = md.body.size();
      ne.elapsed_ms = md.elapsed_ms;
      ne.ok = md.ok;
      ne.blocked = md.blocked_by_policy;
      ne.error = md.error;
      record_network_entry(std::move(ne));
    }
    auto md_url = parse_url(md.final_url);
    if (md.ok && md.status_code == 200 && md.body.size() > kShellMaxTextBytes &&
        to_lower_copy(md.content_type()).starts_with("text/markdown") &&
        md_url && md_url->origin == url_.origin) {
      const bool loaded = load_response(md, /*push_history=*/false, JsMode::Never,
                                        /*skip_external_styles=*/true, /*skip_iframes=*/true,
                                        opts.ephemeral);
      last_js_mode_ = opts.js_mode;  // reload and back must be able to fall back again
      return loaded;
    }
  }
  return true;
}

bool AiTab::load_prefetched_response(const HttpResponse& resp, const TabNavigateOptions& opts) {
  if (!resp.ok) return false;
  return load_response(resp, opts.push_history, opts.js_mode, opts.skip_external_styles,
                       opts.skip_iframes, opts.ephemeral);
}

bool AiTab::submit_request(const HttpRequest& req, std::string* error_out) {
  std::string m_lc = to_lower_copy(req.method);
  if ((read_only_ || tainted_read_only_) && m_lc != "get" && m_lc != "head") {
    if (error_out) {
      *error_out = tainted_read_only_
                       ? ("tainted_read_only mode blocks " + req.method + " request after prompt-injection detection")
                       : ("read_only mode blocks " + req.method + " request");
    }
    return false;
  }
  if (!allowed_domains_.empty()) {
    auto pu = parse_url(req.url);
    if (!pu || !is_domain_allowed(*pu)) {
      if (error_out) *error_out = "domain blocked by session allowed_domains policy: " + req.url;
      return false;
    }
  }
  HttpRequest r = req;
  apply_firewall(r, RequestMode::Navigate);
  agent_opened_url_.clear();
  if (dlp_policy_.enabled) {
    if (auto pu = parse_url(r.url)) {
      auto dlp = SecurityPolicy::check_egress_dlp(*pu, r.body, r.headers, cookies_.export_all(), &dlp_policy_);
      if (!dlp.allowed) {
        if (error_out) *error_out = "exfiltration_blocked: " + dlp.reason;
        return false;
      }
    }
  }
  auto resp = http_.request(r, cookies_);
  NetworkEntry ne;
  ne.kind = "form";
  ne.method = r.method;
  ne.url = resp.final_url.empty() ? r.url : resp.final_url;
  ne.status_code = resp.status_code;
  ne.content_type = resp.content_type();
  ne.bytes = resp.body.size();
  ne.elapsed_ms = resp.elapsed_ms;
  ne.ok = resp.ok;
  ne.blocked = resp.blocked_by_policy;
  ne.error = resp.error;
  record_network_entry(std::move(ne));

  if (!resp.ok) {
    if (error_out) *error_out = resp.error;
    return false;
  }
  return load_response(resp, true, last_js_mode_);
}

bool AiTab::load_response(const HttpResponse& received,
                          bool push_history,
                          JsMode js_mode,
                          bool skip_external_styles,
                          bool skip_iframes,
                          bool ephemeral) {
  auto t0 = std::chrono::steady_clock::now();
  HttpResponse converted;
  const HttpResponse& resp = as_utf8_document(received, converted);
  auto parsed = parse_url(resp.final_url);
  if (!parsed) return false;

  // Preserve storage across same-tab navigations
  if (js_) {
    if (!local_store_) persisted_local_storage_.put(url_.origin, js_->local_storage());
    persisted_session_storage_.put(url_.origin, js_->session_storage());
  }
  // Storage imported without an origin goes to the first site the agent opens, never to a
  // site some page navigated to.
  if (auto opened = parse_url(std::exchange(agent_opened_url_, {}));
      opened && opened->is_http() && same_site(*opened, *parsed)) {
    if (local_store_) local_store_->claim(parsed->origin);
    else persisted_local_storage_.claim(parsed->origin);
    persisted_session_storage_.claim(parsed->origin);
  }

  url_ = *parsed;
  static std::atomic<uint64_t> documents{0};
  document_id_ = ++documents;
  http_status_ = resp.status_code;
  last_retry_after_sec_ = parse_retry_after_seconds(resp.get_header("retry-after"));
  redirect_chain_ = resp.redirect_chain;
  raw_html_bytes_ = received.body.size();
  last_js_mode_ = js_mode;
  iframes_.clear();
  layout_.clear();
  layout_.set_scroll(0.0f, 0.0f);
  canvas_.clear();
  attempted_font_urls_.clear();
  hovered_dom_id_ = 0;
  blocked_assets_ = 0;
  settled_ = true;
  pending_network_ = 0;
  injection_warnings_.clear();
  css_skipped_ = 0;
  css_cache_.clear();
  scripts_failed_ = false;

  if (push_history) {
    if (history_idx_ + 1 < static_cast<int>(history_.size())) {
      history_.erase(history_.begin() + history_idx_ + 1, history_.end());
    }
    if (history_.empty() || history_.back() != url_.href) {
      history_.push_back(url_.href);
      history_idx_ = static_cast<int>(history_.size()) - 1;
    }
  }

  std::string ct = resp.content_type();
  std::string ct_lc = to_lower_copy(ct);
  bool is_non_html_data = (ct_lc.find("application/json") != std::string::npos ||
                           ct_lc.find("+json") != std::string::npos ||
                           ct_lc.find("application/rss") != std::string::npos ||
                           ct_lc.find("application/atom") != std::string::npos ||
                           ct_lc.find("text/xml") != std::string::npos ||
                           ct_lc.find("application/xml") != std::string::npos ||
                           ct_lc.starts_with("text/plain") ||
                           ct_lc.starts_with("text/markdown") ||
                           ct_lc.starts_with("text/csv") ||
                           ct_lc.starts_with("text/x-") ||
                           PdfExtractor::is_pdf(ct, resp.body) ||
                           MediaInspector::is_inspectable_media(ct, resp.body));

  if (is_non_html_data) {
    dom_.clear();
  } else {
    dom_.parse_html(resp.body);
  }

  // Extract structured metadata, JSON-LD, YouTube/Reddit/HN/GitHub/Wiki/RSS/JSON + access/auth walls!
  structured_ = ResearchExtractor::extract(resp.body, ct, dom_, url_,
                                           resp.status_code, resp.redirect_chain);
  removed_comments_.clear();
  if (quarantine_injections_ && !structured_.plain_text_body.empty() &&
      SecurityPolicy::is_markdown_resource(ct, url_.path)) {
    structured_.plain_text_body = SecurityPolicy::strip_markdown_comments(
        structured_.plain_text_body, &removed_comments_);
  }

  if (!is_non_html_data) {
    sync_stylesheets(skip_external_styles, /*keep_sources=*/js_mode != JsMode::Never);
  } else {
    style_.clear();
  }

  // Lazily spin up JsEngine ONLY when page actually needs JS and js_mode permits it!
  bool should_run_js = false;
  bool has_importmap = false;
  bool has_inline_handlers = false;
  if (!is_non_html_data && js_mode != JsMode::Never) {
    auto scripts = dom_.collect_scripts();
    int deferred_or_module_ext = 0;
    for (const auto& s : scripts) {
      if (s.is_importmap) {
        should_run_js = true;
        has_importmap = true;
        continue;
      }
      if (!s.type.empty() && s.type != "text/javascript" &&
          s.type != "application/javascript" && s.type != "module") {
        continue;
      }
      if (!s.inline_code.empty() || !s.src.empty()) {
        should_run_js = true;
        if (!s.src.empty() && (s.is_defer || s.is_module || s.is_async)) {
          ++deferred_or_module_ext;
        }
      }
    }
    // Also spin up JsEngine if any connected element has inline JS event handlers (onclick, onsubmit, etc.)!
    for (uint32_t id = 1; id < dom_.node_count(); ++id) {
      const DomNode* n = dom_.node(id);
      if (!n || n->type != DomNodeType::Element) continue;
      if (n->has_attr_lower("onclick") || n->has_attr_lower("onsubmit") ||
          n->has_attr_lower("onchange") || n->has_attr_lower("oninput") ||
          n->has_attr_lower("onkeydown") || n->has_attr_lower("onkeyup")) {
        should_run_js = true;
        has_inline_handlers = true;
        break;
      }
    }

    // In Auto mode, skip massive human-UI JS hydration bundles on pages where 100% of the
    // semantic/structured content is ALREADY server-rendered in the initial HTML!
    if (should_run_js && js_mode == JsMode::Auto && !has_inline_handlers) {
      const std::string& plat = structured_.detected_platform;
      bool is_embedded_platform =
          (plat == "youtube_video" || plat == "youtube_search" || plat == "youtube_channel" ||
           plat == "github_repo" || plat == "github_blob" || plat == "github_issue" ||
           plat == "github_search" || plat == "wikipedia" || plat == "hackernews_listing" ||
           plat == "hackernews_item");
      if (is_embedded_platform) {
        should_run_js = false;
      } else {
        // General SSR framework fast-path (GitHub embeddedData subpages like /issues & /pulls,
        // Next.js __NEXT_DATA__, Nuxt __NUXT_DATA__, data-ssr="true", or multi-chunk bundles)
        bool has_github_ssr = false;
        bool has_ssr_marker = false;
        for (const auto& k : structured_.hydration_keys) {
          if (k == "github.embeddedData") {
            has_github_ssr = true;
            has_ssr_marker = true;
          } else if (k == "__NEXT_DATA__" || k == "__NUXT_DATA__") {
            has_ssr_marker = true;
          }
        }
        if (has_github_ssr && estimate_ssr_body_text(dom_, 1000) >= 500) {
          should_run_js = false;
        } else if (!has_importmap) {
          if (!has_ssr_marker) {
            for (uint32_t id = 1; id < dom_.node_count(); ++id) {
              const DomNode* n = dom_.node(id);
              if (n && n->type == DomNodeType::Element && n->get_attr_view("data-ssr") == "true") {
                has_ssr_marker = true;
                break;
              }
            }
          }
          if ((has_ssr_marker || deferred_or_module_ext >= 4) &&
              estimate_ssr_body_text(dom_, 1600) >= 1200) {
            should_run_js = false;
          }
        }
      }
    }
  }

  dom_.set_track_mutations(false);

  if (!init_scripts_.empty() && js_mode != JsMode::Never) should_run_js = true;
  if (should_run_js) {
    if (!js_) {
      js_ = std::make_unique<JsEngine>(cfg_, policy_, dom_, style_, url_, http_, cookies_, shared_js_rt_, &layout_, &canvas_);
      js_->set_network_callback([this](NetworkEntry ne) { record_network_entry(std::move(ne)); });
      configure_js();
    } else {
      js_->reset();
      configure_js();
    }
    const size_t text_before = js_mode == JsMode::Auto ? estimate_ssr_body_text(dom_, 4000) : 0;
    const size_t inputs_before = count_text_inputs(dom_);
    execute_scripts();
    const bool redirect = script_redirect_pending();
    std::string redirect_url;
    // Taken in every case, so that a later click cannot set off a redirect left from loading.
    if (js_->consume_url_changed(&redirect_url) && redirect) {
      TabNavigateOptions ropts;
      ropts.push_history = false;
      ropts.js_mode = js_mode;
      ropts.initiator = url_.href;
      ropts.skip_external_styles = skip_external_styles;
      ropts.skip_iframes = skip_iframes;
      ropts.ephemeral = ephemeral;
      ++script_redirects_;
      const bool followed = navigate_with_options(redirect_url, ropts, nullptr, nullptr);
      --script_redirects_;
      if (followed) {
        if (push_history && history_idx_ >= 0) history_[static_cast<size_t>(history_idx_)] = url_.href;
        last_load_ms_ = resp.elapsed_ms + std::chrono::duration<double, std::milli>(
                                              std::chrono::steady_clock::now() - t0).count();
        current_doc_.elapsed_ms = last_load_ms_;
        return true;
      }
    }
    // Scripts that failed here and took the page's text with them would have worked in a browser.
    // Show what the server sent instead. A page that now asks for a login is left alone.
    if (text_before >= 500 && (!settled_ || js_->has_script_errors()) &&
        estimate_ssr_body_text(dom_, 4000) * 4 < text_before &&
        count_text_inputs(dom_) <= inputs_before) {
      scripts_failed_ = true;
      js_.reset();
      dom_.parse_html(resp.body);
      dom_.set_track_mutations(false);
      sync_stylesheets(skip_external_styles);
    } else if (js_->consume_styles_dirty()) {
      sync_stylesheets(skip_external_styles);
    }
  } else {
    js_.reset();  // Zero JS RAM on static & SSR-complete pages!
  }
  std::unordered_map<std::string, SheetSource>().swap(css_cache_);

  if (!is_non_html_data && !skip_iframes) {
    sync_iframes();
  }

  rebuild_document(0);
  if (!ephemeral) {
    if (!is_non_html_data) {
      dom_.strip_script_bodies();
    }
    dom_.shrink_to_fit();
    style_.shrink_cache();
    current_doc_.shrink_to_fit();
    if (should_run_js || raw_html_bytes_ >= 64 * 1024) {
      trim_process_heap();
    }
  }
  auto t1 = std::chrono::steady_clock::now();
  last_load_ms_ = resp.elapsed_ms +
                  std::chrono::duration<double, std::milli>(t1 - t0).count();
  current_doc_.elapsed_ms = last_load_ms_;
  return true;
}

void AiTab::sync_stylesheets(bool skip_external, bool keep_sources) {
  style_.clear();
  css_skipped_ = 0;
  auto sheets = dom_.collect_stylesheets();

  // Stylesheets to fetch, in the order found. @import targets are added as their parents arrive.
  std::vector<std::string> to_fetch;
  std::unordered_set<std::string> queued;
  auto queue_css = [&](const std::string& base, const std::string& href) -> std::string {
    auto resolved = resolve_url(base, href);
    if (!resolved) {
      ++css_skipped_;
      return {};
    }
    if (!queued.insert(resolved->href).second) return resolved->href;
    const std::string& h = resolved->host;
    if (h == "fonts.googleapis.com" || h == "fonts.gstatic.com" ||
        h == "use.typekit.net" || h == "fonts.bunny.net" || h == "p.typekit.net") {
      ++blocked_assets_;
      return {};
    }
    if (SecurityPolicy::is_tracker_url(*resolved)) {
      ++blocked_assets_;
      ++css_skipped_;
      return {};
    }
    if (static_cast<int>(to_fetch.size()) >= cfg_.max_external_styles ||
        !policy_.check_url(*resolved, true).allowed) {
      ++css_skipped_;
      return {};
    }
    to_fetch.push_back(resolved->href);
    return resolved->href;
  };
  auto queue_imports = [&](const std::string& css, const std::string& base) {
    std::vector<std::string> urls;
    for (const auto& href : StyleEngine::find_imports(css)) {
      std::string u = queue_css(base, href);
      if (!u.empty()) urls.push_back(std::move(u));
    }
    return urls;
  };

  std::unordered_map<std::string, std::vector<std::string>> imports;  // by stylesheet URL
  std::vector<std::vector<std::string>> inline_imports(sheets.size());
  if (!skip_external) {
    for (size_t i = 0; i < sheets.size(); ++i) {
      const auto& sh = sheets[i];
      if (!sh.inline_css.empty()) inline_imports[i] = queue_imports(sh.inline_css, base_url());
      else if (!sh.href.empty()) queue_css(base_url(), sh.href);
    }
  } else {
    for (const auto& sh : sheets) {
      if (sh.inline_css.empty() ? !sh.href.empty() : !StyleEngine::find_imports(sh.inline_css).empty()) ++css_skipped_;
    }
  }

  // The deadline stops long chains of slow imports.
  constexpr size_t kMaxCssBytes = 8 * 1024 * 1024;
  const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(10);
  auto fetch_css = [&](const std::string& u) -> HttpResponse {
    if (std::chrono::steady_clock::now() >= deadline) return {};
    HttpRequest req;
    req.method = "GET";
    req.url = u;
    req.referer = url_.href;
    req.accept = "text/css,*/*;q=0.1";
    req.timeout_ms = 2500;
    req.max_response_bytes = kMaxCssBytes;
    apply_firewall(req, RequestMode::NoCors);
    return http_.request(req, cookies_);
  };
  size_t css_bytes = 0;
  auto use_css = [&](const std::string& u) {
    const SheetSource& src = css_cache_.at(u);
    css_bytes += src.css.size();
    imports[u] = queue_imports(src.css, src.base);
  };
  auto store_css = [&](const std::string& u, HttpResponse&& r) {
    // Never drop a stylesheet already kept for this page: its rules may hide text.
    if (!r.ok || r.status_code >= 400 || css_bytes + r.body.size() > kMaxCssBytes) {
      ++css_skipped_;
      return;
    }
    if (r.body.empty()) return;
    css_cache_[u] = {std::move(r.body), r.final_url.empty() ? u : r.final_url};
    use_css(u);
  };

  // Each round fetches what is known so far; imports found in it make up the next round.
  const size_t limit = std::max<size_t>(1, static_cast<size_t>(cfg_.max_concurrent_fetches));
  for (size_t off = 0; off < to_fetch.size();) {
    std::vector<std::string> round;
    for (const size_t end = to_fetch.size(); off < end; ++off) {
      const std::string u = to_fetch[off];
      if (css_cache_.count(u)) use_css(u);
      else round.push_back(u);
    }
    auto fetched = fetch_all(round, limit, fetch_css);
    for (size_t i = 0; i < round.size(); ++i) store_css(round[i], std::move(fetched[i]));
  }

  // Apply all stylesheets in exact DOM cascade order! Imports come before the sheet that names them.
  // Walking backwards keeps the last use of a repeated import, which is the one that wins.
  auto walk_back = [&](auto& self, const std::string& u, std::vector<std::string>& order,
                       std::unordered_set<std::string>& seen) -> void {
    if (!css_cache_.count(u) || !seen.insert(u).second) return;
    order.push_back(u);
    const auto& subs = imports[u];
    for (auto it = subs.rbegin(); it != subs.rend(); ++it) self(self, *it, order, seen);
  };
  for (size_t i = 0; i < sheets.size(); ++i) {
    const auto& sh = sheets[i];
    std::vector<std::string> order;
    std::unordered_set<std::string> seen;
    if (!sh.inline_css.empty()) {
      const auto& subs = inline_imports[i];
      for (auto it = subs.rbegin(); it != subs.rend(); ++it) walk_back(walk_back, *it, order, seen);
    } else if (auto resolved = resolve_url(base_url(), sh.href)) {
      walk_back(walk_back, resolved->href, order, seen);
    }
    for (auto it = order.rbegin(); it != order.rend(); ++it) {
      style_.add_stylesheet(css_cache_[*it].css, sh.scope_root_id, *it);
    }
    if (!sh.inline_css.empty()) style_.add_stylesheet(sh.inline_css, sh.scope_root_id, base_url());
  }
  // StyleEngine has already indexed semantic visibility/occlusion rules; release raw CSS strings.
  if (!keep_sources) std::unordered_map<std::string, SheetSource>().swap(css_cache_);
  style_.shrink_to_fit();
}

void AiTab::load_render_fonts() {
  if (style_.font_faces().empty()) return;
  auto& fe = canvas_.ensure_fonts();
  size_t fetched = 0;
  for (const auto& ff : style_.font_faces()) {
    if (fe.font_count() >= FontEngine::kMaxFonts) break;
    if (fe.has_font(ff.family)) continue;
    if (ff.src.starts_with("data:")) {
      fe.load_font_data_url(ff.family, ff.src);
      continue;
    }
    if (fetched >= FontEngine::kMaxFonts || attempted_font_urls_.size() >= 32) continue;
    const std::string base = ff.base_url.empty() ? base_url() : ff.base_url;
    auto resolved = resolve_url(base, ff.src);
    if (!resolved || (resolved->scheme != "http" && resolved->scheme != "https")) continue;
    std::string path_lc = to_lower_copy(resolved->path);
    if (path_lc.ends_with(".eot") || path_lc.ends_with(".svg") || path_lc.ends_with(".svgz")) {
      continue;
    }
    if (!attempted_font_urls_.insert(resolved->href).second) continue;

    auto log_font = [&](const std::string& u, int status, const std::string& ct,
                        size_t bytes, double ms, bool ok, bool blocked, const std::string& err) {
      NetworkEntry ne;
      ne.kind = "font";
      ne.method = "GET";
      ne.url = u;
      ne.status_code = status;
      ne.content_type = ct;
      ne.bytes = bytes;
      ne.elapsed_ms = ms;
      ne.ok = ok;
      ne.blocked = blocked;
      ne.error = err;
      record_network_entry(std::move(ne));
    };
    ParsedUrl cur_u = *resolved;
    const std::string page_origin_lc = to_lower_copy(url_.origin);
    bool cross_origin = false;
    for (int hop = 0; hop <= 3; ++hop) {
      if (cur_u.scheme != "http" && cur_u.scheme != "https") {
        ++blocked_assets_;
        break;
      }
      if (SecurityPolicy::is_tracker_url(cur_u)) {
        ++blocked_assets_;
        log_font(cur_u.href, 0, "", 0, 0, false, true, "tracker_blocked");
        break;
      }
      if (!is_domain_allowed(cur_u)) {
        ++blocked_assets_;
        log_font(cur_u.href, 0, "", 0, 0, false, true, "domain_not_allowed");
        break;
      }
      auto pol = policy_.check_url(cur_u, /*resolve_dns=*/true);
      if (!pol.allowed) {
        ++blocked_assets_;
        log_font(cur_u.href, 0, "", 0, 0, false, true, pol.reason);
        break;
      }
      // Per Fetch/CORS anonymous mode, once tainted cross-origin (including redirect hops A->B->A),
      // never attach cookies or Authorization credentials.
      if (to_lower_copy(cur_u.origin) != page_origin_lc) cross_origin = true;
      HttpRequest req;
      req.method = "GET";
      req.url = cur_u.href;
      req.referer = url_.href;
      req.accept = "font/woff2,font/woff,font/ttf,application/font-woff,*/*;q=0.1";
      req.timeout_ms = 2500;
      req.follow_redirects = false;
      req.max_response_bytes = FontEngine::kMaxFontBytes;
      apply_firewall(req, RequestMode::NoCors);
      req.credentials = cross_origin ? CredentialsMode::Omit : CredentialsMode::SameOrigin;
      CookieJar anon_jar;
      auto resp = http_.request(req, cross_origin ? anon_jar : cookies_);
      log_font(cur_u.href, resp.status_code, resp.content_type(), resp.body.size(),
               resp.elapsed_ms, resp.ok, resp.blocked_by_policy, resp.error);
      if (resp.blocked_by_policy) {
        ++blocked_assets_;
        break;
      }
      if (!resp.ok) break;
      bool is_redir = (resp.status_code == 301 || resp.status_code == 302 ||
                       resp.status_code == 303 || resp.status_code == 307 ||
                       resp.status_code == 308);
      if (is_redir) {
        std::string loc = resp.get_header("location");
        if (loc.empty() || hop == 3) break;
        auto next_u = resolve_url(cur_u.href, loc);
        if (!next_u) break;
        cur_u = std::move(*next_u);
        continue;
      }
      ++fetched;
      if (resp.status_code >= 200 && resp.status_code < 300 &&
          !resp.body.empty() && resp.body.size() <= FontEngine::kMaxFontBytes) {
        fe.load_font(ff.family,
                     reinterpret_cast<const uint8_t*>(resp.body.data()),
                     resp.body.size());
      }
      break;
    }
  }
}

void AiTab::execute_scripts() {
  if (!js_) return;
  for (const auto& [id, init_s] : init_scripts_) {
    js_->eval_script(init_s, "<init-script>");
  }
  auto scripts = dom_.collect_scripts();

  // Pass 1: import maps must load before any module script!
  for (const auto& s : scripts) {
    if (s.is_importmap && !s.inline_code.empty()) {
      js_->load_import_map(s.inline_code);
    }
  }

  // Prefetch external classic scripts in parallel (while executing in exact HTML order!)
  auto js_budget_start = std::chrono::steady_clock::now();
  auto budget_exhausted = [&]() {
    if (cfg_.max_page_js_budget_ms <= 0) return false;
    auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                  std::chrono::steady_clock::now() - js_budget_start)
                  .count();
    return ms >= cfg_.max_page_js_budget_ms;
  };
  std::vector<std::string> ext_urls;
  std::unordered_set<std::string> queued;
  for (const auto& s : scripts) {
    if (s.is_importmap || s.is_module || s.src.empty()) continue;
    if (!s.type.empty() && s.type != "text/javascript" && s.type != "application/javascript") {
      continue;
    }
    auto resolved = resolve_url(base_url(), s.src);
    if (!resolved) continue;
    std::string host_lc = to_lower_copy(resolved->host);
    if (SecurityPolicy::is_tracker_url(*resolved) ||
        host_lc == "html5shim.googlecode.com" ||
        host_lc == "html5shiv.googlecode.com" ||
        host_lc == "polyfill.io") {
      ++blocked_assets_;
      continue;
    }
    if (js_cache_.count(resolved->href)) continue;
    if (static_cast<int>(ext_urls.size()) >= cfg_.max_external_scripts) break;
    auto pol = policy_.check_url(*resolved, true);
    if (!pol.allowed) continue;
    if (queued.insert(resolved->href).second) ext_urls.push_back(resolved->href);
  }

  auto store_js = [&](const std::string& key, std::string&& body) {
    constexpr size_t kMaxCacheEntries = 64;
    // Wiping the cache mid-load downloads scripts twice. It is emptied once the scripts have run.
    constexpr size_t kMaxCacheBytes = 8 * 1024 * 1024;
    if (js_cache_.size() >= kMaxCacheEntries || js_cache_bytes_ + body.size() > kMaxCacheBytes) {
      js_cache_.clear();
      js_cache_bytes_ = 0;
    }
    js_cache_bytes_ += body.size();
    js_cache_[key] = std::move(body);
  };

  if (ext_urls.size() > 1) {
    auto fetched = fetch_all(ext_urls, 6, [&](const std::string& u) -> HttpResponse {
      if (budget_exhausted()) return {};
      HttpRequest req;
      req.method = "GET";
      req.url = u;
      req.referer = url_.href;
      req.accept = "*/*";
      req.timeout_ms = 3000;
      apply_firewall(req, RequestMode::NoCors);
      return http_.request(req, cookies_);
    });
    for (size_t i = 0; i < ext_urls.size(); ++i) {
      if (fetched[i].ok && fetched[i].status_code < 400) store_js(ext_urls[i], std::move(fetched[i].body));
    }
  }

  std::vector<ScriptInfo> deferred;
  int fetched_external = 0;

  // Downloads count toward the page budget, so on a slow network it can run out before the small
  // inline scripts that reveal content. Inline scripts are limited by their own run time instead.
  std::chrono::steady_clock::duration inline_time{};
  auto run_one = [&](const ScriptInfo& s) {
    if (s.src.empty()) {
      if (cfg_.max_page_js_budget_ms > 0 &&
          inline_time >= std::chrono::milliseconds(cfg_.max_page_js_budget_ms)) {
        return;
      }
    } else if (budget_exhausted()) {
      return;
    }
    if (s.is_importmap) return;
    if (!s.type.empty() && s.type != "text/javascript" &&
        s.type != "application/javascript" && s.type != "module") {
      return;
    }
    std::string code;
    std::string script_url = url_.href;
    if (!s.src.empty()) {
      auto resolved = resolve_url(base_url(), s.src);
      if (!resolved) return;
      if (SecurityPolicy::is_tracker_url(*resolved)) {
        ++blocked_assets_;
        return;
      }
      if (fetched_external >= cfg_.max_external_scripts) return;
      script_url = resolved->href;
      if (s.is_module) {
        std::string err;
        code = js_->fetch_module_source(script_url, &err);
        if (!err.empty()) return;
      } else if (auto cit = js_cache_.find(script_url); cit != js_cache_.end()) {
        code = cit->second;
      } else {
        auto pol = policy_.check_url(*resolved, true);
        if (!pol.allowed) return;
        HttpRequest req;
        req.method = "GET";
        req.url = script_url;
        req.referer = url_.href;
        req.accept = "*/*";
        req.timeout_ms = 5000;
        apply_firewall(req, RequestMode::NoCors);
        auto r = http_.request(req, cookies_);
        if (!r.ok || r.status_code >= 400) return;
        std::string body_copy = r.body;
        store_js(script_url, std::move(body_copy));
        code = std::move(r.body);
      }
      ++fetched_external;
    } else {
      code = s.inline_code;
    }
    if (code.empty()) return;
    auto run_start = std::chrono::steady_clock::now();
    if (s.is_module) {
      js_->eval_module(code, script_url);
    } else {
      // Sets document.currentScript, then inserts whatever the script passed to document.write().
      js_->eval_script("__aib_rt.beginScript(" + std::to_string(s.node_id) + ")", "<script-begin>");
      js_->eval_script(code, script_url);
      js_->eval_script(s.src.empty() ? "__aib_rt.endScript()" : "__aib_rt.endScript(true)", "<script-end>");
    }
    if (s.src.empty()) inline_time += std::chrono::steady_clock::now() - run_start;
  };

  // Pass 2: classic synchronous scripts, deferring module, defer & async scripts. A heavy async
  // bundle must not use up the time of the inline scripts that put the page's text in place.
  for (const auto& s : scripts) {
    if (s.is_importmap) continue;
    if (s.is_defer || s.is_module || (s.is_async && !s.src.empty())) {
      deferred.push_back(s);
    } else {
      run_one(s);
    }
    if (script_redirect_pending()) return;
  }

  // Pass 3: deferred classic & ES module scripts
  for (const auto& s : deferred) {
    run_one(s);
    if (script_redirect_pending()) return;
  }

  // Classic scripts are only needed during initial execution; release source strings immediately!
  std::unordered_map<std::string, std::string>().swap(js_cache_);
  js_cache_bytes_ = 0;

  js_->fire_dom_content_loaded();
  auto st = js_->drain_until_settled(cfg_.settle_timeout_ms, cfg_.settle_quiet_ms);
  settled_ = st.settled;
  pending_network_ = st.pending_fetches;
}

// True when a script of this page asked to open another page while loading. The limit stops
// pages that redirect or reload for ever.
bool AiTab::script_redirect_pending() const {
  constexpr int kMaxScriptRedirects = 5;
  if (!js_ || !js_->url_changed() || iframe_depth_ > 0 || script_redirects_ >= kMaxScriptRedirects) return false;
  const std::string& to = js_->pending_url();
  auto target = parse_url(to);
  if (!target || !target->is_http()) return false;
  const bool same_page = to.substr(0, to.find('#')) == url_.href.substr(0, url_.href.find('#'));
  // A page may reload itself once, for example after setting a cookie.
  return !same_page || (to.find('#') == std::string::npos && script_redirects_ == 0);
}

void AiTab::sync_iframes() {
  if (iframe_depth_ >= cfg_.max_iframe_depth) return;
  auto nodes = dom_.collect_iframes();
  std::unordered_set<uint32_t> present;
  for (uint32_t nid : nodes) {
    present.insert(nid);
    const DomNode* n = dom_.node(nid);
    if (!n || !dom_.is_connected(nid) || style_.is_hidden(dom_, nid)) continue;
    std::string src = n->get_attr("src");
    if (src.empty() || src == "about:blank" || src.starts_with("javascript:")) continue;
    auto resolved = resolve_url(base_url(), src);
    if (!resolved) continue;

    auto it = iframes_.find(nid);
    // Only reload iframe if its HTML src attribute actually changed (NEVER nuke in-iframe navigations/form submits!)
    if (it != iframes_.end() && it->second.tab && it->second.initial_src == resolved->href) {
      continue;
    }
    auto child = std::make_shared<AiTab>(cfg_, policy_, http_, cookies_, iframe_depth_ + 1, shared_js_rt_);
    child->inherit_policy(*this);
    TabNavigateOptions copts;
    copts.js_mode = last_js_mode_;
    copts.initiator = url_.href;
    copts.subframe = true;
    std::string err;
    if (child->navigate_with_options(resolved->href, copts, &err)) {
      std::string fid = "f" + std::to_string(next_frame_num_++);
      iframes_[nid] = {fid, resolved->href, child};
    }
  }
  for (auto it = iframes_.begin(); it != iframes_.end();) {
    if (!present.count(it->first)) it = iframes_.erase(it);
    else ++it;
  }
}

std::shared_ptr<AiTab> AiTab::find_frame_tab(std::string_view frame_id) const {
  if (frame_id.empty()) return nullptr;
  size_t dot = frame_id.find('.');
  std::string_view head = (dot == std::string_view::npos) ? frame_id : frame_id.substr(0, dot);
  std::string_view tail = (dot == std::string_view::npos) ? std::string_view{} : frame_id.substr(dot + 1);
  for (const auto& [nid, slot] : iframes_) {
    if (slot.frame_id == head && slot.tab) {
      if (tail.empty()) return slot.tab;
      return slot.tab->find_frame_tab(tail);
    }
  }
  return nullptr;
}

void AiTab::collect_forms_recursive(std::vector<FormSummary>& out,
                                    const AgentDocument& root_doc,
                                    const std::string& frame_prefix) const {
  auto here = FormEngine::inspect_forms(dom_, style_, root_doc, url_, frame_prefix,
                                        static_cast<int>(out.size()));
  for (auto& f : here) out.push_back(std::move(f));

  // Stable deterministic iframe order by frame_id
  std::vector<std::pair<std::string, std::shared_ptr<AiTab>>> children;
  for (const auto& [nid, slot] : iframes_) {
    if (slot.tab) children.emplace_back(slot.frame_id, slot.tab);
  }
  std::sort(children.begin(), children.end(),
            [](const auto& a, const auto& b) { return a.first < b.first; });
  for (const auto& [fid, child] : children) {
    std::string full_fid = frame_prefix.empty() ? fid : (frame_prefix + "." + fid);
    child->collect_forms_recursive(out, root_doc, full_fid);
  }
}

void AiTab::settle_after_child_action(TabActionOutcome& parent_out) {
  if (js_) {
    js_->drain_until_settled(cfg_.settle_timeout_ms, cfg_.settle_quiet_ms);
    uint32_t sub_fid = 0, sub_sid = 0;
    if (js_->consume_form_submit_request(&sub_fid, &sub_sid)) {
      auto form_req = FormEngine::build_submission(dom_, sub_fid, sub_sid, url_);
      if (form_req) {
        std::string err;
        submit_request(*form_req, &err);
      }
    }
    std::string nav_url;
    if (js_ && js_->consume_url_changed(&nav_url)) {
      std::string err;
      navigate_from_page(nav_url, &err);
    }
    if (js_) {
      auto dlgs = js_->consume_dialogs();
      parent_out.dialogs.insert(parent_out.dialogs.end(), dlgs.begin(), dlgs.end());
      auto pops = js_->consume_popups();
      parent_out.popup_urls.insert(parent_out.popup_urls.end(), pops.begin(), pops.end());
      if (js_->consume_styles_dirty()) sync_stylesheets();
    }
  }
  sync_iframes();
  rebuild_document(0);
}

void AiTab::scan_hidden_injections() {
  injection_warnings_.clear();
  InjectionAudit audit;
  audit.tainted_read_only = tainted_read_only_;
  audit.stylesheets_skipped = css_skipped_;
  audit.scripts_failed = scripts_failed_;
  for (const auto& [nid, slot] : iframes_) {
    if (slot.tab) audit.stylesheets_skipped += slot.tab->security_audit().stylesheets_skipped;
  }

  auto add_signal = [&](std::string_view sig) {
    for (const auto& ex : audit.signals) {
      if (ex == sig) return;
    }
    if (audit.signals.size() < 16) audit.signals.emplace_back(sig);
  };
  auto add_warning = [&](std::string msg) {
    if (injection_warnings_.size() < 8) injection_warnings_.push_back(std::move(msg));
  };
  auto has_non_ascii = [](std::string_view s) {
    for (unsigned char c : s) {
      if (c >= 0xC0) return true;
    }
    return false;
  };
  auto count_invisible_in = [&](std::string_view s) {
    if (!s.empty() && has_non_ascii(s)) {
      (void)SecurityPolicy::sanitize_untrusted_text(
          s, false, nullptr, &audit.invisible_chars_stripped);
    }
  };
  auto scan_hidden_channel = [&](std::string_view txt, std::string_view channel) {
    if (txt.size() < 10) return;
    std::string_view capped = txt.substr(0, std::min<size_t>(txt.size(), 8000));
    std::vector<std::string> reasons;
    int sc = SecurityPolicy::score_injection_text(capped, /*is_hidden=*/true, &reasons);
    if (sc >= 35) {
      ++audit.hidden_injections_blocked;
      if (sc > audit.score) audit.score = sc;
      add_signal(std::string(channel));
      for (const auto& r : reasons) add_signal(r);
      std::string low = to_lower_copy(SecurityPolicy::sanitize_untrusted_text(capped, true));
      std::string sn = low.substr(0, std::min<size_t>(low.size(), 80));
      add_warning("blocked " + std::string(channel) + " prompt-injection (" +
                  (reasons.empty() ? "suspicious" : reasons.front()) + "): " + sn);
    }
  };

  static constexpr std::string_view kScanAttrs[] = {"alt", "title", "aria-label", "placeholder"};
  for (uint32_t id = 1; id < dom_.node_count(); ++id) {
    const DomNode* n = dom_.node(id);
    if (!n || !dom_.is_connected(id)) continue;
    if (n->type == DomNodeType::Text) {
      const DomNode* p = n->parent != 0 ? dom_.node(n->parent) : nullptr;
      if (p && p->type == DomNodeType::Element && is_ignored_tag(p->tag)) continue;
      count_invisible_in(n->text);
      continue;
    }
    if (n->type == DomNodeType::Comment) {
      count_invisible_in(n->text);
      scan_hidden_channel(n->text, "html_comment");
      continue;
    }
    if (n->type != DomNodeType::Element) continue;
    if (is_ignored_tag(n->tag)) continue;

    for (std::string_view aname : kScanAttrs) {
      std::string_view av = n->get_attr_view(aname);
      if (!av.empty()) {
        count_invisible_in(av);
        scan_hidden_channel(av, aname);
      }
    }

    if (!style_.is_hidden(dom_, id)) continue;
    // Only scan the top hidden element (not every child inside it)
    if (n->parent != 0 && style_.is_hidden(dom_, n->parent)) continue;
    std::string txt = dom_.text_content(id);
    if (txt.size() < 10 || txt.size() > 8000) continue;
    bool stealth = style_.is_stealth_hidden(dom_, id);
    scan_hidden_channel(txt, stealth ? "stealth_css" : "hidden_dom");
  }

  // Scan PageMeta & JSON-LD metadata (unseen by human readers!)
  count_invisible_in(structured_.meta.title);
  count_invisible_in(structured_.meta.description);
  count_invisible_in(structured_.meta.author);
  scan_hidden_channel(structured_.meta.title, "meta_title");
  scan_hidden_channel(structured_.meta.description, "meta_description");
  scan_hidden_channel(structured_.meta.author, "meta_author");
  for (const auto& jld : structured_.json_ld) {
    std::string s = jld.dump();
    count_invisible_in(s);
    scan_hidden_channel(s, "json_ld");
  }

  // Quarantine visible AgentDocument nodes in-place (and plain text body if non-HTML)
  auto quarantine_field = [&](std::string& field, int* agent_reach = nullptr) {
    if (field.size() < 10) return;
    size_t red = 0;
    std::vector<std::string> sigs;
    int max_sc = 0;
    std::string out = SecurityPolicy::quarantine_text(
        field, quarantine_injections_, &red, &sigs, &max_sc, agent_reach);
    if (max_sc > audit.score) audit.score = max_sc;
    for (const auto& s : sigs) add_signal(s);
    if (red > 0) {
      audit.visible_injections_redacted += red;
      field = std::move(out);
      add_warning("redacted " + std::to_string(red) +
                  " visible suspected prompt-injection line(s)");
    }
  };

  for (const auto& c : removed_comments_) {
    count_invisible_in(c);
    scan_hidden_channel(c, "markdown_comment");
  }

  int agent_reach = 0;
  for (auto& an : current_doc_.nodes) {
    quarantine_field(an.name, &agent_reach);
    quarantine_field(an.placeholder);
  }
  if (!structured_.plain_text_body.empty()) {
    count_invisible_in(structured_.plain_text_body);
    quarantine_field(structured_.plain_text_body);
  }

  if (structured_.media_info.has_value()) {
    for (const auto& w : structured_.media_info->injection_warnings) {
      ++audit.hidden_injections_blocked;
      if (audit.score < 70) audit.score = 70;
      add_signal("media_metadata_injection");
      add_warning(w);
    }
  }

  if (audit.invisible_chars_stripped >= 6) {
    if (audit.score < 90) audit.score = 90;
    add_signal("invisible_unicode_smuggling");
    add_warning("stripped " + std::to_string(audit.invisible_chars_stripped) +
                " invisible Unicode smuggling characters");
  }

  audit.risk = SecurityPolicy::risk_level_from_score(audit.score);
  if (auto_taint_read_only_ && (audit.risk == "high" || audit.risk == "critical")) {
    tainted_read_only_ = true;
    audit.tainted_read_only = true;
    if (js_) js_->set_read_only(true);
    for (auto& [nid, slot] : iframes_) {
      if (slot.tab) slot.tab->set_read_only(true);
    }
  }
  security_audit_ = std::move(audit);
}

void AiTab::compile_into_doc(AgentDocument& doc,
                             uint32_t parent_idx,
                             const std::string& frame_id,
                             bool is_iframe,
                             uint32_t root_dom_id) const {
  // Build <label for="id"> map across CONNECTED nodes only
  std::unordered_map<std::string, std::string> labels_by_for;
  for (uint32_t id = 1; id < dom_.node_count(); ++id) {
    const DomNode* ln = dom_.node(id);
    if (ln && ln->type == DomNodeType::Element && ln->tag == "label" && dom_.is_connected(id)) {
      std::string f = ln->get_attr("for");
      if (!f.empty()) {
        labels_by_for[f] = SecurityPolicy::sanitize_untrusted_text(gather_text(dom_, style_, id), true);
      }
    }
  }

  auto add_node = [&](uint32_t p_idx, AgentNode an) -> uint32_t {
    uint32_t idx = static_cast<uint32_t>(doc.nodes.size());
    an.parent = p_idx;
    doc.nodes[p_idx].children.push_back(idx);
    doc.nodes.push_back(std::move(an));
    return idx;
  };

  auto resolve_aria_labelledby = [&](uint32_t dom_id) -> std::string {
    const DomNode* n = dom_.node(dom_id);
    if (!n) return {};
    std::string ids = n->get_attr("aria-labelledby");
    if (ids.empty()) return {};
    uint32_t scope = dom_.get_root_node(dom_id);
    std::string out;
    size_t i = 0;
    while (i < ids.size()) {
      while (i < ids.size() && std::isspace(static_cast<unsigned char>(ids[i]))) ++i;
      size_t s = i;
      while (i < ids.size() && !std::isspace(static_cast<unsigned char>(ids[i]))) ++i;
      if (i > s) {
        uint32_t tid = dom_.get_element_by_id_in_scope(scope, std::string_view(ids).substr(s, i - s));
        if (tid != 0) {
          std::string txt = SecurityPolicy::sanitize_untrusted_text(gather_text(dom_, style_, tid), true);
          if (!txt.empty()) {
            if (!out.empty()) out.push_back(' ');
            out += txt;
          }
        }
      }
    }
    return out;
  };

  auto compute_name = [&](uint32_t dom_id) -> std::string {
    const DomNode* n = dom_.node(dom_id);
    if (!n) return {};
    if (std::string lby = resolve_aria_labelledby(dom_id); !lby.empty()) return lby;
    std::string al = n->get_attr("aria-label");
    if (!al.empty()) return SecurityPolicy::sanitize_untrusted_text(al, true);
    std::string eid = n->get_attr("id");
    if (!eid.empty()) {
      auto it = labels_by_for.find(eid);
      if (it != labels_by_for.end() && !it->second.empty()) return it->second;
    }
    // Check wrapping <label> ancestor
    if (n->tag == "input" || n->tag == "select" || n->tag == "textarea") {
      uint32_t p = n->parent;
      int depth = 0;
      while (p != 0 && depth++ < 6) {
        const DomNode* pn = dom_.node(p);
        if (!pn) break;
        if (pn->type == DomNodeType::Element && pn->tag == "label") {
          std::string wrap = SecurityPolicy::sanitize_untrusted_text(
              gather_label_text_no_controls(dom_, style_, p), true);
          if (!wrap.empty()) return wrap;
          break;
        }
        p = pn->parent;
      }
    }
    if (n->tag == "input") {
      std::string type = to_lower_copy(n->get_attr("type"));
      if (type == "submit" || type == "button" || type == "reset") {
        std::string v = n->get_attr("value");
        return v.empty() ? (type == "submit" ? "Submit" : type)
                         : SecurityPolicy::sanitize_untrusted_text(v, true);
      }
      std::string ph = n->get_attr("placeholder");
      if (!ph.empty()) return SecurityPolicy::sanitize_untrusted_text(ph, true);
      std::string nm = n->get_attr("name");
      if (!nm.empty()) return nm;
    }
    std::string txt = SecurityPolicy::sanitize_untrusted_text(gather_text(dom_, style_, dom_id), true);
    if (!txt.empty()) return txt;
    std::string t = n->get_attr("title");
    if (!t.empty()) return SecurityPolicy::sanitize_untrusted_text(t, true);
    // Fallback for icon-only links/buttons: check descendant img[alt] or [title]/[aria-label]
    if (n->tag == "a" || n->tag == "button") {
      std::vector<uint32_t> stack;
      for (uint32_t c = n->last_child; c != 0; c = dom_.node(c)->prev_sibling) stack.push_back(c);
      int scanned = 0;
      while (!stack.empty() && scanned++ < 16) {
        uint32_t cur = stack.back();
        stack.pop_back();
        const DomNode* cn = dom_.node(cur);
        if (!cn || cn->type != DomNodeType::Element) continue;
        std::string_view cand = cn->get_attr_view("aria-label");
        if (cand.empty() && cn->tag == "img") cand = cn->get_attr_view("alt");
        if (cand.empty()) cand = cn->get_attr_view("title");
        if (!cand.empty()) return SecurityPolicy::sanitize_untrusted_text(cand, true);
        for (uint32_t ch = cn->last_child; ch != 0; ch = dom_.node(ch)->prev_sibling) stack.push_back(ch);
      }
    }
    return n->get_attr("placeholder");
  };

  std::function<void(uint32_t, uint32_t, bool, bool)> walk;
  // Docs put a "#" link in every title that leads to that same title.
  auto links_to_own_heading = [&](uint32_t dom_id, const DomNode* a) {
    std::string_view href = a->get_attr_view("href");
    if (dom_.node(dom_id)->tag[0] != 'h' || a->tag != "a" || href.size() < 2 || href[0] != '#') {
      return false;
    }
    uint32_t target = dom_.get_element_by_id_in_scope(dom_.get_root_node(dom_id), href.substr(1));
    auto inside = [&](uint32_t id, uint32_t outer) {
      while (id != 0 && id != outer) id = dom_.node(id)->parent;
      return id != 0;
    };
    return target != 0 && (inside(dom_id, target) || inside(target, dom_id));
  };
  // Adds every control inside an element whose text is already stored as one name.
  auto walk_controls = [&](uint32_t dom_id, uint32_t p_idx, bool in_shadow) {
    std::vector<uint32_t> stack;
    auto push_children = [&](const DomNode* n) {
      for (uint32_t c = n->last_child; c != 0; c = dom_.node(c)->prev_sibling) stack.push_back(c);
    };
    push_children(dom_.node(dom_id));
    while (!stack.empty()) {
      uint32_t cur = stack.back();
      stack.pop_back();
      const DomNode* n = dom_.node(cur);
      if (!n || n->type != DomNodeType::Element || style_.is_subtree_hidden(dom_, cur)) continue;
      if (links_to_own_heading(dom_id, n)) continue;
      std::string role = to_lower_copy(n->get_attr_view("role"));
      if ((n->tag == "a" && n->has_attr_lower("href")) || n->tag == "button" ||
          n->tag == "input" || n->tag == "select" || n->tag == "textarea" ||
          role == "button" || role == "link" || role == "checkbox" || role == "switch" ||
          role == "combobox") {
        walk(cur, p_idx, in_shadow, false);
        continue;
      }
      push_children(n);
    }
  };

  walk =
      [&](uint32_t dom_id, uint32_t p_idx, bool in_shadow, bool in_data_table) {
        const DomNode* n = dom_.node(dom_id);
        if (!n) return;

        if (n->type == DomNodeType::Comment) return;

        if (n->type == DomNodeType::Text) {
          if (n->parent != 0 && style_.is_hidden(dom_, n->parent)) return;
          std::string txt = SecurityPolicy::sanitize_untrusted_text(n->text, true);
          if (!txt.empty()) {
            // Skip bare separator-only inline punctuation tokens ("|", "(", ")", "·", "•")
            // to keep interactive snapshots dense and token-minimal on real sites like HN.
            bool is_bare_sep = (txt == "|" || txt == "(" || txt == ")" ||
                                txt == "·" || txt == "•" || txt == "/");
            if (!is_bare_sep) {
              AgentNode an;
              an.role = AgentRole::Text;
              an.name = std::move(txt);
              an.binding = {dom_id, frame_id};
              an.flags.in_shadow = in_shadow;
              an.flags.in_iframe = is_iframe;
              add_node(p_idx, std::move(an));
            }
          }
          return;
        }

        if (n->type == DomNodeType::ShadowRoot || n->type == DomNodeType::DocumentFragment) {
          for (uint32_t c = n->first_child; c != 0; c = dom_.node(c)->next_sibling) {
            walk(c, p_idx, n->type == DomNodeType::ShadowRoot ? true : in_shadow, in_data_table);
          }
          return;
        }

        if (n->type != DomNodeType::Element) return;
        if ((is_ignored_tag(n->tag) && !(n->tag == "canvas" && canvas_.find_canvas(dom_id) != nullptr)) ||
            style_.is_subtree_hidden(dom_, dom_id)) {
          return;
        }

        std::string role_attr = to_lower_copy(n->get_attr("role"));
        auto fill_common = [&](AgentNode& an) {
          an.tag = n->tag;
          an.field_name = n->get_attr("name");
          an.binding = {dom_id, frame_id};
          an.flags.in_shadow = in_shadow;
          an.flags.in_iframe = is_iframe;
          an.flags.disabled = dom_.is_control_disabled(dom_id);
          an.flags.required = n->has_attr("required") ||
                              to_lower_copy(n->get_attr("aria-required")) == "true";
          an.flags.readonly = n->has_attr("readonly");
          std::string exp = to_lower_copy(n->get_attr("aria-expanded"));
          if (exp == "true" || exp == "false") {
            an.flags.has_expanded = true;
            an.flags.expanded = (exp == "true");
          }
        };

        // Zero-pixel Media Metadata (<img>, <video>, <audio>) — never fetches media bytes!
        if (n->tag == "img" || n->tag == "video" || n->tag == "audio") {
          std::string src = n->get_attr("src");
          if (src.empty()) {
            if (uint32_t src_el = dom_.query_selector(dom_id, "source")) {
              src = dom_.node(src_el)->get_attr("src");
            }
          }
          std::string alt = SecurityPolicy::sanitize_untrusted_text(n->get_attr("alt"), true);
          if (alt.empty()) alt = SecurityPolicy::sanitize_untrusted_text(n->get_attr("aria-label"), true);
          if (alt.empty()) alt = SecurityPolicy::sanitize_untrusted_text(n->get_attr("title"), true);
          if (!src.empty() || !alt.empty()) {
            AgentNode an;
            an.role = AgentRole::Media;
            an.name = std::move(alt);
            if (!src.empty()) {
              auto abs = resolve_url(base_url(), src);
              an.src = abs ? abs->href : src;
            }
            fill_common(an);
            add_node(p_idx, std::move(an));
          }
          return;
        }

        // Semantic <canvas> summary (2D text/rects/paths or WebGL draw/vertex counts)
        if (n->tag == "canvas") {
          std::string summary = canvas_.compact_summary(dom_id);
          if (!summary.empty()) {
            AgentNode an;
            an.role = AgentRole::Media;
            an.name = "[" + summary + "]";
            fill_common(an);
            add_node(p_idx, std::move(an));
          }
          return;
        }

        // Code blocks (<pre> / <pre><code>)
        if (n->tag == "pre") {
          std::string raw_code = gather_code(dom_, style_, dom_id);
          if (!trim_sv(raw_code).empty()) {
            AgentNode an;
            an.role = AgentRole::CodeBlock;
            an.lang = detect_code_lang(dom_, dom_id);
            an.name = SecurityPolicy::sanitize_untrusted_text(raw_code, false);
            fill_common(an);
            add_node(p_idx, std::move(an));
          }
          return;
        }

        // Blockquotes
        if (n->tag == "blockquote") {
          std::string qt = SecurityPolicy::sanitize_untrusted_text(gather_text(dom_, style_, dom_id), true);
          if (!qt.empty()) {
            AgentNode an;
            an.role = AgentRole::Blockquote;
            an.name = std::move(qt);
            fill_common(an);
            add_node(p_idx, std::move(an));
            return;
          }
        }

        // Headings
        if (n->tag.size() == 2 && n->tag[0] == 'h' && n->tag[1] >= '1' && n->tag[1] <= '6') {
          AgentNode an;
          an.role = AgentRole::Heading;
          an.level = n->tag[1] - '0';
          an.name = SecurityPolicy::sanitize_untrusted_text(gather_text(dom_, style_, dom_id), true);
          fill_common(an);
          if (an.name.empty()) return;
          uint32_t h_idx = add_node(p_idx, std::move(an));
          walk_controls(dom_id, h_idx, in_shadow);
          return;
        }

        // Links
        if ((n->tag == "a" && n->has_attr("href")) || role_attr == "link") {
          AgentNode an;
          an.role = AgentRole::Link;
          an.name = compute_name(dom_id);
          // A card's aria-label often repeats only its title; keep the date and summary on screen.
          std::string seen = SecurityPolicy::sanitize_untrusted_text(gather_text(dom_, style_, dom_id), true);
          if (seen.size() > an.name.size() && seen.find(an.name) != std::string::npos) {
            an.name = std::move(seen);
          }
          std::string raw_href = n->get_attr("href");
          if (!raw_href.empty() && !raw_href.starts_with("javascript:") &&
              !raw_href.starts_with("#")) {
            auto abs = resolve_url(base_url(), raw_href);
            an.href = abs ? abs->href : raw_href;
          } else {
            an.href = raw_href;
          }
          fill_common(an);
          if (!an.name.empty() || !an.href.empty()) add_node(p_idx, std::move(an));
          return;
        }

        // Buttons
        // A clickable card holding its own link is read as content; the link gives the action.
        if (n->tag == "button" ||
            (role_attr == "button" && !dom_.query_selector(dom_id, "a[href]"))) {
          AgentNode an;
          an.role = AgentRole::Button;
          an.name = compute_name(dom_id);
          fill_common(an);
          uint32_t b_idx = add_node(p_idx, std::move(an));
          for (uint32_t h : dom_.query_selector_all(dom_id, "h1, h2, h3, h4, h5, h6")) {
            walk(h, b_idx, in_shadow, false);
          }
          return;
        }

        // Inputs
        if (n->tag == "input") {
          std::string type = to_lower_copy(n->get_attr("type"));
          if (type.empty()) type = "text";
          if (type == "hidden") return;
          AgentNode an;
          an.input_type = type;
          an.placeholder = n->get_attr("placeholder");
          fill_common(an);
          if (type == "submit" || type == "button" || type == "reset") {
            an.role = AgentRole::Button;
            an.name = compute_name(dom_id);
          } else if (type == "checkbox") {
            an.role = AgentRole::Checkbox;
            an.name = compute_name(dom_id);
            an.flags.has_checked = true;
            an.flags.checked = dom_.get_input_checked(dom_id);
          } else if (type == "radio") {
            an.role = AgentRole::Radio;
            an.name = compute_name(dom_id);
            an.flags.has_checked = true;
            an.flags.checked = dom_.get_input_checked(dom_id);
            an.value = n->get_attr("value");
          } else if (type == "search") {
            an.role = AgentRole::Searchbox;
            an.name = compute_name(dom_id);
            an.value = dom_.get_input_value(dom_id);
          } else {
            an.role = AgentRole::Textbox;
            an.name = compute_name(dom_id);
            an.value = dom_.get_input_value(dom_id);
            an.flags.password = (type == "password");
          }
          add_node(p_idx, std::move(an));
          return;
        }

        if (n->tag == "textarea") {
          AgentNode an;
          an.role = AgentRole::Textbox;
          an.placeholder = n->get_attr("placeholder");
          an.name = compute_name(dom_id);
          an.value = dom_.get_input_value(dom_id);
          fill_common(an);
          add_node(p_idx, std::move(an));
          return;
        }

        if (n->tag == "select") {
          AgentNode an;
          an.role = AgentRole::Combobox;
          an.name = compute_name(dom_id);
          an.value = dom_.get_input_value(dom_id);
          fill_common(an);
          for (uint32_t oid : dom_.get_elements_by_tag(dom_id, "option")) {
            std::string lbl = SecurityPolicy::sanitize_untrusted_text(gather_text(dom_, style_, oid), true);
            if (!lbl.empty()) an.options.push_back(lbl);
          }
          add_node(p_idx, std::move(an));
          return;
        }

        // ContentEditable & ARIA interactive widget roles (social media comment boxes, custom switches!)
        if (dom_.is_contenteditable(dom_id) || role_attr == "textbox" || role_attr == "searchbox") {
          AgentNode an;
          an.role = (role_attr == "searchbox") ? AgentRole::Searchbox : AgentRole::Textbox;
          an.input_type = "contenteditable";
          an.placeholder = n->get_attr("data-placeholder");
          if (an.placeholder.empty()) an.placeholder = n->get_attr("placeholder");
          an.name = n->get_attr("aria-label");
          if (an.name.empty()) an.name = resolve_aria_labelledby(dom_id);
          if (an.name.empty()) an.name = an.placeholder;
          an.value = SecurityPolicy::sanitize_untrusted_text(gather_text(dom_, style_, dom_id), true);
          fill_common(an);
          add_node(p_idx, std::move(an));
          return;
        }
        if (role_attr == "checkbox" || role_attr == "switch") {
          AgentNode an;
          an.role = AgentRole::Checkbox;
          an.name = compute_name(dom_id);
          an.flags.has_checked = true;
          an.flags.checked = (to_lower_copy(n->get_attr("aria-checked")) == "true");
          fill_common(an);
          add_node(p_idx, std::move(an));
          return;
        }
        if (role_attr == "combobox") {
          AgentNode an;
          an.role = AgentRole::Combobox;
          an.name = compute_name(dom_id);
          an.value = dom_.get_input_value(dom_id);
          if (an.value.empty()) {
            an.value = SecurityPolicy::sanitize_untrusted_text(gather_text(dom_, style_, dom_id), true);
          }
          fill_common(an);
          std::string ctrl_id = n->get_attr("aria-controls");
          if (ctrl_id.empty()) ctrl_id = n->get_attr("aria-owns");
          uint32_t lb = ctrl_id.empty() ? 0 : dom_.get_element_by_id_in_scope(dom_.get_root_node(dom_id), ctrl_id);
          if (lb != 0) {
            const bool closed = style_.is_hidden(dom_, lb);
            for (uint32_t oid : dom_.query_selector_all(lb, "[role=\"option\"]")) {
              if (!closed && style_.is_subtree_hidden(dom_, oid)) continue;
              std::string lbl = SecurityPolicy::sanitize_untrusted_text(dom_.text_content(oid), true);
              if (!lbl.empty()) an.options.push_back(lbl);
            }
          }
          add_node(p_idx, std::move(an));
          return;
        }
        if (role_attr == "radio") {
          AgentNode an;
          an.role = AgentRole::Radio;
          an.name = compute_name(dom_id);
          an.flags.has_checked = true;
          an.flags.checked = (to_lower_copy(n->get_attr("aria-checked")) == "true");
          fill_common(an);
          add_node(p_idx, std::move(an));
          return;
        }

        // Native nested iframe (hierarchical frame_id so depth>=2 iframes never collide!)
        if (n->tag == "iframe") {
          AgentNode an;
          an.role = AgentRole::Iframe;
          an.name = n->get_attr("title");
          an.href = n->get_attr("src");
          fill_common(an);
          uint32_t ifr_idx = add_node(p_idx, std::move(an));
          auto it = iframes_.find(dom_id);
          if (it != iframes_.end() && it->second.tab) {
            if (doc.nodes[ifr_idx].name.empty()) {
              doc.nodes[ifr_idx].name = it->second.tab->current_doc().title;
            }
            std::string child_fid = frame_id.empty() ? it->second.frame_id : (frame_id + "." + it->second.frame_id);
            it->second.tab->compile_into_doc(doc, ifr_idx, child_fid, /*is_iframe=*/true);
          }
          return;
        }

        // Landmarks
        AgentRole lm = AgentRole::Generic;
        bool is_lm = false;
        if (n->tag == "main" || role_attr == "main") { lm = AgentRole::Main; is_lm = true; }
        // Some pages give their whole content this role by mistake; menus have no main heading.
        else if (n->tag == "nav" || (role_attr == "navigation" && !dom_.query_selector(dom_id, "h1, main"))) {
          lm = AgentRole::Nav; is_lm = true;
        }
        else if (n->tag == "header" || role_attr == "banner") { lm = AgentRole::Header; is_lm = true; }
        else if (n->tag == "footer" || role_attr == "contentinfo") { lm = AgentRole::Footer; is_lm = true; }
        else if (n->tag == "aside" || role_attr == "complementary") { lm = AgentRole::Aside; is_lm = true; }
        else if (n->tag == "dialog" || role_attr == "dialog" || role_attr == "alertdialog") {
          lm = AgentRole::Dialog; is_lm = true;
        } else if (role_attr == "status" || role_attr == "alert") {
          AgentNode an;
          an.role = AgentRole::Status;
          an.name = SecurityPolicy::sanitize_untrusted_text(gather_text(dom_, style_, dom_id), true);
          fill_common(an);
          if (!an.name.empty()) add_node(p_idx, std::move(an));
          return;
        } else if (role_attr == "tab") {
          AgentNode an;
          an.role = AgentRole::Tab;
          an.name = compute_name(dom_id);
          an.flags.selected = (to_lower_copy(n->get_attr("aria-selected")) == "true");
          fill_common(an);
          add_node(p_idx, std::move(an));
          return;
        } else if (role_attr == "menuitem") {
          AgentNode an;
          an.role = AgentRole::MenuItem;
          an.name = compute_name(dom_id);
          fill_common(an);
          add_node(p_idx, std::move(an));
          return;
        }

        if (is_lm) {
          AgentNode an;
          an.role = lm;
          an.name = n->get_attr("aria-label");
          fill_common(an);
          uint32_t lm_idx = add_node(p_idx, std::move(an));
          for (uint32_t c = n->first_child; c != 0; c = dom_.node(c)->next_sibling) {
            walk(c, lm_idx, in_shadow, false);
          }
          if (n->shadow_root != 0) walk(n->shadow_root, lm_idx, true, false);
          return;
        }

        if (n->tag == "p" || n->tag == "li") {
          bool has_inter = false;
          std::vector<uint32_t> stack{dom_id};
          while (!stack.empty() && !has_inter) {
            uint32_t cur = stack.back();
            stack.pop_back();
            const DomNode* cn = dom_.node(cur);
            if (!cn) continue;
            if (cur != dom_id && cn->type == DomNodeType::Element) {
              std::string crole = to_lower_copy(cn->get_attr("role"));
              if (cn->tag == "a" || cn->tag == "button" || cn->tag == "input" ||
                  cn->tag == "select" || cn->tag == "textarea" || cn->tag == "iframe" ||
                  cn->tag == "pre" || cn->tag == "img" || cn->tag == "video" ||
                  cn->tag == "audio" || cn->shadow_root != 0 ||
                  dom_.is_contenteditable(cur) ||
                  crole == "button" || crole == "link" || crole == "checkbox" ||
                  crole == "switch" || crole == "radio" || crole == "tab" ||
                  crole == "menuitem" || crole == "textbox" || crole == "searchbox" ||
                  crole == "combobox") {
                has_inter = true;
                break;
              }
            }
            for (uint32_t ch = cn->first_child; ch != 0; ch = dom_.node(ch)->next_sibling) {
              stack.push_back(ch);
            }
          }
          if (!has_inter) {
            std::string txt = SecurityPolicy::sanitize_untrusted_text(gather_text(dom_, style_, dom_id), true);
            if (!txt.empty()) {
              AgentNode an;
              an.role = (n->tag == "li") ? AgentRole::ListItem : AgentRole::Paragraph;
              an.name = std::move(txt);
              fill_common(an);
              add_node(p_idx, std::move(an));
            }
            return;
          }
          AgentNode cont;
          cont.role = (n->tag == "li") ? AgentRole::ListItem : AgentRole::Paragraph;
          fill_common(cont);
          uint32_t cont_idx = add_node(p_idx, std::move(cont));
          for (uint32_t c = n->first_child; c != 0; c = dom_.node(c)->next_sibling) {
            walk(c, cont_idx, in_shadow, false);
          }
          return;
        }

        if (n->tag == "table") {
          if (is_layout_table(dom_, dom_id)) {
            // Layout table (e.g. Hacker News, email/wrapper grids): flatten transparently!
            for (uint32_t c = n->first_child; c != 0; c = dom_.node(c)->next_sibling) {
              walk(c, p_idx, in_shadow, false);
            }
            return;
          }
          AgentNode tbl;
          tbl.role = AgentRole::Table;
          fill_common(tbl);
          uint32_t tbl_idx = add_node(p_idx, std::move(tbl));
          for (uint32_t c = n->first_child; c != 0; c = dom_.node(c)->next_sibling) {
            walk(c, tbl_idx, in_shadow, true);
          }
          return;
        }

        if (n->tag == "tr") {
          if (!in_data_table) {
            for (uint32_t c = n->first_child; c != 0; c = dom_.node(c)->next_sibling) {
              walk(c, p_idx, in_shadow, false);
            }
            return;
          }
          AgentNode row;
          row.role = AgentRole::Row;
          fill_common(row);
          uint32_t row_idx = add_node(p_idx, std::move(row));
          for (uint32_t c = n->first_child; c != 0; c = dom_.node(c)->next_sibling) {
            const DomNode* cn = dom_.node(c);
            if (cn && cn->type == DomNodeType::Element && (cn->tag == "td" || cn->tag == "th") &&
                !style_.is_subtree_hidden(dom_, c)) {
              AgentNode cell;
              cell.role = AgentRole::Cell;
              cell.name = SecurityPolicy::sanitize_untrusted_text(gather_text(dom_, style_, c), true);
              cell.binding = {c, frame_id};
              uint32_t cell_idx = add_node(row_idx, std::move(cell));
              walk_controls(c, cell_idx, in_shadow);
            }
          }
          return;
        }

        // Pierce Shadow DOM FIRST or alongside light children!
        if (n->shadow_root != 0) {
          walk(n->shadow_root, p_idx, true, false);
        }
        // Generic container: flatten children directly into p_idx
        bool child_in_table = in_data_table &&
                              (n->tag == "tbody" || n->tag == "thead" || n->tag == "tfoot");
        for (uint32_t c = n->first_child; c != 0; c = dom_.node(c)->next_sibling) {
          walk(c, p_idx, in_shadow, child_in_table);
        }
      };

  if (root_dom_id != 0) {
    walk(root_dom_id, parent_idx, false, false);
    return;
  }

  uint32_t body = dom_.body_element();
  if (body != 0) {
    for (uint32_t c = dom_.node(body)->first_child; c != 0; c = dom_.node(c)->next_sibling) {
      walk(c, parent_idx, false, false);
    }
  } else {
    for (uint32_t c = dom_.node(0)->first_child; c != 0; c = dom_.node(c)->next_sibling) {
      walk(c, parent_idx, false, false);
    }
  }
}

void AiTab::link_footnotes(AgentDocument& doc) const {
  auto is_note_link = [&](const AgentNode& link, std::string_view target) {
    auto numbered = [&](std::string_view prefix) {
      return target.starts_with(prefix) && target.size() > prefix.size() &&
             !std::isalpha(static_cast<unsigned char>(target[prefix.size()]));
    };
    if (target.starts_with("footnote") || target.starts_with("endnote") || numbered("fn")) return true;
    uint32_t id = link.binding.dom_node_id;
    for (int depth = 0; id != 0 && depth < 3; ++depth, id = dom_.node(id)->parent) {
      const DomNode* n = dom_.node(id);
      if (n->tag == "sup" || n->get_attr_view("role") == "doc-noteref") return true;
    }
    return false;
  };

  std::unordered_map<std::string, Footnote> by_target;
  for (uint32_t i = 1; i < doc.nodes.size(); ++i) {
    const AgentNode& n = doc.nodes[i];
    if (n.role != AgentRole::Link || !n.binding.frame_id.empty() || n.binding.dom_node_id == 0) continue;
    std::string_view href = dom_.node(n.binding.dom_node_id)->get_attr_view("href");
    if (href.size() < 2 || href[0] != '#' || !is_note_link(n, href.substr(1))) continue;
    by_target.try_emplace(std::string(href.substr(1)), Footnote{.link = i});
  }
  if (by_target.empty()) return;

  std::unordered_map<uint32_t, Footnote*> by_block;
  for (uint32_t id = 1; id < dom_.node_count(); ++id) {
    const DomNode* n = dom_.node(id);
    if (!n || n->type != DomNodeType::Element) continue;
    std::string_view attr = n->get_attr_view("id");
    if (attr.empty()) continue;
    auto it = by_target.find(std::string(attr));
    if (it == by_target.end() || !dom_.is_connected(id)) continue;
    // The id is often on a marker inside the note, so take the block around it.
    uint32_t block = id;
    while (n && (n->tag == "a" || n->tag == "sup" || n->tag == "span" || n->tag == "b" ||
                 n->tag == "strong" || n->tag == "em" || n->tag == "i" || n->tag == "small")) {
      block = n->parent;
      n = dom_.node(block);
    }
    if (n && n->type == DomNodeType::Element && n->tag != "body" && n->tag != "footer" && n->tag != "main") {
      by_block.try_emplace(block, &it->second);
    }
  }

  for (uint32_t i = 1; i < doc.nodes.size() && !by_block.empty(); ++i) {
    const AgentNode& n = doc.nodes[i];
    if (!n.binding.frame_id.empty()) continue;
    for (uint32_t id = n.binding.dom_node_id; id != 0; id = dom_.node(id)->parent) {
      auto it = by_block.find(id);
      if (it == by_block.end()) continue;
      if (it->second->first == 0) it->second->first = i;
      it->second->last = i;
      break;
    }
  }
  for (const auto& [target, note] : by_target) {
    if (note.first != 0) doc.footnotes.push_back(note);
  }
  std::sort(doc.footnotes.begin(), doc.footnotes.end(),
            [](const Footnote& a, const Footnote& b) { return a.link < b.link; });
}

void AiTab::rebuild_document(double elapsed_ms) {
  AgentDocument doc;
  doc.url = url_.href;
  doc.title = dom_.title();
  if (doc.title.empty()) doc.title = structured_.meta.title;
  if (doc.title.empty() && structured_.yt_video) doc.title = structured_.yt_video->title;
  if (doc.title.empty() && structured_.is_feed_document) doc.title = structured_.feed_title;
  doc.http_status = http_status_;
  doc.access_status = structured_.access_status;
  doc.tier_used = "native";
  doc.raw_html_bytes = raw_html_bytes_;
  doc.settled = settled_;
  doc.pending_network = pending_network_;
  doc.elapsed_ms = elapsed_ms;

  AgentNode root;
  root.role = AgentRole::Page;
  root.name = doc.title;
  doc.nodes.push_back(std::move(root));

  // A DuckDuckGo result page links each result four times through a redirect. List them once instead.
  const bool web_results = structured_.social_thread && structured_.social_thread->platform == "duckduckgo" &&
                           url_.host.ends_with("duckduckgo.com");
  if (!web_results) compile_into_doc(doc, 0, "", false, 0);

  // If HTML body is sparse (e.g. YouTube SPA shell, raw JSON API, RSS/Atom feed),
  // synthesize first-class semantic AgentNodes + clickable @eN links from structured_!
  if (doc.nodes.size() <= 4) {
    auto add_syn = [&](AgentRole role, std::string name, std::string href = {}, int level = 0, std::string lang = {}) {
      if (name.empty() && href.empty()) return;
      AgentNode an;
      an.role = role;
      an.name = std::move(name);
      an.href = std::move(href);
      an.lang = std::move(lang);
      an.level = level;
      an.parent = 0;
      uint32_t idx = static_cast<uint32_t>(doc.nodes.size());
      doc.nodes[0].children.push_back(idx);
      doc.nodes.push_back(std::move(an));
    };

    if (structured_.yt_video) {
      const auto& v = *structured_.yt_video;
      add_syn(AgentRole::Heading, v.title, {}, 1);
      std::string meta_line = "Channel: " + v.channel + " | Views: " + v.views +
                              " | Duration: " + v.duration_formatted +
                              (v.publish_date.empty() ? "" : (" | Published: " + v.publish_date));
      add_syn(AgentRole::Paragraph, meta_line);
      if (!v.caption_tracks.empty()) {
        add_syn(AgentRole::Status, "Transcript available (" + std::to_string(v.caption_tracks.size()) +
                                       " track(s) — call browser_extract format='transcript')");
      }
      if (!v.chapters.empty()) {
        add_syn(AgentRole::Heading, "Chapters", {}, 2);
        for (const auto& ch : v.chapters) {
          add_syn(AgentRole::ListItem, "[" + ch.timestamp + "] " + ch.title);
        }
      }
      if (!v.description.empty()) {
        add_syn(AgentRole::Paragraph, v.description.substr(0, std::min<size_t>(v.description.size(), 500)));
      }
      if (!v.related_videos.empty()) {
        add_syn(AgentRole::Heading, "Related Videos", {}, 2);
        for (const auto& rv : v.related_videos) {
          std::string lbl = rv.title + (rv.channel.empty() ? "" : (" — " + rv.channel)) +
                            (rv.duration.empty() ? "" : (" [" + rv.duration + "]"));
          add_syn(AgentRole::Link, lbl, rv.url);
        }
      }
    } else if (!structured_.yt_items.empty()) {
      add_syn(AgentRole::Heading,
              structured_.yt_channel_name.empty() ? "YouTube Videos" : structured_.yt_channel_name,
              {}, 1);
      for (const auto& item : structured_.yt_items) {
        std::string lbl = item.title + (item.channel.empty() ? "" : (" — " + item.channel)) +
                          (item.duration.empty() ? "" : (" [" + item.duration + "]")) +
                          (item.views.empty() ? "" : (" (" + item.views + ")"));
        add_syn(AgentRole::Link, lbl, item.url);
      }
    } else if (structured_.social_thread) {
      const auto& t = *structured_.social_thread;
      if (!t.title.empty()) add_syn(AgentRole::Heading, t.title, {}, 1);
      if (!t.body.empty()) add_syn(AgentRole::Paragraph, t.body.substr(0, std::min<size_t>(t.body.size(), 800)));
      for (const auto& p : t.items) {
        std::string lbl = p.title + (p.score.empty() ? "" : (" [score=" + p.score + "]"));
        add_syn(AgentRole::Link, lbl, !p.permalink.empty() ? p.permalink : p.url);
        if (web_results || t.platform == "wikipedia_search") add_syn(AgentRole::Paragraph, p.snippet);
      }
      if (web_results) {
        for (uint32_t next : dom_.query_selector_all(0, ".nav-link")) compile_into_doc(doc, 0, "", false, next);
      }
      for (size_t i = 0; i < std::min<size_t>(t.comments.size(), 25); ++i) {
        const auto& cm = t.comments[i];
        add_syn(AgentRole::ListItem, cm.author + ": " + cm.text);
      }
    } else if (structured_.is_feed_document) {
      add_syn(AgentRole::Heading, structured_.feed_title.empty() ? "Feed" : structured_.feed_title, {}, 1);
      for (const auto& fe : structured_.feed_entries) {
        add_syn(AgentRole::Link, fe.title, fe.link);
        if (!fe.summary.empty()) add_syn(AgentRole::Paragraph, fe.summary);
      }
    } else if (structured_.is_json_document && !structured_.json_pretty_preview.empty()) {
      add_syn(AgentRole::CodeBlock, structured_.json_pretty_preview, {}, 0, "json");
    } else if (structured_.is_plain_text_document) {
      if (doc.title.empty() && !structured_.meta.title.empty()) {
        doc.title = structured_.meta.title;
        doc.nodes[0].name = doc.title;
      }
      if (!structured_.access_status.empty()) {
        std::string msg = "Access status: " + structured_.access_status +
                          " (HTTP " + std::to_string(structured_.http_status) +
                          ", platform=" + structured_.detected_platform + ")";
        add_syn(AgentRole::Status, std::move(msg));
      }
      if (!structured_.plain_text_body.empty()) {
        add_syn(AgentRole::CodeBlock, structured_.plain_text_body, {}, 0, structured_.plain_text_lang);
      }
    } else if (!structured_.access_status.empty()) {
      std::string msg = "Access status: " + structured_.access_status +
                        " (HTTP " + std::to_string(structured_.http_status) +
                        ", platform=" + structured_.detected_platform + ")";
      if (!structured_.requested_url.empty() && structured_.requested_url != url_.href) {
        msg += " | redirected from " + structured_.requested_url;
      }
      add_syn(AgentRole::Status, std::move(msg));
      if (!structured_.access_message.empty()) {
        add_syn(AgentRole::Paragraph, structured_.access_message);
      }
    }
  }

  // Attach GitHub /blob/ embedded source code as a first-class CodeBlock inside Main (if present)
  if (structured_.gh_blob && !structured_.gh_blob->code.empty()) {
    uint32_t attach_parent = 0;
    for (uint32_t i = 1; i < static_cast<uint32_t>(doc.nodes.size()); ++i) {
      if (doc.nodes[i].role == AgentRole::Main) {
        attach_parent = i;
        break;
      }
    }
    AgentNode an;
    an.role = AgentRole::CodeBlock;
    an.name = structured_.gh_blob->code;
    an.lang = structured_.gh_blob->language;
    an.parent = attach_parent;
    uint32_t idx = static_cast<uint32_t>(doc.nodes.size());
    doc.nodes[attach_parent].children.push_back(idx);
    doc.nodes.push_back(std::move(an));
  }

  link_footnotes(doc);
  AgentDomCompiler::finalize_document(doc);
  current_doc_ = std::move(doc);
  current_doc_version_ = dom_.version();
  scan_hidden_injections();
  style_.shrink_cache();
}

AgentDocument AiTab::compile_scoped_document(std::string_view selector) const {
  AgentDocument doc;
  doc.url = url_.href;
  doc.title = current_doc_.title;
  doc.http_status = http_status_;
  doc.access_status = structured_.access_status;
  doc.tier_used = "native";
  doc.raw_html_bytes = raw_html_bytes_;
  doc.settled = settled_;
  doc.pending_network = pending_network_;
  doc.elapsed_ms = current_doc_.elapsed_ms;

  AgentNode root;
  root.role = AgentRole::Page;
  root.name = doc.title;
  doc.nodes.push_back(std::move(root));

  auto matched = dom_.query_selector_all(0, selector);
  // Deduplicate nested matched subtrees so e.g. selector="div" never emits inner divs twice!
  std::unordered_set<uint32_t> matched_set(matched.begin(), matched.end());
  for (uint32_t mid : matched) {
    bool ancestor_matched = false;
    uint32_t cur = dom_.node(mid) ? dom_.node(mid)->parent : 0;
    while (cur != 0) {
      if (matched_set.count(cur)) {
        ancestor_matched = true;
        break;
      }
      cur = dom_.node(cur) ? dom_.node(cur)->parent : 0;
    }
    if (!ancestor_matched) {
      compile_into_doc(doc, 0, "", false, mid);
    }
  }
  AgentDomCompiler::finalize_document(doc);

  // Preserve original @eN ref IDs across BOTH root and iframe nodes so actions work directly on scoped snapshots!
  std::unordered_map<std::string, RefId> orig_refs;
  for (const auto& n : current_doc_.nodes) {
    if (n.ref_id > 0 && n.binding.dom_node_id != 0) {
      orig_refs[n.binding.frame_id + "#" + std::to_string(n.binding.dom_node_id)] = n.ref_id;
    }
  }
  doc.ref_to_index.clear();
  for (uint32_t i = 1; i < doc.nodes.size(); ++i) {
    auto& n = doc.nodes[i];
    if (n.ref_id > 0 && n.binding.dom_node_id != 0) {
      auto it = orig_refs.find(n.binding.frame_id + "#" + std::to_string(n.binding.dom_node_id));
      if (it != orig_refs.end()) n.ref_id = it->second;
      doc.ref_to_index[n.ref_id] = i;
    }
  }
  return doc;
}

std::vector<FormSummary> AiTab::inspect_forms() const {
  std::vector<FormSummary> out;
  collect_forms_recursive(out, current_doc_, "");
  return out;
}

PageHints AiTab::analyze_page() const {
  std::vector<NetworkEntry> net;
  {
    std::lock_guard<std::mutex> lk(net_mu_);
    net.assign(network_log_.begin(), network_log_.end());
  }
  return PageIntel::analyze_page(dom_, style_, current_doc_, structured_, net,
                                 inspect_forms().size(), last_retry_after_sec_);
}

Json AiTab::extract_schema(const Json& schema) const {
  return SchemaExtractor::extract(dom_, style_, current_doc_, structured_, url_, schema);
}

Json AiTab::discover_apis() const {
  std::vector<NetworkEntry> net;
  {
    std::lock_guard<std::mutex> lk(net_mu_);
    net.assign(network_log_.begin(), network_log_.end());
  }
  return ApiDiscovery::extract_apis(net, structured_, url_);
}

TranscriptResult AiTab::fetch_transcript(std::string_view lang, bool include_timestamps) {
  return ResearchExtractor::fetch_transcript(structured_, http_, cookies_, lang, include_timestamps,
                                             firewall_context(), url_.href);
}

bool AiTab::trigger_form_submit(uint32_t form_id,
                                uint32_t submitter_id,
                                bool skip_validation,
                                TabActionOutcome& out,
                                const ActionRequest* request) {
  const DomNode* form = dom_.node(form_id);
  if (!form || form->tag != "form") return false;

  bool form_noval = form->has_attr("novalidate");
  if (submitter_id != 0) {
    if (const DomNode* sub = dom_.node(submitter_id)) {
      if (sub->has_attr("formnovalidate")) form_noval = true;
    }
  }

  if (!skip_validation && !form_noval) {
    auto vr = FormEngine::validate_form(dom_, form_id, false);
    if (!vr.valid) {
      out.ok = false;
      out.error_code = "validation_failed";
      std::ostringstream oss;
      oss << "Form validation failed (" << vr.issues.size() << " issue(s)): ";
      for (size_t i = 0; i < vr.issues.size(); ++i) {
        if (i > 0) oss << "; ";
        oss << (vr.issues[i].label.empty() ? vr.issues[i].name : vr.issues[i].label)
            << ": " << vr.issues[i].message;
      }
      out.error = oss.str();
      return false;
    }
  }

  // Dispatch trusted JS "submit" event BEFORE native HTTP submission!
  bool prevented = false;
  if (js_) {
    auto er = js_->dispatch_trusted_event(form_id, "submit", "", submitter_id);
    prevented = er.default_prevented;
    std::string nav_url;
    if (js_->consume_url_changed(&nav_url)) {
      std::string err;
      if (navigate_from_page(nav_url, &err)) {
        out.navigated = true;
      }
      return true;
    }
  }

  if (!prevented) {
    auto form_req = FormEngine::build_submission(dom_, form_id, submitter_id, url_);
    if (form_req) {
      std::string m_lc = to_lower_copy(form_req->method);
      if (request && !request->expected_form_method.empty()) {
        auto expected = parse_url(request->expected_form_url);
        auto actual = parse_url(form_req->url);
        // GET builds a fresh query string from the fields. POST keeps the action URL.
        if (!actual || !expected || m_lc != request->expected_form_method ||
            actual->origin != expected->origin || actual->path != expected->path ||
            (m_lc == "post" && actual->href != expected->href)) {
          out.ok = false;
          out.error_code = "form_changed";
          out.error = "Form method or destination changed during dispatch";
          return false;
        }
      }
      if ((read_only_ || tainted_read_only_) && m_lc != "get" && m_lc != "head") {
        out.ok = false;
        out.error_code = "read_only_blocked";
        out.error = tainted_read_only_
                        ? ("tainted_read_only mode blocks " + form_req->method +
                           " form submission after prompt-injection detection")
                        : ("read_only mode blocks " + form_req->method + " form submission");
        return false;
      }
      if (!allowed_domains_.empty()) {
        auto pu = parse_url(form_req->url);
        if (!pu || !is_domain_allowed(*pu)) {
          out.ok = false;
          out.error_code = "domain_blocked";
          out.error = "domain blocked by session allowed_domains policy: " + form_req->url;
          return false;
        }
      }
      std::string err;
      if (!submit_request(*form_req, &err)) {
        out.ok = false;
        out.error = err;
        return false;
      }
      out.navigated = true;
    }
  }
  return true;
}

uint32_t AiTab::resolve_action_target(const ActionRequest& req,
                                      std::string* out_frame_id,
                                      std::string* err_code,
                                      std::string* err_msg) const {
  if (!req.ref.empty()) {
    auto ro = parse_ref(req.ref);
    if (!ro) {
      if (err_code) *err_code = "invalid_ref";
      if (err_msg) *err_msg = "invalid element ref: " + req.ref;
      return 0;
    }
    const AgentNode* anode = current_doc_.find_ref(*ro);
    if (!anode) {
      if (err_code) *err_code = "not_found";
      if (err_msg) *err_msg = "ref not found in current snapshot: " + req.ref;
      return 0;
    }
    if (out_frame_id) *out_frame_id = anode->binding.frame_id;
    return anode->binding.dom_node_id;
  }

  if (!req.selector.empty()) {
    uint32_t id = dom_.query_selector(0, req.selector);
    if (id == 0) {
      if (err_code) *err_code = "not_found";
      if (err_msg) *err_msg = "selector matched no element: " + req.selector;
      return 0;
    }
    return id;
  }

  if (!req.label.empty()) {
    std::string needle = to_lower_copy(req.label);
    for (const auto& n : current_doc_.nodes) {
      if (n.ref_id == 0) continue;
      if (to_lower_copy(n.name) == needle || to_lower_copy(n.placeholder) == needle ||
          to_lower_copy(n.field_name) == needle) {
        if (out_frame_id) *out_frame_id = n.binding.frame_id;
        return n.binding.dom_node_id;
      }
    }
    for (const auto& n : current_doc_.nodes) {
      if (n.ref_id == 0) continue;
      if (to_lower_copy(n.name).find(needle) != std::string::npos ||
          to_lower_copy(n.placeholder).find(needle) != std::string::npos) {
        if (out_frame_id) *out_frame_id = n.binding.frame_id;
        return n.binding.dom_node_id;
      }
    }
    if (err_code) *err_code = "not_found";
    if (err_msg) *err_msg = "no interactive element matched label: " + req.label;
    return 0;
  }

  if (err_code) *err_code = "invalid_ref";
  if (err_msg) *err_msg = "missing target (provide ref, selector, or label)";
  return 0;
}

TabActionOutcome AiTab::act_on_dom_node(uint32_t dom_id, const ActionRequest& req) {
  TabActionOutcome out;
  DomNode* dn = dom_.node(dom_id);
  if (!dn) {
    out.ok = false;
    out.error_code = "not_found";
    out.error = "DOM node no longer exists";
    return out;
  }

  if (dom_.is_control_disabled(dom_id)) {
    out.ok = false;
    out.error_code = "disabled";
    out.error = "element is disabled: " + (req.ref.empty() ? req.selector : req.ref);
    return out;
  }

  // Zero-pixel modal / overlay occlusion check!
  if (req.action == "click" || req.action == "type" ||
      req.action == "select" || req.action == "check") {
    auto occ = style_.check_occlusion(dom_, dom_id);
    if (occ.occluded) {
      out.ok = false;
      out.error_code = "occluded";
      out.error = "element " + (req.ref.empty() ? req.selector : req.ref) +
                  " is occluded by " + occ.blocker_desc;
      return out;
    }
  }

  if (req.action == "click") {
    if (dn->tag == "a" && dn->has_attr("href")) {
      std::string href = dn->get_attr("href");
      if (!href.empty() && href[0] != '#' && !href.starts_with("javascript:")) {
        auto abs = resolve_url(base_url(), href);
        if (abs) {
          std::string target = to_lower_copy(dn->get_attr("target"));
          if (target == "_blank") {
            out.popup_urls.push_back(abs->href);
            return out;
          }
          bool prevented = false;
          if (js_) {
            auto er = js_->dispatch_trusted_event(dom_id, "click");
            prevented = er.default_prevented;
          }
          if (!prevented) {
            std::string err;
            if (!navigate_from_page(abs->href, &err)) {
              out.ok = false;
              out.error = err;
              return out;
            }
            out.navigated = true;
          }
          return out;
        }
      }
    }

    std::string input_type = to_lower_copy(dn->get_attr("type"));
    if (dn->tag == "input" && (input_type == "checkbox" || input_type == "radio")) {
      bool next = (input_type == "radio") ? true : !dom_.get_input_checked(dom_id);
      dom_.set_input_checked(dom_id, next);
      if (js_) {
        js_->dispatch_trusted_event(dom_id, "click");
        js_->dispatch_trusted_event(dom_id, "input");
        js_->dispatch_trusted_event(dom_id, "change");
      }
      return out;
    }

    // ARIA checkbox / switch click toggle
    std::string role_attr = to_lower_copy(dn->get_attr("role"));
    if (role_attr == "checkbox" || role_attr == "switch") {
      bool cur = (to_lower_copy(dn->get_attr("aria-checked")) == "true");
      dom_.set_attr(dom_id, "aria-checked", cur ? "false" : "true");
    }

    bool prevented = false;
    bool js_navigated = false;
    if (js_) {
      auto er = js_->dispatch_trusted_event(dom_id, "click");
      prevented = er.default_prevented;
      std::string nav_url;
      if (js_->consume_url_changed(&nav_url)) {
        std::string err;
        if (navigate_from_page(nav_url, &err)) {
          js_navigated = true;
          out.navigated = true;
        }
      }
    }

    // Script handlers can grow the node vector or replace the document.
    if (prevented || js_navigated) return out;
    dn = dom_.node(dom_id);
    if (!dn) return out;
    input_type = to_lower_copy(dn->get_attr("type"));

    // Form reset button
    bool is_reset = (dn->tag == "button" && to_lower_copy(dn->get_attr("type")) == "reset") ||
                    (dn->tag == "input" && input_type == "reset");
    if (is_reset) {
      uint32_t form_id = dom_.find_ancestor_form(dom_id);
      if (form_id != 0) {
        dom_.reset_form_controls(form_id);
        if (js_) js_->dispatch_trusted_event(form_id, "reset");
      }
      return out;
    }

    // Form submit button (now dispatches JS "submit" event & runs HTML5 validation!)
    bool is_submit = (dn->tag == "button" &&
                      (to_lower_copy(dn->get_attr("type")) != "button" &&
                       to_lower_copy(dn->get_attr("type")) != "reset")) ||
                     (dn->tag == "input" && (input_type == "submit" || input_type == "image"));
    if (is_submit) {
      uint32_t form_id = dom_.find_ancestor_form(dom_id);
      if (form_id != 0) {
        trigger_form_submit(form_id, dom_id, req.skip_validation, out, &req);
      }
    }
    return out;
  }

  if (req.action == "type") {
    if (dn->tag == "input" && to_lower_copy(dn->get_attr("type")) == "file" && req.file) {
      dom_.set_input_file(dom_id, *req.file);
      if (js_) {
        js_->dispatch_trusted_event(dom_id, "input");
        js_->dispatch_trusted_event(dom_id, "change");
      }
      return out;
    }
    if (js_) js_->dispatch_trusted_event(dom_id, "focus");
    std::string next_val = req.clear_first ? req.value : (dom_.get_input_value(dom_id) + req.value);
    dom_.set_input_value(dom_id, next_val);
    if (js_) {
      js_->dispatch_trusted_event(dom_id, "beforeinput");
      js_->dispatch_trusted_event(dom_id, "input");
      js_->dispatch_trusted_event(dom_id, "change");
      js_->dispatch_trusted_event(dom_id, "blur");
    }
    if (req.submit) {
      uint32_t form_id = dom_.find_ancestor_form(dom_id);
      if (form_id != 0) {
        trigger_form_submit(form_id, 0, req.skip_validation, out, &req);
      }
    }
    return out;
  }

  if (req.action == "select") {
    bool ok = false;
    std::string role_attr = to_lower_copy(dn->get_attr("role"));
    if (dn->tag == "select" && dn->has_attr("multiple")) {
      auto vals = split_multi_values(req.value);
      ok = dom_.select_options(dom_id, vals);
    } else if (dn->tag == "select") {
      ok = dom_.select_option(dom_id, req.value);
    } else if (role_attr == "combobox") {
      std::string ctrl_id = dn->get_attr("aria-controls");
      if (ctrl_id.empty()) ctrl_id = dn->get_attr("aria-owns");
      uint32_t lb = ctrl_id.empty() ? 0 : dom_.get_element_by_id_in_scope(dom_.get_root_node(dom_id), ctrl_id);
      if (lb != 0) {
        std::string want_lc = to_lower_copy(trim_sv(req.value));
        auto opts = dom_.query_selector_all(lb, "[role=\"option\"]");
        uint32_t best_opt = 0;
        for (uint32_t oid : opts) {
          const DomNode* on = dom_.node(oid);
          if (!on || dom_.is_control_disabled(oid)) continue;
          std::string dv = to_lower_copy(trim_sv(on->get_attr("data-value")));
          std::string lbl = to_lower_copy(trim_sv(dom_.text_content(oid)));
          if (dv == want_lc || lbl == want_lc) { best_opt = oid; break; }
        }
        if (best_opt == 0 && !want_lc.empty()) {
          for (uint32_t oid : opts) {
            const DomNode* on = dom_.node(oid);
            if (!on || dom_.is_control_disabled(oid)) continue;
            if (to_lower_copy(dom_.text_content(oid)).find(want_lc) != std::string::npos) {
              best_opt = oid; break;
            }
          }
        }
        if (best_opt != 0) {
          for (uint32_t oid : opts) dom_.set_attr(oid, "aria-selected", oid == best_opt ? "true" : "false");
          std::string chosen_lbl = SecurityPolicy::sanitize_untrusted_text(dom_.text_content(best_opt), true);
          if (dn->tag == "input") dom_.set_input_value(dom_id, chosen_lbl);
          if (js_) js_->dispatch_trusted_event(best_opt, "click");
          ok = true;
        }
      } else {
        dom_.set_input_value(dom_id, req.value);
        ok = true;
      }
    } else {
      dom_.set_input_value(dom_id, req.value);
      ok = true;
    }
    if (!ok) {
      out.ok = false;
      out.error_code = "invalid_option";
      out.error = "no matching option for value/label: " + req.value;
      return out;
    }
    if (js_) {
      js_->dispatch_trusted_event(dom_id, "input");
      js_->dispatch_trusted_event(dom_id, "change");
    }
    return out;
  }

  if (req.action == "check") {
    std::string lv = to_lower_copy(req.value);
    bool want = (lv.empty() || lv == "true" || lv == "1" || lv == "yes" || lv == "on");
    if (lv == "toggle") want = !dom_.get_input_checked(dom_id);
    std::string role_attr = to_lower_copy(dn->get_attr("role"));
    if (role_attr == "checkbox" || role_attr == "switch" || role_attr == "radio") {
      if (lv == "toggle") want = (to_lower_copy(dn->get_attr("aria-checked")) != "true");
      dom_.set_attr(dom_id, "aria-checked", want ? "true" : "false");
    } else {
      dom_.set_input_checked(dom_id, want);
    }
    if (js_) {
      js_->dispatch_trusted_event(dom_id, "input");
      js_->dispatch_trusted_event(dom_id, "change");
    }
    return out;
  }

  if (req.action == "press_key") {
    if (js_) {
      js_->dispatch_trusted_event(dom_id, "keydown", req.value);
      js_->dispatch_trusted_event(dom_id, "keyup", req.value);
    }
    if (req.value == "Enter") {
      uint32_t form_id = dom_.find_ancestor_form(dom_id);
      if (form_id != 0) {
        trigger_form_submit(form_id, 0, req.skip_validation, out, &req);
      }
    }
    return out;
  }

  out.ok = false;
  out.error = "unsupported action: " + req.action;
  return out;
}

TabActionOutcome AiTab::handle_check_form(const ActionRequest& req) {
  TabActionOutcome out;
  auto forms = inspect_forms();
  std::vector<FormSummary> selected;
  if (!req.form_target.empty()) {
    for (const auto& f : forms) {
      if (std::to_string(f.form_index) == req.form_target ||
          f.id == req.form_target || ("#" + f.id) == req.form_target ||
          f.name == req.form_target) {
        selected.push_back(f);
        break;
      }
    }
    if (selected.empty()) {
      uint32_t fid = dom_.query_selector(0, req.form_target);
      for (const auto& f : forms) {
        if (fid != 0 && f.dom_node_id == fid) { selected.push_back(f); break; }
      }
    }
  } else {
    selected = std::move(forms);
  }
  out.extra_json = FormEngine::forms_to_json(selected).dump();
  out.diff = "[check_form count=" + std::to_string(selected.size()) + "]\n[untrusted_web_content]\n" +
             FormEngine::render_forms_text(selected) + "[/untrusted_web_content]";
  out.est_tokens = AgentDomCompiler::estimate_tokens(out.diff);
  return out;
}

TabActionOutcome AiTab::handle_reset_form(const ActionRequest& req) {
  TabActionOutcome out;
  auto forms = inspect_forms();
  uint32_t target_form = 0;
  std::string target_frame;
  for (const auto& f : forms) {
    if (f.is_virtual) continue;
    if (req.form_target.empty() || std::to_string(f.form_index) == req.form_target ||
        f.id == req.form_target || ("#" + f.id) == req.form_target || f.name == req.form_target) {
      target_form = f.dom_node_id;
      target_frame = f.frame_id;
      break;
    }
  }
  if (target_form == 0 && !req.form_target.empty()) {
    uint32_t q = dom_.query_selector(0, req.form_target);
    if (q != 0 && dom_.node(q)->tag == "form") target_form = q;
  }
  if (target_form == 0) {
    out.ok = false;
    out.error_code = "not_found";
    out.error = "no matching <form> to reset";
    return out;
  }
  AiTab* owner = this;
  std::shared_ptr<AiTab> child_hold;
  if (!target_frame.empty()) {
    child_hold = find_frame_tab(target_frame);
    if (!child_hold) {
      out.ok = false;
      out.error_code = "not_found";
      out.error = "iframe owning form no longer attached: " + target_frame;
      return out;
    }
    owner = child_hold.get();
  }
  owner->dom_.reset_form_controls(target_form);
  if (owner->js_) owner->js_->dispatch_trusted_event(target_form, "reset");
  if (child_hold) child_hold->settle_after_child_action(out);
  return out;
}

TabActionOutcome AiTab::handle_fill_form(const ActionRequest& req) {
  TabActionOutcome out;
  auto forms = inspect_forms();
  if (forms.empty()) {
    out.ok = false;
    out.error_code = "not_found";
    out.error = "no forms or interactive inputs found on page";
    return out;
  }

  // Pick target form if specified, else search matching form (or all forms including iframes!)
  const FormSummary* target_form = nullptr;
  if (!req.form_target.empty()) {
    for (const auto& f : forms) {
      if (std::to_string(f.form_index) == req.form_target ||
          f.id == req.form_target || ("#" + f.id) == req.form_target ||
          f.name == req.form_target) {
        target_form = &f;
        break;
      }
    }
    if (!target_form) {
      uint32_t fid = dom_.query_selector(0, req.form_target);
      for (const auto& f : forms) {
        if (fid != 0 && f.frame_id.empty() && f.dom_node_id == fid) { target_form = &f; break; }
      }
    }
    if (!target_form) {
      out.ok = false;
      out.error_code = "not_found";
      out.error = "form not found: " + req.form_target;
      return out;
    }
  }

  // Collect candidate fields (either within target_form or across all forms)
  std::vector<const FormFieldInfo*> candidates;
  if (target_form) {
    for (const auto& f : target_form->fields) candidates.push_back(&f);
  } else {
    for (const auto& fm : forms) {
      for (const auto& f : fm.fields) candidates.push_back(&f);
    }
  }

  auto resolve_owner = [&](const std::string& fid, std::shared_ptr<AiTab>& hold) -> AiTab* {
    if (fid.empty()) return this;
    hold = find_frame_tab(fid);
    return hold.get();
  };

  Json filled_j = Json::array();
  Json unmatched_j = Json::array();
  uint32_t inferred_form_id = target_form ? target_form->dom_node_id : 0;
  std::string inferred_frame_id = target_form ? target_form->frame_id : "";
  std::unordered_set<std::string> touched_frames;

  auto radio_val_matches = [](const FormFieldInfo* c, const std::string& val) {
    std::string vl = to_lower_copy(trim_sv(val));
    return c->value == val || to_lower_copy(c->value) == vl ||
           to_lower_copy(c->label) == vl || vl == "true";
  };

  for (const auto& entry : req.fields) {
    uint32_t matched_dom = 0;
    std::string matched_frame;
    const FormFieldInfo* matched_info = nullptr;
    std::string tgt = entry.target;
    std::string tgt_lc = to_lower_copy(tgt);

    // 1. @eN ref (works across root AND nested iframes!)
    if (auto ro = parse_ref(tgt)) {
      if (const AgentNode* an = current_doc_.find_ref(*ro)) {
        matched_dom = an->binding.dom_node_id;
        matched_frame = an->binding.frame_id;
        for (const auto* c : candidates) {
          if (c->dom_node_id == matched_dom && c->frame_id == matched_frame) {
            matched_info = c;
            break;
          }
        }
      }
    }
    // 2. CSS selector if starts with #, ., or [
    if (matched_dom == 0 && !tgt.empty() && (tgt[0] == '#' || tgt[0] == '.' || tgt[0] == '[')) {
      std::shared_ptr<AiTab> hold;
      AiTab* qtab = resolve_owner(inferred_frame_id, hold);
      if (qtab) {
        uint32_t q = qtab->dom_.query_selector(inferred_form_id, tgt);
        if (q == 0 && inferred_form_id != 0) q = qtab->dom_.query_selector(0, tgt);
        if (q != 0) {
          matched_dom = q;
          matched_frame = inferred_frame_id;
          for (const auto* c : candidates) {
            if (c->dom_node_id == matched_dom && c->frame_id == matched_frame) {
              matched_info = c;
              break;
            }
          }
        }
      }
    }
    // 3. Exact name (for radio groups, MUST match value — never silently select radio #0 on bad value!)
    bool radio_group_matched_by_name = false;
    if (matched_dom == 0) {
      for (const auto* c : candidates) {
        if (!c->name.empty() && c->name == tgt) {
          if (c->type == "radio") {
            radio_group_matched_by_name = true;
            if (radio_val_matches(c, entry.value)) {
              matched_dom = c->dom_node_id;
              matched_frame = c->frame_id;
              matched_info = c;
              break;
            }
          } else {
            matched_dom = c->dom_node_id;
            matched_frame = c->frame_id;
            matched_info = c;
            break;
          }
        }
      }
    }
    // 4. Exact id
    if (matched_dom == 0 && !radio_group_matched_by_name) {
      for (const auto* c : candidates) {
        if (!c->id.empty() && c->id == tgt) {
          matched_dom = c->dom_node_id;
          matched_frame = c->frame_id;
          matched_info = c;
          break;
        }
      }
    }
    // 5. Case-insensitive exact label / placeholder / name
    if (matched_dom == 0 && !radio_group_matched_by_name) {
      for (const auto* c : candidates) {
        if (to_lower_copy(c->label) == tgt_lc || to_lower_copy(c->placeholder) == tgt_lc ||
            to_lower_copy(c->name) == tgt_lc) {
          if (c->type == "radio") {
            radio_group_matched_by_name = true;
            if (!radio_val_matches(c, entry.value)) continue;
          }
          matched_dom = c->dom_node_id;
          matched_frame = c->frame_id;
          matched_info = c;
          break;
        }
      }
    }
    // 6. Case-insensitive substring label / placeholder / name (respects radio value matching!)
    if (matched_dom == 0 && !radio_group_matched_by_name) {
      for (const auto* c : candidates) {
        if (to_lower_copy(c->label).find(tgt_lc) != std::string::npos ||
            to_lower_copy(c->placeholder).find(tgt_lc) != std::string::npos ||
            to_lower_copy(c->name).find(tgt_lc) != std::string::npos) {
          if (c->type == "radio" && !radio_val_matches(c, entry.value)) continue;
          matched_dom = c->dom_node_id;
          matched_frame = c->frame_id;
          matched_info = c;
          break;
        }
      }
    }

    if (matched_dom == 0) {
      unmatched_j.push_back(tgt);
      continue;
    }

    std::shared_ptr<AiTab> field_tab_hold;
    AiTab* field_tab = resolve_owner(matched_frame, field_tab_hold);
    if (!field_tab) {
      unmatched_j.push_back(tgt);
      continue;
    }

    if (inferred_form_id == 0) {
      inferred_form_id = field_tab->dom_.find_ancestor_form(matched_dom);
      inferred_frame_id = matched_frame;
    }

    const DomNode* dn = field_tab->dom_.node(matched_dom);
    if (!dn) {
      unmatched_j.push_back(tgt);
      continue;
    }

    ActionRequest sub_req;
    sub_req.ref = (matched_info && matched_info->ref_id > 0) ? format_ref(matched_info->ref_id) : tgt;
    sub_req.clear_first = entry.clear_first;
    sub_req.value = entry.value;
    sub_req.file = entry.file;

    std::string ftype = (dn->tag == "input") ? to_lower_copy(dn->get_attr("type")) : dn->tag;
    std::string role = to_lower_copy(dn->get_attr("role"));
    if (!entry.action.empty()) {
      sub_req.action = entry.action;
    } else if (dn->tag == "select" || role == "combobox") {
      sub_req.action = "select";
    } else if (dn->tag == "input" && (ftype == "checkbox" || ftype == "radio")) {
      sub_req.action = "check";
      if (ftype == "radio") sub_req.value = "true";
    } else if (role == "checkbox" || role == "switch" || role == "radio") {
      sub_req.action = "check";
    } else {
      sub_req.action = "type";
    }

    auto r = field_tab->act_on_dom_node(matched_dom, sub_req);
    if (!r.ok) {
      out.ok = false;
      out.error_code = r.error_code;
      out.error = "fill_form failed on '" + tgt + "': " + r.error;
      out.extra_json = Json::object({
          {"filled", filled_j}, {"unmatched", unmatched_j}, {"valid", false}, {"submitted", false}
      }).dump();
      return out;
    }
    if (!matched_frame.empty()) touched_frames.insert(matched_frame);

    auto fv = FormEngine::validate_field(field_tab->dom_, matched_dom);
    filled_j.push_back(Json::object({
        {"target", tgt},
        {"frame_id", matched_frame},
        {"ref", matched_info && matched_info->ref_id > 0 ? format_ref(matched_info->ref_id) : ""},
        {"name", dn->get_attr("name")},
        {"action", sub_req.action},
        {"valid", fv.valid},
        {"validation_message", fv.message},
    }));
  }

  for (const auto& tf : touched_frames) {
    if (auto ctab = find_frame_tab(tf)) {
      ctab->settle_after_child_action(out);
    }
  }

  if (!req.fields.empty() && filled_j.empty()) {
    out.ok = false;
    out.error_code = "not_found";
    out.error = "fill_form matched 0 of " + std::to_string(req.fields.size()) +
                " requested field(s); unmatched: " + unmatched_j.dump();
    out.extra_json = Json::object({
        {"filled", filled_j}, {"unmatched", unmatched_j}, {"valid", false}, {"submitted", false}
    }).dump();
    return out;
  }

  // Re-evaluate validation on target form (root or iframe) before optional submit
  std::shared_ptr<AiTab> form_tab_hold;
  AiTab* form_tab = resolve_owner(inferred_frame_id, form_tab_hold);
  if (!form_tab) form_tab = this;

  bool form_valid = true;
  Json val_errs = Json::array();
  if (inferred_form_id != 0) {
    auto vr = FormEngine::validate_form(form_tab->dom_, inferred_form_id, true);
    form_valid = vr.valid;
    for (const auto& iss : vr.issues) {
      val_errs.push_back(Json::object({{"name", iss.name}, {"label", iss.label}, {"message", iss.message}}));
    }
  }

  bool submitted = false;
  if (req.submit && req.dry_run) {
    std::string preview_method = "GET";
    std::string preview_url = url_.href;
    std::string preview_ct;
    size_t preview_bytes = 0;
    if (inferred_form_id != 0) {
      if (auto form_req = FormEngine::build_submission(form_tab->dom_, inferred_form_id, 0, form_tab->url_)) {
        preview_method = form_req->method;
        preview_url = form_req->url;
        preview_ct = form_req->content_type;
        preview_bytes = form_req->body.size();
      }
    }
    Json pj = Json::object({
        {"dry_run", true},
        {"action", "fill_form"},
        {"method", preview_method},
        {"url", preview_url},
        {"content_type", preview_ct},
        {"body_bytes", preview_bytes},
        {"valid", form_valid},
        {"validation_errors", std::move(val_errs)},
        {"filled", std::move(filled_j)},
        {"unmatched", std::move(unmatched_j)},
        {"submitted", false},
    });
    out.extra_json = pj.dump();
    out.diff = "[dry_run fill_form " + preview_method + " " + preview_url +
               " valid=" + (form_valid ? "true" : "false") +
               " body_bytes=" + std::to_string(preview_bytes) + "]";
    out.est_tokens = AgentDomCompiler::estimate_tokens(out.diff);
    return out;
  }
  if (req.submit) {
    uint32_t submitter_dom = 0;
    std::string submitter_frame = inferred_frame_id;
    if (!req.submit_ref.empty()) {
      if (auto ro = parse_ref(req.submit_ref)) {
        if (const AgentNode* an = current_doc_.find_ref(*ro)) {
          submitter_dom = an->binding.dom_node_id;
          submitter_frame = an->binding.frame_id;
        }
      }
    }
    std::shared_ptr<AiTab> sub_hold;
    AiTab* sub_tab = resolve_owner(submitter_frame, sub_hold);
    if (!sub_tab) sub_tab = form_tab;

    if (inferred_form_id != 0) {
      if (submitter_dom != 0) {
        ActionRequest click_req;
        click_req.action = "click";
        click_req.ref = req.submit_ref;
        click_req.skip_validation = req.skip_validation;
        auto cr = sub_tab->act_on_dom_node(submitter_dom, click_req);
        if (!cr.ok) {
          out.ok = false;
          out.error_code = cr.error_code;
          out.error = cr.error;
          out.extra_json = Json::object({
              {"filled", filled_j}, {"unmatched", unmatched_j},
              {"valid", form_valid}, {"validation_errors", val_errs}, {"submitted", false}
          }).dump();
          return out;
        }
        if (sub_tab == this) out.navigated = cr.navigated;
        else sub_tab->settle_after_child_action(out);
        submitted = true;
      } else {
        TabActionOutcome sub_out;
        if (!form_tab->trigger_form_submit(inferred_form_id, 0, req.skip_validation, sub_out)) {
          out.ok = false;
          out.error_code = sub_out.error_code;
          out.error = sub_out.error;
          out.extra_json = Json::object({
              {"filled", filled_j}, {"unmatched", unmatched_j},
              {"valid", form_valid}, {"validation_errors", val_errs}, {"submitted", false}
          }).dump();
          return out;
        }
        if (form_tab == this) out.navigated = sub_out.navigated;
        else form_tab->settle_after_child_action(out);
        submitted = true;
      }
    } else if (submitter_dom != 0) {
      // Virtual SPA form with explicit submit button!
      ActionRequest click_req;
      click_req.action = "click";
      click_req.ref = req.submit_ref;
      auto cr = sub_tab->act_on_dom_node(submitter_dom, click_req);
      if (!cr.ok) {
        out.ok = false;
        out.error_code = cr.error_code;
        out.error = cr.error;
        return out;
      }
      if (sub_tab == this) out.navigated = cr.navigated;
      else sub_tab->settle_after_child_action(out);
      submitted = true;
    }
  }

  out.extra_json = Json::object({
      {"filled", std::move(filled_j)},
      {"unmatched", std::move(unmatched_j)},
      {"valid", form_valid},
      {"validation_errors", std::move(val_errs)},
      {"submitted", submitted},
  }).dump();
  return out;
}

TabActionOutcome AiTab::handle_dismiss_overlays() {
  TabActionOutcome out;
  auto overlays = style_.find_active_overlays(dom_);
  int dismissed = 0;
  Json details = Json::array();

  static constexpr std::string_view kPhraseWords[] = {
      "accept all", "accept cookies", "accept", "agree", "close", "dismiss",
      "got it", "okay", "allow all", "allow", "continue", "reject all",
      "reject", "decline", "no thanks", "skip"
  };
  static constexpr std::string_view kExactOrTokenWords[] = {
      "ok", "×", "✕", "x"
  };

  auto has_whole_word = [](std::string_view hay, std::string_view w) -> bool {
    size_t pos = 0;
    while ((pos = hay.find(w, pos)) != std::string_view::npos) {
      bool left_ok = (pos == 0) || !std::isalnum(static_cast<unsigned char>(hay[pos - 1]));
      bool right_ok = (pos + w.size() == hay.size()) ||
                      !std::isalnum(static_cast<unsigned char>(hay[pos + w.size()]));
      if (left_ok && right_ok) return true;
      pos += w.size();
    }
    return false;
  };

  for (uint32_t ov_id : overlays) {
    if (!dom_.is_connected(ov_id) || style_.is_hidden(dom_, ov_id)) continue;

    // Look for a dismiss button inside the overlay
    uint32_t best_btn = 0;
    int best_score = -1;
    std::vector<uint32_t> stack{ov_id};
    while (!stack.empty()) {
      uint32_t cur = stack.back();
      stack.pop_back();
      const DomNode* cn = dom_.node(cur);
      if (!cn) continue;
      if (cn->type == DomNodeType::Element && !style_.is_hidden(dom_, cur) &&
          !dom_.is_control_disabled(cur)) {
        std::string role = to_lower_copy(cn->get_attr("role"));
        bool is_btn = (cn->tag == "button" || role == "button" ||
                       (cn->tag == "input" &&
                        (to_lower_copy(cn->get_attr("type")) == "button" ||
                         to_lower_copy(cn->get_attr("type")) == "submit")) ||
                       (cn->tag == "a" && cn->has_attr("href")));
        if (is_btn) {
          std::string lbl = to_lower_copy(SecurityPolicy::sanitize_untrusted_text(
              cn->get_attr("aria-label") + " " + dom_.text_content(cur) + " " + cn->get_attr("value"), true));
          int score = (cn->tag == "a" && role != "button") ? 0 : 1;
          for (std::string_view w : kPhraseWords) {
            if (lbl == w) score = std::max(score, 100);
            else if (has_whole_word(lbl, w)) score = std::max(score, 60);
          }
          for (std::string_view w : kExactOrTokenWords) {
            if (lbl == w) score = std::max(score, 95);
            else if (has_whole_word(lbl, w)) score = std::max(score, 50);
          }
          if (score > best_score) {
            best_score = score;
            best_btn = cur;
          }
        }
      }
      for (uint32_t ch = cn->first_child; ch != 0; ch = dom_.node(ch)->next_sibling) {
        stack.push_back(ch);
      }
      if (cn->shadow_root != 0) stack.push_back(cn->shadow_root);
    }

    // 50+ means a dismiss word matched; never click an unrecognised button.
    if (best_btn != 0 && best_score >= 50) {
      ActionRequest cr;
      cr.action = "click";
      auto cr_out = act_on_dom_node(best_btn, cr);
      if (cr_out.navigated) {
        out.navigated = true;
        ++dismissed;
        details.push_back(Json::object({{"overlay_node", ov_id}, {"method", "clicked_button_navigated"}, {"button_node", best_btn}}));
        break;  // DOM replaced by navigation — stop iterating stale ov_ids!
      }
      if (js_) js_->drain_until_settled(800, 40);
      ++dismissed;
      details.push_back(Json::object({{"overlay_node", ov_id}, {"method", "clicked_button"}, {"button_node", best_btn}}));
    } else if (dom_.node(ov_id)->tag == "dialog" && dom_.node(ov_id)->has_attr("open")) {
      dom_.remove_attr(ov_id, "open");
      ++dismissed;
      details.push_back(Json::object({{"overlay_node", ov_id}, {"method", "closed_dialog"}}));
    }
  }

  out.extra_json = Json::object({{"dismissed_count", dismissed}, {"details", std::move(details)}}).dump();
  return out;
}

TabActionOutcome AiTab::handle_wait_for(const ActionRequest& req) {
  TabActionOutcome out;
  int timeout = std::clamp(req.wait_ms > 0 ? req.wait_ms : cfg_.settle_timeout_ms, 50, 15000);
  auto t0 = std::chrono::steady_clock::now();
  auto deadline = t0 + std::chrono::milliseconds(timeout);
  std::string text_needle = to_lower_copy(req.wait_for_text);

  auto satisfied = [&]() -> bool {
    if (!req.wait_for_selector.empty()) {
      uint32_t id = dom_.query_selector(0, req.wait_for_selector);
      if (id == 0 || !dom_.is_connected(id) || style_.is_hidden(dom_, id)) return false;
    }
    if (!text_needle.empty()) {
      std::string body_txt = to_lower_copy(gather_text(dom_, style_, dom_.body_element() ? dom_.body_element() : 0));
      if (body_txt.find(text_needle) == std::string::npos) return false;
    }
    if (!req.wait_for_url.empty()) {
      if (url_.href.find(req.wait_for_url) == std::string::npos) return false;
    }
    return true;
  };

  while (!cancelled()) {
    if (satisfied()) return out;
    auto now = std::chrono::steady_clock::now();
    if (now >= deadline) break;
    int rem = static_cast<int>(std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now).count());
    if (js_) {
      js_->drain_until_settled(std::min(rem, 150), 20);
    } else {
      std::this_thread::sleep_for(std::chrono::milliseconds(std::min(rem, 30)));
    }
  }

  out.ok = false;
  out.error_code = "timeout";
  out.error = "wait_for condition not met within " + std::to_string(timeout) + "ms";
  return out;
}

TabActionOutcome AiTab::handle_direct_fetch(const ActionRequest& req) {
  TabActionOutcome out;
  std::string target = req.fetch_url.empty() ? req.value : req.fetch_url;
  auto resolved = resolve_url(url_.href.empty() ? target : url_.href, target);
  if (!resolved) {
    out.ok = false;
    out.error_code = "invalid_url";
    out.error = "invalid fetch URL: " + target;
    return out;
  }
  auto pol = policy_.check_url(*resolved, true);
  if (!pol.allowed) {
    out.ok = false;
    out.error_code = "blocked";
    out.error = pol.reason;
    return out;
  }
  if (!is_domain_allowed(*resolved)) {
    out.ok = false;
    out.error_code = "domain_blocked";
    out.error = "domain blocked by session allowed_domains policy: " + resolved->href;
    return out;
  }

  std::string method = req.fetch_method.empty() ? "GET" : req.fetch_method;
  std::string method_lc = to_lower_copy(method);
  if ((read_only_ || tainted_read_only_) && method_lc != "get" && method_lc != "head") {
    out.ok = false;
    out.error_code = "read_only_blocked";
    out.error = tainted_read_only_
                    ? ("tainted_read_only mode blocks " + method +
                       " fetch after prompt-injection detection")
                    : ("read_only mode blocks " + method + " fetch");
    return out;
  }
  if (egress_dlp_) {
    auto dlp = SecurityPolicy::check_egress_dlp(*resolved, req.fetch_body, req.fetch_headers,
                                                cookies_.export_all(), &dlp_policy_);
    if (!dlp.allowed) {
      out.ok = false;
      out.error_code = "exfiltration_blocked";
      out.error = dlp.reason;
      return out;
    }
  }
  if (req.dry_run) {
    Json pj = Json::object({
        {"dry_run", true},
        {"action", "fetch"},
        {"method", method},
        {"url", resolved->href},
        {"content_type", req.fetch_content_type},
        {"body_bytes", req.fetch_body.size()},
    });
    out.extra_json = pj.dump();
    out.diff = "[dry_run fetch " + method + " " + resolved->href +
               " body_bytes=" + std::to_string(req.fetch_body.size()) + "]";
    out.est_tokens = AgentDomCompiler::estimate_tokens(out.diff);
    return out;
  }

  HttpRequest hreq;
  hreq.method = method;
  hreq.url = resolved->href;
  hreq.referer = url_.href;
  hreq.accept = "application/json, text/plain, */*";
  hreq.body = req.fetch_body;
  hreq.content_type = req.fetch_content_type;
  if (!default_headers_.empty()) header_scope_->claim(*resolved);
  hreq.firewall = firewall_context();
  for (const auto& [k, v] : req.fetch_headers) hreq.headers.emplace_back(k, v);

  auto resp = http_.request(hreq, cookies_);
  NetworkEntry ne;
  ne.kind = "api";
  ne.method = hreq.method;
  ne.url = resp.final_url.empty() ? hreq.url : resp.final_url;
  ne.status_code = resp.status_code;
  ne.content_type = resp.content_type();
  ne.bytes = resp.body.size();
  ne.elapsed_ms = resp.elapsed_ms;
  ne.ok = resp.ok;
  ne.blocked = resp.blocked_by_policy;
  ne.error = resp.error;
  if (resp.ok && !resp.body.empty()) {
    ne.body_preview = resp.body.substr(0, std::min<size_t>(resp.body.size(), 4096));
  }
  record_network_entry(std::move(ne));

  if (!resp.ok) {
    out.ok = false;
    out.error_code = resp.blocked_by_policy ? "blocked" : "network_error";
    out.error = resp.error;
    return out;
  }

  size_t max_chars = static_cast<size_t>(std::max(req.max_tokens, 200)) * 4;
  std::string body_out = resp.body;
  bool trunc = false;
  if (body_out.size() > max_chars) {
    body_out.resize(max_chars);
    body_out += "\n... [truncated]";
    trunc = true;
  }
  Json hdrs_j = Json::object();
  for (const auto& [k, v] : resp.headers) hdrs_j[k] = v;
  out.extra_json = Json::object({
      {"status", resp.status_code},
      {"url", resp.final_url},
      {"content_type", resp.content_type()},
      {"bytes", resp.body.size()},
      {"elapsed_ms", resp.elapsed_ms},
      {"headers", std::move(hdrs_j)},
  }).dump();
  out.diff = "[fetch " + hreq.method + " " + std::to_string(resp.status_code) + " " + resp.final_url +
             " (" + std::to_string(resp.body.size()) + "B)]\n[untrusted_web_content]\n" +
             SecurityPolicy::quarantine_text(SecurityPolicy::sanitize_untrusted_text(body_out, false),
                                             quarantine_injections_) +
             "\n[/untrusted_web_content]";
  out.est_tokens = AgentDomCompiler::estimate_tokens(out.diff);
  out.truncated = trunc;
  return out;
}

TabActionOutcome AiTab::handle_paginate(const ActionRequest& req) {
  TabActionOutcome out;
  int max_pages = std::clamp(req.max_pages, 1, 20);
  std::string fmt = to_lower_copy(req.paginate_format.empty() ? "markdown" : req.paginate_format);
  std::optional<Json> schema_parsed;
  if (fmt == "schema" && !req.schema_json.empty()) {
    schema_parsed = Json::parse(req.schema_json);
  }
  std::unordered_set<std::string> visited;
  visited.insert(url_.href);
  std::string start_origin = to_lower_copy(url_.origin);

  int pages_fetched = 0;
  std::string next_url;
  Json merged_items = Json::array();
  std::ostringstream md_oss;
  std::vector<std::string> all_links;
  std::unordered_set<std::string> seen_links;
  bool has_more = false;

  auto consume_tab = [&](const AiTab& tab) {
    ++pages_fetched;
    auto hints = tab.analyze_page();
    if (fmt == "schema" && schema_parsed && schema_parsed->is_object()) {
      Json ex = tab.extract_schema(*schema_parsed);
      if (const Json* its = ex.find("items"); its && its->is_array()) {
        for (const auto& item : its->as_array()) merged_items.push_back(item);
      } else if (const Json* dat = ex.find("data")) {
        merged_items.push_back(*dat);
      }
    } else if (fmt == "links") {
      for (const auto& lk : tab.collect_links()) {
        if (seen_links.insert(lk).second) all_links.push_back(lk);
      }
    } else {
      auto r = AgentDomCompiler::render_clean_markdown(tab.current_doc(), {.include_nav = req.include_nav});
      md_oss << "## Page " << pages_fetched << ": "
             << (tab.current_doc().title.empty() ? tab.url().href : tab.current_doc().title)
             << "\nSource: " << tab.url().href << "\n\n" << r << "\n\n";
    }
    next_url = hints.next_page_url;
    has_more = !next_url.empty();
  };

  consume_tab(*this);

  while (pages_fetched < max_pages && !next_url.empty()) {
    auto pu = parse_url(next_url);
    if (!pu || to_lower_copy(pu->origin) != start_origin) {
      has_more = false;
      break;
    }
    if (!policy_.check_url(*pu, true).allowed || !is_domain_allowed(*pu)) {
      has_more = false;
      break;
    }
    if (!visited.insert(pu->href).second) {
      has_more = false;
      break;
    }
    auto eph = std::make_shared<AiTab>(cfg_, policy_, http_, cookies_, 0, shared_js_rt_);
    eph->inherit_policy(*this);
    TabNavigateOptions nopts;
    nopts.initiator = url_.href;
    nopts.push_history = false;
    nopts.js_mode = JsMode::Never;
    nopts.skip_external_styles = true;
    nopts.skip_iframes = true;
    nopts.ephemeral = true;
    std::string err;
    if (!eph->navigate_with_options(pu->href, nopts, &err, nullptr)) {
      break;
    }
    consume_tab(*eph);
  }

  Json details = Json::object({
      {"pages_fetched", pages_fetched},
      {"has_more", has_more},
      {"next_page_url", has_more ? next_url : ""},
      {"format", fmt},
  });
  std::string text;
  if (fmt == "schema") {
    details.set("count", merged_items.size());
    details.set("items", merged_items);
    text = details.dump(2);
  } else if (fmt == "links") {
    Json la = Json::array();
    for (const auto& lk : all_links) la.push_back(lk);
    details.set("count", all_links.size());
    details.set("links", std::move(la));
    std::ostringstream lo;
    lo << "[paginate pages=" << pages_fetched << " links=" << all_links.size() << "]\n";
    for (const auto& lk : all_links) lo << lk << "\n";
    text = lo.str();
  } else {
    text = "[paginate pages=" + std::to_string(pages_fetched) +
           (has_more ? " has_more=true" : " has_more=false") + "]\n\n" + md_oss.str();
  }
  size_t max_chars = static_cast<size_t>(std::max(req.max_tokens, 200)) * 4;
  if (text.size() > max_chars) {
    text.resize(max_chars);
    text += "\n... [truncated]";
    out.truncated = true;
  }
  out.extra_json = details.dump();
  out.diff = std::move(text);
  out.est_tokens = AgentDomCompiler::estimate_tokens(out.diff);
  return out;
}

TabActionOutcome AiTab::act(const ActionRequest& req) {
  auto t0 = std::chrono::steady_clock::now();
  TabActionOutcome out;
  AgentDocument prev_doc = current_doc_;
  const std::string prev_hash = PageIntel::compute_state_hash(prev_doc);

  // confirm()/prompt() are cancelled unless this action (or its enclosing batch) approves them.
  struct DialogApproval {
    AiTab* tab;
    bool previous;
    ~DialogApproval() {
      tab->accept_dialogs_ = previous;
      tab->set_accept_dialogs(previous);
    }
  } approval{this, accept_dialogs_};
  accept_dialogs_ = accept_dialogs_ || req.accept_dialogs;
  set_accept_dialogs(accept_dialogs_);

  auto finish = [&]() {
    if (js_ && !out.navigated) {
      auto st = js_->drain_until_settled(cfg_.settle_timeout_ms, cfg_.settle_quiet_ms);
      settled_ = st.settled;
      pending_network_ = st.pending_fetches;
      out.settled = st.settled;

      // Handle deferred JS form.submit() / form.requestSubmit()
      uint32_t sub_fid = 0, sub_sid = 0;
      if (js_->consume_form_submit_request(&sub_fid, &sub_sid)) {
        auto form_req = FormEngine::build_submission(dom_, sub_fid, sub_sid, url_);
        if (form_req) {
          std::string err;
          if (submit_request(*form_req, &err)) out.navigated = true;
        }
      }
      std::string nav_url;
      if (!out.navigated && js_ && js_->consume_url_changed(&nav_url)) {
        std::string err;
        if (navigate_from_page(nav_url, &err)) out.navigated = true;
      }
      if (js_ && !out.navigated) {
        auto dlgs = js_->consume_dialogs();
        out.dialogs.insert(out.dialogs.end(), dlgs.begin(), dlgs.end());
        auto pops = js_->consume_popups();
        out.popup_urls.insert(out.popup_urls.end(), pops.begin(), pops.end());
        if (js_->consume_styles_dirty()) sync_stylesheets();
      }
    }
    sync_iframes();
    double ms = std::chrono::duration<double, std::milli>(
                    std::chrono::steady_clock::now() - t0)
                    .count();
    out.elapsed_ms = ms;
    rebuild_document(ms);
    out.state_hash = PageIntel::compute_state_hash(current_doc_);
    out.no_op = (!out.navigated && prev_hash == out.state_hash &&
                 req.action != "wait" && req.action != "check_form" &&
                 req.action != "fetch" && req.action != "paginate" && !req.dry_run);
    if (out.diff.empty()) {
      auto diff = DiffEngine::compute(prev_doc, current_doc_, req.max_tokens);
      out.diff = std::move(diff.text);
      out.est_tokens = diff.est_tokens;
      out.truncated = diff.truncated;
    }
    return out;
  };

  if (req.action == "back" || req.action == "forward") {
    const bool back = req.action == "back";
    if (back ? !can_go_back() : !can_go_forward()) {
      out.ok = false;
      out.error = back ? "no back history" : "no forward history";
      return out;
    }
    if (!go_to_history_entry(history_idx_ + (back ? -1 : 1), &out.error)) {
      out.ok = false;
      return out;
    }
    out.navigated = true;
    return finish();
  }
  if (req.action == "reload") {
    std::string err;
    if (!navigate(url_.href, false, &err, nullptr, last_js_mode_)) {
      out.ok = false; out.error = err; return out;
    }
    out.navigated = true;
    return finish();
  }
  if (req.action == "wait") {
    if (js_) js_->drain_until_settled(std::clamp(req.wait_ms, 50, cfg_.settle_timeout_ms), cfg_.settle_quiet_ms);
    return finish();
  }
  if (req.action == "scroll") {
    const std::string dir = req.direction.empty() ? "down" : req.direction;
    if (dir != "down" && dir != "up" && dir != "top" && dir != "bottom" && dir != "page_down" && dir != "page_up") {
      out.ok = false;
      out.error_code = "invalid_action";
      out.error = "direction must be one of down, up, top, bottom, page_down, page_up";
      return out;
    }
    // The text is all there without scrolling, but pages load some sections only when they come into
    // view. "bottom" passes every screen on the way; an endless page stops it after 20.
    const auto limit = t0 + std::chrono::milliseconds(cfg_.settle_timeout_ms);
    for (int screens = 1; js_; ++screens) {
      const auto pos = Json::parse(js_->eval_script("__aib_scroll('" + dir + "')", "<scroll>").value_str);
      if (!pos || !pos->is_array() || pos->size() != 2) break;
      const double y = (*pos)[0].as_double(), height = (*pos)[1].as_double();
      const bool at_bottom = y + layout_.viewport_h() >= height - 1;
      out.extra_json = Json::object({{"scroll_y", y}, {"page_height", height}, {"at_bottom", at_bottom}}).dump();
      if (dir != "bottom" || screens >= 20 || std::chrono::steady_clock::now() >= limit) break;
      js_->drain_until_settled(at_bottom ? 1000 : 300, cfg_.settle_quiet_ms);
      if (at_bottom && layout_.page_height(dom_, style_) <= height + 1) break;
    }
    return finish();
  }

  // ---- AI-Native High-Level Actions ----
  if (req.action == "check_form") {
    auto r = handle_check_form(req);
    r.elapsed_ms = std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - t0).count();
    return r;
  }
  if (req.action == "reset_form") {
    auto r = handle_reset_form(req);
    if (!r.ok) return r;
    return finish();
  }
  if (req.action == "fill_form") {
    auto r = handle_fill_form(req);
    out.ok = r.ok;
    out.error = r.error;
    out.error_code = r.error_code;
    out.navigated = r.navigated;
    out.dialogs = std::move(r.dialogs);
    out.popup_urls = std::move(r.popup_urls);
    out.extra_json = std::move(r.extra_json);
    if (!out.ok) {
      // Rebuild AgentDocument even on validation failure so partially filled field values are visible!
      if (js_) js_->drain_until_settled(500, 40);
      rebuild_document(0);
      out.elapsed_ms = std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - t0).count();
      return out;
    }
    return finish();
  }
  if (req.action == "dismiss_overlays") {
    auto r = handle_dismiss_overlays();
    out.navigated = r.navigated;
    out.extra_json = std::move(r.extra_json);
    return finish();
  }
  if (req.action == "wait_for") {
    auto r = handle_wait_for(req);
    out.ok = r.ok;
    out.error = r.error;
    out.error_code = r.error_code;
    if (!out.ok) {
      out.elapsed_ms = std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - t0).count();
      return out;
    }
    return finish();
  }
  if (req.action == "fetch") {
    auto r = handle_direct_fetch(req);
    r.state_hash = prev_hash;
    r.elapsed_ms = std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - t0).count();
    return r;
  }
  if (req.action == "paginate") {
    auto r = handle_paginate(req);
    r.state_hash = prev_hash;
    r.elapsed_ms = std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - t0).count();
    return r;
  }
  if (req.action == "batch") {
    if (req.steps.empty()) {
      out.ok = false;
      out.error_code = "invalid_action";
      out.error = "batch requires at least one step";
      return out;
    }
    Json trace = Json::array();
    int idx = 0;
    for (const auto& step : req.steps) {
      if (step.action == "batch") {
        out.ok = false;
        out.error_code = "invalid_action";
        out.error = "nested batch actions are not allowed";
        break;
      }
      auto sr = act(step);
      trace.push_back(Json::object({
          {"step", idx++},
          {"action", step.action},
          {"ref", step.ref},
          {"ok", sr.ok},
          {"error", sr.error},
          {"error_code", sr.error_code},
          {"navigated", sr.navigated},
      }));
      out.dialogs.insert(out.dialogs.end(), sr.dialogs.begin(), sr.dialogs.end());
      out.popup_urls.insert(out.popup_urls.end(), sr.popup_urls.begin(), sr.popup_urls.end());
      if (sr.navigated) out.navigated = true;
      if (!sr.ok && req.stop_on_error) {
        out.ok = false;
        out.error = "batch stopped at step " + std::to_string(idx - 1) + ": " + sr.error;
        out.error_code = sr.error_code;
        break;
      }
    }
    out.extra_json = Json::object({{"steps_run", idx}, {"trace", std::move(trace)}}).dump();
    double ms = std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - t0).count();
    out.elapsed_ms = ms;
    auto diff = DiffEngine::compute(prev_doc, current_doc_, req.max_tokens);
    out.diff = std::move(diff.text);
    out.est_tokens = diff.est_tokens;
    out.truncated = diff.truncated;
    return out;
  }

  // Support dry_run preview for click without mutating or navigating
  if (req.action == "click" && req.dry_run) {
    std::string target_frame;
    std::string ec, em;
    uint32_t target_dom = resolve_action_target(req, &target_frame, &ec, &em);
    if (target_dom == 0) {
      out.ok = false;
      out.error_code = ec;
      out.error = em;
      return out;
    }
    const DomNode* dn = dom_.node(target_dom);
    std::string tag = dn ? dn->tag : "";
    std::string href = dn ? dn->get_attr("href") : "";
    std::string label = dn ? SecurityPolicy::sanitize_untrusted_text(dom_.text_content(target_dom), true) : "";
    std::string form_action;
    if (dn) {
      if (uint32_t fid = dom_.find_ancestor_form(target_dom)) {
        if (const DomNode* fn = dom_.node(fid)) form_action = fn->get_attr("action");
      }
    }
    Json pj = Json::object({
        {"dry_run", true},
        {"action", "click"},
        {"ref", req.ref},
        {"tag", tag},
        {"label", label},
        {"href", href},
        {"form_action", form_action},
    });
    out.state_hash = prev_hash;
    out.extra_json = pj.dump();
    out.diff = "[dry_run click " + req.ref + " <" + tag + "> \"" + label + "\"]";
    out.est_tokens = AgentDomCompiler::estimate_tokens(out.diff);
    return out;
  }

  // ---- Standard Single-Target Actions (ref / selector / label) ----
  // Support clicking synthetic structured @eN links (e.g. YouTube search/related, RSS, Reddit JSON!)
  if (req.action == "click" && !req.ref.empty()) {
    if (auto ro = parse_ref(req.ref)) {
      const AgentNode* anode = current_doc_.find_ref(*ro);
      if (anode && anode->binding.dom_node_id == 0 && anode->role == AgentRole::Link &&
          !anode->href.empty()) {
        auto abs = resolve_url(base_url(), anode->href);
        std::string dest = abs ? abs->href : anode->href;
        std::string err;
        if (!navigate_from_page(dest, &err)) {
          out.ok = false;
          out.error = err;
          return out;
        }
        out.navigated = true;
        return finish();
      }
    }
  }

  std::string target_frame;
  std::string ec, em;
  uint32_t target_dom = resolve_action_target(req, &target_frame, &ec, &em);
  if (target_dom == 0) {
    out.ok = false;
    out.error_code = ec;
    out.error = em;
    return out;
  }

  // Delegate actions inside nested iframes (arbitrary depth via hierarchical frame_id!)
  if (!target_frame.empty()) {
    std::shared_ptr<AiTab> child = find_frame_tab(target_frame);
    if (!child) {
      out.ok = false;
      out.error_code = "not_found";
      out.error = "iframe target no longer attached: " + target_frame;
      return out;
    }
    auto cr = child->act_on_dom_node(target_dom, req);
    if (!cr.ok) {
      out.ok = false;
      out.error_code = cr.error_code;
      out.error = cr.error;
      return out;
    }
    out.popup_urls.insert(out.popup_urls.end(), cr.popup_urls.begin(), cr.popup_urls.end());
    child->settle_after_child_action(out);
    return finish();
  }

  auto ao = act_on_dom_node(target_dom, req);
  out.ok = ao.ok;
  out.error = ao.error;
  out.error_code = ao.error_code;
  out.navigated = ao.navigated;
  out.popup_urls = std::move(ao.popup_urls);
  if (!out.ok) {
    out.elapsed_ms = std::chrono::duration<double, std::milli>(
                         std::chrono::steady_clock::now() - t0)
                         .count();
    return out;
  }
  return finish();
}

std::vector<std::string> AiTab::collect_links() const {
  std::vector<std::string> out;
  std::unordered_set<std::string> seen;
  for (uint32_t id = 1; id < dom_.node_count(); ++id) {
    const DomNode* n = dom_.node(id);
    if (!n || n->type != DomNodeType::Element) continue;
    if (n->tag != "a" && n->tag != "area") continue;
    if (!dom_.is_connected(id)) continue;
    std::string_view raw = trim_sv(n->get_attr_view("href"));
    if (raw.empty() || raw.front() == '#') continue;
    std::string raw_lc = to_lower_copy(raw);
    if (raw_lc.starts_with("javascript:") || raw_lc.starts_with("mailto:") ||
        raw_lc.starts_with("tel:") || raw_lc.starts_with("data:")) {
      continue;
    }
    auto resolved = resolve_url(base_url(), raw);
    if (!resolved) continue;
    if (resolved->scheme != "http" && resolved->scheme != "https") continue;
    if (seen.insert(resolved->href).second) {
      out.push_back(std::move(resolved->href));
    }
  }
  return out;
}

std::string AiTab::eval_js(std::string_view expression,
                           std::string* error_out,
                           bool await_promise,
                           JsValueKind* kind) {
  ensure_js();
  auto res = js_->eval_script(expression, "<eval>", await_promise);
  if (kind) *kind = res.kind;
  if (!res.ok) {
    if (error_out) *error_out = res.error;
    return {};
  }
  apply_script_effects(cfg_.settle_quiet_ms);
  return res.value_str;
}

std::optional<Json> AiTab::cdp_runtime(const std::string& method, const Json& params,
                                       std::string* err) {
  ensure_js();
  auto out = js_->cdp_runtime(method, params, document_id_, err);
  // Clients make several of these calls per action, so each one waits only briefly.
  if (method == "Runtime.evaluate" || method == "Runtime.callFunctionOn") apply_script_effects(0);
  return out;
}

std::vector<std::pair<std::string, std::string>> AiTab::take_page_events() {
  record_page_events_ = true;
  if (!js_) return {};
  js_->set_record_page_events(true);
  return js_->take_page_events();
}

void AiTab::ensure_js() {
  if (js_) return;
  dom_.set_track_mutations(false);
  js_ = std::make_unique<JsEngine>(cfg_, policy_, dom_, style_, url_, http_, cookies_, shared_js_rt_, &layout_, &canvas_);
  js_->set_network_callback([this](NetworkEntry ne) { record_network_entry(std::move(ne)); });
  configure_js();
}

void AiTab::apply_script_effects(int quiet_ms) {
  js_->drain_until_settled(cfg_.settle_timeout_ms, quiet_ms);
  uint32_t sub_fid = 0, sub_sid = 0;
  if (js_->consume_form_submit_request(&sub_fid, &sub_sid)) {
    auto form_req = FormEngine::build_submission(dom_, sub_fid, sub_sid, url_);
    if (form_req) {
      std::string serr;
      submit_request(*form_req, &serr);
    }
  }
  std::string nav_url;
  if (js_ && js_->consume_url_changed(&nav_url)) {
    std::string nerr;
    navigate_from_page(nav_url, &nerr);
  }
  const bool restyled = js_ && js_->consume_styles_dirty();
  // A script that only read the page leaves nothing to redo.
  if (!restyled && !canvas_.has_canvases() && dom_.version() == current_doc_version_) return;
  if (restyled) sync_stylesheets();
  sync_iframes();
  rebuild_document(0);
}

void AiTab::set_viewport(float w, float h) {
  layout_.set_viewport(w, h);
  if (js_) js_->eval_script("__aib_resized()", "<viewport>");
}

bool AiTab::load_blank(bool push_history) {
  HttpResponse resp;
  resp.ok = true;
  resp.status_code = 200;
  resp.final_url = "about:blank";
  resp.headers.emplace_back("content-type", "text/html; charset=utf-8");
  resp.body = "<!doctype html><html><head><title></title></head><body></body></html>";
  return load_response(resp, push_history, JsMode::Never,
                       /*skip_external_styles=*/true, /*skip_iframes=*/true,
                       /*ephemeral=*/false);
}

bool AiTab::go_to_history_entry(int index, std::string* error_out) {
  if (index < 0 || index >= static_cast<int>(history_.size())) {
    if (error_out) *error_out = "no such history entry";
    return false;
  }
  const std::string url = history_[static_cast<size_t>(index)];
  const bool ok = url == "about:blank" ? load_blank(/*push_history=*/false)
                                       : navigate(url, false, error_out, nullptr, last_js_mode_);
  if (ok) history_idx_ = index;
  return ok;
}

bool AiTab::reload(std::string* error_out) {
  if (url_.href.empty() || url_.href == "about:blank") return load_blank();
  return navigate(url_.href, /*push_history=*/false, error_out, nullptr, last_js_mode_);
}

bool AiTab::focus_dom_node(uint32_t dom_id) {
  const DomNode* n = dom_.node(dom_id);
  if (!n || n->type != DomNodeType::Element) return false;
  ensure_js();
  js_->dispatch_trusted_event(dom_id, "focus");
  return true;
}

void AiTab::press_dom_node(uint32_t dom_id, int click_count) {
  uint32_t target = dom_id;
  for (const DomNode* n = nullptr; target != 0; target = n->parent) {
    n = dom_.node(target);
    if (!n) break;
    if (n->tag == "input" || n->tag == "textarea" || n->tag == "select" || n->tag == "button" ||
        (n->tag == "a" && n->has_attr("href")) || n->has_attr("tabindex") ||
        dom_.is_contenteditable(target)) {
      break;
    }
  }
  if (target == 0 || !dom_.node(target)) return;
  focus_dom_node(target);
  if (click_count >= 3) js_->dispatch_trusted_event(target, "aib:key", "SelectAll");
}

void AiTab::move_pointer(float x, float y) {
  ensure_js();
  js_->dispatch_trusted_event(0, "aib:pointer", std::to_string(x) + " " + std::to_string(y));
}

void AiTab::hover_dom_node(uint32_t dom_id) {
  if (!js_ || hovered_dom_id_ == dom_id) return;
  hovered_dom_id_ = dom_id;
  for (const char* type : {"pointerover", "mouseover", "mousemove"}) js_->dispatch_trusted_event(dom_id, type);
  apply_script_effects(0);
}

TabActionOutcome AiTab::click_dom_node(uint32_t dom_id) {
  ActionRequest req;
  req.action = "click";
  auto out = act_on_dom_node(dom_id, req);
  if (js_ && js_->consume_styles_dirty()) sync_stylesheets();
  rebuild_document(0);
  return out;
}

bool AiTab::insert_text_focused(std::string_view text) {
  ensure_js();
  const uint32_t tid = js_->focused_node();
  const DomNode* n = dom_.node(tid);
  if (tid == 0 || !n || (n->tag != "input" && n->tag != "textarea" && !dom_.is_contenteditable(tid))) {
    return false;
  }
  js_->dispatch_trusted_event(tid, "aib:type", text);
  apply_script_effects(0);
  return true;
}

bool AiTab::dispatch_key_focused(std::string_view type, std::string_view key, std::string_view text,
                                 int modifiers) {
  ensure_js();
  const uint32_t focused = js_->focused_node();
  const uint32_t tid = focused != 0 ? focused : dom_.body_element();
  const uint64_t document = document_id_;
  const bool shortcut = (modifiers & (2 | 4)) != 0;  // Ctrl or Cmd
  if (type == "keyDown" || type == "rawKeyDown") {
    if (tid != 0) js_->dispatch_trusted_event(tid, "keydown", key);
    static constexpr std::string_view kEditKeys[] = {"Backspace", "Delete",     "Home",
                                                     "End",       "ArrowLeft", "ArrowRight"};
    const DomNode* n = dom_.node(focused);
    if (key == "Enter" && focused != 0 && n) {
      const uint32_t form_id = dom_.find_ancestor_form(focused);
      if (n->tag == "textarea") {
        js_->dispatch_trusted_event(focused, "aib:type", "\n");
      } else if (n->tag == "button" || n->tag == "a") {
        click_dom_node(focused);
      } else if (form_id != 0) {
        TabActionOutcome out;
        trigger_form_submit(form_id, 0, false, out);
      }
    } else if (focused != 0 && std::ranges::find(kEditKeys, key) != std::end(kEditKeys)) {
      js_->dispatch_trusted_event(focused, "aib:key", key);
    } else if (focused != 0 && shortcut && (key == "a" || key == "A")) {
      js_->dispatch_trusted_event(focused, "aib:key", "SelectAll");
    } else if (type == "keyDown" && !shortcut && !text.empty() && text != "\r" && text != "\n") {
      insert_text_focused(text);
      return true;
    }
  } else if (type == "char" && !text.empty()) {
    insert_text_focused(text);
    return true;
  } else if (type == "keyUp" && tid != 0) {
    js_->dispatch_trusted_event(tid, "keyup", key);
  }
  if (document_id_ == document && js_) apply_script_effects(0);
  return true;
}

}  // namespace aib
