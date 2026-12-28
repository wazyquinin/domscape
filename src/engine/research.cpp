#include "core/cancellation.hpp"
#include "engine/browser_engine.hpp"

#include "agent_dom/compiler.hpp"
#include "core/memory.hpp"
#include "core/worker_thread.hpp"
#include "engine/form_engine.hpp"
#include "extract/fast_html_extractor.hpp"
#include "net/charset.hpp"
#include "extract/official_api_adapter.hpp"
#include "extract/research_extractor.hpp"
#include "net/async_dns.hpp"
#include "net/async_fetcher.hpp"
#include "net/page_cache.hpp"
#include "net/robots.hpp"

#include <algorithm>
#include <cctype>
#include <cmath>
#include <condition_variable>
#include <deque>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <sstream>
#include <sys/resource.h>
#include <thread>
#include <unordered_set>

namespace aib {

namespace {

std::string to_lower_ascii_r(std::string_view s) {
  std::string out(s);
  std::transform(out.begin(), out.end(), out.begin(),
                 [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
  return out;
}

std::string trim_ascii_r(std::string_view s) {
  while (!s.empty() && std::isspace(static_cast<unsigned char>(s.front()))) s.remove_prefix(1);
  while (!s.empty() && std::isspace(static_cast<unsigned char>(s.back()))) s.remove_suffix(1);
  return std::string(s);
}

std::string canonical_research_key(const ParsedUrl& u) {
  std::string origin = to_lower_ascii_r(u.origin);
  std::string path = u.path.empty() ? "/" : u.path;
  std::string key = origin + path;
  if (!u.query.empty()) key += "?" + u.query;
  if (!u.hash.empty()) key += "#" + u.hash;
  return key;
}

size_t count_substring_hits(std::string_view haystack, std::string_view needle) {
  if (needle.empty() || haystack.size() < needle.size()) return 0;
  size_t hits = 0;
  size_t pos = 0;
  while ((pos = haystack.find(needle, pos)) != std::string_view::npos) {
    ++hits;
    pos += needle.size();
    if (hits >= 32) break;
  }
  return hits;
}

std::vector<std::string> tokenize_query(std::string_view q_lc) {
  std::vector<std::string> tokens;
  std::unordered_set<std::string> seen;
  std::string cur;
  auto flush = [&]() {
    if (cur.size() >= 2 && seen.insert(cur).second) tokens.push_back(cur);
    cur.clear();
  };
  for (unsigned char c : q_lc) {
    if (std::isalnum(c)) cur.push_back(static_cast<char>(c));
    else flush();
  }
  flush();
  if (tokens.empty()) {
    cur.clear();
    for (unsigned char c : q_lc) {
      if (std::isalnum(c)) cur.push_back(static_cast<char>(c));
      else if (!cur.empty()) {
        if (seen.insert(cur).second) tokens.push_back(cur);
        cur.clear();
      }
    }
    if (!cur.empty() && seen.insert(cur).second) tokens.push_back(cur);
  }
  return tokens;
}

}  // namespace

double BrowserEngine::score_relevance(std::string_view query,
                                      std::string_view title,
                                      std::string_view url,
                                      std::string_view content) {
  std::string q_trim = trim_ascii_r(to_lower_ascii_r(query));
  if (q_trim.empty()) return 0.0;
  auto tokens = tokenize_query(q_trim);
  if (tokens.empty()) return 0.0;

  std::string t_lc = to_lower_ascii_r(title);
  std::string u_lc = to_lower_ascii_r(url);
  std::string c_lc = to_lower_ascii_r(content);

  double score = 0.0;
  size_t matched_unique = 0;
  for (const auto& tok : tokens) {
    size_t th = count_substring_hits(t_lc, tok);
    size_t uh = count_substring_hits(u_lc, tok);
    size_t ch = count_substring_hits(c_lc, tok);
    if (th > 0 || uh > 0 || ch > 0) ++matched_unique;
    if (th > 0) {
      double tf = static_cast<double>(th);
      score += 4.0 * (tf / (tf + 1.5)) + 1.5;
    }
    if (uh > 0) {
      double tf = static_cast<double>(uh);
      score += 2.5 * (tf / (tf + 1.5)) + 0.5;
    }
    if (ch > 0) {
      score += 1.5 * std::log(1.0 + static_cast<double>(ch));
    }
  }
  if (matched_unique == 0) return 0.0;
  if (q_trim.size() >= 3) {
    if (t_lc.find(q_trim) != std::string::npos) score += 6.0;
    if (c_lc.find(q_trim) != std::string::npos) score += 3.0;
  }
  double coverage = 0.5 + 0.5 * (static_cast<double>(matched_unique) /
                                 static_cast<double>(tokens.size()));
  return score * coverage;
}

ResearchResult BrowserEngine::research(
    const std::vector<std::string>& urls,
    const std::optional<SessionId>& session_id,
    ExtractFormat format,
    JsMode js_mode,
    int max_tokens,
    bool keep_tabs,
    const std::string& lang,
    const std::vector<std::pair<std::string, std::string>>& extra_headers) {
  ResearchOptions ropts;
  ropts.urls = urls;
  ropts.format = format;
  ropts.js_mode = js_mode;
  ropts.js_mode_explicit = true;
  ropts.max_tokens = max_tokens;
  ropts.keep_tabs = keep_tabs;
  ropts.lang = lang;
  ropts.extra_headers = extra_headers;
  ropts.stateless_cookies = !keep_tabs;
  if (urls.size() <= 12) {
    ropts.concurrency = 6;
    ropts.max_per_host = 6;
    ropts.deduplicate = false;
    ropts.top_k = 50;
  } else {
    ropts.concurrency = 16;
    ropts.max_per_host = 4;
    ropts.deduplicate = true;
    ropts.top_k = 10;
  }
  return research_with_options(ropts, session_id);
}

static uint64_t fnv1a_url_hash(std::string_view s) {
  uint64_t h = 14695981039346656037ULL;
  for (unsigned char c : s) {
    h ^= static_cast<uint64_t>(c);
    h *= 1099511628211ULL;
  }
  return h;
}

ResearchResult BrowserEngine::research_with_options(
    const ResearchOptions& opts,
    const std::optional<SessionId>& session_id) {
  auto t0 = std::chrono::steady_clock::now();
  ResearchResult out;
  out.output_path = opts.output_path;

  if (!opts.urls_stream && opts.urls_file == "-") {
    out.ok = false;
    out.error = "stdin input is only available in CLI mode";
    return out;
  }
  const bool has_urls_file = opts.urls_stream || !opts.urls_file.empty();
  std::ifstream uf;
  if (has_urls_file && !opts.urls_stream) {
    std::error_code ec;
    if (!opts.output_path.empty() &&
        std::filesystem::equivalent(opts.urls_file, opts.output_path, ec)) {
      out.ok = false;
      out.error = "urls_file and output_path must refer to different files";
      return out;
    }
    uf.open(opts.urls_file);
    if (!uf.is_open()) {
      out.ok = false;
      out.error = "failed to open urls_file: " + opts.urls_file;
      return out;
    }
  }

  const JsMode eff_js = (opts.fast && !opts.js_mode_explicit) ? JsMode::Never : opts.js_mode;
  const bool eff_skip_css = opts.skip_external_styles || opts.fast;
  const bool eff_skip_iframes = opts.fast && (eff_js == JsMode::Never);
  const int eff_timeout_ms = opts.timeout_ms > 0 ? opts.timeout_ms : (opts.fast ? 6000 : 0);
  const size_t eff_max_per_host = static_cast<size_t>(std::clamp(opts.max_per_host, 1, 64));
  const bool streaming_mode = !opts.output_path.empty() || has_urls_file || opts.urls.size() > 12;
  const int total_budget = opts.max_tokens > 200 ? opts.max_tokens : 4000;
  const size_t eff_top_k = static_cast<size_t>(std::clamp(opts.top_k, 1, 50));

  std::string out_fmt = to_lower_ascii_r(opts.output_format);
  if (out_fmt.empty() && !opts.output_path.empty()) {
    std::string p_lc = to_lower_ascii_r(opts.output_path);
    if (p_lc.ends_with(".md") || p_lc.ends_with(".markdown")) out_fmt = "markdown";
    else out_fmt = "jsonl";
  } else if (out_fmt == "md") {
    out_fmt = "markdown";
  } else if (!opts.output_path.empty() && out_fmt != "markdown") {
    out_fmt = "jsonl";
  }
  out.output_format = out_fmt;

  // Output jobs use a fixed per-page budget, independent of the number of remaining URLs.
  const std::string profile = extract_format_to_string(opts.format) + "/" +
      std::to_string(opts.per_url_tokens > 0 ? opts.per_url_tokens : 800) + "/" +
      (opts.hybrid ? "hybrid" : (opts.fast ? "fast" : "tab")) + "/" +
      std::to_string(static_cast<int>(eff_js)) + "/" + opts.lang;
  auto capture_ok = [](int64_t status, const std::string& access, bool cached) {
    return access.empty() && ((status >= 200 && status < 300) || (status == 304 && cached));
  };
  auto fail = [&](std::string reason) {
    out.ok = false;
    out.error = std::move(reason);
  };
  if (rss_limit_reached(cfg_)) {
    fail("process RSS limit reached");
    return out;
  }
  std::unordered_set<uint64_t> done_hashes;
  bool needs_separator = false;
  if (opts.resume) {
    if (opts.output_path.empty() || out_fmt != "jsonl") {
      out.ok = false;
      out.error = "resume requires a JSONL output file";
      return out;
    }
    std::error_code ec;
    const bool exists = std::filesystem::exists(opts.output_path, ec);
    if (ec || exists) {
      std::ifstream prev(opts.output_path, std::ios::binary);
      if (ec || !prev.is_open()) {
        out.ok = false;
        out.error = "cannot read resume file: " + opts.output_path;
        return out;
      }
      std::string line;
      size_t line_no = 0;
      while (std::getline(prev, line)) {
        ++line_no;
        needs_separator = prev.eof();
        if (line.find_first_not_of(" \t\r") == std::string::npos) continue;
        auto row = Json::parse(line);
        if (!row || !row->is_object() || row->value_str("url").empty() ||
            !(*row)["ok"].is_boolean() || !(*row)["http_status"].is_number_integer() ||
            !(*row)["content"].is_string() || !(*row)["access_status"].is_string()) {
          fail("invalid resume record at line " + std::to_string(line_no));
          return out;
        }
        if (row->value_str("capture_profile") != profile) {
          fail("incompatible resume profile at line " + std::to_string(line_no) +
               ", use a new output path");
          return out;
        }
        if (cancelled() || (line_no % 1024 == 0 && rss_limit_reached(cfg_))) {
          fail(cancelled() ? "cancelled" : "process RSS limit reached");
          return out;
        }
        if (!row->value_bool("ok", false) || row->value_str("content").empty() ||
            !capture_ok(row->value_int("http_status"), row->value_str("access_status"),
                        row->value_str("platform") == "cache_304")) continue;
        // A redirect target can be a separate requested URL.
        auto url = row->value_str("url");
        auto parsed = parse_url(url);
        done_hashes.insert(fnv1a_url_hash(parsed ? canonical_research_key(*parsed) : url));
        if (done_hashes.size() > cfg_.max_index_entries) {
          fail("resume index limit reached, split the job or increase --max-index-entries");
          return out;
        }
      }
      if (prev.bad()) {
        out.ok = false;
        out.error = "error reading resume file: " + opts.output_path;
        return out;
      }
    }
  }

  std::shared_ptr<SessionData> sd;
  SessionId sid;
  SessionPolicy session_policy;
  {
    std::lock_guard<std::mutex> lk(mu_);
    sid = ensure_session_locked(session_id);
    sd = sessions_[sid];
    session_policy = *sd;
  }
  const auto& session_allowed_domains = session_policy.allowed_domains;
  const bool session_has_cookies = !sd->cookies.empty();
  const bool use_shared_cookies = opts.keep_tabs || !opts.stateless_cookies;

  struct TaskItem {
    size_t orig_idx = 0;
    std::string raw_url;
    size_t host_idx = 0;
  };

  // Hybrid retains full responses until hydration. Bound the batch, never drop retries.
  const size_t hybrid_bytes = cfg_.hybrid_buffer_mb * 1024 * 1024;
  const size_t response_cap = std::min<size_t>(cfg_.max_response_bytes, 4 * 1024 * 1024);
  const size_t chunk_size = opts.hybrid
      ? std::clamp<size_t>(hybrid_bytes / std::max<size_t>(1, response_cap), 1, 256)
      : 4096;
  std::istream& input = opts.urls_stream ? *opts.urls_stream : uf;
  std::unordered_set<uint64_t> seen_hashes;
  if (opts.deduplicate && opts.urls.size() > 0 && !has_urls_file) {
    seen_hashes.reserve(std::min<size_t>(opts.urls.size() * 2, 131072));
  }
  size_t mem_idx = 0;
  size_t next_orig_idx = 0;
  bool file_eof = !has_urls_file;
  std::unordered_set<uint64_t> distinct_hosts;
  RobotsCache robots;

  auto next_raw_line = [&](std::string& line_out) -> bool {
    while (mem_idx < opts.urls.size()) {
      std::string tr = trim_ascii_r(opts.urls[mem_idx++]);
      if (!tr.empty() && tr.front() != '#') {
        line_out = std::move(tr);
        return true;
      }
    }
    while (!file_eof) {
      std::string ln;
      if (!std::getline(input, ln)) {
        if (input.bad()) fail("error reading URL input");
        file_eof = true;
        break;
      }
      std::string tr = trim_ascii_r(ln);
      if (!tr.empty() && tr.front() != '#') {
        line_out = std::move(tr);
        return true;
      }
    }
    return false;
  };

  // Pull first chunk to verify we have input & decide inline ordering
  std::vector<TaskItem> tasks;
  std::unordered_map<std::string, size_t> host_to_idx;
  auto fill_chunk = [&]() {
    tasks.clear();
    host_to_idx.clear();
    std::string ru;
    while (!cancelled() && tasks.size() < chunk_size && next_raw_line(ru)) {
      if (out.urls_requested % 1024 == 0 && rss_limit_reached(cfg_)) {
        fail("process RSS limit reached");
        return;
      }
      ++out.urls_requested;
      size_t orig = next_orig_idx++;
      auto pu = parse_url(ru);
      std::string key = pu ? canonical_research_key(*pu) : ru;
      uint64_t kh = fnv1a_url_hash(key);
      if (opts.deduplicate) {
        if (!seen_hashes.insert(kh).second) continue;
        if (seen_hashes.size() > cfg_.max_index_entries) {
          fail("URL index limit reached, split the job or increase --max-index-entries");
          return;
        }
      }
      ++out.urls_unique;
      if (!done_hashes.empty() && done_hashes.count(kh)) {
        ++out.urls_skipped_resume;
        continue;
      }
      if (opts.respect_robots && pu && pu->is_http()) {
        if (!robots.check_allowed(*pu, http_, policy_, sd->cookies, session_policy.firewall())) {
          ++out.urls_skipped_robots;
          continue;
        }
      }
      std::string hkey = (pu && !pu->host.empty()) ? to_lower_ascii_r(pu->host) : "__invalid__";
      distinct_hosts.insert(fnv1a_url_hash(hkey));
      if (distinct_hosts.size() > cfg_.max_index_entries) {
        fail("host index limit reached");
        return;
      }
      auto [hit, inserted] = host_to_idx.emplace(hkey, host_to_idx.size());
      (void)inserted;
      tasks.push_back({orig, std::move(ru), hit->second});
    }
  };
  fill_chunk();
  if (cancelled()) fail("cancelled");
  if (!out.ok) return out;
  // Unbound session headers and origin-less storage belong to the first site in the list.
  if (auto first = tasks.empty() ? std::nullopt : parse_url(tasks.front().raw_url);
      first && first->is_http()) {
    std::lock_guard<std::mutex> lk(mu_);
    if (!sd->default_headers.empty()) sd->header_scope->claim(*first);
    sd->local_store->claim(first->origin);
    sd->default_session_storage.claim(first->origin);
    session_policy.default_session_storage = sd->default_session_storage;
  }
  out.hosts_contacted = distinct_hosts.size();

  if (out.urls_requested == 0) {
    out.ok = false;
    out.error = "no URLs provided for research";
    return out;
  }

  const int per_url_budget = opts.per_url_tokens > 0
                                 ? opts.per_url_tokens
                                 : (streaming_mode ? 800
                                                   : std::max(250, total_budget /
                                                                       static_cast<int>(std::max<size_t>(1, tasks.size()))));

  if (tasks.empty() && out.urls_skipped_resume > 0) {
    out.ok = true;
    out.total_elapsed_ms = std::chrono::duration<double, std::milli>(
                               std::chrono::steady_clock::now() - t0)
                               .count();
    out.peak_rss_kb = read_self_rss_kb();
    if (!opts.output_path.empty()) {
      std::error_code ec;
      auto sz = std::filesystem::file_size(opts.output_path, ec);
      if (!ec) out.output_bytes = static_cast<size_t>(sz);
    }
    std::ostringstream oss;
    oss << "[research requested=" << out.urls_requested
        << " unique=" << out.urls_unique
        << " skipped_resume=" << out.urls_skipped_resume
        << " ok=0 failed=0 elapsed=" << static_cast<int>(out.total_elapsed_ms) << "ms";
    if (!out.output_path.empty()) oss << " saved=" << out.output_path;
    oss << "]\nAll unique URLs were already captured in " << out.output_path << ".\n";
    out.combined_content = oss.str();
    out.total_est_tokens = AgentDomCompiler::estimate_tokens(out.combined_content);
    return out;
  }

  // Open streaming output file if requested
  std::ofstream out_file;
  if (!opts.output_path.empty()) {
    std::error_code ec;
    std::filesystem::path p(opts.output_path);
    if (p.has_parent_path()) std::filesystem::create_directories(p.parent_path(), ec);
    auto mode = std::ios::binary | (opts.resume ? std::ios::app : std::ios::trunc);
    out_file.open(opts.output_path, mode);
    if (!out_file.is_open()) {
      out.ok = false;
      out.error = "failed to open output_path: " + opts.output_path;
      return out;
    }
    if (needs_separator) out_file.put('\n');
    if (out_fmt == "markdown") {
      std::string hdr = "# Bulk Research Report\n\n";
      if (!opts.query.empty()) hdr += "> Query: " + opts.query + "\n\n";
      hdr += "---\n\n";
      out_file.write(hdr.data(), static_cast<std::streamsize>(hdr.size()));
    }
  }

  std::mutex out_mu;
  std::vector<ResearchItemResult> ordered_items;
  if (!streaming_mode) ordered_items.resize(opts.urls.size());
  std::vector<ResearchItemResult> top_items;
  if (streaming_mode) top_items.reserve(eff_top_k + 1);
  size_t md_seq = 0;
  size_t completed_cnt = 0;
  size_t peak_rss = read_self_rss_kb();
  std::atomic<size_t> kept_tabs_count{0};
  const std::string query_copy = opts.query;
  const bool has_query = !query_copy.empty();
  std::shared_ptr<SharedJsRuntime> js_rt_for_workers =
      (!opts.hybrid && eff_js == JsMode::Never) ? nullptr : shared_js_rt_;

  int fd_cap = 256;
  struct rlimit rl{};
  if (::getrlimit(RLIMIT_NOFILE, &rl) == 0 && rl.rlim_cur != RLIM_INFINITY && rl.rlim_cur > 32) {
    fd_cap = std::clamp(static_cast<int>(rl.rlim_cur / 2), 16, 1024);
  } else {
    fd_cap = 1024;
  }
  const int eff_concurrency = ((opts.fast || opts.hybrid) && !opts.concurrency_explicit &&
                               (has_urls_file || tasks.size() > 50))
                                  ? std::min(64, fd_cap)
                                  : std::clamp(opts.concurrency, 1, fd_cap);
  const bool use_async_epoll =
      ((opts.hybrid || eff_js == JsMode::Never) && !opts.keep_tabs &&
       (opts.hybrid || tasks.size() > 1 || has_urls_file) &&
       (opts.format == ExtractFormat::Markdown || opts.format == ExtractFormat::Text ||
        opts.format == ExtractFormat::Links || opts.format == ExtractFormat::Social ||
        opts.format == ExtractFormat::Structured));
  out.engine_mode = (opts.hybrid && use_async_epoll)
                        ? "hybrid_epoll_js"
                        : (use_async_epoll ? "async_epoll" : "threaded_tab");

  SimHashIndex simhash_index;

  auto record_item = [&](ResearchItemResult&& ir, size_t orig_idx, uint64_t simhash) {
    if (cancelled()) return;
    if (ir.ok && !capture_ok(ir.http_status, ir.access_status, ir.platform == "cache_304")) {
      ir.ok = false;
      ir.error = "HTTP " + std::to_string(ir.http_status);
      if (!ir.access_status.empty()) ir.error += " access:" + ir.access_status;
    }
    if (has_query && ir.ok) {
      ir.relevance_score = score_relevance(
          query_copy, ir.title, ir.final_url.empty() ? ir.url : ir.final_url, ir.content);
    }
    bool do_trim = false;
    {
      std::lock_guard<std::mutex> lk(out_mu);
      if (opts.dedup_content && ir.ok && simhash != 0) {
        if (simhash_index.check_and_insert(simhash, 3)) {
          ++out.urls_deduped_content;
          return;
        }
      }

      if (ir.ok) ++out.urls_succeeded;
      else ++out.urls_failed;
      if (ir.blocked_by_policy || (!ir.access_status.empty() && ir.access_status != "http_error") ||
          ir.http_status == 403 || ir.http_status == 429) {
        ++out.urls_blocked;
      }

      if (out_file.is_open()) {
        if (out_fmt == "markdown") {
          ++md_seq;
          std::string chunk;
          if (!ir.ok) {
            chunk = "## " + std::to_string(md_seq) + ". " + ir.url + "\n\n> ERROR: " +
                    ir.error + "\n\n---\n\n";
          } else {
            std::string heading = ir.title.empty() ? (ir.final_url.empty() ? ir.url : ir.final_url)
                                                   : SecurityPolicy::sanitize_untrusted_text(ir.title, true);
            chunk.reserve(ir.content.size() + 256);
            chunk += "## " + std::to_string(md_seq) + ". " + heading + "\n\n";
            chunk += "- URL: " + (ir.final_url.empty() ? ir.url : ir.final_url) + "\n";
            chunk += "- Status: HTTP " + std::to_string(ir.http_status);
            if (!ir.platform.empty()) chunk += " (" + ir.platform + ")";
            if (!ir.access_status.empty()) chunk += " [access:" + ir.access_status + "]";
            if (has_query) chunk += " | score=" + std::to_string(ir.relevance_score);
            if (ir.css_not_checked) chunk += std::string("\n\n") + kCssNotCheckedNotice;
            chunk += "\n\n" + ir.content + "\n\n---\n\n";
          }
          out_file.write(chunk.data(), static_cast<std::streamsize>(chunk.size()));
        } else {
          Json rec = Json::object({
              {"url", ir.url},
              {"capture_profile", profile},
              {"final_url", ir.final_url},
              {"title", ir.title},
              {"platform", ir.platform},
              {"http_status", ir.http_status},
              {"access_status", ir.access_status},
              {"ok", ir.ok},
              {"error", ir.error},
              {"elapsed_ms", ir.elapsed_ms},
              {"est_tokens", ir.est_tokens},
              {"relevance_score", ir.relevance_score},
              {"content", ir.content},
          });
          if (ir.css_not_checked) rec["css_not_checked"] = true;
          std::string line = rec.dump();
          line.push_back('\n');
          out_file.write(line.data(), static_cast<std::streamsize>(line.size()));
        }
      }

      if (!streaming_mode) {
        if (orig_idx < ordered_items.size()) {
          ordered_items[orig_idx] = std::move(ir);
        }
      } else {
        auto item_better = [&](const ResearchItemResult& a, const ResearchItemResult& b) {
          if (has_query) {
            if (a.ok != b.ok) return a.ok;
            if (a.relevance_score != b.relevance_score) return a.relevance_score > b.relevance_score;
          }
          return a.elapsed_ms < b.elapsed_ms;
        };
        auto maybe_snip = [&](ResearchItemResult& x) {
          if (opts.snippet_only && has_query && x.ok && !x.content.empty()) {
            x.content = FastHtmlExtractor::extract_best_snippet(
                query_copy, x.content, std::min(per_url_budget, 200));
            x.est_tokens = AgentDomCompiler::estimate_tokens(x.content);
          }
        };
        if (top_items.size() < eff_top_k) {
          maybe_snip(ir);
          top_items.push_back(std::move(ir));
          if (has_query) std::sort(top_items.begin(), top_items.end(), item_better);
        } else if (has_query && item_better(ir, top_items.back())) {
          maybe_snip(ir);
          top_items.back() = std::move(ir);
          std::sort(top_items.begin(), top_items.end(), item_better);
        }
      }

      ++completed_cnt;
      if ((completed_cnt & 127) == 0) {
        peak_rss = std::max(peak_rss, read_self_rss_kb());
        do_trim = true;
      }
    }
    if (do_trim) trim_process_heap();
  };

  auto extract_from_tab = [&](const std::shared_ptr<AiTab>& tab, ResearchItemResult& ir) {
    ir.final_url = tab->url().href;
    ir.title = tab->current_doc().title;
    ir.platform = tab->structured_data().detected_platform;
    ir.http_status = tab->http_status();
    ir.access_status = tab->structured_data().access_status;
    ir.css_not_checked = tab->security_audit().stylesheets_skipped > 0;

    if (opts.format == ExtractFormat::Social) {
      const auto& sdata = tab->structured_data();
      std::string s = ResearchExtractor::render_social(sdata, tab->url(), false);
      if (sdata.detected_platform == "generic" && sdata.access_status.empty() && s.size() < 200) {
        auto md = AgentDomCompiler::render_markdown(tab->current_doc(), per_url_budget, 0);
        ir.content = std::move(md.text);
      } else {
        std::string hdr = "[source:" + ir.platform;
        if (ir.http_status >= 400) hdr += " http:" + std::to_string(ir.http_status);
        if (!ir.access_status.empty()) hdr += " access:" + ir.access_status;
        hdr += "] " + ir.title + " (" + ir.final_url + ")";
        auto r = AgentDomCompiler::render_fenced_text(hdr, s, per_url_budget, 0);
        ir.content = std::move(r.text);
      }
    } else if (opts.format == ExtractFormat::Transcript) {
      auto tr = tab->fetch_transcript(opts.lang, true);
      if (tr.ok) {
        auto r = AgentDomCompiler::render_fenced_text(
            "[source:transcript lang=" + tr.language + "] " + ir.title + " (" + ir.final_url + ")",
            tr.formatted_text, per_url_budget, 0);
        ir.content = std::move(r.text);
      } else {
        ir.ok = false;
        ir.error = tr.error;
      }
    } else if (opts.format == ExtractFormat::Structured) {
      auto data = tab->structured_data();
      if (opts.hybrid && tab->js_active() && data.detected_platform == "generic") {
        data.meta.title = ir.title;
        if (data.meta.description.empty()) {
          data.meta.description = AgentDomCompiler::render_clean_markdown(tab->current_doc());
        }
      }
      std::string s = ResearchExtractor::render_structured(data, tab->url(), false);
      auto r = AgentDomCompiler::render_fenced_text(
          "[source:structured] " + ir.title + " (" + ir.final_url + ")",
          s, per_url_budget, 0);
      ir.content = std::move(r.text);
    } else if (opts.format == ExtractFormat::Forms) {
      auto forms = tab->inspect_forms();
      auto r = AgentDomCompiler::render_fenced_text(
          "[source:forms] " + ir.title + " (" + ir.final_url + ")",
          FormEngine::render_forms_text(forms), per_url_budget, 0);
      ir.content = std::move(r.text);
    } else {
      auto r = AgentDomCompiler::render_extract(tab->current_doc(), opts.format, per_url_budget, 0);
      ir.content = std::move(r.text);
    }
    ir.est_tokens = AgentDomCompiler::estimate_tokens(ir.content);
  };

  while (out.ok && !cancelled() && !tasks.empty()) {
    if (use_async_epoll) {
      // High-scale single-reactor epoll + UDP AsyncDns + multiplexed HTTP/2 + zero-DOM extractor
      std::vector<AsyncFetchItem> fitems;
      std::vector<std::optional<OfficialApiMatch>> api_matches(tasks.size());
      const bool use_disk_cache = !opts.cache_dir.empty() && !session_has_cookies &&
                                  session_policy.default_headers.empty() && !auth_profile_ &&
                                  session_policy.local_store->snapshot().empty() &&
                                  session_policy.default_session_storage.empty() && opts.extra_headers.empty();
      const auto variant = extract_format_to_string(opts.format) + "/" +
                           std::to_string(per_url_budget) + (opts.hybrid ? "/hybrid-v2" : "/fast-v2");
      std::vector<std::optional<CachedPageEntry>> cached_entries;
      if (use_disk_cache) cached_entries.resize(tasks.size());
      fitems.reserve(tasks.size());
      for (size_t i = 0; i < tasks.size(); ++i) {
        AsyncFetchItem fi;
        fi.id = i;
        fi.url = tasks[i].raw_url;
        fi.headers = opts.extra_headers;
        if (use_disk_cache) {
          auto ce = PageCache::load_entry(opts.cache_dir, tasks[i].raw_url, variant);
          if (ce) {
            if (!ce->etag.empty()) fi.headers.emplace_back("If-None-Match", ce->etag);
            if (!ce->last_modified.empty()) fi.headers.emplace_back("If-Modified-Since", ce->last_modified);
            cached_entries[i] = std::move(*ce);
          }
        }
        bool matched_api = false;
        if (auto pu = parse_url(tasks[i].raw_url)) {
          if (auto m = OfficialApiAdapter::match(*pu, auth_profile_.get()); m && m->post_body.empty()) {
            if (auto api_pu = parse_url(m->primary_api_url);
                api_pu && policy_.check_url(*api_pu, false).allowed &&
                (session_allowed_domains.empty() ||
                 SecurityPolicy::matches_domain_list_static(api_pu->host,
                                                            session_allowed_domains))) {
              fi.url = m->primary_api_url;
              fi.cookie_header.clear();
              fi.headers.emplace_back("Accept", m->accept_header.empty() ? "application/json" : m->accept_header);
              for (const auto& eh : m->extra_headers) fi.headers.push_back(eh);
              if (auth_profile_) {
                auto ah = auth_profile_->headers_for_origin(api_pu->host);
                fi.headers.insert(fi.headers.end(), ah.begin(), ah.end());
              }
              api_matches[i] = std::move(*m);
              matched_api = true;
            }
          }
        }
        if (!matched_api && session_has_cookies) {
          if (auto pu = parse_url(fi.url)) fi.cookie_header = sd->cookies.cookie_header_for(*pu);
        }
        fitems.push_back(std::move(fi));
      }

      AsyncFetchConfig fcfg;
      fcfg.max_concurrent = static_cast<size_t>(eff_concurrency);
      fcfg.max_per_host = eff_max_per_host;
      fcfg.timeout_ms = eff_timeout_ms > 0 ? eff_timeout_ms : cfg_.request_timeout_ms;
      fcfg.connect_timeout_ms = std::min(cfg_.connect_timeout_ms, fcfg.timeout_ms);
      fcfg.max_redirects = cfg_.max_redirects;
      fcfg.max_response_bytes = opts.hybrid ? std::min(response_cap, hybrid_bytes) : response_cap;
      fcfg.verify_tls = true;
      fcfg.allow_h2 = true;
      fcfg.user_agent = cfg_.user_agent;
      fcfg.proxy_url = cfg_.proxy_url;
      fcfg.no_proxy = cfg_.no_proxy;
      fcfg.firewall = session_policy.firewall();

      struct HybridRetryItem {
        TaskItem task;
        HttpResponse resp;
      };
      std::mutex hybrid_mu;
      std::vector<HybridRetryItem> hybrid_retries;
      auto is_blank_script_spa = [](const HttpResponse& r, const FastExtractResult& fr) -> bool {
        if (r.body.size() < 80 || fr.access_status != "" || fr.platform != "generic") return false;
        std::string head_lc = to_lower_ascii_r(r.body);
        if (head_lc.find("<script") == std::string::npos) return false;
        std::string_view c = fr.content;
        size_t s = c.find("[untrusted_web_content");
        if (s != std::string_view::npos) {
          size_t nl = c.find('\n', s);
          if (nl != std::string_view::npos) c.remove_prefix(nl + 1);
        }
        size_t e = c.rfind("[/untrusted_web_content]");
        if (e != std::string_view::npos) c = c.substr(0, e);
        size_t non_ws = 0;
        for (unsigned char ch : c) {
          if (!std::isspace(ch)) ++non_ws;
        }
        return non_ws < 80;
      };
      std::atomic<size_t> cache_hits_local{0};
      std::atomic<size_t> hybrid_hydrated_local{0};

      // Official API side requests obey the same rules but never carry the session's own headers.
      auto api_firewall = session_policy.firewall();
      api_firewall->session_headers.clear();

      auto fstats = run_async_batch(
          fitems, fcfg, policy_,
          [&](size_t idx, HttpResponse&& resp) {
            const TaskItem& task = tasks[idx];
            HttpResponse converted;
            if (&as_utf8_document(resp, converted) == &converted) resp = std::move(converted);
            ResearchItemResult ir;
            ir.url = task.raw_url;
            ir.elapsed_ms = resp.elapsed_ms;
            uint64_t sh = 0;
            if (!resp.ok) {
              ir.ok = false;
              ir.blocked_by_policy = resp.blocked_by_policy;
              ir.error = resp.error;
            } else if (use_disk_cache && resp.status_code == 304 &&
                       idx < cached_entries.size() && cached_entries[idx].has_value()) {
              const auto& ce = *cached_entries[idx];
              ir.ok = true;
              ir.final_url = ce.final_url.empty() ? task.raw_url : ce.final_url;
              ir.title = ce.title;
              ir.platform = "cache_304";
              ir.http_status = 304;
              ir.content = ce.content;
              ir.css_not_checked = true;  // the cache does not record it
              ir.est_tokens = AgentDomCompiler::estimate_tokens(ir.content);
              sh = FastHtmlExtractor::compute_simhash(ir.content);
              PageCache::touch_entry(opts.cache_dir, task.raw_url, variant);
              cache_hits_local.fetch_add(1, std::memory_order_relaxed);
              record_item(std::move(ir), task.orig_idx, sh);
              return;
            } else {
              if (idx < api_matches.size() && api_matches[idx].has_value() &&
                  resp.status_code >= 200 && resp.status_code < 300) {
                const auto& m = *api_matches[idx];
                std::string html;
                if (m.kind == OfficialApiKind::ArxivPaper) {
                  html = OfficialApiAdapter::render_primary_body(m, resp.body);
                } else if (m.kind == OfficialApiKind::GoogleDocPublic ||
                           m.kind == OfficialApiKind::GoogleSheetPublic) {
                  std::string ct_lc = to_lower_ascii_r(resp.content_type());
                  if (resp.final_url.find("accounts.google.com") == std::string::npos &&
                      ct_lc.find("text/html") == std::string::npos) {
                    html = OfficialApiAdapter::render_primary_body(m, resp.body);
                  }
                } else if (auto pj = Json::parse(resp.body);
                           pj && (pj->is_object() ||
                                  ((m.kind == OfficialApiKind::GitHubReleases ||
                                    m.kind == OfficialApiKind::RedditOAuth) &&
                                   pj->is_array()))) {
                  std::optional<Json> secondary_j;
                  std::string extra_html;
                  if (tasks.size() <= 64) {
                    CookieJar api_jar;
                    if ((m.kind == OfficialApiKind::StackExchangeQuestion ||
                         m.kind == OfficialApiKind::GitHubIssuePr ||
                         m.kind == OfficialApiKind::NotionPage) &&
                        !m.secondary_api_url.empty()) {
                      if (auto spu = parse_url(m.secondary_api_url);
                          spu && policy_.check_url(*spu, true).allowed &&
                          (session_allowed_domains.empty() ||
                           SecurityPolicy::matches_domain_list_static(spu->host,
                                                                      session_allowed_domains))) {
                        HttpRequest sreq;
                        sreq.method = "GET";
                        sreq.url = m.secondary_api_url;
                        sreq.accept = m.accept_header.empty() ? "application/json" : m.accept_header;
                        sreq.headers = m.extra_headers;
                        if (auth_profile_) {
                          auto ah = auth_profile_->headers_for_origin(spu->host);
                          sreq.headers.insert(sreq.headers.end(), ah.begin(), ah.end());
                        }
                        sreq.timeout_ms = 6000;
                        sreq.firewall = api_firewall;
                        HttpResponse sresp = http_.request(sreq, api_jar);
                        if (sresp.ok && sresp.status_code >= 200 && sresp.status_code < 300) {
                          if (auto sj = Json::parse(sresp.body);
                              sj && (sj->is_object() ||
                                     (m.kind == OfficialApiKind::GitHubIssuePr && sj->is_array()))) {
                            secondary_j = std::move(*sj);
                          }
                        }
                      }
                    } else if (m.kind == OfficialApiKind::CratesIo) {
                      std::string rurl = OfficialApiAdapter::build_crates_readme_url(*pj, m);
                      if (!rurl.empty()) {
                        if (auto rpu = parse_url(rurl);
                            rpu && policy_.check_url(*rpu, true).allowed &&
                            (session_allowed_domains.empty() ||
                             SecurityPolicy::matches_domain_list_static(rpu->host,
                                                                        session_allowed_domains))) {
                          HttpRequest rreq;
                          rreq.method = "GET";
                          rreq.url = rurl;
                          rreq.accept = "text/html,*/*";
                          rreq.timeout_ms = 5000;
                          rreq.firewall = api_firewall;
                          HttpResponse rresp = http_.request(rreq, api_jar);
                          if (rresp.ok && rresp.status_code >= 200 && rresp.status_code < 300 &&
                              rresp.body.size() <= 1024 * 1024) {
                            extra_html = std::move(rresp.body);
                          }
                        }
                      }
                    }
                  }
                  html = OfficialApiAdapter::render_primary_html(
                      m, *pj, secondary_j ? &(*secondary_j) : nullptr, extra_html);
                }
                if (!html.empty()) {
                  resp.final_url = task.raw_url;
                  resp.body = std::move(html);
                  resp.headers.erase(
                      std::remove_if(resp.headers.begin(), resp.headers.end(),
                                     [](const auto& kv) {
                                       return to_lower_ascii_r(kv.first) == "content-type";
                                     }),
                      resp.headers.end());
                  resp.headers.emplace_back("content-type", "text/html; charset=utf-8");
                }
              }
              auto parsed_final = parse_url(resp.final_url.empty() ? task.raw_url : resp.final_url);
              if (!parsed_final) {
                ir.ok = false;
                ir.error = "invalid final URL";
              } else {
                auto fast_res = FastHtmlExtractor::extract(
                    resp, *parsed_final, opts.format, per_url_budget);
                if (opts.hybrid && resp.status_code >= 200 && resp.status_code < 300) {
                  // Structured extraction delegates to AiTab. Detect a blank shell from visible
                  // text before choosing the no-JS fallback.
                  bool blank = fast_res.handled
                      ? is_blank_script_spa(resp, fast_res)
                      : opts.format == ExtractFormat::Structured &&
                        is_blank_script_spa(resp, FastHtmlExtractor::extract(
                            resp, *parsed_final, ExtractFormat::Markdown, 256));
                  if (blank) {
                    std::lock_guard<std::mutex> hlk(hybrid_mu);
                    hybrid_retries.push_back({task, std::move(resp)});
                    return;
                  }
                }
                if (fast_res.handled) {
                  ir.final_url = parsed_final->href;
                  ir.title = std::move(fast_res.title);
                  ir.platform = std::move(fast_res.platform);
                  ir.http_status = resp.status_code;
                  ir.access_status = std::move(fast_res.access_status);
                  ir.content = std::move(fast_res.content);
                  ir.css_not_checked = FastHtmlExtractor::may_keep_hidden_text(resp);
                  ir.est_tokens = fast_res.est_tokens;
                  sh = fast_res.simhash;
                  ++out.fast_extracted_count;
                  if (use_disk_cache && resp.status_code == 200 && ir.access_status.empty()) {
                    std::string et = resp.get_header("etag");
                    std::string lm = resp.get_header("last-modified");
                    if (!et.empty() || !lm.empty()) {
                      PageCache::store_entry(opts.cache_dir, {task.raw_url, ir.title, et, lm, {}, ir.content, ir.final_url, variant});
                    }
                  }
                } else {
                  CookieJar local_cookies;
                  auto tab = std::make_shared<AiTab>(cfg_, policy_, http_, local_cookies, 0, nullptr);
                  apply_session_policy(*tab, session_policy);
                  TabNavigateOptions nopts;
                  nopts.push_history = false;
                  nopts.js_mode = JsMode::Never;
                  nopts.skip_external_styles = true;
                  nopts.skip_iframes = true;
                  nopts.ephemeral = true;
                  if (tab->load_prefetched_response(resp, nopts)) {
                    extract_from_tab(tab, ir);
                    sh = FastHtmlExtractor::compute_simhash(ir.content);
                  } else {
                    ir.ok = false;
                    ir.error = "failed to parse prefetched response";
                  }
                  tab.reset();
                }
              }
            }
            record_item(std::move(ir), task.orig_idx, sh);
          });
      out.h2_multiplexed_requests += fstats.h2_requests;
      out.cache_hits_304 += cache_hits_local.load(std::memory_order_relaxed);
      std::vector<AsyncFetchItem>().swap(fitems);

      // Pass 2 (adaptive --hybrid): bounded QuickJS-ng hydration ONLY for blank script-driven SPAs (0 MB Chrome!)
      if (!hybrid_retries.empty()) {
        std::string bc_dir_copy;
        if (shared_js_rt_) {
          std::lock_guard<std::recursive_mutex> lk(shared_js_rt_->mutex());
          bc_dir_copy = shared_js_rt_->bytecode_cache_dir();
        }
        std::atomic<size_t> hidx{0};
        const size_t hthreads =
            std::min<size_t>(hybrid_retries.size(),
                             std::min<size_t>(static_cast<size_t>(eff_concurrency), 8));
        std::vector<WorkerThread> workers;
        workers.reserve(hthreads);
        for (size_t wi = 0; wi < hthreads; ++wi) {
          workers.emplace_back([&, token = request_stop]() {
            RequestScope scope(token);
            // QuickJS JSRuntime is single-threaded: give each worker thread its own runtime.
            std::shared_ptr<SharedJsRuntime> worker_rt =
                (hthreads == 1 && shared_js_rt_)
                    ? shared_js_rt_
                    : std::make_shared<SharedJsRuntime>(cfg_.js_stack_limit_bytes);
            if (hthreads > 1 && !bc_dir_copy.empty()) {
              worker_rt->set_bytecode_cache_dir(bc_dir_copy);
            }
            while (true) {
              if (cancelled()) break;
              size_t pos = hidx.fetch_add(1, std::memory_order_relaxed);
              if (pos >= hybrid_retries.size()) break;
              auto& item = hybrid_retries[pos];
              auto item_t0 = std::chrono::steady_clock::now();
              ResearchItemResult ir;
              ir.url = item.task.raw_url;
              uint64_t sh = 0;
              CookieJar local_cookies;
              CookieJar* target_cookies = &sd->cookies;
              if (!use_shared_cookies) {
                if (session_has_cookies) {
                  if (auto ipu = parse_url(item.task.raw_url)) {
                    local_cookies.import_cookies(sd->cookies.export_for_origin(*ipu));
                  }
                }
                target_cookies = &local_cookies;
              }
              auto tab = std::make_shared<AiTab>(cfg_, policy_, http_, *target_cookies, 0, worker_rt);
              apply_session_policy(*tab, session_policy);
              TabNavigateOptions nopts;
              nopts.extra_headers = opts.extra_headers;
              nopts.push_history = false;
              nopts.js_mode = JsMode::Auto;
              nopts.skip_external_styles = true;
              nopts.skip_iframes = true;
              nopts.ephemeral = true;
              if (tab->load_prefetched_response(item.resp, nopts)) {
                extract_from_tab(tab, ir);
                sh = FastHtmlExtractor::compute_simhash(ir.content);
                hybrid_hydrated_local.fetch_add(1, std::memory_order_relaxed);
                // Shell validators say nothing about scripts or fetch() dependencies.
                // Never reuse rendered JS output on a subsequent shell 304.
              } else {
                ir.ok = false;
                ir.error = "hybrid hydration failed";
              }
              tab.reset();
              ir.elapsed_ms = item.resp.elapsed_ms +
                              std::chrono::duration<double, std::milli>(
                                  std::chrono::steady_clock::now() - item_t0)
                                  .count();
              record_item(std::move(ir), item.task.orig_idx, sh);
            }
          });
        }
        for (auto& w : workers) w.join();
        out.hybrid_hydrated_count += hybrid_hydrated_local.load(std::memory_order_relaxed);
      }
    } else {
      auto process_task = [&](const TaskItem& task, std::shared_ptr<SharedJsRuntime> rt_override) {
        if (cancelled()) return;
        auto item_t0 = std::chrono::steady_clock::now();
        ResearchItemResult ir;
        ir.url = task.raw_url;
        uint64_t sh = 0;
        auto parsed = parse_url(task.raw_url);
        if (!parsed) {
          ir.ok = false;
          ir.error = "invalid URL: " + task.raw_url;
        } else {
          auto pol = policy_.check_url(*parsed, /*resolve_dns=*/false);
          if (!pol.allowed) {
            ir.ok = false;
            ir.blocked_by_policy = true;
            ir.error = pol.reason;
          } else {
            bool keep_this_tab = false;
            if (opts.keep_tabs && kept_tabs_count.fetch_add(1) < 32) keep_this_tab = true;
            CookieJar local_cookies;
            CookieJar* target_cookies = &sd->cookies;
            if (!use_shared_cookies) {
              if (session_has_cookies) {
                local_cookies.import_cookies(sd->cookies.export_for_origin(*parsed));
              }
              target_cookies = &local_cookies;
            }
            auto tab = std::make_shared<AiTab>(cfg_, policy_, http_, *target_cookies, 0, rt_override ? rt_override : js_rt_for_workers);
            apply_session_policy(*tab, session_policy, keep_this_tab);

            TabNavigateOptions nopts;
            nopts.extra_headers = opts.extra_headers;
            nopts.push_history = keep_this_tab;
            nopts.js_mode = eff_js;
            nopts.skip_external_styles = eff_skip_css;
            nopts.skip_iframes = eff_skip_iframes;
            nopts.ephemeral = !keep_this_tab;
            nopts.timeout_ms = eff_timeout_ms;

            std::string err;
            bool blocked = false;
            if (!tab->navigate_with_options(parsed->href, nopts, &err, &blocked)) {
              ir.ok = false;
              ir.blocked_by_policy = blocked;
              ir.error = err;
            } else {
              extract_from_tab(tab, ir);
              if (opts.dedup_content) sh = FastHtmlExtractor::compute_simhash(ir.content);
              if (keep_this_tab) {
                auto new_entry = std::make_shared<TabEntry>();
                std::lock_guard<std::mutex> lk(mu_);
                if (tabs_.size() >= cfg_.max_tabs || rss_limit_reached(cfg_)) {
                  ir.ok = false;
                  ir.error = "retained tab limit reached";
                } else {
                  new_entry->id = new_tab_id_locked();
                  new_entry->session_id = sid;
                  new_entry->tab = tab;
                  new_entry->prev_snapshot = DiffEngine::capture_snapshot(tab->current_doc());
                  new_entry->last_active_ms = now_ms();
                  tabs_[new_entry->id] = new_entry;
                  ir.tab_id = new_entry->id;
                }
              }
            }
            tab.reset();
          }
        }
        ir.elapsed_ms = std::chrono::duration<double, std::milli>(
                            std::chrono::steady_clock::now() - item_t0)
                            .count();
        record_item(std::move(ir), task.orig_idx, sh);
      };

      if (tasks.size() == 1 || eff_concurrency == 1) {
        for (const auto& task : tasks) process_task(task, js_rt_for_workers);
      } else {
        std::string bc_dir_copy;
        if (js_rt_for_workers) {
          std::lock_guard<std::recursive_mutex> lk(js_rt_for_workers->mutex());
          bc_dir_copy = js_rt_for_workers->bytecode_cache_dir();
        }
        const size_t num_hosts = std::max<size_t>(1, host_to_idx.size());
        std::vector<std::deque<TaskItem>> host_queues(num_hosts);
        for (auto& t : tasks) host_queues[t.host_idx].push_back(std::move(t));
        std::vector<size_t> host_active(num_hosts, 0);
        std::vector<uint8_t> host_in_runnable(num_hosts, 0);
        std::deque<size_t> runnable_hosts;
        size_t remaining_tasks = tasks.size();
        for (size_t h = 0; h < num_hosts; ++h) {
          if (!host_queues[h].empty()) {
            runnable_hosts.push_back(h);
            host_in_runnable[h] = 1;
          }
        }
        std::mutex sched_mu;
        std::condition_variable sched_cv;
        const size_t num_workers =
            std::min<size_t>(static_cast<size_t>(std::min(eff_concurrency, 32)), remaining_tasks);
        std::vector<WorkerThread> workers;
        workers.reserve(num_workers);
        for (size_t w = 0; w < num_workers; ++w) {
          workers.emplace_back([&, token = request_stop]() {
            RequestScope scope(token);
            std::shared_ptr<SharedJsRuntime> worker_rt;
            if (js_rt_for_workers) {
              worker_rt = (num_workers == 1)
                              ? js_rt_for_workers
                              : std::make_shared<SharedJsRuntime>(cfg_.js_stack_limit_bytes);
              if (num_workers > 1 && !bc_dir_copy.empty()) {
                worker_rt->set_bytecode_cache_dir(bc_dir_copy);
              }
            }
            while (true) {
              TaskItem task;
              size_t h = 0;
              {
                std::unique_lock<std::mutex> slk(sched_mu);
                sched_cv.wait(slk, [&]() { return !runnable_hosts.empty() || remaining_tasks == 0; });
                if (runnable_hosts.empty() && remaining_tasks == 0) break;
                h = runnable_hosts.front();
                runnable_hosts.pop_front();
                host_in_runnable[h] = 0;
                task = std::move(host_queues[h].front());
                host_queues[h].pop_front();
                ++host_active[h];
                --remaining_tasks;
                if (!host_queues[h].empty() && host_active[h] < eff_max_per_host) {
                  runnable_hosts.push_back(h);
                  host_in_runnable[h] = 1;
                }
                if (remaining_tasks == 0) sched_cv.notify_all();
              }
              process_task(task, worker_rt);
              {
                std::lock_guard<std::mutex> slk(sched_mu);
                --host_active[h];
                if (!host_queues[h].empty() && host_active[h] < eff_max_per_host &&
                    !host_in_runnable[h]) {
                  runnable_hosts.push_back(h);
                  host_in_runnable[h] = 1;
                  sched_cv.notify_one();
                }
              }
            }
          });
        }
        for (auto& th : workers) th.join();
      }
    }

    if (out_file.is_open()) {
      out_file.flush();
      if (!out_file.good()) { fail("failed while writing output_path: " + opts.output_path); break; }
    }
    if (rss_limit_reached(cfg_)) { fail("process RSS limit reached"); break; }
    peak_rss = std::max(peak_rss, read_self_rss_kb());
    trim_process_heap();
    fill_chunk();
    out.hosts_contacted = distinct_hosts.size();
  }
  if (cancelled()) fail("cancelled");
  simhash_index.clear();
  std::unordered_set<uint64_t>().swap(seen_hashes);
  std::unordered_set<uint64_t>().swap(done_hashes);
  std::unordered_set<uint64_t>().swap(distinct_hosts);

  if (out_file.is_open()) {
    out_file.flush();
    out_file.close();
    if (!out_file.good()) {
      out.ok = false;
      out.error = "failed while writing output_path: " + opts.output_path;
    } else {
      std::error_code ec;
      auto sz = std::filesystem::file_size(opts.output_path, ec);
      if (!ec) out.output_bytes = static_cast<size_t>(sz);
    }
  }

  if (!streaming_mode) {
    out.items.reserve(ordered_items.size());
    for (auto& it : ordered_items) {
      if (!it.url.empty()) out.items.push_back(std::move(it));
    }
  } else {
    out.items = std::move(top_items);
  }

  if (!opts.keep_tabs) {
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
    trim_process_heap();
  }

  out.total_elapsed_ms = std::chrono::duration<double, std::milli>(
                             std::chrono::steady_clock::now() - t0)
                             .count();
  size_t processed_total = out.urls_succeeded + out.urls_failed;
  if (out.total_elapsed_ms > 0.0 && processed_total > 0) {
    out.urls_per_sec = static_cast<double>(processed_total) * 1000.0 / out.total_elapsed_ms;
  }
  out.peak_rss_kb = std::max(peak_rss, read_self_rss_kb());

  if (out.urls_succeeded == 0 &&
      !((out.urls_skipped_resume > 0 || out.urls_skipped_robots > 0) && processed_total == 0)) {
    out.ok = false;
    if (out.error.empty()) {
      out.error = "all " + std::to_string(processed_total) + " research source(s) failed";
    }
  }

  std::ostringstream oss;
  if (!streaming_mode) {
    oss << "[research sources=" << out.items.size() << " ok=" << out.urls_succeeded
        << " mode=" << out.engine_mode
        << " elapsed=" << static_cast<int>(out.total_elapsed_ms) << "ms]\n\n";
  } else {
    oss << "[research requested=" << out.urls_requested
        << " unique=" << out.urls_unique;
    if (out.urls_skipped_resume > 0) oss << " skipped_resume=" << out.urls_skipped_resume;
    if (out.urls_skipped_robots > 0) oss << " skipped_robots=" << out.urls_skipped_robots;
    if (out.urls_deduped_content > 0) oss << " deduped_content=" << out.urls_deduped_content;
    oss << " ok=" << out.urls_succeeded
        << " failed=" << out.urls_failed
        << " blocked=" << out.urls_blocked
        << " hosts=" << out.hosts_contacted
        << " mode=" << out.engine_mode
        << " fast=" << out.fast_extracted_count;
    if (out.hybrid_hydrated_count > 0) oss << " hybrid_hydrated=" << out.hybrid_hydrated_count;
    if (out.cache_hits_304 > 0) oss << " cache_304=" << out.cache_hits_304;
    if (out.h2_multiplexed_requests > 0) oss << " h2=" << out.h2_multiplexed_requests;
    oss << " elapsed=" << static_cast<int>(out.total_elapsed_ms) << "ms"
        << " rate=" << std::fixed << std::setprecision(1) << out.urls_per_sec << "/s"
        << " peak_rss=" << std::setprecision(1) << (out.peak_rss_kb / 1024.0) << "MB";
    if (!out.output_path.empty()) {
      oss << " saved=" << out.output_path << " (" << out.output_bytes << "B " << out.output_format << ")";
    }
    oss << "]\n\n";
    if (has_query) {
      oss << "Top " << out.items.size() << " matches for query=\"" << query_copy << "\":\n\n";
    } else if (out.urls_unique > out.items.size()) {
      oss << "Showing " << out.items.size() << " of " << out.urls_unique << " unique sources:\n\n";
    }
  }

  if (std::any_of(out.items.begin(), out.items.end(),
                  [](const auto& ir) { return ir.ok && ir.css_not_checked; })) {
    oss << kCssNotCheckedNotice << "\n\n";
  }

  const size_t max_chars = static_cast<size_t>(total_budget) * 4;
  for (size_t i = 0; i < out.items.size(); ++i) {
    const auto& ir = out.items[i];
    std::ostringstream sec;
    sec << "=== Source " << (i + 1) << "/" << out.items.size() << ": " << ir.url;
    if (!ir.tab_id.empty()) sec << " [tab:" << ir.tab_id << "]";
    if (has_query && ir.relevance_score > 0.0) {
      sec << " [score:" << std::fixed << std::setprecision(2) << ir.relevance_score << "]";
    }
    sec << " (" << static_cast<int>(ir.elapsed_ms) << "ms) ===\n";
    if (!ir.ok) {
      sec << "ERROR: " << ir.error << "\n\n";
    } else {
      sec << ir.content << "\n\n";
    }
    std::string piece = sec.str();
    if (streaming_mode && oss.tellp() > 0 &&
        static_cast<size_t>(oss.tellp()) + piece.size() > max_chars + 1024) {
      oss << "... (remaining inline output omitted to respect token budget";
      if (!out.output_path.empty()) oss << "; full dataset saved to " << out.output_path;
      oss << ")\n";
      break;
    }
    oss << piece;
  }
  out.combined_content = oss.str();
  out.total_est_tokens = AgentDomCompiler::estimate_tokens(out.combined_content);
  return out;
}

}  // namespace aib
