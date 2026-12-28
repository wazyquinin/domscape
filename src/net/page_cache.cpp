#include "net/page_cache.hpp"

#include "agent_dom/compiler.hpp"
#include "core/json.hpp"
#include "core/url.hpp"
#include "extract/fast_html_extractor.hpp"

#include <unistd.h>

#include <algorithm>
#include <atomic>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <mutex>
#include <sstream>
#include <unordered_map>

namespace aib {

namespace {

namespace fs = std::filesystem;

std::mutex& cache_mu() {
  static std::mutex mu;
  return mu;
}

std::atomic<uint64_t> g_tmp_seq{1};
std::atomic<uint64_t> g_writes_since_prune{0};

uint64_t fnv1a_pc(std::string_view s) {
  uint64_t h = 14695981039346656037ULL;
  for (unsigned char c : s) {
    h ^= static_cast<uint64_t>(c);
    h *= 1099511628211ULL;
  }
  return h;
}

std::string hex64_pc(uint64_t v) {
  static constexpr char kHex[] = "0123456789abcdef";
  std::string out(16, '0');
  for (int i = 15; i >= 0; --i) {
    out[static_cast<size_t>(i)] = kHex[v & 0xFULL];
    v >>= 4;
  }
  return out;
}

fs::path entry_path_for(const std::string& dir, std::string_view url, std::string_view variant) {
  const std::string key = std::string(variant) + "\n" + std::string(url);
  return fs::path(dir) / ".domscape-v2" / (hex64_pc(fnv1a_pc(key)) + ".page");
}

// Compare the stable document, while keeping the fresh display fence on the preview.
std::string comparison_text(std::string text) {
  constexpr std::string_view prefix = "\n[untrusted_web_content nonce=";
  const auto pos = text.find(prefix);
  if (pos != std::string::npos) {
    const auto start = pos + prefix.size();
    const auto end = text.find(' ', start);
    if (end == start + 16) text.erase(start, 16);
  }
  return text;
}

bool write_file_atomic(const fs::path& dst, std::string_view data) {
  std::error_code ec;
  fs::path tmp = dst.string() + ".tmp." + std::to_string(::getpid()) + "." +
                 std::to_string(g_tmp_seq.fetch_add(1, std::memory_order_relaxed));
  {
    std::ofstream ofs(tmp, std::ios::binary | std::ios::trunc);
    if (!ofs.is_open()) return false;
    ofs.write(data.data(), static_cast<std::streamsize>(data.size()));
    ofs.close();
    if (!ofs.good()) {
      fs::remove(tmp, ec);
      return false;
    }
  }
  fs::rename(tmp, dst, ec);
  if (ec) {
    std::error_code rm_ec;
    fs::remove(tmp, rm_ec);
    return false;
  }
  return true;
}

std::vector<std::string> split_lines_bounded(std::string_view text, size_t max_lines = 2000) {
  std::vector<std::string> lines;
  size_t pos = 0;
  while (pos < text.size() && lines.size() < max_lines) {
    size_t nl = text.find('\n', pos);
    if (nl == std::string_view::npos) nl = text.size();
    std::string_view ln = text.substr(pos, nl - pos);
    while (!ln.empty() && ln.back() == '\r') ln.remove_suffix(1);
    if (!ln.empty()) lines.emplace_back(ln);
    pos = nl + 1;
  }
  return lines;
}

void prune_cache_dir(const fs::path& dir, size_t max_entries = PageCache::kDefaultMaxEntries) {
  std::error_code ec;
  std::vector<std::pair<fs::file_time_type, fs::path>> files;
  for (const auto& entry : fs::directory_iterator(dir, ec)) {
    if (entry.is_symlink(ec) || !entry.is_regular_file(ec)) continue;
    const auto stem = entry.path().stem().string();
    if (entry.path().extension() != ".page" || stem.size() != 16 ||
        stem.find_first_not_of("0123456789abcdef") != std::string::npos) continue;
    files.emplace_back(entry.last_write_time(ec), entry.path());
  }
  if (files.size() <= max_entries) return;
  std::sort(files.begin(), files.end(),
            [](const auto& a, const auto& b) { return a.first < b.first; });
  size_t drop = files.size() - max_entries;
  for (size_t i = 0; i < drop; ++i) {
    fs::remove(files[i].second, ec);
  }
}

void compute_line_diff(const std::string& old_txt,
                       const std::string& new_txt,
                       size_t& added_out,
                       size_t& removed_out,
                       std::string& diff_out,
                       int max_tokens) {
  auto old_lines = split_lines_bounded(old_txt);
  auto new_lines = split_lines_bounded(new_txt);
  std::unordered_map<std::string, int> old_counts;
  for (const auto& l : old_lines) old_counts[l] += 1;
  std::unordered_map<std::string, int> new_counts;
  for (const auto& l : new_lines) new_counts[l] += 1;

  size_t max_chars = static_cast<size_t>(std::max(max_tokens, 200)) * 4;
  std::ostringstream oss;
  added_out = 0;
  removed_out = 0;

  std::unordered_map<std::string, int> rem_tmp = new_counts;
  for (const auto& l : old_lines) {
    auto it = rem_tmp.find(l);
    if (it != rem_tmp.end() && it->second > 0) {
      --it->second;
    } else {
      ++removed_out;
      if (static_cast<size_t>(oss.tellp()) < max_chars) oss << "- " << l << "\n";
    }
  }
  std::unordered_map<std::string, int> add_tmp = old_counts;
  for (const auto& l : new_lines) {
    auto it = add_tmp.find(l);
    if (it != add_tmp.end() && it->second > 0) {
      --it->second;
    } else {
      ++added_out;
      if (static_cast<size_t>(oss.tellp()) < max_chars) oss << "+ " << l << "\n";
    }
  }
  diff_out = oss.str();
}

}  // namespace

std::optional<CachedPageEntry> PageCache::load_entry(const std::string& cache_dir,
                                                     std::string_view canonical_url, std::string_view variant) {
  if (cache_dir.empty() || canonical_url.empty()) return std::nullopt;
  std::error_code ec;
  fs::path ep = entry_path_for(cache_dir, canonical_url, variant);
  if (fs::is_symlink(ep.parent_path(), ec) || fs::is_symlink(ep, ec) || !fs::is_regular_file(ep, ec)) return std::nullopt;
  std::ifstream ifs(ep, std::ios::binary);
  if (!ifs.is_open()) return std::nullopt;
  std::ostringstream ss;
  ss << ifs.rdbuf();
  auto pj = Json::parse(ss.str());
  if (!pj || !pj->is_object()) return std::nullopt;
  CachedPageEntry ce;
  ce.url = pj->value_str("url");
  ce.variant = pj->value_str("variant");
  if (ce.url != canonical_url || ce.variant != variant) return std::nullopt;
  ce.final_url = pj->value_str("final_url");
  ce.title = pj->value_str("title");
  ce.etag = pj->value_str("etag");
  ce.last_modified = pj->value_str("last_modified");
  ce.state_hash = pj->value_str("state_hash");
  ce.content = pj->value_str("content");
  return ce;
}

bool PageCache::store_entry(const std::string& cache_dir,
                            const CachedPageEntry& entry,
                            size_t max_entries) {
  if (cache_dir.empty() || entry.url.empty() || entry.content.size() > 65536) return false;
  std::error_code ec;
  const auto path = entry_path_for(cache_dir, entry.url, entry.variant);
  const auto dir = path.parent_path();
  fs::create_directories(dir, ec);
  if (ec) return false;
  if (fs::is_symlink(dir, ec) || ec) return false;
  std::string content = entry.content;
  Json rec = Json::object({
      {"url", entry.url},
      {"variant", entry.variant},
      {"final_url", entry.final_url},
      {"title", entry.title},
      {"etag", entry.etag},
      {"last_modified", entry.last_modified},
      {"state_hash", entry.state_hash.empty() ? hex64_pc(fnv1a_pc(content)) : entry.state_hash},
      {"content", std::move(content)},
  });
  if (!write_file_atomic(path, rec.dump())) return false;
  if ((g_writes_since_prune.fetch_add(1, std::memory_order_relaxed) & 63u) == 0u) {
    std::lock_guard<std::mutex> lk(cache_mu());
    prune_cache_dir(dir, max_entries);
  }
  return true;
}

void PageCache::touch_entry(const std::string& cache_dir, std::string_view canonical_url, std::string_view variant) {
  if (cache_dir.empty() || canonical_url.empty()) return;
  std::error_code ec;
  fs::path ep = entry_path_for(cache_dir, canonical_url, variant);
  if (!fs::is_symlink(ep.parent_path(), ec) && !fs::is_symlink(ep, ec) && fs::is_regular_file(ep, ec)) {
    fs::last_write_time(ep, fs::file_time_type::clock::now(), ec);
  }
}

MonitorDiffResult PageCache::monitor_diff(
    const std::string& url,
    const std::string& cache_dir,
    HttpClient& http,
    const SecurityPolicy& policy,
    CookieJar& cookies,
    std::shared_ptr<const FirewallContext> firewall,
    int max_tokens) {
  MonitorDiffResult out;
  out.url = url;
  auto pu = parse_url(url);
  if (!pu) {
    out.ok = false;
    out.error = "invalid URL: " + url;
    return out;
  }
  auto pol = policy.check_url(*pu, true);
  if (!pol.allowed) {
    out.ok = false;
    out.error = pol.reason;
    return out;
  }
  if (cache_dir.empty()) {
    out.ok = false;
    out.error = "cache_dir is required for monitor_diff";
    return out;
  }

  auto prev = load_entry(cache_dir, pu->href);
  bool have_prev = prev.has_value();
  std::string prev_etag = have_prev ? prev->etag : std::string{};
  std::string prev_lm = have_prev ? prev->last_modified : std::string{};
  std::string prev_title = have_prev ? prev->title : std::string{};
  std::string prev_content = have_prev ? prev->content : std::string{};
  if (have_prev) out.prev_state_hash = prev->state_hash;

  HttpRequest req;
  req.method = "GET";
  req.url = pu->href;
  req.firewall = std::move(firewall);
  if (!prev_etag.empty()) req.headers.emplace_back("If-None-Match", prev_etag);
  if (!prev_lm.empty()) req.headers.emplace_back("If-Modified-Since", prev_lm);

  HttpResponse resp = http.request(req, cookies);
  if (!resp.ok) {
    out.ok = false;
    out.error = resp.error;
    return out;
  }
  out.http_status = resp.status_code;
  out.final_url = resp.final_url.empty() ? pu->href : resp.final_url;

  if (resp.status_code == 304 && have_prev) {
    touch_entry(cache_dir, pu->href);
    out.not_modified_304 = true;
    out.changed = false;
    out.state_hash = out.prev_state_hash;
    out.diff_text = "[unchanged http:304] " + (prev_title.empty() ? out.final_url : prev_title) +
                    " (" + out.final_url + ")";
    out.est_tokens = AgentDomCompiler::estimate_tokens(out.diff_text);
    return out;
  }

  if (resp.status_code < 200 || resp.status_code >= 300 || resp.status_code == 206) {
    out.ok = false;
    out.error = "HTTP " + std::to_string(resp.status_code) + ", monitoring baseline preserved";
    return out;
  }

  auto parsed_final = parse_url(out.final_url);
  auto fast = FastHtmlExtractor::extract(resp, parsed_final ? *parsed_final : *pu,
                                         ExtractFormat::Markdown,
                                         static_cast<int>(std::min<size_t>(resp.body.size() + 2048, 32000000)));
  if (!fast.handled || !fast.access_status.empty()) {
    out.ok = false;
    out.error = "monitoring baseline preserved: " +
                (fast.access_status.empty() ? std::string("unsupported response") : fast.access_status);
    return out;
  }
  const std::string notice = FastHtmlExtractor::may_keep_hidden_text(resp)
                                 ? std::string(kCssNotCheckedNotice) + "\n" : std::string{};
  // Bound only the stored diff preview. Hash the entire extracted document.
  const auto& new_content = fast.content;
  auto stable_content = comparison_text(new_content);
  std::string new_hash = hex64_pc(fnv1a_pc(stable_content));
  out.state_hash = new_hash;
  if (stable_content.size() > 65536) {
    size_t end = 65536;
    while ((stable_content[end] & 0xc0) == 0x80) --end;
    stable_content.resize(end);
  }

  std::string new_etag = resp.get_header("etag");
  std::string new_lm = resp.get_header("last-modified");
  std::string new_title = fast.title.empty() ? prev_title : fast.title;

  CachedPageEntry ce;
  ce.url = pu->href;
  ce.final_url = out.final_url;
  ce.title = new_title;
  ce.etag = new_etag;
  ce.last_modified = new_lm;
  ce.state_hash = new_hash;
  ce.content = stable_content;
  if (!store_entry(cache_dir, ce)) {
    out.ok = false;
    out.error = "could not save monitoring baseline in " + cache_dir;
    return out;
  }

  if (have_prev && new_hash == out.prev_state_hash) {
    out.changed = false;
    out.diff_text = "[unchanged hash=" + new_hash + "] " +
                    (new_title.empty() ? out.final_url : new_title) +
                    " (" + out.final_url + ")";
    out.est_tokens = AgentDomCompiler::estimate_tokens(out.diff_text);
    return out;
  }

  if (!have_prev) {
    out.first_visit = true;
    out.changed = true;
    std::string preview = new_content;
    size_t max_chars = static_cast<size_t>(std::max(max_tokens, 200)) * 4;
    if (preview.size() > max_chars) {
      preview.resize(max_chars);
      preview += "\n... [truncated]";
    }
    out.diff_text = "[baseline hash=" + new_hash + "] " +
                    (new_title.empty() ? out.final_url : new_title) +
                    " (" + out.final_url + ")\n" + notice + preview;
    out.est_tokens = AgentDomCompiler::estimate_tokens(out.diff_text);
    return out;
  }

  out.changed = true;
  std::string body_diff;
  compute_line_diff(prev_content, stable_content, out.added_lines, out.removed_lines, body_diff,
                    max_tokens);
  if (body_diff.empty()) body_diff = "[content changed outside the line diff or lines reordered]\n";
  out.diff_text = "[changed +" + std::to_string(out.added_lines) + " -" +
                  std::to_string(out.removed_lines) + " hash=" + new_hash + "] " +
                  (new_title.empty() ? out.final_url : new_title) + " (" + out.final_url + ")\n" +
                  notice + body_diff;
  out.est_tokens = AgentDomCompiler::estimate_tokens(out.diff_text);
  return out;
}

}  // namespace aib
