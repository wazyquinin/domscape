#include "extract/fast_html_extractor.hpp"
#include "extract/media_inspector.hpp"
#include "extract/pdf_extractor.hpp"

#include "agent_dom/compiler.hpp"
#include "core/security.hpp"

#include <algorithm>
#include <bit>
#include <cctype>
#include <cmath>
#include <sstream>
#include <unordered_set>

namespace aib {

namespace {

std::string to_lower_e(std::string_view s) {
  std::string out(s);
  std::transform(out.begin(), out.end(), out.begin(),
                 [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
  return out;
}

std::string_view trim_e(std::string_view s) {
  while (!s.empty() && std::isspace(static_cast<unsigned char>(s.front()))) s.remove_prefix(1);
  while (!s.empty() && std::isspace(static_cast<unsigned char>(s.back()))) s.remove_suffix(1);
  return s;
}

void append_utf8(std::string& out, uint32_t cp) {
  if (cp <= 0x7F) {
    out.push_back(static_cast<char>(cp));
  } else if (cp <= 0x7FF) {
    out.push_back(static_cast<char>(0xC0 | (cp >> 6)));
    out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
  } else if (cp <= 0xFFFF) {
    out.push_back(static_cast<char>(0xE0 | (cp >> 12)));
    out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
    out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
  } else if (cp <= 0x10FFFF) {
    out.push_back(static_cast<char>(0xF0 | (cp >> 18)));
    out.push_back(static_cast<char>(0x80 | ((cp >> 12) & 0x3F)));
    out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
    out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
  }
}

std::string decode_entities(std::string_view in) {
  if (in.find('&') == std::string_view::npos) return std::string(in);
  std::string out;
  out.reserve(in.size());
  for (size_t i = 0; i < in.size(); ++i) {
    if (in[i] != '&') {
      out.push_back(in[i]);
      continue;
    }
    size_t semi = in.find(';', i + 1);
    if (semi == std::string_view::npos || semi - i > 12) {
      out.push_back('&');
      continue;
    }
    std::string_view ent = in.substr(i + 1, semi - i - 1);
    if (ent == "amp") out.push_back('&');
    else if (ent == "lt") out.push_back('<');
    else if (ent == "gt") out.push_back('>');
    else if (ent == "quot") out.push_back('"');
    else if (ent == "apos" || ent == "#39" || ent == "#x27" || ent == "#X27") out.push_back('\'');
    else if (ent == "nbsp" || ent == "#160") out.push_back(' ');
    else if (ent == "mdash" || ent == "#8212") out += "\xE2\x80\x94";
    else if (ent == "ndash" || ent == "#8211") out += "\xE2\x80\x93";
    else if (ent == "hellip" || ent == "#8230") out += "\xE2\x80\xA6";
    else if (ent == "copy") out += "\xC2\xA9";
    else if (ent.size() >= 2 && ent[0] == '#') {
      uint32_t cp = 0;
      bool valid = true;
      if (ent[1] == 'x' || ent[1] == 'X') {
        if (ent.size() == 2) valid = false;
        for (size_t k = 2; k < ent.size() && valid; ++k) {
          char c = ent[k];
          cp <<= 4;
          if (c >= '0' && c <= '9') cp |= static_cast<uint32_t>(c - '0');
          else if (c >= 'a' && c <= 'f') cp |= static_cast<uint32_t>(c - 'a' + 10);
          else if (c >= 'A' && c <= 'F') cp |= static_cast<uint32_t>(c - 'A' + 10);
          else valid = false;
        }
      } else {
        for (size_t k = 1; k < ent.size() && valid; ++k) {
          char c = ent[k];
          if (c >= '0' && c <= '9') cp = cp * 10 + static_cast<uint32_t>(c - '0');
          else valid = false;
        }
      }
      if (valid && cp > 0 && cp <= 0x10FFFF) append_utf8(out, cp);
      else out.append(in.data() + i, semi - i + 1);
    } else {
      out.append(in.data() + i, semi - i + 1);
    }
    i = semi;
  }
  return out;
}

uint64_t fnv1a_64(std::string_view s) {
  uint64_t h = 14695981039346656037ULL;
  for (unsigned char c : s) {
    h ^= static_cast<uint64_t>(c);
    h *= 1099511628211ULL;
  }
  return h;
}

std::string_view get_attr_value(std::string_view attrs, std::string_view key_lc) {
  size_t i = 0;
  while (i < attrs.size()) {
    while (i < attrs.size() && std::isspace(static_cast<unsigned char>(attrs[i]))) ++i;
    size_t k0 = i;
    while (i < attrs.size() && !std::isspace(static_cast<unsigned char>(attrs[i])) &&
           attrs[i] != '=' && attrs[i] != '/') {
      ++i;
    }
    if (i == k0) {
      ++i;
      continue;
    }
    std::string_view name = attrs.substr(k0, i - k0);
    while (i < attrs.size() && std::isspace(static_cast<unsigned char>(attrs[i]))) ++i;
    std::string_view val;
    if (i < attrs.size() && attrs[i] == '=') {
      ++i;
      while (i < attrs.size() && std::isspace(static_cast<unsigned char>(attrs[i]))) ++i;
      if (i < attrs.size() && (attrs[i] == '"' || attrs[i] == '\'')) {
        char q = attrs[i++];
        size_t v0 = i;
        while (i < attrs.size() && attrs[i] != q) ++i;
        val = attrs.substr(v0, i - v0);
        if (i < attrs.size()) ++i;
      } else {
        size_t v0 = i;
        while (i < attrs.size() && !std::isspace(static_cast<unsigned char>(attrs[i]))) ++i;
        val = attrs.substr(v0, i - v0);
      }
    }
    if (name.size() == key_lc.size()) {
      bool eq = true;
      for (size_t k = 0; k < name.size(); ++k) {
        if (std::tolower(static_cast<unsigned char>(name[k])) !=
            static_cast<unsigned char>(key_lc[k])) {
          eq = false;
          break;
        }
      }
      if (eq) return val;
    }
  }
  return {};
}

bool has_bool_attr(std::string_view attrs, std::string_view key_lc) {
  size_t i = 0;
  while (i < attrs.size()) {
    while (i < attrs.size() && std::isspace(static_cast<unsigned char>(attrs[i]))) ++i;
    size_t k0 = i;
    while (i < attrs.size() && !std::isspace(static_cast<unsigned char>(attrs[i])) &&
           attrs[i] != '=' && attrs[i] != '/') {
      ++i;
    }
    if (i == k0) {
      ++i;
      continue;
    }
    std::string_view name = attrs.substr(k0, i - k0);
    while (i < attrs.size() && std::isspace(static_cast<unsigned char>(attrs[i]))) ++i;
    if (i < attrs.size() && attrs[i] == '=') {
      ++i;
      while (i < attrs.size() && std::isspace(static_cast<unsigned char>(attrs[i]))) ++i;
      if (i < attrs.size() && (attrs[i] == '"' || attrs[i] == '\'')) {
        char q = attrs[i++];
        while (i < attrs.size() && attrs[i] != q) ++i;
        if (i < attrs.size()) ++i;
      } else {
        while (i < attrs.size() && !std::isspace(static_cast<unsigned char>(attrs[i]))) ++i;
      }
    }
    if (name.size() == key_lc.size()) {
      bool eq = true;
      for (size_t k = 0; k < name.size(); ++k) {
        if (std::tolower(static_cast<unsigned char>(name[k])) !=
            static_cast<unsigned char>(key_lc[k])) {
          eq = false;
          break;
        }
      }
      if (eq) return true;
    }
  }
  return false;
}

bool style_decl_hides(std::string_view decl) {
  char stack_buf[256];
  std::string heap_buf;
  std::string_view compact;
  if (decl.size() <= sizeof(stack_buf)) {
    size_t out_n = 0;
    for (unsigned char c : decl) {
      if (!std::isspace(c)) stack_buf[out_n++] = static_cast<char>(std::tolower(c));
    }
    compact = std::string_view(stack_buf, out_n);
  } else {
    heap_buf.reserve(decl.size());
    for (unsigned char c : decl) {
      if (!std::isspace(c)) heap_buf.push_back(static_cast<char>(std::tolower(c)));
    }
    compact = heap_buf;
  }

  if (compact.find("display:none") != std::string_view::npos ||
      compact.find("visibility:hidden") != std::string_view::npos ||
      compact.find("visibility:collapse") != std::string_view::npos ||
      compact.find("color:transparent") != std::string_view::npos ||
      compact.find("opacity:0;") != std::string_view::npos ||
      compact.ends_with("opacity:0") ||
      compact.find("clip:rect(0,0") != std::string_view::npos ||
      compact.find("clip:rect(0px,0px") != std::string_view::npos ||
      compact.find("text-indent:-99") != std::string_view::npos ||
      compact.find("left:-99") != std::string_view::npos ||
      compact.find("top:-99") != std::string_view::npos ||
      compact.find("transform:scale(0)") != std::string_view::npos ||
      compact.find("transform:scale(0,") != std::string_view::npos) {
    return true;
  }
  size_t fp = compact.find("font-size:");
  while (fp != std::string_view::npos) {
    std::string_view rest = compact.substr(fp + 10);
    if (rest == "0" || rest.starts_with("0;") || rest.starts_with("0!") ||
        rest.starts_with("0px") || rest.starts_with("0em") || rest.starts_with("0rem") ||
        rest.starts_with("0pt") || rest.starts_with("0%") ||
        rest.starts_with("1px;") || rest.starts_with("1px!") || rest == "1px") {
      return true;
    }
    fp = compact.find("font-size:", fp + 10);
  }
  return false;
}

void collect_inline_hidden_selectors(std::string_view css,
                                     std::unordered_set<std::string>& hidden_classes,
                                     std::unordered_set<std::string>& hidden_ids) {
  size_t pos = 0;
  while (pos < css.size()) {
    size_t ob = css.find('{', pos);
    if (ob == std::string_view::npos) break;
    size_t cb = css.find('}', ob + 1);
    if (cb == std::string_view::npos) break;
    std::string_view sel_list = css.substr(pos, ob - pos);
    std::string_view body = css.substr(ob + 1, cb - ob - 1);
    pos = cb + 1;
    if (!style_decl_hides(body)) continue;

    size_t sp = 0;
    while (sp < sel_list.size()) {
      size_t cm = sel_list.find(',', sp);
      if (cm == std::string_view::npos) cm = sel_list.size();
      std::string_view sel = trim_e(sel_list.substr(sp, cm - sp));
      sp = cm + 1;
      if (sel.size() >= 2 && sel.find(' ') == std::string_view::npos &&
          sel.find(':') == std::string_view::npos && sel.find('>') == std::string_view::npos) {
        if (sel[0] == '.') hidden_classes.insert(to_lower_e(sel.substr(1)));
        else if (sel[0] == '#') hidden_ids.insert(to_lower_e(sel.substr(1)));
      }
    }
  }
}

bool is_void_tag(std::string_view t) {
  return t == "area" || t == "base" || t == "br" || t == "col" || t == "embed" ||
         t == "hr" || t == "img" || t == "input" || t == "link" || t == "meta" ||
         t == "param" || t == "source" || t == "track" || t == "wbr";
}

bool is_login_redirect_url(const ParsedUrl& url, const std::vector<std::string>& redirect_chain) {
  if (redirect_chain.empty()) return false;
  std::string p = to_lower_e(url.path);
  std::string h = to_lower_e(url.host);
  if (p.find("/login") != std::string::npos || p.find("/signin") != std::string::npos ||
      p.find("/sign-in") != std::string::npos || p.find("/cdn-cgi/access/login") != std::string::npos ||
      p.find("/auth/login") != std::string::npos || h.find("cloudflareaccess.com") != std::string::npos) {
    return true;
  }
  return false;
}

std::string detect_access_wall(int http_status,
                               const ParsedUrl& url,
                               const std::vector<std::string>& redirect_chain,
                               std::string_view title,
                               std::string_view body_lc,
                               size_t raw_body_size) {
  if (is_login_redirect_url(url, redirect_chain)) return "login_required";
  if (http_status == 429) return "rate_limited";
  if (http_status == 401) return "login_required";
  if (http_status == 403) {
    if (body_lc.find("captcha") != std::string_view::npos ||
        body_lc.find("turnstile") != std::string_view::npos) {
      return "captcha";
    }
    return "blocked";
  }
  if (http_status >= 500) return "http_error";
  std::string t_lc = to_lower_e(title);
  if (http_status == 200) {
    if ((t_lc == "just a moment..." || t_lc.find("attention required") != std::string::npos) &&
        (body_lc.find("cf-browser-verification") != std::string_view::npos ||
         body_lc.find("__cf_chl_") != std::string_view::npos ||
         body_lc.find("cloudflare") != std::string_view::npos)) {
      return "blocked";
    }
    std::string h_lc = to_lower_e(url.host);
    if ((h_lc == "reddit.com" || h_lc.ends_with(".reddit.com")) && t_lc == "reddit" &&
        raw_body_size < 16384 &&
        body_lc.find("shreddit-post") == std::string_view::npos &&
        body_lc.find("thing id=") == std::string_view::npos) {
      return "blocked";
    }
  }
  return {};
}

bool has_rich_platform_marker(std::string_view host_lc, std::string_view body) {
  if (host_lc.find("youtube.com") != std::string_view::npos ||
      host_lc.find("youtu.be") != std::string_view::npos) {
    return true;
  }
  if (host_lc.find("github.com") != std::string_view::npos ||
      host_lc.find("reddit.com") != std::string_view::npos ||
      host_lc == "news.ycombinator.com" ||
      host_lc.find("wikipedia.org") != std::string_view::npos ||
      host_lc.find("bsky.app") != std::string_view::npos) {
    return true;
  }
  if (body.find("ytInitialPlayerResponse") != std::string_view::npos ||
      body.find("ytInitialData") != std::string_view::npos ||
      body.find("shreddit-post") != std::string_view::npos ||
      body.find("react-app.embeddedData") != std::string_view::npos ||
      body.find("id=\"hnmain\"") != std::string_view::npos ||
      body.find("class=\"athing\"") != std::string_view::npos ||
      body.find("class=\"fatitem\"") != std::string_view::npos ||
      body.find("mw-content-text") != std::string_view::npos ||
      body.find("application/ld+json") != std::string_view::npos) {
    return true;
  }
  return false;
}

void push_ws(std::string& out) {
  if (!out.empty() && out.back() != ' ' && out.back() != '\n') out.push_back(' ');
}

void push_nl(std::string& out, int count = 1) {
  if (out.empty()) return;
  while (!out.empty() && out.back() == ' ') out.pop_back();
  int existing = 0;
  for (auto it = out.rbegin(); it != out.rend() && *it == '\n'; ++it) ++existing;
  while (existing < count) {
    out.push_back('\n');
    ++existing;
  }
}

bool elem_matches_hidden_css(std::string_view attrs,
                             const std::unordered_set<std::string>& hidden_classes,
                             const std::unordered_set<std::string>& hidden_ids) {
  if (!hidden_classes.empty()) {
    std::string_view cls = get_attr_value(attrs, "class");
    if (!cls.empty()) {
      size_t i = 0;
      while (i < cls.size()) {
        while (i < cls.size() && std::isspace(static_cast<unsigned char>(cls[i]))) ++i;
        size_t s0 = i;
        while (i < cls.size() && !std::isspace(static_cast<unsigned char>(cls[i]))) ++i;
        if (i > s0 && hidden_classes.count(to_lower_e(cls.substr(s0, i - s0)))) return true;
      }
    }
  }
  if (!hidden_ids.empty()) {
    std::string_view id = get_attr_value(attrs, "id");
    if (!id.empty() && hidden_ids.count(to_lower_e(trim_e(id)))) return true;
  }
  return false;
}

}  // namespace

bool FastHtmlExtractor::may_keep_hidden_text(const HttpResponse& resp) {
  if (!to_lower_e(resp.content_type()).starts_with("text/html")) return false;
  const std::string& b = resp.body;
  for (size_t lt = b.find('<'); lt != std::string::npos; lt = b.find('<', lt + 1)) {
    if (to_lower_e(std::string_view(b).substr(lt + 1, 5)) == "style") return true;
    if (to_lower_e(std::string_view(b).substr(lt + 1, 4)) != "link") continue;
    const size_t gt = std::min(b.find('>', lt), b.size());
    if (to_lower_e(b.substr(lt, gt - lt)).find("stylesheet") != std::string::npos) return true;
  }
  return false;
}

uint64_t FastHtmlExtractor::compute_simhash(std::string_view text) {
  std::vector<std::string> words;
  words.reserve(64);
  std::string cur;
  for (unsigned char c : text) {
    if (std::isalnum(c)) {
      if (cur.size() < 32) cur.push_back(static_cast<char>(std::tolower(c)));
    } else if (!cur.empty()) {
      if (cur.size() >= 2) words.push_back(std::move(cur));
      cur.clear();
      if (words.size() >= 512) break;
    }
  }
  if (!cur.empty() && cur.size() >= 2 && words.size() < 512) words.push_back(std::move(cur));
  if (words.size() < 6) return 0;

  int32_t acc[64] = {};
  auto add_hash = [&](uint64_t h) {
    for (int b = 0; b < 64; ++b) {
      acc[b] += ((h >> b) & 1ULL) ? 1 : -1;
    }
  };
  for (size_t i = 0; i < words.size(); ++i) {
    add_hash(fnv1a_64(words[i]));
    if (i + 1 < words.size()) {
      std::string sh = words[i];
      sh.push_back(' ');
      sh += words[i + 1];
      add_hash(fnv1a_64(sh));
    }
  }
  uint64_t fp = 0;
  for (int b = 0; b < 64; ++b) {
    if (acc[b] > 0) fp |= (1ULL << b);
  }
  return fp;
}

int FastHtmlExtractor::hamming_distance(uint64_t a, uint64_t b) {
  return std::popcount(a ^ b);
}

std::string FastHtmlExtractor::extract_best_snippet(std::string_view query,
                                                    std::string_view content,
                                                    int max_tokens) {
  if (query.empty() || content.empty() || max_tokens <= 0) {
    return std::string(content);
  }
  size_t max_chars = static_cast<size_t>(max_tokens) * 4;
  if (content.size() <= max_chars) return std::string(content);

  std::string q_lc = to_lower_e(trim_e(query));
  std::vector<std::string> toks;
  std::string cur;
  for (unsigned char c : q_lc) {
    if (std::isalnum(c)) cur.push_back(static_cast<char>(c));
    else if (cur.size() >= 2) { toks.push_back(cur); cur.clear(); }
    else cur.clear();
  }
  if (cur.size() >= 2) toks.push_back(cur);
  if (toks.empty()) return std::string(content.substr(0, max_chars));

  struct LineScore {
    size_t idx = 0;
    double score = 0.0;
    std::string_view text;
  };
  std::vector<LineScore> scored;
  size_t pos = 0, idx = 0;
  while (pos < content.size()) {
    size_t nl = content.find('\n', pos);
    if (nl == std::string_view::npos) nl = content.size();
    std::string_view ln = trim_e(content.substr(pos, nl - pos));
    pos = nl + 1;
    if (ln.empty()) continue;
    std::string lc = to_lower_e(ln);
    double sc = 0.0;
    for (const auto& t : toks) {
      if (lc.find(t) != std::string::npos) sc += 2.0;
    }
    if (!q_lc.empty() && lc.find(q_lc) != std::string::npos) sc += 4.0;
    if (sc > 0.0) scored.push_back({idx, sc, ln});
    ++idx;
  }
  if (scored.empty()) return std::string(content.substr(0, max_chars));
  std::stable_sort(scored.begin(), scored.end(),
                   [](const LineScore& a, const LineScore& b) { return a.score > b.score; });

  std::vector<LineScore> picked;
  size_t used = 0;
  for (const auto& ls : scored) {
    if (used + ls.text.size() + 1 > max_chars && !picked.empty()) break;
    picked.push_back(ls);
    used += ls.text.size() + 1;
    if (used >= max_chars) break;
  }
  std::sort(picked.begin(), picked.end(),
            [](const LineScore& a, const LineScore& b) { return a.idx < b.idx; });
  std::string out;
  out.reserve(used);
  for (size_t i = 0; i < picked.size(); ++i) {
    if (i > 0) out.push_back('\n');
    out.append(picked[i].text.data(), picked[i].text.size());
  }
  return out;
}

FastExtractResult FastHtmlExtractor::extract(const HttpResponse& resp,
                                             const ParsedUrl& url,
                                             ExtractFormat format,
                                             int max_tokens) {
  FastExtractResult res;
  const int eff_tokens = max_tokens > 0 ? max_tokens : 800;
  const size_t max_chars = static_cast<size_t>(eff_tokens) * 4;
  std::string ct_lc = to_lower_e(resp.content_type());
  std::string host_lc = to_lower_e(url.host);

  const bool is_json = (ct_lc.find("application/json") != std::string::npos ||
                        ct_lc.find("+json") != std::string::npos);
  const bool is_feed = (ct_lc.find("application/rss") != std::string::npos ||
                        ct_lc.find("application/atom") != std::string::npos ||
                        ct_lc.find("text/xml") != std::string::npos ||
                        ct_lc.find("application/xml") != std::string::npos);
  const bool is_plain = (ct_lc.starts_with("text/plain") || ct_lc.starts_with("text/markdown") ||
                         ct_lc.starts_with("text/csv") || ct_lc.starts_with("text/x-"));

  // Direct PDF-to-Markdown/Text extraction (zero-bloat zlib + pdftotext fallback)
  if (PdfExtractor::is_pdf(resp.content_type(), resp.body)) {
    auto pdf = PdfExtractor::extract(resp.body, eff_tokens, url.href);
    res.title = pdf.title.empty() ? url.href : pdf.title;
    res.platform = "pdf";
    std::string body = pdf.ok ? (format == ExtractFormat::Text ? pdf.text : pdf.markdown)
                              : ("PDF extraction failed: " + pdf.error);
    size_t pdf_redacted = 0;
    std::vector<std::string> pdf_sigs;
    int pdf_score = 0;
    body = SecurityPolicy::quarantine_text(body, /*enabled=*/true, &pdf_redacted, &pdf_sigs, &pdf_score);
    if (pdf_redacted > 0) {
      res.injection_warnings.push_back("redacted " + std::to_string(pdf_redacted) +
                                       " suspected prompt-injection line(s) in PDF");
    }
    res.simhash = compute_simhash(body);
    std::string hdr = "[page:pdf] " + res.title + " (" + url.href + ")";
    auto wrapped = AgentDomCompiler::render_fenced_text(hdr, body, eff_tokens, 0);
    res.content = std::move(wrapped.text);
    res.est_tokens = AgentDomCompiler::estimate_tokens(res.content);
    return res;
  }

  // Direct pure-C++ Binary Media & SVG Semantic Text Inspector
  if (MediaInspector::is_inspectable_media(resp.content_type(), resp.body)) {
    auto minfo = MediaInspector::inspect(resp.content_type(), resp.body, url.href);
    res.title = url.path.empty() ? url.href : url.path;
    res.platform = "media";
    for (const auto& w : minfo.injection_warnings) res.injection_warnings.push_back(w);
    std::string body = (format == ExtractFormat::Structured)
                           ? minfo.to_json(url.href).dump(2)
                           : minfo.to_markdown(url.href);
    res.simhash = compute_simhash(body);
    std::string hdr = "[page:media] " + res.title + " (" + url.href + ")";
    auto wrapped = AgentDomCompiler::render_fenced_text(hdr, body, eff_tokens, 0);
    res.content = std::move(wrapped.text);
    res.est_tokens = AgentDomCompiler::estimate_tokens(res.content);
    return res;
  }

  // Hand JSON/RSS/Atom off to ResearchExtractor in Social/Structured modes (0 refetch!)
  if ((is_json || is_feed) &&
      (format == ExtractFormat::Social || format == ExtractFormat::Structured)) {
    res.handled = false;
    return res;
  }

  // Direct zero-DOM handling for text/plain, markdown, csv, or JSON in text/markdown mode
  if (is_plain || is_json || is_feed) {
    res.title = url.path.empty() ? url.href : url.path;
    res.platform = is_json ? "json" : (is_feed ? "feed" : "text");
    std::string body = SecurityPolicy::sanitize_untrusted_text(resp.body, /*collapse_ws=*/false);
    if (body.size() > max_chars) body.resize(max_chars);
    if (is_plain && SecurityPolicy::is_markdown_resource(resp.content_type(), url.path)) {
      std::vector<std::string> comments;
      body = SecurityPolicy::strip_markdown_comments(body, &comments);
      for (const auto& c : comments) {
        std::string warn = SecurityPolicy::detect_prompt_injection(c);
        if (!warn.empty()) res.injection_warnings.push_back(std::move(warn));
      }
    }
    {
      size_t txt_redacted = 0;
      std::vector<std::string> txt_sigs;
      int txt_score = 0;
      body = SecurityPolicy::quarantine_text(body, /*enabled=*/true, &txt_redacted, &txt_sigs, &txt_score);
      if (txt_redacted > 0) {
        res.injection_warnings.push_back("redacted " + std::to_string(txt_redacted) +
                                         " suspected prompt-injection line(s) in text");
      }
    }
    res.simhash = compute_simhash(body);
    std::string hdr = "[page:" + res.platform + "] " + res.title + " (" + url.href + ")";
    auto wrapped = AgentDomCompiler::render_fenced_text(hdr, body, eff_tokens, 0);
    res.content = std::move(wrapped.text);
    res.est_tokens = AgentDomCompiler::estimate_tokens(res.content);
    return res;
  }

  // Quick access-wall check before deciding rich-platform handoff
  std::string_view body = resp.body;
  std::string body_head_lc = to_lower_e(body.substr(0, std::min<size_t>(body.size(), 8192)));
  std::string access = detect_access_wall(resp.status_code, url, resp.redirect_chain, "",
                                          body_head_lc, resp.body.size());

  // Hand rich social/platform pages off to ResearchExtractor via AiTab::load_prefetched_response (0 refetch!)
  if (format == ExtractFormat::Structured ||
      (format == ExtractFormat::Social && access.empty() && has_rich_platform_marker(host_lc, body))) {
    res.handled = false;
    return res;
  }

  // Single-pass zero-DOM HTML scanner
  struct StackEntry {
    std::string tag;
    bool hidden = false;
    bool boilerplate = false;
    bool is_main = false;
    bool is_pre = false;
    bool is_link = false;
  };
  std::vector<StackEntry> stack;
  stack.reserve(32);

  std::unordered_set<std::string> hidden_classes;
  std::unordered_set<std::string> hidden_ids;
  std::string title;
  std::string meta_desc;
  std::string og_title;
  std::string main_buf;
  std::string body_buf;
  std::string links_buf;
  std::string hidden_scan_buf;
  std::string cur_link_href;
  std::string cur_link_text;
  main_buf.reserve(std::min<size_t>(max_chars + 256, 4096));
  body_buf.reserve(std::min<size_t>(max_chars + 256, 4096));

  int hidden_depth = 0;
  int boiler_depth = 0;
  int main_depth = 0;
  int pre_depth = 0;
  int link_depth = 0;
  bool in_title = false;
  bool in_body = false;
  std::string base = url.href;  // or <base href>

  auto cur_out = [&]() -> std::string& {
    return main_depth > 0 ? main_buf : body_buf;
  };

  auto emit_text = [&](std::string_view raw) {
    if (raw.empty()) return;
    if (in_title) {
      std::string dec = decode_entities(raw);
      title.append(dec);
      return;
    }
    if (hidden_depth > 0) {
      if (hidden_scan_buf.size() < 512) {
        std::string dec = decode_entities(raw);
        hidden_scan_buf.append(dec.data(), std::min<size_t>(dec.size(), 512 - hidden_scan_buf.size()));
        hidden_scan_buf.push_back(' ');
      }
      return;
    }
    if (boiler_depth > 0 && main_depth == 0) return;

    std::string dec = decode_entities(raw);
    if (link_depth > 0 && cur_link_text.size() < 240) {
      for (char c : dec) {
        if (std::isspace(static_cast<unsigned char>(c))) {
          if (!cur_link_text.empty() && cur_link_text.back() != ' ') cur_link_text.push_back(' ');
        } else {
          cur_link_text.push_back(c);
        }
      }
    }
    if (format == ExtractFormat::Links) return;

    std::string& dst = cur_out();
    if (pre_depth > 0) {
      dst.append(dec);
    } else {
      for (unsigned char c : dec) {
        if (std::isspace(c)) {
          push_ws(dst);
        } else {
          dst.push_back(static_cast<char>(c));
        }
      }
    }
  };

  const size_t scan_limit_out = max_chars * 2;
  size_t i = 0;
  const size_t n = body.size();
  while (i < n) {
    if (in_body && !title.empty() && main_buf.size() >= scan_limit_out && hidden_depth == 0) {
      break;  // Early exit once we already have plenty of main article content
    }
    size_t lt = body.find('<', i);
    if (lt == std::string_view::npos) {
      emit_text(body.substr(i));
      break;
    }
    if (lt > i) {
      emit_text(body.substr(i, lt - i));
    }
    i = lt;

    // HTML comments
    if (body.substr(i, 4) == "<!--") {
      size_t end_c = body.find("-->", i + 4);
      i = (end_c == std::string_view::npos) ? n : (end_c + 3);
      continue;
    }
    // Doctype / declarations
    if (i + 1 < n && (body[i + 1] == '!' || body[i + 1] == '?')) {
      size_t gt = body.find('>', i + 2);
      i = (gt == std::string_view::npos) ? n : (gt + 1);
      continue;
    }

    // Find tag end '>' respecting quoted attribute values
    size_t gt = i + 1;
    char in_q = 0;
    while (gt < n) {
      char c = body[gt];
      if (in_q) {
        if (c == in_q) in_q = 0;
      } else {
        if (c == '"' || c == '\'') in_q = c;
        else if (c == '>') break;
      }
      ++gt;
    }
    if (gt >= n) break;

    std::string_view tag_raw = body.substr(i + 1, gt - (i + 1));
    i = gt + 1;
    tag_raw = trim_e(tag_raw);
    if (tag_raw.empty()) continue;

    bool is_close = false;
    if (tag_raw[0] == '/') {
      is_close = true;
      tag_raw.remove_prefix(1);
      tag_raw = trim_e(tag_raw);
    }
    bool self_close = false;
    if (!is_close && !tag_raw.empty() && tag_raw.back() == '/') {
      self_close = true;
      tag_raw.remove_suffix(1);
    }

    size_t name_end = 0;
    while (name_end < tag_raw.size() &&
           (std::isalnum(static_cast<unsigned char>(tag_raw[name_end])) ||
            tag_raw[name_end] == '-' || tag_raw[name_end] == '_' || tag_raw[name_end] == ':')) {
      ++name_end;
    }
    if (name_end == 0) continue;
    std::string tag = to_lower_e(tag_raw.substr(0, name_end));
    std::string_view attrs = tag_raw.substr(name_end);

    if (!is_close) {
      // Raw-text skip tags: script, style, noscript, svg, template
      if (tag == "script" || tag == "style" || tag == "noscript" || tag == "svg" || tag == "template") {
        if (self_close) continue;
        std::string close_pat = "</" + tag;
        size_t search_pos = i;
        size_t raw_end = n;
        while (search_pos < n) {
          size_t cand = body.find('<', search_pos);
          if (cand == std::string_view::npos) break;
          if (cand + close_pat.size() <= n) {
            bool match = true;
            for (size_t k = 0; k < close_pat.size(); ++k) {
              if (std::tolower(static_cast<unsigned char>(body[cand + k])) !=
                  static_cast<unsigned char>(close_pat[k])) {
                match = false;
                break;
              }
            }
            if (match) {
              size_t close_gt = body.find('>', cand + close_pat.size());
              raw_end = cand;
              i = (close_gt == std::string_view::npos) ? n : (close_gt + 1);
              break;
            }
          }
          search_pos = cand + 1;
        }
        if (raw_end == n) i = n;
        if (tag == "style" && raw_end < n) {
          collect_inline_hidden_selectors(body.substr(gt + 1, raw_end - (gt + 1)),
                                          hidden_classes, hidden_ids);
        }
        continue;
      }

      if (tag == "meta") {
        std::string mname = to_lower_e(get_attr_value(attrs, "name"));
        std::string mprop = to_lower_e(get_attr_value(attrs, "property"));
        std::string mcontent = decode_entities(get_attr_value(attrs, "content"));
        if ((mname == "description" || mprop == "og:description") && meta_desc.empty() && !mcontent.empty()) {
          meta_desc = std::move(mcontent);
        } else if (mprop == "og:title" && og_title.empty() && !mcontent.empty()) {
          og_title = std::move(mcontent);
        }
        continue;
      }
      if (tag == "base" && !in_body && base == url.href) {
        auto r = resolve_url(url.href, decode_entities(get_attr_value(attrs, "href")));
        if (r && (r->scheme == "http" || r->scheme == "https")) base = r->href;
      }
      if (tag == "title") {
        in_title = true;
        continue;
      }
      if (tag == "body") {
        in_body = true;
      }
      if (is_void_tag(tag) || self_close) {
        if ((tag == "br" || tag == "hr") && hidden_depth == 0 && (boiler_depth == 0 || main_depth > 0)) {
          if (format != ExtractFormat::Links) push_nl(cur_out(), tag == "hr" ? 2 : 1);
        }
        continue;
      }

      bool hides = has_bool_attr(attrs, "hidden") ||
                   to_lower_e(get_attr_value(attrs, "aria-hidden")) == "true" ||
                   style_decl_hides(get_attr_value(attrs, "style")) ||
                   elem_matches_hidden_css(attrs, hidden_classes, hidden_ids);
      bool boiler = (tag == "nav" || tag == "footer" || tag == "aside" ||
                     (tag == "header" && main_depth == 0));
      bool is_main = (tag == "main" || tag == "article");
      bool is_pre = (tag == "pre");
      bool is_link = (tag == "a");

      if (hides) ++hidden_depth;
      if (boiler) ++boiler_depth;
      if (is_main) ++main_depth;
      if (is_pre) {
        ++pre_depth;
        if (hidden_depth == 0 && format != ExtractFormat::Links && format != ExtractFormat::Text) {
          push_nl(cur_out(), 2);
          cur_out() += "```\n";
        }
      }
      if (is_link && hidden_depth == 0 && (boiler_depth == 0 || main_depth > 0)) {
        std::string_view href = get_attr_value(attrs, "href");
        if (!href.empty() && !href.starts_with("#") && !href.starts_with("javascript:")) {
          if (auto r = resolve_url(base, decode_entities(href))) {
            cur_link_href = r->href;
            cur_link_text.clear();
            ++link_depth;
          } else {
            is_link = false;
          }
        } else {
          is_link = false;
        }
      } else {
        is_link = false;
      }

      if (hidden_depth == 0 && (boiler_depth == 0 || main_depth > 0) &&
          format != ExtractFormat::Links) {
        if (tag.size() == 2 && tag[0] == 'h' && tag[1] >= '1' && tag[1] <= '6') {
          push_nl(cur_out(), 2);
          if (format != ExtractFormat::Text) {
            int lvl = tag[1] - '0';
            cur_out().append(static_cast<size_t>(lvl), '#');
            cur_out().push_back(' ');
          }
        } else if (tag == "p" || tag == "div" || tag == "section" || tag == "tr") {
          push_nl(cur_out(), tag == "p" ? 2 : 1);
        } else if (tag == "li") {
          push_nl(cur_out(), 1);
          if (format != ExtractFormat::Text) cur_out() += "- ";
        } else if (tag == "blockquote") {
          push_nl(cur_out(), 2);
          if (format != ExtractFormat::Text) cur_out() += "> ";
        } else if (tag == "td" || tag == "th") {
          if (!cur_out().empty() && cur_out().back() != '\n') cur_out() += " | ";
        }
      }

      stack.push_back({std::move(tag), hides, boiler, is_main, is_pre, is_link});
    } else {
      if (tag == "title") {
        in_title = false;
        continue;
      }
      // Pop matching tag from stack (tolerant of unclosed HTML tags)
      size_t match_idx = stack.size();
      for (size_t k = stack.size(); k > 0; --k) {
        if (stack[k - 1].tag == tag) {
          match_idx = k - 1;
          break;
        }
      }
      if (match_idx == stack.size()) continue;
      while (stack.size() > match_idx) {
        StackEntry se = std::move(stack.back());
        stack.pop_back();
        if (se.is_link) {
          std::string_view ltxt = trim_e(cur_link_text);
          if (!cur_link_href.empty() && format == ExtractFormat::Links && links_buf.size() < max_chars) {
            links_buf += "- ";
            if (!ltxt.empty()) {
              links_buf.append(ltxt.data(), ltxt.size());
              links_buf += " -> ";
            }
            links_buf += cur_link_href;
            links_buf.push_back('\n');
          }
          if (link_depth > 0) --link_depth;
          cur_link_href.clear();
          cur_link_text.clear();
        }
        if (se.is_pre) {
          if (pre_depth > 0) --pre_depth;
          if (hidden_depth == 0 && format != ExtractFormat::Links && format != ExtractFormat::Text) {
            push_nl(cur_out(), 1);
            cur_out() += "```\n\n";
          }
        }
        if (se.is_main && main_depth > 0) --main_depth;
        if (se.boilerplate && boiler_depth > 0) --boiler_depth;
        if (se.hidden && hidden_depth > 0) --hidden_depth;
      }
      if (hidden_depth == 0 && (boiler_depth == 0 || main_depth > 0) &&
          format != ExtractFormat::Links) {
        if (tag == "p" || (tag.size() == 2 && tag[0] == 'h' && tag[1] >= '1' && tag[1] <= '6') ||
            tag == "ul" || tag == "ol" || tag == "table" || tag == "blockquote") {
          push_nl(cur_out(), 2);
        }
      }
    }
  }

  title = SecurityPolicy::sanitize_untrusted_text(title.empty() ? og_title : title, true);
  if (title.empty()) title = url.href;
  res.title = title;

  if (!hidden_scan_buf.empty()) {
    std::string warn = SecurityPolicy::detect_prompt_injection(hidden_scan_buf);
    if (!warn.empty()) res.injection_warnings.push_back(std::move(warn));
  }

  if (access.empty()) {
    access = detect_access_wall(resp.status_code, url, resp.redirect_chain, title,
                                body_head_lc, resp.body.size());
  }
  res.access_status = access;

  std::string chosen;
  if (format == ExtractFormat::Links) {
    chosen = std::move(links_buf);
  } else {
    chosen = (main_buf.size() >= 32 || body_buf.empty()) ? std::move(main_buf) : std::move(body_buf);
    if (chosen.empty() && !meta_desc.empty()) chosen = meta_desc;
  }
  chosen = std::string(trim_e(chosen));
  {
    size_t vis_redacted = 0;
    std::vector<std::string> vis_sigs;
    int vis_score = 0;
    chosen = SecurityPolicy::quarantine_text(chosen, /*enabled=*/true, &vis_redacted, &vis_sigs, &vis_score);
    if (vis_redacted > 0) {
      res.injection_warnings.push_back("redacted " + std::to_string(vis_redacted) +
                                       " suspected prompt-injection line(s)");
    }
  }
  res.simhash = compute_simhash(chosen);

  std::string hdr_kind = (format == ExtractFormat::Social) ? "source:generic"
                        : (format == ExtractFormat::Links) ? "page:links"
                        : (format == ExtractFormat::Text)  ? "page:text"
                                                           : "page:markdown";
  std::string hdr = "[" + hdr_kind;
  if (resp.status_code >= 400) hdr += " http:" + std::to_string(resp.status_code);
  if (!access.empty()) hdr += " access:" + access;
  hdr += "] " + title + " (" + url.href + ")";

  auto wrapped = AgentDomCompiler::render_fenced_text(hdr, chosen, eff_tokens, 0);
  res.content = std::move(wrapped.text);
  res.est_tokens = AgentDomCompiler::estimate_tokens(res.content);
  return res;
}

bool SimHashIndex::check_and_insert(uint64_t fp, int max_hamming) {
  if (fp == 0) return false;
  for (int b = 0; b < 4; ++b) {
    uint16_t key = static_cast<uint16_t>((fp >> (b * 16)) & 0xFFFFU);
    auto it = bands_[b].find(key);
    if (it == bands_[b].end()) continue;
    for (uint32_t idx : it->second) {
      if (idx < hashes_.size() &&
          FastHtmlExtractor::hamming_distance(hashes_[idx], fp) <= max_hamming) {
        return true;  // Near-duplicate found in O(1)
      }
    }
  }
  if (hashes_.size() < kMaxEntries) {
    uint32_t idx = static_cast<uint32_t>(hashes_.size());
    hashes_.push_back(fp);
    for (int b = 0; b < 4; ++b) {
      uint16_t key = static_cast<uint16_t>((fp >> (b * 16)) & 0xFFFFU);
      bands_[b][key].push_back(idx);
    }
  } else {
    // True O(1) sliding-window ring overwrite (zero rebuild pause past 65,536 entries)
    uint32_t slot = static_cast<uint32_t>(next_slot_);
    uint64_t old_fp = hashes_[slot];
    for (int b = 0; b < 4; ++b) {
      uint16_t old_key = static_cast<uint16_t>((old_fp >> (b * 16)) & 0xFFFFU);
      auto it = bands_[b].find(old_key);
      if (it == bands_[b].end()) continue;
      auto& vec = it->second;
      vec.erase(std::remove(vec.begin(), vec.end(), slot), vec.end());
      if (vec.empty()) bands_[b].erase(it);
    }
    hashes_[slot] = fp;
    for (int b = 0; b < 4; ++b) {
      uint16_t new_key = static_cast<uint16_t>((fp >> (b * 16)) & 0xFFFFU);
      bands_[b][new_key].push_back(slot);
    }
    next_slot_ = (next_slot_ + 1) % kMaxEntries;
  }
  return false;
}

void SimHashIndex::clear() {
  std::vector<uint64_t>().swap(hashes_);
  for (int b = 0; b < 4; ++b) {
    std::unordered_map<uint16_t, std::vector<uint32_t>>().swap(bands_[b]);
  }
  next_slot_ = 0;
}

}  // namespace aib
