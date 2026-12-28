#include "extract/agent_tools.hpp"

#include "agent_dom/compiler.hpp"
#include "core/security.hpp"

#include <regex.h>

#include <algorithm>
#include <cctype>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <fstream>
#include <iomanip>
#include <sstream>
#include <unordered_map>
#include <unordered_set>

namespace aib {

namespace {

std::string to_lower_at(std::string_view s) {
  std::string out(s);
  std::transform(out.begin(), out.end(), out.begin(),
                 [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
  return out;
}

std::string_view trim_at(std::string_view s) {
  while (!s.empty() && std::isspace(static_cast<unsigned char>(s.front()))) s.remove_prefix(1);
  while (!s.empty() && std::isspace(static_cast<unsigned char>(s.back()))) s.remove_suffix(1);
  return s;
}

inline void fnv1a_feed(uint64_t& h, std::string_view s) {
  for (unsigned char c : s) {
    h ^= static_cast<uint64_t>(c);
    h *= 1099511628211ULL;
  }
  h ^= 0xFFULL;
  h *= 1099511628211ULL;
}

std::string hex64(uint64_t v) {
  static constexpr char kHex[] = "0123456789abcdef";
  std::string out(16, '0');
  for (int i = 15; i >= 0; --i) {
    out[static_cast<size_t>(i)] = kHex[v & 0xFULL];
    v >>= 4;
  }
  return out;
}

bool is_api_network_entry(const NetworkEntry& ne) {
  if (ne.kind == "fetch" || ne.kind == "xhr" || ne.kind == "api") return true;
  std::string ct = to_lower_at(ne.content_type);
  if (ct.find("json") != std::string::npos || ct.find("graphql") != std::string::npos) {
    return true;
  }
  std::string u = to_lower_at(ne.url);
  return u.find("/api/") != std::string::npos || u.find("graphql") != std::string::npos;
}

bool is_next_label(std::string_view raw) {
  std::string s = to_lower_at(trim_at(raw));
  if (s.empty() || s.size() > 24) return false;
  return s == "next" || s == "next page" || s == "next ›" || s == "next »" ||
         s == "next >" || s == "next →" || s == "older" || s == "older posts" ||
         s == "more" || s == "»" || s == "›" || s == "→";
}

bool is_json_ld_product(const Json& j) {
  if (j.is_array()) {
    for (const auto& el : j.as_array()) {
      if (is_json_ld_product(el)) return true;
    }
    return false;
  }
  if (!j.is_object()) return false;
  std::string t = to_lower_at(j.value_str("@type"));
  if (t.find("product") != std::string::npos || t.find("offer") != std::string::npos) return true;
  if (const Json* g = j.find("@graph"); g && is_json_ld_product(*g)) return true;
  return false;
}

bool parse_double_loose(std::string_view raw, double& out_val) {
  std::string num;
  num.reserve(raw.size());
  bool seen_digit = false;
  bool seen_dot = false;
  bool seen_sign = false;
  for (unsigned char c : raw) {
    if (c >= '0' && c <= '9') {
      seen_digit = true;
      num.push_back(static_cast<char>(c));
    } else if ((c == '-' || c == '+') && !seen_digit && !seen_sign) {
      seen_sign = true;
      num.push_back(static_cast<char>(c));
    } else if (c == '.' && !seen_dot) {
      seen_dot = true;
      num.push_back('.');
    } else if (c == ',' && seen_digit) {
      continue;  // strip thousands separator
    } else if (seen_digit) {
      break;
    }
  }
  if (!seen_digit) return false;
  char* endp = nullptr;
  double v = std::strtod(num.c_str(), &endp);
  if (endp == num.c_str()) return false;
  out_val = v;
  return true;
}

bool run_posix_regex_first(std::string_view text, std::string_view pattern, std::string& out_match) {
  if (pattern.empty() || text.empty()) return false;
  std::string pat(pattern);
  regex_t re{};
  if (regcomp(&re, pat.c_str(), REG_EXTENDED | REG_ICASE) != 0) return false;
  std::string hay(text.substr(0, std::min<size_t>(text.size(), 4096)));
  regmatch_t m[2]{};
  bool ok = (regexec(&re, hay.c_str(), 2, m, 0) == 0);
  if (ok) {
    int idx = (m[1].rm_so >= 0 && m[1].rm_eo >= m[1].rm_so) ? 1 : 0;
    if (m[idx].rm_so >= 0 && m[idx].rm_eo >= m[idx].rm_so) {
      out_match = hay.substr(static_cast<size_t>(m[idx].rm_so),
                             static_cast<size_t>(m[idx].rm_eo - m[idx].rm_so));
    } else {
      ok = false;
    }
  }
  regfree(&re);
  return ok;
}

std::string json_scalar_to_str(const Json& v) {
  if (v.is_string()) return v.as_string_ref();
  if (v.is_number_integer()) return std::to_string(v.as_int());
  if (v.is_number_float()) {
    std::ostringstream oss;
    oss << v.as_double();
    return oss.str();
  }
  if (v.is_boolean()) return v.as_bool() ? "true" : "false";
  return {};
}

const Json* lookup_json_path(const Json& root, std::string_view path) {
  const Json* cur = &root;
  size_t pos = 0;
  while (pos < path.size() && cur) {
    size_t dot = path.find('.', pos);
    std::string_view seg = (dot == std::string_view::npos) ? path.substr(pos) : path.substr(pos, dot - pos);
    pos = (dot == std::string_view::npos) ? path.size() : dot + 1;
    if (cur->is_array()) {
      if (cur->empty()) return nullptr;
      cur = &(*cur)[static_cast<size_t>(0)];
    }
    if (!cur->is_object()) return nullptr;
    cur = cur->find(seg);
    if (!cur) return nullptr;
  }
  return cur;
}

const Json* find_in_json_ld(const std::vector<Json>& blocks, const std::vector<std::string>& paths) {
  auto search_obj = [&](const auto& self, const Json& obj) -> const Json* {
    if (obj.is_array()) {
      for (const auto& el : obj.as_array()) {
        if (const Json* r = self(self, el)) return r;
      }
      return nullptr;
    }
    if (!obj.is_object()) return nullptr;
    for (const auto& p : paths) {
      if (const Json* v = lookup_json_path(obj, p)) {
        if (!v->is_null()) return v;
      }
    }
    if (const Json* g = obj.find("@graph")) {
      if (const Json* r = self(self, *g)) return r;
    }
    return nullptr;
  };
  for (const auto& b : blocks) {
    if (const Json* r = search_obj(search_obj, b)) return r;
  }
  return nullptr;
}

Json coerce_value(std::string_view raw, std::string_view type_lc, const ParsedUrl& page_url) {
  std::string clean = SecurityPolicy::sanitize_untrusted_text(trim_at(raw), true);
  if (type_lc == "number" || type_lc == "number[]" || type_lc == "price") {
    double d = 0.0;
    if (parse_double_loose(clean, d)) return Json(d);
    return Json(clean);
  }
  if (type_lc == "bool" || type_lc == "boolean") {
    std::string lc = to_lower_at(clean);
    if (lc == "true" || lc == "yes" || lc == "1" || lc == "instock" || lc == "in stock") return Json(true);
    if (lc == "false" || lc == "no" || lc == "0" || lc == "outofstock" || lc == "out of stock") return Json(false);
    return Json(!clean.empty());
  }
  if (type_lc == "url" || type_lc == "url[]") {
    if (clean.empty()) return Json(std::string{});
    if (auto abs = resolve_url(page_url.href, clean)) return Json(abs->href);
    return Json(clean);
  }
  return Json(clean);
}

std::string gather_node_attr_or_text(const DomTree& dom,
                                     const StyleEngine& style,
                                     uint32_t node_id,
                                     std::string_view attr_override,
                                     std::string_view base_type_lc) {
  const DomNode* n = dom.node(node_id);
  if (!n) return {};
  if (!attr_override.empty()) {
    return n->get_attr(attr_override);
  }
  if (base_type_lc == "url") {
    if (std::string h = n->get_attr("href"); !h.empty()) return h;
    if (std::string s = n->get_attr("src"); !s.empty()) return s;
    if (std::string c = n->get_attr("content"); !c.empty()) return c;
  }
  if (n->tag == "meta") return n->get_attr("content");
  if (n->tag == "time") {
    if (std::string dt = n->get_attr("datetime"); !dt.empty()) return dt;
  }
  if (n->tag == "input" || n->tag == "textarea" || n->tag == "select") {
    return dom.get_input_value(node_id);
  }
  (void)style;
  return dom.text_content(node_id);
}

std::string find_kv_row_text(const DomTree& dom, uint32_t root_id, std::string_view key_lc) {
  std::string norm_key(key_lc);
  std::replace(norm_key.begin(), norm_key.end(), '_', ' ');
  std::vector<uint32_t> stack{root_id};
  while (!stack.empty()) {
    uint32_t cur = stack.back();
    stack.pop_back();
    const DomNode* n = dom.node(cur);
    if (!n) continue;
    if (n->type == DomNodeType::Element && n->tag == "tr") {
      uint32_t th = 0, td = 0;
      for (uint32_t c = n->first_child; c != 0; c = dom.node(c)->next_sibling) {
        const DomNode* cn = dom.node(c);
        if (!cn || cn->type != DomNodeType::Element) continue;
        if (cn->tag == "th" && th == 0) th = c;
        else if (cn->tag == "td" && td == 0) td = c;
      }
      if (th != 0 && td != 0) {
        std::string label = to_lower_at(trim_at(dom.text_content(th)));
        if (label == key_lc || label == norm_key) return dom.text_content(td);
      }
    } else if (n->type == DomNodeType::Element && n->tag == "dt") {
      std::string label = to_lower_at(trim_at(dom.text_content(cur)));
      if (label == key_lc || label == norm_key) {
        for (uint32_t ns = n->next_sibling; ns != 0; ns = dom.node(ns)->next_sibling) {
          const DomNode* nn = dom.node(ns);
          if (nn && nn->type == DomNodeType::Element && nn->tag == "dd") {
            return dom.text_content(ns);
          }
          if (nn && nn->type == DomNodeType::Element && nn->tag == "dt") break;
        }
      }
    }
    for (uint32_t c = n->first_child; c != 0; c = dom.node(c)->next_sibling) {
      stack.push_back(c);
    }
  }
  return {};
}

std::string lookup_meta_field(const PageMeta& m, std::string_view key_lc) {
  if (key_lc == "title" || key_lc == "name") return m.title;
  if (key_lc == "description" || key_lc == "summary") return m.description;
  if (key_lc == "author") return m.author;
  if (key_lc == "published" || key_lc == "date" || key_lc == "published_time") return m.published_time;
  if (key_lc == "modified" || key_lc == "modified_time") return m.modified_time;
  if (key_lc == "canonical" || key_lc == "url") return m.canonical_url;
  if (key_lc == "site_name" || key_lc == "site") return m.site_name;
  if (key_lc == "image" || key_lc == "image_url") return m.image_url;
  if (key_lc == "language" || key_lc == "lang") return m.language;
  if (key_lc == "keywords") return m.keywords;
  return {};
}

std::vector<std::string> json_ld_candidates(std::string_view key_lc) {
  std::vector<std::string> paths;
  paths.emplace_back(key_lc);
  if (key_lc == "price") {
    paths.emplace_back("offers.price");
    paths.emplace_back("offers.lowPrice");
  } else if (key_lc == "currency") {
    paths.emplace_back("offers.priceCurrency");
  } else if (key_lc == "availability") {
    paths.emplace_back("offers.availability");
  } else if (key_lc == "rating") {
    paths.emplace_back("aggregateRating.ratingValue");
  } else if (key_lc == "reviews" || key_lc == "review_count") {
    paths.emplace_back("aggregateRating.reviewCount");
  } else if (key_lc == "author") {
    paths.emplace_back("author.name");
  } else if (key_lc == "title") {
    paths.emplace_back("headline");
    paths.emplace_back("name");
  } else if (key_lc == "date" || key_lc == "published") {
    paths.emplace_back("datePublished");
  } else if (key_lc == "brand") {
    paths.emplace_back("brand.name");
  } else if (key_lc == "url") {
    paths.emplace_back("url");
  } else if (key_lc == "description") {
    paths.emplace_back("description");
  }
  return paths;
}

std::string regex_for_type(std::string_view type_lc) {
  if (type_lc == "price") return "([$€£¥₹][[:space:]]*[0-9][0-9,]*(\\.[0-9]{1,2})?)";
  if (type_lc == "email") return "([A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\\.[A-Za-z]{2,})";
  if (type_lc == "date") return "([0-9]{4}-[0-9]{2}-[0-9]{2})";
  if (type_lc == "url") return "(https?://[^[:space:]\"'<>]+)";
  return {};
}

std::string gather_visible_text_sample(const DomTree& dom, const StyleEngine& style, uint32_t root_id) {
  std::string out;
  out.reserve(2048);
  std::vector<uint32_t> stack{root_id};
  while (!stack.empty() && out.size() < 4096) {
    uint32_t cur = stack.back();
    stack.pop_back();
    const DomNode* n = dom.node(cur);
    if (!n) continue;
    if (n->type == DomNodeType::Element) {
      if (n->tag == "script" || n->tag == "style" || n->tag == "noscript" || n->tag == "template") {
        continue;
      }
      if (style.is_subtree_hidden(dom, cur)) continue;
      std::vector<uint32_t> kids;
      for (uint32_t c = n->first_child; c != 0; c = dom.node(c)->next_sibling) kids.push_back(c);
      for (auto it = kids.rbegin(); it != kids.rend(); ++it) stack.push_back(*it);
    } else if (n->type == DomNodeType::Text && !n->text.empty() && !style.is_hidden(dom, n->parent)) {
      out += n->text;
      out.push_back(' ');
    }
  }
  return out;
}

bool extract_field_from_scope(const DomTree& dom,
                              const StyleEngine& style,
                              const StructuredPageData& sd,
                              const ParsedUrl& page_url,
                              uint32_t scope_root,
                              bool allow_page_globals,
                              const std::string& key,
                              const Json& spec,
                              const std::string& visible_sample,
                              Json& out_val,
                              std::string& out_prov) {
  std::string type_lc = "string";
  std::string selector;
  std::string attr;
  std::string regex_pat;
  std::string jld_path;
  std::string meta_key;
  bool want_all = false;
  bool has_default = false;
  Json default_val;

  if (spec.is_string()) {
    type_lc = to_lower_at(spec.as_string_ref());
    if (type_lc.ends_with("[]")) want_all = true;
  } else if (spec.is_object()) {
    type_lc = to_lower_at(spec.value_str("type", "string"));
    if (type_lc.ends_with("[]")) want_all = true;
    want_all = spec.value_bool("all", want_all);
    selector = spec.value_str("selector");
    attr = spec.value_str("attr");
    regex_pat = spec.value_str("regex");
    jld_path = spec.value_str("json_ld");
    meta_key = spec.value_str("meta");
    if (const Json* d = spec.find("default")) {
      has_default = true;
      default_val = *d;
    }
  }

  std::string base_type = type_lc;
  if (base_type.ends_with("[]")) base_type.resize(base_type.size() - 2);
  std::string key_lc = to_lower_at(key);

  auto apply_regex = [&](std::string text) -> std::string {
    if (regex_pat.empty()) return text;
    std::string matched;
    if (run_posix_regex_first(text, regex_pat, matched)) return matched;
    return {};
  };

  // Explicit json_ld path
  if (!jld_path.empty() && allow_page_globals) {
    if (const Json* v = find_in_json_ld(sd.json_ld, {jld_path})) {
      out_val = coerce_value(json_scalar_to_str(*v), base_type, page_url);
      out_prov = "json_ld:" + jld_path;
      return true;
    }
  }

  // Explicit meta key
  if (!meta_key.empty() && allow_page_globals) {
    std::string mv = lookup_meta_field(sd.meta, to_lower_at(meta_key));
    if (!mv.empty()) {
      out_val = coerce_value(apply_regex(mv), base_type, page_url);
      out_prov = "meta:" + meta_key;
      return true;
    }
  }

  // Explicit CSS selector
  if (!selector.empty()) {
    auto nodes = dom.query_selector_all(scope_root, selector);
    if (!nodes.empty()) {
      if (want_all) {
        Json arr = Json::array();
        for (uint32_t nid : nodes) {
          std::string raw = gather_node_attr_or_text(dom, style, nid, attr, base_type);
          if (!regex_pat.empty()) raw = apply_regex(raw);
          if (!trim_at(raw).empty()) arr.push_back(coerce_value(raw, base_type, page_url));
        }
        if (!arr.empty()) {
          out_val = std::move(arr);
          out_prov = "css:" + selector;
          return true;
        }
      } else {
        std::string raw = gather_node_attr_or_text(dom, style, nodes[0], attr, base_type);
        if (!regex_pat.empty()) raw = apply_regex(raw);
        if (!trim_at(raw).empty()) {
          out_val = coerce_value(raw, base_type, page_url);
          out_prov = "css:" + selector;
          return true;
        }
      }
    }
  }

  // Auto-resolution: (a) JSON-LD
  if (allow_page_globals && !sd.json_ld.empty()) {
    if (const Json* v = find_in_json_ld(sd.json_ld, json_ld_candidates(key_lc))) {
      if (v->is_array() && want_all) {
        Json arr = Json::array();
        for (const auto& el : v->as_array()) {
          std::string s = el.is_object() ? el.value_str("name") : json_scalar_to_str(el);
          if (!s.empty()) arr.push_back(coerce_value(s, base_type, page_url));
        }
        if (!arr.empty()) {
          out_val = std::move(arr);
          out_prov = "json_ld";
          return true;
        }
      } else {
        std::string s = v->is_object() ? v->value_str("name") : json_scalar_to_str(*v);
        if (!s.empty()) {
          out_val = coerce_value(s, base_type, page_url);
          out_prov = "json_ld";
          return true;
        }
      }
    }
  }

  // Auto-resolution: (b) PageMeta
  if (allow_page_globals) {
    std::string mv = lookup_meta_field(sd.meta, key_lc);
    if (!mv.empty()) {
      out_val = coerce_value(mv, base_type, page_url);
      out_prov = "meta";
      return true;
    }
  }

  // Auto-resolution: (c) DOM semantic match ([itemprop], #id, .class, table/dl key-value rows)
  {
    std::vector<std::string> sels = {
        "[itemprop=\"" + key + "\"]",
        "#" + key,
        "." + key,
    };
    for (const auto& s : sels) {
      auto nodes = dom.query_selector_all(scope_root, s);
      if (nodes.empty()) continue;
      if (want_all) {
        Json arr = Json::array();
        for (uint32_t nid : nodes) {
          std::string raw = gather_node_attr_or_text(dom, style, nid, attr, base_type);
          if (!trim_at(raw).empty()) arr.push_back(coerce_value(raw, base_type, page_url));
        }
        if (!arr.empty()) {
          out_val = std::move(arr);
          out_prov = "dom:" + s;
          return true;
        }
      } else {
        std::string raw = gather_node_attr_or_text(dom, style, nodes[0], attr, base_type);
        if (!trim_at(raw).empty()) {
          out_val = coerce_value(raw, base_type, page_url);
          out_prov = "dom:" + s;
          return true;
        }
      }
    }
    if (std::string kv = find_kv_row_text(dom, scope_root, key_lc); !trim_at(kv).empty()) {
      out_val = coerce_value(kv, base_type, page_url);
      out_prov = "dom:kv";
      return true;
    }
  }

  // Auto-resolution: (d) POSIX regex fallback on visible text
  {
    std::string pat = !regex_pat.empty() ? regex_pat : regex_for_type(base_type);
    if (!pat.empty()) {
      std::string matched;
      if (run_posix_regex_first(visible_sample, pat, matched)) {
        out_val = coerce_value(matched, base_type, page_url);
        out_prov = "regex";
        return true;
      }
    }
  }

  if (has_default) {
    out_val = std::move(default_val);
    out_prov = "default";
    return false;
  }
  out_val = Json(nullptr);
  out_prov = "missing";
  return false;
}

std::vector<std::string> tokenize_bm25(std::string_view text) {
  std::vector<std::string> toks;
  std::string cur;
  for (unsigned char c : text) {
    if (std::isalnum(c)) {
      cur.push_back(static_cast<char>(std::tolower(c)));
    } else if (!cur.empty()) {
      if (cur.size() >= 2) toks.push_back(std::move(cur));
      cur.clear();
    }
  }
  if (cur.size() >= 2) toks.push_back(std::move(cur));
  return toks;
}

std::vector<std::string> split_passages(std::string_view text) {
  std::vector<std::string> out;
  std::string cur;
  size_t pos = 0;
  while (pos < text.size()) {
    size_t nl = text.find('\n', pos);
    if (nl == std::string_view::npos) nl = text.size();
    std::string_view line = trim_at(text.substr(pos, nl - pos));
    pos = nl + 1;
    if (line.empty()) {
      if (cur.size() >= 80) {
        out.push_back(std::move(cur));
        cur.clear();
      }
      continue;
    }
    if (!cur.empty()) cur.push_back('\n');
    cur.append(line.data(), line.size());
    if (cur.size() >= 600) {
      out.push_back(std::move(cur));
      cur.clear();
    }
  }
  if (!cur.empty()) out.push_back(std::move(cur));
  if (out.empty() && !trim_at(text).empty()) {
    std::string_view t = trim_at(text);
    out.emplace_back(t.substr(0, std::min<size_t>(t.size(), 600)));
  }
  return out;
}

std::string format_corpus_hits(const CorpusQueryResult& res, std::string_view query, int max_tokens) {
  std::ostringstream oss;
  oss << "[corpus_query q=\"" << query << "\" docs=" << res.docs_scanned
      << " passages=" << res.passages_scanned
      << " hits=" << res.hits.size() << "]\n\n";
  size_t max_chars = static_cast<size_t>(std::max(max_tokens, 200)) * 4;
  for (size_t i = 0; i < res.hits.size(); ++i) {
    const auto& h = res.hits[i];
    std::string p = SecurityPolicy::sanitize_untrusted_text(h.passage, false);
    if (p.size() > 600) {
      p.resize(600);
      p += "...";
    }
    std::ostringstream entry;
    entry << "[" << (i + 1) << "] " << (h.title.empty() ? h.url : h.title)
          << " (" << h.url << ") [score:" << std::fixed << std::setprecision(2) << h.score << "]\n"
          << "> " << p << "\n\n";
    std::string chunk = entry.str();
    if (i > 0 && static_cast<size_t>(oss.tellp()) + chunk.size() > max_chars) break;
    oss << chunk;
  }
  if (res.hits.empty()) {
    oss << "(no matching passages found)\n";
  }
  return oss.str();
}

}  // namespace

Json PageHints::to_json() const {
  Json j = Json::object();
  if (!state_hash.empty()) j.set("state_hash", state_hash);
  if (!page_type.empty()) j.set("page_type", page_type);
  if (!next_page_url.empty()) j.set("next_page_url", next_page_url);
  if (!next_page_ref.empty()) j.set("next_page_ref", next_page_ref);
  if (!search_ref.empty()) j.set("search_ref", search_ref);
  if (form_count > 0) j.set("form_count", form_count);
  if (overlay_count > 0) j.set("overlay_count", overlay_count);
  if (api_count > 0) j.set("api_count", api_count);
  if (!feed_urls.empty()) {
    Json arr = Json::array();
    for (const auto& u : feed_urls) arr.push_back(u);
    j.set("feed_urls", std::move(arr));
  }
  if (retry_after_sec > 0) j.set("retry_after_sec", retry_after_sec);
  if (!llms_txt_url.empty()) j.set("llms_txt_url", llms_txt_url);
  if (!handoff_hint.empty()) j.set("handoff_hint", handoff_hint);
  if (!gate_vendor.empty()) j.set("gate_vendor", gate_vendor);
  if (!official_api_hint.empty()) j.set("official_api_hint", official_api_hint);
  if (transcript_available) j.set("transcript_available", true);
  if (needs_visual_session) j.set("needs_visual_session", true);
  return j;
}

std::string PageIntel::compute_state_hash(const AgentDocument& doc) {
  uint64_t h = 14695981039346656037ULL;
  fnv1a_feed(h, doc.url);
  fnv1a_feed(h, doc.title);
  for (const auto& n : doc.nodes) {
    uint8_t r = static_cast<uint8_t>(n.role);
    fnv1a_feed(h, std::string_view(reinterpret_cast<const char*>(&r), 1));
    fnv1a_feed(h, n.name);
    fnv1a_feed(h, n.value);
    fnv1a_feed(h, n.href);
    uint16_t fl = (n.flags.checked ? 1u : 0u) |
                  (n.flags.expanded ? 2u : 0u) |
                  (n.flags.disabled ? 4u : 0u) |
                  (n.flags.selected ? 8u : 0u);
    fnv1a_feed(h, std::string_view(reinterpret_cast<const char*>(&fl), 2));
  }
  return hex64(h);
}

PageHints PageIntel::analyze_page(const DomTree& dom,
                                  const StyleEngine& style,
                                  const AgentDocument& doc,
                                  const StructuredPageData& sd,
                                  const std::vector<NetworkEntry>& net_log,
                                  size_t form_count,
                                  int retry_after_sec) {
  PageHints h;
  h.retry_after_sec = retry_after_sec;
  h.state_hash = compute_state_hash(doc);
  h.form_count = form_count;
  h.overlay_count = style.find_active_overlays(dom).size();
  for (const auto& ne : net_log) {
    if (is_api_network_entry(ne)) ++h.api_count;
  }
  h.transcript_available = !sd.html_caption_tracks.empty() ||
                           (sd.yt_video.has_value() && !sd.yt_video->caption_tracks.empty());

  const std::string base = dom.base_url(doc.url);
  // Locate searchbox ref & next-page ref/url from AgentDocument + DOM <link rel="next">
  for (const auto& n : doc.nodes) {
    if (h.search_ref.empty() && n.role == AgentRole::Searchbox && n.ref_id > 0) {
      h.search_ref = format_ref(n.ref_id);
    }
    if (h.next_page_ref.empty() && n.role == AgentRole::Link && !n.href.empty() &&
        is_next_label(n.name)) {
      if (auto abs = resolve_url(base, n.href)) {
        if (abs->scheme == "http" || abs->scheme == "https") {
          h.next_page_url = abs->href;
          if (n.ref_id > 0) h.next_page_ref = format_ref(n.ref_id);
        }
      }
    }
  }
  if (h.next_page_url.empty()) {
    for (uint32_t id = 1; id < dom.node_count(); ++id) {
      const DomNode* dn = dom.node(id);
      if (!dn || dn->type != DomNodeType::Element) continue;
      if (dn->tag != "link" && dn->tag != "a") continue;
      if (to_lower_at(dn->get_attr_view("rel")).find("next") == std::string::npos) continue;
      std::string_view href = trim_at(dn->get_attr_view("href"));
      if (href.empty()) continue;
      if (auto abs = resolve_url(base, href)) {
        if (abs->scheme == "http" || abs->scheme == "https") {
          h.next_page_url = abs->href;
          break;
        }
      }
    }
  }

  // Generic RSS/Atom/JSON feed auto-discovery from <link rel="alternate" type="...">
  {
    std::unordered_set<std::string> seen_feeds;
    for (uint32_t id = 1; id < dom.node_count() && h.feed_urls.size() < 8; ++id) {
      const DomNode* dn = dom.node(id);
      if (!dn || dn->type != DomNodeType::Element || dn->tag != "link") continue;
      std::string rel_lc = to_lower_at(dn->get_attr_view("rel"));
      if (rel_lc.find("alternate") == std::string::npos) continue;
      std::string type_lc = to_lower_at(trim_at(dn->get_attr_view("type")));
      if (type_lc != "application/rss+xml" && type_lc != "application/atom+xml" &&
          type_lc != "application/feed+json" && type_lc != "application/json") {
        continue;
      }
      std::string_view href = trim_at(dn->get_attr_view("href"));
      if (href.empty()) continue;
      if (auto abs = resolve_url(base, href)) {
        if ((abs->scheme == "http" || abs->scheme == "https") &&
            seen_feeds.insert(abs->href).second) {
          h.feed_urls.push_back(std::move(abs->href));
        }
      }
    }
  }

  // Needs visual session check: tiny visible text + <canvas> or blank script-driven SPA shell
  size_t visible_chars = 0;
  for (const auto& n : doc.nodes) {
    if (n.role == AgentRole::Heading || n.role == AgentRole::Paragraph ||
        n.role == AgentRole::Text || n.role == AgentRole::ListItem ||
        n.role == AgentRole::CodeBlock) {
      visible_chars += n.name.size();
    }
  }
  bool has_canvas = (dom.query_selector(0, "canvas") != 0);
  bool has_scripts = (dom.query_selector(0, "script") != 0);
  bool looks_like_blank_spa = (visible_chars < 40 && doc.ref_to_index.empty() &&
                               has_scripts && doc.raw_html_bytes >= 512);
  if (sd.access_status.empty() && !sd.is_json_document && !sd.is_feed_document &&
      !sd.is_plain_text_document && sd.detected_platform != "pdf" &&
      ((visible_chars < 60 && has_canvas) || looks_like_blank_spa)) {
    h.needs_visual_session = true;
  }

  // Semantic page classification + sanctioned handoff hints + llms.txt discovery
  if (h.llms_txt_url.empty()) {
    for (uint32_t id = 1; id < dom.node_count(); ++id) {
      const DomNode* dn = dom.node(id);
      if (!dn || dn->type != DomNodeType::Element || (dn->tag != "a" && dn->tag != "link")) continue;
      std::string_view href = trim_at(dn->get_attr_view("href"));
      if (href.find("/llms.txt") != std::string_view::npos || href == "llms.txt" ||
          href.find("/llms-full.txt") != std::string_view::npos || href == "llms-full.txt") {
        if (auto abs = resolve_url(base, href)) {
          if (abs->scheme == "http" || abs->scheme == "https") {
            h.llms_txt_url = abs->href;
            break;
          }
        }
      }
    }
  }
  if (sd.access_status == "login_required") {
    h.page_type = "login_wall";
    h.handoff_hint = "domscape login " + doc.url + " --save-session session.json";
  } else if (sd.access_status == "captcha") {
    h.page_type = "captcha_wall";
    h.handoff_hint = "domscape login " + doc.url + " --save-session session.json (complete check manually; never bypassed)";
  } else if (sd.access_status == "rate_limited") {
    h.page_type = "rate_limited";
    h.handoff_hint = retry_after_sec > 0
                         ? ("Wait " + std::to_string(retry_after_sec) + "s (Retry-After) or lower --max-per-host")
                         : "Retry later with lower --max-per-host";
  } else if (sd.access_status == "blocked") {
    h.page_type = "blocked";
    h.handoff_hint = "domscape login " + doc.url + " --via-cloudflared --save-session session.json (or use an official public API)";
  }
  else if (sd.detected_platform == "pdf") h.page_type = "pdf";
  else if (sd.is_json_document) h.page_type = "api_json";
  else if (sd.is_feed_document) h.page_type = "feed";
  else if (sd.detected_platform == "search_results" || sd.detected_platform == "youtube_search" ||
           sd.detected_platform == "wikipedia_search" ||
           (!h.search_ref.empty() && doc.url.find("search") != std::string::npos)) {
    h.page_type = "search_results";
  } else if (find_in_json_ld(sd.json_ld, {"@type"}) &&
             [&]() { for (const auto& b : sd.json_ld) if (is_json_ld_product(b)) return true; return false; }()) {
    h.page_type = "product";
  } else if (sd.gh_repo.has_value() || sd.gh_blob.has_value()) {
    h.page_type = "repository";
  } else if (h.needs_visual_session || (has_canvas && visible_chars < 120)) {
    h.page_type = "app_shell";
    if (h.handoff_hint.empty()) {
      h.handoff_hint =
          "Ask the user before calling browser_screenshot(action=\"session_open\") for opt-in "
          "Chromium VisualSession (call session_close afterward to return to 0 MB), or use "
          "gpu=\"native\" wireframe / an official API bridge";
    }
  } else if (form_count > 0 && visible_chars < 400) {
    h.page_type = "form";
  } else if (visible_chars >= 200) {
    h.page_type = "article";
  } else {
    h.page_type = "generic";
  }

  // Honest gate-vendor identification (diagnostic only; never bypassed).
  if (h.page_type == "blocked" || h.page_type == "captcha_wall" || h.page_type == "login_wall") {
    std::string sig = to_lower_at(doc.title) + " " + to_lower_at(doc.url) + " " + to_lower_at(sd.access_message);
    for (const auto& n : doc.nodes) {
      if (sig.size() < 4096) {
        sig.push_back(' ');
        sig += to_lower_at(n.name);
      }
    }
    // Also inspect challenge widget tags first (script/iframe/form/meta/link), then divs.
    for (int pass = 0; pass < 2 && sig.size() < 16384; ++pass) {
      for (uint32_t id = 1; id < dom.node_count() && sig.size() < 16384; ++id) {
        const DomNode* dn = dom.node(id);
        if (!dn || dn->type != DomNodeType::Element) continue;
        bool is_high = (dn->tag == "script" || dn->tag == "iframe" ||
                        dn->tag == "form" || dn->tag == "meta" || dn->tag == "link");
        if ((pass == 0 && is_high) || (pass == 1 && dn->tag == "div")) {
          for (const char* ak : {"src", "id", "class", "action", "name", "content"}) {
            if (std::string_view av = dn->get_attr_view(ak); !av.empty()) {
              sig.push_back(' ');
              sig += to_lower_at(av.substr(0, std::min<size_t>(av.size(), 256)));
            }
          }
        }
      }
    }
    if (sig.find("turnstile") != std::string::npos || sig.find("__cf_chl") != std::string::npos ||
        sig.find("cf_chl_opt") != std::string::npos || sig.find("challenges.cloudflare.com") != std::string::npos ||
        sig.find("cf-browser-verification") != std::string::npos) {
      h.gate_vendor = "cloudflare_turnstile";
    } else if (sig.find("datadome") != std::string::npos || sig.find("captcha-delivery.com") != std::string::npos ||
               sig.find("dd_cookie") != std::string::npos) {
      h.gate_vendor = "datadome";
    } else if (sig.find("perimeterx") != std::string::npos || sig.find("px-captcha") != std::string::npos ||
               sig.find("px-cloud.net") != std::string::npos) {
      h.gate_vendor = "perimeterx";
    } else if (sig.find("akamai") != std::string::npos || sig.find("_abck") != std::string::npos ||
               sig.find("bm-verify") != std::string::npos || sig.find("bm_sz") != std::string::npos ||
               sig.find("sensor_data") != std::string::npos || sig.find("akamaized") != std::string::npos) {
      h.gate_vendor = "akamai";
    } else if (sig.find("hcaptcha") != std::string::npos || sig.find("h-captcha") != std::string::npos) {
      h.gate_vendor = "hcaptcha";
    } else if (sig.find("recaptcha") != std::string::npos || sig.find("g-recaptcha") != std::string::npos) {
      h.gate_vendor = "recaptcha";
    } else if ((sig.find("reddit.com") != std::string::npos || sig.find("redd.it") != std::string::npos) &&
               (sig.find("whoa there") != std::string::npos || sig.find("js_challenge") != std::string::npos ||
                sig.find("prove your humanity") != std::string::npos)) {
      h.gate_vendor = "reddit_challenge";
    } else if (h.page_type == "login_wall" || sig.find("accounts.google.com") != std::string::npos ||
               sig.find("login.microsoftonline.com") != std::string::npos ||
               sig.find("auth0.com") != std::string::npos || sig.find("okta.com") != std::string::npos ||
               sig.find("saml") != std::string::npos || sig.find("oauth") != std::string::npos ||
               sig.find("sso") != std::string::npos) {
      h.gate_vendor = "oauth_sso";
    }
  }

  // Official sanctioned API bridge hints for workspace/design mega-apps.
  if (h.page_type == "app_shell" || h.page_type == "blocked" || h.page_type == "login_wall" || h.page_type == "captcha_wall") {
    std::string u_lc = to_lower_at(doc.url);
    if (u_lc.find("figma.com/") != std::string::npos) {
      h.official_api_hint = "Configure X-Figma-Token for api.figma.com in --auth-profile";
    } else if (u_lc.find("notion.so/") != std::string::npos || u_lc.find(".notion.site/") != std::string::npos) {
      h.official_api_hint = "Configure Authorization: Bearer ${NOTION_TOKEN} for api.notion.com in --auth-profile";
    } else if (u_lc.find("linear.app/") != std::string::npos) {
      h.official_api_hint = "Configure Authorization: ${LINEAR_API_KEY} for api.linear.app in --auth-profile";
    } else if (u_lc.find("docs.google.com/document") != std::string::npos) {
      h.official_api_hint = "Configure Authorization: Bearer ${GOOGLE_TOKEN} for docs.googleapis.com in --auth-profile, or use public /export?format=txt / domscape login";
    } else if (u_lc.find("docs.google.com/spreadsheets") != std::string::npos) {
      h.official_api_hint = "Configure Authorization: Bearer ${GOOGLE_TOKEN} for sheets.googleapis.com in --auth-profile, or use public /export?format=csv / domscape login";
    } else if (u_lc.find("docs.google.com/") != std::string::npos) {
      h.official_api_hint = "Configure Google Docs/Sheets REST API token in --auth-profile, use public /export?format=csv|txt, or domscape login";
    } else if (u_lc.find("drive.google.com/") != std::string::npos) {
      h.official_api_hint = "Configure Authorization: Bearer ${GOOGLE_TOKEN} for www.googleapis.com (Drive v3) in --auth-profile, or domscape login";
    } else if (u_lc.find("mail.google.com/") != std::string::npos) {
      h.official_api_hint = "Configure read-only Authorization: Bearer ${GMAIL_TOKEN} for gmail.googleapis.com (Gmail v1 GET) in --auth-profile";
    } else if (u_lc.find("github.com/") != std::string::npos) {
      h.official_api_hint = "Configure Authorization: Bearer ${GITHUB_TOKEN} for api.github.com in --auth-profile";
    } else if (u_lc.find("reddit.com/") != std::string::npos) {
      h.official_api_hint = "Configure Authorization: Bearer ${REDDIT_TOKEN} for oauth.reddit.com in --auth-profile, or use RSS (.rss) / domscape login";
    } else if (u_lc.find("x.com/") != std::string::npos || u_lc.find("twitter.com/") != std::string::npos) {
      h.official_api_hint = "Status URLs use publish.twitter.com oEmbed; configure Bearer token for api.x.com or api.twitter.com (API v2) in --auth-profile";
    } else if (u_lc.find("gitlab.com/") != std::string::npos) {
      h.official_api_hint = "Configure PRIVATE-TOKEN for gitlab.com API v4 in --auth-profile";
    } else if (u_lc.find("slack.com/") != std::string::npos) {
      h.official_api_hint = "Configure Authorization: Bearer ${SLACK_TOKEN} for slack.com/api in --auth-profile";
    } else if (u_lc.find("atlassian.net/") != std::string::npos) {
      h.official_api_hint = "Configure official Jira/Confluence REST API token in --auth-profile";
    }
  }
  return h;
}

Json SchemaExtractor::extract(const DomTree& dom,
                              const StyleEngine& style,
                              const AgentDocument& /*doc*/,
                              const StructuredPageData& sd,
                              const ParsedUrl& page_url,
                              const Json& schema) {
  if (!schema.is_object()) {
    return Json::object({{"ok", false}, {"error", "schema must be a JSON object"}});
  }
  const ParsedUrl base = parse_url(dom.base_url(page_url.href)).value_or(page_url);

  // Repeating list extraction: {"$items": "<css>", "fields": {...}, "limit": N}
  if (std::string items_sel = schema.value_str("$items"); !items_sel.empty()) {
    const Json* flds = schema.find("fields");
    if (!flds || !flds->is_object()) {
      return Json::object({{"ok", false}, {"error", "schema with $items requires 'fields' object"}});
    }
    int limit = std::clamp(static_cast<int>(schema.value_int("limit", 50)), 1, 200);
    auto roots = dom.query_selector_all(0, items_sel);
    Json items = Json::array();
    for (size_t i = 0; i < roots.size() && static_cast<int>(items.size()) < limit; ++i) {
      std::string sample = gather_visible_text_sample(dom, style, roots[i]);
      Json obj = Json::object();
      int matched = 0;
      for (const auto& [k, spec] : flds->as_object()) {
        Json val;
        std::string prov;
        if (extract_field_from_scope(dom, style, sd, base, roots[i], false, k, spec, sample, val, prov)) {
          ++matched;
        }
        obj.set(k, std::move(val));
      }
      if (matched > 0) items.push_back(std::move(obj));
    }
    size_t cnt = items.size();
    return Json::object({
        {"ok", true},
        {"url", page_url.href},
        {"selector", items_sel},
        {"count", cnt},
        {"items", std::move(items)},
    });
  }

  // Single-object extraction
  const Json& fields = (schema.contains("fields") && schema["fields"].is_object()) ? schema["fields"] : schema;
  std::string sample = gather_visible_text_sample(dom, style, dom.body_element() ? dom.body_element() : 0);
  Json data = Json::object();
  Json prov_j = Json::object();
  int matched = 0;
  int total = 0;
  for (const auto& [k, spec] : fields.as_object()) {
    if (!k.empty() && k[0] == '$') continue;
    ++total;
    Json val;
    std::string prov;
    if (extract_field_from_scope(dom, style, sd, base, 0, true, k, spec, sample, val, prov)) {
      ++matched;
    }
    data.set(k, std::move(val));
    prov_j.set(k, std::move(prov));
  }
  return Json::object({
      {"ok", true},
      {"url", page_url.href},
      {"matched_fields", matched},
      {"total_fields", total},
      {"data", std::move(data)},
      {"provenance", std::move(prov_j)},
  });
}

Json ApiDiscovery::extract_apis(const std::vector<NetworkEntry>& net_log,
                                const StructuredPageData& sd,
                                const ParsedUrl& page_url) {
  Json endpoints = Json::array();
  std::unordered_set<std::string> seen;
  for (const auto& ne : net_log) {
    if (!is_api_network_entry(ne)) continue;
    std::string key = ne.method + " " + ne.url;
    if (!seen.insert(key).second) continue;

    Json ep = Json::object({
        {"method", ne.method},
        {"url", ne.url},
        {"status", ne.status_code},
        {"content_type", ne.content_type},
        {"bytes", ne.bytes},
        {"ok", ne.ok},
    });
    if (!ne.body_preview.empty()) {
      if (auto parsed = Json::parse(ne.body_preview)) {
        if (parsed->is_object()) {
          ep.set("root_type", "object");
          Json top_keys = Json::array();
          for (const auto& [k, v] : parsed->as_object()) {
            top_keys.push_back(k);
            if (top_keys.size() >= 16) break;
          }
          ep.set("top_keys", std::move(top_keys));
        } else if (parsed->is_array()) {
          ep.set("root_type", "array");
          ep.set("item_count", parsed->size());
          if (!parsed->empty() && (*parsed)[static_cast<size_t>(0)].is_object()) {
            Json item_keys = Json::array();
            for (const auto& [k, v] : (*parsed)[static_cast<size_t>(0)].as_object()) {
              item_keys.push_back(k);
              if (item_keys.size() >= 16) break;
            }
            ep.set("item_keys", std::move(item_keys));
          }
        }
      }
    }
    endpoints.push_back(std::move(ep));
  }

  Json hydration = Json::array();
  for (const auto& hk : sd.hydration_keys) hydration.push_back(hk);

  Json feeds = Json::array();
  for (const auto& [ft, fu] : sd.meta.feed_links) {
    feeds.push_back(Json::object({{"title", ft}, {"url", fu}}));
  }

  return Json::object({
      {"ok", true},
      {"page_url", page_url.href},
      {"endpoint_count", endpoints.size()},
      {"endpoints", std::move(endpoints)},
      {"hydration", std::move(hydration)},
      {"feeds", std::move(feeds)},
  });
}

std::string ApiDiscovery::render_apis(const Json& apis_json, bool as_json) {
  if (as_json) return apis_json.dump(2);
  std::ostringstream oss;
  const Json* eps = apis_json.find("endpoints");
  size_t ecnt = (eps && eps->is_array()) ? eps->size() : 0;
  oss << "Discovered API endpoints: " << ecnt << "\n";
  if (eps && eps->is_array()) {
    for (const auto& ep : eps->as_array()) {
      oss << "- " << ep.value_str("method") << " " << ep.value_str("url")
          << " [HTTP " << ep.value_int("status") << ", " << ep.value_int("bytes") << "B";
      if (std::string rt = ep.value_str("root_type"); !rt.empty()) oss << ", " << rt;
      if (ep.contains("item_count")) oss << " count=" << ep.value_int("item_count");
      oss << "]\n";
      if (const Json* tk = ep.find("top_keys"); tk && tk->is_array() && !tk->empty()) {
        oss << "  keys: ";
        for (size_t i = 0; i < tk->size(); ++i) {
          if (i > 0) oss << ", ";
          oss << (*tk)[i].as_string_ref();
        }
        oss << "\n";
      }
      if (const Json* ik = ep.find("item_keys"); ik && ik->is_array() && !ik->empty()) {
        oss << "  item_keys: ";
        for (size_t i = 0; i < ik->size(); ++i) {
          if (i > 0) oss << ", ";
          oss << (*ik)[i].as_string_ref();
        }
        oss << "\n";
      }
      oss << "  replay: browser_act(action=\"fetch\", fetch_url=\"" << ep.value_str("url") << "\")\n";
    }
  }
  if (const Json* hyd = apis_json.find("hydration"); hyd && hyd->is_array() && !hyd->empty()) {
    oss << "Hydration blobs: ";
    for (size_t i = 0; i < hyd->size(); ++i) {
      if (i > 0) oss << ", ";
      oss << (*hyd)[i].as_string_ref();
    }
    oss << "\n";
  }
  if (const Json* feeds = apis_json.find("feeds"); feeds && feeds->is_array() && !feeds->empty()) {
    oss << "Feeds:\n";
    for (const auto& f : feeds->as_array()) {
      oss << "- " << f.value_str("title") << ": " << f.value_str("url") << "\n";
    }
  }
  return oss.str();
}

CorpusQueryResult CorpusQueryEngine::query_jsonl(const std::string& path,
                                                 std::string_view query,
                                                 int top_k,
                                                 int max_tokens) {
  CorpusQueryResult res;
  auto qtoks_raw = tokenize_bm25(query);
  if (qtoks_raw.empty()) {
    res.ok = false;
    res.error = "empty query";
    return res;
  }
  std::unordered_set<std::string> qterms(qtoks_raw.begin(), qtoks_raw.end());
  const int k = std::clamp(top_k, 1, 50);

  // Pass 1: streaming stats (doc count, avg passage len, query-term DF) — constant RAM!
  std::unordered_map<std::string, size_t> df;
  for (const auto& qt : qterms) df[qt] = 0;
  size_t total_passages = 0;
  size_t total_terms = 0;

  {
    std::ifstream in(path);
    if (!in.is_open()) {
      res.ok = false;
      res.error = "failed to open corpus file: " + path;
      return res;
    }
    std::string line;
    while (std::getline(in, line)) {
      if (line.empty()) continue;
      auto pj = Json::parse(line);
      if (!pj || !pj->is_object() || !pj->value_bool("ok", true)) continue;
      ++res.docs_scanned;
      std::string title = pj->value_str("title");
      std::string content = pj->value_str("content");
      auto passages = split_passages(content);
      for (const auto& p : passages) {
        ++total_passages;
        auto toks = tokenize_bm25(title + " " + p);
        total_terms += toks.size();
        std::unordered_set<std::string> seen;
        for (const auto& t : toks) {
          if (qterms.count(t) && seen.insert(t).second) {
            df[t] += 1;
          }
        }
      }
    }
  }
  res.passages_scanned = total_passages;
  if (total_passages == 0) {
    res.formatted = format_corpus_hits(res, query, max_tokens);
    res.est_tokens = AgentDomCompiler::estimate_tokens(res.formatted);
    return res;
  }

  const double avgdl = static_cast<double>(total_terms) / static_cast<double>(total_passages);
  constexpr double k1 = 1.2;
  constexpr double b = 0.75;
  std::unordered_map<std::string, double> idf;
  for (const auto& [qt, dcnt] : df) {
    double n = static_cast<double>(total_passages);
    double d = static_cast<double>(dcnt);
    idf[qt] = std::log((n - d + 0.5) / (d + 0.5) + 1.0);
  }

  // Pass 2: score passages and keep bounded top-K
  {
    std::ifstream in(path);
    std::string line;
    while (std::getline(in, line)) {
      if (line.empty()) continue;
      auto pj = Json::parse(line);
      if (!pj || !pj->is_object() || !pj->value_bool("ok", true)) continue;
      std::string url = pj->value_str("final_url");
      if (url.empty()) url = pj->value_str("url");
      std::string title = pj->value_str("title");
      std::string content = pj->value_str("content");
      auto passages = split_passages(content);
      for (auto& p : passages) {
        auto toks = tokenize_bm25(title + " " + p);
        std::unordered_map<std::string, int> tf;
        for (const auto& t : toks) {
          if (qterms.count(t)) tf[t] += 1;
        }
        if (tf.empty()) continue;
        double dl = static_cast<double>(toks.size());
        double score = 0.0;
        for (const auto& [qt, f] : tf) {
          double fd = static_cast<double>(f);
          score += idf[qt] * (fd * (k1 + 1.0)) / (fd + k1 * (1.0 - b + b * dl / std::max(1.0, avgdl)));
        }
        if (score <= 0.0) continue;
        if (static_cast<int>(res.hits.size()) < k) {
          res.hits.push_back({url, title, std::move(p), score});
          std::sort(res.hits.begin(), res.hits.end(),
                    [](const CorpusHit& a, const CorpusHit& b) { return a.score > b.score; });
        } else if (score > res.hits.back().score) {
          res.hits.back() = {url, title, std::move(p), score};
          std::sort(res.hits.begin(), res.hits.end(),
                    [](const CorpusHit& a, const CorpusHit& b) { return a.score > b.score; });
        }
      }
    }
  }
  res.formatted = format_corpus_hits(res, query, max_tokens);
  res.est_tokens = AgentDomCompiler::estimate_tokens(res.formatted);
  return res;
}

CorpusQueryResult CorpusQueryEngine::query_documents(
    const std::vector<std::tuple<std::string, std::string, std::string>>& docs,
    std::string_view query,
    int top_k,
    int max_tokens) {
  CorpusQueryResult res;
  auto qtoks_raw = tokenize_bm25(query);
  if (qtoks_raw.empty()) {
    res.ok = false;
    res.error = "empty query";
    return res;
  }
  std::unordered_set<std::string> qterms(qtoks_raw.begin(), qtoks_raw.end());
  const int k = std::clamp(top_k, 1, 50);

  struct Passage {
    size_t doc_idx;
    std::string text;
    std::unordered_map<std::string, int> tf;
    size_t dl = 0;
  };
  std::vector<Passage> all_p;
  std::unordered_map<std::string, size_t> df;
  for (const auto& qt : qterms) df[qt] = 0;
  size_t total_terms = 0;

  res.docs_scanned = docs.size();
  for (size_t di = 0; di < docs.size(); ++di) {
    const auto& [url, title, content] = docs[di];
    for (auto& p : split_passages(content)) {
      auto toks = tokenize_bm25(title + " " + p);
      total_terms += toks.size();
      std::unordered_map<std::string, int> tf;
      for (const auto& t : toks) {
        if (qterms.count(t)) tf[t] += 1;
      }
      for (const auto& [qt, _] : tf) df[qt] += 1;
      all_p.push_back({di, std::move(p), std::move(tf), toks.size()});
    }
  }
  res.passages_scanned = all_p.size();
  if (all_p.empty()) {
    res.formatted = format_corpus_hits(res, query, max_tokens);
    res.est_tokens = AgentDomCompiler::estimate_tokens(res.formatted);
    return res;
  }

  const double n = static_cast<double>(all_p.size());
  const double avgdl = static_cast<double>(total_terms) / n;
  constexpr double k1 = 1.2;
  constexpr double b = 0.75;
  std::unordered_map<std::string, double> idf;
  for (const auto& [qt, dcnt] : df) {
    double d = static_cast<double>(dcnt);
    idf[qt] = std::log((n - d + 0.5) / (d + 0.5) + 1.0);
  }
  for (auto& p : all_p) {
    if (p.tf.empty()) continue;
    double dl = static_cast<double>(p.dl);
    double score = 0.0;
    for (const auto& [qt, f] : p.tf) {
      double fd = static_cast<double>(f);
      score += idf[qt] * (fd * (k1 + 1.0)) / (fd + k1 * (1.0 - b + b * dl / std::max(1.0, avgdl)));
    }
    const auto& [url, title, _] = docs[p.doc_idx];
    res.hits.push_back({url, title, std::move(p.text), score});
  }
  std::sort(res.hits.begin(), res.hits.end(),
            [](const CorpusHit& a, const CorpusHit& b) { return a.score > b.score; });
  if (static_cast<int>(res.hits.size()) > k) res.hits.resize(static_cast<size_t>(k));
  res.formatted = format_corpus_hits(res, query, max_tokens);
  res.est_tokens = AgentDomCompiler::estimate_tokens(res.formatted);
  return res;
}

}  // namespace aib
