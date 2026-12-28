#include "engine/dom_tree.hpp"

#include "core/memory.hpp"
#include "core/security.hpp"
#include "core/url.hpp"

#include <lexbor/dom/interfaces/attr.h>
#include <lexbor/dom/interfaces/document.h>
#include <lexbor/dom/interfaces/element.h>
#include <lexbor/dom/interfaces/node.h>
#include <lexbor/dom/interfaces/text.h>
#include <lexbor/html/interfaces/document.h>
#include <lexbor/html/interfaces/element.h>
#include <lexbor/html/interfaces/template_element.h>
#include <lexbor/html/parser.h>

#include <algorithm>
#include <cctype>
#include <charconv>
#include <deque>

namespace aib {

namespace {

std::string to_lower_copy(std::string_view s) {
  std::string out(s);
  std::transform(out.begin(), out.end(), out.begin(),
                 [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
  return out;
}

// Selector matching calls this millions of times on large pages, so it avoids the libc call.
constexpr bool is_space(char c) { return c == ' ' || (c >= '\t' && c <= '\r'); }

std::string_view trim_sv(std::string_view s) {
  while (!s.empty() && is_space(s.front())) s.remove_prefix(1);
  while (!s.empty() && is_space(s.back())) s.remove_suffix(1);
  return s;
}

bool is_void_tag(std::string_view tag) {
  return tag == "area" || tag == "base" || tag == "br" || tag == "col" ||
         tag == "embed" || tag == "hr" || tag == "img" || tag == "input" ||
         tag == "link" || tag == "meta" || tag == "param" || tag == "source" ||
         tag == "track" || tag == "wbr";
}

std::vector<std::string_view> split_ws(std::string_view s) {
  std::vector<std::string_view> out;
  size_t i = 0;
  while (i < s.size()) {
    while (i < s.size() && std::isspace(static_cast<unsigned char>(s[i]))) ++i;
    size_t start = i;
    while (i < s.size() && !std::isspace(static_cast<unsigned char>(s[i]))) ++i;
    if (i > start) out.push_back(s.substr(start, i - start));
  }
  return out;
}

std::string escape_html_text(std::string_view s) {
  std::string out;
  out.reserve(s.size());
  for (char c : s) {
    if (c == '&') out += "&amp;";
    else if (c == '<') out += "&lt;";
    else if (c == '>') out += "&gt;";
    else out.push_back(c);
  }
  return out;
}

std::string escape_html_attr(std::string_view s) {
  std::string out;
  out.reserve(s.size());
  for (char c : s) {
    if (c == '&') out += "&amp;";
    else if (c == '"') out += "&quot;";
    else if (c == '<') out += "&lt;";
    else if (c == '>') out += "&gt;";
    else out.push_back(c);
  }
  return out;
}

int element_index_among_siblings(const DomTree& dom, uint32_t node_id, bool from_end = false) {
  const DomNode* n = dom.node(node_id);
  if (!n || n->parent == 0) return 1;
  int idx = 0;
  if (!from_end) {
    for (uint32_t c = dom.node(n->parent)->first_child; c != 0; c = dom.node(c)->next_sibling) {
      if (dom.node(c)->type == DomNodeType::Element) {
        ++idx;
        if (c == node_id) return idx;
      }
    }
  } else {
    for (uint32_t c = dom.node(n->parent)->last_child; c != 0; c = dom.node(c)->prev_sibling) {
      if (dom.node(c)->type == DomNodeType::Element) {
        ++idx;
        if (c == node_id) return idx;
      }
    }
  }
  return idx;
}

int element_index_of_type(const DomTree& dom, uint32_t node_id, bool from_end = false) {
  const DomNode* n = dom.node(node_id);
  if (!n || n->parent == 0 || n->type != DomNodeType::Element) return 1;
  int idx = 0;
  if (!from_end) {
    for (uint32_t c = dom.node(n->parent)->first_child; c != 0; c = dom.node(c)->next_sibling) {
      const DomNode* cn = dom.node(c);
      if (cn->type == DomNodeType::Element && cn->tag == n->tag) {
        ++idx;
        if (c == node_id) return idx;
      }
    }
  } else {
    for (uint32_t c = dom.node(n->parent)->last_child; c != 0; c = dom.node(c)->prev_sibling) {
      const DomNode* cn = dom.node(c);
      if (cn->type == DomNodeType::Element && cn->tag == n->tag) {
        ++idx;
        if (c == node_id) return idx;
      }
    }
  }
  return idx;
}

int element_sibling_count(const DomTree& dom, uint32_t node_id, bool same_tag_only) {
  const DomNode* n = dom.node(node_id);
  if (!n || n->parent == 0) return 1;
  int cnt = 0;
  for (uint32_t c = dom.node(n->parent)->first_child; c != 0; c = dom.node(c)->next_sibling) {
    const DomNode* cn = dom.node(c);
    if (cn->type == DomNodeType::Element && (!same_tag_only || cn->tag == n->tag)) {
      ++cnt;
    }
  }
  return cnt;
}

bool has_uppercase_ascii(std::string_view s) {
  for (char c : s) {
    if (c >= 'A' && c <= 'Z') return true;
  }
  return false;
}

void append_utf8_cp(std::string& out, uint32_t cp) {
  if (cp == 0 || cp > 0x10FFFF) return;
  if (cp < 0x80) {
    out.push_back(static_cast<char>(cp));
  } else if (cp < 0x800) {
    out.push_back(static_cast<char>(0xC0 | (cp >> 6)));
    out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
  } else if (cp < 0x10000) {
    out.push_back(static_cast<char>(0xE0 | (cp >> 12)));
    out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
    out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
  } else {
    out.push_back(static_cast<char>(0xF0 | (cp >> 18)));
    out.push_back(static_cast<char>(0x80 | ((cp >> 12) & 0x3F)));
    out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
    out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
  }
}

std::string unescape_css_ident(std::string_view s) {
  if (s.find('\\') == std::string_view::npos) return std::string(s);
  auto hex_val = [](char c) -> int {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
  };
  std::string out;
  out.reserve(s.size());
  for (size_t i = 0; i < s.size(); ++i) {
    if (s[i] == '\\' && i + 1 < s.size()) {
      int hv = hex_val(s[i + 1]);
      if (hv >= 0) {
        uint32_t cp = 0;
        size_t j = i + 1;
        int digits = 0;
        while (j < s.size() && digits < 6) {
          int d = hex_val(s[j]);
          if (d < 0) break;
          cp = (cp << 4) | static_cast<uint32_t>(d);
          ++j;
          ++digits;
        }
        // CSS Syntax §4.3.7: consume one optional trailing whitespace char after hex escape
        if (j < s.size() && (s[j] == ' ' || s[j] == '\t' || s[j] == '\n' || s[j] == '\r')) {
          if (s[j] == '\r' && j + 1 < s.size() && s[j + 1] == '\n') ++j;
          ++j;
        }
        append_utf8_cp(out, cp);
        i = j - 1;
      } else {
        ++i;
        out.push_back(s[i]);
      }
    } else {
      out.push_back(s[i]);
    }
  }
  return out;
}

// Split ":nth-child(An+B of S)" into (An+B, optional S) respecting quotes/parens/brackets.
void split_nth_of_clause(std::string_view arg, std::string_view& nth_part, std::string_view& of_sel) {
  nth_part = trim_sv(arg);
  of_sel = {};
  int paren = 0, bracket = 0;
  char in_q = 0;
  for (size_t i = 0; i + 3 <= arg.size(); ++i) {
    char c = arg[i];
    if (c == '\\' && i + 1 < arg.size()) { ++i; continue; }
    if (in_q) {
      if (c == in_q) in_q = 0;
      continue;
    }
    if (c == '"' || c == '\'') { in_q = c; continue; }
    if (c == '(') { ++paren; continue; }
    if (c == ')' && paren > 0) { --paren; continue; }
    if (c == '[') { ++bracket; continue; }
    if (c == ']' && bracket > 0) { --bracket; continue; }
    if (paren == 0 && bracket == 0 && i > 0 &&
        std::isspace(static_cast<unsigned char>(arg[i - 1])) &&
        (c == 'o' || c == 'O') && (arg[i + 1] == 'f' || arg[i + 1] == 'F') &&
        i + 2 < arg.size() && std::isspace(static_cast<unsigned char>(arg[i + 2]))) {
      nth_part = trim_sv(arg.substr(0, i));
      of_sel = trim_sv(arg.substr(i + 2));
      return;
    }
  }
}

bool match_nth(std::string_view expr, int index_1based) {
  std::string s = to_lower_copy(trim_sv(expr));
  if (s.empty() || index_1based <= 0) return false;
  if (s == "odd") return (index_1based % 2) == 1;
  if (s == "even") return (index_1based % 2) == 0;
  // Remove all ASCII whitespace so "n + 3", "2n - 1", "+ 2n + 1" parse cleanly!
  s.erase(std::remove_if(s.begin(), s.end(),
                         [](unsigned char c) { return std::isspace(c) != 0; }),
          s.end());
  if (s.empty()) return false;

  size_t npos = s.find('n');
  if (npos == std::string::npos) {
    std::string_view sv(s);
    if (!sv.empty() && sv.front() == '+') sv.remove_prefix(1);
    int k = 0;
    auto r = std::from_chars(sv.data(), sv.data() + sv.size(), k);
    return r.ec == std::errc() && r.ptr == sv.data() + sv.size() && index_1based == k;
  }
  int a = 1;
  std::string_view a_sv = std::string_view(s).substr(0, npos);
  if (a_sv == "-") {
    a = -1;
  } else if (!a_sv.empty() && a_sv != "+") {
    if (a_sv.front() == '+') a_sv.remove_prefix(1);
    auto r = std::from_chars(a_sv.data(), a_sv.data() + a_sv.size(), a);
    if (r.ec != std::errc() || r.ptr != a_sv.data() + a_sv.size()) return false;
  }
  int b = 0;
  std::string_view b_sv = std::string_view(s).substr(npos + 1);
  if (!b_sv.empty()) {
    if (b_sv.front() != '+' && b_sv.front() != '-') return false;
    if (b_sv.front() == '+') b_sv.remove_prefix(1);
    auto r = std::from_chars(b_sv.data(), b_sv.data() + b_sv.size(), b);
    if (r.ec != std::errc() || r.ptr != b_sv.data() + b_sv.size()) return false;
  }
  if (a == 0) return index_1based == b;
  int diff = index_1based - b;
  if (a > 0) return diff >= 0 && (diff % a) == 0;
  return diff <= 0 && (diff % a) == 0;
}

}  // namespace

std::string_view DomNode::get_attr_view(std::string_view lower_name) const {
  for (const auto& a : attrs) {
    if (a.name == lower_name) return a.value;
  }
  return {};
}

bool DomNode::has_attr_lower(std::string_view lower_name) const {
  for (const auto& a : attrs) {
    if (a.name == lower_name) return true;
  }
  return false;
}

std::string DomNode::get_attr(std::string_view name) const {
  if (!has_uppercase_ascii(name)) {
    return std::string(get_attr_view(name));
  }
  std::string nl = to_lower_copy(name);
  return std::string(get_attr_view(nl));
}

bool DomNode::has_attr(std::string_view name) const {
  if (!has_uppercase_ascii(name)) {
    return has_attr_lower(name);
  }
  std::string nl = to_lower_copy(name);
  return has_attr_lower(nl);
}

void DomNode::set_attr(std::string_view name, std::string_view value) {
  std::string nl = to_lower_copy(name);
  for (auto& a : attrs) {
    if (a.name == nl) {
      a.value = std::string(value);
      return;
    }
  }
  attrs.push_back({std::move(nl), std::string(value)});
}

void DomNode::remove_attr(std::string_view name) {
  std::string nl = to_lower_copy(name);
  attrs.erase(std::remove_if(attrs.begin(), attrs.end(),
                             [&](const DomAttr& a) { return a.name == nl; }),
              attrs.end());
}

DomTree::DomTree() {
  clear();
}

void DomTree::clear() {
  nodes_.clear();
  std::unordered_map<uint32_t, DomLiveState>().swap(live_states_);
  custom_validities_.clear();
  live_files_.clear();
  custom_title_.clear();
  std::vector<DomMutationRecord>().swap(pending_mutations_);
  version_ = 1;
  last_mutation_time_ = std::chrono::steady_clock::now();
  DomNode doc;
  doc.id = 0;
  doc.type = DomNodeType::Document;
  doc.tag = "#document";
  nodes_.push_back(std::move(doc));
}

void DomTree::bump_version() {
  ++version_;
  last_mutation_time_ = std::chrono::steady_clock::now();
}

double DomTree::ms_since_last_mutation() const {
  return std::chrono::duration<double, std::milli>(
             std::chrono::steady_clock::now() - last_mutation_time_)
      .count();
}

void DomTree::record_mutation(DomMutationRecord rec) {
  bump_version();
  if (!track_mutations_) return;
  rec.seq = version_;
  if (pending_mutations_.size() < 2048) {
    pending_mutations_.push_back(std::move(rec));
  }
}

std::vector<DomMutationRecord> DomTree::consume_mutations() {
  std::vector<DomMutationRecord> out;
  out.swap(pending_mutations_);
  return out;
}

namespace {
constexpr int kMaxDomDepth = 256;
}  // namespace

int DomTree::depth_of(uint32_t id) const {
  int d = 0;
  while (id != 0 && d <= kMaxDomDepth) {
    id = nodes_[id].parent != 0 ? nodes_[id].parent : nodes_[id].shadow_host;
    ++d;
  }
  return d;
}

bool DomTree::too_deep(uint32_t parent_id, uint32_t child_id) const {
  const int room = kMaxDomDepth - depth_of(parent_id) - 1;
  if (room < 0) return true;
  std::vector<std::pair<uint32_t, int>> stack{{child_id, 0}};
  while (!stack.empty()) {
    auto [id, height] = stack.back();
    stack.pop_back();
    if (height > room) return true;
    for (uint32_t c = nodes_[id].first_child; c != 0; c = nodes_[c].next_sibling) {
      stack.push_back({c, height + 1});
    }
    if (nodes_[id].shadow_root != 0) stack.push_back({nodes_[id].shadow_root, height + 1});
  }
  return false;
}

// Node ids are never reused (element refs point at them), but the strings of a
// removed subtree that no script has seen can be freed.
void DomTree::release_if_unseen(uint32_t root_id) {
  if (observers_active_) return;
  std::vector<uint32_t> sub{root_id};
  for (size_t i = 0; i < sub.size(); ++i) {
    const DomNode& n = nodes_[sub[i]];
    if (n.js_seen || n.has_event_listener) return;
    for (uint32_t c = n.first_child; c != 0; c = nodes_[c].next_sibling) sub.push_back(c);
    if (n.shadow_root != 0) sub.push_back(n.shadow_root);
  }
  for (uint32_t id : sub) {
    std::string().swap(nodes_[id].text);
    std::vector<DomAttr>().swap(nodes_[id].attrs);
  }
}

void DomTree::import_lxb_children(void* lxb_node_ptr, uint32_t parent_id) {
  // Iterative, with capped depth: a hostile page must not overflow the stack here
  // or in the recursive tree walks that follow.
  struct Frame {
    lxb_dom_node_t* cur;
    uint32_t parent;
    int depth;
  };
  std::vector<Frame> stack{{static_cast<lxb_dom_node_t*>(lxb_node_ptr)->first_child,
                            parent_id, depth_of(parent_id)}};
  while (!stack.empty()) {
    auto [cur, parent, depth] = stack.back();
    stack.pop_back();
    if (cur == nullptr) continue;
    stack.push_back({cur->next, parent, depth});
    if (cur->type == LXB_DOM_NODE_TYPE_ELEMENT) {
      auto* elem = lxb_dom_interface_element(cur);
      size_t name_len = 0;
      const lxb_char_t* name_ptr = lxb_dom_element_local_name(elem, &name_len);
      if (!name_ptr || name_len == 0) continue;
      std::string tag = to_lower_copy(
          std::string_view(reinterpret_cast<const char*>(name_ptr), name_len));
      uint32_t child_id = create_element(tag);
      DomNode* dn = node(child_id);
      for (lxb_dom_attr_t* attr = lxb_dom_element_first_attribute(elem);
           attr != nullptr; attr = lxb_dom_element_next_attribute(attr)) {
        size_t alen = 0, vlen = 0;
        const lxb_char_t* aname = lxb_dom_attr_local_name(attr, &alen);
        const lxb_char_t* aval = lxb_dom_attr_value(attr, &vlen);
        if (aname && alen > 0) {
          std::string k = to_lower_copy(
              std::string_view(reinterpret_cast<const char*>(aname), alen));
          std::string v = aval ? std::string(reinterpret_cast<const char*>(aval), vlen) : "";
          dn->attrs.push_back({std::move(k), std::move(v)});
        }
      }
      attach_single_child(parent, child_id);
      lxb_dom_node_t* next_child = cur->first_child;
      uint32_t next_parent = child_id;
      // <math><template> and <svg><template> are ordinary elements without a content fragment.
      if (tag == "template" && cur->ns == LXB_NS_HTML) {
        auto* tpl = lxb_html_interface_template(cur);
        next_parent = ensure_template_content(child_id);
        next_child = tpl && tpl->content && next_parent != 0
                         ? lxb_dom_interface_node(tpl->content)->first_child
                         : nullptr;
      }
      // At the limit, deeper elements become siblings (browsers do the same).
      const bool full = depth + 1 >= kMaxDomDepth;
      stack.push_back({next_child, full ? parent : next_parent, full ? depth : depth + 1});
    } else if (cur->type == LXB_DOM_NODE_TYPE_TEXT) {
      size_t len = 0;
      const lxb_char_t* txt = lxb_dom_node_text_content(cur, &len);
      if (txt && len > 0) {
        uint32_t tid = create_text(std::string_view(reinterpret_cast<const char*>(txt), len));
        attach_single_child(parent, tid);
      }
    } else if (cur->type == LXB_DOM_NODE_TYPE_COMMENT) {
      size_t len = 0;
      const lxb_char_t* txt = lxb_dom_node_text_content(cur, &len);
      uint32_t cid = create_comment(
          txt && len > 0 ? std::string_view(reinterpret_cast<const char*>(txt), len)
                         : std::string_view{});
      attach_single_child(parent, cid);
    }
  }
}

void DomTree::strip_script_bodies() {
  for (auto& n : nodes_) {
    if (n.type != DomNodeType::Element || n.tag != "script") continue;
    std::string t = to_lower_copy(n.get_attr_view("type"));
    if (t == "application/json" || t == "application/ld+json" || t == "importmap") continue;
    for (uint32_t c = n.first_child; c != 0; c = nodes_[c].next_sibling) {
      if (nodes_[c].type == DomNodeType::Text && !nodes_[c].text.empty()) {
        nodes_[c].text.clear();
        nodes_[c].text.shrink_to_fit();
      }
    }
  }
}

void DomTree::shrink_to_fit() {
  for (auto& n : nodes_) {
    n.tag.shrink_to_fit();
    n.text.shrink_to_fit();
    n.attrs.shrink_to_fit();
  }
  nodes_.shrink_to_fit();
}

void DomTree::parse_html(std::string_view html) {
  clear();
  bool prev_track = track_mutations_;
  track_mutations_ = false;
  lxb_html_document_t* lxb_doc = lxb_html_document_create();
  if (lxb_doc) {
    lxb_status_t st = lxb_html_document_parse(
        lxb_doc, reinterpret_cast<const lxb_char_t*>(html.data()), html.size());
    if (st == LXB_STATUS_OK) {
      import_lxb_children(lxb_dom_interface_node(lxb_doc), 0);
    }
    lxb_html_document_destroy(lxb_doc);
  }
  track_mutations_ = prev_track;
  bump_version();
  if (html.size() >= 64 * 1024) {
    trim_process_heap();
  }
}

void DomTree::set_inner_html(uint32_t node_id, std::string_view html_fragment) {
  if (node_id == 0 || node_id >= nodes_.size()) return;
  DomNodeType nt = nodes_[node_id].type;
  if (nt != DomNodeType::Element && nt != DomNodeType::ShadowRoot &&
      nt != DomNodeType::DocumentFragment) {
    return;
  }
  uint32_t target_id = node_id;
  std::string ctx_tag = (nt == DomNodeType::Element && !nodes_[node_id].tag.empty())
                            ? nodes_[node_id].tag
                            : std::string("div");
  if (nt == DomNodeType::Element && nodes_[node_id].tag == "template") {
    target_id = ensure_template_content(node_id);
    if (target_id == 0) return;
    ctx_tag = "div";
  }

  std::vector<uint32_t> removed;
  for (uint32_t c = nodes_[target_id].first_child; c != 0; c = nodes_[c].next_sibling) {
    removed.push_back(c);
  }
  bool prev_track = track_mutations_;
  track_mutations_ = false;
  clear_children(target_id);

  std::vector<uint32_t> added;
  if (!html_fragment.empty()) {
    lxb_html_document_t* lxb_doc = lxb_html_document_create();
    if (lxb_doc) {
      lxb_dom_element_t* ctx = lxb_dom_document_create_element(
          &lxb_doc->dom_document,
          reinterpret_cast<const lxb_char_t*>(ctx_tag.data()), ctx_tag.size(), nullptr);
      lxb_dom_node_t* frag = lxb_html_document_parse_fragment(
          lxb_doc, ctx, reinterpret_cast<const lxb_char_t*>(html_fragment.data()),
          html_fragment.size());
      if (frag) {
        import_lxb_children(frag, target_id);
      }
      lxb_html_document_destroy(lxb_doc);
    }
    for (uint32_t c = nodes_[target_id].first_child; c != 0; c = nodes_[c].next_sibling) {
      added.push_back(c);
    }
  }
  track_mutations_ = prev_track;

  DomMutationRecord rec;
  rec.kind = "childList";
  rec.target_id = target_id;
  rec.root_id = get_root_node(target_id);
  for (uint32_t id : removed) release_if_unseen(id);
  rec.added = std::move(added);
  rec.removed = std::move(removed);
  record_mutation(std::move(rec));
}

uint32_t DomTree::parse_fragment_into_doc_frag(std::string_view html_fragment,
                                               std::string_view context_tag) {
  uint32_t frag_id = create_fragment();
  if (html_fragment.empty()) return frag_id;
  std::string ctx_tag = context_tag.empty() ? std::string("div") : std::string(context_tag);
  bool prev_track = track_mutations_;
  track_mutations_ = false;
  lxb_html_document_t* lxb_doc = lxb_html_document_create();
  if (lxb_doc) {
    lxb_dom_element_t* ctx = lxb_dom_document_create_element(
        &lxb_doc->dom_document,
        reinterpret_cast<const lxb_char_t*>(ctx_tag.data()), ctx_tag.size(), nullptr);
    lxb_dom_node_t* frag = lxb_html_document_parse_fragment(
        lxb_doc, ctx, reinterpret_cast<const lxb_char_t*>(html_fragment.data()),
        html_fragment.size());
    if (frag) import_lxb_children(frag, frag_id);
    lxb_html_document_destroy(lxb_doc);
  }
  track_mutations_ = prev_track;
  return frag_id;
}

uint32_t DomTree::create_element(std::string_view tag) {
  uint32_t id = static_cast<uint32_t>(nodes_.size());
  DomNode n;
  n.id = id;
  n.type = DomNodeType::Element;
  n.tag = to_lower_copy(tag);
  nodes_.push_back(std::move(n));
  return id;
}

uint32_t DomTree::create_text(std::string_view text) {
  uint32_t id = static_cast<uint32_t>(nodes_.size());
  DomNode n;
  n.id = id;
  n.type = DomNodeType::Text;
  n.text = std::string(text);
  nodes_.push_back(std::move(n));
  return id;
}

uint32_t DomTree::create_comment(std::string_view text) {
  uint32_t id = static_cast<uint32_t>(nodes_.size());
  DomNode n;
  n.id = id;
  n.type = DomNodeType::Comment;
  n.text = std::string(text);
  nodes_.push_back(std::move(n));
  return id;
}

uint32_t DomTree::create_fragment() {
  uint32_t id = static_cast<uint32_t>(nodes_.size());
  DomNode n;
  n.id = id;
  n.type = DomNodeType::DocumentFragment;
  n.tag = "#document-fragment";
  nodes_.push_back(std::move(n));
  return id;
}

uint32_t DomTree::attach_shadow(uint32_t host_id, bool open) {
  if (host_id == 0 || host_id >= nodes_.size()) return 0;
  if (nodes_[host_id].type != DomNodeType::Element) return 0;
  if (nodes_[host_id].shadow_root != 0) return 0;  // already has shadow root
  uint32_t sr_id = static_cast<uint32_t>(nodes_.size());
  DomNode sr;
  sr.id = sr_id;
  sr.type = DomNodeType::ShadowRoot;
  sr.tag = "#shadow-root";
  sr.shadow_host = host_id;
  sr.shadow_open = open;
  nodes_.push_back(std::move(sr));
  nodes_[host_id].shadow_root = sr_id;
  bump_version();
  return sr_id;
}

uint32_t DomTree::ensure_template_content(uint32_t template_id) {
  if (template_id == 0 || template_id >= nodes_.size()) return 0;
  if (nodes_[template_id].type != DomNodeType::Element || nodes_[template_id].tag != "template") {
    return 0;
  }
  if (nodes_[template_id].template_content != 0) {
    return nodes_[template_id].template_content;
  }
  uint32_t frag_id = create_fragment();
  nodes_[template_id].template_content = frag_id;
  return frag_id;
}

uint32_t DomTree::template_content_id(uint32_t template_id) const {
  if (template_id == 0 || template_id >= nodes_.size()) return 0;
  return nodes_[template_id].template_content;
}

uint32_t DomTree::clone_node(uint32_t node_id, bool deep) {
  if (node_id == 0 || node_id >= nodes_.size()) return 0;
  DomNode src = nodes_[node_id];
  const uint32_t src_tpl = src.template_content;
  uint32_t copy_id = static_cast<uint32_t>(nodes_.size());
  DomNode copy;
  copy.id = copy_id;
  copy.type = src.type;
  copy.tag = src.tag;
  copy.text = src.text;
  copy.attrs = src.attrs;
  nodes_.push_back(std::move(copy));
  if (auto lit = live_states_.find(node_id); lit != live_states_.end()) {
    live_states_[copy_id] = lit->second;
  }

  if (deep) {
    uint32_t cur = nodes_[node_id].first_child;
    while (cur != 0) {
      uint32_t next = nodes_[cur].next_sibling;
      uint32_t child_copy = clone_node(cur, true);
      if (child_copy != 0) attach_single_child(copy_id, child_copy);
      cur = next;
    }
    if (src_tpl != 0) {
      uint32_t tpl_copy = clone_node(src_tpl, true);
      nodes_[copy_id].template_content = tpl_copy;
    }
  }
  return copy_id;
}

void DomTree::attach_single_child(uint32_t parent_id, uint32_t child_id) {
  if (child_id == 0 || parent_id == child_id || contains(child_id, parent_id) ||
      too_deep(parent_id, child_id)) {
    return;
  }
  if (nodes_[child_id].parent != 0) {
    uint32_t old_p = nodes_[child_id].parent;
    DomNode& c = nodes_[child_id];
    DomNode& op = nodes_[old_p];
    if (c.prev_sibling != 0) nodes_[c.prev_sibling].next_sibling = c.next_sibling;
    else op.first_child = c.next_sibling;
    if (c.next_sibling != 0) nodes_[c.next_sibling].prev_sibling = c.prev_sibling;
    else op.last_child = c.prev_sibling;
    c.parent = c.prev_sibling = c.next_sibling = 0;
  }
  DomNode& p = nodes_[parent_id];
  DomNode& c = nodes_[child_id];
  c.parent = parent_id;
  c.prev_sibling = p.last_child;
  c.next_sibling = 0;
  if (p.last_child != 0) nodes_[p.last_child].next_sibling = child_id;
  else p.first_child = child_id;
  p.last_child = child_id;
}

void DomTree::insert_single_before(uint32_t parent_id, uint32_t new_child, uint32_t ref_child) {
  if (new_child == 0 || parent_id == new_child || new_child == ref_child ||
      contains(new_child, parent_id) || too_deep(parent_id, new_child)) {
    return;
  }
  if (ref_child == 0 || ref_child >= nodes_.size() || nodes_[ref_child].parent != parent_id) {
    attach_single_child(parent_id, new_child);
    return;
  }
  if (nodes_[new_child].parent != 0) {
    uint32_t old_p = nodes_[new_child].parent;
    DomNode& c = nodes_[new_child];
    DomNode& op = nodes_[old_p];
    if (c.prev_sibling != 0) nodes_[c.prev_sibling].next_sibling = c.next_sibling;
    else op.first_child = c.next_sibling;
    if (c.next_sibling != 0) nodes_[c.next_sibling].prev_sibling = c.prev_sibling;
    else op.last_child = c.prev_sibling;
    c.parent = c.prev_sibling = c.next_sibling = 0;
  }
  uint32_t prev = nodes_[ref_child].prev_sibling;
  nodes_[new_child].parent = parent_id;
  nodes_[new_child].prev_sibling = prev;
  nodes_[new_child].next_sibling = ref_child;
  nodes_[ref_child].prev_sibling = new_child;
  if (prev != 0) nodes_[prev].next_sibling = new_child;
  else nodes_[parent_id].first_child = new_child;
}

void DomTree::append_child(uint32_t parent_id, uint32_t child_id) {
  if (parent_id >= nodes_.size() || child_id == 0 || child_id >= nodes_.size() ||
      parent_id == child_id) {
    return;
  }
  std::vector<uint32_t> added;
  if (nodes_[child_id].type == DomNodeType::DocumentFragment) {
    // Atomically move all children of DocumentFragment into parent
    uint32_t cur = nodes_[child_id].first_child;
    while (cur != 0) {
      uint32_t next = nodes_[cur].next_sibling;
      attach_single_child(parent_id, cur);
      added.push_back(cur);
      cur = next;
    }
    nodes_[child_id].first_child = 0;
    nodes_[child_id].last_child = 0;
  } else {
    attach_single_child(parent_id, child_id);
    added.push_back(child_id);
  }
  if (!added.empty()) {
    DomMutationRecord rec;
    rec.kind = "childList";
    rec.target_id = parent_id;
    rec.root_id = get_root_node(parent_id);
    rec.added = std::move(added);
    record_mutation(std::move(rec));
  }
}

void DomTree::insert_before(uint32_t parent_id, uint32_t new_child, uint32_t ref_child) {
  if (parent_id >= nodes_.size() || new_child == 0 || new_child >= nodes_.size() ||
      parent_id == new_child || new_child == ref_child) {
    return;
  }
  if (ref_child == 0) {
    append_child(parent_id, new_child);
    return;
  }
  std::vector<uint32_t> added;
  if (nodes_[new_child].type == DomNodeType::DocumentFragment) {
    uint32_t cur = nodes_[new_child].first_child;
    while (cur != 0) {
      uint32_t next = nodes_[cur].next_sibling;
      insert_single_before(parent_id, cur, ref_child);
      added.push_back(cur);
      cur = next;
    }
    nodes_[new_child].first_child = 0;
    nodes_[new_child].last_child = 0;
  } else {
    insert_single_before(parent_id, new_child, ref_child);
    added.push_back(new_child);
  }
  if (!added.empty()) {
    DomMutationRecord rec;
    rec.kind = "childList";
    rec.target_id = parent_id;
    rec.root_id = get_root_node(parent_id);
    rec.added = std::move(added);
    record_mutation(std::move(rec));
  }
}

void DomTree::replace_child(uint32_t parent_id, uint32_t new_child, uint32_t old_child) {
  if (parent_id >= nodes_.size() || old_child == 0 || old_child >= nodes_.size()) return;
  if (new_child == old_child || contains(new_child, parent_id)) return;
  if (nodes_[old_child].parent != parent_id) return;
  insert_before(parent_id, new_child, old_child);
  remove_child(parent_id, old_child);
}

void DomTree::remove_child(uint32_t parent_id, uint32_t child_id) {
  if (parent_id >= nodes_.size() || child_id == 0 || child_id >= nodes_.size()) return;
  DomNode& c = nodes_[child_id];
  if (c.parent != parent_id) return;
  DomNode& p = nodes_[parent_id];
  if (c.prev_sibling != 0) nodes_[c.prev_sibling].next_sibling = c.next_sibling;
  else p.first_child = c.next_sibling;
  if (c.next_sibling != 0) nodes_[c.next_sibling].prev_sibling = c.prev_sibling;
  else p.last_child = c.prev_sibling;
  c.parent = c.prev_sibling = c.next_sibling = 0;

  DomMutationRecord rec;
  rec.kind = "childList";
  rec.target_id = parent_id;
  rec.root_id = get_root_node(parent_id);
  rec.removed.push_back(child_id);
  record_mutation(std::move(rec));
}

void DomTree::clear_children(uint32_t node_id) {
  if (node_id >= nodes_.size()) return;
  std::vector<uint32_t> removed;
  uint32_t cur = nodes_[node_id].first_child;
  while (cur != 0) {
    uint32_t next = nodes_[cur].next_sibling;
    nodes_[cur].parent = nodes_[cur].prev_sibling = nodes_[cur].next_sibling = 0;
    removed.push_back(cur);
    cur = next;
  }
  nodes_[node_id].first_child = 0;
  nodes_[node_id].last_child = 0;
  if (!removed.empty()) {
    DomMutationRecord rec;
    rec.kind = "childList";
    rec.target_id = node_id;
    rec.root_id = get_root_node(node_id);
    rec.removed = std::move(removed);
    record_mutation(std::move(rec));
  }
}

void DomTree::set_attr(uint32_t node_id, std::string_view name, std::string_view value) {
  DomNode* n = node(node_id);
  if (!n) return;
  std::string nl = to_lower_copy(name);
  std::string old_val = n->get_attr(nl);
  n->set_attr(nl, value);
  if (nl == "value") set_input_value(node_id, value);
  if (nl == "checked") set_input_checked(node_id, true);

  DomMutationRecord rec;
  rec.kind = "attributes";
  rec.target_id = node_id;
  rec.root_id = get_root_node(node_id);
  rec.attr_name = std::move(nl);
  rec.old_value = std::move(old_val);
  record_mutation(std::move(rec));
}

void DomTree::remove_attr(uint32_t node_id, std::string_view name) {
  DomNode* n = node(node_id);
  if (!n) return;
  std::string nl = to_lower_copy(name);
  if (!n->has_attr(nl)) return;
  std::string old_val = n->get_attr(nl);
  n->remove_attr(nl);
  if (nl == "checked") set_input_checked(node_id, false);

  DomMutationRecord rec;
  rec.kind = "attributes";
  rec.target_id = node_id;
  rec.root_id = get_root_node(node_id);
  rec.attr_name = std::move(nl);
  rec.old_value = std::move(old_val);
  record_mutation(std::move(rec));
}

DomNode* DomTree::node(uint32_t id) {
  return id < nodes_.size() ? &nodes_[id] : nullptr;
}

const DomNode* DomTree::node(uint32_t id) const {
  return id < nodes_.size() ? &nodes_[id] : nullptr;
}

uint32_t DomTree::get_root_node(uint32_t id) const {
  uint32_t cur = id;
  size_t guard = 0;
  while (cur != 0 && cur < nodes_.size() && guard++ < 512) {
    const DomNode& n = nodes_[cur];
    if (n.type == DomNodeType::ShadowRoot || n.type == DomNodeType::Document ||
        n.type == DomNodeType::DocumentFragment) {
      return cur;
    }
    if (n.parent == 0) {
      for (uint32_t c = nodes_[0].first_child; c != 0; c = nodes_[c].next_sibling) {
        if (c == cur) return 0;
      }
      return cur;
    }
    cur = n.parent;
  }
  return 0;
}

bool DomTree::is_connected(uint32_t id) const {
  if (id == 0) return true;
  if (id >= nodes_.size()) return false;
  return contains(0, id, /*pierce_shadow=*/true);
}

bool DomTree::contains(uint32_t ancestor, uint32_t target, bool pierce_shadow) const {
  uint32_t cur = target;
  size_t guard = 0;
  while (cur < nodes_.size() && guard++ < 512) {
    if (cur == ancestor) return true;
    const DomNode& n = nodes_[cur];
    if (n.parent != 0) {
      cur = n.parent;
    } else if (pierce_shadow && n.type == DomNodeType::ShadowRoot && n.shadow_host != 0) {
      cur = n.shadow_host;
    } else if (cur != 0) {
      // Check if parent is document (0)
      if (n.type == DomNodeType::Element || n.type == DomNodeType::Text ||
          n.type == DomNodeType::Comment) {
        if (nodes_[0].first_child != 0) {
          for (uint32_t c = nodes_[0].first_child; c != 0; c = nodes_[c].next_sibling) {
            if (c == cur) return ancestor == 0;
          }
        }
      }
      break;
    } else {
      break;
    }
  }
  return false;
}

std::string DomTree::base_url(const std::string& page_url) const {
  const DomNode* html = node(document_element());
  for (uint32_t h = html ? html->first_child : 0; h != 0; h = node(h)->next_sibling) {
    if (node(h)->tag != "head") continue;
    for (uint32_t c = node(h)->first_child; c != 0; c = node(c)->next_sibling) {
      if (node(c)->tag != "base" || !node(c)->has_attr("href")) continue;
      auto base = resolve_url(page_url, trim_sv(node(c)->get_attr_view("href")));
      return base && (base->scheme == "http" || base->scheme == "https") ? base->href : page_url;
    }
    break;
  }
  return page_url;
}

uint32_t DomTree::document_element() const {
  for (uint32_t c = nodes_[0].first_child; c != 0; c = nodes_[c].next_sibling) {
    if (nodes_[c].type == DomNodeType::Element && nodes_[c].tag == "html") return c;
  }
  return 0;
}

uint32_t DomTree::head_element() const {
  uint32_t html = document_element();
  if (html == 0) return 0;
  for (uint32_t c = nodes_[html].first_child; c != 0; c = nodes_[c].next_sibling) {
    if (nodes_[c].type == DomNodeType::Element && nodes_[c].tag == "head") return c;
  }
  return 0;
}

uint32_t DomTree::body_element() const {
  uint32_t html = document_element();
  if (html == 0) return 0;
  for (uint32_t c = nodes_[html].first_child; c != 0; c = nodes_[c].next_sibling) {
    if (nodes_[c].type == DomNodeType::Element && nodes_[c].tag == "body") return c;
  }
  return 0;
}

std::string DomTree::title() const {
  if (!custom_title_.empty()) return custom_title_;
  auto titles = get_elements_by_tag(0, "title");
  if (!titles.empty()) {
    std::string raw;
    for (uint32_t c = nodes_[titles[0]].first_child; c != 0; c = nodes_[c].next_sibling) {
      if (nodes_[c].type == DomNodeType::Text) raw += nodes_[c].text;
    }
    return SecurityPolicy::sanitize_untrusted_text(raw, true);
  }
  return {};
}

void DomTree::set_title(std::string_view t) {
  custom_title_ = std::string(t);
  bump_version();
}

std::string DomTree::text_content(uint32_t node_id) const {
  const DomNode* n = node(node_id);
  if (!n) return {};
  if (n->type == DomNodeType::Text || n->type == DomNodeType::Comment) return n->text;
  std::string out;
  for (uint32_t c = n->first_child; c != 0; c = nodes_[c].next_sibling) {
    if (nodes_[c].type != DomNodeType::Comment) {
      out += text_content(c);
    }
  }
  return out;
}

void DomTree::set_text_content(uint32_t node_id, std::string_view text) {
  if (node_id >= nodes_.size()) return;
  if (nodes_[node_id].type == DomNodeType::Text || nodes_[node_id].type == DomNodeType::Comment) {
    std::string old = nodes_[node_id].text;
    nodes_[node_id].text = std::string(text);
    DomMutationRecord rec;
    rec.kind = "characterData";
    rec.target_id = node_id;
    rec.root_id = get_root_node(node_id);
    rec.old_value = std::move(old);
    record_mutation(std::move(rec));
    return;
  }
  const uint32_t only = nodes_[node_id].first_child;
  if (!observers_active_ && !text.empty() && only != 0 && only == nodes_[node_id].last_child &&
      nodes_[only].type == DomNodeType::Text && !nodes_[only].js_seen) {
    nodes_[only].text = std::string(text);
    DomMutationRecord rec;
    rec.kind = "childList";
    rec.target_id = node_id;
    rec.root_id = get_root_node(node_id);
    rec.added = {only};
    rec.removed = {only};
    record_mutation(std::move(rec));
    return;
  }
  std::vector<uint32_t> removed;
  for (uint32_t c = nodes_[node_id].first_child; c != 0; c = nodes_[c].next_sibling) {
    removed.push_back(c);
  }
  bool prev_track = track_mutations_;
  track_mutations_ = false;
  clear_children(node_id);
  std::vector<uint32_t> added;
  if (!text.empty()) {
    uint32_t tid = create_text(text);
    attach_single_child(node_id, tid);
    added.push_back(tid);
  }
  track_mutations_ = prev_track;

  DomMutationRecord rec;
  rec.kind = "childList";
  rec.target_id = node_id;
  rec.root_id = get_root_node(node_id);
  for (uint32_t id : removed) release_if_unseen(id);
  rec.added = std::move(added);
  rec.removed = std::move(removed);
  record_mutation(std::move(rec));
}

void DomTree::serialize_node(uint32_t id, std::string& out, bool include_self) const {
  const DomNode* n = node(id);
  if (!n) return;
  if (n->type == DomNodeType::Text) {
    out += escape_html_text(n->text);
    return;
  }
  if (n->type == DomNodeType::Comment) {
    out += "<!--" + n->text + "-->";
    return;
  }
  if (n->type == DomNodeType::Element && include_self) {
    out.push_back('<');
    out += n->tag;
    for (const auto& a : n->attrs) {
      out.push_back(' ');
      out += a.name;
      out += "=\"";
      out += escape_html_attr(a.value);
      out.push_back('"');
    }
    out.push_back('>');
    if (is_void_tag(n->tag)) return;
  }
  uint32_t child_root = (n->type == DomNodeType::Element && n->tag == "template" &&
                         n->template_content != 0)
                            ? n->template_content
                            : id;
  for (uint32_t c = nodes_[child_root].first_child; c != 0; c = nodes_[c].next_sibling) {
    serialize_node(c, out, true);
  }
  if (n->type == DomNodeType::Element && include_self) {
    out += "</";
    out += n->tag;
    out.push_back('>');
  }
}

std::string DomTree::inner_html(uint32_t node_id) const {
  std::string out;
  serialize_node(node_id, out, false);
  return out;
}

std::string DomTree::outer_html(uint32_t node_id) const {
  std::string out;
  serialize_node(node_id, out, true);
  return out;
}

uint32_t DomTree::get_element_by_id_in_scope(uint32_t scope_root, std::string_view id) const {
  if (scope_root >= nodes_.size() || id.empty()) return 0;
  std::vector<uint32_t> stack;
  for (uint32_t c = nodes_[scope_root].last_child; c != 0; c = nodes_[c].prev_sibling) {
    stack.push_back(c);
  }
  while (!stack.empty()) {
    uint32_t cur = stack.back();
    stack.pop_back();
    const DomNode& n = nodes_[cur];
    if (n.type == DomNodeType::Element && n.get_attr("id") == id) return cur;
    for (uint32_t c = n.last_child; c != 0; c = nodes_[c].prev_sibling) {
      stack.push_back(c);
    }
  }
  return 0;
}

std::vector<uint32_t> DomTree::get_elements_by_tag(uint32_t root, std::string_view tag) const {
  std::string tl = to_lower_copy(tag);
  std::vector<uint32_t> out;
  if (root >= nodes_.size()) return out;
  std::vector<uint32_t> stack;
  for (uint32_t c = nodes_[root].last_child; c != 0; c = nodes_[c].prev_sibling) {
    stack.push_back(c);
  }
  while (!stack.empty()) {
    uint32_t cur = stack.back();
    stack.pop_back();
    const DomNode& n = nodes_[cur];
    if (n.type == DomNodeType::Element && (tl == "*" || n.tag == tl)) out.push_back(cur);
    for (uint32_t c = n.last_child; c != 0; c = nodes_[c].prev_sibling) {
      stack.push_back(c);
    }
  }
  return out;
}

bool DomTree::has_class(uint32_t node_id, std::string_view cls) const {
  const DomNode* n = node(node_id);
  if (!n || n->type != DomNodeType::Element || cls.empty()) return false;
  std::string_view attr = n->get_attr_view("class");
  size_t i = 0;
  while (i < attr.size()) {
    while (i < attr.size() && is_space(attr[i])) ++i;
    size_t start = i;
    while (i < attr.size() && !is_space(attr[i])) ++i;
    if (i > start && attr.substr(start, i - start) == cls) return true;
  }
  return false;
}

std::vector<uint32_t> DomTree::get_elements_by_class(uint32_t root, std::string_view cls) const {
  std::vector<uint32_t> out;
  if (root >= nodes_.size()) return out;
  std::vector<uint32_t> stack;
  for (uint32_t c = nodes_[root].last_child; c != 0; c = nodes_[c].prev_sibling) {
    stack.push_back(c);
  }
  while (!stack.empty()) {
    uint32_t cur = stack.back();
    stack.pop_back();
    if (has_class(cur, cls)) out.push_back(cur);
    for (uint32_t c = nodes_[cur].last_child; c != 0; c = nodes_[c].prev_sibling) {
      stack.push_back(c);
    }
  }
  return out;
}

bool DomTree::matches_compound(uint32_t node_id, std::string_view compound, int depth) const {
  if (depth > 32) return false;
  const DomNode* n = node(node_id);
  if (!n || n->type != DomNodeType::Element) return false;
  compound = trim_sv(compound);
  if (compound.empty()) return false;

  auto scan_ident = [&](size_t& idx) -> std::string_view {
    size_t start = idx;
    while (idx < compound.size()) {
      char c = compound[idx];
      if (c == '\\' && idx + 1 < compound.size()) {
        // Consume CSS hex escape (\XXXXXX[ws]?) or single-char escape cleanly!
        ++idx;
        if (std::isxdigit(static_cast<unsigned char>(compound[idx]))) {
          int digits = 0;
          while (idx < compound.size() && digits < 6 &&
                 std::isxdigit(static_cast<unsigned char>(compound[idx]))) {
            ++idx;
            ++digits;
          }
          if (idx < compound.size() &&
              (compound[idx] == ' ' || compound[idx] == '\t' ||
               compound[idx] == '\n' || compound[idx] == '\r')) {
            ++idx;
          }
        } else {
          ++idx;
        }
        continue;
      }
      if (c == '#' || c == '.' || c == '[' || c == ':') break;
      ++idx;
    }
    return compound.substr(start, idx - start);
  };

  size_t i = 0;
  if (compound[i] != '#' && compound[i] != '.' && compound[i] != '[' && compound[i] != ':') {
    std::string_view raw_tag = scan_ident(i);
    if (raw_tag != "*") {
      if (raw_tag.find('\\') != std::string_view::npos || has_uppercase_ascii(raw_tag)) {
        std::string tag = to_lower_copy(unescape_css_ident(raw_tag));
        if (tag != "*" && n->tag != tag) return false;
      } else if (n->tag != raw_tag) {
        return false;
      }
    }
  }

  while (i < compound.size()) {
    if (compound[i] == '#') {
      ++i;
      std::string_view raw_id = scan_ident(i);
      std::string_view actual = n->get_attr_view("id");
      if (raw_id.find('\\') != std::string_view::npos) {
        if (actual != unescape_css_ident(raw_id)) return false;
      } else {
        if (actual != raw_id) return false;
      }
    } else if (compound[i] == '.') {
      ++i;
      std::string_view raw_cls = scan_ident(i);
      if (raw_cls.find('\\') != std::string_view::npos) {
        if (!has_class(node_id, unescape_css_ident(raw_cls))) return false;
      } else {
        if (!has_class(node_id, raw_cls)) return false;
      }
    } else if (compound[i] == '[') {
      size_t k = i + 1;
      char in_q = 0;
      while (k < compound.size()) {
        char c = compound[k];
        if (c == '\\' && k + 1 < compound.size()) { k += 2; continue; }
        if (in_q) {
          if (c == in_q) in_q = 0;
        } else {
          if (c == '"' || c == '\'') in_q = c;
          else if (c == ']') break;
        }
        ++k;
      }
      if (k >= compound.size()) return false;
      std::string_view expr = trim_sv(compound.substr(i + 1, k - i - 1));
      i = k + 1;

      size_t eq = std::string_view::npos;
      in_q = 0;
      for (size_t e = 0; e < expr.size(); ++e) {
        if (expr[e] == '\\' && e + 1 < expr.size()) { ++e; continue; }
        if (in_q) {
          if (expr[e] == in_q) in_q = 0;
        } else if (expr[e] == '"' || expr[e] == '\'') {
          in_q = expr[e];
        } else if (expr[e] == '=') {
          eq = e;
          break;
        }
      }
      if (eq == std::string_view::npos) {
        if (!n->has_attr(trim_sv(expr))) return false;
      } else {
        std::string_view aname = trim_sv(expr.substr(0, eq));
        char op = '\0';
        if (!aname.empty() && (aname.back() == '^' || aname.back() == '$' ||
                               aname.back() == '*' || aname.back() == '~' ||
                               aname.back() == '|')) {
          op = aname.back();
          aname.remove_suffix(1);
          aname = trim_sv(aname);
        }
        std::string_view val_raw = trim_sv(expr.substr(eq + 1));
        bool case_insensitive = false;
        if (val_raw.size() >= 2 &&
            (val_raw.back() == 'i' || val_raw.back() == 'I' ||
             val_raw.back() == 's' || val_raw.back() == 'S')) {
          char prev = val_raw[val_raw.size() - 2];
          // Valid CSS allows [attr="val"i] (immediately after closing quote) OR [attr=val i]
          if (std::isspace(static_cast<unsigned char>(prev)) || prev == '"' || prev == '\'') {
            case_insensitive = (val_raw.back() == 'i' || val_raw.back() == 'I');
            val_raw = trim_sv(val_raw.substr(0, val_raw.size() - 1));
          }
        }
        std::string val_owned;
        std::string_view val = val_raw;
        if (val.size() >= 2 && ((val.front() == '"' && val.back() == '"') ||
                                (val.front() == '\'' && val.back() == '\''))) {
          val = val.substr(1, val.size() - 2);
        }
        if (val.find('\\') != std::string_view::npos) {
          val_owned = unescape_css_ident(val);
          val = val_owned;
        }
        if (!n->has_attr(aname)) return false;
        std::string actual = n->get_attr(aname);
        std::string val_cmp;
        if (case_insensitive) {
          actual = to_lower_copy(actual);
          val_cmp = to_lower_copy(val);
          val = val_cmp;
        }
        if (op == '^') {
          if (val.empty() || !actual.starts_with(val)) return false;
        } else if (op == '$') {
          if (val.empty() || !actual.ends_with(val)) return false;
        } else if (op == '*') {
          if (val.empty() || actual.find(val) == std::string::npos) return false;
        } else if (op == '~') {
          bool ok = false;
          for (auto tok : split_ws(actual)) {
            if (tok == val) { ok = true; break; }
          }
          if (!ok) return false;
        } else if (op == '|') {
          if (actual != val && !actual.starts_with(std::string(val) + "-")) return false;
        } else {
          if (actual != val) return false;
        }
      }
    } else if (compound[i] == ':') {
      ++i;
      if (i < compound.size() && compound[i] == ':') {
        // Pseudo-element (::before, ::after, etc.) never matches a real DOM element
        return false;
      }
      size_t start = i;
      while (i < compound.size() && compound[i] != '#' && compound[i] != '.' &&
             compound[i] != '[' && compound[i] != ':' && compound[i] != '(') {
        ++i;
      }
      std::string pseudo = to_lower_copy(compound.substr(start, i - start));
      std::string_view arg;
      if (i < compound.size() && compound[i] == '(') {
        int depth = 1;
        size_t astart = ++i;
        char in_q = 0;
        while (i < compound.size() && depth > 0) {
          char c = compound[i];
          if (c == '\\' && i + 1 < compound.size()) { i += 2; continue; }
          if (in_q) {
            if (c == in_q) in_q = 0;
          } else {
            if (c == '"' || c == '\'') in_q = c;
            else if (c == '(') ++depth;
            else if (c == ')') --depth;
          }
          if (depth > 0) ++i;
        }
        arg = trim_sv(compound.substr(astart, i - astart));
        if (i < compound.size() && compound[i] == ')') ++i;
      }

      if (pseudo == "is" || pseudo == "where" || pseudo == "-webkit-any" || pseudo == "-moz-any") {
        if (arg.empty() || !matches_selector_depth(node_id, arg, depth + 1)) return false;
      } else if (pseudo == "not") {
        if (!arg.empty() && matches_selector_depth(node_id, arg, depth + 1)) return false;
      } else if (pseudo == "has") {
        if (arg.empty() || !matches_has(node_id, arg, depth + 1)) return false;
      } else if (pseudo == "scope") {
        if (node_id != (scope_id_ != 0 ? scope_id_ : document_element())) return false;
      } else if (pseudo == "root") {
        if (node_id != document_element()) return false;
      } else if (pseudo == "disabled") {
        if (!is_control_disabled(node_id)) return false;
      } else if (pseudo == "enabled") {
        if (is_control_disabled(node_id)) return false;
      } else if (pseudo == "checked") {
        if (n->tag == "option") {
          if (!get_option_selected(node_id)) return false;
        } else if (!get_input_checked(node_id)) {
          return false;
        }
      } else if (pseudo == "empty") {
        bool has_content = false;
        for (uint32_t ch = n->first_child; ch != 0; ch = nodes_[ch].next_sibling) {
          if (nodes_[ch].type == DomNodeType::Element ||
              (nodes_[ch].type == DomNodeType::Text && !nodes_[ch].text.empty())) {
            has_content = true;
            break;
          }
        }
        if (has_content) return false;
      } else if (pseudo == "first-child") {
        if (element_index_among_siblings(*this, node_id, false) != 1) return false;
      } else if (pseudo == "last-child") {
        if (element_index_among_siblings(*this, node_id, true) != 1) return false;
      } else if (pseudo == "only-child") {
        if (element_sibling_count(*this, node_id, false) != 1) return false;
      } else if (pseudo == "nth-child" || pseudo == "nth-last-child") {
        bool from_end = (pseudo == "nth-last-child");
        std::string_view nth_expr, of_sel;
        split_nth_of_clause(arg, nth_expr, of_sel);
        int idx = 0;
        if (!of_sel.empty()) {
          if (!matches_selector_depth(node_id, of_sel, depth + 1)) return false;
          if (n->parent == 0) {
            idx = 1;
          } else if (!from_end) {
            for (uint32_t c = nodes_[n->parent].first_child; c != 0; c = nodes_[c].next_sibling) {
              if (nodes_[c].type == DomNodeType::Element &&
                  matches_selector_depth(c, of_sel, depth + 1)) {
                ++idx;
                if (c == node_id) break;
              }
            }
          } else {
            for (uint32_t c = nodes_[n->parent].last_child; c != 0; c = nodes_[c].prev_sibling) {
              if (nodes_[c].type == DomNodeType::Element &&
                  matches_selector_depth(c, of_sel, depth + 1)) {
                ++idx;
                if (c == node_id) break;
              }
            }
          }
        } else {
          idx = element_index_among_siblings(*this, node_id, from_end);
        }
        if (!match_nth(nth_expr, idx)) return false;
      } else if (pseudo == "first-of-type") {
        if (element_index_of_type(*this, node_id, false) != 1) return false;
      } else if (pseudo == "last-of-type") {
        if (element_index_of_type(*this, node_id, true) != 1) return false;
      } else if (pseudo == "only-of-type") {
        if (element_sibling_count(*this, node_id, true) != 1) return false;
      } else if (pseudo == "nth-of-type") {
        if (!match_nth(arg, element_index_of_type(*this, node_id, false))) return false;
      } else if (pseudo == "nth-last-of-type") {
        if (!match_nth(arg, element_index_of_type(*this, node_id, true))) return false;
      } else if (pseudo == "any-link" || pseudo == "link") {
        if (!((n->tag == "a" || n->tag == "area") && n->has_attr_lower("href"))) return false;
      } else if (pseudo == "open") {
        if (!((n->tag == "details" || n->tag == "dialog") && n->has_attr_lower("open"))) return false;
      } else if (pseudo == "required") {
        if (!n->has_attr_lower("required")) return false;
      } else if (pseudo == "optional") {
        if (n->has_attr_lower("required")) return false;
      } else if (pseudo == "read-only") {
        if (!n->has_attr_lower("readonly")) return false;
      } else if (pseudo == "read-write") {
        bool rw = is_contenteditable(node_id) ||
                  ((n->tag == "input" || n->tag == "textarea") &&
                   !n->has_attr_lower("readonly") && !is_control_disabled(node_id));
        if (!rw) return false;
      } else if (pseudo == "defined") {
        // Standard HTML and parsed elements are considered defined in static/zero-pixel evaluation.
      } else {
        // Fail-closed for transient/interactive/legacy pseudo-elements & unknown pseudos
        // (:hover, :focus, :focus-visible, :focus-within, :active, :visited, :target,
        //  :popover-open, :modal, :fullscreen, :before, :after, etc.) so they NEVER falsely hide DOM!
        return false;
      }
    } else {
      ++i;
    }
  }
  return true;
}

bool DomTree::matches_has(uint32_t node_id, std::string_view selector_list, int depth) const {
  if (depth > 32) return false;
  const DomNode* anchor = node(node_id);
  if (!anchor || anchor->type != DomNodeType::Element) return false;

  auto has_top_level_combinator = [](std::string_view s) -> bool {
    int paren = 0, bracket = 0;
    char in_q = 0;
    for (size_t i = 0; i < s.size(); ++i) {
      char c = s[i];
      if (c == '\\' && i + 1 < s.size()) {
        ++i;
        if (std::isxdigit(static_cast<unsigned char>(s[i]))) {
          int digits = 0;
          while (i < s.size() && digits < 6 && std::isxdigit(static_cast<unsigned char>(s[i]))) {
            ++i;
            ++digits;
          }
          if (i < s.size() && (s[i] == ' ' || s[i] == '\t')) ++i;
          --i;
        }
        continue;
      }
      if (in_q) { if (c == in_q) in_q = 0; continue; }
      if (c == '"' || c == '\'') { in_q = c; continue; }
      if (c == '(') { ++paren; continue; }
      if (c == ')' && paren > 0) { --paren; continue; }
      if (c == '[') { ++bracket; continue; }
      if (c == ']' && bracket > 0) { --bracket; continue; }
      if (paren == 0 && bracket == 0 &&
          (std::isspace(static_cast<unsigned char>(c)) || c == '>' || c == '+' || c == '~')) {
        return true;
      }
    }
    return false;
  };

  auto match_one_rel = [&](std::string_view rel) -> bool {
    rel = trim_sv(rel);
    if (rel.empty()) return false;
    char comb = ' ';
    if (rel.front() == '>' || rel.front() == '+' || rel.front() == '~') {
      comb = rel.front();
      rel = trim_sv(rel.substr(1));
    }
    if (rel.empty()) return false;

    constexpr size_t kMaxHasScan = 256;
    size_t visited = 0;
    bool simple_rel = !has_top_level_combinator(rel);

    if (comb == '+' || comb == '~') {
      uint32_t sib = anchor->next_sibling;
      while (sib != 0 && visited < kMaxHasScan) {
        if (nodes_[sib].type == DomNodeType::Element) {
          ++visited;
          if (matches_branch(sib, rel, node_id, comb, depth + 1)) return true;
          if (!simple_rel) {
            std::deque<uint32_t> q;
            for (uint32_t c = nodes_[sib].first_child; c != 0; c = nodes_[c].next_sibling) {
              if (nodes_[c].type == DomNodeType::Element) q.push_back(c);
            }
            while (!q.empty() && visited < kMaxHasScan) {
              uint32_t cur = q.front();
              q.pop_front();
              ++visited;
              if (matches_branch(cur, rel, node_id, comb, depth + 1)) return true;
              for (uint32_t c = nodes_[cur].first_child; c != 0; c = nodes_[c].next_sibling) {
                if (nodes_[c].type == DomNodeType::Element) q.push_back(c);
              }
            }
          }
          if (comb == '+') break;
        }
        sib = nodes_[sib].next_sibling;
      }
      return false;
    }

    // Fast path for :has(> simple-compound): scan ONLY direct children!
    if (comb == '>' && simple_rel) {
      for (uint32_t c = anchor->first_child; c != 0 && visited < kMaxHasScan; c = nodes_[c].next_sibling) {
        if (nodes_[c].type == DomNodeType::Element) {
          ++visited;
          if (matches_compound(c, rel, depth + 1)) return true;
        }
      }
      return false;
    }

    // BFS over descendants so direct children & shallow nodes are never starved by deep siblings!
    std::deque<uint32_t> q;
    for (uint32_t c = anchor->first_child; c != 0; c = nodes_[c].next_sibling) {
      if (nodes_[c].type == DomNodeType::Element) q.push_back(c);
    }
    while (!q.empty() && visited < kMaxHasScan) {
      uint32_t cur = q.front();
      q.pop_front();
      ++visited;
      if (matches_branch(cur, rel, node_id, comb, depth + 1)) return true;
      for (uint32_t c = nodes_[cur].first_child; c != 0; c = nodes_[c].next_sibling) {
        if (nodes_[c].type == DomNodeType::Element) q.push_back(c);
      }
    }
    return false;
  };

  int paren = 0, bracket = 0;
  char in_q = 0;
  size_t start = 0;
  for (size_t i = 0; i <= selector_list.size(); ++i) {
    if (i < selector_list.size()) {
      char c = selector_list[i];
      if (c == '\\' && i + 1 < selector_list.size()) { ++i; continue; }
      if (in_q) {
        if (c == in_q) in_q = 0;
      } else {
        if (c == '"' || c == '\'') in_q = c;
        else if (c == '(') ++paren;
        else if (c == ')' && paren > 0) --paren;
        else if (c == '[') ++bracket;
        else if (c == ']' && bracket > 0) --bracket;
      }
    }
    if (i == selector_list.size() || (selector_list[i] == ',' && paren == 0 && bracket == 0 && !in_q)) {
      if (match_one_rel(selector_list.substr(start, i - start))) return true;
      start = i + 1;
    }
  }
  return false;
}

bool DomTree::matches_branch(uint32_t node_id, std::string_view branch,
                             uint32_t anchor_id, char anchor_comb, int depth) const {
  if (depth > 32) return false;
  struct Part {
    std::string_view sel;
    char comb_before = ' ';  // ' ', '>', '+', '~'
  };
  std::vector<Part> parts;
  parts.reserve(4);
  size_t p = 0;
  char next_comb = ' ';
  int bracket_depth = 0;
  int paren_depth = 0;
  char in_q = 0;
  while (p < branch.size()) {
    while (p < branch.size() && is_space(branch[p])) ++p;
    if (p < branch.size() && (branch[p] == '>' || branch[p] == '+' || branch[p] == '~')) {
      next_comb = branch[p];
      ++p;
      continue;
    }
    size_t s = p;
    while (p < branch.size()) {
      char ch = branch[p];
      if (ch == '\\' && p + 1 < branch.size()) {
        ++p;
        if (std::isxdigit(static_cast<unsigned char>(branch[p]))) {
          int digits = 0;
          while (p < branch.size() && digits < 6 &&
                 std::isxdigit(static_cast<unsigned char>(branch[p]))) {
            ++p;
            ++digits;
          }
          if (p < branch.size() && (branch[p] == ' ' || branch[p] == '\t')) ++p;
        } else {
          ++p;
        }
        continue;
      }
      if (in_q) {
        if (ch == in_q) in_q = 0;
      } else {
        if (ch == '"' || ch == '\'') in_q = ch;
        else if (ch == '[') ++bracket_depth;
        else if (ch == ']' && bracket_depth > 0) --bracket_depth;
        else if (ch == '(') ++paren_depth;
        else if (ch == ')' && paren_depth > 0) --paren_depth;
        else if (bracket_depth == 0 && paren_depth == 0 &&
                 (is_space(ch) || ch == '>' || ch == '+' || ch == '~')) {
          break;
        }
      }
      ++p;
    }
    if (p > s) {
      parts.push_back({branch.substr(s, p - s), next_comb});
      next_comb = ' ';
    }
  }
  if (parts.empty()) return false;
  if (!matches_compound(node_id, parts.back().sel, depth)) return false;

  auto anchor_ok = [&](uint32_t leftmost_node) -> bool {
    if (anchor_comb == '\0') return true;
    if (anchor_comb == '>') return nodes_[leftmost_node].parent == anchor_id;
    if (anchor_comb == '+') {
      uint32_t prev = nodes_[leftmost_node].prev_sibling;
      while (prev != 0 && nodes_[prev].type != DomNodeType::Element) prev = nodes_[prev].prev_sibling;
      return prev == anchor_id;
    }
    if (anchor_comb == '~') {
      if (nodes_[leftmost_node].parent != nodes_[anchor_id].parent) return false;
      uint32_t prev = nodes_[leftmost_node].prev_sibling;
      while (prev != 0) {
        if (prev == anchor_id) return true;
        prev = nodes_[prev].prev_sibling;
      }
      return false;
    }
    // Descendant relative to anchor
    uint32_t par = nodes_[leftmost_node].parent;
    while (par != 0) {
      if (par == anchor_id) return true;
      par = nodes_[par].parent;
    }
    return false;
  };

  // Recursive backtracking across descendant (' ') and general sibling ('~') combinators
  auto match_from = [&](auto& self, uint32_t cur, int idx) -> bool {
    if (idx < 0) return anchor_ok(cur);
    char comb = parts[static_cast<size_t>(idx + 1)].comb_before;
    std::string_view prev_sel = parts[static_cast<size_t>(idx)].sel;
    if (comb == '>') {
      uint32_t par = nodes_[cur].parent;
      if (par == 0 || !matches_compound(par, prev_sel, depth)) return false;
      return self(self, par, idx - 1);
    }
    if (comb == '+') {
      uint32_t sib = nodes_[cur].prev_sibling;
      while (sib != 0 && nodes_[sib].type != DomNodeType::Element) {
        sib = nodes_[sib].prev_sibling;
      }
      if (sib == 0 || !matches_compound(sib, prev_sel, depth)) return false;
      return self(self, sib, idx - 1);
    }
    if (comb == '~') {
      uint32_t sib = nodes_[cur].prev_sibling;
      while (sib != 0) {
        if (nodes_[sib].type == DomNodeType::Element && matches_compound(sib, prev_sel, depth)) {
          if (self(self, sib, idx - 1)) return true;
        }
        sib = nodes_[sib].prev_sibling;
      }
      return false;
    }
    // Descendant combinator (' ')
    uint32_t par = nodes_[cur].parent;
    while (par != 0) {
      if (matches_compound(par, prev_sel, depth)) {
        if (self(self, par, idx - 1)) return true;
      }
      par = nodes_[par].parent;
    }
    return false;
  };
  return match_from(match_from, node_id, static_cast<int>(parts.size()) - 2);
}

bool DomTree::matches_selector_depth(uint32_t node_id, std::string_view selector, int depth) const {
  if (depth > 32) return false;
  selector = trim_sv(selector);
  if (selector.empty()) return false;

  int paren = 0, bracket = 0;
  char in_q = 0;
  size_t start = 0;
  for (size_t i = 0; i <= selector.size(); ++i) {
    if (i < selector.size()) {
      char c = selector[i];
      if (c == '\\' && i + 1 < selector.size()) { ++i; continue; }
      if (in_q) {
        if (c == in_q) in_q = 0;
      } else {
        if (c == '"' || c == '\'') in_q = c;
        else if (c == '(') ++paren;
        else if (c == ')' && paren > 0) --paren;
        else if (c == '[') ++bracket;
        else if (c == ']' && bracket > 0) --bracket;
      }
    }
    if (i == selector.size() || (selector[i] == ',' && paren == 0 && bracket == 0 && !in_q)) {
      std::string_view branch = trim_sv(selector.substr(start, i - start));
      if (!branch.empty() && matches_branch(node_id, branch, 0, '\0', depth)) return true;
      start = i + 1;
    }
  }
  return false;
}

// Finds what a browser would reject and jQuery extends: unknown pseudo-classes, [a!=b], stray
// symbols and empty parts. Lenient about unquoted values and unclosed brackets.
bool DomTree::is_valid_selector(std::string_view s, bool relative) {
  static constexpr std::string_view kPseudos[] = {
      "active", "any-link", "autofill", "checked", "default", "defined", "dir", "disabled", "empty", "enabled",
      "first-child", "first-of-type", "focus", "focus-visible", "focus-within", "fullscreen", "future", "has",
      "host", "host-context", "hover", "in-range", "indeterminate", "invalid", "is", "lang", "last-child",
      "last-of-type", "link", "modal", "muted", "not", "nth-child", "nth-last-child", "nth-last-of-type",
      "nth-of-type", "only-child", "only-of-type", "open", "optional", "out-of-range", "past", "paused",
      "picture-in-picture", "placeholder-shown", "playing", "popover-open", "read-only", "read-write",
      "required", "root", "scope", "state", "target", "user-invalid", "user-valid", "valid", "visited", "where",
      "before", "after", "first-line", "first-letter"};
  auto is_name = [](char c) {
    return std::isalnum(static_cast<unsigned char>(c)) || c == '-' || c == '_' || c == '\\' || (c & 0x80);
  };
  size_t i = 0;
  auto name = [&] {
    size_t start = i;
    while (i < s.size() && is_name(s[i])) i += s[i] == '\\' ? 2 : 1;
    i = std::min(i, s.size());
    return s.substr(start, i - start);
  };
  auto until = [&](char open, char close) {  // `i` is just after `open`; returns what is inside
    size_t start = i;
    int depth = 1;
    char quote = 0;
    for (; i < s.size(); ++i) {
      if (s[i] == '\\') { ++i; continue; }
      if (quote) { if (s[i] == quote) quote = 0; continue; }
      if (s[i] == '"' || s[i] == '\'') quote = s[i];
      else if (s[i] == open) ++depth;
      else if (s[i] == close && --depth == 0) break;
    }
    i = std::min(i, s.size());
    std::string_view inside = s.substr(start, i - start);
    if (i < s.size()) ++i;
    return inside;
  };
  bool need = true, leading = relative;  // need: a compound must follow
  while (i < s.size()) {
    const char c = s[i];
    if (std::isspace(static_cast<unsigned char>(c))) { ++i; continue; }
    if (c == ',') {
      if (need) return false;
      need = true; leading = relative; ++i;
    } else if (c == '>' || c == '+' || c == '~') {
      if (need && !leading) return false;
      need = true; leading = false; ++i;
    } else if (c == '*' || c == '|' || c == '&') {
      need = leading = false; ++i;
    } else if (c == '#' || c == '.') {
      ++i;
      if (name().empty()) return false;
      need = leading = false;
    } else if (c == '[') {
      ++i;
      std::string_view in = trim_sv(until('[', ']'));
      size_t k = 0;
      while (k < in.size() && (is_name(in[k]) || in[k] == ':' || in[k] == '*' ||
                               (in[k] == '|' && k + 1 < in.size() && in[k + 1] != '='))) {
        if (in[k] == '*' && k + 1 < in.size() && in[k + 1] == '=') break;
        ++k;
      }
      std::string_view op = trim_sv(in.substr(k));
      if (k == 0) return false;
      if (!op.empty() && op[0] != '=' &&
          !(op.size() > 1 && op[1] == '=' && std::string_view("~|^$*").contains(op[0]))) return false;
      need = leading = false;
    } else if (c == ':') {
      ++i;
      const bool element = i < s.size() && s[i] == ':';
      if (element) ++i;
      const std::string pseudo = to_lower_copy(name());
      std::string_view arg;
      const bool call = i < s.size() && s[i] == '(';
      if (call) { ++i; arg = until('(', ')'); }
      if (pseudo.empty()) return false;
      if (!element && pseudo[0] != '-' && std::ranges::find(kPseudos, pseudo) == std::end(kPseudos)) return false;
      if ((pseudo == "not" || pseudo == "has") && !is_valid_selector(arg, pseudo == "has")) return false;
      need = leading = false;
    } else if (is_name(c)) {
      if (std::isdigit(static_cast<unsigned char>(c))) return false;
      name();
      need = leading = false;
    } else {
      return false;
    }
  }
  return !need;
}

bool DomTree::matches_selector(uint32_t node_id, std::string_view selector) const {
  return matches_selector_depth(node_id, selector, 0);
}

std::vector<uint32_t> DomTree::query_selector_all(uint32_t root,
                                                  std::string_view selector) const {
  std::vector<uint32_t> out;
  if (root >= nodes_.size()) return out;
  scope_id_ = root;
  std::vector<uint32_t> stack;
  for (uint32_t c = nodes_[root].last_child; c != 0; c = nodes_[c].prev_sibling) {
    stack.push_back(c);
  }
  while (!stack.empty()) {
    uint32_t cur = stack.back();
    stack.pop_back();
    if (nodes_[cur].type == DomNodeType::Element && matches_selector(cur, selector)) {
      out.push_back(cur);
    }
    for (uint32_t c = nodes_[cur].last_child; c != 0; c = nodes_[c].prev_sibling) {
      stack.push_back(c);
    }
  }
  scope_id_ = 0;
  return out;
}

uint32_t DomTree::query_selector(uint32_t root, std::string_view selector) const {
  auto all = query_selector_all(root, selector);
  return all.empty() ? 0 : all.front();
}

uint32_t DomTree::find_ancestor_form(uint32_t node_id) const {
  if (node_id == 0 || node_id >= nodes_.size()) return 0;
  const DomNode& self = nodes_[node_id];
  if (self.type == DomNodeType::Element) {
    // HTML5 external form association via form="form-id"
    std::string form_attr = self.get_attr("form");
    if (!form_attr.empty()) {
      uint32_t scope = get_root_node(node_id);
      uint32_t target = get_element_by_id_in_scope(scope, form_attr);
      if (target != 0 && nodes_[target].type == DomNodeType::Element &&
          nodes_[target].tag == "form") {
        return target;
      }
    }
  }
  uint32_t cur = node_id;
  size_t guard = 0;
  while (cur != 0 && cur < nodes_.size() && guard++ < 512) {
    if (nodes_[cur].type == DomNodeType::Element && nodes_[cur].tag == "form") return cur;
    cur = nodes_[cur].parent;
  }
  return 0;
}

std::vector<uint32_t> DomTree::collect_form_controls(uint32_t form_id) const {
  std::vector<uint32_t> out;
  const DomNode* form = node(form_id);
  if (!form || form->type != DomNodeType::Element || form->tag != "form") return out;

  std::string form_dom_id = form->get_attr("id");
  uint32_t scope = get_root_node(form_id);
  auto is_ctrl = [](std::string_view tag) {
    return tag == "input" || tag == "textarea" || tag == "select" || tag == "button";
  };

  // Walk the root scope in document order so both descendants AND external form="id" controls
  // appear in exact HTML tree order without duplicates.
  std::vector<uint32_t> stack;
  for (uint32_t c = nodes_[scope].last_child; c != 0; c = nodes_[c].prev_sibling) {
    stack.push_back(c);
  }
  while (!stack.empty()) {
    uint32_t cur = stack.back();
    stack.pop_back();
    const DomNode& n = nodes_[cur];
    if (n.type == DomNodeType::Element && is_ctrl(n.tag)) {
      if (find_ancestor_form(cur) == form_id) {
        out.push_back(cur);
      }
    }
    for (uint32_t c = n.last_child; c != 0; c = nodes_[c].prev_sibling) {
      stack.push_back(c);
    }
  }
  return out;
}

bool DomTree::is_control_disabled(uint32_t node_id) const {
  const DomNode* n = node(node_id);
  if (!n || n->type != DomNodeType::Element) return false;
  if (n->has_attr("disabled") || to_lower_copy(n->get_attr("aria-disabled")) == "true") {
    return true;
  }
  // Check ancestor <fieldset disabled> (excluding controls inside its first <legend>)
  uint32_t cur = n->parent;
  uint32_t prev = node_id;
  size_t guard = 0;
  while (cur != 0 && cur < nodes_.size() && guard++ < 512) {
    const DomNode& anc = nodes_[cur];
    if (anc.type == DomNodeType::Element && anc.tag == "fieldset" && anc.has_attr("disabled")) {
      uint32_t first_legend = 0;
      for (uint32_t c = anc.first_child; c != 0; c = nodes_[c].next_sibling) {
        if (nodes_[c].type == DomNodeType::Element && nodes_[c].tag == "legend") {
          first_legend = c;
          break;
        }
      }
      if (first_legend == 0 || prev != first_legend) {
        return true;
      }
    }
    prev = cur;
    cur = anc.parent;
  }
  return false;
}

bool DomTree::is_contenteditable(uint32_t node_id) const {
  const DomNode* n = node(node_id);
  if (!n || n->type != DomNodeType::Element) return false;
  if (!n->has_attr("contenteditable")) return false;
  std::string ce = to_lower_copy(trim_sv(n->get_attr("contenteditable")));
  return ce.empty() || ce == "true" || ce == "plaintext-only";
}

bool DomTree::get_option_selected(uint32_t option_id) const {
  const DomNode* n = node(option_id);
  if (!n || n->tag != "option") return false;
  if (auto it = live_states_.find(option_id); it != live_states_.end() && it->second.has_selected) {
    return it->second.selected;
  }
  return n->has_attr("selected");
}

void DomTree::set_option_selected(uint32_t option_id, bool selected) {
  DomNode* n = node(option_id);
  if (!n || n->tag != "option") return;
  auto& ls = live_states_[option_id];
  ls.has_selected = true;
  ls.selected = selected;
  bump_version();
}

std::vector<std::string> DomTree::get_selected_values(uint32_t select_id) const {
  std::vector<std::string> out;
  const DomNode* n = node(select_id);
  if (!n || n->tag != "select") return out;

  auto opts = get_elements_by_tag(select_id, "option");
  bool is_multi = n->has_attr("multiple");
  std::string first_enabled_val;
  bool has_first = false;
  bool any_live_opt = false;

  for (uint32_t oid : opts) {
    const DomNode* on = node(oid);
    if (!on) continue;
    if (auto it = live_states_.find(oid); it != live_states_.end() && it->second.has_selected) {
      any_live_opt = true;
    }
    std::string v = on->has_attr("value")
                        ? on->get_attr("value")
                        : std::string(trim_sv(text_content(oid)));
    if (!has_first && !on->has_attr("disabled")) {
      first_enabled_val = v;
      has_first = true;
    }
    if (get_option_selected(oid)) {
      out.push_back(v);
      if (!is_multi) return out;
    }
  }
  if (out.empty()) {
    if (auto it = live_states_.find(select_id);
        it != live_states_.end() && it->second.has_value && !any_live_opt) {
      out.push_back(it->second.value);
    } else if (!is_multi && has_first) {
      out.push_back(first_enabled_val);
    }
  }
  return out;
}

bool DomTree::select_option(uint32_t select_id, std::string_view value_or_label) {
  DomNode* n = node(select_id);
  if (!n || n->tag != "select") return false;

  auto opts = get_elements_by_tag(select_id, "option");
  if (opts.empty()) {
    auto& ls = live_states_[select_id];
    ls.has_value = true;
    ls.value = std::string(value_or_label);
    bump_version();
    return true;
  }

  std::string target_trim(trim_sv(value_or_label));
  std::string target_lc = to_lower_copy(target_trim);

  auto opt_val = [&](uint32_t oid) -> std::string {
    const DomNode* on = node(oid);
    return on->has_attr("value") ? on->get_attr("value")
                                 : std::string(trim_sv(text_content(oid)));
  };
  auto opt_lbl = [&](uint32_t oid) -> std::string {
    return std::string(trim_sv(text_content(oid)));
  };

  uint32_t matched = 0;
  // Pass 1: exact value match
  for (uint32_t oid : opts) {
    if (node(oid)->has_attr("disabled")) continue;
    if (opt_val(oid) == target_trim) { matched = oid; break; }
  }
  // Pass 2: exact label match
  if (matched == 0) {
    for (uint32_t oid : opts) {
      if (node(oid)->has_attr("disabled")) continue;
      if (opt_lbl(oid) == target_trim) { matched = oid; break; }
    }
  }
  // Pass 3: case-insensitive value or label match
  if (matched == 0) {
    for (uint32_t oid : opts) {
      if (node(oid)->has_attr("disabled")) continue;
      if (to_lower_copy(opt_val(oid)) == target_lc ||
          to_lower_copy(opt_lbl(oid)) == target_lc) {
        matched = oid;
        break;
      }
    }
  }
  // Pass 4: case-insensitive substring label match
  if (matched == 0 && !target_lc.empty()) {
    for (uint32_t oid : opts) {
      if (node(oid)->has_attr("disabled")) continue;
      if (to_lower_copy(opt_lbl(oid)).find(target_lc) != std::string::npos) {
        matched = oid;
        break;
      }
    }
  }

  if (matched == 0) return false;

  bool is_multi = n->has_attr("multiple");
  for (uint32_t oid : opts) {
    if (!is_multi) {
      auto& ols = live_states_[oid];
      ols.has_selected = true;
      ols.selected = (oid == matched);
    } else if (oid == matched) {
      auto& ols = live_states_[oid];
      ols.has_selected = true;
      ols.selected = true;
    }
  }
  auto& sls = live_states_[select_id];
  sls.has_value = true;
  sls.value = opt_val(matched);
  bump_version();
  return true;
}

bool DomTree::select_options(uint32_t select_id, const std::vector<std::string>& values_or_labels) {
  DomNode* n = node(select_id);
  if (!n || n->tag != "select") return false;
  auto opts = get_elements_by_tag(select_id, "option");
  for (uint32_t oid : opts) {
    auto& ols = live_states_[oid];
    ols.has_selected = true;
    ols.selected = false;
  }
  bool any = false;
  for (const auto& v : values_or_labels) {
    if (select_option(select_id, v)) any = true;
  }
  return any;
}

std::string DomTree::get_input_value(uint32_t node_id) const {
  const DomNode* n = node(node_id);
  if (!n) return {};
  if (n->tag == "select") {
    auto vals = get_selected_values(node_id);
    return vals.empty() ? std::string{} : vals.front();
  }
  if (is_contenteditable(node_id)) {
    return text_content(node_id);
  }
  if (auto it = live_states_.find(node_id); it != live_states_.end() && it->second.has_value) {
    return it->second.value;
  }
  if (n->tag == "textarea") return text_content(node_id);
  if (n->tag == "input" && to_lower_copy(n->get_attr("type")) == "file") {
    if (const auto* f = get_input_file(node_id)) {
      return "C:\\fakepath\\" + f->filename;
    }
  }
  return n->get_attr("value");
}

void DomTree::set_input_value(uint32_t node_id, std::string_view val) {
  DomNode* n = node(node_id);
  if (!n) return;
  if (n->tag == "select") {
    if (select_option(node_id, val)) return;
  }
  if (is_contenteditable(node_id)) {
    set_text_content(node_id, val);
    return;
  }
  auto& ls = live_states_[node_id];
  ls.has_value = true;
  ls.value = std::string(val);
  bump_version();
}

bool DomTree::get_input_checked(uint32_t node_id) const {
  const DomNode* n = node(node_id);
  if (!n) return false;
  if (auto it = live_states_.find(node_id); it != live_states_.end() && it->second.has_checked) {
    return it->second.checked;
  }
  return n->has_attr("checked");
}

void DomTree::set_input_checked(uint32_t node_id, bool checked) {
  DomNode* n = node(node_id);
  if (!n) return;
  // Enforce radio-group mutual exclusion within same form / root scope!
  if (checked && n->tag == "input" && to_lower_copy(n->get_attr("type")) == "radio") {
    std::string rname = n->get_attr("name");
    if (!rname.empty()) {
      uint32_t my_form = find_ancestor_form(node_id);
      uint32_t scope = my_form != 0 ? get_root_node(my_form) : get_root_node(node_id);
      for (uint32_t other : get_elements_by_tag(scope, "input")) {
        if (other == node_id) continue;
        DomNode* on = node(other);
        if (!on) continue;
        if (to_lower_copy(on->get_attr("type")) == "radio" &&
            on->get_attr("name") == rname &&
            find_ancestor_form(other) == my_form) {
          auto& ols = live_states_[other];
          ols.has_checked = true;
          ols.checked = false;
        }
      }
    }
  }
  auto& ls = live_states_[node_id];
  ls.has_checked = true;
  ls.checked = checked;
  bump_version();
}

void DomTree::set_input_file(uint32_t node_id, VirtualFilePayload file) {
  DomNode* n = node(node_id);
  if (!n) return;
  std::string fname = file.filename;
  live_files_[node_id] = std::move(file);
  auto& ls = live_states_[node_id];
  ls.has_value = true;
  ls.value = "C:\\fakepath\\" + fname;
  bump_version();
}

const VirtualFilePayload* DomTree::get_input_file(uint32_t node_id) const {
  auto it = live_files_.find(node_id);
  return it == live_files_.end() ? nullptr : &it->second;
}

void DomTree::set_custom_validity(uint32_t node_id, std::string_view msg) {
  if (!node(node_id)) return;
  if (msg.empty()) custom_validities_.erase(node_id);
  else custom_validities_[node_id] = std::string(msg);
  bump_version();
}

std::string DomTree::get_custom_validity(uint32_t node_id) const {
  auto it = custom_validities_.find(node_id);
  return it == custom_validities_.end() ? std::string{} : it->second;
}

void DomTree::reset_form_controls(uint32_t form_id) {
  auto controls = collect_form_controls(form_id);
  for (uint32_t cid : controls) {
    DomNode* n = node(cid);
    if (!n) continue;
    live_states_.erase(cid);
    live_files_.erase(cid);
    custom_validities_.erase(cid);
    if (n->tag == "select") {
      for (uint32_t oid : get_elements_by_tag(cid, "option")) {
        live_states_.erase(oid);
      }
    }
  }
  bump_version();
}

std::vector<ScriptInfo> DomTree::collect_scripts() const {
  std::vector<ScriptInfo> out;
  for (uint32_t id : get_elements_by_tag(0, "script")) {
    const DomNode* n = node(id);
    if (!n) continue;
    ScriptInfo si;
    si.node_id = id;
    si.src = n->get_attr("src");
    si.type = to_lower_copy(n->get_attr("type"));
    si.is_module = (si.type == "module");
    si.is_importmap = (si.type == "importmap");
    si.is_defer = n->has_attr("defer");
    si.is_async = n->has_attr("async");
    if (si.src.empty()) si.inline_code = text_content(id);
    out.push_back(std::move(si));
  }
  return out;
}

void DomTree::collect_stylesheets_in(uint32_t root_id,
                                     uint32_t scope_root_id,
                                     std::vector<StylesheetInfo>& out) const {
  if (root_id >= nodes_.size()) return;
  std::vector<uint32_t> stack;
  for (uint32_t c = nodes_[root_id].last_child; c != 0; c = nodes_[c].prev_sibling) {
    stack.push_back(c);
  }
  while (!stack.empty()) {
    uint32_t cur = stack.back();
    stack.pop_back();
    const DomNode& n = nodes_[cur];
    if (n.type == DomNodeType::Element) {
      if (n.tag == "style") {
        std::string css = text_content(cur);
        if (!css.empty()) {
          StylesheetInfo info;
          info.node_id = cur;
          info.scope_root_id = scope_root_id;
          info.inline_css = std::move(css);
          out.push_back(std::move(info));
        }
      } else if (n.tag == "link") {
        if (n.has_attr_lower("disabled")) continue;
        std::string rel = to_lower_copy(n.get_attr_view("rel"));
        std::string href = std::string(n.get_attr_view("href"));
        if (rel.find("stylesheet") != std::string::npos && !href.empty()) {
          std::string media = to_lower_copy(n.get_attr_view("media"));
          if (media.find("print") != std::string::npos &&
              media.find("screen") == std::string::npos &&
              media.find("all") == std::string::npos) {
            continue;
          }
          StylesheetInfo info;
          info.node_id = cur;
          info.scope_root_id = scope_root_id;
          info.href = std::move(href);
          out.push_back(std::move(info));
        }
      }
      if (n.shadow_root != 0) {
        collect_stylesheets_in(n.shadow_root, n.shadow_root, out);
      }
    }
    for (uint32_t c = n.last_child; c != 0; c = nodes_[c].prev_sibling) {
      stack.push_back(c);
    }
  }
}

std::vector<StylesheetInfo> DomTree::collect_stylesheets() const {
  std::vector<StylesheetInfo> out;
  collect_stylesheets_in(0, 0, out);
  return out;
}

std::vector<uint32_t> DomTree::collect_iframes() const {
  std::vector<uint32_t> out;
  std::vector<uint32_t> stack;
  for (uint32_t c = nodes_[0].last_child; c != 0; c = nodes_[c].prev_sibling) {
    stack.push_back(c);
  }
  while (!stack.empty()) {
    uint32_t cur = stack.back();
    stack.pop_back();
    const DomNode& n = nodes_[cur];
    if (n.type == DomNodeType::Element) {
      if (n.tag == "iframe") out.push_back(cur);
      if (n.shadow_root != 0) stack.push_back(n.shadow_root);
    }
    for (uint32_t c = n.last_child; c != 0; c = nodes_[c].prev_sibling) {
      stack.push_back(c);
    }
  }
  return out;
}

}  // namespace aib
