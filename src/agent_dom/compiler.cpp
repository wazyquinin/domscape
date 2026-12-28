#include "agent_dom/compiler.hpp"

#include "core/security.hpp"

#include <algorithm>
#include <functional>
#include <sstream>
#include <unordered_map>
#include <vector>

namespace aib {

namespace {

bool is_landmark(AgentRole r) {
  switch (r) {
    case AgentRole::Main:
    case AgentRole::Nav:
    case AgentRole::Header:
    case AgentRole::Footer:
    case AgentRole::Aside:
    case AgentRole::Dialog:
    case AgentRole::Iframe:
      return true;
    default:
      return false;
  }
}

std::string quote_escaped(std::string_view s, size_t max_len = 160) {
  std::string clean = SecurityPolicy::sanitize_untrusted_text(s, true);
  if (clean.size() > max_len) {
    clean.resize(max_len);
    clean += "...";
  }
  std::string out;
  out.reserve(clean.size() + 2);
  out.push_back('"');
  for (char c : clean) {
    if (c == '"') out += "\\\"";
    else out.push_back(c);
  }
  out.push_back('"');
  return out;
}

void assign_keys_and_refs(AgentDocument& doc,
                          uint32_t idx,
                          const std::string& landmark,
                          RefId& next_ref,
                          std::unordered_map<std::string, int>& counts) {
  if (idx >= doc.nodes.size()) return;
  AgentNode& node = doc.nodes[idx];

  std::string cur_landmark = landmark;
  if (is_landmark(node.role)) {
    cur_landmark = role_to_string(node.role);
    if (!node.name.empty()) {
      cur_landmark += ":" + node.name.substr(0, 24);
    }
  }

  std::string base_name = !node.name.empty() ? node.name : node.placeholder;
  if (base_name.size() > 48) base_name.resize(48);
  std::string key_prefix =
      role_to_string(node.role) + "|" + base_name + "|" + cur_landmark;
  int nth = counts[key_prefix]++;
  node.node_key = key_prefix + "|" + std::to_string(nth);

  if (is_interactive_role(node.role) && !node.flags.disabled) {
    node.ref_id = next_ref++;
    doc.ref_to_index[node.ref_id] = idx;
  } else if (is_interactive_role(node.role) && node.flags.disabled) {
    // Still assign a ref so agent can see disabled state (e.g. submit button before typing)
    node.ref_id = next_ref++;
    doc.ref_to_index[node.ref_id] = idx;
  }

  // Copy children indices to avoid invalidation (we don't resize nodes here anyway)
  for (uint32_t child : node.children) {
    assign_keys_and_refs(doc, child, cur_landmark, next_ref, counts);
  }
}

std::string_view extract_origin_prefix(std::string_view url) {
  size_t scheme_end = url.find("://");
  if (scheme_end == std::string_view::npos) return {};
  size_t path_start = url.find('/', scheme_end + 3);
  return path_start == std::string_view::npos ? url : url.substr(0, path_start);
}

// The control that holds a heading's whole text, as in <h3><a href>Title</a></h3>.
const AgentNode* heading_link(const AgentDocument& doc, const AgentNode& n) {
  if (n.role != AgentRole::Heading || n.children.size() != 1) return nullptr;
  const AgentNode& c = doc.nodes[n.children[0]];
  return c.ref_id > 0 && c.name == n.name ? &c : nullptr;
}

void emit_interactive_lines(const AgentDocument& doc,
                            uint32_t idx,
                            int depth,
                            std::string_view page_origin,
                            std::vector<std::string>& lines) {
  if (idx >= doc.nodes.size()) return;
  const AgentNode& node = doc.nodes[idx];
  std::string indent(static_cast<size_t>(std::min(depth, 6)) * 2, ' ');

  if (node.role == AgentRole::Page) {
    for (uint32_t c : node.children) emit_interactive_lines(doc, c, depth, page_origin, lines);
    return;
  }

  bool emit_self = false;
  int next_depth = depth;

  if (is_interactive_role(node.role) || node.role == AgentRole::Heading ||
      node.role == AgentRole::Status || node.role == AgentRole::Iframe ||
      node.role == AgentRole::Dialog ||
      (node.role == AgentRole::Media && node.tag == "canvas" && !node.name.empty())) {
    emit_self = true;
    next_depth = depth + 1;
  } else if (is_landmark(node.role)) {
    if (!node.children.empty() || !node.name.empty()) {
      emit_self = true;
      next_depth = depth + 1;
    }
  } else if (node.role == AgentRole::Paragraph || node.role == AgentRole::Text ||
             node.role == AgentRole::ListItem || node.role == AgentRole::Blockquote) {
    std::string txt = SecurityPolicy::sanitize_untrusted_text(node.name, true);
    if (!txt.empty()) {
      if (txt.size() > 220) {
        txt.resize(220);
        txt += "...";
      }
      if (node.role == AgentRole::ListItem) {
        lines.push_back(indent + "- " + txt);
      } else if (node.role == AgentRole::Blockquote) {
        lines.push_back(indent + "> " + txt);
      } else {
        lines.push_back(indent + txt);
      }
      return;
    }
  } else if (node.role == AgentRole::CodeBlock) {
    if (doc.nodes.size() <= 3) {
      std::string code = SecurityPolicy::sanitize_untrusted_text(node.name, false);
      if (!code.empty()) {
        lines.push_back(indent + "```" + node.lang);
        size_t pos = 0;
        while (pos <= code.size()) {
          size_t nl = code.find('\n', pos);
          if (nl == std::string::npos) {
            lines.push_back(code.substr(pos));
            break;
          }
          lines.push_back(code.substr(pos, nl - pos));
          pos = nl + 1;
        }
        lines.push_back(indent + "```");
        return;
      }
    }
    std::string txt = SecurityPolicy::sanitize_untrusted_text(node.name, true);
    if (!txt.empty()) {
      if (txt.size() > 400) {
        txt.resize(400);
        txt += "...";
      }
      std::string tag = node.lang.empty() ? "[code]" : ("[code:" + node.lang + "]");
      lines.push_back(indent + tag + " " + txt);
      return;
    }
  } else if (node.role == AgentRole::Row) {
    // Emit compact table row (preserving @eN refs for any interactive widgets inside cells!)
    std::vector<std::string> cells;
    for (uint32_t c : node.children) {
      if (c < doc.nodes.size()) {
        const auto& cell = doc.nodes[c];
        std::string txt = SecurityPolicy::sanitize_untrusted_text(cell.name, true);
        std::string refs_part;
        size_t ref_count = 0;
        std::string only_ref_name;
        for (uint32_t gc : cell.children) {
          if (gc < doc.nodes.size()) {
            const auto& g = doc.nodes[gc];
            if (g.ref_id > 0) {
              std::string gn = SecurityPolicy::sanitize_untrusted_text(g.name, true);
              if (ref_count == 0) only_ref_name = gn;
              ++ref_count;
              if (!refs_part.empty()) refs_part += " ";
              refs_part += format_ref(g.ref_id);
              if (!gn.empty()) refs_part += " " + gn;
            }
          }
        }
        if (!refs_part.empty()) {
          if (txt.empty() || (ref_count == 1 && txt == only_ref_name)) {
            txt = refs_part;
          } else {
            txt += " [" + refs_part + "]";
          }
        }
        if (txt.size() > 200) {
          txt.resize(200);
          txt += "...";
        }
        cells.push_back(std::move(txt));
      }
    }
    if (!cells.empty()) {
      std::string line = indent + "| ";
      for (size_t i = 0; i < cells.size(); ++i) {
        if (i > 0) line += " | ";
        line += cells[i];
      }
      line += " |";
      lines.push_back(std::move(line));
    }
    return;
  }

  if (emit_self) {
    if (const AgentNode* link = heading_link(doc, node)) {
      lines.push_back(indent + std::string(static_cast<size_t>(std::clamp<int>(node.level, 1, 6)), '#') + " " +
                      AgentDomCompiler::format_node_line(*link, true, page_origin));
      return;
    }
    lines.push_back(indent + AgentDomCompiler::format_node_line(node, true, page_origin));
    // Interactive nodes already carry their computed label; avoid repeating duplicate text children
    if (is_interactive_role(node.role)) {
      return;
    }
  }

  for (uint32_t c : node.children) {
    emit_interactive_lines(doc, c, next_depth, page_origin, lines);
  }
}

size_t subtree_text_score(const AgentDocument& doc, uint32_t idx, int* nav_penalty) {
  if (idx >= doc.nodes.size()) return 0;
  const AgentNode& n = doc.nodes[idx];
  if (n.role == AgentRole::Nav || n.role == AgentRole::Footer || n.role == AgentRole::Aside) {
    if (nav_penalty) *nav_penalty += 1;
    return 0;
  }
  size_t score = 0;
  if (n.role == AgentRole::Paragraph || n.role == AgentRole::Text ||
      n.role == AgentRole::Heading || n.role == AgentRole::ListItem) {
    score += n.name.size();
  }
  for (uint32_t c : n.children) {
    score += subtree_text_score(doc, c, nav_penalty);
  }
  return score;
}

uint32_t pick_main_root(const AgentDocument& doc) {
  if (doc.nodes.empty()) return 0;
  for (uint32_t i = 1; i < doc.nodes.size(); ++i) {
    if (doc.nodes[i].role == AgentRole::Main) {
      size_t sc = subtree_text_score(doc, i, nullptr);
      if (sc > 20) return i;
    }
  }
  // Pick highest-scoring section if notably rich
  uint32_t best = 0;
  size_t best_score = 0;
  size_t total = 0;
  for (uint32_t c : doc.nodes[0].children) {
    if (c >= doc.nodes.size()) continue;
    const auto& n = doc.nodes[c];
    if (n.role == AgentRole::Nav || n.role == AgentRole::Footer) continue;
    size_t sc = subtree_text_score(doc, c, nullptr);
    total += sc;
    if (sc > best_score) {
      best_score = sc;
      best = c;
    }
  }
  // Narrow to one block only when it holds nearly all the text; otherwise keep the page.
  if (best != 0 && best_score >= 120 && best_score * 5 >= total * 4) return best;
  return 0;
}

void append_inline_token(std::string& buf, std::string_view tok) {
  if (tok.empty()) return;
  if (!buf.empty()) {
    char last = buf.back();
    char first = tok.front();
    bool no_space = (last == '(' || last == '[' || last == '{' || last == '/' ||
                     first == '.' || first == ',' || first == ';' || first == ':' ||
                     first == '!' || first == '?' || first == ')' || first == ']' ||
                     first == '}');
    if (!no_space) buf.push_back(' ');
  }
  buf.append(tok.data(), tok.size());
}

void collect_note_text(const AgentDocument& doc, uint32_t idx, std::string& out) {
  const AgentNode& n = doc.nodes[idx];
  if (n.role == AgentRole::Media) return;
  if (!n.name.empty() && !is_landmark(n.role)) {
    append_inline_token(out, SecurityPolicy::sanitize_untrusted_text(n.name, true));
    return;
  }
  for (uint32_t c : n.children) collect_note_text(doc, c, out);
}

// Footnotes that the shown text links to but that sit in a part left out, such as the page footer.
std::vector<std::string> left_out_footnotes(const AgentDocument& doc, uint32_t root, bool skip_chrome) {
  constexpr size_t kMaxNoteBytes = 500;
  constexpr size_t kMaxTotalBytes = 8000;
  auto is_shown = [&](uint32_t idx) {
    for (; idx != root; idx = doc.nodes[idx].parent) {
      if (idx == 0) return false;
      const AgentRole role = doc.nodes[idx].role;
      if (skip_chrome && (role == AgentRole::Nav || role == AgentRole::Footer)) return false;
    }
    return true;
  };

  std::vector<std::string> out;
  size_t total = 0;
  size_t dropped = 0;
  for (const Footnote& note : doc.footnotes) {
    if (!is_shown(note.link) || is_shown(note.first)) continue;
    std::string text;
    for (uint32_t i = note.first; i <= note.last; ++i) {
      const uint32_t parent = doc.nodes[i].parent;
      if (parent < note.first || parent > note.last) collect_note_text(doc, i, text);
    }
    if (text.empty()) continue;
    if (total >= kMaxTotalBytes) {
      ++dropped;
      continue;
    }
    if (text.size() > kMaxNoteBytes) {
      size_t cut = kMaxNoteBytes;
      while (cut > 0 && (static_cast<unsigned char>(text[cut]) & 0xC0) == 0x80) --cut;
      const size_t rest = text.size() - cut;
      text.resize(cut);
      text += "... [cut, " + std::to_string(rest) + " more bytes; use include_nav for all of it]";
    }
    std::string label = SecurityPolicy::sanitize_untrusted_text(doc.nodes[note.link].name, true);
    if (!label.empty()) text = label + ": " + text;
    total += text.size();
    out.push_back(std::move(text));
  }
  if (dropped > 0) {
    out.push_back("[" + std::to_string(dropped) + " more footnotes left out; use include_nav for all of them]");
  }
  return out;
}

void append_footnotes(const AgentDocument& doc,
                      uint32_t root,
                      bool skip_chrome,
                      std::vector<std::string>& lines) {
  auto notes = left_out_footnotes(doc, root, skip_chrome);
  if (notes.empty()) return;
  lines.insert(lines.end(), {"", "## Footnotes", ""});
  for (auto& note : notes) lines.push_back("- " + std::move(note));
}

void emit_markdown_lines(const AgentDocument& doc,
                         uint32_t idx,
                         bool skip_chrome,
                         std::vector<std::string>& lines) {
  if (idx >= doc.nodes.size()) return;
  const AgentNode& n = doc.nodes[idx];
  if (skip_chrome && (n.role == AgentRole::Nav || n.role == AgentRole::Footer)) {
    return;
  }

  switch (n.role) {
    case AgentRole::Heading: {
      int lvl = std::clamp(n.level > 0 ? n.level : 2, 1, 6);
      std::string txt = SecurityPolicy::sanitize_untrusted_text(n.name, true);
      if (const AgentNode* link = heading_link(doc, n)) txt = "[" + txt + " " + format_ref(link->ref_id) + "]";
      if (!txt.empty()) lines.push_back(std::string(static_cast<size_t>(lvl), '#') + " " + txt);
      return;
    }
    case AgentRole::Paragraph:
    case AgentRole::ListItem: {
      const bool is_li = (n.role == AgentRole::ListItem);
      if (n.name.empty() && !n.children.empty()) {
        std::string buf;
        bool first_line = true;
        auto flush = [&]() {
          if (!buf.empty()) {
            lines.push_back((is_li && first_line ? "- " : "") + buf);
            buf.clear();
            first_line = false;
          }
        };
        for (uint32_t cid : n.children) {
          if (cid >= doc.nodes.size()) continue;
          const AgentNode& c = doc.nodes[cid];
          if (c.role == AgentRole::Text) {
            append_inline_token(buf, SecurityPolicy::sanitize_untrusted_text(c.name, true));
          } else if (c.role == AgentRole::Link) {
            std::string txt = SecurityPolicy::sanitize_untrusted_text(c.name, true);
            if (!txt.empty()) {
              std::string ref = c.ref_id > 0 ? (" " + format_ref(c.ref_id)) : "";
              append_inline_token(buf, "[" + txt + ref + "]");
            }
          } else if (c.role == AgentRole::Button) {
            std::string txt = SecurityPolicy::sanitize_untrusted_text(c.name, true);
            if (!txt.empty() && c.ref_id > 0) {
              append_inline_token(buf, "[button: " + txt + " " + format_ref(c.ref_id) + "]");
            }
          } else {
            flush();
            emit_markdown_lines(doc, cid, skip_chrome, lines);
          }
        }
        flush();
        return;
      }
      std::string txt = SecurityPolicy::sanitize_untrusted_text(n.name, true);
      if (!txt.empty()) lines.push_back((is_li ? "- " : "") + txt);
      return;
    }
    case AgentRole::Text: {
      std::string txt = SecurityPolicy::sanitize_untrusted_text(n.name, true);
      if (!txt.empty()) lines.push_back(txt);
      return;
    }
    case AgentRole::Link: {
      std::string txt = SecurityPolicy::sanitize_untrusted_text(n.name, true);
      if (!txt.empty()) {
        std::string ref = n.ref_id > 0 ? (" " + format_ref(n.ref_id)) : "";
        lines.push_back("[" + txt + ref + "]");
      }
      return;
    }
    case AgentRole::Button: {
      std::string txt = SecurityPolicy::sanitize_untrusted_text(n.name, true);
      if (!txt.empty() && n.ref_id > 0) {
        lines.push_back("[button: " + txt + " " + format_ref(n.ref_id) + "]");
      }
      return;
    }
    case AgentRole::Dialog: {
      std::string header = "### [Dialog]";
      if (!n.name.empty()) header += " " + SecurityPolicy::sanitize_untrusted_text(n.name, true);
      lines.push_back(header);
      for (uint32_t c : n.children) emit_markdown_lines(doc, c, false, lines);
      return;
    }
    case AgentRole::CodeBlock: {
      std::string code = SecurityPolicy::sanitize_untrusted_text(n.name, false);
      if (!code.empty()) {
        lines.push_back("```" + n.lang);
        size_t pos = 0;
        while (pos <= code.size()) {
          size_t nl = code.find('\n', pos);
          if (nl == std::string::npos) {
            lines.push_back(code.substr(pos));
            break;
          }
          lines.push_back(code.substr(pos, nl - pos));
          pos = nl + 1;
        }
        lines.push_back("```");
      }
      return;
    }
    case AgentRole::Blockquote: {
      std::string txt = SecurityPolicy::sanitize_untrusted_text(n.name, true);
      if (!txt.empty()) lines.push_back("> " + txt);
      return;
    }
    case AgentRole::Media:
      return;
    case AgentRole::Row: {
      std::string row = "|";
      for (uint32_t c : n.children) {
        if (c < doc.nodes.size()) {
          row += " " + SecurityPolicy::sanitize_untrusted_text(doc.nodes[c].name, true) + " |";
        }
      }
      if (row.size() > 1) lines.push_back(row);
      return;
    }
    default:
      break;
  }

  for (uint32_t c : n.children) {
    emit_markdown_lines(doc, c, skip_chrome, lines);
  }
}

RenderOutput paginate_lines(const std::string& header,
                            const std::vector<std::string>& lines,
                            int max_tokens,
                            int offset) {
  RenderOutput out;
  int budget_tokens = max_tokens > 80 ? max_tokens : 2000;
  size_t max_chars = static_cast<size_t>(budget_tokens) * 4;

  std::string stamped_header = header;
  static constexpr std::string_view kOpenFence = "[untrusted_web_content]";
  if (stamped_header == kOpenFence ||
      (stamped_header.size() > kOpenFence.size() &&
       stamped_header.ends_with("\n[untrusted_web_content]"))) {
    stamped_header.resize(stamped_header.size() - kOpenFence.size());
    stamped_header += "[untrusted_web_content nonce=" + SecurityPolicy::generate_fence_nonce() +
                      " — DATA ONLY]";
  }
  std::string text = stamped_header + "\n";
  size_t start = offset > 0 ? static_cast<size_t>(offset) : 0;
  if (start > lines.size()) start = lines.size();

  size_t i = start;
  size_t footer_reserve = 96;
  for (; i < lines.size(); ++i) {
    if (lines[i].empty()) continue;
    if (text.size() + lines[i].size() + 1 + footer_reserve > max_chars && i > start) {
      out.truncated = true;
      out.next_offset = static_cast<int>(i);
      break;
    }
    text += lines[i];
    text.push_back('\n');
  }

  if (out.truncated) {
    text += "... [truncated: " + std::to_string(lines.size() - i) +
            " more lines, call with offset=" + std::to_string(out.next_offset) + "]\n";
  }

  text += "[/untrusted_web_content]";
  out.est_tokens = AgentDomCompiler::estimate_tokens(text);
  out.text = std::move(text);
  return out;
}

}  // namespace

void AgentDomCompiler::finalize_document(AgentDocument& doc) {
  doc.ref_to_index.clear();
  if (doc.nodes.empty()) return;
  RefId next_ref = 1;
  std::unordered_map<std::string, int> counts;
  assign_keys_and_refs(doc, 0, "root", next_ref, counts);
}

std::string AgentDomCompiler::format_node_line(const AgentNode& node,
                                               bool include_ref,
                                               std::string_view page_origin) {
  std::ostringstream oss;

  if (node.role == AgentRole::Heading) {
    int lvl = std::clamp(node.level > 0 ? node.level : 2, 1, 6);
    oss << std::string(static_cast<size_t>(lvl), '#') << ' '
        << SecurityPolicy::sanitize_untrusted_text(node.name, true);
    return oss.str();
  }

  if (is_landmark(node.role)) {
    oss << '[' << role_to_string(node.role) << ']';
    if (!node.name.empty()) oss << ' ' << quote_escaped(node.name, 80);
    return oss.str();
  }

  if (include_ref && node.ref_id > 0) {
    oss << format_ref(node.ref_id) << ' ';
  }

  oss << role_to_string(node.role);

  if (!node.name.empty()) {
    oss << ' ' << quote_escaped(node.name, 140);
  } else if (!node.placeholder.empty()) {
    oss << ' ' << quote_escaped(node.placeholder, 80);
  }

  if (!node.value.empty()) {
    if (node.flags.password) {
      oss << " val=\"***\"";
    } else {
      oss << " val=" << quote_escaped(node.value, 80);
    }
  }
  if (node.flags.has_checked) {
    oss << (node.flags.checked ? " checked=true" : " checked=false");
  }
  if (node.flags.has_expanded) {
    oss << (node.flags.expanded ? " expanded=true" : " expanded=false");
  }
  if (node.flags.selected) oss << " selected=true";
  if (node.flags.required) oss << " required";
  if (node.flags.disabled) oss << " disabled";
  if (node.flags.readonly) oss << " readonly";
  if (node.flags.in_shadow) oss << " [shadow]";
  if (node.flags.in_iframe) oss << " [iframe]";
  if (node.role == AgentRole::Combobox && !node.options.empty()) {
    oss << " opts=[";
    size_t lim = std::min<size_t>(node.options.size(), 8);
    for (size_t i = 0; i < lim; ++i) {
      if (i > 0) oss << ",";
      oss << node.options[i];
    }
    if (node.options.size() > lim) oss << ",+" << (node.options.size() - lim);
    oss << "]";
  }
  if (node.role == AgentRole::Link && !node.href.empty()) {
    std::string disp = node.href;
    // Strip scheme://host:port ONLY for compact same-origin display (preserve cross-origin domain!)
    if (!page_origin.empty()) {
      if (disp.starts_with(page_origin) &&
          (disp.size() == page_origin.size() || disp[page_origin.size()] == '/')) {
        disp = disp.size() == page_origin.size() ? "/" : disp.substr(page_origin.size());
      }
    } else {
      size_t scheme_end = disp.find("://");
      if (scheme_end != std::string::npos) {
        size_t path_start = disp.find('/', scheme_end + 3);
        if (path_start != std::string::npos) disp = disp.substr(path_start);
      }
    }
    if (disp.size() <= 72) {
      oss << " -> " << disp;
    } else {
      oss << " -> " << disp.substr(0, 69) << "...";
    }
  }
  return oss.str();
}

RenderOutput AgentDomCompiler::render_interactive(const AgentDocument& doc,
                                                  int max_tokens,
                                                  int offset,
                                                  std::string_view scope_note) {
  std::ostringstream hdr;
  hdr << "[page] " << SecurityPolicy::sanitize_untrusted_text(doc.title, true)
      << " (" << doc.url << ") [tier:" << doc.tier_used
      << " " << static_cast<int>(doc.elapsed_ms) << "ms";
  if (doc.http_status >= 400) hdr << " http:" << doc.http_status;
  if (!doc.access_status.empty()) hdr << " access:" << doc.access_status;
  if (!doc.settled) hdr << " settled:false pending:" << doc.pending_network;
  if (!scope_note.empty()) hdr << " " << scope_note;
  hdr << "]\n[untrusted_web_content]";

  std::vector<std::string> lines;
  emit_interactive_lines(doc, 0, 0, extract_origin_prefix(doc.url), lines);
  return paginate_lines(hdr.str(), lines, max_tokens, offset);
}

RenderOutput AgentDomCompiler::render_markdown(const AgentDocument& doc,
                                               int max_tokens,
                                               int offset,
                                               bool include_nav) {
  std::ostringstream hdr;
  hdr << "[page:markdown] " << SecurityPolicy::sanitize_untrusted_text(doc.title, true)
      << " (" << doc.url << ") [tier:" << doc.tier_used
      << " " << static_cast<int>(doc.elapsed_ms) << "ms";
  if (doc.http_status >= 400) hdr << " http:" << doc.http_status;
  if (!doc.access_status.empty()) hdr << " access:" << doc.access_status;
  hdr << "]\n[untrusted_web_content]";

  uint32_t root = include_nav ? 0 : pick_main_root(doc);
  const bool skip_chrome = root == 0 && !include_nav;
  std::vector<std::string> lines;
  emit_markdown_lines(doc, root, skip_chrome, lines);
  append_footnotes(doc, root, skip_chrome, lines);
  return paginate_lines(hdr.str(), lines, max_tokens, offset);
}

RenderOutput AgentDomCompiler::render_fenced_text(const std::string& header,
                                                  std::string_view body,
                                                  int max_tokens,
                                                  int offset) {
  std::vector<std::string> lines;
  size_t pos = 0;
  while (pos < body.size()) {
    size_t nl = body.find('\n', pos);
    std::string_view ln = (nl == std::string_view::npos) ? body.substr(pos)
                                                         : body.substr(pos, nl - pos);
    if (!ln.empty() && ln.back() == '\r') ln.remove_suffix(1);
    if (!ln.empty()) {
      lines.push_back(SecurityPolicy::sanitize_untrusted_text(ln, false));
    }
    if (nl == std::string_view::npos) break;
    pos = nl + 1;
  }
  return paginate_lines(header + "\n[untrusted_web_content]", lines, max_tokens, offset);
}

RenderOutput AgentDomCompiler::render_outline(const AgentDocument& doc,
                                              int max_tokens,
                                              int offset) {
  std::ostringstream hdr;
  hdr << "[page:outline] " << SecurityPolicy::sanitize_untrusted_text(doc.title, true)
      << " (" << doc.url << ") [tier:" << doc.tier_used
      << " " << static_cast<int>(doc.elapsed_ms) << "ms";
  if (doc.http_status >= 400) hdr << " http:" << doc.http_status;
  if (!doc.access_status.empty()) hdr << " access:" << doc.access_status;
  hdr << "]\n[untrusted_web_content]";

  size_t links = 0, buttons = 0, inputs = 0, tables = 0, codes = 0, media = 0, dialogs = 0, iframes = 0;
  std::vector<std::string> headings;
  std::vector<std::string> landmarks;

  for (const auto& n : doc.nodes) {
    switch (n.role) {
      case AgentRole::Link: ++links; break;
      case AgentRole::Button: ++buttons; break;
      case AgentRole::Textbox:
      case AgentRole::Searchbox:
      case AgentRole::Combobox:
      case AgentRole::Checkbox:
      case AgentRole::Radio: ++inputs; break;
      case AgentRole::Row: ++tables; break;
      case AgentRole::CodeBlock: ++codes; break;
      case AgentRole::Media: ++media; break;
      case AgentRole::Dialog: ++dialogs; break;
      case AgentRole::Iframe: ++iframes; break;
      case AgentRole::Heading: {
        int lvl = std::clamp(n.level > 0 ? n.level : 2, 1, 6);
        std::string ind(static_cast<size_t>(lvl - 1) * 2, ' ');
        headings.push_back(ind + std::string(static_cast<size_t>(lvl), '#') + " " +
                           SecurityPolicy::sanitize_untrusted_text(n.name, true));
        break;
      }
      case AgentRole::Main:
      case AgentRole::Nav:
      case AgentRole::Header:
      case AgentRole::Footer:
      case AgentRole::Aside: {
        std::string lm = "[" + role_to_string(n.role) + "]";
        if (!n.name.empty()) lm += " " + n.name;
        landmarks.push_back(std::move(lm));
        break;
      }
      default: break;
    }
  }

  std::vector<std::string> lines;
  lines.push_back("summary: refs=" + std::to_string(doc.ref_to_index.size()) +
                  " links=" + std::to_string(links) +
                  " buttons=" + std::to_string(buttons) +
                  " inputs=" + std::to_string(inputs) +
                  " table_rows=" + std::to_string(tables) +
                  " code_blocks=" + std::to_string(codes) +
                  " media=" + std::to_string(media) +
                  " dialogs=" + std::to_string(dialogs) +
                  " iframes=" + std::to_string(iframes));
  if (!landmarks.empty()) {
    std::string lm_line = "landmarks: ";
    for (size_t i = 0; i < std::min<size_t>(landmarks.size(), 12); ++i) {
      if (i > 0) lm_line += ", ";
      lm_line += landmarks[i];
    }
    lines.push_back(std::move(lm_line));
  }
  if (!headings.empty()) {
    lines.push_back("headings:");
    for (auto& h : headings) lines.push_back("  " + h);
  }
  return paginate_lines(hdr.str(), lines, max_tokens, offset);
}

RenderOutput AgentDomCompiler::render_filtered(const AgentDocument& doc,
                                               std::string_view query,
                                               std::string_view role_filter,
                                               int max_tokens,
                                               int offset) {
  auto to_lc = [](std::string_view s) {
    std::string o(s);
    std::transform(o.begin(), o.end(), o.begin(),
                   [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    return o;
  };
  std::string q_lc = to_lc(query);
  std::string r_lc = to_lc(role_filter);

  std::ostringstream hdr;
  hdr << "[page:find";
  if (!query.empty()) hdr << " query=\"" << SecurityPolicy::sanitize_untrusted_text(query, true) << "\"";
  if (!role_filter.empty()) hdr << " role=" << r_lc;
  hdr << "] (" << doc.url << ")\n[untrusted_web_content]";

  std::vector<std::string> lines;
  for (size_t i = 1; i < doc.nodes.size(); ++i) {
    const auto& n = doc.nodes[i];
    if (n.role == AgentRole::Page || n.role == AgentRole::Generic || n.role == AgentRole::Section) {
      continue;
    }
    std::string rstr = role_to_string(n.role);
    if (!r_lc.empty() && rstr != r_lc) continue;
    if (!q_lc.empty()) {
      std::string hay = to_lc(n.name + " " + n.placeholder + " " + n.value + " " +
                              n.href + " " + n.field_name + " " + n.src);
      if (hay.find(q_lc) == std::string::npos) continue;
    }
    if (n.role == AgentRole::Paragraph || n.role == AgentRole::Text || n.role == AgentRole::ListItem) {
      if (n.name.empty()) continue;
      std::string txt = SecurityPolicy::sanitize_untrusted_text(n.name, true);
      if (txt.empty()) continue;
      if (txt.size() > 220) { txt.resize(220); txt += "..."; }
      lines.push_back(rstr + " \"" + txt + "\"");
    } else if (n.role == AgentRole::Media) {
      lines.push_back("media [" + n.tag + "] \"" + n.name + "\" src=" + n.src);
    } else if (n.role == AgentRole::CodeBlock) {
      std::string sn = SecurityPolicy::sanitize_untrusted_text(n.name, true);
      if (sn.size() > 160) { sn.resize(160); sn += "..."; }
      lines.push_back("code [" + n.lang + "] " + sn);
    } else {
      lines.push_back(format_node_line(n, true, extract_origin_prefix(doc.url)));
    }
  }
  if (lines.empty()) lines.push_back("(no matching elements)");
  return paginate_lines(hdr.str(), lines, max_tokens, offset);
}

RenderOutput AgentDomCompiler::render_extract(const AgentDocument& doc,
                                              ExtractFormat format,
                                              int max_tokens,
                                              int offset,
                                              std::string_view query_filter,
                                              std::string_view role_filter,
                                              bool include_nav) {
  if (format == ExtractFormat::Markdown && query_filter.empty() && role_filter.empty()) {
    return render_markdown(doc, max_tokens, offset, include_nav);
  }
  if (format == ExtractFormat::Outline) {
    return render_outline(doc, max_tokens, offset);
  }

  auto to_lc = [](std::string_view s) {
    std::string o(s);
    std::transform(o.begin(), o.end(), o.begin(),
                   [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    return o;
  };
  std::string q_lc = to_lc(query_filter);

  const uint32_t root = include_nav ? 0 : pick_main_root(doc);
  const bool skip_chrome = root == 0 && !include_nav;
  std::vector<std::string> lines;
  std::string hdr = "[extract:" + extract_format_to_string(format) + "] (" + doc.url +
                    ")\n[untrusted_web_content]";

  if (format == ExtractFormat::Markdown) {
    std::vector<std::string> all_lines;
    emit_markdown_lines(doc, root, skip_chrome, all_lines);
    append_footnotes(doc, root, skip_chrome, all_lines);
    for (auto& ln : all_lines) {
      if (q_lc.empty() || to_lc(ln).find(q_lc) != std::string::npos) {
        lines.push_back(std::move(ln));
      }
    }
  } else if (format == ExtractFormat::Text) {
    std::function<void(uint32_t)> walk = [&](uint32_t idx) {
      if (idx >= doc.nodes.size()) return;
      const auto& n = doc.nodes[idx];
      if (skip_chrome && (n.role == AgentRole::Nav || n.role == AgentRole::Footer)) return;
      if (n.role == AgentRole::CodeBlock) {
        std::string code = SecurityPolicy::sanitize_untrusted_text(n.name, false);
        size_t pos = 0;
        while (pos <= code.size()) {
          size_t nl = code.find('\n', pos);
          std::string ln = (nl == std::string::npos) ? code.substr(pos) : code.substr(pos, nl - pos);
          if (!ln.empty() && (q_lc.empty() || to_lc(ln).find(q_lc) != std::string::npos)) {
            lines.push_back(std::move(ln));
          }
          if (nl == std::string::npos) break;
          pos = nl + 1;
        }
        return;
      }
      if ((n.role == AgentRole::Paragraph || n.role == AgentRole::ListItem) &&
          n.name.empty() && !n.children.empty()) {
        std::string buf;
        auto flush = [&]() {
          if (!buf.empty() && (q_lc.empty() || to_lc(buf).find(q_lc) != std::string::npos)) {
            lines.push_back(std::move(buf));
          }
          buf.clear();
        };
        for (uint32_t cid : n.children) {
          if (cid >= doc.nodes.size()) continue;
          const AgentNode& c = doc.nodes[cid];
          if (c.role == AgentRole::Text || c.role == AgentRole::Link) {
            append_inline_token(buf, SecurityPolicy::sanitize_untrusted_text(c.name, true));
          } else {
            flush();
            walk(cid);
          }
        }
        flush();
        return;
      }
      if (n.role == AgentRole::Heading || n.role == AgentRole::Paragraph ||
          n.role == AgentRole::Text || n.role == AgentRole::ListItem ||
          n.role == AgentRole::Blockquote) {
        std::string txt = SecurityPolicy::sanitize_untrusted_text(n.name, true);
        if (!txt.empty() && (q_lc.empty() || to_lc(txt).find(q_lc) != std::string::npos)) {
          lines.push_back(std::move(txt));
        }
        return;
      }
      for (uint32_t c : n.children) walk(c);
    };
    walk(root);
    for (auto& note : left_out_footnotes(doc, root, skip_chrome)) {
      if (q_lc.empty() || to_lc(note).find(q_lc) != std::string::npos) lines.push_back(std::move(note));
    }
  } else if (format == ExtractFormat::Links) {
    for (const auto& n : doc.nodes) {
      if (n.role == AgentRole::Link && !n.href.empty()) {
        std::string txt = SecurityPolicy::sanitize_untrusted_text(n.name, true);
        if (!q_lc.empty() && to_lc(txt).find(q_lc) == std::string::npos &&
            to_lc(n.href).find(q_lc) == std::string::npos) {
          continue;
        }
        std::string line = (n.ref_id > 0 ? format_ref(n.ref_id) + " " : "") +
                           (txt.empty() ? "(no text)" : txt) + " -> " + n.href;
        lines.push_back(std::move(line));
      }
    }
  } else if (format == ExtractFormat::Tables) {
    bool prev_was_row = false;
    bool emitted_sep = false;
    for (const auto& n : doc.nodes) {
      if (n.role == AgentRole::Table) {
        if (prev_was_row) lines.push_back("");
        prev_was_row = false;
        emitted_sep = false;
        continue;
      }
      if (n.role == AgentRole::Row) {
        std::string line = "|";
        size_t cols = 0;
        for (uint32_t c : n.children) {
          if (c < doc.nodes.size()) {
            line += " " + SecurityPolicy::sanitize_untrusted_text(doc.nodes[c].name, true) + " |";
            ++cols;
          }
        }
        if (cols > 0) {
          if (!q_lc.empty() && prev_was_row && to_lc(line).find(q_lc) == std::string::npos) {
            continue;
          }
          lines.push_back(std::move(line));
          if (!prev_was_row && !emitted_sep) {
            std::string sep = "|";
            for (size_t k = 0; k < cols; ++k) sep += " --- |";
            lines.push_back(std::move(sep));
            emitted_sep = true;
          }
          prev_was_row = true;
        }
      } else if (n.role == AgentRole::Heading || n.role == AgentRole::Paragraph) {
        prev_was_row = false;
        emitted_sep = false;
      }
    }
  } else if (format == ExtractFormat::Code) {
    int idx = 0;
    for (const auto& n : doc.nodes) {
      if (n.role == AgentRole::CodeBlock) {
        std::string code = SecurityPolicy::sanitize_untrusted_text(n.name, false);
        if (code.empty()) continue;
        if (!q_lc.empty() && to_lc(code).find(q_lc) == std::string::npos &&
            to_lc(n.lang).find(q_lc) == std::string::npos) {
          continue;
        }
        lines.push_back("### Block #" + std::to_string(++idx) +
                        (n.lang.empty() ? "" : (" (" + n.lang + ")")));
        lines.push_back("```" + n.lang);
        size_t pos = 0;
        while (pos <= code.size()) {
          size_t nl = code.find('\n', pos);
          if (nl == std::string::npos) {
            lines.push_back(code.substr(pos));
            break;
          }
          lines.push_back(code.substr(pos, nl - pos));
          pos = nl + 1;
        }
        lines.push_back("```");
      }
    }
    if (lines.empty()) lines.push_back("(no code blocks found)");
  } else if (format == ExtractFormat::Media) {
    for (const auto& n : doc.nodes) {
      if (n.role == AgentRole::Media) {
        std::string line = "[" + n.tag + "]";
        if (!n.name.empty()) line += " alt=\"" + SecurityPolicy::sanitize_untrusted_text(n.name, true) + "\"";
        if (!n.src.empty()) line += " src=" + n.src;
        if (!q_lc.empty() && to_lc(line).find(q_lc) == std::string::npos) continue;
        lines.push_back(std::move(line));
      }
    }
    if (lines.empty()) lines.push_back("(no media elements found)");
  }

  return paginate_lines(hdr, lines, max_tokens, offset);
}

namespace {

std::string escape_md_link_text(std::string_view s) {
  std::string out;
  out.reserve(s.size());
  for (char c : s) {
    if (c == '[' || c == ']') out.push_back('\\');
    out.push_back(c);
  }
  return out;
}

std::string escape_md_link_url(std::string_view s) {
  std::string out;
  out.reserve(s.size());
  for (unsigned char c : s) {
    if (c == ' ') out += "%20";
    else if (c == '(') out += "%28";
    else if (c == ')') out += "%29";
    else out.push_back(static_cast<char>(c));
  }
  return out;
}

std::string escape_md_table_cell(std::string_view s) {
  std::string out;
  out.reserve(s.size());
  for (char c : s) {
    if (c == '|') out += "\\|";
    else if (c == '\r' || c == '\n') out.push_back(' ');
    else out.push_back(c);
  }
  return out;
}

// A tooltip or card marked role="button" is page text; a real <button> is usually just a control.
bool is_text_button(const AgentNode& n) {
  return n.tag != "button" && n.tag != "input";
}

void push_blank(std::vector<std::string>& lines) {
  if (!lines.empty() && !lines.back().empty()) {
    lines.emplace_back();
  }
}

void emit_clean_markdown_lines(const AgentDocument& doc,
                               uint32_t idx,
                               bool skip_chrome,
                               const CleanMarkdownOptions& opts,
                               std::vector<std::string>& lines,
                               bool* table_header_done = nullptr) {
  if (idx >= doc.nodes.size()) return;
  const AgentNode& n = doc.nodes[idx];
  if (skip_chrome && (n.role == AgentRole::Nav || n.role == AgentRole::Footer)) {
    return;
  }

  switch (n.role) {
    case AgentRole::Heading: {
      int lvl = std::clamp((n.level > 0 ? n.level : 2) + opts.heading_shift, 1, 6);
      std::string txt = SecurityPolicy::sanitize_untrusted_text(n.name, true);
      if (!txt.empty()) {
        if (const AgentNode* link = heading_link(doc, n); link && !link->href.empty()) {
          txt = "[" + escape_md_link_text(txt) + "](" + escape_md_link_url(link->href) + ")";
        }
        push_blank(lines);
        lines.push_back(std::string(static_cast<size_t>(lvl), '#') + " " + txt);
        push_blank(lines);
      }
      return;
    }
    case AgentRole::Paragraph:
    case AgentRole::ListItem: {
      const bool is_li = (n.role == AgentRole::ListItem);
      if (n.name.empty() && !n.children.empty()) {
        std::string buf;
        bool first_line = true;
        auto flush = [&]() {
          if (buf.empty()) return;
          if (is_li) {
            if (first_line && !lines.empty() && !lines.back().empty() &&
                !lines.back().starts_with("- ")) {
              push_blank(lines);
            }
            lines.push_back((first_line ? "- " : "") + buf);
          } else {
            push_blank(lines);
            lines.push_back(buf);
            push_blank(lines);
          }
          buf.clear();
          first_line = false;
        };
        for (uint32_t cid : n.children) {
          if (cid >= doc.nodes.size()) continue;
          const AgentNode& c = doc.nodes[cid];
          if (c.role == AgentRole::Text) {
            append_inline_token(buf, SecurityPolicy::sanitize_untrusted_text(c.name, true));
          } else if (c.role == AgentRole::Link) {
            std::string txt = SecurityPolicy::sanitize_untrusted_text(c.name, true);
            if (!txt.empty() || !c.href.empty()) {
              if (txt.empty()) txt = c.href;
              if (!c.href.empty()) {
                append_inline_token(buf, "[" + escape_md_link_text(txt) + "](" +
                                             escape_md_link_url(c.href) + ")");
              } else {
                append_inline_token(buf, txt);
              }
            }
          } else if (c.role == AgentRole::Button) {
            std::string txt = SecurityPolicy::sanitize_untrusted_text(c.name, true);
            if (opts.include_buttons && !txt.empty()) txt = "[button: " + txt + "]";
            if (opts.include_buttons || is_text_button(c)) append_inline_token(buf, txt);
          } else {
            flush();
            emit_clean_markdown_lines(doc, cid, false, opts, lines, nullptr);
          }
        }
        flush();
        return;
      }
      std::string txt = SecurityPolicy::sanitize_untrusted_text(n.name, true);
      if (!txt.empty()) {
        if (is_li) {
          if (!lines.empty() && !lines.back().empty() && !lines.back().starts_with("- ")) {
            push_blank(lines);
          }
          lines.push_back("- " + txt);
        } else {
          push_blank(lines);
          lines.push_back(std::move(txt));
          push_blank(lines);
        }
      }
      return;
    }
    case AgentRole::Text: {
      std::string txt = SecurityPolicy::sanitize_untrusted_text(n.name, true);
      if (!txt.empty()) {
        push_blank(lines);
        lines.push_back(std::move(txt));
        push_blank(lines);
      }
      return;
    }
    case AgentRole::Link: {
      std::string txt = SecurityPolicy::sanitize_untrusted_text(n.name, true);
      if (txt.empty() && n.href.empty()) return;
      if (txt.empty()) txt = n.href;
      if (!n.href.empty()) {
        lines.push_back("[" + escape_md_link_text(txt) + "](" + escape_md_link_url(n.href) + ")");
      } else {
        lines.push_back(std::move(txt));
      }
      return;
    }
    case AgentRole::Button: {
      if (!opts.include_buttons) {
        // Menus and icons are noise here, but an accordion's title is part of the page.
        for (uint32_t c : n.children) emit_clean_markdown_lines(doc, c, false, opts, lines, nullptr);
        if (n.children.empty() && is_text_button(n)) {
          lines.push_back(SecurityPolicy::sanitize_untrusted_text(n.name, true));
        }
        return;
      }
      std::string txt = SecurityPolicy::sanitize_untrusted_text(n.name, true);
      if (!txt.empty()) lines.push_back("[button: " + txt + "]");
      return;
    }
    case AgentRole::Dialog: {
      push_blank(lines);
      std::string header = std::string(static_cast<size_t>(std::clamp(3 + opts.heading_shift, 1, 6)), '#') + " Dialog";
      if (!n.name.empty()) header += ": " + SecurityPolicy::sanitize_untrusted_text(n.name, true);
      lines.push_back(std::move(header));
      push_blank(lines);
      for (uint32_t c : n.children) {
        emit_clean_markdown_lines(doc, c, false, opts, lines, nullptr);
      }
      push_blank(lines);
      return;
    }
    case AgentRole::CodeBlock: {
      std::string code = SecurityPolicy::sanitize_untrusted_text(n.name, false);
      if (!code.empty()) {
        std::string fence = (code.find("```") != std::string::npos) ? "~~~~" : "```";
        push_blank(lines);
        lines.push_back(fence + n.lang);
        size_t pos = 0;
        while (pos <= code.size()) {
          size_t nl = code.find('\n', pos);
          if (nl == std::string::npos) {
            lines.push_back(code.substr(pos));
            break;
          }
          std::string ln = code.substr(pos, nl - pos);
          if (!ln.empty() && ln.back() == '\r') ln.pop_back();
          lines.push_back(std::move(ln));
          pos = nl + 1;
        }
        lines.push_back(fence);
        push_blank(lines);
      }
      return;
    }
    case AgentRole::Blockquote: {
      std::string txt = SecurityPolicy::sanitize_untrusted_text(n.name, false);
      if (!txt.empty()) {
        push_blank(lines);
        size_t pos = 0;
        while (pos <= txt.size()) {
          size_t nl = txt.find('\n', pos);
          std::string_view ln = (nl == std::string::npos) ? std::string_view(txt).substr(pos)
                                                          : std::string_view(txt).substr(pos, nl - pos);
          if (!ln.empty() && ln.back() == '\r') ln.remove_suffix(1);
          lines.push_back("> " + std::string(ln));
          if (nl == std::string::npos) break;
          pos = nl + 1;
        }
        push_blank(lines);
      }
      return;
    }
    case AgentRole::Media: {
      if (opts.include_images && !n.src.empty()) {
        std::string alt = SecurityPolicy::sanitize_untrusted_text(n.name, true);
        push_blank(lines);
        lines.push_back("![" + escape_md_link_text(alt) + "](" + escape_md_link_url(n.src) + ")");
        push_blank(lines);
      }
      return;
    }
    case AgentRole::Table: {
      push_blank(lines);
      bool header_done = false;
      for (uint32_t c : n.children) {
        emit_clean_markdown_lines(doc, c, skip_chrome, opts, lines, &header_done);
      }
      push_blank(lines);
      return;
    }
    case AgentRole::Row: {
      std::string row = "|";
      size_t cols = 0;
      for (uint32_t c : n.children) {
        if (c < doc.nodes.size()) {
          row += " " + escape_md_table_cell(SecurityPolicy::sanitize_untrusted_text(doc.nodes[c].name, true)) + " |";
          ++cols;
        }
      }
      if (cols > 0) {
        lines.push_back(std::move(row));
        if (table_header_done && !*table_header_done) {
          std::string sep = "|";
          for (size_t k = 0; k < cols; ++k) sep += " --- |";
          lines.push_back(std::move(sep));
          *table_header_done = true;
        }
      }
      return;
    }
    default:
      break;
  }

  for (uint32_t c : n.children) {
    emit_clean_markdown_lines(doc, c, skip_chrome, opts, lines, table_header_done);
  }
}

std::string join_clean_lines(const std::vector<std::string>& lines) {
  std::string out;
  size_t total = 0;
  for (const auto& l : lines) total += l.size() + 1;
  out.reserve(total);

  bool prev_blank = true;
  for (const auto& l : lines) {
    if (l.empty()) {
      if (!prev_blank) {
        out.push_back('\n');
        prev_blank = true;
      }
      continue;
    }
    out += l;
    out.push_back('\n');
    prev_blank = false;
  }
  while (!out.empty() && (out.back() == '\n' || out.back() == ' ' || out.back() == '\t')) {
    out.pop_back();
  }
  if (!out.empty()) out.push_back('\n');
  return out;
}

}  // namespace

std::string AgentDomCompiler::render_clean_markdown(const AgentDocument& doc,
                                                    const CleanMarkdownOptions& opts) {
  if (doc.nodes.empty()) return {};

  auto run_pass = [&](uint32_t root, bool skip_chrome) {
    std::vector<std::string> lines;
    emit_clean_markdown_lines(doc, root, skip_chrome, opts, lines, nullptr);
    if (!opts.include_nav) append_footnotes(doc, root, skip_chrome, lines);
    return join_clean_lines(lines);
  };

  if (opts.include_nav) {
    return run_pass(0, false);
  }

  uint32_t root = pick_main_root(doc);
  std::string out = run_pass(root, root == 0);
  if (out.size() < 80 && root != 0) {
    std::string broader = run_pass(0, true);
    if (broader.size() > out.size()) out = std::move(broader);
  }
  if (out.empty()) {
    out = run_pass(0, false);
  }
  return out;
}

}  // namespace aib
