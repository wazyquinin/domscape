#include "agent_dom/diff_engine.hpp"

#include "agent_dom/compiler.hpp"
#include "core/security.hpp"

#include <sstream>
#include <unordered_map>
#include <vector>

namespace aib {

namespace {

bool is_diffable(const AgentNode& n) {
  if (n.role == AgentRole::Page || n.role == AgentRole::Generic ||
      n.role == AgentRole::Section) {
    return false;
  }
  if (is_interactive_role(n.role) || n.role == AgentRole::Heading ||
      n.role == AgentRole::Dialog || n.role == AgentRole::Status ||
      n.role == AgentRole::Iframe) {
    return true;
  }
  if ((n.role == AgentRole::Paragraph || n.role == AgentRole::Text ||
       n.role == AgentRole::ListItem) &&
      !n.name.empty()) {
    return true;
  }
  return false;
}

std::string node_signature(const AgentNode& n) {
  std::string s = role_to_string(n.role) + "|" + n.name + "|" + n.value + "|" +
                  n.href + "|" + (n.flags.checked ? "1" : "0") +
                  (n.flags.has_checked ? "C" : "") +
                  (n.flags.expanded ? "1" : "0") +
                  (n.flags.has_expanded ? "E" : "") +
                  (n.flags.disabled ? "D" : "") +
                  (n.flags.selected ? "S" : "");
  return s;
}

std::string format_diff_node(const AgentNode& n) {
  if (n.role == AgentRole::Paragraph || n.role == AgentRole::Text ||
      n.role == AgentRole::ListItem) {
    std::string txt = SecurityPolicy::sanitize_untrusted_text(n.name, true);
    if (txt.size() > 160) {
      txt.resize(160);
      txt += "...";
    }
    return role_to_string(n.role) + " \"" + txt + "\"";
  }
  return AgentDomCompiler::format_node_line(n, true);
}

}  // namespace

DiffSnapshot DiffEngine::capture_snapshot(const AgentDocument& doc) {
  DiffSnapshot snap;
  snap.url = doc.url;
  snap.items.reserve(doc.nodes.size() / 2 + 1);
  for (const auto& n : doc.nodes) {
    if (!is_diffable(n)) continue;
    snap.items.push_back({n.node_key, node_signature(n), format_diff_node(n)});
  }
  snap.items.shrink_to_fit();
  return snap;
}

DiffOutput DiffEngine::compute(const DiffSnapshot& prev,
                               const AgentDocument& curr,
                               int max_tokens) {
  DiffOutput out;
  bool url_changed = (prev.url != curr.url);

  std::unordered_map<std::string_view, const DiffEntry*> prev_map;
  prev_map.reserve(prev.items.size());
  for (const auto& e : prev.items) {
    prev_map[e.key] = &e;
  }

  std::unordered_map<std::string_view, bool> seen_curr;
  std::vector<std::string> diff_lines;
  for (const auto& cn : curr.nodes) {
    if (!is_diffable(cn)) continue;
    seen_curr[cn.node_key] = true;
    auto it = prev_map.find(cn.node_key);
    if (it == prev_map.end()) {
      ++out.added;
      diff_lines.push_back("+ " + format_diff_node(cn));
    } else if (it->second->sig != node_signature(cn)) {
      ++out.changed;
      diff_lines.push_back("~ " + format_diff_node(cn));
    }
  }
  for (const auto& pe : prev.items) {
    if (seen_curr.find(pe.key) == seen_curr.end()) {
      ++out.removed;
      diff_lines.push_back("- " + pe.line);
    }
  }

  size_t total_base = std::max<size_t>(prev.items.size(), 1);
  size_t churn = out.added + out.removed;
  if (url_changed || (total_base >= 6 && churn * 10 > total_base * 6 && out.added >= 5)) {
    auto rendered = AgentDomCompiler::render_interactive(
        curr, max_tokens, 0, url_changed ? "navigated" : "replaced");
    out.text = std::move(rendered.text);
    out.est_tokens = rendered.est_tokens;
    out.truncated = rendered.truncated;
    out.full_snapshot_fallback = true;
    return out;
  }

  std::ostringstream oss;
  oss << "[diff " << (url_changed ? "url_changed" : "url_unchanged")
      << " tier:" << curr.tier_used
      << " settled:" << static_cast<int>(curr.elapsed_ms) << "ms"
      << " +" << out.added << " -" << out.removed << " ~" << out.changed;
  if (!curr.settled) oss << " settled:false";
  oss << "]\n";

  if (diff_lines.empty()) {
    oss << "(no structural changes)\n";
  } else {
    size_t max_chars = static_cast<size_t>(std::max(max_tokens, 200)) * 4;
    for (const auto& line : diff_lines) {
      if (oss.tellp() > 0 && static_cast<size_t>(oss.tellp()) + line.size() + 1 > max_chars) {
        out.truncated = true;
        oss << "... [truncated diff]\n";
        break;
      }
      oss << line << "\n";
    }
  }

  out.text = oss.str();
  out.est_tokens = AgentDomCompiler::estimate_tokens(out.text);
  return out;
}

DiffOutput DiffEngine::compute(const AgentDocument& prev,
                               const AgentDocument& curr,
                               int max_tokens) {
  return compute(capture_snapshot(prev), curr, max_tokens);
}

}  // namespace aib
