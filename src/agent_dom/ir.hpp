#pragma once

#include "core/types.hpp"

#include <cstdint>
#include <string>
#include <unordered_map>
#include <vector>

namespace aib {

enum class AgentRole : uint8_t {
  Page,
  Main,
  Nav,
  Header,
  Footer,
  Aside,
  Section,
  Dialog,
  Heading,
  Paragraph,
  List,
  ListItem,
  Link,
  Button,
  Textbox,
  Searchbox,
  Combobox,
  Checkbox,
  Radio,
  Tab,
  MenuItem,
  Text,
  Table,
  Row,
  Cell,
  Iframe,
  Status,
  CodeBlock,
  Blockquote,
  Media,
  Generic,
};

inline std::string role_to_string(AgentRole r) {
  switch (r) {
    case AgentRole::Page: return "page";
    case AgentRole::Main: return "main";
    case AgentRole::Nav: return "nav";
    case AgentRole::Header: return "header";
    case AgentRole::Footer: return "footer";
    case AgentRole::Aside: return "aside";
    case AgentRole::Section: return "section";
    case AgentRole::Dialog: return "dialog";
    case AgentRole::Heading: return "heading";
    case AgentRole::Paragraph: return "paragraph";
    case AgentRole::List: return "list";
    case AgentRole::ListItem: return "listitem";
    case AgentRole::Link: return "link";
    case AgentRole::Button: return "button";
    case AgentRole::Textbox: return "textbox";
    case AgentRole::Searchbox: return "searchbox";
    case AgentRole::Combobox: return "combobox";
    case AgentRole::Checkbox: return "checkbox";
    case AgentRole::Radio: return "radio";
    case AgentRole::Tab: return "tab";
    case AgentRole::MenuItem: return "menuitem";
    case AgentRole::Text: return "text";
    case AgentRole::Table: return "table";
    case AgentRole::Row: return "row";
    case AgentRole::Cell: return "cell";
    case AgentRole::Iframe: return "iframe";
    case AgentRole::Status: return "status";
    case AgentRole::CodeBlock: return "code";
    case AgentRole::Blockquote: return "quote";
    case AgentRole::Media: return "media";
    case AgentRole::Generic: return "generic";
  }
  return "generic";
}

inline bool is_interactive_role(AgentRole r) {
  switch (r) {
    case AgentRole::Link:
    case AgentRole::Button:
    case AgentRole::Textbox:
    case AgentRole::Searchbox:
    case AgentRole::Combobox:
    case AgentRole::Checkbox:
    case AgentRole::Radio:
    case AgentRole::Tab:
    case AgentRole::MenuItem:
      return true;
    default:
      return false;
  }
}

struct NodeFlags {
  uint16_t checked : 1 = 0;
  uint16_t has_checked : 1 = 0;
  uint16_t expanded : 1 = 0;
  uint16_t has_expanded : 1 = 0;
  uint16_t disabled : 1 = 0;
  uint16_t required : 1 = 0;
  uint16_t selected : 1 = 0;
  uint16_t focused : 1 = 0;
  uint16_t readonly : 1 = 0;
  uint16_t password : 1 = 0;
  uint16_t in_shadow : 1 = 0;
  uint16_t in_iframe : 1 = 0;
};

struct TierBinding {
  uint32_t dom_node_id = 0;
  std::string frame_id;  // empty for root frame, non-empty for nested iframe AiTab
};

struct AgentNode {
  std::string node_key;  // role|name|landmark|nth
  RefId ref_id = 0;      // 0 if not assigned
  AgentRole role = AgentRole::Generic;
  std::string tag;       // lowercase HTML tag if known
  std::string name;
  std::string value;
  std::string href;
  std::string placeholder;
  std::string input_type;
  std::string field_name;  // HTML name attr if present
  std::string src;         // media URL (never downloaded)
  std::string lang;        // code block language if detected
  int level = 0;           // heading level 1..6
  NodeFlags flags;
  TierBinding binding;
  std::vector<std::string> options;  // for combobox / <select>
  std::vector<uint32_t> children;    // indices into AgentDocument::nodes
  uint32_t parent = 0;
};

// A footnote link and the nodes that hold its text.
struct Footnote {
  uint32_t link = 0;
  uint32_t first = 0;
  uint32_t last = 0;
};

struct AgentDocument {
  std::string url;
  std::string title;
  int http_status = 200;
  std::string access_status;
  std::string tier_used = "native";
  size_t raw_html_bytes = 0;
  bool settled = true;
  int pending_network = 0;
  double elapsed_ms = 0;
  std::vector<AgentNode> nodes;  // node 0 is root Page node
  std::vector<Footnote> footnotes;
  std::unordered_map<RefId, uint32_t> ref_to_index;

  const AgentNode* find_ref(RefId ref) const {
    auto it = ref_to_index.find(ref);
    if (it == ref_to_index.end() || it->second >= nodes.size()) return nullptr;
    return &nodes[it->second];
  }

  void shrink_to_fit() {
    for (auto& n : nodes) {
      n.children.shrink_to_fit();
      n.options.shrink_to_fit();
    }
    nodes.shrink_to_fit();
    footnotes.shrink_to_fit();
  }
};

}  // namespace aib
