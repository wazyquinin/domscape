#pragma once

#include "agent_dom/ir.hpp"
#include "core/types.hpp"

#include <string>
#include <string_view>

namespace aib {

struct RenderOutput {
  std::string text;
  size_t est_tokens = 0;
  bool truncated = false;
  int next_offset = 0;
};

struct CleanMarkdownOptions {
  bool include_nav = false;
  bool include_images = false;
  bool include_buttons = false;
  int heading_shift = 0;
};

class AgentDomCompiler {
 public:
  // Assigns sequential @e1..@eN refs and stable semantic node_keys in place.
  static void finalize_document(AgentDocument& doc);

  static RenderOutput render_interactive(const AgentDocument& doc,
                                         int max_tokens = 2000,
                                         int offset = 0,
                                         std::string_view scope_note = {});

  static RenderOutput render_markdown(const AgentDocument& doc,
                                      int max_tokens = 2000,
                                      int offset = 0,
                                      bool include_nav = false);

  // Clean, untruncated standalone GFM Markdown (no @eN refs, no untrusted fences).
  static std::string render_clean_markdown(const AgentDocument& doc,
                                           const CleanMarkdownOptions& opts = {});

  static RenderOutput render_extract(const AgentDocument& doc,
                                     ExtractFormat format,
                                     int max_tokens = 2000,
                                     int offset = 0,
                                     std::string_view query_filter = {},
                                     std::string_view role_filter = {},
                                     bool include_nav = false);

  static RenderOutput render_filtered(const AgentDocument& doc,
                                      std::string_view query,
                                      std::string_view role_filter,
                                      int max_tokens = 2000,
                                      int offset = 0);

  static RenderOutput render_outline(const AgentDocument& doc,
                                     int max_tokens = 2000,
                                     int offset = 0);

  static RenderOutput render_fenced_text(const std::string& header,
                                         std::string_view body,
                                         int max_tokens = 2000,
                                         int offset = 0);

  static size_t estimate_tokens(std::string_view text) {
    return (text.size() + 3) / 4;
  }

  static std::string format_node_line(const AgentNode& node,
                                      bool include_ref = true,
                                      std::string_view page_origin = {});
};

}  // namespace aib
