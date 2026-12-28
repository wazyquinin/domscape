#pragma once

#include "core/types.hpp"

#include <chrono>
#include <cstdint>
#include <string>
#include <string_view>
#include <unordered_map>
#include <deque>
#include <vector>

namespace aib {

enum class DomNodeType : uint8_t {
  Document,
  Element,
  Text,
  Comment,
  DocumentFragment,
  ShadowRoot,
};

struct DomAttr {
  std::string name;
  std::string value;
};

struct DomNode {
  uint32_t id = 0;
  DomNodeType type = DomNodeType::Element;
  bool shadow_open = true;
  bool has_event_listener = false;
  bool js_seen = false;  // a script may hold a reference to this node
  uint32_t parent = 0;
  uint32_t first_child = 0;
  uint32_t last_child = 0;
  uint32_t prev_sibling = 0;
  uint32_t next_sibling = 0;

  // Shadow DOM linkage
  uint32_t shadow_root = 0;  // on host Element
  uint32_t shadow_host = 0;  // on ShadowRoot node
  uint32_t template_content = 0;  // inert DocumentFragment for <template>

  std::string tag;   // lowercase tag for Element
  std::string text;  // text/comment data
  std::vector<DomAttr> attrs;

  std::string get_attr(std::string_view name) const;
  std::string_view get_attr_view(std::string_view lower_name) const;
  bool has_attr(std::string_view name) const;
  bool has_attr_lower(std::string_view lower_name) const;
  void set_attr(std::string_view name, std::string_view value);
  void remove_attr(std::string_view name);
};

struct DomMutationRecord {
  uint64_t seq = 0;
  std::string kind;  // "childList", "attributes", "characterData"
  uint32_t target_id = 0;
  uint32_t root_id = 0;  // Document (0) or ShadowRoot id
  std::vector<uint32_t> added;
  std::vector<uint32_t> removed;
  std::string attr_name;
  std::string old_value;
};

struct ScriptInfo {
  uint32_t node_id = 0;
  std::string src;
  std::string type;
  std::string inline_code;
  bool is_module = false;
  bool is_importmap = false;
  bool is_defer = false;
  bool is_async = false;
};

struct StylesheetInfo {
  uint32_t node_id = 0;
  uint32_t scope_root_id = 0;  // 0 = document, else ShadowRoot id
  std::string href;            // non-empty for <link rel="stylesheet">
  std::string inline_css;      // non-empty for <style>
};

class DomTree {
 public:
  DomTree();

  void clear();
  void strip_script_bodies();
  void shrink_to_fit();
  void parse_html(std::string_view html);
  void set_inner_html(uint32_t node_id, std::string_view html_fragment);
  uint32_t parse_fragment_into_doc_frag(std::string_view html_fragment,
                                        std::string_view context_tag = "div");

  uint32_t create_element(std::string_view tag);
  uint32_t create_text(std::string_view text);
  uint32_t create_comment(std::string_view text);
  uint32_t create_fragment();
  uint32_t attach_shadow(uint32_t host_id, bool open);
  uint32_t ensure_template_content(uint32_t template_id);
  uint32_t template_content_id(uint32_t template_id) const;
  uint32_t clone_node(uint32_t node_id, bool deep);

  void append_child(uint32_t parent_id, uint32_t child_id);
  void insert_before(uint32_t parent_id, uint32_t new_child, uint32_t ref_child);
  void replace_child(uint32_t parent_id, uint32_t new_child, uint32_t old_child);
  void remove_child(uint32_t parent_id, uint32_t child_id);
  void clear_children(uint32_t node_id);

  void set_attr(uint32_t node_id, std::string_view name, std::string_view value);
  void remove_attr(uint32_t node_id, std::string_view name);

  DomNode* node(uint32_t id);
  const DomNode* node(uint32_t id) const;
  size_t node_count() const { return nodes_.size(); }

  uint32_t get_root_node(uint32_t id) const;
  bool is_connected(uint32_t id) const;
  bool contains(uint32_t ancestor, uint32_t target, bool pierce_shadow = false) const;

  uint32_t document_element() const;
  // What relative URLs resolve against: <base href>, or the page's own URL.
  std::string base_url(const std::string& page_url) const;
  uint32_t head_element() const;
  uint32_t body_element() const;
  std::string title() const;
  void set_title(std::string_view t);

  std::string text_content(uint32_t node_id) const;
  void set_text_content(uint32_t node_id, std::string_view text);
  std::string inner_html(uint32_t node_id) const;
  std::string outer_html(uint32_t node_id) const;

  // Scoped queries (do NOT pierce into child ShadowRoots)
  uint32_t get_element_by_id(std::string_view id) const { return get_element_by_id_in_scope(0, id); }
  uint32_t get_element_by_id_in_scope(uint32_t scope_root, std::string_view id) const;
  std::vector<uint32_t> get_elements_by_tag(uint32_t root, std::string_view tag) const;
  std::vector<uint32_t> get_elements_by_class(uint32_t root, std::string_view cls) const;
  std::vector<uint32_t> query_selector_all(uint32_t root, std::string_view selector) const;
  uint32_t query_selector(uint32_t root, std::string_view selector) const;
  bool matches_selector(uint32_t node_id, std::string_view selector) const;
  static bool is_valid_selector(std::string_view selector, bool relative = false);
  bool has_class(uint32_t node_id, std::string_view cls) const;

  // Forms
  uint32_t find_ancestor_form(uint32_t node_id) const;
  std::vector<uint32_t> collect_form_controls(uint32_t form_id) const;
  bool is_control_disabled(uint32_t node_id) const;
  bool is_contenteditable(uint32_t node_id) const;
  std::string get_input_value(uint32_t node_id) const;
  void set_input_value(uint32_t node_id, std::string_view val);
  std::vector<std::string> get_selected_values(uint32_t select_id) const;
  bool select_option(uint32_t select_id, std::string_view value_or_label);
  bool select_options(uint32_t select_id, const std::vector<std::string>& values_or_labels);
  bool get_option_selected(uint32_t option_id) const;
  void set_option_selected(uint32_t option_id, bool selected);
  bool get_input_checked(uint32_t node_id) const;
  void set_input_checked(uint32_t node_id, bool checked);
  void set_input_file(uint32_t node_id, VirtualFilePayload file);
  const VirtualFilePayload* get_input_file(uint32_t node_id) const;
  void set_custom_validity(uint32_t node_id, std::string_view msg);
  std::string get_custom_validity(uint32_t node_id) const;
  void reset_form_controls(uint32_t form_id);

  // Collectors
  std::vector<ScriptInfo> collect_scripts() const;
  std::vector<StylesheetInfo> collect_stylesheets() const;
  std::vector<uint32_t> collect_iframes() const;

  // Mutation log for MutationObserver & deterministic quiescence
  uint64_t version() const { return version_; }
  void bump_version();
  std::chrono::steady_clock::time_point last_mutation_time() const { return last_mutation_time_; }
  double ms_since_last_mutation() const;
  std::vector<DomMutationRecord> consume_mutations();
  void clear_pending_mutations() { std::vector<DomMutationRecord>().swap(pending_mutations_); }
  bool has_pending_mutations() const { return !pending_mutations_.empty(); }
  void record_mutation(DomMutationRecord rec);
  void set_track_mutations(bool enable) { track_mutations_ = enable; }
  void set_observers_active(bool active) { observers_active_ = active; }

 private:
  void serialize_node(uint32_t id, std::string& out, bool include_self) const;
  bool matches_selector_depth(uint32_t node_id, std::string_view selector, int depth) const;
  bool matches_compound(uint32_t node_id, std::string_view compound, int depth = 0) const;
  bool matches_branch(uint32_t node_id, std::string_view branch,
                      uint32_t anchor_id = 0, char anchor_comb = '\0', int depth = 0) const;
  mutable uint32_t scope_id_ = 0;  // element that :scope means during query_selector_all
  bool matches_has(uint32_t node_id, std::string_view selector_list, int depth = 0) const;
  void collect_stylesheets_in(uint32_t root_id, uint32_t scope_root_id,
                              std::vector<StylesheetInfo>& out) const;
  void import_lxb_children(void* lxb_node_ptr, uint32_t parent_id);
  void attach_single_child(uint32_t parent_id, uint32_t child_id);
  int depth_of(uint32_t id) const;
  bool too_deep(uint32_t parent_id, uint32_t child_id) const;
  void release_if_unseen(uint32_t root_id);
  void insert_single_before(uint32_t parent_id, uint32_t new_child, uint32_t ref_child);

  struct DomLiveState {
    bool has_value = false;
    bool has_checked = false;
    bool checked = false;
    bool has_selected = false;
    bool selected = false;
    std::string value;
  };
  // deque: DomNode pointers stay valid while page scripts create nodes.
  std::deque<DomNode> nodes_;
  std::unordered_map<uint32_t, DomLiveState> live_states_;
  std::unordered_map<uint32_t, std::string> custom_validities_;
  std::unordered_map<uint32_t, VirtualFilePayload> live_files_;
  std::string custom_title_;
  uint64_t version_ = 1;
  bool track_mutations_ = true;
  bool observers_active_ = false;
  std::chrono::steady_clock::time_point last_mutation_time_ = std::chrono::steady_clock::now();
  std::vector<DomMutationRecord> pending_mutations_;
};

}  // namespace aib
