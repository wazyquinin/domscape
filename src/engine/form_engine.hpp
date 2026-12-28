#pragma once

#include "agent_dom/ir.hpp"
#include "core/url.hpp"
#include "engine/dom_tree.hpp"
#include "engine/style_engine.hpp"
#include "net/http_client.hpp"

#include "core/json.hpp"

#include <optional>
#include <string>
#include <vector>

namespace aib {

struct FieldValidation {
  bool valid = true;
  bool value_missing = false;
  bool type_mismatch = false;
  bool pattern_mismatch = false;
  bool too_short = false;
  bool too_long = false;
  bool range_underflow = false;
  bool range_overflow = false;
  bool step_mismatch = false;
  bool custom_error = false;
  std::string message;
};

struct FormOptionInfo {
  std::string value;
  std::string label;
  bool selected = false;
  bool disabled = false;
};

struct FormFieldInfo {
  uint32_t dom_node_id = 0;
  std::string frame_id;
  RefId ref_id = 0;
  std::string tag;
  std::string type;
  std::string name;
  std::string id;
  std::string label;
  std::string placeholder;
  std::string description;
  std::string autocomplete;
  std::string value;
  std::vector<std::string> selected_values;
  bool checked = false;
  bool has_checked = false;
  bool required = false;
  bool disabled = false;
  bool readonly = false;
  bool multiple = false;
  bool password = false;
  bool hidden = false;
  std::string pattern;
  std::string min_val;
  std::string max_val;
  std::string step_val;
  int min_length = -1;
  int max_length = -1;
  std::vector<FormOptionInfo> options;
  FieldValidation validation;
};

struct FormButtonInfo {
  uint32_t dom_node_id = 0;
  std::string frame_id;
  RefId ref_id = 0;
  std::string type;
  std::string name;
  std::string label;
  std::string formaction;
  std::string formmethod;
  bool disabled = false;
};

struct FormSummary {
  int form_index = 0;
  uint32_t dom_node_id = 0;  // 0 for virtual form (standalone SPA controls)
  std::string frame_id;      // empty for root frame, e.g. "f1" for iframe
  bool is_virtual = false;
  std::string id;
  std::string name;
  std::string aria_label;
  std::string action;
  std::string method = "GET";
  std::string enctype = "application/x-www-form-urlencoded";
  bool novalidate = false;
  std::vector<FormFieldInfo> fields;
  std::vector<std::string> hidden_field_names;
  std::vector<FormButtonInfo> buttons;
  bool ready_to_submit = true;
  std::vector<std::string> missing_required;
  std::vector<std::string> validation_errors;
};

struct FormValidationResult {
  bool valid = true;
  struct Issue {
    uint32_t dom_node_id = 0;
    std::string name;
    std::string label;
    std::string message;
  };
  std::vector<Issue> issues;
};

class FormEngine {
 public:
  static std::optional<HttpRequest> build_submission(const DomTree& dom,
                                                     uint32_t form_id,
                                                     uint32_t submitter_id,
                                                     const ParsedUrl& page_url);

  static FieldValidation validate_field(const DomTree& dom, uint32_t node_id);
  static FormValidationResult validate_form(const DomTree& dom,
                                            uint32_t form_id,
                                            bool ignore_novalidate = false);

  static std::vector<FormSummary> inspect_forms(const DomTree& dom,
                                                const StyleEngine& style,
                                                const AgentDocument& doc,
                                                const ParsedUrl& page_url,
                                                const std::string& frame_id = {},
                                                int start_index = 0);

  static Json forms_to_json(const std::vector<FormSummary>& forms);
  static std::string render_forms_text(const std::vector<FormSummary>& forms);
};

}  // namespace aib
