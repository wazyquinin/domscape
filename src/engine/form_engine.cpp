#include "engine/form_engine.hpp"

#include "core/security.hpp"

#include <algorithm>
#include <cctype>
#include <cmath>
#include <cstdlib>
#include <regex.h>
#include <sstream>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <vector>

namespace aib {

namespace {

std::string ecmascript_to_posix_ere(std::string_view pat) {
  std::string out;
  out.reserve(pat.size() + 16);
  bool in_class = false;
  bool class_start = false;
  for (size_t i = 0; i < pat.size(); ++i) {
    char c = pat[i];
    if (c == '\\' && i + 1 < pat.size()) {
      char nx = pat[++i];
      if (!in_class) {
        if (nx == 'd') out += "[0-9]";
        else if (nx == 'D') out += "[^0-9]";
        else if (nx == 'w') out += "[A-Za-z0-9_]";
        else if (nx == 'W') out += "[^A-Za-z0-9_]";
        else if (nx == 's') out += "[[:space:]]";
        else if (nx == 'S') out += "[^[:space:]]";
        else { out.push_back('\\'); out.push_back(nx); }
      } else {
        if (nx == 'd') out += "0-9";
        else if (nx == 'w') out += "A-Za-z0-9_";
        else if (nx == 's') out += "[:space:]";
        else { out.push_back('\\'); out.push_back(nx); }
      }
      class_start = false;
      continue;
    }
    if (!in_class && c == '[') {
      in_class = true;
      class_start = true;
      out.push_back(c);
      continue;
    }
    if (in_class) {
      if (c == '^' && class_start) {
        out.push_back(c);
        continue;
      }
      if (c == ']' && !class_start) {
        in_class = false;
        out.push_back(c);
        continue;
      }
      class_start = false;
      out.push_back(c);
      continue;
    }
    if (c == '(' && i + 2 < pat.size() && pat[i + 1] == '?' && pat[i + 2] == ':') {
      out.push_back('(');
      i += 2;
      continue;
    }
    out.push_back(c);
  }
  return out;
}

std::string to_lower_copy(std::string_view s) {
  std::string out(s);
  std::transform(out.begin(), out.end(), out.begin(),
                 [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
  return out;
}

std::string to_upper_copy(std::string_view s) {
  std::string out(s);
  std::transform(out.begin(), out.end(), out.begin(),
                 [](unsigned char c) { return static_cast<char>(std::toupper(c)); });
  return out;
}

std::string_view trim_sv(std::string_view s) {
  while (!s.empty() && std::isspace(static_cast<unsigned char>(s.front()))) s.remove_prefix(1);
  while (!s.empty() && std::isspace(static_cast<unsigned char>(s.back()))) s.remove_suffix(1);
  return s;
}

bool parse_double_strict(std::string_view s, double* out) {
  std::string t(trim_sv(s));
  if (t.empty()) return false;
  char* end = nullptr;
  double v = std::strtod(t.c_str(), &end);
  if (!end || *end != '\0' || std::isnan(v) || std::isinf(v)) return false;
  if (out) *out = v;
  return true;
}

bool parse_int_attr(std::string_view s, int* out) {
  std::string t(trim_sv(s));
  if (t.empty()) return false;
  char* end = nullptr;
  long v = std::strtol(t.c_str(), &end, 10);
  if (!end || *end != '\0') return false;
  if (out) *out = static_cast<int>(v);
  return true;
}

bool is_valid_single_email(std::string_view s) {
  s = trim_sv(s);
  if (s.empty() || s.size() > 320) return false;
  size_t at = s.find('@');
  if (at == std::string_view::npos || at == 0 || at + 1 >= s.size()) return false;
  if (s.find('@', at + 1) != std::string_view::npos) return false;
  for (char c : s) {
    if (std::isspace(static_cast<unsigned char>(c))) return false;
  }
  std::string_view domain = s.substr(at + 1);
  if (domain.front() == '.' || domain.back() == '.') return false;
  if (domain.find("..") != std::string_view::npos) return false;
  return true;
}

bool is_valid_iso_date(std::string_view s) {
  // YYYY-MM-DD with exact Gregorian calendar / leap year bounds
  if (s.size() != 10 || s[4] != '-' || s[7] != '-') return false;
  for (size_t i : {0, 1, 2, 3, 5, 6, 8, 9}) {
    if (!std::isdigit(static_cast<unsigned char>(s[i]))) return false;
  }
  int y = (s[0] - '0') * 1000 + (s[1] - '0') * 100 + (s[2] - '0') * 10 + (s[3] - '0');
  int m = (s[5] - '0') * 10 + (s[6] - '0');
  int d = (s[8] - '0') * 10 + (s[9] - '0');
  if (y < 1 || m < 1 || m > 12 || d < 1) return false;
  static constexpr int kDays[] = {0, 31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31};
  int max_d = kDays[m];
  if (m == 2 && ((y % 4 == 0 && y % 100 != 0) || (y % 400 == 0))) max_d = 29;
  return d <= max_d;
}

bool is_valid_iso_time(std::string_view s) {
  // Strict HTML5 time: HH:MM, HH:MM:SS, or HH:MM:SS.f[ff]
  if (s.size() < 5 || s[2] != ':') return false;
  if (!std::isdigit(static_cast<unsigned char>(s[0])) ||
      !std::isdigit(static_cast<unsigned char>(s[1])) ||
      !std::isdigit(static_cast<unsigned char>(s[3])) ||
      !std::isdigit(static_cast<unsigned char>(s[4]))) {
    return false;
  }
  int h = (s[0] - '0') * 10 + (s[1] - '0');
  int m = (s[3] - '0') * 10 + (s[4] - '0');
  if (h < 0 || h > 23 || m < 0 || m > 59) return false;
  if (s.size() == 5) return true;
  if (s.size() < 8 || s[5] != ':' ||
      !std::isdigit(static_cast<unsigned char>(s[6])) ||
      !std::isdigit(static_cast<unsigned char>(s[7]))) {
    return false;
  }
  int sec = (s[6] - '0') * 10 + (s[7] - '0');
  if (sec < 0 || sec > 59) return false;
  if (s.size() == 8) return true;
  if (s[8] != '.' || s.size() == 9 || s.size() > 12) return false;
  for (size_t i = 9; i < s.size(); ++i) {
    if (!std::isdigit(static_cast<unsigned char>(s[i]))) return false;
  }
  return true;
}

size_t utf8_codepoint_len(std::string_view s) {
  size_t count = 0;
  for (unsigned char c : s) {
    if ((c & 0xC0) != 0x80) ++count;
  }
  return count;
}

// ReDoS defense: reject regex patterns prone to exponential backtracking in std::regex
// (nested quantifiers like (a+)+, quantified alternations like (a|aa)+, backreferences, etc.).
bool is_safe_regex_pattern(std::string_view pat) {
  if (pat.empty() || pat.size() > 256) return false;
  struct GroupState {
    bool has_quantifier = false;
    bool has_alternation = false;
  };
  std::vector<GroupState> stack;
  bool in_class = false;
  int total_quantifiers = 0;

  auto is_quantifier_at = [&](size_t idx) -> bool {
    if (idx >= pat.size()) return false;
    char ch = pat[idx];
    return ch == '+' || ch == '*' || ch == '{';
  };

  for (size_t i = 0; i < pat.size(); ++i) {
    char c = pat[i];
    if (c == '\\') {
      if (i + 1 < pat.size()) {
        char nx = pat[i + 1];
        if (!in_class && nx >= '1' && nx <= '9') return false;  // backreference
        ++i;
      }
      continue;
    }
    if (in_class) {
      if (c == ']') in_class = false;
      continue;
    }
    if (c == '[') {
      in_class = true;
      continue;
    }
    if (c == '(') {
      stack.push_back({});
      if (stack.size() > 12) return false;
      continue;
    }
    if (c == ')') {
      if (stack.empty()) return false;
      GroupState gs = stack.back();
      stack.pop_back();
      bool group_quantified = is_quantifier_at(i + 1);
      if (group_quantified && (gs.has_quantifier || gs.has_alternation)) {
        return false;  // Classic ReDoS: (a+)+, (a*)*, (a|aa)+, etc.
      }
      if (!stack.empty()) {
        if (gs.has_quantifier || group_quantified) stack.back().has_quantifier = true;
        if (gs.has_alternation) stack.back().has_alternation = true;
      }
      continue;
    }
    if (c == '|') {
      if (!stack.empty()) stack.back().has_alternation = true;
      continue;
    }
    if (c == '+' || c == '*' || c == '{') {
      if (++total_quantifiers > 16) return false;
      if (!stack.empty()) stack.back().has_quantifier = true;
      // Reject adjacent unbounded quantifiers (e.g. a++ or .*.*)
      if (c == '{') {
        size_t close = pat.find('}', i + 1);
        if (close != std::string_view::npos) i = close;
      }
    }
  }
  return !in_class && stack.empty();
}

std::string sanitize_mime_header(std::string_view s) {
  std::string out;
  out.reserve(s.size());
  for (unsigned char c : s) {
    if (c == '\r' || c == '\n' || c == '\0') break;
    out.push_back(static_cast<char>(c));
  }
  return out;
}

std::string gather_label_text_excluding_controls(const DomTree& dom, uint32_t id) {
  const DomNode* n = dom.node(id);
  if (!n) return {};
  if (n->type == DomNodeType::Text) return n->text;
  if (n->type == DomNodeType::Element) {
    if (n->tag == "input" || n->tag == "select" || n->tag == "textarea" ||
        n->tag == "button" || n->tag == "script" || n->tag == "style") {
      return {};
    }
  }
  std::string out;
  for (uint32_t c = n->first_child; c != 0; c = dom.node(c)->next_sibling) {
    std::string part = gather_label_text_excluding_controls(dom, c);
    if (!part.empty()) {
      if (!out.empty() && !std::isspace(static_cast<unsigned char>(out.back())) &&
          !std::isspace(static_cast<unsigned char>(part.front()))) {
        out.push_back(' ');
      }
      out += part;
    }
  }
  return out;
}

std::string resolve_aria_id_list(const DomTree& dom, uint32_t node_id, std::string_view attr_name) {
  const DomNode* n = dom.node(node_id);
  if (!n) return {};
  std::string ids = n->get_attr(attr_name);
  if (ids.empty()) return {};
  uint32_t scope = dom.get_root_node(node_id);
  std::string out;
  size_t i = 0;
  while (i < ids.size()) {
    while (i < ids.size() && std::isspace(static_cast<unsigned char>(ids[i]))) ++i;
    size_t s = i;
    while (i < ids.size() && !std::isspace(static_cast<unsigned char>(ids[i]))) ++i;
    if (i > s) {
      uint32_t target = dom.get_element_by_id_in_scope(scope, std::string_view(ids).substr(s, i - s));
      if (target != 0) {
        std::string txt = SecurityPolicy::sanitize_untrusted_text(dom.text_content(target), true);
        if (!txt.empty()) {
          if (!out.empty()) out.push_back(' ');
          out += txt;
        }
      }
    }
  }
  return out;
}

std::string compute_field_label(const DomTree& dom,
                                uint32_t id,
                                const std::unordered_map<std::string, std::string>& labels_by_for) {
  const DomNode* n = dom.node(id);
  if (!n) return {};
  std::string lbl_by = resolve_aria_id_list(dom, id, "aria-labelledby");
  if (!lbl_by.empty()) return lbl_by;
  std::string al = n->get_attr("aria-label");
  if (!al.empty()) return SecurityPolicy::sanitize_untrusted_text(al, true);
  std::string eid = n->get_attr("id");
  if (!eid.empty()) {
    auto it = labels_by_for.find(eid);
    if (it != labels_by_for.end() && !it->second.empty()) return it->second;
  }
  // Check wrapping <label> ancestor
  uint32_t p = n->parent;
  int depth = 0;
  while (p != 0 && depth++ < 6) {
    const DomNode* pn = dom.node(p);
    if (!pn) break;
    if (pn->type == DomNodeType::Element && pn->tag == "label") {
      std::string wrap = SecurityPolicy::sanitize_untrusted_text(
          gather_label_text_excluding_controls(dom, p), true);
      if (!wrap.empty()) return wrap;
      break;
    }
    p = pn->parent;
  }
  if (n->tag == "button") {
    std::string txt = SecurityPolicy::sanitize_untrusted_text(dom.text_content(id), true);
    if (!txt.empty()) return txt;
  }
  std::string ph = n->get_attr("placeholder");
  if (!ph.empty()) return SecurityPolicy::sanitize_untrusted_text(ph, true);
  std::string title = n->get_attr("title");
  if (!title.empty()) return SecurityPolicy::sanitize_untrusted_text(title, true);
  std::string nm = n->get_attr("name");
  if (!nm.empty()) return nm;
  return eid;
}

std::string escape_multipart_name(std::string_view s) {
  std::string out;
  out.reserve(s.size());
  for (char c : s) {
    if (c == '"' || c == '\r' || c == '\n') out.push_back('_');
    else out.push_back(c);
  }
  return out;
}

}  // namespace

FieldValidation FormEngine::validate_field(const DomTree& dom, uint32_t node_id) {
  FieldValidation v;
  const DomNode* n = dom.node(node_id);
  if (!n || n->type != DomNodeType::Element) return v;

  // Disabled / readonly / hidden / button controls are barred from constraint validation
  if (dom.is_control_disabled(node_id) || n->has_attr("readonly")) return v;

  std::string type = (n->tag == "input") ? to_lower_copy(n->get_attr("type")) : n->tag;
  if (n->tag == "input" && type.empty()) type = "text";
  if (type == "hidden" || type == "submit" || type == "button" || type == "reset" ||
      type == "image" || n->tag == "button") {
    return v;
  }

  // 1. Custom validity always wins
  if (std::string cv = dom.get_custom_validity(node_id); !cv.empty()) {
    v.valid = false;
    v.custom_error = true;
    v.message = std::move(cv);
    return v;
  }

  bool required = n->has_attr("required") || to_lower_copy(n->get_attr("aria-required")) == "true";
  std::string val = dom.get_input_value(node_id);

  // 2. Checkbox & Radio requiredness
  if (n->tag == "input" && type == "checkbox") {
    if (required && !dom.get_input_checked(node_id)) {
      v.valid = false;
      v.value_missing = true;
      v.message = "Please check this box if you want to proceed.";
    }
    return v;
  }
  if (n->tag == "input" && type == "radio") {
    std::string rname = n->get_attr("name");
    bool group_required = required;
    bool any_checked = dom.get_input_checked(node_id);
    if (!rname.empty()) {
      uint32_t my_form = dom.find_ancestor_form(node_id);
      uint32_t scope = my_form != 0 ? dom.get_root_node(my_form) : dom.get_root_node(node_id);
      for (uint32_t other : dom.get_elements_by_tag(scope, "input")) {
        const DomNode* on = dom.node(other);
        if (!on) continue;
        if (to_lower_copy(on->get_attr("type")) == "radio" &&
            on->get_attr("name") == rname &&
            dom.find_ancestor_form(other) == my_form) {
          if (on->has_attr("required")) group_required = true;
          if (dom.get_input_checked(other)) any_checked = true;
        }
      }
    }
    if (group_required && !any_checked) {
      v.valid = false;
      v.value_missing = true;
      v.message = "Please select one of these options.";
    }
    return v;
  }

  // 3. Select requiredness
  if (n->tag == "select") {
    auto selected = dom.get_selected_values(node_id);
    bool empty_sel = selected.empty() || (selected.size() == 1 && selected[0].empty());
    if (required && empty_sel) {
      v.valid = false;
      v.value_missing = true;
      v.message = "Please select an item in the list.";
    }
    return v;
  }

  // 4. File input requiredness
  if (n->tag == "input" && type == "file") {
    if (required && dom.get_input_file(node_id) == nullptr) {
      v.valid = false;
      v.value_missing = true;
      v.message = "Please select a file.";
    }
    return v;
  }

  // 5. Text / email / url / number / date / textarea / contenteditable requiredness
  if (required && val.empty()) {
    v.valid = false;
    v.value_missing = true;
    v.message = "Please fill out this field.";
    return v;
  }
  if (val.empty()) {
    return v;  // Empty optional field passes remaining constraints per HTML5 spec
  }

  // 6. Type-specific checks
  if (type == "email") {
    bool ok = true;
    if (n->has_attr("multiple")) {
      size_t start = 0;
      while (start <= val.size()) {
        size_t comma = val.find(',', start);
        std::string_view part = comma == std::string::npos
                                    ? std::string_view(val).substr(start)
                                    : std::string_view(val).substr(start, comma - start);
        if (!is_valid_single_email(part)) { ok = false; break; }
        if (comma == std::string::npos) break;
        start = comma + 1;
      }
    } else {
      ok = is_valid_single_email(val);
    }
    if (!ok) {
      v.valid = false;
      v.type_mismatch = true;
      v.message = "Please enter a valid email address.";
      return v;
    }
  } else if (type == "url") {
    auto parsed = parse_url(val);
    if (!parsed || !parsed->is_http() || parsed->host.empty()) {
      v.valid = false;
      v.type_mismatch = true;
      v.message = "Please enter a valid URL (http:// or https://).";
      return v;
    }
  } else if (type == "number" || type == "range") {
    double num = 0;
    if (!parse_double_strict(val, &num)) {
      v.valid = false;
      v.type_mismatch = true;
      v.message = "Please enter a valid number.";
      return v;
    }
    double min_d = 0, max_d = 0, step_d = 0;
    bool has_min = parse_double_strict(n->get_attr("min"), &min_d);
    bool has_max = parse_double_strict(n->get_attr("max"), &max_d);
    if (has_min && num < min_d) {
      v.valid = false;
      v.range_underflow = true;
      v.message = "Value must be greater than or equal to " + n->get_attr("min") + ".";
      return v;
    }
    if (has_max && num > max_d) {
      v.valid = false;
      v.range_overflow = true;
      v.message = "Value must be less than or equal to " + n->get_attr("max") + ".";
      return v;
    }
    std::string step_str = to_lower_copy(trim_sv(n->get_attr("step")));
    if (!step_str.empty() && step_str != "any" && parse_double_strict(step_str, &step_d) && step_d > 0) {
      double base = has_min ? min_d : 0.0;
      double diff = std::fabs(num - base);
      double rem = std::fmod(diff, step_d);
      double eps = std::min(1e-6, step_d * 1e-6);
      if (rem > eps && std::fabs(rem - step_d) > eps) {
        v.valid = false;
        v.step_mismatch = true;
        v.message = "Value must be a valid multiple of step " + step_str + ".";
        return v;
      }
    }
  } else if (type == "date") {
    if (!is_valid_iso_date(val)) {
      v.valid = false;
      v.type_mismatch = true;
      v.message = "Please enter a valid date (YYYY-MM-DD).";
      return v;
    }
    std::string min_s = n->get_attr("min");
    std::string max_s = n->get_attr("max");
    if (!min_s.empty() && val < min_s) {
      v.valid = false;
      v.range_underflow = true;
      v.message = "Date must be on or after " + min_s + ".";
      return v;
    }
    if (!max_s.empty() && val > max_s) {
      v.valid = false;
      v.range_overflow = true;
      v.message = "Date must be on or before " + max_s + ".";
      return v;
    }
  } else if (type == "time") {
    if (!is_valid_iso_time(val)) {
      v.valid = false;
      v.type_mismatch = true;
      v.message = "Please enter a valid time (HH:MM).";
      return v;
    }
    std::string min_s = n->get_attr("min");
    std::string max_s = n->get_attr("max");
    if (!min_s.empty() && is_valid_iso_time(min_s) && val < min_s) {
      v.valid = false;
      v.range_underflow = true;
      v.message = "Time must be on or after " + min_s + ".";
      return v;
    }
    if (!max_s.empty() && is_valid_iso_time(max_s) && val > max_s) {
      v.valid = false;
      v.range_overflow = true;
      v.message = "Time must be on or before " + max_s + ".";
      return v;
    }
  }

  // 7. Length constraints (UTF-8 codepoint length)
  int minlen = -1, maxlen = -1;
  int cp_len = static_cast<int>(utf8_codepoint_len(val));
  if (parse_int_attr(n->get_attr("minlength"), &minlen) && minlen > 0 && cp_len < minlen) {
    v.valid = false;
    v.too_short = true;
    v.message = "Please lengthen this text to " + std::to_string(minlen) + " characters or more.";
    return v;
  }
  if (parse_int_attr(n->get_attr("maxlength"), &maxlen) && maxlen >= 0 && cp_len > maxlen) {
    v.valid = false;
    v.too_long = true;
    v.message = "Please shorten this text to " + std::to_string(maxlen) + " characters or fewer.";
    return v;
  }

  // 8. ReDoS-safe pattern regex constraint (full match per HTML5 spec via POSIX ERE)
  std::string pat = n->get_attr("pattern");
  if (!pat.empty() && val.size() <= 1024 && is_safe_regex_pattern(pat)) {
    std::string anchored = "^(" + ecmascript_to_posix_ere(pat) + ")$";
    regex_t re{};
    if (regcomp(&re, anchored.c_str(), REG_EXTENDED | REG_NOSUB) == 0) {
      int rc = regexec(&re, val.c_str(), 0, nullptr, 0);
      regfree(&re);
      if (rc == REG_NOMATCH) {
        v.valid = false;
        v.pattern_mismatch = true;
        std::string title = n->get_attr("title");
        v.message = title.empty() ? ("Please match the requested format: " + pat)
                                  : ("Please match the requested format (" + title + ").");
        return v;
      }
    }
  }

  return v;
}

FormValidationResult FormEngine::validate_form(const DomTree& dom,
                                               uint32_t form_id,
                                               bool ignore_novalidate) {
  FormValidationResult res;
  const DomNode* form = dom.node(form_id);
  if (!form || form->tag != "form") return res;
  if (!ignore_novalidate && form->has_attr("novalidate")) return res;

  std::unordered_map<std::string, std::string> labels_by_for;
  for (uint32_t id = 1; id < dom.node_count(); ++id) {
    const DomNode* ln = dom.node(id);
    if (ln && ln->type == DomNodeType::Element && ln->tag == "label" && dom.is_connected(id)) {
      std::string f = ln->get_attr("for");
      if (!f.empty()) {
        labels_by_for[f] = SecurityPolicy::sanitize_untrusted_text(dom.text_content(id), true);
      }
    }
  }

  std::unordered_set<std::string> reported_radios;
  for (uint32_t cid : dom.collect_form_controls(form_id)) {
    const DomNode* cn = dom.node(cid);
    if (!cn) continue;
    auto fv = validate_field(dom, cid);
    if (!fv.valid) {
      std::string type = to_lower_copy(cn->get_attr("type"));
      std::string name = cn->get_attr("name");
      if (cn->tag == "input" && type == "radio" && !name.empty()) {
        if (!reported_radios.insert(name).second) continue;
      }
      res.valid = false;
      res.issues.push_back({cid, name, compute_field_label(dom, cid, labels_by_for), fv.message});
    }
  }
  return res;
}

std::optional<HttpRequest> FormEngine::build_submission(const DomTree& dom,
                                                        uint32_t form_id,
                                                        uint32_t submitter_id,
                                                        const ParsedUrl& page_url) {
  const DomNode* form = dom.node(form_id);
  if (!form || form->tag != "form") return std::nullopt;

  std::string action = form->get_attr("action");
  std::string method = to_upper_copy(form->get_attr("method"));
  if (method.empty()) method = "GET";
  std::string enctype = to_lower_copy(form->get_attr("enctype"));
  if (enctype.empty()) enctype = "application/x-www-form-urlencoded";

  if (submitter_id != 0) {
    if (const DomNode* sub = dom.node(submitter_id)) {
      std::string fa = sub->get_attr("formaction");
      if (!fa.empty()) action = fa;
      std::string fm = to_upper_copy(sub->get_attr("formmethod"));
      if (!fm.empty()) method = fm;
      std::string fe = to_lower_copy(sub->get_attr("formenctype"));
      if (!fe.empty()) enctype = fe;
    }
  }

  std::string target_url = page_url.href;
  if (!action.empty()) {
    auto resolved = resolve_url(dom.base_url(page_url.href), action);
    if (!resolved) return std::nullopt;
    target_url = resolved->href;
  }

  struct SubmitPart {
    std::string name;
    std::string value;
    std::optional<VirtualFilePayload> file;
  };
  std::vector<SubmitPart> parts;
  bool has_files = false;

  for (uint32_t cid : dom.collect_form_controls(form_id)) {
    const DomNode* n = dom.node(cid);
    if (!n || n->type != DomNodeType::Element) continue;
    if (dom.is_control_disabled(cid)) continue;

    std::string name = n->get_attr("name");
    if (name.empty()) continue;

    if (n->tag == "input") {
      std::string type = to_lower_copy(n->get_attr("type"));
      if (type == "checkbox" || type == "radio") {
        if (dom.get_input_checked(cid)) {
          parts.push_back({name, n->has_attr("value") ? n->get_attr("value") : "on", std::nullopt});
        }
      } else if (type == "submit" || type == "image" || type == "button") {
        if (cid == submitter_id) {
          parts.push_back({name, n->get_attr("value"), std::nullopt});
        }
      } else if (type == "reset") {
        // skip
      } else if (type == "file") {
        if (const auto* f = dom.get_input_file(cid)) {
          has_files = true;
          parts.push_back({name, f->filename, *f});
        }
      } else {
        parts.push_back({name, dom.get_input_value(cid), std::nullopt});
      }
    } else if (n->tag == "textarea") {
      parts.push_back({name, dom.get_input_value(cid), std::nullopt});
    } else if (n->tag == "select") {
      for (const auto& sv : dom.get_selected_values(cid)) {
        parts.push_back({name, sv, std::nullopt});
      }
    } else if (n->tag == "button" && cid == submitter_id) {
      std::string bt = to_lower_copy(n->get_attr("type"));
      if (bt.empty() || bt == "submit") {
        parts.push_back({name, n->get_attr("value"), std::nullopt});
      }
    }
  }

  HttpRequest req;
  req.method = (method == "POST") ? "POST" : "GET";
  req.referer = page_url.href;

  if (req.method == "GET") {
    auto u = parse_url(target_url);
    if (!u) return std::nullopt;
    std::string q;
    for (size_t i = 0; i < parts.size(); ++i) {
      if (i > 0) q.push_back('&');
      q += url_encode_component(parts[i].name) + "=" +
           url_encode_component(parts[i].value);
    }
    std::string base_no_q = u->scheme + "://" + u->host_header() + u->path;
    req.url = q.empty() ? base_no_q : (base_no_q + "?" + q);
  } else {
    req.url = target_url;
    if (has_files || enctype.find("multipart/form-data") != std::string::npos) {
      std::string boundary = "----DOMScapeBoundary7MA4YWxkTrZu0gW";
      // Guarantee boundary never collides with any part payload!
      auto collides = [&](const std::string& b) {
        for (const auto& p : parts) {
          if (p.value.find(b) != std::string::npos) return true;
          if (p.file && p.file->content.find(b) != std::string::npos) return true;
        }
        return false;
      };
      int b_try = 0;
      while (collides(boundary) && b_try < 64) {
        boundary = "----DOMScapeBoundary" + std::to_string(0x7A3F91u + static_cast<unsigned>(b_try++)) + "XkTrZu";
      }
      std::string body;
      for (const auto& p : parts) {
        body += "--" + boundary + "\r\n";
        if (p.file) {
          std::string safe_ct = sanitize_mime_header(p.file->content_type);
          if (safe_ct.empty()) safe_ct = "application/octet-stream";
          body += "Content-Disposition: form-data; name=\"" + escape_multipart_name(p.name) +
                  "\"; filename=\"" + escape_multipart_name(p.file->filename) + "\"\r\n";
          body += "Content-Type: " + safe_ct + "\r\n\r\n";
          body += p.file->content + "\r\n";
        } else {
          body += "Content-Disposition: form-data; name=\"" + escape_multipart_name(p.name) + "\"\r\n\r\n";
          body += p.value + "\r\n";
        }
      }
      body += "--" + boundary + "--\r\n";
      req.content_type = "multipart/form-data; boundary=" + boundary;
      req.body = std::move(body);
    } else {
      std::string body;
      for (size_t i = 0; i < parts.size(); ++i) {
        if (i > 0) body.push_back('&');
        body += url_encode_component(parts[i].name) + "=" +
                url_encode_component(parts[i].value);
      }
      req.content_type = "application/x-www-form-urlencoded";
      req.body = std::move(body);
    }
  }

  return req;
}

std::vector<FormSummary> FormEngine::inspect_forms(const DomTree& dom,
                                                   const StyleEngine& style,
                                                   const AgentDocument& doc,
                                                   const ParsedUrl& page_url,
                                                   const std::string& frame_id,
                                                   int start_index) {
  // Map frame-scoped dom_node_id -> RefId
  std::unordered_map<uint32_t, RefId> dom_to_ref;
  for (const auto& n : doc.nodes) {
    if (n.ref_id > 0 && n.binding.frame_id == frame_id && n.binding.dom_node_id != 0) {
      dom_to_ref[n.binding.dom_node_id] = n.ref_id;
    }
  }

  // Build <label for="id"> map across connected nodes
  std::unordered_map<std::string, std::string> labels_by_for;
  for (uint32_t id = 1; id < dom.node_count(); ++id) {
    const DomNode* ln = dom.node(id);
    if (ln && ln->type == DomNodeType::Element && ln->tag == "label" && dom.is_connected(id)) {
      std::string f = ln->get_attr("for");
      if (!f.empty()) {
        labels_by_for[f] = SecurityPolicy::sanitize_untrusted_text(dom.text_content(id), true);
      }
    }
  }

  auto build_field = [&](uint32_t cid) -> FormFieldInfo {
    const DomNode* n = dom.node(cid);
    FormFieldInfo fi;
    fi.dom_node_id = cid;
    fi.frame_id = frame_id;
    auto rit = dom_to_ref.find(cid);
    if (rit != dom_to_ref.end()) fi.ref_id = rit->second;
    fi.tag = n->tag;
    fi.id = n->get_attr("id");
    fi.name = n->get_attr("name");
    fi.placeholder = SecurityPolicy::sanitize_untrusted_text(n->get_attr("placeholder"), true);
    fi.label = compute_field_label(dom, cid, labels_by_for);
    fi.description = resolve_aria_id_list(dom, cid, "aria-describedby");
    fi.autocomplete = n->get_attr("autocomplete");
    fi.required = n->has_attr("required") || to_lower_copy(n->get_attr("aria-required")) == "true";
    fi.disabled = dom.is_control_disabled(cid);
    fi.readonly = n->has_attr("readonly");
    fi.multiple = n->has_attr("multiple");
    fi.pattern = n->get_attr("pattern");
    fi.min_val = n->get_attr("min");
    fi.max_val = n->get_attr("max");
    fi.step_val = n->get_attr("step");
    parse_int_attr(n->get_attr("minlength"), &fi.min_length);
    parse_int_attr(n->get_attr("maxlength"), &fi.max_length);

    if (n->tag == "input") {
      fi.type = to_lower_copy(n->get_attr("type"));
      if (fi.type.empty()) fi.type = "text";
      fi.password = (fi.type == "password");
      fi.hidden = (fi.type == "hidden");
      if (fi.type == "checkbox" || fi.type == "radio") {
        fi.has_checked = true;
        fi.checked = dom.get_input_checked(cid);
        fi.value = n->has_attr("value") ? n->get_attr("value") : "on";
      } else {
        fi.value = dom.get_input_value(cid);
      }
      // Collect <datalist> suggestions if list="id" is set
      std::string list_id = n->get_attr("list");
      if (!list_id.empty()) {
        uint32_t dl = dom.get_element_by_id_in_scope(dom.get_root_node(cid), list_id);
        if (dl != 0) {
          for (uint32_t oid : dom.get_elements_by_tag(dl, "option")) {
            const DomNode* on = dom.node(oid);
            if (!on) continue;
            std::string ov = on->has_attr("value") ? on->get_attr("value") : dom.text_content(oid);
            std::string ol = SecurityPolicy::sanitize_untrusted_text(dom.text_content(oid), true);
            if (ol.empty()) ol = ov;
            fi.options.push_back({ov, ol, false, false});
          }
        }
      }
    } else if (n->tag == "select") {
      fi.type = fi.multiple ? "select-multiple" : "select-one";
      fi.selected_values = dom.get_selected_values(cid);
      fi.value = fi.selected_values.empty() ? "" : fi.selected_values.front();
      for (uint32_t oid : dom.get_elements_by_tag(cid, "option")) {
        const DomNode* on = dom.node(oid);
        if (!on) continue;
        std::string ol = SecurityPolicy::sanitize_untrusted_text(dom.text_content(oid), true);
        std::string ov = on->has_attr("value") ? on->get_attr("value") : ol;
        fi.options.push_back({ov, ol, dom.get_option_selected(oid), on->has_attr("disabled")});
      }
    } else if (n->tag == "textarea") {
      fi.type = "textarea";
      fi.value = dom.get_input_value(cid);
    } else if (to_lower_copy(n->get_attr("role")) == "combobox") {
      fi.type = "combobox";
      fi.value = dom.get_input_value(cid);
      if (fi.value.empty()) {
        fi.value = SecurityPolicy::sanitize_untrusted_text(dom.text_content(cid), true);
      }
      // Gather ARIA listbox options referenced by aria-controls / aria-owns
      std::string ctrl_id = n->get_attr("aria-controls");
      if (ctrl_id.empty()) ctrl_id = n->get_attr("aria-owns");
      uint32_t lb = ctrl_id.empty() ? 0 : dom.get_element_by_id_in_scope(dom.get_root_node(cid), ctrl_id);
      if (lb != 0) {
        for (uint32_t oid : dom.query_selector_all(lb, "[role=\"option\"]")) {
          const DomNode* on = dom.node(oid);
          if (!on) continue;
          std::string ol = SecurityPolicy::sanitize_untrusted_text(dom.text_content(oid), true);
          std::string ov = on->has_attr("data-value") ? on->get_attr("data-value") : ol;
          bool sel = (to_lower_copy(on->get_attr("aria-selected")) == "true");
          fi.options.push_back({ov, ol, sel, dom.is_control_disabled(oid)});
        }
      }
    } else if (dom.is_contenteditable(cid) || to_lower_copy(n->get_attr("role")) == "textbox") {
      fi.type = "contenteditable";
      fi.value = SecurityPolicy::sanitize_untrusted_text(dom.text_content(cid), true);
    }

    fi.validation = validate_field(dom, cid);
    return fi;
  };

  auto finalize_form_checks = [](FormSummary& fs) {
    std::unordered_set<std::string> seen_radio_err;
    for (const auto& f : fs.fields) {
      if (f.disabled || f.hidden) continue;
      if (!f.validation.valid) {
        if (f.type == "radio" && !f.name.empty()) {
          if (!seen_radio_err.insert(f.name).second) continue;
        }
        std::string ident = f.ref_id > 0 ? format_ref(f.ref_id) : (!f.name.empty() ? f.name : f.label);
        if (!f.label.empty() && f.ref_id > 0) ident += " (" + f.label + ")";
        if (f.validation.value_missing) {
          fs.missing_required.push_back(ident);
        }
        fs.validation_errors.push_back(ident + ": " + f.validation.message);
      }
    }
    fs.ready_to_submit = fs.validation_errors.empty();
  };

  std::vector<FormSummary> out;
  std::unordered_set<uint32_t> owned_controls;

  // 1. Inspect all connected visible <form> elements (document + shadow roots)
  for (uint32_t id = 1; id < dom.node_count(); ++id) {
    const DomNode* n = dom.node(id);
    if (!n || n->type != DomNodeType::Element || n->tag != "form") continue;
    if (!dom.is_connected(id) || style.is_hidden(dom, id)) continue;

    FormSummary fs;
    fs.form_index = start_index + static_cast<int>(out.size());
    fs.dom_node_id = id;
    fs.frame_id = frame_id;
    fs.id = n->get_attr("id");
    fs.name = n->get_attr("name");
    fs.aria_label = SecurityPolicy::sanitize_untrusted_text(n->get_attr("aria-label"), true);
    std::string raw_action = n->get_attr("action");
    if (!raw_action.empty()) {
      auto abs = resolve_url(dom.base_url(page_url.href), raw_action);
      fs.action = abs ? abs->href : raw_action;
    } else {
      fs.action = page_url.href;
    }
    fs.method = to_upper_copy(n->get_attr("method"));
    if (fs.method.empty()) fs.method = "GET";
    fs.enctype = to_lower_copy(n->get_attr("enctype"));
    if (fs.enctype.empty()) fs.enctype = "application/x-www-form-urlencoded";
    fs.novalidate = n->has_attr("novalidate");

    for (uint32_t cid : dom.collect_form_controls(id)) {
      owned_controls.insert(cid);
      const DomNode* cn = dom.node(cid);
      if (!cn) continue;
      if (cn->tag == "input") {
        std::string t = to_lower_copy(cn->get_attr("type"));
        if (t == "hidden") {
          std::string hn = cn->get_attr("name");
          if (!hn.empty()) fs.hidden_field_names.push_back(hn);
          continue;
        }
        if (style.is_hidden(dom, cid)) continue;
        if (t == "submit" || t == "button" || t == "reset" || t == "image") {
          FormButtonInfo bi;
          bi.dom_node_id = cid;
          bi.frame_id = frame_id;
          auto rit = dom_to_ref.find(cid);
          if (rit != dom_to_ref.end()) bi.ref_id = rit->second;
          bi.type = t;
          bi.name = cn->get_attr("name");
          bi.label = cn->get_attr("value");
          if (bi.label.empty()) bi.label = (t == "submit" ? "Submit" : t);
          bi.formaction = cn->get_attr("formaction");
          bi.formmethod = to_upper_copy(cn->get_attr("formmethod"));
          bi.disabled = dom.is_control_disabled(cid);
          fs.buttons.push_back(std::move(bi));
          continue;
        }
      } else if (cn->tag == "button") {
        if (style.is_hidden(dom, cid)) continue;
        FormButtonInfo bi;
        bi.dom_node_id = cid;
        bi.frame_id = frame_id;
        auto rit = dom_to_ref.find(cid);
        if (rit != dom_to_ref.end()) bi.ref_id = rit->second;
        bi.type = to_lower_copy(cn->get_attr("type"));
        if (bi.type.empty()) bi.type = "submit";
        bi.name = cn->get_attr("name");
        bi.label = compute_field_label(dom, cid, labels_by_for);
        bi.formaction = cn->get_attr("formaction");
        bi.formmethod = to_upper_copy(cn->get_attr("formmethod"));
        bi.disabled = dom.is_control_disabled(cid);
        fs.buttons.push_back(std::move(bi));
        continue;
      } else {
        if (style.is_hidden(dom, cid)) continue;
      }
      fs.fields.push_back(build_field(cid));
    }

    // Also include contenteditable and ARIA combobox elements inside this <form>
    for (uint32_t cid = 1; cid < dom.node_count(); ++cid) {
      if (owned_controls.count(cid)) continue;
      const DomNode* cn = dom.node(cid);
      if (!cn || cn->type != DomNodeType::Element || !dom.is_connected(cid)) continue;
      std::string role = to_lower_copy(cn->get_attr("role"));
      if ((!dom.is_contenteditable(cid) && role != "combobox") || style.is_hidden(dom, cid)) continue;
      if (dom.find_ancestor_form(cid) == id) {
        owned_controls.insert(cid);
        fs.fields.push_back(build_field(cid));
      }
    }

    finalize_form_checks(fs);
    out.push_back(std::move(fs));
  }

  // 2. Collect standalone SPA form controls not inside any <form> as a virtual form!
  FormSummary vform;
  vform.is_virtual = true;
  vform.form_index = start_index + static_cast<int>(out.size());
  vform.frame_id = frame_id;
  vform.aria_label = "Standalone SPA Controls";
  vform.action = page_url.href;
  vform.method = "SPA";

  for (uint32_t id = 1; id < dom.node_count(); ++id) {
    if (owned_controls.count(id)) continue;
    const DomNode* n = dom.node(id);
    if (!n || n->type != DomNodeType::Element || !dom.is_connected(id)) continue;
    if (style.is_hidden(dom, id)) continue;

    std::string role = to_lower_copy(n->get_attr("role"));
    bool is_field = (n->tag == "input" || n->tag == "select" || n->tag == "textarea" ||
                     dom.is_contenteditable(id) || role == "combobox");
    if (!is_field) continue;
    if (n->tag == "input") {
      std::string t = to_lower_copy(n->get_attr("type"));
      if (t == "hidden" || t == "submit" || t == "button" || t == "reset" || t == "image") {
        continue;
      }
    }
    vform.fields.push_back(build_field(id));
  }
  if (!vform.fields.empty()) {
    finalize_form_checks(vform);
    out.push_back(std::move(vform));
  }

  return out;
}

Json FormEngine::forms_to_json(const std::vector<FormSummary>& forms) {
  Json arr = Json::array();
  for (const auto& f : forms) {
    Json fields_j = Json::array();
    for (const auto& fld : f.fields) {
      Json flj = Json::object({
          {"ref", fld.ref_id > 0 ? format_ref(fld.ref_id) : ""},
          {"tag", fld.tag},
          {"type", fld.type},
          {"name", fld.name},
          {"id", fld.id},
          {"label", fld.label},
          {"placeholder", fld.placeholder},
          {"value", fld.password ? (fld.value.empty() ? "" : "***") : fld.value},
          {"required", fld.required},
          {"disabled", fld.disabled},
          {"readonly", fld.readonly},
          {"valid", fld.validation.valid},
      });
      if (fld.has_checked) flj["checked"] = fld.checked;
      if (fld.multiple) flj["multiple"] = true;
      if (!fld.selected_values.empty()) flj["selected_values"] = Json(fld.selected_values);
      if (!fld.description.empty()) flj["description"] = fld.description;
      if (!fld.autocomplete.empty()) flj["autocomplete"] = fld.autocomplete;
      if (!fld.pattern.empty()) flj["pattern"] = fld.pattern;
      if (!fld.min_val.empty()) flj["min"] = fld.min_val;
      if (!fld.max_val.empty()) flj["max"] = fld.max_val;
      if (!fld.step_val.empty()) flj["step"] = fld.step_val;
      if (fld.min_length >= 0) flj["minlength"] = fld.min_length;
      if (fld.max_length >= 0) flj["maxlength"] = fld.max_length;
      if (!fld.validation.valid) flj["validation_message"] = fld.validation.message;
      if (!fld.options.empty()) {
        Json opts = Json::array();
        for (const auto& o : fld.options) {
          opts.push_back(Json::object({{"value", o.value}, {"label", o.label}, {"selected", o.selected}, {"disabled", o.disabled}}));
        }
        flj["options"] = std::move(opts);
      }
      fields_j.push_back(std::move(flj));
    }
    Json buttons_j = Json::array();
    for (const auto& b : f.buttons) {
      buttons_j.push_back(Json::object({
          {"ref", b.ref_id > 0 ? format_ref(b.ref_id) : ""},
          {"type", b.type},
          {"name", b.name},
          {"label", b.label},
          {"disabled", b.disabled},
      }));
    }
    arr.push_back(Json::object({
        {"form_index", f.form_index},
        {"is_virtual", f.is_virtual},
        {"frame_id", f.frame_id},
        {"id", f.id},
        {"name", f.name},
        {"label", f.aria_label},
        {"action", f.action},
        {"method", f.method},
        {"enctype", f.enctype},
        {"novalidate", f.novalidate},
        {"ready_to_submit", f.ready_to_submit},
        {"hidden_fields", Json(f.hidden_field_names)},
        {"missing_required", Json(f.missing_required)},
        {"validation_errors", Json(f.validation_errors)},
        {"fields", std::move(fields_j)},
        {"buttons", std::move(buttons_j)},
    }));
  }
  return arr;
}

std::string FormEngine::render_forms_text(const std::vector<FormSummary>& forms) {
  if (forms.empty()) return "(no forms or interactive inputs detected on page)\n";
  std::ostringstream oss;
  for (const auto& f : forms) {
    oss << "### Form #" << f.form_index;
    if (!f.frame_id.empty()) oss << " [iframe:" << f.frame_id << "]";
    if (f.is_virtual) {
      oss << " [virtual/SPA]";
    } else {
      if (!f.id.empty()) oss << " #" << f.id;
      if (!f.name.empty()) oss << " name=\"" << f.name << "\"";
      oss << " [" << f.method << " -> " << f.action << "]";
      if (f.enctype != "application/x-www-form-urlencoded") oss << " enctype=" << f.enctype;
      if (f.novalidate) oss << " novalidate";
    }
    oss << " ready=" << (f.ready_to_submit ? "true" : "false") << "\n";

    if (!f.hidden_field_names.empty()) {
      oss << "  hidden_fields: [";
      for (size_t i = 0; i < f.hidden_field_names.size(); ++i) {
        if (i > 0) oss << ", ";
        oss << f.hidden_field_names[i];
      }
      oss << "]\n";
    }

    for (const auto& fld : f.fields) {
      oss << "  - ";
      if (fld.ref_id > 0) oss << format_ref(fld.ref_id) << " ";
      oss << fld.type;
      if (!fld.name.empty()) oss << " name=" << fld.name;
      if (!fld.label.empty()) oss << " \"" << fld.label << "\"";
      if (fld.has_checked) {
        oss << " checked=" << (fld.checked ? "true" : "false");
        if (!fld.value.empty() && fld.value != "on") oss << " val=\"" << fld.value << "\"";
      } else if (!fld.value.empty()) {
        oss << " val=\"" << (fld.password ? "***" : fld.value) << "\"";
      }
      if (fld.required) oss << " required";
      if (fld.disabled) oss << " disabled";
      if (fld.readonly) oss << " readonly";
      if (fld.multiple) oss << " multiple";
      if (!fld.pattern.empty()) oss << " pattern=\"" << fld.pattern << "\"";
      if (!fld.min_val.empty()) oss << " min=" << fld.min_val;
      if (!fld.max_val.empty()) oss << " max=" << fld.max_val;
      if (fld.min_length >= 0) oss << " minlength=" << fld.min_length;
      if (fld.max_length >= 0) oss << " maxlength=" << fld.max_length;
      if (!fld.options.empty()) {
        oss << " opts=[";
        size_t lim = std::min<size_t>(fld.options.size(), 12);
        for (size_t i = 0; i < lim; ++i) {
          if (i > 0) oss << ", ";
          if (fld.options[i].selected) oss << "*";
          if (fld.options[i].value != fld.options[i].label && !fld.options[i].value.empty()) {
            oss << fld.options[i].value << ":" << fld.options[i].label;
          } else {
            oss << fld.options[i].label;
          }
        }
        if (fld.options.size() > lim) oss << ", +" << (fld.options.size() - lim);
        oss << "]";
      }
      if (!fld.validation.valid) {
        oss << " [INVALID: " << fld.validation.message << "]";
      }
      oss << "\n";
    }

    if (!f.buttons.empty()) {
      oss << "  buttons: ";
      for (size_t i = 0; i < f.buttons.size(); ++i) {
        if (i > 0) oss << " | ";
        if (f.buttons[i].ref_id > 0) oss << format_ref(f.buttons[i].ref_id) << " ";
        oss << "[" << f.buttons[i].type << "] \"" << f.buttons[i].label << "\"";
        if (f.buttons[i].disabled) oss << " (disabled)";
      }
      oss << "\n";
    }

    if (!f.validation_errors.empty()) {
      oss << "  validation_errors:\n";
      for (const auto& err : f.validation_errors) {
        oss << "    ! " << err << "\n";
      }
    }
  }
  return oss.str();
}

}  // namespace aib
