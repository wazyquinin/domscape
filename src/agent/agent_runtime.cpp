#include "agent/agent_runtime.hpp"

#include "agent_dom/compiler.hpp"
#include "core/cancellation.hpp"
#include "engine/browser_engine.hpp"

#include <openssl/sha.h>

#include <algorithm>
#include <chrono>
#include <cctype>
#include <set>
#include <thread>

namespace aib {
namespace {

using Clock = std::chrono::steady_clock;
using Names = std::initializer_list<std::string_view>;
const Names step_fields = {"action", "target", "query", "value", "param", "expect", "format"};

bool one_of(std::string_view value, Names allowed) {
  return std::find(allowed.begin(), allowed.end(), value) != allowed.end();
}

std::string normalized(std::string_view s) {
  std::string out;
  bool space = false;
  for (unsigned char ch : s) {
    if (std::isspace(ch)) {
      space = !out.empty();
    } else {
      if (space) out += ' ';
      space = false;
      out += static_cast<char>(std::tolower(ch));
    }
  }
  return out;
}

bool identifier(std::string_view name) {
  if (name.empty() || name.size() > 64) return false;
  return name.find_first_not_of("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-") ==
         std::string_view::npos;
}

std::string fingerprint(std::string_view s) {
  unsigned char bytes[SHA256_DIGEST_LENGTH];
  SHA256(reinterpret_cast<const unsigned char*>(s.data()), s.size(), bytes);
  std::string id;
  constexpr char digits[] = "0123456789abcdef";
  for (int i = 0; i < 12; ++i) {
    id += digits[bytes[i] >> 4];
    id += digits[bytes[i] & 15];
  }
  return id;
}

std::string prefix(std::string_view s, size_t limit) {
  if (s.size() <= limit) return std::string(s);
  while (limit && (s[limit] & 0xc0) == 0x80) --limit;
  return std::string(s.substr(0, limit));
}

Json failure(std::string_view code, std::string_view recovery) {
  return Json::object({{"ok", false}, {"verified", false}, {"error", code}, {"recovery", recovery}});
}

bool valid_expect(const Json& e) {
  if (e.is_string()) return one_of(e.as_string_ref(), {"changed", "product_results"});
  if (!e.is_object() || e.empty()) return false;
  for (auto& [k, v] : e.as_object()) {
    if (k == "changed") {
      if (!v.is_boolean()) return false;
    } else if (k == "count") {
      if (!v.is_number_integer() || v.as_int() < 0 || !e.contains("role")) return false;
    } else if (!one_of(k, {"role", "name", "text", "url_contains", "page_type"}) ||
               !v.is_string() || normalized(v.as_string_ref()).empty()) return false;
  }
  return true;
}

std::string validate_step(const Json& s, const Json& params, bool saved) {
  if (!s.is_object()) return "Each step must be an object";
  for (auto& [k, _] : s.as_object())
    if (!one_of(k, step_fields)) return "Unknown step field";
  auto action = s.value_str("action");
  bool edits = one_of(action, {"type", "check", "select", "search"});
  if (!edits && !one_of(action, {"click", "observe", "extract", "wait", "assert"}))
    return "Unknown action";
  if (s.contains("expect") && !valid_expect(s["expect"])) return "Invalid expectation";
  if (one_of(action, {"assert", "wait", "click"}) && !s.contains("expect"))
    return "Provide an explicit expect condition";
  if (s.contains("format") && (action != "extract" ||
      !one_of(s.value_str("format"), {"text", "links", "markdown", "outline", "tables"})))
    return "Invalid extraction format";
  if (s.contains("target")) {
    const auto& t = s["target"];
    if ((!edits && action != "click") || !t.is_object() || t.empty()) return "Invalid target";
    for (auto& [k, v] : t.as_object()) {
      if (!one_of(k, {"role", "name", "field", "within", "key", "ref", "state"}) ||
          !v.is_string() || normalized(v.as_string_ref()).empty()) return "Invalid target field";
    }
    if (t.contains("ref") != t.contains("state")) return "Pair a ref with its observed state";
    if (saved && t.contains("ref")) return "Remember a semantic target instead of a transient ref";
  } else if (action == "click" || (edits && action != "search")) return "Provide a unique target";
  if (!edits) {
    if (s.contains("param") || s.contains("value") || s.contains("query")) return "Unexpected input";
    return {};
  }
  const char* field = action == "search" ? "query" : "value";
  if (s.contains(action == "search" ? "value" : "query")) return "Incorrect input field";
  if (s.contains("param") == s.contains(field)) return "Provide one input or param";
  if (saved && !s.contains("param")) return "Use param for every workflow input";
  auto key = s.value_str("param");
  if (s.contains("param") && (!identifier(key) || !params.contains(key))) return "Missing input parameter";
  auto& value = s.contains("param") ? params[key] : s[field];
  if (action == "check" ? !value.is_boolean() : !value.is_string()) return "Incorrect input type";
  if (action == "search" && normalized(value.as_string_ref()).empty()) return "Empty query";
  return {};
}

struct Control {
  size_t index;
  std::string key, context, method, destination;
  bool sensitive = false;
  bool form = false;
};

Control describe(const AiTab& tab, const AgentNode& n, size_t index) {
  Control c{index};
  const auto& dom = tab.dom();
  const auto id = n.binding.dom_node_id;
  const auto* node = n.binding.frame_id.empty() && id ? dom.node(id) : nullptr;
  std::string target = n.href;
  if (node) {
    for (auto parent = node->parent; parent;) {
      const auto* p = dom.node(parent);
      if (!p) break;
      c.context = p->get_attr("aria-label");
      if (!c.context.empty()) break;
      parent = p->parent;
    }
    if (auto fid = dom.find_ancestor_form(id)) {
      if (auto f = dom.node(fid)) {
        c.form = true;
        c.method = normalized(f->get_attr("method"));
        if (c.method.empty()) c.method = "get";
        if (target.empty()) target = f->get_attr("action");
        if (n.role == AgentRole::Button) {
          auto method = node->get_attr("formmethod");
          auto action = node->get_attr("formaction");
          if (!method.empty()) c.method = normalized(method);
          if (!action.empty()) target = action;
        }
      }
    }
    auto ac = normalized(node->get_attr("autocomplete"));
    c.sensitive = ac.starts_with("cc-") || ac.ends_with("password") || ac == "one-time-code";
  }
  c.sensitive = c.sensitive || n.flags.password || n.input_type == "file";
  if (target.empty() && c.form) target = tab.url().href;
  if (!target.empty()) {
    if (auto u = resolve_url(tab.base_url(), target)) c.destination = u->href;
  }
  // Exclude document position and input values. Identical controls require disambiguation.
  c.key = fingerprint(Json::array({tab.url().origin, n.binding.frame_id, role_to_string(n.role),
      normalized(n.name), n.field_name, n.input_type, normalized(c.context), c.method,
      c.destination, c.sensitive}).dump());
  return c;
}

bool compatible(const AgentNode& n, std::string_view action) {
  if (action == "check") return n.role == AgentRole::Checkbox || n.role == AgentRole::Radio;
  if (action == "select") return n.role == AgentRole::Combobox;
  if (action == "search" || action == "type")
    return n.role == AgentRole::Searchbox || n.role == AgentRole::Textbox;
  return action == "click" && is_interactive_role(n.role);
}

bool matches(const AgentNode& n, const Json& target) {
  if (target.contains("role") && role_to_string(n.role) != target.value_str("role")) return false;
  if (target.contains("name") && normalized(n.name) != normalized(target.value_str("name"))) return false;
  return !target.contains("field") || n.field_name == target.value_str("field");
}

std::string revision(const AiTab& tab, std::string_view tab_id) {
  const auto& doc = tab.current_doc();
  std::string data = std::string(tab_id) + "/" + PageIntel::compute_state_hash(doc);
  for (const auto& n : doc.nodes) {
    if (!n.ref_id) continue;
    data += format_ref(n.ref_id) + ":" + std::to_string(n.binding.dom_node_id);
    data += describe(tab, n, 0).key;
  }
  return fingerprint(data);
}

}  // namespace

struct AgentRuntime::Page {
  AgentDocument doc;
  std::string state, origin, type;
  std::vector<Control> controls;
  std::string visible;
  size_t products = 0;
  bool read_only = false;
  bool tainted = false;

  bool ready() const {
    return !state.empty() && doc.http_status >= 200 && doc.http_status < 300 && doc.access_status.empty();
  }

  std::vector<const Control*> resolve(const Json& target, std::string_view action) const {
    std::vector<const Control*> found;
    for (auto& c : controls) {
      const auto& n = doc.nodes[c.index];
      if (!compatible(n, action) || !matches(n, target)) continue;
      if (target.contains("within") && normalized(c.context) != normalized(target.value_str("within"))) continue;
      if (target.contains("key") && c.key != target.value_str("key")) continue;
      if (target.contains("ref") && target.value_str("state") == state &&
          format_ref(n.ref_id) != target.value_str("ref")) continue;
      if (action == "search" && target.empty() && n.role != AgentRole::Searchbox &&
          !one_of(normalized(n.field_name), {"q", "query", "search", "term"}) &&
          !normalized(n.name).starts_with("search")) continue;
      found.push_back(&c);
    }
    return found;
  }

  bool satisfies(const Json& e, const Page& prior) const {
    if (!ready()) return false;
    if (e.is_string()) return e.as_string_ref() == "changed" ? state != prior.state : products > 0;
    if (e.contains("changed") && e.value_bool("changed") != (state != prior.state)) return false;
    if (e.contains("page_type") && type != e.value_str("page_type")) return false;
    if (e.contains("url_contains") && doc.url.find(e.value_str("url_contains")) == std::string::npos)
      return false;
    if (e.contains("text") && visible.find(normalized(e.value_str("text"))) == std::string::npos)
      return false;
    if (e.contains("name") || e.contains("role")) {
      auto count = std::count_if(doc.nodes.begin(), doc.nodes.end(),
                                 [&](const AgentNode& n) { return matches(n, e); });
      if (e.contains("count") ? count != e.value_int("count") : count == 0) return false;
    }
    return true;
  }
};

AgentRuntime::AgentRuntime(BrowserEngine& engine, AgentOptions options)
    : engine_(engine), options_(std::move(options)) {}

AgentRuntime::Page AgentRuntime::observe(const std::string& id, const std::string& session) const {
  std::shared_ptr<BrowserEngine::TabEntry> entry;
  {
    std::lock_guard lock(engine_.mu_);
    auto it = engine_.tabs_.find(id);
    if (it == engine_.tabs_.end() || it->second->session_id != session) return {};
    entry = it->second;
  }
  std::lock_guard lock(entry->tab_mu);
  const auto& tab = *entry->tab;
  Page p;
  p.doc = tab.current_doc();
  p.origin = tab.url().origin;
  p.state = revision(tab, id);
  p.type = tab.analyze_page().page_type;
  p.read_only = tab.read_only();
  p.tainted = tab.tainted_read_only();
  for (size_t i = 0; i < p.doc.nodes.size(); ++i) {
    const auto& n = p.doc.nodes[i];
    if (n.ref_id && is_interactive_role(n.role)) p.controls.push_back(describe(tab, n, i));
    if (n.role != AgentRole::Page && !n.flags.password && !n.name.empty())
      p.visible += normalized(n.name) + "\n";
  }
  // Count explicit product markup only. Generic cards and prices are ambiguous.
  const auto& dom = tab.dom();
  for (uint32_t i = 1; i < dom.node_count(); ++i) {
    auto* node = dom.node(i);
    if (!node || node->type != DomNodeType::Element) continue;
    if ((node->has_attr("data-product-id") || node->get_attr_view("itemtype").ends_with("/Product")) &&
        dom.is_connected(i) && !tab.style().is_hidden(dom, i)) ++p.products;
  }
  return p;
}

Json AgentRuntime::execute(const Json& task, int budget) {
  auto invalid = [](std::string_view why) { return failure("invalid_task", why); };
  if (!task.is_object() || task.dump().size() > 65536) return invalid("Send a task object up to 64 KiB");
  Json single = Json::object();
  for (const auto& [k, v] : task.as_object()) {
    if (one_of(k, step_fields)) single[k] = v;
    else if (one_of(k, {"session_id", "tab_id", "url", "remember", "replay"})) {
      if (!v.is_string() || v.as_string_ref().empty()) return invalid("Expected a non-empty string");
    } else if (one_of(k, {"timeout_ms", "token_budget", "offset"})) {
      if (!v.is_number_integer()) return invalid("Expected an integer");
    } else if (!one_of(k, {"params", "steps"})) return invalid("Unknown task field");
  }
  const auto session = task.value_str("session_id", "default");
  const auto url = task.value_str("url");
  auto id = task.value_str("tab_id");
  if (url.empty() == id.empty()) return invalid("Provide either url or tab_id");
  const auto timeout = task.value_int("timeout_ms", 400);
  const auto offset = task.value_int("offset", 0);
  if (timeout < 0 || timeout > 10000 || offset < 0 || offset > 10000000)
    return invalid("Use timeout_ms 0..10000 and offset 0..10000000");
  auto remember = task.value_str("remember"), replay = task.value_str("replay");
  const bool named = !remember.empty() || !replay.empty();
  if (named && (!identifier(session) || !identifier(remember + replay) ||
                (!remember.empty() && !replay.empty())))
    return invalid("Use one workflow name and a session of 1..64 letters, digits, _ or -");
  const auto memory_id = session + "." + remember + replay;
  const auto& params = task["params"];
  if (task.contains("params") && !params.is_object()) return invalid("params must be an object");
  for (auto& [k, v] : params.as_object()) {
    if (!identifier(k) || (!v.is_string() && !v.is_boolean())) return invalid("Invalid parameter");
  }

  Json steps, recipe;
  if (task.contains("steps") || !replay.empty()) {
    if (!single.empty() || (task.contains("steps") && !replay.empty()))
      return invalid("Use one action, steps, or replay");
    if (!replay.empty()) {
      recipe = load(memory_id);
      if (recipe.value_int("version") != 1 || recipe.value_str("origin").empty())
        return failure("workflow_missing", "Record this workflow in the current session");
      steps = recipe["steps"];
    } else steps = task["steps"];
  } else {
    if (single.empty()) single["action"] = "observe";
    if (single.value_str("action") == "close" && single.size() == 1 && !named && !id.empty()) {
      if (engine_.tab_session_id(id) != session || !engine_.close_tab(id))
        return failure("tab_not_found", "Check session_id and tab_id");
      return Json::object({{"ok", true}, {"verified", true}, {"closed", true}});
    }
    steps = Json::array({single});
  }
  if (!steps.is_array() || steps.empty() || steps.size() > 24)
    return invalid("Provide 1..24 steps");
  // Validate the entire workflow before opening a URL or dispatching the first action.
  for (size_t i = 0; i < steps.size(); ++i) {
    auto error = validate_step(steps[i], params, named);
    if (!error.empty()) {
      Json result = invalid(error);
      result["step"] = i + 1;
      return result;
    }
    if (steps[i].value_str("action") == "extract" && i + 1 != steps.size())
      return invalid("Use extract as the final step");
  }

  if (id.empty()) {
    auto u = parse_url(url);
    if (!u || !u->is_http()) return invalid("Use an HTTP or HTTPS URL");
    if (!replay.empty() && recipe.value_str("origin") != u->origin)
      return failure("origin_mismatch", "Replay on the recorded origin");
    OpenOptions open;
    open.max_tokens = 128;
    auto r = engine_.open_with_options(url, session, std::nullopt, open);
    if (!r.ok) return failure("open_failed", "Check URL, network and browser policy");
    id = r.tab_id;
  }
  auto page = observe(id, session);
  if (page.state.empty()) return failure("tab_not_found", "Check session_id and tab_id");
  const auto origin = page.origin;
  const auto initial = page.state;
  Json trace = Json::array();
  Json result = Json::object({{"ok", true}, {"verified", true}});
  auto fail = [&](std::string_view code, std::string_view recovery) {
    result = failure(code, recovery);
    result["step"] = trace.size() + 1;
  };
  auto usable = [&] {
    if (cancelled()) fail("cancelled", "Observe the last state before continuing");
    else if (page.state.empty()) fail("tab_not_found", "Open a new tab");
    else if (!page.ready()) {
      fail("page_unavailable", "Check access and HTTP status before continuing");
      result["http_status"] = page.doc.http_status;
      if (!page.doc.access_status.empty()) result["access_status"] = page.doc.access_status;
    } else if (page.origin != origin || (!replay.empty() && recipe.value_str("origin") != origin)) {
      fail("origin_mismatch", "Review the destination and start a new task");
    } else return true;
    return false;
  };

  std::optional<ExtractFormat> extraction;
  size_t recoveries = 0;
  for (auto& step : steps.as_array_mut()) {
    if (!usable()) break;
    const auto action = step.value_str("action");
    const Json& s = step;
    const auto& target = s["target"];
    const auto expected = s["expect"];
    const bool mutation = one_of(action, {"type", "check", "select", "click", "search"});
    const auto& input = s.contains("param") ? params[s.value_str("param")] :
                        s[action == "search" ? "query" : "value"];
    const std::string value = input.is_boolean() ? input.dump() : input.as_string();
    auto deadline = Clock::now() + std::chrono::milliseconds(timeout);
    auto refresh = [&]() {
      if (cancelled()) {
        fail("cancelled", "Observe the last state before continuing");
        return false;
      }
      if (Clock::now() >= deadline) return false;
      std::this_thread::sleep_for(std::chrono::milliseconds(20));
      ActionRequest wait;
      wait.action = "wait";
      wait.wait_ms = 50;
      wait.max_tokens = 64;
      auto tick = engine_.act(id, wait);
      if (!tick.ok) {
        fail(cancelled() ? "cancelled" : "observation_failed", "Check the current tab before continuing");
        return false;
      }
      page = observe(id, session);
      return usable();
    };
    std::string selected;
    Page prior;
    if (mutation) {
      if (page.tainted) {
        fail("tainted_page", "Review the page in read-only mode");
        break;
      }
      bool stale = target.contains("ref") && target.value_str("state") != page.state;
      if (stale && !target.contains("key")) {
        fail("stale_state", "Observe again or supply the original semantic key");
        break;
      }
      auto candidates = page.resolve(target, action);
      while (candidates.empty() && !target.contains("ref") && refresh())
        candidates = page.resolve(target, action);
      if (!result.value_bool("ok")) break;
      if (candidates.size() != 1) {
        if (candidates.empty()) fail("target_missing", "Observe again and check the semantic target");
        else fail("ambiguous_target", "Specify within, field, or a unique key");
        result["matches"] = candidates.size();
        break;
      }
      const auto& c = *candidates.front();
      const auto& n = page.doc.nodes[c.index];
      selected = c.key;
      if (stale) ++recoveries;
      if (n.flags.disabled || (n.flags.readonly && action != "click") || n.input_type == "file") {
        fail("control_unavailable", "Choose an enabled, editable control");
        break;
      }
      const auto destination = parse_url(c.destination);
      const bool safe_search = action == "search" && c.form && c.method == "get" && destination &&
                               destination->origin == origin &&
                               (n.role == AgentRole::Searchbox ||
                                one_of(normalized(n.field_name), {"q", "query", "search", "term"}));
      const bool requires_grant = action == "click" || c.sensitive || n.flags.in_iframe ||
                                  (action == "search" && !safe_search);
      if (page.read_only && c.form && c.method != "get" && one_of(action, {"click", "search"})) {
        fail("read_only", "Session policy blocks this submission");
        break;
      }
      if (page.resolve(Json::object({{"key", selected}}), action).size() != 1) {
        fail("ambiguous_target", "Choose a control with a unique semantic key");
        break;
      }
      if (requires_grant && (!options_.approve || !options_.approve(
              {origin, action, selected, n.name, c.destination}))) {
        fail("approval_required", "Request host approval for this exact action and target");
        result["approval"] = Json::object({{"origin", origin}, {"action", action}, {"key", selected}});
        break;
      }
      ActionRequest request;
      request.action = action == "search" ? "type" : action;
      request.ref = format_ref(n.ref_id);
      request.submit = action == "search" && c.form;
      if (request.submit || action == "click") {
        request.expected_form_method = c.form ? c.method : "none";
        request.expected_form_url = c.destination;
      }
      request.value = value;
      request.max_tokens = 128;
      if (cancelled()) { fail("cancelled", "Observe before continuing"); break; }
      // Dispatch once. Polling below only observes the postcondition.
      auto outcome = engine_.act_guarded(id, request, [&](const AiTab& current) {
        return !current.tainted_read_only() && revision(current, id) == page.state;
      });
      prior = std::move(page);
      if (!outcome.opened_tab_id.empty()) id = outcome.opened_tab_id;
      page = observe(id, session);
      if (!outcome.ok) {
        fail(outcome.error_code.empty() ? "action_failed" : outcome.error_code,
             "Inspect the current state before retrying");
        break;
      }
      if (!usable()) break;
      if (!remember.empty()) step["target"] = Json::object({{"key", selected}});
    } else prior = page;

    deadline = Clock::now() + std::chrono::milliseconds(timeout);
    auto verified = [&]() {
      if (action == "search" && page.doc.url == prior.doc.url && page.visible == prior.visible &&
          page.products == prior.products) return false;
      if (action == "click" && page.state == prior.state) return false;
      if (s.contains("expect") && !page.satisfies(expected, prior)) return false;
      if (one_of(action, {"type", "select", "check"})) {
        // Verify the same semantic control even when the page reordered its refs.
        auto found = page.resolve(Json::object({{"key", selected}}), action);
        if (found.size() != 1) return false;
        const auto& node = page.doc.nodes[found[0]->index];
        return action == "check" ? node.flags.checked == input.as_bool() : node.value == value;
      }
      return true;
    };
    bool met = verified();
    while (!met && action != "assert" && refresh()) met = verified();
    if (!result.value_bool("ok")) break;
    if (!met) {
      fail("expectation_failed", mutation ? "Observe the result. The action was already dispatched"
                                         : "Inspect the page or revise the expectation");
      if (mutation) result["dispatched"] = true;
      break;
    }
    if (action == "extract") extraction = parse_extract_format(s.value_str("format", "markdown"));
    trace.push_back(Json::object({{"action", action}, {"changed", page.state != prior.state}}));
  }
  if (result.value_bool("ok") && !remember.empty()) {
    if (!save(memory_id, Json::object({{"version", 1}, {"origin", origin}, {"steps", steps}}))) {
      result = failure("save_failed", "Steps completed. Check the memory directory before recording again");
    } else result["remembered"] = remember;
  }
  result["tab_id"] = id;
  result["state"] = page.state;
  result["changed"] = initial != page.state;
  result["completed"] = trace.size();
  result["steps"] = std::move(trace);
  result["page_type"] = page.type;
  if (recoveries) result["rebound"] = recoveries;
  if (page.products) result["results"] = page.products;
  if (extraction) {
    // Leave room for task metadata. The outer budget also accounts for JSON escaping.
    auto overhead = static_cast<int>(AgentDomCompiler::estimate_tokens(result.dump()));
    auto rendered = AgentDomCompiler::render_extract(page.doc, *extraction,
                                                      std::max(81, budget - overhead - 42), offset);
    result["untrusted_page"] = Json::object({{"origin", page.origin}, {"content", std::move(rendered.text)}});
    if (rendered.truncated) {
      result["truncated"] = true;
      result["next_offset"] = rendered.next_offset;
    }
    return result;
  }
  std::set<std::string> actions{"observe", "extract", "assert", "wait", "close"};
  Json controls = Json::array();
  for (size_t i = 0; i < page.controls.size(); ++i) {
    const auto& c = page.controls[i];
    const auto& n = page.doc.nodes[c.index];
    if (!n.flags.disabled && n.input_type != "file" && !page.tainted && page.ready()) {
      actions.insert("click");
      if (!n.flags.readonly) {
        for (auto a : {"type", "select", "check"}) if (compatible(n, a)) actions.insert(a);
      }
      if (!n.flags.readonly && compatible(n, "search") && (n.role == AgentRole::Searchbox ||
          one_of(normalized(n.field_name), {"q", "query", "search", "term"})))
        actions.insert("search");
    }
    if (i < static_cast<size_t>(offset) || controls.size() >= 128) continue;
    Json item = Json::object({{"role", role_to_string(n.role)}, {"name", prefix(n.name, 100)},
                              {"ref", format_ref(n.ref_id)}, {"key", c.key}});
    if (n.flags.readonly) item["readonly"] = true;
    if (!n.field_name.empty()) item["field"] = prefix(n.field_name, 64);
    if (!c.context.empty()) item["within"] = prefix(c.context, 80);
    if (n.flags.disabled) item["disabled"] = true;
    if (n.flags.has_checked) item["checked"] = bool(n.flags.checked);
    if (c.sensitive) item["sensitive"] = true;
    controls.push_back(std::move(item));
  }
  result["available_actions"] = std::vector<std::string>(actions.begin(), actions.end());
  result["untrusted_page"] = Json::object({{"title", prefix(page.doc.title, 150)}, {"origin", page.origin},
                       {"controls", std::move(controls)}});
  auto next = offset + result["untrusted_page"]["controls"].size();
  if (next < page.controls.size()) {
    result["truncated"] = true;
    result["next_offset"] = next;
  }
  return result;
}

Json AgentRuntime::run(const Json& task) {
  std::lock_guard lock(mu_);
  auto budget = task["token_budget"].is_number_integer() ? task["token_budget"].as_int() : 800;
  Json result;
  if (budget < 128 || budget > 8192) {
    result = failure("invalid_task", "Use token_budget 128..8192");
    budget = 128;
  } else {
    try {
      result = execute(task, static_cast<int>(budget));
    } catch (const std::length_error&) {
      result = failure("resource_limit", "Check tab, session and memory limits");
    }
  }
  // Budget the serialized response, including escaped strings and the estimate itself.
  result["tokens_used"] = budget;
  auto size = [&] { return AgentDomCompiler::estimate_tokens(result.dump()); };
  auto fits = [&] { return size() <= static_cast<size_t>(budget); };
  auto drop = [](Json& object, std::string_view k) {
    std::erase_if(object.as_object_mut(), [&](auto& item) { return item.first == k; });
  };
  if (!fits()) {
    result["truncated"] = true;
    drop(result, "steps");
    if (!fits()) drop(result, "available_actions");
    if (!fits() && result.contains("untrusted_page")) {
      drop(result["untrusted_page"], "title");
      if (!fits() && result["untrusted_page"].contains("controls")) {
        const bool more = result.contains("next_offset");
        const auto offset = task.value_int("offset");
        result["next_offset"] = offset + 128;
        auto& controls = result["untrusted_page"]["controls"].as_array_mut();
        const auto total = controls.size();
        while (!controls.empty() && !fits()) controls.pop_back();
        if (controls.empty() || (!more && controls.size() == total)) drop(result, "next_offset");
        else result["next_offset"] = offset + controls.size();
      } else if (!fits() && result["untrusted_page"].contains("content")) {
        // A single long line or heavily escaped page can exceed the renderer's estimate.
        drop(result, "next_offset");
        auto& content = result["untrusted_page"]["content"];
        auto full = content.as_string();
        constexpr std::string_view end = "\n[/untrusted_web_content]";
        size_t lo = 0, hi = full.rfind(end);
        if (hi == std::string::npos) hi = full.size();
        while (lo < hi) {
          size_t mid = (lo + hi + 1) / 2;
          content = prefix(full, mid) + std::string(end);
          if (fits()) lo = mid;
          else hi = mid - 1;
        }
        if (auto start = full.find("[untrusted_web_content"); start != std::string::npos &&
            full.find(']', start) < lo) content = prefix(full, lo) + std::string(end);
        else drop(result["untrusted_page"], "content");
      }
    }
    for (auto key : {"untrusted_page", "page_type", "recovery", "state", "approval"})
      if (!fits()) drop(result, key);
  }
  while (result.value_int("tokens_used") != static_cast<int64_t>(size()))
    result["tokens_used"] = size();
  return result;
}

}  // namespace aib
