#include "core/cancellation.hpp"
#include "core/utf8.hpp"
#include "engine/js_engine.hpp"
#include "engine/cdp_bridge.hpp"

#include "engine/form_engine.hpp"

#include "core/json.hpp"
#include "core/memory.hpp"

#include <algorithm>
#include <cctype>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <limits>
#include <zlib.h>
#if defined(__GLIBC__)
#include <malloc.h>
#endif
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/rand.h>

namespace aib {

namespace {

std::string js_to_std(JSContext* ctx, JSValueConst val) {
  size_t len = 0;
  const char* c = JS_ToCStringLen(ctx, &len, val);
  if (!c) return {};
  std::string s(c, len);
  JS_FreeCString(ctx, c);
  return s;
}

uint32_t js_to_u32(JSContext* ctx, JSValueConst val) {
  uint32_t v = 0;
  JS_ToUint32(ctx, &v, val);
  return v;
}

JsEngine* get_eng(JSContext* ctx) {
  return static_cast<JsEngine*>(JS_GetContextOpaque(ctx));
}

int64_t wall_now_ms() {
  return std::chrono::duration_cast<std::chrono::milliseconds>(
             std::chrono::system_clock::now().time_since_epoch())
      .count();
}

bool subtree_has_stylesheet_node(const DomTree& dom, uint32_t root_id, bool include_self = true) {
  if (root_id == 0 || root_id >= dom.node_count()) return false;
  const DomNode* root = dom.node(root_id);
  if (!root) return false;
  if (include_self && root->type == DomNodeType::Element &&
      (root->tag == "style" || root->tag == "link")) {
    return true;
  }
  std::vector<uint32_t> stack;
  for (uint32_t c = root->first_child; c != 0;) {
    const DomNode* cn = dom.node(c);
    if (!cn) break;
    stack.push_back(c);
    c = cn->next_sibling;
  }
  size_t visited = 0;
  while (!stack.empty() && visited < 4096) {
    uint32_t id = stack.back();
    stack.pop_back();
    ++visited;
    const DomNode* n = dom.node(id);
    if (!n) continue;
    if (n->type == DomNodeType::Element && (n->tag == "style" || n->tag == "link")) {
      return true;
    }
    if (n->shadow_root != 0) stack.push_back(n->shadow_root);
    for (uint32_t c = n->first_child; c != 0;) {
      const DomNode* cn = dom.node(c);
      if (!cn) break;
      stack.push_back(c);
      c = cn->next_sibling;
    }
  }
  return false;
}

bool html_may_contain_stylesheet(std::string_view html) {
  auto ci_eq = [](char a, char b) {
    return std::tolower(static_cast<unsigned char>(a)) == b;
  };
  for (size_t i = 0; i + 5 <= html.size(); ++i) {
    if (html[i] != '<') continue;
    if (ci_eq(html[i + 1], 'l') && ci_eq(html[i + 2], 'i') &&
        ci_eq(html[i + 3], 'n') && ci_eq(html[i + 4], 'k')) {
      return true;
    }
    if (i + 6 <= html.size() &&
        ci_eq(html[i + 1], 's') && ci_eq(html[i + 2], 't') &&
        ci_eq(html[i + 3], 'y') && ci_eq(html[i + 4], 'l') &&
        ci_eq(html[i + 5], 'e')) {
      return true;
    }
  }
  return false;
}

JSValue build_mutation_array(JSContext* ctx, const std::vector<DomMutationRecord>& recs) {
  JSValue arr = JS_NewArray(ctx);
  for (uint32_t i = 0; i < recs.size(); ++i) {
    const auto& r = recs[i];
    JSValue obj = JS_NewObject(ctx);
    JS_SetPropertyStr(ctx, obj, "seq", JS_NewInt64(ctx, static_cast<int64_t>(r.seq)));
    JS_SetPropertyStr(ctx, obj, "kind", JS_NewString(ctx, r.kind.c_str()));
    JS_SetPropertyStr(ctx, obj, "targetId", JS_NewUint32(ctx, r.target_id));
    JS_SetPropertyStr(ctx, obj, "rootId", JS_NewUint32(ctx, r.root_id));
    JS_SetPropertyStr(ctx, obj, "attrName", JS_NewString(ctx, r.attr_name.c_str()));
    JS_SetPropertyStr(ctx, obj, "oldValue", JS_NewString(ctx, r.old_value.c_str()));
    JSValue added = JS_NewArray(ctx);
    for (uint32_t k = 0; k < r.added.size(); ++k) {
      JS_SetPropertyUint32(ctx, added, k, JS_NewUint32(ctx, r.added[k]));
    }
    JS_SetPropertyStr(ctx, obj, "added", added);
    JSValue removed = JS_NewArray(ctx);
    for (uint32_t k = 0; k < r.removed.size(); ++k) {
      JS_SetPropertyUint32(ctx, removed, k, JS_NewUint32(ctx, r.removed[k]));
    }
    JS_SetPropertyStr(ctx, obj, "removed", removed);
    JS_SetPropertyUint32(ctx, arr, i, obj);
  }
  return arr;
}

// ---- Host DOM bindings ----

JSValue host_get_element_by_id(JSContext* ctx, JSValueConst, int argc, JSValueConst* argv) {
  if (argc < 2) return JS_NewUint32(ctx, 0);
  uint32_t scope = js_to_u32(ctx, argv[0]);
  return JS_NewUint32(ctx, get_eng(ctx)->dom().get_element_by_id_in_scope(scope, js_to_std(ctx, argv[1])));
}

// Throws SyntaxError as browsers do; jQuery then runs selectors such as ":visible" itself.
bool check_selector(JSContext* ctx, const std::string& selector) {
  if (DomTree::is_valid_selector(selector)) return true;
  const std::string msg = "'" + selector.substr(0, 200) + "' is not a valid selector";
  JSValue global = JS_GetGlobalObject(ctx);
  JSValue ctor = JS_GetPropertyStr(ctx, global, "DOMException");
  JSValue args[2] = {JS_NewStringLen(ctx, msg.data(), msg.size()), JS_NewString(ctx, "SyntaxError")};
  JSValue ex = JS_CallConstructor(ctx, ctor, 2, args);
  for (JSValue v : {global, ctor, args[0], args[1]}) JS_FreeValue(ctx, v);
  if (!JS_IsException(ex)) JS_Throw(ctx, ex);
  return false;
}

JSValue host_query_selector(JSContext* ctx, JSValueConst, int argc, JSValueConst* argv) {
  if (argc < 2) return JS_NewUint32(ctx, 0);
  const std::string selector = js_to_std(ctx, argv[1]);
  if (!check_selector(ctx, selector)) return JS_EXCEPTION;
  return JS_NewUint32(ctx, get_eng(ctx)->dom().query_selector(js_to_u32(ctx, argv[0]), selector));
}

JSValue host_query_selector_all(JSContext* ctx, JSValueConst, int argc, JSValueConst* argv) {
  if (argc < 2) return JS_NewArray(ctx);
  const std::string selector = js_to_std(ctx, argv[1]);
  if (!check_selector(ctx, selector)) return JS_EXCEPTION;
  JSValue arr = JS_NewArray(ctx);
  auto ids = get_eng(ctx)->dom().query_selector_all(js_to_u32(ctx, argv[0]), selector);
  for (uint32_t i = 0; i < ids.size(); ++i) JS_SetPropertyUint32(ctx, arr, i, JS_NewUint32(ctx, ids[i]));
  return arr;
}

JSValue host_get_by_tag(JSContext* ctx, JSValueConst, int argc, JSValueConst* argv) {
  JSValue arr = JS_NewArray(ctx);
  if (argc < 2) return arr;
  auto ids = get_eng(ctx)->dom().get_elements_by_tag(js_to_u32(ctx, argv[0]), js_to_std(ctx, argv[1]));
  for (uint32_t i = 0; i < ids.size(); ++i) JS_SetPropertyUint32(ctx, arr, i, JS_NewUint32(ctx, ids[i]));
  return arr;
}

JSValue host_get_by_class(JSContext* ctx, JSValueConst, int argc, JSValueConst* argv) {
  JSValue arr = JS_NewArray(ctx);
  if (argc < 2) return arr;
  auto ids = get_eng(ctx)->dom().get_elements_by_class(js_to_u32(ctx, argv[0]), js_to_std(ctx, argv[1]));
  for (uint32_t i = 0; i < ids.size(); ++i) JS_SetPropertyUint32(ctx, arr, i, JS_NewUint32(ctx, ids[i]));
  return arr;
}

JSValue host_create_element(JSContext* ctx, JSValueConst, int argc, JSValueConst* argv) {
  if (argc < 1) return JS_NewUint32(ctx, 0);
  return JS_NewUint32(ctx, get_eng(ctx)->dom().create_element(js_to_std(ctx, argv[0])));
}

JSValue host_create_text(JSContext* ctx, JSValueConst, int argc, JSValueConst* argv) {
  return JS_NewUint32(ctx, get_eng(ctx)->dom().create_text(argc >= 1 ? js_to_std(ctx, argv[0]) : ""));
}

JSValue host_create_comment(JSContext* ctx, JSValueConst, int argc, JSValueConst* argv) {
  return JS_NewUint32(ctx, get_eng(ctx)->dom().create_comment(argc >= 1 ? js_to_std(ctx, argv[0]) : ""));
}

JSValue host_create_fragment(JSContext* ctx, JSValueConst, int, JSValueConst*) {
  return JS_NewUint32(ctx, get_eng(ctx)->dom().create_fragment());
}

JSValue host_parse_fragment(JSContext* ctx, JSValueConst, int argc, JSValueConst* argv) {
  if (argc < 1) return JS_NewUint32(ctx, 0);
  return JS_NewUint32(ctx, get_eng(ctx)->dom().parse_fragment_into_doc_frag(js_to_std(ctx, argv[0])));
}

JSValue host_clone_node(JSContext* ctx, JSValueConst, int argc, JSValueConst* argv) {
  if (argc < 1) return JS_NewUint32(ctx, 0);
  bool deep = argc >= 2 && JS_ToBool(ctx, argv[1]) > 0;
  return JS_NewUint32(ctx, get_eng(ctx)->dom().clone_node(js_to_u32(ctx, argv[0]), deep));
}

JSValue host_attach_shadow(JSContext* ctx, JSValueConst, int argc, JSValueConst* argv) {
  if (argc < 2) return JS_NewUint32(ctx, 0);
  auto* e = get_eng(ctx);
  uint32_t sr = e->dom().attach_shadow(js_to_u32(ctx, argv[0]), JS_ToBool(ctx, argv[1]) > 0);
  e->mark_dom_mutated();
  e->mark_styles_dirty();
  return JS_NewUint32(ctx, sr);
}

JSValue host_append_child(JSContext* ctx, JSValueConst, int argc, JSValueConst* argv) {
  if (argc < 2) return JS_UNDEFINED;
  auto* e = get_eng(ctx);
  uint32_t parent_id = js_to_u32(ctx, argv[0]);
  uint32_t child_id = js_to_u32(ctx, argv[1]);
  bool style_dirty = subtree_has_stylesheet_node(e->dom(), child_id);
  e->dom().append_child(parent_id, child_id);
  e->mark_dom_mutated();
  if (style_dirty) e->mark_styles_dirty();
  return argv[1];
}

JSValue host_insert_before(JSContext* ctx, JSValueConst, int argc, JSValueConst* argv) {
  if (argc < 3) return JS_UNDEFINED;
  auto* e = get_eng(ctx);
  uint32_t parent_id = js_to_u32(ctx, argv[0]);
  uint32_t new_id = js_to_u32(ctx, argv[1]);
  uint32_t ref_id = js_to_u32(ctx, argv[2]);
  bool style_dirty = subtree_has_stylesheet_node(e->dom(), new_id);
  e->dom().insert_before(parent_id, new_id, ref_id);
  e->mark_dom_mutated();
  if (style_dirty) e->mark_styles_dirty();
  return argv[1];
}

JSValue host_replace_child(JSContext* ctx, JSValueConst, int argc, JSValueConst* argv) {
  if (argc < 3) return JS_UNDEFINED;
  auto* e = get_eng(ctx);
  uint32_t parent_id = js_to_u32(ctx, argv[0]);
  uint32_t new_id = js_to_u32(ctx, argv[1]);
  uint32_t old_id = js_to_u32(ctx, argv[2]);
  bool style_dirty = subtree_has_stylesheet_node(e->dom(), new_id) ||
                     subtree_has_stylesheet_node(e->dom(), old_id);
  e->dom().replace_child(parent_id, new_id, old_id);
  e->mark_dom_mutated();
  if (style_dirty) e->mark_styles_dirty();
  return argv[2];
}

JSValue host_remove_child(JSContext* ctx, JSValueConst, int argc, JSValueConst* argv) {
  if (argc < 2) return JS_UNDEFINED;
  auto* e = get_eng(ctx);
  uint32_t parent_id = js_to_u32(ctx, argv[0]);
  uint32_t child_id = js_to_u32(ctx, argv[1]);
  bool style_dirty = subtree_has_stylesheet_node(e->dom(), child_id);
  e->dom().remove_child(parent_id, child_id);
  e->mark_dom_mutated();
  if (style_dirty) e->mark_styles_dirty();
  return argv[1];
}

JSValue host_clear_children(JSContext* ctx, JSValueConst, int argc, JSValueConst* argv) {
  if (argc < 1) return JS_UNDEFINED;
  auto* e = get_eng(ctx);
  uint32_t id = js_to_u32(ctx, argv[0]);
  bool style_dirty = subtree_has_stylesheet_node(e->dom(), id, false);
  e->dom().clear_children(id);
  e->mark_dom_mutated();
  if (style_dirty) e->mark_styles_dirty();
  return JS_UNDEFINED;
}

JSValue host_dom_version(JSContext* ctx, JSValueConst, int, JSValueConst*) {
  return JS_NewInt64(ctx, static_cast<int64_t>(get_eng(ctx)->dom().version()));
}

JSValue host_set_obs_active(JSContext* ctx, JSValueConst, int argc, JSValueConst* argv) {
  auto* e = get_eng(ctx);
  bool active = (argc >= 1) && (js_to_u32(ctx, argv[0]) > 0);
  e->dom().set_track_mutations(active);
  e->dom().set_observers_active(active);
  if (!active) {
    e->dom().clear_pending_mutations();
    e->set_has_buffered_obs_records(false);
  }
  return JS_UNDEFINED;
}

JSValue host_consume_mutations(JSContext* ctx, JSValueConst, int, JSValueConst*) {
  auto* e = get_eng(ctx);
  auto recs = e->dom().consume_mutations();
  if (!recs.empty()) {
    e->set_has_buffered_obs_records(true);
  }
  return build_mutation_array(ctx, recs);
}

JSValue host_node_info(JSContext* ctx, JSValueConst, int argc, JSValueConst* argv) {
  if (argc < 1) return JS_NULL;
  DomNode* n = get_eng(ctx)->dom().node(js_to_u32(ctx, argv[0]));
  if (!n) return JS_NULL;
  n->js_seen = true;  // every JS node wrapper is built from this call
  JSValue obj = JS_NewObject(ctx);
  JS_SetPropertyStr(ctx, obj, "id", JS_NewUint32(ctx, n->id));
  JS_SetPropertyStr(ctx, obj, "parent", JS_NewUint32(ctx, n->parent));
  int nt = 1;
  switch (n->type) {
    case DomNodeType::Element: nt = 1; break;
    case DomNodeType::Text: nt = 3; break;
    case DomNodeType::Comment: nt = 8; break;
    case DomNodeType::Document: nt = 9; break;
    case DomNodeType::DocumentFragment:
    case DomNodeType::ShadowRoot: nt = 11; break;
  }
  JS_SetPropertyStr(ctx, obj, "nodeType", JS_NewInt32(ctx, nt));
  JS_SetPropertyStr(ctx, obj, "isShadow", JS_NewBool(ctx, n->type == DomNodeType::ShadowRoot));
  JS_SetPropertyStr(ctx, obj, "isFragment", JS_NewBool(ctx, n->type == DomNodeType::DocumentFragment));
  JS_SetPropertyStr(ctx, obj, "shadowRoot", JS_NewUint32(ctx, n->shadow_open ? n->shadow_root : 0));
  JS_SetPropertyStr(ctx, obj, "shadowRootAny", JS_NewUint32(ctx, n->shadow_root));
  JS_SetPropertyStr(ctx, obj, "shadowHost", JS_NewUint32(ctx, n->shadow_host));
  JS_SetPropertyStr(ctx, obj, "shadowOpen", JS_NewBool(ctx, n->shadow_open));
  std::string tag_upper = n->tag;
  std::transform(tag_upper.begin(), tag_upper.end(), tag_upper.begin(),
                 [](unsigned char c) { return static_cast<char>(std::toupper(c)); });
  JS_SetPropertyStr(ctx, obj, "tagName", JS_NewString(ctx, tag_upper.c_str()));
  JS_SetPropertyStr(ctx, obj, "firstChild", JS_NewUint32(ctx, n->first_child));
  JS_SetPropertyStr(ctx, obj, "lastChild", JS_NewUint32(ctx, n->last_child));
  JS_SetPropertyStr(ctx, obj, "prevSibling", JS_NewUint32(ctx, n->prev_sibling));
  JS_SetPropertyStr(ctx, obj, "nextSibling", JS_NewUint32(ctx, n->next_sibling));
  return obj;
}

JSValue host_children(JSContext* ctx, JSValueConst, int argc, JSValueConst* argv) {
  JSValue arr = JS_NewArray(ctx);
  if (argc < 1) return arr;
  auto& dom = get_eng(ctx)->dom();
  bool elements_only = argc >= 2 && JS_ToBool(ctx, argv[1]) > 0;
  const DomNode* n = dom.node(js_to_u32(ctx, argv[0]));
  if (!n) return arr;
  uint32_t idx = 0;
  for (uint32_t c = n->first_child; c != 0; c = dom.node(c)->next_sibling) {
    const DomNode* cn = dom.node(c);
    if (!cn) break;
    if (elements_only && cn->type != DomNodeType::Element) continue;
    JS_SetPropertyUint32(ctx, arr, idx++, JS_NewUint32(ctx, c));
  }
  return arr;
}

JSValue host_get_root_node(JSContext* ctx, JSValueConst, int argc, JSValueConst* argv) {
  if (argc < 1) return JS_NewUint32(ctx, 0);
  return JS_NewUint32(ctx, get_eng(ctx)->dom().get_root_node(js_to_u32(ctx, argv[0])));
}

JSValue host_contains(JSContext* ctx, JSValueConst, int argc, JSValueConst* argv) {
  if (argc < 2) return JS_FALSE;
  return JS_NewBool(ctx, get_eng(ctx)->dom().contains(js_to_u32(ctx, argv[0]), js_to_u32(ctx, argv[1])));
}

JSValue host_matches(JSContext* ctx, JSValueConst, int argc, JSValueConst* argv) {
  if (argc < 2) return JS_FALSE;
  const std::string selector = js_to_std(ctx, argv[1]);
  if (!check_selector(ctx, selector)) return JS_EXCEPTION;
  return JS_NewBool(ctx, get_eng(ctx)->dom().matches_selector(js_to_u32(ctx, argv[0]), selector));
}

JSValue host_get_attr(JSContext* ctx, JSValueConst, int argc, JSValueConst* argv) {
  if (argc < 2) return JS_NULL;
  const DomNode* n = get_eng(ctx)->dom().node(js_to_u32(ctx, argv[0]));
  if (!n) return JS_NULL;
  std::string k = js_to_std(ctx, argv[1]);
  if (!n->has_attr(k)) return JS_NULL;
  return JS_NewString(ctx, n->get_attr(k).c_str());
}

JSValue host_set_attr(JSContext* ctx, JSValueConst, int argc, JSValueConst* argv) {
  if (argc < 3) return JS_UNDEFINED;
  auto* e = get_eng(ctx);
  uint32_t id = js_to_u32(ctx, argv[0]);
  std::string k = js_to_std(ctx, argv[1]);
  std::string v = js_to_std(ctx, argv[2]);
  const DomNode* n = e->dom().node(id);
  bool is_style_el = n && n->type == DomNodeType::Element && (n->tag == "link" || n->tag == "style");
  e->dom().set_attr(id, k, v);
  if (is_style_el) e->mark_styles_dirty();
  e->mark_dom_mutated();
  return JS_UNDEFINED;
}

JSValue host_remove_attr(JSContext* ctx, JSValueConst, int argc, JSValueConst* argv) {
  if (argc < 2) return JS_UNDEFINED;
  auto* e = get_eng(ctx);
  uint32_t id = js_to_u32(ctx, argv[0]);
  std::string k = js_to_std(ctx, argv[1]);
  const DomNode* n = e->dom().node(id);
  bool is_style_el = n && n->type == DomNodeType::Element && (n->tag == "link" || n->tag == "style");
  e->dom().remove_attr(id, k);
  if (is_style_el) e->mark_styles_dirty();
  e->mark_dom_mutated();
  return JS_UNDEFINED;
}

JSValue host_has_attr(JSContext* ctx, JSValueConst, int argc, JSValueConst* argv) {
  if (argc < 2) return JS_FALSE;
  const DomNode* n = get_eng(ctx)->dom().node(js_to_u32(ctx, argv[0]));
  return JS_NewBool(ctx, n && n->has_attr(js_to_std(ctx, argv[1])));
}

JSValue host_get_text(JSContext* ctx, JSValueConst, int argc, JSValueConst* argv) {
  if (argc < 1) return JS_NewString(ctx, "");
  return JS_NewString(ctx, get_eng(ctx)->dom().text_content(js_to_u32(ctx, argv[0])).c_str());
}

JSValue host_set_text(JSContext* ctx, JSValueConst, int argc, JSValueConst* argv) {
  if (argc < 2) return JS_UNDEFINED;
  auto* e = get_eng(ctx);
  uint32_t id = js_to_u32(ctx, argv[0]);
  const DomNode* n = e->dom().node(id);
  bool is_style_text = false;
  if (n) {
    if (n->type == DomNodeType::Element && n->tag == "style") {
      is_style_text = true;
    } else if (n->parent != 0) {
      const DomNode* p = e->dom().node(n->parent);
      if (p && p->type == DomNodeType::Element && p->tag == "style") {
        is_style_text = true;
      }
    }
  }
  e->dom().set_text_content(id, js_to_std(ctx, argv[1]));
  if (is_style_text) e->mark_styles_dirty();
  e->mark_dom_mutated();
  return JS_UNDEFINED;
}

JSValue host_get_inner_html(JSContext* ctx, JSValueConst, int argc, JSValueConst* argv) {
  if (argc < 1) return JS_NewString(ctx, "");
  return JS_NewString(ctx, get_eng(ctx)->dom().inner_html(js_to_u32(ctx, argv[0])).c_str());
}

JSValue host_set_inner_html(JSContext* ctx, JSValueConst, int argc, JSValueConst* argv) {
  if (argc < 2) return JS_UNDEFINED;
  auto* e = get_eng(ctx);
  uint32_t id = js_to_u32(ctx, argv[0]);
  std::string html = js_to_std(ctx, argv[1]);
  const DomNode* n = e->dom().node(id);
  bool style_dirty = (n && n->type == DomNodeType::Element && n->tag == "style") ||
                     subtree_has_stylesheet_node(e->dom(), id, false) ||
                     html_may_contain_stylesheet(html);
  e->dom().set_inner_html(id, html);
  e->mark_dom_mutated();
  if (style_dirty) e->mark_styles_dirty();
  return JS_UNDEFINED;
}

JSValue host_get_outer_html(JSContext* ctx, JSValueConst, int argc, JSValueConst* argv) {
  if (argc < 1) return JS_NewString(ctx, "");
  return JS_NewString(ctx, get_eng(ctx)->dom().outer_html(js_to_u32(ctx, argv[0])).c_str());
}

JSValue host_get_value(JSContext* ctx, JSValueConst, int argc, JSValueConst* argv) {
  if (argc < 1) return JS_NewString(ctx, "");
  return JS_NewString(ctx, get_eng(ctx)->dom().get_input_value(js_to_u32(ctx, argv[0])).c_str());
}

JSValue host_set_value(JSContext* ctx, JSValueConst, int argc, JSValueConst* argv) {
  if (argc < 2) return JS_UNDEFINED;
  auto* e = get_eng(ctx);
  e->dom().set_input_value(js_to_u32(ctx, argv[0]), js_to_std(ctx, argv[1]));
  e->mark_dom_mutated();
  return JS_UNDEFINED;
}

JSValue host_get_checked(JSContext* ctx, JSValueConst, int argc, JSValueConst* argv) {
  if (argc < 1) return JS_FALSE;
  return JS_NewBool(ctx, get_eng(ctx)->dom().get_input_checked(js_to_u32(ctx, argv[0])));
}

JSValue host_set_checked(JSContext* ctx, JSValueConst, int argc, JSValueConst* argv) {
  if (argc < 2) return JS_UNDEFINED;
  auto* e = get_eng(ctx);
  e->dom().set_input_checked(js_to_u32(ctx, argv[0]), JS_ToBool(ctx, argv[1]) > 0);
  e->mark_dom_mutated();
  return JS_UNDEFINED;
}

JSValue host_computed_style(JSContext* ctx, JSValueConst, int argc, JSValueConst* argv) {
  JSValue obj = JS_NewObject(ctx);
  if (argc < 1) return obj;
  auto* e = get_eng(ctx);
  uint32_t id = js_to_u32(ctx, argv[0]);
  ComputedStyle cs = e->style().compute(e->dom(), id);
  JS_SetPropertyStr(ctx, obj, "display", JS_NewString(ctx, cs.display.c_str()));
  JS_SetPropertyStr(ctx, obj, "visibility", JS_NewString(ctx, cs.visibility.c_str()));
  JS_SetPropertyStr(ctx, obj, "opacity", JS_NewFloat64(ctx, cs.opacity));
  JS_SetPropertyStr(ctx, obj, "pointerEvents", JS_NewString(ctx, cs.pointer_events.c_str()));
  JS_SetPropertyStr(ctx, obj, "position", JS_NewString(ctx, cs.position.c_str()));
  JS_SetPropertyStr(ctx, obj, "zIndex", JS_NewString(ctx, cs.has_z_index ? std::to_string(cs.z_index).c_str() : "auto"));
  JS_SetPropertyStr(ctx, obj, "hidden", JS_NewBool(ctx, e->style().is_hidden(e->dom(), id)));
  if (cs.has_fg_color) {
    char cbuf[16];
    std::snprintf(cbuf, sizeof(cbuf), "#%06x", cs.fg_color_rgb & 0xFFFFFFu);
    JS_SetPropertyStr(ctx, obj, "color", JS_NewString(ctx, cbuf));
  }
  if (cs.has_bg_color && !cs.bg_transparent) {
    char cbuf[16];
    std::snprintf(cbuf, sizeof(cbuf), "#%06x", cs.bg_color_rgb & 0xFFFFFFu);
    JS_SetPropertyStr(ctx, obj, "backgroundColor", JS_NewString(ctx, cbuf));
  }
  return obj;
}

JSValue host_inner_text(JSContext* ctx, JSValueConst, int argc, JSValueConst* argv) {
  if (argc < 1) return JS_NewString(ctx, "");
  auto* e = get_eng(ctx);
  const std::string text = e->style().inner_text(e->dom(), js_to_u32(ctx, argv[0]));
  return JS_NewStringLen(ctx, text.data(), text.size());
}

bool read_bytes_arg(JSContext* ctx, JSValueConst val, const uint8_t*& ptr, size_t& len, std::vector<uint8_t>& tmp_copy) {
  ptr = nullptr;
  len = 0;
  if (uint8_t* ab = JS_GetArrayBuffer(ctx, &len, val)) {
    ptr = ab;
    return true;
  }
  JS_FreeValue(ctx, JS_GetException(ctx));  // left set, it would be thrown by unrelated code
  size_t byte_off = 0, byte_len = 0, bpe = 0;
  JSValue buf = JS_GetTypedArrayBuffer(ctx, val, &byte_off, &byte_len, &bpe);
  if (!JS_IsException(buf)) {
    size_t total = 0;
    uint8_t* raw = JS_GetArrayBuffer(ctx, &total, buf);
    if (raw && byte_off + byte_len <= total) {
      tmp_copy.assign(raw + byte_off, raw + byte_off + byte_len);
      ptr = tmp_copy.data();
      len = tmp_copy.size();
      JS_FreeValue(ctx, buf);
      return true;
    }
    JS_FreeValue(ctx, buf);
  } else {
    JS_FreeValue(ctx, JS_GetException(ctx));
  }
  return false;
}

// A request body may be text or bytes.
std::string js_body(JSContext* ctx, JSValueConst val) {
  if (JS_IsString(val)) return js_to_std(ctx, val);
  const uint8_t* ptr = nullptr;
  size_t len = 0;
  std::vector<uint8_t> tmp;
  if (!JS_IsObject(val) || !read_bytes_arg(ctx, val, ptr, len, tmp)) return {};
  return std::string(reinterpret_cast<const char*>(ptr), len);
}

// Text when it is valid UTF-8, so that ordinary responses are not copied twice; bytes otherwise.
JSValue js_response_body(JSContext* ctx, const std::string& body) {
  if (is_valid_utf8(body)) return JS_NewStringLen(ctx, body.data(), body.size());
  return JS_NewArrayBufferCopy(ctx, reinterpret_cast<const uint8_t*>(body.data()), body.size());
}

JSValue host_utf8_encode(JSContext* ctx, JSValueConst, int argc, JSValueConst* argv) {
  const std::string s = argc > 0 ? js_to_std(ctx, argv[0]) : std::string();
  return JS_NewArrayBufferCopy(ctx, reinterpret_cast<const uint8_t*>(s.data()), s.size());
}

JSValue host_utf8_decode(JSContext* ctx, JSValueConst, int argc, JSValueConst* argv) {
  const std::string s = argc > 0 ? js_body(ctx, argv[0]) : std::string();
  return JS_NewStringLen(ctx, s.data(), s.size());
}

JSValue host_layout_rect(JSContext* ctx, JSValueConst, int argc, JSValueConst* argv) {
  JSValue obj = JS_NewObject(ctx);
  auto* e = get_eng(ctx);
  uint32_t id = argc >= 1 ? js_to_u32(ctx, argv[0]) : 0;
  LayoutRect r = e->layout().rect_for(e->dom(), e->style(), id, /*allow_stale=*/true);
  JS_SetPropertyStr(ctx, obj, "x", JS_NewFloat64(ctx, r.x));
  JS_SetPropertyStr(ctx, obj, "y", JS_NewFloat64(ctx, r.y));
  JS_SetPropertyStr(ctx, obj, "left", JS_NewFloat64(ctx, r.x));
  JS_SetPropertyStr(ctx, obj, "top", JS_NewFloat64(ctx, r.y));
  JS_SetPropertyStr(ctx, obj, "width", JS_NewFloat64(ctx, r.width));
  JS_SetPropertyStr(ctx, obj, "height", JS_NewFloat64(ctx, r.height));
  JS_SetPropertyStr(ctx, obj, "right", JS_NewFloat64(ctx, r.x + r.width));
  JS_SetPropertyStr(ctx, obj, "bottom", JS_NewFloat64(ctx, r.y + r.height));
  JS_SetPropertyStr(ctx, obj, "scrollWidth", JS_NewFloat64(ctx, r.scroll_width));
  JS_SetPropertyStr(ctx, obj, "scrollHeight", JS_NewFloat64(ctx, r.scroll_height));
  JS_SetPropertyStr(ctx, obj, "offsetParentId", JS_NewUint32(ctx, r.offset_parent_id));
  JS_SetPropertyStr(ctx, obj, "visible", JS_NewBool(ctx, r.visible));
  return obj;
}

JSValue host_element_from_point(JSContext* ctx, JSValueConst, int argc, JSValueConst* argv) {
  if (argc < 2) return JS_NewUint32(ctx, 0);
  double x = 0, y = 0;
  JS_ToFloat64(ctx, &x, argv[0]);
  JS_ToFloat64(ctx, &y, argv[1]);
  auto* e = get_eng(ctx);
  return JS_NewUint32(ctx, e->layout().element_from_point(e->dom(), e->style(),
                                                          static_cast<float>(x), static_cast<float>(y)));
}

JSValue host_set_scroll(JSContext* ctx, JSValueConst, int argc, JSValueConst* argv) {
  if (argc < 2) return JS_UNDEFINED;
  double x = 0, y = 0;
  JS_ToFloat64(ctx, &x, argv[0]);
  JS_ToFloat64(ctx, &y, argv[1]);
  get_eng(ctx)->scroll_to(static_cast<float>(x), static_cast<float>(y));
  return JS_UNDEFINED;
}

JSValue host_page_height(JSContext* ctx, JSValueConst, int, JSValueConst*) {
  auto* e = get_eng(ctx);
  return JS_NewFloat64(ctx, e->layout().page_height(e->dom(), e->style()));
}

JSValue host_viewport(JSContext* ctx, JSValueConst, int argc, JSValueConst* argv) {
  const LayoutEngine& layout = get_eng(ctx)->layout();
  const bool height = argc >= 1 && JS_ToBool(ctx, argv[0]) > 0;
  return JS_NewFloat64(ctx, height ? layout.viewport_h() : layout.viewport_w());
}

JSValue host_ws_open(JSContext* ctx, JSValueConst, int argc, JSValueConst* argv) {
  JSValue res = JS_NewObject(ctx);
  if (argc < 1) {
    JS_SetPropertyStr(ctx, res, "id", JS_NewUint32(ctx, 0));
    JS_SetPropertyStr(ctx, res, "error", JS_NewString(ctx, "missing URL"));
    return res;
  }
  std::string err;
  uint32_t id = get_eng(ctx)->open_websocket(js_to_std(ctx, argv[0]), &err);
  JS_SetPropertyStr(ctx, res, "id", JS_NewUint32(ctx, id));
  if (!err.empty()) JS_SetPropertyStr(ctx, res, "error", JS_NewString(ctx, err.c_str()));
  return res;
}

JSValue host_ws_send(JSContext* ctx, JSValueConst, int argc, JSValueConst* argv) {
  if (argc < 2) return JS_NewString(ctx, "missing args");
  uint32_t ws_id = js_to_u32(ctx, argv[0]);
  bool is_bin = argc >= 3 && JS_ToBool(ctx, argv[2]) > 0;
  std::string payload;
  if (is_bin) {
    const uint8_t* ptr = nullptr;
    size_t len = 0;
    std::vector<uint8_t> tmp;
    if (read_bytes_arg(ctx, argv[1], ptr, len, tmp) && ptr) {
      payload.assign(reinterpret_cast<const char*>(ptr), len);
    }
  } else {
    payload = js_to_std(ctx, argv[1]);
  }
  std::string err;
  if (!get_eng(ctx)->send_websocket(ws_id, payload, is_bin, &err)) {
    return JS_NewString(ctx, err.c_str());
  }
  return JS_NULL;
}

JSValue host_ws_poll(JSContext* ctx, JSValueConst, int, JSValueConst*) {
  get_eng(ctx)->poll_websockets();
  return JS_UNDEFINED;
}

JSValue host_ws_close(JSContext* ctx, JSValueConst, int argc, JSValueConst* argv) {
  if (argc < 1) return JS_UNDEFINED;
  uint32_t ws_id = js_to_u32(ctx, argv[0]);
  int code = argc >= 2 ? static_cast<int>(js_to_u32(ctx, argv[1])) : 1000;
  std::string reason = argc >= 3 ? js_to_std(ctx, argv[2]) : std::string{};
  get_eng(ctx)->close_websocket(ws_id, code, reason);
  return JS_UNDEFINED;
}

JSValue host_wasm_validate(JSContext* ctx, JSValueConst, int argc, JSValueConst* argv) {
  if (argc < 1) return JS_NewBool(ctx, false);
  const uint8_t* ptr = nullptr;
  size_t len = 0;
  std::vector<uint8_t> tmp;
  if (!read_bytes_arg(ctx, argv[0], ptr, len, tmp)) return JS_NewBool(ctx, false);
  return JS_NewBool(ctx, WasmInstance::validate(ptr, len, nullptr));
}

JSValue host_wasm_instantiate(JSContext* ctx, JSValueConst, int argc, JSValueConst* argv) {
  JSValue out = JS_NewObject(ctx);
  if (argc < 1) {
    JS_SetPropertyStr(ctx, out, "error", JS_NewString(ctx, "missing wasm bytes"));
    return out;
  }
  const uint8_t* ptr = nullptr;
  size_t len = 0;
  std::vector<uint8_t> tmp;
  if (!read_bytes_arg(ctx, argv[0], ptr, len, tmp)) {
    JS_SetPropertyStr(ctx, out, "error", JS_NewString(ctx, "expected ArrayBuffer or TypedArray"));
    return out;
  }
  auto* e = get_eng(ctx);
  uint32_t inst_id = e->next_wasm_id();
  JsEngine::WasmSlot slot;
  std::unordered_map<std::string, WasmHostFunc> hfuncs;
  std::unordered_map<std::string, WasmValue> hglobals;

  if (argc >= 2 && JS_IsObject(argv[1])) {
    JSPropertyEnum* ptab = nullptr;
    uint32_t plen = 0;
    if (JS_GetOwnPropertyNames(ctx, &ptab, &plen, argv[1], JS_GPN_STRING_MASK | JS_GPN_ENUM_ONLY) == 0) {
      for (uint32_t i = 0; i < plen; ++i) {
        const char* kstr = JS_AtomToCString(ctx, ptab[i].atom);
        if (!kstr) continue;
        std::string key(kstr);
        JS_FreeCString(ctx, kstr);
        JSValue fn = JS_GetProperty(ctx, argv[1], ptab[i].atom);
        if (JS_IsFunction(ctx, fn)) {
          slot.js_imports[key] = fn;  // owned, freed in free_wasm_slot
          hfuncs[key] = [ctx, e, inst_id, key](const std::vector<WasmValue>& args,
                                               std::vector<WasmValue>& results,
                                               std::string* err) -> bool {
            auto& slots = e->wasm_slots();
            auto sit = slots.find(inst_id);
            if (sit == slots.end()) { if (err) *err = "wasm instance freed"; return false; }
            auto fit = sit->second.js_imports.find(key);
            if (fit == sit->second.js_imports.end()) { if (err) *err = "missing js import"; return false; }
            std::vector<JSValue> jargs;
            jargs.reserve(args.size());
            for (const auto& a : args) {
              if (a.type == WasmValue::Type::I32) jargs.push_back(JS_NewInt32(ctx, a.v.i32));
              else if (a.type == WasmValue::Type::I64) jargs.push_back(JS_NewInt64(ctx, a.v.i64));
              else if (a.type == WasmValue::Type::F32) jargs.push_back(JS_NewFloat64(ctx, a.v.f32));
              else jargs.push_back(JS_NewFloat64(ctx, a.v.f64));
            }
            JSValue r = JS_Call(ctx, fit->second, JS_UNDEFINED,
                                static_cast<int>(jargs.size()), jargs.data());
            for (auto& ja : jargs) JS_FreeValue(ctx, ja);
            if (JS_IsException(r)) {
              if (err) *err = "wasm host import threw";
              JS_FreeValue(ctx, JS_GetException(ctx));
              return false;
            }
            if (!JS_IsUndefined(r)) {
              double dv = 0;
              JS_ToFloat64(ctx, &dv, r);
              results.push_back(WasmValue::make_i32(static_cast<int32_t>(dv)));
            }
            JS_FreeValue(ctx, r);
            return true;
          };
        } else {
          double dv = 0;
          JS_ToFloat64(ctx, &dv, fn);
          hglobals[key] = WasmValue::make_i32(static_cast<int32_t>(dv));
          JS_FreeValue(ctx, fn);
        }
      }
      JS_FreePropertyEnum(ctx, ptab, plen);
    }
  }

  std::string err;
  auto inst = WasmInstance::instantiate(ptr, len, hfuncs, hglobals, nullptr, &err);
  if (!inst) {
    for (auto& [k, fn] : slot.js_imports) JS_FreeValue(ctx, fn);
    JS_SetPropertyStr(ctx, out, "error", JS_NewString(ctx, err.c_str()));
    return out;
  }

  JSValue exps = JS_NewArray(ctx);
  uint32_t ei = 0;
  for (const auto& x : inst->exports()) {
    JSValue xo = JS_NewObject(ctx);
    JS_SetPropertyStr(ctx, xo, "name", JS_NewString(ctx, x.name.c_str()));
    JS_SetPropertyStr(ctx, xo, "kind", JS_NewUint32(ctx, x.kind));
    JS_SetPropertyUint32(ctx, exps, ei++, xo);
  }
  slot.inst = std::move(inst);
  e->wasm_slots()[inst_id] = std::move(slot);

  JS_SetPropertyStr(ctx, out, "id", JS_NewUint32(ctx, inst_id));
  JS_SetPropertyStr(ctx, out, "exports", exps);
  return out;
}

JSValue host_wasm_call(JSContext* ctx, JSValueConst, int argc, JSValueConst* argv) {
  if (argc < 2) return JS_ThrowTypeError(ctx, "wasm call missing args");
  auto* e = get_eng(ctx);
  uint32_t inst_id = js_to_u32(ctx, argv[0]);
  std::string fname = js_to_std(ctx, argv[1]);
  auto it = e->wasm_slots().find(inst_id);
  if (it == e->wasm_slots().end() || !it->second.inst) {
    return JS_ThrowTypeError(ctx, "wasm instance not found");
  }
  WasmInstance::FuncType ft;
  if (!it->second.inst->get_exported_func_type(fname, ft)) {
    return JS_ThrowTypeError(ctx, "wasm export not found");
  }
  std::vector<WasmValue> args;
  if (argc >= 3 && JS_IsArray(argv[2])) {
    for (size_t i = 0; i < ft.params.size(); ++i) {
      JSValue av = JS_GetPropertyUint32(ctx, argv[2], static_cast<uint32_t>(i));
      if (ft.params[i] == WasmValue::Type::V128) {
        std::array<uint8_t, 16> bytes{};
        const uint8_t* ptr = nullptr;
        size_t blen = 0;
        std::vector<uint8_t> tmp;
        if (read_bytes_arg(ctx, av, ptr, blen, tmp) && ptr) {
          std::copy_n(ptr, std::min<size_t>(16, blen), bytes.begin());
        }
        JS_FreeValue(ctx, av);
        args.push_back(WasmValue::make_v128(bytes));
      } else {
        double dv = 0;
        JS_ToFloat64(ctx, &dv, av);
        JS_FreeValue(ctx, av);
        switch (ft.params[i]) {
          case WasmValue::Type::I32: args.push_back(WasmValue::make_i32(static_cast<int32_t>(dv))); break;
          case WasmValue::Type::I64: args.push_back(WasmValue::make_i64(static_cast<int64_t>(dv))); break;
          case WasmValue::Type::F32: args.push_back(WasmValue::make_f32(static_cast<float>(dv))); break;
          case WasmValue::Type::F64: args.push_back(WasmValue::make_f64(dv)); break;
          case WasmValue::Type::V128: break;
        }
      }
    }
  }
  std::vector<WasmValue> results;
  std::string err;
  if (!it->second.inst->call(fname, args, results, &err)) {
    return JS_ThrowInternalError(ctx, "%s", err.c_str());
  }
  if (results.empty()) return JS_UNDEFINED;
  const WasmValue& rv = results[0];
  switch (rv.type) {
    case WasmValue::Type::I32: return JS_NewInt32(ctx, rv.v.i32);
    case WasmValue::Type::I64: return JS_NewInt64(ctx, rv.v.i64);
    case WasmValue::Type::F32: return JS_NewFloat64(ctx, rv.v.f32);
    case WasmValue::Type::F64: return JS_NewFloat64(ctx, rv.v.f64);
    case WasmValue::Type::V128: return JS_NewArrayBufferCopy(ctx, rv.v128.data(), rv.v128.size());
  }
  return JS_UNDEFINED;
}

JSValue host_wasm_mem_read(JSContext* ctx, JSValueConst, int argc, JSValueConst* argv) {
  if (argc < 1) return JS_NewArrayBufferCopy(ctx, nullptr, 0);
  auto* e = get_eng(ctx);
  auto it = e->wasm_slots().find(js_to_u32(ctx, argv[0]));
  if (it == e->wasm_slots().end() || !it->second.inst) {
    return JS_NewArrayBufferCopy(ctx, nullptr, 0);
  }
  const auto& m = it->second.inst->memory();
  return JS_NewArrayBufferCopy(ctx, m.data(), m.size());
}

JSValue host_wasm_mem_write(JSContext* ctx, JSValueConst, int argc, JSValueConst* argv) {
  if (argc < 2) return JS_UNDEFINED;
  auto* e = get_eng(ctx);
  auto it = e->wasm_slots().find(js_to_u32(ctx, argv[0]));
  if (it == e->wasm_slots().end() || !it->second.inst) return JS_UNDEFINED;
  const uint8_t* ptr = nullptr;
  size_t len = 0;
  std::vector<uint8_t> tmp;
  if (!read_bytes_arg(ctx, argv[1], ptr, len, tmp)) return JS_UNDEFINED;
  size_t off = argc >= 3 ? static_cast<size_t>(js_to_u32(ctx, argv[2])) : 0;
  auto& m = it->second.inst->memory();
  if (off <= m.size() && len <= m.size() - off && len > 0) {
    std::memcpy(m.data() + off, ptr, len);
  }
  return JS_UNDEFINED;
}

JSValue host_wasm_mem_grow(JSContext* ctx, JSValueConst, int argc, JSValueConst* argv) {
  if (argc < 2) return JS_NewInt32(ctx, -1);
  auto* e = get_eng(ctx);
  auto it = e->wasm_slots().find(js_to_u32(ctx, argv[0]));
  if (it == e->wasm_slots().end() || !it->second.inst) return JS_NewInt32(ctx, -1);
  return JS_NewInt32(ctx, it->second.inst->grow_memory(js_to_u32(ctx, argv[1])));
}

JSValue host_wasm_free(JSContext* ctx, JSValueConst, int argc, JSValueConst* argv) {
  if (argc >= 1) get_eng(ctx)->free_wasm_slot(js_to_u32(ctx, argv[0]));
  return JS_UNDEFINED;
}

const EVP_MD* resolve_evp_md(std::string_view algo) {
  std::string up;
  up.reserve(algo.size());
  for (unsigned char c : algo) up.push_back(static_cast<char>(std::toupper(c)));
  if (up == "SHA-1" || up == "SHA1") return EVP_sha1();
  if (up == "SHA-256" || up == "SHA256") return EVP_sha256();
  if (up == "SHA-384" || up == "SHA384") return EVP_sha384();
  if (up == "SHA-512" || up == "SHA512") return EVP_sha512();
  return nullptr;
}

JSValue host_subtle_digest(JSContext* ctx, JSValueConst, int argc, JSValueConst* argv) {
  if (argc < 2) return JS_ThrowTypeError(ctx, "subtle.digest missing args");
  const EVP_MD* md = resolve_evp_md(js_to_std(ctx, argv[0]));
  if (!md) return JS_ThrowTypeError(ctx, "unsupported digest algorithm");
  const uint8_t* ptr = nullptr;
  size_t len = 0;
  std::vector<uint8_t> tmp;
  if (!read_bytes_arg(ctx, argv[1], ptr, len, tmp)) {
    return JS_ThrowTypeError(ctx, "expected ArrayBuffer or TypedArray");
  }
  unsigned char out[EVP_MAX_MD_SIZE];
  unsigned int out_len = 0;
  if (EVP_Digest(ptr, len, out, &out_len, md, nullptr) != 1) {
    return JS_ThrowInternalError(ctx, "EVP_Digest failed");
  }
  return JS_NewArrayBufferCopy(ctx, out, out_len);
}

JSValue host_subtle_hmac(JSContext* ctx, JSValueConst, int argc, JSValueConst* argv) {
  if (argc < 3) return JS_ThrowTypeError(ctx, "subtle.hmac missing args");
  const EVP_MD* md = resolve_evp_md(js_to_std(ctx, argv[0]));
  if (!md) return JS_ThrowTypeError(ctx, "unsupported HMAC hash");
  const uint8_t *kp = nullptr, *dp = nullptr;
  size_t klen = 0, dlen = 0;
  std::vector<uint8_t> ktmp, dtmp;
  if (!read_bytes_arg(ctx, argv[1], kp, klen, ktmp) ||
      !read_bytes_arg(ctx, argv[2], dp, dlen, dtmp)) {
    return JS_ThrowTypeError(ctx, "expected ArrayBuffer or TypedArray");
  }
  unsigned char out[EVP_MAX_MD_SIZE];
  unsigned int out_len = 0;
  if (!HMAC(md, kp, static_cast<int>(klen), dp, dlen, out, &out_len)) {
    return JS_ThrowInternalError(ctx, "HMAC failed");
  }
  return JS_NewArrayBufferCopy(ctx, out, out_len);
}

JSValue host_subtle_aes_gcm(JSContext* ctx, JSValueConst, int argc, JSValueConst* argv) {
  if (argc < 4) return JS_ThrowTypeError(ctx, "subtle.aes_gcm missing args");
  bool encrypt = JS_ToBool(ctx, argv[0]) > 0;
  const uint8_t *kp = nullptr, *ivp = nullptr, *dp = nullptr;
  size_t klen = 0, ivlen = 0, dlen = 0;
  std::vector<uint8_t> ktmp, ivtmp, dtmp;
  if (!read_bytes_arg(ctx, argv[1], kp, klen, ktmp) ||
      !read_bytes_arg(ctx, argv[2], ivp, ivlen, ivtmp) ||
      !read_bytes_arg(ctx, argv[3], dp, dlen, dtmp)) {
    return JS_ThrowTypeError(ctx, "expected ArrayBuffer or TypedArray");
  }
  const EVP_CIPHER* ciph = nullptr;
  if (klen == 16) ciph = EVP_aes_128_gcm();
  else if (klen == 24) ciph = EVP_aes_192_gcm();
  else if (klen == 32) ciph = EVP_aes_256_gcm();
  else return JS_ThrowTypeError(ctx, "AES-GCM key must be 16, 24, or 32 bytes");
  size_t tag_len = (argc >= 6 && !JS_IsUndefined(argv[5])) ? static_cast<size_t>(js_to_u32(ctx, argv[5])) : 16;
  if (tag_len < 4 || tag_len > 16) tag_len = 16;

  EVP_CIPHER_CTX* cctx = EVP_CIPHER_CTX_new();
  if (!cctx) return JS_ThrowInternalError(ctx, "EVP_CIPHER_CTX_new failed");
  bool ok = false;
  std::vector<uint8_t> out;
  int len = 0, flen = 0;
  if (encrypt) {
    out.resize(dlen + tag_len);
    ok = (EVP_EncryptInit_ex(cctx, ciph, nullptr, nullptr, nullptr) == 1 &&
          EVP_CIPHER_CTX_ctrl(cctx, EVP_CTRL_GCM_SET_IVLEN, static_cast<int>(ivlen), nullptr) == 1 &&
          EVP_EncryptInit_ex(cctx, nullptr, nullptr, kp, ivp) == 1 &&
          EVP_EncryptUpdate(cctx, out.data(), &len, dp, static_cast<int>(dlen)) == 1 &&
          EVP_EncryptFinal_ex(cctx, out.data() + len, &flen) == 1 &&
          EVP_CIPHER_CTX_ctrl(cctx, EVP_CTRL_GCM_GET_TAG, static_cast<int>(tag_len), out.data() + len + flen) == 1);
    if (ok) out.resize(static_cast<size_t>(len + flen) + tag_len);
  } else {
    if (dlen < tag_len) {
      EVP_CIPHER_CTX_free(cctx);
      return JS_ThrowInternalError(ctx, "AES-GCM ciphertext shorter than tag");
    }
    size_t ct_len = dlen - tag_len;
    out.resize(ct_len);
    unsigned char tag[16];
    std::memcpy(tag, dp + ct_len, tag_len);
    ok = (EVP_DecryptInit_ex(cctx, ciph, nullptr, nullptr, nullptr) == 1 &&
          EVP_CIPHER_CTX_ctrl(cctx, EVP_CTRL_GCM_SET_IVLEN, static_cast<int>(ivlen), nullptr) == 1 &&
          EVP_DecryptInit_ex(cctx, nullptr, nullptr, kp, ivp) == 1 &&
          EVP_DecryptUpdate(cctx, out.data(), &len, dp, static_cast<int>(ct_len)) == 1 &&
          EVP_CIPHER_CTX_ctrl(cctx, EVP_CTRL_GCM_SET_TAG, static_cast<int>(tag_len), tag) == 1 &&
          EVP_DecryptFinal_ex(cctx, out.data() + len, &flen) == 1);
    if (ok) out.resize(static_cast<size_t>(len + flen));
  }
  EVP_CIPHER_CTX_free(cctx);
  if (!ok) return JS_ThrowInternalError(ctx, encrypt ? "AES-GCM encrypt failed" : "AES-GCM decrypt/auth failed");
  return JS_NewArrayBufferCopy(ctx, out.data(), out.size());
}

JSValue host_doc_root_ids(JSContext* ctx, JSValueConst, int, JSValueConst*) {
  auto& dom = get_eng(ctx)->dom();
  JSValue obj = JS_NewObject(ctx);
  JS_SetPropertyStr(ctx, obj, "html", JS_NewUint32(ctx, dom.document_element()));
  JS_SetPropertyStr(ctx, obj, "head", JS_NewUint32(ctx, dom.head_element()));
  JS_SetPropertyStr(ctx, obj, "body", JS_NewUint32(ctx, dom.body_element()));
  return obj;
}

JSValue host_get_title(JSContext* ctx, JSValueConst, int, JSValueConst*) {
  return JS_NewString(ctx, get_eng(ctx)->dom().title().c_str());
}

JSValue host_set_title(JSContext* ctx, JSValueConst, int argc, JSValueConst* argv) {
  if (argc >= 1) get_eng(ctx)->dom().set_title(js_to_std(ctx, argv[0]));
  return JS_UNDEFINED;
}

JSValue host_get_cookie(JSContext* ctx, JSValueConst, int, JSValueConst*) {
  auto* e = get_eng(ctx);
  return JS_NewString(ctx, e->cookies().cookie_header_for(e->page_url(), false).c_str());
}

JSValue host_set_cookie(JSContext* ctx, JSValueConst, int argc, JSValueConst* argv) {
  if (argc >= 1) {
    auto* e = get_eng(ctx);
    e->cookies().set_from_header(e->page_url(), js_to_std(ctx, argv[0]));
  }
  return JS_UNDEFINED;
}

JSValue host_get_location(JSContext* ctx, JSValueConst, int, JSValueConst*) {
  const auto& u = get_eng(ctx)->page_url();
  JSValue obj = JS_NewObject(ctx);
  JS_SetPropertyStr(ctx, obj, "href", JS_NewString(ctx, u.href.c_str()));
  JS_SetPropertyStr(ctx, obj, "origin", JS_NewString(ctx, u.origin.c_str()));
  JS_SetPropertyStr(ctx, obj, "protocol", JS_NewString(ctx, (u.scheme + ":").c_str()));
  JS_SetPropertyStr(ctx, obj, "host", JS_NewString(ctx, u.host_header().c_str()));
  JS_SetPropertyStr(ctx, obj, "hostname", JS_NewString(ctx, u.host.c_str()));
  JS_SetPropertyStr(ctx, obj, "pathname", JS_NewString(ctx, u.path.c_str()));
  JS_SetPropertyStr(ctx, obj, "search", JS_NewString(ctx, u.query.empty() ? "" : ("?" + u.query).c_str()));
  JS_SetPropertyStr(ctx, obj, "hash", JS_NewString(ctx, u.hash.empty() ? "" : ("#" + u.hash).c_str()));
  return obj;
}

JSValue host_navigate(JSContext* ctx, JSValueConst, int argc, JSValueConst* argv) {
  if (argc < 1) return JS_UNDEFINED;
  auto* e = get_eng(ctx);
  auto r = resolve_url(e->base_url(), js_to_std(ctx, argv[0]));
  if (r) e->request_navigation(r->href);
  return JS_UNDEFINED;
}

JSValue host_replace_url_state(JSContext* ctx, JSValueConst, int argc, JSValueConst* argv) {
  if (argc < 1) return JS_UNDEFINED;
  auto* e = get_eng(ctx);
  auto r = resolve_url(e->base_url(), js_to_std(ctx, argv[0]));
  // The page's URL decides its origin, cookies and what the agent is told, so it cannot leave the site.
  if (!r || r->origin != e->page_url().origin) return JS_FALSE;
  e->page_url() = *r;
  return JS_TRUE;
}

JSValue host_dialog(JSContext* ctx, JSValueConst, int argc, JSValueConst* argv) {
  std::string type = argc >= 1 ? js_to_std(ctx, argv[0]) : "alert";
  std::string msg = argc >= 2 ? js_to_std(ctx, argv[1]) : "";
  return JS_NewBool(ctx, get_eng(ctx)->push_dialog(type, msg));
}

JSValue host_open_popup(JSContext* ctx, JSValueConst, int argc, JSValueConst* argv) {
  if (argc < 1) return JS_NULL;
  auto* e = get_eng(ctx);
  auto r = resolve_url(e->base_url(), js_to_std(ctx, argv[0]));
  if (r) e->push_popup(r->href);
  return JS_NULL;
}

JSValue host_block_asset(JSContext* ctx, JSValueConst, int, JSValueConst*) {
  get_eng(ctx)->inc_blocked_assets();
  return JS_UNDEFINED;
}

JSValue host_mark_listener(JSContext* ctx, JSValueConst, int argc, JSValueConst* argv) {
  if (argc >= 1) get_eng(ctx)->register_listener_flag(js_to_u32(ctx, argv[0]));
  return JS_UNDEFINED;
}

JSValue host_console_log(JSContext* ctx, JSValueConst, int argc, JSValueConst* argv) {
  if (argc < 1) return JS_UNDEFINED;
  const std::string level = js_to_std(ctx, argv[0]);
  std::string line;
  for (int i = 1; i < argc; ++i) {
    if (i > 1) line.push_back(' ');
    line += js_to_std(ctx, argv[i]);
  }
  get_eng(ctx)->add_page_event(level, line);
  if (level == "warning") line.insert(0, "[warn] ");
  if (level == "error") line.insert(0, "[error] ");
  get_eng(ctx)->add_console_log(std::move(line));
  return JS_UNDEFINED;
}

JSValue host_set_focus(JSContext* ctx, JSValueConst, int argc, JSValueConst* argv) {
  if (argc >= 1) get_eng(ctx)->set_focused_node(js_to_u32(ctx, argv[0]));
  return JS_UNDEFINED;
}

JSValue host_document_rewritten(JSContext* ctx, JSValueConst, int, JSValueConst*) {
  get_eng(ctx)->add_page_event("rewritten", "");
  return JS_UNDEFINED;
}

JSValue host_storage_get(JSContext* ctx, JSValueConst, int argc, JSValueConst* argv) {
  if (argc < 2) return JS_NULL;
  bool session = argc >= 1 && JS_ToBool(ctx, argv[0]) > 0;
  auto key = js_to_std(ctx, argv[1]);
  std::optional<std::string> value;
  get_eng(ctx)->access_storage(session, [&](const auto& items) {
    if (auto it = items.find(key); it != items.end()) value = it->second;
  });
  return value ? JS_NewStringLen(ctx, value->data(), value->size()) : JS_NULL;
}

JSValue host_storage_keys(JSContext* ctx, JSValueConst, int argc, JSValueConst* argv) {
  JSValue keys = JS_NewArray(ctx);
  uint32_t i = 0;
  get_eng(ctx)->access_storage(argc >= 1 && JS_ToBool(ctx, argv[0]) > 0, [&](const auto& items) {
    for (const auto& [k, v] : items) JS_SetPropertyUint32(ctx, keys, i++, JS_NewStringLen(ctx, k.data(), k.size()));
  });
  return keys;
}

JSValue host_storage_set(JSContext* ctx, JSValueConst, int argc, JSValueConst* argv) {
  if (argc < 3) return JS_UNDEFINED;
  bool session = argc >= 1 && JS_ToBool(ctx, argv[0]) > 0;
  auto key = js_to_std(ctx, argv[1]);
  auto value = js_to_std(ctx, argv[2]);
  get_eng(ctx)->access_storage(session, [&](auto& items) { items[key] = std::move(value); });
  return JS_UNDEFINED;
}

JSValue host_storage_remove(JSContext* ctx, JSValueConst, int argc, JSValueConst* argv) {
  if (argc < 2) return JS_UNDEFINED;
  bool session = argc >= 1 && JS_ToBool(ctx, argv[0]) > 0;
  auto key = js_to_std(ctx, argv[1]);
  get_eng(ctx)->access_storage(session, [&](auto& items) { items.erase(key); });
  return JS_UNDEFINED;
}

JSValue host_storage_clear(JSContext* ctx, JSValueConst, int argc, JSValueConst* argv) {
  bool session = argc >= 1 && JS_ToBool(ctx, argv[0]) > 0;
  get_eng(ctx)->access_storage(session, [](auto& items) { items.clear(); });
  return JS_UNDEFINED;
}

// Headers page JavaScript may see: never Set-Cookie, and only CORS-exposed ones cross-origin.
JSValue js_visible_headers(JSContext* ctx, const HttpResponse& r, const ParsedUrl& page) {
  static constexpr std::string_view kSafe[] = {"cache-control", "content-language", "content-length",
                                               "content-type", "expires", "last-modified", "pragma"};
  auto lower = [](std::string t) {
    std::transform(t.begin(), t.end(), t.begin(),
                   [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    std::erase(t, ' ');
    return t;
  };
  JSValue hdrs = JS_NewObject(ctx);
  if (r.opaque) return hdrs;
  auto fu = parse_url(r.final_url);
  const bool cross_origin = fu && fu->origin != page.origin;
  const std::string exposed = "," + lower(r.get_header("access-control-expose-headers")) + ",";
  for (const auto& [k, v] : r.headers) {
    if (k == "set-cookie" || k == "set-cookie2") continue;
    if (cross_origin && std::find(std::begin(kSafe), std::end(kSafe), k) == std::end(kSafe) &&
        exposed.find("," + k + ",") == std::string::npos &&
        exposed.find(",*,") == std::string::npos) {
      continue;
    }
    JS_SetPropertyStr(ctx, hdrs, k.c_str(), JS_NewString(ctx, v.c_str()));
  }
  return hdrs;
}

JSValue host_fetch_async(JSContext* ctx, JSValueConst, int argc, JSValueConst* argv) {
  if (argc < 2) return JS_UNDEFINED;
  auto* e = get_eng(ctx);
  uint64_t req_id = 0;
  int64_t rid_i = 0;
  JS_ToInt64(ctx, &rid_i, argv[0]);
  req_id = static_cast<uint64_t>(rid_i);
  std::string raw_url = js_to_std(ctx, argv[1]);
  auto resolved = resolve_url(e->base_url(), raw_url);

  HttpRequest req;
  req.url = resolved ? resolved->href : raw_url;
  req.referer = e->page_url().href;
  req.initiator = e->page_url().href;
  req.mode = RequestMode::Cors;
  req.credentials = CredentialsMode::SameOrigin;
  req.accept = "*/*";
  std::string kind = "fetch";
  if (argc >= 3 && JS_IsObject(argv[2])) {
    JSValue m = JS_GetPropertyStr(ctx, argv[2], "method");
    if (JS_IsString(m)) req.method = js_to_std(ctx, m);
    JS_FreeValue(ctx, m);
    JSValue b = JS_GetPropertyStr(ctx, argv[2], "body");
    req.body = js_body(ctx, b);
    JS_FreeValue(ctx, b);
    JSValue kd = JS_GetPropertyStr(ctx, argv[2], "kind");
    if (JS_IsString(kd)) kind = js_to_std(ctx, kd);
    JS_FreeValue(ctx, kd);
    JSValue md = JS_GetPropertyStr(ctx, argv[2], "mode");
    if (JS_IsString(md)) {
      std::string mode = js_to_std(ctx, md);
      if (mode == "no-cors") req.mode = RequestMode::NoCors;
      else if (mode == "same-origin") req.mode = RequestMode::SameOrigin;
    }
    JS_FreeValue(ctx, md);
    JSValue cr = JS_GetPropertyStr(ctx, argv[2], "credentials");
    if (JS_IsString(cr)) {
      std::string cred = js_to_std(ctx, cr);
      if (cred == "include") req.credentials = CredentialsMode::Include;
      else if (cred == "omit") req.credentials = CredentialsMode::Omit;
    }
    JS_FreeValue(ctx, cr);
    JSValue h = JS_GetPropertyStr(ctx, argv[2], "headers");
    if (JS_IsObject(h)) {
      JSPropertyEnum* ptab = nullptr;
      uint32_t plen = 0;
      if (JS_GetOwnPropertyNames(ctx, &ptab, &plen, h, JS_GPN_STRING_MASK | JS_GPN_ENUM_ONLY) == 0) {
        for (uint32_t i = 0; i < plen; ++i) {
          const char* key = JS_AtomToCString(ctx, ptab[i].atom);
          JSValue val = JS_GetProperty(ctx, h, ptab[i].atom);
          if (key) {
            if (!is_forbidden_js_header(key)) req.headers.emplace_back(key, js_to_std(ctx, val));
            JS_FreeCString(ctx, key);
          }
          JS_FreeValue(ctx, val);
          JS_FreeAtom(ctx, ptab[i].atom);
        }
        js_free(ctx, ptab);
      }
    }
    JS_FreeValue(ctx, h);
  }
  e->enqueue_async_fetch(req_id, std::move(req), std::move(kind));
  return JS_UNDEFINED;
}

// (request id, url, script node, is module) -> false when the script will not be fetched
JSValue host_fetch_script(JSContext* ctx, JSValueConst, int argc, JSValueConst* argv) {
  if (argc < 4) return JS_FALSE;
  int64_t req_id = 0;
  JS_ToInt64(ctx, &req_id, argv[0]);
  return JS_NewBool(ctx, get_eng(ctx)->fetch_added_script(static_cast<uint64_t>(req_id), js_to_std(ctx, argv[1]),
                                                          js_to_u32(ctx, argv[2]), JS_ToBool(ctx, argv[3]) > 0));
}

// (script node, code, is module)
JSValue host_run_script(JSContext* ctx, JSValueConst, int argc, JSValueConst* argv) {
  if (argc < 3) return JS_UNDEFINED;
  get_eng(ctx)->run_added_inline_script(js_to_u32(ctx, argv[0]), js_to_std(ctx, argv[1]),
                                        JS_ToBool(ctx, argv[2]) > 0);
  return JS_UNDEFINED;
}

JSValue host_resolve_url(JSContext* ctx, JSValueConst, int argc, JSValueConst* argv) {
  auto* e = get_eng(ctx);
  std::string rel = argc >= 1 ? js_to_std(ctx, argv[0]) : "";
  std::string base = argc >= 2 && JS_IsString(argv[1]) ? js_to_std(ctx, argv[1]) : e->base_url();
  auto u = resolve_url(base, rel);
  if (!u) return JS_NULL;
  JSValue obj = JS_NewObject(ctx);
  JS_SetPropertyStr(ctx, obj, "href", JS_NewString(ctx, u->href.c_str()));
  JS_SetPropertyStr(ctx, obj, "origin", JS_NewString(ctx, u->origin.c_str()));
  JS_SetPropertyStr(ctx, obj, "protocol", JS_NewString(ctx, (u->scheme + ":").c_str()));
  JS_SetPropertyStr(ctx, obj, "host", JS_NewString(ctx, u->host_header().c_str()));
  JS_SetPropertyStr(ctx, obj, "hostname", JS_NewString(ctx, u->host.c_str()));
  JS_SetPropertyStr(ctx, obj, "port",
                    JS_NewString(ctx, u->has_explicit_port ? std::to_string(u->port).c_str() : ""));
  JS_SetPropertyStr(ctx, obj, "pathname", JS_NewString(ctx, u->path.c_str()));
  JS_SetPropertyStr(ctx, obj, "search", JS_NewString(ctx, u.has_value() && !u->query.empty() ? ("?" + u->query).c_str() : ""));
  JS_SetPropertyStr(ctx, obj, "hash", JS_NewString(ctx, u.has_value() && !u->hash.empty() ? ("#" + u->hash).c_str() : ""));
  return obj;
}

JSValue host_now_ms(JSContext* ctx, JSValueConst, int, JSValueConst*) {
  static const auto kT0 = std::chrono::steady_clock::now();
  double ms = std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - kT0).count();
  return JS_NewFloat64(ctx, ms);
}

JSValue host_random_bytes(JSContext* ctx, JSValueConst, int argc, JSValueConst* argv) {
  int n = argc >= 1 ? static_cast<int>(js_to_u32(ctx, argv[0])) : 16;
  n = std::clamp(n, 0, 1024);
  uint8_t buf[1024];
  if (n > 0 && RAND_bytes(buf, n) != 1) {
    uint64_t x = static_cast<uint64_t>(wall_now_ms()) ^ reinterpret_cast<uintptr_t>(ctx);
    for (int i = 0; i < n; ++i) {
      x ^= x << 13;
      x ^= x >> 7;
      x ^= x << 17;
      buf[i] = static_cast<uint8_t>(x & 0xFF);
    }
  }
  JSValue arr = JS_NewArray(ctx);
  for (int i = 0; i < n; ++i) {
    JS_SetPropertyUint32(ctx, arr, static_cast<uint32_t>(i), JS_NewUint32(ctx, buf[i]));
  }
  return arr;
}

JSValue host_get_attrs(JSContext* ctx, JSValueConst, int argc, JSValueConst* argv) {
  JSValue arr = JS_NewArray(ctx);
  if (argc < 1) return arr;
  const DomNode* n = get_eng(ctx)->dom().node(js_to_u32(ctx, argv[0]));
  if (!n) return arr;
  for (uint32_t i = 0; i < n->attrs.size(); ++i) {
    JSValue o = JS_NewObject(ctx);
    JS_SetPropertyStr(ctx, o, "name", JS_NewString(ctx, n->attrs[i].name.c_str()));
    JS_SetPropertyStr(ctx, o, "value", JS_NewString(ctx, n->attrs[i].value.c_str()));
    JS_SetPropertyUint32(ctx, arr, i, o);
  }
  return arr;
}

JSValue host_validate_field(JSContext* ctx, JSValueConst, int argc, JSValueConst* argv) {
  JSValue obj = JS_NewObject(ctx);
  FieldValidation v;
  if (argc >= 1) {
    v = FormEngine::validate_field(get_eng(ctx)->dom(), js_to_u32(ctx, argv[0]));
  }
  JS_SetPropertyStr(ctx, obj, "valid", JS_NewBool(ctx, v.valid));
  JS_SetPropertyStr(ctx, obj, "valueMissing", JS_NewBool(ctx, v.value_missing));
  JS_SetPropertyStr(ctx, obj, "typeMismatch", JS_NewBool(ctx, v.type_mismatch));
  JS_SetPropertyStr(ctx, obj, "patternMismatch", JS_NewBool(ctx, v.pattern_mismatch));
  JS_SetPropertyStr(ctx, obj, "tooShort", JS_NewBool(ctx, v.too_short));
  JS_SetPropertyStr(ctx, obj, "tooLong", JS_NewBool(ctx, v.too_long));
  JS_SetPropertyStr(ctx, obj, "rangeUnderflow", JS_NewBool(ctx, v.range_underflow));
  JS_SetPropertyStr(ctx, obj, "rangeOverflow", JS_NewBool(ctx, v.range_overflow));
  JS_SetPropertyStr(ctx, obj, "stepMismatch", JS_NewBool(ctx, v.step_mismatch));
  JS_SetPropertyStr(ctx, obj, "customError", JS_NewBool(ctx, v.custom_error));
  JS_SetPropertyStr(ctx, obj, "validationMessage", JS_NewString(ctx, v.message.c_str()));
  return obj;
}

JSValue host_set_custom_validity(JSContext* ctx, JSValueConst, int argc, JSValueConst* argv) {
  if (argc >= 2) {
    get_eng(ctx)->dom().set_custom_validity(js_to_u32(ctx, argv[0]), js_to_std(ctx, argv[1]));
  }
  return JS_UNDEFINED;
}

JSValue host_validate_form(JSContext* ctx, JSValueConst, int argc, JSValueConst* argv) {
  if (argc < 1) return JS_TRUE;
  auto r = FormEngine::validate_form(get_eng(ctx)->dom(), js_to_u32(ctx, argv[0]), true);
  return JS_NewBool(ctx, r.valid);
}

JSValue host_reset_form(JSContext* ctx, JSValueConst, int argc, JSValueConst* argv) {
  if (argc >= 1) {
    auto* e = get_eng(ctx);
    e->dom().reset_form_controls(js_to_u32(ctx, argv[0]));
    e->mark_dom_mutated();
  }
  return JS_UNDEFINED;
}

JSValue host_form_controls(JSContext* ctx, JSValueConst, int argc, JSValueConst* argv) {
  JSValue arr = JS_NewArray(ctx);
  if (argc < 1) return arr;
  auto ids = get_eng(ctx)->dom().collect_form_controls(js_to_u32(ctx, argv[0]));
  for (uint32_t i = 0; i < ids.size(); ++i) {
    JS_SetPropertyUint32(ctx, arr, i, JS_NewUint32(ctx, ids[i]));
  }
  return arr;
}

JSValue host_find_form(JSContext* ctx, JSValueConst, int argc, JSValueConst* argv) {
  if (argc < 1) return JS_NewUint32(ctx, 0);
  return JS_NewUint32(ctx, get_eng(ctx)->dom().find_ancestor_form(js_to_u32(ctx, argv[0])));
}

JSValue host_is_control_disabled(JSContext* ctx, JSValueConst, int argc, JSValueConst* argv) {
  if (argc < 1) return JS_FALSE;
  return JS_NewBool(ctx, get_eng(ctx)->dom().is_control_disabled(js_to_u32(ctx, argv[0])));
}

JSValue host_get_option_selected(JSContext* ctx, JSValueConst, int argc, JSValueConst* argv) {
  if (argc < 1) return JS_FALSE;
  return JS_NewBool(ctx, get_eng(ctx)->dom().get_option_selected(js_to_u32(ctx, argv[0])));
}

JSValue host_set_option_selected(JSContext* ctx, JSValueConst, int argc, JSValueConst* argv) {
  if (argc >= 2) {
    auto* e = get_eng(ctx);
    e->dom().set_option_selected(js_to_u32(ctx, argv[0]), JS_ToBool(ctx, argv[1]) > 0);
    e->mark_dom_mutated();
  }
  return JS_UNDEFINED;
}

JSValue host_request_form_submit(JSContext* ctx, JSValueConst, int argc, JSValueConst* argv) {
  if (argc >= 1) {
    uint32_t fid = js_to_u32(ctx, argv[0]);
    uint32_t sid = argc >= 2 ? js_to_u32(ctx, argv[1]) : 0;
    get_eng(ctx)->request_form_submit(fid, sid);
  }
  return JS_UNDEFINED;
}

JSValue host_xhr_sync(JSContext* ctx, JSValueConst, int argc, JSValueConst* argv) {
  JSValue res_obj = JS_NewObject(ctx);
  if (argc < 2) return res_obj;
  auto* e = get_eng(ctx);
  HttpRequest req;
  req.method = js_to_std(ctx, argv[0]);
  std::string raw_url = js_to_std(ctx, argv[1]);
  auto resolved = resolve_url(e->base_url(), raw_url);
  req.url = resolved ? resolved->href : raw_url;
  req.referer = e->page_url().href;
  req.initiator = e->page_url().href;
  req.mode = RequestMode::Cors;
  req.credentials = CredentialsMode::SameOrigin;
  req.accept = "*/*";
  if (argc >= 3) req.body = js_body(ctx, argv[2]);
  if (argc >= 4 && JS_IsObject(argv[3])) {
    JSPropertyEnum* ptab = nullptr;
    uint32_t plen = 0;
    if (JS_GetOwnPropertyNames(ctx, &ptab, &plen, argv[3], JS_GPN_STRING_MASK | JS_GPN_ENUM_ONLY) == 0) {
      for (uint32_t i = 0; i < plen; ++i) {
        const char* key = JS_AtomToCString(ctx, ptab[i].atom);
        JSValue val = JS_GetProperty(ctx, argv[3], ptab[i].atom);
        if (key) {
          if (!is_forbidden_js_header(key)) req.headers.emplace_back(key, js_to_std(ctx, val));
          JS_FreeCString(ctx, key);
        }
        JS_FreeValue(ctx, val);
        JS_FreeAtom(ctx, ptab[i].atom);
      }
      js_free(ctx, ptab);
    }
  }
  if (argc >= 5 && JS_ToBool(ctx, argv[4]) > 0) req.credentials = CredentialsMode::Include;
  HttpResponse r = e->execute_sync_xhr(std::move(req));
  JS_SetPropertyStr(ctx, res_obj, "ok_net", JS_NewBool(ctx, r.ok));
  JS_SetPropertyStr(ctx, res_obj, "status", JS_NewInt32(ctx, r.status_code));
  JS_SetPropertyStr(ctx, res_obj, "url", JS_NewString(ctx, r.final_url.c_str()));
  JS_SetPropertyStr(ctx, res_obj, "body", js_response_body(ctx, r.body));
  JS_SetPropertyStr(ctx, res_obj, "error", JS_NewString(ctx, r.error.c_str()));
  JS_SetPropertyStr(ctx, res_obj, "headers", js_visible_headers(ctx, r, e->page_url()));
  return res_obj;
}

JSValue host_load_ext(JSContext* ctx, JSValueConst, int argc, JSValueConst* argv) {
  if (argc < 1) return JS_FALSE;
  int32_t grp = 0;
  JS_ToInt32(ctx, &grp, argv[0]);
  return JS_NewBool(ctx, get_eng(ctx)->load_ext_group(ctx, grp));
}

JSValue host_template_content(JSContext* ctx, JSValueConst, int argc, JSValueConst* argv) {
  if (argc < 1) return JS_NewUint32(ctx, 0);
  return JS_NewUint32(ctx, get_eng(ctx)->dom().ensure_template_content(js_to_u32(ctx, argv[0])));
}

static float js_to_f(JSContext* ctx, JSValueConst val, float def = 0.0f) {
  double d = 0.0;
  if (JS_ToFloat64(ctx, &d, val) != 0 || !std::isfinite(d)) return def;
  return static_cast<float>(d);
}

static int js_to_i(JSContext* ctx, JSValueConst val, int def = 0) {
  int32_t v = def;
  if (JS_ToInt32(ctx, &v, val) != 0) return def;
  return static_cast<int>(v);
}

JSValue host_canvas_offscreen_id(JSContext* ctx, JSValueConst, int, JSValueConst*) {
  return JS_NewUint32(ctx, get_eng(ctx)->next_offscreen_canvas_id());
}

JSValue host_canvas_init(JSContext* ctx, JSValueConst, int argc, JSValueConst* argv) {
  if (argc < 4) return JS_FALSE;
  uint32_t id = js_to_u32(ctx, argv[0]);
  int w = js_to_i(ctx, argv[1], 300);
  int h = js_to_i(ctx, argv[2], 150);
  std::string t = js_to_std(ctx, argv[3]);
  auto* sc = get_eng(ctx)->canvas().ensure_canvas(id, w, h, t);
  return JS_NewBool(ctx, sc != nullptr);
}

JSValue host_canvas_resize(JSContext* ctx, JSValueConst, int argc, JSValueConst* argv) {
  if (argc >= 3) {
    get_eng(ctx)->canvas().resize_canvas(js_to_u32(ctx, argv[0]),
                                         js_to_i(ctx, argv[1], 300),
                                         js_to_i(ctx, argv[2], 150));
  }
  return JS_UNDEFINED;
}

JSValue host_canvas_2d(JSContext* ctx, JSValueConst, int argc, JSValueConst* argv) {
  if (argc < 2) return JS_UNDEFINED;
  uint32_t id = js_to_u32(ctx, argv[0]);
  std::string op = js_to_std(ctx, argv[1]);
  auto& ce = get_eng(ctx)->canvas();
  if (op == "style" && argc >= 7) {
    ce.op_set_style(id, js_to_std(ctx, argv[2]), js_to_std(ctx, argv[3]),
                    js_to_f(ctx, argv[4], 1.0f), js_to_f(ctx, argv[5], 1.0f),
                    js_to_f(ctx, argv[6], 10.0f));
    if (argc >= 8) ce.op_set_font_family(id, js_to_std(ctx, argv[7]));
    if (argc >= 9) ce.op_set_font_variation_settings(id, js_to_std(ctx, argv[8]));
  } else if (op == "fontVariationSettings" && argc >= 3) {
    ce.op_set_font_variation_settings(id, js_to_std(ctx, argv[2]));
  } else if (op == "clearRect" && argc >= 6) {
    ce.op_clear_rect(id, js_to_f(ctx, argv[2]), js_to_f(ctx, argv[3]),
                     js_to_f(ctx, argv[4]), js_to_f(ctx, argv[5]));
  } else if (op == "fillRect" && argc >= 6) {
    ce.op_fill_rect(id, js_to_f(ctx, argv[2]), js_to_f(ctx, argv[3]),
                    js_to_f(ctx, argv[4]), js_to_f(ctx, argv[5]));
  } else if (op == "strokeRect" && argc >= 6) {
    ce.op_stroke_rect(id, js_to_f(ctx, argv[2]), js_to_f(ctx, argv[3]),
                      js_to_f(ctx, argv[4]), js_to_f(ctx, argv[5]));
  } else if (op == "fillText" && argc >= 5) {
    ce.op_fill_text(id, js_to_std(ctx, argv[2]), js_to_f(ctx, argv[3]), js_to_f(ctx, argv[4]));
  } else if (op == "strokeText" && argc >= 5) {
    ce.op_stroke_text(id, js_to_std(ctx, argv[2]), js_to_f(ctx, argv[3]), js_to_f(ctx, argv[4]));
  } else if (op == "beginPath") {
    ce.op_begin_path(id);
  } else if (op == "moveTo" && argc >= 4) {
    ce.op_move_to(id, js_to_f(ctx, argv[2]), js_to_f(ctx, argv[3]));
  } else if (op == "lineTo" && argc >= 4) {
    ce.op_line_to(id, js_to_f(ctx, argv[2]), js_to_f(ctx, argv[3]));
  } else if (op == "rect" && argc >= 6) {
    ce.op_rect_path(id, js_to_f(ctx, argv[2]), js_to_f(ctx, argv[3]),
                    js_to_f(ctx, argv[4]), js_to_f(ctx, argv[5]));
  } else if (op == "arc" && argc >= 7) {
    bool ccw = argc >= 8 && JS_ToBool(ctx, argv[7]) > 0;
    ce.op_arc(id, js_to_f(ctx, argv[2]), js_to_f(ctx, argv[3]), js_to_f(ctx, argv[4]),
              js_to_f(ctx, argv[5]), js_to_f(ctx, argv[6]), ccw);
  } else if (op == "closePath") {
    ce.op_close_path(id);
  } else if (op == "fill") {
    ce.op_fill_path(id);
  } else if (op == "stroke") {
    ce.op_stroke_path(id);
  } else if (op == "save") {
    ce.op_save(id);
  } else if (op == "restore") {
    ce.op_restore(id);
  } else if (op == "translate" && argc >= 4) {
    ce.op_translate(id, js_to_f(ctx, argv[2]), js_to_f(ctx, argv[3]));
  } else if (op == "scale" && argc >= 4) {
    ce.op_scale(id, js_to_f(ctx, argv[2], 1.0f), js_to_f(ctx, argv[3], 1.0f));
  } else if (op == "rotate" && argc >= 3) {
    ce.op_rotate(id, js_to_f(ctx, argv[2]));
  } else if (op == "setTransform" && argc >= 8) {
    ce.op_set_transform(id, js_to_f(ctx, argv[2], 1.0f), js_to_f(ctx, argv[3]),
                        js_to_f(ctx, argv[4]), js_to_f(ctx, argv[5], 1.0f),
                        js_to_f(ctx, argv[6]), js_to_f(ctx, argv[7]));
  } else if (op == "resetTransform") {
    ce.op_set_transform(id, 1.0f, 0.0f, 0.0f, 1.0f, 0.0f, 0.0f);
  } else if (op == "quadraticCurveTo" && argc >= 6) {
    ce.op_quadratic_curve_to(id, js_to_f(ctx, argv[2]), js_to_f(ctx, argv[3]),
                             js_to_f(ctx, argv[4]), js_to_f(ctx, argv[5]));
  } else if (op == "bezierCurveTo" && argc >= 8) {
    ce.op_bezier_curve_to(id, js_to_f(ctx, argv[2]), js_to_f(ctx, argv[3]),
                          js_to_f(ctx, argv[4]), js_to_f(ctx, argv[5]),
                          js_to_f(ctx, argv[6]), js_to_f(ctx, argv[7]));
  } else if (op == "roundRect" && argc >= 7) {
    ce.op_round_rect(id, js_to_f(ctx, argv[2]), js_to_f(ctx, argv[3]),
                     js_to_f(ctx, argv[4]), js_to_f(ctx, argv[5]), js_to_f(ctx, argv[6]));
  } else if (op == "ellipse" && argc >= 9) {
    bool ccw = argc >= 10 && JS_ToBool(ctx, argv[9]) > 0;
    ce.op_ellipse(id, js_to_f(ctx, argv[2]), js_to_f(ctx, argv[3]),
                  js_to_f(ctx, argv[4]), js_to_f(ctx, argv[5]),
                  js_to_f(ctx, argv[6]), js_to_f(ctx, argv[7]), js_to_f(ctx, argv[8]), ccw);
  } else if (op == "clearGradient") {
    ce.op_clear_gradient(id);
  } else if (op == "setGradient" && argc >= 10) {
    CanvasGradientSpec gs;
    gs.active = true;
    gs.radial = JS_ToBool(ctx, argv[2]) > 0;
    gs.x0 = js_to_f(ctx, argv[3]); gs.y0 = js_to_f(ctx, argv[4]); gs.r0 = js_to_f(ctx, argv[5]);
    gs.x1 = js_to_f(ctx, argv[6]); gs.y1 = js_to_f(ctx, argv[7]); gs.r1 = js_to_f(ctx, argv[8]);
    uint32_t slen = 0;
    JSValue lenv = JS_GetPropertyStr(ctx, argv[9], "length");
    JS_ToUint32(ctx, &slen, lenv);
    JS_FreeValue(ctx, lenv);
    for (uint32_t i = 0; i < slen && i < 16; ++i) {
      JSValue st = JS_GetPropertyUint32(ctx, argv[9], i);
      JSValue ov = JS_GetPropertyUint32(ctx, st, 0);
      JSValue cv = JS_GetPropertyUint32(ctx, st, 1);
      gs.stops.emplace_back(js_to_f(ctx, ov), parse_css_color(js_to_std(ctx, cv)));
      JS_FreeValue(ctx, ov);
      JS_FreeValue(ctx, cv);
      JS_FreeValue(ctx, st);
    }
    ce.op_set_gradient(id, gs);
  } else if (op == "drawDataUrl" && argc >= 7) {
    bool ok = ce.op_draw_image_data_url(id, js_to_std(ctx, argv[2]),
                                        js_to_f(ctx, argv[3]), js_to_f(ctx, argv[4]),
                                        js_to_f(ctx, argv[5]), js_to_f(ctx, argv[6]));
    return JS_NewBool(ctx, ok);
  }
  return JS_UNDEFINED;
}

JSValue host_canvas_get_image_data(JSContext* ctx, JSValueConst, int argc, JSValueConst* argv) {
  if (argc < 5) return JS_NewArrayBufferCopy(ctx, nullptr, 0);
  auto px = get_eng(ctx)->canvas().get_image_data(
      js_to_u32(ctx, argv[0]), js_to_i(ctx, argv[1]), js_to_i(ctx, argv[2]),
      js_to_i(ctx, argv[3], 1), js_to_i(ctx, argv[4], 1));
  return JS_NewArrayBufferCopy(ctx, px.data(), px.size());
}

JSValue host_canvas_put_image_data(JSContext* ctx, JSValueConst, int argc, JSValueConst* argv) {
  if (argc < 6) return JS_UNDEFINED;
  const uint8_t* ptr = nullptr;
  size_t len = 0;
  std::vector<uint8_t> tmp;
  if (read_bytes_arg(ctx, argv[5], ptr, len, tmp) && ptr) {
    get_eng(ctx)->canvas().put_image_data(js_to_u32(ctx, argv[0]),
                                          js_to_i(ctx, argv[1]), js_to_i(ctx, argv[2]),
                                          js_to_i(ctx, argv[3]), js_to_i(ctx, argv[4]),
                                          ptr, len);
  }
  return JS_UNDEFINED;
}

JSValue host_canvas_to_data_url(JSContext* ctx, JSValueConst, int argc, JSValueConst* argv) {
  if (argc < 1) return JS_NewString(ctx, "data:image/png;base64,");
  uint32_t id = js_to_u32(ctx, argv[0]);
  auto& ce = get_eng(ctx)->canvas();
  if (!ce.find_canvas(id)) ce.ensure_canvas(id, 300, 150, "2d");
  std::string url = ce.to_data_url_png(id);
  return JS_NewString(ctx, url.c_str());
}

JSValue host_canvas_to_png_bytes(JSContext* ctx, JSValueConst, int argc, JSValueConst* argv) {
  if (argc < 1) return JS_NewArrayBufferCopy(ctx, nullptr, 0);
  uint32_t id = js_to_u32(ctx, argv[0]);
  auto& ce = get_eng(ctx)->canvas();
  if (!ce.find_canvas(id)) ce.ensure_canvas(id, 300, 150, "2d");
  std::string png = ce.to_png_bytes(id);
  return JS_NewArrayBufferCopy(ctx, reinterpret_cast<const uint8_t*>(png.data()), png.size());
}

JSValue host_webgl_op(JSContext* ctx, JSValueConst, int argc, JSValueConst* argv) {
  if (argc < 2) return JS_UNDEFINED;
  uint32_t id = js_to_u32(ctx, argv[0]);
  std::string op = js_to_std(ctx, argv[1]);
  auto& ce = get_eng(ctx)->canvas();
  if (op == "clearColor" && argc >= 6) {
    ce.webgl_clear_color(id, js_to_f(ctx, argv[2]), js_to_f(ctx, argv[3]),
                         js_to_f(ctx, argv[4]), js_to_f(ctx, argv[5], 1.0f));
  } else if (op == "clear" && argc >= 3) {
    ce.webgl_clear(id, js_to_u32(ctx, argv[2]));
  } else if (op == "viewport" && argc >= 6) {
    ce.webgl_viewport(id, js_to_i(ctx, argv[2]), js_to_i(ctx, argv[3]),
                      js_to_i(ctx, argv[4]), js_to_i(ctx, argv[5]));
  } else if (op == "shaderSource" && argc >= 4) {
    uint32_t stype = argc >= 5 ? js_to_u32(ctx, argv[4]) : 0u;
    ce.webgl_shader_source(id, js_to_u32(ctx, argv[2]), js_to_std(ctx, argv[3]), stype);
  } else if (op == "compileShader" && argc >= 3) {
    return JS_NewBool(ctx, ce.webgl_compile_shader(id, js_to_u32(ctx, argv[2])));
  } else if (op == "attachShader" && argc >= 4) {
    ce.webgl_attach_shader(id, js_to_u32(ctx, argv[2]), js_to_u32(ctx, argv[3]));
  } else if (op == "bindAttribLocation" && argc >= 5) {
    ce.webgl_bind_attrib_location(id, js_to_u32(ctx, argv[2]), js_to_i(ctx, argv[3]), js_to_std(ctx, argv[4]));
  } else if (op == "linkProgram" && argc >= 3) {
    ce.webgl_link_program(id, js_to_u32(ctx, argv[2]));
  } else if (op == "useProgram" && argc >= 3) {
    ce.webgl_use_program(id, js_to_u32(ctx, argv[2]));
  } else if (op == "activeTexture" && argc >= 3) {
    ce.webgl_active_texture(id, js_to_u32(ctx, argv[2]));
  } else if (op == "bindTexture" && argc >= 3) {
    ce.webgl_bind_texture(id, js_to_u32(ctx, argv[2]));
  } else if (op == "deleteTexture" && argc >= 3) {
    ce.webgl_delete_texture(id, js_to_u32(ctx, argv[2]));
  } else if (op == "bindFramebuffer" && argc >= 4) {
    ce.webgl_bind_framebuffer(id, js_to_u32(ctx, argv[2]), js_to_u32(ctx, argv[3]));
  } else if (op == "framebufferTexture2D" && argc >= 7) {
    ce.webgl_framebuffer_texture_2d(id, js_to_u32(ctx, argv[2]), js_to_u32(ctx, argv[3]),
                                    js_to_u32(ctx, argv[4]), js_to_u32(ctx, argv[5]),
                                    js_to_i(ctx, argv[6]));
  } else if (op == "deleteFramebuffer" && argc >= 3) {
    ce.webgl_delete_framebuffer(id, js_to_u32(ctx, argv[2]));
  } else if (op == "texImage2D" && argc >= 6) {
    const uint8_t* ptr = nullptr;
    size_t len = 0;
    std::vector<uint8_t> tmp;
    if (argc >= 6 && !JS_IsNull(argv[5]) && !JS_IsUndefined(argv[5])) {
      read_bytes_arg(ctx, argv[5], ptr, len, tmp);
    }
    ce.webgl_tex_image_2d(id, js_to_i(ctx, argv[2]), js_to_i(ctx, argv[3]), js_to_u32(ctx, argv[4]), ptr, len);
  } else if (op == "texParameteri" && argc >= 4) {
    ce.webgl_tex_param(id, js_to_u32(ctx, argv[2]), js_to_u32(ctx, argv[3]));
  } else if (op == "blend" && argc >= 3) {
    ce.webgl_set_blend(id, JS_ToBool(ctx, argv[2]) > 0);
  } else if (op == "blendFunc" && argc >= 4) {
    ce.webgl_blend_func(id, js_to_u32(ctx, argv[2]), js_to_u32(ctx, argv[3]));
  } else if (op == "cull" && argc >= 3) {
    ce.webgl_set_cull(id, JS_ToBool(ctx, argv[2]) > 0);
  } else if (op == "cullFace" && argc >= 3) {
    ce.webgl_cull_face(id, js_to_u32(ctx, argv[2]));
  } else if (op == "depthMask" && argc >= 3) {
    ce.webgl_depth_mask(id, JS_ToBool(ctx, argv[2]) > 0);
  } else if (op == "colorMask" && argc >= 6) {
    ce.webgl_color_mask(id, JS_ToBool(ctx, argv[2]) > 0, JS_ToBool(ctx, argv[3]) > 0,
                        JS_ToBool(ctx, argv[4]) > 0, JS_ToBool(ctx, argv[5]) > 0);
  } else if (op == "scissorEnable" && argc >= 3) {
    ce.webgl_set_scissor(id, JS_ToBool(ctx, argv[2]) > 0);
  } else if (op == "scissor" && argc >= 6) {
    ce.webgl_scissor(id, js_to_i(ctx, argv[2]), js_to_i(ctx, argv[3]),
                     js_to_i(ctx, argv[4]), js_to_i(ctx, argv[5]));
  } else if (op == "uniformInt" && argc >= 4) {
    ce.webgl_uniform_int(id, js_to_std(ctx, argv[2]), js_to_i(ctx, argv[3]));
  } else if (op == "bindBuffer" && argc >= 4) {
    ce.webgl_bind_buffer(id, js_to_u32(ctx, argv[2]), js_to_u32(ctx, argv[3]));
  } else if (op == "bufferData" && argc >= 4) {
    const uint8_t* ptr = nullptr;
    size_t len = 0;
    std::vector<uint8_t> tmp;
    if (JS_IsNumber(argv[3])) {
      ce.webgl_buffer_data(id, js_to_u32(ctx, argv[2]),
                           static_cast<size_t>(std::max(0, js_to_i(ctx, argv[3]))));
    } else if (read_bytes_arg(ctx, argv[3], ptr, len, tmp) && ptr) {
      ce.webgl_buffer_data_bytes(id, js_to_u32(ctx, argv[2]), ptr, len);
    }
  } else if (op == "vertexAttribPointer" && argc >= 7) {
    uint32_t type = JS_IsUndefined(argv[4]) ? 0x1406u : js_to_u32(ctx, argv[4]);
    ce.webgl_vertex_attrib_pointer(id, js_to_i(ctx, argv[2]), js_to_i(ctx, argv[3], 3),
                                   type, js_to_i(ctx, argv[5], 0),
                                   static_cast<size_t>(std::max(0, js_to_i(ctx, argv[6], 0))));
  } else if (op == "enableVertexAttrib" && argc >= 4) {
    ce.webgl_enable_vertex_attrib(id, js_to_i(ctx, argv[2]), JS_ToBool(ctx, argv[3]) > 0);
  } else if (op == "genericAttrib" && argc >= 7) {
    ce.webgl_generic_attrib(id, js_to_i(ctx, argv[2]), js_to_f(ctx, argv[3]),
                            js_to_f(ctx, argv[4]), js_to_f(ctx, argv[5]), js_to_f(ctx, argv[6], 1.0f));
  } else if (op == "depthTest" && argc >= 3) {
    ce.webgl_set_depth_test(id, JS_ToBool(ctx, argv[2]) > 0);
  } else if (op == "uniform" && argc >= 4) {
    ce.webgl_uniform(id, js_to_std(ctx, argv[2]), js_to_std(ctx, argv[3]));
  } else if (op == "uniformFloats" && argc >= 4) {
    std::string uname = js_to_std(ctx, argv[2]);
    std::vector<float> fvals;
    uint32_t flen = 0;
    JSValue lv = JS_GetPropertyStr(ctx, argv[3], "length");
    JS_ToUint32(ctx, &flen, lv);
    JS_FreeValue(ctx, lv);
    for (uint32_t i = 0; i < flen && i < 64; ++i) {
      JSValue fv = JS_GetPropertyUint32(ctx, argv[3], i);
      fvals.push_back(js_to_f(ctx, fv));
      JS_FreeValue(ctx, fv);
    }
    if (!fvals.empty()) ce.webgl_uniform_floats(id, uname, fvals.data(), fvals.size());
  } else if (op == "drawArrays" && argc >= 5) {
    ce.webgl_draw(id, js_to_std(ctx, argv[2]), js_to_i(ctx, argv[3]), js_to_i(ctx, argv[4]));
  } else if (op == "drawElements" && argc >= 6) {
    uint32_t type = JS_IsUndefined(argv[4]) ? 0x1403u : js_to_u32(ctx, argv[4]);
    ce.webgl_draw_elements(id, js_to_std(ctx, argv[2]), js_to_i(ctx, argv[3]),
                           type,
                           static_cast<size_t>(std::max(0, js_to_i(ctx, argv[5], 0))));
  }
  return JS_UNDEFINED;
}

JSValue host_webgl_read_pixels(JSContext* ctx, JSValueConst, int argc, JSValueConst* argv) {
  if (argc < 5) return JS_NewArrayBufferCopy(ctx, nullptr, 0);
  auto px = get_eng(ctx)->canvas().webgl_read_pixels(
      js_to_u32(ctx, argv[0]), js_to_i(ctx, argv[1]), js_to_i(ctx, argv[2]),
      js_to_i(ctx, argv[3], 1), js_to_i(ctx, argv[4], 1));
  return JS_NewArrayBufferCopy(ctx, px.data(), px.size());
}

JSValue host_webgl_query(JSContext* ctx, JSValueConst, int argc, JSValueConst* argv) {
  if (argc < 3) return JS_UNDEFINED;
  uint32_t id = js_to_u32(ctx, argv[0]);
  std::string what = js_to_std(ctx, argv[1]);
  auto& ce = get_eng(ctx)->canvas();
  if (what == "shaderStatus") return JS_NewBool(ctx, ce.webgl_get_shader_status(id, js_to_u32(ctx, argv[2])));
  if (what == "shaderLog") {
    std::string s = ce.webgl_get_shader_log(id, js_to_u32(ctx, argv[2]));
    return JS_NewStringLen(ctx, s.data(), s.size());
  }
  if (what == "programStatus") return JS_NewBool(ctx, ce.webgl_get_program_status(id, js_to_u32(ctx, argv[2])));
  if (what == "programLog") {
    std::string s = ce.webgl_get_program_log(id, js_to_u32(ctx, argv[2]));
    return JS_NewStringLen(ctx, s.data(), s.size());
  }
  if (what == "attribLoc" && argc >= 4) {
    return JS_NewInt32(ctx, ce.webgl_get_attrib_location(id, js_to_u32(ctx, argv[2]), js_to_std(ctx, argv[3])));
  }
  if (what == "framebufferStatus") {
    return JS_NewUint32(ctx, ce.webgl_check_framebuffer_status(id, js_to_u32(ctx, argv[2])));
  }
  return JS_UNDEFINED;
}

JSValue host_font_load(JSContext* ctx, JSValueConst, int argc, JSValueConst* argv) {
  if (argc < 2) return JS_NewBool(ctx, false);
  std::string fam = js_to_std(ctx, argv[0]);
  auto& fe = get_eng(ctx)->canvas().ensure_fonts();
  std::string err;
  if (JS_IsString(argv[1])) {
    std::string src = js_to_std(ctx, argv[1]);
    // Strip CSS url(...) wrapper if present.
    if (src.starts_with("url(") && src.size() > 5) {
      size_t s = 4;
      while (s < src.size() && (src[s] == ' ' || src[s] == '"' || src[s] == '\'')) ++s;
      size_t e = src.rfind(')');
      if (e != std::string::npos && e > s) {
        while (e > s && (src[e - 1] == ' ' || src[e - 1] == '"' || src[e - 1] == '\'')) --e;
        src = src.substr(s, e - s);
      }
    }
    if (src.starts_with("data:")) {
      return JS_NewBool(ctx, fe.load_font_data_url(fam, src, &err));
    }
    get_eng(ctx)->inc_blocked_assets();
    return JS_NewBool(ctx, false);
  }
  const uint8_t* ptr = nullptr;
  size_t len = 0;
  std::vector<uint8_t> tmp;
  if (read_bytes_arg(ctx, argv[1], ptr, len, tmp) && ptr && len > 0) {
    return JS_NewBool(ctx, fe.load_font(fam, ptr, len, &err));
  }
  return JS_NewBool(ctx, false);
}

JSValue host_font_measure(JSContext* ctx, JSValueConst, int argc, JSValueConst* argv) {
  if (argc < 2) return JS_NewFloat64(ctx, 0.0);
  uint32_t id = js_to_u32(ctx, argv[0]);
  std::string txt = js_to_std(ctx, argv[1]);
  return JS_NewFloat64(ctx, get_eng(ctx)->canvas().measure_text_width(id, txt));
}

JSValue host_sw_register(JSContext* ctx, JSValueConst, int argc, JSValueConst* argv) {
  auto* e = get_eng(ctx);
  JSValue out = JS_NewObject(ctx);
  if (argc < 1) {
    JS_SetPropertyStr(ctx, out, "ok", JS_FALSE);
    JS_SetPropertyStr(ctx, out, "error", JS_NewString(ctx, "Missing script URL"));
    return out;
  }
  std::string script_url = js_to_std(ctx, argv[0]);
  if (auto r = resolve_url(e->base_url(), script_url)) script_url = r->href;
  std::string scope = argc >= 2 && JS_IsString(argv[1]) ? js_to_std(ctx, argv[1]) : "";
  SwRegInfo info;
  std::string err;
  bool ok = e->ensure_sw_manager().register_sw(
      e->page_url().href, script_url, scope, e->http(), e->policy(), e->cookies(),
      e->allowed_domains(), e->dlp_policy(), e->read_only(), &info, &err);
  JS_SetPropertyStr(ctx, out, "ok", JS_NewBool(ctx, ok));
  if (ok) {
    JS_SetPropertyStr(ctx, out, "origin", JS_NewString(ctx, info.origin.c_str()));
    JS_SetPropertyStr(ctx, out, "scope", JS_NewString(ctx, info.scope_url.c_str()));
    JS_SetPropertyStr(ctx, out, "scriptURL", JS_NewString(ctx, info.script_url.c_str()));
    JS_SetPropertyStr(ctx, out, "state", JS_NewString(ctx, info.state.c_str()));
  } else {
    JS_SetPropertyStr(ctx, out, "error", JS_NewString(ctx, err.c_str()));
  }
  return out;
}

JSValue host_sw_unregister(JSContext* ctx, JSValueConst, int argc, JSValueConst* argv) {
  if (argc < 1) return JS_FALSE;
  return JS_NewBool(ctx, get_eng(ctx)->ensure_sw_manager().unregister(js_to_std(ctx, argv[0])));
}

JSValue host_sw_get_reg(JSContext* ctx, JSValueConst, int argc, JSValueConst* argv) {
  auto* e = get_eng(ctx);
  std::string url = argc >= 1 && JS_IsString(argv[0]) ? js_to_std(ctx, argv[0]) : e->page_url().href;
  auto info = e->ensure_sw_manager().get_registration(url);
  if (!info) return JS_NULL;
  JSValue o = JS_NewObject(ctx);
  JS_SetPropertyStr(ctx, o, "origin", JS_NewString(ctx, info->origin.c_str()));
  JS_SetPropertyStr(ctx, o, "scope", JS_NewString(ctx, info->scope_url.c_str()));
  JS_SetPropertyStr(ctx, o, "scriptURL", JS_NewString(ctx, info->script_url.c_str()));
  JS_SetPropertyStr(ctx, o, "state", JS_NewString(ctx, info->state.c_str()));
  return o;
}

JSValue host_sw_list(JSContext* ctx, JSValueConst, int, JSValueConst*) {
  auto* e = get_eng(ctx);
  auto list = e->ensure_sw_manager().list_registrations(e->page_url().origin);
  JSValue arr = JS_NewArray(ctx);
  for (size_t i = 0; i < list.size(); ++i) {
    JSValue o = JS_NewObject(ctx);
    JS_SetPropertyStr(ctx, o, "origin", JS_NewString(ctx, list[i].origin.c_str()));
    JS_SetPropertyStr(ctx, o, "scope", JS_NewString(ctx, list[i].scope_url.c_str()));
    JS_SetPropertyStr(ctx, o, "scriptURL", JS_NewString(ctx, list[i].script_url.c_str()));
    JS_SetPropertyStr(ctx, o, "state", JS_NewString(ctx, list[i].state.c_str()));
    JS_SetPropertyUint32(ctx, arr, static_cast<uint32_t>(i), o);
  }
  return arr;
}

JSValue host_sw_post_message(JSContext* ctx, JSValueConst, int argc, JSValueConst* argv) {
  if (argc < 2) return JS_NewString(ctx, "[]");
  std::string replies = get_eng(ctx)->ensure_sw_manager().post_message(
      js_to_std(ctx, argv[0]), js_to_std(ctx, argv[1]));
  return JS_NewStringLen(ctx, replies.data(), replies.size());
}

JSValue host_rtc_create(JSContext* ctx, JSValueConst, int, JSValueConst*) {
  auto* e = get_eng(ctx);
  uint32_t id = e->ensure_webrtc_registry().create_peer();
  if (id != 0) e->track_rtc_peer(id);
  return JS_NewUint32(ctx, id);
}

JSValue host_rtc_close(JSContext* ctx, JSValueConst, int argc, JSValueConst* argv) {
  if (argc >= 1) {
    uint32_t id = js_to_u32(ctx, argv[0]);
    get_eng(ctx)->ensure_webrtc_registry().close_peer(id);
    get_eng(ctx)->untrack_rtc_peer(id);
  }
  return JS_UNDEFINED;
}

JSValue host_rtc_create_offer(JSContext* ctx, JSValueConst, int argc, JSValueConst* argv) {
  if (argc < 1) return JS_NewString(ctx, "");
  bool dc = argc < 2 || JS_ToBool(ctx, argv[1]) > 0;
  bool aud = argc >= 3 && JS_ToBool(ctx, argv[2]) > 0;
  bool vid = argc >= 4 && JS_ToBool(ctx, argv[3]) > 0;
  std::string sdp = get_eng(ctx)->ensure_webrtc_registry().create_offer(
      js_to_u32(ctx, argv[0]), dc, aud, vid);
  return JS_NewStringLen(ctx, sdp.data(), sdp.size());
}

JSValue host_rtc_create_answer(JSContext* ctx, JSValueConst, int argc, JSValueConst* argv) {
  if (argc < 1) return JS_NewString(ctx, "");
  std::string sdp = get_eng(ctx)->ensure_webrtc_registry().create_answer(js_to_u32(ctx, argv[0]));
  return JS_NewStringLen(ctx, sdp.data(), sdp.size());
}

JSValue host_rtc_set_local(JSContext* ctx, JSValueConst, int argc, JSValueConst* argv) {
  if (argc < 3) return JS_FALSE;
  return JS_NewBool(ctx, get_eng(ctx)->ensure_webrtc_registry().set_local_description(
                             js_to_u32(ctx, argv[0]), js_to_std(ctx, argv[1]), js_to_std(ctx, argv[2])));
}

JSValue host_rtc_set_remote(JSContext* ctx, JSValueConst, int argc, JSValueConst* argv) {
  if (argc < 3) return JS_FALSE;
  return JS_NewBool(ctx, get_eng(ctx)->ensure_webrtc_registry().set_remote_description(
                             js_to_u32(ctx, argv[0]), js_to_std(ctx, argv[1]), js_to_std(ctx, argv[2])));
}

JSValue host_rtc_add_ice(JSContext* ctx, JSValueConst, int argc, JSValueConst* argv) {
  if (argc < 2) return JS_FALSE;
  return JS_NewBool(ctx, get_eng(ctx)->ensure_webrtc_registry().add_ice_candidate(
                             js_to_u32(ctx, argv[0]), js_to_std(ctx, argv[1])));
}

JSValue host_rtc_create_dc(JSContext* ctx, JSValueConst, int argc, JSValueConst* argv) {
  if (argc < 2) return JS_NewUint32(ctx, 0);
  std::string proto = argc >= 3 && JS_IsString(argv[2]) ? js_to_std(ctx, argv[2]) : "";
  return JS_NewUint32(ctx, get_eng(ctx)->ensure_webrtc_registry().create_data_channel(
                               js_to_u32(ctx, argv[0]), js_to_std(ctx, argv[1]), proto));
}

JSValue host_rtc_send_dc(JSContext* ctx, JSValueConst, int argc, JSValueConst* argv) {
  if (argc < 4) return JS_FALSE;
  uint32_t pid = js_to_u32(ctx, argv[0]);
  uint32_t dcid = js_to_u32(ctx, argv[1]);
  bool bin = JS_ToBool(ctx, argv[3]) > 0;
  std::string payload;
  if (bin) {
    const uint8_t* ptr = nullptr;
    size_t len = 0;
    std::vector<uint8_t> tmp;
    if (read_bytes_arg(ctx, argv[2], ptr, len, tmp) && ptr) {
      payload.assign(reinterpret_cast<const char*>(ptr), len);
    }
  } else {
    payload = js_to_std(ctx, argv[2]);
  }
  return JS_NewBool(ctx, get_eng(ctx)->ensure_webrtc_registry().send_data_channel(
                             pid, dcid, payload, bin));
}

JSValue host_rtc_close_dc(JSContext* ctx, JSValueConst, int argc, JSValueConst* argv) {
  if (argc >= 2) {
    get_eng(ctx)->ensure_webrtc_registry().close_data_channel(
        js_to_u32(ctx, argv[0]), js_to_u32(ctx, argv[1]));
  }
  return JS_UNDEFINED;
}

JSValue host_rtc_poll(JSContext* ctx, JSValueConst, int, JSValueConst*) {
  get_eng(ctx)->poll_webrtc();
  return JS_UNDEFINED;
}

JSValue host_zlib_transform(JSContext* ctx, bool compress, int argc, JSValueConst* argv) {
  if (argc < 2) return JS_NewArrayBufferCopy(ctx, nullptr, 0);
  std::string fmt = js_to_std(ctx, argv[0]);
  int wbits = 15 + 16;  // gzip
  if (fmt == "deflate") wbits = 15;
  else if (fmt == "deflate-raw") wbits = -15;
  const uint8_t* ptr = nullptr;
  size_t len = 0;
  std::vector<uint8_t> tmp;
  if (!read_bytes_arg(ctx, argv[1], ptr, len, tmp)) {
    return JS_ThrowTypeError(ctx, "Expected ArrayBuffer or TypedArray");
  }
  constexpr size_t kMaxOut = 16u * 1024u * 1024u;
  z_stream zs{};
  int init_rc = compress ? deflateInit2(&zs, Z_DEFAULT_COMPRESSION, Z_DEFLATED, wbits, 8, Z_DEFAULT_STRATEGY)
                         : inflateInit2(&zs, wbits);
  if (init_rc != Z_OK) return JS_ThrowInternalError(ctx, "zlib init failed");
  zs.next_in = const_cast<Bytef*>(ptr);
  zs.avail_in = static_cast<uInt>(std::min<size_t>(len, UINT32_MAX));
  std::vector<uint8_t> out;
  uint8_t buf[16384];
  int rc = Z_OK;
  do {
    zs.next_out = buf;
    zs.avail_out = sizeof(buf);
    rc = compress ? deflate(&zs, Z_FINISH) : inflate(&zs, Z_NO_FLUSH);
    if (rc != Z_OK && rc != Z_STREAM_END && rc != Z_BUF_ERROR) {
      if (compress) deflateEnd(&zs); else inflateEnd(&zs);
      return JS_ThrowTypeError(ctx, "zlib stream error");
    }
    size_t got = sizeof(buf) - zs.avail_out;
    if (got > 0) {
      if (out.size() + got > kMaxOut) {
        if (compress) deflateEnd(&zs); else inflateEnd(&zs);
        return JS_ThrowRangeError(ctx, "zlib output exceeds 16 MB limit");
      }
      out.insert(out.end(), buf, buf + got);
    }
  } while (rc == Z_OK && (compress || zs.avail_out == 0));
  if (compress) deflateEnd(&zs); else inflateEnd(&zs);
  return JS_NewArrayBufferCopy(ctx, out.data(), out.size());
}

JSValue host_zlib_compress(JSContext* ctx, JSValueConst, int argc, JSValueConst* argv) {
  return host_zlib_transform(ctx, true, argc, argv);
}

JSValue host_zlib_decompress(JSContext* ctx, JSValueConst, int argc, JSValueConst* argv) {
  return host_zlib_transform(ctx, false, argc, argv);
}

JSValue host_worker_spawn(JSContext* ctx, JSValueConst, int argc, JSValueConst* argv) {
  JSValue res = JS_NewObject(ctx);
  if (argc < 2) {
    JS_SetPropertyStr(ctx, res, "id", JS_NewUint32(ctx, 0));
    JS_SetPropertyStr(ctx, res, "error", JS_NewString(ctx, "Missing worker args"));
    return res;
  }
  std::string err;
  uint32_t id = get_eng(ctx)->spawn_worker(js_to_std(ctx, argv[0]), JS_ToBool(ctx, argv[1]) > 0, &err);
  JS_SetPropertyStr(ctx, res, "id", JS_NewUint32(ctx, id));
  if (!err.empty()) JS_SetPropertyStr(ctx, res, "error", JS_NewString(ctx, err.c_str()));
  return res;
}

JSValue host_worker_post(JSContext* ctx, JSValueConst, int argc, JSValueConst* argv) {
  if (argc < 2) return JS_FALSE;
  return JS_NewBool(ctx, get_eng(ctx)->post_worker(js_to_u32(ctx, argv[0]), js_to_std(ctx, argv[1])));
}

JSValue host_worker_poll(JSContext* ctx, JSValueConst, int, JSValueConst*) {
  get_eng(ctx)->poll_workers();
  return JS_UNDEFINED;
}

JSValue host_worker_terminate(JSContext* ctx, JSValueConst, int argc, JSValueConst* argv) {
  if (argc >= 1) get_eng(ctx)->terminate_worker(js_to_u32(ctx, argv[0]));
  return JS_UNDEFINED;
}

JSValue host_clipboard_get(JSContext* ctx, JSValueConst, int, JSValueConst*) {
  const auto& s = get_eng(ctx)->clipboard_text();
  return JS_NewStringLen(ctx, s.data(), s.size());
}

JSValue host_clipboard_set(JSContext* ctx, JSValueConst, int argc, JSValueConst* argv) {
  if (argc >= 1) get_eng(ctx)->set_clipboard_text(js_to_std(ctx, argv[0]));
  return JS_UNDEFINED;
}

JSValue host_add_stylesheet(JSContext* ctx, JSValueConst, int argc, JSValueConst* argv) {
  if (argc >= 1) {
    auto* e = get_eng(ctx);
    std::string css = js_to_std(ctx, argv[0]);
    if (css.size() <= 512 * 1024) {
      e->style().add_stylesheet(css);
      e->dom().bump_version();
      e->mark_dom_mutated();
    }
  }
  return JS_UNDEFINED;
}

static const JSCFunctionListEntry kHostFuncs[] = {
    JS_CFUNC_DEF("__aib_load_ext", 1, host_load_ext),
    JS_CFUNC_DEF("__aib_template_content", 1, host_template_content),
    JS_CFUNC_DEF("__aib_get_element_by_id", 2, host_get_element_by_id),
    JS_CFUNC_DEF("__aib_query_selector", 2, host_query_selector),
    JS_CFUNC_DEF("__aib_query_selector_all", 2, host_query_selector_all),
    JS_CFUNC_DEF("__aib_get_by_tag", 2, host_get_by_tag),
    JS_CFUNC_DEF("__aib_get_by_class", 2, host_get_by_class),
    JS_CFUNC_DEF("__aib_create_element", 1, host_create_element),
    JS_CFUNC_DEF("__aib_create_text", 1, host_create_text),
    JS_CFUNC_DEF("__aib_create_comment", 1, host_create_comment),
    JS_CFUNC_DEF("__aib_create_fragment", 0, host_create_fragment),
    JS_CFUNC_DEF("__aib_parse_fragment", 1, host_parse_fragment),
    JS_CFUNC_DEF("__aib_clone_node", 2, host_clone_node),
    JS_CFUNC_DEF("__aib_attach_shadow", 2, host_attach_shadow),
    JS_CFUNC_DEF("__aib_append_child", 2, host_append_child),
    JS_CFUNC_DEF("__aib_insert_before", 3, host_insert_before),
    JS_CFUNC_DEF("__aib_replace_child", 3, host_replace_child),
    JS_CFUNC_DEF("__aib_remove_child", 2, host_remove_child),
    JS_CFUNC_DEF("__aib_clear_children", 1, host_clear_children),
    JS_CFUNC_DEF("__aib_dom_version", 0, host_dom_version),
    JS_CFUNC_DEF("__aib_set_obs_active", 1, host_set_obs_active),
    JS_CFUNC_DEF("__aib_consume_mutations", 0, host_consume_mutations),
    JS_CFUNC_DEF("__aib_node_info", 1, host_node_info),
    JS_CFUNC_DEF("__aib_children", 2, host_children),
    JS_CFUNC_DEF("__aib_get_root_node", 1, host_get_root_node),
    JS_CFUNC_DEF("__aib_contains", 2, host_contains),
    JS_CFUNC_DEF("__aib_matches", 2, host_matches),
    JS_CFUNC_DEF("__aib_get_attr", 2, host_get_attr),
    JS_CFUNC_DEF("__aib_set_attr", 3, host_set_attr),
    JS_CFUNC_DEF("__aib_remove_attr", 2, host_remove_attr),
    JS_CFUNC_DEF("__aib_has_attr", 2, host_has_attr),
    JS_CFUNC_DEF("__aib_get_text", 1, host_get_text),
    JS_CFUNC_DEF("__aib_set_text", 2, host_set_text),
    JS_CFUNC_DEF("__aib_get_inner_html", 1, host_get_inner_html),
    JS_CFUNC_DEF("__aib_set_inner_html", 2, host_set_inner_html),
    JS_CFUNC_DEF("__aib_get_outer_html", 1, host_get_outer_html),
    JS_CFUNC_DEF("__aib_get_value", 1, host_get_value),
    JS_CFUNC_DEF("__aib_set_value", 2, host_set_value),
    JS_CFUNC_DEF("__aib_get_checked", 1, host_get_checked),
    JS_CFUNC_DEF("__aib_set_checked", 2, host_set_checked),
    JS_CFUNC_DEF("__aib_computed_style", 1, host_computed_style),
    JS_CFUNC_DEF("__aib_inner_text", 1, host_inner_text),
    JS_CFUNC_DEF("__aib_doc_root_ids", 0, host_doc_root_ids),
    JS_CFUNC_DEF("__aib_get_title", 0, host_get_title),
    JS_CFUNC_DEF("__aib_set_title", 1, host_set_title),
    JS_CFUNC_DEF("__aib_get_cookie", 0, host_get_cookie),
    JS_CFUNC_DEF("__aib_set_cookie", 1, host_set_cookie),
    JS_CFUNC_DEF("__aib_get_location", 0, host_get_location),
    JS_CFUNC_DEF("__aib_navigate", 1, host_navigate),
    JS_CFUNC_DEF("__aib_replace_url_state", 1, host_replace_url_state),
    JS_CFUNC_DEF("__aib_dialog", 2, host_dialog),
    JS_CFUNC_DEF("__aib_open_popup", 1, host_open_popup),
    JS_CFUNC_DEF("__aib_block_asset", 0, host_block_asset),
    JS_CFUNC_DEF("__aib_fetch_script", 4, host_fetch_script),
    JS_CFUNC_DEF("__aib_run_script", 3, host_run_script),
    JS_CFUNC_DEF("__aib_mark_listener", 1, host_mark_listener),
    JS_CFUNC_DEF("__aib_console_log", 0, host_console_log),
    JS_CFUNC_DEF("__aib_set_focus", 1, host_set_focus),
    JS_CFUNC_DEF("__aib_document_rewritten", 0, host_document_rewritten),
    JS_CFUNC_DEF("__aib_storage_get", 2, host_storage_get),
    JS_CFUNC_DEF("__aib_storage_keys", 1, host_storage_keys),
    JS_CFUNC_DEF("__aib_utf8_encode", 1, host_utf8_encode),
    JS_CFUNC_DEF("__aib_utf8_decode", 1, host_utf8_decode),
    JS_CFUNC_DEF("__aib_storage_set", 3, host_storage_set),
    JS_CFUNC_DEF("__aib_storage_remove", 2, host_storage_remove),
    JS_CFUNC_DEF("__aib_storage_clear", 1, host_storage_clear),
    JS_CFUNC_DEF("__aib_fetch_async", 3, host_fetch_async),
    JS_CFUNC_DEF("__aib_resolve_url", 2, host_resolve_url),
    JS_CFUNC_DEF("__aib_now_ms", 0, host_now_ms),
    JS_CFUNC_DEF("__aib_random_bytes", 1, host_random_bytes),
    JS_CFUNC_DEF("__aib_get_attrs", 1, host_get_attrs),
    JS_CFUNC_DEF("__aib_validate_field", 1, host_validate_field),
    JS_CFUNC_DEF("__aib_set_custom_validity", 2, host_set_custom_validity),
    JS_CFUNC_DEF("__aib_validate_form", 1, host_validate_form),
    JS_CFUNC_DEF("__aib_reset_form", 1, host_reset_form),
    JS_CFUNC_DEF("__aib_form_controls", 1, host_form_controls),
    JS_CFUNC_DEF("__aib_find_form", 1, host_find_form),
    JS_CFUNC_DEF("__aib_is_control_disabled", 1, host_is_control_disabled),
    JS_CFUNC_DEF("__aib_get_option_selected", 1, host_get_option_selected),
    JS_CFUNC_DEF("__aib_set_option_selected", 2, host_set_option_selected),
    JS_CFUNC_DEF("__aib_request_form_submit", 2, host_request_form_submit),
    JS_CFUNC_DEF("__aib_xhr_sync", 5, host_xhr_sync),
    JS_CFUNC_DEF("__aib_layout_rect", 1, host_layout_rect),
    JS_CFUNC_DEF("__aib_element_from_point", 2, host_element_from_point),
    JS_CFUNC_DEF("__aib_set_scroll", 2, host_set_scroll),
    JS_CFUNC_DEF("__aib_page_height", 0, host_page_height),
    JS_CFUNC_DEF("__aib_viewport", 1, host_viewport),
    JS_CFUNC_DEF("__aib_ws_open", 1, host_ws_open),
    JS_CFUNC_DEF("__aib_ws_send", 3, host_ws_send),
    JS_CFUNC_DEF("__aib_ws_poll", 0, host_ws_poll),
    JS_CFUNC_DEF("__aib_ws_close", 3, host_ws_close),
    JS_CFUNC_DEF("__aib_wasm_validate", 1, host_wasm_validate),
    JS_CFUNC_DEF("__aib_wasm_instantiate", 2, host_wasm_instantiate),
    JS_CFUNC_DEF("__aib_wasm_call", 3, host_wasm_call),
    JS_CFUNC_DEF("__aib_wasm_mem_read", 1, host_wasm_mem_read),
    JS_CFUNC_DEF("__aib_wasm_mem_write", 3, host_wasm_mem_write),
    JS_CFUNC_DEF("__aib_wasm_mem_grow", 2, host_wasm_mem_grow),
    JS_CFUNC_DEF("__aib_wasm_free", 1, host_wasm_free),
    JS_CFUNC_DEF("__aib_subtle_digest", 2, host_subtle_digest),
    JS_CFUNC_DEF("__aib_subtle_hmac", 3, host_subtle_hmac),
    JS_CFUNC_DEF("__aib_subtle_aes_gcm", 6, host_subtle_aes_gcm),
    JS_CFUNC_DEF("__aib_canvas_offscreen_id", 0, host_canvas_offscreen_id),
    JS_CFUNC_DEF("__aib_canvas_init", 4, host_canvas_init),
    JS_CFUNC_DEF("__aib_canvas_resize", 3, host_canvas_resize),
    JS_CFUNC_DEF("__aib_canvas_2d", 2, host_canvas_2d),
    JS_CFUNC_DEF("__aib_canvas_get_image_data", 5, host_canvas_get_image_data),
    JS_CFUNC_DEF("__aib_canvas_put_image_data", 6, host_canvas_put_image_data),
    JS_CFUNC_DEF("__aib_canvas_to_data_url", 1, host_canvas_to_data_url),
    JS_CFUNC_DEF("__aib_canvas_to_png_bytes", 1, host_canvas_to_png_bytes),
    JS_CFUNC_DEF("__aib_webgl_op", 2, host_webgl_op),
    JS_CFUNC_DEF("__aib_webgl_read_pixels", 5, host_webgl_read_pixels),
    JS_CFUNC_DEF("__aib_webgl_query", 3, host_webgl_query),
    JS_CFUNC_DEF("__aib_font_load", 2, host_font_load),
    JS_CFUNC_DEF("__aib_font_measure", 2, host_font_measure),
    JS_CFUNC_DEF("__aib_sw_register", 2, host_sw_register),
    JS_CFUNC_DEF("__aib_sw_unregister", 1, host_sw_unregister),
    JS_CFUNC_DEF("__aib_sw_get_reg", 1, host_sw_get_reg),
    JS_CFUNC_DEF("__aib_sw_list", 0, host_sw_list),
    JS_CFUNC_DEF("__aib_sw_post_message", 2, host_sw_post_message),
    JS_CFUNC_DEF("__aib_rtc_create", 0, host_rtc_create),
    JS_CFUNC_DEF("__aib_rtc_close", 1, host_rtc_close),
    JS_CFUNC_DEF("__aib_rtc_create_offer", 4, host_rtc_create_offer),
    JS_CFUNC_DEF("__aib_rtc_create_answer", 1, host_rtc_create_answer),
    JS_CFUNC_DEF("__aib_rtc_set_local", 3, host_rtc_set_local),
    JS_CFUNC_DEF("__aib_rtc_set_remote", 3, host_rtc_set_remote),
    JS_CFUNC_DEF("__aib_rtc_add_ice", 2, host_rtc_add_ice),
    JS_CFUNC_DEF("__aib_rtc_create_dc", 3, host_rtc_create_dc),
    JS_CFUNC_DEF("__aib_rtc_send_dc", 4, host_rtc_send_dc),
    JS_CFUNC_DEF("__aib_rtc_close_dc", 2, host_rtc_close_dc),
    JS_CFUNC_DEF("__aib_rtc_poll", 0, host_rtc_poll),
    JS_CFUNC_DEF("__aib_zlib_compress", 2, host_zlib_compress),
    JS_CFUNC_DEF("__aib_zlib_decompress", 2, host_zlib_decompress),
    JS_CFUNC_DEF("__aib_worker_spawn", 2, host_worker_spawn),
    JS_CFUNC_DEF("__aib_worker_post", 2, host_worker_post),
    JS_CFUNC_DEF("__aib_worker_poll", 0, host_worker_poll),
    JS_CFUNC_DEF("__aib_worker_terminate", 1, host_worker_terminate),
    JS_CFUNC_DEF("__aib_clipboard_get", 0, host_clipboard_get),
    JS_CFUNC_DEF("__aib_clipboard_set", 1, host_clipboard_set),
    JS_CFUNC_DEF("__aib_add_stylesheet", 1, host_add_stylesheet),
};

void* qjs_calloc(void* opaque, size_t count, size_t size) {
  if (!count || !size || count > (std::numeric_limits<size_t>::max() / size)) return nullptr;
  void* p = std::calloc(count, size);
  if (p) {
#if defined(__GLIBC__)
    static_cast<std::atomic<size_t>*>(opaque)->fetch_add(malloc_usable_size(p), std::memory_order_relaxed);
#else
    static_cast<std::atomic<size_t>*>(opaque)->fetch_add(count * size, std::memory_order_relaxed);
#endif
  }
  return p;
}

void* qjs_malloc(void* opaque, size_t size) {
  if (!size) return nullptr;
  void* p = std::malloc(size);
  if (p) {
#if defined(__GLIBC__)
    static_cast<std::atomic<size_t>*>(opaque)->fetch_add(malloc_usable_size(p), std::memory_order_relaxed);
#else
    static_cast<std::atomic<size_t>*>(opaque)->fetch_add(size, std::memory_order_relaxed);
#endif
  }
  return p;
}

void qjs_free(void* opaque, void* ptr) {
  if (!ptr) return;
#if defined(__GLIBC__)
  size_t sz = malloc_usable_size(ptr);
  auto* a = static_cast<std::atomic<size_t>*>(opaque);
  size_t cur = a->load(std::memory_order_relaxed);
  a->store(cur > sz ? cur - sz : 0, std::memory_order_relaxed);
#else
  (void)opaque;
#endif
  std::free(ptr);
}

void* qjs_realloc(void* opaque, void* ptr, size_t size) {
  if (!ptr) return qjs_malloc(opaque, size);
  if (size == 0) {
    qjs_free(opaque, ptr);
    return nullptr;
  }
#if defined(__GLIBC__)
  size_t old_sz = malloc_usable_size(ptr);
  void* np = std::realloc(ptr, size);
  if (np) {
    size_t new_sz = malloc_usable_size(np);
    auto* a = static_cast<std::atomic<size_t>*>(opaque);
    if (new_sz >= old_sz) a->fetch_add(new_sz - old_sz, std::memory_order_relaxed);
    else {
      size_t diff = old_sz - new_sz;
      size_t cur = a->load(std::memory_order_relaxed);
      a->store(cur > diff ? cur - diff : 0, std::memory_order_relaxed);
    }
  }
  return np;
#else
  (void)opaque;
  return std::realloc(ptr, size);
#endif
}

size_t qjs_usable_size(const void* ptr) {
#if defined(__GLIBC__)
  return ptr ? malloc_usable_size(const_cast<void*>(ptr)) : 0;
#else
  (void)ptr;
  return 0;
#endif
}

const JSMallocFunctions kTrackedMallocFuncs = {
    qjs_calloc, qjs_malloc, qjs_free, qjs_realloc, qjs_usable_size,
};

JSContext* create_minimal_context(JSRuntime* rt) {
  JSContext* ctx = JS_NewContextRaw(rt);
  if (!ctx) return nullptr;
  if (JS_AddIntrinsicBaseObjects(ctx) ||
      JS_AddIntrinsicDate(ctx) ||
      JS_AddIntrinsicEval(ctx) ||
      JS_AddIntrinsicRegExp(ctx) ||
      JS_AddIntrinsicJSON(ctx) ||
      JS_AddIntrinsicProxy(ctx) ||
      JS_AddIntrinsicMapSet(ctx) ||
      JS_AddIntrinsicTypedArrays(ctx) ||
      JS_AddIntrinsicPromise(ctx) ||
      JS_AddIntrinsicAToB(ctx) ||
      JS_AddIntrinsicDOMException(ctx) ||
      JS_AddIntrinsicWeakRef(ctx) ||
      JS_AddPerformance(ctx)) {
    JS_FreeContext(ctx);
    return nullptr;
  }
  return ctx;
}

std::vector<uint8_t> compile_stripped_bytecode(JSContext* ctx, const char* src, const char* name) {
  std::vector<uint8_t> out;
  JSValue fn = JS_Eval(ctx, src, std::strlen(src), name,
                       JS_EVAL_TYPE_GLOBAL | JS_EVAL_FLAG_COMPILE_ONLY);
  if (!JS_IsException(fn)) {
    size_t len = 0;
    uint8_t* bytes = JS_WriteObject(
        ctx, &len, fn,
        JS_WRITE_OBJ_BYTECODE | JS_WRITE_OBJ_STRIP_SOURCE | JS_WRITE_OBJ_STRIP_DEBUG);
    if (bytes && len > 0) {
      out.assign(bytes, bytes + len);
      js_free(ctx, bytes);
    }
  } else {
    JS_FreeValue(ctx, JS_GetException(ctx));
  }
  JS_FreeValue(ctx, fn);
  return out;
}

// import() finds its base in the script's file name, which is part of the debug data.
bool has_dynamic_import(std::string_view code) {
  for (size_t i = code.find("import"); i != std::string_view::npos; i = code.find("import", i + 6)) {
    size_t j = i + 6;
    while (j < code.size() && std::isspace(static_cast<unsigned char>(code[j]))) ++j;
    if (j < code.size() && (code[j] == '(' || code[j] == '/')) return true;
  }
  return false;
}

int bytecode_flags(bool keep_name) {
  return JS_WRITE_OBJ_BYTECODE | JS_WRITE_OBJ_STRIP_SOURCE | (keep_name ? 0 : JS_WRITE_OBJ_STRIP_DEBUG);
}

}  // namespace

SharedJsRuntime::SharedJsRuntime(size_t stack_limit_bytes)
    : stack_limit_bytes_(stack_limit_bytes) {}

SharedJsRuntime::~SharedJsRuntime() {
  std::lock_guard<std::recursive_mutex> lk(mu_);
  if (rt_) {
    JS_FreeRuntime(rt_);
    rt_ = nullptr;
  }
}

std::shared_ptr<SharedJsRuntime> SharedJsRuntime::acquire_default(size_t stack_limit_bytes) {
  static std::mutex g_mu;
  static std::weak_ptr<SharedJsRuntime> g_weak;
  std::lock_guard<std::mutex> lk(g_mu);
  if (auto existing = g_weak.lock()) return existing;
  auto created = std::make_shared<SharedJsRuntime>(stack_limit_bytes);
  g_weak = created;
  return created;
}

const std::vector<uint8_t>& SharedJsRuntime::bytecode_group(int group_id) const noexcept {
  switch (group_id) {
    case 0: return boot_core_;
    case 1: return boot_net_;
    case 2: return boot_url_;
    case 3: return boot_obs_;
    case 4: return boot_stubs_;
    case 5: return boot_platform_;
    case 6: return boot_compat_;
    case 7: return boot_intl_;
    default: {
      static const std::vector<uint8_t> kEmpty;
      return kEmpty;
    }
  }
}

void SharedJsRuntime::precompile_all_locked() {
  if (!rt_ || !boot_core_.empty()) return;
  JSContext* tctx = create_minimal_context(rt_);
  if (!tctx) return;
  boot_core_ = compile_stripped_bytecode(tctx, source_group(0), "<bootstrap-core>");
  boot_net_ = compile_stripped_bytecode(tctx, source_group(1), "<bootstrap-net>");
  boot_url_ = compile_stripped_bytecode(tctx, source_group(2), "<bootstrap-url>");
  boot_obs_ = compile_stripped_bytecode(tctx, source_group(3), "<bootstrap-obs>");
  boot_stubs_ = compile_stripped_bytecode(tctx, source_group(4), "<bootstrap-stubs>");
  boot_platform_ = compile_stripped_bytecode(tctx, source_group(5), "<bootstrap-platform>");
  boot_compat_ = compile_stripped_bytecode(tctx, source_group(6), "<bootstrap-compat>");
  boot_intl_ = compile_stripped_bytecode(tctx, source_group(7), "<bootstrap-intl>");
  JS_FreeContext(tctx);
  JS_RunGC(rt_);
}

JSRuntime* SharedJsRuntime::ensure_runtime() {
  std::lock_guard<std::recursive_mutex> lk(mu_);
  if (!rt_) {
    rt_ = JS_NewRuntime2(&kTrackedMallocFuncs, &alloc_bytes_);
    if (!rt_) return nullptr;
    JS_SetMaxStackSize(rt_, stack_limit_bytes_);
    JS_SetGCThreshold(rt_, 512 * 1024);
    JS_SetMemoryLimit(rt_, 0);
    JS_UpdateStackTop(rt_);
    precompile_all_locked();
  }
  return rt_;
}

JSContext* SharedJsRuntime::create_context() {
  std::lock_guard<std::recursive_mutex> lk(mu_);
  JSRuntime* rt = ensure_runtime();
  if (!rt) return nullptr;
  JS_UpdateStackTop(rt);
  JSContext* ctx = create_minimal_context(rt);
  if (ctx) ++active_contexts_;
  return ctx;
}

void SharedJsRuntime::free_context(JSContext* ctx) {
  if (!ctx) return;
  bool freed_rt = false;
  {
    std::lock_guard<std::recursive_mutex> lk(mu_);
    JS_FreeContext(ctx);
    if (active_contexts_ > 0) --active_contexts_;
    if (active_contexts_ == 0 && rt_) {
      JS_FreeRuntime(rt_);
      rt_ = nullptr;
      boot_core_.clear();
      boot_core_.shrink_to_fit();
      boot_net_.clear();
      boot_net_.shrink_to_fit();
      boot_url_.clear();
      boot_url_.shrink_to_fit();
      boot_obs_.clear();
      boot_obs_.shrink_to_fit();
      boot_stubs_.clear();
      boot_stubs_.shrink_to_fit();
      boot_platform_.clear();
      boot_platform_.shrink_to_fit();
      boot_compat_.clear();
      boot_compat_.shrink_to_fit();
      boot_intl_.clear();
      boot_intl_.shrink_to_fit();
      std::unordered_map<std::string, std::vector<uint8_t>>().swap(script_bc_cache_);
      script_bc_cache_bytes_ = 0;
      alloc_bytes_.store(0, std::memory_order_relaxed);
      freed_rt = true;
    } else if (rt_) {
      JS_RunGC(rt_);
    }
  }
  if (freed_rt) trim_process_heap();
}

JSValue SharedJsRuntime::get_or_compile_script_bytecode(JSContext* ctx,
                                                        std::string_view code,
                                                        std::string_view filename) {
  uint64_t h = 14695981039346656037ULL;
  for (unsigned char c : code) {
    h ^= c;
    h *= 1099511628211ULL;
  }
  std::string key;
  key.reserve(filename.size() + 40);
  key.append(filename);
  key.push_back('\0');
  key += std::to_string(h);
  key.push_back(':');
  key += std::to_string(code.size());

  std::lock_guard<std::recursive_mutex> lk(mu_);
  if (auto it = script_bc_cache_.find(key); it != script_bc_cache_.end()) {
    JSValue fn = JS_ReadObject(ctx, it->second.data(), it->second.size(), JS_READ_OBJ_BYTECODE);
    if (!JS_IsException(fn)) return fn;
    JS_FreeValue(ctx, JS_GetException(ctx));
    script_bc_cache_bytes_ -= it->second.size();
    script_bc_cache_.erase(it);
  }

  // Files on disk are found by content alone, so code that needs its own name is not kept there.
  const bool keep_name = has_dynamic_import(code);
  std::string disk_path;
  if (!keep_name && !bytecode_cache_dir_.empty() && code.size() <= 1024 * 1024) {
    char hbuf[24];
    std::snprintf(hbuf, sizeof(hbuf), "%016llx", static_cast<unsigned long long>(h));
    disk_path = bytecode_cache_dir_ + "/" + hbuf + "_" + std::to_string(code.size()) + ".qbc";
    std::ifstream ifs(disk_path, std::ios::binary);
    if (ifs.is_open()) {
      std::string raw((std::istreambuf_iterator<char>(ifs)), std::istreambuf_iterator<char>());
      if (raw.size() > 8 && raw.compare(0, 8, "DSBC02\0\0", 8) == 0) {
        JSValue fn = JS_ReadObject(ctx, reinterpret_cast<const uint8_t*>(raw.data() + 8),
                                   raw.size() - 8, JS_READ_OBJ_BYTECODE);
        if (!JS_IsException(fn)) {
          script_bc_cache_[std::move(key)].assign(raw.begin() + 8, raw.end());
          script_bc_cache_bytes_ += raw.size() - 8;
          return fn;
        }
        JS_FreeValue(ctx, JS_GetException(ctx));
      }
    }
  }

  std::string buf(code);
  std::string fname(filename);
  JSValue fn = JS_Eval(ctx, buf.c_str(), buf.size(), fname.c_str(),
                       JS_EVAL_TYPE_GLOBAL | JS_EVAL_FLAG_COMPILE_ONLY);
  if (JS_IsException(fn)) return fn;

  size_t len = 0;
  uint8_t* bytes = JS_WriteObject(ctx, &len, fn, bytecode_flags(keep_name));
  if (bytes && len > 0) {
    JSValue stripped_fn = JS_ReadObject(ctx, bytes, len, JS_READ_OBJ_BYTECODE);
    if (!disk_path.empty() && len <= 1024 * 1024) {
      static std::atomic<uint64_t> g_qbc_seq{1};
      std::error_code ec;
      std::filesystem::create_directories(bytecode_cache_dir_, ec);
      std::string tmp_p = disk_path + ".tmp." + std::to_string(::getpid()) + "." +
                          std::to_string(g_qbc_seq.fetch_add(1, std::memory_order_relaxed));
      std::ofstream ofs(tmp_p, std::ios::binary | std::ios::trunc);
      if (ofs.is_open()) {
        ofs.write("DSBC02\0\0", 8);
        ofs.write(reinterpret_cast<const char*>(bytes), static_cast<std::streamsize>(len));
        ofs.flush();
        bool write_ok = ofs.good();
        ofs.close();
        if (write_ok) {
          std::filesystem::rename(tmp_p, disk_path, ec);
          if (ec) {
            std::error_code rm_ec;
            std::filesystem::remove(tmp_p, rm_ec);
          }
        } else {
          std::error_code rm_ec;
          std::filesystem::remove(tmp_p, rm_ec);
        }
      }
    }
    if (len <= 1024 * 1024) {
      if (script_bc_cache_.size() >= 32 || script_bc_cache_bytes_ + len > 2 * 1024 * 1024) {
        script_bc_cache_.clear();
        script_bc_cache_bytes_ = 0;
      }
      script_bc_cache_[std::move(key)].assign(bytes, bytes + len);
      script_bc_cache_bytes_ += len;
    }
    js_free(ctx, bytes);
    if (!JS_IsException(stripped_fn)) {
      JS_FreeValue(ctx, fn);
      return stripped_fn;
    }
    JS_FreeValue(ctx, JS_GetException(ctx));
  }
  return fn;
}

class JsEngine::RuntimeScope {
 public:
  explicit RuntimeScope(JsEngine* self)
      : self_(self), lk_(self->shared_rt_->mutex()) {
    // Tabs share one runtime across threads; QuickJS measures stack depth per thread.
    if (self_->rt_ && self_->scope_depth_ == 0) JS_UpdateStackTop(self_->rt_);
    if (self_->rt_ && self_->scope_depth_++ == 0) {
      JS_SetInterruptHandler(self_->rt_, JsEngine::interrupt_handler, self_);
      JS_SetModuleLoaderFunc(self_->rt_, JsEngine::module_normalize_cb, JsEngine::module_loader_cb, self_);
      enter_alloc_ = self_->shared_rt_->alloc_bytes();
      if (self_->shared_rt_->active_contexts() == 1 && self_->tab_alloc_bytes_ > enter_alloc_) {
        self_->tab_alloc_bytes_ = enter_alloc_;
      }
      size_t lim = self_->cfg_.js_memory_limit_bytes;
      size_t eff = 0;
      if (lim > 0) {
        size_t remaining = (lim > self_->tab_alloc_bytes_) ? (lim - self_->tab_alloc_bytes_) : 0;
        if (remaining == 0) {
          eff = enter_alloc_ > 0 ? enter_alloc_ : 1;
        } else if (enter_alloc_ < std::numeric_limits<size_t>::max() - remaining) {
          eff = enter_alloc_ + remaining;
        }
      }
      self_->active_mem_limit_ = eff;
      JS_SetMemoryLimit(self_->rt_, eff);
    }
  }
  ~RuntimeScope() {
    if (self_->rt_ && --self_->scope_depth_ == 0) {
      size_t leave_alloc = self_->shared_rt_->alloc_bytes();
      if (leave_alloc >= enter_alloc_) {
        self_->tab_alloc_bytes_ += (leave_alloc - enter_alloc_);
      } else {
        size_t freed = enter_alloc_ - leave_alloc;
        self_->tab_alloc_bytes_ = (self_->tab_alloc_bytes_ > freed) ? (self_->tab_alloc_bytes_ - freed) : 0;
      }
      if (self_->shared_rt_->active_contexts() == 1 && self_->tab_alloc_bytes_ > leave_alloc) {
        self_->tab_alloc_bytes_ = leave_alloc;
      }
      self_->active_mem_limit_ = 0;
      JS_SetInterruptHandler(self_->rt_, nullptr, nullptr);
      JS_SetModuleLoaderFunc(self_->rt_, nullptr, nullptr, nullptr);
      JS_SetMemoryLimit(self_->rt_, 0);
    }
  }
  RuntimeScope(const RuntimeScope&) = delete;
  RuntimeScope& operator=(const RuntimeScope&) = delete;

 private:
  JsEngine* self_;
  size_t enter_alloc_ = 0;
  std::lock_guard<std::recursive_mutex> lk_;
};

JsEngine::JsEngine(const BrowserConfig& cfg,
                   const SecurityPolicy& policy,
                   DomTree& dom,
                   StyleEngine& style,
                   ParsedUrl& page_url,
                   HttpClient& http,
                   CookieJar& cookies,
                   std::shared_ptr<SharedJsRuntime> shared_rt,
                   LayoutEngine* external_layout,
                   CanvasEngine* external_canvas)
    : cfg_(cfg),
      policy_(policy),
      dom_(dom),
      style_(style),
      page_url_(page_url),
      http_(http),
      cookies_(cookies),
      shared_rt_(shared_rt ? std::move(shared_rt)
                           : SharedJsRuntime::acquire_default(cfg.js_stack_limit_bytes)),
      layout_ptr_(external_layout ? external_layout : &owned_layout_),
      canvas_ptr_(external_canvas ? external_canvas : &owned_canvas_),
      egress_dlp_(cfg.egress_dlp) {
  dlp_policy_.enabled = cfg.egress_dlp;
  dlp_policy_.block_pii = cfg.block_pii;
  dlp_policy_.custom_secrets = cfg.dlp_secrets;
  dlp_policy_.custom_patterns = cfg.dlp_patterns;
  init_runtime();
}

struct JsEngine::PseudoWorkerSlot {
  uint32_t id = 0;
  JSRuntime* rt = nullptr;
  JSContext* ctx = nullptr;
  std::chrono::steady_clock::time_point deadline{};
  std::deque<std::pair<std::string, std::string>> outbox;  // (kind, json_or_err)
  bool closed = false;
  ~PseudoWorkerSlot() {
    if (ctx) JS_FreeContext(ctx);
    if (rt) JS_FreeRuntime(rt);
  }
};

JsEngine::~JsEngine() {
  stop_fetch_workers();
  destroy_runtime();
}

int JsEngine::interrupt_handler(JSContext*, void* opaque) {
  auto* self = static_cast<JsEngine*>(opaque);
  if (cancelled() || std::chrono::steady_clock::now() >= self->deadline_) {
    self->timed_out_ = true;
    return 1;
  }
  return 0;
}

std::string JsEngine::resolve_import_specifier(std::string_view base,
                                               std::string_view specifier) const {
  std::string spec(specifier);
  auto it = import_map_.find(spec);
  if (it != import_map_.end()) {
    auto r = resolve_url(base_url(), it->second);
    return r ? r->href : it->second;
  }
  // Prefix entries ending with '/'
  for (const auto& [k, v] : import_map_) {
    if (k.ends_with('/') && spec.starts_with(k)) {
      std::string mapped = v + spec.substr(k.size());
      auto r = resolve_url(base_url(), mapped);
      return r ? r->href : mapped;
    }
  }
  // Code from eval() or new Function() has a base such as "<input>".
  std::string eff_base = parse_url(base) && base != page_url_.href ? std::string(base) : base_url();
  auto r = resolve_url(eff_base, spec);
  return r ? r->href : spec;
}

char* JsEngine::module_normalize_cb(JSContext* ctx,
                                    const char* base_name,
                                    const char* name,
                                    void* opaque) {
  auto* self = static_cast<JsEngine*>(opaque);
  std::string resolved = self->resolve_import_specifier(base_name ? base_name : "", name ? name : "");
  char* out = static_cast<char*>(js_malloc(ctx, resolved.size() + 1));
  if (!out) return nullptr;
  std::memcpy(out, resolved.c_str(), resolved.size() + 1);
  return out;
}

// Bundlers write a module's static imports first, so reading stops at the first other statement.
static std::vector<std::string> leading_imports(std::string_view s) {
  std::vector<std::string> out;
  size_t i = 0;
  auto skip_space = [&] {
    for (;;) {
      while (i < s.size() && (std::isspace(static_cast<unsigned char>(s[i])) || s[i] == ';')) ++i;
      if (s.substr(i, 2) == "//") i = s.find('\n', i);
      else if (s.substr(i, 2) == "/*") i = s.find("*/", i) == std::string_view::npos ? s.size() : s.find("*/", i) + 2;
      else return;
      i = std::min(i, s.size());
    }
  };
  for (skip_space(); i < s.size(); skip_space()) {
    if (s[i] == '"' || s[i] == '\'') {  // "use strict"
      i = s.find(s[i], i + 1);
    } else if (s.substr(i, 6) == "import" && i + 6 < s.size() &&
               std::string_view(" \t\n{*\"'").contains(s[i + 6])) {
      const size_t open = s.find_first_of("\"'", i);
      const size_t close = open == std::string_view::npos ? open : s.find(s[open], open + 1);
      if (close == std::string_view::npos) break;
      out.emplace_back(s.substr(open + 1, close - open - 1));
      i = close;
    } else {
      break;
    }
    if (i == std::string_view::npos) break;
    ++i;
  }
  return out;
}

size_t JsEngine::module_limit() const { return static_cast<size_t>(std::max(cfg_.max_external_scripts, 128)); }

// Fetches a module and everything it imports, one level of imports at a time.
std::string JsEngine::fetch_module_source(const std::string& module_url, std::string* err_out) {
  if (auto it = module_cache_.find(module_url); it != module_cache_.end()) return it->second;

  constexpr size_t kMaxBytes = 8 * 1024 * 1024;
  const auto start = std::chrono::steady_clock::now();
  std::unordered_set<std::string> seen{module_url};
  std::vector<std::string> round{module_url};
  std::string first_error;
  size_t bytes = 0;
  while (!round.empty()) {
    std::vector<std::string> urls;
    for (const auto& u : round) {
      auto parsed = parse_url(u);
      std::string err;
      if (!parsed) {
        err = "invalid module URL: " + u;
      } else if (auto pol = policy_.check_url(*parsed, true); !pol.allowed) {
        err = pol.reason;
      } else if (SecurityPolicy::is_tracker_url(*parsed)) {
        blocked_assets_.fetch_add(1);
        module_cache_[u];
      } else {
        urls.push_back(parsed->href);
      }
      if (u == module_url) first_error = err;
    }
    round.clear();
    if (urls.empty()) break;
    auto fetched = fetch_all(urls, 6, [&](const std::string& u) {
      HttpRequest req;
      req.method = "GET";
      req.url = u;
      req.referer = page_url_.href;
      req.accept = "*/*";
      req.timeout_ms = 5000;
      req.initiator = page_url_.href;
      req.mode = RequestMode::NoCors;
      req.credentials = CredentialsMode::SameOrigin;
      req.block_trackers = true;
      req.firewall = firewall_context();
      return http_.request(req, cookies_);
    });
    for (size_t i = 0; i < urls.size(); ++i) {
      auto& r = fetched[i];
      if (!r.ok || r.status_code >= 400) {
        if (urls[i] == module_url) first_error = r.ok ? "HTTP " + std::to_string(r.status_code) : r.error;
        continue;
      }
      bytes += r.body.size();
      const std::string& body = module_cache_[urls[i]] = std::move(r.body);
      for (const auto& spec : leading_imports(body)) {
        std::string u = resolve_import_specifier(urls[i], spec);
        if (seen.size() + loaded_module_urls_.size() < module_limit() && bytes < kMaxBytes &&
            !module_cache_.count(u) && !loaded_module_urls_.count(u) && seen.insert(u).second) {
          round.push_back(std::move(u));
        }
      }
    }
  }

  // Waiting for the network is not the script's running time.
  const auto wait = std::min(std::chrono::steady_clock::now() - start, module_wait_left_);
  module_wait_left_ -= wait;
  module_wait_credit_ += wait;
  deadline_ += wait;
  if (deadline_cap_ != std::chrono::steady_clock::time_point::max()) deadline_cap_ += wait;

  if (err_out) *err_out = first_error;
  auto it = module_cache_.find(module_url);
  return it != module_cache_.end() ? it->second : std::string{};
}

JSModuleDef* JsEngine::module_loader_cb(JSContext* ctx,
                                        const char* module_name,
                                        void* opaque) {
  auto* self = static_cast<JsEngine*>(opaque);
  if (self->deadline_ != std::chrono::steady_clock::time_point{} &&
      std::chrono::steady_clock::now() >= self->deadline_) {
    self->timed_out_ = true;
    JS_ThrowReferenceError(ctx, "Module load budget exceeded");
    return nullptr;
  }
  if (self->loaded_module_urls_.size() >= self->module_limit()) {
    JS_ThrowReferenceError(ctx, "External module fetch limit reached");
    return nullptr;
  }
  std::string url = module_name ? module_name : "";
  std::string err;
  std::string code = self->fetch_module_source(url, &err);
  if (!err.empty()) {
    JS_ThrowReferenceError(ctx, "Failed to load module '%s': %s", url.c_str(), err.c_str());
    return nullptr;
  }
  self->loaded_module_urls_.insert(url);
  JSValue func_val = JS_Eval(ctx, code.c_str(), code.size(), url.c_str(),
                             JS_EVAL_TYPE_MODULE | JS_EVAL_FLAG_COMPILE_ONLY);
  if (JS_IsException(func_val)) return nullptr;
  auto* m = static_cast<JSModuleDef*>(JS_VALUE_GET_PTR(func_val));
  JSValue meta = JS_GetImportMeta(ctx, m);
  if (!JS_IsException(meta)) {
    JS_DefinePropertyValueStr(ctx, meta, "url", JS_NewString(ctx, url.c_str()), JS_PROP_C_W_E);
    JS_FreeValue(ctx, meta);
  }
  JS_FreeValue(ctx, func_val);
  return m;
}

void JsEngine::load_import_map(std::string_view json_str) {
  if (auto j = Json::parse(json_str); j && j->is_object()) {
    if (const Json* imp = j->find("imports"); imp && imp->is_object()) {
      for (const auto& [k, v] : imp->as_object()) {
        if (v.is_string()) {
          import_map_[k] = v.as_string_ref();
        }
      }
    }
  }
}

JSValue JsEngine::eval_bytecode_group(JSContext* ctx, int group_id) {
  const auto& bc = shared_rt_->bytecode_group(group_id);
  const char* src = SharedJsRuntime::source_group(group_id);
  if (!bc.empty()) {
    JSValue fn = JS_ReadObject(ctx, bc.data(), bc.size(),
                               JS_READ_OBJ_BYTECODE | JS_READ_OBJ_ROM_DATA);
    if (!JS_IsException(fn)) {
      return JS_EvalFunction(ctx, fn);
    }
    JS_FreeValue(ctx, JS_GetException(ctx));
  }
  if (src) {
    return JS_Eval(ctx, src, std::strlen(src), "<bootstrap>", JS_EVAL_TYPE_GLOBAL);
  }
  return JS_UNDEFINED;
}

bool JsEngine::load_ext_group(JSContext* ctx, int group_id) {
  if (group_id < 1 || group_id > 7) return false;
  uint8_t bit = static_cast<uint8_t>(1u << group_id);
  if (loaded_ext_mask_ & bit) return true;
  loaded_ext_mask_ |= bit;
  JSValue ret = eval_bytecode_group(ctx, group_id);
  bool ok = !JS_IsException(ret);
  if (!ok) {
    add_console_log("[ext load error] " + extract_exception_string());
  }
  JS_FreeValue(ctx, ret);
  return ok;
}

void JsEngine::init_runtime() {
  stop_fetch_workers();
  destroy_runtime();
  shutting_down_.store(false);
  fetch_stop_ = std::stop_source{};
  loaded_ext_mask_ = 0;
  tab_alloc_bytes_ = 0;
  scope_depth_ = 0;
  active_mem_limit_ = 0;
  has_buffered_obs_records_ = false;
  dom_.set_track_mutations(false);
  dom_.clear_pending_mutations();

  ctx_ = shared_rt_->create_context();
  rt_ = shared_rt_->ensure_runtime();
  if (!ctx_ || !rt_) return;

  RuntimeScope scope(this);
  JS_SetContextOpaque(ctx_, this);

  JSValue global = JS_GetGlobalObject(ctx_);
  JS_SetPropertyFunctionList(ctx_, global, kHostFuncs, static_cast<int>(std::size(kHostFuncs)));
  JS_FreeValue(ctx_, global);

  deadline_ = std::chrono::steady_clock::now() + std::chrono::milliseconds(1500);
  timed_out_ = false;
  JSValue boot = eval_bytecode_group(ctx_, 0);
  if (JS_IsException(boot)) {
    add_console_log("[bootstrap error] " + extract_exception_string());
  }
  JS_FreeValue(ctx_, boot);
  JS_RunGC(rt_);
}

void JsEngine::reap_finished_fetch_threads() {
  for (auto it = fetch_threads_.begin(); it != fetch_threads_.end();) {
    if (it->done && it->done->load(std::memory_order_acquire)) {
      if (it->thread.joinable()) it->thread.join();
      it = fetch_threads_.erase(it);
    } else {
      ++it;
    }
  }
}

void JsEngine::stop_fetch_workers() {
  shutting_down_.store(true);
  fetch_stop_.request_stop();
  fetch_cv_.notify_all();
  for (auto& w : fetch_threads_) {
    if (w.thread.joinable()) w.thread.join();
  }
  fetch_threads_.clear();
  std::lock_guard<std::mutex> lk(fetch_mu_);
  inflight_fetches_.clear();
  completed_fetches_.clear();
}

void JsEngine::destroy_runtime() {
  ws_clients_.clear();
  workers_.clear();
  if (webrtc_registry_ && !owned_rtc_peers_.empty()) {
    for (uint32_t pid : owned_rtc_peers_) webrtc_registry_->close_peer(pid);
    owned_rtc_peers_.clear();
  }
  if (ctx_) {
    {
      std::lock_guard<std::recursive_mutex> lk(shared_rt_->mutex());
      for (auto& [id, slot] : wasm_slots_) {
        for (auto& [k, fn] : slot.js_imports) JS_FreeValue(ctx_, fn);
      }
      wasm_slots_.clear();
      for (JSValue p : pending_module_promises_) {
        JS_FreeValue(ctx_, p);
      }
      pending_module_promises_.clear();
      JS_FreeValue(ctx_, std::exchange(cdp_bridge_, JS_UNDEFINED));
    }
    shared_rt_->free_context(ctx_);
    ctx_ = nullptr;
  }
  if (layout_ptr_ == &owned_layout_) layout_ptr_->clear();
  rt_ = nullptr;
  tab_alloc_bytes_ = 0;
  scope_depth_ = 0;
  active_mem_limit_ = 0;
  has_buffered_obs_records_ = false;
}

void JsEngine::reset() {
  focused_node_ = 0;
  dom_mutated_ = false;
  styles_dirty_ = false;
  url_changed_ = false;
  new_url_.clear();
  pending_submit_form_id_ = 0;
  pending_submit_submitter_id_ = 0;
  pending_dialogs_.clear();
  accept_dialogs_ = false;  // a newly loaded page starts unapproved
  pending_popups_.clear();
  console_logs_.clear();
  script_errors_ = false;
  import_map_.clear();
  std::unordered_map<std::string, std::string>().swap(module_cache_);
  std::unordered_set<std::string>().swap(loaded_module_urls_);
  module_wait_left_ = kModuleWait;
  added_scripts_.clear();
  added_script_count_ = 0;
  timed_out_ = false;
  init_runtime();
}

std::string JsEngine::extract_exception_string() {
  size_t saved_lim = active_mem_limit_;
  if (rt_) JS_SetMemoryLimit(rt_, 0);
  JSValue exc = JS_GetException(ctx_);
  std::string msg;
  if (JS_IsNull(exc)) {
    msg = timed_out_ ? "JS execution timeout" : "RangeError: JS memory limit exceeded";
  } else {
    msg = js_to_std(ctx_, exc);
  }
  JS_FreeValue(ctx_, exc);
  if (rt_) JS_SetMemoryLimit(rt_, saved_lim);
  return msg;
}

namespace {
// Policy checks happen per hop inside HttpClient. A service worker only answers its own origin.
HttpResponse run_js_http_with_policy(const HttpRequest& req,
                                     HttpClient& http,
                                     const SecurityPolicy& policy,
                                     CookieJar& cookies,
                                     const std::shared_ptr<ServiceWorkerManager>& sw_manager,
                                     std::atomic<size_t>& blocked_assets) {
  HttpResponse resp;
  auto target = parse_url(req.url);
  if (!target) {
    resp.error = "invalid URL";
    return resp;
  }
  if (sw_manager && sw_manager->has_registrations() && !SecurityPolicy::is_tracker_url(*target)) {
    auto page = parse_url(req.initiator);
    if (page && page->origin == target->origin) {
      const FirewallContext& fw = *req.firewall;
      if (auto swr = sw_manager->intercept_fetch(req, http, policy, cookies, fw.allowed_domains,
                                                 fw.dlp, fw.read_only)) {
        return std::move(*swr);
      }
    }
  }
  resp = http.request(req, cookies);
  if (resp.blocked_by_policy) blocked_assets.fetch_add(1);
  return resp;
}
}  // namespace

std::shared_ptr<const FirewallContext> JsEngine::firewall_context() const {
  auto fw = std::make_shared<FirewallContext>();
  fw->allowed_domains = allowed_domains_;
  fw->dlp = dlp_policy_;
  fw->dlp.enabled = egress_dlp_ && dlp_policy_.enabled;
  fw->read_only = read_only_;
  fw->session_headers = default_headers_;
  fw->header_scope = header_scope_;
  return fw;
}

HttpResponse JsEngine::execute_sync_xhr(HttpRequest req) {
  req.block_trackers = true;
  req.firewall = firewall_context();
  std::string req_method = req.method;
  std::string req_url = req.url;
  HttpResponse resp = run_js_http_with_policy(
      req, http_, policy_, cookies_, sw_manager_, blocked_assets_);
  NetworkEntry ne;
  ne.kind = "xhr";
  ne.method = req_method;
  ne.url = resp.final_url.empty() ? req_url : resp.final_url;
  ne.status_code = resp.status_code;
  ne.content_type = resp.content_type();
  ne.bytes = resp.body.size();
  ne.elapsed_ms = resp.elapsed_ms;
  ne.ok = resp.ok;
  ne.blocked = resp.blocked_by_policy;
  ne.error = resp.error;
  if (resp.ok && !resp.body.empty()) {
    ne.body_preview = resp.body.substr(0, std::min<size_t>(resp.body.size(), 4096));
  }
  record_network(std::move(ne));
  return resp;
}

void JsEngine::enqueue_async_fetch(uint64_t req_id, HttpRequest req, std::string kind) {
  if (shutting_down_.load()) return;
  reap_finished_fetch_threads();
  req.block_trackers = true;
  req.firewall = firewall_context();
  {
    std::lock_guard<std::mutex> lk(fetch_mu_);
    inflight_fetches_[req_id] = std::chrono::steady_clock::now();
  }
  auto done_flag = std::make_shared<std::atomic<bool>>(false);
  auto sw_copy = sw_manager_;
  // A request that may change data on the server is left to finish.
  const bool stoppable = req.method.empty() || req.method == "GET" || req.method == "HEAD";
  // Launch lightweight reapable worker thread (NEVER touches QuickJS!)
  std::thread th([this, req_id, r = std::move(req), k = std::move(kind), done_flag,
                  sw_copy = std::move(sw_copy),
                  stop = stoppable ? fetch_stop_.get_token() : std::stop_token{}]() mutable {
    RequestScope scope(std::move(stop));
    std::string req_method = r.method;
    std::string req_url = r.url;
    HttpResponse resp = run_js_http_with_policy(
        r, http_, policy_, cookies_, sw_copy, blocked_assets_);
    NetworkEntry ne;
    ne.kind = k;
    ne.method = req_method;
    ne.url = resp.final_url.empty() ? req_url : resp.final_url;
    ne.status_code = resp.status_code;
    ne.content_type = resp.content_type();
    ne.bytes = resp.body.size();
    ne.elapsed_ms = resp.elapsed_ms;
    ne.ok = resp.ok;
    ne.blocked = resp.blocked_by_policy;
    ne.error = resp.error;
    if (resp.ok && !resp.body.empty()) {
      ne.body_preview = resp.body.substr(0, std::min<size_t>(resp.body.size(), 4096));
    }
    record_network(std::move(ne));
    {
      std::lock_guard<std::mutex> lk(fetch_mu_);
      inflight_fetches_.erase(req_id);
      if (!shutting_down_.load()) {
        completed_fetches_.push_back({req_id, std::move(resp)});
      }
    }
    done_flag->store(true, std::memory_order_release);
    fetch_cv_.notify_all();
  });
  fetch_threads_.push_back({std::move(th), std::move(done_flag)});
}

int JsEngine::active_fetch_count() const {
  std::lock_guard<std::mutex> lk(fetch_mu_);
  auto now = std::chrono::steady_clock::now();
  int active = 0;
  for (const auto& [id, started] : inflight_fetches_) {
    auto age = std::chrono::duration_cast<std::chrono::milliseconds>(now - started).count();
    // Ignore streaming/long-polling fetches older than 2500 ms so SPAs never hang
    if (age <= 2500) ++active;
  }
  return active;
}

bool JsEngine::fetch_added_script(uint64_t req_id, const std::string& url, uint32_t node_id, bool is_module) {
  if (added_script_count_ >= cfg_.max_external_scripts) return false;
  ++added_script_count_;
  HttpRequest req;
  req.url = url;
  req.referer = page_url_.href;
  req.initiator = page_url_.href;
  req.accept = "*/*";
  req.timeout_ms = 5000;
  req.mode = RequestMode::NoCors;
  req.credentials = CredentialsMode::SameOrigin;
  added_scripts_[req_id] = {node_id, is_module};
  enqueue_async_fetch(req_id, std::move(req), "script");
  return true;
}

// Runs in the middle of the script that inserted it, so promise callbacks must wait for that one.
void JsEngine::run_added_inline_script(uint32_t node_id, const std::string& code, bool is_module) {
  if (!ctx_) return;
  if (is_module) {
    const auto cap = std::exchange(deadline_cap_, deadline_);
    eval_module(code, page_url_.href);
    deadline_ = std::exchange(deadline_cap_, cap);
    return;
  }
  auto run = [&](const std::string& src, const char* name) {
    JSValue v = JS_Eval(ctx_, src.c_str(), src.size(), name, JS_EVAL_TYPE_GLOBAL);
    if (JS_IsException(v)) add_console_log("[js error] " + extract_exception_string());
    JS_FreeValue(ctx_, v);
  };
  run("__aib_rt.beginScript(" + std::to_string(node_id) + ", true)", "<script-begin>");
  run(code, page_url_.href.c_str());
  run("__aib_rt.endScript()", "<script-end>");
}

void JsEngine::finish_added_script(const CompletedFetch& cf, uint32_t node_id, bool is_module) {
  const bool ok = cf.resp.ok && cf.resp.status_code < 400;
  const auto outer = deadline_;
  const auto cap = std::exchange(deadline_cap_, deadline_);
  const std::string& url = cf.resp.final_url;
  if (ok && is_module) {
    eval_module(cf.resp.body, url);
  } else if (ok) {
    eval_script("__aib_rt.beginScript(" + std::to_string(node_id) + ", true)", "<script-begin>");
    eval_script(cf.resp.body, url);
    eval_script("__aib_rt.endScript()", "<script-end>");
  }
  eval_script("__aib_rt.scriptDone(" + std::to_string(cf.req_id) + (ok ? ", true)" : ", false)"), "<script-done>");
  deadline_cap_ = cap;
  deadline_ = outer;
}

void JsEngine::deliver_completed_fetches() {
  if (!ctx_) return;
  reap_finished_fetch_threads();
  while (true) {
    CompletedFetch cf;
    {
      std::lock_guard<std::mutex> lk(fetch_mu_);
      if (completed_fetches_.empty()) break;
      cf = std::move(completed_fetches_.front());
      completed_fetches_.pop_front();
    }
    if (auto it = added_scripts_.find(cf.req_id); it != added_scripts_.end()) {
      const AddedScript s = it->second;
      added_scripts_.erase(it);
      finish_added_script(cf, s.node_id, s.is_module);
      continue;
    }
    JSValue global = JS_GetGlobalObject(ctx_);
    JSValue fn = JS_GetPropertyStr(ctx_, global, "__aib_resolve_fetch");
    JSValue res_obj = JS_NewObject(ctx_);
    JS_SetPropertyStr(ctx_, res_obj, "ok_net", JS_NewBool(ctx_, cf.resp.ok));
    const bool opaque = cf.resp.opaque;
    JS_SetPropertyStr(ctx_, res_obj, "opaque", JS_NewBool(ctx_, opaque));
    JS_SetPropertyStr(ctx_, res_obj, "status", JS_NewInt32(ctx_, opaque ? 0 : cf.resp.status_code));
    JS_SetPropertyStr(ctx_, res_obj, "url", JS_NewString(ctx_, opaque ? "" : cf.resp.final_url.c_str()));
    JS_SetPropertyStr(ctx_, res_obj, "body", opaque ? JS_NewString(ctx_, "") : js_response_body(ctx_, cf.resp.body));
    JS_SetPropertyStr(ctx_, res_obj, "error", JS_NewString(ctx_, cf.resp.error.c_str()));
    JS_SetPropertyStr(ctx_, res_obj, "headers", js_visible_headers(ctx_, cf.resp, page_url_));

    JSValue args[2] = {JS_NewInt64(ctx_, static_cast<int64_t>(cf.req_id)), res_obj};
    JSValue ret = JS_Call(ctx_, fn, global, 2, args);
    if (JS_IsException(ret)) add_console_log("[fetch resolve] " + extract_exception_string());
    JS_FreeValue(ctx_, ret);
    JS_FreeValue(ctx_, args[0]);
    JS_FreeValue(ctx_, args[1]);
    JS_FreeValue(ctx_, fn);
    JS_FreeValue(ctx_, global);
    flush_microtasks(128);
  }
}

void JsEngine::deliver_mutation_records() {
  if (!ctx_ || (!dom_.has_pending_mutations() && !has_buffered_obs_records_)) return;
  if (!(loaded_ext_mask_ & (1u << 3))) {
    dom_.clear_pending_mutations();
    has_buffered_obs_records_ = false;
    return;
  }
  has_buffered_obs_records_ = false;

  JSValue global = JS_GetGlobalObject(ctx_);
  JSValue fn = JS_GetPropertyStr(ctx_, global, "__aib_deliver_mutations");
  JSValue ret = JS_Call(ctx_, fn, global, 0, nullptr);
  if (JS_IsException(ret)) add_console_log("[mutation] " + extract_exception_string());
  JS_FreeValue(ctx_, ret);
  JS_FreeValue(ctx_, fn);
  JS_FreeValue(ctx_, global);
}

void JsEngine::flush_microtasks(int max_jobs) {
  if (!rt_ || !ctx_) return;
  JSContext* jctx = nullptr;
  for (int i = 0; i < max_jobs; ++i) {
    int rc = JS_ExecutePendingJob(rt_, &jctx);
    if (rc <= 0) break;
  }
}

bool JsEngine::run_frames(int* frames_left, double* ms_left) {
  bool ran = false;
  JSValue global = JS_GetGlobalObject(ctx_);
  JSValue fn = JS_GetPropertyStr(ctx_, global, "__aib_run_frame");
  while (*frames_left > 0 && *ms_left > 0) {
    auto t0 = std::chrono::steady_clock::now();
    JSValue r = JS_Call(ctx_, fn, global, 0, nullptr);
    bool more = !JS_IsException(r) && JS_ToBool(ctx_, r) > 0;
    if (JS_IsException(r)) add_console_log("[frame] " + extract_exception_string());
    JS_FreeValue(ctx_, r);
    if (!more) break;
    ran = true;
    flush_microtasks(128);
    --*frames_left;
    *ms_left -= std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - t0).count();
  }
  JS_FreeValue(ctx_, fn);
  JS_FreeValue(ctx_, global);
  return ran;
}

bool JsEngine::drain_macrotasks_and_timers(int64_t now_ms) {
  if (!ctx_) return false;
  JSValue global = JS_GetGlobalObject(ctx_);
  JSValue fn = JS_GetPropertyStr(ctx_, global, "__aib_drain_macrotasks");
  JSValue arg = JS_NewInt64(ctx_, now_ms);
  JSValue ret = JS_Call(ctx_, fn, global, 1, &arg);
  bool ran = !JS_IsException(ret) && JS_ToBool(ctx_, ret) > 0;
  if (JS_IsException(ret)) add_console_log("[timer] " + extract_exception_string());
  JS_FreeValue(ctx_, ret);
  JS_FreeValue(ctx_, arg);
  JS_FreeValue(ctx_, fn);
  JS_FreeValue(ctx_, global);
  return ran;
}

void JsEngine::track_module_promise(JSValue val) {
  if (JS_IsPromise(val)) {
    JS_PromiseMarkAsHandled(ctx_, val);
    pending_module_promises_.push_back(JS_DupValue(ctx_, val));
  }
}

JsExecResult JsEngine::eval_script(std::string_view code,
                                   std::string_view filename,
                                   bool await_promise) {
  JsExecResult res;
  if (!ctx_) {
    res.ok = false;
    res.error = "JS context not initialized";
    return res;
  }
  RuntimeScope scope(this);
  timed_out_ = false;
  deadline_ = std::chrono::steady_clock::now() + std::chrono::milliseconds(cfg_.js_timeout_ms);
  if (deadline_ > deadline_cap_) deadline_ = deadline_cap_;

  auto value_to_output = [&](JSValueConst v) -> std::string {
    if (JS_IsUndefined(v)) return {};
    if (JS_IsNull(v)) {
      res.kind = JsValueKind::Null;
      return {};
    }
    if (JS_IsString(v)) res.kind = JsValueKind::String;
    else if (JS_IsBool(v)) res.kind = JsValueKind::Boolean;
    else if (JS_IsNumber(v)) res.kind = JsValueKind::Number;
    else if (JS_IsBigInt(v)) res.kind = JsValueKind::BigInt;
    else if (JS_IsSymbol(v)) res.kind = JsValueKind::Symbol;
    else if (JS_IsFunction(ctx_, v)) res.kind = JsValueKind::Function;
    else res.kind = JsValueKind::Object;
    if (res.kind == JsValueKind::Object) {
      JSValue j = JS_JSONStringify(ctx_, v, JS_UNDEFINED, JS_UNDEFINED);
      if (JS_IsException(j)) {
        // Clear pending QuickJS exception (e.g. circular reference) before falling back!
        JSValue exc = JS_GetException(ctx_);
        JS_FreeValue(ctx_, exc);
      } else if (JS_IsString(j)) {
        std::string s = js_to_std(ctx_, j);
        JS_FreeValue(ctx_, j);
        return s;
      } else {
        JS_FreeValue(ctx_, j);
      }
    }
    return js_to_std(ctx_, v);
  };

  JSValue val = JS_UNDEFINED;
  if (!await_promise && code.size() >= 2048) {
    JSValue fn_bc = shared_rt_->get_or_compile_script_bytecode(ctx_, code, filename);
    val = JS_IsException(fn_bc) ? fn_bc : JS_EvalFunction(ctx_, fn_bc);
  } else {
    std::string buf(code);
    std::string fn(filename);
    val = JS_Eval(ctx_, buf.c_str(), buf.size(), fn.c_str(), JS_EVAL_TYPE_GLOBAL);
  }
  if (JS_IsException(val)) {
    res.ok = false;
    res.timed_out = timed_out_;
    res.error = timed_out_ ? "JS execution timeout" : extract_exception_string();
    add_console_log("[js error] " + res.error);
  } else if (await_promise && JS_IsPromise(val)) {
    JS_PromiseMarkAsHandled(ctx_, val);
    drain_until_settled(cfg_.settle_timeout_ms, 20, val);
    auto st = JS_PromiseState(ctx_, val);
    if (st == JS_PROMISE_FULFILLED) {
      JSValue pr = JS_PromiseResult(ctx_, val);
      res.value_str = value_to_output(pr);
      JS_FreeValue(ctx_, pr);
    } else if (st == JS_PROMISE_REJECTED) {
      JSValue pr = JS_PromiseResult(ctx_, val);
      res.ok = false;
      res.error = js_to_std(ctx_, pr);
      JS_FreeValue(ctx_, pr);
    } else {
      res.ok = false;
      res.timed_out = true;
      res.error = "Promise did not settle within timeout";
    }
  } else {
    res.value_str = value_to_output(val);
  }
  JS_FreeValue(ctx_, val);
  flush_microtasks(128);
  deliver_mutation_records();
  flush_microtasks(64);
  res.dom_mutated = dom_mutated_;
  res.console_logs = console_logs_;
  return res;
}

std::optional<Json> JsEngine::cdp_runtime(const std::string& method, const Json& params,
                                          uint64_t doc_id, std::string* err) {
  if (!ctx_) {
    *err = "JS context not initialized";
    return std::nullopt;
  }
  RuntimeScope scope(this);
  timed_out_ = false;
  deadline_ = std::chrono::steady_clock::now() + std::chrono::milliseconds(cfg_.js_timeout_ms);

  auto call = [&](const char* name, int argc, JSValueConst* argv) {
    JSValue fn = JS_GetPropertyStr(ctx_, cdp_bridge_, name);
    JSValue r = JS_Call(ctx_, fn, cdp_bridge_, argc, argv);
    JS_FreeValue(ctx_, fn);
    return r;
  };
  if (JS_IsUndefined(cdp_bridge_)) {
    JSValue make = JS_Eval(ctx_, kCdpBridgeJs, sizeof(kCdpBridgeJs) - 1, "<cdp>", JS_EVAL_TYPE_GLOBAL);
    JSValue doc = JS_NewInt64(ctx_, static_cast<int64_t>(doc_id));
    JSValue bridge = JS_IsException(make) ? make : JS_Call(ctx_, make, JS_UNDEFINED, 1, &doc);
    if (JS_IsException(bridge)) {
      *err = extract_exception_string();
      return std::nullopt;
    }
    JS_FreeValue(ctx_, make);
    cdp_bridge_ = bridge;
  }

  const std::string json = params.dump();
  JSValue text = JS_NewStringLen(ctx_, json.data(), json.size());
  JSValue request = call("prepare", 1, &text);
  JS_FreeValue(ctx_, text);
  if (JS_IsException(request)) {
    extract_exception_string();
    *err = "Could not find object with given id";
    return std::nullopt;
  }

  JSValue reply = JS_UNDEFINED;
  if (method == "Runtime.evaluate" || method == "Runtime.callFunctionOn") {
    JSValue val;
    if (method == "Runtime.evaluate") {
      const std::string code = params.value_str("expression");
      val = JS_Eval(ctx_, code.c_str(), code.size(), "<eval>", JS_EVAL_TYPE_GLOBAL);
    } else {
      val = call("call", 1, &request);
    }
    bool threw = JS_IsException(val);
    if (threw) {
      val = JS_GetException(ctx_);
    } else if (params.value_bool("awaitPromise", false) && JS_IsPromise(val)) {
      JS_PromiseMarkAsHandled(ctx_, val);
      drain_until_settled(cfg_.settle_timeout_ms, 20, val);
      const auto state = JS_PromiseState(ctx_, val);
      if (state == JS_PROMISE_PENDING) {
        *err = "Promise did not settle within timeout";
        JS_FreeValue(ctx_, val);
        JS_FreeValue(ctx_, request);
        return std::nullopt;
      }
      threw = state == JS_PROMISE_REJECTED;
      JSValue settled = JS_PromiseResult(ctx_, val);
      JS_FreeValue(ctx_, val);
      val = settled;
    }
    JSValue args[3] = {val, request, JS_NewBool(ctx_, threw)};
    reply = call("reply", 3, args);
    JS_FreeValue(ctx_, val);
    flush_microtasks(128);
    deliver_mutation_records();
    flush_microtasks(64);
  } else {
    reply = call(method.c_str(), 1, &request);
  }
  JS_FreeValue(ctx_, request);
  if (JS_IsException(reply)) {
    *err = extract_exception_string();
    return std::nullopt;
  }
  auto out = Json::parse(js_to_std(ctx_, reply));
  JS_FreeValue(ctx_, reply);
  if (!out) *err = "Object couldn't be returned by value";
  return out;
}

JsExecResult JsEngine::eval_module(std::string_view code, std::string_view module_url) {
  JsExecResult res;
  if (!ctx_) {
    res.ok = false;
    res.error = "JS context not initialized";
    return res;
  }
  RuntimeScope scope(this);
  timed_out_ = false;
  deadline_ = std::chrono::steady_clock::now() + std::chrono::milliseconds(cfg_.js_timeout_ms);
  if (deadline_ > deadline_cap_) deadline_ = deadline_cap_;

  std::string buf(code);
  std::string fn(module_url);
  JSValue func_val = JS_UNDEFINED;
  bool loaded_from_bc = false;
  std::string mod_bc_path;
  const std::string bc_dir = shared_rt_ ? shared_rt_->bytecode_cache_dir() : std::string{};
  if (!bc_dir.empty() && code.size() >= 256 && code.size() <= 1024 * 1024 && !has_dynamic_import(code)) {
    uint64_t h = 14695981039346656037ULL;
    for (unsigned char c : code) { h ^= c; h *= 1099511628211ULL; }
    char hbuf[24];
    std::snprintf(hbuf, sizeof(hbuf), "%016llx", static_cast<unsigned long long>(h));
    mod_bc_path = bc_dir + "/mod_" + hbuf + "_" + std::to_string(code.size()) + ".qbc";
    std::ifstream ifs(mod_bc_path, std::ios::binary);
    if (ifs.is_open()) {
      std::string raw((std::istreambuf_iterator<char>(ifs)), std::istreambuf_iterator<char>());
      if (raw.size() > 8 && raw.compare(0, 8, "DSBC02\0\0", 8) == 0) {
        JSValue obj = JS_ReadObject(ctx_, reinterpret_cast<const uint8_t*>(raw.data() + 8),
                                    raw.size() - 8, JS_READ_OBJ_BYTECODE);
        if (!JS_IsException(obj) && JS_VALUE_GET_TAG(obj) == JS_TAG_MODULE) {
          if (JS_ResolveModule(ctx_, obj) >= 0) {
            func_val = obj;
            loaded_from_bc = true;
          } else {
            JS_FreeValue(ctx_, obj);
          }
        } else if (JS_IsException(obj)) {
          JS_FreeValue(ctx_, JS_GetException(ctx_));
        } else {
          JS_FreeValue(ctx_, obj);
        }
      }
    }
  }
  if (!loaded_from_bc) {
    func_val = JS_Eval(ctx_, buf.c_str(), buf.size(), fn.c_str(),
                       JS_EVAL_TYPE_MODULE | JS_EVAL_FLAG_COMPILE_ONLY);
    if (!JS_IsException(func_val) && !mod_bc_path.empty()) {
      size_t blen = 0;
      uint8_t* bytes = JS_WriteObject(
          ctx_, &blen, func_val,
          JS_WRITE_OBJ_BYTECODE | JS_WRITE_OBJ_STRIP_SOURCE | JS_WRITE_OBJ_STRIP_DEBUG);
      if (bytes && blen > 0 && blen <= 1024 * 1024) {
        static std::atomic<uint64_t> g_mod_qbc_seq{1};
        std::error_code ec;
        std::filesystem::create_directories(bc_dir, ec);
        std::string tmp_p = mod_bc_path + ".tmp." + std::to_string(::getpid()) + "." +
                            std::to_string(g_mod_qbc_seq.fetch_add(1, std::memory_order_relaxed));
        std::ofstream ofs(tmp_p, std::ios::binary | std::ios::trunc);
        if (ofs.is_open()) {
          ofs.write("DSBC02\0\0", 8);
          ofs.write(reinterpret_cast<const char*>(bytes), static_cast<std::streamsize>(blen));
          ofs.flush();
          bool write_ok = ofs.good();
          ofs.close();
          if (write_ok) {
            std::filesystem::rename(tmp_p, mod_bc_path, ec);
            if (ec) {
              std::error_code rm_ec;
              std::filesystem::remove(tmp_p, rm_ec);
            }
          } else {
            std::error_code rm_ec;
            std::filesystem::remove(tmp_p, rm_ec);
          }
        }
        js_free(ctx_, bytes);
      }
    }
  }
  if (JS_IsException(func_val)) {
    res.ok = false;
    res.error = timed_out_ ? "JS module compile timeout" : extract_exception_string();
    add_console_log("[module error] " + res.error);
    return res;
  }
  auto* m = static_cast<JSModuleDef*>(JS_VALUE_GET_PTR(func_val));
  JSValue meta = JS_GetImportMeta(ctx_, m);
  if (!JS_IsException(meta)) {
    JS_DefinePropertyValueStr(ctx_, meta, "url", JS_NewString(ctx_, fn.c_str()), JS_PROP_C_W_E);
    JS_FreeValue(ctx_, meta);
  }
  JSValue val = JS_EvalFunction(ctx_, func_val);
  if (JS_IsException(val)) {
    res.ok = false;
    res.error = timed_out_ ? "JS module eval timeout" : extract_exception_string();
    add_console_log("[module error] " + res.error);
  } else {
    track_module_promise(val);
  }
  JS_FreeValue(ctx_, val);
  flush_microtasks(128);
  deliver_mutation_records();
  flush_microtasks(64);
  res.dom_mutated = dom_mutated_;
  res.console_logs = console_logs_;
  return res;
}

JsExecResult JsEngine::dispatch_trusted_event(uint32_t node_id,
                                              std::string_view event_type,
                                              std::string_view key,
                                              uint32_t submitter_id) {
  JsExecResult res;
  if (!ctx_) return res;
  RuntimeScope scope(this);
  timed_out_ = false;
  dom_mutated_ = false;
  deadline_ = std::chrono::steady_clock::now() + std::chrono::milliseconds(cfg_.js_timeout_ms);
  if (deadline_ > deadline_cap_) deadline_ = deadline_cap_;

  JSValue global = JS_GetGlobalObject(ctx_);
  JSValue fn = JS_GetPropertyStr(ctx_, global, "__aib_dispatch");
  JSValue args[5] = {
      JS_NewUint32(ctx_, node_id),
      JS_NewStringLen(ctx_, event_type.data(), event_type.size()),
      JS_NewStringLen(ctx_, key.data(), key.size()),
      JS_TRUE,  // isTrusted = true!
      JS_NewUint32(ctx_, submitter_id),
  };
  JSValue ret = JS_Call(ctx_, fn, global, 5, args);
  for (auto& a : args) JS_FreeValue(ctx_, a);
  JS_FreeValue(ctx_, fn);
  JS_FreeValue(ctx_, global);

  if (JS_IsException(ret)) {
    res.ok = false;
    res.timed_out = timed_out_;
    res.error = timed_out_ ? "JS event timeout" : extract_exception_string();
  } else {
    res.default_prevented = (JS_ToBool(ctx_, ret) == 0);
  }
  JS_FreeValue(ctx_, ret);
  flush_microtasks(128);
  deliver_mutation_records();
  flush_microtasks(64);
  res.dom_mutated = dom_mutated_;
  return res;
}

void JsEngine::fire_dom_content_loaded() {
  if (!ctx_) return;
  RuntimeScope scope(this);
  deadline_ = std::chrono::steady_clock::now() + std::chrono::milliseconds(cfg_.js_timeout_ms);
  const char* kCode =
      "document.readyState='complete';"
      "__aib_dispatch(0,'DOMContentLoaded','',true);"
      "__aib_dispatch(0,'load','',true);";
  JSValue ev = JS_Eval(ctx_, kCode, std::strlen(kCode), "<lifecycle>", JS_EVAL_TYPE_GLOBAL);
  if (JS_IsException(ev)) add_console_log("[lifecycle] " + extract_exception_string());
  JS_FreeValue(ctx_, ev);
  flush_microtasks(128);
}

SettleOutcome JsEngine::drain_until_settled(int timeout_ms,
                                            int quiet_ms,
                                            JSValueConst wait_promise) {
  SettleOutcome out;
  if (!ctx_ || !rt_) return out;

  auto t0 = std::chrono::steady_clock::now();
  auto limit = t0 + std::chrono::milliseconds(std::max(100, timeout_ms));
  int needed_quiet = std::max(40, quiet_ms);
  module_wait_credit_ = {};
  double idle_ms = 0;  // time spent waiting since a download or DOM change
  int frames_left = 60;
  double frame_ms_left = 1500;  // a slow CPU needs this long to finish a fade-in; cut short, the text stays hidden
  bool tracking_promise = !JS_IsUndefined(wait_promise) && JS_IsPromise(wait_promise);

  {
    RuntimeScope scope(this);
    JSValue global = JS_GetGlobalObject(ctx_);
    JSValue rfn = JS_GetPropertyStr(ctx_, global, "__aib_reset_settle_budgets");
    if (JS_IsFunction(ctx_, rfn)) {
      JSValue rr = JS_Call(ctx_, rfn, global, 0, nullptr);
      JS_FreeValue(ctx_, rr);
    }
    JS_FreeValue(ctx_, rfn);
    JS_FreeValue(ctx_, global);
  }

  while (std::chrono::steady_clock::now() < (limit += std::exchange(module_wait_credit_, {}))) {
    {
      RuntimeScope scope(this);
      deadline_ = limit;
      bool did_work = false;

      deliver_completed_fetches();
      if (!ws_clients_.empty()) poll_websockets();
      if (!owned_rtc_peers_.empty()) poll_webrtc();
      if (!workers_.empty()) poll_workers();
      if (JS_IsJobPending(rt_)) {
        flush_microtasks(256);
        did_work = true;
      }
      if (dom_.has_pending_mutations() || has_buffered_obs_records_) {
        deliver_mutation_records();
        flush_microtasks(128);
        did_work = true;
      }
      if (drain_macrotasks_and_timers(wall_now_ms())) {
        flush_microtasks(128);
        did_work = true;
      }
      deliver_completed_fetches();

      bool mod_pending = false;
      if (tracking_promise && JS_PromiseState(ctx_, wait_promise) == JS_PROMISE_PENDING) {
        mod_pending = true;
      }
      for (auto it = pending_module_promises_.begin(); it != pending_module_promises_.end();) {
        auto st = JS_PromiseState(ctx_, *it);
        if (st == JS_PROMISE_PENDING) {
          mod_pending = true;
          ++it;
        } else {
          if (st == JS_PROMISE_REJECTED) {
            JSValue err_v = JS_PromiseResult(ctx_, *it);
            add_console_log("[module reject] " + js_to_std(ctx_, err_v));
            JS_FreeValue(ctx_, err_v);
          }
          JS_FreeValue(ctx_, *it);
          it = pending_module_promises_.erase(it);
        }
      }

      int pending_f = active_fetch_count();
      bool has_imm_task = false;
      bool has_any_timers = false;
      {
        JSValue global = JS_GetGlobalObject(ctx_);
        JSValue fn = JS_GetPropertyStr(ctx_, global, "__aib_has_immediate_tasks");
        JSValue arg = JS_NewInt64(ctx_, wall_now_ms());
        JSValue r = JS_Call(ctx_, fn, global, 1, &arg);
        if (!JS_IsException(r)) has_imm_task = JS_ToBool(ctx_, r) > 0;
        JS_FreeValue(ctx_, r);
        JS_FreeValue(ctx_, arg);
        JS_FreeValue(ctx_, fn);

        JSValue fn2 = JS_GetPropertyStr(ctx_, global, "__aib_has_pending_timers");
        JSValue r2 = JS_Call(ctx_, fn2, global, 0, nullptr);
        if (!JS_IsException(r2)) has_any_timers = JS_ToBool(ctx_, r2) > 0;
        JS_FreeValue(ctx_, r2);
        JS_FreeValue(ctx_, fn2);
        JS_FreeValue(ctx_, global);
      }

      // A page that polls with short timers never runs out of them. After a second of waiting with
      // no download or change, they no longer hold the page open. Script run time does not count.
      const auto now = std::chrono::steady_clock::now();
      idle_ms = pending_f > 0 ? 0 : std::min(idle_ms, dom_.ms_since_last_mutation());
      if (idle_ms > 1000) has_imm_task = false;

      auto elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(now - t0).count();
      bool busy = style_.has_visible_busy_indicator(dom_);
      bool busy_ok = !busy || (elapsed > (timeout_ms * 3) / 4);
      double quiet_for = dom_.ms_since_last_mutation();

      bool loop_completely_idle = (!did_work && !mod_pending && pending_f == 0 && !has_imm_task &&
                                   !has_any_timers && !JS_IsJobPending(rt_) &&
                                   !dom_.has_pending_mutations() && !has_buffered_obs_records_ && busy_ok);
      bool quiet_settled = (!did_work && !mod_pending && pending_f == 0 && !has_imm_task &&
                            !JS_IsJobPending(rt_) && !dom_.has_pending_mutations() &&
                            !has_buffered_obs_records_ && quiet_for >= needed_quiet && busy_ok);

      if ((loop_completely_idle || quiet_settled) && run_frames(&frames_left, &frame_ms_left)) continue;

      if (loop_completely_idle || quiet_settled) {
        reap_finished_fetch_threads();
        std::unordered_map<std::string, std::string>().swap(module_cache_);
        JS_RunGC(rt_);
        trim_process_heap();
        out.settled = true;
        out.pending_fetches = 0;
        out.elapsed_ms = std::chrono::duration<double, std::milli>(
                             std::chrono::steady_clock::now() - t0)
                             .count();
        return out;
      }
    }

    // Release shared JSRuntime lock while waiting for async fetch completion or next timer tick!
    std::unique_lock<std::mutex> lk(fetch_mu_);
    if (completed_fetches_.empty()) {
      const auto wait_start = std::chrono::steady_clock::now();
      fetch_cv_.wait_for(lk, std::chrono::milliseconds(10));
      idle_ms += std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - wait_start).count();
    }
  }

  std::unordered_map<std::string, std::string>().swap(module_cache_);
  {
    RuntimeScope scope(this);
    JS_RunGC(rt_);
  }
  trim_process_heap();

  out.settled = false;
  out.pending_fetches = active_fetch_count();
  out.elapsed_ms = std::chrono::duration<double, std::milli>(
                       std::chrono::steady_clock::now() - t0)
                       .count();
  return out;
}

bool JsEngine::consume_url_changed(std::string* out_url) {
  if (!url_changed_) return false;
  url_changed_ = false;
  if (out_url) *out_url = new_url_;
  return true;
}

bool JsEngine::consume_form_submit_request(uint32_t* out_form_id, uint32_t* out_submitter_id) {
  if (pending_submit_form_id_ == 0) return false;
  if (out_form_id) *out_form_id = pending_submit_form_id_;
  if (out_submitter_id) *out_submitter_id = pending_submit_submitter_id_;
  pending_submit_form_id_ = 0;
  pending_submit_submitter_id_ = 0;
  return true;
}

std::vector<DialogInfo> JsEngine::consume_dialogs() {
  std::vector<DialogInfo> out;
  out.swap(pending_dialogs_);
  return out;
}

std::vector<std::string> JsEngine::consume_popups() {
  std::vector<std::string> out;
  out.swap(pending_popups_);
  return out;
}

bool JsEngine::consume_styles_dirty() {
  bool d = styles_dirty_;
  styles_dirty_ = false;
  return d;
}

uint32_t JsEngine::open_websocket(const std::string& url, std::string* err_out) {
  auto ws = std::make_unique<WebSocketClient>();
  // Session headers and cross-site cookies follow the same rules as HTTP subresources.
  HeaderList hdrs;
  std::string http_equiv = url;
  if (http_equiv.starts_with("ws")) http_equiv.replace(0, 2, "http");
  auto target = parse_url(http_equiv);
  const bool in_scope = target && header_scope_ && header_scope_->allows(*target) &&
                        header_scope_->allows(page_url_);
  for (const auto& kv : default_headers_) {
    if (in_scope || is_safelisted_header(kv.first)) hdrs.push_back(kv);
  }
  if (!ws->connect(url, page_url_.origin, hdrs, cookies_, cfg_, policy_,
                   allowed_domains_, egress_dlp_, err_out, &dlp_policy_)) {
    return 0;
  }
  uint32_t id = next_ws_id_++;
  ws_clients_[id] = std::move(ws);
  return id;
}

bool JsEngine::send_websocket(uint32_t ws_id,
                              std::string_view payload,
                              bool binary,
                              std::string* err_out) {
  auto it = ws_clients_.find(ws_id);
  if (it == ws_clients_.end() || !it->second) {
    if (err_out) *err_out = "WebSocket not found";
    return false;
  }
  return it->second->send(payload, binary, policy_, cookies_, egress_dlp_, err_out, &dlp_policy_);
}

void JsEngine::close_websocket(uint32_t ws_id, int code, std::string_view reason) {
  auto it = ws_clients_.find(ws_id);
  if (it != ws_clients_.end()) {
    if (it->second) it->second->close(code, reason);
    ws_clients_.erase(it);
  }
}

bool JsEngine::has_open_websockets() const {
  for (const auto& [id, ws] : ws_clients_) {
    if (ws && ws->is_open()) return true;
  }
  return false;
}

void JsEngine::untrack_rtc_peer(uint32_t id) {
  auto it = std::find(owned_rtc_peers_.begin(), owned_rtc_peers_.end(), id);
  if (it != owned_rtc_peers_.end()) owned_rtc_peers_.erase(it);
}

void JsEngine::poll_webrtc() {
  if (!ctx_ || !webrtc_registry_ || owned_rtc_peers_.empty()) return;
  auto peers_copy = owned_rtc_peers_;
  std::vector<std::pair<uint32_t, WebRtcEvent>> batch;
  for (uint32_t pid : peers_copy) {
    auto evs = webrtc_registry_->poll_events(pid);
    for (auto& ev : evs) batch.emplace_back(pid, std::move(ev));
  }
  if (batch.empty()) return;
  JSValue global = JS_GetGlobalObject(ctx_);
  JSValue rt = JS_GetPropertyStr(ctx_, global, "__aib_rt");
  JSValue fn = JS_GetPropertyStr(ctx_, rt, "dispatchRtcEvent");
  if (JS_IsFunction(ctx_, fn)) {
    for (const auto& [pid, ev] : batch) {
      JSValue args[7];
      args[0] = JS_NewUint32(ctx_, pid);
      args[1] = JS_NewString(ctx_, ev.kind.c_str());
      args[2] = JS_NewUint32(ctx_, ev.channel_id);
      args[3] = JS_NewStringLen(ctx_, ev.label.data(), ev.label.size());
      if (ev.binary) {
        args[4] = JS_NewArrayBufferCopy(ctx_, reinterpret_cast<const uint8_t*>(ev.data.data()), ev.data.size());
      } else {
        args[4] = JS_NewStringLen(ctx_, ev.data.data(), ev.data.size());
      }
      args[5] = JS_NewBool(ctx_, ev.binary);
      args[6] = JS_NewString(ctx_, ev.state.c_str());
      JSValue rv = JS_Call(ctx_, fn, rt, 7, args);
      if (JS_IsException(rv)) JS_FreeValue(ctx_, JS_GetException(ctx_));
      else JS_FreeValue(ctx_, rv);
      for (int i = 0; i < 7; ++i) JS_FreeValue(ctx_, args[i]);
    }
  }
  JS_FreeValue(ctx_, fn);
  JS_FreeValue(ctx_, rt);
  JS_FreeValue(ctx_, global);
}

namespace {

int pw_interrupt(JSContext* ctx, void*) {
  auto* slot = static_cast<JsEngine::PseudoWorkerSlot*>(JS_GetContextOpaque(ctx));
  if (!slot) return 0;
  return std::chrono::steady_clock::now() >= slot->deadline ? 1 : 0;
}

JSValue pw_post_msg(JSContext* ctx, JSValueConst, int argc, JSValueConst* argv) {
  auto* slot = static_cast<JsEngine::PseudoWorkerSlot*>(JS_GetContextOpaque(ctx));
  if (!slot || argc < 1) return JS_UNDEFINED;
  if (slot->outbox.size() < 256) {
    slot->outbox.emplace_back("message", js_to_std(ctx, argv[0]));
  }
  return JS_UNDEFINED;
}

JSValue pw_close(JSContext* ctx, JSValueConst, int, JSValueConst*) {
  auto* slot = static_cast<JsEngine::PseudoWorkerSlot*>(JS_GetContextOpaque(ctx));
  if (slot) slot->closed = true;
  return JS_UNDEFINED;
}

}  // namespace

uint32_t JsEngine::spawn_worker(std::string_view script_or_url, bool is_inline, std::string* err_out) {
  if (workers_.size() >= 4) {
    if (err_out) *err_out = "Worker limit (4) reached";
    return 0;
  }
  std::string code;
  if (is_inline) {
    code = std::string(script_or_url);
  } else {
    auto resolved = resolve_url(base_url(), script_or_url);
    if (!resolved) { if (err_out) *err_out = "Invalid worker URL"; return 0; }
    auto dec = policy_.check_url(*resolved, true);
    if (!dec.allowed) { if (err_out) *err_out = dec.reason; return 0; }
    if (!allowed_domains_.empty() && !SecurityPolicy::matches_domain_list_static(resolved->host, allowed_domains_)) {
      if (err_out) *err_out = "Worker URL blocked by allowed_domains";
      return 0;
    }
    HttpRequest req;
    req.method = "GET";
    req.url = resolved->href;
    req.initiator = page_url_.href;
    req.mode = RequestMode::SameOrigin;
    req.firewall = firewall_context();
    HttpResponse resp = http_.request(req, cookies_);
    if (!resp.ok || resp.status_code != 200) {
      if (err_out) *err_out = resp.blocked_by_policy ? resp.error : "Failed to fetch worker script";
      return 0;
    }
    code = std::move(resp.body);
  }

  auto slot = std::make_unique<PseudoWorkerSlot>();
  slot->id = next_worker_id_++;
  slot->rt = JS_NewRuntime();
  if (!slot->rt) return 0;
  JS_SetMemoryLimit(slot->rt, 4u * 1024u * 1024u);
  JS_SetMaxStackSize(slot->rt, 256u * 1024u);
  JS_SetInterruptHandler(slot->rt, pw_interrupt, nullptr);
  slot->ctx = JS_NewContext(slot->rt);
  if (!slot->ctx) return 0;
  JS_SetContextOpaque(slot->ctx, slot.get());
  JS_UpdateStackTop(slot->rt);
  slot->deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(1500);

  JSValue g = JS_GetGlobalObject(slot->ctx);
  JS_SetPropertyStr(slot->ctx, g, "__aib_pw_post", JS_NewCFunction(slot->ctx, pw_post_msg, "__aib_pw_post", 1));
  JS_SetPropertyStr(slot->ctx, g, "__aib_pw_close", JS_NewCFunction(slot->ctx, pw_close, "__aib_pw_close", 0));
  JS_FreeValue(slot->ctx, g);

  static constexpr char kPwBoot[] = R"JS(
(function(g){
  const _ls=[];
  g.self=g; g.globalThis=g; g.onmessage=null;
  g.console={log(){},warn(){},error(){}};
  g.postMessage=(d)=>__aib_pw_post(JSON.stringify(d===undefined?null:d));
  g.close=()=>__aib_pw_close();
  g.addEventListener=(t,fn)=>{if(t==='message'&&typeof fn==='function')_ls.push(fn);};
  g.__aib_pw_deliver=(raw)=>{let d=null;try{d=JSON.parse(raw);}catch(_){d=raw;}const ev={type:'message',data:d};if(typeof g.onmessage==='function')g.onmessage(ev);for(const fn of _ls)fn(ev);};
})(globalThis);
)JS";
  JSValue bv = JS_Eval(slot->ctx, kPwBoot, sizeof(kPwBoot) - 1, "<worker-boot>", JS_EVAL_TYPE_GLOBAL);
  JS_FreeValue(slot->ctx, bv);
  JSValue uv = JS_Eval(slot->ctx, code.data(), code.size(), "<worker>", JS_EVAL_TYPE_GLOBAL);
  if (JS_IsException(uv)) {
    JSValue exc = JS_GetException(slot->ctx);
    slot->outbox.emplace_back("error", js_to_std(slot->ctx, exc));
    JS_FreeValue(slot->ctx, exc);
  } else {
    JS_FreeValue(slot->ctx, uv);
  }
  JSContext* jctx = nullptr;
  for (int i = 0; i < 64 && JS_ExecutePendingJob(slot->rt, &jctx) > 0; ++i) {}
  uint32_t id = slot->id;
  workers_.emplace(id, std::move(slot));
  return id;
}

bool JsEngine::post_worker(uint32_t id, std::string_view json_msg) {
  auto it = workers_.find(id);
  if (it == workers_.end() || !it->second || it->second->closed) return false;
  auto& slot = *it->second;
  JS_UpdateStackTop(slot.rt);
  slot.deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(1500);
  std::string js = "globalThis.__aib_pw_deliver(" + Json(std::string(json_msg)).dump() + ");";
  JSValue v = JS_Eval(slot.ctx, js.data(), js.size(), "<worker-msg>", JS_EVAL_TYPE_GLOBAL);
  if (JS_IsException(v)) {
    JSValue exc = JS_GetException(slot.ctx);
    slot.outbox.emplace_back("error", js_to_std(slot.ctx, exc));
    JS_FreeValue(slot.ctx, exc);
  } else {
    JS_FreeValue(slot.ctx, v);
  }
  JSContext* jctx = nullptr;
  for (int i = 0; i < 64 && JS_ExecutePendingJob(slot.rt, &jctx) > 0; ++i) {}
  return true;
}

void JsEngine::poll_workers() {
  if (!ctx_ || workers_.empty()) return;
  std::vector<std::tuple<uint32_t, std::string, std::string>> batch;
  for (auto& [id, slot] : workers_) {
    if (!slot) continue;
    while (!slot->outbox.empty()) {
      batch.emplace_back(id, std::move(slot->outbox.front().first), std::move(slot->outbox.front().second));
      slot->outbox.pop_front();
    }
  }
  if (batch.empty()) return;
  JSValue global = JS_GetGlobalObject(ctx_);
  JSValue rt = JS_GetPropertyStr(ctx_, global, "__aib_rt");
  JSValue fn = JS_GetPropertyStr(ctx_, rt, "dispatchWorkerEvent");
  if (JS_IsFunction(ctx_, fn)) {
    for (const auto& [id, kind, payload] : batch) {
      JSValue args[3];
      args[0] = JS_NewUint32(ctx_, id);
      args[1] = JS_NewString(ctx_, kind.c_str());
      if (kind == "message") {
        args[2] = JS_ParseJSON(ctx_, payload.data(), payload.size(), "<worker-json>");
        if (JS_IsException(args[2])) {
          JS_FreeValue(ctx_, JS_GetException(ctx_));
          args[2] = JS_NewStringLen(ctx_, payload.data(), payload.size());
        }
      } else {
        args[2] = JS_NewStringLen(ctx_, payload.data(), payload.size());
      }
      JSValue rv = JS_Call(ctx_, fn, rt, 3, args);
      if (JS_IsException(rv)) JS_FreeValue(ctx_, JS_GetException(ctx_));
      else JS_FreeValue(ctx_, rv);
      for (int i = 0; i < 3; ++i) JS_FreeValue(ctx_, args[i]);
    }
  }
  JS_FreeValue(ctx_, fn);
  JS_FreeValue(ctx_, rt);
  JS_FreeValue(ctx_, global);
}

void JsEngine::terminate_worker(uint32_t id) {
  workers_.erase(id);
}

void JsEngine::poll_websockets() {
  if (!ctx_ || ws_clients_.empty()) return;
  std::vector<std::pair<uint32_t, WebSocketClient::WsEvent>> events;
  for (auto it = ws_clients_.begin(); it != ws_clients_.end();) {
    std::vector<WebSocketClient::WsEvent> evs;
    it->second->poll(evs);
    for (auto& ev : evs) events.emplace_back(it->first, std::move(ev));
    if (!it->second->is_open()) it = ws_clients_.erase(it);
    else ++it;
  }
  if (events.empty()) return;
  JSValue global = JS_GetGlobalObject(ctx_);
  JSValue rt_obj = JS_GetPropertyStr(ctx_, global, "__aib_rt");
  JSValue disp = JS_GetPropertyStr(ctx_, rt_obj, "dispatchWsEvent");
  if (JS_IsFunction(ctx_, disp)) {
    for (const auto& [ws_id, ev] : events) {
      JSValue args[5];
      args[0] = JS_NewUint32(ctx_, ws_id);
      const char* kind = (ev.kind == WebSocketClient::WsEvent::Kind::Message) ? "message"
                       : (ev.kind == WebSocketClient::WsEvent::Kind::Error ? "error" : "close");
      args[1] = JS_NewString(ctx_, kind);
      if (ev.kind == WebSocketClient::WsEvent::Kind::Message && ev.binary) {
        args[2] = JS_NewArrayBufferCopy(ctx_,
                                        reinterpret_cast<const uint8_t*>(ev.data.data()),
                                        ev.data.size());
      } else {
        args[2] = JS_NewStringLen(ctx_, ev.data.data(), ev.data.size());
      }
      args[3] = JS_NewBool(ctx_, ev.binary);
      args[4] = JS_NewInt32(ctx_, ev.code);
      JSValue r = JS_Call(ctx_, disp, rt_obj, 5, args);
      if (JS_IsException(r)) add_console_log("[ws event error] " + extract_exception_string());
      JS_FreeValue(ctx_, r);
      for (auto& a : args) JS_FreeValue(ctx_, a);
    }
  }
  JS_FreeValue(ctx_, disp);
  JS_FreeValue(ctx_, rt_obj);
  JS_FreeValue(ctx_, global);
}

void JsEngine::free_wasm_slot(uint32_t id) {
  auto it = wasm_slots_.find(id);
  if (it == wasm_slots_.end()) return;
  if (ctx_) {
    for (auto& [k, fn] : it->second.js_imports) JS_FreeValue(ctx_, fn);
  }
  wasm_slots_.erase(it);
}

}  // namespace aib
