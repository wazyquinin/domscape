#include "engine/layout_engine.hpp"

#include <algorithm>
#include <cmath>
#include <cstdlib>
#include <string>

namespace aib {

namespace {

bool is_non_rendered_tag(std::string_view tag) {
  return tag == "head" || tag == "style" || tag == "script" || tag == "meta" ||
         tag == "link" || tag == "title" || tag == "noscript" || tag == "template";
}

float parse_attr_px(const DomNode& n, std::string_view key, float fallback) {
  std::string v = n.get_attr(key);
  if (v.empty()) return fallback;
  float f = std::strtof(v.c_str(), nullptr);
  return f > 0.0f ? f : fallback;
}

float clamp_dim(float val, float min_v, float max_v) {
  if (val < min_v) val = min_v;
  if (max_v >= 0.0f && val > max_v) val = max_v;
  return val;
}

bool is_inline_display(const ComputedStyle& cs, std::string_view tag) {
  if (cs.display == "inline" || cs.display == "inline-block" ||
      cs.display == "inline-flex" || cs.display == "inline-grid") {
    return true;
  }
  if (cs.display == "block" && (tag == "span" || tag == "a" || tag == "b" || tag == "i" ||
                                tag == "em" || tag == "strong" || tag == "small" ||
                                tag == "code" || tag == "label" || tag == "button" ||
                                tag == "input" || tag == "select")) {
    return true;
  }
  return false;
}

float estimate_text_height(std::string_view text, float font_size, float max_w, float& out_w) {
  size_t len = 0;
  bool prev_ws = true;
  for (unsigned char c : text) {
    if (c <= 0x20) {
      if (!prev_ws) {
        ++len;
        prev_ws = true;
      }
    } else {
      ++len;
      prev_ws = false;
    }
  }
  if (len == 0) {
    out_w = 0.0f;
    return 0.0f;
  }
  float fs = font_size > 0.0f ? font_size : 16.0f;
  float char_w = fs * 0.52f;
  float line_h = fs * 1.4f;
  float raw_w = static_cast<float>(len) * char_w;
  float w = max_w > 1.0f ? max_w : 100.0f;
  float lines = std::max(1.0f, std::ceil(raw_w / w));
  out_w = std::min(raw_w, w);
  return lines * line_h;
}

}  // namespace

void LayoutEngine::set_viewport(float w, float h) noexcept {
  if (w > 0.0f) vw_ = w;
  if (h > 0.0f) vh_ = h;
}

void LayoutEngine::set_scroll(float sx, float sy) noexcept {
  scroll_x_ = std::max(0.0f, sx);
  scroll_y_ = std::max(0.0f, sy);
}

void LayoutEngine::clear() {
  rects_.clear();
  cached_version_ = UINT64_MAX;
  total_cost_ = last_cost_ = {};
}

void LayoutEngine::ensure_layout(const DomTree& dom, const StyleEngine& style, bool allow_stale) {
  if (cached_version_ == dom.version() && cached_vw_ == vw_ && cached_vh_ == vh_) {
    return;
  }
  // A page that changes and measures in a loop would lay itself out hundreds of times. Past a fair
  // share of time, its scripts get slightly old sizes instead.
  const auto start = std::chrono::steady_clock::now();
  if (allow_stale && !rects_.empty() && total_cost_ > std::chrono::milliseconds(250) &&
      start - last_end_ < last_cost_ * 10) {
    return;
  }
  rects_.clear();
  uint32_t root = dom.body_element();
  if (root == 0) root = dom.document_element();
  if (root != 0) {
    layout_node(dom, style, root, 0.0f, 0.0f, vw_, 0, 0, false, false);
  }
  cached_version_ = dom.version();
  cached_vw_ = vw_;
  cached_vh_ = vh_;
  last_end_ = std::chrono::steady_clock::now();
  last_cost_ = last_end_ - start;
  total_cost_ += last_cost_;
}

float LayoutEngine::layout_node(const DomTree& dom,
                                const StyleEngine& style,
                                uint32_t node_id,
                                float doc_x,
                                float doc_y,
                                float avail_w,
                                uint32_t offset_parent_id,
                                int parent_z,
                                bool is_fixed_ctx,
                                bool is_transparent) {
  const DomNode* n = dom.node(node_id);
  if (!n) return 0.0f;
  if (n->type == DomNodeType::Document) {
    float cur_y = doc_y;
    for (uint32_t cid = n->first_child; cid != 0;) {
      const DomNode* ch = dom.node(cid);
      uint32_t nxt = ch ? ch->next_sibling : 0;
      cur_y += layout_node(dom, style, cid, doc_x, cur_y, avail_w, offset_parent_id, parent_z, is_fixed_ctx, is_transparent);
      cid = nxt;
    }
    return cur_y - doc_y;
  }
  if (n->type != DomNodeType::Element) return 0.0f;
  if (is_non_rendered_tag(n->tag) || n->has_attr("hidden")) {
    rects_[node_id] = {};
    return 0.0f;
  }

  ComputedStyle cs = style.compute(dom, node_id);
  if (cs.display == "none" || cs.stealth_hidden) {
    rects_[node_id] = {};
    return 0.0f;
  }
  // A transparent element keeps its place: pages fade sections in once they are scrolled to.
  is_transparent = is_transparent || cs.opacity <= 0.0f;

  const bool is_fixed = (cs.position == "fixed") || is_fixed_ctx;
  const bool is_abs = (cs.position == "absolute" || cs.position == "fixed");
  const bool is_positioned = is_abs || cs.position == "relative" || cs.position == "sticky";
  const int eff_z = cs.has_z_index ? cs.z_index : parent_z;
  const uint32_t child_op = is_positioned ? node_id : offset_parent_id;

  float bx = doc_x + cs.margin_left;
  float by = doc_y + cs.margin_top;
  if (cs.position == "fixed") {
    bx = (cs.inset_mask & 8u) ? cs.left_px : 0.0f;
    by = (cs.inset_mask & 1u) ? cs.top_px : 0.0f;
  } else if (cs.position == "absolute") {
    float ref_x = 0.0f, ref_y = 0.0f, ref_w = vw_, ref_h = vh_;
    if (offset_parent_id != 0) {
      if (auto it = rects_.find(offset_parent_id); it != rects_.end()) {
        ref_x = it->second.x;
        ref_y = it->second.y;
        ref_w = it->second.width;
        ref_h = it->second.height;
      }
    }
    bx = (cs.inset_mask & 8u) ? (ref_x + cs.left_px) : bx;
    by = (cs.inset_mask & 1u) ? (ref_y + cs.top_px) : by;
    if (!(cs.inset_mask & 8u) && (cs.inset_mask & 2u) && cs.width_px >= 0.0f) {
      bx = ref_x + ref_w - cs.right_px - cs.width_px;
    }
    if (!(cs.inset_mask & 1u) && (cs.inset_mask & 4u) && cs.height_px >= 0.0f) {
      by = ref_y + ref_h - cs.bottom_px - cs.height_px;
    }
  } else if (cs.position == "relative") {
    if (cs.inset_mask & 8u) bx += cs.left_px;
    else if (cs.inset_mask & 2u) bx -= cs.right_px;
    if (cs.inset_mask & 1u) by += cs.top_px;
    else if (cs.inset_mask & 4u) by -= cs.bottom_px;
  }

  float pad_h = cs.padding_left + cs.padding_right;
  float pad_v = cs.padding_top + cs.padding_bottom;
  float outer_avail = std::max(0.0f, avail_w - cs.margin_left - cs.margin_right);

  float width = outer_avail;
  if (cs.width_px >= 0.0f) {
    width = cs.width_px;
  } else if (cs.width_pct >= 0.0f) {
    width = outer_avail * (cs.width_pct / 100.0f);
  } else if (n->tag == "input") {
    width = 180.0f;
  } else if (n->tag == "textarea") {
    width = 240.0f;
  } else if (n->tag == "select") {
    width = 160.0f;
  } else if (n->tag == "img" || n->tag == "canvas" || n->tag == "svg") {
    width = parse_attr_px(*n, "width", 300.0f);
  } else if (n->tag == "button") {
    std::string txt = dom.text_content(node_id);
    float tw = 0.0f;
    estimate_text_height(txt, cs.font_size_px, 400.0f, tw);
    width = std::max(64.0f, tw + 24.0f);
  }
  width = clamp_dim(width, cs.min_width_px, cs.max_width_px);
  float inner_w = std::max(0.0f, width - pad_h);

  // Store preliminary rect so absolute children can reference parent position.
  LayoutRect lr;
  lr.x = bx;
  lr.y = by;
  lr.width = width;
  lr.offset_parent_id = offset_parent_id;
  lr.z_index = eff_z;
  lr.visible = (cs.visibility != "hidden") && !is_transparent;
  lr.is_fixed = is_fixed;
  rects_[node_id] = lr;

  float content_h = 0.0f;
  float max_child_right = bx + cs.padding_left;
  float cur_x = bx + cs.padding_left;
  float cur_y = by + cs.padding_top;
  float line_h = 0.0f;

  const bool is_flex = (cs.display == "flex" || cs.display == "inline-flex");
  const bool is_grid = (cs.display == "grid" || cs.display == "inline-grid");

  // Collect flow children & absolute children separately
  std::vector<uint32_t> flow_elems;
  for (uint32_t cid = n->first_child; cid != 0;) {
    const DomNode* ch = dom.node(cid);
    uint32_t nxt = ch ? ch->next_sibling : 0;
    if (!ch) { cid = nxt; continue; }
    if (ch->type == DomNodeType::Text) {
      float tw = 0.0f;
      float th = estimate_text_height(ch->text, cs.font_size_px, inner_w, tw);
      if (th > 0.0f) {
        if (cur_x + tw > bx + cs.padding_left + inner_w && cur_x > bx + cs.padding_left) {
          cur_x = bx + cs.padding_left;
          cur_y += line_h;
          line_h = 0.0f;
        }
        line_h = std::max(line_h, th);
        cur_x += tw;
        max_child_right = std::max(max_child_right, cur_x);
      }
      cid = nxt;
      continue;
    }
    if (ch->type != DomNodeType::Element || is_non_rendered_tag(ch->tag) || ch->has_attr("hidden")) {
      cid = nxt;
      continue;
    }
    ComputedStyle ccs = style.compute(dom, cid);
    if (ccs.display == "none" || ccs.stealth_hidden) {
      rects_[cid] = {};
      cid = nxt;
      continue;
    }
    if (ccs.position == "absolute" || ccs.position == "fixed") {
      layout_node(dom, style, cid, bx + cs.padding_left, cur_y, inner_w, child_op, eff_z, is_fixed, is_transparent);
      cid = nxt;
      continue;
    }
    flow_elems.push_back(cid);
    cid = nxt;
  }
  if (line_h > 0.0f) {
    cur_y += line_h;
    line_h = 0.0f;
    cur_x = bx + cs.padding_left;
  }

  if (!flow_elems.empty()) {
    if (is_flex && cs.flex_direction_row) {
      size_t cnt = flow_elems.size();
      float total_gap = cs.gap_px * static_cast<float>(cnt > 0 ? cnt - 1 : 0);
      float slot_w = cnt > 0 ? std::max(0.0f, (inner_w - total_gap) / static_cast<float>(cnt)) : inner_w;
      float fx = bx + cs.padding_left;
      float max_h = 0.0f;
      for (uint32_t cid : flow_elems) {
        float ch_h = layout_node(dom, style, cid, fx, cur_y, slot_w, child_op, eff_z, is_fixed, is_transparent);
        float ch_w = slot_w;
        if (auto it = rects_.find(cid); it != rects_.end()) ch_w = it->second.width;
        fx += ch_w + cs.gap_px;
        max_h = std::max(max_h, ch_h);
        max_child_right = std::max(max_child_right, fx - cs.gap_px);
      }
      cur_y += max_h;
    } else if (is_grid) {
      uint16_t cols = cs.grid_cols > 0 ? cs.grid_cols : 1;
      float total_gap = cs.gap_px * static_cast<float>(cols > 0 ? cols - 1 : 0);
      float cell_w = std::max(0.0f, (inner_w - total_gap) / static_cast<float>(cols));
      float row_y = cur_y;
      float row_h = 0.0f;
      for (size_t i = 0; i < flow_elems.size(); ++i) {
        size_t col = i % cols;
        if (i > 0 && col == 0) {
          row_y += row_h + cs.gap_px;
          row_h = 0.0f;
        }
        float cx = bx + cs.padding_left + static_cast<float>(col) * (cell_w + cs.gap_px);
        float ch_h = layout_node(dom, style, flow_elems[i], cx, row_y, cell_w, child_op, eff_z, is_fixed, is_transparent);
        row_h = std::max(row_h, ch_h);
        max_child_right = std::max(max_child_right, cx + cell_w);
      }
      cur_y = row_y + row_h;
    } else if (is_flex && !cs.flex_direction_row) {
      for (size_t i = 0; i < flow_elems.size(); ++i) {
        if (i > 0) cur_y += cs.gap_px;
        cur_y += layout_node(dom, style, flow_elems[i], bx + cs.padding_left, cur_y, inner_w, child_op, eff_z, is_fixed, is_transparent);
      }
    } else {
      // Standard block + inline flow
      for (uint32_t cid : flow_elems) {
        const DomNode* ch = dom.node(cid);
        ComputedStyle ccs = style.compute(dom, cid);
        bool inl = ch && is_inline_display(ccs, ch->tag);
        if (inl) {
          float ch_h = layout_node(dom, style, cid, cur_x, cur_y, inner_w, child_op, eff_z, is_fixed, is_transparent);
          float ch_w = 0.0f;
          if (auto it = rects_.find(cid); it != rects_.end()) ch_w = it->second.width;
          if (cur_x + ch_w > bx + cs.padding_left + inner_w && cur_x > bx + cs.padding_left) {
            cur_y += line_h;
            cur_x = bx + cs.padding_left;
            line_h = 0.0f;
            ch_h = layout_node(dom, style, cid, cur_x, cur_y, inner_w, child_op, eff_z, is_fixed, is_transparent);
          }
          cur_x += ch_w;
          line_h = std::max(line_h, ch_h);
          max_child_right = std::max(max_child_right, cur_x);
        } else {
          if (line_h > 0.0f) {
            cur_y += line_h;
            cur_x = bx + cs.padding_left;
            line_h = 0.0f;
          }
          cur_y += layout_node(dom, style, cid, bx + cs.padding_left, cur_y, inner_w, child_op, eff_z, is_fixed, is_transparent);
        }
      }
      if (line_h > 0.0f) cur_y += line_h;
    }
  }

  content_h = std::max(0.0f, cur_y - (by + cs.padding_top));
  float height = content_h + pad_v;
  if (cs.height_px >= 0.0f) {
    height = cs.height_px;
  } else if (cs.height_pct >= 0.0f) {
    height = vh_ * (cs.height_pct / 100.0f);
  } else if (n->tag == "input") {
    height = std::max(height, 30.0f);
  } else if (n->tag == "button" || n->tag == "select") {
    height = std::max(height, 32.0f);
  } else if (n->tag == "textarea") {
    height = std::max(height, 80.0f);
  } else if (n->tag == "img" || n->tag == "canvas" || n->tag == "svg") {
    height = parse_attr_px(*n, "height", 150.0f);
  }
  height = clamp_dim(height, cs.min_height_px, cs.max_height_px);

  lr.x = bx;
  lr.y = by;
  lr.width = width;
  lr.height = height;
  lr.content_width = std::max(inner_w, max_child_right - (bx + cs.padding_left));
  lr.content_height = content_h;
  lr.scroll_width = std::max(width, max_child_right - bx + cs.padding_right);
  lr.scroll_height = std::max(height, content_h + pad_v);
  lr.offset_parent_id = offset_parent_id;
  lr.z_index = eff_z;
  lr.visible = (cs.visibility != "hidden") && !is_transparent;
  lr.is_fixed = is_fixed;
  rects_[node_id] = lr;

  if (is_abs) return 0.0f;
  return height + cs.margin_top + cs.margin_bottom;
}

LayoutRect LayoutEngine::rect_for(const DomTree& dom, const StyleEngine& style, uint32_t node_id, bool allow_stale) {
  ensure_layout(dom, style, allow_stale);
  auto it = rects_.find(node_id);
  if (it == rects_.end()) return {};
  LayoutRect out = it->second;
  if (!out.is_fixed && (out.visible || out.width > 0.0f || out.height > 0.0f)) {
    out.x -= scroll_x_;
    out.y -= scroll_y_;
  }
  return out;
}

float LayoutEngine::page_height(const DomTree& dom, const StyleEngine& style) {
  ensure_layout(dom, style, /*allow_stale=*/true);
  float bottom = vh_;
  for (const auto& [_, r] : rects_) {
    if (!r.is_fixed) bottom = std::max(bottom, r.y + r.height);
  }
  return bottom;
}

uint32_t LayoutEngine::element_from_point(const DomTree& dom,
                                          const StyleEngine& style,
                                          float client_x,
                                          float client_y) {
  ensure_layout(dom, style);
  uint32_t best_id = 0;
  int best_z = -2147483648;
  uint32_t best_depth = 0;

  for (const auto& [nid, r] : rects_) {
    if (!r.visible || r.width <= 0.0f || r.height <= 0.0f) continue;
    float vx = r.is_fixed ? r.x : (r.x - scroll_x_);
    float vy = r.is_fixed ? r.y : (r.y - scroll_y_);
    if (client_x < vx || client_y < vy || client_x > vx + r.width || client_y > vy + r.height) {
      continue;
    }
    ComputedStyle cs = style.compute(dom, nid);
    if (cs.pointer_events == "none") continue;
    uint32_t depth = 0;
    const DomNode* cur = dom.node(nid);
    while (cur && cur->parent != 0 && depth < 128) {
      ++depth;
      cur = dom.node(cur->parent);
    }
    if (best_id == 0 || r.z_index > best_z || (r.z_index == best_z && depth >= best_depth)) {
      best_id = nid;
      best_z = r.z_index;
      best_depth = depth;
    }
  }
  return best_id;
}

}  // namespace aib
