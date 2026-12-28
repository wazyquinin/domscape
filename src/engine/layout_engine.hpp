#pragma once

#include "engine/dom_tree.hpp"
#include "engine/style_engine.hpp"

#include <chrono>
#include <cstdint>
#include <unordered_map>

namespace aib {

struct LayoutRect {
  float x = 0.0f;       // viewport-relative (clientX)
  float y = 0.0f;       // viewport-relative (clientY)
  float width = 0.0f;
  float height = 0.0f;
  float content_width = 0.0f;
  float content_height = 0.0f;
  float scroll_width = 0.0f;
  float scroll_height = 0.0f;
  uint32_t offset_parent_id = 0;
  int z_index = 0;
  bool visible = false;
  bool is_fixed = false;
};

// Zero-pixel semantic CSS layout engine (lazy per DOM version: 0 bytes RAM when never queried).
// Supports block flow, inline flow/wrapping, flex row/column + gap, grid columns + gap,
// absolute/fixed positioning, margin/padding/explicit sizing, text-line wrapping estimation,
// scroll offsets, and z-index-aware elementFromPoint() hit testing.
class LayoutEngine {
 public:
  void set_viewport(float w, float h) noexcept;
  void set_scroll(float sx, float sy) noexcept;
  float viewport_w() const noexcept { return vw_; }
  float viewport_h() const noexcept { return vh_; }
  float scroll_x() const noexcept { return scroll_x_; }
  float scroll_y() const noexcept { return scroll_y_; }
  void clear();

  LayoutRect rect_for(const DomTree& dom, const StyleEngine& style, uint32_t node_id,
                      bool allow_stale = false);
  // Down to the lowest thing on the page, at least one viewport.
  float page_height(const DomTree& dom, const StyleEngine& style);
  uint32_t element_from_point(const DomTree& dom,
                              const StyleEngine& style,
                              float client_x,
                              float client_y);

 private:
  void ensure_layout(const DomTree& dom, const StyleEngine& style, bool allow_stale = false);
  float layout_node(const DomTree& dom,
                    const StyleEngine& style,
                    uint32_t node_id,
                    float doc_x,
                    float doc_y,
                    float avail_w,
                    uint32_t offset_parent_id,
                    int parent_z,
                    bool is_fixed_ctx,
                    bool is_transparent);

  float vw_ = 1280.0f;
  float vh_ = 720.0f;
  float scroll_x_ = 0.0f;
  float scroll_y_ = 0.0f;
  uint64_t cached_version_ = UINT64_MAX;
  // Time spent on layout for this page, and when and how long the last run was.
  std::chrono::steady_clock::duration total_cost_{};
  std::chrono::steady_clock::duration last_cost_{};
  std::chrono::steady_clock::time_point last_end_{};
  float cached_vw_ = -1.0f;
  float cached_vh_ = -1.0f;
  std::unordered_map<uint32_t, LayoutRect> rects_;
};

}  // namespace aib
