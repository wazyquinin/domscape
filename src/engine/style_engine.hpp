#pragma once

#include "engine/dom_tree.hpp"

#include <array>
#include <bitset>
#include <cstdint>
#include <string>
#include <string_view>
#include <unordered_map>
#include <utility>
#include <vector>

namespace aib {

struct ComputedStyle {
  std::string display = "block";
  std::string visibility = "visible";
  float opacity = 1.0f;
  std::string pointer_events = "auto";
  std::string position = "static";
  int z_index = 0;
  bool has_z_index = false;
  bool covers_viewport = false;
  float font_size_px = 16.0f;
  bool has_font_size = false;
  bool stealth_hidden = false;
  bool max_width_only = false;  // stealth_hidden only because of a tiny max-width
  uint32_t fg_color_rgb = 0;
  bool has_fg_color = false;
  uint32_t bg_color_rgb = 0;
  bool has_bg_color = false;
  bool bg_transparent = false;
  bool has_bg_tint = false;  // see-through gradient: both the tint and the backdrop count
  uint32_t bg_tint_rgb = 0;
  // Compact visual rasterizer fields
  float border_radius_px = 0.0f;
  float border_width_px = 0.0f;
  uint32_t border_color_rgb = 0x94A3B8u;
  bool has_border_color = false;
  bool has_gradient = false;
  bool grad_radial = false;
  uint32_t grad_c0_rgb = 0;
  uint32_t grad_c1_rgb = 0;
  float grad_angle_deg = 180.0f;
  bool has_box_shadow = false;
  int shadow_ox = 0;
  int shadow_oy = 3;
  int shadow_blur = 7;
  uint8_t shadow_alpha = 45;
  bool font_weight_bold = false;
  uint16_t font_weight_num = 0;  // 0 = unset/default, else 100..900
  bool text_underline = false;
  bool overflow_hidden = false;
  std::string font_family;
  std::vector<std::pair<std::string, float>> font_variation_settings;
  // Compact box-layout fields (-1.0f means auto/unset for dims)
  float width_px = -1.0f;
  float height_px = -1.0f;
  float width_pct = -1.0f;
  float height_pct = -1.0f;
  float min_width_px = 0.0f;
  float min_height_px = 0.0f;
  float max_width_px = -1.0f;
  float max_height_px = -1.0f;
  float margin_top = 0.0f;
  float margin_right = 0.0f;
  float margin_bottom = 0.0f;
  float margin_left = 0.0f;
  float padding_top = 0.0f;
  float padding_right = 0.0f;
  float padding_bottom = 0.0f;
  float padding_left = 0.0f;
  float top_px = 0.0f;
  float left_px = 0.0f;
  float right_px = 0.0f;
  float bottom_px = 0.0f;
  uint8_t inset_mask = 0;  // 1=top, 2=right, 4=bottom, 8=left
  bool flex_direction_row = true;
  float gap_px = 0.0f;
  uint16_t grid_cols = 0;
};

struct OcclusionResult {
  bool occluded = false;
  uint32_t blocker_id = 0;
  std::string blocker_desc;
};

struct FontFaceRule {
  std::string family;
  std::string src;
  std::string base_url;
  bool bold = false;
};

class StyleEngine {
 public:
  void clear();
  void shrink_cache();
  void shrink_to_fit();
  void add_stylesheet(std::string_view css_text,
                      uint32_t scope_root_id = 0,
                      std::string_view base_url = {});
  // URLs of the @import rules that apply to our desktop viewport, as written in the CSS.
  static std::vector<std::string> find_imports(std::string_view css_text);
  const std::vector<FontFaceRule>& font_faces() const noexcept { return font_faces_; }

  ComputedStyle compute(const DomTree& dom, uint32_t node_id) const;
  bool is_hidden(const DomTree& dom, uint32_t node_id) const;
  // The DOM's innerText: rendered text only, with a line break around each block.
  std::string inner_text(const DomTree& dom, uint32_t node_id) const;
  bool is_stealth_hidden(const DomTree& dom, uint32_t node_id) const;
  // False for a hidden element whose descendants undo the hiding, such as text with its own
  // size inside font-size:0, or white headings on a dark box that inherits dark text.
  bool is_subtree_hidden(const DomTree& dom, uint32_t node_id) const;
  OcclusionResult check_occlusion(const DomTree& dom, uint32_t target_id) const;
  std::vector<uint32_t> find_active_overlays(const DomTree& dom) const;
  bool has_visible_busy_indicator(const DomTree& dom) const;

 private:
  bool cell_shown_by_header(const DomTree& dom, uint32_t cell_id) const;
  bool is_visual_copy(const DomTree& dom, uint32_t node_id) const;
  enum class CssProp : uint8_t {
    Display,
    Visibility,
    Opacity,
    PointerEvents,
    Position,
    ZIndex,
    Inset,
    Top,
    Left,
    Right,
    Bottom,
    Width,
    Height,
    FontSize,
    Color,
    BackgroundColor,
    Overflow,
    Clip,
    ClipPath,
    TextIndent,
    Transform,
    MaxWidth,
    MaxHeight,
    MinWidth,
    MinHeight,
    Margin,
    MarginTop,
    MarginRight,
    MarginBottom,
    MarginLeft,
    Padding,
    PaddingTop,
    PaddingRight,
    PaddingBottom,
    PaddingLeft,
    FlexDirection,
    Gap,
    GridTemplateColumns,
    Border,
    BorderWidth,
    BorderColor,
    BorderRadius,
    BackgroundImage,
    BoxShadow,
    FontWeight,
    FontFamily,
    FontVariationSettings,
    TextDecoration,
  };
  static constexpr size_t kAncestorBits = 2048;
  static constexpr uint16_t kNoKey = 0xFFFF;
  struct StealthState {
    bool has_inset0 = false;
    bool has_top0 = false;
    bool has_left0 = false;
    bool has_right0 = false;
    bool has_bottom0 = false;
    bool full_w = false;
    bool full_h = false;
    bool offscreen = false;
    bool overflow_hidden = false;
    bool tiny_w = false;
    bool tiny_max_w = false;
    bool tiny_h = false;
    bool clip_hidden = false;
    bool text_indent_hidden = false;
    bool transform_hidden = false;
    bool color_transparent = false;
  };
  struct Declaration {
    std::string val;
    CssProp prop = CssProp::Display;
    bool important = false;
  };
  struct Specificity {
    int ids = 0;
    int classes = 0;
    int tags = 0;
    bool operator<(const Specificity& o) const {
      if (ids != o.ids) return ids < o.ids;
      if (classes != o.classes) return classes < o.classes;
      return tags < o.tags;
    }
  };
  struct Rule {
    uint32_t scope_root_id = 0;
    std::string selector;
    Specificity spec;
    size_t order = 0;
    std::vector<Declaration> decls;
    // Tags, classes and ids that some ancestor must have for the selector to match.
    std::array<uint16_t, 4> ancestor_keys{kNoKey, kNoKey, kNoKey, kNoKey};
  };
  struct ScopeRuleIndex {
    std::unordered_map<std::string, std::vector<uint32_t>> by_id;
    std::unordered_map<std::string, std::vector<uint32_t>> by_class;
    std::unordered_map<std::string, std::vector<uint32_t>> by_tag;
    std::unordered_map<std::string, std::vector<uint32_t>> by_attr;
    std::vector<uint32_t> universal;
  };

  static Specificity calc_specificity(std::string_view selector);
  static std::vector<Declaration> parse_declarations(std::string_view body);
  void add_indexed_rule(uint32_t scope_root_id,
                        std::string_view selector,
                        const std::vector<Declaration>& decls);
  void parse_css_block(std::string_view clean,
                       uint32_t scope_root_id,
                       int depth,
                       std::string_view parent_selector = {},
                       std::string_view base_url = {});
  static void apply_declaration(const Declaration& d,
                                ComputedStyle& out,
                                StealthState& st);
  bool check_hidden_internal(const DomTree& dom, uint32_t node_id, bool* out_stealth) const;
  int effective_z_index(const DomTree& dom, uint32_t node_id) const;
  void ensure_cache_version(const DomTree& dom) const;
  static uint16_t ancestor_key(char kind, std::string_view name);
  static std::array<uint16_t, 4> required_ancestors(std::string_view selector);
  const std::bitset<kAncestorBits>& ancestors_under(const DomTree& dom, uint32_t parent) const;

  std::vector<Rule> rules_;
  std::vector<FontFaceRule> font_faces_;
  std::unordered_map<uint32_t, ScopeRuleIndex> scope_index_;
  size_t next_order_ = 0;
  mutable uint64_t cached_dom_version_ = 0;
  mutable std::unordered_map<uint32_t, ComputedStyle> cache_;
  mutable std::vector<int8_t> hidden_cache_;
  // What the ancestors of the last styled node's siblings are called. 0 = not built.
  mutable uint32_t ancestors_parent_ = 0;
  mutable std::bitset<kAncestorBits> ancestors_;
};

}  // namespace aib
