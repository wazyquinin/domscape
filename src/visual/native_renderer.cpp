#include "visual/native_renderer.hpp"

#include "engine/canvas_engine.hpp"
#include "extract/native_ocr.hpp"

#include <algorithm>
#include <cctype>
#include <chrono>
#include <cmath>
#include <fstream>
#include <string>
#include <vector>

namespace aib {

namespace {

Rgba rgb_u32_to_rgba(uint32_t rgb, uint8_t a = 255) {
  return {static_cast<uint8_t>((rgb >> 16) & 0xFF),
          static_cast<uint8_t>((rgb >> 8) & 0xFF),
          static_cast<uint8_t>(rgb & 0xFF),
          a};
}

std::string collapse_trimmed(std::string_view s) {
  std::string out;
  out.reserve(s.size());
  bool in_ws = true;
  for (char c : s) {
    if (std::isspace(static_cast<unsigned char>(c))) {
      if (!in_ws) {
        out.push_back(' ');
        in_ws = true;
      }
    } else {
      out.push_back(c);
      in_ws = false;
    }
  }
  while (!out.empty() && out.back() == ' ') out.pop_back();
  return out;
}

std::string direct_text_of(const DomTree& dom, uint32_t elem_id) {
  const auto* el = dom.node(elem_id);
  if (!el) return {};
  std::string raw;
  for (uint32_t c = el->first_child; c != 0; c = dom.node(c)->next_sibling) {
    const auto* cn = dom.node(c);
    if (cn && cn->type == DomNodeType::Text) {
      raw += cn->text;
      raw.push_back(' ');
    }
  }
  return collapse_trimmed(raw);
}

Rgba extract_inline_border_color(std::string_view style_attr, Rgba fallback) {
  size_t pos = style_attr.find("border");
  if (pos == std::string_view::npos) return fallback;
  size_t colon = style_attr.find(':', pos);
  if (colon == std::string_view::npos) return fallback;
  size_t semi = style_attr.find(';', colon);
  std::string_view val = (semi == std::string_view::npos)
                             ? style_attr.substr(colon + 1)
                             : style_attr.substr(colon + 1, semi - colon - 1);
  // Look for #hex, rgb(...), or last token.
  size_t hpos = val.find('#');
  if (hpos != std::string_view::npos) {
    size_t end = hpos + 1;
    while (end < val.size() && std::isxdigit(static_cast<unsigned char>(val[end]))) ++end;
    return parse_css_color(val.substr(hpos, end - hpos), fallback);
  }
  size_t rpos = val.find("rgb");
  if (rpos != std::string_view::npos) {
    size_t rp = val.find(')', rpos);
    if (rp != std::string_view::npos) return parse_css_color(val.substr(rpos, rp - rpos + 1), fallback);
  }
  size_t last_sp = val.find_last_of(" \t");
  std::string_view tok = (last_sp == std::string_view::npos) ? val : val.substr(last_sp + 1);
  return parse_css_color(tok, fallback);
}

void blit_canvas_bilinear(uint8_t* dst,
                          int dst_w,
                          int dst_h,
                          const CanvasScene& sc,
                          int dx,
                          int dy,
                          int dw,
                          int dh) {
  if (!dst || dw <= 0 || dh <= 0 || sc.pixels.empty() || sc.width <= 0 || sc.height <= 0) return;
  blit_rgba_bilinear(dst, dst_w, dst_h, sc.pixels.data(), sc.width, sc.height, dx, dy, dw, dh);
}

std::string serialize_dom_subtree(const DomTree& dom, uint32_t root_id, int depth = 0) {
  if (depth > 8) return {};
  const auto* n = dom.node(root_id);
  if (!n) return {};
  if (n->type == DomNodeType::Text) return n->text;
  if (n->type != DomNodeType::Element) return {};
  std::string out = "<" + n->tag;
  for (const auto& [k, v] : n->attrs) {
    out += " " + k + "=\"" + v + "\"";
  }
  if (n->first_child == 0) {
    out += "/>";
    return out;
  }
  out += ">";
  for (uint32_t c = n->first_child; c != 0; c = dom.node(c)->next_sibling) {
    out += serialize_dom_subtree(dom, c, depth + 1);
  }
  out += "</" + n->tag + ">";
  return out;
}

bool decode_data_url_image(std::string_view src, int tw, int th, RgbaImage& out) {
  if (!src.starts_with("data:")) return false;
  size_t comma = src.find(',');
  if (comma == std::string_view::npos) return false;
  std::string_view hdr = src.substr(5, comma - 5);
  std::string_view payload = src.substr(comma + 1);
  std::string bytes;
  if (hdr.find(";base64") != std::string_view::npos) {
    auto v = base64_decode_bytes(payload);
    bytes.assign(reinterpret_cast<const char*>(v.data()), v.size());
  } else {
    bytes.assign(payload);
  }
  if (hdr.find("image/png") != std::string_view::npos) {
    out = NativeOcr::decode_png_to_rgba(bytes);
    return !out.empty();
  }
  if (hdr.find("image/jpeg") != std::string_view::npos || hdr.find("image/jpg") != std::string_view::npos) {
    out = NativeOcr::decode_jpeg_to_rgba(bytes);
    return !out.empty();
  }
  if (hdr.find("image/gif") != std::string_view::npos) {
    out = NativeOcr::decode_gif_to_rgba(bytes);
    return !out.empty();
  }
  if (hdr.find("image/svg+xml") != std::string_view::npos) {
    int rw = std::clamp(tw > 0 ? tw : 128, 1, 1024);
    int rh = std::clamp(th > 0 ? th : 128, 1, 1024);
    if (rasterize_svg_rgba(bytes, rw, rh, out.pixels)) {
      out.width = rw; out.height = rh;
      return true;
    }
  }
  return false;
}

Rgba som_color_for_role(AgentRole role) {
  switch (role) {
    case AgentRole::Link: return {37, 99, 235, 255};      // blue
    case AgentRole::Button: return {22, 163, 74, 255};    // green
    case AgentRole::Textbox:
    case AgentRole::Searchbox:
    case AgentRole::Combobox: return {234, 88, 12, 255};  // orange
    default: return {124, 58, 237, 255};                  // purple
  }
}

}  // namespace

ScreenshotResult NativeRenderer::render(AiTab& tab, const ScreenshotOptions& opts) {
  auto t0 = std::chrono::steady_clock::now();
  ScreenshotResult res;
  res.url = tab.url().href;
  res.final_url = tab.url().href;
  res.format = "png";
  res.mime_type = "image/png";
  res.gpu_requested = opts.gpu ? gpu_preference_to_string(*opts.gpu) : "native";
  res.gpu_selected = "native";
  res.gpu_device_name = "DOMScape Native Pseudo-Renderer (0 MB Chrome)";
  res.browser_binary = "native";
  res.webgl.available = true;
  res.webgl.version = "WebGL 2.0 (DOMScape PseudoGL)";
  res.webgl.vendor = "DOMScape";
  res.webgl.renderer = "DOMScape Zero-Chrome Software WebGL2";

  int vw = std::clamp(opts.width > 0 ? opts.width : 1280, 160, 2048);
  int vh = std::clamp(opts.height > 0 ? opts.height : 720, 160, 4096);
  // The picture has its own size; the page keeps its window and scroll position.
  struct RestoreView {
    LayoutEngine& layout;
    float w = layout.viewport_w(), h = layout.viewport_h(), x = layout.scroll_x(), y = layout.scroll_y();
    ~RestoreView() {
      layout.set_viewport(w, h);
      layout.set_scroll(x, y);
    }
  } restore{tab.layout()};
  tab.layout().set_viewport(static_cast<float>(vw), static_cast<float>(vh));
  tab.layout().set_scroll(0.0f, 0.0f);

  const DomTree& dom = tab.dom();
  const StyleEngine& style = tab.style();
  const CanvasEngine& canvas_eng = tab.canvas_engine();
  // Load inline data: and bounded policy-checked http(s) @font-face WebFonts lazily for gpu="native".
  tab.load_render_fonts();
  const FontEngine* fonts = canvas_eng.fonts();

  if (opts.full_page) {
    float max_bottom = static_cast<float>(vh);
    uint32_t root = dom.body_element() ? dom.body_element() : 0u;
    std::vector<uint32_t> stack{root};
    while (!stack.empty()) {
      uint32_t id = stack.back();
      stack.pop_back();
      const auto* n = dom.node(id);
      if (!n) continue;
      if (n->type == DomNodeType::Element) {
        LayoutRect lr = tab.layout().rect_for(dom, style, id);
        if (lr.visible) {
          max_bottom = std::max(max_bottom, lr.y + lr.height + 16.0f);
        }
      }
      for (uint32_t c = n->first_child; c != 0; c = dom.node(c)->next_sibling) {
        stack.push_back(c);
      }
    }
    vh = std::clamp(static_cast<int>(std::ceil(max_bottom)), vh, 4096);
  }

  // Initialize RGBA framebuffer to <body> computed background (default #ffffff).
  Rgba bg{255, 255, 255, 255};
  if (uint32_t body_id = dom.body_element()) {
    ComputedStyle bcs = style.compute(dom, body_id);
    if (bcs.has_bg_color && !bcs.bg_transparent) bg = rgb_u32_to_rgba(bcs.bg_color_rgb, 255);
  }
  std::vector<uint8_t> fb(static_cast<size_t>(vw) * static_cast<size_t>(vh) * 4u);
  for (size_t i = 0; i < fb.size(); i += 4u) {
    fb[i] = bg.r;
    fb[i + 1] = bg.g;
    fb[i + 2] = bg.b;
    fb[i + 3] = bg.a;
  }

  // Collect visible DOM paint items and sort by (z_index, dfs_order).
  struct PaintItem {
    uint32_t id = 0;
    size_t order = 0;
    int z = 0;
    LayoutRect lr{};
    ComputedStyle cs{};
  };
  std::vector<PaintItem> items;
  uint32_t paint_root = dom.body_element() ? dom.body_element() : 0u;
  std::vector<uint32_t> dfs{paint_root};
  size_t ord = 0;
  while (!dfs.empty()) {
    uint32_t id = dfs.back();
    dfs.pop_back();
    const auto* n = dom.node(id);
    if (!n) continue;
    if (n->type == DomNodeType::Element) {
      if (n->tag == "script" || n->tag == "style" || n->tag == "head" || n->tag == "noscript") continue;
      LayoutRect lr = tab.layout().rect_for(dom, style, id);
      if (!lr.visible) continue;
      ComputedStyle cs = style.compute(dom, id);
      int z = (id == paint_root) ? -1000000 : (cs.has_z_index ? cs.z_index : 0);
      items.push_back({id, ord++, z, lr, std::move(cs)});
      if (n->tag == "svg") continue;  // Paint <svg> subtree atomically via vector rasterizer.
    }
    std::vector<uint32_t> kids;
    for (uint32_t c = n->first_child; c != 0; c = dom.node(c)->next_sibling) kids.push_back(c);
    for (auto it = kids.rbegin(); it != kids.rend(); ++it) dfs.push_back(*it);
  }
  std::stable_sort(items.begin(), items.end(), [](const PaintItem& a, const PaintItem& b) {
    if (a.z != b.z) return a.z < b.z;
    return a.order < b.order;
  });

  for (const auto& pi : items) {
    const auto* n = dom.node(pi.id);
    if (!n) continue;
    int rx = static_cast<int>(std::lround(pi.lr.x));
    int ry = static_cast<int>(std::lround(pi.lr.y));
    int rw = std::max(1, static_cast<int>(std::lround(pi.lr.width)));
    int rh = std::max(1, static_cast<int>(std::lround(pi.lr.height)));
    const ComputedStyle& cs = pi.cs;
    float rad = cs.border_radius_px;

    if (pi.id != paint_root && cs.has_box_shadow) {
      draw_box_shadow_rgba(fb.data(), vw, vh, rx, ry, rw, rh, rad,
                           cs.shadow_ox, cs.shadow_oy, cs.shadow_blur, cs.shadow_alpha);
    }
    uint8_t op_a = static_cast<uint8_t>(std::clamp(static_cast<int>(std::lround(std::clamp(cs.opacity, 0.0f, 1.0f) * 255.0f)), 0, 255));
    if (pi.id != paint_root && cs.has_gradient) {
      if (cs.grad_radial) {
        fill_radial_gradient_rgba(fb.data(), vw, vh, rx, ry, rw, rh, rad,
                                  rgb_u32_to_rgba(cs.grad_c0_rgb, op_a),
                                  rgb_u32_to_rgba(cs.grad_c1_rgb, op_a));
      } else {
        fill_linear_gradient_rgba(fb.data(), vw, vh, rx, ry, rw, rh, rad, cs.grad_angle_deg,
                                  rgb_u32_to_rgba(cs.grad_c0_rgb, op_a),
                                  rgb_u32_to_rgba(cs.grad_c1_rgb, op_a));
      }
    } else if (pi.id != paint_root && cs.has_bg_color && !cs.bg_transparent) {
      fill_round_rect_rgba(fb.data(), vw, vh, rx, ry, rw, rh, rad,
                           rgb_u32_to_rgba(cs.bg_color_rgb, op_a));
    }

    std::string st_attr = n->get_attr("style");
    bool has_inline_border = st_attr.find("border") != std::string::npos || cs.border_width_px > 0.0f;
    bool is_control = (n->tag == "input" || n->tag == "button" || n->tag == "select" ||
                       n->tag == "textarea" || n->tag == "table" || n->tag == "th" || n->tag == "td");
    if (n->tag == "button" && !cs.has_bg_color && !cs.has_gradient) {
      fill_round_rect_rgba(fb.data(), vw, vh, rx, ry, rw, rh, rad > 0.0f ? rad : 4.0f, {241, 245, 249, op_a});
    } else if ((n->tag == "input" || n->tag == "select" || n->tag == "textarea") && !cs.has_bg_color && !cs.has_gradient) {
      fill_round_rect_rgba(fb.data(), vw, vh, rx, ry, rw, rh, rad > 0.0f ? rad : 3.0f, {255, 255, 255, op_a});
    }
    if (has_inline_border || is_control) {
      Rgba bcol = cs.has_border_color
                      ? rgb_u32_to_rgba(cs.border_color_rgb, op_a)
                      : extract_inline_border_color(st_attr, {148, 163, 184, 255});
      if (!cs.has_border_color && op_a < 255) {
        bcol.a = static_cast<uint8_t>((static_cast<uint32_t>(bcol.a) * op_a) / 255u);
      }
      float bw = cs.border_width_px > 0.0f ? cs.border_width_px : 1.0f;
      if (st_attr.find("border") != std::string::npos && cs.border_width_px == 0.0f) bw = 0.0f;
      if (bw > 0.0f) {
        stroke_round_rect_rgba(fb.data(), vw, vh, rx, ry, rw, rh, rad, bw, bcol);
      }
    }

    if (n->tag == "canvas") {
      if (const auto* sc = canvas_eng.find_canvas(pi.id)) {
        blit_canvas_bilinear(fb.data(), vw, vh, *sc, rx, ry, rw, rh);
      } else {
        stroke_rect_rgba(fb.data(), vw, vh, rx, ry, rw, rh, {100, 116, 139, 255}, 1);
      }
    } else if (n->tag == "svg") {
      std::string svg_xml = serialize_dom_subtree(dom, pi.id);
      std::vector<uint8_t> svg_px;
      if (rasterize_svg_rgba(svg_xml, rw, rh, svg_px)) {
        blit_rgba_bilinear(fb.data(), vw, vh, svg_px.data(), rw, rh, rx, ry, rw, rh);
      }
      continue;
    } else if (n->tag == "img") {
      RgbaImage decoded;
      std::string src = n->get_attr("src");
      if (!src.empty() && decode_data_url_image(src, rw, rh, decoded)) {
        blit_rgba_bilinear(fb.data(), vw, vh, decoded.pixels.data(), decoded.width, decoded.height, rx, ry, rw, rh);
      } else {
        fill_round_rect_rgba(fb.data(), vw, vh, rx, ry, rw, rh, rad > 0.0f ? rad : 2.0f, {241, 245, 249, 255});
        stroke_round_rect_rgba(fb.data(), vw, vh, rx, ry, rw, rh, rad > 0.0f ? rad : 2.0f, 1.0f, {148, 163, 184, 255});
        std::string alt = n->get_attr("alt");
        if (!alt.empty()) {
          draw_text_aa(fb.data(), vw, vh, rx + 4, ry + 4, "[img: " + alt + "]",
                       {71, 85, 105, 255}, 1.0f, false, false, true, rx, ry, rw, rh);
        }
      }
    }

    Rgba fg = cs.has_fg_color ? rgb_u32_to_rgba(cs.fg_color_rgb, op_a)
                              : (n->tag == "a" ? Rgba{29, 78, 216, op_a} : Rgba{15, 23, 42, op_a});
    float font_px = cs.has_font_size ? cs.font_size_px : ((n->tag == "h1") ? 28.0f : ((n->tag == "h2") ? 22.0f : 14.0f));
    float tscale = (n->tag == "h1" || n->tag == "h2") ? 2.0f : 1.0f;
    bool bold = (cs.font_weight_num >= 100)
                    ? (cs.font_weight_num >= 600)
                    : (cs.font_weight_bold || n->tag == "h1" || n->tag == "h2" || n->tag == "h3" || n->tag == "strong" || n->tag == "b");
    bool underline = cs.text_underline || (n->tag == "a");
    std::string txt;
    if (n->tag == "input") {
      txt = dom.get_input_value(pi.id);
      if (txt.empty()) txt = n->get_attr("placeholder");
    } else {
      txt = direct_text_of(dom, pi.id);
    }
    if (!txt.empty()) {
      std::vector<std::pair<std::string, float>> var_axes;
      if (cs.font_weight_num >= 100) {
        var_axes.emplace_back("wght", static_cast<float>(cs.font_weight_num));
      }
      // CSS Fonts Module 4: font-variation-settings overrides matching axis tags and adds arbitrary axes.
      for (const auto& [tag, val] : cs.font_variation_settings) {
        bool replaced = false;
        for (auto& existing : var_axes) {
          if (existing.first == tag) { existing.second = val; replaced = true; break; }
        }
        if (!replaced) var_axes.emplace_back(tag, val);
      }
      const bool clip_box = cs.overflow_hidden || n->tag == "input";
      const int tcx = clip_box ? rx : 0;
      const int tcy = clip_box ? ry : 0;
      const int tcw = clip_box ? rw : vw;
      const int tch = clip_box ? rh : vh;
      const int wrap_w = std::max(0, rw - 3);
      if (!(fonts && !cs.font_family.empty() &&
            fonts->draw_text(fb.data(), vw, vh, rx + 3, ry + 3, cs.font_family, txt, font_px,
                             fg, bold, underline, true, tcx, tcy, tcw, tch,
                             var_axes.empty() ? nullptr : &var_axes, wrap_w))) {
        draw_text_aa(fb.data(), vw, vh, rx + 3, ry + 3, txt, fg, tscale, bold, underline, true, rx, ry, rw, rh);
      }
    }
  }

  // Optional Set-of-Marks (@eN) overlay for interactive controls.
  if (opts.som_overlay) {
    for (const auto& an : tab.current_doc().nodes) {
      if (an.ref_id == 0 || an.binding.dom_node_id == 0 || !an.binding.frame_id.empty()) continue;
      LayoutRect lr = tab.layout().rect_for(dom, style, an.binding.dom_node_id);
      if (!lr.visible) continue;
      int rx = static_cast<int>(std::lround(lr.x));
      int ry = static_cast<int>(std::lround(lr.y));
      int rw = std::max(8, static_cast<int>(std::lround(lr.width)));
      int rh = std::max(8, static_cast<int>(std::lround(lr.height)));
      Rgba sc = som_color_for_role(an.role);
      stroke_rect_rgba(fb.data(), vw, vh, rx, ry, rw, rh, sc, 2);
      std::string badge = format_ref(an.ref_id);
      int bw = static_cast<int>(badge.size()) * 6 + 6;
      int bh = 11;
      int bx = std::clamp(rx, 0, std::max(0, vw - bw));
      int by = std::clamp(ry >= bh ? (ry - bh) : ry, 0, std::max(0, vh - bh));
      fill_rect_rgba(fb.data(), vw, vh, bx, by, bw, bh, sc);
      draw_text_5x7(fb.data(), vw, vh, bx + 3, by + 2, badge, {255, 255, 255, 255}, 1);
    }
  }

  // Optional CSS selector crop.
  int out_w = vw;
  int out_h = vh;
  const uint8_t* out_px = fb.data();
  std::vector<uint8_t> cropped;
  if (!opts.selector.empty()) {
    uint32_t target = dom.query_selector(0u, opts.selector);
    if (target == 0) {
      res.ok = false;
      res.error = "Selector not found: " + opts.selector;
      return res;
    }
    LayoutRect lr = tab.layout().rect_for(dom, style, target);
    int cx = std::clamp(static_cast<int>(std::floor(lr.x)), 0, vw - 1);
    int cy = std::clamp(static_cast<int>(std::floor(lr.y)), 0, vh - 1);
    int cw = std::clamp(static_cast<int>(std::ceil(lr.width)), 1, vw - cx);
    int ch = std::clamp(static_cast<int>(std::ceil(lr.height)), 1, vh - cy);
    cropped.resize(static_cast<size_t>(cw) * static_cast<size_t>(ch) * 4u);
    for (int row = 0; row < ch; ++row) {
      size_t src_off = (static_cast<size_t>(cy + row) * static_cast<size_t>(vw) + static_cast<size_t>(cx)) * 4u;
      size_t dst_off = static_cast<size_t>(row) * static_cast<size_t>(cw) * 4u;
      std::copy_n(fb.data() + src_off, static_cast<size_t>(cw) * 4u, cropped.data() + dst_off);
    }
    out_w = cw;
    out_h = ch;
    out_px = cropped.data();
  }

  std::string png = encode_png_rgba(out_px, out_w, out_h);
  if (png.empty()) {
    res.ok = false;
    res.error = "Failed to encode native PNG";
    return res;
  }

  if (!opts.output_path.empty()) {
    std::ofstream ofs(opts.output_path, std::ios::binary | std::ios::trunc);
    if (!ofs.is_open()) {
      res.ok = false;
      res.error = "Failed to write screenshot to: " + opts.output_path;
      return res;
    }
    ofs.write(png.data(), static_cast<std::streamsize>(png.size()));
    ofs.close();
    res.saved_path = opts.output_path;
  }

  res.ok = true;
  res.width = out_w;
  res.height = out_h;
  res.image_bytes = png.size();
  if (opts.return_base64) res.base64_data = base64_encode_bytes(png);
  auto t1 = std::chrono::steady_clock::now();
  res.elapsed_ms = std::chrono::duration<double, std::milli>(t1 - t0).count();
  return res;
}

}  // namespace aib
