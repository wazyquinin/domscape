#pragma once

#include "core/json.hpp"
#include "engine/dom_tree.hpp"
#include "engine/glsl_vm.hpp"
#include "visual/font_engine.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <map>
#include <memory>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

namespace aib {

struct Rgba {
  uint8_t r = 0;
  uint8_t g = 0;
  uint8_t b = 0;
  uint8_t a = 255;
};

// Shared pure-C++ 2D raster & PNG encoding primitives (reused by NativeRenderer).
Rgba parse_css_color(std::string_view css, Rgba fallback = {0, 0, 0, 255});
void blend_pixel(uint8_t* rgba, int buf_w, int buf_h, int x, int y, Rgba color);
void fill_rect_rgba(uint8_t* rgba,
                    int buf_w,
                    int buf_h,
                    int x,
                    int y,
                    int w,
                    int h,
                    Rgba color,
                    int clip_x = 0,
                    int clip_y = 0,
                    int clip_w = -1,
                    int clip_h = -1);
void stroke_rect_rgba(uint8_t* rgba,
                      int buf_w,
                      int buf_h,
                      int x,
                      int y,
                      int w,
                      int h,
                      Rgba color,
                      int thickness = 1,
                      int clip_x = 0,
                      int clip_y = 0,
                      int clip_w = -1,
                      int clip_h = -1);
void draw_line_rgba(uint8_t* rgba,
                    int buf_w,
                    int buf_h,
                    int x0,
                    int y0,
                    int x1,
                    int y1,
                    Rgba color,
                    int thickness = 1,
                    int clip_x = 0,
                    int clip_y = 0,
                    int clip_w = -1,
                    int clip_h = -1);
void fill_circle_rgba(uint8_t* rgba,
                      int buf_w,
                      int buf_h,
                      int cx,
                      int cy,
                      int r,
                      Rgba color,
                      int clip_x = 0,
                      int clip_y = 0,
                      int clip_w = -1,
                      int clip_h = -1);
void stroke_circle_rgba(uint8_t* rgba,
                        int buf_w,
                        int buf_h,
                        int cx,
                        int cy,
                        int r,
                        Rgba color,
                        int thickness = 1,
                        int clip_x = 0,
                        int clip_y = 0,
                        int clip_w = -1,
                        int clip_h = -1);
void draw_text_5x7(uint8_t* rgba,
                   int buf_w,
                   int buf_h,
                   int x,
                   int y,
                   std::string_view text,
                   Rgba color,
                   int scale = 1,
                   int clip_x = 0,
                   int clip_y = 0,
                   int clip_w = -1,
                   int clip_h = -1);
void fill_round_rect_rgba(uint8_t* rgba,
                          int buf_w,
                          int buf_h,
                          int x,
                          int y,
                          int w,
                          int h,
                          float radius,
                          Rgba color,
                          int clip_x = 0,
                          int clip_y = 0,
                          int clip_w = -1,
                          int clip_h = -1);
void stroke_round_rect_rgba(uint8_t* rgba,
                            int buf_w,
                            int buf_h,
                            int x,
                            int y,
                            int w,
                            int h,
                            float radius,
                            float thickness,
                            Rgba color,
                            int clip_x = 0,
                            int clip_y = 0,
                            int clip_w = -1,
                            int clip_h = -1);
void fill_linear_gradient_rgba(uint8_t* rgba,
                               int buf_w,
                               int buf_h,
                               int x,
                               int y,
                               int w,
                               int h,
                               float radius,
                               float angle_deg,
                               Rgba c0,
                               Rgba c1,
                               int clip_x = 0,
                               int clip_y = 0,
                               int clip_w = -1,
                               int clip_h = -1);
void fill_radial_gradient_rgba(uint8_t* rgba,
                               int buf_w,
                               int buf_h,
                               int x,
                               int y,
                               int w,
                               int h,
                               float radius,
                               Rgba c0,
                               Rgba c1,
                               int clip_x = 0,
                               int clip_y = 0,
                               int clip_w = -1,
                               int clip_h = -1);
void draw_box_shadow_rgba(uint8_t* rgba,
                          int buf_w,
                          int buf_h,
                          int x,
                          int y,
                          int w,
                          int h,
                          float radius,
                          int offset_x = 0,
                          int offset_y = 3,
                          int blur = 6,
                          uint8_t alpha = 42,
                          Rgba shadow_rgb = {15, 23, 42, 255});
void draw_text_aa(uint8_t* rgba,
                  int buf_w,
                  int buf_h,
                  int x,
                  int y,
                  std::string_view text,
                  Rgba color,
                  float scale = 1.0f,
                  bool bold = false,
                  bool underline = false,
                  bool word_wrap = false,
                  int clip_x = 0,
                  int clip_y = 0,
                  int clip_w = -1,
                  int clip_h = -1);
void blit_rgba_bilinear(uint8_t* dst,
                        int dst_w,
                        int dst_h,
                        const uint8_t* src,
                        int src_w,
                        int src_h,
                        int dx,
                        int dy,
                        int dw,
                        int dh);
bool rasterize_svg_rgba(std::string_view svg_markup,
                        int target_w,
                        int target_h,
                        std::vector<uint8_t>& dst_rgba);
std::vector<uint8_t> base64_decode_bytes(std::string_view b64);
std::string encode_png_rgba(const uint8_t* rgba, int w, int h);
std::string base64_encode_bytes(std::string_view bytes);
const uint8_t* font_5x7_glyph(char ch);

struct CanvasOp {
  std::string kind;
  float x = 0.0f;
  float y = 0.0f;
  float w = 0.0f;
  float h = 0.0f;
  std::string text;
  std::string color;
};

struct WebGlDrawCall {
  std::string mode;
  int first = 0;
  int count = 0;
  uint32_t program_id = 0;
};

struct GlVertexAttrib {
  bool enabled = false;
  uint32_t buffer_id = 0;
  int size = 4;
  uint32_t type = 0x1406u;  // GL_FLOAT
  int stride = 0;
  size_t offset = 0;
  std::array<float, 4> generic_val = {0.0f, 0.0f, 0.0f, 1.0f};
};

struct CanvasGradientSpec {
  bool active = false;
  bool radial = false;
  float x0 = 0, y0 = 0, r0 = 0;
  float x1 = 0, y1 = 0, r1 = 0;
  std::vector<std::pair<float, Rgba>> stops;
};

struct CanvasStateSnapshot {
  std::array<float, 6> xform = {1.0f, 0.0f, 0.0f, 1.0f, 0.0f, 0.0f};
  Rgba fill_rgba = {0, 0, 0, 255};
  Rgba stroke_rgba = {0, 0, 0, 255};
  std::string fill_css = "#000000";
  std::string stroke_css = "#000000";
  CanvasGradientSpec fill_grad;
  float line_width = 1.0f;
  float global_alpha = 1.0f;
  float font_size_px = 10.0f;
  std::string font_family;
  std::string font_variation_css;
  std::vector<std::pair<std::string, float>> font_variation_settings;
};

struct CanvasScene {
  uint32_t dom_id = 0;
  int width = 300;
  int height = 150;
  std::string context_type;  // "2d", "webgl", "webgl2"
  CanvasStateSnapshot state;
  std::vector<CanvasStateSnapshot> state_stack;
  std::vector<std::pair<float, float>> path_pts;
  std::vector<size_t> subpath_starts;
  std::vector<CanvasOp> ops;
  std::vector<uint8_t> pixels;  // lazy RGBA8 buffer (w * h * 4)

  // WebGL software 3D pipeline state
  static constexpr size_t kMaxGlBufferBytes = 2u * 1024u * 1024u;
  Rgba clear_rgba = {0, 0, 0, 0};
  int vp_x = 0;
  int vp_y = 0;
  int vp_w = -1;
  int vp_h = -1;
  bool depth_test_enabled = false;
  bool depth_mask_enabled = true;
  bool blend_enabled = false;
  uint32_t blend_src = 0x0302u;  // GL_SRC_ALPHA
  uint32_t blend_dst = 0x0303u;  // GL_ONE_MINUS_SRC_ALPHA
  bool cull_enabled = false;
  uint32_t cull_mode = 0x0405u;  // GL_BACK
  bool scissor_enabled = false;
  int sc_x = 0, sc_y = 0, sc_w = 0, sc_h = 0;
  std::array<bool, 4> color_mask = {true, true, true, true};
  std::vector<float> depth_buffer;
  uint32_t current_program_id = 0;
  uint32_t bound_array_buffer = 0;
  uint32_t bound_element_buffer = 0;
  uint32_t active_tex_unit = 0;
  std::array<uint32_t, 8> bound_textures{};
  uint32_t bound_framebuffer = 0;
  struct GlSoftFramebuffer {
    uint32_t color_tex_id = 0;
    uint32_t color_target = 0x0DE1u;
    int color_level = 0;
    std::vector<float> depth_buffer;
  };
  std::map<uint32_t, GlSoftFramebuffer> gl_framebuffers;
  std::map<uint32_t, GlSoftTexture> gl_textures;
  size_t total_gl_tex_bytes = 0;
  static constexpr size_t kMaxGlTexBytes = 4u * 1024u * 1024u;
  std::map<uint32_t, std::string> shaders;
  std::map<uint32_t, uint32_t> shader_types;
  std::map<uint32_t, GlslShader> compiled_shaders;
  std::map<uint32_t, bool> programs;
  std::map<uint32_t, GlslProgram> linked_programs;
  std::map<uint32_t, std::vector<uint32_t>> program_shaders;
  std::map<uint32_t, std::map<std::string, int>> program_attrib_locs;
  std::map<uint32_t, size_t> buffers;
  std::map<uint32_t, std::vector<uint8_t>> gl_buffer_data;
  size_t total_gl_buffer_bytes = 0;
  std::array<GlVertexAttrib, 8> attribs{};
  std::map<std::string, std::string> uniforms;
  std::map<std::string, std::vector<float>> uniform_floats;
  std::map<std::string, int> uniform_ints;
  std::vector<WebGlDrawCall> draw_calls;
  uint64_t total_vertices = 0;
  bool pixels_dirty = false;
  uint32_t rect_count = 0;
  uint32_t text_count = 0;
  uint32_t path_count = 0;
  bool is_offscreen = false;

  std::vector<uint8_t>& ensure_pixels();
  std::vector<float>& ensure_depth();
  const std::vector<uint8_t>& pixels_readonly() const noexcept { return pixels; }
};

// Lazy zero-overhead pure-C++ Canvas 2D + WebGL2 semantic & pixel engine.
// Allocates 0 bytes unless a <canvas> or OffscreenCanvas calls getContext() or draws.
class CanvasEngine {
 public:
  static constexpr int kMaxDim = 2048;
  static constexpr size_t kMaxPixelBytes = 16u * 1024u * 1024u;
  static constexpr size_t kMaxCanvases = 16u;
  static constexpr size_t kMaxOps = 2048u;
  static constexpr size_t kMaxPathPts = 4096u;
  static constexpr size_t kMaxStackDepth = 32u;
  static constexpr size_t kMaxDrawCalls = 512u;

  void clear();
  bool has_canvases() const noexcept { return !scenes_.empty(); }
  size_t canvas_count() const noexcept { return scenes_.size(); }
  FontEngine& ensure_fonts();
  const FontEngine* fonts() const noexcept { return fonts_.get(); }
  float measure_text_width(uint32_t dom_id, std::string_view text) const;

  CanvasScene* ensure_canvas(uint32_t dom_id, int w, int h, std::string_view ctx_type);
  const CanvasScene* find_canvas(uint32_t dom_id) const;
  CanvasScene* find_canvas_mut(uint32_t dom_id);
  void resize_canvas(uint32_t dom_id, int w, int h);

  // Canvas 2D operations
  void op_set_style(uint32_t dom_id,
                    std::string_view fill_css,
                    std::string_view stroke_css,
                    float line_w,
                    float alpha,
                    float font_px);
  void op_set_font_family(uint32_t dom_id, std::string_view family);
  void op_set_font_variation_settings(uint32_t dom_id, std::string_view css_val);
  void op_clear_rect(uint32_t dom_id, float x, float y, float w, float h);
  void op_fill_rect(uint32_t dom_id, float x, float y, float w, float h);
  void op_stroke_rect(uint32_t dom_id, float x, float y, float w, float h);
  void op_fill_text(uint32_t dom_id, std::string_view text, float x, float y);
  void op_stroke_text(uint32_t dom_id, std::string_view text, float x, float y);
  void op_begin_path(uint32_t dom_id);
  void op_move_to(uint32_t dom_id, float x, float y);
  void op_line_to(uint32_t dom_id, float x, float y);
  void op_rect_path(uint32_t dom_id, float x, float y, float w, float h);
  void op_arc(uint32_t dom_id, float cx, float cy, float r, float start_ang, float end_ang, bool ccw);
  void op_close_path(uint32_t dom_id);
  void op_fill_path(uint32_t dom_id);
  void op_stroke_path(uint32_t dom_id);
  void op_save(uint32_t dom_id);
  void op_restore(uint32_t dom_id);
  void op_translate(uint32_t dom_id, float tx, float ty);
  void op_scale(uint32_t dom_id, float sx, float sy);
  void op_rotate(uint32_t dom_id, float angle_rad);
  void op_set_transform(uint32_t dom_id, float a, float b, float c, float d, float e, float f);
  void op_set_gradient(uint32_t dom_id, const CanvasGradientSpec& grad);
  void op_clear_gradient(uint32_t dom_id);
  void op_quadratic_curve_to(uint32_t dom_id, float cpx, float cpy, float x, float y);
  void op_bezier_curve_to(uint32_t dom_id, float cp1x, float cp1y, float cp2x, float cp2y, float x, float y);
  void op_round_rect(uint32_t dom_id, float x, float y, float w, float h, float r);
  void op_ellipse(uint32_t dom_id, float cx, float cy, float rx, float ry, float rot, float start_a, float end_a, bool ccw);
  bool op_draw_image_data_url(uint32_t dom_id, std::string_view data_url, float dx, float dy, float dw, float dh);

  // Pixel I/O
  std::vector<uint8_t> get_image_data(uint32_t dom_id, int x, int y, int w, int h) const;
  void put_image_data(uint32_t dom_id, int dx, int dy, int w, int h, const uint8_t* rgba, size_t len);
  std::string to_png_bytes(uint32_t dom_id) const;
  std::string to_data_url_png(uint32_t dom_id) const;

  // WebGL / WebGL2 software 3D pipeline operations
  void webgl_clear_color(uint32_t dom_id, float r, float g, float b, float a);
  void webgl_clear(uint32_t dom_id, uint32_t mask);
  void webgl_viewport(uint32_t dom_id, int x, int y, int w, int h);
  void webgl_shader_source(uint32_t dom_id, uint32_t shader_id, std::string_view src, uint32_t shader_type = 0);
  bool webgl_compile_shader(uint32_t dom_id, uint32_t shader_id);
  bool webgl_get_shader_status(uint32_t dom_id, uint32_t shader_id) const;
  std::string webgl_get_shader_log(uint32_t dom_id, uint32_t shader_id) const;
  void webgl_attach_shader(uint32_t dom_id, uint32_t prog_id, uint32_t shader_id);
  void webgl_bind_attrib_location(uint32_t dom_id, uint32_t prog_id, int loc, std::string_view name);
  int webgl_get_attrib_location(uint32_t dom_id, uint32_t prog_id, std::string_view name) const;
  void webgl_link_program(uint32_t dom_id, uint32_t prog_id);
  bool webgl_get_program_status(uint32_t dom_id, uint32_t prog_id) const;
  std::string webgl_get_program_log(uint32_t dom_id, uint32_t prog_id) const;
  void webgl_use_program(uint32_t dom_id, uint32_t prog_id);
  void webgl_bind_buffer(uint32_t dom_id, uint32_t target, uint32_t buffer_id);
  void webgl_buffer_data(uint32_t dom_id, uint32_t target, size_t byte_len, std::string_view float_preview = {});
  void webgl_buffer_data_bytes(uint32_t dom_id, uint32_t target, const uint8_t* data, size_t len);
  void webgl_active_texture(uint32_t dom_id, uint32_t unit_enum);
  void webgl_bind_texture(uint32_t dom_id, uint32_t tex_id);
  void webgl_delete_texture(uint32_t dom_id, uint32_t tex_id);
  void webgl_bind_framebuffer(uint32_t dom_id, uint32_t target, uint32_t fb_id);
  void webgl_framebuffer_texture_2d(uint32_t dom_id, uint32_t target, uint32_t attachment,
                                    uint32_t textarget, uint32_t tex_id, int level);
  void webgl_delete_framebuffer(uint32_t dom_id, uint32_t fb_id);
  uint32_t webgl_check_framebuffer_status(uint32_t dom_id, uint32_t target) const;
  void webgl_tex_image_2d(uint32_t dom_id, int width, int height, uint32_t fmt, const uint8_t* data, size_t len);
  void webgl_tex_param(uint32_t dom_id, uint32_t pname, uint32_t param);
  void webgl_vertex_attrib_pointer(uint32_t dom_id, int loc, int size, uint32_t type, int stride, size_t offset);
  void webgl_enable_vertex_attrib(uint32_t dom_id, int loc, bool enabled);
  void webgl_generic_attrib(uint32_t dom_id, int loc, float x, float y, float z, float w);
  void webgl_set_depth_test(uint32_t dom_id, bool enabled);
  void webgl_set_blend(uint32_t dom_id, bool enabled);
  void webgl_blend_func(uint32_t dom_id, uint32_t src, uint32_t dst);
  void webgl_set_cull(uint32_t dom_id, bool enabled);
  void webgl_cull_face(uint32_t dom_id, uint32_t mode);
  void webgl_depth_mask(uint32_t dom_id, bool flag);
  void webgl_color_mask(uint32_t dom_id, bool r, bool g, bool b, bool a);
  void webgl_set_scissor(uint32_t dom_id, bool enabled);
  void webgl_scissor(uint32_t dom_id, int x, int y, int w, int h);
  void webgl_uniform(uint32_t dom_id, std::string_view name, std::string_view summary);
  void webgl_uniform_floats(uint32_t dom_id, std::string_view name, const float* vals, size_t count);
  void webgl_uniform_int(uint32_t dom_id, std::string_view name, int val);
  void webgl_draw(uint32_t dom_id, std::string_view mode, int first, int count);
  void webgl_draw_elements(uint32_t dom_id, std::string_view mode, int count, uint32_t idx_type, size_t offset);
  std::vector<uint8_t> webgl_read_pixels(uint32_t dom_id, int x, int y, int w, int h) const;

  // Semantic extraction (Fort Knox sanitized & quarantined)
  Json to_json(const DomTree& dom) const;
  std::string to_markdown(const DomTree& dom) const;
  std::string compact_summary(uint32_t dom_id) const;

 private:
  std::unordered_map<uint32_t, CanvasScene> scenes_;
  std::vector<uint32_t> order_;
  std::unique_ptr<FontEngine> fonts_;
};

}  // namespace aib
