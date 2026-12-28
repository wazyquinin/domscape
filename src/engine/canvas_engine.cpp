#include "engine/canvas_engine.hpp"

#include "core/security.hpp"
#include "extract/native_ocr.hpp"

#include <zlib.h>

#include <algorithm>
#include <cctype>
#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <sstream>

namespace aib {

namespace {

constexpr double kPi = 3.14159265358979323846;

// Compact 5x7 ASCII bitmap font (codepoints 32..126, column-major, LSB = top row).
static constexpr uint8_t kFont5x7[95][5] = {
    {0x00, 0x00, 0x00, 0x00, 0x00}, // ' '
    {0x00, 0x00, 0x5F, 0x00, 0x00}, // '!'
    {0x00, 0x07, 0x00, 0x07, 0x00}, // '"'
    {0x14, 0x7F, 0x14, 0x7F, 0x14}, // '#'
    {0x24, 0x2A, 0x7F, 0x2A, 0x12}, // '$'
    {0x23, 0x13, 0x08, 0x64, 0x62}, // '%'
    {0x36, 0x49, 0x55, 0x22, 0x50}, // '&'
    {0x00, 0x05, 0x03, 0x00, 0x00}, // '''
    {0x00, 0x1C, 0x22, 0x41, 0x00}, // '('
    {0x00, 0x41, 0x22, 0x1C, 0x00}, // ')'
    {0x14, 0x08, 0x3E, 0x08, 0x14}, // '*'
    {0x08, 0x08, 0x3E, 0x08, 0x08}, // '+'
    {0x00, 0x50, 0x30, 0x00, 0x00}, // ','
    {0x08, 0x08, 0x08, 0x08, 0x08}, // '-'
    {0x00, 0x60, 0x60, 0x00, 0x00}, // '.'
    {0x20, 0x10, 0x08, 0x04, 0x02}, // '/'
    {0x3E, 0x51, 0x49, 0x45, 0x3E}, // '0'
    {0x00, 0x42, 0x7F, 0x40, 0x00}, // '1'
    {0x42, 0x61, 0x51, 0x49, 0x46}, // '2'
    {0x21, 0x41, 0x45, 0x4B, 0x31}, // '3'
    {0x18, 0x14, 0x12, 0x7F, 0x10}, // '4'
    {0x27, 0x45, 0x45, 0x45, 0x39}, // '5'
    {0x3C, 0x4A, 0x49, 0x49, 0x30}, // '6'
    {0x01, 0x71, 0x09, 0x05, 0x03}, // '7'
    {0x36, 0x49, 0x49, 0x49, 0x36}, // '8'
    {0x06, 0x49, 0x49, 0x29, 0x1E}, // '9'
    {0x00, 0x36, 0x36, 0x00, 0x00}, // ':'
    {0x00, 0x56, 0x36, 0x00, 0x00}, // ';'
    {0x08, 0x14, 0x22, 0x41, 0x00}, // '<'
    {0x14, 0x14, 0x14, 0x14, 0x14}, // '='
    {0x00, 0x41, 0x22, 0x14, 0x08}, // '>'
    {0x02, 0x01, 0x51, 0x09, 0x06}, // '?'
    {0x32, 0x49, 0x79, 0x41, 0x3E}, // '@'
    {0x7E, 0x11, 0x11, 0x11, 0x7E}, // 'A'
    {0x7F, 0x49, 0x49, 0x49, 0x36}, // 'B'
    {0x3E, 0x41, 0x41, 0x41, 0x22}, // 'C'
    {0x7F, 0x41, 0x41, 0x22, 0x1C}, // 'D'
    {0x7F, 0x49, 0x49, 0x49, 0x41}, // 'E'
    {0x7F, 0x09, 0x09, 0x09, 0x01}, // 'F'
    {0x3E, 0x41, 0x49, 0x49, 0x7A}, // 'G'
    {0x7F, 0x08, 0x08, 0x08, 0x7F}, // 'H'
    {0x00, 0x41, 0x7F, 0x41, 0x00}, // 'I'
    {0x20, 0x40, 0x41, 0x3F, 0x01}, // 'J'
    {0x7F, 0x08, 0x14, 0x22, 0x41}, // 'K'
    {0x7F, 0x40, 0x40, 0x40, 0x40}, // 'L'
    {0x7F, 0x02, 0x0C, 0x02, 0x7F}, // 'M'
    {0x7F, 0x04, 0x08, 0x10, 0x7F}, // 'N'
    {0x3E, 0x41, 0x41, 0x41, 0x3E}, // 'O'
    {0x7F, 0x09, 0x09, 0x09, 0x06}, // 'P'
    {0x3E, 0x41, 0x51, 0x21, 0x5E}, // 'Q'
    {0x7F, 0x09, 0x19, 0x29, 0x46}, // 'R'
    {0x46, 0x49, 0x49, 0x49, 0x31}, // 'S'
    {0x01, 0x01, 0x7F, 0x01, 0x01}, // 'T'
    {0x3F, 0x40, 0x40, 0x40, 0x3F}, // 'U'
    {0x1F, 0x20, 0x40, 0x20, 0x1F}, // 'V'
    {0x3F, 0x40, 0x38, 0x40, 0x3F}, // 'W'
    {0x63, 0x14, 0x08, 0x14, 0x63}, // 'X'
    {0x07, 0x08, 0x70, 0x08, 0x07}, // 'Y'
    {0x61, 0x51, 0x49, 0x45, 0x43}, // 'Z'
    {0x00, 0x7F, 0x41, 0x41, 0x00}, // '['
    {0x02, 0x04, 0x08, 0x10, 0x20}, // '\'
    {0x00, 0x41, 0x41, 0x7F, 0x00}, // ']'
    {0x04, 0x02, 0x01, 0x02, 0x04}, // '^'
    {0x40, 0x40, 0x40, 0x40, 0x40}, // '_'
    {0x00, 0x01, 0x02, 0x04, 0x00}, // '`'
    {0x20, 0x54, 0x54, 0x54, 0x78}, // 'a'
    {0x7F, 0x48, 0x44, 0x44, 0x38}, // 'b'
    {0x38, 0x44, 0x44, 0x44, 0x20}, // 'c'
    {0x38, 0x44, 0x44, 0x48, 0x7F}, // 'd'
    {0x38, 0x54, 0x54, 0x54, 0x18}, // 'e'
    {0x08, 0x7E, 0x09, 0x01, 0x02}, // 'f'
    {0x0C, 0x52, 0x52, 0x52, 0x3E}, // 'g'
    {0x7F, 0x08, 0x04, 0x04, 0x78}, // 'h'
    {0x00, 0x44, 0x7D, 0x40, 0x00}, // 'i'
    {0x20, 0x40, 0x44, 0x3D, 0x00}, // 'j'
    {0x7F, 0x10, 0x28, 0x44, 0x00}, // 'k'
    {0x00, 0x41, 0x7F, 0x40, 0x00}, // 'l'
    {0x7C, 0x04, 0x18, 0x04, 0x78}, // 'm'
    {0x7C, 0x08, 0x04, 0x04, 0x78}, // 'n'
    {0x38, 0x44, 0x44, 0x44, 0x38}, // 'o'
    {0x7C, 0x14, 0x14, 0x14, 0x08}, // 'p'
    {0x08, 0x14, 0x14, 0x18, 0x7C}, // 'q'
    {0x7C, 0x08, 0x04, 0x04, 0x08}, // 'r'
    {0x48, 0x54, 0x54, 0x54, 0x20}, // 's'
    {0x04, 0x3F, 0x44, 0x40, 0x20}, // 't'
    {0x3C, 0x40, 0x40, 0x20, 0x7C}, // 'u'
    {0x1C, 0x20, 0x40, 0x20, 0x1C}, // 'v'
    {0x3C, 0x40, 0x30, 0x40, 0x3C}, // 'w'
    {0x44, 0x28, 0x10, 0x28, 0x44}, // 'x'
    {0x0C, 0x50, 0x50, 0x50, 0x3C}, // 'y'
    {0x44, 0x64, 0x54, 0x4C, 0x44}, // 'z'
    {0x00, 0x08, 0x36, 0x41, 0x00}, // '{'
    {0x00, 0x00, 0x7F, 0x00, 0x00}, // '|'
    {0x00, 0x41, 0x36, 0x08, 0x00}, // '}'
    {0x08, 0x04, 0x08, 0x10, 0x08}, // '~'
};

std::string lower_trim(std::string_view s) {
  while (!s.empty() && std::isspace(static_cast<unsigned char>(s.front()))) s.remove_prefix(1);
  while (!s.empty() && std::isspace(static_cast<unsigned char>(s.back()))) s.remove_suffix(1);
  std::string out;
  out.reserve(s.size());
  for (char c : s) out.push_back(static_cast<char>(std::tolower(static_cast<unsigned char>(c))));
  return out;
}

int hex_nibble(char c) {
  if (c >= '0' && c <= '9') return c - '0';
  if (c >= 'a' && c <= 'f') return 10 + (c - 'a');
  if (c >= 'A' && c <= 'F') return 10 + (c - 'A');
  return -1;
}

uint8_t clamp_u8(int v) {
  return static_cast<uint8_t>(std::clamp(v, 0, 255));
}

Rgba apply_alpha(Rgba c, float global_alpha) {
  float a = (static_cast<float>(c.a) / 255.0f) * std::clamp(global_alpha, 0.0f, 1.0f);
  c.a = clamp_u8(static_cast<int>(std::lround(a * 255.0f)));
  return c;
}

void write_be32(std::string& out, uint32_t v) {
  out.push_back(static_cast<char>((v >> 24) & 0xFF));
  out.push_back(static_cast<char>((v >> 16) & 0xFF));
  out.push_back(static_cast<char>((v >> 8) & 0xFF));
  out.push_back(static_cast<char>(v & 0xFF));
}

void write_png_chunk(std::string& out, const char type[4], const uint8_t* data, size_t len) {
  write_be32(out, static_cast<uint32_t>(len));
  out.append(type, 4);
  if (len > 0 && data) out.append(reinterpret_cast<const char*>(data), len);
  uLong crc = crc32(0L, Z_NULL, 0);
  crc = crc32(crc, reinterpret_cast<const Bytef*>(type), 4);
  if (len > 0 && data) crc = crc32(crc, data, static_cast<uInt>(len));
  write_be32(out, static_cast<uint32_t>(crc));
}

std::pair<float, float> xform_pt(const std::array<float, 6>& m, float x, float y) {
  return {m[0] * x + m[2] * y + m[4], m[1] * x + m[3] * y + m[5]};
}

bool is_axis_aligned(const std::array<float, 6>& m) {
  return std::fabs(m[1]) < 1e-4f && std::fabs(m[2]) < 1e-4f;
}

std::string rgba_to_hex(Rgba c) {
  char buf[16];
  if (c.a == 255) std::snprintf(buf, sizeof(buf), "#%02x%02x%02x", c.r, c.g, c.b);
  else std::snprintf(buf, sizeof(buf), "#%02x%02x%02x%02x", c.r, c.g, c.b, c.a);
  return buf;
}

std::string sanitize_canvas_str(std::string_view raw,
                                std::vector<std::string>& warnings_out,
                                size_t* redacted_out = nullptr) {
  size_t stripped = 0;
  size_t smuggling = 0;
  std::string clean = SecurityPolicy::sanitize_untrusted_text(raw, true, &stripped, &smuggling);
  size_t redacted = 0;
  std::vector<std::string> sigs;
  int score = 0;
  std::string out = SecurityPolicy::quarantine_text(clean, true, &redacted, &sigs, &score);
  if (smuggling > 0) warnings_out.push_back("canvas_invisible_smuggling");
  if (redacted > 0) {
    if (redacted_out) *redacted_out += redacted;
    for (const auto& s : sigs) warnings_out.push_back("canvas:" + s);
  }
  return out;
}

void fill_polygon_scanline(uint8_t* rgba,
                           int buf_w,
                           int buf_h,
                           const std::vector<std::pair<float, float>>& pts,
                           Rgba color) {
  if (pts.size() < 3 || !rgba || buf_w <= 0 || buf_h <= 0 || color.a == 0) return;
  float min_y = pts[0].second, max_y = pts[0].second;
  for (const auto& p : pts) {
    min_y = std::min(min_y, p.second);
    max_y = std::max(max_y, p.second);
  }
  int y0 = std::max(0, static_cast<int>(std::floor(min_y)));
  int y1 = std::min(buf_h - 1, static_cast<int>(std::ceil(max_y)));
  std::vector<float> xs;
  xs.reserve(pts.size());
  for (int y = y0; y <= y1; ++y) {
    float fy = static_cast<float>(y) + 0.5f;
    xs.clear();
    size_t n = pts.size();
    for (size_t i = 0, j = n - 1; i < n; j = i++) {
      float yi = pts[i].second, yj = pts[j].second;
      if ((yi <= fy && yj > fy) || (yj <= fy && yi > fy)) {
        float t = (fy - yi) / (yj - yi);
        xs.push_back(pts[i].first + t * (pts[j].first - pts[i].first));
      }
    }
    std::sort(xs.begin(), xs.end());
    for (size_t i = 0; i + 1 < xs.size(); i += 2) {
      int x0 = std::max(0, static_cast<int>(std::ceil(xs[i])));
      int x1 = std::min(buf_w - 1, static_cast<int>(std::floor(xs[i + 1])));
      for (int x = x0; x <= x1; ++x) blend_pixel(rgba, buf_w, buf_h, x, y, color);
    }
  }
}

void resolve_clip(int buf_w, int buf_h, int& cx, int& cy, int& cw, int& ch) {
  if (cw < 0) cw = buf_w - cx;
  if (ch < 0) ch = buf_h - cy;
  int x0 = std::max(0, cx);
  int y0 = std::max(0, cy);
  int x1 = std::min(buf_w, cx + cw);
  int y1 = std::min(buf_h, cy + ch);
  cx = x0;
  cy = y0;
  cw = std::max(0, x1 - x0);
  ch = std::max(0, y1 - y0);
}

}  // namespace

Rgba parse_css_color(std::string_view css, Rgba fallback) {
  std::string s = lower_trim(css);
  if (s.empty()) return fallback;
  if (s == "transparent") return {0, 0, 0, 0};

  if (s[0] == '#') {
    std::string_view h = std::string_view(s).substr(1);
    if (h.size() == 3 || h.size() == 4) {
      int r = hex_nibble(h[0]), g = hex_nibble(h[1]), b = hex_nibble(h[2]);
      int a = (h.size() == 4) ? hex_nibble(h[3]) : 15;
      if (r >= 0 && g >= 0 && b >= 0 && a >= 0) {
        return {static_cast<uint8_t>(r * 17), static_cast<uint8_t>(g * 17),
                static_cast<uint8_t>(b * 17), static_cast<uint8_t>(a * 17)};
      }
    } else if (h.size() == 6 || h.size() == 8) {
      int r1 = hex_nibble(h[0]), r2 = hex_nibble(h[1]);
      int g1 = hex_nibble(h[2]), g2 = hex_nibble(h[3]);
      int b1 = hex_nibble(h[4]), b2 = hex_nibble(h[5]);
      int a = 255;
      if (h.size() == 8) {
        int a1 = hex_nibble(h[6]), a2 = hex_nibble(h[7]);
        if (a1 < 0 || a2 < 0) return fallback;
        a = a1 * 16 + a2;
      }
      if (r1 >= 0 && r2 >= 0 && g1 >= 0 && g2 >= 0 && b1 >= 0 && b2 >= 0) {
        return {static_cast<uint8_t>(r1 * 16 + r2), static_cast<uint8_t>(g1 * 16 + g2),
                static_cast<uint8_t>(b1 * 16 + b2), static_cast<uint8_t>(a)};
      }
    }
    return fallback;
  }

  if (s.starts_with("rgb(") || s.starts_with("rgba(")) {
    size_t lp = s.find('(');
    size_t rp = s.rfind(')');
    if (lp != std::string::npos && rp != std::string::npos && rp > lp + 1) {
      std::string inner = s.substr(lp + 1, rp - lp - 1);
      for (char& c : inner) {
        if (c == ',' || c == '/') c = ' ';
      }
      std::istringstream iss(inner);
      float r = 0, g = 0, b = 0, a = 1.0f;
      if (iss >> r >> g >> b) {
        std::string astr;
        if (iss >> astr) {
          if (!astr.empty() && astr.back() == '%') {
            a = std::strtof(astr.c_str(), nullptr) / 100.0f;
          } else {
            a = std::strtof(astr.c_str(), nullptr);
          }
        }
        return {clamp_u8(static_cast<int>(std::lround(r))),
                clamp_u8(static_cast<int>(std::lround(g))),
                clamp_u8(static_cast<int>(std::lround(b))),
                clamp_u8(static_cast<int>(std::lround(std::clamp(a, 0.0f, 1.0f) * 255.0f)))};
      }
    }
    return fallback;
  }

  struct NamedColor {
    const char* name;
    Rgba rgba;
  };
  static constexpr NamedColor kNamed[] = {
      {"black", {0, 0, 0, 255}},
      {"white", {255, 255, 255, 255}},
      {"red", {255, 0, 0, 255}},
      {"green", {0, 128, 0, 255}},
      {"blue", {0, 0, 255, 255}},
      {"gray", {128, 128, 128, 255}},
      {"grey", {128, 128, 128, 255}},
      {"yellow", {255, 255, 0, 255}},
      {"orange", {255, 165, 0, 255}},
      {"purple", {128, 0, 128, 255}},
      {"cyan", {0, 255, 255, 255}},
      {"magenta", {255, 0, 255, 255}},
      {"navy", {0, 0, 128, 255}},
      {"teal", {0, 128, 128, 255}},
      {"silver", {192, 192, 192, 255}},
      {"maroon", {128, 0, 0, 255}},
      {"olive", {128, 128, 0, 255}},
      {"lime", {0, 255, 0, 255}},
      {"aqua", {0, 255, 255, 255}},
      {"fuchsia", {255, 0, 255, 255}},
      {"indigo", {75, 0, 130, 255}},
      {"coral", {255, 127, 80, 255}},
      {"gold", {255, 215, 0, 255}},
      {"crimson", {220, 20, 60, 255}},
      {"dodgerblue", {30, 144, 255, 255}},
      {"slategray", {112, 128, 144, 255}},
      {"slategrey", {112, 128, 144, 255}},
  };
  for (const auto& nc : kNamed) {
    if (s == nc.name) return nc.rgba;
  }
  return fallback;
}

void blend_pixel(uint8_t* rgba, int buf_w, int buf_h, int x, int y, Rgba color) {
  if (!rgba || x < 0 || y < 0 || x >= buf_w || y >= buf_h || color.a == 0) return;
  size_t idx = (static_cast<size_t>(y) * static_cast<size_t>(buf_w) + static_cast<size_t>(x)) * 4u;
  if (color.a == 255) {
    rgba[idx] = color.r;
    rgba[idx + 1] = color.g;
    rgba[idx + 2] = color.b;
    rgba[idx + 3] = 255;
    return;
  }
  uint32_t sa = color.a;
  uint32_t da = rgba[idx + 3];
  uint32_t inv_sa = 255u - sa;
  uint32_t out_a = sa + (da * inv_sa + 127u) / 255u;
  if (out_a == 0) {
    rgba[idx] = rgba[idx + 1] = rgba[idx + 2] = rgba[idx + 3] = 0;
    return;
  }
  rgba[idx] = static_cast<uint8_t>((color.r * sa + (rgba[idx] * da * inv_sa + 127u) / 255u) / out_a);
  rgba[idx + 1] = static_cast<uint8_t>((color.g * sa + (rgba[idx + 1] * da * inv_sa + 127u) / 255u) / out_a);
  rgba[idx + 2] = static_cast<uint8_t>((color.b * sa + (rgba[idx + 2] * da * inv_sa + 127u) / 255u) / out_a);
  rgba[idx + 3] = static_cast<uint8_t>(std::min<uint32_t>(out_a, 255u));
}

void fill_rect_rgba(uint8_t* rgba,
                    int buf_w,
                    int buf_h,
                    int x,
                    int y,
                    int w,
                    int h,
                    Rgba color,
                    int clip_x,
                    int clip_y,
                    int clip_w,
                    int clip_h) {
  if (!rgba || w <= 0 || h <= 0 || color.a == 0) return;
  resolve_clip(buf_w, buf_h, clip_x, clip_y, clip_w, clip_h);
  int x0 = std::max(x, clip_x);
  int y0 = std::max(y, clip_y);
  int x1 = std::min(x + w, clip_x + clip_w);
  int y1 = std::min(y + h, clip_y + clip_h);
  for (int py = y0; py < y1; ++py) {
    for (int px = x0; px < x1; ++px) blend_pixel(rgba, buf_w, buf_h, px, py, color);
  }
}

void stroke_rect_rgba(uint8_t* rgba,
                      int buf_w,
                      int buf_h,
                      int x,
                      int y,
                      int w,
                      int h,
                      Rgba color,
                      int thickness,
                      int clip_x,
                      int clip_y,
                      int clip_w,
                      int clip_h) {
  if (!rgba || w <= 0 || h <= 0 || color.a == 0) return;
  int t = std::max(1, thickness);
  fill_rect_rgba(rgba, buf_w, buf_h, x, y, w, t, color, clip_x, clip_y, clip_w, clip_h);
  fill_rect_rgba(rgba, buf_w, buf_h, x, y + h - t, w, t, color, clip_x, clip_y, clip_w, clip_h);
  fill_rect_rgba(rgba, buf_w, buf_h, x, y, t, h, color, clip_x, clip_y, clip_w, clip_h);
  fill_rect_rgba(rgba, buf_w, buf_h, x + w - t, y, t, h, color, clip_x, clip_y, clip_w, clip_h);
}

void draw_line_rgba(uint8_t* rgba,
                    int buf_w,
                    int buf_h,
                    int x0,
                    int y0,
                    int x1,
                    int y1,
                    Rgba color,
                    int thickness,
                    int clip_x,
                    int clip_y,
                    int clip_w,
                    int clip_h) {
  if (!rgba || color.a == 0) return;
  resolve_clip(buf_w, buf_h, clip_x, clip_y, clip_w, clip_h);
  int cx1 = clip_x + clip_w;
  int cy1 = clip_y + clip_h;
  int r = std::max(0, thickness / 2);
  int dx = std::abs(x1 - x0);
  int sx = x0 < x1 ? 1 : -1;
  int dy = -std::abs(y1 - y0);
  int sy = y0 < y1 ? 1 : -1;
  int err = dx + dy;
  int max_steps = buf_w + buf_h + dx + (-dy) + 4;
  for (int step = 0; step < max_steps; ++step) {
    if (r == 0) {
      if (x0 >= clip_x && x0 < cx1 && y0 >= clip_y && y0 < cy1) {
        blend_pixel(rgba, buf_w, buf_h, x0, y0, color);
      }
    } else {
      fill_rect_rgba(rgba, buf_w, buf_h, x0 - r, y0 - r, r * 2 + 1, r * 2 + 1,
                     color, clip_x, clip_y, clip_w, clip_h);
    }
    if (x0 == x1 && y0 == y1) break;
    int e2 = 2 * err;
    if (e2 >= dy) { err += dy; x0 += sx; }
    if (e2 <= dx) { err += dx; y0 += sy; }
  }
}

void fill_circle_rgba(uint8_t* rgba,
                      int buf_w,
                      int buf_h,
                      int cx,
                      int cy,
                      int r,
                      Rgba color,
                      int clip_x,
                      int clip_y,
                      int clip_w,
                      int clip_h) {
  if (!rgba || r <= 0 || color.a == 0) return;
  resolve_clip(buf_w, buf_h, clip_x, clip_y, clip_w, clip_h);
  int y0 = std::max(cy - r, clip_y);
  int y1 = std::min(cy + r, clip_y + clip_h - 1);
  int x0_lim = clip_x;
  int x1_lim = clip_x + clip_w - 1;
  int r2 = r * r;
  for (int py = y0; py <= y1; ++py) {
    int dy = py - cy;
    int rem = r2 - dy * dy;
    if (rem < 0) continue;
    int dx = static_cast<int>(std::sqrt(static_cast<double>(rem)));
    int x0 = std::max(cx - dx, x0_lim);
    int x1 = std::min(cx + dx, x1_lim);
    for (int px = x0; px <= x1; ++px) blend_pixel(rgba, buf_w, buf_h, px, py, color);
  }
}

void stroke_circle_rgba(uint8_t* rgba,
                        int buf_w,
                        int buf_h,
                        int cx,
                        int cy,
                        int r,
                        Rgba color,
                        int thickness,
                        int clip_x,
                        int clip_y,
                        int clip_w,
                        int clip_h) {
  if (!rgba || r <= 0 || color.a == 0) return;
  resolve_clip(buf_w, buf_h, clip_x, clip_y, clip_w, clip_h);
  int t = std::max(1, thickness);
  int r_in = std::max(0, r - t);
  int r_out2 = r * r;
  int r_in2 = r_in * r_in;
  int y0 = std::max(cy - r, clip_y);
  int y1 = std::min(cy + r, clip_y + clip_h - 1);
  int x0 = std::max(cx - r, clip_x);
  int x1 = std::min(cx + r, clip_x + clip_w - 1);
  for (int py = y0; py <= y1; ++py) {
    int dy = py - cy;
    for (int px = x0; px <= x1; ++px) {
      int dx = px - cx;
      int d2 = dx * dx + dy * dy;
      if (d2 <= r_out2 && d2 >= r_in2) blend_pixel(rgba, buf_w, buf_h, px, py, color);
    }
  }
}

void draw_text_5x7(uint8_t* rgba,
                   int buf_w,
                   int buf_h,
                   int x,
                   int y,
                   std::string_view text,
                   Rgba color,
                   int scale,
                   int clip_x,
                   int clip_y,
                   int clip_w,
                   int clip_h) {
  if (!rgba || text.empty() || color.a == 0) return;
  int sc = std::clamp(scale, 1, 6);
  resolve_clip(buf_w, buf_h, clip_x, clip_y, clip_w, clip_h);
  int cx = x;
  int cx_lim = clip_x + clip_w;
  int cy_lim = clip_y + clip_h;
  for (unsigned char ch : text) {
    if (ch == '\n') {
      cx = x;
      y += 9 * sc;
      if (y >= cy_lim) break;
      continue;
    }
    if (cx >= cx_lim) break;
    if (ch < 32 || ch > 126) ch = '?';
    const uint8_t* cols = kFont5x7[ch - 32];
    for (int col = 0; col < 5; ++col) {
      uint8_t bits = cols[col];
      for (int row = 0; row < 7; ++row) {
        if ((bits & (1u << row)) == 0) continue;
        int px0 = cx + col * sc;
        int py0 = y + row * sc;
        for (int sy = 0; sy < sc; ++sy) {
          int py = py0 + sy;
          if (py < clip_y || py >= cy_lim) continue;
          for (int sx = 0; sx < sc; ++sx) {
            int px = px0 + sx;
            if (px < clip_x || px >= cx_lim) continue;
            blend_pixel(rgba, buf_w, buf_h, px, py, color);
          }
        }
      }
    }
    cx += 6 * sc;
  }
}

const uint8_t* font_5x7_glyph(char ch) {
  unsigned char u = static_cast<unsigned char>(ch);
  if (u < 32 || u > 126) u = '?';
  return kFont5x7[u - 32];
}

namespace {

inline float sd_round_box(float px, float py, float cx, float cy, float hw, float hh, float r) {
  float qx = std::fabs(px - cx) - (hw - r);
  float qy = std::fabs(py - cy) - (hh - r);
  float ox = std::max(qx, 0.0f);
  float oy = std::max(qy, 0.0f);
  return std::sqrt(ox * ox + oy * oy) + std::min(std::max(qx, qy), 0.0f) - r;
}

inline Rgba lerp_rgba(Rgba a, Rgba b, float t) {
  t = std::clamp(t, 0.0f, 1.0f);
  return {
      static_cast<uint8_t>(std::lround(a.r + (b.r - a.r) * t)),
      static_cast<uint8_t>(std::lround(a.g + (b.g - a.g) * t)),
      static_cast<uint8_t>(std::lround(a.b + (b.b - a.b) * t)),
      static_cast<uint8_t>(std::lround(a.a + (b.a - a.a) * t)),
  };
}

inline Rgba sample_grad_stops(const std::vector<std::pair<float, Rgba>>& stops, float t, Rgba fallback) {
  if (stops.empty()) return fallback;
  if (stops.size() == 1 || t <= stops.front().first) return stops.front().second;
  if (t >= stops.back().first) return stops.back().second;
  for (size_t i = 0; i + 1 < stops.size(); ++i) {
    if (t >= stops[i].first && t <= stops[i + 1].first) {
      float span = std::max(1e-5f, stops[i + 1].first - stops[i].first);
      return lerp_rgba(stops[i].second, stops[i + 1].second, (t - stops[i].first) / span);
    }
  }
  return stops.back().second;
}

// Decode next UTF-8 codepoint mapping common typographic punctuation to ASCII.
char next_ascii_glyph(std::string_view s, size_t& i) {
  unsigned char b0 = static_cast<unsigned char>(s[i]);
  if (b0 < 0x80) { ++i; return static_cast<char>(b0); }
  uint32_t cp = '?';
  size_t adv = 1;
  if ((b0 & 0xE0) == 0xC0 && i + 1 < s.size()) {
    cp = ((b0 & 0x1Fu) << 6) | (static_cast<unsigned char>(s[i + 1]) & 0x3Fu);
    adv = 2;
  } else if ((b0 & 0xF0) == 0xE0 && i + 2 < s.size()) {
    cp = ((b0 & 0x0Fu) << 12) | ((static_cast<unsigned char>(s[i + 1]) & 0x3Fu) << 6) |
         (static_cast<unsigned char>(s[i + 2]) & 0x3Fu);
    adv = 3;
  } else if ((b0 & 0xF8) == 0xF0 && i + 3 < s.size()) {
    cp = '?';
    adv = 4;
  }
  i += adv;
  switch (cp) {
    case 0x00A0: return ' ';
    case 0x00D7: return 'x';
    case 0x00A9: return 'C';
    case 0x00A3: return '#';
    case 0x00B7:
    case 0x2022: return '*';
    case 0x2013:
    case 0x2014: return '-';
    case 0x2018:
    case 0x2019: return '\'';
    case 0x201C:
    case 0x201D: return '"';
    case 0x2026: return '.';
    case 0x20AC: return 'E';
    case 0x2192: return '>';
    case 0x2190: return '<';
    case 0x2713:
    case 0x2714: return 'v';
    default: return '?';
  }
}

std::string svg_attr_val(std::string_view tag_attrs, std::string_view key) {
  size_t pos = 0;
  while (pos < tag_attrs.size()) {
    while (pos < tag_attrs.size() && std::isspace(static_cast<unsigned char>(tag_attrs[pos]))) ++pos;
    size_t ks = pos;
    while (pos < tag_attrs.size() && tag_attrs[pos] != '=' && !std::isspace(static_cast<unsigned char>(tag_attrs[pos]))) ++pos;
    std::string_view k = tag_attrs.substr(ks, pos - ks);
    while (pos < tag_attrs.size() && std::isspace(static_cast<unsigned char>(tag_attrs[pos]))) ++pos;
    if (pos >= tag_attrs.size() || tag_attrs[pos] != '=') continue;
    ++pos;
    while (pos < tag_attrs.size() && std::isspace(static_cast<unsigned char>(tag_attrs[pos]))) ++pos;
    if (pos >= tag_attrs.size()) break;
    char q = tag_attrs[pos];
    if (q == '"' || q == '\'') {
      ++pos;
      size_t vs = pos;
      while (pos < tag_attrs.size() && tag_attrs[pos] != q) ++pos;
      std::string_view v = tag_attrs.substr(vs, pos - vs);
      if (pos < tag_attrs.size()) ++pos;
      if (k == key) return std::string(v);
    } else {
      size_t vs = pos;
      while (pos < tag_attrs.size() && !std::isspace(static_cast<unsigned char>(tag_attrs[pos]))) ++pos;
      if (k == key) return std::string(tag_attrs.substr(vs, pos - vs));
    }
  }
  return {};
}

std::vector<float> parse_svg_nums(std::string_view s) {
  std::vector<float> out;
  const char* p = s.data();
  const char* end = p + s.size();
  while (p < end && out.size() < 4096) {
    while (p < end && (*p == ' ' || *p == '\t' || *p == '\n' || *p == '\r' || *p == ',')) ++p;
    if (p >= end) break;
    char* ep = nullptr;
    float v = std::strtof(p, &ep);
    if (ep == p) { ++p; continue; }
    out.push_back(v);
    p = ep;
  }
  return out;
}

void flatten_cubic_bezier(std::vector<std::pair<float, float>>& pts,
                          float x0, float y0, float x1, float y1,
                          float x2, float y2, float x3, float y3, int steps = 10) {
  for (int i = 1; i <= steps && pts.size() < 4096; ++i) {
    float t = static_cast<float>(i) / static_cast<float>(steps);
    float u = 1.0f - t;
    float x = u * u * u * x0 + 3 * u * u * t * x1 + 3 * u * t * t * x2 + t * t * t * x3;
    float y = u * u * u * y0 + 3 * u * u * t * y1 + 3 * u * t * t * y2 + t * t * t * y3;
    pts.emplace_back(x, y);
  }
}

void flatten_quad_bezier(std::vector<std::pair<float, float>>& pts,
                         float x0, float y0, float cx, float cy, float x1, float y1, int steps = 8) {
  for (int i = 1; i <= steps && pts.size() < 4096; ++i) {
    float t = static_cast<float>(i) / static_cast<float>(steps);
    float u = 1.0f - t;
    pts.emplace_back(u * u * x0 + 2 * u * t * cx + t * t * x1,
                     u * u * y0 + 2 * u * t * cy + t * t * y1);
  }
}

}  // namespace

void fill_round_rect_rgba(uint8_t* rgba, int buf_w, int buf_h,
                          int x, int y, int w, int h, float radius, Rgba color,
                          int clip_x, int clip_y, int clip_w, int clip_h) {
  if (!rgba || w <= 0 || h <= 0 || color.a == 0) return;
  if (radius <= 0.5f) {
    fill_rect_rgba(rgba, buf_w, buf_h, x, y, w, h, color, clip_x, clip_y, clip_w, clip_h);
    return;
  }
  resolve_clip(buf_w, buf_h, clip_x, clip_y, clip_w, clip_h);
  float hw = w * 0.5f, hh = h * 0.5f;
  float r = std::clamp(radius, 0.0f, std::min(hw, hh));
  float cx = x + hw, cy = y + hh;
  int x0 = std::max(x, clip_x);
  int y0 = std::max(y, clip_y);
  int x1 = std::min(x + w, clip_x + clip_w);
  int y1 = std::min(y + h, clip_y + clip_h);
  for (int py = y0; py < y1; ++py) {
    for (int px = x0; px < x1; ++px) {
      float d = sd_round_box(px + 0.5f, py + 0.5f, cx, cy, hw, hh, r);
      if (d < 0.5f) {
        float cov = std::clamp(0.5f - d, 0.0f, 1.0f);
        Rgba c = color;
        c.a = clamp_u8(static_cast<int>(std::lround(color.a * cov)));
        blend_pixel(rgba, buf_w, buf_h, px, py, c);
      }
    }
  }
}

void stroke_round_rect_rgba(uint8_t* rgba, int buf_w, int buf_h,
                            int x, int y, int w, int h, float radius, float thickness, Rgba color,
                            int clip_x, int clip_y, int clip_w, int clip_h) {
  if (!rgba || w <= 0 || h <= 0 || thickness <= 0.0f || color.a == 0) return;
  if (radius <= 0.5f) {
    stroke_rect_rgba(rgba, buf_w, buf_h, x, y, w, h, color, std::max(1, static_cast<int>(std::lround(thickness))),
                     clip_x, clip_y, clip_w, clip_h);
    return;
  }
  resolve_clip(buf_w, buf_h, clip_x, clip_y, clip_w, clip_h);
  float hw = w * 0.5f, hh = h * 0.5f;
  float r = std::clamp(radius, 0.0f, std::min(hw, hh));
  float cx = x + hw, cy = y + hh;
  int x0 = std::max(x, clip_x);
  int y0 = std::max(y, clip_y);
  int x1 = std::min(x + w, clip_x + clip_w);
  int y1 = std::min(y + h, clip_y + clip_h);
  for (int py = y0; py < y1; ++py) {
    for (int px = x0; px < x1; ++px) {
      float d = sd_round_box(px + 0.5f, py + 0.5f, cx, cy, hw, hh, r);
      if (d <= 0.5f && d >= -thickness - 0.5f) {
        float cov = std::min(std::clamp(0.5f - d, 0.0f, 1.0f),
                             std::clamp(d + thickness + 0.5f, 0.0f, 1.0f));
        Rgba c = color;
        c.a = clamp_u8(static_cast<int>(std::lround(color.a * cov)));
        blend_pixel(rgba, buf_w, buf_h, px, py, c);
      }
    }
  }
}

void fill_linear_gradient_rgba(uint8_t* rgba, int buf_w, int buf_h,
                               int x, int y, int w, int h, float radius,
                               float angle_deg, Rgba c0, Rgba c1,
                               int clip_x, int clip_y, int clip_w, int clip_h) {
  if (!rgba || w <= 0 || h <= 0) return;
  resolve_clip(buf_w, buf_h, clip_x, clip_y, clip_w, clip_h);
  float rad = static_cast<float>((angle_deg - 90.0) * kPi / 180.0);
  float dx = std::cos(rad), dy = std::sin(rad);
  float hw = w * 0.5f, hh = h * 0.5f;
  float r = std::clamp(radius, 0.0f, std::min(hw, hh));
  float cx = x + hw, cy = y + hh;
  float span = std::max(1.0f, std::fabs(dx) * w + std::fabs(dy) * h);
  int x0 = std::max(x, clip_x);
  int y0 = std::max(y, clip_y);
  int x1 = std::min(x + w, clip_x + clip_w);
  int y1 = std::min(y + h, clip_y + clip_h);
  for (int py = y0; py < y1; ++py) {
    for (int px = x0; px < x1; ++px) {
      float cov = 1.0f;
      if (r > 0.5f) {
        float d = sd_round_box(px + 0.5f, py + 0.5f, cx, cy, hw, hh, r);
        if (d >= 0.5f) continue;
        cov = std::clamp(0.5f - d, 0.0f, 1.0f);
      }
      float proj = ((px + 0.5f - cx) * dx + (py + 0.5f - cy) * dy) / span + 0.5f;
      Rgba c = lerp_rgba(c0, c1, proj);
      c.a = clamp_u8(static_cast<int>(std::lround(c.a * cov)));
      blend_pixel(rgba, buf_w, buf_h, px, py, c);
    }
  }
}

void fill_radial_gradient_rgba(uint8_t* rgba, int buf_w, int buf_h,
                               int x, int y, int w, int h, float radius,
                               Rgba c0, Rgba c1,
                               int clip_x, int clip_y, int clip_w, int clip_h) {
  if (!rgba || w <= 0 || h <= 0) return;
  resolve_clip(buf_w, buf_h, clip_x, clip_y, clip_w, clip_h);
  float hw = w * 0.5f, hh = h * 0.5f;
  float r = std::clamp(radius, 0.0f, std::min(hw, hh));
  float cx = x + hw, cy = y + hh;
  float max_r = std::max(1.0f, std::hypot(hw, hh));
  int x0 = std::max(x, clip_x);
  int y0 = std::max(y, clip_y);
  int x1 = std::min(x + w, clip_x + clip_w);
  int y1 = std::min(y + h, clip_y + clip_h);
  for (int py = y0; py < y1; ++py) {
    for (int px = x0; px < x1; ++px) {
      float cov = 1.0f;
      if (r > 0.5f) {
        float d = sd_round_box(px + 0.5f, py + 0.5f, cx, cy, hw, hh, r);
        if (d >= 0.5f) continue;
        cov = std::clamp(0.5f - d, 0.0f, 1.0f);
      }
      float t = std::hypot(px + 0.5f - cx, py + 0.5f - cy) / max_r;
      Rgba c = lerp_rgba(c0, c1, t);
      c.a = clamp_u8(static_cast<int>(std::lround(c.a * cov)));
      blend_pixel(rgba, buf_w, buf_h, px, py, c);
    }
  }
}

void draw_box_shadow_rgba(uint8_t* rgba, int buf_w, int buf_h,
                          int x, int y, int w, int h, float radius,
                          int offset_x, int offset_y, int blur, uint8_t alpha,
                          Rgba shadow_rgb) {
  if (!rgba || w <= 0 || h <= 0 || alpha == 0) return;
  if (blur <= 0) {
    if (offset_x == 0 && offset_y == 0) return;
    fill_round_rect_rgba(rgba, buf_w, buf_h, x + offset_x, y + offset_y, w, h, radius,
                         {shadow_rgb.r, shadow_rgb.g, shadow_rgb.b, alpha});
    return;
  }
  float hw = w * 0.5f, hh = h * 0.5f;
  float r = std::clamp(radius, 0.0f, std::min(hw, hh));
  float cx = x + offset_x + hw, cy = y + offset_y + hh;
  int x0 = std::max(0, x + offset_x - blur);
  int y0 = std::max(0, y + offset_y - blur);
  int x1 = std::min(buf_w, x + offset_x + w + blur);
  int y1 = std::min(buf_h, y + offset_y + h + blur);
  for (int py = y0; py < y1; ++py) {
    for (int px = x0; px < x1; ++px) {
      float d = sd_round_box(px + 0.5f, py + 0.5f, cx, cy, hw, hh, r);
      if (d > static_cast<float>(blur)) continue;
      float t = (d <= 0.0f) ? 1.0f : (1.0f - d / static_cast<float>(blur));
      uint8_t a = static_cast<uint8_t>(std::clamp(static_cast<int>(std::lround(alpha * t * t)), 0, 255));
      if (a > 0) blend_pixel(rgba, buf_w, buf_h, px, py, {shadow_rgb.r, shadow_rgb.g, shadow_rgb.b, a});
    }
  }
}

void draw_text_aa(uint8_t* rgba, int buf_w, int buf_h, int x, int y,
                  std::string_view text, Rgba color, float scale,
                  bool bold, bool underline, bool word_wrap,
                  int clip_x, int clip_y, int clip_w, int clip_h) {
  if (!rgba || text.empty() || color.a == 0) return;
  int sc = std::clamp(static_cast<int>(std::lround(scale)), 1, 6);
  resolve_clip(buf_w, buf_h, clip_x, clip_y, clip_w, clip_h);
  int cx = x, cy = y;
  int cx_lim = clip_x + clip_w;
  int cy_lim = clip_y + clip_h;
  int adv = 6 * sc + (bold ? 1 : 0);
  int line_h = 9 * sc + 1;
  size_t i = 0;
  while (i < text.size() && cy < cy_lim) {
    unsigned char raw = static_cast<unsigned char>(text[i]);
    if (raw == '\n') {
      cx = x;
      cy += line_h;
      ++i;
      continue;
    }
    if (word_wrap && cx > x && cx + adv >= cx_lim) {
      cx = x;
      cy += line_h;
      if (cy >= cy_lim) break;
    }
    char ch = next_ascii_glyph(text, i);
    if (word_wrap && ch == ' ' && cx == x) continue;
    if (cx >= cx_lim) {
      if (word_wrap) { cx = x; cy += line_h; continue; }
      break;
    }
    const uint8_t* cols = font_5x7_glyph(ch);
    for (int col = 0; col < 5; ++col) {
      uint8_t bits = cols[col];
      for (int row = 0; row < 7; ++row) {
        if ((bits & (1u << row)) == 0) continue;
        int px0 = cx + col * sc;
        int py0 = cy + row * sc;
        for (int sy = 0; sy < sc; ++sy) {
          int py = py0 + sy;
          if (py < clip_y || py >= cy_lim) continue;
          for (int sx = 0; sx < sc; ++sx) {
            int px = px0 + sx;
            if (px >= clip_x && px < cx_lim) blend_pixel(rgba, buf_w, buf_h, px, py, color);
          }
          if (bold) {
            int pxb = px0 + sc;
            if (pxb >= clip_x && pxb < cx_lim) {
              Rgba bc = color;
              bc.a = clamp_u8((color.a * 210) / 255);
              blend_pixel(rgba, buf_w, buf_h, pxb, py, bc);
            }
          }
        }
      }
    }
    if (underline) {
      fill_rect_rgba(rgba, buf_w, buf_h, cx, cy + 7 * sc + 1, adv, std::max(1, sc / 2), color,
                     clip_x, clip_y, clip_w, clip_h);
    }
    cx += adv;
  }
}

void blit_rgba_bilinear(uint8_t* dst, int dst_w, int dst_h,
                        const uint8_t* src, int src_w, int src_h,
                        int dx, int dy, int dw, int dh) {
  if (!dst || !src || src_w <= 0 || src_h <= 0 || dw <= 0 || dh <= 0) return;
  int x0 = std::max(0, dx);
  int y0 = std::max(0, dy);
  int x1 = std::min(dst_w, dx + dw);
  int y1 = std::min(dst_h, dy + dh);
  bool downsample = (dw * 2 < src_w || dh * 2 < src_h);
  if (downsample) {
    float sx_scale = static_cast<float>(src_w) / static_cast<float>(dw);
    float sy_scale = static_cast<float>(src_h) / static_cast<float>(dh);
    for (int py = y0; py < y1; ++py) {
      int sy0 = std::clamp(static_cast<int>(std::floor((py - dy) * sy_scale)), 0, src_h - 1);
      int sy1 = std::clamp(static_cast<int>(std::ceil((py - dy + 1) * sy_scale)), sy0 + 1, src_h);
      for (int px = x0; px < x1; ++px) {
        int sx0 = std::clamp(static_cast<int>(std::floor((px - dx) * sx_scale)), 0, src_w - 1);
        int sx1 = std::clamp(static_cast<int>(std::ceil((px - dx + 1) * sx_scale)), sx0 + 1, src_w);
        uint32_t ar = 0, ag = 0, ab = 0, aa = 0, cnt = 0;
        for (int sy = sy0; sy < sy1; ++sy) {
          for (int sx = sx0; sx < sx1; ++sx) {
            const uint8_t* p = src + (static_cast<size_t>(sy) * src_w + sx) * 4u;
            uint32_t pa = p[3];
            ar += p[0] * pa; ag += p[1] * pa; ab += p[2] * pa; aa += pa; ++cnt;
          }
        }
        if (cnt > 0 && aa > 0) {
          blend_pixel(dst, dst_w, dst_h, px, py,
                      {static_cast<uint8_t>(std::min<uint32_t>(255u, ar / aa)),
                       static_cast<uint8_t>(std::min<uint32_t>(255u, ag / aa)),
                       static_cast<uint8_t>(std::min<uint32_t>(255u, ab / aa)),
                       static_cast<uint8_t>(aa / cnt)});
        }
      }
    }
    return;
  }
  for (int py = y0; py < y1; ++py) {
    float fy = (static_cast<float>(py - dy + 0.5f) * src_h) / static_cast<float>(dh) - 0.5f;
    fy = std::clamp(fy, 0.0f, static_cast<float>(src_h - 1));
    int iy0 = static_cast<int>(fy);
    int iy1 = std::min(src_h - 1, iy0 + 1);
    float wy = fy - iy0;
    for (int px = x0; px < x1; ++px) {
      float fx = (static_cast<float>(px - dx + 0.5f) * src_w) / static_cast<float>(dw) - 0.5f;
      fx = std::clamp(fx, 0.0f, static_cast<float>(src_w - 1));
      int ix0 = static_cast<int>(fx);
      int ix1 = std::min(src_w - 1, ix0 + 1);
      float wx = fx - ix0;
      auto sp = [&](int sx, int sy) -> const uint8_t* {
        return src + (static_cast<size_t>(sy) * src_w + sx) * 4u;
      };
      const uint8_t* p00 = sp(ix0, iy0);
      const uint8_t* p10 = sp(ix1, iy0);
      const uint8_t* p01 = sp(ix0, iy1);
      const uint8_t* p11 = sp(ix1, iy1);
      auto bilerp = [&](int ch) -> uint8_t {
        float top = p00[ch] + (p10[ch] - p00[ch]) * wx;
        float bot = p01[ch] + (p11[ch] - p01[ch]) * wx;
        return clamp_u8(static_cast<int>(std::lround(top + (bot - top) * wy)));
      };
      blend_pixel(dst, dst_w, dst_h, px, py, {bilerp(0), bilerp(1), bilerp(2), bilerp(3)});
    }
  }
}

std::vector<uint8_t> base64_decode_bytes(std::string_view b64) {
  auto dval = [](char c) -> int {
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return c - 'a' + 26;
    if (c >= '0' && c <= '9') return c - '0' + 52;
    if (c == '+' || c == '-') return 62;
    if (c == '/' || c == '_') return 63;
    return -1;
  };
  std::vector<uint8_t> out;
  out.reserve((b64.size() * 3) / 4);
  int buf = 0, bits = -8;
  for (char c : b64) {
    if (c == '=') break;
    int v = dval(c);
    if (v < 0) continue;
    buf = (buf << 6) | v;
    bits += 6;
    if (bits >= 0) {
      out.push_back(static_cast<uint8_t>((buf >> bits) & 0xFF));
      bits -= 8;
    }
  }
  return out;
}

bool rasterize_svg_rgba(std::string_view svg, int target_w, int target_h, std::vector<uint8_t>& dst_rgba) {
  if (svg.empty() || target_w <= 0 || target_h <= 0 || target_w > 2048 || target_h > 2048) return false;
  dst_rgba.assign(static_cast<size_t>(target_w) * static_cast<size_t>(target_h) * 4u, 0);
  float vb_x = 0, vb_y = 0, vb_w = static_cast<float>(target_w), vb_h = static_cast<float>(target_h);
  size_t svg_pos = svg.find("<svg");
  if (svg_pos == std::string_view::npos) return false;
  size_t svg_gt = svg.find('>', svg_pos);
  if (svg_gt == std::string_view::npos) return false;
  std::string_view root_attrs = svg.substr(svg_pos + 4, svg_gt - svg_pos - 4);
  if (auto vb = svg_attr_val(root_attrs, "viewBox"); !vb.empty()) {
    auto nums = parse_svg_nums(vb);
    if (nums.size() == 4 && nums[2] > 0 && nums[3] > 0) {
      vb_x = nums[0]; vb_y = nums[1]; vb_w = nums[2]; vb_h = nums[3];
    }
  } else {
    if (auto ws = svg_attr_val(root_attrs, "width"); !ws.empty()) vb_w = std::max(1.0f, std::strtof(ws.c_str(), nullptr));
    if (auto hs = svg_attr_val(root_attrs, "height"); !hs.empty()) vb_h = std::max(1.0f, std::strtof(hs.c_str(), nullptr));
  }
  float sx = static_cast<float>(target_w) / std::max(1.0f, vb_w);
  float sy = static_cast<float>(target_h) / std::max(1.0f, vb_h);
  struct SvgState {
    float tx = 0, ty = 0, gx = 1, gy = 1;
    std::string fill = "#000000";
    std::string stroke = "none";
    float stroke_w = 1.0f;
  };
  std::vector<SvgState> st_stack;
  st_stack.push_back({});
  auto map_x = [&](float x) { const auto& s = st_stack.back(); return (x * s.gx + s.tx - vb_x) * sx; };
  auto map_y = [&](float y) { const auto& s = st_stack.back(); return (y * s.gy + s.ty - vb_y) * sy; };
  auto apply_attrs = [&](SvgState& st, std::string_view attrs) {
    if (auto f = svg_attr_val(attrs, "fill"); !f.empty()) st.fill = f;
    if (auto s = svg_attr_val(attrs, "stroke"); !s.empty()) st.stroke = s;
    if (auto sw = svg_attr_val(attrs, "stroke-width"); !sw.empty()) st.stroke_w = std::max(0.5f, std::strtof(sw.c_str(), nullptr));
    if (auto tr = svg_attr_val(attrs, "transform"); !tr.empty()) {
      size_t tp = tr.find("translate(");
      if (tp != std::string::npos) {
        size_t rp = tr.find(')', tp);
        auto nums = parse_svg_nums(std::string_view(tr).substr(tp + 10, rp - tp - 10));
        if (!nums.empty()) st.tx += nums[0];
        if (nums.size() >= 2) st.ty += nums[1];
      }
      size_t sp = tr.find("scale(");
      if (sp != std::string::npos) {
        size_t rp = tr.find(')', sp);
        auto nums = parse_svg_nums(std::string_view(tr).substr(sp + 6, rp - sp - 6));
        if (!nums.empty()) { st.gx *= nums[0]; st.gy *= (nums.size() >= 2 ? nums[1] : nums[0]); }
      }
    }
  };
  auto draw_pts = [&](const std::vector<std::pair<float, float>>& pts, bool closed, const SvgState& st) {
    if (pts.size() < 2) return;
    if (closed && pts.size() >= 3 && st.fill != "none") {
      Rgba fc = parse_css_color(st.fill, {0, 0, 0, 255});
      fill_polygon_scanline(dst_rgba.data(), target_w, target_h, pts, fc);
    }
    if (st.stroke != "none") {
      Rgba sc = parse_css_color(st.stroke, {0, 0, 0, 255});
      int th = std::max(1, static_cast<int>(std::lround(st.stroke_w * ((sx + sy) * 0.5f))));
      for (size_t i = 1; i < pts.size(); ++i) {
        draw_line_rgba(dst_rgba.data(), target_w, target_h,
                       static_cast<int>(std::lround(pts[i - 1].first)), static_cast<int>(std::lround(pts[i - 1].second)),
                       static_cast<int>(std::lround(pts[i].first)), static_cast<int>(std::lround(pts[i].second)), sc, th);
      }
      if (closed) {
        draw_line_rgba(dst_rgba.data(), target_w, target_h,
                       static_cast<int>(std::lround(pts.back().first)), static_cast<int>(std::lround(pts.back().second)),
                       static_cast<int>(std::lround(pts.front().first)), static_cast<int>(std::lround(pts.front().second)), sc, th);
      }
    }
  };

  bool painted_any = false;
  size_t pos = svg_gt + 1;
  while (pos < svg.size()) {
    size_t lt = svg.find('<', pos);
    if (lt == std::string_view::npos) break;
    size_t gt = svg.find('>', lt);
    if (gt == std::string_view::npos) break;
    std::string_view inner = svg.substr(lt + 1, gt - lt - 1);
    pos = gt + 1;
    if (inner.empty() || inner[0] == '?' || inner[0] == '!') continue;
    if (inner[0] == '/') {
      std::string_view et = inner.substr(1);
      if (et.starts_with("g") && st_stack.size() > 1) st_stack.pop_back();
      continue;
    }
    bool self_close = (!inner.empty() && inner.back() == '/');
    if (self_close) inner.remove_suffix(1);
    size_t ts = 0;
    while (ts < inner.size() && !std::isspace(static_cast<unsigned char>(inner[ts]))) ++ts;
    std::string tag = lower_trim(inner.substr(0, ts));
    std::string_view attrs = inner.substr(ts);
    if (tag == "g") {
      SvgState child = st_stack.back();
      apply_attrs(child, attrs);
      if (!self_close && st_stack.size() < 16) st_stack.push_back(std::move(child));
      continue;
    }
    SvgState st = st_stack.back();
    apply_attrs(st, attrs);
    auto fnum = [&](std::string_view k, float def = 0.0f) {
      std::string v = svg_attr_val(attrs, k);
      return v.empty() ? def : std::strtof(v.c_str(), nullptr);
    };
    if (tag == "rect") {
      int rx = static_cast<int>(std::lround(map_x(fnum("x"))));
      int ry = static_cast<int>(std::lround(map_y(fnum("y"))));
      int rw = static_cast<int>(std::lround(fnum("width") * st_stack.back().gx * sx));
      int rh = static_cast<int>(std::lround(fnum("height") * st_stack.back().gy * sy));
      float rr = fnum("rx", fnum("ry")) * ((sx + sy) * 0.5f);
      if (st.fill != "none") {
        fill_round_rect_rgba(dst_rgba.data(), target_w, target_h, rx, ry, rw, rh, rr,
                             parse_css_color(st.fill, {0, 0, 0, 255}));
      }
      if (st.stroke != "none") {
        stroke_round_rect_rgba(dst_rgba.data(), target_w, target_h, rx, ry, rw, rh, rr,
                               st.stroke_w * ((sx + sy) * 0.5f), parse_css_color(st.stroke, {0, 0, 0, 255}));
      }
      painted_any = true;
    } else if (tag == "circle") {
      int cx = static_cast<int>(std::lround(map_x(fnum("cx"))));
      int cy = static_cast<int>(std::lround(map_y(fnum("cy"))));
      int r = std::max(1, static_cast<int>(std::lround(fnum("r") * st_stack.back().gx * ((sx + sy) * 0.5f))));
      if (st.fill != "none") fill_circle_rgba(dst_rgba.data(), target_w, target_h, cx, cy, r, parse_css_color(st.fill));
      if (st.stroke != "none") {
        stroke_circle_rgba(dst_rgba.data(), target_w, target_h, cx, cy, r, parse_css_color(st.stroke),
                           std::max(1, static_cast<int>(std::lround(st.stroke_w))));
      }
      painted_any = true;
    } else if (tag == "ellipse") {
      float cx = fnum("cx"), cy = fnum("cy"), rx = fnum("rx"), ry = fnum("ry");
      std::vector<std::pair<float, float>> pts;
      for (int i = 0; i < 32; ++i) {
        float a = static_cast<float>(2.0 * kPi * i / 32.0);
        pts.emplace_back(map_x(cx + rx * std::cos(a)), map_y(cy + ry * std::sin(a)));
      }
      draw_pts(pts, true, st);
      painted_any = true;
    } else if (tag == "line") {
      if (st.stroke != "none") {
        draw_line_rgba(dst_rgba.data(), target_w, target_h,
                       static_cast<int>(std::lround(map_x(fnum("x1")))),
                       static_cast<int>(std::lround(map_y(fnum("y1")))),
                       static_cast<int>(std::lround(map_x(fnum("x2")))),
                       static_cast<int>(std::lround(map_y(fnum("y2")))),
                       parse_css_color(st.stroke),
                       std::max(1, static_cast<int>(std::lround(st.stroke_w))));
      }
      painted_any = true;
    } else if (tag == "polyline" || tag == "polygon") {
      auto nums = parse_svg_nums(svg_attr_val(attrs, "points"));
      std::vector<std::pair<float, float>> pts;
      for (size_t i = 0; i + 1 < nums.size(); i += 2) pts.emplace_back(map_x(nums[i]), map_y(nums[i + 1]));
      draw_pts(pts, tag == "polygon", st);
      painted_any = true;
    } else if (tag == "path") {
      std::string d = svg_attr_val(attrs, "d");
      std::vector<std::pair<float, float>> sub;
      float curx = 0, cury = 0, startx = 0, starty = 0;
      char cmd = 0;
      const char* p = d.c_str();
      const char* end = p + d.size();
      auto flush = [&](bool closed) {
        if (sub.size() >= 2) draw_pts(sub, closed, st);
        sub.clear();
      };
      auto read_f = [&]() -> float {
        while (p < end && (*p == ' ' || *p == '\t' || *p == '\n' || *p == '\r' || *p == ',')) ++p;
        char* ep = nullptr;
        float v = std::strtof(p, &ep);
        p = (ep == p) ? end : ep;
        return v;
      };
      while (p < end) {
        while (p < end && (*p == ' ' || *p == '\t' || *p == '\n' || *p == '\r' || *p == ',')) ++p;
        if (p >= end) break;
        if (std::isalpha(static_cast<unsigned char>(*p))) cmd = *p++;
        if (cmd == 'Z' || cmd == 'z') {
          flush(true);
          curx = startx; cury = starty;
          cmd = 0;
        } else if (cmd == 'M' || cmd == 'm') {
          flush(false);
          float x = read_f(), y = read_f();
          curx = (cmd == 'm') ? (curx + x) : x;
          cury = (cmd == 'm') ? (cury + y) : y;
          startx = curx; starty = cury;
          sub.emplace_back(map_x(curx), map_y(cury));
          cmd = (cmd == 'm') ? 'l' : 'L';
        } else if (cmd == 'L' || cmd == 'l') {
          float x = read_f(), y = read_f();
          curx = (cmd == 'l') ? (curx + x) : x;
          cury = (cmd == 'l') ? (cury + y) : y;
          sub.emplace_back(map_x(curx), map_y(cury));
        } else if (cmd == 'H' || cmd == 'h') {
          float x = read_f();
          curx = (cmd == 'h') ? (curx + x) : x;
          sub.emplace_back(map_x(curx), map_y(cury));
        } else if (cmd == 'V' || cmd == 'v') {
          float y = read_f();
          cury = (cmd == 'v') ? (cury + y) : y;
          sub.emplace_back(map_x(curx), map_y(cury));
        } else if (cmd == 'Q' || cmd == 'q') {
          float cx = read_f(), cy = read_f(), x = read_f(), y = read_f();
          if (cmd == 'q') { cx += curx; cy += cury; x += curx; y += cury; }
          flatten_quad_bezier(sub, map_x(curx), map_y(cury), map_x(cx), map_y(cy), map_x(x), map_y(y));
          curx = x; cury = y;
        } else if (cmd == 'C' || cmd == 'c') {
          float x1 = read_f(), y1 = read_f(), x2 = read_f(), y2 = read_f(), x = read_f(), y = read_f();
          if (cmd == 'c') { x1 += curx; y1 += cury; x2 += curx; y2 += cury; x += curx; y += cury; }
          flatten_cubic_bezier(sub, map_x(curx), map_y(cury), map_x(x1), map_y(y1),
                               map_x(x2), map_y(y2), map_x(x), map_y(y));
          curx = x; cury = y;
        } else {
          ++p;
        }
      }
      flush(false);
      painted_any = true;
    } else if (tag == "text" && !self_close) {
      size_t end_t = svg.find("</text>", pos);
      if (end_t != std::string_view::npos) {
        std::string_view txt = svg.substr(pos, end_t - pos);
        float fs = fnum("font-size", 12.0f);
        draw_text_aa(dst_rgba.data(), target_w, target_h,
                     static_cast<int>(std::lround(map_x(fnum("x")))),
                     static_cast<int>(std::lround(map_y(fnum("y") - fs * 0.75f))),
                     txt, parse_css_color(st.fill == "none" ? "#000000" : st.fill),
                     std::max(1.0f, fs * ((sx + sy) * 0.5f) / 10.0f));
        pos = end_t + 7;
        painted_any = true;
      }
    }
  }
  return painted_any;
}

std::string encode_png_rgba(const uint8_t* rgba, int w, int h) {
  if (!rgba || w <= 0 || h <= 0) return {};
  const size_t row_bytes = static_cast<size_t>(w) * 4u;
  const size_t raw_size = static_cast<size_t>(h) * (1u + row_bytes);
  std::vector<uint8_t> raw(raw_size);
  for (int y = 0; y < h; ++y) {
    size_t dst_off = static_cast<size_t>(y) * (1u + row_bytes);
    raw[dst_off] = 0;  // filter type None
    std::memcpy(raw.data() + dst_off + 1u, rgba + static_cast<size_t>(y) * row_bytes, row_bytes);
  }
  uLongf comp_bound = compressBound(static_cast<uLong>(raw.size()));
  std::vector<uint8_t> comp(comp_bound);
  if (compress2(comp.data(), &comp_bound, raw.data(), static_cast<uLong>(raw.size()), Z_BEST_SPEED) != Z_OK) {
    return {};
  }
  std::string png;
  png.reserve(64 + comp_bound);
  static constexpr char kSig[8] = {'\x89', 'P', 'N', 'G', '\r', '\n', '\x1A', '\n'};
  png.append(kSig, 8);
  uint8_t ihdr[13];
  ihdr[0] = static_cast<uint8_t>((w >> 24) & 0xFF);
  ihdr[1] = static_cast<uint8_t>((w >> 16) & 0xFF);
  ihdr[2] = static_cast<uint8_t>((w >> 8) & 0xFF);
  ihdr[3] = static_cast<uint8_t>(w & 0xFF);
  ihdr[4] = static_cast<uint8_t>((h >> 24) & 0xFF);
  ihdr[5] = static_cast<uint8_t>((h >> 16) & 0xFF);
  ihdr[6] = static_cast<uint8_t>((h >> 8) & 0xFF);
  ihdr[7] = static_cast<uint8_t>(h & 0xFF);
  ihdr[8] = 8;  // bit depth
  ihdr[9] = 6;  // RGBA
  ihdr[10] = 0; // compression
  ihdr[11] = 0; // filter
  ihdr[12] = 0; // interlace
  write_png_chunk(png, "IHDR", ihdr, sizeof(ihdr));
  write_png_chunk(png, "IDAT", comp.data(), static_cast<size_t>(comp_bound));
  write_png_chunk(png, "IEND", nullptr, 0);
  return png;
}

std::string base64_encode_bytes(std::string_view bytes) {
  static constexpr char kTbl[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
  std::string out;
  out.reserve(((bytes.size() + 2) / 3) * 4);
  size_t i = 0;
  while (i + 2 < bytes.size()) {
    uint32_t v = (static_cast<uint32_t>(static_cast<uint8_t>(bytes[i])) << 16) |
                 (static_cast<uint32_t>(static_cast<uint8_t>(bytes[i + 1])) << 8) |
                 static_cast<uint32_t>(static_cast<uint8_t>(bytes[i + 2]));
    out.push_back(kTbl[(v >> 18) & 63]);
    out.push_back(kTbl[(v >> 12) & 63]);
    out.push_back(kTbl[(v >> 6) & 63]);
    out.push_back(kTbl[v & 63]);
    i += 3;
  }
  if (i < bytes.size()) {
    uint32_t v = static_cast<uint32_t>(static_cast<uint8_t>(bytes[i])) << 16;
    if (i + 1 < bytes.size()) v |= static_cast<uint32_t>(static_cast<uint8_t>(bytes[i + 1])) << 8;
    out.push_back(kTbl[(v >> 18) & 63]);
    out.push_back(kTbl[(v >> 12) & 63]);
    out.push_back((i + 1 < bytes.size()) ? kTbl[(v >> 6) & 63] : '=');
    out.push_back('=');
  }
  return out;
}

std::vector<uint8_t>& CanvasScene::ensure_pixels() {
  size_t need = static_cast<size_t>(std::max(1, width)) * static_cast<size_t>(std::max(1, height)) * 4u;
  if (pixels.size() != need) {
    if (need > CanvasEngine::kMaxPixelBytes) {
      width = 1;
      height = 1;
      need = 4;
    }
    pixels.assign(need, 0);
  }
  return pixels;
}

std::vector<float>& CanvasScene::ensure_depth() {
  size_t need = static_cast<size_t>(std::max(1, width)) * static_cast<size_t>(std::max(1, height));
  if (depth_buffer.size() != need) {
    depth_buffer.assign(need, 1.0f);
  }
  return depth_buffer;
}

void CanvasEngine::clear() {
  scenes_.clear();
  order_.clear();
  fonts_.reset();
}

FontEngine& CanvasEngine::ensure_fonts() {
  if (!fonts_) fonts_ = std::make_unique<FontEngine>();
  return *fonts_;
}

float CanvasEngine::measure_text_width(uint32_t dom_id, std::string_view text) const {
  const auto* sc = find_canvas(dom_id);
  float px = sc ? sc->state.font_size_px : 10.0f;
  if (fonts_ && sc && !sc->state.font_family.empty() && fonts_->has_font(sc->state.font_family)) {
    const auto* ax = sc->state.font_variation_settings.empty() ? nullptr : &sc->state.font_variation_settings;
    return fonts_->measure_text(sc->state.font_family, text, px, ax);
  }
  return static_cast<float>(text.size()) * std::max(8.0f, px * 0.8f);
}

CanvasScene* CanvasEngine::ensure_canvas(uint32_t dom_id, int w, int h, std::string_view ctx_type) {
  auto it = scenes_.find(dom_id);
  if (it != scenes_.end()) {
    if (!ctx_type.empty() && it->second.context_type.empty()) {
      it->second.context_type = std::string(ctx_type);
    }
    return &it->second;
  }
  if (scenes_.size() >= kMaxCanvases) return nullptr;
  CanvasScene sc;
  sc.dom_id = dom_id;
  sc.width = std::clamp(w <= 0 ? 300 : w, 1, kMaxDim);
  sc.height = std::clamp(h <= 0 ? 150 : h, 1, kMaxDim);
  if (static_cast<size_t>(sc.width) * static_cast<size_t>(sc.height) * 4u > kMaxPixelBytes) {
    sc.width = 1024;
    sc.height = 1024;
  }
  sc.context_type = ctx_type.empty() ? "2d" : lower_trim(ctx_type);
  if (sc.context_type == "experimental-webgl") sc.context_type = "webgl";
  sc.is_offscreen = (dom_id & 0x80000000u) != 0;
  order_.push_back(dom_id);
  auto [ins, ok] = scenes_.emplace(dom_id, std::move(sc));
  (void)ok;
  return &ins->second;
}

const CanvasScene* CanvasEngine::find_canvas(uint32_t dom_id) const {
  auto it = scenes_.find(dom_id);
  return it == scenes_.end() ? nullptr : &it->second;
}

CanvasScene* CanvasEngine::find_canvas_mut(uint32_t dom_id) {
  auto it = scenes_.find(dom_id);
  return it == scenes_.end() ? nullptr : &it->second;
}

void CanvasEngine::resize_canvas(uint32_t dom_id, int w, int h) {
  auto* sc = find_canvas_mut(dom_id);
  if (!sc) return;
  int nw = std::clamp(w <= 0 ? 1 : w, 1, kMaxDim);
  int nh = std::clamp(h <= 0 ? 1 : h, 1, kMaxDim);
  if (static_cast<size_t>(nw) * static_cast<size_t>(nh) * 4u > kMaxPixelBytes) return;
  if (nw == sc->width && nh == sc->height) return;
  sc->width = nw;
  sc->height = nh;
  sc->pixels.clear();
  sc->depth_buffer.clear();
  sc->pixels_dirty = false;
}

void CanvasEngine::op_set_style(uint32_t dom_id,
                                std::string_view fill_css,
                                std::string_view stroke_css,
                                float line_w,
                                float alpha,
                                float font_px) {
  auto* sc = ensure_canvas(dom_id, 300, 150, "2d");
  if (!sc) return;
  if (!fill_css.empty()) {
    sc->state.fill_css = std::string(fill_css);
    sc->state.fill_rgba = parse_css_color(fill_css, sc->state.fill_rgba);
  }
  if (!stroke_css.empty()) {
    sc->state.stroke_css = std::string(stroke_css);
    sc->state.stroke_rgba = parse_css_color(stroke_css, sc->state.stroke_rgba);
  }
  if (line_w > 0.0f && std::isfinite(line_w)) sc->state.line_width = std::clamp(line_w, 0.5f, 64.0f);
  if (std::isfinite(alpha)) sc->state.global_alpha = std::clamp(alpha, 0.0f, 1.0f);
  if (font_px > 0.0f && std::isfinite(font_px)) sc->state.font_size_px = std::clamp(font_px, 4.0f, 200.0f);
}

void CanvasEngine::op_set_font_family(uint32_t dom_id, std::string_view family) {
  auto* sc = ensure_canvas(dom_id, 300, 150, "2d");
  if (!sc) return;
  sc->state.font_family = std::string(family.substr(0, std::min<size_t>(family.size(), 128)));
}

void CanvasEngine::op_set_font_variation_settings(uint32_t dom_id, std::string_view css_val) {
  auto* sc = ensure_canvas(dom_id, 300, 150, "2d");
  if (!sc) return;
  std::string capped(css_val.substr(0, std::min<size_t>(css_val.size(), 256)));
  sc->state.font_variation_css = capped;
  sc->state.font_variation_settings = parse_font_variation_settings(capped);
}

void CanvasEngine::op_clear_rect(uint32_t dom_id, float x, float y, float w, float h) {
  auto* sc = ensure_canvas(dom_id, 300, 150, "2d");
  if (!sc) return;
  auto& px = sc->ensure_pixels();
  auto [tx0, ty0] = xform_pt(sc->state.xform, x, y);
  auto [tx1, ty1] = xform_pt(sc->state.xform, x + w, y + h);
  int ix0 = std::max(0, static_cast<int>(std::floor(std::min(tx0, tx1))));
  int iy0 = std::max(0, static_cast<int>(std::floor(std::min(ty0, ty1))));
  int ix1 = std::min(sc->width, static_cast<int>(std::ceil(std::max(tx0, tx1))));
  int iy1 = std::min(sc->height, static_cast<int>(std::ceil(std::max(ty0, ty1))));
  for (int py = iy0; py < iy1; ++py) {
    size_t off = (static_cast<size_t>(py) * static_cast<size_t>(sc->width) + static_cast<size_t>(ix0)) * 4u;
    std::memset(px.data() + off, 0, static_cast<size_t>(std::max(0, ix1 - ix0)) * 4u);
  }
  sc->pixels_dirty = true;
}

void CanvasEngine::op_fill_rect(uint32_t dom_id, float x, float y, float w, float h) {
  auto* sc = ensure_canvas(dom_id, 300, 150, "2d");
  if (!sc) return;
  auto& px = sc->ensure_pixels();
  Rgba col = apply_alpha(sc->state.fill_rgba, sc->state.global_alpha);
  if (sc->state.fill_grad.active && !sc->state.fill_grad.stops.empty() && is_axis_aligned(sc->state.xform)) {
    auto [tx0, ty0] = xform_pt(sc->state.xform, x, y);
    auto [tx1, ty1] = xform_pt(sc->state.xform, x + w, y + h);
    int ix0 = std::max(0, static_cast<int>(std::floor(std::min(tx0, tx1))));
    int iy0 = std::max(0, static_cast<int>(std::floor(std::min(ty0, ty1))));
    int ix1 = std::min(sc->width, static_cast<int>(std::ceil(std::max(tx0, tx1))));
    int iy1 = std::min(sc->height, static_cast<int>(std::ceil(std::max(ty0, ty1))));
    const auto& g = sc->state.fill_grad;
    float gx = g.x1 - g.x0, gy = g.y1 - g.y0;
    float g_len2 = std::max(1e-5f, gx * gx + gy * gy);
    for (int py = iy0; py < iy1; ++py) {
      for (int pxx = ix0; pxx < ix1; ++pxx) {
        float t = 0.0f;
        if (g.radial) {
          float dist = std::hypot(pxx - g.x0, py - g.y0);
          t = (dist - g.r0) / std::max(1e-5f, g.r1 - g.r0);
        } else {
          t = ((pxx - g.x0) * gx + (py - g.y0) * gy) / g_len2;
        }
        Rgba gc = apply_alpha(sample_grad_stops(g.stops, t, col), sc->state.global_alpha);
        blend_pixel(px.data(), sc->width, sc->height, pxx, py, gc);
      }
    }
  } else if (is_axis_aligned(sc->state.xform)) {
    auto [tx0, ty0] = xform_pt(sc->state.xform, x, y);
    auto [tx1, ty1] = xform_pt(sc->state.xform, x + w, y + h);
    int ix = static_cast<int>(std::lround(std::min(tx0, tx1)));
    int iy = static_cast<int>(std::lround(std::min(ty0, ty1)));
    int iw = static_cast<int>(std::lround(std::fabs(tx1 - tx0)));
    int ih = static_cast<int>(std::lround(std::fabs(ty1 - ty0)));
    fill_rect_rgba(px.data(), sc->width, sc->height, ix, iy, iw, ih, col);
  } else {
    std::vector<std::pair<float, float>> quad = {
        xform_pt(sc->state.xform, x, y),
        xform_pt(sc->state.xform, x + w, y),
        xform_pt(sc->state.xform, x + w, y + h),
        xform_pt(sc->state.xform, x, y + h),
    };
    fill_polygon_scanline(px.data(), sc->width, sc->height, quad, col);
  }
  sc->pixels_dirty = true;
  ++sc->rect_count;
  if (sc->ops.size() < kMaxOps) {
    sc->ops.push_back({"fillRect", x, y, w, h, {}, rgba_to_hex(col)});
  }
}

void CanvasEngine::op_stroke_rect(uint32_t dom_id, float x, float y, float w, float h) {
  auto* sc = ensure_canvas(dom_id, 300, 150, "2d");
  if (!sc) return;
  auto& px = sc->ensure_pixels();
  Rgba col = apply_alpha(sc->state.stroke_rgba, sc->state.global_alpha);
  int thick = std::max(1, static_cast<int>(std::lround(sc->state.line_width)));
  if (sc->state.fill_grad.active && !sc->state.fill_grad.stops.empty() && is_axis_aligned(sc->state.xform)) {
    auto [tx0, ty0] = xform_pt(sc->state.xform, x, y);
    auto [tx1, ty1] = xform_pt(sc->state.xform, x + w, y + h);
    int ix0 = std::max(0, static_cast<int>(std::floor(std::min(tx0, tx1))));
    int iy0 = std::max(0, static_cast<int>(std::floor(std::min(ty0, ty1))));
    int ix1 = std::min(sc->width, static_cast<int>(std::ceil(std::max(tx0, tx1))));
    int iy1 = std::min(sc->height, static_cast<int>(std::ceil(std::max(ty0, ty1))));
    const auto& g = sc->state.fill_grad;
    float gx = g.x1 - g.x0, gy = g.y1 - g.y0;
    float g_len2 = std::max(1e-5f, gx * gx + gy * gy);
    for (int py = iy0; py < iy1; ++py) {
      for (int pxx = ix0; pxx < ix1; ++pxx) {
        if (pxx >= ix0 + thick && pxx < ix1 - thick && py >= iy0 + thick && py < iy1 - thick) continue;
        float t = 0.0f;
        if (g.radial) {
          float dist = std::hypot(pxx - g.x0, py - g.y0);
          t = (dist - g.r0) / std::max(1e-5f, g.r1 - g.r0);
        } else {
          t = ((pxx - g.x0) * gx + (py - g.y0) * gy) / g_len2;
        }
        Rgba gc = apply_alpha(sample_grad_stops(g.stops, t, col), sc->state.global_alpha);
        blend_pixel(px.data(), sc->width, sc->height, pxx, py, gc);
      }
    }
  } else if (is_axis_aligned(sc->state.xform)) {
    auto [tx0, ty0] = xform_pt(sc->state.xform, x, y);
    auto [tx1, ty1] = xform_pt(sc->state.xform, x + w, y + h);
    int ix = static_cast<int>(std::lround(std::min(tx0, tx1)));
    int iy = static_cast<int>(std::lround(std::min(ty0, ty1)));
    int iw = static_cast<int>(std::lround(std::fabs(tx1 - tx0)));
    int ih = static_cast<int>(std::lround(std::fabs(ty1 - ty0)));
    stroke_rect_rgba(px.data(), sc->width, sc->height, ix, iy, iw, ih, col, thick);
  } else {
    auto p0 = xform_pt(sc->state.xform, x, y);
    auto p1 = xform_pt(sc->state.xform, x + w, y);
    auto p2 = xform_pt(sc->state.xform, x + w, y + h);
    auto p3 = xform_pt(sc->state.xform, x, y + h);
    draw_line_rgba(px.data(), sc->width, sc->height, static_cast<int>(p0.first), static_cast<int>(p0.second),
                   static_cast<int>(p1.first), static_cast<int>(p1.second), col, thick);
    draw_line_rgba(px.data(), sc->width, sc->height, static_cast<int>(p1.first), static_cast<int>(p1.second),
                   static_cast<int>(p2.first), static_cast<int>(p2.second), col, thick);
    draw_line_rgba(px.data(), sc->width, sc->height, static_cast<int>(p2.first), static_cast<int>(p2.second),
                   static_cast<int>(p3.first), static_cast<int>(p3.second), col, thick);
    draw_line_rgba(px.data(), sc->width, sc->height, static_cast<int>(p3.first), static_cast<int>(p3.second),
                   static_cast<int>(p0.first), static_cast<int>(p0.second), col, thick);
  }
  sc->pixels_dirty = true;
  ++sc->rect_count;
  if (sc->ops.size() < kMaxOps) {
    sc->ops.push_back({"strokeRect", x, y, w, h, {}, rgba_to_hex(col)});
  }
}

void CanvasEngine::op_fill_text(uint32_t dom_id, std::string_view text, float x, float y) {
  auto* sc = ensure_canvas(dom_id, 300, 150, "2d");
  if (!sc || text.empty()) return;
  auto& px = sc->ensure_pixels();
  Rgba col = apply_alpha(sc->state.fill_rgba, sc->state.global_alpha);
  auto [tx, ty] = xform_pt(sc->state.xform, x, y);
  int scale = std::clamp(static_cast<int>(std::lround(sc->state.font_size_px / 10.0f)), 1, 4);
  int top_y = static_cast<int>(std::lround(ty)) - 6 * scale;
  const auto* ax = sc->state.font_variation_settings.empty() ? nullptr : &sc->state.font_variation_settings;
  if (!(fonts_ && !sc->state.font_family.empty() &&
        fonts_->draw_text(px.data(), sc->width, sc->height,
                          static_cast<int>(std::lround(tx)),
                          static_cast<int>(std::lround(ty - sc->state.font_size_px * 0.8f)),
                          sc->state.font_family, text, sc->state.font_size_px, col,
                          false, false, false, 0, 0, -1, -1, ax))) {
    draw_text_5x7(px.data(), sc->width, sc->height, static_cast<int>(std::lround(tx)), top_y, text, col, scale);
  }
  sc->pixels_dirty = true;
  ++sc->text_count;
  if (sc->ops.size() < kMaxOps) {
    std::string capped(text.substr(0, std::min<size_t>(text.size(), 512)));
    sc->ops.push_back({"fillText", x, y, 0, 0, std::move(capped), rgba_to_hex(col)});
  }
}

void CanvasEngine::op_stroke_text(uint32_t dom_id, std::string_view text, float x, float y) {
  auto* sc = ensure_canvas(dom_id, 300, 150, "2d");
  if (!sc || text.empty()) return;
  auto& px = sc->ensure_pixels();
  Rgba col = apply_alpha(sc->state.stroke_rgba, sc->state.global_alpha);
  auto [tx, ty] = xform_pt(sc->state.xform, x, y);
  int scale = std::clamp(static_cast<int>(std::lround(sc->state.font_size_px / 10.0f)), 1, 4);
  int top_y = static_cast<int>(std::lround(ty)) - 6 * scale;
  const auto* ax = sc->state.font_variation_settings.empty() ? nullptr : &sc->state.font_variation_settings;
  if (!(fonts_ && !sc->state.font_family.empty() &&
        fonts_->draw_text(px.data(), sc->width, sc->height,
                          static_cast<int>(std::lround(tx)),
                          static_cast<int>(std::lround(ty - sc->state.font_size_px * 0.8f)),
                          sc->state.font_family, text, sc->state.font_size_px, col,
                          false, false, false, 0, 0, -1, -1, ax))) {
    draw_text_5x7(px.data(), sc->width, sc->height, static_cast<int>(std::lround(tx)), top_y, text, col, scale);
  }
  sc->pixels_dirty = true;
  ++sc->text_count;
  if (sc->ops.size() < kMaxOps) {
    std::string capped(text.substr(0, std::min<size_t>(text.size(), 512)));
    sc->ops.push_back({"strokeText", x, y, 0, 0, std::move(capped), rgba_to_hex(col)});
  }
}

void CanvasEngine::op_begin_path(uint32_t dom_id) {
  auto* sc = ensure_canvas(dom_id, 300, 150, "2d");
  if (!sc) return;
  sc->path_pts.clear();
  sc->subpath_starts.clear();
}

void CanvasEngine::op_move_to(uint32_t dom_id, float x, float y) {
  auto* sc = ensure_canvas(dom_id, 300, 150, "2d");
  if (!sc || sc->path_pts.size() >= kMaxPathPts) return;
  sc->subpath_starts.push_back(sc->path_pts.size());
  sc->path_pts.push_back(xform_pt(sc->state.xform, x, y));
}

void CanvasEngine::op_line_to(uint32_t dom_id, float x, float y) {
  auto* sc = ensure_canvas(dom_id, 300, 150, "2d");
  if (!sc || sc->path_pts.size() >= kMaxPathPts) return;
  if (sc->subpath_starts.empty()) sc->subpath_starts.push_back(sc->path_pts.size());
  sc->path_pts.push_back(xform_pt(sc->state.xform, x, y));
}

void CanvasEngine::op_rect_path(uint32_t dom_id, float x, float y, float w, float h) {
  op_move_to(dom_id, x, y);
  op_line_to(dom_id, x + w, y);
  op_line_to(dom_id, x + w, y + h);
  op_line_to(dom_id, x, y + h);
  op_close_path(dom_id);
}

void CanvasEngine::op_arc(uint32_t dom_id,
                          float cx,
                          float cy,
                          float r,
                          float start_ang,
                          float end_ang,
                          bool ccw) {
  auto* sc = ensure_canvas(dom_id, 300, 150, "2d");
  if (!sc || r <= 0.0f) return;
  double sweep = static_cast<double>(end_ang) - static_cast<double>(start_ang);
  if (ccw && sweep > 0) sweep -= 2.0 * kPi;
  else if (!ccw && sweep < 0) sweep += 2.0 * kPi;
  int segs = std::clamp(static_cast<int>(std::ceil(std::fabs(sweep) * r / 3.0)), 8, 64);
  for (int i = 0; i <= segs && sc->path_pts.size() < kMaxPathPts; ++i) {
    double a = static_cast<double>(start_ang) + sweep * (static_cast<double>(i) / segs);
    float px = cx + r * static_cast<float>(std::cos(a));
    float py = cy + r * static_cast<float>(std::sin(a));
    if (i == 0 && sc->subpath_starts.empty()) sc->subpath_starts.push_back(sc->path_pts.size());
    sc->path_pts.push_back(xform_pt(sc->state.xform, px, py));
  }
}

void CanvasEngine::op_close_path(uint32_t dom_id) {
  auto* sc = ensure_canvas(dom_id, 300, 150, "2d");
  if (!sc || sc->subpath_starts.empty() || sc->path_pts.size() >= kMaxPathPts) return;
  size_t st = sc->subpath_starts.back();
  if (st < sc->path_pts.size()) {
    sc->path_pts.push_back(sc->path_pts[st]);
  }
}

void CanvasEngine::op_fill_path(uint32_t dom_id) {
  auto* sc = ensure_canvas(dom_id, 300, 150, "2d");
  if (!sc || sc->path_pts.size() < 3) return;
  auto& px = sc->ensure_pixels();
  Rgba col = apply_alpha(sc->state.fill_rgba, sc->state.global_alpha);
  fill_polygon_scanline(px.data(), sc->width, sc->height, sc->path_pts, col);
  sc->pixels_dirty = true;
  ++sc->path_count;
  if (sc->ops.size() < kMaxOps) {
    sc->ops.push_back({"fill", 0, 0, 0, 0, {}, rgba_to_hex(col)});
  }
}

void CanvasEngine::op_stroke_path(uint32_t dom_id) {
  auto* sc = ensure_canvas(dom_id, 300, 150, "2d");
  if (!sc || sc->path_pts.size() < 2) return;
  auto& px = sc->ensure_pixels();
  Rgba col = apply_alpha(sc->state.stroke_rgba, sc->state.global_alpha);
  int thick = std::max(1, static_cast<int>(std::lround(sc->state.line_width)));
  size_t sub_idx = 0;
  for (size_t i = 1; i < sc->path_pts.size(); ++i) {
    if (sub_idx + 1 < sc->subpath_starts.size() && i == sc->subpath_starts[sub_idx + 1]) {
      ++sub_idx;
      continue;
    }
    draw_line_rgba(px.data(), sc->width, sc->height,
                   static_cast<int>(std::lround(sc->path_pts[i - 1].first)),
                   static_cast<int>(std::lround(sc->path_pts[i - 1].second)),
                   static_cast<int>(std::lround(sc->path_pts[i].first)),
                   static_cast<int>(std::lround(sc->path_pts[i].second)), col, thick);
  }
  sc->pixels_dirty = true;
  ++sc->path_count;
  if (sc->ops.size() < kMaxOps) {
    sc->ops.push_back({"stroke", 0, 0, 0, 0, {}, rgba_to_hex(col)});
  }
}

void CanvasEngine::op_save(uint32_t dom_id) {
  auto* sc = ensure_canvas(dom_id, 300, 150, "2d");
  if (!sc || sc->state_stack.size() >= kMaxStackDepth) return;
  sc->state_stack.push_back(sc->state);
}

void CanvasEngine::op_restore(uint32_t dom_id) {
  auto* sc = ensure_canvas(dom_id, 300, 150, "2d");
  if (!sc || sc->state_stack.empty()) return;
  sc->state = sc->state_stack.back();
  sc->state_stack.pop_back();
}

void CanvasEngine::op_translate(uint32_t dom_id, float tx, float ty) {
  auto* sc = ensure_canvas(dom_id, 300, 150, "2d");
  if (!sc) return;
  auto& m = sc->state.xform;
  m[4] += m[0] * tx + m[2] * ty;
  m[5] += m[1] * tx + m[3] * ty;
}

void CanvasEngine::op_scale(uint32_t dom_id, float sx, float sy) {
  auto* sc = ensure_canvas(dom_id, 300, 150, "2d");
  if (!sc) return;
  auto& m = sc->state.xform;
  m[0] *= sx; m[1] *= sx;
  m[2] *= sy; m[3] *= sy;
}

void CanvasEngine::op_rotate(uint32_t dom_id, float angle_rad) {
  auto* sc = ensure_canvas(dom_id, 300, 150, "2d");
  if (!sc) return;
  float cs = std::cos(angle_rad);
  float sn = std::sin(angle_rad);
  auto m = sc->state.xform;
  sc->state.xform[0] = m[0] * cs + m[2] * sn;
  sc->state.xform[1] = m[1] * cs + m[3] * sn;
  sc->state.xform[2] = m[0] * -sn + m[2] * cs;
  sc->state.xform[3] = m[1] * -sn + m[3] * cs;
}

void CanvasEngine::op_set_transform(uint32_t dom_id, float a, float b, float c, float d, float e, float f) {
  auto* sc = ensure_canvas(dom_id, 300, 150, "2d");
  if (!sc) return;
  sc->state.xform = {a, b, c, d, e, f};
}

void CanvasEngine::op_set_gradient(uint32_t dom_id, const CanvasGradientSpec& grad) {
  auto* sc = ensure_canvas(dom_id, 300, 150, "2d");
  if (!sc) return;
  sc->state.fill_grad = grad;
  sc->state.fill_grad.active = !grad.stops.empty();
}

void CanvasEngine::op_clear_gradient(uint32_t dom_id) {
  auto* sc = ensure_canvas(dom_id, 300, 150, "2d");
  if (!sc) return;
  sc->state.fill_grad.active = false;
  sc->state.fill_grad.stops.clear();
}

void CanvasEngine::op_quadratic_curve_to(uint32_t dom_id, float cpx, float cpy, float x, float y) {
  auto* sc = ensure_canvas(dom_id, 300, 150, "2d");
  if (!sc) return;
  if (sc->path_pts.empty()) { op_move_to(dom_id, x, y); return; }
  auto p0 = sc->path_pts.back();
  auto pc = xform_pt(sc->state.xform, cpx, cpy);
  auto p1 = xform_pt(sc->state.xform, x, y);
  flatten_quad_bezier(sc->path_pts, p0.first, p0.second, pc.first, pc.second, p1.first, p1.second, 10);
}

void CanvasEngine::op_bezier_curve_to(uint32_t dom_id, float cp1x, float cp1y, float cp2x, float cp2y, float x, float y) {
  auto* sc = ensure_canvas(dom_id, 300, 150, "2d");
  if (!sc) return;
  if (sc->path_pts.empty()) { op_move_to(dom_id, x, y); return; }
  auto p0 = sc->path_pts.back();
  auto p1 = xform_pt(sc->state.xform, cp1x, cp1y);
  auto p2 = xform_pt(sc->state.xform, cp2x, cp2y);
  auto p3 = xform_pt(sc->state.xform, x, y);
  flatten_cubic_bezier(sc->path_pts, p0.first, p0.second, p1.first, p1.second, p2.first, p2.second, p3.first, p3.second, 12);
}

void CanvasEngine::op_round_rect(uint32_t dom_id, float x, float y, float w, float h, float r) {
  float rr = std::clamp(r, 0.0f, std::min(std::fabs(w), std::fabs(h)) * 0.5f);
  if (rr <= 0.5f) { op_rect_path(dom_id, x, y, w, h); return; }
  op_move_to(dom_id, x + rr, y);
  op_line_to(dom_id, x + w - rr, y);
  op_arc(dom_id, x + w - rr, y + rr, rr, -static_cast<float>(kPi * 0.5), 0.0f, false);
  op_line_to(dom_id, x + w, y + h - rr);
  op_arc(dom_id, x + w - rr, y + h - rr, rr, 0.0f, static_cast<float>(kPi * 0.5), false);
  op_line_to(dom_id, x + rr, y + h);
  op_arc(dom_id, x + rr, y + h - rr, rr, static_cast<float>(kPi * 0.5), static_cast<float>(kPi), false);
  op_line_to(dom_id, x, y + rr);
  op_arc(dom_id, x + rr, y + rr, rr, static_cast<float>(kPi), static_cast<float>(kPi * 1.5), false);
  op_close_path(dom_id);
}

void CanvasEngine::op_ellipse(uint32_t dom_id, float cx, float cy, float rx, float ry,
                              float rot, float start_a, float end_a, bool ccw) {
  auto* sc = ensure_canvas(dom_id, 300, 150, "2d");
  if (!sc || rx <= 0.0f || ry <= 0.0f) return;
  double sweep = static_cast<double>(end_a) - static_cast<double>(start_a);
  if (ccw && sweep > 0) sweep -= 2.0 * kPi;
  else if (!ccw && sweep < 0) sweep += 2.0 * kPi;
  int segs = std::clamp(static_cast<int>(std::ceil(std::fabs(sweep) * std::max(rx, ry) / 3.0)), 12, 64);
  float cr = std::cos(rot), sr = std::sin(rot);
  for (int i = 0; i <= segs && sc->path_pts.size() < kMaxPathPts; ++i) {
    double a = static_cast<double>(start_a) + sweep * (static_cast<double>(i) / segs);
    float lx = rx * static_cast<float>(std::cos(a));
    float ly = ry * static_cast<float>(std::sin(a));
    float px = cx + lx * cr - ly * sr;
    float py = cy + lx * sr + ly * cr;
    if (i == 0 && sc->subpath_starts.empty()) sc->subpath_starts.push_back(sc->path_pts.size());
    sc->path_pts.push_back(xform_pt(sc->state.xform, px, py));
  }
}

bool CanvasEngine::op_draw_image_data_url(uint32_t dom_id, std::string_view data_url,
                                          float dx, float dy, float dw, float dh) {
  if (!data_url.starts_with("data:")) return false;
  size_t comma = data_url.find(',');
  if (comma == std::string_view::npos) return false;
  std::string_view hdr = data_url.substr(5, comma - 5);
  std::string_view payload = data_url.substr(comma + 1);
  bool is_b64 = hdr.find(";base64") != std::string_view::npos;
  std::string bytes;
  if (is_b64) {
    auto v = base64_decode_bytes(payload);
    bytes.assign(reinterpret_cast<const char*>(v.data()), v.size());
  } else {
    bytes.assign(payload);
  }
  RgbaImage img;
  if (hdr.find("image/png") != std::string_view::npos) {
    img = NativeOcr::decode_png_to_rgba(bytes);
  } else if (hdr.find("image/jpeg") != std::string_view::npos || hdr.find("image/jpg") != std::string_view::npos) {
    img = NativeOcr::decode_jpeg_to_rgba(bytes);
  } else if (hdr.find("image/gif") != std::string_view::npos) {
    img = NativeOcr::decode_gif_to_rgba(bytes);
  } else if (hdr.find("image/svg+xml") != std::string_view::npos) {
    int tw = std::clamp(dw > 0 ? static_cast<int>(dw) : 128, 1, 1024);
    int th = std::clamp(dh > 0 ? static_cast<int>(dh) : 128, 1, 1024);
    if (rasterize_svg_rgba(bytes, tw, th, img.pixels)) { img.width = tw; img.height = th; }
  }
  if (img.empty()) return false;
  auto* sc = ensure_canvas(dom_id, 300, 150, "2d");
  if (!sc) return false;
  auto& px = sc->ensure_pixels();
  int tw = dw > 0 ? static_cast<int>(std::lround(dw)) : img.width;
  int th = dh > 0 ? static_cast<int>(std::lround(dh)) : img.height;
  blit_rgba_bilinear(px.data(), sc->width, sc->height, img.pixels.data(), img.width, img.height,
                     static_cast<int>(std::lround(dx)), static_cast<int>(std::lround(dy)), tw, th);
  sc->pixels_dirty = true;
  return true;
}

std::vector<uint8_t> CanvasEngine::get_image_data(uint32_t dom_id, int x, int y, int w, int h) const {
  if (w <= 0 || h <= 0) return {};
  int cw = std::min(w, kMaxDim);
  int ch = std::min(h, kMaxDim);
  size_t need = static_cast<size_t>(cw) * static_cast<size_t>(ch) * 4u;
  if (need > kMaxPixelBytes) return {};
  std::vector<uint8_t> out(need, 0);
  const auto* sc = find_canvas(dom_id);
  if (!sc) return out;
  if (sc->bound_framebuffer != 0) {
    auto fbit = sc->gl_framebuffers.find(sc->bound_framebuffer);
    if (fbit == sc->gl_framebuffers.end() || fbit->second.color_tex_id == 0) return out;
    auto tit = sc->gl_textures.find(fbit->second.color_tex_id);
    if (tit == sc->gl_textures.end()) return out;
    const auto& tex = tit->second;
    if (tex.width <= 0 || tex.height <= 0 ||
        tex.rgba.size() < static_cast<size_t>(tex.width) * static_cast<size_t>(tex.height) * 4u) {
      return out;
    }
    for (int row = 0; row < ch; ++row) {
      int gl_y = y + row;
      if (gl_y < 0 || gl_y >= tex.height) continue;
      for (int col = 0; col < cw; ++col) {
        int sx = x + col;
        if (sx < 0 || sx >= tex.width) continue;
        size_t src_i = (static_cast<size_t>(gl_y) * static_cast<size_t>(tex.width) + static_cast<size_t>(sx)) * 4u;
        size_t dst_i = (static_cast<size_t>(row) * static_cast<size_t>(cw) + static_cast<size_t>(col)) * 4u;
        std::memcpy(out.data() + dst_i, tex.rgba.data() + src_i, 4u);
      }
    }
    return out;
  }
  if (sc->pixels.empty()) return out;
  for (int row = 0; row < ch; ++row) {
    int sy = y + row;
    if (sy < 0 || sy >= sc->height) continue;
    for (int col = 0; col < cw; ++col) {
      int sx = x + col;
      if (sx < 0 || sx >= sc->width) continue;
      size_t src_i = (static_cast<size_t>(sy) * static_cast<size_t>(sc->width) + static_cast<size_t>(sx)) * 4u;
      size_t dst_i = (static_cast<size_t>(row) * static_cast<size_t>(cw) + static_cast<size_t>(col)) * 4u;
      std::memcpy(out.data() + dst_i, sc->pixels.data() + src_i, 4u);
    }
  }
  return out;
}

void CanvasEngine::put_image_data(uint32_t dom_id, int dx, int dy, int w, int h, const uint8_t* rgba, size_t len) {
  if (!rgba || w <= 0 || h <= 0) return;
  auto* sc = ensure_canvas(dom_id, 300, 150, "2d");
  if (!sc) return;
  auto& px = sc->ensure_pixels();
  for (int row = 0; row < h; ++row) {
    int ty = dy + row;
    if (ty < 0 || ty >= sc->height) continue;
    for (int col = 0; col < w; ++col) {
      int tx = dx + col;
      if (tx < 0 || tx >= sc->width) continue;
      size_t src_i = (static_cast<size_t>(row) * static_cast<size_t>(w) + static_cast<size_t>(col)) * 4u;
      if (src_i + 4u > len) return;
      size_t dst_i = (static_cast<size_t>(ty) * static_cast<size_t>(sc->width) + static_cast<size_t>(tx)) * 4u;
      std::memcpy(px.data() + dst_i, rgba + src_i, 4u);
    }
  }
  sc->pixels_dirty = true;
}

std::string CanvasEngine::to_png_bytes(uint32_t dom_id) const {
  const auto* sc = find_canvas(dom_id);
  if (!sc) return {};
  if (!sc->pixels.empty()) {
    return encode_png_rgba(sc->pixels.data(), sc->width, sc->height);
  }
  std::vector<uint8_t> blank(static_cast<size_t>(sc->width) * static_cast<size_t>(sc->height) * 4u, 0);
  return encode_png_rgba(blank.data(), sc->width, sc->height);
}

std::string CanvasEngine::to_data_url_png(uint32_t dom_id) const {
  std::string png = to_png_bytes(dom_id);
  if (png.empty()) return "data:image/png;base64,";
  return "data:image/png;base64," + base64_encode_bytes(png);
}

void CanvasEngine::webgl_clear_color(uint32_t dom_id, float r, float g, float b, float a) {
  auto* sc = ensure_canvas(dom_id, 300, 150, "webgl2");
  if (!sc) return;
  sc->clear_rgba = {
      clamp_u8(static_cast<int>(std::lround(std::clamp(r, 0.0f, 1.0f) * 255.0f))),
      clamp_u8(static_cast<int>(std::lround(std::clamp(g, 0.0f, 1.0f) * 255.0f))),
      clamp_u8(static_cast<int>(std::lround(std::clamp(b, 0.0f, 1.0f) * 255.0f))),
      clamp_u8(static_cast<int>(std::lround(std::clamp(a, 0.0f, 1.0f) * 255.0f))),
  };
}

namespace {

struct GlRenderTarget {
  uint8_t* rgba = nullptr;
  int width = 0;
  int height = 0;
  std::vector<float>* depth = nullptr;
  bool is_fbo = false;
  bool valid = false;
};

GlRenderTarget resolve_gl_target(CanvasScene& sc) {
  GlRenderTarget rt;
  if (sc.bound_framebuffer != 0) {
    auto fbit = sc.gl_framebuffers.find(sc.bound_framebuffer);
    if (fbit == sc.gl_framebuffers.end() || fbit->second.color_tex_id == 0) return rt;
    auto tit = sc.gl_textures.find(fbit->second.color_tex_id);
    if (tit == sc.gl_textures.end()) return rt;
    auto& tex = tit->second;
    if (tex.width <= 0 || tex.height <= 0 ||
        tex.rgba.size() < static_cast<size_t>(tex.width) * static_cast<size_t>(tex.height) * 4u) {
      return rt;
    }
    size_t dneed = static_cast<size_t>(tex.width) * static_cast<size_t>(tex.height);
    if (fbit->second.depth_buffer.size() != dneed) fbit->second.depth_buffer.assign(dneed, 1.0f);
    rt.rgba = tex.rgba.data();
    rt.width = tex.width;
    rt.height = tex.height;
    rt.depth = &fbit->second.depth_buffer;
    rt.is_fbo = true;
    rt.valid = true;
    return rt;
  }
  auto& px = sc.ensure_pixels();
  rt.rgba = px.data();
  rt.width = sc.width;
  rt.height = sc.height;
  rt.depth = &sc.ensure_depth();
  rt.is_fbo = false;
  rt.valid = true;
  return rt;
}

}  // namespace

void CanvasEngine::webgl_clear(uint32_t dom_id, uint32_t mask) {
  auto* sc = ensure_canvas(dom_id, 300, 150, "webgl2");
  if (!sc) return;
  auto rt = resolve_gl_target(*sc);
  if (!rt.valid) return;
  int vx = sc->vp_x;
  int vy = sc->vp_y;
  int vw = sc->vp_w > 0 ? sc->vp_w : rt.width;
  int vh = sc->vp_h > 0 ? sc->vp_h : rt.height;
  int x0 = std::clamp(vx, 0, rt.width);
  int x1 = std::clamp(vx + vw, 0, rt.width);
  int top_y0 = std::clamp(rt.height - (vy + vh), 0, rt.height);
  int top_y1 = std::clamp(rt.height - vy, 0, rt.height);
  if (sc->scissor_enabled) {
    x0 = std::max(x0, std::clamp(sc->sc_x, 0, rt.width));
    x1 = std::min(x1, std::clamp(sc->sc_x + sc->sc_w, 0, rt.width));
    top_y0 = std::max(top_y0, std::clamp(rt.height - (sc->sc_y + sc->sc_h), 0, rt.height));
    top_y1 = std::min(top_y1, std::clamp(rt.height - sc->sc_y, 0, rt.height));
  }
  if ((mask & 0x4000u) != 0) {  // GL_COLOR_BUFFER_BIT
    for (int py = top_y0; py < top_y1; ++py) {
      int dst_y = rt.is_fbo ? (rt.height - 1 - py) : py;
      for (int pxx = x0; pxx < x1; ++pxx) {
        size_t i = (static_cast<size_t>(dst_y) * static_cast<size_t>(rt.width) + static_cast<size_t>(pxx)) * 4u;
        if (sc->color_mask[0]) rt.rgba[i] = sc->clear_rgba.r;
        if (sc->color_mask[1]) rt.rgba[i + 1] = sc->clear_rgba.g;
        if (sc->color_mask[2]) rt.rgba[i + 2] = sc->clear_rgba.b;
        if (sc->color_mask[3]) rt.rgba[i + 3] = sc->clear_rgba.a;
      }
    }
    if (!rt.is_fbo) sc->pixels_dirty = true;
  }
  if ((mask & 0x0100u) != 0 && sc->depth_mask_enabled && rt.depth) {  // GL_DEPTH_BUFFER_BIT
    auto& db = *rt.depth;
    for (int py = top_y0; py < top_y1; ++py) {
      for (int pxx = x0; pxx < x1; ++pxx) {
        db[static_cast<size_t>(py) * static_cast<size_t>(rt.width) + static_cast<size_t>(pxx)] = 1.0f;
      }
    }
  }
}

void CanvasEngine::webgl_viewport(uint32_t dom_id, int x, int y, int w, int h) {
  auto* sc = ensure_canvas(dom_id, 300, 150, "webgl2");
  if (!sc) return;
  sc->vp_x = x;
  sc->vp_y = y;
  sc->vp_w = std::max(0, w);
  sc->vp_h = std::max(0, h);
}

void CanvasEngine::webgl_shader_source(uint32_t dom_id, uint32_t shader_id, std::string_view src, uint32_t shader_type) {
  auto* sc = ensure_canvas(dom_id, 300, 150, "webgl2");
  if (!sc || sc->shaders.size() >= 64) return;
  sc->shaders[shader_id] = std::string(src.substr(0, std::min<size_t>(src.size(), 16384)));
  if (shader_type != 0) sc->shader_types[shader_id] = shader_type;
}

bool CanvasEngine::webgl_compile_shader(uint32_t dom_id, uint32_t shader_id) {
  auto* sc = ensure_canvas(dom_id, 300, 150, "webgl2");
  if (!sc) return false;
  auto sit = sc->shaders.find(shader_id);
  if (sit == sc->shaders.end()) return false;
  uint32_t stype = 0;
  if (auto tit = sc->shader_types.find(shader_id); tit != sc->shader_types.end()) stype = tit->second;
  bool is_vert = (stype == 0x8B31u);
  if (stype == 0) {
    is_vert = (sit->second.find("gl_Position") != std::string::npos);
  }
  GlslShader compiled;
  compiled.compile(sit->second, is_vert);
  bool ok = compiled.compiled;
  sc->compiled_shaders[shader_id] = std::move(compiled);
  return ok;
}

bool CanvasEngine::webgl_get_shader_status(uint32_t dom_id, uint32_t shader_id) const {
  const auto* sc = find_canvas(dom_id);
  if (!sc) return false;
  auto it = sc->compiled_shaders.find(shader_id);
  return it == sc->compiled_shaders.end() ? false : it->second.compiled;
}

std::string CanvasEngine::webgl_get_shader_log(uint32_t dom_id, uint32_t shader_id) const {
  const auto* sc = find_canvas(dom_id);
  if (!sc) return {};
  auto it = sc->compiled_shaders.find(shader_id);
  return it == sc->compiled_shaders.end() ? std::string{} : it->second.error_log;
}

void CanvasEngine::webgl_attach_shader(uint32_t dom_id, uint32_t prog_id, uint32_t shader_id) {
  auto* sc = ensure_canvas(dom_id, 300, 150, "webgl2");
  if (!sc) return;
  auto& vec = sc->program_shaders[prog_id];
  if (vec.size() < 4) vec.push_back(shader_id);
}

void CanvasEngine::webgl_bind_attrib_location(uint32_t dom_id, uint32_t prog_id, int loc, std::string_view name) {
  auto* sc = ensure_canvas(dom_id, 300, 150, "webgl2");
  if (!sc || loc < 0 || loc >= static_cast<int>(sc->attribs.size())) return;
  sc->program_attrib_locs[prog_id][std::string(name.substr(0, 128))] = loc;
}

int CanvasEngine::webgl_get_attrib_location(uint32_t dom_id, uint32_t prog_id, std::string_view name) const {
  const auto* sc = find_canvas(dom_id);
  if (sc) {
    if (auto pit = sc->program_attrib_locs.find(prog_id); pit != sc->program_attrib_locs.end()) {
      if (auto ait = pit->second.find(std::string(name)); ait != pit->second.end()) return ait->second;
    }
  }
  std::string s = lower_trim(name);
  if (s.find("col") != std::string::npos) return 1;
  if (s.find("norm") != std::string::npos) return 2;
  if (s.find("uv") != std::string::npos || s.find("tex") != std::string::npos) return 3;
  return 0;
}

void CanvasEngine::webgl_link_program(uint32_t dom_id, uint32_t prog_id) {
  auto* sc = ensure_canvas(dom_id, 300, 150, "webgl2");
  if (!sc || sc->programs.size() >= 64) return;
  sc->programs[prog_id] = true;
  auto pit = sc->program_shaders.find(prog_id);
  if (pit == sc->program_shaders.end()) return;
  const GlslShader* vs = nullptr;
  const GlslShader* fs = nullptr;
  for (uint32_t sid : pit->second) {
    if (sc->compiled_shaders.find(sid) == sc->compiled_shaders.end()) {
      webgl_compile_shader(dom_id, sid);
    }
    auto cit = sc->compiled_shaders.find(sid);
    if (cit == sc->compiled_shaders.end()) continue;
    if (cit->second.is_vertex) vs = &cit->second;
    else fs = &cit->second;
  }
  if (vs && fs) {
    GlslProgram prog;
    prog.link(*vs, *fs);
    if (prog.linked) {
      // Auto-assign non-colliding attribute locations for any vertex attribute not explicitly bound.
      auto& amap = sc->program_attrib_locs[prog_id];
      uint32_t used_locs = 0;
      for (const auto& [_, l] : amap) {
        if (l >= 0 && l < 32) used_locs |= (1u << l);
      }
      auto pick_loc = [&](int pref) -> int {
        if (pref >= 0 && pref < static_cast<int>(sc->attribs.size()) && ((used_locs & (1u << pref)) == 0)) {
          used_locs |= (1u << pref);
          return pref;
        }
        for (int k = 0; k < static_cast<int>(sc->attribs.size()); ++k) {
          if ((used_locs & (1u << k)) == 0) { used_locs |= (1u << k); return k; }
        }
        return std::max(0, pref);
      };
      for (const auto& ad : vs->attributes) {
        if (amap.find(ad.name) == amap.end()) {
          std::string nl = lower_trim(ad.name);
          int pref = static_cast<int>(ad.slot);
          if (nl.find("col") != std::string::npos) pref = 1;
          else if (nl.find("norm") != std::string::npos) pref = 2;
          else if (nl.find("uv") != std::string::npos || nl.find("tex") != std::string::npos) pref = 3;
          amap[ad.name] = pick_loc(pref);
        }
      }
    }
    sc->linked_programs[prog_id] = std::move(prog);
  }
}

bool CanvasEngine::webgl_get_program_status(uint32_t dom_id, uint32_t prog_id) const {
  const auto* sc = find_canvas(dom_id);
  if (!sc) return false;
  auto it = sc->linked_programs.find(prog_id);
  return it != sc->linked_programs.end() && it->second.linked;
}

std::string CanvasEngine::webgl_get_program_log(uint32_t dom_id, uint32_t prog_id) const {
  const auto* sc = find_canvas(dom_id);
  if (!sc) return {};
  auto it = sc->linked_programs.find(prog_id);
  return it == sc->linked_programs.end() ? std::string{} : it->second.error_log;
}

void CanvasEngine::webgl_use_program(uint32_t dom_id, uint32_t prog_id) {
  auto* sc = ensure_canvas(dom_id, 300, 150, "webgl2");
  if (!sc) return;
  sc->current_program_id = prog_id;
}

void CanvasEngine::webgl_bind_buffer(uint32_t dom_id, uint32_t target, uint32_t buffer_id) {
  auto* sc = ensure_canvas(dom_id, 300, 150, "webgl2");
  if (!sc) return;
  if (target == 0x8892u) sc->bound_array_buffer = buffer_id;
  else if (target == 0x8893u) sc->bound_element_buffer = buffer_id;
}

void CanvasEngine::webgl_buffer_data(uint32_t dom_id, uint32_t target, size_t byte_len, std::string_view) {
  auto* sc = ensure_canvas(dom_id, 300, 150, "webgl2");
  if (!sc || sc->buffers.size() >= 128) return;
  sc->buffers[target] = byte_len;
}

void CanvasEngine::webgl_buffer_data_bytes(uint32_t dom_id, uint32_t target, const uint8_t* data, size_t len) {
  auto* sc = ensure_canvas(dom_id, 300, 150, "webgl2");
  if (!sc) return;
  sc->buffers[target] = len;
  uint32_t bid = (target == 0x8893u) ? sc->bound_element_buffer : sc->bound_array_buffer;
  if (bid == 0 || !data || len == 0) return;
  auto& slot = sc->gl_buffer_data[bid];
  size_t old_sz = slot.size();
  if (len > CanvasScene::kMaxGlBufferBytes) return;
  if (sc->total_gl_buffer_bytes - old_sz + len > CanvasScene::kMaxGlBufferBytes) return;
  sc->total_gl_buffer_bytes = sc->total_gl_buffer_bytes - old_sz + len;
  slot.assign(data, data + len);
}

void CanvasEngine::webgl_vertex_attrib_pointer(uint32_t dom_id, int loc, int size, uint32_t type, int stride, size_t offset) {
  auto* sc = ensure_canvas(dom_id, 300, 150, "webgl2");
  if (!sc || loc < 0 || loc >= static_cast<int>(sc->attribs.size())) return;
  auto& a = sc->attribs[static_cast<size_t>(loc)];
  a.buffer_id = sc->bound_array_buffer;
  a.size = std::clamp(size, 1, 4);
  a.type = type;
  a.stride = std::max(0, stride);
  a.offset = offset;
}

void CanvasEngine::webgl_enable_vertex_attrib(uint32_t dom_id, int loc, bool enabled) {
  auto* sc = ensure_canvas(dom_id, 300, 150, "webgl2");
  if (!sc || loc < 0 || loc >= static_cast<int>(sc->attribs.size())) return;
  sc->attribs[static_cast<size_t>(loc)].enabled = enabled;
}

void CanvasEngine::webgl_generic_attrib(uint32_t dom_id, int loc, float x, float y, float z, float w) {
  auto* sc = ensure_canvas(dom_id, 300, 150, "webgl2");
  if (!sc || loc < 0 || loc >= static_cast<int>(sc->attribs.size())) return;
  sc->attribs[static_cast<size_t>(loc)].generic_val = {x, y, z, w};
}

void CanvasEngine::webgl_active_texture(uint32_t dom_id, uint32_t unit_enum) {
  auto* sc = ensure_canvas(dom_id, 300, 150, "webgl2");
  if (!sc) return;
  uint32_t u = (unit_enum >= 0x84C0u) ? (unit_enum - 0x84C0u) : unit_enum;
  sc->active_tex_unit = std::min<uint32_t>(u, 7u);
}

void CanvasEngine::webgl_bind_texture(uint32_t dom_id, uint32_t tex_id) {
  auto* sc = ensure_canvas(dom_id, 300, 150, "webgl2");
  if (!sc) return;
  sc->bound_textures[sc->active_tex_unit] = tex_id;
}

void CanvasEngine::webgl_delete_texture(uint32_t dom_id, uint32_t tex_id) {
  auto* sc = find_canvas_mut(dom_id);
  if (!sc || tex_id == 0) return;
  for (auto& bt : sc->bound_textures) {
    if (bt == tex_id) bt = 0;
  }
  for (auto& [_, fb] : sc->gl_framebuffers) {
    if (fb.color_tex_id == tex_id) fb.color_tex_id = 0;
  }
  if (auto it = sc->gl_textures.find(tex_id); it != sc->gl_textures.end()) {
    if (sc->total_gl_tex_bytes >= it->second.rgba.size()) sc->total_gl_tex_bytes -= it->second.rgba.size();
    else sc->total_gl_tex_bytes = 0;
    sc->gl_textures.erase(it);
  }
}

void CanvasEngine::webgl_bind_framebuffer(uint32_t dom_id, uint32_t target, uint32_t fb_id) {
  (void)target;
  auto* sc = ensure_canvas(dom_id, 300, 150, "webgl2");
  if (!sc) return;
  sc->bound_framebuffer = fb_id;
  if (fb_id != 0 && sc->gl_framebuffers.size() < 32 &&
      sc->gl_framebuffers.find(fb_id) == sc->gl_framebuffers.end()) {
    sc->gl_framebuffers[fb_id] = CanvasScene::GlSoftFramebuffer{};
  }
}

void CanvasEngine::webgl_framebuffer_texture_2d(uint32_t dom_id, uint32_t target, uint32_t attachment,
                                                uint32_t textarget, uint32_t tex_id, int level) {
  (void)target;
  auto* sc = ensure_canvas(dom_id, 300, 150, "webgl2");
  if (!sc || sc->bound_framebuffer == 0 || attachment != 0x8CE0u) return;  // GL_COLOR_ATTACHMENT0
  auto& fb = sc->gl_framebuffers[sc->bound_framebuffer];
  fb.color_tex_id = tex_id;
  fb.color_target = textarget;
  fb.color_level = level;
  fb.depth_buffer.clear();
}

void CanvasEngine::webgl_delete_framebuffer(uint32_t dom_id, uint32_t fb_id) {
  auto* sc = find_canvas_mut(dom_id);
  if (!sc || fb_id == 0) return;
  if (sc->bound_framebuffer == fb_id) sc->bound_framebuffer = 0;
  sc->gl_framebuffers.erase(fb_id);
}

uint32_t CanvasEngine::webgl_check_framebuffer_status(uint32_t dom_id, uint32_t target) const {
  (void)target;
  const auto* sc = find_canvas(dom_id);
  if (!sc || sc->bound_framebuffer == 0) return 0x8CD5u;  // GL_FRAMEBUFFER_COMPLETE
  auto fbit = sc->gl_framebuffers.find(sc->bound_framebuffer);
  if (fbit == sc->gl_framebuffers.end() || fbit->second.color_tex_id == 0) {
    return 0x8CD7u;  // GL_FRAMEBUFFER_INCOMPLETE_MISSING_ATTACHMENT
  }
  auto tit = sc->gl_textures.find(fbit->second.color_tex_id);
  if (tit == sc->gl_textures.end() || tit->second.width <= 0 || tit->second.height <= 0 ||
      tit->second.rgba.size() < static_cast<size_t>(tit->second.width) * static_cast<size_t>(tit->second.height) * 4u) {
    return 0x8CD6u;  // GL_FRAMEBUFFER_INCOMPLETE_ATTACHMENT
  }
  return 0x8CD5u;  // GL_FRAMEBUFFER_COMPLETE
}

void CanvasEngine::webgl_tex_image_2d(uint32_t dom_id, int width, int height, uint32_t fmt,
                                      const uint8_t* data, size_t len) {
  auto* sc = ensure_canvas(dom_id, 300, 150, "webgl2");
  if (!sc || width <= 0 || height <= 0 || width > 1024 || height > 1024) return;
  uint32_t tid = sc->bound_textures[sc->active_tex_unit];
  if (tid == 0) return;
  size_t need = static_cast<size_t>(width) * static_cast<size_t>(height) * 4u;
  auto& tex = sc->gl_textures[tid];
  size_t old_sz = tex.rgba.size();
  if (sc->total_gl_tex_bytes - old_sz + need > CanvasScene::kMaxGlTexBytes) return;
  sc->total_gl_tex_bytes = sc->total_gl_tex_bytes - old_sz + need;
  tex.width = width;
  tex.height = height;
  tex.rgba.assign(need, 255);
  if (!data || len == 0) return;
  size_t npix = static_cast<size_t>(width) * static_cast<size_t>(height);
  if (fmt == 0x1907u) {  // GL_RGB
    for (size_t i = 0; i < npix && (i + 1) * 3 <= len; ++i) {
      tex.rgba[i * 4 + 0] = data[i * 3 + 0];
      tex.rgba[i * 4 + 1] = data[i * 3 + 1];
      tex.rgba[i * 4 + 2] = data[i * 3 + 2];
      tex.rgba[i * 4 + 3] = 255;
    }
  } else if (fmt == 0x1906u || fmt == 0x1909u) {  // GL_ALPHA / GL_LUMINANCE
    for (size_t i = 0; i < npix && i < len; ++i) {
      uint8_t v = data[i];
      tex.rgba[i * 4 + 0] = (fmt == 0x1909u) ? v : 255;
      tex.rgba[i * 4 + 1] = (fmt == 0x1909u) ? v : 255;
      tex.rgba[i * 4 + 2] = (fmt == 0x1909u) ? v : 255;
      tex.rgba[i * 4 + 3] = (fmt == 0x1906u) ? v : 255;
    }
  } else {
    size_t cp = std::min(need, len);
    std::memcpy(tex.rgba.data(), data, cp);
  }
}

void CanvasEngine::webgl_tex_param(uint32_t dom_id, uint32_t pname, uint32_t param) {
  auto* sc = ensure_canvas(dom_id, 300, 150, "webgl2");
  if (!sc) return;
  uint32_t tid = sc->bound_textures[sc->active_tex_unit];
  if (tid == 0) return;
  auto& tex = sc->gl_textures[tid];
  if (pname == 0x2802u) tex.wrap_s = param;
  else if (pname == 0x2803u) tex.wrap_t = param;
  else if (pname == 0x2801u) tex.min_filter = param;
  else if (pname == 0x2800u) tex.mag_filter = param;
}

void CanvasEngine::webgl_set_depth_test(uint32_t dom_id, bool enabled) {
  auto* sc = ensure_canvas(dom_id, 300, 150, "webgl2");
  if (!sc) return;
  sc->depth_test_enabled = enabled;
}

void CanvasEngine::webgl_set_blend(uint32_t dom_id, bool enabled) {
  auto* sc = ensure_canvas(dom_id, 300, 150, "webgl2");
  if (!sc) return;
  sc->blend_enabled = enabled;
}

void CanvasEngine::webgl_blend_func(uint32_t dom_id, uint32_t src, uint32_t dst) {
  auto* sc = ensure_canvas(dom_id, 300, 150, "webgl2");
  if (!sc) return;
  sc->blend_src = src;
  sc->blend_dst = dst;
}

void CanvasEngine::webgl_set_cull(uint32_t dom_id, bool enabled) {
  auto* sc = ensure_canvas(dom_id, 300, 150, "webgl2");
  if (!sc) return;
  sc->cull_enabled = enabled;
}

void CanvasEngine::webgl_cull_face(uint32_t dom_id, uint32_t mode) {
  auto* sc = ensure_canvas(dom_id, 300, 150, "webgl2");
  if (!sc) return;
  sc->cull_mode = mode;
}

void CanvasEngine::webgl_depth_mask(uint32_t dom_id, bool flag) {
  auto* sc = ensure_canvas(dom_id, 300, 150, "webgl2");
  if (!sc) return;
  sc->depth_mask_enabled = flag;
}

void CanvasEngine::webgl_color_mask(uint32_t dom_id, bool r, bool g, bool b, bool a) {
  auto* sc = ensure_canvas(dom_id, 300, 150, "webgl2");
  if (!sc) return;
  sc->color_mask = {r, g, b, a};
}

void CanvasEngine::webgl_set_scissor(uint32_t dom_id, bool enabled) {
  auto* sc = ensure_canvas(dom_id, 300, 150, "webgl2");
  if (!sc) return;
  sc->scissor_enabled = enabled;
}

void CanvasEngine::webgl_scissor(uint32_t dom_id, int x, int y, int w, int h) {
  auto* sc = ensure_canvas(dom_id, 300, 150, "webgl2");
  if (!sc) return;
  sc->sc_x = x; sc->sc_y = y; sc->sc_w = std::max(0, w); sc->sc_h = std::max(0, h);
}

void CanvasEngine::webgl_uniform(uint32_t dom_id, std::string_view name, std::string_view summary) {
  auto* sc = ensure_canvas(dom_id, 300, 150, "webgl2");
  if (!sc || sc->uniforms.size() >= 128) return;
  sc->uniforms[std::string(name.substr(0, 128))] = std::string(summary.substr(0, 128));
}

void CanvasEngine::webgl_uniform_floats(uint32_t dom_id, std::string_view name, const float* vals, size_t count) {
  auto* sc = ensure_canvas(dom_id, 300, 150, "webgl2");
  if (!sc || !vals || count == 0 || count > 64 || sc->uniform_floats.size() >= 128) return;
  sc->uniform_floats[std::string(name.substr(0, 128))].assign(vals, vals + count);
}

void CanvasEngine::webgl_uniform_int(uint32_t dom_id, std::string_view name, int val) {
  auto* sc = ensure_canvas(dom_id, 300, 150, "webgl2");
  if (!sc || sc->uniform_ints.size() >= 128) return;
  sc->uniform_ints[std::string(name.substr(0, 128))] = val;
}

namespace {

struct SoftGlVert {
  float cx = 0, cy = 0, cz = 0, cw = 1.0f;
  float sx = 0, sy = 0, sz = 0, inv_w = 1.0f;
  float r = 1, g = 1, b = 1, a = 1;
  float point_size = 1.0f;
  std::array<GlslVal, 8> varyings{};
};

constexpr float kGlNearW = 1e-5f;

inline void project_gl_vert(int target_h, int vx, int vy, int vw, int vh, SoftGlVert& sv) noexcept {
  if (sv.cw < kGlNearW) {
    sv.inv_w = -1.0f;
    return;
  }
  sv.inv_w = 1.0f / sv.cw;
  sv.sx = vx + (sv.cx * sv.inv_w * 0.5f + 0.5f) * vw;
  sv.sy = static_cast<float>(target_h) - (vy + (sv.cy * sv.inv_w * 0.5f + 0.5f) * vh);
  sv.sz = sv.cz * sv.inv_w * 0.5f + 0.5f;
}

inline SoftGlVert lerp_gl_vert_clip(const SoftGlVert& a, const SoftGlVert& b, float t, size_t nvary) noexcept {
  SoftGlVert out;
  out.cx = a.cx + (b.cx - a.cx) * t;
  out.cy = a.cy + (b.cy - a.cy) * t;
  out.cz = a.cz + (b.cz - a.cz) * t;
  out.cw = kGlNearW;
  out.r = a.r + (b.r - a.r) * t;
  out.g = a.g + (b.g - a.g) * t;
  out.b = a.b + (b.b - a.b) * t;
  out.a = a.a + (b.a - a.a) * t;
  out.point_size = a.point_size + (b.point_size - a.point_size) * t;
  for (size_t k = 0; k < nvary && k < 8; ++k) {
    out.varyings[k].type = a.varyings[k].type;
    int w = std::max(1, GlslVal::width(a.varyings[k].type));
    for (int c = 0; c < w; ++c) {
      out.varyings[k].f[c] = a.varyings[k].f[c] + (b.varyings[k].f[c] - a.varyings[k].f[c]) * t;
    }
  }
  return out;
}

template <typename RasterFn>
void clip_and_raster_tri(int target_h, int vx, int vy, int vw, int vh,
                         const SoftGlVert& v0, const SoftGlVert& v1, const SoftGlVert& v2,
                         size_t nvary, RasterFn&& raster) {
  bool in0 = (v0.cw >= kGlNearW), in1 = (v1.cw >= kGlNearW), in2 = (v2.cw >= kGlNearW);
  if (in0 && in1 && in2) {
    raster(v0, v1, v2);
    return;
  }
  if (!in0 && !in1 && !in2) return;
  const SoftGlVert* src[3] = {&v0, &v1, &v2};
  SoftGlVert poly[4];
  int out_n = 0;
  for (int i = 0; i < 3; ++i) {
    const SoftGlVert& a = *src[i];
    const SoftGlVert& b = *src[(i + 1) % 3];
    bool ia = (a.cw >= kGlNearW), ib = (b.cw >= kGlNearW);
    if (ia && ib) {
      if (out_n < 4) poly[out_n++] = b;
    } else if (ia && !ib) {
      float t = std::clamp((kGlNearW - a.cw) / (b.cw - a.cw), 0.0f, 1.0f);
      if (out_n < 4) poly[out_n++] = lerp_gl_vert_clip(a, b, t, nvary);
    } else if (!ia && ib) {
      float t = std::clamp((kGlNearW - a.cw) / (b.cw - a.cw), 0.0f, 1.0f);
      if (out_n < 4) poly[out_n++] = lerp_gl_vert_clip(a, b, t, nvary);
      if (out_n < 4) poly[out_n++] = b;
    }
  }
  for (int i = 0; i < out_n; ++i) project_gl_vert(target_h, vx, vy, vw, vh, poly[i]);
  if (out_n >= 3) raster(poly[0], poly[1], poly[2]);
  if (out_n == 4) raster(poly[0], poly[2], poly[3]);
}

inline bool clip_gl_line_near(int target_h, int vx, int vy, int vw, int vh,
                              const SoftGlVert& a, const SoftGlVert& b, size_t nvary,
                              SoftGlVert& oa, SoftGlVert& ob) noexcept {
  bool ia = (a.cw >= kGlNearW), ib = (b.cw >= kGlNearW);
  if (!ia && !ib) return false;
  oa = a;
  ob = b;
  if (ia && !ib) {
    float t = std::clamp((kGlNearW - a.cw) / (b.cw - a.cw), 0.0f, 1.0f);
    ob = lerp_gl_vert_clip(a, b, t, nvary);
    project_gl_vert(target_h, vx, vy, vw, vh, ob);
  } else if (!ia && ib) {
    float t = std::clamp((kGlNearW - a.cw) / (b.cw - a.cw), 0.0f, 1.0f);
    oa = lerp_gl_vert_clip(a, b, t, nvary);
    project_gl_vert(target_h, vx, vy, vw, vh, oa);
  }
  return true;
}

inline bool clip_line_2d_viewport(double x0, double y0, double x1, double y1,
                                  double xmin, double ymin, double xmax, double ymax,
                                  double& t0_out, double& t1_out) noexcept {
  if (!std::isfinite(x0) || !std::isfinite(y0) || !std::isfinite(x1) || !std::isfinite(y1)) {
    return false;
  }
  double dx = x1 - x0;
  double dy = y1 - y0;
  double t0 = 0.0, t1 = 1.0;
  auto clip_edge = [&](double p, double q) noexcept -> bool {
    if (p == 0.0) return q >= 0.0;
    double r = q / p;
    if (p < 0.0) {
      if (r > t1) return false;
      if (r > t0) t0 = r;
    } else {
      if (r < t0) return false;
      if (r < t1) t1 = r;
    }
    return true;
  };
  if (!clip_edge(-dx, x0 - xmin) || !clip_edge(dx, xmax - x0) ||
      !clip_edge(-dy, y0 - ymin) || !clip_edge(dy, ymax - y0)) {
    return false;
  }
  t0_out = t0;
  t1_out = t1;
  return true;
}

inline int safe_bb_coord(float v, int lo, int hi, bool is_ceil) noexcept {
  if (!std::isfinite(v)) return is_ceil ? hi : lo;
  float r = is_ceil ? std::ceil(v) : std::floor(v);
  if (r <= static_cast<float>(lo)) return lo;
  if (r >= static_cast<float>(hi)) return hi;
  return static_cast<int>(r);
}

std::array<float, 4> read_gl_attrib_vec(const CanvasScene& sc, int loc, uint32_t vidx,
                                        std::array<float, 4> def) {
  if (loc < 0 || loc >= static_cast<int>(sc.attribs.size())) return def;
  const auto& at = sc.attribs[static_cast<size_t>(loc)];
  if (!at.enabled || at.buffer_id == 0) return at.generic_val;
  auto it = sc.gl_buffer_data.find(at.buffer_id);
  if (it == sc.gl_buffer_data.end()) return at.generic_val;
  const auto& buf = it->second;
  size_t step = (at.stride > 0) ? static_cast<size_t>(at.stride) : (static_cast<size_t>(at.size) * 4u);
  size_t base = at.offset + static_cast<size_t>(vidx) * step;
  std::array<float, 4> out = {0, 0, 0, 1};
  for (int k = 0; k < at.size && k < 4; ++k) {
    size_t off = base + static_cast<size_t>(k) * 4u;
    if (off + 4u <= buf.size()) {
      float fv = 0.0f;
      std::memcpy(&fv, buf.data() + off, 4u);
      out[static_cast<size_t>(k)] = fv;
    }
  }
  return out;
}

float eval_blend_factor(uint32_t factor, float src_c, float src_a, float dst_c, float dst_a) noexcept {
  switch (factor) {
    case 0u: return 0.0f;                    // GL_ZERO
    case 1u: return 1.0f;                    // GL_ONE
    case 0x0300u: return src_c;              // GL_SRC_COLOR
    case 0x0301u: return 1.0f - src_c;       // GL_ONE_MINUS_SRC_COLOR
    case 0x0302u: return src_a;              // GL_SRC_ALPHA
    case 0x0303u: return 1.0f - src_a;       // GL_ONE_MINUS_SRC_ALPHA
    case 0x0304u: return dst_a;              // GL_DST_ALPHA
    case 0x0305u: return 1.0f - dst_a;       // GL_ONE_MINUS_DST_ALPHA
    case 0x0306u: return dst_c;              // GL_DST_COLOR
    case 0x0307u: return 1.0f - dst_c;       // GL_ONE_MINUS_DST_COLOR
    default: return 1.0f;
  }
}

void write_gl_pixel(const CanvasScene& sc, const GlRenderTarget& rt, int x, int y,
                    float r, float g, float b, float a) {
  int dst_y = rt.is_fbo ? (rt.height - 1 - y) : y;
  size_t i = (static_cast<size_t>(dst_y) * static_cast<size_t>(rt.width) + static_cast<size_t>(x)) * 4u;
  if (sc.blend_enabled) {
    float dr = rt.rgba[i] / 255.0f, dg = rt.rgba[i + 1] / 255.0f, db = rt.rgba[i + 2] / 255.0f, da = rt.rgba[i + 3] / 255.0f;
    r = std::clamp(r * eval_blend_factor(sc.blend_src, r, a, dr, da) + dr * eval_blend_factor(sc.blend_dst, r, a, dr, da), 0.0f, 1.0f);
    g = std::clamp(g * eval_blend_factor(sc.blend_src, g, a, dg, da) + dg * eval_blend_factor(sc.blend_dst, g, a, dg, da), 0.0f, 1.0f);
    b = std::clamp(b * eval_blend_factor(sc.blend_src, b, a, db, da) + db * eval_blend_factor(sc.blend_dst, b, a, db, da), 0.0f, 1.0f);
    a = std::clamp(a * eval_blend_factor(sc.blend_src, a, a, da, da) + da * eval_blend_factor(sc.blend_dst, a, a, da, da), 0.0f, 1.0f);
  }
  if (sc.color_mask[0]) rt.rgba[i + 0] = clamp_u8(static_cast<int>(std::lround(std::clamp(r, 0.0f, 1.0f) * 255.0f)));
  if (sc.color_mask[1]) rt.rgba[i + 1] = clamp_u8(static_cast<int>(std::lround(std::clamp(g, 0.0f, 1.0f) * 255.0f)));
  if (sc.color_mask[2]) rt.rgba[i + 2] = clamp_u8(static_cast<int>(std::lround(std::clamp(b, 0.0f, 1.0f) * 255.0f)));
  if (sc.color_mask[3]) rt.rgba[i + 3] = clamp_u8(static_cast<int>(std::lround(std::clamp(a, 0.0f, 1.0f) * 255.0f)));
}

void bind_gl_uniforms(const CanvasScene& sc, const GlslShader& sh, std::vector<GlslVal>& out) {
  out.resize(sh.uniforms.size());
  for (size_t i = 0; i < sh.uniforms.size(); ++i) {
    const auto& ud = sh.uniforms[i];
    GlslVal v;
    v.type = ud.type;
    if (ud.type == GlslType::Sampler2D || ud.type == GlslType::Int || ud.type == GlslType::Bool) {
      if (auto iit = sc.uniform_ints.find(ud.name); iit != sc.uniform_ints.end()) {
        v.f[0] = static_cast<float>(iit->second);
      } else if (auto fit = sc.uniform_floats.find(ud.name); fit != sc.uniform_floats.end() && !fit->second.empty()) {
        v.f[0] = fit->second[0];
      }
    } else if (auto fit = sc.uniform_floats.find(ud.name); fit != sc.uniform_floats.end()) {
      int w = GlslVal::width(ud.type);
      for (int k = 0; k < w && static_cast<size_t>(k) < fit->second.size(); ++k) v.f[k] = fit->second[k];
    }
    out[i] = v;
  }
}

void raster_gl_tri_glsl(const CanvasScene& sc, const GlRenderTarget& rt, const GlslProgram& prog,
                        const std::vector<GlslVal>& fs_uniforms,
                        const GlSoftTexture* const tex_ptrs[8],
                        const SoftGlVert& v0, const SoftGlVert& v1, const SoftGlVert& v2) {
  if (!rt.valid || v0.inv_w <= 0 || v1.inv_w <= 0 || v2.inv_w <= 0) return;
  float area = (v1.sx - v0.sx) * (v2.sy - v0.sy) - (v2.sx - v0.sx) * (v1.sy - v0.sy);
  if (std::fabs(area) < 1e-4f) return;
  if (sc.cull_enabled) {
    bool front = (area < 0.0f);
    if (sc.cull_mode == 0x0405u && !front) return;
    if (sc.cull_mode == 0x0404u && front) return;
    if (sc.cull_mode == 0x0408u) return;
  }
  auto& db = *rt.depth;
  float inv_area = 1.0f / area;
  int x0 = safe_bb_coord(std::min({v0.sx, v1.sx, v2.sx}), 0, rt.width - 1, false);
  int x1 = safe_bb_coord(std::max({v0.sx, v1.sx, v2.sx}), 0, rt.width - 1, true);
  int y0 = safe_bb_coord(std::min({v0.sy, v1.sy, v2.sy}), 0, rt.height - 1, false);
  int y1 = safe_bb_coord(std::max({v0.sy, v1.sy, v2.sy}), 0, rt.height - 1, true);
  if (sc.scissor_enabled) {
    int sx0 = std::max(0, sc.sc_x);
    int sx1 = std::min(rt.width - 1, sc.sc_x + sc.sc_w - 1);
    int sy0 = std::max(0, rt.height - (sc.sc_y + sc.sc_h));
    int sy1 = std::min(rt.height - 1, rt.height - sc.sc_y - 1);
    x0 = std::max(x0, sx0); x1 = std::min(x1, sx1);
    y0 = std::max(y0, sy0); y1 = std::min(y1, sy1);
  }
  const size_t nv = std::min<size_t>(prog.fs->varyings.size(), 8);
  const bool want_d = prog.fs->uses_derivatives;
  // Exact barycentric partial derivatives w.r.t. GL screen X (+right) and GL screen Y (+up = -py).
  const float dw0_dx = (v1.sy - v2.sy) * inv_area;
  const float dw1_dx = (v2.sy - v0.sy) * inv_area;
  const float dw2_dx = -dw0_dx - dw1_dx;
  const float dw0_dy = (v1.sx - v2.sx) * inv_area;  // negated for GL +Y upward
  const float dw1_dy = (v2.sx - v0.sx) * inv_area;
  const float dw2_dy = -dw0_dy - dw1_dy;
  const float diw_dx = dw0_dx * v0.inv_w + dw1_dx * v1.inv_w + dw2_dx * v2.inv_w;
  const float diw_dy = dw0_dy * v0.inv_w + dw1_dy * v1.inv_w + dw2_dy * v2.inv_w;

  GlslVal fs_in[8], fs_in_dx[8], fs_in_dy[8];
  GlslExecContext fctx;
  fctx.uniform_vals = fs_uniforms.data();
  fctx.uniform_count = fs_uniforms.size();
  fctx.in_varyings = fs_in;
  fctx.in_varyings_dx = want_d ? fs_in_dx : nullptr;
  fctx.in_varyings_dy = want_d ? fs_in_dy : nullptr;
  fctx.has_derivatives = want_d;
  fctx.in_varying_count = nv;
  fctx.textures = tex_ptrs;
  fctx.texture_count = 8;

  for (int py = y0; py <= y1; ++py) {
    float fy = py + 0.5f;
    float gl_y = static_cast<float>(rt.height) - fy;
    for (int pxx = x0; pxx <= x1; ++pxx) {
      float fx = pxx + 0.5f;
      float w0 = ((v1.sx - fx) * (v2.sy - fy) - (v2.sx - fx) * (v1.sy - fy)) * inv_area;
      float w1 = ((v2.sx - fx) * (v0.sy - fy) - (v0.sx - fx) * (v2.sy - fy)) * inv_area;
      float w2 = 1.0f - w0 - w1;
      if (w0 < -1e-4f || w1 < -1e-4f || w2 < -1e-4f) continue;
      float z = w0 * v0.sz + w1 * v1.sz + w2 * v2.sz;
      size_t pidx = static_cast<size_t>(py) * static_cast<size_t>(rt.width) + static_cast<size_t>(pxx);
      if (sc.depth_test_enabled && (z < 0.0f || z > 1.0f || z >= db[pidx])) continue;
      float iw = w0 * v0.inv_w + w1 * v1.inv_w + w2 * v2.inv_w;
      if (iw <= 1e-6f) continue;
      float persp_w = 1.0f / iw;
      float inv_iw2 = persp_w * persp_w;
      for (size_t vi = 0; vi < nv; ++vi) {
        int slot = prog.fs_varying_map[vi];
        GlslType vty = prog.fs->varyings[vi].type;
        fs_in[vi].type = vty;
        int vw = GlslVal::width(vty);
        if (slot >= 0 && slot < 8) {
          if (want_d) { fs_in_dx[vi].type = vty; fs_in_dy[vi].type = vty; }
          for (int k = 0; k < vw; ++k) {
            float a0 = v0.varyings[slot].f[k] * v0.inv_w;
            float a1 = v1.varyings[slot].f[k] * v1.inv_w;
            float a2 = v2.varyings[slot].f[k] * v2.inv_w;
            float A = w0 * a0 + w1 * a1 + w2 * a2;
            fs_in[vi].f[k] = A * persp_w;
            if (want_d) {
              float dA_dx = dw0_dx * a0 + dw1_dx * a1 + dw2_dx * a2;
              float dA_dy = dw0_dy * a0 + dw1_dy * a1 + dw2_dy * a2;
              fs_in_dx[vi].f[k] = (dA_dx * iw - A * diw_dx) * inv_iw2;
              fs_in_dy[vi].f[k] = (dA_dy * iw - A * diw_dy) * inv_iw2;
            }
          }
        } else {
          fs_in[vi] = GlslVal::make_vec(std::max(1, vw), 0, 0, 0, 1);
          fs_in[vi].type = vty;
          if (want_d) {
            fs_in_dx[vi] = GlslVal{}; fs_in_dx[vi].type = vty;
            fs_in_dy[vi] = GlslVal{}; fs_in_dy[vi].type = vty;
          }
        }
      }
      fctx.frag_x = fx;
      fctx.frag_y = gl_y;
      fctx.frag_z = z;
      fctx.frag_inv_w = iw;
      fctx.discarded = false;
      fctx.gl_frag_color = GlslVal::make_vec(4, 1, 1, 1, 1);
      if (!exec_glsl_shader(*prog.fs, fctx) || fctx.discarded) continue;
      if (sc.depth_test_enabled && sc.depth_mask_enabled) db[pidx] = z;
      write_gl_pixel(sc, rt, pxx, py, fctx.gl_frag_color.f[0], fctx.gl_frag_color.f[1],
                     fctx.gl_frag_color.f[2], fctx.gl_frag_color.f[3]);
    }
  }
}

SoftGlVert eval_gl_vertex(const CanvasScene& sc, const GlRenderTarget& rt, uint32_t vidx,
                          int pos_loc, int col_loc,
                          const std::vector<float>* mvp,
                          const std::array<float, 4>& ucolor) {
  auto pos = read_gl_attrib_vec(sc, pos_loc, vidx, {0, 0, 0, 1});
  float cx = pos[0], cy = pos[1], cz = pos[2], cw = pos[3];
  if (mvp && mvp->size() == 16) {
    const auto& m = *mvp;
    cx = m[0] * pos[0] + m[4] * pos[1] + m[8] * pos[2] + m[12] * pos[3];
    cy = m[1] * pos[0] + m[5] * pos[1] + m[9] * pos[2] + m[13] * pos[3];
    cz = m[2] * pos[0] + m[6] * pos[1] + m[10] * pos[2] + m[14] * pos[3];
    cw = m[3] * pos[0] + m[7] * pos[1] + m[11] * pos[2] + m[15] * pos[3];
  }
  SoftGlVert out;
  out.cx = cx;
  out.cy = cy;
  out.cz = cz;
  out.cw = cw;
  int vx = sc.vp_x;
  int vy = sc.vp_y;
  int vw = sc.vp_w > 0 ? sc.vp_w : rt.width;
  int vh = sc.vp_h > 0 ? sc.vp_h : rt.height;
  project_gl_vert(rt.height, vx, vy, vw, vh, out);
  if (col_loc >= 0 && sc.attribs[static_cast<size_t>(col_loc)].enabled) {
    auto col = read_gl_attrib_vec(sc, col_loc, vidx, ucolor);
    out.r = std::clamp(col[0], 0.0f, 1.0f);
    out.g = std::clamp(col[1], 0.0f, 1.0f);
    out.b = std::clamp(col[2], 0.0f, 1.0f);
    out.a = std::clamp(col[3], 0.0f, 1.0f);
  } else {
    out.r = ucolor[0]; out.g = ucolor[1]; out.b = ucolor[2]; out.a = ucolor[3];
  }
  return out;
}

void raster_gl_tri(const CanvasScene& sc, const GlRenderTarget& rt,
                   const SoftGlVert& v0, const SoftGlVert& v1, const SoftGlVert& v2) {
  if (!rt.valid || v0.inv_w <= 0 || v1.inv_w <= 0 || v2.inv_w <= 0) return;
  auto& db = *rt.depth;
  float area = (v1.sx - v0.sx) * (v2.sy - v0.sy) - (v2.sx - v0.sx) * (v1.sy - v0.sy);
  if (std::fabs(area) < 1e-4f) return;
  float inv_area = 1.0f / area;
  int x0 = safe_bb_coord(std::min({v0.sx, v1.sx, v2.sx}), 0, rt.width - 1, false);
  int x1 = safe_bb_coord(std::max({v0.sx, v1.sx, v2.sx}), 0, rt.width - 1, true);
  int y0 = safe_bb_coord(std::min({v0.sy, v1.sy, v2.sy}), 0, rt.height - 1, false);
  int y1 = safe_bb_coord(std::max({v0.sy, v1.sy, v2.sy}), 0, rt.height - 1, true);
  if (sc.scissor_enabled) {
    int sx0 = std::max(0, sc.sc_x);
    int sx1 = std::min(rt.width - 1, sc.sc_x + sc.sc_w - 1);
    int sy0 = std::max(0, rt.height - (sc.sc_y + sc.sc_h));
    int sy1 = std::min(rt.height - 1, rt.height - sc.sc_y - 1);
    x0 = std::max(x0, sx0); x1 = std::min(x1, sx1);
    y0 = std::max(y0, sy0); y1 = std::min(y1, sy1);
  }
  for (int py = y0; py <= y1; ++py) {
    float fy = py + 0.5f;
    for (int pxx = x0; pxx <= x1; ++pxx) {
      float fx = pxx + 0.5f;
      float w0 = ((v1.sx - fx) * (v2.sy - fy) - (v2.sx - fx) * (v1.sy - fy)) * inv_area;
      float w1 = ((v2.sx - fx) * (v0.sy - fy) - (v0.sx - fx) * (v2.sy - fy)) * inv_area;
      float w2 = 1.0f - w0 - w1;
      if (w0 < -1e-4f || w1 < -1e-4f || w2 < -1e-4f) continue;
      float z = w0 * v0.sz + w1 * v1.sz + w2 * v2.sz;
      size_t pidx = static_cast<size_t>(py) * static_cast<size_t>(rt.width) + static_cast<size_t>(pxx);
      if (sc.depth_test_enabled && (z < 0.0f || z > 1.0f || z >= db[pidx])) continue;
      float iw = w0 * v0.inv_w + w1 * v1.inv_w + w2 * v2.inv_w;
      if (iw <= 1e-6f) continue;
      float r = (w0 * v0.r * v0.inv_w + w1 * v1.r * v1.inv_w + w2 * v2.r * v2.inv_w) / iw;
      float g = (w0 * v0.g * v0.inv_w + w1 * v1.g * v1.inv_w + w2 * v2.g * v2.inv_w) / iw;
      float b = (w0 * v0.b * v0.inv_w + w1 * v1.b * v1.inv_w + w2 * v2.b * v2.inv_w) / iw;
      float a = (w0 * v0.a * v0.inv_w + w1 * v1.a * v1.inv_w + w2 * v2.a * v2.inv_w) / iw;
      if (sc.depth_test_enabled && sc.depth_mask_enabled) db[pidx] = z;
      write_gl_pixel(sc, rt, pxx, py, r, g, b, a);
    }
  }
}

void execute_soft_gl_draw(CanvasScene& sc, std::string_view mode,
                          const std::vector<uint32_t>& indices) {
  if (indices.empty()) return;
  auto rt = resolve_gl_target(sc);
  if (!rt.valid) return;
  // Programmable GLSL ES shader pipeline when a linked program is bound!
  if (auto lpit = sc.linked_programs.find(sc.current_program_id);
      lpit != sc.linked_programs.end() && lpit->second.linked && lpit->second.vs && lpit->second.fs) {
    const auto& prog = lpit->second;
    std::vector<GlslVal> vs_unif, fs_unif;
    bind_gl_uniforms(sc, *prog.vs, vs_unif);
    bind_gl_uniforms(sc, *prog.fs, fs_unif);
    const GlSoftTexture* tex_ptrs[8]{};
    for (size_t u = 0; u < 8; ++u) {
      if (sc.bound_textures[u] != 0) {
        if (auto tit = sc.gl_textures.find(sc.bound_textures[u]); tit != sc.gl_textures.end()) {
          tex_ptrs[u] = &tit->second;
        }
      }
    }
    const auto* amap_ptr = [&]() -> const std::map<std::string, int>* {
      auto it = sc.program_attrib_locs.find(sc.current_program_id);
      return it == sc.program_attrib_locs.end() ? nullptr : &it->second;
    }();
    int vx = sc.vp_x, vy = sc.vp_y;
    int vw = sc.vp_w > 0 ? sc.vp_w : rt.width;
    int vh = sc.vp_h > 0 ? sc.vp_h : rt.height;
    std::vector<GlslVal> v_attrs(prog.vs->attributes.size());
    std::vector<GlslVal> v_out_vary(prog.vs->varyings.size());
    std::vector<SoftGlVert> verts;
    verts.reserve(indices.size());
    for (uint32_t vi : indices) {
      for (size_t ai = 0; ai < prog.vs->attributes.size(); ++ai) {
        int loc = static_cast<int>(ai);
        if (amap_ptr) {
          if (auto ait = amap_ptr->find(prog.vs->attributes[ai].name); ait != amap_ptr->end()) {
            loc = ait->second;
          }
        }
        auto raw = read_gl_attrib_vec(sc, loc, vi, {0, 0, 0, 1});
        v_attrs[ai].type = prog.vs->attributes[ai].type;
        v_attrs[ai].f[0] = raw[0]; v_attrs[ai].f[1] = raw[1];
        v_attrs[ai].f[2] = raw[2]; v_attrs[ai].f[3] = raw[3];
      }
      for (auto& vv : v_out_vary) vv = GlslVal{};
      GlslExecContext vctx;
      vctx.attr_vals = v_attrs.data();
      vctx.attr_count = v_attrs.size();
      vctx.uniform_vals = vs_unif.data();
      vctx.uniform_count = vs_unif.size();
      vctx.out_varyings = v_out_vary.data();
      vctx.out_varying_count = v_out_vary.size();
      vctx.textures = tex_ptrs;
      vctx.texture_count = 8;
      exec_glsl_shader(*prog.vs, vctx);
      SoftGlVert sv;
      sv.cx = vctx.gl_position.f[0];
      sv.cy = vctx.gl_position.f[1];
      sv.cz = vctx.gl_position.f[2];
      sv.cw = vctx.gl_position.f[3];
      sv.point_size = std::clamp(vctx.gl_point_size, 1.0f, 32.0f);
      sv.a = sv.point_size;
      for (size_t k = 0; k < v_out_vary.size(); ++k) {
        int slot = prog.vs_varying_map[k];
        if (slot >= 0 && slot < 8) sv.varyings[slot] = v_out_vary[k];
      }
      project_gl_vert(rt.height, vx, vy, vw, vh, sv);
      verts.push_back(sv);
    }
    auto shade_point_or_line_frag = [&](int pxx, int py, float z, float inv_w, const SoftGlVert& va, const SoftGlVert& vb, float t) {
      if (pxx < 0 || py < 0 || pxx >= rt.width || py >= rt.height) return;
      if (sc.scissor_enabled) {
        int sx0 = std::max(0, sc.sc_x), sx1 = std::min(rt.width - 1, sc.sc_x + sc.sc_w - 1);
        int sy0 = std::max(0, rt.height - (sc.sc_y + sc.sc_h)), sy1 = std::min(rt.height - 1, rt.height - sc.sc_y - 1);
        if (pxx < sx0 || pxx > sx1 || py < sy0 || py > sy1) return;
      }
      auto& db = *rt.depth;
      size_t pidx = static_cast<size_t>(py) * static_cast<size_t>(rt.width) + static_cast<size_t>(pxx);
      if (sc.depth_test_enabled && (z < 0.0f || z > 1.0f || z >= db[pidx])) return;
      GlslVal fs_in[8];
      const size_t nv = std::min<size_t>(prog.fs->varyings.size(), 8);
      for (size_t vi = 0; vi < nv; ++vi) {
        int slot = prog.fs_varying_map[vi];
        GlslType vty = prog.fs->varyings[vi].type;
        fs_in[vi].type = vty;
        int w = GlslVal::width(vty);
        if (slot >= 0 && slot < 8) {
          float wa = (1.0f - t) * va.inv_w;
          float wb = t * vb.inv_w;
          float wsum = wa + wb;
          if (wsum > 1e-6f && va.inv_w != vb.inv_w) {
            float inv_wsum = 1.0f / wsum;
            for (int k = 0; k < w; ++k) {
              fs_in[vi].f[k] = (va.varyings[slot].f[k] * wa + vb.varyings[slot].f[k] * wb) * inv_wsum;
            }
          } else {
            for (int k = 0; k < w; ++k) fs_in[vi].f[k] = va.varyings[slot].f[k] * (1.0f - t) + vb.varyings[slot].f[k] * t;
          }
        } else {
          fs_in[vi] = GlslVal::make_vec(std::max(1, w), 0, 0, 0, 1);
          fs_in[vi].type = vty;
        }
      }
      GlslExecContext fctx;
      fctx.uniform_vals = fs_unif.data();
      fctx.uniform_count = fs_unif.size();
      fctx.in_varyings = fs_in;
      fctx.in_varying_count = nv;
      fctx.textures = tex_ptrs;
      fctx.texture_count = 8;
      fctx.frag_x = pxx + 0.5f;
      fctx.frag_y = static_cast<float>(rt.height) - (py + 0.5f);
      fctx.frag_z = z;
      fctx.frag_inv_w = inv_w;
      fctx.gl_frag_color = GlslVal::make_vec(4, 1, 1, 1, 1);
      if (!exec_glsl_shader(*prog.fs, fctx) || fctx.discarded) return;
      if (sc.depth_test_enabled && sc.depth_mask_enabled) db[pidx] = z;
      write_gl_pixel(sc, rt, pxx, py, fctx.gl_frag_color.f[0], fctx.gl_frag_color.f[1],
                     fctx.gl_frag_color.f[2], fctx.gl_frag_color.f[3]);
    };
    const size_t nprog_vary = std::min<size_t>(prog.varying_names.size(), 8);
    auto draw_glsl_line = [&](const SoftGlVert& va_in, const SoftGlVert& vb_in) {
      SoftGlVert va, vb;
      if (!clip_gl_line_near(rt.height, vx, vy, vw, vh, va_in, vb_in, nprog_vary, va, vb)) return;
      double t0 = 0.0, t1 = 1.0;
      if (!clip_line_2d_viewport(va.sx, va.sy, vb.sx, vb.sy,
                                 0.0, 0.0, static_cast<double>(rt.width), static_cast<double>(rt.height),
                                 t0, t1)) return;
      double sx0 = va.sx + (vb.sx - va.sx) * t0;
      double sy0 = va.sy + (vb.sy - va.sy) * t0;
      double sx1 = va.sx + (vb.sx - va.sx) * t1;
      double sy1 = va.sy + (vb.sy - va.sy) * t1;
      int steps = std::max(1, static_cast<int>(std::ceil(std::max(std::fabs(sx1 - sx0), std::fabs(sy1 - sy0)))));
      steps = std::min(steps, 4096);
      for (int s = 0; s <= steps; ++s) {
        double u = static_cast<double>(s) / static_cast<double>(steps);
        double td = t0 + (t1 - t0) * u;
        float t = static_cast<float>(td);
        int px_i = static_cast<int>(std::lround(va.sx + (vb.sx - va.sx) * td));
        int py_i = static_cast<int>(std::lround(va.sy + (vb.sy - va.sy) * td));
        shade_point_or_line_frag(px_i, py_i, va.sz + (vb.sz - va.sz) * t, va.inv_w + (vb.inv_w - va.inv_w) * t, va, vb, t);
      }
    };
    auto emit_glsl_tri = [&](const SoftGlVert& a, const SoftGlVert& b, const SoftGlVert& c) {
      clip_and_raster_tri(rt.height, vx, vy, vw, vh, a, b, c, nprog_vary,
                          [&](const SoftGlVert& p0, const SoftGlVert& p1, const SoftGlVert& p2) {
                            raster_gl_tri_glsl(sc, rt, prog, fs_unif, tex_ptrs, p0, p1, p2);
                          });
    };
    if (mode == "TRIANGLES") {
      for (size_t i = 0; i + 2 < verts.size(); i += 3) {
        emit_glsl_tri(verts[i], verts[i + 1], verts[i + 2]);
      }
    } else if (mode == "TRIANGLE_STRIP") {
      for (size_t i = 0; i + 2 < verts.size(); ++i) {
        if ((i & 1) == 0) emit_glsl_tri(verts[i], verts[i + 1], verts[i + 2]);
        else emit_glsl_tri(verts[i + 1], verts[i], verts[i + 2]);
      }
    } else if (mode == "TRIANGLE_FAN") {
      for (size_t i = 1; i + 1 < verts.size(); ++i) {
        emit_glsl_tri(verts[0], verts[i], verts[i + 1]);
      }
    } else if (mode == "LINES") {
      for (size_t i = 0; i + 1 < verts.size(); i += 2) draw_glsl_line(verts[i], verts[i + 1]);
    } else if (mode == "LINE_STRIP" || mode == "LINE_LOOP") {
      for (size_t i = 0; i + 1 < verts.size(); ++i) draw_glsl_line(verts[i], verts[i + 1]);
      if (mode == "LINE_LOOP" && verts.size() >= 2) draw_glsl_line(verts.back(), verts.front());
    } else if (mode == "POINTS") {
      for (const auto& v : verts) {
        if (v.inv_w <= 0) continue;
        int half = std::max(0, static_cast<int>(std::floor(v.a * 0.5f)));
        int cx = static_cast<int>(std::lround(v.sx)), cy = static_cast<int>(std::lround(v.sy));
        for (int dy = -half; dy <= half; ++dy) {
          for (int dx = -half; dx <= half; ++dx) shade_point_or_line_frag(cx + dx, cy + dy, v.sz, v.inv_w, v, v, 0.0f);
        }
      }
    }
    if (!rt.is_fbo) sc.pixels_dirty = true;
    return;
  }

  int pos_loc = 0;
  int col_loc = sc.attribs[1].enabled ? 1 : -1;
  const std::vector<float>* mvp = nullptr;
  std::array<float, 4> ucolor = {1.0f, 1.0f, 1.0f, 1.0f};
  // Inspect uniform floats for MVP matrix & color.
  for (const auto& [name, vals] : sc.uniform_floats) {
    std::string nl = lower_trim(name);
    if (!mvp && vals.size() == 16 &&
        (nl.find("mvp") != std::string::npos || nl.find("mat") != std::string::npos || nl.find("proj") != std::string::npos)) {
      mvp = &vals;
    } else if (vals.size() == 4 && nl.find("col") != std::string::npos) {
      ucolor = {std::clamp(vals[0], 0.0f, 1.0f), std::clamp(vals[1], 0.0f, 1.0f),
                std::clamp(vals[2], 0.0f, 1.0f), std::clamp(vals[3], 0.0f, 1.0f)};
    } else if (vals.size() == 3 && nl.find("col") != std::string::npos) {
      ucolor = {std::clamp(vals[0], 0.0f, 1.0f), std::clamp(vals[1], 0.0f, 1.0f),
                std::clamp(vals[2], 0.0f, 1.0f), 1.0f};
    }
  }
  if (!mvp) {
    for (const auto& [_, vals] : sc.uniform_floats) {
      if (vals.size() == 16) { mvp = &vals; break; }
    }
  }
  // Parse fragment shader literal vec4(r,g,b,a) if no color attrib/uniform provided.
  if (col_loc < 0) {
    if (auto pit = sc.program_shaders.find(sc.current_program_id); pit != sc.program_shaders.end()) {
      for (uint32_t sid : pit->second) {
        if (auto sit = sc.shaders.find(sid); sit != sc.shaders.end() && sit->second.find("gl_FragColor") != std::string::npos) {
          size_t vp = sit->second.find("vec4(");
          if (vp != std::string::npos) {
            size_t rp = sit->second.find(')', vp);
            if (rp != std::string::npos) {
              auto nums = parse_svg_nums(std::string_view(sit->second).substr(vp + 5, rp - vp - 5));
              if (nums.size() == 4) {
                ucolor = {std::clamp(nums[0], 0.0f, 1.0f), std::clamp(nums[1], 0.0f, 1.0f),
                          std::clamp(nums[2], 0.0f, 1.0f), std::clamp(nums[3], 0.0f, 1.0f)};
              }
            }
          }
        }
      }
    }
  }
  std::vector<SoftGlVert> verts;
  verts.reserve(indices.size());
  for (uint32_t vi : indices) verts.push_back(eval_gl_vertex(sc, rt, vi, pos_loc, col_loc, mvp, ucolor));
  int ff_vx = sc.vp_x, ff_vy = sc.vp_y;
  int ff_vw = sc.vp_w > 0 ? sc.vp_w : rt.width;
  int ff_vh = sc.vp_h > 0 ? sc.vp_h : rt.height;
  auto emit_ff_tri = [&](const SoftGlVert& a, const SoftGlVert& b, const SoftGlVert& c) {
    clip_and_raster_tri(rt.height, ff_vx, ff_vy, ff_vw, ff_vh, a, b, c, 0,
                        [&](const SoftGlVert& p0, const SoftGlVert& p1, const SoftGlVert& p2) {
                          raster_gl_tri(sc, rt, p0, p1, p2);
                        });
  };
  if (mode == "TRIANGLES") {
    for (size_t i = 0; i + 2 < verts.size(); i += 3) emit_ff_tri(verts[i], verts[i + 1], verts[i + 2]);
  } else if (mode == "TRIANGLE_STRIP") {
    for (size_t i = 0; i + 2 < verts.size(); ++i) {
      if ((i & 1) == 0) emit_ff_tri(verts[i], verts[i + 1], verts[i + 2]);
      else emit_ff_tri(verts[i + 1], verts[i], verts[i + 2]);
    }
  } else if (mode == "TRIANGLE_FAN") {
    for (size_t i = 1; i + 1 < verts.size(); ++i) emit_ff_tri(verts[0], verts[i], verts[i + 1]);
  } else if (mode == "LINES" || mode == "LINE_STRIP" || mode == "LINE_LOOP") {
    int cx = 0, cy = 0, cw = rt.width, ch = rt.height;
    if (sc.scissor_enabled) {
      int sx0 = std::max(0, sc.sc_x), sx1 = std::min(rt.width, sc.sc_x + sc.sc_w);
      int sy0 = std::max(0, rt.height - (sc.sc_y + sc.sc_h)), sy1 = std::min(rt.height, rt.height - sc.sc_y);
      cx = sx0; cy = sy0; cw = std::max(0, sx1 - sx0); ch = std::max(0, sy1 - sy0);
    }
    auto draw_ff_line = [&](const SoftGlVert& a, const SoftGlVert& b) {
      if (cw <= 0 || ch <= 0) return;
      SoftGlVert ca, cb;
      if (!clip_gl_line_near(rt.height, ff_vx, ff_vy, ff_vw, ff_vh, a, b, 0, ca, cb)) return;
      double t0 = 0.0, t1 = 1.0;
      if (!clip_line_2d_viewport(ca.sx, ca.sy, cb.sx, cb.sy,
                                 cx, cy, cx + cw, cy + ch, t0, t1)) return;
      int lx0 = static_cast<int>(std::lround(ca.sx + (cb.sx - ca.sx) * t0));
      int ly0 = static_cast<int>(std::lround(ca.sy + (cb.sy - ca.sy) * t0));
      int lx1 = static_cast<int>(std::lround(ca.sx + (cb.sx - ca.sx) * t1));
      int ly1 = static_cast<int>(std::lround(ca.sy + (cb.sy - ca.sy) * t1));
      Rgba c{clamp_u8(static_cast<int>(ca.r * 255)), clamp_u8(static_cast<int>(ca.g * 255)),
             clamp_u8(static_cast<int>(ca.b * 255)), clamp_u8(static_cast<int>(ca.a * 255))};
      if (rt.is_fbo) {
        int steps = std::max(1, std::max(std::abs(lx1 - lx0), std::abs(ly1 - ly0)));
        for (int s = 0; s <= steps; ++s) {
          float t = static_cast<float>(s) / steps;
          int px_i = static_cast<int>(std::lround(lx0 + (lx1 - lx0) * t));
          int py_i = static_cast<int>(std::lround(ly0 + (ly1 - ly0) * t));
          if (px_i >= cx && px_i < cx + cw && py_i >= cy && py_i < cy + ch) {
            write_gl_pixel(sc, rt, px_i, py_i, ca.r, ca.g, ca.b, ca.a);
          }
        }
      } else {
        draw_line_rgba(rt.rgba, rt.width, rt.height, lx0, ly0, lx1, ly1, c, 1, cx, cy, cw, ch);
      }
    };
    if (mode == "LINES") {
      for (size_t i = 0; i + 1 < verts.size(); i += 2) draw_ff_line(verts[i], verts[i + 1]);
    } else {
      for (size_t i = 0; i + 1 < verts.size(); ++i) draw_ff_line(verts[i], verts[i + 1]);
      if (mode == "LINE_LOOP" && verts.size() >= 2) draw_ff_line(verts.back(), verts.front());
    }
  } else if (mode == "POINTS") {
    for (const auto& v : verts) {
      if (v.cw < kGlNearW) continue;
      Rgba c{clamp_u8(static_cast<int>(v.r * 255)), clamp_u8(static_cast<int>(v.g * 255)),
             clamp_u8(static_cast<int>(v.b * 255)), clamp_u8(static_cast<int>(v.a * 255))};
      if (rt.is_fbo) {
        int px_i = static_cast<int>(v.sx), py_i = static_cast<int>(v.sy);
        for (int dy = -2; dy <= 2; ++dy) {
          for (int dx = -2; dx <= 2; ++dx) {
            if (dx * dx + dy * dy <= 4 && px_i + dx >= 0 && px_i + dx < rt.width &&
                py_i + dy >= 0 && py_i + dy < rt.height) {
              write_gl_pixel(sc, rt, px_i + dx, py_i + dy, v.r, v.g, v.b, v.a);
            }
          }
        }
      } else {
        fill_circle_rgba(rt.rgba, rt.width, rt.height, static_cast<int>(v.sx), static_cast<int>(v.sy), 2, c);
      }
    }
  }
  if (!rt.is_fbo) sc.pixels_dirty = true;
}

}  // namespace

void CanvasEngine::webgl_draw(uint32_t dom_id, std::string_view mode, int first, int count) {
  auto* sc = ensure_canvas(dom_id, 300, 150, "webgl2");
  if (!sc || count < 0) return;
  sc->total_vertices += static_cast<uint64_t>(count);
  if (sc->draw_calls.size() < kMaxDrawCalls) {
    sc->draw_calls.push_back({std::string(mode), first, count, sc->current_program_id});
  }
  if (count > 0 && count <= 12000 &&
      (!sc->gl_buffer_data.empty() || sc->linked_programs.count(sc->current_program_id) > 0)) {
    std::vector<uint32_t> idxs;
    idxs.reserve(static_cast<size_t>(count));
    for (int i = 0; i < count; ++i) idxs.push_back(static_cast<uint32_t>(std::max(0, first) + i));
    execute_soft_gl_draw(*sc, mode, idxs);
  }
}

void CanvasEngine::webgl_draw_elements(uint32_t dom_id, std::string_view mode, int count,
                                       uint32_t idx_type, size_t offset) {
  auto* sc = ensure_canvas(dom_id, 300, 150, "webgl2");
  if (!sc || count < 0) return;
  sc->total_vertices += static_cast<uint64_t>(count);
  if (sc->draw_calls.size() < kMaxDrawCalls) {
    sc->draw_calls.push_back({std::string(mode), static_cast<int>(offset), count, sc->current_program_id});
  }
  auto it = sc->gl_buffer_data.find(sc->bound_element_buffer);
  if (it == sc->gl_buffer_data.end() || count <= 0 || count > 12000) return;
  const auto& ebuf = it->second;
  size_t esz = (idx_type == 0x1405u) ? 4u : (idx_type == 0x1401u ? 1u : 2u);
  std::vector<uint32_t> idxs;
  idxs.reserve(static_cast<size_t>(count));
  for (int i = 0; i < count; ++i) {
    size_t off = offset + static_cast<size_t>(i) * esz;
    if (off + esz > ebuf.size()) break;
    uint32_t v = 0;
    if (esz == 1) v = ebuf[off];
    else if (esz == 2) { uint16_t u16 = 0; std::memcpy(&u16, ebuf.data() + off, 2); v = u16; }
    else std::memcpy(&v, ebuf.data() + off, 4);
    idxs.push_back(v);
  }
  execute_soft_gl_draw(*sc, mode, idxs);
}

std::vector<uint8_t> CanvasEngine::webgl_read_pixels(uint32_t dom_id, int x, int y, int w, int h) const {
  if (w <= 0 || h <= 0) return {};
  int cw = std::min(w, kMaxDim);
  int ch = std::min(h, kMaxDim);
  size_t need = static_cast<size_t>(cw) * static_cast<size_t>(ch) * 4u;
  if (need > kMaxPixelBytes) return {};
  std::vector<uint8_t> out(need, 0);
  const auto* sc = find_canvas(dom_id);
  if (!sc) return out;
  if (sc->bound_framebuffer != 0) {
    auto fbit = sc->gl_framebuffers.find(sc->bound_framebuffer);
    if (fbit == sc->gl_framebuffers.end() || fbit->second.color_tex_id == 0) return out;
    auto tit = sc->gl_textures.find(fbit->second.color_tex_id);
    if (tit == sc->gl_textures.end()) return out;
    const auto& tex = tit->second;
    if (tex.width <= 0 || tex.height <= 0 ||
        tex.rgba.size() < static_cast<size_t>(tex.width) * static_cast<size_t>(tex.height) * 4u) {
      return out;
    }
    for (int row = 0; row < ch; ++row) {
      int gl_y = y + row;
      if (gl_y < 0 || gl_y >= tex.height) continue;
      for (int col = 0; col < cw; ++col) {
        int sx = x + col;
        if (sx < 0 || sx >= tex.width) continue;
        size_t src_i = (static_cast<size_t>(gl_y) * static_cast<size_t>(tex.width) + static_cast<size_t>(sx)) * 4u;
        size_t dst_i = (static_cast<size_t>(row) * static_cast<size_t>(cw) + static_cast<size_t>(col)) * 4u;
        std::memcpy(out.data() + dst_i, tex.rgba.data() + src_i, 4u);
      }
    }
    return out;
  }
  if (sc->pixels.empty()) return out;
  for (int row = 0; row < ch; ++row) {
    int gl_y = y + row;
    int top_y = sc->height - 1 - gl_y;
    if (top_y < 0 || top_y >= sc->height) continue;
    for (int col = 0; col < cw; ++col) {
      int sx = x + col;
      if (sx < 0 || sx >= sc->width) continue;
      size_t src_i = (static_cast<size_t>(top_y) * static_cast<size_t>(sc->width) + static_cast<size_t>(sx)) * 4u;
      size_t dst_i = (static_cast<size_t>(row) * static_cast<size_t>(cw) + static_cast<size_t>(col)) * 4u;
      std::memcpy(out.data() + dst_i, sc->pixels.data() + src_i, 4u);
    }
  }
  return out;
}

std::string CanvasEngine::compact_summary(uint32_t dom_id) const {
  const auto* sc = find_canvas(dom_id);
  if (!sc) return {};
  std::vector<std::string> warnings;
  std::string out = "canvas " + std::to_string(sc->width) + "x" + std::to_string(sc->height) +
                    " " + sc->context_type;
  if (sc->context_type == "webgl" || sc->context_type == "webgl2") {
    out += ": " + std::to_string(sc->draw_calls.size()) + " draw(s), " +
           std::to_string(sc->total_vertices) + " verts";
  } else {
    std::string first_txt;
    for (const auto& op : sc->ops) {
      if ((op.kind == "fillText" || op.kind == "strokeText") && !op.text.empty()) {
        std::string safe = sanitize_canvas_str(op.text, warnings);
        if (!safe.empty()) {
          if (!first_txt.empty()) first_txt += "; ";
          first_txt += safe;
          if (first_txt.size() > 80) {
            first_txt.resize(80);
            first_txt += "...";
            break;
          }
        }
      }
    }
    std::string details;
    if (!first_txt.empty()) details += "\"" + first_txt + "\"";
    if (sc->rect_count > 0) {
      if (!details.empty()) details += ", ";
      details += std::to_string(sc->rect_count) + " rect(s)";
    }
    if (sc->path_count > 0) {
      if (!details.empty()) details += ", ";
      details += std::to_string(sc->path_count) + " path(s)";
    }
    if (!details.empty()) out += ": " + details;
  }
  return out;
}

Json CanvasEngine::to_json(const DomTree& dom) const {
  Json arr = Json::array();
  std::vector<std::string> warnings;
  for (uint32_t id : order_) {
    auto it = scenes_.find(id);
    if (it == scenes_.end()) continue;
    const auto& sc = it->second;
    std::string el_id;
    if (!sc.is_offscreen) {
      if (const auto* n = dom.node(sc.dom_id)) el_id = n->get_attr("id");
    }
    Json texts = Json::array();
    Json ops_j = Json::array();
    for (const auto& op : sc.ops) {
      if ((op.kind == "fillText" || op.kind == "strokeText") && !op.text.empty()) {
        texts.push_back(sanitize_canvas_str(op.text, warnings));
      }
      if (ops_j.size() < 64) {
        Json oj = Json::object({{"op", op.kind}, {"x", op.x}, {"y", op.y}});
        if (op.w != 0.0f || op.h != 0.0f) {
          oj["w"] = op.w;
          oj["h"] = op.h;
        }
        if (!op.color.empty()) oj["color"] = op.color;
        if (!op.text.empty()) oj["text"] = sanitize_canvas_str(op.text, warnings);
        ops_j.push_back(std::move(oj));
      }
    }
    Json item = Json::object({
        {"dom_id", sc.dom_id},
        {"id", el_id},
        {"offscreen", sc.is_offscreen},
        {"width", sc.width},
        {"height", sc.height},
        {"context_type", sc.context_type},
        {"rect_count", sc.rect_count},
        {"text_count", sc.text_count},
        {"path_count", sc.path_count},
        {"texts", std::move(texts)},
        {"ops", std::move(ops_j)},
    });
    if (sc.context_type == "webgl" || sc.context_type == "webgl2") {
      Json draws = Json::array();
      for (size_t i = 0; i < std::min<size_t>(sc.draw_calls.size(), 64); ++i) {
        const auto& dc = sc.draw_calls[i];
        draws.push_back(Json::object({
            {"mode", dc.mode},
            {"first", dc.first},
            {"count", dc.count},
            {"program_id", dc.program_id},
        }));
      }
      item["webgl"] = Json::object({
          {"clear_color", rgba_to_hex(sc.clear_rgba)},
          {"shaders", sc.shaders.size()},
          {"programs", sc.programs.size()},
          {"buffers", sc.buffers.size()},
          {"uniforms", sc.uniforms.size()},
          {"draw_call_count", sc.draw_calls.size()},
          {"total_vertices", sc.total_vertices},
          {"draws", std::move(draws)},
      });
    }
    arr.push_back(std::move(item));
  }
  Json warr = Json::array();
  for (const auto& w : warnings) warr.push_back(w);
  return Json::object({
      {"kind", "canvas_scenes"},
      {"canvas_count", arr.size()},
      {"canvases", std::move(arr)},
      {"injection_warnings", std::move(warr)},
  });
}

std::string CanvasEngine::to_markdown(const DomTree& dom) const {
  std::vector<std::string> warnings;
  std::ostringstream oss;
  oss << "## Canvas & WebGL Semantic Scenes (" << scenes_.size() << ")\n\n";
  for (uint32_t id : order_) {
    auto it = scenes_.find(id);
    if (it == scenes_.end()) continue;
    const auto& sc = it->second;
    std::string label = sc.is_offscreen ? "OffscreenCanvas" : "<canvas>";
    if (!sc.is_offscreen) {
      if (const auto* n = dom.node(sc.dom_id)) {
        std::string el_id = n->get_attr("id");
        if (!el_id.empty()) label += " #" + el_id;
      }
    }
    oss << "- **" << label << "** (" << sc.width << "x" << sc.height << ", `" << sc.context_type << "`)";
    if (sc.context_type == "webgl" || sc.context_type == "webgl2") {
      oss << " — clear `" << rgba_to_hex(sc.clear_rgba) << "`, "
          << sc.draw_calls.size() << " draw call(s), "
          << sc.total_vertices << " vertex/vertices, "
          << sc.shaders.size() << " shader(s), "
          << sc.programs.size() << " program(s), "
          << sc.buffers.size() << " buffer(s)";
    } else {
      oss << " — " << sc.rect_count << " rect(s), "
          << sc.path_count << " path(s), "
          << sc.text_count << " text op(s)";
    }
    oss << "\n";
    for (const auto& op : sc.ops) {
      if ((op.kind == "fillText" || op.kind == "strokeText") && !op.text.empty()) {
        oss << "  - text: " << sanitize_canvas_str(op.text, warnings) << "\n";
      }
    }
  }
  if (!warnings.empty()) {
    oss << "\n> Security warnings: ";
    for (size_t i = 0; i < warnings.size(); ++i) {
      if (i > 0) oss << ", ";
      oss << warnings[i];
    }
    oss << "\n";
  }
  return oss.str();
}

}  // namespace aib
