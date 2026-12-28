#pragma once

#include <cstdint>
#include <memory>
#include <string>
#include <string_view>
#include <unordered_map>
#include <utility>
#include <vector>

namespace aib {

struct Rgba;

struct FontMetrics {
  float ascent_px = 0.0f;
  float descent_px = 0.0f;
  float line_height_px = 0.0f;
};

struct FontAxisInfo {
  std::string tag;
  float min_val = 0.0f;
  float default_val = 0.0f;
  float max_val = 0.0f;
  float current_val = 0.0f;
};

struct LoadedFont;

// Parses CSS font-variation-settings syntax (e.g. `"wght" 650, "wdth" 85` or `'opsz' 24`).
// Returns empty vector for `"normal"` or invalid input.
std::vector<std::pair<std::string, float>> parse_font_variation_settings(std::string_view css);

// Pure-C++ zero-Chrome WebFont loader & anti-aliased scanline rasterizer.
// Supports TrueType (.ttf), OpenType CFF/CFF2 (.otf), WOFF1 (zlib), WOFF2 (Brotli + transformed
// glyf/loca/hmtx), Variable Fonts (fvar/avar/gvar & CFF2 vstore/blend), OpenType kern (Format 0)
// + GPOS PairPos kerning (LookupType 2/9), GSUB Single/Ligature substitution (LookupType 1/4/7),
// and lightweight pure-C++ RTL (Arabic/Hebrew) visual ordering + Arabic contextual joining
// (with Presentation Forms-B fallback). Complex multi-syllable Indic conjunct reordering is
// intentionally out of scope without HarfBuzz.
// Allocates 0 bytes for glyph caches unless a WebFont is actually loaded.
class FontEngine {
 public:
  static constexpr size_t kMaxFonts = 8;
  static constexpr size_t kMaxFontBytes = 4u * 1024u * 1024u;
  static constexpr size_t kMaxCachedGlyphs = 512;

  FontEngine();
  ~FontEngine();
  FontEngine(FontEngine&&) noexcept;
  FontEngine& operator=(FontEngine&&) noexcept;
  FontEngine(const FontEngine&) = delete;
  FontEngine& operator=(const FontEngine&) = delete;

  void clear();
  bool empty() const noexcept { return fonts_.empty(); }
  size_t font_count() const noexcept { return fonts_.size(); }

  bool load_font(std::string_view family,
                 const uint8_t* data,
                 size_t len,
                 std::string* err_out = nullptr);
  bool load_font_data_url(std::string_view family,
                          std::string_view data_url,
                          std::string* err_out = nullptr);

  bool has_font(std::string_view family) const;
  std::vector<std::string> loaded_families() const;

  // Variable font axis inspection & control (e.g. {{"wght", 700.0f}, {"wdth", 125.0f}}).
  std::vector<FontAxisInfo> variation_axes(std::string_view family) const;
  bool set_variation_axes(std::string_view family,
                          const std::vector<std::pair<std::string, float>>& axes);

  float measure_text(std::string_view family,
                     std::string_view text,
                     float font_px,
                     const std::vector<std::pair<std::string, float>>* axes = nullptr) const;
  FontMetrics metrics(std::string_view family, float font_px) const;

  // Returns true if a matching WebFont was used to render; false to fall back to bitmap 5x7.
  bool draw_text(uint8_t* rgba,
                 int buf_w,
                 int buf_h,
                 int x,
                 int y,
                 std::string_view family,
                 std::string_view text,
                 float font_px,
                 Rgba color,
                 bool bold = false,
                 bool underline = false,
                 bool word_wrap = false,
                 int clip_x = 0,
                 int clip_y = 0,
                 int clip_w = -1,
                 int clip_h = -1,
                 const std::vector<std::pair<std::string, float>>* axes = nullptr,
                 int wrap_w = -1) const;

 private:
  const LoadedFont* resolve_font(std::string_view family) const;

  std::unordered_map<std::string, std::unique_ptr<LoadedFont>> fonts_;
};

}  // namespace aib
