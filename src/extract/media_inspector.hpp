#pragma once

#include "core/json.hpp"

#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace aib {

struct MediaInfo {
  bool ok = false;
  std::string format;        // "png", "jpeg", "webp", "gif", "svg"
  std::string mime_type;
  uint32_t width = 0;
  uint32_t height = 0;
  size_t bytes = 0;
  std::string color_type;    // "RGBA", "RGB", "grayscale", "indexed", "YCbCr", "CMYK", "vector"
  uint32_t frames = 1;
  bool animated = false;
  bool has_alpha = false;
  double duration_sec = 0.0;
  uint32_t bitrate_kbps = 0;
  std::vector<std::string> codecs;
  std::vector<std::string> subtitle_urls;
  std::string pcm_summary;
  bool ocr_used = false;
  bool drm_protected = false;
  std::vector<std::string> drm_systems;
  std::string encryption_scheme;
  std::vector<std::pair<std::string, std::string>> metadata;
  std::string extracted_text;  // SVG semantic text or image comments (Fort Knox sanitized)
  std::vector<std::string> injection_warnings;

  std::string to_markdown(std::string_view source_url = {}) const;
  Json to_json(std::string_view source_url = {}) const;
};

// Pure-C++ zero-dependency binary header & SVG semantic text inspector.
// Parses PNG (IHDR + tEXt/zTXt/iTXt), JPEG (SOF0/SOF1/SOF2 + COM), WebP (VP8/VP8L/VP8X),
// GIF (GIF87a/89a dimensions + frame count + comments), and SVG (dimensions/viewBox +
// <title>/<desc>/<text>/<tspan>). All text/metadata passes through Fort Knox defenses.
class MediaInspector {
 public:
  static bool is_inspectable_media(std::string_view content_type, std::string_view body);
  static MediaInfo inspect(std::string_view content_type,
                           std::string_view body,
                           std::string_view source_url = {});
};

}  // namespace aib
