#pragma once

#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace aib {

struct GrayImage {
  int width = 0;
  int height = 0;
  std::vector<uint8_t> pixels;
  bool empty() const noexcept { return width <= 0 || height <= 0 || pixels.empty(); }
};

struct RgbaImage {
  int width = 0;
  int height = 0;
  std::vector<uint8_t> pixels;  // RGBA8
  bool empty() const noexcept { return width <= 0 || height <= 0 || pixels.empty(); }
};

struct OcrLine {
  int x = 0;
  int y = 0;
  int w = 0;
  int h = 0;
  std::string text;
  float confidence = 0.0f;
};

struct OcrResult {
  bool ok = false;
  std::string text;
  std::vector<OcrLine> lines;
  float mean_brightness = 0.0f;
  float edge_density = 0.0f;
  int h_rules = 0;
  int v_rules = 0;
  float mean_confidence = 0.0f;
  float deskew_deg = 0.0f;
  float deslant_shear = 0.0f;
  bool curved_unwarped = false;
  bool adaptive_threshold = false;
  bool cursive_mode = false;
  bool neural_used = false;
};

// Pure-C++ zero-dependency image decoders + multi-pass OCR engine.
// Supports PNG (RGBA/indexed/tRNS), baseline + progressive JPEG (SOF0/SOF1/SOF2),
// GIF87a/89a (LZW), raw 1/8/24-bit rasters, scanned PDF /Image XObjects, and an optional
// on-demand int8 quantized CRNN + CTC neural handwriting OCR model (0 B idle RAM when unset).
class NativeOcr {
 public:
  static constexpr int kMaxDim = 2048;
  static constexpr size_t kMaxPixels = 4000000u;
  static constexpr size_t kMaxModelBytes = 16u * 1024u * 1024u;

  static void set_default_model_path(std::string_view path);
  static void clear_model_cache();
  static size_t cached_model_bytes();
  static uint64_t model_load_count();
  static bool validate_crnn_model(std::string_view path, std::string* err_out = nullptr);

  // Scoped batch guard: caches an auto-discovered bundled DSOCR01 model for the duration of a
  // multi-page PDF OCR call and immediately releases it back to 0 B idle RAM on destruction.
  class ScopedModelBatch {
   public:
    ScopedModelBatch();
    ~ScopedModelBatch();
    ScopedModelBatch(const ScopedModelBatch&) = delete;
    ScopedModelBatch& operator=(const ScopedModelBatch&) = delete;
  };
  static OcrResult recognize_crnn_file(const GrayImage& img,
                                       std::string_view model_path,
                                       std::string* err_out = nullptr);

  static RgbaImage decode_png_to_rgba(std::string_view png_bytes);
  static RgbaImage decode_jpeg_to_rgba(std::string_view jpg_bytes);
  static RgbaImage decode_gif_to_rgba(std::string_view gif_bytes);
  static GrayImage decode_png_to_gray(std::string_view png_bytes);
  static GrayImage decode_jpeg_to_gray(std::string_view jpg_bytes);
  static GrayImage decode_raw_raster_to_gray(std::string_view raw,
                                             int width,
                                             int height,
                                             int bpc = 8,
                                             int comps = 1);
  static OcrResult recognize(const GrayImage& img);
  static std::string ocr_pdf_images(std::string_view raw_pdf, int max_pages = 10);
};

}  // namespace aib
