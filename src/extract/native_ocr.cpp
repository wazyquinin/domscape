#include "extract/native_ocr.hpp"

#include "engine/canvas_engine.hpp"

#include <zlib.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <cctype>
#include <cmath>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <memory>
#include <mutex>
#include <sstream>
#include <unistd.h>
#ifdef __APPLE__
#include <mach-o/dyld.h>
#endif
#include <vector>

namespace aib {

namespace {

constexpr size_t kMaxInflateBytes = 24u * 1024u * 1024u;
constexpr int kProtoW = 8;
constexpr int kProtoH = 12;
constexpr int kProtoN = kProtoW * kProtoH;
constexpr double kPi = 3.14159265358979323846;

inline uint32_t rd_be32(const uint8_t* p) {
  return (static_cast<uint32_t>(p[0]) << 24) | (static_cast<uint32_t>(p[1]) << 16) |
         (static_cast<uint32_t>(p[2]) << 8) | static_cast<uint32_t>(p[3]);
}

inline uint16_t rd_be16(const uint8_t* p) {
  return static_cast<uint16_t>((static_cast<uint16_t>(p[0]) << 8) | p[1]);
}

inline uint8_t paeth_pred(uint8_t a, uint8_t b, uint8_t c) {
  int p = static_cast<int>(a) + static_cast<int>(b) - static_cast<int>(c);
  int pa = std::abs(p - static_cast<int>(a));
  int pb = std::abs(p - static_cast<int>(b));
  int pc = std::abs(p - static_cast<int>(c));
  if (pa <= pb && pa <= pc) return a;
  if (pb <= pc) return b;
  return c;
}

bool inflate_zlib(std::string_view src, std::vector<uint8_t>& dst, size_t max_out) {
  if (src.empty()) return false;
  z_stream zs{};
  zs.next_in = reinterpret_cast<Bytef*>(const_cast<char*>(src.data()));
  zs.avail_in = static_cast<uInt>(std::min<size_t>(src.size(), UINT32_MAX));
  if (inflateInit(&zs) != Z_OK) return false;
  uint8_t buf[16384];
  dst.clear();
  int rc = Z_OK;
  while (rc == Z_OK) {
    zs.next_out = buf;
    zs.avail_out = sizeof(buf);
    rc = inflate(&zs, 0);
    size_t got = sizeof(buf) - zs.avail_out;
    if (got > 0) {
      if (dst.size() + got > max_out) {
        inflateEnd(&zs);
        dst.clear();
        return false;
      }
      dst.insert(dst.end(), buf, buf + got);
    }
  }
  inflateEnd(&zs);
  return rc == Z_STREAM_END || !dst.empty();
}

void unfilter_png_rows(std::vector<uint8_t>& raw, int height, size_t row_bytes, size_t bpp) {
  size_t stride = 1u + row_bytes;
  if (raw.size() < static_cast<size_t>(height) * stride) return;
  for (int y = 0; y < height; ++y) {
    uint8_t* dst = raw.data() + static_cast<size_t>(y) * row_bytes;
    const uint8_t* src = raw.data() + static_cast<size_t>(y) * stride;
    uint8_t f = src[0];
    const uint8_t* row = src + 1;
    const uint8_t* prev = (y > 0) ? (raw.data() + static_cast<size_t>(y - 1) * row_bytes) : nullptr;
    for (size_t x = 0; x < row_bytes; ++x) {
      uint8_t a = (x >= bpp) ? dst[x - bpp] : 0;
      uint8_t b = prev ? prev[x] : 0;
      uint8_t c = (prev && x >= bpp) ? prev[x - bpp] : 0;
      uint8_t v = row[x];
      switch (f) {
        case 0: dst[x] = v; break;
        case 1: dst[x] = static_cast<uint8_t>(v + a); break;
        case 2: dst[x] = static_cast<uint8_t>(v + b); break;
        case 3: dst[x] = static_cast<uint8_t>(v + ((static_cast<int>(a) + static_cast<int>(b)) >> 1)); break;
        case 4: dst[x] = static_cast<uint8_t>(v + paeth_pred(a, b, c)); break;
        default: dst[x] = v; break;
      }
    }
  }
  raw.resize(static_cast<size_t>(height) * row_bytes);
}

inline uint8_t rgb_to_gray(int r, int g, int b) {
  int y = (77 * r + 150 * g + 29 * b + 128) >> 8;
  return static_cast<uint8_t>(std::clamp(y, 0, 255));
}

inline uint8_t blend_over_white(uint8_t v, uint8_t a) {
  int out = (static_cast<int>(v) * a + 255 * (255 - a) + 127) / 255;
  return static_cast<uint8_t>(std::clamp(out, 0, 255));
}

// ---- Baseline JPEG (SOF0) Huffman + IDCT Y-channel decoder ----
static constexpr uint8_t kZigZag[64] = {
    0,  1,  8,  16, 9,  2,  3,  10,
    17, 24, 32, 25, 18, 11, 4,  5,
    12, 19, 26, 33, 40, 48, 41, 34,
    27, 20, 13, 6,  7,  14, 21, 28,
    35, 42, 49, 56, 57, 50, 43, 36,
    29, 22, 15, 23, 30, 37, 44, 51,
    58, 59, 52, 45, 38, 31, 39, 46,
    53, 60, 61, 54, 47, 55, 62, 63,
};

struct HuffTable {
  bool valid = false;
  int min_code[17]{};
  int max_code[17]{};
  int val_ptr[17]{};
  uint8_t vals[256]{};
  int num_vals = 0;

  void build(const uint8_t counts[16], const uint8_t* symbols) {
    int code = 0;
    int idx = 0;
    int sidx = 0;
    for (int len = 1; len <= 16; ++len) {
      min_code[len] = code;
      val_ptr[len] = idx;
      if (counts[len - 1] > 0) {
        max_code[len] = code + counts[len - 1] - 1;
        for (int k = 0; k < counts[len - 1] && idx < 256; ++k) {
          vals[idx++] = symbols[sidx++];
        }
        code += counts[len - 1];
      } else {
        max_code[len] = -1;
      }
      code <<= 1;
    }
    num_vals = idx;
    valid = true;
  }
};

struct JpgBitReader {
  const uint8_t* data = nullptr;
  size_t len = 0;
  size_t pos = 0;
  uint32_t bitbuf = 0;
  int bitcnt = 0;
  bool eof = false;

  int next_byte() {
    if (pos >= len) { eof = true; return -1; }
    uint8_t b = data[pos++];
    if (b == 0xFF) {
      if (pos >= len) { eof = true; return -1; }
      uint8_t b2 = data[pos++];
      if (b2 == 0x00) return 0xFF;
      // Marker encountered (e.g., RSTm / EOI); step back so caller sees it if needed.
      pos -= 2;
      eof = true;
      return -1;
    }
    return b;
  }

  void align_and_skip_restart() {
    bitbuf = 0;
    bitcnt = 0;
    eof = false;
    while (pos + 1 < len && data[pos] == 0xFF) {
      uint8_t m = data[pos + 1];
      if (m == 0xFF) { ++pos; continue; }
      if (m >= 0xD0 && m <= 0xD7) { pos += 2; return; }
      break;
    }
  }

  int get_bits(int n) {
    if (n == 0) return 0;
    while (bitcnt < n) {
      int b = next_byte();
      if (b < 0) return -1;
      bitbuf = (bitbuf << 8) | static_cast<uint32_t>(b);
      bitcnt += 8;
    }
    bitcnt -= n;
    return static_cast<int>((bitbuf >> bitcnt) & ((1u << n) - 1u));
  }

  int decode_huff(const HuffTable& ht) {
    if (!ht.valid) return -1;
    int code = 0;
    for (int len = 1; len <= 16; ++len) {
      int bit = get_bits(1);
      if (bit < 0) return -1;
      code = (code << 1) | bit;
      if (ht.max_code[len] >= 0 && code <= ht.max_code[len]) {
        int off = ht.val_ptr[len] + (code - ht.min_code[len]);
        if (off >= 0 && off < ht.num_vals) return ht.vals[off];
        return -1;
      }
    }
    return -1;
  }

  static int extend(int val, int bits) {
    if (bits == 0) return 0;
    int vt = 1 << (bits - 1);
    return (val < vt) ? (val - ((1 << bits) - 1)) : val;
  }
};

void idct_8x8(const float coeff[64], uint8_t out[64]) {
  static const auto cos_tbl = []() {
    std::array<std::array<float, 8>, 8> t{};
    for (int u = 0; u < 8; ++u) {
      float au = (u == 0) ? 0.70710678f : 1.0f;
      for (int x = 0; x < 8; ++x) {
        t[u][x] = au * 0.5f * static_cast<float>(std::cos((2.0 * x + 1.0) * u * kPi / 16.0));
      }
    }
    return t;
  }();
  float tmp[64];
  for (int y = 0; y < 8; ++y) {
    for (int x = 0; x < 8; ++x) {
      float s = 0.0f;
      for (int u = 0; u < 8; ++u) s += coeff[y * 8 + u] * cos_tbl[u][x];
      tmp[y * 8 + x] = s;
    }
  }
  for (int y = 0; y < 8; ++y) {
    for (int x = 0; x < 8; ++x) {
      float s = 0.0f;
      for (int v = 0; v < 8; ++v) s += tmp[v * 8 + x] * cos_tbl[v][y];
      out[y * 8 + x] = static_cast<uint8_t>(std::clamp(static_cast<int>(std::lround(s + 128.0f)), 0, 255));
    }
  }
}

bool decode_block(JpgBitReader& br,
                  const HuffTable& dc_tbl,
                  const HuffTable& ac_tbl,
                  const int qtbl[64],
                  int& dc_pred,
                  float coeff_out[64]) {
  std::fill(coeff_out, coeff_out + 64, 0.0f);
  int dc_len = br.decode_huff(dc_tbl);
  if (dc_len < 0 || dc_len > 15) return false;
  int dc_raw = br.get_bits(dc_len);
  if (dc_raw < 0) return false;
  dc_pred += JpgBitReader::extend(dc_raw, dc_len);
  coeff_out[0] = static_cast<float>(dc_pred * qtbl[0]);

  int k = 1;
  while (k < 64) {
    int rs = br.decode_huff(ac_tbl);
    if (rs < 0) return false;
    if (rs == 0x00) break;  // EOB
    int run = (rs >> 4) & 0x0F;
    int sz = rs & 0x0F;
    if (rs == 0xF0) { k += 16; continue; }
    k += run;
    if (k >= 64) break;
    int ac_raw = br.get_bits(sz);
    if (ac_raw < 0) return false;
    int ac_val = JpgBitReader::extend(ac_raw, sz);
    coeff_out[kZigZag[k]] = static_cast<float>(ac_val * qtbl[k]);
    ++k;
  }
  return true;
}

struct EnhancedStats {
  float hole_cy = 0.5f;
  std::array<float, 4> dir_hist{};  // H, V, diag-up, diag-down
  float left_concav = 0.0f;
  float right_concav = 0.0f;
};

static EnhancedStats compute_enhanced_stats(const std::vector<uint8_t>& bin, int w, int h);

// ---- Printed-Text OCR Prototype Bank (ASCII 33..126 from 5x7 font) ----
struct GlyphProto {
  char ch = '?';
  std::array<float, kProtoN> vec{};
  float aspect = 1.0f;  // w / h
  float y_top = 0.0f;   // 0..1 relative to 7px cell
  float y_bot = 1.0f;
  int holes = 0;
  float h_cross = 0.0f;
  float v_cross = 0.0f;
  EnhancedStats est{};
  bool is_script = false;
};

// Compact cursive/script-influenced lowercase 5x7 stroke prototypes ('a'..'z', 130 bytes).
static constexpr uint8_t kScriptLower5x7[26][5] = {
    {0x38, 0x44, 0x44, 0x3C, 0x40}, // 'a' single-story curved
    {0x7F, 0x48, 0x44, 0x44, 0x38}, // 'b' looped/tall
    {0x38, 0x44, 0x44, 0x24, 0x20}, // 'c' open right
    {0x38, 0x44, 0x44, 0x48, 0x7F}, // 'd' tall stem
    {0x38, 0x54, 0x56, 0x48, 0x20}, // 'e' slanted loop
    {0x08, 0x7E, 0x09, 0x09, 0x02}, // 'f'
    {0x0C, 0x52, 0x52, 0x3E, 0x40}, // 'g'
    {0x7F, 0x08, 0x04, 0x08, 0x70}, // 'h'
    {0x00, 0x44, 0x7D, 0x40, 0x00}, // 'i'
    {0x20, 0x40, 0x44, 0x3D, 0x00}, // 'j'
    {0x7F, 0x10, 0x28, 0x44, 0x40}, // 'k'
    {0x00, 0x3F, 0x42, 0x40, 0x20}, // 'l' curved tail
    {0x78, 0x08, 0x70, 0x08, 0x70}, // 'm' arched
    {0x78, 0x08, 0x04, 0x08, 0x70}, // 'n' arched
    {0x38, 0x44, 0x44, 0x44, 0x38}, // 'o'
    {0x7C, 0x14, 0x14, 0x14, 0x08}, // 'p'
    {0x08, 0x14, 0x14, 0x18, 0x7C}, // 'q'
    {0x78, 0x10, 0x08, 0x08, 0x10}, // 'r'
    {0x24, 0x54, 0x54, 0x28, 0x40}, // 's'
    {0x04, 0x3F, 0x44, 0x44, 0x20}, // 't'
    {0x3C, 0x40, 0x40, 0x20, 0x7C}, // 'u'
    {0x1C, 0x20, 0x40, 0x20, 0x1C}, // 'v'
    {0x3C, 0x40, 0x30, 0x40, 0x3C}, // 'w'
    {0x44, 0x28, 0x10, 0x28, 0x44}, // 'x'
    {0x0C, 0x50, 0x50, 0x3C, 0x40}, // 'y'
    {0x44, 0x64, 0x54, 0x4C, 0x44}, // 'z'
};

float english_bigram_bonus(char prev, char cur) {
  if (!std::isalpha(static_cast<unsigned char>(prev)) ||
      !std::isalpha(static_cast<unsigned char>(cur))) return 0.0f;
  char a = static_cast<char>(std::tolower(static_cast<unsigned char>(prev)));
  char b = static_cast<char>(std::tolower(static_cast<unsigned char>(cur)));
  // Compact high-signal English digraph table (top ~65 pairs)
  static constexpr const char* kTop[] = {
      "th", "he", "in", "er", "an", "re", "on", "at", "en", "nd", "ti", "es", "or",
      "te", "of", "ed", "is", "it", "al", "ar", "st", "to", "nt", "ng", "se", "ha",
      "as", "ou", "io", "le", "ve", "co", "me", "de", "hi", "ri", "ro", "ic", "ne",
      "ea", "ra", "ce", "li", "ch", "ll", "be", "ma", "si", "om", "ur", "el", "lo",
      "ca", "la", "ta", "di", "ns", "ge", "ly", "wi", "wh", "no", "so", "us", "un",
      "oo", "ee", "ss", "tt", "ff", "pp", "rr", "do", "we", "go", "my", "up", "hi",
  };
  for (size_t i = 0; i < sizeof(kTop) / sizeof(kTop[0]); ++i) {
    if (a == kTop[i][0] && b == kTop[i][1]) {
      return i < 20 ? 0.08f : 0.045f;
    }
  }
  // Penalize very unlikely pairs like 'qx', 'jq', 'vx', 'zx', 'qj'.
  if ((a == 'q' && b != 'u') || (a == 'j' && (b == 'x' || b == 'q' || b == 'z'))) return -0.06f;
  return 0.0f;
}

int count_holes_bin(const std::vector<uint8_t>& bin, int w, int h) {
  if (w <= 0 || h <= 0) return 0;
  std::vector<uint8_t> vis(static_cast<size_t>(w) * static_cast<size_t>(h), 0);
  auto push_if_bg = [&](int x, int y, std::vector<std::pair<int, int>>& st) {
    if (x < 0 || y < 0 || x >= w || y >= h) return;
    size_t i = static_cast<size_t>(y) * static_cast<size_t>(w) + static_cast<size_t>(x);
    if (!vis[i] && bin[i] == 0) {
      vis[i] = 1;
      st.emplace_back(x, y);
    }
  };
  std::vector<std::pair<int, int>> st;
  // Flood-fill exterior background from border
  for (int x = 0; x < w; ++x) {
    push_if_bg(x, 0, st);
    push_if_bg(x, h - 1, st);
  }
  for (int y = 0; y < h; ++y) {
    push_if_bg(0, y, st);
    push_if_bg(w - 1, y, st);
  }
  while (!st.empty()) {
    auto [cx, cy] = st.back();
    st.pop_back();
    push_if_bg(cx - 1, cy, st);
    push_if_bg(cx + 1, cy, st);
    push_if_bg(cx, cy - 1, st);
    push_if_bg(cx, cy + 1, st);
  }
  int holes = 0;
  for (int y = 1; y < h - 1; ++y) {
    for (int x = 1; x < w - 1; ++x) {
      size_t i = static_cast<size_t>(y) * static_cast<size_t>(w) + static_cast<size_t>(x);
      if (!vis[i] && bin[i] == 0) {
        size_t area = 0;
        vis[i] = 1;
        st.emplace_back(x, y);
        while (!st.empty()) {
          auto [cx, cy] = st.back();
          st.pop_back();
          ++area;
          push_if_bg(cx - 1, cy, st);
          push_if_bg(cx + 1, cy, st);
          push_if_bg(cx, cy - 1, st);
          push_if_bg(cx, cy + 1, st);
        }
        if (area >= 1) ++holes;
      }
    }
  }
  return std::min(holes, 3);
}

void compute_crossings(const std::vector<uint8_t>& bin, int w, int h, float& hc, float& vc) {
  int mid_y = h / 2;
  int h_trans = 0;
  for (int x = 1; x < w; ++x) {
    if (bin[static_cast<size_t>(mid_y) * w + x] != bin[static_cast<size_t>(mid_y) * w + x - 1]) {
      ++h_trans;
    }
  }
  int mid_x = w / 2;
  int v_trans = 0;
  for (int y = 1; y < h; ++y) {
    if (bin[static_cast<size_t>(y) * w + mid_x] != bin[static_cast<size_t>(y - 1) * w + mid_x]) {
      ++v_trans;
    }
  }
  hc = static_cast<float>(h_trans);
  vc = static_cast<float>(v_trans);
}

std::array<float, kProtoN> normalize_grid_zero_mean(const std::vector<uint8_t>& bin, int w, int h) {
  std::array<float, kProtoN> out{};
  if (w <= 0 || h <= 0) return out;
  double sum = 0.0;
  for (int dy = 0; dy < kProtoH; ++dy) {
    float sy = (static_cast<float>(dy) + 0.5f) * static_cast<float>(h) / static_cast<float>(kProtoH) - 0.5f;
    sy = std::clamp(sy, 0.0f, static_cast<float>(h - 1));
    int y0 = static_cast<int>(std::floor(sy));
    int y1 = std::min(h - 1, y0 + 1);
    float wy = sy - static_cast<float>(y0);
    for (int dx = 0; dx < kProtoW; ++dx) {
      float sx = (static_cast<float>(dx) + 0.5f) * static_cast<float>(w) / static_cast<float>(kProtoW) - 0.5f;
      sx = std::clamp(sx, 0.0f, static_cast<float>(w - 1));
      int x0 = static_cast<int>(std::floor(sx));
      int x1 = std::min(w - 1, x0 + 1);
      float wx = sx - static_cast<float>(x0);
      float v00 = static_cast<float>(bin[static_cast<size_t>(y0) * w + x0]);
      float v10 = static_cast<float>(bin[static_cast<size_t>(y0) * w + x1]);
      float v01 = static_cast<float>(bin[static_cast<size_t>(y1) * w + x0]);
      float v11 = static_cast<float>(bin[static_cast<size_t>(y1) * w + x1]);
      float v = (v00 * (1.0f - wx) + v10 * wx) * (1.0f - wy) +
                (v01 * (1.0f - wx) + v11 * wx) * wy;
      out[dy * kProtoW + dx] = v;
      sum += v;
    }
  }
  float mean = static_cast<float>(sum / kProtoN);
  double sq = 0.0;
  for (float& v : out) {
    v -= mean;
    sq += static_cast<double>(v) * v;
  }
  float norm = static_cast<float>(std::sqrt(sq));
  if (norm > 1e-5f) {
    for (float& v : out) v /= norm;
  } else {
    out.fill(0.0f);
  }
  return out;
}

const std::vector<GlyphProto>& prototype_bank() {
  static const std::vector<GlyphProto> bank = []() {
    std::vector<GlyphProto> out;
    out.reserve(94 * 2);
    auto make_proto = [&](char ch, bool bold) {
      const uint8_t* cols = font_5x7_glyph(ch);
      // Upscale 2x into 10x14 canvas so hole flood-fill & bold dilation work cleanly.
      constexpr int cw = 10, chh = 14;
      std::vector<uint8_t> grid(cw * chh, 0);
      int min_x = cw, max_x = -1, min_y = chh, max_y = -1;
      for (int c = 0; c < 5; ++c) {
        for (int r = 0; r < 7; ++r) {
          if ((cols[c] & (1u << r)) == 0) continue;
          for (int sy = 0; sy < 2; ++sy) {
            for (int sx = 0; sx < 2; ++sx) {
              int x = c * 2 + sx;
              int y = r * 2 + sy;
              grid[y * cw + x] = 1;
              if (bold && x + 1 < cw) grid[y * cw + x + 1] = 1;
            }
          }
        }
      }
      for (int y = 0; y < chh; ++y) {
        for (int x = 0; x < cw; ++x) {
          if (grid[y * cw + x]) {
            min_x = std::min(min_x, x);
            max_x = std::max(max_x, x);
            min_y = std::min(min_y, y);
            max_y = std::max(max_y, y);
          }
        }
      }
      if (max_x < min_x || max_y < min_y) return;
      int bw = max_x - min_x + 1;
      int bh = max_y - min_y + 1;
      std::vector<uint8_t> crop(static_cast<size_t>(bw) * bh, 0);
      for (int y = 0; y < bh; ++y) {
        for (int x = 0; x < bw; ++x) {
          crop[static_cast<size_t>(y) * bw + x] = grid[(min_y + y) * cw + (min_x + x)];
        }
      }
      GlyphProto gp;
      gp.ch = ch;
      gp.vec = normalize_grid_zero_mean(crop, bw, bh);
      gp.aspect = static_cast<float>(bw) / static_cast<float>(bh);
      gp.y_top = static_cast<float>(min_y) / static_cast<float>(chh);
      gp.y_bot = static_cast<float>(max_y + 1) / static_cast<float>(chh);
      gp.holes = count_holes_bin(crop, bw, bh);
      compute_crossings(crop, bw, bh, gp.h_cross, gp.v_cross);
      gp.est = compute_enhanced_stats(crop, bw, bh);
      gp.is_script = false;
      out.push_back(std::move(gp));
    };
    for (char ch = 33; ch <= 126; ++ch) {
      make_proto(ch, false);
      make_proto(ch, true);
    }
    // Add lowercase cursive/script prototypes for Tier-3 connected handwriting.
    for (int li = 0; li < 26; ++li) {
      constexpr int cw = 10, chh = 14;
      std::vector<uint8_t> grid(cw * chh, 0);
      int min_x = cw, max_x = -1, min_y = chh, max_y = -1;
      for (int c = 0; c < 5; ++c) {
        for (int r = 0; r < 7; ++r) {
          if ((kScriptLower5x7[li][c] & (1u << r)) == 0) continue;
          for (int sy = 0; sy < 2; ++sy) {
            for (int sx = 0; sx < 2; ++sx) {
              int x = c * 2 + sx;
              int y = r * 2 + sy;
              grid[y * cw + x] = 1;
              min_x = std::min(min_x, x); max_x = std::max(max_x, x);
              min_y = std::min(min_y, y); max_y = std::max(max_y, y);
            }
          }
        }
      }
      if (max_x < min_x || max_y < min_y) continue;
      int bw = max_x - min_x + 1, bh = max_y - min_y + 1;
      std::vector<uint8_t> crop(static_cast<size_t>(bw) * bh, 0);
      for (int y = 0; y < bh; ++y) {
        for (int x = 0; x < bw; ++x) crop[static_cast<size_t>(y) * bw + x] = grid[(min_y + y) * cw + (min_x + x)];
      }
      GlyphProto gp;
      gp.ch = static_cast<char>('a' + li);
      gp.vec = normalize_grid_zero_mean(crop, bw, bh);
      gp.aspect = static_cast<float>(bw) / static_cast<float>(bh);
      gp.y_top = static_cast<float>(min_y) / static_cast<float>(chh);
      gp.y_bot = static_cast<float>(max_y + 1) / static_cast<float>(chh);
      gp.holes = count_holes_bin(crop, bw, bh);
      compute_crossings(crop, bw, bh, gp.h_cross, gp.v_cross);
      gp.est = compute_enhanced_stats(crop, bw, bh);
      gp.is_script = true;
      out.push_back(std::move(gp));
    }
    return out;
  }();
  return bank;
}

uint8_t otsu_threshold(const GrayImage& img) {
  uint32_t hist[256]{};
  for (uint8_t p : img.pixels) ++hist[p];
  double total = static_cast<double>(img.pixels.size());
  double sum = 0.0;
  for (int t = 0; t < 256; ++t) sum += static_cast<double>(t) * hist[t];
  double sum_b = 0.0;
  double wb = 0.0;
  double best_var = -1.0;
  int best_lo = 128;
  int best_hi = 128;
  for (int t = 0; t < 256; ++t) {
    wb += hist[t];
    if (wb == 0.0) continue;
    double wf = total - wb;
    if (wf == 0.0) break;
    sum_b += static_cast<double>(t) * hist[t];
    double mb = sum_b / wb;
    double mf = (sum - sum_b) / wf;
    double var = wb * wf * (mb - mf) * (mb - mf);
    if (var > best_var + 1e-6) {
      best_var = var;
      best_lo = best_hi = t;
    } else if (var >= best_var - 1e-6) {
      best_hi = t;
    }
  }
  return static_cast<uint8_t>(std::clamp((best_lo + best_hi + 1) / 2, 1, 254));
}

// ---- Tiny PDF image stream helpers ----
std::string decode_ascii_hex_local(std::string_view s) {
  std::string out;
  out.reserve(s.size() / 2);
  int hi = -1;
  auto hval = [](char c) -> int {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return 10 + (c - 'a');
    if (c >= 'A' && c <= 'F') return 10 + (c - 'A');
    return -1;
  };
  for (char c : s) {
    if (c == '>') break;
    if (std::isspace(static_cast<unsigned char>(c))) continue;
    int v = hval(c);
    if (v < 0) continue;
    if (hi < 0) hi = v;
    else { out.push_back(static_cast<char>((hi << 4) | v)); hi = -1; }
  }
  if (hi >= 0) out.push_back(static_cast<char>(hi << 4));
  return out;
}

std::string decode_ascii85_local(std::string_view s) {
  std::string out;
  out.reserve((s.size() * 4) / 5);
  uint32_t acc = 0;
  int count = 0;
  for (size_t i = 0; i < s.size(); ++i) {
    char c = s[i];
    if (std::isspace(static_cast<unsigned char>(c))) continue;
    if (c == '~') break;
    if (c == 'z' && count == 0) { out.append(4, '\0'); continue; }
    if (c < '!' || c > 'u') continue;
    acc = acc * 85u + static_cast<uint32_t>(c - '!');
    if (++count == 5) {
      out.push_back(static_cast<char>((acc >> 24) & 0xFF));
      out.push_back(static_cast<char>((acc >> 16) & 0xFF));
      out.push_back(static_cast<char>((acc >> 8) & 0xFF));
      out.push_back(static_cast<char>(acc & 0xFF));
      acc = 0;
      count = 0;
    }
  }
  if (count > 1) {
    for (int j = count; j < 5; ++j) acc = acc * 85u + 84u;
    for (int j = 0; j < count - 1; ++j) {
      out.push_back(static_cast<char>((acc >> (24 - 8 * j)) & 0xFF));
    }
  }
  return out;
}

int pdf_dict_int(std::string_view dict, std::string_view key, int def = 0) {
  size_t p = dict.find(key);
  while (p != std::string_view::npos) {
    size_t a = p + key.size();
    if (a < dict.size() && (std::isspace(static_cast<unsigned char>(dict[a])) || dict[a] == '+' ||
                            dict[a] == '-' || std::isdigit(static_cast<unsigned char>(dict[a])))) {
      while (a < dict.size() && std::isspace(static_cast<unsigned char>(dict[a]))) ++a;
      if (a < dict.size() && std::isdigit(static_cast<unsigned char>(dict[a]))) {
        int val = 0;
        while (a < dict.size() && std::isdigit(static_cast<unsigned char>(dict[a]))) {
          val = val * 10 + (dict[a] - '0');
          ++a;
        }
        return val;
      }
    }
    p = dict.find(key, p + 1);
  }
  return def;
}

}  // namespace

RgbaImage NativeOcr::decode_png_to_rgba(std::string_view png) {
  RgbaImage img;
  if (png.size() < 33 || png.substr(0, 8) != std::string_view("\x89PNG\r\n\x1a\n", 8)) return img;
  const auto* u = reinterpret_cast<const uint8_t*>(png.data());
  int w = 0, h = 0, bpc = 0, ct = -1;
  std::string idat;
  std::vector<uint8_t> plte;
  std::vector<uint8_t> trns;
  size_t off = 8;
  int chunks = 0;
  while (off + 12 <= png.size() && chunks++ < 4096) {
    uint32_t len = rd_be32(u + off);
    std::string_view type(png.data() + off + 4, 4);
    size_t d_off = off + 8;
    if (d_off + len > png.size()) break;
    if (type == "IHDR" && len >= 13) {
      w = static_cast<int>(rd_be32(u + d_off));
      h = static_cast<int>(rd_be32(u + d_off + 4));
      bpc = u[d_off + 8];
      ct = u[d_off + 9];
      if (w <= 0 || h <= 0 || w > kMaxDim || h > kMaxDim ||
          static_cast<size_t>(w) * static_cast<size_t>(h) > kMaxPixels) {
        return img;
      }
    } else if (type == "PLTE" && len >= 3 && len <= 768) {
      plte.assign(u + d_off, u + d_off + len);
    } else if (type == "tRNS" && len <= 256) {
      trns.assign(u + d_off, u + d_off + len);
    } else if (type == "IDAT") {
      if (idat.size() + len > 16u * 1024u * 1024u) return img;
      idat.append(png.data() + d_off, len);
    } else if (type == "IEND") {
      break;
    }
    off = d_off + len + 4;
  }
  if (w <= 0 || h <= 0 || idat.empty()) return img;
  int channels = 1;
  switch (ct) {
    case 0: channels = 1; break;
    case 2: channels = 3; break;
    case 3: channels = 1; break;
    case 4: channels = 2; break;
    case 6: channels = 4; break;
    default: return img;
  }
  size_t bits_per_pixel = static_cast<size_t>(channels) * static_cast<size_t>(bpc);
  size_t bpp = std::max<size_t>(1, (bits_per_pixel + 7u) / 8u);
  size_t row_bytes = (static_cast<size_t>(w) * bits_per_pixel + 7u) / 8u;
  size_t expect = static_cast<size_t>(h) * (1u + row_bytes);
  if (expect > kMaxInflateBytes) return img;

  std::vector<uint8_t> raw;
  if (!inflate_zlib(idat, raw, kMaxInflateBytes) || raw.size() < expect) return img;
  unfilter_png_rows(raw, h, row_bytes, bpp);

  img.width = w;
  img.height = h;
  img.pixels.resize(static_cast<size_t>(w) * static_cast<size_t>(h) * 4u);
  for (int y = 0; y < h; ++y) {
    const uint8_t* row = raw.data() + static_cast<size_t>(y) * row_bytes;
    uint8_t* dst = img.pixels.data() + static_cast<size_t>(y) * static_cast<size_t>(w) * 4u;
    for (int x = 0; x < w; ++x) {
      uint8_t r = 0, g = 0, b = 0, a = 255;
      if (ct == 0) {
        uint8_t v = 0;
        if (bpc == 8) v = row[x];
        else if (bpc == 16) v = row[x * 2];
        else if (bpc == 1) v = ((row[x >> 3] >> (7 - (x & 7))) & 1) ? 255 : 0;
        else if (bpc == 2) v = static_cast<uint8_t>(((row[x >> 2] >> (6 - 2 * (x & 3))) & 3) * 85);
        else if (bpc == 4) v = static_cast<uint8_t>(((row[x >> 1] >> (4 - 4 * (x & 1))) & 15) * 17);
        r = g = b = v;
        if (trns.size() >= 2 && v == trns[1]) a = 0;
      } else if (ct == 2) {
        size_t step = (bpc == 16 ? 2u : 1u);
        size_t s = static_cast<size_t>(x) * 3u * step;
        r = row[s]; g = row[s + step]; b = row[s + 2 * step];
        if (trns.size() >= 6 && r == trns[1] && g == trns[3] && b == trns[5]) a = 0;
      } else if (ct == 3) {
        uint32_t pi = 0;
        if (bpc == 8) pi = row[x];
        else if (bpc == 1) pi = (row[x >> 3] >> (7 - (x & 7))) & 1;
        else if (bpc == 2) pi = (row[x >> 2] >> (6 - 2 * (x & 3))) & 3;
        else if (bpc == 4) pi = (row[x >> 1] >> (4 - 4 * (x & 1))) & 15;
        if (pi * 3u + 2u < plte.size()) {
          r = plte[pi * 3u]; g = plte[pi * 3u + 1u]; b = plte[pi * 3u + 2u];
        } else {
          r = g = b = static_cast<uint8_t>(pi);
        }
        if (pi < trns.size()) a = trns[pi];
      } else if (ct == 4) {
        size_t step = (bpc == 16 ? 2u : 1u);
        size_t s = static_cast<size_t>(x) * 2u * step;
        r = g = b = row[s];
        a = row[s + step];
      } else if (ct == 6) {
        size_t step = (bpc == 16 ? 2u : 1u);
        size_t s = static_cast<size_t>(x) * 4u * step;
        r = row[s]; g = row[s + step]; b = row[s + 2 * step]; a = row[s + 3 * step];
      }
      dst[x * 4 + 0] = r;
      dst[x * 4 + 1] = g;
      dst[x * 4 + 2] = b;
      dst[x * 4 + 3] = a;
    }
  }
  return img;
}

GrayImage NativeOcr::decode_png_to_gray(std::string_view png) {
  RgbaImage rg = decode_png_to_rgba(png);
  GrayImage img;
  if (rg.empty()) return img;
  img.width = rg.width;
  img.height = rg.height;
  size_t npix = static_cast<size_t>(rg.width) * static_cast<size_t>(rg.height);
  img.pixels.resize(npix);
  for (size_t i = 0; i < npix; ++i) {
    uint8_t g = rgb_to_gray(rg.pixels[i * 4], rg.pixels[i * 4 + 1], rg.pixels[i * 4 + 2]);
    img.pixels[i] = blend_over_white(g, rg.pixels[i * 4 + 3]);
  }
  return img;
}

RgbaImage NativeOcr::decode_jpeg_to_rgba(std::string_view jpg) {
  RgbaImage img;
  if (jpg.size() < 4 || static_cast<uint8_t>(jpg[0]) != 0xFF || static_cast<uint8_t>(jpg[1]) != 0xD8) {
    return img;
  }
  const auto* u = reinterpret_cast<const uint8_t*>(jpg.data());
  int qtbl[4][64]{};
  bool qvalid[4]{};
  HuffTable dc_tbl[4], ac_tbl[4];
  int w = 0, h = 0, ncomp = 0;
  bool progressive = false;
  int comp_id[4]{}, comp_h[4]{}, comp_v[4]{}, comp_qt[4]{};
  int h_max = 1, v_max = 1;
  int restart_interval = 0;
  // Per-component DCT coefficient buffers for multi-scan progressive (SOF2) & sequential YCbCr.
  std::vector<int16_t> comp_coeffs[4];
  int comp_bx[4]{}, comp_by[4]{};
  int mcu_cols = 0, mcu_rows = 0, mcu_w = 8, mcu_h = 8;
  bool got_scan = false;

  size_t pos = 2;
  while (pos + 1 < jpg.size()) {
    if (u[pos] != 0xFF) break;
    while (pos < jpg.size() && u[pos] == 0xFF) ++pos;
    if (pos >= jpg.size()) break;
    uint8_t marker = u[pos++];
    if (marker == 0xD9 || marker == 0x00) break;  // EOI
    if (marker == 0x01 || (marker >= 0xD0 && marker <= 0xD7)) continue;
    if (pos + 2 > jpg.size()) break;
    uint16_t seg_len = rd_be16(u + pos);
    if (seg_len < 2 || pos + seg_len > jpg.size()) break;
    const uint8_t* seg = u + pos + 2;
    size_t slen = seg_len - 2;
    pos += seg_len;

    if (marker == 0xDB) {  // DQT
      size_t q = 0;
      while (q < slen) {
        uint8_t pq_tq = seg[q++];
        int prec = (pq_tq >> 4) & 0x0F;
        int tid = pq_tq & 0x0F;
        if (tid >= 4) break;
        size_t need = (prec == 0) ? 64u : 128u;
        if (q + need > slen) break;
        for (int k = 0; k < 64; ++k) {
          qtbl[tid][k] = (prec == 0) ? seg[q + k] : rd_be16(seg + q + k * 2);
        }
        qvalid[tid] = true;
        q += need;
      }
    } else if (marker == 0xC4) {  // DHT
      size_t q = 0;
      while (q + 17 <= slen) {
        uint8_t tc_th = seg[q++];
        int tc = (tc_th >> 4) & 0x0F;
        int th = tc_th & 0x0F;
        if (th >= 4) break;
        uint8_t counts[16];
        int total_syms = 0;
        for (int i = 0; i < 16; ++i) { counts[i] = seg[q++]; total_syms += counts[i]; }
        if (q + static_cast<size_t>(total_syms) > slen) break;
        if (tc == 0) dc_tbl[th].build(counts, seg + q);
        else ac_tbl[th].build(counts, seg + q);
        q += static_cast<size_t>(total_syms);
      }
    } else if (marker == 0xC0 || marker == 0xC1 || marker == 0xC2) {  // SOF0, SOF1, SOF2
      if (slen < 6 || seg[0] != 8) return img;
      progressive = (marker == 0xC2);
      h = rd_be16(seg + 1);
      w = rd_be16(seg + 3);
      ncomp = seg[5];
      if (w <= 0 || h <= 0 || w > kMaxDim || h > kMaxDim ||
          static_cast<size_t>(w) * static_cast<size_t>(h) > kMaxPixels ||
          (ncomp != 1 && ncomp != 3)) {
        return img;
      }
      if (slen < 6u + static_cast<size_t>(ncomp) * 3u) return img;
      h_max = v_max = 1;
      for (int c = 0; c < ncomp; ++c) {
        comp_id[c] = seg[6 + c * 3];
        comp_h[c] = (seg[6 + c * 3 + 1] >> 4) & 0x0F;
        comp_v[c] = seg[6 + c * 3 + 1] & 0x0F;
        comp_qt[c] = seg[6 + c * 3 + 2] & 0x03;
        if (comp_h[c] < 1 || comp_v[c] < 1 || comp_h[c] > 4 || comp_v[c] > 4) return img;
        h_max = std::max(h_max, comp_h[c]);
        v_max = std::max(v_max, comp_v[c]);
      }
      mcu_w = h_max * 8;
      mcu_h = v_max * 8;
      mcu_cols = (w + mcu_w - 1) / mcu_w;
      mcu_rows = (h + mcu_h - 1) / mcu_h;
      for (int c = 0; c < ncomp; ++c) {
        comp_bx[c] = mcu_cols * comp_h[c];
        comp_by[c] = mcu_rows * comp_v[c];
        size_t nblk = static_cast<size_t>(comp_bx[c]) * static_cast<size_t>(comp_by[c]);
        if (nblk * 64u > 24u * 1024u * 1024u) return img;
        comp_coeffs[c].assign(nblk * 64u, 0);
      }
    } else if (marker == 0xDD && slen >= 2) {  // DRI
      restart_interval = rd_be16(seg);
    } else if (marker == 0xDA) {  // SOS
      if (w <= 0 || h <= 0 || ncomp == 0 || slen < 1u) return img;
      int sc = seg[0];
      if (sc <= 0 || sc > ncomp || slen < 4u + static_cast<size_t>(sc) * 2u) return img;
      int scan_comp[4]{}, scan_dc[4]{}, scan_ac[4]{};
      for (int i = 0; i < sc; ++i) {
        int cid = seg[1 + i * 2];
        scan_dc[i] = (seg[1 + i * 2 + 1] >> 4) & 0x0F;
        scan_ac[i] = seg[1 + i * 2 + 1] & 0x0F;
        scan_comp[i] = -1;
        for (int c = 0; c < ncomp; ++c) {
          if (comp_id[c] == cid) scan_comp[i] = c;
        }
        if (scan_comp[i] < 0) return img;
      }
      int ss = seg[1 + sc * 2];
      int se = seg[2 + sc * 2];
      int ah = (seg[3 + sc * 2] >> 4) & 0x0F;
      int al = seg[3 + sc * 2] & 0x0F;
      if (se > 63 || ss > se) return img;

      JpgBitReader br{u, jpg.size(), pos, 0, 0, false};
      int dc_pred[4]{};
      int eobrun = 0;
      int mcu_counter = 0;

      if (!progressive) {
        float tmp_coeff[64];
        for (int my = 0; my < mcu_rows; ++my) {
          for (int mx = 0; mx < mcu_cols; ++mx) {
            if (restart_interval > 0 && mcu_counter > 0 && (mcu_counter % restart_interval) == 0) {
              br.align_and_skip_restart();
              std::fill(dc_pred, dc_pred + 4, 0);
            }
            for (int i = 0; i < sc; ++i) {
              int c = scan_comp[i];
              for (int sv = 0; sv < comp_v[c]; ++sv) {
                for (int sh = 0; sh < comp_h[c]; ++sh) {
                  if (!decode_block(br, dc_tbl[scan_dc[i] & 3], ac_tbl[scan_ac[i] & 3],
                                    qtbl[comp_qt[c]], dc_pred[c], tmp_coeff)) {
                    br.eof = true;
                    break;
                  }
                  int bx = mx * comp_h[c] + sh;
                  int by = my * comp_v[c] + sv;
                  int16_t* dst = comp_coeffs[c].data() + (static_cast<size_t>(by) * comp_bx[c] + bx) * 64u;
                  for (int k = 0; k < 64; ++k) dst[k] = static_cast<int16_t>(std::lround(tmp_coeff[k]));
                }
              }
            }
            ++mcu_counter;
            if (br.eof) break;
          }
          if (br.eof) break;
        }
        got_scan = true;
      } else {
        // Progressive SOF2 scan decode (DC first/refine, AC first/refine + EOBRUN)
        auto decode_dc_first = [&](int c, int bidx, int d_tbl) {
          int s = br.decode_huff(dc_tbl[d_tbl & 3]);
          if (s < 0 || s > 15) return false;
          int raw = br.get_bits(s);
          if (raw < 0) return false;
          dc_pred[c] += JpgBitReader::extend(raw, s);
          comp_coeffs[c][static_cast<size_t>(bidx) * 64u] = static_cast<int16_t>(dc_pred[c] << al);
          return true;
        };
        auto decode_dc_refine = [&](int c, int bidx) {
          int b = br.get_bits(1);
          if (b < 0) return false;
          if (b) comp_coeffs[c][static_cast<size_t>(bidx) * 64u] =
              static_cast<int16_t>(comp_coeffs[c][static_cast<size_t>(bidx) * 64u] | (1 << al));
          return true;
        };
        auto decode_ac_first = [&](int c, int bidx, int a_tbl) {
          if (eobrun > 0) { --eobrun; return true; }
          int16_t* blk = comp_coeffs[c].data() + static_cast<size_t>(bidx) * 64u;
          for (int k = ss; k <= se; ) {
            int rs = br.decode_huff(ac_tbl[a_tbl & 3]);
            if (rs < 0) return false;
            int r = (rs >> 4) & 0x0F;
            int s = rs & 0x0F;
            if (s == 0) {
              if (r == 15) { k += 16; continue; }
              eobrun = (1 << r);
              if (r > 0) {
                int extra = br.get_bits(r);
                if (extra < 0) return false;
                eobrun += extra;
              }
              --eobrun;
              break;
            }
            k += r;
            if (k > se) break;
            int raw = br.get_bits(s);
            if (raw < 0) return false;
            blk[kZigZag[k]] = static_cast<int16_t>(JpgBitReader::extend(raw, s) << al);
            ++k;
          }
          return true;
        };
        auto decode_ac_refine = [&](int c, int bidx, int a_tbl) {
          int16_t* blk = comp_coeffs[c].data() + static_cast<size_t>(bidx) * 64u;
          int p1 = 1 << al;
          int m1 = (-1) << al;
          int k = ss;
          if (eobrun == 0) {
            for (; k <= se; ++k) {
              int rs = br.decode_huff(ac_tbl[a_tbl & 3]);
              if (rs < 0) return false;
              int r = (rs >> 4) & 0x0F;
              int s = rs & 0x0F;
              int new_val = 0;
              if (s == 1) {
                int sign = br.get_bits(1);
                if (sign < 0) return false;
                new_val = sign ? p1 : m1;
              } else if (s == 0) {
                if (r != 15) {
                  eobrun = (1 << r);
                  if (r > 0) {
                    int extra = br.get_bits(r);
                    if (extra < 0) return false;
                    eobrun += extra;
                  }
                  break;
                }
              } else {
                return false;
              }
              for (; k <= se; ++k) {
                int16_t& cf = blk[kZigZag[k]];
                if (cf != 0) {
                  int b = br.get_bits(1);
                  if (b < 0) return false;
                  if (b && (cf & p1) == 0) cf = static_cast<int16_t>(cf + (cf > 0 ? p1 : m1));
                } else {
                  if (r == 0) { cf = static_cast<int16_t>(new_val); break; }
                  --r;
                }
              }
            }
          }
          if (eobrun > 0) {
            for (; k <= se; ++k) {
              int16_t& cf = blk[kZigZag[k]];
              if (cf != 0) {
                int b = br.get_bits(1);
                if (b < 0) return false;
                if (b && (cf & p1) == 0) cf = static_cast<int16_t>(cf + (cf > 0 ? p1 : m1));
              }
            }
            --eobrun;
          }
          return true;
        };

        if (ss == 0 && se == 0) {
          for (int my = 0; my < mcu_rows && !br.eof; ++my) {
            for (int mx = 0; mx < mcu_cols && !br.eof; ++mx) {
              if (restart_interval > 0 && mcu_counter > 0 && (mcu_counter % restart_interval) == 0) {
                br.align_and_skip_restart();
                std::fill(dc_pred, dc_pred + 4, 0);
              }
              for (int i = 0; i < sc; ++i) {
                int c = scan_comp[i];
                for (int sv = 0; sv < comp_v[c]; ++sv) {
                  for (int sh = 0; sh < comp_h[c]; ++sh) {
                    int bidx = (my * comp_v[c] + sv) * comp_bx[c] + (mx * comp_h[c] + sh);
                    bool ok = (ah == 0) ? decode_dc_first(c, bidx, scan_dc[i]) : decode_dc_refine(c, bidx);
                    if (!ok) { br.eof = true; break; }
                  }
                }
              }
              ++mcu_counter;
            }
          }
        } else if (sc == 1) {
          int c = scan_comp[0];
          int b_cols = (w * comp_h[c] + h_max * 8 - 1) / (h_max * 8);
          int b_rows = (h * comp_v[c] + v_max * 8 - 1) / (v_max * 8);
          for (int by = 0; by < b_rows && !br.eof; ++by) {
            for (int bx = 0; bx < b_cols && !br.eof; ++bx) {
              if (restart_interval > 0 && mcu_counter > 0 && (mcu_counter % restart_interval) == 0) {
                br.align_and_skip_restart();
                eobrun = 0;
              }
              int bidx = by * comp_bx[c] + bx;
              bool ok = (ah == 0) ? decode_ac_first(c, bidx, scan_ac[0])
                                  : decode_ac_refine(c, bidx, scan_ac[0]);
              if (!ok) { br.eof = true; break; }
              ++mcu_counter;
            }
          }
        }
        got_scan = true;
      }

      // Advance `pos` past entropy scan data up to next non-RST marker so subsequent progressive scans decode!
      pos = br.pos;
      while (pos + 1 < jpg.size()) {
        if (u[pos] == 0xFF) {
          uint8_t nxt = u[pos + 1];
          if (nxt == 0x00 || (nxt >= 0xD0 && nxt <= 0xD7) || nxt == 0xFF) { ++pos; continue; }
          break;
        }
        ++pos;
      }
      if (!progressive) break;
    }
  }

  if (!got_scan || w <= 0 || h <= 0 || !qvalid[comp_qt[0]]) return img;

  // IDCT all decoded component planes.
  std::vector<uint8_t> planes[4];
  int plane_w[4]{}, plane_h[4]{};
  for (int c = 0; c < ncomp; ++c) {
    plane_w[c] = comp_bx[c] * 8;
    plane_h[c] = comp_by[c] * 8;
    planes[c].assign(static_cast<size_t>(plane_w[c]) * static_cast<size_t>(plane_h[c]), 128);
    float fcoeff[64];
    uint8_t blk[64];
    for (int by = 0; by < comp_by[c]; ++by) {
      for (int bx = 0; bx < comp_bx[c]; ++bx) {
        const int16_t* src = comp_coeffs[c].data() + (static_cast<size_t>(by) * comp_bx[c] + bx) * 64u;
        if (progressive) {
          for (int k = 0; k < 64; ++k) {
            uint8_t zi = kZigZag[k];
            fcoeff[zi] = static_cast<float>(src[zi]) * static_cast<float>(qtbl[comp_qt[c]][k]);
          }
        } else {
          for (int k = 0; k < 64; ++k) fcoeff[k] = static_cast<float>(src[k]);
        }
        idct_8x8(fcoeff, blk);
        for (int yy = 0; yy < 8; ++yy) {
          size_t doff = static_cast<size_t>(by * 8 + yy) * static_cast<size_t>(plane_w[c]) + static_cast<size_t>(bx * 8);
          std::memcpy(planes[c].data() + doff, blk + yy * 8, 8);
        }
      }
    }
  }

  // Note: progressive dequantization expects natural-order qtbl indices matching src[k] (already zigzagged).
  img.width = w;
  img.height = h;
  img.pixels.resize(static_cast<size_t>(w) * static_cast<size_t>(h) * 4u);
  for (int y = 0; y < h; ++y) {
    for (int x = 0; x < w; ++x) {
      int cy0 = std::min(plane_h[0] - 1, (y * comp_v[0]) / v_max);
      int cx0 = std::min(plane_w[0] - 1, (x * comp_h[0]) / h_max);
      int Y = planes[0][static_cast<size_t>(cy0) * plane_w[0] + cx0];
      uint8_t R = static_cast<uint8_t>(Y), G = static_cast<uint8_t>(Y), B = static_cast<uint8_t>(Y);
      if (ncomp == 3) {
        int cy1 = std::min(plane_h[1] - 1, (y * comp_v[1]) / v_max);
        int cx1 = std::min(plane_w[1] - 1, (x * comp_h[1]) / h_max);
        int cy2 = std::min(plane_h[2] - 1, (y * comp_v[2]) / v_max);
        int cx2 = std::min(plane_w[2] - 1, (x * comp_h[2]) / h_max);
        int Cb = planes[1][static_cast<size_t>(cy1) * plane_w[1] + cx1] - 128;
        int Cr = planes[2][static_cast<size_t>(cy2) * plane_w[2] + cx2] - 128;
        R = static_cast<uint8_t>(std::clamp(static_cast<int>(std::lround(Y + 1.402f * Cr)), 0, 255));
        G = static_cast<uint8_t>(std::clamp(static_cast<int>(std::lround(Y - 0.344136f * Cb - 0.714136f * Cr)), 0, 255));
        B = static_cast<uint8_t>(std::clamp(static_cast<int>(std::lround(Y + 1.772f * Cb)), 0, 255));
      }
      size_t oi = (static_cast<size_t>(y) * w + x) * 4u;
      img.pixels[oi + 0] = R;
      img.pixels[oi + 1] = G;
      img.pixels[oi + 2] = B;
      img.pixels[oi + 3] = 255;
    }
  }
  return img;
}

GrayImage NativeOcr::decode_jpeg_to_gray(std::string_view jpg) {
  RgbaImage rg = decode_jpeg_to_rgba(jpg);
  GrayImage img;
  if (rg.empty()) return img;
  img.width = rg.width;
  img.height = rg.height;
  size_t npix = static_cast<size_t>(rg.width) * static_cast<size_t>(rg.height);
  img.pixels.resize(npix);
  for (size_t i = 0; i < npix; ++i) {
    img.pixels[i] = rgb_to_gray(rg.pixels[i * 4], rg.pixels[i * 4 + 1], rg.pixels[i * 4 + 2]);
  }
  return img;
}

// Pure-C++ GIF87a/89a LZW decoder (first frame RGBA8 with GCT/LCT + transparency).
RgbaImage NativeOcr::decode_gif_to_rgba(std::string_view gif) {
  RgbaImage img;
  if (gif.size() < 14 || (gif.substr(0, 6) != "GIF87a" && gif.substr(0, 6) != "GIF89a")) return img;
  const auto* u = reinterpret_cast<const uint8_t*>(gif.data());
  int cw = static_cast<int>(u[6] | (u[7] << 8));
  int ch = static_cast<int>(u[8] | (u[9] << 8));
  if (cw <= 0 || ch <= 0 || cw > kMaxDim || ch > kMaxDim ||
      static_cast<size_t>(cw) * static_cast<size_t>(ch) > kMaxPixels) {
    return img;
  }
  uint8_t packed = u[10];
  size_t off = 13;
  std::vector<uint8_t> gct;
  if (packed & 0x80u) {
    size_t gsz = 3u * (1u << ((packed & 0x07u) + 1u));
    if (off + gsz > gif.size()) return img;
    gct.assign(u + off, u + off + gsz);
    off += gsz;
  }
  int trans_idx = -1;
  img.width = cw;
  img.height = ch;
  img.pixels.assign(static_cast<size_t>(cw) * static_cast<size_t>(ch) * 4u, 0);

  while (off < gif.size()) {
    uint8_t intro = u[off++];
    if (intro == 0x3Bu) break;
    if (intro == 0x21u) {
      if (off >= gif.size()) break;
      uint8_t label = u[off++];
      if (label == 0xF9u && off + 5 < gif.size() && u[off] == 4) {
        if (u[off + 1] & 0x01u) trans_idx = u[off + 4];
      }
      while (off < gif.size()) {
        uint8_t sub = u[off++];
        if (sub == 0) break;
        if (off + sub > gif.size()) return RgbaImage{};
        off += sub;
      }
    } else if (intro == 0x2Cu) {
      if (off + 9 > gif.size()) break;
      int lx = static_cast<int>(u[off] | (u[off + 1] << 8));
      int ly = static_cast<int>(u[off + 2] | (u[off + 3] << 8));
      int lw = static_cast<int>(u[off + 4] | (u[off + 5] << 8));
      int lh = static_cast<int>(u[off + 6] | (u[off + 7] << 8));
      if (lw <= 0 || lh <= 0 || lw > kMaxDim || lh > kMaxDim ||
          static_cast<size_t>(lw) * static_cast<size_t>(lh) > kMaxPixels) {
        break;
      }
      uint8_t lp = u[off + 8];
      off += 9;
      bool interlaced = (lp & 0x40u) != 0;
      const std::vector<uint8_t>* ct = &gct;
      std::vector<uint8_t> lct;
      if (lp & 0x80u) {
        size_t lsz = 3u * (1u << ((lp & 0x07u) + 1u));
        if (off + lsz > gif.size()) break;
        lct.assign(u + off, u + off + lsz);
        ct = &lct;
        off += lsz;
      }
      if (off >= gif.size() || ct->empty()) break;
      int min_code = u[off++];
      if (min_code < 1 || min_code > 11) break;
      std::vector<uint8_t> lzw;
      while (off < gif.size()) {
        uint8_t sub = u[off++];
        if (sub == 0) break;
        if (off + sub > gif.size()) break;
        lzw.insert(lzw.end(), u + off, u + off + sub);
        off += sub;
      }
      int clear_code = 1 << min_code;
      int eoi_code = clear_code + 1;
      int code_size = min_code + 1;
      int next_code = eoi_code + 1;
      int16_t prefix[4096];
      uint8_t suffix[4096];
      uint8_t stack[4096];
      for (int i = 0; i < clear_code; ++i) { prefix[i] = -1; suffix[i] = static_cast<uint8_t>(i); }
      size_t bit_pos = 0;
      auto read_code = [&]() -> int {
        int code = 0;
        for (int b = 0; b < code_size; ++b) {
          size_t byte_i = bit_pos >> 3;
          if (byte_i >= lzw.size()) return -1;
          code |= ((lzw[byte_i] >> (bit_pos & 7)) & 1) << b;
          ++bit_pos;
        }
        return code;
      };
      std::vector<uint8_t> idxs;
      idxs.reserve(static_cast<size_t>(lw) * static_cast<size_t>(lh));
      int old_code = -1;
      uint8_t first_char = 0;
      for (;;) {
        int code = read_code();
        if (code < 0 || code == eoi_code) break;
        if (code == clear_code) {
          code_size = min_code + 1;
          next_code = eoi_code + 1;
          old_code = -1;
          continue;
        }
        int cur = code;
        int sp = 0;
        if (code >= next_code) {
          if (code > next_code || old_code < 0 || sp >= 4096) break;
          stack[sp++] = first_char;
          cur = old_code;
        }
        while (cur >= clear_code && sp < 4096) {
          stack[sp++] = suffix[cur];
          cur = prefix[cur];
        }
        if (cur < 0 || cur >= 4096 || sp >= 4096) break;
        first_char = suffix[cur];
        stack[sp++] = first_char;
        while (sp > 0 && idxs.size() < static_cast<size_t>(lw) * static_cast<size_t>(lh)) {
          idxs.push_back(stack[--sp]);
        }
        if (old_code >= 0 && next_code < 4096) {
          prefix[next_code] = static_cast<int16_t>(old_code);
          suffix[next_code] = first_char;
          ++next_code;
          if (next_code == (1 << code_size) && code_size < 12) ++code_size;
        }
        old_code = code;
      }
      auto map_row = [&](int r) -> int {
        if (!interlaced) return r;
        static constexpr int kStart[4] = {0, 4, 2, 1};
        static constexpr int kStep[4] = {8, 8, 4, 2};
        int acc = 0;
        for (int p = 0; p < 4; ++p) {
          int cnt = (lh - kStart[p] + kStep[p] - 1) / kStep[p];
          if (cnt < 0) cnt = 0;
          if (r < acc + cnt) return kStart[p] + (r - acc) * kStep[p];
          acc += cnt;
        }
        return r;
      };
      for (int row = 0; row < lh; ++row) {
        int dy = ly + map_row(row);
        if (dy < 0 || dy >= ch) continue;
        for (int col = 0; col < lw; ++col) {
          size_t si = static_cast<size_t>(row) * lw + col;
          if (si >= idxs.size()) break;
          int ci = idxs[si];
          int dx = lx + col;
          if (dx < 0 || dx >= cw || ci == trans_idx) continue;
          if (static_cast<size_t>(ci) * 3u + 2u < ct->size()) {
            size_t di = (static_cast<size_t>(dy) * cw + dx) * 4u;
            img.pixels[di + 0] = (*ct)[ci * 3u + 0];
            img.pixels[di + 1] = (*ct)[ci * 3u + 1];
            img.pixels[di + 2] = (*ct)[ci * 3u + 2];
            img.pixels[di + 3] = 255;
          }
        }
      }
      break;  // decode first frame
    } else {
      break;
    }
  }
  return img;
}

GrayImage NativeOcr::decode_raw_raster_to_gray(std::string_view raw,
                                                 int width,
                                                 int height,
                                                 int bpc,
                                                 int comps) {
  GrayImage img;
  if (width <= 0 || height <= 0 || width > kMaxDim || height > kMaxDim ||
      static_cast<size_t>(width) * static_cast<size_t>(height) > kMaxPixels) {
    return img;
  }
  img.width = width;
  img.height = height;
  img.pixels.assign(static_cast<size_t>(width) * static_cast<size_t>(height), 255);
  const auto* u = reinterpret_cast<const uint8_t*>(raw.data());
  if (bpc == 1 && comps == 1) {
    size_t row_bytes = (static_cast<size_t>(width) + 7u) / 8u;
    for (int y = 0; y < height; ++y) {
      size_t roff = static_cast<size_t>(y) * row_bytes;
      if (roff + row_bytes > raw.size()) break;
      for (int x = 0; x < width; ++x) {
        int bit = (u[roff + (x >> 3)] >> (7 - (x & 7))) & 1;
        img.pixels[static_cast<size_t>(y) * width + x] = bit ? 255 : 0;
      }
    }
  } else if (comps == 1 && (bpc == 8 || bpc == 16)) {
    size_t step = (bpc == 16 ? 2u : 1u);
    size_t n = std::min(img.pixels.size(), raw.size() / step);
    for (size_t i = 0; i < n; ++i) img.pixels[i] = u[i * step];
  } else if (comps == 3 && bpc == 8) {
    size_t n = std::min(img.pixels.size(), raw.size() / 3u);
    for (size_t i = 0; i < n; ++i) img.pixels[i] = rgb_to_gray(u[i * 3], u[i * 3 + 1], u[i * 3 + 2]);
  } else if (comps == 4 && bpc == 8) {
    size_t n = std::min(img.pixels.size(), raw.size() / 4u);
    for (size_t i = 0; i < n; ++i) {
      int k = 255 - u[i * 4 + 3];
      int r = ((255 - u[i * 4]) * k) / 255;
      int g = ((255 - u[i * 4 + 1]) * k) / 255;
      int b = ((255 - u[i * 4 + 2]) * k) / 255;
      img.pixels[i] = rgb_to_gray(r, g, b);
    }
  } else {
    img.pixels.clear();
    img.width = img.height = 0;
  }
  return img;
}

// ---- Two-tier document enhancement helpers (median, Sauvola, deskew, dewarp, deshear) ----
namespace {

static EnhancedStats compute_enhanced_stats(const std::vector<uint8_t>& bin, int w, int h) {
  EnhancedStats st;
  if (w <= 2 || h <= 2) return st;
  // Directional stroke histogram
  float sum = 0.0f;
  for (int y = 0; y < h - 1; ++y) {
    for (int x = 0; x < w - 1; ++x) {
      int a = bin[static_cast<size_t>(y) * w + x];
      int b = bin[static_cast<size_t>(y) * w + x + 1];
      int c = bin[static_cast<size_t>(y + 1) * w + x];
      int d = bin[static_cast<size_t>(y + 1) * w + x + 1];
      if (a && b) { st.dir_hist[0] += 1.0f; sum += 1.0f; }
      if (a && c) { st.dir_hist[1] += 1.0f; sum += 1.0f; }
      if (b && c) { st.dir_hist[2] += 1.0f; sum += 1.0f; }
      if (a && d) { st.dir_hist[3] += 1.0f; sum += 1.0f; }
    }
  }
  if (sum > 1e-4f) for (float& v : st.dir_hist) v /= sum;
  // Left/right concavity at middle rows
  int l_open = 0, r_open = 0, rows = 0;
  for (int y = h / 4; y < (3 * h) / 4; ++y) {
    int lx = 0;
    while (lx < w && !bin[static_cast<size_t>(y) * w + lx]) ++lx;
    int rx = 0;
    while (rx < w && !bin[static_cast<size_t>(y) * w + (w - 1 - rx)]) ++rx;
    l_open += lx;
    r_open += rx;
    ++rows;
  }
  if (rows > 0) {
    st.left_concav = static_cast<float>(l_open) / static_cast<float>(rows * w);
    st.right_concav = static_cast<float>(r_open) / static_cast<float>(rows * w);
  }
  // Hole vertical centroid
  std::vector<uint8_t> vis(static_cast<size_t>(w) * h, 0);
  std::vector<std::pair<int, int>> q;
  auto push = [&](int x, int y) {
    if (x < 0 || y < 0 || x >= w || y >= h) return;
    size_t i = static_cast<size_t>(y) * w + x;
    if (!vis[i] && !bin[i]) { vis[i] = 1; q.emplace_back(x, y); }
  };
  for (int x = 0; x < w; ++x) { push(x, 0); push(x, h - 1); }
  for (int y = 0; y < h; ++y) { push(0, y); push(w - 1, y); }
  while (!q.empty()) {
    auto [cx, cy] = q.back(); q.pop_back();
    push(cx - 1, cy); push(cx + 1, cy); push(cx, cy - 1); push(cx, cy + 1);
  }
  double hy = 0.0; size_t hcnt = 0;
  for (int y = 1; y < h - 1; ++y) {
    for (int x = 1; x < w - 1; ++x) {
      size_t i = static_cast<size_t>(y) * w + x;
      if (!vis[i] && !bin[i]) { hy += y; ++hcnt; }
    }
  }
  if (hcnt > 0) st.hole_cy = static_cast<float>(hy / (static_cast<double>(hcnt) * h));
  return st;
}

float tile_illumination_variance(const GrayImage& img) {
  if (img.width < 16 || img.height < 16) return 0.0f;
  double vals[16]{};
  double sum = 0.0;
  for (int ty = 0; ty < 4; ++ty) {
    for (int tx = 0; tx < 4; ++tx) {
      int x0 = (tx * img.width) / 4, x1 = ((tx + 1) * img.width) / 4;
      int y0 = (ty * img.height) / 4, y1 = ((ty + 1) * img.height) / 4;
      double s = 0.0; size_t c = 0;
      for (int y = y0; y < y1; y += 2) {
        for (int x = x0; x < x1; x += 2) {
          s += img.pixels[static_cast<size_t>(y) * img.width + x];
          ++c;
        }
      }
      double m = c > 0 ? (s / c) : 0.0;
      vals[ty * 4 + tx] = m;
      sum += m;
    }
  }
  double mean = sum / 16.0, var = 0.0;
  for (double v : vals) var += (v - mean) * (v - mean);
  return static_cast<float>(std::sqrt(var / 16.0));
}

GrayImage median_3x3(const GrayImage& img) {
  GrayImage out = img;
  if (img.width < 3 || img.height < 3) return out;
  uint8_t win[9];
  for (int y = 1; y < img.height - 1; ++y) {
    for (int x = 1; x < img.width - 1; ++x) {
      int k = 0;
      for (int dy = -1; dy <= 1; ++dy) {
        for (int dx = -1; dx <= 1; ++dx) {
          win[k++] = img.pixels[static_cast<size_t>(y + dy) * img.width + (x + dx)];
        }
      }
      std::nth_element(win, win + 4, win + 9);
      out.pixels[static_cast<size_t>(y) * img.width + x] = win[4];
    }
  }
  return out;
}

std::vector<uint8_t> sauvola_binarize(const GrayImage& img, int win = 25, float k = 0.18f, float R = 128.0f) {
  int w = img.width, h = img.height;
  int iw = w + 1;
  std::vector<double> sat(static_cast<size_t>(iw) * (h + 1), 0.0);
  std::vector<double> sat2(static_cast<size_t>(iw) * (h + 1), 0.0);
  for (int y = 0; y < h; ++y) {
    double rs = 0.0, rs2 = 0.0;
    for (int x = 0; x < w; ++x) {
      double v = img.pixels[static_cast<size_t>(y) * w + x];
      rs += v; rs2 += v * v;
      size_t idx = static_cast<size_t>(y + 1) * iw + (x + 1);
      sat[idx] = sat[idx - iw] + rs;
      sat2[idx] = sat2[idx - iw] + rs2;
    }
  }
  int rad = std::max(4, win / 2);
  std::vector<uint8_t> fg(static_cast<size_t>(w) * h, 0);
  for (int y = 0; y < h; ++y) {
    int y0 = std::max(0, y - rad), y1 = std::min(h - 1, y + rad);
    for (int x = 0; x < w; ++x) {
      int x0 = std::max(0, x - rad), x1 = std::min(w - 1, x + rad);
      double area = static_cast<double>((x1 - x0 + 1) * (y1 - y0 + 1));
      auto q = [&](const std::vector<double>& s) {
        return s[static_cast<size_t>(y1 + 1) * iw + (x1 + 1)] -
               s[static_cast<size_t>(y0) * iw + (x1 + 1)] -
               s[static_cast<size_t>(y1 + 1) * iw + x0] +
               s[static_cast<size_t>(y0) * iw + x0];
      };
      double mean = q(sat) / area;
      double var = std::max(0.0, q(sat2) / area - mean * mean);
      double sd = std::sqrt(var);
      double thr = mean * (1.0 + k * (sd / R - 1.0));
      if (sd < 6.0) thr = mean - 18.0;  // avoid amplifying flat shadow backgrounds
      fg[static_cast<size_t>(y) * w + x] = (img.pixels[static_cast<size_t>(y) * w + x] < thr) ? 1 : 0;
    }
  }
  // Remove isolated single-pixel noise specks.
  std::vector<uint8_t> clean = fg;
  for (int y = 1; y < h - 1; ++y) {
    for (int x = 1; x < w - 1; ++x) {
      size_t i = static_cast<size_t>(y) * w + x;
      if (!fg[i]) continue;
      int nb = fg[i - 1] + fg[i + 1] + fg[i - w] + fg[i + w] +
               fg[i - w - 1] + fg[i - w + 1] + fg[i + w - 1] + fg[i + w + 1];
      if (nb == 0) clean[i] = 0;
    }
  }
  return clean;
}

float estimate_skew_deg(const std::vector<uint8_t>& fg, int w, int h) {
  // Use stride 1 on normal images so deg=0 doesn't alias into even bins and double sum(b^2).
  const int step = (static_cast<size_t>(w) * static_cast<size_t>(h) > 400000u) ? 2 : 1;
  auto score_angle = [&](float deg) -> double {
    double rad = deg * kPi / 180.0;
    double sn = std::sin(rad), cs = std::cos(rad);
    int diag = h + w;
    int nbins = (diag * 2) / step + 2;
    std::vector<int> bins(static_cast<size_t>(nbins), 0);
    double cx = w * 0.5, cy = h * 0.5;
    for (int y = 0; y < h; y += step) {
      for (int x = 0; x < w; x += step) {
        if (!fg[static_cast<size_t>(y) * w + x]) continue;
        int ry = (static_cast<int>(std::lround(-(x - cx) * sn + (y - cy) * cs)) + diag) / step;
        if (ry >= 0 && ry < nbins) ++bins[static_cast<size_t>(ry)];
      }
    }
    double s = 0.0, s2 = 0.0;
    for (int b : bins) { s += b; s2 += static_cast<double>(b) * b; }
    return s2 - (s * s) / std::max(1, nbins);
  };
  float best_a = 0.0f;
  double best_s = score_angle(0.0f);
  for (float a = -18.0f; a <= 18.0f; a += 2.0f) {
    double sc = score_angle(a);
    if (sc > best_s) { best_s = sc; best_a = a; }
  }
  float center = best_a;
  for (float a = center - 2.0f; a <= center + 2.0f; a += 0.5f) {
    if (a < -18.0f || a > 18.0f) continue;
    double sc = score_angle(a);
    if (sc > best_s) { best_s = sc; best_a = a; }
  }
  return best_a;
}

std::vector<uint8_t> rotate_bin(const std::vector<uint8_t>& fg, int w, int h, float deg) {
  double rad = -deg * kPi / 180.0;
  double cs = std::cos(rad), sn = std::sin(rad);
  double cx = w * 0.5, cy = h * 0.5;
  std::vector<uint8_t> out(static_cast<size_t>(w) * h, 0);
  for (int y = 0; y < h; ++y) {
    for (int x = 0; x < w; ++x) {
      int sx = static_cast<int>(std::lround((x - cx) * cs + (y - cy) * sn + cx));
      int sy = static_cast<int>(std::lround(-(x - cx) * sn + (y - cy) * cs + cy));
      if (sx >= 0 && sx < w && sy >= 0 && sy < h) {
        out[static_cast<size_t>(y) * w + x] = fg[static_cast<size_t>(sy) * w + sx];
      }
    }
  }
  return out;
}

bool dewarp_curved_baseline(std::vector<uint8_t>& fg, int w, int h) {
  if (w < 32 || h < 12) return false;
  constexpr int kStrips = 16;
  float cy_strip[kStrips]{};
  bool valid[kStrips]{};
  float sum_cy = 0.0f; int vcnt = 0;
  for (int s = 0; s < kStrips; ++s) {
    int x0 = (s * w) / kStrips, x1 = ((s + 1) * w) / kStrips;
    double sy = 0.0; size_t cnt = 0;
    for (int y = 0; y < h; ++y) {
      for (int x = x0; x < x1; ++x) {
        if (fg[static_cast<size_t>(y) * w + x]) { sy += y; ++cnt; }
      }
    }
    if (cnt >= 4) {
      cy_strip[s] = static_cast<float>(sy / cnt);
      valid[s] = true;
      sum_cy += cy_strip[s];
      ++vcnt;
    }
  }
  if (vcnt < 5) return false;
  float mean_cy = sum_cy / vcnt;
  float max_dev = 0.0f;
  for (int s = 0; s < kStrips; ++s) {
    if (!valid[s]) cy_strip[s] = mean_cy;
    max_dev = std::max(max_dev, std::fabs(cy_strip[s] - mean_cy));
  }
  // Only dewarp true curved/arched baselines (ignore slight noise or monotonic skew).
  if (max_dev < 2.5f || max_dev > h * 0.4f) return false;
  // Require non-monotonic curvature (middle deviates relative to endpoints)
  float end_avg = 0.5f * (cy_strip[1] + cy_strip[kStrips - 2]);
  if (std::fabs(cy_strip[kStrips / 2] - end_avg) < 2.0f) return false;

  std::vector<uint8_t> out(static_cast<size_t>(w) * h, 0);
  for (int x = 0; x < w; ++x) {
    float fpos = (static_cast<float>(x) + 0.5f) * kStrips / static_cast<float>(w) - 0.5f;
    fpos = std::clamp(fpos, 0.0f, static_cast<float>(kStrips - 1));
    int i0 = static_cast<int>(fpos);
    int i1 = std::min(kStrips - 1, i0 + 1);
    float wt = fpos - i0;
    float shift = (cy_strip[i0] * (1.0f - wt) + cy_strip[i1] * wt) - mean_cy;
    int dy = static_cast<int>(std::lround(shift));
    for (int y = 0; y < h; ++y) {
      int sy = y + dy;
      if (sy >= 0 && sy < h) out[static_cast<size_t>(y) * w + x] = fg[static_cast<size_t>(sy) * w + x];
    }
  }
  fg.swap(out);
  return true;
}

std::vector<uint8_t> deshear_glyph(const std::vector<uint8_t>& crop, int bw, int bh, int& out_w) {
  out_w = bw;
  if (bw < 3 || bh < 5) return crop;
  // Estimate shear over middle 50% of glyph height so horizontal top/bottom bars (e.g. 'L', 'T') are excluded.
  int y_lo = bh / 4;
  int y_hi = bh - bh / 4;
  double sx = 0, sy = 0; size_t n = 0;
  for (int y = y_lo; y < y_hi; ++y) {
    for (int x = 0; x < bw; ++x) {
      if (crop[static_cast<size_t>(y) * bw + x]) { sx += x; sy += y; ++n; }
    }
  }
  if (n < 5) return crop;
  double mx = sx / n, my = sy / n;
  double cov = 0, vary = 0;
  for (int y = y_lo; y < y_hi; ++y) {
    for (int x = 0; x < bw; ++x) {
      if (crop[static_cast<size_t>(y) * bw + x]) {
        double dx = x - mx, dy = y - my;
        cov += dx * dy;
        vary += dy * dy;
      }
    }
  }
  if (vary < 1.0) return crop;
  float shear = static_cast<float>(std::clamp(cov / vary, -0.45, 0.45));
  if (std::fabs(shear) < 0.22f) return crop;
  my = bh * 0.5;
  // Inverse horizontal shear around center y.
  std::vector<uint8_t> out(static_cast<size_t>(bw) * bh, 0);
  int min_x = bw, max_x = -1;
  for (int y = 0; y < bh; ++y) {
    int shift = static_cast<int>(std::lround((y - my) * shear));
    for (int x = 0; x < bw; ++x) {
      int sx0 = x + shift;
      if (sx0 >= 0 && sx0 < bw && crop[static_cast<size_t>(y) * bw + sx0]) {
        out[static_cast<size_t>(y) * bw + x] = 1;
        min_x = std::min(min_x, x);
        max_x = std::max(max_x, x);
      }
    }
  }
  if (max_x < min_x) return crop;
  out_w = max_x - min_x + 1;
  std::vector<uint8_t> tight(static_cast<size_t>(out_w) * bh, 0);
  for (int y = 0; y < bh; ++y) {
    for (int x = 0; x < out_w; ++x) tight[static_cast<size_t>(y) * out_w + x] = out[static_cast<size_t>(y) * bw + (min_x + x)];
  }
  return tight;
}

// Estimate optimal word-level deslant shear in [-0.65, +0.65] (~+-33 deg) by maximizing
// vertical projection concentration (sharp stems & open ligature valleys).
float estimate_word_shear(const std::vector<uint8_t>& word, int ww, int wh) {
  if (ww < 6 || wh < 6) return 0.0f;
  double cy = wh * 0.5;
  auto score = [&](float sh) -> double {
    std::vector<int> col(ww + wh, 0);
    int off = wh / 2;
    for (int y = 0; y < wh; ++y) {
      int shift = static_cast<int>(std::lround((y - cy) * sh));
      for (int x = 0; x < ww; ++x) {
        if (word[static_cast<size_t>(y) * ww + x]) {
          int nx = x - shift + off;
          if (nx >= 0 && nx < ww + wh) ++col[nx];
        }
      }
    }
    double s2 = 0.0;
    for (int c : col) s2 += static_cast<double>(c) * c;
    return s2;
  };
  float best_sh = 0.0f;
  double best_s = score(0.0f);
  for (float sh = -0.60f; sh <= 0.60f; sh += 0.10f) {
    double sc = score(sh);
    if (sc > best_s) { best_s = sc; best_sh = sh; }
  }
  float center = best_sh;
  for (float sh = center - 0.10f; sh <= center + 0.10f; sh += 0.025f) {
    if (sh < -0.65f || sh > 0.65f) continue;
    double sc = score(sh);
    if (sc > best_s) { best_s = sc; best_sh = sh; }
  }
  return best_sh;
}

std::vector<uint8_t> apply_horizontal_shear(const std::vector<uint8_t>& src, int w, int h,
                                            float shear, int& out_w) {
  if (std::fabs(shear) < 0.06f) { out_w = w; return src; }
  int pad = static_cast<int>(std::ceil(std::fabs(shear) * h * 0.6f)) + 2;
  int tw = w + pad * 2;
  std::vector<uint8_t> tmp(static_cast<size_t>(tw) * h, 0);
  double cy = h * 0.5;
  int min_x = tw, max_x = -1;
  // Inverse mapping avoids forward-scatter holes on slanted stems.
  for (int y = 0; y < h; ++y) {
    double shift = (y - cy) * shear;
    for (int nx = 0; nx < tw; ++nx) {
      int sx = static_cast<int>(std::lround(nx - pad + shift));
      if (sx >= 0 && sx < w && src[static_cast<size_t>(y) * w + sx]) {
        tmp[static_cast<size_t>(y) * tw + nx] = 1;
        min_x = std::min(min_x, nx);
        max_x = std::max(max_x, nx);
      }
    }
  }
  if (max_x < min_x) { out_w = w; return src; }
  out_w = max_x - min_x + 1;
  std::vector<uint8_t> out(static_cast<size_t>(out_w) * h, 0);
  for (int y = 0; y < h; ++y) {
    std::memcpy(out.data() + static_cast<size_t>(y) * out_w,
                tmp.data() + static_cast<size_t>(y) * tw + min_x,
                static_cast<size_t>(out_w));
  }
  return out;
}

// Soft 1px stroke thickening for thin cursive pen strokes so 1-2px lines align with templates.
std::vector<uint8_t> normalize_stroke_thickness(const std::vector<uint8_t>& crop, int bw, int bh) {
  if (bw < 6 || bh < 8) return crop;
  size_t ink = 0;
  for (uint8_t b : crop) ink += b;
  if (ink * 100 >= crop.size() * 20) return crop;
  std::vector<uint8_t> out = crop;
  for (int y = 1; y < bh - 1; ++y) {
    for (int x = 1; x < bw - 1; ++x) {
      size_t i = static_cast<size_t>(y) * bw + x;
      if (!crop[i] && (crop[i - 1] || crop[i + 1] || crop[i - bw] || crop[i + bw])) out[i] = 1;
    }
  }
  return out;
}

OcrResult run_ocr_on_binary(const std::vector<uint8_t>& fg, int w, int h,
                            float mean_brightness, float edge_density,
                            int h_rules, int v_rules, bool enhanced_features,
                            bool cursive_mode = false, float* out_deslant_shear = nullptr) {
  OcrResult res;
  res.mean_brightness = mean_brightness;
  res.edge_density = edge_density;
  res.h_rules = h_rules;
  res.v_rules = v_rules;

  std::vector<int> row_sum(h, 0);
  for (int y = 0; y < h; ++y) {
    int s = 0;
    for (int x = 0; x < w; ++x) s += fg[static_cast<size_t>(y) * w + x];
    row_sum[y] = (s * 100 > w * 85) ? 0 : s;
  }
  std::vector<std::pair<int, int>> lines_y;
  int ly0 = -1;
  for (int y = 0; y < h; ++y) {
    if (row_sum[y] > 0 && ly0 < 0) ly0 = y;
    else if (row_sum[y] == 0 && ly0 >= 0) {
      if (y - ly0 >= 4) lines_y.emplace_back(ly0, y - 1);
      ly0 = -1;
    }
  }
  if (ly0 >= 0 && h - ly0 >= 4) lines_y.emplace_back(ly0, h - 1);

  const auto& bank = prototype_bank();
  double total_conf = 0.0;
  size_t total_chars = 0;
  size_t printable_chars = 0;

  auto classify_crop = [&](std::vector<uint8_t> crop, int bw, int bh,
                           int y0, int y1, int line_y0, int line_y1,
                           float& best_score, bool allow_script,
                           char prev_ch = '\0', bool skip_deshear = false,
                           float* out_visual_score = nullptr) -> char {
    int lh = std::max(1, line_y1 - line_y0 + 1);
    if (enhanced_features) {
      if (!skip_deshear) {
        int dw = bw;
        crop = deshear_glyph(crop, bw, bh, dw);
        bw = dw;
      }
      if (allow_script) crop = normalize_stroke_thickness(crop, bw, bh);
    }
    auto vec = normalize_grid_zero_mean(crop, bw, bh);
    float asp = static_cast<float>(bw) / static_cast<float>(bh);
    float rel_top = static_cast<float>(y0 - line_y0) / static_cast<float>(lh);
    float rel_bot = static_cast<float>(y1 - line_y0 + 1) / static_cast<float>(lh);
    int holes = count_holes_bin(crop, bw, bh);
    float hc = 0.0f, vc = 0.0f;
    compute_crossings(crop, bw, bh, hc, vc);
    EnhancedStats est = enhanced_features ? compute_enhanced_stats(crop, bw, bh) : EnhancedStats{};

    best_score = -2.0f;
    float best_visual = 0.0f;
    char best_ch = '?';
    for (const auto& gp : bank) {
      if (gp.is_script && !allow_script) continue;
      float dot = 0.0f;
      for (int i = 0; i < kProtoN; ++i) dot += vec[i] * gp.vec[i];
      float pen = 0.14f * std::fabs(asp - gp.aspect) +
                  0.12f * std::fabs(rel_top - gp.y_top) +
                  0.12f * std::fabs(rel_bot - gp.y_bot) +
                  0.06f * static_cast<float>(std::abs(holes - gp.holes)) +
                  0.015f * (std::fabs(hc - gp.h_cross) + std::fabs(vc - gp.v_cross));
      if (cursive_mode) {
        float dir_l1 = std::fabs(est.dir_hist[0] - gp.est.dir_hist[0]) +
                       std::fabs(est.dir_hist[1] - gp.est.dir_hist[1]) +
                       std::fabs(est.dir_hist[2] - gp.est.dir_hist[2]) +
                       std::fabs(est.dir_hist[3] - gp.est.dir_hist[3]);
        pen += 0.045f * dir_l1 +
               0.06f * (std::fabs(est.left_concav - gp.est.left_concav) +
                        std::fabs(est.right_concav - gp.est.right_concav));
        if (holes > 0 && gp.holes == holes) {
          pen += 0.08f * std::fabs(est.hole_cy - gp.est.hole_cy);
        }
      }
      float visual = dot - pen;
      float bonus = 0.0f;
      if (allow_script && prev_ch != '\0') {
        bonus += 0.5f * english_bigram_bonus(prev_ch, gp.ch);
        bool p_lo = std::islower(static_cast<unsigned char>(prev_ch)) != 0;
        bool g_lo = std::islower(static_cast<unsigned char>(gp.ch)) != 0;
        bool p_hi = std::isupper(static_cast<unsigned char>(prev_ch)) != 0;
        bool g_hi = std::isupper(static_cast<unsigned char>(gp.ch)) != 0;
        if ((p_lo && g_lo) || (p_hi && g_hi)) bonus += 0.055f;
      }
      float sc = visual + bonus;
      if (sc > best_score) { best_score = sc; best_visual = visual; best_ch = gp.ch; }
    }
    if (out_visual_score) *out_visual_score = best_visual;
    return best_ch;
  };

  auto classify_box = [&](int x0, int y0, int x1, int y1, int line_y0, int line_y1, float& best_score) -> char {
    int bw = x1 - x0 + 1;
    int bh = y1 - y0 + 1;
    std::vector<uint8_t> crop(static_cast<size_t>(bw) * bh, 0);
    for (int y = 0; y < bh; ++y) {
      for (int x = 0; x < bw; ++x) {
        crop[static_cast<size_t>(y) * bw + x] = fg[static_cast<size_t>(y0 + y) * w + (x0 + x)];
      }
    }
    return classify_crop(std::move(crop), bw, bh, y0, y1, line_y0, line_y1, best_score, cursive_mode);
  };

  // Viterbi/DP cursive word segmentation using ligature valley cost + English bigram LM.
  auto segment_cursive_word_dp = [&](int wx0, int wx1, int line_y0, int line_y1,
                                     std::string& out_word, double& out_conf_sum, size_t& out_chars) {
    int ww = wx1 - wx0 + 1;
    int wh = line_y1 - line_y0 + 1;
    std::vector<uint8_t> word(static_cast<size_t>(ww) * wh, 0);
    for (int y = 0; y < wh; ++y) {
      for (int x = 0; x < ww; ++x) {
        word[static_cast<size_t>(y) * ww + x] = fg[static_cast<size_t>(line_y0 + y) * w + (wx0 + x)];
      }
    }
    float sh = estimate_word_shear(word, ww, wh);
    if (out_deslant_shear && std::fabs(sh) > std::fabs(*out_deslant_shear)) *out_deslant_shear = sh;
    int dw = ww;
    word = apply_horizontal_shear(word, ww, wh, sh, dw);

    // Per-column ligature cues: ink density, vertical transition count, and vertical span.
    std::vector<int> col(dw, 0), vtrans(dw, 0), col_ymin(dw, wh), col_ymax(dw, -1);
    for (int x = 0; x < dw; ++x) {
      int prev = 0, tr = 0, sum = 0, mn = wh, mx = -1;
      for (int y = 0; y < wh; ++y) {
        int v = word[static_cast<size_t>(y) * dw + x];
        sum += v;
        if (v) { mn = std::min(mn, y); mx = std::max(mx, y); }
        if (v && !prev) ++tr;
        prev = v;
      }
      col[x] = sum;
      vtrans[x] = tr;
      col_ymin[x] = mn;
      col_ymax[x] = mx;
    }
    const int lig_thr = std::max(2, wh / 5);
    auto is_lig_col = [&](int x) -> bool {
      return col[x] > 0 && col[x] <= lig_thr && vtrans[x] == 1 &&
             col_ymin[x] > 0 && col_ymax[x] < wh - 1 &&
             (col_ymax[x] - col_ymin[x]) <= lig_thr;
    };
    // Trim dangling entry/exit mid-height ligature stubs from outer word edges.
    int trim_l = 0, trim_r = dw - 1;
    while (trim_l < trim_r && (col[trim_l] == 0 || is_lig_col(trim_l))) ++trim_l;
    while (trim_r > trim_l && (col[trim_r] == 0 || is_lig_col(trim_r))) --trim_r;
    if (trim_l > 0 || trim_r < dw - 1) {
      int nw = trim_r - trim_l + 1;
      std::vector<uint8_t> tw_buf(static_cast<size_t>(nw) * wh, 0);
      for (int y = 0; y < wh; ++y) {
        std::memcpy(tw_buf.data() + static_cast<size_t>(y) * nw,
                    word.data() + static_cast<size_t>(y) * dw + trim_l,
                    static_cast<size_t>(nw));
      }
      word.swap(tw_buf);
      col.assign(col.begin() + trim_l, col.begin() + trim_r + 1);
      vtrans.assign(vtrans.begin() + trim_l, vtrans.begin() + trim_r + 1);
      col_ymin.assign(col_ymin.begin() + trim_l, col_ymin.begin() + trim_r + 1);
      col_ymax.assign(col_ymax.begin() + trim_l, col_ymax.begin() + trim_r + 1);
      dw = nw;
    }
    int min_step = std::max(3, wh / 5);
    std::vector<int> cuts;
    cuts.push_back(0);
    for (int x = min_step; x < dw - min_step && cuts.size() < 47; ++x) {
      bool is_valley = (col[x] <= col[x - 1] && col[x] <= col[x + 1]);
      if (is_valley && (col[x] == 0 || (vtrans[x] == 1 && col[x] <= std::max(2, wh / 4) &&
                                        col_ymin[x] > 0 && col_ymax[x] < wh - 1))) {
        if (x - cuts.back() >= min_step) cuts.push_back(x);
      }
    }
    if (cuts.back() != dw) cuts.push_back(dw);
    // Ensure long unbroken stretches get evenly spaced fallback valley candidates.
    std::vector<int> full_cuts;
    for (size_t i = 0; i + 1 < cuts.size(); ++i) {
      full_cuts.push_back(cuts[i]);
      int gap = cuts[i + 1] - cuts[i];
      if (gap > static_cast<int>(wh * 1.4f)) {
        int pieces = std::max(2, (gap + wh / 2) / std::max(4, (wh * 2) / 3));
        for (int p = 1; p < pieces && full_cuts.size() < 50; ++p) {
          full_cuts.push_back(cuts[i] + (gap * p) / pieces);
        }
      }
    }
    full_cuts.push_back(dw);
    cuts.swap(full_cuts);

    size_t M = cuts.size();
    auto run_dp = [&](bool allow_script, float seg_cost, std::string& w_out, double& vis_sum_out, size_t& segs_out) {
      std::vector<float> dp(M, -1e9f);
      std::vector<float> raw_sum(M, 0.0f);
      std::vector<int> prev_i(M, -1);
      std::vector<char> prev_c(M, '\0');
      dp[0] = 0.0f;
      for (size_t j = 1; j < M; ++j) {
        for (int back = 1; back <= 5 && static_cast<int>(j) - back >= 0; ++back) {
          size_t i = j - static_cast<size_t>(back);
          if (dp[i] < -1e8f) continue;
          int sx0 = cuts[i], sx1 = cuts[j] - 1;
          int sbw_raw = sx1 - sx0 + 1;
          if (sbw_raw < 2 || sbw_raw > static_cast<int>(wh * 1.65f)) continue;
          // Trim outer pure mid-height ligature columns without stripping L's foot or T's cap bar.
          int ex0 = sx0, ex1 = sx1;
          while (ex0 < ex1 && (col[ex0] == 0 || is_lig_col(ex0))) ++ex0;
          while (ex1 > ex0 && (col[ex1] == 0 || is_lig_col(ex1))) --ex1;
          int ty0 = wh - 1, ty1 = 0, tx0 = ex1, tx1 = ex0;
          for (int y = 0; y < wh; ++y) {
            for (int x = ex0; x <= ex1; ++x) {
              if (word[static_cast<size_t>(y) * dw + x]) {
                ty0 = std::min(ty0, y); ty1 = std::max(ty1, y);
                tx0 = std::min(tx0, x); tx1 = std::max(tx1, x);
              }
            }
          }
          if (ty1 < ty0 || tx1 < tx0) continue;
          int sbw = tx1 - tx0 + 1;
          int sbh = ty1 - ty0 + 1;
          std::vector<uint8_t> scrop(static_cast<size_t>(sbw) * sbh, 0);
          for (int y = 0; y < sbh; ++y) {
            for (int x = 0; x < sbw; ++x) {
              scrop[static_cast<size_t>(y) * sbw + x] = word[static_cast<size_t>(ty0 + y) * dw + (tx0 + x)];
            }
          }
          float gscore = 0.0f, vis_score = 0.0f;
          // Skip per-glyph deshear here because the whole word was already globally deslanted.
          char ch = classify_crop(std::move(scrop), sbw, sbh, line_y0 + ty0, line_y0 + ty1,
                                  line_y0, line_y1, gscore, allow_script, prev_c[i], /*skip_deshear=*/true, &vis_score);
          float punct_pen = (!std::isalnum(static_cast<unsigned char>(ch))) ? 0.20f : 0.0f;
          float cut_pen = (j + 1 < M && col[cuts[j]] > 0) ? (0.04f * vtrans[cuts[j]] + 0.02f * (col[cuts[j]] / static_cast<float>(std::max(1, wh)))) : 0.0f;
          float cand = dp[i] + gscore - seg_cost - cut_pen - punct_pen;
          if (cand > dp[j]) {
            dp[j] = cand;
            raw_sum[j] = raw_sum[i] + std::max(0.0f, vis_score);
            prev_i[j] = static_cast<int>(i);
            prev_c[j] = ch;
          }
        }
      }
      w_out.clear();
      vis_sum_out = 0.0;
      segs_out = 0;
      int cur = static_cast<int>(M) - 1;
      if (dp[cur] < -1e8f) return;
      while (cur > 0 && prev_i[cur] >= 0) {
        w_out.push_back(prev_c[cur]);
        cur = prev_i[cur];
        ++segs_out;
      }
      std::reverse(w_out.begin(), w_out.end());
      vis_sum_out = raw_sum[M - 1];
    };
    std::string w_print, w_script;
    double c_print = 0.0, c_script = 0.0;
    size_t n_print = 0, n_script = 0;
    run_dp(false, 0.45f, w_print, c_print, n_print);
    run_dp(true, 0.43f, w_script, c_script, n_script);
    float mean_p = n_print > 0 ? static_cast<float>(c_print / static_cast<double>(n_print)) : -1.0f;
    float mean_s = n_script > 0 ? static_cast<float>(c_script / static_cast<double>(n_script)) : -1.0f;
    if (n_print > 0 && mean_p >= mean_s) {
      out_word = std::move(w_print);
      out_chars += n_print;
      out_conf_sum += c_print;
    } else if (n_script > 0) {
      out_word = std::move(w_script);
      out_chars += n_script;
      out_conf_sum += c_script;
    } else {
      out_word.clear();
    }
  };

  for (const auto& [y0, y1] : lines_y) {
    int lh = y1 - y0 + 1;
    std::vector<int> col_sum(w, 0);
    for (int x = 0; x < w; ++x) {
      int s = 0;
      for (int y = y0; y <= y1; ++y) s += fg[static_cast<size_t>(y) * w + x];
      col_sum[x] = s;
    }

    struct Blob { int x0, x1, y0, y1; };
    std::vector<Blob> blobs;
    int bx0 = -1;
    for (int x = 0; x < w; ++x) {
      if (col_sum[x] > 0 && bx0 < 0) bx0 = x;
      else if (col_sum[x] == 0 && bx0 >= 0) {
        blobs.push_back({bx0, x - 1, y0, y1});
        bx0 = -1;
      }
    }
    if (bx0 >= 0) blobs.push_back({bx0, w - 1, y0, y1});
    if (blobs.empty()) continue;

    std::vector<Blob> split_blobs;
    if (cursive_mode) {
      // Tier-3 cursive mode: keep connected word blobs whole for Viterbi ligature DP.
      split_blobs = blobs;
    } else {
      for (const auto& b : blobs) {
        int bw = b.x1 - b.x0 + 1;
        if (bw > static_cast<int>(std::ceil(1.75f * lh))) {
          int cur = b.x0;
          while (b.x1 - cur + 1 > static_cast<int>(std::ceil(1.3f * lh))) {
            int s0 = cur + std::max(2, lh / 3);
            int s1 = std::min(b.x1 - 2, cur + lh);
            if (s1 <= s0) break;
            int best_x = s0;
            int best_v = col_sum[s0];
            for (int sx = s0 + 1; sx <= s1; ++sx) {
              if (col_sum[sx] < best_v) { best_v = col_sum[sx]; best_x = sx; }
            }
            split_blobs.push_back({cur, best_x, y0, y1});
            cur = best_x + 1;
          }
          split_blobs.push_back({cur, b.x1, y0, y1});
        } else {
          split_blobs.push_back(b);
        }
      }
    }

    for (auto& b : split_blobs) {
      int ty0 = b.y1, ty1 = b.y0;
      for (int yy = b.y0; yy <= b.y1; ++yy) {
        for (int xx = b.x0; xx <= b.x1; ++xx) {
          if (fg[static_cast<size_t>(yy) * w + xx]) {
            ty0 = std::min(ty0, yy);
            ty1 = std::max(ty1, yy);
          }
        }
      }
      if (ty1 >= ty0) { b.y0 = ty0; b.y1 = ty1; }
    }

    std::vector<int> widths;
    widths.reserve(split_blobs.size());
    for (const auto& b : split_blobs) widths.push_back(b.x1 - b.x0 + 1);
    std::sort(widths.begin(), widths.end());
    int med_w = widths[widths.size() / 2];
    int char_w_est = cursive_mode ? std::min(med_w, std::max(4, static_cast<int>(std::lround(lh * 0.72f)))) : med_w;
    int space_gap = std::max(2, static_cast<int>(std::ceil(char_w_est * 0.65f)));

    OcrLine line;
    line.x = split_blobs.front().x0;
    line.y = y0;
    line.w = split_blobs.back().x1 - split_blobs.front().x0 + 1;
    line.h = lh;
    double lconf = 0.0;
    size_t lchars = 0;
    int prev_x1 = -1;
    for (const auto& b : split_blobs) {
      if (prev_x1 >= 0 && (b.x0 - prev_x1 - 1) >= space_gap) line.text.push_back(' ');
      int bw = b.x1 - b.x0 + 1;
      if (cursive_mode && bw > static_cast<int>(std::ceil(1.15f * lh))) {
        std::string word_txt;
        double wconf = 0.0;
        size_t wchars = 0;
        segment_cursive_word_dp(b.x0, b.x1, y0, y1, word_txt, wconf, wchars);
        if (!word_txt.empty() && wchars > 0) {
          line.text += word_txt;
          lconf += wconf;
          lchars += wchars;
          total_chars += wchars;
          printable_chars += wchars;
          prev_x1 = b.x1;
          continue;
        }
      }
      float sc = 0.0f;
      char ch = classify_box(b.x0, b.y0, b.x1, b.y1, y0, y1, sc);
      line.text.push_back(ch);
      lconf += std::max(0.0f, sc);
      ++lchars;
      ++total_chars;
      if (ch >= 33 && ch <= 126) ++printable_chars;
      prev_x1 = b.x1;
    }
    if (lchars == 0) continue;
    line.confidence = static_cast<float>(lconf / static_cast<double>(lchars));
    total_conf += lconf;

    for (size_t i = 0; i < line.text.size(); ++i) {
      char c = line.text[i];
      bool left_dig = (i > 0 && std::isdigit(static_cast<unsigned char>(line.text[i - 1])));
      bool right_dig = (i + 1 < line.text.size() && std::isdigit(static_cast<unsigned char>(line.text[i + 1])));
      bool left_alp = (i > 0 && std::isalpha(static_cast<unsigned char>(line.text[i - 1])));
      bool right_alp = (i + 1 < line.text.size() && std::isalpha(static_cast<unsigned char>(line.text[i + 1])));
      if ((c == 'O' || c == 'o') && (left_dig || right_dig) && !(left_alp && right_alp)) line.text[i] = '0';
      else if (c == '0' && left_alp && right_alp) line.text[i] = 'O';
      else if ((c == 'l' || c == 'I') && left_dig && right_dig) line.text[i] = '1';
    }
    if (line.confidence >= (enhanced_features ? 0.30f : 0.35f)) {
      res.lines.push_back(std::move(line));
    }
  }

  if (total_chars == 0 || res.lines.empty()) return res;
  res.mean_confidence = static_cast<float>(total_conf / static_cast<double>(total_chars));
  float printable_ratio = static_cast<float>(printable_chars) / static_cast<float>(total_chars);
  float min_conf = enhanced_features ? 0.36f : 0.42f;
  if (res.mean_confidence < min_conf || printable_ratio < 0.7f) return res;
  std::ostringstream oss;
  for (size_t i = 0; i < res.lines.size(); ++i) {
    if (i > 0) oss << "\n";
    oss << res.lines[i].text;
  }
  res.text = oss.str();
  res.ok = !res.text.empty();
  return res;
}

// ---- Ultra-Compact Pure-C++ int8 Quantized CRNN + CTC Engine (0 B idle RAM) ----
struct CrnnGruWeights {
  std::vector<int8_t> w_ih;  // [3*H, F]
  std::vector<int8_t> w_hh;  // [3*H, H]
  std::vector<float> b_ih;   // [3*H]
  std::vector<float> b_hh;   // [3*H]
};

struct CrnnModel {
  uint32_t input_h = 0;
  uint32_t conv_out_ch = 0;
  uint32_t conv_k = 0;
  uint32_t pool_h = 1;
  uint32_t hidden_size = 0;
  uint32_t flags = 0;  // bit 0 = bidirectional, bit 1 = 2x2 maxpool, bit 2 = 2nd Conv2D layer
  uint32_t vocab_size = 0;
  float input_scale = 1.0f;
  float conv_scale = 1.0f;
  float conv2_scale = 1.0f;
  float rnn_scale = 1.0f;
  float fc_scale = 1.0f;
  std::vector<uint8_t> vocab;
  std::vector<int8_t> conv_w;   // [conv_out_ch, k, k]
  std::vector<float> conv_b;    // [conv_out_ch]
  std::vector<int8_t> conv2_w;  // [conv_out_ch, conv_out_ch, k, k] (optional, flags & 4)
  std::vector<float> conv2_b;   // [conv_out_ch]
  std::vector<CrnnGruWeights> gru_dirs;  // 1 or 2
  std::vector<int8_t> fc_w;    // [vocab_size, hidden_size * dirs]
  std::vector<float> fc_b;     // [vocab_size]

  bool bidirectional() const noexcept { return (flags & 1u) != 0; }
  bool has_maxpool2() const noexcept { return (flags & 2u) != 0; }
  bool has_conv2() const noexcept { return (flags & 4u) != 0; }
  uint32_t feat_dim() const noexcept { return conv_out_ch * pool_h; }
  uint32_t dirs() const noexcept { return bidirectional() ? 2u : 1u; }
  uint32_t proj_in() const noexcept { return hidden_size * dirs(); }
};

inline uint32_t rd_le32(const uint8_t* p) noexcept {
  return static_cast<uint32_t>(p[0]) | (static_cast<uint32_t>(p[1]) << 8) |
         (static_cast<uint32_t>(p[2]) << 16) | (static_cast<uint32_t>(p[3]) << 24);
}
inline float rd_lef32(const uint8_t* p) noexcept {
  uint32_t u = rd_le32(p);
  float f = 0.0f;
  std::memcpy(&f, &u, sizeof(float));
  return f;
}

bool parse_crnn_bytes(const uint8_t* data, size_t len, CrnnModel& out, std::string* err_out) {
  auto fail = [&](const char* msg) {
    if (err_out) *err_out = msg;
    return false;
  };
  if (!data || len < 56u || len > NativeOcr::kMaxModelBytes) {
    return fail("CRNN model size out of bounds (expected 56 B..16 MiB)");
  }
  if (std::memcmp(data, "DSOCR01\0", 8) != 0) {
    return fail("Invalid CRNN model magic (expected DSOCR01\\0)");
  }
  uint32_t version = rd_le32(data + 8);
  uint32_t input_h = rd_le32(data + 12);
  uint32_t conv_ch = rd_le32(data + 16);
  uint32_t conv_k = rd_le32(data + 20);
  uint32_t pool_h = rd_le32(data + 24);
  uint32_t hidden = rd_le32(data + 28);
  uint32_t flags = rd_le32(data + 32);
  uint32_t vocab_sz = rd_le32(data + 36);
  float in_sc = rd_lef32(data + 40);
  float cv_sc = rd_lef32(data + 44);
  float rn_sc = rd_lef32(data + 48);
  float fc_sc = rd_lef32(data + 52);

  if (version != 1u) return fail("Unsupported CRNN model version");
  if (input_h < 8u || input_h > 64u) return fail("Invalid CRNN input_h (expected 8..64)");
  if (conv_ch < 1u || conv_ch > 64u) return fail("Invalid CRNN conv_out_ch (expected 1..64)");
  if (conv_k < 1u || conv_k > 7u) return fail("Invalid CRNN conv_k (expected 1..7)");
  if (pool_h < 1u || pool_h > 8u) return fail("Invalid CRNN pool_h (expected 1..8)");
  if (hidden < 1u || hidden > 128u) return fail("Invalid CRNN hidden_size (expected 1..128)");
  if ((flags & ~7u) != 0u) return fail("Unsupported CRNN flags");
  if (vocab_sz < 2u || vocab_sz > 256u) return fail("Invalid CRNN vocab_size (expected 2..256)");
  if (!std::isfinite(in_sc) || in_sc <= 0.0f ||
      !std::isfinite(cv_sc) || cv_sc < 0.0f ||
      !std::isfinite(rn_sc) || rn_sc < 0.0f ||
      !std::isfinite(fc_sc) || fc_sc < 0.0f) {
    return fail("Invalid non-finite or negative CRNN quant scale");
  }

  uint64_t dirs = (flags & 1u) ? 2u : 1u;
  uint64_t feat = static_cast<uint64_t>(conv_ch) * pool_h;
  uint64_t proj_in = static_cast<uint64_t>(hidden) * dirs;
  uint64_t conv_w_n = static_cast<uint64_t>(conv_ch) * conv_k * conv_k;
  uint64_t conv2_w_n = (flags & 4u) ? (static_cast<uint64_t>(conv_ch) * conv_ch * conv_k * conv_k) : 0u;
  uint64_t conv2_bytes = (flags & 4u) ? (4u + conv2_w_n + conv_ch * 4u) : 0u;
  uint64_t w_ih_n = 3u * static_cast<uint64_t>(hidden) * feat;
  uint64_t w_hh_n = 3u * static_cast<uint64_t>(hidden) * hidden;
  uint64_t b_g_n = 3u * static_cast<uint64_t>(hidden);
  uint64_t fc_w_n = static_cast<uint64_t>(vocab_sz) * proj_in;

  uint64_t need = 56u + vocab_sz + conv_w_n + conv_ch * 4u + conv2_bytes +
                  dirs * (w_ih_n + w_hh_n + b_g_n * 8u) + fc_w_n + vocab_sz * 4u;
  if (need != static_cast<uint64_t>(len)) {
    return fail("CRNN model byte length mismatch (truncated or corrupt file)");
  }

  size_t off = 56u;
  auto rd_i8 = [&](std::vector<int8_t>& dst, size_t n) {
    dst.resize(n);
    if (n > 0) std::memcpy(dst.data(), data + off, n);
    off += n;
  };
  auto rd_f32 = [&](std::vector<float>& dst, size_t n) -> bool {
    dst.resize(n);
    for (size_t i = 0; i < n; ++i) {
      float v = rd_lef32(data + off);
      off += 4u;
      if (!std::isfinite(v)) return false;
      dst[i] = v;
    }
    return true;
  };

  CrnnModel m;
  m.input_h = input_h;
  m.conv_out_ch = conv_ch;
  m.conv_k = conv_k;
  m.pool_h = pool_h;
  m.hidden_size = hidden;
  m.flags = flags;
  m.vocab_size = vocab_sz;
  m.input_scale = in_sc;
  m.conv_scale = cv_sc;
  m.rnn_scale = rn_sc;
  m.fc_scale = fc_sc;
  m.vocab.assign(data + off, data + off + vocab_sz);
  off += vocab_sz;
  rd_i8(m.conv_w, static_cast<size_t>(conv_w_n));
  if (!rd_f32(m.conv_b, conv_ch)) return fail("Non-finite float in CRNN conv bias");
  if (flags & 4u) {
    m.conv2_scale = rd_lef32(data + off);
    off += 4u;
    if (!std::isfinite(m.conv2_scale) || m.conv2_scale < 0.0f) {
      return fail("Invalid non-finite or negative CRNN conv2 quant scale");
    }
    rd_i8(m.conv2_w, static_cast<size_t>(conv2_w_n));
    if (!rd_f32(m.conv2_b, conv_ch)) return fail("Non-finite float in CRNN conv2 bias");
  }
  m.gru_dirs.resize(static_cast<size_t>(dirs));
  for (uint64_t d = 0; d < dirs; ++d) {
    rd_i8(m.gru_dirs[d].w_ih, static_cast<size_t>(w_ih_n));
    rd_i8(m.gru_dirs[d].w_hh, static_cast<size_t>(w_hh_n));
    if (!rd_f32(m.gru_dirs[d].b_ih, static_cast<size_t>(b_g_n)) ||
        !rd_f32(m.gru_dirs[d].b_hh, static_cast<size_t>(b_g_n))) {
      return fail("Non-finite float in CRNN GRU bias");
    }
  }
  rd_i8(m.fc_w, static_cast<size_t>(fc_w_n));
  if (!rd_f32(m.fc_b, vocab_sz)) return fail("Non-finite float in CRNN FC bias");
  out = std::move(m);
  return true;
}

bool load_crnn_from_file(std::string_view path, CrnnModel& out, std::string* err_out) {
  std::string p(path);
  std::ifstream f(p, std::ios::binary | std::ios::ate);
  if (!f.is_open()) {
    if (err_out) *err_out = "Unable to open CRNN OCR model: " + p;
    return false;
  }
  std::streamsize sz = f.tellg();
  if (sz < 56 || static_cast<uint64_t>(sz) > NativeOcr::kMaxModelBytes) {
    if (err_out) *err_out = "CRNN OCR model file size out of bounds";
    return false;
  }
  std::vector<uint8_t> buf(static_cast<size_t>(sz));
  f.seekg(0, std::ios::beg);
  if (!f.read(reinterpret_cast<char*>(buf.data()), sz)) {
    if (err_out) *err_out = "Failed reading CRNN OCR model file";
    return false;
  }
  return parse_crnn_bytes(buf.data(), buf.size(), out, err_out);
}

inline float sigmoid_f(float x) noexcept {
  x = std::clamp(x, -20.0f, 20.0f);
  return 1.0f / (1.0f + std::exp(-x));
}

uint8_t border_median_gray(const GrayImage& img) {
  uint32_t hist[256]{};
  size_t cnt = 0;
  for (int x = 0; x < img.width; ++x) {
    ++hist[img.pixels[static_cast<size_t>(x)]];
    ++cnt;
    if (img.height > 1) {
      ++hist[img.pixels[static_cast<size_t>(img.height - 1) * img.width + x]];
      ++cnt;
    }
  }
  for (int y = 1; y + 1 < img.height; ++y) {
    ++hist[img.pixels[static_cast<size_t>(y) * img.width]];
    ++cnt;
    if (img.width > 1) {
      ++hist[img.pixels[static_cast<size_t>(y) * img.width + (img.width - 1)]];
      ++cnt;
    }
  }
  size_t target = cnt / 2u;
  size_t acc = 0;
  for (int v = 0; v < 256; ++v) {
    acc += hist[v];
    if (acc > target) return static_cast<uint8_t>(v);
  }
  return 255;
}

bool has_coherent_low_contrast_ink(const GrayImage& img) {
  const int w = img.width, h = img.height;
  if (w < 6 || h < 6) return false;
  uint8_t mn = 255, mx = 0;
  for (uint8_t p : img.pixels) {
    if (p < mn) mn = p;
    if (p > mx) mx = p;
  }
  if (mx - mn < 8) return false;

  // Integral image for local 25x25 background mean (suppresses smooth shadow ramps).
  const int iw = w + 1;
  std::vector<double> sat(static_cast<size_t>(iw) * (h + 1), 0.0);
  for (int y = 0; y < h; ++y) {
    double rs = 0.0;
    for (int x = 0; x < w; ++x) {
      rs += img.pixels[static_cast<size_t>(y) * w + x];
      size_t idx = static_cast<size_t>(y + 1) * iw + (x + 1);
      sat[idx] = sat[idx - iw] + rs;
    }
  }
  // Estimate high-frequency noise from |p - smooth3| so Gaussian noise scales the threshold.
  double hf_sq = 0.0;
  size_t n_int = 0;
  for (int y = 1; y + 1 < h; ++y) {
    for (int x = 1; x + 1 < w; ++x) {
      int s = 0;
      for (int dy = -1; dy <= 1; ++dy) {
        const uint8_t* row = img.pixels.data() + static_cast<size_t>(y + dy) * w + x;
        s += row[-1] + row[0] + row[1];
      }
      float sm = static_cast<float>(s) / 9.0f;
      float d = static_cast<float>(img.pixels[static_cast<size_t>(y) * w + x]) - sm;
      hf_sq += static_cast<double>(d) * d;
      ++n_int;
    }
  }
  if (n_int == 0) return false;
  float hf_sd = static_cast<float>(std::sqrt(hf_sq / static_cast<double>(n_int)));
  float thr = std::max(5.5f, 3.0f * (hf_sd * 0.45f));
  constexpr int kRad = 12;
  size_t coherent = 0;
  for (int y = 1; y + 1 < h; ++y) {
    int y0 = std::max(0, y - kRad), y1 = std::min(h - 1, y + kRad);
    for (int x = 1; x + 1 < w; ++x) {
      int s = 0;
      for (int dy = -1; dy <= 1; ++dy) {
        const uint8_t* row = img.pixels.data() + static_cast<size_t>(y + dy) * w + x;
        s += row[-1] + row[0] + row[1];
      }
      float sm = static_cast<float>(s) / 9.0f;
      int x0 = std::max(0, x - kRad), x1 = std::min(w - 1, x + kRad);
      double area = static_cast<double>((x1 - x0 + 1) * (y1 - y0 + 1));
      double lsum = sat[static_cast<size_t>(y1 + 1) * iw + (x1 + 1)] -
                    sat[static_cast<size_t>(y0) * iw + (x1 + 1)] -
                    sat[static_cast<size_t>(y1 + 1) * iw + x0] +
                    sat[static_cast<size_t>(y0) * iw + x0];
      float lbg = static_cast<float>(lsum / area);
      if (std::fabs(sm - lbg) >= thr) {
        if (++coherent >= 16u) return true;
      }
    }
  }
  return false;
}

bool looks_like_implausible_ocr(std::string_view s) {
  size_t i = 0;
  while (i < s.size()) {
    while (i < s.size() && std::isspace(static_cast<unsigned char>(s[i]))) ++i;
    size_t start = i;
    while (i < s.size() && !std::isspace(static_cast<unsigned char>(s[i]))) ++i;
    std::string_view tok = s.substr(start, i - start);
    if (tok.size() < 2) continue;
    bool has_alpha = false, has_lower = false, has_digit = false, has_junk = false;
    bool lower_to_digit = false;
    for (size_t k = 0; k < tok.size(); ++k) {
      unsigned char c = static_cast<unsigned char>(tok[k]);
      if (std::isalpha(c)) {
        has_alpha = true;
        if (std::islower(c)) has_lower = true;
      } else if (std::isdigit(c)) {
        has_digit = true;
        if (k > 0 && std::islower(static_cast<unsigned char>(tok[k - 1])) &&
            k + 1 < tok.size() && std::isalpha(static_cast<unsigned char>(tok[k + 1]))) {
          lower_to_digit = true;
        }
      } else if (c == '[' || c == ']' || c == '{' || c == '}' || c == '|' ||
                 c == '~' || c == '\\' || c == '^' || c == '`') {
        has_junk = true;
      }
    }
    if (has_alpha && (has_junk || (has_lower && has_digit && lower_to_digit))) return true;
  }
  return false;
}

OcrLine run_crnn_on_strip(const CrnnModel& m, const GrayImage& img,
                          int sx0, int sy0, int sx1, int sy1, bool invert_ink,
                          bool shadow_norm) {
  OcrLine line;
  line.x = sx0;
  line.y = sy0;
  line.w = std::max(1, sx1 - sx0 + 1);
  line.h = std::max(1, sy1 - sy0 + 1);
  const int ih = static_cast<int>(m.input_h);
  const int iw = std::clamp(
      static_cast<int>(std::lround(static_cast<double>(line.w) * ih / std::max(1, line.h))),
      4, 512);
  std::vector<float> inp(static_cast<size_t>(ih) * iw, 0.0f);
  for (int y = 0; y < ih; ++y) {
    float fy = sy0 + (y + 0.5f) * static_cast<float>(line.h) / ih - 0.5f;
    fy = std::clamp(fy, static_cast<float>(sy0), static_cast<float>(sy1));
    int iy0 = static_cast<int>(fy), iy1 = std::min(sy1, iy0 + 1);
    float wy = fy - iy0;
    for (int x = 0; x < iw; ++x) {
      float fx = sx0 + (x + 0.5f) * static_cast<float>(line.w) / iw - 0.5f;
      fx = std::clamp(fx, static_cast<float>(sx0), static_cast<float>(sx1));
      int ix0 = static_cast<int>(fx), ix1 = std::min(sx1, ix0 + 1);
      float wx = fx - ix0;
      auto px = [&](int px_x, int px_y) -> float {
        return img.pixels[static_cast<size_t>(px_y) * img.width + px_x] / 255.0f;
      };
      float top = px(ix0, iy0) + (px(ix1, iy0) - px(ix0, iy0)) * wx;
      float bot = px(ix0, iy1) + (px(ix1, iy1) - px(ix0, iy1)) * wx;
      float v = top + (bot - top) * wy;
      inp[static_cast<size_t>(y) * iw + x] = invert_ink ? v : (1.0f - v);
    }
  }
  // Optional column background flattening for uneven shadow ramps.
  if (shadow_norm && iw >= 8 && ih >= 8) {
    std::vector<float> col_bg(iw, 0.0f);
    std::vector<float> col_vals(ih, 0.0f);
    for (int x = 0; x < iw; ++x) {
      for (int y = 0; y < ih; ++y) col_vals[y] = inp[static_cast<size_t>(y) * iw + x];
      std::sort(col_vals.begin(), col_vals.end());
      col_bg[x] = col_vals[ih / 10];  // 10th percentile ink = local paper background
    }
    std::vector<float> sm_bg(iw, 0.0f);
    for (int x = 0; x < iw; ++x) {
      int x0 = std::max(0, x - 6), x1 = std::min(iw - 1, x + 6);
      float s = 0.0f;
      for (int k = x0; k <= x1; ++k) s += col_bg[k];
      sm_bg[x] = s / static_cast<float>(x1 - x0 + 1);
    }
    for (int y = 0; y < ih; ++y) {
      for (int x = 0; x < iw; ++x) {
        float bg = sm_bg[x];
        float denom = std::max(0.15f, 1.0f - bg);
        float& iv = inp[static_cast<size_t>(y) * iw + x];
        iv = std::clamp((iv - bg) / denom, 0.0f, 1.0f);
      }
    }
  }
  // Robust percentile contrast stretch (ignores localized dark specks so faint ink stretches cleanly).
  uint32_t hist[256]{};
  for (float iv : inp) {
    int b = std::clamp(static_cast<int>(std::lround(iv * 255.0f)), 0, 255);
    ++hist[b];
  }
  auto pct = [&](double q) -> float {
    size_t target = static_cast<size_t>(std::floor(q * static_cast<double>(inp.size())));
    size_t acc = 0;
    for (int b = 0; b < 256; ++b) {
      acc += hist[b];
      if (acc > target) return static_cast<float>(b) / 255.0f;
    }
    return 1.0f;
  };
  float p02 = pct(0.02);
  float p99 = pct(0.99);
  float rspan = p99 - p02;
  if (rspan >= 0.03f && rspan < 0.45f) {
    float inv_span = 1.0f / rspan;
    for (float& iv : inp) iv = std::clamp((iv - p02) * inv_span, 0.0f, 1.0f) * m.input_scale;
  } else {
    for (float& iv : inp) iv *= m.input_scale;
  }

  // 1) Conv2D (1 -> conv_out_ch, k=conv_k, pad=conv_k/2) + ReLU
  const int C = static_cast<int>(m.conv_out_ch);
  const int K = static_cast<int>(m.conv_k);
  const int pad = K / 2;
  std::vector<float> conv_out(static_cast<size_t>(C) * ih * iw, 0.0f);
  for (int c = 0; c < C; ++c) {
    const int8_t* kw = m.conv_w.data() + static_cast<size_t>(c) * K * K;
    const float b = m.conv_b[c];
    float* dst = conv_out.data() + static_cast<size_t>(c) * ih * iw;
    for (int y = 0; y < ih; ++y) {
      for (int x = 0; x < iw; ++x) {
        float acc = 0.0f;
        for (int ky = 0; ky < K; ++ky) {
          int iy = y + ky - pad;
          if (iy < 0 || iy >= ih) continue;
          for (int kx = 0; kx < K; ++kx) {
            int ix = x + kx - pad;
            if (ix < 0 || ix >= iw) continue;
            acc += inp[static_cast<size_t>(iy) * iw + ix] * static_cast<float>(kw[ky * K + kx]);
          }
        }
        float v = acc * m.conv_scale + b;
        dst[static_cast<size_t>(y) * iw + x] = v > 0.0f ? v : 0.0f;
      }
    }
  }

  // 2) Optional 2x2 MaxPool
  int ph = ih, pw = iw;
  const float* feat_src = conv_out.data();
  std::vector<float> pooled;
  if (m.has_maxpool2() && ih >= 2 && iw >= 2) {
    ph = ih / 2;
    pw = iw / 2;
    pooled.assign(static_cast<size_t>(C) * ph * pw, 0.0f);
    for (int c = 0; c < C; ++c) {
      const float* src = conv_out.data() + static_cast<size_t>(c) * ih * iw;
      float* dst = pooled.data() + static_cast<size_t>(c) * ph * pw;
      for (int y = 0; y < ph; ++y) {
        for (int x = 0; x < pw; ++x) {
          float mx = src[static_cast<size_t>(y * 2) * iw + x * 2];
          mx = std::max(mx, src[static_cast<size_t>(y * 2) * iw + x * 2 + 1]);
          mx = std::max(mx, src[static_cast<size_t>(y * 2 + 1) * iw + x * 2]);
          mx = std::max(mx, src[static_cast<size_t>(y * 2 + 1) * iw + x * 2 + 1]);
          dst[static_cast<size_t>(y) * pw + x] = mx;
        }
      }
    }
    feat_src = pooled.data();
  }

  // 2b) Optional 2nd Conv2D (conv_out_ch -> conv_out_ch, k=conv_k, pad=conv_k/2) + ReLU (flags & 4)
  std::vector<float> conv2_out;
  if (m.has_conv2()) {
    conv2_out.assign(static_cast<size_t>(C) * ph * pw, 0.0f);
    const int k2 = K * K;
    for (int oc = 0; oc < C; ++oc) {
      const int8_t* kw_base = m.conv2_w.data() + static_cast<size_t>(oc) * C * k2;
      const float b = m.conv2_b[oc];
      float* dst = conv2_out.data() + static_cast<size_t>(oc) * ph * pw;
      for (int y = 0; y < ph; ++y) {
        for (int x = 0; x < pw; ++x) {
          float acc = 0.0f;
          for (int ic = 0; ic < C; ++ic) {
            const float* src_ic = feat_src + static_cast<size_t>(ic) * ph * pw;
            const int8_t* kw = kw_base + static_cast<size_t>(ic) * k2;
            for (int ky = 0; ky < K; ++ky) {
              int iy = y + ky - pad;
              if (iy < 0 || iy >= ph) continue;
              const float* srow = src_ic + static_cast<size_t>(iy) * pw;
              for (int kx = 0; kx < K; ++kx) {
                int ix = x + kx - pad;
                if (ix < 0 || ix >= pw) continue;
                acc += srow[ix] * static_cast<float>(kw[ky * K + kx]);
              }
            }
          }
          float v = acc * m.conv2_scale + b;
          dst[static_cast<size_t>(y) * pw + x] = v > 0.0f ? v : 0.0f;
        }
      }
    }
    feat_src = conv2_out.data();
  }

  // 3) Adaptive vertical band pooling -> [T=pw, F=C*pool_h]
  const int T = pw;
  const int PB = static_cast<int>(m.pool_h);
  const int F = static_cast<int>(m.feat_dim());
  std::vector<float> seq(static_cast<size_t>(T) * F, 0.0f);
  for (int t = 0; t < T; ++t) {
    float* ft = seq.data() + static_cast<size_t>(t) * F;
    for (int b = 0; b < PB; ++b) {
      int ry0 = (b * ph) / PB;
      int ry1 = std::max(ry0 + 1, ((b + 1) * ph) / PB);
      ry1 = std::min(ry1, ph);
      if (ry0 >= ph) continue;
      float inv_cnt = 1.0f / static_cast<float>(ry1 - ry0);
      for (int c = 0; c < C; ++c) {
        const float* chp = feat_src + static_cast<size_t>(c) * ph * pw;
        float sum = 0.0f;
        for (int y = ry0; y < ry1; ++y) sum += chp[static_cast<size_t>(y) * pw + t];
        ft[b * C + c] = sum * inv_cnt;
      }
    }
  }

  // 4) Quantized int8 GRU (1 or 2 directions)
  const int H = static_cast<int>(m.hidden_size);
  const int dirs = static_cast<int>(m.dirs());
  const int P = H * dirs;
  std::vector<float> h_all(static_cast<size_t>(T) * P, 0.0f);
  std::vector<float> h_prev(H, 0.0f), g_ih(3 * H, 0.0f), g_hh(3 * H, 0.0f);
  for (int d = 0; d < dirs; ++d) {
    const auto& gw = m.gru_dirs[d];
    std::fill(h_prev.begin(), h_prev.end(), 0.0f);
    for (int step = 0; step < T; ++step) {
      int t = (d == 0) ? step : (T - 1 - step);
      const float* xt = seq.data() + static_cast<size_t>(t) * F;
      for (int g = 0; g < 3 * H; ++g) {
        const int8_t* wi = gw.w_ih.data() + static_cast<size_t>(g) * F;
        float acc_i = 0.0f;
        for (int j = 0; j < F; ++j) acc_i += static_cast<float>(wi[j]) * xt[j];
        g_ih[g] = acc_i * m.rnn_scale + gw.b_ih[g];
        const int8_t* wh = gw.w_hh.data() + static_cast<size_t>(g) * H;
        float acc_h = 0.0f;
        for (int j = 0; j < H; ++j) acc_h += static_cast<float>(wh[j]) * h_prev[j];
        g_hh[g] = acc_h * m.rnn_scale + gw.b_hh[g];
      }
      float* h_out = h_all.data() + static_cast<size_t>(t) * P + d * H;
      for (int i = 0; i < H; ++i) {
        float r = sigmoid_f(g_ih[i] + g_hh[i]);
        float z = sigmoid_f(g_ih[H + i] + g_hh[H + i]);
        float n = std::tanh(g_ih[2 * H + i] + r * g_hh[2 * H + i]);
        float hv = (1.0f - z) * n + z * h_prev[i];
        h_out[i] = hv;
        h_prev[i] = hv;
      }
    }
  }

  // 5) Linear projection + Softmax + Greedy CTC decode
  const int V = static_cast<int>(m.vocab_size);
  std::vector<float> logits(V, 0.0f);
  int prev_cls = 0;
  double prob_sum = 0.0;
  size_t emitted = 0;
  for (int t = 0; t < T; ++t) {
    const float* ht = h_all.data() + static_cast<size_t>(t) * P;
    float max_l = -1e30f;
    int best_c = 0;
    for (int v = 0; v < V; ++v) {
      const int8_t* fw = m.fc_w.data() + static_cast<size_t>(v) * P;
      float acc = 0.0f;
      for (int j = 0; j < P; ++j) acc += static_cast<float>(fw[j]) * ht[j];
      float lv = acc * m.fc_scale + m.fc_b[v];
      logits[v] = lv;
      if (lv > max_l) { max_l = lv; best_c = v; }
    }
    double denom = 0.0;
    for (int v = 0; v < V; ++v) denom += std::exp(static_cast<double>(logits[v] - max_l));
    float best_p = denom > 0.0 ? static_cast<float>(1.0 / denom) : 0.0f;
    if (best_c != 0 && best_c != prev_cls) {
      uint8_t ch = m.vocab[best_c];
      if (ch >= 0x20 && ch < 0x7F) {
        line.text.push_back(static_cast<char>(ch));
        prob_sum += best_p;
        ++emitted;
      }
    }
    prev_cls = best_c;
  }
  if (emitted > 0) line.confidence = static_cast<float>(prob_sum / static_cast<double>(emitted));
  return line;
}

OcrResult run_crnn_model(const CrnnModel& m, const GrayImage& img) {
  OcrResult res;
  if (img.empty() || img.width < 4 || img.height < 4) return res;
  const int w = img.width, h = img.height;
  const size_t npix = img.pixels.size();
  double bsum = 0.0;
  for (uint8_t p : img.pixels) bsum += p;
  float mean_b = static_cast<float>(bsum / static_cast<double>(npix));
  res.mean_brightness = mean_b;

  uint8_t bmed = border_median_gray(img);
  uint8_t thr = otsu_threshold(img);
  size_t below = 0;
  for (uint8_t p : img.pixels) if (p < thr) ++below;
  bool invert_ink = false;
  if (below * 100u > npix * 65u) {
    invert_ink = true;
  } else if (below * 100u < npix * 35u) {
    invert_ink = false;
  } else {
    invert_ink = (bmed < 128);
  }
  const uint8_t bg_ref = (below * 100u > npix * 65u || below * 100u < npix * 35u)
                             ? (invert_ink ? static_cast<uint8_t>(std::min<int>(bmed, thr / 2))
                                           : static_cast<uint8_t>(std::max<int>(bmed, (thr + 255) / 2)))
                             : bmed;

  const float illum_sd = tile_illumination_variance(img);
  const bool shadow_norm = (illum_sd >= 18.0f);

  // Build foreground mask for horizontal line-band splitting (handles shadows & faint ink + specks).
  std::vector<uint8_t> band_fg(npix, 0);
  size_t fg_cnt = 0;
  if (shadow_norm) {
    GrayImage pol;
    pol.width = w;
    pol.height = h;
    pol.pixels.resize(npix);
    for (size_t i = 0; i < npix; ++i) pol.pixels[i] = invert_ink ? static_cast<uint8_t>(255 - img.pixels[i]) : img.pixels[i];
    band_fg = sauvola_binarize(pol, 25, 0.18f, 128.0f);
    for (uint8_t b : band_fg) fg_cnt += b;
  } else {
    for (size_t i = 0; i < npix; ++i) {
      uint8_t px = img.pixels[i];
      if (invert_ink ? (px > thr) : (px < thr)) { band_fg[i] = 1; ++fg_cnt; }
    }
    // If Otsu only caught a tiny speck while faint low-contrast ink exists, re-threshold via robust p99 ink.
    uint32_t ihist[256]{};
    for (uint8_t p : img.pixels) {
      int iv = invert_ink ? (p > bg_ref ? (p - bg_ref) : 0) : (bg_ref > p ? (bg_ref - p) : 0);
      ++ihist[std::clamp(iv, 0, 255)];
    }
    size_t p99_t = static_cast<size_t>(std::floor(0.99 * static_cast<double>(npix)));
    size_t acc = 0;
    int p99_ink = 0;
    for (int v = 0; v < 256; ++v) {
      acc += ihist[v];
      if (acc > p99_t) { p99_ink = v; break; }
    }
    if (p99_ink >= 6 && (fg_cnt < 5 || fg_cnt * 200u < npix)) {
      int fthr = std::max(5, static_cast<int>(std::lround(p99_ink * 0.45f)));
      band_fg.assign(npix, 0);
      fg_cnt = 0;
      for (size_t i = 0; i < npix; ++i) {
        int iv = invert_ink ? (static_cast<int>(img.pixels[i]) - bg_ref) : (static_cast<int>(bg_ref) - img.pixels[i]);
        if (iv >= fthr) { band_fg[i] = 1; ++fg_cnt; }
      }
    } else if (p99_ink >= 6 && p99_ink <= 115) {
      // Also capture faint ink bands when a small dark speck pulled global Otsu way down.
      int fthr = std::max(5, static_cast<int>(std::lround(p99_ink * 0.45f)));
      size_t faint_cnt = 0;
      for (size_t i = 0; i < npix; ++i) {
        int iv = invert_ink ? (static_cast<int>(img.pixels[i]) - bg_ref) : (static_cast<int>(bg_ref) - img.pixels[i]);
        if (iv >= fthr) ++faint_cnt;
      }
      if (faint_cnt > fg_cnt * 3u && faint_cnt * 2u < npix) {
        band_fg.assign(npix, 0);
        fg_cnt = faint_cnt;
        for (size_t i = 0; i < npix; ++i) {
          int iv = invert_ink ? (static_cast<int>(img.pixels[i]) - bg_ref) : (static_cast<int>(bg_ref) - img.pixels[i]);
          if (iv >= fthr) band_fg[i] = 1;
        }
      }
    }
  }

  // Detect horizontal line bands (ignore tiny speck-only bands when real text bands exist).
  struct RawBand { int y0, y1, ink; };
  std::vector<RawBand> raw_bands;
  int start = -1, gap = 0, band_ink = 0;
  for (int y = 0; y < h; ++y) {
    int ink = 0;
    for (int x = 0; x < w; ++x) ink += band_fg[static_cast<size_t>(y) * w + x];
    if (ink > 0) {
      if (start < 0) { start = y; band_ink = 0; }
      band_ink += ink;
      gap = 0;
    } else if (start >= 0) {
      if (++gap >= 3) {
        int end = y - gap;
        if (end - start + 1 >= 4) raw_bands.push_back({std::max(0, start - 1), std::min(h - 1, end + 1), band_ink});
        start = -1;
        gap = 0;
        band_ink = 0;
      }
    }
  }
  if (start >= 0 && h - start >= 4) raw_bands.push_back({std::max(0, start - 1), h - 1, band_ink});
  int max_band_ink = 0;
  for (const auto& rb : raw_bands) max_band_ink = std::max(max_band_ink, rb.ink);
  std::vector<std::pair<int, int>> bands;
  for (const auto& rb : raw_bands) {
    if (max_band_ink >= 60 && (rb.y1 - rb.y0 + 1) < 10 && rb.ink * 8 < max_band_ink) continue;
    bands.emplace_back(rb.y0, rb.y1);
  }
  if (bands.empty()) bands.emplace_back(0, h - 1);

  double conf_acc = 0.0;
  size_t char_acc = 0;
  std::ostringstream oss;
  for (const auto& [y0, y1] : bands) {
    OcrLine ln = run_crnn_on_strip(m, img, 0, y0, w - 1, y1, invert_ink, shadow_norm);
    if (!ln.text.empty()) {
      if (!oss.str().empty()) oss << "\n";
      oss << ln.text;
      conf_acc += static_cast<double>(ln.confidence) * ln.text.size();
      char_acc += ln.text.size();
      res.lines.push_back(std::move(ln));
    }
  }
  res.text = oss.str();
  res.neural_used = true;
  if (char_acc > 0) {
    res.mean_confidence = static_cast<float>(conf_acc / static_cast<double>(char_acc));
    res.ok = !res.text.empty();
  }
  return res;
}

std::mutex& ocr_model_mu() {
  static std::mutex m;
  return m;
}
std::string& ocr_default_path() {
  static std::string p;
  return p;
}
std::string& ocr_cached_path() {
  static std::string p;
  return p;
}
std::shared_ptr<const CrnnModel>& ocr_cached_model() {
  static std::shared_ptr<const CrnnModel> mdl;
  return mdl;
}
size_t& ocr_cached_bytes() {
  static size_t b = 0;
  return b;
}
std::shared_ptr<const CrnnModel>& ocr_batch_bundled_model() {
  static std::shared_ptr<const CrnnModel> mdl;
  return mdl;
}
size_t& ocr_batch_bundled_bytes() {
  static size_t b = 0;
  return b;
}
int& ocr_batch_depth() {
  static int d = 0;
  return d;
}
std::atomic<uint64_t>& ocr_load_counter() {
  static std::atomic<uint64_t> c{0};
  return c;
}

size_t estimate_crnn_bytes(const CrnnModel& m) noexcept {
  size_t sz = m.vocab.size() + m.conv_w.size() + m.conv_b.size() * 4u +
              m.conv2_w.size() + m.conv2_b.size() * 4u +
              m.fc_w.size() + m.fc_b.size() * 4u;
  for (const auto& g : m.gru_dirs) {
    sz += g.w_ih.size() + g.w_hh.size() + (g.b_ih.size() + g.b_hh.size()) * 4u;
  }
  return sz;
}

std::string get_explicit_crnn_model_path() {
  std::lock_guard<std::mutex> lk(ocr_model_mu());
  if (!ocr_default_path().empty()) return ocr_default_path();
  if (const char* env = std::getenv("DOMSCAPE_OCR_MODEL"); env && *env != '\0') {
    return std::string(env);
  }
  return {};
}

std::string find_bundled_crnn_model_path() {
  char buf[4096];
#ifdef __APPLE__
  uint32_t len = sizeof(buf);
  if (_NSGetExecutablePath(buf, &len) != 0) return {};
  char resolved[PATH_MAX];
  if (!::realpath(buf, resolved)) return {};
  std::string exe(resolved);
#else
  ssize_t n = ::readlink("/proc/self/exe", buf, sizeof(buf) - 1);
  if (n <= 0) return {};
  buf[n] = '\0';
  std::string exe(buf, static_cast<size_t>(n));
#endif
  size_t sl = exe.rfind('/');
  if (sl == std::string::npos) return {};
  std::string dir = exe.substr(0, sl);
  const std::string candidates[3] = {
      dir + "/../models/dsocr01_cursive.bin",
      dir + "/models/dsocr01_cursive.bin",
      dir + "/../share/domscape/models/dsocr01_cursive.bin",
  };
  for (const auto& c : candidates) {
    std::ifstream f(c, std::ios::binary);
    if (f.is_open()) return c;
  }
  return {};
}

std::shared_ptr<const CrnnModel> load_cached_crnn_model(const std::string& path) {
  std::lock_guard<std::mutex> lk(ocr_model_mu());
  if (path.empty()) {
    ocr_cached_model().reset();
    ocr_cached_path().clear();
    ocr_cached_bytes() = 0;
    return nullptr;
  }
  if (ocr_cached_model() && ocr_cached_path() == path) return ocr_cached_model();
  auto mdl = std::make_shared<CrnnModel>();
  if (!load_crnn_from_file(path, *mdl, nullptr)) {
    ocr_cached_model().reset();
    ocr_cached_path().clear();
    ocr_cached_bytes() = 0;
    return nullptr;
  }
  ocr_load_counter().fetch_add(1, std::memory_order_relaxed);
  ocr_cached_path() = path;
  ocr_cached_bytes() = estimate_crnn_bytes(*mdl);
  ocr_cached_model() = mdl;
  return mdl;
}

std::shared_ptr<const CrnnModel> load_bundled_crnn_ephemeral() {
  std::lock_guard<std::mutex> lk(ocr_model_mu());
  if (ocr_batch_depth() > 0 && ocr_batch_bundled_model()) {
    return ocr_batch_bundled_model();
  }
  std::string path = find_bundled_crnn_model_path();
  if (path.empty()) return nullptr;
  auto mdl = std::make_shared<CrnnModel>();
  if (!load_crnn_from_file(path, *mdl, nullptr)) return nullptr;
  ocr_load_counter().fetch_add(1, std::memory_order_relaxed);
  if (ocr_batch_depth() > 0) {
    ocr_batch_bundled_bytes() = estimate_crnn_bytes(*mdl);
    ocr_batch_bundled_model() = mdl;
  }
  return mdl;
}

// Crops outer solid dark scanner-frame borders surrounding a substantially brighter interior page.
// Leaves light-on-dark text images (e.g. bg=105 or white-on-black) completely untouched.
GrayImage crop_scanner_border(const GrayImage& img, int& out_dx, int& out_dy) {
  out_dx = 0;
  out_dy = 0;
  const int w = img.width;
  const int h = img.height;
  if (img.empty() || w < 16 || h < 16) return img;

  const uint8_t edge_med = border_median_gray(img);
  if (edge_med > 95) return img;
  const int dark_thr = std::clamp(static_cast<int>(edge_med) + 45, 55, 110);

  auto row_dark_frac = [&](int y, int x0, int x1) -> float {
    int cnt = 0;
    int len = x1 - x0 + 1;
    if (len <= 0) return 0.0f;
    const uint8_t* row = img.pixels.data() + static_cast<size_t>(y) * w;
    for (int x = x0; x <= x1; ++x) {
      if (row[x] <= dark_thr) ++cnt;
    }
    return static_cast<float>(cnt) / static_cast<float>(len);
  };
  auto col_dark_frac = [&](int x, int y0, int y1) -> float {
    int cnt = 0;
    int len = y1 - y0 + 1;
    if (len <= 0) return 0.0f;
    for (int y = y0; y <= y1; ++y) {
      if (img.pixels[static_cast<size_t>(y) * w + x] <= dark_thr) ++cnt;
    }
    return static_cast<float>(cnt) / static_cast<float>(len);
  };

  // Require at least 3 of the 4 outer perimeter edges to be predominantly dark (scanner frame).
  const bool dark_top = row_dark_frac(0, 0, w - 1) >= 0.80f;
  const bool dark_bot = row_dark_frac(h - 1, 0, w - 1) >= 0.80f;
  const bool dark_left = col_dark_frac(0, 0, h - 1) >= 0.80f;
  const bool dark_right = col_dark_frac(w - 1, 0, h - 1) >= 0.80f;
  const int dark_edges = (dark_top ? 1 : 0) + (dark_bot ? 1 : 0) +
                         (dark_left ? 1 : 0) + (dark_right ? 1 : 0);
  if (dark_edges < 3) {
    return img;
  }

  const int max_ty = std::min(h / 3, h - 8);
  const int max_tx = std::min(w / 3, w - 8);
  int y0 = 0;
  if (dark_top) {
    while (y0 < max_ty && row_dark_frac(y0, 0, w - 1) >= 0.78f) ++y0;
  }
  int y1 = h - 1;
  if (dark_bot) {
    while ((h - 1 - y1) < max_ty && y1 > y0 + 7 && row_dark_frac(y1, 0, w - 1) >= 0.78f) --y1;
  }
  int x0 = 0;
  if (dark_left) {
    while (x0 < max_tx && col_dark_frac(x0, y0, y1) >= 0.78f) ++x0;
  }
  int x1 = w - 1;
  if (dark_right) {
    while ((w - 1 - x1) < max_tx && x1 > x0 + 7 && col_dark_frac(x1, y0, y1) >= 0.78f) --x1;
  }

  const int iw = x1 - x0 + 1;
  const int ih = y1 - y0 + 1;
  if (iw < 8 || ih < 8 || static_cast<size_t>(iw) * ih * 4u < static_cast<size_t>(w) * h) {
    return img;
  }
  if (x0 == 0 && y0 == 0 && x1 == w - 1 && y1 == h - 1) return img;

  // Verify interior median brightness is genuinely bright paper, not dark/inverted content.
  uint32_t hist[256]{};
  for (int y = y0; y <= y1; ++y) {
    const uint8_t* row = img.pixels.data() + static_cast<size_t>(y) * w;
    for (int x = x0; x <= x1; ++x) ++hist[row[x]];
  }
  size_t mid = (static_cast<size_t>(iw) * ih) / 2u;
  size_t acc = 0;
  int int_med = 0;
  for (int v = 0; v < 256; ++v) {
    acc += hist[v];
    if (acc > mid) { int_med = v; break; }
  }
  if (int_med < 128 || int_med < static_cast<int>(edge_med) + 60) return img;

  // Shave at most 1 anti-aliased transition pixel per side if still dominated by border tone.
  const int aa_thr = std::min(165, int_med - 40);
  auto row_aa = [&](int y) -> bool {
    int c = 0;
    const uint8_t* r = img.pixels.data() + static_cast<size_t>(y) * w;
    for (int x = x0; x <= x1; ++x) if (r[x] <= aa_thr) ++c;
    return c * 10 >= (x1 - x0 + 1) * 9;
  };
  auto col_aa = [&](int x) -> bool {
    int c = 0;
    for (int y = y0; y <= y1; ++y) if (img.pixels[static_cast<size_t>(y) * w + x] <= aa_thr) ++c;
    return c * 10 >= (y1 - y0 + 1) * 9;
  };
  if (dark_top && y1 - y0 >= 16 && row_aa(y0)) ++y0;
  if (dark_bot && y1 - y0 >= 16 && row_aa(y1)) --y1;
  if (dark_left && x1 - x0 >= 16 && col_aa(x0)) ++x0;
  if (dark_right && x1 - x0 >= 16 && col_aa(x1)) --x1;

  const int cw = x1 - x0 + 1;
  const int ch = y1 - y0 + 1;
  if (cw < 8 || ch < 8) return img;
  GrayImage out;
  out.width = cw;
  out.height = ch;
  out.pixels.resize(static_cast<size_t>(cw) * static_cast<size_t>(ch));
  for (int y = 0; y < ch; ++y) {
    std::memcpy(out.pixels.data() + static_cast<size_t>(y) * cw,
                img.pixels.data() + static_cast<size_t>(y0 + y) * w + x0,
                static_cast<size_t>(cw));
  }
  out_dx = x0;
  out_dy = y0;
  return out;
}

OcrResult recognize_core(const GrayImage& img) {
  OcrResult res;
  if (img.empty() || img.width < 4 || img.height < 5) return res;
  const int w = img.width;
  const int h = img.height;

  double bsum = 0.0;
  size_t edges = 0;
  for (int y = 0; y < h; ++y) {
    for (int x = 0; x < w; ++x) {
      uint8_t p = img.pixels[static_cast<size_t>(y) * w + x];
      bsum += p;
      if (x + 1 < w && y + 1 < h) {
        int gx = std::abs(static_cast<int>(img.pixels[static_cast<size_t>(y) * w + x + 1]) - p);
        int gy = std::abs(static_cast<int>(img.pixels[static_cast<size_t>(y + 1) * w + x]) - p);
        if (gx + gy > 40) ++edges;
      }
    }
  }
  float mean_b = static_cast<float>(bsum / static_cast<double>(img.pixels.size()));
  float edge_d = static_cast<float>(static_cast<double>(edges) / static_cast<double>(img.pixels.size()));

  uint8_t thr = otsu_threshold(img);
  std::vector<uint8_t> fg(static_cast<size_t>(w) * static_cast<size_t>(h), 0);
  size_t fg_cnt = 0;
  for (size_t i = 0; i < img.pixels.size(); ++i) {
    if (img.pixels[i] < thr) { fg[i] = 1; ++fg_cnt; }
  }
  if (fg_cnt > (img.pixels.size() * 65u) / 100u) {
    fg_cnt = 0;
    for (size_t i = 0; i < fg.size(); ++i) { fg[i] = fg[i] ? 0 : 1; fg_cnt += fg[i]; }
  }

  int h_rules = 0, v_rules = 0;
  bool in_hr = false;
  for (int y = 0; y < h; ++y) {
    int rc = 0;
    for (int x = 0; x < w; ++x) rc += fg[static_cast<size_t>(y) * w + x];
    bool is_r = (rc * 100 > w * 60);
    if (is_r && !in_hr) ++h_rules;
    in_hr = is_r;
  }
  bool in_vr = false;
  for (int x = 0; x < w; ++x) {
    int cc = 0;
    for (int y = 0; y < h; ++y) cc += fg[static_cast<size_t>(y) * w + x];
    bool is_r = (cc * 100 > h * 60);
    if (is_r && !in_vr) ++v_rules;
    in_vr = is_r;
  }

  res.mean_brightness = mean_b;
  res.edge_density = edge_d;
  res.h_rules = h_rules;
  res.v_rules = v_rules;

  // Tier 1: Fast Clean Otsu Pass (zero overhead on clean digital PDFs/PNGs).
  if (fg_cnt >= 5) {
    res = run_ocr_on_binary(fg, w, h, mean_b, edge_d, h_rules, v_rules, false);
  }
  const std::string explicit_path = get_explicit_crnn_model_path();
  auto active_nn = explicit_path.empty() ? nullptr : load_cached_crnn_model(explicit_path);
  const bool explicit_nn = (active_nn != nullptr);
  const bool allow_bundled_nn = explicit_path.empty();
  float illum_sd = tile_illumination_variance(img);
  if (!explicit_nn && res.ok && res.mean_confidence >= 0.62f && illum_sd < 28.0f &&
      !looks_like_implausible_ocr(res.text)) {
    return res;
  }

  // Tier 2: Enhanced Pass (Sauvola adaptive threshold + deskew + curved dewarp + deshear).
  // Avoid unconditional median_3x3 on clean shadow gradients (it erodes 2px diagonal strokes like V/2/Z).
  std::vector<uint8_t> afg_raw = sauvola_binarize(img, 25, 0.18f, 128.0f);
  size_t afg_cnt = 0;
  for (uint8_t b : afg_raw) afg_cnt += b;
  if (afg_cnt < 5) {
    if (fg_cnt < 5) {
      // Do not early-return before checking neural OCR when faint/low-contrast ink is missed by binarizers.
      if (!active_nn && allow_bundled_nn && has_coherent_low_contrast_ink(img)) {
        active_nn = load_bundled_crnn_ephemeral();
      }
      if (active_nn) {
        OcrResult nn = run_crnn_model(*active_nn, img);
        nn.edge_density = edge_d;
        nn.h_rules = h_rules;
        nn.v_rules = v_rules;
        if (nn.ok) return nn;
      }
      return res;
    }
    afg_raw = fg;
  } else if (afg_cnt > (afg_raw.size() * 65u) / 100u) {
    for (uint8_t& b : afg_raw) b = b ? 0 : 1;
  }
  std::vector<uint8_t> afg = afg_raw;
  float skew = estimate_skew_deg(afg, w, h);
  if (std::fabs(skew) >= 0.8f) {
    afg = rotate_bin(afg, w, h, skew);
  }
  bool unwarped = dewarp_curved_baseline(afg, w, h);
  OcrResult enh = run_ocr_on_binary(afg, w, h, mean_b, edge_d, h_rules, v_rules, true, false);
  enh.adaptive_threshold = true;
  enh.deskew_deg = (std::fabs(skew) >= 0.8f) ? skew : 0.0f;
  enh.curved_unwarped = unwarped;
  // Fallback despeckle pass only when raw Sauvola scored poorly (genuine salt-and-pepper noise).
  if (!enh.ok || enh.mean_confidence < 0.55f) {
    GrayImage med = median_3x3(img);
    std::vector<uint8_t> mfg = sauvola_binarize(med, 25, 0.18f, 128.0f);
    size_t mcnt = 0;
    for (uint8_t b : mfg) mcnt += b;
    if (mcnt >= 5 && mcnt <= (mfg.size() * 65u) / 100u) {
      float mskew = estimate_skew_deg(mfg, w, h);
      if (std::fabs(mskew) >= 0.8f) mfg = rotate_bin(mfg, w, h, mskew);
      bool munw = dewarp_curved_baseline(mfg, w, h);
      OcrResult menh = run_ocr_on_binary(mfg, w, h, mean_b, edge_d, h_rules, v_rules, true, false);
      menh.adaptive_threshold = true;
      menh.deskew_deg = (std::fabs(mskew) >= 0.8f) ? mskew : 0.0f;
      menh.curved_unwarped = munw;
      if (menh.ok && (!enh.ok || menh.mean_confidence > enh.mean_confidence + 0.02f)) {
        enh = std::move(menh);
      }
    }
  }

  OcrResult best = res;
  if (enh.ok && (!best.ok || enh.mean_confidence > best.mean_confidence + 0.01f ||
                 (illum_sd >= 28.0f && enh.text.size() > best.text.size() &&
                  enh.mean_confidence >= best.mean_confidence - 0.15f &&
                  !looks_like_implausible_ocr(enh.text)))) {
    best = std::move(enh);
  }
  // Tier 3: Cursive / connected-script pass: deslant whole horizontal image first so slanted
  // wide glyphs (e.g. 'W', 'V', 'A') do not split on vertical-projection 0-gaps before DP.
  if (!best.ok || best.mean_confidence < 0.60f) {
    float shear = estimate_word_shear(afg_raw, w, h);
    int cur_w = w;
    std::vector<uint8_t> cur_fg = apply_horizontal_shear(afg_raw, w, h, shear, cur_w);
    OcrResult cur = run_ocr_on_binary(cur_fg, cur_w, h, mean_b, edge_d, h_rules, v_rules, true, true, &shear);
    cur.adaptive_threshold = true;
    cur.deskew_deg = 0.0f;
    cur.curved_unwarped = false;
    cur.cursive_mode = true;
    cur.deslant_shear = shear;
    if (cur.ok && (!best.ok || cur.mean_confidence > best.mean_confidence + 0.03f)) {
      best = std::move(cur);
    }
  }
  // Optional Tier-4: On-demand int8 CRNN + CTC neural handwriting model (0 B idle RAM when unset
  // or when Tier 1-3 already achieved high confidence).
  const bool implausible = best.ok && looks_like_implausible_ocr(best.text);
  if (!active_nn && allow_bundled_nn && (!best.ok || best.mean_confidence < 0.60f || implausible) &&
      has_coherent_low_contrast_ink(img)) {
    active_nn = load_bundled_crnn_ephemeral();
  }
  if (active_nn) {
    OcrResult nn = run_crnn_model(*active_nn, img);
    nn.edge_density = edge_d;
    nn.h_rules = h_rules;
    nn.v_rules = v_rules;
    if (nn.ok && (!best.ok || explicit_nn || implausible ||
                  (nn.mean_confidence >= best.mean_confidence - 0.15f && nn.mean_confidence >= 0.55f))) {
      best = std::move(nn);
    }
  }
  return best;
}

}  // namespace

NativeOcr::ScopedModelBatch::ScopedModelBatch() {
  std::lock_guard<std::mutex> lk(ocr_model_mu());
  ++ocr_batch_depth();
}

NativeOcr::ScopedModelBatch::~ScopedModelBatch() {
  std::lock_guard<std::mutex> lk(ocr_model_mu());
  if (ocr_batch_depth() > 0 && --ocr_batch_depth() == 0) {
    ocr_batch_bundled_model().reset();
    ocr_batch_bundled_bytes() = 0;
  }
}

void NativeOcr::set_default_model_path(std::string_view path) {
  std::lock_guard<std::mutex> lk(ocr_model_mu());
  ocr_default_path() = std::string(path);
  if (path.empty()) {
    ocr_cached_model().reset();
    ocr_cached_path().clear();
    ocr_cached_bytes() = 0;
  }
}

void NativeOcr::clear_model_cache() {
  std::lock_guard<std::mutex> lk(ocr_model_mu());
  ocr_cached_model().reset();
  ocr_cached_path().clear();
  ocr_cached_bytes() = 0;
  ocr_batch_bundled_model().reset();
  ocr_batch_bundled_bytes() = 0;
}

size_t NativeOcr::cached_model_bytes() {
  std::lock_guard<std::mutex> lk(ocr_model_mu());
  return ocr_cached_bytes() + ocr_batch_bundled_bytes();
}

uint64_t NativeOcr::model_load_count() {
  return ocr_load_counter().load(std::memory_order_relaxed);
}

bool NativeOcr::validate_crnn_model(std::string_view path, std::string* err_out) {
  CrnnModel tmp;
  return load_crnn_from_file(path, tmp, err_out);
}

OcrResult NativeOcr::recognize_crnn_file(const GrayImage& img,
                                         std::string_view model_path,
                                         std::string* err_out) {
  CrnnModel mdl;
  if (!load_crnn_from_file(model_path, mdl, err_out)) {
    return OcrResult{};
  }
  return run_crnn_model(mdl, img);
}

OcrResult NativeOcr::recognize(const GrayImage& img) {
  int crop_dx = 0, crop_dy = 0;
  GrayImage cropped = crop_scanner_border(img, crop_dx, crop_dy);
  OcrResult res = recognize_core(cropped);
  if (crop_dx != 0 || crop_dy != 0) {
    for (auto& ln : res.lines) {
      ln.x += crop_dx;
      ln.y += crop_dy;
    }
  }
  return res;
}

std::string NativeOcr::ocr_pdf_images(std::string_view raw_pdf, int max_pages) {
  ScopedModelBatch model_batch;
  std::string combined;
  int pages_done = 0;
  size_t pos = 0;
  while (pos < raw_pdf.size() && pages_done < max_pages) {
    size_t st = raw_pdf.find("stream", pos);
    if (st == std::string_view::npos) break;
    if (st > 0 && std::isalpha(static_cast<unsigned char>(raw_pdf[st - 1]))) {
      pos = st + 6;
      continue;
    }
    size_t hdr_start = (st > 1024) ? (st - 1024) : 0;
    size_t dict_open = raw_pdf.rfind("<<", st);
    std::string_view dict = (dict_open != std::string_view::npos && dict_open >= hdr_start)
                                ? raw_pdf.substr(dict_open, st - dict_open)
                                : std::string_view{};
    size_t data_start = st + 6;
    if (data_start < raw_pdf.size() && raw_pdf[data_start] == '\r') ++data_start;
    if (data_start < raw_pdf.size() && raw_pdf[data_start] == '\n') ++data_start;
    else { pos = st + 6; continue; }
    size_t end_st = raw_pdf.find("endstream", data_start);
    if (end_st == std::string_view::npos) break;
    size_t data_end = end_st;
    while (data_end > data_start && (raw_pdf[data_end - 1] == '\n' || raw_pdf[data_end - 1] == '\r')) {
      --data_end;
    }
    std::string_view stream_bytes = raw_pdf.substr(data_start, data_end - data_start);
    pos = end_st + 9;

    if (dict.empty() || dict.find("/Image") == std::string_view::npos) continue;
    int iw = pdf_dict_int(dict, "/Width", 0);
    int ih = pdf_dict_int(dict, "/Height", 0);
    int bpc = pdf_dict_int(dict, "/BitsPerComponent", 8);
    int comps = 1;
    if (dict.find("/DeviceRGB") != std::string_view::npos || dict.find("/RGB") != std::string_view::npos) comps = 3;
    else if (dict.find("/DeviceCMYK") != std::string_view::npos) comps = 4;

    std::string tmp_dec;
    std::string_view cur = stream_bytes;
    bool is_dct = (dict.find("/DCTDecode") != std::string_view::npos || dict.find("/DCT") != std::string_view::npos);
    bool is_a85 = (dict.find("/ASCII85Decode") != std::string_view::npos || dict.find("/A85") != std::string_view::npos);
    bool is_ahx = (dict.find("/ASCIIHexDecode") != std::string_view::npos || dict.find("/AHx") != std::string_view::npos);
    bool is_flate = (dict.find("/FlateDecode") != std::string_view::npos || dict.find("/Fl") != std::string_view::npos);

    if (is_a85) { tmp_dec = decode_ascii85_local(cur); cur = tmp_dec; }
    else if (is_ahx) { tmp_dec = decode_ascii_hex_local(cur); cur = tmp_dec; }

    GrayImage img;
    if (is_dct) {
      img = decode_jpeg_to_gray(cur);
    } else {
      std::vector<uint8_t> inflated;
      if (is_flate) {
        if (!inflate_zlib(cur, inflated, kMaxInflateBytes)) continue;
        int predictor = pdf_dict_int(dict, "/Predictor", 1);
        if (predictor >= 10 && iw > 0 && ih > 0) {
          size_t bpp = std::max<size_t>(1, (static_cast<size_t>(comps) * bpc + 7u) / 8u);
          size_t row_bytes = (static_cast<size_t>(iw) * comps * bpc + 7u) / 8u;
          unfilter_png_rows(inflated, ih, row_bytes, bpp);
        }
        cur = std::string_view(reinterpret_cast<const char*>(inflated.data()), inflated.size());
      }
      if (iw > 0 && ih > 0) {
        img = decode_raw_raster_to_gray(cur, iw, ih, bpc, comps);
      }
    }
    if (img.empty()) continue;
    OcrResult ocr = recognize(img);
    if (ocr.ok && !ocr.text.empty()) {
      if (!combined.empty()) combined += "\n\n";
      combined += ocr.text;
      ++pages_done;
    }
  }
  return combined;
}

}  // namespace aib
