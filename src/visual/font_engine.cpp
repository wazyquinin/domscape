#include "visual/font_engine.hpp"

#include "engine/canvas_engine.hpp"

#include <brotli/decode.h>
#include <zlib.h>

#include <algorithm>
#include <cctype>
#include <cmath>
#include <cstdint>
#include <cstring>
#include <list>

namespace aib {

namespace {

inline uint16_t be16(const uint8_t* p) noexcept {
  return static_cast<uint16_t>((static_cast<uint16_t>(p[0]) << 8) | p[1]);
}
inline int16_t bes16(const uint8_t* p) noexcept {
  return static_cast<int16_t>(be16(p));
}
inline uint32_t be32(const uint8_t* p) noexcept {
  return (static_cast<uint32_t>(p[0]) << 24) | (static_cast<uint32_t>(p[1]) << 16) |
         (static_cast<uint32_t>(p[2]) << 8) | p[3];
}
inline int32_t bes32(const uint8_t* p) noexcept {
  return static_cast<int32_t>(be32(p));
}
inline float rd_fixed16(const uint8_t* p) noexcept {
  return static_cast<float>(bes32(p)) / 65536.0f;
}
inline float rd_f2dot14(const uint8_t* p) noexcept {
  return static_cast<float>(bes16(p)) / 16384.0f;
}
inline std::string tag_to_str(uint32_t t) {
  char b[4] = {
      static_cast<char>((t >> 24) & 0xFF),
      static_cast<char>((t >> 16) & 0xFF),
      static_cast<char>((t >> 8) & 0xFF),
      static_cast<char>(t & 0xFF),
  };
  return std::string(b, 4);
}
inline uint32_t str_to_tag(std::string_view s) {
  uint32_t t = 0;
  for (size_t i = 0; i < 4; ++i) {
    uint8_t c = i < s.size() ? static_cast<uint8_t>(s[i]) : static_cast<uint8_t>(' ');
    t = (t << 8) | c;
  }
  return t;
}
inline uint32_t hash_norm_coords(const std::vector<float>& coords) noexcept {
  if (coords.empty()) return 0u;
  uint32_t h = 2166136261u;
  bool any_nz = false;
  for (float c : coords) {
    int32_t q = static_cast<int32_t>(std::lround(std::clamp(c, -1.0f, 1.0f) * 1000.0f));
    if (q != 0) any_nz = true;
    h ^= static_cast<uint32_t>(q);
    h *= 16777619u;
  }
  return any_nz ? (h ? h : 1u) : 0u;
}

std::string norm_family(std::string_view s) {
  // Take first font family in comma-separated CSS stack and strip quotes/spaces.
  size_t comma = s.find(',');
  if (comma != std::string_view::npos) s = s.substr(0, comma);
  while (!s.empty() && (std::isspace(static_cast<unsigned char>(s.front())) ||
                        s.front() == '"' || s.front() == '\'')) {
    s.remove_prefix(1);
  }
  while (!s.empty() && (std::isspace(static_cast<unsigned char>(s.back())) ||
                        s.back() == '"' || s.back() == '\'')) {
    s.remove_suffix(1);
  }
  std::string out;
  out.reserve(s.size());
  for (char c : s) out.push_back(static_cast<char>(std::tolower(static_cast<unsigned char>(c))));
  return out;
}

uint32_t decode_utf8(std::string_view s, size_t& i) noexcept {
  unsigned char b0 = static_cast<unsigned char>(s[i]);
  if (b0 < 0x80) { ++i; return b0; }
  if ((b0 & 0xE0) == 0xC0 && i + 1 < s.size()) {
    uint32_t cp = ((b0 & 0x1Fu) << 6) | (static_cast<unsigned char>(s[i + 1]) & 0x3Fu);
    i += 2;
    return cp;
  }
  if ((b0 & 0xF0) == 0xE0 && i + 2 < s.size()) {
    uint32_t cp = ((b0 & 0x0Fu) << 12) |
                  ((static_cast<unsigned char>(s[i + 1]) & 0x3Fu) << 6) |
                  (static_cast<unsigned char>(s[i + 2]) & 0x3Fu);
    i += 3;
    return cp;
  }
  if ((b0 & 0xF8) == 0xF0 && i + 3 < s.size()) {
    uint32_t cp = ((b0 & 0x07u) << 18) |
                  ((static_cast<unsigned char>(s[i + 1]) & 0x3Fu) << 12) |
                  ((static_cast<unsigned char>(s[i + 2]) & 0x3Fu) << 6) |
                  (static_cast<unsigned char>(s[i + 3]) & 0x3Fu);
    i += 4;
    return cp;
  }
  ++i;
  return '?';
}

struct OutlinePt {
  float x = 0.0f;
  float y = 0.0f;
  bool on_curve = true;
};

struct GlyphContour {
  std::vector<OutlinePt> pts;
};

struct GlyphOutline {
  std::vector<GlyphContour> contours;
  int advance = 0;
};

struct GlyphBitmap {
  int w = 0;
  int h = 0;
  int bearing_x = 0;
  int bearing_y = 0;  // top relative to baseline (positive upward)
  float advance_px = 0.0f;
  std::vector<uint8_t> cov;  // 0..255 coverage
};

struct CacheKey {
  uint16_t gid = 0;
  uint16_t px_q = 0;  // font_px * 2
  uint32_t var_hash = 0;
  bool operator==(const CacheKey& o) const noexcept {
    return gid == o.gid && px_q == o.px_q && var_hash == o.var_hash;
  }
};

struct CacheKeyHash {
  size_t operator()(const CacheKey& k) const noexcept {
    return (static_cast<size_t>(k.gid) << 32) ^ (static_cast<size_t>(k.px_q) << 16) ^
           static_cast<size_t>(k.var_hash);
  }
};

struct VarAxis {
  uint32_t tag = 0;
  float min_val = 0.0f;
  float default_val = 0.0f;
  float max_val = 0.0f;
  std::vector<std::pair<float, float>> avar_map;  // optional piecewise (from, to)
};

struct CubicCmd {
  enum Kind : uint8_t { Move = 0, Line = 1, Cubic = 2 };
  Kind kind = Move;
  float x1 = 0, y1 = 0, x2 = 0, y2 = 0, x = 0, y = 0;
};

struct CffIndex {
  const uint8_t* base = nullptr;
  size_t len = 0;
  uint32_t count = 0;
  uint8_t off_size = 0;
  size_t off_table = 0;
  size_t data_base = 0;  // 1-based offsets subtract 1 from this

  bool parse(const uint8_t* ptr, size_t max_len, size_t pos, bool is_cff2, size_t& end_pos) {
    base = ptr;
    len = max_len;
    count = 0;
    size_t hdr = is_cff2 ? 4u : 2u;
    if (pos > max_len || max_len - pos < hdr) return false;
    count = is_cff2 ? be32(ptr + pos) : be16(ptr + pos);
    pos += hdr;
    if (count == 0) {
      end_pos = pos;
      return true;
    }
    if (pos >= max_len) return false;
    off_size = ptr[pos++];
    if (off_size < 1 || off_size > 4) return false;
    size_t offs_bytes = (static_cast<size_t>(count) + 1u) * off_size;
    if (pos > max_len || max_len - pos < offs_bytes) return false;
    off_table = pos;
    data_base = pos + offs_bytes - 1u;  // CFF offsets are 1-based
    auto rd_off = [&](uint32_t i) -> uint32_t {
      const uint8_t* o = ptr + off_table + static_cast<size_t>(i) * off_size;
      uint32_t v = 0;
      for (uint8_t b = 0; b < off_size; ++b) v = (v << 8) | o[b];
      return v;
    };
    uint32_t first = rd_off(0);
    uint32_t last = rd_off(count);
    if (first != 1 || last < first || data_base > max_len || last > max_len - data_base) return false;
    end_pos = data_base + last;
    return true;
  }

  bool get(uint32_t idx, const uint8_t*& out_ptr, size_t& out_len) const {
    if (!base || idx >= count || off_size < 1 || off_size > 4) return false;
    auto rd_off = [&](uint32_t i) -> uint32_t {
      const uint8_t* o = base + off_table + static_cast<size_t>(i) * off_size;
      uint32_t v = 0;
      for (uint8_t b = 0; b < off_size; ++b) v = (v << 8) | o[b];
      return v;
    };
    uint32_t o0 = rd_off(idx);
    uint32_t o1 = rd_off(idx + 1);
    if (o1 < o0 || data_base > len || o1 > len - data_base) return false;
    out_ptr = base + data_base + o0;
    out_len = o1 - o0;
    return true;
  }

  int32_t subr_bias() const noexcept {
    if (count < 1240u) return 107;
    if (count < 33900u) return 1131;
    return 32768;
  }
};

struct CffPrivateDict {
  CffIndex local_subrs;
  float default_width_x = 0.0f;
  float nominal_width_x = 0.0f;
  uint32_t vsindex = 0;
};

struct CffVarRegionAxis {
  float start = 0.0f;
  float peak = 0.0f;
  float end = 0.0f;
};

struct CffVarData {
  std::vector<uint16_t> region_indexes;
  // Optional pointer-backed deltaSets (used by HVAR; empty for CFF2 inline blend).
  uint16_t item_count = 0;
  uint16_t word_delta_count = 0;
  bool long_words = false;
  const uint8_t* delta_sets = nullptr;
  size_t delta_sets_len = 0;

  size_t row_bytes() const noexcept {
    size_t rc = region_indexes.size();
    size_t wc = std::min<size_t>(word_delta_count, rc);
    return wc * (long_words ? 4u : 2u) + (rc - wc) * (long_words ? 2u : 1u);
  }
};

struct HvarData {
  bool valid = false;
  uint16_t ivs_axis_count = 0;
  uint16_t ivs_region_count = 0;
  std::vector<CffVarRegionAxis> ivs_regions;
  std::vector<CffVarData> ivs_datas;
  const uint8_t* adv_map = nullptr;
  size_t adv_map_len = 0;

  float region_scalar(uint16_t ridx, const std::vector<float>& coords) const noexcept {
    if (ridx >= ivs_region_count || ivs_axis_count == 0) return 0.0f;
    float s = 1.0f;
    for (uint16_t a = 0; a < ivs_axis_count; ++a) {
      const auto& reg = ivs_regions[static_cast<size_t>(ridx) * ivs_axis_count + a];
      if (reg.peak == 0.0f) continue;
      float c = (a < coords.size()) ? coords[a] : 0.0f;
      if (c == 0.0f || c < reg.start || c > reg.end) return 0.0f;
      if (c == reg.peak) continue;
      if (c < reg.peak) {
        float denom = reg.peak - reg.start;
        s *= (std::fabs(denom) > 1e-6f) ? ((c - reg.start) / denom) : 0.0f;
      } else {
        float denom = reg.end - reg.peak;
        s *= (std::fabs(denom) > 1e-6f) ? ((reg.end - c) / denom) : 0.0f;
      }
      if (s == 0.0f) return 0.0f;
    }
    return s;
  }

  float advance_delta(uint16_t gid, const std::vector<float>& coords) const noexcept {
    if (!valid || coords.empty() || ivs_datas.empty()) return 0.0f;
    uint32_t outer = 0;
    uint32_t inner = gid;
    if (adv_map && adv_map_len >= 4) {
      uint8_t fmt = adv_map[0];
      uint8_t ef = adv_map[1];
      uint32_t inner_bits = (ef & 0x0Fu) + 1u;
      uint32_t entry_sz = ((ef >> 4) & 0x03u) + 1u;
      uint32_t map_cnt = 0;
      size_t data_off = 0;
      if (fmt == 0) {
        map_cnt = be16(adv_map + 2);
        data_off = 4u;
      } else if (fmt == 1 && adv_map_len >= 6) {
        map_cnt = be32(adv_map + 2);
        data_off = 6u;
      } else {
        return 0.0f;
      }
      if (map_cnt == 0) return 0.0f;
      uint32_t idx = std::min<uint32_t>(gid, map_cnt - 1u);
      size_t pos = data_off + static_cast<size_t>(idx) * entry_sz;
      if (pos + entry_sz > adv_map_len) return 0.0f;
      uint32_t entry = 0;
      for (uint32_t b = 0; b < entry_sz; ++b) entry = (entry << 8) | adv_map[pos + b];
      outer = entry >> inner_bits;
      inner = entry & ((1u << inner_bits) - 1u);
    }
    if (outer >= ivs_datas.size()) return 0.0f;
    const auto& ivd = ivs_datas[outer];
    if (inner >= ivd.item_count || !ivd.delta_sets) return 0.0f;
    size_t rb = ivd.row_bytes();
    if (rb == 0 || static_cast<size_t>(inner + 1u) * rb > ivd.delta_sets_len) return 0.0f;
    const uint8_t* rp = ivd.delta_sets + static_cast<size_t>(inner) * rb;
    size_t rc = ivd.region_indexes.size();
    size_t wc = std::min<size_t>(ivd.word_delta_count, rc);
    float acc = 0.0f;
    size_t off = 0;
    for (size_t k = 0; k < rc; ++k) {
      float dv = 0.0f;
      if (k < wc) {
        if (ivd.long_words) { dv = static_cast<float>(bes32(rp + off)); off += 4u; }
        else { dv = static_cast<float>(bes16(rp + off)); off += 2u; }
      } else {
        if (ivd.long_words) { dv = static_cast<float>(bes16(rp + off)); off += 2u; }
        else { dv = static_cast<float>(static_cast<int8_t>(rp[off])); off += 1u; }
      }
      acc += dv * region_scalar(ivd.region_indexes[k], coords);
    }
    return acc;
  }
};

struct CffData {
  bool valid = false;
  bool is_cff2 = false;
  const uint8_t* base = nullptr;
  size_t len = 0;
  CffIndex global_subrs;
  CffIndex charstrings;
  CffPrivateDict top_private;
  std::vector<CffPrivateDict> fd_privates;
  const uint8_t* fd_select = nullptr;
  size_t fd_select_len = 0;
  // CFF2 ItemVariationStore
  uint16_t ivs_axis_count = 0;
  uint16_t ivs_region_count = 0;
  std::vector<CffVarRegionAxis> ivs_regions;  // region_count * axis_count
  std::vector<CffVarData> ivs_datas;

  int select_fd(uint16_t gid) const noexcept {
    if (fd_privates.empty()) return -1;
    if (!fd_select || fd_select_len < 1) return 0;
    uint8_t fmt = fd_select[0];
    if (fmt == 0) {
      if (1u + gid < fd_select_len) return fd_select[1u + gid];
      return -1;
    }
    if (fmt == 3 && fd_select_len >= 5) {
      uint16_t nr = be16(fd_select + 1);
      if (3u + static_cast<size_t>(nr) * 3u + 2u > fd_select_len) return -1;
      for (uint16_t i = 0; i < nr; ++i) {
        size_t o = 3u + static_cast<size_t>(i) * 3u;
        uint16_t first = be16(fd_select + o);
        uint8_t fd = fd_select[o + 2];
        uint16_t next = be16(fd_select + o + 3);
        if (gid >= first && gid < next) return fd;
      }
      return -1;
    }
    if (fmt == 4 && fd_select_len >= 9) {
      uint32_t nr = be32(fd_select + 1);
      if (5u + static_cast<size_t>(nr) * 6u + 4u > fd_select_len) return -1;
      for (uint32_t i = 0; i < nr; ++i) {
        size_t o = 5u + static_cast<size_t>(i) * 6u;
        uint32_t first = be32(fd_select + o);
        uint16_t fd = be16(fd_select + o + 4);
        uint32_t next = be32(fd_select + o + 6);
        if (gid >= first && gid < next) return fd;
      }
      return -1;
    }
    return -1;
  }

  float region_scalar(uint16_t ridx, const std::vector<float>& coords) const noexcept {
    if (ridx >= ivs_region_count || ivs_axis_count == 0) return 0.0f;
    float s = 1.0f;
    for (uint16_t a = 0; a < ivs_axis_count; ++a) {
      const auto& reg = ivs_regions[static_cast<size_t>(ridx) * ivs_axis_count + a];
      if (reg.peak == 0.0f) continue;
      float c = (a < coords.size()) ? coords[a] : 0.0f;
      if (c == 0.0f || c < reg.start || c > reg.end) return 0.0f;
      if (c == reg.peak) continue;
      if (c < reg.peak) {
        float denom = reg.peak - reg.start;
        s *= (std::fabs(denom) > 1e-6f) ? ((c - reg.start) / denom) : 0.0f;
      } else {
        float denom = reg.end - reg.peak;
        s *= (std::fabs(denom) > 1e-6f) ? ((reg.end - c) / denom) : 0.0f;
      }
      if (s == 0.0f) return 0.0f;
    }
    return s;
  }
};

bool read_cff_dict_number(const uint8_t* d, size_t len, size_t& pos, float& out) {
  if (pos >= len) return false;
  uint8_t b0 = d[pos++];
  if (b0 == 28) {
    if (pos + 2 > len) return false;
    out = static_cast<float>(bes16(d + pos));
    pos += 2;
    return true;
  }
  if (b0 == 29) {
    if (pos + 4 > len) return false;
    out = static_cast<float>(bes32(d + pos));
    pos += 4;
    return true;
  }
  if (b0 == 30) {
    std::string buf;
    buf.reserve(24);
    while (pos < len && buf.size() < 32) {
      uint8_t b = d[pos++];
      for (int sh : {4, 0}) {
        uint8_t n = (b >> sh) & 0x0Fu;
        if (n < 10) buf.push_back(static_cast<char>('0' + n));
        else if (n == 0xA) buf.push_back('.');
        else if (n == 0xB) buf.push_back('E');
        else if (n == 0xC) buf += "E-";
        else if (n == 0xE) buf.push_back('-');
        else if (n == 0xF) {
          out = std::strtof(buf.c_str(), nullptr);
          return true;
        }
      }
    }
    return false;
  }
  if (b0 >= 32 && b0 <= 246) {
    out = static_cast<float>(static_cast<int>(b0) - 139);
    return true;
  }
  if (b0 >= 247 && b0 <= 250) {
    if (pos >= len) return false;
    out = static_cast<float>((static_cast<int>(b0) - 247) * 256 + d[pos++] + 108);
    return true;
  }
  if (b0 >= 251 && b0 <= 254) {
    if (pos >= len) return false;
    out = static_cast<float>(-(static_cast<int>(b0) - 251) * 256 - d[pos++] - 108);
    return true;
  }
  return false;
}

template <typename OpFn>
bool parse_cff_dict(const uint8_t* d, size_t len, OpFn&& on_op) {
  std::vector<float> args;
  args.reserve(16);
  size_t pos = 0;
  while (pos < len) {
    uint8_t b = d[pos];
    if (b == 28 || b == 29 || b == 30 || b >= 32) {
      float v = 0.0f;
      if (!read_cff_dict_number(d, len, pos, v)) return false;
      if (args.size() < 48) args.push_back(v);
    } else {
      ++pos;
      uint32_t op = b;
      if (b == 12) {
        if (pos >= len) return false;
        op = 0x100u | d[pos++];
      }
      on_op(op, args);
      args.clear();
    }
  }
  return true;
}

static inline size_t safe_cff_off(float v, size_t limit) noexcept {
  if (!std::isfinite(v) || v <= 0.0f) return 0;
  if (v >= static_cast<float>(limit)) return limit + 1u;
  return static_cast<size_t>(v);
}

void parse_cff_private(const uint8_t* cff, size_t cff_len, bool is_cff2,
                       size_t priv_off, size_t priv_sz, CffPrivateDict& out) {
  if (priv_off > cff_len || priv_sz > cff_len - priv_off || priv_sz == 0) return;
  const uint8_t* pp = cff + priv_off;
  const size_t priv_avail = cff_len - priv_off;
  size_t subrs_rel = 0;
  bool has_subrs = false;
  parse_cff_dict(pp, priv_sz, [&](uint32_t op, const std::vector<float>& a) {
    // Per CFF/CFF2 spec, Private.Subrs offset is relative to the start of the Private DICT
    // and commonly points immediately after Private.size bytes within the CFF/CFF2 table.
    if (op == 19 && !a.empty()) { subrs_rel = safe_cff_off(a.back(), priv_avail); has_subrs = true; }
    else if (op == 20 && !a.empty() && std::isfinite(a.back())) out.default_width_x = a.back();
    else if (op == 21 && !a.empty() && std::isfinite(a.back())) out.nominal_width_x = a.back();
    else if (op == 22 && !a.empty() && std::isfinite(a.back()) && a.back() >= 0.0f && a.back() < 65536.0f) {
      out.vsindex = static_cast<uint32_t>(a.back());
    }
  });
  if (has_subrs && subrs_rel > 0 && subrs_rel < priv_avail) {
    size_t end_p = 0;
    out.local_subrs.parse(pp, priv_avail, subrs_rel, is_cff2, end_p);
  }
}

void parse_ivs_store(const uint8_t* ivs, size_t ivs_avail,
                     uint16_t& axis_count_out, uint16_t& region_count_out,
                     std::vector<CffVarRegionAxis>& regions_out,
                     std::vector<CffVarData>& datas_out,
                     bool with_delta_sets) {
  if (!ivs || ivs_avail < 8u || be16(ivs) != 1) return;
  size_t reg_list_off = be32(ivs + 2);
  uint16_t data_count = be16(ivs + 6);
  if (reg_list_off <= ivs_avail && ivs_avail - reg_list_off >= 4u) {
    const uint8_t* rl = ivs + reg_list_off;
    uint16_t ax_cnt = be16(rl);
    uint16_t rg_cnt = be16(rl + 2);
    size_t need = 4u + static_cast<size_t>(ax_cnt) * static_cast<size_t>(rg_cnt) * 6u;
    if (ax_cnt <= 64 && rg_cnt <= 512 && need <= ivs_avail - reg_list_off) {
      axis_count_out = ax_cnt;
      region_count_out = rg_cnt;
      regions_out.reserve(static_cast<size_t>(ax_cnt) * rg_cnt);
      size_t p = 4u;
      for (uint16_t r = 0; r < rg_cnt; ++r) {
        for (uint16_t a = 0; a < ax_cnt; ++a) {
          regions_out.push_back({rd_f2dot14(rl + p), rd_f2dot14(rl + p + 2), rd_f2dot14(rl + p + 4)});
          p += 6u;
        }
      }
    }
  }
  if (8u + static_cast<size_t>(data_count) * 4u <= ivs_avail && data_count <= 256) {
    datas_out.resize(data_count);
    for (uint16_t i = 0; i < data_count; ++i) {
      size_t doff = be32(ivs + 8u + static_cast<size_t>(i) * 4u);
      if (doff > ivs_avail || ivs_avail - doff < 6u) continue;
      uint16_t item_cnt = be16(ivs + doff);
      uint16_t wd_raw = be16(ivs + doff + 2);
      uint16_t ri_cnt = be16(ivs + doff + 4);
      if (ri_cnt > 256 || 6u + static_cast<size_t>(ri_cnt) * 2u > ivs_avail - doff) continue;
      auto& ivd = datas_out[i];
      ivd.region_indexes.reserve(ri_cnt);
      for (uint16_t k = 0; k < ri_cnt; ++k) {
        ivd.region_indexes.push_back(be16(ivs + doff + 6u + k * 2u));
      }
      if (with_delta_sets) {
        ivd.item_count = item_cnt;
        ivd.long_words = (wd_raw & 0x8000u) != 0;
        ivd.word_delta_count = wd_raw & 0x7FFFu;
        size_t ds_off = doff + 6u + static_cast<size_t>(ri_cnt) * 2u;
        if (ds_off <= ivs_avail) {
          ivd.delta_sets = ivs + ds_off;
          ivd.delta_sets_len = ivs_avail - ds_off;
        }
      }
    }
  }
}

void parse_cff2_vstore(const uint8_t* cff, size_t cff_len, size_t vstore_off, CffData& out) {
  if (vstore_off > cff_len || cff_len - vstore_off < 2u) return;
  uint16_t vs_len = be16(cff + vstore_off);
  size_t ivs_off = vstore_off + 2u;
  if (ivs_off > cff_len || cff_len - ivs_off < 8u) return;
  size_t ivs_avail = std::min<size_t>(cff_len - ivs_off, vs_len ? vs_len : (cff_len - ivs_off));
  parse_ivs_store(cff + ivs_off, ivs_avail, out.ivs_axis_count, out.ivs_region_count,
                  out.ivs_regions, out.ivs_datas, false);
}

void parse_hvar_table(const uint8_t* hvar, size_t hvar_len, HvarData& out) {
  out = HvarData{};
  if (!hvar || hvar_len < 20u) return;
  if (be16(hvar) != 1 || be16(hvar + 2) != 0) return;
  uint32_t ivs_off = be32(hvar + 4);
  uint32_t adv_map_off = be32(hvar + 8);
  if (ivs_off >= hvar_len || hvar_len - ivs_off < 8u) return;
  parse_ivs_store(hvar + ivs_off, hvar_len - ivs_off, out.ivs_axis_count, out.ivs_region_count,
                  out.ivs_regions, out.ivs_datas, true);
  if (out.ivs_datas.empty() || out.ivs_axis_count == 0) return;
  if (adv_map_off != 0 && adv_map_off < hvar_len) {
    out.adv_map = hvar + adv_map_off;
    out.adv_map_len = hvar_len - adv_map_off;
  }
  out.valid = true;
}

bool parse_cff_table(const uint8_t* ptr, size_t len, bool is_cff2, CffData& out) {
  out = CffData{};
  if (!ptr || len < 5) return false;
  uint8_t major = ptr[0];
  uint8_t hdr_sz = ptr[2];
  if (is_cff2 ? (major != 2 || hdr_sz < 5 || hdr_sz > len) : (major != 1 || hdr_sz < 4 || hdr_sz > len)) {
    return false;
  }
  out.is_cff2 = is_cff2;
  out.base = ptr;
  out.len = len;
  size_t pos = hdr_sz;
  const uint8_t* top_dict = nullptr;
  size_t top_dict_len = 0;

  if (is_cff2) {
    uint16_t td_len = be16(ptr + 3);
    if (pos + td_len > len) return false;
    top_dict = ptr + pos;
    top_dict_len = td_len;
    pos += td_len;
    if (!out.global_subrs.parse(ptr, len, pos, true, pos)) return false;
  } else {
    CffIndex name_idx, top_idx, str_idx;
    if (!name_idx.parse(ptr, len, pos, false, pos)) return false;
    if (!top_idx.parse(ptr, len, pos, false, pos)) return false;
    if (!str_idx.parse(ptr, len, pos, false, pos)) return false;
    if (!out.global_subrs.parse(ptr, len, pos, false, pos)) return false;
    if (!top_idx.get(0, top_dict, top_dict_len)) return false;
  }

  size_t cs_off = 0, priv_sz = 0, priv_off = 0, fda_off = 0, fds_off = 0, vs_off = 0;
  bool has_cs = false, has_priv = false, has_fda = false, has_fds = false, has_vs = false;
  if (!parse_cff_dict(top_dict, top_dict_len, [&](uint32_t op, const std::vector<float>& a) {
        if (op == 17 && !a.empty()) { cs_off = safe_cff_off(a.back(), len); has_cs = true; }
        else if (op == 18 && a.size() >= 2) {
          priv_sz = safe_cff_off(a[0], len);
          priv_off = safe_cff_off(a[1], len);
          has_priv = true;
        } else if (op == (0x100u | 36u) && !a.empty()) {
          fda_off = safe_cff_off(a.back(), len); has_fda = true;
        } else if (op == (0x100u | 37u) && !a.empty()) {
          fds_off = safe_cff_off(a.back(), len); has_fds = true;
        } else if (op == 24 && !a.empty()) {
          vs_off = safe_cff_off(a.back(), len); has_vs = true;
        }
      })) {
    return false;
  }
  if (!has_cs) return false;
  size_t cs_end = 0;
  if (!out.charstrings.parse(ptr, len, cs_off, is_cff2, cs_end)) return false;
  if (has_priv) parse_cff_private(ptr, len, is_cff2, priv_off, priv_sz, out.top_private);
  if (has_vs && is_cff2) parse_cff2_vstore(ptr, len, vs_off, out);
  if (has_fds && fds_off < len) {
    out.fd_select = ptr + fds_off;
    out.fd_select_len = len - fds_off;
  }
  if (has_fda) {
    CffIndex fd_idx;
    size_t fd_end = 0;
    if (fd_idx.parse(ptr, len, fda_off, is_cff2, fd_end)) {
      uint32_t nf = std::min<uint32_t>(fd_idx.count, 256u);
      out.fd_privates.resize(nf);
      for (uint32_t i = 0; i < nf; ++i) {
        const uint8_t* fd_ptr = nullptr;
        size_t fd_len = 0;
        if (!fd_idx.get(i, fd_ptr, fd_len)) continue;
        size_t ps = 0, po = 0;
        bool hp = false;
        parse_cff_dict(fd_ptr, fd_len, [&](uint32_t op, const std::vector<float>& a) {
          if (op == 18 && a.size() >= 2) {
            ps = safe_cff_off(a[0], len);
            po = safe_cff_off(a[1], len);
            hp = true;
          }
        });
        if (hp) parse_cff_private(ptr, len, is_cff2, po, ps, out.fd_privates[i]);
      }
    }
  }
  out.valid = true;
  return true;
}

bool exec_type2_charstring(const CffData& cff, uint16_t gid,
                           const std::vector<float>& norm_coords,
                           std::vector<CubicCmd>& out_cmds) {
  out_cmds.clear();
  if (!cff.valid) return false;
  const uint8_t* cs_ptr = nullptr;
  size_t cs_len = 0;
  if (!cff.charstrings.get(gid, cs_ptr, cs_len) || cs_len == 0) return false;

  const CffPrivateDict* priv = &cff.top_private;
  if (!cff.fd_privates.empty()) {
    int fd = cff.select_fd(gid);
    if (fd >= 0 && static_cast<size_t>(fd) < cff.fd_privates.size()) priv = &cff.fd_privates[fd];
  }
  const int32_t g_bias = cff.global_subrs.subr_bias();
  const int32_t l_bias = priv->local_subrs.subr_bias();

  constexpr int kMaxT2Stack = 513;  // CFF2 spec max argument stack depth
  float st[kMaxT2Stack]{};
  int sp = 0;
  float x = 0.0f, y = 0.0f;
  bool have_width = cff.is_cff2;
  uint32_t n_stems = 0;
  uint32_t vs_idx = priv->vsindex;
  int ops_left = 16384;
  bool open_path = false;
  float sx = 0.0f, sy = 0.0f;
  auto push = [&](float v) { if (sp < kMaxT2Stack) st[sp++] = v; };
  auto consume_width = [&](int min_args) {
    if (!have_width) {
      // Type 2 spec: rmoveto takes 2 args (width iff sp > 2 & odd); hmoveto/vmoveto take 1 arg (width iff sp > 1 & even).
      bool has_w = (min_args == 2) ? (sp > 2 && (sp % 2) == 1) : (sp > 1 && (sp % 2) == 0);
      if (has_w) {
        for (int i = 1; i < sp; ++i) st[i - 1] = st[i];
        --sp;
      }
      have_width = true;
    }
  };
  auto emit_move = [&](float nx, float ny) {
    if (open_path && (x != sx || y != sy)) {
      out_cmds.push_back({CubicCmd::Line, 0, 0, 0, 0, sx, sy});
    }
    x = nx; y = ny; sx = nx; sy = ny; open_path = true;
    out_cmds.push_back({CubicCmd::Move, 0, 0, 0, 0, x, y});
  };
  auto emit_line = [&](float dx, float dy) {
    x += dx; y += dy;
    out_cmds.push_back({CubicCmd::Line, 0, 0, 0, 0, x, y});
  };
  auto emit_cubic = [&](float dx1, float dy1, float dx2, float dy2, float dx3, float dy3) {
    float x1 = x + dx1, y1 = y + dy1;
    float x2 = x1 + dx2, y2 = y1 + dy2;
    float x3 = x2 + dx3, y3 = y2 + dy3;
    out_cmds.push_back({CubicCmd::Cubic, x1, y1, x2, y2, x3, y3});
    x = x3; y = y3;
  };

  auto run = [&](auto&& self, const uint8_t* p, size_t len, int depth) -> bool {
    if (depth > 10) return false;
    size_t pos = 0;
    while (pos < len && ops_left-- > 0) {
      uint8_t b0 = p[pos++];
      if (b0 >= 32 && b0 <= 246) {
        push(static_cast<float>(static_cast<int>(b0) - 139));
      } else if (b0 >= 247 && b0 <= 250) {
        if (pos >= len) return false;
        push(static_cast<float>((static_cast<int>(b0) - 247) * 256 + p[pos++] + 108));
      } else if (b0 >= 251 && b0 <= 254) {
        if (pos >= len) return false;
        push(static_cast<float>(-(static_cast<int>(b0) - 251) * 256 - p[pos++] - 108));
      } else if (b0 == 28) {
        if (pos + 2 > len) return false;
        push(static_cast<float>(bes16(p + pos)));
        pos += 2;
      } else if (b0 == 255) {
        if (pos + 4 > len) return false;
        push(rd_fixed16(p + pos));
        pos += 4;
      } else {
        switch (b0) {
          case 1: case 3: case 18: case 23:  // hstem, vstem, hstemhm, vstemhm
            if (!have_width && (sp % 2) != 0) have_width = true;
            n_stems += static_cast<uint32_t>(sp / 2);
            sp = 0;
            break;
          case 19: case 20: {  // hintmask, cntrmask
            if (sp > 0) {
              if (!have_width && (sp % 2) != 0) have_width = true;
              n_stems += static_cast<uint32_t>(sp / 2);
              sp = 0;
            }
            size_t skip = (static_cast<size_t>(n_stems) + 7u) >> 3;
            if (pos + skip > len) return false;
            pos += skip;
            break;
          }
          case 15:  // vsindex (CFF2)
            if (sp >= 1) {
              float fv = st[--sp];
              if (std::isfinite(fv) && fv >= 0.0f && fv < 65536.0f) vs_idx = static_cast<uint32_t>(fv);
            }
            break;
          case 16: {  // blend (CFF2)
            if (sp < 1 || vs_idx >= cff.ivs_datas.size()) { sp = 0; break; }
            float fk = st[--sp];
            if (!std::isfinite(fk) || fk < 1.0f || fk > kMaxT2Stack) { sp = 0; break; }
            int64_t k = static_cast<int64_t>(std::lround(fk));
            int64_t nreg = static_cast<int64_t>(cff.ivs_datas[vs_idx].region_indexes.size());
            int64_t need = k + k * nreg;
            if (k <= 0 || nreg < 0 || need > sp) { sp = 0; break; }
            int base_i = sp - static_cast<int>(need);
            for (int64_t i = 0; i < k; ++i) {
              float acc = st[base_i + i];
              int64_t d_i = base_i + k + i * nreg;
              for (int64_t r = 0; r < nreg; ++r) {
                uint16_t ri = cff.ivs_datas[vs_idx].region_indexes[static_cast<size_t>(r)];
                acc += st[d_i + r] * cff.region_scalar(ri, norm_coords);
              }
              st[base_i + i] = acc;
            }
            sp = base_i + static_cast<int>(k);
            break;
          }
          case 21:  // rmoveto
            consume_width(2);
            if (sp >= 2) emit_move(x + st[0], y + st[1]);
            sp = 0;
            break;
          case 22:  // hmoveto
            consume_width(1);
            if (sp >= 1) emit_move(x + st[0], y);
            sp = 0;
            break;
          case 4:   // vmoveto
            consume_width(1);
            if (sp >= 1) emit_move(x, y + st[0]);
            sp = 0;
            break;
          case 5:   // rlineto
            for (int i = 0; i + 1 < sp; i += 2) emit_line(st[i], st[i + 1]);
            sp = 0;
            break;
          case 6: { // hlineto
            bool horiz = true;
            for (int i = 0; i < sp; ++i, horiz = !horiz) emit_line(horiz ? st[i] : 0.0f, horiz ? 0.0f : st[i]);
            sp = 0;
            break;
          }
          case 7: { // vlineto
            bool horiz = false;
            for (int i = 0; i < sp; ++i, horiz = !horiz) emit_line(horiz ? st[i] : 0.0f, horiz ? 0.0f : st[i]);
            sp = 0;
            break;
          }
          case 8:   // rrcurveto
            for (int i = 0; i + 5 < sp; i += 6) emit_cubic(st[i], st[i + 1], st[i + 2], st[i + 3], st[i + 4], st[i + 5]);
            sp = 0;
            break;
          case 27: { // hhcurveto
            int i = 0;
            float dy1 = 0.0f;
            if ((sp % 4) == 1) dy1 = st[i++];
            while (i + 3 < sp) {
              emit_cubic(st[i], dy1, st[i + 1], st[i + 2], st[i + 3], 0.0f);
              dy1 = 0.0f;
              i += 4;
            }
            sp = 0;
            break;
          }
          case 26: { // vvcurveto
            int i = 0;
            float dx1 = 0.0f;
            if ((sp % 4) == 1) dx1 = st[i++];
            while (i + 3 < sp) {
              emit_cubic(dx1, st[i], st[i + 1], st[i + 2], 0.0f, st[i + 3]);
              dx1 = 0.0f;
              i += 4;
            }
            sp = 0;
            break;
          }
          case 30: { // vhcurveto
            int i = 0;
            bool vert = true;
            while (i + 3 < sp) {
              bool last_extra = (sp - i == 5);
              if (vert) {
                float dx3 = last_extra ? st[i + 4] : 0.0f;
                emit_cubic(0.0f, st[i], st[i + 1], st[i + 2], st[i + 3], dx3);
              } else {
                float dy3 = last_extra ? st[i + 4] : 0.0f;
                emit_cubic(st[i], 0.0f, st[i + 1], st[i + 2], dy3, st[i + 3]);
              }
              i += last_extra ? 5 : 4;
              vert = !vert;
            }
            sp = 0;
            break;
          }
          case 31: { // hvcurveto
            int i = 0;
            bool horiz = true;
            while (i + 3 < sp) {
              bool last_extra = (sp - i == 5);
              if (horiz) {
                float dy3 = last_extra ? st[i + 4] : 0.0f;
                emit_cubic(st[i], 0.0f, st[i + 1], st[i + 2], dy3, st[i + 3]);
              } else {
                float dx3 = last_extra ? st[i + 4] : 0.0f;
                emit_cubic(0.0f, st[i], st[i + 1], st[i + 2], st[i + 3], dx3);
              }
              i += last_extra ? 5 : 4;
              horiz = !horiz;
            }
            sp = 0;
            break;
          }
          case 24: { // rcurveline
            int i = 0;
            while (i + 5 < sp - 2) {
              emit_cubic(st[i], st[i + 1], st[i + 2], st[i + 3], st[i + 4], st[i + 5]);
              i += 6;
            }
            if (i + 1 < sp) emit_line(st[i], st[i + 1]);
            sp = 0;
            break;
          }
          case 25: { // rlinecurve
            int i = 0;
            while (i + 1 < sp - 6) {
              emit_line(st[i], st[i + 1]);
              i += 2;
            }
            if (i + 5 < sp) emit_cubic(st[i], st[i + 1], st[i + 2], st[i + 3], st[i + 4], st[i + 5]);
            sp = 0;
            break;
          }
          case 10: { // callsubr
            if (sp < 1) return false;
            int32_t sidx = static_cast<int32_t>(std::lround(st[--sp])) + l_bias;
            const uint8_t* sp_ptr = nullptr;
            size_t sp_len = 0;
            if (sidx < 0 || !priv->local_subrs.get(static_cast<uint32_t>(sidx), sp_ptr, sp_len)) return false;
            if (!self(self, sp_ptr, sp_len, depth + 1)) return false;
            break;
          }
          case 29: { // callgsubr
            if (sp < 1) return false;
            int32_t sidx = static_cast<int32_t>(std::lround(st[--sp])) + g_bias;
            const uint8_t* sp_ptr = nullptr;
            size_t sp_len = 0;
            if (sidx < 0 || !cff.global_subrs.get(static_cast<uint32_t>(sidx), sp_ptr, sp_len)) return false;
            if (!self(self, sp_ptr, sp_len, depth + 1)) return false;
            break;
          }
          case 11: return true;  // return
          case 14:  // endchar
            if (open_path && (x != sx || y != sy)) {
              out_cmds.push_back({CubicCmd::Line, 0, 0, 0, 0, sx, sy});
              open_path = false;
            }
            return true;
          case 12: {
            if (pos >= len) return false;
            uint8_t op2 = p[pos++];
            if (op2 == 34 && sp >= 7) {  // hflex
              emit_cubic(st[0], 0.0f, st[1], st[2], st[3], 0.0f);
              emit_cubic(st[4], 0.0f, st[5], -st[2], st[6], 0.0f);
            } else if (op2 == 35 && sp >= 12) {  // flex
              emit_cubic(st[0], st[1], st[2], st[3], st[4], st[5]);
              emit_cubic(st[6], st[7], st[8], st[9], st[10], st[11]);
            } else if (op2 == 36 && sp >= 9) {  // hflex1
              emit_cubic(st[0], st[1], st[2], st[3], st[4], 0.0f);
              emit_cubic(st[5], 0.0f, st[6], st[7], st[8], -(st[1] + st[3] + st[7]));
            } else if (op2 == 37 && sp >= 11) {  // flex1
              float sumx = st[0] + st[2] + st[4] + st[6] + st[8];
              float sumy = st[1] + st[3] + st[5] + st[7] + st[9];
              float dx6 = (std::fabs(sumx) > std::fabs(sumy)) ? st[10] : -sumx;
              float dy6 = (std::fabs(sumx) > std::fabs(sumy)) ? -sumy : st[10];
              emit_cubic(st[0], st[1], st[2], st[3], st[4], st[5]);
              emit_cubic(st[6], st[7], st[8], st[9], dx6, dy6);
            }
            sp = 0;
            break;
          }
          default:
            sp = 0;
            break;
        }
      }
    }
    return true;
  };

  bool ok = run(run, cs_ptr, cs_len, 0);
  if (ok && open_path && (x != sx || y != sy)) {
    out_cmds.push_back({CubicCmd::Line, 0, 0, 0, 0, sx, sy});
  }
  return ok && !out_cmds.empty();
}

bool read_gvar_packed_points(const uint8_t* p, size_t len, size_t& pos, uint32_t total_pts,
                             std::vector<uint32_t>& out_pts, bool& all_pts) {
  out_pts.clear();
  all_pts = false;
  if (pos >= len) return false;
  uint32_t count = p[pos++];
  if (count & 0x80u) {
    if (pos >= len) return false;
    count = ((count & 0x7Fu) << 8) | p[pos++];
  }
  if (count == 0) {
    all_pts = true;
    return true;
  }
  if (count > total_pts + 64u || count > 8192u) return false;
  out_pts.reserve(count);
  uint32_t cur = 0;
  while (out_pts.size() < count) {
    if (pos >= len) return false;
    uint8_t ctrl = p[pos++];
    uint32_t run = (ctrl & 0x7Fu) + 1u;
    bool is_word = (ctrl & 0x80u) != 0;
    for (uint32_t i = 0; i < run && out_pts.size() < count; ++i) {
      if (is_word) {
        if (pos + 2 > len) return false;
        cur += be16(p + pos);
        pos += 2;
      } else {
        if (pos >= len) return false;
        cur += p[pos++];
      }
      out_pts.push_back(cur);
    }
  }
  return true;
}

bool read_gvar_packed_deltas(const uint8_t* p, size_t len, size_t& pos, size_t count,
                             std::vector<int32_t>& out_deltas) {
  out_deltas.clear();
  out_deltas.reserve(count);
  while (out_deltas.size() < count) {
    if (pos >= len) return false;
    uint8_t ctrl = p[pos++];
    size_t run = static_cast<size_t>(ctrl & 0x3Fu) + 1u;
    if (ctrl & 0x80u) {
      for (size_t i = 0; i < run && out_deltas.size() < count; ++i) out_deltas.push_back(0);
    } else if (ctrl & 0x40u) {
      for (size_t i = 0; i < run && out_deltas.size() < count; ++i) {
        if (pos + 2 > len) return false;
        out_deltas.push_back(bes16(p + pos));
        pos += 2;
      }
    } else {
      for (size_t i = 0; i < run && out_deltas.size() < count; ++i) {
        if (pos >= len) return false;
        out_deltas.push_back(static_cast<int8_t>(p[pos++]));
      }
    }
  }
  return true;
}

void apply_gvar_to_contours(const uint8_t* gvar, size_t gvar_len, uint16_t gid,
                            const std::vector<float>& norm_coords,
                            std::vector<GlyphContour>& contours,
                            float* advance_delta_out) {
  if (!gvar || gvar_len < 20 || norm_coords.empty()) return;
  if (be16(gvar) != 1) return;
  uint16_t axis_cnt = be16(gvar + 4);
  uint16_t shared_tuple_cnt = be16(gvar + 6);
  uint32_t shared_tuples_off = be32(gvar + 8);
  uint16_t glyph_cnt = be16(gvar + 12);
  uint16_t flags = be16(gvar + 14);
  uint32_t data_array_off = be32(gvar + 16);
  if (gid >= glyph_cnt || axis_cnt == 0 || axis_cnt > 64) return;
  bool long_offs = (flags & 1u) != 0;
  size_t off_tbl = 20u;
  uint32_t goff = 0, gend = 0;
  if (long_offs) {
    if (off_tbl + (static_cast<size_t>(gid) + 2u) * 4u > gvar_len) return;
    goff = be32(gvar + off_tbl + static_cast<size_t>(gid) * 4u);
    gend = be32(gvar + off_tbl + (static_cast<size_t>(gid) + 1u) * 4u);
  } else {
    if (off_tbl + (static_cast<size_t>(gid) + 2u) * 2u > gvar_len) return;
    goff = static_cast<uint32_t>(be16(gvar + off_tbl + static_cast<size_t>(gid) * 2u)) * 2u;
    gend = static_cast<uint32_t>(be16(gvar + off_tbl + (static_cast<size_t>(gid) + 1u) * 2u)) * 2u;
  }
  if (gend <= goff || data_array_off > gvar_len || gend > gvar_len - data_array_off) return;
  const uint8_t* gd = gvar + data_array_off + goff;
  size_t gd_len = gend - goff;
  if (gd_len < 4) return;
  uint16_t tv_cnt_raw = be16(gd);
  uint16_t tv_cnt = tv_cnt_raw & 0x0FFFu;
  bool shared_pts_flag = (tv_cnt_raw & 0x8000u) != 0;
  size_t ser_off = be16(gd + 2);
  if (ser_off > gd_len) return;

  size_t n_real_pts = 0;
  for (const auto& gc : contours) n_real_pts += gc.pts.size();
  const uint32_t total_pts = static_cast<uint32_t>(n_real_pts + 4u);  // +4 phantom points

  size_t ser_pos = ser_off;
  std::vector<uint32_t> shared_pts;
  bool shared_all = false;
  if (shared_pts_flag) {
    if (!read_gvar_packed_points(gd, gd_len, ser_pos, total_pts, shared_pts, shared_all)) return;
  }

  std::vector<float> orig_x(n_real_pts, 0.0f), orig_y(n_real_pts, 0.0f);
  std::vector<std::pair<size_t, size_t>> contour_spans;
  contour_spans.reserve(contours.size());
  {
    size_t pi = 0;
    for (const auto& gc : contours) {
      size_t start = pi;
      for (const auto& pt : gc.pts) {
        orig_x[pi] = pt.x;
        orig_y[pi] = pt.y;
        ++pi;
      }
      if (pi > start) contour_spans.emplace_back(start, pi);
    }
  }
  auto iup_axis = [](const std::vector<float>& coords, const std::vector<uint8_t>& touched,
                     std::vector<float>& deltas, size_t c0, size_t c1) {
    size_t n = c1 - c0;
    if (n < 2) return;
    size_t first_t = c1;
    size_t tcnt = 0;
    for (size_t i = c0; i < c1; ++i) {
      if (touched[i]) {
        if (first_t == c1) first_t = i;
        ++tcnt;
      }
    }
    if (tcnt == 0 || tcnt == n) return;
    if (tcnt == 1) {
      float dv = deltas[first_t];
      for (size_t i = c0; i < c1; ++i) {
        if (!touched[i]) deltas[i] = dv;
      }
      return;
    }
    size_t p1 = first_t;
    do {
      size_t p2 = p1 + 1;
      if (p2 == c1) p2 = c0;
      while (!touched[p2]) {
        ++p2;
        if (p2 == c1) p2 = c0;
      }
      float x1 = coords[p1], x2 = coords[p2];
      float d1 = deltas[p1], d2 = deltas[p2];
      float lo_x = x1, hi_x = x2, lo_d = d1, hi_d = d2;
      if (x1 > x2) { lo_x = x2; hi_x = x1; lo_d = d2; hi_d = d1; }
      size_t k = p1 + 1;
      if (k == c1) k = c0;
      while (k != p2) {
        float xk = coords[k];
        if (lo_x == hi_x) {
          deltas[k] = (std::fabs(d1 - d2) < 1e-6f) ? d1 : 0.0f;
        } else if (xk <= lo_x) {
          deltas[k] = lo_d;
        } else if (xk >= hi_x) {
          deltas[k] = hi_d;
        } else {
          deltas[k] = lo_d + (hi_d - lo_d) * ((xk - lo_x) / (hi_x - lo_x));
        }
        ++k;
        if (k == c1) k = c0;
      }
      p1 = p2;
    } while (p1 != first_t);
  };

  std::vector<float> acc_dx(total_pts, 0.0f);
  std::vector<float> acc_dy(total_pts, 0.0f);
  std::vector<float> tdx, tdy;
  std::vector<uint8_t> touched;
  size_t hdr_pos = 4u;
  for (uint16_t t = 0; t < tv_cnt; ++t) {
    if (hdr_pos + 4u > ser_off || hdr_pos + 4u > gd_len) break;
    uint16_t vdsz = be16(gd + hdr_pos);
    uint16_t tidx = be16(gd + hdr_pos + 2);
    hdr_pos += 4u;
    std::vector<float> peak(axis_cnt, 0.0f), istart(axis_cnt, 0.0f), iend(axis_cnt, 0.0f);
    bool has_peak = (tidx & 0x8000u) != 0;
    bool has_inter = (tidx & 0x4000u) != 0;
    bool has_priv_pts = (tidx & 0x2000u) != 0;
    uint16_t st_idx = tidx & 0x0FFFu;
    if (has_peak) {
      if (hdr_pos + static_cast<size_t>(axis_cnt) * 2u > ser_off) break;
      for (uint16_t a = 0; a < axis_cnt; ++a) { peak[a] = rd_f2dot14(gd + hdr_pos); hdr_pos += 2u; }
    } else if (st_idx < shared_tuple_cnt &&
               shared_tuples_off <= gvar_len &&
               (static_cast<size_t>(st_idx) + 1u) * axis_cnt * 2u <= gvar_len - shared_tuples_off) {
      const uint8_t* sp = gvar + shared_tuples_off + static_cast<size_t>(st_idx) * axis_cnt * 2u;
      for (uint16_t a = 0; a < axis_cnt; ++a) peak[a] = rd_f2dot14(sp + a * 2u);
    }
    if (has_inter) {
      if (hdr_pos + static_cast<size_t>(axis_cnt) * 4u > ser_off) break;
      for (uint16_t a = 0; a < axis_cnt; ++a) { istart[a] = rd_f2dot14(gd + hdr_pos); hdr_pos += 2u; }
      for (uint16_t a = 0; a < axis_cnt; ++a) { iend[a] = rd_f2dot14(gd + hdr_pos); hdr_pos += 2u; }
    }
    if (vdsz > gd_len - ser_pos) break;
    size_t t_end = ser_pos + vdsz;
    size_t tp = ser_pos;
    ser_pos = t_end;

    float scalar = 1.0f;
    for (uint16_t a = 0; a < axis_cnt; ++a) {
      float pk = peak[a];
      if (pk == 0.0f) continue;
      float c = (a < norm_coords.size()) ? norm_coords[a] : 0.0f;
      if (c == 0.0f) { scalar = 0.0f; break; }
      if (has_inter) {
        if (c < istart[a] || c > iend[a]) { scalar = 0.0f; break; }
        if (c < pk) scalar *= (pk - istart[a] > 1e-6f) ? ((c - istart[a]) / (pk - istart[a])) : 0.0f;
        else if (c > pk) scalar *= (iend[a] - pk > 1e-6f) ? ((iend[a] - c) / (iend[a] - pk)) : 0.0f;
      } else {
        if ((pk > 0.0f && (c < 0.0f || c > pk)) || (pk < 0.0f && (c > 0.0f || c < pk))) {
          scalar = 0.0f;
          break;
        }
        scalar *= (c / pk);
      }
    }
    if (scalar == 0.0f) continue;

    std::vector<uint32_t> priv_pts;
    bool all_pts = shared_all;
    const std::vector<uint32_t>* pts_ref = &shared_pts;
    if (has_priv_pts) {
      if (!read_gvar_packed_points(gd, t_end, tp, total_pts, priv_pts, all_pts)) continue;
      pts_ref = &priv_pts;
    }
    size_t dcnt = all_pts ? static_cast<size_t>(total_pts) : pts_ref->size();
    std::vector<int32_t> dxs, dys;
    if (!read_gvar_packed_deltas(gd, t_end, tp, dcnt, dxs)) continue;
    if (!read_gvar_packed_deltas(gd, t_end, tp, dcnt, dys)) continue;
    if (all_pts) {
      for (size_t i = 0; i < dcnt && i < total_pts; ++i) {
        acc_dx[i] += scalar * static_cast<float>(dxs[i]);
        acc_dy[i] += scalar * static_cast<float>(dys[i]);
      }
    } else {
      tdx.assign(total_pts, 0.0f);
      tdy.assign(total_pts, 0.0f);
      touched.assign(total_pts, 0);
      for (size_t i = 0; i < dcnt; ++i) {
        uint32_t pidx = (*pts_ref)[i];
        if (pidx < total_pts) {
          tdx[pidx] = static_cast<float>(dxs[i]);
          tdy[pidx] = static_cast<float>(dys[i]);
          touched[pidx] = 1;
        }
      }
      // OpenType gvar IUP: interpolate untouched points along each contour for sparse tuples.
      for (const auto& [c0, c1] : contour_spans) {
        iup_axis(orig_x, touched, tdx, c0, c1);
        iup_axis(orig_y, touched, tdy, c0, c1);
      }
      for (uint32_t i = 0; i < total_pts; ++i) {
        acc_dx[i] += scalar * tdx[i];
        acc_dy[i] += scalar * tdy[i];
      }
    }
  }

  size_t pidx = 0;
  for (auto& gc : contours) {
    for (auto& pt : gc.pts) {
      pt.x += acc_dx[pidx];
      pt.y += acc_dy[pidx];
      ++pidx;
    }
  }
  if (advance_delta_out && n_real_pts + 1u < total_pts) {
    *advance_delta_out = acc_dx[n_real_pts + 1u] - acc_dx[n_real_pts];
  }
}

struct TableSpan {
  const uint8_t* ptr = nullptr;
  size_t len = 0;
};

bool inflate_woff_table(const uint8_t* src, size_t slen, size_t orig_len, std::vector<uint8_t>& out) {
  if (orig_len > FontEngine::kMaxFontBytes) return false;
  out.resize(orig_len);
  uLongf dst_len = static_cast<uLongf>(orig_len);
  if (uncompress(out.data(), &dst_len, src, static_cast<uLong>(slen)) != Z_OK) return false;
  out.resize(dst_len);
  return true;
}

bool decompress_brotli(const uint8_t* src, size_t slen, size_t max_out, std::vector<uint8_t>& out) {
  if (max_out > 12u * 1024u * 1024u) max_out = 12u * 1024u * 1024u;
  size_t avail_out = std::max<size_t>(1024, std::min(max_out, slen * 6 + 4096));
  out.resize(avail_out);
  BrotliDecoderState* st = BrotliDecoderCreateInstance(nullptr, nullptr, nullptr);
  if (!st) return false;
  size_t avail_in = slen;
  const uint8_t* next_in = src;
  size_t total = 0;
  BrotliDecoderResult rc = BROTLI_DECODER_RESULT_NEEDS_MORE_OUTPUT;
  while (rc == BROTLI_DECODER_RESULT_NEEDS_MORE_OUTPUT) {
    if (total == out.size()) {
      size_t nsz = std::min(max_out, out.size() * 2);
      if (nsz <= out.size()) { BrotliDecoderDestroyInstance(st); return false; }
      out.resize(nsz);
    }
    size_t space = out.size() - total;
    uint8_t* next_out = out.data() + total;
    rc = BrotliDecoderDecompressStream(st, &avail_in, &next_in, &space, &next_out, nullptr);
    total = static_cast<size_t>(next_out - out.data());
  }
  BrotliDecoderDestroyInstance(st);
  if (rc != BROTLI_DECODER_RESULT_SUCCESS) return false;
  out.resize(total);
  return true;
}

bool read_uint_base128(const uint8_t* d, size_t len, size_t& pos, uint32_t& out) {
  uint32_t accum = 0;
  for (int i = 0; i < 5; ++i) {
    if (pos >= len) return false;
    uint8_t b = d[pos++];
    if (i == 0 && b == 0x80) return false;
    if (accum & 0xFE000000u) return false;
    accum = (accum << 7) | (b & 0x7Fu);
    if ((b & 0x80u) == 0) { out = accum; return true; }
  }
  return false;
}

bool read_255_uint16(const uint8_t* d, size_t len, size_t& pos, uint16_t& out) {
  if (pos >= len) return false;
  uint8_t code = d[pos++];
  if (code == 253) {
    if (pos + 2 > len) return false;
    out = be16(d + pos);
    pos += 2;
  } else if (code == 254) {
    if (pos >= len) return false;
    out = static_cast<uint16_t>(d[pos++] + 253 + 253);
  } else if (code == 255) {
    if (pos >= len) return false;
    out = static_cast<uint16_t>(d[pos++] + 253);
  } else {
    out = code;
  }
  return true;
}

inline int16_t with_sign(uint8_t flag, int16_t base_val) noexcept {
  return (flag & 1u) ? base_val : static_cast<int16_t>(-base_val);
}

// Reconstruct WOFF2 transformed `glyf` table into a per-glyph vector of contours!
bool decode_woff2_transformed_glyf(const uint8_t* g, size_t glen,
                                   uint16_t num_glyphs,
                                   std::vector<std::vector<GlyphContour>>& out_glyphs) {
  // WOFF2 transformed glyf header (36 bytes):
  // version(4), numGlyphs(2), indexFormat(2), nContourSz(4), nPointsSz(4),
  // flagSz(4), glyphSz(4), compositeSz(4), bboxSz(4), instructionSz(4).
  if (glen < 36) return false;
  uint16_t option_flags = be16(g + 2);
  uint16_t hdr_nglyphs = be16(g + 4);
  if (hdr_nglyphs > 0) num_glyphs = hdr_nglyphs;
  if (num_glyphs > 32768) return false;
  uint32_t n_contour_sz = be32(g + 8);
  uint32_t n_points_sz = be32(g + 12);
  uint32_t flag_sz = be32(g + 16);
  uint32_t glyph_sz = be32(g + 20);
  uint32_t comp_sz = be32(g + 24);
  uint32_t bbox_sz = be32(g + 28);
  uint32_t instr_sz = be32(g + 32);
  size_t off = 36;
  auto take = [&](uint32_t sz, const uint8_t*& ptr, size_t& end_out) -> bool {
    if (off > glen || sz > glen - off) return false;
    ptr = g + off;
    off += sz;
    end_out = sz;
    return true;
  };
  const uint8_t *s_nc = nullptr, *s_np = nullptr, *s_fl = nullptr, *s_gl = nullptr,
                *s_co = nullptr, *s_bb = nullptr, *s_in = nullptr;
  size_t l_nc = 0, l_np = 0, l_fl = 0, l_gl = 0, l_co = 0, l_bb = 0, l_in = 0;
  if (!take(n_contour_sz, s_nc, l_nc) || !take(n_points_sz, s_np, l_np) ||
      !take(flag_sz, s_fl, l_fl) || !take(glyph_sz, s_gl, l_gl) ||
      !take(comp_sz, s_co, l_co) || !take(bbox_sz, s_bb, l_bb) ||
      !take(instr_sz, s_in, l_in)) {
    return false;
  }
  // Per WOFF2 spec §5.1, optionFlags bit 0 signals optional overlapSimpleBitmap[(numGlyphs+7)>>3].
  if (option_flags & 0x0001u) {
    size_t ov_sz = (static_cast<size_t>(num_glyphs) + 7u) >> 3;
    if (off > glen || ov_sz > glen - off) return false;
    off += ov_sz;
  }
  struct W2Comp {
    uint16_t flags = 0;
    uint16_t gid = 0;
    float arg1 = 0.0f, arg2 = 0.0f;
    float a = 1.0f, b = 0.0f, c = 0.0f, d = 1.0f;
  };
  out_glyphs.assign(num_glyphs, {});
  std::vector<std::vector<W2Comp>> comps;
  size_t p_nc = 0, p_np = 0, p_fl = 0, p_gl = 0, p_co = 0;
  for (uint16_t gid = 0; gid < num_glyphs; ++gid) {
    if (p_nc + 2 > l_nc) return false;
    int16_t nc = bes16(s_nc + p_nc);
    p_nc += 2;
    if (nc == 0) continue;
    if (nc < 0) {
      // Parse WOFF2 compositeStream records; defer expansion until all simple glyphs exist.
      if (comps.empty()) comps.resize(num_glyphs);
      bool more = true;
      bool has_instr = false;
      int guard = 0;
      while (more && p_co + 4 <= l_co && guard++ < 64) {
        W2Comp comp;
        comp.flags = be16(s_co + p_co);
        comp.gid = be16(s_co + p_co + 2);
        p_co += 4;
        if (comp.flags & 0x0001u) {
          if (p_co + 4 > l_co) return false;
          if (comp.flags & 0x0002u) {
            comp.arg1 = static_cast<float>(bes16(s_co + p_co));
            comp.arg2 = static_cast<float>(bes16(s_co + p_co + 2));
          }
          p_co += 4;
        } else {
          if (p_co + 2 > l_co) return false;
          if (comp.flags & 0x0002u) {
            comp.arg1 = static_cast<float>(static_cast<int8_t>(s_co[p_co]));
            comp.arg2 = static_cast<float>(static_cast<int8_t>(s_co[p_co + 1]));
          }
          p_co += 2;
        }
        auto rd_f2d14 = [&](size_t o) -> float { return bes16(s_co + o) / 16384.0f; };
        if (comp.flags & 0x0008u) {
          if (p_co + 2 > l_co) return false;
          comp.a = comp.d = rd_f2d14(p_co);
          p_co += 2;
        } else if (comp.flags & 0x0040u) {
          if (p_co + 4 > l_co) return false;
          comp.a = rd_f2d14(p_co);
          comp.d = rd_f2d14(p_co + 2);
          p_co += 4;
        } else if (comp.flags & 0x0080u) {
          if (p_co + 8 > l_co) return false;
          comp.a = rd_f2d14(p_co);
          comp.b = rd_f2d14(p_co + 2);
          comp.c = rd_f2d14(p_co + 4);
          comp.d = rd_f2d14(p_co + 6);
          p_co += 8;
        }
        if (comp.flags & 0x0100u) has_instr = true;
        comps[gid].push_back(comp);
        more = (comp.flags & 0x0020u) != 0;
      }
      // Per WOFF2 spec §5.1, composite glyphs with WE_HAVE_INSTRUCTIONS carry 255UInt16 instructionLength in glyphStream.
      if (has_instr) {
        uint16_t ilen = 0;
        if (!read_255_uint16(s_gl, l_gl, p_gl, ilen)) return false;
      }
      continue;
    }
    std::vector<uint16_t> np_per_c;
    uint32_t total_pts = 0;
    for (int c = 0; c < nc; ++c) {
      uint16_t npt = 0;
      if (!read_255_uint16(s_np, l_np, p_np, npt)) return false;
      np_per_c.push_back(npt);
      total_pts += npt;
      if (total_pts > 4096) return false;
    }
    int32_t x = 0, y = 0;
    for (int c = 0; c < nc; ++c) {
      GlyphContour gc;
      gc.pts.reserve(np_per_c[c]);
      for (uint16_t k = 0; k < np_per_c[c]; ++k) {
        if (p_fl >= l_fl) return false;
        uint8_t flag = s_fl[p_fl++];
        bool on_curve = ((flag >> 7) == 0);
        uint8_t f = flag & 0x7Fu;
        int16_t dx = 0, dy = 0;
        if (f < 10) {
          if (p_gl >= l_gl) return false;
          dy = with_sign(f, static_cast<int16_t>(((f & 14u) << 7) + s_gl[p_gl++]));
        } else if (f < 20) {
          if (p_gl >= l_gl) return false;
          dx = with_sign(f, static_cast<int16_t>((((f - 10) & 14u) << 7) + s_gl[p_gl++]));
        } else if (f < 84) {
          if (p_gl >= l_gl) return false;
          uint8_t b0 = s_gl[p_gl++];
          uint8_t off_f = f - 20;
          dx = with_sign(f, static_cast<int16_t>(1 + (off_f & 0x30u) + (b0 >> 4)));
          dy = with_sign(static_cast<uint8_t>(f >> 1), static_cast<int16_t>(1 + ((off_f & 0x0Cu) << 2) + (b0 & 0x0Fu)));
        } else if (f < 120) {
          if (p_gl + 2 > l_gl) return false;
          uint8_t off_f = f - 84;
          dx = with_sign(f, static_cast<int16_t>(1 + ((off_f / 12) << 8) + s_gl[p_gl]));
          dy = with_sign(static_cast<uint8_t>(f >> 1), static_cast<int16_t>(1 + (((off_f % 12) >> 2) << 8) + s_gl[p_gl + 1]));
          p_gl += 2;
        } else if (f < 124) {
          if (p_gl + 3 > l_gl) return false;
          uint8_t b0 = s_gl[p_gl], b1 = s_gl[p_gl + 1], b2 = s_gl[p_gl + 2];
          p_gl += 3;
          dx = with_sign(f, static_cast<int16_t>((b0 << 4) | (b1 >> 4)));
          dy = with_sign(static_cast<uint8_t>(f >> 1), static_cast<int16_t>(((b1 & 0x0Fu) << 8) | b2));
        } else {
          if (p_gl + 4 > l_gl) return false;
          dx = with_sign(f, static_cast<int16_t>(be16(s_gl + p_gl)));
          dy = with_sign(static_cast<uint8_t>(f >> 1), static_cast<int16_t>(be16(s_gl + p_gl + 2)));
          p_gl += 4;
        }
        x += dx;
        y += dy;
        gc.pts.push_back({static_cast<float>(x), static_cast<float>(y), on_curve});
      }
      if (!gc.pts.empty()) out_glyphs[gid].push_back(std::move(gc));
    }
    // Per WOFF2 spec §5.1, every simple glyph ends with a 255UInt16 instructionLength in glyphStream.
    uint16_t ilen = 0;
    if (!read_255_uint16(s_gl, l_gl, p_gl, ilen)) return false;
  }
  // Pass 2: resolve composite glyphs recursively (handles forward and nested references).
  if (!comps.empty()) {
    std::vector<uint8_t> resolving(num_glyphs, 0);
    auto resolve_comp = [&](auto&& self, uint16_t gid, int depth) -> void {
      if (depth > 4 || gid >= num_glyphs || comps[gid].empty() || !out_glyphs[gid].empty() || resolving[gid]) return;
      resolving[gid] = 1;
      std::vector<GlyphContour> merged;
      for (const auto& c : comps[gid]) {
        if (c.gid >= num_glyphs) continue;
        if (out_glyphs[c.gid].empty() && !comps[c.gid].empty()) self(self, c.gid, depth + 1);
        for (auto gc : out_glyphs[c.gid]) {
          for (auto& pt : gc.pts) {
            float nx = c.a * pt.x + c.c * pt.y + c.arg1;
            float ny = c.b * pt.x + c.d * pt.y + c.arg2;
            pt.x = nx;
            pt.y = ny;
          }
          merged.push_back(std::move(gc));
        }
      }
      out_glyphs[gid] = std::move(merged);
      resolving[gid] = 0;
    };
    for (uint16_t gid = 0; gid < num_glyphs; ++gid) {
      if (!comps[gid].empty()) resolve_comp(resolve_comp, gid, 0);
    }
  }
  return true;
}

// ---- OpenType kern (Format 0), GPOS PairPos (2/9), GSUB Single/Ligature (1/4/7), & RTL/Arabic ----
struct KernPair {
  uint32_t key = 0;  // (left_gid << 16) | right_gid
  int16_t val = 0;
};

struct GposPairSubtable {
  const uint8_t* ptr = nullptr;
  size_t len = 0;
  uint16_t format = 0;  // 1 or 2
  uint16_t vf1 = 0;
  uint16_t vf2 = 0;
  uint16_t cov_off = 0;
  // Format 1: PairSetOffsets
  uint16_t pair_set_count = 0;
  // Format 2: ClassDef1/2 + Class1Records
  uint16_t cd1_off = 0;
  uint16_t cd2_off = 0;
  uint16_t c1_count = 0;
  uint16_t c2_count = 0;
};

struct GposKernLookup {
  std::vector<GposPairSubtable> subtables;
};

struct GsubSubtable {
  const uint8_t* ptr = nullptr;
  size_t len = 0;
  uint16_t ltype = 0;   // 1 = SingleSubst, 4 = LigatureSubst
  uint16_t format = 0;
  uint16_t cov_off = 0;
};

struct GsubLookup {
  uint16_t flag = 0;
  std::vector<GsubSubtable> subtables;
};

struct GsubTableData {
  bool valid = false;
  std::vector<GsubLookup> lookups;
  std::vector<uint16_t> isol_lookups;
  std::vector<uint16_t> init_lookups;
  std::vector<uint16_t> medi_lookups;
  std::vector<uint16_t> fina_lookups;
  std::vector<uint16_t> rlig_lookups;
  std::vector<uint16_t> liga_lookups;
};

inline uint16_t ot_value_record_bytes(uint16_t vf) noexcept {
  uint16_t bits = vf & 0x00FFu;
  uint16_t cnt = 0;
  while (bits) {
    cnt += (bits & 1u);
    bits >>= 1;
  }
  return static_cast<uint16_t>(cnt * 2u);
}

inline int16_t ot_read_x_advance(const uint8_t* rec, uint16_t vf) noexcept {
  if ((vf & 0x0004u) == 0u) return 0;
  size_t off = 0;
  if (vf & 0x0001u) off += 2u;
  if (vf & 0x0002u) off += 2u;
  return bes16(rec + off);
}

int ot_lookup_coverage(const uint8_t* cov, size_t cov_len, uint16_t gid) noexcept {
  if (!cov || cov_len < 4u) return -1;
  uint16_t fmt = be16(cov);
  if (fmt == 1) {
    uint16_t cnt = be16(cov + 2);
    if (4u + static_cast<size_t>(cnt) * 2u > cov_len) return -1;
    uint32_t lo = 0, hi = cnt;
    while (lo < hi) {
      uint32_t mid = lo + (hi - lo) / 2u;
      uint16_t g = be16(cov + 4u + mid * 2u);
      if (g == gid) return static_cast<int>(mid);
      if (g < gid) lo = mid + 1u;
      else hi = mid;
    }
    return -1;
  }
  if (fmt == 2) {
    uint16_t cnt = be16(cov + 2);
    if (4u + static_cast<size_t>(cnt) * 6u > cov_len) return -1;
    uint32_t lo = 0, hi = cnt;
    while (lo < hi) {
      uint32_t mid = lo + (hi - lo) / 2u;
      size_t ro = 4u + static_cast<size_t>(mid) * 6u;
      uint16_t start_g = be16(cov + ro);
      uint16_t end_g = be16(cov + ro + 2);
      if (gid < start_g) hi = mid;
      else if (gid > end_g) lo = mid + 1u;
      else return static_cast<int>(be16(cov + ro + 4) + (gid - start_g));
    }
    return -1;
  }
  return -1;
}

uint16_t ot_lookup_class_def(const uint8_t* cd, size_t cd_len, uint16_t gid) noexcept {
  if (!cd || cd_len < 4u) return 0;
  uint16_t fmt = be16(cd);
  if (fmt == 1 && cd_len >= 6u) {
    uint16_t start_g = be16(cd + 2);
    uint16_t cnt = be16(cd + 4);
    if (gid < start_g || gid >= static_cast<uint32_t>(start_g) + cnt) return 0;
    size_t idx = gid - start_g;
    if (6u + (idx + 1u) * 2u > cd_len) return 0;
    return be16(cd + 6u + idx * 2u);
  }
  if (fmt == 2) {
    uint16_t cnt = be16(cd + 2);
    if (4u + static_cast<size_t>(cnt) * 6u > cd_len) return 0;
    uint32_t lo = 0, hi = cnt;
    while (lo < hi) {
      uint32_t mid = lo + (hi - lo) / 2u;
      size_t ro = 4u + static_cast<size_t>(mid) * 6u;
      uint16_t start_g = be16(cd + ro);
      uint16_t end_g = be16(cd + ro + 2);
      if (gid < start_g) hi = mid;
      else if (gid > end_g) lo = mid + 1u;
      else return be16(cd + ro + 4);
    }
    return 0;
  }
  return 0;
}

void collect_feature_lookup_indices(const uint8_t* tbl, size_t tlen, uint16_t feat_list_off,
                                    uint32_t target_tag, std::vector<uint16_t>& out_idxs,
                                    uint16_t lookup_count) {
  if (!tbl || feat_list_off >= tlen || tlen - feat_list_off < 2u) return;
  const uint8_t* fl = tbl + feat_list_off;
  size_t fl_len = tlen - feat_list_off;
  uint16_t feat_cnt = be16(fl);
  if (2u + static_cast<size_t>(feat_cnt) * 6u > fl_len) return;
  for (uint16_t i = 0; i < feat_cnt; ++i) {
    size_t rec = 2u + static_cast<size_t>(i) * 6u;
    if (be32(fl + rec) != target_tag) continue;
    uint16_t fo = be16(fl + rec + 4);
    if (fo >= fl_len || fl_len - fo < 4u) continue;
    const uint8_t* ft = fl + fo;
    uint16_t lcnt = be16(ft + 2);
    if (4u + static_cast<size_t>(lcnt) * 2u > fl_len - fo) continue;
    for (uint16_t j = 0; j < lcnt; ++j) {
      uint16_t li = be16(ft + 4u + j * 2u);
      if (li < lookup_count) out_idxs.push_back(li);
    }
  }
  std::sort(out_idxs.begin(), out_idxs.end());
  out_idxs.erase(std::unique(out_idxs.begin(), out_idxs.end()), out_idxs.end());
}

void parse_kern_format0(const uint8_t* kern, size_t klen, std::vector<KernPair>& out_pairs) {
  out_pairs.clear();
  if (!kern || klen < 4u) return;
  uint16_t ver = be16(kern);
  if (ver != 0u) return;  // Standard OpenType Format 0 kern table
  uint16_t nsub = be16(kern + 2);
  size_t pos = 4u;
  for (uint16_t s = 0; s < nsub && pos + 6u <= klen; ++s) {
    uint16_t slen = be16(kern + pos + 2);
    uint16_t cov = be16(kern + pos + 4);
    if (slen < 6u || pos + slen > klen) break;
    uint8_t fmt = static_cast<uint8_t>(cov >> 8);
    bool horiz = (cov & 0x0001u) != 0;
    bool minimum = (cov & 0x0002u) != 0;
    bool cross_stream = (cov & 0x0004u) != 0;
    if (fmt == 0 && horiz && !minimum && !cross_stream && slen >= 14u) {
      uint16_t npairs = be16(kern + pos + 6);
      size_t p_off = pos + 14u;
      if (npairs <= 32768u && 14u + static_cast<size_t>(npairs) * 6u <= slen) {
        out_pairs.reserve(out_pairs.size() + npairs);
        for (uint16_t i = 0; i < npairs; ++i) {
          uint16_t l = be16(kern + p_off + i * 6u);
          uint16_t r = be16(kern + p_off + i * 6u + 2u);
          int16_t v = bes16(kern + p_off + i * 6u + 4u);
          if (v != 0) out_pairs.push_back({(static_cast<uint32_t>(l) << 16) | r, v});
        }
        break;  // Use first valid horizontal Format 0 kerning subtable
      }
    }
    pos += slen;
  }
  std::sort(out_pairs.begin(), out_pairs.end(), [](const KernPair& a, const KernPair& b) {
    return a.key < b.key;
  });
}

void parse_gpos_kern(const uint8_t* gpos, size_t glen, std::vector<GposKernLookup>& out_lookups) {
  out_lookups.clear();
  if (!gpos || glen < 10u) return;
  uint16_t maj = be16(gpos);
  if (maj != 1u) return;
  uint16_t feat_off = be16(gpos + 6);
  uint16_t lookup_off = be16(gpos + 8);
  if (lookup_off >= glen || glen - lookup_off < 2u) return;
  const uint8_t* ll = gpos + lookup_off;
  size_t ll_len = glen - lookup_off;
  uint16_t lookup_cnt = be16(ll);
  if (2u + static_cast<size_t>(lookup_cnt) * 2u > ll_len) return;

  std::vector<uint16_t> kern_idxs;
  collect_feature_lookup_indices(gpos, glen, feat_off, str_to_tag("kern"), kern_idxs, lookup_cnt);
  if (kern_idxs.empty()) return;

  for (uint16_t li : kern_idxs) {
    uint16_t lo = be16(ll + 2u + static_cast<size_t>(li) * 2u);
    if (lo >= ll_len || ll_len - lo < 6u) continue;
    const uint8_t* lk = ll + lo;
    size_t lk_len = ll_len - lo;
    uint16_t ltype = be16(lk);
    uint16_t sub_cnt = be16(lk + 4);
    if (6u + static_cast<size_t>(sub_cnt) * 2u > lk_len) continue;
    GposKernLookup gkl;
    for (uint16_t si = 0; si < sub_cnt; ++si) {
      uint16_t so = be16(lk + 6u + static_cast<size_t>(si) * 2u);
      if (so >= lk_len || lk_len - so < 8u) continue;
      const uint8_t* st = lk + so;
      size_t st_len = lk_len - so;
      uint16_t eff_type = ltype;
      if (ltype == 9u) {  // ExtensionPos
        uint16_t ext_fmt = be16(st);
        uint16_t ext_type = be16(st + 2);
        uint32_t ext_off = be32(st + 4);
        if (ext_fmt != 1u || ext_type != 2u || ext_off >= st_len || st_len - ext_off < 8u) continue;
        st += ext_off;
        st_len -= ext_off;
        eff_type = ext_type;
      }
      if (eff_type != 2u) continue;  // PairPos
      uint16_t pfmt = be16(st);
      GposPairSubtable sub;
      sub.ptr = st;
      sub.len = st_len;
      sub.format = pfmt;
      sub.cov_off = be16(st + 2);
      sub.vf1 = be16(st + 4);
      sub.vf2 = be16(st + 6);
      if (sub.cov_off >= st_len) continue;
      uint16_t s1 = ot_value_record_bytes(sub.vf1);
      uint16_t s2 = ot_value_record_bytes(sub.vf2);
      if (s1 == 0 && s2 == 0) continue;
      if (pfmt == 1u && st_len >= 10u) {
        sub.pair_set_count = be16(st + 8);
        if (10u + static_cast<size_t>(sub.pair_set_count) * 2u <= st_len) {
          gkl.subtables.push_back(sub);
        }
      } else if (pfmt == 2u && st_len >= 16u) {
        sub.cd1_off = be16(st + 8);
        sub.cd2_off = be16(st + 10);
        sub.c1_count = be16(st + 12);
        sub.c2_count = be16(st + 14);
        size_t rec_sz = static_cast<size_t>(s1) + s2;
        size_t need = 16u + static_cast<size_t>(sub.c1_count) * sub.c2_count * rec_sz;
        if (sub.cd1_off < st_len && sub.cd2_off < st_len && need <= st_len) {
          gkl.subtables.push_back(sub);
        }
      }
    }
    if (!gkl.subtables.empty()) out_lookups.push_back(std::move(gkl));
  }
}

bool eval_gpos_pair_subtable(const GposPairSubtable& s, uint16_t g1, uint16_t g2, int32_t& out_adj) noexcept {
  int ci = ot_lookup_coverage(s.ptr + s.cov_off, s.len - s.cov_off, g1);
  if (ci < 0) return false;
  uint16_t s1 = ot_value_record_bytes(s.vf1);
  uint16_t s2 = ot_value_record_bytes(s.vf2);
  size_t pair_rec = static_cast<size_t>(s1) + s2;
  if (s.format == 1u) {
    if (static_cast<uint16_t>(ci) >= s.pair_set_count) return false;
    uint16_t ps_off = be16(s.ptr + 10u + static_cast<size_t>(ci) * 2u);
    if (ps_off >= s.len || s.len - ps_off < 2u) return false;
    const uint8_t* ps = s.ptr + ps_off;
    size_t ps_len = s.len - ps_off;
    uint16_t pvc = be16(ps);
    size_t stride = 2u + pair_rec;
    if (2u + static_cast<size_t>(pvc) * stride > ps_len) return false;
    uint32_t lo = 0, hi = pvc;
    while (lo < hi) {
      uint32_t mid = lo + (hi - lo) / 2u;
      const uint8_t* pvr = ps + 2u + static_cast<size_t>(mid) * stride;
      uint16_t sg = be16(pvr);
      if (sg < g2) lo = mid + 1u;
      else if (sg > g2) hi = mid;
      else {
        int32_t adj = ot_read_x_advance(pvr + 2u, s.vf1);
        if (s.vf2 & 0x0004u) adj += ot_read_x_advance(pvr + 2u + s1, s.vf2);
        out_adj = adj;
        return true;
      }
    }
    return false;
  }
  if (s.format == 2u) {
    uint16_t c1 = ot_lookup_class_def(s.ptr + s.cd1_off, s.len - s.cd1_off, g1);
    uint16_t c2 = ot_lookup_class_def(s.ptr + s.cd2_off, s.len - s.cd2_off, g2);
    if (c1 >= s.c1_count || c2 >= s.c2_count) return false;
    size_t off = 16u + (static_cast<size_t>(c1) * s.c2_count + c2) * pair_rec;
    if (off + pair_rec > s.len) return false;
    int32_t adj = ot_read_x_advance(s.ptr + off, s.vf1);
    if (s.vf2 & 0x0004u) adj += ot_read_x_advance(s.ptr + off + s1, s.vf2);
    out_adj = adj;
    return true;
  }
  return false;
}

void parse_gsub_table(const uint8_t* gsub, size_t glen, GsubTableData& out) {
  out = GsubTableData{};
  if (!gsub || glen < 10u || be16(gsub) != 1u) return;
  uint16_t feat_off = be16(gsub + 6);
  uint16_t lookup_off = be16(gsub + 8);
  if (lookup_off >= glen || glen - lookup_off < 2u) return;
  const uint8_t* ll = gsub + lookup_off;
  size_t ll_len = glen - lookup_off;
  uint16_t lookup_cnt = be16(ll);
  if (lookup_cnt == 0 || lookup_cnt > 1024u || 2u + static_cast<size_t>(lookup_cnt) * 2u > ll_len) return;

  out.lookups.resize(lookup_cnt);
  for (uint16_t li = 0; li < lookup_cnt; ++li) {
    uint16_t lo = be16(ll + 2u + static_cast<size_t>(li) * 2u);
    if (lo >= ll_len || ll_len - lo < 6u) continue;
    const uint8_t* lk = ll + lo;
    size_t lk_len = ll_len - lo;
    uint16_t ltype = be16(lk);
    uint16_t lflag = be16(lk + 2);
    uint16_t sub_cnt = be16(lk + 4);
    if (6u + static_cast<size_t>(sub_cnt) * 2u > lk_len) continue;
    GsubLookup gl;
    gl.flag = lflag;
    for (uint16_t si = 0; si < sub_cnt; ++si) {
      uint16_t so = be16(lk + 6u + static_cast<size_t>(si) * 2u);
      if (so >= lk_len || lk_len - so < 6u) continue;
      const uint8_t* st = lk + so;
      size_t st_len = lk_len - so;
      uint16_t eff_type = ltype;
      if (ltype == 7u) {  // ExtensionSubst
        if (st_len < 8u) continue;
        uint16_t ext_fmt = be16(st);
        uint16_t ext_type = be16(st + 2);
        uint32_t ext_off = be32(st + 4);
        if (ext_fmt != 1u || (ext_type != 1u && ext_type != 4u) ||
            ext_off >= st_len || st_len - ext_off < 6u) continue;
        st += ext_off;
        st_len -= ext_off;
        eff_type = ext_type;
      }
      if (eff_type != 1u && eff_type != 4u) continue;
      uint16_t fmt = be16(st);
      uint16_t cov_off = be16(st + 2);
      if (cov_off >= st_len) continue;
      if (eff_type == 1u && (fmt == 1u || fmt == 2u)) {
        gl.subtables.push_back({st, st_len, 1u, fmt, cov_off});
      } else if (eff_type == 4u && fmt == 1u) {
        uint16_t set_cnt = be16(st + 4);
        if (6u + static_cast<size_t>(set_cnt) * 2u <= st_len) {
          gl.subtables.push_back({st, st_len, 4u, fmt, cov_off});
        }
      }
    }
    out.lookups[li] = std::move(gl);
  }
  collect_feature_lookup_indices(gsub, glen, feat_off, str_to_tag("isol"), out.isol_lookups, lookup_cnt);
  collect_feature_lookup_indices(gsub, glen, feat_off, str_to_tag("init"), out.init_lookups, lookup_cnt);
  collect_feature_lookup_indices(gsub, glen, feat_off, str_to_tag("medi"), out.medi_lookups, lookup_cnt);
  collect_feature_lookup_indices(gsub, glen, feat_off, str_to_tag("fina"), out.fina_lookups, lookup_cnt);
  collect_feature_lookup_indices(gsub, glen, feat_off, str_to_tag("rlig"), out.rlig_lookups, lookup_cnt);
  collect_feature_lookup_indices(gsub, glen, feat_off, str_to_tag("liga"), out.liga_lookups, lookup_cnt);
  out.valid = !out.isol_lookups.empty() || !out.init_lookups.empty() || !out.medi_lookups.empty() ||
              !out.fina_lookups.empty() || !out.rlig_lookups.empty() || !out.liga_lookups.empty();
}

bool gsub_apply_single(const GsubTableData& gsub, const std::vector<uint16_t>& lookup_idxs,
                       uint16_t gid, uint16_t& out_gid) noexcept {
  for (uint16_t li : lookup_idxs) {
    if (li >= gsub.lookups.size()) continue;
    for (const auto& st : gsub.lookups[li].subtables) {
      if (st.ltype != 1u) continue;
      int ci = ot_lookup_coverage(st.ptr + st.cov_off, st.len - st.cov_off, gid);
      if (ci < 0) continue;
      if (st.format == 1u && st.len >= 6u) {
        int16_t delta = bes16(st.ptr + 4);
        out_gid = static_cast<uint16_t>(static_cast<int32_t>(gid) + delta);
        return true;
      }
      if (st.format == 2u && st.len >= 6u) {
        uint16_t gcnt = be16(st.ptr + 4);
        if (static_cast<uint16_t>(ci) < gcnt && 6u + (static_cast<size_t>(ci) + 1u) * 2u <= st.len) {
          out_gid = be16(st.ptr + 6u + static_cast<size_t>(ci) * 2u);
          return true;
        }
      }
    }
  }
  return false;
}

bool is_arabic_transparent_cp(uint32_t cp) noexcept {
  return (cp >= 0x0610u && cp <= 0x061Au) || (cp >= 0x064Bu && cp <= 0x065Fu) ||
         cp == 0x0670u || (cp >= 0x06D6u && cp <= 0x06DCu) ||
         (cp >= 0x06DFu && cp <= 0x06E4u) || (cp >= 0x06E7u && cp <= 0x06E8u) ||
         (cp >= 0x06EAu && cp <= 0x06EDu);
}

bool is_arabic_script_cp(uint32_t cp) noexcept {
  return (cp >= 0x0600u && cp <= 0x06FFu) || (cp >= 0x0750u && cp <= 0x077Fu) ||
         (cp >= 0x08A0u && cp <= 0x08FFu);
}

bool is_rtl_strong_cp(uint32_t cp) noexcept {
  return (cp >= 0x0590u && cp <= 0x05FFu) || (cp >= 0xFB1Du && cp <= 0xFB4Fu) ||
         is_arabic_script_cp(cp) ||
         (cp >= 0xFB50u && cp <= 0xFDFFu) || (cp >= 0xFE70u && cp <= 0xFEFFu);
}

enum class ArabJoin : uint8_t { None = 0, Right = 1, Dual = 2, Transparent = 3 };

ArabJoin arabic_joining_type(uint32_t cp) noexcept {
  if (is_arabic_transparent_cp(cp)) return ArabJoin::Transparent;
  if (cp == 0x0640u) return ArabJoin::Dual;  // Tatweel
  switch (cp) {
    case 0x0621u: return ArabJoin::None;
    case 0x0622u: case 0x0623u: case 0x0624u: case 0x0625u: case 0x0627u:
    case 0x0629u: case 0x062Fu: case 0x0630u: case 0x0631u: case 0x0632u:
    case 0x0648u: case 0x0649u: case 0x0671u: case 0x0698u:
      return ArabJoin::Right;
    default: break;
  }
  if ((cp >= 0x0626u && cp <= 0x064Au) ||
      cp == 0x067Eu || cp == 0x0686u || cp == 0x06A9u || cp == 0x06AFu || cp == 0x06CCu) {
    return ArabJoin::Dual;
  }
  return ArabJoin::None;
}

// Unicode Arabic Presentation Forms-B fallback for U+0621..U+064A: {isol, fina, init, medi}.
uint16_t arabic_pres_form_b(uint32_t cp, uint8_t form) noexcept {
  if (cp < 0x0621u || cp > 0x064Au || form > 3u) return 0;
  static constexpr uint16_t kForms[42][4] = {
      {0xFE80, 0x0000, 0x0000, 0x0000}, // 0621 hamza
      {0xFE81, 0xFE82, 0x0000, 0x0000}, // 0622 madda alef
      {0xFE83, 0xFE84, 0x0000, 0x0000}, // 0623 hamza above alef
      {0xFE85, 0xFE86, 0x0000, 0x0000}, // 0624 hamza above waw
      {0xFE87, 0xFE88, 0x0000, 0x0000}, // 0625 hamza below alef
      {0xFE89, 0xFE8A, 0xFE8B, 0xFE8C}, // 0626 yeh hamza
      {0xFE8D, 0xFE8E, 0x0000, 0x0000}, // 0627 alef
      {0xFE8F, 0xFE90, 0xFE91, 0xFE92}, // 0628 beh
      {0xFE93, 0xFE94, 0x0000, 0x0000}, // 0629 teh marbuta
      {0xFE95, 0xFE96, 0xFE97, 0xFE98}, // 062A teh
      {0xFE99, 0xFE9A, 0xFE9B, 0xFE9C}, // 062B theh
      {0xFE9D, 0xFE9E, 0xFE9F, 0xFEA0}, // 062C jeem
      {0xFEA1, 0xFEA2, 0xFEA3, 0xFEA4}, // 062D hah
      {0xFEA5, 0xFEA6, 0xFEA7, 0xFEA8}, // 062E khah
      {0xFEA9, 0xFEAA, 0x0000, 0x0000}, // 062F dal
      {0xFEAB, 0xFEAC, 0x0000, 0x0000}, // 0630 thal
      {0xFEAD, 0xFEAE, 0x0000, 0x0000}, // 0631 reh
      {0xFEAF, 0xFEB0, 0x0000, 0x0000}, // 0632 zain
      {0xFEB1, 0xFEB2, 0xFEB3, 0xFEB4}, // 0633 seen
      {0xFEB5, 0xFEB6, 0xFEB7, 0xFEB8}, // 0634 sheen
      {0xFEB9, 0xFEBA, 0xFEBB, 0xFEBC}, // 0635 sad
      {0xFEBD, 0xFEBE, 0xFEBF, 0xFEC0}, // 0636 dad
      {0xFEC1, 0xFEC2, 0xFEC3, 0xFEC4}, // 0637 tah
      {0xFEC5, 0xFEC6, 0xFEC7, 0xFEC8}, // 0638 zah
      {0xFEC9, 0xFECA, 0xFECB, 0xFECC}, // 0639 ain
      {0xFECD, 0xFECE, 0xFECF, 0xFED0}, // 063A ghain
      {0, 0, 0, 0}, {0, 0, 0, 0}, {0, 0, 0, 0}, {0, 0, 0, 0}, {0, 0, 0, 0}, // 063B..063F
      {0x0640, 0x0640, 0x0640, 0x0640}, // 0640 tatweel
      {0xFED1, 0xFED2, 0xFED3, 0xFED4}, // 0641 feh
      {0xFED5, 0xFED6, 0xFED7, 0xFED8}, // 0642 qaf
      {0xFED9, 0xFEDA, 0xFEDB, 0xFEDC}, // 0643 kaf
      {0xFEDD, 0xFEDE, 0xFEDF, 0xFEE0}, // 0644 lam
      {0xFEE1, 0xFEE2, 0xFEE3, 0xFEE4}, // 0645 meem
      {0xFEE5, 0xFEE6, 0xFEE7, 0xFEE8}, // 0646 noon
      {0xFEE9, 0xFEEA, 0xFEEB, 0xFEEC}, // 0647 heh
      {0xFEED, 0xFEEE, 0x0000, 0x0000}, // 0648 waw
      {0xFEEF, 0xFEF0, 0x0000, 0x0000}, // 0649 alef maksura
      {0xFEF1, 0xFEF2, 0xFEF3, 0xFEF4}, // 064A yeh
  };
  return kForms[cp - 0x0621u][form];
}

uint16_t arabic_lam_alif_pres_form(uint32_t alif_cp, bool prev_joined) noexcept {
  switch (alif_cp) {
    case 0x0622u: return prev_joined ? 0xFEF6u : 0xFEF5u;
    case 0x0623u: return prev_joined ? 0xFEF8u : 0xFEF7u;
    case 0x0625u: return prev_joined ? 0xFEFAu : 0xFEF9u;
    case 0x0627u: return prev_joined ? 0xFEFCu : 0xFEFBu;
    default: return 0;
  }
}

uint32_t mirror_rtl_bracket(uint32_t cp) noexcept {
  switch (cp) {
    case '(': return ')';
    case ')': return '(';
    case '[': return ']';
    case ']': return '[';
    case '{': return '}';
    case '}': return '{';
    case '<': return '>';
    case '>': return '<';
    default: return cp;
  }
}

void gsub_apply_ligatures(const GsubTableData& gsub, const std::vector<uint16_t>& lookup_idxs,
                          std::vector<uint16_t>& gids, std::vector<bool>& is_mark,
                          std::vector<uint32_t>& src_cps) {
  if (lookup_idxs.empty() || gids.size() < 2u) return;
  for (uint16_t li : lookup_idxs) {
    if (li >= gsub.lookups.size()) continue;
    const auto& lk = gsub.lookups[li];
    if (lk.subtables.empty()) continue;
    const bool ignore_marks = (lk.flag & 0x0008u) != 0;
    std::vector<uint16_t> out_g;
    std::vector<bool> out_m;
    std::vector<uint32_t> out_c;
    out_g.reserve(gids.size());
    out_m.reserve(gids.size());
    out_c.reserve(gids.size());
    for (size_t i = 0; i < gids.size(); ) {
      bool matched = false;
      for (const auto& st : lk.subtables) {
        if (st.ltype != 4u || st.format != 1u) continue;
        int ci = ot_lookup_coverage(st.ptr + st.cov_off, st.len - st.cov_off, gids[i]);
        if (ci < 0) continue;
        uint16_t set_cnt = be16(st.ptr + 4);
        if (static_cast<uint16_t>(ci) >= set_cnt) continue;
        uint16_t ls_off = be16(st.ptr + 6u + static_cast<size_t>(ci) * 2u);
        if (ls_off >= st.len || st.len - ls_off < 2u) continue;
        const uint8_t* ls = st.ptr + ls_off;
        size_t ls_len = st.len - ls_off;
        uint16_t lig_cnt = be16(ls);
        if (2u + static_cast<size_t>(lig_cnt) * 2u > ls_len) continue;
        for (uint16_t k = 0; k < lig_cnt; ++k) {
          uint16_t lo = be16(ls + 2u + static_cast<size_t>(k) * 2u);
          if (lo >= ls_len || ls_len - lo < 4u) continue;
          const uint8_t* lig = ls + lo;
          size_t lig_len = ls_len - lo;
          uint16_t lig_gid = be16(lig);
          uint16_t comp_cnt = be16(lig + 2);
          if (comp_cnt < 2u || comp_cnt > 8u ||
              4u + static_cast<size_t>(comp_cnt - 1u) * 2u > lig_len) continue;
          std::vector<size_t> skip_marks;
          size_t pos = i + 1u;
          bool ok = true;
          for (uint16_t c = 1u; c < comp_cnt; ++c) {
            while (ignore_marks && pos < gids.size() && pos < is_mark.size() && is_mark[pos]) {
              skip_marks.push_back(pos++);
            }
            if (pos >= gids.size() || gids[pos] != be16(lig + 4u + static_cast<size_t>(c - 1u) * 2u)) {
              ok = false;
              break;
            }
            ++pos;
          }
          if (ok) {
            out_g.push_back(lig_gid);
            out_m.push_back(false);
            out_c.push_back(i < src_cps.size() ? src_cps[i] : 0u);
            for (size_t mp : skip_marks) {
              out_g.push_back(gids[mp]);
              out_m.push_back(true);
              out_c.push_back(mp < src_cps.size() ? src_cps[mp] : 0u);
            }
            i = pos;
            matched = true;
            break;
          }
        }
        if (matched) break;
      }
      if (!matched) {
        out_g.push_back(gids[i]);
        out_m.push_back(i < is_mark.size() ? is_mark[i] : false);
        out_c.push_back(i < src_cps.size() ? src_cps[i] : 0u);
        ++i;
      }
    }
    gids.swap(out_g);
    is_mark.swap(out_m);
    src_cps.swap(out_c);
  }
}

struct ShapedGlyph {
  uint16_t gid = 0;
  int32_t kern_before = 0;  // font design units from GPOS kern or kern Format 0
  uint32_t src_cp = 0;
};

}  // namespace

std::vector<std::pair<std::string, float>> parse_font_variation_settings(std::string_view css) {
  std::vector<std::pair<std::string, float>> out;
  auto trim_ws = [](std::string_view sv) -> std::string_view {
    while (!sv.empty() && std::isspace(static_cast<unsigned char>(sv.front()))) sv.remove_prefix(1);
    while (!sv.empty() && std::isspace(static_cast<unsigned char>(sv.back()))) sv.remove_suffix(1);
    return sv;
  };
  css = trim_ws(css);
  if (css.empty() || css == "normal" || css == "NORMAL" || css == "Normal") return out;
  size_t pos = 0;
  while (pos < css.size() && out.size() < 16u) {
    size_t comma = css.find(',', pos);
    std::string_view part = trim_ws(comma == std::string_view::npos ? css.substr(pos) : css.substr(pos, comma - pos));
    pos = (comma == std::string_view::npos) ? css.size() : (comma + 1u);
    if (part.size() < 7u) continue;
    char q = part.front();
    if (q != '"' && q != '\'') continue;
    if (part[5] != q) continue;
    std::string_view tag = part.substr(1, 4);
    bool tag_ok = true;
    for (char c : tag) {
      if (static_cast<unsigned char>(c) < 0x20u || static_cast<unsigned char>(c) > 0x7Eu) {
        tag_ok = false;
        break;
      }
    }
    if (!tag_ok) continue;
    std::string_view val_sv = trim_ws(part.substr(6));
    if (val_sv.empty()) continue;
    std::string val_s(val_sv);
    char* ep = nullptr;
    float fv = std::strtof(val_s.c_str(), &ep);
    if (ep == val_s.c_str() || !std::isfinite(fv)) continue;
    while (*ep != '\0' && std::isspace(static_cast<unsigned char>(*ep))) ++ep;
    if (*ep != '\0') continue;
    // Per CSS Fonts Module 4, later duplicate tags overwrite earlier ones.
    bool updated = false;
    for (auto& kv : out) {
      if (kv.first == tag) { kv.second = fv; updated = true; break; }
    }
    if (!updated) out.emplace_back(std::string(tag), fv);
  }
  return out;
}

struct LoadedFont {
  std::vector<uint8_t> raw_storage;
  std::vector<std::vector<uint8_t>> extra_storage;
  std::unordered_map<uint32_t, TableSpan> tables;
  std::vector<std::vector<GlyphContour>> woff2_glyphs;
  bool use_woff2_glyphs = false;
  bool hmtx_transformed = false;
  bool is_cff = false;
  CffData cff;
  HvarData hvar;
  std::vector<KernPair> kern_pairs;
  std::vector<GposKernLookup> gpos_kern;
  GsubTableData gsub;
  std::vector<VarAxis> var_axes;
  std::vector<float> active_norm_coords;
  uint32_t active_var_hash = 0;

  uint16_t units_per_em = 1000;
  int16_t ascender = 800;
  int16_t descender = -200;
  int16_t line_gap = 0;
  int16_t index_to_loc_format = 0;
  uint16_t num_glyphs = 0;
  uint16_t num_h_metrics = 0;
  std::vector<uint16_t> advances;

  // cmap lookup
  const uint8_t* cmap_fmt4 = nullptr;
  size_t cmap_fmt4_len = 0;
  const uint8_t* cmap_fmt12 = nullptr;
  size_t cmap_fmt12_len = 0;
  const uint8_t* cmap_fmt0 = nullptr;
  size_t cmap_fmt0_len = 0;

  // Per-font LRU glyph cache (bounded to FontEngine::kMaxCachedGlyphs)
  mutable std::list<CacheKey> lru_order;
  mutable std::unordered_map<CacheKey, std::pair<GlyphBitmap, std::list<CacheKey>::iterator>, CacheKeyHash> cache;

  TableSpan find_table(const char tag[4]) const {
    uint32_t k = (static_cast<uint32_t>(static_cast<uint8_t>(tag[0])) << 24) |
                 (static_cast<uint32_t>(static_cast<uint8_t>(tag[1])) << 16) |
                 (static_cast<uint32_t>(static_cast<uint8_t>(tag[2])) << 8) |
                 static_cast<uint8_t>(tag[3]);
    auto it = tables.find(k);
    return it == tables.end() ? TableSpan{} : it->second;
  }

  uint16_t lookup_gid(uint32_t cp) const {
    if (cmap_fmt12 && cmap_fmt12_len >= 16) {
      uint32_t ngroups = be32(cmap_fmt12 + 12);
      for (uint32_t i = 0; i < ngroups && 16u + (i + 1) * 12u <= cmap_fmt12_len; ++i) {
        uint32_t start = be32(cmap_fmt12 + 16 + i * 12);
        uint32_t end = be32(cmap_fmt12 + 20 + i * 12);
        if (cp < start) break;
        if (cp <= end) {
          uint32_t sgid = be32(cmap_fmt12 + 24 + i * 12);
          return static_cast<uint16_t>(sgid + (cp - start));
        }
      }
    }
    if (cmap_fmt4 && cmap_fmt4_len >= 16 && cp <= 0xFFFFu) {
      uint16_t seg_count_x2 = be16(cmap_fmt4 + 6);
      uint16_t seg_count = seg_count_x2 / 2;
      size_t end_off = 14;
      size_t start_off = end_off + seg_count_x2 + 2;
      size_t delta_off = start_off + seg_count_x2;
      size_t range_off = delta_off + seg_count_x2;
      if (range_off + seg_count_x2 <= cmap_fmt4_len) {
        for (uint16_t i = 0; i < seg_count; ++i) {
          uint16_t end_c = be16(cmap_fmt4 + end_off + i * 2);
          if (cp > end_c) continue;
          uint16_t start_c = be16(cmap_fmt4 + start_off + i * 2);
          if (cp < start_c) return 0;
          int16_t id_delta = bes16(cmap_fmt4 + delta_off + i * 2);
          uint16_t id_ro = be16(cmap_fmt4 + range_off + i * 2);
          if (id_ro == 0) return static_cast<uint16_t>(cp + id_delta);
          size_t g_off = range_off + i * 2 + id_ro + (cp - start_c) * 2;
          if (g_off + 2 <= cmap_fmt4_len) {
            uint16_t g = be16(cmap_fmt4 + g_off);
            return g == 0 ? 0 : static_cast<uint16_t>(g + id_delta);
          }
          return 0;
        }
      }
    }
    if (cmap_fmt0 && cmap_fmt0_len >= 262 && cp < 256) {
      return cmap_fmt0[6 + cp];
    }
    return 0;
  }

  int glyph_advance(uint16_t gid) const {
    if (advances.empty()) return units_per_em / 2;
    if (gid < advances.size()) return advances[gid];
    return advances.back();
  }

  int32_t kern_pair(uint16_t left_gid, uint16_t right_gid) const noexcept {
    if (!gpos_kern.empty()) {
      int32_t total = 0;
      for (const auto& lk : gpos_kern) {
        for (const auto& st : lk.subtables) {
          int32_t adj = 0;
          if (eval_gpos_pair_subtable(st, left_gid, right_gid, adj)) {
            total += adj;
            break;  // OpenType spec: first matching subtable in a lookup wins
          }
        }
      }
      return total;
    }
    if (!kern_pairs.empty()) {
      uint32_t key = (static_cast<uint32_t>(left_gid) << 16) | right_gid;
      size_t lo = 0, hi = kern_pairs.size();
      while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2u;
        if (kern_pairs[mid].key < key) lo = mid + 1u;
        else if (kern_pairs[mid].key > key) hi = mid;
        else return kern_pairs[mid].val;
      }
    }
    return 0;
  }

  std::vector<ShapedGlyph> shape_arabic_run_logical(const std::vector<uint32_t>& cps) const {
    size_t n = cps.size();
    std::vector<uint16_t> gids(n, 0);
    std::vector<bool> is_mark(n, false);
    std::vector<uint32_t> src_cps = cps;

    auto prev_join_type = [&](size_t idx) -> ArabJoin {
      for (size_t k = idx; k > 0; --k) {
        ArabJoin jt = arabic_joining_type(cps[k - 1]);
        if (jt != ArabJoin::Transparent) return jt;
      }
      return ArabJoin::None;
    };
    auto next_join_type = [&](size_t idx) -> ArabJoin {
      for (size_t k = idx + 1; k < n; ++k) {
        ArabJoin jt = arabic_joining_type(cps[k]);
        if (jt != ArabJoin::Transparent) return jt;
      }
      return ArabJoin::None;
    };

    const bool has_gsub_arab = !gsub.isol_lookups.empty() || !gsub.init_lookups.empty() ||
                               !gsub.medi_lookups.empty() || !gsub.fina_lookups.empty();
    for (size_t i = 0; i < n; ) {
      uint32_t cp = cps[i];
      if (!is_arabic_script_cp(cp)) {
        uint32_t m_cp = mirror_rtl_bracket(cp);
        gids[i] = lookup_gid(m_cp);
        src_cps[i] = m_cp;
        ++i;
        continue;
      }
      if (is_arabic_transparent_cp(cp)) {
        gids[i] = lookup_gid(cp);
        is_mark[i] = true;
        ++i;
        continue;
      }
      ArabJoin jt = arabic_joining_type(cp);
      ArabJoin pjt = prev_join_type(i);
      ArabJoin njt = next_join_type(i);
      bool jp = (pjt == ArabJoin::Dual) && (jt == ArabJoin::Right || jt == ArabJoin::Dual);
      bool jn = (jt == ArabJoin::Dual) && (njt == ArabJoin::Right || njt == ArabJoin::Dual);
      uint8_t form = 0;  // 0=isol, 1=fina, 2=init, 3=medi
      if (jp && jn) form = 3;
      else if (jp) form = 1;
      else if (jn) form = 2;

      // Fallback Presentation Forms-B Lam-Alif mandatory ligature when font lacks GSUB rlig/liga
      // (skipping any transparent diacritic marks between Lam and Alif).
      if (!has_gsub_arab && gsub.rlig_lookups.empty() && cp == 0x0644u) {
        size_t next_i = i + 1u;
        while (next_i < n && is_arabic_transparent_cp(cps[next_i])) ++next_i;
        if (next_i < n) {
          uint16_t la_pf = arabic_lam_alif_pres_form(cps[next_i], jp);
          if (la_pf != 0) {
            uint16_t la_gid = lookup_gid(la_pf);
            if (la_gid != 0) {
              gids[i] = la_gid;
              for (size_t m_i = i + 1u; m_i < next_i; ++m_i) {
                gids[m_i] = lookup_gid(cps[m_i]);
                is_mark[m_i] = true;
              }
              gids[next_i] = 0xFFFFu;  // sentinel skipped below
              i = next_i + 1u;
              continue;
            }
          }
        }
      }

      uint16_t base_gid = lookup_gid(cp);
      uint16_t shaped = base_gid;
      bool substituted = false;
      if (has_gsub_arab) {
        const std::vector<uint16_t>& ls = (form == 3) ? gsub.medi_lookups
                                        : (form == 1) ? gsub.fina_lookups
                                        : (form == 2) ? gsub.init_lookups
                                                      : gsub.isol_lookups;
        uint16_t out_g = base_gid;
        if (gsub_apply_single(gsub, ls, base_gid, out_g)) {
          shaped = out_g;
          substituted = true;
        }
      }
      if (!substituted && !has_gsub_arab) {
        uint16_t pf = arabic_pres_form_b(cp, form);
        if (pf != 0) {
          uint16_t pf_gid = lookup_gid(pf);
          if (pf_gid != 0) shaped = pf_gid;
        }
      }
      gids[i] = shaped;
      ++i;
    }

    // Drop Lam-Alif consumed sentinels if any fallback ligature fired.
    std::vector<uint16_t> fg;
    std::vector<bool> fm;
    std::vector<uint32_t> fc;
    fg.reserve(n); fm.reserve(n); fc.reserve(n);
    for (size_t i = 0; i < n; ++i) {
      if (gids[i] == 0xFFFFu) continue;
      fg.push_back(gids[i]);
      fm.push_back(is_mark[i]);
      fc.push_back(src_cps[i]);
    }
    if (!gsub.rlig_lookups.empty()) gsub_apply_ligatures(gsub, gsub.rlig_lookups, fg, fm, fc);
    if (!gsub.liga_lookups.empty()) gsub_apply_ligatures(gsub, gsub.liga_lookups, fg, fm, fc);
    std::vector<ShapedGlyph> out;
    out.reserve(fg.size());
    for (size_t i = 0; i < fg.size(); ++i) {
      out.push_back({fg[i], 0, i < fc.size() ? fc[i] : 0u});
    }
    return out;
  }

  std::vector<ShapedGlyph> shape_line_glyphs(std::string_view line) const {
    std::vector<ShapedGlyph> out;
    if (line.empty()) return out;
    std::vector<uint32_t> cps;
    cps.reserve(line.size());
    bool any_rtl = false;
    bool any_arab = false;
    size_t i = 0;
    while (i < line.size()) {
      uint32_t cp = decode_utf8(line, i);
      if (cp == '\n') break;
      if (is_rtl_strong_cp(cp)) any_rtl = true;
      if (is_arabic_script_cp(cp)) any_arab = true;
      cps.push_back(cp);
    }
    if (cps.empty()) return out;

    if (!any_rtl) {
      std::vector<uint16_t> gids;
      std::vector<bool> marks(cps.size(), false);
      std::vector<uint32_t> scps = cps;
      gids.reserve(cps.size());
      for (uint32_t cp : cps) gids.push_back(lookup_gid(cp));
      if (!gsub.liga_lookups.empty()) gsub_apply_ligatures(gsub, gsub.liga_lookups, gids, marks, scps);
      out.reserve(gids.size());
      for (size_t k = 0; k < gids.size(); ++k) {
        int32_t kb = (k > 0) ? kern_pair(gids[k - 1], gids[k]) : 0;
        out.push_back({gids[k], kb, k < scps.size() ? scps[k] : 0u});
      }
      return out;
    }

    // Lightweight pure-C++ BiDi ordering (Arabic/Hebrew visual run ordering; digits stay LTR).
    enum BidiCls : uint8_t { B_N = 0, B_L = 1, B_R = 2, B_EN = 3 };
    std::vector<BidiCls> cls(cps.size(), B_N);
    int base_dir = -1;  // 0 = LTR, 1 = RTL
    for (size_t k = 0; k < cps.size(); ++k) {
      uint32_t cp = cps[k];
      if (is_arabic_transparent_cp(cp) && k > 0) {
        cls[k] = cls[k - 1];
      } else if (is_rtl_strong_cp(cp)) {
        cls[k] = B_R;
        if (base_dir < 0) base_dir = 1;
      } else if (cp >= '0' && cp <= '9') {
        cls[k] = B_EN;
      } else if ((cp >= 'A' && cp <= 'Z') || (cp >= 'a' && cp <= 'z') ||
                 (cp >= 0x00C0u && cp <= 0x024Fu) || (cp >= 0x0370u && cp <= 0x052Fu)) {
        cls[k] = B_L;
        if (base_dir < 0) base_dir = 0;
      } else {
        cls[k] = B_N;
      }
    }
    if (base_dir < 0) base_dir = 1;
    const BidiCls base_cls = (base_dir == 1) ? B_R : B_L;

    // Resolve neutrals & assign embedding levels (0 = LTR, 1 = RTL, 2 = EN inside RTL).
    std::vector<uint8_t> levels(cps.size(), static_cast<uint8_t>(base_dir));
    for (size_t k = 0; k < cps.size(); ++k) {
      if (cls[k] == B_N) {
        // UAX #9 W4: preserve numeric separators (., , : /) inside RTL digit sequences.
        const uint32_t cp = cps[k];
        if (base_dir == 1 && (cp == '.' || cp == ',' || cp == ':' || cp == '/') &&
            k > 0 && k + 1 < cps.size() && cls[k - 1] == B_EN && cls[k + 1] == B_EN) {
          levels[k] = 2u;
          continue;
        }
        BidiCls prev_s = base_cls;
        for (size_t p = k; p > 0; --p) {
          if (cls[p - 1] == B_L || cls[p - 1] == B_R) { prev_s = cls[p - 1]; break; }
          if (cls[p - 1] == B_EN) { prev_s = (base_dir == 1) ? B_R : B_L; break; }
        }
        BidiCls next_s = base_cls;
        for (size_t q = k + 1; q < cps.size(); ++q) {
          if (cls[q] == B_L || cls[q] == B_R) { next_s = cls[q]; break; }
          if (cls[q] == B_EN) { next_s = (base_dir == 1) ? B_R : B_L; break; }
        }
        BidiCls resolved = (prev_s == next_s) ? prev_s : base_cls;
        levels[k] = (resolved == B_R) ? 1u : 0u;
      } else if (cls[k] == B_R) {
        levels[k] = 1u;
      } else if (cls[k] == B_EN) {
        levels[k] = (base_dir == 1) ? 2u : 0u;
      } else {
        levels[k] = 0u;
      }
    }

    struct BidiRun { uint8_t level; size_t s; size_t e; };
    std::vector<BidiRun> runs;
    size_t rs = 0;
    while (rs < cps.size()) {
      size_t re = rs + 1;
      while (re < cps.size() && levels[re] == levels[rs]) ++re;
      runs.push_back({levels[rs], rs, re});
      rs = re;
    }
    if (base_dir == 1) {
      std::reverse(runs.begin(), runs.end());
    }

    for (const auto& run : runs) {
      std::vector<uint32_t> slice(cps.begin() + static_cast<long>(run.s),
                                  cps.begin() + static_cast<long>(run.e));
      if (run.level == 1u) {
        std::vector<ShapedGlyph> rg;
        if (any_arab) {
          rg = shape_arabic_run_logical(slice);
        } else {
          rg.reserve(slice.size());
          for (uint32_t cp : slice) {
            uint32_t m_cp = mirror_rtl_bracket(cp);
            rg.push_back({lookup_gid(m_cp), 0, m_cp});
          }
        }
        std::reverse(rg.begin(), rg.end());
        out.insert(out.end(), rg.begin(), rg.end());
      } else {
        std::vector<uint16_t> gids;
        std::vector<bool> marks(slice.size(), false);
        std::vector<uint32_t> scps = slice;
        gids.reserve(slice.size());
        for (uint32_t cp : slice) gids.push_back(lookup_gid(cp));
        if (run.level == 0u && !gsub.liga_lookups.empty()) {
          gsub_apply_ligatures(gsub, gsub.liga_lookups, gids, marks, scps);
        }
        for (size_t k = 0; k < gids.size(); ++k) {
          out.push_back({gids[k], 0, k < scps.size() ? scps[k] : 0u});
        }
      }
    }
    for (size_t k = 1; k < out.size(); ++k) {
      out[k].kern_before = kern_pair(out[k - 1].gid, out[k].gid);
    }
    return out;
  }

  std::vector<float> compute_norm_coords(const std::vector<std::pair<std::string, float>>* axes_override,
                                         bool bold_hint) const {
    if (var_axes.empty()) return {};
    if (!axes_override && !bold_hint) return active_norm_coords;
    std::vector<float> vals(var_axes.size());
    bool has_explicit_wght = false;
    for (size_t i = 0; i < var_axes.size(); ++i) vals[i] = var_axes[i].default_val;
    if (!active_norm_coords.empty() && !axes_override) {
      std::vector<float> out = active_norm_coords;
      if (bold_hint) {
        for (size_t i = 0; i < var_axes.size(); ++i) {
          if (var_axes[i].tag == 0x77676874u && out[i] == 0.0f) {  // 'wght'
            float target = std::clamp(700.0f, var_axes[i].min_val, var_axes[i].max_val);
            if (target > var_axes[i].default_val && var_axes[i].max_val > var_axes[i].default_val) {
              out[i] = (target - var_axes[i].default_val) / (var_axes[i].max_val - var_axes[i].default_val);
            }
          }
        }
      }
      return out;
    }
    if (axes_override) {
      for (const auto& [tag_s, v] : *axes_override) {
        uint32_t t = str_to_tag(tag_s);
        for (size_t i = 0; i < var_axes.size(); ++i) {
          if (var_axes[i].tag == t) {
            vals[i] = std::clamp(v, var_axes[i].min_val, var_axes[i].max_val);
            if (t == 0x77676874u) has_explicit_wght = true;
          }
        }
      }
    }
    if (bold_hint && !has_explicit_wght) {
      for (size_t i = 0; i < var_axes.size(); ++i) {
        if (var_axes[i].tag == 0x77676874u && vals[i] <= var_axes[i].default_val) {
          vals[i] = std::clamp(700.0f, var_axes[i].min_val, var_axes[i].max_val);
        }
      }
    }
    return normalize_axis_vals(vals);
  }

  std::vector<float> normalize_axis_vals(const std::vector<float>& vals) const {
    std::vector<float> out(var_axes.size(), 0.0f);
    for (size_t i = 0; i < var_axes.size() && i < vals.size(); ++i) {
      const auto& ax = var_axes[i];
      float v = std::clamp(vals[i], ax.min_val, ax.max_val);
      float n = 0.0f;
      if (v < ax.default_val && ax.default_val > ax.min_val) {
        n = (v - ax.default_val) / (ax.default_val - ax.min_val);
      } else if (v > ax.default_val && ax.max_val > ax.default_val) {
        n = (v - ax.default_val) / (ax.max_val - ax.default_val);
      }
      if (ax.avar_map.size() >= 2) {
        for (size_t k = 1; k < ax.avar_map.size(); ++k) {
          auto [x0, y0] = ax.avar_map[k - 1];
          auto [x1, y1] = ax.avar_map[k];
          if (n <= x1) {
            float span = x1 - x0;
            n = (span > 1e-6f) ? (y0 + (y1 - y0) * ((n - x0) / span)) : y1;
            break;
          }
        }
      }
      out[i] = std::clamp(n, -1.0f, 1.0f);
    }
    return out;
  }

  bool extract_sfnt_glyph(uint16_t gid, std::vector<GlyphContour>& out,
                          const std::vector<float>* norm_coords = nullptr,
                          float* adv_delta_out = nullptr,
                          int depth = 0) const {
    if (depth > 4 || gid >= num_glyphs) return false;
    auto maybe_apply_gvar = [&]() {
      if (norm_coords && !norm_coords->empty()) {
        TableSpan gv = find_table("gvar");
        if (gv.ptr && gv.len >= 20) {
          apply_gvar_to_contours(gv.ptr, gv.len, gid, *norm_coords, out, adv_delta_out);
        }
      }
    };
    if (use_woff2_glyphs) {
      if (gid < woff2_glyphs.size()) {
        out = woff2_glyphs[gid];
        maybe_apply_gvar();
        return !out.empty();
      }
      return false;
    }
    TableSpan loca = find_table("loca");
    TableSpan glyf = find_table("glyf");
    if (!loca.ptr || !glyf.ptr) return false;
    uint32_t goff = 0, gend = 0;
    if (index_to_loc_format == 0) {
      if ((static_cast<size_t>(gid) + 2) * 2 > loca.len) return false;
      goff = static_cast<uint32_t>(be16(loca.ptr + gid * 2)) * 2u;
      gend = static_cast<uint32_t>(be16(loca.ptr + (gid + 1) * 2)) * 2u;
    } else {
      if ((static_cast<size_t>(gid) + 2) * 4 > loca.len) return false;
      goff = be32(loca.ptr + gid * 4);
      gend = be32(loca.ptr + (gid + 1) * 4);
    }
    if (gend <= goff || gend > glyf.len) return false;
    const uint8_t* p = glyf.ptr + goff;
    size_t len = gend - goff;
    if (len < 10) return false;
    int16_t nc = bes16(p);
    if (nc == 0) return false;
    if (nc > 0) {
      size_t end_pts_off = 10;
      if (end_pts_off + static_cast<size_t>(nc) * 2 + 2 > len) return false;
      std::vector<uint16_t> end_pts(nc);
      for (int i = 0; i < nc; ++i) {
        end_pts[i] = be16(p + end_pts_off + i * 2);
        if (i > 0 && end_pts[i] < end_pts[i - 1]) return false;
      }
      uint32_t npts32 = static_cast<uint32_t>(end_pts.back()) + 1u;
      if (npts32 == 0 || npts32 > 4096u) return false;
      uint16_t npts = static_cast<uint16_t>(npts32);
      uint16_t instr_len = be16(p + end_pts_off + nc * 2);
      size_t pos = end_pts_off + nc * 2 + 2 + instr_len;
      if (pos > len) return false;
      std::vector<uint8_t> flags(npts);
      for (uint16_t i = 0; i < npts && pos < len; ) {
        uint8_t fl = p[pos++];
        flags[i++] = fl;
        if (fl & 0x08u) {
          if (pos >= len) return false;
          uint8_t rep = p[pos++];
          while (rep-- > 0 && i < npts) flags[i++] = fl;
        }
      }
      std::vector<int32_t> xs(npts, 0), ys(npts, 0);
      int32_t cx = 0;
      for (uint16_t i = 0; i < npts; ++i) {
        uint8_t fl = flags[i];
        if (fl & 0x02u) {
          if (pos >= len) return false;
          int32_t d = p[pos++];
          cx += (fl & 0x10u) ? d : -d;
        } else if ((fl & 0x10u) == 0) {
          if (pos + 2 > len) return false;
          cx += bes16(p + pos);
          pos += 2;
        }
        xs[i] = cx;
      }
      int32_t cy = 0;
      for (uint16_t i = 0; i < npts; ++i) {
        uint8_t fl = flags[i];
        if (fl & 0x04u) {
          if (pos >= len) return false;
          int32_t d = p[pos++];
          cy += (fl & 0x20u) ? d : -d;
        } else if ((fl & 0x20u) == 0) {
          if (pos + 2 > len) return false;
          cy += bes16(p + pos);
          pos += 2;
        }
        ys[i] = cy;
      }
      uint16_t start = 0;
      for (int c = 0; c < nc; ++c) {
        GlyphContour gc;
        for (uint16_t k = start; k <= end_pts[c] && k < npts; ++k) {
          gc.pts.push_back({static_cast<float>(xs[k]), static_cast<float>(ys[k]), (flags[k] & 1u) != 0});
        }
        start = static_cast<uint16_t>(end_pts[c] + 1);
        if (!gc.pts.empty()) out.push_back(std::move(gc));
      }
      maybe_apply_gvar();
      return !out.empty();
    }
    // Compound glyph (nc < 0)
    size_t pos = 10;
    bool more = true;
    while (more && pos + 4 <= len) {
      uint16_t flags = be16(p + pos);
      uint16_t cg = be16(p + pos + 2);
      pos += 4;
      float arg1 = 0, arg2 = 0;
      if (flags & 0x0001u) {
        if (pos + 4 > len) break;
        if (flags & 0x0002u) { arg1 = bes16(p + pos); arg2 = bes16(p + pos + 2); }
        pos += 4;
      } else {
        if (pos + 2 > len) break;
        if (flags & 0x0002u) {
          arg1 = static_cast<int8_t>(p[pos]);
          arg2 = static_cast<int8_t>(p[pos + 1]);
        }
        pos += 2;
      }
      float a = 1, b = 0, c = 0, d = 1;
      auto read_f2d14 = [&](size_t o) -> float { return bes16(p + o) / 16384.0f; };
      if (flags & 0x0008u) {
        if (pos + 2 > len) break;
        a = d = read_f2d14(pos);
        pos += 2;
      } else if (flags & 0x0040u) {
        if (pos + 4 > len) break;
        a = read_f2d14(pos); d = read_f2d14(pos + 2);
        pos += 4;
      } else if (flags & 0x0080u) {
        if (pos + 8 > len) break;
        a = read_f2d14(pos); b = read_f2d14(pos + 2);
        c = read_f2d14(pos + 4); d = read_f2d14(pos + 6);
        pos += 8;
      }
      std::vector<GlyphContour> sub;
      if (extract_sfnt_glyph(cg, sub, norm_coords, nullptr, depth + 1)) {
        for (auto& gc : sub) {
          for (auto& pt : gc.pts) {
            float nx = a * pt.x + c * pt.y + arg1;
            float ny = b * pt.x + d * pt.y + arg2;
            pt.x = nx;
            pt.y = ny;
          }
          out.push_back(std::move(gc));
        }
      }
      more = (flags & 0x0020u) != 0;
    }
    if (adv_delta_out && !hvar.valid && norm_coords && !norm_coords->empty()) {
      // Compound glyphs carry phantom-point gvar deltas when HVAR is absent.
      TableSpan gv = find_table("gvar");
      if (gv.ptr && gv.len >= 20) {
        size_t comp_cnt = 0;
        size_t cp = 10;
        bool cm = true;
        while (cm && cp + 4 <= len) {
          uint16_t fl = be16(p + cp);
          cp += 4;
          cp += (fl & 0x0001u) ? 4 : 2;
          if (fl & 0x0008u) cp += 2;
          else if (fl & 0x0040u) cp += 4;
          else if (fl & 0x0080u) cp += 8;
          ++comp_cnt;
          cm = (fl & 0x0020u) != 0;
        }
        std::vector<GlyphContour> dummy(1);
        dummy[0].pts.resize(comp_cnt);
        apply_gvar_to_contours(gv.ptr, gv.len, gid, *norm_coords, dummy, adv_delta_out);
      }
    }
    return !out.empty();
  }

  const GlyphBitmap& rasterize_cached(uint16_t gid, float font_px,
                                      const std::vector<float>& norm_coords,
                                      uint32_t var_hash) const {
    uint16_t px_q = static_cast<uint16_t>(std::clamp(static_cast<int>(std::lround(font_px * 2.0f)), 8, 400));
    CacheKey key{gid, px_q, var_hash};
    if (auto it = cache.find(key); it != cache.end()) {
      lru_order.splice(lru_order.begin(), lru_order, it->second.second);
      return it->second.first;
    }
    if (cache.size() >= FontEngine::kMaxCachedGlyphs) {
      cache.erase(lru_order.back());
      lru_order.pop_back();
    }
    float px = px_q * 0.5f;
    float scale = px / static_cast<float>(std::max<uint16_t>(1, units_per_em));
    GlyphBitmap bmp;
    float adv_delta = 0.0f;
    std::vector<std::pair<float, float>> segs_a, segs_b;
    float min_x = 1e9f, max_x = -1e9f, min_y = 1e9f, max_y = -1e9f;
    auto emit_seg = [&](float x0, float y0, float x1, float y1) {
      segs_a.emplace_back(x0, y0);
      segs_b.emplace_back(x1, y1);
      min_x = std::min({min_x, x0, x1});
      max_x = std::max({max_x, x0, x1});
      min_y = std::min({min_y, y0, y1});
      max_y = std::max({max_y, y0, y1});
    };
    auto emit_quad = [&](float x0, float y0, float cx, float cy, float x1, float y1) {
      constexpr int kSteps = 6;
      float px0 = x0, py0 = y0;
      for (int s = 1; s <= kSteps; ++s) {
        float t = static_cast<float>(s) / kSteps;
        float u = 1.0f - t;
        float nx = u * u * x0 + 2 * u * t * cx + t * t * x1;
        float ny = u * u * y0 + 2 * u * t * cy + t * t * y1;
        emit_seg(px0, py0, nx, ny);
        px0 = nx;
        py0 = ny;
      }
    };
    auto emit_cubic = [&](float x0, float y0, float x1, float y1, float x2, float y2, float x3, float y3) {
      constexpr int kSteps = 8;
      float px0 = x0, py0 = y0;
      for (int s = 1; s <= kSteps; ++s) {
        float t = static_cast<float>(s) / kSteps;
        float u = 1.0f - t;
        float nx = u * u * u * x0 + 3 * u * u * t * x1 + 3 * u * t * t * x2 + t * t * t * x3;
        float ny = u * u * u * y0 + 3 * u * u * t * y1 + 3 * u * t * t * y2 + t * t * t * y3;
        emit_seg(px0, py0, nx, ny);
        px0 = nx;
        py0 = ny;
      }
    };

    if (is_cff && cff.valid) {
      std::vector<CubicCmd> cmds;
      if (exec_type2_charstring(cff, gid, norm_coords, cmds)) {
        float cx = 0.0f, cy = 0.0f;
        for (const auto& cmd : cmds) {
          if (cmd.kind == CubicCmd::Move) {
            cx = cmd.x * scale; cy = -cmd.y * scale;
          } else if (cmd.kind == CubicCmd::Line) {
            float nx = cmd.x * scale, ny = -cmd.y * scale;
            emit_seg(cx, cy, nx, ny);
            cx = nx; cy = ny;
          } else {
            float nx = cmd.x * scale, ny = -cmd.y * scale;
            emit_cubic(cx, cy, cmd.x1 * scale, -cmd.y1 * scale, cmd.x2 * scale, -cmd.y2 * scale, nx, ny);
            cx = nx; cy = ny;
          }
        }
      }
    } else {
      std::vector<GlyphContour> contours;
      if (extract_sfnt_glyph(gid, contours, norm_coords.empty() ? nullptr : &norm_coords, &adv_delta)) {
        for (const auto& gc : contours) {
          size_t n = gc.pts.size();
          if (n < 2) continue;
          std::vector<OutlinePt> pts;
          pts.reserve(n * 2);
          for (size_t i = 0; i < n; ++i) {
            OutlinePt cur = gc.pts[i];
            OutlinePt nxt = gc.pts[(i + 1) % n];
            pts.push_back({cur.x * scale, -cur.y * scale, cur.on_curve});
            if (!cur.on_curve && !nxt.on_curve) {
              pts.push_back({0.5f * (cur.x + nxt.x) * scale, -0.5f * (cur.y + nxt.y) * scale, true});
            }
          }
          size_t start_i = 0;
          for (size_t i = 0; i < pts.size(); ++i) {
            if (pts[i].on_curve) { start_i = i; break; }
          }
          float curx = pts[start_i].x, cury = pts[start_i].y;
          size_t i = 1;
          while (i <= pts.size()) {
            const auto& p1 = pts[(start_i + i) % pts.size()];
            if (p1.on_curve) {
              emit_seg(curx, cury, p1.x, p1.y);
              curx = p1.x; cury = p1.y;
              ++i;
            } else {
              const auto& p2 = pts[(start_i + i + 1) % pts.size()];
              emit_quad(curx, cury, p1.x, p1.y, p2.x, p2.y);
              curx = p2.x; cury = p2.y;
              i += 2;
            }
          }
        }
      }
    }
    if (hvar.valid && !norm_coords.empty()) {
      adv_delta = hvar.advance_delta(gid, norm_coords);
    }
    bmp.advance_px = std::max(0.0f, (glyph_advance(gid) + adv_delta) * scale);
    if (!segs_a.empty() && max_x > min_x && max_y > min_y) {
      int ix0 = static_cast<int>(std::floor(min_x)) - 1;
      int iy0 = static_cast<int>(std::floor(min_y)) - 1;
      int ix1 = static_cast<int>(std::ceil(max_x)) + 1;
      int iy1 = static_cast<int>(std::ceil(max_y)) + 1;
      int bw = std::clamp(ix1 - ix0, 1, 256);
      int bh = std::clamp(iy1 - iy0, 1, 256);
      bmp.w = bw;
      bmp.h = bh;
      bmp.bearing_x = ix0;
      bmp.bearing_y = -iy0;
      bmp.cov.assign(static_cast<size_t>(bw) * bh, 0);
      // 4x vertical supersampled nonzero-winding scanline rasterizer (crisp AA).
      std::vector<std::pair<float, int>> hits;
      hits.reserve(32);
      std::vector<float> row_acc(bw, 0.0f);
      for (int py = 0; py < bh; ++py) {
        std::fill(row_acc.begin(), row_acc.end(), 0.0f);
        for (int sy = 0; sy < 4; ++sy) {
          float fy = static_cast<float>(iy0 + py) + (sy + 0.5f) * 0.25f;
          hits.clear();
          for (size_t s = 0; s < segs_a.size(); ++s) {
            float y0 = segs_a[s].second, y1 = segs_b[s].second;
            if ((y0 <= fy && y1 > fy) || (y1 <= fy && y0 > fy)) {
              float t = (fy - y0) / (y1 - y0);
              float xhit = segs_a[s].first + t * (segs_b[s].first - segs_a[s].first);
              hits.emplace_back(xhit, y1 > y0 ? 1 : -1);
            }
          }
          if (hits.empty()) continue;
          std::sort(hits.begin(), hits.end(), [](const auto& a, const auto& b) { return a.first < b.first; });
          int wind = 0;
          float span_start = 0.0f;
          for (const auto& [xh, dir] : hits) {
            bool was_in = (wind != 0);
            wind += dir;
            bool now_in = (wind != 0);
            if (!was_in && now_in) {
              span_start = xh;
            } else if (was_in && !now_in) {
              float sx0 = span_start - ix0;
              float sx1 = xh - ix0;
              int rx0 = std::max(0, static_cast<int>(std::floor(sx0)));
              int rx1 = std::min(bw - 1, static_cast<int>(std::floor(sx1)));
              for (int rx = rx0; rx <= rx1; ++rx) {
                float cov = std::min(sx1, rx + 1.0f) - std::max(sx0, static_cast<float>(rx));
                if (cov > 0.0f) row_acc[rx] += cov * 0.25f;
              }
            }
          }
        }
        for (int px_i = 0; px_i < bw; ++px_i) {
          bmp.cov[static_cast<size_t>(py) * bw + px_i] =
              static_cast<uint8_t>(std::clamp(static_cast<int>(std::lround(row_acc[px_i] * 255.0f)), 0, 255));
        }
      }
    }
    lru_order.push_front(key);
    auto [ins, _] = cache.emplace(key, std::make_pair(std::move(bmp), lru_order.begin()));
    return ins->second.first;
  }

  bool parse_sfnt_metadata(std::string* err_out) {
    TableSpan head = find_table("head");
    TableSpan hhea = find_table("hhea");
    TableSpan maxp = find_table("maxp");
    TableSpan cmap = find_table("cmap");
    TableSpan hmtx = find_table("hmtx");
    if (!head.ptr || head.len < 54 || !hhea.ptr || hhea.len < 36 || !maxp.ptr || maxp.len < 6) {
      if (err_out) *err_out = "Missing required TrueType tables (head/hhea/maxp)";
      return false;
    }
    units_per_em = be16(head.ptr + 18);
    if (units_per_em == 0) units_per_em = 1000;
    index_to_loc_format = bes16(head.ptr + 50);
    ascender = bes16(hhea.ptr + 4);
    descender = bes16(hhea.ptr + 6);
    line_gap = bes16(hhea.ptr + 8);
    num_h_metrics = be16(hhea.ptr + 34);
    num_glyphs = be16(maxp.ptr + 4);

    if (hmtx.ptr && num_h_metrics > 0) {
      advances.reserve(num_h_metrics);
      if (hmtx_transformed) {
        if (hmtx.len < 1u) {
          if (err_out) *err_out = "Truncated WOFF2 transformed hmtx header";
          return false;
        }
        uint8_t hflags = hmtx.ptr[0];
        if ((hflags & 0xFCu) != 0) {
          if (err_out) *err_out = "Invalid WOFF2 transformed hmtx flags";
          return false;
        }
        // Per WOFF2 spec §5.4: bit 0 omits proportional lsb[]; bit 1 omits monospace leftSideBearing[].
        size_t need = 1u + static_cast<size_t>(num_h_metrics) * 2u;
        if ((hflags & 0x01u) == 0) need += static_cast<size_t>(num_h_metrics) * 2u;
        if ((hflags & 0x02u) == 0 && num_glyphs > num_h_metrics) {
          need += static_cast<size_t>(num_glyphs - num_h_metrics) * 2u;
        }
        if (hmtx.len < need) {
          if (err_out) *err_out = "Truncated WOFF2 transformed hmtx table";
          return false;
        }
        for (uint16_t i = 0; i < num_h_metrics; ++i) {
          advances.push_back(be16(hmtx.ptr + 1 + i * 2));
        }
      } else {
        for (uint16_t i = 0; i < num_h_metrics && static_cast<size_t>(i) * 4u + 2u <= hmtx.len; ++i) {
          advances.push_back(be16(hmtx.ptr + i * 4));
        }
      }
    }
    if (cmap.ptr && cmap.len >= 4) {
      uint16_t nt = be16(cmap.ptr + 2);
      for (uint16_t i = 0; i < nt && 4u + (i + 1) * 8u <= cmap.len; ++i) {
        uint16_t plat = be16(cmap.ptr + 4 + i * 8);
        uint32_t off = be32(cmap.ptr + 8 + i * 8);
        if (off > cmap.len || cmap.len - off < 4) continue;
        uint16_t fmt = be16(cmap.ptr + off);
        if (fmt == 12 && (plat == 0 || plat == 3)) {
          cmap_fmt12 = cmap.ptr + off;
          cmap_fmt12_len = cmap.len - off;
        } else if (fmt == 4 && (plat == 0 || plat == 3) && !cmap_fmt4) {
          cmap_fmt4 = cmap.ptr + off;
          cmap_fmt4_len = cmap.len - off;
        } else if (fmt == 0 && !cmap_fmt0) {
          cmap_fmt0 = cmap.ptr + off;
          cmap_fmt0_len = cmap.len - off;
        }
      }
    }
    if (!cmap_fmt4 && !cmap_fmt12 && !cmap_fmt0) {
      if (err_out) *err_out = "Unsupported cmap format";
      return false;
    }

    // Parse optional fvar / avar tables for variable fonts.
    TableSpan fvar = find_table("fvar");
    if (fvar.ptr && fvar.len >= 16 && be16(fvar.ptr) == 1) {
      uint16_t axes_off = be16(fvar.ptr + 4);
      uint16_t axis_cnt = be16(fvar.ptr + 8);
      uint16_t axis_sz = be16(fvar.ptr + 10);
      if (axis_cnt > 0 && axis_cnt <= 32 && axis_sz >= 20 &&
          static_cast<size_t>(axes_off) + static_cast<size_t>(axis_cnt) * axis_sz <= fvar.len) {
        var_axes.reserve(axis_cnt);
        for (uint16_t i = 0; i < axis_cnt; ++i) {
          const uint8_t* ap = fvar.ptr + axes_off + static_cast<size_t>(i) * axis_sz;
          var_axes.push_back({be32(ap), rd_fixed16(ap + 4), rd_fixed16(ap + 8), rd_fixed16(ap + 12), {}});
        }
        TableSpan avar = find_table("avar");
        if (avar.ptr && avar.len >= 8 && be16(avar.ptr) == 1 && be16(avar.ptr + 6) == axis_cnt) {
          size_t ap = 8;
          for (uint16_t i = 0; i < axis_cnt && ap + 2 <= avar.len; ++i) {
            uint16_t pc = be16(avar.ptr + ap);
            ap += 2;
            if (ap + static_cast<size_t>(pc) * 4u > avar.len) break;
            var_axes[i].avar_map.reserve(pc);
            for (uint16_t k = 0; k < pc; ++k) {
              var_axes[i].avar_map.emplace_back(rd_f2dot14(avar.ptr + ap), rd_f2dot14(avar.ptr + ap + 2));
              ap += 4;
            }
          }
        }
      }
    }

    // Parse optional CFF / CFF2 tables (OpenType cubic-Bezier outlines).
    TableSpan cff1 = find_table("CFF ");
    TableSpan cff2 = find_table("CFF2");
    if (cff2.ptr && cff2.len >= 5 && parse_cff_table(cff2.ptr, cff2.len, true, cff)) {
      is_cff = true;
    } else if (cff1.ptr && cff1.len >= 5 && parse_cff_table(cff1.ptr, cff1.len, false, cff)) {
      is_cff = true;
    }
    TableSpan hvar_t = find_table("HVAR");
    if (hvar_t.ptr && hvar_t.len >= 20 && !var_axes.empty()) {
      parse_hvar_table(hvar_t.ptr, hvar_t.len, hvar);
    }
    // Parse OpenType GPOS kern (LookupType 2 + LookupType 9) and legacy kern Format 0.
    TableSpan gpos_t = find_table("GPOS");
    if (gpos_t.ptr && gpos_t.len >= 10) {
      parse_gpos_kern(gpos_t.ptr, gpos_t.len, gpos_kern);
    }
    if (gpos_kern.empty()) {
      TableSpan kern_t = find_table("kern");
      if (kern_t.ptr && kern_t.len >= 4) {
        parse_kern_format0(kern_t.ptr, kern_t.len, kern_pairs);
      }
    }
    TableSpan gsub_t = find_table("GSUB");
    if (gsub_t.ptr && gsub_t.len >= 10) {
      parse_gsub_table(gsub_t.ptr, gsub_t.len, gsub);
    }
    return true;
  }
};

FontEngine::FontEngine() = default;
FontEngine::~FontEngine() = default;
FontEngine::FontEngine(FontEngine&&) noexcept = default;
FontEngine& FontEngine::operator=(FontEngine&&) noexcept = default;

void FontEngine::clear() {
  fonts_.clear();
}

bool FontEngine::load_font(std::string_view family,
                           const uint8_t* data,
                           size_t len,
                           std::string* err_out) {
  std::string key = norm_family(family);
  if (key.empty() || !data || len < 16 || len > kMaxFontBytes) {
    if (err_out) *err_out = "Invalid font family or size";
    return false;
  }
  if (fonts_.size() >= kMaxFonts && fonts_.find(key) == fonts_.end()) {
    if (err_out) *err_out = "Font cache limit reached";
    return false;
  }
  auto lf = std::make_unique<LoadedFont>();
  uint32_t sig = be32(data);
  if (sig == 0x774F4646u && len >= 44) {  // WOFF1
    uint16_t num_tables = be16(data + 12);
    if (44u + static_cast<size_t>(num_tables) * 20u > len) {
      if (err_out) *err_out = "Truncated WOFF1 directory";
      return false;
    }
    lf->raw_storage.assign(data, data + len);
    for (uint16_t i = 0; i < num_tables; ++i) {
      const uint8_t* te = lf->raw_storage.data() + 44 + i * 20;
      uint32_t tag = be32(te);
      uint32_t off = be32(te + 4);
      uint32_t comp_len = be32(te + 8);
      uint32_t orig_len = be32(te + 12);
      if (off > len || comp_len > len - off) continue;
      if (comp_len == orig_len) {
        lf->tables[tag] = {lf->raw_storage.data() + off, orig_len};
      } else {
        std::vector<uint8_t> dec;
        if (inflate_woff_table(lf->raw_storage.data() + off, comp_len, orig_len, dec)) {
          lf->extra_storage.push_back(std::move(dec));
          auto& v = lf->extra_storage.back();
          lf->tables[tag] = {v.data(), v.size()};
        }
      }
    }
  } else if (sig == 0x774F4632u && len >= 48) {  // WOFF2 (Brotli)
    static constexpr const char* kKnownTags[63] = {
        "cmap", "head", "hhea", "hmtx", "maxp", "name", "OS/2", "post", "cvt ", "fpgm",
        "glyf", "loca", "prep", "CFF ", "VORG", "EBDT", "EBLC", "gasp", "hdmx", "kern",
        "LTSH", "PCLT", "VDMX", "vhea", "vmtx", "BASE", "GDEF", "GPOS", "GSUB", "EBSC",
        "JSTF", "MATH", "CBDT", "CBLC", "COLR", "CPAL", "SVG ", "sbix", "acnt", "avar",
        "bdat", "bloc", "bsln", "cvar", "fvar", "gvar", "hsty", "just", "lcar", "mort",
        "morx", "opbd", "prop", "trak", "Zapf", "Silf", "Glat", "Gloc", "Feat", "Sill",
        "bsln", "cidg", "feat"};
    uint16_t num_tables = be16(data + 12);
    uint32_t total_sfnt = be32(data + 16);
    uint32_t total_comp = be32(data + 20);
    size_t pos = 48;
    struct W2Dir { uint32_t tag; uint32_t orig_len; uint32_t tx_len; uint8_t tx_ver; };
    std::vector<W2Dir> dirs;
    dirs.reserve(num_tables);
    for (uint16_t i = 0; i < num_tables; ++i) {
      if (pos >= len) {
        if (err_out) *err_out = "Truncated WOFF2 table directory";
        return false;
      }
      uint8_t fl = data[pos++];
      uint8_t ti = fl & 0x3Fu;
      uint8_t tv = (fl >> 6) & 0x03u;
      uint32_t tag = 0;
      if (ti == 63) {
        if (pos + 4 > len) {
          if (err_out) *err_out = "Truncated WOFF2 custom table tag";
          return false;
        }
        tag = be32(data + pos);
        pos += 4;
      } else {
        const char* ts = kKnownTags[ti];
        tag = (static_cast<uint32_t>(static_cast<uint8_t>(ts[0])) << 24) |
              (static_cast<uint32_t>(static_cast<uint8_t>(ts[1])) << 16) |
              (static_cast<uint32_t>(static_cast<uint8_t>(ts[2])) << 8) |
              static_cast<uint8_t>(ts[3]);
      }
      uint32_t orig_len = 0;
      if (!read_uint_base128(data, len, pos, orig_len)) {
        if (err_out) *err_out = "Invalid WOFF2 table origLength";
        return false;
      }
      uint32_t tx_len = orig_len;
      bool is_glyf_loca = (tag == 0x676C7966u || tag == 0x6C6F6361u);
      bool is_hmtx = (tag == 0x686D7478u);
      bool transformed = (is_glyf_loca && tv == 0) || (is_hmtx && tv == 1) || (!is_glyf_loca && !is_hmtx && tv != 0);
      if (transformed) {
        if (!read_uint_base128(data, len, pos, tx_len)) {
          if (err_out) *err_out = "Invalid WOFF2 table transformLength";
          return false;
        }
      }
      dirs.push_back({tag, orig_len, tx_len, tv});
    }
    if (pos > len || total_comp > len - pos) {
      if (err_out) *err_out = "Truncated WOFF2 compressed stream";
      return false;
    }
    if (!decompress_brotli(data + pos, total_comp, std::max<size_t>(total_sfnt, kMaxFontBytes), lf->raw_storage)) {
      if (err_out) *err_out = "WOFF2 Brotli decompression failed";
      return false;
    }
    size_t soff = 0;
    for (const auto& d : dirs) {
      if (soff > lf->raw_storage.size() || d.tx_len > lf->raw_storage.size() - soff) {
        if (err_out) *err_out = "Truncated WOFF2 decompressed table stream";
        return false;
      }
      lf->tables[d.tag] = {lf->raw_storage.data() + soff, d.tx_len};
      if (d.tag == 0x676C7966u && d.tx_ver == 0) {
        lf->use_woff2_glyphs = true;
      } else if (d.tag == 0x686D7478u && d.tx_ver == 1) {
        lf->hmtx_transformed = true;
      }
      soff += d.tx_len;
    }
  } else if (sig == 0x00010000u || sig == 0x74727565u || sig == 0x4F54544Fu) {  // TrueType / OpenType CFF SFNT
    uint16_t num_tables = be16(data + 4);
    if (12u + static_cast<size_t>(num_tables) * 16u > len) {
      if (err_out) *err_out = "Truncated SFNT table directory";
      return false;
    }
    lf->raw_storage.assign(data, data + len);
    for (uint16_t i = 0; i < num_tables; ++i) {
      const uint8_t* te = lf->raw_storage.data() + 12 + i * 16;
      uint32_t tag = be32(te);
      uint32_t off = be32(te + 8);
      uint32_t tlen = be32(te + 12);
      if (off <= len && tlen <= len - off) {
        lf->tables[tag] = {lf->raw_storage.data() + off, tlen};
      }
    }
  } else {
    if (err_out) *err_out = "Unsupported font container (expected TTF, OTF CFF/CFF2, WOFF1, or WOFF2)";
    return false;
  }

  if (!lf->parse_sfnt_metadata(err_out)) return false;
  if (lf->use_woff2_glyphs) {
    TableSpan glyf = lf->find_table("glyf");
    if (!glyf.ptr || !decode_woff2_transformed_glyf(glyf.ptr, glyf.len, lf->num_glyphs, lf->woff2_glyphs)) {
      if (err_out) *err_out = "Failed to decode WOFF2 transformed glyf stream";
      return false;
    }
  }
  fonts_[key] = std::move(lf);
  return true;
}

bool FontEngine::load_font_data_url(std::string_view family,
                                    std::string_view data_url,
                                    std::string* err_out) {
  if (!data_url.starts_with("data:")) return false;
  size_t comma = data_url.find(',');
  if (comma == std::string_view::npos) return false;
  std::string_view hdr = data_url.substr(5, comma - 5);
  std::string_view payload = data_url.substr(comma + 1);
  if (hdr.find(";base64") != std::string_view::npos) {
    auto bytes = base64_decode_bytes(payload);
    return load_font(family, bytes.data(), bytes.size(), err_out);
  }
  return load_font(family, reinterpret_cast<const uint8_t*>(payload.data()), payload.size(), err_out);
}

const LoadedFont* FontEngine::resolve_font(std::string_view family) const {
  if (fonts_.empty()) return nullptr;
  std::string key = norm_family(family);
  if (!key.empty()) {
    if (auto it = fonts_.find(key); it != fonts_.end()) return it->second.get();
  }
  return nullptr;
}

bool FontEngine::has_font(std::string_view family) const {
  return resolve_font(family) != nullptr;
}

std::vector<std::string> FontEngine::loaded_families() const {
  std::vector<std::string> out;
  out.reserve(fonts_.size());
  for (const auto& [k, _] : fonts_) out.push_back(k);
  return out;
}

FontMetrics FontEngine::metrics(std::string_view family, float font_px) const {
  FontMetrics m;
  const LoadedFont* lf = resolve_font(family);
  if (!lf) {
    m.ascent_px = font_px * 0.8f;
    m.descent_px = font_px * 0.2f;
    m.line_height_px = font_px * 1.2f;
    return m;
  }
  float scale = font_px / static_cast<float>(std::max<uint16_t>(1, lf->units_per_em));
  m.ascent_px = lf->ascender * scale;
  m.descent_px = -lf->descender * scale;
  m.line_height_px = (lf->ascender - lf->descender + lf->line_gap) * scale;
  if (m.line_height_px < font_px * 1.05f) m.line_height_px = font_px * 1.15f;
  return m;
}

std::vector<FontAxisInfo> FontEngine::variation_axes(std::string_view family) const {
  std::vector<FontAxisInfo> out;
  const LoadedFont* lf = resolve_font(family);
  if (!lf) return out;
  out.reserve(lf->var_axes.size());
  for (size_t i = 0; i < lf->var_axes.size(); ++i) {
    const auto& ax = lf->var_axes[i];
    float cur = ax.default_val;
    if (i < lf->active_norm_coords.size()) {
      float n = lf->active_norm_coords[i];
      cur = (n < 0.0f) ? (ax.default_val + n * (ax.default_val - ax.min_val))
                       : (ax.default_val + n * (ax.max_val - ax.default_val));
    }
    out.push_back({tag_to_str(ax.tag), ax.min_val, ax.default_val, ax.max_val, cur});
  }
  return out;
}

bool FontEngine::set_variation_axes(std::string_view family,
                                    const std::vector<std::pair<std::string, float>>& axes) {
  std::string key = norm_family(family);
  auto it = fonts_.find(key);
  if (it == fonts_.end() || !it->second || it->second->var_axes.empty()) return false;
  auto& lf = *it->second;
  std::vector<float> vals(lf.var_axes.size());
  for (size_t i = 0; i < lf.var_axes.size(); ++i) vals[i] = lf.var_axes[i].default_val;
  for (const auto& [tag_s, v] : axes) {
    uint32_t t = str_to_tag(tag_s);
    for (size_t i = 0; i < lf.var_axes.size(); ++i) {
      if (lf.var_axes[i].tag == t) vals[i] = std::clamp(v, lf.var_axes[i].min_val, lf.var_axes[i].max_val);
    }
  }
  lf.active_norm_coords = lf.normalize_axis_vals(vals);
  lf.active_var_hash = hash_norm_coords(lf.active_norm_coords);
  if (lf.active_var_hash == 0u) lf.active_norm_coords.clear();
  return true;
}

float FontEngine::measure_text(std::string_view family, std::string_view text, float font_px,
                               const std::vector<std::pair<std::string, float>>* axes) const {
  const LoadedFont* lf = resolve_font(family);
  if (!lf) {
    int sc = std::clamp(static_cast<int>(std::lround(font_px / 10.0f)), 1, 6);
    return static_cast<float>(text.size() * 6 * sc);
  }
  size_t nl = text.find('\n');
  std::string_view line = (nl == std::string_view::npos) ? text : text.substr(0, nl);
  std::vector<ShapedGlyph> glyphs = lf->shape_line_glyphs(line);
  std::vector<float> norm = lf->compute_norm_coords(axes, false);
  uint32_t vhash = hash_norm_coords(norm);
  bool has_hvar = (vhash != 0u && lf->hvar.valid);
  bool has_gvar = (vhash != 0u && !has_hvar && !lf->is_cff && lf->find_table("gvar").ptr != nullptr);
  float scale = font_px / static_cast<float>(std::max<uint16_t>(1, lf->units_per_em));
  float w = 0.0f;
  for (const auto& sg : glyphs) {
    w += static_cast<float>(sg.kern_before) * scale;
    if (has_hvar) {
      w += std::max(0.0f, (lf->glyph_advance(sg.gid) + lf->hvar.advance_delta(sg.gid, norm)) * scale);
    } else if (has_gvar) {
      w += lf->rasterize_cached(sg.gid, font_px, norm, vhash).advance_px;
    } else {
      w += lf->glyph_advance(sg.gid) * scale;
    }
  }
  return w;
}

bool FontEngine::draw_text(uint8_t* rgba, int buf_w, int buf_h, int x, int y,
                           std::string_view family, std::string_view text, float font_px,
                           Rgba color, bool bold, bool underline, bool word_wrap,
                           int clip_x, int clip_y, int clip_w, int clip_h,
                           const std::vector<std::pair<std::string, float>>* axes,
                           int wrap_w) const {
  const LoadedFont* lf = resolve_font(family);
  if (!lf || !rgba || text.empty() || color.a == 0) return false;
  if (clip_w < 0) clip_w = buf_w - clip_x;
  if (clip_h < 0) clip_h = buf_h - clip_y;
  int cx0 = std::max(0, clip_x);
  int cy0 = std::max(0, clip_y);
  int cx1 = std::min(buf_w, clip_x + clip_w);
  int cy1 = std::min(buf_h, clip_y + clip_h);
  int wrap_x1 = (wrap_w >= 0) ? (x + wrap_w) : cx1;
  float px = std::clamp(font_px, 4.0f, 160.0f);
  float scale = px / static_cast<float>(std::max<uint16_t>(1, lf->units_per_em));
  std::vector<float> norm = lf->compute_norm_coords(axes, bold);
  uint32_t vhash = hash_norm_coords(norm);
  bool faux_bold = bold;
  if (bold) {
    bool has_wght_axis = false;
    for (const auto& ax : lf->var_axes) {
      if (ax.tag == 0x77676874u && ax.max_val > ax.default_val) { has_wght_axis = true; break; }
    }
    bool explicit_wght = false;
    if (axes) {
      for (const auto& [tag_s, _] : *axes) {
        if (str_to_tag(tag_s) == 0x77676874u) { explicit_wght = true; break; }
      }
    }
    if (has_wght_axis && (vhash != 0u || explicit_wght)) {
      faux_bold = false;
    }
  }
  FontMetrics fm = metrics(family, px);
  float cur_x = static_cast<float>(x);
  float baseline_y = static_cast<float>(y) + fm.ascent_px;
  size_t line_start = 0;
  while (line_start <= text.size() && baseline_y - fm.ascent_px < cy1) {
    size_t nl = text.find('\n', line_start);
    std::string_view line = (nl == std::string_view::npos)
                                ? text.substr(line_start)
                                : text.substr(line_start, nl - line_start);
    std::vector<ShapedGlyph> glyphs = lf->shape_line_glyphs(line);
    for (size_t gi = 0; gi < glyphs.size(); ++gi) {
      const auto& sg = glyphs[gi];
      const GlyphBitmap& gb = lf->rasterize_cached(sg.gid, px, norm, vhash);
      float kern_px = static_cast<float>(sg.kern_before) * scale;
      if (word_wrap && cur_x > x && cur_x + kern_px + gb.advance_px >= wrap_x1) {
        cur_x = static_cast<float>(x);
        baseline_y += fm.line_height_px;
        kern_px = 0.0f;
        if (baseline_y - fm.ascent_px >= cy1) break;
      }
      if (word_wrap && sg.src_cp == ' ' && cur_x == x) continue;
      cur_x += kern_px;
      int gx0 = static_cast<int>(std::lround(cur_x)) + gb.bearing_x;
      int gy0 = static_cast<int>(std::lround(baseline_y)) - gb.bearing_y;
      for (int row = 0; row < gb.h; ++row) {
        int py = gy0 + row;
        if (py < cy0 || py >= cy1) continue;
        for (int col = 0; col < gb.w; ++col) {
          uint8_t cov = gb.cov[static_cast<size_t>(row) * gb.w + col];
          if (cov == 0) continue;
          int px_x = gx0 + col;
          if (px_x >= cx0 && px_x < cx1) {
            Rgba c = color;
            c.a = static_cast<uint8_t>((static_cast<uint32_t>(color.a) * cov) / 255u);
            blend_pixel(rgba, buf_w, buf_h, px_x, py, c);
          }
          if (faux_bold && px_x + 1 >= cx0 && px_x + 1 < cx1) {
            Rgba bc = color;
            bc.a = static_cast<uint8_t>((static_cast<uint32_t>(color.a) * cov * 200u) / (255u * 255u));
            blend_pixel(rgba, buf_w, buf_h, px_x + 1, py, bc);
          }
        }
      }
      if (underline) {
        fill_rect_rgba(rgba, buf_w, buf_h, static_cast<int>(cur_x),
                       static_cast<int>(baseline_y + 2),
                       std::max(1, static_cast<int>(std::ceil(gb.advance_px))),
                       std::max(1, static_cast<int>(px / 14.0f)), color,
                       cx0, cy0, cx1 - cx0, cy1 - cy0);
      }
      cur_x += gb.advance_px + (faux_bold ? 0.5f : 0.0f);
    }
    if (nl == std::string_view::npos) break;
    cur_x = static_cast<float>(x);
    baseline_y += fm.line_height_px;
    line_start = nl + 1;
  }
  return true;
}

}  // namespace aib
