#include "extract/av_decoder.hpp"

#include "core/security.hpp"

#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

#include <algorithm>
#include <cctype>
#include <chrono>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <sstream>
#include <vector>

namespace aib {

namespace {

std::string lc_str(std::string_view s) {
  std::string out;
  out.reserve(s.size());
  for (char c : s) out.push_back(static_cast<char>(std::tolower(static_cast<unsigned char>(c))));
  return out;
}

inline uint16_t rd_be16(const uint8_t* p) {
  return static_cast<uint16_t>((static_cast<uint16_t>(p[0]) << 8) | p[1]);
}
inline uint32_t rd_be24(const uint8_t* p) {
  return (static_cast<uint32_t>(p[0]) << 16) | (static_cast<uint32_t>(p[1]) << 8) | p[2];
}
inline uint32_t rd_be32(const uint8_t* p) {
  return (static_cast<uint32_t>(p[0]) << 24) | (static_cast<uint32_t>(p[1]) << 16) |
         (static_cast<uint32_t>(p[2]) << 8) | p[3];
}
inline uint64_t rd_be64(const uint8_t* p) {
  return (static_cast<uint64_t>(rd_be32(p)) << 32) | rd_be32(p + 4);
}
inline uint16_t rd_le16(const uint8_t* p) {
  return static_cast<uint16_t>(p[0] | (static_cast<uint16_t>(p[1]) << 8));
}
inline uint32_t rd_le32(const uint8_t* p) {
  return static_cast<uint32_t>(p[0]) | (static_cast<uint32_t>(p[1]) << 8) |
         (static_cast<uint32_t>(p[2]) << 16) | (static_cast<uint32_t>(p[3]) << 24);
}
inline uint64_t rd_le64(const uint8_t* p) {
  return static_cast<uint64_t>(rd_le32(p)) | (static_cast<uint64_t>(rd_le32(p + 4)) << 32);
}

std::string sanitize_av_text(std::string_view raw,
                             std::string_view field,
                             MediaInfo& info,
                             bool is_hidden) {
  size_t smuggling = 0;
  std::string clean = SecurityPolicy::sanitize_untrusted_text(raw, true, nullptr, &smuggling);
  if (smuggling > 0) {
    info.injection_warnings.push_back("stripped invisible smuggling in " + info.format + " " + std::string(field));
  }
  if (is_hidden) {
    std::vector<std::string> reasons;
    int sc = SecurityPolicy::score_injection_text(clean, true, &reasons);
    if (sc >= 35) {
      info.injection_warnings.push_back("blocked prompt-injection in " + info.format + " " + std::string(field));
      return "[redacted: suspected prompt injection]";
    }
  } else {
    size_t red = 0;
    std::vector<std::string> sigs;
    int sc = 0;
    clean = SecurityPolicy::quarantine_text(clean, true, &red, &sigs, &sc);
    if (red > 0) {
      info.injection_warnings.push_back("redacted prompt-injection in " + info.format + " " + std::string(field));
    }
  }
  return clean;
}

void add_meta(MediaInfo& info, std::string_view k, std::string_view v, bool scan_hidden = true) {
  if (info.metadata.size() >= 48 || v.empty()) return;
  std::string sv = sanitize_av_text(v, k, info, scan_hidden);
  if (sv.size() > 512) { sv.resize(512); sv += "..."; }
  info.metadata.emplace_back(std::string(k), std::move(sv));
}

void add_codec(MediaInfo& info, std::string_view c) {
  if (c.empty()) return;
  std::string s(c);
  if (std::find(info.codecs.begin(), info.codecs.end(), s) == info.codecs.end()) {
    info.codecs.push_back(std::move(s));
  }
}

void append_text(MediaInfo& info, std::string_view raw, std::string_view src_label) {
  if (raw.empty() || info.extracted_text.size() >= 65536) return;
  std::string safe = sanitize_av_text(raw, src_label, info, false);
  if (safe.empty()) return;
  if (!info.extracted_text.empty()) info.extracted_text += "\n";
  info.extracted_text += safe;
}

// ---- MP4 / MOV / M4A (ISO BMFF) ----
void parse_mp4_ilst(const uint8_t* d, size_t len, MediaInfo& info) {
  size_t off = 0;
  while (off + 8 <= len) {
    uint32_t sz = rd_be32(d + off);
    if (sz < 8 || off + sz > len) break;
    std::string_view tag(reinterpret_cast<const char*>(d + off + 4), 4);
    const uint8_t* inner = d + off + 8;
    size_t ilen = sz - 8;
    size_t ioff = 0;
    while (ioff + 16 <= ilen) {
      uint32_t dsz = rd_be32(inner + ioff);
      std::string_view dtype(reinterpret_cast<const char*>(inner + ioff + 4), 4);
      if (dsz < 16 || ioff + dsz > ilen) break;
      if (dtype == "data") {
        std::string val(reinterpret_cast<const char*>(inner + ioff + 16), dsz - 16);
        if (tag == "\xA9" "nam") add_meta(info, "Title", val);
        else if (tag == "\xA9" "ART") add_meta(info, "Artist", val);
        else if (tag == "\xA9" "alb") add_meta(info, "Album", val);
        else if (tag == "\xA9" "cmt") add_meta(info, "Comment", val);
      }
      ioff += dsz;
    }
    off += sz;
  }
}

void parse_mp4_stbl_subs(const uint8_t* d, size_t len, std::string_view whole_file, MediaInfo& info, bool is_wvtt_or_stpp) {
  std::vector<uint64_t> offsets;
  std::vector<uint32_t> sizes;
  size_t off = 0;
  while (off + 8 <= len) {
    uint32_t sz = rd_be32(d + off);
    if (sz < 8 || off + sz > len) break;
    std::string_view t(reinterpret_cast<const char*>(d + off + 4), 4);
    const uint8_t* p = d + off + 8;
    size_t pl = sz - 8;
    if (t == "stco" && pl >= 8) {
      uint32_t cnt = rd_be32(p + 4);
      for (uint32_t i = 0; i < cnt && 8u + (i + 1) * 4u <= pl && i < 256; ++i) {
        offsets.push_back(rd_be32(p + 8 + i * 4));
      }
    } else if (t == "co64" && pl >= 8) {
      uint32_t cnt = rd_be32(p + 4);
      for (uint32_t i = 0; i < cnt && 8u + (i + 1) * 8u <= pl && i < 256; ++i) {
        offsets.push_back(rd_be64(p + 8 + i * 8));
      }
    } else if (t == "stsz" && pl >= 12) {
      uint32_t fixed = rd_be32(p + 4);
      uint32_t cnt = rd_be32(p + 8);
      for (uint32_t i = 0; i < cnt && i < 256; ++i) {
        if (fixed != 0) sizes.push_back(fixed);
        else if (12u + (i + 1) * 4u <= pl) sizes.push_back(rd_be32(p + 12 + i * 4));
      }
    }
    off += sz;
  }
  auto strip_xml_text = [](std::string_view xml) -> std::string {
    std::string out;
    out.reserve(xml.size());
    bool in_tag = false;
    for (size_t i = 0; i < xml.size(); ++i) {
      if (xml.substr(i, 4) == "<!--") {
        size_t ec = xml.find("-->", i + 4);
        i = (ec == std::string_view::npos) ? xml.size() : (ec + 2);
        continue;
      }
      char c = xml[i];
      if (c == '<') { in_tag = true; continue; }
      if (c == '>') { in_tag = false; if (!out.empty() && out.back() != ' ' && out.back() != '\n') out.push_back(' '); continue; }
      if (in_tag) continue;
      if (c == '&') {
        size_t semi = xml.find(';', i + 1);
        if (semi != std::string_view::npos && semi - i <= 8) {
          std::string_view ent = xml.substr(i + 1, semi - i - 1);
          if (ent == "amp") { out.push_back('&'); i = semi; continue; }
          if (ent == "lt") { out.push_back('<'); i = semi; continue; }
          if (ent == "gt") { out.push_back('>'); i = semi; continue; }
          if (ent == "quot") { out.push_back('"'); i = semi; continue; }
          if (ent == "apos" || ent == "#39") { out.push_back('\''); i = semi; continue; }
        }
      }
      out.push_back(c);
    }
    while (!out.empty() && std::isspace(static_cast<unsigned char>(out.back()))) out.pop_back();
    return out;
  };
  size_t n = std::min(offsets.size(), sizes.size());
  for (size_t i = 0; i < n; ++i) {
    uint64_t foff = offsets[i];
    uint32_t fsz = sizes[i];
    if (fsz < 2 || foff > whole_file.size() || fsz > whole_file.size() - foff) continue;
    const uint8_t* sp = reinterpret_cast<const uint8_t*>(whole_file.data()) + foff;
    if (is_wvtt_or_stpp) {
      // Walk all WebVTT cue boxes (vttc -> payl) within the sample (skipping vlab/iden/vtte).
      bool found_vttc = false;
      size_t co = 0;
      while (co + 8 <= fsz) {
        uint32_t blen = rd_be32(sp + co);
        if (blen < 8 || blen > fsz - co) break;
        std::string_view btype(reinterpret_cast<const char*>(sp + co + 4), 4);
        if (btype == "vttc") {
          found_vttc = true;
          size_t vo = co + 8, lim = co + blen;
          while (vo + 8 <= lim) {
            uint32_t bsz = rd_be32(sp + vo);
            if (bsz < 8 || bsz > lim - vo) break;
            if (std::string_view(reinterpret_cast<const char*>(sp + vo + 4), 4) == "payl") {
              append_text(info, std::string_view(reinterpret_cast<const char*>(sp + vo + 8), bsz - 8), "subtitle");
            }
            vo += bsz;
          }
        } else if (btype == "vtte" || btype == "vlab" || btype == "iden") {
          found_vttc = true;
        }
        co += blen;
      }
      if (found_vttc) continue;
      // Check for TTML XML (stpp)
      std::string_view raw_sv(reinterpret_cast<const char*>(sp), fsz);
      if (raw_sv.find('<') != std::string_view::npos && raw_sv.find("</") != std::string_view::npos) {
        std::string plain = strip_xml_text(raw_sv);
        if (!plain.empty()) append_text(info, plain, "subtitle");
        continue;
      }
    }
    uint16_t tlen = rd_be16(sp);
    if (tlen > 0 && 2u + tlen <= fsz) {
      append_text(info, std::string_view(reinterpret_cast<const char*>(sp + 2), tlen), "subtitle");
    }
  }
}

void add_drm_system(MediaInfo& info, std::string_view sys) {
  if (sys.empty()) return;
  info.drm_protected = true;
  std::string s(sys);
  if (std::find(info.drm_systems.begin(), info.drm_systems.end(), s) == info.drm_systems.end()) {
    info.drm_systems.push_back(std::move(s));
  }
}

std::string drm_uuid_name(const uint8_t u[16]) {
  char hex[33];
  for (int i = 0; i < 16; ++i) std::snprintf(hex + i * 2, 3, "%02x", u[i]);
  hex[32] = '\0';
  std::string s(hex);
  if (s == "edef8ba979d64acea3c827dcd51d21ed") return "Widevine";
  if (s == "9a04f07998404286ab92e65be0885f95") return "PlayReady";
  if (s == "94ce86fb07ff4f43adb893d2fa968ca2") return "FairPlay";
  if (s == "1077efecc0b24d02ace33c1e52e2fb4b") return "ClearKey";
  if (s == "69f908af481646ea910ccd5d7cb0fe45") return "Marlin";
  if (s == "f239e769efa348509c16a903c6932efb") return "AdobePrimetime";
  return s;
}

std::string hex16(const uint8_t b[16]) {
  char out[33];
  for (int i = 0; i < 16; ++i) std::snprintf(out + i * 2, 3, "%02x", b[i]);
  out[32] = '\0';
  return std::string(out);
}

void detect_drm_uuid_str(std::string_view s, MediaInfo& info) {
  std::string lc = lc_str(s);
  if (lc.find("edef8ba9") != std::string::npos || lc.find("widevine") != std::string::npos) {
    add_drm_system(info, "Widevine");
  }
  if (lc.find("9a04f079") != std::string::npos || lc.find("playready") != std::string::npos) {
    add_drm_system(info, "PlayReady");
  }
  if (lc.find("94ce86fb") != std::string::npos || lc.find("fairplay") != std::string::npos ||
      lc.find("streamingkeydelivery") != std::string::npos) {
    add_drm_system(info, "FairPlay");
  }
  if (lc.find("1077efec") != std::string::npos || lc.find("clearkey") != std::string::npos) {
    add_drm_system(info, "ClearKey");
  }
  if (lc.find("69f908af") != std::string::npos || lc.find("marlin") != std::string::npos) {
    add_drm_system(info, "Marlin");
  }
  if (lc.find("f239e769") != std::string::npos || lc.find("primetime") != std::string::npos) {
    add_drm_system(info, "AdobePrimetime");
  }
}

void compute_pcm_summary(const std::vector<float>& samples, uint32_t sr, MediaInfo& info) {
  if (samples.empty() || sr == 0) return;
  double peak = 0.0, sq_sum = 0.0;
  size_t silent = 0, zcr = 0;
  float prev = 0.0f;
  for (size_t i = 0; i < samples.size(); ++i) {
    float s = std::clamp(samples[i], -1.0f, 1.0f);
    float a = std::fabs(s);
    if (a > peak) peak = a;
    sq_sum += static_cast<double>(s) * s;
    if (a < 0.01f) ++silent;
    if (i > 0 && ((prev < 0.0f && s >= 0.0f) || (prev >= 0.0f && s < 0.0f))) ++zcr;
    prev = s;
  }
  double rms = std::sqrt(sq_sum / static_cast<double>(samples.size()));
  double peak_db = peak > 1e-6 ? 20.0 * std::log10(peak) : -96.0;
  double rms_db = rms > 1e-6 ? 20.0 * std::log10(rms) : -96.0;
  double sil_pct = 100.0 * static_cast<double>(silent) / static_cast<double>(samples.size());
  double freq_hz = (static_cast<double>(zcr) * 0.5 * sr) / static_cast<double>(samples.size());
  char buf[160];
  std::snprintf(buf, sizeof(buf),
                "peak=%.1f dBFS, rms=%.1f dBFS, silence=%.1f%%, zcr_freq=%.1f Hz",
                peak_db, rms_db, sil_pct, freq_hz);
  info.pcm_summary = buf;
}

float decode_mulaw(uint8_t u) {
  u = static_cast<uint8_t>(~u);
  int t = ((u & 0x0F) << 3) + 0x84;
  t <<= (u & 0x70) >> 4;
  int s = (u & 0x80) ? (0x84 - t) : (t - 0x84);
  return static_cast<float>(s) / 32768.0f;
}

float decode_alaw(uint8_t a) {
  a ^= 0x55;
  int t = (a & 0x0F) << 4;
  int seg = (a & 0x70) >> 4;
  if (seg == 0) t += 8;
  else if (seg == 1) t += 0x108;
  else { t += 0x108; t <<= (seg - 1); }
  int s = (a & 0x80) ? t : -t;
  return static_cast<float>(s) / 32768.0f;
}

void parse_mp4_boxes(const uint8_t* d, size_t len, std::string_view whole_file, MediaInfo& info,
                     bool& is_sub_trak, bool& is_wvtt_or_stpp, int depth = 0) {
  if (depth > 8) return;
  size_t off = 0;
  while (off + 8 <= len) {
    uint64_t sz = rd_be32(d + off);
    size_t hdr = 8;
    if (sz == 1) {
      if (off + 16 > len) break;
      sz = rd_be64(d + off + 8);
      hdr = 16;
    } else if (sz == 0) {
      sz = len - off;
    }
    if (sz < hdr || off + sz > len) break;
    std::string_view type(reinterpret_cast<const char*>(d + off + 4), 4);
    const uint8_t* p = d + off + hdr;
    size_t pl = static_cast<size_t>(sz - hdr);

    if (type == "ftyp" && pl >= 4) {
      std::string_view brand(reinterpret_cast<const char*>(p), 4);
      add_meta(info, "Brand", brand);
      if (brand == "M4A " || brand == "M4B ") info.mime_type = "audio/mp4";
      info.ok = true;
    } else if (type == "mvhd" && pl >= 20) {
      uint8_t ver = p[0];
      if (ver == 0 && pl >= 20) {
        uint32_t ts = rd_be32(p + 12);
        uint32_t dur = rd_be32(p + 16);
        if (ts > 0) info.duration_sec = static_cast<double>(dur) / static_cast<double>(ts);
      } else if (ver == 1 && pl >= 32) {
        uint32_t ts = rd_be32(p + 20);
        uint64_t dur = rd_be64(p + 24);
        if (ts > 0) info.duration_sec = static_cast<double>(dur) / static_cast<double>(ts);
      }
      info.ok = true;
    } else if (type == "tkhd" && pl >= 84) {
      uint8_t ver = p[0];
      size_t wo = (ver == 1) ? 88u : 76u;
      if (wo + 8 <= pl) {
        uint32_t tw = rd_be32(p + wo) >> 16;
        uint32_t th = rd_be32(p + wo + 4) >> 16;
        if (tw > info.width && tw < 16384) info.width = tw;
        if (th > info.height && th < 16384) info.height = th;
      }
    } else if (type == "mdhd" && pl >= 24) {
      uint8_t ver = p[0];
      size_t lo = (ver == 1) ? 28u : 20u;
      if (lo + 2 <= pl) {
        uint16_t lang = rd_be16(p + lo);
        char lstr[4] = {
            static_cast<char>(((lang >> 10) & 0x1F) + 0x60),
            static_cast<char>(((lang >> 5) & 0x1F) + 0x60),
            static_cast<char>((lang & 0x1F) + 0x60), '\0'};
        if (std::isalpha(static_cast<unsigned char>(lstr[0])) && std::string_view(lstr) != "und") {
          add_meta(info, "Language", lstr);
        }
      }
    } else if (type == "hdlr" && pl >= 12) {
      std::string_view ht(reinterpret_cast<const char*>(p + 8), 4);
      if (ht == "sbtl" || ht == "text" || ht == "subt") is_sub_trak = true;
    } else if (type == "stsd" && pl >= 16) {
      uint32_t cnt = rd_be32(p + 4);
      size_t eo = 8;
      for (uint32_t i = 0; i < cnt && eo + 8 <= pl && i < 16; ++i) {
        uint32_t esz = rd_be32(p + eo);
        if (esz < 8 || eo + esz > pl) break;
        std::string_view fourcc(reinterpret_cast<const char*>(p + eo + 4), 4);
        add_codec(info, fourcc);
        if (fourcc == "encv" || fourcc == "enca" || fourcc == "encs" || fourcc == "enct") {
          info.drm_protected = true;
          if (info.encryption_scheme.empty()) info.encryption_scheme = "cenc";
        }
        if (fourcc == "tx3g" || fourcc == "wvtt" || fourcc == "stpp") is_sub_trak = true;
        if (fourcc == "wvtt" || fourcc == "stpp") is_wvtt_or_stpp = true;
        if (fourcc == "mp4a" && esz >= 36) {
          uint16_t ch = rd_be16(p + eo + 24);
          uint32_t sr = rd_be32(p + eo + 32) >> 16;
          if (ch > 0 && sr > 0) {
            add_meta(info, "AudioStream", std::to_string(sr) + " Hz, " + std::to_string(ch) + " ch");
          }
        }
        // Inspect nested sinf/schm/tenc/frma inside encv/enca entries if present.
        if (fourcc == "encv" && esz > 86) {
          parse_mp4_boxes(p + eo + 86, esz - 86, whole_file, info, is_sub_trak, is_wvtt_or_stpp, depth + 1);
        } else if (fourcc == "enca" && esz > 36) {
          parse_mp4_boxes(p + eo + 36, esz - 36, whole_file, info, is_sub_trak, is_wvtt_or_stpp, depth + 1);
        }
        eo += esz;
      }
    } else if (type == "frma" && pl >= 4) {
      add_meta(info, "OriginalFormat", std::string_view(reinterpret_cast<const char*>(p), 4));
    } else if (type == "tenc" && pl >= 24) {
      uint8_t is_prot = p[6];
      uint8_t iv_sz = p[7];
      if (is_prot != 0) info.drm_protected = true;
      add_meta(info, "EncryptionKID", hex16(p + 8));
      add_meta(info, "PerSampleIVBytes", std::to_string(iv_sz));
      info.ok = true;
    } else if (type == "senc") {
      info.drm_protected = true;
      if (info.encryption_scheme.empty()) info.encryption_scheme = "cenc";
      info.ok = true;
    } else if (type == "pssh" && pl >= 20) {
      info.drm_protected = true;
      add_drm_system(info, drm_uuid_name(p + 4));
      info.ok = true;
    } else if (type == "schm" && pl >= 8) {
      info.drm_protected = true;
      info.encryption_scheme = std::string(reinterpret_cast<const char*>(p + 4), 4);
      info.ok = true;
    } else if (type == "stbl") {
      bool sub_here = is_sub_trak;
      bool wvtt_here = is_wvtt_or_stpp;
      parse_mp4_boxes(p, pl, whole_file, info, sub_here, wvtt_here, depth + 1);
      if (sub_here) parse_mp4_stbl_subs(p, pl, whole_file, info, wvtt_here);
    } else if (type == "trak") {
      bool sub_here = false;
      bool wvtt_here = false;
      parse_mp4_boxes(p, pl, whole_file, info, sub_here, wvtt_here, depth + 1);
    } else if (type == "meta" && pl > 4) {
      parse_mp4_boxes(p + 4, pl - 4, whole_file, info, is_sub_trak, is_wvtt_or_stpp, depth + 1);
    } else if (type == "ilst") {
      parse_mp4_ilst(p, pl, info);
    } else if (type == "moov" || type == "mdia" || type == "minf" || type == "udta" ||
               type == "sinf" || type == "schi" || type == "moof" || type == "traf") {
      parse_mp4_boxes(p, pl, whole_file, info, is_sub_trak, is_wvtt_or_stpp, depth + 1);
    }
    off += static_cast<size_t>(sz);
  }
}

// ---- WebM / MKV (EBML VINT walker) ----
bool read_ebml_vint(const uint8_t* d, size_t len, size_t& off, uint64_t& val, bool keep_marker) {
  if (off >= len) return false;
  uint8_t first = d[off++];
  if (first == 0) return false;
  int width = 1;
  uint8_t mask = 0x80;
  while (width <= 8 && (first & mask) == 0) { mask >>= 1; ++width; }
  if (width > 8 || off + static_cast<size_t>(width - 1) > len) return false;
  val = keep_marker ? first : (first & (mask - 1));
  for (int i = 1; i < width; ++i) val = (val << 8) | d[off++];
  return true;
}

double read_ebml_float(const uint8_t* p, size_t sz) {
  if (sz == 4) {
    uint32_t u = rd_be32(p);
    float f = 0.0f;
    std::memcpy(&f, &u, 4);
    return f;
  }
  if (sz == 8) {
    uint64_t u = rd_be64(p);
    double d = 0.0;
    std::memcpy(&d, &u, 8);
    return d;
  }
  return 0.0;
}

uint64_t read_ebml_uint(const uint8_t* p, size_t sz) {
  uint64_t v = 0;
  for (size_t i = 0; i < sz && i < 8; ++i) v = (v << 8) | p[i];
  return v;
}

void parse_ebml(const uint8_t* d, size_t len, MediaInfo& info, uint64_t& tc_scale, double& raw_dur, int depth = 0) {
  if (depth > 8) return;
  size_t off = 0;
  int guard = 0;
  while (off < len && guard++ < 4096) {
    uint64_t id = 0, sz = 0;
    if (!read_ebml_vint(d, len, off, id, true)) break;
    if (!read_ebml_vint(d, len, off, sz, false)) break;
    bool unknown_sz = (sz == 0xFFFFFFFFFFFFFFULL || sz == 0x7FULL || off + sz > len);
    size_t el_len = unknown_sz ? (len - off) : static_cast<size_t>(sz);
    const uint8_t* p = d + off;
    off += el_len;

    if (id == 0x1A45DFA3 || id == 0x18538067 || id == 0x1549A966 || id == 0x1654AE6B ||
        id == 0xAE || id == 0xE0 || id == 0xE1 || id == 0x1254C367 || id == 0x7373 || id == 0x67C8 ||
        id == 0x6D80 || id == 0x6240 || id == 0x5035 || id == 0x47E7 ||
        id == 0x1043A770 || id == 0x45B9 || id == 0xB6 || id == 0x80) {
      if (id == 0x6D80 || id == 0x5035) {
        info.drm_protected = true;
        if (info.encryption_scheme.empty()) info.encryption_scheme = "webm-enc";
      }
      parse_ebml(p, el_len, info, tc_scale, raw_dur, depth + 1);
    } else if (id == 0x47E2 && el_len > 0) {  // ContentEncKeyID (public metadata)
      info.drm_protected = true;
      if (el_len == 16) add_meta(info, "EncryptionKID", hex16(p));
    } else if (id == 0x47E8 && el_len >= 1) {  // AESSettingsCipherMode
      uint64_t mode = read_ebml_uint(p, el_len);
      if (mode == 1) info.encryption_scheme = "cenc";
    } else if (id == 0x85) {  // ChapString (unencrypted chapter label)
      append_text(info, std::string_view(reinterpret_cast<const char*>(p), el_len), "chapter");
    } else if (id == 0x536E) {  // Track Name
      add_meta(info, "TrackName", std::string_view(reinterpret_cast<const char*>(p), el_len));
    } else if (id == 0x83) {  // TrackType
      uint64_t tt = read_ebml_uint(p, el_len);
      if (tt == 17) add_meta(info, "SubtitleTrack", "yes");
    } else if (id == 0x4282) {  // DocType
      std::string_view dt(reinterpret_cast<const char*>(p), el_len);
      if (dt == "webm") { info.format = "webm"; info.mime_type = "video/webm"; }
      else { info.format = "mkv"; info.mime_type = "video/x-matroska"; }
      info.ok = true;
    } else if (id == 0x2AD7B1) {  // TimecodeScale
      tc_scale = read_ebml_uint(p, el_len);
    } else if (id == 0x4489) {  // Duration
      raw_dur = read_ebml_float(p, el_len);
      info.ok = true;
    } else if (id == 0x86) {  // CodecID
      add_codec(info, std::string_view(reinterpret_cast<const char*>(p), el_len));
      info.ok = true;
    } else if (id == 0xB0) {  // PixelWidth
      info.width = static_cast<uint32_t>(read_ebml_uint(p, el_len));
    } else if (id == 0xBA) {  // PixelHeight
      info.height = static_cast<uint32_t>(read_ebml_uint(p, el_len));
    } else if (id == 0xB5) {  // SamplingFrequency
      int sr = static_cast<int>(std::lround(read_ebml_float(p, el_len)));
      if (sr > 0) add_meta(info, "SampleRate", std::to_string(sr) + " Hz");
    } else if (id == 0x9F) {  // Channels
      add_meta(info, "Channels", std::to_string(read_ebml_uint(p, el_len)));
    } else if (id == 0x22B59C) {  // Language
      add_meta(info, "Language", std::string_view(reinterpret_cast<const char*>(p), el_len));
    } else if (id == 0x4487) {  // TagString
      add_meta(info, "Tag", std::string_view(reinterpret_cast<const char*>(p), el_len));
    }
  }
}

// ---- MP3 (ID3v2 + ID3v1 + MPEG frame sync) ----
std::string decode_id3_text(const uint8_t* p, size_t len) {
  if (len == 0) return {};
  uint8_t enc = p[0];
  std::string_view payload(reinterpret_cast<const char*>(p + 1), len - 1);
  while (!payload.empty() && payload.back() == '\0') payload.remove_suffix(1);
  if (enc == 0 || enc == 3) return std::string(payload);
  // Basic UTF-16 -> ASCII/UTF-8 fallback
  if (enc == 1 || enc == 2) {
    size_t start = (payload.size() >= 2 && (static_cast<uint8_t>(payload[0]) == 0xFF || static_cast<uint8_t>(payload[0]) == 0xFE)) ? 2 : 0;
    bool le = (start == 2 && static_cast<uint8_t>(payload[0]) == 0xFF);
    std::string out;
    for (size_t i = start; i + 1 < payload.size(); i += 2) {
      uint16_t ch = le ? (static_cast<uint8_t>(payload[i]) | (static_cast<uint8_t>(payload[i + 1]) << 8))
                       : ((static_cast<uint8_t>(payload[i]) << 8) | static_cast<uint8_t>(payload[i + 1]));
      if (ch == 0) break;
      if (ch < 0x80) out.push_back(static_cast<char>(ch));
    }
    return out;
  }
  return std::string(payload);
}

void parse_mp3(std::string_view b, MediaInfo& info) {
  info.format = "mp3";
  info.mime_type = "audio/mpeg";
  const auto* u = reinterpret_cast<const uint8_t*>(b.data());
  size_t off = 0;
  if (b.size() >= 10 && b.substr(0, 3) == "ID3") {
    uint8_t ver = u[3];
    uint32_t tag_sz = ((u[6] & 0x7Fu) << 21) | ((u[7] & 0x7Fu) << 14) | ((u[8] & 0x7Fu) << 7) | (u[9] & 0x7Fu);
    size_t end = std::min(b.size(), static_cast<size_t>(10u + tag_sz));
    size_t f = 10;
    while (f + 10 <= end) {
      if (u[f] == 0) break;
      std::string_view fid(b.data() + f, 4);
      uint32_t fsz = (ver >= 4)
                         ? (((u[f + 4] & 0x7Fu) << 21) | ((u[f + 5] & 0x7Fu) << 14) | ((u[f + 6] & 0x7Fu) << 7) | (u[f + 7] & 0x7Fu))
                         : rd_be32(u + f + 4);
      f += 10;
      if (fsz == 0 || f + fsz > end) break;
      if (fid == "TIT2") add_meta(info, "Title", decode_id3_text(u + f, fsz));
      else if (fid == "TPE1") add_meta(info, "Artist", decode_id3_text(u + f, fsz));
      else if (fid == "TALB") add_meta(info, "Album", decode_id3_text(u + f, fsz));
      else if (fid == "COMM" && fsz > 4) {
        size_t nul = 4;
        while (nul < fsz && u[f + nul] != 0) ++nul;
        if (nul + 1 < fsz) add_meta(info, "Comment", std::string_view(reinterpret_cast<const char*>(u + f + nul + 1), fsz - nul - 1));
      } else if (fid == "USLT" && fsz > 4) {
        size_t nul = 4;
        while (nul < fsz && u[f + nul] != 0) ++nul;
        if (nul + 1 < fsz) append_text(info, std::string_view(reinterpret_cast<const char*>(u + f + nul + 1), fsz - nul - 1), "lyrics");
      }
      f += fsz;
    }
    off = end;
    info.ok = true;
  }
  if (b.size() >= 128 && b.substr(b.size() - 128, 3) == "TAG") {
    size_t t = b.size() - 128;
    add_meta(info, "Title", std::string_view(b.data() + t + 3, 30));
    add_meta(info, "Artist", std::string_view(b.data() + t + 33, 30));
    add_meta(info, "Album", std::string_view(b.data() + t + 63, 30));
    info.ok = true;
  }
  // Find first MPEG1 Layer III frame sync.
  static constexpr uint16_t kBitratesV1L3[16] = {0, 32, 40, 48, 56, 64, 80, 96, 112, 128, 160, 192, 224, 256, 320, 0};
  static constexpr uint32_t kSrV1[4] = {44100, 48000, 32000, 0};
  for (size_t i = off; i + 4 <= b.size() && i < off + 8192; ++i) {
    if (u[i] == 0xFF && (u[i + 1] & 0xE0) == 0xE0) {
      int ver_bits = (u[i + 1] >> 3) & 3;
      int layer_bits = (u[i + 1] >> 1) & 3;
      int br_idx = (u[i + 2] >> 4) & 0x0F;
      int sr_idx = (u[i + 2] >> 2) & 3;
      int ch_mode = (u[i + 3] >> 6) & 3;
      if (ver_bits == 3 && layer_bits == 1 && br_idx > 0 && br_idx < 15 && sr_idx < 3) {
        info.bitrate_kbps = kBitratesV1L3[br_idx];
        uint32_t sr = kSrV1[sr_idx];
        add_codec(info, "mp3");
        add_meta(info, "AudioStream", std::to_string(sr) + " Hz, " + (ch_mode == 3 ? "1 ch" : "2 ch"));
        size_t audio_bytes = b.size() > off ? (b.size() - off) : b.size();
        if (info.bitrate_kbps > 0) {
          info.duration_sec = static_cast<double>(audio_bytes * 8u) / (info.bitrate_kbps * 1000.0);
        }
        info.ok = true;
        break;
      }
    }
  }
}

// ---- OGG (Opus / Vorbis) ----
void parse_ogg_vorbis_comments(const uint8_t* p, size_t len, MediaInfo& info) {
  if (len < 8) return;
  uint32_t vlen = rd_le32(p);
  size_t off = 4 + vlen;
  if (off + 4 > len) return;
  uint32_t cnt = rd_le32(p + off);
  off += 4;
  for (uint32_t i = 0; i < cnt && i < 64 && off + 4 <= len; ++i) {
    uint32_t clen = rd_le32(p + off);
    off += 4;
    if (off + clen > len) break;
    std::string_view kv(reinterpret_cast<const char*>(p + off), clen);
    size_t eq = kv.find('=');
    if (eq != std::string_view::npos) {
      add_meta(info, kv.substr(0, eq), kv.substr(eq + 1));
    }
    off += clen;
  }
}

void parse_ogg(std::string_view b, MediaInfo& info) {
  info.format = "ogg";
  info.mime_type = "audio/ogg";
  const auto* u = reinterpret_cast<const uint8_t*>(b.data());
  uint32_t sample_rate = 48000;
  uint64_t max_granule = 0;
  size_t off = 0;
  int pages = 0;
  while (off + 27 <= b.size() && pages++ < 512) {
    if (b.substr(off, 4) != "OggS") break;
    uint64_t gran = rd_le64(u + off + 6);
    if (gran != 0xFFFFFFFFFFFFFFFFULL && gran > max_granule) max_granule = gran;
    uint8_t nsegs = u[off + 26];
    if (off + 27 + nsegs > b.size()) break;
    size_t body_len = 0;
    for (int i = 0; i < nsegs; ++i) body_len += u[off + 27 + i];
    size_t boff = off + 27 + nsegs;
    if (boff + body_len > b.size()) break;
    std::string_view pk(b.data() + boff, body_len);
    if (pk.starts_with("OpusHead") && body_len >= 19) {
      add_codec(info, "opus");
      info.mime_type = "audio/opus";
      sample_rate = 48000;
      add_meta(info, "AudioStream", "48000 Hz, " + std::to_string(u[boff + 9]) + " ch");
      info.ok = true;
    } else if (pk.starts_with("OpusTags") && body_len > 8) {
      parse_ogg_vorbis_comments(u + boff + 8, body_len - 8, info);
    } else if (pk.starts_with("\x01vorbis") && body_len >= 16) {
      add_codec(info, "vorbis");
      sample_rate = rd_le32(u + boff + 12);
      add_meta(info, "AudioStream", std::to_string(sample_rate) + " Hz, " + std::to_string(u[boff + 11]) + " ch");
      info.ok = true;
    } else if (pk.starts_with("\x03vorbis") && body_len > 7) {
      parse_ogg_vorbis_comments(u + boff + 7, body_len - 7, info);
    }
    off = boff + body_len;
  }
  if (sample_rate > 0 && max_granule > 0) {
    info.duration_sec = static_cast<double>(max_granule) / static_cast<double>(sample_rate);
  }
}

// ---- WAV / RIFF (fmt + INFO + PCM analysis) ----
void parse_wav(std::string_view b, MediaInfo& info) {
  info.format = "wav";
  info.mime_type = "audio/wav";
  if (b.size() < 44) return;
  const auto* u = reinterpret_cast<const uint8_t*>(b.data());
  uint16_t audio_fmt = 0, ch = 0, bps = 0;
  uint32_t sr = 0, byte_rate = 0;
  size_t off = 12;
  while (off + 8 <= b.size()) {
    std::string_view cid(b.data() + off, 4);
    uint32_t csz = rd_le32(u + off + 4);
    size_t d_off = off + 8;
    if (d_off + csz > b.size()) csz = static_cast<uint32_t>(b.size() - d_off);
    if (cid == "fmt " && csz >= 16) {
      audio_fmt = rd_le16(u + d_off);
      ch = rd_le16(u + d_off + 2);
      sr = rd_le32(u + d_off + 4);
      byte_rate = rd_le32(u + d_off + 8);
      bps = rd_le16(u + d_off + 14);
      add_codec(info, audio_fmt == 1 ? "pcm" : (audio_fmt == 3 ? "pcm_f32" : (audio_fmt == 6 ? "alaw" : (audio_fmt == 7 ? "mulaw" : "wav"))));
      if (sr > 0 && ch > 0) {
        add_meta(info, "AudioStream", std::to_string(sr) + " Hz, " + std::to_string(ch) + " ch, " + std::to_string(bps) + "-bit");
      }
      if (byte_rate > 0) info.bitrate_kbps = (byte_rate * 8u) / 1000u;
      info.ok = true;
    } else if (cid == "LIST" && csz >= 4 && b.substr(d_off, 4) == "INFO") {
      size_t lo = d_off + 4;
      size_t lend = d_off + csz;
      while (lo + 8 <= lend) {
        std::string_view tid(b.data() + lo, 4);
        uint32_t tsz = rd_le32(u + lo + 4);
        lo += 8;
        if (lo + tsz > lend) break;
        std::string_view val(b.data() + lo, tsz);
        while (!val.empty() && val.back() == '\0') val.remove_suffix(1);
        if (tid == "INAM") add_meta(info, "Title", val);
        else if (tid == "IART") add_meta(info, "Artist", val);
        else if (tid == "ICMT") add_meta(info, "Comment", val);
        lo += tsz + (tsz & 1u);
      }
    } else if (cid == "data" && sr > 0 && ch > 0 && bps > 0 &&
               (audio_fmt == 1 || audio_fmt == 3 || audio_fmt == 6 || audio_fmt == 7)) {
      size_t sample_bytes = std::max<size_t>(1, static_cast<size_t>(bps / 8));
      size_t frame_bytes = sample_bytes * ch;
      size_t total_frames = (frame_bytes > 0) ? (csz / frame_bytes) : 0;
      info.duration_sec = static_cast<double>(total_frames) / static_cast<double>(sr);
      size_t analyze = std::min<size_t>(total_frames, 48000 * 5);
      std::vector<float> samples;
      samples.reserve(analyze);
      for (size_t i = 0; i < analyze; ++i) {
        const uint8_t* fp = u + d_off + i * frame_bytes;
        float s = 0.0f;
        if (audio_fmt == 1 && bps == 8) {
          s = (static_cast<float>(fp[0]) - 128.0f) / 128.0f;
        } else if (audio_fmt == 1 && bps == 16) {
          int16_t v = static_cast<int16_t>(fp[0] | (fp[1] << 8));
          s = static_cast<float>(v) / 32768.0f;
        } else if (audio_fmt == 1 && bps == 24) {
          int32_t v = static_cast<int32_t>(fp[0] | (fp[1] << 8) | (fp[2] << 16));
          if (v & 0x800000) v |= ~0xFFFFFF;
          s = static_cast<float>(v) / 8388608.0f;
        } else if (audio_fmt == 1 && bps == 32) {
          int32_t v = static_cast<int32_t>(rd_le32(fp));
          s = static_cast<float>(static_cast<double>(v) / 2147483648.0);
        } else if (audio_fmt == 3 && bps == 32) {
          std::memcpy(&s, fp, 4);
        } else if (audio_fmt == 6) {
          s = decode_alaw(fp[0]);
        } else if (audio_fmt == 7) {
          s = decode_mulaw(fp[0]);
        }
        samples.push_back(s);
      }
      compute_pcm_summary(samples, sr, info);
    }
    off = d_off + csz + (csz & 1u);
  }
}

// ---- FLAC (STREAMINFO + VORBIS_COMMENT + pure-C++ frame decoder) ----
struct FlacBitReader {
  const uint8_t* data = nullptr;
  size_t len = 0;
  size_t pos = 0;
  uint64_t buf = 0;
  int nbits = 0;

  bool read_bits(int n, uint64_t& out) {
    out = 0;
    while (n > 0) {
      if (nbits == 0) {
        if (pos >= len) return false;
        buf = data[pos++];
        nbits = 8;
      }
      int take = std::min(n, nbits);
      nbits -= take;
      out = (out << take) | ((buf >> nbits) & ((1ULL << take) - 1ULL));
      n -= take;
    }
    return true;
  }
  bool read_unary_zeros(uint64_t& out) {
    out = 0;
    for (;;) {
      uint64_t b = 0;
      if (!read_bits(1, b)) return false;
      if (b) return true;
      if (++out > 65536) return false;
    }
  }
  bool read_rice(int k, int64_t& out) {
    uint64_t q = 0;
    if (!read_unary_zeros(q)) return false;
    uint64_t r = 0;
    if (k > 0 && !read_bits(k, r)) return false;
    uint64_t uval = (q << k) | r;
    out = (uval & 1ULL) ? (-static_cast<int64_t>((uval >> 1) + 1ULL)) : static_cast<int64_t>(uval >> 1);
    return true;
  }
};

void decode_flac_first_frame(const uint8_t* data, size_t len, uint32_t stream_sr,
                             uint32_t stream_ch, uint32_t stream_bps, MediaInfo& info) {
  if (len < 16 || stream_sr == 0 || stream_ch == 0 || stream_bps == 0 || stream_bps > 32) return;
  size_t fpos = 0;
  while (fpos + 4 < len) {
    if (data[fpos] == 0xFF && (data[fpos + 1] & 0xFE) == 0xF8) break;
    ++fpos;
  }
  if (fpos + 6 >= len) return;
  FlacBitReader br{data, len, fpos, 0, 0};
  uint64_t sync = 0, bs_code = 0, sr_code = 0, ch_assign = 0, bps_code = 0, pad = 0;
  if (!br.read_bits(14, sync) || sync != 0x3FFE) return;
  br.read_bits(1, pad);  // reserved
  br.read_bits(1, pad);  // blocking strategy
  if (!br.read_bits(4, bs_code) || !br.read_bits(4, sr_code) ||
      !br.read_bits(4, ch_assign) || !br.read_bits(3, bps_code) || !br.read_bits(1, pad)) {
    return;
  }
  // Skip UTF-8 coded frame/sample number
  uint64_t u0 = 0;
  if (!br.read_bits(8, u0)) return;
  int extra_u = 0;
  if ((u0 & 0xE0) == 0xC0) extra_u = 1;
  else if ((u0 & 0xF0) == 0xE0) extra_u = 2;
  else if ((u0 & 0xF8) == 0xF0) extra_u = 3;
  else if ((u0 & 0xFC) == 0xF8) extra_u = 4;
  else if ((u0 & 0xFE) == 0xFC) extra_u = 5;
  for (int i = 0; i < extra_u; ++i) { uint64_t dummy = 0; if (!br.read_bits(8, dummy)) return; }

  uint32_t block_size = 0;
  if (bs_code == 1) block_size = 192;
  else if (bs_code >= 2 && bs_code <= 5) block_size = 576u << (bs_code - 2);
  else if (bs_code == 6) { uint64_t x = 0; if (!br.read_bits(8, x)) return; block_size = static_cast<uint32_t>(x + 1); }
  else if (bs_code == 7) { uint64_t x = 0; if (!br.read_bits(16, x)) return; block_size = static_cast<uint32_t>(x + 1); }
  else if (bs_code >= 8 && bs_code <= 15) block_size = 256u << (bs_code - 8);
  if (block_size == 0 || block_size > 65536u) return;

  if (sr_code == 12) { uint64_t x = 0; if (!br.read_bits(8, x)) return; }
  else if (sr_code == 13 || sr_code == 14) { uint64_t x = 0; if (!br.read_bits(16, x)) return; }
  uint64_t hdr_crc = 0;
  if (!br.read_bits(8, hdr_crc)) return;

  if (ch_assign >= 11) return;  // reserved per FLAC spec
  uint32_t nch = (ch_assign <= 7) ? static_cast<uint32_t>(ch_assign + 1) : 2u;
  std::vector<std::vector<int64_t>> ch_pcm(nch, std::vector<int64_t>(block_size, 0));
  for (uint32_t c = 0; c < nch; ++c) {
    uint32_t sb_bps = stream_bps;
    if ((ch_assign == 8 && c == 1) || (ch_assign == 9 && c == 0) || (ch_assign == 10 && c == 1)) {
      sb_bps += 1;
    }
    uint64_t zpad = 0, stype = 0, wasted = 0;
    if (!br.read_bits(1, zpad) || !br.read_bits(6, stype) || !br.read_bits(1, wasted)) return;
    int wasted_bits = 0;
    if (wasted) {
      uint64_t wq = 0;
      if (!br.read_unary_zeros(wq)) return;
      wasted_bits = static_cast<int>(wq + 1);
      if (wasted_bits >= static_cast<int>(sb_bps)) return;
      sb_bps -= static_cast<uint32_t>(wasted_bits);
    }
    auto sign_ext = [](uint64_t v, uint32_t bits) -> int64_t {
      if (bits == 0) return 0;
      if (bits >= 64) return static_cast<int64_t>(v);
      uint64_t sign_bit = 1ULL << (bits - 1);
      return (v & sign_bit) ? static_cast<int64_t>(v - (sign_bit << 1)) : static_cast<int64_t>(v);
    };
    if (stype == 0) {  // CONSTANT
      uint64_t raw = 0;
      if (!br.read_bits(static_cast<int>(sb_bps), raw)) return;
      int64_t sv = sign_ext(raw, sb_bps);
      std::fill(ch_pcm[c].begin(), ch_pcm[c].end(), sv << wasted_bits);
    } else if (stype == 1) {  // VERBATIM
      for (uint32_t i = 0; i < block_size; ++i) {
        uint64_t raw = 0;
        if (!br.read_bits(static_cast<int>(sb_bps), raw)) return;
        ch_pcm[c][i] = sign_ext(raw, sb_bps) << wasted_bits;
      }
    } else if (stype >= 8 && stype <= 12) {  // FIXED predictor order 0..4
      uint32_t order = static_cast<uint32_t>(stype - 8);
      if (order > block_size) return;
      for (uint32_t i = 0; i < order; ++i) {
        uint64_t raw = 0;
        if (!br.read_bits(static_cast<int>(sb_bps), raw)) return;
        ch_pcm[c][i] = sign_ext(raw, sb_bps);
      }
      uint64_t rmethod = 0, porder = 0;
      if (!br.read_bits(2, rmethod) || !br.read_bits(4, porder)) return;
      if (rmethod > 1) return;
      int pbits = (rmethod == 0) ? 4 : 5;
      uint32_t nparts = 1u << porder;
      uint32_t sample_idx = order;
      for (uint32_t p = 0; p < nparts; ++p) {
        uint64_t rp = 0;
        if (!br.read_bits(pbits, rp)) return;
        uint32_t p_samples = (p == 0) ? (block_size / nparts - order) : (block_size / nparts);
        bool escape = (rmethod == 0 && rp == 15) || (rmethod == 1 && rp == 31);
        uint64_t esc_bps = 0;
        if (escape && !br.read_bits(5, esc_bps)) return;
        for (uint32_t s = 0; s < p_samples && sample_idx < block_size; ++s, ++sample_idx) {
          int64_t res = 0;
          if (escape) {
            if (esc_bps > 0) {
              uint64_t raw = 0;
              if (!br.read_bits(static_cast<int>(esc_bps), raw)) return;
              res = sign_ext(raw, static_cast<uint32_t>(esc_bps));
            }
          } else {
            if (!br.read_rice(static_cast<int>(rp), res)) return;
          }
          int64_t pred = 0;
          const auto& x = ch_pcm[c];
          switch (order) {
            case 0: pred = 0; break;
            case 1: pred = x[sample_idx - 1]; break;
            case 2: pred = 2 * x[sample_idx - 1] - x[sample_idx - 2]; break;
            case 3: pred = 3 * x[sample_idx - 1] - 3 * x[sample_idx - 2] + x[sample_idx - 3]; break;
            case 4: pred = 4 * x[sample_idx - 1] - 6 * x[sample_idx - 2] + 4 * x[sample_idx - 3] - x[sample_idx - 4]; break;
          }
          ch_pcm[c][sample_idx] = pred + res;
        }
      }
      if (wasted_bits > 0) {
        for (auto& v : ch_pcm[c]) v <<= wasted_bits;
      }
    } else if (stype >= 32 && stype <= 63) {  // LPC predictor order 1..32
      uint32_t order = static_cast<uint32_t>((stype & 31u) + 1u);
      if (order > block_size) return;
      for (uint32_t i = 0; i < order; ++i) {
        uint64_t raw = 0;
        if (!br.read_bits(static_cast<int>(sb_bps), raw)) return;
        ch_pcm[c][i] = sign_ext(raw, sb_bps);
      }
      uint64_t prec_raw = 0, shift_raw = 0;
      if (!br.read_bits(4, prec_raw) || !br.read_bits(5, shift_raw)) return;
      if (prec_raw == 15) return;  // invalid per FLAC spec
      int qlp_prec = static_cast<int>(prec_raw + 1);
      int qlp_shift = static_cast<int>(sign_ext(shift_raw, 5));
      if (qlp_shift < 0) return;  // negative shift is reserved in FLAC
      int64_t coeffs[32]{};
      for (uint32_t i = 0; i < order; ++i) {
        uint64_t cr = 0;
        if (!br.read_bits(qlp_prec, cr)) return;
        coeffs[i] = sign_ext(cr, static_cast<uint32_t>(qlp_prec));
      }
      uint64_t rmethod = 0, porder = 0;
      if (!br.read_bits(2, rmethod) || !br.read_bits(4, porder)) return;
      if (rmethod > 1) return;
      int pbits = (rmethod == 0) ? 4 : 5;
      uint32_t nparts = 1u << porder;
      uint32_t sample_idx = order;
      for (uint32_t p = 0; p < nparts; ++p) {
        uint64_t rp = 0;
        if (!br.read_bits(pbits, rp)) return;
        uint32_t p_samples = (p == 0) ? (block_size / nparts - order) : (block_size / nparts);
        bool escape = (rmethod == 0 && rp == 15) || (rmethod == 1 && rp == 31);
        uint64_t esc_bps = 0;
        if (escape && !br.read_bits(5, esc_bps)) return;
        for (uint32_t s = 0; s < p_samples && sample_idx < block_size; ++s, ++sample_idx) {
          int64_t res = 0;
          if (escape) {
            if (esc_bps > 0) {
              uint64_t raw = 0;
              if (!br.read_bits(static_cast<int>(esc_bps), raw)) return;
              res = sign_ext(raw, static_cast<uint32_t>(esc_bps));
            }
          } else {
            if (!br.read_rice(static_cast<int>(rp), res)) return;
          }
          int64_t sum = 0;
          const auto& x = ch_pcm[c];
          for (uint32_t k = 0; k < order; ++k) sum += coeffs[k] * x[sample_idx - 1 - k];
          ch_pcm[c][sample_idx] = (sum >> qlp_shift) + res;
        }
      }
      if (wasted_bits > 0) {
        for (auto& v : ch_pcm[c]) v <<= wasted_bits;
      }
    } else {
      return;
    }
  }
  // Decorrelate stereo side/mid channels.
  if (nch == 2) {
    if (ch_assign == 8) {
      for (uint32_t i = 0; i < block_size; ++i) ch_pcm[1][i] = ch_pcm[0][i] - ch_pcm[1][i];
    } else if (ch_assign == 9) {
      for (uint32_t i = 0; i < block_size; ++i) ch_pcm[0][i] = ch_pcm[0][i] + ch_pcm[1][i];
    } else if (ch_assign == 10) {
      for (uint32_t i = 0; i < block_size; ++i) {
        int64_t mid = ch_pcm[0][i];
        int64_t side = ch_pcm[1][i];
        mid = (mid << 1) | (side & 1);
        ch_pcm[0][i] = (mid + side) >> 1;
        ch_pcm[1][i] = (mid - side) >> 1;
      }
    }
  }
  double scale = static_cast<double>(1ULL << (stream_bps - 1));
  std::vector<float> norm(block_size);
  for (uint32_t i = 0; i < block_size; ++i) norm[i] = static_cast<float>(ch_pcm[0][i] / scale);
  compute_pcm_summary(norm, stream_sr, info);
}

void parse_flac(std::string_view b, MediaInfo& info) {
  info.format = "flac";
  info.mime_type = "audio/flac";
  add_codec(info, "flac");
  const auto* u = reinterpret_cast<const uint8_t*>(b.data());
  size_t off = 4;
  uint32_t sr = 0, ch = 0, bps = 0;
  while (off + 4 <= b.size()) {
    uint8_t hdr = u[off];
    bool is_last = (hdr & 0x80) != 0;
    uint8_t btype = hdr & 0x7F;
    uint32_t blen = rd_be24(u + off + 1);
    off += 4;
    if (off + blen > b.size()) break;
    if (btype == 0 && blen >= 18) {  // STREAMINFO
      sr = (static_cast<uint32_t>(u[off + 10]) << 12) |
           (static_cast<uint32_t>(u[off + 11]) << 4) |
           ((u[off + 12] >> 4) & 0x0F);
      ch = ((u[off + 12] >> 1) & 0x07) + 1;
      bps = (((u[off + 12] & 0x01) << 4) | ((u[off + 13] >> 4) & 0x0F)) + 1;
      uint64_t total_samples = (static_cast<uint64_t>(u[off + 13] & 0x0F) << 32) | rd_be32(u + off + 14);
      if (sr > 0) {
        info.duration_sec = static_cast<double>(total_samples) / static_cast<double>(sr);
        add_meta(info, "AudioStream", std::to_string(sr) + " Hz, " + std::to_string(ch) + " ch, " + std::to_string(bps) + "-bit");
      }
      info.ok = true;
    } else if (btype == 4) {  // VORBIS_COMMENT
      parse_ogg_vorbis_comments(u + off, blen, info);
    }
    off += blen;
    if (is_last) break;
  }
  if (sr > 0 && off < b.size()) {
    decode_flac_first_frame(u + off, b.size() - off, sr, ch, bps, info);
  }
}

// ---- HLS (.m3u8) ----
void parse_hls(std::string_view b, MediaInfo& info) {
  info.format = "hls";
  info.mime_type = "application/vnd.apple.mpegurl";
  double total_dur = 0.0;
  std::istringstream iss{std::string(b)};
  std::string line;
  while (std::getline(iss, line)) {
    if (!line.empty() && line.back() == '\r') line.pop_back();
    if (line.starts_with("#EXTINF:")) {
      total_dur += std::strtod(line.c_str() + 8, nullptr);
    } else if (line.starts_with("#EXT-X-STREAM-INF:")) {
      size_t rp = line.find("RESOLUTION=");
      if (rp != std::string::npos) {
        uint32_t rw = 0, rh = 0;
        if (std::sscanf(line.c_str() + rp + 11, "%ux%u", &rw, &rh) == 2) {
          info.width = std::max(info.width, rw);
          info.height = std::max(info.height, rh);
        }
      }
      size_t cp = line.find("CODECS=\"");
      if (cp != std::string::npos) {
        size_t ce = line.find('"', cp + 8);
        if (ce != std::string::npos) add_codec(info, line.substr(cp + 8, ce - cp - 8));
      }
    } else if (line.starts_with("#EXT-X-KEY:") || line.starts_with("#EXT-X-SESSION-KEY:")) {
      if (line.find("SAMPLE-AES-CTR") != std::string::npos) {
        info.drm_protected = true;
        info.encryption_scheme = "cenc";
      } else if (line.find("SAMPLE-AES") != std::string::npos) {
        info.drm_protected = true;
        std::string llc = lc_str(line);
        info.encryption_scheme = (llc.find("streamingkeydelivery") != std::string::npos ||
                                  llc.find("fairplay") != std::string::npos) ? "cbcs" : "sample-aes";
      } else if (line.find("METHOD=AES-128") != std::string::npos) {
        info.drm_protected = true;
        if (info.encryption_scheme.empty()) info.encryption_scheme = "aes-128";
      }
      detect_drm_uuid_str(line, info);
    } else if (line.starts_with("#EXT-X-MEDIA:") && line.find("TYPE=SUBTITLES") != std::string::npos) {
      size_t up = line.find("URI=\"");
      if (up != std::string::npos) {
        size_t ue = line.find('"', up + 5);
        if (ue != std::string::npos && info.subtitle_urls.size() < 32) {
          info.subtitle_urls.push_back(line.substr(up + 5, ue - up - 5));
        }
      }
      size_t lp = line.find("LANGUAGE=\"");
      if (lp != std::string::npos) {
        size_t le = line.find('"', lp + 10);
        if (le != std::string::npos) add_meta(info, "SubtitleLang", line.substr(lp + 10, le - lp - 10));
      }
    }
  }
  info.duration_sec = total_dur;
  info.ok = true;
}

// ---- MPEG-DASH (.mpd) ----
void parse_dash(std::string_view b, MediaInfo& info) {
  info.format = "dash";
  info.mime_type = "application/dash+xml";
  size_t pos = 0;
  while ((pos = b.find("codecs=\"", pos)) != std::string_view::npos) {
    pos += 8;
    size_t e = b.find('"', pos);
    if (e != std::string_view::npos) { add_codec(info, b.substr(pos, e - pos)); pos = e + 1; }
  }
  pos = 0;
  while ((pos = b.find("width=\"", pos)) != std::string_view::npos) {
    uint32_t v = static_cast<uint32_t>(std::strtoul(std::string(b.substr(pos + 7, 10)).c_str(), nullptr, 10));
    if (v > info.width && v < 16384) info.width = v;
    pos += 7;
  }
  pos = 0;
  while ((pos = b.find("height=\"", pos)) != std::string_view::npos) {
    uint32_t v = static_cast<uint32_t>(std::strtoul(std::string(b.substr(pos + 8, 10)).c_str(), nullptr, 10));
    if (v > info.height && v < 16384) info.height = v;
    pos += 8;
  }
  // Extract subtitle <BaseURL> inside text/vtt or application/ttml+xml AdaptationSets.
  pos = 0;
  while ((pos = b.find("<AdaptationSet", pos)) != std::string_view::npos) {
    size_t end_as = b.find("</AdaptationSet>", pos);
    if (end_as == std::string_view::npos) break;
    std::string_view seg = b.substr(pos, end_as - pos);
    if (seg.find("text/vtt") != std::string_view::npos || seg.find("ttml") != std::string_view::npos ||
        seg.find("subtitles") != std::string_view::npos) {
      size_t bu = seg.find("<BaseURL>");
      if (bu != std::string_view::npos) {
        size_t be = seg.find("</BaseURL>", bu + 9);
        if (be != std::string_view::npos && info.subtitle_urls.size() < 32) {
          info.subtitle_urls.emplace_back(seg.substr(bu + 9, be - bu - 9));
        }
      }
    }
    pos = end_as + 16;
  }
  pos = 0;
  if (size_t dp = b.find("mediaPresentationDuration=\"P"); dp != std::string_view::npos) {
    size_t s = dp + 28;
    double secs = 0.0, num = 0.0;
    bool in_time = false;
    while (s < b.size() && b[s] != '"') {
      if (b[s] == 'T') { in_time = true; num = 0.0; ++s; continue; }
      if (std::isdigit(static_cast<unsigned char>(b[s])) || b[s] == '.') {
        char* ep = nullptr;
        num = std::strtod(std::string(b.substr(s, 16)).c_str(), &ep);
        while (s < b.size() && (std::isdigit(static_cast<unsigned char>(b[s])) || b[s] == '.')) ++s;
      } else {
        if (!in_time && b[s] == 'D') secs += num * 86400.0;
        else if (in_time && b[s] == 'H') secs += num * 3600.0;
        else if (in_time && b[s] == 'M') secs += num * 60.0;
        else if (in_time && b[s] == 'S') secs += num;
        num = 0.0;
        ++s;
      }
    }
    if (secs > 0.0) info.duration_sec = secs;
  }
  while ((pos = b.find("<ContentProtection", pos)) != std::string_view::npos) {
    size_t gt = b.find('>', pos);
    if (gt == std::string_view::npos) break;
    std::string_view tag = b.substr(pos, gt - pos);
    info.drm_protected = true;
    if (tag.find("mp4protection") != std::string::npos || tag.find("value=\"") != std::string::npos) {
      if (tag.find("cbcs") != std::string::npos) info.encryption_scheme = "cbcs";
      else if (tag.find("cens") != std::string::npos) info.encryption_scheme = "cens";
      else if (tag.find("cbc1") != std::string::npos) info.encryption_scheme = "cbc1";
      else if (tag.find("cenc") != std::string::npos && info.encryption_scheme.empty()) info.encryption_scheme = "cenc";
    }
    if (size_t kp = tag.find("default_KID=\""); kp != std::string_view::npos) {
      size_t ke = tag.find('"', kp + 13);
      if (ke != std::string_view::npos) add_meta(info, "EncryptionKID", tag.substr(kp + 13, ke - kp - 13));
    }
    detect_drm_uuid_str(tag, info);
    pos = gt + 1;
  }
  info.ok = true;
}

bool try_ffprobe_fallback(std::string_view body, MediaInfo& info) {
  if (body.empty() || body.size() > 8u * 1024u * 1024u) return false;
  char tmpl[] = "/tmp/domscape_av_XXXXXX";
  int fd = ::mkstemp(tmpl);
  if (fd < 0) return false;
  ssize_t wr = ::write(fd, body.data(), body.size());
  ::close(fd);
  if (wr <= 0) { ::unlink(tmpl); return false; }

  int pfd[2];
  if (::pipe(pfd) != 0) { ::unlink(tmpl); return false; }
  pid_t pid = ::fork();
  if (pid == 0) {
    ::close(pfd[0]);
    ::dup2(pfd[1], STDOUT_FILENO);
    int devnull = ::open("/dev/null", O_WRONLY);
    if (devnull >= 0) { ::dup2(devnull, STDERR_FILENO); ::close(devnull); }
    ::close(pfd[1]);
    char* args[] = {
        const_cast<char*>("ffprobe"), const_cast<char*>("-v"), const_cast<char*>("error"),
        const_cast<char*>("-show_format"), const_cast<char*>("-show_streams"),
        const_cast<char*>("-of"), const_cast<char*>("default=noprint_wrappers=1"),
        tmpl, nullptr};
    ::execvp("ffprobe", args);
    ::_exit(127);
  }
  ::close(pfd[1]);
  std::string out;
  if (pid > 0) {
    auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(3000);
    char buf[4096];
    while (out.size() < 128 * 1024) {
      int rem = static_cast<int>(std::chrono::duration_cast<std::chrono::milliseconds>(
                                     deadline - std::chrono::steady_clock::now()).count());
      if (rem <= 0) { ::kill(pid, SIGKILL); break; }
      struct pollfd pf{pfd[0], POLLIN, 0};
      int pr = ::poll(&pf, 1, rem);
      if (pr <= 0) break;
      ssize_t rn = ::read(pfd[0], buf, sizeof(buf));
      if (rn <= 0) break;
      out.append(buf, static_cast<size_t>(rn));
    }
    int status = 0;
    ::waitpid(pid, &status, 0);
  }
  ::close(pfd[0]);
  ::unlink(tmpl);
  if (out.empty()) return false;
  std::istringstream iss(out);
  std::string line;
  while (std::getline(iss, line)) {
    if (line.starts_with("codec_name=")) add_codec(info, line.substr(11));
    else if (line.starts_with("duration=")) info.duration_sec = std::strtod(line.c_str() + 9, nullptr);
    else if (line.starts_with("width=")) info.width = static_cast<uint32_t>(std::atoi(line.c_str() + 6));
    else if (line.starts_with("height=")) info.height = static_cast<uint32_t>(std::atoi(line.c_str() + 7));
    else if (line.starts_with("bit_rate=")) info.bitrate_kbps = static_cast<uint32_t>(std::atol(line.c_str() + 9) / 1000);
  }
  info.ok = true;
  return true;
}

}  // namespace

bool AvDecoder::is_av_media(std::string_view content_type, std::string_view body) {
  std::string ct = lc_str(content_type);
  if (ct.starts_with("audio/") || ct.starts_with("video/") ||
      ct.find("mpegurl") != std::string::npos || ct.find("dash+xml") != std::string::npos) {
    return true;
  }
  if (body.size() >= 8 && body.substr(4, 4) == "ftyp") return true;
  if (body.size() >= 4 && body.substr(0, 4) == std::string_view("\x1A\x45\xDF\xA3", 4)) return true;
  if (body.size() >= 3 && body.substr(0, 3) == "ID3") return true;
  if (body.size() >= 4 && body.substr(0, 4) == "OggS") return true;
  if (body.size() >= 12 && body.substr(0, 4) == "RIFF" && body.substr(8, 4) == "WAVE") return true;
  if (body.size() >= 4 && body.substr(0, 4) == "fLaC") return true;
  if (body.starts_with("#EXTM3U")) return true;
  if (body.find("<MPD") != std::string_view::npos && body.find("urn:mpeg:dash") != std::string_view::npos) return true;
  return false;
}

MediaInfo AvDecoder::decode(std::string_view content_type,
                            std::string_view body,
                            std::string_view /*source_url*/) {
  MediaInfo info;
  info.bytes = body.size();
  std::string ct = lc_str(content_type);

  if (body.size() >= 8 && body.substr(4, 4) == "ftyp") {
    info.format = "mp4";
    info.mime_type = ct.empty() ? "video/mp4" : ct;
    bool sub_trak = false, wvtt = false;
    parse_mp4_boxes(reinterpret_cast<const uint8_t*>(body.data()), body.size(), body, info, sub_trak, wvtt);
  } else if (body.size() >= 4 && body.substr(0, 4) == std::string_view("\x1A\x45\xDF\xA3", 4)) {
    info.format = "webm";
    info.mime_type = "video/webm";
    uint64_t tc_scale = 1000000;
    double raw_dur = 0.0;
    parse_ebml(reinterpret_cast<const uint8_t*>(body.data()), body.size(), info, tc_scale, raw_dur);
    if (raw_dur > 0.0 && tc_scale > 0) {
      info.duration_sec = (raw_dur * static_cast<double>(tc_scale)) / 1e9;
    }
  } else if (body.size() >= 12 && body.substr(0, 4) == "RIFF" && body.substr(8, 4) == "WAVE") {
    parse_wav(body, info);
  } else if (body.size() >= 4 && body.substr(0, 4) == "OggS") {
    parse_ogg(body, info);
  } else if (body.size() >= 4 && body.substr(0, 4) == "fLaC") {
    parse_flac(body, info);
  } else if ((body.size() >= 3 && body.substr(0, 3) == "ID3") ||
             ct.starts_with("audio/mpeg") || ct.starts_with("audio/mp3") ||
             (body.size() >= 2 && static_cast<uint8_t>(body[0]) == 0xFF && (static_cast<uint8_t>(body[1]) & 0xE0) == 0xE0)) {
    parse_mp3(body, info);
  } else if (body.starts_with("#EXTM3U") || ct.find("mpegurl") != std::string::npos) {
    parse_hls(body, info);
  } else if (body.find("<MPD") != std::string_view::npos || ct.find("dash+xml") != std::string::npos) {
    parse_dash(body, info);
  }

  if (!info.ok && (ct.starts_with("audio/") || ct.starts_with("video/"))) {
    try_ffprobe_fallback(body, info);
  }
  return info;
}

}  // namespace aib
