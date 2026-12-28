#include "extract/media_inspector.hpp"

#include "core/security.hpp"
#include "extract/av_decoder.hpp"
#include "extract/native_ocr.hpp"

#include <zlib.h>

#include <algorithm>
#include <cctype>
#include <cstdio>
#include <cstdlib>
#include <sstream>

namespace aib {

namespace {

constexpr size_t kMaxMediaMetaInflate = 64 * 1024;

std::string to_lower_m(std::string_view s) {
  std::string out(s);
  std::transform(out.begin(), out.end(), out.begin(),
                 [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
  return out;
}

inline uint32_t read_be32(const unsigned char* p) {
  return (static_cast<uint32_t>(p[0]) << 24) | (static_cast<uint32_t>(p[1]) << 16) |
         (static_cast<uint32_t>(p[2]) << 8) | static_cast<uint32_t>(p[3]);
}

inline uint16_t read_be16(const unsigned char* p) {
  return static_cast<uint16_t>((static_cast<uint16_t>(p[0]) << 8) | p[1]);
}

inline uint16_t read_le16(const unsigned char* p) {
  return static_cast<uint16_t>(static_cast<uint16_t>(p[0]) | (static_cast<uint16_t>(p[1]) << 8));
}

inline uint32_t read_le24(const unsigned char* p) {
  return static_cast<uint32_t>(p[0]) | (static_cast<uint32_t>(p[1]) << 8) |
         (static_cast<uint32_t>(p[2]) << 16);
}

bool inflate_small(std::string_view src, std::string& dst, size_t max_out) {
  z_stream zs{};
  zs.next_in = reinterpret_cast<Bytef*>(const_cast<char*>(src.data()));
  zs.avail_in = static_cast<uInt>(std::min<size_t>(src.size(), UINT32_MAX));
  if (inflateInit(&zs) != Z_OK) return false;
  char buf[4096];
  dst.clear();
  int rc = Z_OK;
  while (rc == Z_OK) {
    zs.next_out = reinterpret_cast<Bytef*>(buf);
    zs.avail_out = sizeof(buf);
    rc = inflate(&zs, 0);
    size_t got = sizeof(buf) - zs.avail_out;
    if (got > 0) {
      if (dst.size() + got > max_out) { inflateEnd(&zs); return false; }
      dst.append(buf, got);
    }
  }
  inflateEnd(&zs);
  return rc == Z_STREAM_END || !dst.empty();
}

void push_sanitized_meta(MediaInfo& info, std::string_view key, std::string_view raw_val) {
  if (info.metadata.size() >= 32) return;
  std::string k = SecurityPolicy::sanitize_untrusted_text(key, true);
  std::string v = SecurityPolicy::sanitize_untrusted_text(raw_val, true);
  if (k.empty() || v.empty()) return;
  std::vector<std::string> reasons;
  int sc = SecurityPolicy::score_injection_text(v, /*is_hidden=*/true, &reasons);
  if (sc >= 35) {
    info.injection_warnings.push_back(
        "blocked prompt-injection in " + info.format + " metadata '" + k + "' (" +
        (reasons.empty() ? "suspicious" : reasons.front()) + ")");
    v = "[redacted: suspected prompt injection]";
  } else if (v.size() > 512) {
    v.resize(512);
    v += "...";
  }
  info.metadata.emplace_back(std::move(k), std::move(v));
}

bool is_png_sig(std::string_view b) {
  return b.size() >= 8 && b.substr(0, 8) == std::string_view("\x89PNG\r\n\x1a\n", 8);
}

bool is_jpeg_sig(std::string_view b) {
  return b.size() >= 3 && static_cast<unsigned char>(b[0]) == 0xFF &&
         static_cast<unsigned char>(b[1]) == 0xD8 &&
         static_cast<unsigned char>(b[2]) == 0xFF;
}

bool is_webp_sig(std::string_view b) {
  return b.size() >= 12 && b.substr(0, 4) == "RIFF" && b.substr(8, 4) == "WEBP";
}

bool is_gif_sig(std::string_view b) {
  return b.size() >= 6 && (b.substr(0, 6) == "GIF87a" || b.substr(0, 6) == "GIF89a");
}

bool is_svg_doc(std::string_view ct_lc, std::string_view b) {
  if (ct_lc.find("image/svg") != std::string::npos) return true;
  size_t p = 0;
  while (p < b.size() && std::isspace(static_cast<unsigned char>(b[p]))) ++p;
  std::string_view head = b.substr(p, std::min<size_t>(b.size() - p, 512));
  std::string h_lc = to_lower_m(head);
  return h_lc.starts_with("<svg") ||
         ((h_lc.starts_with("<?xml") || h_lc.starts_with("<!--")) &&
          h_lc.find("<svg") != std::string::npos);
}

void inspect_png(std::string_view b, MediaInfo& info) {
  info.format = "png";
  info.mime_type = "image/png";
  if (b.size() < 24) return;
  const auto* u = reinterpret_cast<const unsigned char*>(b.data());
  size_t off = 8;
  int chunks = 0;
  while (off + 8 <= b.size() && chunks++ < 256) {
    uint32_t len = read_be32(u + off);
    std::string_view type(b.data() + off + 4, 4);
    size_t data_off = off + 8;
    if (data_off + len > b.size()) break;
    std::string_view data = b.substr(data_off, len);
    if (type == "IHDR" && len >= 13) {
      info.width = read_be32(u + data_off);
      info.height = read_be32(u + data_off + 4);
      uint8_t ct = u[data_off + 9];
      switch (ct) {
        case 0: info.color_type = "grayscale"; break;
        case 2: info.color_type = "RGB"; break;
        case 3: info.color_type = "indexed"; break;
        case 4: info.color_type = "grayscale+alpha"; info.has_alpha = true; break;
        case 6: info.color_type = "RGBA"; info.has_alpha = true; break;
        default: info.color_type = "unknown"; break;
      }
      info.ok = (info.width > 0 && info.height > 0);
    } else if (type == "tEXt") {
      size_t nul = data.find('\0');
      if (nul != std::string_view::npos) {
        push_sanitized_meta(info, data.substr(0, nul), data.substr(nul + 1));
      }
    } else if (type == "zTXt") {
      size_t nul = data.find('\0');
      if (nul != std::string_view::npos && nul + 2 <= data.size() && data[nul + 1] == 0) {
        std::string inf;
        if (inflate_small(data.substr(nul + 2), inf, kMaxMediaMetaInflate)) {
          push_sanitized_meta(info, data.substr(0, nul), inf);
        }
      }
    } else if (type == "iTXt") {
      size_t nul = data.find('\0');
      if (nul != std::string_view::npos && nul + 3 <= data.size()) {
        bool compressed = (data[nul + 1] == 1);
        size_t p = nul + 3;
        size_t n2 = data.find('\0', p);
        if (n2 != std::string_view::npos) {
          size_t n3 = data.find('\0', n2 + 1);
          if (n3 != std::string_view::npos) {
            std::string_view val = data.substr(n3 + 1);
            if (compressed) {
              std::string inf;
              if (inflate_small(val, inf, kMaxMediaMetaInflate)) {
                push_sanitized_meta(info, data.substr(0, nul), inf);
              }
            } else {
              push_sanitized_meta(info, data.substr(0, nul), val);
            }
          }
        }
      }
    } else if (type == "IEND") {
      break;
    }
    size_t next = data_off + len + 4;
    if (next <= off) break;
    off = next;
  }
}

void inspect_jpeg(std::string_view b, MediaInfo& info) {
  info.format = "jpeg";
  info.mime_type = "image/jpeg";
  const auto* u = reinterpret_cast<const unsigned char*>(b.data());
  size_t off = 2;
  int markers = 0;
  while (off + 4 <= b.size() && markers++ < 256) {
    if (u[off] != 0xFF) { ++off; continue; }
    while (off < b.size() && u[off] == 0xFF) ++off;
    if (off >= b.size()) break;
    uint8_t m = u[off++];
    if (m == 0xD9 || m == 0xDA) break;  // EOI / SOS
    if (m == 0x01 || (m >= 0xD0 && m <= 0xD7)) continue;
    if (off + 2 > b.size()) break;
    uint16_t len = read_be16(u + off);
    if (len < 2 || off + len > b.size()) break;
    if ((m == 0xC0 || m == 0xC1 || m == 0xC2) && len >= 8) {
      info.height = read_be16(u + off + 3);
      info.width = read_be16(u + off + 5);
      uint8_t comps = u[off + 7];
      info.color_type = (comps == 1) ? "grayscale" : (comps == 4 ? "CMYK" : "YCbCr");
      info.ok = (info.width > 0 && info.height > 0);
    } else if (m == 0xFE && len > 2) {
      push_sanitized_meta(info, "Comment", b.substr(off + 2, len - 2));
    }
    off += len;
  }
}

void inspect_webp(std::string_view b, MediaInfo& info) {
  info.format = "webp";
  info.mime_type = "image/webp";
  if (b.size() < 20) return;
  const auto* u = reinterpret_cast<const unsigned char*>(b.data());
  size_t off = 12;
  int chunks = 0;
  while (off + 8 <= b.size() && chunks++ < 64) {
    std::string_view cc = b.substr(off, 4);
    uint32_t sz = static_cast<uint32_t>(u[off + 4]) | (static_cast<uint32_t>(u[off + 5]) << 8) |
                  (static_cast<uint32_t>(u[off + 6]) << 16) | (static_cast<uint32_t>(u[off + 7]) << 24);
    size_t d = off + 8;
    if (d + sz > b.size()) break;
    if (cc == "VP8X" && sz >= 10) {
      uint8_t fl = u[d];
      info.has_alpha = (fl & 0x10) != 0;
      info.animated = (fl & 0x02) != 0;
      info.width = read_le24(u + d + 4) + 1;
      info.height = read_le24(u + d + 7) + 1;
      info.color_type = info.has_alpha ? "RGBA" : "RGB";
      info.ok = (info.width > 0 && info.height > 0);
    } else if (cc == "VP8L" && sz >= 5 && u[d] == 0x2F) {
      uint32_t bits = static_cast<uint32_t>(u[d + 1]) | (static_cast<uint32_t>(u[d + 2]) << 8) |
                      (static_cast<uint32_t>(u[d + 3]) << 16) | (static_cast<uint32_t>(u[d + 4]) << 24);
      info.width = (bits & 0x3FFFu) + 1u;
      info.height = ((bits >> 14) & 0x3FFFu) + 1u;
      info.has_alpha = ((bits >> 28) & 1u) != 0;
      info.color_type = info.has_alpha ? "RGBA" : "RGB";
      info.ok = true;
    } else if (cc == "VP8 " && sz >= 10 && u[d + 3] == 0x9D && u[d + 4] == 0x01 && u[d + 5] == 0x2A) {
      info.width = read_le16(u + d + 6) & 0x3FFFu;
      info.height = read_le16(u + d + 8) & 0x3FFFu;
      info.color_type = "YCbCr";
      info.ok = (info.width > 0 && info.height > 0);
    }
    size_t next = d + sz + (sz & 1u);
    if (next <= off) break;
    off = next;
  }
}

void inspect_gif(std::string_view b, MediaInfo& info) {
  info.format = "gif";
  info.mime_type = "image/gif";
  if (b.size() < 13) return;
  const auto* u = reinterpret_cast<const unsigned char*>(b.data());
  info.width = read_le16(u + 6);
  info.height = read_le16(u + 8);
  info.color_type = "indexed";
  info.ok = (info.width > 0 && info.height > 0);

  uint8_t packed = u[10];
  size_t off = 13;
  if (packed & 0x80) {
    size_t gct = 3u * (1u << ((packed & 0x07u) + 1u));
    off += gct;
  }
  uint32_t frames = 0;
  int blocks = 0;
  while (off < b.size() && blocks++ < 2048) {
    uint8_t intro = u[off++];
    if (intro == 0x3B) break;  // Trailer
    if (intro == 0x2C) {  // Image Descriptor
      if (off + 9 > b.size()) break;
      uint8_t lp = u[off + 8];
      off += 9;
      if (lp & 0x80) off += 3u * (1u << ((lp & 0x07u) + 1u));
      if (off >= b.size()) break;
      ++off;  // LZW minimum code size
      while (off < b.size()) {
        uint8_t sub = u[off++];
        if (sub == 0) break;
        off += sub;
      }
      ++frames;
    } else if (intro == 0x21) {  // Extension
      if (off >= b.size()) break;
      uint8_t label = u[off++];
      std::string comment;
      while (off < b.size()) {
        uint8_t sub = u[off++];
        if (sub == 0) break;
        if (off + sub > b.size()) { off = b.size(); break; }
        if (label == 0xFE && comment.size() < 1024) {
          comment.append(b.data() + off, sub);
        }
        off += sub;
      }
      if (!comment.empty()) push_sanitized_meta(info, "Comment", comment);
    } else {
      break;
    }
  }
  info.frames = frames > 0 ? frames : 1;
  info.animated = (info.frames > 1);
}

std::string decode_svg_entities(std::string_view s) {
  std::string out;
  out.reserve(s.size());
  for (size_t i = 0; i < s.size(); ++i) {
    if (s[i] == '&') {
      size_t semi = s.find(';', i + 1);
      if (semi != std::string_view::npos && semi - i <= 10) {
        std::string_view ent = s.substr(i + 1, semi - i - 1);
        if (ent == "amp") { out.push_back('&'); i = semi; continue; }
        if (ent == "lt") { out.push_back('<'); i = semi; continue; }
        if (ent == "gt") { out.push_back('>'); i = semi; continue; }
        if (ent == "quot") { out.push_back('"'); i = semi; continue; }
        if (ent == "apos" || ent == "#39") { out.push_back('\''); i = semi; continue; }
      }
    }
    out.push_back(s[i]);
  }
  return out;
}

std::string extract_svg_attr(std::string_view tag_attrs, std::string_view attr_name) {
  std::string needle = std::string(attr_name) + "=";
  std::string low = to_lower_m(tag_attrs);
  size_t p = low.find(to_lower_m(needle));
  while (p != std::string::npos) {
    if (p == 0 || std::isspace(static_cast<unsigned char>(low[p - 1]))) {
      size_t v = p + needle.size();
      if (v < tag_attrs.size() && (tag_attrs[v] == '"' || tag_attrs[v] == '\'')) {
        char q = tag_attrs[v++];
        size_t e = tag_attrs.find(q, v);
        if (e != std::string_view::npos) return std::string(tag_attrs.substr(v, e - v));
      }
    }
    p = low.find(to_lower_m(needle), p + 1);
  }
  return {};
}

bool svg_attrs_hidden(std::string_view attrs) {
  std::string low = to_lower_m(attrs);
  return low.find("display:none") != std::string::npos ||
         low.find("display: none") != std::string::npos ||
         low.find("display=\"none\"") != std::string::npos ||
         low.find("visibility:hidden") != std::string::npos ||
         low.find("visibility=\"hidden\"") != std::string::npos ||
         low.find("opacity:0") != std::string::npos ||
         low.find("opacity=\"0\"") != std::string::npos ||
         low.find("font-size:0") != std::string::npos ||
         low.find("font-size=\"0\"") != std::string::npos;
}

void inspect_svg(std::string_view b, MediaInfo& info) {
  info.format = "svg";
  info.mime_type = "image/svg+xml";
  info.color_type = "vector";
  info.ok = true;

  std::string low = to_lower_m(b);
  size_t svg_pos = low.find("<svg");
  if (svg_pos != std::string::npos) {
    size_t gt = b.find('>', svg_pos);
    if (gt != std::string::npos) {
      std::string_view attrs = b.substr(svg_pos + 4, gt - (svg_pos + 4));
      std::string w = extract_svg_attr(attrs, "width");
      std::string h = extract_svg_attr(attrs, "height");
      if (!w.empty()) info.width = static_cast<uint32_t>(std::max(0, std::atoi(w.c_str())));
      if (!h.empty()) info.height = static_cast<uint32_t>(std::max(0, std::atoi(h.c_str())));
      if (info.width == 0 || info.height == 0) {
        std::string vb = extract_svg_attr(attrs, "viewBox");
        if (!vb.empty()) {
          std::istringstream iss(vb);
          double x0 = 0, y0 = 0, vw = 0, vh = 0;
          if (iss >> x0 >> y0 >> vw >> vh) {
            if (info.width == 0 && vw > 0) info.width = static_cast<uint32_t>(vw);
            if (info.height == 0 && vh > 0) info.height = static_cast<uint32_t>(vh);
          }
        }
      }
    }
  }

  // Extract <title>, <desc>, <text> semantic content with Fort Knox hidden-text scanning
  std::vector<std::string> texts;
  static constexpr std::string_view kTags[] = {"title", "desc", "text"};
  for (std::string_view tag : kTags) {
    std::string open = "<" + std::string(tag);
    std::string close = "</" + std::string(tag) + ">";
    size_t pos = 0;
    int count = 0;
    while (count < 128 && (pos = low.find(open, pos)) != std::string::npos) {
      size_t after = pos + open.size();
      if (after >= b.size() || (!std::isspace(static_cast<unsigned char>(b[after])) && b[after] != '>')) {
        pos = after;
        continue;
      }
      size_t gt = b.find('>', after);
      if (gt == std::string::npos) break;
      if (gt > after && b[gt - 1] == '/') { pos = gt + 1; continue; }
      size_t cl = low.find(close, gt + 1);
      if (cl == std::string::npos) break;
      std::string_view attrs = b.substr(after, gt - after);
      std::string_view inner_raw = b.substr(gt + 1, cl - (gt + 1));
      pos = cl + close.size();
      ++count;

      // Strip nested XML tags (<tspan>, etc.)
      std::string stripped;
      stripped.reserve(inner_raw.size());
      bool in_tag = false;
      for (char c : inner_raw) {
        if (c == '<') in_tag = true;
        else if (c == '>') in_tag = false;
        else if (!in_tag) stripped.push_back(c);
      }
      std::string clean = SecurityPolicy::sanitize_untrusted_text(decode_svg_entities(stripped), true);
      if (clean.empty()) continue;

      if (svg_attrs_hidden(attrs)) {
        std::vector<std::string> reasons;
        int sc = SecurityPolicy::score_injection_text(clean, /*is_hidden=*/true, &reasons);
        if (sc >= 35) {
          info.injection_warnings.push_back(
              "blocked hidden SVG <" + std::string(tag) + "> prompt-injection (" +
              (reasons.empty() ? "suspicious" : reasons.front()) + ")");
        }
        continue;
      }
      if (tag == "title") push_sanitized_meta(info, "Title", clean);
      else if (tag == "desc") push_sanitized_meta(info, "Description", clean);
      size_t red = 0;
      std::vector<std::string> sigs;
      int max_sc = 0;
      std::string q = SecurityPolicy::quarantine_text(clean, true, &red, &sigs, &max_sc);
      if (red > 0) {
        info.injection_warnings.push_back("redacted suspected prompt-injection in SVG <" + std::string(tag) + ">");
      }
      if (texts.size() < 64) texts.push_back(std::move(q));
    }
  }
  std::ostringstream oss;
  for (size_t i = 0; i < texts.size(); ++i) {
    if (i > 0) oss << "\n";
    oss << texts[i];
  }
  info.extracted_text = oss.str();
}

}  // namespace

bool MediaInspector::is_inspectable_media(std::string_view content_type, std::string_view body) {
  std::string ct_lc = to_lower_m(content_type);
  if (ct_lc.starts_with("image/png") || ct_lc.starts_with("image/jpeg") ||
      ct_lc.starts_with("image/jpg") || ct_lc.starts_with("image/webp") ||
      ct_lc.starts_with("image/gif") || ct_lc.find("image/svg") != std::string::npos) {
    return true;
  }
  return is_png_sig(body) || is_jpeg_sig(body) || is_webp_sig(body) ||
         is_gif_sig(body) || is_svg_doc(ct_lc, body) ||
         AvDecoder::is_av_media(content_type, body);
}

MediaInfo MediaInspector::inspect(std::string_view content_type,
                                  std::string_view body,
                                  std::string_view source_url) {
  MediaInfo info;
  info.bytes = body.size();
  std::string ct_lc = to_lower_m(content_type);
  if (is_png_sig(body)) {
    inspect_png(body, info);
    if (info.ok && static_cast<size_t>(info.width) * static_cast<size_t>(info.height) <= NativeOcr::kMaxPixels &&
        body.size() <= 4u * 1024u * 1024u) {
      GrayImage gi = NativeOcr::decode_png_to_gray(body);
      if (!gi.empty()) {
        OcrResult ocr = NativeOcr::recognize(gi);
        char sbuf[32];
        std::snprintf(sbuf, sizeof(sbuf), "%.1f", ocr.mean_brightness);
        info.metadata.emplace_back("Brightness", sbuf);
        std::snprintf(sbuf, sizeof(sbuf), "%.3f", ocr.edge_density);
        info.metadata.emplace_back("EdgeDensity", sbuf);
        if (ocr.h_rules + ocr.v_rules > 0) {
          info.metadata.emplace_back("GridRules", std::to_string(ocr.h_rules) + "h/" + std::to_string(ocr.v_rules) + "v");
        }
        if (ocr.ok && !ocr.text.empty()) {
          info.metadata.emplace_back("TextLines", std::to_string(ocr.lines.size()));
          char cbuf[24];
          std::snprintf(cbuf, sizeof(cbuf), "%.2f", ocr.mean_confidence);
          info.metadata.emplace_back("OcrConfidence", cbuf);
          info.metadata.emplace_back("OcrMode", ocr.neural_used ? "crnn_ctc" : (ocr.cursive_mode ? "cursive" : (ocr.adaptive_threshold ? "enhanced" : "print")));
          std::string clean = SecurityPolicy::sanitize_untrusted_text(ocr.text, false);
          size_t red = 0;
          std::vector<std::string> sigs;
          int max_sc = 0;
          std::string q = SecurityPolicy::quarantine_text(clean, true, &red, &sigs, &max_sc);
          if (red > 0) info.injection_warnings.push_back("redacted suspected prompt-injection in PNG OCR text");
          info.extracted_text = std::move(q);
          info.ocr_used = true;
        }
      }
    }
  } else if (is_jpeg_sig(body)) {
    inspect_jpeg(body, info);
    if (info.ok && static_cast<size_t>(info.width) * static_cast<size_t>(info.height) <= NativeOcr::kMaxPixels &&
        body.size() <= 4u * 1024u * 1024u) {
      GrayImage gi = NativeOcr::decode_jpeg_to_gray(body);
      if (!gi.empty()) {
        OcrResult ocr = NativeOcr::recognize(gi);
        char sbuf[32];
        std::snprintf(sbuf, sizeof(sbuf), "%.1f", ocr.mean_brightness);
        info.metadata.emplace_back("Brightness", sbuf);
        std::snprintf(sbuf, sizeof(sbuf), "%.3f", ocr.edge_density);
        info.metadata.emplace_back("EdgeDensity", sbuf);
        if (ocr.h_rules + ocr.v_rules > 0) {
          info.metadata.emplace_back("GridRules", std::to_string(ocr.h_rules) + "h/" + std::to_string(ocr.v_rules) + "v");
        }
        if (ocr.ok && !ocr.text.empty()) {
          info.metadata.emplace_back("TextLines", std::to_string(ocr.lines.size()));
          char cbuf[24];
          std::snprintf(cbuf, sizeof(cbuf), "%.2f", ocr.mean_confidence);
          info.metadata.emplace_back("OcrConfidence", cbuf);
          info.metadata.emplace_back("OcrMode", ocr.neural_used ? "crnn_ctc" : (ocr.cursive_mode ? "cursive" : (ocr.adaptive_threshold ? "enhanced" : "print")));
          std::string clean = SecurityPolicy::sanitize_untrusted_text(ocr.text, false);
          size_t red = 0;
          std::vector<std::string> sigs;
          int max_sc = 0;
          std::string q = SecurityPolicy::quarantine_text(clean, true, &red, &sigs, &max_sc);
          if (red > 0) info.injection_warnings.push_back("redacted suspected prompt-injection in JPEG OCR text");
          info.extracted_text = std::move(q);
          info.ocr_used = true;
        }
      }
    }
  } else if (is_webp_sig(body)) {
    inspect_webp(body, info);
  } else if (is_gif_sig(body)) {
    inspect_gif(body, info);
  } else if (is_svg_doc(ct_lc, body)) {
    inspect_svg(body, info);
  } else if (AvDecoder::is_av_media(content_type, body)) {
    return AvDecoder::decode(content_type, body, source_url);
  }
  return info;
}

std::string MediaInfo::to_markdown(std::string_view source_url) const {
  std::ostringstream out;
  out << "# Media (" << (format.empty() ? "unknown" : format) << ")";
  if (width > 0 && height > 0) out << " " << width << "x" << height;
  out << "\n\n";
  out << "- **Format:** " << format << " (`" << mime_type << "`)\n";
  out << "- **Dimensions:** " << width << " x " << height << " px\n";
  out << "- **Bytes:** " << bytes << "\n";
  if (!color_type.empty()) out << "- **Color:** " << color_type << (has_alpha ? " (alpha)" : "") << "\n";
  if (duration_sec > 0.0) out << "- **Duration:** " << duration_sec << " s\n";
  if (bitrate_kbps > 0) out << "- **Bitrate:** " << bitrate_kbps << " kbps\n";
  if (!codecs.empty()) {
    out << "- **Codecs:** ";
    for (size_t i = 0; i < codecs.size(); ++i) { if (i > 0) out << ", "; out << codecs[i]; }
    out << "\n";
  }
  if (!pcm_summary.empty()) out << "- **PCM Signal:** " << pcm_summary << "\n";
  if (drm_protected) {
    out << "- **DRM Protected:** yes";
    if (!encryption_scheme.empty()) out << " (`" << encryption_scheme << "`)";
    if (!drm_systems.empty()) {
      out << " — ";
      for (size_t i = 0; i < drm_systems.size(); ++i) { if (i > 0) out << ", "; out << drm_systems[i]; }
    }
    out << " (DRM-protected stream detected; encrypted samples are not decrypted)\n";
  }
  if (ocr_used) out << "- **OCR:** native_ocr\n";
  if (frames > 1 || animated) out << "- **Frames:** " << frames << " (animated)\n";
  if (!source_url.empty()) out << "- **Source:** " << source_url << "\n";
  if (!subtitle_urls.empty()) {
    out << "\n## Subtitle Tracks\n";
    for (const auto& su : subtitle_urls) out << "- " << su << "\n";
  }
  if (!metadata.empty()) {
    out << "\n## Metadata\n";
    for (const auto& [k, v] : metadata) out << "- **" << k << ":** " << v << "\n";
  }
  if (!extracted_text.empty()) {
    out << "\n## Extracted Text\n" << extracted_text << "\n";
  }
  if (!injection_warnings.empty()) {
    out << "\n## Security Warnings\n";
    for (const auto& w : injection_warnings) out << "- " << w << "\n";
  }
  return out.str();
}

Json MediaInfo::to_json(std::string_view source_url) const {
  Json meta_j = Json::object();
  for (const auto& [k, v] : metadata) meta_j.set(k, v);
  Json warn_j = Json::array();
  for (const auto& w : injection_warnings) warn_j.push_back(w);
  Json codecs_j = Json::array();
  for (const auto& c : codecs) codecs_j.push_back(c);
  Json subs_j = Json::array();
  for (const auto& su : subtitle_urls) subs_j.push_back(su);
  Json drm_j = Json::array();
  for (const auto& ds : drm_systems) drm_j.push_back(ds);
  return Json::object({
      {"ok", ok},
      {"format", format},
      {"mime_type", mime_type},
      {"width", static_cast<int64_t>(width)},
      {"height", static_cast<int64_t>(height)},
      {"bytes", static_cast<int64_t>(bytes)},
      {"color_type", color_type},
      {"frames", static_cast<int64_t>(frames)},
      {"animated", animated},
      {"has_alpha", has_alpha},
      {"duration_sec", duration_sec},
      {"bitrate_kbps", static_cast<int64_t>(bitrate_kbps)},
      {"codecs", std::move(codecs_j)},
      {"subtitle_urls", std::move(subs_j)},
      {"pcm_summary", pcm_summary},
      {"ocr_used", ocr_used},
      {"drm_protected", drm_protected},
      {"drm_systems", std::move(drm_j)},
      {"encryption_scheme", encryption_scheme},
      {"source_url", std::string(source_url)},
      {"metadata", std::move(meta_j)},
      {"extracted_text", extracted_text},
      {"injection_warnings", std::move(warn_j)},
  });
}

}  // namespace aib
