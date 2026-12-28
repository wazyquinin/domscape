#include "engine/style_engine.hpp"

#include "core/security.hpp"
#include "visual/font_engine.hpp"

#include <algorithm>
#include <cctype>
#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <utility>

namespace aib {

namespace {

std::string to_lower_copy(std::string_view s) {
  std::string out(s);
  std::transform(out.begin(), out.end(), out.begin(),
                 [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
  return out;
}

std::string_view trim_sv(std::string_view s) {
  while (!s.empty() && std::isspace(static_cast<unsigned char>(s.front()))) s.remove_prefix(1);
  while (!s.empty() && std::isspace(static_cast<unsigned char>(s.back()))) s.remove_suffix(1);
  return s;
}

std::string strip_css_comments(std::string_view css) {
  std::string out;
  out.reserve(css.size());
  size_t i = 0;
  while (i < css.size()) {
    if (i + 1 < css.size() && css[i] == '/' && css[i + 1] == '*') {
      size_t end = css.find("*/", i + 2);
      if (end == std::string_view::npos) break;
      i = end + 2;
    } else {
      out.push_back(css[i++]);
    }
  }
  return out;
}

bool is_inline_default(std::string_view tag) {
  return tag == "span" || tag == "a" || tag == "b" || tag == "i" || tag == "em" ||
         tag == "strong" || tag == "small" || tag == "code" || tag == "label" ||
         tag == "button" || tag == "input" || tag == "select" || tag == "textarea";
}

bool is_zero_dim(std::string_view v) {
  return v == "0" || v == "0px" || v == "0%" || v == "0vw" || v == "0vh";
}

bool is_full_dim(std::string_view v) {
  return v == "100vw" || v == "100vh" || v == "100%" || v == "100dvh" || v == "100svh";
}

double parse_css_px_value(std::string_view s) {
  s = trim_sv(s);
  char* end = nullptr;
  std::string tmp(s);
  double v = std::strtod(tmp.c_str(), &end);
  if (!end || end == tmp.c_str()) return -1.0;
  std::string unit = to_lower_copy(trim_sv(end));
  if (unit == "em" || unit == "rem") return v * 16.0;
  return v;  // px or unitless
}

bool parse_css_px_signed(std::string_view s, double& out_px) {
  s = trim_sv(s);
  if (s.empty()) return false;
  char* end = nullptr;
  std::string tmp(s);
  double v = std::strtod(tmp.c_str(), &end);
  if (!end || end == tmp.c_str()) return false;
  std::string unit = to_lower_copy(trim_sv(end));
  if (unit == "em" || unit == "rem") v *= 16.0;
  else if (unit == "pt") v *= (4.0 / 3.0);
  else if (unit == "vw") v *= 12.8;
  else if (unit == "vh") v *= 9.0;
  else if (!unit.empty() && unit != "px") return false;
  out_px = v;
  return true;
}

std::string format_hex_rgb(uint32_t rgb) {
  static constexpr char kHex[] = "0123456789abcdef";
  std::string out(7, '#');
  out[1] = kHex[(rgb >> 20) & 0xF];
  out[2] = kHex[(rgb >> 16) & 0xF];
  out[3] = kHex[(rgb >> 12) & 0xF];
  out[4] = kHex[(rgb >> 8) & 0xF];
  out[5] = kHex[(rgb >> 4) & 0xF];
  out[6] = kHex[rgb & 0xF];
  return out;
}

int hex_nibble(char c) {
  if (c >= '0' && c <= '9') return c - '0';
  if (c >= 'a' && c <= 'f') return c - 'a' + 10;
  if (c >= 'A' && c <= 'F') return c - 'A' + 10;
  return -1;
}

bool parse_css_color(std::string_view raw, uint32_t& out_rgb, bool& out_transparent) {
  out_rgb = 0;
  out_transparent = false;
  std::string_view s = trim_sv(raw);
  if (s.empty()) return false;
  if (s == "transparent") {
    out_transparent = true;
    return true;
  }
  if (s == "white") { out_rgb = 0xFFFFFF; return true; }
  if (s == "black") { out_rgb = 0x000000; return true; }
  if (s == "whitesmoke") { out_rgb = 0xF5F5F5; return true; }
  if (s == "snow") { out_rgb = 0xFFFAFA; return true; }
  if (s == "ivory") { out_rgb = 0xFFFFF0; return true; }
  if (s == "ghostwhite") { out_rgb = 0xF8F8FF; return true; }
  if (s == "lightgray" || s == "lightgrey") { out_rgb = 0xD3D3D3; return true; }
  if (s == "gray" || s == "grey") { out_rgb = 0x808080; return true; }
  if (s == "red") { out_rgb = 0xFF0000; return true; }
  if (s == "green") { out_rgb = 0x008000; return true; }
  if (s == "blue") { out_rgb = 0x0000FF; return true; }
  if (s == "yellow") { out_rgb = 0xFFFF00; return true; }

  if (s.front() == '#') {
    std::string_view hex = s.substr(1);
    if (hex.size() == 3 || hex.size() == 4) {
      int r = hex_nibble(hex[0]);
      int g = hex_nibble(hex[1]);
      int b = hex_nibble(hex[2]);
      int a = (hex.size() == 4) ? hex_nibble(hex[3]) : 15;
      if (r < 0 || g < 0 || b < 0 || a < 0) return false;
      if (a == 0) { out_transparent = true; return true; }
      if (a < 15) return false;
      out_rgb = (static_cast<uint32_t>(r * 17) << 16) |
                (static_cast<uint32_t>(g * 17) << 8) |
                static_cast<uint32_t>(b * 17);
      return true;
    }
    if (hex.size() == 6 || hex.size() == 8) {
      uint32_t vals[4] = {0, 0, 0, 255};
      size_t pairs = hex.size() / 2;
      for (size_t i = 0; i < pairs; ++i) {
        int hi = hex_nibble(hex[i * 2]);
        int lo = hex_nibble(hex[i * 2 + 1]);
        if (hi < 0 || lo < 0) return false;
        vals[i] = static_cast<uint32_t>(hi * 16 + lo);
      }
      if (vals[3] <= 3) { out_transparent = true; return true; }
      if (vals[3] < 250) return false;
      out_rgb = (vals[0] << 16) | (vals[1] << 8) | vals[2];
      return true;
    }
    return false;
  }

  if (s.starts_with("rgb(") || s.starts_with("rgba(")) {
    size_t lp = s.find('(');
    size_t rp = s.rfind(')');
    if (lp == std::string_view::npos || rp == std::string_view::npos || rp <= lp + 1) return false;
    std::string inner(s.substr(lp + 1, rp - lp - 1));
    for (char& ch : inner) {
      if (ch == ',' || ch == '/') ch = ' ';
    }
    std::vector<double> nums;
    bool is_pct[4] = {};
    size_t p = 0;
    while (p < inner.size() && nums.size() < 4) {
      while (p < inner.size() && std::isspace(static_cast<unsigned char>(inner[p]))) ++p;
      if (p >= inner.size()) break;
      size_t st = p;
      while (p < inner.size() && !std::isspace(static_cast<unsigned char>(inner[p]))) ++p;
      std::string tok = inner.substr(st, p - st);
      if (!tok.empty() && tok.back() == '%') {
        is_pct[nums.size()] = true;
        tok.pop_back();
      }
      char* end = nullptr;
      double val = std::strtod(tok.c_str(), &end);
      if (!end || end == tok.c_str()) return false;
      nums.push_back(val);
    }
    if (nums.size() < 3) return false;
    if (nums.size() >= 4) {
      double alpha = is_pct[3] ? (nums[3] / 100.0) : nums[3];
      if (alpha <= 0.01) { out_transparent = true; return true; }
      if (alpha < 0.98) return false;
    }
    uint32_t rgb[3] = {};
    for (size_t i = 0; i < 3; ++i) {
      double v = is_pct[i] ? (nums[i] * 2.55) : nums[i];
      v = std::clamp(v, 0.0, 255.0);
      rgb[i] = static_cast<uint32_t>(v + 0.5);
    }
    out_rgb = (rgb[0] << 16) | (rgb[1] << 8) | rgb[2];
    return true;
  }
  return false;
}

bool colors_nearly_equal(uint32_t a, uint32_t b) {
  int ar = static_cast<int>((a >> 16) & 0xFF);
  int ag = static_cast<int>((a >> 8) & 0xFF);
  int ab = static_cast<int>(a & 0xFF);
  int br = static_cast<int>((b >> 16) & 0xFF);
  int bg = static_cast<int>((b >> 8) & 0xFF);
  int bb = static_cast<int>(b & 0xFF);
  return std::abs(ar - br) <= 8 && std::abs(ag - bg) <= 8 && std::abs(ab - bb) <= 8;
}

// True when the whole value is one linear-gradient(...), with no further layer or colour after it.
bool is_single_gradient(std::string_view val) {
  val = trim_sv(val);
  if (!val.starts_with("linear-gradient(")) return false;
  int depth = 0;
  for (size_t i = 0; i < val.size(); ++i) {
    if (val[i] == '(') ++depth;
    else if (val[i] == ')' && --depth == 0) return i + 1 == val.size();
  }
  return false;
}

bool extract_background_color_token(std::string_view val, uint32_t& out_rgb, bool& out_transparent) {
  if (val.find("url(") != std::string_view::npos ||
      val.find("gradient(") != std::string_view::npos ||
      val.find("var(") != std::string_view::npos) {
    return false;
  }
  if (parse_css_color(val, out_rgb, out_transparent)) return true;
  // Walk space-separated tokens outside parentheses for shorthand `background: #fff no-repeat`
  size_t i = 0;
  while (i < val.size()) {
    while (i < val.size() && std::isspace(static_cast<unsigned char>(val[i]))) ++i;
    size_t st = i;
    int paren = 0;
    while (i < val.size()) {
      if (val[i] == '(') ++paren;
      else if (val[i] == ')' && paren > 0) --paren;
      else if (std::isspace(static_cast<unsigned char>(val[i])) && paren == 0) break;
      ++i;
    }
    if (i > st && parse_css_color(val.substr(st, i - st), out_rgb, out_transparent)) return true;
  }
  return false;
}

bool is_clip_rect_hidden(std::string_view val) {
  size_t p = val.find("rect(");
  if (p == std::string_view::npos) return false;
  size_t rp = val.find(')', p + 5);
  if (rp == std::string_view::npos) return false;
  std::string inner(val.substr(p + 5, rp - (p + 5)));
  for (char& c : inner) {
    if (c == ',') c = ' ';
  }
  std::vector<double> vals;
  size_t i = 0;
  while (i < inner.size()) {
    while (i < inner.size() && std::isspace(static_cast<unsigned char>(inner[i]))) ++i;
    size_t st = i;
    while (i < inner.size() && !std::isspace(static_cast<unsigned char>(inner[i]))) ++i;
    if (i > st) {
      double px = 0.0;
      if (!parse_css_px_signed(inner.substr(st, i - st), px)) return false;
      vals.push_back(px);
    }
  }
  if (vals.size() != 4) return false;
  // rect(top, right, bottom, left) -> empty when bottom <= top or right <= left (allow <=1px sliver)
  return (vals[2] - vals[0] <= 1.0) || (vals[1] - vals[3] <= 1.0);
}

bool is_clip_path_hidden(std::string_view val) {
  std::string compact;
  compact.reserve(val.size());
  for (char c : val) {
    if (!std::isspace(static_cast<unsigned char>(c))) compact.push_back(c);
  }
  if (compact.find("inset(100%") != std::string::npos ||
      compact.find("inset(50%)") != std::string::npos ||
      compact.find("inset(50%0") != std::string::npos ||
      compact.find("inset(50%50%)") != std::string::npos ||
      compact.find("inset(50%0px") != std::string::npos ||
      compact.find("circle(0)") != std::string::npos ||
      compact.find("circle(0px") != std::string::npos ||
      compact.find("circle(0%") != std::string::npos ||
      compact.find("ellipse(0") != std::string::npos) {
    return true;
  }
  if (compact.starts_with("polygon(")) {
    size_t rp = compact.find(')');
    std::string_view pts = (rp == std::string::npos) ? std::string_view(compact).substr(8)
                                                     : std::string_view(compact).substr(8, rp - 8);
    if (pts == "00,00,00" || pts == "0px0px,0px0px,0px0px" ||
        pts == "00,00,00,00" || pts == "0px0px,0px0px,0px0px,0px0px") {
      return true;
    }
  }
  return false;
}

bool is_transform_hidden(std::string_view val) {
  size_t i = 0;
  while (i < val.size()) {
    size_t lp = val.find('(', i);
    if (lp == std::string_view::npos) break;
    size_t rp = val.find(')', lp + 1);
    if (rp == std::string_view::npos) break;
    size_t fn_end = lp;
    size_t fn_start = fn_end;
    while (fn_start > i && (std::isalnum(static_cast<unsigned char>(val[fn_start - 1])) ||
                            val[fn_start - 1] == '-')) {
      --fn_start;
    }
    std::string_view fn = val.substr(fn_start, fn_end - fn_start);
    std::string args(val.substr(lp + 1, rp - lp - 1));
    for (char& c : args) {
      if (c == ',') c = ' ';
    }
    if (fn == "scale" || fn == "scalex" || fn == "scaley" || fn == "scalez" || fn == "scale3d") {
      size_t p = 0;
      while (p < args.size()) {
        while (p < args.size() && std::isspace(static_cast<unsigned char>(args[p]))) ++p;
        size_t st = p;
        while (p < args.size() && !std::isspace(static_cast<unsigned char>(args[p]))) ++p;
        if (p > st) {
          std::string tok = args.substr(st, p - st);
          char* end = nullptr;
          double v = std::strtod(tok.c_str(), &end);
          if (end && end != tok.c_str() && std::abs(v) <= 0.001) return true;
        }
      }
    } else if (fn == "translate" || fn == "translatex" || fn == "translatey" || fn == "translate3d") {
      size_t p = 0;
      while (p < args.size()) {
        while (p < args.size() && std::isspace(static_cast<unsigned char>(args[p]))) ++p;
        size_t st = p;
        while (p < args.size() && !std::isspace(static_cast<unsigned char>(args[p]))) ++p;
        if (p > st) {
          double px = 0.0;
          if (parse_css_px_signed(std::string_view(args).substr(st, p - st), px) &&
              (px <= -999.0 || px >= 9999.0)) {
            return true;
          }
        }
      }
    }
    i = rp + 1;
  }
  return false;
}

// A length in a media query: a plain one, or a sum such as "calc(48rem - .02px)". Below 0: unknown.
double parse_media_length(std::string_view s) {
  s = trim_sv(s);
  if (!s.starts_with("calc(")) return parse_css_px_value(s);
  if (!s.ends_with(")")) return -1.0;
  std::string_view in = s.substr(5, s.size() - 6);
  double total = 0.0;
  double sign = 1.0;
  while (true) {
    // CSS requires spaces around + and - here, so "-1px" and "1e-2px" are not split.
    const size_t op = std::min(in.find(" + "), in.find(" - "));
    double px = 0.0;
    if (!parse_css_px_signed(in.substr(0, op), px)) return -1.0;
    total += sign * px;
    if (op == std::string_view::npos) return total;
    sign = in[op + 1] == '-' ? -1.0 : 1.0;
    in.remove_prefix(op + 3);
  }
}

// Evaluate whether a single media query branch (no top-level commas) applies to 1280x900 desktop.
bool eval_single_media_query(std::string_view q) {
  constexpr double kViewportW = 1280.0;
  std::string lc = to_lower_copy(trim_sv(q));
  if (lc.empty()) return true;

  bool negated = false;
  if (lc.starts_with("not ") || lc.starts_with("not(")) {
    negated = true;
    lc = std::string(trim_sv(std::string_view(lc).substr(3)));
  } else if (lc.starts_with("only ")) {
    lc = std::string(trim_sv(std::string_view(lc).substr(4)));
  }

  auto finish = [&](bool val) { return negated ? !val : val; };

  // Check media type (before first '(' or whitespace)
  {
    std::string_view sv(lc);
    size_t stop = 0;
    while (stop < sv.size() && (std::isalpha(static_cast<unsigned char>(sv[stop])) || sv[stop] == '-')) {
      ++stop;
    }
    std::string_view mtype = sv.substr(0, stop);
    if (mtype == "print" || mtype == "speech") return finish(false);
  }

  if (lc.find("prefers-reduced-motion: reduce") != std::string::npos ||
      lc.find("prefers-reduced-motion:reduce") != std::string::npos) {
    return finish(false);
  }

  auto cmp_op = [](double lhs, std::string_view op, double rhs) -> bool {
    if (op == "<") return lhs < rhs;
    if (op == "<=") return lhs <= rhs;
    if (op == ">") return lhs > rhs;
    if (op == ">=") return lhs >= rhs;
    if (op == "=") return lhs == rhs;
    return true;
  };

  auto eval_width_range = [&](std::string_view expr) -> bool {
    // Handles:
    //   "width < 768px", "width<=640px", "width >= 1400px"
    //   "768px <= width", "640px <= width <= 1024px"
    struct Tok {
      bool is_op = false;
      std::string text;
    };
    std::vector<Tok> toks;
    size_t i = 0;
    while (i < expr.size()) {
      while (i < expr.size() && std::isspace(static_cast<unsigned char>(expr[i]))) ++i;
      if (i >= expr.size()) break;
      if (expr[i] == '<' || expr[i] == '>' || expr[i] == '=') {
        std::string op(1, expr[i++]);
        if ((op == "<" || op == ">") && i < expr.size() && expr[i] == '=') {
          op.push_back(expr[i++]);
        }
        toks.push_back({true, std::move(op)});
      } else {
        size_t s = i;
        int par = 0;
        while (i < expr.size() &&
               (par > 0 || (!std::isspace(static_cast<unsigned char>(expr[i])) &&
                            expr[i] != '<' && expr[i] != '>' && expr[i] != '='))) {
          if (expr[i] == '(') ++par;
          else if (expr[i] == ')') --par;
          ++i;
        }
        toks.push_back({false, std::string(expr.substr(s, i - s))});
      }
    }
    if (toks.size() == 3 && toks[1].is_op) {
      if (toks[0].text == "width") {
        double rhs = parse_media_length(toks[2].text);
        return rhs < 0.0 ? true : cmp_op(kViewportW, toks[1].text, rhs);
      }
      if (toks[2].text == "width") {
        double lhs = parse_media_length(toks[0].text);
        return lhs < 0.0 ? true : cmp_op(lhs, toks[1].text, kViewportW);
      }
    } else if (toks.size() == 5 && toks[1].is_op && toks[3].is_op && toks[2].text == "width") {
      double lhs = parse_media_length(toks[0].text);
      double rhs = parse_media_length(toks[4].text);
      bool ok1 = lhs < 0.0 ? true : cmp_op(lhs, toks[1].text, kViewportW);
      bool ok2 = rhs < 0.0 ? true : cmp_op(kViewportW, toks[3].text, rhs);
      return ok1 && ok2;
    }
    return true;
  };

  // Evaluate each parenthesized media feature expression
  size_t pos = 0;
  while (pos < lc.size()) {
    size_t op = lc.find('(', pos);
    if (op == std::string::npos) break;
    int depth = 1;
    size_t k = op + 1;
    while (k < lc.size() && depth > 0) {
      if (lc[k] == '(') ++depth;
      else if (lc[k] == ')') --depth;
      if (depth > 0) ++k;
    }
    if (depth != 0) break;
    std::string_view feat = trim_sv(std::string_view(lc).substr(op + 1, k - op - 1));
    pos = k + 1;

    // Skip compound parenthesized groups like "((min-width: 768px) and ...)" by recursing only on inner parens
    if (feat.find('(') != std::string_view::npos && feat.find("calc(") == std::string_view::npos) continue;

    size_t col = feat.find(':');
    if (col != std::string_view::npos) {
      std::string_view fname = trim_sv(feat.substr(0, col));
      std::string_view fval = trim_sv(feat.substr(col + 1));
      if (fname == "min-width") {
        double px = parse_media_length(fval);
        if (px >= 0.0 && kViewportW < px) return finish(false);
      } else if (fname == "max-width") {
        double px = parse_media_length(fval);
        if (px >= 0.0 && kViewportW > px) return finish(false);
      }
    } else if (feat.find("width") != std::string_view::npos &&
               (feat.find('<') != std::string_view::npos ||
                feat.find('>') != std::string_view::npos ||
                feat.find('=') != std::string_view::npos)) {
      if (!eval_width_range(feat)) return finish(false);
    }
  }

  return finish(true);
}

// Evaluate whether an @media prelude applies to our virtual 1280x900 desktop agent viewport
bool media_matches_desktop(std::string_view prelude) {
  std::string_view sv = trim_sv(prelude);
  if (sv.size() >= 6 && to_lower_copy(sv.substr(0, 6)) == "@media") {
    sv = trim_sv(sv.substr(6));
  }
  if (sv.empty()) return true;

  // Comma-separated media query list: matches if ANY query matches (OR semantics!)
  int paren = 0;
  size_t start = 0;
  bool any_branch = false;
  for (size_t i = 0; i <= sv.size(); ++i) {
    if (i < sv.size()) {
      if (sv[i] == '(') ++paren;
      else if (sv[i] == ')' && paren > 0) --paren;
    }
    if (i == sv.size() || (sv[i] == ',' && paren == 0)) {
      std::string_view branch = trim_sv(sv.substr(start, i - start));
      start = i + 1;
      if (!branch.empty()) {
        any_branch = true;
        if (eval_single_media_query(branch)) return true;
      }
    }
  }
  return !any_branch;
}

void append_utf8_cp(std::string& out, uint32_t cp) {
  if (cp == 0 || cp > 0x10FFFF) return;
  if (cp < 0x80) {
    out.push_back(static_cast<char>(cp));
  } else if (cp < 0x800) {
    out.push_back(static_cast<char>(0xC0 | (cp >> 6)));
    out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
  } else if (cp < 0x10000) {
    out.push_back(static_cast<char>(0xE0 | (cp >> 12)));
    out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
    out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
  } else {
    out.push_back(static_cast<char>(0xF0 | (cp >> 18)));
    out.push_back(static_cast<char>(0x80 | ((cp >> 12) & 0x3F)));
    out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
    out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
  }
}

std::string unescape_css_token(std::string_view s) {
  if (s.find('\\') == std::string_view::npos) return std::string(s);
  auto hex_val = [](char c) -> int {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
  };
  std::string out;
  out.reserve(s.size());
  for (size_t i = 0; i < s.size(); ++i) {
    if (s[i] == '\\' && i + 1 < s.size()) {
      int hv = hex_val(s[i + 1]);
      if (hv >= 0) {
        uint32_t cp = 0;
        size_t j = i + 1;
        int digits = 0;
        while (j < s.size() && digits < 6) {
          int d = hex_val(s[j]);
          if (d < 0) break;
          cp = (cp << 4) | static_cast<uint32_t>(d);
          ++j;
          ++digits;
        }
        if (j < s.size() && (s[j] == ' ' || s[j] == '\t' || s[j] == '\n' || s[j] == '\r')) {
          if (s[j] == '\r' && j + 1 < s.size() && s[j + 1] == '\n') ++j;
          ++j;
        }
        append_utf8_cp(out, cp);
        i = j - 1;
      } else {
        ++i;
        out.push_back(s[i]);
      }
    } else {
      out.push_back(s[i]);
    }
  }
  return out;
}

bool is_static_dead_pseudo(std::string_view p) {
  return p == "before" || p == "after" || p == "first-line" || p == "first-letter" ||
         p == "selection" || p == "placeholder" || p == "hover" || p == "focus" ||
         p == "focus-visible" || p == "focus-within" || p == "active" || p == "visited" ||
         p == "target" || p == "popover-open" || p == "modal" || p == "fullscreen" ||
         p == "placeholder-shown" || p == "autofill";
}

// Returns true if selector contains a top-level (outside parentheses) pseudo-element or
// transient interactive pseudo-class that can never match in zero-pixel static evaluation.
bool selector_has_dead_top_level_pseudo(std::string_view sel) {
  int paren = 0, bracket = 0;
  char in_q = 0;
  for (size_t i = 0; i < sel.size(); ++i) {
    char c = sel[i];
    if (c == '\\' && i + 1 < sel.size()) { ++i; continue; }
    if (in_q) {
      if (c == in_q) in_q = 0;
      continue;
    }
    if (c == '"' || c == '\'') { in_q = c; continue; }
    if (c == '(') { ++paren; continue; }
    if (c == ')' && paren > 0) { --paren; continue; }
    if (c == '[') { ++bracket; continue; }
    if (c == ']' && bracket > 0) { --bracket; continue; }
    if (paren == 0 && bracket == 0 && c == ':') {
      if (i + 1 < sel.size() && sel[i + 1] == ':') return true;  // ::pseudo-element
      size_t start = i + 1;
      size_t j = start;
      while (j < sel.size() && (std::isalnum(static_cast<unsigned char>(sel[j])) || sel[j] == '-')) {
        ++j;
      }
      if (j > start && is_static_dead_pseudo(to_lower_copy(sel.substr(start, j - start)))) {
        return true;
      }
      i = j > 0 ? j - 1 : i;
    }
  }
  return false;
}

std::string_view rightmost_compound(std::string_view sel) {
  int paren = 0, bracket = 0;
  char in_q = 0;
  size_t last_sep = 0;
  bool found_sep = false;
  for (size_t i = 0; i < sel.size(); ++i) {
    char c = sel[i];
    if (c == '\\' && i + 1 < sel.size()) {
      // Skip full CSS hex escape + optional single trailing space (never treat as descendant combinator!)
      ++i;
      if (std::isxdigit(static_cast<unsigned char>(sel[i]))) {
        int digits = 0;
        while (i < sel.size() && digits < 6 && std::isxdigit(static_cast<unsigned char>(sel[i]))) {
          ++i;
          ++digits;
        }
        if (i < sel.size() && (sel[i] == ' ' || sel[i] == '\t')) ++i;
        --i;
      }
      continue;
    }
    if (in_q) {
      if (c == in_q) in_q = 0;
      continue;
    }
    if (c == '"' || c == '\'') { in_q = c; continue; }
    if (c == '(') { ++paren; continue; }
    if (c == ')' && paren > 0) { --paren; continue; }
    if (c == '[') { ++bracket; continue; }
    if (c == ']' && bracket > 0) { --bracket; continue; }
    if (paren == 0 && bracket == 0 &&
        (std::isspace(static_cast<unsigned char>(c)) || c == '>' || c == '+' || c == '~')) {
      last_sep = i + 1;
      found_sep = true;
    }
  }
  return trim_sv(found_sep ? sel.substr(last_sep) : sel);
}

struct BucketKey {
  enum class Kind { Universal, Id, Class, Tag, Attr };
  Kind kind = Kind::Universal;
  std::string key;
};

BucketKey extract_bucket_key(std::string_view sel) {
  std::string_view comp = rightmost_compound(sel);
  if (comp.empty()) return {};

  std::string found_id;
  std::string found_class;
  std::string found_tag;
  std::string found_attr;

  auto scan_ident = [&](size_t& idx) -> std::string_view {
    size_t start = idx;
    while (idx < comp.size()) {
      char c = comp[idx];
      if (c == '\\' && idx + 1 < comp.size()) {
        ++idx;
        if (std::isxdigit(static_cast<unsigned char>(comp[idx]))) {
          int digits = 0;
          while (idx < comp.size() && digits < 6 &&
                 std::isxdigit(static_cast<unsigned char>(comp[idx]))) {
            ++idx;
            ++digits;
          }
          if (idx < comp.size() && (comp[idx] == ' ' || comp[idx] == '\t')) ++idx;
        } else {
          ++idx;
        }
        continue;
      }
      if (c == '#' || c == '.' || c == '[' || c == ':') break;
      ++idx;
    }
    return comp.substr(start, idx - start);
  };

  size_t i = 0;
  if (comp[i] != '#' && comp[i] != '.' && comp[i] != '[' && comp[i] != ':') {
    std::string_view raw_tag = scan_ident(i);
    if (!raw_tag.empty() && raw_tag != "*") {
      found_tag = to_lower_copy(unescape_css_token(raw_tag));
    }
  }

  while (i < comp.size()) {
    char c = comp[i];
    if (c == '#') {
      ++i;
      std::string_view tok = scan_ident(i);
      if (!tok.empty() && found_id.empty()) found_id = unescape_css_token(tok);
    } else if (c == '.') {
      ++i;
      std::string_view tok = scan_ident(i);
      if (!tok.empty() && found_class.empty()) found_class = unescape_css_token(tok);
    } else if (c == '[') {
      size_t k = i + 1;
      char in_q = 0;
      while (k < comp.size()) {
        if (comp[k] == '\\' && k + 1 < comp.size()) { k += 2; continue; }
        if (in_q) {
          if (comp[k] == in_q) in_q = 0;
        } else {
          if (comp[k] == '"' || comp[k] == '\'') in_q = comp[k];
          else if (comp[k] == ']') break;
        }
        ++k;
      }
      if (k < comp.size() && found_attr.empty()) {
        std::string_view expr = trim_sv(comp.substr(i + 1, k - i - 1));
        size_t end_a = 0;
        while (end_a < expr.size() && expr[end_a] != '=' && expr[end_a] != '^' &&
               expr[end_a] != '$' && expr[end_a] != '*' && expr[end_a] != '~' &&
               expr[end_a] != '|' && !std::isspace(static_cast<unsigned char>(expr[end_a]))) {
          ++end_a;
        }
        if (end_a > 0) found_attr = to_lower_copy(expr.substr(0, end_a));
      }
      i = (k < comp.size()) ? (k + 1) : comp.size();
    } else if (c == ':') {
      ++i;
      while (i < comp.size() && comp[i] != '#' && comp[i] != '.' &&
             comp[i] != '[' && comp[i] != ':' && comp[i] != '(') {
        ++i;
      }
      if (i < comp.size() && comp[i] == '(') {
        int depth = 1;
        ++i;
        char in_q = 0;
        while (i < comp.size() && depth > 0) {
          if (comp[i] == '\\' && i + 1 < comp.size()) { i += 2; continue; }
          if (in_q) {
            if (comp[i] == in_q) in_q = 0;
          } else {
            if (comp[i] == '"' || comp[i] == '\'') in_q = comp[i];
            else if (comp[i] == '(') ++depth;
            else if (comp[i] == ')') --depth;
          }
          ++i;
        }
      }
    } else {
      ++i;
    }
  }

  if (!found_id.empty()) return {BucketKey::Kind::Id, std::move(found_id)};
  if (!found_class.empty()) return {BucketKey::Kind::Class, std::move(found_class)};
  if (!found_tag.empty()) return {BucketKey::Kind::Tag, std::move(found_tag)};
  if (!found_attr.empty()) return {BucketKey::Kind::Attr, std::move(found_attr)};
  return {BucketKey::Kind::Universal, {}};
}

std::vector<std::string_view> split_selector_list(std::string_view sel_list) {
  std::vector<std::string_view> out;
  size_t s = 0;
  int paren = 0, bracket = 0;
  char in_q = 0;
  for (size_t k = 0; k <= sel_list.size(); ++k) {
    if (k < sel_list.size()) {
      char c = sel_list[k];
      if (c == '\\' && k + 1 < sel_list.size()) { ++k; continue; }
      if (in_q) {
        if (c == in_q) in_q = 0;
      } else {
        if (c == '"' || c == '\'') in_q = c;
        else if (c == '(') ++paren;
        else if (c == ')' && paren > 0) --paren;
        else if (c == '[') ++bracket;
        else if (c == ']' && bracket > 0) --bracket;
      }
    }
    if (k == sel_list.size() || (sel_list[k] == ',' && paren == 0 && bracket == 0 && !in_q)) {
      std::string_view one = trim_sv(sel_list.substr(s, k - s));
      s = k + 1;
      if (!one.empty()) out.push_back(one);
    }
  }
  return out;
}

std::string combine_nested_selector(std::string_view parent, std::string_view child) {
  if (parent.empty()) return std::string(child);
  if (child.find('&') != std::string_view::npos) {
    std::string out;
    out.reserve(child.size() + parent.size());
    for (size_t i = 0; i < child.size(); ++i) {
      if (child[i] == '&') out += parent;
      else out.push_back(child[i]);
    }
    return out;
  }
  if (!child.empty() && (child.front() == '>' || child.front() == '+' || child.front() == '~')) {
    return std::string(parent) + " " + std::string(child);
  }
  return std::string(parent) + " " + std::string(child);
}

}  // namespace

void StyleEngine::clear() {
  rules_.clear();
  font_faces_.clear();
  scope_index_.clear();
  next_order_ = 0;
  std::unordered_map<uint32_t, ComputedStyle>().swap(cache_);
  hidden_cache_.clear();
  hidden_cache_.shrink_to_fit();
  ancestors_parent_ = 0;
  cached_dom_version_ = 0;
}

void StyleEngine::shrink_cache() {
  std::unordered_map<uint32_t, ComputedStyle>().swap(cache_);
  hidden_cache_.clear();
  hidden_cache_.shrink_to_fit();
}

void StyleEngine::shrink_to_fit() {
  for (auto& r : rules_) {
    r.selector.shrink_to_fit();
    r.decls.shrink_to_fit();
  }
  rules_.shrink_to_fit();
  for (auto& [scope, idx] : scope_index_) {
    for (auto& [k, v] : idx.by_id) v.shrink_to_fit();
    for (auto& [k, v] : idx.by_class) v.shrink_to_fit();
    for (auto& [k, v] : idx.by_tag) v.shrink_to_fit();
    for (auto& [k, v] : idx.by_attr) v.shrink_to_fit();
    idx.universal.shrink_to_fit();
  }
}

void StyleEngine::ensure_cache_version(const DomTree& dom) const {
  if (cached_dom_version_ != dom.version()) {
    cache_.clear();
    hidden_cache_.clear();
    ancestors_parent_ = 0;
    cached_dom_version_ = dom.version();
  }
}

StyleEngine::Specificity StyleEngine::calc_specificity(std::string_view sel) {
  Specificity sp;
  size_t i = 0;
  while (i < sel.size()) {
    char c = sel[i];
    if (c == '#') {
      ++sp.ids;
      ++i;
      while (i < sel.size() && (std::isalnum(static_cast<unsigned char>(sel[i])) ||
                                sel[i] == '-' || sel[i] == '_')) {
        ++i;
      }
    } else if (c == '.' || c == '[') {
      ++sp.classes;
      if (c == '[') {
        size_t close = sel.find(']', i + 1);
        i = close == std::string_view::npos ? sel.size() : close + 1;
      } else {
        ++i;
        while (i < sel.size() && (std::isalnum(static_cast<unsigned char>(sel[i])) ||
                                  sel[i] == '-' || sel[i] == '_')) {
          ++i;
        }
      }
    } else if (c == ':') {
      ++sp.classes;
      ++i;
      while (i < sel.size() && (std::isalnum(static_cast<unsigned char>(sel[i])) ||
                                sel[i] == '-')) {
        ++i;
      }
    } else if (std::isalpha(static_cast<unsigned char>(c))) {
      ++sp.tags;
      while (i < sel.size() && (std::isalnum(static_cast<unsigned char>(sel[i])) ||
                                sel[i] == '-')) {
        ++i;
      }
    } else {
      ++i;
    }
  }
  return sp;
}

std::vector<StyleEngine::Declaration> StyleEngine::parse_declarations(std::string_view body) {
  std::vector<Declaration> decls;
  size_t start = 0;
  while (start < body.size()) {
    size_t semi = body.find(';', start);
    std::string_view part =
        trim_sv(semi == std::string_view::npos ? body.substr(start) : body.substr(start, semi - start));
    start = semi == std::string_view::npos ? body.size() : semi + 1;
    if (part.find('{') != std::string_view::npos || part.find('}') != std::string_view::npos) {
      continue;
    }
    size_t colon = part.find(':');
    if (colon == std::string_view::npos) continue;
    std::string prop = to_lower_copy(trim_sv(part.substr(0, colon)));
    std::string_view raw_val = trim_sv(part.substr(colon + 1));
    std::string val = to_lower_copy(raw_val);
    if (prop.empty() || val.empty()) continue;

    // Only keep semantically relevant properties (zero layout/font/image bloat!)
    CssProp prop_id;
    bool store_val = true;
    std::string norm_val;
    bool has_norm = false;
    if (prop == "display") prop_id = CssProp::Display;
    else if (prop == "visibility") prop_id = CssProp::Visibility;
    else if (prop == "opacity") prop_id = CssProp::Opacity;
    else if (prop == "pointer-events") prop_id = CssProp::PointerEvents;
    else if (prop == "position") prop_id = CssProp::Position;
    else if (prop == "z-index") prop_id = CssProp::ZIndex;
    else if (prop == "inset") { prop_id = CssProp::Inset; store_val = false; }
    else if (prop == "top") prop_id = CssProp::Top;
    else if (prop == "left") prop_id = CssProp::Left;
    else if (prop == "right") prop_id = CssProp::Right;
    else if (prop == "bottom") prop_id = CssProp::Bottom;
    else if (prop == "width") prop_id = CssProp::Width;
    else if (prop == "height") prop_id = CssProp::Height;
    else if (prop == "max-width") prop_id = CssProp::MaxWidth;
    else if (prop == "max-height") prop_id = CssProp::MaxHeight;
    else if (prop == "min-width") prop_id = CssProp::MinWidth;
    else if (prop == "min-height") prop_id = CssProp::MinHeight;
    else if (prop == "margin") prop_id = CssProp::Margin;
    else if (prop == "margin-top") prop_id = CssProp::MarginTop;
    else if (prop == "margin-right") prop_id = CssProp::MarginRight;
    else if (prop == "margin-bottom") prop_id = CssProp::MarginBottom;
    else if (prop == "margin-left") prop_id = CssProp::MarginLeft;
    else if (prop == "padding") prop_id = CssProp::Padding;
    else if (prop == "padding-top") prop_id = CssProp::PaddingTop;
    else if (prop == "padding-right") prop_id = CssProp::PaddingRight;
    else if (prop == "padding-bottom") prop_id = CssProp::PaddingBottom;
    else if (prop == "padding-left") prop_id = CssProp::PaddingLeft;
    else if (prop == "flex-direction") prop_id = CssProp::FlexDirection;
    else if (prop == "gap" || prop == "row-gap" || prop == "column-gap") prop_id = CssProp::Gap;
    else if (prop == "grid-template-columns") prop_id = CssProp::GridTemplateColumns;
    else if (prop == "font-size") prop_id = CssProp::FontSize;
    else if (prop == "color") prop_id = CssProp::Color;
    else if (prop == "background-color" || prop == "background") prop_id = CssProp::BackgroundColor;
    else if (prop == "background-image") prop_id = CssProp::BackgroundImage;
    else if (prop == "border") prop_id = CssProp::Border;
    else if (prop == "border-width") prop_id = CssProp::BorderWidth;
    else if (prop == "border-color") prop_id = CssProp::BorderColor;
    else if (prop == "border-radius") prop_id = CssProp::BorderRadius;
    else if (prop == "box-shadow") prop_id = CssProp::BoxShadow;
    else if (prop == "font-weight") prop_id = CssProp::FontWeight;
    else if (prop == "font-family") prop_id = CssProp::FontFamily;
    else if (prop == "font-variation-settings") prop_id = CssProp::FontVariationSettings;
    else if (prop == "text-decoration" || prop == "text-decoration-line") prop_id = CssProp::TextDecoration;
    else if (prop == "overflow") prop_id = CssProp::Overflow;
    else if (prop == "clip") prop_id = CssProp::Clip;
    else if (prop == "clip-path") prop_id = CssProp::ClipPath;
    else if (prop == "text-indent") prop_id = CssProp::TextIndent;
    else if (prop == "transform") prop_id = CssProp::Transform;
    else continue;

    bool important = false;
    size_t imp_pos = val.find("!important");
    if (imp_pos != std::string::npos) {
      important = true;
      val = to_lower_copy(trim_sv(std::string_view(val).substr(0, imp_pos)));
    }
    if (val.empty()) continue;

    // Prune declarations that never affect visibility, stealth hiding, or viewport occlusion!
    if (prop_id == CssProp::Inset) {
      if (!is_zero_dim(val)) continue;
    } else if (prop_id == CssProp::Top || prop_id == CssProp::Left ||
               prop_id == CssProp::Right || prop_id == CssProp::Bottom) {
      double px = 0.0;
      if (is_zero_dim(val)) {
        norm_val = "0";
        has_norm = true;
      } else if (parse_css_px_signed(val, px)) {
        char buf[32];
        std::snprintf(buf, sizeof(buf), "%.1f", px);
        norm_val = buf;
        has_norm = true;
      } else {
        continue;
      }
    } else if (prop_id == CssProp::Width || prop_id == CssProp::Height) {
      double px = 0.0;
      if (val.ends_with('%')) {
        norm_val = val;
        has_norm = true;
      } else if (is_full_dim(val)) {
        norm_val = "F";
        has_norm = true;
      } else if (parse_css_px_signed(val, px) && px >= 0.0) {
        char buf[32];
        std::snprintf(buf, sizeof(buf), "%.1f", px);
        norm_val = buf;
        has_norm = true;
      } else {
        continue;
      }
    } else if (prop_id == CssProp::MaxWidth || prop_id == CssProp::MaxHeight ||
               prop_id == CssProp::MinWidth || prop_id == CssProp::MinHeight ||
               prop_id == CssProp::MarginTop || prop_id == CssProp::MarginRight ||
               prop_id == CssProp::MarginBottom || prop_id == CssProp::MarginLeft ||
               prop_id == CssProp::PaddingTop || prop_id == CssProp::PaddingRight ||
               prop_id == CssProp::PaddingBottom || prop_id == CssProp::PaddingLeft ||
               prop_id == CssProp::Gap) {
      double px = 0.0;
      if (parse_css_px_signed(val, px)) {
        char buf[32];
        std::snprintf(buf, sizeof(buf), "%.1f", px);
        norm_val = buf;
        has_norm = true;
      } else {
        continue;
      }
    } else if (prop_id == CssProp::Margin || prop_id == CssProp::Padding ||
               prop_id == CssProp::FlexDirection || prop_id == CssProp::GridTemplateColumns) {
      norm_val = val;
      has_norm = true;
    } else if (prop_id == CssProp::FontSize) {
      double px = 0.0;
      if (!parse_css_px_signed(val, px) || px < 0.0) continue;
      char buf[32];
      std::snprintf(buf, sizeof(buf), "%.2f", px);
      norm_val = buf;
      has_norm = true;
    } else if (prop_id == CssProp::Color) {
      uint32_t rgb = 0;
      bool transp = false;
      if (!parse_css_color(val, rgb, transp)) continue;
      norm_val = transp ? "t" : format_hex_rgb(rgb);
      has_norm = true;
    } else if (prop_id == CssProp::BackgroundColor || prop_id == CssProp::BackgroundImage) {
      if (val.find("radial-gradient(") != std::string::npos) {
        size_t lp = val.find("radial-gradient(") + 16;
        size_t rp = val.rfind(')');
        if (rp != std::string::npos && rp > lp) {
          std::string_view args = std::string_view(val).substr(lp, rp - lp);
          std::vector<std::string_view> parts;
          int par = 0;
          size_t ps = 0;
          for (size_t k = 0; k <= args.size(); ++k) {
            if (k < args.size()) {
              if (args[k] == '(') ++par;
              else if (args[k] == ')' && par > 0) --par;
            }
            if (k == args.size() || (args[k] == ',' && par == 0)) {
              std::string_view seg = trim_sv(args.substr(ps, k - ps));
              if (!seg.empty()) parts.push_back(seg);
              ps = k + 1;
            }
          }
          size_t c_start = 0;
          if (!parts.empty() && (parts[0].find("circle") != std::string_view::npos ||
                                 parts[0].find("ellipse") != std::string_view::npos ||
                                 parts[0].find(" at ") != std::string_view::npos)) {
            c_start = 1;
          }
          std::vector<uint32_t> stops;
          for (size_t k = c_start; k < parts.size(); ++k) {
            std::string_view tok = parts[k];
            size_t sp = tok.find(' ');
            if (tok.find("rgb") != 0 && sp != std::string_view::npos) tok = tok.substr(0, sp);
            uint32_t rgb = 0;
            bool tr = false;
            if (parse_css_color(tok, rgb, tr) && !tr) stops.push_back(rgb);
          }
          if (stops.size() >= 2) {
            norm_val = "r:" + format_hex_rgb(stops.front()) + ":" + format_hex_rgb(stops.back());
            has_norm = true;
          }
        }
        if (!has_norm) continue;
      } else if (val.find("linear-gradient(") != std::string::npos) {
        size_t lp = val.find("linear-gradient(") + 16;
        size_t rp = val.rfind(')');
        if (rp != std::string::npos && rp > lp) {
          std::string_view args = std::string_view(val).substr(lp, rp - lp);
          std::vector<std::string_view> parts;
          int par = 0;
          size_t ps = 0;
          for (size_t k = 0; k <= args.size(); ++k) {
            if (k < args.size()) {
              if (args[k] == '(') ++par;
              else if (args[k] == ')' && par > 0) --par;
            }
            if (k == args.size() || (args[k] == ',' && par == 0)) {
              std::string_view seg = trim_sv(args.substr(ps, k - ps));
              if (!seg.empty()) parts.push_back(seg);
              ps = k + 1;
            }
          }
          float angle = 180.0f;
          size_t c_start = 0;
          if (!parts.empty()) {
            std::string p0(parts[0]);
            if (p0.find("deg") != std::string::npos) {
              angle = std::strtof(p0.c_str(), nullptr);
              c_start = 1;
            } else if (p0 == "to right") { angle = 90.0f; c_start = 1; }
            else if (p0 == "to left") { angle = 270.0f; c_start = 1; }
            else if (p0 == "to top") { angle = 0.0f; c_start = 1; }
            else if (p0 == "to bottom") { angle = 180.0f; c_start = 1; }
            else if (p0.starts_with("to ")) { c_start = 1; }
          }
          std::vector<uint32_t> stops;
          for (size_t k = c_start; k < parts.size(); ++k) {
            // Strip trailing percentage/px stop position.
            std::string_view tok = parts[k];
            size_t sp = tok.find(' ');
            if (tok.find("rgb") != 0 && sp != std::string_view::npos) tok = tok.substr(0, sp);
            uint32_t rgb = 0;
            bool tr = false;
            if (parse_css_color(tok, rgb, tr) && !tr) stops.push_back(rgb);
          }
          if (stops.size() >= 2) {
            char gbuf[64];
            std::snprintf(gbuf, sizeof(gbuf), "g:%.1f:%s:%s", angle,
                          format_hex_rgb(stops.front()).c_str(),
                          format_hex_rgb(stops.back()).c_str());
            norm_val = gbuf;
            has_norm = true;
          } else if (stops.size() == 1 && prop == "background" && is_single_gradient(val)) {
            // One solid stop fading out: the backdrop shows through, tinted by that stop.
            norm_val = "s:" + format_hex_rgb(stops.front());
            has_norm = true;
          }
        }
      }
      if (!has_norm && prop_id == CssProp::BackgroundColor) {
        uint32_t rgb = 0;
        bool transp = false;
        if (!extract_background_color_token(val, rgb, transp)) continue;
        norm_val = transp ? "t" : format_hex_rgb(rgb);
        has_norm = true;
      }
      if (!has_norm) continue;
    } else if (prop_id == CssProp::Border) {
      if (val == "none" || val == "0") {
        norm_val = "0";
        has_norm = true;
      } else {
        double bw = 1.0;
        uint32_t rgb = 0x94A3B8u;
        bool got_c = false;
        size_t p = 0;
        while (p < val.size()) {
          while (p < val.size() && std::isspace(static_cast<unsigned char>(val[p]))) ++p;
          if (p >= val.size()) break;
          size_t st = p;
          int par = 0;
          while (p < val.size() && (par > 0 || !std::isspace(static_cast<unsigned char>(val[p])))) {
            if (val[p] == '(') ++par;
            else if (val[p] == ')' && par > 0) --par;
            ++p;
          }
          std::string_view tok = std::string_view(val).substr(st, p - st);
          double px = 0.0;
          uint32_t c_try = 0;
          bool tr = false;
          if (tok == "thin") bw = 1.0;
          else if (tok == "medium") bw = 2.0;
          else if (tok == "thick") bw = 3.0;
          else if (tok == "none" || tok == "hidden") bw = 0.0;
          else if (parse_css_px_signed(tok, px) && px >= 0.0) bw = px;
          else if (parse_css_color(tok, c_try, tr) && !tr) { rgb = c_try; got_c = true; }
        }
        char bbuf[48];
        if (got_c) std::snprintf(bbuf, sizeof(bbuf), "%.1f:%s", bw, format_hex_rgb(rgb).c_str());
        else std::snprintf(bbuf, sizeof(bbuf), "%.1f", bw);
        norm_val = bbuf;
        has_norm = true;
      }
    } else if (prop_id == CssProp::BorderWidth || prop_id == CssProp::BorderRadius) {
      double px = 0.0;
      if (!parse_css_px_signed(val, px) || px < 0.0) continue;
      char buf[32];
      std::snprintf(buf, sizeof(buf), "%.1f", px);
      norm_val = buf;
      has_norm = true;
    } else if (prop_id == CssProp::BorderColor) {
      uint32_t rgb = 0;
      bool tr = false;
      if (!parse_css_color(val, rgb, tr) || tr) continue;
      norm_val = format_hex_rgb(rgb);
      has_norm = true;
    } else if (prop_id == CssProp::BoxShadow) {
      if (val == "none" || val.empty()) {
        norm_val = "0";
      } else {
        int ox = 0, oy = 3, bl = 7, al = 45;
        std::vector<float> nums;
        const char* p = val.c_str();
        while (*p && nums.size() < 3) {
          while (*p && (*p == ' ' || *p == '\t')) ++p;
          if (*p == '-' || std::isdigit(static_cast<unsigned char>(*p))) {
            char* ep = nullptr;
            nums.push_back(std::strtof(p, &ep));
            p = ep;
            while (*p && std::isalpha(static_cast<unsigned char>(*p))) ++p;
          } else {
            break;
          }
        }
        if (nums.size() >= 2) { ox = static_cast<int>(nums[0]); oy = static_cast<int>(nums[1]); }
        if (nums.size() >= 3) bl = std::clamp(static_cast<int>(nums[2]), 1, 32);
        if (size_t rp = val.find("rgba("); rp != std::string::npos) {
          size_t c3 = val.find_last_of(',');
          if (c3 != std::string::npos && c3 > rp) {
            float af = std::strtof(val.c_str() + c3 + 1, nullptr);
            al = std::clamp(static_cast<int>(std::lround(af * 255.0f)), 10, 220);
          }
        }
        norm_val = "1:" + std::to_string(ox) + ":" + std::to_string(oy) + ":" +
                   std::to_string(bl) + ":" + std::to_string(al);
      }
      has_norm = true;
    } else if (prop_id == CssProp::FontFamily) {
      norm_val = val;
      has_norm = !norm_val.empty();
    } else if (prop_id == CssProp::FontVariationSettings) {
      std::string_view fv_raw = raw_val;
      if (imp_pos != std::string::npos) {
        size_t bang = fv_raw.rfind('!');
        if (bang != std::string_view::npos && bang >= 6u) fv_raw = trim_sv(fv_raw.substr(0, bang));
      }
      if (val == "normal") {
        norm_val = "N";
        has_norm = true;
      } else {
        auto parsed = parse_font_variation_settings(fv_raw);
        if (!parsed.empty()) {
          std::string canon;
          for (size_t pi = 0; pi < parsed.size(); ++pi) {
            if (pi > 0) canon.push_back(',');
            char buf[48];
            std::snprintf(buf, sizeof(buf), "\"%s\" %.6g", parsed[pi].first.c_str(), parsed[pi].second);
            canon += buf;
          }
          norm_val = std::move(canon);
          has_norm = true;
        } else {
          continue;
        }
      }
    } else if (prop_id == CssProp::FontWeight) {
      if (val == "bold" || val == "bolder") norm_val = "700";
      else if (val == "normal") norm_val = "400";
      else if (val == "lighter") norm_val = "300";
      else {
        int w = std::atoi(val.c_str());
        if (w >= 1 && w <= 1000) norm_val = std::to_string(std::clamp(w, 100, 900));
        else norm_val = "400";
      }
      has_norm = true;
    } else if (prop_id == CssProp::TextDecoration) {
      norm_val = (val.find("underline") != std::string::npos) ? "U" : "N";
      has_norm = true;
    } else if (prop_id == CssProp::Overflow) {
      if (val == "hidden" || val == "clip") { norm_val = "H"; has_norm = true; }
      else if (val == "visible" || val == "auto" || val == "scroll") { norm_val = "V"; has_norm = true; }
      else continue;
    } else if (prop_id == CssProp::Clip) {
      if (is_clip_rect_hidden(val)) { norm_val = "H"; has_norm = true; }
      else if (val == "auto" || val == "none") { norm_val = "V"; has_norm = true; }
      else continue;
    } else if (prop_id == CssProp::ClipPath) {
      if (is_clip_path_hidden(val)) { norm_val = "H"; has_norm = true; }
      else if (val == "none") { norm_val = "V"; has_norm = true; }
      else continue;
    } else if (prop_id == CssProp::TextIndent) {
      double px = 0.0;
      if (!parse_css_px_signed(val, px)) continue;
      if (px <= -999.0) { norm_val = "H"; has_norm = true; }
      else if (px >= 0.0) { norm_val = "V"; has_norm = true; }
      else continue;
    } else if (prop_id == CssProp::Transform) {
      if (is_transform_hidden(val)) { norm_val = "H"; has_norm = true; }
      else if (val == "none") { norm_val = "V"; has_norm = true; }
      else continue;
    }

    if (has_norm) {
      decls.push_back({std::move(norm_val), prop_id, important});
    } else {
      decls.push_back({store_val ? std::move(val) : std::string{}, prop_id, important});
    }
  }
  return decls;
}

uint16_t StyleEngine::ancestor_key(char kind, std::string_view name) {
  return static_cast<uint16_t>((std::hash<std::string_view>{}(name) * 31 + static_cast<size_t>(kind)) %
                               kAncestorBits);
}

// Reads only names that must match exactly, so a missing key proves the selector cannot match.
std::array<uint16_t, 4> StyleEngine::required_ancestors(std::string_view selector) {
  std::array<uint16_t, 4> keys;
  keys.fill(kNoKey);
  size_t count = 0;
  if (selector.find('\\') != std::string_view::npos) return keys;
  std::string_view comp = rightmost_compound(selector);
  while (!comp.empty() && count < keys.size()) {
    std::string_view left = trim_sv(selector.substr(0, static_cast<size_t>(comp.data() - selector.data())));
    if (left.empty()) break;
    char comb = left.back();
    if (comb == '>' || comb == '+' || comb == '~') left = trim_sv(left.substr(0, left.size() - 1));
    selector = left;
    comp = rightmost_compound(selector);
    if (comb == '+' || comb == '~') continue;  // a sibling, not an ancestor

    char kind = 't';
    size_t start = 0;
    for (size_t i = 0; i <= comp.size() && count < keys.size(); ++i) {
      const char c = i < comp.size() ? comp[i] : '\0';
      if (c != '\0' && c != '.' && c != '#' && c != '[' && c != ':') continue;
      std::string_view name = comp.substr(start, i - start);
      if (!name.empty() && name != "*") {
        keys[count++] = kind == 't' ? ancestor_key(kind, to_lower_copy(name)) : ancestor_key(kind, name);
      }
      if (c != '.' && c != '#') break;
      kind = c;
      start = i + 1;
    }
  }
  return keys;
}

const std::bitset<StyleEngine::kAncestorBits>& StyleEngine::ancestors_under(const DomTree& dom,
                                                                          uint32_t parent) const {
  if (parent != 0 && parent == ancestors_parent_) return ancestors_;
  ancestors_.reset();
  ancestors_parent_ = parent;
  for (uint32_t id = parent; id != 0;) {
    const DomNode* n = dom.node(id);
    if (!n) break;
    if (n->type == DomNodeType::Element) {
      ancestors_.set(ancestor_key('t', n->tag));
      if (std::string_view v = n->get_attr_view("id"); !v.empty()) ancestors_.set(ancestor_key('#', v));
      std::string_view cls = n->get_attr_view("class");
      for (size_t p = 0; p < cls.size();) {
        while (p < cls.size() && std::isspace(static_cast<unsigned char>(cls[p]))) ++p;
        const size_t s = p;
        while (p < cls.size() && !std::isspace(static_cast<unsigned char>(cls[p]))) ++p;
        if (p > s) ancestors_.set(ancestor_key('.', cls.substr(s, p - s)));
      }
    }
    id = n->parent;
  }
  return ancestors_;
}

void StyleEngine::add_indexed_rule(uint32_t scope_root_id,
                                   std::string_view selector,
                                   const std::vector<Declaration>& decls) {
  if (selector.empty() || decls.empty()) return;
  if (selector_has_dead_top_level_pseudo(selector)) return;

  uint32_t idx = static_cast<uint32_t>(rules_.size());
  rules_.push_back({scope_root_id, std::string(selector), calc_specificity(selector), next_order_++, decls,
                    required_ancestors(selector)});

  BucketKey bk = extract_bucket_key(selector);
  auto& bucket = scope_index_[scope_root_id];
  switch (bk.kind) {
    case BucketKey::Kind::Id:
      bucket.by_id[bk.key].push_back(idx);
      break;
    case BucketKey::Kind::Class:
      bucket.by_class[bk.key].push_back(idx);
      break;
    case BucketKey::Kind::Tag:
      bucket.by_tag[bk.key].push_back(idx);
      break;
    case BucketKey::Kind::Attr:
      bucket.by_attr[bk.key].push_back(idx);
      break;
    case BucketKey::Kind::Universal:
      bucket.universal.push_back(idx);
      break;
  }
}

void StyleEngine::parse_css_block(std::string_view clean,
                                  uint32_t scope_root_id,
                                  int depth,
                                  std::string_view parent_selector,
                                  std::string_view base_url) {
  if (depth > 8) return;
  size_t pos = 0;
  while (pos < clean.size()) {
    while (pos < clean.size() && std::isspace(static_cast<unsigned char>(clean[pos]))) ++pos;
    if (pos >= clean.size()) break;

    size_t open = std::string_view::npos;
    size_t semi = std::string_view::npos;
    char in_q = 0;
    for (size_t k = pos; k < clean.size(); ++k) {
      char c = clean[k];
      if (in_q) {
        if (c == '\\') { ++k; continue; }
        if (c == in_q) in_q = 0;
        continue;
      }
      if (c == '"' || c == '\'') { in_q = c; continue; }
      if (c == ';') { semi = k; break; }
      if (c == '{') { open = k; break; }
    }
    if (semi != std::string_view::npos && (open == std::string_view::npos || semi < open)) {
      if (!parent_selector.empty()) {
        auto decls = parse_declarations(clean.substr(pos, semi - pos));
        if (!decls.empty()) {
          for (std::string_view p : split_selector_list(parent_selector)) {
            add_indexed_rule(scope_root_id, p, decls);
          }
        }
      }
      pos = semi + 1;
      continue;
    }
    if (open == std::string_view::npos) {
      if (!parent_selector.empty()) {
        auto decls = parse_declarations(clean.substr(pos));
        if (!decls.empty()) {
          for (std::string_view p : split_selector_list(parent_selector)) {
            add_indexed_rule(scope_root_id, p, decls);
          }
        }
      }
      break;
    }
    std::string_view prelude = trim_sv(clean.substr(pos, open - pos));

    // Find matching closing brace (respecting nested blocks and string literals)
    int bdepth = 1;
    size_t i = open + 1;
    in_q = 0;
    while (i < clean.size() && bdepth > 0) {
      char c = clean[i];
      if (in_q) {
        if (c == '\\') { i += 2; continue; }
        if (c == in_q) in_q = 0;
        ++i;
        continue;
      }
      if (c == '"' || c == '\'') { in_q = c; ++i; continue; }
      if (c == '{') ++bdepth;
      else if (c == '}') --bdepth;
      if (bdepth > 0) ++i;
    }
    if (i >= clean.size()) break;
    std::string_view body = clean.substr(open + 1, i - open - 1);
    pos = i + 1;

    if (!prelude.empty() && prelude.front() == '@') {
      std::string pl = to_lower_copy(prelude);
      if (pl.starts_with("@layer")) {
        parse_css_block(body, scope_root_id, depth + 1, parent_selector, base_url);
      } else if (pl.starts_with("@media")) {
        if (media_matches_desktop(prelude)) {
          parse_css_block(body, scope_root_id, depth + 1, parent_selector, base_url);
        }
      } else if (pl.starts_with("@supports") && pl.find("@supports not") == std::string::npos) {
        parse_css_block(body, scope_root_id, depth + 1, parent_selector, base_url);
      } else if (pl.starts_with("@font-face") && font_faces_.size() < 16) {
        FontFaceRule ff;
        std::vector<std::string> src_urls;
        size_t dp = 0;
        while (dp < body.size()) {
          // Split on ';' only outside parentheses so url(data:font/ttf;base64,...) stays intact!
          int pdepth = 0;
          size_t sc = dp;
          while (sc < body.size()) {
            char ch = body[sc];
            if (ch == '(') ++pdepth;
            else if (ch == ')' && pdepth > 0) --pdepth;
            else if (ch == ';' && pdepth == 0) break;
            ++sc;
          }
          std::string_view decl = trim_sv(body.substr(dp, sc - dp));
          dp = (sc < body.size()) ? (sc + 1) : body.size();
          size_t col = decl.find(':');
          if (col == std::string_view::npos) continue;
          std::string k = to_lower_copy(trim_sv(decl.substr(0, col)));
          std::string_view v = trim_sv(decl.substr(col + 1));
          if (k == "font-family") {
            while (!v.empty() && (v.front() == '"' || v.front() == '\'' || v.front() == ' ')) v.remove_prefix(1);
            while (!v.empty() && (v.back() == '"' || v.back() == '\'' || v.back() == ' ')) v.remove_suffix(1);
            ff.family = std::string(v);
          } else if (k == "src") {
            std::string vl = to_lower_copy(v);
            size_t pos = 0;
            while (pos < vl.size() && src_urls.size() < 8) {
              size_t up = vl.find("url(", pos);
              if (up == std::string::npos) break;
              up += 4;
              while (up < v.size() && (v[up] == ' ' || v[up] == '\t' || v[up] == '"' || v[up] == '\'')) ++up;
              size_t ue = v.find(')', up);
              if (ue == std::string_view::npos) break;
              std::string_view uval = v.substr(up, ue - up);
              while (!uval.empty() && (uval.back() == ' ' || uval.back() == '\t' || uval.back() == '"' || uval.back() == '\'')) uval.remove_suffix(1);
              if (!uval.empty()) {
                std::string ul = to_lower_copy(uval);
                size_t qpos = ul.find_first_of("?#");
                std::string_view upath = (qpos == std::string::npos) ? std::string_view(ul) : std::string_view(ul).substr(0, qpos);
                bool unsupported = !ul.starts_with("data:") &&
                                   (upath.ends_with(".eot") || upath.ends_with(".svg") || upath.ends_with(".svgz"));
                if (!unsupported) src_urls.emplace_back(uval);
              }
              pos = ue + 1;
            }
          } else if (k == "font-weight") {
            std::string vl = to_lower_copy(v);
            ff.bold = (vl == "bold" || std::atoi(vl.c_str()) >= 600);
          }
        }
        if (!ff.family.empty() && !src_urls.empty()) {
          if (!base_url.empty()) ff.base_url = std::string(base_url);
          // Prefer data:, woff2, woff, ttf/otf order when multiple src url() fallbacks are declared.
          auto rank_src = [](const std::string& u) -> int {
            std::string ul = to_lower_copy(u);
            if (ul.starts_with("data:")) return 0;
            size_t q = ul.find_first_of("?#");
            std::string_view p = (q == std::string::npos) ? std::string_view(ul) : std::string_view(ul).substr(0, q);
            if (p.ends_with(".woff2")) return 1;
            if (p.ends_with(".woff") || p.ends_with(".woff1")) return 2;
            if (p.ends_with(".ttf") || p.ends_with(".otf")) return 3;
            return 4;
          };
          std::stable_sort(src_urls.begin(), src_urls.end(),
                           [&](const std::string& a, const std::string& b) { return rank_src(a) < rank_src(b); });
          for (std::string& u : src_urls) {
            if (font_faces_.size() >= 16) break;
            FontFaceRule item = ff;
            item.src = std::move(u);
            font_faces_.push_back(std::move(item));
          }
        }
      }
      // Skip @keyframes, @property, @page, @container, @starting-style, etc.
      continue;
    }

    // Build effective selector list (expanding CSS nesting against parent_selector if nested)
    std::vector<std::string> resolved_sels;
    auto child_sels = split_selector_list(prelude);
    if (parent_selector.empty()) {
      for (std::string_view cs : child_sels) resolved_sels.emplace_back(cs);
    } else {
      auto par_sels = split_selector_list(parent_selector);
      for (std::string_view ps : par_sels) {
        for (std::string_view cs : child_sels) {
          if (resolved_sels.size() < 16) {
            resolved_sels.push_back(combine_nested_selector(ps, cs));
          }
        }
      }
    }
    if (resolved_sels.empty()) continue;

    // Fast path: flat CSS rule with no nested blocks!
    if (body.find('{') == std::string_view::npos) {
      auto decls = parse_declarations(body);
      if (decls.empty()) continue;
      for (const auto& s : resolved_sels) {
        add_indexed_rule(scope_root_id, s, decls);
      }
    } else if (depth < 6) {
      // CSS Nesting: extract only brace-depth-0 declarations AND recurse on nested blocks cleanly!
      std::string joined;
      for (size_t k = 0; k < resolved_sels.size(); ++k) {
        if (k > 0) joined += ", ";
        joined += resolved_sels[k];
      }
      parse_css_block(body, scope_root_id, depth + 1, joined);
    }
  }
}

std::vector<std::string> StyleEngine::find_imports(std::string_view css_text) {
  std::vector<std::string> out;
  auto is_import = [](std::string_view s) {
    return s.size() > 7 && to_lower_copy(s.substr(0, 7)) == "@import";
  };
  bool any = false;
  for (size_t at = css_text.find('@'); at != std::string_view::npos && !any; at = css_text.find('@', at + 1)) {
    any = is_import(css_text.substr(at, 8));
  }
  if (!any) return out;

  const std::string clean = strip_css_comments(css_text);
  std::string_view css(clean);
  if (css.starts_with("\xEF\xBB\xBF")) css.remove_prefix(3);
  while (true) {
    css = trim_sv(css);
    if (css.starts_with("<!--")) { css.remove_prefix(4); continue; }
    if (css.starts_with("-->")) { css.remove_prefix(3); continue; }
    if (css.empty() || css.front() != '@') break;  // imports after the first rule do not count
    size_t end = 0;
    char quote = 0;
    int parens = 0;
    for (; end < css.size(); ++end) {
      char c = css[end];
      if (c == '\\') { ++end; continue; }
      if (quote) { if (c == quote) quote = 0; continue; }
      if (c == '"' || c == '\'') quote = c;
      else if (c == '(') ++parens;
      else if (c == ')') --parens;
      else if (parens <= 0 && (c == ';' || c == '{')) break;
    }
    end = std::min(end, css.size());
    if (end < css.size() && css[end] == '{') break;
    std::string_view rule = css.substr(0, end);
    css.remove_prefix(std::min(end + 1, css.size()));
    if (!is_import(rule)) continue;

    rule = trim_sv(rule.substr(7));
    const bool is_url = to_lower_copy(rule.substr(0, 4)) == "url(";
    if (is_url) rule = trim_sv(rule.substr(4));
    std::string_view href;
    if (!rule.empty() && (rule.front() == '"' || rule.front() == '\'')) {
      size_t q = rule.find(rule.front(), 1);
      if (q == std::string_view::npos) continue;
      href = rule.substr(1, q - 1);
      rule = trim_sv(rule.substr(q + 1));
      if (is_url && !rule.empty() && rule.front() == ')') rule = trim_sv(rule.substr(1));
    } else if (is_url) {
      size_t close = std::min(rule.find(')'), rule.size());
      href = trim_sv(rule.substr(0, close));
      rule = trim_sv(rule.substr(std::min(close + 1, rule.size())));
    }
    if (href.empty()) continue;

    // What is left is: [layer | layer(name)] [supports(...)] [media query]
    std::string cond = to_lower_copy(rule);
    std::string_view rest(cond);
    auto take_parens = [&rest]() {
      size_t i = 0;
      int d = 0;
      for (; i < rest.size(); ++i) {
        if (rest[i] == '(') ++d;
        else if (rest[i] == ')' && --d == 0) { ++i; break; }
      }
      std::string_view inner = rest.substr(0, i);
      rest = trim_sv(rest.substr(i));
      return inner;
    };
    if (rest == "layer" || rest.starts_with("layer ") || rest.starts_with("layer(")) {
      rest.remove_prefix(5);
      if (rest.starts_with("(")) take_parens();
      rest = trim_sv(rest);
    }
    if (rest.starts_with("supports(")) {
      rest.remove_prefix(8);
      if (trim_sv(take_parens().substr(1)).starts_with("not")) continue;
    }
    if (rest.empty() || media_matches_desktop(rest)) out.emplace_back(href);
  }
  return out;
}

void StyleEngine::add_stylesheet(std::string_view css_text,
                                 uint32_t scope_root_id,
                                 std::string_view base_url) {
  std::string clean = strip_css_comments(css_text);
  parse_css_block(clean, scope_root_id, 0, {}, base_url);
  cache_.clear();
  hidden_cache_.clear();
}

void StyleEngine::apply_declaration(const Declaration& d,
                                    ComputedStyle& out,
                                    StealthState& st) {
  switch (d.prop) {
    case CssProp::Display: out.display = d.val; break;
    case CssProp::Visibility: out.visibility = d.val; break;
    case CssProp::Opacity:
      // A hidden parent already hides its children, so "inherit" can count as visible here.
      if (d.val == "inherit" || d.val == "initial" || d.val == "unset" ||
          d.val == "revert" || d.val == "revert-layer") {
        out.opacity = 1.0f;
      } else {
        out.opacity = std::strtof(d.val.c_str(), nullptr);
      }
      break;
    case CssProp::PointerEvents: out.pointer_events = d.val; break;
    case CssProp::Position: out.position = d.val; break;
    case CssProp::ZIndex:
      if (d.val != "auto") {
        out.z_index = std::atoi(d.val.c_str());
        out.has_z_index = true;
      }
      break;
    case CssProp::Inset: st.has_inset0 = true; break;
    case CssProp::Top: {
      float px = std::strtof(d.val.c_str(), nullptr);
      out.top_px = px;
      out.inset_mask |= 1u;
      if (d.val == "0" || px == 0.0f) st.has_top0 = true;
      else if (px <= -999.0f) st.offscreen = true;
      break;
    }
    case CssProp::Left: {
      float px = std::strtof(d.val.c_str(), nullptr);
      out.left_px = px;
      out.inset_mask |= 8u;
      if (d.val == "0" || px == 0.0f) st.has_left0 = true;
      else if (px <= -999.0f) st.offscreen = true;
      break;
    }
    case CssProp::Right: {
      float px = std::strtof(d.val.c_str(), nullptr);
      out.right_px = px;
      out.inset_mask |= 2u;
      if (d.val == "0" || px == 0.0f) st.has_right0 = true;
      else if (px <= -999.0f) st.offscreen = true;
      break;
    }
    case CssProp::Bottom: {
      float px = std::strtof(d.val.c_str(), nullptr);
      out.bottom_px = px;
      out.inset_mask |= 4u;
      if (d.val == "0" || px == 0.0f) st.has_bottom0 = true;
      else if (px <= -999.0f) st.offscreen = true;
      break;
    }
    case CssProp::Width:
      if (d.val == "F") { st.full_w = true; st.tiny_w = false; out.width_pct = 100.0f; }
      else if (!d.val.empty() && d.val.back() == '%') {
        float pct = std::strtof(d.val.c_str(), nullptr);
        out.width_pct = pct;
        if (pct >= 99.9f) { st.full_w = true; st.tiny_w = false; }
        else if (pct == 0.0f) { st.tiny_w = true; st.full_w = false; }
      } else {
        float px = std::strtof(d.val.c_str(), nullptr);
        out.width_px = px;
        if (px >= 0.0f && px <= 1.0f) { st.tiny_w = true; st.full_w = false; }
        else st.tiny_w = false;
      }
      break;
    case CssProp::Height:
      if (d.val == "F") { st.full_h = true; st.tiny_h = false; out.height_pct = 100.0f; }
      else if (!d.val.empty() && d.val.back() == '%') {
        float pct = std::strtof(d.val.c_str(), nullptr);
        out.height_pct = pct;
        if (pct >= 99.9f) { st.full_h = true; st.tiny_h = false; }
        else if (pct == 0.0f) { st.tiny_h = true; st.full_h = false; }
      } else {
        float px = std::strtof(d.val.c_str(), nullptr);
        out.height_px = px;
        if (px >= 0.0f && px <= 1.0f) { st.tiny_h = true; st.full_h = false; }
        else st.tiny_h = false;
      }
      break;
    case CssProp::MaxWidth: {
      float px = std::strtof(d.val.c_str(), nullptr);
      out.max_width_px = px;
      if (px >= 0.0f && px <= 1.0f) st.tiny_max_w = true;
      break;
    }
    case CssProp::MaxHeight: {
      float px = std::strtof(d.val.c_str(), nullptr);
      out.max_height_px = px;
      if (px >= 0.0f && px <= 1.0f) st.tiny_h = true;
      break;
    }
    case CssProp::MinWidth:
      out.min_width_px = std::max(0.0f, std::strtof(d.val.c_str(), nullptr));
      break;
    case CssProp::MinHeight:
      out.min_height_px = std::max(0.0f, std::strtof(d.val.c_str(), nullptr));
      break;
    case CssProp::Margin:
    case CssProp::Padding: {
      float vals[4] = {};
      int cnt = 0;
      size_t pos = 0;
      while (pos < d.val.size() && cnt < 4) {
        while (pos < d.val.size() && std::isspace(static_cast<unsigned char>(d.val[pos]))) ++pos;
        size_t s = pos;
        while (pos < d.val.size() && !std::isspace(static_cast<unsigned char>(d.val[pos]))) ++pos;
        if (pos > s) {
          double px = 0.0;
          if (parse_css_px_signed(std::string_view(d.val).substr(s, pos - s), px)) {
            vals[cnt++] = static_cast<float>(px);
          }
        }
      }
      if (cnt > 0) {
        float t = vals[0];
        float r = (cnt >= 2) ? vals[1] : t;
        float b = (cnt >= 3) ? vals[2] : t;
        float l = (cnt >= 4) ? vals[3] : r;
        if (d.prop == CssProp::Margin) {
          out.margin_top = t; out.margin_right = r; out.margin_bottom = b; out.margin_left = l;
        } else {
          out.padding_top = std::max(0.0f, t); out.padding_right = std::max(0.0f, r);
          out.padding_bottom = std::max(0.0f, b); out.padding_left = std::max(0.0f, l);
        }
      }
      break;
    }
    case CssProp::MarginTop: out.margin_top = std::strtof(d.val.c_str(), nullptr); break;
    case CssProp::MarginRight: out.margin_right = std::strtof(d.val.c_str(), nullptr); break;
    case CssProp::MarginBottom: out.margin_bottom = std::strtof(d.val.c_str(), nullptr); break;
    case CssProp::MarginLeft: out.margin_left = std::strtof(d.val.c_str(), nullptr); break;
    case CssProp::PaddingTop: out.padding_top = std::max(0.0f, std::strtof(d.val.c_str(), nullptr)); break;
    case CssProp::PaddingRight: out.padding_right = std::max(0.0f, std::strtof(d.val.c_str(), nullptr)); break;
    case CssProp::PaddingBottom: out.padding_bottom = std::max(0.0f, std::strtof(d.val.c_str(), nullptr)); break;
    case CssProp::PaddingLeft: out.padding_left = std::max(0.0f, std::strtof(d.val.c_str(), nullptr)); break;
    case CssProp::FlexDirection:
      out.flex_direction_row = (d.val.find("column") == std::string::npos);
      break;
    case CssProp::Gap:
      out.gap_px = std::max(0.0f, std::strtof(d.val.c_str(), nullptr));
      break;
    case CssProp::GridTemplateColumns: {
      uint16_t cols = 0;
      size_t rp = d.val.find("repeat(");
      if (rp != std::string::npos) {
        int n = std::atoi(d.val.c_str() + rp + 7);
        if (n > 0 && n <= 64) cols = static_cast<uint16_t>(n);
      } else {
        size_t pos = 0;
        while (pos < d.val.size()) {
          while (pos < d.val.size() && std::isspace(static_cast<unsigned char>(d.val[pos]))) ++pos;
          if (pos >= d.val.size()) break;
          ++cols;
          int depth = 0;
          while (pos < d.val.size()) {
            char c = d.val[pos++];
            if (c == '(') ++depth;
            else if (c == ')' && depth > 0) --depth;
            else if (std::isspace(static_cast<unsigned char>(c)) && depth == 0) break;
          }
        }
      }
      if (cols > 0) out.grid_cols = cols;
      break;
    }
    case CssProp::FontSize:
      out.font_size_px = std::strtof(d.val.c_str(), nullptr);
      out.has_font_size = true;
      break;
    case CssProp::Color:
      if (d.val == "t") {
        st.color_transparent = true;
        out.has_fg_color = false;
      } else {
        uint32_t rgb = 0;
        bool transp = false;
        if (parse_css_color(d.val, rgb, transp) && !transp) {
          st.color_transparent = false;
          out.fg_color_rgb = rgb;
          out.has_fg_color = true;
        }
      }
      break;
    case CssProp::BackgroundColor:
    case CssProp::BackgroundImage:
      if (d.val.starts_with("r:")) {
        size_t c2 = d.val.find(':', 2);
        if (c2 != std::string::npos) {
          uint32_t r0 = 0, r1 = 0;
          bool t0 = false, t1 = false;
          if (parse_css_color(std::string_view(d.val).substr(2, c2 - 2), r0, t0) &&
              parse_css_color(std::string_view(d.val).substr(c2 + 1), r1, t1) && !t0 && !t1) {
            out.has_gradient = true;
            out.grad_radial = true;
            out.grad_c0_rgb = r0;
            out.grad_c1_rgb = r1;
            out.bg_color_rgb = r0;
            out.has_bg_color = true;
            out.bg_transparent = false;
            out.has_bg_tint = false;
          }
        }
      } else if (d.val.starts_with("g:")) {
        size_t c1 = d.val.find(':', 2);
        size_t c2 = (c1 != std::string::npos) ? d.val.find(':', c1 + 1) : std::string::npos;
        if (c1 != std::string::npos && c2 != std::string::npos) {
          float ang = std::strtof(d.val.c_str() + 2, nullptr);
          uint32_t r0 = 0, r1 = 0;
          bool t0 = false, t1 = false;
          if (parse_css_color(std::string_view(d.val).substr(c1 + 1, c2 - c1 - 1), r0, t0) &&
              parse_css_color(std::string_view(d.val).substr(c2 + 1), r1, t1) && !t0 && !t1) {
            out.has_gradient = true;
            out.grad_radial = false;
            out.grad_angle_deg = ang;
            out.grad_c0_rgb = r0;
            out.grad_c1_rgb = r1;
            out.bg_color_rgb = r0;
            out.has_bg_color = true;
            out.bg_transparent = false;
            out.has_bg_tint = false;
          }
        }
      } else if (d.val.starts_with("s:")) {
        uint32_t rgb = 0;
        bool transp = false;
        if (parse_css_color(std::string_view(d.val).substr(2), rgb, transp) && !transp) {
          out.has_bg_color = true;
          out.bg_transparent = true;
          out.has_gradient = false;
          out.has_bg_tint = true;
          out.bg_tint_rgb = rgb;
        }
      } else if (d.val == "t") {
        out.has_bg_tint = false;
        out.has_bg_color = true;
        out.bg_transparent = true;
        out.has_gradient = false;
      } else {
        uint32_t rgb = 0;
        bool transp = false;
        if (parse_css_color(d.val, rgb, transp) && !transp) {
          out.bg_color_rgb = rgb;
          out.has_bg_color = true;
          out.bg_transparent = false;
          out.has_bg_tint = false;
          out.has_gradient = false;
        }
      }
      break;
    case CssProp::Border: {
      size_t colon = d.val.find(':');
      out.border_width_px = std::strtof(d.val.c_str(), nullptr);
      if (colon != std::string::npos) {
        uint32_t rgb = 0;
        bool tr = false;
        if (parse_css_color(std::string_view(d.val).substr(colon + 1), rgb, tr) && !tr) {
          out.border_color_rgb = rgb;
          out.has_border_color = true;
        }
      }
      break;
    }
    case CssProp::BorderWidth:
      out.border_width_px = std::strtof(d.val.c_str(), nullptr);
      break;
    case CssProp::BorderColor: {
      uint32_t rgb = 0;
      bool tr = false;
      if (parse_css_color(d.val, rgb, tr) && !tr) {
        out.border_color_rgb = rgb;
        out.has_border_color = true;
      }
      break;
    }
    case CssProp::BorderRadius:
      out.border_radius_px = std::max(0.0f, std::strtof(d.val.c_str(), nullptr));
      break;
    case CssProp::BoxShadow:
      if (d.val.starts_with("1")) {
        out.has_box_shadow = true;
        int ox = 0, oy = 3, bl = 7, al = 45;
        if (std::sscanf(d.val.c_str(), "1:%d:%d:%d:%d", &ox, &oy, &bl, &al) >= 2) {
          out.shadow_ox = ox; out.shadow_oy = oy; out.shadow_blur = bl;
          out.shadow_alpha = static_cast<uint8_t>(std::clamp(al, 1, 255));
        }
      } else {
        out.has_box_shadow = false;
      }
      break;
    case CssProp::FontFamily:
      out.font_family = d.val;
      break;
    case CssProp::FontVariationSettings:
      if (d.val == "N") out.font_variation_settings.clear();
      else out.font_variation_settings = parse_font_variation_settings(d.val);
      break;
    case CssProp::FontWeight: {
      int w = (d.val == "B") ? 700 : ((d.val == "N") ? 400 : std::atoi(d.val.c_str()));
      if (w >= 100 && w <= 900) {
        out.font_weight_num = static_cast<uint16_t>(w);
        out.font_weight_bold = (w >= 600);
      } else {
        out.font_weight_bold = (d.val == "B");
      }
      break;
    }
    case CssProp::TextDecoration:
      out.text_underline = (d.val == "U");
      break;
    case CssProp::Overflow:
      st.overflow_hidden = (d.val == "H");
      out.overflow_hidden = (d.val == "H");
      break;
    case CssProp::Clip:
      st.clip_hidden = (d.val == "H");
      break;
    case CssProp::ClipPath:
      st.clip_hidden = (d.val == "H");
      break;
    case CssProp::TextIndent:
      st.text_indent_hidden = (d.val == "H");
      break;
    case CssProp::Transform:
      st.transform_hidden = (d.val == "H");
      break;
  }
}

ComputedStyle StyleEngine::compute(const DomTree& dom, uint32_t node_id) const {
  ensure_cache_version(dom);
  auto cit = cache_.find(node_id);
  if (cit != cache_.end()) return cit->second;

  ComputedStyle out;
  const DomNode* n = dom.node(node_id);
  if (!n || n->type != DomNodeType::Element) return out;

  if (n->tag == "head" || n->tag == "script" || n->tag == "style" ||
      n->tag == "meta" || n->tag == "link" || n->tag == "title" ||
      n->tag == "noscript" || n->tag == "template" || n->tag == "base") {
    out.display = "none";
    cache_[node_id] = out;
    return out;
  }
  out.display = is_inline_default(n->tag) ? "inline" : "block";
  if (n->has_attr_lower("hidden")) out.display = "none";
  if (n->tag == "dialog" && !n->has_attr_lower("open")) out.display = "none";

  struct Matched {
    bool important = false;
    bool is_inline = false;
    Specificity spec;
    size_t order = 0;
    const Declaration* decl = nullptr;
  };
  std::vector<Matched> matched;

  uint32_t scope = dom.get_root_node(node_id);
  auto sit = scope_index_.find(scope);
  if (sit != scope_index_.end()) {
    const ScopeRuleIndex& bucket = sit->second;
    std::vector<uint32_t> candidates;
    auto push_vec = [&](const std::vector<uint32_t>& v) {
      candidates.insert(candidates.end(), v.begin(), v.end());
    };

    if (!bucket.by_id.empty()) {
      std::string_view id_v = n->get_attr_view("id");
      if (!id_v.empty()) {
        auto it = bucket.by_id.find(std::string(id_v));
        if (it != bucket.by_id.end()) push_vec(it->second);
      }
    }
    if (!bucket.by_class.empty()) {
      std::string_view cls_v = n->get_attr_view("class");
      size_t p = 0;
      while (p < cls_v.size()) {
        while (p < cls_v.size() && std::isspace(static_cast<unsigned char>(cls_v[p]))) ++p;
        size_t s = p;
        while (p < cls_v.size() && !std::isspace(static_cast<unsigned char>(cls_v[p]))) ++p;
        if (p > s) {
          auto it = bucket.by_class.find(std::string(cls_v.substr(s, p - s)));
          if (it != bucket.by_class.end()) push_vec(it->second);
        }
      }
    }
    if (!bucket.by_tag.empty()) {
      auto it = bucket.by_tag.find(n->tag);
      if (it != bucket.by_tag.end()) push_vec(it->second);
    }
    if (!bucket.by_attr.empty()) {
      for (const auto& a : n->attrs) {
        auto it = bucket.by_attr.find(a.name);
        if (it != bucket.by_attr.end()) push_vec(it->second);
      }
    }
    if (!bucket.universal.empty()) {
      push_vec(bucket.universal);
    }

    if (candidates.size() > 1) {
      std::sort(candidates.begin(), candidates.end());
      candidates.erase(std::unique(candidates.begin(), candidates.end()), candidates.end());
    }

    const auto& ancestors = ancestors_under(dom, n->parent);
    for (uint32_t ridx : candidates) {
      const Rule& rule = rules_[ridx];
      if (std::any_of(rule.ancestor_keys.begin(), rule.ancestor_keys.end(),
                      [&](uint16_t k) { return k != kNoKey && !ancestors[k]; })) {
        continue;
      }
      if (dom.matches_selector(node_id, rule.selector)) {
        for (const auto& d : rule.decls) {
          matched.push_back({d.important, false, rule.spec, rule.order, &d});
        }
      }
    }
  }

  std::string_view inline_style = n->get_attr_view("style");
  std::vector<Declaration> inline_decls;
  if (!inline_style.empty()) {
    inline_decls = parse_declarations(inline_style);
    for (const auto& d : inline_decls) {
      matched.push_back({d.important, true, {1000, 0, 0}, next_order_ + 1, &d});
    }
  }

  if (!matched.empty()) {
    std::stable_sort(matched.begin(), matched.end(), [](const Matched& a, const Matched& b) {
      if (a.important != b.important) return !a.important;
      if (a.is_inline != b.is_inline) return !a.is_inline;
      if (a.spec < b.spec) return true;
      if (b.spec < a.spec) return false;
      return a.order < b.order;
    });

    StealthState st;
    for (const auto& m : matched) {
      apply_declaration(*m.decl, out, st);
    }
    out.covers_viewport =
        (out.position == "fixed") &&
        (st.has_inset0 || (st.has_top0 && st.has_left0 && st.has_right0 && st.has_bottom0) ||
         (st.full_w && st.full_h));
    bool offscreen_hidden = (out.position != "static") && st.offscreen;
    bool clipped_tiny_box = st.overflow_hidden && (st.tiny_w || st.tiny_h);
    bool same_fg_bg = out.has_fg_color && out.has_bg_color && !out.bg_transparent &&
                      colors_nearly_equal(out.fg_color_rgb, out.bg_color_rgb);
    out.stealth_hidden = st.color_transparent || offscreen_hidden || clipped_tiny_box ||
                         st.clip_hidden || st.text_indent_hidden || st.transform_hidden ||
                         same_fg_bg;
    if (!out.stealth_hidden && st.overflow_hidden && st.tiny_max_w) {
      out.stealth_hidden = true;
      out.max_width_only = true;
    }
  }

  cache_[node_id] = out;
  return out;
}

bool StyleEngine::check_hidden_internal(const DomTree& dom,
                                        uint32_t node_id,
                                        bool* out_stealth) const {
  if (out_stealth) *out_stealth = false;
  ensure_cache_version(dom);
  if (node_id == 0 || node_id >= dom.node_count()) return false;
  if (hidden_cache_.size() < dom.node_count()) {
    hidden_cache_.resize(dom.node_count(), -1);
  }
  if (!out_stealth && hidden_cache_[node_id] != -1) {
    return hidden_cache_[node_id] != 0;
  }

  // hidden_cache_ values: -1 unknown, 0 visible, 1 hard-hidden (non-overridable),
  // 2 soft-hidden (overridable by descendant font-size > 1px or contrasting color/bg).
  std::vector<uint32_t> hard_chain;
  uint32_t cur = node_id;
  size_t guard = 0;
  bool hidden = false;
  bool hard_hidden = false;
  bool stealth = false;
  bool decided_font = false;
  bool font_hidden = false;
  bool decided_fg = false;
  uint32_t fg_rgb = 0;
  bool decided_bg = false;
  bool decided_tint = false;
  uint32_t tint_rgb = 0;
  uint32_t bg_rgb = 0;
  bool saw_soft_ancestor = false;

  while (cur != 0 && cur < dom.node_count() && guard++ < 512) {
    if (!out_stealth && cur != node_id) {
      int8_t cv = hidden_cache_[cur];
      if (cv == 1) { hidden = true; hard_hidden = true; break; }
      if (cv == 0 && !decided_font && !decided_fg && !decided_bg && !decided_tint) {
        hidden = false;
        break;
      }
      if (cv == 2) saw_soft_ancestor = true;
    }
    hard_chain.push_back(cur);
    const DomNode* n = dom.node(cur);
    if (!n) break;
    if (n->type == DomNodeType::Element) {
      if (n->has_attr_lower("hidden")) { hidden = true; hard_hidden = true; break; }
      std::string_view ah = n->get_attr_view("aria-hidden");
      // An open popup often marks the page behind it this way while its text stays on screen.
      if ((ah == "true" || ah == "TRUE" || ah == "True") && n->tag != "main" &&
          !dom.query_selector(cur, "main, [role=main]") && !is_visual_copy(dom, cur)) {
        hidden = true; hard_hidden = true; break;
      }
      if (n->tag == "input") {
        std::string_view tp = n->get_attr_view("type");
        if (tp == "hidden" || to_lower_copy(tp) == "hidden") {
          hidden = true; hard_hidden = true; break;
        }
      }
      ComputedStyle cs = compute(dom, cur);
      if (cs.display == "none" || cs.visibility == "hidden" || cs.opacity <= 0.001f) {
        hidden = true;
        hard_hidden = true;
        break;
      }
      if (cs.stealth_hidden && !(cs.max_width_only && cell_shown_by_header(dom, cur))) {
        hidden = true;
        hard_hidden = true;
        stealth = true;
        break;
      }
      if (!decided_font && cs.has_font_size) {
        decided_font = true;
        if (cs.font_size_px <= 1.0f) font_hidden = true;
      }
      if (!decided_fg && cs.has_fg_color) {
        decided_fg = true;
        fg_rgb = cs.fg_color_rgb;
      }
      if (!decided_bg && !decided_tint && cs.has_bg_tint) {
        decided_tint = true;
        tint_rgb = cs.bg_tint_rgb;
      }
      if (!decided_bg && cs.has_bg_color && !cs.bg_transparent) {
        decided_bg = true;
        bg_rgb = cs.bg_color_rgb;
      }
    }
    if (n->parent != 0) {
      cur = n->parent;
    } else if (n->type == DomNodeType::ShadowRoot && n->shadow_host != 0) {
      cur = n->shadow_host;
    } else {
      break;
    }
  }

  if (!hard_hidden && (font_hidden || (decided_fg && decided_bg && colors_nearly_equal(fg_rgb, bg_rgb)) ||
                       (decided_fg && decided_tint && colors_nearly_equal(fg_rgb, tint_rgb)))) {
    hidden = true;
    stealth = true;
  }

  if (hidden) {
    if (hard_hidden) {
      for (uint32_t cid : hard_chain) hidden_cache_[cid] = 1;
    } else {
      hidden_cache_[node_id] = 2;
    }
  } else {
    if (!saw_soft_ancestor && !decided_font && !decided_fg && !decided_bg && !decided_tint) {
      for (uint32_t cid : hard_chain) hidden_cache_[cid] = 0;
    } else {
      hidden_cache_[node_id] = 0;
    }
  }
  if (out_stealth) *out_stealth = stealth;
  return hidden;
}

// `max-width: 0` with an ellipsis is a common way to let a table column shrink. The browser ignores
// it when another cell gives the column its width; we accept only the header cell as proof.
bool StyleEngine::cell_shown_by_header(const DomTree& dom, uint32_t cell_id) const {
  auto is_cell = [](const DomNode* n) {
    return n && n->type == DomNodeType::Element && (n->tag == "td" || n->tag == "th");
  };
  const DomNode* cell = dom.node(cell_id);
  if (!is_cell(cell)) return false;
  uint32_t row = cell->parent;
  uint32_t table = row;
  while (table != 0 && dom.node(table)->tag != "table") table = dom.node(table)->parent;
  if (table == 0) return false;
  uint32_t head_row = dom.query_selector(table, "tr");
  if (head_row == 0 || head_row == row) return false;

  auto has_span = [](const DomNode* n) {
    auto spans = [&](const char* name) { return n->has_attr(name) && n->get_attr_view(name) != "1"; };
    return spans("colspan") || spans("rowspan");
  };
  size_t index = 0;
  for (uint32_t c = dom.node(row)->first_child; c != 0; c = dom.node(c)->next_sibling) {
    const DomNode* n = dom.node(c);
    if (!is_cell(n)) continue;
    if (has_span(n)) return false;
    if (c == cell_id) break;
    ++index;
  }
  for (uint32_t c = dom.node(head_row)->first_child; c != 0; c = dom.node(c)->next_sibling) {
    const DomNode* n = dom.node(c);
    if (!is_cell(n)) continue;
    if (has_span(n)) return false;
    if (index-- == 0) return !compute(dom, c).max_width_only && !is_subtree_hidden(dom, c) &&
                             !trim_sv(dom.text_content(c)).empty();
  }
  return false;
}

// Shops often pair a clipped price for screen readers with an aria-hidden one that people see.
// The clipped copy stays hidden, so the one on screen must not be dropped as well.
bool StyleEngine::is_visual_copy(const DomTree& dom, uint32_t node_id) const {
  const DomNode* n = dom.node(node_id);
  if (!n || n->parent == 0) return false;
  for (uint32_t c = dom.node(n->parent)->first_child; c != 0; c = dom.node(c)->next_sibling) {
    const DomNode* s = dom.node(c);
    if (c != node_id && s->type == DomNodeType::Element && compute(dom, c).stealth_hidden &&
        !trim_sv(dom.text_content(c)).empty()) {
      return true;
    }
  }
  return false;
}

bool StyleEngine::is_subtree_hidden(const DomTree& dom, uint32_t node_id) const {
  if (!is_hidden(dom, node_id)) return false;
  std::vector<uint32_t> stack{node_id};
  while (!stack.empty()) {
    uint32_t cur = stack.back();
    stack.pop_back();
    const DomNode* n = dom.node(cur);
    if (!n) continue;
    if (n->type == DomNodeType::Text) {
      if (!trim_sv(n->text).empty() && !is_hidden(dom, n->parent)) return false;
      continue;
    }
    if (n->type == DomNodeType::Element) {
      if (n->tag == "script" || n->tag == "style" || n->tag == "noscript" || n->tag == "template") {
        continue;
      }
      if (is_hidden(dom, cur) && hidden_cache_[cur] == 1) continue;
    }
    if (n->shadow_root != 0) stack.push_back(n->shadow_root);
    for (uint32_t c = n->first_child; c != 0; c = dom.node(c)->next_sibling) stack.push_back(c);
  }
  return true;
}

std::string StyleEngine::inner_text(const DomTree& dom, uint32_t node_id) const {
  static constexpr std::string_view kBlocks[] = {
      "address", "article", "aside", "blockquote", "body", "caption", "dd", "details", "dialog", "div", "dl", "dt",
      "fieldset", "figcaption", "figure", "footer", "form", "h1", "h2", "h3", "h4", "h5", "h6", "header", "hr",
      "html", "legend", "li", "main", "menu", "nav", "ol", "option", "p", "pre", "search", "section", "summary",
      "table", "tbody", "tfoot", "thead", "tr", "ul"};
  static constexpr std::string_view kSkipped[] = {"script", "style", "template", "noscript", "head", "title",
                                                  "textarea", "iframe", "audio", "video", "canvas"};
  auto one_of = [](const auto& list, std::string_view tag) { return std::ranges::find(list, tag) != std::end(list); };
  const DomNode* root = dom.node(node_id);
  if (!root || root->type != DomNodeType::Element || one_of(kSkipped, root->tag) || !dom.is_connected(node_id)) {
    return dom.text_content(node_id);
  }
  for (uint32_t id = node_id; id != 0; id = dom.node(id)->parent) {
    if (dom.node(id)->type == DomNodeType::Element && compute(dom, id).display == "none") return dom.text_content(node_id);
  }

  std::string out;
  int breaks = 0;  // owed before the next text
  bool space = false;
  auto put = [&](std::string_view text) {
    if (breaks > 0 && !out.empty()) out.append(static_cast<size_t>(breaks), '\n');
    else if (space && !out.empty() && out.back() != '\n' && out.back() != '\t') out += ' ';
    breaks = 0;
    space = false;
    out += text;
  };
  auto walk = [&](auto& self, uint32_t id, bool pre, int depth) -> void {
    const ComputedStyle cs = compute(dom, id);
    if (cs.display == "none" || depth > 512) return;
    const std::string_view tag = dom.node(id)->tag;
    pre = pre || tag == "pre";
    const bool block = !cs.display.starts_with("inline") && cs.display != "contents" &&
                       (one_of(kBlocks, tag) || (is_inline_default(tag) && cs.display == "block"));
    const int gap = tag == "p" ? 2 : block ? 1 : 0;
    if (id != node_id) breaks = std::max(breaks, gap);
    bool cell = false;
    for (uint32_t c = dom.node(id)->first_child; c != 0; c = dom.node(c)->next_sibling) {
      const DomNode* n = dom.node(c);
      if (n->type == DomNodeType::Text) {
        if (cs.visibility == "hidden" || cs.visibility == "collapse") continue;
        if (pre) {
          if (!n->text.empty()) put(n->text);
          continue;
        }
        size_t i = 0;
        while (i < n->text.size()) {
          if (std::isspace(static_cast<unsigned char>(n->text[i]))) { space = true; ++i; continue; }
          size_t end = i;
          while (end < n->text.size() && !std::isspace(static_cast<unsigned char>(n->text[end]))) ++end;
          put(std::string_view(n->text).substr(i, end - i));
          i = end;
        }
      } else if (n->type == DomNodeType::Element) {
        if (n->tag == "br") {
          put("\n");
        } else if (n->tag == "td" || n->tag == "th") {
          if (std::exchange(cell, true)) put("\t");
          self(self, c, pre, depth + 1);
        } else if (!one_of(kSkipped, n->tag)) {
          self(self, c, pre, depth + 1);
        }
      }
    }
    if (id != node_id) breaks = std::max(breaks, gap);
  };
  walk(walk, node_id, false, 0);
  return out;
}

bool StyleEngine::is_hidden(const DomTree& dom, uint32_t node_id) const {
  return check_hidden_internal(dom, node_id, nullptr);
}

bool StyleEngine::is_stealth_hidden(const DomTree& dom, uint32_t node_id) const {
  bool stealth = false;
  (void)check_hidden_internal(dom, node_id, &stealth);
  return stealth;
}

int StyleEngine::effective_z_index(const DomTree& dom, uint32_t node_id) const {
  uint32_t cur = node_id;
  int z = 0;
  size_t guard = 0;
  while (cur != 0 && cur < dom.node_count() && guard++ < 512) {
    const DomNode* n = dom.node(cur);
    if (!n) break;
    if (n->type == DomNodeType::Element) {
      ComputedStyle cs = compute(dom, cur);
      if (cs.has_z_index && cs.position != "static") {
        z = cs.z_index;
      }
    }
    if (n->parent != 0) cur = n->parent;
    else if (n->type == DomNodeType::ShadowRoot && n->shadow_host != 0) cur = n->shadow_host;
    else break;
  }
  return z;
}

OcclusionResult StyleEngine::check_occlusion(const DomTree& dom, uint32_t target_id) const {
  OcclusionResult res;
  if (target_id == 0 || target_id >= dom.node_count()) return res;

  int target_z = effective_z_index(dom, target_id);
  uint32_t best_blocker = 0;
  int best_z = -2147483647;

  for (uint32_t id = 1; id < dom.node_count(); ++id) {
    const DomNode* n = dom.node(id);
    if (!n || n->type != DomNodeType::Element) continue;
    // Skip detached nodes
    if (!dom.is_connected(id)) continue;
    if (is_hidden(dom, id)) continue;

    ComputedStyle cs = compute(dom, id);
    if (cs.pointer_events == "none") continue;

    bool is_modal_dialog =
        (n->tag == "dialog" && n->has_attr("open")) ||
        (to_lower_copy(n->get_attr("aria-modal")) == "true");
    if (!cs.covers_viewport && !is_modal_dialog) continue;

    // Never occlude self or descendants (including Shadow DOM descendants!)
    if (dom.contains(id, target_id, /*pierce_shadow=*/true)) continue;

    int ov_z = cs.has_z_index ? cs.z_index : effective_z_index(dom, id);
    if (is_modal_dialog && ov_z == 0 && !cs.covers_viewport) ov_z = 1;

    if (ov_z > target_z || (ov_z == target_z && id > target_id)) {
      if (best_blocker == 0 || ov_z > best_z || (ov_z == best_z && id > best_blocker)) {
        best_blocker = id;
        best_z = ov_z;
      }
    }
  }

  if (best_blocker != 0) {
    const DomNode* b = dom.node(best_blocker);
    std::string desc = "<" + b->tag;
    std::string bid = b->get_attr("id");
    if (!bid.empty()) desc += "#" + bid;
    std::string cls = b->get_attr("class");
    if (!cls.empty()) {
      size_t sp = cls.find(' ');
      desc += "." + (sp == std::string::npos ? cls : cls.substr(0, sp));
    }
    desc += ">";
    std::string txt = SecurityPolicy::sanitize_untrusted_text(dom.text_content(best_blocker), true);
    if (!txt.empty()) {
      if (txt.size() > 60) txt.resize(60);
      desc += " " + txt;
    }
    res.occluded = true;
    res.blocker_id = best_blocker;
    res.blocker_desc = std::move(desc);
  }
  return res;
}

std::vector<uint32_t> StyleEngine::find_active_overlays(const DomTree& dom) const {
  std::vector<std::pair<int, uint32_t>> found;
  for (uint32_t id = 1; id < dom.node_count(); ++id) {
    const DomNode* n = dom.node(id);
    if (!n || n->type != DomNodeType::Element) continue;
    if (!dom.is_connected(id)) continue;
    if (is_hidden(dom, id)) continue;

    ComputedStyle cs = compute(dom, id);
    if (cs.pointer_events == "none") continue;

    std::string role = to_lower_copy(n->get_attr("role"));
    bool is_modal_dialog =
        (n->tag == "dialog" && n->has_attr("open")) ||
        (to_lower_copy(n->get_attr("aria-modal")) == "true") ||
        (role == "dialog" || role == "alertdialog");
    if (!cs.covers_viewport && !is_modal_dialog) continue;

    int ov_z = cs.has_z_index ? cs.z_index : effective_z_index(dom, id);
    found.emplace_back(ov_z, id);
  }
  std::sort(found.begin(), found.end(), [](const auto& a, const auto& b) {
    if (a.first != b.first) return a.first > b.first;
    return a.second > b.second;
  });
  std::vector<uint32_t> out;
  out.reserve(found.size());
  for (const auto& [z, id] : found) out.push_back(id);
  return out;
}

bool StyleEngine::has_visible_busy_indicator(const DomTree& dom) const {
  for (uint32_t id = 1; id < dom.node_count(); ++id) {
    const DomNode* n = dom.node(id);
    if (!n || n->type != DomNodeType::Element) continue;
    if (n->attrs.empty()) continue;
    if (to_lower_copy(n->get_attr_view("aria-busy")) == "true" ||
        to_lower_copy(n->get_attr_view("role")) == "progressbar") {
      if (dom.is_connected(id) && !is_hidden(dom, id)) return true;
    }
  }
  return false;
}

}  // namespace aib
