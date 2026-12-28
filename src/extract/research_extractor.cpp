#include "extract/media_inspector.hpp"
#include "extract/pdf_extractor.hpp"
#include "extract/research_extractor.hpp"

#include <algorithm>
#include <cctype>
#include <cmath>
#include <cstdlib>
#include <iomanip>
#include <sstream>
#include <unordered_set>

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

std::string clean_text(std::string_view s, size_t max_len = 0) {
  std::string out = SecurityPolicy::sanitize_untrusted_text(s, true);
  if (max_len > 0 && out.size() > max_len) {
    out.resize(max_len);
    out += "...";
  }
  return out;
}

std::string j_str(const Json& j, const char* key, const std::string& def = {}) {
  if (!j.is_object()) return def;
  const Json* it = j.find(key);
  if (!it || it->is_null()) return def;
  if (it->is_string()) return it->as_string_ref();
  if (it->is_number_integer()) return std::to_string(it->as_int());
  if (it->is_number_float()) return std::to_string(it->as_double());
  return def;
}

// Helper for YouTube's ubiquitous {"simpleText": "..."} or {"runs": [{"text": "..."}]} objects!
std::string yt_text(const Json& j) {
  if (j.is_string()) return j.as_string_ref();
  if (!j.is_object()) return {};
  if (const Json* it = j.find("simpleText"); it && it->is_string()) {
    return it->as_string_ref();
  }
  if (const Json* it = j.find("runs"); it && it->is_array()) {
    std::string out;
    for (const auto& r : it->as_array()) {
      if (r.is_object()) {
        if (const Json* t = r.find("text"); t && t->is_string()) {
          out += t->as_string_ref();
        }
      }
    }
    return out;
  }
  if (const Json* it = j.find("content"); it && it->is_string()) {
    return it->as_string_ref();
  }
  return {};
}

std::string format_timestamp(double sec) {
  if (sec < 0) sec = 0;
  int total = static_cast<int>(sec);
  int h = total / 3600;
  int m = (total % 3600) / 60;
  int s = total % 60;
  std::ostringstream oss;
  if (h > 0) {
    oss << h << ":" << std::setw(2) << std::setfill('0') << m << ":"
        << std::setw(2) << std::setfill('0') << s;
  } else {
    oss << std::setw(2) << std::setfill('0') << m << ":"
        << std::setw(2) << std::setfill('0') << s;
  }
  return oss.str();
}

void append_utf8(std::string& out, uint32_t cp) {
  if (cp > 0 && cp < 0x80) {
    out.push_back(static_cast<char>(cp));
  } else if (cp >= 0x80 && cp < 0x800) {
    out.push_back(static_cast<char>(0xC0 | (cp >> 6)));
    out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
  } else if (cp >= 0x800 && cp < 0x10000) {
    out.push_back(static_cast<char>(0xE0 | (cp >> 12)));
    out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
    out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
  } else if (cp >= 0x10000 && cp <= 0x10FFFF) {
    out.push_back(static_cast<char>(0xF0 | (cp >> 18)));
    out.push_back(static_cast<char>(0x80 | ((cp >> 12) & 0x3F)));
    out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
    out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
  }
}

std::string_view extract_path_basename(std::string_view path) {
  while (!path.empty() && path.back() == '/') path.remove_suffix(1);
  size_t slash = path.rfind('/');
  return slash == std::string_view::npos ? path : path.substr(slash + 1);
}

std::string infer_code_language_from_path(std::string_view path) {
  std::string base = to_lower_copy(extract_path_basename(path));
  if (base == "cmakelists.txt") return "cmake";
  if (base == "makefile" || base == "gnumakefile") return "makefile";
  if (base == "dockerfile") return "dockerfile";
  size_t dot = base.rfind('.');
  if (dot == std::string::npos || dot + 1 >= base.size()) return {};
  std::string_view ext = std::string_view(base).substr(dot + 1);
  if (ext == "c" || ext == "h") return "c";
  if (ext == "cc" || ext == "cpp" || ext == "cxx" || ext == "hpp" || ext == "hh" || ext == "hxx") return "cpp";
  if (ext == "py") return "python";
  if (ext == "js" || ext == "mjs" || ext == "cjs") return "javascript";
  if (ext == "ts" || ext == "tsx") return "typescript";
  if (ext == "jsx") return "jsx";
  if (ext == "rs") return "rust";
  if (ext == "go") return "go";
  if (ext == "java") return "java";
  if (ext == "kt") return "kotlin";
  if (ext == "rb") return "ruby";
  if (ext == "php") return "php";
  if (ext == "sh" || ext == "bash" || ext == "zsh") return "bash";
  if (ext == "json") return "json";
  if (ext == "yaml" || ext == "yml") return "yaml";
  if (ext == "toml") return "toml";
  if (ext == "xml") return "xml";
  if (ext == "html" || ext == "htm") return "html";
  if (ext == "css") return "css";
  if (ext == "sql") return "sql";
  if (ext == "md" || ext == "markdown") return "markdown";
  if (ext == "cmake") return "cmake";
  if (ext == "csv") return "csv";
  if (ext == "ini" || ext == "cfg") return "ini";
  if (ext == "diff" || ext == "patch") return "diff";
  return {};
}

std::string normalize_gh_language(std::string_view lang) {
  std::string s;
  s.reserve(lang.size());
  for (char c : lang) {
    if (c == ' ' || c == '\t') continue;
    s.push_back(static_cast<char>(std::tolower(static_cast<unsigned char>(c))));
  }
  if (s == "c++") return "cpp";
  if (s == "c#") return "csharp";
  if (s == "shell") return "bash";
  return s;
}

std::string unescape_js_single_quoted(std::string_view raw) {
  auto hex = [](char c) -> int {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
  };
  std::string out;
  out.reserve(raw.size());
  for (size_t i = 0; i < raw.size(); ++i) {
    if (raw[i] == '\\' && i + 1 < raw.size()) {
      char nx = raw[i + 1];
      if (nx == 'x' && i + 3 < raw.size()) {
        int h = hex(raw[i + 2]), l = hex(raw[i + 3]);
        if (h >= 0 && l >= 0) {
          out.push_back(static_cast<char>((h << 4) | l));
          i += 3;
          continue;
        }
      } else if (nx == 'u' && i + 5 < raw.size()) {
        int h0 = hex(raw[i + 2]), h1 = hex(raw[i + 3]), h2 = hex(raw[i + 4]), h3 = hex(raw[i + 5]);
        if (h0 >= 0 && h1 >= 0 && h2 >= 0 && h3 >= 0) {
          uint32_t cp = static_cast<uint32_t>((h0 << 12) | (h1 << 8) | (h2 << 4) | h3);
          append_utf8(out, cp);
          i += 5;
          continue;
        }
      } else if (nx == '\'' || nx == '"' || nx == '\\' || nx == '/') {
        out.push_back(nx);
        ++i;
        continue;
      } else if (nx == 'n') {
        out.push_back('\n');
        ++i;
        continue;
      } else if (nx == 'r') {
        out.push_back('\r');
        ++i;
        continue;
      } else if (nx == 't') {
        out.push_back('\t');
        ++i;
        continue;
      }
    }
    out.push_back(raw[i]);
  }
  return out;
}

// Parse HH:MM:SS.mmm or MM:SS.mmm timestamp to seconds
double parse_vtt_time(std::string_view ts) {
  ts = trim_sv(ts);
  std::string s(ts);
  std::replace(s.begin(), s.end(), ',', '.');
  std::vector<double> parts;
  size_t pos = 0;
  while (pos < s.size()) {
    size_t col = s.find(':', pos);
    std::string p = col == std::string::npos ? s.substr(pos) : s.substr(pos, col - pos);
    parts.push_back(std::strtod(p.c_str(), nullptr));
    if (col == std::string::npos) break;
    pos = col + 1;
  }
  if (parts.size() == 3) return parts[0] * 3600.0 + parts[1] * 60.0 + parts[2];
  if (parts.size() == 2) return parts[0] * 60.0 + parts[1];
  if (parts.size() == 1) return parts[0];
  return 0.0;
}

std::string strip_xml_tags(std::string_view s) {
  std::string out;
  out.reserve(s.size());
  for (size_t i = 0; i < s.size(); ++i) {
    if (s[i] == '<') {
      size_t gt = s.find('>', i + 1);
      if (gt == std::string_view::npos) break;
      // Preserve word boundary on <br> / <br/> tags inside captions or feed summaries
      if (gt > i + 2 && (s[i + 1] == 'b' || s[i + 1] == 'B') &&
          (s[i + 2] == 'r' || s[i + 2] == 'R') &&
          (i + 3 == gt || s[i + 3] == '/' || std::isspace(static_cast<unsigned char>(s[i + 3])))) {
        if (!out.empty() && !std::isspace(static_cast<unsigned char>(out.back()))) {
          out.push_back(' ');
        }
      }
      i = gt;
      continue;
    }
    out.push_back(s[i]);
  }
  return out;
}

std::string extract_xml_tag_content(std::string_view block, std::string_view tag_name) {
  std::string open = "<" + std::string(tag_name);
  size_t search_pos = 0;
  while (search_pos < block.size()) {
    size_t pos = block.find(open, search_pos);
    if (pos == std::string_view::npos) return {};
    size_t after = pos + open.size();
    // Enforce exact XML tag name boundary so <link never matches <linkify>!
    if (after < block.size()) {
      char next_c = block[after];
      if (next_c != '>' && next_c != '/' && !std::isspace(static_cast<unsigned char>(next_c))) {
        search_pos = after;
        continue;
      }
    }
    size_t gt = block.find('>', after);
    if (gt == std::string_view::npos) return {};
    if (gt > pos && block[gt - 1] == '/') {
      search_pos = gt + 1;
      continue;  // skip self-closing and look for a non-empty tag if present
    }
    std::string close = "</" + std::string(tag_name) + ">";
    size_t end = block.find(close, gt + 1);
    if (end == std::string_view::npos) return {};
    std::string_view inner = trim_sv(block.substr(gt + 1, end - gt - 1));
    if (inner.starts_with("<![CDATA[") && inner.ends_with("]]>")) {
      inner = inner.substr(9, inner.size() - 12);
    }
    return ResearchExtractor::decode_xml_entities(strip_xml_tags(inner));
  }
  return {};
}

std::string extract_xml_attr(std::string_view tag_header, std::string_view attr_name) {
  if (attr_name.empty()) return {};
  size_t i = 0;
  // Skip leading '<' and tag name
  if (i < tag_header.size() && tag_header[i] == '<') ++i;
  while (i < tag_header.size() && !std::isspace(static_cast<unsigned char>(tag_header[i])) &&
         tag_header[i] != '>' && tag_header[i] != '/') {
    ++i;
  }
  while (i < tag_header.size()) {
    while (i < tag_header.size() && std::isspace(static_cast<unsigned char>(tag_header[i]))) ++i;
    if (i >= tag_header.size() || tag_header[i] == '>' || tag_header[i] == '/') break;
    size_t ns = i;
    while (i < tag_header.size() && !std::isspace(static_cast<unsigned char>(tag_header[i])) &&
           tag_header[i] != '=' && tag_header[i] != '>' && tag_header[i] != '/') {
      ++i;
    }
    std::string_view cur_name = tag_header.substr(ns, i - ns);
    while (i < tag_header.size() && std::isspace(static_cast<unsigned char>(tag_header[i]))) ++i;
    if (i >= tag_header.size() || tag_header[i] != '=') continue;
    ++i;
    while (i < tag_header.size() && std::isspace(static_cast<unsigned char>(tag_header[i]))) ++i;
    if (i >= tag_header.size()) break;
    std::string_view cur_val;
    if (tag_header[i] == '"' || tag_header[i] == '\'') {
      char q = tag_header[i++];
      size_t vs = i;
      size_t ve = tag_header.find(q, vs);
      if (ve == std::string_view::npos) break;
      cur_val = tag_header.substr(vs, ve - vs);
      i = ve + 1;
    } else {
      size_t vs = i;
      while (i < tag_header.size() && !std::isspace(static_cast<unsigned char>(tag_header[i])) &&
             tag_header[i] != '>' && tag_header[i] != '/') {
        ++i;
      }
      cur_val = tag_header.substr(vs, i - vs);
    }
    if (cur_name == attr_name) {
      return ResearchExtractor::decode_xml_entities(cur_val);
    }
  }
  return {};
}

// Parse description chapters like "00:00 Intro" or "1:23:45 Conclusion"
std::vector<YouTubeChapter> parse_chapters_from_description(std::string_view desc) {
  std::vector<YouTubeChapter> out;
  size_t pos = 0;
  while (pos < desc.size() && out.size() < 40) {
    size_t nl = desc.find('\n', pos);
    std::string_view line = trim_sv(nl == std::string_view::npos ? desc.substr(pos)
                                                                  : desc.substr(pos, nl - pos));
    pos = (nl == std::string_view::npos) ? desc.size() : nl + 1;
    if (line.size() < 5) continue;

    // Look for leading timestamp e.g. 0:00, 00:00, 1:02:03
    size_t i = 0;
    int colons = 0;
    while (i < line.size() && (std::isdigit(static_cast<unsigned char>(line[i])) || line[i] == ':')) {
      if (line[i] == ':') ++colons;
      ++i;
    }
    if (colons >= 1 && colons <= 2 && i >= 4 && i < line.size() &&
        (line[i] == ' ' || line[i] == '-' || line[i] == '\t')) {
      std::string ts(line.substr(0, i));
      std::string_view rest = trim_sv(line.substr(i));
      if (!rest.empty() && (rest.front() == '-' || rest.front() == ':' || rest.front() == '|')) {
        rest = trim_sv(rest.substr(1));
      }
      if (!rest.empty()) {
        out.push_back({ts, clean_text(rest, 120)});
      }
    }
  }
  return out;
}

// Recursively collect YouTube videoRenderer / compactVideoRenderer / gridVideoRenderer / reelItemRenderer
void collect_yt_videos_recursive(const Json& node,
                                 std::vector<YouTubeVideoCard>& out,
                                 std::unordered_set<std::string>& seen,
                                 int depth = 0) {
  if (depth > 18 || out.size() >= 30) return;
  if (node.is_array()) {
    for (const auto& el : node.as_array()) {
      collect_yt_videos_recursive(el, out, seen, depth + 1);
      if (out.size() >= 30) return;
    }
    return;
  }
  if (!node.is_object()) return;

  for (const char* key : {"videoRenderer", "compactVideoRenderer", "gridVideoRenderer",
                          "playlistVideoRenderer", "reelItemRenderer"}) {
    const Json* it = node.find(key);
    if (it && it->is_object()) {
      const auto& v = *it;
      std::string vid = j_str(v, "videoId");
      if (!vid.empty() && seen.insert(vid).second) {
        YouTubeVideoCard card;
        card.video_id = vid;
        card.url = (std::string_view(key) == "reelItemRenderer")
                       ? ("https://www.youtube.com/shorts/" + vid)
                       : ("https://www.youtube.com/watch?v=" + vid);
        card.title = clean_text(yt_text(v.contains("title") ? v["title"] :
                                        (v.contains("headline") ? v["headline"] : Json{})), 180);
        if (v.contains("ownerText")) card.channel = clean_text(yt_text(v["ownerText"]), 80);
        else if (v.contains("longBylineText")) card.channel = clean_text(yt_text(v["longBylineText"]), 80);
        else if (v.contains("shortBylineText")) card.channel = clean_text(yt_text(v["shortBylineText"]), 80);
        if (v.contains("viewCountText")) card.views = clean_text(yt_text(v["viewCountText"]), 40);
        else if (v.contains("shortViewCountText")) card.views = clean_text(yt_text(v["shortViewCountText"]), 40);
        if (v.contains("lengthText")) card.duration = clean_text(yt_text(v["lengthText"]), 24);
        if (v.contains("publishedTimeText")) card.published = clean_text(yt_text(v["publishedTimeText"]), 40);
        if (v.contains("detailedMetadataSnippets") && v["detailedMetadataSnippets"].is_array() &&
            !v["detailedMetadataSnippets"].empty()) {
          const auto& sn = v["detailedMetadataSnippets"][0];
          if (sn.contains("snippetText")) card.snippet = clean_text(yt_text(sn["snippetText"]), 200);
        } else if (v.contains("descriptionSnippet")) {
          card.snippet = clean_text(yt_text(v["descriptionSnippet"]), 200);
        }
        if (!card.title.empty()) out.push_back(std::move(card));
      }
      return;
    }
  }

  // Modern 2024-2026 YouTube ViewModel renderers (lockupViewModel / shortsLockupViewModel)
  if (const Json* it = node.find("lockupViewModel"); it && it->is_object()) {
    const auto& v = *it;
    std::string vid = j_str(v, "contentId");
    if (!vid.empty() && seen.insert(vid).second) {
      YouTubeVideoCard card;
      card.video_id = vid;
      card.url = "https://www.youtube.com/watch?v=" + vid;
      if (v.contains("metadata") && v["metadata"].is_object() &&
          v["metadata"].contains("lockupMetadataViewModel") &&
          v["metadata"]["lockupMetadataViewModel"].is_object()) {
        const auto& md = v["metadata"]["lockupMetadataViewModel"];
        if (md.contains("title")) card.title = clean_text(yt_text(md["title"]), 180);
        if (md.contains("metadata") && md["metadata"].is_object() &&
            md["metadata"].contains("contentMetadataViewModel") &&
            md["metadata"]["contentMetadataViewModel"].is_object()) {
          const auto& cmd = md["metadata"]["contentMetadataViewModel"];
          if (cmd.contains("metadataRows") && cmd["metadataRows"].is_array()) {
            for (const auto& row : cmd["metadataRows"].as_array()) {
              if (!row.is_object() || !row.contains("metadataParts") || !row["metadataParts"].is_array()) continue;
              for (const auto& part : row["metadataParts"].as_array()) {
                if (!part.is_object() || !part.contains("text")) continue;
                std::string t = clean_text(yt_text(part["text"]), 80);
                if (t.empty()) continue;
                if (card.channel.empty()) card.channel = t;
                else if (t.find("view") != std::string::npos && card.views.empty()) card.views = t;
                else if (t.find("ago") != std::string::npos && card.published.empty()) card.published = t;
              }
            }
          }
        }
      }
      if (!card.title.empty()) out.push_back(std::move(card));
    }
    return;
  }
  if (const Json* it = node.find("shortsLockupViewModel"); it && it->is_object()) {
    const auto& v = *it;
    std::string vid;
    if (v.contains("onTap") && v["onTap"].is_object() &&
        v["onTap"].contains("innertubeCommand") && v["onTap"]["innertubeCommand"].is_object() &&
        v["onTap"]["innertubeCommand"].contains("reelWatchEndpoint") &&
        v["onTap"]["innertubeCommand"]["reelWatchEndpoint"].is_object()) {
      vid = j_str(v["onTap"]["innertubeCommand"]["reelWatchEndpoint"], "videoId");
    }
    if (!vid.empty() && seen.insert(vid).second) {
      YouTubeVideoCard card;
      card.video_id = vid;
      card.url = "https://www.youtube.com/shorts/" + vid;
      if (v.contains("overlayMetadata") && v["overlayMetadata"].is_object()) {
        const auto& om = v["overlayMetadata"];
        if (om.contains("primaryText")) card.title = clean_text(yt_text(om["primaryText"]), 180);
        if (om.contains("secondaryText")) card.views = clean_text(yt_text(om["secondaryText"]), 40);
      }
      if (!card.title.empty()) out.push_back(std::move(card));
    }
    return;
  }

  for (const auto& [k, val] : node.as_object()) {
    if (val.is_object() || val.is_array()) {
      collect_yt_videos_recursive(val, out, seen, depth + 1);
      if (out.size() >= 30) return;
    }
  }
}

void collect_yt_chapters_recursive(const Json& node,
                                   std::vector<YouTubeChapter>& out,
                                   int depth = 0) {
  if (depth > 16 || out.size() >= 40) return;
  if (node.is_array()) {
    for (const auto& el : node.as_array()) collect_yt_chapters_recursive(el, out, depth + 1);
    return;
  }
  if (!node.is_object()) return;
  if (const Json* it = node.find("chapterRenderer"); it && it->is_object()) {
    std::string title = clean_text(yt_text((*it)["title"]), 120);
    int64_t ms = it->value_int("timeRangeStartMillis", 0);
    if (!title.empty()) out.push_back({format_timestamp(ms / 1000.0), title});
    return;
  }
  if (const Json* it = node.find("macroMarkersListItemRenderer"); it && it->is_object()) {
    std::string title = clean_text(yt_text((*it)["title"]), 120);
    std::string ts = clean_text(yt_text((*it)["timeDescription"]), 24);
    if (!title.empty()) out.push_back({ts, title});
    return;
  }
  for (const auto& [k, val] : node.as_object()) {
    if (val.is_object() || val.is_array()) {
      collect_yt_chapters_recursive(val, out, depth + 1);
    }
  }
}

void enrich_yt_watch_metadata(const Json& node, YouTubeVideoData& v, int depth = 0) {
  if (depth > 18) return;
  if (node.is_array()) {
    for (const auto& el : node.as_array()) enrich_yt_watch_metadata(el, v, depth + 1);
    return;
  }
  if (!node.is_object()) return;

  // Subscriber count from videoOwnerRenderer
  if (v.subscribers.empty()) {
    if (const Json* it = node.find("videoOwnerRenderer"); it && it->is_object()) {
      if (it->contains("subscriberCountText")) {
        v.subscribers = clean_text(yt_text((*it)["subscriberCountText"]), 48);
      }
    }
  }
  // Like count from segmentedLikeDislikeButtonViewModel / toggleButtonViewModel
  if (v.likes.empty()) {
    if (const Json* it = node.find("likeButtonViewModel"); it && it->is_object()) {
      if (it->contains("toggleButtonViewModel") && (*it)["toggleButtonViewModel"].is_object()) {
        const auto& tb = (*it)["toggleButtonViewModel"];
        if (tb.contains("toggleButtonViewModel") && tb["toggleButtonViewModel"].is_object() &&
            tb["toggleButtonViewModel"].contains("defaultButtonViewModel") &&
            tb["toggleButtonViewModel"]["defaultButtonViewModel"].is_object() &&
            tb["toggleButtonViewModel"]["defaultButtonViewModel"].contains("buttonViewModel") &&
            tb["toggleButtonViewModel"]["defaultButtonViewModel"]["buttonViewModel"].is_object()) {
          v.likes = clean_text(j_str(tb["toggleButtonViewModel"]["defaultButtonViewModel"]["buttonViewModel"], "title"), 32);
        }
      }
    }
  }
  // Comments count + teaser comment from commentsEntryPointHeaderRenderer
  if (const Json* it = node.find("commentsEntryPointHeaderRenderer"); it && it->is_object()) {
    if (v.comments_count.empty() && it->contains("commentCount")) {
      v.comments_count = clean_text(yt_text((*it)["commentCount"]), 32);
    }
    if (v.top_comments.size() < 5 && it->contains("contentRenderer") && (*it)["contentRenderer"].is_object() &&
        (*it)["contentRenderer"].contains("commentsEntryPointTeaserRenderer") &&
        (*it)["contentRenderer"]["commentsEntryPointTeaserRenderer"].is_object()) {
      const auto& tr = (*it)["contentRenderer"]["commentsEntryPointTeaserRenderer"];
      if (tr.contains("teaserContent")) {
        std::string tc = clean_text(yt_text(tr["teaserContent"]), 280);
        if (!tc.empty()) v.top_comments.push_back(std::move(tc));
      }
    }
  }

  for (const auto& [k, val] : node.as_object()) {
    if (val.is_object() || val.is_array()) {
      enrich_yt_watch_metadata(val, v, depth + 1);
    }
  }
}

// Parse Reddit JSON (either Listing object or [postListing, commentsListing] array)
bool parse_reddit_json(const Json& j, const ParsedUrl& page_url, SocialThreadData& out) {
  out.platform = "reddit";
  out.url = page_url.href;

  auto collect_comments = [](auto& self, const Json& children, int depth,
                             std::vector<SocialComment>& dst) -> void {
    if (!children.is_array() || depth > 8 || dst.size() >= 60) return;
    for (const auto& item : children.as_array()) {
      if (!item.is_object() || j_str(item, "kind") != "t1") continue;
      if (!item.contains("data") || !item["data"].is_object()) continue;
      const auto& d = item["data"];
      SocialComment c;
      c.author = clean_text(j_str(d, "author", "[deleted]"), 60);
      if (d.contains("score") && d["score"].is_number_integer()) {
        c.score = std::to_string(d["score"].as_int());
      }
      c.depth = depth;
      c.text = clean_text(j_str(d, "body"), 600);
      if (!c.text.empty()) dst.push_back(std::move(c));
      if (d.contains("replies") && d["replies"].is_object() &&
          d["replies"].contains("data") && d["replies"]["data"].contains("children")) {
        self(self, d["replies"]["data"]["children"], depth + 1, dst);
      }
      if (dst.size() >= 60) return;
    }
  };

  if (j.is_array() && j.size() >= 1 && j[0].is_object() && j_str(j[0], "kind") == "Listing" &&
      j[0].contains("data") && j[0]["data"].is_object() && j[0]["data"].contains("children")) {
    const auto& pdata = j[0]["data"]["children"];
    if (pdata.is_array() && !pdata.empty() && pdata[0].is_object() &&
        pdata[0].contains("data") && pdata[0]["data"].is_object()) {
      const auto& d = pdata[0]["data"];
      out.community = j_str(d, "subreddit_name_prefixed");
      if (out.community.empty() && !j_str(d, "subreddit").empty()) {
        out.community = "r/" + j_str(d, "subreddit");
      }
      out.title = clean_text(j_str(d, "title"), 240);
      out.author = clean_text(j_str(d, "author"), 80);
      if (d.contains("score")) out.score = j_str(d, "score");
      if (d.contains("num_comments")) out.comments_count = j_str(d, "num_comments");
      out.flair = clean_text(j_str(d, "link_flair_text"), 60);
      out.external_url = j_str(d, "url");
      out.body = clean_text(j_str(d, "selftext"), 4000);
    }
    if (j.size() >= 2 && j[1].is_object() && j[1].contains("data") && j[1]["data"].is_object() &&
        j[1]["data"].contains("children")) {
      collect_comments(collect_comments, j[1]["data"]["children"], 0, out.comments);
    }
    return !out.title.empty() || !out.comments.empty();
  }

  if (j.is_object() && j_str(j, "kind") == "Listing" && j.contains("data") && j["data"].is_object() &&
      j["data"].contains("children") && j["data"]["children"].is_array()) {
    int rank = 1;
    for (const auto& item : j["data"]["children"].as_array()) {
      if (!item.is_object() || !item.contains("data") || !item["data"].is_object()) continue;
      const auto& d = item["data"];
      SocialPostItem pi;
      pi.rank = rank++;
      pi.id = j_str(d, "id");
      pi.title = clean_text(j_str(d, "title"), 200);
      pi.author = clean_text(j_str(d, "author"), 60);
      pi.community = j_str(d, "subreddit_name_prefixed");
      if (pi.community.empty() && !j_str(d, "subreddit").empty()) {
        pi.community = "r/" + j_str(d, "subreddit");
      }
      if (out.community.empty()) out.community = pi.community;
      pi.score = j_str(d, "score");
      pi.comments_count = j_str(d, "num_comments");
      pi.flair = clean_text(j_str(d, "link_flair_text"), 50);
      pi.domain = j_str(d, "domain");
      pi.url = j_str(d, "url");
      std::string perm = j_str(d, "permalink");
      if (!perm.empty()) pi.permalink = "https://www.reddit.com" + perm;
      pi.snippet = clean_text(j_str(d, "selftext"), 180);
      if (!pi.title.empty()) out.items.push_back(std::move(pi));
      if (out.items.size() >= 30) break;
    }
    return !out.items.empty();
  }
  return false;
}

// Parse HN Algolia JSON search response
bool parse_hn_algolia_json(const Json& j, const ParsedUrl& page_url, SocialThreadData& out) {
  if (!j.is_object() || !j.contains("hits") || !j["hits"].is_array()) return false;
  out.platform = "hackernews";
  out.url = page_url.href;
  out.title = "Hacker News Search: " + j_str(j, "query");
  int rank = 1;
  for (const auto& h : j["hits"].as_array()) {
    if (!h.is_object()) continue;
    SocialPostItem pi;
    pi.rank = rank++;
    pi.id = j_str(h, "objectID");
    pi.title = clean_text(j_str(h, "title"), 200);
    if (pi.title.empty()) pi.title = clean_text(j_str(h, "story_title"), 200);
    pi.author = clean_text(j_str(h, "author"), 60);
    pi.score = j_str(h, "points");
    pi.comments_count = j_str(h, "num_comments");
    pi.created = j_str(h, "created_at");
    pi.url = j_str(h, "url");
    if (!pi.id.empty()) pi.permalink = "https://news.ycombinator.com/item?id=" + pi.id;
    pi.snippet = clean_text(j_str(h, "comment_text"), 220);
    if (!pi.title.empty() || !pi.snippet.empty()) out.items.push_back(std::move(pi));
    if (out.items.size() >= 30) break;
  }
  return !out.items.empty();
}

// Parse Bluesky ATProto public API JSON (getPostThread / getAuthorFeed / searchPosts)
bool parse_bluesky_json(const Json& j, const ParsedUrl& page_url, SocialThreadData& out) {
  if (!j.is_object()) return false;
  if (j.contains("thread") && j["thread"].is_object() && j["thread"].contains("post")) {
    out.platform = "bluesky";
    out.url = page_url.href;
    const auto& post = j["thread"]["post"];
    if (post.contains("author")) {
      out.author = clean_text(j_str(post["author"], "displayName") + " (@" +
                              j_str(post["author"], "handle") + ")", 100);
    }
    if (post.contains("record")) {
      out.body = clean_text(j_str(post["record"], "text"), 2000);
      out.created = j_str(post["record"], "createdAt");
    }
    out.score = j_str(post, "likeCount");
    out.comments_count = j_str(post, "replyCount");
    auto walk_replies = [](auto& self, const Json& arr, int depth,
                           std::vector<SocialComment>& dst) -> void {
      if (!arr.is_array() || depth > 6 || dst.size() >= 50) return;
      for (const auto& r : arr.as_array()) {
        if (!r.is_object() || !r.contains("post")) continue;
        const auto& rp = r["post"];
        SocialComment c;
        if (rp.contains("author")) c.author = "@" + j_str(rp["author"], "handle");
        c.score = j_str(rp, "likeCount");
        c.depth = depth;
        if (rp.contains("record")) c.text = clean_text(j_str(rp["record"], "text"), 500);
        if (!c.text.empty()) dst.push_back(std::move(c));
        if (r.contains("replies")) self(self, r["replies"], depth + 1, dst);
      }
    };
    if (j["thread"].contains("replies")) {
      walk_replies(walk_replies, j["thread"]["replies"], 0, out.comments);
    }
    return true;
  }
  if ((j.contains("feed") && j["feed"].is_array()) || (j.contains("posts") && j["posts"].is_array())) {
    out.platform = "bluesky";
    out.url = page_url.href;
    const auto& arr = j.contains("feed") ? j["feed"] : j["posts"];
    int rank = 1;
    for (const auto& item : arr.as_array()) {
      const auto& p = item.contains("post") ? item["post"] : item;
      if (!p.is_object()) continue;
      SocialPostItem pi;
      pi.rank = rank++;
      if (p.contains("author")) pi.author = "@" + j_str(p["author"], "handle");
      if (p.contains("record")) {
        pi.title = clean_text(j_str(p["record"], "text"), 220);
        pi.created = j_str(p["record"], "createdAt");
      }
      pi.score = j_str(p, "likeCount");
      pi.comments_count = j_str(p, "replyCount");
      if (!pi.title.empty()) out.items.push_back(std::move(pi));
      if (out.items.size() >= 30) break;
    }
    return !out.items.empty();
  }
  return false;
}

// Parse X / Twitter syndication JSON
bool parse_twitter_json(const Json& j, const ParsedUrl& page_url, SocialThreadData& out) {
  if (!j.is_object() || !j.contains("text") || !j.contains("user") || !j["user"].is_object()) return false;
  out.platform = "twitter";
  out.url = page_url.href;
  const auto& u = j["user"];
  out.author = clean_text(j_str(u, "name") + " (@" + j_str(u, "screen_name") + ")", 100);
  out.body = clean_text(j_str(j, "text"), 2000);
  out.created = j_str(j, "created_at");
  out.score = j_str(j, "favorite_count");
  out.comments_count = j_str(j, "conversation_count");
  return true;
}

// Parse Wikipedia OpenSearch JSON API: ["query", [titles...], [descs...], [urls...]]
bool parse_wikipedia_opensearch_json(const Json& j, const ParsedUrl& page_url, SocialThreadData& out) {
  if (!j.is_array() || j.size() != 4 || !j[0].is_string() ||
      !j[1].is_array() || !j[2].is_array() || !j[3].is_array()) {
    return false;
  }
  out.platform = "wikipedia_search";
  out.url = page_url.href;
  out.title = "Wikipedia Search: " + clean_text(j[0].as_string_ref(), 120);
  size_t n = std::min({j[1].size(), j[3].size(), size_t(25)});
  for (size_t i = 0; i < n; ++i) {
    if (!j[1][i].is_string() || !j[3][i].is_string()) continue;
    SocialPostItem pi;
    pi.rank = static_cast<int>(i + 1);
    pi.title = clean_text(j[1][i].as_string_ref(), 200);
    pi.url = j[3][i].as_string_ref();
    if (i < j[2].size() && j[2][i].is_string()) {
      pi.snippet = clean_text(j[2][i].as_string_ref(), 220);
    }
    if (!pi.title.empty()) out.items.push_back(std::move(pi));
  }
  return !out.items.empty();
}

// Parse Wikipedia full-text search: {"query": {"search": [{"title", "snippet" (HTML), ...}]}}
bool parse_wikipedia_search_json(const Json& j, const ParsedUrl& page_url, SocialThreadData& out) {
  const Json* query = j.is_object() ? j.find("query") : nullptr;
  const Json* hits = query && query->is_object() ? query->find("search") : nullptr;
  if (!hits || !hits->is_array()) return false;
  out.platform = "wikipedia_search";
  out.url = page_url.href;
  out.title = "Wikipedia Search";
  for (const auto& h : hits->as_array()) {
    SocialPostItem pi;
    std::string title = j_str(h, "title");
    if (title.empty()) continue;
    pi.rank = static_cast<int>(out.items.size() + 1);
    pi.title = clean_text(title, 200);
    std::replace(title.begin(), title.end(), ' ', '_');
    pi.url = "https://" + page_url.host + "/wiki/" + url_encode_component(title);
    std::string snippet;
    bool in_tag = false;
    for (char c : j_str(h, "snippet")) {
      if (c == '<') in_tag = true;
      else if (c == '>') in_tag = false;
      else if (!in_tag) snippet.push_back(c);
    }
    pi.snippet = clean_text(ResearchExtractor::decode_xml_entities(snippet), 220);
    out.items.push_back(std::move(pi));
  }
  return !out.items.empty();
}

// Parse RSS 2.0 or Atom XML feed
bool parse_rss_or_atom(std::string_view xml, StructuredPageData& data) {
  std::string_view head = xml.substr(0, std::min<size_t>(xml.size(), 1024));
  bool is_atom = head.find("<feed") != std::string_view::npos;
  bool is_rss = head.find("<rss") != std::string_view::npos ||
                head.find("<rdf:RDF") != std::string_view::npos ||
                head.find("<channel>") != std::string_view::npos;
  if (!is_atom && !is_rss) return false;

  data.is_feed_document = true;
  data.detected_platform = "rss_feed";
  data.feed_title = clean_text(extract_xml_tag_content(xml.substr(0, std::min<size_t>(xml.size(), 4096)), "title"), 160);

  std::string_view item_open = is_atom ? "<entry" : "<item";
  std::string_view item_close = is_atom ? "</entry>" : "</item>";
  size_t pos = 0;
  while (data.feed_entries.size() < 40) {
    size_t s = xml.find(item_open, pos);
    if (s == std::string_view::npos) break;
    size_t e = xml.find(item_close, s);
    if (e == std::string_view::npos) break;
    std::string_view block = xml.substr(s, e - s + item_close.size());
    pos = e + item_close.size();

    FeedEntry fe;
    fe.title = clean_text(extract_xml_tag_content(block, "title"), 200);
    fe.link = clean_text(extract_xml_tag_content(block, "link"), 300);
    if (fe.link.empty()) {
      // Atom <link rel="alternate" href="..." /> — scan ALL <link> tags, preferring rel="alternate" or no rel!
      std::string fallback_link;
      size_t lp = 0;
      while ((lp = block.find("<link", lp)) != std::string_view::npos) {
        size_t after = lp + 5;
        if (after < block.size() && block[after] != '>' && block[after] != '/' &&
            !std::isspace(static_cast<unsigned char>(block[after]))) {
          lp = after;
          continue;
        }
        size_t lgt = block.find('>', after);
        if (lgt == std::string_view::npos) break;
        std::string_view ltag = block.substr(lp, lgt - lp);
        lp = lgt + 1;
        std::string href = extract_xml_attr(ltag, "href");
        if (href.empty()) continue;
        std::string rel = to_lower_copy(extract_xml_attr(ltag, "rel"));
        if (rel.empty() || rel == "alternate") {
          fe.link = std::move(href);
          break;
        }
        if (fallback_link.empty()) fallback_link = std::move(href);
      }
      if (fe.link.empty()) fe.link = std::move(fallback_link);
    }
    fe.author = clean_text(extract_xml_tag_content(block, "name"), 80);
    if (fe.author.empty()) fe.author = clean_text(extract_xml_tag_content(block, "author"), 80);
    if (fe.author.empty()) fe.author = clean_text(extract_xml_tag_content(block, "dc:creator"), 80);
    fe.published = clean_text(extract_xml_tag_content(block, "published"), 48);
    if (fe.published.empty()) fe.published = clean_text(extract_xml_tag_content(block, "pubDate"), 48);
    if (fe.published.empty()) fe.published = clean_text(extract_xml_tag_content(block, "updated"), 48);
    fe.summary = clean_text(extract_xml_tag_content(block, "summary"), 300);
    if (fe.summary.empty()) fe.summary = clean_text(extract_xml_tag_content(block, "description"), 300);
    if (fe.summary.empty()) fe.summary = clean_text(extract_xml_tag_content(block, "media:description"), 300);
    if (!fe.title.empty() || !fe.link.empty()) {
      data.feed_entries.push_back(std::move(fe));
    }
  }
  return !data.feed_entries.empty() || !data.feed_title.empty();
}

// Helper to infer known platform name from host when an error/login/block wall hides page structure
std::string infer_platform_from_host(std::string_view host_lc) {
  auto matches_domain = [&](std::string_view dom) {
    return host_lc == dom || (host_lc.size() > dom.size() &&
                              host_lc.ends_with(dom) &&
                              host_lc[host_lc.size() - dom.size() - 1] == '.');
  };
  if (matches_domain("reddit.com")) return "reddit";
  if (matches_domain("youtube.com") || host_lc == "youtu.be") return "youtube";
  if (matches_domain("github.com")) return "github";
  if (matches_domain("ycombinator.com")) return "hackernews";
  if (matches_domain("x.com") || matches_domain("twitter.com")) return "twitter";
  if (matches_domain("bsky.app")) return "bluesky";
  if (matches_domain("wikipedia.org")) return "wikipedia";
  if (matches_domain("linkedin.com")) return "linkedin";
  if (matches_domain("instagram.com")) return "instagram";
  if (matches_domain("facebook.com")) return "facebook";
  if (matches_domain("tiktok.com")) return "tiktok";
  return {};
}

// Extract clean visible text excerpt from DomTree (skipping script/style/svg/head) or raw body
std::string extract_visible_excerpt(std::string_view raw_body,
                                    const DomTree& dom,
                                    size_t max_len = 320,
                                    bool include_noscript_fallback = false,
                                    size_t* full_visible_len_out = nullptr) {
  std::string out;
  size_t total_vis = 0;
  auto collect_dom = [&](bool allow_noscript) {
    uint32_t root = dom.body_element();
    if (root == 0) return;
    std::vector<uint32_t> stack;
    for (uint32_t c = dom.node(root)->last_child; c != 0; c = dom.node(c)->prev_sibling) {
      stack.push_back(c);
    }
    size_t scan_cap = std::max<size_t>(max_len + 80, full_visible_len_out ? 2000 : max_len + 80);
    while (!stack.empty() && total_vis < scan_cap) {
      uint32_t cur = stack.back();
      stack.pop_back();
      const DomNode* n = dom.node(cur);
      if (!n) continue;
      if (n->type == DomNodeType::Text) {
        std::string clean = clean_text(n->text);
        if (!clean.empty()) {
          total_vis += clean.size() + (total_vis > 0 ? 1 : 0);
          if (out.size() < max_len + 80) {
            if (!out.empty()) out.push_back(' ');
            out += clean;
          }
        }
        continue;
      }
      if (n->type == DomNodeType::Element) {
        if (n->tag == "script" || n->tag == "style" ||
            (!allow_noscript && n->tag == "noscript") ||
            n->tag == "template" || n->tag == "svg" || n->tag == "head" ||
            n->has_attr_lower("hidden")) {
          continue;
        }
      }
      for (uint32_t c = n->last_child; c != 0; c = dom.node(c)->prev_sibling) {
        stack.push_back(c);
      }
    }
  };

  collect_dom(false);
  if (out.empty() && include_noscript_fallback) {
    collect_dom(true);
  }
  if (full_visible_len_out) *full_visible_len_out = total_vis;

  if (out.empty()) {
    std::string_view tb = trim_sv(raw_body);
    if (!tb.empty() && tb.front() == '{') {
      if (auto j = Json::parse(tb); j && j->is_object()) {
        for (const char* k : {"message", "error_description", "error", "reason", "detail"}) {
          std::string v = j_str(*j, k);
          if (!v.empty()) {
            out = clean_text(v, max_len);
            break;
          }
        }
      }
    }
    if (out.empty() && !tb.empty()) {
      out = clean_text(strip_xml_tags(tb.substr(0, std::min<size_t>(tb.size(), 2048))), max_len);
    }
  }

  if (out.size() > max_len) {
    out.resize(max_len);
    out += "...";
  }
  return out;
}

bool path_looks_like_login(std::string_view path_lc) {
  return path_lc == "/login" || path_lc.starts_with("/login/") ||
         path_lc == "/signin" || path_lc.starts_with("/signin/") ||
         path_lc == "/sign-in" || path_lc.starts_with("/sign-in/") ||
         path_lc.starts_with("/cdn-cgi/access/login") ||
         path_lc.starts_with("/oauth2/auth") ||
         path_lc.starts_with("/oauth/authorize") ||
         path_lc.starts_with("/sso/login") ||
         path_lc.starts_with("/adfs/ls") ||
         path_lc.starts_with("/protocol/openid-connect/auth") ||
         path_lc.starts_with("/i/flow/login") ||
         path_lc.starts_with("/accounts/login") ||
         path_lc.starts_with("/auth/login") ||
         path_lc.starts_with("/uas/login") ||
         path_lc.starts_with("/checkpoint") ||
         path_lc.find("/login?") != std::string_view::npos;
}

void detect_access_status(StructuredPageData& data,
                          std::string_view raw_body,
                          const DomTree& dom,
                          const ParsedUrl& page_url) {
  std::string host_lc = to_lower_copy(page_url.host);
  std::string path_lc = to_lower_copy(page_url.path);
  size_t visible_len = 0;
  std::string excerpt = extract_visible_excerpt(raw_body, dom, 320, /*include_noscript_fallback=*/true,
                                                &visible_len);
  std::string title_lc = to_lower_copy(data.meta.title);
  std::string excerpt_lc = to_lower_copy(excerpt);
  std::string hay = to_lower_copy(data.meta.title + " " + data.meta.description + " " + excerpt);

  auto set_host_platform_if_generic = [&]() {
    if (data.detected_platform == "generic" || data.detected_platform == "json_api") {
      std::string inferred = infer_platform_from_host(host_lc);
      if (!inferred.empty()) data.detected_platform = std::move(inferred);
    }
  };

  if (data.http_status >= 400) {
    set_host_platform_if_generic();
    if (data.http_status == 401) {
      data.access_status = "login_required";
    } else if (data.http_status == 429) {
      data.access_status = "rate_limited";
    } else if (data.http_status == 403 || data.http_status == 451) {
      data.access_status = (hay.find("captcha") != std::string::npos ||
                            hay.find("verify you are human") != std::string::npos ||
                            hay.find("verify you are a human") != std::string::npos)
                               ? "captcha"
                               : "blocked";
    } else {
      data.access_status = "http_error";
    }
    data.access_message = "HTTP " + std::to_string(data.http_status);
    if (!excerpt.empty()) {
      data.access_message += ": " + excerpt;
    } else if (!data.meta.title.empty()) {
      data.access_message += ": " + data.meta.title;
    }
    return;
  }

  // HTTP 2xx: only flag auth/block/captcha walls if no platform content was extracted
  bool has_extracted_payload = data.yt_video.has_value() || !data.yt_items.empty() ||
                               data.social_thread.has_value() || data.gh_repo.has_value() ||
                               data.wiki.has_value() || data.is_feed_document;
  if (has_extracted_payload) return;

  bool redirected = !data.redirect_chain.empty();
  bool is_cf_access = host_lc.ends_with(".cloudflareaccess.com") ||
                      host_lc == "cloudflareaccess.com" ||
                      path_lc.starts_with("/cdn-cgi/access/login");
  bool login_path = path_looks_like_login(path_lc);
  if (login_path || is_cf_access) {
    if (is_cf_access && (data.detected_platform == "generic" || data.detected_platform == "json_api")) {
      data.detected_platform = "cloudflare_access";
    } else {
      set_host_platform_if_generic();
    }
    data.access_status = "login_required";
    if (is_cf_access) {
      data.access_message =
          "Cloudflare Access login required (" + page_url.host +
          "). Run 'domscape login <url> --via-cloudflared --save-session session.json' "
          "(uses your normal desktop browser for Google/SSO) or 'domscape login <url> "
          "--save-session session.json', or set CF-Access-Client-Id / CF-Access-Client-Secret headers.";
    } else {
      if (redirected) {
        data.access_message = "Redirected to login/authentication wall (" + page_url.path + ").";
      } else {
        data.access_message = "Page is a login/authentication wall (" + page_url.path + ").";
      }
      if (!data.meta.description.empty()) {
        data.access_message += " " + data.meta.description;
      } else if (!excerpt.empty()) {
        data.access_message += " " + excerpt;
      }
    }
    return;
  }

  // Avoid false positives on real articles/docs that merely discuss reCAPTCHA/HTTP 403/429!
  bool has_article = !dom.get_elements_by_tag(0, "article").empty();
  bool looks_like_interstitial = (!has_article && visible_len < 600);

  if (title_lc == "just a moment..." ||
      title_lc.find("attention required! | cloudflare") != std::string::npos ||
      title_lc.find("verify you are") != std::string::npos ||
      (looks_like_interstitial &&
       (excerpt_lc.find("verify you are human") != std::string::npos ||
        excerpt_lc.find("verify you are a human") != std::string::npos ||
        excerpt_lc.find("checking your browser") != std::string::npos ||
        excerpt_lc.find("please complete the captcha") != std::string::npos ||
        excerpt_lc.find("please complete the following challenge") != std::string::npos ||
        excerpt_lc.find("solve the captcha") != std::string::npos))) {
    set_host_platform_if_generic();
    data.access_status = "captcha";
    data.access_message = excerpt.empty() ? "Bot/CAPTCHA challenge detected." : excerpt;
    return;
  }

  if (excerpt_lc.find("blocked by network security") != std::string::npos ||
      title_lc == "access denied" || title_lc.starts_with("access denied ") ||
      title_lc == "403 forbidden" ||
      (looks_like_interstitial &&
       (excerpt_lc.find("access denied") != std::string::npos ||
        excerpt_lc.find("request blocked") != std::string::npos ||
        excerpt_lc.find("unusual traffic") != std::string::npos))) {
    set_host_platform_if_generic();
    data.access_status = "blocked";
    data.access_message = excerpt.empty() ? "Request blocked by site security policy." : excerpt;
    return;
  }

  if (title_lc == "too many requests" || title_lc == "rate limit exceeded" ||
      (looks_like_interstitial &&
       (excerpt_lc.find("rate limit exceeded") != std::string::npos ||
        excerpt_lc.find("too many requests") != std::string::npos))) {
    set_host_platform_if_generic();
    data.access_status = "rate_limited";
    data.access_message = excerpt.empty() ? "Rate limit exceeded." : excerpt;
    return;
  }

  // Known social platform returned 200 with login prompt or JS-required wall & zero extracted posts
  std::string inferred = infer_platform_from_host(host_lc);
  if (!inferred.empty()) {
    if (hay.find("log in or sign up") != std::string::npos ||
        hay.find("sign in to continue") != std::string::npos ||
        hay.find("log in to continue") != std::string::npos ||
        hay.find("must be logged in") != std::string::npos ||
        hay.find("sign in to x") != std::string::npos) {
      set_host_platform_if_generic();
      data.access_status = "login_required";
      data.access_message = !data.meta.description.empty() ? data.meta.description : excerpt;
      return;
    }
    if (excerpt_lc.find("javascript is not available") != std::string::npos ||
        excerpt_lc.find("javascript is disabled") != std::string::npos ||
        excerpt_lc.find("please enable javascript") != std::string::npos) {
      set_host_platform_if_generic();
      data.access_status = "blocked";
      data.access_message = excerpt;
      return;
    }
    if (inferred == "reddit" && visible_len < 60 &&
        (title_lc.empty() || title_lc == "reddit") &&
        (raw_body.find("js_challenge") != std::string_view::npos ||
         excerpt_lc.empty() || excerpt_lc == "reddit")) {
      set_host_platform_if_generic();
      data.access_status = "blocked";
      data.access_message =
          "Reddit returned an empty bot-verification shell (HTTP 200, no posts).";
      return;
    }
  }
}

std::string access_status_heading(std::string_view access_status, int http_status) {
  if (access_status == "blocked") return "Access Blocked";
  if (access_status == "login_required") return "Login Required";
  if (access_status == "rate_limited") return "Rate Limited";
  if (access_status == "captcha") return "Verification / CAPTCHA Required";
  if (access_status == "http_error") return "HTTP Error " + std::to_string(http_status);
  return "Access Restricted";
}

std::string access_status_hint(std::string_view access_status) {
  if (access_status == "login_required") {
    return "Authenticate via browser_act (fill_form) or supply session cookies/headers via browser_tabs (import_session / set_cookies / set_headers).";
  }
  if (access_status == "blocked" || access_status == "captcha") {
    return "Site blocked unauthenticated/automated access. Retry with authenticated session cookies/headers or use an alternate public API/RSS endpoint.";
  }
  if (access_status == "rate_limited") {
    return "Reduce request rate, retry later, or authenticate with session credentials/API token.";
  }
  return "Check URL validity, authentication requirements, or network_log for full response details.";
}

}  // namespace

std::string ResearchExtractor::format_duration(int seconds) {
  if (seconds <= 0) return {};
  int h = seconds / 3600;
  int m = (seconds % 3600) / 60;
  int s = seconds % 60;
  std::ostringstream oss;
  if (h > 0) {
    oss << h << ":" << std::setw(2) << std::setfill('0') << m << ":"
        << std::setw(2) << std::setfill('0') << s;
  } else {
    oss << m << ":" << std::setw(2) << std::setfill('0') << s;
  }
  return oss.str();
}

std::string ResearchExtractor::decode_xml_entities(std::string_view s) {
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
        if (ent == "apos") { out.push_back('\''); i = semi; continue; }
        if (ent == "nbsp") { out.push_back(' '); i = semi; continue; }
        if (!ent.empty() && ent[0] == '#') {
          unsigned long cp = 0;
          if (ent.size() > 2 && (ent[1] == 'x' || ent[1] == 'X')) {
            cp = std::strtoul(std::string(ent.substr(2)).c_str(), nullptr, 16);
          } else if (ent.size() > 1) {
            cp = std::strtoul(std::string(ent.substr(1)).c_str(), nullptr, 10);
          }
          if (cp > 0 && cp <= 0x10FFFF) {
            append_utf8(out, static_cast<uint32_t>(cp));
            i = semi;
            continue;
          }
        }
      }
    }
    out.push_back(s[i]);
  }
  return out;
}

std::optional<Json> ResearchExtractor::extract_js_json(std::string_view script_text,
                                                         std::string_view variable_name) {
  size_t pos = 0;
  while ((pos = script_text.find(variable_name, pos)) != std::string_view::npos) {
    // Verify identifier boundary before variable_name
    if (pos > 0) {
      char prev = script_text[pos - 1];
      if (std::isalnum(static_cast<unsigned char>(prev)) || prev == '_') {
        pos += variable_name.size();
        continue;
      }
    }
    size_t after = pos + variable_name.size();
    // Skip optional closing bracket/quote for window["varName"]
    while (after < script_text.size() &&
           (script_text[after] == '"' || script_text[after] == '\'' || script_text[after] == ']')) {
      ++after;
    }
    while (after < script_text.size() && std::isspace(static_cast<unsigned char>(script_text[after]))) {
      ++after;
    }
    if (after >= script_text.size() || script_text[after] != '=') {
      pos += variable_name.size();
      continue;
    }
    // Avoid matching '=='
    if (after + 1 < script_text.size() && script_text[after + 1] == '=') {
      pos += variable_name.size();
      continue;
    }
    ++after;
    while (after < script_text.size() && std::isspace(static_cast<unsigned char>(script_text[after]))) {
      ++after;
    }
    if (after >= script_text.size()) return std::nullopt;

    // Handle JSON.parse('...') form used by YouTube mobile/modern builds
    if (script_text.substr(after).starts_with("JSON.parse(")) {
      size_t p = after + 11;
      while (p < script_text.size() && std::isspace(static_cast<unsigned char>(script_text[p]))) ++p;
      if (p < script_text.size() && (script_text[p] == '\'' || script_text[p] == '"')) {
        char q = script_text[p++];
        size_t s = p;
        while (p < script_text.size() && p - s < 4 * 1024 * 1024) {
          if (script_text[p] == '\\' && p + 1 < script_text.size()) { p += 2; continue; }
          if (script_text[p] == q) break;
          ++p;
        }
        if (p < script_text.size() && script_text[p] == q) {
          std::string unescaped = unescape_js_single_quoted(script_text.substr(s, p - s));
          if (auto p = Json::parse(unescaped)) return p;
        }
      }
      pos = after;
      continue;
    }

    char open_ch = script_text[after];
    if (open_ch != '{' && open_ch != '[') {
      pos = after;
      continue;
    }
    char close_ch = (open_ch == '{') ? '}' : ']';

    // Balanced brace scanner respecting JSON string literals and escapes
    size_t i = after;
    int depth = 0;
    bool in_str = false;
    size_t limit = std::min(script_text.size(), after + 4 * 1024 * 1024);
    for (; i < limit; ++i) {
      char c = script_text[i];
      if (in_str) {
        if (c == '\\') { ++i; continue; }
        if (c == '"') in_str = false;
        continue;
      }
      if (c == '"') {
        in_str = true;
      } else if (c == open_ch) {
        ++depth;
      } else if (c == close_ch) {
        --depth;
        if (depth == 0) {
          if (auto p = Json::parse(script_text.substr(after, i - after + 1))) return p;
          break;
        }
      }
    }
    pos = after + 1;
  }
  return std::nullopt;
}

std::vector<TranscriptCue> ResearchExtractor::parse_caption_payload(std::string_view payload) {
  std::vector<TranscriptCue> cues;
  std::string_view trimmed = trim_sv(payload);
  if (trimmed.empty()) return cues;

  // 1. YouTube JSON3 format: {"events": [{"tStartMs": ..., "dDurationMs": ..., "segs": [{"utf8": "..."}]}]}
  if (trimmed.front() == '{') {
    if (auto j = Json::parse(trimmed); j && j->is_object() && j->contains("events") && (*j)["events"].is_array()) {
      for (const auto& ev : (*j)["events"].as_array()) {
        if (!ev.is_object() || !ev.contains("segs") || !ev["segs"].is_array()) continue;
        std::string txt;
        for (const auto& seg : ev["segs"].as_array()) {
          if (seg.is_object() && seg.contains("utf8") && seg["utf8"].is_string()) {
            txt += seg["utf8"].as_string_ref();
          }
        }
        txt = clean_text(txt);
        if (txt.empty() || txt == "\n") continue;
        if (!cues.empty() && cues.back().text == txt) continue;
        double start_s = ev.value_double("tStartMs", 0.0) / 1000.0;
        double dur_s = ev.value_double("dDurationMs", 0.0) / 1000.0;
        cues.push_back({start_s, dur_s, std::move(txt)});
      }
      return cues;
    }
  }

  // 2. YouTube TimedText XML: <text start="1.2" dur="3.4">Hello</text> or srv3 <p t="1200" d="3400"><s>Hello</s></p>
  if (trimmed.find("<text") != std::string_view::npos || trimmed.find("<transcript") != std::string_view::npos) {
    size_t pos = 0;
    while ((pos = trimmed.find("<text", pos)) != std::string_view::npos) {
      size_t after = pos + 5;
      if (after < trimmed.size() && trimmed[after] != '>' && trimmed[after] != '/' &&
          !std::isspace(static_cast<unsigned char>(trimmed[after]))) {
        pos = after;
        continue;
      }
      size_t gt = trimmed.find('>', after);
      if (gt == std::string_view::npos) break;
      if (gt > pos && trimmed[gt - 1] == '/') {
        pos = gt + 1;
        continue;
      }
      size_t end = trimmed.find("</text>", gt + 1);
      if (end == std::string_view::npos) break;
      std::string_view hdr = trimmed.substr(pos, gt - pos);
      double start_s = std::strtod(extract_xml_attr(hdr, "start").c_str(), nullptr);
      double dur_s = std::strtod(extract_xml_attr(hdr, "dur").c_str(), nullptr);
      std::string txt = clean_text(decode_xml_entities(strip_xml_tags(trimmed.substr(gt + 1, end - gt - 1))));
      if (!txt.empty() && (cues.empty() || cues.back().text != txt)) {
        cues.push_back({start_s, dur_s, std::move(txt)});
      }
      pos = end + 7;
    }
    if (!cues.empty()) return cues;
  }

  if (trimmed.find("<timedtext") != std::string_view::npos || trimmed.find("<p") != std::string_view::npos) {
    size_t pos = 0;
    while ((pos = trimmed.find("<p", pos)) != std::string_view::npos) {
      size_t after = pos + 2;
      if (after >= trimmed.size() || !std::isspace(static_cast<unsigned char>(trimmed[after]))) {
        pos = after;
        continue;
      }
      size_t gt = trimmed.find('>', after);
      if (gt == std::string_view::npos) break;
      if (gt > pos && trimmed[gt - 1] == '/') {
        pos = gt + 1;
        continue;
      }
      size_t end = trimmed.find("</p>", gt + 1);
      if (end == std::string_view::npos) break;
      std::string_view hdr = trimmed.substr(pos, gt - pos);
      std::string t_attr = extract_xml_attr(hdr, "t");
      if (t_attr.empty() && trimmed.find("<timedtext") == std::string_view::npos) {
        pos = end + 4;
        continue;
      }
      double start_s = std::strtod(t_attr.c_str(), nullptr) / 1000.0;
      double dur_s = std::strtod(extract_xml_attr(hdr, "d").c_str(), nullptr) / 1000.0;
      std::string txt = clean_text(decode_xml_entities(strip_xml_tags(trimmed.substr(gt + 1, end - gt - 1))));
      if (!txt.empty() && (cues.empty() || cues.back().text != txt)) {
        cues.push_back({start_s, dur_s, std::move(txt)});
      }
      pos = end + 4;
    }
    if (!cues.empty()) return cues;
  }

  // 3. WebVTT / SRT parser (handles "00:00:01.000 --> 00:00:04.000")
  if (trimmed.find("-->") != std::string_view::npos) {
    size_t pos = 0;
    while (pos < trimmed.size()) {
      size_t nl = trimmed.find('\n', pos);
      std::string_view line = trim_sv(nl == std::string_view::npos ? trimmed.substr(pos)
                                                                    : trimmed.substr(pos, nl - pos));
      pos = (nl == std::string_view::npos) ? trimmed.size() : nl + 1;
      size_t arrow = line.find("-->");
      if (arrow == std::string_view::npos) continue;

      double start_s = parse_vtt_time(line.substr(0, arrow));
      std::string_view end_part = trim_sv(line.substr(arrow + 3));
      size_t sp = end_part.find(' ');
      if (sp != std::string_view::npos) end_part = end_part.substr(0, sp);
      double end_s = parse_vtt_time(end_part);

      std::string cue_text;
      while (pos < trimmed.size()) {
        size_t nl2 = trimmed.find('\n', pos);
        std::string_view tline = trim_sv(nl2 == std::string_view::npos ? trimmed.substr(pos)
                                                                        : trimmed.substr(pos, nl2 - pos));
        pos = (nl2 == std::string_view::npos) ? trimmed.size() : nl2 + 1;
        if (tline.empty()) break;
        if (!cue_text.empty()) cue_text.push_back(' ');
        cue_text += clean_text(decode_xml_entities(strip_xml_tags(tline)));
      }
      if (!cue_text.empty()) {
        // Deduplicate rolling auto-caption duplicates
        if (cues.empty() || cues.back().text != cue_text) {
          cues.push_back({start_s, std::max(0.0, end_s - start_s), std::move(cue_text)});
        }
      }
    }
  }

  return cues;
}

std::string ResearchExtractor::format_transcript(const std::vector<TranscriptCue>& cues,
                                                 bool include_timestamps) {
  if (cues.empty()) return {};
  std::ostringstream oss;
  double group_start = cues.front().start_sec;
  std::string buf;

  auto flush = [&]() {
    if (buf.empty()) return;
    if (include_timestamps) {
      oss << "[" << format_timestamp(group_start) << "] ";
    }
    oss << buf << "\n";
    buf.clear();
  };

  for (const auto& c : cues) {
    if (buf.empty()) {
      group_start = c.start_sec;
    } else if (c.start_sec - group_start >= 25.0 || buf.size() + c.text.size() >= 260) {
      flush();
      group_start = c.start_sec;
    } else {
      buf.push_back(' ');
    }
    buf += c.text;
  }
  flush();
  return oss.str();
}

TranscriptResult ResearchExtractor::fetch_transcript(const StructuredPageData& data,
                                                     HttpClient& http,
                                                     CookieJar& cookies,
                                                     std::string_view preferred_lang,
                                                     bool include_timestamps,
                                                     std::shared_ptr<const FirewallContext> firewall,
                                                     const std::string& page_url) {
  TranscriptResult res;
  std::string want = to_lower_copy(preferred_lang.empty() ? "en" : preferred_lang);

  auto select_best = [&](const std::vector<CaptionTrackInfo>& list) -> const CaptionTrackInfo* {
    const CaptionTrackInfo* best = nullptr;
    int best_score = -1;
    for (const auto& t : list) {
      if (t.base_url.empty()) continue;
      std::string lc = to_lower_copy(t.lang_code);
      int sc = 0;
      if (lc == want) sc += 100;
      else if (lc.starts_with(want + "-") || want.starts_with(lc + "-")) sc += 80;
      else if (lc.starts_with("en")) sc += 40;
      else sc += 10;
      if (!t.is_auto_generated) sc += 15;  // Prefer manual captions over ASR
      if (sc > best_score) {
        best_score = sc;
        best = &t;
      }
    }
    return best;
  };

  auto try_fetch_track = [&](const CaptionTrackInfo& track,
                             bool prefer_json3,
                             std::vector<TranscriptCue>& out_cues,
                             std::string& out_err,
                             bool& out_blocked) -> bool {
    out_cues.clear();
    out_err.clear();
    out_blocked = false;

    std::vector<std::string> urls_to_try;
    std::string json3_url = track.base_url;
    bool can_add_json3 = (json3_url.find("timedtext") != std::string::npos &&
                          json3_url.find("fmt=") == std::string::npos);
    if (can_add_json3) {
      json3_url += (json3_url.find('?') == std::string::npos ? "?fmt=json3" : "&fmt=json3");
    }
    if (prefer_json3 && can_add_json3) {
      urls_to_try.push_back(json3_url);
      urls_to_try.push_back(track.base_url);
    } else {
      urls_to_try.push_back(track.base_url);
      if (can_add_json3) urls_to_try.push_back(json3_url);
    }

    for (const auto& u : urls_to_try) {
      HttpRequest req;
      req.method = "GET";
      req.url = u;
      req.accept = "*/*";
      req.timeout_ms = 8000;
      req.firewall = firewall;
      if (!page_url.empty()) {  // the page chose this URL, so it gets the page's cookie rules
        req.initiator = page_url;
        req.mode = RequestMode::NoCors;
      }
      auto resp = http.request(req, cookies);
      if (resp.blocked_by_policy) {
        out_blocked = true;
        out_err = resp.error;
        return false;
      }
      if (!resp.ok || resp.status_code >= 400) {
        out_err = resp.ok ? ("HTTP " + std::to_string(resp.status_code) + " fetching transcript")
                          : resp.error;
        continue;
      }
      auto parsed = parse_caption_payload(resp.body);
      if (!parsed.empty()) {
        out_cues = std::move(parsed);
        return true;
      }
      out_err = "Caption track fetched but contained 0 parseable cues";
    }
    return false;
  };

  std::vector<CaptionTrackInfo> tracks;
  if (data.yt_video) {
    tracks = data.yt_video->caption_tracks;
  }
  for (const auto& t : data.html_caption_tracks) {
    tracks.push_back(t);
  }

  std::string first_err;
  bool blocked_by_policy = false;
  if (const CaptionTrackInfo* best = select_best(tracks)) {
    std::vector<TranscriptCue> cues;
    if (try_fetch_track(*best, /*prefer_json3=*/true, cues, first_err, blocked_by_policy)) {
      res.ok = true;
      res.language = best->lang_code;
      res.track_name = best->name;
      res.auto_generated = best->is_auto_generated;
      res.cues = std::move(cues);
      res.formatted_text = format_transcript(res.cues, include_timestamps);
      return res;
    }
    // Never bypass an SSRF/policy block via fallback!
    if (blocked_by_policy) {
      res.error = first_err;
      return res;
    }
  }

  // Fallback for live YouTube watch pages where web captionTracks[].baseUrl returns a 0-byte body
  // (or was omitted from web HTML): call YouTube Innertube player API with ANDROID client context,
  // which returns live signed <timedtext format="3"> XML caption track URLs!
  if (data.yt_video && !data.yt_video->video_id.empty() &&
      !data.yt_video->innertube_player_url.empty()) {
    Json payload = Json::object({
        {"context",
         Json::object({{"client",
                        Json::object({{"clientName", "ANDROID"},
                                      {"clientVersion", "20.10.38"},
                                      {"hl", want}})}})},
        {"videoId", data.yt_video->video_id},
    });
    HttpRequest ireq;
    ireq.method = "POST";
    ireq.url = data.yt_video->innertube_player_url;
    ireq.content_type = "application/json";
    ireq.accept = "application/json";
    ireq.body = payload.dump();
    ireq.timeout_ms = 8000;
    ireq.headers.emplace_back("User-Agent",
                              "com.google.android.youtube/20.10.38 (Linux; U; Android 14)");

    if (firewall) {
      auto fw = std::make_shared<FirewallContext>(*firewall);
      fw->read_only = false;  // a lookup that happens to use POST; the body is built above
      ireq.firewall = std::move(fw);
    }
    auto iresp = http.request(ireq, cookies);
    if (iresp.blocked_by_policy) {
      res.error = iresp.error;
      return res;
    }
    if (iresp.ok && iresp.status_code >= 200 && iresp.status_code < 300 && !iresp.body.empty()) {
      if (auto pr_opt = Json::parse(iresp.body)) {
        const auto& pr = *pr_opt;
        std::vector<CaptionTrackInfo> android_tracks;
        if (pr.is_object() && pr.contains("captions") && pr["captions"].is_object() &&
            pr["captions"].contains("playerCaptionsTracklistRenderer") &&
            pr["captions"]["playerCaptionsTracklistRenderer"].is_object()) {
          const auto& ctr = pr["captions"]["playerCaptionsTracklistRenderer"];
          if (ctr.contains("captionTracks") && ctr["captionTracks"].is_array()) {
            for (const auto& tr : ctr["captionTracks"].as_array()) {
              if (!tr.is_object()) continue;
              CaptionTrackInfo cti;
              std::string raw_bu = j_str(tr, "baseUrl");
              if (!raw_bu.empty()) {
                auto abs_bu = resolve_url(data.yt_video->innertube_player_url, raw_bu);
                cti.base_url = abs_bu ? abs_bu->href : raw_bu;
              }
              cti.lang_code = j_str(tr, "languageCode", "en");
              cti.name = clean_text(yt_text(tr["name"]), 60);
              cti.is_auto_generated = (j_str(tr, "kind") == "asr");
              if (!cti.base_url.empty()) android_tracks.push_back(std::move(cti));
            }
          }
        }
        if (const CaptionTrackInfo* abest = select_best(android_tracks)) {
          std::vector<TranscriptCue> cues;
          std::string aerr;
          bool ablocked = false;
          // Android Innertube baseUrl already serves <timedtext format="3"> XML directly.
          if (try_fetch_track(*abest, /*prefer_json3=*/false, cues, aerr, ablocked)) {
            res.ok = true;
            res.language = abest->lang_code;
            res.track_name = abest->name;
            res.auto_generated = abest->is_auto_generated;
            res.cues = std::move(cues);
            res.formatted_text = format_transcript(res.cues, include_timestamps);
            return res;
          }
          if (ablocked) {
            res.error = aerr;
            return res;
          }
          if (first_err.empty()) first_err = aerr;
        }
      }
    }
  }

  if (!first_err.empty()) {
    res.error = first_err;
  } else if (tracks.empty()) {
    res.error = "No caption/transcript tracks found on this page";
  } else {
    res.error = "No usable caption track URL available";
  }
  return res;
}

StructuredPageData ResearchExtractor::extract(std::string_view raw_body,
                                              std::string_view content_type,
                                              const DomTree& dom,
                                              const ParsedUrl& page_url,
                                              int http_status,
                                              const std::vector<std::string>& redirect_chain) {
  const std::string base = dom.base_url(page_url.href);
  StructuredPageData data;
  data.http_status = http_status;
  data.redirect_chain = redirect_chain;
  if (!redirect_chain.empty()) data.requested_url = redirect_chain.front();
  data.content_type = std::string(content_type);
  std::string ct_lc = to_lower_copy(content_type);
  std::string host_lc = to_lower_copy(page_url.host);

  // 1. Direct JSON API Response (Reddit .json, HN Algolia, Bluesky, X syndication, Wikipedia API, generic JSON)
  std::string_view trim_body = trim_sv(raw_body);
  bool looks_json = ct_lc.find("application/json") != std::string::npos ||
                    ct_lc.find("+json") != std::string::npos ||
                    (!trim_body.empty() && (trim_body.front() == '{' || trim_body.front() == '['));
  if (looks_json && ct_lc.find("text/html") == std::string::npos) {
    if (auto j_opt = Json::parse(trim_body)) {
      const auto& j = *j_opt;
      data.is_json_document = true;
      data.detected_platform = "json_api";
      SocialThreadData thread;
      if (parse_reddit_json(j, page_url, thread)) {
        data.detected_platform = thread.items.empty() ? "reddit_post" : "reddit_listing";
        data.social_thread = std::move(thread);
      } else if (parse_hn_algolia_json(j, page_url, thread)) {
        data.detected_platform = "hackernews_listing";
        data.social_thread = std::move(thread);
      } else if (parse_bluesky_json(j, page_url, thread)) {
        data.detected_platform = "bluesky_post";
        data.social_thread = std::move(thread);
      } else if (parse_twitter_json(j, page_url, thread)) {
        data.detected_platform = "twitter_post";
        data.social_thread = std::move(thread);
      } else if (parse_wikipedia_opensearch_json(j, page_url, thread) ||
                 parse_wikipedia_search_json(j, page_url, thread)) {
        data.detected_platform = "wikipedia_search";
        data.social_thread = std::move(thread);
      }
      std::string dumped = j.dump(2);
      if (dumped.size() > 24000) {
        dumped.resize(24000);
        dumped += "\n... [truncated JSON]";
      }
      data.json_pretty_preview = std::move(dumped);
      if (http_status >= 400) {
        detect_access_status(data, raw_body, dom, page_url);
      }
      return data;
    }
  }

  // 2. RSS / Atom XML Feed Response
  if (ct_lc.find("xml") != std::string::npos || ct_lc.find("rss") != std::string::npos ||
      ct_lc.find("atom") != std::string::npos || trim_body.starts_with("<?xml") ||
      trim_body.starts_with("<rss") || trim_body.starts_with("<feed")) {
    if (parse_rss_or_atom(trim_body, data)) {
      return data;
    }
  }

  // 2a. PDF Documents (pure C++ xref/ObjStm/Pages + pdftotext fallback + bounded OCR hook)
  if (PdfExtractor::is_pdf(content_type, raw_body)) {
    auto pdf = PdfExtractor::extract(raw_body, 0, page_url.href);
    data.is_plain_text_document = true;
    data.detected_platform = "pdf";
    data.pdf_stage = pdf.extraction_stage;
    data.pdf_is_scanned = pdf.is_scanned;
    data.pdf_ocr_used = pdf.ocr_used;
    data.pdf_ocr_available = pdf.ocr_available;
    data.meta.title = pdf.title.empty() ? std::string(extract_path_basename(page_url.path)) : pdf.title;
    data.meta.author = pdf.author;
    data.plain_text_lang = "markdown";
    data.plain_text_body = pdf.ok ? pdf.markdown : ("PDF extraction error: " + pdf.error);
    return data;
  }

  // 2a-bis. Binary Media & SVG Semantic Text Inspector (pure C++, zero external deps)
  if (MediaInspector::is_inspectable_media(content_type, raw_body)) {
    auto minfo = MediaInspector::inspect(content_type, raw_body, page_url.href);
    data.is_plain_text_document = true;
    data.detected_platform = "media";
    data.plain_text_lang = "markdown";
    data.meta.title = std::string(extract_path_basename(page_url.path));
    if (data.meta.title.empty()) data.meta.title = "media." + minfo.format;
    data.plain_text_body = minfo.to_markdown(page_url.href);
    data.media_info = std::move(minfo);
    return data;
  }

  // 2b. Plain Text / Raw Source Files (bypass HTML parser so newlines & <...> stay intact!)
  if (ct_lc.starts_with("text/plain") || ct_lc.starts_with("text/markdown") ||
      ct_lc.starts_with("text/csv") || ct_lc.starts_with("text/x-")) {
    data.is_plain_text_document = true;
    data.detected_platform = "plain_text";
    data.meta.title = std::string(extract_path_basename(page_url.path));
    data.plain_text_lang = infer_code_language_from_path(page_url.path);
    if (data.plain_text_lang.empty()) {
      if (ct_lc.starts_with("text/markdown")) data.plain_text_lang = "markdown";
      else if (ct_lc.starts_with("text/csv")) data.plain_text_lang = "csv";
    }
    constexpr size_t kMaxPlainBytes = 131072;
    std::string body_norm;
    body_norm.reserve(std::min(raw_body.size(), kMaxPlainBytes + 32));
    bool truncated = false;
    for (size_t i = 0; i < raw_body.size(); ++i) {
      if (body_norm.size() >= kMaxPlainBytes) {
        truncated = true;
        break;
      }
      char c = raw_body[i];
      if (c == '\r' && i + 1 < raw_body.size() && raw_body[i + 1] == '\n') continue;
      body_norm.push_back(c);
    }
    if (truncated) body_norm += "\n... [truncated]";
    data.plain_text_body = std::move(body_norm);
    if (http_status >= 400) {
      detect_access_status(data, raw_body, dom, page_url);
    }
    return data;
  }

  // 3. Universal HTML Metadata (Meta, OpenGraph, Twitter Card, Canonical, Feeds, HTML5 <track>)
  data.meta.title = dom.title();
  if (uint32_t html_el = dom.document_element()) {
    data.meta.language = dom.node(html_el)->get_attr("lang");
  }
  for (uint32_t mid : dom.get_elements_by_tag(0, "meta")) {
    const DomNode* m = dom.node(mid);
    if (!m) continue;
    std::string name = to_lower_copy(m->get_attr("name"));
    std::string prop = to_lower_copy(m->get_attr("property"));
    std::string content = clean_text(m->get_attr("content"), 400);
    if (content.empty()) continue;
    std::string k = !prop.empty() ? prop : name;
    if (k == "og:title" && (data.meta.title.empty() || content.size() > 3)) {
      if (data.meta.title.empty()) data.meta.title = content;
    } else if ((k == "description" || k == "og:description" || k == "twitter:description") &&
               data.meta.description.empty()) {
      data.meta.description = content;
    } else if (k == "og:site_name") {
      data.meta.site_name = content;
    } else if (k == "og:type") {
      data.meta.og_type = content;
    } else if ((k == "author" || k == "article:author" || k == "twitter:creator") &&
               data.meta.author.empty()) {
      data.meta.author = content;
    } else if ((k == "article:published_time" || k == "datepublished" || k == "pubdate") &&
               data.meta.published_time.empty()) {
      data.meta.published_time = content;
    } else if (k == "article:modified_time" && data.meta.modified_time.empty()) {
      data.meta.modified_time = content;
    } else if (k == "keywords" && data.meta.keywords.empty()) {
      data.meta.keywords = content;
    } else if ((k == "og:image" || k == "twitter:image") && data.meta.image_url.empty()) {
      data.meta.image_url = content;
    }
  }
  for (uint32_t lid : dom.get_elements_by_tag(0, "link")) {
    const DomNode* l = dom.node(lid);
    if (!l) continue;
    std::string rel = to_lower_copy(l->get_attr("rel"));
    std::string href = l->get_attr("href");
    if (href.empty()) continue;
    auto abs = resolve_url(base, href);
    std::string full_href = abs ? abs->href : href;
    if (rel == "canonical" && data.meta.canonical_url.empty()) {
      data.meta.canonical_url = full_href;
    } else if (rel == "alternate") {
      std::string type = to_lower_copy(l->get_attr("type"));
      if (type.find("rss") != std::string::npos || type.find("atom") != std::string::npos ||
          type.find("feed+json") != std::string::npos) {
        data.meta.feed_links.emplace_back(clean_text(l->get_attr("title"), 80), full_href);
      }
    }
  }
  // HTML5 <track kind="captions|subtitles">
  for (uint32_t tid : dom.get_elements_by_tag(0, "track")) {
    const DomNode* t = dom.node(tid);
    if (!t) continue;
    std::string src = t->get_attr("src");
    if (src.empty()) continue;
    std::string kind = to_lower_copy(t->get_attr("kind"));
    if (!kind.empty() && kind != "captions" && kind != "subtitles") continue;
    auto abs = resolve_url(base, src);
    CaptionTrackInfo cti;
    cti.base_url = abs ? abs->href : src;
    cti.lang_code = t->get_attr("srclang");
    if (cti.lang_code.empty()) cti.lang_code = "en";
    cti.name = clean_text(t->get_attr("label"), 60);
    if (cti.name.empty()) cti.name = cti.lang_code;
    data.html_caption_tracks.push_back(std::move(cti));
  }

  // 4. JSON-LD & Embedded Hydration Blobs across <script> tags
  // Peak-RAM optimization: extract & immediately release ytInitialPlayerResponse BEFORE parsing
  // ytInitialData so both ~1 MB+ JSON trees are never alive simultaneously!
  std::optional<YouTubeVideoData> yt_video_draft;
  std::optional<Json> yt_initial_data;
  std::optional<Json> gh_embedded_data;
  bool gh_embedded_is_rich = false;
  bool saw_yt_player_resp = false;
  uint32_t yt_initial_data_sid = 0;
  auto add_hydration_key = [&](const std::string& k) {
    if (std::find(data.hydration_keys.begin(), data.hydration_keys.end(), k) ==
        data.hydration_keys.end()) {
      data.hydration_keys.push_back(k);
    }
  };

  for (uint32_t sid : dom.get_elements_by_tag(0, "script")) {
    const DomNode* s = dom.node(sid);
    if (!s || !s->get_attr("src").empty()) continue;
    std::string type = to_lower_copy(s->get_attr("type"));
    std::string id = s->get_attr("id");
    std::string body = dom.text_content(sid);
    if (body.empty()) continue;

    if (type == "application/ld+json") {
      if (auto j_opt = Json::parse(body)) {
        const auto& j = *j_opt;
        auto push_ld = [&](const Json& obj) {
          if (obj.is_object() && obj.contains("@graph") && obj["@graph"].is_array()) {
            for (const auto& g : obj["@graph"].as_array()) {
              if (g.is_object() && data.json_ld.size() < 20) data.json_ld.push_back(g);
            }
          } else if (obj.is_object() && data.json_ld.size() < 20) {
            data.json_ld.push_back(obj);
          }
        };
        if (j.is_array()) {
          for (const auto& el : j.as_array()) push_ld(el);
        } else {
          push_ld(j);
        }
      }
      continue;
    }

    if (id == "__NEXT_DATA__" && type == "application/json") {
      add_hydration_key("__NEXT_DATA__");
      continue;
    }
    if (id == "__NUXT_DATA__") {
      add_hydration_key("__NUXT_DATA__");
      continue;
    }
    if (type == "application/json") {
      const std::string target = s->get_attr("data-target");
      if (target.find("embeddedData") != std::string::npos) {
        add_hydration_key("github.embeddedData");
        if (auto parsed_gh = Json::parse(body)) {
          bool is_app = (target == "react-app.embeddedData");
          bool has_rich = false;
          if (parsed_gh->is_object() && parsed_gh->contains("payload") &&
              (*parsed_gh)["payload"].is_object()) {
            const auto& pl = (*parsed_gh)["payload"];
            has_rich = pl.contains("tree") || pl.contains("results") ||
                       pl.contains("codeViewRepoRoute") || pl.contains("sidebarAbout") ||
                       pl.contains("codeViewBlobLayoutRoute") ||
                       pl.contains("codeViewBlobLayoutRoute.StyledBlob") ||
                       pl.contains("blob");
          }
          if (!gh_embedded_data || has_rich || (is_app && !gh_embedded_is_rich)) {
            gh_embedded_data = std::move(*parsed_gh);
            gh_embedded_is_rich = gh_embedded_is_rich || has_rich;
          }
        }
        continue;
      }
    }

    if (body.find("ytInitialPlayerResponse") != std::string::npos && !saw_yt_player_resp) {
      if (auto pr_opt = extract_js_json(body, "ytInitialPlayerResponse"); pr_opt && pr_opt->is_object()) {
        saw_yt_player_resp = true;
        add_hydration_key("ytInitialPlayerResponse");
        YouTubeVideoData v;
        const auto& pr = *pr_opt;
        if (pr.contains("videoDetails") && pr["videoDetails"].is_object()) {
          const auto& vd = pr["videoDetails"];
          v.video_id = j_str(vd, "videoId");
          v.title = clean_text(j_str(vd, "title"), 240);
          v.channel = clean_text(j_str(vd, "author"), 100);
          v.channel_id = j_str(vd, "channelId");
          if (!v.channel_id.empty()) v.channel_url = "https://www.youtube.com/channel/" + v.channel_id;
          v.views = j_str(vd, "viewCount");
          v.length_seconds = std::atoi(j_str(vd, "lengthSeconds", "0").c_str());
          v.duration_formatted = format_duration(v.length_seconds);
          v.is_live = vd.value_bool("isLiveContent", false);
          v.description = SecurityPolicy::sanitize_untrusted_text(j_str(vd, "shortDescription"), false);
          if (v.description.size() > 4000) {
            v.description.resize(4000);
            v.description += "...";
          }
          if (vd.contains("keywords") && vd["keywords"].is_array()) {
            for (const auto& kw : vd["keywords"].as_array()) {
              if (kw.is_string() && v.keywords.size() < 20) {
                v.keywords.push_back(clean_text(kw.as_string_ref(), 60));
              }
            }
          }
        }
        if (pr.contains("microformat") && pr["microformat"].is_object() &&
            pr["microformat"].contains("playerMicroformatRenderer") &&
            pr["microformat"]["playerMicroformatRenderer"].is_object()) {
          const auto& mf = pr["microformat"]["playerMicroformatRenderer"];
          v.publish_date = j_str(mf, "publishDate");
          if (v.publish_date.empty()) v.publish_date = j_str(mf, "uploadDate");
          v.category = clean_text(j_str(mf, "category"), 60);
          if (v.channel_url.empty()) v.channel_url = j_str(mf, "ownerProfileUrl");
        }
        if (pr.contains("captions") && pr["captions"].is_object() &&
            pr["captions"].contains("playerCaptionsTracklistRenderer") &&
            pr["captions"]["playerCaptionsTracklistRenderer"].is_object()) {
          const auto& ctr = pr["captions"]["playerCaptionsTracklistRenderer"];
          if (ctr.contains("captionTracks") && ctr["captionTracks"].is_array()) {
            for (const auto& tr : ctr["captionTracks"].as_array()) {
              if (!tr.is_object()) continue;
              CaptionTrackInfo cti;
              std::string raw_bu = j_str(tr, "baseUrl");
              if (!raw_bu.empty()) {
                auto abs_bu = resolve_url(base, raw_bu);
                cti.base_url = abs_bu ? abs_bu->href : raw_bu;
              }
              cti.lang_code = j_str(tr, "languageCode", "en");
              cti.name = clean_text(yt_text(tr["name"]), 60);
              cti.is_auto_generated = (j_str(tr, "kind") == "asr");
              if (!cti.base_url.empty()) v.caption_tracks.push_back(std::move(cti));
            }
          }
        }
        yt_video_draft = std::move(v);
        // pr_opt is immediately destroyed here before ytInitialData is parsed!
      }
    }
    if (body.find("ytInitialData") != std::string::npos && yt_initial_data_sid == 0) {
      yt_initial_data_sid = sid;
    }
    if (body.find("__INITIAL_STATE__") != std::string::npos) {
      add_hydration_key("__INITIAL_STATE__");
    }
    if (body.find("__PRELOADED_STATE__") != std::string::npos) {
      add_hydration_key("__PRELOADED_STATE__");
    }
  }

  // Parse ytInitialData only AFTER ytInitialPlayerResponse JSON has been freed!
  if (yt_initial_data_sid != 0) {
    std::string body = dom.text_content(yt_initial_data_sid);
    yt_initial_data = extract_js_json(body, "ytInitialData");
    if (yt_initial_data) add_hydration_key("ytInitialData");
  }

  // 5. YouTube Adapter (Watch / Shorts / Search / Channel)
  bool is_youtube = (host_lc.find("youtube.com") != std::string::npos ||
                     host_lc == "youtu.be" || yt_video_draft.has_value() || yt_initial_data.has_value());
  if (is_youtube) {
    if (yt_video_draft) {
      YouTubeVideoData v = std::move(*yt_video_draft);
      yt_video_draft.reset();

      // Enrich with ytInitialData (chapters, related videos, likes, subscribers, comment count/teaser)
      if (yt_initial_data && yt_initial_data->is_object()) {
        collect_yt_chapters_recursive(*yt_initial_data, v.chapters);
        enrich_yt_watch_metadata(*yt_initial_data, v);
        std::unordered_set<std::string> seen;
        if (!v.video_id.empty()) seen.insert(v.video_id);
        collect_yt_videos_recursive(*yt_initial_data, v.related_videos, seen);
      }
      if (v.chapters.empty() && !v.description.empty()) {
        v.chapters = parse_chapters_from_description(v.description);
      }

      if (!v.title.empty() || !v.video_id.empty()) {
        if (host_lc == "youtu.be" || host_lc == "youtube.com" ||
            host_lc.ends_with(".youtube.com") || host_lc == "youtube-nocookie.com" ||
            host_lc.ends_with(".youtube-nocookie.com")) {
          v.innertube_player_url = "https://www.youtube.com/youtubei/v1/player?prettyPrint=false";
        } else if (!page_url.origin.empty()) {
          v.innertube_player_url = page_url.origin + "/youtubei/v1/player?prettyPrint=false";
        }
        data.detected_platform = "youtube_video";
        data.yt_video = std::move(v);
        return data;
      }
    }

    if (yt_initial_data && yt_initial_data->is_object()) {
      std::unordered_set<std::string> seen;
      collect_yt_videos_recursive(*yt_initial_data, data.yt_items, seen);

      // Check channel metadata
      if (yt_initial_data->contains("metadata") && (*yt_initial_data)["metadata"].is_object() &&
          (*yt_initial_data)["metadata"].contains("channelMetadataRenderer") &&
          (*yt_initial_data)["metadata"]["channelMetadataRenderer"].is_object()) {
        const auto& cm = (*yt_initial_data)["metadata"]["channelMetadataRenderer"];
        data.yt_channel_name = clean_text(j_str(cm, "title"), 120);
        data.yt_channel_desc = clean_text(j_str(cm, "description"), 600);
        data.yt_channel_handle = clean_text(j_str(cm, "vanityChannelUrl"), 120);
      }
      if (!data.yt_channel_name.empty()) {
        data.detected_platform = "youtube_channel";
      } else if (!data.yt_items.empty()) {
        data.detected_platform = "youtube_search";
      }
      if (data.detected_platform != "generic") return data;
    }
  }

  // 6. Reddit HTML Adapter (<shreddit-post>/<shreddit-comment> AND old.reddit.com)
  bool is_reddit = (host_lc.find("reddit.com") != std::string::npos ||
                    !dom.get_elements_by_tag(0, "shreddit-post").empty());
  if (is_reddit) {
    SocialThreadData thread;
    thread.platform = "reddit";
    thread.url = page_url.href;

    auto sh_posts = dom.get_elements_by_tag(0, "shreddit-post");
    auto sh_comments = dom.get_elements_by_tag(0, "shreddit-comment");
    if (sh_posts.size() == 1 && (page_url.path.find("/comments/") != std::string::npos || !sh_comments.empty())) {
      const DomNode* p = dom.node(sh_posts[0]);
      thread.title = clean_text(p->get_attr("post-title"), 240);
      thread.author = clean_text(p->get_attr("author"), 80);
      thread.community = clean_text(p->get_attr("subreddit-prefixed-name"), 80);
      thread.score = p->get_attr("score");
      thread.comments_count = p->get_attr("comment-count");
      thread.created = p->get_attr("created-timestamp");
      thread.external_url = p->get_attr("content-href");
      thread.body = clean_text(dom.text_content(sh_posts[0]), 3000);
      for (uint32_t cid : sh_comments) {
        const DomNode* cn = dom.node(cid);
        if (!cn) continue;
        SocialComment c;
        c.author = clean_text(cn->get_attr("author"), 60);
        c.score = cn->get_attr("score");
        c.depth = std::atoi(cn->get_attr("depth").c_str());
        // Prefer slot="comment" child; otherwise exclude nested child <shreddit-comment> nodes!
        uint32_t slot = dom.query_selector(cid, "[slot=\"comment\"]");
        if (slot != 0) {
          c.text = clean_text(dom.text_content(slot), 600);
        } else {
          std::string own_txt;
          for (uint32_t ch = cn->first_child; ch != 0; ch = dom.node(ch)->next_sibling) {
            const DomNode* chn = dom.node(ch);
            if (!chn) continue;
            if (chn->type == DomNodeType::Element && chn->tag == "shreddit-comment") continue;
            own_txt += dom.text_content(ch) + " ";
          }
          c.text = clean_text(own_txt, 600);
        }
        if (!c.text.empty()) thread.comments.push_back(std::move(c));
        if (thread.comments.size() >= 60) break;
      }
      data.detected_platform = "reddit_post";
      data.social_thread = std::move(thread);
      return data;
    } else if (!sh_posts.empty()) {
      int rank = 1;
      for (uint32_t pid : sh_posts) {
        const DomNode* p = dom.node(pid);
        SocialPostItem pi;
        pi.rank = rank++;
        pi.id = p->get_attr("id");
        pi.title = clean_text(p->get_attr("post-title"), 200);
        pi.author = clean_text(p->get_attr("author"), 60);
        pi.community = clean_text(p->get_attr("subreddit-prefixed-name"), 60);
        if (thread.community.empty()) thread.community = pi.community;
        pi.score = p->get_attr("score");
        pi.comments_count = p->get_attr("comment-count");
        pi.url = p->get_attr("content-href");
        std::string perm = p->get_attr("permalink");
        if (!perm.empty()) {
          auto abs = resolve_url(base, perm);
          pi.permalink = abs ? abs->href : perm;
        }
        if (!pi.title.empty()) thread.items.push_back(std::move(pi));
        if (thread.items.size() >= 30) break;
      }
      data.detected_platform = "reddit_listing";
      data.social_thread = std::move(thread);
      return data;
    }

    // Old Reddit HTML fallback (.thing.link / .thing.comment)
    auto old_links = dom.query_selector_all(0, ".thing.link");
    auto old_comments = dom.query_selector_all(0, ".thing.comment");
    if (old_links.size() == 1 &&
        (!old_comments.empty() || page_url.path.find("/comments/") != std::string::npos)) {
      uint32_t pid = old_links[0];
      uint32_t title_el = dom.query_selector(pid, "a.title");
      uint32_t author_el = dom.query_selector(pid, "a.author");
      uint32_t score_el = dom.query_selector(pid, ".score.unvoted");
      uint32_t body_el = dom.query_selector(pid, ".usertext-body .md");
      if (title_el) {
        thread.title = clean_text(dom.text_content(title_el), 240);
        thread.external_url = dom.node(title_el)->get_attr("href");
      }
      if (author_el) thread.author = clean_text(dom.text_content(author_el), 60);
      if (score_el) thread.score = clean_text(dom.text_content(score_el), 24);
      if (body_el) thread.body = clean_text(dom.text_content(body_el), 3000);
      for (uint32_t cid : old_comments) {
        SocialComment c;
        uint32_t ca = dom.query_selector(cid, "a.author");
        uint32_t cs = dom.query_selector(cid, ".score.unvoted");
        uint32_t cb = dom.query_selector(cid, ".usertext-body .md");
        if (ca) c.author = clean_text(dom.text_content(ca), 60);
        if (cs) c.score = clean_text(dom.text_content(cs), 24);
        if (cb) c.text = clean_text(dom.text_content(cb), 600);
        // Compute comment nesting depth by counting ancestor .thing.comment nodes
        int d = 0;
        uint32_t cur = dom.node(cid)->parent;
        while (cur != 0) {
          if (dom.has_class(cur, "comment") && dom.has_class(cur, "thing")) ++d;
          cur = dom.node(cur)->parent;
        }
        c.depth = d;
        if (!c.text.empty()) thread.comments.push_back(std::move(c));
        if (thread.comments.size() >= 60) break;
      }
      data.detected_platform = "reddit_post";
      data.social_thread = std::move(thread);
      return data;
    } else if (!old_links.empty()) {
      int rank = 1;
      for (uint32_t pid : old_links) {
        SocialPostItem pi;
        pi.rank = rank++;
        uint32_t te = dom.query_selector(pid, "a.title");
        uint32_t ae = dom.query_selector(pid, "a.author");
        uint32_t se = dom.query_selector(pid, ".score.unvoted");
        uint32_t ce = dom.query_selector(pid, "a.comments");
        if (te) {
          pi.title = clean_text(dom.text_content(te), 200);
          auto abs = resolve_url(base, dom.node(te)->get_attr("href"));
          pi.url = abs ? abs->href : dom.node(te)->get_attr("href");
        }
        if (ae) pi.author = clean_text(dom.text_content(ae), 60);
        if (se) pi.score = clean_text(dom.text_content(se), 24);
        if (ce) {
          pi.comments_count = clean_text(dom.text_content(ce), 32);
          auto abs = resolve_url(base, dom.node(ce)->get_attr("href"));
          pi.permalink = abs ? abs->href : dom.node(ce)->get_attr("href");
        }
        if (!pi.title.empty()) thread.items.push_back(std::move(pi));
        if (thread.items.size() >= 30) break;
      }
      data.detected_platform = "reddit_listing";
      data.social_thread = std::move(thread);
      return data;
    }
  }

  // 7. Hacker News HTML Adapter (news.ycombinator.com)
  bool is_hn = (host_lc == "news.ycombinator.com" ||
                !dom.query_selector_all(0, "tr.athing").empty());
  if (is_hn) {
    SocialThreadData thread;
    thread.platform = "hackernews";
    thread.url = page_url.href;

    auto comtrs = dom.query_selector_all(0, "tr.athing.comtr");
    if (!comtrs.empty() || page_url.path == "/item") {
      uint32_t story = dom.query_selector(0, "tr.athing");
      if (story) {
        uint32_t tl = dom.query_selector(story, ".titleline a");
        if (tl) {
          thread.title = clean_text(dom.text_content(tl), 240);
          auto abs = resolve_url(base, dom.node(tl)->get_attr("href"));
          thread.external_url = abs ? abs->href : dom.node(tl)->get_attr("href");
        }
        uint32_t sub = dom.node(story)->next_sibling;
        while (sub != 0 && dom.node(sub)->type != DomNodeType::Element) sub = dom.node(sub)->next_sibling;
        if (sub) {
          if (uint32_t sc = dom.query_selector(sub, ".score")) thread.score = clean_text(dom.text_content(sc), 30);
          if (uint32_t au = dom.query_selector(sub, ".hnuser")) thread.author = clean_text(dom.text_content(au), 60);
          if (uint32_t ag = dom.query_selector(sub, ".age")) thread.created = clean_text(dom.text_content(ag), 40);
        }
      }
      if (uint32_t toptext = dom.query_selector(0, ".toptext")) {
        thread.body = clean_text(dom.text_content(toptext), 3000);
      }
      for (uint32_t cid : comtrs) {
        SocialComment c;
        if (uint32_t ind = dom.query_selector(cid, "td.ind")) {
          std::string ind_a = dom.node(ind)->get_attr("indent");
          if (!ind_a.empty()) {
            c.depth = std::atoi(ind_a.c_str());
          } else if (uint32_t img = dom.query_selector(ind, "img")) {
            c.depth = std::atoi(dom.node(img)->get_attr("width").c_str()) / 40;
          }
        }
        if (uint32_t au = dom.query_selector(cid, ".hnuser")) c.author = clean_text(dom.text_content(au), 60);
        if (uint32_t ag = dom.query_selector(cid, ".age")) c.created = clean_text(dom.text_content(ag), 40);
        if (uint32_t ct = dom.query_selector(cid, ".commtext")) c.text = clean_text(dom.text_content(ct), 600);
        if (!c.text.empty()) thread.comments.push_back(std::move(c));
        if (thread.comments.size() >= 60) break;
      }
      data.detected_platform = "hackernews_item";
      data.social_thread = std::move(thread);
      return data;
    }

    auto things = dom.query_selector_all(0, "tr.athing");
    if (!things.empty()) {
      int rank = 1;
      for (uint32_t tid : things) {
        SocialPostItem pi;
        pi.rank = rank++;
        pi.id = dom.node(tid)->get_attr("id");
        if (!pi.id.empty()) pi.permalink = "https://news.ycombinator.com/item?id=" + pi.id;
        uint32_t tl = dom.query_selector(tid, ".titleline a");
        if (!tl) tl = dom.query_selector(tid, "a.titlelink");
        if (tl) {
          pi.title = clean_text(dom.text_content(tl), 200);
          auto abs = resolve_url(base, dom.node(tl)->get_attr("href"));
          pi.url = abs ? abs->href : dom.node(tl)->get_attr("href");
        }
        if (uint32_t st = dom.query_selector(tid, ".sitestr")) {
          pi.domain = clean_text(dom.text_content(st), 60);
        }
        uint32_t sub = dom.node(tid)->next_sibling;
        while (sub != 0 && dom.node(sub)->type != DomNodeType::Element) sub = dom.node(sub)->next_sibling;
        if (sub) {
          if (uint32_t sc = dom.query_selector(sub, ".score")) pi.score = clean_text(dom.text_content(sc), 30);
          if (uint32_t au = dom.query_selector(sub, ".hnuser")) pi.author = clean_text(dom.text_content(au), 60);
          if (uint32_t ag = dom.query_selector(sub, ".age")) pi.created = clean_text(dom.text_content(ag), 40);
          for (uint32_t aid : dom.get_elements_by_tag(sub, "a")) {
            std::string at = clean_text(dom.text_content(aid), 40);
            if (at.find("comment") != std::string::npos || at == "discuss") {
              pi.comments_count = at;
            }
          }
        }
        if (!pi.title.empty()) thread.items.push_back(std::move(pi));
        if (thread.items.size() >= 30) break;
      }
      if (!thread.items.empty()) {
        data.detected_platform = "hackernews_listing";
        data.social_thread = std::move(thread);
        return data;
      }
    }
  }

  // 8. GitHub Adapter (Repository / Issue / PR / Search)
  bool is_github = (host_lc == "github.com" || host_lc == "www.github.com" ||
                    dom.query_selector(0, "article.markdown-body") != 0 ||
                    dom.query_selector(0, ".gh-header-title") != 0 ||
                    gh_embedded_data.has_value());
  if (is_github) {
    bool is_issue_or_pr = (page_url.path.find("/issues/") != std::string::npos ||
                           page_url.path.find("/pull/") != std::string::npos ||
                           dom.query_selector(0, ".gh-header-title") != 0);
    if (is_issue_or_pr) {
      SocialThreadData thread;
      thread.platform = "github";
      thread.url = page_url.href;
      if (uint32_t ht = dom.query_selector(0, ".gh-header-title")) {
        thread.title = clean_text(dom.text_content(ht), 240);
      } else {
        thread.title = data.meta.title;
      }
      if (uint32_t st = dom.query_selector(0, ".State")) {
        thread.state = clean_text(dom.text_content(st), 32);
      }
      auto bodies = dom.query_selector_all(0, ".comment-body");
      auto authors = dom.query_selector_all(0, ".timeline-comment-header .author");
      for (size_t i = 0; i < bodies.size() && i < 40; ++i) {
        std::string txt = clean_text(dom.text_content(bodies[i]), 1200);
        std::string au = (i < authors.size()) ? clean_text(dom.text_content(authors[i]), 60) : "";
        if (i == 0 && thread.body.empty()) {
          thread.author = au;
          thread.body = txt;
        } else if (!txt.empty()) {
          thread.comments.push_back({au, "", "", 0, txt});
        }
      }
      if (!thread.title.empty() || !thread.body.empty()) {
        data.detected_platform = "github_issue";
        data.social_thread = std::move(thread);
        return data;
      }
    } else if (page_url.path == "/search" && gh_embedded_data && gh_embedded_data->is_object() &&
               gh_embedded_data->contains("payload") && (*gh_embedded_data)["payload"].is_object() &&
               (*gh_embedded_data)["payload"].contains("results") &&
               (*gh_embedded_data)["payload"]["results"].is_array()) {
      SocialThreadData thread;
      thread.platform = "github_search";
      thread.url = page_url.href;
      thread.title = data.meta.title.empty() ? "GitHub Search" : data.meta.title;
      int rank = 1;
      for (const auto& item : (*gh_embedded_data)["payload"]["results"].as_array()) {
        if (!item.is_object()) continue;
        SocialPostItem pi;
        pi.rank = rank++;
        pi.title = clean_text(j_str(item, "hl_name"), 180);
        if (pi.title.empty() && item.contains("repo") && item["repo"].is_object() &&
            item["repo"].contains("repository") && item["repo"]["repository"].is_object()) {
          const auto& rp = item["repo"]["repository"];
          pi.title = j_str(rp, "owner_login") + "/" + j_str(rp, "name");
        }
        pi.snippet = clean_text(strip_xml_tags(j_str(item, "hl_trunc_description")), 200);
        pi.score = j_str(item, "followers");
        if (!pi.title.empty()) {
          pi.url = "https://github.com/" + strip_xml_tags(pi.title);
          pi.title = strip_xml_tags(pi.title);
          thread.items.push_back(std::move(pi));
        }
        if (thread.items.size() >= 30) break;
      }
      if (!thread.items.empty()) {
        data.detected_platform = "github_search";
        data.social_thread = std::move(thread);
        return data;
      }
    } else {
      // Check GitHub /blob/ source-file payload (React Router StyledBlob or legacy payload.blob)
      if (gh_embedded_data && gh_embedded_data->is_object() &&
          gh_embedded_data->contains("payload") && (*gh_embedded_data)["payload"].is_object()) {
        const auto& pl = (*gh_embedded_data)["payload"];
        const Json* raw_lines_ptr = nullptr;
        const Json* blob_meta = nullptr;
        std::string blob_path;
        if (pl.contains("codeViewBlobLayoutRoute.StyledBlob") &&
            pl["codeViewBlobLayoutRoute.StyledBlob"].is_object()) {
          const auto& sb = pl["codeViewBlobLayoutRoute.StyledBlob"];
          if (sb.contains("rawLines") && sb["rawLines"].is_array()) {
            raw_lines_ptr = &sb["rawLines"];
          }
        }
        if (pl.contains("codeViewBlobLayoutRoute") && pl["codeViewBlobLayoutRoute"].is_object()) {
          const auto& blr = pl["codeViewBlobLayoutRoute"];
          blob_path = j_str(blr, "path");
          if (blr.contains("blob") && blr["blob"].is_object()) {
            blob_meta = &blr["blob"];
          }
        }
        if (!raw_lines_ptr && pl.contains("blob") && pl["blob"].is_object()) {
          blob_meta = &pl["blob"];
          if (blob_path.empty()) blob_path = j_str(pl, "path");
          if (blob_meta->contains("rawLines") && (*blob_meta)["rawLines"].is_array()) {
            raw_lines_ptr = &(*blob_meta)["rawLines"];
          }
        }
        if (raw_lines_ptr && !raw_lines_ptr->as_array().empty()) {
          GitHubBlobData blob;
          blob.path = blob_path;
          if (blob_meta) {
            if (blob.path.empty()) blob.path = j_str(*blob_meta, "displayName");
            blob.language = normalize_gh_language(j_str(*blob_meta, "language"));
            std::string raw_u = j_str(*blob_meta, "rawBlobUrl");
            if (!raw_u.empty()) {
              auto abs = resolve_url(base, raw_u);
              blob.raw_url = abs ? abs->href : raw_u;
            }
            if (blob_meta->contains("headerInfo") && (*blob_meta)["headerInfo"].is_object()) {
              blob.size_label = j_str((*blob_meta)["headerInfo"], "blobSize");
            }
          }
          if (blob.language.empty()) {
            blob.language = infer_code_language_from_path(blob.path.empty() ? page_url.path : blob.path);
          }
          const auto& arr = raw_lines_ptr->as_array();
          blob.line_count = static_cast<int>(arr.size());
          constexpr size_t kMaxCodeBytes = 131072;
          bool truncated = false;
          for (size_t i = 0; i < arr.size(); ++i) {
            if (!arr[i].is_string()) continue;
            const std::string& ln = arr[i].as_string_ref();
            if (i > 0) blob.code.push_back('\n');
            if (blob.code.size() + ln.size() > kMaxCodeBytes) {
              blob.code.append(ln, 0, kMaxCodeBytes > blob.code.size() ? kMaxCodeBytes - blob.code.size() : 0);
              truncated = true;
              break;
            }
            blob.code += ln;
          }
          if (truncated) blob.code += "\n... [truncated]";
          data.detected_platform = "github_blob";
          data.gh_blob = std::move(blob);
          return data;
        }
      }

      GitHubRepoData repo;
      repo.repo_name = data.meta.title;
      repo.description = data.meta.description;
      if (uint32_t sc = dom.get_element_by_id("repo-stars-counter-star")) {
        repo.stars = clean_text(dom.text_content(sc), 24);
      }
      if (uint32_t fc = dom.get_element_by_id("repo-network-counter")) {
        repo.forks = clean_text(dom.text_content(fc), 24);
      }
      for (uint32_t tid : dom.query_selector_all(0, "a.topic-tag")) {
        std::string t = clean_text(dom.text_content(tid), 40);
        if (!t.empty() && repo.topics.size() < 15) repo.topics.push_back(t);
      }
      if (uint32_t rm = dom.query_selector(0, "article.markdown-body")) {
        repo.readme_text = clean_text(dom.text_content(rm), 3500);
      }
      if (gh_embedded_data && gh_embedded_data->is_object()) {
        if (gh_embedded_data->contains("payload") && (*gh_embedded_data)["payload"].is_object()) {
          const auto& pl = (*gh_embedded_data)["payload"];
          if (pl.contains("codeViewLayoutRoute") && pl["codeViewLayoutRoute"].is_object() &&
              pl["codeViewLayoutRoute"].contains("repo") && pl["codeViewLayoutRoute"]["repo"].is_object()) {
            const auto& rinfo = pl["codeViewLayoutRoute"]["repo"];
            std::string owner = j_str(rinfo, "ownerLogin");
            std::string rname = j_str(rinfo, "name");
            if (!owner.empty() && !rname.empty()) {
              repo.repo_name = owner + "/" + rname;
            }
          }
          if (pl.contains("sidebarAbout") && pl["sidebarAbout"].is_object()) {
            const auto& sa = pl["sidebarAbout"];
            if (std::string d = j_str(sa, "description"); !d.empty()) {
              repo.description = clean_text(d, 400);
            }
            if (repo.stars.empty()) repo.stars = j_str(sa, "stargazerCount");
            if (repo.forks.empty()) repo.forks = j_str(sa, "forksCount");
            if (repo.topics.empty() && sa.contains("topics") && sa["topics"].is_array()) {
              for (const auto& t : sa["topics"].as_array()) {
                std::string tn = t.is_string() ? t.as_string_ref() : j_str(t, "name");
                if (!tn.empty() && repo.topics.size() < 15) repo.topics.push_back(tn);
              }
            }
            if (repo.license.empty() && sa.contains("repo") && sa["repo"].is_object() &&
                sa["repo"].contains("license")) {
              const auto& lic = sa["repo"]["license"];
              if (lic.is_object()) {
                repo.license = j_str(lic, "spdxId");
                if (repo.license.empty()) repo.license = j_str(lic, "name");
              } else if (lic.is_string()) {
                repo.license = lic.as_string_ref();
              }
            }
          }
          auto read_tree_items = [&](const Json& tree_obj) {
            if (!tree_obj.is_object() || !tree_obj.contains("items") || !tree_obj["items"].is_array()) return;
            for (const auto& item : tree_obj["items"].as_array()) {
              std::string fn = j_str(item, "name");
              std::string ct = j_str(item, "contentType");
              if (!fn.empty() && repo.files.size() < 40) {
                repo.files.push_back(ct == "directory" ? (fn + "/") : fn);
              }
            }
          };
          if (pl.contains("tree")) read_tree_items(pl["tree"]);
          if (repo.files.empty() && pl.contains("codeViewRepoRoute") &&
              pl["codeViewRepoRoute"].is_object() && pl["codeViewRepoRoute"].contains("tree")) {
            read_tree_items(pl["codeViewRepoRoute"]["tree"]);
          }
        }
      }
      if (!repo.readme_text.empty() || !repo.stars.empty() || !repo.files.empty()) {
        data.detected_platform = "github_repo";
        data.gh_repo = std::move(repo);
        return data;
      }
    }
  }

  // 9. Wikipedia / MediaWiki Adapter
  bool is_wiki = (host_lc.find("wikipedia.org") != std::string::npos ||
                  dom.get_element_by_id("mw-content-text") != 0);
  if (is_wiki) {
    WikipediaData wd;
    if (uint32_t h1 = dom.get_element_by_id("firstHeading")) {
      wd.title = clean_text(dom.text_content(h1), 160);
    } else {
      wd.title = data.meta.title;
    }
    if (uint32_t ib = dom.query_selector(0, "table.infobox")) {
      for (uint32_t tr : dom.get_elements_by_tag(ib, "tr")) {
        uint32_t th = dom.query_selector(tr, "th");
        uint32_t td = dom.query_selector(tr, "td");
        if (th && td && wd.infobox.size() < 25) {
          std::string k = clean_text(dom.text_content(th), 60);
          std::string v = clean_text(dom.text_content(td), 160);
          if (!k.empty() && !v.empty()) wd.infobox.emplace_back(std::move(k), std::move(v));
        }
      }
    }
    uint32_t content_root = dom.get_element_by_id("mw-content-text");
    if (content_root == 0) content_root = dom.body_element();
    for (uint32_t pid : dom.get_elements_by_tag(content_root, "p")) {
      std::string txt = clean_text(dom.text_content(pid), 600);
      if (txt.size() > 60) {
        if (!wd.summary.empty()) wd.summary += "\n\n";
        wd.summary += txt;
        if (wd.summary.size() > 1200) break;
      }
    }
    for (uint32_t h2 : dom.get_elements_by_tag(content_root, "h2")) {
      std::string s = clean_text(dom.text_content(h2), 80);
      if (!s.empty() && s != "Contents" && wd.sections.size() < 30) wd.sections.push_back(s);
    }
    if (!wd.summary.empty() || !wd.infobox.empty()) {
      data.detected_platform = "wikipedia";
      data.wiki = std::move(wd);
      return data;
    }
  }

  // 9b. DuckDuckGo Zero-JS HTML Search Adapter (html.duckduckgo.com)
  bool is_ddg = (host_lc.find("duckduckgo.com") != std::string::npos ||
                 !dom.query_selector_all(0, ".result__a").empty());
  if (is_ddg) {
    auto results = dom.query_selector_all(0, ".result");
    if (!results.empty()) {
      SocialThreadData thread;
      thread.platform = "duckduckgo";
      thread.url = page_url.href;
      thread.title = data.meta.title.empty() ? "DuckDuckGo Search" : data.meta.title;
      int rank = 1;
      for (uint32_t rid : results) {
        uint32_t a_el = dom.query_selector(rid, ".result__a");
        if (!a_el || dom.node(rid)->get_attr("class").find("result--ad") != std::string::npos) continue;
        SocialPostItem pi;
        pi.rank = rank++;
        pi.title = clean_text(dom.text_content(a_el), 200);
        std::string raw_href = dom.node(a_el)->get_attr("href");
        // Unwrap DuckDuckGo uddg= redirect parameter to give AI agents the direct clean URL!
        size_t uddg = raw_href.find("uddg=");
        if (uddg != std::string::npos) {
          size_t end = raw_href.find('&', uddg + 5);
          pi.url = url_decode_component(end == std::string::npos
                                            ? std::string_view(raw_href).substr(uddg + 5)
                                            : std::string_view(raw_href).substr(uddg + 5, end - uddg - 5));
        } else {
          auto abs = resolve_url(base, raw_href);
          pi.url = abs ? abs->href : raw_href;
        }
        if (uint32_t sn = dom.query_selector(rid, ".result__snippet")) {
          pi.snippet = clean_text(dom.text_content(sn), 260);
        }
        if (!pi.title.empty() && !pi.url.empty()) thread.items.push_back(std::move(pi));
        if (thread.items.size() >= 25) break;
      }
      if (!thread.items.empty()) {
        data.detected_platform = "search_results";
        data.social_thread = std::move(thread);
        return data;
      }
    }
  }

  // 10. Mastodon / X / Bluesky HTML OpenGraph/Status fallback
  if (host_lc == "x.com" || host_lc == "twitter.com" || host_lc.ends_with(".x.com") ||
      host_lc.ends_with(".twitter.com") || host_lc == "bsky.app" ||
      dom.query_selector(0, "article.status") != 0 ||
      data.meta.og_type == "article" || !data.json_ld.empty()) {
    if (host_lc.find("twitter.com") != std::string::npos || host_lc == "x.com" ||
        host_lc.ends_with(".x.com")) {
      // Only label as twitter_post when real post/profile metadata was actually served (not a JS/login shell!)
      if (!data.meta.description.empty() || !data.json_ld.empty()) {
        data.detected_platform = "twitter_post";
      }
    } else if (host_lc == "bsky.app") {
      if (!data.meta.description.empty() || !data.json_ld.empty()) {
        data.detected_platform = "bluesky_post";
      }
    } else if (dom.query_selector(0, "article.status") != 0) {
      SocialThreadData thread;
      thread.platform = "mastodon";
      thread.url = page_url.href;
      uint32_t st = dom.query_selector(0, "article.status");
      thread.author = data.meta.author.empty() ? data.meta.title : data.meta.author;
      thread.body = clean_text(dom.text_content(st), 1500);
      data.detected_platform = "mastodon_post";
      data.social_thread = std::move(thread);
    }
  }

  detect_access_status(data, raw_body, dom, page_url);
  return data;
}

std::string ResearchExtractor::render_structured(const StructuredPageData& data,
                                                 const ParsedUrl& url,
                                                 bool as_json) {
  if (as_json) {
    Json ld_arr = Json::array();
    for (const auto& item : data.json_ld) ld_arr.push_back(item);
    Json out = Json::object({
        {"url", url.href},
        {"http_status", data.http_status},
        {"detected_platform", data.detected_platform},
        {"content_type", data.content_type},
        {"meta",
         Json::object({
             {"title", data.meta.title},
             {"description", data.meta.description},
             {"canonical_url", data.meta.canonical_url},
             {"site_name", data.meta.site_name},
             {"og_type", data.meta.og_type},
             {"author", data.meta.author},
             {"published_time", data.meta.published_time},
             {"modified_time", data.meta.modified_time},
             {"language", data.meta.language},
             {"keywords", data.meta.keywords},
             {"image_url", data.meta.image_url},
         })},
        {"hydration_keys", Json(data.hydration_keys)},
        {"json_ld", std::move(ld_arr)},
    });
    if (!data.access_status.empty()) {
      out["access_status"] = data.access_status;
      out["access_message"] = data.access_message;
    }
    if (!data.requested_url.empty() && data.requested_url != url.href) {
      out["requested_url"] = data.requested_url;
    }
    Json feeds = Json::array();
    for (const auto& [t, u] : data.meta.feed_links) {
      feeds.push_back(Json::object({{"title", t}, {"url", u}}));
    }
    out["feed_links"] = std::move(feeds);
    if (data.yt_video) {
      out["youtube_video"] = Json::object({
          {"video_id", data.yt_video->video_id},
          {"title", data.yt_video->title},
          {"channel", data.yt_video->channel},
          {"views", data.yt_video->views},
          {"duration", data.yt_video->duration_formatted},
          {"publish_date", data.yt_video->publish_date},
          {"caption_tracks_count", data.yt_video->caption_tracks.size()},
          {"chapters_count", data.yt_video->chapters.size()},
          {"related_videos_count", data.yt_video->related_videos.size()},
      });
    }
    if (data.detected_platform == "pdf") {
      if (!data.pdf_stage.empty()) out["pdf_stage"] = data.pdf_stage;
      out["pdf_is_scanned"] = data.pdf_is_scanned;
      out["pdf_ocr_used"] = data.pdf_ocr_used;
      out["pdf_ocr_available"] = data.pdf_ocr_available;
    }
    if (data.media_info.has_value()) {
      out["media"] = data.media_info->to_json(url.href);
    }
    if (data.is_plain_text_document && !data.plain_text_body.empty()) {
      out["plain_text_lang"] = data.plain_text_lang;
      out["plain_text"] = data.plain_text_body;
    }
    return out.dump(2);
  }

  std::ostringstream oss;
  oss << "## Structured Metadata (platform=" << data.detected_platform;
  if (data.http_status >= 400) oss << " http=" << data.http_status;
  if (!data.access_status.empty()) oss << " access=" << data.access_status;
  oss << ")\n";
  if (!data.access_status.empty()) {
    oss << "- **HTTP Status:** " << data.http_status << "\n";
    oss << "- **Access Status:** " << data.access_status << "\n";
    if (!data.requested_url.empty() && data.requested_url != url.href) {
      oss << "- **Redirected From:** " << data.requested_url << "\n";
    }
    if (!data.access_message.empty()) {
      oss << "- **Access Detail:** " << data.access_message << "\n";
    }
    oss << "- **Hint:** " << access_status_hint(data.access_status) << "\n";
  }
  if (!data.meta.title.empty()) oss << "- **Title:** " << data.meta.title << "\n";
  if (!data.meta.site_name.empty()) oss << "- **Site:** " << data.meta.site_name << "\n";
  if (!data.meta.og_type.empty()) oss << "- **Type:** " << data.meta.og_type << "\n";
  if (!data.meta.author.empty()) oss << "- **Author:** " << data.meta.author << "\n";
  if (!data.meta.published_time.empty()) oss << "- **Published:** " << data.meta.published_time << "\n";
  if (!data.meta.canonical_url.empty()) oss << "- **Canonical:** " << data.meta.canonical_url << "\n";
  if (!data.meta.language.empty()) oss << "- **Language:** " << data.meta.language << "\n";
  if (!data.meta.description.empty()) oss << "- **Description:** " << data.meta.description << "\n";
  if (!data.meta.keywords.empty()) oss << "- **Keywords:** " << data.meta.keywords << "\n";
  if (!data.meta.feed_links.empty()) {
    oss << "- **RSS/Atom Feeds:**\n";
    for (const auto& [t, u] : data.meta.feed_links) {
      oss << "  - " << (t.empty() ? "Feed" : t) << ": " << u << "\n";
    }
  }
  if (!data.hydration_keys.empty()) {
    oss << "- **Hydration State Blobs:** ";
    for (size_t i = 0; i < data.hydration_keys.size(); ++i) {
      if (i > 0) oss << ", ";
      oss << data.hydration_keys[i];
    }
    oss << "\n";
  }

  if (!data.json_ld.empty()) {
    oss << "\n### JSON-LD Entities (" << data.json_ld.size() << ")\n";
    for (const auto& j : data.json_ld) {
      std::string type = j_str(j, "@type");
      if (type.empty() && j.contains("@type") && j["@type"].is_array() && !j["@type"].empty()) {
        type = j["@type"][0].is_string() ? j["@type"][0].as_string_ref() : "";
      }
      oss << "- **@" << (type.empty() ? "Thing" : type) << "**";
      std::string nm = j_str(j, "headline");
      if (nm.empty()) nm = j_str(j, "name");
      if (!nm.empty()) oss << ": " << clean_text(nm, 160);
      oss << "\n";
      if (std::string d = j_str(j, "description"); !d.empty()) {
        oss << "  - description: " << clean_text(d, 260) << "\n";
      }
      if (std::string dp = j_str(j, "datePublished"); !dp.empty()) {
        oss << "  - published: " << dp << "\n";
      }
      if (j.contains("author")) {
        if (j["author"].is_object()) oss << "  - author: " << clean_text(j_str(j["author"], "name"), 80) << "\n";
        else if (j["author"].is_string()) oss << "  - author: " << clean_text(j["author"].as_string_ref(), 80) << "\n";
      }
      if (j.contains("offers")) {
        auto emit_offer = [&](const Json& of) {
          if (!of.is_object()) return;
          std::string price = j_str(of, "price");
          if (price.empty()) price = j_str(of, "lowPrice");
          std::string cur = j_str(of, "priceCurrency");
          std::string avail = j_str(of, "availability");
          if (!price.empty()) {
            oss << "  - offer: " << cur << " " << price
                << (avail.empty() ? "" : (" (" + avail + ")")) << "\n";
          }
        };
        if (j["offers"].is_object()) {
          emit_offer(j["offers"]);
        } else if (j["offers"].is_array()) {
          for (size_t k = 0; k < std::min<size_t>(j["offers"].size(), 5); ++k) {
            emit_offer(j["offers"][k]);
          }
        }
      }
      if (j.contains("aggregateRating") && j["aggregateRating"].is_object()) {
        const auto& ar = j["aggregateRating"];
        oss << "  - rating: " << j_str(ar, "ratingValue") << "/5 (" << j_str(ar, "reviewCount") << " reviews)\n";
      }
      if (j.contains("mainEntity") && j["mainEntity"].is_array()) {
        // FAQPage Q&A
        int qn = 0;
        for (const auto& qa : j["mainEntity"].as_array()) {
          if (!qa.is_object() || qn++ >= 8) break;
          std::string q = clean_text(j_str(qa, "name"), 140);
          std::string a;
          if (qa.contains("acceptedAnswer") && qa["acceptedAnswer"].is_object()) {
            a = clean_text(j_str(qa["acceptedAnswer"], "text"), 240);
          }
          if (!q.empty()) oss << "  - Q: " << q << (a.empty() ? "" : ("\n    A: " + a)) << "\n";
        }
      }
    }
  }

  if (data.detected_platform == "pdf") {
    if (!data.pdf_stage.empty()) oss << "- **PDF Engine:** " << data.pdf_stage << "\n";
    if (data.pdf_is_scanned) oss << "- **Scanned PDF:** yes (ocr_available=" << (data.pdf_ocr_available ? "true" : "false") << ", ocr_used=" << (data.pdf_ocr_used ? "true" : "false") << ")\n";
  }
  if (data.is_json_document && !data.json_pretty_preview.empty()) {
    oss << "\n### Raw JSON Payload\n```json\n" << data.json_pretty_preview << "\n```\n";
  }
  if (data.is_plain_text_document && !data.plain_text_body.empty()) {
    oss << "\n### Plain Text Content\n```" << data.plain_text_lang << "\n"
        << data.plain_text_body << "\n```\n";
  }

  return oss.str();
}

std::string ResearchExtractor::render_social(const StructuredPageData& data,
                                             const ParsedUrl& url,
                                             bool as_json) {
  if (as_json) {
    Json j = Json::object({
        {"platform", data.detected_platform},
        {"url", url.href},
        {"http_status", data.http_status},
        {"title", data.meta.title},
    });
    if (!data.access_status.empty()) {
      j["access_status"] = data.access_status;
      j["access_message"] = data.access_message;
    }
    if (!data.requested_url.empty() && data.requested_url != url.href) {
      j["requested_url"] = data.requested_url;
    }
    if (data.yt_video) {
      const auto& v = *data.yt_video;
      Json caps = Json::array();
      for (const auto& c : v.caption_tracks) {
        caps.push_back(Json::object({{"lang", c.lang_code}, {"name", c.name}, {"auto", c.is_auto_generated}}));
      }
      Json chaps = Json::array();
      for (const auto& ch : v.chapters) {
        chaps.push_back(Json::object({{"timestamp", ch.timestamp}, {"title", ch.title}}));
      }
      Json rel = Json::array();
      for (const auto& r : v.related_videos) {
        rel.push_back(Json::object({{"video_id", r.video_id}, {"title", r.title}, {"url", r.url},
                                    {"channel", r.channel}, {"views", r.views}, {"duration", r.duration}}));
      }
      j["video"] = Json::object({
          {"video_id", v.video_id}, {"title", v.title}, {"channel", v.channel},
          {"channel_url", v.channel_url}, {"subscribers", v.subscribers},
          {"views", v.views}, {"likes", v.likes}, {"comments_count", v.comments_count},
          {"top_comments", Json(v.top_comments)}, {"duration", v.duration_formatted},
          {"length_seconds", v.length_seconds}, {"publish_date", v.publish_date},
          {"category", v.category}, {"is_live", v.is_live}, {"keywords", Json(v.keywords)},
          {"description", v.description}, {"chapters", std::move(chaps)},
          {"caption_tracks", std::move(caps)}, {"related_videos", std::move(rel)},
      });
    } else if (!data.yt_items.empty()) {
      Json items = Json::array();
      for (const auto& c : data.yt_items) {
        items.push_back(Json::object({{"video_id", c.video_id}, {"title", c.title}, {"url", c.url},
                                      {"channel", c.channel}, {"views", c.views}, {"duration", c.duration},
                                      {"published", c.published}, {"snippet", c.snippet}}));
      }
      j["channel_name"] = data.yt_channel_name;
      j["channel_description"] = data.yt_channel_desc;
      j["videos"] = std::move(items);
    } else if (data.social_thread) {
      const auto& t = *data.social_thread;
      Json items = Json::array();
      for (const auto& p : t.items) {
        items.push_back(Json::object({{"rank", p.rank}, {"title", p.title}, {"author", p.author},
                                      {"community", p.community}, {"score", p.score},
                                      {"comments", p.comments_count}, {"url", p.url},
                                      {"permalink", p.permalink}, {"snippet", p.snippet}}));
      }
      Json comms = Json::array();
      for (const auto& c : t.comments) {
        comms.push_back(Json::object({{"author", c.author}, {"score", c.score},
                                      {"depth", c.depth}, {"text", c.text}}));
      }
      j["thread"] = Json::object({
          {"community", t.community}, {"title", t.title}, {"author", t.author}, {"score", t.score},
          {"comments_count", t.comments_count}, {"state", t.state}, {"external_url", t.external_url},
          {"body", t.body}, {"items", std::move(items)}, {"comments", std::move(comms)},
      });
    } else if (data.gh_repo) {
      Json repo_j = Json::object({
          {"name", data.gh_repo->repo_name}, {"description", data.gh_repo->description},
          {"stars", data.gh_repo->stars}, {"forks", data.gh_repo->forks},
          {"topics", Json(data.gh_repo->topics)}, {"files", Json(data.gh_repo->files)},
          {"readme", data.gh_repo->readme_text},
      });
      if (!data.gh_repo->license.empty()) repo_j["license"] = data.gh_repo->license;
      j["repo"] = std::move(repo_j);
    } else if (data.gh_blob) {
      j["file"] = Json::object({
          {"path", data.gh_blob->path},
          {"language", data.gh_blob->language},
          {"size", data.gh_blob->size_label},
          {"lines", data.gh_blob->line_count},
          {"raw_url", data.gh_blob->raw_url},
          {"code", data.gh_blob->code},
      });
    } else if (data.wiki) {
      Json ib = Json::object();
      for (const auto& [k, v] : data.wiki->infobox) ib[k] = v;
      j["wikipedia"] = Json::object({{"title", data.wiki->title}, {"summary", data.wiki->summary},
                                     {"infobox", std::move(ib)}, {"sections", Json(data.wiki->sections)}});
    } else if (data.is_feed_document) {
      Json entries = Json::array();
      for (const auto& e : data.feed_entries) {
        entries.push_back(Json::object({{"title", e.title}, {"link", e.link}, {"author", e.author},
                                        {"published", e.published}, {"summary", e.summary}}));
      }
      j["feed_title"] = data.feed_title;
      j["entries"] = std::move(entries);
    } else {
      return render_structured(data, url, true);
    }
    return j.dump(2);
  }

  std::ostringstream oss;

  // YouTube Video
  if (data.yt_video) {
    const auto& v = *data.yt_video;
    oss << "# [YouTube Video] " << v.title << "\n";
    oss << "- **Video ID:** " << v.video_id << " | **URL:** https://www.youtube.com/watch?v=" << v.video_id << "\n";
    oss << "- **Channel:** " << v.channel;
    if (!v.subscribers.empty()) oss << " (" << v.subscribers << ")";
    if (!v.channel_url.empty()) oss << " [" << v.channel_url << "]";
    oss << "\n";
    oss << "- **Stats:** views=" << (v.views.empty() ? "?" : v.views);
    if (!v.likes.empty()) oss << " | likes=" << v.likes;
    if (!v.comments_count.empty()) oss << " | comments=" << v.comments_count;
    oss << " | duration=" << (v.duration_formatted.empty() ? "?" : v.duration_formatted)
        << " | published=" << (v.publish_date.empty() ? "?" : v.publish_date);
    if (!v.category.empty()) oss << " | category=" << v.category;
    if (v.is_live) oss << " | LIVE";
    oss << "\n";
    if (!v.caption_tracks.empty()) {
      oss << "- **Transcript Tracks Available (call extract format=\"transcript\"):** ";
      for (size_t i = 0; i < v.caption_tracks.size(); ++i) {
        if (i > 0) oss << ", ";
        oss << v.caption_tracks[i].lang_code << " (" << v.caption_tracks[i].name
            << (v.caption_tracks[i].is_auto_generated ? ", auto" : "") << ")";
      }
      oss << "\n";
    }
    if (!v.keywords.empty()) {
      oss << "- **Tags:** ";
      for (size_t i = 0; i < std::min<size_t>(v.keywords.size(), 12); ++i) {
        if (i > 0) oss << ", ";
        oss << v.keywords[i];
      }
      oss << "\n";
    }
    if (!v.chapters.empty()) {
      oss << "\n## Chapters\n";
      for (const auto& ch : v.chapters) {
        oss << "- [" << ch.timestamp << "] " << ch.title << "\n";
      }
    }
    if (!v.description.empty()) {
      oss << "\n## Description\n" << v.description << "\n";
    }
    if (!v.top_comments.empty()) {
      oss << "\n## Top Comment Preview\n";
      for (const auto& tc : v.top_comments) oss << "- " << tc << "\n";
    }
    if (!v.related_videos.empty()) {
      oss << "\n## Related Videos (" << v.related_videos.size() << ")\n";
      for (size_t i = 0; i < std::min<size_t>(v.related_videos.size(), 12); ++i) {
        const auto& r = v.related_videos[i];
        oss << "- **" << r.title << "**";
        if (!r.channel.empty()) oss << " — " << r.channel;
        if (!r.duration.empty()) oss << " [" << r.duration << "]";
        if (!r.views.empty()) oss << " (" << r.views << ")";
        oss << " -> " << r.url << "\n";
      }
    }
    return oss.str();
  }

  // YouTube Search / Channel
  if (!data.yt_items.empty() || !data.yt_channel_name.empty()) {
    if (!data.yt_channel_name.empty()) {
      oss << "# [YouTube Channel] " << data.yt_channel_name << "\n";
      if (!data.yt_channel_handle.empty()) oss << "- **URL:** " << data.yt_channel_handle << "\n";
      if (!data.yt_channel_desc.empty()) oss << "- **About:** " << data.yt_channel_desc << "\n";
      oss << "\n## Videos (" << data.yt_items.size() << ")\n";
    } else {
      oss << "# [YouTube Search Results] (" << data.yt_items.size() << " videos)\n";
    }
    for (size_t i = 0; i < data.yt_items.size(); ++i) {
      const auto& v = data.yt_items[i];
      oss << (i + 1) << ". **" << v.title << "**";
      if (!v.duration.empty()) oss << " [" << v.duration << "]";
      oss << "\n   - channel: " << v.channel;
      if (!v.views.empty()) oss << " | " << v.views;
      if (!v.published.empty()) oss << " | " << v.published;
      oss << "\n   - url: " << v.url << "\n";
      if (!v.snippet.empty()) oss << "   - snippet: " << v.snippet << "\n";
    }
    return oss.str();
  }

  // Reddit / Hacker News / GitHub Issue / Bluesky / X / Mastodon
  if (data.social_thread) {
    const auto& t = *data.social_thread;
    oss << "# [" << t.platform;
    if (!t.community.empty()) oss << " " << t.community;
    oss << "] " << (t.title.empty() ? data.meta.title : t.title) << "\n";
    if (!t.author.empty() || !t.score.empty() || !t.state.empty()) {
      oss << "- ";
      if (!t.state.empty()) oss << "**State:** " << t.state << " | ";
      if (!t.author.empty()) oss << "**Author:** " << t.author;
      if (!t.score.empty()) oss << " | **Score:** " << t.score;
      if (!t.comments_count.empty()) oss << " | **Comments:** " << t.comments_count;
      if (!t.created.empty()) oss << " | **Time:** " << t.created;
      if (!t.flair.empty()) oss << " | **Flair:** " << t.flair;
      oss << "\n";
    }
    if (!t.external_url.empty() && t.external_url != t.url) {
      oss << "- **Link:** " << t.external_url << "\n";
    }
    if (!t.body.empty()) {
      oss << "\n## Post Content\n" << t.body << "\n";
    }
    if (!t.items.empty()) {
      oss << "\n## Posts (" << t.items.size() << ")\n";
      for (const auto& p : t.items) {
        oss << p.rank << ". **" << p.title << "**";
        if (!p.domain.empty()) oss << " (" << p.domain << ")";
        oss << "\n   -";
        if (!p.community.empty()) oss << " " << p.community << " |";
        if (!p.score.empty()) oss << " score=" << p.score << " |";
        if (!p.author.empty()) oss << " by " << p.author << " |";
        if (!p.comments_count.empty()) oss << " comments=" << p.comments_count;
        if (!p.created.empty()) oss << " | " << p.created;
        oss << "\n";
        if (!p.url.empty()) oss << "   - url: " << p.url << "\n";
        if (!p.permalink.empty() && p.permalink != p.url) oss << "   - discussion: " << p.permalink << "\n";
        if (!p.snippet.empty()) oss << "   - preview: " << p.snippet << "\n";
      }
    }
    if (!t.comments.empty()) {
      oss << "\n## Comments (" << t.comments.size() << ")\n";
      for (const auto& c : t.comments) {
        std::string indent(static_cast<size_t>(std::min(c.depth, 6)) * 2, ' ');
        oss << indent << "- **" << (c.author.empty() ? "anon" : c.author) << "**";
        if (!c.score.empty()) oss << " [" << c.score << "]";
        if (!c.created.empty()) oss << " (" << c.created << ")";
        oss << ": " << c.text << "\n";
      }
    }
    return oss.str();
  }

  // GitHub Repo
  if (data.gh_repo) {
    const auto& r = *data.gh_repo;
    oss << "# [GitHub Repo] " << r.repo_name << "\n";
    if (!r.description.empty()) oss << "- **Description:** " << r.description << "\n";
    if (!r.stars.empty() || !r.forks.empty() || !r.license.empty()) {
      oss << "- ";
      bool need_sep = false;
      if (!r.stars.empty()) { oss << "**Stars:** " << r.stars; need_sep = true; }
      if (!r.forks.empty()) { if (need_sep) oss << " | "; oss << "**Forks:** " << r.forks; need_sep = true; }
      if (!r.license.empty()) { if (need_sep) oss << " | "; oss << "**License:** " << r.license; }
      oss << "\n";
    }
    if (!r.topics.empty()) {
      oss << "- **Topics:** ";
      for (size_t i = 0; i < r.topics.size(); ++i) {
        if (i > 0) oss << ", ";
        oss << r.topics[i];
      }
      oss << "\n";
    }
    if (!r.files.empty()) {
      oss << "\n## Files\n";
      for (const auto& f : r.files) oss << "- " << f << "\n";
    }
    if (!r.readme_text.empty()) {
      oss << "\n## README\n" << r.readme_text << "\n";
    }
    return oss.str();
  }

  // GitHub Source File (/blob/)
  if (data.gh_blob) {
    const auto& b = *data.gh_blob;
    oss << "# [GitHub File] " << (b.path.empty() ? url.path : b.path) << "\n";
    oss << "- **Language:** " << (b.language.empty() ? "text" : b.language)
        << " | **Lines:** " << b.line_count;
    if (!b.size_label.empty()) oss << " | **Size:** " << b.size_label;
    oss << "\n";
    if (!b.raw_url.empty()) oss << "- **Raw URL:** " << b.raw_url << "\n";
    oss << "\n```" << b.language << "\n" << b.code << "\n```\n";
    return oss.str();
  }

  // Wikipedia
  if (data.wiki) {
    const auto& w = *data.wiki;
    oss << "# [Wikipedia] " << w.title << "\n\n";
    if (!w.summary.empty()) oss << w.summary << "\n";
    if (!w.infobox.empty()) {
      oss << "\n## Infobox\n";
      for (const auto& [k, v] : w.infobox) oss << "- **" << k << ":** " << v << "\n";
    }
    if (!w.sections.empty()) {
      oss << "\n## Sections\n";
      for (const auto& s : w.sections) oss << "- " << s << "\n";
    }
    return oss.str();
  }

  // RSS / Atom Feed
  if (data.is_feed_document) {
    oss << "# [Feed] " << (data.feed_title.empty() ? url.href : data.feed_title)
        << " (" << data.feed_entries.size() << " entries)\n\n";
    for (size_t i = 0; i < data.feed_entries.size(); ++i) {
      const auto& e = data.feed_entries[i];
      oss << (i + 1) << ". **" << e.title << "**";
      if (!e.published.empty()) oss << " (" << e.published << ")";
      if (!e.author.empty()) oss << " — " << e.author;
      oss << "\n";
      if (!e.link.empty()) oss << "   - link: " << e.link << "\n";
      if (!e.summary.empty()) oss << "   - " << e.summary << "\n";
    }
    return oss.str();
  }

  // Access Block / Auth Wall / HTTP Error (when no platform data was extracted)
  if (!data.access_status.empty()) {
    oss << "# [" << access_status_heading(data.access_status, data.http_status) << "] ";
    if (!data.meta.title.empty()) {
      oss << data.meta.title << " (" << data.detected_platform << ")\n";
    } else {
      oss << "HTTP " << data.http_status << " (" << data.detected_platform << ")\n";
    }
    oss << "- **HTTP Status:** " << data.http_status << "\n";
    oss << "- **Access Status:** " << data.access_status << "\n";
    if (!data.requested_url.empty() && data.requested_url != url.href) {
      oss << "- **Redirected From:** " << data.requested_url << "\n";
    }
    oss << "- **URL:** " << url.href << "\n";
    if (!data.access_message.empty()) {
      oss << "- **Detail:** " << data.access_message << "\n";
    }
    if (!data.meta.description.empty() &&
        data.access_message.find(data.meta.description) == std::string::npos) {
      oss << "- **Description:** " << data.meta.description << "\n";
    }
    oss << "- **Hint:** " << access_status_hint(data.access_status) << "\n";
    return oss.str();
  }

  // Fallback: render structured metadata + JSON-LD cleanly
  return render_structured(data, url, false);
}

std::string ResearchExtractor::build_search_url(std::string_view engine,
                                                std::string_view query,
                                                std::string_view subreddit) {
  std::string eng = to_lower_copy(engine);
  std::string q = url_encode_component(query);
  if (eng == "youtube" || eng == "yt") {
    return "https://www.youtube.com/results?search_query=" + q;
  }
  if (eng == "reddit") {
    if (!subreddit.empty()) {
      std::string sub(subreddit);
      if (sub.starts_with("r/")) sub = sub.substr(2);
      return "https://old.reddit.com/r/" + url_encode_component(sub) +
             "/search?q=" + q + "&restrict_sr=on&sort=relevance";
    }
    return "https://old.reddit.com/search?q=" + q + "&sort=relevance";
  }
  if (eng == "hn" || eng == "hackernews") {
    return "https://hn.algolia.com/api/v1/search?query=" + q;
  }
  if (eng == "wikipedia" || eng == "wiki") {
    return "https://en.wikipedia.org/w/api.php?action=query&list=search&srsearch=" + q +
           "&srlimit=10&format=json";
  }
  if (eng == "github" || eng == "gh") {
    return "https://github.com/search?q=" + q + "&type=repositories";
  }
  if (eng == "arxiv") {
    // arXiv ORs bare words. Require them all, unless the caller wrote arXiv syntax ("phrase", au:name).
    if (query.find_first_of("\":") == std::string_view::npos) {
      std::istringstream words{std::string(query)};
      std::string terms, word;
      while (words >> word) terms += (terms.empty() ? "all:" : "+AND+all:") + url_encode_component(word);
      q = std::move(terms);
    } else if (query.find(':') == std::string_view::npos) {
      q = "all:" + q;
    }
    return "https://export.arxiv.org/api/query?search_query=" + q + "&max_results=10";
  }
  // Default: DuckDuckGo zero-JS HTML search
  return "https://html.duckduckgo.com/html/?q=" + q;
}

}  // namespace aib
