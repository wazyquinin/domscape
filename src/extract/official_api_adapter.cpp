#include "extract/official_api_adapter.hpp"

#include "core/cookies.hpp"

#include <algorithm>
#include <cctype>
#include <chrono>
#include <sstream>

namespace aib {

namespace {

std::string to_lower_oa(std::string_view s) {
  std::string out(s);
  std::transform(out.begin(), out.end(), out.begin(),
                 [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
  return out;
}

std::string html_escape(std::string_view s) {
  std::string out;
  out.reserve(s.size() + 8);
  for (char c : s) {
    switch (c) {
      case '&': out += "&amp;"; break;
      case '<': out += "&lt;"; break;
      case '>': out += "&gt;"; break;
      case '"': out += "&quot;"; break;
      default: out.push_back(c); break;
    }
  }
  return out;
}

// Stack Exchange API titles are already HTML-entity-encoded (e.g. "&#39;"), so escape only < and >.
std::string escape_angles(std::string_view s) {
  std::string out;
  out.reserve(s.size());
  for (char c : s) {
    if (c == '<') out += "&lt;";
    else if (c == '>') out += "&gt;";
    else out.push_back(c);
  }
  return out;
}

std::string safe_href(std::string_view raw) {
  if (raw.empty()) return {};
  std::string s(raw);
  // Normalize git+https:// or git:// GitHub repo URLs
  if (s.starts_with("git+")) s.erase(0, 4);
  if (s.starts_with("ssh://git@github.com/")) {
    s = "https://github.com/" + s.substr(21);
  } else if (s.starts_with("git://github.com/")) {
    s = "https://github.com/" + s.substr(17);
  }
  if (s.ends_with(".git")) s.resize(s.size() - 4);
  if (!s.starts_with("https://") && !s.starts_with("http://")) return {};
  return s;
}

bool is_valid_npm_segment(std::string_view seg) {
  if (seg.empty() || seg.size() > 214) return false;
  if (seg == "." || seg == ".." || seg.find("..") != std::string_view::npos) return false;
  for (unsigned char c : seg) {
    if (c <= 0x20 || c >= 0x7F || c == '/' || c == '\\' || c == '?' || c == '#' || c == '%') {
      return false;
    }
  }
  return true;
}

bool is_valid_crate_name(std::string_view s) {
  if (s.empty() || s.size() > 64) return false;
  for (unsigned char c : s) {
    if (!std::isalnum(c) && c != '_' && c != '-') return false;
  }
  return true;
}

bool is_valid_version_token(std::string_view s) {
  if (s.empty() || s.size() > 64) return false;
  if (s.find("..") != std::string_view::npos) return false;
  for (unsigned char c : s) {
    if (!std::isalnum(c) && c != '.' && c != '-' && c != '+' && c != '_') return false;
  }
  return true;
}

bool is_digits(std::string_view s) {
  if (s.empty() || s.size() > 12) return false;
  for (unsigned char c : s) {
    if (c < '0' || c > '9') return false;
  }
  return true;
}

std::vector<std::string_view> split_path_segments(std::string_view path) {
  std::vector<std::string_view> segs;
  size_t i = 0;
  while (i < path.size()) {
    while (i < path.size() && path[i] == '/') ++i;
    if (i >= path.size()) break;
    size_t s = i;
    while (i < path.size() && path[i] != '/') ++i;
    if (i > s) segs.push_back(path.substr(s, i - s));
  }
  return segs;
}

std::string json_scalar_str(const Json& v) {
  if (v.is_string()) return v.as_string_ref();
  if (v.is_number_integer()) return std::to_string(v.as_int());
  if (v.is_number_float()) return std::to_string(v.as_double());
  if (v.is_boolean()) return v.as_bool() ? "true" : "false";
  return {};
}

std::string escape_json_ld_script(std::string s) {
  // Prevent closing </script> injection inside JSON-LD blocks
  size_t pos = 0;
  while ((pos = s.find("</", pos)) != std::string::npos) {
    s.replace(pos, 2, "<\\/");
    pos += 3;
  }
  return s;
}

std::string format_count(int64_t n) {
  std::string s = std::to_string(n);
  std::string out;
  int count = 0;
  for (auto it = s.rbegin(); it != s.rend(); ++it) {
    if (count > 0 && count % 3 == 0 && *it != '-') out.push_back(',');
    out.push_back(*it);
    ++count;
  }
  std::reverse(out.begin(), out.end());
  return out;
}

std::string map_stackexchange_site(std::string_view host_lc) {
  if (host_lc == "stackoverflow.com" || host_lc == "www.stackoverflow.com") return "stackoverflow";
  if (host_lc == "serverfault.com" || host_lc == "www.serverfault.com") return "serverfault";
  if (host_lc == "superuser.com" || host_lc == "www.superuser.com") return "superuser";
  if (host_lc == "askubuntu.com" || host_lc == "www.askubuntu.com") return "askubuntu";
  if (host_lc == "mathoverflow.net" || host_lc == "www.mathoverflow.net") return "mathoverflow.net";
  if (host_lc.ends_with(".stackexchange.com")) {
    std::string_view sub = host_lc.substr(0, host_lc.size() - 18);
    if (!sub.empty() && sub.find('.') == std::string_view::npos && sub != "meta" && sub != "api") {
      return std::string(sub);
    }
  }
  return {};
}

bool is_valid_id_segment(std::string_view s, size_t max_len = 128) {
  if (s.empty() || s.size() > max_len) return false;
  if (s == "." || s == ".." || s.find("..") != std::string_view::npos) return false;
  for (unsigned char c : s) {
    if (!std::isalnum(c) && c != '_' && c != '-' && c != '.') return false;
  }
  return true;
}

std::string xml_decode_basic(std::string_view s) {
  std::string out;
  out.reserve(s.size());
  for (size_t i = 0; i < s.size(); ++i) {
    if (s[i] == '&') {
      if (s.substr(i).starts_with("&amp;")) { out.push_back('&'); i += 4; continue; }
      if (s.substr(i).starts_with("&lt;")) { out.push_back('<'); i += 3; continue; }
      if (s.substr(i).starts_with("&gt;")) { out.push_back('>'); i += 3; continue; }
      if (s.substr(i).starts_with("&quot;")) { out.push_back('"'); i += 5; continue; }
      if (s.substr(i).starts_with("&apos;") || s.substr(i).starts_with("&#39;")) {
        out.push_back('\'');
        i += (s[i + 1] == '#' ? 4 : 5);
        continue;
      }
    }
    out.push_back(s[i]);
  }
  return out;
}

std::string collapse_ws(std::string_view s) {
  std::string out;
  out.reserve(s.size());
  bool in_ws = true;
  for (unsigned char c : s) {
    if (std::isspace(c)) {
      if (!in_ws) {
        out.push_back(' ');
        in_ws = true;
      }
    } else {
      out.push_back(static_cast<char>(c));
      in_ws = false;
    }
  }
  if (!out.empty() && out.back() == ' ') out.pop_back();
  return out;
}

std::string extract_xml_tag_text(std::string_view xml, std::string_view tag, size_t start_pos = 0, size_t* end_pos = nullptr) {
  std::string open = "<" + std::string(tag);
  std::string close = "</" + std::string(tag) + ">";
  size_t pos = xml.find(open, start_pos);
  while (pos != std::string_view::npos) {
    size_t after = pos + open.size();
    if (after < xml.size() && (xml[after] == '>' || std::isspace(static_cast<unsigned char>(xml[after])))) {
      size_t gt = xml.find('>', after);
      if (gt == std::string_view::npos) return {};
      size_t cl = xml.find(close, gt + 1);
      if (cl == std::string_view::npos) return {};
      if (end_pos) *end_pos = cl + close.size();
      return xml_decode_basic(xml.substr(gt + 1, cl - gt - 1));
    }
    pos = xml.find(open, after);
  }
  return {};
}

std::string query_param_value(std::string_view query, std::string_view key) {
  size_t pos = 0;
  while (pos < query.size()) {
    size_t amp = query.find('&', pos);
    std::string_view part = (amp == std::string_view::npos) ? query.substr(pos) : query.substr(pos, amp - pos);
    pos = (amp == std::string_view::npos) ? query.size() : amp + 1;
    size_t eq = part.find('=');
    if (eq == std::string_view::npos) continue;
    if (part.substr(0, eq) == key) return std::string(part.substr(eq + 1));
  }
  return {};
}

bool is_valid_g_id(std::string_view s, size_t min_len = 8, size_t max_len = 128) {
  if (s.size() < min_len || s.size() > max_len) return false;
  return std::all_of(s.begin(), s.end(), [](unsigned char c) {
    return std::isalnum(c) || c == '-' || c == '_';
  });
}

std::string base64url_decode_oa(std::string_view b64) {
  auto dval = [](char c) -> int {
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return c - 'a' + 26;
    if (c >= '0' && c <= '9') return c - '0' + 52;
    if (c == '+' || c == '-') return 62;
    if (c == '/' || c == '_') return 63;
    return -1;
  };
  std::string out;
  out.reserve((b64.size() * 3) / 4);
  int buf = 0, bits = -8;
  for (char c : b64) {
    if (c == '=') break;
    int v = dval(c);
    if (v < 0) continue;
    buf = (buf << 6) | v;
    bits += 6;
    if (bits >= 0) {
      out.push_back(static_cast<char>((buf >> bits) & 0xFF));
      bits -= 8;
    }
  }
  return out;
}

std::string strip_html_tags_plain(std::string_view s) {
  std::string out;
  out.reserve(s.size());
  bool in_tag = false;
  for (size_t i = 0; i < s.size(); ++i) {
    char c = s[i];
    if (c == '<') { in_tag = true; continue; }
    if (c == '>') { in_tag = false; out.push_back(' '); continue; }
    if (!in_tag) out.push_back(c);
  }
  return collapse_ws(xml_decode_basic(out));
}

bool allowed_for_api(const ParsedUrl& api_url,
                     const SecurityPolicy& policy,
                     const std::vector<std::string>& allowed_domains,
                     bool resolve_dns) {
  if (!policy.check_url(api_url, resolve_dns).allowed) return false;
  if (!allowed_domains.empty() &&
      !SecurityPolicy::matches_domain_list_static(api_url.host, allowed_domains)) {
    return false;
  }
  return true;
}

}  // namespace

std::optional<OfficialApiMatch> OfficialApiAdapter::match(const ParsedUrl& url,
                                                         const AuthProfile* auth) {
  if (!url.is_http()) return std::nullopt;
  std::string_view h = url.host;
  if (h.empty()) return std::nullopt;

  // Fast reject when host is none of our supported domains
  char back = static_cast<char>(std::tolower(static_cast<unsigned char>(h.back())));
  if (back != 'm' && back != 'o' && back != 't' && back != 'g' && back != 'e' && back != 'p') {
    return std::nullopt;
  }

  std::string host_lc = to_lower_oa(h);

  // 10) Google Docs / Sheets / Slides (REST API v1/v4 when configured in AuthProfile; public export otherwise)
  if (host_lc == "docs.google.com") {
    auto segs = split_path_segments(url.path);
    size_t d_idx = (segs.size() >= 3 && segs[1] == "d") ? 1u
                 : ((segs.size() >= 5 && segs[1] == "u" && is_digits(segs[2]) && segs[3] == "d") ? 3u : 0u);
    if (d_idx > 0 && d_idx + 1 < segs.size() && segs[d_idx + 1].size() >= 10) {
      std::string doc_id(segs[d_idx + 1]);
      bool valid_id = is_valid_g_id(doc_id, 10, 128);
      if (valid_id && segs[0] == "spreadsheets") {
        std::string gid = query_param_value(url.query, "gid");
        if (gid.empty() && !url.hash.empty()) {
          gid = query_param_value(url.hash, "gid");
        }
        if (auth && !auth->headers_for_origin("sheets.googleapis.com").empty()) {
          OfficialApiMatch m;
          m.kind = OfficialApiKind::GoogleSheetApi;
          m.original_url = url.href;
          m.site_name = "google_spreadsheets_api";
          m.item_id = doc_id;
          m.accept_header = "application/json";
          if (!gid.empty() && is_digits(gid)) m.version = gid;
          m.primary_api_url =
              "https://sheets.googleapis.com/v4/spreadsheets/" + doc_id +
              "?fields=properties.title,sheets(properties(title,sheetId),data.rowData.values.formattedValue)";
          return m;
        }
        OfficialApiMatch m;
        m.kind = OfficialApiKind::GoogleSheetPublic;
        m.original_url = url.href;
        m.site_name = "google_spreadsheets";
        m.item_id = doc_id;
        m.accept_header = "text/csv,text/plain,*/*";
        m.primary_api_url = "https://docs.google.com/spreadsheets/d/" + doc_id + "/export?format=csv";
        if (!gid.empty() && is_digits(gid)) {
          m.version = gid;
          m.primary_api_url += "&gid=" + gid;
        }
        return m;
      }
      if (valid_id && segs[0] == "document") {
        if (auth && !auth->headers_for_origin("docs.googleapis.com").empty()) {
          OfficialApiMatch m;
          m.kind = OfficialApiKind::GoogleDocApi;
          m.original_url = url.href;
          m.site_name = "google_document_api";
          m.item_id = doc_id;
          m.accept_header = "application/json";
          m.primary_api_url = "https://docs.googleapis.com/v1/documents/" + doc_id;
          return m;
        }
        OfficialApiMatch m;
        m.kind = OfficialApiKind::GoogleDocPublic;
        m.original_url = url.href;
        m.site_name = "google_document";
        m.item_id = doc_id;
        m.accept_header = "text/plain";
        m.primary_api_url = "https://docs.google.com/document/d/" + doc_id + "/export?format=txt";
        return m;
      }
      if (valid_id && segs[0] == "presentation") {
        OfficialApiMatch m;
        m.kind = OfficialApiKind::GoogleDocPublic;
        m.original_url = url.href;
        m.site_name = "google_presentation";
        m.item_id = doc_id;
        m.accept_header = "text/plain";
        m.primary_api_url = "https://docs.google.com/presentation/d/" + doc_id + "/export?format=txt";
        return m;
      }
    }
    return std::nullopt;
  }

  // 15) Sanctioned Google Drive REST API v3 bridge (requires AuthProfile headers for www.googleapis.com)
  if (host_lc == "drive.google.com") {
    if (!auth || auth->headers_for_origin("www.googleapis.com").empty()) return std::nullopt;
    auto segs = split_path_segments(url.path);
    size_t f_id_idx = (segs.size() >= 3 && segs[0] == "file" && segs[1] == "d") ? 2u
                    : ((segs.size() >= 5 && segs[0] == "file" && segs[1] == "u" && is_digits(segs[2]) && segs[3] == "d") ? 4u : 0u);
    if (f_id_idx > 0 && is_valid_g_id(segs[f_id_idx], 10, 128)) {
      OfficialApiMatch m;
      m.kind = OfficialApiKind::GoogleDriveFile;
      m.original_url = url.href;
      m.site_name = "google_drive";
      m.item_id = std::string(segs[f_id_idx]);
      m.version = "file";
      m.accept_header = "application/json";
      m.primary_api_url = "https://www.googleapis.com/drive/v3/files/" + m.item_id +
                          "?fields=id,name,mimeType,description,size,modifiedTime,webViewLink,owners(displayName)";
      return m;
    }
    // /drive/folders/<id> or /drive/u/0/folders/<id>
    for (size_t i = 0; i + 1 < segs.size(); ++i) {
      if (segs[i] == "folders" && is_valid_g_id(segs[i + 1], 10, 128)) {
        OfficialApiMatch m;
        m.kind = OfficialApiKind::GoogleDriveFile;
        m.original_url = url.href;
        m.site_name = "google_drive";
        m.item_id = std::string(segs[i + 1]);
        m.version = "folder";
        m.accept_header = "application/json";
        m.primary_api_url = "https://www.googleapis.com/drive/v3/files?q='" + m.item_id +
                            "'+in+parents+and+trashed=false&fields=files(id,name,mimeType,size,modifiedTime,webViewLink)&pageSize=50";
        return m;
      }
    }
    if (segs.size() == 1 && (segs[0] == "open" || segs[0] == "uc")) {
      std::string id = query_param_value(url.query, "id");
      if (is_valid_g_id(id, 10, 128)) {
        OfficialApiMatch m;
        m.kind = OfficialApiKind::GoogleDriveFile;
        m.original_url = url.href;
        m.site_name = "google_drive";
        m.item_id = id;
        m.version = "file";
        m.accept_header = "application/json";
        m.primary_api_url = "https://www.googleapis.com/drive/v3/files/" + id +
                            "?fields=id,name,mimeType,description,size,modifiedTime,webViewLink,owners(displayName)";
        return m;
      }
    }
    return std::nullopt;
  }

  // 16) Sanctioned Gmail Read-Only REST API v1 bridge (strictly GET; requires AuthProfile for gmail.googleapis.com)
  if (host_lc == "mail.google.com") {
    if (!auth || auth->headers_for_origin("gmail.googleapis.com").empty()) return std::nullopt;
    std::string id;
    bool is_message = false;
    auto segs = split_path_segments(url.path);
    if (segs.size() >= 2 && segs[segs.size() - 2] == "messages" && is_valid_g_id(segs.back(), 6, 64)) {
      id = std::string(segs.back());
      is_message = true;
    } else if (segs.size() >= 2 && segs[segs.size() - 2] == "threads" && is_valid_g_id(segs.back(), 6, 64)) {
      id = std::string(segs.back());
    } else {
      std::string perm = query_param_value(url.query, "permmsgid");
      if (perm.starts_with("msg-f:") && is_valid_g_id(std::string_view(perm).substr(6), 6, 64)) {
        id = perm.substr(6);
        is_message = true;
      } else if ((perm.starts_with("msg-f%3A") || perm.starts_with("msg-f%3a")) &&
                 is_valid_g_id(std::string_view(perm).substr(8), 6, 64)) {
        id = perm.substr(8);
        is_message = true;
      } else if (std::string th = query_param_value(url.query, "th"); is_valid_g_id(th, 6, 64)) {
        id = std::move(th);
      } else if (!url.hash.empty()) {
        std::string hpath = url.hash;
        if (size_t q = hpath.find('?'); q != std::string::npos) hpath.resize(q);
        auto hsegs = split_path_segments(hpath);
        if (hsegs.size() >= 2 && is_valid_g_id(hsegs.back(), 8, 64)) {
          id = std::string(hsegs.back());
        }
      }
    }
    if (!id.empty()) {
      OfficialApiMatch m;
      m.kind = OfficialApiKind::GmailReadOnly;
      m.original_url = url.href;
      m.site_name = "gmail";
      m.item_id = id;
      m.version = is_message ? "message" : "thread";
      m.accept_header = "application/json";
      m.primary_api_url = "https://gmail.googleapis.com/gmail/v1/users/me/" +
                          std::string(is_message ? "messages/" : "threads/") + id + "?format=full";
      return m;
    }
    return std::nullopt;
  }

  // 12) Sanctioned Figma REST API bridge (requires user token in AuthProfile for api.figma.com)
  if (host_lc == "figma.com" || host_lc == "www.figma.com") {
    if (!auth || auth->headers_for_origin("api.figma.com").empty()) return std::nullopt;
    auto segs = split_path_segments(url.path);
    if (segs.size() >= 2 && (segs[0] == "file" || segs[0] == "design") && is_valid_id_segment(segs[1], 64)) {
      OfficialApiMatch m;
      m.kind = OfficialApiKind::FigmaFile;
      m.original_url = url.href;
      m.site_name = "figma";
      m.item_id = std::string(segs[1]);
      m.accept_header = "application/json";
      std::string node_id = query_param_value(url.query, "node-id");
      if (!node_id.empty()) {
        std::replace(node_id.begin(), node_id.end(), '-', ':');
        m.version = node_id;
        m.primary_api_url = "https://api.figma.com/v1/files/" + m.item_id + "/nodes?ids=" + node_id;
      } else {
        m.primary_api_url = "https://api.figma.com/v1/files/" + m.item_id + "?depth=3";
      }
      return m;
    }
    return std::nullopt;
  }

  // 13) Sanctioned Notion REST API bridge (requires user token in AuthProfile for api.notion.com)
  if (host_lc == "notion.so" || host_lc == "www.notion.so" || host_lc.ends_with(".notion.site")) {
    if (!auth || auth->headers_for_origin("api.notion.com").empty()) return std::nullopt;
    auto segs = split_path_segments(url.path);
    if (!segs.empty()) {
      std::string last(segs.back());
      auto is_hex_str = [](std::string_view s) {
        return !s.empty() && std::all_of(s.begin(), s.end(), [](unsigned char c) {
          return std::isxdigit(c);
        });
      };
      std::string hex32;
      if (last.size() >= 32 && is_hex_str(std::string_view(last).substr(last.size() - 32))) {
        hex32 = last.substr(last.size() - 32);
      } else {
        std::string stripped;
        for (char c : last) {
          if (c != '-' && std::isxdigit(static_cast<unsigned char>(c))) stripped.push_back(c);
          else if (c != '-') stripped.clear();
        }
        if (stripped.size() >= 32) hex32 = stripped.substr(stripped.size() - 32);
      }
      if (hex32.size() == 32) {
        std::string uuid = hex32.substr(0, 8) + "-" + hex32.substr(8, 4) + "-" +
                           hex32.substr(12, 4) + "-" + hex32.substr(16, 4) + "-" +
                           hex32.substr(20, 12);
        OfficialApiMatch m;
        m.kind = OfficialApiKind::NotionPage;
        m.original_url = url.href;
        m.site_name = "notion";
        m.item_id = uuid;
        m.accept_header = "application/json";
        m.primary_api_url = "https://api.notion.com/v1/pages/" + uuid;
        m.secondary_api_url = "https://api.notion.com/v1/blocks/" + uuid + "/children?page_size=100";
        m.extra_headers.emplace_back("Notion-Version", "2022-06-28");
        return m;
      }
    }
    return std::nullopt;
  }

  // 14) Sanctioned Linear GraphQL API bridge (requires user token in AuthProfile for api.linear.app)
  if (host_lc == "linear.app" || host_lc == "www.linear.app") {
    if (!auth || auth->headers_for_origin("api.linear.app").empty()) return std::nullopt;
    auto segs = split_path_segments(url.path);
    if (segs.size() >= 3 && segs[1] == "issue") {
      std::string ident(segs[2]);
      size_t dash = ident.find('-');
      bool valid = dash != std::string::npos && dash >= 1 && dash <= 12 &&
                   dash + 1 < ident.size() && is_digits(std::string_view(ident).substr(dash + 1)) &&
                   std::all_of(ident.begin(), ident.begin() + static_cast<long>(dash),
                               [](unsigned char c) { return std::isalnum(c); });
      if (valid) {
        OfficialApiMatch m;
        m.kind = OfficialApiKind::LinearIssue;
        m.original_url = url.href;
        m.site_name = "linear";
        m.item_id = ident;
        m.accept_header = "application/json";
        m.primary_api_url = "https://api.linear.app/graphql";
        std::string gql =
            "query($id:String!){issue(id:$id){identifier title description priorityLabel url "
            "state{name} assignee{name} labels{nodes{name}} comments{nodes{body user{name}}}}}";
        Json body = Json::object({
            {"query", gql},
            {"variables", Json::object({{"id", ident}})},
        });
        m.post_body = body.dump();
        return m;
      }
    }
    return std::nullopt;
  }

  // 11) X / Twitter status: official API v2 when AuthProfile configures api.x.com / api.twitter.com,
  //     falling back to public publish.twitter.com oEmbed API when unconfigured.
  if (host_lc == "x.com" || host_lc == "www.x.com" || host_lc == "twitter.com" || host_lc == "www.twitter.com") {
    auto segs = split_path_segments(url.path);
    std::string status_id;
    std::string user_handle;
    if (segs.size() >= 3 && segs[1] == "status" && !segs[2].empty() && segs[2].size() <= 32 &&
        std::all_of(segs[2].begin(), segs[2].end(), [](unsigned char c) { return std::isdigit(c); })) {
      user_handle = std::string(segs[0]);
      status_id = std::string(segs[2]);
    } else if (segs.size() >= 4 && segs[0] == "i" && segs[1] == "web" && segs[2] == "status" &&
               !segs[3].empty() && segs[3].size() <= 32 &&
               std::all_of(segs[3].begin(), segs[3].end(), [](unsigned char c) { return std::isdigit(c); })) {
      user_handle = "i";
      status_id = std::string(segs[3]);
    }
    if (!status_id.empty()) {
      std::string api_host;
      if (auth && !auth->headers_for_origin("api.x.com").empty()) api_host = "api.x.com";
      else if (auth && !auth->headers_for_origin("api.twitter.com").empty()) api_host = "api.twitter.com";
      if (!api_host.empty()) {
        OfficialApiMatch m;
        m.kind = OfficialApiKind::XApiV2Tweet;
        m.original_url = url.href;
        m.site_name = "x_api_v2";
        m.item_id = status_id;
        m.version = user_handle;
        m.accept_header = "application/json";
        m.primary_api_url = "https://" + api_host + "/2/tweets/" + status_id +
                            "?tweet.fields=created_at,author_id,public_metrics,lang"
                            "&expansions=author_id&user.fields=name,username,verified";
        return m;
      }
      OfficialApiMatch m;
      m.kind = OfficialApiKind::XPostOEmbed;
      m.original_url = url.href;
      m.site_name = "x";
      m.item_id = status_id;
      m.version = user_handle;
      m.accept_header = "application/json";
      static constexpr char kHex[] = "0123456789ABCDEF";
      std::string enc;
      enc.reserve(url.href.size() + 16);
      for (unsigned char c : url.href) {
        if (std::isalnum(c) || c == '-' || c == '_' || c == '.' || c == '~') enc.push_back(static_cast<char>(c));
        else { enc.push_back('%'); enc.push_back(kHex[c >> 4]); enc.push_back(kHex[c & 15]); }
      }
      m.primary_api_url = "https://publish.twitter.com/oembed?url=" + enc + "&omit_script=true";
      return m;
    }
    return std::nullopt;
  }

  // 17) Sanctioned Reddit Official OAuth API bridge (requires AuthProfile for oauth.reddit.com;
  //     keeps public .json/HTML behavior untouched when unconfigured).
  if (host_lc == "reddit.com" || host_lc == "www.reddit.com" || host_lc == "old.reddit.com" ||
      host_lc == "new.reddit.com" || host_lc == "np.reddit.com") {
    if (!auth || auth->headers_for_origin("oauth.reddit.com").empty()) return std::nullopt;
    auto strip_json_ext = [](std::string_view sv) {
      if (sv.size() > 5 && sv.ends_with(".json")) sv.remove_suffix(5);
      return sv;
    };
    auto segs = split_path_segments(url.path);
    if (segs.size() >= 4 && segs[0] == "r" && segs[2] == "comments") {
      std::string_view sub_sv = segs[1];
      std::string_view post_sv = strip_json_ext(segs[3]);
      if (is_valid_id_segment(sub_sv, 64) && is_valid_id_segment(post_sv, 32)) {
        OfficialApiMatch m;
        m.kind = OfficialApiKind::RedditOAuth;
        m.original_url = url.href;
        m.site_name = "reddit_oauth";
        m.item_id = std::string(post_sv);
        m.version = std::string(sub_sv);
        m.accept_header = "application/json";
        m.primary_api_url = "https://oauth.reddit.com/r/" + m.version + "/comments/" + m.item_id +
                            ".json?raw_json=1&limit=25";
        return m;
      }
    }
    if (segs.size() >= 2 && segs[0] == "comments") {
      std::string_view post_sv = strip_json_ext(segs[1]);
      if (is_valid_id_segment(post_sv, 32)) {
        OfficialApiMatch m;
        m.kind = OfficialApiKind::RedditOAuth;
        m.original_url = url.href;
        m.site_name = "reddit_oauth";
        m.item_id = std::string(post_sv);
        m.accept_header = "application/json";
        m.primary_api_url = "https://oauth.reddit.com/comments/" + m.item_id + ".json?raw_json=1&limit=25";
        return m;
      }
    }
    if (segs.size() >= 2 && segs[0] == "r") {
      std::string_view sub_sv = strip_json_ext(segs[1]);
      if (is_valid_id_segment(sub_sv, 64)) {
        std::string sub(sub_sv);
        std::string sort;
        if (segs.size() >= 3) {
          std::string_view s2 = strip_json_ext(segs[2]);
          if (s2 == "hot" || s2 == "new" || s2 == "top" || s2 == "rising") sort = "/" + std::string(s2);
        }
        OfficialApiMatch m;
        m.kind = OfficialApiKind::RedditOAuth;
        m.original_url = url.href;
        m.site_name = "reddit_oauth";
        m.item_id = sub;
        m.version = sort;
        m.accept_header = "application/json";
        m.primary_api_url = "https://oauth.reddit.com/r/" + sub + sort + ".json?raw_json=1&limit=25";
        return m;
      }
    }
    return std::nullopt;
  }

  // 1) npmjs.com/package/<pkg> or /package/@scope/pkg or optional /v/<ver>
  if (host_lc == "npmjs.com" || host_lc == "www.npmjs.com") {
    auto segs = split_path_segments(url.path);
    if (segs.size() < 2 || segs[0] != "package") return std::nullopt;
    std::string pkg;
    std::string ver = "latest";
    size_t next_idx = 2;
    if (!segs[1].empty() && segs[1].front() == '@') {
      if (segs.size() < 3) return std::nullopt;
      if (!is_valid_npm_segment(segs[1]) || !is_valid_npm_segment(segs[2])) return std::nullopt;
      pkg = std::string(segs[1]) + "/" + std::string(segs[2]);
      next_idx = 3;
    } else {
      if (!is_valid_npm_segment(segs[1])) return std::nullopt;
      pkg = std::string(segs[1]);
    }
    if (next_idx < segs.size()) {
      if (segs.size() == next_idx + 2 && segs[next_idx] == "v" &&
          is_valid_version_token(segs[next_idx + 1])) {
        ver = std::string(segs[next_idx + 1]);
      } else {
        return std::nullopt;
      }
    }
    OfficialApiMatch m;
    m.kind = OfficialApiKind::NpmPackage;
    m.original_url = url.href;
    m.site_name = "npm";
    m.item_id = pkg;
    m.version = ver;
    m.primary_api_url = "https://registry.npmjs.org/" + pkg + "/" + ver;
    return m;
  }

  // 2) crates.io/crates/<name>[/<version>]
  if (host_lc == "crates.io" || host_lc == "www.crates.io") {
    auto segs = split_path_segments(url.path);
    if (segs.size() < 2 || segs[0] != "crates") return std::nullopt;
    if (!is_valid_crate_name(segs[1])) return std::nullopt;
    std::string ver;
    if (segs.size() >= 3) {
      if (segs.size() > 3) return std::nullopt;
      if (!std::isdigit(static_cast<unsigned char>(segs[2].front())) ||
          !is_valid_version_token(segs[2])) {
        return std::nullopt;
      }
      ver = std::string(segs[2]);
    }
    OfficialApiMatch m;
    m.kind = OfficialApiKind::CratesIo;
    m.original_url = url.href;
    m.site_name = "crates.io";
    m.item_id = std::string(segs[1]);
    m.version = ver;
    m.primary_api_url = "https://crates.io/api/v1/crates/" + m.item_id;
    return m;
  }

  // 3) Stack Exchange sites (/questions/<id>[/...] or /q/<id>)
  std::string site = map_stackexchange_site(host_lc);
  if (!site.empty()) {
    auto segs = split_path_segments(url.path);
    if (segs.size() >= 2 && (segs[0] == "questions" || segs[0] == "q") && is_digits(segs[1])) {
      OfficialApiMatch m;
      m.kind = OfficialApiKind::StackExchangeQuestion;
      m.original_url = url.href;
      m.site_name = site;
      m.item_id = std::string(segs[1]);
      m.primary_api_url = "https://api.stackexchange.com/2.3/questions/" + m.item_id +
                          "?site=" + site + "&filter=withbody";
      m.secondary_api_url = "https://api.stackexchange.com/2.3/questions/" + m.item_id +
                            "/answers?order=desc&sort=votes&pagesize=5&site=" + site +
                            "&filter=withbody";
      return m;
    }
  }

  // 4) PyPI (pypi.org/project/<pkg>[/<ver>])
  if (host_lc == "pypi.org" || host_lc == "www.pypi.org") {
    auto segs = split_path_segments(url.path);
    if (segs.size() < 2 || segs.size() > 3 || segs[0] != "project") return std::nullopt;
    if (!is_valid_id_segment(segs[1], 128)) return std::nullopt;
    std::string ver;
    if (segs.size() == 3) {
      if (!is_valid_version_token(segs[2])) return std::nullopt;
      ver = std::string(segs[2]);
    }
    OfficialApiMatch m;
    m.kind = OfficialApiKind::PyPiPackage;
    m.original_url = url.href;
    m.site_name = "pypi";
    m.item_id = std::string(segs[1]);
    m.version = ver;
    m.primary_api_url = ver.empty()
                            ? ("https://pypi.org/pypi/" + m.item_id + "/json")
                            : ("https://pypi.org/pypi/" + m.item_id + "/" + ver + "/json");
    return m;
  }

  // 5) arXiv (/abs/<id> or /abs/<cat>/<num>)
  if (host_lc == "arxiv.org" || host_lc == "www.arxiv.org") {
    auto segs = split_path_segments(url.path);
    if (segs.size() < 2 || segs.size() > 3 || segs[0] != "abs") return std::nullopt;
    std::string aid;
    if (segs.size() == 2) {
      if (!is_valid_id_segment(segs[1], 64)) return std::nullopt;
      aid = std::string(segs[1]);
    } else {
      if (!is_valid_id_segment(segs[1], 32) || !is_valid_id_segment(segs[2], 32)) return std::nullopt;
      aid = std::string(segs[1]) + "/" + std::string(segs[2]);
    }
    OfficialApiMatch m;
    m.kind = OfficialApiKind::ArxivPaper;
    m.original_url = url.href;
    m.site_name = "arxiv";
    m.item_id = aid;
    m.accept_header = "application/atom+xml,application/xml,*/*";
    m.primary_api_url = "https://export.arxiv.org/api/query?id_list=" + aid;
    return m;
  }

  // 6) Hacker News Firebase API (news.ycombinator.com/item?id=<id>)
  if (host_lc == "news.ycombinator.com") {
    if (url.path == "/item") {
      std::string id = query_param_value(url.query, "id");
      if (is_digits(id)) {
        OfficialApiMatch m;
        m.kind = OfficialApiKind::HackerNewsItem;
        m.original_url = url.href;
        m.site_name = "hackernews";
        m.item_id = id;
        m.primary_api_url = "https://hacker-news.firebaseio.com/v0/item/" + id + ".json";
        return m;
      }
    }
    return std::nullopt;
  }

  // 7) Hugging Face Hub (/datasets/<org>/<name> or /<org>/<model>)
  if (host_lc == "huggingface.co" || host_lc == "www.huggingface.co") {
    auto segs = split_path_segments(url.path);
    if (segs.size() == 3 && segs[0] == "datasets") {
      if (!is_valid_id_segment(segs[1], 96) || !is_valid_id_segment(segs[2], 128)) return std::nullopt;
      OfficialApiMatch m;
      m.kind = OfficialApiKind::HuggingFaceDataset;
      m.original_url = url.href;
      m.site_name = "huggingface";
      m.item_id = std::string(segs[1]) + "/" + std::string(segs[2]);
      m.primary_api_url = "https://huggingface.co/api/datasets/" + m.item_id;
      return m;
    }
    if (segs.size() == 2) {
      std::string s0 = to_lower_oa(segs[0]);
      static const char* const kReserved[] = {
          "models", "datasets", "spaces", "docs", "blog", "papers", "posts", "tasks",
          "settings", "pricing", "enterprise", "login", "join", "new", "collections",
          "organizations", "api", "resolve", "chat", "inference", "hub"};
      for (const char* r : kReserved) {
        if (s0 == r) return std::nullopt;
      }
      if (!is_valid_id_segment(segs[0], 96) || !is_valid_id_segment(segs[1], 128)) return std::nullopt;
      OfficialApiMatch m;
      m.kind = OfficialApiKind::HuggingFaceModel;
      m.original_url = url.href;
      m.site_name = "huggingface";
      m.item_id = std::string(segs[0]) + "/" + std::string(segs[1]);
      m.primary_api_url = "https://huggingface.co/api/models/" + m.item_id;
      return m;
    }
    return std::nullopt;
  }

  // 8) GitHub Releases (/<owner>/<repo>/releases or /<owner>/<repo>/releases/tag/<tag>)
  if (host_lc == "github.com" || host_lc == "www.github.com") {
    auto segs = split_path_segments(url.path);
    if ((segs.size() == 3 && segs[2] == "releases") ||
        (segs.size() == 5 && segs[2] == "releases" && segs[3] == "tag")) {
      std::string s0 = to_lower_oa(segs[0]);
      static const char* const kGhReserved[] = {
          "settings", "orgs", "topics", "explore", "marketplace", "sponsors", "features",
          "enterprise", "login", "signup", "notifications", "pulls", "issues", "codespaces",
          "search", "about"};
      for (const char* r : kGhReserved) {
        if (s0 == r) return std::nullopt;
      }
      if (!is_valid_id_segment(segs[0], 64) || !is_valid_id_segment(segs[1], 128)) return std::nullopt;
      OfficialApiMatch m;
      m.kind = OfficialApiKind::GitHubReleases;
      m.original_url = url.href;
      m.site_name = "github";
      m.item_id = std::string(segs[0]) + "/" + std::string(segs[1]);
      m.accept_header = "application/vnd.github+json";
      if (segs.size() == 5) {
        if (!is_valid_version_token(segs[4])) return std::nullopt;
        m.version = std::string(segs[4]);
        m.primary_api_url = "https://api.github.com/repos/" + m.item_id + "/releases/tags/" + m.version;
      } else {
        m.primary_api_url = "https://api.github.com/repos/" + m.item_id + "/releases?per_page=10";
      }
      return m;
    }
    if (segs.size() == 4 && (segs[2] == "issues" || segs[2] == "pull") && is_digits(segs[3])) {
      std::string s0 = to_lower_oa(segs[0]);
      if (s0 != "settings" && s0 != "orgs" && s0 != "topics" && s0 != "login" && s0 != "signup" &&
          is_valid_id_segment(segs[0], 64) && is_valid_id_segment(segs[1], 128)) {
        OfficialApiMatch m;
        m.kind = OfficialApiKind::GitHubIssuePr;
        m.original_url = url.href;
        m.site_name = "github";
        m.item_id = std::string(segs[0]) + "/" + std::string(segs[1]);
        m.version = std::string(segs[3]);
        m.accept_header = "application/vnd.github+json";
        m.primary_api_url = "https://api.github.com/repos/" + m.item_id + "/issues/" + m.version;
        m.secondary_api_url = m.primary_api_url + "/comments?per_page=10";
        return m;
      }
    }
    return std::nullopt;
  }

  return std::nullopt;
}

std::optional<OfficialApiMatch> OfficialApiAdapter::match_wikipedia_summary(const ParsedUrl& url) {
  if (!url.is_http()) return std::nullopt;
  std::string host_lc = to_lower_oa(url.host);
  if (!host_lc.ends_with(".wikipedia.org")) return std::nullopt;
  std::string lang = host_lc.substr(0, host_lc.size() - 14);
  if (lang.size() < 2 || lang.size() > 10) return std::nullopt;
  for (unsigned char c : lang) {
    if (!std::islower(c) && c != '-') return std::nullopt;
  }
  auto segs = split_path_segments(url.path);
  if (segs.size() != 2 || segs[0] != "wiki") return std::nullopt;
  std::string_view title = segs[1];
  if (title.empty() || title.find(':') != std::string_view::npos ||
      title.find("..") != std::string_view::npos) {
    return std::nullopt;
  }
  OfficialApiMatch m;
  m.kind = OfficialApiKind::WikipediaSummary;
  m.original_url = url.href;
  m.site_name = "wikipedia";
  m.item_id = std::string(title);
  m.primary_api_url = "https://" + lang + ".wikipedia.org/api/rest_v1/page/summary/" + m.item_id;
  return m;
}

std::string OfficialApiAdapter::build_crates_readme_url(const Json& crate_json,
                                                        const OfficialApiMatch& m) {
  if (m.kind != OfficialApiKind::CratesIo) return {};
  std::string ver = m.version;
  if (ver.empty() && crate_json.contains("crate") && crate_json["crate"].is_object()) {
    const Json& cr = crate_json["crate"];
    ver = cr.value_str("newest_version");
    if (ver.empty()) ver = cr.value_str("max_stable_version");
  }
  if (!is_valid_version_token(ver)) return {};
  return "https://crates.io/api/v1/crates/" + m.item_id + "/" + ver + "/readme";
}

std::string OfficialApiAdapter::render_npm_html(const Json& pkg_json,
                                                const OfficialApiMatch& m) {
  std::string name = pkg_json.value_str("name", m.item_id);
  std::string version = pkg_json.value_str("version", m.version);
  std::string desc = pkg_json.value_str("description");
  std::string license;
  if (const Json* lic = pkg_json.find("license")) {
    if (lic->is_string()) license = lic->as_string_ref();
    else if (lic->is_object()) license = lic->value_str("type");
  }
  std::string homepage = safe_href(pkg_json.value_str("homepage"));
  std::string repo;
  if (const Json* rp = pkg_json.find("repository")) {
    if (rp->is_string()) repo = safe_href(rp->as_string_ref());
    else if (rp->is_object()) repo = safe_href(rp->value_str("url"));
  }
  std::string bugs;
  if (const Json* bg = pkg_json.find("bugs")) {
    if (bg->is_string()) bugs = safe_href(bg->as_string_ref());
    else if (bg->is_object()) bugs = safe_href(bg->value_str("url"));
  }
  std::string maintainer;
  if (const Json* u = pkg_json.find("_npmUser"); u && u->is_object()) {
    maintainer = u->value_str("name");
  }

  Json jld = Json::object({
      {"@context", "https://schema.org"},
      {"@type", "SoftwareApplication"},
      {"name", name},
      {"softwareVersion", version},
      {"description", desc},
      {"url", m.original_url},
  });
  if (!license.empty()) jld["license"] = license;
  if (!homepage.empty()) jld["sameAs"] = homepage;

  std::ostringstream out;
  out << "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">"
      << "<title>" << html_escape(name) << "@" << html_escape(version) << " - npm</title>";
  if (!desc.empty()) {
    out << "<meta name=\"description\" content=\"" << html_escape(desc) << "\">";
  }
  out << "<script type=\"application/ld+json\">" << escape_json_ld_script(jld.dump())
      << "</script></head><body><main>";
  out << "<h1>" << html_escape(name) << "@" << html_escape(version) << "</h1>";
  if (!desc.empty()) out << "<p>" << html_escape(desc) << "</p>";
  out << "<p>Source: <a href=\"" << html_escape(m.primary_api_url)
      << "\">Official npm Registry API</a></p>";
  out << "<pre><code class=\"language-bash\">npm install " << html_escape(name);
  if (m.version != "latest" && !m.version.empty()) out << "@" << html_escape(version);
  out << "</code></pre>";

  out << "<h2>Package Details</h2><ul>";
  out << "<li><strong>Version:</strong> " << html_escape(version) << "</li>";
  if (!license.empty()) out << "<li><strong>License:</strong> " << html_escape(license) << "</li>";
  if (!maintainer.empty()) {
    out << "<li><strong>Publisher:</strong> " << html_escape(maintainer) << "</li>";
  }
  if (!homepage.empty()) {
    out << "<li><strong>Homepage:</strong> <a href=\"" << html_escape(homepage) << "\">"
        << html_escape(homepage) << "</a></li>";
  }
  if (!repo.empty()) {
    out << "<li><strong>Repository:</strong> <a href=\"" << html_escape(repo) << "\">"
        << html_escape(repo) << "</a></li>";
  }
  if (!bugs.empty()) {
    out << "<li><strong>Issues:</strong> <a href=\"" << html_escape(bugs) << "\">"
        << html_escape(bugs) << "</a></li>";
  }
  if (const Json* kw = pkg_json.find("keywords"); kw && kw->is_array() && !kw->empty()) {
    out << "<li><strong>Keywords:</strong> ";
    size_t lim = std::min<size_t>(kw->size(), 12);
    for (size_t i = 0; i < lim; ++i) {
      if (i > 0) out << ", ";
      out << html_escape(json_scalar_str((*kw)[i]));
    }
    out << "</li>";
  }
  if (const Json* eng = pkg_json.find("engines"); eng && eng->is_object() && !eng->empty()) {
    out << "<li><strong>Engines:</strong> ";
    size_t i = 0;
    for (const auto& [k, v] : eng->as_object()) {
      if (i++ > 0) out << ", ";
      out << html_escape(k) << " " << html_escape(json_scalar_str(v));
    }
    out << "</li>";
  }
  out << "</ul>";

  auto emit_deps_table = [&](const char* heading, const char* key) {
    const Json* deps = pkg_json.find(key);
    if (!deps || !deps->is_object() || deps->empty()) return;
    out << "<h2>" << heading << "</h2><table><thead><tr><th>Package</th><th>Range</th></tr></thead><tbody>";
    size_t cnt = 0;
    for (const auto& [k, v] : deps->as_object()) {
      if (cnt++ >= 30) break;
      out << "<tr><td>" << html_escape(k) << "</td><td>" << html_escape(json_scalar_str(v))
          << "</td></tr>";
    }
    out << "</tbody></table>";
  };
  emit_deps_table("Dependencies", "dependencies");
  emit_deps_table("Peer Dependencies", "peerDependencies");

  out << "</main></body></html>";
  return out.str();
}

std::string OfficialApiAdapter::render_crates_html(const Json& crate_json,
                                                   std::string_view readme_html,
                                                   const OfficialApiMatch& m) {
  const Json* cr_ptr = crate_json.find("crate");
  const Json& cr = (cr_ptr && cr_ptr->is_object()) ? *cr_ptr : crate_json;
  std::string name = cr.value_str("name", m.item_id);
  std::string ver = m.version.empty() ? cr.value_str("newest_version") : m.version;
  if (ver.empty()) ver = cr.value_str("max_stable_version");
  std::string desc = cr.value_str("description");
  int64_t total_dl = cr.value_int("downloads", 0);
  int64_t recent_dl = cr.value_int("recent_downloads", 0);
  std::string homepage = safe_href(cr.value_str("homepage"));
  std::string docs = safe_href(cr.value_str("documentation"));
  std::string repo = safe_href(cr.value_str("repository"));

  std::string license;
  std::string msrv;
  std::vector<std::string> features;
  if (const Json* vers = crate_json.find("versions"); vers && vers->is_array()) {
    for (const auto& vj : vers->as_array()) {
      if (!vj.is_object()) continue;
      if (vj.value_str("num") == ver || (license.empty() && ver.empty())) {
        license = vj.value_str("license");
        msrv = vj.value_str("rust_version");
        if (const Json* ft = vj.find("features"); ft && ft->is_object()) {
          for (const auto& [fk, _] : ft->as_object()) {
            if (features.size() < 20) features.push_back(fk);
          }
        }
        if (vj.value_str("num") == ver) break;
      }
    }
  }

  Json jld = Json::object({
      {"@context", "https://schema.org"},
      {"@type", "SoftwareApplication"},
      {"name", name},
      {"softwareVersion", ver},
      {"description", desc},
      {"url", m.original_url},
  });
  if (!license.empty()) jld["license"] = license;
  if (!repo.empty()) jld["codeRepository"] = repo;

  std::ostringstream out;
  out << "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">"
      << "<title>" << html_escape(name) << " " << html_escape(ver) << " - crates.io</title>";
  if (!desc.empty()) {
    out << "<meta name=\"description\" content=\"" << html_escape(desc) << "\">";
  }
  out << "<script type=\"application/ld+json\">" << escape_json_ld_script(jld.dump())
      << "</script></head><body><main>";
  out << "<h1>" << html_escape(name) << " " << html_escape(ver) << "</h1>";
  if (!desc.empty()) out << "<p>" << html_escape(desc) << "</p>";
  out << "<p>Source: <a href=\"" << html_escape(m.primary_api_url)
      << "\">Official crates.io API</a></p>";
  out << "<pre><code class=\"language-bash\">cargo add " << html_escape(name);
  if (!m.version.empty()) out << "@" << html_escape(ver);
  out << "</code></pre>";

  out << "<h2>Crate Details</h2><ul>";
  if (!ver.empty()) out << "<li><strong>Version:</strong> " << html_escape(ver) << "</li>";
  if (!license.empty()) out << "<li><strong>License:</strong> " << html_escape(license) << "</li>";
  if (!msrv.empty()) out << "<li><strong>MSRV:</strong> Rust " << html_escape(msrv) << "</li>";
  if (total_dl > 0) {
    out << "<li><strong>Downloads:</strong> " << format_count(total_dl)
        << (recent_dl > 0 ? (" (" + format_count(recent_dl) + " recent)") : "") << "</li>";
  }
  if (!homepage.empty()) {
    out << "<li><strong>Homepage:</strong> <a href=\"" << html_escape(homepage) << "\">"
        << html_escape(homepage) << "</a></li>";
  }
  if (!docs.empty()) {
    out << "<li><strong>Documentation:</strong> <a href=\"" << html_escape(docs) << "\">"
        << html_escape(docs) << "</a></li>";
  }
  if (!repo.empty()) {
    out << "<li><strong>Repository:</strong> <a href=\"" << html_escape(repo) << "\">"
        << html_escape(repo) << "</a></li>";
  }
  if (const Json* kws = crate_json.find("keywords"); kws && kws->is_array() && !kws->empty()) {
    out << "<li><strong>Keywords:</strong> ";
    size_t lim = std::min<size_t>(kws->size(), 10);
    for (size_t i = 0; i < lim; ++i) {
      if (i > 0) out << ", ";
      const Json& kw = (*kws)[i];
      out << html_escape(kw.is_object() ? kw.value_str("keyword") : json_scalar_str(kw));
    }
    out << "</li>";
  }
  if (const Json* cats = crate_json.find("categories"); cats && cats->is_array() && !cats->empty()) {
    out << "<li><strong>Categories:</strong> ";
    size_t lim = std::min<size_t>(cats->size(), 8);
    for (size_t i = 0; i < lim; ++i) {
      if (i > 0) out << ", ";
      const Json& ct = (*cats)[i];
      out << html_escape(ct.is_object() ? ct.value_str("category") : json_scalar_str(ct));
    }
    out << "</li>";
  }
  out << "</ul>";

  if (!features.empty()) {
    out << "<h2>Features</h2><ul>";
    for (const auto& f : features) out << "<li>" << html_escape(f) << "</li>";
    out << "</ul>";
  }

  if (!readme_html.empty()) {
    out << "<section><h2>README</h2>" << readme_html << "</section>";
  }
  out << "</main></body></html>";
  return out.str();
}

std::string OfficialApiAdapter::render_stackexchange_html(const Json& q_json,
                                                          const Json* answers_json,
                                                          const OfficialApiMatch& m) {
  const Json* items = q_json.find("items");
  if (!items || !items->is_array() || items->empty() || !(*items)[0].is_object()) {
    return "<!doctype html><html><head><title>Question Not Found</title></head>"
           "<body><main><p>Stack Exchange API returned no matching question.</p></main></body></html>";
  }
  const Json& q = (*items)[0];
  std::string title = q.value_str("title", "Question " + m.item_id);
  int64_t score = q.value_int("score", 0);
  int64_t ans_count = q.value_int("answer_count", 0);
  int64_t views = q.value_int("view_count", 0);
  bool is_answered = q.value_bool("is_answered", false);
  std::string q_body = q.value_str("body");
  std::string owner;
  if (const Json* ow = q.find("owner"); ow && ow->is_object()) {
    owner = ow->value_str("display_name");
  }

  Json jld = Json::object({
      {"@context", "https://schema.org"},
      {"@type", "QAPage"},
      {"name", title},
      {"url", m.original_url},
  });

  std::ostringstream out;
  out << "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">"
      << "<title>" << escape_angles(title) << " - " << html_escape(m.site_name) << "</title>"
      << "<script type=\"application/ld+json\">" << escape_json_ld_script(jld.dump())
      << "</script></head><body><main>";
  out << "<h1>" << escape_angles(title) << "</h1>";
  out << "<p>Site: " << html_escape(m.site_name)
      << " | Score: " << score
      << " | Answers: " << ans_count
      << " | Views: " << format_count(views)
      << " | Status: " << (is_answered ? "Answered" : "Open");
  if (!owner.empty()) out << " | Author: " << escape_angles(owner);
  out << " | Source: <a href=\"" << html_escape(m.primary_api_url)
      << "\">Official Stack Exchange API</a></p>";

  if (const Json* tags = q.find("tags"); tags && tags->is_array() && !tags->empty()) {
    out << "<p>Tags: ";
    for (size_t i = 0; i < tags->size(); ++i) {
      if (i > 0) out << ", ";
      out << html_escape(json_scalar_str((*tags)[i]));
    }
    out << "</p>";
  }

  out << "<article><h2>Question</h2>" << q_body << "</article>";

  if (answers_json && answers_json->is_object()) {
    if (const Json* aitems = answers_json->find("items"); aitems && aitems->is_array() && !aitems->empty()) {
      out << "<section><h2>Top Answers</h2>";
      size_t lim = std::min<size_t>(aitems->size(), 5);
      for (size_t i = 0; i < lim; ++i) {
        const Json& a = (*aitems)[i];
        if (!a.is_object()) continue;
        int64_t ascore = a.value_int("score", 0);
        bool accepted = a.value_bool("is_accepted", false);
        std::string aowner;
        if (const Json* ao = a.find("owner"); ao && ao->is_object()) {
          aowner = ao->value_str("display_name");
        }
        out << "<article><h3>Answer #" << (i + 1)
            << " (Score: " << ascore
            << (accepted ? ", Accepted" : "")
            << (aowner.empty() ? "" : (", by " + escape_angles(aowner)))
            << ")</h3>" << a.value_str("body") << "</article>";
      }
      out << "</section>";
    }
  }

  out << "</main></body></html>";
  return out.str();
}

std::string OfficialApiAdapter::render_pypi_html(const Json& pypi_json,
                                                  const OfficialApiMatch& m) {
  const Json* info_ptr = pypi_json.find("info");
  const Json& info = (info_ptr && info_ptr->is_object()) ? *info_ptr : pypi_json;
  std::string name = info.value_str("name", m.item_id);
  std::string ver = info.value_str("version", m.version);
  std::string summary = info.value_str("summary");
  std::string author = info.value_str("author");
  if (author.empty()) author = info.value_str("maintainer");
  std::string license = info.value_str("license");
  if (license.size() > 120) license = license.substr(0, 117) + "...";
  std::string req_py = info.value_str("requires_python");
  std::string home = safe_href(info.value_str("home_page"));
  if (home.empty()) home = safe_href(info.value_str("project_url"));
  std::string desc = info.value_str("description");
  if (desc.size() > 12288) desc = desc.substr(0, 12288) + "\n...(truncated)";

  Json jld = Json::object({
      {"@context", "https://schema.org"},
      {"@type", "SoftwareApplication"},
      {"name", name},
      {"softwareVersion", ver},
      {"description", summary},
      {"url", m.original_url},
  });
  if (!license.empty()) jld["license"] = license;
  if (!author.empty()) jld["author"] = Json::object({{"@type", "Person"}, {"name", author}});

  std::ostringstream out;
  out << "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">"
      << "<title>" << html_escape(name) << " " << html_escape(ver) << " - PyPI</title>";
  if (!summary.empty()) {
    out << "<meta name=\"description\" content=\"" << html_escape(summary) << "\">";
  }
  out << "<script type=\"application/ld+json\">" << escape_json_ld_script(jld.dump())
      << "</script></head><body><main>";
  out << "<h1>" << html_escape(name) << " " << html_escape(ver) << "</h1>";
  if (!summary.empty()) out << "<p>" << html_escape(summary) << "</p>";
  out << "<p>Source: <a href=\"" << html_escape(m.primary_api_url) << "\">Official PyPI JSON API</a></p>";
  out << "<pre><code class=\"language-bash\">pip install " << html_escape(name);
  if (!m.version.empty()) out << "==" << html_escape(ver);
  out << "</code></pre><h2>Package Details</h2><ul>";
  if (!ver.empty()) out << "<li><strong>Version:</strong> " << html_escape(ver) << "</li>";
  if (!req_py.empty()) out << "<li><strong>Python:</strong> " << html_escape(req_py) << "</li>";
  if (!license.empty()) out << "<li><strong>License:</strong> " << html_escape(license) << "</li>";
  if (!author.empty()) out << "<li><strong>Author:</strong> " << html_escape(author) << "</li>";
  if (!home.empty()) {
    out << "<li><strong>Homepage:</strong> <a href=\"" << html_escape(home) << "\">" << html_escape(home) << "</a></li>";
  }
  if (const Json* purls = info.find("project_urls"); purls && purls->is_object()) {
    size_t cnt = 0;
    for (const auto& [k, v] : purls->as_object()) {
      if (cnt++ >= 8) break;
      std::string u = safe_href(json_scalar_str(v));
      if (!u.empty()) {
        out << "<li><strong>" << html_escape(k) << ":</strong> <a href=\"" << html_escape(u) << "\">"
            << html_escape(u) << "</a></li>";
      }
    }
  }
  out << "</ul>";
  if (const Json* deps = info.find("requires_dist"); deps && deps->is_array() && !deps->empty()) {
    out << "<h2>Dependencies</h2><ul>";
    size_t lim = std::min<size_t>(deps->size(), 30);
    for (size_t i = 0; i < lim; ++i) {
      out << "<li>" << html_escape(json_scalar_str((*deps)[i])) << "</li>";
    }
    out << "</ul>";
  }
  if (!desc.empty()) {
    out << "<section><h2>Description</h2><pre>" << html_escape(desc) << "</pre></section>";
  }
  out << "</main></body></html>";
  return out.str();
}

std::string OfficialApiAdapter::render_arxiv_atom_html(std::string_view atom_xml,
                                                       const OfficialApiMatch& m) {
  size_t entry_pos = atom_xml.find("<entry");
  if (entry_pos == std::string_view::npos) return {};
  size_t entry_end = atom_xml.find("</entry>", entry_pos);
  std::string_view entry = (entry_end == std::string_view::npos)
                               ? atom_xml.substr(entry_pos)
                               : atom_xml.substr(entry_pos, entry_end - entry_pos);
  std::string title = collapse_ws(extract_xml_tag_text(entry, "title"));
  if (title.empty()) return {};
  std::string summary = collapse_ws(extract_xml_tag_text(entry, "summary"));
  std::string published = collapse_ws(extract_xml_tag_text(entry, "published"));
  std::string updated = collapse_ws(extract_xml_tag_text(entry, "updated"));
  std::string doi = collapse_ws(extract_xml_tag_text(entry, "arxiv:doi"));

  std::vector<std::string> authors;
  size_t ap = 0;
  while (authors.size() < 25) {
    size_t found = entry.find("<author", ap);
    if (found == std::string_view::npos) break;
    size_t ae = entry.find("</author>", found);
    if (ae == std::string_view::npos) break;
    std::string nm = collapse_ws(extract_xml_tag_text(entry.substr(found, ae - found), "name"));
    if (!nm.empty()) authors.push_back(std::move(nm));
    ap = ae + 9;
  }

  std::vector<std::string> cats;
  size_t cp = 0;
  while (cats.size() < 12) {
    size_t found = entry.find("<category", cp);
    if (found == std::string_view::npos) break;
    size_t gt = entry.find('>', found);
    if (gt == std::string_view::npos) break;
    std::string_view tag = entry.substr(found, gt - found);
    size_t tm = tag.find("term=\"");
    if (tm != std::string_view::npos) {
      size_t q2 = tag.find('"', tm + 6);
      if (q2 != std::string_view::npos) cats.emplace_back(tag.substr(tm + 6, q2 - tm - 6));
    }
    cp = gt + 1;
  }

  std::string pdf_url = "https://arxiv.org/pdf/" + m.item_id;
  Json auth_j = Json::array();
  for (const auto& a : authors) auth_j.push_back(Json::object({{"@type", "Person"}, {"name", a}}));
  Json jld = Json::object({
      {"@context", "https://schema.org"},
      {"@type", "ScholarlyArticle"},
      {"headline", title},
      {"description", summary},
      {"url", m.original_url},
      {"author", std::move(auth_j)},
  });
  if (!published.empty()) jld["datePublished"] = published;
  if (!doi.empty()) jld["identifier"] = doi;

  std::ostringstream out;
  out << "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">"
      << "<title>" << html_escape(title) << " - arXiv:" << html_escape(m.item_id) << "</title>"
      << "<meta name=\"description\" content=\"" << html_escape(summary) << "\">"
      << "<script type=\"application/ld+json\">" << escape_json_ld_script(jld.dump())
      << "</script></head><body><main>";
  out << "<h1>" << html_escape(title) << "</h1>";
  out << "<p>Source: <a href=\"" << html_escape(m.primary_api_url) << "\">Official arXiv Atom API</a> | "
      << "<a href=\"" << html_escape(pdf_url) << "\">PDF (" << html_escape(m.item_id) << ")</a></p>";
  out << "<ul>";
  if (!authors.empty()) {
    out << "<li><strong>Authors:</strong> ";
    for (size_t i = 0; i < authors.size(); ++i) {
      if (i > 0) out << ", ";
      out << html_escape(authors[i]);
    }
    out << "</li>";
  }
  if (!published.empty()) out << "<li><strong>Published:</strong> " << html_escape(published) << "</li>";
  if (!updated.empty()) out << "<li><strong>Updated:</strong> " << html_escape(updated) << "</li>";
  if (!doi.empty()) out << "<li><strong>DOI:</strong> " << html_escape(doi) << "</li>";
  if (!cats.empty()) {
    out << "<li><strong>Categories:</strong> ";
    for (size_t i = 0; i < cats.size(); ++i) {
      if (i > 0) out << ", ";
      out << html_escape(cats[i]);
    }
    out << "</li>";
  }
  out << "</ul><article><h2>Abstract</h2><p>" << html_escape(summary) << "</p></article>";
  out << "</main></body></html>";
  return out.str();
}

std::string OfficialApiAdapter::render_hn_item_html(const Json& item_json,
                                                     const Json* comments_arr,
                                                     const OfficialApiMatch& m) {
  std::string title = item_json.value_str("title", "HN Item " + m.item_id);
  std::string link = safe_href(item_json.value_str("url"));
  std::string author = item_json.value_str("by");
  int64_t score = item_json.value_int("score", 0);
  int64_t desc = item_json.value_int("descendants", 0);
  std::string text = item_json.value_str("text");

  Json jld = Json::object({
      {"@context", "https://schema.org"},
      {"@type", "DiscussionForumPosting"},
      {"headline", title},
      {"url", m.original_url},
  });
  if (!author.empty()) jld["author"] = Json::object({{"@type", "Person"}, {"name", author}});

  std::ostringstream out;
  out << "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">"
      << "<title>" << html_escape(title) << " - Hacker News</title>"
      << "<script type=\"application/ld+json\">" << escape_json_ld_script(jld.dump())
      << "</script></head><body><main>";
  out << "<h1>" << html_escape(title) << "</h1>";
  out << "<p>Points: " << score << " | Comments: " << desc;
  if (!author.empty()) out << " | By: " << html_escape(author);
  out << " | Source: <a href=\"" << html_escape(m.primary_api_url) << "\">Official HN Firebase API</a></p>";
  if (!link.empty()) {
    out << "<p>Link: <a href=\"" << html_escape(link) << "\">" << html_escape(link) << "</a></p>";
  }
  if (!text.empty()) {
    out << "<article>" << text << "</article>";
  }
  if (comments_arr && comments_arr->is_array() && !comments_arr->empty()) {
    out << "<section><h2>Top Comments</h2>";
    size_t idx = 0;
    for (const auto& cm : comments_arr->as_array()) {
      if (!cm.is_object()) continue;
      if (cm.value_bool("deleted", false) || cm.value_bool("dead", false)) continue;
      std::string ctext = cm.value_str("text");
      if (ctext.empty()) continue;
      std::string cby = cm.value_str("by", "anon");
      out << "<article><h3>Comment #" << (++idx) << " by " << html_escape(cby) << "</h3>"
          << ctext << "</article>";
    }
    out << "</section>";
  }
  out << "</main></body></html>";
  return out.str();
}

std::string OfficialApiAdapter::render_huggingface_html(const Json& hf_json,
                                                        const OfficialApiMatch& m) {
  bool is_ds = (m.kind == OfficialApiKind::HuggingFaceDataset);
  std::string id = hf_json.value_str("id", m.item_id);
  std::string pipe = hf_json.value_str("pipeline_tag");
  std::string lib = hf_json.value_str("library_name");
  std::string author = hf_json.value_str("author");
  int64_t downloads = hf_json.value_int("downloads", 0);
  int64_t likes = hf_json.value_int("likes", 0);
  std::string license;
  std::vector<std::string> tags;
  if (const Json* tj = hf_json.find("tags"); tj && tj->is_array()) {
    for (const auto& t : tj->as_array()) {
      std::string ts = json_scalar_str(t);
      if (ts.starts_with("license:")) license = ts.substr(8);
      if (tags.size() < 20 && !ts.empty()) tags.push_back(std::move(ts));
    }
  }
  bool gated = false;
  if (const Json* g = hf_json.find("gated")) {
    gated = g->is_boolean() ? g->as_bool() : (g->is_string() && g->as_string_ref() != "false");
  }
  size_t file_count = 0;
  if (const Json* sib = hf_json.find("siblings"); sib && sib->is_array()) file_count = sib->size();

  Json jld = Json::object({
      {"@context", "https://schema.org"},
      {"@type", is_ds ? "Dataset" : "SoftwareApplication"},
      {"name", id},
      {"url", m.original_url},
  });
  if (!license.empty()) jld["license"] = license;
  if (!author.empty()) jld["author"] = Json::object({{"@type", "Organization"}, {"name", author}});

  std::ostringstream out;
  out << "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">"
      << "<title>" << html_escape(id) << " - Hugging Face " << (is_ds ? "Dataset" : "Model") << "</title>"
      << "<script type=\"application/ld+json\">" << escape_json_ld_script(jld.dump())
      << "</script></head><body><main>";
  out << "<h1>" << html_escape(id) << "</h1>";
  out << "<p>Type: " << (is_ds ? "Dataset" : "Model")
      << " | Source: <a href=\"" << html_escape(m.primary_api_url) << "\">Official Hugging Face Hub API</a></p>";
  out << "<h2>Details</h2><ul>";
  if (!author.empty()) out << "<li><strong>Author:</strong> " << html_escape(author) << "</li>";
  if (!pipe.empty()) out << "<li><strong>Task:</strong> " << html_escape(pipe) << "</li>";
  if (!lib.empty()) out << "<li><strong>Library:</strong> " << html_escape(lib) << "</li>";
  if (!license.empty()) out << "<li><strong>License:</strong> " << html_escape(license) << "</li>";
  out << "<li><strong>Downloads:</strong> " << format_count(downloads) << "</li>";
  out << "<li><strong>Likes:</strong> " << format_count(likes) << "</li>";
  if (file_count > 0) out << "<li><strong>Files:</strong> " << file_count << "</li>";
  if (gated) out << "<li><strong>Gated:</strong> yes</li>";
  out << "</ul>";
  if (!tags.empty()) {
    out << "<h2>Tags</h2><p>";
    for (size_t i = 0; i < tags.size(); ++i) {
      if (i > 0) out << ", ";
      out << html_escape(tags[i]);
    }
    out << "</p>";
  }
  out << "</main></body></html>";
  return out.str();
}

std::string OfficialApiAdapter::render_github_releases_html(const Json& rel_json,
                                                            const OfficialApiMatch& m) {
  std::vector<const Json*> rels;
  if (rel_json.is_array()) {
    for (const auto& r : rel_json.as_array()) {
      if (r.is_object() && rels.size() < 10) rels.push_back(&r);
    }
  } else if (rel_json.is_object()) {
    rels.push_back(&rel_json);
  }
  if (rels.empty()) return {};

  Json jld = Json::object({
      {"@context", "https://schema.org"},
      {"@type", "SoftwareSourceCode"},
      {"name", m.item_id + " Releases"},
      {"url", m.original_url},
  });

  std::ostringstream out;
  out << "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">"
      << "<title>" << html_escape(m.item_id) << " Releases - GitHub</title>"
      << "<script type=\"application/ld+json\">" << escape_json_ld_script(jld.dump())
      << "</script></head><body><main>";
  out << "<h1>" << html_escape(m.item_id) << " Releases</h1>";
  out << "<p>Source: <a href=\"" << html_escape(m.primary_api_url) << "\">Official GitHub Releases API</a></p>";
  for (const Json* r : rels) {
    std::string tag = r->value_str("tag_name");
    std::string name = r->value_str("name", tag);
    std::string pub = r->value_str("published_at");
    bool pre = r->value_bool("prerelease", false);
    std::string body = r->value_str("body");
    if (body.size() > 6144) body = body.substr(0, 6144) + "\n...(truncated)";
    out << "<article><h2>" << html_escape(name)
        << (pre ? " (Pre-release)" : "") << "</h2>";
    out << "<p>Tag: <code>" << html_escape(tag) << "</code>";
    if (!pub.empty()) out << " | Published: " << html_escape(pub);
    out << "</p>";
    if (const Json* assets = r->find("assets"); assets && assets->is_array() && !assets->empty()) {
      out << "<ul>";
      size_t lim = std::min<size_t>(assets->size(), 12);
      for (size_t i = 0; i < lim; ++i) {
        const Json& a = (*assets)[i];
        if (!a.is_object()) continue;
        out << "<li>" << html_escape(a.value_str("name"))
            << " (" << format_count(a.value_int("size", 0)) << " B, "
            << format_count(a.value_int("download_count", 0)) << " downloads)</li>";
      }
      out << "</ul>";
    }
    if (!body.empty()) out << "<pre>" << html_escape(body) << "</pre>";
    out << "</article>";
  }
  out << "</main></body></html>";
  return out.str();
}

std::string OfficialApiAdapter::render_wikipedia_summary_html(const Json& wiki_json,
                                                              const OfficialApiMatch& m) {
  std::string title = wiki_json.value_str("title", m.item_id);
  std::string desc = wiki_json.value_str("description");
  std::string extract = wiki_json.value_str("extract");
  if (extract.empty()) return {};

  Json jld = Json::object({
      {"@context", "https://schema.org"},
      {"@type", "Article"},
      {"headline", title},
      {"description", desc},
      {"url", m.original_url},
  });

  std::ostringstream out;
  out << "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">"
      << "<title>" << html_escape(title) << " - Wikipedia</title>"
      << "<script type=\"application/ld+json\">" << escape_json_ld_script(jld.dump())
      << "</script></head><body><main>";
  out << "<h1>" << html_escape(title) << "</h1>";
  if (!desc.empty()) out << "<p><em>" << html_escape(desc) << "</em></p>";
  out << "<p>" << html_escape(extract) << "</p>";
  out << "<p>Source: <a href=\"" << html_escape(m.primary_api_url) << "\">Official Wikipedia REST Summary API</a></p>";
  out << "</main></body></html>";
  return out.str();
}

std::string OfficialApiAdapter::render_google_doc_text_html(std::string_view text_or_csv,
                                                           const OfficialApiMatch& m) {
  std::string body = SecurityPolicy::sanitize_untrusted_text(text_or_csv, false);
  std::string esc = html_escape(body);
  return "<!doctype html><html><head><title>Google " + html_escape(m.site_name) + " " +
         html_escape(m.item_id) + "</title></head><body><main><article><h1>Public " +
         html_escape(m.site_name) + "</h1><pre>" + esc + "</pre></article></main></body></html>";
}

std::string OfficialApiAdapter::render_x_oembed_html(const Json& oembed_json,
                                                     const OfficialApiMatch& m) {
  std::string author = oembed_json.contains("author_name") && oembed_json["author_name"].is_string()
                           ? oembed_json["author_name"].as_string_ref()
                           : m.version;
  std::string embed_html = oembed_json.contains("html") && oembed_json["html"].is_string()
                               ? oembed_json["html"].as_string_ref()
                               : "";
  // Strip tags crudely to plain text for clean JSON-LD & safe semantic rendering.
  std::string plain;
  bool in_tag = false;
  for (char c : embed_html) {
    if (c == '<') { in_tag = true; plain.push_back(' '); }
    else if (c == '>') { in_tag = false; }
    else if (!in_tag) plain.push_back(c);
  }
  plain = SecurityPolicy::sanitize_untrusted_text(plain, true);
  Json ld = Json::object({
      {"@context", "https://schema.org"},
      {"@type", "SocialMediaPosting"},
      {"author", Json::object({{"@type", "Person"}, {"name", author}})},
      {"text", plain},
      {"url", m.original_url},
  });
  return "<!doctype html><html><head><title>Post by " + html_escape(author) +
         "</title><script type=\"application/ld+json\">" + escape_json_ld_script(ld.dump()) +
         "</script></head><body><main><article><h1>@" + html_escape(m.version) +
         " (" + html_escape(author) + ")</h1><p>" + html_escape(plain) +
         "</p><a href=\"" + html_escape(m.original_url) + "\">Original post</a></article></main></body></html>";
}

std::string OfficialApiAdapter::render_github_issue_html(const Json& issue_j,
                                                         const Json* comments_j,
                                                         const OfficialApiMatch& m) {
  std::string title = issue_j.value_str("title", "Issue #" + m.version);
  std::string state = issue_j.value_str("state", "open");
  std::string body = issue_j.value_str("body");
  std::string user;
  if (const Json* u = issue_j.find("user"); u && u->is_object()) user = u->value_str("login");
  bool is_pr = issue_j.contains("pull_request") && issue_j["pull_request"].is_object();
  if (body.size() > 16384) body = body.substr(0, 16384) + "\n...(truncated)";

  Json jld = Json::object({
      {"@context", "https://schema.org"},
      {"@type", "DiscussionForumPosting"},
      {"headline", title},
      {"url", m.original_url},
      {"text", body},
  });
  if (!user.empty()) jld["author"] = Json::object({{"@type", "Person"}, {"name", user}});

  std::ostringstream out;
  out << "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">"
      << "<title>" << html_escape(title) << " #" << html_escape(m.version) << " - "
      << html_escape(m.item_id) << "</title>"
      << "<script type=\"application/ld+json\">" << escape_json_ld_script(jld.dump())
      << "</script></head><body><main>";
  out << "<h1>" << html_escape(title) << " (#" << html_escape(m.version) << ")</h1>";
  out << "<p>Type: " << (is_pr ? "Pull Request" : "Issue")
      << " | Repo: " << html_escape(m.item_id)
      << " | State: " << html_escape(state);
  if (!user.empty()) out << " | Author: " << html_escape(user);
  out << " | Source: <a href=\"" << html_escape(m.primary_api_url)
      << "\">Official GitHub Issues API</a></p>";
  if (const Json* labels = issue_j.find("labels"); labels && labels->is_array() && !labels->empty()) {
    out << "<p>Labels: ";
    for (size_t i = 0; i < labels->size() && i < 16; ++i) {
      if (i > 0) out << ", ";
      const Json& lb = (*labels)[i];
      out << html_escape(lb.is_object() ? lb.value_str("name") : json_scalar_str(lb));
    }
    out << "</p>";
  }
  if (!body.empty()) out << "<article><h2>Description</h2><pre>" << html_escape(body) << "</pre></article>";
  if (comments_j && comments_j->is_array() && !comments_j->empty()) {
    out << "<section><h2>Comments</h2>";
    size_t idx = 0;
    for (const auto& cm : comments_j->as_array()) {
      if (!cm.is_object() || idx >= 10) continue;
      std::string cuser;
      if (const Json* cu = cm.find("user"); cu && cu->is_object()) cuser = cu->value_str("login");
      std::string cbody = cm.value_str("body");
      if (cbody.size() > 4096) cbody = cbody.substr(0, 4096) + "\n...(truncated)";
      out << "<article><h3>Comment #" << (++idx)
          << (cuser.empty() ? "" : (" by " + html_escape(cuser)))
          << "</h3><pre>" << html_escape(cbody) << "</pre></article>";
    }
    out << "</section>";
  }
  out << "</main></body></html>";
  return out.str();
}

std::string OfficialApiAdapter::render_google_sheet_csv_html(std::string_view csv,
                                                             const OfficialApiMatch& m) {
  std::string clean = SecurityPolicy::sanitize_untrusted_text(csv, false);
  std::vector<std::vector<std::string>> rows;
  std::vector<std::string> cur_row;
  std::string cur_cell;
  bool in_quotes = false;
  for (size_t i = 0; i < clean.size(); ++i) {
    char c = clean[i];
    if (in_quotes) {
      if (c == '"') {
        if (i + 1 < clean.size() && clean[i + 1] == '"') {
          cur_cell.push_back('"');
          ++i;
        } else {
          in_quotes = false;
        }
      } else {
        cur_cell.push_back(c);
      }
    } else {
      if (c == '"' && cur_cell.empty()) {
        in_quotes = true;
      } else if (c == ',') {
        if (cur_row.size() < 64) cur_row.push_back(std::move(cur_cell));
        cur_cell.clear();
      } else if (c == '\r') {
        continue;
      } else if (c == '\n') {
        if (cur_row.size() < 64) cur_row.push_back(std::move(cur_cell));
        cur_cell.clear();
        if (!cur_row.empty() && rows.size() < 500) rows.push_back(std::move(cur_row));
        cur_row.clear();
        if (rows.size() >= 500) break;
      } else {
        cur_cell.push_back(c);
      }
    }
  }
  if ((!cur_cell.empty() || !cur_row.empty()) && rows.size() < 500) {
    if (cur_row.size() < 64) cur_row.push_back(std::move(cur_cell));
    rows.push_back(std::move(cur_row));
  }

  Json jld = Json::object({
      {"@context", "https://schema.org"},
      {"@type", "Dataset"},
      {"name", "Google Sheet " + m.item_id},
      {"url", m.original_url},
  });
  std::ostringstream out;
  out << "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">"
      << "<title>Google Sheet " << html_escape(m.item_id) << "</title>"
      << "<script type=\"application/ld+json\">" << escape_json_ld_script(jld.dump())
      << "</script></head><body><main><h1>Public Google Sheet</h1>"
      << "<p>Rows: " << rows.size() << "</p>";
  if (!rows.empty()) {
    out << "<table><thead><tr>";
    for (const auto& h : rows[0]) out << "<th>" << html_escape(h) << "</th>";
    out << "</tr></thead><tbody>";
    for (size_t r = 1; r < rows.size(); ++r) {
      out << "<tr>";
      for (const auto& cell : rows[r]) out << "<td>" << html_escape(cell) << "</td>";
      out << "</tr>";
    }
    out << "</tbody></table>";
  }
  out << "</main></body></html>";
  return out.str();
}

std::string OfficialApiAdapter::render_figma_html(const Json& fig_j,
                                                  const OfficialApiMatch& m) {
  std::string name = fig_j.value_str("name", "Figma File " + m.item_id);
  std::string last_mod = fig_j.value_str("lastModified");
  Json jld = Json::object({
      {"@context", "https://schema.org"},
      {"@type", "CreativeWork"},
      {"name", name},
      {"url", m.original_url},
  });
  if (!last_mod.empty()) jld["dateModified"] = last_mod;

  std::ostringstream out;
  out << "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">"
      << "<title>" << html_escape(name) << " - Figma</title>"
      << "<script type=\"application/ld+json\">" << escape_json_ld_script(jld.dump())
      << "</script></head><body><main><h1>" << html_escape(name) << "</h1>";
  out << "<p>Source: Official Figma REST API";
  if (!last_mod.empty()) out << " | Modified: " << html_escape(last_mod);
  out << "</p><ul>";

  size_t visited = 0;
  auto walk = [&](const auto& self, const Json& node, int depth) -> void {
    if (!node.is_object() || depth > 8 || visited >= 400) return;
    ++visited;
    std::string ntype = node.value_str("type");
    std::string nname = node.value_str("name");
    if (ntype == "TEXT") {
      std::string chars = SecurityPolicy::sanitize_untrusted_text(node.value_str("characters"), true);
      if (!chars.empty()) {
        out << "<li><strong>[TEXT]</strong> " << html_escape(chars) << "</li>";
      }
    } else if (ntype == "CANVAS" || ntype == "FRAME" || ntype == "COMPONENT" || ntype == "COMPONENT_SET") {
      out << "<li><strong>[" << html_escape(ntype) << "]</strong> " << html_escape(nname);
      if (const Json* bb = node.find("absoluteBoundingBox"); bb && bb->is_object()) {
        int bw = static_cast<int>(bb->value_double("width", 0.0));
        int bh = static_cast<int>(bb->value_double("height", 0.0));
        if (bw > 0 && bh > 0) out << " (" << bw << "x" << bh << ")";
      }
      out << "</li>";
    }
    if (const Json* ch = node.find("children"); ch && ch->is_array()) {
      for (const auto& child : ch->as_array()) self(self, child, depth + 1);
    }
  };
  if (const Json* doc = fig_j.find("document"); doc && doc->is_object()) {
    walk(walk, *doc, 0);
  }
  if (const Json* nodes = fig_j.find("nodes"); nodes && nodes->is_object()) {
    for (const auto& [nid, entry] : nodes->as_object()) {
      (void)nid;
      if (entry.is_object()) {
        if (const Json* doc = entry.find("document"); doc && doc->is_object()) {
          walk(walk, *doc, 0);
        }
      }
    }
  }
  out << "</ul></main></body></html>";
  return out.str();
}

std::string OfficialApiAdapter::render_notion_html(const Json& page_j,
                                                   const Json* blocks_j,
                                                   const OfficialApiMatch& m) {
  auto rich_text_plain = [](const Json& rt_arr) {
    std::string s;
    if (!rt_arr.is_array()) return s;
    for (const auto& tok : rt_arr.as_array()) {
      if (tok.is_object()) s += tok.value_str("plain_text");
    }
    return SecurityPolicy::sanitize_untrusted_text(s, true);
  };
  std::string title = "Notion Page " + m.item_id;
  if (const Json* props = page_j.find("properties"); props && props->is_object()) {
    for (const auto& [pk, pv] : props->as_object()) {
      (void)pk;
      if (pv.is_object() && pv.value_str("type") == "title") {
        if (const Json* tarr = pv.find("title")) {
          std::string t = rich_text_plain(*tarr);
          if (!t.empty()) { title = std::move(t); break; }
        }
      }
    }
  }
  Json jld = Json::object({
      {"@context", "https://schema.org"},
      {"@type", "Article"},
      {"headline", title},
      {"url", m.original_url},
  });
  std::ostringstream out;
  out << "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">"
      << "<title>" << html_escape(title) << " - Notion</title>"
      << "<script type=\"application/ld+json\">" << escape_json_ld_script(jld.dump())
      << "</script></head><body><main><article><h1>" << html_escape(title) << "</h1>";
  if (blocks_j && blocks_j->is_object()) {
    if (const Json* results = blocks_j->find("results"); results && results->is_array()) {
      for (const auto& b : results->as_array()) {
        if (!b.is_object()) continue;
        std::string bt = b.value_str("type");
        if (bt == "divider") { out << "<hr>"; continue; }
        const Json* payload = b.find(bt);
        if (!payload || !payload->is_object()) continue;
        const Json* rt = payload->find("rich_text");
        std::string txt = rt ? rich_text_plain(*rt) : std::string{};
        if (bt == "heading_1") out << "<h1>" << html_escape(txt) << "</h1>";
        else if (bt == "heading_2") out << "<h2>" << html_escape(txt) << "</h2>";
        else if (bt == "heading_3") out << "<h3>" << html_escape(txt) << "</h3>";
        else if (bt == "bulleted_list_item" || bt == "numbered_list_item") {
          out << "<ul><li>" << html_escape(txt) << "</li></ul>";
        } else if (bt == "to_do") {
          bool ck = payload->value_bool("checked", false);
          out << "<p>[" << (ck ? "x" : " ") << "] " << html_escape(txt) << "</p>";
        } else if (bt == "code") {
          out << "<pre><code>" << html_escape(txt) << "</code></pre>";
        } else if (bt == "quote" || bt == "callout") {
          out << "<blockquote>" << html_escape(txt) << "</blockquote>";
        } else if (!txt.empty()) {
          out << "<p>" << html_escape(txt) << "</p>";
        }
      }
    }
  }
  out << "</article></main></body></html>";
  return out.str();
}

std::string OfficialApiAdapter::render_linear_issue_html(const Json& gql_j,
                                                         const OfficialApiMatch& m) {
  const Json* issue = nullptr;
  if (const Json* d = gql_j.find("data"); d && d->is_object()) {
    issue = d->find("issue");
  }
  if (!issue || !issue->is_object()) return {};
  std::string ident = issue->value_str("identifier", m.item_id);
  std::string title = issue->value_str("title", ident);
  std::string desc = issue->value_str("description");
  std::string prio = issue->value_str("priorityLabel");
  std::string state;
  if (const Json* st = issue->find("state"); st && st->is_object()) state = st->value_str("name");
  std::string assignee;
  if (const Json* as = issue->find("assignee"); as && as->is_object()) assignee = as->value_str("name");

  Json jld = Json::object({
      {"@context", "https://schema.org"},
      {"@type", "DiscussionForumPosting"},
      {"headline", ident + ": " + title},
      {"url", m.original_url},
  });
  std::ostringstream out;
  out << "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">"
      << "<title>" << html_escape(ident) << ": " << html_escape(title) << " - Linear</title>"
      << "<script type=\"application/ld+json\">" << escape_json_ld_script(jld.dump())
      << "</script></head><body><main><h1>" << html_escape(ident) << ": " << html_escape(title)
      << "</h1><p>";
  if (!state.empty()) out << "State: " << html_escape(state);
  if (!prio.empty()) out << " | Priority: " << html_escape(prio);
  if (!assignee.empty()) out << " | Assignee: " << html_escape(assignee);
  out << "</p>";
  if (const Json* labels = issue->find("labels"); labels && labels->is_object()) {
    if (const Json* nodes = labels->find("nodes"); nodes && nodes->is_array() && !nodes->empty()) {
      out << "<p>Labels: ";
      for (size_t i = 0; i < nodes->size(); ++i) {
        if (i > 0) out << ", ";
        if ((*nodes)[i].is_object()) out << html_escape((*nodes)[i].value_str("name"));
      }
      out << "</p>";
    }
  }
  if (!desc.empty()) out << "<article><h2>Description</h2><pre>" << html_escape(desc) << "</pre></article>";
  if (const Json* cmts = issue->find("comments"); cmts && cmts->is_object()) {
    if (const Json* nodes = cmts->find("nodes"); nodes && nodes->is_array() && !nodes->empty()) {
      out << "<section><h2>Comments</h2>";
      size_t idx = 0;
      for (const auto& cm : nodes->as_array()) {
        if (!cm.is_object() || idx >= 15) continue;
        std::string u;
        if (const Json* uj = cm.find("user"); uj && uj->is_object()) u = uj->value_str("name");
        out << "<article><h3>Comment #" << (++idx) << (u.empty() ? "" : (" by " + html_escape(u)))
            << "</h3><pre>" << html_escape(cm.value_str("body")) << "</pre></article>";
      }
      out << "</section>";
    }
  }
  out << "</main></body></html>";
  return out.str();
}

std::string OfficialApiAdapter::render_google_doc_api_html(const Json& doc_j,
                                                           const OfficialApiMatch& m) {
  std::string title = SecurityPolicy::sanitize_untrusted_text(doc_j.value_str("title", "Google Doc " + m.item_id), true);
  std::ostringstream out;
  Json jld = Json::object({
      {"@context", "https://schema.org"},
      {"@type", "Article"},
      {"headline", title},
      {"url", m.original_url},
  });
  out << "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">"
      << "<title>" << html_escape(title) << " - Google Docs</title>"
      << "<script type=\"application/ld+json\">" << escape_json_ld_script(jld.dump())
      << "</script></head><body><main><article><h1>" << html_escape(title) << "</h1>";
  auto render_content = [&](auto&& self, const Json& content_arr) -> void {
    if (!content_arr.is_array()) return;
    for (const auto& elem : content_arr.as_array()) {
      if (!elem.is_object()) continue;
      if (const Json* para = elem.find("paragraph"); para && para->is_object()) {
        std::string text;
        if (const Json* pe = para->find("elements"); pe && pe->is_array()) {
          for (const auto& e : pe->as_array()) {
            if (const Json* tr = e.is_object() ? e.find("textRun") : nullptr; tr && tr->is_object()) {
              text += tr->value_str("content");
            }
          }
        }
        while (!text.empty() && (text.back() == '\n' || text.back() == '\r')) text.pop_back();
        if (text.empty()) continue;
        std::string clean = SecurityPolicy::sanitize_untrusted_text(text, true);
        std::string style;
        if (const Json* ps = para->find("paragraphStyle"); ps && ps->is_object()) {
          style = ps->value_str("namedStyleType");
        }
        if (para->contains("bullet")) out << "<ul><li>" << html_escape(clean) << "</li></ul>";
        else if (style == "HEADING_1" || style == "TITLE") out << "<h1>" << html_escape(clean) << "</h1>";
        else if (style == "HEADING_2" || style == "SUBTITLE") out << "<h2>" << html_escape(clean) << "</h2>";
        else if (style == "HEADING_3") out << "<h3>" << html_escape(clean) << "</h3>";
        else out << "<p>" << html_escape(clean) << "</p>";
      } else if (const Json* tbl = elem.find("table"); tbl && tbl->is_object()) {
        if (const Json* rows = tbl->find("tableRows"); rows && rows->is_array()) {
          out << "<table><tbody>";
          for (const auto& row : rows->as_array()) {
            if (!row.is_object()) continue;
            out << "<tr>";
            if (const Json* cells = row.find("tableCells"); cells && cells->is_array()) {
              for (const auto& cell : cells->as_array()) {
                out << "<td>";
                if (const Json* cc = cell.is_object() ? cell.find("content") : nullptr) self(self, *cc);
                out << "</td>";
              }
            }
            out << "</tr>";
          }
          out << "</tbody></table>";
        }
      }
    }
  };
  if (const Json* body = doc_j.find("body"); body && body->is_object()) {
    if (const Json* c = body->find("content")) render_content(render_content, *c);
  }
  out << "</article></main></body></html>";
  return out.str();
}

std::string OfficialApiAdapter::render_google_sheet_api_html(const Json& sh_j,
                                                             const OfficialApiMatch& m) {
  std::string title = "Spreadsheet " + m.item_id;
  if (const Json* props = sh_j.find("properties"); props && props->is_object()) {
    std::string t = props->value_str("title");
    if (!t.empty()) title = SecurityPolicy::sanitize_untrusted_text(t, true);
  }
  Json jld = Json::object({
      {"@context", "https://schema.org"},
      {"@type", "Dataset"},
      {"name", title},
      {"url", m.original_url},
  });
  std::ostringstream out;
  out << "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">"
      << "<title>" << html_escape(title) << " - Google Sheets</title>"
      << "<script type=\"application/ld+json\">" << escape_json_ld_script(jld.dump())
      << "</script></head><body><main><h1>" << html_escape(title) << "</h1>";
  if (const Json* sheets = sh_j.find("sheets"); sheets && sheets->is_array()) {
    for (const auto& sh : sheets->as_array()) {
      if (!sh.is_object()) continue;
      std::string sname = "Sheet";
      std::string sid_str;
      if (const Json* sp = sh.find("properties"); sp && sp->is_object()) {
        if (auto t = sp->value_str("title"); !t.empty()) sname = SecurityPolicy::sanitize_untrusted_text(t, true);
        if (sp->contains("sheetId")) sid_str = std::to_string((*sp)["sheetId"].as_int());
      }
      if (!m.version.empty() && !sid_str.empty() && sid_str != m.version) continue;
      out << "<section><h2>" << html_escape(sname) << "</h2><table>";
      if (const Json* data = sh.find("data"); data && data->is_array() && !data->empty() && (*data)[0].is_object()) {
        if (const Json* rdata = (*data)[0].find("rowData"); rdata && rdata->is_array()) {
          bool emitted_head = false;
          bool in_tbody = false;
          for (size_t ri = 0; ri < rdata->size() && ri < 200; ++ri) {
            const Json& row = (*rdata)[ri];
            if (!row.is_object()) continue;
            const Json* vals = row.find("values");
            if (!vals || !vals->is_array()) continue;
            const bool is_hdr = !emitted_head && ri == 0;
            if (is_hdr) {
              out << "<thead><tr>";
              emitted_head = true;
            } else {
              if (!in_tbody) { out << "<tbody>"; in_tbody = true; }
              out << "<tr>";
            }
            for (size_t ci = 0; ci < vals->size() && ci < 64; ++ci) {
              std::string cell;
              if ((*vals)[ci].is_object()) {
                cell = (*vals)[ci].value_str("formattedValue");
                if (cell.empty()) {
                  if (const Json* uev = (*vals)[ci].find("userEnteredValue"); uev && uev->is_object()) {
                    cell = uev->value_str("stringValue");
                    if (cell.empty() && uev->contains("numberValue")) cell = json_scalar_str((*uev)["numberValue"]);
                  }
                }
              }
              const char* tag = is_hdr ? "th" : "td";
              out << "<" << tag << ">" << html_escape(SecurityPolicy::sanitize_untrusted_text(cell, true))
                  << "</" << tag << ">";
            }
            out << (is_hdr ? "</tr></thead>" : "</tr>");
          }
          if (in_tbody) out << "</tbody>";
        }
      }
      out << "</table></section>";
    }
  }
  out << "</main></body></html>";
  return out.str();
}

std::string OfficialApiAdapter::render_google_drive_html(const Json& drv_j,
                                                         const OfficialApiMatch& m) {
  std::ostringstream out;
  if (const Json* files = drv_j.find("files"); files && files->is_array()) {
    std::string title = "Google Drive Folder " + m.item_id;
    Json jld = Json::object({
        {"@context", "https://schema.org"},
        {"@type", "CollectionPage"},
        {"name", title},
        {"url", m.original_url},
    });
    out << "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">"
        << "<title>" << html_escape(title) << "</title>"
        << "<script type=\"application/ld+json\">" << escape_json_ld_script(jld.dump())
        << "</script></head><body><main><h1>" << html_escape(title) << "</h1>"
        << "<table><thead><tr><th>Name</th><th>MIME Type</th><th>Size</th><th>Modified</th></tr></thead><tbody>";
    for (const auto& f : files->as_array()) {
      if (!f.is_object()) continue;
      std::string nm = SecurityPolicy::sanitize_untrusted_text(f.value_str("name", f.value_str("id")), true);
      std::string href = safe_href(f.value_str("webViewLink"));
      out << "<tr><td>";
      if (!href.empty()) out << "<a href=\"" << html_escape(href) << "\">" << html_escape(nm) << "</a>";
      else out << html_escape(nm);
      out << "</td><td>" << html_escape(f.value_str("mimeType"))
          << "</td><td>" << html_escape(f.value_str("size"))
          << "</td><td>" << html_escape(f.value_str("modifiedTime")) << "</td></tr>";
    }
    out << "</tbody></table></main></body></html>";
    return out.str();
  }
  std::string name = SecurityPolicy::sanitize_untrusted_text(drv_j.value_str("name", m.item_id), true);
  std::string mime = drv_j.value_str("mimeType");
  std::string desc = SecurityPolicy::sanitize_untrusted_text(drv_j.value_str("description"), true);
  std::string sz = drv_j.value_str("size");
  std::string mod = drv_j.value_str("modifiedTime");
  std::string link = safe_href(drv_j.value_str("webViewLink"));
  Json jld = Json::object({
      {"@context", "https://schema.org"},
      {"@type", "DigitalDocument"},
      {"name", name},
      {"url", m.original_url},
  });
  out << "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">"
      << "<title>" << html_escape(name) << " - Google Drive</title>"
      << "<script type=\"application/ld+json\">" << escape_json_ld_script(jld.dump())
      << "</script></head><body><main><article><h1>" << html_escape(name) << "</h1><ul>";
  if (!mime.empty()) out << "<li><strong>Type:</strong> " << html_escape(mime) << "</li>";
  if (!sz.empty()) out << "<li><strong>Size:</strong> " << html_escape(sz) << " bytes</li>";
  if (!mod.empty()) out << "<li><strong>Modified:</strong> " << html_escape(mod) << "</li>";
  if (const Json* owners = drv_j.find("owners"); owners && owners->is_array() && !owners->empty() && (*owners)[0].is_object()) {
    out << "<li><strong>Owner:</strong> "
        << html_escape(SecurityPolicy::sanitize_untrusted_text((*owners)[0].value_str("displayName"), true))
        << "</li>";
  }
  if (!link.empty()) out << "<li><strong>Link:</strong> <a href=\"" << html_escape(link) << "\">" << html_escape(link) << "</a></li>";
  out << "</ul>";
  if (!desc.empty()) out << "<p>" << html_escape(desc) << "</p>";
  out << "</article></main></body></html>";
  return out.str();
}

std::string OfficialApiAdapter::render_gmail_html(const Json& gm_j,
                                                  const OfficialApiMatch& m) {
  auto get_hdr = [](const Json& payload, std::string_view key_lc) -> std::string {
    const Json* hdrs = payload.find("headers");
    if (!hdrs || !hdrs->is_array()) return {};
    for (const auto& h : hdrs->as_array()) {
      if (h.is_object() && to_lower_oa(h.value_str("name")) == key_lc) {
        return SecurityPolicy::sanitize_untrusted_text(h.value_str("value"), true);
      }
    }
    return {};
  };
  auto extract_body = [&](auto&& self, const Json& payload, std::string& plain_out, std::string& html_out) -> void {
    if (!payload.is_object()) return;
    std::string mt = to_lower_oa(payload.value_str("mimeType"));
    if (const Json* body = payload.find("body"); body && body->is_object()) {
      std::string b64 = body->value_str("data");
      if (!b64.empty()) {
        std::string dec = base64url_decode_oa(b64);
        if (mt.starts_with("text/plain") && plain_out.empty()) plain_out = std::move(dec);
        else if (mt.starts_with("text/html") && html_out.empty()) html_out = strip_html_tags_plain(dec);
      }
    }
    if (const Json* parts = payload.find("parts"); parts && parts->is_array()) {
      for (const auto& pt : parts->as_array()) self(self, pt, plain_out, html_out);
    }
  };
  std::vector<const Json*> msgs;
  if (const Json* marr = gm_j.find("messages"); marr && marr->is_array()) {
    for (const auto& msg : marr->as_array()) {
      if (msg.is_object()) msgs.push_back(&msg);
    }
  } else {
    msgs.push_back(&gm_j);
  }
  std::string subject = "Gmail " + m.item_id;
  if (!msgs.empty()) {
    if (const Json* pl = msgs.front()->find("payload"); pl && pl->is_object()) {
      if (auto s = get_hdr(*pl, "subject"); !s.empty()) subject = std::move(s);
    }
  }
  Json jld = Json::object({
      {"@context", "https://schema.org"},
      {"@type", "EmailMessage"},
      {"name", subject},
      {"url", m.original_url},
  });
  std::ostringstream out;
  out << "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">"
      << "<title>" << html_escape(subject) << " - Gmail</title>"
      << "<script type=\"application/ld+json\">" << escape_json_ld_script(jld.dump())
      << "</script></head><body><main><h1>" << html_escape(subject) << "</h1>";
  for (size_t i = 0; i < msgs.size() && i < 20; ++i) {
    const Json& msg = *msgs[i];
    std::string from, to, date, plain, hplain;
    if (const Json* pl = msg.find("payload"); pl && pl->is_object()) {
      from = get_hdr(*pl, "from");
      to = get_hdr(*pl, "to");
      date = get_hdr(*pl, "date");
      extract_body(extract_body, *pl, plain, hplain);
    }
    std::string body_txt = !plain.empty() ? plain : (!hplain.empty() ? hplain : msg.value_str("snippet"));
    body_txt = SecurityPolicy::sanitize_untrusted_text(body_txt, false);
    out << "<article><h2>Message #" << (i + 1) << "</h2><p>";
    if (!from.empty()) out << "<strong>From:</strong> " << html_escape(from) << " ";
    if (!to.empty()) out << "<strong>To:</strong> " << html_escape(to) << " ";
    if (!date.empty()) out << "<strong>Date:</strong> " << html_escape(date);
    out << "</p><pre>" << html_escape(body_txt) << "</pre></article>";
  }
  out << "</main></body></html>";
  return out.str();
}

std::string OfficialApiAdapter::render_x_api_v2_html(const Json& x_j,
                                                     const OfficialApiMatch& m) {
  const Json* data = x_j.find("data");
  if (!data || !data->is_object()) return {};
  std::string text = SecurityPolicy::sanitize_untrusted_text(data->value_str("text"), false);
  std::string created = data->value_str("created_at");
  std::string author_id = data->value_str("author_id");
  std::string author_name = m.version;
  std::string author_handle = m.version;
  if (const Json* inc = x_j.find("includes"); inc && inc->is_object()) {
    if (const Json* users = inc->find("users"); users && users->is_array()) {
      for (const auto& u : users->as_array()) {
        if (u.is_object() && (author_id.empty() || u.value_str("id") == author_id)) {
          author_name = SecurityPolicy::sanitize_untrusted_text(u.value_str("name", author_name), true);
          author_handle = SecurityPolicy::sanitize_untrusted_text(u.value_str("username", author_handle), true);
          break;
        }
      }
    }
  }
  Json jld = Json::object({
      {"@context", "https://schema.org"},
      {"@type", "SocialMediaPosting"},
      {"headline", "@" + author_handle + " on X"},
      {"articleBody", text},
      {"url", m.original_url},
  });
  if (!created.empty()) jld["datePublished"] = created;
  std::ostringstream out;
  out << "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">"
      << "<title>" << html_escape(author_name) << " (@" << html_escape(author_handle) << ") - X</title>"
      << "<script type=\"application/ld+json\">" << escape_json_ld_script(jld.dump())
      << "</script></head><body><main><article><h1>" << html_escape(author_name)
      << " (@" << html_escape(author_handle) << ")</h1><blockquote><p>"
      << html_escape(text) << "</p></blockquote>";
  if (!created.empty()) out << "<p>Posted: " << html_escape(created) << "</p>";
  if (const Json* pm = data->find("public_metrics"); pm && pm->is_object()) {
    out << "<p>Likes: " << pm->value_int("like_count", 0)
        << " | Reposts: " << pm->value_int("retweet_count", 0)
        << " | Replies: " << pm->value_int("reply_count", 0) << "</p>";
  }
  out << "<p>Source: <a href=\"" << html_escape(m.original_url) << "\">"
      << html_escape(m.original_url) << "</a></p></article></main></body></html>";
  return out.str();
}

std::string OfficialApiAdapter::render_reddit_oauth_html(const Json& rd_j,
                                                         const OfficialApiMatch& m) {
  std::ostringstream out;
  auto emit_comments = [&](auto&& self, const Json& children, int depth) -> void {
    if (!children.is_array() || depth > 4) return;
    size_t cnt = 0;
    for (const auto& ch : children.as_array()) {
      if (cnt >= 15 || !ch.is_object() || ch.value_str("kind") != "t1") continue;
      const Json* d = ch.find("data");
      if (!d || !d->is_object()) continue;
      std::string author = SecurityPolicy::sanitize_untrusted_text(d->value_str("author", "[deleted]"), true);
      std::string body = SecurityPolicy::sanitize_untrusted_text(d->value_str("body"), false);
      int64_t score = d->value_int("score", 0);
      out << "<article><h3>u/" << html_escape(author) << " (" << score << " pts)</h3>"
          << "<pre>" << html_escape(body) << "</pre>";
      if (const Json* rep = d->find("replies"); rep && rep->is_object()) {
        if (const Json* rd = rep->find("data"); rd && rd->is_object()) {
          if (const Json* rc = rd->find("children")) self(self, *rc, depth + 1);
        }
      }
      out << "</article>";
      ++cnt;
    }
  };
  if (rd_j.is_array() && !rd_j.empty() && rd_j[0].is_object()) {
    const Json* post_d = nullptr;
    if (const Json* d0 = rd_j[0].find("data"); d0 && d0->is_object()) {
      if (const Json* ch = d0->find("children"); ch && ch->is_array() && !ch->empty() && (*ch)[0].is_object()) {
        post_d = (*ch)[0].find("data");
      }
    }
    if (!post_d || !post_d->is_object()) return {};
    std::string title = SecurityPolicy::sanitize_untrusted_text(post_d->value_str("title", m.item_id), true);
    std::string author = SecurityPolicy::sanitize_untrusted_text(post_d->value_str("author", "[deleted]"), true);
    std::string sub = SecurityPolicy::sanitize_untrusted_text(post_d->value_str("subreddit", m.version), true);
    std::string selftext = SecurityPolicy::sanitize_untrusted_text(post_d->value_str("selftext"), false);
    Json jld = Json::object({
        {"@context", "https://schema.org"},
        {"@type", "DiscussionForumPosting"},
        {"headline", title},
        {"url", m.original_url},
    });
    out << "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">"
        << "<title>" << html_escape(title) << " - r/" << html_escape(sub) << "</title>"
        << "<script type=\"application/ld+json\">" << escape_json_ld_script(jld.dump())
        << "</script></head><body><main><article><h1>" << html_escape(title) << "</h1>"
        << "<p>r/" << html_escape(sub) << " | by u/" << html_escape(author)
        << " | Score: " << post_d->value_int("score", 0) << "</p>";
    if (!selftext.empty()) out << "<pre>" << html_escape(selftext) << "</pre>";
    out << "</article>";
    if (rd_j.size() >= 2 && rd_j[1].is_object()) {
      if (const Json* d1 = rd_j[1].find("data"); d1 && d1->is_object()) {
        if (const Json* cch = d1->find("children")) {
          out << "<section><h2>Comments</h2>";
          emit_comments(emit_comments, *cch, 0);
          out << "</section>";
        }
      }
    }
    out << "</main></body></html>";
    return out.str();
  }
  if (rd_j.is_object()) {
    const Json* d = rd_j.find("data");
    const Json* children = (d && d->is_object()) ? d->find("children") : nullptr;
    if (!children || !children->is_array()) return {};
    std::string title = "r/" + m.item_id + " - Reddit";
    Json jld = Json::object({
        {"@context", "https://schema.org"},
        {"@type", "CollectionPage"},
        {"name", title},
        {"url", m.original_url},
    });
    out << "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">"
        << "<title>" << html_escape(title) << "</title>"
        << "<script type=\"application/ld+json\">" << escape_json_ld_script(jld.dump())
        << "</script></head><body><main><h1>" << html_escape(title) << "</h1><ul>";
    for (const auto& ch : children->as_array()) {
      if (!ch.is_object()) continue;
      const Json* pd = ch.find("data");
      if (!pd || !pd->is_object()) continue;
      std::string pt = SecurityPolicy::sanitize_untrusted_text(pd->value_str("title"), true);
      std::string pl = pd->value_str("permalink");
      std::string full_url = (pl.starts_with("/") && !pl.starts_with("//"))
                                   ? ("https://www.reddit.com" + pl)
                                   : safe_href(pd->value_str("url"));
      out << "<li>";
      if (!full_url.empty()) out << "<a href=\"" << html_escape(full_url) << "\">" << html_escape(pt) << "</a>";
      else out << html_escape(pt);
      out << " (" << pd->value_int("score", 0) << " pts, "
          << pd->value_int("num_comments", 0) << " comments)</li>";
    }
    out << "</ul></main></body></html>";
    return out.str();
  }
  return {};
}

std::string OfficialApiAdapter::render_primary_html(const OfficialApiMatch& m,
                                                    const Json& primary_json,
                                                    const Json* secondary_json,
                                                    std::string_view extra_html) {
  switch (m.kind) {
    case OfficialApiKind::NpmPackage:
      return render_npm_html(primary_json, m);
    case OfficialApiKind::CratesIo:
      return render_crates_html(primary_json, extra_html, m);
    case OfficialApiKind::StackExchangeQuestion:
      return render_stackexchange_html(primary_json, secondary_json, m);
    case OfficialApiKind::PyPiPackage:
      return render_pypi_html(primary_json, m);
    case OfficialApiKind::HackerNewsItem:
      return render_hn_item_html(primary_json, secondary_json, m);
    case OfficialApiKind::HuggingFaceModel:
    case OfficialApiKind::HuggingFaceDataset:
      return render_huggingface_html(primary_json, m);
    case OfficialApiKind::GitHubReleases:
      return render_github_releases_html(primary_json, m);
    case OfficialApiKind::GitHubIssuePr:
      return render_github_issue_html(primary_json, secondary_json, m);
    case OfficialApiKind::WikipediaSummary:
      return render_wikipedia_summary_html(primary_json, m);
    case OfficialApiKind::ArxivPaper:
      return render_arxiv_atom_html(extra_html, m);
    case OfficialApiKind::GoogleDocPublic:
      return render_google_doc_text_html(extra_html, m);
    case OfficialApiKind::GoogleSheetPublic:
      return render_google_sheet_csv_html(extra_html, m);
    case OfficialApiKind::XPostOEmbed:
      return render_x_oembed_html(primary_json, m);
    case OfficialApiKind::FigmaFile:
      return render_figma_html(primary_json, m);
    case OfficialApiKind::NotionPage:
      return render_notion_html(primary_json, secondary_json, m);
    case OfficialApiKind::LinearIssue:
      return render_linear_issue_html(primary_json, m);
    case OfficialApiKind::GoogleDocApi:
      return render_google_doc_api_html(primary_json, m);
    case OfficialApiKind::GoogleSheetApi:
      return render_google_sheet_api_html(primary_json, m);
    case OfficialApiKind::GoogleDriveFile:
      return render_google_drive_html(primary_json, m);
    case OfficialApiKind::GmailReadOnly:
      return render_gmail_html(primary_json, m);
    case OfficialApiKind::XApiV2Tweet:
      return render_x_api_v2_html(primary_json, m);
    case OfficialApiKind::RedditOAuth:
      return render_reddit_oauth_html(primary_json, m);
    case OfficialApiKind::None:
      return {};
  }
  return {};
}

std::string OfficialApiAdapter::render_primary_body(const OfficialApiMatch& m,
                                                    std::string_view raw_body,
                                                    const Json* secondary_json,
                                                    std::string_view extra_html) {
  if (m.kind == OfficialApiKind::ArxivPaper) {
    return render_arxiv_atom_html(raw_body, m);
  }
  if (m.kind == OfficialApiKind::GoogleDocPublic) {
    return render_google_doc_text_html(raw_body, m);
  }
  if (m.kind == OfficialApiKind::GoogleSheetPublic) {
    return render_google_sheet_csv_html(raw_body, m);
  }
  auto parsed = Json::parse(raw_body);
  if (!parsed) return {};
  if (m.kind == OfficialApiKind::GitHubReleases || m.kind == OfficialApiKind::RedditOAuth) {
    if (!parsed->is_object() && !parsed->is_array()) return {};
  } else if (!parsed->is_object()) {
    return {};
  }
  return render_primary_html(m, *parsed, secondary_json, extra_html);
}

std::optional<HttpResponse> OfficialApiAdapter::fetch_as_response(
    const OfficialApiMatch& m,
    HttpClient& http,
    const SecurityPolicy& policy,
    const std::vector<std::string>& allowed_domains,
    int timeout_ms,
    bool fetch_secondary,
    std::vector<NetworkEntry>* net_entries,
    const AuthProfile* auth,
    std::shared_ptr<const FirewallContext> firewall) {
  if (firewall) {
    auto fw = std::make_shared<FirewallContext>(*firewall);
    fw->read_only = false;  // some APIs take read queries as POST; the body is built here
    fw->session_headers.clear();
    firewall = std::move(fw);
  }
  auto api_pu = parse_url(m.primary_api_url);
  if (!api_pu || !allowed_for_api(*api_pu, policy, allowed_domains, true)) {
    return std::nullopt;
  }

  auto t0 = std::chrono::steady_clock::now();
  // Always use an isolated empty CookieJar so browser session cookies are never forwarded.
  CookieJar empty_jar;

  HttpRequest req;
  req.method = m.post_body.empty() ? "GET" : "POST";
  req.url = m.primary_api_url;
  req.accept = m.accept_header.empty() ? "application/json" : m.accept_header;
  if (!m.post_body.empty()) {
    req.body = m.post_body;
    req.content_type = "application/json";
  }
  req.headers = m.extra_headers;
  if (auth) {
    auto ah = auth->headers_for_origin(api_pu->host);
    req.headers.insert(req.headers.end(), ah.begin(), ah.end());
  }
  req.timeout_ms = timeout_ms > 0 ? timeout_ms : 10000;
  req.firewall = firewall;
  HttpResponse resp = http.request(req, empty_jar);

  if (net_entries) {
    NetworkEntry ne;
    ne.kind = "api";
    ne.method = req.method;
    ne.url = resp.final_url.empty() ? m.primary_api_url : resp.final_url;
    ne.status_code = resp.status_code;
    ne.content_type = resp.content_type();
    ne.bytes = resp.body.size();
    ne.elapsed_ms = resp.elapsed_ms;
    ne.ok = resp.ok;
    ne.blocked = resp.blocked_by_policy;
    ne.error = resp.error;
    if (resp.ok) {
      ne.body_preview = resp.body.substr(0, std::min<size_t>(resp.body.size(), 4096));
    }
    net_entries->push_back(std::move(ne));
  }

  if (!resp.ok || resp.status_code < 200 || resp.status_code >= 300 || resp.body.empty()) {
    return std::nullopt;
  }

  std::string html;
  if (m.kind == OfficialApiKind::GoogleDocPublic || m.kind == OfficialApiKind::GoogleSheetPublic) {
    // Reject Google login redirects or HTML error/signin pages honestly!
    std::string ct_lc = to_lower_oa(resp.content_type());
    if (resp.final_url.find("accounts.google.com") != std::string::npos ||
        ct_lc.find("text/html") != std::string::npos) {
      return std::nullopt;
    }
    html = render_primary_body(m, resp.body);
  } else if (m.kind == OfficialApiKind::ArxivPaper) {
    html = render_primary_body(m, resp.body);
  } else {
    auto primary_json = Json::parse(resp.body);
    bool valid = primary_json && (primary_json->is_object() ||
                                  ((m.kind == OfficialApiKind::GitHubReleases ||
                                    m.kind == OfficialApiKind::RedditOAuth) &&
                                   primary_json->is_array()));
    if (!valid) return std::nullopt;

    std::optional<Json> secondary_json;
    std::string extra_html;
    if (fetch_secondary) {
      if ((m.kind == OfficialApiKind::StackExchangeQuestion ||
           m.kind == OfficialApiKind::GitHubIssuePr ||
           m.kind == OfficialApiKind::NotionPage) &&
          !m.secondary_api_url.empty()) {
        if (auto spu = parse_url(m.secondary_api_url);
            spu && allowed_for_api(*spu, policy, allowed_domains, true)) {
          HttpRequest sreq;
          sreq.method = "GET";
          sreq.url = m.secondary_api_url;
          sreq.accept = m.accept_header.empty() ? "application/json" : m.accept_header;
          sreq.headers = m.extra_headers;
          if (auth) {
            auto ah = auth->headers_for_origin(spu->host);
            sreq.headers.insert(sreq.headers.end(), ah.begin(), ah.end());
          }
          sreq.timeout_ms = 6000;
          sreq.firewall = firewall;
          HttpResponse sresp = http.request(sreq, empty_jar);
          if (net_entries) {
            NetworkEntry ne;
            ne.kind = "api";
            ne.method = "GET";
            ne.url = sresp.final_url.empty() ? m.secondary_api_url : sresp.final_url;
            ne.status_code = sresp.status_code;
            ne.content_type = sresp.content_type();
            ne.bytes = sresp.body.size();
            ne.elapsed_ms = sresp.elapsed_ms;
            ne.ok = sresp.ok;
            ne.blocked = sresp.blocked_by_policy;
            ne.error = sresp.error;
            net_entries->push_back(std::move(ne));
          }
          if (sresp.ok && sresp.status_code >= 200 && sresp.status_code < 300) {
            if (auto sj = Json::parse(sresp.body);
                sj && (sj->is_object() || (m.kind == OfficialApiKind::GitHubIssuePr && sj->is_array()))) {
              secondary_json = std::move(*sj);
            }
          }
        }
      } else if (m.kind == OfficialApiKind::CratesIo) {
        std::string readme_url = build_crates_readme_url(*primary_json, m);
        if (!readme_url.empty()) {
          if (auto rpu = parse_url(readme_url);
              rpu && allowed_for_api(*rpu, policy, allowed_domains, true)) {
            HttpRequest rreq;
            rreq.method = "GET";
            rreq.url = readme_url;
            rreq.accept = "text/html,*/*";
            rreq.timeout_ms = 5000;
            rreq.firewall = firewall;
            HttpResponse rresp = http.request(rreq, empty_jar);
            if (net_entries) {
              NetworkEntry ne;
              ne.kind = "api";
              ne.method = "GET";
              ne.url = rresp.final_url.empty() ? readme_url : rresp.final_url;
              ne.status_code = rresp.status_code;
              ne.content_type = rresp.content_type();
              ne.bytes = rresp.body.size();
              ne.elapsed_ms = rresp.elapsed_ms;
              ne.ok = rresp.ok;
              ne.blocked = rresp.blocked_by_policy;
              ne.error = rresp.error;
              net_entries->push_back(std::move(ne));
            }
            if (rresp.ok && rresp.status_code >= 200 && rresp.status_code < 300 &&
                rresp.body.size() <= 1024 * 1024) {
              extra_html = std::move(rresp.body);
            }
          }
        }
      } else if (m.kind == OfficialApiKind::HackerNewsItem) {
        if (const Json* kids = primary_json->find("kids"); kids && kids->is_array() && !kids->empty()) {
          Json cmts = Json::array();
          size_t lim = std::min<size_t>(kids->size(), 5);
          for (size_t i = 0; i < lim; ++i) {
            int64_t kid = (*kids)[i].as_int(0);
            if (kid <= 0) continue;
            std::string kurl = "https://hacker-news.firebaseio.com/v0/item/" + std::to_string(kid) + ".json";
            if (auto kpu = parse_url(kurl);
                kpu && allowed_for_api(*kpu, policy, allowed_domains, true)) {
              HttpRequest kreq;
              kreq.method = "GET";
              kreq.url = kurl;
              kreq.accept = "application/json";
              kreq.timeout_ms = 2500;
              kreq.firewall = firewall;
              HttpResponse kresp = http.request(kreq, empty_jar);
              if (kresp.ok && kresp.status_code >= 200 && kresp.status_code < 300) {
                if (auto kj = Json::parse(kresp.body); kj && kj->is_object()) {
                  cmts.push_back(std::move(*kj));
                }
              }
            }
          }
          if (!cmts.empty()) secondary_json = std::move(cmts);
        }
      }
    }

    html = render_primary_html(
        m, *primary_json, secondary_json ? &(*secondary_json) : nullptr, extra_html);
  }
  if (html.empty()) return std::nullopt;

  HttpResponse syn;
  syn.ok = true;
  syn.status_code = 200;
  syn.final_url = m.original_url;
  syn.headers.emplace_back("content-type", "text/html; charset=utf-8");
  syn.body = std::move(html);
  syn.elapsed_ms = std::chrono::duration<double, std::milli>(
                       std::chrono::steady_clock::now() - t0)
                       .count();
  return syn;
}

}  // namespace aib
