#pragma once

#include "core/auth_profile.hpp"
#include "core/json.hpp"
#include "core/security.hpp"
#include "core/types.hpp"
#include "core/url.hpp"
#include "net/http_client.hpp"

#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace aib {

enum class OfficialApiKind : uint8_t {
  None,
  NpmPackage,
  CratesIo,
  StackExchangeQuestion,
  PyPiPackage,
  ArxivPaper,
  HackerNewsItem,
  HuggingFaceModel,
  HuggingFaceDataset,
  GitHubReleases,
  WikipediaSummary,
  GoogleDocPublic,
  GoogleSheetPublic,
  XPostOEmbed,
  GitHubIssuePr,
  FigmaFile,
  NotionPage,
  LinearIssue,
  GoogleDocApi,
  GoogleSheetApi,
  GoogleDriveFile,
  GmailReadOnly,
  XApiV2Tweet,
  RedditOAuth,
};

struct OfficialApiMatch {
  OfficialApiKind kind = OfficialApiKind::None;
  std::string original_url;
  std::string primary_api_url;
  std::string secondary_api_url;
  std::string accept_header = "application/json";
  std::string post_body;
  std::vector<std::pair<std::string, std::string>> extra_headers;
  std::string site_name;
  std::string item_id;
  std::string version;
};

// Routes supported public dev/data sites (npm, crates.io, Stack Exchange, PyPI, arXiv,
// Hacker News, Hugging Face, GitHub Releases/Issues/PRs, public Google Docs/Sheets, X oEmbed;
// plus Wikipedia summary fallback) and sanctioned token-authenticated workspace/social APIs
// (Figma REST, Notion REST, Linear GraphQL, Google Docs v1, Google Sheets v4, Google Drive v3,
// Gmail Read-Only v1, X API v2, and Reddit OAuth when configured in AuthProfile) through their
// documented official APIs with an isolated empty CookieJar so browser session cookies are
// never forwarded. Synthesizes clean semantic HTML with JSON-LD so native DOM extraction,
// schema extraction, code fences, and Fort Knox prompt-injection defenses all run identically.
class OfficialApiAdapter {
 public:
  static std::optional<OfficialApiMatch> match(const ParsedUrl& url,
                                               const AuthProfile* auth = nullptr);
  // Kept separate from match() so full Wikipedia article HTML stays primary and the REST summary
  // API is only used as a fallback when HTML fetch fails or returns sparse/blocked content.
  static std::optional<OfficialApiMatch> match_wikipedia_summary(const ParsedUrl& url);

  static std::string render_npm_html(const Json& pkg_json, const OfficialApiMatch& m);
  static std::string render_crates_html(const Json& crate_json,
                                        std::string_view readme_html,
                                        const OfficialApiMatch& m);
  static std::string render_stackexchange_html(const Json& q_json,
                                               const Json* answers_json,
                                               const OfficialApiMatch& m);
  static std::string render_pypi_html(const Json& pypi_json, const OfficialApiMatch& m);
  static std::string render_arxiv_atom_html(std::string_view atom_xml, const OfficialApiMatch& m);
  static std::string render_hn_item_html(const Json& item_json,
                                         const Json* comments_arr,
                                         const OfficialApiMatch& m);
  static std::string render_huggingface_html(const Json& hf_json, const OfficialApiMatch& m);
  static std::string render_github_releases_html(const Json& rel_json, const OfficialApiMatch& m);
  static std::string render_github_issue_html(const Json& issue_j,
                                              const Json* comments_j,
                                              const OfficialApiMatch& m);
  static std::string render_wikipedia_summary_html(const Json& wiki_json, const OfficialApiMatch& m);
  static std::string render_google_doc_text_html(std::string_view text_or_csv, const OfficialApiMatch& m);
  static std::string render_google_sheet_csv_html(std::string_view csv, const OfficialApiMatch& m);
  static std::string render_x_oembed_html(const Json& oembed_json, const OfficialApiMatch& m);
  static std::string render_figma_html(const Json& fig_j, const OfficialApiMatch& m);
  static std::string render_notion_html(const Json& page_j,
                                        const Json* blocks_j,
                                        const OfficialApiMatch& m);
  static std::string render_linear_issue_html(const Json& gql_j, const OfficialApiMatch& m);
  static std::string render_google_doc_api_html(const Json& doc_j, const OfficialApiMatch& m);
  static std::string render_google_sheet_api_html(const Json& sh_j, const OfficialApiMatch& m);
  static std::string render_google_drive_html(const Json& drv_j, const OfficialApiMatch& m);
  static std::string render_gmail_html(const Json& gm_j, const OfficialApiMatch& m);
  static std::string render_x_api_v2_html(const Json& x_j, const OfficialApiMatch& m);
  static std::string render_reddit_oauth_html(const Json& rd_j, const OfficialApiMatch& m);
  static std::string render_primary_html(const OfficialApiMatch& m,
                                         const Json& primary_json,
                                         const Json* secondary_json = nullptr,
                                         std::string_view extra_html = {});
  static std::string render_primary_body(const OfficialApiMatch& m,
                                         std::string_view raw_body,
                                         const Json* secondary_json = nullptr,
                                         std::string_view extra_html = {});

  static std::string build_crates_readme_url(const Json& crate_json,
                                             const OfficialApiMatch& m);

  static std::optional<HttpResponse> fetch_as_response(
      const OfficialApiMatch& m,
      HttpClient& http,
      const SecurityPolicy& policy,
      const std::vector<std::string>& allowed_domains,
      int timeout_ms,
      bool fetch_secondary,
      std::vector<NetworkEntry>* net_entries = nullptr,
      const AuthProfile* auth = nullptr,
      std::shared_ptr<const FirewallContext> firewall = nullptr);
};

}  // namespace aib
