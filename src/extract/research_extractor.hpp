#pragma once

#include "core/cookies.hpp"
#include "core/security.hpp"
#include "core/url.hpp"
#include "engine/dom_tree.hpp"
#include "extract/media_inspector.hpp"
#include "net/http_client.hpp"

#include "core/json.hpp"

#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace aib {

struct PageMeta {
  std::string title;
  std::string description;
  std::string canonical_url;
  std::string site_name;
  std::string og_type;
  std::string author;
  std::string published_time;
  std::string modified_time;
  std::string language;
  std::string keywords;
  std::string image_url;
  std::vector<std::pair<std::string, std::string>> feed_links;  // (title, url)
};

struct CaptionTrackInfo {
  std::string lang_code;
  std::string name;
  std::string base_url;
  bool is_auto_generated = false;
};

struct TranscriptCue {
  double start_sec = 0.0;
  double duration_sec = 0.0;
  std::string text;
};

struct YouTubeChapter {
  std::string timestamp;
  std::string title;
};

struct YouTubeVideoCard {
  std::string video_id;
  std::string title;
  std::string url;
  std::string channel;
  std::string views;
  std::string duration;
  std::string published;
  std::string snippet;
};

struct YouTubeVideoData {
  std::string video_id;
  std::string title;
  std::string channel;
  std::string channel_id;
  std::string channel_url;
  std::string subscribers;
  std::string views;
  std::string likes;
  int length_seconds = 0;
  std::string duration_formatted;
  std::string publish_date;
  std::string category;
  bool is_live = false;
  std::vector<std::string> keywords;
  std::string description;
  std::vector<YouTubeChapter> chapters;
  std::vector<CaptionTrackInfo> caption_tracks;
  std::vector<YouTubeVideoCard> related_videos;
  std::string comments_count;
  std::vector<std::string> top_comments;
  std::string innertube_player_url;
};

struct SocialPostItem {
  int rank = 0;
  std::string id;
  std::string title;
  std::string author;
  std::string community;
  std::string score;
  std::string comments_count;
  std::string created;
  std::string flair;
  std::string domain;
  std::string url;
  std::string permalink;
  std::string snippet;
};

struct SocialComment {
  std::string author;
  std::string score;
  std::string created;
  int depth = 0;
  std::string text;
};

struct SocialThreadData {
  std::string platform;
  std::string community;
  std::string title;
  std::string author;
  std::string score;
  std::string comments_count;
  std::string created;
  std::string flair;
  std::string state;
  std::string url;
  std::string external_url;
  std::string body;
  std::vector<SocialPostItem> items;
  std::vector<SocialComment> comments;
};

struct GitHubRepoData {
  std::string repo_name;
  std::string description;
  std::string stars;
  std::string forks;
  std::string language;
  std::string license;
  std::vector<std::string> topics;
  std::vector<std::string> files;
  std::string readme_text;
};

struct GitHubBlobData {
  std::string path;
  std::string language;
  std::string size_label;
  std::string raw_url;
  int line_count = 0;
  std::string code;
};

struct WikipediaData {
  std::string title;
  std::string summary;
  std::vector<std::pair<std::string, std::string>> infobox;
  std::vector<std::string> sections;
};

struct FeedEntry {
  std::string title;
  std::string link;
  std::string author;
  std::string published;
  std::string summary;
};

struct StructuredPageData {
  int http_status = 200;
  std::string requested_url;
  std::vector<std::string> redirect_chain;
  std::string access_status;   // "", "blocked", "login_required", "rate_limited", "captcha", "http_error"
  std::string access_message;

  std::string content_type;
  std::string detected_platform = "generic";
  bool is_json_document = false;
  bool is_feed_document = false;
  bool is_plain_text_document = false;

  PageMeta meta;
  std::vector<Json> json_ld;
  std::vector<std::string> hydration_keys;

  std::optional<YouTubeVideoData> yt_video;
  std::vector<YouTubeVideoCard> yt_items;
  std::string yt_channel_name;
  std::string yt_channel_handle;
  std::string yt_channel_subs;
  std::string yt_channel_desc;

  std::optional<SocialThreadData> social_thread;
  std::optional<GitHubRepoData> gh_repo;
  std::optional<GitHubBlobData> gh_blob;
  std::optional<WikipediaData> wiki;

  std::string feed_title;
  std::vector<FeedEntry> feed_entries;
  std::string json_pretty_preview;
  std::string plain_text_body;
  std::string plain_text_lang;
  std::string pdf_stage;
  bool pdf_is_scanned = false;
  bool pdf_ocr_used = false;
  bool pdf_ocr_available = false;
  std::optional<MediaInfo> media_info;
  std::vector<CaptionTrackInfo> html_caption_tracks;
};

struct TranscriptResult {
  bool ok = false;
  std::string error;
  std::string language;
  std::string track_name;
  bool auto_generated = false;
  std::vector<TranscriptCue> cues;
  std::string formatted_text;
};

class ResearchExtractor {
 public:
  // Extracts all structured metadata, JSON-LD, hydration JSON, feeds, and social/research
  // platform models from raw HTTP body + parsed DomTree in one pass.
  static StructuredPageData extract(std::string_view raw_body,
                                    std::string_view content_type,
                                    const DomTree& dom,
                                    const ParsedUrl& page_url,
                                    int http_status = 200,
                                    const std::vector<std::string>& redirect_chain = {});

  // Balanced JSON object/array extractor from JS assignment (e.g. "ytInitialPlayerResponse = {...}")
  static std::optional<Json> extract_js_json(std::string_view script_text,
                                             std::string_view variable_name);

  // Parses YouTube JSON3, YouTube TimedText XML / srv3, WebVTT, or SRT caption payloads.
  static std::vector<TranscriptCue> parse_caption_payload(std::string_view payload);

  // Groups raw cues into clean, token-minimal timestamped paragraphs.
  static std::string format_transcript(const std::vector<TranscriptCue>& cues,
                                       bool include_timestamps = true);

  // Fetches and parses the best caption track for the page (YouTube or HTML5 <track>).
  static TranscriptResult fetch_transcript(const StructuredPageData& data,
                                           HttpClient& http,
                                           CookieJar& cookies,
                                           std::string_view preferred_lang = "en",
                                           bool include_timestamps = true,
                                           std::shared_ptr<const FirewallContext> firewall = nullptr,
                                           const std::string& page_url = {});

  // Renderers (compact AI-agent Markdown or JSON)
  static std::string render_structured(const StructuredPageData& data,
                                       const ParsedUrl& url,
                                       bool as_json = false);
  static std::string render_social(const StructuredPageData& data,
                                   const ParsedUrl& url,
                                   bool as_json = false);

  // Built-in research search URL builder
  static std::string build_search_url(std::string_view engine,
                                      std::string_view query,
                                      std::string_view subreddit = {});

  static std::string decode_xml_entities(std::string_view s);
  static std::string format_duration(int seconds);
};

}  // namespace aib
