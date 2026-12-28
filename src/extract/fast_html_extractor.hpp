#pragma once

#include "core/types.hpp"
#include "core/url.hpp"
#include "net/http_client.hpp"

#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

namespace aib {

struct FastExtractResult {
  bool handled = true;  // false => caller should route already-fetched HttpResponse through rich AiTab
  std::string title;
  std::string platform = "generic";
  std::string access_status;
  std::string content;
  std::vector<std::string> injection_warnings;
  uint64_t simhash = 0;
  size_t est_tokens = 0;
};

// Zero-DOM single-pass streaming HTML/text extractor for bulk AI-agent research:
// - Extracts title, meta/OG description, headings, paragraphs, lists, blockquotes, code & links
// - Skips scripts/styles/SVGs/templates/nav/footer/aside boilerplate
// - Enforces inline <style> display:none/visibility:hidden + hidden/[aria-hidden] pruning
// - Scans hidden text for prompt injection and neutralizes fence breakouts
// - Preserves honest HTTP 403/401/429/5xx, login redirects, and CAPTCHA/WAF walls
// - Detects rich social platforms (YouTube/Reddit/HN/GitHub/Wikipedia/JSON-LD) and returns
//   handled=false in social/structured modes so caller uses AiTab::load_prefetched_response (0 refetch!)
// - Provides 64-bit SimHash near-duplicate fingerprinting & query-focused snippet extraction
class FastHtmlExtractor {
 public:
  static FastExtractResult extract(const HttpResponse& resp,
                                   const ParsedUrl& url,
                                   ExtractFormat format,
                                   int max_tokens);

  // This extractor reads only simple inline CSS rules, so a page with CSS may keep hidden text.
  static bool may_keep_hidden_text(const HttpResponse& resp);

  static uint64_t compute_simhash(std::string_view text);
  static int hamming_distance(uint64_t a, uint64_t b);
  static std::string extract_best_snippet(std::string_view query,
                                          std::string_view content,
                                          int max_tokens);
};

// O(1) 4-band LSH SimHash near-duplicate index (bounded ring of 65,536 hashes).
// Pigeonhole principle guarantees 100% exact recall for max_hamming <= 3 across 4x16-bit bands.
class SimHashIndex {
 public:
  static constexpr size_t kMaxEntries = 65536;

  bool check_and_insert(uint64_t fp, int max_hamming = 3);
  size_t size() const { return hashes_.size(); }
  void clear();

 private:
  std::vector<uint64_t> hashes_;
  std::unordered_map<uint16_t, std::vector<uint32_t>> bands_[4];
  size_t next_slot_ = 0;
};

}  // namespace aib
