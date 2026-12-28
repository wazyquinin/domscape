#pragma once

#include "agent_dom/ir.hpp"
#include "core/json.hpp"
#include "core/types.hpp"
#include "core/url.hpp"
#include "engine/dom_tree.hpp"
#include "engine/style_engine.hpp"
#include "extract/research_extractor.hpp"

#include <cstddef>
#include <string>
#include <string_view>
#include <tuple>
#include <vector>

namespace aib {

struct PageHints {
  std::string state_hash;
  std::string page_type;
  std::string next_page_url;
  std::string next_page_ref;
  std::string search_ref;
  size_t form_count = 0;
  size_t overlay_count = 0;
  size_t api_count = 0;
  std::vector<std::string> feed_urls;
  int retry_after_sec = 0;
  std::string llms_txt_url;
  std::string handoff_hint;
  std::string gate_vendor;
  std::string official_api_hint;
  bool transcript_available = false;
  bool needs_visual_session = false;

  Json to_json() const;
};

class PageIntel {
 public:
  static std::string compute_state_hash(const AgentDocument& doc);
  static PageHints analyze_page(const DomTree& dom,
                                const StyleEngine& style,
                                const AgentDocument& doc,
                                const StructuredPageData& sd,
                                const std::vector<NetworkEntry>& net_log,
                                size_t form_count,
                                int retry_after_sec = 0);
};

class SchemaExtractor {
 public:
  static Json extract(const DomTree& dom,
                      const StyleEngine& style,
                      const AgentDocument& doc,
                      const StructuredPageData& sd,
                      const ParsedUrl& page_url,
                      const Json& schema);
};

class ApiDiscovery {
 public:
  static Json extract_apis(const std::vector<NetworkEntry>& net_log,
                           const StructuredPageData& sd,
                           const ParsedUrl& page_url);
  static std::string render_apis(const Json& apis_json, bool as_json);
};

struct CorpusHit {
  std::string url;
  std::string title;
  std::string passage;
  double score = 0.0;
};

struct CorpusQueryResult {
  bool ok = true;
  std::string error;
  size_t docs_scanned = 0;
  size_t passages_scanned = 0;
  std::vector<CorpusHit> hits;
  std::string formatted;
  size_t est_tokens = 0;
};

class CorpusQueryEngine {
 public:
  static CorpusQueryResult query_jsonl(const std::string& path,
                                       std::string_view query,
                                       int top_k = 5,
                                       int max_tokens = 1500);
  static CorpusQueryResult query_documents(
      const std::vector<std::tuple<std::string, std::string, std::string>>& docs,
      std::string_view query,
      int top_k = 5,
      int max_tokens = 1500);
};

}  // namespace aib
