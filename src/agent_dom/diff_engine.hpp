#pragma once

#include "agent_dom/ir.hpp"

#include <string>
#include <vector>

namespace aib {

struct DiffEntry {
  std::string key;
  std::string sig;
  std::string line;
};

// Compact diff baseline holding ONLY diffable nodes (~5x smaller than duplicating AgentDocument).
struct DiffSnapshot {
  std::string url;
  std::vector<DiffEntry> items;
};

struct DiffOutput {
  std::string text;
  size_t est_tokens = 0;
  bool truncated = false;
  bool full_snapshot_fallback = false;
  size_t added = 0;
  size_t removed = 0;
  size_t changed = 0;
};

class DiffEngine {
 public:
  static DiffSnapshot capture_snapshot(const AgentDocument& doc);
  static DiffOutput compute(const DiffSnapshot& prev,
                            const AgentDocument& curr,
                            int max_tokens = 2000);
  static DiffOutput compute(const AgentDocument& prev,
                            const AgentDocument& curr,
                            int max_tokens = 2000);
};

}  // namespace aib
