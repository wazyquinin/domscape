#pragma once

#include "core/json.hpp"

#include <functional>
#include <map>
#include <mutex>
#include <string>

namespace aib {

class BrowserEngine;
class AiTab;

struct AgentApproval {
  std::string origin;
  std::string action;
  std::string key;
  std::string label;
  std::string destination;
};

struct AgentOptions {
  // No task can supply a grant or filesystem path. The embedding application owns both.
  std::function<bool(const AgentApproval&)> approve;
  std::string memory_dir;
};

// One runtime per client. BrowserEngine owns the underlying tabs and must outlive this object.
class AgentRuntime {
 public:
  explicit AgentRuntime(BrowserEngine& engine, AgentOptions options = {});
  Json run(const Json& task);
  static Json tool_schema();

 private:
  struct Page;
  Page observe(const std::string& tab_id, const std::string& session_id) const;
  Json execute(const Json& task, int budget);
  bool save(const std::string& id, const Json& recipe);
  Json load(const std::string& id) const;

  BrowserEngine& engine_;
  AgentOptions options_;
  std::map<std::string, Json> memory_;
  std::mutex mu_;
};

}  // namespace aib
