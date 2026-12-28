#pragma once

#include "agent/agent_runtime.hpp"
#include "core/json.hpp"
#include "engine/browser_engine.hpp"
#include "mcp/jsonrpc.hpp"

namespace aib {

class McpServer {
 public:
  explicit McpServer(BrowserEngine& engine, AgentOptions options = {}, bool agent_only = false);

  int run();
  Json handle_request(const Json& req);
  static Json tools_list_payload();
  static Json prompts_list_payload();

 private:
  std::string lane_of(const Json& params) const;
  Json handle_tool_call(const Json& params);
  Json handle_prompt_get(const Json& id, const Json& params);
  static Json tool_text_response(const std::string& text,
                                 const Json& meta = Json::object(),
                                 bool is_error = false);
  static Json tool_image_response(const std::string& summary_text,
                                  const std::string& base64_data,
                                  const std::string& mime_type,
                                  const Json& meta = Json::object());

  BrowserEngine& engine_;
  AgentRuntime agent_;
  bool agent_only_;
  NdjsonTransport transport_;
};

}  // namespace aib
