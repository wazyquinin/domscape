#include "mcp/jsonrpc.hpp"

namespace aib {

bool NdjsonTransport::read_message(Json* msg_out, bool* eof_out) {
  if (eof_out) *eof_out = false;
  std::string line;
  while (std::getline(in_, line)) {
    if (!line.empty() && line.back() == '\r') line.pop_back();
    if (line.empty()) continue;
    if (auto parsed = Json::parse(line)) {
      *msg_out = std::move(*parsed);
      return true;
    }
    send_message(make_error(nullptr, -32700, "Parse error"));
  }
  if (eof_out) *eof_out = true;
  return false;
}

void NdjsonTransport::send_message(const Json& msg) {
  std::lock_guard<std::mutex> lk(write_mu_);
  out_ << msg.dump() << '\n';
  out_.flush();
}

Json NdjsonTransport::make_result(const Json& id, const Json& result) {
  return Json::object({
      {"jsonrpc", "2.0"},
      {"id", id},
      {"result", result},
  });
}

Json NdjsonTransport::make_error(const Json& id, int code, const std::string& message) {
  return Json::object({
      {"jsonrpc", "2.0"},
      {"id", id},
      {"error", Json::object({{"code", code}, {"message", message}})},
  });
}

}  // namespace aib
