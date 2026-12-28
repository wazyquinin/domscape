#pragma once

#include "core/json.hpp"

#include <iostream>
#include <mutex>
#include <string>

namespace aib {

class NdjsonTransport {
 public:
  NdjsonTransport(std::istream& in = std::cin, std::ostream& out = std::cout)
      : in_(in), out_(out) {}

  bool read_message(Json* msg_out, bool* eof_out);
  void send_message(const Json& msg);

  static Json make_result(const Json& id, const Json& result);
  static Json make_error(const Json& id, int code, const std::string& message);

 private:
  std::istream& in_;
  std::ostream& out_;
  std::mutex write_mu_;
};

}  // namespace aib
