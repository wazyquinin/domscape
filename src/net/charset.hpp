#pragma once

#include "net/http_client.hpp"

namespace aib {

// The engine and the MCP output are UTF-8. Returns `in` unchanged unless it is a text document in
// another encoding, in which case `storage` receives a converted copy.
const HttpResponse& as_utf8_document(const HttpResponse& in, HttpResponse& storage);

}  // namespace aib
