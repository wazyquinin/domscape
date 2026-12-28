#pragma once

#include <cstddef>
#include <string>
#include <string_view>

namespace aib {

struct DecompressResult {
  bool ok = true;
  std::string data;
  std::string error;
};

// Supports identity, gzip, deflate, br, zstd (and comma-separated chains in reverse order).
DecompressResult decompress_body(std::string_view content_encoding,
                                 std::string_view input,
                                 size_t max_output_bytes);

}  // namespace aib
