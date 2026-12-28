#include "net/decompression.hpp"

#include <brotli/decode.h>
#include <zlib.h>
#include <zstd.h>

#include <algorithm>
#include <cctype>
#include <vector>

namespace aib {

namespace {

std::string to_lower_trim(std::string_view s) {
  while (!s.empty() && std::isspace(static_cast<unsigned char>(s.front()))) s.remove_prefix(1);
  while (!s.empty() && std::isspace(static_cast<unsigned char>(s.back()))) s.remove_suffix(1);
  std::string out(s);
  std::transform(out.begin(), out.end(), out.begin(),
                 [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
  return out;
}

DecompressResult decompress_zlib(std::string_view input, size_t max_output_bytes, int window_bits) {
  DecompressResult res;
  z_stream zs{};
  zs.next_in = reinterpret_cast<Bytef*>(const_cast<char*>(input.data()));
  zs.avail_in = static_cast<uInt>(input.size());

  if (inflateInit2(&zs, window_bits) != Z_OK) {
    return {false, {}, "inflateInit2 failed"};
  }

  std::string out;
  char buf[16384];
  int ret = Z_OK;
  do {
    zs.next_out = reinterpret_cast<Bytef*>(buf);
    zs.avail_out = sizeof(buf);
    ret = inflate(&zs, 0);
    size_t produced = sizeof(buf) - zs.avail_out;
    if (out.size() + produced > max_output_bytes) {
      inflateEnd(&zs);
      return {false, {}, "decompressed body exceeds size limit"};
    }
    if (produced > 0) out.append(buf, produced);
  } while (ret == Z_OK);

  inflateEnd(&zs);
  if (ret != Z_STREAM_END) {
    return {false, {}, "zlib inflate error: " + std::to_string(ret)};
  }
  res.data = std::move(out);
  return res;
}

DecompressResult decompress_brotli(std::string_view input, size_t max_output_bytes) {
  BrotliDecoderState* state = BrotliDecoderCreateInstance(nullptr, nullptr, nullptr);
  if (!state) return {false, {}, "BrotliDecoderCreateInstance failed"};

  const uint8_t* next_in = reinterpret_cast<const uint8_t*>(input.data());
  size_t avail_in = input.size();
  std::string out;
  uint8_t buf[16384];
  BrotliDecoderResult ret = BROTLI_DECODER_RESULT_NEEDS_MORE_OUTPUT;

  while (ret == BROTLI_DECODER_RESULT_NEEDS_MORE_OUTPUT) {
    uint8_t* next_out = buf;
    size_t avail_out = sizeof(buf);
    ret = BrotliDecoderDecompressStream(state, &avail_in, &next_in, &avail_out, &next_out, nullptr);
    size_t produced = sizeof(buf) - avail_out;
    if (out.size() + produced > max_output_bytes) {
      BrotliDecoderDestroyInstance(state);
      return {false, {}, "brotli body exceeds size limit"};
    }
    if (produced > 0) out.append(reinterpret_cast<const char*>(buf), produced);
  }

  BrotliDecoderDestroyInstance(state);
  if (ret != BROTLI_DECODER_RESULT_SUCCESS) {
    return {false, {}, "brotli decode failed"};
  }
  return {true, std::move(out), ""};
}

DecompressResult decompress_zstd(std::string_view input, size_t max_output_bytes) {
  ZSTD_DStream* ds = ZSTD_createDStream();
  if (!ds) return {false, {}, "ZSTD_createDStream failed"};
  size_t init = ZSTD_initDStream(ds);
  if (ZSTD_isError(init)) {
    ZSTD_freeDStream(ds);
    return {false, {}, ZSTD_getErrorName(init)};
  }

  ZSTD_inBuffer in_buf{input.data(), input.size(), 0};
  std::string out;
  std::vector<char> chunk(std::max<size_t>(ZSTD_DStreamOutSize(), 16384));

  while (in_buf.pos < in_buf.size) {
    ZSTD_outBuffer out_buf{chunk.data(), chunk.size(), 0};
    size_t ret = ZSTD_decompressStream(ds, &out_buf, &in_buf);
    if (ZSTD_isError(ret)) {
      ZSTD_freeDStream(ds);
      return {false, {}, std::string("zstd decode failed: ") + ZSTD_getErrorName(ret)};
    }
    if (out.size() + out_buf.pos > max_output_bytes) {
      ZSTD_freeDStream(ds);
      return {false, {}, "zstd body exceeds size limit"};
    }
    if (out_buf.pos > 0) out.append(chunk.data(), out_buf.pos);
  }

  ZSTD_freeDStream(ds);
  return {true, std::move(out), ""};
}

}  // namespace

DecompressResult decompress_body(std::string_view content_encoding,
                                 std::string_view input,
                                 size_t max_output_bytes) {
  if (content_encoding.empty() || input.empty()) {
    if (input.size() > max_output_bytes) {
      return {false, {}, "body exceeds size limit"};
    }
    return {true, std::string(input), ""};
  }

  // Split comma-separated encodings and apply in reverse order
  std::vector<std::string> encodings;
  size_t start = 0;
  while (start < content_encoding.size()) {
    size_t comma = content_encoding.find(',', start);
    std::string_view tok = comma == std::string_view::npos
                               ? content_encoding.substr(start)
                               : content_encoding.substr(start, comma - start);
    std::string enc = to_lower_trim(tok);
    if (!enc.empty() && enc != "identity") {
      encodings.push_back(std::move(enc));
    }
    if (comma == std::string_view::npos) break;
    start = comma + 1;
  }

  if (encodings.empty()) {
    if (input.size() > max_output_bytes) {
      return {false, {}, "body exceeds size limit"};
    }
    return {true, std::string(input), ""};
  }

  std::string current(input);
  for (auto it = encodings.rbegin(); it != encodings.rend(); ++it) {
    const std::string& enc = *it;
    DecompressResult r;
    if (enc == "gzip" || enc == "x-gzip") {
      r = decompress_zlib(current, max_output_bytes, 16 + MAX_WBITS);
    } else if (enc == "deflate") {
      r = decompress_zlib(current, max_output_bytes, MAX_WBITS);
      if (!r.ok) {
        r = decompress_zlib(current, max_output_bytes, -MAX_WBITS);
      }
    } else if (enc == "br") {
      r = decompress_brotli(current, max_output_bytes);
    } else if (enc == "zstd") {
      r = decompress_zstd(current, max_output_bytes);
    } else {
      return {false, {}, "unsupported content-encoding: " + enc};
    }
    if (!r.ok) return r;
    current = std::move(r.data);
  }

  return {true, std::move(current), ""};
}

}  // namespace aib
