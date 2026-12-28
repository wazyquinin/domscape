#pragma once

#include <string>
#include <string_view>

namespace aib {

struct PdfExtractResult {
  bool ok = false;
  std::string title;
  std::string author;
  int page_count = 0;
  bool is_scanned = false;
  bool ocr_used = false;
  bool ocr_available = false;
  std::string extraction_stage;  // "native_cpp", "pdftotext", "ocr"
  std::string text;
  std::string markdown;
  std::string error;
};

// Zero-bloat 3-stage PDF-to-Markdown/Text extractor:
// - Stage 1: pure C++ parser with xref table & /Type /XRef stream support (PNG predictor),
//   /Type /ObjStm unpacking, /Pages -> /Kids -> /Contents tree traversal (Page 1..N order),
//   zlib /FlateDecode, /ASCIIHexDecode, /ASCII85Decode, /ToUnicode bfchar/bfrange (incl. array),
//   Info dict /Title & /Author, and per-font BT..ET text extraction.
// - Stage 2: anonymous-pipe `pdftotext -layout - -` fallback ONLY when Stage 1 yields
//   sparse/unreadable text (e.g. exotic CID/CMap fonts), capped at 2 MB / 3 s.
// - Stage 3: bounded OCR hook (DOMSCAPE_OCR_CMD or pdftoppm+tesseract via safe fork/execvp,
//   no shell, capped at 10 pages / 10 s) when scanned/image-only PDF is detected.
class PdfExtractor {
 public:
  static bool is_pdf(std::string_view content_type, std::string_view body);
  static PdfExtractResult extract(std::string_view raw_pdf,
                                  int max_tokens = 0,
                                  std::string_view source_url = {});
};

}  // namespace aib
