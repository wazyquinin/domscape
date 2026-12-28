# `DOMScape` (`domscape`) CLI Reference

Binary: `domscape`. If `domscape` is not on `PATH`, use the `command` path from the installed `mcp_config.json`.

Common flags: `--allow-localhost`, `--session FILE`, `--auth-profile FILE`, `--ocr-model FILE`, `--bytecode-cache-dir DIR`, `--max-tokens N`, `--js-timeout MS`, `--settle-timeout MS`, `--gpu auto|amd|nvidia|intel|cpu|native`, `--no-som`, `--proxy URL`, `--no-proxy LIST`, `--read-only`, `--strict-security`, `--no-quarantine`, `--no-dlp`, `--block-pii`, `--dlp-secret VAL`, `--dlp-pattern REGEX`, `--allow-domain HOST`, `--cache-dir DIR`.

Note: `--out`, `--output`, and `-o` are accepted interchangeably across `screenshot`, `capture`, `research`, `open`, `extract`, and `login`.

## Single-Page & Extraction
```bash
domscape cli open https://example.com --mode interactive
domscape cli extract https://example.com --format markdown --output page.md
domscape cli extract https://example.com/spec.pdf --format markdown
domscape cli extract https://www.youtube.com/watch?v=VIDEO_ID --format transcript --lang en
domscape cli extract https://example.com/form --format forms --json
domscape cli extract https://app.example.com --format apis --json
domscape cli extract https://shop.example.com/catalog --format schema --follow-next 3 \
  --schema '{"$items":".card","fields":{"name":{"selector":".name"},"price":{"selector":".price","type":"price"}}}'
```

## Bulk Research, Corpus RAG, Watch & Capture
```bash
domscape cli research --urls-file urls.txt --fast --concurrency 64 --max-per-host 4 \
  --output results.jsonl --query "topic" --top-k 10 --dedup-content --snippet-only --respect-robots --resume
domscape cli research --urls-file urls.txt --hybrid --concurrency 16 --bytecode-cache-dir ~/.cache/domscape-qbc --output results.jsonl
domscape cli query --corpus results.jsonl --query "sub-question" --top-k 5
domscape cli watch https://example.com/releases --cache-dir ~/.cache/domscape-watch
domscape cli capture https://docs.example.com --output site.md --max-pages 50 --max-depth 3 --respect-robots
```

Note: `--fast` / bulk research skips external `@font-face` HTTP fetches; `gpu="native"` fetches anonymous-CORS policy/SSRF/DLP-checked `@font-face` TTF/OTF (`CFF `/`CFF2`)/WOFF1/WOFF2 + Variable Fonts lazily when rendering PNGs. `--ocr-model FILE` (or `DOMSCAPE_OCR_MODEL`) optionally loads compact `DSOCR01` `int8` CRNN+CTC neural OCR weights on demand (`0 B` idle RAM when unset).

## Login, Auth Check, GPU & Benchmarks
```bash
domscape login https://app.example.com --via-cloudflared --save-session "$HOME/.local/state/domscape/app.json"
domscape session inspect "$HOME/.local/state/domscape/app.json" [--json]
domscape auth check auth_profile.json [--json]
domscape gpu
domscape cli screenshot https://example.com --output som.png --gpu native [--no-som]
domscape cli screenshot https://example.com --output shot.png --gpu nvidia --full-page
domscape bench --bulk 10000 --concurrency 64
```
