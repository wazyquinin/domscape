# `DOMScape` (`domscape`) MCP Server Setup

Portable stdio MCP configuration for `domscape mcp`.

## Capabilities
- **Transport:** NDJSON over `stdio` (JSON-RPC 2.0) — plus optional native CDP server via `domscape cdp --port 9222 [--host 127.0.0.1]`
- **Protocol versions:** `2024-11-05`, `2025-03-26`, `2025-06-18`, `2025-11-25`
- **Idle RAM:** `~6.5 MB` RSS (`0 MB` Chrome/GPU)
- **8 MCP tools:** `browser_open`, `browser_snapshot`, `browser_act`, `browser_extract`, `browser_tabs`, `browser_eval`, `browser_screenshot`, `browser_task`
- **5 MCP prompts:** `domscape_system`, `deep_research`, `extract_structured`, `safe_form_submit`, `monitor_changes`

Use `domscape mcp --agent-only` to expose just `browser_task` with no built-in prompts. The [native task protocol](../README.md#native-agent-tasks) covers targets, verification, replay and host permissions.

## Client Configuration

These examples need `domscape` on your `PATH`. `bash packaging/install.sh` puts it in `~/.local/bin`. If your client can't find it, use the full path to the binary.

### Antigravity
Install or copy the bundled plugin from `../plugin/` into `~/.gemini/config/plugins/domscape/` (via `../plugin/install.sh`), **or** merge [`mcp_config.json`](./mcp_config.json) into `~/.gemini/config/mcp_config.json`.

### Claude Code
```bash
claude mcp add domscape -- domscape mcp
```

### Claude Desktop / Cursor / Windsurf
Copy the contents of [`mcp_config.json`](./mcp_config.json) into your client's `mcpServers` config file.

### OpenAI Codex (`~/.codex/config.toml`)
```toml
[mcp_servers.domscape]
command = "domscape"
args = ["mcp"]
```

## Optional Server Flags (add to `args`)
| Flag | Purpose |
| :--- | :--- |
| `--session FILE` | Preload saved cookies/`localStorage` (`domscape login --save-session FILE`; inspect via `domscape session inspect FILE`) |
| `--auth-profile FILE` | Load per-origin (incl. `*.host`/`.host`) `${ENV_VAR}` auth headers; validate via `domscape auth check FILE` |
| `--ocr-model FILE` | Optional compact `DSOCR01` `int8` CRNN+CTC neural OCR weights (`DOMSCAPE_OCR_MODEL`, `0 B` idle RAM when unset) |
| `--bytecode-cache-dir DIR` | Persistent `.qbc` QuickJS-ng script + ES module bytecode disk cache (`DSBC02\0\0`) |
| `--strict-security` | Enable opt-in auto read-only locking on `high`/`critical` prompt injection |
| `--block-pii` | Opt-in PII egress guard (Luhn-validated credit cards & US SSNs) |
| `--dlp-secret VAL` | Custom secret literal blocked raw/URL-encoded/Base64 outbound (repeatable) |
| `--dlp-pattern REGEX` | Custom POSIX regex blocked on outbound requests (repeatable) |
| `--read-only` | Block POST/PUT/DELETE/PATCH and non-GET form submissions |
| `--allow-domain HOST` | Restrict navigations/fetches to approved hostnames (repeatable) |
| `--proxy URL` | Route HTTP/HTTPS/SOCKS5 traffic through a proxy |
| `--no-proxy LIST` | Comma-separated proxy bypass list |
| `--allow-localhost` | Permit `127.0.0.1`/`localhost` (local dev/testing only) |
| `--max-tokens N` | Default snapshot/extract token budget (default: `2000`) |
| `--gpu auto\|amd\|nvidia\|intel\|cpu\|native` | Default screenshot backend (`native` = 0 MB Chrome wireframe + Set-of-Marks PNG) |

## Built-in MCP Prompts (`prompts/list` & `prompts/get`)
- `domscape_system` (`mode`: `general` | `research` | `strict`)
- `deep_research` (`topic`, optional `urls_file`, `output_path`, `max_sources`)
- `extract_structured` (`url`, `fields`, optional `follow_next`)
- `safe_form_submit` (`url`, `goal`, optional `read_only`)
- `monitor_changes` (`url`, optional `cache_dir`)

For frameworks without MCP Prompts UI support, copy [`../prompts/system-prompt.md`](../prompts/system-prompt.md) directly into the agent's system prompt.

## Known Limitations & Fallback Policy
`DOMScape` v6 includes cross-platform `epoll`/`kqueue`/`poll`, QuickJS-ng `-O2` + Turbo `-O2` WebAssembly 1.0 (`0xFC` + 128-bit SIMD `0xFD`, `64 MiB`, `50M` fuel), `WeakRef`, persistent atomic `.qbc` script + ES module bytecode disk cache (`DSBC02\0\0`), zlib `CompressionStream`/`DecompressionStream`, sandboxed pseudo-`Worker` (`Blob` URLs, max `4`/tab), Mega-App DOM APIs (`PointerEvent`/`WheelEvent`/`CompositionEvent`, `setPointerCapture`, `execCommand`, `el.animate().finished`, `CSSStyleSheet`/`adoptedStyleSheets`, `PerformanceObserver`, `navigator.locks`, bounded 4 MB OPFS, `Selection`/`Range`/`Intl`/clipboard/`DOMMatrix`/`DOMRect`/`URLPattern`/`ResizeObserver`/`getComputedStyle` Proxy), Software Rasterizer + pure-C++ **GLSL ES 1.00/3.00 bytecode shader VM** (`gpu="native"` `struct` declarations/field access, recursive user-function register-frame save/restore, `dFdx`/`dFdy`/`fwidth`, offscreen `Framebuffer` render-to-texture, near-plane `w >= 1e-5` triangle/line clipping, textures incl. `GL_MIRRORED_REPEAT`, varyings, blending, culling, scissor, `colorMask`/`depthMask`, `LINES`/`POINTS`, `discard`, CSS radial/linear gradients, rounded-rects, soft+hard box-shadows, border opacity, inline `<svg>`, `<img data:...>`, progressive JPEG `SOF2`, GIF LZW, premultiplied area-averaged downsampling, Set-of-Marks `@eN` PNG), pure-C++ **WebFont engine** (TTF/OTF `CFF `/`CFF2`/WOFF1/WOFF2 Brotli + Variable Fonts `fvar`/`avar`/`gvar`/`vstore`/`blend`, transformed `glyf`/`hmtx` `flags != 0` omitted LSBs, composite glyphs, `overlapSimpleBitmap`, 4× AA scanline rasterizer, `FontFace`/`document.fonts`, and anonymous-CORS policy/SSRF/DLP-checked `http(s)` `@font-face` fetching on `gpu="native"` — skipped in `--fast`/bulk mode), live RFC 6455 WebSocket/SSE/BroadcastChannel, OpenSSL `crypto.subtle`, IndexedDB, Streams, zero-pixel CSS `LayoutEngine`, native `ServiceWorkerManager` proxy, session-scoped `WebRtcRegistry`, native CDP server (`domscape cdp --port 9222`), 22 official API bridges (13 public incl. Google Docs/Sheets export, GitHub Issues/PRs, X oEmbed, plus 9 sanctioned `AuthProfile` REST/OAuth/GraphQL bridges: Figma, Notion, Linear, Google Docs v1, Sheets v4, Drive v3, Gmail read-only v1 GET, X API v2, Reddit OAuth + `domscape auth check`) + feed/`llms-full.txt` discovery, pure-C++ multi-page PDF + 3-tier `NativeOcr` v3 + optional on-demand `int8` CRNN+CTC neural OCR (`--ocr-model` / `DOMSCAPE_OCR_MODEL`, `0 B` idle RAM; optional `DOMSCAPE_OCR_CMD`/`tesseract`), pure-C++ `AvDecoder` v3 (MP4/WebM/MP3/OGG/extended WAV/native FLAC incl. LPC/HLS/DASH + fMP4 `wvtt`/`stpp` comments+entities + WebM chapters + DRM metadata inspection without decryption) + Web Audio Pseudo-DSP (DFT), honest `requestMediaKeySystemAccess` `NotSupportedError`, RFC 9110 `Retry-After`, `domscape session inspect`, Fort Knox v2, and adaptive `--hybrid` bulk research (`1..1024` `RLIMIT_NOFILE`-safe concurrency, `capture_markdown` up to `10,000` pages / `200 MB`, `4,096`-entry atomic LRU `PageCache`). Remaining honest boundaries:
- **Photorealistic visuals & extreme V8-JIT mega-apps:** Photorealistic pixels and full V8-JIT parity for massive client-only mega-apps (Figma, Google Docs/Sheets, Gmail, Notion, Linear, X's JS app) still offer opt-in Chromium `VisualSession`.
- **Dense natural cursive handwriting OCR & DRM decryption:** Dense natural cursive handwriting requires a user-supplied `DSOCR01` `int8` CRNN+CTC model (`--ocr-model` / `DOMSCAPE_OCR_MODEL`) or external `tesseract`+`pdftoppm` / `DOMSCAPE_OCR_CMD`; DRM-encrypted media samples are never decrypted.
- **No WAF/CAPTCHA/login bypass:** Turnstile, DataDome, Akamai, PerimeterX, hCaptcha, reCAPTCHA, Reddit `js_challenge`, and SSO/OAuth gates are identified (DOM-attribute 2-pass `gate_vendor`, `retry_after_sec`, `llms_txt_url`, `official_api_hint`, `handoff_hint`) and never bypassed.
- **Concurrency ceilings:** Bulk `--fast`/`--hybrid` `1..1024` (bounded by `RLIMIT_NOFILE / 2`), `capture_markdown` `1..32` / `10,000` pages / `200 MB`, pseudo-`Worker` max `4`/tab, Chromium `VisualSession` max `2`.

**Fallback policy:** Agents should stop and **ask the user before any fallback** (such as spawning opt-in Chromium `VisualSession` at ~`150–400 MB` RAM, asking the user to run `domscape login [--via-cloudflared]`, switching to an official API/alternate source, lowering `--max-per-host`, or skipping).
