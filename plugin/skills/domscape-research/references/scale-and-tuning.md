# Scale & Concurrency Tuning (`DOMScape`)

## Built-in Limits
| Mode | Parallel In-Flight | Per-Host Cap | Total Scale / Cap | Typical Peak RSS |
| :--- | :---: | :---: | :--- | :---: |
| Bulk `--fast` / `--hybrid` (`async_epoll` + HTTP/2 mux) | `1..1024` (`RLIMIT_NOFILE / 2`; auto `64` for `> 50` URLs or `--urls-file`) | `1..64` (default `4`) | 4,096 URLs per fast batch or 256 per hybrid batch | Fast loopback benchmark at concurrency 64 used 17.2 MiB for 10k URLs and 166.9 MiB for 1M |
| Threaded JS / interactive (`js_mode=auto\|always`) | `1..32` workers | `1..64` (default `4`) | `keep_tabs` capped at `32` | `~0.4 MB`/mixed tab |
| `capture_markdown` (same-origin crawl) | `1..32` (default `4`) | Same origin | Up to `10,000` pages (`max_depth` `0..10`), default `20 MB` / max `200 MB` `max_bytes` | `~15–25 MB` |
| `VisualSession` (Chromium WebGL/Canvas) | Hard cap `2` | — | Auto-idle teardown (`idle_timeout_ms=300000`) | `150–400 MB` active, `0 MB` idle |

## Presets
- **Polite live-internet research (many domains):** `--fast --concurrency 64 --max-per-host 2 --respect-robots --dedup-content --output results.jsonl --resume`
- **Maximum single-process multi-host sweep:** `--fast --concurrency 256 --max-per-host 4 --timeout-ms 6000 --dedup-content --output results.jsonl --resume` (scales up to `1024` when `ulimit -n >= 2048`)
- **Single-domain docs capture:** `cli capture <url> --output docs.md --path-prefix /docs/ --concurrency 4 --max-pages 200 --respect-robots`
- **Pipe from stdin (no URL file):** `printf '%s\n' https://a.com https://b.com | domscape cli research --urls-file - --fast --output results.jsonl`
- **Sharded multi-process (> 1,024 sockets):** Split `urls.txt` across 4–8 processes writing separate `.jsonl` shards.

## Real-World Bottlenecks
- Remote rate limits (`429`/`503` — `async_epoll` honors RFC 9110 `Retry-After` and automatically backs off per host), WAF/bot walls (honestly reported as `access:blocked`), and OS file descriptors (`ulimit -n`).
- Use 22 `official_api_adapter` bridges transparently (13 public incl. `npmjs.com`, `crates.io`, `stackoverflow.com`, Google Docs/Sheets export, X oEmbed, plus 9 sanctioned `AuthProfile` REST/OAuth/GraphQL bridges) at `0 MB` Chrome.
