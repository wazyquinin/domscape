#include "cdp/cdp_server.hpp"
#include "net/socket_utils.hpp"
#include "core/auth_profile.hpp"
#include "core/memory.hpp"
#include "core/types.hpp"
#include "engine/browser_engine.hpp"
#include "mcp/mcp_server.hpp"
#include "visual/gpu_manager.hpp"

#include <algorithm>
#include <arpa/inet.h>
#include <atomic>
#include <csignal>
#include <charconv>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <fstream>
#include <iostream>
#include <netinet/in.h>
#include <poll.h>
#include <set>
#include <string>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/resource.h>
#include <thread>
#include <unistd.h>

namespace {

aib::CdpServer* g_active_cdp_server = nullptr;

void cdp_signal_handler(int) {
  if (g_active_cdp_server) g_active_cdp_server->stop();
}

bool common_flag_takes_value(std::string_view a) {
  return a == "--max-tabs" || a == "--max-session-tabs" || a == "--max-sessions" || a == "--max-rss-mb" ||
         a == "--max-index-entries" || a == "--hybrid-buffer-mb" ||
         a == "--max-tokens" || a == "--js-timeout" || a == "--settle-timeout" ||
         a == "--gpu" || a == "--session" || a == "--load-session" || a == "--proxy" ||
         a == "--no-proxy" || a == "--cache-dir" || a == "--bytecode-cache-dir" ||
         a == "--allow-domain" || a == "--dlp-secret" || a == "--dlp-pattern" ||
         a == "--ocr-model" || a == "--auth-profile" || a == "--output-dir";
}

aib::BrowserConfig parse_common_flags(int argc, char** argv, int start_idx) {
  aib::BrowserConfig cfg;
  if (const char* env = std::getenv("DOMSCAPE_ALLOW_LOCALHOST")) {
    if (std::string(env) == "1" || std::string(env) == "true") {
      cfg.allow_localhost = true;
    }
  }
  if (const char* gpu_env = std::getenv("DOMSCAPE_GPU")) {
    if (*gpu_env) cfg.default_gpu = aib::parse_gpu_preference(gpu_env);
  }
  if (const char* sess_env = std::getenv("DOMSCAPE_SESSION_FILE")) {
    if (*sess_env) cfg.session_file = sess_env;
  }
  if (const char* ocr_model_env = std::getenv("DOMSCAPE_OCR_MODEL")) {
    if (*ocr_model_env) cfg.ocr_model_path = ocr_model_env;
  }
  for (int i = start_idx; i < argc; ++i) {
    std::string a = argv[i];
    if (a == "--agent-memory" || a == "--agent-grant") {
      if (++i >= argc || !*argv[i] || std::string_view(argv[i]).starts_with("--"))
        throw std::invalid_argument("missing value for " + a);
    } else if (a == "--max-tabs" || a == "--max-session-tabs" || a == "--max-sessions" || a == "--max-rss-mb" ||
        a == "--max-index-entries" || a == "--hybrid-buffer-mb") {
      size_t limit = 0;
      std::string_view v = i + 1 < argc ? argv[++i] : "";
      auto [end, ec] = std::from_chars(v.data(), v.data() + v.size(), limit);
      if (ec != std::errc{} || end != v.data() + v.size() || !limit || limit > 1000000000)
        throw std::invalid_argument("invalid limit for " + a);
      if (a == "--max-tabs") cfg.max_tabs = limit;
      if (a == "--max-session-tabs") cfg.max_session_tabs = limit;
      if (a == "--max-sessions") cfg.max_sessions = limit;
      if (a == "--max-rss-mb") cfg.max_rss_mb = limit;
      if (a == "--max-index-entries") cfg.max_index_entries = limit;
      if (a == "--hybrid-buffer-mb") cfg.hybrid_buffer_mb = limit;
    } else if (a == "--log-requests") {
      cfg.log_requests = true;
    } else if (a == "--allow-localhost") {
      cfg.allow_localhost = true;
    } else if (a == "--gpu" && i + 1 < argc) {
      cfg.default_gpu = aib::parse_gpu_preference(argv[++i]);
    } else if ((a == "--session" || a == "--load-session") && i + 1 < argc) {
      cfg.session_file = argv[++i];
    } else if (a == "--max-tokens" && i + 1 < argc) {
      cfg.default_max_tokens = std::atoi(argv[++i]);
    } else if (a == "--js-timeout" && i + 1 < argc) {
      cfg.js_timeout_ms = std::atoi(argv[++i]);
    } else if (a == "--settle-timeout" && i + 1 < argc) {
      cfg.settle_timeout_ms = std::atoi(argv[++i]);
    } else if (a == "--proxy" && i + 1 < argc) {
      cfg.proxy_url = argv[++i];
    } else if (a == "--no-proxy" && i + 1 < argc) {
      cfg.no_proxy = argv[++i];
    } else if (a == "--read-only") {
      cfg.read_only = true;
    } else if (a == "--no-quarantine") {
      cfg.quarantine_injections = false;
    } else if (a == "--no-dlp") {
      cfg.egress_dlp = false;
    } else if (a == "--block-pii") {
      cfg.block_pii = true;
    } else if (a == "--dlp-secret" && i + 1 < argc) {
      cfg.dlp_secrets.push_back(argv[++i]);
    } else if (a == "--dlp-pattern" && i + 1 < argc) {
      cfg.dlp_patterns.push_back(argv[++i]);
    } else if (a == "--strict-security") {
      cfg.quarantine_injections = true;
      cfg.auto_taint_read_only = true;
      cfg.egress_dlp = true;
    } else if (a == "--cache-dir" && i + 1 < argc) {
      cfg.cache_dir = argv[++i];
    } else if (a == "--bytecode-cache-dir" && i + 1 < argc) {
      cfg.bytecode_cache_dir = argv[++i];
    } else if (a == "--auth-profile" && i + 1 < argc) {
      cfg.auth_profile_path = argv[++i];
    } else if (a == "--output-dir" && i + 1 < argc) {
      cfg.output_dir = argv[++i];
    } else if (a == "--ocr-model" && i + 1 < argc) {
      cfg.ocr_model_path = argv[++i];
    } else if (a == "--allow-domain" && i + 1 < argc) {
      cfg.domain_allowlist.push_back(argv[++i]);
    }
  }
  return cfg;
}

constexpr const char* kCliUsage =
    "Usage:\n"
    "  domscape cli open <url> [--mode interactive|markdown|forms|outline|structured|social|transcript] [--js auto|always|never] [--allow-localhost]\n"
    "  domscape cli extract <url> [--format markdown|text|links|tables|forms|structured|social|transcript|outline|code|media|network|console] [--selector CSS] [--query Q] [--lang en] [--json] [--include-nav] [--out FILE] [--allow-localhost]\n"
    "  domscape cli capture <url> [--out FILE] [--max-pages N] [--max-depth N] [--path-prefix PREFIX] [--concurrency N] [--js auto|never|always] [--fast] [--timeout-ms MS] [--respect-robots] [--include-nav] [--include-images] [--no-sitemap] [--selector CSS] [--max-bytes N] [--allow-localhost]\n"
    "  domscape cli research [url1 url2 ...] [--urls-file FILE|-] [--out FILE] [--out-format jsonl|markdown] [--format social|markdown|structured|transcript|forms|text|links] [--js auto|never|always] [--fast] [--hybrid] [--cache-dir DIR] [--skip-external-styles] [--concurrency N] [--max-per-host N] [--timeout-ms MS] [--query Q] [--top-k N] [--per-url-tokens N] [--resume] [--no-dedup] [--dedup-content] [--snippet-only] [--respect-robots] [--lang en] [--allow-localhost]\n"
    "  domscape cli query --corpus FILE --query Q [--top-k N]\n"
    "  domscape cli watch <url> --cache-dir DIR [--allow-localhost]\n"
    "  domscape cli screenshot <url> [--out FILE] [--gpu auto|amd|nvidia|intel|cpu|native] [--no-som] [--width W] [--height H] [--scale S] [--full-page] [--selector CSS] [--format png|jpeg|webp] [--quality Q] [--wait-ms MS] [--wait-for-selector CSS] [--eval-js JS] [--allow-localhost]\n";

constexpr const char* kUsage =
    "Usage: domscape <command> [options]\n\n"
    "  mcp                      Serve MCP tools over stdin/stdout (the default)\n"
    "  agent [task.json|-]      Run one task and print its result as JSON\n"
    "  cli <action> <url>       Open, extract, capture, research or take a screenshot from the shell\n"
    "  cdp [--port N]           Serve Playwright, Puppeteer and chromedp on 127.0.0.1\n"
    "  login <url>              Sign in with a visible browser and save the session\n"
    "  session inspect <file>   Show what a saved session holds\n"
    "  auth check <file>        Check an API credentials profile\n"
    "  bench                    Run the built-in benchmark\n"
    "  gpu                      List GPUs for the optional Chromium screenshots\n\n"
    "Common options: [--allow-localhost] [--session FILE] [--bytecode-cache-dir DIR] [--auth-profile FILE]\n"
    "  [--ocr-model FILE] [--output-dir DIR] [--max-tokens N] [--gpu auto|amd|nvidia|intel|cpu|native]\n";

int run_cli(int argc, char** argv) {
  if (argc < 3) {
    std::cerr << kCliUsage;
    return 1;
  }
  std::string sub = argv[2];
  static const std::set<std::string_view> kActions = {
      "open", "extract", "capture", "save-md", "md", "research", "query", "watch", "screenshot"};
  if (!kActions.contains(sub)) {
    std::cerr << "Unknown action: " << sub << "\n" << kCliUsage;
    return 1;
  }
  auto cfg = parse_common_flags(argc, argv, 3);
  if (sub == "screenshot") {
    aib::ScreenshotOptions sopts;
    sopts.return_base64 = false;
    for (int i = 3; i < argc; ++i) {
      std::string a = argv[i];
      if ((a == "--out" || a == "--output" || a == "-o") && i + 1 < argc) sopts.output_path = argv[++i];
      else if (a == "--gpu" && i + 1 < argc) sopts.gpu = aib::parse_gpu_preference(argv[++i]);
      else if (a == "--width" && i + 1 < argc) sopts.width = std::atoi(argv[++i]);
      else if (a == "--height" && i + 1 < argc) sopts.height = std::atoi(argv[++i]);
      else if (a == "--scale" && i + 1 < argc) sopts.scale = std::atof(argv[++i]);
      else if (a == "--full-page") sopts.full_page = true;
      else if (a == "--no-som") sopts.som_overlay = false;
      else if (a == "--selector" && i + 1 < argc) sopts.selector = argv[++i];
      else if (a == "--format" && i + 1 < argc) sopts.format = argv[++i];
      else if (a == "--quality" && i + 1 < argc) sopts.quality = std::atoi(argv[++i]);
      else if (a == "--wait-ms" && i + 1 < argc) sopts.wait_ms = std::atoi(argv[++i]);
      else if (a == "--wait-for-selector" && i + 1 < argc) sopts.wait_for_selector = argv[++i];
      else if (a == "--eval-js" && i + 1 < argc) sopts.eval_js = argv[++i];
      else if (a == "--timeout-ms" && i + 1 < argc) sopts.timeout_ms = std::atoi(argv[++i]);
      else if (common_flag_takes_value(a)) ++i;
      else if (!a.starts_with("--") && sopts.url.empty()) sopts.url = a;
    }
    if (sopts.url.empty()) {
      std::cerr << "Error: missing URL\n";
      return 1;
    }
    if (sopts.output_path.empty()) {
      std::string ext = (sopts.format == "jpeg" || sopts.format == "jpg") ? "jpg"
                      : (sopts.format == "webp" ? "webp" : "png");
      sopts.output_path = "screenshot." + ext;
    }
    aib::BrowserEngine engine(cfg);
    if (!cfg.session_file.empty()) {
      std::string err;
      if (!engine.load_session_file("default", cfg.session_file, &err)) {
        std::cerr << "Error loading session: " << err << "\n";
        return 2;
      }
    }
    auto sr = engine.screenshot(sopts, std::nullopt, std::string("default"));
    if (!sr.ok) {
      std::cerr << "Error: " << sr.error << "\n";
      return 2;
    }
    std::cout << "saved=" << sr.saved_path
              << " bytes=" << sr.image_bytes
              << " size=" << sr.width << "x" << sr.height
              << " gpu=" << sr.gpu_selected << " (" << sr.gpu_device_name << ")"
              << " elapsed_ms=" << static_cast<int>(sr.elapsed_ms) << "\n";
    if (sr.webgl.available) {
      std::cout << "webgl=" << sr.webgl.version
                << " renderer=" << (sr.webgl.unmasked_renderer.empty() ? sr.webgl.renderer : sr.webgl.unmasked_renderer) << "\n";
    }
    if (!sr.eval_result.empty()) std::cout << "eval=" << sr.eval_result << "\n";
    return 0;
  }
  if (sub == "capture" || sub == "save-md" || sub == "md") {
    aib::CaptureMarkdownOptions copts;
    for (int i = 3; i < argc; ++i) {
      std::string a = argv[i];
      if ((a == "--out" || a == "--output" || a == "-o") && i + 1 < argc) copts.output_path = argv[++i];
      else if (a == "--max-pages" && i + 1 < argc) copts.max_pages = std::atoi(argv[++i]);
      else if (a == "--max-depth" && i + 1 < argc) copts.max_depth = std::atoi(argv[++i]);
      else if (a == "--path-prefix" && i + 1 < argc) copts.path_prefix = argv[++i];
      else if (a == "--concurrency" && i + 1 < argc) copts.concurrency = std::atoi(argv[++i]);
      else if ((a == "--js" || a == "--js-mode") && i + 1 < argc) copts.js_mode = aib::parse_js_mode(argv[++i]);
      else if (a == "--fast") copts.fast = true;
      else if (a == "--skip-external-styles") copts.skip_external_styles = true;
      else if (a == "--timeout-ms" && i + 1 < argc) copts.timeout_ms = std::atoi(argv[++i]);
      else if (a == "--respect-robots") copts.respect_robots = true;
      else if (a == "--include-nav") copts.include_nav = true;
      else if (a == "--include-images") copts.include_images = true;
      else if (a == "--no-sitemap") copts.use_sitemap = false;
      else if (a == "--selector" && i + 1 < argc) copts.selector = argv[++i];
      else if (a == "--max-bytes" && i + 1 < argc) copts.max_bytes = static_cast<size_t>(std::strtoull(argv[++i], nullptr, 10));
      else if (common_flag_takes_value(a)) ++i;
      else if (!a.starts_with("--") && copts.url.empty()) copts.url = a;
    }
    if (copts.url.empty()) {
      std::cerr << "Error: missing URL\n";
      return 1;
    }
    if (copts.output_path.empty()) {
      if (auto pu = aib::parse_url(copts.url); pu && !pu->host.empty()) {
        std::string safe = pu->host;
        for (char& c : safe) if (c == ':' || c == '/') c = '_';
        copts.output_path = safe + ".md";
      } else {
        copts.output_path = "website.md";
      }
    }
    aib::BrowserEngine engine(cfg);
    if (!cfg.session_file.empty()) {
      std::string err;
      if (!engine.load_session_file("cli", cfg.session_file, &err)) {
        std::cerr << "Error loading session: " << err << "\n";
        return 2;
      }
    }
    auto cr = engine.capture_website_markdown(copts, std::string("cli"));
    if (!cr.ok) {
      std::cerr << "Error: " << cr.error << "\n";
      return 2;
    }
    if (cr.css_not_checked) std::cerr << aib::kCssNotCheckedNotice << "\n";
    std::cout << "saved=" << cr.output_path
              << " pages=" << cr.pages_captured
              << " failed=" << cr.pages_failed
              << " links=" << cr.links_discovered
              << " bytes=" << cr.total_bytes
              << " est_tokens=" << cr.est_tokens
              << " elapsed_ms=" << static_cast<int>(cr.elapsed_ms) << "\n";
    return 0;
  }
  if (sub == "research") {
    aib::ResearchOptions ropts;
    bool format_explicit = false;
    for (int i = 3; i < argc; ++i) {
      std::string a = argv[i];
      if ((a == "--urls-file" || a == "-f") && i + 1 < argc) ropts.urls_file = argv[++i];
      else if ((a == "--out" || a == "--output" || a == "-o") && i + 1 < argc) ropts.output_path = argv[++i];
      else if ((a == "--out-format" || a == "--output-format") && i + 1 < argc) ropts.output_format = argv[++i];
      else if (a == "--format" && i + 1 < argc) {
        ropts.format = aib::parse_extract_format(argv[++i]);
        format_explicit = true;
      } else if ((a == "--js" || a == "--js-mode") && i + 1 < argc) {
        ropts.js_mode = aib::parse_js_mode(argv[++i]);
        ropts.js_mode_explicit = true;
      } else if (a == "--fast") ropts.fast = true;
      else if (a == "--hybrid") ropts.hybrid = true;
      else if (a == "--cache-dir" && i + 1 < argc) ropts.cache_dir = argv[++i];
      else if (a == "--skip-external-styles") ropts.skip_external_styles = true;
      else if (a == "--concurrency" && i + 1 < argc) {
        ropts.concurrency = std::atoi(argv[++i]);
        ropts.concurrency_explicit = true;
      } else if (a == "--max-per-host" && i + 1 < argc) ropts.max_per_host = std::atoi(argv[++i]);
      else if (a == "--timeout-ms" && i + 1 < argc) ropts.timeout_ms = std::atoi(argv[++i]);
      else if (a == "--query" && i + 1 < argc) ropts.query = argv[++i];
      else if (a == "--top-k" && i + 1 < argc) ropts.top_k = std::atoi(argv[++i]);
      else if (a == "--per-url-tokens" && i + 1 < argc) ropts.per_url_tokens = std::atoi(argv[++i]);
      else if (a == "--resume") ropts.resume = true;
      else if (a == "--no-dedup") ropts.deduplicate = false;
      else if (a == "--dedup-content") ropts.dedup_content = true;
      else if (a == "--snippet-only") ropts.snippet_only = true;
      else if (a == "--respect-robots") ropts.respect_robots = true;
      else if (a == "--lang" && i + 1 < argc) ropts.lang = argv[++i];
      else if (common_flag_takes_value(a)) ++i;
      else if (!a.starts_with("--")) ropts.urls.push_back(a);
    }
    if (!format_explicit) ropts.format = aib::ExtractFormat::Social;
    if (ropts.cache_dir.empty() && !cfg.cache_dir.empty()) ropts.cache_dir = cfg.cache_dir;
    ropts.max_tokens = cfg.default_max_tokens > 0 ? cfg.default_max_tokens : 4000;
    if (ropts.urls_file == "-") {
      struct stat input{}, output{};
      if (!ropts.output_path.empty() && fstat(STDIN_FILENO, &input) == 0 &&
          stat(ropts.output_path.c_str(), &output) == 0 && S_ISREG(input.st_mode) &&
          input.st_dev == output.st_dev && input.st_ino == output.st_ino) {
        std::cerr << "Error: stdin and output must refer to different files\n";
        return 2;
      }
      ropts.urls_stream = &std::cin;
      ropts.urls_file.clear();
    }
    if (ropts.urls.empty() && ropts.urls_file.empty() && !ropts.urls_stream) {
      std::cerr << "Error: missing URLs (pass positional URLs or --urls-file FILE|-)\n";
      return 1;
    }
    aib::BrowserEngine engine(cfg);
    if (!cfg.session_file.empty()) {
      std::string err;
      if (!engine.load_session_file("cli", cfg.session_file, &err)) {
        std::cerr << "Error loading session: " << err << "\n";
        return 2;
      }
    }
    auto rr = engine.research_with_options(ropts, std::string("cli"));
    if (!rr.ok && !rr.error.empty()) {
      std::cerr << "Error: " << rr.error << "\n";
    }
    std::cout << rr.combined_content << "\n";
    return rr.ok ? 0 : 2;
  }
  if (sub == "query") {
    std::string corpus_path;
    std::string query;
    int top_k = 5;
    int max_tokens = 1500;
    for (int i = 3; i < argc; ++i) {
      std::string a = argv[i];
      if ((a == "--corpus" || a == "-f") && i + 1 < argc) corpus_path = argv[++i];
      else if (a == "--query" && i + 1 < argc) query = argv[++i];
      else if (a == "--top-k" && i + 1 < argc) top_k = std::atoi(argv[++i]);
      else if (a == "--max-tokens" && i + 1 < argc) max_tokens = std::atoi(argv[++i]);
      else if (common_flag_takes_value(a)) ++i;
      else if (!a.starts_with("--") && query.empty()) query = a;
    }
    if (query.empty()) {
      std::cerr << "Usage: domscape cli query --corpus FILE --query Q [--top-k N]\n";
      return 1;
    }
    aib::BrowserEngine engine(cfg);
    aib::Json res = engine.query_corpus(query, corpus_path, top_k, max_tokens);
    if (!res.value_bool("ok", false)) {
      std::cerr << "Error: " << res.value_str("error") << "\n";
      return 2;
    }
    std::cout << res.value_str("formatted");
    return 0;
  }
  if (sub == "watch") {
    std::string url;
    std::string cdir = cfg.cache_dir;
    int max_tokens = 1500;
    for (int i = 3; i < argc; ++i) {
      std::string a = argv[i];
      if (a == "--cache-dir" && i + 1 < argc) cdir = argv[++i];
      else if (a == "--max-tokens" && i + 1 < argc) max_tokens = std::atoi(argv[++i]);
      else if (common_flag_takes_value(a)) ++i;
      else if (!a.starts_with("--") && url.empty()) url = a;
    }
    if (url.empty() || cdir.empty()) {
      std::cerr << "Usage: domscape cli watch <url> --cache-dir DIR [--allow-localhost]\n";
      return 1;
    }
    aib::BrowserEngine engine(cfg);
    if (!cfg.session_file.empty()) {
      std::string err;
      if (!engine.load_session_file("cli", cfg.session_file, &err)) {
        std::cerr << "Error loading session: " << err << "\n";
        return 2;
      }
    }
    aib::Json res = engine.monitor_diff(url, cdir, std::string("cli"), max_tokens);
    if (!res.value_bool("ok", false)) {
      std::cerr << "Error: " << res.value_str("error") << "\n";
      return 2;
    }
    std::cout << res.value_str("diff_text") << "\n";
    return 0;
  }
  aib::OpenOptions open_opts;
  aib::ExtractOptions ex_opts;
  std::vector<std::string> urls;
  for (int i = 3; i < argc; ++i) {
    std::string a = argv[i];
    if (a == "--mode" && i + 1 < argc) open_opts.mode = aib::parse_snapshot_mode(argv[++i]);
    else if ((a == "--out" || a == "--output" || a == "-o") && i + 1 < argc) ex_opts.output_path = argv[++i];
    else if (a == "--format" && i + 1 < argc) {
      ex_opts.format = aib::parse_extract_format(argv[++i]);
    } else if (a == "--schema" && i + 1 < argc) {
      ex_opts.schema_json = argv[++i];
    } else if (a == "--follow-next" && i + 1 < argc) {
      ex_opts.follow_next = std::atoi(argv[++i]);
    } else if ((a == "--js" || a == "--js-mode") && i + 1 < argc) {
      open_opts.js_mode = aib::parse_js_mode(argv[++i]);
    } else if (a == "--selector" && i + 1 < argc) ex_opts.selector = argv[++i];
    else if (a == "--query" && i + 1 < argc) ex_opts.query = argv[++i];
    else if (a == "--lang" && i + 1 < argc) {
      open_opts.lang = argv[++i];
      ex_opts.lang = open_opts.lang;
    } else if (a == "--json") {
      ex_opts.json_output = true;
    } else if (a == "--include-nav") {
      ex_opts.include_nav = true;
    } else if (common_flag_takes_value(a)) {
      ++i;
    } else if (!a.starts_with("--")) {
      urls.push_back(a);
    }
  }
  if (urls.empty()) {
    std::cerr << "Error: missing URL\n";
    return 1;
  }

  aib::BrowserEngine engine(cfg);
  if (!cfg.session_file.empty()) {
    std::string err;
    if (!engine.load_session_file("cli", cfg.session_file, &err)) {
      std::cerr << "Error loading session: " << err << "\n";
      return 2;
    }
  }

  open_opts.max_tokens = cfg.default_max_tokens;
  open_opts.skip_snapshot = sub == "extract";
  auto snap = engine.open_with_options(urls[0], "cli", std::nullopt, open_opts);
  if (!snap.ok) {
    std::cerr << "Error: " << snap.error << "\n";
    return 2;
  }
  if (snap.security_json.find("\"stylesheets_skipped\"") != std::string::npos) {
    std::cerr << "Warning: some stylesheets were skipped because they failed to load or passed the CSS limit. "
                 "Text hidden from people may appear in the output.\n";
  }
  if (snap.security_json.find("\"scripts_failed\"") != std::string::npos) {
    std::cerr << "Warning: this page's scripts failed and removed its text, so the version sent by the server is shown. "
                 "Buttons may not work.\n";
  }
  if (sub == "extract") {
    if (ex_opts.follow_next > 1) {
      aib::ActionRequest preq;
      preq.action = "paginate";
      preq.max_pages = ex_opts.follow_next;
      preq.paginate_format = aib::extract_format_to_string(ex_opts.format);
      preq.include_nav = ex_opts.include_nav;
      preq.schema_json = ex_opts.schema_json;
      preq.max_tokens = ex_opts.output_path.empty() ? cfg.default_max_tokens : 2000000;
      auto pr = engine.act(snap.tab_id, preq);
      if (!pr.ok) {
        std::cerr << "Error: " << pr.error << "\n";
        return 2;
      }
      if (!ex_opts.output_path.empty()) {
        std::ofstream ofs(ex_opts.output_path, std::ios::binary | std::ios::trunc);
        ofs.write(pr.diff.data(), static_cast<std::streamsize>(pr.diff.size()));
        std::cout << "saved=" << ex_opts.output_path << " bytes=" << pr.diff.size() << "\n";
      } else {
        std::cout << pr.diff << "\n";
      }
      return 0;
    }
    ex_opts.max_tokens = ex_opts.output_path.empty() ? cfg.default_max_tokens : 0;
    auto ex = engine.extract_with_options(snap.tab_id, ex_opts);
    if (!ex.ok) {
      std::cerr << "Error: " << ex.error << "\n";
      return 2;
    }
    if (!ex.saved_path.empty()) {
      std::cout << "saved=" << ex.saved_path
                << " bytes=" << ex.saved_bytes
                << " format=" << ex.format << "\n";
    } else {
      std::cout << ex.content << "\n";
    }
  } else {
    std::cout << snap.content << "\n";
  }
  return 0;
}

int run_bulk_bench(int bulk_n, int concurrency) {
  // Minimal in-process HTTP/1.1 keep-alive loopback server (zero Python GIL overhead)
  int lfd = aib::open_async_socket(AF_INET, SOCK_STREAM, 0);
  int one = 1;
  setsockopt(lfd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
  struct sockaddr_in addr{};
  addr.sin_family = AF_INET;
  addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  addr.sin_port = 0;
  if (::bind(lfd, reinterpret_cast<struct sockaddr*>(&addr), sizeof(addr)) != 0 ||
      ::listen(lfd, 128) != 0) {
    ::close(lfd);
    std::cerr << "Failed to bind loopback bench server\n";
    return 2;
  }
  socklen_t alen = sizeof(addr);
  getsockname(lfd, reinterpret_cast<struct sockaddr*>(&addr), &alen);
  uint16_t port = ntohs(addr.sin_port);

  std::string body(1500, ' ');
  body = "<!doctype html><html><head><title>Bench Article</title>"
         "<style>.noise{display:none}</style></head><body><main>"
         "<h1>High-Scale AI Agent Research Benchmark</h1>"
         "<p>Measuring native epoll HTTP/1.1 keep-alive, zero-DOM extraction, and constant RAM "
         "across thousands of web pages with minimal allocator overhead.</p>"
         "<p>" + std::string(1200, 'x') + "</p>"
         "<span class='noise'>hidden noise</span></main></body></html>";
  std::string resp = "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\n"
                     "Content-Length: " + std::to_string(body.size()) +
                     "\r\nConnection: keep-alive\r\n\r\n" + body;

  std::atomic<bool> stop{false};
  std::thread srv([&]() {
    std::vector<int> clients;
    while (!stop.load()) {
      std::vector<struct pollfd> pfds;
      pfds.push_back({lfd, POLLIN, 0});
      for (int cfd : clients) pfds.push_back({cfd, POLLIN, 0});
      int n = ::poll(pfds.data(), pfds.size(), 25);
      if (n <= 0) continue;
      std::vector<int> alive;
      alive.reserve(clients.size() + 8);
      if (pfds[0].revents & POLLIN) {
        while (true) {
#ifdef __linux__
          int cfd = ::accept4(lfd, nullptr, nullptr, SOCK_NONBLOCK | SOCK_CLOEXEC);
#else
          int cfd = ::accept(lfd, nullptr, nullptr);
          if (cfd >= 0) {
            int fl = ::fcntl(cfd, F_GETFL, 0);
            if (fl >= 0) ::fcntl(cfd, F_SETFL, fl | O_NONBLOCK);
            ::fcntl(cfd, F_SETFD, FD_CLOEXEC);
          }
#endif
          if (cfd < 0) break;
          alive.push_back(cfd);
        }
      }
      char rbuf[4096];
      for (size_t i = 1; i < pfds.size(); ++i) {
        if (!(pfds[i].revents & (POLLIN | POLLHUP | POLLERR))) continue;
        int cfd = pfds[i].fd;
        ssize_t r = ::recv(cfd, rbuf, sizeof(rbuf), 0);
        if (r <= 0) {
          ::close(cfd);
          pfds[i].fd = -1;
        } else {
          // Respond to each GET in the buffer
          size_t sent = 0;
          while (sent < resp.size()) {
            ssize_t w = ::send(cfd, resp.data() + sent, resp.size() - sent, MSG_NOSIGNAL);
            if (w <= 0) break;
            sent += static_cast<size_t>(w);
          }
        }
      }
      for (size_t i = 1; i < pfds.size(); ++i) {
        if (pfds[i].fd >= 0) alive.push_back(pfds[i].fd);
      }
      clients.swap(alive);
    }
    for (int cfd : clients) ::close(cfd);
    ::close(lfd);
  });

  aib::BrowserConfig cfg;
  cfg.allow_localhost = true;
  aib::BrowserEngine engine(cfg);
  aib::ResearchOptions ropts;
  ropts.urls.reserve(static_cast<size_t>(bulk_n));
  for (int i = 0; i < bulk_n; ++i) {
    ropts.urls.push_back("http://127.0.0.1:" + std::to_string(port) + "/p/" + std::to_string(i));
  }
  ropts.fast = true;
  ropts.format = aib::ExtractFormat::Markdown;
  ropts.concurrency = concurrency;
  ropts.concurrency_explicit = true;
  ropts.max_per_host = std::clamp(concurrency, 1, 64);
  char tmp[] = "/tmp/domscape_bench.XXXXXX";
  const int output_fd = ::mkstemp(tmp);
  if (output_fd < 0) {
    stop.store(true);
    srv.join();
    std::cerr << "Failed to create benchmark output\n";
    return 2;
  }
  ::close(output_fd);
  ropts.output_path = tmp;
  auto rr = engine.research_with_options(ropts, std::string("bench"));
  stop.store(true);
  srv.join();
  std::remove(tmp);

  size_t pss_kb = 0, priv_kb = 0;
#if defined(__linux__)
  struct rusage usage{};
  if (::getrusage(RUSAGE_SELF, &usage) == 0 && usage.ru_maxrss > 0) {
    rr.peak_rss_kb = std::max(rr.peak_rss_kb, static_cast<size_t>(usage.ru_maxrss));
  }
  std::ifstream sr("/proc/self/smaps_rollup");
  std::string ln;
  while (std::getline(sr, ln)) {
    if (ln.starts_with("Pss:")) pss_kb = static_cast<size_t>(std::strtoull(ln.c_str() + 4, nullptr, 10));
    else if (ln.starts_with("Private_Dirty:")) priv_kb = static_cast<size_t>(std::strtoull(ln.c_str() + 14, nullptr, 10));
  }
#else
  pss_kb = aib::read_self_rss_kb();
#endif
  std::cout << rr.combined_content.substr(0, rr.combined_content.find('\n')) << "\n"
            << "bench_pss_mb=" << (pss_kb / 1024.0)
            << " bench_priv_dirty_mb=" << (priv_kb / 1024.0)
            << " bench_peak_rss_mb=" << (rr.peak_rss_kb / 1024.0) << "\n";
  return rr.ok ? 0 : 2;
}

int run_bench(int argc, char** argv) {
  auto cfg = parse_common_flags(argc, argv, 2);
  std::string url = "https://example.com/";
  int num_tabs = 50;
  int bulk_n = 0;
  int concurrency = 64;
  for (int i = 2; i < argc; ++i) {
    std::string a = argv[i];
    if (a == "--url" && i + 1 < argc) url = argv[++i];
    else if (a == "--tabs" && i + 1 < argc) num_tabs = std::atoi(argv[++i]);
    else if (a == "--bulk" && i + 1 < argc) bulk_n = std::atoi(argv[++i]);
    else if (a == "--concurrency" && i + 1 < argc) concurrency = std::atoi(argv[++i]);
  }
  if (bulk_n > 0) return run_bulk_bench(bulk_n, concurrency);
  aib::BrowserEngine engine(cfg);
  auto s0 = engine.stats();
  std::cout << "Baseline RSS: " << s0.self_rss_kb << " KB (" << (s0.self_rss_kb / 1024.0) << " MB)\n";

  double total_ms = 0;
  size_t raw_bytes = 0;
  size_t snap_tokens = 0;
  for (int i = 0; i < num_tabs; ++i) {
    auto r = engine.open(url, "bench_" + std::to_string(i), std::nullopt,
                         aib::SnapshotMode::Interactive, 2000);
    if (!r.ok) {
      std::cerr << "Open failed on tab " << i << ": " << r.error << "\n";
      return 2;
    }
    total_ms += r.elapsed_ms;
    raw_bytes = r.raw_html_bytes;
    snap_tokens = r.est_tokens;
  }
  auto s1 = engine.stats();
  double raw_tokens = raw_bytes / 4.0;
  double savings = raw_tokens > 0 ? (100.0 * (1.0 - snap_tokens / raw_tokens)) : 0.0;
  std::cout << "Tabs opened (100% native, zero Chrome): " << s1.total_tabs
            << " (static=" << s1.static_tabs << ", js=" << s1.js_active_tabs << ")\n"
            << "Avg open latency: " << (total_ms / num_tabs) << " ms\n"
            << "Total RSS (" << num_tabs << " tabs): " << s1.self_rss_kb << " KB ("
            << (s1.self_rss_kb / 1024.0) << " MB)\n"
            << "Raw HTML ~tokens: " << raw_tokens << ", Snapshot tokens: " << snap_tokens
            << ", Savings: " << savings << "%\n";
  return 0;
}

}  // namespace

int main(int argc, char** argv) try {
  aib::configure_process_allocator();
  std::signal(SIGPIPE, SIG_IGN);
  std::string cmd = argc >= 2 ? argv[1] : "mcp";
  if (cmd == "--version") {
    std::cout << "domscape " << DOMSCAPE_VERSION << "\n";
    return 0;
  }
  for (int i = 1; i < std::min(argc, 4); ++i) {
    if (std::string_view(argv[i]) != "--help" && std::string_view(argv[i]) != "-h") continue;
    std::cout << (cmd == "cli" ? kCliUsage : kUsage);
    return 0;
  }
  if (cmd == "mcp" || cmd == "agent") {
    auto cfg = parse_common_flags(argc, argv, 2);
    aib::AgentOptions options;
    bool agent_only = false;
    std::vector<std::string> grants;
    std::string input;
    for (int i = 2; i < argc; ++i) {
      std::string a = argv[i];
      if (a == "--agent-only") agent_only = true;
      else if (a == "--agent-grant" && i + 1 < argc) grants.emplace_back(argv[++i]);
      else if (a == "--agent-memory" && i + 1 < argc) options.memory_dir = argv[++i];
      else if (a.starts_with("--agent-")) throw std::invalid_argument("unknown agent option: " + a);
      else if (common_flag_takes_value(a)) {
        if (++i >= argc) throw std::invalid_argument("missing value for " + a);
      } else if (cmd == "agent" && !a.starts_with("--")) {
        if (!input.empty()) throw std::invalid_argument("expected one task file or -");
        input = a;
      }
    }
    options.approve = [grants = std::move(grants)](const aib::AgentApproval& request) mutable {
      auto id = request.origin + "|" + request.action + "|" + request.key;
      auto it = std::find(grants.begin(), grants.end(), id);
      if (it == grants.end()) return false;
      grants.erase(it);  // Host grants are single-use, including during replay.
      return true;
    };
    aib::BrowserEngine engine(cfg);
    if (!cfg.session_file.empty()) {
      std::string err;
      if (!engine.load_session_file("default", cfg.session_file, &err)) {
        std::cerr << "Error loading session: " << err << "\n";
        return 2;
      }
    }
    if (cmd == "agent") {
      std::ifstream file;
      if (!input.empty() && input != "-") {
        file.open(input);
        if (!file) throw std::invalid_argument("cannot read task file");
      }
      std::istream& in = file.is_open() ? file : std::cin;
      std::string data(65537, '\0');
      in.read(data.data(), data.size());
      data.resize(in.gcount());
      auto task = data.size() <= 65536 && !in.bad() ? aib::Json::parse(data) : std::nullopt;
      aib::AgentRuntime agent(engine, std::move(options));
      auto result = agent.run(task.value_or(aib::Json()));
      std::cout << result.dump() << "\n";
      return result.value_bool("ok") ? 0 : 2;
    }
    aib::McpServer server(engine, std::move(options), agent_only);
    return server.run();
  }
  if (cmd == "login") {
    auto cfg = parse_common_flags(argc, argv, 2);
    aib::InteractiveLoginOptions lopts;
    for (int i = 2; i < argc; ++i) {
      std::string a = argv[i];
      if ((a == "--save-session" || a == "--out" || a == "--output" || a == "-o") && i + 1 < argc) lopts.save_session_path = argv[++i];
      else if (a == "--success-url" && i + 1 < argc) lopts.success_url_contains = argv[++i];
      else if (a == "--success-cookie" && i + 1 < argc) lopts.success_cookie_name = argv[++i];
      else if (a == "--wait-for-selector" && i + 1 < argc) lopts.wait_for_selector = argv[++i];
      else if (a == "--timeout-ms" && i + 1 < argc) lopts.timeout_ms = std::atoi(argv[++i]);
      else if (a == "--settle-ms" && i + 1 < argc) lopts.settle_ms = std::atoi(argv[++i]);
      else if (a == "--gpu" && i + 1 < argc) lopts.gpu = aib::parse_gpu_preference(argv[++i]);
      else if (a == "--via-cloudflared" || a == "--cloudflared") lopts.via_cloudflared = true;
      else if (a == "--headless-auto-test") lopts.headless_auto_test = true;
      else if (common_flag_takes_value(a)) ++i;
      else if (!a.starts_with("--") && lopts.url.empty()) lopts.url = a;
    }
    if (lopts.url.empty()) {
      std::cerr << "Usage: domscape login <url> [--via-cloudflared] [--save-session FILE] [--success-url SUBSTR] [--success-cookie NAME] [--wait-for-selector CSS] [--timeout-ms MS] [--allow-localhost]\n";
      return 1;
    }
    if (lopts.save_session_path.empty()) {
      if (const char* state = std::getenv("XDG_STATE_HOME"); state && *state == '/') {
        lopts.save_session_path = std::string(state) + "/domscape/session.json";
      } else if (const char* home = std::getenv("HOME"); home && *home) {
        lopts.save_session_path = std::string(home) + "/.local/state/domscape/session.json";
      } else {
        std::cerr << "Provide --save-session when no state directory is available\n";
        return 1;
      }
    }
    if (lopts.via_cloudflared) {
      std::cerr << "Launching official cloudflared access login (uses your normal desktop browser): " << lopts.url << "\n";
    } else {
      std::cerr << "Opening browser window for interactive login: " << lopts.url << "\n"
                << "Complete SSO/OAuth/2FA in the browser window; cookies & localStorage will be captured automatically...\n";
    }
    aib::BrowserEngine engine(cfg);
    auto lr = engine.interactive_login(lopts, std::string("default"));
    if (!lr.ok) {
      std::cerr << "Error: " << lr.error << "\n";
      return 2;
    }
    std::cout << "login_ok final_url=" << lr.final_url
              << " cookies=" << lr.cookies_captured
              << " local_storage=" << lr.local_storage_keys
              << " session_storage=" << lr.session_storage_keys
              << " saved=" << lr.saved_session_path
              << " (chmod 0600) elapsed_ms=" << static_cast<int>(lr.elapsed_ms) << "\n";
    return 0;
  }
  if (cmd == "cdp") {
    auto cfg = parse_common_flags(argc, argv, 2);
    aib::CdpServerConfig scfg;
    scfg.print_ready_line = true;
    for (int i = 2; i < argc; ++i) {
      std::string a = argv[i];
      if (a == "--port" && i + 1 < argc) scfg.port = static_cast<uint16_t>(std::clamp(std::atoi(argv[++i]), 0, 65535));
      else if (a == "--host" && i + 1 < argc) scfg.host = argv[++i];
      else if (common_flag_takes_value(a)) ++i;
    }
    if (const char* token = std::getenv("DOMSCAPE_CDP_TOKEN")) scfg.token = token;
    aib::BrowserEngine engine(cfg);
    if (!cfg.session_file.empty()) {
      std::string err;
      if (!engine.load_session_file("default", cfg.session_file, &err)) {
        std::cerr << "Error loading session: " << err << "\n";
        return 2;
      }
    }
    aib::CdpServer server(engine, scfg);
    std::string err;
    if (!server.start(&err)) {
      std::cerr << "Error starting CDP server: " << err << "\n";
      return 2;
    }
    g_active_cdp_server = &server;
    std::signal(SIGINT, cdp_signal_handler);
    std::signal(SIGTERM, cdp_signal_handler);
    int rc = server.run();
    g_active_cdp_server = nullptr;
    return rc;
  }
  if (cmd == "cli") return run_cli(argc, argv);
  if (cmd == "bench") return run_bench(argc, argv);
  if (cmd == "session") {
    if (argc >= 4 && std::string(argv[2]) == "inspect") {
      bool as_json = false;
      std::string path = argv[3];
      for (int i = 3; i < argc; ++i) {
        std::string a = argv[i];
        if (a == "--json") as_json = true;
        else if (!a.starts_with("--")) path = a;
      }
      auto rep = aib::inspect_session_file(path);
      if (as_json) std::cout << rep.to_json().dump(2) << "\n";
      else std::cout << rep.to_text();
      return rep.ok ? 0 : 2;
    }
    std::cerr << "Usage: domscape session inspect <file> [--json]\n";
    return 1;
  }
  if (cmd == "auth") {
    if (argc >= 4 && std::string(argv[2]) == "check") {
      bool as_json = false;
      std::string path = argv[3];
      for (int i = 3; i < argc; ++i) {
        std::string a = argv[i];
        if (a == "--json") as_json = true;
        else if (!a.starts_with("--")) path = a;
      }
      auto rep = aib::check_auth_profile(path);
      if (as_json) std::cout << rep.to_json().dump(2) << "\n";
      else std::cout << rep.to_text();
      return rep.ok ? 0 : 1;
    }
    std::cerr << "Usage: domscape auth check <profile.json> [--json]\n";
    return 1;
  }
  if (cmd == "gpu") {
    auto cfg = parse_common_flags(argc, argv, 2);
    auto gpus = aib::GpuManager::detect_gpus();
    auto bin = aib::GpuManager::find_browser_binary();
    std::cout << aib::GpuManager::format_summary(cfg.default_gpu, gpus, bin);
    return 0;
  }
  std::cerr << kUsage;
  return 1;
}
catch (const std::exception& e) {
  std::cerr << "Error: " << e.what() << "\n";
  return 2;
}
