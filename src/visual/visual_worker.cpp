#include "visual/visual_worker.hpp"

#include "core/json.hpp"
#include "core/url.hpp"
#include "net/proxy.hpp"
#include "visual/gpu_manager.hpp"

#include <algorithm>
#include <cctype>
#include <chrono>
#include <csignal>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <filesystem>
#include <fstream>
#include <mutex>
#include <poll.h>
#include <sys/resource.h>
#include <sys/wait.h>
#include <unistd.h>

extern char** environ;

namespace fs = std::filesystem;

namespace aib {
namespace {

int64_t steady_ms() {
  using namespace std::chrono;
  return duration_cast<milliseconds>(steady_clock::now().time_since_epoch()).count();
}

std::string to_lower_str(std::string_view s) {
  std::string out;
  out.reserve(s.size());
  for (char c : s) {
    out.push_back(static_cast<char>(std::tolower(static_cast<unsigned char>(c))));
  }
  return out;
}

// Fetch interception does not see WebSockets or service workers, so the allowlist is also
// enforced where Chromium resolves host names.
void append_allowlist_args(const FirewallContext& firewall, std::vector<std::string>& args) {
  if (firewall.allowed_domains.empty()) return;
  std::string rules = "--host-resolver-rules=MAP * ~NOTFOUND";
  for (std::string d : firewall.allowed_domains) {
    if (!d.empty() && d.front() == '.') d.erase(d.begin());
    if (d.empty() || d.find_first_of(", \t") != std::string::npos) continue;
    rules += " , EXCLUDE " + d + " , EXCLUDE *." + d;
  }
  args.push_back(std::move(rules));
}

void append_chromium_proxy_args(const BrowserConfig& cfg, std::vector<std::string>& args) {
  if (cfg.proxy_url.empty()) return;
  ProxySpec ps = parse_proxy_url(cfg.proxy_url);
  if (!ps.active()) return;
  const std::string scheme = ps.is_socks5() ? "socks5" : "http";
  args.push_back("--proxy-server=" + scheme + "://" + ps.host + ":" + std::to_string(ps.port));
  if (!cfg.no_proxy.empty()) {
    args.push_back("--proxy-bypass-list=" + cfg.no_proxy);
  }
}

std::string normalize_format(std::string_view fmt) {
  std::string out = to_lower_str(fmt);
  if (out == "jpg" || out == "jpeg") return "jpeg";
  if (out == "webp") return "webp";
  return "png";
}

std::string mime_for_format(std::string_view fmt) {
  if (fmt == "jpeg") return "image/jpeg";
  if (fmt == "webp") return "image/webp";
  return "image/png";
}

std::vector<uint8_t> base64_decode(std::string_view in) {
  static const int8_t kTable[256] = {
      -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
      -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
      -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,62,-1,-1,-1,63,
      52,53,54,55,56,57,58,59,60,61,-1,-1,-1,-2,-1,-1,
      -1, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9,10,11,12,13,14,
      15,16,17,18,19,20,21,22,23,24,25,-1,-1,-1,-1,-1,
      -1,26,27,28,29,30,31,32,33,34,35,36,37,38,39,40,
      41,42,43,44,45,46,47,48,49,50,51,-1,-1,-1,-1,-1,
      -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
      -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
      -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
      -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
      -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
      -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
      -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
      -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
  };
  std::vector<uint8_t> out;
  out.reserve((in.size() * 3) / 4);
  uint32_t acc = 0;
  int bits = 0;
  for (unsigned char c : in) {
    int8_t v = kTable[c];
    if (v == -1) continue;
    if (v == -2) break;
    acc = (acc << 6) | static_cast<uint32_t>(v);
    bits += 6;
    if (bits >= 8) {
      bits -= 8;
      out.push_back(static_cast<uint8_t>((acc >> bits) & 0xFF));
    }
  }
  return out;
}

std::string js_string_literal(std::string_view s) {
  return Json(std::string(s)).dump();
}

std::vector<std::string> build_merged_env(
    const std::vector<std::pair<std::string, std::string>>& overrides) {
  std::vector<std::string> out;
  if (environ) {
    for (char** p = environ; *p; ++p) {
      std::string_view entry(*p);
      size_t eq = entry.find('=');
      std::string_view key = (eq == std::string_view::npos) ? entry : entry.substr(0, eq);
      bool replaced = false;
      for (const auto& [ok, ov] : overrides) {
        if (ok == key) {
          replaced = true;
          break;
        }
      }
      if (!replaced) out.emplace_back(entry);
    }
  }
  for (const auto& [k, v] : overrides) {
    out.push_back(k + "=" + v);
  }
  return out;
}

bool write_all(int fd, const char* data, size_t len) {
  size_t off = 0;
  while (off < len) {
    ssize_t n = ::write(fd, data + off, len - off);
    if (n < 0) {
      if (errno == EINTR) continue;
      return false;
    }
    off += static_cast<size_t>(n);
  }
  return true;
}

bool is_login_location(std::string_view host_lc, std::string_view path_lc, std::string_view target_host_lc) {
  if (!target_host_lc.empty() && host_lc != target_host_lc) return true;
  if (host_lc.ends_with(".cloudflareaccess.com") || host_lc == "cloudflareaccess.com") return true;
  return path_lc == "/login" || path_lc.starts_with("/login/") ||
         path_lc == "/signin" || path_lc.starts_with("/signin/") ||
         path_lc == "/sign-in" || path_lc.starts_with("/sign-in/") ||
         path_lc.starts_with("/cdn-cgi/access/login") ||
         path_lc.starts_with("/oauth2/auth") ||
         path_lc.starts_with("/oauth/authorize") ||
         path_lc.starts_with("/sso/login") ||
         path_lc.starts_with("/adfs/ls") ||
         path_lc.starts_with("/protocol/openid-connect/auth") ||
         path_lc.starts_with("/accounts/login") ||
         path_lc.starts_with("/auth/login") ||
         path_lc.starts_with("/checkpoint");
}

bool cookie_domain_matches(std::string_view host_lc, std::string_view ck_domain_raw) {
  std::string d = to_lower_str(ck_domain_raw);
  if (!d.empty() && d.front() == '.') d.erase(d.begin());
  if (d.empty() || host_lc.empty()) return false;
  if (host_lc == d) return true;
  return host_lc.size() > d.size() && host_lc.ends_with(d) &&
         host_lc[host_lc.size() - d.size() - 1] == '.';
}

struct ChildGuard {
  pid_t pid = -1;
  int wfd = -1;
  int rfd = -1;
  std::string tmp_dir;

  void close_pipes() {
    if (wfd >= 0) { ::close(wfd); wfd = -1; }
    if (rfd >= 0) { ::close(rfd); rfd = -1; }
  }

  bool is_exited() {
    if (pid <= 0) return true;
    int status = 0;
    pid_t r = ::waitpid(pid, &status, WNOHANG);
    if (r == pid || r < 0) {
      pid = -1;
      return true;
    }
    return false;
  }

  void shutdown() {
    close_pipes();
    if (pid > 0) {
      int status = 0;
      int64_t end = steady_ms() + 1500;
      while (steady_ms() < end) {
        pid_t r = ::waitpid(pid, &status, WNOHANG);
        if (r == pid || r < 0) { pid = -1; break; }
        ::poll(nullptr, 0, 25);
      }
      if (pid > 0) {
        ::kill(-pid, SIGTERM);
        int64_t end2 = steady_ms() + 1000;
        while (steady_ms() < end2) {
          pid_t r = ::waitpid(pid, &status, WNOHANG);
          if (r == pid || r < 0) { pid = -1; break; }
          ::poll(nullptr, 0, 25);
        }
      }
      if (pid > 0) {
        ::kill(-pid, SIGKILL);
        ::waitpid(pid, &status, 0);
        pid = -1;
      }
    }
    if (!tmp_dir.empty()) {
      std::error_code ec;
      fs::remove_all(tmp_dir, ec);
      tmp_dir.clear();
    }
  }

  ~ChildGuard() { shutdown(); }
};

struct CdpSession {
  ChildGuard guard;
  const SecurityPolicy* policy = nullptr;
  FirewallContext firewall;
  std::string main_frame_id;
  int64_t deadline = 0;
  std::string recv_buf;
  int next_id = 0;
  bool saw_load_event = false;
  std::string ssrf_blocked_error;
  std::string sid;
  bool block_noise = false;

  bool spawn(const std::string& browser_bin,
             const char* tmp_template,
             std::vector<std::string> args,
             const std::vector<std::pair<std::string, std::string>>& env_overrides,
             std::string* err_out) {
    char tmpl[64];
    std::strncpy(tmpl, tmp_template, sizeof(tmpl) - 1);
    tmpl[sizeof(tmpl) - 1] = '\0';
    char* made_dir = ::mkdtemp(tmpl);
    if (!made_dir) {
      if (err_out) *err_out = "Failed to create temporary profile directory";
      return false;
    }
    guard.tmp_dir = made_dir;
    args.push_back("--user-data-dir=" + guard.tmp_dir);
    args.push_back("about:blank");

    std::vector<std::string> env_strs = build_merged_env(env_overrides);
    std::vector<char*> argv_ptrs;
    argv_ptrs.reserve(args.size() + 1);
    for (auto& s : args) argv_ptrs.push_back(s.data());
    argv_ptrs.push_back(nullptr);

    std::vector<char*> env_ptrs;
    env_ptrs.reserve(env_strs.size() + 1);
    for (auto& s : env_strs) env_ptrs.push_back(s.data());
    env_ptrs.push_back(nullptr);

    int p2c[2] = {-1, -1};
    int c2p[2] = {-1, -1};
    if (::pipe(p2c) != 0) {
      if (err_out) *err_out = "Failed to create parent-to-browser pipe";
      return false;
    }
    if (::pipe(c2p) != 0) {
      ::close(p2c[0]);
      ::close(p2c[1]);
      if (err_out) *err_out = "Failed to create browser-to-parent pipe";
      return false;
    }

    pid_t pid = ::fork();
    if (pid < 0) {
      ::close(p2c[0]);
      ::close(p2c[1]);
      ::close(c2p[0]);
      ::close(c2p[1]);
      if (err_out) *err_out = "fork() failed for visual worker";
      return false;
    }

    if (pid == 0) {
      ::setpgid(0, 0);
      int tmp_in = ::fcntl(p2c[0], F_DUPFD, 5);
      int tmp_out = ::fcntl(c2p[1], F_DUPFD, 5);
      if (tmp_in < 0 || tmp_out < 0) ::_exit(126);
      ::dup2(tmp_in, 3);
      ::dup2(tmp_out, 4);

      int devnull = ::open("/dev/null", O_RDWR);
      if (devnull >= 0) {
        ::dup2(devnull, 0);
        ::dup2(devnull, 1);
        ::dup2(devnull, 2);
        if (devnull > 4) ::close(devnull);
      }

      struct rlimit rl {};
      long max_fd = 1024;
      if (::getrlimit(RLIMIT_NOFILE, &rl) == 0 && rl.rlim_cur != RLIM_INFINITY) {
        max_fd = std::min<long>(static_cast<long>(rl.rlim_cur), 4096);
      }
      for (int fd = 5; fd < max_fd; ++fd) ::close(fd);

      ::execve(browser_bin.c_str(), argv_ptrs.data(), env_ptrs.data());
      ::_exit(127);
    }

    ::close(p2c[0]);
    ::close(c2p[1]);
    guard.pid = pid;
    guard.wfd = p2c[1];
    guard.rfd = c2p[0];
    recv_buf.reserve(65536);
    return true;
  }

  int send(const std::string& method,
           const Json& params = Json::object(),
           const std::string& session_id = {}) {
    int id = ++next_id;
    Json msg = Json::object({
        {"id", id},
        {"method", method},
        {"params", params},
    });
    if (!session_id.empty()) msg["sessionId"] = session_id;
    std::string payload = msg.dump();
    payload.push_back('\0');
    if (guard.wfd < 0 || !write_all(guard.wfd, payload.data(), payload.size())) {
      return -1;
    }
    return id;
  }

  std::string firewall_block_reason(const ParsedUrl& url, const Json& request) const {
    if (!firewall.allowed_domains.empty() &&
        !SecurityPolicy::matches_domain_list_static(url.host, firewall.allowed_domains)) {
      return "domain blocked by session allowed_domains policy: " + url.href;
    }
    const std::string method = request.value_str("method", "GET");
    if (firewall.read_only && method != "GET" && method != "HEAD" && method != "OPTIONS") {
      return "blocked by session read_only policy";
    }
    HeaderList headers;
    if (request.contains("headers") && request["headers"].is_object()) {
      for (const auto& [k, v] : request["headers"].as_object()) {
        // The page address is not something the page chose to send.
        if (v.is_string() && to_lower_str(k) != "referer") headers.emplace_back(k, v.as_string_ref());
      }
    }
    auto dlp = SecurityPolicy::check_egress_dlp(url, request.value_str("postData"), headers, {},
                                                firewall.dlp.enabled ? &firewall.dlp : nullptr);
    return dlp.allowed ? "" : "exfiltration_blocked: " + dlp.reason;
  }

  // Full header list for Fetch.continueRequest, or empty when no session header applies.
  // Chromium drops the override on redirect, and the next hop is paused and checked again.
  Json headers_with_session(const ParsedUrl& url, const Json& request, bool is_doc) const {
    HeaderList out;
    std::string from;
    if (request.contains("headers") && request["headers"].is_object()) {
      for (const auto& [k, v] : request["headers"].as_object()) {
        if (!v.is_string()) continue;
        out.emplace_back(k, v.as_string_ref());
        if (to_lower_str(k) == "referer") from = v.as_string_ref();
      }
    }
    const auto page = parse_url(from);
    const bool in_scope =
        firewall.header_scope && firewall.header_scope->allows(url) &&
        ((is_doc && request.value_str("method", "GET") == "GET") ||
         (page && firewall.header_scope->allows(*page)));
    bool changed = false;
    for (const auto& [k, v] : firewall.session_headers) {
      if (!in_scope && !is_safelisted_header(k)) continue;
      std::erase_if(out, [&](const auto& kv) { return to_lower_str(kv.first) == to_lower_str(k); });
      out.emplace_back(k, v);
      changed = true;
    }
    Json arr = Json::array();
    if (!changed) return arr;
    for (const auto& [k, v] : out) arr.push_back(Json::object({{"name", k}, {"value", v}}));
    return arr;
  }

  void handle_fetch_paused(const Json& msg) {
    if (!msg.contains("params") || !msg["params"].is_object()) return;
    const Json& p = msg["params"];
    std::string rid = p.value_str("requestId");
    if (rid.empty()) return;
    std::string msg_sid = msg.value_str("sessionId");
    const std::string type = p.value_str("resourceType");
    const bool is_doc = type == "Document";
    const Json request = p.contains("request") && p["request"].is_object() ? p["request"]
                                                                            : Json::object();
    const std::string req_url = request.value_str("url");
    const auto pu = parse_url(req_url);
    bool allow = (req_url == "about:blank") ||
                 (!is_doc && (req_url.starts_with("data:") || req_url.starts_with("blob:")));
    if (!allow && policy) {
      PolicyDecision d = policy->check_url_string(req_url, true);
      allow = d.allowed;
      if (!allow && is_doc && ssrf_blocked_error.empty()) {
        ssrf_blocked_error = "SSRF blocked redirect/navigation to " + req_url + ": " + d.reason;
      }
      if (allow && pu) {
        std::string why = firewall_block_reason(*pu, request);
        if (!why.empty()) {
          allow = false;
          // A blocked ad frame or script must not fail the whole page.
          if (is_doc && p.value_str("frameId") == main_frame_id && ssrf_blocked_error.empty()) {
            ssrf_blocked_error = std::move(why);
          }
        }
      }
    }
    if (allow) {
      if (block_noise && !is_doc) {
        if (pu) {
          std::string path_lc = to_lower_str(pu->path);
          bool is_media = path_lc.ends_with(".mp4") || path_lc.ends_with(".webm") ||
                          path_lc.ends_with(".m3u8") || path_lc.ends_with(".ts") ||
                          path_lc.ends_with(".avi") || path_lc.ends_with(".mov") ||
                          path_lc.ends_with(".mkv") || path_lc.ends_with(".mp3") ||
                          path_lc.ends_with(".wav") || path_lc.ends_with(".flac");
          if (SecurityPolicy::is_tracker_url(*pu) || is_media) {
            send("Fetch.failRequest",
                 Json::object({{"requestId", rid}, {"errorReason", "BlockedByClient"}}),
                 msg_sid);
            return;
          }
        }
      }
      Json cont = Json::object({{"requestId", rid}});
      if (pu && !firewall.session_headers.empty()) {
        if (Json hdrs = headers_with_session(*pu, request, is_doc); !hdrs.empty()) {
          cont["headers"] = std::move(hdrs);
        }
      }
      send("Fetch.continueRequest", cont, msg_sid);
    } else {
      send("Fetch.failRequest",
           Json::object({{"requestId", rid}, {"errorReason", "BlockedByClient"}}),
           msg_sid);
    }
  }

  std::optional<Json> recv_until(int want_id,
                                 const std::string& want_method,
                                 int64_t wait_deadline) {
    while (steady_ms() < wait_deadline) {
      while (true) {
        size_t nul = recv_buf.find('\0');
        if (nul == std::string::npos) break;
        std::string raw = recv_buf.substr(0, nul);
        recv_buf.erase(0, nul + 1);
        if (raw.empty()) continue;
        auto parsed = Json::parse(raw);
        if (!parsed || !parsed->is_object()) continue;
        const Json& msg = *parsed;
        std::string method = msg.value_str("method");
        if (method == "Page.loadEventFired") saw_load_event = true;
        if (method == "Fetch.requestPaused") {
          handle_fetch_paused(msg);
          continue;
        }
        if (want_id > 0 && msg.contains("id") && msg["id"].is_number_integer() &&
            static_cast<int>(msg["id"].as_int()) == want_id) {
          return msg;
        }
        if (!want_method.empty() && method == want_method) {
          return msg;
        }
      }
      int64_t rem = wait_deadline - steady_ms();
      if (rem <= 0) break;
      struct pollfd pfd {};
      pfd.fd = guard.rfd;
      pfd.events = POLLIN;
      int pr = ::poll(&pfd, 1, static_cast<int>(std::min<int64_t>(rem, 100)));
      if (pr < 0) {
        if (errno == EINTR) continue;
        break;
      }
      if (pr == 0) continue;
      char chunk[65536];
      ssize_t n = ::read(guard.rfd, chunk, sizeof(chunk));
      if (n <= 0) break;
      recv_buf.append(chunk, static_cast<size_t>(n));
    }
    return std::nullopt;
  }

  void pump_for(int ms) {
    int64_t end = std::min(deadline, steady_ms() + ms);
    recv_until(-1, "", end);
  }

  bool attach_page(bool reuse_existing_target, std::string* err_out) {
    std::string target_id;
    if (reuse_existing_target) {
      auto r_tgts = recv_until(send("Target.getTargets"), "", std::min(deadline, steady_ms() + 8000));
      if (r_tgts && r_tgts->contains("result") &&
          (*r_tgts)["result"].contains("targetInfos") &&
          (*r_tgts)["result"]["targetInfos"].is_array()) {
        for (const auto& ti : (*r_tgts)["result"]["targetInfos"].as_array()) {
          if (ti.value_str("type") == "page") {
            target_id = ti.value_str("targetId");
            break;
          }
        }
      }
    }
    if (target_id.empty()) {
      auto r_create = recv_until(send("Target.createTarget", Json::object({{"url", "about:blank"}})),
                                 "", deadline);
      if (!r_create || !r_create->contains("result")) {
        if (err_out) *err_out = "Timed out creating browser target via CDP pipe";
        return false;
      }
      target_id = (*r_create)["result"].value_str("targetId");
    }
    if (target_id.empty()) {
      if (err_out) *err_out = "CDP returned empty targetId";
      return false;
    }

    auto r_attach = recv_until(send("Target.attachToTarget",
                                    Json::object({{"targetId", target_id}, {"flatten", true}})),
                               "", deadline);
    if (!r_attach || !r_attach->contains("result")) {
      if (err_out) *err_out = "Failed to attach to CDP target";
      return false;
    }
    sid = (*r_attach)["result"].value_str("sessionId");
    if (sid.empty()) {
      if (err_out) *err_out = "CDP returned empty sessionId";
      return false;
    }
    recv_until(send("Page.enable", Json::object(), sid), "", deadline);
    recv_until(send("Network.enable", Json::object(), sid), "", deadline);
    main_frame_id = target_id;
    Json fetch_pat = Json::object({{"requestStage", "Request"}});
    // Subresources are only paused when there is a session rule or header to apply to them.
    if (firewall.allowed_domains.empty() && !firewall.read_only &&
        firewall.session_headers.empty() && !firewall.dlp.block_pii &&
        firewall.dlp.custom_secrets.empty() && firewall.dlp.custom_patterns.empty()) {
      fetch_pat["resourceType"] = "Document";
    }
    recv_until(send("Fetch.enable", Json::object({{"patterns", Json::array({fetch_pat})}}), sid),
               "", deadline);
    return true;
  }

  void apply_cookies(const std::vector<Cookie>& cookies) {
    for (const auto& ck : cookies) {
      if (ck.name.empty() || ck.domain.empty()) continue;
      std::string ck_domain = ck.host_only ? ck.domain : ("." + ck.domain);
      Json params = Json::object({
          {"name", ck.name},
          {"value", ck.value},
          {"domain", ck_domain},
          {"path", ck.path.empty() ? "/" : ck.path},
          {"secure", ck.secure},
          {"httpOnly", ck.http_only},
      });
      if (ck.persistent && ck.expires_epoch_s > 0) {
        params["expires"] = static_cast<double>(ck.expires_epoch_s);
      }
      if (!ck.same_site.empty()) params["sameSite"] = ck.same_site;
      recv_until(send("Network.setCookie", params, sid), "", deadline);
    }
  }

  std::optional<Json> eval_js(const std::string& expr, bool await_promise = false, int64_t cap_ms = 0) {
    int64_t end = cap_ms > 0 ? std::min(deadline, steady_ms() + cap_ms) : deadline;
    int id = send("Runtime.evaluate",
                  Json::object({
                      {"expression", expr},
                      {"awaitPromise", await_promise},
                      {"returnByValue", true},
                  }),
                  sid);
    if (id < 0) return std::nullopt;
    auto r = recv_until(id, "", end);
    if (!r || !r->contains("result")) return std::nullopt;
    return (*r)["result"];
  }

  std::vector<Cookie> read_all_cookies(int64_t cap_ms = 5000) {
    std::vector<Cookie> out;
    int id = send("Network.getAllCookies", Json::object(), sid);
    if (id < 0) return out;
    auto r = recv_until(id, "", std::min(deadline, steady_ms() + cap_ms));
    if (!r || !r->contains("result") || !(*r)["result"].contains("cookies") ||
        !(*r)["result"]["cookies"].is_array()) {
      return out;
    }
    for (const auto& cj : (*r)["result"]["cookies"].as_array()) {
      if (!cj.is_object()) continue;
      Cookie c;
      c.name = cj.value_str("name");
      c.value = cj.value_str("value");
      std::string raw_dom = cj.value_str("domain");
      if (!raw_dom.empty() && raw_dom.front() == '.') {
        c.host_only = false;
        c.domain = to_lower_str(std::string_view(raw_dom).substr(1));
      } else {
        c.host_only = true;
        c.domain = to_lower_str(raw_dom);
      }
      c.path = cj.value_str("path", "/");
      c.secure = cj.value_bool("secure", false);
      c.http_only = cj.value_bool("httpOnly", false);
      c.same_site = cj.value_str("sameSite");
      double exp = cj.value_double("expires", -1.0);
      if (exp > 0.0) {
        c.persistent = true;
        c.expires_epoch_s = static_cast<int64_t>(exp);
      }
      if (!c.name.empty() && !c.domain.empty()) out.push_back(std::move(c));
    }
    return out;
  }

  void close_cleanly() {
    send("Browser.close");
    guard.shutdown();
  }
};

std::string trim_ws(std::string_view s) {
  while (!s.empty() && std::isspace(static_cast<unsigned char>(s.front()))) s.remove_prefix(1);
  while (!s.empty() && std::isspace(static_cast<unsigned char>(s.back()))) s.remove_suffix(1);
  return std::string(s);
}

bool run_cmd_capture(const std::string& bin,
                     const std::vector<std::string>& args,
                     int timeout_ms,
                     std::string* stdout_out,
                     std::string* stderr_out,
                     int* exit_code_out) {
  int out_p[2] = {-1, -1};
  int err_p[2] = {-1, -1};
  if (::pipe(out_p) != 0) return false;
  if (::pipe(err_p) != 0) {
    ::close(out_p[0]);
    ::close(out_p[1]);
    return false;
  }

  std::vector<char*> argv_ptrs;
  argv_ptrs.reserve(args.size() + 1);
  for (const auto& s : args) argv_ptrs.push_back(const_cast<char*>(s.c_str()));
  argv_ptrs.push_back(nullptr);

  pid_t pid = ::fork();
  if (pid < 0) {
    ::close(out_p[0]);
    ::close(out_p[1]);
    ::close(err_p[0]);
    ::close(err_p[1]);
    return false;
  }
  if (pid == 0) {
    ::setpgid(0, 0);
    int devnull = ::open("/dev/null", O_RDONLY);
    if (devnull >= 0) {
      ::dup2(devnull, 0);
      if (devnull > 2) ::close(devnull);
    }
    ::dup2(out_p[1], 1);
    ::dup2(err_p[1], 2);
    ::close(out_p[0]);
    ::close(out_p[1]);
    ::close(err_p[0]);
    ::close(err_p[1]);
    ::execv(bin.c_str(), argv_ptrs.data());
    ::_exit(127);
  }

  ::close(out_p[1]);
  ::close(err_p[1]);
  int64_t deadline = steady_ms() + timeout_ms;
  bool out_open = true;
  bool err_open = true;
  bool timed_out = false;
  std::string out_buf;
  std::string err_buf;

  while (out_open || err_open) {
    int64_t rem = deadline - steady_ms();
    if (rem <= 0) {
      timed_out = true;
      break;
    }
    struct pollfd pfds[2];
    nfds_t nfds = 0;
    if (out_open) {
      pfds[nfds].fd = out_p[0];
      pfds[nfds].events = POLLIN;
      ++nfds;
    }
    if (err_open) {
      pfds[nfds].fd = err_p[0];
      pfds[nfds].events = POLLIN;
      ++nfds;
    }
    int pr = ::poll(pfds, nfds, static_cast<int>(std::min<int64_t>(rem, 100)));
    if (pr < 0) {
      if (errno == EINTR) continue;
      break;
    }
    if (pr == 0) continue;
    char chunk[4096];
    for (nfds_t i = 0; i < nfds; ++i) {
      if (!(pfds[i].revents & (POLLIN | POLLHUP | POLLERR))) continue;
      ssize_t n = ::read(pfds[i].fd, chunk, sizeof(chunk));
      if (n <= 0) {
        if (pfds[i].fd == out_p[0]) out_open = false;
        else err_open = false;
        continue;
      }
      if (pfds[i].fd == out_p[0]) {
        if (out_buf.size() < 65536) out_buf.append(chunk, static_cast<size_t>(n));
      } else {
        if (err_buf.size() < 65536) err_buf.append(chunk, static_cast<size_t>(n));
      }
    }
  }

  ::close(out_p[0]);
  ::close(err_p[0]);
  int status = 0;
  if (timed_out) {
    ::kill(-pid, SIGTERM);
    int64_t end = steady_ms() + 800;
    while (steady_ms() < end) {
      if (::waitpid(pid, &status, WNOHANG) != 0) {
        pid = -1;
        break;
      }
      ::poll(nullptr, 0, 25);
    }
    if (pid > 0) {
      ::kill(-pid, SIGKILL);
      ::waitpid(pid, &status, 0);
    }
    if (stdout_out) *stdout_out = std::move(out_buf);
    if (stderr_out) *stderr_out = std::move(err_buf);
    if (exit_code_out) *exit_code_out = -1;
    return false;
  }

  ::waitpid(pid, &status, 0);
  if (stdout_out) *stdout_out = std::move(out_buf);
  if (stderr_out) *stderr_out = std::move(err_buf);
  if (exit_code_out) {
    *exit_code_out = WIFEXITED(status) ? WEXITSTATUS(status) : -1;
  }
  return true;
}

}  // namespace

ScreenshotResult VisualWorker::capture(
    const ScreenshotOptions& opts,
    const BrowserConfig& cfg,
    const SecurityPolicy& policy,
    GpuPreference default_gpu,
    const std::vector<Cookie>& cookies,
    const FirewallContext& firewall,
    const std::map<std::string, std::string>& local_storage) {
  (void)cfg;
  const int64_t t0 = steady_ms();
  ScreenshotResult res;
  res.url = opts.url;
  res.format = normalize_format(opts.format);
  res.mime_type = mime_for_format(res.format);

  GpuPreference req_gpu = opts.gpu.value_or(default_gpu);
  res.gpu_requested = gpu_preference_to_string(req_gpu);

  if (opts.url.empty()) {
    res.error = "Missing URL for screenshot";
    return res;
  }
  PolicyDecision pd = policy.check_url_string(opts.url, true);
  if (!pd.allowed) {
    res.error = "SSRF blocked: " + pd.reason;
    return res;
  }

  const auto gpus = GpuManager::detect_gpus();
  const auto spec = GpuManager::build_launch_spec(req_gpu, gpus);
  if (!spec.ok) {
    res.error = spec.error;
    return res;
  }
  res.gpu_selected = spec.selected_vendor;
  res.gpu_device_name = spec.device_name;

  const std::string browser_bin = GpuManager::find_browser_binary();
  if (browser_bin.empty()) {
    res.error = "No Chromium/Chrome binary found (install chromium/google-chrome or set DOMSCAPE_CHROME_BIN)";
    return res;
  }
  res.browser_binary = browser_bin;

  const int width = std::clamp(opts.width, 64, 4096);
  const int height = std::clamp(opts.height, 64, 4096);
  const double scale = std::clamp(opts.scale, 0.5, 3.0);
  const int timeout_ms = std::clamp(opts.timeout_ms, 2000, 60000);
  const int wait_ms = std::clamp(opts.wait_ms, 0, 15000);

  std::vector<std::string> args = {
      browser_bin,
      "--headless=new",
      "--remote-debugging-pipe",
      "--no-first-run",
      "--no-default-browser-check",
      "--disable-extensions",
      "--disable-sync",
      "--disable-background-networking",
      "--disable-gpu-sandbox",
      "--hide-scrollbars",
      "--mute-audio",
      "--window-size=" + std::to_string(width) + "," + std::to_string(height),
  };
  append_chromium_proxy_args(cfg, args);
  append_allowlist_args(firewall, args);
  for (const auto& fl : spec.chrome_flags) args.push_back(fl);

  CdpSession cdp;
  cdp.policy = &policy;
  cdp.firewall = firewall;
  cdp.block_noise = true;
  cdp.deadline = t0 + timeout_ms;

  std::string err;
  if (!cdp.spawn(browser_bin, "/tmp/domscape-vis-XXXXXX", std::move(args), spec.env_overrides, &err)) {
    res.error = err;
    return res;
  }

  auto fail = [&](const std::string& msg) -> ScreenshotResult {
    cdp.close_cleanly();
    res.ok = false;
    res.error = msg;
    res.elapsed_ms = static_cast<double>(steady_ms() - t0);
    return res;
  };

  if (!cdp.attach_page(false, &err)) return fail(err);

  cdp.recv_until(cdp.send("Emulation.setDeviceMetricsOverride",
                          Json::object({
                              {"width", width},
                              {"height", height},
                              {"deviceScaleFactor", scale},
                              {"mobile", false},
                          }),
                          cdp.sid),
                 "", cdp.deadline);
  cdp.apply_cookies(cookies);

  // Inject origin-scoped localStorage before first page script runs.
  if (!local_storage.empty()) {
    if (auto parsed_target = parse_url(opts.url)) {
      Json ls_obj = Json::object();
      for (const auto& [k, v] : local_storage) ls_obj.set(k, v);
      std::string seed_js =
          "try { if (location.origin === " +
          js_string_literal(parsed_target->origin) +
          ") { const __aib_ls = " + ls_obj.dump() +
          "; for (const [k, v] of Object.entries(__aib_ls)) localStorage.setItem(k, v); } } catch (e) {}";
      cdp.recv_until(cdp.send("Page.addScriptToEvaluateOnNewDocument",
                              Json::object({{"source", seed_js}}), cdp.sid),
                     "", cdp.deadline);
    }
  }

  cdp.saw_load_event = false;
  auto r_nav = cdp.recv_until(cdp.send("Page.navigate", Json::object({{"url", opts.url}}), cdp.sid),
                              "", cdp.deadline);
  if (!cdp.ssrf_blocked_error.empty()) return fail(cdp.ssrf_blocked_error);
  if (!r_nav || !r_nav->contains("result")) return fail("Page.navigate timed out");
  if (std::string err_text = (*r_nav)["result"].value_str("errorText"); !err_text.empty()) {
    return fail("Navigation failed: " + err_text);
  }
  if (!cdp.saw_load_event) {
    cdp.recv_until(-1, "Page.loadEventFired", cdp.deadline);
    if (!cdp.ssrf_blocked_error.empty()) return fail(cdp.ssrf_blocked_error);
  }

  if (!opts.wait_for_selector.empty()) {
    std::string check_expr = "!!document.querySelector(" + js_string_literal(opts.wait_for_selector) + ")";
    bool found = false;
    while (steady_ms() < cdp.deadline) {
      auto ev = cdp.eval_js(check_expr, false);
      if (ev && ev->contains("result") && (*ev)["result"].value_bool("value", false)) {
        found = true;
        break;
      }
      cdp.pump_for(50);
    }
    if (!found) return fail("Timed out waiting for selector: " + opts.wait_for_selector);
  }

  if (wait_ms > 0) cdp.pump_for(wait_ms);
  if (!cdp.ssrf_blocked_error.empty()) return fail(cdp.ssrf_blocked_error);

  if (!opts.eval_js.empty()) {
    auto ev = cdp.eval_js(opts.eval_js, true);
    if (ev && ev->contains("exceptionDetails")) {
      return fail("eval_js threw exception: " + (*ev)["exceptionDetails"].dump());
    }
    if (ev && ev->contains("result") && (*ev)["result"].is_object()) {
      const Json& rv = (*ev)["result"];
      if (rv.contains("value")) {
        res.eval_result = rv["value"].is_string() ? rv["value"].as_string_ref() : rv["value"].dump();
      } else {
        res.eval_result = rv.value_str("description");
      }
    }
  }

  if (opts.webgl_info) {
    static constexpr const char* kWebGlProbeJs = R"JS((() => {
      try {
        const c = document.createElement('canvas');
        c.width = 4; c.height = 4;
        const gl = c.getContext('webgl2') || c.getContext('webgl');
        if (!gl) return {available: false};
        const out = {
          available: true,
          version: String(gl.getParameter(gl.VERSION) || ''),
          vendor: String(gl.getParameter(gl.VENDOR) || ''),
          renderer: String(gl.getParameter(gl.RENDERER) || ''),
          unmasked_vendor: '',
          unmasked_renderer: ''
        };
        const ext = gl.getExtension('WEBGL_debug_renderer_info');
        if (ext) {
          out.unmasked_vendor = String(gl.getParameter(ext.UNMASKED_VENDOR_WEBGL) || '');
          out.unmasked_renderer = String(gl.getParameter(ext.UNMASKED_RENDERER_WEBGL) || '');
        }
        return out;
      } catch (e) {
        return {available: false};
      }
    })())JS";
    auto ev = cdp.eval_js(kWebGlProbeJs, false);
    if (ev && ev->contains("result") && (*ev)["result"].contains("value") &&
        (*ev)["result"]["value"].is_object()) {
      const Json& w = (*ev)["result"]["value"];
      res.webgl.available = w.value_bool("available", false);
      res.webgl.version = w.value_str("version");
      res.webgl.vendor = w.value_str("vendor");
      res.webgl.renderer = w.value_str("renderer");
      res.webgl.unmasked_vendor = w.value_str("unmasked_vendor");
      res.webgl.unmasked_renderer = w.value_str("unmasked_renderer");
    }
  }

  Json shot_params = Json::object({
      {"format", res.format},
      {"fromSurface", true},
  });
  if (res.format == "jpeg" || res.format == "webp") {
    shot_params["quality"] = std::clamp(opts.quality, 1, 100);
  }
  int cap_w = static_cast<int>(width * scale);
  int cap_h = static_cast<int>(height * scale);

  if (!opts.selector.empty()) {
    std::string rect_js = "(() => { const el = document.querySelector(" +
                          js_string_literal(opts.selector) +
                          "); if (!el) return null; el.scrollIntoView({block:'center',inline:'center'}); "
                          "const r = el.getBoundingClientRect(); "
                          "return {x: Math.max(0, r.left + window.scrollX), y: Math.max(0, r.top + window.scrollY), "
                          "width: r.width, height: r.height}; })()";
    auto ev = cdp.eval_js(rect_js, false);
    if (!ev || !ev->contains("result") || !(*ev)["result"].contains("value") ||
        !(*ev)["result"]["value"].is_object()) {
      return fail("Selector not found for screenshot crop: " + opts.selector);
    }
    const Json& rect = (*ev)["result"]["value"];
    double rx = rect.value_double("x", 0.0);
    double ry = rect.value_double("y", 0.0);
    double rw = rect.value_double("width", 0.0);
    double rh = rect.value_double("height", 0.0);
    if (rw < 1.0 || rh < 1.0) {
      return fail("Selector has empty bounding box: " + opts.selector);
    }
    shot_params["captureBeyondViewport"] = true;
    shot_params["clip"] = Json::object({
        {"x", rx}, {"y", ry}, {"width", rw}, {"height", rh}, {"scale", 1.0},
    });
    cap_w = static_cast<int>(rw * scale);
    cap_h = static_cast<int>(rh * scale);
  } else if (opts.full_page) {
    auto r_metrics = cdp.recv_until(cdp.send("Page.getLayoutMetrics", Json::object(), cdp.sid),
                                    "", cdp.deadline);
    if (r_metrics && r_metrics->contains("result") &&
        (*r_metrics)["result"].contains("cssContentSize") &&
        (*r_metrics)["result"]["cssContentSize"].is_object()) {
      const Json& cs = (*r_metrics)["result"]["cssContentSize"];
      double fw = std::clamp(cs.value_double("width", static_cast<double>(width)), 1.0, 16384.0);
      double fh = std::clamp(cs.value_double("height", static_cast<double>(height)), 1.0, 16384.0);
      shot_params["captureBeyondViewport"] = true;
      shot_params["clip"] = Json::object({
          {"x", 0.0}, {"y", 0.0}, {"width", fw}, {"height", fh}, {"scale", 1.0},
      });
      cap_w = static_cast<int>(fw * scale);
      cap_h = static_cast<int>(fh * scale);
    }
  }

  if (auto ev_url = cdp.eval_js("String(location.href)", false);
      ev_url && ev_url->contains("result") && (*ev_url)["result"].contains("value") &&
      (*ev_url)["result"]["value"].is_string()) {
    res.final_url = (*ev_url)["result"]["value"].as_string_ref();
  } else {
    res.final_url = opts.url;
  }
  if (opts.headless_dom) {
    if (auto ev_txt = cdp.eval_js(
            "(document.body && document.body.innerText ? document.body.innerText : '').slice(0, 8000)",
            false);
        ev_txt && ev_txt->contains("result") && (*ev_txt)["result"].contains("value") &&
        (*ev_txt)["result"]["value"].is_string()) {
      res.page_text = (*ev_txt)["result"]["value"].as_string_ref();
    }
  }

  auto r_shot = cdp.recv_until(cdp.send("Page.captureScreenshot", shot_params, cdp.sid), "", cdp.deadline);
  if (!r_shot || !r_shot->contains("result")) {
    return fail("Page.captureScreenshot timed out or failed");
  }
  std::string b64 = (*r_shot)["result"].value_str("data");
  if (b64.empty()) return fail("CDP returned empty screenshot data");

  auto bytes = base64_decode(b64);
  res.image_bytes = bytes.size();
  res.width = cap_w;
  res.height = cap_h;

  if (!opts.output_path.empty()) {
    std::error_code ec;
    fs::path out_p(opts.output_path);
    if (out_p.has_parent_path()) fs::create_directories(out_p.parent_path(), ec);
    std::ofstream ofs(out_p, std::ios::binary | std::ios::trunc);
    if (!ofs.is_open()) return fail("Failed to open screenshot output path: " + opts.output_path);
    ofs.write(reinterpret_cast<const char*>(bytes.data()),
              static_cast<std::streamsize>(bytes.size()));
    ofs.close();
    if (!ofs) return fail("Failed writing screenshot file: " + opts.output_path);
    res.saved_path = out_p.string();
  }

  if (opts.return_base64) res.base64_data = std::move(b64);

  cdp.close_cleanly();
  res.ok = true;
  res.elapsed_ms = static_cast<double>(steady_ms() - t0);
  return res;
}

InteractiveLoginResult VisualWorker::interactive_login(
    const InteractiveLoginOptions& opts,
    const BrowserConfig& cfg,
    const SecurityPolicy& policy,
    GpuPreference default_gpu,
    const std::vector<Cookie>& existing_cookies,
    const FirewallContext& firewall) {
  const int64_t t0 = steady_ms();
  InteractiveLoginResult res;
  res.url = opts.url;

  if (opts.url.empty()) {
    res.error = "Missing URL for interactive login";
    return res;
  }
  PolicyDecision pd = policy.check_url_string(opts.url, true);
  if (!pd.allowed) {
    res.error = "SSRF blocked: " + pd.reason;
    return res;
  }
  auto parsed_target = parse_url(opts.url);
  if (!parsed_target) {
    res.error = "Invalid URL: " + opts.url;
    return res;
  }
  const std::string target_host_lc = to_lower_str(parsed_target->host);

  if (opts.via_cloudflared) {
    const std::string cf_bin = GpuManager::find_cloudflared_binary();
    if (cf_bin.empty()) {
      res.error = "cloudflared binary not found (install cloudflared or set DOMSCAPE_CLOUDFLARED_BIN)";
      return res;
    }
    const std::string app_origin = parsed_target->origin;
    const int login_timeout = std::clamp(opts.timeout_ms, 3000, 600000);
    std::string login_out, login_err;
    int login_rc = -1;
    if (!run_cmd_capture(cf_bin,
                         {cf_bin, "access", "login", "--auto-close", "--quiet", app_origin},
                         login_timeout, &login_out, &login_err, &login_rc)) {
      res.error = "Timed out waiting for cloudflared access login";
      return res;
    }
    if (login_rc != 0) {
      std::string detail = trim_ws(login_err.empty() ? login_out : login_err);
      res.error = "cloudflared access login failed (rc=" + std::to_string(login_rc) + ")" +
                  (detail.empty() ? "" : (": " + detail));
      return res;
    }

    std::string tok_out, tok_err;
    int tok_rc = -1;
    if (!run_cmd_capture(cf_bin,
                         {cf_bin, "access", "token", "-app=" + app_origin},
                         15000, &tok_out, &tok_err, &tok_rc)) {
      res.error = "Timed out fetching JWT from cloudflared access token";
      return res;
    }
    std::string token = trim_ws(tok_out);
    bool bad_ws = false;
    for (unsigned char c : token) {
      if (std::isspace(c)) { bad_ws = true; break; }
    }
    if (tok_rc != 0 || token.empty() || bad_ws) {
      std::string detail = trim_ws(tok_err.empty() ? tok_out : tok_err);
      res.error = "cloudflared access token failed (rc=" + std::to_string(tok_rc) + ")" +
                  (detail.empty() ? "" : (": " + detail));
      return res;
    }

    Cookie cf_ck;
    cf_ck.name = "CF_Authorization";
    cf_ck.value = token;
    cf_ck.domain = target_host_lc;
    cf_ck.path = "/";
    cf_ck.host_only = true;
    cf_ck.secure = (parsed_target->scheme == "https");
    cf_ck.http_only = true;
    res.cookies.push_back(std::move(cf_ck));
    res.headers.emplace_back("cf-access-token", std::move(token));
    res.cookies_captured = res.cookies.size();
    res.final_url = opts.url;
    res.ok = true;
    res.elapsed_ms = static_cast<double>(steady_ms() - t0);
    return res;
  }

  if (!opts.headless_auto_test) {
    const char* disp = std::getenv("DISPLAY");
    const char* wdisp = std::getenv("WAYLAND_DISPLAY");
    if ((!disp || !*disp) && (!wdisp || !*wdisp)) {
      res.error = "No GUI display detected (DISPLAY and WAYLAND_DISPLAY are unset). "
                  "Run 'domscape login' from a desktop session, or use Service Tokens / import_session.";
      return res;
    }
  }

  const std::string browser_bin = GpuManager::find_browser_binary();
  if (browser_bin.empty()) {
    res.error = "No Chromium/Chrome binary found (install chromium/google-chrome or set DOMSCAPE_CHROME_BIN)";
    return res;
  }

  std::vector<std::pair<std::string, std::string>> env_overrides;
  std::vector<std::string> args = {
      browser_bin,
      "--remote-debugging-pipe",
      "--no-first-run",
      "--no-default-browser-check",
      "--disable-sync",
      "--window-size=1100,820",
  };
  if (opts.headless_auto_test) {
    auto gpus = GpuManager::detect_gpus();
    auto spec = GpuManager::build_launch_spec(opts.gpu.value_or(default_gpu), gpus);
    if (!spec.ok) {
      res.error = spec.error;
      return res;
    }
    args.push_back("--headless=new");
    args.push_back("--disable-background-networking");
    args.push_back("--disable-gpu-sandbox");
    args.push_back("--mute-audio");
    env_overrides = spec.env_overrides;
    for (const auto& fl : spec.chrome_flags) args.push_back(fl);
  } else {
    args.push_back("--new-window");
    if (opts.gpu.has_value()) {
      auto gpus = GpuManager::detect_gpus();
      auto spec = GpuManager::build_launch_spec(*opts.gpu, gpus);
      if (spec.ok) {
        env_overrides = spec.env_overrides;
        for (const auto& fl : spec.chrome_flags) args.push_back(fl);
      }
    }
  }

  append_chromium_proxy_args(cfg, args);
  append_allowlist_args(firewall, args);
  const int timeout_ms = std::clamp(opts.timeout_ms, 3000, 600000);
  const int settle_ms = std::clamp(opts.settle_ms, 0, 5000);

  CdpSession cdp;
  cdp.policy = &policy;
  cdp.firewall = firewall;
  cdp.block_noise = false;
  cdp.deadline = t0 + timeout_ms;

  std::string err;
  if (!cdp.spawn(browser_bin, "/tmp/domscape-login-XXXXXX", std::move(args), env_overrides, &err)) {
    res.error = err;
    return res;
  }

  auto fail = [&](const std::string& msg) -> InteractiveLoginResult {
    cdp.close_cleanly();
    res.ok = false;
    res.error = msg;
    res.elapsed_ms = static_cast<double>(steady_ms() - t0);
    return res;
  };

  if (!cdp.attach_page(!opts.headless_auto_test, &err)) return fail(err);
  cdp.apply_cookies(existing_cookies);

  cdp.saw_load_event = false;
  auto r_nav = cdp.recv_until(cdp.send("Page.navigate", Json::object({{"url", opts.url}}), cdp.sid),
                              "", std::min(cdp.deadline, steady_ms() + 15000));
  if (!cdp.ssrf_blocked_error.empty()) return fail(cdp.ssrf_blocked_error);
  if (!r_nav || !r_nav->contains("result")) return fail("Page.navigate timed out");
  if (std::string err_text = (*r_nav)["result"].value_str("errorText"); !err_text.empty()) {
    return fail("Navigation failed: " + err_text);
  }

  const std::string want_cookie_lc = to_lower_str(opts.success_cookie_name);
  bool saw_auth_hop = false;
  std::string final_url;
  bool completed = false;

  while (steady_ms() < cdp.deadline) {
    if (cdp.guard.is_exited()) {
      return fail("Login browser window was closed before authentication completed");
    }
    if (!cdp.ssrf_blocked_error.empty()) return fail(cdp.ssrf_blocked_error);

    std::string cur_url;
    if (auto ev = cdp.eval_js("String(location.href)", false, 2000);
        ev && ev->contains("result") && (*ev)["result"].contains("value") &&
        (*ev)["result"]["value"].is_string()) {
      cur_url = (*ev)["result"]["value"].as_string_ref();
    }

    if (!cur_url.empty() && cur_url != "about:blank") {
      if (auto pu = parse_url(cur_url)) {
        std::string cur_host_lc = to_lower_str(pu->host);
        std::string cur_path_lc = to_lower_str(pu->path);
        bool on_login = is_login_location(cur_host_lc, cur_path_lc, target_host_lc);
        if (on_login) saw_auth_hop = true;

        auto cks = cdp.read_all_cookies(2000);
        bool has_target_cookie = false;
        bool has_cf_auth_cookie = false;
        bool has_named_cookie = want_cookie_lc.empty();
        for (const auto& c : cks) {
          if (cookie_domain_matches(target_host_lc, c.domain)) {
            has_target_cookie = true;
            std::string cn_lc = to_lower_str(c.name);
            if (cn_lc == "cf_authorization") has_cf_auth_cookie = true;
            if (!want_cookie_lc.empty() && cn_lc == want_cookie_lc) has_named_cookie = true;
          }
        }

        bool cond = false;
        if (!opts.success_url_contains.empty()) {
          cond = (cur_url.find(opts.success_url_contains) != std::string::npos) && has_named_cookie;
        } else if (!want_cookie_lc.empty()) {
          cond = has_named_cookie && !on_login;
        } else {
          cond = (cur_host_lc == target_host_lc) && !on_login &&
                 (saw_auth_hop || has_cf_auth_cookie || (cdp.saw_load_event && has_target_cookie));
        }

        if (cond && !opts.wait_for_selector.empty()) {
          std::string sel_js = "!!document.querySelector(" + js_string_literal(opts.wait_for_selector) + ")";
          auto sev = cdp.eval_js(sel_js, false, 2000);
          cond = sev && sev->contains("result") && (*sev)["result"].value_bool("value", false);
        }

        if (cond) {
          final_url = cur_url;
          completed = true;
          break;
        }
      }
    }
    cdp.pump_for(350);
  }

  if (!completed) {
    return fail("Timed out waiting for interactive login to complete");
  }

  if (settle_ms > 0) cdp.pump_for(settle_ms);
  if (!cdp.ssrf_blocked_error.empty()) return fail(cdp.ssrf_blocked_error);

  if (auto ev_u = cdp.eval_js("String(location.href)", false, 2000);
      ev_u && ev_u->contains("result") && (*ev_u)["result"].contains("value") &&
      (*ev_u)["result"]["value"].is_string()) {
    final_url = (*ev_u)["result"]["value"].as_string_ref();
  }

  res.final_url = final_url.empty() ? opts.url : final_url;
  res.cookies = cdp.read_all_cookies(5000);
  res.cookies_captured = res.cookies.size();

  // Capture localStorage and sessionStorage (bounded to 200 keys / 256 KB).
  static constexpr const char* kReadStorageJs = R"JS((() => {
    const read = (st) => {
      const out = {};
      let bytes = 0;
      try {
        for (let i = 0; i < Math.min(st.length, 200); i++) {
          const k = st.key(i);
          if (k == null) continue;
          const v = st.getItem(k);
          if (v == null) continue;
          bytes += k.length + v.length;
          if (bytes > 262144) break;
          out[k] = v;
        }
      } catch (e) {}
      return out;
    };
    return {ls: read(window.localStorage), ss: read(window.sessionStorage)};
  })())JS";
  if (auto sev = cdp.eval_js(kReadStorageJs, false, 3000);
      sev && sev->contains("result") && (*sev)["result"].contains("value") &&
      (*sev)["result"]["value"].is_object()) {
    const Json& sv = (*sev)["result"]["value"];
    if (sv.contains("ls") && sv["ls"].is_object()) {
      for (const auto& [k, v] : sv["ls"].as_object()) {
        if (v.is_string()) res.local_storage[k] = v.as_string_ref();
      }
    }
    if (sv.contains("ss") && sv["ss"].is_object()) {
      for (const auto& [k, v] : sv["ss"].as_object()) {
        if (v.is_string()) res.session_storage[k] = v.as_string_ref();
      }
    }
  }
  res.local_storage_keys = res.local_storage.size();
  res.session_storage_keys = res.session_storage.size();

  cdp.close_cleanly();
  res.ok = true;
  res.elapsed_ms = static_cast<double>(steady_ms() - t0);
  return res;
}

struct VisualSession::Impl {
  CdpSession cdp;
  const SecurityPolicy* policy = nullptr;
  std::string gpu_selected;
  std::string gpu_device_name;
  std::string last_url;
  std::mutex mu;
  int width = 1280;
  int height = 720;

  ~Impl() { cdp.close_cleanly(); }

  bool resolve_selector_center(const std::string& selector, double& out_x, double& out_y) {
    std::string expr =
        "(() => { const el = document.querySelector(" + js_string_literal(selector) +
        "); if (!el) return null; el.scrollIntoView({block:'center',inline:'center'}); "
        "const r = el.getBoundingClientRect(); "
        "return {x: r.left + r.width * 0.5, y: r.top + r.height * 0.5, w: r.width, h: r.height}; })()";
    auto r = cdp.eval_js(expr, false, 3000);
    if (!r || !r->contains("result") || !(*r)["result"].contains("value") ||
        !(*r)["result"]["value"].is_object()) {
      return false;
    }
    const Json& v = (*r)["result"]["value"];
    out_x = v.value_double("x", 0.0);
    out_y = v.value_double("y", 0.0);
    return true;
  }

  void fill_page_summary(VisualActionResult& res) {
    auto r = cdp.eval_js(
        "(() => ({url: String(location.href||''), title: String(document.title||''), "
        "text: String((document.body && document.body.innerText)||'').slice(0, 4000)}))()",
        false, 3000);
    if (r && r->contains("result") && (*r)["result"].contains("value") &&
        (*r)["result"]["value"].is_object()) {
      const Json& v = (*r)["result"]["value"];
      res.url = v.value_str("url");
      res.title = v.value_str("title");
      res.text = v.value_str("text");
      last_url = res.url;
    }
  }

  void fill_interactive_snapshot(VisualActionResult& res) {
    static constexpr const char* kSnapJs = R"JS((() => {
      const els = [];
      const q = document.querySelectorAll('button,a[href],input,textarea,select,canvas,[role="button"],[role="slider"]');
      for (let i = 0; i < q.length && els.length < 80; ++i) {
        const el = q[i];
        const r = el.getBoundingClientRect();
        if (r.width <= 0 || r.height <= 0) continue;
        const lbl = (el.innerText || el.value || el.getAttribute('aria-label') || el.getAttribute('placeholder') || el.id || '').trim().slice(0, 60);
        els.push(el.tagName.toLowerCase() + (el.id ? ('#' + el.id) : '') + ' [' + Math.round(r.left) + ',' + Math.round(r.top) + ',' + Math.round(r.width) + 'x' + Math.round(r.height) + '] ' + lbl);
      }
      return {
        url: String(location.href || ''),
        title: String(document.title || ''),
        text: String((document.body && document.body.innerText) || '').slice(0, 4000),
        elements: els.join('\n')
      };
    })())JS";
    auto r = cdp.eval_js(kSnapJs, false, 4000);
    if (r && r->contains("result") && (*r)["result"].contains("value") &&
        (*r)["result"]["value"].is_object()) {
      const Json& v = (*r)["result"]["value"];
      res.url = v.value_str("url");
      res.title = v.value_str("title");
      last_url = res.url;
      std::string elems = v.value_str("elements");
      res.text = elems.empty() ? v.value_str("text") : (elems + "\n---\n" + v.value_str("text"));
    }
  }

  void dispatch_key(const std::string& key_name) {
    int vk = 0;
    std::string code = key_name;
    std::string text;
    if (key_name == "Enter") { vk = 13; code = "Enter"; text = "\r"; }
    else if (key_name == "Tab") { vk = 9; code = "Tab"; }
    else if (key_name == "Escape" || key_name == "Esc") { vk = 27; code = "Escape"; }
    else if (key_name == "Backspace") { vk = 8; code = "Backspace"; }
    else if (key_name == "ArrowDown") { vk = 40; code = "ArrowDown"; }
    else if (key_name == "ArrowUp") { vk = 38; code = "ArrowUp"; }
    else if (key_name == "ArrowLeft") { vk = 37; code = "ArrowLeft"; }
    else if (key_name == "ArrowRight") { vk = 39; code = "ArrowRight"; }
    else if (key_name == " ") { vk = 32; code = "Space"; text = " "; }
    else if (key_name.size() == 1) {
      unsigned char ch = static_cast<unsigned char>(key_name[0]);
      vk = static_cast<int>(std::toupper(ch));
      text = key_name;
    }
    Json down = Json::object({
        {"type", "keyDown"},
        {"key", key_name},
        {"code", code},
        {"windowsVirtualKeyCode", vk},
    });
    if (!text.empty()) down["text"] = text;
    cdp.recv_until(cdp.send("Input.dispatchKeyEvent", down, cdp.sid), "", cdp.deadline);
    cdp.recv_until(cdp.send("Input.dispatchKeyEvent",
                            Json::object({
                                {"type", "keyUp"},
                                {"key", key_name},
                                {"code", code},
                                {"windowsVirtualKeyCode", vk},
                            }),
                            cdp.sid),
                   "", cdp.deadline);
  }
};

VisualSession::VisualSession(std::unique_ptr<Impl> impl) : impl_(std::move(impl)) {}
VisualSession::~VisualSession() = default;

const std::string& VisualSession::gpu_selected() const {
  return impl_->gpu_selected;
}

const std::string& VisualSession::gpu_device_name() const {
  return impl_->gpu_device_name;
}

std::unique_ptr<VisualSession> VisualSession::open(
    const VisualSessionOptions& opts,
    const BrowserConfig& cfg,
    const SecurityPolicy& policy,
    GpuPreference default_gpu,
    const std::vector<Cookie>& cookies,
    const FirewallContext& firewall,
    const std::map<std::string, std::string>& local_storage,
    VisualActionResult* out_result) {
  const int64_t t0 = steady_ms();
  VisualActionResult res;
  res.url = opts.url;

  if (opts.url.empty()) {
    res.error = "Missing URL for visual session";
    if (out_result) *out_result = std::move(res);
    return nullptr;
  }
  PolicyDecision pd = policy.check_url_string(opts.url, true);
  if (!pd.allowed) {
    res.error = "SSRF blocked: " + pd.reason;
    if (out_result) *out_result = std::move(res);
    return nullptr;
  }

  GpuPreference req_gpu = opts.gpu.value_or(default_gpu);
  const auto gpus = GpuManager::detect_gpus();
  const auto spec = GpuManager::build_launch_spec(req_gpu, gpus);
  if (!spec.ok) {
    res.error = spec.error;
    if (out_result) *out_result = std::move(res);
    return nullptr;
  }
  const std::string browser_bin = GpuManager::find_browser_binary();
  if (browser_bin.empty()) {
    res.error = "No Chromium/Chrome binary found";
    if (out_result) *out_result = std::move(res);
    return nullptr;
  }

  auto impl = std::make_unique<Impl>();
  impl->policy = &policy;
  impl->gpu_selected = spec.selected_vendor;
  impl->gpu_device_name = spec.device_name;
  impl->width = std::clamp(opts.width, 64, 4096);
  impl->height = std::clamp(opts.height, 64, 4096);
  const double scale = std::clamp(opts.scale, 0.5, 3.0);
  const int timeout_ms = std::clamp(opts.timeout_ms, 2000, 60000);

  std::vector<std::string> args = {
      browser_bin,
      "--headless=new",
      "--remote-debugging-pipe",
      "--no-first-run",
      "--no-default-browser-check",
      "--disable-extensions",
      "--disable-sync",
      "--disable-background-networking",
      "--disable-gpu-sandbox",
      "--hide-scrollbars",
      "--mute-audio",
      "--window-size=" + std::to_string(impl->width) + "," + std::to_string(impl->height),
  };
  append_chromium_proxy_args(cfg, args);
  append_allowlist_args(firewall, args);
  for (const auto& fl : spec.chrome_flags) args.push_back(fl);

  impl->cdp.policy = &policy;
  impl->cdp.firewall = firewall;
  impl->cdp.block_noise = true;
  impl->cdp.deadline = t0 + timeout_ms;
  std::string err;
  if (!impl->cdp.spawn(browser_bin, "/tmp/domscape-vis-sess-XXXXXX", std::move(args),
                       spec.env_overrides, &err) ||
      !impl->cdp.attach_page(false, &err)) {
    res.error = err;
    if (out_result) *out_result = std::move(res);
    return nullptr;
  }

  impl->cdp.recv_until(impl->cdp.send("Emulation.setDeviceMetricsOverride",
                                      Json::object({
                                          {"width", impl->width},
                                          {"height", impl->height},
                                          {"deviceScaleFactor", scale},
                                          {"mobile", false},
                                      }),
                                      impl->cdp.sid),
                       "", impl->cdp.deadline);
  impl->cdp.apply_cookies(cookies);

  if (!local_storage.empty()) {
    if (auto pu = parse_url(opts.url)) {
      Json ls_obj = Json::object();
      for (const auto& [k, v] : local_storage) ls_obj.set(k, v);
      std::string seed_js =
          "try { if (location.origin === " +
          js_string_literal(pu->origin) + ") { const __ls = " + ls_obj.dump() +
          "; for (const [k,v] of Object.entries(__ls)) localStorage.setItem(k,v); } } catch(e){}";
      impl->cdp.recv_until(impl->cdp.send("Page.addScriptToEvaluateOnNewDocument",
                                          Json::object({{"source", seed_js}}), impl->cdp.sid),
                           "", impl->cdp.deadline);
    }
  }

  impl->cdp.saw_load_event = false;
  auto r_nav = impl->cdp.recv_until(
      impl->cdp.send("Page.navigate", Json::object({{"url", opts.url}}), impl->cdp.sid),
      "", impl->cdp.deadline);
  if (!impl->cdp.ssrf_blocked_error.empty()) {
    res.error = impl->cdp.ssrf_blocked_error;
    if (out_result) *out_result = std::move(res);
    return nullptr;
  }
  if (!r_nav || !r_nav->contains("result")) {
    res.error = "Visual session navigation timed out";
    if (out_result) *out_result = std::move(res);
    return nullptr;
  }
  if (!impl->cdp.saw_load_event) {
    impl->cdp.recv_until(-1, "Page.loadEventFired", impl->cdp.deadline);
    if (!impl->cdp.ssrf_blocked_error.empty()) {
      res.error = impl->cdp.ssrf_blocked_error;
      if (out_result) *out_result = std::move(res);
      return nullptr;
    }
  }
  if (opts.wait_ms > 0) {
    impl->cdp.pump_for(std::clamp(opts.wait_ms, 0, 10000));
    if (!impl->cdp.ssrf_blocked_error.empty()) {
      res.error = impl->cdp.ssrf_blocked_error;
      if (out_result) *out_result = std::move(res);
      return nullptr;
    }
  }

  res.ok = true;
  res.gpu_selected = impl->gpu_selected;
  res.gpu_device_name = impl->gpu_device_name;
  res.width = impl->width;
  res.height = impl->height;
  impl->fill_interactive_snapshot(res);
  if (opts.return_screenshot) {
    auto sr = impl->cdp.recv_until(
        impl->cdp.send("Page.captureScreenshot", Json::object({{"format", "png"}}), impl->cdp.sid),
        "", steady_ms() + 10000);
    if (sr && sr->contains("result")) {
      std::string b64 = (*sr)["result"].value_str("data");
      res.base64_data = b64;
      res.image_bytes = base64_decode(b64).size();
      res.format = "png";
      res.mime_type = "image/png";
    }
  }
  res.elapsed_ms = static_cast<double>(steady_ms() - t0);
  if (out_result) *out_result = std::move(res);
  return std::unique_ptr<VisualSession>(new VisualSession(std::move(impl)));
}

VisualActionResult VisualSession::act(const VisualActionRequest& req) {
  std::lock_guard<std::mutex> lk(impl_->mu);
  const int64_t t0 = steady_ms();
  impl_->cdp.deadline = t0 + 20000;
  impl_->cdp.ssrf_blocked_error.clear();

  VisualActionResult res;
  res.visual_session_id = req.visual_session_id;
  res.gpu_selected = impl_->gpu_selected;
  res.gpu_device_name = impl_->gpu_device_name;
  res.width = impl_->width;
  res.height = impl_->height;

  std::string op = to_lower_str(req.op);
  if (op == "click") {
    double cx = req.x, cy = req.y;
    if (!req.selector.empty()) {
      if (!impl_->resolve_selector_center(req.selector, cx, cy)) {
        res.error = "Selector not found: " + req.selector;
        return res;
      }
    }
    impl_->cdp.recv_until(impl_->cdp.send("Input.dispatchMouseEvent",
                                          Json::object({{"type", "mouseMoved"}, {"x", cx}, {"y", cy}}),
                                          impl_->cdp.sid),
                          "", impl_->cdp.deadline);
    impl_->cdp.recv_until(impl_->cdp.send("Input.dispatchMouseEvent",
                                          Json::object({{"type", "mousePressed"}, {"x", cx}, {"y", cy},
                                                        {"button", "left"}, {"clickCount", 1}}),
                                          impl_->cdp.sid),
                          "", impl_->cdp.deadline);
    impl_->cdp.recv_until(impl_->cdp.send("Input.dispatchMouseEvent",
                                          Json::object({{"type", "mouseReleased"}, {"x", cx}, {"y", cy},
                                                        {"button", "left"}, {"clickCount", 1}}),
                                          impl_->cdp.sid),
                          "", impl_->cdp.deadline);
  } else if (op == "drag") {
    double x0 = req.x, y0 = req.y;
    if (!req.selector.empty()) {
      if (!impl_->resolve_selector_center(req.selector, x0, y0)) {
        res.error = "Drag source selector not found: " + req.selector;
        return res;
      }
    }
    impl_->cdp.recv_until(impl_->cdp.send("Input.dispatchMouseEvent",
                                          Json::object({{"type", "mouseMoved"}, {"x", x0}, {"y", y0}}),
                                          impl_->cdp.sid),
                          "", impl_->cdp.deadline);
    impl_->cdp.recv_until(impl_->cdp.send("Input.dispatchMouseEvent",
                                          Json::object({{"type", "mousePressed"}, {"x", x0}, {"y", y0},
                                                        {"button", "left"}, {"clickCount", 1}}),
                                          impl_->cdp.sid),
                          "", impl_->cdp.deadline);
    constexpr int kSteps = 5;
    for (int s = 1; s <= kSteps; ++s) {
      double t = static_cast<double>(s) / kSteps;
      double mx = x0 + (req.to_x - x0) * t;
      double my = y0 + (req.to_y - y0) * t;
      impl_->cdp.recv_until(impl_->cdp.send("Input.dispatchMouseEvent",
                                            Json::object({{"type", "mouseMoved"}, {"x", mx}, {"y", my},
                                                          {"button", "left"}}),
                                            impl_->cdp.sid),
                            "", impl_->cdp.deadline);
    }
    impl_->cdp.recv_until(impl_->cdp.send("Input.dispatchMouseEvent",
                                          Json::object({{"type", "mouseReleased"}, {"x", req.to_x},
                                                        {"y", req.to_y}, {"button", "left"},
                                                        {"clickCount", 1}}),
                                          impl_->cdp.sid),
                          "", impl_->cdp.deadline);
  } else if (op == "type") {
    if (!req.selector.empty()) {
      impl_->cdp.eval_js("(() => { const el = document.querySelector(" +
                             js_string_literal(req.selector) +
                             "); if (el) { el.focus(); return true; } return false; })()",
                         false, 3000);
    }
    impl_->cdp.recv_until(impl_->cdp.send("Input.insertText",
                                          Json::object({{"text", req.value}}), impl_->cdp.sid),
                          "", impl_->cdp.deadline);
  } else if (op == "press_key") {
    impl_->dispatch_key(req.key.empty() ? req.value : req.key);
  } else if (op == "scroll") {
    double sx = req.has_coords ? req.x : (impl_->width * 0.5);
    double sy = req.has_coords ? req.y : (impl_->height * 0.5);
    impl_->cdp.recv_until(impl_->cdp.send("Input.dispatchMouseEvent",
                                          Json::object({{"type", "mouseWheel"}, {"x", sx}, {"y", sy},
                                                        {"deltaX", req.delta_x},
                                                        {"deltaY", req.delta_y}}),
                                          impl_->cdp.sid),
                          "", impl_->cdp.deadline);
  } else if (op == "navigate") {
    if (impl_->policy) {
      PolicyDecision pd = impl_->policy->check_url_string(req.url, true);
      if (!pd.allowed) {
        res.error = "SSRF blocked: " + pd.reason;
        return res;
      }
    }
    impl_->cdp.saw_load_event = false;
    auto r_nav = impl_->cdp.recv_until(
        impl_->cdp.send("Page.navigate", Json::object({{"url", req.url}}), impl_->cdp.sid),
        "", impl_->cdp.deadline);
    if (!impl_->cdp.ssrf_blocked_error.empty()) {
      res.error = impl_->cdp.ssrf_blocked_error;
      return res;
    }
    if (!r_nav || !r_nav->contains("result")) {
      res.error = "Navigate timed out";
      return res;
    }
    if (!impl_->cdp.saw_load_event) {
      impl_->cdp.recv_until(-1, "Page.loadEventFired", impl_->cdp.deadline);
      if (!impl_->cdp.ssrf_blocked_error.empty()) {
        res.error = impl_->cdp.ssrf_blocked_error;
        return res;
      }
    }
  } else if (op == "eval") {
    auto r = impl_->cdp.eval_js(req.expression, /*await_promise=*/true, 10000);
    if (r && r->contains("result")) {
      const Json& rv = (*r)["result"];
      if (rv.contains("value")) {
        res.eval_result = rv["value"].is_string() ? rv["value"].as_string_ref() : rv["value"].dump();
      } else if (rv.contains("description")) {
        res.eval_result = rv.value_str("description");
      }
    }
  } else if (op == "snapshot") {
    impl_->fill_interactive_snapshot(res);
  } else if (op == "screenshot") {
    std::string fmt = normalize_format(req.format);
    Json sp = Json::object({{"format", fmt}});
    if (fmt == "jpeg" || fmt == "webp") sp["quality"] = std::clamp(req.quality, 1, 100);
    if (req.full_page) sp["captureBeyondViewport"] = true;
    auto sr = impl_->cdp.recv_until(impl_->cdp.send("Page.captureScreenshot", sp, impl_->cdp.sid),
                                    "", impl_->cdp.deadline);
    if (!sr || !sr->contains("result")) {
      res.error = "Page.captureScreenshot failed";
      return res;
    }
    std::string b64 = (*sr)["result"].value_str("data");
    auto bytes = base64_decode(b64);
    res.format = fmt;
    res.mime_type = mime_for_format(fmt);
    res.image_bytes = bytes.size();
    if (!req.output_path.empty()) {
      std::error_code ec;
      fs::path p(req.output_path);
      if (p.has_parent_path()) fs::create_directories(p.parent_path(), ec);
      std::ofstream ofs(req.output_path, std::ios::binary | std::ios::trunc);
      ofs.write(reinterpret_cast<const char*>(bytes.data()), static_cast<std::streamsize>(bytes.size()));
      res.saved_path = req.output_path;
    }
    if (req.return_base64 || req.output_path.empty()) {
      res.base64_data = std::move(b64);
    }
  } else {
    res.error = "Unknown visual op: " + req.op;
    return res;
  }

  if (req.wait_ms > 0 && op != "eval" && op != "snapshot" && op != "screenshot") {
    impl_->cdp.pump_for(std::clamp(req.wait_ms, 0, 5000));
    if (!impl_->cdp.ssrf_blocked_error.empty()) {
      res.error = impl_->cdp.ssrf_blocked_error;
      return res;
    }
  }
  if (op != "snapshot") impl_->fill_page_summary(res);
  res.ok = true;
  res.elapsed_ms = static_cast<double>(steady_ms() - t0);
  return res;
}

void VisualSession::export_state(std::vector<Cookie>& cookies_out,
                                 std::map<std::string, std::string>& ls_out,
                                 std::string& ls_origin_out) {
  std::lock_guard<std::mutex> lk(impl_->mu);
  impl_->cdp.deadline = steady_ms() + 5000;
  cookies_out = impl_->cdp.read_all_cookies(4000);
  ls_out.clear();
  auto r = impl_->cdp.eval_js(
      "(() => { const o={}; try{ let b=0; for(let i=0;i<localStorage.length;++i){"
      "const k=localStorage.key(i),v=localStorage.getItem(k)||''; b+=k.length+v.length;"
      "if(b>262144)break; o[k]=v;} }catch(e){} return {origin:location.origin,items:o}; })()",
      false, 3000);
  if (r && r->contains("result") && (*r)["result"].contains("value") &&
      (*r)["result"]["value"].is_object()) {
    const Json& val = (*r)["result"]["value"];
    ls_origin_out = val.value_str("origin");
    if (val.contains("items") && val["items"].is_object()) {
      for (const auto& [k, v] : val["items"].as_object()) {
        if (v.is_string()) ls_out[k] = v.as_string_ref();
      }
    }
  }
}

}  // namespace aib
