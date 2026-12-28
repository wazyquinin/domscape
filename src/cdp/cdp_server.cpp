#include "cdp/cdp_server.hpp"

#include "core/json.hpp"
#include "core/url.hpp"
#include "net/poller.hpp"
#include "net/websocket.hpp"

#include <openssl/crypto.h>

#include <arpa/inet.h>
#include <cerrno>
#include <chrono>
#include <cstring>
#include <fcntl.h>
#include <iostream>
#include <netdb.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>
#include <unordered_map>
#include <set>

namespace aib {

namespace {

bool set_nonblock_cloexec(int fd) {
  int fl = ::fcntl(fd, F_GETFL, 0);
  if (fl >= 0) ::fcntl(fd, F_SETFL, fl | O_NONBLOCK);
  int fdfl = ::fcntl(fd, F_GETFD, 0);
  if (fdfl >= 0) ::fcntl(fd, F_SETFD, fdfl | FD_CLOEXEC);
  return true;
}

std::string to_lower_cdp(std::string_view s) {
  std::string out(s);
  for (char& c : out) {
    if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
  }
  return out;
}

std::string_view trim_cdp(std::string_view s) {
  while (!s.empty() && (s.front() == ' ' || s.front() == '\t' || s.front() == '\r' || s.front() == '\n')) {
    s.remove_prefix(1);
  }
  while (!s.empty() && (s.back() == ' ' || s.back() == '\t' || s.back() == '\r' || s.back() == '\n')) {
    s.remove_suffix(1);
  }
  return s;
}

bool is_loopback_bind(std::string_view host) {
  std::string h = to_lower_cdp(host);
  return h == "127.0.0.1" || h == "localhost" || h == "::1" || h == "[::1]";
}

bool is_allowed_host_header(std::string_view raw_host, std::string_view bind_host) {
  if (!is_loopback_bind(bind_host)) return true;
  std::string h = to_lower_cdp(trim_cdp(raw_host));
  if (h.empty()) return false;
  if (h.front() == '[') {
    size_t close = h.find(']');
    if (close == std::string::npos) return false;
    h = h.substr(0, close + 1);
  } else {
    size_t colon = h.find(':');
    if (colon != std::string::npos) h = h.substr(0, colon);
  }
  return h == "127.0.0.1" || h == "localhost" || h == "[::1]" || h == "::1";
}

// Web pages can reach a loopback port too. Browsers label such requests; CDP clients do not.
bool is_from_web_page(std::string_view origin, std::string_view fetch_site, std::string_view host) {
  if (fetch_site == "cross-site" || fetch_site == "same-site") return true;
  return !origin.empty() && to_lower_cdp(origin) != "http://" + to_lower_cdp(host);
}

// Accepts "Authorization: Bearer <token>" or, for clients that cannot set headers, "?token=<token>".
bool has_token(std::string_view authorization, std::string_view query, std::string_view token) {
  auto same = [&](std::string_view v) {
    return v.size() == token.size() && CRYPTO_memcmp(v.data(), token.data(), v.size()) == 0;
  };
  if (to_lower_cdp(authorization.substr(0, 7)) == "bearer " && same(trim_cdp(authorization.substr(7)))) {
    return true;
  }
  while (!query.empty()) {
    const size_t amp = query.find('&');
    const std::string_view part = query.substr(0, amp);
    if (part.starts_with("token=") && same(part.substr(6))) return true;
    query = amp == std::string_view::npos ? std::string_view{} : query.substr(amp + 1);
  }
  return false;
}

double now_sec_cdp() {
  using namespace std::chrono;
  return duration_cast<duration<double>>(system_clock::now().time_since_epoch()).count();
}

std::string build_http_response(int status,
                                std::string_view reason,
                                std::string_view content_type,
                                std::string_view body) {
  std::string out;
  out.reserve(body.size() + 160);
  out += "HTTP/1.1 " + std::to_string(status) + " " + std::string(reason) + "\r\n";
  out += "Content-Type: " + std::string(content_type) + "\r\n";
  out += "Content-Length: " + std::to_string(body.size()) + "\r\n";
  out += "Connection: close\r\n\r\n";
  out.append(body.data(), body.size());
  return out;
}

struct SessionState {
  std::string tab_id;
  std::string browser_context_id;
  bool page_enabled = false;
  bool lifecycle_enabled = false;
  bool runtime_enabled = false;
  bool dom_enabled = false;
  bool network_enabled = false;
  bool cache_disabled = false;
  bool ax_enabled = false;
  uint64_t document_id = 0;  // the page and URL this client was last told about
  std::string url;
  std::unordered_set<uint32_t> known_nodes;  // DOM nodes this client has been told about
  std::vector<std::string> worlds;  // names of the "isolated" contexts; they share the page's own
};

constexpr size_t kMaxWorlds = 63;

// Context 0 of a page is its main one, the others follow SessionState::worlds.
int64_t context_id(uint64_t document_id, size_t world) {
  return static_cast<int64_t>(document_id * (kMaxWorlds + 1) + world);
}

void remember_nodes(const Json& node, std::unordered_set<uint32_t>& known) {
  known.insert(static_cast<uint32_t>(node.value_int("nodeId", 0)));
  if (const Json* children = node.find("children")) {
    for (size_t i = 0; i < children->size(); ++i) remember_nodes((*children)[i], known);
  }
}

struct ClientConn {
  int fd = -1;
  bool is_ws = false;
  bool close_after_flush = false;
  bool discover_targets = false;
  bool auto_attach_flatten = false;
  std::string bound_tab_id;
  std::string in_buf;
  std::string out_buf;
  std::string frag_buf;
  uint8_t frag_opcode = 0;
  bool frag_active = false;
  std::unordered_map<std::string, SessionState> sessions;
};

}  // namespace

CdpServer::CdpServer(BrowserEngine& engine, CdpServerConfig cfg)
    : engine_(engine), cfg_(std::move(cfg)) {}

CdpServer::~CdpServer() {
  stop();
  close_fds();
}

void CdpServer::close_fds() noexcept {
  if (listen_fd_ >= 0) {
    ::close(listen_fd_);
    listen_fd_ = -1;
  }
  if (wake_r_ >= 0) {
    ::close(wake_r_);
    wake_r_ = -1;
  }
  if (wake_w_ >= 0) {
    ::close(wake_w_);
    wake_w_ = -1;
  }
}

std::string CdpServer::ws_browser_url() const {
  std::string host = cfg_.host.find(':') != std::string::npos ? ("[" + cfg_.host + "]") : cfg_.host;
  return "ws://" + host + ":" + std::to_string(bound_port_) + "/devtools/browser/domscape";
}

bool CdpServer::start(std::string* err_out) {
  close_fds();
  stop_flag_.store(false);
  if (cfg_.token.size() < 16 && (!cfg_.token.empty() || !is_loopback_bind(cfg_.host))) {
    if (err_out) {
      *err_out = "set DOMSCAPE_CDP_TOKEN to a secret of at least 16 characters to listen on " + cfg_.host;
    }
    return false;
  }

  int pfd[2]{-1, -1};
  if (::pipe(pfd) != 0) {
    if (err_out) *err_out = "pipe() failed";
    return false;
  }
  wake_r_ = pfd[0];
  wake_w_ = pfd[1];
  set_nonblock_cloexec(wake_r_);
  set_nonblock_cloexec(wake_w_);

  struct addrinfo hints{};
  hints.ai_family = AF_UNSPEC;
  hints.ai_socktype = SOCK_STREAM;
  hints.ai_flags = AI_PASSIVE;
  std::string port_str = std::to_string(cfg_.port);
  struct addrinfo* res = nullptr;
  int gai = ::getaddrinfo(cfg_.host.c_str(), port_str.c_str(), &hints, &res);
  if (gai != 0 || !res) {
    if (err_out) *err_out = std::string("getaddrinfo failed: ") + ::gai_strerror(gai);
    close_fds();
    return false;
  }

  int lfd = -1;
  for (auto* p = res; p; p = p->ai_next) {
    lfd = ::socket(p->ai_family, p->ai_socktype, p->ai_protocol);
    if (lfd < 0) continue;
    int one = 1;
    ::setsockopt(lfd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    set_nonblock_cloexec(lfd);
    if (::bind(lfd, p->ai_addr, p->ai_addrlen) == 0 && ::listen(lfd, 64) == 0) {
      break;
    }
    ::close(lfd);
    lfd = -1;
  }
  ::freeaddrinfo(res);
  if (lfd < 0) {
    if (err_out) *err_out = "failed to bind/listen on " + cfg_.host + ":" + port_str;
    close_fds();
    return false;
  }

  struct sockaddr_storage ss{};
  socklen_t slen = sizeof(ss);
  if (::getsockname(lfd, reinterpret_cast<struct sockaddr*>(&ss), &slen) == 0) {
    if (ss.ss_family == AF_INET) {
      bound_port_ = ntohs(reinterpret_cast<struct sockaddr_in*>(&ss)->sin_port);
    } else if (ss.ss_family == AF_INET6) {
      bound_port_ = ntohs(reinterpret_cast<struct sockaddr_in6*>(&ss)->sin6_port);
    }
  } else {
    bound_port_ = cfg_.port;
  }
  listen_fd_ = lfd;

  if (cfg_.print_ready_line) {
    std::cout << "CDP_LISTENING " << ws_browser_url() << "\n" << std::flush;
  }
  return true;
}

void CdpServer::stop() {
  stop_flag_.store(true);
  if (wake_w_ >= 0) {
    char b = 1;
    ssize_t ignored = ::write(wake_w_, &b, 1);
    (void)ignored;
  }
}

int CdpServer::run() {
  if (listen_fd_ < 0) {
    std::string err;
    if (!start(&err)) {
      std::cerr << "CDP server error: " << err << "\n";
      return 2;
    }
  }

  Poller poller;
  if (!poller.open()) {
    std::cerr << "CDP server error: failed to initialize poller\n";
    return 2;
  }
  poller.add(listen_fd_, Poller::kRead);
  poller.add(wake_r_, Poller::kRead);

  std::unordered_map<int, ClientConn> conns;
  uint64_t next_session_seq = 1;
  std::set<std::string> contexts;
  uint64_t next_ctx_seq = 1;
  uint64_t next_script_seq = 1;

  auto host_for_url = [&]() {
    return cfg_.host.find(':') != std::string::npos ? ("[" + cfg_.host + "]") : cfg_.host;
  };
  auto add_session = [&](ClientConn& c, const TabInfo& ti, const std::string& ctx_id) {
    std::string id = "s_" + std::to_string(next_session_seq++);
    SessionState& state = c.sessions[id];
    state.tab_id = ti.tab_id;
    state.browser_context_id = ctx_id;
    state.document_id = ti.document_id;
    state.url = ti.url;
    return id;
  };
  auto ws_page_url = [&](const std::string& tid) {
    return "ws://" + host_for_url() + ":" + std::to_string(bound_port_) + "/devtools/page/" + tid;
  };
  auto make_target_info = [&](const TabInfo& ti, const std::string& ctx_id = {}) {
    Json info = Json::object({
        {"targetId", ti.tab_id},
        {"type", "page"},
        {"title", ti.title},
        {"url", ti.url.empty() ? "about:blank" : ti.url},
        {"attached", false},
        {"canAccessOpener", false},
    });
    const auto& context = ctx_id.empty() ? ti.session_id : ctx_id;
    info.set("browserContextId", contexts.contains(context) ? context : "default");
    return info;
  };
  auto make_http_target = [&](const TabInfo& ti) {
    return Json::object({
        {"description", ""},
        {"devtoolsFrontendUrl", ""},
        {"id", ti.tab_id},
        {"title", ti.title},
        {"type", "page"},
        {"url", ti.url.empty() ? "about:blank" : ti.url},
        {"webSocketDebuggerUrl", ws_page_url(ti.tab_id)},
    });
  };

  auto queue_raw = [&](ClientConn& c, std::string_view data) {
    c.out_buf.append(data.data(), data.size());
    poller.mod(c.fd, Poller::kRead | (c.out_buf.empty() ? 0u : Poller::kWrite));
  };
  auto queue_ws_json = [&](ClientConn& c, const Json& j) {
    queue_raw(c, ws_encode_frame(0x1, j.dump(), /*mask=*/false));
  };
  auto emit_event = [&](ClientConn& c,
                        const std::string& method,
                        Json params,
                        const std::string& sid = {}) {
    Json ev = Json::object({{"method", method}, {"params", std::move(params)}});
    if (!sid.empty()) ev.set("sessionId", sid);
    queue_ws_json(c, ev);
  };
  auto send_result = [&](ClientConn& c, const Json* id_val, Json result, const std::string& sid) {
    if (!id_val) return;
    Json resp = Json::object({{"id", *id_val}, {"result", std::move(result)}});
    if (!sid.empty()) resp.set("sessionId", sid);
    queue_ws_json(c, resp);
  };
  auto send_error = [&](ClientConn& c,
                        const Json* id_val,
                        int code,
                        const std::string& msg,
                        const std::string& sid) {
    if (!id_val) return;
    Json resp = Json::object({
        {"id", *id_val},
        {"error", Json::object({{"code", code}, {"message", msg}})},
    });
    if (!sid.empty()) resp.set("sessionId", sid);
    queue_ws_json(c, resp);
  };

  auto make_frame = [&](const TabInfo& ti) {
    const std::string url = ti.url.empty() ? "about:blank" : ti.url;
    auto parsed = parse_url(url);
    return Json::object({
        {"id", ti.tab_id},
        {"loaderId", std::to_string(ti.document_id)},
        {"url", url},
        {"domainAndRegistry", ""},
        {"securityOrigin", parsed ? parsed->origin : ""},
        {"mimeType", "text/html"},
    });
  };
  auto emit_context = [&](ClientConn& c, const std::string& sid, const TabInfo& ti, size_t world) {
    const int64_t id = context_id(ti.document_id, world);
    auto parsed = parse_url(ti.url);
    emit_event(c, "Runtime.executionContextCreated", Json::object({
        {"context", Json::object({
            {"id", id},
            {"uniqueId", std::to_string(id)},
            {"origin", parsed ? parsed->origin : ""},
            {"name", world == 0 ? "" : c.sessions[sid].worlds[world - 1]},
            {"auxData", Json::object({{"isDefault", world == 0},
                                      {"type", world == 0 ? "default" : "isolated"},
                                      {"frameId", ti.tab_id}})},
        })},
    }), sid);
  };
  // Returns the world's index, adding it the first time its name is used.
  auto add_world = [&](ClientConn& c, const std::string& sid, const TabInfo& ti,
                       const std::string& name) -> size_t {
    auto& worlds = c.sessions[sid].worlds;
    if (auto it = std::ranges::find(worlds, name); it != worlds.end()) {
      return static_cast<size_t>(it - worlds.begin()) + 1;
    }
    if (worlds.size() >= kMaxWorlds) throw std::length_error("isolated world limit reached");
    worlds.push_back(name);
    if (c.sessions[sid].runtime_enabled) emit_context(c, sid, ti, worlds.size());
    return worlds.size();
  };
  auto lifecycle = [&](ClientConn& c, const std::string& sid, const SessionState& s,
                       const TabInfo& ti, const char* name) {
    if (!s.lifecycle_enabled) return;
    emit_event(c, "Page.lifecycleEvent", Json::object({
        {"frameId", ti.tab_id}, {"loaderId", std::to_string(ti.document_id)},
        {"name", name}, {"timestamp", now_sec_cdp()}}), sid);
  };
  auto report_ready = [&](ClientConn& c, const std::string& sid, const SessionState& s,
                          const TabInfo& ti) {
    const Json stamp = Json::object({{"timestamp", now_sec_cdp()}});
    if (s.page_enabled) emit_event(c, "Page.domContentEventFired", stamp, sid);
    lifecycle(c, sid, s, ti, "DOMContentLoaded");
    if (s.page_enabled) emit_event(c, "Page.loadEventFired", stamp, sid);
    for (const char* name : {"load", "networkAlmostIdle", "networkIdle"}) lifecycle(c, sid, s, ti, name);
  };
  auto report_page_events = [&](ClientConn& c, const std::string& sid, const SessionState& s,
                                const TabInfo& ti, const auto& events) {
    for (const auto& [type, text] : events) {
      if (type == "rewritten") {
        report_ready(c, sid, s, ti);
      } else if (s.runtime_enabled) {
        emit_event(c, "Runtime.consoleAPICalled", Json::object({
            {"type", type},
            {"args", Json::array({Json::object({{"type", "string"}, {"value", text}})})},
            {"executionContextId", context_id(ti.document_id, 0)},
            {"timestamp", now_sec_cdp() * 1000},
        }), sid);
      }
    }
  };
  // Tells a client about a page load it has not heard of, however that load was started.
  auto report_load = [&](ClientConn& c, const std::string& sid, SessionState& s, const TabInfo& ti) {
    const Json frame = make_frame(ti);
    const std::string loader = std::to_string(ti.document_id);
    const std::string url = frame.value_str("url");
    auto on_frame = [&](const char* method) {
      if (s.page_enabled) emit_event(c, method, Json::object({{"frameId", ti.tab_id}}), sid);
    };
    on_frame("Page.frameStartedLoading");
    if (s.network_enabled && url.starts_with("http")) {
      const double now = now_sec_cdp();
      emit_event(c, "Network.requestWillBeSent", Json::object({
          {"requestId", loader}, {"loaderId", loader}, {"documentURL", url}, {"frameId", ti.tab_id},
          {"type", "Document"}, {"timestamp", now}, {"wallTime", now}, {"hasUserGesture", false},
          {"redirectHasExtraInfo", false}, {"initiator", Json::object({{"type", "other"}})},
          {"request", Json::object({{"url", url}, {"method", "GET"}, {"headers", Json::object()},
                                    {"initialPriority", "VeryHigh"}, {"referrerPolicy", "strict-origin-when-cross-origin"}})},
      }), sid);
      emit_event(c, "Network.responseReceived", Json::object({
          {"requestId", loader}, {"loaderId", loader}, {"frameId", ti.tab_id}, {"type", "Document"},
          {"timestamp", now}, {"hasExtraInfo", false},
          {"response", Json::object({{"url", url}, {"status", ti.http_status}, {"statusText", ""},
                                     {"headers", Json::object()}, {"mimeType", "text/html"},
                                     {"connectionReused", false}, {"connectionId", 0},
                                     {"encodedDataLength", 0}, {"securityState", "unknown"}})},
      }), sid);
      emit_event(c, "Network.loadingFinished", Json::object({
          {"requestId", loader}, {"timestamp", now}, {"encodedDataLength", 0}}), sid);
    }
    lifecycle(c, sid, s, ti, "init");
    if (s.runtime_enabled) emit_event(c, "Runtime.executionContextsCleared", Json::object(), sid);
    if (s.page_enabled) {
      emit_event(c, "Page.frameNavigated", Json::object({{"frame", frame}, {"type", "Navigation"}}), sid);
    }
    if (s.runtime_enabled) {
      for (size_t world = 0; world <= s.worlds.size(); ++world) emit_context(c, sid, ti, world);
    }
    s.known_nodes.clear();
    if (s.dom_enabled) emit_event(c, "DOM.documentUpdated", Json::object(), sid);
    report_ready(c, sid, s, ti);
    on_frame("Page.frameStoppedLoading");
  };
  auto report_changes = [&](const std::string& tab_id) {
    auto ti = engine_.get_tab_info(tab_id);
    if (!ti) return;
    const auto page_events = engine_.cdp_take_page_events(tab_id);
    for (auto& [fd, c] : conns) {
      bool changed = false;
      for (auto& [sid, s] : c.sessions) {
        if (s.tab_id != tab_id) continue;
        if (s.document_id == ti->document_id && s.url == ti->url) {
          report_page_events(c, sid, s, *ti, page_events);
          continue;
        }
        changed = true;
        const bool loaded = s.document_id != ti->document_id;
        s.document_id = ti->document_id;
        s.url = ti->url;
        if (loaded) {
          report_load(c, sid, s, *ti);
        } else if (s.page_enabled) {
          emit_event(c, "Page.navigatedWithinDocument", Json::object({
              {"frameId", tab_id}, {"url", ti->url}, {"navigationType", "historyApi"}}), sid);
        }
        report_page_events(c, sid, s, *ti, page_events);
      }
      if (changed && c.discover_targets) {
        emit_event(c, "Target.targetInfoChanged", Json::object({{"targetInfo", make_target_info(*ti)}}));
      }
    }
  };

  auto report_closed = [&](const std::string& tab_id) {
    for (auto& [fd, c] : conns) {
      for (auto it = c.sessions.begin(); it != c.sessions.end();) {
        if (it->second.tab_id != tab_id) {
          ++it;
          continue;
        }
        emit_event(c, "Target.detachedFromTarget",
                   Json::object({{"sessionId", it->first}, {"targetId", tab_id}}));
        it = c.sessions.erase(it);
      }
      if (c.discover_targets) {
        emit_event(c, "Target.targetDestroyed", Json::object({{"targetId", tab_id}}));
      }
    }
  };

  auto handle_cdp_message = [&](ClientConn& c, std::string_view msg_text) {
    auto parsed = Json::parse(msg_text);
    if (!parsed || !parsed->is_object()) return;
    const Json* id_val = parsed->find("id");
    std::string method = parsed->value_str("method");
    std::string sid = parsed->value_str("sessionId");
    Json empty_params = Json::object();
    const Json* params_ptr = parsed->find("params");
    const Json& params = (params_ptr && params_ptr->is_object()) ? *params_ptr : empty_params;

    std::string tab_id = c.bound_tab_id;
    SessionState* sess = nullptr;
    if (!sid.empty()) {
      if (auto it = c.sessions.find(sid); it != c.sessions.end()) {
        sess = &it->second;
        tab_id = sess->tab_id;
      }
    }

    auto resolve_session_id = [&](const std::string& tid) -> std::optional<SessionId> {
      if (!tid.empty()) return engine_.tab_session_id(tid);
      return std::nullopt;
    };

    auto cookie_session = [&]() -> SessionId {
      std::string context = params.value_str("browserContextId");
      return context.empty() ? resolve_session_id(tab_id).value_or("default") : context;
    };

    // Clients name an element by node id, backend node id (the same here) or object handle.
    auto node_param = [&](int64_t fallback = 0) -> uint32_t {
      if (params.contains("objectId")) {
        std::string err;
        auto node = engine_.cdp_runtime(tab_id, "nodeId", params, &err);
        return node ? static_cast<uint32_t>(node->value_int("nodeId", 0)) : 0;
      }
      return static_cast<uint32_t>(params.value_int("nodeId", params.value_int("backendNodeId", fallback)));
    };

    try {
    // Browser domain
    if (method == "Browser.getVersion") {
      send_result(c, id_val, Json::object({
          {"protocolVersion", "1.3"},
          {"product", "DOMScape/" DOMSCAPE_VERSION},
          {"revision", DOMSCAPE_VERSION},
          {"userAgent", engine_.config().user_agent},
          {"jsVersion", "QuickJS-ng-0.19.0"},
      }), sid);
      return;
    }
    if (method == "Browser.getBrowserContexts") {
      Json ids = Json::array();
      for (const auto& id : contexts) ids.push_back(id);
      send_result(c, id_val, Json::object({{"browserContextIds", std::move(ids)}}), sid);
      return;
    }
    if (method == "Browser.close") {
      send_result(c, id_val, Json::object(), sid);
      while (!c.out_buf.empty()) {
        ssize_t w = ::send(c.fd, c.out_buf.data(), c.out_buf.size(), MSG_NOSIGNAL);
        if (w > 0) c.out_buf.erase(0, static_cast<size_t>(w));
        else break;
      }
      stop();
      return;
    }

    // Target domain
    if (method == "Target.setDiscoverTargets") {
      c.discover_targets = params.value_bool("discover", false);
      send_result(c, id_val, Json::object(), sid);
      if (c.discover_targets) {
        for (const auto& ti : engine_.list_tabs()) {
          emit_event(c, "Target.targetCreated", Json::object({{"targetInfo", make_target_info(ti)}}));
        }
      }
      return;
    }
    if (method == "Target.setAutoAttach") {
      if (params.value_bool("autoAttach", false) && !params.value_bool("flatten", false)) {
        send_error(c, id_val, -32602, "Only flattened sessions are supported", sid);
        return;
      }
      // Each page is a leaf target. Only the browser can auto-attach to other pages.
      if (sid.empty()) {
        c.auto_attach_flatten = params.value_bool("autoAttach", false);
        if (c.auto_attach_flatten) {
          for (const auto& ti : engine_.list_tabs()) {
            bool attached = false;
            for (const auto& [_, state] : c.sessions)
              if (state.tab_id == ti.tab_id) attached = true;
            if (attached) continue;
            std::string asid = add_session(c, ti, ti.session_id);
            auto info = make_target_info(ti);
            info["attached"] = true;
            emit_event(c, "Target.attachedToTarget", Json::object({
                {"sessionId", asid}, {"targetInfo", std::move(info)}, {"waitingForDebugger", false},
            }));
          }
        }
      }
      send_result(c, id_val, Json::object(), sid);
      return;
    }
    if (method == "Target.getBrowserContexts") {
      Json ids = Json::array();
      for (const auto& context : contexts) ids.push_back(context);
      send_result(c, id_val, Json::object({{"browserContextIds", std::move(ids)}}), sid);
      return;
    }
    if (method == "Target.createBrowserContext") {
      if (contexts.size() >= engine_.config().max_sessions) {
        send_error(c, id_val, -32000, "browser context limit reached", sid);
        return;
      }
      std::string cid = "ctx_" + std::to_string(next_ctx_seq++);
      contexts.insert(cid);
      send_result(c, id_val, Json::object({{"browserContextId", cid}}), sid);
      return;
    }
    if (method == "Target.disposeBrowserContext") {
      std::string cid = params.value_str("browserContextId");
      if (!contexts.erase(cid)) {
        send_error(c, id_val, -32602, "Unknown browser context", sid);
        return;
      }
      std::vector<std::string> closed;
      for (const auto& ti : engine_.list_tabs()) {
        if (ti.session_id == cid) closed.push_back(ti.tab_id);
      }
      engine_.close_session(cid);
      send_result(c, id_val, Json::object(), sid);
      for (const auto& tid : closed) report_closed(tid);
      return;
    }
    if (method == "Target.getTargets") {
      Json arr = Json::array();
      for (const auto& ti : engine_.list_tabs()) arr.push_back(make_target_info(ti));
      send_result(c, id_val, Json::object({{"targetInfos", std::move(arr)}}), sid);
      return;
    }
    if (method == "Target.getTargetInfo") {
      std::string tid = params.value_str("targetId", tab_id);
      if (tid.empty() && sid.empty()) {
        send_result(c, id_val, Json::object({{"targetInfo", Json::object({
            {"targetId", "domscape"}, {"type", "browser"}, {"title", "DOMScape"},
            {"url", ""}, {"attached", true}, {"canAccessOpener", false},
        })}}), sid);
      } else if (auto ti = engine_.get_tab_info(tid)) {
        send_result(c, id_val, Json::object({{"targetInfo", make_target_info(*ti)}}), sid);
      } else {
        send_error(c, id_val, -32000, "Target not found: " + tid, sid);
      }
      return;
    }
    if (method == "Target.createTarget") {
      std::string url = params.value_str("url", "about:blank");
      std::string bctx = params.value_str("browserContextId");
      if (bctx == "default") bctx.clear();
      if (!bctx.empty() && !contexts.contains(bctx)) {
        send_error(c, id_val, -32602, "Unknown browser context", sid);
        return;
      }
      std::optional<SessionId> opt_sid = bctx.empty() ? std::nullopt : std::optional<SessionId>(bctx);
      std::string new_tid;
      if (url.empty() || url == "about:blank") {
        new_tid = engine_.create_blank_tab(opt_sid);
      } else {
        auto sr = engine_.open(url, opt_sid);
        if (!sr.ok) {
          send_error(c, id_val, -32000, sr.error, sid);
          return;
        }
        new_tid = sr.tab_id;
      }
      if (auto ti = engine_.get_tab_info(new_tid)) {
        if (c.discover_targets) {
          emit_event(c, "Target.targetCreated", Json::object({{"targetInfo", make_target_info(*ti, bctx)}}));
        }
        if (c.auto_attach_flatten) {
          std::string asid = add_session(c, *ti, bctx);
          emit_event(c, "Target.attachedToTarget", Json::object({
              {"sessionId", asid},
              {"targetInfo", make_target_info(*ti, bctx)},
              {"waitingForDebugger", false},
          }));
        }
      }
      send_result(c, id_val, Json::object({{"targetId", new_tid}}), sid);
      return;
    }
    if (method == "Target.closeTarget") {
      std::string tid = params.value_str("targetId");
      const bool ok = engine_.close_tab(tid);
      send_result(c, id_val, Json::object({{"success", ok}}), sid);
      if (ok) report_closed(tid);
      return;
    }
    if (method == "Target.attachToBrowserTarget" && sid.empty()) {
      std::string asid = "s_" + std::to_string(next_session_seq++);
      c.sessions[asid] = SessionState{};
      emit_event(c, "Target.attachedToTarget", Json::object({
          {"sessionId", asid}, {"waitingForDebugger", false},
          {"targetInfo", Json::object({{"targetId", "domscape"}, {"type", "browser"},
                                      {"title", "DOMScape"}, {"url", ""}, {"attached", true},
                                      {"canAccessOpener", false}})},
      }));
      send_result(c, id_val, Json::object({{"sessionId", asid}}), sid);
      return;
    }
    if (method == "Target.attachToTarget") {
      std::string tid = params.value_str("targetId");
      auto ti = engine_.get_tab_info(tid);
      if (!ti) {
        send_error(c, id_val, -32000, "Target not found: " + tid, sid);
        return;
      }
      std::string asid = add_session(c, *ti, ti->session_id);
      emit_event(c, "Target.attachedToTarget", Json::object({
          {"sessionId", asid},
          {"targetInfo", make_target_info(*ti)},
          {"waitingForDebugger", false},
      }), sid);
      send_result(c, id_val, Json::object({{"sessionId", asid}}), sid);
      return;
    }
    if (method == "Target.detachFromTarget") {
      std::string dsid = params.value_str("sessionId", sid);
      if (auto it = c.sessions.find(dsid); it != c.sessions.end()) {
        std::string dtid = it->second.tab_id;
        c.sessions.erase(it);
        emit_event(c, "Target.detachedFromTarget", Json::object({
            {"sessionId", dsid},
            {"targetId", dtid},
        }));
      }
      send_result(c, id_val, Json::object(), sid);
      return;
    }
    // Page domain
    if (method == "Page.enable") {
      if (sess) sess->page_enabled = true;
      send_result(c, id_val, Json::object(), sid);
      return;
    }
    if (method == "Page.disable") {
      if (sess) sess->page_enabled = false;
      send_result(c, id_val, Json::object(), sid);
      return;
    }
    if (method == "Page.setLifecycleEventsEnabled") {
      if (sess) sess->lifecycle_enabled = params.value_bool("enabled", false);
      send_result(c, id_val, Json::object(), sid);
      return;
    }
    if (method == "Page.getFrameTree") {
      auto ti = engine_.get_tab_info(tab_id);
      if (!ti) send_error(c, id_val, -32000, "Tab not found", sid);
      else send_result(c, id_val, Json::object({{"frameTree", Json::object({{"frame", make_frame(*ti)}})}}), sid);
      return;
    }
    if (method == "Page.createIsolatedWorld" && sess) {
      auto ti = engine_.get_tab_info(tab_id);
      if (!ti) {
        send_error(c, id_val, -32000, "Tab not found", sid);
        return;
      }
      const size_t world = add_world(c, sid, *ti, params.value_str("worldName"));
      send_result(c, id_val, Json::object({{"executionContextId", context_id(ti->document_id, world)}}), sid);
      return;
    }
    if (method == "Page.getLayoutMetrics") {
      std::string err;
      auto size = engine_.cdp_runtime(tab_id, "Runtime.evaluate", Json::object({
          {"expression", "[innerWidth, innerHeight, scrollX, scrollY, "
                         "document.documentElement.scrollWidth, document.documentElement.scrollHeight]"},
          {"returnByValue", true}}), &err);
      const Json* v = size ? size->find("result") : nullptr;
      v = v ? v->find("value") : nullptr;
      if (!v || v->size() != 6) {
        send_error(c, id_val, -32000, "Cannot measure the page", sid);
        return;
      }
      const Json layout = Json::object({{"pageX", (*v)[2]}, {"pageY", (*v)[3]},
                                        {"clientWidth", (*v)[0]}, {"clientHeight", (*v)[1]}});
      const Json visual = Json::object({{"offsetX", 0}, {"offsetY", 0}, {"pageX", (*v)[2]}, {"pageY", (*v)[3]},
                                        {"clientWidth", (*v)[0]}, {"clientHeight", (*v)[1]}, {"scale", 1}, {"zoom", 1}});
      const Json content = Json::object({{"x", 0}, {"y", 0}, {"width", (*v)[4]}, {"height", (*v)[5]}});
      send_result(c, id_val, Json::object({
          {"layoutViewport", layout}, {"visualViewport", visual}, {"contentSize", content},
          {"cssLayoutViewport", layout}, {"cssVisualViewport", visual}, {"cssContentSize", content}}), sid);
      return;
    }
    if (method == "Page.getNavigationHistory") {
      Json h = engine_.cdp_get_navigation_history(tab_id);
      if (h.is_null()) send_error(c, id_val, -32000, "Tab not found", sid);
      else send_result(c, id_val, std::move(h), sid);
      return;
    }
    if (method == "Page.navigateToHistoryEntry") {
      std::string err;
      if (!engine_.cdp_navigate_history(tab_id, static_cast<int>(params.value_int("entryId", 0)), &err)) {
        send_error(c, id_val, -32000, err, sid);
        return;
      }
      report_changes(tab_id);
      send_result(c, id_val, Json::object(), sid);
      return;
    }
    if (method == "Page.navigate") {
      std::string url = params.value_str("url");
      if (tab_id.empty()) {
        send_error(c, id_val, -32000, "No active target session", sid);
        return;
      }
      if (url == "about:blank" || url.empty()) {
        engine_.cdp_navigate_blank(tab_id);
      } else {
        OpenOptions opts;
        opts.skip_snapshot = true;
        if (sess && sess->cache_disabled) opts.headers.emplace_back("Cache-Control", "no-cache");
        auto sr = engine_.open_with_options(url, resolve_session_id(tab_id), tab_id, opts);
        if (!sr.ok) {
          send_result(c, id_val, Json::object({{"frameId", tab_id}, {"errorText", sr.error}}), sid);
          return;
        }
      }
      report_changes(tab_id);
      auto ti = engine_.get_tab_info(tab_id);
      send_result(c, id_val, Json::object({
          {"frameId", tab_id}, {"loaderId", std::to_string(ti ? ti->document_id : 0)}}), sid);
      return;
    }
    if (method == "Page.reload") {
      std::string err;
      if (!engine_.cdp_reload(tab_id, &err)) {
        send_error(c, id_val, -32000, err, sid);
        return;
      }
      report_changes(tab_id);
      send_result(c, id_val, Json::object(), sid);
      return;
    }
    if (method == "Page.addScriptToEvaluateOnNewDocument") {
      const auto id = std::to_string(next_script_seq++);
      // Playwright registers an empty script just to name its context.
      const std::string source = params.value_str("source");
      if (!source.empty() && !engine_.cdp_update_init_script(tab_id, id, source)) {
        send_error(c, id_val, -32000, "Cannot register init script", sid);
      } else {
        if (auto world = params.value_str("worldName"); sess && !world.empty()) {
          if (auto ti = engine_.get_tab_info(tab_id)) add_world(c, sid, *ti, world);
        }
        send_result(c, id_val, Json::object({{"identifier", id}}), sid);
      }
      return;
    }
    if (method == "Page.removeScriptToEvaluateOnNewDocument") {
      if (!engine_.cdp_update_init_script(tab_id, params.value_str("identifier"), std::nullopt)) {
        send_error(c, id_val, -32000, "Init script not found", sid);
      } else {
        send_result(c, id_val, Json::object(), sid);
      }
      return;
    }
    if (method == "Page.close") {
      if (!engine_.close_tab(tab_id)) {
        send_error(c, id_val, -32000, "Tab not found", sid);
        return;
      }
      send_result(c, id_val, Json::object(), sid);
      report_closed(std::string(tab_id));
      return;
    }
    if (method == "Page.captureScreenshot") {
      ScreenshotOptions sopts;
      sopts.format = params.value_str("format", "png");
      sopts.return_base64 = true;
      if (auto ti = engine_.get_tab_info(tab_id)) sopts.url = ti->url;
      auto sr = engine_.screenshot(sopts, tab_id, resolve_session_id(tab_id));
      if (!sr.ok) {
        send_error(c, id_val, -32000, sr.error, sid);
        return;
      }
      send_result(c, id_val, Json::object({{"data", sr.base64_data}}), sid);
      return;
    }

    // Runtime domain
    if (method == "Runtime.enable") {
      auto ti = engine_.get_tab_info(tab_id);
      if (sess && ti && !sess->runtime_enabled) {
        sess->runtime_enabled = true;
        for (size_t world = 0; world <= sess->worlds.size(); ++world) emit_context(c, sid, *ti, world);
      }
      send_result(c, id_val, Json::object(), sid);
      return;
    }
    if (method == "Runtime.disable") {
      if (sess) sess->runtime_enabled = false;
      send_result(c, id_val, Json::object(), sid);
      return;
    }
    if (method == "Runtime.evaluate" || method == "Runtime.callFunctionOn" ||
        method == "Runtime.getProperties" || method == "Runtime.releaseObject" ||
        method == "Runtime.releaseObjectGroup" || method == "DOM.resolveNode") {
      auto ti = engine_.get_tab_info(tab_id);
      const int64_t ctx = params.value_int("contextId", params.value_int("executionContextId", 0));
      if (ti && ctx != 0 && static_cast<uint64_t>(ctx) / (kMaxWorlds + 1) != ti->document_id) {
        send_error(c, id_val, -32000, "Cannot find context with specified id", sid);
        return;
      }
      std::string err;
      auto result = engine_.cdp_runtime(tab_id, method, params, &err);
      report_changes(tab_id);
      if (!result) send_error(c, id_val, -32000, err, sid);
      else send_result(c, id_val, std::move(*result), sid);
      return;
    }

    // DOM domain
    auto introduce = [&](uint32_t node) {
      if (!sess || !sess->dom_enabled) return;
      for (auto& [name, event] : engine_.cdp_introduce_node(tab_id, node, sess->known_nodes)) {
        emit_event(c, name, std::move(event), sid);
      }
    };
    if (method == "DOM.getDocument" || method == "DOM.querySelector" || method == "DOM.querySelectorAll") {
      // Clients wait for an element by asking for it again and again.
      const uint64_t document = sess ? sess->document_id : 0;
      engine_.cdp_let_time_pass(tab_id);
      report_changes(tab_id);
      if (sess && sess->document_id != document && method != "DOM.getDocument" && node_param(1) != 1) {
        send_error(c, id_val, -32000, "Could not find node with given id", sid);
        return;
      }
    }
    if (method == "DOM.enable") {
      if (sess) sess->dom_enabled = true;
      send_result(c, id_val, Json::object(), sid);
      return;
    }
    if (method == "DOM.disable") {
      if (sess) {
        sess->dom_enabled = false;
        sess->known_nodes.clear();
      }
      send_result(c, id_val, Json::object(), sid);
      return;
    }
    if (method == "DOM.getDocument") {
      int depth = static_cast<int>(params.value_int("depth", -1));
      Json doc = engine_.cdp_get_document(tab_id, depth);
      if (doc.is_null()) send_error(c, id_val, -32000, "Tab not found", sid);
      else {
        if (sess && sess->dom_enabled) {
          sess->known_nodes.clear();
          remember_nodes(*doc.find("root"), sess->known_nodes);
        }
        send_result(c, id_val, std::move(doc), sid);
      }
      return;
    }
    if (method == "DOM.describeNode") {
      uint32_t nid = node_param();
      int depth = static_cast<int>(params.value_int("depth", 0));
      Json d = engine_.cdp_describe_node(tab_id, nid, depth);
      if (d.is_null()) send_error(c, id_val, -32000, "Node not found", sid);
      else send_result(c, id_val, std::move(d), sid);
      return;
    }
    if (method == "DOM.querySelector") {
      uint32_t nid = node_param(1);
      std::string sel = params.value_str("selector");
      uint32_t hit = engine_.cdp_query_selector(tab_id, nid, sel);
      introduce(hit);
      send_result(c, id_val, Json::object({{"nodeId", static_cast<int64_t>(hit)}}), sid);
      return;
    }
    if (method == "DOM.querySelectorAll") {
      uint32_t nid = node_param(1);
      std::string sel = params.value_str("selector");
      auto hits = engine_.cdp_query_selector_all(tab_id, nid, sel);
      Json arr = Json::array();
      for (uint32_t h : hits) {
        introduce(h);
        arr.push_back(static_cast<int64_t>(h));
      }
      send_result(c, id_val, Json::object({{"nodeIds", std::move(arr)}}), sid);
      return;
    }
    if (method == "DOM.getOuterHTML") {
      uint32_t nid = node_param();
      auto html = engine_.cdp_get_outer_html(tab_id, nid);
      if (!html) send_error(c, id_val, -32000, "Node not found", sid);
      else send_result(c, id_val, Json::object({{"outerHTML", *html}}), sid);
      return;
    }
    if (method == "DOM.getAttributes") {
      uint32_t nid = node_param();
      auto attrs = engine_.cdp_get_attributes(tab_id, nid);
      if (!attrs) {
        send_error(c, id_val, -32000, "Node not found", sid);
      } else {
        Json arr = Json::array();
        for (const auto& s : *attrs) arr.push_back(s);
        send_result(c, id_val, Json::object({{"attributes", std::move(arr)}}), sid);
      }
      return;
    }
    if (method == "DOM.setAttributeValue") {
      uint32_t nid = node_param();
      bool ok = engine_.cdp_set_attribute_value(tab_id, nid, params.value_str("name"),
                                                params.value_str("value"));
      if (!ok) send_error(c, id_val, -32000, "Node not found", sid);
      else send_result(c, id_val, Json::object(), sid);
      return;
    }
    if (method == "DOM.focus") {
      uint32_t nid = node_param();
      if (!engine_.cdp_focus(tab_id, nid)) send_error(c, id_val, -32000, "Node not found", sid);
      else send_result(c, id_val, Json::object(), sid);
      return;
    }
    if (method == "DOM.getBoxModel") {
      uint32_t nid = node_param();
      Json bm = engine_.cdp_get_box_model(tab_id, nid);
      if (bm.is_null()) send_error(c, id_val, -32000, "Node not found", sid);
      else send_result(c, id_val, std::move(bm), sid);
      return;
    }

    if (method == "DOM.scrollIntoViewIfNeeded") {
      std::string err;
      const Json self = engine_.cdp_runtime(tab_id, "DOM.resolveNode", Json::object({
          {"nodeId", static_cast<int64_t>(node_param())}}), &err).value_or(Json::object());
      const Json* object = self.find("object");
      const bool ok = object && engine_.cdp_runtime(tab_id, "Runtime.callFunctionOn", Json::object({
          {"objectId", object->value_str("objectId")},
          {"functionDeclaration", "function() { this.scrollIntoView(); }"}}), &err);
      if (!ok) send_error(c, id_val, -32000, "Node not found", sid);
      else send_result(c, id_val, Json::object(), sid);
      return;
    }
    if (method == "DOM.getContentQuads") {
      Json bm = engine_.cdp_get_box_model(tab_id, node_param());
      if (bm.is_null()) {
        send_error(c, id_val, -32000, "Node not found", sid);
        return;
      }
      Json quads = Json::array();
      if (bm["model"].value_int("width", 0) > 0) quads.push_back(bm["model"]["content"]);
      send_result(c, id_val, Json::object({{"quads", std::move(quads)}}), sid);
      return;
    }

    // Input domain
    if (method == "Input.dispatchMouseEvent") {
      const bool ok = engine_.cdp_dispatch_mouse_event(tab_id, params.value_str("type"),
                                       static_cast<float>(params.value_double("x", 0.0)),
                                       static_cast<float>(params.value_double("y", 0.0)),
                                       params.value_str("button", "left"),
                                       static_cast<int>(params.value_int("clickCount", 1)));
      report_changes(tab_id);
      if (!ok) send_error(c, id_val, -32000, "Unsupported input or target", sid);
      else send_result(c, id_val, Json::object(), sid);
      return;
    }
    if (method == "Input.dispatchKeyEvent") {
      const bool ok = engine_.cdp_dispatch_key_event(tab_id, params.value_str("type"),
                                     params.value_str("key"), params.value_str("text"),
                                     static_cast<int>(params.value_int("modifiers", 0)));
      report_changes(tab_id);
      if (!ok) send_error(c, id_val, -32000, "Unsupported input or target", sid);
      else send_result(c, id_val, Json::object(), sid);
      return;
    }
    if (method == "Input.insertText") {
      const bool ok = engine_.cdp_insert_text(tab_id, params.value_str("text"));
      report_changes(tab_id);
      if (!ok) send_error(c, id_val, -32000, "Unsupported input or target", sid);
      else send_result(c, id_val, Json::object(), sid);
      return;
    }

    // Network domain
    if (method == "Fetch.disable" && sess) {
      // Interception is always off. Disabling it is idempotent, enabling it is unsupported.
      send_result(c, id_val, Json::object(), sid);
      return;
    }
    if (method == "Network.setCacheDisabled" && sess) {
      // Native page navigations do not use the research cache. Also request
      // revalidation at intermediaries when the client disables caching.
      sess->cache_disabled = params.value_bool("cacheDisabled", false);
      send_result(c, id_val, Json::object(), sid);
      return;
    }
    if (method == "Network.enable") {
      if (sess) sess->network_enabled = true;
      send_result(c, id_val, Json::object(), sid);
      return;
    }
    if (method == "Network.disable") {
      if (sess) sess->network_enabled = false;
      send_result(c, id_val, Json::object(), sid);
      return;
    }
    if (method == "Network.setExtraHTTPHeaders") {
      std::vector<std::pair<std::string, std::string>> hdrs;
      if (const Json* ho = params.find("headers"); ho && ho->is_object()) {
        for (const auto& [k, v] : ho->as_object()) {
          if (v.is_string()) hdrs.emplace_back(k, v.as_string_ref());
        }
      }
      SessionId s = resolve_session_id(tab_id).value_or("default");
      engine_.set_session_headers(s, hdrs);
      send_result(c, id_val, Json::object(), sid);
      return;
    }
    if (method == "Network.getCookies" || method == "Network.getAllCookies" ||
        method == "Storage.getCookies") {
      std::vector<std::string> urls;
      if (const Json* ua = params.find("urls"); ua && ua->is_array()) {
        for (const auto& u : ua->as_array()) {
          if (u.is_string()) urls.push_back(u.as_string_ref());
        }
      } else if (method == "Network.getCookies") {
        if (auto ti = engine_.get_tab_info(tab_id)) urls.push_back(ti->url);
      }
      send_result(c, id_val, engine_.cdp_get_cookies(cookie_session(), urls), sid);
      return;
    }
    if (method == "Network.setCookies" || method == "Storage.setCookies" || method == "Network.setCookie") {
      const Json* list = params.find("cookies");
      const Json one = method == "Network.setCookie" ? Json::array({params}) : Json();
      if (method == "Network.setCookie") list = &one;
      if (!list || !engine_.cdp_set_cookies(cookie_session(), *list)) {
        send_error(c, id_val, -32602, "Invalid cookies parameter", sid);
      } else {
        send_result(c, id_val, method == "Network.setCookie" ? Json::object({{"success", true}})
                                                             : Json::object(), sid);
      }
      return;
    }
    if (method == "Network.deleteCookies") {
      std::string domain = params.value_str("domain");
      if (domain.empty()) {
        if (auto url = parse_url(params.value_str("url"))) domain = url->host;
      }
      if (domain.starts_with('.')) domain.erase(0, 1);
      const std::string path = params.value_str("path");
      const Json all = engine_.cdp_get_cookies(cookie_session());
      Json expired = Json::array();
      for (Json cookie : all.find("cookies")->as_array()) {
        if (cookie.value_str("name") != params.value_str("name")) continue;
        if (!domain.empty() && cookie.value_str("domain") != domain) continue;
        if (!path.empty() && cookie.value_str("path") != path) continue;
        cookie.set("expires", 1);
        expired.push_back(std::move(cookie));
      }
      if (expired.size() > 0) engine_.cdp_set_cookies(cookie_session(), expired);
      send_result(c, id_val, Json::object(), sid);
      return;
    }
    if (method == "Network.clearBrowserCookies" || method == "Storage.clearCookies") {
      engine_.cdp_clear_cookies(cookie_session());
      send_result(c, id_val, Json::object(), sid);
      return;
    }
    // Settings that change nothing in a browser without pixels, windows or background tabs, and
    // events that are never sent. Anything a client could rely on is refused below instead.
    static const std::set<std::string, std::less<>> kNoEffect = {
        "Animation.enable", "Animation.disable", "Audits.disable", "Browser.setDownloadBehavior",
        "CSS.disable", "Debugger.disable", "CSS.enable",
        "Emulation.clearDeviceMetricsOverride", "Emulation.setEmulatedMedia",
        "Emulation.setFocusEmulationEnabled", "Emulation.setTouchEmulationEnabled",
        "HeapProfiler.disable", "Inspector.enable", "Log.disable", "Log.enable", "Page.bringToFront",
        "Page.setInterceptFileChooserDialog", "Page.stopLoading", "Performance.disable",
        "Performance.enable", "Runtime.discardConsoleEntries", "Runtime.runIfWaitingForDebugger",
        "Security.disable", "Security.enable", "ServiceWorker.enable",
    };
    if (kNoEffect.contains(method)) {
      send_result(c, id_val, Json::object(), sid);
      return;
    }
    // Emulation domain
    if (method == "Emulation.setDeviceMetricsOverride") {
      float w = static_cast<float>(params.value_double("width", 1280.0));
      float h = static_cast<float>(params.value_double("height", 720.0));
      if (w <= 0 || h <= 0 || !engine_.cdp_set_viewport(tab_id, w, h)) {
        send_error(c, id_val, -32602, "Invalid viewport or target", sid);
        return;
      }
      send_result(c, id_val, Json::object(), sid);
      return;
    }
    // Accessibility domain
    if (method == "Accessibility.enable") {
      if (sess) sess->ax_enabled = true;
      send_result(c, id_val, Json::object(), sid);
      return;
    }
    if (method == "Accessibility.disable") {
      if (sess) sess->ax_enabled = false;
      send_result(c, id_val, Json::object(), sid);
      return;
    }
    if (method == "Accessibility.getFullAXTree") {
      Json ax = engine_.cdp_get_full_ax_tree(tab_id);
      if (ax.is_null()) send_error(c, id_val, -32000, "Tab not found", sid);
      else send_result(c, id_val, std::move(ax), sid);
      return;
    }

    send_error(c, id_val, -32601, "Method not found: " + method, sid);
    } catch (const std::length_error& e) {
      send_error(c, id_val, -32000, e.what(), sid);
    }
  };

  auto handle_http_request = [&](ClientConn& c) {
    size_t hdr_end = c.in_buf.find("\r\n\r\n");
    if (hdr_end == std::string::npos) return false;
    std::string req_hdr = c.in_buf.substr(0, hdr_end);
    c.in_buf.erase(0, hdr_end + 4);

    size_t line_end = req_hdr.find("\r\n");
    std::string_view req_line(req_hdr.data(), line_end == std::string::npos ? req_hdr.size() : line_end);
    size_t sp1 = req_line.find(' ');
    size_t sp2 = sp1 == std::string_view::npos ? std::string_view::npos : req_line.find(' ', sp1 + 1);
    if (sp1 == std::string_view::npos || sp2 == std::string_view::npos) {
      queue_raw(c, build_http_response(400, "Bad Request", "text/plain", "Bad Request"));
      c.close_after_flush = true;
      return true;
    }
    std::string_view http_method = req_line.substr(0, sp1);
    std::string_view target = req_line.substr(sp1 + 1, sp2 - sp1 - 1);

    std::string host_hdr;
    std::string upgrade_hdr;
    std::string ws_key;
    std::string origin;
    std::string fetch_site;
    std::string authorization;
    size_t pos = line_end == std::string::npos ? req_hdr.size() : (line_end + 2);
    while (pos < req_hdr.size()) {
      size_t nl = req_hdr.find("\r\n", pos);
      std::string_view line(req_hdr.data() + pos,
                            (nl == std::string::npos ? req_hdr.size() : nl) - pos);
      pos = nl == std::string::npos ? req_hdr.size() : (nl + 2);
      size_t colon = line.find(':');
      if (colon == std::string_view::npos) continue;
      std::string k = to_lower_cdp(trim_cdp(line.substr(0, colon)));
      std::string_view v = trim_cdp(line.substr(colon + 1));
      if (k == "host") host_hdr = std::string(v);
      else if (k == "upgrade") upgrade_hdr = to_lower_cdp(v);
      else if (k == "sec-websocket-key") ws_key = std::string(v);
      else if (k == "origin") origin = std::string(v);
      else if (k == "sec-fetch-site") fetch_site = to_lower_cdp(v);
      else if (k == "authorization") authorization = std::string(v);
    }

    if (!is_allowed_host_header(host_hdr, cfg_.host)) {
      queue_raw(c, build_http_response(403, "Forbidden", "text/plain", "Forbidden Host"));
      c.close_after_flush = true;
      return true;
    }

    std::string path(target);
    std::string query;
    if (size_t q = path.find('?'); q != std::string::npos) {
      query = path.substr(q + 1);
      path.resize(q);
    }

    if (is_from_web_page(origin, fetch_site, host_hdr)) {
      queue_raw(c, build_http_response(403, "Forbidden", "text/plain", "Forbidden Origin"));
      c.close_after_flush = true;
      return true;
    }
    if (!cfg_.token.empty() && !has_token(authorization, query, cfg_.token)) {
      queue_raw(c, build_http_response(401, "Unauthorized", "text/plain", "Missing or wrong token"));
      c.close_after_flush = true;
      return true;
    }

    // WebSocket upgrade
    if (upgrade_hdr == "websocket" && !ws_key.empty()) {
      if (path.starts_with("/devtools/browser/")) {
        c.is_ws = true;
      } else if (path.starts_with("/devtools/page/")) {
        std::string tid = path.substr(15);
        if (!engine_.get_tab_info(tid)) {
          queue_raw(c, build_http_response(404, "Not Found", "text/plain", "Unknown page target"));
          c.close_after_flush = true;
          return true;
        }
        c.is_ws = true;
        c.bound_tab_id = tid;
      } else {
        queue_raw(c, build_http_response(404, "Not Found", "text/plain", "Unknown WebSocket path"));
        c.close_after_flush = true;
        return true;
      }
      std::string accept = ws_compute_accept_key(ws_key);
      std::string hs =
          "HTTP/1.1 101 Switching Protocols\r\n"
          "Upgrade: websocket\r\n"
          "Connection: Upgrade\r\n"
          "Sec-WebSocket-Accept: " + accept + "\r\n\r\n";
      queue_raw(c, hs);
      return true;
    }

    // HTTP discovery endpoints
    if (path == "/json/version") {
      Json v = Json::object({
          {"Browser", "DOMScape/" DOMSCAPE_VERSION},
          {"Protocol-Version", "1.3"},
          {"User-Agent", engine_.config().user_agent},
          {"V8-Version", "QuickJS-ng-0.19.0"},
          {"WebKit-Version", "DOMScape-ZeroPixel"},
          {"webSocketDebuggerUrl", ws_browser_url()},
      });
      queue_raw(c, build_http_response(200, "OK", "application/json; charset=utf-8", v.dump()));
    } else if (path == "/json" || path == "/json/list") {
      Json arr = Json::array();
      for (const auto& ti : engine_.list_tabs()) arr.push_back(make_http_target(ti));
      queue_raw(c, build_http_response(200, "OK", "application/json; charset=utf-8", arr.dump()));
    } else if (path == "/json/new" && (http_method == "GET" || http_method == "PUT")) {
      std::string target_url = query.empty() ? "about:blank" : url_decode_component(query);
      if (target_url.starts_with("url=")) target_url = url_decode_component(target_url.substr(4));
      std::string tid;
      if (target_url.empty() || target_url == "about:blank") {
        tid = engine_.create_blank_tab();
      } else {
        auto sr = engine_.open(target_url);
        if (!sr.ok) {
          queue_raw(c, build_http_response(500, "Internal Server Error", "text/plain", sr.error));
          c.close_after_flush = true;
          return true;
        }
        tid = sr.tab_id;
      }
      auto ti = engine_.get_tab_info(tid);
      Json obj = ti ? make_http_target(*ti) : Json::object({{"id", tid}});
      queue_raw(c, build_http_response(200, "OK", "application/json; charset=utf-8", obj.dump()));
    } else if (path.starts_with("/json/close/")) {
      std::string tid = path.substr(12);
      if (engine_.close_tab(tid)) {
        queue_raw(c, build_http_response(200, "OK", "text/plain; charset=utf-8", "Target is closing"));
      } else {
        queue_raw(c, build_http_response(404, "Not Found", "text/plain; charset=utf-8", "No such target id"));
      }
    } else if (path == "/json/protocol") {
      queue_raw(c, build_http_response(
          200, "OK", "application/json; charset=utf-8",
          R"({"version":{"major":"1","minor":"3"},"domains":[]})"));
    } else {
      queue_raw(c, build_http_response(404, "Not Found", "text/plain; charset=utf-8", "Not Found"));
    }
    c.close_after_flush = true;
    return true;
  };

  auto close_client = [&](int fd) {
    poller.del(fd);
    ::close(fd);
    conns.erase(fd);
  };

  std::vector<Poller::ReadyEvent> events;
  char buf[16384];
  while (!stop_flag_.load()) {
    int n = poller.wait(events, 64, 500);
    if (n < 0) {
      if (errno == EINTR) continue;
      break;
    }
    for (const auto& ev : events) {
      if (ev.fd == wake_r_) {
        while (::read(wake_r_, buf, sizeof(buf)) > 0) {}
        continue;
      }
      if (ev.fd == listen_fd_) {
        while (true) {
          struct sockaddr_storage cs{};
          socklen_t clen = sizeof(cs);
          int cfd = ::accept(listen_fd_, reinterpret_cast<struct sockaddr*>(&cs), &clen);
          if (cfd < 0) break;
          set_nonblock_cloexec(cfd);
          ClientConn cc;
          cc.fd = cfd;
          conns[cfd] = std::move(cc);
          poller.add(cfd, Poller::kRead);
        }
        continue;
      }

      auto it = conns.find(ev.fd);
      if (it == conns.end()) continue;
      ClientConn& c = it->second;
      bool dead = (ev.events & Poller::kError) != 0;

      if (!dead && (ev.events & Poller::kRead)) {
        while (true) {
          ssize_t r = ::recv(c.fd, buf, sizeof(buf), 0);
          if (r > 0) {
            c.in_buf.append(buf, static_cast<size_t>(r));
            if (c.in_buf.size() > 8u * 1024u * 1024u) {
              dead = true;
              break;
            }
          } else if (r == 0) {
            dead = true;
            break;
          } else {
            if (errno == EAGAIN || errno == EWOULDBLOCK) break;
            dead = true;
            break;
          }
        }
      }

      if (!dead && !c.is_ws && !c.close_after_flush) {
        try {
          handle_http_request(c);
        } catch (const std::length_error& e) {
          queue_raw(c, build_http_response(503, "Service Unavailable", "text/plain", e.what()));
          c.close_after_flush = true;
        }
      }
      if (!dead && c.is_ws) {
        while (true) {
          WsFrame fr;
          auto st = ws_decode_frame(c.in_buf, fr);
          if (st == WsDecodeStatus::Incomplete) break;
          if (st == WsDecodeStatus::Error) {
            dead = true;
            break;
          }
          if (fr.opcode == 0x9) {  // Ping -> Pong
            queue_raw(c, ws_encode_frame(0xA, fr.payload, /*mask=*/false));
          } else if (fr.opcode == 0x8) {  // Close
            queue_raw(c, ws_encode_frame(0x8, "", /*mask=*/false));
            c.close_after_flush = true;
            break;
          } else if (fr.opcode == 0x1 || fr.opcode == 0x2 || fr.opcode == 0x0) {
            if (fr.opcode != 0x0) {
              c.frag_opcode = fr.opcode;
              c.frag_buf = std::move(fr.payload);
              c.frag_active = !fr.fin;
            } else if (c.frag_active) {
              c.frag_buf += fr.payload;
              c.frag_active = !fr.fin;
            }
            if (!c.frag_active && (c.frag_opcode == 0x1 || c.frag_opcode == 0x2)) {
              std::string full = std::move(c.frag_buf);
              c.frag_buf.clear();
              c.frag_opcode = 0;
              handle_cdp_message(c, full);
            }
          }
        }
      }

      if (!dead && !c.out_buf.empty()) {
        while (!c.out_buf.empty()) {
          ssize_t w = ::send(c.fd, c.out_buf.data(), c.out_buf.size(), MSG_NOSIGNAL);
          if (w > 0) {
            c.out_buf.erase(0, static_cast<size_t>(w));
          } else if (w < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            break;
          } else {
            dead = true;
            break;
          }
        }
        poller.mod(c.fd, Poller::kRead | (c.out_buf.empty() ? 0u : Poller::kWrite));
      }

      if (dead || (c.close_after_flush && c.out_buf.empty()) || (ev.events & Poller::kHangup)) {
        close_client(ev.fd);
      }
    }
  }

  for (auto& [fd, cc] : conns) {
    (void)cc;
    poller.del(fd);
    ::close(fd);
  }
  conns.clear();
  // stop() may still be writing to the wake pipe, so that stays open until destruction.
  ::close(listen_fd_);
  listen_fd_ = -1;
  return 0;
}

}  // namespace aib
