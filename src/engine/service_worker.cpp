#include "engine/service_worker.hpp"

#include "core/json.hpp"
#include "core/url.hpp"

#include <quickjs.h>

#include <algorithm>
#include <atomic>
#include <cctype>
#include <chrono>
#include <cstring>

namespace aib {

namespace {

std::string sw_js_to_std(JSContext* ctx, JSValueConst val) {
  size_t len = 0;
  const char* s = JS_ToCStringLen(ctx, &len, val);
  if (!s) return {};
  std::string out(s, len);
  JS_FreeCString(ctx, s);
  return out;
}

std::string sw_lc(std::string_view s) {
  std::string out;
  out.reserve(s.size());
  for (char c : s) out.push_back(static_cast<char>(std::tolower(static_cast<unsigned char>(c))));
  return out;
}

std::string url_dir_scope(const ParsedUrl& u) {
  std::string path = u.path.empty() ? "/" : u.path;
  size_t sl = path.rfind('/');
  if (sl != std::string::npos) path = path.substr(0, sl + 1);
  else path = "/";
  return u.origin + path;
}

bool is_mutating_method(std::string_view m) {
  std::string u;
  for (char c : m) u.push_back(static_cast<char>(std::toupper(static_cast<unsigned char>(c))));
  return u != "GET" && u != "HEAD" && u != "OPTIONS";
}

bool domain_allowed_sw(const ParsedUrl& u, const std::vector<std::string>& allowed) {
  if (allowed.empty()) return true;
  return SecurityPolicy::matches_domain_list_static(u.host, allowed);
}

static const char* kSwBootstrapJs = R"JS(
(function(g) {
  const _listeners = new Map();
  class Headers {
    constructor(init) {
      this._m = new Map();
      if (init instanceof Headers) { init._m.forEach((v, k) => this._m.set(k, v)); }
      else if (init && typeof init === 'object') {
        for (const k of Object.keys(init)) this._m.set(k.toLowerCase(), String(init[k]));
      }
    }
    get(k) { const v = this._m.get(String(k).toLowerCase()); return v === undefined ? null : v; }
    set(k, v) { this._m.set(String(k).toLowerCase(), String(v)); }
    has(k) { return this._m.has(String(k).toLowerCase()); }
    delete(k) { this._m.delete(String(k).toLowerCase()); }
    toObject() { const o = {}; this._m.forEach((v, k) => { o[k] = v; }); return o; }
  }
  class Request {
    constructor(input, init) {
      if (input instanceof Request) {
        this.url = input.url; this.method = input.method; this.headers = new Headers(input.headers);
        this.mode = input.mode; this.body = input.body;
      } else {
        this.url = __aib_sw_resolve_url(String(input || ''));
        this.method = String((init && init.method) || 'GET').toUpperCase();
        this.headers = new Headers(init && init.headers);
        this.mode = String((init && init.mode) || 'cors');
        this.body = (init && init.body != null) ? String(init.body) : '';
      }
    }
  }
  class Response {
    constructor(body, init) {
      this._body = body == null ? '' : String(body);
      this.status = (init && init.status != null) ? (init.status | 0) : 200;
      this.statusText = (init && init.statusText) ? String(init.statusText) : 'OK';
      this.ok = this.status >= 200 && this.status < 300;
      this.headers = new Headers(init && init.headers);
      this.url = (init && init.url) ? String(init.url) : '';
    }
    text() { return Promise.resolve(this._body); }
    json() { try { return Promise.resolve(JSON.parse(this._body)); } catch (e) { return Promise.reject(e); } }
    arrayBuffer() {
      const b = this._body, u = new Uint8Array(b.length);
      for (let i = 0; i < b.length; i++) u[i] = b.charCodeAt(i) & 255;
      return Promise.resolve(u.buffer);
    }
    clone() { return new Response(this._body, { status: this.status, statusText: this.statusText, headers: this.headers, url: this.url }); }
    _serialize() { return { status: this.status, statusText: this.statusText, headers: this.headers.toObject(), body: this._body }; }
  }
  const _reqUrl = (r) => __aib_sw_resolve_url(typeof r === 'string' ? r : (r && r.url ? r.url : ''));
  const _mkCache = (name) => ({
    put(req, resp) {
      if (!resp || !resp._serialize) return Promise.resolve();
      __aib_sw_cache_put(name, _reqUrl(req), resp._serialize());
      return Promise.resolve();
    },
    match(req) {
      const r = __aib_sw_cache_match(name, _reqUrl(req));
      return Promise.resolve(r ? new Response(r.body, { status: r.status, headers: r.headers }) : undefined);
    },
    delete(req) { return Promise.resolve(__aib_sw_cache_del_entry(name, _reqUrl(req))); },
    keys() { return Promise.resolve(__aib_sw_cache_keys(name).map(u => new Request(u))); },
    add(req) {
      return g.fetch(req).then(resp => {
        if (!resp.ok) throw new Error('cache.add failed: ' + resp.status);
        return this.put(req, resp);
      });
    },
    addAll(reqs) { return Promise.all((reqs || []).map(r => this.add(r))); },
  });
  const caches = {
    open(name) { return Promise.resolve(_mkCache(String(name))); },
    match(req) {
      const u = _reqUrl(req);
      for (const n of __aib_sw_cache_names()) {
        const r = __aib_sw_cache_match(n, u);
        if (r) return Promise.resolve(new Response(r.body, { status: r.status, headers: r.headers }));
      }
      return Promise.resolve(undefined);
    },
    delete(name) { return Promise.resolve(__aib_sw_cache_del(String(name))); },
    keys() { return Promise.resolve(__aib_sw_cache_names()); },
  };
  g.Headers = Headers;
  g.Request = Request;
  g.Response = Response;
  g.caches = caches;
  g.self = g;
  g.globalThis = g;
  g.console = { log() {}, warn() {}, error() {}, info() {}, debug() {} };
  g.clients = { claim: () => Promise.resolve(), matchAll: () => Promise.resolve([]) };
  g.skipWaiting = () => Promise.resolve();
  g.addEventListener = (type, fn) => {
    if (typeof fn !== 'function') return;
    if (!_listeners.has(type)) _listeners.set(type, []);
    _listeners.get(type).push(fn);
  };
  g.removeEventListener = (type, fn) => {
    const arr = _listeners.get(type);
    if (!arr) return;
    const i = arr.indexOf(fn); if (i >= 0) arr.splice(i, 1);
  };
  g.fetch = (input, init) => {
    const req = input instanceof Request ? input : new Request(input, init);
    const r = __aib_sw_fetch(req.url, req.method, req.body || '', req.headers.toObject());
    if (!r || !r.ok_net) return Promise.reject(new TypeError((r && r.error) || 'Network error'));
    return Promise.resolve(new Response(r.body, { status: r.status, headers: r.headers, url: r.url }));
  };
  g.__aib_sw_state = { handled: false, resp: null, done: false, err: null, replies: [] };
  g.__aib_sw_dispatch = (type, data) => {
    const arr = _listeners.get(type) || [];
    const st = g.__aib_sw_state;
    st.handled = false; st.resp = null; st.done = false; st.err = null; st.replies = [];
    const waits = [];
    if (type === 'install' || type === 'activate') {
      const ev = { type, waitUntil(p) { waits.push(Promise.resolve(p)); } };
      for (const fn of arr) { try { fn(ev); } catch (e) { st.err = String(e); } }
      Promise.all(waits).then(() => { st.done = true; }, e => { st.err = String(e); st.done = true; });
    } else if (type === 'fetch') {
      const req = new Request(data.url, { method: data.method, headers: data.headers, body: data.body });
      const ev = {
        type: 'fetch',
        request: req,
        waitUntil(p) { waits.push(Promise.resolve(p)); },
        respondWith(val) {
          if (st.handled) return;
          st.handled = true;
          Promise.resolve(val).then(r => {
            if (r && r._serialize) st.resp = r._serialize();
            st.done = true;
          }, e => { st.err = String(e); st.done = true; });
        }
      };
      for (const fn of arr) {
        try { fn(ev); } catch (e) { st.err = String(e); }
        if (st.handled) break;
      }
      if (!st.handled) st.done = true;
    } else if (type === 'message') {
      const ev = {
        type: 'message',
        data,
        waitUntil(p) { waits.push(Promise.resolve(p)); },
        source: { postMessage(reply) { st.replies.push(reply); } }
      };
      for (const fn of arr) { try { fn(ev); } catch (e) { st.err = String(e); } }
      Promise.all(waits).then(() => { st.done = true; }, e => { st.err = String(e); st.done = true; });
    }
  };
})(globalThis);
)JS";

}  // namespace

struct ServiceWorkerManager::Registration {
  std::string origin;
  std::string scope_url;
  std::string script_url;
  std::string state = "activated";
  JSContext* ctx = nullptr;
  ServiceWorkerManager* owner = nullptr;
  std::chrono::steady_clock::time_point deadline{};
  bool timed_out = false;
  bool in_event = false;

  // Ephemerally bound during active call only (cleared before unlock!)
  HttpClient* active_http = nullptr;
  const SecurityPolicy* active_policy = nullptr;
  CookieJar* active_cookies = nullptr;
  std::shared_ptr<const FirewallContext> active_firewall;  // carries scoped session headers
  const std::vector<std::string>* active_allowed_domains = nullptr;
  const EgressDlpPolicy* active_dlp = nullptr;
  bool active_read_only = false;
};

namespace {

int sw_interrupt(JSContext* ctx, void*) {
  auto* reg = static_cast<ServiceWorkerManager::Registration*>(JS_GetContextOpaque(ctx));
  if (!reg) return 0;
  if (std::chrono::steady_clock::now() >= reg->deadline) {
    reg->timed_out = true;
    return 1;
  }
  return 0;
}

ServiceWorkerManager::Registration* get_sw_reg(JSContext* ctx) {
  return static_cast<ServiceWorkerManager::Registration*>(JS_GetContextOpaque(ctx));
}

JSValue sw_resolve_url(JSContext* ctx, JSValueConst, int argc, JSValueConst* argv) {
  auto* reg = get_sw_reg(ctx);
  std::string raw = argc >= 1 ? sw_js_to_std(ctx, argv[0]) : "";
  if (!reg) return JS_NewString(ctx, raw.c_str());
  auto res = resolve_url(reg->scope_url, raw);
  return JS_NewString(ctx, res ? res->href.c_str() : raw.c_str());
}

JSValue sw_headers_to_js(JSContext* ctx, const std::vector<std::pair<std::string, std::string>>& hdrs) {
  JSValue o = JS_NewObject(ctx);
  for (const auto& [k, v] : hdrs) {
    JS_SetPropertyStr(ctx, o, sw_lc(k).c_str(), JS_NewString(ctx, v.c_str()));
  }
  return o;
}

std::vector<std::pair<std::string, std::string>> js_to_headers(JSContext* ctx, JSValueConst obj) {
  std::vector<std::pair<std::string, std::string>> out;
  if (!JS_IsObject(obj)) return out;
  JSPropertyEnum* ptab = nullptr;
  uint32_t plen = 0;
  if (JS_GetOwnPropertyNames(ctx, &ptab, &plen, obj, JS_GPN_STRING_MASK | JS_GPN_ENUM_ONLY) == 0) {
    for (uint32_t i = 0; i < plen; ++i) {
      const char* k = JS_AtomToCString(ctx, ptab[i].atom);
      JSValue v = JS_GetProperty(ctx, obj, ptab[i].atom);
      if (k) {
        out.emplace_back(k, sw_js_to_std(ctx, v));
        JS_FreeCString(ctx, k);
      }
      JS_FreeValue(ctx, v);
      JS_FreeAtom(ctx, ptab[i].atom);
    }
    js_free(ctx, ptab);
  }
  return out;
}

JSValue sw_cache_put(JSContext* ctx, JSValueConst, int argc, JSValueConst* argv) {
  auto* reg = get_sw_reg(ctx);
  if (!reg || !reg->owner || argc < 3) return JS_UNDEFINED;
  std::string name = sw_js_to_std(ctx, argv[0]);
  std::string url = sw_js_to_std(ctx, argv[1]);
  CachedSwResponse cr;
  JSValue st = JS_GetPropertyStr(ctx, argv[2], "status");
  int32_t sc = 200;
  JS_ToInt32(ctx, &sc, st);
  JS_FreeValue(ctx, st);
  cr.status_code = static_cast<int>(sc);
  JSValue bd = JS_GetPropertyStr(ctx, argv[2], "body");
  cr.body = sw_js_to_std(ctx, bd);
  JS_FreeValue(ctx, bd);
  JSValue hd = JS_GetPropertyStr(ctx, argv[2], "headers");
  cr.headers = js_to_headers(ctx, hd);
  JS_FreeValue(ctx, hd);
  reg->owner->cache_put(reg->origin, name, url, std::move(cr));
  return JS_UNDEFINED;
}

JSValue sw_cache_match(JSContext* ctx, JSValueConst, int argc, JSValueConst* argv) {
  auto* reg = get_sw_reg(ctx);
  if (!reg || !reg->owner || argc < 2) return JS_NULL;
  auto hit = reg->owner->cache_match(reg->origin, sw_js_to_std(ctx, argv[0]), sw_js_to_std(ctx, argv[1]));
  if (!hit) return JS_NULL;
  JSValue o = JS_NewObject(ctx);
  JS_SetPropertyStr(ctx, o, "status", JS_NewInt32(ctx, hit->status_code));
  JS_SetPropertyStr(ctx, o, "body", JS_NewStringLen(ctx, hit->body.data(), hit->body.size()));
  JS_SetPropertyStr(ctx, o, "headers", sw_headers_to_js(ctx, hit->headers));
  return o;
}

JSValue sw_cache_del_entry(JSContext* ctx, JSValueConst, int argc, JSValueConst* argv) {
  auto* reg = get_sw_reg(ctx);
  if (!reg || !reg->owner || argc < 2) return JS_FALSE;
  return JS_NewBool(ctx, reg->owner->cache_delete_entry(
                             reg->origin, sw_js_to_std(ctx, argv[0]), sw_js_to_std(ctx, argv[1])));
}

JSValue sw_cache_keys(JSContext* ctx, JSValueConst, int argc, JSValueConst* argv) {
  JSValue arr = JS_NewArray(ctx);
  auto* reg = get_sw_reg(ctx);
  if (!reg || !reg->owner || argc < 1) return arr;
  auto ks = reg->owner->cache_keys(reg->origin, sw_js_to_std(ctx, argv[0]));
  for (size_t i = 0; i < ks.size(); ++i) {
    JS_SetPropertyUint32(ctx, arr, static_cast<uint32_t>(i), JS_NewString(ctx, ks[i].c_str()));
  }
  return arr;
}

JSValue sw_cache_del(JSContext* ctx, JSValueConst, int argc, JSValueConst* argv) {
  auto* reg = get_sw_reg(ctx);
  if (!reg || !reg->owner || argc < 1) return JS_FALSE;
  return JS_NewBool(ctx, reg->owner->cache_delete(reg->origin, sw_js_to_std(ctx, argv[0])));
}

JSValue sw_cache_names(JSContext* ctx, JSValueConst, int, JSValueConst*) {
  JSValue arr = JS_NewArray(ctx);
  auto* reg = get_sw_reg(ctx);
  if (!reg || !reg->owner) return arr;
  auto ns = reg->owner->cache_names(reg->origin);
  for (size_t i = 0; i < ns.size(); ++i) {
    JS_SetPropertyUint32(ctx, arr, static_cast<uint32_t>(i), JS_NewString(ctx, ns[i].c_str()));
  }
  return arr;
}

JSValue sw_host_fetch(JSContext* ctx, JSValueConst, int argc, JSValueConst* argv) {
  JSValue res_obj = JS_NewObject(ctx);
  auto fail = [&](const std::string& msg) {
    JS_SetPropertyStr(ctx, res_obj, "ok_net", JS_FALSE);
    JS_SetPropertyStr(ctx, res_obj, "error", JS_NewString(ctx, msg.c_str()));
    return res_obj;
  };
  auto* reg = get_sw_reg(ctx);
  if (!reg || !reg->active_http || !reg->active_policy || !reg->active_cookies || argc < 2) {
    return fail("ServiceWorker fetch context unavailable");
  }
  HttpRequest req;
  std::string raw_url = sw_js_to_std(ctx, argv[0]);
  auto parsed = resolve_url(reg->scope_url, raw_url);
  if (!parsed) return fail("Invalid URL: " + raw_url);
  req.url = parsed->href;
  req.method = sw_js_to_std(ctx, argv[1]);
  if (argc >= 3 && JS_IsString(argv[2])) req.body = sw_js_to_std(ctx, argv[2]);
  if (argc >= 4 && JS_IsObject(argv[3])) req.headers = js_to_headers(ctx, argv[3]);

  std::erase_if(req.headers, [](const auto& kv) { return is_forbidden_js_header(kv.first); });
  auto fw = std::make_shared<FirewallContext>();
  if (reg->active_firewall) *fw = *reg->active_firewall;
  if (reg->active_allowed_domains) fw->allowed_domains = *reg->active_allowed_domains;
  if (reg->active_dlp) fw->dlp = *reg->active_dlp;
  fw->read_only = reg->active_read_only;
  req.initiator = reg->scope_url;
  req.mode = RequestMode::Cors;
  req.credentials = CredentialsMode::SameOrigin;
  req.firewall = std::move(fw);
  HttpResponse r = reg->active_http->request(req, *reg->active_cookies);
  std::erase_if(r.headers, [](const auto& kv) { return kv.first == "set-cookie"; });
  JS_SetPropertyStr(ctx, res_obj, "ok_net", JS_NewBool(ctx, r.ok));
  JS_SetPropertyStr(ctx, res_obj, "status", JS_NewInt32(ctx, r.status_code));
  JS_SetPropertyStr(ctx, res_obj, "url", JS_NewString(ctx, r.final_url.c_str()));
  JS_SetPropertyStr(ctx, res_obj, "body", JS_NewStringLen(ctx, r.body.data(), r.body.size()));
  JS_SetPropertyStr(ctx, res_obj, "error", JS_NewString(ctx, r.error.c_str()));
  JS_SetPropertyStr(ctx, res_obj, "headers", sw_headers_to_js(ctx, r.headers));
  return res_obj;
}

static const JSCFunctionListEntry kSwHostFuncs[] = {
    JS_CFUNC_DEF("__aib_sw_resolve_url", 1, sw_resolve_url),
    JS_CFUNC_DEF("__aib_sw_cache_put", 3, sw_cache_put),
    JS_CFUNC_DEF("__aib_sw_cache_match", 2, sw_cache_match),
    JS_CFUNC_DEF("__aib_sw_cache_del_entry", 2, sw_cache_del_entry),
    JS_CFUNC_DEF("__aib_sw_cache_keys", 1, sw_cache_keys),
    JS_CFUNC_DEF("__aib_sw_cache_del", 1, sw_cache_del),
    JS_CFUNC_DEF("__aib_sw_cache_names", 0, sw_cache_names),
    JS_CFUNC_DEF("__aib_sw_fetch", 4, sw_host_fetch),
};

void drain_sw_jobs(JSRuntime* rt, JSContext* ctx, int max_jobs = 256) {
  JSContext* jctx = nullptr;
  for (int i = 0; i < max_jobs; ++i) {
    int rc = JS_ExecutePendingJob(rt, &jctx);
    if (rc <= 0) break;
  }
  (void)ctx;
}

struct SwCtxGuard {
  ServiceWorkerManager::Registration* reg;
  SwCtxGuard(ServiceWorkerManager::Registration* r,
             HttpClient* http,
             const SecurityPolicy* pol,
             CookieJar* ck,
             const std::vector<std::string>* ad,
             const EgressDlpPolicy* dlp,
             bool ro)
      : reg(r) {
    reg->active_http = http;
    reg->active_policy = pol;
    reg->active_cookies = ck;
    reg->active_allowed_domains = ad;
    reg->active_dlp = dlp;
    reg->active_read_only = ro;
    reg->in_event = true;
    reg->timed_out = false;
    reg->deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(1500);
  }
  ~SwCtxGuard() {
    reg->in_event = false;
    reg->active_http = nullptr;
    reg->active_policy = nullptr;
    reg->active_cookies = nullptr;
    reg->active_firewall.reset();
    reg->active_allowed_domains = nullptr;
    reg->active_dlp = nullptr;
    reg->active_read_only = false;
  }
};

}  // namespace

ServiceWorkerManager::ServiceWorkerManager() = default;

ServiceWorkerManager::~ServiceWorkerManager() {
  std::lock_guard<std::recursive_mutex> lk(mu_);
  for (auto& r : regs_) {
    if (r && r->ctx) {
      JS_FreeContext(r->ctx);
      r->ctx = nullptr;
    }
  }
  regs_.clear();
  teardown_rt_locked();
}

void ServiceWorkerManager::teardown_rt_locked() {
  if (sw_rt_) {
    JS_FreeRuntime(sw_rt_);
    sw_rt_ = nullptr;
  }
}

JSRuntime* ServiceWorkerManager::ensure_rt_locked() {
  if (!sw_rt_) {
    sw_rt_ = JS_NewRuntime();
    if (!sw_rt_) return nullptr;
    JS_SetMemoryLimit(sw_rt_, 8u * 1024u * 1024u);
    JS_SetMaxStackSize(sw_rt_, 256u * 1024u);
    JS_SetInterruptHandler(sw_rt_, sw_interrupt, nullptr);
  }
  return sw_rt_;
}

bool ServiceWorkerManager::has_registrations() const noexcept {
  std::lock_guard<std::recursive_mutex> lk(mu_);
  return !regs_.empty();
}

void ServiceWorkerManager::cache_put(const std::string& origin,
                                     const std::string& cache_name,
                                     const std::string& url,
                                     CachedSwResponse resp) {
  std::lock_guard<std::recursive_mutex> lk(mu_);
  if (resp.body.size() > kMaxEntryBytes) return;
  auto& om = caches_[origin];
  if (caches_.size() > kMaxOrigins) return;
  if (om.find(cache_name) == om.end() && om.size() >= kMaxCachesPerOrigin) return;
  auto& cm = om[cache_name];
  if (cm.find(url) == cm.end() && cm.size() >= kMaxEntriesPerCache) {
    cm.erase(cm.begin());
  }
  cm[url] = std::move(resp);
}

std::optional<CachedSwResponse> ServiceWorkerManager::cache_match(const std::string& origin,
                                                                  const std::string& cache_name,
                                                                  const std::string& url) const {
  std::lock_guard<std::recursive_mutex> lk(mu_);
  auto oit = caches_.find(origin);
  if (oit == caches_.end()) return std::nullopt;
  auto cit = oit->second.find(cache_name);
  if (cit == oit->second.end()) return std::nullopt;
  auto uit = cit->second.find(url);
  if (uit == cit->second.end()) return std::nullopt;
  return uit->second;
}

bool ServiceWorkerManager::cache_delete_entry(const std::string& origin,
                                              const std::string& cache_name,
                                              const std::string& url) {
  std::lock_guard<std::recursive_mutex> lk(mu_);
  auto oit = caches_.find(origin);
  if (oit == caches_.end()) return false;
  auto cit = oit->second.find(cache_name);
  if (cit == oit->second.end()) return false;
  return cit->second.erase(url) > 0;
}

std::vector<std::string> ServiceWorkerManager::cache_keys(const std::string& origin,
                                                          const std::string& cache_name) const {
  std::lock_guard<std::recursive_mutex> lk(mu_);
  std::vector<std::string> out;
  auto oit = caches_.find(origin);
  if (oit == caches_.end()) return out;
  auto cit = oit->second.find(cache_name);
  if (cit == oit->second.end()) return out;
  for (const auto& [u, _] : cit->second) out.push_back(u);
  return out;
}

bool ServiceWorkerManager::cache_delete(const std::string& origin, const std::string& cache_name) {
  std::lock_guard<std::recursive_mutex> lk(mu_);
  auto oit = caches_.find(origin);
  if (oit == caches_.end()) return false;
  return oit->second.erase(cache_name) > 0;
}

std::vector<std::string> ServiceWorkerManager::cache_names(const std::string& origin) const {
  std::lock_guard<std::recursive_mutex> lk(mu_);
  std::vector<std::string> out;
  auto oit = caches_.find(origin);
  if (oit == caches_.end()) return out;
  for (const auto& [n, _] : oit->second) out.push_back(n);
  return out;
}

bool ServiceWorkerManager::register_sw(const std::string& doc_url,
                                       const std::string& script_url_in,
                                       const std::string& scope_in,
                                       HttpClient& http,
                                       const SecurityPolicy& policy,
                                       CookieJar& cookies,
                                       const std::vector<std::string>& allowed_domains,
                                       const EgressDlpPolicy& dlp_policy,
                                       bool read_only,
                                       SwRegInfo* out_info,
                                       std::string* err_out) {
  auto doc_u = parse_url(doc_url);
  if (!doc_u) {
    if (err_out) *err_out = "Invalid document URL";
    return false;
  }
  auto scr_u = resolve_url(doc_url, script_url_in);
  if (!scr_u || scr_u->origin != doc_u->origin) {
    if (err_out) *err_out = "ServiceWorker script must be same-origin";
    return false;
  }
  auto pol_dec = policy.check_url(*scr_u, true);
  if (!pol_dec.allowed) {
    if (err_out) *err_out = pol_dec.reason;
    return false;
  }
  if (!domain_allowed_sw(*scr_u, allowed_domains)) {
    if (err_out) *err_out = "ServiceWorker script blocked by allowed_domains";
    return false;
  }
  std::string scope_url = url_dir_scope(*scr_u);
  if (!scope_in.empty()) {
    auto sc_u = resolve_url(doc_url, scope_in);
    if (!sc_u || sc_u->origin != doc_u->origin) {
      if (err_out) *err_out = "ServiceWorker scope must be same-origin";
      return false;
    }
    scope_url = sc_u->href;
  }

  HttpRequest sreq;
  sreq.method = "GET";
  sreq.url = scr_u->href;
  sreq.accept = "application/javascript,*/*";
  sreq.initiator = doc_u->href;
  sreq.mode = RequestMode::SameOrigin;  // redirects may not leave the page's origin
  auto fw = std::make_shared<FirewallContext>();
  fw->allowed_domains = allowed_domains;
  fw->dlp = dlp_policy;
  fw->read_only = read_only;
  sreq.firewall = std::move(fw);
  if (dlp_policy.enabled) {
    auto dlp = SecurityPolicy::check_egress_dlp(*scr_u, "", sreq.headers, cookies.export_all(), &dlp_policy);
    if (!dlp.allowed) {
      if (err_out) *err_out = "exfiltration_blocked: " + dlp.reason;
      return false;
    }
  }
  HttpResponse sresp = http.request(sreq, cookies);
  if (!sresp.ok || sresp.status_code != 200 || sresp.body.empty()) {
    if (err_out) *err_out = "Failed to fetch ServiceWorker script (status " + std::to_string(sresp.status_code) + ")";
    return false;
  }

  std::lock_guard<std::recursive_mutex> lk(mu_);
  // Replace existing registration with same scope
  for (auto it = regs_.begin(); it != regs_.end(); ++it) {
    if ((*it)->scope_url == scope_url) {
      if ((*it)->ctx) JS_FreeContext((*it)->ctx);
      regs_.erase(it);
      break;
    }
  }
  if (regs_.size() >= kMaxRegistrations) {
    if (err_out) *err_out = "Too many ServiceWorker registrations";
    return false;
  }
  JSRuntime* rt = ensure_rt_locked();
  if (!rt) {
    if (err_out) *err_out = "Failed to initialize ServiceWorker runtime";
    return false;
  }
  JS_UpdateStackTop(rt);

  regs_.push_back(std::make_unique<Registration>());
  auto& reg = *regs_.back();
  reg.origin = scr_u->origin;
  reg.scope_url = scope_url;
  reg.script_url = scr_u->href;
  reg.state = "installing";
  reg.owner = this;
  reg.ctx = JS_NewContext(rt);
  if (!reg.ctx) {
    regs_.pop_back();
    if (err_out) *err_out = "Failed to allocate ServiceWorker context";
    return false;
  }
  JS_SetContextOpaque(reg.ctx, &reg);

  JSValue global = JS_GetGlobalObject(reg.ctx);
  JS_SetPropertyFunctionList(reg.ctx, global, kSwHostFuncs,
                             static_cast<int>(sizeof(kSwHostFuncs) / sizeof(kSwHostFuncs[0])));
  JSValue reg_obj = JS_NewObject(reg.ctx);
  JS_SetPropertyStr(reg.ctx, reg_obj, "scope", JS_NewString(reg.ctx, reg.scope_url.c_str()));
  JS_SetPropertyStr(reg.ctx, global, "registration", reg_obj);
  JSValue loc_obj = JS_NewObject(reg.ctx);
  JS_SetPropertyStr(reg.ctx, loc_obj, "href", JS_NewString(reg.ctx, reg.script_url.c_str()));
  JS_SetPropertyStr(reg.ctx, loc_obj, "origin", JS_NewString(reg.ctx, reg.origin.c_str()));
  JS_SetPropertyStr(reg.ctx, global, "location", loc_obj);
  JS_FreeValue(reg.ctx, global);

  // Install ServiceWorkerGlobalScope JS API + evaluate user SW script + install/activate events.
  auto eval_ok = [&](std::string_view code, const char* fname) -> bool {
    JSValue v = JS_Eval(reg.ctx, code.data(), code.size(), fname, JS_EVAL_TYPE_GLOBAL);
    if (JS_IsException(v)) {
      JSValue exc = JS_GetException(reg.ctx);
      if (err_out) *err_out = sw_js_to_std(reg.ctx, exc);
      JS_FreeValue(reg.ctx, exc);
      return false;
    }
    JS_FreeValue(reg.ctx, v);
    return true;
  };

  bool loaded = false;
  {
    SwCtxGuard guard(&reg, &http, &policy, &cookies, &allowed_domains, &dlp_policy, read_only);
    loaded = eval_ok(kSwBootstrapJs, "<sw-bootstrap>") &&
             eval_ok(sresp.body, reg.script_url.c_str());
    if (loaded) {
      drain_sw_jobs(rt, reg.ctx);
      // Dispatch 'install' then 'activate'
      eval_ok("globalThis.__aib_sw_dispatch('install', {});", "<sw-install>");
      drain_sw_jobs(rt, reg.ctx);
      eval_ok("globalThis.__aib_sw_dispatch('activate', {});", "<sw-activate>");
      drain_sw_jobs(rt, reg.ctx);
    }
  }
  // The guard writes to the registration when it ends, so drop a failed one only here.
  if (!loaded) {
    JS_FreeContext(reg.ctx);
    regs_.pop_back();
    if (regs_.empty()) teardown_rt_locked();
    return false;
  }
  reg.state = "activated";
  if (out_info) {
    *out_info = {reg.origin, reg.scope_url, reg.script_url, reg.state};
  }
  return true;
}

std::optional<HttpResponse> ServiceWorkerManager::intercept_fetch(
    const HttpRequest& req,
    HttpClient& http,
    const SecurityPolicy& policy,
    CookieJar& cookies,
    const std::vector<std::string>& allowed_domains,
    const EgressDlpPolicy& dlp_policy,
    bool read_only) {
  std::lock_guard<std::recursive_mutex> lk(mu_);
  if (regs_.empty() || !sw_rt_) return std::nullopt;
  JS_UpdateStackTop(sw_rt_);
  auto pu = parse_url(req.url);
  if (!pu) return std::nullopt;
  // Security checks before invoking SW
  if (!policy.check_url(*pu, true).allowed) return std::nullopt;
  if (!domain_allowed_sw(*pu, allowed_domains)) return std::nullopt;
  if (read_only && is_mutating_method(req.method)) return std::nullopt;
  if (dlp_policy.enabled &&
      !SecurityPolicy::check_egress_dlp(*pu, req.body, req.headers, cookies.export_all(), &dlp_policy).allowed) {
    return std::nullopt;
  }

  // Pick longest matching scope prefix on the same origin.
  Registration* best = nullptr;
  for (auto& rp : regs_) {
    if (!rp || rp->in_event || rp->origin != pu->origin || !rp->ctx) continue;
    if (req.url.starts_with(rp->scope_url)) {
      if (!best || rp->scope_url.size() > best->scope_url.size()) best = rp.get();
    }
  }
  if (!best) return std::nullopt;

  // Guard pointer stability: never mutate regs_ while `best` is active.
  SwCtxGuard guard(best, &http, &policy, &cookies, &allowed_domains, &dlp_policy, read_only);
  best->active_firewall = req.firewall;
  Json hdrs_j = Json::object();
  for (const auto& [k, v] : req.headers) hdrs_j.set(sw_lc(k), v);
  Json ev_data = Json::object({
      {"url", req.url},
      {"method", req.method},
      {"body", req.body},
      {"headers", std::move(hdrs_j)},
  });
  std::string call_js = "globalThis.__aib_sw_dispatch('fetch', " + ev_data.dump() + ");";
  JSValue v = JS_Eval(best->ctx, call_js.data(), call_js.size(), "<sw-fetch>", JS_EVAL_TYPE_GLOBAL);
  if (JS_IsException(v)) {
    JS_FreeValue(best->ctx, JS_GetException(best->ctx));
    return std::nullopt;
  }
  JS_FreeValue(best->ctx, v);
  drain_sw_jobs(sw_rt_, best->ctx);

  JSValue global = JS_GetGlobalObject(best->ctx);
  JSValue st = JS_GetPropertyStr(best->ctx, global, "__aib_sw_state");
  JSValue handled_v = JS_GetPropertyStr(best->ctx, st, "handled");
  bool handled = JS_ToBool(best->ctx, handled_v) > 0;
  JS_FreeValue(best->ctx, handled_v);
  std::optional<HttpResponse> out;
  if (handled) {
    JSValue resp_v = JS_GetPropertyStr(best->ctx, st, "resp");
    if (JS_IsObject(resp_v)) {
      HttpResponse hr;
      hr.ok = true;
      hr.final_url = req.url;
      JSValue sc_v = JS_GetPropertyStr(best->ctx, resp_v, "status");
      int32_t sc = 200;
      JS_ToInt32(best->ctx, &sc, sc_v);
      JS_FreeValue(best->ctx, sc_v);
      hr.status_code = static_cast<int>(sc);
      JSValue bd_v = JS_GetPropertyStr(best->ctx, resp_v, "body");
      hr.body = sw_js_to_std(best->ctx, bd_v);
      JS_FreeValue(best->ctx, bd_v);
      JSValue hd_v = JS_GetPropertyStr(best->ctx, resp_v, "headers");
      hr.headers = js_to_headers(best->ctx, hd_v);
      JS_FreeValue(best->ctx, hd_v);
      out = std::move(hr);
    }
    JS_FreeValue(best->ctx, resp_v);
  }
  JS_FreeValue(best->ctx, st);
  JS_FreeValue(best->ctx, global);
  return out;
}

std::string ServiceWorkerManager::post_message(const std::string& scope_url,
                                               const std::string& payload_json) {
  std::lock_guard<std::recursive_mutex> lk(mu_);
  Registration* reg = nullptr;
  for (auto& rp : regs_) {
    if (rp && rp->scope_url == scope_url && rp->ctx) { reg = rp.get(); break; }
  }
  if (!reg || !sw_rt_) return "[]";
  JS_UpdateStackTop(sw_rt_);
  reg->timed_out = false;
  reg->deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(1500);
  std::string js = "globalThis.__aib_sw_dispatch('message', " + (payload_json.empty() ? "null" : payload_json) + ");";
  JSValue v = JS_Eval(reg->ctx, js.data(), js.size(), "<sw-message>", JS_EVAL_TYPE_GLOBAL);
  drain_sw_jobs(sw_rt_, reg->ctx);
  if (JS_IsException(v)) {
    JS_FreeValue(reg->ctx, JS_GetException(reg->ctx));
    return "[]";
  }
  JS_FreeValue(reg->ctx, v);
  static constexpr char kRepJs[] = "JSON.stringify(globalThis.__aib_sw_state.replies || []);";
  JSValue gv = JS_Eval(reg->ctx, kRepJs, sizeof(kRepJs) - 1, "<sw-replies>", JS_EVAL_TYPE_GLOBAL);
  if (JS_IsException(gv)) {
    JS_FreeValue(reg->ctx, JS_GetException(reg->ctx));
    return "[]";
  }
  std::string out = sw_js_to_std(reg->ctx, gv);
  JS_FreeValue(reg->ctx, gv);
  return out.empty() ? "[]" : out;
}

bool ServiceWorkerManager::unregister(const std::string& scope_url) {
  std::lock_guard<std::recursive_mutex> lk(mu_);
  for (auto it = regs_.begin(); it != regs_.end(); ++it) {
    if ((*it)->scope_url == scope_url) {
      if ((*it)->ctx) JS_FreeContext((*it)->ctx);
      regs_.erase(it);
      if (regs_.empty()) teardown_rt_locked();
      return true;
    }
  }
  return false;
}

std::optional<SwRegInfo> ServiceWorkerManager::get_registration(const std::string& doc_url) const {
  std::lock_guard<std::recursive_mutex> lk(mu_);
  auto pu = parse_url(doc_url);
  if (!pu) return std::nullopt;
  const Registration* best = nullptr;
  for (const auto& rp : regs_) {
    if (rp && rp->origin == pu->origin && doc_url.starts_with(rp->scope_url)) {
      if (!best || rp->scope_url.size() > best->scope_url.size()) best = rp.get();
    }
  }
  if (!best) return std::nullopt;
  return SwRegInfo{best->origin, best->scope_url, best->script_url, best->state};
}

std::vector<SwRegInfo> ServiceWorkerManager::list_registrations(const std::string& origin) const {
  std::lock_guard<std::recursive_mutex> lk(mu_);
  std::vector<SwRegInfo> out;
  for (const auto& rp : regs_) {
    if (rp && (origin.empty() || rp->origin == origin)) {
      out.push_back({rp->origin, rp->scope_url, rp->script_url, rp->state});
    }
  }
  return out;
}

}  // namespace aib
