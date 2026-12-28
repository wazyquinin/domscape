#include "core/cancellation.hpp"
#include "net/http_client.hpp"

#include "net/decompression.hpp"
#include "net/proxy.hpp"

#include <nghttp2/nghttp2.h>

#include <algorithm>
#include <cctype>
#include <chrono>
#include <cstring>
#include <sstream>
#include <tuple>

namespace aib {

namespace {

std::string to_lower_copy(std::string_view s) {
  std::string out(s);
  std::transform(out.begin(), out.end(), out.begin(),
                 [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
  return out;
}

std::string_view trim_sv(std::string_view s) {
  while (!s.empty() && std::isspace(static_cast<unsigned char>(s.front()))) s.remove_prefix(1);
  while (!s.empty() && std::isspace(static_cast<unsigned char>(s.back()))) s.remove_suffix(1);
  return s;
}

std::string sanitize_header_token(std::string_view s) {
  std::string out;
  out.reserve(s.size());
  for (unsigned char c : s) {
    if (c == '\r' || c == '\n' || c == '\0') continue;
    out.push_back(static_cast<char>(c));
  }
  return out;
}

bool is_interim_1xx_status(std::string_view buf) {
  // Matches "HTTP/1.1 1xx" or "HTTP/1.0 1xx" except 101 Switching Protocols
  if (buf.size() < 12) return false;
  if (!buf.starts_with("HTTP/1.1 1") && !buf.starts_with("HTTP/1.0 1")) return false;
  char d1 = buf[10];
  char d2 = buf[11];
  if (d1 < '0' || d1 > '9' || d2 < '0' || d2 > '9') return false;
  if (d1 == '0' && d2 == '1') return false;  // 101 Switching Protocols
  return true;
}

// Streaming RFC 9112 chunked transfer-encoding decoder (immune to payload bytes matching 0\r\n\r\n
// and immune to TCP packet boundaries inside chunk size/data/extensions/trailers).
class ChunkedDecoder {
 public:
  explicit ChunkedDecoder(size_t max_bytes) : max_bytes_(max_bytes) {}

  bool feed(std::string_view data, std::string* err) {
    buf_.append(data.data(), data.size());
    raw_total_ += data.size();
    if (raw_total_ > max_bytes_ * 2 + 131072) {
      if (err) *err = "chunked response exceeds size limit";
      return false;
    }

    while (true) {
      if (state_ == State::SizeLine) {
        size_t crlf = buf_.find("\r\n");
        if (crlf == std::string::npos) {
          if (buf_.size() > 8192) {
            if (err) *err = "malformed chunked encoding (oversized chunk size line)";
            return false;
          }
          return true;
        }
        std::string_view line(buf_.data(), crlf);
        size_t semi = line.find(';');
        if (semi != std::string_view::npos) line = line.substr(0, semi);
        line = trim_sv(line);
        if (line.empty()) {
          if (err) *err = "invalid empty chunk size";
          return false;
        }
        size_t chunk_size = 0;
        try {
          size_t idx = 0;
          chunk_size = std::stoull(std::string(line), &idx, 16);
          if (idx != line.size()) {
            if (err) *err = "invalid chunk size";
            return false;
          }
        } catch (...) {
          if (err) *err = "invalid chunk size";
          return false;
        }
        buf_.erase(0, crlf + 2);
        if (chunk_size == 0) {
          state_ = State::Trailers;
        } else {
          if (decoded_.size() + chunk_size > max_bytes_) {
            if (err) *err = "response body exceeds size limit";
            return false;
          }
          remaining_ = chunk_size;
          state_ = State::Data;
        }
      } else if (state_ == State::Data) {
        if (buf_.empty()) return true;
        size_t take = std::min(remaining_, buf_.size());
        decoded_.append(buf_.data(), take);
        buf_.erase(0, take);
        remaining_ -= take;
        if (remaining_ == 0) {
          state_ = State::DataCrlf;
        }
      } else if (state_ == State::DataCrlf) {
        if (buf_.size() < 2) return true;
        if (buf_[0] != '\r' || buf_[1] != '\n') {
          if (err) *err = "malformed chunked encoding (missing data CRLF)";
          return false;
        }
        buf_.erase(0, 2);
        state_ = State::SizeLine;
      } else if (state_ == State::Trailers) {
        // Either immediate empty line "\r\n" OR one or more trailer lines ending with "\r\n\r\n"
        while (true) {
          size_t crlf = buf_.find("\r\n");
          if (crlf == std::string::npos) {
            if (buf_.size() > 65536) {
              if (err) *err = "chunked trailers too large";
              return false;
            }
            return true;
          }
          if (crlf == 0) {
            buf_.erase(0, 2);
            state_ = State::Done;
            return true;
          }
          buf_.erase(0, crlf + 2);
        }
      } else {
        return true;
      }
    }
  }

  bool done() const { return state_ == State::Done; }
  size_t raw_bytes() const { return raw_total_; }
  std::string take_decoded() { return std::move(decoded_); }

 private:
  enum class State { SizeLine, Data, DataCrlf, Trailers, Done };
  size_t max_bytes_ = 0;
  size_t remaining_ = 0;
  size_t raw_total_ = 0;
  State state_ = State::SizeLine;
  std::string buf_;
  std::string decoded_;
};

struct H2StreamState {
  int32_t stream_id = -1;
  int status_code = 0;
  bool in_interim_1xx = false;
  std::vector<std::pair<std::string, std::string>> headers;
  std::string body;
  size_t max_bytes = 0;
  bool overflow = false;
  bool done = false;
  uint32_t error_code = 0;
  std::string req_body;
  size_t req_body_pos = 0;
};

struct H2SessionImpl {
  std::unique_ptr<TlsSocket> sock;
  nghttp2_session* session = nullptr;
  H2StreamState* active_stream = nullptr;
  bool goaway_received = false;
  bool broken = false;

  ~H2SessionImpl() {
    if (session) {
      nghttp2_session_del(session);
      session = nullptr;
    }
  }
};

int h2_on_header_cb(nghttp2_session*,
                    const nghttp2_frame* frame,
                    const uint8_t* name,
                    size_t namelen,
                    const uint8_t* value,
                    size_t valuelen,
                    uint8_t,
                    void* user_data) {
  auto* h2 = static_cast<H2SessionImpl*>(user_data);
  H2StreamState* st = h2 ? h2->active_stream : nullptr;
  if (!st || frame->hd.stream_id != st->stream_id) return 0;
  std::string n(reinterpret_cast<const char*>(name), namelen);
  std::string v(reinterpret_cast<const char*>(value), valuelen);
  if (n == ":status") {
    try {
      int code = std::stoi(v);
      if (code >= 100 && code < 200 && code != 101) {
        st->in_interim_1xx = true;
      } else {
        st->in_interim_1xx = false;
        st->status_code = code;
        st->headers.clear();
      }
    } catch (...) {
    }
  } else if (!st->in_interim_1xx && !n.empty() && n[0] != ':') {
    st->headers.emplace_back(to_lower_copy(n), std::move(v));
  }
  return 0;
}

int h2_on_data_cb(nghttp2_session*,
                  uint8_t,
                  int32_t stream_id,
                  const uint8_t* data,
                  size_t len,
                  void* user_data) {
  auto* h2 = static_cast<H2SessionImpl*>(user_data);
  H2StreamState* st = h2 ? h2->active_stream : nullptr;
  if (!st || stream_id != st->stream_id) return 0;
  if (st->body.size() + len > st->max_bytes) {
    st->overflow = true;
    return NGHTTP2_ERR_CALLBACK_FAILURE;
  }
  st->body.append(reinterpret_cast<const char*>(data), len);
  return 0;
}

int h2_on_stream_close_cb(nghttp2_session*,
                          int32_t stream_id,
                          uint32_t error_code,
                          void* user_data) {
  auto* h2 = static_cast<H2SessionImpl*>(user_data);
  H2StreamState* st = h2 ? h2->active_stream : nullptr;
  if (st && stream_id == st->stream_id) {
    st->done = true;
    st->error_code = error_code;
  }
  return 0;
}

int h2_on_frame_recv_cb(nghttp2_session*,
                        const nghttp2_frame* frame,
                        void* user_data) {
  auto* h2 = static_cast<H2SessionImpl*>(user_data);
  if (h2 && frame && frame->hd.type == NGHTTP2_GOAWAY) {
    h2->goaway_received = true;
  }
  return 0;
}

ssize_t h2_data_read_cb(nghttp2_session*,
                        int32_t,
                        uint8_t* buf,
                        size_t length,
                        uint32_t* data_flags,
                        nghttp2_data_source* source,
                        void*) {
  auto* st = static_cast<H2StreamState*>(source->ptr);
  size_t remaining = st->req_body.size() - st->req_body_pos;
  size_t n = std::min(remaining, length);
  if (n > 0) {
    std::memcpy(buf, st->req_body.data() + st->req_body_pos, n);
    st->req_body_pos += n;
  }
  if (st->req_body_pos >= st->req_body.size()) {
    *data_flags |= NGHTTP2_DATA_FLAG_EOF;
  }
  return static_cast<ssize_t>(n);
}

nghttp2_nv make_nv(const std::string& name, const std::string& val) {
  nghttp2_nv nv;
  nv.name = reinterpret_cast<uint8_t*>(const_cast<char*>(name.data()));
  nv.value = reinterpret_cast<uint8_t*>(const_cast<char*>(val.data()));
  nv.namelen = name.size();
  nv.valuelen = val.size();
  nv.flags = NGHTTP2_NV_FLAG_NONE;
  return nv;
}

}  // namespace

std::string HttpResponse::get_header(std::string_view name_lower) const {
  std::string target = to_lower_copy(name_lower);
  for (const auto& [k, v] : headers) {
    if (k == target) return v;
  }
  return {};
}

std::vector<std::string> HttpResponse::get_headers(std::string_view name_lower) const {
  std::string target = to_lower_copy(name_lower);
  std::vector<std::string> out;
  for (const auto& [k, v] : headers) {
    if (k == target) out.push_back(v);
  }
  return out;
}

std::string HttpResponse::content_type() const {
  return get_header("content-type");
}

struct HttpClient::H2Session : public H2SessionImpl {};

struct HttpClient::H2Pool {
  using Key = std::tuple<std::string, uint16_t, bool>;
  size_t max_idle_conns = 48;
  int max_idle_seconds = 25;
  std::mutex mu;
  std::map<Key, std::vector<std::unique_ptr<H2Session>>> pool;

  std::unique_ptr<H2Session> acquire(const std::string& host, uint16_t port, bool verify_tls) {
    std::lock_guard<std::mutex> lk(mu);
    auto it = pool.find({host, port, verify_tls});
    if (it == pool.end()) return nullptr;
    auto now = std::chrono::steady_clock::now();
    while (!it->second.empty()) {
      auto h2 = std::move(it->second.back());
      it->second.pop_back();
      if (!h2 || !h2->sock || !h2->session || h2->goaway_received || h2->broken) continue;
      auto age = std::chrono::duration_cast<std::chrono::seconds>(now - h2->sock->last_used()).count();
      if (age <= max_idle_seconds && h2->sock->is_alive()) {
        if (it->second.empty()) pool.erase(it);
        return h2;
      }
    }
    pool.erase(it);
    return nullptr;
  }

  void release(const std::string& host, uint16_t port, bool verify_tls, std::unique_ptr<H2Session> h2) {
    if (!h2 || !h2->sock || !h2->session || h2->goaway_received || h2->broken ||
        !h2->sock->is_open()) {
      return;
    }
    std::lock_guard<std::mutex> lk(mu);
    size_t total = 0;
    for (const auto& [k, vec] : pool) total += vec.size();
    if (total >= max_idle_conns) {
      auto now = std::chrono::steady_clock::now();
      total = 0;
      for (auto it = pool.begin(); it != pool.end();) {
        auto& vec = it->second;
        vec.erase(
            std::remove_if(vec.begin(), vec.end(),
                           [&](const std::unique_ptr<H2Session>& s) {
                             if (!s || !s->sock || !s->session || s->goaway_received ||
                                 s->broken || !s->sock->is_open()) {
                               return true;
                             }
                             auto age = std::chrono::duration_cast<std::chrono::seconds>(
                                            now - s->sock->last_used())
                                            .count();
                             return age > max_idle_seconds || !s->sock->is_alive();
                           }),
            vec.end());
        if (vec.empty()) {
          it = pool.erase(it);
        } else {
          total += vec.size();
          ++it;
        }
      }
      if (total >= max_idle_conns) {
        auto oldest_map = pool.end();
        size_t oldest_idx = 0;
        std::chrono::steady_clock::time_point oldest_ts = std::chrono::steady_clock::time_point::max();
        for (auto it = pool.begin(); it != pool.end(); ++it) {
          for (size_t i = 0; i < it->second.size(); ++i) {
            if (it->second[i] && it->second[i]->sock &&
                it->second[i]->sock->last_used() < oldest_ts) {
              oldest_ts = it->second[i]->sock->last_used();
              oldest_map = it;
              oldest_idx = i;
            }
          }
        }
        if (oldest_map != pool.end()) {
          oldest_map->second.erase(oldest_map->second.begin() +
                                   static_cast<std::ptrdiff_t>(oldest_idx));
          if (oldest_map->second.empty()) pool.erase(oldest_map);
        } else {
          return;
        }
      }
    }
    h2->sock->touch();
    pool[{host, port, verify_tls}].push_back(std::move(h2));
  }

  void clear() {
    std::lock_guard<std::mutex> lk(mu);
    std::map<Key, std::vector<std::unique_ptr<H2Session>>>().swap(pool);
  }
};

HttpClient::HttpClient(const BrowserConfig& cfg, const SecurityPolicy& policy)
    : cfg_(cfg), policy_(policy), h2_pool_(std::make_unique<H2Pool>()) {}

HttpClient::~HttpClient() = default;

void HttpClient::clear_pool() {
  pool_.clear();
  if (h2_pool_) h2_pool_->clear();
}

namespace {

bool header_list_has(std::string_view list, std::string_view name_lower) {
  std::string l = to_lower_copy(std::string(list));
  size_t pos = 0;
  while (pos <= l.size()) {
    size_t comma = std::min(l.find(',', pos), l.size());
    std::string_view tok(l.data() + pos, comma - pos);
    while (!tok.empty() && (tok.front() == ' ' || tok.front() == '\t')) tok.remove_prefix(1);
    while (!tok.empty() && (tok.back() == ' ' || tok.back() == '\t')) tok.remove_suffix(1);
    if (tok == name_lower) return true;
    pos = comma + 1;
  }
  return false;
}

bool cors_allows(const HttpResponse& r, const std::string& origin, bool credentialed) {
  std::string acao = r.get_header("access-control-allow-origin");
  if (acao == "*" && !credentialed) return true;
  if (acao != origin) return false;
  return !credentialed || r.get_header("access-control-allow-credentials") == "true";
}

// Header names that force a CORS preflight.
std::vector<std::string> unsafe_cors_headers(const HttpRequest& req) {
  std::vector<std::string> out;
  auto simple_ct = [](std::string_view v) {
    std::string ct = to_lower_copy(std::string(v.substr(0, v.find(';'))));
    while (!ct.empty() && ct.back() == ' ') ct.pop_back();
    return ct == "application/x-www-form-urlencoded" || ct == "multipart/form-data" ||
           ct == "text/plain";
  };
  for (const auto& [k, v] : req.headers) {
    std::string kl = to_lower_copy(k);
    if (kl == "accept" || kl == "accept-language" || kl == "content-language" ||
        kl == "user-agent" || kl == "origin") {
      continue;
    }
    if (kl == "content-type" && simple_ct(v)) continue;
    out.push_back(std::move(kl));
  }
  std::sort(out.begin(), out.end());
  out.erase(std::unique(out.begin(), out.end()), out.end());
  return out;
}

bool has_header(const HeaderList& hdrs, std::string_view name) {
  std::string nl = to_lower_copy(std::string(name));
  return std::any_of(hdrs.begin(), hdrs.end(),
                     [&](const auto& kv) { return to_lower_copy(kv.first) == nl; });
}

}  // namespace

std::string HttpClient::preflight(const HttpRequest& req,
                                  const ParsedUrl& url,
                                  const std::string& origin,
                                  bool credentialed,
                                  int timeout_ms) {
  auto names = unsafe_cors_headers(req);
  const bool simple_method = req.method == "GET" || req.method == "HEAD" || req.method == "POST";
  if (simple_method && names.empty()) return {};

  HttpRequest pf;
  pf.method = "OPTIONS";
  pf.url = url.href;
  pf.accept = "*/*";
  pf.verify_tls = req.verify_tls;
  pf.allow_h2 = req.allow_h2;
  pf.headers = {{"Origin", origin}, {"Access-Control-Request-Method", req.method}};
  if (!names.empty()) {
    std::string joined;
    for (const auto& n : names) joined += (joined.empty() ? "" : ",") + n;
    pf.headers.emplace_back("Access-Control-Request-Headers", joined);
  }
  HttpResponse r = execute_single(pf, url, "", timeout_ms, 64 * 1024);
  if (!r.ok) return "CORS preflight failed: " + r.error;
  if (r.status_code < 200 || r.status_code > 299 || !cors_allows(r, origin, credentialed)) {
    return "blocked by CORS: preflight to " + url.origin + " did not allow " + origin;
  }
  std::string methods = r.get_header("access-control-allow-methods");
  if (!simple_method && !header_list_has(methods, to_lower_copy(req.method)) &&
      (credentialed || !header_list_has(methods, "*"))) {
    return "blocked by CORS: " + url.origin + " does not allow method " + req.method;
  }
  std::string allowed = r.get_header("access-control-allow-headers");
  const bool wildcard = !credentialed && header_list_has(allowed, "*");
  for (const auto& n : names) {
    if (header_list_has(allowed, n) || (wildcard && n != "authorization")) continue;
    return "blocked by CORS: " + url.origin + " does not allow header " + n;
  }
  return {};
}

HttpResponse HttpClient::request(const HttpRequest& req, CookieJar& cookies) {
  auto t0 = std::chrono::steady_clock::now();
  HttpResponse final_res;
  if (cancelled()) {
    final_res.ok = false;
    final_res.error = "cancelled";
    return final_res;
  }

  int timeout_ms = req.timeout_ms > 0 ? req.timeout_ms : cfg_.request_timeout_ms;
  // timeout_ms limits each wait; the whole request, redirects included, gets four times that.
  DeadlineScope limit(t0 + std::chrono::milliseconds(timeout_ms) * 4);
  int max_redir = req.max_redirects > 0 ? req.max_redirects : cfg_.max_redirects;
  size_t max_bytes = req.max_response_bytes > 0 ? req.max_response_bytes : cfg_.max_response_bytes;

  HttpRequest cur_req = req;
  std::vector<std::string> chain;
  const FirewallContext* fw = req.firewall.get();
  const auto initiator = req.initiator.empty() ? std::nullopt : parse_url(req.initiator);
  // A page without a usable URL still has an (opaque) origin that matches nothing.
  const bool page_initiated = !req.initiator.empty();
  std::string page_origin = initiator ? initiator->origin : "null";
  bool cors_tainted = false;  // once a CORS request leaves the page origin it stays cross-origin
  std::string cors_origin = page_origin;

  auto block = [&](const std::string& url, std::string reason) {
    final_res = HttpResponse{};
    final_res.blocked_by_policy = true;
    final_res.error = std::move(reason);
    final_res.final_url = url;
    final_res.redirect_chain = chain;
  };

  for (int hop = 0; hop <= max_redir; ++hop) {
    auto parsed = parse_url(cur_req.url);
    if (!parsed) {
      final_res.error = "invalid URL: " + cur_req.url;
      break;
    }

    auto decision = policy_.check_url(*parsed, /*resolve_dns=*/true);
    if (!decision.allowed) {
      final_res.blocked_by_policy = true;
      final_res.error = decision.reason;
      final_res.final_url = parsed->href;
      break;
    }

    if (cur_req.block_trackers && SecurityPolicy::is_tracker_url(*parsed)) {
      block(parsed->href, "blocked tracker");
      break;
    }
    if (fw && !fw->allowed_domains.empty() &&
        !SecurityPolicy::matches_domain_list_static(parsed->host, fw->allowed_domains)) {
      block(parsed->href, "domain blocked by session allowed_domains policy: " + parsed->href);
      break;
    }
    if (fw && fw->read_only && cur_req.method != "GET" && cur_req.method != "HEAD" &&
        cur_req.method != "OPTIONS") {
      block(parsed->href, "blocked by session read_only policy");
      break;
    }

    const bool cross_origin = page_initiated && (cors_tainted || parsed->origin != page_origin);
    if (cur_req.mode == RequestMode::SameOrigin && cross_origin) {
      block(parsed->href, "blocked: same-origin request to " + parsed->origin);
      break;
    }
    const bool cors = cur_req.mode == RequestMode::Cors && cross_origin;
    if (cors) cors_tainted = true;
    const bool credentialed =
        cur_req.credentials == CredentialsMode::Include ||
        (cur_req.credentials == CredentialsMode::SameOrigin && !cross_origin);

    // Session headers join per hop, only for origins the agent chose. A page outside that
    // scope cannot use them either, except through a plain top-level GET (like SameSite=Lax).
    HttpRequest hop_req = cur_req;
    if (auto ref = parse_url(cur_req.referer); ref && ref->origin != parsed->origin) {
      const bool downgrade = ref->is_secure() && !parsed->is_secure();
      hop_req.referer = ref->is_http() && !downgrade ? ref->origin + "/" : "";
    }
    if (fw && !fw->session_headers.empty()) {
      const bool safe_nav = cur_req.mode == RequestMode::Navigate &&
                            (cur_req.method == "GET" || cur_req.method == "HEAD");
      const bool in_scope =
          fw->header_scope && fw->header_scope->allows(*parsed) && credentialed &&
          (!page_initiated || safe_nav || (initiator && fw->header_scope->allows(*initiator)));
      for (const auto& [k, v] : fw->session_headers) {
        if ((in_scope || is_safelisted_header(k)) && !has_header(cur_req.headers, k)) {
          hop_req.headers.emplace_back(k, v);
        }
      }
    }
    if (page_initiated && !has_header(hop_req.headers, "origin") &&
        (cors || (cur_req.method != "GET" && cur_req.method != "HEAD"))) {
      hop_req.headers.emplace_back("Origin", cors_origin);
    }

    const EgressDlpPolicy* custom_dlp = fw && fw->dlp.enabled ? &fw->dlp : nullptr;
    if (cfg_.egress_dlp || custom_dlp) {
      auto dlp = SecurityPolicy::check_egress_dlp(
          *parsed, hop_req.body, hop_req.headers,
          cookies.empty() ? std::vector<Cookie>{} : cookies.export_all(), custom_dlp);
      if (!dlp.allowed) {
        block(parsed->href, "exfiltration_blocked: " + dlp.reason);
        break;
      }
    }

    if (cors) {
      std::string err = preflight(cur_req, *parsed, cors_origin, credentialed, timeout_ms);
      if (!err.empty()) {
        block(parsed->href, std::move(err));
        break;
      }
    }

    std::string cookie_hdr;
    if (credentialed) {
      CookieContext cc = CookieContext::SameSite;
      if (page_initiated && !(initiator && same_site(*initiator, *parsed))) {
        cc = cur_req.mode == RequestMode::Navigate &&
                     (cur_req.method == "GET" || cur_req.method == "HEAD")
                 ? CookieContext::CrossSiteNavigation
                 : CookieContext::CrossSite;
      }
      cookie_hdr = cookies.cookie_header_for(*parsed, true, cc);
    }
    HttpResponse resp = execute_single(hop_req, *parsed, cookie_hdr, timeout_ms, max_bytes);
    if (!resp.ok && request_expired()) {
      resp.error = "timed out: the server was still sending after " + std::to_string(timeout_ms / 250) + " s";
    }
    resp.final_url = parsed->href;
    resp.redirect_chain = chain;

    // Store Set-Cookie headers even on redirects
    if (credentialed) {
      for (const auto& sc : resp.get_headers("set-cookie")) {
        cookies.set_from_header(*parsed, sc);
      }
    }

    if (!resp.ok) {
      final_res = std::move(resp);
      break;
    }
    if (cors && !cors_allows(resp, cors_origin, credentialed)) {
      block(parsed->href, "blocked by CORS: " + parsed->origin + " did not allow " + cors_origin +
                              " to read the response");
      break;
    }
    resp.opaque = cur_req.mode == RequestMode::NoCors && cross_origin;

    // Redirect handling
    bool is_redirect = (resp.status_code == 301 || resp.status_code == 302 ||
                        resp.status_code == 303 || resp.status_code == 307 ||
                        resp.status_code == 308);
    std::string location = resp.get_header("location");
    if (cur_req.follow_redirects && is_redirect && !location.empty()) {
      if (hop == max_redir) {
        final_res = std::move(resp);
        final_res.ok = false;
        final_res.error = "too many redirects";
        break;
      }
      auto next_url = resolve_url(parsed->href, location);
      if (!next_url) {
        final_res = std::move(resp);
        final_res.ok = false;
        final_res.error = "invalid redirect location: " + location;
        break;
      }
      chain.push_back(parsed->href);
      // Credentials never follow a redirect to another origin. Page scripts' own custom headers
      // stay on CORS requests because the next hop is preflighted again.
      if (next_url->origin != parsed->origin) {
        std::erase_if(cur_req.headers, [&](const auto& kv) {
          std::string kl = to_lower_copy(kv.first);
          if (kl == "authorization" || kl == "proxy-authorization" || kl == "cookie") return true;
          return cur_req.mode != RequestMode::Cors && !is_safelisted_header(kl);
        });
        if (cors) cors_origin = "null";
      }
      cur_req.referer = parsed->href;
      cur_req.url = next_url->href;
      if (resp.status_code == 303 ||
          ((resp.status_code == 301 || resp.status_code == 302) &&
           cur_req.method == "POST")) {
        cur_req.method = "GET";
        cur_req.body.clear();
        cur_req.content_type.clear();
      }
      continue;
    }

    // Decompress final response body
    std::string enc = resp.get_header("content-encoding");
    if (!enc.empty() && !resp.body.empty()) {
      auto dec = decompress_body(enc, resp.body, max_bytes);
      if (!dec.ok) {
        resp.ok = false;
        resp.error = dec.error;
        final_res = std::move(resp);
        break;
      }
      resp.body = std::move(dec.data);
    }

    final_res = std::move(resp);
    break;
  }

  auto t1 = std::chrono::steady_clock::now();
  final_res.elapsed_ms =
      std::chrono::duration<double, std::milli>(t1 - t0).count();
  return final_res;
}

HttpResponse HttpClient::execute_single(const HttpRequest& req,
                                        const ParsedUrl& url,
                                        const std::string& cookie_header,
                                        int timeout_ms,
                                        size_t max_bytes) {
  auto make_h2_session = [&](std::unique_ptr<TlsSocket> sock, std::string* err) -> std::unique_ptr<H2Session> {
    nghttp2_session_callbacks* cbs = nullptr;
    if (nghttp2_session_callbacks_new(&cbs) != 0) {
      if (err) *err = "nghttp2_session_callbacks_new failed";
      return nullptr;
    }
    nghttp2_session_callbacks_set_on_header_callback(cbs, h2_on_header_cb);
    nghttp2_session_callbacks_set_on_data_chunk_recv_callback(cbs, h2_on_data_cb);
    nghttp2_session_callbacks_set_on_stream_close_callback(cbs, h2_on_stream_close_cb);
    nghttp2_session_callbacks_set_on_frame_recv_callback(cbs, h2_on_frame_recv_cb);

    auto h2 = std::make_unique<H2Session>();
    h2->sock = std::move(sock);
    nghttp2_option* opt = nullptr;
    nghttp2_option_new(&opt);
    if (opt) {
      nghttp2_option_set_no_recv_client_magic(opt, 1);
      nghttp2_option_set_max_deflate_dynamic_table_size(opt, 4096);
    }
    int rc = nghttp2_session_client_new2(&h2->session, cbs, static_cast<H2SessionImpl*>(h2.get()), opt);
    if (opt) nghttp2_option_del(opt);
    if (rc != 0) {
      nghttp2_session_callbacks_del(cbs);
      if (err) *err = "nghttp2_session_client_new2 failed";
      return nullptr;
    }
    nghttp2_session_callbacks_del(cbs);

    nghttp2_settings_entry settings[] = {
        {NGHTTP2_SETTINGS_ENABLE_PUSH, 0},
        {NGHTTP2_SETTINGS_MAX_CONCURRENT_STREAMS, 32},
        {NGHTTP2_SETTINGS_INITIAL_WINDOW_SIZE, 512 * 1024},
    };
    nghttp2_submit_settings(h2->session, NGHTTP2_FLAG_NONE, settings, 3);
    nghttp2_session_set_local_window_size(h2->session, NGHTTP2_FLAG_NONE, 0, 512 * 1024);
    return h2;
  };

  ProxySpec proxy = resolve_proxy_for_url(cfg_.proxy_url, cfg_.no_proxy, url);
  const bool use_proxy = proxy.active();
  const bool http_abs_proxy = (use_proxy && proxy.is_http() && !url.is_secure());
  const std::string pool_host = use_proxy ? (url.host + "@" + proxy.key()) : url.host;

  // 1. Try reusing a live persistent HTTP/2 session first (zero TCP + TLS + H2 handshake!)
  if (url.is_secure() && req.allow_h2 && h2_pool_) {
    if (auto h2 = h2_pool_->acquire(pool_host, url.port, req.verify_tls)) {
      bool retryable = false;
      HttpResponse resp = execute_http2(*h2, req, url, cookie_header, timeout_ms, max_bytes, &retryable);
      if (resp.ok) {
        if (!h2->goaway_received && !h2->broken && h2->sock && h2->sock->is_open()) {
          h2_pool_->release(pool_host, url.port, req.verify_tls, std::move(h2));
        }
        return resp;
      }
      if (!retryable) {
        return resp;
      }
      // Stale/GOAWAY/REFUSED_STREAM H2 connection dropped before processing: fall through to fresh connect!
    }
  }

  // 2. Try HTTP/1.1 keep-alive pool, or open a new TCP/TLS socket
  auto open_socket = [&](std::string* err) {
    auto s = std::make_unique<TlsSocket>();
    int conn_to = (timeout_ms > 0) ? std::min(cfg_.connect_timeout_ms, timeout_ms)
                                   : cfg_.connect_timeout_ms;
    bool ok = use_proxy
                  ? s->connect_via_proxy(proxy, url.host, url.port, url.is_secure(),
                                         conn_to, timeout_ms, req.verify_tls, err)
                  : s->connect(url.host, url.port, url.is_secure(),
                               conn_to, timeout_ms, req.verify_tls, err,
                               /*enforce_ssrf=*/true, policy_.allow_localhost());
    if (!ok) s.reset();
    return s;
  };
  std::unique_ptr<TlsSocket> sock = pool_.acquire(url.scheme, pool_host, url.port, req.verify_tls);
  bool reused = (sock != nullptr);
  if (!sock) {
    HttpResponse r;
    sock = open_socket(&r.error);
    if (!sock) return r;
  }

  // Some servers drop a new HTTP/2 connection before answering, so it gets one more try.
  for (int attempt = 0; url.is_secure() && req.allow_h2 && sock->alpn() == "h2"; ++attempt) {
    HttpResponse resp;
    auto h2 = make_h2_session(std::move(sock), &resp.error);
    if (!h2) return resp;
    bool retryable = false;
    resp = execute_http2(*h2, req, url, cookie_header, timeout_ms, max_bytes, &retryable);
    if (resp.ok && !h2->goaway_received && !h2->broken && h2->sock && h2->sock->is_open() && h2_pool_) {
      h2_pool_->release(pool_host, url.port, req.verify_tls, std::move(h2));
    }
    if (resp.ok || !retryable || attempt > 0) return resp;
    reused = false;
    sock = open_socket(&resp.error);
    if (!sock) return resp;
  }

  HttpRequest eff_req = req;
  if (http_abs_proxy) {
    if (std::string pauth = proxy_basic_auth_value(proxy); !pauth.empty()) {
      eff_req.headers.emplace_back("Proxy-Authorization", pauth);
    }
    eff_req.headers.emplace_back("X-AiB-AbsProxy", "1");
  }

  HttpResponse resp;
  bool keep_alive = false;
  bool retryable = false;
  resp = execute_http1(*sock, eff_req, url, cookie_header, timeout_ms, max_bytes, &keep_alive, &retryable);

  // Retry once on fresh socket ONLY if reused HTTP/1.1 keep-alive connection dropped before response
  if (!resp.ok && reused && retryable) {
    sock->close();
    std::string err;
    sock = open_socket(&err);
    if (!sock) {
      resp.error = err;
      return resp;
    }
    if (url.is_secure() && req.allow_h2 && sock->alpn() == "h2") {
      auto h2 = make_h2_session(std::move(sock), &err);
      if (!h2) {
        resp.error = err;
        return resp;
      }
      resp = execute_http2(*h2, req, url, cookie_header, timeout_ms, max_bytes);
      if (resp.ok && !h2->goaway_received && !h2->broken && h2->sock && h2->sock->is_open() && h2_pool_) {
        h2_pool_->release(pool_host, url.port, req.verify_tls, std::move(h2));
      }
      return resp;
    }
    resp = execute_http1(*sock, eff_req, url, cookie_header, timeout_ms, max_bytes, &keep_alive);
  }

  if (resp.ok && keep_alive && sock->is_open()) {
    pool_.release(url.scheme, pool_host, url.port, std::move(sock), req.verify_tls);
  }
  return resp;
}

HttpResponse HttpClient::execute_http1(TlsSocket& sock,
                                       const HttpRequest& req,
                                       const ParsedUrl& url,
                                       const std::string& cookie_header,
                                       int timeout_ms,
                                       size_t max_bytes,
                                       bool* keep_alive_out,
                                       bool* retryable_out) {
  HttpResponse resp;
  resp.protocol = "http/1.1";
  *keep_alive_out = false;
  if (retryable_out) *retryable_out = false;

  bool has_ua = false;
  bool has_accept = false;
  bool has_accept_lang = false;
  bool has_ct = false;
  bool abs_proxy = false;
  for (const auto& [k, v] : req.headers) {
    std::string kl = to_lower_copy(k);
    if (kl == "user-agent") has_ua = true;
    else if (kl == "accept") has_accept = true;
    else if (kl == "accept-language") has_accept_lang = true;
    else if (kl == "content-type") has_ct = true;
    else if (kl == "x-aib-absproxy") abs_proxy = true;
  }

  std::ostringstream out;
  std::string req_target = abs_proxy ? (url.origin + url.target) : url.target;
  out << req.method << " " << req_target << " HTTP/1.1\r\n";
  out << "Host: " << url.host_header() << "\r\n";
  if (!has_ua) out << "User-Agent: " << cfg_.user_agent << "\r\n";
  if (!has_accept) out << "Accept: " << req.accept << "\r\n";
  if (!has_accept_lang) out << "Accept-Language: en-US,en;q=0.9\r\n";
  out << "Accept-Encoding: zstd, br, gzip, deflate\r\n";
  out << "Connection: keep-alive\r\n";

  if (!req.referer.empty()) {
    out << "Referer: " << sanitize_header_token(req.referer) << "\r\n";
  }
  if (!cookie_header.empty()) {
    out << "Cookie: " << sanitize_header_token(cookie_header) << "\r\n";
  }
  for (const auto& [k, v] : req.headers) {
    std::string kl = to_lower_copy(k);
    if (kl == "host" || kl == "connection" || kl == "keep-alive" ||
        kl == "transfer-encoding" || kl == "accept-encoding" || kl == "content-length" ||
        kl == "x-aib-absproxy") {
      continue;
    }
    std::string sk = sanitize_header_token(k);
    if (!sk.empty()) out << sk << ": " << sanitize_header_token(v) << "\r\n";
  }
  if (!req.content_type.empty() && !has_ct) {
    out << "Content-Type: " << sanitize_header_token(req.content_type) << "\r\n";
  }
  if (!req.body.empty() || req.method == "POST" || req.method == "PUT" || req.method == "PATCH") {
    out << "Content-Length: " << req.body.size() << "\r\n";
  }
  out << "\r\n";
  std::string head_str = out.str();

  if (sock.send_all(head_str.data(), head_str.size(), timeout_ms) < 0 ||
      (!req.body.empty() && sock.send_all(req.body.data(), req.body.size(), timeout_ms) < 0)) {
    if (retryable_out) *retryable_out = true;
    resp.error = "HTTP/1.1 send failed";
    return resp;
  }

  std::string buf;
  buf.reserve(16384);
  char chunk[16384];
  size_t header_end = std::string::npos;

  while (true) {
    header_end = buf.find("\r\n\r\n");
    while (header_end == std::string::npos) {
      ssize_t n = sock.recv_some(chunk, sizeof(chunk), timeout_ms);
      if (n <= 0) {
        if (retryable_out && buf.empty()) *retryable_out = true;
        resp.error = "HTTP/1.1 connection closed before headers";
        return resp;
      }
      buf.append(chunk, static_cast<size_t>(n));
      header_end = buf.find("\r\n\r\n");
      if (buf.size() > 128 * 1024 && header_end == std::string::npos) {
        resp.error = "HTTP/1.1 headers too large";
        return resp;
      }
    }
    // Skip ALL interim 1xx responses (100 Continue, 102 Processing, 103 Early Hints, etc.)
    if (is_interim_1xx_status(buf)) {
      buf.erase(0, header_end + 4);
      header_end = std::string::npos;
      continue;
    }
    break;
  }

  std::string_view header_block(buf.data(), header_end);
  size_t first_crlf = header_block.find("\r\n");
  std::string_view status_line =
      first_crlf == std::string_view::npos ? header_block : header_block.substr(0, first_crlf);

  // Parse HTTP/1.x <code>
  size_t sp = status_line.find(' ');
  if (sp == std::string_view::npos) {
    resp.error = "malformed HTTP status line";
    return resp;
  }
  try {
    resp.status_code = std::stoi(std::string(trim_sv(status_line.substr(sp + 1))));
  } catch (...) {
    resp.error = "invalid HTTP status code";
    return resp;
  }

  bool is_http10 = status_line.starts_with("HTTP/1.0");
  bool conn_close = is_http10;
  bool conn_keep_alive = false;
  bool is_chunked = false;
  bool has_content_length = false;
  size_t content_length = 0;

  if (first_crlf != std::string_view::npos) {
    size_t pos = first_crlf + 2;
    while (pos < header_block.size()) {
      size_t eol = header_block.find("\r\n", pos);
      std::string_view line =
          eol == std::string_view::npos ? header_block.substr(pos) : header_block.substr(pos, eol - pos);
      size_t colon = line.find(':');
      if (colon != std::string_view::npos) {
        std::string k = to_lower_copy(trim_sv(line.substr(0, colon)));
        std::string v(trim_sv(line.substr(colon + 1)));
        if (k == "transfer-encoding" && to_lower_copy(v).find("chunked") != std::string::npos) {
          is_chunked = true;
        } else if (k == "content-length") {
          try {
            content_length = std::stoull(v);
            has_content_length = true;
          } catch (...) {
          }
        } else if (k == "connection") {
          std::string vl = to_lower_copy(v);
          if (vl.find("close") != std::string::npos) conn_close = true;
          if (vl.find("keep-alive") != std::string::npos) conn_keep_alive = true;
        }
        resp.headers.emplace_back(std::move(k), std::move(v));
      }
      if (eol == std::string_view::npos) break;
      pos = eol + 2;
    }
  }

  std::string raw_body = buf.substr(header_end + 4);
  bool no_body = (req.method == "HEAD" || resp.status_code == 204 ||
                  resp.status_code == 304 || (resp.status_code >= 100 && resp.status_code < 200));

  if (!no_body) {
    if (is_chunked) {
      ChunkedDecoder decoder(max_bytes);
      std::string derr;
      if (!decoder.feed(raw_body, &derr)) {
        resp.error = derr;
        return resp;
      }
      while (!decoder.done()) {
        ssize_t n = sock.recv_some(chunk, sizeof(chunk), timeout_ms);
        if (n <= 0) {
          resp.error = "truncated chunked body";
          return resp;
        }
        if (!decoder.feed(std::string_view(chunk, static_cast<size_t>(n)), &derr)) {
          resp.error = derr;
          return resp;
        }
      }
      resp.raw_bytes = decoder.raw_bytes();
      resp.body = decoder.take_decoded();
    } else if (has_content_length) {
      if (content_length > max_bytes) {
        resp.error = "response Content-Length exceeds size limit";
        return resp;
      }
      while (raw_body.size() < content_length) {
        ssize_t n = sock.recv_some(chunk, sizeof(chunk), timeout_ms);
        if (n <= 0) {
          conn_close = true;
          sock.close();
          resp.error = "HTTP/1.1 truncated response body";
          return resp;
        }
        raw_body.append(chunk, static_cast<size_t>(n));
      }
      if (raw_body.size() > content_length) raw_body.resize(content_length);
      resp.raw_bytes = raw_body.size();
      resp.body = std::move(raw_body);
    } else {
      conn_close = true;
      while (true) {
        ssize_t n = sock.recv_some(chunk, sizeof(chunk), timeout_ms);
        if (n < 0 && request_expired()) {
          resp.error = "HTTP/1.1 truncated response body";
          return resp;
        }
        if (n <= 0) break;
        if (raw_body.size() + static_cast<size_t>(n) > max_bytes) {
          resp.error = "response body exceeds size limit";
          return resp;
        }
        raw_body.append(chunk, static_cast<size_t>(n));
      }
      resp.raw_bytes = raw_body.size();
      resp.body = std::move(raw_body);
    }
  } else {
    raw_body.clear();
  }

  *keep_alive_out = (!conn_close && (!is_http10 || conn_keep_alive) &&
                     (is_chunked || has_content_length || no_body));
  resp.ok = true;
  return resp;
}

HttpResponse HttpClient::execute_http2(H2Session& h2,
                                       const HttpRequest& req,
                                       const ParsedUrl& url,
                                       const std::string& cookie_header,
                                       int timeout_ms,
                                       size_t max_bytes,
                                       bool* retryable_out) {
  HttpResponse resp;
  resp.protocol = "h2";
  if (retryable_out) *retryable_out = false;
  if (!h2.sock || !h2.session) {
    resp.error = "HTTP/2 session not initialized";
    h2.broken = true;
    if (retryable_out) *retryable_out = true;
    return resp;
  }

  H2StreamState st;
  st.max_bytes = max_bytes;
  st.req_body = req.body;

  // RAII guard ensures active_stream is always cleared before returning H2Session to pool
  struct StreamGuard {
    H2Session& h2;
    StreamGuard(H2Session& s, H2StreamState* st_ptr) : h2(s) { h2.active_stream = st_ptr; }
    ~StreamGuard() { h2.active_stream = nullptr; }
  } guard(h2, &st);

  nghttp2_session* session = h2.session;
  TlsSocket& sock = *h2.sock;

  bool has_ua = false;
  bool has_accept = false;
  bool has_accept_lang = false;
  bool has_ct = false;
  for (const auto& [k, v] : req.headers) {
    std::string kl = to_lower_copy(k);
    if (kl == "user-agent") has_ua = true;
    else if (kl == "accept") has_accept = true;
    else if (kl == "accept-language") has_accept_lang = true;
    else if (kl == "content-type") has_ct = true;
  }

  std::string authority = url.host_header();
  std::string accept_enc = "zstd, br, gzip, deflate";
  std::vector<std::pair<std::string, std::string>> owned_headers;
  owned_headers.reserve(14 + req.headers.size());
  owned_headers.emplace_back(":method", req.method);
  owned_headers.emplace_back(":scheme", url.scheme);
  owned_headers.emplace_back(":authority", authority);
  owned_headers.emplace_back(":path", url.target);
  if (!has_ua) owned_headers.emplace_back("user-agent", cfg_.user_agent);
  if (!has_accept) owned_headers.emplace_back("accept", req.accept);
  if (!has_accept_lang) owned_headers.emplace_back("accept-language", "en-US,en;q=0.9");
  owned_headers.emplace_back("accept-encoding", accept_enc);
  if (!req.referer.empty()) owned_headers.emplace_back("referer", sanitize_header_token(req.referer));
  if (!cookie_header.empty()) owned_headers.emplace_back("cookie", sanitize_header_token(cookie_header));
  for (const auto& [k, v] : req.headers) {
    std::string kl = to_lower_copy(sanitize_header_token(k));
    if (kl.empty() || kl == "host" || kl == "connection" || kl == "keep-alive" ||
        kl == "transfer-encoding" || kl == "accept-encoding" || kl == "content-length") {
      continue;
    }
    owned_headers.emplace_back(std::move(kl), sanitize_header_token(v));
  }
  if (!req.content_type.empty() && !has_ct) {
    owned_headers.emplace_back("content-type", sanitize_header_token(req.content_type));
  }
  if (!req.body.empty() || req.method == "POST" || req.method == "PUT" || req.method == "PATCH") {
    owned_headers.emplace_back("content-length", std::to_string(req.body.size()));
  }

  std::vector<nghttp2_nv> nva;
  nva.reserve(owned_headers.size());
  for (const auto& [k, v] : owned_headers) {
    nva.push_back(make_nv(k, v));
  }

  nghttp2_data_provider dp{};
  nghttp2_data_provider* dp_ptr = nullptr;
  if (!req.body.empty()) {
    dp.source.ptr = &st;
    dp.read_callback = h2_data_read_cb;
    dp_ptr = &dp;
  }

  st.stream_id = nghttp2_submit_request(session, nullptr, nva.data(), nva.size(), dp_ptr, nullptr);
  if (st.stream_id < 0) {
    h2.broken = true;
    if (retryable_out) *retryable_out = true;
    resp.error = "nghttp2_submit_request failed";
    return resp;
  }

  auto flush_send = [&]() -> bool {
    while (true) {
      const uint8_t* data_ptr = nullptr;
      ssize_t len = nghttp2_session_mem_send(session, &data_ptr);
      if (len < 0) return false;
      if (len == 0) return true;
      if (sock.send_all(data_ptr, static_cast<size_t>(len), timeout_ms) < 0) return false;
    }
  };

  if (!flush_send()) {
    h2.broken = true;
    if (retryable_out) *retryable_out = true;
    resp.error = "HTTP/2 initial send failed";
    return resp;
  }

  bool is_idempotent = (req.method == "GET" || req.method == "HEAD" || req.method == "OPTIONS");
  char buf[16384];
  while (!st.done && !st.overflow) {
    ssize_t n = sock.recv_some(buf, sizeof(buf), timeout_ms);
    if (n <= 0) {
      h2.broken = true;
      if (retryable_out && st.status_code == 0 && (is_idempotent || h2.goaway_received)) {
        *retryable_out = true;
      }
      resp.error = "HTTP/2 connection closed before stream finished";
      return resp;
    }
    ssize_t consumed = nghttp2_session_mem_recv(session, reinterpret_cast<const uint8_t*>(buf),
                                                static_cast<size_t>(n));
    if (st.overflow) {
      h2.broken = true;
      if (retryable_out) *retryable_out = false;
      resp.error = "HTTP/2 response body exceeds size limit";
      return resp;
    }
    if (consumed < 0) {
      h2.broken = true;
      if (retryable_out && st.status_code == 0 && is_idempotent) {
        *retryable_out = true;
      }
      resp.error = std::string("nghttp2_session_mem_recv error: ") +
                   nghttp2_strerror(static_cast<int>(consumed));
      return resp;
    }
    if (!flush_send()) {
      h2.broken = true;
      if (retryable_out && st.status_code == 0 && is_idempotent) {
        *retryable_out = true;
      }
      resp.error = "HTTP/2 send failed during recv loop";
      return resp;
    }
  }

  if (st.overflow) {
    h2.broken = true;
    if (retryable_out) *retryable_out = false;
    resp.error = "HTTP/2 response body exceeds size limit";
    return resp;
  }
  if (st.error_code != 0) {
    h2.broken = true;
    // RFC 9113 §8.1.4: REFUSED_STREAM guarantees zero server-side processing (safe to retry even for POST!)
    if (retryable_out &&
        (st.error_code == NGHTTP2_REFUSED_STREAM ||
         (st.status_code == 0 && (is_idempotent || h2.goaway_received)))) {
      *retryable_out = true;
    }
    resp.error = "HTTP/2 stream closed with error code " + std::to_string(st.error_code);
    return resp;
  }
  if (!nghttp2_session_want_read(session)) {
    h2.goaway_received = true;
  }

  resp.status_code = st.status_code;
  resp.headers = std::move(st.headers);
  resp.raw_bytes = st.body.size();
  resp.body = std::move(st.body);
  resp.ok = true;
  return resp;
}

}  // namespace aib
