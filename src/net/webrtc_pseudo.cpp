#include "net/webrtc_pseudo.hpp"

#include <openssl/rand.h>

#include <algorithm>
#include <cstdio>
#include <cstdlib>
#include <sstream>

namespace aib {

namespace {

std::string rand_hex(size_t bytes) {
  std::vector<uint8_t> buf(bytes, 0);
  RAND_bytes(buf.data(), static_cast<int>(buf.size()));
  static constexpr char kH[] = "0123456789abcdef";
  std::string out;
  out.reserve(bytes * 2);
  for (uint8_t b : buf) {
    out.push_back(kH[(b >> 4) & 0x0F]);
    out.push_back(kH[b & 0x0F]);
  }
  return out;
}

std::string rand_fingerprint() {
  std::vector<uint8_t> buf(32, 0);
  RAND_bytes(buf.data(), static_cast<int>(buf.size()));
  std::string out;
  out.reserve(96);
  char tmp[4];
  for (size_t i = 0; i < buf.size(); ++i) {
    if (i > 0) out.push_back(':');
    std::snprintf(tmp, sizeof(tmp), "%02X", buf[i]);
    out += tmp;
  }
  return out;
}

uint32_t parse_sdp_peer_id(std::string_view sdp) {
  size_t p = sdp.find("a=x-domscape-peer:");
  if (p == std::string_view::npos) return 0;
  p += 18;
  uint32_t id = 0;
  while (p < sdp.size() && sdp[p] >= '0' && sdp[p] <= '9') {
    id = id * 10u + static_cast<uint32_t>(sdp[p] - '0');
    ++p;
  }
  return id;
}

std::string parse_sdp_ufrag(std::string_view sdp) {
  size_t p = sdp.find("a=ice-ufrag:");
  if (p == std::string_view::npos) return {};
  p += 12;
  size_t e = sdp.find_first_of("\r\n", p);
  return std::string(sdp.substr(p, e == std::string_view::npos ? std::string_view::npos : e - p));
}

}  // namespace

void WebRtcRegistry::push_event(PeerState& p, WebRtcEvent ev) {
  if (p.events.size() >= kMaxEventsPerPeer) p.events.pop_front();
  p.events.push_back(std::move(ev));
}

uint32_t WebRtcRegistry::create_peer() {
  std::lock_guard<std::mutex> lk(mu_);
  if (peers_.size() >= kMaxPeers) return 0;
  uint32_t id = next_peer_id_++;
  PeerState ps;
  ps.id = id;
  ps.ice_ufrag = rand_hex(4);
  ps.ice_pwd = rand_hex(12);
  ps.fingerprint = rand_fingerprint();
  peers_.emplace(id, std::move(ps));
  return id;
}

void WebRtcRegistry::close_peer(uint32_t peer_id) {
  std::lock_guard<std::mutex> lk(mu_);
  auto it = peers_.find(peer_id);
  if (it == peers_.end()) return;
  uint32_t rem_id = it->second.paired_peer_id;
  if (rem_id != 0) {
    auto rit = peers_.find(rem_id);
    if (rit != peers_.end()) {
      for (const auto& [dc_id, ch] : rit->second.channels) {
        push_event(rit->second, {"dc_close", dc_id, ch.label, "", false, "closed"});
      }
      rit->second.paired_peer_id = 0;
      rit->second.ice_state = "closed";
      push_event(rit->second, {"iceconnectionstatechange", 0, "", "", false, "closed"});
    }
  }
  peers_.erase(it);
}

std::string WebRtcRegistry::create_offer(uint32_t peer_id,
                                         bool has_dc,
                                         bool has_audio,
                                         bool has_video) {
  std::lock_guard<std::mutex> lk(mu_);
  auto it = peers_.find(peer_id);
  if (it == peers_.end()) return {};
  const auto& p = it->second;
  std::ostringstream oss;
  oss << "v=0\r\n"
      << "o=- " << (1000000 + p.id) << " 2 IN IP4 127.0.0.1\r\n"
      << "s=-\r\n"
      << "t=0 0\r\n"
      << "a=ice-ufrag:" << p.ice_ufrag << "\r\n"
      << "a=ice-pwd:" << p.ice_pwd << "\r\n"
      << "a=fingerprint:sha-256 " << p.fingerprint << "\r\n"
      << "a=setup:actpass\r\n"
      << "a=x-domscape-peer:" << p.id << "\r\n";
  if (has_dc || !p.channels.empty()) {
    oss << "m=application 9 UDP/DTLS/SCTP webrtc-datachannel\r\n"
        << "c=IN IP4 0.0.0.0\r\n"
        << "a=sctp-port:5000\r\n";
  }
  if (has_audio) {
    oss << "m=audio 9 UDP/TLS/RTP/SAVPF 111\r\n"
        << "c=IN IP4 0.0.0.0\r\n"
        << "a=rtpmap:111 opus/48000/2\r\n";
  }
  if (has_video) {
    oss << "m=video 9 UDP/TLS/RTP/SAVPF 96\r\n"
        << "c=IN IP4 0.0.0.0\r\n"
        << "a=rtpmap:96 VP8/90000\r\n";
  }
  return oss.str();
}

std::string WebRtcRegistry::create_answer(uint32_t peer_id) {
  std::lock_guard<std::mutex> lk(mu_);
  auto it = peers_.find(peer_id);
  if (it == peers_.end()) return {};
  const auto& p = it->second;
  std::ostringstream oss;
  oss << "v=0\r\n"
      << "o=- " << (2000000 + p.id) << " 2 IN IP4 127.0.0.1\r\n"
      << "s=-\r\n"
      << "t=0 0\r\n"
      << "a=ice-ufrag:" << p.ice_ufrag << "\r\n"
      << "a=ice-pwd:" << p.ice_pwd << "\r\n"
      << "a=fingerprint:sha-256 " << p.fingerprint << "\r\n"
      << "a=setup:active\r\n"
      << "a=x-domscape-peer:" << p.id << "\r\n"
      << "m=application 9 UDP/DTLS/SCTP webrtc-datachannel\r\n"
      << "c=IN IP4 0.0.0.0\r\n"
      << "a=sctp-port:5000\r\n";
  return oss.str();
}

void WebRtcRegistry::try_complete_handshake_locked(PeerState& a, PeerState& b) {
  if (a.local_type.empty() || a.remote_type.empty() ||
      b.local_type.empty() || b.remote_type.empty()) {
    return;
  }
  if (a.ice_state != "connected") {
    a.ice_state = "connected";
    push_event(a, {"iceconnectionstatechange", 0, "", "", false, "connected"});
  }
  if (b.ice_state != "connected") {
    b.ice_state = "connected";
    push_event(b, {"iceconnectionstatechange", 0, "", "", false, "connected"});
  }
  // Open pending local channels on both peers and mirror onto remote peer.
  for (auto& [id, ch] : a.channels) {
    if (!ch.open_emitted) {
      ch.open_emitted = true;
      push_event(a, {"dc_open", ch.id, ch.label, "", false, "open"});
      if (ch.remote_channel_id == 0) {
        uint32_t rid = b.next_dc_id++;
        ch.remote_channel_id = rid;
        ChannelState mirror{rid, ch.label, ch.protocol, ch.id, true};
        b.channels.emplace(rid, std::move(mirror));
        push_event(b, {"datachannel", rid, ch.label, ch.protocol, false, "open"});
        push_event(b, {"dc_open", rid, ch.label, "", false, "open"});
      }
    }
  }
  for (auto& [id, ch] : b.channels) {
    if (!ch.open_emitted) {
      ch.open_emitted = true;
      push_event(b, {"dc_open", ch.id, ch.label, "", false, "open"});
      if (ch.remote_channel_id == 0) {
        uint32_t rid = a.next_dc_id++;
        ch.remote_channel_id = rid;
        ChannelState mirror{rid, ch.label, ch.protocol, ch.id, true};
        a.channels.emplace(rid, std::move(mirror));
        push_event(a, {"datachannel", rid, ch.label, ch.protocol, false, "open"});
        push_event(a, {"dc_open", rid, ch.label, "", false, "open"});
      }
    }
  }
}

bool WebRtcRegistry::set_local_description(uint32_t peer_id,
                                           std::string_view type,
                                           std::string_view) {
  std::lock_guard<std::mutex> lk(mu_);
  auto it = peers_.find(peer_id);
  if (it == peers_.end()) return false;
  it->second.local_type = std::string(type);
  // Privacy-safe synthetic .local mDNS ICE candidate (never probes/leaks real LAN IPs!)
  std::string cand = "candidate:1 1 UDP 2122260223 domscape-peer-" +
                     std::to_string(peer_id) + ".local 5000 typ host";
  push_event(it->second, {"icecandidate", 0, "", std::move(cand), false, ""});
  push_event(it->second, {"icecandidate", 0, "", "", false, "complete"});
  if (it->second.paired_peer_id != 0) {
    auto rit = peers_.find(it->second.paired_peer_id);
    if (rit != peers_.end()) try_complete_handshake_locked(it->second, rit->second);
  }
  return true;
}

bool WebRtcRegistry::set_remote_description(uint32_t peer_id,
                                            std::string_view type,
                                            std::string_view sdp) {
  std::lock_guard<std::mutex> lk(mu_);
  auto it = peers_.find(peer_id);
  if (it == peers_.end()) return false;
  it->second.remote_type = std::string(type);
  uint32_t rem_id = parse_sdp_peer_id(sdp);
  if (rem_id == 0) {
    std::string uf = parse_sdp_ufrag(sdp);
    if (!uf.empty()) {
      for (const auto& [pid, ps] : peers_) {
        if (pid != peer_id && ps.ice_ufrag == uf) { rem_id = pid; break; }
      }
    }
  }
  if (rem_id != 0 && rem_id != peer_id) {
    auto rit = peers_.find(rem_id);
    if (rit != peers_.end()) {
      it->second.paired_peer_id = rem_id;
      rit->second.paired_peer_id = peer_id;
      it->second.ice_state = "checking";
      push_event(it->second, {"iceconnectionstatechange", 0, "", "", false, "checking"});
      try_complete_handshake_locked(it->second, rit->second);
    }
  }
  return true;
}

bool WebRtcRegistry::add_ice_candidate(uint32_t peer_id, std::string_view) {
  std::lock_guard<std::mutex> lk(mu_);
  return peers_.find(peer_id) != peers_.end();
}

uint32_t WebRtcRegistry::create_data_channel(uint32_t peer_id,
                                             std::string_view label,
                                             std::string_view protocol) {
  std::lock_guard<std::mutex> lk(mu_);
  auto it = peers_.find(peer_id);
  if (it == peers_.end()) return 0;
  uint32_t dc_id = it->second.next_dc_id++;
  ChannelState ch{dc_id, std::string(label), std::string(protocol), 0, false};
  it->second.channels.emplace(dc_id, std::move(ch));
  if (it->second.ice_state == "connected" && it->second.paired_peer_id != 0) {
    auto rit = peers_.find(it->second.paired_peer_id);
    if (rit != peers_.end()) {
      try_complete_handshake_locked(it->second, rit->second);
    }
  }
  return dc_id;
}

bool WebRtcRegistry::send_data_channel(uint32_t peer_id,
                                       uint32_t dc_id,
                                       std::string_view payload,
                                       bool binary) {
  std::lock_guard<std::mutex> lk(mu_);
  if (payload.size() > kMaxMsgBytes) return false;
  auto it = peers_.find(peer_id);
  if (it == peers_.end() || it->second.paired_peer_id == 0) return false;
  auto cit = it->second.channels.find(dc_id);
  if (cit == it->second.channels.end() || cit->second.remote_channel_id == 0) return false;
  auto rit = peers_.find(it->second.paired_peer_id);
  if (rit == peers_.end()) return false;
  push_event(rit->second, {"dc_message", cit->second.remote_channel_id, cit->second.label,
                           std::string(payload), binary, ""});
  return true;
}

void WebRtcRegistry::close_data_channel(uint32_t peer_id, uint32_t dc_id) {
  std::lock_guard<std::mutex> lk(mu_);
  auto it = peers_.find(peer_id);
  if (it == peers_.end()) return;
  auto cit = it->second.channels.find(dc_id);
  if (cit == it->second.channels.end()) return;
  uint32_t rem_dc = cit->second.remote_channel_id;
  std::string lbl = cit->second.label;
  uint32_t rem_pid = it->second.paired_peer_id;
  it->second.channels.erase(cit);
  if (rem_pid != 0 && rem_dc != 0) {
    auto rit = peers_.find(rem_pid);
    if (rit != peers_.end()) {
      rit->second.channels.erase(rem_dc);
      push_event(rit->second, {"dc_close", rem_dc, lbl, "", false, "closed"});
    }
  }
}

std::vector<WebRtcEvent> WebRtcRegistry::poll_events(uint32_t peer_id) {
  std::lock_guard<std::mutex> lk(mu_);
  std::vector<WebRtcEvent> out;
  auto it = peers_.find(peer_id);
  if (it == peers_.end()) return out;
  while (!it->second.events.empty()) {
    out.push_back(std::move(it->second.events.front()));
    it->second.events.pop_front();
  }
  return out;
}

bool WebRtcRegistry::has_pending_events_for_peers(const std::vector<uint32_t>& peer_ids) const {
  std::lock_guard<std::mutex> lk(mu_);
  for (uint32_t pid : peer_ids) {
    auto it = peers_.find(pid);
    if (it != peers_.end() && !it->second.events.empty()) return true;
  }
  return false;
}

}  // namespace aib
