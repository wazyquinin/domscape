#pragma once

#include <cstddef>
#include <cstdint>
#include <deque>
#include <map>
#include <mutex>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

namespace aib {

struct WebRtcEvent {
  std::string kind;  // icecandidate, iceconnectionstatechange, datachannel, dc_open, dc_message, dc_close
  uint32_t channel_id = 0;
  std::string label;
  std::string data;
  bool binary = false;
  std::string state;
};

// Thread-safe session-scoped pure-C++ WebRTC pseudo-engine (RTCPeerConnection + RTCDataChannel).
// Emits RFC 4566 SDP Offer/Answer and privacy-safe synthetic .local ICE candidates (never leaks
// real LAN/private IPv4 addresses). Supports same-tab AND cross-tab DataChannel messaging.
class WebRtcRegistry {
 public:
  static constexpr size_t kMaxPeers = 32u;
  static constexpr size_t kMaxMsgBytes = 1024u * 1024u;
  static constexpr size_t kMaxEventsPerPeer = 256u;

  uint32_t create_peer();
  void close_peer(uint32_t peer_id);

  std::string create_offer(uint32_t peer_id,
                           bool has_dc = true,
                           bool has_audio = false,
                           bool has_video = false);
  std::string create_answer(uint32_t peer_id);
  bool set_local_description(uint32_t peer_id, std::string_view type, std::string_view sdp);
  bool set_remote_description(uint32_t peer_id, std::string_view type, std::string_view sdp);
  bool add_ice_candidate(uint32_t peer_id, std::string_view candidate);

  uint32_t create_data_channel(uint32_t peer_id,
                               std::string_view label,
                               std::string_view protocol = {});
  bool send_data_channel(uint32_t peer_id,
                         uint32_t dc_id,
                         std::string_view payload,
                         bool binary);
  void close_data_channel(uint32_t peer_id, uint32_t dc_id);

  std::vector<WebRtcEvent> poll_events(uint32_t peer_id);
  bool has_pending_events_for_peers(const std::vector<uint32_t>& peer_ids) const;

 private:
  struct ChannelState {
    uint32_t id = 0;
    std::string label;
    std::string protocol;
    uint32_t remote_channel_id = 0;
    bool open_emitted = false;
  };
  struct PeerState {
    uint32_t id = 0;
    uint32_t paired_peer_id = 0;
    std::string ice_ufrag;
    std::string ice_pwd;
    std::string fingerprint;
    std::string local_type;
    std::string remote_type;
    std::string ice_state = "new";
    bool closed = false;
    uint32_t next_dc_id = 1;
    std::map<uint32_t, ChannelState> channels;
    std::deque<WebRtcEvent> events;
  };

  static void push_event(PeerState& p, WebRtcEvent ev);
  void try_complete_handshake_locked(PeerState& a, PeerState& b);

  mutable std::mutex mu_;
  uint32_t next_peer_id_ = 1;
  std::unordered_map<uint32_t, PeerState> peers_;
};

}  // namespace aib
