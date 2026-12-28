#pragma once

#include "extract/media_inspector.hpp"

#include <string_view>

namespace aib {

// Pure-C++ zero-dependency audio/video container, subtitle, and PCM signal decoder.
// Handles MP4/MOV/M4A (ISO BMFF + tx3g/wvtt subtitles), WebM/MKV (EBML), MP3 (ID3v1/v2 + MPEG frame),
// OGG (Opus/Vorbis), WAV (RIFF fmt + INFO + PCM dBFS/silence/ZCR analysis), FLAC, HLS (.m3u8),
// and MPEG-DASH (.mpd). Optional bounded ffprobe fallback when pure-C++ leaves format unrecognized.
class AvDecoder {
 public:
  static bool is_av_media(std::string_view content_type, std::string_view body);
  static MediaInfo decode(std::string_view content_type,
                          std::string_view body,
                          std::string_view source_url = {});
};

}  // namespace aib
