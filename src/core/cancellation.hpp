#pragma once

#include <algorithm>
#include <chrono>
#include <stop_token>
#include <utility>

namespace aib {

// Bind only the current job (and explicitly inherited workers), never the entire process.
inline thread_local std::stop_token request_stop;
inline bool cancelled() { return request_stop.stop_requested(); }

struct RequestScope {
  explicit RequestScope(std::stop_token token) : previous(std::exchange(request_stop, std::move(token))) {}
  ~RequestScope() { request_stop = std::move(previous); }
  std::stop_token previous;
};

// Latest moment the HTTP request on this thread may still use the network. Socket timeouts restart
// with every byte, so without it a server that trickles data could hold a tab for hours.
inline thread_local auto request_deadline = std::chrono::steady_clock::time_point::max();
inline bool request_expired() { return std::chrono::steady_clock::now() >= request_deadline; }

struct DeadlineScope {
  explicit DeadlineScope(std::chrono::steady_clock::time_point end)
      : previous(std::exchange(request_deadline, std::min(request_deadline, end))) {}
  ~DeadlineScope() { request_deadline = previous; }
  std::chrono::steady_clock::time_point previous;
};

}  // namespace aib
