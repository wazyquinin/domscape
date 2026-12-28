#pragma once

#include <cstdint>
#include <vector>

#if defined(__linux__)
#include <sys/epoll.h>
#include <unistd.h>
#elif defined(__APPLE__) || defined(__FreeBSD__) || defined(__OpenBSD__)
#include <sys/event.h>
#include <sys/time.h>
#include <unistd.h>
#include <unordered_map>
#else
#include <poll.h>
#include <unordered_map>
#endif

namespace aib {

// Cross-platform zero-overhead event poller:
// - Linux: epoll (identical hot-path performance)
// - macOS / BSD: kqueue
// - Other POSIX: poll()
class Poller {
 public:
  enum EventBits : uint32_t {
    kRead = 1u << 0,
    kWrite = 1u << 1,
    kError = 1u << 2,
    kHangup = 1u << 3,
  };

  struct ReadyEvent {
    int fd = -1;
    uint32_t events = 0;
  };

  Poller() = default;
  ~Poller() { close(); }

  Poller(const Poller&) = delete;
  Poller& operator=(const Poller&) = delete;

  bool valid() const noexcept {
#if defined(__linux__) || defined(__APPLE__) || defined(__FreeBSD__) || defined(__OpenBSD__)
    return pfd_ >= 0;
#else
    return open_;
#endif
  }

  bool open() {
    close();
#if defined(__linux__)
    pfd_ = ::epoll_create1(EPOLL_CLOEXEC);
    return pfd_ >= 0;
#elif defined(__APPLE__) || defined(__FreeBSD__) || defined(__OpenBSD__)
    pfd_ = ::kqueue();
    return pfd_ >= 0;
#else
    open_ = true;
    return true;
#endif
  }

  void close() noexcept {
#if defined(__linux__)
    if (pfd_ >= 0) {
      ::close(pfd_);
      pfd_ = -1;
    }
#elif defined(__APPLE__) || defined(__FreeBSD__) || defined(__OpenBSD__)
    if (pfd_ >= 0) {
      ::close(pfd_);
      pfd_ = -1;
    }
    masks_.clear();
#else
    open_ = false;
    masks_.clear();
#endif
  }

  bool add(int fd, uint32_t mask) {
    if (fd < 0 || !valid()) return false;
#if defined(__linux__)
    struct epoll_event ev{};
    ev.events = to_epoll(mask);
    ev.data.fd = fd;
    return ::epoll_ctl(pfd_, EPOLL_CTL_ADD, fd, &ev) == 0;
#elif defined(__APPLE__) || defined(__FreeBSD__) || defined(__OpenBSD__)
    struct kevent chgs[2];
    int n = 0;
    if (mask & kRead) EV_SET(&chgs[n++], fd, EVFILT_READ, EV_ADD | EV_ENABLE, 0, 0, nullptr);
    if (mask & kWrite) EV_SET(&chgs[n++], fd, EVFILT_WRITE, EV_ADD | EV_ENABLE, 0, 0, nullptr);
    if (n > 0 && ::kevent(pfd_, chgs, n, nullptr, 0, nullptr) != 0) return false;
    masks_[fd] = mask;
    return true;
#else
    masks_[fd] = mask;
    return true;
#endif
  }

  bool mod(int fd, uint32_t mask) {
    if (fd < 0 || !valid()) return false;
#if defined(__linux__)
    struct epoll_event ev{};
    ev.events = to_epoll(mask);
    ev.data.fd = fd;
    return ::epoll_ctl(pfd_, EPOLL_CTL_MOD, fd, &ev) == 0;
#elif defined(__APPLE__) || defined(__FreeBSD__) || defined(__OpenBSD__)
    uint32_t old = 0;
    if (auto it = masks_.find(fd); it != masks_.end()) old = it->second;
    struct kevent chgs[2];
    int n = 0;
    if ((mask & kRead) && !(old & kRead)) EV_SET(&chgs[n++], fd, EVFILT_READ, EV_ADD | EV_ENABLE, 0, 0, nullptr);
    else if (!(mask & kRead) && (old & kRead)) EV_SET(&chgs[n++], fd, EVFILT_READ, EV_DELETE, 0, 0, nullptr);
    if ((mask & kWrite) && !(old & kWrite)) EV_SET(&chgs[n++], fd, EVFILT_WRITE, EV_ADD | EV_ENABLE, 0, 0, nullptr);
    else if (!(mask & kWrite) && (old & kWrite)) EV_SET(&chgs[n++], fd, EVFILT_WRITE, EV_DELETE, 0, 0, nullptr);
    if (n > 0) ::kevent(pfd_, chgs, n, nullptr, 0, nullptr);
    masks_[fd] = mask;
    return true;
#else
    masks_[fd] = mask;
    return true;
#endif
  }

  void del(int fd) noexcept {
    if (fd < 0 || !valid()) return;
#if defined(__linux__)
    ::epoll_ctl(pfd_, EPOLL_CTL_DEL, fd, nullptr);
#elif defined(__APPLE__) || defined(__FreeBSD__) || defined(__OpenBSD__)
    auto it = masks_.find(fd);
    if (it != masks_.end()) {
      struct kevent chgs[2];
      int n = 0;
      if (it->second & kRead) EV_SET(&chgs[n++], fd, EVFILT_READ, EV_DELETE, 0, 0, nullptr);
      if (it->second & kWrite) EV_SET(&chgs[n++], fd, EVFILT_WRITE, EV_DELETE, 0, 0, nullptr);
      if (n > 0) ::kevent(pfd_, chgs, n, nullptr, 0, nullptr);
      masks_.erase(it);
    }
#else
    masks_.erase(fd);
#endif
  }

  int wait(std::vector<ReadyEvent>& out, int max_events, int timeout_ms) {
    out.clear();
    if (!valid() || max_events <= 0) return -1;
#if defined(__linux__)
    epoll_buf_.resize(static_cast<size_t>(max_events));
    int n = ::epoll_wait(pfd_, epoll_buf_.data(), max_events, timeout_ms);
    if (n <= 0) return n;
    out.reserve(static_cast<size_t>(n));
    for (int i = 0; i < n; ++i) {
      uint32_t m = 0;
      uint32_t ev = epoll_buf_[static_cast<size_t>(i)].events;
      if (ev & EPOLLIN) m |= kRead;
      if (ev & EPOLLOUT) m |= kWrite;
      if (ev & EPOLLERR) m |= kError;
      if (ev & (EPOLLHUP | EPOLLRDHUP)) m |= kHangup;
      out.push_back({epoll_buf_[static_cast<size_t>(i)].data.fd, m});
    }
    return n;
#elif defined(__APPLE__) || defined(__FreeBSD__) || defined(__OpenBSD__)
    kevent_buf_.resize(static_cast<size_t>(max_events));
    struct timespec ts{};
    struct timespec* tsp = nullptr;
    if (timeout_ms >= 0) {
      ts.tv_sec = timeout_ms / 1000;
      ts.tv_nsec = static_cast<long>(timeout_ms % 1000) * 1000000L;
      tsp = &ts;
    }
    int n = ::kevent(pfd_, nullptr, 0, kevent_buf_.data(), max_events, tsp);
    if (n <= 0) return n;
    out.reserve(static_cast<size_t>(n));
    for (int i = 0; i < n; ++i) {
      const auto& ke = kevent_buf_[static_cast<size_t>(i)];
      uint32_t m = 0;
      if (ke.filter == EVFILT_READ) m |= kRead;
      if (ke.filter == EVFILT_WRITE) m |= kWrite;
      if (ke.flags & EV_EOF) m |= kHangup;
      if (ke.flags & EV_ERROR) m |= kError;
      out.push_back({static_cast<int>(ke.ident), m});
    }
    return n;
#else
    poll_buf_.clear();
    poll_buf_.reserve(masks_.size());
    for (const auto& [fd, mask] : masks_) {
      short ev = 0;
      if (mask & kRead) ev |= POLLIN;
      if (mask & kWrite) ev |= POLLOUT;
      poll_buf_.push_back({fd, ev, 0});
    }
    int n = ::poll(poll_buf_.data(), poll_buf_.size(), timeout_ms);
    if (n <= 0) return n;
    for (const auto& pf : poll_buf_) {
      if (pf.revents == 0) continue;
      uint32_t m = 0;
      if (pf.revents & POLLIN) m |= kRead;
      if (pf.revents & POLLOUT) m |= kWrite;
      if (pf.revents & POLLERR) m |= kError;
      if (pf.revents & (POLLHUP | POLLNVAL)) m |= kHangup;
      out.push_back({pf.fd, m});
      if (static_cast<int>(out.size()) >= max_events) break;
    }
    return static_cast<int>(out.size());
#endif
  }

 private:
#if defined(__linux__)
  static uint32_t to_epoll(uint32_t mask) noexcept {
    uint32_t ev = 0;
    if (mask & kRead) ev |= EPOLLIN;
    if (mask & kWrite) ev |= EPOLLOUT;
    return ev;
  }
  int pfd_ = -1;
  std::vector<struct epoll_event> epoll_buf_;
#elif defined(__APPLE__) || defined(__FreeBSD__) || defined(__OpenBSD__)
  int pfd_ = -1;
  std::unordered_map<int, uint32_t> masks_;
  std::vector<struct kevent> kevent_buf_;
#else
  bool open_ = false;
  std::unordered_map<int, uint32_t> masks_;
  std::vector<struct pollfd> poll_buf_;
#endif
};

}  // namespace aib
