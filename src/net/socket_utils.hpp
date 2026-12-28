#pragma once

#include <fcntl.h>
#include <sys/socket.h>
#include <unistd.h>

namespace aib {

inline bool configure_async_fd(int fd) {
  const int flags = ::fcntl(fd, F_GETFL);
  return flags >= 0 && ::fcntl(fd, F_SETFL, flags | O_NONBLOCK) == 0 &&
         ::fcntl(fd, F_SETFD, FD_CLOEXEC) == 0;
}

inline int open_async_socket(int family, int type, int protocol) {
#if defined(SOCK_NONBLOCK) && defined(SOCK_CLOEXEC)
  return ::socket(family, type | SOCK_NONBLOCK | SOCK_CLOEXEC, protocol);
#else
  int fd = ::socket(family, type, protocol);
  if (fd >= 0 && !configure_async_fd(fd)) {
    ::close(fd);
    return -1;
  }
  return fd;
#endif
}

}  // namespace aib
