#pragma once

#if defined(__GLIBC__)
#include <malloc.h>
#endif

namespace aib {

inline void configure_process_allocator() {
#if defined(__GLIBC__)
  static const bool kConfigured = []() {
    mallopt(M_ARENA_MAX, 2);
    mallopt(M_MMAP_THRESHOLD, 64 * 1024);
    mallopt(M_TRIM_THRESHOLD, 64 * 1024);
    return true;
  }();
  (void)kConfigured;
#endif
}

inline void trim_process_heap() {
#if defined(__GLIBC__)
  malloc_trim(0);
#endif
}

}  // namespace aib
