#pragma once

#include <memory>
#include <pthread.h>
#include <system_error>
#include <utility>

namespace aib {

// Thread for work that loads pages. Only glibc gives threads 8 MB of stack by default; macOS gives
// 512 KB, which a deeply nested page overflows. Joins when destroyed.
class WorkerThread {
 public:
  template <typename F>
  explicit WorkerThread(F fn) {
    auto task = std::make_unique<F>(std::move(fn));
    pthread_attr_t attr;
    pthread_attr_init(&attr);
#if !defined(__GLIBC__)
    pthread_attr_setstacksize(&attr, 8 * 1024 * 1024);
#endif
    const int rc = pthread_create(&thread_, &attr, [](void* arg) -> void* {
      std::unique_ptr<F> owned(static_cast<F*>(arg));
      (*owned)();
      return nullptr;
    }, task.get());
    pthread_attr_destroy(&attr);
    if (rc != 0) throw std::system_error(rc, std::generic_category(), "pthread_create");
    task.release();
    joinable_ = true;
  }
  WorkerThread(WorkerThread&& other) noexcept
      : thread_(other.thread_), joinable_(std::exchange(other.joinable_, false)) {}
  WorkerThread& operator=(WorkerThread&&) = delete;
  ~WorkerThread() { join(); }

  void join() {
    if (std::exchange(joinable_, false)) pthread_join(thread_, nullptr);
  }

 private:
  pthread_t thread_{};
  bool joinable_ = false;
};

}  // namespace aib
