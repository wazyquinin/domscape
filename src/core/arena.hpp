#pragma once

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <memory>
#include <new>
#include <string_view>
#include <utility>
#include <vector>

namespace aib {

class ArenaAllocator {
 public:
  static constexpr size_t kDefaultSlabSize = 64 * 1024;

  explicit ArenaAllocator(size_t slab_size = kDefaultSlabSize)
      : slab_size_(slab_size > 256 ? slab_size : kDefaultSlabSize) {}

  ArenaAllocator(const ArenaAllocator&) = delete;
  ArenaAllocator& operator=(const ArenaAllocator&) = delete;
  ArenaAllocator(ArenaAllocator&&) noexcept = default;
  ArenaAllocator& operator=(ArenaAllocator&&) noexcept = default;

  void* alloc_bytes(size_t size, size_t alignment = alignof(std::max_align_t)) {
    if (size == 0) size = 1;
    if (alignment == 0) alignment = 1;

    if (!slabs_.empty()) {
      Slab& cur = slabs_.back();
      size_t aligned_offset = align_up(cur.used, alignment);
      if (aligned_offset + size <= cur.capacity) {
        void* ptr = cur.data.get() + aligned_offset;
        cur.used = aligned_offset + size;
        total_used_ += size;
        return ptr;
      }
    }

    size_t needed = size + alignment;
    size_t cap = needed > slab_size_ ? needed : slab_size_;
    Slab slab;
    slab.data = std::make_unique<uint8_t[]>(cap);
    slab.capacity = cap;
    slab.used = 0;
    size_t aligned_offset = align_up(0, alignment);
    void* ptr = slab.data.get() + aligned_offset;
    slab.used = aligned_offset + size;
    total_allocated_ += cap;
    total_used_ += size;
    slabs_.push_back(std::move(slab));
    return ptr;
  }

  std::string_view alloc_string(std::string_view s) {
    if (s.empty()) return {};
    char* mem = static_cast<char*>(alloc_bytes(s.size() + 1, 1));
    std::memcpy(mem, s.data(), s.size());
    mem[s.size()] = '\0';
    return std::string_view(mem, s.size());
  }

  template <typename T, typename... Args>
  T* create(Args&&... args) {
    void* mem = alloc_bytes(sizeof(T), alignof(T));
    return new (mem) T(std::forward<Args>(args)...);
  }

  void reset() {
    if (slabs_.size() > 1) {
      Slab first = std::move(slabs_.front());
      slabs_.clear();
      first.used = 0;
      total_allocated_ = first.capacity;
      slabs_.push_back(std::move(first));
    } else if (!slabs_.empty()) {
      slabs_.front().used = 0;
    }
    total_used_ = 0;
  }

  void clear() {
    slabs_.clear();
    total_allocated_ = 0;
    total_used_ = 0;
  }

  size_t bytes_allocated() const { return total_allocated_; }
  size_t bytes_used() const { return total_used_; }
  size_t slab_count() const { return slabs_.size(); }

 private:
  struct Slab {
    std::unique_ptr<uint8_t[]> data;
    size_t capacity = 0;
    size_t used = 0;
  };

  static size_t align_up(size_t offset, size_t alignment) {
    size_t rem = offset % alignment;
    return rem == 0 ? offset : offset + (alignment - rem);
  }

  size_t slab_size_;
  std::vector<Slab> slabs_;
  size_t total_allocated_ = 0;
  size_t total_used_ = 0;
};

}  // namespace aib
