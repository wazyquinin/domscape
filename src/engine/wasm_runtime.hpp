#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

namespace aib {

struct WasmValue {
  enum class Type : uint8_t { I32 = 0x7F, I64 = 0x7E, F32 = 0x7D, F64 = 0x7C, V128 = 0x7B };
  Type type = Type::I32;
  union {
    int32_t i32;
    int64_t i64;
    float f32;
    double f64;
  } v{};
  std::array<uint8_t, 16> v128{};

  static WasmValue make_i32(int32_t x) { WasmValue r; r.type = Type::I32; r.v.i32 = x; return r; }
  static WasmValue make_i64(int64_t x) { WasmValue r; r.type = Type::I64; r.v.i64 = x; return r; }
  static WasmValue make_f32(float x) { WasmValue r; r.type = Type::F32; r.v.f32 = x; return r; }
  static WasmValue make_f64(double x) { WasmValue r; r.type = Type::F64; r.v.f64 = x; return r; }
  static WasmValue make_v128(const std::array<uint8_t, 16>& b) { WasmValue r; r.type = Type::V128; r.v128 = b; return r; }
};

using WasmHostFunc = std::function<bool(const std::vector<WasmValue>& args,
                                        std::vector<WasmValue>& results,
                                        std::string* err)>;

// Compact, from-scratch C++23 WebAssembly 1.0 + 0xFC + 128-bit SIMD (0xFD) interpreter.
// Enforces hard limits: 64 MB max linear memory (lazy growth), call depth 256, value stack 4096, fuel limit.
class WasmInstance {
 public:
  static constexpr size_t kPageBytes = 65536u;
  static constexpr size_t kMaxMemoryBytes = 64u * 1024u * 1024u;
  static constexpr size_t kMaxMemoryPages = kMaxMemoryBytes / kPageBytes;
  static constexpr uint64_t kDefaultFuel = 50000000ULL;

  struct FuncType {
    std::vector<WasmValue::Type> params;
    std::vector<WasmValue::Type> results;
  };

  struct ExportInfo {
    std::string name;
    uint8_t kind = 0;  // 0=func, 1=table, 2=mem, 3=global
    uint32_t index = 0;
  };

  struct Impl;
  ~WasmInstance();

  WasmInstance(const WasmInstance&) = delete;
  WasmInstance& operator=(const WasmInstance&) = delete;

  static bool validate(const uint8_t* data, size_t len, std::string* err = nullptr);

  // Import keys use "module.name".
  static std::unique_ptr<WasmInstance> instantiate(
      const uint8_t* bytes,
      size_t len,
      const std::unordered_map<std::string, WasmHostFunc>& host_funcs,
      const std::unordered_map<std::string, WasmValue>& host_globals,
      std::vector<uint8_t>* external_memory,
      std::string* err);

  bool call(std::string_view export_name,
            const std::vector<WasmValue>& args,
            std::vector<WasmValue>& results,
            std::string* err,
            uint64_t fuel = kDefaultFuel);

  std::vector<std::string> exported_functions() const;
  std::vector<ExportInfo> exports() const;
  bool has_exported_memory(std::string* name_out = nullptr) const;
  const std::vector<uint8_t>& memory() const;
  std::vector<uint8_t>& memory();
  int32_t grow_memory(uint32_t delta_pages);
  bool get_exported_func_type(std::string_view export_name, FuncType& out) const;

 private:
  explicit WasmInstance(std::unique_ptr<Impl> impl);
  std::unique_ptr<Impl> impl_;
};

}  // namespace aib
