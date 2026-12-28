#pragma once

#include <array>
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace aib {

enum class GlslType : uint8_t {
  Void = 0,
  Bool,
  Int,
  Float,
  Vec2,
  Vec3,
  Vec4,
  Mat2,
  Mat3,
  Mat4,
  Sampler2D,
};

struct GlslVal {
  GlslType type = GlslType::Float;
  float f[16]{};

  static GlslVal make_float(float x) noexcept {
    GlslVal v;
    v.type = GlslType::Float;
    v.f[0] = x;
    return v;
  }
  static GlslVal make_int(int x) noexcept {
    GlslVal v;
    v.type = GlslType::Int;
    v.f[0] = static_cast<float>(x);
    return v;
  }
  static GlslVal make_bool(bool b) noexcept {
    GlslVal v;
    v.type = GlslType::Bool;
    v.f[0] = b ? 1.0f : 0.0f;
    return v;
  }
  static GlslVal make_vec(int n, float x, float y, float z = 0.0f, float w = 0.0f) noexcept {
    GlslVal v;
    v.type = (n == 2) ? GlslType::Vec2 : ((n == 3) ? GlslType::Vec3 : GlslType::Vec4);
    v.f[0] = x;
    v.f[1] = y;
    v.f[2] = z;
    v.f[3] = w;
    return v;
  }
  static int width(GlslType t) noexcept {
    switch (t) {
      case GlslType::Bool:
      case GlslType::Int:
      case GlslType::Float:
      case GlslType::Sampler2D: return 1;
      case GlslType::Vec2: return 2;
      case GlslType::Vec3: return 3;
      case GlslType::Vec4: return 4;
      case GlslType::Mat2: return 4;
      case GlslType::Mat3: return 9;
      case GlslType::Mat4: return 16;
      default: return 0;
    }
  }
  static bool is_mat(GlslType t) noexcept {
    return t == GlslType::Mat2 || t == GlslType::Mat3 || t == GlslType::Mat4;
  }
};

struct GlSoftTexture {
  int width = 0;
  int height = 0;
  std::vector<uint8_t> rgba;
  uint32_t wrap_s = 0x2901u;     // GL_REPEAT
  uint32_t wrap_t = 0x2901u;     // GL_REPEAT
  uint32_t min_filter = 0x2601u; // GL_LINEAR
  uint32_t mag_filter = 0x2601u; // GL_LINEAR

  std::array<float, 4> sample(float u, float v) const noexcept;
};

struct GlslVarDecl {
  std::string name;
  GlslType type = GlslType::Float;
  uint16_t slot = 0;
};

struct GlslInstr {
  uint8_t op = 0;
  uint8_t aux = 0;   // swizzle mask count / builtin arg count / sub-op
  uint16_t dst = 0;
  uint16_t a = 0;
  uint16_t b = 0;
  uint16_t c = 0;
  uint16_t d = 0;
  uint32_t imm = 0;  // float bits, jump target, mask, or builtin id
};

struct GlslFuncRange {
  std::string name;
  uint32_t start_pc = 0;
  uint16_t param_count = 0;
  uint16_t ret_type = 0;
  uint16_t param_regs[8]{};
  uint16_t param_slots[8]{1, 1, 1, 1, 1, 1, 1, 1};
  uint16_t ret_slots = 1;
  int16_t ret_struct_id = -1;
  uint16_t frame_start = 0;
  uint16_t frame_end = 0;
};

// Precompiled flat-register bytecode shader (zero heap allocation during non-recursive execution).
struct GlslShader {
  static constexpr size_t kMaxRegs = 256;
  static constexpr size_t kMaxInstrs = 4096;
  static constexpr int kDefaultFuel = 12000;

  bool is_vertex = false;
  bool compiled = false;
  bool uses_derivatives = false;
  std::string error_log;

  std::vector<GlslVarDecl> attributes;
  std::vector<GlslVarDecl> varyings;
  std::vector<GlslVarDecl> uniforms;
  std::vector<GlslVal> constants;
  std::vector<GlslInstr> code;
  std::vector<GlslFuncRange> funcs;

  uint16_t num_globals = 0;
  uint16_t num_regs = 0;
  uint32_t main_pc = 0;

  // Built-in slots (UINT16_MAX if unused)
  uint16_t slot_gl_position = 0xFFFFu;
  uint16_t slot_gl_point_size = 0xFFFFu;
  uint16_t slot_gl_frag_color = 0xFFFFu;
  uint16_t slot_gl_frag_coord = 0xFFFFu;

  bool compile(std::string_view src, bool vertex);
};

struct GlslExecContext {
  const GlslVal* attr_vals = nullptr;
  size_t attr_count = 0;
  const GlslVal* uniform_vals = nullptr;
  size_t uniform_count = 0;
  const GlslVal* in_varyings = nullptr;
  const GlslVal* in_varyings_dx = nullptr;
  const GlslVal* in_varyings_dy = nullptr;
  bool has_derivatives = false;
  size_t in_varying_count = 0;
  GlslVal* out_varyings = nullptr;
  size_t out_varying_count = 0;
  const GlSoftTexture* const* textures = nullptr;
  size_t texture_count = 0;
  float frag_x = 0.0f;
  float frag_y = 0.0f;
  float frag_z = 0.0f;
  float frag_inv_w = 1.0f;
  bool discarded = false;
  GlslVal gl_position = GlslVal::make_vec(4, 0, 0, 0, 1);
  GlslVal gl_frag_color = GlslVal::make_vec(4, 1, 1, 1, 1);
  float gl_point_size = 1.0f;
};

struct GlslProgram {
  bool linked = false;
  std::string error_log;
  const GlslShader* vs = nullptr;
  const GlslShader* fs = nullptr;

  // Union of varyings matched by name (up to 8 vec4 slots)
  std::vector<std::string> varying_names;
  std::vector<int> vs_varying_map;  // vs.varyings[i] -> program varying idx (-1 if unused)
  std::vector<int> fs_varying_map;  // fs.varyings[i] -> program varying idx (-1 if unused)

  bool link(const GlslShader& vert, const GlslShader& frag);
};

bool exec_glsl_shader(const GlslShader& sh,
                      GlslExecContext& ctx,
                      int max_fuel = GlslShader::kDefaultFuel);

}  // namespace aib
