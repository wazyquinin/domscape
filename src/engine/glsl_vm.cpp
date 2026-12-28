#include "engine/glsl_vm.hpp"

#include <algorithm>
#include <cctype>
#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <unordered_map>

namespace aib {

namespace {

constexpr uint32_t kMaxSwizzleLen = 4;
constexpr uint16_t kInvalidSlot = 0xFFFFu;

enum Op : uint8_t {
  OP_NOP = 0,
  OP_LOAD_CONST,
  OP_LOAD_ATTR,
  OP_LOAD_VARY,
  OP_STORE_VARY,
  OP_LOAD_UNIF,
  OP_MOV,
  OP_CAST,      // imm = GlslType
  OP_CONSTRUCT, // imm = GlslType, aux = arg_count, a..d = first 4 args (or packed next OP_EXTRA)
  OP_ADD,
  OP_SUB,
  OP_MUL,
  OP_DIV,
  OP_MOD,
  OP_NEG,
  OP_NOT,
  OP_EQ,
  OP_NE,
  OP_LT,
  OP_LE,
  OP_GT,
  OP_GE,
  OP_AND,
  OP_OR,
  OP_SWIZ_LOAD,  // imm = 4x2-bit mask, aux = len (1..4)
  OP_SWIZ_STORE, // dst[mask] = a, imm = 4x2-bit mask, aux = len
  OP_IDX_LOAD,   // dst = a[int(b)]
  OP_IDX_STORE,  // dst[int(a)] = b
  OP_BUILTIN,    // imm = BuiltinId, aux = argc, a..d = args
  OP_JMP,        // imm = target pc
  OP_JMP_FALSE,  // if !a jump imm
  OP_CALL,       // imm = func idx, aux = argc, a..d = arg regs
  OP_RET,        // a = return reg (or kInvalidSlot)
  OP_DISCARD,
  OP_EXTRA_ARGS, // carries up to 4 extra reg indices in a,b,c,d
  OP_HALT,
};

enum BuiltinId : uint32_t {
  BI_SIN = 1, BI_COS, BI_TAN, BI_ASIN, BI_ACOS, BI_ATAN, BI_ATAN2,
  BI_POW, BI_EXP, BI_LOG, BI_EXP2, BI_LOG2, BI_SQRT, BI_INV_SQRT,
  BI_ABS, BI_SIGN, BI_FLOOR, BI_CEIL, BI_FRACT, BI_MOD,
  BI_MIN, BI_MAX, BI_CLAMP, BI_MIX, BI_STEP, BI_SMOOTHSTEP,
  BI_LENGTH, BI_DISTANCE, BI_DOT, BI_CROSS, BI_NORMALIZE,
  BI_REFLECT, BI_REFRACT, BI_RADIANS, BI_DEGREES,
  BI_TEX2D, BI_LESS_THAN, BI_GREATER_THAN, BI_ANY, BI_ALL,
  BI_DFDX, BI_DFDY, BI_FWIDTH,
};

inline float clamp_f(float x, float lo, float hi) noexcept {
  return x < lo ? lo : (x > hi ? hi : x);
}

inline float safe_div(float a, float b) noexcept {
  return std::fabs(b) < 1e-12f ? 0.0f : (a / b);
}

inline float glsl_mod(float x, float y) noexcept {
  if (std::fabs(y) < 1e-12f) return 0.0f;
  return x - y * std::floor(x / y);
}

inline int wrap_coord(float t, int dim, uint32_t mode) noexcept {
  if (dim <= 0) return 0;
  if (mode == 0x812Fu) {  // GL_CLAMP_TO_EDGE
    int i = static_cast<int>(std::floor(t * dim));
    return std::clamp(i, 0, dim - 1);
  }
  if (mode == 0x8370u) {  // GL_MIRRORED_REPEAT
    float m = glsl_mod(t, 2.0f);
    if (m < 0.0f) m += 2.0f;
    if (m >= 1.0f) m = 2.0f - m;
    int i = static_cast<int>(std::floor(m * dim));
    return std::clamp(i, 0, dim - 1);
  }
  // GL_REPEAT
  float f = t - std::floor(t);
  int i = static_cast<int>(std::floor(f * dim));
  return std::clamp(i, 0, dim - 1);
}

// ---- Preprocessor (strips comments, skips directives, expands simple #define macros) ----
std::string preprocess_glsl(std::string_view src) {
  std::unordered_map<std::string, std::string> macros;
  macros["GL_ES"] = "1";
  struct IfFrame {
    bool active = true;
    bool taken = false;
  };
  std::vector<IfFrame> if_stack;
  auto active = [&]() {
    for (const auto& f : if_stack) if (!f.active) return false;
    return true;
  };
  auto parent_active = [&]() {
    for (size_t k = 0; k + 1 < if_stack.size(); ++k) if (!if_stack[k].active) return false;
    return true;
  };

  // Pass 1: strip // and /* */ comments while preserving newlines.
  std::string nc;
  nc.reserve(src.size());
  for (size_t i = 0; i < src.size(); ++i) {
    if (src[i] == '/' && i + 1 < src.size() && src[i + 1] == '/') {
      while (i < src.size() && src[i] != '\n') ++i;
      if (i < src.size()) nc.push_back('\n');
    } else if (src[i] == '/' && i + 1 < src.size() && src[i + 1] == '*') {
      i += 2;
      while (i + 1 < src.size() && !(src[i] == '*' && src[i + 1] == '/')) {
        if (src[i] == '\n') nc.push_back('\n');
        ++i;
      }
      ++i;
    } else {
      nc.push_back(src[i]);
    }
  }

  std::string out;
  out.reserve(nc.size());
  size_t pos = 0;
  while (pos < nc.size()) {
    size_t nl = nc.find('\n', pos);
    if (nl == std::string::npos) nl = nc.size();
    std::string_view line(nc.data() + pos, nl - pos);
    pos = (nl < nc.size()) ? nl + 1 : nl;
    size_t lead = 0;
    while (lead < line.size() && (line[lead] == ' ' || line[lead] == '\t')) ++lead;
    if (lead < line.size() && line[lead] == '#') {
      std::string_view dir = line.substr(lead + 1);
      while (!dir.empty() && (dir.front() == ' ' || dir.front() == '\t')) dir.remove_prefix(1);
      if (dir.starts_with("ifdef") && dir.size() > 5 && (dir[5] == ' ' || dir[5] == '\t')) {
        std::string_view rest = dir.substr(6);
        while (!rest.empty() && std::isspace(static_cast<unsigned char>(rest.front()))) rest.remove_prefix(1);
        size_t e = 0;
        while (e < rest.size() && (std::isalnum(static_cast<unsigned char>(rest[e])) || rest[e] == '_')) ++e;
        bool cond = macros.count(std::string(rest.substr(0, e))) > 0;
        if_stack.push_back({cond, cond});
      } else if (dir.starts_with("ifndef") && dir.size() > 6 && (dir[6] == ' ' || dir[6] == '\t')) {
        std::string_view rest = dir.substr(7);
        while (!rest.empty() && std::isspace(static_cast<unsigned char>(rest.front()))) rest.remove_prefix(1);
        size_t e = 0;
        while (e < rest.size() && (std::isalnum(static_cast<unsigned char>(rest[e])) || rest[e] == '_')) ++e;
        bool cond = macros.count(std::string(rest.substr(0, e))) == 0;
        if_stack.push_back({cond, cond});
      } else if (dir.starts_with("if") && dir.size() > 2 && (dir[2] == ' ' || dir[2] == '\t')) {
        std::string_view rest = dir.substr(3);
        while (!rest.empty() && std::isspace(static_cast<unsigned char>(rest.front()))) rest.remove_prefix(1);
        while (!rest.empty() && std::isspace(static_cast<unsigned char>(rest.back()))) rest.remove_suffix(1);
        bool cond = true;
        if (rest == "0") cond = false;
        else if (rest == "1") cond = true;
        else if (rest.starts_with("defined(")) {
          size_t e = 8;
          while (e < rest.size() && (std::isalnum(static_cast<unsigned char>(rest[e])) || rest[e] == '_')) ++e;
          cond = macros.count(std::string(rest.substr(8, e - 8))) > 0;
        }
        if_stack.push_back({cond, cond});
      } else if (dir.starts_with("elif") && dir.size() > 4 && (dir[4] == ' ' || dir[4] == '\t')) {
        if (!if_stack.empty()) {
          auto& top = if_stack.back();
          if (!parent_active() || top.taken) {
            top.active = false;
          } else {
            std::string_view rest = dir.substr(5);
            while (!rest.empty() && std::isspace(static_cast<unsigned char>(rest.front()))) rest.remove_prefix(1);
            while (!rest.empty() && std::isspace(static_cast<unsigned char>(rest.back()))) rest.remove_suffix(1);
            bool cond = false;
            if (rest == "0") cond = false;
            else if (rest == "1") cond = true;
            else if (rest.starts_with("defined(")) {
              size_t e = 8;
              while (e < rest.size() && (std::isalnum(static_cast<unsigned char>(rest[e])) || rest[e] == '_')) ++e;
              cond = macros.count(std::string(rest.substr(8, e - 8))) > 0;
            }
            top.active = cond;
            if (cond) top.taken = true;
          }
        }
      } else if (dir.starts_with("else") && (dir.size() == 4 || std::isspace(static_cast<unsigned char>(dir[4])))) {
        if (!if_stack.empty()) {
          auto& top = if_stack.back();
          top.active = parent_active() && !top.taken;
          top.taken = true;
        }
      } else if (dir.starts_with("endif") && (dir.size() == 5 || std::isspace(static_cast<unsigned char>(dir[5])))) {
        if (!if_stack.empty()) if_stack.pop_back();
      } else if (dir.starts_with("define") && dir.size() > 6 && (dir[6] == ' ' || dir[6] == '\t') && active()) {
        std::string_view rest = dir.substr(7);
        while (!rest.empty() && std::isspace(static_cast<unsigned char>(rest.front()))) rest.remove_prefix(1);
        size_t e = 0;
        while (e < rest.size() && (std::isalnum(static_cast<unsigned char>(rest[e])) || rest[e] == '_')) ++e;
        std::string name(rest.substr(0, e));
        if (e < rest.size() && rest[e] != '(' && macros.size() < 64) {
          std::string_view val = rest.substr(e);
          while (!val.empty() && std::isspace(static_cast<unsigned char>(val.front()))) val.remove_prefix(1);
          while (!val.empty() && std::isspace(static_cast<unsigned char>(val.back()))) val.remove_suffix(1);
          macros[name] = std::string(val);
        } else if (e == rest.size() && macros.size() < 64) {
          macros[name] = "1";
        }
      }
      out.push_back('\n');
      continue;
    }
    if (!active()) {
      out.push_back('\n');
      continue;
    }
    // Expand object-like macros.
    if (macros.size() <= 1) {
      out.append(line.data(), line.size());
    } else {
      size_t i = 0;
      while (i < line.size()) {
        if (std::isalpha(static_cast<unsigned char>(line[i])) || line[i] == '_') {
          size_t s = i;
          while (i < line.size() && (std::isalnum(static_cast<unsigned char>(line[i])) || line[i] == '_')) ++i;
          std::string id(line.substr(s, i - s));
          auto it = macros.find(id);
          if (it != macros.end() && it->first != "GL_ES") out += it->second;
          else out += id;
        } else {
          out.push_back(line[i++]);
        }
      }
    }
    out.push_back('\n');
  }
  return out;
}

// ---- Lexer ----
enum class TokKind : uint8_t {
  Eof = 0, Ident, Number,
  LParen, RParen, LBrace, RBrace, LBracket, RBracket,
  Comma, Semi, Dot, Question, Colon,
  Plus, Minus, Star, Slash, Percent, Bang,
  Assign, PlusEq, MinusEq, StarEq, SlashEq,
  PlusPlus, MinusMinus,
  Eq, Ne, Lt, Le, Gt, Ge, And, Or,
};

struct Token {
  TokKind kind = TokKind::Eof;
  std::string text;
  double num = 0.0;
  bool is_float = true;
};

std::vector<Token> tokenize(std::string_view src) {
  std::vector<Token> toks;
  size_t i = 0;
  while (i < src.size() && toks.size() < 8192) {
    char c = src[i];
    if (std::isspace(static_cast<unsigned char>(c))) { ++i; continue; }
    if (std::isalpha(static_cast<unsigned char>(c)) || c == '_') {
      size_t s = i;
      while (i < src.size() && (std::isalnum(static_cast<unsigned char>(src[i])) || src[i] == '_')) ++i;
      toks.push_back({TokKind::Ident, std::string(src.substr(s, i - s)), 0.0, false});
      continue;
    }
    if (std::isdigit(static_cast<unsigned char>(c)) ||
        (c == '.' && i + 1 < src.size() && std::isdigit(static_cast<unsigned char>(src[i + 1])))) {
      size_t s = i;
      bool is_fl = false;
      while (i < src.size() && (std::isdigit(static_cast<unsigned char>(src[i])) || src[i] == '.' ||
                                src[i] == 'e' || src[i] == 'E' ||
                                ((src[i] == '+' || src[i] == '-') && i > s && (src[i - 1] == 'e' || src[i - 1] == 'E')))) {
        if (src[i] == '.' || src[i] == 'e' || src[i] == 'E') is_fl = true;
        ++i;
      }
      if (i < src.size() && (src[i] == 'f' || src[i] == 'F' || src[i] == 'u' || src[i] == 'U')) {
        if (src[i] == 'f' || src[i] == 'F') is_fl = true;
        ++i;
      }
      std::string nt(src.substr(s, i - s));
      double v = std::strtod(nt.c_str(), nullptr);
      toks.push_back({TokKind::Number, std::move(nt), v, is_fl});
      continue;
    }
    char n = (i + 1 < src.size()) ? src[i + 1] : '\0';
    auto push2 = [&](TokKind k, std::string_view t) { toks.push_back({k, std::string(t), 0.0, false}); i += 2; };
    auto push1 = [&](TokKind k) { toks.push_back({k, std::string(1, c), 0.0, false}); ++i; };
    if (c == '+' && n == '=') push2(TokKind::PlusEq, "+=");
    else if (c == '-' && n == '=') push2(TokKind::MinusEq, "-=");
    else if (c == '*' && n == '=') push2(TokKind::StarEq, "*=");
    else if (c == '/' && n == '=') push2(TokKind::SlashEq, "/=");
    else if (c == '+' && n == '+') push2(TokKind::PlusPlus, "++");
    else if (c == '-' && n == '-') push2(TokKind::MinusMinus, "--");
    else if (c == '=' && n == '=') push2(TokKind::Eq, "==");
    else if (c == '!' && n == '=') push2(TokKind::Ne, "!=");
    else if (c == '<' && n == '=') push2(TokKind::Le, "<=");
    else if (c == '>' && n == '=') push2(TokKind::Ge, ">=");
    else if (c == '&' && n == '&') push2(TokKind::And, "&&");
    else if (c == '|' && n == '|') push2(TokKind::Or, "||");
    else if (c == '(') push1(TokKind::LParen);
    else if (c == ')') push1(TokKind::RParen);
    else if (c == '{') push1(TokKind::LBrace);
    else if (c == '}') push1(TokKind::RBrace);
    else if (c == '[') push1(TokKind::LBracket);
    else if (c == ']') push1(TokKind::RBracket);
    else if (c == ',') push1(TokKind::Comma);
    else if (c == ';') push1(TokKind::Semi);
    else if (c == '.') push1(TokKind::Dot);
    else if (c == '?') push1(TokKind::Question);
    else if (c == ':') push1(TokKind::Colon);
    else if (c == '+') push1(TokKind::Plus);
    else if (c == '-') push1(TokKind::Minus);
    else if (c == '*') push1(TokKind::Star);
    else if (c == '/') push1(TokKind::Slash);
    else if (c == '%') push1(TokKind::Percent);
    else if (c == '!') push1(TokKind::Bang);
    else if (c == '=') push1(TokKind::Assign);
    else if (c == '<') push1(TokKind::Lt);
    else if (c == '>') push1(TokKind::Gt);
    else ++i;
  }
  toks.push_back({TokKind::Eof, {}, 0.0, false});
  return toks;
}

bool parse_type_name(std::string_view name, GlslType& out) {
  if (name == "void") { out = GlslType::Void; return true; }
  if (name == "bool") { out = GlslType::Bool; return true; }
  if (name == "int" || name == "uint") { out = GlslType::Int; return true; }
  if (name == "float") { out = GlslType::Float; return true; }
  if (name == "vec2" || name == "ivec2" || name == "bvec2") { out = GlslType::Vec2; return true; }
  if (name == "vec3" || name == "ivec3" || name == "bvec3") { out = GlslType::Vec3; return true; }
  if (name == "vec4" || name == "ivec4" || name == "bvec4") { out = GlslType::Vec4; return true; }
  if (name == "mat2") { out = GlslType::Mat2; return true; }
  if (name == "mat3") { out = GlslType::Mat3; return true; }
  if (name == "mat4") { out = GlslType::Mat4; return true; }
  if (name == "sampler2D") { out = GlslType::Sampler2D; return true; }
  return false;
}

bool swizzle_idx(char c, int& out) {
  switch (c) {
    case 'x': case 'r': case 's': out = 0; return true;
    case 'y': case 'g': case 't': out = 1; return true;
    case 'z': case 'b': case 'p': out = 2; return true;
    case 'w': case 'a': case 'q': out = 3; return true;
    default: return false;
  }
}

uint32_t lookup_builtin(std::string_view name) {
  if (name == "sin") return BI_SIN;
  if (name == "cos") return BI_COS;
  if (name == "tan") return BI_TAN;
  if (name == "asin") return BI_ASIN;
  if (name == "acos") return BI_ACOS;
  if (name == "atan") return BI_ATAN;
  if (name == "pow") return BI_POW;
  if (name == "exp") return BI_EXP;
  if (name == "log") return BI_LOG;
  if (name == "exp2") return BI_EXP2;
  if (name == "log2") return BI_LOG2;
  if (name == "sqrt") return BI_SQRT;
  if (name == "inversesqrt") return BI_INV_SQRT;
  if (name == "abs") return BI_ABS;
  if (name == "sign") return BI_SIGN;
  if (name == "floor") return BI_FLOOR;
  if (name == "ceil") return BI_CEIL;
  if (name == "fract") return BI_FRACT;
  if (name == "mod") return BI_MOD;
  if (name == "min") return BI_MIN;
  if (name == "max") return BI_MAX;
  if (name == "clamp") return BI_CLAMP;
  if (name == "mix") return BI_MIX;
  if (name == "step") return BI_STEP;
  if (name == "smoothstep") return BI_SMOOTHSTEP;
  if (name == "length") return BI_LENGTH;
  if (name == "distance") return BI_DISTANCE;
  if (name == "dot") return BI_DOT;
  if (name == "cross") return BI_CROSS;
  if (name == "normalize") return BI_NORMALIZE;
  if (name == "reflect") return BI_REFLECT;
  if (name == "refract") return BI_REFRACT;
  if (name == "radians") return BI_RADIANS;
  if (name == "degrees") return BI_DEGREES;
  if (name == "texture2D" || name == "texture") return BI_TEX2D;
  if (name == "any") return BI_ANY;
  if (name == "all") return BI_ALL;
  if (name == "dFdx") return BI_DFDX;
  if (name == "dFdy") return BI_DFDY;
  if (name == "fwidth") return BI_FWIDTH;
  return 0;
}

// ---- Recursive-Descent GLSL -> Flat Register Bytecode Compiler ----
class Compiler {
 public:
  Compiler(GlslShader& out, std::vector<Token> toks) : sh_(out), toks_(std::move(toks)) {}

  bool run() {
    sh_.constants.clear();
    sh_.code.clear();
    sh_.attributes.clear();
    sh_.varyings.clear();
    sh_.uniforms.clear();
    sh_.funcs.clear();
    sh_.uses_derivatives = false;
    sh_.slot_gl_position = kInvalidSlot;
    sh_.slot_gl_point_size = kInvalidSlot;
    sh_.slot_gl_frag_color = kInvalidSlot;
    sh_.slot_gl_frag_coord = kInvalidSlot;

    // Reserve built-in global registers if applicable.
    if (sh_.is_vertex) {
      sh_.slot_gl_position = alloc_reg();
      globals_["gl_Position"] = {VarKind::Local, sh_.slot_gl_position, GlslType::Vec4};
      sh_.slot_gl_point_size = alloc_reg();
      globals_["gl_PointSize"] = {VarKind::Local, sh_.slot_gl_point_size, GlslType::Float};
    } else {
      sh_.slot_gl_frag_color = alloc_reg();
      globals_["gl_FragColor"] = {VarKind::Local, sh_.slot_gl_frag_color, GlslType::Vec4};
      sh_.slot_gl_frag_coord = alloc_reg();
      globals_["gl_FragCoord"] = {VarKind::Local, sh_.slot_gl_frag_coord, GlslType::Vec4};
    }

    // Reserve main jump stub at pc=0.
    emit({OP_JMP, 0, 0, 0, 0, 0, 0, 0});

    while (!at(TokKind::Eof) && ok_) {
      parse_top_level();
    }
    if (!ok_) return false;
    bool found_main = false;
    for (const auto& f : sh_.funcs) {
      if (f.name == "main") {
        sh_.main_pc = f.start_pc;
        sh_.code[0].imm = f.start_pc;
        found_main = true;
        break;
      }
    }
    if (!found_main) return fail("Missing main() function");
    sh_.num_regs = next_reg_;
    sh_.compiled = true;
    return true;
  }

 private:
  struct StructField {
    std::string name;
    GlslType type = GlslType::Float;
    int16_t struct_id = -1;
    uint16_t offset = 0;
    uint16_t slots = 1;
  };
  struct StructDef {
    std::string name;
    std::vector<StructField> fields;
    uint16_t total_slots = 0;
  };
  enum class VarKind : uint8_t { Local, Attr, VaryIn, VaryOut, Uniform };
  struct VarInfo {
    VarKind kind = VarKind::Local;
    uint16_t slot = 0;
    GlslType type = GlslType::Float;
    int16_t struct_id = -1;
    uint16_t total_slots = 1;
  };
  struct ExprVal {
    uint16_t reg = 0;
    bool is_lvalue = false;
    VarInfo lval{};
    uint32_t swiz_mask = 0;
    uint8_t swiz_len = 0;
    bool has_idx = false;
    uint16_t idx_reg = 0;
    int16_t struct_id = -1;
    uint16_t total_slots = 1;
  };
  struct LoopCtx {
    std::vector<uint32_t> breaks;
    std::vector<uint32_t> continues;
  };

  GlslShader& sh_;
  std::vector<Token> toks_;
  size_t pos_ = 0;
  bool ok_ = true;
  uint16_t next_reg_ = 0;
  std::vector<StructDef> structs_;
  std::unordered_map<std::string, int16_t> struct_map_;
  std::unordered_map<std::string, VarInfo> globals_;
  std::vector<std::unordered_map<std::string, VarInfo>> scopes_;
  std::vector<LoopCtx> loops_;
  std::vector<GlslInstr> global_inits_;

  int16_t lookup_struct(std::string_view name) const {
    auto it = struct_map_.find(std::string(name));
    return it == struct_map_.end() ? static_cast<int16_t>(-1) : it->second;
  }

  bool parse_type_or_struct(std::string_view name, GlslType& ty_out, int16_t& sid_out, uint16_t& slots_out) const {
    if (parse_type_name(name, ty_out)) {
      sid_out = -1;
      slots_out = 1;
      return true;
    }
    int16_t sid = lookup_struct(name);
    if (sid >= 0) {
      ty_out = GlslType::Void;
      sid_out = sid;
      slots_out = structs_[static_cast<size_t>(sid)].total_slots;
      return true;
    }
    return false;
  }

  uint16_t alloc_regs(uint16_t count) {
    if (count == 0) count = 1;
    if (static_cast<size_t>(next_reg_) + count > GlslShader::kMaxRegs) {
      fail("GLSL register limit exceeded");
      return 0;
    }
    uint16_t base = next_reg_;
    next_reg_ = static_cast<uint16_t>(next_reg_ + count);
    return base;
  }

  void collect_struct_leaf_decls(const std::string& prefix, int16_t sid,
                                 std::vector<std::pair<std::string, GlslType>>& out) const {
    if (sid < 0 || static_cast<size_t>(sid) >= structs_.size()) return;
    for (const auto& f : structs_[static_cast<size_t>(sid)].fields) {
      std::string fn = prefix + "." + f.name;
      if (f.struct_id >= 0) collect_struct_leaf_decls(fn, f.struct_id, out);
      else out.emplace_back(std::move(fn), f.type);
    }
  }

  const Token& cur() const { return toks_[std::min(pos_, toks_.size() - 1)]; }
  const Token& peek(size_t k = 1) const { return toks_[std::min(pos_ + k, toks_.size() - 1)]; }
  bool at(TokKind k) const { return cur().kind == k; }
  bool match(TokKind k) { if (at(k)) { ++pos_; return true; } return false; }
  bool match_id(std::string_view s) {
    if (at(TokKind::Ident) && cur().text == s) { ++pos_; return true; }
    return false;
  }

  bool fail(const std::string& msg) {
    if (ok_) sh_.error_log = msg;
    ok_ = false;
    return false;
  }

  uint16_t alloc_reg() {
    if (next_reg_ >= GlslShader::kMaxRegs) {
      fail("GLSL register limit exceeded");
      return 0;
    }
    return next_reg_++;
  }

  uint16_t add_const(const GlslVal& v) {
    if (sh_.constants.size() >= 256) {
      fail("GLSL constant limit exceeded");
      return 0;
    }
    sh_.constants.push_back(v);
    return static_cast<uint16_t>(sh_.constants.size() - 1);
  }

  uint32_t emit(const GlslInstr& ins) {
    if (sh_.code.size() >= GlslShader::kMaxInstrs) {
      fail("GLSL instruction limit exceeded");
      return 0;
    }
    uint32_t pc = static_cast<uint32_t>(sh_.code.size());
    sh_.code.push_back(ins);
    return pc;
  }

  void skip_qualifiers(bool& is_attr, bool& is_vary, bool& is_unif, bool& is_in, bool& is_out, bool& is_const) {
    for (;;) {
      if (match_id("layout")) {
        if (match(TokKind::LParen)) {
          int d = 1;
          while (d > 0 && !at(TokKind::Eof)) {
            if (match(TokKind::LParen)) ++d;
            else if (match(TokKind::RParen)) --d;
            else ++pos_;
          }
        }
        continue;
      }
      if (match_id("highp") || match_id("mediump") || match_id("lowp") ||
          match_id("flat") || match_id("smooth") || match_id("centroid") ||
          match_id("invariant")) {
        continue;
      }
      if (match_id("attribute")) { is_attr = true; continue; }
      if (match_id("varying")) { is_vary = true; continue; }
      if (match_id("uniform")) { is_unif = true; continue; }
      if (match_id("in")) { is_in = true; continue; }
      if (match_id("out")) { is_out = true; continue; }
      if (match_id("const")) { is_const = true; continue; }
      break;
    }
  }

  const VarInfo* find_var(const std::string& name) const {
    for (auto it = scopes_.rbegin(); it != scopes_.rend(); ++it) {
      auto vi = it->find(name);
      if (vi != it->end()) return &vi->second;
    }
    auto gi = globals_.find(name);
    return gi == globals_.end() ? nullptr : &gi->second;
  }

  uint16_t ensure_var_loaded(const ExprVal& ev) {
    if (!ev.is_lvalue) return ev.reg;
    uint16_t r = ev.reg;
    if (ev.swiz_len == 0 && !ev.has_idx) {
      if (ev.lval.kind == VarKind::Local) return ev.lval.slot;
      uint16_t n = std::max<uint16_t>(1, ev.lval.total_slots);
      r = alloc_regs(n);
      for (uint16_t k = 0; k < n; ++k) {
        uint16_t dst_k = static_cast<uint16_t>(r + k);
        uint32_t slot_k = static_cast<uint32_t>(ev.lval.slot + k);
        if (ev.lval.kind == VarKind::Attr) emit({OP_LOAD_ATTR, 0, dst_k, 0, 0, 0, 0, slot_k});
        else if (ev.lval.kind == VarKind::VaryIn || ev.lval.kind == VarKind::VaryOut) {
          emit({OP_LOAD_VARY, 0, dst_k, 0, 0, 0, 0, slot_k});
        } else if (ev.lval.kind == VarKind::Uniform) emit({OP_LOAD_UNIF, 0, dst_k, 0, 0, 0, 0, slot_k});
      }
      return r;
    }
    return r;
  }

  void store_to_lvalue(const ExprVal& lhs, uint16_t src_reg, uint16_t src_slots = 1) {
    if (!lhs.is_lvalue) { fail("Invalid assignment target"); return; }
    uint16_t dst_slot = lhs.lval.slot;
    if (lhs.lval.kind == VarKind::Local) {
      if (lhs.struct_id >= 0 && lhs.lval.total_slots > 1) {
        uint16_t n = std::min<uint16_t>(lhs.lval.total_slots, std::max<uint16_t>(1, src_slots));
        for (uint16_t k = 0; k < n; ++k) {
          if (dst_slot + k != src_reg + k) {
            emit({OP_MOV, 0, static_cast<uint16_t>(dst_slot + k), static_cast<uint16_t>(src_reg + k), 0, 0, 0, 0});
          }
        }
        return;
      }
      if (lhs.has_idx) {
        emit({OP_IDX_STORE, 0, dst_slot, lhs.idx_reg, src_reg, 0, 0, 0});
      } else if (lhs.swiz_len > 0) {
        emit({OP_SWIZ_STORE, lhs.swiz_len, dst_slot, src_reg, 0, 0, 0, lhs.swiz_mask});
      } else if (dst_slot != src_reg) {
        emit({OP_MOV, 0, dst_slot, src_reg, 0, 0, 0, 0});
      }
      return;
    }
    if (lhs.lval.kind == VarKind::VaryOut) {
      if (lhs.struct_id >= 0 && lhs.lval.total_slots > 1) {
        uint16_t n = std::min<uint16_t>(lhs.lval.total_slots, std::max<uint16_t>(1, src_slots));
        for (uint16_t k = 0; k < n; ++k) {
          emit({OP_STORE_VARY, 0, 0, static_cast<uint16_t>(src_reg + k), 0, 0, 0, static_cast<uint32_t>(dst_slot + k)});
        }
        return;
      }
      if (lhs.swiz_len > 0 || lhs.has_idx) {
        uint16_t tmp = alloc_reg();
        emit({OP_LOAD_VARY, 0, tmp, 0, 0, 0, 0, dst_slot});
        if (lhs.has_idx) emit({OP_IDX_STORE, 0, tmp, lhs.idx_reg, src_reg, 0, 0, 0});
        else emit({OP_SWIZ_STORE, lhs.swiz_len, tmp, src_reg, 0, 0, 0, lhs.swiz_mask});
        emit({OP_STORE_VARY, 0, 0, tmp, 0, 0, 0, dst_slot});
      } else {
        emit({OP_STORE_VARY, 0, 0, src_reg, 0, 0, 0, dst_slot});
      }
      return;
    }
    fail("Cannot assign to read-only attribute/uniform/varying");
  }

  void emit_args(uint8_t op, uint16_t dst, const std::vector<uint16_t>& args, uint32_t imm) {
    GlslInstr ins;
    ins.op = op;
    ins.dst = dst;
    ins.aux = static_cast<uint8_t>(std::min<size_t>(args.size(), 16));
    ins.imm = imm;
    if (args.size() > 0) ins.a = args[0];
    if (args.size() > 1) ins.b = args[1];
    if (args.size() > 2) ins.c = args[2];
    if (args.size() > 3) ins.d = args[3];
    emit(ins);
    for (size_t i = 4; i < args.size() && i < 16; i += 4) {
      GlslInstr ex;
      ex.op = OP_EXTRA_ARGS;
      ex.a = args[i];
      if (i + 1 < args.size()) ex.b = args[i + 1];
      if (i + 2 < args.size()) ex.c = args[i + 2];
      if (i + 3 < args.size()) ex.d = args[i + 3];
      emit(ex);
    }
  }

  void parse_top_level() {
    if (match(TokKind::Semi)) return;
    if (match_id("precision")) {
      while (!at(TokKind::Semi) && !at(TokKind::Eof)) ++pos_;
      match(TokKind::Semi);
      return;
    }
    if (match_id("struct")) {
      std::string sname;
      if (at(TokKind::Ident)) { sname = cur().text; ++pos_; }
      StructDef sd;
      sd.name = sname;
      if (!match(TokKind::LBrace)) { fail("Expected '{' in struct declaration"); return; }
      while (!at(TokKind::RBrace) && !at(TokKind::Eof) && ok_) {
        bool fa = false, fv = false, fu = false, fin = false, fout = false, fc = false;
        skip_qualifiers(fa, fv, fu, fin, fout, fc);
        GlslType fty = GlslType::Float;
        int16_t fsid = -1;
        uint16_t fslots = 1;
        if (!at(TokKind::Ident) || !parse_type_or_struct(cur().text, fty, fsid, fslots)) {
          fail("Unsupported struct field type: " + cur().text);
          return;
        }
        ++pos_;
        for (;;) {
          if (!at(TokKind::Ident)) { fail("Expected struct field name"); return; }
          std::string fname = cur().text;
          ++pos_;
          if (match(TokKind::LBracket)) {
            while (!at(TokKind::RBracket) && !at(TokKind::Eof)) ++pos_;
            match(TokKind::RBracket);
          }
          if (sd.fields.size() >= 16 || static_cast<size_t>(sd.total_slots) + fslots > 16) {
            fail("GLSL struct field limit exceeded");
            return;
          }
          sd.fields.push_back({std::move(fname), fty, fsid, sd.total_slots, fslots});
          sd.total_slots = static_cast<uint16_t>(sd.total_slots + fslots);
          if (!match(TokKind::Comma)) break;
        }
        match(TokKind::Semi);
      }
      match(TokKind::RBrace);
      int16_t sid = -1;
      if (!sname.empty() && structs_.size() < 32) {
        sid = static_cast<int16_t>(structs_.size());
        struct_map_[sname] = sid;
        structs_.push_back(std::move(sd));
      }
      // Optional immediate variable declaration: `struct Foo { ... } foo;`
      if (at(TokKind::Ident) && sid >= 0) {
        std::string vname = cur().text;
        ++pos_;
        uint16_t vslots = structs_[static_cast<size_t>(sid)].total_slots;
        uint16_t base = alloc_regs(vslots);
        globals_[vname] = {VarKind::Local, base, GlslType::Void, sid, vslots};
      }
      match(TokKind::Semi);
      return;
    }
    bool is_attr = false, is_vary = false, is_unif = false, is_in = false, is_out = false, is_const = false;
    skip_qualifiers(is_attr, is_vary, is_unif, is_in, is_out, is_const);
    GlslType ty = GlslType::Float;
    int16_t sid = -1;
    uint16_t tslots = 1;
    if (!at(TokKind::Ident) || !parse_type_or_struct(cur().text, ty, sid, tslots)) {
      fail("Unsupported type or token: " + cur().text);
      return;
    }
    ++pos_;
    if (!at(TokKind::Ident)) { fail("Expected identifier"); return; }
    std::string name = cur().text;
    ++pos_;

    if (at(TokKind::LParen)) {
      parse_function_def(ty, sid, tslots, name);
      return;
    }

    // Global / qualifier variable declaration (handles comma-separated names and structs).
    for (;;) {
      if (match(TokKind::LBracket)) {
        while (!at(TokKind::RBracket) && !at(TokKind::Eof)) ++pos_;
        match(TokKind::RBracket);
      }
      if (is_attr || (sh_.is_vertex && is_in)) {
        uint16_t slot = static_cast<uint16_t>(sh_.attributes.size());
        sh_.attributes.push_back({name, ty, slot});
        globals_[name] = {VarKind::Attr, slot, ty, -1, 1};
      } else if (is_unif) {
        if (sid >= 0) {
          std::vector<std::pair<std::string, GlslType>> leaves;
          collect_struct_leaf_decls(name, sid, leaves);
          uint16_t base = static_cast<uint16_t>(sh_.uniforms.size());
          for (size_t k = 0; k < leaves.size(); ++k) {
            sh_.uniforms.push_back({leaves[k].first, leaves[k].second, static_cast<uint16_t>(base + k)});
          }
          globals_[name] = {VarKind::Uniform, base, GlslType::Void, sid, static_cast<uint16_t>(leaves.size())};
        } else {
          uint16_t slot = static_cast<uint16_t>(sh_.uniforms.size());
          sh_.uniforms.push_back({name, ty, slot});
          globals_[name] = {VarKind::Uniform, slot, ty, -1, 1};
        }
      } else if (is_vary || (sh_.is_vertex && is_out)) {
        if (sid >= 0) {
          std::vector<std::pair<std::string, GlslType>> leaves;
          collect_struct_leaf_decls(name, sid, leaves);
          uint16_t base = static_cast<uint16_t>(sh_.varyings.size());
          for (size_t k = 0; k < leaves.size(); ++k) {
            sh_.varyings.push_back({leaves[k].first, leaves[k].second, static_cast<uint16_t>(base + k)});
          }
          globals_[name] = {sh_.is_vertex ? VarKind::VaryOut : VarKind::VaryIn, base, GlslType::Void,
                            sid, static_cast<uint16_t>(leaves.size())};
        } else {
          uint16_t slot = static_cast<uint16_t>(sh_.varyings.size());
          sh_.varyings.push_back({name, ty, slot});
          globals_[name] = {sh_.is_vertex ? VarKind::VaryOut : VarKind::VaryIn, slot, ty, -1, 1};
        }
      } else if (!sh_.is_vertex && is_in) {
        if (sid >= 0) {
          std::vector<std::pair<std::string, GlslType>> leaves;
          collect_struct_leaf_decls(name, sid, leaves);
          uint16_t base = static_cast<uint16_t>(sh_.varyings.size());
          for (size_t k = 0; k < leaves.size(); ++k) {
            sh_.varyings.push_back({leaves[k].first, leaves[k].second, static_cast<uint16_t>(base + k)});
          }
          globals_[name] = {VarKind::VaryIn, base, GlslType::Void, sid, static_cast<uint16_t>(leaves.size())};
        } else {
          uint16_t slot = static_cast<uint16_t>(sh_.varyings.size());
          sh_.varyings.push_back({name, ty, slot});
          globals_[name] = {VarKind::VaryIn, slot, ty, -1, 1};
        }
      } else if (!sh_.is_vertex && is_out) {
        // WebGL2 fragment output (e.g. out vec4 fragColor;) aliases gl_FragColor.
        globals_[name] = {VarKind::Local, sh_.slot_gl_frag_color, GlslType::Vec4, -1, 1};
      } else {
        uint16_t reg = alloc_regs(tslots);
        globals_[name] = {VarKind::Local, reg, ty, sid, tslots};
        if (match(TokKind::Assign)) {
          size_t before = sh_.code.size();
          ExprVal init = parse_assign();
          uint16_t ir = ensure_var_loaded(init);
          for (uint16_t k = 0; k < tslots; ++k) {
            if (ir + k != reg + k) {
              emit({OP_MOV, 0, static_cast<uint16_t>(reg + k), static_cast<uint16_t>(ir + k), 0, 0, 0, 0});
            }
          }
          for (size_t k = before; k < sh_.code.size(); ++k) {
            global_inits_.push_back(sh_.code[k]);
          }
          sh_.code.resize(before);
        }
      }
      if (!match(TokKind::Comma)) break;
      if (!at(TokKind::Ident)) break;
      name = cur().text;
      ++pos_;
    }
    match(TokKind::Semi);
  }

  void parse_function_def(GlslType ret_ty, int16_t ret_sid, uint16_t ret_slots, const std::string& name) {
    match(TokKind::LParen);
    GlslFuncRange fn;
    fn.name = name;
    fn.ret_type = static_cast<uint16_t>(ret_ty);
    fn.ret_struct_id = ret_sid;
    fn.ret_slots = std::max<uint16_t>(1, ret_slots);
    fn.frame_start = next_reg_;
    scopes_.emplace_back();
    while (!at(TokKind::RParen) && !at(TokKind::Eof)) {
      bool a = false, v = false, u = false, inq = false, outq = false, c = false;
      skip_qualifiers(a, v, u, inq, outq, c);
      GlslType pty = GlslType::Float;
      int16_t psid = -1;
      uint16_t pslots = 1;
      if (!at(TokKind::Ident) || !parse_type_or_struct(cur().text, pty, psid, pslots)) {
        fail("Bad parameter type");
        return;
      }
      ++pos_;
      if (psid < 0 && pty == GlslType::Void && at(TokKind::RParen)) break;
      std::string pname = at(TokKind::Ident) ? cur().text : "";
      if (at(TokKind::Ident)) ++pos_;
      uint16_t preg = alloc_regs(pslots);
      if (fn.param_count < 8) {
        fn.param_regs[fn.param_count] = preg;
        fn.param_slots[fn.param_count] = pslots;
        ++fn.param_count;
      }
      if (!pname.empty()) scopes_.back()[pname] = {VarKind::Local, preg, pty, psid, pslots};
      if (!match(TokKind::Comma)) break;
    }
    match(TokKind::RParen);
    fn.start_pc = static_cast<uint32_t>(sh_.code.size());
    int existing_fi = -1;
    for (size_t fi = 0; fi < sh_.funcs.size(); ++fi) {
      if (sh_.funcs[fi].name == name) { existing_fi = static_cast<int>(fi); break; }
    }
    if (match(TokKind::Semi)) {
      if (existing_fi < 0) {
        fn.start_pc = UINT32_MAX;
        sh_.funcs.push_back(fn);
      }
      scopes_.pop_back();
      return;  // forward prototype
    }
    if (existing_fi >= 0) {
      sh_.funcs[existing_fi] = fn;
    } else {
      existing_fi = static_cast<int>(sh_.funcs.size());
      sh_.funcs.push_back(fn);
    }
    if (!at(TokKind::LBrace)) { fail("Expected '{'"); return; }
    if (name == "main" && !global_inits_.empty()) {
      for (const auto& gi : global_inits_) emit(gi);
    }
    parse_block(false);
    sh_.funcs[static_cast<size_t>(existing_fi)].frame_end = next_reg_;
    if (name == "main") emit({OP_HALT, 0, 0, 0, 0, 0, 0, 0});
    else emit({OP_RET, 0, 0, kInvalidSlot, 0, 0, 0, 0});
    scopes_.pop_back();
  }

  void parse_block(bool new_scope = true) {
    if (!match(TokKind::LBrace)) { parse_stmt(); return; }
    if (new_scope) scopes_.emplace_back();
    uint16_t saved_reg = next_reg_;
    while (!at(TokKind::RBrace) && !at(TokKind::Eof) && ok_) {
      parse_stmt();
    }
    match(TokKind::RBrace);
    if (new_scope) {
      next_reg_ = std::max(next_reg_, saved_reg);
      scopes_.pop_back();
    }
  }

  void parse_stmt() {
    if (match(TokKind::Semi)) return;
    if (at(TokKind::LBrace)) { parse_block(true); return; }
    if (match_id("discard")) {
      emit({OP_DISCARD, 0, 0, 0, 0, 0, 0, 0});
      match(TokKind::Semi);
      return;
    }
    if (match_id("return")) {
      if (!at(TokKind::Semi)) {
        ExprVal ev = parse_expr();
        uint16_t r = ensure_var_loaded(ev);
        uint16_t rslots = std::max<uint16_t>(1, ev.total_slots);
        emit({OP_RET, static_cast<uint8_t>(std::min<uint16_t>(rslots, 16)), 0, r, 0, 0, 0, 0});
      } else {
        emit({OP_RET, 0, 0, kInvalidSlot, 0, 0, 0, 0});
      }
      match(TokKind::Semi);
      return;
    }
    if (match_id("break")) {
      if (loops_.empty()) { fail("'break' outside loop"); return; }
      uint32_t pc = emit({OP_JMP, 0, 0, 0, 0, 0, 0, 0});
      loops_.back().breaks.push_back(pc);
      match(TokKind::Semi);
      return;
    }
    if (match_id("continue")) {
      if (loops_.empty()) { fail("'continue' outside loop"); return; }
      uint32_t pc = emit({OP_JMP, 0, 0, 0, 0, 0, 0, 0});
      loops_.back().continues.push_back(pc);
      match(TokKind::Semi);
      return;
    }
    if (match_id("if")) {
      match(TokKind::LParen);
      uint16_t cond = ensure_var_loaded(parse_expr());
      match(TokKind::RParen);
      uint32_t jf = emit({OP_JMP_FALSE, 0, 0, cond, 0, 0, 0, 0});
      parse_stmt();
      if (match_id("else")) {
        uint32_t je = emit({OP_JMP, 0, 0, 0, 0, 0, 0, 0});
        sh_.code[jf].imm = static_cast<uint32_t>(sh_.code.size());
        parse_stmt();
        sh_.code[je].imm = static_cast<uint32_t>(sh_.code.size());
      } else {
        sh_.code[jf].imm = static_cast<uint32_t>(sh_.code.size());
      }
      return;
    }
    if (match_id("while")) {
      uint32_t start = static_cast<uint32_t>(sh_.code.size());
      match(TokKind::LParen);
      uint16_t cond = ensure_var_loaded(parse_expr());
      match(TokKind::RParen);
      uint32_t jf = emit({OP_JMP_FALSE, 0, 0, cond, 0, 0, 0, 0});
      loops_.emplace_back();
      parse_stmt();
      emit({OP_JMP, 0, 0, 0, 0, 0, 0, start});
      uint32_t end_pc = static_cast<uint32_t>(sh_.code.size());
      sh_.code[jf].imm = end_pc;
      for (uint32_t b : loops_.back().breaks) sh_.code[b].imm = end_pc;
      for (uint32_t c : loops_.back().continues) sh_.code[c].imm = start;
      loops_.pop_back();
      return;
    }
    if (match_id("for")) {
      scopes_.emplace_back();
      match(TokKind::LParen);
      if (!match(TokKind::Semi)) {
        if (!try_parse_local_decl()) {
          parse_expr();
          match(TokKind::Semi);
        }
      }
      uint32_t cond_pc = static_cast<uint32_t>(sh_.code.size());
      uint32_t jf = 0xFFFFFFFFu;
      if (!at(TokKind::Semi)) {
        uint16_t cond = ensure_var_loaded(parse_expr());
        jf = emit({OP_JMP_FALSE, 0, 0, cond, 0, 0, 0, 0});
      }
      match(TokKind::Semi);
      // Capture step tokens and replay after body.
      std::vector<Token> step_toks;
      int pd = 0;
      while (!at(TokKind::Eof)) {
        if (at(TokKind::LParen)) ++pd;
        else if (at(TokKind::RParen)) { if (pd == 0) break; --pd; }
        step_toks.push_back(cur());
        ++pos_;
      }
      match(TokKind::RParen);
      loops_.emplace_back();
      parse_stmt();
      uint32_t cont_pc = static_cast<uint32_t>(sh_.code.size());
      if (!step_toks.empty()) {
        auto saved_toks = std::move(toks_);
        size_t saved_pos = pos_;
        step_toks.push_back({TokKind::Eof, {}, 0.0, false});
        toks_ = std::move(step_toks);
        pos_ = 0;
        parse_expr();
        toks_ = std::move(saved_toks);
        pos_ = saved_pos;
      }
      emit({OP_JMP, 0, 0, 0, 0, 0, 0, cond_pc});
      uint32_t end_pc = static_cast<uint32_t>(sh_.code.size());
      if (jf != 0xFFFFFFFFu) sh_.code[jf].imm = end_pc;
      for (uint32_t b : loops_.back().breaks) sh_.code[b].imm = end_pc;
      for (uint32_t c : loops_.back().continues) sh_.code[c].imm = cont_pc;
      loops_.pop_back();
      scopes_.pop_back();
      return;
    }
    if (try_parse_local_decl()) return;
    parse_expr();
    match(TokKind::Semi);
  }

  bool try_parse_local_decl() {
    size_t save = pos_;
    bool a = false, v = false, u = false, inq = false, outq = false, c = false;
    skip_qualifiers(a, v, u, inq, outq, c);
    GlslType ty = GlslType::Float;
    int16_t sid = -1;
    uint16_t tslots = 1;
    if (!at(TokKind::Ident) || !parse_type_or_struct(cur().text, ty, sid, tslots)) { pos_ = save; return false; }
    if (peek().kind != TokKind::Ident) { pos_ = save; return false; }  // constructor call
    ++pos_;
    for (;;) {
      if (!at(TokKind::Ident)) break;
      std::string name = cur().text;
      ++pos_;
      uint16_t reg = alloc_regs(tslots);
      scopes_.back()[name] = {VarKind::Local, reg, ty, sid, tslots};
      if (match(TokKind::Assign)) {
        ExprVal init = parse_assign();
        uint16_t vr = ensure_var_loaded(init);
        for (uint16_t k = 0; k < tslots; ++k) {
          if (vr + k != reg + k) {
            emit({OP_MOV, 0, static_cast<uint16_t>(reg + k), static_cast<uint16_t>(vr + k), 0, 0, 0, 0});
          }
        }
      } else if (sid >= 0) {
        GlslVal zv;
        for (uint16_t k = 0; k < tslots; ++k) {
          emit({OP_LOAD_CONST, 0, static_cast<uint16_t>(reg + k), 0, 0, 0, 0, add_const(zv)});
        }
      } else {
        GlslVal zv;
        zv.type = ty;
        if (GlslVal::is_mat(ty)) {
          int n = (ty == GlslType::Mat2) ? 2 : (ty == GlslType::Mat3 ? 3 : 4);
          for (int k = 0; k < n; ++k) zv.f[k * n + k] = 1.0f;
        }
        emit({OP_LOAD_CONST, 0, reg, 0, 0, 0, 0, add_const(zv)});
      }
      if (!match(TokKind::Comma)) break;
    }
    match(TokKind::Semi);
    return true;
  }

  ExprVal parse_expr() {
    ExprVal e = parse_assign();
    while (match(TokKind::Comma)) e = parse_assign();
    return e;
  }

  ExprVal parse_assign() {
    ExprVal lhs = parse_ternary();
    TokKind tk = cur().kind;
    if (tk == TokKind::Assign || tk == TokKind::PlusEq || tk == TokKind::MinusEq ||
        tk == TokKind::StarEq || tk == TokKind::SlashEq) {
      ++pos_;
      ExprVal rhs = parse_assign();
      uint16_t rr = ensure_var_loaded(rhs);
      if (tk == TokKind::Assign) {
        store_to_lvalue(lhs, rr, rhs.total_slots);
        return {rr, false, {}, 0, 0, false, 0, rhs.struct_id, rhs.total_slots};
      }
      uint16_t lv = ensure_var_loaded(lhs);
      uint16_t dst = alloc_reg();
      uint8_t bop = (tk == TokKind::PlusEq) ? OP_ADD
                  : (tk == TokKind::MinusEq) ? OP_SUB
                  : (tk == TokKind::StarEq) ? OP_MUL : OP_DIV;
      emit({bop, 0, dst, lv, rr, 0, 0, 0});
      store_to_lvalue(lhs, dst);
      return {dst, false, {}, 0, 0, false, 0};
    }
    return lhs;
  }

  ExprVal parse_ternary() {
    ExprVal c = parse_or();
    if (match(TokKind::Question)) {
      uint16_t cr = ensure_var_loaded(c);
      uint16_t res = alloc_reg();
      uint32_t jf = emit({OP_JMP_FALSE, 0, 0, cr, 0, 0, 0, 0});
      uint16_t tr = ensure_var_loaded(parse_expr());
      emit({OP_MOV, 0, res, tr, 0, 0, 0, 0});
      uint32_t je = emit({OP_JMP, 0, 0, 0, 0, 0, 0, 0});
      match(TokKind::Colon);
      sh_.code[jf].imm = static_cast<uint32_t>(sh_.code.size());
      uint16_t fr = ensure_var_loaded(parse_ternary());
      emit({OP_MOV, 0, res, fr, 0, 0, 0, 0});
      sh_.code[je].imm = static_cast<uint32_t>(sh_.code.size());
      return {res, false, {}, 0, 0, false, 0};
    }
    return c;
  }

  ExprVal parse_bin(ExprVal (Compiler::*next)(), std::initializer_list<std::pair<TokKind, uint8_t>> ops) {
    ExprVal l = (this->*next)();
    for (;;) {
      uint8_t found = 0;
      for (auto [tk, op] : ops) {
        if (at(tk)) { found = op; break; }
      }
      if (!found) break;
      ++pos_;
      uint16_t lr = ensure_var_loaded(l);
      uint16_t rr = ensure_var_loaded((this->*next)());
      uint16_t dst = alloc_reg();
      emit({found, 0, dst, lr, rr, 0, 0, 0});
      l = {dst, false, {}, 0, 0, false, 0};
    }
    return l;
  }

  ExprVal parse_or() { return parse_bin(&Compiler::parse_and, {{TokKind::Or, OP_OR}}); }
  ExprVal parse_and() { return parse_bin(&Compiler::parse_eq, {{TokKind::And, OP_AND}}); }
  ExprVal parse_eq() { return parse_bin(&Compiler::parse_rel, {{TokKind::Eq, OP_EQ}, {TokKind::Ne, OP_NE}}); }
  ExprVal parse_rel() {
    return parse_bin(&Compiler::parse_add,
                     {{TokKind::Lt, OP_LT}, {TokKind::Le, OP_LE}, {TokKind::Gt, OP_GT}, {TokKind::Ge, OP_GE}});
  }
  ExprVal parse_add() { return parse_bin(&Compiler::parse_mul, {{TokKind::Plus, OP_ADD}, {TokKind::Minus, OP_SUB}}); }
  ExprVal parse_mul() {
    return parse_bin(&Compiler::parse_unary,
                     {{TokKind::Star, OP_MUL}, {TokKind::Slash, OP_DIV}, {TokKind::Percent, OP_MOD}});
  }

  ExprVal parse_unary() {
    if (match(TokKind::Plus)) return parse_unary();
    if (match(TokKind::Minus)) {
      uint16_t r = ensure_var_loaded(parse_unary());
      uint16_t d = alloc_reg();
      emit({OP_NEG, 0, d, r, 0, 0, 0, 0});
      return {d, false, {}, 0, 0, false, 0};
    }
    if (match(TokKind::Bang)) {
      uint16_t r = ensure_var_loaded(parse_unary());
      uint16_t d = alloc_reg();
      emit({OP_NOT, 0, d, r, 0, 0, 0, 0});
      return {d, false, {}, 0, 0, false, 0};
    }
    if (match(TokKind::PlusPlus) || match(TokKind::MinusMinus)) {
      bool inc = (toks_[pos_ - 1].kind == TokKind::PlusPlus);
      ExprVal v = parse_unary();
      uint16_t cur_r = ensure_var_loaded(v);
      uint16_t one = alloc_reg();
      emit({OP_LOAD_CONST, 0, one, 0, 0, 0, 0, add_const(GlslVal::make_float(1.0f))});
      uint16_t d = alloc_reg();
      emit({static_cast<uint8_t>(inc ? OP_ADD : OP_SUB), 0, d, cur_r, one, 0, 0, 0});
      store_to_lvalue(v, d);
      return {d, false, {}, 0, 0, false, 0};
    }
    return parse_postfix();
  }

  ExprVal parse_postfix() {
    ExprVal e = parse_primary();
    for (;;) {
      if (match(TokKind::Dot)) {
        if (!at(TokKind::Ident)) { fail("Expected field or swizzle after '.'"); break; }
        std::string sw = cur().text;
        ++pos_;
        if (e.struct_id >= 0 && static_cast<size_t>(e.struct_id) < structs_.size()) {
          const auto& sd = structs_[static_cast<size_t>(e.struct_id)];
          const StructField* found_f = nullptr;
          for (const auto& f : sd.fields) {
            if (f.name == sw) { found_f = &f; break; }
          }
          if (!found_f) { fail("Unknown struct field '" + sw + "' on " + sd.name); break; }
          if (e.is_lvalue) {
            VarInfo fv = e.lval;
            fv.slot = static_cast<uint16_t>(e.lval.slot + found_f->offset);
            fv.type = found_f->type;
            fv.struct_id = found_f->struct_id;
            fv.total_slots = found_f->slots;
            if (fv.kind == VarKind::Local) {
              e = {fv.slot, true, fv, 0, 0, false, 0, fv.struct_id, fv.total_slots};
            } else {
              uint16_t tmp = alloc_regs(fv.total_slots);
              for (uint16_t k = 0; k < fv.total_slots; ++k) {
                if (fv.kind == VarKind::Attr) emit({OP_LOAD_ATTR, 0, static_cast<uint16_t>(tmp + k), 0, 0, 0, 0, static_cast<uint32_t>(fv.slot + k)});
                else if (fv.kind == VarKind::VaryIn || fv.kind == VarKind::VaryOut) {
                  emit({OP_LOAD_VARY, 0, static_cast<uint16_t>(tmp + k), 0, 0, 0, 0, static_cast<uint32_t>(fv.slot + k)});
                } else {
                  emit({OP_LOAD_UNIF, 0, static_cast<uint16_t>(tmp + k), 0, 0, 0, 0, static_cast<uint32_t>(fv.slot + k)});
                }
              }
              e = {tmp, fv.kind == VarKind::VaryOut, fv, 0, 0, false, 0, fv.struct_id, fv.total_slots};
            }
          } else {
            e = {static_cast<uint16_t>(e.reg + found_f->offset), false, {}, 0, 0, false, 0,
                 found_f->struct_id, found_f->slots};
          }
          continue;
        }
        if (sw.size() >= 1 && sw.size() <= kMaxSwizzleLen) {
          uint32_t mask = 0;
          bool all_ok = true;
          for (size_t i = 0; i < sw.size(); ++i) {
            int si = 0;
            if (!swizzle_idx(sw[i], si)) { all_ok = false; break; }
            mask |= (static_cast<uint32_t>(si) << (i * 2));
          }
          if (all_ok) {
            uint16_t base = ensure_var_loaded(e);
            uint16_t dst = alloc_reg();
            emit({OP_SWIZ_LOAD, static_cast<uint8_t>(sw.size()), dst, base, 0, 0, 0, mask});
            bool can_lval = e.is_lvalue && e.swiz_len == 0 && !e.has_idx;
            e = {dst, can_lval, e.lval, mask, static_cast<uint8_t>(sw.size()), false, 0, -1, 1};
            continue;
          }
        }
        fail("Unknown swizzle: " + sw);
        break;
      }
      if (match(TokKind::LBracket)) {
        uint16_t idx = ensure_var_loaded(parse_expr());
        match(TokKind::RBracket);
        uint16_t base = ensure_var_loaded(e);
        uint16_t dst = alloc_reg();
        emit({OP_IDX_LOAD, 0, dst, base, idx, 0, 0, 0});
        bool can_lval = e.is_lvalue && e.swiz_len == 0 && !e.has_idx;
        e = {dst, can_lval, e.lval, 0, 0, true, idx};
        continue;
      }
      if (match(TokKind::PlusPlus) || match(TokKind::MinusMinus)) {
        bool inc = (toks_[pos_ - 1].kind == TokKind::PlusPlus);
        uint16_t old_r = ensure_var_loaded(e);
        uint16_t saved = alloc_reg();
        emit({OP_MOV, 0, saved, old_r, 0, 0, 0, 0});
        uint16_t one = alloc_reg();
        emit({OP_LOAD_CONST, 0, one, 0, 0, 0, 0, add_const(GlslVal::make_float(1.0f))});
        uint16_t nv = alloc_reg();
        emit({static_cast<uint8_t>(inc ? OP_ADD : OP_SUB), 0, nv, old_r, one, 0, 0, 0});
        store_to_lvalue(e, nv);
        e = {saved, false, {}, 0, 0, false, 0};
        continue;
      }
      break;
    }
    return e;
  }

  ExprVal parse_primary() {
    if (match(TokKind::LParen)) {
      ExprVal e = parse_expr();
      match(TokKind::RParen);
      return e;
    }
    if (at(TokKind::Number)) {
      Token nt = cur();
      ++pos_;
      GlslVal v = nt.is_float ? GlslVal::make_float(static_cast<float>(nt.num))
                              : GlslVal::make_int(static_cast<int>(std::lround(nt.num)));
      uint16_t r = alloc_reg();
      emit({OP_LOAD_CONST, 0, r, 0, 0, 0, 0, add_const(v)});
      return {r, false, {}, 0, 0, false, 0};
    }
    if (match_id("true") || match_id("false")) {
      bool b = (toks_[pos_ - 1].text == "true");
      uint16_t r = alloc_reg();
      emit({OP_LOAD_CONST, 0, r, 0, 0, 0, 0, add_const(GlslVal::make_bool(b))});
      return {r, false, {}, 0, 0, false, 0};
    }
    if (at(TokKind::Ident)) {
      std::string name = cur().text;
      ++pos_;
      if (match(TokKind::LParen)) {
        std::vector<uint16_t> args;
        std::vector<ExprVal> arg_evs;
        while (!at(TokKind::RParen) && !at(TokKind::Eof)) {
          ExprVal aev = parse_assign();
          uint16_t ar = ensure_var_loaded(aev);
          arg_evs.push_back(aev);
          for (uint16_t k = 0; k < std::max<uint16_t>(1, aev.total_slots); ++k) {
            args.push_back(static_cast<uint16_t>(ar + k));
          }
          if (!match(TokKind::Comma)) break;
        }
        match(TokKind::RParen);
        GlslType cty = GlslType::Float;
        if (parse_type_name(name, cty)) {
          uint16_t dst = alloc_reg();
          emit_args(OP_CONSTRUCT, dst, args, static_cast<uint32_t>(cty));
          return {dst, false, {}, 0, 0, false, 0, -1, 1};
        }
        int16_t csid = lookup_struct(name);
        if (csid >= 0) {
          uint16_t tslots = structs_[static_cast<size_t>(csid)].total_slots;
          uint16_t dst = alloc_regs(tslots);
          for (uint16_t k = 0; k < tslots; ++k) {
            if (k < args.size()) {
              emit({OP_MOV, 0, static_cast<uint16_t>(dst + k), args[k], 0, 0, 0, 0});
            } else {
              emit({OP_LOAD_CONST, 0, static_cast<uint16_t>(dst + k), 0, 0, 0, 0, add_const(GlslVal{})});
            }
          }
          return {dst, false, {}, 0, 0, false, 0, csid, tslots};
        }
        if (uint32_t bi = lookup_builtin(name)) {
          if (bi == BI_DFDX || bi == BI_DFDY || bi == BI_FWIDTH) sh_.uses_derivatives = true;
          uint16_t dst = alloc_reg();
          emit_args(OP_BUILTIN, dst, args, bi);
          return {dst, false, {}, 0, 0, false, 0, -1, 1};
        }
        for (size_t fi = 0; fi < sh_.funcs.size(); ++fi) {
          if (sh_.funcs[fi].name == name) {
            uint16_t rslots = std::max<uint16_t>(1, sh_.funcs[fi].ret_slots);
            uint16_t dst = alloc_regs(rslots);
            emit_args(OP_CALL, dst, args, static_cast<uint32_t>(fi));
            return {dst, false, {}, 0, 0, false, 0, sh_.funcs[fi].ret_struct_id, rslots};
          }
        }
        fail("Unknown GLSL function: " + name);
        return {0, false, {}, 0, 0, false, 0, -1, 1};
      }
      if (const VarInfo* vi = find_var(name)) {
        if (vi->kind == VarKind::Local) {
          return {vi->slot, true, *vi, 0, 0, false, 0, vi->struct_id, vi->total_slots};
        }
        uint16_t n = std::max<uint16_t>(1, vi->total_slots);
        uint16_t r = alloc_regs(n);
        for (uint16_t k = 0; k < n; ++k) {
          uint16_t rk = static_cast<uint16_t>(r + k);
          uint32_t sk = static_cast<uint32_t>(vi->slot + k);
          if (vi->kind == VarKind::Attr) emit({OP_LOAD_ATTR, 0, rk, 0, 0, 0, 0, sk});
          else if (vi->kind == VarKind::VaryIn || vi->kind == VarKind::VaryOut) {
            emit({OP_LOAD_VARY, 0, rk, 0, 0, 0, 0, sk});
          } else {
            emit({OP_LOAD_UNIF, 0, rk, 0, 0, 0, 0, sk});
          }
        }
        return {r, vi->kind == VarKind::VaryOut, *vi, 0, 0, false, 0, vi->struct_id, n};
      }
      fail("Undeclared GLSL identifier: " + name);
      return {0, false, {}, 0, 0, false, 0};
    }
    fail("Unexpected GLSL token: " + cur().text);
    return {0, false, {}, 0, 0, false, 0};
  }
};

// ---- Fast Runtime Arithmetic Helpers ----
GlslVal eval_mat_mul_vec(const GlslVal& m, const GlslVal& v) noexcept {
  int n = (m.type == GlslType::Mat2) ? 2 : (m.type == GlslType::Mat3 ? 3 : 4);
  GlslVal out;
  out.type = (n == 2) ? GlslType::Vec2 : (n == 3 ? GlslType::Vec3 : GlslType::Vec4);
  for (int r = 0; r < n; ++r) {
    float s = 0.0f;
    for (int c = 0; c < n; ++c) s += m.f[c * n + r] * v.f[c];
    out.f[r] = s;
  }
  return out;
}

GlslVal eval_mat_mul_mat(const GlslVal& a, const GlslVal& b) noexcept {
  int n = (a.type == GlslType::Mat2) ? 2 : (a.type == GlslType::Mat3 ? 3 : 4);
  GlslVal out;
  out.type = a.type;
  for (int c = 0; c < n; ++c) {
    for (int r = 0; r < n; ++r) {
      float s = 0.0f;
      for (int k = 0; k < n; ++k) s += a.f[k * n + r] * b.f[c * n + k];
      out.f[c * n + r] = s;
    }
  }
  return out;
}

GlslVal eval_bin_arith(uint8_t op, const GlslVal& a, const GlslVal& b) noexcept {
  if (op == OP_MUL) {
    if (GlslVal::is_mat(a.type) && GlslVal::is_mat(b.type) && a.type == b.type) return eval_mat_mul_mat(a, b);
    if (GlslVal::is_mat(a.type) && !GlslVal::is_mat(b.type) && GlslVal::width(b.type) >= 2) return eval_mat_mul_vec(a, b);
    if (!GlslVal::is_mat(a.type) && GlslVal::is_mat(b.type) && GlslVal::width(a.type) >= 2) {
      int n = (b.type == GlslType::Mat2) ? 2 : (b.type == GlslType::Mat3 ? 3 : 4);
      GlslVal out;
      out.type = a.type;
      for (int c = 0; c < n; ++c) {
        float s = 0.0f;
        for (int r = 0; r < n; ++r) s += a.f[r] * b.f[c * n + r];
        out.f[c] = s;
      }
      return out;
    }
  }
  int wa = GlslVal::width(a.type), wb = GlslVal::width(b.type);
  int w = std::max(wa, wb);
  GlslVal out;
  out.type = (wa >= wb) ? a.type : b.type;
  for (int i = 0; i < w; ++i) {
    float x = (wa == 1) ? a.f[0] : a.f[i];
    float y = (wb == 1) ? b.f[0] : b.f[i];
    switch (op) {
      case OP_ADD: out.f[i] = x + y; break;
      case OP_SUB: out.f[i] = x - y; break;
      case OP_MUL: out.f[i] = x * y; break;
      case OP_DIV: out.f[i] = safe_div(x, y); break;
      case OP_MOD: out.f[i] = glsl_mod(x, y); break;
      default: break;
    }
  }
  return out;
}

GlslVal eval_builtin(uint32_t id, const GlslVal* args, int argc, const GlslExecContext& ctx) noexcept {
  GlslVal a = argc > 0 ? args[0] : GlslVal::make_float(0.0f);
  GlslVal b = argc > 1 ? args[1] : GlslVal::make_float(0.0f);
  GlslVal c = argc > 2 ? args[2] : GlslVal::make_float(0.0f);
  int wa = GlslVal::width(a.type);
  auto map1 = [&](auto fn) -> GlslVal {
    GlslVal o = a;
    for (int i = 0; i < wa; ++i) o.f[i] = fn(a.f[i]);
    return o;
  };
  auto map2 = [&](auto fn) -> GlslVal {
    int wb = GlslVal::width(b.type), w = std::max(wa, wb);
    GlslVal o;
    o.type = wa >= wb ? a.type : b.type;
    for (int i = 0; i < w; ++i) o.f[i] = fn(wa == 1 ? a.f[0] : a.f[i], wb == 1 ? b.f[0] : b.f[i]);
    return o;
  };
  switch (id) {
    case BI_SIN: return map1([](float x) { return std::sin(x); });
    case BI_COS: return map1([](float x) { return std::cos(x); });
    case BI_TAN: return map1([](float x) { return std::tan(x); });
    case BI_ASIN: return map1([](float x) { return std::asin(clamp_f(x, -1.0f, 1.0f)); });
    case BI_ACOS: return map1([](float x) { return std::acos(clamp_f(x, -1.0f, 1.0f)); });
    case BI_ATAN: return argc >= 2 ? map2([](float y, float x) { return std::atan2(y, x); })
                                   : map1([](float x) { return std::atan(x); });
    case BI_POW: return map2([](float x, float y) {
      if (x == 0.0f && y <= 0.0f) return 0.0f;
      if (x < 0.0f && y != std::floor(y)) return 0.0f;
      float r = std::pow(std::fabs(x), y);
      return std::isfinite(r) ? r : 0.0f;
    });
    case BI_EXP: return map1([](float x) { return std::exp(clamp_f(x, -40.0f, 40.0f)); });
    case BI_LOG: return map1([](float x) { return x > 1e-12f ? std::log(x) : -27.0f; });
    case BI_EXP2: return map1([](float x) { return std::exp2(clamp_f(x, -40.0f, 40.0f)); });
    case BI_LOG2: return map1([](float x) { return x > 1e-12f ? std::log2(x) : -40.0f; });
    case BI_SQRT: return map1([](float x) { return x > 0.0f ? std::sqrt(x) : 0.0f; });
    case BI_INV_SQRT: return map1([](float x) { return x > 1e-12f ? 1.0f / std::sqrt(x) : 0.0f; });
    case BI_ABS: return map1([](float x) { return std::fabs(x); });
    case BI_SIGN: return map1([](float x) { return x > 0.0f ? 1.0f : (x < 0.0f ? -1.0f : 0.0f); });
    case BI_FLOOR: return map1([](float x) { return std::floor(x); });
    case BI_CEIL: return map1([](float x) { return std::ceil(x); });
    case BI_FRACT: return map1([](float x) { return x - std::floor(x); });
    case BI_MOD: return map2([](float x, float y) { return glsl_mod(x, y); });
    case BI_MIN: return map2([](float x, float y) { return x < y ? x : y; });
    case BI_MAX: return map2([](float x, float y) { return x > y ? x : y; });
    case BI_CLAMP: {
      int wb = GlslVal::width(b.type), wc = GlslVal::width(c.type);
      GlslVal o = a;
      for (int i = 0; i < wa; ++i) {
        o.f[i] = clamp_f(a.f[i], wb == 1 ? b.f[0] : b.f[i], wc == 1 ? c.f[0] : c.f[i]);
      }
      return o;
    }
    case BI_MIX: {
      int wb = GlslVal::width(b.type), wc = GlslVal::width(c.type);
      int w = std::max(wa, wb);
      GlslVal o;
      o.type = wa >= wb ? a.type : b.type;
      for (int i = 0; i < w; ++i) {
        float av = wa == 1 ? a.f[0] : a.f[i];
        float bv = wb == 1 ? b.f[0] : b.f[i];
        float t = wc == 1 ? c.f[0] : c.f[i];
        o.f[i] = av + (bv - av) * t;
      }
      return o;
    }
    case BI_STEP: return map2([](float e, float x) { return x < e ? 0.0f : 1.0f; });
    case BI_SMOOTHSTEP: {
      int we0 = GlslVal::width(a.type), we1 = GlslVal::width(b.type), wx = GlslVal::width(c.type);
      int w = std::max({we0, we1, wx});
      GlslVal o;
      o.type = (w == 1) ? GlslType::Float : (w == 2 ? GlslType::Vec2 : (w == 3 ? GlslType::Vec3 : GlslType::Vec4));
      for (int i = 0; i < w; ++i) {
        float e0 = we0 == 1 ? a.f[0] : a.f[i];
        float e1 = we1 == 1 ? b.f[0] : b.f[i];
        float x = wx == 1 ? c.f[0] : c.f[i];
        float t = clamp_f(safe_div(x - e0, e1 - e0), 0.0f, 1.0f);
        o.f[i] = t * t * (3.0f - 2.0f * t);
      }
      return o;
    }
    case BI_RADIANS: return map1([](float x) { return x * 0.01745329252f; });
    case BI_DEGREES: return map1([](float x) { return x * 57.2957795131f; });
    case BI_DOT: {
      float s = 0.0f;
      for (int i = 0; i < wa; ++i) s += a.f[i] * b.f[i];
      return GlslVal::make_float(s);
    }
    case BI_LENGTH: {
      float s = 0.0f;
      for (int i = 0; i < wa; ++i) s += a.f[i] * a.f[i];
      return GlslVal::make_float(std::sqrt(s));
    }
    case BI_DISTANCE: {
      float s = 0.0f;
      for (int i = 0; i < wa; ++i) { float d = a.f[i] - b.f[i]; s += d * d; }
      return GlslVal::make_float(std::sqrt(s));
    }
    case BI_CROSS:
      return GlslVal::make_vec(3,
          a.f[1] * b.f[2] - a.f[2] * b.f[1],
          a.f[2] * b.f[0] - a.f[0] * b.f[2],
          a.f[0] * b.f[1] - a.f[1] * b.f[0]);
    case BI_NORMALIZE: {
      float s = 0.0f;
      for (int i = 0; i < wa; ++i) s += a.f[i] * a.f[i];
      float inv = s > 1e-12f ? 1.0f / std::sqrt(s) : 0.0f;
      GlslVal o = a;
      for (int i = 0; i < wa; ++i) o.f[i] *= inv;
      return o;
    }
    case BI_REFLECT: {
      float d = 0.0f;
      for (int i = 0; i < wa; ++i) d += a.f[i] * b.f[i];
      GlslVal o = a;
      for (int i = 0; i < wa; ++i) o.f[i] = a.f[i] - 2.0f * d * b.f[i];
      return o;
    }
    case BI_REFRACT: {
      float eta = c.f[0], d = 0.0f;
      for (int i = 0; i < wa; ++i) d += b.f[i] * a.f[i];
      float k = 1.0f - eta * eta * (1.0f - d * d);
      GlslVal o; o.type = a.type;
      if (k < 0.0f) return o;
      float sq = std::sqrt(k);
      for (int i = 0; i < wa; ++i) o.f[i] = eta * a.f[i] - (eta * d + sq) * b.f[i];
      return o;
    }
    case BI_TEX2D: {
      int unit = std::clamp(static_cast<int>(std::lround(a.f[0])), 0, 7);
      if (ctx.textures && static_cast<size_t>(unit) < ctx.texture_count && ctx.textures[unit]) {
        auto rgba = ctx.textures[unit]->sample(b.f[0], b.f[1]);
        return GlslVal::make_vec(4, rgba[0], rgba[1], rgba[2], rgba[3]);
      }
      return GlslVal::make_vec(4, 0, 0, 0, 1);
    }
    case BI_ANY:
      for (int i = 0; i < wa; ++i) if (a.f[i] != 0.0f) return GlslVal::make_bool(true);
      return GlslVal::make_bool(false);
    case BI_ALL:
      for (int i = 0; i < wa; ++i) if (a.f[i] == 0.0f) return GlslVal::make_bool(false);
      return GlslVal::make_bool(true);
    default: return GlslVal::make_float(0.0f);
  }
}

}  // namespace

std::array<float, 4> GlSoftTexture::sample(float u, float v) const noexcept {
  if (width <= 0 || height <= 0 || rgba.size() < static_cast<size_t>(width) * height * 4u) {
    return {0.0f, 0.0f, 0.0f, 1.0f};
  }
  auto fetch = [&](int x, int y) -> std::array<float, 4> {
    size_t i = (static_cast<size_t>(y) * width + x) * 4u;
    return {rgba[i] / 255.0f, rgba[i + 1] / 255.0f, rgba[i + 2] / 255.0f, rgba[i + 3] / 255.0f};
  };
  bool nearest = (mag_filter == 0x2600u || min_filter == 0x2600u);
  if (nearest || (width == 1 && height == 1)) {
    return fetch(wrap_coord(u, width, wrap_s), wrap_coord(v, height, wrap_t));
  }
  float fx = u * width - 0.5f;
  float fy = v * height - 0.5f;
  int ix0 = static_cast<int>(std::floor(fx));
  int iy0 = static_cast<int>(std::floor(fy));
  float tx = fx - ix0;
  float ty = fy - iy0;
  auto wrap_i = [](int idx, int dim, uint32_t mode) -> int {
    if (mode == 0x812Fu) return std::clamp(idx, 0, dim - 1);
    if (mode == 0x8370u) {  // GL_MIRRORED_REPEAT
      int period = dim * 2;
      int m = idx % period;
      if (m < 0) m += period;
      return m < dim ? m : (period - 1 - m);
    }
    int m = idx % dim;
    if (m < 0) m += dim;
    return m;
  };
  int x0 = wrap_i(ix0, width, wrap_s), x1 = wrap_i(ix0 + 1, width, wrap_s);
  int y0 = wrap_i(iy0, height, wrap_t), y1 = wrap_i(iy0 + 1, height, wrap_t);
  auto p00 = fetch(x0, y0), p10 = fetch(x1, y0), p01 = fetch(x0, y1), p11 = fetch(x1, y1);
  std::array<float, 4> out{};
  for (int c = 0; c < 4; ++c) {
    float top = p00[c] + (p10[c] - p00[c]) * tx;
    float bot = p01[c] + (p11[c] - p01[c]) * tx;
    out[c] = top + (bot - top) * ty;
  }
  return out;
}

bool GlslShader::compile(std::string_view src, bool vertex) {
  is_vertex = vertex;
  compiled = false;
  error_log.clear();
  std::string pp = preprocess_glsl(src);
  auto toks = tokenize(pp);
  Compiler comp(*this, std::move(toks));
  return comp.run();
}

bool GlslProgram::link(const GlslShader& vert, const GlslShader& frag) {
  linked = false;
  error_log.clear();
  vs = &vert;
  fs = &frag;
  varying_names.clear();
  vs_varying_map.assign(vert.varyings.size(), -1);
  fs_varying_map.assign(frag.varyings.size(), -1);
  if (!vert.compiled) { error_log = "Vertex shader not compiled: " + vert.error_log; return false; }
  if (!frag.compiled) { error_log = "Fragment shader not compiled: " + frag.error_log; return false; }
  for (size_t i = 0; i < vert.varyings.size() && varying_names.size() < 8; ++i) {
    vs_varying_map[i] = static_cast<int>(varying_names.size());
    varying_names.push_back(vert.varyings[i].name);
  }
  for (size_t i = 0; i < frag.varyings.size(); ++i) {
    int found = -1;
    for (size_t j = 0; j < varying_names.size(); ++j) {
      if (varying_names[j] == frag.varyings[i].name) { found = static_cast<int>(j); break; }
    }
    if (found < 0 && varying_names.size() < 8) {
      found = static_cast<int>(varying_names.size());
      varying_names.push_back(frag.varyings[i].name);
    }
    fs_varying_map[i] = found;
  }
  linked = true;
  return true;
}

bool exec_glsl_shader(const GlslShader& sh, GlslExecContext& ctx, int max_fuel) {
  if (!sh.compiled || sh.code.empty()) return false;
  static_assert(std::is_trivially_copyable_v<GlslVal>);
  alignas(GlslVal) unsigned char regs_buf[sizeof(GlslVal) * GlslShader::kMaxRegs];
  GlslVal* regs = reinterpret_cast<GlslVal*>(regs_buf);
  const size_t nregs = std::min<size_t>(sh.num_regs ? sh.num_regs : GlslShader::kMaxRegs, GlslShader::kMaxRegs);
  std::memset(regs_buf, 0, nregs * sizeof(GlslVal));

  // Dual-number derivative planes: 0 bytes & 0 overhead when shader doesn't use dFdx/dFdy/fwidth.
  std::vector<GlslVal> dregs_x, dregs_y;
  const bool track_d = sh.uses_derivatives;
  if (track_d) {
    dregs_x.assign(nregs, GlslVal{});
    dregs_y.assign(nregs, GlslVal{});
  }
  auto zero_d = [&](uint16_t dst, GlslType ty) {
    if (!track_d) return;
    dregs_x[dst] = GlslVal{};
    dregs_x[dst].type = ty;
    dregs_y[dst] = GlslVal{};
    dregs_y[dst].type = ty;
  };
  auto eval_bin_deriv = [&](uint8_t op, const GlslVal& a, const GlslVal& b,
                            const GlslVal& da, const GlslVal& db, GlslType out_ty) -> GlslVal {
    GlslVal out;
    out.type = out_ty;
    if (op == OP_MUL) {
      if (GlslVal::is_mat(a.type) && !GlslVal::is_mat(b.type) && GlslVal::width(b.type) >= 2) {
        GlslVal t1 = eval_mat_mul_vec(da, b);
        GlslVal t2 = eval_mat_mul_vec(a, db);
        return eval_bin_arith(OP_ADD, t1, t2);
      }
      if (GlslVal::is_mat(a.type) && GlslVal::is_mat(b.type) && a.type == b.type) {
        return eval_bin_arith(OP_ADD, eval_mat_mul_mat(da, b), eval_mat_mul_mat(a, db));
      }
      if (!GlslVal::is_mat(a.type) && GlslVal::is_mat(b.type) && GlslVal::width(a.type) >= 2) {
        return eval_bin_arith(OP_ADD, eval_bin_arith(OP_MUL, da, b), eval_bin_arith(OP_MUL, a, db));
      }
    }
    int wa = GlslVal::width(a.type), wb = GlslVal::width(b.type);
    int w = GlslVal::width(out_ty);
    for (int i = 0; i < w; ++i) {
      float av = (wa == 1) ? a.f[0] : a.f[i];
      float bv = (wb == 1) ? b.f[0] : b.f[i];
      float dav = (wa == 1) ? da.f[0] : da.f[i];
      float dbv = (wb == 1) ? db.f[0] : db.f[i];
      if (op == OP_ADD) out.f[i] = dav + dbv;
      else if (op == OP_SUB) out.f[i] = dav - dbv;
      else if (op == OP_MUL) out.f[i] = dav * bv + av * dbv;
      else if (op == OP_DIV) {
        out.f[i] = (std::fabs(bv) < 1e-12f) ? 0.0f : ((dav * bv - av * dbv) / (bv * bv));
      } else if (op == OP_MOD) {
        out.f[i] = (std::fabs(bv) < 1e-12f) ? 0.0f : (dav - std::floor(av / bv) * dbv);
      }
    }
    return out;
  };
  auto eval_builtin_deriv = [&](uint32_t id, const GlslVal* args, const GlslVal* dargs, int argc,
                                const GlslVal& out_val) -> GlslVal {
    GlslVal out;
    out.type = out_val.type;
    if (argc < 1) return out;
    const GlslVal& a = args[0];
    const GlslVal& da = dargs[0];
    int wa = GlslVal::width(a.type);
    auto map1d = [&](auto fn) -> GlslVal {
      GlslVal r; r.type = a.type;
      for (int i = 0; i < wa; ++i) r.f[i] = fn(a.f[i], da.f[i]);
      return r;
    };
    switch (id) {
      case BI_SIN: return map1d([](float x, float dx) { return std::cos(x) * dx; });
      case BI_COS: return map1d([](float x, float dx) { return -std::sin(x) * dx; });
      case BI_TAN: return map1d([](float x, float dx) { float c = std::cos(x); return c * c > 1e-8f ? dx / (c * c) : 0.0f; });
      case BI_EXP: return map1d([](float x, float dx) { return std::exp(clamp_f(x, -40.0f, 40.0f)) * dx; });
      case BI_LOG: return map1d([](float x, float dx) { return x > 1e-12f ? dx / x : 0.0f; });
      case BI_EXP2: return map1d([](float x, float dx) { return 0.69314718f * std::exp2(clamp_f(x, -40.0f, 40.0f)) * dx; });
      case BI_LOG2: return map1d([](float x, float dx) { return x > 1e-12f ? dx / (x * 0.69314718f) : 0.0f; });
      case BI_SQRT: return map1d([](float x, float dx) { return x > 1e-12f ? (0.5f * dx / std::sqrt(x)) : 0.0f; });
      case BI_INV_SQRT: return map1d([](float x, float dx) { return x > 1e-12f ? (-0.5f * dx / (x * std::sqrt(x))) : 0.0f; });
      case BI_ABS: return map1d([](float x, float dx) { return (x > 0.0f ? 1.0f : (x < 0.0f ? -1.0f : 0.0f)) * dx; });
      case BI_FRACT: return da;
      case BI_RADIANS: return map1d([](float, float dx) { return dx * 0.01745329252f; });
      case BI_DEGREES: return map1d([](float, float dx) { return dx * 57.2957795131f; });
      case BI_POW: if (argc >= 2) {
        int wb = GlslVal::width(args[1].type);
        for (int i = 0; i < wa; ++i) {
          float xv = a.f[i], yv = wb == 1 ? args[1].f[0] : args[1].f[i];
          float dxv = da.f[i], dyv = wb == 1 ? dargs[1].f[0] : dargs[1].f[i];
          float p = out_val.f[i];
          float t1 = (std::fabs(xv) > 1e-12f) ? (yv * p / xv * dxv) : 0.0f;
          float t2 = (xv > 1e-12f && dyv != 0.0f) ? (std::log(xv) * p * dyv) : 0.0f;
          out.f[i] = t1 + t2;
        }
      } return out;
      case BI_MIN: case BI_MAX: if (argc >= 2) {
        int wb = GlslVal::width(args[1].type);
        int w = GlslVal::width(out_val.type);
        for (int i = 0; i < w; ++i) {
          float av = wa == 1 ? a.f[0] : a.f[i], bv = wb == 1 ? args[1].f[0] : args[1].f[i];
          float dav = wa == 1 ? da.f[0] : da.f[i], dbv = wb == 1 ? dargs[1].f[0] : dargs[1].f[i];
          out.f[i] = (id == BI_MIN) ? (av <= bv ? dav : dbv) : (av >= bv ? dav : dbv);
        }
      } return out;
      case BI_CLAMP: if (argc >= 3) {
        int wb = GlslVal::width(args[1].type), wc = GlslVal::width(args[2].type);
        for (int i = 0; i < wa; ++i) {
          float lo = wb == 1 ? args[1].f[0] : args[1].f[i], hi = wc == 1 ? args[2].f[0] : args[2].f[i];
          if (a.f[i] < lo) out.f[i] = wb == 1 ? dargs[1].f[0] : dargs[1].f[i];
          else if (a.f[i] > hi) out.f[i] = wc == 1 ? dargs[2].f[0] : dargs[2].f[i];
          else out.f[i] = da.f[i];
        }
      } return out;
      case BI_MIX: if (argc >= 3) {
        int wb = GlslVal::width(args[1].type), wc = GlslVal::width(args[2].type);
        int w = GlslVal::width(out_val.type);
        for (int i = 0; i < w; ++i) {
          float av = wa == 1 ? a.f[0] : a.f[i], bv = wb == 1 ? args[1].f[0] : args[1].f[i];
          float tv = wc == 1 ? args[2].f[0] : args[2].f[i];
          float dav = wa == 1 ? da.f[0] : da.f[i], dbv = wb == 1 ? dargs[1].f[0] : dargs[1].f[i];
          float dtv = wc == 1 ? dargs[2].f[0] : dargs[2].f[i];
          out.f[i] = dav * (1.0f - tv) + dbv * tv + (bv - av) * dtv;
        }
      } return out;
      case BI_SMOOTHSTEP: if (argc >= 3) {
        int we0 = GlslVal::width(a.type), we1 = GlslVal::width(args[1].type), wx = GlslVal::width(args[2].type);
        int w = GlslVal::width(out_val.type);
        for (int i = 0; i < w; ++i) {
          float e0 = we0 == 1 ? a.f[0] : a.f[i];
          float e1 = we1 == 1 ? args[1].f[0] : args[1].f[i];
          float x = wx == 1 ? args[2].f[0] : args[2].f[i];
          float de0 = we0 == 1 ? da.f[0] : da.f[i];
          float de1 = we1 == 1 ? dargs[1].f[0] : dargs[1].f[i];
          float dx = wx == 1 ? dargs[2].f[0] : dargs[2].f[i];
          float span = e1 - e0;
          if (std::fabs(span) < 1e-12f) continue;
          float u = (x - e0) / span;
          if (u <= 0.0f || u >= 1.0f) continue;
          float du = ((dx - de0) * span - (x - e0) * (de1 - de0)) / (span * span);
          out.f[i] = 6.0f * u * (1.0f - u) * du;
        }
      } return out;
      case BI_CROSS: if (argc >= 2) {
        const GlslVal& b = args[1];
        const GlslVal& db = dargs[1];
        return GlslVal::make_vec(3,
            da.f[1] * b.f[2] + a.f[1] * db.f[2] - da.f[2] * b.f[1] - a.f[2] * db.f[1],
            da.f[2] * b.f[0] + a.f[2] * db.f[0] - da.f[0] * b.f[2] - a.f[0] * db.f[2],
            da.f[0] * b.f[1] + a.f[0] * db.f[1] - da.f[1] * b.f[0] - a.f[1] * db.f[0]);
      } return out;
      case BI_REFLECT: if (argc >= 2) {
        const GlslVal& b = args[1];
        const GlslVal& db = dargs[1];
        float d = 0.0f, dd = 0.0f;
        for (int i = 0; i < wa; ++i) {
          d += a.f[i] * b.f[i];
          dd += da.f[i] * b.f[i] + a.f[i] * db.f[i];
        }
        for (int i = 0; i < wa; ++i) {
          out.f[i] = da.f[i] - 2.0f * (dd * b.f[i] + d * db.f[i]);
        }
      } return out;
      case BI_DOT: if (argc >= 2) {
        float s = 0.0f;
        for (int i = 0; i < wa; ++i) s += da.f[i] * args[1].f[i] + a.f[i] * dargs[1].f[i];
        return GlslVal::make_float(s);
      } return GlslVal::make_float(0.0f);
      case BI_LENGTH: {
        float l = out_val.f[0];
        if (l > 1e-12f) {
          float s = 0.0f;
          for (int i = 0; i < wa; ++i) s += a.f[i] * da.f[i];
          return GlslVal::make_float(s / l);
        }
        return GlslVal::make_float(0.0f);
      }
      case BI_DISTANCE: if (argc >= 2) {
        float l = out_val.f[0];
        if (l > 1e-12f) {
          float s = 0.0f;
          for (int i = 0; i < wa; ++i) s += (a.f[i] - args[1].f[i]) * (da.f[i] - dargs[1].f[i]);
          return GlslVal::make_float(s / l);
        }
        return GlslVal::make_float(0.0f);
      } return GlslVal::make_float(0.0f);
      case BI_NORMALIZE: {
        float s2 = 0.0f;
        for (int i = 0; i < wa; ++i) s2 += a.f[i] * a.f[i];
        if (s2 > 1e-12f) {
          float l = std::sqrt(s2), nd = 0.0f;
          for (int i = 0; i < wa; ++i) nd += out_val.f[i] * da.f[i];
          for (int i = 0; i < wa; ++i) out.f[i] = (da.f[i] - out_val.f[i] * nd) / l;
        }
      } return out;
      case BI_TEX2D: if (argc >= 2) {
        int unit = std::clamp(static_cast<int>(std::lround(a.f[0])), 0, 7);
        if (ctx.textures && static_cast<size_t>(unit) < ctx.texture_count && ctx.textures[unit]) {
          const auto* tex = ctx.textures[unit];
          float du = dargs[1].f[0], dv = dargs[1].f[1];
          if (du != 0.0f || dv != 0.0f) {
            auto c1 = tex->sample(args[1].f[0] + du, args[1].f[1] + dv);
            return GlslVal::make_vec(4, c1[0] - out_val.f[0], c1[1] - out_val.f[1],
                                     c1[2] - out_val.f[2], c1[3] - out_val.f[3]);
          }
        }
      } return out;
      default: return out;
    }
  };

  if (sh.slot_gl_position != kInvalidSlot) regs[sh.slot_gl_position] = GlslVal::make_vec(4, 0, 0, 0, 1);
  if (sh.slot_gl_point_size != kInvalidSlot) regs[sh.slot_gl_point_size] = GlslVal::make_float(1.0f);
  if (sh.slot_gl_frag_color != kInvalidSlot) regs[sh.slot_gl_frag_color] = GlslVal::make_vec(4, 1, 1, 1, 1);
  if (sh.slot_gl_frag_coord != kInvalidSlot) {
    regs[sh.slot_gl_frag_coord] = GlslVal::make_vec(4, ctx.frag_x, ctx.frag_y, ctx.frag_z, ctx.frag_inv_w);
    if (track_d) {
      dregs_x[sh.slot_gl_frag_coord] = GlslVal::make_vec(4, 1.0f, 0.0f, 0.0f, 0.0f);
      dregs_y[sh.slot_gl_frag_coord] = GlslVal::make_vec(4, 0.0f, 1.0f, 0.0f, 0.0f);
    }
  }
  struct Frame {
    uint32_t ret_pc = 0;
    uint16_t ret_dst = 0;
    uint16_t func_idx = 0;
    uint16_t save_len = 0;
    size_t save_base = 0;
    size_t dsave_base = 0;
  };
  Frame call_stack[16];
  int sp = 0;
  // Lazy frame save buffers: 0 heap bytes for non-recursive shaders!
  std::vector<GlslVal> save_stack;
  std::vector<GlslVal> dsave_x, dsave_y;
  size_t pc = sh.main_pc;
  const size_t ncode = sh.code.size();
  int fuel = max_fuel;
  ctx.discarded = false;

  auto gather_args_idx = [&](const GlslInstr& ins, GlslVal out[16], uint16_t out_idx[16], size_t& next_pc) -> int {
    int n = std::min<int>(ins.aux, 16);
    if (n > 0) { out_idx[0] = ins.a; out[0] = regs[ins.a]; }
    if (n > 1) { out_idx[1] = ins.b; out[1] = regs[ins.b]; }
    if (n > 2) { out_idx[2] = ins.c; out[2] = regs[ins.c]; }
    if (n > 3) { out_idx[3] = ins.d; out[3] = regs[ins.d]; }
    int got = std::min(n, 4);
    while (got < n && next_pc < ncode && sh.code[next_pc].op == OP_EXTRA_ARGS) {
      const auto& ex = sh.code[next_pc++];
      if (got < n) { out_idx[got] = ex.a; out[got] = regs[ex.a]; ++got; }
      if (got < n) { out_idx[got] = ex.b; out[got] = regs[ex.b]; ++got; }
      if (got < n) { out_idx[got] = ex.c; out[got] = regs[ex.c]; ++got; }
      if (got < n) { out_idx[got] = ex.d; out[got] = regs[ex.d]; ++got; }
    }
    return n;
  };

  while (pc < ncode && fuel-- > 0) {
    const auto& ins = sh.code[pc++];
    switch (ins.op) {
      case OP_NOP:
      case OP_EXTRA_ARGS: break;
      case OP_HALT: goto done;
      case OP_DISCARD: ctx.discarded = true; return true;
      case OP_LOAD_CONST:
        if (ins.imm < sh.constants.size()) {
          regs[ins.dst] = sh.constants[ins.imm];
          zero_d(ins.dst, regs[ins.dst].type);
        }
        break;
      case OP_LOAD_ATTR:
        if (ctx.attr_vals && ins.imm < ctx.attr_count) regs[ins.dst] = ctx.attr_vals[ins.imm];
        else regs[ins.dst] = GlslVal::make_vec(4, 0, 0, 0, 1);
        zero_d(ins.dst, regs[ins.dst].type);
        break;
      case OP_LOAD_VARY:
        if (sh.is_vertex) {
          if (ctx.out_varyings && ins.imm < ctx.out_varying_count) regs[ins.dst] = ctx.out_varyings[ins.imm];
          zero_d(ins.dst, regs[ins.dst].type);
        } else {
          if (ctx.in_varyings && ins.imm < ctx.in_varying_count) regs[ins.dst] = ctx.in_varyings[ins.imm];
          else regs[ins.dst] = GlslVal::make_vec(4, 0, 0, 0, 1);
          if (track_d) {
            if (ctx.has_derivatives && ctx.in_varyings_dx && ctx.in_varyings_dy && ins.imm < ctx.in_varying_count) {
              dregs_x[ins.dst] = ctx.in_varyings_dx[ins.imm];
              dregs_y[ins.dst] = ctx.in_varyings_dy[ins.imm];
            } else {
              zero_d(ins.dst, regs[ins.dst].type);
            }
          }
        }
        break;
      case OP_STORE_VARY:
        if (ctx.out_varyings && ins.imm < ctx.out_varying_count) ctx.out_varyings[ins.imm] = regs[ins.a];
        break;
      case OP_LOAD_UNIF:
        if (ctx.uniform_vals && ins.imm < ctx.uniform_count) regs[ins.dst] = ctx.uniform_vals[ins.imm];
        else regs[ins.dst] = GlslVal{};
        zero_d(ins.dst, regs[ins.dst].type);
        break;
      case OP_MOV:
        regs[ins.dst] = regs[ins.a];
        if (track_d) { dregs_x[ins.dst] = dregs_x[ins.a]; dregs_y[ins.dst] = dregs_y[ins.a]; }
        break;
      case OP_CONSTRUCT: {
        GlslVal args[16];
        uint16_t aidx[16]{};
        int argc = gather_args_idx(ins, args, aidx, pc);
        GlslType ty = static_cast<GlslType>(ins.imm);
        auto build_ctor = [&](const GlslVal* src_arr) -> GlslVal {
          GlslVal out;
          out.type = ty;
          int need = GlslVal::width(ty);
          if (GlslVal::is_mat(ty) && argc == 1 && GlslVal::width(src_arr[0].type) == 1) {
            int dim = (ty == GlslType::Mat2) ? 2 : (ty == GlslType::Mat3 ? 3 : 4);
            for (int k = 0; k < dim; ++k) out.f[k * dim + k] = src_arr[0].f[0];
          } else if (GlslVal::is_mat(ty) && argc == 1 && GlslVal::is_mat(src_arr[0].type)) {
            int dst_n = (ty == GlslType::Mat2) ? 2 : (ty == GlslType::Mat3 ? 3 : 4);
            int src_n = (src_arr[0].type == GlslType::Mat2) ? 2 : (src_arr[0].type == GlslType::Mat3 ? 3 : 4);
            int m = std::min(dst_n, src_n);
            for (int c = 0; c < m; ++c) {
              for (int r = 0; r < m; ++r) out.f[c * dst_n + r] = src_arr[0].f[c * src_n + r];
            }
          } else if (argc == 1 && GlslVal::width(src_arr[0].type) == 1) {
            for (int k = 0; k < need; ++k) out.f[k] = src_arr[0].f[0];
          } else if (argc == 1 && GlslVal::width(src_arr[0].type) >= need) {
            for (int k = 0; k < need; ++k) out.f[k] = src_arr[0].f[k];
          } else {
            int dst_i = 0;
            for (int ai = 0; ai < argc && dst_i < need; ++ai) {
              int aw = GlslVal::width(src_arr[ai].type);
              for (int k = 0; k < aw && dst_i < need; ++k) out.f[dst_i++] = src_arr[ai].f[k];
            }
          }
          return out;
        };
        GlslVal out = build_ctor(args);
        if (GlslVal::is_mat(ty) && argc == 1 && GlslVal::is_mat(args[0].type)) {
          int dst_n = (ty == GlslType::Mat2) ? 2 : (ty == GlslType::Mat3 ? 3 : 4);
          int src_n = (args[0].type == GlslType::Mat2) ? 2 : (args[0].type == GlslType::Mat3 ? 3 : 4);
          for (int k = src_n; k < dst_n; ++k) out.f[k * dst_n + k] = 1.0f;
        }
        regs[ins.dst] = out;
        if (track_d) {
          GlslVal dx_args[16], dy_args[16];
          for (int ai = 0; ai < argc; ++ai) {
            dx_args[ai] = dregs_x[aidx[ai]]; dx_args[ai].type = args[ai].type;
            dy_args[ai] = dregs_y[aidx[ai]]; dy_args[ai].type = args[ai].type;
          }
          dregs_x[ins.dst] = build_ctor(dx_args);
          dregs_y[ins.dst] = build_ctor(dy_args);
        }
        break;
      }
      case OP_ADD:
      case OP_SUB:
      case OP_MUL:
      case OP_DIV:
      case OP_MOD: {
        GlslVal av = regs[ins.a], bv = regs[ins.b];
        GlslVal res = eval_bin_arith(ins.op, av, bv);
        if (track_d) {
          GlslVal dax = dregs_x[ins.a], dbx = dregs_x[ins.b];
          GlslVal day = dregs_y[ins.a], dby = dregs_y[ins.b];
          dax.type = av.type; dbx.type = bv.type;
          day.type = av.type; dby.type = bv.type;
          dregs_x[ins.dst] = eval_bin_deriv(ins.op, av, bv, dax, dbx, res.type);
          dregs_y[ins.dst] = eval_bin_deriv(ins.op, av, bv, day, dby, res.type);
        }
        regs[ins.dst] = res;
        break;
      }
      case OP_NEG: {
        GlslVal o = regs[ins.a];
        int w = GlslVal::width(o.type);
        for (int i = 0; i < w; ++i) o.f[i] = -o.f[i];
        regs[ins.dst] = o;
        if (track_d) {
          GlslVal dx = dregs_x[ins.a], dy = dregs_y[ins.a];
          dx.type = dy.type = o.type;
          for (int i = 0; i < w; ++i) { dx.f[i] = -dx.f[i]; dy.f[i] = -dy.f[i]; }
          dregs_x[ins.dst] = dx; dregs_y[ins.dst] = dy;
        }
        break;
      }
      case OP_NOT:
        regs[ins.dst] = GlslVal::make_bool(regs[ins.a].f[0] == 0.0f);
        zero_d(ins.dst, GlslType::Bool);
        break;
      case OP_EQ: regs[ins.dst] = GlslVal::make_bool(regs[ins.a].f[0] == regs[ins.b].f[0]); zero_d(ins.dst, GlslType::Bool); break;
      case OP_NE: regs[ins.dst] = GlslVal::make_bool(regs[ins.a].f[0] != regs[ins.b].f[0]); zero_d(ins.dst, GlslType::Bool); break;
      case OP_LT: regs[ins.dst] = GlslVal::make_bool(regs[ins.a].f[0] < regs[ins.b].f[0]); zero_d(ins.dst, GlslType::Bool); break;
      case OP_LE: regs[ins.dst] = GlslVal::make_bool(regs[ins.a].f[0] <= regs[ins.b].f[0]); zero_d(ins.dst, GlslType::Bool); break;
      case OP_GT: regs[ins.dst] = GlslVal::make_bool(regs[ins.a].f[0] > regs[ins.b].f[0]); zero_d(ins.dst, GlslType::Bool); break;
      case OP_GE: regs[ins.dst] = GlslVal::make_bool(regs[ins.a].f[0] >= regs[ins.b].f[0]); zero_d(ins.dst, GlslType::Bool); break;
      case OP_AND: regs[ins.dst] = GlslVal::make_bool(regs[ins.a].f[0] != 0.0f && regs[ins.b].f[0] != 0.0f); zero_d(ins.dst, GlslType::Bool); break;
      case OP_OR: regs[ins.dst] = GlslVal::make_bool(regs[ins.a].f[0] != 0.0f || regs[ins.b].f[0] != 0.0f); zero_d(ins.dst, GlslType::Bool); break;
      case OP_SWIZ_LOAD: {
        GlslVal o, dx, dy;
        uint8_t n = ins.aux;
        GlslType ty = (n == 1) ? GlslType::Float : (n == 2 ? GlslType::Vec2 : (n == 3 ? GlslType::Vec3 : GlslType::Vec4));
        o.type = dx.type = dy.type = ty;
        for (int i = 0; i < n; ++i) {
          uint32_t lane = (ins.imm >> (i * 2)) & 3u;
          o.f[i] = regs[ins.a].f[lane];
          if (track_d) { dx.f[i] = dregs_x[ins.a].f[lane]; dy.f[i] = dregs_y[ins.a].f[lane]; }
        }
        regs[ins.dst] = o;
        if (track_d) { dregs_x[ins.dst] = dx; dregs_y[ins.dst] = dy; }
        break;
      }
      case OP_SWIZ_STORE: {
        uint8_t n = ins.aux;
        int sw = GlslVal::width(regs[ins.a].type);
        for (int i = 0; i < n; ++i) {
          uint32_t di = (ins.imm >> (i * 2)) & 3u;
          regs[ins.dst].f[di] = (sw == 1) ? regs[ins.a].f[0] : regs[ins.a].f[i];
          if (track_d) {
            dregs_x[ins.dst].f[di] = (sw == 1) ? dregs_x[ins.a].f[0] : dregs_x[ins.a].f[i];
            dregs_y[ins.dst].f[di] = (sw == 1) ? dregs_y[ins.a].f[0] : dregs_y[ins.a].f[i];
          }
        }
        break;
      }
      case OP_IDX_LOAD: {
        int idx = std::clamp(static_cast<int>(std::lround(regs[ins.b].f[0])), 0, 15);
        const auto& src = regs[ins.a];
        if (GlslVal::is_mat(src.type)) {
          int n = (src.type == GlslType::Mat2) ? 2 : (src.type == GlslType::Mat3 ? 3 : 4);
          idx = std::clamp(idx, 0, n - 1);
          GlslVal col = GlslVal::make_vec(n, 0, 0, 0, 0);
          GlslVal dxc = col, dyc = col;
          for (int r = 0; r < n; ++r) {
            col.f[r] = src.f[idx * n + r];
            if (track_d) {
              dxc.f[r] = dregs_x[ins.a].f[idx * n + r];
              dyc.f[r] = dregs_y[ins.a].f[idx * n + r];
            }
          }
          regs[ins.dst] = col;
          if (track_d) { dregs_x[ins.dst] = dxc; dregs_y[ins.dst] = dyc; }
        } else {
          int ci = std::clamp(idx, 0, 3);
          regs[ins.dst] = GlslVal::make_float(src.f[ci]);
          if (track_d) {
            dregs_x[ins.dst] = GlslVal::make_float(dregs_x[ins.a].f[ci]);
            dregs_y[ins.dst] = GlslVal::make_float(dregs_y[ins.a].f[ci]);
          }
        }
        break;
      }
      case OP_IDX_STORE: {
        auto& dst = regs[ins.dst];
        if (GlslVal::is_mat(dst.type)) {
          int n = (dst.type == GlslType::Mat2) ? 2 : (dst.type == GlslType::Mat3 ? 3 : 4);
          int col = std::clamp(static_cast<int>(std::lround(regs[ins.a].f[0])), 0, n - 1);
          int sw = GlslVal::width(regs[ins.b].type);
          for (int r = 0; r < n; ++r) {
            dst.f[col * n + r] = (sw == 1) ? regs[ins.b].f[0] : (r < sw ? regs[ins.b].f[r] : 0.0f);
            if (track_d) {
              dregs_x[ins.dst].f[col * n + r] = (sw == 1) ? dregs_x[ins.b].f[0] : (r < sw ? dregs_x[ins.b].f[r] : 0.0f);
              dregs_y[ins.dst].f[col * n + r] = (sw == 1) ? dregs_y[ins.b].f[0] : (r < sw ? dregs_y[ins.b].f[r] : 0.0f);
            }
          }
        } else {
          int idx = std::clamp(static_cast<int>(std::lround(regs[ins.a].f[0])), 0, 3);
          dst.f[idx] = regs[ins.b].f[0];
          if (track_d) {
            dregs_x[ins.dst].f[idx] = dregs_x[ins.b].f[0];
            dregs_y[ins.dst].f[idx] = dregs_y[ins.b].f[0];
          }
        }
        break;
      }
      case OP_BUILTIN: {
        GlslVal args[16];
        uint16_t aidx[16]{};
        int argc = gather_args_idx(ins, args, aidx, pc);
        if (ins.imm == BI_DFDX) {
          GlslVal v = (track_d && argc >= 1) ? dregs_x[aidx[0]] : GlslVal{};
          if (argc >= 1) v.type = args[0].type;
          regs[ins.dst] = v;
          zero_d(ins.dst, v.type);
        } else if (ins.imm == BI_DFDY) {
          GlslVal v = (track_d && argc >= 1) ? dregs_y[aidx[0]] : GlslVal{};
          if (argc >= 1) v.type = args[0].type;
          regs[ins.dst] = v;
          zero_d(ins.dst, v.type);
        } else if (ins.imm == BI_FWIDTH) {
          GlslVal v;
          if (argc >= 1) {
            v.type = args[0].type;
            int w = GlslVal::width(v.type);
            if (track_d) {
              for (int i = 0; i < w; ++i) v.f[i] = std::fabs(dregs_x[aidx[0]].f[i]) + std::fabs(dregs_y[aidx[0]].f[i]);
            }
          }
          regs[ins.dst] = v;
          zero_d(ins.dst, v.type);
        } else {
          GlslVal res = eval_builtin(ins.imm, args, argc, ctx);
          if (track_d) {
            GlslVal dx_a[16], dy_a[16];
            for (int i = 0; i < argc; ++i) {
              dx_a[i] = dregs_x[aidx[i]]; dx_a[i].type = args[i].type;
              dy_a[i] = dregs_y[aidx[i]]; dy_a[i].type = args[i].type;
            }
            dregs_x[ins.dst] = eval_builtin_deriv(ins.imm, args, dx_a, argc, res);
            dregs_y[ins.dst] = eval_builtin_deriv(ins.imm, args, dy_a, argc, res);
          }
          regs[ins.dst] = res;
        }
        break;
      }
      case OP_JMP: pc = ins.imm; break;
      case OP_JMP_FALSE:
        if (regs[ins.a].f[0] == 0.0f) pc = ins.imm;
        break;
      case OP_CALL: {
        if (ins.imm >= sh.funcs.size() || sh.funcs[ins.imm].start_pc >= ncode) {
          regs[ins.dst] = GlslVal{};
          break;
        }
        if (sp >= 16) return false;
        GlslVal args[16], dx_a[16], dy_a[16];
        uint16_t aidx[16]{};
        int argc = gather_args_idx(ins, args, aidx, pc);
        if (track_d) {
          for (int i = 0; i < argc; ++i) { dx_a[i] = dregs_x[aidx[i]]; dy_a[i] = dregs_y[aidx[i]]; }
        }
        const auto& fn = sh.funcs[ins.imm];
        bool is_active = false;
        for (int k = 0; k < sp; ++k) {
          if (call_stack[k].func_idx == static_cast<uint16_t>(ins.imm)) { is_active = true; break; }
        }
        uint16_t save_len = 0;
        size_t save_base = save_stack.size();
        size_t dsave_base = dsave_x.size();
        if (is_active && fn.frame_end > fn.frame_start && fn.frame_end <= nregs) {
          uint16_t flen = static_cast<uint16_t>(fn.frame_end - fn.frame_start);
          if (save_base + flen <= 4096u) {
            save_len = flen;
            save_stack.insert(save_stack.end(), regs + fn.frame_start, regs + fn.frame_end);
            if (track_d) {
              dsave_x.insert(dsave_x.end(), dregs_x.begin() + fn.frame_start, dregs_x.begin() + fn.frame_end);
              dsave_y.insert(dsave_y.end(), dregs_y.begin() + fn.frame_start, dregs_y.begin() + fn.frame_end);
            }
          } else {
            return false;
          }
        }
        int cur_arg = 0;
        for (int i = 0; i < fn.param_count; ++i) {
          uint16_t ps = std::max<uint16_t>(1, fn.param_slots[i]);
          for (uint16_t k = 0; k < ps && cur_arg < argc; ++k, ++cur_arg) {
            uint16_t dst_r = static_cast<uint16_t>(fn.param_regs[i] + k);
            if (dst_r < nregs) {
              regs[dst_r] = args[cur_arg];
              if (track_d) { dregs_x[dst_r] = dx_a[cur_arg]; dregs_y[dst_r] = dy_a[cur_arg]; }
            }
          }
        }
        call_stack[sp++] = {static_cast<uint32_t>(pc), ins.dst, static_cast<uint16_t>(ins.imm),
                            save_len, save_base, dsave_base};
        pc = fn.start_pc;
        break;
      }
      case OP_RET: {
        if (sp == 0) goto done;
        GlslVal ret_vals[16], rdx[16], rdy[16];
        int rslots = std::clamp<int>(ins.aux ? ins.aux : 1, 1, 16);
        if (ins.a != kInvalidSlot) {
          for (int k = 0; k < rslots && static_cast<size_t>(ins.a + k) < nregs; ++k) {
            ret_vals[k] = regs[ins.a + k];
            if (track_d) { rdx[k] = dregs_x[ins.a + k]; rdy[k] = dregs_y[ins.a + k]; }
          }
        }
        --sp;
        const Frame fr = call_stack[sp];
        if (fr.save_len > 0 && fr.func_idx < sh.funcs.size()) {
          uint16_t fstart = sh.funcs[fr.func_idx].frame_start;
          std::memcpy(regs + fstart, save_stack.data() + fr.save_base, fr.save_len * sizeof(GlslVal));
          save_stack.resize(fr.save_base);
          if (track_d && fr.dsave_base + fr.save_len <= dsave_x.size()) {
            for (uint16_t k = 0; k < fr.save_len; ++k) {
              dregs_x[fstart + k] = dsave_x[fr.dsave_base + k];
              dregs_y[fstart + k] = dsave_y[fr.dsave_base + k];
            }
            dsave_x.resize(fr.dsave_base);
            dsave_y.resize(fr.dsave_base);
          }
        }
        if (ins.a != kInvalidSlot) {
          for (int k = 0; k < rslots && static_cast<size_t>(fr.ret_dst + k) < nregs; ++k) {
            regs[fr.ret_dst + k] = ret_vals[k];
            if (track_d) { dregs_x[fr.ret_dst + k] = rdx[k]; dregs_y[fr.ret_dst + k] = rdy[k]; }
          }
        }
        pc = fr.ret_pc;
        break;
      }
      default: break;
    }
  }
done:
  if (sh.slot_gl_position != kInvalidSlot) ctx.gl_position = regs[sh.slot_gl_position];
  if (sh.slot_gl_point_size != kInvalidSlot) ctx.gl_point_size = regs[sh.slot_gl_point_size].f[0];
  if (sh.slot_gl_frag_color != kInvalidSlot) ctx.gl_frag_color = regs[sh.slot_gl_frag_color];
  return fuel >= 0;
}

}  // namespace aib
