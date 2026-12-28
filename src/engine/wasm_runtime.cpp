#include "engine/wasm_runtime.hpp"

#include <algorithm>
#include <bit>
#include <cmath>
#include <cstring>
#include <limits>
#include <unordered_map>

namespace aib {

namespace {

constexpr size_t kMaxCallDepth = 256;
constexpr size_t kMaxValueStack = 4096;
constexpr size_t kMaxLocalsPerFrame = 2048;

struct Reader {
  const uint8_t* d = nullptr;
  size_t len = 0;
  size_t pos = 0;

  bool eof() const noexcept { return pos >= len; }
  bool read_u8(uint8_t& out) noexcept {
    if (pos >= len) return false;
    out = d[pos++];
    return true;
  }
  bool read_bytes(const uint8_t*& ptr, size_t n) noexcept {
    if (n > len - pos) return false;
    ptr = d + pos;
    pos += n;
    return true;
  }
  bool read_u32_leb(uint32_t& out) noexcept {
    out = 0;
    unsigned shift = 0;
    for (int i = 0; i < 5; ++i) {
      uint8_t b = 0;
      if (!read_u8(b)) return false;
      if (i == 4 && (b & 0xF0u)) return false;
      out |= static_cast<uint32_t>(b & 0x7Fu) << shift;
      if ((b & 0x80u) == 0) return true;
      shift += 7;
    }
    return false;
  }
  bool read_i32_leb(int32_t& out) noexcept {
    uint32_t res = 0;
    unsigned shift = 0;
    uint8_t b = 0;
    for (int i = 0; i < 5; ++i) {
      if (!read_u8(b)) return false;
      res |= static_cast<uint32_t>(b & 0x7Fu) << shift;
      shift += 7;
      if ((b & 0x80u) == 0) {
        if (shift < 32 && (b & 0x40u)) res |= (~0u << shift);
        out = static_cast<int32_t>(res);
        return true;
      }
    }
    return false;
  }
  bool read_i64_leb(int64_t& out) noexcept {
    uint64_t res = 0;
    unsigned shift = 0;
    uint8_t b = 0;
    for (int i = 0; i < 10; ++i) {
      if (!read_u8(b)) return false;
      res |= static_cast<uint64_t>(b & 0x7Fu) << shift;
      shift += 7;
      if ((b & 0x80u) == 0) {
        if (shift < 64 && (b & 0x40u)) res |= (~0ULL << shift);
        out = static_cast<int64_t>(res);
        return true;
      }
    }
    return false;
  }
  bool read_f32(float& out) noexcept {
    const uint8_t* p = nullptr;
    if (!read_bytes(p, 4)) return false;
    std::memcpy(&out, p, 4);
    return true;
  }
  bool read_f64(double& out) noexcept {
    const uint8_t* p = nullptr;
    if (!read_bytes(p, 8)) return false;
    std::memcpy(&out, p, 8);
    return true;
  }
  bool read_name(std::string& out) {
    uint32_t n = 0;
    if (!read_u32_leb(n) || n > 65536) return false;
    const uint8_t* p = nullptr;
    if (!read_bytes(p, n)) return false;
    out.assign(reinterpret_cast<const char*>(p), n);
    return true;
  }
};

bool valid_valtype(uint8_t b) noexcept {
  return b == 0x7F || b == 0x7E || b == 0x7D || b == 0x7C || b == 0x7B;
}

bool read_limits(Reader& r, uint32_t& min_v, bool& has_max, uint32_t& max_v) noexcept {
  uint8_t flags = 0;
  if (!r.read_u8(flags) || (flags != 0 && flags != 1)) return false;
  if (!r.read_u32_leb(min_v)) return false;
  has_max = (flags == 1);
  if (has_max) {
    if (!r.read_u32_leb(max_v) || max_v < min_v) return false;
  } else {
    max_v = 0;
  }
  return true;
}

struct GlobalEntry {
  WasmValue val;
  bool is_mutable = false;
};

struct BlockMeta {
  size_t else_pc = 0;
  size_t end_pc = 0;
  uint32_t arity = 0;     // 0 or 1 result value
  uint32_t param_cnt = 0;
};

struct FuncBody {
  std::vector<WasmValue::Type> extra_locals;
  const uint8_t* code = nullptr;
  size_t code_len = 0;
  std::vector<BlockMeta> block_list;
  std::vector<uint32_t> pc_to_block;
};

struct FuncDef {
  bool is_host = false;
  uint32_t type_idx = 0;
  WasmHostFunc host_fn;
  FuncBody body;
};

struct ParsedModule {
  std::vector<uint8_t> storage;
  std::vector<WasmInstance::FuncType> types;
  std::vector<FuncDef> funcs;
  std::vector<GlobalEntry> globals;
  std::vector<WasmInstance::ExportInfo> exports;
  std::unordered_map<std::string, WasmInstance::ExportInfo> export_map;
  std::vector<uint32_t> table;  // funcref indices (UINT32_MAX = null)
  uint32_t table_max = 0;
  bool has_table_max = false;
  bool has_mem = false;
  uint32_t mem_min_pages = 0;
  uint32_t mem_max_pages = static_cast<uint32_t>(WasmInstance::kMaxMemoryPages);
  bool has_start = false;
  uint32_t start_func = 0;

  struct ElemSeg {
    uint32_t table_idx = 0;
    const uint8_t* expr = nullptr;
    size_t expr_len = 0;
    std::vector<uint32_t> func_idxs;
  };
  struct DataSeg {
    uint32_t mem_idx = 0;
    const uint8_t* expr = nullptr;
    size_t expr_len = 0;
    const uint8_t* data = nullptr;
    size_t data_len = 0;
  };
  std::vector<ElemSeg> elems;
  std::vector<DataSeg> datas;
};

bool skip_const_expr(Reader& r) noexcept {
  while (!r.eof()) {
    uint8_t op = 0;
    if (!r.read_u8(op)) return false;
    switch (op) {
      case 0x0B: return true;
      case 0x41: { int32_t v; if (!r.read_i32_leb(v)) return false; break; }
      case 0x42: { int64_t v; if (!r.read_i64_leb(v)) return false; break; }
      case 0x43: { float v; if (!r.read_f32(v)) return false; break; }
      case 0x44: { double v; if (!r.read_f64(v)) return false; break; }
      case 0x23: { uint32_t idx; if (!r.read_u32_leb(idx)) return false; break; }
      default: return false;
    }
  }
  return false;
}

bool eval_const_expr(const uint8_t* expr,
                     size_t len,
                     const std::vector<GlobalEntry>& globals,
                     WasmValue& out,
                     std::string* err) {
  Reader r{expr, len, 0};
  bool have = false;
  while (!r.eof()) {
    uint8_t op = 0;
    if (!r.read_u8(op)) break;
    if (op == 0x0B) return have;
    switch (op) {
      case 0x41: { int32_t v; if (!r.read_i32_leb(v)) return false; out = WasmValue::make_i32(v); have = true; break; }
      case 0x42: { int64_t v; if (!r.read_i64_leb(v)) return false; out = WasmValue::make_i64(v); have = true; break; }
      case 0x43: { float v; if (!r.read_f32(v)) return false; out = WasmValue::make_f32(v); have = true; break; }
      case 0x44: { double v; if (!r.read_f64(v)) return false; out = WasmValue::make_f64(v); have = true; break; }
      case 0x23: {
        uint32_t idx = 0;
        if (!r.read_u32_leb(idx) || idx >= globals.size()) {
          if (err) *err = "invalid global.get in const expr";
          return false;
        }
        out = globals[idx].val;
        have = true;
        break;
      }
      default:
        if (err) *err = "unsupported opcode in const expr";
        return false;
    }
  }
  if (err) *err = "unterminated const expr";
  return false;
}

bool index_function_blocks(FuncBody& fb,
                           const std::vector<WasmInstance::FuncType>& types,
                           std::string* err) {
  struct OpenBlk {
    size_t start_pc = 0;
    uint8_t op = 0;
    uint32_t arity = 0;
    uint32_t param_cnt = 0;
    size_t else_pc = 0;
  };
  fb.block_list.clear();
  fb.pc_to_block.assign(fb.code_len, UINT32_MAX);
  std::vector<OpenBlk> stk;
  stk.push_back({0, 0x02, 0, 0, 0});

  Reader r{fb.code, fb.code_len, 0};
  auto read_blocktype = [&](uint32_t& arity, uint32_t& params) -> bool {
    uint8_t b = 0;
    if (!r.read_u8(b)) return false;
    if (b == 0x40) { arity = 0; params = 0; return true; }
    if (valid_valtype(b)) { arity = 1; params = 0; return true; }
    // Signed type index (rare in MVP)
    r.pos--;
    int32_t ti = 0;
    if (!r.read_i32_leb(ti) || ti < 0 || static_cast<size_t>(ti) >= types.size()) return false;
    arity = static_cast<uint32_t>(types[static_cast<size_t>(ti)].results.size());
    params = static_cast<uint32_t>(types[static_cast<size_t>(ti)].params.size());
    return true;
  };

  while (!r.eof()) {
    size_t pc = r.pos;
    uint8_t op = 0;
    if (!r.read_u8(op)) return false;
    switch (op) {
      case 0x02:  // block
      case 0x03:  // loop
      case 0x04:  // if
      {
        uint32_t ar = 0, pr = 0;
        if (!read_blocktype(ar, pr)) {
          if (err) *err = "invalid blocktype";
          return false;
        }
        stk.push_back({pc, op, ar, pr, 0});
        break;
      }
      case 0x05:  // else
      {
        if (stk.empty() || stk.back().op != 0x04) {
          if (err) *err = "unexpected else";
          return false;
        }
        stk.back().else_pc = r.pos;
        break;
      }
      case 0x0B:  // end
      {
        if (stk.empty()) {
          if (err) *err = "unexpected end";
          return false;
        }
        OpenBlk b = stk.back();
        stk.pop_back();
        if (b.start_pc < fb.pc_to_block.size()) {
          fb.pc_to_block[b.start_pc] = static_cast<uint32_t>(fb.block_list.size());
        }
        fb.block_list.push_back({b.else_pc, r.pos, b.arity, b.param_cnt});
        break;
      }
      case 0x0C:  // br
      case 0x0D:  // br_if
      case 0x10:  // call
      case 0x20: case 0x21: case 0x22: case 0x23: case 0x24:  // local/global
      {
        uint32_t u = 0;
        if (!r.read_u32_leb(u)) return false;
        break;
      }
      case 0x0E:  // br_table
      {
        uint32_t n = 0, u = 0;
        if (!r.read_u32_leb(n) || n > 65536) return false;
        for (uint32_t i = 0; i <= n; ++i) {
          if (!r.read_u32_leb(u)) return false;
        }
        break;
      }
      case 0x11:  // call_indirect
      {
        uint32_t ti = 0, tbl = 0;
        if (!r.read_u32_leb(ti) || !r.read_u32_leb(tbl)) return false;
        break;
      }
      case 0x3F: case 0x40: { uint8_t m = 0; if (!r.read_u8(m)) return false; break; }
      case 0x41: { int32_t v = 0; if (!r.read_i32_leb(v)) return false; break; }
      case 0x42: { int64_t v = 0; if (!r.read_i64_leb(v)) return false; break; }
      case 0x43: { float v = 0; if (!r.read_f32(v)) return false; break; }
      case 0x44: { double v = 0; if (!r.read_f64(v)) return false; break; }
      case 0xFC: {
        uint32_t sub = 0;
        if (!r.read_u32_leb(sub)) return false;
        if (sub == 0x0A) { uint8_t m1 = 0, m2 = 0; if (!r.read_u8(m1) || !r.read_u8(m2)) return false; }
        else if (sub == 0x0B) { uint8_t m = 0; if (!r.read_u8(m)) return false; }
        break;
      }
      case 0xFD: {
        uint32_t sub = 0;
        if (!r.read_u32_leb(sub)) return false;
        if (sub <= 11u) {
          uint32_t align = 0, off = 0;
          if (!r.read_u32_leb(align) || !r.read_u32_leb(off)) return false;
        } else if (sub == 12u || sub == 13u) {
          const uint8_t* imm = nullptr;
          if (!r.read_bytes(imm, 16)) return false;
        } else if (sub >= 21u && sub <= 34u) {
          uint8_t lane = 0;
          if (!r.read_u8(lane)) return false;
        }
        break;
      }
      default:
        if (op >= 0x28 && op <= 0x3E) {
          uint32_t align = 0, off = 0;
          if (!r.read_u32_leb(align) || !r.read_u32_leb(off)) return false;
        }
        break;
    }
  }
  if (!stk.empty()) {
    if (err) *err = "unclosed block in function";
    return false;
  }
  return true;
}

bool parse_module(const uint8_t* bytes,
                  size_t len,
                  ParsedModule& mod,
                  const std::unordered_map<std::string, WasmHostFunc>* host_funcs,
                  const std::unordered_map<std::string, WasmValue>* host_globals,
                  std::string* err) {
  if (!bytes || len < 8 ||
      bytes[0] != 0x00 || bytes[1] != 0x61 || bytes[2] != 0x73 || bytes[3] != 0x6D ||
      bytes[4] != 0x01 || bytes[5] != 0x00 || bytes[6] != 0x00 || bytes[7] != 0x00) {
    if (err) *err = "invalid WebAssembly magic or version";
    return false;
  }
  mod.storage.assign(bytes, bytes + len);
  Reader r{mod.storage.data(), mod.storage.size(), 8};

  std::vector<uint32_t> local_func_types;
  uint8_t prev_sec = 0;

  while (!r.eof()) {
    uint8_t sec_id = 0;
    uint32_t sec_len = 0;
    if (!r.read_u8(sec_id) || !r.read_u32_leb(sec_len)) {
      if (err) *err = "truncated wasm section header";
      return false;
    }
    const uint8_t* sec_ptr = nullptr;
    if (!r.read_bytes(sec_ptr, sec_len)) {
      if (err) *err = "truncated wasm section payload";
      return false;
    }
    if (sec_id != 0) {
      if (sec_id == 12) {  // data count (skip safely)
        continue;
      }
      if (sec_id <= prev_sec) {
        if (err) *err = "out-of-order wasm section";
        return false;
      }
      prev_sec = sec_id;
    }
    Reader sr{sec_ptr, sec_len, 0};

    switch (sec_id) {
      case 0: break;  // custom
      case 1: {  // type
        uint32_t cnt = 0;
        if (!sr.read_u32_leb(cnt) || cnt > 4096) return false;
        mod.types.reserve(cnt);
        for (uint32_t i = 0; i < cnt; ++i) {
          uint8_t form = 0;
          if (!sr.read_u8(form) || form != 0x60) {
            if (err) *err = "invalid wasm func type tag";
            return false;
          }
          WasmInstance::FuncType ft;
          uint32_t np = 0, nr = 0;
          if (!sr.read_u32_leb(np) || np > 256) return false;
          for (uint32_t j = 0; j < np; ++j) {
            uint8_t t = 0;
            if (!sr.read_u8(t) || !valid_valtype(t)) return false;
            ft.params.push_back(static_cast<WasmValue::Type>(t));
          }
          if (!sr.read_u32_leb(nr) || nr > 16) return false;
          for (uint32_t j = 0; j < nr; ++j) {
            uint8_t t = 0;
            if (!sr.read_u8(t) || !valid_valtype(t)) return false;
            ft.results.push_back(static_cast<WasmValue::Type>(t));
          }
          mod.types.push_back(std::move(ft));
        }
        break;
      }
      case 2: {  // import
        uint32_t cnt = 0;
        if (!sr.read_u32_leb(cnt) || cnt > 4096) return false;
        for (uint32_t i = 0; i < cnt; ++i) {
          std::string mname, fname;
          uint8_t kind = 0;
          if (!sr.read_name(mname) || !sr.read_name(fname) || !sr.read_u8(kind)) return false;
          std::string key = mname + "." + fname;
          if (kind == 0) {  // func
            uint32_t ti = 0;
            if (!sr.read_u32_leb(ti) || ti >= mod.types.size()) return false;
            FuncDef fd;
            fd.is_host = true;
            fd.type_idx = ti;
            if (host_funcs) {
              auto it = host_funcs->find(key);
              if (it == host_funcs->end()) {
                if (err) *err = "missing wasm import function: " + key;
                return false;
              }
              fd.host_fn = it->second;
            }
            mod.funcs.push_back(std::move(fd));
          } else if (kind == 1) {  // table
            uint8_t elem_type = 0;
            uint32_t min_v = 0, max_v = 0;
            bool hm = false;
            if (!sr.read_u8(elem_type) || elem_type != 0x70 || !read_limits(sr, min_v, hm, max_v)) return false;
            mod.table.resize(std::min<uint32_t>(min_v, 4096), UINT32_MAX);
            mod.has_table_max = hm;
            mod.table_max = max_v;
          } else if (kind == 2) {  // memory
            uint32_t min_v = 0, max_v = 0;
            bool hm = false;
            if (!read_limits(sr, min_v, hm, max_v)) return false;
            if (min_v > WasmInstance::kMaxMemoryPages) {
              if (err) *err = "imported wasm memory exceeds 16 MB cap";
              return false;
            }
            mod.has_mem = true;
            mod.mem_min_pages = min_v;
            mod.mem_max_pages = hm ? std::min<uint32_t>(max_v, static_cast<uint32_t>(WasmInstance::kMaxMemoryPages))
                                   : static_cast<uint32_t>(WasmInstance::kMaxMemoryPages);
          } else if (kind == 3) {  // global
            uint8_t vt = 0, mut = 0;
            if (!sr.read_u8(vt) || !valid_valtype(vt) || !sr.read_u8(mut)) return false;
            GlobalEntry ge;
            ge.val.type = static_cast<WasmValue::Type>(vt);
            ge.is_mutable = (mut == 1);
            if (host_globals) {
              auto it = host_globals->find(key);
              if (it != host_globals->end()) ge.val = it->second;
            }
            mod.globals.push_back(ge);
          } else {
            return false;
          }
        }
        break;
      }
      case 3: {  // function
        uint32_t cnt = 0;
        if (!sr.read_u32_leb(cnt) || cnt > 16384) return false;
        local_func_types.reserve(cnt);
        for (uint32_t i = 0; i < cnt; ++i) {
          uint32_t ti = 0;
          if (!sr.read_u32_leb(ti) || ti >= mod.types.size()) return false;
          local_func_types.push_back(ti);
        }
        break;
      }
      case 4: {  // table
        uint32_t cnt = 0;
        if (!sr.read_u32_leb(cnt) || cnt > 1) return false;
        for (uint32_t i = 0; i < cnt; ++i) {
          uint8_t elem_type = 0;
          uint32_t min_v = 0, max_v = 0;
          bool hm = false;
          if (!sr.read_u8(elem_type) || elem_type != 0x70 || !read_limits(sr, min_v, hm, max_v)) return false;
          mod.table.resize(std::min<uint32_t>(min_v, 4096), UINT32_MAX);
          mod.has_table_max = hm;
          mod.table_max = max_v;
        }
        break;
      }
      case 5: {  // memory
        uint32_t cnt = 0;
        if (!sr.read_u32_leb(cnt) || cnt > 1) return false;
        for (uint32_t i = 0; i < cnt; ++i) {
          uint32_t min_v = 0, max_v = 0;
          bool hm = false;
          if (!read_limits(sr, min_v, hm, max_v)) return false;
          if (min_v > WasmInstance::kMaxMemoryPages) {
            if (err) *err = "wasm memory exceeds 16 MB cap";
            return false;
          }
          mod.has_mem = true;
          mod.mem_min_pages = min_v;
          mod.mem_max_pages = hm ? std::min<uint32_t>(max_v, static_cast<uint32_t>(WasmInstance::kMaxMemoryPages))
                                 : static_cast<uint32_t>(WasmInstance::kMaxMemoryPages);
        }
        break;
      }
      case 6: {  // global
        uint32_t cnt = 0;
        if (!sr.read_u32_leb(cnt) || cnt > 4096) return false;
        for (uint32_t i = 0; i < cnt; ++i) {
          uint8_t vt = 0, mut = 0;
          if (!sr.read_u8(vt) || !valid_valtype(vt) || !sr.read_u8(mut)) return false;
          size_t e_start = sr.pos;
          if (!skip_const_expr(sr)) return false;
          WasmValue gv;
          gv.type = static_cast<WasmValue::Type>(vt);
          if (!eval_const_expr(sr.d + e_start, sr.pos - e_start, mod.globals, gv, err)) return false;
          mod.globals.push_back({gv, mut == 1});
        }
        break;
      }
      case 7: {  // export
        uint32_t cnt = 0;
        if (!sr.read_u32_leb(cnt) || cnt > 4096) return false;
        for (uint32_t i = 0; i < cnt; ++i) {
          WasmInstance::ExportInfo ei;
          if (!sr.read_name(ei.name) || !sr.read_u8(ei.kind) || !sr.read_u32_leb(ei.index)) return false;
          mod.export_map[ei.name] = ei;
          mod.exports.push_back(std::move(ei));
        }
        break;
      }
      case 8: {  // start
        if (!sr.read_u32_leb(mod.start_func)) return false;
        mod.has_start = true;
        break;
      }
      case 9: {  // element
        uint32_t cnt = 0;
        if (!sr.read_u32_leb(cnt) || cnt > 1024) return false;
        for (uint32_t i = 0; i < cnt; ++i) {
          ParsedModule::ElemSeg es;
          if (!sr.read_u32_leb(es.table_idx)) return false;
          size_t e_start = sr.pos;
          if (!skip_const_expr(sr)) return false;
          es.expr = sr.d + e_start;
          es.expr_len = sr.pos - e_start;
          uint32_t n = 0;
          if (!sr.read_u32_leb(n) || n > 16384) return false;
          es.func_idxs.reserve(n);
          for (uint32_t j = 0; j < n; ++j) {
            uint32_t fi = 0;
            if (!sr.read_u32_leb(fi)) return false;
            es.func_idxs.push_back(fi);
          }
          mod.elems.push_back(std::move(es));
        }
        break;
      }
      case 10: {  // code
        uint32_t cnt = 0;
        if (!sr.read_u32_leb(cnt) || cnt != local_func_types.size()) {
          if (err) *err = "wasm code count mismatch";
          return false;
        }
        for (uint32_t i = 0; i < cnt; ++i) {
          uint32_t bsz = 0;
          const uint8_t* bptr = nullptr;
          if (!sr.read_u32_leb(bsz) || !sr.read_bytes(bptr, bsz)) return false;
          Reader br{bptr, bsz, 0};
          FuncDef fd;
          fd.is_host = false;
          fd.type_idx = local_func_types[i];
          uint32_t n_groups = 0;
          if (!br.read_u32_leb(n_groups) || n_groups > 1024) return false;
          for (uint32_t g = 0; g < n_groups; ++g) {
            uint32_t lc = 0;
            uint8_t vt = 0;
            if (!br.read_u32_leb(lc) || !br.read_u8(vt) || !valid_valtype(vt)) return false;
            if (fd.body.extra_locals.size() + lc > kMaxLocalsPerFrame) return false;
            for (uint32_t k = 0; k < lc; ++k) {
              fd.body.extra_locals.push_back(static_cast<WasmValue::Type>(vt));
            }
          }
          fd.body.code = br.d + br.pos;
          fd.body.code_len = br.len - br.pos;
          if (!index_function_blocks(fd.body, mod.types, err)) return false;
          mod.funcs.push_back(std::move(fd));
        }
        break;
      }
      case 11: {  // data
        uint32_t cnt = 0;
        if (!sr.read_u32_leb(cnt) || cnt > 4096) return false;
        for (uint32_t i = 0; i < cnt; ++i) {
          ParsedModule::DataSeg ds;
          if (!sr.read_u32_leb(ds.mem_idx)) return false;
          size_t e_start = sr.pos;
          if (!skip_const_expr(sr)) return false;
          ds.expr = sr.d + e_start;
          ds.expr_len = sr.pos - e_start;
          uint32_t dlen = 0;
          if (!sr.read_u32_leb(dlen) || !sr.read_bytes(ds.data, dlen)) return false;
          ds.data_len = dlen;
          mod.datas.push_back(ds);
        }
        break;
      }
      default:
        if (err) *err = "unknown wasm section id";
        return false;
    }
  }
  return true;
}

template <typename T>
inline T read_mem_val(const std::vector<uint8_t>& mem, size_t addr) noexcept {
  T val{};
  std::memcpy(&val, mem.data() + addr, sizeof(T));
  return val;
}

template <typename T>
inline void write_mem_val(std::vector<uint8_t>& mem, size_t addr, T val) noexcept {
  std::memcpy(mem.data() + addr, &val, sizeof(T));
}

template <typename T>
inline T wasm_nearest(T x) noexcept {
  if (std::isnan(x) || std::isinf(x)) return x;
  return std::rint(x);
}

}  // namespace

struct WasmInstance::Impl {
  ParsedModule mod;
  std::vector<uint8_t> owned_mem;
  std::vector<uint8_t>* mem_ptr = nullptr;

  std::vector<uint8_t>& mem() { return mem_ptr ? *mem_ptr : owned_mem; }
  const std::vector<uint8_t>& mem() const { return mem_ptr ? *mem_ptr : owned_mem; }

  bool exec_func(uint32_t func_idx,
                 const std::vector<WasmValue>& args,
                 std::vector<WasmValue>& results,
                 std::string* err,
                 uint64_t& fuel,
                 size_t depth) {
    if (depth > kMaxCallDepth) {
      if (err) *err = "wasm call stack overflow";
      return false;
    }
    if (func_idx >= mod.funcs.size()) {
      if (err) *err = "wasm function index out of bounds";
      return false;
    }
    const FuncDef& fd = mod.funcs[func_idx];
    const FuncType& ft = mod.types[fd.type_idx];
    if (args.size() != ft.params.size()) {
      if (err) *err = "wasm argument count mismatch";
      return false;
    }
    if (fd.is_host) {
      if (!fd.host_fn) {
        if (err) *err = "wasm host function missing";
        return false;
      }
      return fd.host_fn(args, results, err);
    }

    std::vector<WasmValue> locals;
    locals.reserve(ft.params.size() + fd.body.extra_locals.size());
    for (const auto& a : args) locals.push_back(a);
    for (auto t : fd.body.extra_locals) {
      WasmValue z;
      z.type = t;
      locals.push_back(z);
    }

    struct CtrlFrame {
      uint8_t kind = 0x02;  // 0x02 block, 0x03 loop, 0x04 if
      size_t start_pc = 0;
      size_t end_pc = 0;
      size_t stack_height = 0;
      uint32_t arity = 0;
    };

    std::vector<WasmValue> vstk;
    vstk.reserve(64);
    std::vector<CtrlFrame> cstk;
    cstk.reserve(16);

    size_t root_end = (!fd.body.pc_to_block.empty() && fd.body.pc_to_block[0] != UINT32_MAX)
                          ? fd.body.block_list[fd.body.pc_to_block[0]].end_pc
                          : fd.body.code_len;
    cstk.push_back({0x02, 0, root_end, 0, static_cast<uint32_t>(ft.results.size())});

    Reader r{fd.body.code, fd.body.code_len, 0};

    auto pop = [&](WasmValue& out) -> bool {
      if (vstk.empty()) {
        if (err) *err = "wasm stack underflow";
        return false;
      }
      out = vstk.back();
      vstk.pop_back();
      return true;
    };
    auto push = [&](WasmValue val) -> bool {
      if (vstk.size() >= kMaxValueStack) {
        if (err) *err = "wasm value stack overflow";
        return false;
      }
      vstk.push_back(val);
      return true;
    };
    auto read_memarg = [&](size_t& addr, size_t width) -> bool {
      uint32_t align = 0, off = 0;
      if (!r.read_u32_leb(align) || !r.read_u32_leb(off)) return false;
      WasmValue base;
      if (!pop(base)) return false;
      uint64_t a = static_cast<uint64_t>(static_cast<uint32_t>(base.v.i32)) + static_cast<uint64_t>(off);
      auto& m = mem();
      if (a > m.size() || width > m.size() - static_cast<size_t>(a)) {
        if (err) *err = "wasm out of bounds memory access";
        return false;
      }
      addr = static_cast<size_t>(a);
      return true;
    };
    auto do_branch = [&](uint32_t label_depth) -> bool {
      if (label_depth >= cstk.size()) {
        if (err) *err = "wasm invalid branch depth";
        return false;
      }
      size_t idx = cstk.size() - 1 - label_depth;
      CtrlFrame target = cstk[idx];
      if (target.kind == 0x03) {  // loop -> jump to loop body start
        vstk.resize(std::min(vstk.size(), target.stack_height));
        cstk.resize(idx + 1);
        Reader tr{fd.body.code, fd.body.code_len, target.start_pc + 1};
        uint8_t bt = 0;
        if (!tr.read_u8(bt)) return false;
        if (bt != 0x40 && !valid_valtype(bt)) {
          tr.pos--;
          int32_t tmp = 0;
          if (!tr.read_i32_leb(tmp)) return false;
        }
        r.pos = tr.pos;
        return true;
      }
      WasmValue ret_val;
      bool has_ret = (target.arity > 0);
      if (has_ret && !pop(ret_val)) return false;
      vstk.resize(std::min(vstk.size(), target.stack_height));
      if (has_ret && !push(ret_val)) return false;
      cstk.resize(idx);
      r.pos = target.end_pc;
      return true;
    };

    while (r.pos < r.len && !cstk.empty()) {
      if (fuel-- == 0) {
        if (err) *err = "wasm execution fuel exhausted";
        return false;
      }
      size_t pc = r.pos;
      uint8_t op = 0;
      if (!r.read_u8(op)) return false;

      switch (op) {
        case 0x00:  // unreachable
          if (err) *err = "wasm unreachable trap";
          return false;
        case 0x01:  // nop
          break;
        case 0x02:  // block
        case 0x03:  // loop
        case 0x04:  // if
        {
          uint8_t bt = 0;
          if (!r.read_u8(bt)) return false;
          if (bt != 0x40 && !valid_valtype(bt)) {
            r.pos--;
            int32_t ti = 0;
            if (!r.read_i32_leb(ti)) return false;
          }
          if (pc >= fd.body.pc_to_block.size() || fd.body.pc_to_block[pc] == UINT32_MAX) {
            if (err) *err = "wasm missing block metadata";
            return false;
          }
          const BlockMeta& bm = fd.body.block_list[fd.body.pc_to_block[pc]];
          if (op == 0x04) {
            WasmValue cond;
            if (!pop(cond)) return false;
            if (cond.v.i32 == 0) {
              if (bm.else_pc > 0) {
                cstk.push_back({op, pc, bm.end_pc, vstk.size(), bm.arity});
                r.pos = bm.else_pc;
              } else {
                r.pos = bm.end_pc;
              }
              break;
            }
          }
          cstk.push_back({op, pc, bm.end_pc, vstk.size(), bm.arity});
          break;
        }
        case 0x05:  // else (reached from end of then-branch)
        {
          if (cstk.empty()) return false;
          size_t end_pc = cstk.back().end_pc;
          cstk.pop_back();
          r.pos = end_pc;
          break;
        }
        case 0x0B:  // end
        {
          if (cstk.empty()) return false;
          cstk.pop_back();
          break;
        }
        case 0x0C: { uint32_t d = 0; if (!r.read_u32_leb(d) || !do_branch(d)) return false; break; }
        case 0x0D: {
          uint32_t d = 0;
          if (!r.read_u32_leb(d)) return false;
          WasmValue c;
          if (!pop(c)) return false;
          if (c.v.i32 != 0 && !do_branch(d)) return false;
          break;
        }
        case 0x0E: {  // br_table
          uint32_t n = 0;
          if (!r.read_u32_leb(n) || n > 65536) return false;
          std::vector<uint32_t> tbl(n + 1);
          for (uint32_t i = 0; i <= n; ++i) {
            if (!r.read_u32_leb(tbl[i])) return false;
          }
          WasmValue idx_v;
          if (!pop(idx_v)) return false;
          uint32_t idx = static_cast<uint32_t>(idx_v.v.i32);
          uint32_t target = (idx < n) ? tbl[idx] : tbl[n];
          if (!do_branch(target)) return false;
          break;
        }
        case 0x0F:  // return
          cstk.clear();
          break;
        case 0x10: {  // call
          uint32_t fi = 0;
          if (!r.read_u32_leb(fi) || fi >= mod.funcs.size()) {
            if (err) *err = "wasm invalid call index";
            return false;
          }
          const FuncType& ct = mod.types[mod.funcs[fi].type_idx];
          std::vector<WasmValue> cargs(ct.params.size());
          for (size_t i = ct.params.size(); i > 0; --i) {
            if (!pop(cargs[i - 1])) return false;
          }
          std::vector<WasmValue> cres;
          if (!exec_func(fi, cargs, cres, err, fuel, depth + 1)) return false;
          for (const auto& rv : cres) {
            if (!push(rv)) return false;
          }
          break;
        }
        case 0x11: {  // call_indirect
          uint32_t ti = 0, tbl_idx = 0;
          if (!r.read_u32_leb(ti) || !r.read_u32_leb(tbl_idx) || ti >= mod.types.size()) return false;
          WasmValue ei;
          if (!pop(ei)) return false;
          uint32_t idx = static_cast<uint32_t>(ei.v.i32);
          if (idx >= mod.table.size() || mod.table[idx] == UINT32_MAX) {
            if (err) *err = "wasm indirect call out of bounds or null";
            return false;
          }
          uint32_t fi = mod.table[idx];
          if (fi >= mod.funcs.size()) return false;
          const FuncType& expected = mod.types[ti];
          const FuncType& actual = mod.types[mod.funcs[fi].type_idx];
          if (expected.params != actual.params || expected.results != actual.results) {
            if (err) *err = "wasm indirect call signature mismatch";
            return false;
          }
          std::vector<WasmValue> cargs(actual.params.size());
          for (size_t i = actual.params.size(); i > 0; --i) {
            if (!pop(cargs[i - 1])) return false;
          }
          std::vector<WasmValue> cres;
          if (!exec_func(fi, cargs, cres, err, fuel, depth + 1)) return false;
          for (const auto& rv : cres) {
            if (!push(rv)) return false;
          }
          break;
        }
        case 0x1A: { WasmValue d; if (!pop(d)) return false; break; }  // drop
        case 0x1B: {  // select
          WasmValue c, b, a;
          if (!pop(c) || !pop(b) || !pop(a)) return false;
          if (!push(c.v.i32 != 0 ? a : b)) return false;
          break;
        }
        case 0x20: { uint32_t i = 0; if (!r.read_u32_leb(i) || i >= locals.size() || !push(locals[i])) return false; break; }
        case 0x21: { uint32_t i = 0; WasmValue v; if (!r.read_u32_leb(i) || i >= locals.size() || !pop(v)) return false; locals[i] = v; break; }
        case 0x22: { uint32_t i = 0; WasmValue v; if (!r.read_u32_leb(i) || i >= locals.size() || !pop(v)) return false; locals[i] = v; if (!push(v)) return false; break; }
        case 0x23: { uint32_t i = 0; if (!r.read_u32_leb(i) || i >= mod.globals.size() || !push(mod.globals[i].val)) return false; break; }
        case 0x24: { uint32_t i = 0; WasmValue v; if (!r.read_u32_leb(i) || i >= mod.globals.size() || !mod.globals[i].is_mutable || !pop(v)) return false; mod.globals[i].val = v; break; }
        // Memory loads
        case 0x28: { size_t a; if (!read_memarg(a, 4) || !push(WasmValue::make_i32(read_mem_val<int32_t>(mem(), a)))) return false; break; }
        case 0x29: { size_t a; if (!read_memarg(a, 8) || !push(WasmValue::make_i64(read_mem_val<int64_t>(mem(), a)))) return false; break; }
        case 0x2A: { size_t a; if (!read_memarg(a, 4) || !push(WasmValue::make_f32(read_mem_val<float>(mem(), a)))) return false; break; }
        case 0x2B: { size_t a; if (!read_memarg(a, 8) || !push(WasmValue::make_f64(read_mem_val<double>(mem(), a)))) return false; break; }
        case 0x2C: { size_t a; if (!read_memarg(a, 1) || !push(WasmValue::make_i32(read_mem_val<int8_t>(mem(), a)))) return false; break; }
        case 0x2D: { size_t a; if (!read_memarg(a, 1) || !push(WasmValue::make_i32(read_mem_val<uint8_t>(mem(), a)))) return false; break; }
        case 0x2E: { size_t a; if (!read_memarg(a, 2) || !push(WasmValue::make_i32(read_mem_val<int16_t>(mem(), a)))) return false; break; }
        case 0x2F: { size_t a; if (!read_memarg(a, 2) || !push(WasmValue::make_i32(read_mem_val<uint16_t>(mem(), a)))) return false; break; }
        case 0x30: { size_t a; if (!read_memarg(a, 1) || !push(WasmValue::make_i64(read_mem_val<int8_t>(mem(), a)))) return false; break; }
        case 0x31: { size_t a; if (!read_memarg(a, 1) || !push(WasmValue::make_i64(read_mem_val<uint8_t>(mem(), a)))) return false; break; }
        case 0x32: { size_t a; if (!read_memarg(a, 2) || !push(WasmValue::make_i64(read_mem_val<int16_t>(mem(), a)))) return false; break; }
        case 0x33: { size_t a; if (!read_memarg(a, 2) || !push(WasmValue::make_i64(read_mem_val<uint16_t>(mem(), a)))) return false; break; }
        case 0x34: { size_t a; if (!read_memarg(a, 4) || !push(WasmValue::make_i64(read_mem_val<int32_t>(mem(), a)))) return false; break; }
        case 0x35: { size_t a; if (!read_memarg(a, 4) || !push(WasmValue::make_i64(read_mem_val<uint32_t>(mem(), a)))) return false; break; }
        // Memory stores
        case 0x36: { WasmValue v; size_t a; if (!pop(v) || !read_memarg(a, 4)) return false; write_mem_val<int32_t>(mem(), a, v.v.i32); break; }
        case 0x37: { WasmValue v; size_t a; if (!pop(v) || !read_memarg(a, 8)) return false; write_mem_val<int64_t>(mem(), a, v.v.i64); break; }
        case 0x38: { WasmValue v; size_t a; if (!pop(v) || !read_memarg(a, 4)) return false; write_mem_val<float>(mem(), a, v.v.f32); break; }
        case 0x39: { WasmValue v; size_t a; if (!pop(v) || !read_memarg(a, 8)) return false; write_mem_val<double>(mem(), a, v.v.f64); break; }
        case 0x3A: { WasmValue v; size_t a; if (!pop(v) || !read_memarg(a, 1)) return false; write_mem_val<uint8_t>(mem(), a, static_cast<uint8_t>(v.v.i32)); break; }
        case 0x3B: { WasmValue v; size_t a; if (!pop(v) || !read_memarg(a, 2)) return false; write_mem_val<uint16_t>(mem(), a, static_cast<uint16_t>(v.v.i32)); break; }
        case 0x3C: { WasmValue v; size_t a; if (!pop(v) || !read_memarg(a, 1)) return false; write_mem_val<uint8_t>(mem(), a, static_cast<uint8_t>(v.v.i64)); break; }
        case 0x3D: { WasmValue v; size_t a; if (!pop(v) || !read_memarg(a, 2)) return false; write_mem_val<uint16_t>(mem(), a, static_cast<uint16_t>(v.v.i64)); break; }
        case 0x3E: { WasmValue v; size_t a; if (!pop(v) || !read_memarg(a, 4)) return false; write_mem_val<uint32_t>(mem(), a, static_cast<uint32_t>(v.v.i64)); break; }
        case 0x3F: { uint8_t z = 0; if (!r.read_u8(z) || !push(WasmValue::make_i32(static_cast<int32_t>(mem().size() / kPageBytes)))) return false; break; }
        case 0x40: {
          uint8_t z = 0;
          WasmValue delta;
          if (!r.read_u8(z) || !pop(delta)) return false;
          uint32_t old_pages = static_cast<uint32_t>(mem().size() / kPageBytes);
          uint32_t d = static_cast<uint32_t>(delta.v.i32);
          if (d > mod.mem_max_pages || old_pages > mod.mem_max_pages - d) {
            if (!push(WasmValue::make_i32(-1))) return false;
          } else {
            mem().resize(static_cast<size_t>(old_pages + d) * kPageBytes, 0);
            if (!push(WasmValue::make_i32(static_cast<int32_t>(old_pages)))) return false;
          }
          break;
        }
        // Constants
        case 0x41: { int32_t v = 0; if (!r.read_i32_leb(v) || !push(WasmValue::make_i32(v))) return false; break; }
        case 0x42: { int64_t v = 0; if (!r.read_i64_leb(v) || !push(WasmValue::make_i64(v))) return false; break; }
        case 0x43: { float v = 0; if (!r.read_f32(v) || !push(WasmValue::make_f32(v))) return false; break; }
        case 0x44: { double v = 0; if (!r.read_f64(v) || !push(WasmValue::make_f64(v))) return false; break; }
        // i32 comparisons
        case 0x45: { WasmValue a; if (!pop(a) || !push(WasmValue::make_i32(a.v.i32 == 0))) return false; break; }
        case 0x46: { WasmValue b, a; if (!pop(b) || !pop(a) || !push(WasmValue::make_i32(a.v.i32 == b.v.i32))) return false; break; }
        case 0x47: { WasmValue b, a; if (!pop(b) || !pop(a) || !push(WasmValue::make_i32(a.v.i32 != b.v.i32))) return false; break; }
        case 0x48: { WasmValue b, a; if (!pop(b) || !pop(a) || !push(WasmValue::make_i32(a.v.i32 < b.v.i32))) return false; break; }
        case 0x49: { WasmValue b, a; if (!pop(b) || !pop(a) || !push(WasmValue::make_i32(static_cast<uint32_t>(a.v.i32) < static_cast<uint32_t>(b.v.i32)))) return false; break; }
        case 0x4A: { WasmValue b, a; if (!pop(b) || !pop(a) || !push(WasmValue::make_i32(a.v.i32 > b.v.i32))) return false; break; }
        case 0x4B: { WasmValue b, a; if (!pop(b) || !pop(a) || !push(WasmValue::make_i32(static_cast<uint32_t>(a.v.i32) > static_cast<uint32_t>(b.v.i32)))) return false; break; }
        case 0x4C: { WasmValue b, a; if (!pop(b) || !pop(a) || !push(WasmValue::make_i32(a.v.i32 <= b.v.i32))) return false; break; }
        case 0x4D: { WasmValue b, a; if (!pop(b) || !pop(a) || !push(WasmValue::make_i32(static_cast<uint32_t>(a.v.i32) <= static_cast<uint32_t>(b.v.i32)))) return false; break; }
        case 0x4E: { WasmValue b, a; if (!pop(b) || !pop(a) || !push(WasmValue::make_i32(a.v.i32 >= b.v.i32))) return false; break; }
        case 0x4F: { WasmValue b, a; if (!pop(b) || !pop(a) || !push(WasmValue::make_i32(static_cast<uint32_t>(a.v.i32) >= static_cast<uint32_t>(b.v.i32)))) return false; break; }
        // i64 comparisons
        case 0x50: { WasmValue a; if (!pop(a) || !push(WasmValue::make_i32(a.v.i64 == 0))) return false; break; }
        case 0x51: { WasmValue b, a; if (!pop(b) || !pop(a) || !push(WasmValue::make_i32(a.v.i64 == b.v.i64))) return false; break; }
        case 0x52: { WasmValue b, a; if (!pop(b) || !pop(a) || !push(WasmValue::make_i32(a.v.i64 != b.v.i64))) return false; break; }
        case 0x53: { WasmValue b, a; if (!pop(b) || !pop(a) || !push(WasmValue::make_i32(a.v.i64 < b.v.i64))) return false; break; }
        case 0x54: { WasmValue b, a; if (!pop(b) || !pop(a) || !push(WasmValue::make_i32(static_cast<uint64_t>(a.v.i64) < static_cast<uint64_t>(b.v.i64)))) return false; break; }
        case 0x55: { WasmValue b, a; if (!pop(b) || !pop(a) || !push(WasmValue::make_i32(a.v.i64 > b.v.i64))) return false; break; }
        case 0x56: { WasmValue b, a; if (!pop(b) || !pop(a) || !push(WasmValue::make_i32(static_cast<uint64_t>(a.v.i64) > static_cast<uint64_t>(b.v.i64)))) return false; break; }
        case 0x57: { WasmValue b, a; if (!pop(b) || !pop(a) || !push(WasmValue::make_i32(a.v.i64 <= b.v.i64))) return false; break; }
        case 0x58: { WasmValue b, a; if (!pop(b) || !pop(a) || !push(WasmValue::make_i32(static_cast<uint64_t>(a.v.i64) <= static_cast<uint64_t>(b.v.i64)))) return false; break; }
        case 0x59: { WasmValue b, a; if (!pop(b) || !pop(a) || !push(WasmValue::make_i32(a.v.i64 >= b.v.i64))) return false; break; }
        case 0x5A: { WasmValue b, a; if (!pop(b) || !pop(a) || !push(WasmValue::make_i32(static_cast<uint64_t>(a.v.i64) >= static_cast<uint64_t>(b.v.i64)))) return false; break; }
        // f32/f64 comparisons
        case 0x5B: { WasmValue b, a; if (!pop(b) || !pop(a) || !push(WasmValue::make_i32(a.v.f32 == b.v.f32))) return false; break; }
        case 0x5C: { WasmValue b, a; if (!pop(b) || !pop(a) || !push(WasmValue::make_i32(a.v.f32 != b.v.f32))) return false; break; }
        case 0x5D: { WasmValue b, a; if (!pop(b) || !pop(a) || !push(WasmValue::make_i32(a.v.f32 < b.v.f32))) return false; break; }
        case 0x5E: { WasmValue b, a; if (!pop(b) || !pop(a) || !push(WasmValue::make_i32(a.v.f32 > b.v.f32))) return false; break; }
        case 0x5F: { WasmValue b, a; if (!pop(b) || !pop(a) || !push(WasmValue::make_i32(a.v.f32 <= b.v.f32))) return false; break; }
        case 0x60: { WasmValue b, a; if (!pop(b) || !pop(a) || !push(WasmValue::make_i32(a.v.f32 >= b.v.f32))) return false; break; }
        case 0x61: { WasmValue b, a; if (!pop(b) || !pop(a) || !push(WasmValue::make_i32(a.v.f64 == b.v.f64))) return false; break; }
        case 0x62: { WasmValue b, a; if (!pop(b) || !pop(a) || !push(WasmValue::make_i32(a.v.f64 != b.v.f64))) return false; break; }
        case 0x63: { WasmValue b, a; if (!pop(b) || !pop(a) || !push(WasmValue::make_i32(a.v.f64 < b.v.f64))) return false; break; }
        case 0x64: { WasmValue b, a; if (!pop(b) || !pop(a) || !push(WasmValue::make_i32(a.v.f64 > b.v.f64))) return false; break; }
        case 0x65: { WasmValue b, a; if (!pop(b) || !pop(a) || !push(WasmValue::make_i32(a.v.f64 <= b.v.f64))) return false; break; }
        case 0x66: { WasmValue b, a; if (!pop(b) || !pop(a) || !push(WasmValue::make_i32(a.v.f64 >= b.v.f64))) return false; break; }
        // i32 arithmetic & bit ops
        case 0x67: { WasmValue a; if (!pop(a) || !push(WasmValue::make_i32(std::countl_zero(static_cast<uint32_t>(a.v.i32))))) return false; break; }
        case 0x68: { WasmValue a; if (!pop(a) || !push(WasmValue::make_i32(std::countr_zero(static_cast<uint32_t>(a.v.i32))))) return false; break; }
        case 0x69: { WasmValue a; if (!pop(a) || !push(WasmValue::make_i32(std::popcount(static_cast<uint32_t>(a.v.i32))))) return false; break; }
        case 0x6A: { WasmValue b, a; if (!pop(b) || !pop(a) || !push(WasmValue::make_i32(static_cast<int32_t>(static_cast<uint32_t>(a.v.i32) + static_cast<uint32_t>(b.v.i32))))) return false; break; }
        case 0x6B: { WasmValue b, a; if (!pop(b) || !pop(a) || !push(WasmValue::make_i32(static_cast<int32_t>(static_cast<uint32_t>(a.v.i32) - static_cast<uint32_t>(b.v.i32))))) return false; break; }
        case 0x6C: { WasmValue b, a; if (!pop(b) || !pop(a) || !push(WasmValue::make_i32(static_cast<int32_t>(static_cast<uint32_t>(a.v.i32) * static_cast<uint32_t>(b.v.i32))))) return false; break; }
        case 0x6D: { WasmValue b, a; if (!pop(b) || !pop(a)) return false; if (b.v.i32 == 0 || (a.v.i32 == std::numeric_limits<int32_t>::min() && b.v.i32 == -1)) { if (err) *err = "wasm integer divide trap"; return false; } if (!push(WasmValue::make_i32(a.v.i32 / b.v.i32))) return false; break; }
        case 0x6E: { WasmValue b, a; if (!pop(b) || !pop(a)) return false; if (b.v.i32 == 0) { if (err) *err = "wasm integer divide by zero"; return false; } if (!push(WasmValue::make_i32(static_cast<int32_t>(static_cast<uint32_t>(a.v.i32) / static_cast<uint32_t>(b.v.i32))))) return false; break; }
        case 0x6F: { WasmValue b, a; if (!pop(b) || !pop(a)) return false; if (b.v.i32 == 0) { if (err) *err = "wasm integer divide by zero"; return false; } int32_t r_ = (a.v.i32 == std::numeric_limits<int32_t>::min() && b.v.i32 == -1) ? 0 : (a.v.i32 % b.v.i32); if (!push(WasmValue::make_i32(r_))) return false; break; }
        case 0x70: { WasmValue b, a; if (!pop(b) || !pop(a)) return false; if (b.v.i32 == 0) { if (err) *err = "wasm integer divide by zero"; return false; } if (!push(WasmValue::make_i32(static_cast<int32_t>(static_cast<uint32_t>(a.v.i32) % static_cast<uint32_t>(b.v.i32))))) return false; break; }
        case 0x71: { WasmValue b, a; if (!pop(b) || !pop(a) || !push(WasmValue::make_i32(a.v.i32 & b.v.i32))) return false; break; }
        case 0x72: { WasmValue b, a; if (!pop(b) || !pop(a) || !push(WasmValue::make_i32(a.v.i32 | b.v.i32))) return false; break; }
        case 0x73: { WasmValue b, a; if (!pop(b) || !pop(a) || !push(WasmValue::make_i32(a.v.i32 ^ b.v.i32))) return false; break; }
        case 0x74: { WasmValue b, a; if (!pop(b) || !pop(a) || !push(WasmValue::make_i32(static_cast<int32_t>(static_cast<uint32_t>(a.v.i32) << (b.v.i32 & 31))))) return false; break; }
        case 0x75: { WasmValue b, a; if (!pop(b) || !pop(a) || !push(WasmValue::make_i32(a.v.i32 >> (b.v.i32 & 31)))) return false; break; }
        case 0x76: { WasmValue b, a; if (!pop(b) || !pop(a) || !push(WasmValue::make_i32(static_cast<int32_t>(static_cast<uint32_t>(a.v.i32) >> (b.v.i32 & 31))))) return false; break; }
        case 0x77: { WasmValue b, a; if (!pop(b) || !pop(a) || !push(WasmValue::make_i32(static_cast<int32_t>(std::rotl(static_cast<uint32_t>(a.v.i32), b.v.i32 & 31))))) return false; break; }
        case 0x78: { WasmValue b, a; if (!pop(b) || !pop(a) || !push(WasmValue::make_i32(static_cast<int32_t>(std::rotr(static_cast<uint32_t>(a.v.i32), b.v.i32 & 31))))) return false; break; }
        // i64 arithmetic & bit ops
        case 0x79: { WasmValue a; if (!pop(a) || !push(WasmValue::make_i64(std::countl_zero(static_cast<uint64_t>(a.v.i64))))) return false; break; }
        case 0x7A: { WasmValue a; if (!pop(a) || !push(WasmValue::make_i64(std::countr_zero(static_cast<uint64_t>(a.v.i64))))) return false; break; }
        case 0x7B: { WasmValue a; if (!pop(a) || !push(WasmValue::make_i64(std::popcount(static_cast<uint64_t>(a.v.i64))))) return false; break; }
        case 0x7C: { WasmValue b, a; if (!pop(b) || !pop(a) || !push(WasmValue::make_i64(static_cast<int64_t>(static_cast<uint64_t>(a.v.i64) + static_cast<uint64_t>(b.v.i64))))) return false; break; }
        case 0x7D: { WasmValue b, a; if (!pop(b) || !pop(a) || !push(WasmValue::make_i64(static_cast<int64_t>(static_cast<uint64_t>(a.v.i64) - static_cast<uint64_t>(b.v.i64))))) return false; break; }
        case 0x7E: { WasmValue b, a; if (!pop(b) || !pop(a) || !push(WasmValue::make_i64(static_cast<int64_t>(static_cast<uint64_t>(a.v.i64) * static_cast<uint64_t>(b.v.i64))))) return false; break; }
        case 0x7F: { WasmValue b, a; if (!pop(b) || !pop(a)) return false; if (b.v.i64 == 0 || (a.v.i64 == std::numeric_limits<int64_t>::min() && b.v.i64 == -1)) { if (err) *err = "wasm i64 divide trap"; return false; } if (!push(WasmValue::make_i64(a.v.i64 / b.v.i64))) return false; break; }
        case 0x80: { WasmValue b, a; if (!pop(b) || !pop(a)) return false; if (b.v.i64 == 0) { if (err) *err = "wasm i64 divide by zero"; return false; } if (!push(WasmValue::make_i64(static_cast<int64_t>(static_cast<uint64_t>(a.v.i64) / static_cast<uint64_t>(b.v.i64))))) return false; break; }
        case 0x81: { WasmValue b, a; if (!pop(b) || !pop(a)) return false; if (b.v.i64 == 0) { if (err) *err = "wasm i64 divide by zero"; return false; } int64_t r_ = (a.v.i64 == std::numeric_limits<int64_t>::min() && b.v.i64 == -1) ? 0 : (a.v.i64 % b.v.i64); if (!push(WasmValue::make_i64(r_))) return false; break; }
        case 0x82: { WasmValue b, a; if (!pop(b) || !pop(a)) return false; if (b.v.i64 == 0) { if (err) *err = "wasm i64 divide by zero"; return false; } if (!push(WasmValue::make_i64(static_cast<int64_t>(static_cast<uint64_t>(a.v.i64) % static_cast<uint64_t>(b.v.i64))))) return false; break; }
        case 0x83: { WasmValue b, a; if (!pop(b) || !pop(a) || !push(WasmValue::make_i64(a.v.i64 & b.v.i64))) return false; break; }
        case 0x84: { WasmValue b, a; if (!pop(b) || !pop(a) || !push(WasmValue::make_i64(a.v.i64 | b.v.i64))) return false; break; }
        case 0x85: { WasmValue b, a; if (!pop(b) || !pop(a) || !push(WasmValue::make_i64(a.v.i64 ^ b.v.i64))) return false; break; }
        case 0x86: { WasmValue b, a; if (!pop(b) || !pop(a) || !push(WasmValue::make_i64(static_cast<int64_t>(static_cast<uint64_t>(a.v.i64) << (b.v.i64 & 63))))) return false; break; }
        case 0x87: { WasmValue b, a; if (!pop(b) || !pop(a) || !push(WasmValue::make_i64(a.v.i64 >> (b.v.i64 & 63)))) return false; break; }
        case 0x88: { WasmValue b, a; if (!pop(b) || !pop(a) || !push(WasmValue::make_i64(static_cast<int64_t>(static_cast<uint64_t>(a.v.i64) >> (b.v.i64 & 63))))) return false; break; }
        case 0x89: { WasmValue b, a; if (!pop(b) || !pop(a) || !push(WasmValue::make_i64(static_cast<int64_t>(std::rotl(static_cast<uint64_t>(a.v.i64), static_cast<int>(b.v.i64 & 63)))))) return false; break; }
        case 0x8A: { WasmValue b, a; if (!pop(b) || !pop(a) || !push(WasmValue::make_i64(static_cast<int64_t>(std::rotr(static_cast<uint64_t>(a.v.i64), static_cast<int>(b.v.i64 & 63)))))) return false; break; }
        // f32 ops
        case 0x8B: { WasmValue a; if (!pop(a) || !push(WasmValue::make_f32(std::fabs(a.v.f32)))) return false; break; }
        case 0x8C: { WasmValue a; if (!pop(a) || !push(WasmValue::make_f32(-a.v.f32))) return false; break; }
        case 0x8D: { WasmValue a; if (!pop(a) || !push(WasmValue::make_f32(std::ceil(a.v.f32)))) return false; break; }
        case 0x8E: { WasmValue a; if (!pop(a) || !push(WasmValue::make_f32(std::floor(a.v.f32)))) return false; break; }
        case 0x8F: { WasmValue a; if (!pop(a) || !push(WasmValue::make_f32(std::trunc(a.v.f32)))) return false; break; }
        case 0x90: { WasmValue a; if (!pop(a) || !push(WasmValue::make_f32(wasm_nearest(a.v.f32)))) return false; break; }
        case 0x91: { WasmValue a; if (!pop(a) || !push(WasmValue::make_f32(std::sqrt(a.v.f32)))) return false; break; }
        case 0x92: { WasmValue b, a; if (!pop(b) || !pop(a) || !push(WasmValue::make_f32(a.v.f32 + b.v.f32))) return false; break; }
        case 0x93: { WasmValue b, a; if (!pop(b) || !pop(a) || !push(WasmValue::make_f32(a.v.f32 - b.v.f32))) return false; break; }
        case 0x94: { WasmValue b, a; if (!pop(b) || !pop(a) || !push(WasmValue::make_f32(a.v.f32 * b.v.f32))) return false; break; }
        case 0x95: { WasmValue b, a; if (!pop(b) || !pop(a) || !push(WasmValue::make_f32(a.v.f32 / b.v.f32))) return false; break; }
        case 0x96: { WasmValue b, a; if (!pop(b) || !pop(a) || !push(WasmValue::make_f32(std::isnan(a.v.f32) || std::isnan(b.v.f32) ? std::numeric_limits<float>::quiet_NaN() : std::fmin(a.v.f32, b.v.f32)))) return false; break; }
        case 0x97: { WasmValue b, a; if (!pop(b) || !pop(a) || !push(WasmValue::make_f32(std::isnan(a.v.f32) || std::isnan(b.v.f32) ? std::numeric_limits<float>::quiet_NaN() : std::fmax(a.v.f32, b.v.f32)))) return false; break; }
        case 0x98: { WasmValue b, a; if (!pop(b) || !pop(a) || !push(WasmValue::make_f32(std::copysign(a.v.f32, b.v.f32)))) return false; break; }
        // f64 ops
        case 0x99: { WasmValue a; if (!pop(a) || !push(WasmValue::make_f64(std::fabs(a.v.f64)))) return false; break; }
        case 0x9A: { WasmValue a; if (!pop(a) || !push(WasmValue::make_f64(-a.v.f64))) return false; break; }
        case 0x9B: { WasmValue a; if (!pop(a) || !push(WasmValue::make_f64(std::ceil(a.v.f64)))) return false; break; }
        case 0x9C: { WasmValue a; if (!pop(a) || !push(WasmValue::make_f64(std::floor(a.v.f64)))) return false; break; }
        case 0x9D: { WasmValue a; if (!pop(a) || !push(WasmValue::make_f64(std::trunc(a.v.f64)))) return false; break; }
        case 0x9E: { WasmValue a; if (!pop(a) || !push(WasmValue::make_f64(wasm_nearest(a.v.f64)))) return false; break; }
        case 0x9F: { WasmValue a; if (!pop(a) || !push(WasmValue::make_f64(std::sqrt(a.v.f64)))) return false; break; }
        case 0xA0: { WasmValue b, a; if (!pop(b) || !pop(a) || !push(WasmValue::make_f64(a.v.f64 + b.v.f64))) return false; break; }
        case 0xA1: { WasmValue b, a; if (!pop(b) || !pop(a) || !push(WasmValue::make_f64(a.v.f64 - b.v.f64))) return false; break; }
        case 0xA2: { WasmValue b, a; if (!pop(b) || !pop(a) || !push(WasmValue::make_f64(a.v.f64 * b.v.f64))) return false; break; }
        case 0xA3: { WasmValue b, a; if (!pop(b) || !pop(a) || !push(WasmValue::make_f64(a.v.f64 / b.v.f64))) return false; break; }
        case 0xA4: { WasmValue b, a; if (!pop(b) || !pop(a) || !push(WasmValue::make_f64(std::isnan(a.v.f64) || std::isnan(b.v.f64) ? std::numeric_limits<double>::quiet_NaN() : std::fmin(a.v.f64, b.v.f64)))) return false; break; }
        case 0xA5: { WasmValue b, a; if (!pop(b) || !pop(a) || !push(WasmValue::make_f64(std::isnan(a.v.f64) || std::isnan(b.v.f64) ? std::numeric_limits<double>::quiet_NaN() : std::fmax(a.v.f64, b.v.f64)))) return false; break; }
        case 0xA6: { WasmValue b, a; if (!pop(b) || !pop(a) || !push(WasmValue::make_f64(std::copysign(a.v.f64, b.v.f64)))) return false; break; }
        // Conversions & reinterprets
        case 0xA7: { WasmValue a; if (!pop(a) || !push(WasmValue::make_i32(static_cast<int32_t>(a.v.i64)))) return false; break; }
        case 0xA8: { WasmValue a; if (!pop(a) || !push(WasmValue::make_i32(static_cast<int32_t>(std::trunc(a.v.f32))))) return false; break; }
        case 0xA9: { WasmValue a; if (!pop(a) || !push(WasmValue::make_i32(static_cast<int32_t>(static_cast<uint32_t>(std::trunc(a.v.f32)))))) return false; break; }
        case 0xAA: { WasmValue a; if (!pop(a) || !push(WasmValue::make_i32(static_cast<int32_t>(std::trunc(a.v.f64))))) return false; break; }
        case 0xAB: { WasmValue a; if (!pop(a) || !push(WasmValue::make_i32(static_cast<int32_t>(static_cast<uint32_t>(std::trunc(a.v.f64)))))) return false; break; }
        case 0xAC: { WasmValue a; if (!pop(a) || !push(WasmValue::make_i64(static_cast<int64_t>(a.v.i32)))) return false; break; }
        case 0xAD: { WasmValue a; if (!pop(a) || !push(WasmValue::make_i64(static_cast<int64_t>(static_cast<uint32_t>(a.v.i32))))) return false; break; }
        case 0xAE: { WasmValue a; if (!pop(a) || !push(WasmValue::make_i64(static_cast<int64_t>(std::trunc(a.v.f32))))) return false; break; }
        case 0xAF: { WasmValue a; if (!pop(a) || !push(WasmValue::make_i64(static_cast<int64_t>(static_cast<uint64_t>(std::trunc(a.v.f32)))))) return false; break; }
        case 0xB0: { WasmValue a; if (!pop(a) || !push(WasmValue::make_i64(static_cast<int64_t>(std::trunc(a.v.f64))))) return false; break; }
        case 0xB1: { WasmValue a; if (!pop(a) || !push(WasmValue::make_i64(static_cast<int64_t>(static_cast<uint64_t>(std::trunc(a.v.f64)))))) return false; break; }
        case 0xB2: { WasmValue a; if (!pop(a) || !push(WasmValue::make_f32(static_cast<float>(a.v.i32)))) return false; break; }
        case 0xB3: { WasmValue a; if (!pop(a) || !push(WasmValue::make_f32(static_cast<float>(static_cast<uint32_t>(a.v.i32))))) return false; break; }
        case 0xB4: { WasmValue a; if (!pop(a) || !push(WasmValue::make_f32(static_cast<float>(a.v.i64)))) return false; break; }
        case 0xB5: { WasmValue a; if (!pop(a) || !push(WasmValue::make_f32(static_cast<float>(static_cast<uint64_t>(a.v.i64))))) return false; break; }
        case 0xB6: { WasmValue a; if (!pop(a) || !push(WasmValue::make_f32(static_cast<float>(a.v.f64)))) return false; break; }
        case 0xB7: { WasmValue a; if (!pop(a) || !push(WasmValue::make_f64(static_cast<double>(a.v.i32)))) return false; break; }
        case 0xB8: { WasmValue a; if (!pop(a) || !push(WasmValue::make_f64(static_cast<double>(static_cast<uint32_t>(a.v.i32))))) return false; break; }
        case 0xB9: { WasmValue a; if (!pop(a) || !push(WasmValue::make_f64(static_cast<double>(a.v.i64)))) return false; break; }
        case 0xBA: { WasmValue a; if (!pop(a) || !push(WasmValue::make_f64(static_cast<double>(static_cast<uint64_t>(a.v.i64))))) return false; break; }
        case 0xBB: { WasmValue a; if (!pop(a) || !push(WasmValue::make_f64(static_cast<double>(a.v.f32)))) return false; break; }
        case 0xBC: { WasmValue a; int32_t x = 0; if (!pop(a)) return false; std::memcpy(&x, &a.v.f32, 4); if (!push(WasmValue::make_i32(x))) return false; break; }
        case 0xBD: { WasmValue a; int64_t x = 0; if (!pop(a)) return false; std::memcpy(&x, &a.v.f64, 8); if (!push(WasmValue::make_i64(x))) return false; break; }
        case 0xBE: { WasmValue a; float x = 0; if (!pop(a)) return false; std::memcpy(&x, &a.v.i32, 4); if (!push(WasmValue::make_f32(x))) return false; break; }
        case 0xBF: { WasmValue a; double x = 0; if (!pop(a)) return false; std::memcpy(&x, &a.v.i64, 8); if (!push(WasmValue::make_f64(x))) return false; break; }
        // Sign-extension ops
        case 0xC0: { WasmValue a; if (!pop(a) || !push(WasmValue::make_i32(static_cast<int8_t>(a.v.i32)))) return false; break; }
        case 0xC1: { WasmValue a; if (!pop(a) || !push(WasmValue::make_i32(static_cast<int16_t>(a.v.i32)))) return false; break; }
        case 0xC2: { WasmValue a; if (!pop(a) || !push(WasmValue::make_i64(static_cast<int8_t>(a.v.i64)))) return false; break; }
        case 0xC3: { WasmValue a; if (!pop(a) || !push(WasmValue::make_i64(static_cast<int16_t>(a.v.i64)))) return false; break; }
        case 0xC4: { WasmValue a; if (!pop(a) || !push(WasmValue::make_i64(static_cast<int32_t>(a.v.i64)))) return false; break; }
        case 0xFC: {
          uint32_t sub = 0;
          if (!r.read_u32_leb(sub)) return false;
          auto trunc_sat_i32_s = [](double v) -> int32_t {
            if (std::isnan(v)) return 0;
            if (v >= 2147483647.0) return INT32_MAX;
            if (v <= -2147483648.0) return INT32_MIN;
            return static_cast<int32_t>(std::trunc(v));
          };
          auto trunc_sat_i32_u = [](double v) -> int32_t {
            if (std::isnan(v) || v <= 0.0) return 0;
            if (v >= 4294967295.0) return static_cast<int32_t>(UINT32_MAX);
            return static_cast<int32_t>(static_cast<uint32_t>(std::trunc(v)));
          };
          auto trunc_sat_i64_s = [](double v) -> int64_t {
            if (std::isnan(v)) return 0;
            if (v >= 9223372036854775808.0) return INT64_MAX;
            if (v <= -9223372036854775808.0) return INT64_MIN;
            return static_cast<int64_t>(std::trunc(v));
          };
          auto trunc_sat_i64_u = [](double v) -> int64_t {
            if (std::isnan(v) || v <= 0.0) return 0;
            if (v >= 18446744073709551616.0) return static_cast<int64_t>(UINT64_MAX);
            return static_cast<int64_t>(static_cast<uint64_t>(std::trunc(v)));
          };
          switch (sub) {
            case 0x00: { WasmValue a; if (!pop(a) || !push(WasmValue::make_i32(trunc_sat_i32_s(a.v.f32)))) return false; break; }
            case 0x01: { WasmValue a; if (!pop(a) || !push(WasmValue::make_i32(trunc_sat_i32_u(a.v.f32)))) return false; break; }
            case 0x02: { WasmValue a; if (!pop(a) || !push(WasmValue::make_i32(trunc_sat_i32_s(a.v.f64)))) return false; break; }
            case 0x03: { WasmValue a; if (!pop(a) || !push(WasmValue::make_i32(trunc_sat_i32_u(a.v.f64)))) return false; break; }
            case 0x04: { WasmValue a; if (!pop(a) || !push(WasmValue::make_i64(trunc_sat_i64_s(a.v.f32)))) return false; break; }
            case 0x05: { WasmValue a; if (!pop(a) || !push(WasmValue::make_i64(trunc_sat_i64_u(a.v.f32)))) return false; break; }
            case 0x06: { WasmValue a; if (!pop(a) || !push(WasmValue::make_i64(trunc_sat_i64_s(a.v.f64)))) return false; break; }
            case 0x07: { WasmValue a; if (!pop(a) || !push(WasmValue::make_i64(trunc_sat_i64_u(a.v.f64)))) return false; break; }
            case 0x0A: {  // memory.copy
              uint8_t m1 = 0, m2 = 0;
              if (!r.read_u8(m1) || !r.read_u8(m2) || m1 != 0 || m2 != 0) return false;
              WasmValue n, src, dst;
              if (!pop(n) || !pop(src) || !pop(dst)) return false;
              uint64_t dn = static_cast<uint32_t>(n.v.i32);
              uint64_t dsrc = static_cast<uint32_t>(src.v.i32);
              uint64_t ddst = static_cast<uint32_t>(dst.v.i32);
              auto& mb = mem();
              if (dsrc + dn > mb.size() || ddst + dn > mb.size()) {
                if (err) *err = "wasm memory.copy out of bounds";
                return false;
              }
              if (dn > 0) std::memmove(mb.data() + ddst, mb.data() + dsrc, static_cast<size_t>(dn));
              break;
            }
            case 0x0B: {  // memory.fill
              uint8_t m = 0;
              if (!r.read_u8(m) || m != 0) return false;
              WasmValue n, val, dst;
              if (!pop(n) || !pop(val) || !pop(dst)) return false;
              uint64_t dn = static_cast<uint32_t>(n.v.i32);
              uint64_t ddst = static_cast<uint32_t>(dst.v.i32);
              auto& mb = mem();
              if (ddst + dn > mb.size()) {
                if (err) *err = "wasm memory.fill out of bounds";
                return false;
              }
              if (dn > 0) std::memset(mb.data() + ddst, static_cast<uint8_t>(val.v.i32 & 0xFF), static_cast<size_t>(dn));
              break;
            }
            default:
              if (err) *err = "wasm unsupported 0xFC sub-opcode: " + std::to_string(sub);
              return false;
          }
          break;
        }
        case 0xFD: {  // 128-bit SIMD
          uint32_t sub = 0;
          if (!r.read_u32_leb(sub)) return false;
          auto get_lane = []<typename T>(const std::array<uint8_t, 16>& b, size_t idx) -> T {
            T v{};
            std::memcpy(&v, b.data() + idx * sizeof(T), sizeof(T));
            return v;
          };
          auto set_lane = []<typename T>(std::array<uint8_t, 16>& b, size_t idx, T v) {
            std::memcpy(b.data() + idx * sizeof(T), &v, sizeof(T));
          };
          switch (sub) {
            case 0: {  // v128.load
              size_t a;
              if (!read_memarg(a, 16)) return false;
              std::array<uint8_t, 16> v{};
              std::memcpy(v.data(), mem().data() + a, 16);
              if (!push(WasmValue::make_v128(v))) return false;
              break;
            }
            case 1: case 2: case 3: case 4: case 5: case 6: {  // load8x8..32x2
              size_t a;
              if (!read_memarg(a, 8)) return false;
              std::array<uint8_t, 16> v{};
              const uint8_t* p = mem().data() + a;
              if (sub == 1) for (int i = 0; i < 8; ++i) set_lane.template operator()<int16_t>(v, i, static_cast<int8_t>(p[i]));
              else if (sub == 2) for (int i = 0; i < 8; ++i) set_lane.template operator()<uint16_t>(v, i, p[i]);
              else if (sub == 3) for (int i = 0; i < 4; ++i) { int16_t t; std::memcpy(&t, p + i * 2, 2); set_lane.template operator()<int32_t>(v, i, t); }
              else if (sub == 4) for (int i = 0; i < 4; ++i) { uint16_t t; std::memcpy(&t, p + i * 2, 2); set_lane.template operator()<uint32_t>(v, i, t); }
              else if (sub == 5) for (int i = 0; i < 2; ++i) { int32_t t; std::memcpy(&t, p + i * 4, 4); set_lane.template operator()<int64_t>(v, i, t); }
              else for (int i = 0; i < 2; ++i) { uint32_t t; std::memcpy(&t, p + i * 4, 4); set_lane.template operator()<uint64_t>(v, i, t); }
              if (!push(WasmValue::make_v128(v))) return false;
              break;
            }
            case 7: case 8: case 9: case 10: {  // splat loads
              size_t width = (sub == 7) ? 1u : (sub == 8 ? 2u : (sub == 9 ? 4u : 8u));
              size_t a;
              if (!read_memarg(a, width)) return false;
              std::array<uint8_t, 16> v{};
              for (size_t i = 0; i < 16; i += width) std::memcpy(v.data() + i, mem().data() + a, width);
              if (!push(WasmValue::make_v128(v))) return false;
              break;
            }
            case 11: {  // v128.store
              WasmValue val;
              size_t a;
              if (!pop(val) || !read_memarg(a, 16)) return false;
              std::memcpy(mem().data() + a, val.v128.data(), 16);
              break;
            }
            case 12: {  // v128.const
              const uint8_t* imm = nullptr;
              if (!r.read_bytes(imm, 16)) return false;
              std::array<uint8_t, 16> v{};
              std::memcpy(v.data(), imm, 16);
              if (!push(WasmValue::make_v128(v))) return false;
              break;
            }
            case 13: {  // i8x16.shuffle
              const uint8_t* lanes = nullptr;
              if (!r.read_bytes(lanes, 16)) return false;
              WasmValue b, a;
              if (!pop(b) || !pop(a)) return false;
              std::array<uint8_t, 16> v{};
              for (size_t i = 0; i < 16; ++i) v[i] = (lanes[i] < 16) ? a.v128[lanes[i]] : ((lanes[i] < 32) ? b.v128[lanes[i] - 16] : 0);
              if (!push(WasmValue::make_v128(v))) return false;
              break;
            }
            case 14: {  // i8x16.swizzle
              WasmValue s, a;
              if (!pop(s) || !pop(a)) return false;
              std::array<uint8_t, 16> v{};
              for (size_t i = 0; i < 16; ++i) v[i] = (s.v128[i] < 16) ? a.v128[s.v128[i]] : 0;
              if (!push(WasmValue::make_v128(v))) return false;
              break;
            }
            case 15: { WasmValue a; if (!pop(a)) return false; std::array<uint8_t, 16> v; v.fill(static_cast<uint8_t>(a.v.i32)); if (!push(WasmValue::make_v128(v))) return false; break; }
            case 16: { WasmValue a; if (!pop(a)) return false; std::array<uint8_t, 16> v; for (int i = 0; i < 8; ++i) set_lane.template operator()<uint16_t>(v, i, static_cast<uint16_t>(a.v.i32)); if (!push(WasmValue::make_v128(v))) return false; break; }
            case 17: { WasmValue a; if (!pop(a)) return false; std::array<uint8_t, 16> v; for (int i = 0; i < 4; ++i) set_lane.template operator()<int32_t>(v, i, a.v.i32); if (!push(WasmValue::make_v128(v))) return false; break; }
            case 18: { WasmValue a; if (!pop(a)) return false; std::array<uint8_t, 16> v; for (int i = 0; i < 2; ++i) set_lane.template operator()<int64_t>(v, i, a.v.i64); if (!push(WasmValue::make_v128(v))) return false; break; }
            case 19: { WasmValue a; if (!pop(a)) return false; std::array<uint8_t, 16> v; for (int i = 0; i < 4; ++i) set_lane.template operator()<float>(v, i, a.v.f32); if (!push(WasmValue::make_v128(v))) return false; break; }
            case 20: { WasmValue a; if (!pop(a)) return false; std::array<uint8_t, 16> v; for (int i = 0; i < 2; ++i) set_lane.template operator()<double>(v, i, a.v.f64); if (!push(WasmValue::make_v128(v))) return false; break; }
            // extract_lane / replace_lane (21..34)
            case 21: { uint8_t l = 0; WasmValue a; if (!r.read_u8(l) || !pop(a) || l >= 16 || !push(WasmValue::make_i32(static_cast<int8_t>(a.v128[l])))) return false; break; }
            case 22: { uint8_t l = 0; WasmValue a; if (!r.read_u8(l) || !pop(a) || l >= 16 || !push(WasmValue::make_i32(a.v128[l]))) return false; break; }
            case 23: { uint8_t l = 0; WasmValue x, a; if (!r.read_u8(l) || !pop(x) || !pop(a) || l >= 16) return false; a.v128[l] = static_cast<uint8_t>(x.v.i32); if (!push(a)) return false; break; }
            case 24: { uint8_t l = 0; WasmValue a; if (!r.read_u8(l) || !pop(a) || l >= 8 || !push(WasmValue::make_i32(get_lane.template operator()<int16_t>(a.v128, l)))) return false; break; }
            case 25: { uint8_t l = 0; WasmValue a; if (!r.read_u8(l) || !pop(a) || l >= 8 || !push(WasmValue::make_i32(get_lane.template operator()<uint16_t>(a.v128, l)))) return false; break; }
            case 26: { uint8_t l = 0; WasmValue x, a; if (!r.read_u8(l) || !pop(x) || !pop(a) || l >= 8) return false; set_lane.template operator()<uint16_t>(a.v128, l, static_cast<uint16_t>(x.v.i32)); if (!push(a)) return false; break; }
            case 27: { uint8_t l = 0; WasmValue a; if (!r.read_u8(l) || !pop(a) || l >= 4 || !push(WasmValue::make_i32(get_lane.template operator()<int32_t>(a.v128, l)))) return false; break; }
            case 28: { uint8_t l = 0; WasmValue x, a; if (!r.read_u8(l) || !pop(x) || !pop(a) || l >= 4) return false; set_lane.template operator()<int32_t>(a.v128, l, x.v.i32); if (!push(a)) return false; break; }
            case 29: { uint8_t l = 0; WasmValue a; if (!r.read_u8(l) || !pop(a) || l >= 2 || !push(WasmValue::make_i64(get_lane.template operator()<int64_t>(a.v128, l)))) return false; break; }
            case 30: { uint8_t l = 0; WasmValue x, a; if (!r.read_u8(l) || !pop(x) || !pop(a) || l >= 2) return false; set_lane.template operator()<int64_t>(a.v128, l, x.v.i64); if (!push(a)) return false; break; }
            case 31: { uint8_t l = 0; WasmValue a; if (!r.read_u8(l) || !pop(a) || l >= 4 || !push(WasmValue::make_f32(get_lane.template operator()<float>(a.v128, l)))) return false; break; }
            case 32: { uint8_t l = 0; WasmValue x, a; if (!r.read_u8(l) || !pop(x) || !pop(a) || l >= 4) return false; set_lane.template operator()<float>(a.v128, l, x.v.f32); if (!push(a)) return false; break; }
            case 33: { uint8_t l = 0; WasmValue a; if (!r.read_u8(l) || !pop(a) || l >= 2 || !push(WasmValue::make_f64(get_lane.template operator()<double>(a.v128, l)))) return false; break; }
            case 34: { uint8_t l = 0; WasmValue x, a; if (!r.read_u8(l) || !pop(x) || !pop(a) || l >= 2) return false; set_lane.template operator()<double>(a.v128, l, x.v.f64); if (!push(a)) return false; break; }
            // Bitwise & boolean (77..83)
            case 77: { WasmValue a; if (!pop(a)) return false; for (auto& x : a.v128) x = ~x; if (!push(a)) return false; break; }
            case 78: { WasmValue b, a; if (!pop(b) || !pop(a)) return false; for (size_t i = 0; i < 16; ++i) a.v128[i] &= b.v128[i]; if (!push(a)) return false; break; }
            case 79: { WasmValue b, a; if (!pop(b) || !pop(a)) return false; for (size_t i = 0; i < 16; ++i) a.v128[i] &= ~b.v128[i]; if (!push(a)) return false; break; }
            case 80: { WasmValue b, a; if (!pop(b) || !pop(a)) return false; for (size_t i = 0; i < 16; ++i) a.v128[i] |= b.v128[i]; if (!push(a)) return false; break; }
            case 81: { WasmValue b, a; if (!pop(b) || !pop(a)) return false; for (size_t i = 0; i < 16; ++i) a.v128[i] ^= b.v128[i]; if (!push(a)) return false; break; }
            case 82: { WasmValue c, b, a; if (!pop(c) || !pop(b) || !pop(a)) return false; for (size_t i = 0; i < 16; ++i) a.v128[i] = (a.v128[i] & c.v128[i]) | (b.v128[i] & ~c.v128[i]); if (!push(a)) return false; break; }
            case 83: { WasmValue a; if (!pop(a)) return false; int32_t any = 0; for (auto x : a.v128) if (x) { any = 1; break; } if (!push(WasmValue::make_i32(any))) return false; break; }
            // all_true / bitmask
            case 99: { WasmValue a; if (!pop(a)) return false; int32_t ok = 1; for (int i = 0; i < 16; ++i) if (!a.v128[i]) ok = 0; if (!push(WasmValue::make_i32(ok))) return false; break; }
            case 100: { WasmValue a; if (!pop(a)) return false; int32_t m = 0; for (int i = 0; i < 16; ++i) if (a.v128[i] & 0x80) m |= (1 << i); if (!push(WasmValue::make_i32(m))) return false; break; }
            case 131: { WasmValue a; if (!pop(a)) return false; int32_t ok = 1; for (int i = 0; i < 8; ++i) if (!get_lane.template operator()<uint16_t>(a.v128, i)) ok = 0; if (!push(WasmValue::make_i32(ok))) return false; break; }
            case 132: { WasmValue a; if (!pop(a)) return false; int32_t m = 0; for (int i = 0; i < 8; ++i) if (get_lane.template operator()<int16_t>(a.v128, i) < 0) m |= (1 << i); if (!push(WasmValue::make_i32(m))) return false; break; }
            case 163: { WasmValue a; if (!pop(a)) return false; int32_t ok = 1; for (int i = 0; i < 4; ++i) if (!get_lane.template operator()<uint32_t>(a.v128, i)) ok = 0; if (!push(WasmValue::make_i32(ok))) return false; break; }
            case 164: { WasmValue a; if (!pop(a)) return false; int32_t m = 0; for (int i = 0; i < 4; ++i) if (get_lane.template operator()<int32_t>(a.v128, i) < 0) m |= (1 << i); if (!push(WasmValue::make_i32(m))) return false; break; }
            case 195: { WasmValue a; if (!pop(a)) return false; int32_t ok = 1; for (int i = 0; i < 2; ++i) if (!get_lane.template operator()<uint64_t>(a.v128, i)) ok = 0; if (!push(WasmValue::make_i32(ok))) return false; break; }
            case 196: { WasmValue a; if (!pop(a)) return false; int32_t m = 0; for (int i = 0; i < 2; ++i) if (get_lane.template operator()<int64_t>(a.v128, i) < 0) m |= (1 << i); if (!push(WasmValue::make_i32(m))) return false; break; }
            // Integer lane ops (i8x16, i16x8, i32x4, i64x2)
            case 97: { WasmValue a; if (!pop(a)) return false; for (int i = 0; i < 16; ++i) a.v128[i] = static_cast<uint8_t>(-static_cast<int8_t>(a.v128[i])); if (!push(a)) return false; break; }
            case 110: { WasmValue b, a; if (!pop(b) || !pop(a)) return false; for (int i = 0; i < 16; ++i) a.v128[i] = static_cast<uint8_t>(a.v128[i] + b.v128[i]); if (!push(a)) return false; break; }
            case 113: { WasmValue b, a; if (!pop(b) || !pop(a)) return false; for (int i = 0; i < 16; ++i) a.v128[i] = static_cast<uint8_t>(a.v128[i] - b.v128[i]); if (!push(a)) return false; break; }
            case 129: { WasmValue a; if (!pop(a)) return false; for (int i = 0; i < 8; ++i) set_lane.template operator()<uint16_t>(a.v128, i, static_cast<uint16_t>(-get_lane.template operator()<int16_t>(a.v128, i))); if (!push(a)) return false; break; }
            case 142: { WasmValue b, a; if (!pop(b) || !pop(a)) return false; for (int i = 0; i < 8; ++i) set_lane.template operator()<uint16_t>(a.v128, i, static_cast<uint16_t>(get_lane.template operator()<uint16_t>(a.v128, i) + get_lane.template operator()<uint16_t>(b.v128, i))); if (!push(a)) return false; break; }
            case 145: { WasmValue b, a; if (!pop(b) || !pop(a)) return false; for (int i = 0; i < 8; ++i) set_lane.template operator()<uint16_t>(a.v128, i, static_cast<uint16_t>(get_lane.template operator()<uint16_t>(a.v128, i) - get_lane.template operator()<uint16_t>(b.v128, i))); if (!push(a)) return false; break; }
            case 149: { WasmValue b, a; if (!pop(b) || !pop(a)) return false; for (int i = 0; i < 8; ++i) set_lane.template operator()<uint16_t>(a.v128, i, static_cast<uint16_t>(get_lane.template operator()<uint16_t>(a.v128, i) * get_lane.template operator()<uint16_t>(b.v128, i))); if (!push(a)) return false; break; }
            case 161: { WasmValue a; if (!pop(a)) return false; for (int i = 0; i < 4; ++i) set_lane.template operator()<uint32_t>(a.v128, i, 0u - get_lane.template operator()<uint32_t>(a.v128, i)); if (!push(a)) return false; break; }
            case 171: { WasmValue s, a; if (!pop(s) || !pop(a)) return false; int sh = s.v.i32 & 31; for (int i = 0; i < 4; ++i) set_lane.template operator()<uint32_t>(a.v128, i, get_lane.template operator()<uint32_t>(a.v128, i) << sh); if (!push(a)) return false; break; }
            case 172: { WasmValue s, a; if (!pop(s) || !pop(a)) return false; int sh = s.v.i32 & 31; for (int i = 0; i < 4; ++i) set_lane.template operator()<int32_t>(a.v128, i, get_lane.template operator()<int32_t>(a.v128, i) >> sh); if (!push(a)) return false; break; }
            case 173: { WasmValue s, a; if (!pop(s) || !pop(a)) return false; int sh = s.v.i32 & 31; for (int i = 0; i < 4; ++i) set_lane.template operator()<uint32_t>(a.v128, i, get_lane.template operator()<uint32_t>(a.v128, i) >> sh); if (!push(a)) return false; break; }
            case 174: { WasmValue b, a; if (!pop(b) || !pop(a)) return false; for (int i = 0; i < 4; ++i) set_lane.template operator()<uint32_t>(a.v128, i, get_lane.template operator()<uint32_t>(a.v128, i) + get_lane.template operator()<uint32_t>(b.v128, i)); if (!push(a)) return false; break; }
            case 177: { WasmValue b, a; if (!pop(b) || !pop(a)) return false; for (int i = 0; i < 4; ++i) set_lane.template operator()<uint32_t>(a.v128, i, get_lane.template operator()<uint32_t>(a.v128, i) - get_lane.template operator()<uint32_t>(b.v128, i)); if (!push(a)) return false; break; }
            case 181: { WasmValue b, a; if (!pop(b) || !pop(a)) return false; for (int i = 0; i < 4; ++i) set_lane.template operator()<uint32_t>(a.v128, i, get_lane.template operator()<uint32_t>(a.v128, i) * get_lane.template operator()<uint32_t>(b.v128, i)); if (!push(a)) return false; break; }
            case 182: { WasmValue b, a; if (!pop(b) || !pop(a)) return false; for (int i = 0; i < 4; ++i) set_lane.template operator()<int32_t>(a.v128, i, std::min(get_lane.template operator()<int32_t>(a.v128, i), get_lane.template operator()<int32_t>(b.v128, i))); if (!push(a)) return false; break; }
            case 184: { WasmValue b, a; if (!pop(b) || !pop(a)) return false; for (int i = 0; i < 4; ++i) set_lane.template operator()<int32_t>(a.v128, i, std::max(get_lane.template operator()<int32_t>(a.v128, i), get_lane.template operator()<int32_t>(b.v128, i))); if (!push(a)) return false; break; }
            case 206: { WasmValue b, a; if (!pop(b) || !pop(a)) return false; for (int i = 0; i < 2; ++i) set_lane.template operator()<uint64_t>(a.v128, i, get_lane.template operator()<uint64_t>(a.v128, i) + get_lane.template operator()<uint64_t>(b.v128, i)); if (!push(a)) return false; break; }
            case 209: { WasmValue b, a; if (!pop(b) || !pop(a)) return false; for (int i = 0; i < 2; ++i) set_lane.template operator()<uint64_t>(a.v128, i, get_lane.template operator()<uint64_t>(a.v128, i) - get_lane.template operator()<uint64_t>(b.v128, i)); if (!push(a)) return false; break; }
            case 213: { WasmValue b, a; if (!pop(b) || !pop(a)) return false; for (int i = 0; i < 2; ++i) set_lane.template operator()<uint64_t>(a.v128, i, get_lane.template operator()<uint64_t>(a.v128, i) * get_lane.template operator()<uint64_t>(b.v128, i)); if (!push(a)) return false; break; }
            // Integer comparisons (eq/ne/lt_s/gt_s for i8x16, i32x4)
            case 35: { WasmValue b, a; if (!pop(b) || !pop(a)) return false; for (int i = 0; i < 16; ++i) a.v128[i] = (a.v128[i] == b.v128[i]) ? 0xFF : 0; if (!push(a)) return false; break; }
            case 36: { WasmValue b, a; if (!pop(b) || !pop(a)) return false; for (int i = 0; i < 16; ++i) a.v128[i] = (a.v128[i] != b.v128[i]) ? 0xFF : 0; if (!push(a)) return false; break; }
            case 55: { WasmValue b, a; if (!pop(b) || !pop(a)) return false; for (int i = 0; i < 4; ++i) set_lane.template operator()<uint32_t>(a.v128, i, get_lane.template operator()<int32_t>(a.v128, i) == get_lane.template operator()<int32_t>(b.v128, i) ? 0xFFFFFFFFu : 0u); if (!push(a)) return false; break; }
            case 56: { WasmValue b, a; if (!pop(b) || !pop(a)) return false; for (int i = 0; i < 4; ++i) set_lane.template operator()<uint32_t>(a.v128, i, get_lane.template operator()<int32_t>(a.v128, i) != get_lane.template operator()<int32_t>(b.v128, i) ? 0xFFFFFFFFu : 0u); if (!push(a)) return false; break; }
            case 57: { WasmValue b, a; if (!pop(b) || !pop(a)) return false; for (int i = 0; i < 4; ++i) set_lane.template operator()<uint32_t>(a.v128, i, get_lane.template operator()<int32_t>(a.v128, i) < get_lane.template operator()<int32_t>(b.v128, i) ? 0xFFFFFFFFu : 0u); if (!push(a)) return false; break; }
            case 59: { WasmValue b, a; if (!pop(b) || !pop(a)) return false; for (int i = 0; i < 4; ++i) set_lane.template operator()<uint32_t>(a.v128, i, get_lane.template operator()<int32_t>(a.v128, i) > get_lane.template operator()<int32_t>(b.v128, i) ? 0xFFFFFFFFu : 0u); if (!push(a)) return false; break; }
            // f32x4 ops
            case 65: { WasmValue b, a; if (!pop(b) || !pop(a)) return false; for (int i = 0; i < 4; ++i) set_lane.template operator()<uint32_t>(a.v128, i, get_lane.template operator()<float>(a.v128, i) == get_lane.template operator()<float>(b.v128, i) ? 0xFFFFFFFFu : 0u); if (!push(a)) return false; break; }
            case 67: { WasmValue b, a; if (!pop(b) || !pop(a)) return false; for (int i = 0; i < 4; ++i) set_lane.template operator()<uint32_t>(a.v128, i, get_lane.template operator()<float>(a.v128, i) < get_lane.template operator()<float>(b.v128, i) ? 0xFFFFFFFFu : 0u); if (!push(a)) return false; break; }
            case 68: { WasmValue b, a; if (!pop(b) || !pop(a)) return false; for (int i = 0; i < 4; ++i) set_lane.template operator()<uint32_t>(a.v128, i, get_lane.template operator()<float>(a.v128, i) > get_lane.template operator()<float>(b.v128, i) ? 0xFFFFFFFFu : 0u); if (!push(a)) return false; break; }
            case 224: { WasmValue a; if (!pop(a)) return false; for (int i = 0; i < 4; ++i) set_lane.template operator()<float>(a.v128, i, std::fabs(get_lane.template operator()<float>(a.v128, i))); if (!push(a)) return false; break; }
            case 225: { WasmValue a; if (!pop(a)) return false; for (int i = 0; i < 4; ++i) set_lane.template operator()<float>(a.v128, i, -get_lane.template operator()<float>(a.v128, i)); if (!push(a)) return false; break; }
            case 227: { WasmValue a; if (!pop(a)) return false; for (int i = 0; i < 4; ++i) set_lane.template operator()<float>(a.v128, i, std::sqrt(get_lane.template operator()<float>(a.v128, i))); if (!push(a)) return false; break; }
            case 228: { WasmValue b, a; if (!pop(b) || !pop(a)) return false; for (int i = 0; i < 4; ++i) set_lane.template operator()<float>(a.v128, i, get_lane.template operator()<float>(a.v128, i) + get_lane.template operator()<float>(b.v128, i)); if (!push(a)) return false; break; }
            case 229: { WasmValue b, a; if (!pop(b) || !pop(a)) return false; for (int i = 0; i < 4; ++i) set_lane.template operator()<float>(a.v128, i, get_lane.template operator()<float>(a.v128, i) - get_lane.template operator()<float>(b.v128, i)); if (!push(a)) return false; break; }
            case 230: { WasmValue b, a; if (!pop(b) || !pop(a)) return false; for (int i = 0; i < 4; ++i) set_lane.template operator()<float>(a.v128, i, get_lane.template operator()<float>(a.v128, i) * get_lane.template operator()<float>(b.v128, i)); if (!push(a)) return false; break; }
            case 231: { WasmValue b, a; if (!pop(b) || !pop(a)) return false; for (int i = 0; i < 4; ++i) set_lane.template operator()<float>(a.v128, i, get_lane.template operator()<float>(a.v128, i) / get_lane.template operator()<float>(b.v128, i)); if (!push(a)) return false; break; }
            case 232: { WasmValue b, a; if (!pop(b) || !pop(a)) return false; for (int i = 0; i < 4; ++i) set_lane.template operator()<float>(a.v128, i, std::fmin(get_lane.template operator()<float>(a.v128, i), get_lane.template operator()<float>(b.v128, i))); if (!push(a)) return false; break; }
            case 233: { WasmValue b, a; if (!pop(b) || !pop(a)) return false; for (int i = 0; i < 4; ++i) set_lane.template operator()<float>(a.v128, i, std::fmax(get_lane.template operator()<float>(a.v128, i), get_lane.template operator()<float>(b.v128, i))); if (!push(a)) return false; break; }
            // f64x2 ops
            case 236: { WasmValue a; if (!pop(a)) return false; for (int i = 0; i < 2; ++i) set_lane.template operator()<double>(a.v128, i, std::fabs(get_lane.template operator()<double>(a.v128, i))); if (!push(a)) return false; break; }
            case 237: { WasmValue a; if (!pop(a)) return false; for (int i = 0; i < 2; ++i) set_lane.template operator()<double>(a.v128, i, -get_lane.template operator()<double>(a.v128, i)); if (!push(a)) return false; break; }
            case 239: { WasmValue a; if (!pop(a)) return false; for (int i = 0; i < 2; ++i) set_lane.template operator()<double>(a.v128, i, std::sqrt(get_lane.template operator()<double>(a.v128, i))); if (!push(a)) return false; break; }
            case 240: { WasmValue b, a; if (!pop(b) || !pop(a)) return false; for (int i = 0; i < 2; ++i) set_lane.template operator()<double>(a.v128, i, get_lane.template operator()<double>(a.v128, i) + get_lane.template operator()<double>(b.v128, i)); if (!push(a)) return false; break; }
            case 241: { WasmValue b, a; if (!pop(b) || !pop(a)) return false; for (int i = 0; i < 2; ++i) set_lane.template operator()<double>(a.v128, i, get_lane.template operator()<double>(a.v128, i) - get_lane.template operator()<double>(b.v128, i)); if (!push(a)) return false; break; }
            case 242: { WasmValue b, a; if (!pop(b) || !pop(a)) return false; for (int i = 0; i < 2; ++i) set_lane.template operator()<double>(a.v128, i, get_lane.template operator()<double>(a.v128, i) * get_lane.template operator()<double>(b.v128, i)); if (!push(a)) return false; break; }
            case 243: { WasmValue b, a; if (!pop(b) || !pop(a)) return false; for (int i = 0; i < 2; ++i) set_lane.template operator()<double>(a.v128, i, get_lane.template operator()<double>(a.v128, i) / get_lane.template operator()<double>(b.v128, i)); if (!push(a)) return false; break; }
            case 244: { WasmValue b, a; if (!pop(b) || !pop(a)) return false; for (int i = 0; i < 2; ++i) set_lane.template operator()<double>(a.v128, i, std::fmin(get_lane.template operator()<double>(a.v128, i), get_lane.template operator()<double>(b.v128, i))); if (!push(a)) return false; break; }
            case 245: { WasmValue b, a; if (!pop(b) || !pop(a)) return false; for (int i = 0; i < 2; ++i) set_lane.template operator()<double>(a.v128, i, std::fmax(get_lane.template operator()<double>(a.v128, i), get_lane.template operator()<double>(b.v128, i))); if (!push(a)) return false; break; }
            default:
              if (err) *err = "wasm unsupported 0xFD SIMD sub-opcode: " + std::to_string(sub);
              return false;
          }
          break;
        }
        default:
          if (err) *err = "wasm unsupported opcode: " + std::to_string(op);
          return false;
      }
    }

    results.clear();
    if (vstk.size() < ft.results.size()) {
      if (err) *err = "wasm missing return value";
      return false;
    }
    size_t start = vstk.size() - ft.results.size();
    for (size_t i = 0; i < ft.results.size(); ++i) {
      results.push_back(vstk[start + i]);
    }
    return true;
  }
};

WasmInstance::WasmInstance(std::unique_ptr<Impl> impl) : impl_(std::move(impl)) {}
WasmInstance::~WasmInstance() = default;

bool WasmInstance::validate(const uint8_t* data, size_t len, std::string* err) {
  ParsedModule mod;
  return parse_module(data, len, mod, nullptr, nullptr, err);
}

std::unique_ptr<WasmInstance> WasmInstance::instantiate(
    const uint8_t* bytes,
    size_t len,
    const std::unordered_map<std::string, WasmHostFunc>& host_funcs,
    const std::unordered_map<std::string, WasmValue>& host_globals,
    std::vector<uint8_t>* external_memory,
    std::string* err) {
  auto impl = std::make_unique<Impl>();
  if (!parse_module(bytes, len, impl->mod, &host_funcs, &host_globals, err)) {
    return nullptr;
  }
  if (external_memory) {
    impl->mem_ptr = external_memory;
    size_t min_b = static_cast<size_t>(impl->mod.mem_min_pages) * kPageBytes;
    if (impl->mem_ptr->size() < min_b && min_b <= kMaxMemoryBytes) {
      impl->mem_ptr->resize(min_b, 0);
    }
  } else if (impl->mod.has_mem) {
    impl->owned_mem.resize(static_cast<size_t>(impl->mod.mem_min_pages) * kPageBytes, 0);
  }

  for (const auto& es : impl->mod.elems) {
    WasmValue off_v;
    if (!eval_const_expr(es.expr, es.expr_len, impl->mod.globals, off_v, err)) return nullptr;
    uint32_t off = static_cast<uint32_t>(off_v.v.i32);
    if (off + es.func_idxs.size() > impl->mod.table.size()) {
      if (err) *err = "wasm element segment out of bounds";
      return nullptr;
    }
    for (size_t i = 0; i < es.func_idxs.size(); ++i) {
      impl->mod.table[off + i] = es.func_idxs[i];
    }
  }

  auto& m = impl->mem();
  for (const auto& ds : impl->mod.datas) {
    WasmValue off_v;
    if (!eval_const_expr(ds.expr, ds.expr_len, impl->mod.globals, off_v, err)) return nullptr;
    uint64_t off = static_cast<uint32_t>(off_v.v.i32);
    if (off > m.size() || ds.data_len > m.size() - static_cast<size_t>(off)) {
      if (err) *err = "wasm data segment out of bounds";
      return nullptr;
    }
    if (ds.data_len > 0) {
      std::memcpy(m.data() + off, ds.data, ds.data_len);
    }
  }

  if (impl->mod.has_start) {
    std::vector<WasmValue> no_args, no_res;
    uint64_t fuel = kDefaultFuel;
    if (!impl->exec_func(impl->mod.start_func, no_args, no_res, err, fuel, 0)) {
      return nullptr;
    }
  }
  return std::unique_ptr<WasmInstance>(new WasmInstance(std::move(impl)));
}

bool WasmInstance::call(std::string_view export_name,
                        const std::vector<WasmValue>& args,
                        std::vector<WasmValue>& results,
                        std::string* err,
                        uint64_t fuel) {
  auto it = impl_->mod.export_map.find(std::string(export_name));
  if (it == impl_->mod.export_map.end() || it->second.kind != 0) {
    if (err) *err = "wasm exported function not found: " + std::string(export_name);
    return false;
  }
  return impl_->exec_func(it->second.index, args, results, err, fuel, 0);
}

std::vector<std::string> WasmInstance::exported_functions() const {
  std::vector<std::string> out;
  for (const auto& e : impl_->mod.exports) {
    if (e.kind == 0) out.push_back(e.name);
  }
  return out;
}

std::vector<WasmInstance::ExportInfo> WasmInstance::exports() const {
  return impl_->mod.exports;
}

bool WasmInstance::has_exported_memory(std::string* name_out) const {
  for (const auto& e : impl_->mod.exports) {
    if (e.kind == 2) {
      if (name_out) *name_out = e.name;
      return true;
    }
  }
  return false;
}

const std::vector<uint8_t>& WasmInstance::memory() const { return impl_->mem(); }
std::vector<uint8_t>& WasmInstance::memory() { return impl_->mem(); }

int32_t WasmInstance::grow_memory(uint32_t delta_pages) {
  auto& m = impl_->mem();
  uint32_t old_pages = static_cast<uint32_t>(m.size() / kPageBytes);
  if (delta_pages > impl_->mod.mem_max_pages || old_pages > impl_->mod.mem_max_pages - delta_pages) {
    return -1;
  }
  m.resize(static_cast<size_t>(old_pages + delta_pages) * kPageBytes, 0);
  return static_cast<int32_t>(old_pages);
}

bool WasmInstance::get_exported_func_type(std::string_view export_name, FuncType& out) const {
  auto it = impl_->mod.export_map.find(std::string(export_name));
  if (it == impl_->mod.export_map.end() || it->second.kind != 0) return false;
  if (it->second.index >= impl_->mod.funcs.size()) return false;
  out = impl_->mod.types[impl_->mod.funcs[it->second.index].type_idx];
  return true;
}

}  // namespace aib
