// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Rouyashiki <https://rouyashiki.org>

#ifndef YUKIIHOOK_SRC_ARCH_ARM32_HPP_
#define YUKIIHOOK_SRC_ARCH_ARM32_HPP_

#include <cstddef>
#include <cstdint>

#if defined(__GNUC__) || defined(__clang__)
#pragma GCC visibility push(hidden)
#endif

namespace yukiihook::arm32 {

inline constexpr size_t kMaxInsns = 16;
inline constexpr size_t kMaxCoveredBytes = 32;
inline constexpr size_t kMaxWholeFuncInsns = 64;
inline constexpr size_t kMaxWholeFuncBytes = 256;

enum class Error : uint8_t {
  None,
  InvalidInput,
  Unsupported,
  Overlap,
  Unreachable,
  Capacity,
  Mapping,
  Protect,
  PatchRejected,
  SymbolTooShort,
  InteriorBranch,
  ConcurrentUnsafe,
};

enum class Kind : uint8_t {
  Copy,
  ArmBranch,
  ArmCall,
  ArmBlxImm,
  ArmBxPc,
  ArmAdr,
  ArmLiteral,
  ArmVldrLit,
  ArmAluPc,
  ArmLdrRegPc,
  ThumbItGroup,
  ThumbItSingle,
  ThumbBranch16Cond,
  ThumbBranch16,
  ThumbCbz,
  ThumbBxPc,
  ThumbAdr16,
  ThumbLdrLit16,
  ThumbAddPc16,
  ThumbMovPc16,
  ThumbBranch32Cond,
  ThumbBranch32,
  ThumbBl32,
  ThumbBlx32,
  ThumbAdr32,
  ThumbLiteral32,
  ThumbPldPliLit32,
  ThumbVldrLit32,
  ThumbTb32,
};

struct Instruction {
  uint8_t offset = 0;
  uint8_t width = 0;
  Kind kind = Kind::Copy;
  uint32_t raw = 0;
  uint32_t raw_hi = 0;
  uint32_t target = 0;
  uint8_t access_width = 0;
  uint8_t it_cond = 0;
  uint8_t it_count = 0;
  uint8_t it_bytes[18] = {};
  uint8_t it_bytes_len = 0;
  Kind it_single_kind = Kind::Copy;
  bool it_split_tail = false;
  bool is_terminal = false;
};

struct Plan {
  Instruction instructions[kMaxInsns] = {};
  uint16_t offsets[kMaxInsns] = {};
  uint8_t lengths[kMaxInsns] = {};
  uint8_t count = 0;
  uint16_t code_size = 0;
  uint8_t covered_size = 0;
  uint8_t copied_size = 0;
  bool thumb = false;
  bool needs_continuation = true;
  bool requires_whole_func_exclusive = false;
  Error error = Error::None;
  uint32_t failing_offset = 0;
  uint32_t failing_bits = 0;
};

enum class StubKind : uint32_t {
  None = 0,
  Plt = 1,
  DirectBranch = 2,
  LiteralJump = 3,
  ImmBuildJump = 4,
  AdrpAddJump = 5,
  Deflector = 6,
};

struct StubInfo {
  StubKind kind = StubKind::None;
  uint32_t stub_size = 0;
  uintptr_t target = 0;
  uintptr_t got_addr = 0;
  bool thumb = false;
  bool inline_literal = false;
};

struct WholeFuncPlan {
  Instruction instructions[kMaxWholeFuncInsns] = {};
  uint16_t offsets[kMaxWholeFuncInsns] = {};
  uint8_t lengths[kMaxWholeFuncInsns] = {};
  uint8_t count = 0;
  uint16_t code_size = 0;
  uint16_t copied_size = 0;
  uint16_t symbol_size = 0;
  bool thumb = false;
  bool needs_continuation = false;
  bool has_calls = false;
  bool has_exclusive_ops = false;
  uint8_t first_excl_idx = 0;
  uint8_t last_excl_idx = 0;
  Error error = Error::None;
  uint32_t failing_offset = 0;
  uint32_t failing_bits = 0;
};

namespace detail {

[[nodiscard]] bool encode_t32_b_t4(uint32_t from, uint32_t to_untagged, uint16_t* hw1,
                                   uint16_t* hw2);
[[nodiscard]] bool encode_t32_bl_t1(uint32_t from, uint32_t to_untagged, uint16_t* hw1,
                                    uint16_t* hw2);
[[nodiscard]] bool encode_t32_blx_t2(uint32_t from, uint32_t to_untagged, uint16_t* hw1,
                                     uint16_t* hw2);
[[nodiscard]] bool encode_t32_b_t3(uint32_t from, uint32_t to_untagged, uint8_t cond, uint16_t* hw1,
                                   uint16_t* hw2);
[[nodiscard]] bool encode_a32_branch(uint32_t from, uint32_t to, uint8_t cond, bool link,
                                     uint32_t* out);
[[nodiscard]] bool encode_a32_blx(uint32_t from, uint32_t to_untagged, uint32_t* out);
[[nodiscard]] Error decode_a32(uint32_t w, uint32_t addr, Instruction* out);
[[nodiscard]] Error decode_t16(uint16_t hw, uint32_t addr, Instruction* out);
[[nodiscard]] Error decode_t32(uint16_t hw1, uint16_t hw2, uint32_t addr, Instruction* out);

}  // namespace detail

[[nodiscard]] const char* error_name(Error error);
[[nodiscard]] int32_t sign_extend32(uint32_t value, unsigned bits);
[[nodiscard]] uint32_t align4_pc(uint32_t insn_addr, uint32_t bias);
[[nodiscard]] bool overlaps(uint32_t a, size_t a_size, uint32_t b, size_t b_size);
[[nodiscard]] uint32_t arm_expand_imm(uint32_t imm12);
[[nodiscard]] bool a32_b_reachable(uint32_t from, uint32_t to);
[[nodiscard]] bool t32_b_reachable(uint32_t from, uint32_t to_untagged);
[[nodiscard]] bool t32_blx_reachable(uint32_t from, uint32_t to_untagged);
[[nodiscard]] bool t32_b_cond_reachable(uint32_t from, uint32_t to_untagged);
[[nodiscard]] bool t16_b_cond_reachable(uint32_t from, uint32_t to_untagged);
[[nodiscard]] bool t16_b_reachable(uint32_t from, uint32_t to_untagged);
[[nodiscard]] bool t16_cbz_reachable(uint32_t from, uint32_t to_untagged);
[[nodiscard]] bool thumb_is_32bit(uint16_t instruction);
[[nodiscard]] bool thumb_is_it(uint16_t hw);
[[nodiscard]] unsigned thumb_it_count(uint16_t hw);
[[nodiscard]] bool thumb_inside_it_buf(const uint8_t* before_bytes, size_t before_len);
[[nodiscard]] bool thumb_inside_it_forward(const uint8_t* func_bytes, size_t offset_from_start);
[[nodiscard]] bool thumb_inside_it(uintptr_t address, size_t page_size,
                                   bool prev_page_readable = false);
[[nodiscard]] bool is_direct_branch_kind(Kind k);
[[nodiscard]] bool classify_stub(const uint8_t* code, size_t available, uintptr_t address,
                                 bool thumb, StubInfo* out);
[[nodiscard]] bool resolve_thunk(const uint8_t* code, size_t available, uintptr_t address,
                                 bool thumb, uintptr_t* resolved);
[[nodiscard]] Error analyze(const uint8_t* bytes, size_t available, uintptr_t address,
                            size_t minimum, bool thumb, Plan* out);
[[nodiscard]] Error plan(const uint8_t* bytes, size_t available, uintptr_t source_address,
                         uintptr_t destination, size_t capacity, size_t minimum, bool thumb,
                         Plan* out);
[[nodiscard]] Error emit(const Plan& plan, uintptr_t source_address, uintptr_t destination,
                         uint8_t* out, size_t capacity);
[[nodiscard]] Error emit(const WholeFuncPlan& plan, uintptr_t source_address, uintptr_t destination,
                         uint8_t* out, size_t capacity);
[[nodiscard]] size_t emit_entry_island(uint8_t* out, size_t capacity, uintptr_t island_addr,
                                       uintptr_t target_callable, bool thumb);
[[nodiscard]] size_t emit_thumb_deflector_jump(uint8_t* out, size_t capacity, uintptr_t target_addr,
                                               uintptr_t cave_a32);
[[nodiscard]] bool has_interior_branch(const uint8_t* code, size_t scan_bytes, uintptr_t base_addr,
                                       size_t covered_size, bool thumb);
[[nodiscard]] size_t infer_unbounded_code_limit(const uint8_t* code, size_t available,
                                                uintptr_t base_addr, bool thumb,
                                                size_t max_scan) noexcept;
[[nodiscard]] bool detect_caller_lr_thunk(const uint8_t* code, size_t available, bool thumb,
                                          uint8_t* lr_arg_reg_out, uintptr_t address = 0U,
                                          uintptr_t* tail_callee_out = nullptr);
[[nodiscard]] Error analyze_whole_leaf_function(const uint8_t* bytes, size_t symbol_size,
                                                uintptr_t address, size_t min_patch_bytes,
                                                bool thumb, WholeFuncPlan* out);
[[nodiscard]] Error plan_whole_leaf_function(const uint8_t* bytes, size_t symbol_size,
                                             uintptr_t source_address, uintptr_t destination,
                                             size_t capacity, size_t min_patch_bytes, bool thumb,
                                             WholeFuncPlan* out);
[[nodiscard]] Error emit_whole_leaf_function(const WholeFuncPlan& plan, uintptr_t source_address,
                                             uintptr_t destination, uint8_t* out, size_t capacity);

}  // namespace yukiihook::arm32

#if defined(__GNUC__) || defined(__clang__)
#pragma GCC visibility pop
#endif

#endif  // YUKIIHOOK_SRC_ARCH_ARM32_HPP_
