// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Rouyashiki <https://rouyashiki.org>

#ifndef YUKIIHOOK_SRC_ARCH_ARM64_HPP_
#define YUKIIHOOK_SRC_ARCH_ARM64_HPP_

#include <cstddef>
#include <cstdint>

#if defined(__GNUC__) || defined(__clang__)
#pragma GCC visibility push(hidden)
#endif

namespace yukiihook::a64 {

inline constexpr size_t kMaxStolen = 5;
inline constexpr size_t kMaxWholeFuncInsns = 64;

#if defined(__aarch64__)
// The callee may use everything below its incoming SP. Keep its caller's unwind
// record separate from both the native stack and the movable shadow frames.
struct GcsFrameHeader {
  uintptr_t fp, lr, x19, x20;
  uintptr_t entry_sp;
  uintptr_t x23;
};
static_assert(offsetof(GcsFrameHeader, entry_sp) == 32U);
static_assert(offsetof(GcsFrameHeader, x23) == 40U);
#endif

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
  Adr,
  Adrp,
  Branch,
  Call,
  BranchUncond19,
  Conditional,
  Compare,
  Test,
  CompareBranch9,
  LiteralW,
  LiteralX,
  LiteralSigned,
  LiteralS,
  LiteralD,
  LiteralQ,
  Prefetch,
  Pacm,
  PacSpPc,
  AutSpPcImm,
  RetSpPcImm,
};

struct Instruction {
  uint32_t bits = 0;
  Kind kind = Kind::Copy;
  uintptr_t target = 0;
  uint8_t width = 0;
  bool writes_x16 = false;
  bool writes_x17 = false;
  bool reads_x16 = false;
  bool reads_x17 = false;
  bool is_terminal = false;
};

using FarCallCheckFn = bool (*)(uintptr_t target, void* user_data);
using FarBranchCheckFn = bool (*)(uintptr_t target, uint8_t scratch_reg, void* user_data);

struct EmitPolicy {
  bool allow_indirect_far = false;
  bool target_bti_guarded = true;
  bool preserve_scratch = false;
  bool allow_ret_far_continuation = false;
  FarCallCheckFn far_call_check = nullptr;
  void* far_call_user = nullptr;
  FarBranchCheckFn far_branch_check = nullptr;
  void* far_branch_user = nullptr;
  bool cpu_has_pauth_lr = false;
};

struct RewriteIslands {
  uintptr_t branches[kMaxStolen] = {};
  uintptr_t resume = 0;
  bool branch_save_scratch[kMaxStolen] = {};
  bool resume_save_scratch = false;
};

struct Plan {
  Instruction instructions[kMaxStolen] = {};
  uint16_t offsets[kMaxStolen] = {};
  uint8_t lengths[kMaxStolen] = {};
  uint8_t count = 0;
  uint16_t code_size = 0;
  uint8_t covered_size = 0;
  uint8_t copied_size = 0;
  bool needs_continuation = true;
  bool absolute_continuation = false;
  bool ret_continuation = false;
  bool preserve_scratch = false;
  bool requires_whole_func_pauth_lr = false;
  bool requires_whole_func_exclusive = false;
  uint8_t continuation_scratch = 16;
  RewriteIslands islands{};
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
};

struct StubInfo {
  StubKind kind = StubKind::None;
  uint32_t stub_size = 0;
  uintptr_t target = 0;
  uintptr_t got_addr = 0;
  uint8_t scratch_reg = 31U;
  bool has_bti = false;
  bool inline_literal = false;
  uint32_t bti_word = 0;
};

struct WholeFuncPlan {
  Instruction instructions[kMaxWholeFuncInsns] = {};
  uint16_t offsets[kMaxWholeFuncInsns] = {};
  uint8_t lengths[kMaxWholeFuncInsns] = {};
  uint8_t pauth_lr_adrp_pair_add[kMaxWholeFuncInsns] = {};
  bool pauth_lr_adrp_add_skip[kMaxWholeFuncInsns] = {};
  bool pauth_lr_adr_remap[kMaxWholeFuncInsns] = {};
  uint8_t count = 0;
  uint16_t code_size = 0;
  uint16_t copied_size = 0;
  uint16_t symbol_size = 0;
  bool preserve_scratch = false;
  bool has_calls = false;
  bool has_pauth_lr_signing = false;
  bool has_exclusive_ops = false;
  uint8_t first_excl_idx = 0;
  uint8_t last_excl_idx = 0;
  uintptr_t pauth_lr_sign_src = 0;
  Error error = Error::None;
  uint32_t failing_offset = 0;
  uint32_t failing_bits = 0;
};

namespace detail {

enum class RegUse : uint8_t { None, Read, Killed };

[[nodiscard]] bool writes_gpr(uint32_t bits, uint32_t reg);
[[nodiscard]] bool reads_gpr(uint32_t bits, uint32_t reg);
[[nodiscard]] RegUse classify_scratch_gpr(uint32_t bits, uint32_t reg,
                                          bool allow_ret_kill_temps = true);
[[nodiscard]] uint8_t select_far_scratch(const Plan& plan, size_t up_to_index,
                                         bool allow_ip_clobber = true);
[[nodiscard]] uint8_t select_whole_far_scratch(const WholeFuncPlan& plan, size_t up_to_index,
                                               bool allow_ip_clobber = false);

}  // namespace detail

[[nodiscard]] const char* error_name(Error error);
[[nodiscard]] bool is_bti_landing(uint32_t bits);
[[nodiscard]] bool is_implicit_bti_pac(uint32_t bits);
[[nodiscard]] bool needs_entry_landing(uint32_t bits);
[[nodiscard]] int64_t extend(uint32_t value, unsigned bits);
[[nodiscard]] bool add_signed(uintptr_t base, int64_t delta, uintptr_t* result);
[[nodiscard]] bool immediate(uintptr_t from, uintptr_t to, unsigned bits, int64_t* value);
[[nodiscard]] bool adr_immediate(uintptr_t from, uintptr_t to, int64_t* value);
[[nodiscard]] bool adrp_immediate(uintptr_t from, uintptr_t to, int64_t* pages);
[[nodiscard]] bool pauth_lr_imm16(uintptr_t at, uintptr_t target, uint32_t* imm16_out);
[[nodiscard]] Error decode(uint32_t bits, uintptr_t address, Instruction* out);
[[nodiscard]] bool overlaps(uintptr_t a, size_t a_size, uintptr_t b, size_t b_size);
[[nodiscard]] bool is_literal(Kind kind);
[[nodiscard]] bool is_direct_branch(Kind kind);
[[nodiscard]] bool classify_stub(const uint8_t* code, size_t available, uintptr_t address,
                                 StubInfo* out);
[[nodiscard]] bool resolve_thunk(const uint8_t* code, size_t available, uintptr_t address,
                                 uintptr_t* resolved);
[[nodiscard]] Error analyze(const uint8_t* source, size_t size, uintptr_t address,
                            size_t covered_count, Plan* out, bool cpu_has_pauth_lr = false);
[[nodiscard]] Error analyze(const uint8_t* source, size_t size, uintptr_t address, Plan* out);
[[nodiscard]] uintptr_t mapped_target(const Plan& plan, uintptr_t source, uintptr_t destination,
                                      uintptr_t target);
[[nodiscard]] uint32_t branch(uintptr_t from, uintptr_t to, bool call = false);
void emit_word(uint8_t* out, size_t offset, uint32_t word);
void emit_address(uint8_t* out, size_t offset, uint8_t rd, uintptr_t target);
[[nodiscard]] size_t emit_entry_island(uint8_t* out, size_t capacity, uintptr_t trampoline_addr,
                                       uint8_t scratch = 16U);
[[nodiscard]] size_t emit_compact_entry_island(uint8_t* out, size_t capacity,
                                               uintptr_t trampoline_addr, bool bti,
                                               uint8_t scratch = 16U);
[[nodiscard]] size_t emit_adrp_jump(uint8_t* out, size_t capacity, uintptr_t from_addr,
                                    uintptr_t target_addr, uint8_t scratch = 16U,
                                    uint32_t landing = 0U);
[[nodiscard]] size_t emit_instrument_entry_island(uint8_t* out, size_t capacity,
                                                  uintptr_t trampoline_body_addr);
[[nodiscard]] size_t emit_branch_island(uint8_t* out, size_t capacity, uintptr_t island_addr,
                                        uintptr_t target, bool is_call, bool save_scratch = false);
[[nodiscard]] bool has_interior_branch(const uint8_t* code, size_t scan_bytes, uintptr_t base_addr,
                                       size_t covered_size);
[[nodiscard]] size_t infer_unbounded_code_limit(const uint8_t* code, size_t available,
                                                uintptr_t base_addr, size_t max_scan) noexcept;
[[nodiscard]] Error plan(const uint8_t* source, size_t size, uintptr_t source_address,
                         uintptr_t destination, size_t capacity, size_t covered_count,
                         const EmitPolicy& policy, const RewriteIslands& islands, Plan* out);
[[nodiscard]] Error plan(const uint8_t* source, size_t size, uintptr_t source_address,
                         uintptr_t destination, size_t capacity, size_t covered_count,
                         const EmitPolicy& policy, Plan* out);
[[nodiscard]] Error plan(const uint8_t* source, size_t size, uintptr_t source_address,
                         uintptr_t destination, size_t capacity, Plan* out);
[[nodiscard]] Error emit(const Plan& plan, uintptr_t source, uintptr_t destination, uint8_t* out,
                         size_t capacity);
[[nodiscard]] uint8_t find_dead_scratch_reg(const uint8_t* code, size_t available_bytes,
                                            uintptr_t base_pc,
                                            uint32_t candidate_mask = 0x0003fe00U,
                                            bool allow_ret_kill_temps = true);
[[nodiscard]] bool may_read_gpr_before_kill(const uint8_t* code, size_t available_bytes,
                                            uintptr_t base_pc, uint32_t reg);
[[nodiscard]] bool detect_caller_lr_thunk(const uint8_t* code, size_t available,
                                          uint8_t* lr_arg_reg_out, uintptr_t address = 0U,
                                          uintptr_t* tail_callee_out = nullptr);
[[nodiscard]] Error analyze_whole_leaf_function(const uint8_t* source, size_t symbol_size,
                                                uintptr_t address, size_t min_patch_bytes,
                                                WholeFuncPlan* out);
[[nodiscard]] Error plan_whole_leaf_function(const uint8_t* source, size_t symbol_size,
                                             uintptr_t source_address, uintptr_t destination,
                                             size_t capacity, size_t min_patch_bytes,
                                             const EmitPolicy& policy, WholeFuncPlan* out);
[[nodiscard]] Error emit_whole_leaf_function(const WholeFuncPlan& plan, uintptr_t source,
                                             uintptr_t destination, uint8_t* out, size_t capacity);

}  // namespace yukiihook::a64

#if defined(__GNUC__) || defined(__clang__)
#pragma GCC visibility pop
#endif

#endif  // YUKIIHOOK_SRC_ARCH_ARM64_HPP_
