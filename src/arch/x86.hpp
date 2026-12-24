// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Rouyashiki <https://rouyashiki.org>

#ifndef YUKIIHOOK_SRC_ARCH_X86_HPP_
#define YUKIIHOOK_SRC_ARCH_X86_HPP_

#include <cstddef>
#include <cstdint>

#pragma GCC visibility push(hidden)

namespace yukiihook::arch::x86 {

inline constexpr size_t kMaxInsnSize = 15;
inline constexpr size_t kMaxBlockInstructions = 64;
inline constexpr size_t kMaxBlockCodeSize = 4096;
inline constexpr size_t kMaxIndirectRelaySize = 4 + kMaxInsnSize + 15;
inline constexpr size_t kMaxWholeFuncBytes = 256;

enum class Mode : uint8_t { kX86, kX64 };
enum class Encoding : uint8_t { kLegacy, kVex, kEvex };
enum class Error : uint8_t {
  kNone,
  kInvalidArgument,
  kTruncated,
  kUnsupportedInstruction,
  kUnreachable,
  kInsufficientCapacity,
  kInvalidBranchTarget
};
enum class Reference : uint8_t { kNone, kBranch, kCall, kAddress, kMemory };

struct DecodedInsn {
  Encoding encoding{};
  uint8_t map = 0;
  uint8_t opcode = 0;
  uint8_t length = 0;
  uint8_t address_size = 0;
  uint8_t modrm_offset = 0;
  uint8_t sib_offset = 0;
  uint8_t disp_offset = 0;
  uint8_t disp_size = 0;
  uint8_t imm_offset = 0;
  uint8_t imm_size = 0;
  // Width of the IP used by a relative operand, in bytes. Zero for absolute operands.
  uint8_t relative_ip_size = 0;
  uint8_t memory_size = 0;
  bool is_rip_relative = false;
  bool is_endbr = false;
  bool is_ret = false;
  bool is_pointer_load = false;
  Reference reference{};
  // For indirect control flow this is the pointer slot. For segmented memory it is the offset.
  uint64_t target = 0;
};

enum class BlockForm : uint8_t {
  kCopy,
  kRelative,
  kJump,
  kCall,
  kConditional,
  kLoop,
  kCallNext,
  kPcThunk,
  kLeaImmediate,
  kFarMemory,
  kPushMemory,
  kIndirectRelay,
  kCallerThunkPush
};

using BlockCodeReader = bool (*)(uint64_t address, uint8_t* bytes, size_t size, void* user);

struct BlockPolicy {
  // The caller must verify that converted indirect targets satisfy active CET IBT rules.
  bool allow_indirect_far = false;
  // Immutable direct targets may use NOTRACK when widened to indirect branches.
  // This preserves direct-edge IBT semantics without requiring a new landing pad.
  bool notrack_direct_far = false;
  // Make all references outside the block absolute so an ELF loader may place
  // the emitted code at any address without text relocations or a placement retry.
  bool position_independent = false;
  // The caller guarantees private writable spill storage at RSP-136 (PUSH uses
  // RSP-144), disjoint from the relocated memory access, including bit-index offsets.
  bool allow_stack_scratch = false;
  // Reads i386 callees outside the input span to identify compiler get-PC thunks.
  // The caller must keep recognized thunk bytes stable and executable for as
  // long as the emitted block can run; this callback does not pin mappings.
  BlockCodeReader read_code = nullptr;
  void* read_code_user = nullptr;
  // Rewrites an i386 caller-address `pushl` or `movl` thunk instruction at
  // `caller_thunk_push_offset` into a push + helper call (+ optional `popl`)
  // without clobbering any other GPRs or flags.
  uint16_t caller_thunk_push_offset = 0xffffU;
  uint8_t caller_thunk_push_length = 0U;
  uint8_t caller_thunk_pop_register = 0xffU;
  uint64_t caller_thunk_push_target = 0U;
};

struct BlockRelays {
  uint64_t branches[kMaxBlockInstructions]{};
  uint64_t resume = 0;
};

// IA-32 PIC uses absolute memory operands naming independently owned four-byte
// pointer cells. A branch entry is required only for an external direct edge;
// resume names the original continuation. Addresses must be four-byte aligned,
// complete in the 32-bit address space, and disjoint from code and plan storage.
// The caller supplies the corresponding original targets and retains the cells
// for every execution of the emitted block. Planning/emission never reads them.
struct BlockPointerCells {
  uint64_t branches[kMaxBlockInstructions]{};
  uint64_t resume = 0;
};

struct BlockInstruction {
  uint64_t relay_address = 0;
  uint64_t pointer_cell = 0;
  DecodedInsn decoded{};
  uint8_t bytes[kMaxInsnSize]{};
  uint16_t source_offset = 0;
  uint16_t output_offset = 0;
  uint8_t output_size = 0;
  uint8_t thunk_register = 0;
  uint8_t scratch_register = 0;
  uint8_t relay_size = 0;
  BlockForm form{};
};

struct BlockPlan {
  BlockInstruction instructions[kMaxBlockInstructions]{};
  uint64_t source = 0;
  uint64_t destination = 0;
  uint64_t resume_relay = 0;
  uint64_t continuation_cell = 0;
  uint16_t copied_size = 0;
  uint16_t code_size = 0;
  uint16_t continuation_offset = 0;
  uint8_t continuation_size = 0;
  uint8_t resume_relay_size = 0;
  uint8_t count = 0;
  Mode mode{};
  BlockPolicy policy{};
};

struct WholeFuncPlan {
  BlockPlan block{};
  uint16_t function_size = 0;
  bool has_calls = false;
  bool has_internal_calls = false;
};

// Covers at least minimum source bytes with complete instructions. Includes an ENDBR
// entry and a continuation jump. Internal direct edges map to relocated boundaries.
// A successful plan owns its instruction bytes. Failure preserves the supplied plan.
[[nodiscard]] Error plan_block(Mode mode, const uint8_t* bytes, size_t available, uint64_t source,
                               uint64_t destination, size_t minimum, BlockPolicy policy,
                               BlockPlan* out) noexcept;

// Relay addresses identify disjoint private executable slots near the original
// pointer slots or continuation, outside the complete input span and its resume PC.
// Segment bases and other live code/data remain the caller's responsibility.
// Emit every used relay before publishing the block.
// Retain CALL relays until the final callee has returned through their return code.
[[nodiscard]] Error plan_block(Mode mode, const uint8_t* bytes, size_t available, uint64_t source,
                               uint64_t destination, size_t minimum, BlockPolicy policy,
                               const BlockRelays& relays, BlockPlan* out) noexcept;

// Mode::kX86 and position_independent only. Copies all used cell addresses into
// the successful plan. Internal edges remain relative; external CALL/JMP edges,
// including conditional/LOOP helpers and continuation, read their cell at run
// time. Unused bindings and overlapping cells are rejected. Original indirect
// instructions retain their original live-memory operands. A moved carrier must
// still be validated against the cell ownership and metadata lifetime contract.
[[nodiscard]] Error plan_block(Mode mode, const uint8_t* bytes, size_t available, uint64_t source,
                               uint64_t destination, size_t minimum, BlockPolicy policy,
                               const BlockPointerCells& cells, BlockPlan* out) noexcept;

// Emits an unmodified successful plan. Failure leaves output unchanged. Output may
// overlap the original source buffer, but must not overlap the plan object.
[[nodiscard]] Error emit_block(const BlockPlan& plan, uint8_t* output, size_t capacity) noexcept;

// The caller proves the complete readable function/body extent and whether its
// leased unwind metadata has LSDA. Usually source includes the preserved ENDBR;
// a body-only span is also valid when its control-flow boundary is established.
// This does not infer function ends from RET or inspect a loader/FDE itself.
//
// At most 256 source bytes and 64 instructions. Decode every boundary, then map
// internal direct edges and validate reachable fallthrough. Reject LSDA,
// indirect JMP, mid-instruction targets and known source-code memory operands.
// Direct/indirect CALL retain the block planner's semantics and metadata needs;
// folded get-PC/CALL-next sequences do not count as real calls. The appended
// continuation is only reachable through an explicit source-end branch.
// All failures leave out unchanged. The caller owns source/reference lifetime,
// native CFI and the whole-function publication/migration guard.
[[nodiscard]] Error plan_whole_function(Mode mode, const uint8_t* bytes, size_t function_size,
                                        uint64_t source, uint64_t destination, BlockPolicy policy,
                                        bool has_lsda, WholeFuncPlan* out) noexcept;
[[nodiscard]] Error plan_whole_function(Mode mode, const uint8_t* bytes, size_t function_size,
                                        uint64_t source, uint64_t destination, BlockPolicy policy,
                                        bool has_lsda, const BlockRelays& relays,
                                        WholeFuncPlan* out) noexcept;
[[nodiscard]] Error plan_whole_function(Mode mode, const uint8_t* bytes, size_t function_size,
                                        uint64_t source, uint64_t destination, BlockPolicy policy,
                                        bool has_lsda, const BlockPointerCells& cells,
                                        WholeFuncPlan* out) noexcept;
[[nodiscard]] Error emit_whole_function(const WholeFuncPlan& plan, uint8_t* output,
                                        size_t capacity) noexcept;

// Output and written are published together on success. The relay executes the
// original indirect instruction, so pointer slots are read at execution time.
// Output, written and the plan object must occupy disjoint storage.
[[nodiscard]] Error emit_indirect_relay(const BlockPlan& plan, size_t instruction_index,
                                        uint8_t* output, size_t capacity, size_t* written) noexcept;
[[nodiscard]] Error emit_resume_relay(const BlockPlan& plan, uint8_t* output, size_t capacity,
                                      size_t* written) noexcept;

// Decodes the layout of one supported encoding. Publishes out only on success.
[[nodiscard]] Error decode_one(Mode mode, const uint8_t* bytes, size_t available, uint64_t pc,
                               DecodedInsn* out) noexcept;

// Copies one instruction and adjusts its existing relative operand to name the same target.
// A call still produces the return address at its new location. Input and output may overlap.
[[nodiscard]] Error rebase_relative_operand(Mode mode, const uint8_t* bytes, size_t available,
                                            uint64_t pc, uint64_t new_pc, uint8_t* output,
                                            size_t capacity) noexcept;

struct PatchHazards {
  bool interior_branch = false;
  bool memory_overlap = false;
};

// Scans instruction boundaries over the specified span for direct edges into the open interval.
[[nodiscard]] Error has_interior_branch(Mode mode, const uint8_t* code, size_t size, uint64_t pc,
                                        size_t window_offset, size_t window_size,
                                        bool* found) noexcept;
[[nodiscard]] Error has_interior_branch(Mode mode, BlockCodeReader read_code, void* read_user,
                                        size_t size, uint64_t pc, size_t window_offset,
                                        size_t window_size, bool* found) noexcept;

// Scans one pass over the specified span for interior control-flow targets and static memory
// operands that overlap the patched entry byte window [pc + window_offset, +window_size).
[[nodiscard]] Error scan_patch_hazards(Mode mode, const uint8_t* code, size_t size, uint64_t pc,
                                       size_t window_offset, size_t window_size,
                                       PatchHazards* out) noexcept;
[[nodiscard]] Error scan_patch_hazards(Mode mode, BlockCodeReader read_code, void* read_user,
                                       size_t size, uint64_t pc, size_t window_offset,
                                       size_t window_size, PatchHazards* out) noexcept;

}  // namespace yukiihook::arch::x86

#pragma GCC visibility pop

#endif  // YUKIIHOOK_SRC_ARCH_X86_HPP_
