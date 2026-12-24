// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Rouyashiki <https://rouyashiki.org>

#ifndef YUKIIHOOK_SRC_INTERNAL_BACKTRACER_HPP_
#define YUKIIHOOK_SRC_INTERNAL_BACKTRACER_HPP_

#include <cstddef>
#include <cstdint>

#include "internal/bounds.hpp"
#include "yukiihook.h"

#pragma GCC visibility push(hidden)

namespace yukiihook::backtracer {

struct ShadowFrameEntry {
  uintptr_t override_lr = 0U;
  uintptr_t caller_lr = 0U;
  uintptr_t entry_sp = 0U;
  uintptr_t gcs_header = 0U;
  bool consumed = false;
  uint8_t gcs_register = 0U;
};

enum class ShadowReturnResult : uint8_t {
  kUnrelated,
  kRestored,
  kRestoredAfterCalleeCleanup,
  kUnavailable
};

struct UnwindHooks {
  ShadowFrameEntry* shadow_frames = nullptr;
  size_t shadow_count = 0U;
  bool (*translate_trampoline)(uintptr_t pc, uintptr_t* out_orig_pc, bool is_return_address,
                               void* ctx) = nullptr;
  bool (*is_internal_pc)(uintptr_t pc, void* ctx) = nullptr;
#if defined(__aarch64__)
  uintptr_t proxy_gcs_return = 0U;
  uintptr_t listener_gcs_return = 0U;
#endif
#if defined(__arm__)
  bool (*step_custom_arm32)(uintptr_t lookup_pc, uint32_t regs[16], const UnwindHooks& hooks,
                            uintptr_t* next_pc_out) = nullptr;
#endif
  void* ctx = nullptr;
  uintptr_t skip_exact_pc = 0U;
  bool avoid_dl_iterate_phdr = false;
  bool avoid_blocking_locks = false;
  // A recognized return PC without a live owner must stop before reusable CFI.
  ShadowReturnResult (*restore_shadow_return)(uintptr_t pc, uintptr_t sp, uintptr_t* original_pc,
                                              bool is_return_address, uintptr_t* adjusted_sp_out,
                                              void* ctx) = nullptr;
  // A live entry callback supplies the caller CFA even when its relay has no FDE.
  // Match both captured values so this continuation applies only to that first frame.
  uintptr_t initial_frame_pc = 0U;
  uintptr_t initial_frame_sp = 0U;
  uintptr_t initial_caller_pc = 0U;
  uintptr_t initial_caller_sp = 0U;
  bool context_is_return_pc = false;
  bool context_post_callee_cleanup = false;
};

namespace detail {

#if defined(__aarch64__) || defined(__arm__) || defined(__x86_64__) || defined(__i386__)
struct DwarfState {
#if defined(__x86_64__)
  static constexpr size_t kMaxRegs = 17U;  // Integer columns through RIP.
#elif defined(__i386__)
  static constexpr size_t kMaxRegs = 9U;  // Integer columns through EIP.
#else
  static constexpr size_t kMaxRegs = 35U;
#endif
  enum class RuleKind : uint8_t {
    kSameValue = 0,
    kUndefined = 1,
    kOffset = 2,
    kValOffset = 3,
    kRegister = 4,
    kExpression,
    kValExpression
  };
  struct RegRule {
    RuleKind kind;
    uint16_t expression_size;
    union {
      int64_t value;
      uintptr_t expression;
    };
    constexpr RegRule(RuleKind k = RuleKind::kSameValue, int64_t v = 0) noexcept
        : kind(k), expression_size(0), value(v) {}
    constexpr RegRule(RuleKind k, uintptr_t begin, uint16_t size) noexcept
        : kind(k), expression_size(size), expression(begin) {}
  };
  uint8_t cfa_reg = 31U;
  bool cfa_defined = false;
  uint16_t cfa_expression_size = 0U;
  union {
    int64_t cfa_offset = 0;
    uintptr_t cfa_expression;
  };
  uint64_t gnu_args_size = 0U;
  RegRule rules[kMaxRegs]{};
};

// Borrowed immutable image data. The caller must already hold a module lease
// keeping all ranges (including indirect pointer storage) readable and stable
// throughout parsing and every use of returned instruction/expression addresses.
// A nonnull identity records this contract; it does not itself acquire/prove a pin.
// Resolved personality/LSDA values may name another image and need its own lease
// before executing/reading that target. No loader/provider callbacks occur here.
struct NativeUnwindSource {
  const bounds_detail::VmaRange* ranges = nullptr;
  size_t range_count = 0U;
  uintptr_t eh_frame_hdr = 0U;
  const void* lease_identity = nullptr;
};

struct NativeEncodedPointer {
  uintptr_t value = 0U;
  uintptr_t encoding_address = 0U;
  uintptr_t field_address = 0U;
  uint8_t encoding = 0xffU;
};

struct NativeUnwindDescriptor {
  uintptr_t region_begin = 0U;
  uintptr_t region_end = 0U;
  bounds_detail::VmaRange cie_record{};
  bounds_detail::VmaRange fde_record{};
  bounds_detail::VmaRange cie_instructions{};
  bounds_detail::VmaRange fde_instructions{};
  bounds_detail::VmaRange augmentation_string{};  // Excludes its terminating NUL.
  bounds_detail::VmaRange cie_augmentation{};
  bounds_detail::VmaRange fde_augmentation{};
  uint64_t code_alignment = 0U;
  int64_t data_alignment = 0;
  uint64_t return_column = 0U;
  NativeEncodedPointer personality{};
  NativeEncodedPointer lsda{};
  uintptr_t fde_encoding_address = 0U;
  uint8_t fde_encoding = 0U;
  uint8_t cie_version = 0U;
  bool signal_frame = false;
  const void* lease_identity = nullptr;
};

struct NativeUnwindRow {
  NativeUnwindDescriptor descriptor{};
  DwarfState initial_state{};
  DwarfState state{};
  uintptr_t row_begin = 0U;
  uintptr_t row_end = 0U;
};

// Strict, bounded metadata readers. exact_pc is an instruction address, with no
// return-address bias or low-bit normalization. Both validate the complete CFI
// program, reject unsupported semantics, and leave *out unchanged on failure.
// Supported records are native-endian DWARF32 .eh_frame, at most 64KiB each;
// unsupported columns/augmentations/expressions are errors, never omitted rules.
// Capture's compatibility parser and feature flags retain their existing policy.
[[nodiscard]] bool read_native_unwind_fde(const NativeUnwindSource& source, uintptr_t fde_address,
                                          uintptr_t exact_pc, NativeUnwindRow* out) noexcept;
[[nodiscard]] bool find_native_unwind_row(const NativeUnwindSource& source, uintptr_t exact_pc,
                                          NativeUnwindRow* out) noexcept;

[[nodiscard]] bool step_dwarf_eh_frame(const bounds_detail::VmaRange* vmas, size_t vma_count,
                                       uintptr_t hdr_addr, uintptr_t lookup_pc, bool is_leaf_frame,
                                       uint64_t regs[DwarfState::kMaxRegs], uintptr_t* next_pc_out,
                                       bool* reached_end_out = nullptr,
                                       bool* signal_frame_out = nullptr,
                                       uint64_t* known_regs = nullptr) noexcept;
#endif

#if defined(__arm__)
[[nodiscard]] bool step_arm32_dwarf_eh_frame(const bounds_detail::VmaRange* vmas, size_t vma_count,
                                             uintptr_t hdr_addr, uintptr_t lookup_pc,
                                             bool is_leaf_frame, uint32_t regs[16],
                                             uintptr_t* next_pc_out,
                                             bool* reached_end_out = nullptr,
                                             bool* signal_frame_out = nullptr) noexcept;

[[nodiscard]] bool step_arm_exidx(const bounds_detail::VmaRange* vmas, size_t vma_count,
                                  uintptr_t exidx_addr, size_t exidx_bytes, uintptr_t lookup_pc,
                                  bool is_exact_entry_leaf, uint32_t regs[16],
                                  uintptr_t* next_pc_out, bool* cantunwind_out = nullptr) noexcept;
#endif

struct UnwindModuleTable {
  bounds_detail::VmaRange vmas[24]{};
  size_t vma_count = 0U;
  uintptr_t eh_frame_hdr = 0U;
  uintptr_t arm_exidx = 0U;
  size_t arm_exidx_bytes = 0U;
};

[[nodiscard]] bool find_unwind_table_for_pc(uintptr_t addr_raw, bool avoid_dl_iterate,
                                            bool avoid_blocking_locks,
                                            UnwindModuleTable* out) noexcept;

}  // namespace detail

[[nodiscard]] int32_t capture_backtrace(const yukiihook_c_register_context* optional_context,
                                        uint32_t flags, const UnwindHooks& hooks,
                                        yukiihook_c_backtrace_frame* out_frames, size_t capacity,
                                        size_t* out_total) noexcept;

}  // namespace yukiihook::backtracer

#pragma GCC visibility pop

#endif  // YUKIIHOOK_SRC_INTERNAL_BACKTRACER_HPP_
