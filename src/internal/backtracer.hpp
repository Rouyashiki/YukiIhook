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

struct UnwindHooks {
  ShadowFrameEntry* shadow_frames = nullptr;
  size_t shadow_count = 0U;
  bool (*translate_trampoline)(uintptr_t pc, uintptr_t* out_orig_pc, void* ctx) = nullptr;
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
};

namespace detail {

#if defined(__aarch64__) || defined(__arm__) || defined(__x86_64__)
struct DwarfState {
  static constexpr size_t kMaxRegs = 35U;
  enum class RuleKind : uint8_t {
    kSameValue = 0,
    kUndefined = 1,
    kOffset = 2,
    kValOffset = 3,
    kRegister = 4
  };
  struct RegRule {
    RuleKind kind = RuleKind::kSameValue;
    int64_t value = 0;
  };
  uint8_t cfa_reg = 31U;
  int64_t cfa_offset = 0;
  RegRule rules[kMaxRegs]{};
};

[[nodiscard]] bool step_dwarf_eh_frame(const bounds_detail::VmaRange* vmas, size_t vma_count,
                                       uintptr_t hdr_addr, uintptr_t lookup_pc, bool is_leaf_frame,
                                       uint64_t regs[DwarfState::kMaxRegs], uintptr_t* next_pc_out,
                                       bool* reached_end_out = nullptr,
                                       bool* signal_frame_out = nullptr) noexcept;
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
