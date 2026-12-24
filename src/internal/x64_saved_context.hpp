// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Rouyashiki <https://rouyashiki.org>

#ifndef YUKIIHOOK_SRC_INTERNAL_X64_SAVED_CONTEXT_HPP_
#define YUKIIHOOK_SRC_INTERNAL_X64_SAVED_CONTEXT_HPP_

#include "internal/raw_sys.hpp"
#include "internal/x64_state.hpp"

#if defined(__linux__) && defined(__x86_64__)
#pragma GCC visibility push(hidden)
// Defined with constant zero-initialization in x64_proxy.cpp; this is an extern declaration.
// NOLINTNEXTLINE(bugprone-dynamic-static-initializers)
extern "C" yukiihook::arch::x64_state::Layout yukiihook_x64_proxy_layout;
namespace yukiihook::arch::x64_saved {
// Both entry and return dispatchers retain the same GPR block and native CFA.
struct SavedRegisters {
  uint64_t r15, r14, r13, r12, r11, r10, r9, r8;
  uint64_t rdi, rsi, rbp, rbx, rdx, rcx, rax, rflags;
};
static_assert(sizeof(SavedRegisters) == 128);
static_assert(offsetof(SavedRegisters, r11) == 32);
static_assert(offsetof(SavedRegisters, rbp) == 80);
static_assert(offsetof(SavedRegisters, rflags) == 120);

inline bool capture_context(const SavedRegisters& saved, const void* image, uintptr_t entry_sp,
                            uintptr_t caller, yukiihook_c_register_context& context) noexcept {
  yukiihook::raw_sys::raw_zero_bytes(&context, sizeof(context));
  context.struct_size = sizeof(context);
  context.arch = YUKIIHOOK_C_ARCH_X64;
  auto& regs = context.regs.x64;
  regs.rax = saved.rax;
  regs.rcx = saved.rcx;
  regs.rdx = saved.rdx;
  regs.rbx = saved.rbx;
  regs.rsp = entry_sp;
  regs.rbp = saved.rbp;
  regs.rsi = saved.rsi;
  regs.rdi = saved.rdi;
  regs.r8 = saved.r8;
  regs.r9 = saved.r9;
  regs.r10 = saved.r10;
  regs.r11 = saved.r11;
  regs.r12 = saved.r12;
  regs.r13 = saved.r13;
  regs.r14 = saved.r14;
  regs.r15 = saved.r15;
  regs.rip = caller;
  regs.rflags = saved.rflags;
  // The trusted image was just captured on this thread. Opaque components are
  // never edited, including XFD state whose permission is required to be live.
  const auto& layout = yukiihook_x64_proxy_layout;
  return yukiihook::arch::x64_state::export_context(layout, image, layout.image_size, &regs,
                                                    layout.xfd_mask) ==
         yukiihook::arch::x64_state::Error::kNone;
}

inline bool merge_context(const yukiihook_c_register_context& context, SavedRegisters& saved,
                          void* image) noexcept {
  const auto& regs = context.regs.x64;
  const auto& layout = yukiihook_x64_proxy_layout;
  if (yukiihook::arch::x64_state::import_context(layout, &regs, image, layout.image_size,
                                                 layout.xfd_mask) !=
      yukiihook::arch::x64_state::Error::kNone)
    return false;
  saved.rax = regs.rax;
  saved.rcx = regs.rcx;
  saved.rdx = regs.rdx;
  saved.rbx = regs.rbx;
  saved.rbp = regs.rbp;
  saved.rsi = regs.rsi;
  saved.rdi = regs.rdi;
  saved.r8 = regs.r8;
  saved.r9 = regs.r9;
  saved.r10 = regs.r10;
  saved.r11 = regs.r11;
  saved.r12 = regs.r12;
  saved.r13 = regs.r13;
  saved.r14 = regs.r14;
  saved.r15 = regs.r15;
  saved.rflags = regs.rflags;
  return true;
}
}  // namespace yukiihook::arch::x64_saved
#pragma GCC visibility pop
#endif
#endif  // YUKIIHOOK_SRC_INTERNAL_X64_SAVED_CONTEXT_HPP_
