// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Rouyashiki <https://rouyashiki.org>

#pragma once

#include <yukiihook.h>

#if YUKIIHOOK_ARCH_ARM64 || YUKIIHOOK_ARCH_ARM32 || YUKIIHOOK_ARCH_X64 || YUKIIHOOK_ARCH_X86
// One saved frame with no predecessor. The sample bytes serve only as PC values.
static inline void init_trace_context(yukiihook_c_register_context* ctx, uintptr_t stack[2],
                                      const uint8_t* sample) {
  ctx->struct_size = sizeof(*ctx);
  stack[0] = 0;
  stack[1] = (uintptr_t)(sample + 4);
#if YUKIIHOOK_ARCH_ARM64
  ctx->arch = YUKIIHOOK_C_ARCH_ARM64;
  ctx->regs.arm64.pc = (uintptr_t)sample;
  ctx->regs.arm64.fp = ctx->regs.arm64.sp = (uintptr_t)stack;
#elif YUKIIHOOK_ARCH_ARM32
  ctx->arch = YUKIIHOOK_C_ARCH_ARM32;
  ctx->regs.arm32.pc = (uintptr_t)sample;
  ctx->regs.arm32.r[11] = ctx->regs.arm32.sp = (uintptr_t)stack;
#elif YUKIIHOOK_ARCH_X64
  ctx->arch = YUKIIHOOK_C_ARCH_X64;
  ctx->regs.x64.rip = (uintptr_t)sample;
  ctx->regs.x64.rbp = ctx->regs.x64.rsp = (uintptr_t)stack;
#else
  ctx->arch = YUKIIHOOK_C_ARCH_X86;
  ctx->regs.x86.eip = (uintptr_t)sample;
  ctx->regs.x86.ebp = ctx->regs.x86.esp = (uintptr_t)stack;
#endif
}
#endif
