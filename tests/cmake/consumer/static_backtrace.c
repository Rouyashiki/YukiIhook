// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Rouyashiki <https://rouyashiki.org>

#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <unwind.h>
#include <yukiihook.h>

enum { kCallers = 5, kCapacity = 24 };

static void* callers[kCallers];
static uintptr_t reference_sp[kCallers];
static size_t matched;

static _Unwind_Reason_Code collect(struct _Unwind_Context* context, void* unused) {
  (void)unused;
#if YUKIIHOOK_ARCH_ARM32 && !defined(__ARM_DWARF_EH__)
  // GCC EHABI strips the Thumb bit from _Unwind_GetIP and may report no CFA.
  // Read the saved PC and SP directly from the virtual register set.
  const uintptr_t pc = _Unwind_GetGR(context, 15);
  const uintptr_t sp = _Unwind_GetGR(context, 13);
#else
  const uintptr_t pc = _Unwind_GetIP(context);
  const uintptr_t sp = _Unwind_GetCFA(context);
#endif
  if (matched == 0 && pc != (uintptr_t)callers[0]) return _URC_NO_REASON;
  if (pc != (uintptr_t)callers[matched]) return _URC_END_OF_STACK;
  reference_sp[matched++] = sp;
  return matched == kCallers ? _URC_END_OF_STACK : _URC_NO_REASON;
}

__attribute__((noinline)) static int capture(void) {
  callers[0] = __builtin_return_address(0);
  // A realigned i386 frame can use a saved SP instead of EBP + 8.
  // Ask the system unwinder for each caller's CFA at the same call sites.
  _Unwind_Backtrace(collect, NULL);
  if (matched != kCallers) return __LINE__;
  yukiihook_c_backtrace_frame frames[kCapacity] = {0};
  size_t total = 0;
  if (yukiihook_c_backtrace(NULL, YUKIIHOOK_C_BACKTRACE_ACCURATE, frames, kCapacity, &total) !=
      YUKIIHOOK_C_SUCCESS)
    return __LINE__;
  const size_t count = total < kCapacity ? total : kCapacity;
  size_t first = 0;
  while (first < count && frames[first].pc != callers[0]) ++first;
  if (count - first < kCallers) return __LINE__;
  for (size_t i = 0; i < kCallers; ++i) {
    if (frames[first + i].pc != callers[i] || frames[first + i].sp != reference_sp[i])
      return __LINE__;
  }
  return 0;
}

__attribute__((noinline)) static int large_frame(void) {
  callers[1] = __builtin_return_address(0);
  unsigned char buffer[65536 + 19];
  __asm__ volatile("" : : "r"(buffer) : "memory");
  return capture();
}

__attribute__((noinline)) static int aligned_frame(void) {
  callers[2] = __builtin_return_address(0);
  _Alignas(128) unsigned char buffer[128];
  __asm__ volatile("" : : "r"(buffer) : "memory");
  return large_frame();
}

__attribute__((noinline)) static int dynamic_frame(size_t n) {
  callers[3] = __builtin_return_address(0);
  _Alignas(256) unsigned char buffer[n];
  __asm__ volatile("" : : "r"(buffer) : "memory");
  return aligned_frame();
}

__attribute__((noinline)) static int outer_frame(size_t n) {
  callers[4] = __builtin_return_address(0);
  return dynamic_frame(n);
}

#if YUKIIHOOK_ARCH_X64 || YUKIIHOOK_ARCH_X86
static int g_static_non_exec_marker = 1;

__attribute__((noinline)) static int static_hook_target(int x) {
  __asm__ volatile("nop\n\tnop\n\tnop\n\tnop\n\tnop\n\tnop" : "+r"(x) : : "memory");
  return x + 7;
}

__attribute__((noinline)) static int static_hook_repl(int x) { return x + 100; }

__attribute__((noinline)) static int test_static_unwind_provider_registration(void) {
  const yukiihook_c_unwind_provider valid = {
      sizeof(valid), YUKIIHOOK_C_UNWIND_PROVIDER_VERSION,
      _Unwind_GetIP, _Unwind_SetGR,
      _Unwind_SetIP, _Unwind_Resume,
  };
  if (yukiihook_c_register_unwind_provider(&valid) != YUKIIHOOK_C_SUCCESS) return __LINE__;

  yukiihook_c_unwind_provider bad = valid;
  const uintptr_t non_exec_addr = (uintptr_t)&g_static_non_exec_marker;
  memcpy((void*)&bad.resume, &non_exec_addr, sizeof(bad.resume));
  if (yukiihook_c_register_unwind_provider(&bad) == YUKIIHOOK_C_SUCCESS) return __LINE__;

  int (*const target_fn)(int) = static_hook_target;
  int (*const repl_fn)(int) = static_hook_repl;
  void* target_ptr = NULL;
  void* repl_ptr = NULL;
  memcpy((void*)&target_ptr, (const void*)&target_fn, sizeof(target_ptr));
  memcpy((void*)&repl_ptr, (const void*)&repl_fn, sizeof(repl_ptr));

  void* orig = NULL;
  yukiihook_c_hook* hook = NULL;
  if (yukiihook_c_hook_install(target_ptr, repl_ptr, NULL, &orig, &hook) != YUKIIHOOK_C_SUCCESS)
    return __LINE__;
  if (static_hook_target(5) != 105) return __LINE__;
  if (yukiihook_c_hook_uninstall(
          hook, YUKIIHOOK_C_UNHOOK_RESTORE_BYTES | YUKIIHOOK_C_UNHOOK_WAIT_CALLBACKS) !=
      YUKIIHOOK_C_SUCCESS)
    return __LINE__;
  if (static_hook_target(5) != 12) return __LINE__;
  return 0;
}
#endif

int main(int argc, char** argv) {
  (void)argv;
  const int error = outer_frame(512U + ((unsigned)argc & 127U));
  if (error != 0) {
    fprintf(stderr, "Static backtrace mismatch at line %d\n", error);
    return 1;
  }
#if YUKIIHOOK_ARCH_X64 || YUKIIHOOK_ARCH_X86
  const int reg_error = test_static_unwind_provider_registration();
  if (reg_error != 0) {
    fprintf(stderr, "Static unwind provider registration check failed at line %d\n", reg_error);
    return 1;
  }
#endif
  puts("PASS static backtrace matches five system unwinder PCs and CFAs");
  return 0;
}
