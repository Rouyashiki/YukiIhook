// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Rouyashiki <https://rouyashiki.org>

#if defined(__linux__) && !defined(_GNU_SOURCE)
#define _GNU_SOURCE
#endif

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <initializer_list>
#include <memory>
#include <stdexcept>
#include <thread>
#include <utility>
#include <vector>

#if defined(__linux__)
#include <dirent.h>
#include <dlfcn.h>
#include <errno.h>
#include <link.h>
#include <pthread.h>
#include <setjmp.h>
#include <signal.h>
#include <sys/auxv.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>
#if defined(__x86_64__) && defined(__GLIBC__)
#include <ucontext.h>
#endif
#if defined(__x86_64__) || defined(__i386__)
#include <cpuid.h>
#include <unwind.h>
#endif
#endif

#if defined(YUKIIHOOK_TEST_STRICT_GCS_FIBERS) && !defined(__x86_64__) && !defined(__i386__)
#include <unwind.h>
#endif
#if defined(YUKIIHOOK_TEST_STRICT_GCS_FIBERS)
#include "engine/internal_state.hpp"
#endif
#include "test_sanitizers.h"
#include "yukiihook.hpp"

namespace {
using yukiihook::detail::SameFnSignatureIgnoreNoexcept;

template <typename A, typename B>
constexpr bool same_signature =
    SameFnSignatureIgnoreNoexcept<A, B>::value && SameFnSignatureIgnoreNoexcept<B, A>::value;

using Plain = int (*)(int, int);
static_assert(same_signature<Plain, int (*)(int, int) noexcept> &&
              same_signature<int (*)(int, ...), int (*)(int, ...) noexcept> &&
              !same_signature<Plain, int (*)(int, ...) noexcept> &&
              !same_signature<Plain, int (*)(int, long) noexcept> &&
              !same_signature<Plain, long (*)(int, int) noexcept> &&
              !same_signature<void (*)(Plain), void (*)(int (*)(int, int) noexcept)> &&
              !same_signature<void*, void*>);

#if defined(__i386__)
template <bool N>
using Cdecl = int(__attribute__((cdecl)) *)(int, int) noexcept(N);
template <bool N>
using Stdcall = int(__attribute__((stdcall)) *)(int, int) noexcept(N);
template <bool N>
using Fastcall = int(__attribute__((fastcall)) *)(int, int) noexcept(N);
__extension__ template <bool N>
using Thiscall = int(__attribute__((thiscall))*)(int, int) noexcept(N);
template <bool N>
using Regparm3 = int(__attribute__((regparm(3))) *)(int, int) noexcept(N);
template <bool N>
using StdRegparm3 = int(__attribute__((stdcall, regparm(3))) *)(int, int, int, int) noexcept(N);
template <bool N>
using VarRegparm = int(__attribute__((regparm(3))) *)(int, ...) noexcept(N);
static_assert(
    same_signature<Cdecl<true>, Cdecl<false>> && same_signature<Stdcall<true>, Stdcall<false>> &&
    same_signature<Fastcall<true>, Fastcall<false>> &&
    same_signature<Thiscall<true>, Thiscall<false>> &&
    same_signature<Regparm3<true>, Regparm3<false>> &&
    same_signature<StdRegparm3<true>, StdRegparm3<false>> &&
    !same_signature<StdRegparm3<true>, int(__attribute__((regparm(3))) *)(int, int, int, int)> &&
    !same_signature<StdRegparm3<true>,
                    int(__attribute__((stdcall, regparm(2))) *)(int, int, int, int)> &&
    same_signature<VarRegparm<true>, VarRegparm<false>> &&
    !same_signature<VarRegparm<true>, Regparm3<false>> &&
    !same_signature<Cdecl<true>, Stdcall<false>> &&
    !same_signature<Fastcall<true>, Thiscall<false>> &&
    !same_signature<Regparm3<true>, int(__attribute__((regparm(2))) *)(int, int)>);
#elif defined(__x86_64__)
template <bool N>
using MsAbi = int(__attribute__((ms_abi)) *)(int, int) noexcept(N);
template <bool N>
using VarMsAbi = int(__attribute__((ms_abi)) *)(int, ...) noexcept(N);
static_assert(same_signature<MsAbi<true>, MsAbi<false>> &&
              same_signature<VarMsAbi<true>, VarMsAbi<false>> &&
              !same_signature<MsAbi<true>, int(__attribute__((sysv_abi)) *)(int, int)>);
#endif
}  // namespace

extern "C" {
int yukiihook_test_file_backed_add(int a, int b);
int yukiihook_test_concurrent_fn(int x);
void yukiihook_test_set_dlopen_ctor_cb(void (*cb)());
void yukiihook_test_set_dlopen_dtor_cb(void (*cb)(int, uintptr_t));
void* yukiihook_test_get_hidden_fn();
int yukiihook_test_recursive_sum(int n);
void* yukiihook_test_get_batch_fn(unsigned idx);
#if defined(__linux__) && \
    (defined(__aarch64__) || defined(__arm__) || defined(__x86_64__) || defined(__i386__))
int yukiihook_test_ifunc_op(int x);
#endif
#if defined(__aarch64__)
int yukiihook_test_a64_thunk_dst(int x);
int yukiihook_test_a64_thunk(int x);
int yukiihook_test_a64_pcrel_fn(int x);
int yukiihook_test_a64_instr_fn(int a, int b);
void* yukiihook_test_a64_get_instr_mid();
void* yukiihook_test_a64_get_instr_redirect();
void yukiihook_test_a64_tiny_ret();
int yukiihook_test_a64_adjacent_after_tiny(int x);
int yukiihook_test_a64_post_bti_fde(int x);
int yukiihook_test_a64_bti_4b_stub(int x);
int yukiihook_test_a64_after_bti_4b(int x);
void* yukiihook_test_a64_get_post_bti_local();
void* yukiihook_test_a64_get_bti_4b_stripped();
int yukiihook_test_a64_leaf_loop_sum(int n);
int yukiihook_test_a64_nonleaf_loop(int n);
int yukiihook_test_a64_internal_bl_loop(int x);
#elif defined(__arm__)
int yukiihook_test_a32_fn(int x);
int yukiihook_test_thumb_fn(int x);
int yukiihook_test_arm32_thunk_dst(int x);
int yukiihook_test_arm32_thunk(int x);
int yukiihook_test_a32_instr_fn(int a, int b);
void* yukiihook_test_a32_get_instr_mid();
void* yukiihook_test_a32_get_instr_redirect();
int yukiihook_test_t32_instr_fn(int a, int b);
void* yukiihook_test_t32_get_instr_mid();
void* yukiihook_test_t32_get_instr_redirect();
int yukiihook_test_a32_misaligned_sp_fn(int x);
void* yukiihook_test_a32_get_misaligned_mid();
void yukiihook_test_t16_tiny_bx_lr();
int yukiihook_test_t16_adjacent_fn(int x);
int yukiihook_test_t16_leaf_loop_sum(int n);
int yukiihook_test_t16_nonleaf_loop(int x);
int yukiihook_test_a32_nonleaf_loop(int x);
int yukiihook_test_t16_internal_bl_loop(int x);
#endif
}

#define TEST_CHECK(cond)                                                              \
  do {                                                                                \
    if (!(cond)) {                                                                    \
      std::fprintf(stderr, "CHECK FAILED at %s:%d: %s\n", __FILE__, __LINE__, #cond); \
      std::abort();                                                                   \
    }                                                                                 \
  } while (false)

#if (defined(__x86_64__) || defined(__i386__)) && defined(__GNUC__) && !defined(__clang__)
// Generic behavioral fixtures need enough entry bytes for the Intel rel32
// route. Short-instruction rejection has separate architecture-specific tests.
#define TEST_NOINLINE_TARGET __attribute__((noinline, noipa, patchable_function_entry(16, 0)))
#elif defined(__x86_64__) || defined(__i386__)
#define TEST_NOINLINE_TARGET __attribute__((noinline, patchable_function_entry(16, 0)))
#elif defined(__GNUC__) && !defined(__clang__)
#define TEST_NOINLINE_TARGET __attribute__((noinline, noipa))
#else
#define TEST_NOINLINE_TARGET __attribute__((noinline))
#endif

#if YUKIIHOOK_ARCH_SUPPORTED && defined(__linux__)

#if defined(__aarch64__)
#if defined(__clang__)
#define YH_ENGINE_NO_HWASAN __attribute__((no_sanitize("hwaddress")))
#else
#define YH_ENGINE_NO_HWASAN
#endif
extern "C" {
YH_ENGINE_NO_HWASAN __attribute__((visibility("hidden"))) void* yh_engine_x16_orig = nullptr;
}
#undef YH_ENGINE_NO_HWASAN
extern "C" uint64_t yh_engine_call_with_x16(const void* fn, uint64_t arg0, uint64_t x16_val);
extern "C" uint64_t yh_engine_x16_repl(uint64_t arg0);
extern "C" int yh_engine_a64_llsc_inc(int* ptr);
extern "C" uint64_t yh_engine_afp_target(uint64_t x);
extern "C" uint64_t yh_engine_afp_call(uint64_t (*fn)(uint64_t), uint64_t arg, uint64_t fpcr_in,
                                       uint64_t fpsr_in, uint64_t use_sme_sm, uint64_t* fpcr_out,
                                       uint64_t* fpsr_out, uint64_t* svcr_out);

__asm__(
    ".pushsection .text, \"ax\", %progbits\n"
    ".balign 16\n.globl yh_engine_call_with_x16\n.type yh_engine_call_with_x16, %function\n"
    "yh_engine_call_with_x16:\n"
    "  hint #34\n  stp x29, x30, [sp, #-16]!\n  mov x29, sp\n"
    "  mov x9, x0\n  mov x0, x1\n  mov x16, x2\n  blr x9\n"
    "  ldp x29, x30, [sp], #16\n  ret\n"
    ".size yh_engine_call_with_x16, .-yh_engine_call_with_x16\n"
    ".balign 16\n.globl yh_engine_x16_repl\n.type yh_engine_x16_repl, %function\n"
    "yh_engine_x16_repl:\n"
    "  hint #34\n  stp x29, x30, [sp, #-16]!\n  mov x29, sp\n"
    "  adrp x17, yh_engine_x16_orig\n  ldr x17, [x17, :lo12:yh_engine_x16_orig]\n  blr x17\n"
    "  add x0, x0, #1000\n  ldp x29, x30, [sp], #16\n  ret\n"
    ".size yh_engine_x16_repl, .-yh_engine_x16_repl\n"
    ".balign 16\n.globl yh_engine_a64_llsc_inc\n.type yh_engine_a64_llsc_inc, %function\n"
    "yh_engine_a64_llsc_inc:\n"
    "  hint #34\n"
    "1:\n  ldaxr w1, [x0]\n  add w2, w1, #1\n  stlxr w3, w2, [x0]\n  cbnz w3, 1b\n"
    "  mov w0, w1\n  ret\n"
    ".size yh_engine_a64_llsc_inc, .-yh_engine_a64_llsc_inc\n"
    ".balign 16\n.globl yh_engine_afp_target\n.type yh_engine_afp_target, %function\n"
    "yh_engine_afp_target:\n"
    "  hint #34\n  nop\n  nop\n  nop\n  nop\n  nop\n  nop\n  nop\n  nop\n  nop\n"
    "  add x0, x0, #37\n  ret\n"
    ".size yh_engine_afp_target, .-yh_engine_afp_target\n"
    ".balign 16\n.globl yh_engine_afp_call\n.type yh_engine_afp_call, %function\n"
    "yh_engine_afp_call:\n"
    "  hint #34\n  stp x29, x30, [sp, #-128]!\n  mov x29, sp\n"
    "  stp x19, x20, [sp, #16]\n  stp x21, x22, [sp, #32]\n  stp x23, x24, [sp, #48]\n"
    "  stp d8, d9, [sp, #64]\n  stp d10, d11, [sp, #80]\n"
    "  stp d12, d13, [sp, #96]\n  stp d14, d15, [sp, #112]\n"
    "  mov x19, x4\n  mov x20, x5\n  mov x21, x6\n  mov x22, x7\n"
    "  mrs x23, fpcr\n  mrs x24, fpsr\n  cbz x19, 1f\n  .inst 0xd503437f\n"
    "1:\n  msr fpcr, x2\n  msr fpsr, x3\n  mov x8, x0\n  mov x0, x1\n  blr x8\n"
    "  mrs x9, fpcr\n  mrs x10, fpsr\n  mov x11, #0\n  cbz x19, 2f\n"
    "  .inst 0xd53b424b\n  .inst 0xd503427f\n"
    "2:\n  msr fpcr, x23\n  msr fpsr, x24\n"
    "  str x9, [x20]\n  str x10, [x21]\n  str x11, [x22]\n"
    "  ldp d14, d15, [sp, #112]\n  ldp d12, d13, [sp, #96]\n"
    "  ldp d10, d11, [sp, #80]\n  ldp d8, d9, [sp, #64]\n"
    "  ldp x23, x24, [sp, #48]\n  ldp x21, x22, [sp, #32]\n"
    "  ldp x19, x20, [sp, #16]\n  ldp x29, x30, [sp], #128\n  ret\n"
    ".size yh_engine_afp_call, .-yh_engine_afp_call\n"
    ".popsection\n");
#elif defined(__arm__)
extern "C" int yh_engine_a32_llsc_inc(int* ptr);
__asm__(
    ".pushsection .text, \"ax\", %progbits\n.syntax unified\n.arm\n.balign 4\n"
    ".globl yh_engine_a32_llsc_inc\n.type yh_engine_a32_llsc_inc, %function\n"
    "yh_engine_a32_llsc_inc:\n"
    "1:\n  ldrex r1, [r0]\n  add r2, r1, #1\n  strex r3, r2, [r0]\n"
    "  cmp r3, #0\n  bne 1b\n  mov r0, r1\n  bx lr\n"
    ".size yh_engine_a32_llsc_inc, .-yh_engine_a32_llsc_inc\n"
#if defined(__thumb__)
    ".thumb\n"
#endif
    ".popsection\n");
#endif

struct alignas(16) FiberCtx {
#if defined(__x86_64__) && defined(__GLIBC__)
  // glibc switches RSP and SSP together, including cross-thread resumption.
  // makecontext owns a separate shadow mapping; scheduler contexts only borrow
  // the thread's shadow stack and must never release it.
  struct ShadowDeleter {
    size_t size = 0U;
    void operator()(void* address) const { TEST_CHECK(munmap(address, size) == 0); }
  };
  ucontext_t native{};
  std::unique_ptr<void, ShadowDeleter> shadow{nullptr, ShadowDeleter{}};
  void (*entry)(void*) = nullptr;
  void* argument = nullptr;
#elif defined(__aarch64__)
  uint64_t gpr[12]{};
  uint64_t sp = 0U;
  uint64_t vreg[8]{};
#elif defined(__x86_64__)
  uint64_t gpr[6]{};
  uint64_t sp = 0U;
#elif defined(__i386__)
  uint32_t gpr[4]{};
  uint32_t sp = 0U;
#else
  uint32_t gpr[10]{};
  uint64_t vreg[8]{};
#endif
};

extern "C" void yh_engine_fiber_switch(FiberCtx* from, const FiberCtx* to);
extern "C" void yh_engine_fiber_entry();

#if defined(__x86_64__) || defined(__i386__)
struct alignas(64) IntelSimdProbe {
  uint8_t in[64]{};
  uint8_t out[64]{};
  uint64_t fn = 0ULL;
  uint32_t arg = 0U;
  uint32_t mxcsr = 0U;
  uint32_t mask = 0U;
  int32_t rc = 0;
  int32_t level = 0;
};
static_assert(offsetof(IntelSimdProbe, out) == 64U && offsetof(IntelSimdProbe, fn) == 128U &&
              offsetof(IntelSimdProbe, arg) == 136U && offsetof(IntelSimdProbe, mxcsr) == 140U &&
              offsetof(IntelSimdProbe, mask) == 144U && offsetof(IntelSimdProbe, rc) == 148U &&
              offsetof(IntelSimdProbe, level) == 152U);

extern "C" void yh_engine_intel_tiny();
extern "C" int yh_engine_intel_adjacent(int);
extern "C" int yh_engine_intel_callee(int);
extern "C" int yh_engine_intel_nonleaf(int);
extern "C" int yh_engine_intel_thunk(int);
extern "C" int yh_intel_misaligned_call(int (*fn)(int), int arg);
extern "C" void yh_intel_probe_simd_call(IntelSimdProbe* p);
__asm__(
    ".pushsection .text,\"ax\",@progbits\n.balign 16\n"
    ".globl yh_engine_intel_thunk\n.hidden yh_engine_intel_thunk\n"
    ".type yh_engine_intel_thunk,@function\nyh_engine_intel_thunk:\n.cfi_startproc\n"
#if defined(__x86_64__)
    "endbr64\n"
#else
    "endbr32\n"
#endif
    "jmp yh_engine_intel_callee\n.cfi_endproc\n"
    ".size yh_engine_intel_thunk,.-yh_engine_intel_thunk\n.balign 16\n"
    ".globl yh_engine_intel_tiny\n.hidden yh_engine_intel_tiny\n"
    ".type yh_engine_intel_tiny,@function\nyh_engine_intel_tiny:\n.cfi_startproc\n"
#if defined(__x86_64__)
    "endbr64\n"
#else
    "endbr32\n"
#endif
    "nop\nret\n.cfi_endproc\n.size yh_engine_intel_tiny,.-yh_engine_intel_tiny\n"
    ".globl yh_engine_intel_adjacent\n.hidden yh_engine_intel_adjacent\n"
    ".type yh_engine_intel_adjacent,@function\nyh_engine_intel_adjacent:\n.cfi_startproc\n"
#if defined(__x86_64__)
    "endbr64\nleal 7(%rdi),%eax\n"
#else
    "endbr32\nmovl 4(%esp),%eax\naddl $7,%eax\n"
#endif
    "ret\n.cfi_endproc\n.size yh_engine_intel_adjacent,.-yh_engine_intel_adjacent\n"
    ".balign 16\n.globl yh_engine_intel_callee\n.hidden yh_engine_intel_callee\n"
    ".type yh_engine_intel_callee,@function\nyh_engine_intel_callee:\n.cfi_startproc\n"
#if defined(__x86_64__)
    "endbr64\n.rept 16\nnop\n.endr\nleal 7(%rdi),%eax\n"
#else
    "endbr32\n.rept 16\nnop\n.endr\nmovl 4(%esp),%eax\naddl $7,%eax\n"
#endif
    "ret\n.cfi_endproc\n.size yh_engine_intel_callee,.-yh_engine_intel_callee\n"
    ".balign 16\n.globl yh_engine_intel_nonleaf\n.hidden yh_engine_intel_nonleaf\n"
    ".type yh_engine_intel_nonleaf,@function\nyh_engine_intel_nonleaf:\n.cfi_startproc\n"
#if defined(__x86_64__)
    "endbr64\npushq %rbp\n.cfi_def_cfa_offset 16\n.cfi_offset %rbp,-16\n"
    "movq %rsp,%rbp\n.cfi_def_cfa_register %rbp\ncall yh_engine_intel_callee\n"
    "addl $3,%eax\npopq %rbp\n.cfi_def_cfa %rsp,8\n.cfi_restore %rbp\n"
#else
    "endbr32\npushl %ebp\n.cfi_def_cfa_offset 8\n.cfi_offset %ebp,-8\n"
    "movl %esp,%ebp\n.cfi_def_cfa_register %ebp\nsubl $20,%esp\npushl 8(%ebp)\n"
    "call yh_engine_intel_callee\naddl $3,%eax\nleave\n"
    ".cfi_def_cfa %esp,4\n.cfi_restore %ebp\n"
#endif
    "ret\n.cfi_endproc\n.size yh_engine_intel_nonleaf,.-yh_engine_intel_nonleaf\n.balign 16\n"
    ".globl yh_intel_misaligned_call\n.hidden yh_intel_misaligned_call\n"
    ".type yh_intel_misaligned_call,@function\nyh_intel_misaligned_call:\n.cfi_startproc\n"
#if defined(__x86_64__)
    "endbr64\nmovq %rdi,%rax\nmovl %esi,%edi\ncall *%rax\nret\n"
#else
    "endbr32\nmovl 4(%esp),%eax\npushl 8(%esp)\n.cfi_adjust_cfa_offset 4\n"
    "call *%eax\naddl $4,%esp\n.cfi_adjust_cfa_offset -4\nret\n"
#endif
    ".cfi_endproc\n.size yh_intel_misaligned_call,.-yh_intel_misaligned_call\n.balign 16\n"
    ".globl yh_intel_probe_simd_call\n.hidden yh_intel_probe_simd_call\n"
    ".type yh_intel_probe_simd_call,@function\nyh_intel_probe_simd_call:\n.cfi_startproc\n"
#if defined(__x86_64__)
    "endbr64\npushq %rbx\n.cfi_adjust_cfa_offset 8\n.cfi_rel_offset %rbx,0\n"
    "subq $16,%rsp\n.cfi_adjust_cfa_offset 16\nmovq %rdi,%rbx\nstmxcsr (%rsp)\n"
    "movl 152(%rbx),%eax\ncmpl $2,%eax\nje 2f\ncmpl $1,%eax\nje 1f\n"
    "movups (%rbx),%xmm0\nmovups 16(%rbx),%xmm1\nmovups 32(%rbx),%xmm2\nmovups 48(%rbx),%xmm3\njmp "
    "3f\n"
    "1:\nvmovdqu (%rbx),%ymm0\nvmovdqu 32(%rbx),%ymm1\njmp 3f\n"
    "2:\nkmovw 144(%rbx),%k1\nvmovdqu32 (%rbx),%zmm0\n"
    "3:\nldmxcsr 140(%rbx)\nmovl 136(%rbx),%edi\nmovq 128(%rbx),%rax\ncall *%rax\n"
    "movl %eax,148(%rbx)\nstmxcsr 140(%rbx)\n"
    "movl 152(%rbx),%eax\ncmpl $2,%eax\nje 5f\ncmpl $1,%eax\nje 4f\n"
    "movups %xmm0,64(%rbx)\nmovups %xmm1,80(%rbx)\nmovups %xmm2,96(%rbx)\nmovups "
    "%xmm3,112(%rbx)\njmp 6f\n"
    "4:\nvmovdqu %ymm0,64(%rbx)\nvmovdqu %ymm1,96(%rbx)\nvzeroupper\njmp 6f\n"
    "5:\nkmovw %k1,%eax\nmovl %eax,144(%rbx)\nvmovdqu32 %zmm0,64(%rbx)\nvzeroupper\n"
    "6:\nldmxcsr (%rsp)\naddq $16,%rsp\n.cfi_adjust_cfa_offset -16\n"
    "popq %rbx\n.cfi_adjust_cfa_offset -8\n.cfi_restore %rbx\nret\n"
#else
    "endbr32\npushl %ebx\n.cfi_adjust_cfa_offset 4\n.cfi_rel_offset %ebx,0\n"
    "subl $20,%esp\n.cfi_adjust_cfa_offset 20\nmovl 28(%esp),%ebx\nstmxcsr (%esp)\n"
    "movl 152(%ebx),%eax\ncmpl $2,%eax\nje 2f\ncmpl $1,%eax\nje 1f\n"
    "movups (%ebx),%xmm0\nmovups 16(%ebx),%xmm1\nmovups 32(%ebx),%xmm2\nmovups 48(%ebx),%xmm3\njmp "
    "3f\n"
    "1:\nvmovdqu (%ebx),%ymm0\nvmovdqu 32(%ebx),%ymm1\njmp 3f\n"
    "2:\nkmovw 144(%ebx),%k1\nvmovdqu32 (%ebx),%zmm0\n"
    "3:\nldmxcsr 140(%ebx)\npushl 136(%ebx)\n.cfi_adjust_cfa_offset 4\n"
    "call *128(%ebx)\naddl $4,%esp\n.cfi_adjust_cfa_offset -4\n"
    "movl %eax,148(%ebx)\nstmxcsr 140(%ebx)\n"
    "movl 152(%ebx),%eax\ncmpl $2,%eax\nje 5f\ncmpl $1,%eax\nje 4f\n"
    "movups %xmm0,64(%ebx)\nmovups %xmm1,80(%ebx)\nmovups %xmm2,96(%ebx)\nmovups "
    "%xmm3,112(%ebx)\njmp 6f\n"
    "4:\nvmovdqu %ymm0,64(%ebx)\nvmovdqu %ymm1,96(%ebx)\nvzeroupper\njmp 6f\n"
    "5:\nkmovw %k1,%eax\nmovl %eax,144(%ebx)\nvmovdqu32 %zmm0,64(%ebx)\nvzeroupper\n"
    "6:\nldmxcsr (%esp)\naddl $20,%esp\n.cfi_adjust_cfa_offset -20\n"
    "popl %ebx\n.cfi_adjust_cfa_offset -4\n.cfi_restore %ebx\nret\n"
#endif
    ".cfi_endproc\n.size yh_intel_probe_simd_call,.-yh_intel_probe_simd_call\n.popsection\n");
#endif

#if defined(__aarch64__)
__asm__(
    ".pushsection .text, \"ax\", %progbits\n"
    ".balign 16\n.globl yh_engine_fiber_switch\n.type yh_engine_fiber_switch, %function\n"
    "yh_engine_fiber_switch:\n"
    "  hint #34\n  stp x19, x20, [x0, #0]\n  stp x21, x22, [x0, #16]\n"
    "  stp x23, x24, [x0, #32]\n  stp x25, x26, [x0, #48]\n"
    "  stp x27, x28, [x0, #64]\n  stp x29, x30, [x0, #80]\n"
    "  mov x9, sp\n  str x9, [x0, #96]\n"
    "  stp d8, d9, [x0, #104]\n  stp d10, d11, [x0, #120]\n"
    "  stp d12, d13, [x0, #136]\n  stp d14, d15, [x0, #152]\n"
    "  ldp x19, x20, [x1, #0]\n  ldp x21, x22, [x1, #16]\n"
    "  ldp x23, x24, [x1, #32]\n  ldp x25, x26, [x1, #48]\n"
    "  ldp x27, x28, [x1, #64]\n  ldp x29, x30, [x1, #80]\n"
    "  ldr x9, [x1, #96]\n  mov sp, x9\n"
    "  ldp d8, d9, [x1, #104]\n  ldp d10, d11, [x1, #120]\n"
    "  ldp d12, d13, [x1, #136]\n  ldp d14, d15, [x1, #152]\n  ret\n"
    ".size yh_engine_fiber_switch, .-yh_engine_fiber_switch\n"
    ".balign 16\n.globl yh_engine_fiber_entry\n.type yh_engine_fiber_entry, %function\n"
    "yh_engine_fiber_entry:\n"
    "  .cfi_startproc\n  .cfi_undefined x30\n  hint #34\n"
    "  stp xzr, xzr, [sp, #-16]!\n  mov x29, #0\n  mov x0, x19\n  blr x20\n  brk #1\n"
    "  .cfi_endproc\n.size yh_engine_fiber_entry, .-yh_engine_fiber_entry\n.popsection\n");
#elif defined(__arm__)
__asm__(
    ".pushsection .text, \"ax\", %progbits\n.syntax unified\n.arm\n"
    ".balign 16\n.globl yh_engine_fiber_switch\n.type yh_engine_fiber_switch, %function\n"
    "yh_engine_fiber_switch:\n"
    "  stmia r0, {r4-r11}\n  mov r2, sp\n  str r2, [r0, #32]\n  str lr, [r0, #36]\n"
    "  add r2, r0, #40\n  vstmia r2, {d8-d15}\n"
    "  ldmia r1, {r4-r11}\n  ldr r2, [r1, #32]\n  mov sp, r2\n  ldr lr, [r1, #36]\n"
    "  add r2, r1, #40\n  vldmia r2, {d8-d15}\n  bx lr\n"
    ".size yh_engine_fiber_switch, .-yh_engine_fiber_switch\n"
    ".balign 16\n.globl yh_engine_fiber_entry\n.type yh_engine_fiber_entry, %function\n"
    "yh_engine_fiber_entry:\n"
    "  .fnstart\n  .cantunwind\n"
    "  mov r7, #0\n  mov r11, #0\n"
    "  mov r0, r4\n  blx r5\n  .inst 0xe7f000f0\n  .fnend\n"
    ".size yh_engine_fiber_entry, .-yh_engine_fiber_entry\n"
#if defined(__thumb__)
    ".thumb\n"
#endif
    ".popsection\n");
#elif defined(__x86_64__) && defined(__GLIBC__)
extern "C" void yh_engine_fiber_switch(FiberCtx* from, const FiberCtx* to) {
  TEST_CHECK(swapcontext(&from->native, &to->native) == 0);
}

void glibc_fiber_entry(unsigned low, unsigned high) {
  auto* context = reinterpret_cast<FiberCtx*>(uintptr_t{low} | (uintptr_t{high} << 32U));
  context->entry(context->argument);
  TEST_CHECK(false && "fiber entry must yield before returning");
}
#elif defined(__x86_64__)
__asm__(
    ".pushsection .text,\"ax\",@progbits\n"
    ".balign 16\n.globl yh_engine_fiber_switch\n.type yh_engine_fiber_switch,@function\n"
    "yh_engine_fiber_switch:\n.cfi_startproc\nendbr64\n"
    "movq %rbx,0(%rdi)\nmovq %rbp,8(%rdi)\nmovq %r12,16(%rdi)\n"
    "movq %r13,24(%rdi)\nmovq %r14,32(%rdi)\nmovq %r15,40(%rdi)\n"
    "movq %rsp,48(%rdi)\n"
    "movq 0(%rsi),%rbx\nmovq 8(%rsi),%rbp\nmovq 16(%rsi),%r12\n"
    "movq 24(%rsi),%r13\nmovq 32(%rsi),%r14\nmovq 40(%rsi),%r15\n"
    "movq 48(%rsi),%rsp\nret\n.cfi_endproc\n"
    ".size yh_engine_fiber_switch,.-yh_engine_fiber_switch\n"
    ".balign 16\n.globl yh_engine_fiber_entry\n.type yh_engine_fiber_entry,@function\n"
    "yh_engine_fiber_entry:\n.cfi_startproc\n.cfi_undefined %rip\nendbr64\n"
    "xorl %ebp,%ebp\nmovq %r12,%rdi\nsubq $8,%rsp\ncall *%r13\nud2\n"
    ".cfi_endproc\n.size yh_engine_fiber_entry,.-yh_engine_fiber_entry\n.popsection\n");
#elif defined(__i386__)
__asm__(
    ".pushsection .text,\"ax\",@progbits\n"
    ".balign 16\n.globl yh_engine_fiber_switch\n.type yh_engine_fiber_switch,@function\n"
    "yh_engine_fiber_switch:\n.cfi_startproc\nendbr32\n"
    "movl 4(%esp),%eax\nmovl 8(%esp),%edx\n"
    "movl %ebx,0(%eax)\nmovl %ebp,4(%eax)\nmovl %esi,8(%eax)\n"
    "movl %edi,12(%eax)\nmovl %esp,16(%eax)\n"
    "movl 0(%edx),%ebx\nmovl 4(%edx),%ebp\nmovl 8(%edx),%esi\n"
    "movl 12(%edx),%edi\nmovl 16(%edx),%esp\nret\n.cfi_endproc\n"
    ".size yh_engine_fiber_switch,.-yh_engine_fiber_switch\n"
    ".balign 16\n.globl yh_engine_fiber_entry\n.type yh_engine_fiber_entry,@function\n"
    "yh_engine_fiber_entry:\n.cfi_startproc\n.cfi_undefined %eip\nendbr32\n"
    "xorl %ebp,%ebp\nsubl $8,%esp\npushl %esi\ncall *%edi\nud2\n"
    ".cfi_endproc\n.size yh_engine_fiber_entry,.-yh_engine_fiber_entry\n.popsection\n");
#endif

#endif  // YUKIIHOOK_ARCH_SUPPORTED && defined(__linux__)

namespace {

#if defined(__SANITIZE_ADDRESS__) || defined(__SANITIZE_THREAD__)
#define YUKIIHOOK_TEST_SANITIZER 1
#elif defined(__has_feature)
#if __has_feature(address_sanitizer) || __has_feature(hwaddress_sanitizer) || \
    __has_feature(thread_sanitizer)
#define YUKIIHOOK_TEST_SANITIZER 1
#else
#define YUKIIHOOK_TEST_SANITIZER 0
#endif
#else
#define YUKIIHOOK_TEST_SANITIZER 0
#endif

template <typename Fn>
void* fn_to_void(Fn fn) noexcept {
  return reinterpret_cast<void*>(reinterpret_cast<uintptr_t>(fn));
}

#if defined(__linux__)

template <typename Ptr>
uintptr_t code_address(Ptr ptr) noexcept {
  const auto pc = reinterpret_cast<uintptr_t>(yukiihook::strip_pac(ptr));
#if YUKIIHOOK_ARCH_ARM32
  return pc & ~uintptr_t{1};
#else
  return pc;
#endif
}

bool object_tag_may_be_unavailable() {
#if defined(__aarch64__)
  constexpr unsigned long kHwcap2Mte = 1UL << 18U;
  return (getauxval(AT_HWCAP2) & kHwcap2Mte) != 0U &&
         !yukiihook::has_feature(yukiihook::Feature::kSignalGuard);
#else
  return false;
#endif
}

bool running_under_qemu_linux_user() {
  if (std::getenv("YUKIIHOOK_UNDER_QEMU") != nullptr) return true;
  DIR* dir = opendir("/proc/self/task");
  if (dir == nullptr) return false;
  unsigned total = 0U;
  bool saw_qemu_comm = false;
  while (const dirent* ent = readdir(dir)) {
    if (ent->d_name[0] < '0' || ent->d_name[0] > '9') continue;
    ++total;
    char path[300]{};
    std::snprintf(path, sizeof(path), "/proc/self/task/%s/comm", ent->d_name);
    if (FILE* f = std::fopen(path, "r")) {
      char comm[64]{};
      if (std::fgets(comm, sizeof(comm), f) != nullptr && std::strncmp(comm, "qemu-", 5U) == 0) {
        saw_qemu_comm = true;
      }
      std::fclose(f);
    }
  }
  closedir(dir);
  return total > 1U && saw_qemu_comm;
}

bool addr_is_mapped_in_proc_maps(uintptr_t addr) {
  FILE* f = std::fopen("/proc/self/maps", "r");
  TEST_CHECK(f != nullptr);
  char line[512]{};
  bool found = false;
  while (std::fgets(line, sizeof(line), f) != nullptr) {
    unsigned long long lo = 0ULL;
    unsigned long long hi = 0ULL;
    if (std::sscanf(line, "%llx-%llx", &lo, &hi) == 2) {
      if (addr >= static_cast<uintptr_t>(lo) && addr < static_cast<uintptr_t>(hi)) {
        found = true;
        break;
      }
    }
  }
  std::fclose(f);
  return found;
}

void* open_sibling_dso(const char* name) {
  void* h = dlopen(name, RTLD_NOW | RTLD_LOCAL);
  if (h == nullptr) {
    char rel[256]{};
    std::snprintf(rel, sizeof(rel), "./%s", name);
    h = dlopen(rel, RTLD_NOW | RTLD_LOCAL);
  }
  return h;
}

#if !YUKIIHOOK_TEST_SANITIZER
sigjmp_buf g_host_segv_jmp{};
std::atomic<uint32_t> g_host_segv_hits{0U};

void host_mock_sigchain_segv(int, siginfo_t*, void*) {
  g_host_segv_hits.fetch_add(1U, std::memory_order_relaxed);
  siglongjmp(g_host_segv_jmp, 1);
}
#endif

void test_embedded_host_dso_unmap_retirement(bool under_qemu) {
  using EmbedEntryFn = int (*)(void*, int, uintptr_t*);
  const size_t ps = static_cast<size_t>(sysconf(_SC_PAGESIZE));
  void* guard_page = mmap(nullptr, ps, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  TEST_CHECK(guard_page != MAP_FAILED);

#if !YUKIIHOOK_TEST_SANITIZER
  struct sigaction host_sa{}, prev_segv{};
  host_sa.sa_sigaction = host_mock_sigchain_segv;
  sigemptyset(&host_sa.sa_mask);
  host_sa.sa_flags = SA_SIGINFO;
  TEST_CHECK(sigaction(SIGSEGV, &host_sa, &prev_segv) == 0);
#endif

  const char* dso_names[2] = {
      "libyukiihook_embed_host_default.so",
      "libyukiihook_embed_host_stealth.so",
  };
  for (const char* dso_name : dso_names) {
    for (unsigned iter = 0U; iter != 8U; ++iter) {
      void* dso = open_sibling_dso(dso_name);
      void* sym = dso != nullptr ? dlsym(dso, "yh_embed_host_exercise_and_retire") : nullptr;
      TEST_CHECK(dso != nullptr && sym != nullptr);
      auto entry_fn = reinterpret_cast<EmbedEntryFn>(reinterpret_cast<uintptr_t>(sym));

      uintptr_t dso_code_addr = 0U;
      TEST_CHECK(entry_fn(fn_to_void(yukiihook_test_file_backed_add), under_qemu ? 1 : 0,
                          &dso_code_addr) == 0 &&
                 yukiihook_test_file_backed_add(3, 4) == 7 && dso_code_addr != 0U &&
                 addr_is_mapped_in_proc_maps(dso_code_addr) && dlclose(dso) == 0);

#if !YUKIIHOOK_TEST_SANITIZER
      TEST_CHECK(!addr_is_mapped_in_proc_maps(dso_code_addr));
      const uint32_t before_hits = g_host_segv_hits.load(std::memory_order_relaxed);
      if (sigsetjmp(g_host_segv_jmp, 1) == 0) {
        volatile uint8_t sink = *static_cast<const volatile uint8_t*>(guard_page);
        (void)sink;
      }
      TEST_CHECK(g_host_segv_hits.load(std::memory_order_relaxed) == before_hits + 1U);

      if ((iter & 3U) == 0U) {
        const pid_t pid = fork();
        TEST_CHECK(pid >= 0);
        if (pid == 0) _exit(yukiihook_test_file_backed_add(3, 4) == 7 ? 0 : 91);
        int status = 0;
        pid_t wrc = -1;
        do wrc = waitpid(pid, &status, 0);
        while (wrc < 0 && errno == EINTR);
        TEST_CHECK(wrc == pid && WIFEXITED(status) && WEXITSTATUS(status) == 0);
      }
#endif
    }
  }

#if !YUKIIHOOK_TEST_SANITIZER
  TEST_CHECK(sigaction(SIGSEGV, &prev_segv, nullptr) == 0);
#endif
  TEST_CHECK(munmap(guard_page, ps) == 0);
}

#endif  // defined(__linux__)

#if YUKIIHOOK_ARCH_SUPPORTED && defined(__linux__)

using AddFn = int (*)(int, int);
using UnaryFn = int (*)(int);
using VoidFn = void (*)();
using DlopenFn = void* (*)(const char*, int);
using DlsymFn = void* (*)(void*, const char*);

bool drain_and_wait_idle() {
  for (int i = 0; i < 500; ++i) {
    yukiihook::drain_retired(true);
    if (yukiihook::is_idle()) return true;
    usleep(200);
  }
  yukiihook::drain_retired(true);
  return yukiihook::is_idle();
}

yukiihook::PatchBackend make_qemu_quiesced_backend() {
  yukiihook::PatchBackend be{};
  be.kind = yukiihook::BackendKind::kKernel;
  be.capabilities = yukiihook::BackendCapabilities::kNoUserspaceQuiesce;
  be.patch_checked = [](uintptr_t addr, const void* exp, const void* rep, size_t len, uint32_t fl,
                        void* ud) -> uint8_t {
    return yukiihook_c_userspace_patch_checked(addr, exp, rep, len,
                                               fl | YUKIIHOOK_C_PATCH_FLAG_QUIESCED, ud);
  };
  return be;
}

TEST_NOINLINE_TARGET int target_calc(int a, int b) {
  __asm__ volatile("" : "+r"(a), "+r"(b) : : "memory");
  return a * 10 + b;
}
TEST_NOINLINE_TARGET double target_fp_add(double a, double b) {
  volatile double va = a;
  volatile double vb = b;
  return va + vb;
}
TEST_NOINLINE_TARGET float target_f32_mul(float a, float b) {
  volatile float va = a;
  volatile float vb = b;
  return va * vb;
}
#if defined(__aarch64__)
TEST_NOINLINE_TARGET uint64_t target_sum12_u64(uint64_t a0, uint64_t a1, uint64_t a2, uint64_t a3,
                                               uint64_t a4, uint64_t a5, uint64_t a6, uint64_t a7,
                                               uint64_t a8, uint64_t a9, uint64_t a10,
                                               uint64_t a11) {
  volatile uint64_t acc = a0 + a1 + a2 + a3 + a4 + a5 + a6 + a7;
  return acc + a8 * 2ULL + a9 * 3ULL + a10 * 5ULL + a11 * 7ULL;
}
#endif

yukiihook::OriginalSlot<AddFn> g_orig_add;
yukiihook::OriginalSlot<UnaryFn> g_orig_unary;
yukiihook::OriginalSlot<UnaryFn> g_orig_thunk;
yukiihook::OriginalSlot<UnaryFn> g_orig_ifunc;
yukiihook::OriginalSlot<UnaryFn> g_chain_lifo_1;
yukiihook::OriginalSlot<UnaryFn> g_chain_lifo_2;

TEST_NOINLINE_TARGET int repl_add_1000(int a, int b) {
  return call_generated_entry(g_orig_add.load(), a, b) + 1000;
}
TEST_NOINLINE_TARGET int repl_unary_100(int x) {
  return call_generated_entry(g_orig_unary.load(), x) + 100;
}
TEST_NOINLINE_TARGET int repl_thunk_200(int x) {
  return call_generated_entry(g_orig_thunk.load(), x) + 200;
}
TEST_NOINLINE_TARGET int repl_ifunc_300(int x) {
  return call_generated_entry(g_orig_ifunc.load(), x) + 300;
}
TEST_NOINLINE_TARGET int repl_chain_10(int x) {
  return call_generated_entry(g_chain_lifo_1.load(), x) + 10;
}
TEST_NOINLINE_TARGET int repl_chain_20(int x) {
  return call_generated_entry(g_chain_lifo_2.load(), x) + 20;
}

struct ClosureCtx {
  int bias = 0;
  uintptr_t last_caller = 0U;
};

TEST_NOINLINE_TARGET int repl_closure_calc(int a, int b) {
  auto* ctx = yukiihook::current_hook_data<ClosureCtx>();
  auto orig = yukiihook::current_original<AddFn>();
  TEST_CHECK(ctx != nullptr && orig != nullptr);
  ctx->last_caller = reinterpret_cast<uintptr_t>(yukiihook::current_caller_address());
  return call_generated_entry(orig, a, b) + ctx->bias;
}

TEST_NOINLINE_TARGET int call_target_calc_wrapper(int a, int b) {
  __asm__ volatile("" : "+r"(a), "+r"(b) : : "memory");
  int r = target_calc(a, b);
  __asm__ volatile("" : "+r"(r) : : "memory");
  return r;
}

std::atomic<void*> g_wait_next1{nullptr}, g_wait_next2{nullptr};
std::atomic<bool> g_in_wait_cb{false}, g_release_wait_cb{false}, g_wait_cb_done{false};

TEST_NOINLINE_TARGET int wait_cb_target(int x) {
  __asm__ volatile("" : "+r"(x) : : "memory");
  return x + 19;
}
TEST_NOINLINE_TARGET int wait_cb_repl1(int x) {
  g_in_wait_cb.store(true, std::memory_order_release);
  while (!g_release_wait_cb.load(std::memory_order_acquire)) std::this_thread::yield();
  auto next = reinterpret_cast<UnaryFn>(
      reinterpret_cast<uintptr_t>(g_wait_next1.load(std::memory_order_acquire)));
  const int r = call_generated_entry(next, x) + 10;
  g_wait_cb_done.store(true, std::memory_order_release);
  return r;
}
TEST_NOINLINE_TARGET int wait_cb_repl2(int x) {
  auto next = reinterpret_cast<UnaryFn>(
      reinterpret_cast<uintptr_t>(g_wait_next2.load(std::memory_order_acquire)));
  return call_generated_entry(next, x) + 20;
}

yukiihook::OriginalSlot<UnaryFn> g_orig_rec_sum;
std::atomic<uint32_t> g_rec_hits{0U};
TEST_NOINLINE_TARGET int repl_rec_sum(int n) {
  g_rec_hits.fetch_add(1U, std::memory_order_relaxed);
  return call_generated_entry(g_orig_rec_sum.load(), n) + 100;
}

struct InstrState {
  int expected_a = 0;
  int expected_b = 0;
  uintptr_t redirect_pc = 0U;
  uint32_t hits = 0U;
};

#if defined(__aarch64__)
void a64_mid_instr_cb(yukiihook_c_register_context* ctx, void* raw) {
  auto* st = static_cast<InstrState*>(raw);
  ++st->hits;
  uint64_t d0_lo = 0ULL, d0_hi = 0ULL;
  std::memcpy(&d0_lo, ctx->regs.arm64.q[0], 8U);
  std::memcpy(&d0_hi, ctx->regs.arm64.q[0] + 8U, 8U);
  TEST_CHECK(static_cast<int>(d0_lo) == st->expected_a &&
             static_cast<int>(d0_hi) == st->expected_b);
  d0_lo += 10ULL;
  std::memcpy(ctx->regs.arm64.q[0], &d0_lo, 8U);
  if (st->redirect_pc != 0U) ctx->regs.arm64.pc = st->redirect_pc;
}
#elif defined(__arm__)
void arm32_mid_instr_cb(yukiihook_c_register_context* ctx, void* raw) {
  auto* st = static_cast<InstrState*>(raw);
  ++st->hits;
  const uint64_t d0 = ctx->regs.arm32.d[0];
  TEST_CHECK(static_cast<int>(d0 & 0xffffffffU) == st->expected_a &&
             static_cast<int>(d0 >> 32U) == st->expected_b);
  ctx->regs.arm32.d[0] = (d0 & 0xffffffff00000000ULL) | ((d0 + 10ULL) & 0xffffffffULL);
  if (st->redirect_pc != 0U) ctx->regs.arm32.pc = static_cast<uint32_t>(st->redirect_pc);
}
void arm32_misaligned_sp_cb(yukiihook_c_register_context* ctx, void* raw) {
  uintptr_t cur_sp = 0U;
  __asm__ volatile("mov %0, sp" : "=r"(cur_sp));
  TEST_CHECK((cur_sp & 7U) == 0U && (ctx->regs.arm32.sp & 7U) == 4U);
  ctx->regs.arm32.r[0] += 10U;
  ++(*static_cast<uint32_t*>(raw));
}
#endif

void test_direct_closure_chain_listener_instrument_and_slots(bool under_qemu) {
  // 1. Direct install, CoW page discard, hidden stripped fn bounds, IFUNC, and follow_thunk.
  TEST_CHECK(yukiihook_test_file_backed_add(3, 4) == 7);
  auto h_add = yukiihook::install(yukiihook_test_file_backed_add, repl_add_1000, &g_orig_add);
  TEST_CHECK(h_add.ok() && yukiihook_test_file_backed_add(3, 4) == 1007);
  auto st_add = h_add.value.status();
  TEST_CHECK(st_add.ok() && st_add.value.active &&
             st_add.value.phase == yukiihook::HookPhase::kInstalled);
  TEST_CHECK(h_add.value.uninstall(yukiihook::UnhookMode::kRestoreBytes |
                                   yukiihook::UnhookMode::kDiscardCowPages) ==
             yukiihook::Error::kSuccess);
  TEST_CHECK(yukiihook_test_file_backed_add(3, 4) == 7);

  auto hidden_fn =
      reinterpret_cast<UnaryFn>(reinterpret_cast<uintptr_t>(yukiihook_test_get_hidden_fn()));
  TEST_CHECK(hidden_fn(9) == 42);
  auto h_hid = yukiihook::install(hidden_fn, repl_unary_100, &g_orig_unary);
  TEST_CHECK(h_hid.ok() && hidden_fn(9) == 142);
  TEST_CHECK(h_hid.value.uninstall() == yukiihook::Error::kSuccess && hidden_fn(9) == 42);

  TEST_CHECK(yukiihook_test_ifunc_op(5) == 29);
  auto h_ifunc = yukiihook::install(yukiihook_test_ifunc_op, repl_ifunc_300, &g_orig_ifunc);
  TEST_CHECK(h_ifunc.ok() && yukiihook_test_ifunc_op(5) == 329);
  TEST_CHECK(h_ifunc.value.uninstall() == yukiihook::Error::kSuccess &&
             yukiihook_test_ifunc_op(5) == 29);

  yukiihook::InstallOptions thunk_opts{};
  thunk_opts.follow_thunk = true;
#if defined(__aarch64__)
  auto h_th =
      yukiihook::install(yukiihook_test_a64_thunk, repl_thunk_200, &g_orig_thunk, thunk_opts);
  TEST_CHECK(h_th.ok() && yukiihook_test_a64_thunk(4) == 219 &&
             yukiihook_test_a64_thunk_dst(4) == 219);
  TEST_CHECK(h_th.value.uninstall() == yukiihook::Error::kSuccess &&
             yukiihook_test_a64_thunk(4) == 19);
#elif defined(__arm__)
  auto h_th =
      yukiihook::install(yukiihook_test_arm32_thunk, repl_thunk_200, &g_orig_thunk, thunk_opts);
  TEST_CHECK(h_th.ok() && yukiihook_test_arm32_thunk(4) == 221 &&
             yukiihook_test_arm32_thunk_dst(4) == 221);
  TEST_CHECK(h_th.value.uninstall() == yukiihook::Error::kSuccess &&
             yukiihook_test_arm32_thunk(4) == 21);
#elif defined(__x86_64__) || defined(__i386__)
  auto h_th = yukiihook::install(yh_engine_intel_thunk, repl_thunk_200, &g_orig_thunk, thunk_opts);
  TEST_CHECK(h_th.ok() && yh_engine_intel_thunk(4) == 211 && yh_engine_intel_callee(4) == 211);
  TEST_CHECK(h_th.value.uninstall() == yukiihook::Error::kSuccess &&
             yh_engine_intel_thunk(4) == 11);
#endif

  // 2. Closure hook (current_hook_data, current_original, current_caller_address) & NO_REENTRANT.
  ClosureCtx cctx{500, 0U};
  yukiihook::InstallOptions proxy_opts{};
  proxy_opts.safe_reclaim_proxy = true;
  auto h_cl = yukiihook::install_closure(target_calc, repl_closure_calc, &cctx, proxy_opts);
  TEST_CHECK(h_cl.ok() && call_target_calc_wrapper(3, 4) == 534);
  const uintptr_t wrapper_base = code_address(&call_target_calc_wrapper);
  const uintptr_t caller_pc = code_address(reinterpret_cast<void*>(cctx.last_caller));
  TEST_CHECK(caller_pc >= wrapper_base && caller_pc < wrapper_base + 128U);
  TEST_CHECK(h_cl.value.uninstall() == yukiihook::Error::kSuccess && target_calc(3, 4) == 34);

  yukiihook::InstallOptions nr_opts{};
  nr_opts.no_reentrant = true;
  nr_opts.safe_reclaim_proxy = true;
  g_rec_hits.store(0U, std::memory_order_relaxed);
  auto h_nr =
      yukiihook::install(yukiihook_test_recursive_sum, repl_rec_sum, &g_orig_rec_sum, nr_opts);
  TEST_CHECK(h_nr.ok() && yukiihook_test_recursive_sum(5) == 115 && g_rec_hits.load() == 1U);
  TEST_CHECK(h_nr.value.uninstall() == yukiihook::Error::kSuccess &&
             yukiihook_test_recursive_sum(5) == 15);

  // 3. LIFO & CHAIN_APPEND FIFO chain_hook + UNHOOK_WAIT_CALLBACKS relay fence.
  TEST_CHECK(yukiihook::chain_hook(yukiihook_test_concurrent_fn, repl_chain_10, &g_chain_lifo_1) ==
             yukiihook::Error::kSuccess);
  TEST_CHECK(yukiihook::chain_hook(yukiihook_test_concurrent_fn, repl_chain_20, &g_chain_lifo_2) ==
             yukiihook::Error::kSuccess);
  TEST_CHECK(yukiihook_test_concurrent_fn(5) == 36);
  TEST_CHECK(yukiihook::chain_unhook(yukiihook_test_concurrent_fn, repl_chain_10) ==
             yukiihook::Error::kSuccess);
  TEST_CHECK(yukiihook_test_concurrent_fn(5) == 26);
  TEST_CHECK(yukiihook::chain_unhook(yukiihook_test_concurrent_fn) == yukiihook::Error::kSuccess);
  TEST_CHECK(yukiihook_test_concurrent_fn(5) == 6);

  static uint32_t s_fifo_order = 0U;
  s_fifo_order = 0U;
  int id1 = 1, id2 = 2;
  auto fifo_node_fn = +[](int x) -> int {
    const int id = *yukiihook::current_hook_data<int>();
    s_fifo_order = s_fifo_order * 10U + static_cast<uint32_t>(id);
    return call_generated_entry(yukiihook::current_original<UnaryFn>(), x) + id * 100;
  };
  yukiihook::InstallOptions append_opts{};
  append_opts.chain_append = true;
  append_opts.safe_reclaim_proxy = true;
  auto fn1 =
      yukiihook::chain_hook_closure(yukiihook_test_concurrent_fn, fifo_node_fn, &id1, append_opts);
  auto fn2 =
      yukiihook::chain_hook_closure(yukiihook_test_concurrent_fn, fifo_node_fn, &id2, append_opts);
  TEST_CHECK(fn1.ok() && fn2.ok() && yukiihook_test_concurrent_fn(5) == 306 && s_fifo_order == 12U);
  TEST_CHECK(fn1.value.unhook() == yukiihook::Error::kSuccess &&
             fn2.value.unhook() == yukiihook::Error::kSuccess);

  if (!under_qemu && !YUKIIHOOK_TEST_TSAN) {
    g_in_wait_cb.store(false);
    g_release_wait_cb.store(false);
    g_wait_cb_done.store(false);
    yukiihook_c_install_options wopts{};
    yukiihook_c_install_options_init(&wopts);
    wopts.flags |= YUKIIHOOK_C_INSTALL_SAFE_RECLAIM_PROXY;
    void *wn1 = nullptr, *wn2 = nullptr;
    TEST_CHECK(yukiihook_c_chain_hook(fn_to_void(wait_cb_target), fn_to_void(wait_cb_repl2), &wopts,
                                      &wn2) == YUKIIHOOK_C_SUCCESS);
    g_wait_next2.store(wn2, std::memory_order_release);
    TEST_CHECK(yukiihook_c_chain_hook(fn_to_void(wait_cb_target), fn_to_void(wait_cb_repl1), &wopts,
                                      &wn1) == YUKIIHOOK_C_SUCCESS);
    g_wait_next1.store(wn1, std::memory_order_release);

    std::atomic<int> peer_res{0};
    std::thread caller([&]() { peer_res.store(wait_cb_target(1), std::memory_order_release); });
    while (!g_in_wait_cb.load(std::memory_order_acquire)) std::this_thread::yield();
    std::thread releaser([&]() {
      usleep(3000);
      g_release_wait_cb.store(true, std::memory_order_release);
    });
    TEST_CHECK(yukiihook::chain_unhook(
                   wait_cb_target, wait_cb_repl1,
                   yukiihook::UnhookMode::kRestoreBytes | yukiihook::UnhookMode::kWaitCallbacks) ==
                   yukiihook::Error::kSuccess &&
               g_wait_cb_done.load(std::memory_order_acquire));
    releaser.join(), caller.join();
    TEST_CHECK(peer_res.load(std::memory_order_acquire) == 50 &&
               yukiihook::chain_unhook(wait_cb_target) == yukiihook::Error::kSuccess);
  }
#if YUKIIHOOK_TEST_TSAN
  std::puts("SKIP concurrent chain restore: TSan signal proxy cannot certify native peer PCs");
#endif

  // 4. InvocationListener: UNIGNORABLE under ThreadIgnoreGuard, NO_SIMD, FILTER_TID, short-circuit.
  if (yukiihook::has_feature(yukiihook::Feature::kInvocationListener)) {
    struct ListenerProbe {
      uint32_t normal_hits = 0U, unign_hits = 0U, tid_hits = 0U;
    } lp{};
    yukiihook::InvocationListener ls_norm{}, ls_unign{}, ls_tid{};
    ls_norm.flags = yukiihook::ListenerFlags::kNoSimd;
    ls_norm.user_data = ls_unign.user_data = ls_tid.user_data = &lp;
    ls_norm.on_enter = [](yukiihook_c_invocation_context* ctx) {
      ++static_cast<ListenerProbe*>(ctx->listener_user_data)->normal_hits;
    };
    ls_unign.flags = yukiihook::ListenerFlags::kUnignorable;
    ls_unign.on_enter = [](yukiihook_c_invocation_context* ctx) {
      ++static_cast<ListenerProbe*>(ctx->listener_user_data)->unign_hits;
    };
    ls_tid.flags = yukiihook::ListenerFlags::kFilterTid;
    ls_tid.target_tid = static_cast<int32_t>(syscall(SYS_gettid));
    ls_tid.on_leave = [](yukiihook_c_invocation_context* ctx) {
      ++static_cast<ListenerProbe*>(ctx->listener_user_data)->tid_hits;
    };
    auto l1 = yukiihook::attach(target_calc, ls_norm),
         l2 = yukiihook::attach(target_calc, ls_unign), l3 = yukiihook::attach(target_calc, ls_tid);
    TEST_CHECK(l1.ok() && l2.ok() && l3.ok() && target_calc(2, 3) == 23 && lp.normal_hits == 1U &&
               lp.unign_hits == 1U && lp.tid_hits == 1U);
    {
      yukiihook::ThreadIgnoreGuard guard;
      TEST_CHECK(yukiihook::is_current_thread_ignored() && target_calc(2, 3) == 23 &&
                 lp.normal_hits == 1U && lp.unign_hits == 2U && lp.tid_hits == 1U);
    }
#if YUKIIHOOK_TEST_TSAN
    std::puts("SKIP listener peer invocation followed by restore: TSan signal proxy persists");
#else
    std::thread([&]() { TEST_CHECK(target_calc(2, 3) == 23); }).join();
    TEST_CHECK(lp.normal_hits == 2U && lp.unign_hits == 3U && lp.tid_hits == 1U);
#endif
    TEST_CHECK(l1.value.detach() == yukiihook::Error::kSuccess &&
               l2.value.detach() == yukiihook::Error::kSuccess &&
               l3.value.detach() == yukiihook::Error::kSuccess);

    // Short-circuit return_early (int, double, float).
    auto sc_int = [](yukiihook_c_invocation_context* c) {
      TEST_CHECK(yukiihook::return_early(c, 777) == yukiihook::Error::kSuccess);
    };
    auto sc_f64 = [](yukiihook_c_invocation_context* c) {
      TEST_CHECK(yukiihook::return_early(c, 42.5) == yukiihook::Error::kSuccess);
    };
    auto sc_f32 = [](yukiihook_c_invocation_context* c) {
      TEST_CHECK(yukiihook::return_early(c, 9.5f) == yukiihook::Error::kSuccess);
    };
    yukiihook::InvocationListener sc{};
    sc.on_enter = sc_int;
    auto l_sci = yukiihook::attach(target_calc, sc);
    sc.on_enter = sc_f64;
    auto l_scd = yukiihook::attach(target_fp_add, sc);
    sc.on_enter = sc_f32;
    auto l_scf = yukiihook::attach(target_f32_mul, sc);
    TEST_CHECK(l_sci.ok() && target_calc(1, 2) == 777 &&
               l_sci.value.detach() == yukiihook::Error::kSuccess && l_scd.ok() &&
               target_fp_add(1.0, 2.0) == 42.5 &&
               l_scd.value.detach() == yukiihook::Error::kSuccess && l_scf.ok() &&
               target_f32_mul(2.0f, 3.0f) == 9.5f &&
               l_scf.value.detach() == yukiihook::Error::kSuccess);
  }

  // 5. Instruction instrument (GPR + FP + PC redirect + ARMv9 FEAT_AFP / SME Streaming Mode).
  if (yukiihook::has_feature(yukiihook::Feature::kInstrument)) {
#if defined(__aarch64__)
    {
      InstrState st{};
      auto ih = yukiihook::instrument(yukiihook_test_a64_get_instr_mid(), a64_mid_instr_cb, &st);
      st.expected_a = 5, st.expected_b = 6;
      TEST_CHECK(ih.ok() && yukiihook_test_a64_instr_fn(5, 6) == 127 && st.hits == 1U);
      st.redirect_pc = reinterpret_cast<uintptr_t>(yukiihook_test_a64_get_instr_redirect());
      TEST_CHECK(yukiihook_test_a64_instr_fn(5, 6) == 777 && st.hits == 2U &&
                 ih.value.uninstall() == yukiihook::Error::kSuccess &&
                 yukiihook_test_a64_instr_fn(5, 6) == 117);

      const unsigned long hwcap2 = getauxval(AT_HWCAP2);
      const bool has_afp = (hwcap2 & (1UL << 20U)) != 0UL, has_sme = (hwcap2 & (1UL << 23U)) != 0UL;
      if (has_afp && yukiihook::has_feature(yukiihook::Feature::kInvocationListener)) {
        uint32_t afp_hits = 0U;
        yukiihook::InvocationListener afp_ls{};
        afp_ls.user_data = &afp_hits;
        afp_ls.on_enter = [](yukiihook_c_invocation_context* ctx) {
          __asm__ volatile("movi v0.2d, #0\n  msr fpcr, xzr\n  msr fpsr, xzr" ::: "v0");
          ++(*static_cast<uint32_t*>(ctx->listener_user_data));
        };
        afp_ls.on_leave = [](yukiihook_c_invocation_context* ctx) {
          __asm__ volatile("movi v0.2d, #0\n  msr fpcr, xzr\n  msr fpsr, xzr" ::: "v0");
          *static_cast<uint32_t*>(ctx->listener_user_data) += 10U;
        };
        auto alh = yukiihook::attach(yh_engine_afp_target, afp_ls);
        const uintptr_t mid_nop =
            (reinterpret_cast<uintptr_t>(yukiihook::strip_pac(&yh_engine_afp_target)) &
             ~uintptr_t{1}) +
            20U;
        auto aih = yukiihook::instrument(
            reinterpret_cast<void*>(mid_nop),
            [](yukiihook_c_register_context*, void* d) {
              __asm__ volatile("movi v0.2d, #0\n  msr fpcr, xzr\n  msr fpsr, xzr" ::: "v0");
              *static_cast<uint32_t*>(d) += 100U;
            },
            &afp_hits);
        TEST_CHECK(alh.ok() && aih.ok());
        uint64_t base_fpcr = 0ULL;
        __asm__ volatile("mrs %0, fpcr" : "=r"(base_fpcr));
        const uint64_t want_fpcr = base_fpcr | 0x7ULL, want_fpsr = 1ULL << 27U;
        for (uint64_t sm_mode : {uint64_t{0ULL}, uint64_t{has_sme ? 1ULL : 0ULL}}) {
          afp_hits = 0U;
          uint64_t got_fpcr = 0ULL, got_fpsr = 0ULL, got_svcr = 0ULL;
          TEST_CHECK(yh_engine_afp_call(&yh_engine_afp_target, 100ULL, want_fpcr, want_fpsr,
                                        sm_mode, &got_fpcr, &got_fpsr, &got_svcr) == 137ULL &&
                     afp_hits == 111U && (got_fpcr & 0x7ULL) == 0x7ULL &&
                     (got_fpsr & want_fpsr) == want_fpsr &&
                     (sm_mode == 0ULL || (got_svcr & 1ULL) == 1ULL));
          if (!has_sme) break;
        }
        TEST_CHECK(aih.value.uninstall() == yukiihook::Error::kSuccess &&
                   alh.value.detach() == yukiihook::Error::kSuccess);
      }
    }
#elif defined(__arm__)
    {
      InstrState st{};
      auto ih_a =
          yukiihook::instrument(yukiihook_test_a32_get_instr_mid(), arm32_mid_instr_cb, &st);
      st.expected_a = 5, st.expected_b = 6;
      TEST_CHECK(ih_a.ok() && yukiihook_test_a32_instr_fn(5, 6) == 127 && st.hits == 1U);
      st.redirect_pc = reinterpret_cast<uintptr_t>(yukiihook_test_a32_get_instr_redirect());
      TEST_CHECK(yukiihook_test_a32_instr_fn(5, 6) == 777 && st.hits == 2U &&
                 ih_a.value.uninstall() == yukiihook::Error::kSuccess);

      st = {};
      auto ih_t =
          yukiihook::instrument(yukiihook_test_t32_get_instr_mid(), arm32_mid_instr_cb, &st);
      st.expected_a = 5, st.expected_b = 8;
      TEST_CHECK(ih_t.ok() && yukiihook_test_t32_instr_fn(5, 8) == 229 && st.hits == 1U);
      st.expected_b = 6,
      st.redirect_pc = reinterpret_cast<uintptr_t>(yukiihook_test_t32_get_instr_redirect());
      TEST_CHECK(yukiihook_test_t32_instr_fn(5, 6) == 777 && st.hits == 2U &&
                 ih_t.value.uninstall() == yukiihook::Error::kSuccess);

      uint32_t mis_hits = 0U;
      auto ih_sp = yukiihook::instrument(yukiihook_test_a32_get_misaligned_mid(),
                                         arm32_misaligned_sp_cb, &mis_hits);
      TEST_CHECK(ih_sp.ok() && yukiihook_test_a32_misaligned_sp_fn(7) == 18 && mis_hits == 1U &&
                 ih_sp.value.uninstall() == yukiihook::Error::kSuccess);
    }
#endif
  }

  // 6. SlotInterceptor (Closure, Chain with kChainAppend, Listener).
  if (yukiihook::has_feature(yukiihook::Feature::kSlotInterceptor)) {
    auto sn_fn = +[](int x) -> int {
      return call_generated_entry(yukiihook::current_original<UnaryFn>(), x) +
             *yukiihook::current_hook_data<int>();
    };
    int bonus = 400;
    auto sc = yukiihook::create_slot_closure(sn_fn, &bonus);
    TEST_CHECK(sc.ok());
    *sc.value.original_slot() = fn_to_void(yukiihook_test_concurrent_fn);
    auto sfn = reinterpret_cast<UnaryFn>(reinterpret_cast<uintptr_t>(sc.value.stub_entry()));
    TEST_CHECK(call_generated_entry(sfn, 7) == 408 && sc.value.active_calls().value == 0U &&
               sc.value.release() == yukiihook::Error::kSuccess);

    auto sch = yukiihook::create_slot_chain();
    TEST_CHECK(sch.ok());
    *sch.value.original_slot() = fn_to_void(yukiihook_test_concurrent_fn);
    int b1 = 100, b2 = 200;
    auto sn1 = sch.value.add_chain_node(fn_to_void(sn_fn), &b1, yukiihook::SlotFlags::kChainAppend);
    auto sn2 = sch.value.add_chain_node(fn_to_void(sn_fn), &b2, yukiihook::SlotFlags::kChainAppend);
    TEST_CHECK(sn1.ok() && sn2.ok());
    auto cfn = reinterpret_cast<UnaryFn>(reinterpret_cast<uintptr_t>(sch.value.stub_entry()));
    TEST_CHECK(call_generated_entry(cfn, 7) == 308 &&
               sch.value.remove_chain_node(sn1.value) == yukiihook::Error::kSuccess &&
               call_generated_entry(cfn, 7) == 208 &&
               sch.value.release() == yukiihook::Error::kSuccess);

    if (yukiihook::has_feature(yukiihook::Feature::kInvocationListener)) {
      uint32_t sl_hits = 0U;
      auto sl = yukiihook::create_slot_listener();
      TEST_CHECK(sl.ok());
      *sl.value.original_slot() = fn_to_void(yukiihook_test_concurrent_fn);
      yukiihook::InvocationListener sl_spec{};
      sl_spec.user_data = &sl_hits;
      sl_spec.on_enter = [](yukiihook_c_invocation_context* ctx) {
        ++(*static_cast<uint32_t*>(ctx->listener_user_data));
      };
      sl_spec.on_leave = [](yukiihook_c_invocation_context* ctx) {
        *static_cast<uint32_t*>(ctx->listener_user_data) += 10U;
      };
      auto sln = sl.value.add_listener(sl_spec);
      TEST_CHECK(sln.ok());
      auto lfn = reinterpret_cast<UnaryFn>(reinterpret_cast<uintptr_t>(sl.value.stub_entry()));
      TEST_CHECK(call_generated_entry(lfn, 7) == 8 && sl_hits == 11U &&
                 sl.value.remove_listener(sln.value) == yukiihook::Error::kSuccess &&
                 sl.value.release() == yukiihook::Error::kSuccess);
    }
  }

  TEST_CHECK(drain_and_wait_idle());
}

// Debug builds can leave original function pointers in the fixture's stack
// slots after the handles are gone. Check retirement after that frame exits.
__attribute__((noinline)) void run_transactions_commit_abort_and_raii() {
  static yukiihook::OriginalSlot<UnaryFn> s_batch_origs[8];
  static int s_batch_ids[8] = {0, 1, 2, 3, 4, 5, 6, 7};
  auto batch_repl = +[](int x) -> int {
    const int idx = *yukiihook::current_hook_data<int>();
    return call_generated_entry(s_batch_origs[idx].load(), x) + 1000;
  };

  // 1. Batch commit across 8 targets + cross-thread uncommitted append kConcurrentUnsafe check.
  std::vector<yukiihook::Hook> hooks;
  {
    yukiihook::Transaction tx;
    TEST_CHECK(tx.active());
    for (unsigned i = 0U; i < 8U; ++i) {
      s_batch_origs[i].clear();
      yukiihook::InstallOptions opts{};
      opts.pre_publish_trampoline_slot = s_batch_origs[i].output_address();
      auto h = yukiihook::install_closure(yukiihook_test_get_batch_fn(i), fn_to_void(batch_repl),
                                          &s_batch_ids[i], opts);
      TEST_CHECK(h.ok());
      auto bfn =
          reinterpret_cast<UnaryFn>(reinterpret_cast<uintptr_t>(yukiihook_test_get_batch_fn(i)));
      TEST_CHECK(bfn(3) == static_cast<int>((3 + i + 1U) * 2U));
      hooks.push_back(std::move(h.value));
    }

    yukiihook::OriginalSlot<AddFn> tx_chain_orig;
    TEST_CHECK(yukiihook::chain_hook(target_calc, repl_add_1000, &tx_chain_orig) ==
               yukiihook::Error::kSuccess);
#if YUKIIHOOK_TEST_TSAN
    std::puts("SKIP transaction peer append probe: TSan signal proxy prevents subsequent commit");
#else
    yukiihook::Error peer_direct_err = yukiihook::Error::kSuccess;
    yukiihook::Error peer_chain_err = yukiihook::Error::kSuccess;
    std::thread([&]() {
      peer_direct_err = yukiihook::install_closure(yukiihook_test_get_batch_fn(0U),
                                                   fn_to_void(batch_repl), &s_batch_ids[0])
                            .error;
      yukiihook::OriginalSlot<AddFn> p_orig;
      peer_chain_err =
          yukiihook::chain_hook(target_calc, +[](int a, int b) { return a + b; }, &p_orig);
    }).join();
    TEST_CHECK(peer_direct_err == yukiihook::Error::kAlreadyHooked &&
               peer_chain_err == yukiihook::Error::kConcurrentUnsafe);
#endif
    TEST_CHECK(yukiihook::chain_unhook(target_calc, repl_add_1000) == yukiihook::Error::kSuccess);
    TEST_CHECK(tx.commit() == yukiihook::Error::kSuccess);
  }
  for (unsigned i = 0U; i < 8U; ++i) {
    auto bfn =
        reinterpret_cast<UnaryFn>(reinterpret_cast<uintptr_t>(yukiihook_test_get_batch_fn(i)));
    TEST_CHECK(bfn(3) == static_cast<int>((3 + i + 1U) * 2U) + 1000);
  }
  hooks.clear();

  // 2. Explicit abort() and RAII scope-exit rollback, plus handle retention on failed uninstall.
  constexpr auto kRetainFlags =
      yukiihook::UnhookMode::kDiscardCowPages | yukiihook::UnhookMode::kBypassOnForeignOverwrite;
  auto dummy_calc = +[](int a, int b) { return a + b + 999; };
  void* const sentinel = reinterpret_cast<void*>(uintptr_t{0xdeadU});
  void* pre_pub = sentinel;
  {
    yukiihook::Transaction tx;
    yukiihook::InstallOptions opts{};
    opts.pre_publish_trampoline_slot = &pre_pub;
    auto h = yukiihook::install(fn_to_void(target_calc), fn_to_void(dummy_calc), opts);
    TEST_CHECK(h.ok() && pre_pub != nullptr && pre_pub != sentinel && target_calc(2, 3) == 23 &&
               tx.abort() == yukiihook::Error::kSuccess && pre_pub == sentinel &&
               target_calc(2, 3) == 23 &&
               h.value.uninstall(kRetainFlags) == yukiihook::Error::kInvalidArgument &&
               h.value.valid() && h.value.uninstall() == yukiihook::Error::kSuccess &&
               !h.value.valid());
  }
  {
    yukiihook::Transaction tx_drop;
    auto h_drop = yukiihook::install(fn_to_void(target_calc), fn_to_void(dummy_calc));
    TEST_CHECK(h_drop.ok() && tx_drop.abort() == yukiihook::Error::kSuccess &&
               h_drop.value.uninstall(kRetainFlags) == yukiihook::Error::kInvalidArgument &&
               h_drop.value.valid());
  }
  {
    yukiihook::Transaction tx_chain;
    auto cnode = yukiihook::chain_hook_closure(target_calc, dummy_calc, nullptr);
    TEST_CHECK(cnode.ok() && tx_chain.abort() == yukiihook::Error::kSuccess &&
               cnode.value.unhook(kRetainFlags) == yukiihook::Error::kInvalidArgument &&
               cnode.value.valid() && cnode.value.unhook() == yukiihook::Error::kSuccess &&
               !cnode.value.valid());
  }
  {
    yukiihook::Transaction raii_tx;
    auto h = yukiihook::install(fn_to_void(target_calc), fn_to_void(dummy_calc));
    TEST_CHECK(h.ok() && target_calc(2, 3) == 23);
  }
  TEST_CHECK(target_calc(2, 3) == 23);
}

void test_transactions_commit_abort_and_raii() {
  run_transactions_commit_abort_and_raii();
  TEST_CHECK(drain_and_wait_idle());
}

sigjmp_buf g_sigill_resethand_jmp{};
std::atomic<uint32_t> g_sigill_resethand_hits{0U};
void sigill_resethand_handler(int, siginfo_t*, void*) {
  g_sigill_resethand_hits.fetch_add(1U, std::memory_order_relaxed);
  siglongjmp(g_sigill_resethand_jmp, 1);
}

void test_arch_edges_tiny_whole_func_trap_and_stubs(bool under_qemu) {
  const auto qemu_be = make_qemu_quiesced_backend();

  // 1. Adjacent 4B/2B tiny functions (SYMBOL_TOO_SHORT without trap vs allow_trap preserving
  // neighbor).
  static std::atomic<uint32_t> s_tiny_hits{0U};
  static yukiihook::OriginalSlot<VoidFn> s_tiny_orig;
  s_tiny_hits.store(0U, std::memory_order_relaxed);
  auto tiny_repl = +[]() {
    s_tiny_hits.fetch_add(1U, std::memory_order_relaxed);
    call_generated_entry(s_tiny_orig.load());
  };
  yukiihook::InstallOptions no_trap_opts{}, trap_opts{};
  no_trap_opts.prefer_relative = trap_opts.prefer_relative = false;
  trap_opts.allow_trap = true;
#if defined(__aarch64__)
  const auto tiny_fn = yukiihook_test_a64_tiny_ret;
  const auto adj_fn = yukiihook_test_a64_adjacent_after_tiny;
#elif defined(__arm__)
  const auto tiny_fn = yukiihook_test_t16_tiny_bx_lr;
  const auto adj_fn = yukiihook_test_t16_adjacent_fn;
#elif defined(__x86_64__) || defined(__i386__)
  const auto tiny_fn = yh_engine_intel_tiny;
  const auto adj_fn = yh_engine_intel_adjacent;
#endif
  TEST_CHECK(yukiihook::install(tiny_fn, tiny_repl, &s_tiny_orig, no_trap_opts).error ==
             yukiihook::Error::kSymbolTooShort);
  if (yukiihook::has_feature(yukiihook::Feature::kTrapHook)) {
    auto ht = yukiihook::install(tiny_fn, tiny_repl, &s_tiny_orig, trap_opts);
    TEST_CHECK(ht.ok());
    tiny_fn();
    TEST_CHECK(s_tiny_hits.load() == 1U && adj_fn(5) == 12 &&
               ht.value.uninstall() == yukiihook::Error::kSuccess && adj_fn(5) == 12);
  }
#if defined(__aarch64__)
  // Bionic-style ARM64 assembly functions emit `bti c` before `.cfi_startproc` (FDE at +4).
  {
    static yukiihook::OriginalSlot<UnaryFn> s_pb_orig;
    static void* s_pb_chain_orig = nullptr;
    auto pb_repl = +[](int x) { return call_generated_entry(s_pb_orig.load(), x) + 100; };
    auto pb_chain_repl = +[](int x) {
      return reinterpret_cast<UnaryFn>(__atomic_load_n(&s_pb_chain_orig, __ATOMIC_ACQUIRE))(x) +
             200;
    };
    yukiihook::InstallDiagnostics pb_diag{};
    yukiihook::InstallOptions pb_opts{};
    pb_opts.prefer_relative = true;
    pb_opts.diagnostics = &pb_diag;
    if (under_qemu) pb_opts.backend_override = &qemu_be;
    auto h_exp = yukiihook::install(yukiihook_test_a64_post_bti_fde, pb_repl, &s_pb_orig, pb_opts);
    TEST_CHECK(h_exp.ok() && pb_diag.symbol_bound == 24U &&
               yukiihook_test_a64_post_bti_fde(10) == 113 &&
               yukiihook_test_a64_post_bti_fde(-10) == 107 &&
               h_exp.value.uninstall() == yukiihook::Error::kSuccess &&
               yukiihook_test_a64_post_bti_fde(10) == 13);

    void* local_post_bti = yukiihook_test_a64_get_post_bti_local();
    auto local_fn = reinterpret_cast<UnaryFn>(local_post_bti);
    yukiihook_c_install_diagnostics c_diag{};
    c_diag.struct_size = sizeof(c_diag);
    yukiihook_c_install_options c_opts{};
    yukiihook_c_install_options_init(&c_opts);
    c_opts.flags = YUKIIHOOK_C_INSTALL_PREFER_RELATIVE;
    c_opts.diagnostics = &c_diag;
    yukiihook_c_patch_backend c_qemu_be{sizeof(c_qemu_be),
                                        static_cast<uint32_t>(qemu_be.kind),
                                        qemu_be.patch_checked,
                                        qemu_be.discard_cow,
                                        qemu_be.user_data,
                                        qemu_be.capabilities,
                                        0U,
                                        nullptr,
                                        nullptr};
    if (under_qemu) c_opts.backend_override = &c_qemu_be;
    TEST_CHECK(yukiihook_c_chain_hook(local_post_bti, reinterpret_cast<void*>(pb_chain_repl),
                                      &c_opts, &s_pb_chain_orig) == YUKIIHOOK_C_SUCCESS &&
               c_diag.symbol_bound == 24U && local_fn(10) == 215 && local_fn(-10) == 205 &&
               yukiihook_c_chain_unhook(local_post_bti, reinterpret_cast<void*>(pb_chain_repl),
                                        YUKIIHOOK_C_UNHOOK_RESTORE_BYTES) == YUKIIHOOK_C_SUCCESS &&
               local_fn(10) == 15);
    // Genuine 4-byte BTI fallthrough stubs before an adjacent function at +4 remain rejected.
    TEST_CHECK(
        yukiihook::install(yukiihook_test_a64_bti_4b_stub, pb_repl, &s_pb_orig, pb_opts).error ==
            yukiihook::Error::kSymbolTooShort &&
        yukiihook_test_a64_after_bti_4b(4) == 13 &&
        yukiihook_c_chain_hook(yukiihook_test_a64_get_bti_4b_stripped(),
                               reinterpret_cast<void*>(pb_chain_repl), &c_opts,
                               &s_pb_chain_orig) == YUKIIHOOK_C_SYMBOL_TOO_SHORT);
  }
#endif

  // 2. WHOLE_FUNC live execution (leaf loop, non-leaf BL loop, and multithreaded LL/SC increment).
  static yukiihook::OriginalSlot<UnaryFn> s_wf_orig;
  auto wf_repl = +[](int x) { return call_generated_entry(s_wf_orig.load(), x) + 1000; };
  yukiihook::InstallOptions wf_opts{};
  wf_opts.prefer_relative = false;
  if (under_qemu) wf_opts.backend_override = &qemu_be;
#if defined(__aarch64__) || defined(__arm__)
#if defined(__aarch64__)
  const auto wf_leaf_fn = yukiihook_test_a64_leaf_loop_sum,
             wf_nl_fn = yukiihook_test_a64_nonleaf_loop,
             wf_bad_fn = yukiihook_test_a64_internal_bl_loop;
  constexpr int kWfNlArg = 2, kWfNlExp = 1023;
  const auto llsc_fn = yh_engine_a64_llsc_inc;
  constexpr auto kLlscPath = yukiihook::SelectedPath::kA64WholeFunc;
#else
  const auto wf_leaf_fn = yukiihook_test_t16_leaf_loop_sum,
             wf_nl_fn = yukiihook_test_t16_nonleaf_loop,
             wf_bad_fn = yukiihook_test_t16_internal_bl_loop;
  constexpr int kWfNlArg = 1, kWfNlExp = 1031;
  const auto llsc_fn = yh_engine_a32_llsc_inc;
  constexpr auto kLlscPath = yukiihook::SelectedPath::kA32WholeFunc;
#endif
  if (!under_qemu) {
    auto h_leaf = yukiihook::install(wf_leaf_fn, wf_repl, &s_wf_orig, wf_opts);
    TEST_CHECK(h_leaf.ok() && wf_leaf_fn(5) == 1015 &&
               h_leaf.value.uninstall() == yukiihook::Error::kSuccess);
    auto h_nl = yukiihook::install(wf_nl_fn, wf_repl, &s_wf_orig, wf_opts);
    TEST_CHECK(h_nl.ok() && wf_nl_fn(kWfNlArg) == kWfNlExp &&
               h_nl.value.uninstall() == yukiihook::Error::kSuccess);
  }
  TEST_CHECK(!yukiihook::install(wf_bad_fn, wf_repl, &s_wf_orig, wf_opts).ok());
  static yukiihook::OriginalSlot<int (*)(int*)> s_llsc_orig;
  static std::atomic<int> s_llsc_calls{0};
  s_llsc_calls.store(0);
  yukiihook::InstallDiagnostics llsc_diag{};
  yukiihook::InstallOptions llsc_opts{};
  if (under_qemu) llsc_opts.backend_override = &qemu_be;
  llsc_opts.diagnostics = &llsc_diag;
  auto h_llsc = yukiihook::install(
      llsc_fn,
      +[](int* p) {
        s_llsc_calls.fetch_add(1, std::memory_order_relaxed);
        return call_generated_entry(s_llsc_orig.load(), p);
      },
      &s_llsc_orig, llsc_opts);
  TEST_CHECK(h_llsc.ok() && llsc_diag.selected_path == kLlscPath);
  int counter = 0;
  std::thread ts[4];
  for (auto& th : ts) {
    th = std::thread([&]() {
      for (int i = 0; i < 1000; ++i) (void)llsc_fn(&counter);
    });
  }
  for (auto& th : ts) th.join();
  TEST_CHECK(counter == 4000 && s_llsc_calls.load() == 4000 &&
             h_llsc.value.uninstall() == yukiihook::Error::kSuccess);
#elif defined(__x86_64__) || defined(__i386__)
  auto h_nl = yukiihook::install(yh_engine_intel_nonleaf, wf_repl, &s_wf_orig, wf_opts);
  TEST_CHECK(h_nl.ok() && yh_engine_intel_nonleaf(5) == 1015 &&
             h_nl.value.uninstall() == yukiihook::Error::kSuccess);
#endif

  // 3. UDF trap fallback + SA_RESETHAND SIGILL chaining coexistence.
  if (yukiihook::has_feature(yukiihook::Feature::kTrapHook)) {
    struct sigaction sa_new{}, sa_prev{};
    sa_new.sa_sigaction = sigill_resethand_handler;
    sigemptyset(&sa_new.sa_mask);
    sa_new.sa_flags = SA_SIGINFO | SA_RESETHAND;
    TEST_CHECK(sigaction(SIGILL, &sa_new, &sa_prev) == 0);

    yukiihook::InstallOptions ftrap{};
    ftrap.allow_trap = ftrap.force_trap = true;
    auto h_ft = yukiihook::install(target_calc, repl_add_1000, &g_orig_add, ftrap);
    TEST_CHECK(h_ft.ok() && target_calc(2, 5) == 1025);
    const size_t ps = static_cast<size_t>(sysconf(_SC_PAGESIZE));
    void* ud_page = mmap(nullptr, ps, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    TEST_CHECK(ud_page != MAP_FAILED);
#if defined(__aarch64__)
    const uint32_t bad_udf = 0x0000deadU;
#elif defined(__x86_64__) || defined(__i386__)
    const uint8_t bad_udf[2] = {0x0f, 0x0b};
#else
    const uint32_t bad_udf = 0xe7fdeadfU;
#endif
    std::memcpy(ud_page, &bad_udf, sizeof(bad_udf));
    __builtin___clear_cache(static_cast<char*>(ud_page), static_cast<char*>(ud_page) + 16U);
    TEST_CHECK(mprotect(ud_page, ps, PROT_READ | PROT_EXEC) == 0);
    g_sigill_resethand_hits.store(0U, std::memory_order_relaxed);
    if (sigsetjmp(g_sigill_resethand_jmp, 1) == 0)
      call_generated_entry(reinterpret_cast<VoidFn>(reinterpret_cast<uintptr_t>(ud_page)));
    TEST_CHECK(g_sigill_resethand_hits.load() == 1U && target_calc(2, 5) == 1025 &&
               h_ft.value.uninstall() == yukiihook::Error::kSuccess);
    (void)sigaction(SIGILL, &sa_prev, nullptr);
    TEST_CHECK(munmap(ud_page, ps) == 0);
  }

  // 4. Foreign stub inspection, stacking, and penetrate_foreign_stub.
  {
    const size_t ps = static_cast<size_t>(sysconf(_SC_PAGESIZE));
    void* page = mmap(nullptr, ps, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    TEST_CHECK(page != MAP_FAILED);
    auto* bytes = static_cast<uint8_t*>(page);
#if defined(__aarch64__)
    const uint32_t dst_fn[3] = {0xd503245fU, 0x11001c00U, 0xd65f03c0U};
    std::memcpy(bytes + 128U, dst_fn, sizeof(dst_fn));
    const uint64_t dst_addr = reinterpret_cast<uint64_t>(bytes + 128U);
    const uint32_t stub_w[2] = {0x58000050U, 0xd61f0200U};
    std::memcpy(bytes, stub_w, sizeof(stub_w));
    std::memcpy(bytes + 8U, &dst_addr, sizeof(dst_addr));
#elif defined(__x86_64__)
    std::memset(bytes + 128U, 0x90, 20U);
    const uint8_t dst_fn[] = {0xf3, 0x0f, 0x1e, 0xfa, 0x8d, 0x47, 0x07, 0xc3};
    std::memcpy(bytes + 140U, dst_fn, sizeof(dst_fn));
    const uint8_t stub[] = {0xff, 0x25, 0, 0, 0, 0};
    const uintptr_t dst_addr = reinterpret_cast<uintptr_t>(bytes + 128U);
    std::memcpy(bytes, stub, sizeof(stub));
    std::memcpy(bytes + sizeof(stub), &dst_addr, sizeof(dst_addr));
#elif defined(__i386__)
    std::memset(bytes + 128U, 0x90, 20U);
    const uint8_t dst_fn[] = {0x8b, 0x44, 0x24, 0x04, 0x83, 0xc0, 0x07, 0xc3};
    std::memcpy(bytes + 140U, dst_fn, sizeof(dst_fn));
    const uint8_t stub[] = {0xff, 0x25};
    const uintptr_t slot_addr = reinterpret_cast<uintptr_t>(bytes + 64U),
                    dst_addr = reinterpret_cast<uintptr_t>(bytes + 128U);
    std::memcpy(bytes, stub, sizeof(stub));
    std::memcpy(bytes + sizeof(stub), &slot_addr, sizeof(slot_addr));
    std::memcpy(bytes + 64U, &dst_addr, sizeof(dst_addr));
#else
    const uint32_t dst_fn[2] = {0xe2800007U, 0xe12fff1eU};
    std::memcpy(bytes + 128U, dst_fn, sizeof(dst_fn));
    const uint32_t dst_addr = static_cast<uint32_t>(reinterpret_cast<uintptr_t>(bytes + 128U));
    const uint32_t ldr_pc = 0xe51ff004U;
    std::memcpy(bytes, &ldr_pc, 4U);
    std::memcpy(bytes + 4U, &dst_addr, 4U);
#endif
    const uintptr_t stub_entry = reinterpret_cast<uintptr_t>(bytes);
    __builtin___clear_cache(reinterpret_cast<char*>(bytes), reinterpret_cast<char*>(bytes + 256U));
    TEST_CHECK(mprotect(page, ps, PROT_READ | PROT_EXEC) == 0);
    auto stub_fn = reinterpret_cast<UnaryFn>(stub_entry);
    const auto sinfo = yukiihook::inspect_target_stub(reinterpret_cast<const void*>(stub_entry));
    TEST_CHECK(call_generated_entry(stub_fn, 5) == 12 && sinfo.ok() &&
               sinfo.value.kind == YUKIIHOOK_C_STUB_LITERAL_JUMP);

    static yukiihook::OriginalSlot<UnaryFn> s_stub_orig;
    yukiihook::InstallDiagnostics stub_diag{};
    yukiihook::InstallOptions sopts{};
    sopts.diagnostics = &stub_diag;
    if (under_qemu) sopts.backend_override = &qemu_be;
    auto hs = yukiihook::install(
        stub_fn, +[](int x) { return call_generated_entry(s_stub_orig.load(), x) + 100; },
        &s_stub_orig, sopts);
    TEST_CHECK(hs.ok() && stub_diag.resolved_target == bytes &&
               call_generated_entry(stub_fn, 5) == 112 &&
               hs.value.uninstall() == yukiihook::Error::kSuccess &&
               call_generated_entry(stub_fn, 5) == 12);

    sopts.follow_thunk = true;
    sopts.penetrate_foreign_stub = true;
    auto hp = yukiihook::install(
        stub_fn, +[](int x) { return call_generated_entry(s_stub_orig.load(), x) + 200; },
        &s_stub_orig, sopts);
    TEST_CHECK(hp.ok() && stub_diag.resolved_target == bytes + 128U &&
               call_generated_entry(stub_fn, 5) == 212 &&
               hp.value.uninstall() == yukiihook::Error::kSuccess &&
               call_generated_entry(stub_fn, 5) == 12 && munmap(page, ps) == 0);
  }

#if defined(__aarch64__)
  // 5. ARM64 BTI c + live-in x16, 4096B interior-branch scan, PAC canonicalization, XOM live hook.
  {
    const size_t ps = static_cast<size_t>(sysconf(_SC_PAGESIZE));
    void* mem = mmap(nullptr, ps, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    TEST_CHECK(mem != MAP_FAILED);
    auto* code = static_cast<uint8_t*>(mem);
    const uint32_t fn_x16_live[8] = {0xd503245fU, 0x8b0a0129U, 0x8b0c016bU, 0x8b0e01adU,
                                     0x8b0f0129U, 0x8b100000U, 0xd2800011U, 0xd65f03c0U};
    const uint32_t fn_all_live[7] = {0xd503245fU, 0x8b0a0129U, 0x8b0c016bU, 0x8b0e01adU,
                                     0x8b0f0129U, 0x8b100000U, 0x8b110000U};
    std::memcpy(code, fn_x16_live, sizeof(fn_x16_live));
    std::memcpy(code + 256U, fn_all_live, sizeof(fn_all_live));
    const uint32_t nop = 0xd503201fU, ret_w = 0xd65f03c0U, b_back = 0x17fffe0dU;
    std::fill_n(reinterpret_cast<uint32_t*>(code + 256U + sizeof(fn_all_live)),
                (300U - sizeof(fn_all_live)) / 4U, nop);
    std::memcpy(code + 256U + 300U, &ret_w, 4U);
    std::fill_n(reinterpret_cast<uint32_t*>(code + 1024U), 500U, nop);
    std::memcpy(code + 1024U + 2000U, &b_back, 4U);
    std::memcpy(code + 1024U + 2004U, &ret_w, 4U);
    __builtin___clear_cache(reinterpret_cast<char*>(code), reinterpret_cast<char*>(code + ps));
    TEST_CHECK(mprotect(mem, ps, PROT_READ | PROT_EXEC) == 0 &&
               yh_engine_call_with_x16(code, 10ULL, 77ULL) == 87ULL);

    yh_engine_x16_orig = nullptr;
    yukiihook::InstallOptions bti_opts{};
    bti_opts.prefer_relative = false;
    if (under_qemu) bti_opts.backend_override = &qemu_be;
    bti_opts.pre_publish_trampoline_slot = &yh_engine_x16_orig;
    auto h_ok = yukiihook::install(code, fn_to_void(yh_engine_x16_repl), bti_opts);
    TEST_CHECK(h_ok.ok());
    yh_engine_x16_orig = h_ok.value.original();
    TEST_CHECK(yh_engine_call_with_x16(code, 10ULL, 77ULL) == 1087ULL);
    TEST_CHECK(h_ok.value.uninstall() == yukiihook::Error::kSuccess &&
               yh_engine_call_with_x16(code, 10ULL, 77ULL) == 87ULL);

    void* dummy_orig = nullptr;
    bti_opts.pre_publish_trampoline_slot = &dummy_orig;
    TEST_CHECK(!yukiihook::install(code + 256U, fn_to_void(yh_engine_x16_repl), bti_opts).ok());
    TEST_CHECK(yukiihook::install(code + 1024U, fn_to_void(yh_engine_x16_repl), bti_opts).error ==
               yukiihook::Error::kInteriorBranchTarget);
    TEST_CHECK(munmap(mem, ps) == 0);

    // XOM (PROT_EXEC only) live hook + TBI/PAC strip check.
    const uintptr_t raw_calc = reinterpret_cast<uintptr_t>(&target_calc);
    const uintptr_t forged_tbi = (raw_calc & 0x00ffffffffffffffULL) | (0x5aULL << 56U);
    TEST_CHECK(yukiihook::strip_pac(reinterpret_cast<void*>(forged_tbi)) ==
               yukiihook::strip_pac(fn_to_void(target_calc)));
    if ((getauxval(AT_HWCAP) & (1UL << 30U)) != 0UL) {
      const uintptr_t forged_pac = (raw_calc & 0x0000ffffffffffffULL) | (0x5a5aULL << 48U);
      TEST_CHECK(yukiihook::strip_pac(reinterpret_cast<void*>(forged_pac)) ==
                 yukiihook::strip_pac(fn_to_void(target_calc)));
    }

    void* xom = mmap(nullptr, ps, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    TEST_CHECK(xom != MAP_FAILED);
    const uint32_t xom_fn[4] = {0xd503245fU, 0x11002400U, 0xd503201fU, 0xd65f03c0U};
    std::memcpy(xom, xom_fn, sizeof(xom_fn));
    __builtin___clear_cache(static_cast<char*>(xom), static_cast<char*>(xom) + sizeof(xom_fn));
    if (mprotect(xom, ps, PROT_EXEC) == 0) {
      auto xfn = reinterpret_cast<UnaryFn>(reinterpret_cast<uintptr_t>(xom));
      TEST_CHECK(xfn(5) == 14);
      static yukiihook::OriginalSlot<UnaryFn> s_xom_orig;
      auto hx = yukiihook::install(
          xfn, +[](int x) { return call_generated_entry(s_xom_orig.load(), x) + 300; }, &s_xom_orig,
          under_qemu ? wf_opts : yukiihook::InstallOptions{});
      TEST_CHECK(hx.ok() && xfn(5) == 314);
      TEST_CHECK(hx.value.uninstall() == yukiihook::Error::kSuccess && xfn(5) == 14);
    }
    TEST_CHECK(munmap(xom, ps) == 0);

    // 12-argument stack-frame proxy & listener check (covers Strict GCS hardware when active).
    unsigned long gcs_status = 0UL;
    (void)syscall(__NR_prctl, 74 /* PR_GET_SHADOW_STACK_STATUS */, &gcs_status, 0, 0, 0);
    const uint64_t base12 = target_sum12_u64(1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12);
    yukiihook::InstallOptions gcs_popts = wf_opts;
    gcs_popts.prefer_relative = true;
    gcs_popts.safe_reclaim_proxy = true;
    auto h12 = yukiihook::install_closure(
        target_sum12_u64,
        +[](uint64_t a0, uint64_t a1, uint64_t a2, uint64_t a3, uint64_t a4, uint64_t a5,
            uint64_t a6, uint64_t a7, uint64_t a8, uint64_t a9, uint64_t a10,
            uint64_t a11) -> uint64_t {
          return yukiihook::current_original<decltype(&target_sum12_u64)>()(
                     a0, a1, a2, a3, a4, a5, a6, a7, a8, a9, a10, a11) +
                 uint64_t{1000};
        },
        nullptr, gcs_popts);
    TEST_CHECK(h12.ok() &&
               target_sum12_u64(1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12) == base12 + 1000ULL);
    TEST_CHECK(h12.value.uninstall() == yukiihook::Error::kSuccess);
  }
#elif defined(__arm__)
  // ARM32 6B Thumb shared deflector live hook on compact 6-byte Thumb prologue.
  {
    const size_t ps = static_cast<size_t>(sysconf(_SC_PAGESIZE));
    void* mem = mmap(nullptr, ps, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    TEST_CHECK(mem != MAP_FAILED);
    const uint16_t thumb_6b[4] = {0x3005U, 0x3004U, 0x4770U, 0xbe00U};
    std::memcpy(mem, thumb_6b, sizeof(thumb_6b));
    __builtin___clear_cache(static_cast<char*>(mem), static_cast<char*>(mem) + sizeof(thumb_6b));
    TEST_CHECK(mprotect(mem, ps, PROT_READ | PROT_EXEC) == 0);
    auto tfn = reinterpret_cast<UnaryFn>(reinterpret_cast<uintptr_t>(mem) | 1U);
    TEST_CHECK(tfn(3) == 12);
    static yukiihook::OriginalSlot<UnaryFn> s_defl_orig;
    yukiihook::InstallDiagnostics ddiag{};
    yukiihook::InstallOptions dopts{};
    dopts.max_patch_size = 6U;
    dopts.diagnostics = &ddiag;
    if (under_qemu) dopts.backend_override = &qemu_be;
    auto hd = yukiihook::install(
        tfn, +[](int x) { return call_generated_entry(s_defl_orig.load(), x) + 400; }, &s_defl_orig,
        dopts);
    TEST_CHECK(hd.ok() && tfn(3) == 412);
    TEST_CHECK(hd.value.uninstall() == yukiihook::Error::kSuccess && tfn(3) == 12);
    TEST_CHECK(munmap(mem, ps) == 0);
  }
#endif

  yukiihook::drain_retired(true);
  TEST_CHECK(yukiihook::is_idle());
}

TEST_NOINLINE_TARGET void hot_buf_copy(uint8_t* dst, const uint8_t* src, size_t n) {
  std::memcpy(dst, src, n);
  __asm__ volatile("" : : "r"(dst) : "memory");
}
TEST_NOINLINE_TARGET int quiesce_churn_target(int x) {
  __asm__ volatile("nop\n\tnop\n\tnop\n\tnop" : "+r"(x) : : "memory");
  return x + 5;
}

struct ErrnoBarrier {
  static constexpr size_t kThreadCount = 80U;
  pthread_mutex_t mtx = PTHREAD_MUTEX_INITIALIZER;
  pthread_cond_t cv = PTHREAD_COND_INITIALIZER;
  size_t arrived = 0U;

  void wait() {
    TEST_CHECK(pthread_mutex_lock(&mtx) == 0);
    if (++arrived == kThreadCount) {
      TEST_CHECK(pthread_cond_broadcast(&cv) == 0);
    } else {
      while (arrived < kThreadCount) TEST_CHECK(pthread_cond_wait(&cv, &mtx) == 0);
    }
    TEST_CHECK(pthread_mutex_unlock(&mtx) == 0);
  }
};

TEST_NOINLINE_TARGET int errno_inner_target(int v, ErrnoBarrier* barrier) {
  // Hold the replacement and managed original live together, even on a single CPU.
  if (barrier != nullptr) barrier->wait();
  __asm__ volatile("" : "+r"(v) : : "memory");
  return v + 7;
}

void test_memcpy_quiesce_and_80_thread_errno(bool under_qemu) {
  const auto qemu_be = make_qemu_quiesced_backend();
  yukiihook::InstallOptions lopts{};
  if (under_qemu) lopts.backend_override = &qemu_be;

  // 1. >2 Listener overflow spill + hooked memcpy + concurrent QuiesceGuard install/uninstall.
  if (yukiihook::has_feature(yukiihook::Feature::kInvocationListener)) {
    struct SpillState {
      std::atomic<uint32_t> enters[3]{{0U}, {0U}, {0U}};
      std::atomic<uint32_t> leaves[3]{{0U}, {0U}, {0U}};
    } sp{};
    struct Tag {
      SpillState* st;
      uint32_t idx;
    } tags[3] = {{&sp, 0U}, {&sp, 1U}, {&sp, 2U}};

    yukiihook::Listener lhs[3];
    for (size_t i = 0U; i != 3U; ++i) {
      yukiihook::InvocationListener spec{};
      spec.user_data = &tags[i];
      spec.on_enter = [](yukiihook_c_invocation_context* ctx) {
        auto* t = static_cast<Tag*>(ctx->listener_user_data);
        ctx->invocation_data[0] = 0x55aa0000ULL + t->idx;
        ctx->invocation_data[7] = 0x99cc0000ULL + t->idx * 7ULL;
        t->st->enters[t->idx].fetch_add(1U, std::memory_order_relaxed);
      };
      spec.on_leave = [](yukiihook_c_invocation_context* ctx) {
        auto* t = static_cast<Tag*>(ctx->listener_user_data);
        TEST_CHECK(ctx->invocation_data[0] == 0x55aa0000ULL + t->idx &&
                   ctx->invocation_data[7] == 0x99cc0000ULL + t->idx * 7ULL);
        t->st->leaves[t->idx].fetch_add(1U, std::memory_order_relaxed);
      };
      auto r = yukiihook::attach(fn_to_void(hot_buf_copy), spec, lopts);
      TEST_CHECK(r.ok());
      lhs[i] = std::move(r.value);
    }

    yukiihook::Listener memcpy_lh;
    std::atomic<uint32_t> memcpy_hits{0U};
    if (void* libc_memcpy = dlsym(RTLD_DEFAULT, "memcpy")) {
      yukiihook::InvocationListener mspec{};
      mspec.user_data = &memcpy_hits;
      mspec.on_enter = [](yukiihook_c_invocation_context* ctx) {
        ctx->invocation_data[0] = 0x12345678ULL;
      };
      mspec.on_leave = [](yukiihook_c_invocation_context* ctx) {
        if (ctx->invocation_data[0] == 0x12345678ULL)
          static_cast<std::atomic<uint32_t>*>(ctx->listener_user_data)
              ->fetch_add(1U, std::memory_order_relaxed);
      };
      if (auto mr = yukiihook::attach(libc_memcpy, mspec, lopts); mr.ok())
        memcpy_lh = std::move(mr.value);
    }

    std::atomic<bool> stop_workers{false};
    std::vector<std::thread> workers;
    workers.reserve(4U);
    for (int t = 0; t < 4; ++t) {
      workers.emplace_back([&]() {
        uint8_t a[64]{}, b[64]{};
        for (size_t i = 0U; i != sizeof(a); ++i) a[i] = static_cast<uint8_t>(i + 1U);
        for (int iter = 0; iter < 60 || !stop_workers.load(std::memory_order_acquire); ++iter) {
          hot_buf_copy(b, a, sizeof(a));
          TEST_CHECK(b[63] == 64U);
        }
      });
    }
    if (!under_qemu) {
      static yukiihook::OriginalSlot<UnaryFn> s_q_orig;
      yukiihook::InstallOptions qopts{};
      qopts.prefer_relative = false;
      for (int q = 0; q < 6; ++q) {
        if (auto qh = yukiihook::install(
                quiesce_churn_target,
                +[](int x) { return call_generated_entry(s_q_orig.load(), x) + 50; }, &s_q_orig,
                qopts);
            qh.ok()) {
          TEST_CHECK(quiesce_churn_target(3) == 58 &&
                     qh.value.uninstall() == yukiihook::Error::kSuccess);
        }
      }
    }
    stop_workers.store(true, std::memory_order_release);
    for (auto& th : workers) th.join();
    for (size_t i = 0U; i != 3U; ++i) {
      const uint32_t e = sp.enters[i].load(std::memory_order_acquire);
      TEST_CHECK(e >= 240U && e == sp.leaves[i].load(std::memory_order_acquire));
    }
    if (memcpy_lh.valid()) TEST_CHECK(memcpy_lh.detach() == yukiihook::Error::kSuccess);
    for (auto& l : lhs) TEST_CHECK(l.detach() == yukiihook::Error::kSuccess);
    TEST_CHECK(drain_and_wait_idle());
  }

  // 2. 80 concurrent threads (>64 inline slots) with hooked __errno_location / __errno.
  {
    static yukiihook::OriginalSlot<decltype(&errno_inner_target)> s_errno_orig;
    yukiihook::InstallOptions eopts = lopts;
    eopts.safe_reclaim_proxy = true;
    auto inner_h = yukiihook::install(
        errno_inner_target,
        +[](int v, ErrnoBarrier* barrier) {
          return call_generated_entry(s_errno_orig.load(), v, barrier) + 100;
        },
        &s_errno_orig, eopts);
    TEST_CHECK(inner_h.ok());
    void* errno_sym = dlsym(RTLD_DEFAULT, "__errno_location");
    if (errno_sym == nullptr) errno_sym = dlsym(RTLD_DEFAULT, "__errno");
    yukiihook::Listener errno_lh;
    std::atomic<uint32_t> errno_hits{0U};
    if (errno_sym != nullptr) {
      yukiihook::InvocationListener espec{};
      espec.user_data = &errno_hits;
      espec.on_enter = [](yukiihook_c_invocation_context* ctx) {
        static_cast<std::atomic<uint32_t>*>(ctx->listener_user_data)
            ->fetch_add(1U, std::memory_order_relaxed);
      };
      espec.on_leave = [](yukiihook_c_invocation_context*) {};
      if (auto er = yukiihook::attach(errno_sym, espec, lopts); er.ok())
        errno_lh = std::move(er.value);
    }

#if defined(__x86_64__) || defined(__i386__)
    // The locked ancestor walk must not call a hooked errno accessor. Recursion
    // also crosses both the shadow-stack capacity and the normal CFI walk limit.
    auto recursive_opts = eopts;
    recursive_opts.no_reentrant = true;
    g_rec_hits.store(0U, std::memory_order_relaxed);
    auto recursive = yukiihook::install(yukiihook_test_recursive_sum, repl_rec_sum, &g_orig_rec_sum,
                                        recursive_opts);
    TEST_CHECK(recursive.ok());
    constexpr int kDepth = 224;
    errno = EBUSY;
    TEST_CHECK(yukiihook_test_recursive_sum(kDepth) == kDepth * (kDepth + 1) / 2 + 100 &&
               g_rec_hits.load(std::memory_order_relaxed) == 1U && errno == EBUSY);
    TEST_CHECK(recursive.value.uninstall() == yukiihook::Error::kSuccess);
    errno_hits.store(0U, std::memory_order_relaxed);
#endif

    constexpr size_t kThreadCount = ErrnoBarrier::kThreadCount;
    struct ThreadArg {
      ErrnoBarrier* barrier;
      int idx;
    };
    ErrnoBarrier barrier{};
    pthread_t tids[kThreadCount]{};
    ThreadArg args[kThreadCount]{};
    pthread_attr_t attr;
    TEST_CHECK(pthread_attr_init(&attr) == 0);
    (void)pthread_attr_setstacksize(&attr, size_t{256} * 1024U);
    auto worker = +[](void* raw) -> void* {
      auto* a = static_cast<ThreadArg*>(raw);
      const int base_err = 3000 + a->idx;
      errno = base_err;
      TEST_CHECK(errno_inner_target(a->idx, a->barrier) == a->idx + 107 && errno == base_err);
      for (int it = 0; it < 16; ++it) {
        errno = base_err + it;
        TEST_CHECK(errno_inner_target(it, nullptr) == it + 107 && errno == base_err + it);
      }
      return nullptr;
    };
    for (size_t i = 0U; i != kThreadCount; ++i) {
      args[i] = {&barrier, static_cast<int>(i)};
      TEST_CHECK(pthread_create(&tids[i], &attr, worker, &args[i]) == 0);
    }
    for (pthread_t tid : tids) TEST_CHECK(pthread_join(tid, nullptr) == 0);
    TEST_CHECK(pthread_attr_destroy(&attr) == 0 && pthread_cond_destroy(&barrier.cv) == 0 &&
               pthread_mutex_destroy(&barrier.mtx) == 0);
    if (errno_lh.valid())
      TEST_CHECK(errno_hits.load(std::memory_order_acquire) >= kThreadCount &&
                 errno_lh.detach() == yukiihook::Error::kSuccess);
    TEST_CHECK(inner_h.value.uninstall() == yukiihook::Error::kSuccess && drain_and_wait_idle());
  }
}

struct FiberTask {
  FiberCtx ctx{};
  FiberCtx* sched = nullptr;
#if defined(YUKIIHOOK_TEST_STRICT_GCS_FIBERS)
  std::atomic<bool>* returning = nullptr;
#endif
  int id = 0;
  int out = 0;
#if defined(YUKIIHOOK_TEST_STRICT_GCS_FIBERS) && YUKIIHOOK_ENABLE_RAW_ATFORK
  pid_t fork_result = -1;
  bool fork_on_resume = false;
#endif
  bool done = false;
};

thread_local FiberTask* g_tls_active_fiber = nullptr;

void init_fiber(FiberCtx* ctx, void* stack_mem, size_t stack_bytes, void (*fn)(void*), void* arg) {
  *ctx = {};
#if defined(__x86_64__) && defined(__GLIBC__)
  TEST_CHECK(getcontext(&ctx->native) == 0);
  ctx->native.uc_stack.ss_sp = stack_mem;
  ctx->native.uc_stack.ss_size = stack_bytes - 64U;
  ctx->native.uc_link = nullptr;
  ctx->entry = fn;
  ctx->argument = arg;
  // Clear the borrowed getcontext snapshot before makecontext allocates a
  // shadow stack. With SHSTK disabled these fields remain zero.
  for (auto& value : ctx->native.__ssp) value = 0U;
  const auto address = reinterpret_cast<uintptr_t>(ctx);
  makecontext(&ctx->native, reinterpret_cast<void (*)()>(&glibc_fiber_entry), 2,
              static_cast<unsigned>(address), static_cast<unsigned>(address >> 32U));
  if (ctx->native.__ssp[1] != 0U) {
    TEST_CHECK(ctx->native.__ssp[2] != 0U);
    ctx->shadow.get_deleter().size = ctx->native.__ssp[2];
    ctx->shadow.reset(reinterpret_cast<void*>(ctx->native.__ssp[1]));
  }
#else
  const uintptr_t top =
      (reinterpret_cast<uintptr_t>(stack_mem) + stack_bytes - 64U) & ~uintptr_t{15U};
#if defined(__aarch64__)
  ctx->gpr[0] = reinterpret_cast<uint64_t>(arg);
  ctx->gpr[1] = reinterpret_cast<uint64_t>(fn);
  ctx->gpr[10] = 0ULL;
  ctx->gpr[11] = reinterpret_cast<uint64_t>(&yh_engine_fiber_entry);
  ctx->sp = top;
#elif defined(__x86_64__) || defined(__i386__)
  ctx->gpr[2] = reinterpret_cast<uintptr_t>(arg);
  ctx->gpr[3] = reinterpret_cast<uintptr_t>(fn);
  ctx->sp = top - 2U * sizeof(uintptr_t);
  auto* entry = reinterpret_cast<uintptr_t*>(ctx->sp);
  entry[0] = reinterpret_cast<uintptr_t>(&yh_engine_fiber_entry);
  entry[1] = 0U;
#else
  ctx->gpr[0] = static_cast<uint32_t>(reinterpret_cast<uintptr_t>(arg));
  ctx->gpr[1] = static_cast<uint32_t>(reinterpret_cast<uintptr_t>(fn));
  ctx->gpr[7] = 0U;
  ctx->gpr[8] = static_cast<uint32_t>(top);
  ctx->gpr[9] = static_cast<uint32_t>(reinterpret_cast<uintptr_t>(&yh_engine_fiber_entry));
#endif
#endif
}

#if defined(__aarch64__)
#define FIBER_MIGRATABLE_FN __attribute__((target("branch-protection=bti")))
#else
#define FIBER_MIGRATABLE_FN
#endif

#if defined(YUKIIHOOK_TEST_STRICT_GCS_FIBERS) && YUKIIHOOK_ENABLE_RAW_ATFORK
// Keep the stack-protected fork status query entirely on the resuming thread.
TEST_NOINLINE_TARGET void fork_in_fiber(FiberTask& task) {
  task.fork_result = fork();
  TEST_CHECK(task.fork_result >= 0);
  if (task.fork_result == 0) {
    const auto status = yukiihook::get_fork_status();
    TEST_CHECK(status.ok() && status.value.phase == YUKIIHOOK_C_FORK_READY);
    yukiihook::drain_retired(true);
  }
}
#endif

#if defined(YUKIIHOOK_TEST_STRICT_GCS_FIBERS) && YUKIIHOOK_ENABLE_BACKTRACER
extern "C" const char yh_fiber_call_begin[], yh_fiber_call_end[];
TEST_NOINLINE_TARGET void check_migrated_fiber_backtrace() {
  yukiihook::BacktraceFrame frames[32]{};
  size_t count = 0U;
  TEST_CHECK(yukiihook::backtrace(frames, 32U, &count) == yukiihook::Error::kSuccess);
  const auto begin = reinterpret_cast<uintptr_t>(yh_fiber_call_begin);
  const auto end = reinterpret_cast<uintptr_t>(yh_fiber_call_end);
  for (size_t i = 0U; i < std::min<size_t>(count, 32U); ++i) {
    const auto pc = reinterpret_cast<uintptr_t>(frames[i].pc);
    if (pc > begin && pc <= end) return;
  }
  TEST_CHECK(false && "missing caller of migrated hooked target");
}
#endif

FIBER_MIGRATABLE_FN TEST_NOINLINE_TARGET int fiber_hooked_target(int x) {
  __asm__ volatile("" : "+r"(x) : : "memory");
  FiberTask* t = g_tls_active_fiber;
  TEST_CHECK(t != nullptr && t->sched != nullptr);
  yh_engine_fiber_switch(&t->ctx, t->sched);
#if defined(YUKIIHOOK_TEST_STRICT_GCS_FIBERS) && YUKIIHOOK_ENABLE_BACKTRACER
  if (t->id == 33 || t->id == 60) check_migrated_fiber_backtrace();
#endif
#if defined(YUKIIHOOK_TEST_STRICT_GCS_FIBERS) && YUKIIHOOK_ENABLE_RAW_ATFORK
  if (t->fork_on_resume) fork_in_fiber(*t);
#endif
  __asm__ volatile("" : "+r"(x) : : "memory");
#if defined(YUKIIHOOK_TEST_STRICT_GCS_FIBERS)
  if (t->returning != nullptr) t->returning->store(true);
#endif
  return x * 10 + 3;
}

FIBER_MIGRATABLE_FN TEST_NOINLINE_TARGET int fiber_closure_repl(int x) {
  const int add = *yukiihook::current_hook_data<int>();
  const UnaryFn orig = yukiihook::current_original<UnaryFn>();
  const int result = call_generated_entry(orig, x);
#if defined(__x86_64__) || defined(__i386__)
  TEST_CHECK(*yukiihook::current_hook_data<int>() == add &&
             yukiihook::current_original<UnaryFn>() == orig);
#endif
  return result + add;
}

#if defined(__x86_64__) || defined(__i386__)
FIBER_MIGRATABLE_FN TEST_NOINLINE_TARGET void fiber_empty_context_body(void* raw) {
  auto* task = static_cast<FiberTask*>(raw);
  TEST_CHECK(yukiihook::current_hook_data<void>() == nullptr &&
             yukiihook::current_original<UnaryFn>() == nullptr &&
             yukiihook::current_caller_address() == nullptr);
  task->done = true;
  yh_engine_fiber_switch(&task->ctx, task->sched);
}
#endif

FIBER_MIGRATABLE_FN TEST_NOINLINE_TARGET void fiber_body_fn(void* raw) {
  auto* t = static_cast<FiberTask*>(raw);
#if defined(YUKIIHOOK_TEST_STRICT_GCS_FIBERS) && YUKIIHOOK_ENABLE_BACKTRACER
  asm volatile(".globl yh_fiber_call_begin\nyh_fiber_call_begin:" ::: "memory");
#endif
  t->out = fiber_hooked_target(t->id);
#if defined(YUKIIHOOK_TEST_STRICT_GCS_FIBERS) && YUKIIHOOK_ENABLE_BACKTRACER
  asm volatile(".globl yh_fiber_call_end\nyh_fiber_call_end:" ::: "memory");
#endif
  t->done = true;
  yh_engine_fiber_switch(&t->ctx, t->sched);
}

#if defined(YUKIIHOOK_TEST_STRICT_GCS_FIBERS) && defined(__clang__) && YUKIIHOOK_ENABLE_LISTENER
__attribute__((swiftcall)) TEST_NOINLINE_TARGET void* swift_context_target(
    void* __attribute__((swift_context)) self) {
  asm volatile("nop\n nop\n nop\n nop" : "+r"(self) : : "memory");
  return self;
}

void test_strict_listener_swift_context() {
  struct Context {
    bool replace = false;
    int original, replacement;
  } state{};
  yukiihook::InvocationListener spec{};
  spec.user_data = &state;
  spec.on_enter = [](yukiihook_c_invocation_context* ctx) {
    auto& s = *static_cast<Context*>(ctx->listener_user_data);
    TEST_CHECK(ctx->cpu_context->regs.arm64.x[20] == reinterpret_cast<uintptr_t>(&s.original));
    if (s.replace) ctx->cpu_context->regs.arm64.x[20] = reinterpret_cast<uintptr_t>(&s.replacement);
  };
  spec.on_leave = [](yukiihook_c_invocation_context* ctx) {
    auto& s = *static_cast<Context*>(ctx->listener_user_data);
    TEST_CHECK(ctx->cpu_context->regs.arm64.x[20] ==
               reinterpret_cast<uintptr_t>(s.replace ? &s.replacement : &s.original));
    ctx->cpu_context->regs.arm64.x[20] = reinterpret_cast<uintptr_t>(&s.original);
  };
  auto listener = yukiihook::attach(fn_to_void(swift_context_target), spec);
  TEST_CHECK(listener.ok());
  TEST_CHECK(swift_context_target(&state.original) == &state.original);
  state.replace = true;
  TEST_CHECK(swift_context_target(&state.original) == &state.replacement);
  TEST_CHECK(listener.value.detach() == yukiihook::Error::kSuccess);
}
#endif

#if defined(YUKIIHOOK_TEST_STRICT_GCS_FIBERS)
sigjmp_buf g_abandon_call;
TEST_NOINLINE_TARGET int abandon_native_call(int x) {
  asm volatile("" : "+r"(x) : : "memory");
  if (x < 0) throw std::runtime_error("fiber unwind");
  if (x != 0) siglongjmp(g_abandon_call, 1);
  return x;
}

TEST_NOINLINE_TARGET int abandon_from_deeper_caller(UnaryFn invoke) {
  uint8_t padding[256];
  asm volatile("" : : "r"(padding) : "memory");
  const int result = invoke(1);
  asm volatile("" : : "r"(padding) : "memory");
  return result;
}

#if YUKIIHOOK_ENABLE_LISTENER
extern "C" const char yh_x23_call_begin[], yh_x23_call_end[];
void test_listener_leave_unwind_x23() {
  constexpr uintptr_t sentinel = 0x2345U;
  bool reached = false;
  yukiihook::InvocationListener spec{};
  spec.user_data = &reached;
  spec.on_enter = [](yukiihook_c_invocation_context* ctx) {
    TEST_CHECK(ctx->cpu_context->regs.arm64.x[23] == sentinel);
    ctx->cpu_context->regs.arm64.x[23] = 0x5678U;
  };
  spec.on_leave = [](yukiihook_c_invocation_context* ctx) {
    TEST_CHECK(ctx->cpu_context->regs.arm64.x[23] == 0x5678U);
    _Unwind_Backtrace(
        +[](_Unwind_Context* frame, void* arg) {
          const uintptr_t pc = _Unwind_GetIP(frame);
          if (pc <= reinterpret_cast<uintptr_t>(yh_x23_call_begin) ||
              pc > reinterpret_cast<uintptr_t>(yh_x23_call_end))
            return _URC_NO_REASON;
          TEST_CHECK(_Unwind_GetGR(frame, 23) == sentinel);
          *static_cast<bool*>(arg) = true;
          return _URC_END_OF_STACK;
        },
        ctx->listener_user_data);
    ctx->cpu_context->regs.arm64.x[23] = sentinel;
  };
  auto listener = yukiihook::attach(fn_to_void(abandon_native_call), spec);
  TEST_CHECK(listener.ok());
  register uintptr_t saved asm("x23") = sentinel;
  asm volatile(".globl yh_x23_call_begin\nyh_x23_call_begin:" : "+r"(saved) : : "memory");
  int result = abandon_native_call(0);
  asm volatile(".globl yh_x23_call_end\nyh_x23_call_end:" : "+r"(saved), "+r"(result) : : "memory");
  TEST_CHECK(result == 0 && saved == sentinel && reached);
  TEST_CHECK(listener.value.detach() == yukiihook::Error::kSuccess);
}
#endif

void test_fiber_longjmp_reentry() {
  using namespace yukiihook::detail::engine_internal;
  yukiihook::InstallOptions options{};
  options.no_reentrant = true;
  auto hook = yukiihook::chain_hook_closure(
      abandon_native_call,
      +[](int x) { return call_generated_entry(yukiihook::current_original<UnaryFn>(), x) + 1; },
      nullptr, options);
  TEST_CHECK(hook.ok());
#if YUKIIHOOK_ENABLE_LISTENER
  unsigned leaves = 0U;
  yukiihook::InvocationListener spec{};
  spec.user_data = &leaves;
  spec.on_leave = [](yukiihook_c_invocation_context* ctx) {
    ++*static_cast<unsigned*>(ctx->listener_user_data);
  };
  auto listener = yukiihook::attach(fn_to_void(abandon_native_call), spec);
  TEST_CHECK(listener.ok());
#endif
  std::vector<uint8_t> stack(size_t{128} * 1024U);
  FiberCtx scheduler{};
  FiberTask task{};
  task.sched = &scheduler;
  init_fiber(
      &task.ctx, stack.data(), stack.size(),
      +[](void* raw) {
        auto* t = static_cast<FiberTask*>(raw);
        volatile UnaryFn invoke = abandon_native_call;
        for (volatile unsigned i = 0U; i < ProxyShadowStack::kMaxCap + 1U; ++i) {
          if (sigsetjmp(g_abandon_call, 1) == 0) (void)invoke(1);
        }
        TEST_CHECK(invoke(0) == 1);
        if (sigsetjmp(g_abandon_call, 1) == 0) (void)abandon_from_deeper_caller(invoke);
        TEST_CHECK(invoke(0) == 1);
        try {
          (void)invoke(-1);
          TEST_CHECK(false);
        } catch (const std::runtime_error&) {
          TEST_CHECK(invoke(0) == 1);
        }
        auto* slot = find_current_thread_slot();
        TEST_CHECK(slot != nullptr && slot->proxy_stack.depth == 0U);
#if YUKIIHOOK_ENABLE_LISTENER
        TEST_CHECK(slot->listener_stack.depth == 0U);
#endif
        yh_engine_fiber_switch(&t->ctx, t->sched);
      },
      &task);
  yh_engine_fiber_switch(&scheduler, &task.ctx);
#if YUKIIHOOK_ENABLE_LISTENER
  TEST_CHECK(leaves == 3U && listener.value.detach() == yukiihook::Error::kSuccess);
#endif
  TEST_CHECK(hook.value.unhook() == yukiihook::Error::kSuccess);
  TEST_CHECK(drain_and_wait_idle());
}

void test_deferred_pthread_stack_bounds() {
  using namespace yukiihook::detail::engine_internal;
  struct sigaction action{}, previous{};
  action.sa_handler = +[](int) { TEST_CHECK(get_or_alloc_thread_slot() != nullptr); };
  action.sa_flags = SA_ONSTACK;
  sigemptyset(&action.sa_mask);
  TEST_CHECK(sigaction(SIGUSR1, &action, &previous) == 0);

  auto abandon = [&](bool bind_on_altstack) {
    EngineThreadSlot* slot = nullptr;
    std::thread([&] {
      if (bind_on_altstack) {
        std::vector<uint8_t> mem(size_t{64} * 1024U);
        stack_t alt{}, previous_alt{};
        alt.ss_sp = mem.data();
        alt.ss_size = mem.size();
        TEST_CHECK(sigaltstack(&alt, &previous_alt) == 0 && raise(SIGUSR1) == 0);
        TEST_CHECK(sigaltstack(&previous_alt, nullptr) == 0);
      } else {
        yukiihook::set_gcs_override_for_test(0);
        TEST_CHECK(get_or_alloc_thread_slot() != nullptr);
        yukiihook::set_gcs_override_for_test(1);
      }
      slot = find_current_thread_slot(true);
      TEST_CHECK(slot && !slot->is_overflow && slot->pthread_stack_end == 0U);
      if (sigsetjmp(g_abandon_call, 1) == 0) (void)abandon_native_call(1);
      const auto native_sp = reinterpret_cast<uintptr_t>(__builtin_frame_address(0));
      TEST_CHECK(slot->pthread_stack_begin <= native_sp && native_sp < slot->pthread_stack_end);
    }).join();
    for (int i = 0; i < 500 && slot->load_owner_tid() != 0; ++i) {
      yukiihook::drain_retired(true);
      usleep(200);
    }
    TEST_CHECK(slot->load_owner_tid() == 0);
  };

  auto hook = yukiihook::chain_hook_closure(
      abandon_native_call,
      +[](int x) { return call_generated_entry(yukiihook::current_original<UnaryFn>(), x); },
      nullptr);
  TEST_CHECK(hook.ok());
  abandon(true);
  TEST_CHECK(hook.value.unhook() == yukiihook::Error::kSuccess);
#if YUKIIHOOK_ENABLE_LISTENER
  yukiihook::InvocationListener spec{};
  spec.on_leave = +[](yukiihook_c_invocation_context*) {};
  auto listener = yukiihook::attach(fn_to_void(abandon_native_call), spec);
  TEST_CHECK(listener.ok());
  abandon(false);
  TEST_CHECK(listener.value.detach() == yukiihook::Error::kSuccess);
#endif
  TEST_CHECK(sigaction(SIGUSR1, &previous, nullptr) == 0);
  TEST_CHECK(drain_and_wait_idle());
}

void test_overflow_slot_pthread_stack() {
  using namespace yukiihook::detail::engine_internal;
  constexpr size_t workers = EngineThreadTable::kInlineCap + 2U;
  std::atomic<size_t> ready{0U}, overflow{0U};
  std::atomic<bool> release{false};
  std::vector<std::thread> threads;
  for (size_t i = 0; i < workers; ++i) {
    threads.emplace_back([&, i] {
      auto* slot = get_or_alloc_thread_slot();
      TEST_CHECK(slot != nullptr);
      const auto sp = reinterpret_cast<uintptr_t>(&slot);
      TEST_CHECK(slot->pthread_stack_begin.load(std::memory_order_acquire) <= sp &&
                 sp < slot->pthread_stack_end.load(std::memory_order_acquire));
      if (slot->is_overflow) ++overflow;
      // Hold the last overflow slot across prepare's deadline.
      ScopedShadowMut mut(i + 1U == workers ? slot : nullptr, yukiihook::raw_sys::sys_gettid());
      TEST_CHECK(i + 1U != workers || (slot->is_overflow && mut.acquired));
      ++ready;
      while (!release.load()) usleep(1000);
    });
    while (ready.load() <= i) usleep(200);
  }
  TEST_CHECK(overflow.load() >= 2U);
  TEST_CHECK(!engine_try_lock_for_fork_prepare_until(yukiihook::raw_sys::sys_clock_monotonic_ns() +
                                                     2000000U));
  for (const auto& slot : g_thread_table.inline_slots) TEST_CHECK(slot.shadow_mut_tid.load() == 0);
  release.store(true);
  for (auto& t : threads) t.join();
  TEST_CHECK(engine_try_lock_for_fork_prepare_until(yukiihook::raw_sys::sys_clock_monotonic_ns() +
                                                    1000000000U));
  engine_unlock_after_fork_parent();
  yukiihook::drain_retired(true);
}
#endif

#if defined(__x86_64__) || defined(__i386__)
TEST_NOINLINE_TARGET int deep_closure_helper(int n) {
  if (n != 0) {
    int value = deep_closure_helper(n - 1);
    // Keep the intervening frames even with sibling-call optimization.
    __asm__ volatile("" : "+r"(value) : : "memory");
    return value + 1;
  }
  auto* hook = yukiihook::current_hook_data<yukiihook::Hook>();
  TEST_CHECK(hook != nullptr && yukiihook::current_original<UnaryFn>() != nullptr &&
             yukiihook::current_caller_address() != nullptr);
  TEST_CHECK(yukiihook_test_recursive_sum(2) == 3);
  TEST_CHECK(hook->uninstall(yukiihook::UnhookMode::kRestoreBytes |
                             yukiihook::UnhookMode::kWaitCallbacks) == yukiihook::Error::kSuccess);
  return 0;
}

void test_intel_deep_fiber_calls(yukiihook::InstallOptions options) {
  constexpr int kDepth = 224;
  auto run = []() {
    std::vector<uint8_t> stack(size_t{256} * 1024U);
    FiberCtx scheduler{};
    FiberTask task{};
    task.sched = &scheduler;
    init_fiber(
        &task.ctx, stack.data(), stack.size(),
        +[](void* raw) {
          auto* t = static_cast<FiberTask*>(raw);
          t->out = yukiihook_test_recursive_sum(kDepth);
          yh_engine_fiber_switch(&t->ctx, t->sched);
        },
        &task);
    yh_engine_fiber_switch(&scheduler, &task.ctx);
    return task.out;
  };

  // Once regular shadow frames fill, only a live original can supply the pin.
  auto recursive =
      yukiihook::install(yukiihook_test_recursive_sum, repl_rec_sum, &g_orig_rec_sum, options);
  TEST_CHECK(recursive.ok());
  g_rec_hits.store(0U, std::memory_order_relaxed);
  const int sum = run();
  const auto hits = g_rec_hits.load(std::memory_order_relaxed);
  TEST_CHECK(hits >= 32U && hits <= kDepth + 1U &&
             sum == kDepth * (kDepth + 1) / 2 + 100 * static_cast<int>(hits));
  TEST_CHECK(yukiihook_test_recursive_sum(1) == 201);
  TEST_CHECK(recursive.value.uninstall() == yukiihook::Error::kSuccess);

  // A single replacement behind ordinary calls must still supply its context,
  // suppress reentry and exclude itself from the callback wait.
  options.no_reentrant = true;
  yukiihook::Hook hook;
  auto closure = yukiihook::install_closure(
      yukiihook_test_recursive_sum,
      +[](int n) { return n == kDepth ? deep_closure_helper(n) : -1; }, &hook, options);
  TEST_CHECK(closure.ok());
  hook = std::move(closure.value);
  TEST_CHECK(run() == kDepth && yukiihook_test_recursive_sum(2) == 3);
}
#endif

void test_fibers_bidirectional_and_cross_thread_migration(bool under_qemu) {
  const auto qemu_be = make_qemu_quiesced_backend();
  yukiihook::InstallOptions copts{};
  copts.safe_reclaim_proxy = true;
  if (under_qemu) copts.backend_override = &qemu_be;

#if defined(__x86_64__) || defined(__i386__)
  test_intel_deep_fiber_calls(copts);
#endif
  int bias = 500;
  auto cn = yukiihook::chain_hook_closure(fiber_hooked_target, fiber_closure_repl, &bias, copts);
  TEST_CHECK(cn.ok());

  struct LeaveOrder {
    std::atomic<uint32_t> ids[16]{};
    std::atomic<uint32_t> count{0U};
  } tracker{};
  yukiihook::InvocationListener cspec{};
  cspec.user_data = &tracker;
  cspec.on_enter = [](yukiihook_c_invocation_context* ctx) {
#if defined(__aarch64__)
    ctx->invocation_data[0] = ctx->cpu_context->regs.arm64.x[0];
#elif defined(__x86_64__)
    ctx->invocation_data[0] = ctx->cpu_context->regs.x64.rdi;
#elif defined(__i386__)
    ctx->invocation_data[0] =
        *reinterpret_cast<const uintptr_t*>(ctx->cpu_context->regs.x86.esp + sizeof(uintptr_t));
#else
    ctx->invocation_data[0] = ctx->cpu_context->regs.arm32.r[0];
#endif
  };
  cspec.on_leave = [](yukiihook_c_invocation_context* ctx) {
    auto* tr = static_cast<LeaveOrder*>(ctx->listener_user_data);
    const uint32_t slot = tr->count.fetch_add(1U, std::memory_order_acq_rel);
    if (slot < sizeof(tr->ids) / sizeof(tr->ids[0]))
      tr->ids[slot].store(static_cast<uint32_t>(ctx->invocation_data[0]),
                          std::memory_order_release);
  };
  const bool has_fiber_listener = yukiihook::has_feature(yukiihook::Feature::kInvocationListener);
  yukiihook::InstallOptions lopts{};
  if (under_qemu) lopts.backend_override = &qemu_be;
  yukiihook::Listener lh;
  if (has_fiber_listener) {
    auto lres = yukiihook::attach(fiber_hooked_target, cspec, lopts);
    TEST_CHECK(lres.ok());
    lh = std::move(lres.value);
  }

  constexpr size_t kStackBytes = size_t{64} * 1024U;
#if defined(__x86_64__) || defined(__i386__)
  constexpr size_t kContextStackBytes = kStackBytes;
#else
  constexpr size_t kContextStackBytes = 0U;
#endif
  int stack_fd = -1;
#if defined(YUKIIHOOK_TEST_STRICT_GCS_FIBERS) && defined(__NR_memfd_create)
  // Give the shared VMA a stack-like name even on kernels without PR_SET_VMA.
  stack_fd = static_cast<int>(syscall(__NR_memfd_create, "fiber-stack", 1U));
  if (stack_fd >= 0) TEST_CHECK(ftruncate(stack_fd, 3U * kStackBytes) == 0);
#endif
  void* slab = mmap(nullptr, 3U * kStackBytes + kContextStackBytes, PROT_READ | PROT_WRITE,
                    MAP_PRIVATE | (stack_fd < 0 ? MAP_ANONYMOUS : 0), stack_fd, 0);
  TEST_CHECK(slab != MAP_FAILED);
  if (stack_fd >= 0) close(stack_fd);
#if defined(YUKIIHOOK_TEST_STRICT_GCS_FIBERS)
  if (stack_fd < 0)
    yukiihook::raw_sys::sys_set_vma_anon_name(slab, 3U * kStackBytes, "fiber-stack");
#endif
  void* stack_a = static_cast<uint8_t*>(slab) + kContextStackBytes;
  void* stack_b = static_cast<uint8_t*>(stack_a) + kStackBytes;
  void* stack_c = static_cast<uint8_t*>(stack_a) + 2U * kStackBytes;

  void (*fiber_body)(void*) = &fiber_body_fn;

  // 1. Forward merged-slab order: A -> B -> resume A -> resume B.
  FiberCtx sched{};
  FiberTask ta{}, tb{};
  uint32_t expected_tracker_count = 0U;
  if (yukiihook::has_feature(yukiihook::Feature::kBacktracer)) {
    ta.sched = &sched;
    ta.id = 11;
    init_fiber(&ta.ctx, stack_a, kStackBytes, fiber_body, &ta);
    tb.sched = &sched;
    tb.id = 22;
    init_fiber(&tb.ctx, stack_b, kStackBytes, fiber_body, &tb);

    for (FiberTask* step : {&ta, &tb, &ta, &tb}) {
      g_tls_active_fiber = step;
      yh_engine_fiber_switch(&sched, &step->ctx);
#if defined(__x86_64__) || defined(__i386__)
      if (step == &tb && !tb.done) {
        // Both higher-address stacks are suspended in this same VMA. The
        // lower stack has no hook ancestor, even though its SP is below both
        // retained return slots and their original words still match.
        FiberTask empty{};
        empty.sched = &sched;
        init_fiber(&empty.ctx, slab, kStackBytes, fiber_empty_context_body, &empty);
        yh_engine_fiber_switch(&sched, &empty.ctx);
        TEST_CHECK(empty.done);
      }
#endif
#if defined(YUKIIHOOK_TEST_STRICT_GCS_FIBERS) && YUKIIHOOK_ENABLE_LISTENER
      if (step == &tb && !ta.done)
        TEST_CHECK(
            yukiihook::detail::engine_internal::find_current_thread_slot()->listener_stack.depth ==
            2U);
#endif
    }
    g_tls_active_fiber = nullptr;
    TEST_CHECK(ta.done && ta.out == 613 && tb.done && tb.out == 723);
    if (has_fiber_listener) {
      TEST_CHECK(tracker.count.load() == 2U && tracker.ids[0].load() == 11U &&
                 tracker.ids[1].load() == 22U);
      expected_tracker_count = 2U;
    }
  }

  // 2. Reverse merged-slab order: B -> A -> resume B -> resume A.
  ta = {};
  ta.sched = &sched;
  ta.id = 44;
  init_fiber(&ta.ctx, stack_a, kStackBytes, fiber_body, &ta);
  tb = {};
  tb.sched = &sched;
  tb.id = 55;
  init_fiber(&tb.ctx, stack_b, kStackBytes, fiber_body, &tb);

  for (FiberTask* step : {&tb, &ta, &tb, &ta}) {
    g_tls_active_fiber = step;
    yh_engine_fiber_switch(&sched, &step->ctx);
  }
  g_tls_active_fiber = nullptr;
  TEST_CHECK(tb.done && tb.out == 1053 && ta.done && ta.out == 943);
  if (has_fiber_listener) {
    TEST_CHECK(tracker.count.load() == expected_tracker_count + 2U &&
               tracker.ids[expected_tracker_count].load() == 55U &&
               tracker.ids[expected_tracker_count + 1U].load() == 44U);
    expected_tracker_count += 2U;
  }

  // 3. Cross-OS-thread fiber migration: enter on T1, resume and exit on T2 while T1 stays alive.
  FiberTask tc{};
  tc.id = 33;
  init_fiber(&tc.ctx, stack_c, kStackBytes, fiber_body, &tc);
  std::atomic<bool> yielded_t1{false}, finished_t2{false};
  auto run_tc_on = [&](FiberTask& t) {
    FiberCtx s{};
    t.sched = &s;
    g_tls_active_fiber = &t;
    yh_engine_fiber_switch(&s, &t.ctx);
    g_tls_active_fiber = nullptr;
  };
  std::thread t1([&]() {
    run_tc_on(tc);
    TEST_CHECK(!tc.done);
    yielded_t1.store(true, std::memory_order_release);
    while (!finished_t2.load(std::memory_order_acquire)) usleep(200);
  });
  std::thread t2([&]() {
    while (!yielded_t1.load(std::memory_order_acquire)) usleep(200);
    run_tc_on(tc);
    TEST_CHECK(tc.done && tc.out == 833);
    finished_t2.store(true, std::memory_order_release);
  });
  t2.join(), t1.join();
  if (has_fiber_listener) {
    TEST_CHECK(tracker.count.load() == expected_tracker_count + 1U &&
               tracker.ids[expected_tracker_count].load() == 33U);
  }
#if defined(YUKIIHOOK_TEST_STRICT_GCS_FIBERS)
  // Exceed both inline capacities and exercise partial reclamation, migrated
  // returns and fork while the exited worker's extension storage is still live.
  constexpr size_t kFibers = 11U;
  auto* stacks = static_cast<uint8_t*>(mmap(nullptr, kFibers * kStackBytes, PROT_READ | PROT_WRITE,
                                            MAP_PRIVATE | MAP_ANONYMOUS, -1, 0));
  TEST_CHECK(stacks != MAP_FAILED);
  FiberTask tasks[kFibers]{};
  using namespace yukiihook::detail::engine_internal;
  EngineThreadSlot* origin = nullptr;
  yukiihook::Hook pending_hook;
  auto switch_task = [&](FiberTask& task) { run_tc_on(task); };
#if YUKIIHOOK_ENABLE_LISTENER
  yukiihook::InvocationListener native_spec{};
  constexpr unsigned native_depth = ActiveInvocationStack::kCap + 2U;
  native_spec.on_enter = +[](yukiihook_c_invocation_context* ctx) {
    const auto remaining = static_cast<unsigned>(ctx->cpu_context->regs.arm64.x[0]);
    if (remaining == 0U) siglongjmp(g_abandon_call, 1);
    (void)abandon_native_call(static_cast<int>(remaining - 1U));
  };
  auto native_listener = yukiihook::attach(fn_to_void(abandon_native_call), native_spec, lopts);
  TEST_CHECK(native_listener.ok());
#endif
  std::thread([&] {
    for (size_t i = kFibers; i-- > 0;) {
      tasks[i].id = 60 + static_cast<int>(i);
      init_fiber(&tasks[i].ctx, stacks + i * kStackBytes, kStackBytes, fiber_body, &tasks[i]);
      switch_task(tasks[i]);
      TEST_CHECK(!tasks[i].done);
    }
    origin = find_current_thread_slot();
    TEST_CHECK(yukiihook_c_begin_transaction() == YUKIIHOOK_C_SUCCESS);
    auto pending = yukiihook::install(fn_to_void(target_calc), fn_to_void(repl_add_1000), copts);
    TEST_CHECK(pending.ok());
    pending_hook = std::move(pending.value);
#if YUKIIHOOK_ENABLE_LISTENER
    if (sigsetjmp(g_abandon_call, 1) == 0) (void)abandon_native_call(native_depth - 1U);
    TEST_CHECK(native_listener.value.native_handle()->active_callbacks.load() == native_depth);
#endif
  }).join();
  TEST_CHECK(origin != nullptr);
  const uint32_t proxy_depth = origin->proxy_stack.depth;
  TEST_CHECK(proxy_depth >= kFibers && proxy_depth % kFibers == 0U);
#if YUKIIHOOK_ENABLE_LISTENER
  const uint32_t listener_depth = origin->listener_stack.depth;
  TEST_CHECK(listener_depth == kFibers);
#endif
  // join() observes CLONE_CHILD_CLEARTID before the kernel removes the TID.
  for (int attempt = 0; attempt < 500 && origin->load_owner_tid() > 0; ++attempt) {
    yukiihook::drain_retired(true);
    if (origin->load_owner_tid() > 0) usleep(200);
  }
  TEST_CHECK(origin->load_owner_tid() < -2);
#if YUKIIHOOK_ENABLE_LISTENER
  TEST_CHECK(native_listener.value.native_handle()->active_callbacks.load() == 0U &&
             origin->active_inv_stack.depth == 0U && origin->active_dispatch_depth == 0U &&
             native_listener.value.detach(yukiihook::UnhookMode::kRestoreBytes |
                                          yukiihook::UnhookMode::kWaitCallbacks) ==
                 yukiihook::Error::kSuccess);
#endif
  yukiihook::drain_retired(true);
  auto retry = yukiihook::install(fn_to_void(target_calc), fn_to_void(repl_add_1000), copts);
  TEST_CHECK(retry.ok() && retry.value.uninstall() == yukiihook::Error::kSuccess);
  pending_hook.abandon();
  // Discard a middle stack while other calls from the same owner remain live.
  constexpr size_t kDiscard = 3U;
  TEST_CHECK(munmap(stacks + kDiscard * kStackBytes, kStackBytes) == 0);
  yukiihook::drain_retired(true);
  TEST_CHECK(origin->proxy_stack.depth == proxy_depth - proxy_depth / kFibers);
#if YUKIIHOOK_ENABLE_LISTENER
  TEST_CHECK(origin->listener_stack.depth == listener_depth - 1U);
#endif
#if YUKIIHOOK_ENABLE_RAW_ATFORK
  TEST_CHECK(yukiihook::enable_native_atfork() == yukiihook::Error::kSuccess);
  tasks[0].fork_on_resume = true;  // This call uses the original worker's extension storage.
#endif
  std::thread([&] {
    size_t idx = expected_tracker_count + 1U;
    for (size_t i = kFibers - 1U; i-- > 0;) {
      if (i == kDiscard) continue;
      if (i == kFibers - 2U) {
        std::atomic<bool> locked{false}, returning{false};
        tasks[i].returning = &returning;
        std::thread holder([&] {
          ScopedShadowMut mut(origin, yukiihook::raw_sys::sys_gettid());
          TEST_CHECK(mut.acquired);
          locked.store(true);
          while (!returning.load()) usleep(100);
          usleep(100000);  // Exceed the bounded probe used for unrelated slots.
        });
        while (!locked.load()) usleep(100);
        switch_task(tasks[i]);
        holder.join();
        TEST_CHECK(origin->proxy_stack.depth == proxy_depth - 2U * (proxy_depth / kFibers));
#if YUKIIHOOK_ENABLE_LISTENER
        TEST_CHECK(origin->listener_stack.depth == listener_depth - 2U);
#endif
      } else {
        switch_task(tasks[i]);
      }
      TEST_CHECK(tasks[i].done && tasks[i].out == tasks[i].id * 10 + 503);
      if (has_fiber_listener) {
        TEST_CHECK(tracker.count.load() == idx + 1U &&
                   tracker.ids[idx].load() == static_cast<uint32_t>(tasks[i].id));
        ++idx;
      }
#if YUKIIHOOK_ENABLE_RAW_ATFORK
      if (tasks[i].fork_on_resume) {
        if (tasks[i].fork_result == 0) _exit(0);
        int status = 0;
        TEST_CHECK(waitpid(tasks[i].fork_result, &status, 0) == tasks[i].fork_result &&
                   WIFEXITED(status) && WEXITSTATUS(status) == 0);
      }
#endif
    }
  }).join();
#if YUKIIHOOK_ENABLE_RAW_ATFORK
  TEST_CHECK(yukiihook::disable_atfork() == yukiihook::Error::kSuccess);
#endif
  TEST_CHECK(
      munmap(stacks, kDiscard * kStackBytes) == 0 &&
      munmap(stacks + (kDiscard + 1U) * kStackBytes, (kFibers - kDiscard - 1U) * kStackBytes) == 0);
  yukiihook::drain_retired(true);

  // Reuse an abandoned stack, then resume on the thread with the stale matching SP.
  FiberTask cancelled{}, replacement{};
  const auto before_reuse = tracker.count.load();
  std::thread([&] {
    cancelled.id = 80;
    init_fiber(&cancelled.ctx, stack_c, kStackBytes, fiber_body, &cancelled);
    switch_task(cancelled);
    std::thread([&] {
      replacement.id = 81;
      init_fiber(&replacement.ctx, stack_c, kStackBytes, fiber_body, &replacement);
      switch_task(replacement);
    }).join();
    yukiihook::drain_retired(true);
    const auto* stale_owner = find_current_thread_slot();
    TEST_CHECK(stale_owner != nullptr && stale_owner->proxy_stack.depth != 0U);
    const uint32_t stale_depth = stale_owner->proxy_stack.depth;
    switch_task(replacement);
    TEST_CHECK(replacement.done && replacement.out == 1313 &&
               stale_owner->proxy_stack.depth == stale_depth &&
               (!has_fiber_listener || (tracker.count.load() == before_reuse + 1U &&
                                        tracker.ids[before_reuse].load() == 81U)));
  }).join();
#endif
  if (has_fiber_listener) TEST_CHECK(lh.detach() == yukiihook::Error::kSuccess);
  TEST_CHECK(cn.value.unhook() == yukiihook::Error::kSuccess &&
             munmap(slab, 3U * kStackBytes + kContextStackBytes) == 0 && drain_and_wait_idle());
}

#if defined(__linux__) && (defined(__x86_64__) || defined(__i386__))
namespace {

enum class MigratedWaitMode {
  kIdle = 0,
  kDirectT1WaitsT2,
  kChainT1T3WaitT2,
  kDirectT2ReentrantAlone,
  kDirectT2ReentrantWithT3,
  kDepth2RecursiveUninstall,
  kListenerT1WaitsT2,
  kListenerT2Reentrant,
  kListenerReturnEarly,
  kListenerSlotHoleReuse,
};

struct MigratedWaitControl {
  MigratedWaitMode mode = MigratedWaitMode::kIdle;
  yukiihook::Hook* hook = nullptr;
  yukiihook::Listener* listener = nullptr;
  std::atomic<bool> t2_entered{false}, t2_release{false}, t3_entered{false}, t3_release{false};
  std::atomic<bool> reentrant_calling{false}, reentrant_done{false};
  std::atomic<yukiihook::Error> reentrant_err{yukiihook::Error::kInvalidArgument};
  std::atomic<unsigned> orig_calls{0U}, enter_calls{0U}, leave_calls{0U}, leave_skipped{0U};
  yukiihook_c_invocation_context* stale_ctx = nullptr;

  // Clang at -O0 can lower fetch_add to a memory-order jump table. Keep it
  // outside the i386 fixture whose return stack adjustment must be provable.
  __attribute__((noinline)) void record_original_call() {
    orig_calls.fetch_add(1U, std::memory_order_relaxed);
  }
};

MigratedWaitControl* g_migrated_wait_ctrl = nullptr;
thread_local int g_migrated_wait_role = 0;
constexpr yukiihook::UnhookMode kWaitModeFlags =
    yukiihook::UnhookMode::kRestoreBytes | yukiihook::UnhookMode::kWaitCallbacks;

FIBER_MIGRATABLE_FN TEST_NOINLINE_TARGET int migrated_wait_target(int x) {
  __asm__ volatile("nop\n\tnop\n\tnop\n\tnop" : "+r"(x) : : "memory");
  if (MigratedWaitControl* ctrl = g_migrated_wait_ctrl) {
    ctrl->record_original_call();
    if ((ctrl->mode == MigratedWaitMode::kChainT1T3WaitT2 && g_migrated_wait_role == 1) ||
        (ctrl->mode == MigratedWaitMode::kListenerSlotHoleReuse && g_migrated_wait_role == 4)) {
      FiberTask* t = g_tls_active_fiber;
      TEST_CHECK(t != nullptr && t->sched != nullptr);
      yh_engine_fiber_switch(&t->ctx, t->sched);
      if (ctrl->mode == MigratedWaitMode::kChainT1T3WaitT2) {
        ctrl->t2_entered.store(true, std::memory_order_release);
        while (!ctrl->t2_release.load(std::memory_order_acquire)) usleep(500);
      }
    }
  }
  return x * 10 + 7;
}

FIBER_MIGRATABLE_FN TEST_NOINLINE_TARGET int migrated_wait_direct_repl(int x) {
  MigratedWaitControl* ctrl = g_migrated_wait_ctrl;
  const UnaryFn orig = yukiihook::current_original<UnaryFn>();
  TEST_CHECK(ctrl != nullptr && orig != nullptr);
  if (ctrl->mode == MigratedWaitMode::kDepth2RecursiveUninstall) {
    if (x == 2) return migrated_wait_target(1) + 10;
    if (x == 1) {
      ctrl->reentrant_err.store(ctrl->hook->uninstall(kWaitModeFlags), std::memory_order_release);
      ctrl->reentrant_done.store(true, std::memory_order_release);
      return call_generated_entry(orig, x) + 100;
    }
  }
  if (g_migrated_wait_role == 3) {
    ctrl->t3_entered.store(true, std::memory_order_release);
    while (!ctrl->t3_release.load(std::memory_order_acquire)) usleep(500);
    return call_generated_entry(orig, x) + 100;
  }
  if (g_migrated_wait_role == 1) {
    FiberTask* t = g_tls_active_fiber;
    TEST_CHECK(t != nullptr && t->sched != nullptr);
    yh_engine_fiber_switch(&t->ctx, t->sched);
    if (ctrl->mode == MigratedWaitMode::kDirectT1WaitsT2) {
      ctrl->t2_entered.store(true, std::memory_order_release);
      while (!ctrl->t2_release.load(std::memory_order_acquire)) usleep(500);
    } else if (ctrl->mode == MigratedWaitMode::kDirectT2ReentrantAlone ||
               ctrl->mode == MigratedWaitMode::kDirectT2ReentrantWithT3) {
      ctrl->reentrant_calling.store(true, std::memory_order_release);
      ctrl->reentrant_err.store(ctrl->hook->uninstall(kWaitModeFlags), std::memory_order_release);
      ctrl->reentrant_done.store(true, std::memory_order_release);
    }
  }
  return call_generated_entry(orig, x) + 100;
}

FIBER_MIGRATABLE_FN TEST_NOINLINE_TARGET int migrated_wait_chain1_repl(int x) {
  return call_generated_entry(yukiihook::current_original<UnaryFn>(), x) + 100;
}
FIBER_MIGRATABLE_FN TEST_NOINLINE_TARGET int migrated_wait_chain2_repl(int x) {
  return call_generated_entry(yukiihook::current_original<UnaryFn>(), x) + 200;
}
FIBER_MIGRATABLE_FN TEST_NOINLINE_TARGET void migrated_wait_fiber_body(void* raw) {
  auto* t = static_cast<FiberTask*>(raw);
  t->out = migrated_wait_target(t->id);
  t->done = true;
  yh_engine_fiber_switch(&t->ctx, t->sched);
}

struct IntelPair {
  uintptr_t lo, hi;
};
TEST_NOINLINE_TARGET IntelPair intel_pair_target(uintptr_t a, uintptr_t b) {
  __asm__ volatile("" : "+r"(a), "+r"(b) : : "memory");
  return {a + 3U, b ^ 0x5aU};
}
TEST_NOINLINE_TARGET uint64_t intel_u64_target(uint64_t v) {
  __asm__ volatile("" : "+r"(v) : : "memory");
  return v + 0x100000002ULL;
}
TEST_NOINLINE_TARGET int intel_misaligned_target(int x) {
  __asm__ volatile("" : "+r"(x) : : "memory");
  return x * 5 + 1;
}
TEST_NOINLINE_TARGET int intel_simd_target(int x) {
  __asm__ volatile("" : "+r"(x) : : "memory");
  return x + 11;
}
TEST_NOINLINE_TARGET double intel_f64_target(double x) {
  volatile double v = x;
  return v * 2.0 + 1.5;
}
TEST_NOINLINE_TARGET float intel_f32_target(float x) {
  volatile float v = x;
  return v + 0.5F;
}
TEST_NOINLINE_TARGET int intel_throw_target(int x) {
  __asm__ volatile("" : "+r"(x) : : "memory");
  if (x < 0) throw std::runtime_error("intel_core_throw");
  return x + 7;
}
#if defined(__i386__)
__attribute__((cdecl)) TEST_NOINLINE_TARGET int i386_cdecl_target(int a, int b) {
  __asm__ volatile("" : "+r"(a), "+r"(b) : : "memory");
  return a + b * 2;
}
__attribute__((stdcall)) TEST_NOINLINE_TARGET int i386_stdcall_target(int a, int b) {
  __asm__ volatile("" : "+r"(a), "+r"(b) : : "memory");
  return a * 3 + b;
}
__attribute__((fastcall)) TEST_NOINLINE_TARGET int i386_fastcall_target(int a, int b) {
  __asm__ volatile("" : "+r"(a), "+r"(b) : : "memory");
  return a * 5 + b;
}
__attribute__((regparm(3))) TEST_NOINLINE_TARGET int i386_regparm_target(int a, int b, int c) {
  __asm__ volatile("" : "+r"(a), "+r"(b), "+r"(c) : : "memory");
  return a + b * 10 + c * 100;
}
#endif

__attribute__((noinline, target("sse2"))) void clobber_sse_mxcsr() {
  uint32_t rc_zero = 0x5f80U;
  __asm__ volatile("pxor %%xmm0,%%xmm0\n\tpxor %%xmm1,%%xmm1\n\tldmxcsr %0"
                   :
                   : "m"(rc_zero)
                   : "xmm0", "xmm1", "memory");
}
__attribute__((noinline, target("avx"))) void clobber_avx() {
  __asm__ volatile("vxorps %%ymm0,%%ymm0,%%ymm0\n\tvxorps %%ymm1,%%ymm1,%%ymm1"
                   :
                   :
                   : "ymm0", "ymm1");
}
__attribute__((noinline, target("avx512f"))) void clobber_avx512() {
  const uint32_t z = 0x1234U;
  __asm__ volatile("vpxord %%zmm0,%%zmm0,%%zmm0\n\tkmovw %0,%%k1" : : "r"(z) : "zmm0", "k1");
}

}  // namespace

void test_intel_migrated_fiber_wait_callbacks(bool under_qemu) {
  const auto qemu_be = make_qemu_quiesced_backend();
  yukiihook::InstallOptions copts{};
  copts.safe_reclaim_proxy = true;
  if (under_qemu) copts.backend_override = &qemu_be;
  constexpr size_t kStackBytes = size_t{64} * 1024U;
  void* stack =
      mmap(nullptr, kStackBytes, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  TEST_CHECK(stack != MAP_FAILED);

  auto switch_role = [](FiberTask& t, FiberCtx& sched, int role) {
    t.sched = &sched;
    g_tls_active_fiber = &t;
    g_migrated_wait_role = role;
    yh_engine_fiber_switch(&sched, &t.ctx);
    g_migrated_wait_role = 0;
    g_tls_active_fiber = nullptr;
  };
  auto clear_and_drain = []() {
    g_migrated_wait_ctrl = nullptr;
    TEST_CHECK(drain_and_wait_idle());
  };
  // The last removal can be refused while a peer's stack still contains
  // interior code pointers. Keep a deadline and propagate any other failure.
  auto retry_restore = [](const auto& remove) {
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(2);
    do {
      const auto error = remove();
      if (error != yukiihook::Error::kConcurrentUnsafe) return error;
      usleep(1000);
    } while (std::chrono::steady_clock::now() < deadline);
    return yukiihook::Error::kConcurrentUnsafe;
  };
  auto run_coord_release = [](const std::atomic<bool>& calling, const std::atomic<bool>& entered,
                              std::atomic<bool>& release, const std::atomic<bool>& done,
                              const std::atomic<bool>* extra = nullptr) {
    const auto *pc = &calling, *pe = &entered, *pd = &done;
    auto* pr = &release;
    return std::thread([pc, pe, pr, pd, extra] {
      while (!pc->load(std::memory_order_acquire) || !pe->load(std::memory_order_acquire) ||
             (extra != nullptr && !extra->load(std::memory_order_acquire)))
        usleep(500);
      // A quiescence signal can interrupt usleep and release T2 prematurely.
      std::this_thread::sleep_for(std::chrono::milliseconds(50));
      TEST_CHECK(!pd->load(std::memory_order_acquire));
      pr->store(true, std::memory_order_release);
    });
  };
  auto install_direct_hook = [&](MigratedWaitControl& ctrl, yukiihook::Hook& out_hook) {
    g_migrated_wait_ctrl = &ctrl;
    auto hres = yukiihook::install_closure(fn_to_void(migrated_wait_target),
                                           fn_to_void(migrated_wait_direct_repl), nullptr, copts);
    TEST_CHECK(hres.ok());
    out_hook = std::move(hres.value);
    ctrl.hook = &out_hook;
  };
  auto run_migrated = [&](int id, int expected_out, const auto& on_t1_yield) {
    FiberTask task{};
    task.id = id;
    init_fiber(&task.ctx, stack, kStackBytes, migrated_wait_fiber_body, &task);
    std::atomic<bool> yielded{false}, done{false};
    std::thread t1([&] {
      FiberCtx s1{};
      switch_role(task, s1, 1);
      TEST_CHECK(!task.done);
      yielded.store(true, std::memory_order_release);
      on_t1_yield();
      while (!done.load(std::memory_order_acquire)) usleep(200);
    });
    std::thread t2([&] {
      while (!yielded.load(std::memory_order_acquire)) usleep(200);
      FiberCtx s2{};
      switch_role(task, s2, 2);
      TEST_CHECK(task.done && task.out == expected_out);
      done.store(true, std::memory_order_release);
    });
    t1.join(), t2.join();
    TEST_CHECK(done.load(std::memory_order_acquire));
  };

  {  // 1. Direct closure hook: T1 waits for migrated T2.
    MigratedWaitControl ctrl{MigratedWaitMode::kDirectT1WaitsT2};
    yukiihook::Hook hook;
    install_direct_hook(ctrl, hook);
    std::atomic<bool> calling{false}, done{false};
    auto coord = run_coord_release(calling, ctrl.t2_entered, ctrl.t2_release, done);
    run_migrated(5, 157, [&] {
      while (!ctrl.t2_entered.load(std::memory_order_acquire)) usleep(200);
      calling.store(true, std::memory_order_release);
      TEST_CHECK(hook.uninstall(kWaitModeFlags) == yukiihook::Error::kSuccess);
      done.store(true, std::memory_order_release);
    });
    coord.join();
    TEST_CHECK(done.load(std::memory_order_acquire));
    clear_and_drain();
  }
  {  // 2. Chain hook: T1 and T3 wait for migrated T2.
    MigratedWaitControl ctrl{MigratedWaitMode::kChainT1T3WaitT2};
    g_migrated_wait_ctrl = &ctrl;
    auto c1 = yukiihook::chain_hook_closure(migrated_wait_target, migrated_wait_chain1_repl,
                                            nullptr, copts);
    auto c2 = yukiihook::chain_hook_closure(migrated_wait_target, migrated_wait_chain2_repl,
                                            nullptr, copts);
    TEST_CHECK(c1.ok() && c2.ok());
    std::atomic<bool> c1c{false}, c1d{false}, c2c{false}, c2d{false};
    auto unhook_wait = [&](yukiihook::ChainNode& node) {
      return retry_restore([&] { return node.unhook(kWaitModeFlags); });
    };
    std::thread t3([&] {
      while (!ctrl.t2_entered.load(std::memory_order_acquire)) usleep(200);
      c2c.store(true, std::memory_order_release);
      TEST_CHECK(unhook_wait(c2.value) == yukiihook::Error::kSuccess);
      TEST_CHECK(ctrl.t2_release.load(std::memory_order_acquire));
      c2d.store(true, std::memory_order_release);
    });
    auto coord = run_coord_release(c1c, ctrl.t2_entered, ctrl.t2_release, c1d, &c2c);
    run_migrated(6, 367, [&] {
      while (!ctrl.t2_entered.load(std::memory_order_acquire)) usleep(200);
      c1c.store(true, std::memory_order_release);
      TEST_CHECK(unhook_wait(c1.value) == yukiihook::Error::kSuccess);
      TEST_CHECK(ctrl.t2_release.load(std::memory_order_acquire));
      c1d.store(true, std::memory_order_release);
    });
    t3.join(), coord.join();
    TEST_CHECK(c1d.load(std::memory_order_acquire) && c2d.load(std::memory_order_acquire));
    clear_and_drain();
  }
  {  // 3a. Migrated T2 reentrant uninstall alone.
    MigratedWaitControl ctrl{MigratedWaitMode::kDirectT2ReentrantAlone};
    yukiihook::Hook hook;
    install_direct_hook(ctrl, hook);
    run_migrated(7, 177, [] {});
    TEST_CHECK(ctrl.reentrant_done.load(std::memory_order_acquire) &&
               ctrl.reentrant_err.load(std::memory_order_acquire) == yukiihook::Error::kSuccess &&
               migrated_wait_target(7) == 77);
    clear_and_drain();
  }
  {  // 3b. Migrated T2 reentrant uninstall waits for concurrent T3.
    MigratedWaitControl ctrl{MigratedWaitMode::kDirectT2ReentrantWithT3};
    yukiihook::Hook hook;
    install_direct_hook(ctrl, hook);
    std::atomic<bool> t3_done{false};
    std::thread t3([&] {
      g_migrated_wait_role = 3;
      const int out = migrated_wait_target(8);
      g_migrated_wait_role = 0;
      TEST_CHECK(out == 187);
      t3_done.store(true, std::memory_order_release);
    });
    while (!ctrl.t3_entered.load(std::memory_order_acquire)) usleep(200);
    auto coord = run_coord_release(ctrl.reentrant_calling, ctrl.t3_entered, ctrl.t3_release,
                                   ctrl.reentrant_done);
    run_migrated(9, 197, [] {});
    coord.join(), t3.join();
    TEST_CHECK(t3_done.load(std::memory_order_acquire) &&
               ctrl.reentrant_done.load(std::memory_order_acquire) &&
               ctrl.reentrant_err.load(std::memory_order_acquire) == yukiihook::Error::kSuccess);
    clear_and_drain();
  }
  {  // 4. Depth-2 recursion calling uninstall(kWaitCallbacks).
    MigratedWaitControl ctrl{MigratedWaitMode::kDepth2RecursiveUninstall};
    yukiihook::Hook hook;
    install_direct_hook(ctrl, hook);
    TEST_CHECK(migrated_wait_target(2) == 127 &&
               ctrl.reentrant_done.load(std::memory_order_acquire) &&
               ctrl.reentrant_err.load(std::memory_order_acquire) == yukiihook::Error::kSuccess &&
               migrated_wait_target(2) == 27);
    clear_and_drain();
  }
  if (yukiihook::has_feature(yukiihook::Feature::kInvocationListener)) {  // 5a-5e. Listener cases.
    yukiihook::InstallOptions lopts{};
    if (under_qemu) lopts.backend_override = &qemu_be;
    yukiihook::InvocationListener spec{};
    spec.on_enter = [](yukiihook_c_invocation_context* ctx) {
      MigratedWaitControl* ctrl = g_migrated_wait_ctrl;
      if (ctrl == nullptr) return;
      ctrl->enter_calls.fetch_add(1U, std::memory_order_acq_rel);
      if (g_migrated_wait_role == 1) {
        FiberTask* t = g_tls_active_fiber;
        TEST_CHECK(t != nullptr && t->sched != nullptr);
        yh_engine_fiber_switch(&t->ctx, t->sched);
        if (ctrl->mode == MigratedWaitMode::kListenerT1WaitsT2) {
          ctrl->t2_entered.store(true, std::memory_order_release);
          while (!ctrl->t2_release.load(std::memory_order_acquire)) usleep(500);
        } else if (ctrl->mode == MigratedWaitMode::kListenerT2Reentrant) {
          ctrl->reentrant_err.store(ctrl->listener->detach(kWaitModeFlags),
                                    std::memory_order_release);
          ctrl->reentrant_done.store(true, std::memory_order_release);
        } else if (ctrl->mode == MigratedWaitMode::kListenerReturnEarly) {
          ctrl->stale_ctx = ctx;
          TEST_CHECK(yukiihook::return_early(ctx, 42) == yukiihook::Error::kSuccess);
        }
      }
    };
    spec.on_leave = [](yukiihook_c_invocation_context* ctx) {
      MigratedWaitControl* ctrl = g_migrated_wait_ctrl;
      if (ctrl == nullptr) return;
      ctrl->leave_calls.fetch_add(1U, std::memory_order_acq_rel);
      if (ctrl->mode == MigratedWaitMode::kListenerReturnEarly &&
          yukiihook_c_invocation_is_original_skipped(ctx) != 0)
        ctrl->leave_skipped.fetch_add(1U, std::memory_order_acq_rel);
    };
    // 5a. Test the callback wait alone and with last-listener restoration.
    for (bool keep_installed : {true, false}) {
      MigratedWaitControl ctrl{MigratedWaitMode::kListenerT1WaitsT2};
      g_migrated_wait_ctrl = &ctrl;
      yukiihook::Listener keeper;
      if (keep_installed) {
        yukiihook::InvocationListener peer{};
        peer.on_enter = [](yukiihook_c_invocation_context*) {};
        auto attached = yukiihook::attach(migrated_wait_target, peer, lopts);
        TEST_CHECK(attached.ok());
        keeper = std::move(attached.value);
      }
      auto lres = yukiihook::attach(migrated_wait_target, spec, lopts);
      TEST_CHECK(lres.ok());
      ctrl.listener = &lres.value;
      std::atomic<bool> calling{false}, done{false};
      auto coord = run_coord_release(calling, ctrl.t2_entered, ctrl.t2_release, done);
      run_migrated(10, 107, [&] {
        while (!ctrl.t2_entered.load(std::memory_order_acquire)) usleep(200);
        calling.store(true, std::memory_order_release);
        auto detach = [&] { return lres.value.detach(kWaitModeFlags); };
        TEST_CHECK((keep_installed ? detach() : retry_restore(detach)) ==
                   yukiihook::Error::kSuccess);
        TEST_CHECK(ctrl.t2_release.load(std::memory_order_acquire));
        done.store(true, std::memory_order_release);
      });
      coord.join();
      TEST_CHECK(done.load(std::memory_order_acquire));
      if (keep_installed) TEST_CHECK(keeper.detach(kWaitModeFlags) == yukiihook::Error::kSuccess);
      clear_and_drain();
    }
    {  // 5b. Reentrant last-listener removal after migration.
      MigratedWaitControl rctrl{MigratedWaitMode::kListenerT2Reentrant};
      g_migrated_wait_ctrl = &rctrl;
      auto rres = yukiihook::attach(migrated_wait_target, spec, lopts);
      TEST_CHECK(rres.ok());
      rctrl.listener = &rres.value;
      run_migrated(11, 117, [] {});
      TEST_CHECK(rctrl.reentrant_done.load(std::memory_order_acquire) &&
                 rctrl.reentrant_err.load(std::memory_order_acquire) == yukiihook::Error::kSuccess);
      clear_and_drain();
    }
    for (bool migrate : {false, true}) {  // 5c & 5d.
      MigratedWaitControl ctrl{MigratedWaitMode::kListenerReturnEarly};
      g_migrated_wait_ctrl = &ctrl;
      auto lres = yukiihook::attach(migrated_wait_target, spec, lopts);
      TEST_CHECK(lres.ok());
      if (migrate) {
        run_migrated(12, 42, [] {});
      } else {
        FiberTask task{};
        task.id = 12;
        init_fiber(&task.ctx, stack, kStackBytes, migrated_wait_fiber_body, &task);
        std::thread([&] {
          FiberCtx s1{};
          switch_role(task, s1, 1);
          TEST_CHECK(!task.done);
          switch_role(task, s1, 1);
          TEST_CHECK(task.done && task.out == 42);
        }).join();
      }
      TEST_CHECK(
          ctrl.orig_calls.load(std::memory_order_acquire) == 0U &&
          ctrl.enter_calls.load(std::memory_order_acquire) == 1U &&
          ctrl.leave_calls.load(std::memory_order_acquire) == 1U &&
          ctrl.leave_skipped.load(std::memory_order_acquire) == 1U && ctrl.stale_ctx != nullptr &&
          yukiihook::return_early(ctrl.stale_ctx, 99) == yukiihook::Error::kInvalidArgument &&
          lres.value.detach(kWaitModeFlags) == yukiihook::Error::kSuccess);
      clear_and_drain();
    }
    {  // 5e: Hole reuse in listener stack.
      constexpr size_t kFiberCount = 32U;
      void* pool = mmap(nullptr, kFiberCount * kStackBytes, PROT_READ | PROT_WRITE,
                        MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
      TEST_CHECK(pool != MAP_FAILED);
      MigratedWaitControl ctrl{MigratedWaitMode::kListenerSlotHoleReuse};
      g_migrated_wait_ctrl = &ctrl;
      auto lres = yukiihook::attach(migrated_wait_target, spec, lopts);
      TEST_CHECK(lres.ok());
      std::thread([&] {
        std::vector<FiberTask> tasks(kFiberCount);
        FiberCtx sched{};
        for (size_t i = 0U; i != kFiberCount; ++i) {
          tasks[i].id = static_cast<int>(i);
          init_fiber(&tasks[i].ctx, static_cast<uint8_t*>(pool) + i * kStackBytes, kStackBytes,
                     migrated_wait_fiber_body, &tasks[i]);
          switch_role(tasks[i], sched, 4);
          TEST_CHECK(!tasks[i].done);
        }
        TEST_CHECK(ctrl.enter_calls.load() == 32U && ctrl.leave_calls.load() == 0U);
        for (size_t i = 0U; i != kFiberCount - 1U; ++i) {
          switch_role(tasks[i], sched, 0);
          TEST_CHECK(tasks[i].done && tasks[i].out == static_cast<int>(i) * 10 + 7);
        }
        TEST_CHECK(ctrl.enter_calls.load() == 32U && ctrl.leave_calls.load() == 31U &&
                   migrated_wait_target(99) == 997 && ctrl.enter_calls.load() == 33U &&
                   ctrl.leave_calls.load() == 32U);
        switch_role(tasks[kFiberCount - 1U], sched, 0);
        TEST_CHECK(tasks[kFiberCount - 1U].done && ctrl.leave_calls.load() == 33U);
      }).join();
      TEST_CHECK(lres.value.detach(kWaitModeFlags) == yukiihook::Error::kSuccess &&
                 munmap(pool, kFiberCount * kStackBytes) == 0);
      clear_and_drain();
    }
  }
  TEST_CHECK(munmap(stack, kStackBytes) == 0);
}

void test_intel_core_abi_unwind_and_contracts(bool under_qemu) {
  const auto qemu_be = make_qemu_quiesced_backend();
  yukiihook::InstallOptions opts{};
  opts.safe_reclaim_proxy = true;
  if (under_qemu) opts.backend_override = &qemu_be;

  // 1. Two-register struct and scalar u64 returns + i386 calling conventions and x87 balance.
  auto hp = yukiihook::install_closure(
      fn_to_void(intel_pair_target), fn_to_void(+[](uintptr_t a, uintptr_t b) -> IntelPair {
        const auto o = yukiihook::current_original<decltype(&intel_pair_target)>();
        IntelPair p = call_generated_entry(o, a, b);
        return {p.lo + 100U, p.hi + 200U};
      }),
      nullptr, opts);
  TEST_CHECK(hp.ok());
  const IntelPair pr = intel_pair_target(10U, 0x20U);
  TEST_CHECK(pr.lo == 113U && pr.hi == (0x20U ^ 0x5aU) + 200U &&
             hp.value.uninstall() == yukiihook::Error::kSuccess);

  static yukiihook::OriginalSlot<decltype(&intel_u64_target)> s_u64_orig;
  auto hu64 = yukiihook::install(
      intel_u64_target,
      +[](uint64_t v) -> uint64_t {
        return call_generated_entry(s_u64_orig.load(), v) + 0x200000003ULL;
      },
      &s_u64_orig, opts);
  TEST_CHECK(hu64.ok() && intel_u64_target(5ULL) == 0x30000000aULL &&
             hu64.value.uninstall() == yukiihook::Error::kSuccess);

#if defined(__i386__)
  auto hc = yukiihook::install_closure(
      fn_to_void(i386_cdecl_target), fn_to_void(+[](int a, int b) __attribute__((cdecl)) {
        return call_generated_entry(yukiihook::current_original<decltype(&i386_cdecl_target)>(), a,
                                    b) +
               1;
      }),
      nullptr, opts);
  auto hs = yukiihook::install_closure(
      fn_to_void(i386_stdcall_target), fn_to_void(+[](int a, int b) __attribute__((stdcall)) {
        return call_generated_entry<CallAbiStdcall>(
                   yukiihook::current_original<decltype(&i386_stdcall_target)>(), a, b) +
               2;
      }),
      nullptr, opts);
  auto hf = yukiihook::install_closure(
      fn_to_void(i386_fastcall_target), fn_to_void(+[](int a, int b) __attribute__((fastcall)) {
        return call_generated_entry(yukiihook::current_original<decltype(&i386_fastcall_target)>(),
                                    a, b) +
               3;
      }),
      nullptr, opts);
  auto hr = yukiihook::install_closure(
      fn_to_void(i386_regparm_target),
      fn_to_void(+[](int a, int b, int c) __attribute__((regparm(3))) {
        return call_generated_entry<CallAbiRegparm3>(
                   yukiihook::current_original<decltype(&i386_regparm_target)>(), a, b, c) +
               4;
      }),
      nullptr, opts);
  TEST_CHECK(hc.ok() && hs.ok() && hf.ok() && hr.ok() && i386_cdecl_target(3, 4) == 12 &&
             i386_stdcall_target(3, 4) == 15 && i386_fastcall_target(3, 4) == 22 &&
             i386_regparm_target(1, 2, 3) == 325 &&
             hc.value.uninstall() == yukiihook::Error::kSuccess &&
             hs.value.uninstall() == yukiihook::Error::kSuccess &&
             hf.value.uninstall() == yukiihook::Error::kSuccess &&
             hr.value.uninstall() == yukiihook::Error::kSuccess);
#endif

  // 2. Float/double st(0)/xmm0 returns and listener short-circuit + i386 callee-pop balance.
  if (yukiihook::has_feature(yukiihook::Feature::kInvocationListener)) {
    yukiihook::InvocationListener ls{};
    ls.on_enter = [](yukiihook_c_invocation_context* ctx) {
      TEST_CHECK(yukiihook::return_early(ctx, -3.25F) == yukiihook::Error::kSuccess);
    };
    auto lf32 = yukiihook::attach(intel_f32_target, ls, opts);
    ls.on_enter = [](yukiihook_c_invocation_context* ctx) {
      TEST_CHECK(yukiihook::return_early(ctx, 19.5) == yukiihook::Error::kSuccess);
    };
    auto lf64 = yukiihook::attach(intel_f64_target, ls, opts);
    TEST_CHECK(lf32.ok() && lf64.ok());
    for (int i = 0; i < 4; ++i)
      TEST_CHECK(intel_f32_target(1.0F) == -3.25F && intel_f64_target(2.0) == 19.5);
    TEST_CHECK(lf32.value.detach() == yukiihook::Error::kSuccess &&
               lf64.value.detach() == yukiihook::Error::kSuccess);
#if defined(__i386__)
    ls.on_enter = [](yukiihook_c_invocation_context* ctx) {
      TEST_CHECK(yukiihook::return_early(ctx, 777) == yukiihook::Error::kSuccess);
    };
    auto lstd = yukiihook::attach(i386_stdcall_target, ls, opts);
    TEST_CHECK(lstd.ok());
    volatile int acc = 0;
    for (int i = 0; i < 16; ++i) acc += i386_stdcall_target(i, i + 1);
    TEST_CHECK(acc == 16 * 777 && lstd.value.detach() == yukiihook::Error::kSuccess);
#endif
  }

  // 3. Instrument: misaligned SP 16-byte callback alignment + MXCSR/XMM/AVX/AVX512 preservation.
  if (yukiihook::has_feature(yukiihook::Feature::kInstrument)) {
    bool saw_misaligned = false;
    auto halign = yukiihook::instrument(
        intel_misaligned_target,
        [](yukiihook_c_register_context* ctx, void* ud) {
          alignas(16) volatile uint8_t probe[16]{};
#if defined(__x86_64__)
          const uintptr_t entry_sp = static_cast<uintptr_t>(ctx->regs.x64.rsp);
          const bool bad_entry = (entry_sp & 15U) == 0U;
#else
          const uintptr_t entry_sp = static_cast<uintptr_t>(ctx->regs.x86.esp);
          const bool bad_entry = (entry_sp & 15U) == 4U;
#endif
          TEST_CHECK(bad_entry && (reinterpret_cast<uintptr_t>(probe) & 15U) == 0U);
          *static_cast<bool*>(ud) = true;
        },
        &saw_misaligned, opts);
    TEST_CHECK(halign.ok() && yh_intel_misaligned_call(intel_misaligned_target, 9) == 46 &&
               saw_misaligned && halign.value.uninstall() == yukiihook::Error::kSuccess);

#if defined(__x86_64__)
    // Exercise both identical transfers and reuse across more stack addresses
    // than there are static transfer slots.
    auto redirect = yukiihook::instrument(
        intel_simd_target,
        [](yukiihook_c_register_context* ctx, void*) {
          ctx->regs.x64.rip = reinterpret_cast<uintptr_t>(&intel_misaligned_target);
        },
        nullptr, opts);
    TEST_CHECK(redirect.ok());
    for (int i = 0; i < 300; ++i) {
      auto* const pad = static_cast<volatile char*>(__builtin_alloca(16U));
      *pad = 1;
      TEST_CHECK(intel_simd_target(i) == i * 5 + 1);
      TEST_CHECK(intel_simd_target(i + 1) == (i + 1) * 5 + 1 && *pad == 1);
    }
    TEST_CHECK(redirect.value.uninstall() == yukiihook::Error::kSuccess);
#endif

    yukiihook::InstallOptions ns_opts = opts;
    ns_opts.instrument_no_simd = true;
    uint32_t ns_hits = 0U;
    auto hns = yukiihook::instrument(
        intel_simd_target,
        [](yukiihook_c_register_context*, void* ud) { ++(*static_cast<uint32_t*>(ud)); }, &ns_hits,
        ns_opts);
    TEST_CHECK(hns.ok() && intel_simd_target(4) == 15 && ns_hits == 1U &&
               hns.value.uninstall() == yukiihook::Error::kSuccess);

    unsigned max_leaf = __get_cpuid_max(0U, nullptr), eax = 0, ebx = 0, ecx = 0, edx = 0;
    bool has_osxsave = false, cpu_avx = false, cpu_avx512 = false;
    if (max_leaf >= 1U && __get_cpuid(1U, &eax, &ebx, &ecx, &edx) != 0) {
      has_osxsave = (ecx & (1U << 27U)) != 0U;
      cpu_avx = (ecx & (1U << 28U)) != 0U;
    }
    uint64_t xcr0 = 0ULL;
    if (has_osxsave) {
      uint32_t xlo = 0U, xhi = 0U;
      __asm__ volatile("xgetbv" : "=a"(xlo), "=d"(xhi) : "c"(0U));
      xcr0 = (uint64_t{xhi} << 32U) | xlo;
    }
    const bool has_avx = cpu_avx && (xcr0 & 0x6ULL) == 0x6ULL;
    if (has_avx && max_leaf >= 7U && __get_cpuid_count(7U, 0U, &eax, &ebx, &ecx, &edx) != 0)
      cpu_avx512 = ((ebx & (1U << 16U)) != 0U) && (xcr0 & 0xe6ULL) == 0xe6ULL;

    IntelSimdProbe sp{};
    for (int lvl : {0, 1, 2}) {
      if ((lvl == 1 && !has_avx) || (lvl == 2 && !cpu_avx512) ||
          !yukiihook::has_feature(yukiihook::Feature::kAvxPreservation)) {
        if (lvl >= 1) {
          std::printf("SKIP Intel AVX%s preservation: CPU/OS lacks support\n",
                      lvl == 2 ? "-512 ZMM/opmask" : " YMM");
          continue;
        }
      }
      int cur_lvl = lvl;
      auto hsse = yukiihook::instrument(
          intel_simd_target,
          +[](yukiihook_c_register_context*, void* ud) {
            const int lv = *static_cast<const int*>(ud);
            clobber_sse_mxcsr();
            if (lv >= 1) clobber_avx();
            if (lv >= 2) clobber_avx512();
          },
          &cur_lvl, opts);
      TEST_CHECK(hsse.ok());
      for (size_t i = 0; i < 64U; ++i) sp.in[i] = static_cast<uint8_t>(0x30U + i);
      std::memset(sp.out, 0, sizeof(sp.out));
      sp.fn = reinterpret_cast<uintptr_t>(&intel_simd_target), sp.arg = 7U, sp.mxcsr = 0x3f80U,
      sp.mask = 0x5a3cU, sp.level = lvl;
      yh_intel_probe_simd_call(&sp);
      TEST_CHECK(sp.rc == 18 && sp.mxcsr == 0x3f80U && std::memcmp(sp.in, sp.out, 64U) == 0 &&
                 (lvl < 2 || sp.mask == 0x5a3cU) &&
                 hsse.value.uninstall() == yukiihook::Error::kSuccess);
    }
  }

  // 4. Unwind provider + C++ exception + _Unwind_Backtrace + C backtrace/resolve + tx + fork.
  if (yukiihook::has_feature(yukiihook::Feature::kBacktracer)) {
    TEST_CHECK(yukiihook::register_unwind_provider() == yukiihook::Error::kSuccess);
    static uintptr_t s_bt_pc = 0U;
    static size_t s_sys_frames = 0U;
    s_bt_pc = s_sys_frames = 0U;
    auto hthrow = yukiihook::install_closure(
        fn_to_void(intel_throw_target), fn_to_void(+[](int x) -> int {
          s_sys_frames = 0U;
          _Unwind_Backtrace(
              +[](struct _Unwind_Context*, void* ud) -> _Unwind_Reason_Code {
                return ++(*static_cast<size_t*>(ud)), _URC_NO_REASON;
              },
              &s_sys_frames);
          yukiihook_c_backtrace_frame fr[8]{};
          size_t fc = 0U;
          TEST_CHECK(yukiihook_c_backtrace(nullptr, YUKIIHOOK_C_BACKTRACE_ACCURATE, fr, 8U, &fc) ==
                         YUKIIHOOK_C_SUCCESS &&
                     fc >= 2U);
          s_bt_pc = reinterpret_cast<uintptr_t>(fr[0].pc);
          return call_generated_entry(yukiihook::current_original<decltype(&intel_throw_target)>(),
                                      x);
        }),
        nullptr, opts);
    TEST_CHECK(hthrow.ok());
    bool caught = false;
    try {
      (void)intel_throw_target(-1);
    } catch (const std::runtime_error& e) {
      caught = std::strcmp(e.what(), "intel_core_throw") == 0;
    }
    yukiihook_c_address_info ainfo{};
    ainfo.struct_size = sizeof(ainfo);
    const int32_t res_rc = yukiihook_c_resolve_address(reinterpret_cast<const void*>(s_bt_pc),
                                                       YUKIIHOOK_C_RESOLVE_PROVIDER, &ainfo);
    TEST_CHECK(caught && s_sys_frames >= 2U && s_bt_pc != 0U && intel_throw_target(5) == 12 &&
               hthrow.value.uninstall(yukiihook::UnhookMode::kRestoreBytes |
                                      yukiihook::UnhookMode::kWaitCallbacks) ==
                   yukiihook::Error::kSuccess);
    if (yukiihook::has_feature(yukiihook::Feature::kSymbolResolver)) {
      TEST_CHECK(res_rc == YUKIIHOOK_C_SUCCESS || res_rc == YUKIIHOOK_C_NOT_FOUND);
    } else {
      TEST_CHECK(res_rc == YUKIIHOOK_C_FEATURE_DISABLED);
    }
  }
  if (yukiihook::has_feature(yukiihook::Feature::kTransactions) &&
      yukiihook::has_feature(yukiihook::Feature::kSymbolHook)) {
    yukiihook_c_symbol_hook* sh = nullptr;
    void* so = nullptr;
    TEST_CHECK(yukiihook_c_begin_transaction() == YUKIIHOOK_C_SUCCESS &&
               yukiihook_c_symbol_hook_install(
                   "libyukiihook_test_target.so", "yukiihook_test_file_backed_add",
                   fn_to_void(+[](int a, int b) { return a + b + 500; }), nullptr, &so,
                   &sh) == YUKIIHOOK_C_SUCCESS &&
               yukiihook_c_abort_transaction() == YUKIIHOOK_C_SUCCESS &&
               yukiihook_c_symbol_hook_uninstall(sh, 0U) == YUKIIHOOK_C_SUCCESS &&
               yukiihook_test_file_backed_add(2, 5) == 7);
    yukiihook::linker_monitor_shutdown();
  }
  // 5. Multi-page (> 3 pages) function inline hook, altstack+misaligned-SP instrument transfer
  //    recycling, i386 Silvermont/frameless caller thunks, i386 ST(0)/fpu_ret_mode transitions,
  //    and ImageProvider carrier exclusion in pattern_scan.
  {
    const size_t psz = static_cast<size_t>(sysconf(_SC_PAGESIZE));
    const size_t map_len = psz * 4U;
    auto* multi_code = static_cast<uint8_t*>(
        mmap(nullptr, map_len, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0));
    TEST_CHECK(multi_code != MAP_FAILED);
    std::memset(multi_code, 0x90, map_len);
#if defined(__x86_64__)
    // endbr64; nop...; leal 11(%rdi), %eax; ret
    const uint8_t hdr[] = {0xf3, 0x0f, 0x1e, 0xfa};
    const uint8_t tail[] = {0x8d, 0x47, 0x0b, 0xc3};
#else
    // endbr32; nop...; movl 4(%esp), %eax; addl $11, %eax; ret
    const uint8_t hdr[] = {0xf3, 0x0f, 0x1e, 0xfb};
    const uint8_t tail[] = {0x8b, 0x44, 0x24, 0x04, 0x83, 0xc0, 0x0b, 0xc3};
#endif
    std::memcpy(multi_code, hdr, sizeof(hdr));
    std::memcpy(multi_code + map_len - sizeof(tail), tail, sizeof(tail));
    TEST_CHECK(mprotect(multi_code, map_len, PROT_READ | PROT_EXEC) == 0);
    using MultiFn = int (*)(int);
    auto multi_fn = reinterpret_cast<MultiFn>(reinterpret_cast<uintptr_t>(multi_code));
    static MultiFn s_multi_orig = nullptr;
    s_multi_orig = nullptr;
    yukiihook_c_install_options mopts{};
    yukiihook_c_install_options_init(&mopts);
    yukiihook_c_install_diagnostics mdiag{};
    mdiag.struct_size = sizeof(mdiag);
    mopts.diagnostics = &mdiag;
    yukiihook_c_hook* mhook = nullptr;
    TEST_CHECK(yukiihook_c_hook_install(
                   reinterpret_cast<void*>(multi_code), fn_to_void(+[](int v) -> int {
                     return call_generated_entry(s_multi_orig, v) * 2;
                   }),
                   &mopts, reinterpret_cast<void**>(&s_multi_orig), &mhook) == YUKIIHOOK_C_SUCCESS);
    TEST_CHECK(call_generated_entry(multi_fn, 9) == 40);
    TEST_CHECK(yukiihook_c_hook_uninstall(
                   mhook, YUKIIHOOK_C_UNHOOK_RESTORE_BYTES | YUKIIHOOK_C_UNHOOK_WAIT_CALLBACKS) ==
               YUKIIHOOK_C_SUCCESS);
    TEST_CHECK(drain_and_wait_idle());
    TEST_CHECK(munmap(multi_code, map_len) == 0);
  }

#if YUKIIHOOK_ENABLE_INSTRUMENT && !YUKIIHOOK_TEST_TSAN
  if (!under_qemu) {
    // Altstack + misaligned SP instrument stack-edit stress (>24 distinct SPs inside SA_ONSTACK).
    const size_t psz = static_cast<size_t>(sysconf(_SC_PAGESIZE));
    auto* inst_buf = static_cast<uint8_t*>(
        mmap(nullptr, psz, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0));
    TEST_CHECK(inst_buf != MAP_FAILED);
#if defined(__x86_64__)
    // Entry [0]: endbr64; subq $3, %rsp; nop x8 (instrument @ +8); addq $3, %rsp; movl $7, %eax;
    // ret Landing [64]: endbr64; popq %rax; ret  (callback pushes 77 onto edited misaligned/aligned
    // SP)
    const uint8_t prog[] = {0xf3, 0x0f, 0x1e, 0xfa, 0x48, 0x83, 0xec, 0x03, 0x90,
                            0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x48, 0x83,
                            0xc4, 0x03, 0xb8, 0x07, 0x00, 0x00, 0x00, 0xc3};
    const uint8_t land[] = {0xf3, 0x0f, 0x1e, 0xfa, 0x58, 0x48, 0x83, 0xc4, 0x03, 0xc3};
#else
    const uint8_t prog[] = {0xf3, 0x0f, 0x1e, 0xfb, 0x83, 0xec, 0x01, 0x90, 0x90, 0x90, 0x90, 0x90,
                            0x90, 0x90, 0x90, 0x83, 0xc4, 0x01, 0xb8, 0x07, 0x00, 0x00, 0x00, 0xc3};
    const uint8_t land[] = {0xf3, 0x0f, 0x1e, 0xfb, 0x58, 0x83, 0xc4, 0x01, 0xc3};
#endif
    std::memcpy(inst_buf, prog, sizeof(prog));
    std::memcpy(inst_buf + 64U, land, sizeof(land));
    TEST_CHECK(mprotect(inst_buf, psz, PROT_READ | PROT_EXEC) == 0);
    struct AltInstCtx {
      uintptr_t landing = 0U;
      int sig_no = 0;
      std::atomic<int> in_signal{0};
    } actx{reinterpret_cast<uintptr_t>(inst_buf + 64U), SIGUSR1, {0}};
    static auto* s_inst_fn = reinterpret_cast<int (*)()>(0);
    s_inst_fn = reinterpret_cast<int (*)()>(reinterpret_cast<uintptr_t>(inst_buf));
    auto hinst = yukiihook::instrument(
        reinterpret_cast<void*>(inst_buf + 8U),
        +[](yukiihook_c_register_context* ctx, void* ud) {
          auto* st = static_cast<AltInstCtx*>(ud);
#if defined(__x86_64__)
          ctx->regs.x64.rsp -= sizeof(uintptr_t);
          *reinterpret_cast<uintptr_t*>(static_cast<uintptr_t>(ctx->regs.x64.rsp)) = 77U;
          ctx->regs.x64.rip = st->landing;
#else
          ctx->regs.x86.esp -= sizeof(uintptr_t);
          *reinterpret_cast<uintptr_t*>(static_cast<uintptr_t>(ctx->regs.x86.esp)) = 77U;
          ctx->regs.x86.eip = static_cast<uint32_t>(st->landing);
#endif
          int expected = 0;
          if (st->in_signal.compare_exchange_strong(expected, 1, std::memory_order_acq_rel)) {
            raise(st->sig_no);
            st->in_signal.store(0, std::memory_order_release);
          }
        },
        &actx, opts);
    TEST_CHECK(hinst.ok());

    const size_t alt_sz = std::max<size_t>(size_t{64} * 1024U, MINSIGSTKSZ * 2U);
    void* alt_mem =
        mmap(nullptr, alt_sz, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    TEST_CHECK(alt_mem != MAP_FAILED);
    stack_t prev_ss{}, new_ss{};
    new_ss.ss_sp = alt_mem;
    new_ss.ss_size = alt_sz;
    new_ss.ss_flags = 0;
    TEST_CHECK(sigaltstack(&new_ss, &prev_ss) == 0);
    struct sigaction prev_sa{}, sa{};
    sa.sa_flags = SA_ONSTACK;
    sigemptyset(&sa.sa_mask);
    sa.sa_handler = +[](int) {
      auto recurse = [](auto& self, int depth) -> int {
        volatile char pad[32]{};
        pad[0] = static_cast<char>(depth);
        (void)pad;
        const int v = call_generated_entry(s_inst_fn);
        return depth > 0 ? (v + self(self, depth - 1)) : v;
      };
      TEST_CHECK(recurse(recurse, 23) == 77 * 24);
    };
    TEST_CHECK(sigaction(SIGUSR1, &sa, &prev_sa) == 0);
    for (int iter = 0; iter < 8; ++iter) {
      TEST_CHECK(call_generated_entry(s_inst_fn) == 77);
    }
    TEST_CHECK(sigaction(SIGUSR1, &prev_sa, nullptr) == 0);
    TEST_CHECK(sigaltstack(&prev_ss, nullptr) == 0);
    TEST_CHECK(munmap(alt_mem, alt_sz) == 0);
    TEST_CHECK(hinst.value.uninstall() == yukiihook::Error::kSuccess);
    TEST_CHECK(drain_and_wait_idle());
    TEST_CHECK(munmap(inst_buf, psz) == 0);
  }
#endif

#if defined(__i386__)
  {
    // Runtime verification for Silvermont `pushl %esi; ... movl 4(%ebp), %esi` caller thunk and
    // frameless `pushl 8(%esp)` caller thunk, preserving caller %esi and forwarding real caller PC.
    const size_t psz = static_cast<size_t>(sysconf(_SC_PAGESIZE));
    auto* thunk_page = static_cast<uint8_t*>(
        mmap(nullptr, psz, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0));
    TEST_CHECK(thunk_page != MAP_FAILED);
    static uintptr_t s_recorded_caller = 0U;
    static auto record_callee = +[](int a, int b, uintptr_t caller) -> int {
      s_recorded_caller = caller;
      return a + b;
    };
    // Wrapper 1 at +0: push ebp; mov ebp,esp; push esi; sub esp,16; mov eax,[ebp+8];
    // mov ecx,[ebp+12]; mov esi,[ebp+4]; mov [esp+8],esi; mov [esp+4],ecx; mov [esp],eax;
    // call record_callee; add esp,16; pop esi; pop ebp; ret
    uint8_t w1[] = {0x55, 0x89, 0xe5, 0x56, 0x83, 0xec, 0x10, 0x8b, 0x45, 0x08, 0x8b, 0x4d, 0x0c,
                    0x8b, 0x75, 0x04, 0x89, 0x74, 0x24, 0x08, 0x89, 0x4c, 0x24, 0x04, 0x89, 0x04,
                    0x24, 0xe8, 0,    0,    0,    0,    0x83, 0xc4, 0x10, 0x5e, 0x5d, 0xc3};
    const uint32_t rel1 = static_cast<uint32_t>(reinterpret_cast<uintptr_t>(+record_callee) -
                                                (reinterpret_cast<uintptr_t>(thunk_page) + 32U));
    std::memcpy(w1 + 28U, &rel1, 4U);
    std::memcpy(thunk_page, w1, sizeof(w1));

    // Wrapper 2 at +128: frameless sub esp,4; pushl 4(%esp); pushl 16(%esp); pushl 16(%esp);
    // call record_callee; add esp,16; ret
    uint8_t w2[] = {0x83, 0xec, 0x04, 0xff, 0x74, 0x24, 0x04, 0xff, 0x74, 0x24, 0x10, 0xff,
                    0x74, 0x24, 0x10, 0xe8, 0,    0,    0,    0,    0x83, 0xc4, 0x10, 0xc3};
    const uint32_t rel2 =
        static_cast<uint32_t>(reinterpret_cast<uintptr_t>(+record_callee) -
                              (reinterpret_cast<uintptr_t>(thunk_page + 128U) + 20U));
    std::memcpy(w2 + 16U, &rel2, 4U);
    std::memcpy(thunk_page + 128U, w2, sizeof(w2));
    TEST_CHECK(mprotect(thunk_page, psz, PROT_READ | PROT_EXEC) == 0);

    using WrapFn = int (*)(int, int);
    static yukiihook::OriginalSlot<WrapFn> s_worig{};
    for (size_t off : {size_t{0U}, size_t{128U}}) {
      auto fn = reinterpret_cast<WrapFn>(reinterpret_cast<uintptr_t>(thunk_page + off));
      s_recorded_caller = 0U;
      TEST_CHECK(call_generated_entry(fn, 10, 20) == 30);
      const uintptr_t direct_caller = s_recorded_caller;
      TEST_CHECK(direct_caller != 0U);

      s_worig.store(nullptr);
      auto wh = yukiihook::install(
          fn,
          +[](int a, int b) -> int { return call_generated_entry(s_worig.load(), a + 1, b + 2); },
          &s_worig, opts);
      TEST_CHECK(wh.ok());
      s_recorded_caller = 0U;
      uint32_t esi_before = 0x55aa33ccU, esi_after = 0U;
      uintptr_t expected_caller = 0U;
      auto fn_addr = reinterpret_cast<uintptr_t>(fn);
      asm volatile(
          "pushl %%esi\n\t"
          "movl %3, %%esi\n\t"
          "pushl $20\n\t"
          "pushl $10\n\t"
          "call *%0\n\t"
          "1:\n\t"
          "call 2f\n\t"
          "2:\n\t"
          "popl %2\n\t"
          "subl $(2b - 1b), %2\n\t"
          "addl $8, %%esp\n\t"
          "movl %%esi, %1\n\t"
          "popl %%esi"
          : "+a"(fn_addr), "=d"(esi_after), "=c"(expected_caller)
          : "2"(static_cast<uintptr_t>(esi_before))
          : "cc", "memory");
      const int out_sum = static_cast<int>(fn_addr);
      TEST_CHECK(out_sum == 33 && esi_after == esi_before);
      TEST_CHECK(s_recorded_caller == expected_caller);
      TEST_CHECK(wh.value.uninstall() == yukiihook::Error::kSuccess);
      TEST_CHECK(drain_and_wait_idle());
    }
    TEST_CHECK(munmap(thunk_page, psz) == 0);
  }

#if YUKIIHOOK_ENABLE_LISTENER
  {
    // Verify f64 -> u64 -> manual 80-bit long double (+2.5L and +0.0L) ST(0) listener overrides.
    static auto ld_target = +[](int x) __attribute__((noinline)) -> long double {
      asm volatile("" : "+r"(x) : : "memory");
      return static_cast<long double>(x) + 1.0L;
    };
    static long double s_override_ld = 2.5L;
    yukiihook_c_invocation_listener l1{}, l2{};
    l1.struct_size = sizeof(l1);
    l2.struct_size = sizeof(l2);
    // Attached first (runs second in LIFO on_enter): replaces f64 with u64 then 80-bit long double.
    l2.on_enter = +[](yukiihook_c_invocation_context* inv) {
      TEST_CHECK(yukiihook_c_invocation_return_u64(inv, 99U) == YUKIIHOOK_C_SUCCESS);
      const long double v = s_override_ld;
      std::memcpy(inv->cpu_context->regs.x86.st0, &v, 10U);
    };
    // Attached second (runs first in LIFO on_enter): stages f64 carrier payload.
    l1.on_enter = +[](yukiihook_c_invocation_context* inv) {
      TEST_CHECK(yukiihook_c_invocation_return_f64(inv, 3.25) == YUKIIHOOK_C_SUCCESS);
    };
    yukiihook_c_listener *h2 = nullptr, *h1 = nullptr;
    TEST_CHECK(yukiihook_c_attach(fn_to_void(+ld_target), &l2, nullptr, &h2) ==
               YUKIIHOOK_C_SUCCESS);
    TEST_CHECK(yukiihook_c_attach(fn_to_void(+ld_target), &l1, nullptr, &h1) ==
               YUKIIHOOK_C_SUCCESS);
    s_override_ld = 2.5L;
    TEST_CHECK(ld_target(4) == 2.5L);
    // Also test direct f64 -> manual fpu_ret_mode = NONE + +0.0L replacement without return_u64!
    TEST_CHECK(yukiihook_c_detach(
                   h2, YUKIIHOOK_C_UNHOOK_RESTORE_BYTES | YUKIIHOOK_C_UNHOOK_WAIT_CALLBACKS) ==
               YUKIIHOOK_C_SUCCESS);
    yukiihook_c_invocation_listener l3{};
    l3.struct_size = sizeof(l3);
    l3.on_enter = +[](yukiihook_c_invocation_context* inv) {
      inv->cpu_context->regs.x86.fpu_ret_mode = YUKIIHOOK_C_X86_FPU_RET_NONE;
      const long double z = 0.0L;
      std::memcpy(inv->cpu_context->regs.x86.st0, &z, 10U);
    };
    yukiihook_c_listener* h3 = nullptr;
    TEST_CHECK(yukiihook_c_detach(
                   h1, YUKIIHOOK_C_UNHOOK_RESTORE_BYTES | YUKIIHOOK_C_UNHOOK_WAIT_CALLBACKS) ==
               YUKIIHOOK_C_SUCCESS);
    TEST_CHECK(yukiihook_c_attach(fn_to_void(+ld_target), &l3, nullptr, &h3) ==
               YUKIIHOOK_C_SUCCESS);
    TEST_CHECK(yukiihook_c_attach(fn_to_void(+ld_target), &l1, nullptr, &h1) ==
               YUKIIHOOK_C_SUCCESS);
    const long double zero_res = ld_target(4);
    TEST_CHECK(!std::isnan(zero_res) && zero_res == 0.0L);
    TEST_CHECK(yukiihook_c_detach(
                   h1, YUKIIHOOK_C_UNHOOK_RESTORE_BYTES | YUKIIHOOK_C_UNHOOK_WAIT_CALLBACKS) ==
               YUKIIHOOK_C_SUCCESS);
    TEST_CHECK(yukiihook_c_detach(
                   h3, YUKIIHOOK_C_UNHOOK_RESTORE_BYTES | YUKIIHOOK_C_UNHOOK_WAIT_CALLBACKS) ==
               YUKIIHOOK_C_SUCCESS);
    TEST_CHECK(drain_and_wait_idle());

    // Verify return_f32 and return_f64 do not trigger x87 #IS (-NaN) when all 8 x87/MMX stack
    // slots are occupied at hook entry (FTW == 0xFF).
    static auto full_x87_f32_target = +[](int x) __attribute__((noinline)) -> float {
      asm volatile("" : "+r"(x) : : "memory");
      return static_cast<float>(x) + 4.0F;
    };
    static auto full_x87_f64_target = +[](int x) __attribute__((noinline)) -> double {
      asm volatile("" : "+r"(x) : : "memory");
      return static_cast<double>(x) + 8.0;
    };
    yukiihook_c_invocation_listener lf32_full{}, lf64_full{};
    lf32_full.struct_size = sizeof(lf32_full);
    lf32_full.on_enter = +[](yukiihook_c_invocation_context* inv) {
      TEST_CHECK(yukiihook_c_invocation_return_f32(inv, 1.5F) == YUKIIHOOK_C_SUCCESS);
    };
    lf64_full.struct_size = sizeof(lf64_full);
    lf64_full.on_enter = +[](yukiihook_c_invocation_context* inv) {
      TEST_CHECK(yukiihook_c_invocation_return_f64(inv, -2.25) == YUKIIHOOK_C_SUCCESS);
    };
    yukiihook_c_listener *hf32_full = nullptr, *hf64_full = nullptr;
    TEST_CHECK(yukiihook_c_attach(fn_to_void(+full_x87_f32_target), &lf32_full, nullptr,
                                  &hf32_full) == YUKIIHOOK_C_SUCCESS);
    TEST_CHECK(yukiihook_c_attach(fn_to_void(+full_x87_f64_target), &lf64_full, nullptr,
                                  &hf64_full) == YUKIIHOOK_C_SUCCESS);
    float got_f32 = 0.0F;
    double got_f64 = 0.0;
    auto f32_addr = reinterpret_cast<uintptr_t>(+full_x87_f32_target);
    auto f64_addr = reinterpret_cast<uintptr_t>(+full_x87_f64_target);
    asm volatile(
        "fninit\n\t"
        "fld1; fld1; fld1; fld1; fld1; fld1; fld1; fld1\n\t"
        "pushl $3\n\t"
        "call *%1\n\t"
        "addl $4, %%esp\n\t"
        "fstps %0\n\t"
        "fninit"
        : "=m"(got_f32), "+a"(f32_addr)
        :
        : "ecx", "edx", "cc", "memory");
    asm volatile(
        "fninit\n\t"
        "fld1; fld1; fld1; fld1; fld1; fld1; fld1; fld1\n\t"
        "pushl $5\n\t"
        "call *%1\n\t"
        "addl $4, %%esp\n\t"
        "fstpl %0\n\t"
        "fninit"
        : "=m"(got_f64), "+a"(f64_addr)
        :
        : "ecx", "edx", "cc", "memory");
    TEST_CHECK(!std::isnan(got_f32) && got_f32 == 1.5F);
    TEST_CHECK(!std::isnan(got_f64) && got_f64 == -2.25);
    TEST_CHECK(yukiihook_c_detach(hf32_full, YUKIIHOOK_C_UNHOOK_RESTORE_BYTES |
                                                 YUKIIHOOK_C_UNHOOK_WAIT_CALLBACKS) ==
               YUKIIHOOK_C_SUCCESS);
    TEST_CHECK(yukiihook_c_detach(hf64_full, YUKIIHOOK_C_UNHOOK_RESTORE_BYTES |
                                                 YUKIIHOOK_C_UNHOOK_WAIT_CALLBACKS) ==
               YUKIIHOOK_C_SUCCESS);
    TEST_CHECK(drain_and_wait_idle());
  }
#endif
#endif

  // ENDBR prefix must be accounted for in max_patch_size without overwriting past the limit, and
  // concurrent multi-thread dynamic instrument transfer reclamation must not self-block or fail.
  {
    const size_t psz = static_cast<size_t>(sysconf(_SC_PAGESIZE));
    auto* endbr_page = static_cast<uint8_t*>(
        mmap(nullptr, psz, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0));
    TEST_CHECK(endbr_page != MAP_FAILED);
    std::memset(endbr_page, 0xcc, psz);
#if defined(__x86_64__)
    const uint8_t fn_bytes[] = {0xf3, 0x0f, 0x1e, 0xfa, 0xb8, 0x2a, 0x00, 0x00, 0x00, 0xc3};
#else
    const uint8_t fn_bytes[] = {0xf3, 0x0f, 0x1e, 0xfb, 0xb8, 0x2a, 0x00, 0x00, 0x00, 0xc3};
#endif
    std::memcpy(endbr_page, fn_bytes, sizeof(fn_bytes));
    uint8_t expected_snapshot[16]{};
    std::memcpy(expected_snapshot, endbr_page, sizeof(expected_snapshot));
    TEST_CHECK(mprotect(endbr_page, psz, PROT_READ | PROT_EXEC) == 0);

    yukiihook_c_install_options lim_opts{};
    yukiihook_c_install_options_init(&lim_opts);
    lim_opts.flags = YUKIIHOOK_C_INSTALL_PREFER_RELATIVE;
    lim_opts.max_patch_size = 5U;
    yukiihook_c_patch_backend c_qemu_be = qemu_be.to_c();
    if (under_qemu) lim_opts.backend_override = &c_qemu_be;
    yukiihook_c_hook* lim_hook = nullptr;
    void* lim_orig = nullptr;
    TEST_CHECK(yukiihook_c_hook_install(reinterpret_cast<void*>(endbr_page),
                                        fn_to_void(+[]() -> int { return 99; }), &lim_opts,
                                        &lim_orig, &lim_hook) == YUKIIHOOK_C_SYMBOL_TOO_SHORT &&
               lim_hook == nullptr &&
               std::memcmp(endbr_page, expected_snapshot, sizeof(expected_snapshot)) == 0);
    if (yukiihook_c_has_feature(YUKIIHOOK_C_FEATURE_TRAP_HOOK)) {
      lim_opts.flags |= YUKIIHOOK_C_INSTALL_ALLOW_TRAP;
      lim_opts.max_patch_size = 5U;
      TEST_CHECK(yukiihook_c_hook_install(reinterpret_cast<void*>(endbr_page),
                                          fn_to_void(+[]() -> int { return 99; }), &lim_opts,
                                          &lim_orig, &lim_hook) == YUKIIHOOK_C_SYMBOL_TOO_SHORT &&
                 lim_hook == nullptr &&
                 std::memcmp(endbr_page, expected_snapshot, sizeof(expected_snapshot)) == 0);
      yukiihook_c_install_diagnostics lim_diag{};
      lim_diag.struct_size = sizeof(lim_diag);
      lim_opts.diagnostics = &lim_diag;
      lim_opts.max_patch_size = 6U;
      TEST_CHECK(yukiihook_c_hook_install(reinterpret_cast<void*>(endbr_page),
                                          fn_to_void(+[]() -> int { return 99; }), &lim_opts,
                                          &lim_orig, &lim_hook) == YUKIIHOOK_C_SUCCESS &&
                 lim_diag.patched_size == 2U &&
                 std::memcmp(endbr_page, expected_snapshot, 4U) == 0 &&
                 std::memcmp(endbr_page + 6U, expected_snapshot + 6U, 10U) == 0 &&
                 call_generated_entry(
                     reinterpret_cast<int (*)()>(reinterpret_cast<uintptr_t>(endbr_page))) == 99 &&
                 yukiihook_c_hook_uninstall(lim_hook, YUKIIHOOK_C_UNHOOK_RESTORE_BYTES |
                                                          YUKIIHOOK_C_UNHOOK_WAIT_CALLBACKS) ==
                     YUKIIHOOK_C_SUCCESS &&
                 std::memcmp(endbr_page, expected_snapshot, sizeof(expected_snapshot)) == 0);
      TEST_CHECK(drain_and_wait_idle());
    }
    TEST_CHECK(munmap(endbr_page, psz) == 0);
  }

#if YUKIIHOOK_ENABLE_INSTRUMENT && !YUKIIHOOK_TEST_TSAN
  if (!under_qemu) {
    const size_t psz = static_cast<size_t>(sysconf(_SC_PAGESIZE));
    auto* mt_buf = static_cast<uint8_t*>(
        mmap(nullptr, psz, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0));
    TEST_CHECK(mt_buf != MAP_FAILED);
#if defined(__x86_64__)
    const uint8_t mt_prog[] = {0xf3, 0x0f, 0x1e, 0xfa, 0x90, 0x90, 0x90, 0x90,
                               0x90, 0x90, 0xb8, 0x01, 0x00, 0x00, 0x00, 0xc3};
    const uint8_t mt_land[] = {0xf3, 0x0f, 0x1e, 0xfa, 0x58, 0xc3};
#else
    const uint8_t mt_prog[] = {0xf3, 0x0f, 0x1e, 0xfb, 0x90, 0x90, 0x90, 0x90,
                               0x90, 0x90, 0xb8, 0x01, 0x00, 0x00, 0x00, 0xc3};
    const uint8_t mt_land[] = {0xf3, 0x0f, 0x1e, 0xfb, 0x58, 0xc3};
#endif
    std::memcpy(mt_buf, mt_prog, sizeof(mt_prog));
    std::memcpy(mt_buf + 64U, mt_land, sizeof(mt_land));
    TEST_CHECK(mprotect(mt_buf, psz, PROT_READ | PROT_EXEC) == 0);
    uintptr_t mt_landing = reinterpret_cast<uintptr_t>(mt_buf + 64U);
    auto mt_inst = yukiihook::instrument(
        reinterpret_cast<void*>(mt_buf + 4U),
        +[](yukiihook_c_register_context* ctx, void* ud) {
          const uintptr_t land = *static_cast<const uintptr_t*>(ud);
#if defined(__x86_64__)
          ctx->regs.x64.rsp -= sizeof(uintptr_t);
          *reinterpret_cast<uintptr_t*>(static_cast<uintptr_t>(ctx->regs.x64.rsp)) = 55U;
          ctx->regs.x64.rip = land;
#else
          ctx->regs.x86.esp -= sizeof(uintptr_t);
          *reinterpret_cast<uintptr_t*>(static_cast<uintptr_t>(ctx->regs.x86.esp)) = 55U;
          ctx->regs.x86.eip = static_cast<uint32_t>(land);
#endif
        },
        &mt_landing, opts);
    TEST_CHECK(mt_inst.ok());
    auto mt_fn = reinterpret_cast<int (*)()>(reinterpret_cast<uintptr_t>(mt_buf));
    std::vector<std::thread> workers;
    workers.reserve(4U);
    for (int t = 0; t < 4; ++t) {
      workers.emplace_back([mt_fn]() {
        auto recurse = [mt_fn](auto& self, int depth) -> int {
          volatile char pad[32]{};
          pad[0] = static_cast<char>(depth);
          (void)pad;
          const int v = call_generated_entry(mt_fn);
          return depth > 0 ? (v + self(self, depth - 1)) : v;
        };
        for (int iter = 0; iter < 12; ++iter) {
          TEST_CHECK(recurse(recurse, 31) == 55 * 32);
        }
      });
    }
    for (auto& w : workers) w.join();
    TEST_CHECK(mt_inst.value.uninstall(yukiihook::UnhookMode::kRestoreBytes |
                                       yukiihook::UnhookMode::kWaitCallbacks) ==
               yukiihook::Error::kSuccess);
    TEST_CHECK(drain_and_wait_idle());
    TEST_CHECK(munmap(mt_buf, psz) == 0);
  }
#endif

#if YUKIIHOOK_ENABLE_PATTERN_SCAN
  {
    // Verify registered ImageProvider pattern scan skips synthetic Intel carrier images.
    static auto carrier_helper = +[](int v) __attribute__((noinline)) -> int {
      asm volatile("" : "+r"(v) : : "memory");
      return v + 3;
    };
    static auto carrier_target = +[](int v) __attribute__((noinline)) -> int {
      const int r = carrier_helper(v);
      asm volatile("" : "+r"(r) : : "memory");
      return r * 2;
    };
    static yukiihook::OriginalSlot<decltype(+carrier_target)> s_corig{};
    s_corig.store(nullptr);
    auto ch = yukiihook::install(
        +carrier_target, +[](int v) -> int { return s_corig(v) + 1; }, &s_corig, opts);
    TEST_CHECK(ch.ok() && carrier_target(5) == 17);

    yukiihook_c_image_provider prov{};
    prov.struct_size = sizeof(prov);
    prov.version = YUKIIHOOK_C_IMAGE_PROVIDER_VERSION;
    prov.iterate_images = +[](yukiihook_c_image_visit_fn visit, void* visit_ud, void*) -> int {
      struct Pair {
        yukiihook_c_image_visit_fn fn;
        void* ud;
      } pair{visit, visit_ud};
      return dl_iterate_phdr(
          +[](struct dl_phdr_info* info, size_t, void* raw) -> int {
            auto* p = static_cast<Pair*>(raw);
            if (info == nullptr || info->dlpi_phdr == nullptr || info->dlpi_phnum == 0U) return 0;
            yukiihook_c_image_view view{};
            view.struct_size = sizeof(view);
            view.name = info->dlpi_name;
            view.path = info->dlpi_name;
            view.load_bias = static_cast<uintptr_t>(info->dlpi_addr);
            view.phdrs = info->dlpi_phdr;
            view.phnum = info->dlpi_phnum;
            view.instance_token = static_cast<uint64_t>(info->dlpi_addr) ^ 0x99ULL;
            return p->fn(&view, p->ud);
          },
          &pair);
    };
    TEST_CHECK(yukiihook_c_register_image_provider(&prov) == YUKIIHOOK_C_SUCCESS);
    // Scan all executable segments for ENDBR and ensure no returned match belongs to a synthetic
    // carrier trampoline range.
#if defined(__x86_64__)
    const char* endbr_pat = "F3 0F 1E FA";
#else
    const char* endbr_pat = "F3 0F 1E FB";
#endif
    void* matches[256]{};
    size_t total = 0U;
    TEST_CHECK(yukiihook_c_scan_image_pattern(nullptr, endbr_pat, YUKIIHOOK_C_SCAN_DEFAULT_CODE,
                                              matches, 256U, &total) == YUKIIHOOK_C_SUCCESS);
    for (size_t i = 0U; i < std::min<size_t>(total, 256U); ++i) {
      yukiihook_c_address_info ai{};
      ai.struct_size = sizeof(ai);
      if (yukiihook_c_resolve_address(matches[i], YUKIIHOOK_C_RESOLVE_DYNSYM, &ai) ==
          YUKIIHOOK_C_SUCCESS) {
        TEST_CHECK((ai.flags & YUKIIHOOK_C_ADDR_IN_TRAMPOLINE) == 0U);
      }
    }
    TEST_CHECK(yukiihook_c_unregister_image_provider() == YUKIIHOOK_C_SUCCESS);
    TEST_CHECK(ch.value.uninstall() == yukiihook::Error::kSuccess);
    TEST_CHECK(drain_and_wait_idle());
  }
#endif

#if !YUKIIHOOK_TEST_TSAN
  TEST_CHECK(drain_and_wait_idle() && yukiihook_c_prepare_fork() == YUKIIHOOK_C_SUCCESS);
  const pid_t cpid = fork();
  TEST_CHECK(cpid >= 0);
  if (cpid == 0) {
    TEST_CHECK(yukiihook_c_after_fork_child() == YUKIIHOOK_C_SUCCESS);
    _exit(yukiihook::is_idle() ? 0 : 91);
  }
  int cstat = 0;
  TEST_CHECK(yukiihook_c_after_fork_parent() == YUKIIHOOK_C_SUCCESS &&
             waitpid(cpid, &cstat, 0) == cpid && WIFEXITED(cstat) && WEXITSTATUS(cstat) == 0);
#endif
  TEST_CHECK(drain_and_wait_idle());
}
#endif

TEST_NOINLINE_TARGET int unwind_target_fn(int x) {
  __asm__ volatile("" : "+r"(x) : : "memory");
  if (x == -1) throw std::runtime_error("proxy_unwind");
  return x * 3;
}

sigjmp_buf g_peer_unwind_jmp{};
TEST_NOINLINE_TARGET int peer_longjmp_target(int x) {
  __asm__ volatile("" : "+r"(x) : : "memory");
  return x + 1;
}

struct DeepBtCapture {
  yukiihook::BacktraceFrame live_leaf[32]{}, enter_ctx[32]{}, leave_ctx[32]{}, inst_ctx[32]{};
  size_t live_leaf_count = 0U, enter_ctx_count = 0U, leave_ctx_count = 0U, inst_ctx_count = 0U;
} g_bt{};

// On ARM32, noexcept around a potentially throwing call can give GCC a generic
// EHABI personality instead of the compact unwind rows this fixture exercises.
TEST_NOINLINE_TARGET int bt_leaf(int x) noexcept(!YUKIIHOOK_ARCH_ARM32) {
  TEST_CHECK(yukiihook::backtrace(g_bt.live_leaf, 32U, &g_bt.live_leaf_count) ==
             yukiihook::Error::kSuccess);
  return x + 1;
}
TEST_NOINLINE_TARGET int bt_mid_listener(int x) noexcept(!YUKIIHOOK_ARCH_ARM32) {
  int r = bt_leaf(x) + 2;
  __asm__ volatile("" : "+r"(r) : : "memory");
  return r;
}
TEST_NOINLINE_TARGET int bt_mid_closure(int x) noexcept(!YUKIIHOOK_ARCH_ARM32) {
  int r = bt_mid_listener(x) + 4;
#if defined(__x86_64__) || defined(__i386__)
  __asm__ volatile(".globl yh_test_bt_closure_end\nyh_test_bt_closure_end:" : "+r"(r) : : "memory");
#else
  __asm__ volatile("" : "+r"(r) : : "memory");
#endif
  return r;
}
TEST_NOINLINE_TARGET int bt_outer(int x) {
  int r = bt_mid_closure(x);
#if defined(__x86_64__) || defined(__i386__)
  __asm__ volatile(".globl yh_test_bt_outer_end\nyh_test_bt_outer_end:" : "+r"(r) : : "memory");
#else
  __asm__ volatile("" : "+r"(r) : : "memory");
#endif
  return r;
}

#if defined(__x86_64__) || defined(__i386__)
extern "C" char yh_test_bt_closure_end[], yh_test_bt_outer_end[];
#endif
bool frames_contain_fn(const yukiihook::BacktraceFrame* frames, size_t count, const void* fn_ptr,
                       uint32_t* out_flags = nullptr) {
  const uintptr_t target = code_address(fn_ptr);
#if defined(__x86_64__) || defined(__i386__)
  // Return PCs can land beyond an arbitrary byte window, especially under
  // sanitizers. These labels delimit the actual calls made by this fixture.
  uintptr_t end = 0U;
  if (target == code_address(fn_to_void(bt_mid_closure)))
    end = code_address(yh_test_bt_closure_end);
  else if (target == code_address(fn_to_void(bt_outer)))
    end = code_address(yh_test_bt_outer_end);
#endif
  for (size_t i = 0U; i < count; ++i) {
    const uintptr_t pc = code_address(frames[i].pc);
    const auto sym = yukiihook::resolve_address(frames[i].pc);
    const uintptr_t sym_base = sym.ok() && sym.value.symbol_address != nullptr
                                   ? code_address(sym.value.symbol_address)
                                   : 0U;
    if (sym_base == target ||
#if defined(__x86_64__) || defined(__i386__)
        (end >= target && pc >= target && pc <= end) ||
#endif
        (sym_base == 0U && pc >= target && pc < target + 48U)) {
      if (out_flags != nullptr) *out_flags = frames[i].flags;
      return true;
    }
  }
  return false;
}

void test_unwind_idle_peer_reclaim_and_backtracer(bool under_qemu) {
  const auto qemu_be = make_qemu_quiesced_backend();
  static yukiihook::OriginalSlot<UnaryFn> s_uw_orig;
  yukiihook::InstallOptions popts{};
  popts.safe_reclaim_proxy = true;
  if (under_qemu) popts.backend_override = &qemu_be;
  auto uw_repl = +[](int x) { return call_generated_entry(s_uw_orig.load(), x) + 1; };
  yukiihook::InvocationListener uls{};
  uint32_t leave_hits = 0U;
  uls.user_data = &leave_hits;
  uls.on_leave = [](yukiihook_c_invocation_context* ctx) {
    ++(*static_cast<uint32_t*>(ctx->listener_user_data));
  };
  const bool has_uw_listener = yukiihook::has_feature(yukiihook::Feature::kInvocationListener);
  yukiihook::InstallOptions uls_opts{};
  // The listener creates the chain before the replacement joins it. ARM
  // cannot upgrade an existing plain chain to a safe-reclaim proxy.
  uls_opts.safe_reclaim_proxy = true;
  if (under_qemu) uls_opts.backend_override = &qemu_be;
  yukiihook::Listener l_uw;
  if (has_uw_listener) {
    auto lres = yukiihook::attach(unwind_target_fn, uls, uls_opts);
    TEST_CHECK(lres.ok());
    l_uw = std::move(lres.value);
  }
  TEST_CHECK(yukiihook::chain_hook(unwind_target_fn, uw_repl, &s_uw_orig, popts) ==
                 yukiihook::Error::kSuccess &&
             unwind_target_fn(4) == 13 && (!has_uw_listener || leave_hits == 1U));
  auto throw_caught = [](int arg) {
    try {
      (void)unwind_target_fn(arg);
      return false;
    } catch (const std::runtime_error&) {
      return true;
    }
  };
  TEST_CHECK(throw_caught(-1) && unwind_target_fn(5) == 16 &&
             (!has_uw_listener || leave_hits == 2U));
  if (has_uw_listener) TEST_CHECK(l_uw.detach() == yukiihook::Error::kSuccess);
  TEST_CHECK(yukiihook::chain_unhook(unwind_target_fn, uw_repl) == yukiihook::Error::kSuccess);

  if (yukiihook::has_feature(yukiihook::Feature::kTrapHook)) {
    yukiihook::InstallOptions ftrap{};
    ftrap.allow_trap = ftrap.force_trap = true;
    auto h_tuw = yukiihook::install(
        unwind_target_fn, +[](int x) { return call_generated_entry(s_uw_orig.load(), x) + 2; },
        &s_uw_orig, ftrap);
    TEST_CHECK(h_tuw.ok() && throw_caught(-1) && unwind_target_fn(3) == 11 &&
               h_tuw.value.uninstall() == yukiihook::Error::kSuccess);
  }

  // 2. Nonlocal exits preserve native return leases unless their completion can
  // be proved. ARM's SP-based unwind recovery retains its existing contract.
#if defined(__x86_64__) || defined(__i386__)
  if (!under_qemu && !YUKIIHOOK_TEST_TSAN) {
    TEST_CHECK(yukiihook_c_prepare_fork() == YUKIIHOOK_C_SUCCESS);
    const pid_t child = fork();
    TEST_CHECK(child >= 0);
    if (child == 0) {
      yukiihook_c_after_fork_child();
      alarm(30);
      int marker = 19;
      auto peer_opts = popts;
      peer_opts.allow_tango_multithread = true;
      auto ph = yukiihook::install_closure(
          peer_longjmp_target,
          +[](int) -> int {
            TEST_CHECK(*yukiihook::current_hook_data<int>() == 19);
            TEST_CHECK(yukiihook::current_original<UnaryFn>() != nullptr &&
                       yukiihook::current_caller_address() != nullptr);
            siglongjmp(g_peer_unwind_jmp, 1);
          },
          &marker, peer_opts);
      TEST_CHECK(ph.ok());
      std::thread peer([&]() {
        if (sigsetjmp(g_peer_unwind_jmp, 1) == 0) (void)peer_longjmp_target(7);
        TEST_CHECK(yukiihook::current_hook_data<void>() == nullptr &&
                   yukiihook::current_original<UnaryFn>() == nullptr &&
                   yukiihook::current_caller_address() == nullptr);
        // Retained self frames must not make WAIT wait for a return that was
        // bypassed by siglongjmp; retaining their pins is still mandatory.
        TEST_CHECK(ph.value.uninstall(yukiihook::UnhookMode::kRestoreBytes |
                                      yukiihook::UnhookMode::kWaitCallbacks) ==
                   yukiihook::Error::kSuccess);
      });
      peer.join();
      yukiihook::drain_retired(true);
      TEST_CHECK(!yukiihook::is_idle());
      TEST_CHECK(yukiihook_c_trim_idle_storage() == YUKIIHOOK_C_INVALID_ARGUMENT);
      _exit(0);
    }
    yukiihook_c_after_fork_parent();
    int status = 0;
    TEST_CHECK(waitpid(child, &status, 0) == child && WIFEXITED(status) &&
               WEXITSTATUS(status) == 0);
  }
#if YUKIIHOOK_TEST_TSAN
  std::puts("SKIP peer longjmp restore: TSan signal proxy cannot certify native peer PCs");
#endif
#else
  if (!under_qemu) {
    static yukiihook::OriginalSlot<UnaryFn> s_peer_orig;
    auto peer_opts = popts;
    // The worker has left the hook and waits for the uninstall before it can exit.
    peer_opts.allow_tango_multithread = true;
    auto ph = yukiihook::install(
        peer_longjmp_target,
        +[](int x) -> int {
          if (x == 7) siglongjmp(g_peer_unwind_jmp, 1);
          return call_generated_entry(s_peer_orig.load(), x);
        },
        &s_peer_orig, peer_opts);
    TEST_CHECK(ph.ok());

    pthread_mutex_t mtx = PTHREAD_MUTEX_INITIALIZER;
    pthread_cond_t cv = PTHREAD_COND_INITIALIZER;
    bool unwound = false, release_peer = false;
    std::thread peer([&]() {
      if (sigsetjmp(g_peer_unwind_jmp, 1) == 0) (void)peer_longjmp_target(7);
      pthread_mutex_lock(&mtx);
      unwound = true;
      pthread_cond_broadcast(&cv);
      while (!release_peer) pthread_cond_wait(&cv, &mtx);
      pthread_mutex_unlock(&mtx);
    });

    pthread_mutex_lock(&mtx);
    while (!unwound) pthread_cond_wait(&cv, &mtx);
    pthread_mutex_unlock(&mtx);

    TEST_CHECK(ph.value.uninstall() == yukiihook::Error::kSuccess);
    yukiihook::drain_retired(true);
    TEST_CHECK(yukiihook::is_idle());

    pthread_mutex_lock(&mtx);
    release_peer = true;
    pthread_cond_broadcast(&cv);
    pthread_mutex_unlock(&mtx);
    peer.join();
    pthread_cond_destroy(&cv);
    pthread_mutex_destroy(&mtx);
  }
#endif

  // 3. Backtracer shadow-stack LR restoration (kShadowRestored & kTrampolineMapped).
  if (yukiihook::has_feature(yukiihook::Feature::kBacktracer) &&
      yukiihook::has_feature(yukiihook::Feature::kInvocationListener) &&
      yukiihook::has_feature(yukiihook::Feature::kInstrument)) {
    g_bt = {};
    int dummy_ud = 1;
    auto h_cl = yukiihook::install_closure(
        bt_mid_closure,
        +[](int x) {
          return call_generated_entry(yukiihook::current_original<UnaryFn>(), x) + 100;
        },
        &dummy_ud, popts);
    yukiihook::InvocationListener bt_ls{};
    bt_ls.on_enter = [](yukiihook_c_invocation_context* ctx) {
      TEST_CHECK(yukiihook::backtrace(g_bt.enter_ctx, 32U, &g_bt.enter_ctx_count,
                                      yukiihook::BacktraceFlags::kDefault,
                                      ctx->cpu_context) == yukiihook::Error::kSuccess);
    };
    bt_ls.on_leave = [](yukiihook_c_invocation_context* ctx) {
      TEST_CHECK(yukiihook::backtrace(g_bt.leave_ctx, 32U, &g_bt.leave_ctx_count,
                                      yukiihook::BacktraceFlags::kDefault,
                                      ctx->cpu_context) == yukiihook::Error::kSuccess);
    };
    auto h_att = yukiihook::attach(bt_mid_listener, bt_ls);
    auto h_inst = yukiihook::instrument(bt_leaf, [](yukiihook_c_register_context* ctx, void*) {
      TEST_CHECK(yukiihook::backtrace(g_bt.inst_ctx, 32U, &g_bt.inst_ctx_count,
                                      yukiihook::BacktraceFlags::kDefault,
                                      ctx) == yukiihook::Error::kSuccess);
    });
    uint32_t f_listener = 0U, f_closure = 0U;
    TEST_CHECK(h_cl.ok());
    TEST_CHECK(h_att.ok());
    TEST_CHECK(h_inst.ok());
    TEST_CHECK(bt_outer(5) == 112);
    TEST_CHECK(g_bt.live_leaf_count >= 4U);
    TEST_CHECK(frames_contain_fn(g_bt.live_leaf, g_bt.live_leaf_count, fn_to_void(bt_mid_closure),
                                 &f_listener));
    TEST_CHECK((f_listener & yukiihook::BacktraceFrameFlags::kShadowRestored) != 0U);
    TEST_CHECK(
        frames_contain_fn(g_bt.live_leaf, g_bt.live_leaf_count, fn_to_void(bt_outer), &f_closure));
    TEST_CHECK((f_closure & yukiihook::BacktraceFrameFlags::kShadowRestored) != 0U);
    TEST_CHECK(frames_contain_fn(g_bt.enter_ctx, g_bt.enter_ctx_count, fn_to_void(bt_outer)));
    TEST_CHECK(frames_contain_fn(g_bt.leave_ctx, g_bt.leave_ctx_count, fn_to_void(bt_outer)));
    TEST_CHECK(frames_contain_fn(g_bt.inst_ctx, g_bt.inst_ctx_count, fn_to_void(bt_outer)));
    TEST_CHECK(h_inst.value.uninstall() == yukiihook::Error::kSuccess);
    TEST_CHECK(h_att.value.detach() == yukiihook::Error::kSuccess);
    TEST_CHECK(h_cl.value.uninstall() == yukiihook::Error::kSuccess);

    if (!under_qemu) {
      yukiihook::BacktraceFrame wf_bt[32]{};
      size_t wf_bt_count = 0U;
#if defined(__aarch64__)
      const void* wf_fn_ptr = fn_to_void(yukiihook_test_a64_nonleaf_loop);
      const void* wf_callee = fn_to_void(yukiihook_test_a64_thunk_dst);
      yukiihook::InstallOptions wfo{};
      wfo.prefer_relative = false;
      auto h_wf =
          yukiihook::install(yukiihook_test_a64_nonleaf_loop, repl_unary_100, &g_orig_unary, wfo);
#elif defined(__arm__)
      const void* wf_fn_ptr = fn_to_void(yukiihook_test_t16_nonleaf_loop);
      const void* wf_callee = fn_to_void(yukiihook_test_arm32_thunk_dst);
      auto h_wf =
          yukiihook::install(yukiihook_test_t16_nonleaf_loop, repl_unary_100, &g_orig_unary);
#elif defined(__x86_64__) || defined(__i386__)
      const void* wf_fn_ptr = fn_to_void(yh_engine_intel_nonleaf);
      const void* wf_callee = fn_to_void(yh_engine_intel_callee);
      yukiihook::InstallOptions wfo{};
      wfo.prefer_relative = false;
      auto h_wf = yukiihook::install(yh_engine_intel_nonleaf, repl_unary_100, &g_orig_unary, wfo);
#endif
      TEST_CHECK(h_wf.ok());
      std::pair<yukiihook::BacktraceFrame*, size_t*> wf_pair{wf_bt, &wf_bt_count};
      auto h_ci = yukiihook::instrument(
          const_cast<void*>(wf_callee),
          [](yukiihook_c_register_context* ctx, void* raw) {
            auto* p = static_cast<std::pair<yukiihook::BacktraceFrame*, size_t*>*>(raw);
            if (*p->second == 0U)
              TEST_CHECK(yukiihook::backtrace(p->first, 32U, p->second,
                                              yukiihook::BacktraceFlags::kDefault,
                                              ctx) == yukiihook::Error::kSuccess);
          },
          &wf_pair);
      TEST_CHECK(h_ci.ok());
#if defined(__aarch64__)
      TEST_CHECK(yukiihook_test_a64_nonleaf_loop(2) == 123);
#elif defined(__arm__)
      TEST_CHECK(yukiihook_test_t16_nonleaf_loop(1) == 131);
#elif defined(__x86_64__) || defined(__i386__)
      TEST_CHECK(yh_engine_intel_nonleaf(2) == 112);
#endif
      uint32_t wf_flags = 0U;
      TEST_CHECK(wf_bt_count >= 2U && frames_contain_fn(wf_bt, wf_bt_count, wf_fn_ptr, &wf_flags));
#if defined(__i386__)
      // The five-byte entry patch relocates this function's prologue only;
      // its CALL and genuine return PC remain in the original image.
      TEST_CHECK((wf_flags & yukiihook::BacktraceFrameFlags::kTrampolineMapped) == 0U);
#else
      TEST_CHECK((wf_flags & yukiihook::BacktraceFrameFlags::kTrampolineMapped) != 0U);
#endif
      TEST_CHECK(h_ci.value.uninstall() == yukiihook::Error::kSuccess &&
                 h_wf.value.uninstall() == yukiihook::Error::kSuccess);
    }
  }

  yukiihook::drain_retired(true);
  TEST_CHECK(yukiihook::is_idle());
}

struct DtorProbe {
  bool dtor_ran = false;
  bool pre_unmap_saw_phdr = false;
  bool unloaded_after_dtor = false;
  bool unloaded_dl_iterate_ok = false;
  int dtor_add_res = 0;
} g_dtor{};

void record_dtor_cb(int add_res, uintptr_t) {
  g_dtor.dtor_ran = true;
  g_dtor.dtor_add_res = add_res;
}

void* open_dlopen_dso() {
  void* h = dlopen("libyukiihook_dlopen_target.so", RTLD_NOW);
  if (h == nullptr) h = dlopen("./libyukiihook_dlopen_target.so", RTLD_NOW);
  return h;
}

TEST_NOINLINE_TARGET int close_hooked_image_with_uninitialized_stack(void* handle) {
  unsigned char uninit_frame[4096];
  __asm__ volatile("" : "=m"(uninit_frame));
  const int rc = dlclose(handle);
  __asm__ volatile("" : : "m"(uninit_frame));
  return rc;
}

extern "C" const char yh_dlopen_call_begin[], yh_dlopen_call_end[];

TEST_NOINLINE_TARGET void* invoke_dlopen_with_bounds(DlopenFn fn, const char* name, int flags,
                                                     uintptr_t* lo, uintptr_t* hi) {
  *lo = reinterpret_cast<uintptr_t>(yh_dlopen_call_begin);
  *hi = reinterpret_cast<uintptr_t>(yh_dlopen_call_end) + 1U;
  __asm__ volatile(
      ".globl yh_dlopen_call_begin\n"
      ".hidden yh_dlopen_call_begin\n"
      "yh_dlopen_call_begin:\n"
      : "+r"(fn), "+r"(name), "+r"(flags)
      :
      : "memory");
  void* res = fn(name, flags);
  __asm__ volatile(
      ".globl yh_dlopen_call_end\n"
      ".hidden yh_dlopen_call_end\n"
      "yh_dlopen_call_end:\n"
      : "+r"(res)
      :
      : "memory");
  return res;
}

__attribute__((noinline)) void run_symbol_hook_lifecycle_and_caller_lr() {
  // 1. Live dlopen & dlsym Caller-LR thunk translation preserving Bionic caller namespace.
  auto real_dlopen =
      reinterpret_cast<DlopenFn>(reinterpret_cast<uintptr_t>(dlsym(RTLD_DEFAULT, "dlopen")));
  auto real_dlsym =
      reinterpret_cast<DlsymFn>(reinterpret_cast<uintptr_t>(dlsym(RTLD_DEFAULT, "dlsym")));
  TEST_CHECK(real_dlopen != nullptr && real_dlsym != nullptr);

  static uintptr_t s_dlopen_caller = 0U;
  static yukiihook::OriginalSlot<DlsymFn> s_orig_dlsym;
  static std::atomic<uint32_t> s_dlsym_hits{0U};
  s_dlopen_caller = 0U;
  s_dlsym_hits.store(0U);
  {
    yukiihook::InstallOptions app_opts{};
    app_opts.chain_append = true;
    auto ch = yukiihook::chain_hook_closure(
        real_dlopen,
        +[](const char* name, int flags) -> void* {
          s_dlopen_caller = code_address(yukiihook::current_caller_address());
          return call_generated_entry(yukiihook::current_original<DlopenFn>(), name, flags);
        },
        nullptr, app_opts);
    auto dsh = yukiihook::install(
        real_dlsym,
        +[](void* h, const char* sym) -> void* {
          s_dlsym_hits.fetch_add(1U, std::memory_order_relaxed);
          return call_generated_entry(s_orig_dlsym.load(), h, sym);
        },
        &s_orig_dlsym);
#if YUKIIHOOK_TEST_TSAN || YUKIIHOOK_TEST_ASAN
    // Clang's weak dlopen interceptor is a five-byte trampoline. Its source
    // window cannot satisfy this native chain layout. Keep the rejection
    // contract, undo the independent dlsym hook, and report missing coverage.
    if (ch.error == yukiihook::Error::kSymbolTooShort && dsh.ok()) {
      TEST_CHECK(dsh.value.uninstall() == yukiihook::Error::kSuccess);
      std::printf(
          "SKIP native loader lifecycle: %s dlopen trampoline is too short; "
          "source rejection and dlsym restore verified\n",
          YUKIIHOOK_TEST_TSAN ? "TSan" : "ASan");
      return;
    }
#endif
    TEST_CHECK(ch.ok() && dsh.ok());

    uintptr_t lo = 0U, hi = 0U;
    void* dh =
        invoke_dlopen_with_bounds(real_dlopen, "libyukiihook_dlopen_target.so", RTLD_NOW, &lo, &hi);
    if (dh == nullptr)
      dh = invoke_dlopen_with_bounds(real_dlopen, "./libyukiihook_dlopen_target.so", RTLD_NOW, &lo,
                                     &hi);
    TEST_CHECK(dh != nullptr && s_dlopen_caller >= lo && s_dlopen_caller < hi &&
               real_dlsym(RTLD_DEFAULT, "yukiihook_test_file_backed_add") ==
                   fn_to_void(yukiihook_test_file_backed_add) &&
               s_dlsym_hits.load() >= 1U && ch.value.unhook() == yukiihook::Error::kSuccess &&
               dsh.value.uninstall() == yukiihook::Error::kSuccess && dlclose(dh) == 0);
  }

  // 2. SymbolHook: PRE_INIT before .init_array, hook_symbol_closure, attach_symbol,
  //    instrument_symbol, dlclose PRE_UNMAP before .fini_array, deferred UNLOADED without deadlock,
  //    and AUTO_REHOOK on reload.
  if (yukiihook::has_feature(yukiihook::Feature::kSymbolHook) &&
      yukiihook::has_feature(yukiihook::Feature::kInvocationListener) &&
      yukiihook::has_feature(yukiihook::Feature::kInstrument)) {
    g_dtor = {};
    yukiihook_test_set_dlopen_dtor_cb(record_dtor_cb);

    uint32_t pre_init_hits = 0U;
    auto obs = yukiihook::register_image_observer(
        [](uint32_t ev, const yukiihook_c_image_view* view, void* ud) -> int32_t {
          if (view != nullptr && view->name != nullptr &&
              std::strstr(view->name, "libyukiihook_dlopen_target.so") != nullptr) {
            if (ev == YUKIIHOOK_C_IMAGE_EVENT_PRE_INIT) ++(*static_cast<uint32_t*>(ud));
            if (ev == YUKIIHOOK_C_IMAGE_EVENT_PRE_UNMAP && !g_dtor.dtor_ran &&
                view->program_headers != nullptr && view->program_header_count != 0U) {
              g_dtor.pre_unmap_saw_phdr = true;
            }
          }
          return YUKIIHOOK_C_SUCCESS;
        },
        &pre_init_hits);
#if defined(__ANDROID__)
    if (!obs.ok()) {
      const auto info = yukiihook::get_linker_monitor_info();
      TEST_CHECK(obs.error == yukiihook::Error::kUnsupportedPlatform && info.ok() &&
                 info.value.mode == YUKIIHOOK_C_LINKER_MONITOR_UNSUPPORTED_API &&
                 info.value.detected_api < info.value.min_native_api &&
                 info.value.native_hooks_mask == 0U);
      std::puts("SKIP native linker lifecycle below its supported Android API; refusal verified");
      yukiihook_test_set_dlopen_dtor_cb(nullptr);
      yukiihook::linker_monitor_shutdown();
      TEST_CHECK(drain_and_wait_idle());
      return;
    }
#endif
    TEST_CHECK(obs.ok());

    static yukiihook::OriginalSlot<UnaryFn> s_ctor_orig;
    auto sh_ctor = yukiihook::hook_symbol(
        "libyukiihook_dlopen_target.so", "yukiihook_dlopen_ctor_probe",
        +[](int x) { return call_generated_entry(s_ctor_orig.load(), x) + 500; }, &s_ctor_orig);
    TEST_CHECK(sh_ctor.ok());

    int add_delta_200 = 200, add_delta_500 = 500;
    auto sym_cl_fn = +[](int a, int b) {
      return call_generated_entry(yukiihook::current_original<AddFn>(), a, b) +
             *yukiihook::current_hook_data<int>();
    };
    yukiihook::SymbolHookOptions cl_opts{};
    cl_opts.use_chain = cl_opts.auto_rehook = true;
    cl_opts.callback = [](yukiihook_c_symbol_hook*, uint32_t ev, int32_t, void*, void*, void*) {
      if (ev == YUKIIHOOK_C_SYM_EVENT_UNLOADED && g_dtor.dtor_ran) {
        g_dtor.unloaded_after_dtor = true;
        int visited = 0;
        (void)dl_iterate_phdr([](struct dl_phdr_info*, size_t,
                                 void* arg) -> int { return ++(*static_cast<int*>(arg)), 1; },
                              &visited);
        g_dtor.unloaded_dl_iterate_ok = (visited > 0);
      }
    };
    auto sh_cl1 =
        yukiihook::hook_symbol_closure("libyukiihook_dlopen_target.so", "yukiihook_dlopen_add",
                                       sym_cl_fn, &add_delta_200, cl_opts);
    cl_opts.callback = nullptr;
    auto sh_cl2 =
        yukiihook::hook_symbol_closure("libyukiihook_dlopen_target.so", "yukiihook_dlopen_add",
                                       sym_cl_fn, &add_delta_500, cl_opts);

    uint32_t mul_hits = 0U, mid_hits = 0U;
    yukiihook::InvocationListener mul_ls{};
    mul_ls.user_data = &mul_hits;
    mul_ls.on_enter = [](yukiihook_c_invocation_context* ctx) {
      ++(*static_cast<uint32_t*>(ctx->listener_user_data));
    };
    mul_ls.on_leave = [](yukiihook_c_invocation_context* ctx) {
      *static_cast<uint32_t*>(ctx->listener_user_data) += 10U;
    };
    auto sh_att =
        yukiihook::attach_symbol("libyukiihook_dlopen_target.so", "yukiihook_dlopen_mul", mul_ls);
    auto sh_inst = yukiihook::instrument_symbol(
        "libyukiihook_dlopen_target.so", "yukiihook_dlopen_mid_instr", 4U,
        [](yukiihook_c_register_context*, void* d) { ++(*static_cast<uint32_t*>(d)); }, &mid_hits);
    TEST_CHECK(sh_cl1.ok() && sh_cl2.ok() && sh_att.ok() && sh_inst.ok());

    auto sym_ptr = [](void* h, const char* name) {
      return reinterpret_cast<uintptr_t>(dlsym(h, name));
    };
    void* dh1 = open_dlopen_dso();
    TEST_CHECK(dh1 != nullptr);
    void* const tagged_global = dlsym(dh1, "yukiihook_dlopen_tagged_global");
    for (uint32_t source : {YUKIIHOOK_C_RESOLVE_DYNSYM, YUKIIHOOK_C_RESOLVE_SYMTAB}) {
      const auto object = yukiihook::resolve_symbol(
          "libyukiihook_dlopen_target.so", "yukiihook_dlopen_tagged_global", nullptr, source);
      if (object.error == yukiihook::Error::kNotFound && object_tag_may_be_unavailable()) continue;
      TEST_CHECK(object.ok() && object.value.address == tagged_global &&
                 *static_cast<const int*>(object.value.address) == 5150);
    }
#if defined(__ANDROID__)
    auto get_ctor_res =
        reinterpret_cast<int (*)()>(sym_ptr(dh1, "yukiihook_dlopen_get_ctor_result"));
    TEST_CHECK(pre_init_hits >= 1U && get_ctor_res != nullptr && get_ctor_res() == 515);
#endif
    auto add_fn = reinterpret_cast<AddFn>(sym_ptr(dh1, "yukiihook_dlopen_add"));
    auto mul_fn = reinterpret_cast<AddFn>(sym_ptr(dh1, "yukiihook_dlopen_mul"));
    auto mid_fn = reinterpret_cast<UnaryFn>(sym_ptr(dh1, "yukiihook_dlopen_mid_instr"));
    auto ctor_count =
        reinterpret_cast<unsigned (*)()>(sym_ptr(dh1, "yukiihook_dlopen_get_ctor_count"));
    void* extra_handle = open_dlopen_dso();
    TEST_CHECK(add_fn(3, 4) == 707 && mul_fn(3, 5) == 15 && mul_hits == 11U && mid_fn(10) == 26 &&
               mid_hits == 1U && ctor_count != nullptr && ctor_count() == 1U &&
               extra_handle != nullptr && dlclose(extra_handle) == 0 && !g_dtor.dtor_ran &&
               ctor_count() == 1U && add_fn(3, 4) == 707 && mul_fn(3, 5) == 15 && mul_hits == 22U &&
               mid_fn(10) == 26 && mid_hits == 2U &&
               sh_cl1.value.status().value.state == yukiihook::SymbolHookState::kInstalled &&
               dlclose(dh1) == 0 && g_dtor.dtor_ran);
#if defined(__ANDROID__)
    TEST_CHECK(g_dtor.pre_unmap_saw_phdr && g_dtor.dtor_add_res == 42 &&
               g_dtor.unloaded_after_dtor && g_dtor.unloaded_dl_iterate_ok);
#endif
    TEST_CHECK(sh_cl1.value.status().value.state == yukiihook::SymbolHookState::kPending);
    void* dh2 = open_dlopen_dso();
    TEST_CHECK(dh2 != nullptr);
    add_fn = reinterpret_cast<AddFn>(sym_ptr(dh2, "yukiihook_dlopen_add"));
    mul_fn = reinterpret_cast<AddFn>(sym_ptr(dh2, "yukiihook_dlopen_mul"));
    mid_fn = reinterpret_cast<UnaryFn>(sym_ptr(dh2, "yukiihook_dlopen_mid_instr"));
    TEST_CHECK(add_fn(3, 4) == 707 && mul_fn(3, 5) == 15 && mul_hits == 33U && mid_fn(10) == 26 &&
               mid_hits == 3U && sh_ctor.value.uninstall() == yukiihook::Error::kSuccess &&
               sh_cl1.value.uninstall() == yukiihook::Error::kSuccess &&
               sh_cl2.value.uninstall() == yukiihook::Error::kSuccess &&
               sh_att.value.uninstall() == yukiihook::Error::kSuccess &&
               sh_inst.value.uninstall() == yukiihook::Error::kSuccess &&
               obs.value.unregister() == yukiihook::Error::kSuccess && dlclose(dh2) == 0);
    yukiihook_test_set_dlopen_dtor_cb(nullptr);
    yukiihook::linker_monitor_shutdown();
  }
  // A hidden definition and a non-default symbol version cannot identify the
  // closing handle by dlsym(handle, requested_name). Module witnesses must still
  // release their native source pins and allow real unload and reactivation.
  if (yukiihook::has_feature(yukiihook::Feature::kSymbolHook)) {
    for (bool versioned : {false, true}) {
      yukiihook::SymbolHookOptions options{};
      options.auto_rehook = true;
      options.resolve_flags = versioned ? YUKIIHOOK_C_RESOLVE_DYNSYM : YUKIIHOOK_C_RESOLVE_SYMTAB;
      options.sym_version = versioned ? "YUKIIHOOK_TEST_1" : nullptr;
      auto hook = yukiihook::hook_symbol(
          "libyukiihook_dlopen_target.so",
          versioned ? "yukiihook_dlopen_versioned" : "yukiihook_dlopen_hidden",
          fn_to_void(+[](int value) { return value + 1234; }), options);
      TEST_CHECK(hook.ok());
      for (unsigned cycle = 0; cycle != 2U; ++cycle) {
        void* image = open_dlopen_dso();
        TEST_CHECK(image != nullptr);
        const auto call =
            reinterpret_cast<UnaryFn>(dlsym(image, versioned ? "yukiihook_dlopen_call_version_one"
                                                             : "yukiihook_dlopen_call_hidden"));
        TEST_CHECK(call != nullptr && call(5) == 1239);
        if (versioned) {
          const auto default_version =
              reinterpret_cast<UnaryFn>(dlsym(image, "yukiihook_dlopen_versioned"));
          TEST_CHECK(default_version != nullptr && default_version(5) == 27);
        } else {
          TEST_CHECK(dlsym(image, "yukiihook_dlopen_hidden") == nullptr);
        }
        TEST_CHECK(dlclose(image) == 0 &&
                   hook.value.status().value.state == yukiihook::SymbolHookState::kPending &&
                   dlopen("./libyukiihook_dlopen_target.so", RTLD_NOLOAD | RTLD_NOW) == nullptr);
      }
      TEST_CHECK(hook.value.uninstall() == yukiihook::Error::kSuccess);
      yukiihook::linker_monitor_shutdown();
    }
    // More owners than one native drain budget must still close in one call.
    yukiihook::SymbolHook budget_hooks[20];
    char budget_names[20][48]{};
    for (unsigned i = 0U; i < 20U; ++i) {
      std::snprintf(budget_names[i], sizeof(budget_names[i]), "yukiihook_dlopen_budget_%u", i);
      auto hook = yukiihook::hook_symbol("libyukiihook_dlopen_target.so", budget_names[i],
                                         fn_to_void(+[](int value) { return value + 2000; }));
      TEST_CHECK(hook.ok());
      budget_hooks[i] = std::move(hook.value);
    }
    for (unsigned cycle = 0U; cycle != 2U; ++cycle) {
      void* image = open_dlopen_dso();
      TEST_CHECK(image != nullptr);
      for (const auto& name : budget_names) {
        const auto call = reinterpret_cast<UnaryFn>(dlsym(image, name));
        TEST_CHECK(call != nullptr && call(5) == 2005);
      }
      TEST_CHECK(dlclose(image) == 0);
      for (const auto& hook : budget_hooks)
        TEST_CHECK(hook.status().value.state == yukiihook::SymbolHookState::kPending);
      TEST_CHECK(dlopen("./libyukiihook_dlopen_target.so", RTLD_NOLOAD | RTLD_NOW) == nullptr);
    }
    for (auto& hook : budget_hooks) TEST_CHECK(hook.uninstall() == yukiihook::Error::kSuccess);
    yukiihook::linker_monitor_shutdown();

    // Hooked calls leave private dispatcher frames below CFA; closing an image
    // from a deep uninitialized stack frame must still reclaim retired hooks.
    {
      auto deep_hook =
          yukiihook::hook_symbol("libyukiihook_dlopen_target.so", "yukiihook_dlopen_budget_0",
                                 fn_to_void(+[](int value) { return value + 3000; }));
      TEST_CHECK(deep_hook.ok());
      void* image = open_dlopen_dso();
      void* extra = open_dlopen_dso();
      TEST_CHECK(image != nullptr && extra != nullptr);
      const auto call = reinterpret_cast<UnaryFn>(dlsym(image, "yukiihook_dlopen_budget_0"));
      TEST_CHECK(call != nullptr && call(5) == 3005);
      TEST_CHECK(close_hooked_image_with_uninitialized_stack(extra) == 0 &&
                 deep_hook.value.status().value.state == yukiihook::SymbolHookState::kInstalled &&
                 call(6) == 3006 && close_hooked_image_with_uninitialized_stack(image) == 0 &&
                 deep_hook.value.status().value.state == yukiihook::SymbolHookState::kPending &&
                 dlopen("./libyukiihook_dlopen_target.so", RTLD_NOLOAD | RTLD_NOW) == nullptr &&
                 deep_hook.value.uninstall() == yukiihook::Error::kSuccess);
      yukiihook::linker_monitor_shutdown();
    }
  }
}

void test_symbol_hook_lifecycle_and_caller_lr() {
  // Let the stack slots holding the loader and symbol results expire first.
  run_symbol_hook_lifecycle_and_caller_lr();
  yukiihook::drain_retired(true);
  TEST_CHECK(yukiihook::is_idle());
}

void test_foreign_overwrite_bypass_and_abandon_terminal() {
  const size_t ps = static_cast<size_t>(sysconf(_SC_PAGESIZE));
  void* page = mmap(nullptr, ps, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  TEST_CHECK(page != MAP_FAILED);
#if defined(__aarch64__)
  const uint32_t fn_words[4] = {0xd503245fU, 0x11001000U, 0xd503201fU, 0xd65f03c0U};
#elif defined(__x86_64__)
  const uint8_t fn_words[] = {0xf3, 0x0f, 0x1e, 0xfa, 0x90, 0x90, 0x90, 0x90,
                              0x90, 0x90, 0x90, 0x90, 0x8d, 0x47, 0x04, 0xc3};
#elif defined(__i386__)
  const uint8_t fn_words[] = {0xf3, 0x0f, 0x1e, 0xfb, 0x90, 0x90, 0x90, 0x90,
                              0x8b, 0x44, 0x24, 0x04, 0x83, 0xc0, 0x04, 0xc3};
#else
  const uint32_t fn_words[3] = {0xe2800004U, 0xe320f000U, 0xe12fff1eU};
#endif
  std::memcpy(page, fn_words, sizeof(fn_words));
  const uintptr_t entry = reinterpret_cast<uintptr_t>(page);
  __builtin___clear_cache(static_cast<char*>(page), static_cast<char*>(page) + 32U);
  TEST_CHECK(mprotect(page, ps, PROT_READ | PROT_EXEC) == 0);

  auto dyn_fn = reinterpret_cast<UnaryFn>(entry);
  TEST_CHECK(call_generated_entry(dyn_fn, 6) == 10);
  static yukiihook::OriginalSlot<UnaryFn> s_dyn_orig;
  auto h = yukiihook::install(
      dyn_fn, +[](int x) { return call_generated_entry(s_dyn_orig.load(), x) + 50; }, &s_dyn_orig);
  TEST_CHECK(h.ok() && call_generated_entry(dyn_fn, 6) == 60 &&
             mprotect(page, ps, PROT_READ | PROT_WRITE) == 0);
  std::memcpy(page, fn_words, sizeof(fn_words));
  __builtin___clear_cache(static_cast<char*>(page), static_cast<char*>(page) + 32U);
  TEST_CHECK(mprotect(page, ps, PROT_READ | PROT_EXEC) == 0 &&
             h.value.uninstall(yukiihook::UnhookMode::kRestoreBytes) ==
                 yukiihook::Error::kPatchRejected &&
             h.value.uninstall(yukiihook::UnhookMode::kBypassOnForeignOverwrite) ==
                 yukiihook::Error::kSuccess &&
             call_generated_entry(dyn_fn, 6) == 10 && munmap(page, ps) == 0);
}

#else
void test_standalone_provider_and_observer_contract() {
  TEST_CHECK(yukiihook::has_feature(yukiihook::Feature::kImageProvider));
  uint32_t seen_events = 0U;
  auto obs = yukiihook::register_image_observer(
      [](uint32_t ev, const yukiihook_c_image_view*, void* ud) -> int32_t {
        if (ev == YUKIIHOOK_C_IMAGE_EVENT_PRE_INIT || ev == YUKIIHOOK_C_IMAGE_EVENT_UNMAPPED)
          ++(*static_cast<uint32_t*>(ud));
        return YUKIIHOOK_C_SUCCESS;
      },
      &seen_events);
  if (yukiihook::has_feature(yukiihook::Feature::kSymbolHook)) {
    yukiihook_c_image_view view{};
    view.struct_size = sizeof(view), view.instance_token = 0x123456ULL,
    view.name = "libsynthetic_observer_probe.so";
    TEST_CHECK(obs.ok() && obs.value.valid() &&
               yukiihook::notify_image_event(yukiihook::ImageEvent::kPreInit, view) ==
                   yukiihook::Error::kSuccess &&
               yukiihook::notify_image_event(yukiihook::ImageEvent::kUnmapped, view) ==
                   yukiihook::Error::kSuccess &&
               seen_events == 2U && obs.value.unregister() == yukiihook::Error::kSuccess);
    yukiihook::linker_monitor_shutdown(), yukiihook::drain_retired(true);
  } else {
    TEST_CHECK(obs.error == yukiihook::Error::kFeatureDisabled);
  }
}
#endif  // YUKIIHOOK_ARCH_SUPPORTED && defined(__linux__)

#if defined(__linux__) && (YUKIIHOOK_ARCH_X64 || YUKIIHOOK_ARCH_X86) && YUKIIHOOK_TEST_TSAN
void run_tsan_native_group(const char* name) {
  static constexpr struct {
    const char* name;
    void (*fn)();
  } kGroups[] = {
      {"embedded", [] { test_embedded_host_dso_unmap_retirement(false); }},
      {"direct", [] { test_direct_closure_chain_listener_instrument_and_slots(false); }},
      {"transactions", test_transactions_commit_abort_and_raii},
      {"architecture", [] { test_arch_edges_tiny_whole_func_trap_and_stubs(false); }},
      {"intel_core", [] { test_intel_core_abi_unwind_and_contracts(false); }},
      {"unwind", [] { test_unwind_idle_peer_reclaim_and_backtracer(false); }},
      {"symbols", test_symbol_hook_lifecycle_and_caller_lr},
      {"terminal",
       [] {
         test_foreign_overwrite_bypass_and_abandon_terminal();
         TEST_CHECK(yukiihook::trim_idle_storage() == yukiihook::Error::kInvalidArgument);
       }},
  };
  bool matched = false;
  for (const auto& g : kGroups) {
    if (std::strcmp(name, g.name) == 0) {
      g.fn();
      matched = true;
      break;
    }
  }
  TEST_CHECK(matched);
  if (std::strcmp(name, "terminal") == 0) return;
  yukiihook::clear_records();
  size_t owned_total = 99U;
  TEST_CHECK(
      drain_and_wait_idle() && yukiihook::trim_idle_storage() == yukiihook::Error::kSuccess &&
      yukiihook_c_enumerate_owned_mappings(nullptr, 0U, &owned_total) == YUKIIHOOK_C_SUCCESS &&
      owned_total == 0U);
}

void run_tsan_native_groups() {
  // A new process has no TSan helper peer until its first pthread/fork. Keep
  // single-thread native patch coverage real without bypassing authentication
  // of the kernel signal handler used by multi-thread publication.
  for (const char* name : {"embedded", "direct", "transactions", "architecture", "intel_core",
                           "unwind", "symbols", "terminal"}) {
    std::fflush(nullptr);
    const pid_t child = fork();
    TEST_CHECK(child >= 0);
    if (child == 0) yukiihook_test_exec_isolated(name);
    int status = 0;
    TEST_CHECK(waitpid(child, &status, 0) == child);
    if (!WIFEXITED(status) || WEXITSTATUS(status) != 0)
      std::fprintf(stderr, "FAIL TSan engine group %s, wait status %d\n", name, status);
    TEST_CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 0);
  }
  std::puts(
      "SKIP concurrent memcpy/80-thread and fiber publication groups: "
      "TSan signal proxy cannot certify native peer PCs");
}
#endif

}  // namespace

int main(int argc, char** argv) try {
#if defined(YUKIIHOOK_TEST_STRICT_GCS_FIBERS)
  const bool simulate_under_qemu = running_under_qemu_linux_user();
  if (simulate_under_qemu) {
    TEST_CHECK(yukiihook::set_backend(make_qemu_quiesced_backend()) == yukiihook::Error::kSuccess);
  }
  yukiihook::set_gcs_override_for_test(1);
#if defined(__clang__) && YUKIIHOOK_ENABLE_LISTENER
  test_strict_listener_swift_context();
#endif
  test_fibers_bidirectional_and_cross_thread_migration(simulate_under_qemu);
  test_overflow_slot_pthread_stack();
  test_deferred_pthread_stack_bounds();
  test_fiber_longjmp_reentry();
#if YUKIIHOOK_ENABLE_LISTENER
  test_listener_leave_unwind_x23();
#endif
  return 0;
#endif
  TEST_CHECK(yukiihook::abi_version() == YUKIIHOOK_C_ABI_VERSION);
#if defined(__linux__) && (YUKIIHOOK_ARCH_X64 || YUKIIHOOK_ARCH_X86)
  TEST_CHECK(yukiihook::register_unwind_provider() == yukiihook::Error::kSuccess);
#endif
#if YUKIIHOOK_ARCH_SUPPORTED && defined(__linux__)
  if (argc == 2 && std::strcmp(argv[1], "--symbol-lifecycle") == 0) {
    test_symbol_hook_lifecycle_and_caller_lr();
    std::puts("PASS engine_tests symbol lifecycle");
    return 0;
  }
#endif
  (void)argc;
  (void)argv;
  TEST_CHECK(yukiihook_test_file_backed_add(3, 4) == 7);

#if defined(__linux__) && (YUKIIHOOK_ARCH_X64 || YUKIIHOOK_ARCH_X86) && YUKIIHOOK_TEST_TSAN
  if (argc == 3 && std::strcmp(argv[1], "--tsan-case") == 0) {
    run_tsan_native_group(argv[2]);
    std::printf("PASS TSan engine group %s\n", argv[2]);
    return 0;
  }
  TEST_CHECK(argc == 1);
  run_tsan_native_groups();
#endif

#if defined(__linux__)
  if (yukiihook_c_has_feature(YUKIIHOOK_C_FEATURE_SYMBOL_HOOK)) {
    auto resolve_data = +[](void*) -> void* {
      yukiihook_c_symbol_info data{};
      data.struct_size = sizeof(data);
      const auto rc =
          yukiihook_c_resolve_symbol("libyukiihook_test_target.so", "yukiihook_test_exported_data",
                                     nullptr, YUKIIHOOK_C_RESOLVE_DYNSYM, &data);
      if (rc == YUKIIHOOK_C_NOT_FOUND && object_tag_may_be_unavailable()) {
        data.struct_size = sizeof(data);
        TEST_CHECK(yukiihook_c_resolve_symbol(
                       "libyukiihook_test_target.so", "yukiihook_test_file_backed_add", nullptr,
                       YUKIIHOOK_C_RESOLVE_DYNSYM, &data) == YUKIIHOOK_C_SUCCESS &&
                   data.sym_type == STT_FUNC);
      } else {
        size_t elf_size = sizeof(uint32_t);
#if defined(__GLIBC__)
        // ASan can include its global redzone in the ELF symbol size.
        void* expected = dlsym(RTLD_DEFAULT, "yukiihook_test_exported_data");
        Dl_info info{};
        void* extra = nullptr;
        TEST_CHECK(expected != nullptr && dladdr1(expected, &info, &extra, RTLD_DL_SYMENT) != 0 &&
                   extra != nullptr && info.dli_saddr == expected && data.address == expected);
        elf_size = static_cast<const ElfW(Sym)*>(extra)->st_size;
#endif
        TEST_CHECK(rc == YUKIIHOOK_C_SUCCESS && data.sym_type == STT_OBJECT &&
                   elf_size >= sizeof(uint32_t) && data.symbol_size == elf_size &&
                   *static_cast<const uint32_t*>(data.address) == 73U);
      }
      TEST_CHECK(yukiihook_c_resolve_symbol(
                     "libyukiihook_test_target.so", "yukiihook_test_file_metadata", nullptr,
                     YUKIIHOOK_C_RESOLVE_DYNSYM, &data) == YUKIIHOOK_C_NOT_FOUND);
      return nullptr;
    };
    pthread_attr_t attr;
    pthread_t worker;
    TEST_CHECK(pthread_attr_init(&attr) == 0);
    const size_t stack_size = std::max<size_t>(size_t{64} * 1024U, PTHREAD_STACK_MIN);
    TEST_CHECK(pthread_attr_setstacksize(&attr, stack_size) == 0);
    TEST_CHECK(pthread_create(&worker, &attr, resolve_data, nullptr) == 0);
    TEST_CHECK(pthread_attr_destroy(&attr) == 0);
    TEST_CHECK(pthread_join(worker, nullptr) == 0);
  }
#if (YUKIIHOOK_ARCH_X64 || YUKIIHOOK_ARCH_X86) && YUKIIHOOK_TEST_TSAN
  std::puts("PASS engine_tests supported TSan groups and threaded symbol lookup");
  return 0;
#endif
  const bool under_qemu = running_under_qemu_linux_user();
  test_embedded_host_dso_unmap_retirement(under_qemu);
#endif

#if YUKIIHOOK_ARCH_SUPPORTED && defined(__linux__)
  if (under_qemu) {
    yukiihook::PatchBackend qemu_be{};
    qemu_be.kind = yukiihook::BackendKind::kKernel;
    qemu_be.patch_checked = yukiihook_c_userspace_patch_checked;
    qemu_be.capabilities = yukiihook::BackendCapabilities::kNoUserspaceQuiesce;
    TEST_CHECK(yukiihook::set_backend(qemu_be) == yukiihook::Error::kSuccess);
  }

  test_direct_closure_chain_listener_instrument_and_slots(under_qemu);
  test_transactions_commit_abort_and_raii();
  test_arch_edges_tiny_whole_func_trap_and_stubs(under_qemu);
  test_memcpy_quiesce_and_80_thread_errno(under_qemu);
  test_fibers_bidirectional_and_cross_thread_migration(under_qemu);
#if defined(__linux__) && (defined(__x86_64__) || defined(__i386__))
  test_intel_migrated_fiber_wait_callbacks(under_qemu);
  test_intel_core_abi_unwind_and_contracts(under_qemu);
#endif
  test_unwind_idle_peer_reclaim_and_backtracer(under_qemu);
  test_symbol_hook_lifecycle_and_caller_lr();

  yukiihook::clear_records();
  size_t owned_total = 99U;
  TEST_CHECK(
      drain_and_wait_idle() && yukiihook::trim_idle_storage() == yukiihook::Error::kSuccess &&
      yukiihook_c_enumerate_owned_mappings(nullptr, 0U, &owned_total) == YUKIIHOOK_C_SUCCESS &&
      owned_total == 0U);

  test_foreign_overwrite_bypass_and_abandon_terminal();
  TEST_CHECK(yukiihook::trim_idle_storage() == yukiihook::Error::kInvalidArgument);

  if (under_qemu) TEST_CHECK(yukiihook::reset_backend() == yukiihook::Error::kSuccess);
#else
  test_standalone_provider_and_observer_contract();
  auto unsupported = yukiihook::install(fn_to_void(yukiihook_test_file_backed_add),
                                        fn_to_void(yukiihook_test_file_backed_add));
  TEST_CHECK(unsupported.error == yukiihook::Error::kUnsupportedArchitecture);
#endif

  std::puts("PASS engine_tests");
  return 0;
} catch (...) {
  std::fputs("FAIL engine_tests: unexpected exception escaped a test\n", stderr);
  return EXIT_FAILURE;
}
