// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Rouyashiki <https://rouyashiki.org>

#include "internal/sig_guard.hpp"

#include <sys/syscall.h>
#include <ucontext.h>

#include <array>
#include <cerrno>
#include <cstring>

#include "internal/raw_sys.hpp"
#include "yukiihook.h"

#if defined(__linux__) && \
    (defined(__aarch64__) || defined(__arm__) || defined(__x86_64__) || defined(__i386__))
#define YUKIIHOOK_SIG_GUARD_CONTEXT_RESUME 1
#else
#define YUKIIHOOK_SIG_GUARD_CONTEXT_RESUME 0
#endif

#if YUKIIHOOK_ENABLE_SIG_GUARD && YUKIIHOOK_SIG_GUARD_CONTEXT_RESUME && defined(__i386__)
extern "C" __attribute__((cdecl, regparm(0), visibility("hidden"))) int
yukiihook_invoke_no_plt_guarded_i386(void* call_args) noexcept;

asm(".pushsection .text.yukiihook_invoke_no_plt_guarded_i386,\"axG\",@progbits,"
    "yukiihook_invoke_no_plt_guarded_i386,comdat\n"
    ".weak yukiihook_invoke_no_plt_guarded_i386\n"
    ".hidden yukiihook_invoke_no_plt_guarded_i386\n"
    ".type yukiihook_invoke_no_plt_guarded_i386,@function\n"
    "yukiihook_invoke_no_plt_guarded_i386:\n"
    ".cfi_startproc\n"
    ".byte 0xf3,0x0f,0x1e,0xfb\n"  // ENDBR32
    "pushl %ebp\n"
    ".cfi_adjust_cfa_offset 4\n"
    ".cfi_offset %ebp,-8\n"
    "pushl %ebx\n"
    ".cfi_adjust_cfa_offset 4\n"
    ".cfi_offset %ebx,-12\n"
    "pushl %esi\n"
    ".cfi_adjust_cfa_offset 4\n"
    ".cfi_offset %esi,-16\n"
    "pushl %edi\n"
    ".cfi_adjust_cfa_offset 4\n"
    ".cfi_offset %edi,-20\n"
    "movl 20(%esp),%edx\n"
    "movl %esp,%ebp\n"
    ".cfi_def_cfa %ebp,20\n"
    "andl $-16,%esp\n"
    "subl $16,%esp\n"
    "movl %ebp,8(%esp)\n"
    "movl 0(%edx),%edi\n"
    "movl 4(%edx),%esi\n"
    "movl 8(%edx),%ebx\n"
    "movl 12(%edx),%ecx\n"
    "movl %ecx,0(%esp)\n"
    "call .Lyh_sg_get_pc_i386\n"
    ".Lyh_sg_pc_base_i386:\n"
    "addl $(1f-.Lyh_sg_pc_base_i386),%eax\n"
    "movl %eax,0(%edi)\n"
    "movl %esp,4(%edi)\n"
    "xorl %ecx,%ecx\n"
    ".byte 0xf3,0x0f,0x1e,0xc9\n"  // rdsspd %ecx (NOP when SHSTK is off)
    "movl %ecx,12(%esp)\n"
    "movl $1,8(%edi)\n"
    "movl 16(%edx),%eax\n"
    "incl %eax\n"
    "movl %eax,0(%esi)\n"
    "call *%ebx\n"
    "movl $0,8(%edi)\n"
    "xorl %eax,%eax\n"
    "jmp 2f\n"
    "1:\n"
    ".byte 0xf3,0x0f,0x1e,0xfb\n"  // ENDBR32
    "movl 8(%esp),%ebp\n"
    "cld\n"
    "movl 12(%esp),%ecx\n"
    "testl %ecx,%ecx\n"
    "jz 3f\n"
    "xorl %edx,%edx\n"
    ".byte 0xf3,0x0f,0x1e,0xca\n"  // rdsspd %edx
    "cmpl %ecx,%edx\n"
    "jae 3f\n"
    "subl %edx,%ecx\n"
    "shrl $2,%ecx\n"
    "jz 3f\n"
    "4:\n"
    "cmpl $255,%ecx\n"
    "jbe 5f\n"
    "movl $255,%eax\n"
    "jmp 6f\n"
    "5:\n"
    "movl %ecx,%eax\n"
    "6:\n"
    ".byte 0xf3,0x0f,0xae,0xe8\n"  // incsspd %eax
    "subl %eax,%ecx\n"
    "jnz 4b\n"
    "3:\n"
    "movl $1,%eax\n"
    "2:\n"
    "movl 8(%esp),%esp\n"
    ".cfi_def_cfa %esp,20\n"
    "popl %edi\n"
    ".cfi_restore %edi\n"
    ".cfi_adjust_cfa_offset -4\n"
    "popl %esi\n"
    ".cfi_restore %esi\n"
    ".cfi_adjust_cfa_offset -4\n"
    "popl %ebx\n"
    ".cfi_restore %ebx\n"
    ".cfi_adjust_cfa_offset -4\n"
    "popl %ebp\n"
    ".cfi_restore %ebp\n"
    ".cfi_adjust_cfa_offset -4\n"
    "ret\n"
    ".cfi_endproc\n"
    ".size yukiihook_invoke_no_plt_guarded_i386,.-yukiihook_invoke_no_plt_guarded_i386\n"
    ".Lyh_sg_get_pc_i386:\n"
    ".cfi_startproc\n"
    "movl (%esp),%eax\n"
    "ret\n"
    ".cfi_endproc\n"
    ".popsection\n");
#elif YUKIIHOOK_ENABLE_SIG_GUARD && YUKIIHOOK_SIG_GUARD_CONTEXT_RESUME && defined(__x86_64__)
extern "C" __attribute__((visibility("hidden"))) int yukiihook_invoke_no_plt_guarded_x64(
    void* call_args) noexcept;

asm(".pushsection .text.yukiihook_invoke_no_plt_guarded_x64,\"axG\",@progbits,"
    "yukiihook_invoke_no_plt_guarded_x64,comdat\n"
    ".weak yukiihook_invoke_no_plt_guarded_x64\n"
    ".hidden yukiihook_invoke_no_plt_guarded_x64\n"
    ".type yukiihook_invoke_no_plt_guarded_x64,@function\n"
    "yukiihook_invoke_no_plt_guarded_x64:\n"
    ".cfi_startproc\n"
    ".byte 0xf3,0x0f,0x1e,0xfa\n"  // ENDBR64
    "pushq %rbp\n"
    ".cfi_adjust_cfa_offset 8\n"
    ".cfi_offset %rbp,-16\n"
    "pushq %rbx\n"
    ".cfi_adjust_cfa_offset 8\n"
    ".cfi_offset %rbx,-24\n"
    "pushq %r12\n"
    ".cfi_adjust_cfa_offset 8\n"
    ".cfi_offset %r12,-32\n"
    "pushq %r13\n"
    ".cfi_adjust_cfa_offset 8\n"
    ".cfi_offset %r13,-40\n"
    "pushq %r14\n"
    ".cfi_adjust_cfa_offset 8\n"
    ".cfi_offset %r14,-48\n"
    "pushq %r15\n"
    ".cfi_adjust_cfa_offset 8\n"
    ".cfi_offset %r15,-56\n"
    "movq %rsp,%rbp\n"
    ".cfi_def_cfa %rbp,56\n"
    "andq $-16,%rsp\n"
    "subq $16,%rsp\n"
    "movq %rbp,8(%rsp)\n"
    "movq 0(%rdi),%r12\n"
    "movq 8(%rdi),%r13\n"
    "movq 16(%rdi),%rbx\n"
    "movl 32(%rdi),%r14d\n"
    "movq 24(%rdi),%rdi\n"
    "xorl %ecx,%ecx\n"
    ".byte 0xf3,0x48,0x0f,0x1e,0xc9\n"  // rdsspq %rcx (NOP when SHSTK is off)
    "movq %rcx,0(%rsp)\n"
    "leaq 1f(%rip),%rax\n"
    "movq %rax,0(%r12)\n"
    "movq %rsp,8(%r12)\n"
    "movl $1,16(%r12)\n"
    "leal 1(%r14d),%eax\n"
    "movl %eax,0(%r13)\n"
    "callq *%rbx\n"
    "movl $0,16(%r12)\n"
    "xorl %eax,%eax\n"
    "jmp 2f\n"
    "1:\n"
    ".byte 0xf3,0x0f,0x1e,0xfa\n"  // ENDBR64
    "movq 8(%rsp),%rbp\n"
    "cld\n"
    "movq 0(%rsp),%rcx\n"
    "testq %rcx,%rcx\n"
    "jz 3f\n"
    "xorl %edx,%edx\n"
    ".byte 0xf3,0x48,0x0f,0x1e,0xca\n"  // rdsspq %rdx
    "cmpq %rcx,%rdx\n"
    "jae 3f\n"
    "subq %rdx,%rcx\n"
    "shrq $3,%rcx\n"
    "jz 3f\n"
    "4:\n"
    "movl $255,%eax\n"
    "cmpq %rax,%rcx\n"
    "cmovbq %rcx,%rax\n"
    ".byte 0xf3,0x48,0x0f,0xae,0xe8\n"  // incsspq %rax
    "subq %rax,%rcx\n"
    "jnz 4b\n"
    "3:\n"
    "movl $1,%eax\n"
    "2:\n"
    "movq 8(%rsp),%rsp\n"
    ".cfi_def_cfa %rsp,56\n"
    "popq %r15\n"
    ".cfi_restore %r15\n"
    ".cfi_adjust_cfa_offset -8\n"
    "popq %r14\n"
    ".cfi_restore %r14\n"
    ".cfi_adjust_cfa_offset -8\n"
    "popq %r13\n"
    ".cfi_restore %r13\n"
    ".cfi_adjust_cfa_offset -8\n"
    "popq %r12\n"
    ".cfi_restore %r12\n"
    ".cfi_adjust_cfa_offset -8\n"
    "popq %rbx\n"
    ".cfi_restore %rbx\n"
    ".cfi_adjust_cfa_offset -8\n"
    "popq %rbp\n"
    ".cfi_restore %rbp\n"
    ".cfi_adjust_cfa_offset -8\n"
    "ret\n"
    ".cfi_endproc\n"
    ".size yukiihook_invoke_no_plt_guarded_x64,.-yukiihook_invoke_no_plt_guarded_x64\n"
    ".popsection\n");
#endif

#ifndef SA_EXPOSE_TAGBITS
#define SA_EXPOSE_TAGBITS 0x00000800
#endif

#if defined(__clang__) && defined(__aarch64__)
#define YUKIIHOOK_NO_SANITIZE_MEMTAG __attribute__((no_sanitize("memtag", "hwaddress")))
#else
#define YUKIIHOOK_NO_SANITIZE_MEMTAG
#endif

namespace yukiihook::sig_guard {

namespace detail {

#if YUKIIHOOK_ENABLE_SIG_GUARD
namespace {

[[nodiscard]] uintptr_t probe_hw_tp() noexcept {
  uintptr_t tp = 0U;
#if defined(__aarch64__)
  asm("mrs %0, tpidr_el0" : "=r"(tp));
#elif defined(__arm__)
  asm("mrc p15, 0, %0, c13, c0, 3" : "=r"(tp));
#elif defined(__x86_64__) && defined(__linux__)
  asm("mov %%fs:0, %0" : "=r"(tp));
#elif defined(__i386__) && defined(__linux__)
  tp = reinterpret_cast<uintptr_t>(__builtin_thread_pointer());
#endif
  return tp;
}

[[nodiscard]] constexpr uint64_t pack_probe_owner(uint32_t gen, uint32_t tid_low) noexcept {
  return (static_cast<uint64_t>(gen) << 32U) | static_cast<uint64_t>(tid_low);
}

[[nodiscard]] constexpr uint32_t unpack_probe_gen(uint64_t state) noexcept {
  return static_cast<uint32_t>(state >> 32U);
}

[[nodiscard]] constexpr pid_t unpack_probe_tid(uint64_t state) noexcept {
  const uint32_t low = static_cast<uint32_t>(state & 0xffffffffULL);
  return low == kReclaimingProbeLow ? static_cast<pid_t>(-1) : static_cast<pid_t>(low);
}

[[nodiscard]] bool probe_tid_is_dead(pid_t tid) noexcept {
  if (tid <= 0) return true;
#if defined(__linux__)
  return raw_sys::sys_tgkill(raw_sys::sys_getpid(), tid, 0) == -ESRCH;
#else
  (void)tid;
  return false;
#endif
}

[[nodiscard]] bool safe_read_u64_pair_no_plt(uintptr_t addr, uint64_t out[2]) noexcept {
  if (addr == 0U || addr > UINTPTR_MAX - 16U || out == nullptr) return false;
#if YUKIIHOOK_ENABLE_SIG_GUARD
  if (global_state().installed.load(std::memory_order_acquire)) {
    raw_sys::ScopedMteTagCheckOverride mte_tco;
    return sig_guard::guarded_run_no_plt([addr, out]() noexcept {
      uint8_t raw[16];
      for (size_t i = 0U; i != sizeof(raw); ++i) {
        raw[i] = raw_sys::raw_load_untagged_u8(addr + i);
      }
      raw_sys::raw_copy_bytes(out, raw, sizeof(raw));
    });
  }
#endif
  uint8_t raw[16]{};
  bool unsupported = false;
  if (!raw_sys::sys_read_self_memory(addr, raw, sizeof(raw), &unsupported)) return false;
  raw_sys::raw_copy_bytes(out, raw, sizeof(raw));
  return true;
}

#if defined(__ANDROID__) && defined(__i386__)
// API 28 added the libc interface that preserves all 64 signals on Android ILP32.
// A weak reference keeps the same binary loadable on API 23.
extern "C" int bionic_sigaction64(int, const struct sigaction64*,
                                  struct sigaction64*) asm("sigaction64")
    __attribute__((weak, visibility("default")));

template <typename Dst, typename Src>
void copy_bionic_sigaction(Dst& dst, const Src& src) noexcept {
  dst.sa_flags = src.sa_flags;
  if ((src.sa_flags & SA_SIGINFO) != 0) {
    dst.sa_sigaction = src.sa_sigaction;
  } else {
    dst.sa_handler = src.sa_handler;
  }
  dst.sa_restorer = src.sa_restorer;
  constexpr size_t n =
      sizeof(dst.sa_mask) < sizeof(src.sa_mask) ? sizeof(dst.sa_mask) : sizeof(src.sa_mask);
  __builtin_memcpy(&dst.sa_mask, &src.sa_mask, n);
}
#endif

[[nodiscard]] bool exchange_sigaction(int sig, const struct sigaction* next,
                                      struct sigaction& previous,
                                      uint64_t& previous_mask) noexcept {
#if defined(__ANDROID__) && defined(__i386__)
  if (bionic_sigaction64 != nullptr) {
    struct sigaction64 wide_next{}, wide_previous{};
    if (next != nullptr) copy_bionic_sigaction(wide_next, *next);
    if (bionic_sigaction64(sig, next != nullptr ? &wide_next : nullptr, &wide_previous) != 0) {
      return false;
    }
    copy_bionic_sigaction(previous, wide_previous);
    static_assert(sizeof(wide_previous.sa_mask) == sizeof(previous_mask));
    __builtin_memcpy(&previous_mask, &wide_previous.sa_mask, sizeof(previous_mask));
    return true;
  }
#endif
#if defined(__linux__) && (defined(__arm__) || defined(__i386__))
  uint64_t arm_mask = 0U;
  const bool have_arm_mask = raw_sys::sys_arm32_get_sigaction_mask64(sig, &arm_mask);
#endif
  if (sigaction(sig, next, &previous) != 0) return false;
  previous_mask = 0U;
  constexpr size_t n = sizeof(previous.sa_mask) < sizeof(previous_mask) ? sizeof(previous.sa_mask)
                                                                        : sizeof(previous_mask);
  __builtin_memcpy(&previous_mask, &previous.sa_mask, n);
#if defined(__linux__) && (defined(__arm__) || defined(__i386__))
  if (have_arm_mask) previous_mask = arm_mask;
#endif
  return true;
}

void restore_saved_sigaction(int sig, const struct sigaction& saved, uint64_t mask64) noexcept {
#if defined(__ANDROID__) && defined(__i386__)
  if (bionic_sigaction64 != nullptr) {
    struct sigaction64 wide{};
    copy_bionic_sigaction(wide, saved);
    __builtin_memcpy(&wide.sa_mask, &mask64, sizeof(mask64));
    (void)bionic_sigaction64(sig, &wide, nullptr);
    return;
  }
#endif
  if (sigaction(sig, &saved, nullptr) != 0) return;
#if defined(__linux__) && (defined(__arm__) || defined(__i386__))
  if ((saved.sa_flags & SA_SIGINFO) != 0 ||
      (saved.sa_handler != SIG_DFL && saved.sa_handler != SIG_IGN)) {
    (void)raw_sys::sys_arm32_widen_sigaction_mask64(sig, mask64);
  }
#else
  (void)mask64;
#endif
}

}  // namespace
#endif  // YUKIIHOOK_ENABLE_SIG_GUARD

#if defined(__aarch64__) && defined(__linux__)
YUKIIHOOK_NO_SANITIZE_MEMTAG void clear_unwound_mte_stack_tags(uintptr_t fault_sp,
                                                               uintptr_t resume_sp) noexcept {
  if (!raw_sys::cpu_supports_mte()) return;
  const long ctrl =
      raw_sys::raw_call6(__NR_prctl, 56U /* PR_GET_TAGGED_ADDR_CTRL */, 0U, 0U, 0U, 0U);
  if (ctrl < 0L || (ctrl & 1L) == 0L || (ctrl & 6L) == 0L) return;
  const uintptr_t lo = strip_tbi_addr(fault_sp) & ~uintptr_t{15U};
  const uintptr_t hi = (strip_tbi_addr(resume_sp) + 15U) & ~uintptr_t{15U};
  if (lo == 0U || hi <= lo || (hi - lo) > (uintptr_t{8U} << 20U)) return;
#if YUKIIHOOK_ENABLE_SIG_GUARD
  if (global_state().installed.load(std::memory_order_acquire)) {
    (void)sig_guard::guarded_run_no_plt(
        [lo, hi]() noexcept {
          uintptr_t cur = hi;
          while (cur > lo) {
            cur -= 16U;
            register uintptr_t x1_cur asm("x1") = cur;
            asm volatile(".inst 0xd9200821" /* stg x1, [x1] */ : : "r"(x1_cur) : "memory");
          }
        },
        nullptr, false);
    return;
  }
#endif
  for (uintptr_t cur = lo; cur < hi; cur += 16U) {
    register uintptr_t x1_cur asm("x1") = cur;
    asm volatile(".inst 0xd9200821" /* stg x1, [x1] */ : : "r"(x1_cur) : "memory");
  }
}
#endif

#if YUKIIHOOK_ENABLE_SIG_GUARD
namespace {

#if defined(__linux__) && defined(__aarch64__)
YUKIIHOOK_NO_SANITIZE_MEMTAG
__attribute__((noinline, no_stack_protector)) void invoke_on_switched_stack(uintptr_t new_sp,
                                                                            void (*thunk)(void*),
                                                                            void* ctx) noexcept {
  register uintptr_t x0_arg asm("x0") = reinterpret_cast<uintptr_t>(ctx);
  register uintptr_t x1_fn asm("x1") = reinterpret_cast<uintptr_t>(thunk);
  register uintptr_t x2_sp asm("x2") = new_sp & ~uintptr_t{15U};
  asm volatile(
      "stp x19, x30, [sp, #-16]!\n\t"
      "mov x19, sp\n\t"
      "mov sp, x2\n\t"
      "blr x1\n\t"
      "mov sp, x19\n\t"
      "ldp x19, x30, [sp], #16\n\t"
      : "+r"(x0_arg), "+r"(x1_fn), "+r"(x2_sp)
      :
      : "x3", "x4", "x5", "x6", "x7", "x8", "x9", "x10", "x11", "x12", "x13", "x14", "x15", "x16",
        "x17", "v0", "v1", "v2", "v3", "v4", "v5", "v6", "v7", "v16", "v17", "v18", "v19", "v20",
        "v21", "v22", "v23", "v24", "v25", "v26", "v27", "v28", "v29", "v30", "v31", "cc",
        "memory");
}
#elif defined(__linux__) && defined(__arm__)
using SwitchedStackThunk = void (*)(void*);
#if defined(__GNUC__) && !defined(__clang__)
#pragma GCC push_options
#pragma GCC target("arm")
__attribute__((noinline, no_stack_protector))
#else
__attribute__((target("arm"), noinline, no_stack_protector))
#endif
void invoke_on_switched_stack(uintptr_t new_sp, SwitchedStackThunk thunk, void* ctx) noexcept {
  register uintptr_t r0_arg asm("r0") = reinterpret_cast<uintptr_t>(ctx);
  register uintptr_t r1_fn asm("r1") = reinterpret_cast<uintptr_t>(thunk);
  register uintptr_t r2_sp asm("r2") = new_sp & ~uintptr_t{7U};
  asm volatile(
      "push {r4, lr}\n\t"
      "mov r4, sp\n\t"
      "mov sp, r2\n\t"
      "blx r1\n\t"
      "mov sp, r4\n\t"
      "pop {r4, lr}\n\t"
      : "+r"(r0_arg), "+r"(r1_fn), "+r"(r2_sp)
      :
      : "r3", "r12", "cc", "memory");
}
#if defined(__GNUC__) && !defined(__clang__)
#pragma GCC pop_options
#endif
#elif defined(__linux__) && defined(__x86_64__)
__attribute__((noinline, no_stack_protector)) void invoke_on_switched_stack(uintptr_t new_sp,
                                                                            void (*thunk)(void*),
                                                                            void* ctx) noexcept {
  void* arg_io = ctx;
  void (*fn_io)(void*) = thunk;
  uintptr_t sp_in = new_sp & ~uintptr_t{15U};
  // RBX holds the handler stack across the callback and cannot share either input.
  asm volatile(
      "movq %%rsp, %%rbx\n\t"
      "movq %[nsp], %%rsp\n\t"
      "callq *%[fn]\n\t"
      "movq %%rbx, %%rsp"
      : [arg] "+D"(arg_io), [fn] "+r"(fn_io), [nsp] "+r"(sp_in)
      :
      : "rax", "rbx", "rcx", "rdx", "rsi", "r8", "r9", "r10", "r11", "xmm0", "xmm1", "xmm2", "xmm3",
        "xmm4", "xmm5", "xmm6", "xmm7", "xmm8", "xmm9", "xmm10", "xmm11", "xmm12", "xmm13", "xmm14",
        "xmm15", "cc", "memory");
}
#endif

[[nodiscard]] uintptr_t prepare_non_altstack_chain_sp(const struct sigaction& prev,
                                                      const void* uctx) noexcept {
#if defined(__linux__) && (defined(__aarch64__) || defined(__arm__) || defined(__x86_64__))
  if ((prev.sa_flags & SA_ONSTACK) != 0 || uctx == nullptr ||
      !global_state().installed.load(std::memory_order_acquire)) {
    return 0U;
  }
  stack_t alt{};
  if (raw_sys::sys_sigaltstack(nullptr, &alt) != 0 || (alt.ss_flags & SS_ONSTACK) == 0) {
    return 0U;
  }
  const uintptr_t alt_lo = strip_tbi_addr(reinterpret_cast<uintptr_t>(alt.ss_sp));
  const uintptr_t alt_hi = alt_lo + alt.ss_size;
  const auto* uc = static_cast<const ucontext_t*>(uctx);
#if defined(__aarch64__)
  const uintptr_t uc_sp = strip_tbi_addr(static_cast<uintptr_t>(uc->uc_mcontext.sp));
#elif defined(__arm__)
  const uintptr_t uc_sp = static_cast<uintptr_t>(uc->uc_mcontext.arm_sp);
#elif defined(__x86_64__)
  const uintptr_t uc_sp = static_cast<uintptr_t>(uc->uc_mcontext.gregs[REG_RSP]);
#endif
  if (alt_lo >= alt_hi || (uc_sp >= alt_lo && uc_sp < alt_hi) || uc_sp <= 4096U) {
    return 0U;
  }
  const uintptr_t cand_sp = (uc_sp & ~uintptr_t{15U}) - 256U;
  raw_sys::ScopedMteTagCheckOverride mte_tco;
  const bool stack_ok = sig_guard::guarded_run_no_plt([cand_sp]() noexcept {
    (void)raw_sys::raw_load_untagged_u8(cand_sp - 16U);
    (void)raw_sys::raw_load_untagged_u8(cand_sp - 2048U);
  });
  if (!stack_ok) return 0U;
#if defined(__aarch64__)
  clear_unwound_mte_stack_tags(cand_sp - 2048U, cand_sp);
#endif
  return cand_sp;
#else
  (void)prev;
  (void)uctx;
  return 0U;
#endif
}

void chain_signal(int sig, siginfo_t* info, void* uctx, const struct sigaction* prev_slot,
                  uint64_t prev_mask64, std::atomic<bool>* reset_done = nullptr) noexcept {
  const struct sigaction prev = *prev_slot;
  auto install_kernel_sig_dfl = [&]() noexcept {
    struct sigaction dfl{};
    dfl.sa_handler = SIG_DFL;
    sigemptyset(&dfl.sa_mask);
    (void)sigaction(sig, &dfl, nullptr);
    if (reset_done != nullptr) reset_done->store(true, std::memory_order_release);
  };
#if defined(__linux__) && defined(SYS_rt_sigprocmask)
  auto apply_prev_mask = [&](uint64_t* saved_out) noexcept -> bool {
    uint64_t block_bits = prev_mask64;
    if (block_bits == 0ULL) {
      const size_t copy_n =
          sizeof(prev.sa_mask) < sizeof(uint64_t) ? sizeof(prev.sa_mask) : sizeof(uint64_t);
      __builtin_memcpy(&block_bits, &prev.sa_mask, copy_n);
    }
    const bool allow_unblock = ((prev.sa_flags & SA_NODEFER) != 0) ||
                               (sig == SIGILL && global_state().sigill_first_chance.load(
                                                     std::memory_order_acquire) != nullptr);
    const uint64_t sig_bit =
        (sig > 0 && sig <= 64) ? (uint64_t{1} << static_cast<unsigned>(sig - 1)) : 0ULL;
    const uint64_t prev_explicitly_blocks_sig = (block_bits & sig_bit) != 0ULL;
    if (!allow_unblock && sig_bit != 0ULL) {
      block_bits |= sig_bit;
    }
    if (!raw_sys::sys_sigprocmask64(SIG_BLOCK, &block_bits, saved_out)) {
      return false;
    }
    if (allow_unblock && sig_bit != 0ULL && !prev_explicitly_blocks_sig) {
      raw_sys::sys_unblock_signal(sig);
    }
    return true;
  };
  auto restore_prev_mask = [](bool masked, const uint64_t* saved_in) noexcept {
    if (!masked) return;
    (void)raw_sys::sys_sigprocmask64(SIG_SETMASK, saved_in, nullptr);
  };
  using SavedMask = uint64_t;
#else
  auto apply_prev_mask = [&](sigset_t* saved_out) noexcept -> bool {
    sigset_t mask = prev.sa_mask;
    const bool allow_unblock = ((prev.sa_flags & SA_NODEFER) != 0) ||
                               (sig == SIGILL && global_state().sigill_first_chance.load(
                                                     std::memory_order_acquire) != nullptr);
    const bool prev_blocks_sig = sigismember(&prev.sa_mask, sig) == 1;
    if (!allow_unblock) sigaddset(&mask, sig);
    if (sigprocmask(SIG_BLOCK, &mask, saved_out) != 0) return false;
    if (allow_unblock && !prev_blocks_sig) {
      raw_sys::sys_unblock_signal(sig);
    }
    return true;
  };
  auto restore_prev_mask = [](bool masked, const sigset_t* saved_in) noexcept {
    if (masked) (void)sigprocmask(SIG_SETMASK, saved_in, nullptr);
  };
  using SavedMask = sigset_t;
#endif

  const bool already_reset = reset_done != nullptr && reset_done->load(std::memory_order_acquire);
  if (!already_reset) {
    if (prev.sa_handler == SIG_IGN) {
      // Hardware synchronous faults ignore SIG_IGN and force default termination on Linux.
      if (info == nullptr || info->si_code <= 0) return;
    } else if ((prev.sa_flags & SA_SIGINFO) != 0) {
      if (prev.sa_sigaction != nullptr && prev.sa_handler != SIG_DFL) {
        const bool first_fire = (prev.sa_flags & SA_RESETHAND) == 0 || reset_done == nullptr ||
                                !reset_done->exchange(true, std::memory_order_acq_rel);
        if (first_fire) {
          siginfo_t* forward_info = info;
#if defined(__aarch64__) && defined(__linux__)
          siginfo_t untagged_info{};
          if (info != nullptr && (prev.sa_flags & SA_EXPOSE_TAGBITS) == 0 &&
              (sig == SIGSEGV || sig == SIGBUS)) {
            untagged_info = *info;
            const uintptr_t raw_addr = reinterpret_cast<uintptr_t>(info->si_addr);
            const uintptr_t clean_addr = (raw_addr & (uintptr_t{1} << 55U)) != 0U
                                             ? (raw_addr | (uintptr_t{0xff} << 56U))
                                             : (raw_addr & ~(uintptr_t{0xff} << 56U));
            untagged_info.si_addr = reinterpret_cast<void*>(clean_addr);
            forward_info = &untagged_info;
          }
#endif
          const uintptr_t switch_sp = prepare_non_altstack_chain_sp(prev, uctx);
          SavedMask saved_mask{};
          const bool masked = apply_prev_mask(&saved_mask);
#if defined(__linux__) && (defined(__aarch64__) || defined(__arm__) || defined(__x86_64__))
          if (switch_sp != 0U) {
            struct SigActionCallCtx {
              void (*fn)(int, siginfo_t*, void*);
              int sig;
              siginfo_t* info;
              void* uctx;
            } call_ctx{prev.sa_sigaction, sig, forward_info, uctx};
            invoke_on_switched_stack(
                switch_sp,
                [](void* raw) {
                  auto* c = static_cast<SigActionCallCtx*>(raw);
                  c->fn(c->sig, c->info, c->uctx);
                },
                &call_ctx);
          } else {
            prev.sa_sigaction(sig, forward_info, uctx);
          }
#else
          (void)switch_sp;
          prev.sa_sigaction(sig, forward_info, uctx);
#endif
          restore_prev_mask(masked, &saved_mask);
          return;
        }
      }
    } else if (prev.sa_handler != SIG_DFL && prev.sa_handler != nullptr) {
      const bool first_fire = (prev.sa_flags & SA_RESETHAND) == 0 || reset_done == nullptr ||
                              !reset_done->exchange(true, std::memory_order_acq_rel);
      if (first_fire) {
        const uintptr_t switch_sp = prepare_non_altstack_chain_sp(prev, uctx);
        SavedMask saved_mask{};
        const bool masked = apply_prev_mask(&saved_mask);
#if defined(__linux__) && (defined(__aarch64__) || defined(__arm__) || defined(__x86_64__))
        if (switch_sp != 0U) {
          struct SigHandlerCallCtx {
            void (*fn)(int);
            int sig;
          } call_ctx{prev.sa_handler, sig};
          invoke_on_switched_stack(
              switch_sp,
              [](void* raw) {
                auto* c = static_cast<SigHandlerCallCtx*>(raw);
                c->fn(c->sig);
              },
              &call_ctx);
        } else {
          prev.sa_handler(sig);
        }
#else
        (void)switch_sp;
        prev.sa_handler(sig);
#endif
        restore_prev_mask(masked, &saved_mask);
        return;
      }
    }
  }

  install_kernel_sig_dfl();
  raw_sys::sys_unblock_signal(sig);
  // Only return to re-execute on deterministic synchronous faults that immediately re-fault;
  // asynchronous or non-re-executing si_code > 0 signals must be re-raised explicitly.
  const bool deterministic_reexec = uctx != nullptr && info != nullptr && info->si_code > 0 &&
                                    info->si_code != 0x80 &&
                                    !(sig == SIGSEGV && info->si_code == 8 /* SEGV_MTEAERR */) &&
                                    !(sig == SIGBUS && info->si_code == 5 /* BUS_MCEERR_AO */);
  if (deterministic_reexec) {
    return;
  }
#if defined(__linux__) && (defined(__aarch64__) || defined(__arm__) || defined(__x86_64__))
  (void)raw_sys::raw_call6(__NR_tgkill, static_cast<uintptr_t>(raw_sys::sys_getpid()),
                           static_cast<uintptr_t>(raw_sys::sys_gettid()),
                           static_cast<uintptr_t>(sig));
#else
  (void)raise(sig);
#endif
}

[[nodiscard]] int probe_action_flags(const struct sigaction& previous, int extra = 0) noexcept {
  int flags = SA_SIGINFO | extra | (previous.sa_flags & SA_RESTART);
  // An ignored signal normally leaves a blocking syscall asleep. Keep the same
  // restart behavior for internal probes when the host has no handler to run.
  if (previous.sa_handler == SIG_IGN || previous.sa_handler == SIG_DFL) flags |= SA_RESTART;
#if defined(__linux__) && defined(__i386__)
  // IA-32 forwards directly on the signal frame chosen by the kernel.
  flags |= previous.sa_flags & SA_ONSTACK;
#else
  flags |= SA_ONSTACK;
#endif
#if defined(__aarch64__) && defined(__linux__)
  flags |= SA_EXPOSE_TAGBITS;
#endif
  return flags;
}

bool ensure_handlers_installed() noexcept {
  SigGuardGlobal& st = global_state();
  if (st.installed.load(std::memory_order_acquire)) return true;
  arena::LockGuard<arena::InternalMutex> lock(st.install_mutex);
  if (st.installed.load(std::memory_order_relaxed)) return true;
  if (st.install_state.load(std::memory_order_relaxed) == 3U) {
    struct sigaction cur_segv{};
    struct sigaction cur_bus{};
    const bool segv_is_ours = sigaction(SIGSEGV, nullptr, &cur_segv) == 0 &&
                              (cur_segv.sa_flags & SA_SIGINFO) != 0 &&
                              cur_segv.sa_sigaction == detail::probe_signal_handler;
    const bool bus_is_ours = sigaction(SIGBUS, nullptr, &cur_bus) == 0 &&
                             (cur_bus.sa_flags & SA_SIGINFO) != 0 &&
                             cur_bus.sa_sigaction == detail::probe_signal_handler;
    if (segv_is_ours && bus_is_ours && st.old_segv_valid.load(std::memory_order_acquire) &&
        st.old_bus_valid.load(std::memory_order_acquire)) {
      st.install_state.store(2U, std::memory_order_release);
      st.installed.store(true, std::memory_order_release);
      return true;
    }
    if (segv_is_ours && st.old_segv_valid.load(std::memory_order_acquire)) {
      restore_saved_sigaction(SIGSEGV, st.old_segv, st.old_segv_mask64);
    }
    if (bus_is_ours && st.old_bus_valid.load(std::memory_order_acquire)) {
      restore_saved_sigaction(SIGBUS, st.old_bus, st.old_bus_mask64);
    }
    st.install_state.store(0U, std::memory_order_release);
    st.installed.store(false, std::memory_order_release);
  }

  // Snapshot prior actions before entering install_state == 1 so a concurrent fork() mid-install
  // never observes zero-initialized SIG_DFL in old_segv / old_bus.
  if (exchange_sigaction(SIGSEGV, nullptr, st.old_segv, st.old_segv_mask64)) {
    st.old_segv_valid.store(true, std::memory_order_release);
  }
  if (exchange_sigaction(SIGBUS, nullptr, st.old_bus, st.old_bus_mask64)) {
    st.old_bus_valid.store(true, std::memory_order_release);
  }

  // Register through libc sigaction() rather than raw rt_sigaction so Android ART's
  // libsigchain keeps managed NullPointerException dispatch ordered ahead of us.
  struct sigaction sa{};
  sa.sa_sigaction = probe_signal_handler;
  sigemptyset(&sa.sa_mask);
  sa.sa_flags = probe_action_flags(st.old_segv);
  st.installer_tid.store(raw_sys::sys_gettid(), std::memory_order_relaxed);
  st.install_state.store(1U, std::memory_order_release);
  struct sigaction tmp_segv{};
  uint64_t segv_mask64 = 0U;
  if (!exchange_sigaction(SIGSEGV, &sa, tmp_segv, segv_mask64)) {
    st.install_state.store(0U, std::memory_order_release);
    st.installer_tid.store(0, std::memory_order_relaxed);
    return false;
  }
  st.old_segv = tmp_segv;
  st.old_segv_mask64 = segv_mask64;
  st.old_segv_valid.store(true, std::memory_order_release);
  struct sigaction tmp_bus{};
  uint64_t bus_mask64 = 0U;
  sa.sa_flags = probe_action_flags(st.old_bus);
  if (!exchange_sigaction(SIGBUS, &sa, tmp_bus, bus_mask64)) {
    restore_saved_sigaction(SIGSEGV, st.old_segv, st.old_segv_mask64);
    st.install_state.store(0U, std::memory_order_release);
    st.installer_tid.store(0, std::memory_order_relaxed);
    return false;
  }
  st.old_bus = tmp_bus;
  st.old_bus_mask64 = bus_mask64;
  st.old_bus_valid.store(true, std::memory_order_release);
  st.segv_reset_done.store(false, std::memory_order_relaxed);
  st.bus_reset_done.store(false, std::memory_order_relaxed);
  st.install_state.store(2U, std::memory_order_release);
  st.installer_tid.store(0, std::memory_order_relaxed);
  st.installed.store(true, std::memory_order_release);
  return true;
}

bool ensure_sigill_installed() noexcept {
  SigGuardGlobal& st = global_state();
  if (st.ill_installed.load(std::memory_order_acquire)) {
    struct sigaction cur_ill{};
    if (sigaction(SIGILL, nullptr, &cur_ill) == 0 && (cur_ill.sa_flags & SA_SIGINFO) != 0 &&
        cur_ill.sa_sigaction == probe_signal_handler) {
      return true;
    }
  }
  arena::LockGuard<arena::InternalMutex> lock(st.install_mutex);
  if (st.ill_install_state.load(std::memory_order_relaxed) == 3U) {
    struct sigaction cur_ill{};
    const bool ill_is_ours = sigaction(SIGILL, nullptr, &cur_ill) == 0 &&
                             (cur_ill.sa_flags & SA_SIGINFO) != 0 &&
                             cur_ill.sa_sigaction == detail::probe_signal_handler;
    if (ill_is_ours && st.old_ill_valid.load(std::memory_order_acquire)) {
      const uint32_t pending_idx = st.ill_pending_idx.load(std::memory_order_acquire) & 1U;
      st.old_ill_active_idx.store(pending_idx, std::memory_order_release);
      st.ill_install_state.store(2U, std::memory_order_release);
      st.ill_installed.store(true, std::memory_order_release);
      return true;
    }
    if (ill_is_ours) {
      if (st.initial_old_ill_valid.load(std::memory_order_acquire)) {
        restore_saved_sigaction(SIGILL, st.initial_old_ill, st.initial_old_ill_mask64);
      } else {
        struct sigaction dfl{};
        dfl.sa_handler = SIG_DFL;
        sigemptyset(&dfl.sa_mask);
        (void)sigaction(SIGILL, &dfl, nullptr);
      }
    }
    st.ill_install_state.store(0U, std::memory_order_release);
    st.ill_installed.store(false, std::memory_order_release);
  }
  if (st.ill_installed.load(std::memory_order_relaxed)) {
    struct sigaction cur_ill{};
    if (sigaction(SIGILL, nullptr, &cur_ill) == 0 && (cur_ill.sa_flags & SA_SIGINFO) != 0 &&
        cur_ill.sa_sigaction == probe_signal_handler) {
      return true;
    }
  }

  const uint32_t cur_idx = st.old_ill_active_idx.load(std::memory_order_acquire) & 1U;
  const uint32_t next_idx = cur_idx ^ 1U;
  const bool first_install = !st.ill_installed.load(std::memory_order_relaxed);
  struct sigaction prior_ill{};
  uint64_t prior_ill_mask64 = 0ULL;
  const bool have_prior =
      exchange_sigaction(SIGILL, nullptr, prior_ill, prior_ill_mask64) &&
      ((prior_ill.sa_flags & SA_SIGINFO) == 0 || prior_ill.sa_sigaction != probe_signal_handler);
  if (have_prior) {
    st.old_ill_slots[next_idx] = prior_ill;
    st.old_ill_mask64_slots[next_idx] = prior_ill_mask64;
    if (first_install && !st.initial_old_ill_valid.load(std::memory_order_relaxed)) {
      st.initial_old_ill = prior_ill;
      st.initial_old_ill_mask64 = prior_ill_mask64;
      st.initial_old_ill_valid.store(true, std::memory_order_release);
    }
  } else {
    st.old_ill_slots[next_idx] = st.old_ill_slots[cur_idx];
    st.old_ill_mask64_slots[next_idx] = st.old_ill_mask64_slots[cur_idx];
  }
  struct sigaction sa{};
  sa.sa_sigaction = probe_signal_handler;
  sigemptyset(&sa.sa_mask);
  sa.sa_flags = probe_action_flags(st.old_ill_slots[next_idx], SA_NODEFER);
  st.ill_pending_idx.store(next_idx, std::memory_order_release);
  st.ill_installer_tid.store(raw_sys::sys_gettid(), std::memory_order_relaxed);
  st.ill_install_state.store(1U, std::memory_order_release);
  struct sigaction tmp_ill{};
  uint64_t replaced_mask64 = 0U;
  if (!exchange_sigaction(SIGILL, &sa, tmp_ill, replaced_mask64)) {
    st.ill_install_state.store(first_install ? 0U : 2U, std::memory_order_release);
    st.ill_installer_tid.store(0, std::memory_order_relaxed);
    return false;
  }
  if ((tmp_ill.sa_flags & SA_SIGINFO) == 0 || tmp_ill.sa_sigaction != probe_signal_handler) {
    st.old_ill_slots[next_idx] = tmp_ill;
    st.old_ill_mask64_slots[next_idx] = replaced_mask64;
    if (first_install && !st.initial_old_ill_valid.load(std::memory_order_relaxed)) {
      st.initial_old_ill = tmp_ill;
      st.initial_old_ill_mask64 = st.old_ill_mask64_slots[next_idx];
      st.initial_old_ill_valid.store(true, std::memory_order_release);
    }
    st.old_ill_valid.store(true, std::memory_order_release);
  }
  st.old_ill_active_idx.store(next_idx, std::memory_order_release);
  st.ill_reset_done.store(false, std::memory_order_relaxed);
  st.ill_install_state.store(2U, std::memory_order_release);
  st.ill_installer_tid.store(0, std::memory_order_relaxed);
  st.ill_installed.store(true, std::memory_order_release);
  return true;
}

void clear_probe_no_plt(ThreadProbeSlot& slot) noexcept {
  for (uint32_t k = 0U; k != kMaxNestDepth; ++k) {
    slot.armed[k].store(0U, std::memory_order_relaxed);
    slot.no_plt[k].active.store(0U, std::memory_order_relaxed);
  }
}

[[nodiscard]] __attribute__((noinline)) ThreadProbeSlot* acquire_probe_slot(
    bool* nested_out, bool need_sigill = false) noexcept {
  *nested_out = false;
  if (!ensure_handlers_installed()) return nullptr;
  if (need_sigill && !ensure_sigill_installed()) return nullptr;
  const pid_t self = raw_sys::sys_gettid();
  if (self <= 0) return nullptr;
  const pid_t raw_pid = raw_sys::sys_getpid();
  const uint32_t cur_pid = raw_pid > 0 ? static_cast<uint32_t>(raw_pid) : 1U;
  const uintptr_t cur_tp = probe_hw_tp();
  SigGuardGlobal& st = global_state();
  const size_t base = (static_cast<size_t>(self) * 2654435761U) & (kMaxProbeSlots - 1U);
  for (size_t step = 0; step != kMaxProbeSlots; ++step) {
    ThreadProbeSlot& slot = st.slots[(base + step) & (kMaxProbeSlots - 1U)];
    const uint64_t cur_st = slot.owner_state.load(std::memory_order_acquire);
    if (unpack_probe_tid(cur_st) == self && slot.pid.load(std::memory_order_acquire) == cur_pid) {
      const uintptr_t slot_tp = slot.tp.load(std::memory_order_acquire);
      if (cur_tp != 0U && slot_tp != 0U && slot_tp != cur_tp) {
        uint64_t expected = cur_st;
        const uint32_t next_gen = unpack_probe_gen(cur_st) + 1U;
        if (slot.owner_state.compare_exchange_strong(
                expected, pack_probe_owner(next_gen, kReclaimingProbeLow),
                std::memory_order_acq_rel, std::memory_order_relaxed)) {
          slot.depth.store(0U, std::memory_order_release);
          clear_probe_no_plt(slot);
          slot.pid.store(cur_pid, std::memory_order_release);
          slot.tp.store(cur_tp, std::memory_order_release);
          slot.owner_state.store(pack_probe_owner(next_gen, static_cast<uint32_t>(self)),
                                 std::memory_order_release);
          return &slot;
        }
        continue;
      }
      if (slot.depth.load(std::memory_order_relaxed) >= kMaxNestDepth) return nullptr;
      *nested_out = true;
      return &slot;
    }
  }
  for (size_t step = 0; step != kMaxProbeSlots; ++step) {
    ThreadProbeSlot& slot = st.slots[(base + step) & (kMaxProbeSlots - 1U)];
    uint64_t cur_st = slot.owner_state.load(std::memory_order_acquire);
    if (unpack_probe_tid(cur_st) != 0) continue;
    const uint32_t next_gen = unpack_probe_gen(cur_st) + 1U;
    if (slot.owner_state.compare_exchange_strong(
            cur_st, pack_probe_owner(next_gen, kReclaimingProbeLow), std::memory_order_acq_rel,
            std::memory_order_relaxed)) {
      slot.depth.store(0U, std::memory_order_relaxed);
      clear_probe_no_plt(slot);
      slot.pid.store(cur_pid, std::memory_order_relaxed);
      slot.tp.store(cur_tp, std::memory_order_relaxed);
      st.active_probes.fetch_add(1U, std::memory_order_acq_rel);
      slot.owner_state.store(pack_probe_owner(next_gen, static_cast<uint32_t>(self)),
                             std::memory_order_release);
      return &slot;
    }
  }
  for (size_t step = 0; step != kMaxProbeSlots; ++step) {
    ThreadProbeSlot& slot = st.slots[(base + step) & (kMaxProbeSlots - 1U)];
    uint64_t cur_st = slot.owner_state.load(std::memory_order_acquire);
    const pid_t owner = unpack_probe_tid(cur_st);
    if (owner <= 0) continue;
    const uint32_t owner_pid = slot.pid.load(std::memory_order_acquire);
    const bool stale = (owner_pid != cur_pid) || (owner != self && probe_tid_is_dead(owner));
    if (!stale) continue;
    const uint32_t next_gen = unpack_probe_gen(cur_st) + 1U;
    if (slot.owner_state.compare_exchange_strong(
            cur_st, pack_probe_owner(next_gen, kReclaimingProbeLow), std::memory_order_acq_rel,
            std::memory_order_relaxed)) {
      slot.depth.store(0U, std::memory_order_release);
      clear_probe_no_plt(slot);
      slot.pid.store(cur_pid, std::memory_order_release);
      slot.tp.store(cur_tp, std::memory_order_release);
      slot.owner_state.store(pack_probe_owner(next_gen, static_cast<uint32_t>(self)),
                             std::memory_order_release);
      return &slot;
    }
  }
  return nullptr;
}

void release_probe_slot(ThreadProbeSlot* slot) noexcept {
  if (slot == nullptr) return;
  const pid_t self = raw_sys::sys_gettid();
  if (self <= 0) return;
  uint64_t cur_st = slot->owner_state.load(std::memory_order_acquire);
  if (unpack_probe_tid(cur_st) != self) return;
  const uint32_t next_gen = unpack_probe_gen(cur_st) + 1U;
  if (slot->owner_state.compare_exchange_strong(
          cur_st, pack_probe_owner(next_gen, kReclaimingProbeLow), std::memory_order_acq_rel,
          std::memory_order_relaxed)) {
    slot->depth.store(0U, std::memory_order_release);
    clear_probe_no_plt(*slot);
    slot->tp.store(0U, std::memory_order_release);
    slot->pid.store(0U, std::memory_order_release);
    slot->owner_state.store(pack_probe_owner(next_gen, 0U), std::memory_order_release);
    global_state().active_probes.fetch_sub(1U, std::memory_order_acq_rel);
  }
}

struct NoPltCallArgs {
  NoPltResumeState* state;
  std::atomic<uint32_t>* depth_ptr;
  NoPltBodyFn body;
  void* arg;
  uint32_t idx;
};

#if defined(__linux__) && defined(__aarch64__)
static_assert(offsetof(NoPltResumeState, resume_pc) == 0U, "resume_pc offset");
static_assert(offsetof(NoPltResumeState, resume_sp) == 8U, "resume_sp offset");
static_assert(offsetof(NoPltResumeState, active) == 16U, "active offset");
static_assert(offsetof(NoPltCallArgs, state) == 0U, "state offset");
static_assert(offsetof(NoPltCallArgs, depth_ptr) == 8U, "depth_ptr offset");
static_assert(offsetof(NoPltCallArgs, body) == 16U, "body offset");
static_assert(offsetof(NoPltCallArgs, arg) == 24U, "arg offset");
static_assert(offsetof(NoPltCallArgs, idx) == 32U, "idx offset");

[[nodiscard]] YUKIIHOOK_NO_SANITIZE_MEMTAG __attribute__((noinline, no_stack_protector)) int
invoke_no_plt_guarded(NoPltCallArgs* call_args) noexcept {
  register uintptr_t x0_io asm("x0") = reinterpret_cast<uintptr_t>(call_args);
  asm volatile(
      "sub sp, sp, #192\n\t"
      "stp x19, x20, [sp, #0]\n\t"
      "stp x21, x22, [sp, #16]\n\t"
      "stp x23, x24, [sp, #32]\n\t"
      "stp x25, x26, [sp, #48]\n\t"
      "stp x27, x28, [sp, #64]\n\t"
      "stp x29, x30, [sp, #80]\n\t"
      "stp d8, d9, [sp, #96]\n\t"
      "stp d10, d11, [sp, #112]\n\t"
      "stp d12, d13, [sp, #128]\n\t"
      "stp d14, d15, [sp, #144]\n\t"
      "ldr x19, [x0, #0]\n\t"
      "ldr x20, [x0, #8]\n\t"
      "ldr x22, [x0, #16]\n\t"
      "ldr x23, [x0, #24]\n\t"
      "ldr w21, [x0, #32]\n\t"
      "mov x16, #1\n\t"
      ".inst 0xd503251f\n\t"
      "mov x17, xzr\n\t"
      "cbnz x16, 0f\n\t"
      ".inst 0xd53b2531\n\t"
      "0:\n\t"
      "stp x17, x18, [sp, #160]\n\t"
      "adr x16, 1f\n\t"
      "mov x17, sp\n\t"
      "str x16, [x19, #0]\n\t"
      "str x17, [x19, #8]\n\t"
      "mov w16, #1\n\t"
      "add x17, x19, #16\n\t"
      "stlr w16, [x17]\n\t"
      "add w16, w21, #1\n\t"
      "stlr w16, [x20]\n\t"
      "mov x0, x23\n\t"
      "blr x22\n\t"
      "add x17, x19, #16\n\t"
      "stlr wzr, [x17]\n\t"
      "mov x0, #0\n\t"
      "b 2f\n\t"
      "1:\n\t"
      "ldr x16, [sp, #160]\n\t"
      "cbz x16, 3f\n\t"
      "4:\n\t"
      ".inst 0xd53b2531\n\t"
      "cmp x17, x16\n\t"
      "b.hs 3f\n\t"
      ".inst 0xd52b773f\n\t"
      "b 4b\n\t"
      "3:\n\t"
      "mov x0, #1\n\t"
      "2:\n\t"
      "ldr x18, [sp, #168]\n\t"
      "ldp d14, d15, [sp, #144]\n\t"
      "ldp d12, d13, [sp, #128]\n\t"
      "ldp d10, d11, [sp, #112]\n\t"
      "ldp d8, d9, [sp, #96]\n\t"
      "ldp x29, x30, [sp, #80]\n\t"
      "ldp x27, x28, [sp, #64]\n\t"
      "ldp x25, x26, [sp, #48]\n\t"
      "ldp x23, x24, [sp, #32]\n\t"
      "ldp x21, x22, [sp, #16]\n\t"
      "ldp x19, x20, [sp, #0]\n\t"
      "add sp, sp, #192\n\t"
      : "+r"(x0_io)
      :
      : "x1", "x2", "x3", "x4", "x5", "x6", "x7", "x8", "x9", "x10", "x11", "x12", "x13", "x14",
        "x15", "x16", "x17", "v0", "v1", "v2", "v3", "v4", "v5", "v6", "v7", "v16", "v17", "v18",
        "v19", "v20", "v21", "v22", "v23", "v24", "v25", "v26", "v27", "v28", "v29", "v30", "v31",
        "cc", "memory");
  return static_cast<int>(x0_io);
}
#elif defined(__linux__) && defined(__arm__)
static_assert(offsetof(NoPltResumeState, resume_pc) == 0U, "resume_pc offset");
static_assert(offsetof(NoPltResumeState, resume_sp) == 4U, "resume_sp offset");
static_assert(offsetof(NoPltResumeState, active) == 8U, "active offset");
static_assert(offsetof(NoPltCallArgs, state) == 0U, "state offset");
static_assert(offsetof(NoPltCallArgs, depth_ptr) == 4U, "depth_ptr offset");
static_assert(offsetof(NoPltCallArgs, body) == 8U, "body offset");
static_assert(offsetof(NoPltCallArgs, arg) == 12U, "arg offset");
static_assert(offsetof(NoPltCallArgs, idx) == 16U, "idx offset");

#if defined(__GNUC__) && !defined(__clang__)
#pragma GCC push_options
#pragma GCC target("arm")
[[nodiscard]] __attribute__((noinline, no_stack_protector))
#else
[[nodiscard]] __attribute__((target("arm"), noinline, no_stack_protector))
#endif
int invoke_no_plt_guarded(NoPltCallArgs* call_args) noexcept {
  register uintptr_t r0_io asm("r0") = reinterpret_cast<uintptr_t>(call_args);
  asm volatile(
      "push {r4-r11, lr}\n\t"
      "sub sp, sp, #4\n\t"
#if defined(__VFP_FP__) && !defined(__SOFTFP__)
      "vpush {d8-d15}\n\t"
#endif
      "mov r4, r0\n\t"
      "ldr r5, [r4, #0]\n\t"
      "ldr r6, [r4, #4]\n\t"
      "ldr r8, [r4, #8]\n\t"
      "ldr r0, [r4, #12]\n\t"
      "ldr r7, [r4, #16]\n\t"
      "adr r9, 1f\n\t"
      "str r9, [r5, #0]\n\t"
      "str sp, [r5, #4]\n\t"
      "mov r9, #1\n\t"
      "dmb ish\n\t"
      "str r9, [r5, #8]\n\t"
      "add r9, r7, #1\n\t"
      "dmb ish\n\t"
      "str r9, [r6]\n\t"
      "blx r8\n\t"
      "mov r9, #0\n\t"
      "dmb ish\n\t"
      "str r9, [r5, #8]\n\t"
      "mov r0, #0\n\t"
      "b 2f\n\t"
      "1:\n\t"
      "mov r0, #1\n\t"
      "2:\n\t"
#if defined(__VFP_FP__) && !defined(__SOFTFP__)
      "vpop {d8-d15}\n\t"
#endif
      "add sp, sp, #4\n\t"
      "pop {r4-r11, lr}\n\t"
      : "+r"(r0_io)
      :
      : "r1", "r2", "r3", "r12",
#if defined(__VFP_FP__) && !defined(__SOFTFP__)
        "d0", "d1", "d2", "d3", "d4", "d5", "d6", "d7",
#if defined(__ARM_NEON)
        "d16", "d17", "d18", "d19", "d20", "d21", "d22", "d23", "d24", "d25", "d26", "d27", "d28",
        "d29", "d30", "d31",
#endif
#endif
        "cc", "memory");
  return static_cast<int>(r0_io);
}
#if defined(__GNUC__) && !defined(__clang__)
#pragma GCC pop_options
#endif
#elif defined(__x86_64__) && YUKIIHOOK_SIG_GUARD_CONTEXT_RESUME
static_assert(offsetof(NoPltResumeState, resume_pc) == 0U, "resume_pc offset");
static_assert(offsetof(NoPltResumeState, resume_sp) == 8U, "resume_sp offset");
static_assert(offsetof(NoPltResumeState, active) == 16U, "active offset");
static_assert(offsetof(NoPltCallArgs, state) == 0U, "state offset");
static_assert(offsetof(NoPltCallArgs, depth_ptr) == 8U, "depth_ptr offset");
static_assert(offsetof(NoPltCallArgs, body) == 16U, "body offset");
static_assert(offsetof(NoPltCallArgs, arg) == 24U, "arg offset");
static_assert(offsetof(NoPltCallArgs, idx) == 32U, "idx offset");

[[nodiscard]] YUKIIHOOK_NO_SANITIZE_MEMTAG __attribute__((noinline, no_stack_protector)) int
invoke_no_plt_guarded(NoPltCallArgs* call_args) noexcept {
  return yukiihook_invoke_no_plt_guarded_x64(call_args);
}
#elif defined(__i386__) && YUKIIHOOK_SIG_GUARD_CONTEXT_RESUME
static_assert(offsetof(NoPltResumeState, resume_pc) == 0U, "resume_pc offset");
static_assert(offsetof(NoPltResumeState, resume_sp) == 4U, "resume_sp offset");
static_assert(offsetof(NoPltResumeState, active) == 8U, "active offset");
static_assert(offsetof(NoPltCallArgs, state) == 0U, "state offset");
static_assert(offsetof(NoPltCallArgs, depth_ptr) == 4U, "depth_ptr offset");
static_assert(offsetof(NoPltCallArgs, body) == 8U, "body offset");
static_assert(offsetof(NoPltCallArgs, arg) == 12U, "arg offset");
static_assert(offsetof(NoPltCallArgs, idx) == 16U, "idx offset");

[[nodiscard]] YUKIIHOOK_NO_SANITIZE_MEMTAG __attribute__((noinline, no_stack_protector)) int
invoke_no_plt_guarded(NoPltCallArgs* call_args) noexcept {
  return yukiihook_invoke_no_plt_guarded_i386(call_args);
}
#endif

struct ScopedFaultUnblock {
#if defined(__linux__) && defined(SYS_rt_sigprocmask)
  uint64_t prev_mask = 0ULL;
  bool unblocked = false;
  explicit ScopedFaultUnblock(bool allow_sigill) noexcept {
    uint64_t want = (uint64_t{1} << (SIGSEGV - 1)) | (uint64_t{1} << (SIGBUS - 1));
    if (allow_sigill) want |= (uint64_t{1} << (SIGILL - 1));
    if (raw_sys::sys_sigprocmask64(SIG_BLOCK, nullptr, &prev_mask) && (prev_mask & want) != 0ULL) {
      unblocked = raw_sys::sys_sigprocmask64(SIG_UNBLOCK, &want, nullptr);
    }
  }
  void restore() noexcept {
    if (unblocked) {
      unblocked = false;
      (void)raw_sys::sys_sigprocmask64(SIG_SETMASK, &prev_mask, nullptr);
    }
  }
  ~ScopedFaultUnblock() noexcept { restore(); }
#else
  explicit ScopedFaultUnblock(bool) noexcept {}
  void restore() noexcept {}
#endif
};

[[nodiscard]] bool same_sigaction_target(const struct sigaction& a,
                                         const struct sigaction& b) noexcept {
  const bool a_info = (a.sa_flags & SA_SIGINFO) != 0;
  const bool b_info = (b.sa_flags & SA_SIGINFO) != 0;
  if (a_info != b_info) return false;
  return a_info ? (a.sa_sigaction == b.sa_sigaction) : (a.sa_handler == b.sa_handler);
}

}  // namespace
#endif  // YUKIIHOOK_ENABLE_SIG_GUARD

SigGuardGlobal& global_state() noexcept {
  static SigGuardGlobal instance;
  return instance;
}

#if YUKIIHOOK_ENABLE_SIG_GUARD
bool enter_sigill_chain(SigGuardGlobal& st, pid_t self, uintptr_t cur_sp,
                        volatile uint64_t* sentinel_slot, uint64_t gen, bool cur_on_altstack,
                        size_t* slot_out) noexcept {
  *slot_out = kMaxSigillChainTids;
  if (self <= 0) return true;
  cur_sp = strip_tbi_addr(cur_sp);
  const pid_t raw_pid = raw_sys::sys_getpid();
  const uint32_t cur_pid = raw_pid > 0 ? static_cast<uint32_t>(raw_pid) : 1U;
  const uintptr_t cur_tp = probe_hw_tp();
  const uintptr_t sentinel_addr = strip_tbi_addr(reinterpret_cast<uintptr_t>(sentinel_slot));
  const size_t base = (static_cast<size_t>(self) * 2654435761U) & (kMaxSigillChainTids - 1U);
  constexpr pid_t kClaimingIllChainTid = -1;
  for (size_t i = 0U; i != kMaxSigillChainTids; ++i) {
    const size_t idx = (base + i) & (kMaxSigillChainTids - 1U);
    if (st.ill_chain_tids[idx].load(std::memory_order_acquire) == self) {
      const uint32_t prev_pid = st.ill_chain_pids[idx].load(std::memory_order_acquire);
      const uintptr_t prev_tp = st.ill_chain_tps[idx].load(std::memory_order_acquire);
      const uintptr_t prev_sp = st.ill_chain_sp[idx].load(std::memory_order_acquire);
      const uintptr_t prev_sptr = st.ill_chain_sentinel_ptr[idx].load(std::memory_order_acquire);
      const uint64_t prev_gen = st.ill_chain_gen[idx].load(std::memory_order_acquire);
      const bool prev_alt = st.ill_chain_on_altstack[idx].load(std::memory_order_acquire) != 0U;
      const bool owner_changed =
          prev_pid != cur_pid || (cur_tp != 0U && prev_tp != 0U && prev_tp != cur_tp);
      const bool frame_unwound = prev_sp != 0U && cur_sp != 0U && cur_sp >= prev_sp;
      bool stale = owner_changed || frame_unwound || (prev_alt && !cur_on_altstack);
      if (!stale && prev_sptr != 0U && cur_sp != 0U) {
        if (prev_sptr <= cur_sp) {
          stale = true;
        } else if ((prev_sptr - cur_sp) < (uintptr_t{16U} << 20U) && (prev_sptr & 7U) == 0U) {
          uint64_t prev_sent[2]{};
          if (!safe_read_u64_pair_no_plt(prev_sptr, prev_sent) ||
              prev_sent[0] != kSigillChainSentinelMagic || prev_sent[1] != prev_gen) {
            stale = true;
          }
        }
      }
      if (stale) {
        st.ill_chain_pids[idx].store(cur_pid, std::memory_order_release);
        st.ill_chain_tps[idx].store(cur_tp, std::memory_order_release);
        st.ill_chain_sp[idx].store(cur_sp, std::memory_order_release);
        st.ill_chain_sentinel_ptr[idx].store(sentinel_addr, std::memory_order_release);
        st.ill_chain_gen[idx].store(gen, std::memory_order_release);
        st.ill_chain_on_altstack[idx].store(cur_on_altstack ? 1U : 0U, std::memory_order_release);
        *slot_out = idx;
        return true;
      }
      return false;
    }
  }
  for (size_t i = 0U; i != kMaxSigillChainTids; ++i) {
    const size_t idx = (base + i) & (kMaxSigillChainTids - 1U);
    pid_t expected = 0;
    if (st.ill_chain_tids[idx].compare_exchange_strong(
            expected, kClaimingIllChainTid, std::memory_order_acq_rel, std::memory_order_relaxed)) {
      st.ill_chain_pids[idx].store(cur_pid, std::memory_order_relaxed);
      st.ill_chain_tps[idx].store(cur_tp, std::memory_order_relaxed);
      st.ill_chain_sp[idx].store(cur_sp, std::memory_order_relaxed);
      st.ill_chain_sentinel_ptr[idx].store(sentinel_addr, std::memory_order_relaxed);
      st.ill_chain_gen[idx].store(gen, std::memory_order_relaxed);
      st.ill_chain_on_altstack[idx].store(cur_on_altstack ? 1U : 0U, std::memory_order_relaxed);
      st.ill_chain_tids[idx].store(self, std::memory_order_release);
      *slot_out = idx;
      return true;
    }
    if (expected == self) return false;
  }
  for (size_t i = 0U; i != kMaxSigillChainTids; ++i) {
    const size_t idx = (base + i) & (kMaxSigillChainTids - 1U);
    pid_t owner = st.ill_chain_tids[idx].load(std::memory_order_acquire);
    if (owner <= 0 || owner == self) continue;
    const uint32_t owner_pid = st.ill_chain_pids[idx].load(std::memory_order_acquire);
    if (owner_pid != cur_pid || probe_tid_is_dead(owner)) {
      if (st.ill_chain_tids[idx].compare_exchange_strong(
              owner, kClaimingIllChainTid, std::memory_order_acq_rel, std::memory_order_relaxed)) {
        st.ill_chain_pids[idx].store(cur_pid, std::memory_order_relaxed);
        st.ill_chain_tps[idx].store(cur_tp, std::memory_order_relaxed);
        st.ill_chain_sp[idx].store(cur_sp, std::memory_order_relaxed);
        st.ill_chain_sentinel_ptr[idx].store(sentinel_addr, std::memory_order_relaxed);
        st.ill_chain_gen[idx].store(gen, std::memory_order_relaxed);
        st.ill_chain_on_altstack[idx].store(cur_on_altstack ? 1U : 0U, std::memory_order_relaxed);
        st.ill_chain_tids[idx].store(self, std::memory_order_release);
        *slot_out = idx;
        return true;
      }
    }
  }
  return true;
}

void leave_sigill_chain(SigGuardGlobal& st, size_t idx, pid_t self) noexcept {
  if (idx < kMaxSigillChainTids) {
    constexpr pid_t kClaimingIllChainTid = -1;
    pid_t expected = self;
    if (st.ill_chain_tids[idx].compare_exchange_strong(
            expected, kClaimingIllChainTid, std::memory_order_acq_rel, std::memory_order_relaxed)) {
      st.ill_chain_pids[idx].store(0U, std::memory_order_relaxed);
      st.ill_chain_tps[idx].store(0U, std::memory_order_relaxed);
      st.ill_chain_sp[idx].store(0U, std::memory_order_relaxed);
      st.ill_chain_sentinel_ptr[idx].store(0U, std::memory_order_relaxed);
      st.ill_chain_gen[idx].store(0ULL, std::memory_order_relaxed);
      st.ill_chain_on_altstack[idx].store(0U, std::memory_order_relaxed);
      st.ill_chain_tids[idx].store(0, std::memory_order_release);
    }
  }
}

void probe_signal_handler(int sig, siginfo_t* info, void* uctx) {
  SigGuardGlobal& st = global_state();
  if (sig == SIGILL) {
    const SigillFirstChanceFn trap_fn = st.sigill_first_chance.load(std::memory_order_acquire);
    if (trap_fn != nullptr && trap_fn(sig, info, uctx)) {
      return;
    }
  }
  if (st.active_probes.load(std::memory_order_acquire) != 0U) {
    const pid_t self = raw_sys::sys_gettid();
    const pid_t raw_pid = raw_sys::sys_getpid();
    const uint32_t cur_pid = raw_pid > 0 ? static_cast<uint32_t>(raw_pid) : 1U;
    const uintptr_t cur_tp = probe_hw_tp();
    if (self > 0) {
      const size_t base = (static_cast<size_t>(self) * 2654435761U) & (kMaxProbeSlots - 1U);
      for (size_t step = 0; step != kMaxProbeSlots; ++step) {
        ThreadProbeSlot& slot = st.slots[(base + step) & (kMaxProbeSlots - 1U)];
        if (unpack_probe_tid(slot.owner_state.load(std::memory_order_acquire)) != self) continue;
        if (slot.pid.load(std::memory_order_acquire) != cur_pid) continue;
        const uintptr_t slot_tp = slot.tp.load(std::memory_order_acquire);
        if (cur_tp != 0U && slot_tp != 0U && slot_tp != cur_tp) continue;
        const uint32_t cur_depth = slot.depth.load(std::memory_order_acquire);
        if (cur_depth != 0U && cur_depth <= kMaxNestDepth) {
          uint32_t found = kMaxNestDepth;
          for (uint32_t k = cur_depth; k != 0U; --k) {
            const uint32_t cand = k - 1U;
            const bool cand_active = slot.armed[cand].load(std::memory_order_acquire) != 0U ||
                                     slot.no_plt[cand].active.load(std::memory_order_acquire) != 0U;
            if (!cand_active) continue;
            if (sig == SIGILL && slot.catch_sigill[cand] == 0U) continue;
            found = cand;
            break;
          }
          if (found < kMaxNestDepth) {
            const uint32_t idx = found;
            slot.fault_sig[idx] = sig;
            slot.fault_addr[idx] =
                info != nullptr ? reinterpret_cast<uintptr_t>(info->si_addr) : 0U;
#if YUKIIHOOK_SIG_GUARD_CONTEXT_RESUME
            if (uctx != nullptr &&
                slot.no_plt[idx].active.exchange(0U, std::memory_order_acq_rel) != 0U) {
              const uintptr_t resume_pc = slot.no_plt[idx].resume_pc;
              const uintptr_t resume_sp = slot.no_plt[idx].resume_sp;
              if (resume_pc != 0U && resume_sp != 0U) {
                for (uint32_t j = idx + 1U; j < cur_depth; ++j) {
                  slot.armed[j].store(0U, std::memory_order_release);
                  slot.no_plt[j].active.store(0U, std::memory_order_release);
                  slot.catch_sigill[j] = 0U;
                }
                slot.depth.store(idx + 1U, std::memory_order_release);
                auto* uc = static_cast<ucontext_t*>(uctx);
#if defined(__aarch64__)
                clear_unwound_mte_stack_tags(static_cast<uintptr_t>(uc->uc_mcontext.sp), resume_sp);
                uc->uc_mcontext.pc = static_cast<uint64_t>(resume_pc);
                uc->uc_mcontext.sp = static_cast<uint64_t>(resume_sp);
                uc->uc_mcontext.pstate &= ~uint64_t{0x00000c00U};
#elif defined(__arm__)
                uc->uc_mcontext.arm_pc = static_cast<unsigned long>(resume_pc & ~uintptr_t{1});
                uc->uc_mcontext.arm_sp = static_cast<unsigned long>(resume_sp);
                uc->uc_mcontext.arm_cpsr &= ~(1UL << 5U);
                uc->uc_mcontext.arm_cpsr &= ~0x0600fc00UL;
#elif defined(__x86_64__)
                uc->uc_mcontext.gregs[REG_RIP] = static_cast<greg_t>(resume_pc);
                uc->uc_mcontext.gregs[REG_RSP] = static_cast<greg_t>(resume_sp);
#elif defined(__i386__)
                uc->uc_mcontext.gregs[REG_EIP] = static_cast<greg_t>(resume_pc);
                uc->uc_mcontext.gregs[REG_ESP] = static_cast<greg_t>(resume_sp);
#endif
                return;
              }
            }
#else
            auto* env = slot.env_stack[idx].load(std::memory_order_relaxed);
            slot.armed[idx].store(0U, std::memory_order_release);
            for (uint32_t j = idx + 1U; j < cur_depth; ++j) {
              slot.armed[j].store(0U, std::memory_order_release);
              slot.no_plt[j].active.store(0U, std::memory_order_release);
              slot.catch_sigill[j] = 0U;
              slot.env_stack[j].store(nullptr, std::memory_order_relaxed);
            }
            slot.depth.store(idx, std::memory_order_release);
            raw_sys::sys_unblock_signal(sig);
            siglongjmp(*env, 1);
#endif
          }
        }
        break;
      }
    }
  }
  if (sig == SIGILL) {
    const pid_t self = raw_sys::sys_gettid();
    if (st.ill_install_state.load(std::memory_order_acquire) == 1U &&
        self != st.ill_installer_tid.load(std::memory_order_relaxed)) {
      while (st.ill_install_state.load(std::memory_order_acquire) == 1U) {
        raw_sys::sys_sched_yield();
      }
    }
    const uintptr_t cur_sp = reinterpret_cast<uintptr_t>(__builtin_frame_address(0));
    stack_t alt{};
    const bool cur_on_altstack =
        raw_sys::sys_sigaltstack(nullptr, &alt) == 0 && (alt.ss_flags & SS_ONSTACK) != 0;
    const uint64_t chain_gen =
        st.ill_chain_next_gen.fetch_add(1ULL, std::memory_order_relaxed) + 1ULL;
    volatile uint64_t chain_sentinel[2] = {kSigillChainSentinelMagic, chain_gen};
    size_t chain_slot = kMaxSigillChainTids;
    if (!enter_sigill_chain(st, self, cur_sp, chain_sentinel, chain_gen, cur_on_altstack,
                            &chain_slot)) {
      chain_sentinel[0] = 0ULL;
      struct sigaction dfl{};
      dfl.sa_handler = SIG_DFL;
      const bool have_init = st.initial_old_ill_valid.load(std::memory_order_acquire);
      const struct sigaction* base_prev = have_init ? &st.initial_old_ill : &dfl;
      const uint64_t base_mask64 = have_init ? st.initial_old_ill_mask64 : 0ULL;
      chain_signal(sig, info, uctx, base_prev, base_mask64, &st.ill_reset_done);
      return;
    }
    const uint32_t active_idx = st.old_ill_active_idx.load(std::memory_order_acquire) & 1U;
    chain_signal(sig, info, uctx, &st.old_ill_slots[active_idx],
                 st.old_ill_mask64_slots[active_idx], &st.ill_reset_done);
    chain_sentinel[0] = 0ULL;
    leave_sigill_chain(st, chain_slot, self);
    return;
  }
  if (st.install_state.load(std::memory_order_acquire) == 1U &&
      raw_sys::sys_gettid() != st.installer_tid.load(std::memory_order_relaxed)) {
    while (st.install_state.load(std::memory_order_acquire) == 1U) {
      raw_sys::sys_sched_yield();
    }
  }
  const struct sigaction* prev_slot =
      (sig == SIGSEGV) ? &st.old_segv : (sig == SIGBUS ? &st.old_bus : nullptr);
  const uint64_t prev_mask64 =
      (sig == SIGSEGV) ? st.old_segv_mask64 : (sig == SIGBUS ? st.old_bus_mask64 : 0ULL);
  std::atomic<bool>* reset_flag =
      (sig == SIGSEGV) ? &st.segv_reset_done : (sig == SIGBUS ? &st.bus_reset_done : nullptr);
  if (prev_slot != nullptr) {
    chain_signal(sig, info, uctx, prev_slot, prev_mask64, reset_flag);
  }
}

__attribute__((noinline)) bool guarded_run_erased(NoPltBodyFn body_fn, void* body_arg,
                                                  uintptr_t* fault_addr_out,
                                                  bool allow_sigill) noexcept {
  if (fault_addr_out != nullptr) *fault_addr_out = 0U;
  bool raw_nested = false;
  ThreadProbeSlot* volatile slot = acquire_probe_slot(&raw_nested, allow_sigill);
  const volatile bool nested = raw_nested;
  if (slot == nullptr) {
    return false;
  }

  const volatile uint32_t idx = slot->depth.load(std::memory_order_relaxed);
  if (idx >= kMaxNestDepth) {
    if (!nested) release_probe_slot(slot);
    return false;
  }
  slot->fault_sig[idx] = 0;
  slot->fault_addr[idx] = 0U;
  slot->catch_sigill[idx] = 0U;
  slot->armed[idx].store(0U, std::memory_order_release);
  slot->no_plt[idx].active.store(0U, std::memory_order_release);
  slot->depth.store(idx + 1U, std::memory_order_release);

  stack_t saved_altstack{};
  volatile bool restore_altstack = false;
#if defined(SS_AUTODISARM)
  if (raw_sys::sys_sigaltstack(nullptr, &saved_altstack) == 0 &&
      (saved_altstack.ss_flags & SS_AUTODISARM) != 0 &&
      (saved_altstack.ss_flags & SS_ONSTACK) == 0) {
    restore_altstack = true;
  }
#endif

  ScopedFaultUnblock fault_unblock(allow_sigill);
#if YUKIIHOOK_SIG_GUARD_CONTEXT_RESUME
  slot->catch_sigill[idx] = allow_sigill ? 1U : 0U;
  NoPltCallArgs args{&slot->no_plt[idx], &slot->depth, body_fn, body_arg, idx};
  const int faulted = invoke_no_plt_guarded(&args);
  slot->no_plt[idx].active.store(0U, std::memory_order_release);
  const bool ok = (faulted == 0);
  if (!ok) {
    if (fault_addr_out != nullptr) *fault_addr_out = slot->fault_addr[idx];
    if (restore_altstack) {
      (void)raw_sys::sys_sigaltstack(&saved_altstack, nullptr);
    }
  }
#else
  sigjmp_buf env;
  volatile bool ok = false;
  if (sigsetjmp(env, 1) == 0) {
    slot->catch_sigill[idx] = allow_sigill ? 1U : 0U;
    slot->env_stack[idx].store(&env, std::memory_order_relaxed);
    slot->armed[idx].store(1U, std::memory_order_release);
    body_fn(body_arg);
    slot->armed[idx].store(0U, std::memory_order_release);
    ok = true;
  } else {
    slot->armed[idx].store(0U, std::memory_order_release);
    if (fault_addr_out != nullptr) *fault_addr_out = slot->fault_addr[idx];
    if (restore_altstack) {
      (void)raw_sys::sys_sigaltstack(&saved_altstack, nullptr);
    }
    ok = false;
  }
  slot->env_stack[idx].store(nullptr, std::memory_order_relaxed);
#endif
  slot->depth.store(idx, std::memory_order_release);
  fault_unblock.restore();
  slot->catch_sigill[idx] = 0U;

  if (!nested) {
    release_probe_slot(slot);
  }
  return ok;
}

__attribute__((noinline)) bool guarded_run_no_plt_erased(NoPltBodyFn body_fn, void* body_arg,
                                                         uintptr_t* fault_addr_out,
                                                         bool allow_sigill) noexcept {
  if (fault_addr_out != nullptr) *fault_addr_out = 0U;
#if YUKIIHOOK_SIG_GUARD_CONTEXT_RESUME
  // Caller must invoke ensure_installed() before dropping PROT_EXEC so this path makes zero
  // external PLT calls (no sigaction, sigaltstack, or sigsetjmp).
  if (!global_state().installed.load(std::memory_order_acquire)) {
    return false;
  }
  if (allow_sigill && !global_state().ill_installed.load(std::memory_order_acquire)) {
    return false;
  }
  bool raw_nested = false;
  ThreadProbeSlot* slot = acquire_probe_slot(&raw_nested, false);
  if (slot == nullptr) return false;
  const uint32_t idx = slot->depth.load(std::memory_order_relaxed);
  if (idx >= kMaxNestDepth) {
    if (!raw_nested) release_probe_slot(slot);
    return false;
  }
  slot->fault_sig[idx] = 0;
  slot->fault_addr[idx] = 0U;
  slot->catch_sigill[idx] = allow_sigill ? 1U : 0U;
  slot->armed[idx].store(0U, std::memory_order_release);
  slot->no_plt[idx].active.store(0U, std::memory_order_release);
  slot->depth.store(idx + 1U, std::memory_order_release);
  ScopedFaultUnblock fault_unblock(allow_sigill);
  NoPltCallArgs args{&slot->no_plt[idx], &slot->depth, body_fn, body_arg, idx};
  const int faulted = invoke_no_plt_guarded(&args);
  slot->no_plt[idx].active.store(0U, std::memory_order_release);
  slot->depth.store(idx, std::memory_order_release);
  fault_unblock.restore();
  if (faulted != 0 && fault_addr_out != nullptr) {
    *fault_addr_out = slot->fault_addr[idx];
  }
  slot->catch_sigill[idx] = 0U;
  if (!raw_nested) release_probe_slot(slot);
  return faulted == 0;
#else
  return guarded_run_erased(body_fn, body_arg, fault_addr_out, allow_sigill);
#endif
}

#else  // !YUKIIHOOK_ENABLE_SIG_GUARD

bool enter_sigill_chain(SigGuardGlobal&, pid_t, uintptr_t, volatile uint64_t*, uint64_t, bool,
                        size_t* slot_out) noexcept {
  if (slot_out != nullptr) *slot_out = kMaxSigillChainTids;
  return false;
}

void leave_sigill_chain(SigGuardGlobal&, size_t, pid_t) noexcept {}

void probe_signal_handler(int, siginfo_t*, void*) {}

__attribute__((noinline)) bool guarded_run_erased(NoPltBodyFn body_fn, void* body_arg,
                                                  uintptr_t* fault_addr_out,
                                                  bool allow_sigill) noexcept {
  if (fault_addr_out != nullptr) *fault_addr_out = 0U;
  if (allow_sigill || body_fn == nullptr) return false;
  body_fn(body_arg);
  return true;
}

__attribute__((noinline)) bool guarded_run_no_plt_erased(NoPltBodyFn body_fn, void* body_arg,
                                                         uintptr_t* fault_addr_out,
                                                         bool allow_sigill) noexcept {
  if (fault_addr_out != nullptr) *fault_addr_out = 0U;
  if (allow_sigill || body_fn == nullptr) return false;
  body_fn(body_arg);
  return true;
}

#endif  // YUKIIHOOK_ENABLE_SIG_GUARD

}  // namespace detail

bool recovery_uses_libc() noexcept {
  return YUKIIHOOK_ENABLE_SIG_GUARD && !YUKIIHOOK_SIG_GUARD_CONTEXT_RESUME;
}

bool ensure_installed() noexcept {
#if YUKIIHOOK_ENABLE_SIG_GUARD
  return detail::ensure_handlers_installed();
#else
  return true;
#endif
}

bool ensure_sigill_with_first_chance(SigillFirstChanceFn fn) noexcept {
#if YUKIIHOOK_ENABLE_SIG_GUARD
  if (fn != nullptr) {
    detail::global_state().sigill_first_chance.store(fn, std::memory_order_release);
  }
  return detail::ensure_sigill_installed();
#else
  (void)fn;
  return false;
#endif
}

namespace {

#if !YUKIIHOOK_ENABLE_SIG_GUARD
[[nodiscard]] bool passive_read_bytes_fallback_vma(uintptr_t src_addr, void* dst,
                                                   size_t len) noexcept {
  const uintptr_t untagged = detail::strip_tbi_addr(src_addr);
  if (!raw_sys::sys_addr_range_readable(untagged, len)) return false;
  raw_sys::ScopedMteTagCheckOverride mte_tco;
  auto* out = static_cast<uint8_t*>(dst);
  for (size_t i = 0U; i != len; ++i) {
    out[i] = raw_sys::raw_load_untagged_u8(src_addr + i);
  }
  return true;
}
#endif

[[nodiscard]] bool try_passive_read_bytes(uintptr_t src_addr, void* dst, size_t len,
                                          bool* handled_out) noexcept {
  bool unsupported = false;
  const bool ok = raw_sys::sys_read_self_memory(src_addr, dst, len, &unsupported);
  if (!unsupported) {
    *handled_out = true;
    return ok;
  }
  *handled_out = false;
  return false;
}

}  // namespace

bool safe_read_bytes(uintptr_t src_addr, void* dst, size_t len) noexcept {
  if (dst == nullptr || len == 0U || src_addr == 0U || src_addr > UINTPTR_MAX - len) return false;
#if YUKIIHOOK_ENABLE_SIG_GUARD
  if (!detail::global_state().installed.load(std::memory_order_acquire)) {
    bool handled = false;
    const bool ok = try_passive_read_bytes(src_addr, dst, len, &handled);
    if (handled) return ok;
  }
  raw_sys::ScopedMteTagCheckOverride mte_tco;
  return guarded_run([&]() noexcept {
    auto* out = static_cast<uint8_t*>(dst);
    for (size_t i = 0; i != len; ++i) {
      out[i] = raw_sys::raw_load_untagged_u8(src_addr + i);
    }
  });
#else
  bool handled = false;
  const bool ok = try_passive_read_bytes(src_addr, dst, len, &handled);
  return handled ? ok : passive_read_bytes_fallback_vma(src_addr, dst, len);
#endif
}

bool safe_bytes_equal(uintptr_t src_addr, const void* expected, size_t len) noexcept {
  if (expected == nullptr || len == 0U || src_addr == 0U || src_addr > UINTPTR_MAX - len)
    return false;
#if YUKIIHOOK_ENABLE_SIG_GUARD
  if (!detail::global_state().installed.load(std::memory_order_acquire)) {
    uint8_t buf[256];
    raw_sys::raw_zero_bytes(buf, sizeof(buf));
    const auto* exp = static_cast<const uint8_t*>(expected);
    size_t off = 0U;
    bool all_handled = true;
    while (off < len) {
      const size_t chunk = (len - off) < sizeof(buf) ? (len - off) : sizeof(buf);
      bool handled = false;
      if (!try_passive_read_bytes(src_addr + off, buf, chunk, &handled)) {
        if (handled) return false;
        all_handled = false;
        break;
      }
      if (!raw_sys::raw_bytes_equal(buf, exp + off, chunk)) return false;
      off += chunk;
    }
    if (all_handled) return true;
  }
  bool matched = false;
  raw_sys::ScopedMteTagCheckOverride mte_tco;
  const bool no_fault = guarded_run([&]() noexcept {
    const auto* exp = static_cast<const uint8_t*>(expected);
    for (size_t i = 0; i != len; ++i) {
      if (raw_sys::raw_load_untagged_u8(src_addr + i) != exp[i]) {
        matched = false;
        return;
      }
    }
    matched = true;
  });
  return no_fault && matched;
#else
  uint8_t buf[256];
  raw_sys::raw_zero_bytes(buf, sizeof(buf));
  const auto* exp = static_cast<const uint8_t*>(expected);
  size_t off = 0U;
  while (off < len) {
    const size_t chunk = (len - off) < sizeof(buf) ? (len - off) : sizeof(buf);
    bool handled = false;
    const bool ok = try_passive_read_bytes(src_addr + off, buf, chunk, &handled);
    if (handled) {
      if (!ok || !raw_sys::raw_bytes_equal(buf, exp + off, chunk)) return false;
    } else {
      if (!passive_read_bytes_fallback_vma(src_addr + off, buf, chunk) ||
          !raw_sys::raw_bytes_equal(buf, exp + off, chunk)) {
        return false;
      }
    }
    off += chunk;
  }
  return true;
#endif
}

bool safe_bytes_equal_no_plt(uintptr_t src_addr, const void* expected, size_t len) noexcept {
  if (expected == nullptr || len == 0U || src_addr == 0U || src_addr > UINTPTR_MAX - len)
    return false;
#if YUKIIHOOK_ENABLE_SIG_GUARD
  if (!detail::global_state().installed.load(std::memory_order_acquire)) {
    uint8_t buf[256];
    raw_sys::raw_zero_bytes(buf, sizeof(buf));
    const auto* exp = static_cast<const uint8_t*>(expected);
    size_t off = 0U;
    while (off < len) {
      const size_t chunk = (len - off) < sizeof(buf) ? (len - off) : sizeof(buf);
      bool handled = false;
      if (!try_passive_read_bytes(src_addr + off, buf, chunk, &handled) ||
          !raw_sys::raw_bytes_equal(buf, exp + off, chunk)) {
        return false;
      }
      off += chunk;
    }
    return true;
  }
  bool matched = false;
  raw_sys::ScopedMteTagCheckOverride mte_tco;
  const bool no_fault = guarded_run_no_plt([&]() noexcept {
    const auto* exp = static_cast<const uint8_t*>(expected);
    for (size_t i = 0; i != len; ++i) {
      if (raw_sys::raw_load_untagged_u8(src_addr + i) != exp[i]) {
        matched = false;
        return;
      }
    }
    matched = true;
  });
  return no_fault && matched;
#else
  return safe_bytes_equal(src_addr, expected, len);
#endif
}

bool safe_verify_zero_range(uintptr_t src_addr, size_t len) noexcept {
  if (len == 0U || src_addr == 0U || src_addr > UINTPTR_MAX - len) return false;
#if YUKIIHOOK_ENABLE_SIG_GUARD
  if (!detail::global_state().installed.load(std::memory_order_acquire)) {
    std::array<uint8_t, 256> buf;
    size_t off = 0U;
    bool all_handled = true;
    while (off < len) {
      const size_t chunk = (len - off) < buf.size() ? (len - off) : buf.size();
      bool handled = false;
      if (!try_passive_read_bytes(src_addr + off, buf.data(), chunk, &handled)) {
        if (handled) return false;
        all_handled = false;
        break;
      }
      for (size_t i = 0U; i != chunk; ++i) {
        if (buf[i] != 0U) return false;
      }
      off += chunk;
    }
    if (all_handled) return true;
  }
  bool all_zero = false;
  raw_sys::ScopedMteTagCheckOverride mte_tco;
  const bool no_fault = guarded_run([&]() noexcept {
    for (size_t i = 0; i != len; ++i) {
      if (raw_sys::raw_load_untagged_u8(src_addr + i) != 0U) {
        all_zero = false;
        return;
      }
    }
    all_zero = true;
  });
  return no_fault && all_zero;
#else
  std::array<uint8_t, 256> buf;
  size_t off = 0U;
  while (off < len) {
    const size_t chunk = (len - off) < buf.size() ? (len - off) : buf.size();
    bool handled = false;
    const bool ok = try_passive_read_bytes(src_addr + off, buf.data(), chunk, &handled);
    if (handled) {
      if (!ok) return false;
    } else if (!passive_read_bytes_fallback_vma(src_addr + off, buf.data(), chunk)) {
      return false;
    }
    for (size_t i = 0U; i != chunk; ++i) {
      if (buf[i] != 0U) return false;
    }
    off += chunk;
  }
  return true;
#endif
}

int32_t teardown_if_idle() noexcept {
#if YUKIIHOOK_ENABLE_SIG_GUARD
  detail::SigGuardGlobal& st = detail::global_state();
  arena::LockGuard<arena::InternalMutex> lock(st.install_mutex);
  if (st.active_probes.load(std::memory_order_acquire) != 0U) {
    return YUKIIHOOK_C_CONCURRENT_UNSAFE;
  }
  const pid_t self = raw_sys::sys_gettid();
  const pid_t raw_pid = raw_sys::sys_getpid();
  const uint32_t cur_pid = raw_pid > 0 ? static_cast<uint32_t>(raw_pid) : 1U;
  const uintptr_t cur_tp = detail::probe_hw_tp();
  const uintptr_t cur_sp =
      detail::strip_tbi_addr(reinterpret_cast<uintptr_t>(__builtin_frame_address(0)));
  bool cur_on_altstack = false;
  stack_t alt{};
  if (raw_sys::sys_sigaltstack(nullptr, &alt) == 0 && (alt.ss_flags & SS_ONSTACK) != 0) {
    cur_on_altstack = true;
  }
  for (size_t i = 0U; i != detail::kMaxSigillChainTids; ++i) {
    const pid_t ctid = st.ill_chain_tids[i].load(std::memory_order_acquire);
    if (ctid == 0) continue;
    if (ctid < 0) return YUKIIHOOK_C_CONCURRENT_UNSAFE;
    const uint32_t prev_pid = st.ill_chain_pids[i].load(std::memory_order_acquire);
    if (prev_pid != cur_pid || (ctid != self && detail::probe_tid_is_dead(ctid))) {
      continue;
    }
    const uintptr_t prev_tp = st.ill_chain_tps[i].load(std::memory_order_acquire);
    const uintptr_t prev_sp = st.ill_chain_sp[i].load(std::memory_order_acquire);
    const uintptr_t prev_sptr = st.ill_chain_sentinel_ptr[i].load(std::memory_order_acquire);
    const uint64_t prev_gen = st.ill_chain_gen[i].load(std::memory_order_acquire);
    const bool prev_alt = st.ill_chain_on_altstack[i].load(std::memory_order_acquire) != 0U;
    if (ctid == self) {
      if ((prev_tp != 0U && cur_tp != 0U && prev_tp != cur_tp) || (prev_alt && !cur_on_altstack) ||
          (prev_sp != 0U && cur_sp != 0U && cur_sp >= prev_sp) ||
          (prev_sptr != 0U && cur_sp != 0U && prev_sptr <= cur_sp)) {
        continue;
      }
    }
    if (prev_sptr != 0U && (prev_sptr & 7U) == 0U) {
      uint64_t prev_sent[2]{};
      if (!detail::safe_read_u64_pair_no_plt(prev_sptr, prev_sent) ||
          prev_sent[0] != detail::kSigillChainSentinelMagic || prev_sent[1] != prev_gen) {
        continue;
      }
    }
    return YUKIIHOOK_C_CONCURRENT_UNSAFE;
  }
  for (size_t i = 0U; i != detail::kMaxProbeSlots; ++i) {
    const detail::ThreadProbeSlot& slot = st.slots[i];
    if (slot.depth.load(std::memory_order_acquire) != 0U) {
      const pid_t stid = detail::unpack_probe_tid(slot.owner_state.load(std::memory_order_acquire));
      if (stid != 0 && !detail::probe_tid_is_dead(stid)) {
        return YUKIIHOOK_C_CONCURRENT_UNSAFE;
      }
    }
  }

  const uint32_t segv_state = st.install_state.load(std::memory_order_acquire);
  const uint32_t ill_state = st.ill_install_state.load(std::memory_order_acquire);
  if (segv_state == 1U || ill_state == 1U) {
    return YUKIIHOOK_C_CONCURRENT_UNSAFE;
  }

  // Dry-run verification: confirm no foreign handler wrapped on top of (or sandwiched beneath)
  // probe_signal_handler before mutating any kernel signal action.
  bool restore_ill = false;
  if (st.ill_installed.load(std::memory_order_acquire) || ill_state == 3U) {
    struct sigaction cur_ill{};
    if (sigaction(SIGILL, nullptr, &cur_ill) != 0) {
      return YUKIIHOOK_C_CONCURRENT_UNSAFE;
    }
    const bool ill_is_ours = (cur_ill.sa_flags & SA_SIGINFO) != 0 &&
                             cur_ill.sa_sigaction == detail::probe_signal_handler;
    if (st.ill_installed.load(std::memory_order_relaxed)) {
      const bool ill_inactive = (cur_ill.sa_flags & SA_SIGINFO) == 0 &&
                                (cur_ill.sa_handler == SIG_DFL || cur_ill.sa_handler == SIG_IGN);
      if (!ill_is_ours && !ill_inactive) {
        return YUKIIHOOK_C_CONCURRENT_UNSAFE;
      }
      if (ill_is_ours) {
        const uint32_t active_idx = st.old_ill_active_idx.load(std::memory_order_acquire) & 1U;
        const struct sigaction& chained = st.old_ill_slots[active_idx];
        if (st.old_ill_valid.load(std::memory_order_acquire) &&
            st.initial_old_ill_valid.load(std::memory_order_acquire)) {
          // A delivered one-shot action has reverted to SIG_DFL. A reset inside a
          // nested handler does not disarm a persistent handler above it.
          const bool can_restore = st.ill_reset_done.load(std::memory_order_acquire)
                                       ? (chained.sa_flags & SA_RESETHAND) != 0
                                       : detail::same_sigaction_target(chained, st.initial_old_ill);
          if (!can_restore) return YUKIIHOOK_C_CONCURRENT_UNSAFE;
        }
        restore_ill = true;
      }
    } else if (ill_is_ours) {
      restore_ill = true;
    }
  }

  bool restore_segv = false;
  bool restore_bus = false;
  if (st.installed.load(std::memory_order_acquire) || segv_state == 3U) {
    struct sigaction cur_segv{};
    struct sigaction cur_bus{};
    if (sigaction(SIGSEGV, nullptr, &cur_segv) != 0 || sigaction(SIGBUS, nullptr, &cur_bus) != 0) {
      return YUKIIHOOK_C_CONCURRENT_UNSAFE;
    }
    const bool segv_is_ours = (cur_segv.sa_flags & SA_SIGINFO) != 0 &&
                              cur_segv.sa_sigaction == detail::probe_signal_handler;
    const bool bus_is_ours = (cur_bus.sa_flags & SA_SIGINFO) != 0 &&
                             cur_bus.sa_sigaction == detail::probe_signal_handler;
    if (st.installed.load(std::memory_order_relaxed)) {
      const bool segv_inactive = (cur_segv.sa_flags & SA_SIGINFO) == 0 &&
                                 (cur_segv.sa_handler == SIG_DFL || cur_segv.sa_handler == SIG_IGN);
      const bool bus_inactive = (cur_bus.sa_flags & SA_SIGINFO) == 0 &&
                                (cur_bus.sa_handler == SIG_DFL || cur_bus.sa_handler == SIG_IGN);
      if ((!segv_is_ours && !segv_inactive) || (!bus_is_ours && !bus_inactive)) {
        return YUKIIHOOK_C_CONCURRENT_UNSAFE;
      }
      restore_segv = segv_is_ours;
      restore_bus = bus_is_ours;
    } else {
      restore_segv = segv_is_ours;
      restore_bus = bus_is_ours;
    }
  }

  struct sigaction dfl{};
  dfl.sa_handler = SIG_DFL;
  sigemptyset(&dfl.sa_mask);

  if (restore_ill) {
    const bool use_saved_ill = st.initial_old_ill_valid.load(std::memory_order_acquire) &&
                               !st.ill_reset_done.load(std::memory_order_acquire);
    const struct sigaction& target_ill = use_saved_ill ? st.initial_old_ill : dfl;
    const uint64_t mask_ill = use_saved_ill ? st.initial_old_ill_mask64 : 0ULL;
    detail::restore_saved_sigaction(SIGILL, target_ill, mask_ill);
  }
  st.ill_installed.store(false, std::memory_order_release);
  st.ill_install_state.store(0U, std::memory_order_release);
  st.ill_installer_tid.store(0, std::memory_order_relaxed);
  st.old_ill_valid.store(false, std::memory_order_release);
  st.initial_old_ill_valid.store(false, std::memory_order_release);
  st.ill_reset_done.store(false, std::memory_order_release);
  st.sigill_first_chance.store(nullptr, std::memory_order_release);

  if (restore_segv) {
    const bool use_saved_segv = st.old_segv_valid.load(std::memory_order_acquire) &&
                                !st.segv_reset_done.load(std::memory_order_acquire);
    const struct sigaction& target_segv = use_saved_segv ? st.old_segv : dfl;
    const uint64_t mask_segv = use_saved_segv ? st.old_segv_mask64 : 0ULL;
    detail::restore_saved_sigaction(SIGSEGV, target_segv, mask_segv);
  }
  if (restore_bus) {
    const bool use_saved_bus = st.old_bus_valid.load(std::memory_order_acquire) &&
                               !st.bus_reset_done.load(std::memory_order_acquire);
    const struct sigaction& target_bus = use_saved_bus ? st.old_bus : dfl;
    const uint64_t mask_bus = use_saved_bus ? st.old_bus_mask64 : 0ULL;
    detail::restore_saved_sigaction(SIGBUS, target_bus, mask_bus);
  }
  st.installed.store(false, std::memory_order_release);
  st.install_state.store(0U, std::memory_order_release);
  st.installer_tid.store(0, std::memory_order_relaxed);
  st.old_segv_valid.store(false, std::memory_order_release);
  st.old_bus_valid.store(false, std::memory_order_release);
  st.segv_reset_done.store(false, std::memory_order_release);
  st.bus_reset_done.store(false, std::memory_order_release);

  for (size_t i = 0U; i != detail::kMaxSigillChainTids; ++i) {
    st.ill_chain_tids[i].store(0, std::memory_order_relaxed);
    st.ill_chain_pids[i].store(0U, std::memory_order_relaxed);
    st.ill_chain_tps[i].store(0U, std::memory_order_relaxed);
    st.ill_chain_sp[i].store(0U, std::memory_order_relaxed);
    st.ill_chain_sentinel_ptr[i].store(0U, std::memory_order_relaxed);
    st.ill_chain_gen[i].store(0ULL, std::memory_order_relaxed);
    st.ill_chain_on_altstack[i].store(0U, std::memory_order_relaxed);
  }
  for (size_t i = 0U; i != detail::kMaxProbeSlots; ++i) {
    detail::ThreadProbeSlot& slot = st.slots[i];
    const uint64_t cur_st = slot.owner_state.load(std::memory_order_relaxed);
    if (detail::unpack_probe_tid(cur_st) != 0) {
      slot.depth.store(0U, std::memory_order_relaxed);
      for (uint32_t k = 0U; k != detail::kMaxNestDepth; ++k) {
        slot.armed[k].store(0U, std::memory_order_relaxed);
        slot.no_plt[k].active.store(0U, std::memory_order_relaxed);
      }
      slot.tp.store(0U, std::memory_order_relaxed);
      slot.pid.store(0U, std::memory_order_relaxed);
      slot.owner_state.store(detail::pack_probe_owner(detail::unpack_probe_gen(cur_st) + 1U, 0U),
                             std::memory_order_release);
    }
  }
#endif
  return YUKIIHOOK_C_SUCCESS;
}

void sanitize_after_fork_child(pid_t parent_tid, pid_t child_tid) noexcept {
#if YUKIIHOOK_ENABLE_SIG_GUARD
  detail::SigGuardGlobal& st = detail::global_state();
  st.install_mutex.reset_after_fork();
  if (st.installer_tid.load(std::memory_order_relaxed) == parent_tid && parent_tid > 0) {
    st.installer_tid.store(child_tid, std::memory_order_release);
  } else if (st.install_state.load(std::memory_order_relaxed) == 1U) {
    // Defer kernel sigaction reconciliation out of async-signal-safe atfork_child.
    st.installed.store(false, std::memory_order_release);
    st.install_state.store(3U, std::memory_order_release);
    st.installer_tid.store(0, std::memory_order_release);
  } else if (st.install_state.load(std::memory_order_relaxed) != 2U &&
             st.install_state.load(std::memory_order_relaxed) != 3U) {
    st.installer_tid.store(0, std::memory_order_release);
  }
  for (size_t i = 0U; i != detail::kMaxSigillChainTids; ++i) {
    st.ill_chain_tids[i].store(0, std::memory_order_relaxed);
    st.ill_chain_pids[i].store(0U, std::memory_order_relaxed);
    st.ill_chain_tps[i].store(0U, std::memory_order_relaxed);
    st.ill_chain_sp[i].store(0U, std::memory_order_relaxed);
    st.ill_chain_sentinel_ptr[i].store(0U, std::memory_order_relaxed);
    st.ill_chain_gen[i].store(0ULL, std::memory_order_relaxed);
    st.ill_chain_on_altstack[i].store(0U, std::memory_order_relaxed);
  }
  if (st.ill_installer_tid.load(std::memory_order_relaxed) == parent_tid && parent_tid > 0) {
    st.ill_installer_tid.store(child_tid, std::memory_order_release);
  } else if (st.ill_install_state.load(std::memory_order_relaxed) == 1U) {
    st.ill_installed.store(false, std::memory_order_release);
    st.ill_install_state.store(3U, std::memory_order_release);
    st.ill_installer_tid.store(0, std::memory_order_release);
  } else if (st.ill_install_state.load(std::memory_order_relaxed) != 2U &&
             st.ill_install_state.load(std::memory_order_relaxed) != 3U) {
    st.ill_installer_tid.store(0, std::memory_order_release);
  }
  const pid_t raw_child_pid = raw_sys::sys_getpid();
  const uint32_t child_pid_u32 = raw_child_pid > 0 ? static_cast<uint32_t>(raw_child_pid) : 1U;
  const uintptr_t child_tp = detail::probe_hw_tp();
  uint32_t live_probes = 0U;
  for (size_t i = 0U; i != detail::kMaxProbeSlots; ++i) {
    detail::ThreadProbeSlot& slot = st.slots[i];
    const uint64_t cur_st = slot.owner_state.load(std::memory_order_relaxed);
    const pid_t tid = detail::unpack_probe_tid(cur_st);
    if (tid == 0) continue;
    const uint32_t next_gen = detail::unpack_probe_gen(cur_st) + 1U;
    if (parent_tid > 0 && tid == parent_tid) {
      slot.pid.store(child_pid_u32, std::memory_order_relaxed);
      slot.tp.store(child_tp, std::memory_order_relaxed);
      slot.owner_state.store(detail::pack_probe_owner(next_gen, static_cast<uint32_t>(child_tid)),
                             std::memory_order_release);
      ++live_probes;
    } else {
      slot.depth.store(0U, std::memory_order_relaxed);
      detail::clear_probe_no_plt(slot);
      slot.tp.store(0U, std::memory_order_relaxed);
      slot.pid.store(0U, std::memory_order_relaxed);
      slot.owner_state.store(detail::pack_probe_owner(next_gen, 0U), std::memory_order_release);
    }
  }
  st.active_probes.store(live_probes, std::memory_order_release);
#else
  (void)parent_tid;
  (void)child_tid;
#endif
}

}  // namespace yukiihook::sig_guard
