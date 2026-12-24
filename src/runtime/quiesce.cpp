// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Rouyashiki <https://rouyashiki.org>

#include "internal/quiesce.hpp"

#include <dirent.h>
#include <fcntl.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <ucontext.h>
#include <unistd.h>

#include <cerrno>
#include <cstring>

#include "internal/bounds.hpp"
#include "internal/lifecycle.hpp"
#include "internal/patch_backend.hpp"
#include "internal/raw_sys.hpp"
#include "internal/sig_guard.hpp"

#if defined(__linux__)
#ifndef __NR_rt_tgsigqueueinfo
#if defined(__aarch64__)
#define __NR_rt_tgsigqueueinfo 240
#elif defined(__arm__)
#define __NR_rt_tgsigqueueinfo 363
#elif defined(__x86_64__)
#define __NR_rt_tgsigqueueinfo 297
#elif defined(__i386__)
#define __NR_rt_tgsigqueueinfo 335
#endif
#endif
#endif

namespace yukiihook {

namespace quiesce_detail {

bool kernel_handler_matches(int sig, uintptr_t expected_handler) noexcept {
#if defined(__linux__) && ((defined(__x86_64__) && !defined(__ILP32__)) || defined(__i386__))
  if (sig <= 0 || sig > 64 || expected_handler == 0U) return false;
  // The Intel kernel action starts with native-word handler/flags fields.
  // Keep its remaining opaque fields in a sufficiently large aligned buffer.
  alignas(uintptr_t) uint8_t action[64]{};
  if (raw_sys::raw_call6(__NR_rt_sigaction, static_cast<uintptr_t>(sig), 0U,
                         reinterpret_cast<uintptr_t>(action), sizeof(uint64_t)) != 0)
    return false;
  uintptr_t handler = 0U, flags = 0U;
  raw_sys::raw_copy_bytes(&handler, action, sizeof(handler));
  raw_sys::raw_copy_bytes(&flags, action + sizeof(handler), sizeof(flags));
  return handler == expected_handler && (flags & static_cast<uintptr_t>(SA_SIGINFO)) != 0U;
#else
  (void)sig;
  (void)expected_handler;
  return false;
#endif
}

[[nodiscard]] uintptr_t query_kernel_sa_restorer(int sig) noexcept {
#if defined(__linux__) && ((defined(__x86_64__) && !defined(__ILP32__)) || defined(__i386__))
  if (sig <= 0 || sig > 64) return 0U;
  alignas(uintptr_t) uint8_t action[64]{};
  if (raw_sys::raw_call6(__NR_rt_sigaction, static_cast<uintptr_t>(sig), 0U,
                         reinterpret_cast<uintptr_t>(action), sizeof(uint64_t)) != 0)
    return 0U;
  uintptr_t flags = 0U, restorer = 0U;
  raw_sys::raw_copy_bytes(&flags, action + sizeof(uintptr_t), sizeof(flags));
  constexpr uintptr_t kSaRestorerFlag = 0x04000000UL;
  if ((flags & kSaRestorerFlag) == 0U) return 0U;
  raw_sys::raw_copy_bytes(&restorer, action + 2U * sizeof(uintptr_t), sizeof(restorer));
  return restorer;
#else
  (void)sig;
  return 0U;
#endif
}

namespace {

#if YUKIIHOOK_PROFILE_LITE
constexpr size_t kInlinePeerThreads = 64U;
#else
constexpr size_t kInlinePeerThreads = 256U;
#endif

struct PeerTidBuffer {
  pid_t inline_tids[kInlinePeerThreads];
  uint8_t inline_flags[kInlinePeerThreads];
  pid_t* tids = inline_tids;
  uint8_t* flags = inline_flags;
  size_t capacity = kInlinePeerThreads;
  void* mapped = nullptr;
  size_t mapped_bytes = 0U;

  PeerTidBuffer() noexcept {
    raw_sys::raw_zero_bytes(inline_tids, sizeof(inline_tids));
    raw_sys::raw_zero_bytes(inline_flags, sizeof(inline_flags));
  }
  PeerTidBuffer(const PeerTidBuffer&) = delete;
  PeerTidBuffer& operator=(const PeerTidBuffer&) = delete;
  ~PeerTidBuffer() { reset(); }

  void reset() noexcept {
    if (mapped != nullptr && mapped_bytes != 0U) {
      (void)raw_sys::sys_munmap(mapped, mapped_bytes);
    }
    mapped = nullptr;
    mapped_bytes = 0U;
    tids = inline_tids;
    flags = inline_flags;
    capacity = kInlinePeerThreads;
  }

  [[nodiscard]] bool grow(size_t min_cap) noexcept {
    if (min_cap <= capacity) return true;
    if (min_cap > kMaxDynamicPeerThreads) return false;
    size_t new_cap = capacity * 2U;
    while (new_cap < min_cap) new_cap *= 2U;
    if (new_cap > kMaxDynamicPeerThreads) new_cap = kMaxDynamicPeerThreads;

    const size_t ps = raw_sys::page_size();
    const size_t needed = (new_cap * sizeof(pid_t)) + new_cap;
    const size_t bytes = (needed + ps - 1U) & ~(ps - 1U);
    void* mem = raw_sys::sys_mmap(nullptr, bytes, PROT_READ | PROT_WRITE,
                                  MAP_PRIVATE | MAP_ANONYMOUS, -1, 0U);
    if (mem == MAP_FAILED) return false;
    auto* new_tids = static_cast<pid_t*>(mem);
    auto* new_flags = reinterpret_cast<uint8_t*>(new_tids + new_cap);
    raw_sys::raw_copy_bytes(new_tids, tids, capacity * sizeof(pid_t));
    raw_sys::raw_copy_bytes(new_flags, flags, capacity);
    if (mapped != nullptr && mapped_bytes != 0U) {
      (void)raw_sys::sys_munmap(mapped, mapped_bytes);
    }
    mapped = mem;
    mapped_bytes = bytes;
    tids = new_tids;
    flags = new_flags;
    capacity = new_cap;
    return true;
  }
};

[[nodiscard]] uint64_t context_arch_flags(const void* uctx) {
  if (uctx == nullptr) return 0ULL;
#if defined(__aarch64__)
  return static_cast<uint64_t>(static_cast<const ucontext_t*>(uctx)->uc_mcontext.pstate);
#elif defined(__arm__)
  return static_cast<uint64_t>(static_cast<const ucontext_t*>(uctx)->uc_mcontext.arm_cpsr);
#elif (defined(__x86_64__) || defined(__i386__)) && defined(__linux__)
  return static_cast<uint64_t>(static_cast<const ucontext_t*>(uctx)->uc_mcontext.gregs[REG_EFL]);
#else
  (void)uctx;
  return 0ULL;
#endif
}

[[nodiscard]] uintptr_t context_pc(const void* uctx) {
  if (uctx == nullptr) return 0;
#if defined(__aarch64__)
  return static_cast<uintptr_t>(static_cast<const ucontext_t*>(uctx)->uc_mcontext.pc);
#elif defined(__arm__)
  return static_cast<uintptr_t>(static_cast<const ucontext_t*>(uctx)->uc_mcontext.arm_pc) &
         ~uintptr_t{1};
#elif defined(__x86_64__) && defined(__linux__)
  return static_cast<uintptr_t>(static_cast<const ucontext_t*>(uctx)->uc_mcontext.gregs[REG_RIP]);
#elif defined(__i386__) && defined(__linux__)
  return static_cast<uintptr_t>(static_cast<const ucontext_t*>(uctx)->uc_mcontext.gregs[REG_EIP]);
#else
  (void)uctx;
  return 0;
#endif
}

[[nodiscard]] uintptr_t context_sp(const void* uctx) {
  if (uctx == nullptr) return 0;
#if defined(__aarch64__)
  return static_cast<uintptr_t>(static_cast<const ucontext_t*>(uctx)->uc_mcontext.sp);
#elif defined(__arm__)
  return static_cast<uintptr_t>(static_cast<const ucontext_t*>(uctx)->uc_mcontext.arm_sp);
#elif defined(__x86_64__) && defined(__linux__)
  return static_cast<uintptr_t>(static_cast<const ucontext_t*>(uctx)->uc_mcontext.gregs[REG_RSP]);
#elif defined(__i386__) && defined(__linux__)
  return static_cast<uintptr_t>(static_cast<const ucontext_t*>(uctx)->uc_mcontext.gregs[REG_ESP]);
#else
  (void)uctx;
  return 0;
#endif
}

[[nodiscard]] uintptr_t context_lr(const void* uctx) {
  if (uctx == nullptr) return 0;
#if defined(__aarch64__)
  return strip_pac_insn_ptr(
      static_cast<uintptr_t>(static_cast<const ucontext_t*>(uctx)->uc_mcontext.regs[30]));
#elif defined(__arm__)
  return static_cast<uintptr_t>(static_cast<const ucontext_t*>(uctx)->uc_mcontext.arm_lr) &
         ~uintptr_t{1};
#else
  (void)uctx;
  return 0;
#endif
}

std::atomic<uint64_t> g_quiesce_handler_entries{0ULL};

}  // namespace

uint64_t quiesce_handler_entries() noexcept {
  return g_quiesce_handler_entries.load(std::memory_order_acquire);
}

#if defined(__linux__) && (defined(__x86_64__) || defined(__i386__))
extern "C" {
__attribute__((used, visibility("hidden"))) uint32_t yukiihook_quiesce_asm_active = 0U;
void yukiihook_quiesce_signal_entry_end() noexcept;
__attribute__((used, visibility("hidden"))) void yukiihook_quiesce_signal_body(int sig,
                                                                               siginfo_t* info,
                                                                               void* uctx) noexcept;
}
#if defined(__x86_64__)
asm(".pushsection .text.yukiihook_quiesce,\"ax\",@progbits\n"
    ".balign 16\n"
    ".hidden yukiihook_quiesce_asm_active\n"
    ".hidden yukiihook_quiesce_signal_body\n"
    ".globl yukiihook_quiesce_signal_entry\n"
    ".hidden yukiihook_quiesce_signal_entry\n"
    ".type yukiihook_quiesce_signal_entry,@function\n"
    "yukiihook_quiesce_signal_entry:\n"
    ".cfi_startproc\n"
    ".byte 0xf3,0x0f,0x1e,0xfa\n"
    "pushq %rbp\n"
    ".cfi_def_cfa_offset 16\n"
    ".cfi_offset %rbp,-16\n"
    "movq %rsp,%rbp\n"
    ".cfi_def_cfa_register %rbp\n"
    "lock incl yukiihook_quiesce_asm_active(%rip)\n"
    "call yukiihook_quiesce_signal_body\n"
    "lock decl yukiihook_quiesce_asm_active(%rip)\n"
    "popq %rbp\n"
    ".cfi_def_cfa %rsp,8\n"
    ".cfi_restore %rbp\n"
    "ret\n"
    ".cfi_endproc\n"
    ".globl yukiihook_quiesce_signal_entry_end\n"
    ".hidden yukiihook_quiesce_signal_entry_end\n"
    "yukiihook_quiesce_signal_entry_end:\n"
    ".size yukiihook_quiesce_signal_entry,.-yukiihook_quiesce_signal_entry\n"
    ".popsection\n");
#else
asm(".pushsection .text.yukiihook_quiesce,\"ax\",@progbits\n"
    ".balign 16\n"
    ".hidden yukiihook_quiesce_asm_active\n"
    ".hidden yukiihook_quiesce_signal_body\n"
    ".globl yukiihook_quiesce_signal_entry\n"
    ".hidden yukiihook_quiesce_signal_entry\n"
    ".type yukiihook_quiesce_signal_entry,@function\n"
    "yukiihook_quiesce_signal_entry:\n"
    ".cfi_startproc\n"
    ".byte 0xf3,0x0f,0x1e,0xfb\n"
    "pushl %ebp\n"
    ".cfi_def_cfa_offset 8\n"
    ".cfi_offset %ebp,-8\n"
    "movl %esp,%ebp\n"
    ".cfi_def_cfa_register %ebp\n"
    "pushl %ebx\n"
    ".cfi_offset %ebx,-12\n"
    "subl $8,%esp\n"
    "call .Lyh_quiesce_get_pc\n"
    ".Lyh_quiesce_get_pc:\n"
    "popl %ebx\n"
    "lock incl yukiihook_quiesce_asm_active-.Lyh_quiesce_get_pc(%ebx)\n"
    "pushl 16(%ebp)\n"
    "pushl 12(%ebp)\n"
    "pushl 8(%ebp)\n"
    "call yukiihook_quiesce_signal_body\n"
    "addl $12,%esp\n"
    "lock decl yukiihook_quiesce_asm_active-.Lyh_quiesce_get_pc(%ebx)\n"
    "addl $8,%esp\n"
    "popl %ebx\n"
    ".cfi_restore %ebx\n"
    "popl %ebp\n"
    ".cfi_def_cfa %esp,4\n"
    ".cfi_restore %ebp\n"
    "ret\n"
    ".cfi_endproc\n"
    ".globl yukiihook_quiesce_signal_entry_end\n"
    ".hidden yukiihook_quiesce_signal_entry_end\n"
    "yukiihook_quiesce_signal_entry_end:\n"
    ".size yukiihook_quiesce_signal_entry,.-yukiihook_quiesce_signal_entry\n"
    ".popsection\n");
#endif
extern "C" __attribute__((used, visibility("hidden"))) void yukiihook_quiesce_signal_body(
    int, siginfo_t* info, void* uctx) noexcept {
#else
void quiesce_handler(int, siginfo_t* info, void* uctx) {
#endif
  // Zero-PLT handler: uses only raw syscalls and atomics, so libc errno is never modified.
  g_quiesce_handler_entries.fetch_add(1ULL, std::memory_order_acq_rel);
  QuiesceState& st = state();
  st.in_handler.fetch_add(1U, std::memory_order_acq_rel);
  if (st.phase.load(std::memory_order_acquire) == 1U) {
    const uint32_t cur_epoch = st.active_epoch.load(std::memory_order_acquire);
    const bool strict_sq = st.use_sigqueue.load(std::memory_order_acquire);
    const bool has_mismatched_sq = info != nullptr && info->si_code == SI_QUEUE &&
                                   static_cast<uint32_t>(info->si_int) != cur_epoch;
    const bool epoch_match =
        !has_mismatched_sq && (!strict_sq || (info != nullptr && info->si_code == SI_QUEUE &&
                                              static_cast<uint32_t>(info->si_int) == cur_epoch));
    if (epoch_match) {
      const size_t eslot = static_cast<size_t>(cur_epoch) & (kEpochSlots - 1U);
      const pid_t self_tid = raw_sys::sys_gettid();
      const uintptr_t pc = context_pc(uctx);
      const uintptr_t lr = context_lr(uctx);
      const uintptr_t sp = context_sp(uctx);
      const uint64_t arch_flags = context_arch_flags(uctx);
      uintptr_t ss_lo = 0U;
      uintptr_t ss_hi = 0U;
      const bool on_alt = sp != 0U && raw_sys::sys_query_sigaltstack(&ss_lo, &ss_hi, nullptr) &&
                          sp >= ss_lo && sp < ss_hi;
      PausedPeerFrame* arr = st.active_paused.load(std::memory_order_acquire);
      const uint32_t cap = st.active_paused_cap.load(std::memory_order_acquire);
      const uint32_t p_idx = st.paused_count.fetch_add(1U, std::memory_order_acq_rel);
      PausedPeerFrame* my_slot = nullptr;
      if (arr != nullptr && p_idx < cap) {
        my_slot = &arr[p_idx];
        my_slot->tid.store(self_tid, std::memory_order_relaxed);
        my_slot->pc.store(pc, std::memory_order_relaxed);
        my_slot->sp.store(sp, std::memory_order_relaxed);
        my_slot->lr.store(lr, std::memory_order_relaxed);
        my_slot->arch_flags.store(arch_flags, std::memory_order_relaxed);
        my_slot->redirect_flags.store(0U, std::memory_order_relaxed);
        my_slot->redirect_pc.store(0U, std::memory_order_relaxed);
        my_slot->on_altstack.store(on_alt ? 1U : 0U, std::memory_order_relaxed);
        my_slot->uctx.store(uctx, std::memory_order_relaxed);
        my_slot->epoch.store(cur_epoch, std::memory_order_release);
      } else {
        st.paused_overflow.fetch_add(1U, std::memory_order_acq_rel);
      }
      st.entered[eslot].fetch_add(1U, std::memory_order_acq_rel);
      while (st.phase.load(std::memory_order_acquire) == 1U &&
             st.active_epoch.load(std::memory_order_acquire) == cur_epoch) {
        raw_sys::sys_futex_wait_private(st.phase_futex_word(), 1U);
      }
#if defined(__x86_64__) || defined(__i386__)
      // The executing peer must serialize after observing the code publication.
      // Intel's backend uses CPUID; these nonempty sentinel bounds access no memory.
      (void)raw_sys::raw_flush_icache_range(1U, 2U);
#endif
      if (my_slot != nullptr) {
        my_slot->uctx.store(nullptr, std::memory_order_release);
      }
      if (my_slot != nullptr && my_slot->epoch.load(std::memory_order_acquire) == cur_epoch &&
          my_slot->tid.load(std::memory_order_relaxed) == self_tid) {
        const uintptr_t dst_pc = my_slot->redirect_pc.load(std::memory_order_acquire);
        if (dst_pc != 0U) {
          const uint32_t rflags = my_slot->redirect_flags.load(std::memory_order_relaxed);
          apply_pc_redirect(uctx, dst_pc, rflags);
        }
      }
      st.exited[eslot].fetch_add(1U, std::memory_order_release);
    }
  }
  st.in_handler.fetch_sub(1U, std::memory_order_release);
}

void uninstall_quiesce_signal_locked(QuiesceState& st, SigactionExchange exchange) noexcept {
  if (st.installed_sig <= 0 || exchange == nullptr) return;
  struct sigaction cur{};
  if (exchange(st.installed_sig, nullptr, &cur) != 0) return;
  const bool still_ours = (cur.sa_flags & SA_SIGINFO) != 0 && cur.sa_sigaction == quiesce_handler;
  const bool owned_ignore = st.ignore_installed_for_restore && (cur.sa_flags & SA_SIGINFO) == 0 &&
                            cur.sa_handler == SIG_IGN;
  if (still_ours || owned_ignore) {
    if (still_ours && st.has_unacked_signal && (st.old_action.sa_flags & SA_SIGINFO) == 0 &&
        st.old_action.sa_handler == SIG_DFL) {
      struct sigaction ign{};
      ign.sa_handler = SIG_IGN;
      sigemptyset(&ign.sa_mask);
      if (exchange(st.installed_sig, &ign, nullptr) != 0) return;
      st.ignore_installed_for_restore = true;
    }
    if (exchange(st.installed_sig, &st.old_action, nullptr) != 0) return;
  }
  st.ignore_installed_for_restore = false;
  st.has_unacked_signal = false;
  st.installed_sig = 0;
}

namespace {

[[nodiscard]] bool parse_tid(const char* name, pid_t* out) {
  if (name == nullptr || out == nullptr || name[0] < '0' || name[0] > '9') return false;
  unsigned long val = 0;
  for (const char* p = name; *p != '\0'; ++p) {
    if (*p < '0' || *p > '9') return false;
    val = (val * 10UL) + static_cast<unsigned long>(*p - '0');
    if (val > 0x7fffffffUL) return false;
  }
  if (val == 0) return false;
  *out = static_cast<pid_t>(val);
  return true;
}

[[nodiscard]] uint64_t monotonic_ms() { return raw_sys::sys_clock_monotonic_ns() / 1000000ULL; }

[[nodiscard]] bool signal_in_mask(int sig, uint64_t mask) noexcept {
  if (sig < 1 || sig > 64) return false;
  return (mask & (uint64_t{1} << static_cast<unsigned>(sig - 1))) != 0ULL;
}

[[nodiscard]] uint64_t all_rt_signals_mask() noexcept {
  uint64_t mask = 0ULL;
  for (int sig = SIGRTMIN; sig <= SIGRTMAX; ++sig) {
    if (sig >= 1 && sig <= 64) {
      mask |= (uint64_t{1} << static_cast<unsigned>(sig - 1));
    }
  }
  return mask;
}

[[nodiscard]] bool is_sig_dfl(int sig) noexcept {
  struct sigaction cur{};
  if (sigaction(sig, nullptr, &cur) != 0) return false;
  return (cur.sa_flags & SA_SIGINFO) == 0 && cur.sa_handler == SIG_DFL;
}

[[nodiscard]] int find_unused_rt_signal(uint64_t full_avoid_mask,
                                        uint64_t partial_avoid_mask = 0ULL) {
  const int lo = SIGRTMIN + 4;
  const int hi = (SIGRTMAX - 2 >= lo) ? (SIGRTMAX - 2) : SIGRTMAX;
  if (lo <= hi) {
    for (int sig = hi; sig >= lo; --sig) {
      if (!signal_in_mask(sig, full_avoid_mask) && is_sig_dfl(sig)) return sig;
    }
  }
  for (int sig = SIGRTMAX; sig >= SIGRTMIN; --sig) {
    if (!signal_in_mask(sig, full_avoid_mask) && is_sig_dfl(sig)) return sig;
  }
  if (partial_avoid_mask != full_avoid_mask) {
    if (lo <= hi) {
      for (int sig = hi; sig >= lo; --sig) {
        if (!signal_in_mask(sig, partial_avoid_mask) && is_sig_dfl(sig)) return sig;
      }
    }
    for (int sig = SIGRTMAX; sig >= SIGRTMIN; --sig) {
      if (!signal_in_mask(sig, partial_avoid_mask) && is_sig_dfl(sig)) return sig;
    }
  }
  if (lo <= hi) {
    for (int sig = hi; sig >= lo; --sig) {
      if (is_sig_dfl(sig)) return sig;
    }
  }
  for (int sig = SIGRTMAX; sig >= SIGRTMIN; --sig) {
    if (is_sig_dfl(sig)) return sig;
  }
  return -1;
}

[[nodiscard]] long send_tgkill(pid_t pid, pid_t tid, int sig) {
#if defined(__linux__) && \
    (defined(__arm__) || defined(__aarch64__) || defined(__x86_64__) || defined(__i386__))
  return raw_sys::raw_call6(__NR_tgkill, static_cast<uintptr_t>(pid), static_cast<uintptr_t>(tid),
                            static_cast<uintptr_t>(sig));
#else
  (void)pid;
  (void)tid;
  (void)sig;
  return -ENOSYS;
#endif
}

[[nodiscard]] long send_quiesce_signal(pid_t pid, pid_t tid, int sig, uint32_t epoch, uid_t uid,
                                       bool* used_sigqueue,
                                       std::atomic<bool>* use_sigqueue_flag = nullptr) {
#if defined(__linux__) && defined(__NR_rt_tgsigqueueinfo) && \
    (defined(__arm__) || defined(__aarch64__) || defined(__x86_64__) || defined(__i386__))
  siginfo_t info{};
  info.si_signo = sig;
  info.si_code = SI_QUEUE;
  info.si_pid = pid;
  info.si_uid = uid;
  info.si_int = static_cast<int>(epoch);
  const long rc = raw_sys::raw_call6(__NR_rt_tgsigqueueinfo, static_cast<uintptr_t>(pid),
                                     static_cast<uintptr_t>(tid), static_cast<uintptr_t>(sig),
                                     reinterpret_cast<uintptr_t>(&info));
  if (rc == 0) {
    *used_sigqueue = true;
    return 0;
  }
  if (rc == -ESRCH) return -ESRCH;
#else
  (void)epoch;
  (void)uid;
#endif
  *used_sigqueue = false;
  if (use_sigqueue_flag != nullptr) {
    use_sigqueue_flag->store(false, std::memory_order_release);
  }
  return send_tgkill(pid, tid, sig);
}

[[nodiscard]] const char* raw_find_last_char(const char* s, char ch) noexcept {
  const char* last = nullptr;
  for (const char* p = s; *p != '\0'; ++p) {
    if (*p == ch) last = p;
  }
  return last;
}

[[nodiscard]] bool raw_contains_substr(const char* haystack, const char* needle) noexcept {
  if (haystack == nullptr || needle == nullptr || needle[0] == '\0') return false;
  for (const char* h = haystack; *h != '\0'; ++h) {
    size_t i = 0U;
    while (needle[i] != '\0' && h[i] == needle[i]) ++i;
    if (needle[i] == '\0') return true;
  }
  return false;
}

[[nodiscard]] bool is_task_zombie_or_dead(pid_t tid) noexcept {
  if (tid <= 0) return true;
  char spath[64]{"/proc/self/task/"};
  size_t pos = 16U;
  char digits[20]{};
  size_t dlen = 0U;
  unsigned long v = static_cast<unsigned long>(tid);
  while (v != 0UL && dlen < sizeof(digits)) {
    digits[dlen++] = static_cast<char>('0' + (v % 10UL));
    v /= 10UL;
  }
  while (dlen != 0U && pos + 6U < sizeof(spath)) {
    spath[pos++] = digits[--dlen];
  }
  raw_sys::raw_copy_bytes(spath + pos, "/stat", 6U);
  const int fd = raw_sys::sys_openat_ro(spath);
  if (fd < 0) return false;
  char buf[256];
  buf[0] = '\0';
  const ssize_t n = raw_sys::sys_read(fd, buf, sizeof(buf) - 1U);
  (void)raw_sys::sys_close(fd);
  if (n <= 0) return false;
  buf[static_cast<size_t>(n)] = '\0';
  const char* rparen = raw_find_last_char(buf, ')');
  if (rparen == nullptr) return false;
  const char* p = rparen + 1;
  while (*p == ' ') ++p;
  return *p == 'Z' || *p == 'X' || *p == 'x';
}

[[nodiscard]] bool raw_cstr_eq(const char* a, const char* b) noexcept {
  if (a == nullptr || b == nullptr) return false;
  size_t i = 0U;
  while (a[i] != '\0' && b[i] != '\0') {
    if (a[i] != b[i]) return false;
    ++i;
  }
  return a[i] == b[i];
}

[[nodiscard]] bool raw_cstr_starts_with(const char* s, const char* prefix) noexcept {
  if (s == nullptr || prefix == nullptr) return false;
  for (size_t i = 0U; prefix[i] != '\0'; ++i) {
    if (s[i] != prefix[i]) return false;
  }
  return true;
}

}  // namespace

bool is_known_non_primary_stack_vma(const char* path) noexcept {
  if (path == nullptr || path[0] == '\0') return false;
  return quiesce_detail::raw_contains_substr(path, "signal") ||
         quiesce_detail::raw_contains_substr(path, "altstack") ||
         quiesce_detail::raw_contains_substr(path, "malloc") ||
         quiesce_detail::raw_contains_substr(path, "scudo") ||
         quiesce_detail::raw_cstr_eq(path, "[heap]");
}

bool is_verified_android_primary_stack_vma(const char* path) noexcept {
  if (path == nullptr || path[0] == '\0' || is_known_non_primary_stack_vma(path)) return false;
  return quiesce_detail::raw_cstr_eq(path, "[stack]") ||
         quiesce_detail::raw_cstr_starts_with(path, "[stack:") ||
         quiesce_detail::raw_contains_substr(path, "stack_and_tls");
}

bool query_peer_sig_blk(pid_t tid, uint64_t* out_sig_blk, char* out_state) noexcept {
  if (tid <= 0 || out_sig_blk == nullptr) return false;
  char path[64]{"/proc/self/task/"};
  size_t pos = 16U;
  char digits[20]{};
  size_t dlen = 0U;
  unsigned long v = static_cast<unsigned long>(tid);
  while (v != 0UL && dlen < sizeof(digits)) {
    digits[dlen++] = static_cast<char>('0' + (v % 10UL));
    v /= 10UL;
  }
  while (dlen != 0U && pos + 8U < sizeof(path)) {
    path[pos++] = digits[--dlen];
  }
  raw_sys::raw_copy_bytes(path + pos, "/status", 8U);
  const int fd = raw_sys::sys_openat_ro(path);
  if (fd < 0) return false;
  char buf[4096];
  buf[0] = '\0';
  size_t total = 0U;
  while (total + 1U < sizeof(buf)) {
    const ssize_t n = raw_sys::sys_read(fd, buf + total, (sizeof(buf) - 1U) - total);
    if (n <= 0) break;
    total += static_cast<size_t>(n);
  }
  (void)raw_sys::sys_close(fd);
  if (total == 0U) return false;
  buf[total] = '\0';

  char state_ch = '\0';
  uint64_t sig_blk = 0ULL;
  bool have_sig_blk = false;
  for (size_t i = 0U; i < total;) {
    const size_t line_start = i;
    while (i < total && buf[i] != '\n') ++i;
    const size_t line_len = i - line_start;
    if (i < total && buf[i] == '\n') ++i;
    const char* line = buf + line_start;
    if (state_ch == '\0' && line_len > 7U && raw_sys::raw_bytes_equal(line, "State:\t", 7U)) {
      const char* p = line + 7U;
      while (*p == ' ' || *p == '\t') ++p;
      state_ch = *p;
    } else if (!have_sig_blk && line_len > 8U && raw_sys::raw_bytes_equal(line, "SigBlk:\t", 8U)) {
      const char* p = line + 8U;
      while (*p == ' ' || *p == '\t') ++p;
      const char* next = nullptr;
      if (bounds_detail::parse_hex_u64(p, &sig_blk, &next)) {
        have_sig_blk = true;
        if (state_ch != '\0' || out_state == nullptr) break;
      }
    }
  }
  if (!have_sig_blk) return false;
  *out_sig_blk = sig_blk;
  if (out_state != nullptr) *out_state = state_ch;
  return true;
}

bool is_peer_sleeping_with_sig_blocked(pid_t tid, int sig) noexcept {
  if (tid <= 0 || sig <= 0 || sig > 64) return false;
  char state_ch = '\0';
  uint64_t sig_blk = 0ULL;
  if (!query_peer_sig_blk(tid, &sig_blk, &state_ch)) return false;
  if (state_ch != 'S') return false;
  return signal_in_mask(sig, sig_blk);
}

namespace {

[[nodiscard]] bool list_peer_tids(pid_t self_tid, PeerTidBuffer* buf, size_t* count_out) {
  if (buf == nullptr || count_out == nullptr) return false;
#if defined(__linux__) && \
    (defined(__arm__) || defined(__aarch64__) || defined(__x86_64__) || defined(__i386__))
  const int fd = raw_sys::sys_openat_ro("/proc/self/task", O_DIRECTORY);
  if (fd < 0) return false;

  size_t count = 0;
  bool overflow = false;
  bool complete = false;
  for (;;) {
    alignas(uint64_t) uint8_t entries[2048]{};
    const long length = raw_sys::sys_getdents64(fd, entries, sizeof(entries));
    if (length == 0) {
      complete = true;
      break;
    }
    if (length < 0 || static_cast<size_t>(length) > sizeof(entries)) break;

    size_t offset = 0;
    bool valid = true;
    while (offset < static_cast<size_t>(length)) {
      const size_t avail = static_cast<size_t>(length) - offset;
      if (avail < 20U) {
        valid = false;
        break;
      }
      const size_t record = entries[offset + 16U] | (size_t{entries[offset + 17U]} << 8U);
      if (record < 20U || record > avail) {
        valid = false;
        break;
      }
      const char* d_name = reinterpret_cast<const char*>(entries + offset + 19U);
      const size_t name_max = record - 19U;
      bool has_nul = false;
      for (size_t k = 0; k != name_max; ++k) {
        if (d_name[k] == '\0') {
          has_nul = true;
          break;
        }
      }
      if (!has_nul) {
        valid = false;
        break;
      }
      pid_t tid = 0;
      if (parse_tid(d_name, &tid) && tid != self_tid && !is_task_zombie_or_dead(tid)) {
        if (count >= buf->capacity && !buf->grow(count + 1U)) {
          overflow = true;
          break;
        }
        buf->tids[count++] = tid;
      }
      offset += record;
    }
    if (!valid || overflow) break;
  }

  const int close_rc = raw_sys::sys_close(fd);
  *count_out = count;
  return complete && close_rc == 0 && !overflow;
#else
  DIR* tasks = opendir("/proc/self/task");
  if (tasks == nullptr) return false;
  size_t count = 0;
  bool overflow = false;
  while (const dirent* entry = readdir(tasks)) {
    pid_t tid = 0;
    if (!parse_tid(entry->d_name, &tid) || tid == self_tid) continue;
    if (count >= buf->capacity && !buf->grow(count + 1U)) {
      overflow = true;
      break;
    }
    buf->tids[count++] = tid;
  }
  closedir(tasks);
  *count_out = count;
  return !overflow;
#endif
}

}  // namespace

void PendingMigrationBuffer::reset() noexcept {
  if (mapped != nullptr && mapped_bytes != 0U) {
    (void)raw_sys::sys_munmap(mapped, mapped_bytes);
  }
  mapped = nullptr;
  mapped_bytes = 0U;
  items = inline_items;
  capacity = kInlineCap;
  count = 0U;
}

bool PendingMigrationBuffer::push(const PendingMigration& m) noexcept {
  if (count >= capacity) {
    if (capacity >= kMaxDynamicPeerThreads) return false;
    size_t new_cap = capacity * 2U;
    if (new_cap > kMaxDynamicPeerThreads) new_cap = kMaxDynamicPeerThreads;
    const size_t ps = raw_sys::page_size();
    const size_t bytes = ((new_cap * sizeof(PendingMigration)) + ps - 1U) & ~(ps - 1U);
    void* mem = raw_sys::sys_mmap(nullptr, bytes, PROT_READ | PROT_WRITE,
                                  MAP_PRIVATE | MAP_ANONYMOUS, -1, 0U);
    if (mem == MAP_FAILED) return false;
    auto* next_items = static_cast<PendingMigration*>(mem);
    raw_sys::raw_copy_bytes(next_items, items, count * sizeof(PendingMigration));
    if (mapped != nullptr && mapped_bytes != 0U) {
      (void)raw_sys::sys_munmap(mapped, mapped_bytes);
    }
    mapped = mem;
    mapped_bytes = bytes;
    items = next_items;
    capacity = new_cap;
  }
  items[count++] = m;
  return true;
}

QuiesceState& state() {
  static QuiesceState instance;
  return instance;
}

uint64_t total_pc_migrations() noexcept {
  return state().total_pc_migrations.load(std::memory_order_acquire);
}

bool ensure_paused_capacity_locked(QuiesceState& st, uint32_t min_cap) noexcept {
  if (min_cap <= kInlineRecordedPeers) {
    if (st.dyn_paused == nullptr) {
      st.active_paused.store(st.inline_paused, std::memory_order_release);
      st.active_paused_cap.store(kInlineRecordedPeers, std::memory_order_release);
      return true;
    }
    st.active_paused.store(st.dyn_paused, std::memory_order_release);
    st.active_paused_cap.store(st.dyn_paused_cap, std::memory_order_release);
    return true;
  }
  if (min_cap > static_cast<uint32_t>(kMaxDynamicPeerThreads)) {
    min_cap = static_cast<uint32_t>(kMaxDynamicPeerThreads);
  }
  if (st.dyn_paused != nullptr && st.dyn_paused_cap >= min_cap) {
    st.active_paused.store(st.dyn_paused, std::memory_order_release);
    st.active_paused_cap.store(st.dyn_paused_cap, std::memory_order_release);
    return true;
  }
  uint32_t new_cap = kInlineRecordedPeers * 2U;
  while (new_cap < min_cap && new_cap < static_cast<uint32_t>(kMaxDynamicPeerThreads)) {
    new_cap *= 2U;
  }
  if (new_cap > static_cast<uint32_t>(kMaxDynamicPeerThreads)) {
    new_cap = static_cast<uint32_t>(kMaxDynamicPeerThreads);
  }
  const size_t ps = raw_sys::page_size();
  const size_t raw_bytes = static_cast<size_t>(new_cap) * sizeof(PausedPeerFrame);
  const size_t bytes = (raw_bytes + ps - 1U) & ~(ps - 1U);
  if (st.in_handler.load(std::memory_order_acquire) != 0U) return false;
  void* mem = raw_sys::sys_mmap(nullptr, bytes, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS,
                                -1, 0U);
  if (mem == MAP_FAILED) return false;
  if (st.dyn_paused != nullptr && st.dyn_paused_bytes != 0U) {
    (void)raw_sys::sys_munmap(st.dyn_paused, st.dyn_paused_bytes);
  }
  st.dyn_paused = static_cast<PausedPeerFrame*>(mem);
  st.dyn_paused_bytes = bytes;
  st.dyn_paused_cap = new_cap;
  st.active_paused.store(st.dyn_paused, std::memory_order_release);
  st.active_paused_cap.store(st.dyn_paused_cap, std::memory_order_release);
  return true;
}

void release_dynamic_paused_locked(QuiesceState& st) noexcept {
  st.active_paused.store(nullptr, std::memory_order_release);
  st.active_paused_cap.store(0U, std::memory_order_release);
  if (st.dyn_paused != nullptr && st.dyn_paused_bytes != 0U) {
    (void)raw_sys::sys_munmap(st.dyn_paused, st.dyn_paused_bytes);
    st.dyn_paused = nullptr;
    st.dyn_paused_bytes = 0U;
    st.dyn_paused_cap = 0U;
  }
}

void apply_pc_redirect(void* raw_uctx, uintptr_t dst_pc, uint32_t flags) noexcept {
  if (raw_uctx == nullptr || dst_pc == 0U) return;
#if defined(__aarch64__) && defined(__linux__)
  auto* uc = static_cast<ucontext_t*>(raw_uctx);
  uc->uc_mcontext.pc = static_cast<uint64_t>(dst_pc);
  if ((flags & kRelocClearBtype) != 0U) {
    uc->uc_mcontext.pstate &= ~uint64_t{0x00000c00U};
  }
#elif defined(__arm__) && defined(__linux__)
  auto* uc = static_cast<ucontext_t*>(raw_uctx);
  constexpr unsigned long kPsrTBit = 1UL << 5U;
  constexpr unsigned long kPsrItMask = 0x0600fc00UL;
  uc->uc_mcontext.arm_pc = static_cast<unsigned long>(dst_pc & ~uintptr_t{1});
  if ((dst_pc & 1U) != 0U) {
    uc->uc_mcontext.arm_cpsr |= kPsrTBit;
  } else {
    uc->uc_mcontext.arm_cpsr &= ~kPsrTBit;
  }
  if ((flags & kRelocClearIt) != 0U) {
    uc->uc_mcontext.arm_cpsr &= ~kPsrItMask;
  }
#elif defined(__x86_64__) && defined(__linux__)
  (void)flags;
  auto* uc = static_cast<ucontext_t*>(raw_uctx);
  uc->uc_mcontext.gregs[REG_RIP] = static_cast<greg_t>(dst_pc);
#elif defined(__i386__) && defined(__linux__)
  (void)flags;
  auto* uc = static_cast<ucontext_t*>(raw_uctx);
  uc->uc_mcontext.gregs[REG_EIP] = static_cast<greg_t>(dst_pc);
#else
  (void)flags;
#endif
}

bool tid_alive(pid_t pid, pid_t tid) {
  const long rc = send_tgkill(pid, tid, 0);
  if (rc == -ESRCH) return false;
  return !is_task_zombie_or_dead(tid);
}

}  // namespace quiesce_detail

bool QuiesceGuard::acquire(uintptr_t guard_start, uintptr_t guard_end, uintptr_t ret_guard_start,
                           uintptr_t ret_guard_end, const quiesce_detail::PcRelocEntry* relocs,
                           size_t reloc_count) {
  quiesce_detail::GuardRange single{};
  single.start = guard_start;
  single.end = guard_end;
  single.ret_start = ret_guard_start;
  single.ret_end = ret_guard_end;
  single.relocs = relocs;
  single.reloc_count = reloc_count;
  single.allow_pc_migration = relocs != nullptr && reloc_count != 0U;
  const bool has_any = (guard_start < guard_end) || (ret_guard_start < ret_guard_end);
  return acquire_impl(has_any ? &single : nullptr, has_any ? 1U : 0U);
}

bool QuiesceGuard::acquire_batch(const quiesce_detail::GuardRange* ranges, size_t count) {
  return acquire_impl(ranges, count);
}

bool QuiesceGuard::arm_prepared_migrations(size_t max_peers) noexcept {
  if (locked_ || acquired_ || paused_ || prepared_mode_ != PreparedMode::kLegacy ||
      max_peers == 0U || max_peers > quiesce_detail::kMaxDynamicPeerThreads)
    return false;
  // Management only, before acquire/any peer is paused. Fill every eventual
  // entry so dynamic capacity and backing pages are already present.
  pending_migrations_.clear();
  for (size_t i = 0U; i != max_peers; ++i) {
    if (!pending_migrations_.push({0U, 0U, 0U})) {
      pending_migrations_.reset();
      return false;
    }
  }
  pending_migrations_.clear();
  prepared_budget_ = max_peers;
  prepared_mode_ = PreparedMode::kArmed;
  return true;
}

bool QuiesceGuard::prepared_context_valid() const noexcept {
  return acquired_ && locked_ && guard_generation_ != 0U && owner_pid_ > 0 && owner_tid_ > 0 &&
         owner_pid_ == raw_sys::sys_getpid() && owner_tid_ == raw_sys::sys_gettid();
}

bool QuiesceGuard::prepared_peer_valid(
    const quiesce_detail::PausedPeerIdentity& peer) const noexcept {
  if (!prepared_context_valid() || !paused_ || peer.guard_generation != guard_generation_ ||
      peer.process_id != owner_pid_ || peer.guard_tid != owner_tid_ || peer.epoch != epoch_ ||
      peer.tid <= 0 || peer.native_context == nullptr)
    return false;
  const auto& st = quiesce_detail::state();
  const auto* records = st.active_paused.load(std::memory_order_acquire);
  const uint32_t count = st.paused_count.load(std::memory_order_acquire);
  const uint32_t capacity = st.active_paused_cap.load(std::memory_order_acquire);
  if (records == nullptr || count > capacity || peer.peer_index >= count ||
      st.active_epoch.load(std::memory_order_acquire) != epoch_ ||
      st.paused_overflow.load(std::memory_order_acquire) != 0U)
    return false;
  const auto& record = records[peer.peer_index];
  return record.epoch.load(std::memory_order_acquire) == peer.epoch &&
         record.tid.load(std::memory_order_relaxed) == peer.tid &&
         record.pc.load(std::memory_order_relaxed) == peer.source_pc &&
         record.sp.load(std::memory_order_relaxed) == peer.source_sp &&
         record.uctx.load(std::memory_order_relaxed) == peer.native_context &&
         record.arch_flags.load(std::memory_order_relaxed) == peer.arch_flags &&
         quiesce_detail::context_pc(peer.native_context) == peer.source_pc &&
         quiesce_detail::context_sp(peer.native_context) == peer.source_sp &&
         quiesce_detail::context_arch_flags(peer.native_context) == peer.arch_flags;
}

namespace {
bool prepared_destination_valid(uintptr_t destination, uint32_t flags) noexcept {
  if (destination == 0U) return false;
#if defined(__aarch64__)
  return (destination & 3U) == 0U && (flags & ~quiesce_detail::kRelocClearBtype) == 0U;
#elif defined(__arm__)
  return (flags & ~quiesce_detail::kRelocClearIt) == 0U &&
         ((destination & 1U) != 0U || (destination & 3U) == 0U);
#else
  return flags == 0U;
#endif
}
}  // namespace

void QuiesceGuard::for_each_prepared_peer_erased(
    void (*emit)(const quiesce_detail::PausedPeerIdentity&, void*) noexcept,
    void* context) const noexcept {
  if (emit == nullptr || !prepared_context_valid() || !paused_ ||
      (prepared_mode_ != PreparedMode::kPreparing && prepared_mode_ != PreparedMode::kSealed))
    return;
  const auto& st = quiesce_detail::state();
  const auto* records = st.active_paused.load(std::memory_order_acquire);
  const uint32_t count = st.paused_count.load(std::memory_order_acquire);
  const uint32_t capacity = st.active_paused_cap.load(std::memory_order_acquire);
  if (records == nullptr || count > capacity) return;
  for (uint32_t index = 0U; index != count; ++index) {
    const auto& record = records[index];
    quiesce_detail::PausedPeerIdentity peer{};
    peer.guard_generation = guard_generation_;
    peer.process_id = owner_pid_;
    peer.guard_tid = owner_tid_;
    peer.epoch = epoch_;
    peer.peer_index = index;
    peer.tid = record.tid.load(std::memory_order_relaxed);
    peer.source_pc = record.pc.load(std::memory_order_relaxed);
    peer.source_sp = record.sp.load(std::memory_order_relaxed);
    peer.native_context = record.uctx.load(std::memory_order_relaxed);
    peer.arch_flags = record.arch_flags.load(std::memory_order_relaxed);
    if (prepared_peer_valid(peer)) emit(peer, context);
  }
}

quiesce_detail::BindPeerResult QuiesceGuard::try_bind_prepared_peer(
    const quiesce_detail::PausedPeerIdentity& peer, uintptr_t expected_previous_destination,
    uintptr_t destination, uint32_t flags, quiesce_detail::PreparedPeerBinding* output) noexcept {
  using Result = quiesce_detail::BindPeerResult;
  if (prepared_mode_ != PreparedMode::kPreparing) return Result::kAlreadySealedOrCommitted;
  if (!prepared_peer_valid(peer)) return Result::kStaleIdentity;
  if (output == nullptr || !prepared_destination_valid(destination, flags))
    return Result::kInvalidDestination;
#if defined(__arm__)
  if (((peer.arch_flags & (1ULL << 5U)) != 0U) != ((destination & 1U) != 0U))
    return Result::kInvalidDestination;
#endif
  auto& st = quiesce_detail::state();
  const auto* records = st.active_paused.load(std::memory_order_acquire);
  if (records[peer.peer_index].redirect_pc.load(std::memory_order_acquire) != 0U)
    return Result::kAlreadySealedOrCommitted;
  quiesce_detail::PendingMigration* selected = nullptr;
  for (size_t i = 0U; i != pending_migrations_.count; ++i) {
    auto& pending = pending_migrations_.items[i];
    if (pending.peer_index != peer.peer_index) continue;
    if (selected != nullptr) return Result::kNotStaged;
    selected = &pending;
  }
  if (selected == nullptr) return Result::kNotStaged;
  auto& pending = *selected;
  if (pending.binding_generation == 0U) {
    if (pending.dst_pc != expected_previous_destination) return Result::kDestinationConflict;
    if (next_binding_generation_ == UINT64_MAX) return Result::kCapacity;
    pending.prepared_peer = peer;
    pending.previous_destination = pending.dst_pc;
    pending.previous_flags = pending.flags;
    pending.binding_generation = ++next_binding_generation_;
    pending.dst_pc = destination;
    pending.flags = flags;
  } else if (pending.previous_destination != expected_previous_destination ||
             pending.dst_pc != destination || pending.flags != flags) {
    return Result::kDestinationConflict;
  }
  output->peer = pending.prepared_peer;
  output->binding_generation = pending.binding_generation;
  output->previous_destination = pending.previous_destination;
  output->prepared_destination = pending.dst_pc;
  output->flags = pending.flags;
  output->previous_flags = pending.previous_flags;
  return Result::kReady;
}

bool QuiesceGuard::seal_prepared_batch(size_t expected_count) noexcept {
  if (!prepared_context_valid() ||
      (prepared_mode_ != PreparedMode::kPreparing && prepared_mode_ != PreparedMode::kSealed) ||
      pending_migrations_.count != expected_count || expected_count > prepared_budget_)
    return false;
  for (size_t i = 0U; i != pending_migrations_.count; ++i) {
    const auto& pending = pending_migrations_.items[i];
    if (pending.binding_generation == 0U || !prepared_peer_valid(pending.prepared_peer) ||
        pending.prepared_peer.peer_index != pending.peer_index ||
        !prepared_destination_valid(pending.dst_pc, pending.flags))
      return false;
  }
  prepared_mode_ = PreparedMode::kSealed;
  return true;
}

bool QuiesceGuard::cancel_prepared_batch_before_commit() noexcept {
  if (!prepared_context_valid()) return false;
  if (prepared_mode_ == PreparedMode::kCancelled) return true;
  if (prepared_mode_ != PreparedMode::kPreparing && prepared_mode_ != PreparedMode::kSealed &&
      prepared_mode_ != PreparedMode::kBlocked)
    return false;
  const auto& st = quiesce_detail::state();
  const auto* records = st.active_paused.load(std::memory_order_acquire);
  const uint32_t capacity = st.active_paused_cap.load(std::memory_order_acquire);
  for (size_t i = 0U; i != pending_migrations_.count; ++i) {
    const auto index = pending_migrations_.items[i].peer_index;
    if (records == nullptr || index >= capacity ||
        records[index].redirect_pc.load(std::memory_order_acquire) != 0U)
      return false;
  }
  // Terminal for this acquisition. Never restore an executable raw-PC fallback.
  prepared_mode_ = PreparedMode::kCancelled;
  return true;
}

bool QuiesceGuard::begin_prepared_commit() noexcept {
  if (prepared_mode_ == PreparedMode::kLegacy) return true;
  if (!prepared_context_valid()) return false;
  if (prepared_mode_ == PreparedMode::kPreparing) {
    prepared_mode_ = PreparedMode::kBlocked;
    return false;
  }
  if (prepared_mode_ != PreparedMode::kSealed && prepared_mode_ != PreparedMode::kCommitted)
    return false;
  // Every full/range commit attempt closes the writer, including an empty range.
  prepared_mode_ = PreparedMode::kCommitted;
  return true;
}

size_t QuiesceGuard::commit_migrations() noexcept {
  if (!begin_prepared_commit()) return 0U;
  if (!acquired_ || !paused_ || migrations_committed_ || pending_migrations_.count == 0U) {
    return 0U;
  }
  quiesce_detail::QuiesceState& st = quiesce_detail::state();
  quiesce_detail::PausedPeerFrame* arr = st.active_paused.load(std::memory_order_acquire);
  const uint32_t cap = st.active_paused_cap.load(std::memory_order_acquire);
  if (arr == nullptr) return 0U;
  size_t applied = 0U;
  for (size_t i = 0U; i != pending_migrations_.count; ++i) {
    const quiesce_detail::PendingMigration& m = pending_migrations_.items[i];
    if (m.peer_index < cap && m.dst_pc != 0U) {
      if (prepared_mode_ != PreparedMode::kLegacy &&
          arr[m.peer_index].redirect_pc.load(std::memory_order_acquire) != 0U)
        continue;
      arr[m.peer_index].redirect_flags.store(m.flags, std::memory_order_relaxed);
      arr[m.peer_index].redirect_pc.store(m.dst_pc, std::memory_order_release);
      ++applied;
    }
  }
  migrations_committed_ = true;
  if (applied != 0U) {
    st.total_pc_migrations.fetch_add(static_cast<uint64_t>(applied), std::memory_order_relaxed);
  }
  return applied;
}

size_t QuiesceGuard::commit_migrations_for_range(uintptr_t start, uintptr_t end) noexcept {
  if (!begin_prepared_commit()) return 0U;
  if (!acquired_ || !paused_ || start >= end || pending_migrations_.count == 0U) {
    return 0U;
  }
  quiesce_detail::QuiesceState& st = quiesce_detail::state();
  quiesce_detail::PausedPeerFrame* arr = st.active_paused.load(std::memory_order_acquire);
  const uint32_t cap = st.active_paused_cap.load(std::memory_order_acquire);
  if (arr == nullptr) return 0U;
  size_t applied = 0U;
  for (size_t i = 0U; i != pending_migrations_.count; ++i) {
    const quiesce_detail::PendingMigration& m = pending_migrations_.items[i];
    if (m.peer_index >= cap || m.dst_pc == 0U) continue;
    if (arr[m.peer_index].redirect_pc.load(std::memory_order_relaxed) != 0U) continue;
    uintptr_t ppc = arr[m.peer_index].pc.load(std::memory_order_relaxed);
#if defined(__arm__)
    ppc &= ~uintptr_t{1};
#endif
    if (ppc >= start && ppc < end) {
      arr[m.peer_index].redirect_flags.store(m.flags, std::memory_order_relaxed);
      arr[m.peer_index].redirect_pc.store(m.dst_pc, std::memory_order_release);
      ++applied;
    }
  }
  if (applied != 0U) {
    st.total_pc_migrations.fetch_add(static_cast<uint64_t>(applied), std::memory_order_relaxed);
  }
  return applied;
}

size_t QuiesceGuard::count_staged_migrations_for_range(uintptr_t start,
                                                       uintptr_t end) const noexcept {
  if (!acquired_ || !paused_ || start >= end || pending_migrations_.count == 0U ||
      prepared_mode_ == PreparedMode::kCancelled || prepared_mode_ == PreparedMode::kBlocked) {
    return 0U;
  }
  const quiesce_detail::QuiesceState& st = quiesce_detail::state();
  const quiesce_detail::PausedPeerFrame* arr = st.active_paused.load(std::memory_order_acquire);
  const uint32_t cap = st.active_paused_cap.load(std::memory_order_acquire);
  if (arr == nullptr) return 0U;
  size_t count = 0U;
  for (size_t i = 0U; i != pending_migrations_.count; ++i) {
    const quiesce_detail::PendingMigration& m = pending_migrations_.items[i];
    if (m.peer_index >= cap || m.dst_pc == 0U) continue;
    if (arr[m.peer_index].redirect_pc.load(std::memory_order_relaxed) != 0U) continue;
    uintptr_t ppc = arr[m.peer_index].pc.load(std::memory_order_relaxed);
#if defined(__arm__)
    ppc &= ~uintptr_t{1};
#endif
    if (ppc >= start && ppc < end) ++count;
  }
  return count;
}

void QuiesceGuard::for_each_paused_peer_erased(void (*emit)(pid_t, uintptr_t, uintptr_t, uintptr_t,
                                                            const void*, bool, void*) noexcept,
                                               void* ctx) const noexcept {
  if (!acquired_ || emit == nullptr) return;
  quiesce_detail::QuiesceState& st = quiesce_detail::state();
  if (st.paused_overflow.load(std::memory_order_acquire) != 0U) return;
  const uint32_t pcnt = st.paused_count.load(std::memory_order_acquire);
  const quiesce_detail::PausedPeerFrame* arr = st.active_paused.load(std::memory_order_acquire);
  const uint32_t pcap = st.active_paused_cap.load(std::memory_order_acquire);
  if (arr == nullptr || pcnt > pcap) return;
  for (uint32_t p = 0U; p != pcnt; ++p) {
    if (arr[p].epoch.load(std::memory_order_acquire) != epoch_) continue;
    const pid_t tid = arr[p].tid.load(std::memory_order_relaxed);
    const uintptr_t sp = arr[p].sp.load(std::memory_order_relaxed);
    const uintptr_t pc = arr[p].pc.load(std::memory_order_relaxed);
    const uintptr_t lr = arr[p].lr.load(std::memory_order_relaxed);
    const void* uctx = arr[p].uctx.load(std::memory_order_relaxed);
    const bool on_alt = arr[p].on_altstack.load(std::memory_order_relaxed) != 0U;
    if (tid > 0) emit(tid, sp, pc, lr, uctx, on_alt, ctx);
  }
}

bool QuiesceGuard::frozen_stacks_hit_ret_guard(const quiesce_detail::QuiesceState& st,
                                               const quiesce_detail::GuardRange* ranges,
                                               size_t range_count) const noexcept {
  bool need_scan = false;
  if (ranges != nullptr) {
    for (size_t i = 0; i != range_count; ++i) {
      if (ranges[i].ret_start < ranges[i].ret_end) {
        need_scan = true;
        break;
      }
    }
  }
  if (!need_scan) return false;

  const uint32_t total = st.paused_count.load(std::memory_order_acquire);
  const quiesce_detail::PausedPeerFrame* arr = st.active_paused.load(std::memory_order_acquire);
  const uint32_t cap = st.active_paused_cap.load(std::memory_order_acquire);
  if (arr == nullptr || total > cap) return true;
  const size_t ps = raw_sys::page_size();
  auto hits_ret = [&](uintptr_t raw_val) noexcept -> bool {
    if (raw_val == 0U) return false;
    uintptr_t code_pc = strip_pac_insn_ptr(raw_val);
#if defined(__arm__)
    code_pc &= ~uintptr_t{1};
#endif
    for (size_t i = 0; i != range_count; ++i) {
      if (ranges[i].ret_start < ranges[i].ret_end && code_pc >= ranges[i].ret_start &&
          code_pc < ranges[i].ret_end) {
        return true;
      }
    }
    return false;
  };

  for (uint32_t p = 0; p != total; ++p) {
    if (arr[p].epoch.load(std::memory_order_acquire) != epoch_) continue;
    if (arr[p].on_altstack.load(std::memory_order_relaxed) != 0U) return true;
    const uintptr_t sp = arr[p].sp.load(std::memory_order_relaxed);
    if (hits_ret(arr[p].lr.load(std::memory_order_relaxed))) return true;
    if (sp == 0U) return true;
    bounds_detail::ParsedVma vma;
    raw_sys::raw_zero_bytes(&vma, sizeof(vma));
    const uintptr_t aligned_sp = sp & ~(sizeof(uintptr_t) - 1U);
    constexpr size_t kMaxStackScanBytes = 8388608U;
    uintptr_t scan_end = aligned_sp <= UINTPTR_MAX - kMaxStackScanBytes
                             ? aligned_sp + kMaxStackScanBytes
                             : UINTPTR_MAX;
    if (!bounds_detail::query_covering_vma(aligned_sp, &vma)) return true;
    const bool external_frame = arr[p].uctx.load(std::memory_order_relaxed) == nullptr;
    if (vma.path[0] != '\0' && (quiesce_detail::raw_contains_substr(vma.path, "signal") ||
                                quiesce_detail::raw_contains_substr(vma.path, "altstack"))) {
      return true;
    }
    if (external_frame) {
      if (quiesce_detail::is_known_non_primary_stack_vma(vma.path)) return true;
#if defined(__ANDROID__)
      if (!quiesce_detail::is_verified_android_primary_stack_vma(vma.path)) return true;
#endif
    }
    const uintptr_t vma_hi = raw_sys::clamp_stack_vma_end(vma.begin, vma.end, aligned_sp);
    if (vma_hi < scan_end) {
      scan_end = vma_hi;
    }
    raw_sys::ScopedMteTagCheckOverride mte_tco;
    uintptr_t cur = aligned_sp;
    while (cur <= scan_end - sizeof(uintptr_t)) {
      const size_t rem = ps - (cur & (ps - 1U));
      const uintptr_t page_end = cur <= UINTPTR_MAX - rem ? cur + rem : UINTPTR_MAX;
      const uintptr_t chunk_end = page_end < scan_end ? page_end : scan_end;
      bool hit = false;
      const bool ok = sig_guard::guarded_run_no_plt([&]() noexcept {
        for (uintptr_t a = cur; a <= chunk_end - sizeof(uintptr_t); a += sizeof(uintptr_t)) {
          const uintptr_t word = raw_sys::raw_load_untagged_uptr(a);
          if (hits_ret(word)) {
            hit = true;
            return;
          }
          if (UINTPTR_MAX - a < sizeof(uintptr_t)) break;
        }
      });
      if (hit || !ok) return true;
      if (chunk_end <= cur) break;
      cur = chunk_end;
    }
  }
  return false;
}

bool QuiesceGuard::evaluate_pc_conflicts_and_stage(const quiesce_detail::QuiesceState& st,
                                                   const quiesce_detail::GuardRange* ranges,
                                                   size_t range_count) noexcept {
  pending_migrations_.clear();
  if (ranges == nullptr || range_count == 0U) return true;

  const uint32_t total = st.paused_count.load(std::memory_order_acquire);
  const quiesce_detail::PausedPeerFrame* arr = st.active_paused.load(std::memory_order_acquire);
  const uint32_t cap = st.active_paused_cap.load(std::memory_order_acquire);
  if (arr == nullptr || total > cap) return false;
  bool any_pc_range = false;
  for (size_t r = 0U; r != range_count; ++r) {
    if (ranges[r].start < ranges[r].end) {
      any_pc_range = true;
      break;
    }
  }

  for (uint32_t p = 0U; p != total; ++p) {
    if (arr[p].epoch.load(std::memory_order_acquire) != epoch_) continue;
    const uintptr_t pc = arr[p].pc.load(std::memory_order_relaxed);
    if (pc == 0U) {
      if (any_pc_range) {
        pending_migrations_.clear();
        return false;
      }
      continue;
    }
    for (size_t r = 0U; r != range_count; ++r) {
      const quiesce_detail::GuardRange& gr = ranges[r];
      if (gr.start >= gr.end || pc < gr.start || pc >= gr.end) continue;
      if (!gr.allow_pc_migration || gr.relocs == nullptr || gr.reloc_count == 0U ||
          arr[p].uctx.load(std::memory_order_relaxed) == nullptr) {
        pending_migrations_.clear();
        return false;
      }
#if defined(__arm__)
      constexpr uint64_t kPsrItMask = 0x0600fc00ULL;
      const uint64_t cpsr = arr[p].arch_flags.load(std::memory_order_relaxed);
      if ((cpsr & kPsrItMask) != 0ULL) {
        pending_migrations_.clear();
        return false;
      }
#endif
      bool matched = false;
      for (size_t k = 0U; k != gr.reloc_count; ++k) {
        if (gr.relocs[k].src_pc == pc && gr.relocs[k].dst_pc != 0U) {
#if defined(__arm__)
          const bool thread_is_thumb = (cpsr & (1ULL << 5U)) != 0ULL;
          const bool dst_is_thumb = (gr.relocs[k].dst_pc & 1U) != 0U;
          if (thread_is_thumb != dst_is_thumb) {
            pending_migrations_.clear();
            return false;
          }
#endif
          if ((prepared_mode_ != PreparedMode::kLegacy &&
               (pending_migrations_.count >= prepared_budget_ ||
                pending_migrations_.count >= pending_migrations_.capacity)) ||
              !pending_migrations_.push({p, gr.relocs[k].dst_pc, gr.relocs[k].flags})) {
            pending_migrations_.clear();
            return false;
          }
          matched = true;
          break;
        }
      }
      if (!matched) {
        pending_migrations_.clear();
        return false;
      }
      break;
    }
  }
  return true;
}

void QuiesceGuard::release_external_peers() noexcept {
  if (!ext_active_) return;
  const bool in_fork_child = owner_pid_ > 0 && owner_pid_ != raw_sys::sys_getpid();
  yukiihook_c_resume_peers_fn resume_fn = ext_resume_;
  void* user_data = ext_user_data_;
  const uint64_t session = ext_session_;
  ext_active_ = false;
  ext_session_ = 0ULL;
  ext_resume_ = nullptr;
  ext_user_data_ = nullptr;
  if (!in_fork_child && resume_fn != nullptr && session != 0ULL) {
    resume_fn(session, user_data);
  }
}

bool QuiesceGuard::acquire_impl(const quiesce_detail::GuardRange* ranges, size_t range_count) {
  signal_context_unverified_ = false;
  if (acquired_) return false;
  // Pre-install fault probe handlers and MTE detection before pausing any peer threads so code
  // inside QuiesceGuard never enters libc sigaction / Android ART libsigchain.
  (void)sig_guard::ensure_installed();
  (void)raw_sys::cpu_supports_mte();

  // Resolve backend quiescer before acquiring QuiesceState::mutex to preserve lock ordering.
  const detail::ActivePeerQuiescer quiescer = detail::resolve_active_peer_quiescer();

  quiesce_detail::QuiesceState& st = quiesce_detail::state();
  st.mutex.lock();
  locked_ = true;
  // Finish an owned temporary disposition before another epoch can send.
  if (st.ignore_installed_for_restore) {
    if (st.in_handler.load(std::memory_order_acquire) == 0U)
      quiesce_detail::uninstall_quiesce_signal_locked(st);
    if (st.ignore_installed_for_restore) {
      release();
      return false;
    }
  }

  const pid_t pid = raw_sys::sys_getpid();
  const uid_t uid = raw_sys::sys_getuid();
  const pid_t self_tid = raw_sys::sys_gettid();
  owner_pid_ = pid;
  owner_tid_ = self_tid;
  guard_generation_ = st.management_generation == UINT64_MAX ? 0U : ++st.management_generation;
  if (prepared_mode_ != PreparedMode::kLegacy && guard_generation_ == 0U) {
    release();
    return false;
  }

  quiesce_detail::PeerTidBuffer initial_peers;
  size_t initial_count = 0;
  if (!quiesce_detail::list_peer_tids(self_tid, &initial_peers, &initial_count)) {
    release();
    return false;
  }
  if (initial_count == 0) {
    if (st.installed_sig > 0 && st.in_handler.load(std::memory_order_acquire) == 0) {
      quiesce_detail::uninstall_quiesce_signal_locked(st);
    }
    if (st.in_handler.load(std::memory_order_acquire) == 0) {
      quiesce_detail::release_dynamic_paused_locked(st);
    }
    acquired_ = true;
    if (prepared_mode_ == PreparedMode::kArmed) prepared_mode_ = PreparedMode::kPreparing;
    paused_ = false;
    all_entered_ = true;
    return true;
  }

  uint32_t desired_paused_cap = quiesce_detail::kInlineRecordedPeers;
  if (initial_count >= quiesce_detail::kInlineRecordedPeers) {
    const size_t padded = initial_count + (initial_count / 2U) + 64U;
    desired_paused_cap = padded > quiesce_detail::kMaxDynamicPeerThreads
                             ? static_cast<uint32_t>(quiesce_detail::kMaxDynamicPeerThreads)
                             : static_cast<uint32_t>(padded);
  }

  const uint64_t rt_all = quiesce_detail::all_rt_signals_mask();
  uint64_t full_avoid_mask = 0ULL;
  uint64_t partial_avoid_mask = 0ULL;
  for (size_t i = 0U; i != initial_count; ++i) {
    uint64_t blk = 0ULL;
    if (quiesce_detail::query_peer_sig_blk(initial_peers.tids[i], &blk)) {
      const uint64_t rt_blk = blk & rt_all;
      full_avoid_mask |= rt_blk;
      if (rt_all == 0ULL || rt_blk != rt_all) {
        partial_avoid_mask |= rt_blk;
      }
    }
  }
  if (st.installed_sig > 0 && quiesce_detail::signal_in_mask(st.installed_sig, full_avoid_mask) &&
      st.in_handler.load(std::memory_order_acquire) == 0U && !st.has_unacked_signal) {
    const int rotated = quiesce_detail::find_unused_rt_signal(full_avoid_mask, partial_avoid_mask);
    const bool improves_full =
        rotated > 0 && !quiesce_detail::signal_in_mask(rotated, full_avoid_mask);
    const bool improves_partial =
        rotated > 0 && quiesce_detail::signal_in_mask(st.installed_sig, partial_avoid_mask) &&
        !quiesce_detail::signal_in_mask(rotated, partial_avoid_mask);
    if (improves_full || improves_partial) {
      quiesce_detail::uninstall_quiesce_signal_locked(st);
    }
  }

  int sig = st.installed_sig;
  if (sig <= 0) {
    struct sigaction sa;
    raw_sys::raw_zero_bytes(&sa, sizeof(sa));
    sa.sa_sigaction = quiesce_detail::quiesce_handler;
    sigfillset(&sa.sa_mask);
    sigdelset(&sa.sa_mask, SIGSEGV);
    sigdelset(&sa.sa_mask, SIGBUS);
    sigdelset(&sa.sa_mask, SIGILL);
    sigdelset(&sa.sa_mask, SIGFPE);
    sigdelset(&sa.sa_mask, SIGTRAP);
    sigdelset(&sa.sa_mask, SIGABRT);
#ifdef SIGSYS
    sigdelset(&sa.sa_mask, SIGSYS);
#endif
    sa.sa_flags = SA_SIGINFO | SA_RESTART | SA_ONSTACK;
    for (unsigned tries = 0U; tries != 8U; ++tries) {
      const int cand = quiesce_detail::find_unused_rt_signal(full_avoid_mask, partial_avoid_mask);
      if (cand < 0) break;
      struct sigaction prev_sa;
      raw_sys::raw_zero_bytes(&prev_sa, sizeof(prev_sa));
      if (sigaction(cand, &sa, &prev_sa) != 0) continue;
      if ((prev_sa.sa_flags & SA_SIGINFO) == 0 && prev_sa.sa_handler == SIG_DFL) {
        st.old_action = prev_sa;
        st.installed_sig = cand;
        st.ignore_installed_for_restore = false;
        sig_ = cand;
#if defined(__linux__) && defined(__ANDROID__) && defined(__i386__)
        if (!quiesce_detail::kernel_handler_matches(
                cand, reinterpret_cast<uintptr_t>(&quiesce_detail::quiesce_handler))) {
          signal_context_unverified_ = true;
          release();
          return false;
        }
#endif
#if defined(__linux__) && defined(__ANDROID__) && (defined(__arm__) || defined(__i386__))
        // 32-bit Android sigset_t is only 32 bits; widen the kernel rt_sigaction mask to all
        // 64 signals so RT signals 33..64 cannot interrupt paused peers inside quiesce_handler.
        uint64_t full_mask = ~uint64_t{0ULL};
        full_mask &= ~(uint64_t{1} << (SIGSEGV - 1));
        full_mask &= ~(uint64_t{1} << (SIGBUS - 1));
        full_mask &= ~(uint64_t{1} << (SIGILL - 1));
        full_mask &= ~(uint64_t{1} << (SIGFPE - 1));
        full_mask &= ~(uint64_t{1} << (SIGTRAP - 1));
        full_mask &= ~(uint64_t{1} << (SIGABRT - 1));
#ifdef SIGSYS
        full_mask &= ~(uint64_t{1} << (SIGSYS - 1));
#endif
        if (!raw_sys::sys_arm32_widen_sigaction_mask64(cand, full_mask)) {
          // Never publish a handler that leaves high RT signals able to enter a paused peer.
          quiesce_detail::uninstall_quiesce_signal_locked(st);
          if (st.installed_sig > 0) {
            release();
            return false;
          }
          sig_ = -1;
          continue;
        }
#endif
        std::atomic_thread_fence(std::memory_order_release);
        sig = cand;
        break;
      }
      if (sigaction(cand, &prev_sa, nullptr) != 0) {
        st.old_action = prev_sa;
        st.installed_sig = cand;
        st.ignore_installed_for_restore = false;
        sig_ = cand;
        release();
        return false;
      }
    }
    if (sig <= 0) {
      release();
      return false;
    }
    st.installed_sig = sig;
  }
  sig_ = sig;
#if defined(__linux__) && (defined(__x86_64__) || defined(__i386__))
  // A readable callback context is insufficient: redirecting a delayed copy
  // cannot change the peer's real signal-return PC. Do not send under a proxy.
  if (!quiesce_detail::kernel_handler_matches(
          sig, reinterpret_cast<uintptr_t>(&quiesce_detail::quiesce_handler))) {
    signal_context_unverified_ = true;
    release();
    return false;
  }
#endif
  if (ranges != nullptr) {
    for (size_t i = 0; i != range_count; ++i) {
      if (ranges[i].ret_start < ranges[i].ret_end) {
        (void)sig_guard::ensure_installed();
        (void)raw_sys::cpu_supports_mte();
        break;
      }
    }
  }

  constexpr size_t kMaxExternalPausedPeers = 256U;
  quiesce_detail::PeerTidBuffer sent;
  quiesce_detail::PeerTidBuffer ext_peers;
  quiesce_detail::PeerTidBuffer peers;
  constexpr unsigned kMaxConflictAttempts = 5;
  unsigned conflict_attempts = 0;
  unsigned overflow_retries = 0;
  unsigned sig_blocked_retries = 0;
  while (conflict_attempts < kMaxConflictAttempts && overflow_retries < 4U) {
    if (st.in_handler.load(std::memory_order_acquire) != 0U) {
      const uint64_t drain_start = quiesce_detail::monotonic_ms();
      const uint64_t drain_deadline = drain_start + 50ULL;
      uint32_t drain_yields = 0U;
      while (st.in_handler.load(std::memory_order_acquire) != 0U) {
        const uint64_t now_ms = quiesce_detail::monotonic_ms();
        if (drain_start != 0ULL && now_ms != 0ULL) {
          if (now_ms >= drain_deadline) break;
        } else if (++drain_yields >= 8192U) {
          break;
        }
        raw_sys::sys_sched_yield();
      }
      if (st.in_handler.load(std::memory_order_acquire) != 0U) {
        release();
        return false;
      }
    }
    if (!quiesce_detail::ensure_paused_capacity_locked(st, desired_paused_cap)) {
      release();
      return false;
    }
    pending_migrations_.clear();
    migrations_committed_ = false;

    uint32_t epoch = st.active_epoch.load(std::memory_order_relaxed) + 1U;
    if (epoch == 0) epoch = 1U;
    const size_t eslot = static_cast<size_t>(epoch) & (quiesce_detail::kEpochSlots - 1U);
    epoch_ = epoch;
    st.entered[eslot].store(0U, std::memory_order_relaxed);
    st.exited[eslot].store(0U, std::memory_order_relaxed);
    st.paused_count.store(0U, std::memory_order_relaxed);
    st.paused_overflow.store(0U, std::memory_order_relaxed);
    st.use_sigqueue.store(true, std::memory_order_release);
    const uint64_t handler_entries_before = quiesce_detail::quiesce_handler_entries();
    st.active_epoch.store(epoch, std::memory_order_release);
    st.phase.store(1U, std::memory_order_release);

    size_t sent_count = 0;
    size_t ext_count = 0;
    uint32_t expected = 0;
    bool dispatch_ok = true;

    auto seen_in_ext = [&](pid_t tid) noexcept -> bool {
      for (size_t j = 0U; j != ext_count; ++j) {
        if (ext_peers.tids[j] == tid) return true;
      }
      return false;
    };

    auto append_ext_peer = [&](pid_t tid) noexcept -> bool {
      if (seen_in_ext(tid)) return true;
      if (ext_count >= kMaxExternalPausedPeers) return false;
      if (ext_count >= ext_peers.capacity && !ext_peers.grow(ext_count + 1U)) return false;
      ext_peers.tids[ext_count++] = tid;
      return true;
    };

    auto all_live_sent_paused = [&]() noexcept -> bool {
      if (st.entered[eslot].load(std::memory_order_acquire) < expected) return false;
      if (st.use_sigqueue.load(std::memory_order_acquire)) return true;
      if (st.paused_overflow.load(std::memory_order_acquire) != 0U) return true;
      const uint32_t pcnt = st.paused_count.load(std::memory_order_acquire);
      const quiesce_detail::PausedPeerFrame* arr = st.active_paused.load(std::memory_order_acquire);
      const uint32_t pcap = st.active_paused_cap.load(std::memory_order_acquire);
      if (arr == nullptr || pcnt > pcap) return false;
      for (size_t j = 0U; j != sent_count; ++j) {
        if (sent.flags[j] == 0U) continue;
        const pid_t want = sent.tids[j];
        bool found = false;
        for (uint32_t p = 0U; p != pcnt; ++p) {
          if (arr[p].epoch.load(std::memory_order_acquire) == epoch &&
              arr[p].tid.load(std::memory_order_relaxed) == want) {
            found = true;
            break;
          }
        }
        if (!found) return false;
      }
      return true;
    };

    auto all_unpaused_peers_sig_blocked_sleeping = [&]() noexcept -> bool {
      if (st.paused_overflow.load(std::memory_order_acquire) != 0U) return false;
      const uint32_t pcnt = st.paused_count.load(std::memory_order_acquire);
      const quiesce_detail::PausedPeerFrame* arr = st.active_paused.load(std::memory_order_acquire);
      const uint32_t pcap = st.active_paused_cap.load(std::memory_order_acquire);
      if (arr == nullptr || pcnt > pcap) return false;
      bool any_unpaused = false;
      for (size_t j = 0U; j != sent_count; ++j) {
        if (sent.flags[j] == 0U) continue;
        const pid_t want = sent.tids[j];
        bool paused = false;
        for (uint32_t p = 0U; p != pcnt; ++p) {
          if (arr[p].epoch.load(std::memory_order_acquire) == epoch &&
              arr[p].tid.load(std::memory_order_relaxed) == want) {
            paused = true;
            break;
          }
        }
        if (paused) continue;
        if (!quiesce_detail::tid_alive(pid, want)) {
          sent.flags[j] = 0U;
          if (expected > 0U) --expected;
          continue;
        }
        any_unpaused = true;
        if (!quiesce_detail::is_peer_sleeping_with_sig_blocked(want, sig_)) {
          return false;
        }
      }
      return any_unpaused;
    };

    auto migrate_blocked_sent_to_ext = [&]() noexcept -> bool {
      if (!quiescer.valid() || st.paused_overflow.load(std::memory_order_acquire) != 0U) {
        return false;
      }
      const uint32_t pcnt = st.paused_count.load(std::memory_order_acquire);
      const quiesce_detail::PausedPeerFrame* arr = st.active_paused.load(std::memory_order_acquire);
      const uint32_t pcap = st.active_paused_cap.load(std::memory_order_acquire);
      if (arr == nullptr || pcnt > pcap) return false;
      bool moved_any = false;
      for (size_t j = 0U; j != sent_count; ++j) {
        if (sent.flags[j] == 0U) continue;
        const pid_t want = sent.tids[j];
        bool paused = false;
        for (uint32_t p = 0U; p != pcnt; ++p) {
          if (arr[p].epoch.load(std::memory_order_acquire) == epoch &&
              arr[p].tid.load(std::memory_order_relaxed) == want) {
            paused = true;
            break;
          }
        }
        if (paused) continue;
        if (!quiesce_detail::is_peer_sleeping_with_sig_blocked(want, sig_)) continue;
        if (!append_ext_peer(want)) return false;
        sent.flags[j] = 0U;
        if (expected > 0U) --expected;
        st.has_unacked_signal = true;
        moved_any = true;
      }
      return moved_any && all_live_sent_paused();
    };

    bool sig_blocked_stall = false;
    auto wait_until_entered = [&](uint64_t timeout_ms) noexcept -> bool {
      const uint64_t start_ms = quiesce_detail::monotonic_ms();
      const uint64_t deadline = start_ms + timeout_ms;
      const uint32_t max_fallback_spins =
          static_cast<uint32_t>(timeout_ms < 1000ULL ? (timeout_ms + 1ULL) * 256U : 262144U);
      uint32_t spins = 0U;
      while (!all_live_sent_paused()) {
        if ((++spins & 63U) == 0U) {
          for (size_t j = 0; j != sent_count; ++j) {
            if (sent.flags[j] != 0U && !quiesce_detail::tid_alive(pid, sent.tids[j])) {
              sent.flags[j] = 0U;
              if (expected > 0) --expected;
            }
          }
          if (all_live_sent_paused()) return true;
          const uint64_t now_ms = quiesce_detail::monotonic_ms();
          if (start_ms != 0ULL && now_ms >= start_ms + 2ULL &&
              all_unpaused_peers_sig_blocked_sleeping()) {
            if (all_live_sent_paused()) return true;
            sig_blocked_stall = true;
            return false;
          }
          const bool timed_out = (start_ms != 0ULL && now_ms != 0ULL)
                                     ? (now_ms >= deadline)
                                     : (spins >= max_fallback_spins);
          if (timed_out) {
            for (size_t j = 0; j != sent_count; ++j) {
              if (sent.flags[j] != 0U && !quiesce_detail::tid_alive(pid, sent.tids[j])) {
                sent.flags[j] = 0U;
                if (expected > 0) --expected;
              }
            }
            return all_live_sent_paused();
          }
        }
        raw_sys::sys_sched_yield();
      }
      return true;
    };

    bool converged = false;
    for (unsigned round = 0; round != 3U; ++round) {
      size_t peer_count = 0;
      if (!quiesce_detail::list_peer_tids(self_tid, &peers, &peer_count)) {
        dispatch_ok = false;
        break;
      }
      bool added_sent = false;
      bool added_ext = false;
      for (size_t i = 0; i != peer_count; ++i) {
        const pid_t tid = peers.tids[i];
        bool seen = seen_in_ext(tid);
        if (!seen) {
          for (size_t j = 0; j != sent_count; ++j) {
            if (sent.flags[j] != 0U && sent.tids[j] == tid) {
              seen = true;
              break;
            }
          }
        }
        if (seen) continue;
        if (quiescer.valid()) {
          uint64_t peer_blk = 0ULL;
          if (quiesce_detail::query_peer_sig_blk(tid, &peer_blk) &&
              quiesce_detail::signal_in_mask(sig_, peer_blk)) {
            if (!append_ext_peer(tid)) {
              dispatch_ok = false;
              break;
            }
            added_ext = true;
            continue;
          }
        }
        if (sent_count >= sent.capacity && !sent.grow(sent_count + 1U)) {
          dispatch_ok = false;
          break;
        }
        bool used_sq = true;
        const long rc = quiesce_detail::send_quiesce_signal(pid, tid, sig_, epoch, uid, &used_sq,
                                                            &st.use_sigqueue);
        if (rc == 0) {
          sent.tids[sent_count] = tid;
          sent.flags[sent_count] = 1U;
          ++sent_count;
          ++expected;
          added_sent = true;
        } else if (rc != -ESRCH) {
          dispatch_ok = false;
          break;
        }
      }
      if (!dispatch_ok) break;
      if (!added_sent && !added_ext) {
        converged = true;
        break;
      }
      if (added_sent && !wait_until_entered(1000ULL)) {
        if (sig_blocked_stall && migrate_blocked_sent_to_ext()) {
          sig_blocked_stall = false;
          continue;
        }
        dispatch_ok = false;
        break;
      }
    }

    if (dispatch_ok && !converged) {
      size_t peer_count = 0;
      if (!quiesce_detail::list_peer_tids(self_tid, &peers, &peer_count)) {
        dispatch_ok = false;
      } else {
        for (size_t i = 0; i != peer_count; ++i) {
          const pid_t tid = peers.tids[i];
          bool seen = seen_in_ext(tid);
          if (!seen) {
            for (size_t j = 0; j != sent_count; ++j) {
              if (sent.flags[j] != 0U && sent.tids[j] == tid) {
                seen = true;
                break;
              }
            }
          }
          if (!seen) {
            dispatch_ok = false;
            break;
          }
        }
      }
    }

    if (dispatch_ok && !wait_until_entered(1000ULL)) {
      if (sig_blocked_stall && migrate_blocked_sent_to_ext()) {
        sig_blocked_stall = false;
      } else {
        dispatch_ok = false;
      }
    }

    if (dispatch_ok && ext_count > 0U) {
      if (!quiescer.valid() || ext_count > kMaxExternalPausedPeers) {
        dispatch_ok = false;
      } else {
        constexpr size_t kInlineExt = 32U;
        int32_t inline_req_tids[kInlineExt]{};
        yukiihook_c_paused_peer_frame inline_ext_frames[kInlineExt]{};
        int32_t* req_tids = inline_req_tids;
        yukiihook_c_paused_peer_frame* ext_frames = inline_ext_frames;
        void* ext_buf = nullptr;
        size_t ext_buf_bytes = 0U;
        if (ext_count > kInlineExt) {
          const size_t ps = raw_sys::page_size();
          const size_t need = (ext_count * sizeof(int32_t)) +
                              (ext_count * sizeof(yukiihook_c_paused_peer_frame)) +
                              alignof(yukiihook_c_paused_peer_frame);
          ext_buf_bytes = (need + ps - 1U) & ~(ps - 1U);
          void* mem = raw_sys::sys_mmap(nullptr, ext_buf_bytes, PROT_READ | PROT_WRITE,
                                        MAP_PRIVATE | MAP_ANONYMOUS, -1, 0U);
          if (mem == MAP_FAILED) {
            dispatch_ok = false;
          } else {
            ext_buf = mem;
            ext_frames = static_cast<yukiihook_c_paused_peer_frame*>(mem);
            req_tids = reinterpret_cast<int32_t*>(ext_frames + ext_count);
          }
        }
        auto free_ext_buf = [&]() noexcept {
          if (ext_buf != nullptr && ext_buf_bytes != 0U) {
            (void)raw_sys::sys_munmap(ext_buf, ext_buf_bytes);
            ext_buf = nullptr;
            ext_buf_bytes = 0U;
          }
        };
        if (dispatch_ok) {
          for (size_t i = 0U; i != ext_count; ++i) {
            req_tids[i] = static_cast<int32_t>(ext_peers.tids[i]);
            ext_frames[i] = {};
          }
          uint64_t session = 0ULL;
          const int prc = quiescer.pause_blocked_peers(req_tids, ext_count, ext_frames, &session,
                                                       quiescer.user_data);
          if (prc != YUKIIHOOK_C_SUCCESS || session == 0ULL) {
            dispatch_ok = false;
          } else {
            ext_active_ = true;
            ext_session_ = session;
            ext_resume_ = quiescer.resume_blocked_peers;
            ext_user_data_ = quiescer.user_data;

            // Re-check /proc/self/task once in case a thread spawned before external pause settled.
            size_t verify_count = 0U;
            bool spawned_during_pause = false;
            if (!quiesce_detail::list_peer_tids(self_tid, &peers, &verify_count)) {
              dispatch_ok = false;
            } else {
              for (size_t i = 0U; i != verify_count; ++i) {
                const pid_t tid = peers.tids[i];
                bool seen = seen_in_ext(tid);
                if (!seen) {
                  for (size_t j = 0U; j != sent_count; ++j) {
                    if (sent.flags[j] != 0U && sent.tids[j] == tid) {
                      seen = true;
                      break;
                    }
                  }
                }
                if (!seen) {
                  spawned_during_pause = true;
                  break;
                }
              }
            }
            uint32_t live_ext = 0U;
            if (dispatch_ok) {
              for (size_t i = 0U; i != ext_count; ++i) {
                if ((ext_frames[i].flags & YUKIIHOOK_C_PAUSED_PEER_FLAG_EXITED) != 0U) continue;
                if (ext_frames[i].tid != req_tids[i] || ext_frames[i].tid <= 0) {
                  dispatch_ok = false;
                  break;
                }
                ++live_ext;
              }
            }
            bool handler_race = false;
            if (dispatch_ok) {
              uintptr_t handler_entry =
                  strip_pac_insn_ptr(reinterpret_cast<uintptr_t>(&quiesce_detail::quiesce_handler));
#if defined(__arm__)
              handler_entry &= ~uintptr_t{1};
#endif
#if defined(__linux__) && (defined(__x86_64__) || defined(__i386__))
              const uintptr_t handler_end =
                  reinterpret_cast<uintptr_t>(&quiesce_detail::yukiihook_quiesce_signal_entry_end);
              const uintptr_t restorer_entry = quiesce_detail::query_kernel_sa_restorer(sig_);
              const bool asm_active_mismatch =
                  __atomic_load_n(&quiesce_detail::yukiihook_quiesce_asm_active,
                                  __ATOMIC_ACQUIRE) != expected;
#else
              const uintptr_t handler_end = handler_entry != 0U ? (handler_entry + 128U) : 0U;
              constexpr uintptr_t restorer_entry = 0U;
              constexpr bool asm_active_mismatch = false;
#endif
              handler_race =
                  asm_active_mismatch ||
                  st.in_handler.load(std::memory_order_acquire) != expected ||
                  st.entered[eslot].load(std::memory_order_acquire) != expected ||
                  (quiesce_detail::quiesce_handler_entries() - handler_entries_before) != expected;
              if (!handler_race && handler_entry != 0U) {
                for (size_t i = 0U; i != ext_count; ++i) {
                  if ((ext_frames[i].flags & YUKIIHOOK_C_PAUSED_PEER_FLAG_EXITED) != 0U) continue;
                  uintptr_t peer_code_pc = strip_pac_insn_ptr(ext_frames[i].pc);
#if defined(__arm__)
                  peer_code_pc &= ~uintptr_t{1};
#endif
                  if ((peer_code_pc >= handler_entry && peer_code_pc < handler_end) ||
                      (restorer_entry != 0U && peer_code_pc >= restorer_entry &&
                       peer_code_pc < restorer_entry + 32U)) {
                    handler_race = true;
                    break;
                  }
                }
              }
            }
            if (dispatch_ok && (spawned_during_pause || handler_race)) {
              free_ext_buf();
              if (!resume_peers(epoch, all_live_sent_paused(), false)) {
                paused_ = false;
                all_entered_ = false;
                epoch_ = 0U;
                release();
                return false;
              }
              ++conflict_attempts;
              raw_sys::sys_sched_yield();
              continue;
            }

            if (dispatch_ok && live_ext > 0U) {
              const uint32_t base = st.paused_count.load(std::memory_order_acquire);
              const uint32_t cap = st.active_paused_cap.load(std::memory_order_acquire);
              quiesce_detail::PausedPeerFrame* arr =
                  st.active_paused.load(std::memory_order_acquire);
              if (st.paused_overflow.load(std::memory_order_acquire) != 0U || arr == nullptr ||
                  base > cap || live_ext > cap - base) {
                const uint64_t need_cap =
                    static_cast<uint64_t>(base) + static_cast<uint64_t>(live_ext) + 64ULL;
                const uint32_t next_cap =
                    need_cap > quiesce_detail::kMaxDynamicPeerThreads
                        ? static_cast<uint32_t>(quiesce_detail::kMaxDynamicPeerThreads)
                        : static_cast<uint32_t>(need_cap);
                free_ext_buf();
                if (next_cap > desired_paused_cap) desired_paused_cap = next_cap;
                ++overflow_retries;
                if (!resume_peers(epoch, true, false)) {
                  paused_ = false;
                  all_entered_ = false;
                  epoch_ = 0U;
                  release();
                  return false;
                }
                continue;
              }
              uint32_t wrote = 0U;
              for (size_t i = 0U; i != ext_count; ++i) {
                if ((ext_frames[i].flags & YUKIIHOOK_C_PAUSED_PEER_FLAG_EXITED) != 0U) continue;
                quiesce_detail::PausedPeerFrame& slot = arr[base + wrote];
                slot.tid.store(static_cast<pid_t>(ext_frames[i].tid), std::memory_order_relaxed);
                slot.pc.store(ext_frames[i].pc, std::memory_order_relaxed);
                slot.sp.store(ext_frames[i].sp, std::memory_order_relaxed);
                slot.lr.store(ext_frames[i].lr, std::memory_order_relaxed);
                slot.arch_flags.store(ext_frames[i].arch_flags, std::memory_order_relaxed);
                slot.redirect_flags.store(0U, std::memory_order_relaxed);
                slot.redirect_pc.store(0U, std::memory_order_relaxed);
                slot.on_altstack.store(
                    (ext_frames[i].flags & YUKIIHOOK_C_PAUSED_PEER_FLAG_ON_ALTSTACK) != 0U ? 1U
                                                                                           : 0U,
                    std::memory_order_relaxed);
                slot.uctx.store(nullptr, std::memory_order_relaxed);
                slot.epoch.store(epoch, std::memory_order_release);
                ++wrote;
              }
              st.paused_count.store(base + wrote, std::memory_order_release);
            }
          }
        }
        free_ext_buf();
      }
    }

    if (!dispatch_ok) {
      if (sig_blocked_stall && sig_blocked_retries < 1U) {
        ++sig_blocked_retries;
        if (!resume_peers(epoch, all_live_sent_paused(), false)) {
          paused_ = false;
          all_entered_ = false;
          epoch_ = 0U;
          release();
          return false;
        }
        uint32_t dummy = 0U;
        raw_sys::sys_futex_wait_private_timeout(&dummy, 0U, 500000ULL);
        continue;
      }
      paused_ = true;
      all_entered_ = all_live_sent_paused();
      release();
      return false;
    }

    if (st.paused_overflow.load(std::memory_order_acquire) != 0U) {
      const uint32_t observed = st.paused_count.load(std::memory_order_acquire);
      const uint32_t next_cap = observed + 64U;
      if (next_cap > desired_paused_cap) desired_paused_cap = next_cap;
      ++overflow_retries;
      if (!resume_peers(epoch, true, false)) {
        paused_ = false;
        all_entered_ = false;
        epoch_ = 0U;
        release();
        return false;
      }
      continue;
    }

    const bool ret_busy = frozen_stacks_hit_ret_guard(st, ranges, range_count);
    const bool pc_ok = !ret_busy && evaluate_pc_conflicts_and_stage(st, ranges, range_count);
    if (pc_ok) {
      acquired_ = true;
      if (prepared_mode_ == PreparedMode::kArmed) prepared_mode_ = PreparedMode::kPreparing;
      paused_ = true;
      all_entered_ = true;
      return true;
    }

    ++conflict_attempts;
    if (!resume_peers(epoch, true, false)) {
      paused_ = false;
      all_entered_ = false;
      epoch_ = 0U;
      release();
      return false;
    }
    raw_sys::sys_sched_yield();
  }

  release_external_peers();
  all_entered_ = true;
  paused_ = false;
  epoch_ = 0U;
  release();
  return false;
}

void QuiesceGuard::release() {
  // A fork child must not consume or unlock its parent's live guard state.
  if (owner_pid_ > 0 && owner_pid_ != raw_sys::sys_getpid()) {
    release_external_peers();
    pending_migrations_.reset();
    locked_ = acquired_ = paused_ = all_entered_ = migrations_committed_ = false;
    sig_ = -1;
    epoch_ = 0U;
    prepared_mode_ = PreparedMode::kLegacy;
    prepared_budget_ = guard_generation_ = next_binding_generation_ = 0U;
    owner_pid_ = owner_tid_ = 0;
    return;
  }
  bool settled = true;
  if (paused_) {
    settled = resume_peers(epoch_, all_entered_, true);
    paused_ = false;
  } else if (sig_ >= 0) {
    if (epoch_ != 0U) {
      settled = resume_peers(epoch_, all_entered_, true);
    } else {
      quiesce_detail::QuiesceState& st = quiesce_detail::state();
      if (!st.has_unacked_signal && st.in_handler.load(std::memory_order_acquire) == 0U &&
          st.installed_sig > 0) {
        quiesce_detail::uninstall_quiesce_signal_locked(st);
      }
    }
  }
  release_external_peers();
  pending_migrations_.reset();
  migrations_committed_ = false;
  prepared_mode_ = PreparedMode::kLegacy;
  prepared_budget_ = guard_generation_ = next_binding_generation_ = 0U;
  owner_pid_ = owner_tid_ = 0;
  acquired_ = false;
  all_entered_ = false;
  sig_ = -1;
  epoch_ = 0U;
  if (locked_) {
    quiesce_detail::QuiesceState& st = quiesce_detail::state();
    if (settled && st.in_handler.load(std::memory_order_acquire) == 0U) {
      quiesce_detail::release_dynamic_paused_locked(st);
    }
    locked_ = false;
    st.mutex.unlock();
  }
}

bool QuiesceGuard::resume_peers(uint32_t epoch, bool all_entered, bool uninstall_handler) {
  quiesce_detail::QuiesceState& st = quiesce_detail::state();
  st.phase.store(2U, std::memory_order_release);
  raw_sys::sys_futex_wake_private(st.phase_futex_word(), 0x7fffffff);
  release_external_peers();
  const size_t eslot = static_cast<size_t>(epoch) & (quiesce_detail::kEpochSlots - 1U);
  const uint64_t resume_start = quiesce_detail::monotonic_ms();
  const uint64_t deadline = resume_start + 1000ULL;
  uint32_t resume_yields = 0U;
  while ((epoch != 0U && st.exited[eslot].load(std::memory_order_acquire) <
                             st.entered[eslot].load(std::memory_order_acquire)) ||
         st.in_handler.load(std::memory_order_acquire) != 0) {
    const uint64_t now_ms = quiesce_detail::monotonic_ms();
    if (resume_start != 0ULL && now_ms != 0ULL) {
      if (now_ms >= deadline) break;
    } else if (++resume_yields >= 131072U) {
      break;
    }
    raw_sys::sys_sched_yield();
  }
  const bool settled = (epoch == 0U || st.exited[eslot].load(std::memory_order_acquire) >=
                                           st.entered[eslot].load(std::memory_order_acquire)) &&
                       st.in_handler.load(std::memory_order_acquire) == 0;
  st.phase.store(0U, std::memory_order_release);
  if (!all_entered || !settled) {
    st.has_unacked_signal = true;
  }
  if (uninstall_handler && !st.has_unacked_signal && all_entered && settled &&
      st.installed_sig > 0) {
    quiesce_detail::uninstall_quiesce_signal_locked(st);
  }
  return settled;
}

void sanitize_quiesce_after_fork_child() noexcept {
  quiesce_detail::QuiesceState& st = quiesce_detail::state();
  st.mutex.reset_after_fork();
  st.phase.store(0U, std::memory_order_release);
  st.in_handler.store(0U, std::memory_order_release);
#if defined(__linux__) && (defined(__x86_64__) || defined(__i386__))
  __atomic_store_n(&quiesce_detail::yukiihook_quiesce_asm_active, 0U, __ATOMIC_RELEASE);
#endif
  st.paused_count.store(0U, std::memory_order_release);
  st.paused_overflow.store(0U, std::memory_order_release);
  quiesce_detail::g_quiesce_handler_entries.store(0ULL, std::memory_order_relaxed);
  // Defer any sigaction() uninstall until quiesce_idle() outside async-signal-safe atfork_child.
  st.has_unacked_signal = false;
  quiesce_detail::release_dynamic_paused_locked(st);
  for (size_t i = 0U; i != quiesce_detail::kEpochSlots; ++i) {
    st.entered[i].store(0U, std::memory_order_relaxed);
    st.exited[i].store(0U, std::memory_order_relaxed);
  }
}

bool enumerate_quiesce_mapping(uintptr_t* base_out, size_t* size_out) noexcept {
  if (base_out == nullptr || size_out == nullptr) return false;
  *base_out = 0U;
  *size_out = 0U;
  quiesce_detail::QuiesceState& st = quiesce_detail::state();
  arena::LockGuard<arena::InternalMutex> lock(st.mutex);
  if (st.dyn_paused == nullptr || st.dyn_paused_bytes == 0U) return false;
  *base_out = reinterpret_cast<uintptr_t>(st.dyn_paused);
  *size_out = st.dyn_paused_bytes;
  return true;
}

bool quiesce_idle() {
  quiesce_detail::QuiesceState& st = quiesce_detail::state();
  arena::LockGuard<arena::InternalMutex> lock(st.mutex);
  if (st.phase.load(std::memory_order_acquire) == 0U &&
      st.in_handler.load(std::memory_order_acquire) == 0) {
    if (st.installed_sig > 0) {
      quiesce_detail::PeerTidBuffer peers;
      size_t peer_count = 0U;
      if (!st.has_unacked_signal ||
          (quiesce_detail::list_peer_tids(raw_sys::sys_gettid(), &peers, &peer_count) &&
           peer_count == 0U)) {
        quiesce_detail::uninstall_quiesce_signal_locked(st);
      }
    }
    if (st.dyn_paused != nullptr) {
      quiesce_detail::release_dynamic_paused_locked(st);
    }
  }
  return st.installed_sig <= 0 && st.in_handler.load(std::memory_order_acquire) == 0 &&
         st.dyn_paused == nullptr;
}

}  // namespace yukiihook
