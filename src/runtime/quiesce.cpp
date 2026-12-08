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
#endif
#endif
#endif

namespace yukiihook {

namespace quiesce_detail {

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

void quiesce_handler(int, siginfo_t* info, void* uctx) {
  // Zero-PLT handler: uses only raw syscalls and atomics, so libc errno is never modified.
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

void uninstall_quiesce_signal_locked(QuiesceState& st) noexcept {
  if (st.installed_sig <= 0) return;
  struct sigaction cur{};
  const bool still_ours = sigaction(st.installed_sig, nullptr, &cur) == 0 &&
                          (cur.sa_flags & SA_SIGINFO) != 0 && cur.sa_sigaction == quiesce_handler;
  if (still_ours) {
    if (st.has_unacked_signal && (st.old_action.sa_flags & SA_SIGINFO) == 0 &&
        st.old_action.sa_handler == SIG_DFL) {
      struct sigaction ign{};
      ign.sa_handler = SIG_IGN;
      sigemptyset(&ign.sa_mask);
      (void)sigaction(st.installed_sig, &ign, nullptr);
    }
    (void)sigaction(st.installed_sig, &st.old_action, nullptr);
  }
  st.has_unacked_signal = false;
  st.installed_sig = 0;
}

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

[[nodiscard]] int find_unused_rt_signal() {
  const int lo = SIGRTMIN + 4;
  const int hi = (SIGRTMAX - 2 >= lo) ? (SIGRTMAX - 2) : SIGRTMAX;
  if (lo > hi) return -1;
  for (int sig = hi; sig >= lo; --sig) {
    struct sigaction cur{};
    if (sigaction(sig, nullptr, &cur) != 0) continue;
    if ((cur.sa_flags & SA_SIGINFO) == 0 && cur.sa_handler == SIG_DFL) return sig;
  }
  return -1;
}

[[nodiscard]] long send_tgkill(pid_t pid, pid_t tid, int sig) {
#if defined(__linux__) && (defined(__arm__) || defined(__aarch64__) || defined(__x86_64__))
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
    (defined(__arm__) || defined(__aarch64__) || defined(__x86_64__))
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

}  // namespace

bool is_peer_sleeping_with_sig_blocked(pid_t tid, int sig) noexcept {
  if (tid <= 0 || sig <= 0 || sig > 64) return false;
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
        break;
      }
    }
  }
  if (state_ch != 'S' || !have_sig_blk) return false;
  const uint64_t bit = uint64_t{1} << static_cast<unsigned>(sig - 1);
  return (sig_blk & bit) != 0ULL;
}

namespace {

[[nodiscard]] bool list_peer_tids(pid_t self_tid, PeerTidBuffer* buf, size_t* count_out) {
  if (buf == nullptr || count_out == nullptr) return false;
#if defined(__linux__) && (defined(__arm__) || defined(__aarch64__) || defined(__x86_64__))
  const int fd = raw_sys::sys_openat_ro("/proc/self/task", O_DIRECTORY);
  if (fd < 0) return false;

  size_t count = 0;
  bool overflow = false;
  bool complete = false;
  for (;;) {
    alignas(uint64_t) uint8_t entries[2048];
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

size_t QuiesceGuard::commit_migrations() noexcept {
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
    const uintptr_t ppc = arr[m.peer_index].pc.load(std::memory_order_relaxed) & ~uintptr_t{1};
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
    const uintptr_t code_pc = strip_pac_insn_ptr(raw_val) & ~uintptr_t{1};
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
    if (sp == 0U) continue;
    bounds_detail::ParsedVma vma;
    raw_sys::raw_zero_bytes(&vma, sizeof(vma));
    const uintptr_t aligned_sp = sp & ~(sizeof(uintptr_t) - 1U);
    constexpr size_t kMaxStackScanBytes = 8388608U;
    uintptr_t scan_end = aligned_sp <= UINTPTR_MAX - kMaxStackScanBytes
                             ? aligned_sp + kMaxStackScanBytes
                             : UINTPTR_MAX;
    if (!bounds_detail::query_covering_vma(aligned_sp, &vma)) return true;
    if (vma.path[0] != '\0' && (quiesce_detail::raw_contains_substr(vma.path, "signal") ||
                                quiesce_detail::raw_contains_substr(vma.path, "altstack"))) {
      return true;
    }
    if (vma.end < scan_end) {
      scan_end = vma.end;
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

  for (uint32_t p = 0U; p != total; ++p) {
    if (arr[p].epoch.load(std::memory_order_acquire) != epoch_) continue;
    const uintptr_t pc = arr[p].pc.load(std::memory_order_relaxed);
    if (pc == 0U) continue;
    for (size_t r = 0U; r != range_count; ++r) {
      const quiesce_detail::GuardRange& gr = ranges[r];
      if (gr.start >= gr.end || pc < gr.start || pc >= gr.end) continue;
      if (!gr.allow_pc_migration || gr.relocs == nullptr || gr.reloc_count == 0U) {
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
          if (!pending_migrations_.push({p, gr.relocs[k].dst_pc, gr.relocs[k].flags})) {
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

bool QuiesceGuard::acquire_impl(const quiesce_detail::GuardRange* ranges, size_t range_count) {
  if (acquired_) return false;
  // Pre-install fault probe handlers and MTE detection before pausing any peer threads so code
  // inside QuiesceGuard never enters libc sigaction / Android ART libsigchain.
  (void)sig_guard::ensure_installed();
  (void)raw_sys::cpu_supports_mte();

  quiesce_detail::QuiesceState& st = quiesce_detail::state();
  st.mutex.lock();
  locked_ = true;

  const pid_t pid = raw_sys::sys_getpid();
  const uid_t uid = raw_sys::sys_getuid();
  const pid_t self_tid = raw_sys::sys_gettid();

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
      const int cand = quiesce_detail::find_unused_rt_signal();
      if (cand < 0) break;
      struct sigaction prev_sa;
      raw_sys::raw_zero_bytes(&prev_sa, sizeof(prev_sa));
      if (sigaction(cand, &sa, &prev_sa) != 0) continue;
      if ((prev_sa.sa_flags & SA_SIGINFO) == 0 && prev_sa.sa_handler == SIG_DFL) {
#if defined(__linux__) && defined(__arm__) && defined(__ANDROID__)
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
        (void)raw_sys::sys_arm32_widen_sigaction_mask64(cand, full_mask);
#endif
        st.old_action = prev_sa;
        std::atomic_thread_fence(std::memory_order_release);
        sig = cand;
        break;
      }
      (void)sigaction(cand, &prev_sa, nullptr);
    }
    if (sig <= 0) {
      release();
      return false;
    }
    st.installed_sig = sig;
  }
  sig_ = sig;
  if (ranges != nullptr) {
    for (size_t i = 0; i != range_count; ++i) {
      if (ranges[i].ret_start < ranges[i].ret_end) {
        (void)sig_guard::ensure_installed();
        (void)raw_sys::cpu_supports_mte();
        break;
      }
    }
  }

  quiesce_detail::PeerTidBuffer sent;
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
    st.active_epoch.store(epoch, std::memory_order_release);
    st.phase.store(1U, std::memory_order_release);

    size_t sent_count = 0;
    uint32_t expected = 0;
    bool dispatch_ok = true;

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
      bool added_any = false;
      for (size_t i = 0; i != peer_count; ++i) {
        const pid_t tid = peers.tids[i];
        bool seen = false;
        for (size_t j = 0; j != sent_count; ++j) {
          if (sent.flags[j] != 0U && sent.tids[j] == tid) {
            seen = true;
            break;
          }
        }
        if (seen) continue;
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
          added_any = true;
        } else if (rc != -ESRCH) {
          dispatch_ok = false;
          break;
        }
      }
      if (!dispatch_ok) break;
      if (!added_any) {
        converged = true;
        break;
      }
      if (!wait_until_entered(1000ULL)) {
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
          bool seen = false;
          for (size_t j = 0; j != sent_count; ++j) {
            if (sent.flags[j] != 0U && sent.tids[j] == tid) {
              seen = true;
              break;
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
      dispatch_ok = false;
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

  all_entered_ = true;
  paused_ = false;
  epoch_ = 0U;
  release();
  return false;
}

void QuiesceGuard::release() {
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
  pending_migrations_.reset();
  migrations_committed_ = false;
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
  st.paused_count.store(0U, std::memory_order_release);
  st.paused_overflow.store(0U, std::memory_order_release);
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
