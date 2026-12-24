// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Rouyashiki <https://rouyashiki.org>

#include <pthread.h>

#include <algorithm>

#include "engine/internal_state.hpp"
#if YUKIIHOOK_ENABLE_DWARF_SHADOW_UNWIND
#include "internal/backtracer.hpp"
#endif
#include "internal/fork_guard.hpp"
#if defined(__linux__) && (defined(__x86_64__) || defined(__i386__))
#include "internal/intel_instrument_transfer.hpp"
#include "internal/x64_call.hpp"
#include "internal/x64_carrier.hpp"
#include "internal/x64_inline.hpp"
#include "internal/x86_dispatch.hpp"
#include "internal/x86_inline.hpp"
#endif
#include "internal/zero_tls.hpp"

#pragma GCC visibility push(hidden)

#if defined(__aarch64__)
extern "C"
    __attribute__((visibility("hidden"))) uintptr_t yukiihook_a64_unwind_lr[kA64TotalUnwindSlots];
#endif

namespace yukiihook::detail::engine_internal {

constexpr pid_t kReclaimingTid = static_cast<pid_t>(-1);
constexpr pid_t kInitializingTid = static_cast<pid_t>(-2);
std::atomic<uint64_t> g_next_slot_cookie{0ULL};

struct FastThreadSlotCacheEntry {
  std::atomic<uint64_t> cookie{0ULL};
  std::atomic<uint64_t> starttime{0ULL};
  std::atomic<uintptr_t> tp{0U};
  std::atomic<EngineThreadSlot*> slot{nullptr};
  std::atomic<uint32_t> pid{0U};
  std::atomic<pid_t> tid{0};
  std::atomic<uint32_t> verify_tick{0U};
};
#if YUKIIHOOK_PROFILE_LITE
constexpr size_t kFastSlotCacheCap = 32U;
#else
constexpr size_t kFastSlotCacheCap = 128U;
#endif
FastThreadSlotCacheEntry g_fast_slot_cache[kFastSlotCacheCap]{};

struct InitializingTidTable {
#if YUKIIHOOK_PROFILE_LITE
  static constexpr size_t kCap = 16U;
#else
  static constexpr size_t kCap = 64U;
#endif
  std::atomic<pid_t> tids[kCap]{};

  [[nodiscard]] bool contains(pid_t self) const noexcept {
    if (self <= 0) return false;
    const size_t base = (static_cast<size_t>(self) * 2654435761U) & (kCap - 1U);
    for (size_t i = 0U; i != kCap; ++i) {
      if (tids[(base + i) & (kCap - 1U)].load(std::memory_order_acquire) == self) return true;
    }
    return false;
  }

  [[nodiscard]] size_t enter(pid_t self) noexcept {
    if (self <= 0) return kCap;
    const size_t base = (static_cast<size_t>(self) * 2654435761U) & (kCap - 1U);
    for (size_t i = 0U; i != kCap; ++i) {
      const size_t idx = (base + i) & (kCap - 1U);
      pid_t expected = 0;
      if (tids[idx].compare_exchange_strong(expected, self, std::memory_order_acq_rel,
                                            std::memory_order_relaxed)) {
        return idx;
      }
      if (expected == self) return kCap;
    }
    return kCap;
  }

  void leave(size_t idx, pid_t self) noexcept {
    if (idx < kCap) {
      pid_t expected = self;
      (void)tids[idx].compare_exchange_strong(expected, 0, std::memory_order_release,
                                              std::memory_order_relaxed);
    }
  }

  void reset_after_fork() noexcept {
    for (size_t i = 0U; i != kCap; ++i) {
      tids[i].store(0, std::memory_order_release);
    }
  }
} g_initializing_tids{};

class ScopedInitializingTid {
 public:
  explicit ScopedInitializingTid(pid_t self) noexcept
      : self_(self), idx_(g_initializing_tids.enter(self)) {}
  ScopedInitializingTid(const ScopedInitializingTid&) = delete;
  ScopedInitializingTid& operator=(const ScopedInitializingTid&) = delete;
  ~ScopedInitializingTid() noexcept { g_initializing_tids.leave(idx_, self_); }

 private:
  pid_t self_ = 0;
  size_t idx_ = InitializingTidTable::kCap;
};

[[nodiscard]] inline size_t fast_cache_index(uintptr_t tp, pid_t tid) noexcept {
  uint64_t x = tp != 0U ? static_cast<uint64_t>(tp) : static_cast<uint64_t>(tid);
  x ^= x >> 33U;
  x *= 0xff51afd7ed558ccdULL;
  x ^= x >> 33U;
  return static_cast<size_t>(x) & (kFastSlotCacheCap - 1U);
}

[[nodiscard]] inline bool is_inline_thread_slot(const EngineThreadSlot* slot) noexcept {
  const uintptr_t addr = reinterpret_cast<uintptr_t>(slot);
  const uintptr_t lo = reinterpret_cast<uintptr_t>(&g_thread_table.inline_slots[0]);
  const uintptr_t hi =
      reinterpret_cast<uintptr_t>(&g_thread_table.inline_slots[EngineThreadTable::kInlineCap]);
  return addr >= lo && addr < hi;
}

#if YUKIIHOOK_ENABLE_PTHREAD_TSD
std::atomic<uint32_t> g_fast_slot_tls_key_state{0U};  // 0: uninit, 1: init, 2: ready, 3: failed
pthread_key_t g_fast_slot_tls_key{};
#endif

[[nodiscard]] inline bool current_thread_on_altstack() noexcept {
  stack_t alt{};
  return raw_sys::sys_sigaltstack(nullptr, &alt) == 0 && (alt.ss_flags & SS_ONSTACK) != 0;
}

[[nodiscard]] inline bool ensure_fast_slot_tls_key_ready() noexcept {
#if YUKIIHOOK_ENABLE_PTHREAD_TSD
  const uint32_t st = g_fast_slot_tls_key_state.load(std::memory_order_acquire);
  if (st == 2U) return true;
  if (st != 0U) return false;
  if (current_thread_on_altstack() || arena::is_locked_by_current_thread()) return false;
  uint32_t expected = 0U;
  if (!g_fast_slot_tls_key_state.compare_exchange_strong(expected, 1U, std::memory_order_acq_rel)) {
    return expected == 2U;
  }
  // Null destructor avoids dlclose hazards when libyukiihook.a is statically linked into a DSO,
  // while libc zero-initialization on pthread_create guarantees recycled (tid, tp) threads always
  // start with pthread_getspecific() == nullptr and miss the fast cache on first use.
  if (pthread_key_create(&g_fast_slot_tls_key, nullptr) == 0) {
    g_fast_slot_tls_key_state.store(2U, std::memory_order_release);
    return true;
  }
  g_fast_slot_tls_key_state.store(3U, std::memory_order_release);
#endif
  return false;
}

[[nodiscard]] inline bool fast_slot_tls_key_is_ready() noexcept {
#if YUKIIHOOK_ENABLE_PTHREAD_TSD
  return g_fast_slot_tls_key_state.load(std::memory_order_acquire) == 2U;
#else
  return false;
#endif
}

[[nodiscard]] inline void* get_fast_slot_tls_specific() noexcept {
#if YUKIIHOOK_ENABLE_PTHREAD_TSD
  return pthread_getspecific(g_fast_slot_tls_key);
#else
  return nullptr;
#endif
}

[[nodiscard]] inline bool set_fast_slot_tls_specific(void* val) noexcept {
#if YUKIIHOOK_ENABLE_PTHREAD_TSD
  return pthread_setspecific(g_fast_slot_tls_key, val) == 0;
#else
  (void)val;
  return false;
#endif
}

std::atomic<uintptr_t> g_tls_probe_active_tps[64]{};

struct ScopedTlsProbeGuard {
  size_t slot_idx = 64U;
  uintptr_t tp = 0U;
  bool entered = false;

  explicit ScopedTlsProbeGuard(uintptr_t cur_tp) noexcept : tp(cur_tp) {
    if (cur_tp == 0U) return;
    const size_t base = (static_cast<size_t>(cur_tp >> 4U) * 2654435761U) & 63U;
    for (size_t i = 0U; i != 64U; ++i) {
      if (g_tls_probe_active_tps[(base + i) & 63U].load(std::memory_order_acquire) == cur_tp) {
        return;  // Already inside pthread_getspecific/setspecific on this thread (hooked).
      }
    }
    for (size_t i = 0U; i != 64U; ++i) {
      const size_t idx = (base + i) & 63U;
      uintptr_t expected = 0U;
      if (g_tls_probe_active_tps[idx].compare_exchange_strong(
              expected, cur_tp, std::memory_order_acq_rel, std::memory_order_relaxed)) {
        slot_idx = idx;
        entered = true;
        return;
      }
      if (expected == cur_tp) return;
    }
  }

  ~ScopedTlsProbeGuard() noexcept {
    if (entered && slot_idx < 64U) {
      g_tls_probe_active_tps[slot_idx].store(0U, std::memory_order_release);
    }
  }
};

#if YUKIIHOOK_ARCH_SUPPORTED
#if YUKIIHOOK_PROFILE_LITE
constexpr size_t kErrnoProbeCap = 64U;
#else
constexpr size_t kErrnoProbeCap = 256U;
#endif
std::atomic<uint32_t> g_errno_probe_active_count{0U};
std::atomic<uintptr_t> g_errno_probe_active_keys[kErrnoProbeCap]{};

[[nodiscard]] inline uintptr_t current_errno_probe_key() noexcept {
  const uintptr_t tp = zero_tls::hw_thread_tp();
  if (tp != 0U) return tp;
  const pid_t tid = raw_sys::sys_gettid();
  return tid > 0 ? static_cast<uintptr_t>(tid) : uintptr_t{1U};
}

struct ScopedErrnoAccessGuard {
  EngineThreadSlot* bound_slot = nullptr;
  size_t slot_idx = kErrnoProbeCap;
  bool entered = false;

  ScopedErrnoAccessGuard() noexcept {
    if (EngineThreadSlot* ts = find_current_thread_slot(true)) {
      bound_slot = ts;
      ts->errno_access_depth.fetch_add(1U, std::memory_order_acq_rel);
      g_errno_probe_active_count.fetch_add(1U, std::memory_order_acq_rel);
      entered = true;
      return;
    }
    const uintptr_t key = current_errno_probe_key();
    const size_t base = (static_cast<size_t>(key >> 4U) * 2654435761U) & (kErrnoProbeCap - 1U);
    for (size_t i = 0U; i != kErrnoProbeCap; ++i) {
      if (g_errno_probe_active_keys[(base + i) & (kErrnoProbeCap - 1U)].load(
              std::memory_order_acquire) == key) {
        return;
      }
    }
    for (size_t i = 0U; i != kErrnoProbeCap; ++i) {
      const size_t idx = (base + i) & (kErrnoProbeCap - 1U);
      uintptr_t expected = 0U;
      if (g_errno_probe_active_keys[idx].compare_exchange_strong(
              expected, key, std::memory_order_acq_rel, std::memory_order_relaxed)) {
        g_errno_probe_active_count.fetch_add(1U, std::memory_order_acq_rel);
        slot_idx = idx;
        entered = true;
        return;
      }
      if (expected == key) return;
    }
  }

  ~ScopedErrnoAccessGuard() noexcept {
    if (!entered) return;
    if (bound_slot != nullptr) {
      bound_slot->errno_access_depth.fetch_sub(1U, std::memory_order_release);
      g_errno_probe_active_count.fetch_sub(1U, std::memory_order_release);
    } else if (slot_idx < kErrnoProbeCap) {
      g_errno_probe_active_keys[slot_idx].store(0U, std::memory_order_release);
      g_errno_probe_active_count.fetch_sub(1U, std::memory_order_release);
    }
  }
};

bool in_internal_errno_access() noexcept {
  if (g_errno_probe_active_count.load(std::memory_order_acquire) == 0U) return false;
  if (const EngineThreadSlot* ts = find_current_thread_slot(true)) {
    if (ts->errno_access_depth.load(std::memory_order_acquire) != 0U) return true;
  }
  const uintptr_t key = current_errno_probe_key();
  const size_t base = (static_cast<size_t>(key >> 4U) * 2654435761U) & (kErrnoProbeCap - 1U);
  for (size_t i = 0U; i != kErrnoProbeCap; ++i) {
    if (g_errno_probe_active_keys[(base + i) & (kErrnoProbeCap - 1U)].load(
            std::memory_order_acquire) == key) {
      return true;
    }
  }
  return false;
}

int read_errno_no_recurse() noexcept {
  if (in_internal_errno_access()) return 0;
  ScopedErrnoAccessGuard guard;
  if (!guard.entered) return 0;
  return errno;
}

void write_errno_no_recurse(int err_val) noexcept {
  if (in_internal_errno_access()) return;
  ScopedErrnoAccessGuard guard;
  if (!guard.entered) return;
  errno = err_val;
}
#endif

inline void publish_fast_slot_cache(uintptr_t tp, uint32_t pid, pid_t tid, uint64_t cookie,
                                    uint64_t starttime, EngineThreadSlot* slot,
                                    bool allow_pthread_tls = true) noexcept {
  // Never cache overflow EngineThreadSegment pointers: segments can be munmap()'d upon reclaim.
  if (!is_inline_thread_slot(slot)) return;
  if (allow_pthread_tls && !current_thread_on_altstack()) {
    ScopedTlsProbeGuard tls_guard(tp);
    if (tls_guard.entered && ensure_fast_slot_tls_key_ready()) {
      if (set_fast_slot_tls_specific(slot)) {
        slot->tls_key_bound.store(true, std::memory_order_release);
      }
    }
  }
  FastThreadSlotCacheEntry& e = g_fast_slot_cache[fast_cache_index(tp, tid)];
  e.tp.store(0U, std::memory_order_release);
  e.slot.store(slot, std::memory_order_relaxed);
  e.cookie.store(cookie, std::memory_order_relaxed);
  e.starttime.store(starttime, std::memory_order_relaxed);
  e.tid.store(tid, std::memory_order_relaxed);
  e.pid.store(pid, std::memory_order_relaxed);
  e.verify_tick.store(0U, std::memory_order_relaxed);
  e.tp.store(tp, std::memory_order_release);
}

inline void invalidate_fast_slot_cache_for_slot(const EngineThreadSlot* slot) noexcept {
  if (!is_inline_thread_slot(slot)) return;
  for (size_t i = 0U; i != kFastSlotCacheCap; ++i) {
    if (g_fast_slot_cache[i].slot.load(std::memory_order_acquire) == slot) {
      g_fast_slot_cache[i].tp.store(0U, std::memory_order_release);
      g_fast_slot_cache[i].starttime.store(0ULL, std::memory_order_relaxed);
      g_fast_slot_cache[i].slot.store(nullptr, std::memory_order_release);
    }
  }
}

inline void clear_all_fast_slot_caches() noexcept {
  for (size_t i = 0U; i != kFastSlotCacheCap; ++i) {
    g_fast_slot_cache[i].tp.store(0U, std::memory_order_relaxed);
    g_fast_slot_cache[i].pid.store(0U, std::memory_order_relaxed);
    g_fast_slot_cache[i].tid.store(0, std::memory_order_relaxed);
    g_fast_slot_cache[i].cookie.store(0ULL, std::memory_order_relaxed);
    g_fast_slot_cache[i].starttime.store(0ULL, std::memory_order_relaxed);
    g_fast_slot_cache[i].verify_tick.store(0U, std::memory_order_relaxed);
    g_fast_slot_cache[i].slot.store(nullptr, std::memory_order_release);
  }
}
#if YUKIIHOOK_ARCH_SUPPORTED
void* g_post_fork_dead_listener_overflows = nullptr;
ProxyRecord* g_post_fork_dead_proxies = nullptr;
ListenerTargetHub* g_post_fork_dead_hubs = nullptr;
#if YUKIIHOOK_ENABLE_LISTENER || YUKIIHOOK_ENABLE_INSTRUMENT
ActiveDispatchOverflowChunk* g_post_fork_dead_dispatch_chunks = nullptr;
#endif
#endif
#if YUKIIHOOK_ENABLE_LISTENER
ActiveInvocationOverflowNode* g_post_fork_dead_inv_overflows = nullptr;
#endif
SuspendedTxOverflowNode* g_post_fork_dead_suspended_tx_overflows = nullptr;

[[nodiscard]] uint64_t query_tid_starttime(pid_t pid, pid_t tid) noexcept {
  if (pid <= 0 || tid <= 0) return 0ULL;
  char path[64]{};
  size_t pos = 0U;
  auto append_str = [&](const char* s) noexcept {
    while (*s != '\0' && pos + 1U < sizeof(path)) path[pos++] = *s++;
  };
  auto append_uint = [&](uint64_t v) noexcept {
    char rev[24]{};
    size_t n = 0U;
    do {
      rev[n++] = static_cast<char>('0' + (v % 10ULL));
      v /= 10ULL;
    } while (v != 0ULL && n < sizeof(rev));
    while (n != 0U && pos + 1U < sizeof(path)) path[pos++] = rev[--n];
  };
  append_str("/proc/");
  append_uint(static_cast<uint64_t>(pid));
  append_str("/task/");
  append_uint(static_cast<uint64_t>(tid));
  append_str("/stat");
  path[pos] = '\0';

  const int fd = raw_sys::sys_openat_ro(path);
  if (fd < 0) return 0ULL;
  char buf[512];
  raw_sys::raw_zero_bytes(buf, sizeof(buf));
  const ssize_t n = raw_sys::sys_read(fd, buf, sizeof(buf) - 1U);
  (void)raw_sys::sys_close(fd);
  if (n <= 0) return 0ULL;
  buf[n] = '\0';
  const char* rparen = raw_sys::raw_find_last_char(buf, static_cast<size_t>(n), ')');
  if (rparen == nullptr || rparen[1] != ' ') return 0ULL;
  const char* p = rparen + 2;
  // Field 3 is state; field 22 is starttime -> skip 19 space-delimited fields.
  for (unsigned field = 3U; field < 22U; ++field) {
    while (*p != '\0' && *p != ' ') ++p;
    while (*p == ' ') ++p;
    if (*p == '\0') return 0ULL;
  }
  uint64_t val = 0ULL;
  bool any = false;
  while (*p >= '0' && *p <= '9') {
    val = (val * 10ULL) + static_cast<uint64_t>(*p - '0');
    any = true;
    ++p;
  }
  return any ? val : 0ULL;
}

[[nodiscard]] bool thread_slot_owner_dead_or_recycled(pid_t pid, pid_t tid,
                                                      const EngineThreadSlot& slot) noexcept {
  if (!quiesce_detail::tid_alive(pid, tid)) return true;
  const uint64_t recorded = slot.owner_starttime.load(std::memory_order_acquire);
  if (recorded == 0ULL) return false;
  const uint64_t cur_start = query_tid_starttime(pid, tid);
  return cur_start != 0ULL && cur_start != recorded;
}

#if YUKIIHOOK_ARCH_SUPPORTED && (YUKIIHOOK_ENABLE_LISTENER || YUKIIHOOK_ENABLE_INSTRUMENT)
inline void release_dispatch_frame_pins(const ActiveDispatchFrame& d) noexcept {
  if (d.inst_rec != nullptr) {
    d.inst_rec->active_calls.fetch_sub(1U, std::memory_order_release);
  }
  if (d.enter_only_hub != nullptr) {
    if (d.enter_only_hub->chain_pin != nullptr) {
      d.enter_only_hub->chain_pin->active_calls.fetch_sub(1U, std::memory_order_release);
    }
    d.enter_only_hub->active_calls.fetch_sub(1U, std::memory_order_release);
  }
}

inline void free_dispatch_frame_heaps(const ActiveDispatchFrame& d) noexcept {
  if (d.leave_overflow_slots != nullptr) arena::free_bytes(d.leave_overflow_slots);
  if (d.enter_snap_heap != nullptr) arena::free_bytes(d.enter_snap_heap);
  if (d.enter_leave_heap != nullptr) arena::free_bytes(d.enter_leave_heap);
}

template <typename DeferFn>
inline void defer_dispatch_frame_heaps(ActiveDispatchFrame& d, DeferFn&& defer_fn) noexcept {
  defer_fn(d.leave_overflow_slots);
  d.leave_overflow_slots = nullptr;
  defer_fn(d.enter_snap_heap);
  d.enter_snap_heap = nullptr;
  defer_fn(d.enter_leave_heap);
  d.enter_leave_heap = nullptr;
}
#endif

inline void reset_slot_runtime_fields(EngineThreadSlot& slot) noexcept {
#if defined(__aarch64__) || (defined(__linux__) && (defined(__x86_64__) || defined(__i386__)))
  slot.pthread_stack_begin.store(0U, std::memory_order_relaxed);
  slot.pthread_stack_end.store(0U, std::memory_order_relaxed);
#endif
  slot.hook_ctx = {};
#if YUKIIHOOK_ENABLE_LISTENER
  slot.active_inv_stack.depth = 0U;
#endif
#if defined(__linux__) && defined(__x86_64__)
  slot.ignore_depth.store(0U, std::memory_order_relaxed);
#else
  slot.ignore_depth = 0U;
#endif
  slot.active_dispatch_depth = 0U;
  slot.stack_vma_lo = 0U;
  slot.stack_vma_hi = 0U;
  slot.bypassed_thunk_target = 0U;
  slot.bypassed_thunk_sp = 0U;
  slot.bypassed_thunk_lr = 0U;
  slot.next_shadow_seq = 0ULL;
#if defined(__arm__)
  slot.ehabi_phase1_ucbp = 0U;
  slot.ehabi_phase1_sp = 0U;
  slot.ehabi_phase1_expected_pc = 0U;
  slot.ehabi_phase1_max_seq = 0ULL;
#endif
#if YUKIIHOOK_ARCH_X86
  slot.x86_callee_pop_resolving = 0U;
#endif
  slot.owner_pid.store(0U, std::memory_order_relaxed);
  slot.owner_tp.store(0U, std::memory_order_relaxed);
  slot.owner_cookie.store(0ULL, std::memory_order_relaxed);
  slot.owner_starttime.store(0ULL, std::memory_order_relaxed);
}

#if defined(__x86_64__) || defined(__i386__)
// A native return lease or suspended callback can survive its creating thread.
// Keep its original storage and pins until the corresponding continuation ends.
[[nodiscard]] bool has_retained_intel_frames(const EngineThreadSlot& slot) noexcept {
  if (slot.proxy_stack.depth != 0U || slot.active_dispatch_depth != 0U) return true;
#if YUKIIHOOK_ENABLE_LISTENER
  if (slot.listener_stack.depth != 0U || slot.active_inv_stack.depth != 0U ||
      slot.active_inv_stack.overflow_top != nullptr)
    return true;
#endif
#if YUKIIHOOK_ENABLE_LISTENER || YUKIIHOOK_ENABLE_INSTRUMENT
  if (slot.dispatch_stack.depth != 0U || slot.dispatch_stack.overflow_top != nullptr) return true;
#endif
  return false;
}
#endif

#if defined(__aarch64__) || (defined(__linux__) && (defined(__x86_64__) || defined(__i386__)))
void remember_pthread_stack(EngineThreadSlot& slot) noexcept {
  // Binding can first occur on a signal stack or before strict GCS is enabled.
  // Leave the bounds unknown until this thread can safely query its own stack.
  const pid_t self = raw_sys::sys_gettid();
  if (current_thread_on_altstack() || arena::is_locked_by_current_thread() ||
      is_thread_batch_quiesced() ||
      g_thread_table.mutex_owner_tid.load(std::memory_order_relaxed) == self ||
      g_tx_mutex_owner_tid.load(std::memory_order_relaxed) == self)
    return;
  ScopedTlsProbeGuard guard(zero_tls::hw_thread_tp());
  if (!guard.entered) return;
  // pthread_getattr_np may call hooked libc functions and change errno.
  ScopedErrnoAccessGuard internal;
  if (!internal.entered) return;
  int* const error = &errno;
  const int saved = *error;
  pthread_attr_t attr;
  if (pthread_getattr_np(pthread_self(), &attr) == 0) {
    void* base = nullptr;
    size_t size = 0U;
    if (pthread_attr_getstack(&attr, &base, &size) == 0 && size != 0U &&
        reinterpret_cast<uintptr_t>(base) <= UINTPTR_MAX - size) {
      const uintptr_t lo = reinterpret_cast<uintptr_t>(base);
      slot.pthread_stack_begin.store(lo, std::memory_order_release);
      slot.pthread_stack_end.store(lo + size, std::memory_order_release);
    }
    (void)pthread_attr_destroy(&attr);
  }
  *error = saved;
}
#endif

#if YUKIIHOOK_ARCH_SUPPORTED
template <typename Owner>
void release_shadow_call(Owner* owner) noexcept {
  if (owner == nullptr) return;
  if (owner->chain_pin != nullptr) {
    owner->chain_pin->active_calls.fetch_sub(1U, std::memory_order_release);
  }
  owner->active_calls.fetch_sub(1U, std::memory_order_release);
}

template <typename Frame>
void release_shadow_unwind([[maybe_unused]] const Frame& frame) noexcept {
#if defined(__aarch64__)
  release_a64_unwind_slot_bit(frame.unwind_slot);
  if (frame.full_sve) dec_a64_full_sve_exits();
#endif
}
#endif

#if defined(__aarch64__)
bool on_recorded_pthread_stack(const EngineThreadSlot& slot, uintptr_t sp) noexcept {
  const uintptr_t address = sig_guard::detail::strip_tbi_addr(sp) - 1U;
  const uintptr_t hi = slot.pthread_stack_end.load(std::memory_order_acquire);
  const uintptr_t lo = slot.pthread_stack_begin.load(std::memory_order_acquire);
  return address >= lo && address < hi;
}

bool unmapped_stack_page(uintptr_t page, size_t page_size) noexcept {
  unsigned char resident;
  return raw_sys::raw_call6(__NR_mincore, page, page_size,
                            reinterpret_cast<uintptr_t>(&resident)) == -ENOMEM;
}

template <typename Frame>
uintptr_t external_gcs_stack_address(const EngineThreadSlot& slot, const Frame& frame) noexcept {
  if (frame.gcs_header == 0U || frame.entry_sp == 0U) return 0U;
  if (on_recorded_pthread_stack(slot, frame.entry_sp)) return 0U;
  return sig_guard::detail::strip_tbi_addr(frame.entry_sp) - 1U;
}

// Only the shadow records move. Headers referenced by a live callee keep their address.
template <typename Stack, typename Keep, typename Discard, typename Free>
void filter_shadow_stack(Stack& stack, Keep keep, Discard discard, Free release) noexcept {
  uint32_t kept = 0U;
  for (uint32_t i = 0U; i < stack.depth; ++i) {
    auto& frame = stack.frames[i];
    if (keep(frame)) {
      if (i != kept) raw_sys::raw_copy_bytes(&stack.frames[kept], &frame, sizeof(frame));
      ++kept;
    } else {
      discard(frame);
    }
  }
  stack.depth = kept;
  if (kept == 0U) release(stack.detach_ext_raw());
}

#if YUKIIHOOK_ENABLE_LISTENER || YUKIIHOOK_ENABLE_INSTRUMENT
template <typename Defer>
void discard_native_callbacks(EngineThreadSlot& slot, Defer defer) noexcept {
  if (slot.pthread_stack_end.load(std::memory_order_acquire) == 0U) return;
#if YUKIIHOOK_ENABLE_LISTENER
  auto discard_invocation = [&](const ActiveInvocationFrame& frame) {
    if (!on_recorded_pthread_stack(slot, frame.frame_sp)) return false;
    if (frame.listener_node != nullptr)
      frame.listener_node->active_callbacks.fetch_sub(1U, std::memory_order_release);
    return true;
  };
  auto& inv = slot.active_inv_stack;
  for (auto** link = &inv.overflow_top; *link != nullptr;) {
    auto* node = *link;
    if (discard_invocation(node->frame)) {
      *link = node->prev;
      defer(node);
    } else {
      link = &node->prev;
    }
  }
  inv.depth = static_cast<uint32_t>(
      std::remove_if(inv.frames, inv.frames + inv.depth, discard_invocation) - inv.frames);
#endif
  auto& dispatch = slot.dispatch_stack;
  // Walk downward through logical call depths, including pushes that failed
  // to allocate a record. Preserve their positions relative to surviving calls.
  uint32_t depth = dispatch.pushed_depth + dispatch.failed_push_count;
  uint32_t failed = dispatch.failed_push_count;
  auto discard_dispatch = [&](ActiveDispatchFrame* frames, uint32_t& count) {
    for (uint32_t i = count; i != 0U; --i) {
      while (failed != 0U && dispatch.failed_pushes[failed - 1U] >= depth) {
        --failed;
        --depth;
      }
      --depth;
      auto& frame = frames[i - 1U];
      if (!on_recorded_pthread_stack(slot, frame.frame_sp)) continue;
      release_dispatch_frame_pins(frame);
      defer_dispatch_frame_heaps(frame, defer);
      std::move(frames + i, frames + count, &frame);
      --count;
      --slot.active_dispatch_depth;
      --dispatch.pushed_depth;
      for (uint32_t j = failed; j < dispatch.failed_push_count; ++j) --dispatch.failed_pushes[j];
    }
  };
  for (auto** link = &dispatch.overflow_top; *link != nullptr;) {
    auto* chunk = *link;
    discard_dispatch(chunk->frames, chunk->count);
    if (chunk->count == 0U) {
      *link = chunk->prev;
      defer(chunk);
    } else {
      link = &chunk->prev;
    }
  }
  discard_dispatch(dispatch.frames, dispatch.depth);
}
#endif

template <typename Frame>
uint32_t gcs_header_index(const Frame& frame) noexcept {
  return reinterpret_cast<const GcsReturnFrame*>(frame.gcs_header)->index;
}
#endif

// A dead worker's transactions belong to the thread, even when a fiber
// keeps its return frames alive. Transfer the lists under the transaction lock.
void queue_abandoned_slot_transactions(EngineThreadSlot& slot, pid_t owner_tid,
                                       uint64_t expected_state) noexcept {
  const pid_t self = raw_sys::sys_gettid();
  const bool held = self > 0 && g_tx_mutex_owner_tid.load(std::memory_order_acquire) == self;
  if (!held) {
    g_tx_mutex.lock();
    g_tx_mutex_owner_tid.store(self, std::memory_order_release);
  }
  SuspendedTxOverflowNode* overflow = nullptr;
  if (slot.owner_state.load(std::memory_order_acquire) == expected_state) {
    auto enqueue = [&](TxBatchList& list) {
      if (list.head != nullptr || list.depth != 0U)
        defer_abandoned_tx_chunks_unlocked(list.head, owner_tid);
      list = {};
    };
    overflow = slot.suspended_tx_overflow;
    slot.suspended_tx_overflow = nullptr;
    for (auto* node = overflow; node != nullptr; node = node->next) enqueue(node->tx);
    for (uint32_t i = 0U; i < slot.suspended_tx_count && i < EngineThreadSlot::kMaxSuspendedTx; ++i)
      enqueue(slot.suspended_tx[i]);
    slot.suspended_tx_count = 0U;
    enqueue(slot.tx);
  }
  if (!held) {
    g_tx_mutex_owner_tid.store(0, std::memory_order_release);
    g_tx_mutex.unlock();
  }
  while (overflow != nullptr) {
    auto* next = overflow->next;
    free_suspended_tx_overflow_node(overflow);
    overflow = next;
  }
}

[[nodiscard]] bool claim_abandoned_slot(EngineThreadSlot& slot, uint64_t state,
                                        [[maybe_unused]] pid_t self,
                                        [[maybe_unused]] pid_t dead_tid) noexcept {
  const uint32_t gen = EngineThreadSlot::owner_state_gen(state);
  const uint64_t reclaiming = EngineThreadSlot::pack_owner_state(gen + 1U, kReclaimingTid);
#if defined(__aarch64__)
  // A detached owner cannot gain new frames. Header indices stay unique while
  // the mutation lock is released to query mappings and other fibers return.
  uintptr_t pages[ProxyShadowStack::kMaxCap + ListenerShadowStack::kMaxCap]{};
  [[maybe_unused]] auto* const listener_pages = pages + ProxyShadowStack::kMaxCap;
  const size_t page_size = raw_sys::page_size();
  bool has_external = false;
  void* dead_buffers = nullptr;
  auto defer = [&](void* p) {
    if (p != nullptr) {
      *static_cast<void**>(p) = dead_buffers;
      dead_buffers = p;
    }
  };
  auto free_buffers = [&] {
    while (dead_buffers != nullptr) {
      void* buffer = dead_buffers;
      dead_buffers = *static_cast<void**>(buffer);
      arena::free_bytes(buffer);
    }
  };
  bool newly_detached = false;
  // A signal handler can resume a fiber on this very thread. Let it run
  // before or after each mutation, when its return can acquire the slot.
  {
    alloc_detail::ScopedAsyncSignalMask mask(true);
    ScopedShadowMut mut(&slot, self);
    if (!mut.acquired || slot.owner_state.load(std::memory_order_acquire) != state) return false;
    auto collect = [&](const auto& stack, uintptr_t* stack_pages) {
      for (uint32_t i = 0U; i < stack.depth; ++i) {
        const auto& frame = stack.frames[i];
        const uintptr_t addr = external_gcs_stack_address(slot, frame);
        if (addr == 0U) continue;
        stack_pages[gcs_header_index(frame)] = addr & ~(page_size - 1U);
        has_external = true;
      }
    };
    collect(slot.proxy_stack, pages);
#if YUKIIHOOK_ENABLE_LISTENER
    collect(slot.listener_stack, listener_pages);
#endif
    if (!has_external) {
      return slot.owner_state.compare_exchange_strong(state, reclaiming, std::memory_order_acq_rel);
    }
    const pid_t tid = EngineThreadSlot::owner_state_tid(state);
    if (tid > 0) {
      const uint64_t detached =
          EngineThreadSlot::pack_owner_state(gen, EngineThreadSlot::detached_tid(tid));
      if (!slot.owner_state.compare_exchange_strong(state, detached, std::memory_order_acq_rel))
        return false;
      state = detached;
      newly_detached = true;
#if YUKIIHOOK_ENABLE_LISTENER || YUKIIHOOK_ENABLE_INSTRUMENT
      // External return records can outlive unrelated native callbacks.
      discard_native_callbacks(slot, defer);
#endif
    }
  }
  if (newly_detached) {
    free_buffers();
    queue_abandoned_slot_transactions(slot, dead_tid, state);
  }
  uintptr_t last_page = 0U;
  bool unmapped = false;
  for (auto& page : pages) {
    if (page == 0U) continue;
    if (page != last_page) {
      unmapped = unmapped_stack_page(page, page_size);
      last_page = page;
    }
    if (unmapped) page = 0U;
  }
  bool claimed = false;
  {
    alloc_detail::ScopedAsyncSignalMask mask(true);
    ScopedShadowMut mut(&slot, self);
    if (!mut.acquired || slot.owner_state.load(std::memory_order_acquire) != state) return false;
    filter_shadow_stack(
        slot.proxy_stack,
        [&](const auto& f) { return f.gcs_header != 0U && pages[gcs_header_index(f)] != 0U; },
        [&](const auto& f) {
          release_shadow_call(f.record);
          release_shadow_unwind(f);
        },
        defer);
    bool empty = slot.proxy_stack.depth == 0U;
#if YUKIIHOOK_ENABLE_LISTENER
    filter_shadow_stack(
        slot.listener_stack,
        [&](const auto& f) {
          return f.gcs_header != 0U && listener_pages[gcs_header_index(f)] != 0U;
        },
        [&](const auto& f) {
          release_shadow_call(f.hub);
          release_shadow_unwind(f);
          defer(f.overflow_slots);
        },
        defer);
    empty = empty && slot.listener_stack.depth == 0U;
#endif
    if (empty)
      claimed =
          slot.owner_state.compare_exchange_strong(state, reclaiming, std::memory_order_acq_rel);
  }
  free_buffers();
  return claimed;
#elif defined(__x86_64__) || defined(__i386__)
  // A dead native thread does not prove that its paused or migrated fibers
  // cannot return. Keep every published CALL identity and its owning storage;
  // an explicit quiescent abandon path, not an SP comparison, must retire it.
  alloc_detail::ScopedAsyncSignalMask mask(true);
  ScopedShadowMut mut(&slot, self);
  if (!mut.acquired || slot.owner_state.load(std::memory_order_acquire) != state) return false;
  if (has_retained_intel_frames(slot)) {
    const pid_t tid = EngineThreadSlot::owner_state_tid(state);
    if (tid > 0) {
      const uint64_t detached =
          EngineThreadSlot::pack_owner_state(gen, EngineThreadSlot::detached_tid(tid));
      (void)slot.owner_state.compare_exchange_strong(state, detached, std::memory_order_acq_rel);
      invalidate_fast_slot_cache_for_slot(&slot);
    }
    return false;
  }
  return slot.owner_state.compare_exchange_strong(state, reclaiming, std::memory_order_acq_rel);
#else
  return slot.owner_state.compare_exchange_strong(state, reclaiming, std::memory_order_acq_rel);
#endif
}

void reset_abandoned_thread_slot(EngineThreadSlot& slot, pid_t dead_tid) noexcept {
  queue_abandoned_slot_transactions(slot, dead_tid,
                                    slot.owner_state.load(std::memory_order_relaxed));
#if defined(__aarch64__)
  if (slot.deferred_a64_unwind_slot_plus1 != 0U) {
    release_a64_unwind_slot_bit(static_cast<int32_t>(slot.deferred_a64_unwind_slot_plus1 - 1U));
    slot.deferred_a64_unwind_slot_plus1 = 0U;
  }
#endif
#if defined(__aarch64__) || defined(__arm__)
  while (slot.proxy_stack.depth != 0U) {
    const ProxyShadowFrame frame = slot.proxy_stack.frames[--slot.proxy_stack.depth];
    release_shadow_unwind(frame);
    release_shadow_call(frame.record);
  }
  if (void* p_ext = slot.proxy_stack.detach_ext_raw()) {
    arena::free_bytes(p_ext);
  }
#if YUKIIHOOK_ENABLE_LISTENER
  while (slot.listener_stack.depth != 0U) {
    ListenerShadowFrame frame = slot.listener_stack.frames[--slot.listener_stack.depth];
    slot.listener_stack.frames[slot.listener_stack.depth].overflow_slots = nullptr;
    free_listener_frame_overflow(frame);
    release_shadow_unwind(frame);
    release_shadow_call(frame.hub);
  }
  if (void* l_ext = slot.listener_stack.detach_ext_raw()) {
    arena::free_bytes(l_ext);
  }
#endif
#if YUKIIHOOK_ENABLE_LISTENER || YUKIIHOOK_ENABLE_INSTRUMENT
  while (ActiveDispatchOverflowChunk* top = slot.dispatch_stack.overflow_top) {
    while (top->count != 0U) {
      const ActiveDispatchFrame d = top->frames[--top->count];
      release_dispatch_frame_pins(d);
      free_dispatch_frame_heaps(d);
    }
    slot.dispatch_stack.overflow_top = top->prev;
    arena::free_obj(top);
  }
  while (slot.dispatch_stack.depth != 0U) {
    const ActiveDispatchFrame d = slot.dispatch_stack.frames[--slot.dispatch_stack.depth];
    release_dispatch_frame_pins(d);
    free_dispatch_frame_heaps(d);
  }
  slot.dispatch_stack.pushed_depth = 0U;
  slot.dispatch_stack.failed_push_count = 0U;
#endif
#endif
#if defined(__x86_64__) || defined(__i386__)
  // claim_abandoned_slot refuses a slot with outstanding Intel return frames.
  // Only its now-empty stack extensions can be returned to the allocator here.
  if (void* p_ext = slot.proxy_stack.detach_ext_raw()) arena::free_bytes(p_ext);
#if YUKIIHOOK_ENABLE_LISTENER
  if (void* l_ext = slot.listener_stack.detach_ext_raw()) arena::free_bytes(l_ext);
#endif
#endif
  slot.tls_key_bound.store(false, std::memory_order_release);
#if YUKIIHOOK_ENABLE_LISTENER
  while (ActiveInvocationOverflowNode* ov = slot.active_inv_stack.overflow_top) {
    slot.active_inv_stack.overflow_top = ov->prev;
    if (ov->frame.listener_node != nullptr) {
      ov->frame.listener_node->active_callbacks.fetch_sub(1U, std::memory_order_release);
    }
    arena::free_obj(ov);
  }
  while (slot.active_inv_stack.depth != 0U) {
    const uint32_t idx = slot.active_inv_stack.depth - 1U;
    const ActiveInvocationFrame inv_f = slot.active_inv_stack.frames[idx];
    slot.active_inv_stack.frames[idx] = {};
    slot.active_inv_stack.depth = idx;
    if (inv_f.listener_node != nullptr) {
      inv_f.listener_node->active_callbacks.fetch_sub(1U, std::memory_order_release);
    }
  }
#endif
  slot.errno_access_depth.store(0U, std::memory_order_relaxed);
#if !defined(__aarch64__)
  slot.shadow_mut_tid.store(0, std::memory_order_release);
#endif
  reset_slot_runtime_fields(slot);
}

void bind_slot_to_current_thread(EngineThreadSlot& slot, pid_t self,
                                 bool allow_pthread_tls = true) noexcept {
  invalidate_fast_slot_cache_for_slot(&slot);
#if defined(__aarch64__)
  if (allow_pthread_tls && process_gcs_mode() == GcsMode::kEnabledStrict)
    remember_pthread_stack(slot);
#elif defined(__linux__) && (defined(__x86_64__) || defined(__i386__))
  if (allow_pthread_tls) remember_pthread_stack(slot);
#endif
  const pid_t raw_pid = raw_sys::sys_getpid();
  const uint32_t cur_pid = raw_pid > 0 ? static_cast<uint32_t>(raw_pid) : 1U;
  const uintptr_t tp = zero_tls::hw_thread_tp();
  const uint64_t cur_start = query_tid_starttime(raw_pid, self);
  uint64_t cookie = g_next_slot_cookie.fetch_add(1ULL, std::memory_order_relaxed) + 1ULL;
  if (cookie == 0ULL) {
    cookie = g_next_slot_cookie.fetch_add(1ULL, std::memory_order_relaxed) + 1ULL;
  }
  slot.tls_key_bound.store(false, std::memory_order_relaxed);
  slot.owner_pid.store(cur_pid, std::memory_order_relaxed);
  slot.owner_tp.store(tp, std::memory_order_relaxed);
  slot.owner_starttime.store(cur_start, std::memory_order_release);
  slot.owner_cookie.store(cookie, std::memory_order_release);
  publish_fast_slot_cache(tp, cur_pid, self, cookie, cur_start, &slot, allow_pthread_tls);
}

[[nodiscard]] bool verify_slot_not_recycled(EngineThreadSlot& slot, pid_t self,
                                            uint64_t observed_state,
                                            bool non_blocking = false) noexcept {
  const pid_t raw_pid = raw_sys::sys_getpid();
  const uint32_t cur_pid = raw_pid > 0 ? static_cast<uint32_t>(raw_pid) : 1U;
  const uintptr_t tp = zero_tls::hw_thread_tp();
  const uint32_t slot_pid = slot.owner_pid.load(std::memory_order_acquire);
  const uintptr_t slot_tp = slot.owner_tp.load(std::memory_order_acquire);
  const uint64_t slot_cookie = slot.owner_cookie.load(std::memory_order_acquire);
  const uint64_t recorded_start = slot.owner_starttime.load(std::memory_order_acquire);
  const uint64_t cur_start = query_tid_starttime(raw_pid, self);
  const bool same_pid = (slot_pid == 0U || slot_pid == cur_pid);
  const bool recycled_by_tp = (same_pid && tp != 0U && slot_tp != 0U && slot_tp != tp);
  const bool recycled_by_time =
      (same_pid && recorded_start != 0ULL && cur_start != 0ULL && cur_start != recorded_start);
  bool recycled_by_tls_key = false;
  if (same_pid && !recycled_by_tp && !recycled_by_time && !non_blocking &&
      is_inline_thread_slot(&slot) && slot.tls_key_bound.load(std::memory_order_acquire) &&
      fast_slot_tls_key_is_ready() && !current_thread_on_altstack()) {
    ScopedTlsProbeGuard tls_guard(tp);
    if (tls_guard.entered && get_fast_slot_tls_specific() != &slot) {
      recycled_by_tls_key = true;
    }
  }
  if (slot_cookie != 0ULL && slot_pid == cur_pid && tp != 0U && slot_tp == tp &&
      !recycled_by_time && !recycled_by_tls_key) {
    publish_fast_slot_cache(tp, cur_pid, self, slot_cookie,
                            recorded_start != 0ULL ? recorded_start : cur_start, &slot,
                            !non_blocking);
    return true;
  }
  if (!same_pid) {
    // Inherited across fork() under FORK_NONE on the same numerical TID or adopted slot:
    // rebind pid/tp/starttime in-place while preserving active shadow return frames.
    if (tp == 0U || slot_tp == 0U || slot_tp == tp) {
      slot.tx = {};
      slot.owner_pid.store(cur_pid, std::memory_order_relaxed);
      slot.owner_tp.store(tp, std::memory_order_relaxed);
      slot.owner_starttime.store(cur_start, std::memory_order_release);
      uint64_t cookie = slot_cookie;
      if (cookie == 0ULL) {
        cookie = g_next_slot_cookie.fetch_add(1ULL, std::memory_order_relaxed) + 1ULL;
        slot.owner_cookie.store(cookie, std::memory_order_release);
      }
      publish_fast_slot_cache(tp, cur_pid, self, cookie, cur_start, &slot, !non_blocking);
      return true;
    }
  }
  if (recycled_by_tp || recycled_by_time || recycled_by_tls_key || !same_pid) {
    ScopedInitializingTid init_guard(self);
    std::atomic_signal_fence(std::memory_order_seq_cst);
    const uint32_t gen = EngineThreadSlot::owner_state_gen(observed_state);
    if (!claim_abandoned_slot(slot, observed_state, self, same_pid ? self : 0)) {
      return false;
    }
    invalidate_fast_slot_cache_for_slot(&slot);
    reset_abandoned_thread_slot(slot, same_pid ? self : 0);
#if defined(__aarch64__)
    if (!non_blocking && process_gcs_mode() == GcsMode::kEnabledStrict)
      remember_pthread_stack(slot);
#elif defined(__linux__) && (defined(__x86_64__) || defined(__i386__))
    if (!non_blocking) remember_pthread_stack(slot);
#endif
    uint64_t cookie = g_next_slot_cookie.fetch_add(1ULL, std::memory_order_relaxed) + 1ULL;
    if (cookie == 0ULL) {
      cookie = g_next_slot_cookie.fetch_add(1ULL, std::memory_order_relaxed) + 1ULL;
    }
    slot.owner_pid.store(cur_pid, std::memory_order_relaxed);
    slot.owner_tp.store(tp, std::memory_order_relaxed);
    slot.owner_starttime.store(cur_start, std::memory_order_release);
    slot.owner_cookie.store(cookie, std::memory_order_release);
    slot.owner_state.store(EngineThreadSlot::pack_owner_state(gen + 2U, self),
                           std::memory_order_release);
    publish_fast_slot_cache(tp, cur_pid, self, cookie, cur_start, &slot, !non_blocking);
    return true;
  }
  if (slot_cookie != 0ULL) {
    if (slot_pid == 0U) slot.owner_pid.store(cur_pid, std::memory_order_relaxed);
    if (tp != 0U && slot_tp == 0U) slot.owner_tp.store(tp, std::memory_order_relaxed);
    publish_fast_slot_cache(tp, cur_pid, self, slot_cookie,
                            recorded_start != 0ULL ? recorded_start : cur_start, &slot,
                            !non_blocking);
    return true;
  }
  bind_slot_to_current_thread(slot, self, !non_blocking);
  return true;
}

void reclaim_dead_and_empty_thread_segments() noexcept {
  const pid_t self = raw_sys::sys_gettid();
  if (self <= 0 || g_initializing_tids.contains(self) ||
      g_thread_table.mutex_owner_tid.load(std::memory_order_relaxed) == self)
    return;
  {
    ScopedInitializingTid init_guard(self);
    std::atomic_signal_fence(std::memory_order_seq_cst);
    arena::LockGuard<arena::InternalMutex> lock(g_thread_table.overflow_mutex);
    g_thread_table.mutex_owner_tid.store(self, std::memory_order_relaxed);
    struct ReclaimInitGuard {
      ~ReclaimInitGuard() noexcept {
        g_thread_table.mutex_owner_tid.store(0, std::memory_order_relaxed);
        std::atomic_signal_fence(std::memory_order_seq_cst);
      }
    } rguard{};
    if (g_thread_table.retired_segments != nullptr &&
        g_thread_table.active_walkers.load(std::memory_order_seq_cst) == 0U) {
      EngineThreadSegment* r = g_thread_table.retired_segments;
      g_thread_table.retired_segments = nullptr;
      while (r != nullptr) {
        EngineThreadSegment* rnext = r->retired_next;
        arena::free_obj(r);
        r = rnext;
      }
    }

    const pid_t pid = raw_sys::sys_getpid();
    auto reclaim_slot = [&](EngineThreadSlot& slot) noexcept {
      const uint64_t state = slot.owner_state.load(std::memory_order_acquire);
      const pid_t tid = EngineThreadSlot::owner_state_tid(state);
      if (tid == 0) return true;
      if (!EngineThreadSlot::can_hold_return_frames(tid) || tid == self) return false;
      if (tid > 0 && !thread_slot_owner_dead_or_recycled(pid, tid, slot)) return false;
      const pid_t dead_tid = tid > 0 ? tid : EngineThreadSlot::detached_tid(tid);
      if (!claim_abandoned_slot(slot, state, self, dead_tid)) return false;
      invalidate_fast_slot_cache_for_slot(&slot);
      reset_abandoned_thread_slot(slot, dead_tid);
      slot.owner_state.store(
          EngineThreadSlot::pack_owner_state(EngineThreadSlot::owner_state_gen(state) + 2U, 0),
          std::memory_order_release);
      return true;
    };
    for (auto& slot : g_thread_table.inline_slots) (void)reclaim_slot(slot);

    EngineThreadSegment* prev = nullptr;
    EngineThreadSegment* cur = g_thread_table.overflow_head.load(std::memory_order_acquire);
    while (cur != nullptr) {
      bool any_live = false;
      for (auto& slot : cur->slots) {
        if (!reclaim_slot(slot)) any_live = true;
      }
      EngineThreadSegment* next = cur->next.load(std::memory_order_acquire);
      if (!any_live) {
        if (prev != nullptr)
          prev->next.store(next, std::memory_order_seq_cst);
        else
          g_thread_table.overflow_head.store(next, std::memory_order_seq_cst);
        if (g_thread_table.active_walkers.load(std::memory_order_seq_cst) == 0U) {
          arena::free_obj(cur);
        } else {
          cur->retired_next = g_thread_table.retired_segments;
          g_thread_table.retired_segments = cur;
        }
      } else {
        prev = cur;
      }
      cur = next;
    }
    g_thread_table.mutex_owner_tid.store(0, std::memory_order_relaxed);
  }
}

int32_t trim_thread_table_if_idle(bool can_reclaim_idle) noexcept {
  reclaim_dead_and_empty_thread_segments();
  const pid_t self = raw_sys::sys_gettid();
  if (self <= 0 || arena::is_locked_by_current_thread() ||
      g_thread_table.mutex_owner_tid.load(std::memory_order_relaxed) == self) {
    return YUKIIHOOK_C_CONCURRENT_UNSAFE;
  }

  arena::LockGuard<arena::InternalMutex> lock(g_thread_table.overflow_mutex);
  g_thread_table.mutex_owner_tid.store(self, std::memory_order_relaxed);
  auto clear_owner = [&]() noexcept {
    g_thread_table.mutex_owner_tid.store(0, std::memory_order_relaxed);
  };

  if (g_thread_table.active_walkers.load(std::memory_order_seq_cst) != 0U) {
    clear_owner();
    return YUKIIHOOK_C_CONCURRENT_UNSAFE;
  }
  for (size_t i = 0U; i != InitializingTidTable::kCap; ++i) {
    if (g_initializing_tids.tids[i].load(std::memory_order_acquire) != 0) {
      clear_owner();
      return YUKIIHOOK_C_CONCURRENT_UNSAFE;
    }
  }
  for (size_t i = 0U; i != 64U; ++i) {
    if (g_tls_probe_active_tps[i].load(std::memory_order_acquire) != 0U) {
      clear_owner();
      return YUKIIHOOK_C_CONCURRENT_UNSAFE;
    }
  }
  while (g_thread_table.retired_segments != nullptr) {
    EngineThreadSegment* r = g_thread_table.retired_segments;
    g_thread_table.retired_segments = r->retired_next;
    arena::free_obj(r);
  }

  auto slot_is_idle_and_trim_heaps = [](EngineThreadSlot& slot, int32_t* err_out) noexcept -> bool {
#if defined(__linux__) && defined(__x86_64__)
    const uint32_t ignore_depth = slot.ignore_depth.load(std::memory_order_relaxed);
#else
    const uint32_t ignore_depth = slot.ignore_depth;
#endif
    if (slot.tx.depth != 0U || slot.tx.head != nullptr || slot.suspended_tx_count != 0U ||
        slot.suspended_tx_overflow != nullptr || ignore_depth != 0U) {
      *err_out = YUKIIHOOK_C_INVALID_ARGUMENT;
      return false;
    }
    if (slot.committing_tx_head != nullptr || slot.active_dispatch_depth != 0U ||
#if YUKIIHOOK_ENABLE_LISTENER
        slot.active_inv_stack.depth != 0U || slot.active_inv_stack.overflow_top != nullptr ||
#endif
        slot.errno_access_depth.load(std::memory_order_acquire) != 0U ||
        slot.shadow_mut_tid.load(std::memory_order_acquire) != 0) {
      *err_out = YUKIIHOOK_C_CONCURRENT_UNSAFE;
      return false;
    }
#if defined(__aarch64__)
    if (slot.deferred_a64_unwind_slot_plus1 != 0U) {
      flush_deferred_a64_unwind_slot(&slot);
    }
#endif
#if defined(__x86_64__) || defined(__i386__)
    if (slot.proxy_stack.depth != 0U
#if YUKIIHOOK_ENABLE_LISTENER
        || slot.listener_stack.depth != 0U
#endif
    ) {
      *err_out = YUKIIHOOK_C_CONCURRENT_UNSAFE;
      return false;
    }
    if (void* p_ext = slot.proxy_stack.detach_ext_raw()) arena::free_bytes(p_ext);
#if YUKIIHOOK_ENABLE_LISTENER
    if (void* l_ext = slot.listener_stack.detach_ext_raw()) arena::free_bytes(l_ext);
#endif
#endif
#if defined(__aarch64__) || defined(__arm__)
    if (slot.proxy_stack.depth != 0U
#if YUKIIHOOK_ENABLE_LISTENER
        || slot.listener_stack.depth != 0U
#endif
#if YUKIIHOOK_ENABLE_LISTENER || YUKIIHOOK_ENABLE_INSTRUMENT
        || slot.dispatch_stack.depth != 0U || slot.dispatch_stack.overflow_top != nullptr
#endif
    ) {
      *err_out = YUKIIHOOK_C_CONCURRENT_UNSAFE;
      return false;
    }
    if (void* p_ext = slot.proxy_stack.detach_ext_raw()) {
      arena::free_bytes(p_ext);
    }
#if YUKIIHOOK_ENABLE_LISTENER
    if (void* l_ext = slot.listener_stack.detach_ext_raw()) {
      arena::free_bytes(l_ext);
    }
#endif
#endif
    return true;
  };

  for (size_t i = 0U; i != EngineThreadTable::kInlineCap; ++i) {
    EngineThreadSlot& slot = g_thread_table.inline_slots[i];
    const uint64_t st = slot.owner_state.load(std::memory_order_acquire);
    const pid_t tid = EngineThreadSlot::owner_state_tid(st);
    if (tid == 0) continue;
    if (tid < 0) {
      clear_owner();
      return YUKIIHOOK_C_CONCURRENT_UNSAFE;
    }
    int32_t err = YUKIIHOOK_C_CONCURRENT_UNSAFE;
    if (!slot_is_idle_and_trim_heaps(slot, &err)) {
      clear_owner();
      return err;
    }
    if (can_reclaim_idle) {
      const uint32_t gen = EngineThreadSlot::owner_state_gen(st);
      reset_slot_runtime_fields(slot);
      slot.tls_key_bound.store(false, std::memory_order_relaxed);
      slot.owner_state.store(EngineThreadSlot::pack_owner_state(gen + 1U, 0),
                             std::memory_order_release);
    }
  }

  for (EngineThreadSegment* seg = g_thread_table.overflow_head.load(std::memory_order_acquire);
       seg != nullptr; seg = seg->next.load(std::memory_order_acquire)) {
    for (size_t i = 0U; i != EngineThreadSegment::kCap; ++i) {
      EngineThreadSlot& slot = seg->slots[i];
      const uint64_t st = slot.owner_state.load(std::memory_order_acquire);
      const pid_t tid = EngineThreadSlot::owner_state_tid(st);
      if (tid == 0) continue;
      if (tid < 0) {
        clear_owner();
        return YUKIIHOOK_C_CONCURRENT_UNSAFE;
      }
      int32_t err = YUKIIHOOK_C_CONCURRENT_UNSAFE;
      if (!slot_is_idle_and_trim_heaps(slot, &err)) {
        clear_owner();
        return err;
      }
      if (can_reclaim_idle) {
        const uint32_t gen = EngineThreadSlot::owner_state_gen(st);
        reset_slot_runtime_fields(slot);
        slot.tls_key_bound.store(false, std::memory_order_relaxed);
        slot.owner_state.store(EngineThreadSlot::pack_owner_state(gen + 1U, 0),
                               std::memory_order_release);
      } else {
        clear_owner();
        return YUKIIHOOK_C_CONCURRENT_UNSAFE;
      }
    }
  }

  if (g_thread_table.overflow_head.load(std::memory_order_acquire) != nullptr) {
    if (!can_reclaim_idle || g_thread_table.active_walkers.load(std::memory_order_seq_cst) != 0U) {
      clear_owner();
      return YUKIIHOOK_C_CONCURRENT_UNSAFE;
    }
    EngineThreadSegment* seg =
        g_thread_table.overflow_head.exchange(nullptr, std::memory_order_seq_cst);
    if (g_thread_table.active_walkers.load(std::memory_order_seq_cst) != 0U) {
      g_thread_table.overflow_head.store(seg, std::memory_order_seq_cst);
      clear_owner();
      return YUKIIHOOK_C_CONCURRENT_UNSAFE;
    }
    while (seg != nullptr) {
      EngineThreadSegment* next = seg->next.load(std::memory_order_relaxed);
      arena::free_obj(seg);
      seg = next;
    }
  }

  clear_all_fast_slot_caches();

#if YUKIIHOOK_ENABLE_PTHREAD_TSD
  const uint32_t key_st = g_fast_slot_tls_key_state.load(std::memory_order_acquire);
  if (key_st == 1U) {
    clear_owner();
    return YUKIIHOOK_C_CONCURRENT_UNSAFE;
  }
  if (key_st == 2U) {
    if (!can_reclaim_idle || current_thread_on_altstack()) {
      clear_owner();
      return YUKIIHOOK_C_CONCURRENT_UNSAFE;
    }
    for (size_t i = 0U; i != 64U; ++i) {
      if (g_tls_probe_active_tps[i].load(std::memory_order_acquire) != 0U) {
        clear_owner();
        return YUKIIHOOK_C_CONCURRENT_UNSAFE;
      }
    }
    uint32_t expected_ready = 2U;
    if (!g_fast_slot_tls_key_state.compare_exchange_strong(expected_ready, 1U,
                                                           std::memory_order_acq_rel)) {
      clear_owner();
      return YUKIIHOOK_C_CONCURRENT_UNSAFE;
    }
    for (size_t i = 0U; i != 64U; ++i) {
      if (g_tls_probe_active_tps[i].load(std::memory_order_acquire) != 0U) {
        g_fast_slot_tls_key_state.store(2U, std::memory_order_release);
        clear_owner();
        return YUKIIHOOK_C_CONCURRENT_UNSAFE;
      }
    }
    (void)pthread_setspecific(g_fast_slot_tls_key, nullptr);
    if (pthread_key_delete(g_fast_slot_tls_key) != 0) {
      g_fast_slot_tls_key_state.store(2U, std::memory_order_release);
      clear_owner();
      return YUKIIHOOK_C_CONCURRENT_UNSAFE;
    }
    for (size_t i = 0U; i != EngineThreadTable::kInlineCap; ++i) {
      g_thread_table.inline_slots[i].tls_key_bound.store(false, std::memory_order_release);
    }
    g_fast_slot_tls_key_state.store(0U, std::memory_order_release);
  } else if (key_st == 3U && can_reclaim_idle) {
    g_fast_slot_tls_key_state.store(0U, std::memory_order_release);
  }
#endif

  clear_owner();
  return YUKIIHOOK_C_SUCCESS;
}

[[nodiscard]] bool try_adopt_fork_inherited_slot(EngineThreadSlot& slot, uint32_t cur_pid,
                                                 pid_t raw_pid, pid_t self, uintptr_t tp,
                                                 bool non_blocking = false) noexcept {
  uint64_t st = slot.owner_state.load(std::memory_order_acquire);
  const pid_t prev_tid = EngineThreadSlot::owner_state_tid(st);
  if (prev_tid <= 0 || prev_tid == self) return false;
  const uint32_t slot_pid = slot.owner_pid.load(std::memory_order_acquire);
  if (slot_pid == 0U || slot_pid == cur_pid) return false;
  const uintptr_t slot_tp = slot.owner_tp.load(std::memory_order_acquire);
  bool matches_forking_thread = (tp != 0U && slot_tp == tp);
#if defined(__aarch64__) || defined(__arm__)
#if YUKIIHOOK_ENABLE_LISTENER
  const bool has_fork_shadow = slot.proxy_stack.depth != 0U || slot.listener_stack.depth != 0U;
#else
  const bool has_fork_shadow = slot.proxy_stack.depth != 0U;
#endif
  if (!matches_forking_thread && tp == 0U && has_fork_shadow) {
    const uintptr_t cur_sp = reinterpret_cast<uintptr_t>(__builtin_frame_address(0));
    bounds_detail::ParsedVma vma{};
    if (cur_sp != 0U && bounds_detail::query_covering_vma(cur_sp, &vma)) {
#if YUKIIHOOK_ENABLE_LISTENER
      const uintptr_t ref_sp = slot.proxy_stack.depth != 0U
                                   ? slot.proxy_stack.frames[0].entry_sp
                                   : slot.listener_stack.frames[0].entry_sp;
#else
      const uintptr_t ref_sp = slot.proxy_stack.frames[0].entry_sp;
#endif
      if (ref_sp >= vma.begin && ref_sp <= vma.end) matches_forking_thread = true;
    }
  }
#endif
  if (!matches_forking_thread) return false;
  ScopedInitializingTid init_guard(self);
  std::atomic_signal_fence(std::memory_order_seq_cst);
  const uint32_t gen = EngineThreadSlot::owner_state_gen(st);
  if (!slot.owner_state.compare_exchange_strong(
          st, EngineThreadSlot::pack_owner_state(gen + 1U, kInitializingTid),
          std::memory_order_acq_rel, std::memory_order_relaxed)) {
    return false;
  }
  slot.tx = {};
  const uint64_t cur_start = query_tid_starttime(raw_pid, self);
  slot.owner_pid.store(cur_pid, std::memory_order_relaxed);
  slot.owner_tp.store(tp, std::memory_order_relaxed);
  slot.owner_starttime.store(cur_start, std::memory_order_release);
  uint64_t cookie = slot.owner_cookie.load(std::memory_order_relaxed);
  if (cookie == 0ULL) {
    cookie = g_next_slot_cookie.fetch_add(1ULL, std::memory_order_relaxed) + 1ULL;
    slot.owner_cookie.store(cookie, std::memory_order_release);
  }
  slot.owner_state.store(EngineThreadSlot::pack_owner_state(gen + 2U, self),
                         std::memory_order_release);
  publish_fast_slot_cache(tp, cur_pid, self, cookie, cur_start, &slot, !non_blocking);
  return true;
}

template <typename Pred>
[[nodiscard]] EngineThreadSlot* find_in_overflow_segments(Pred&& pred) noexcept {
  if (g_thread_table.overflow_head.load(std::memory_order_acquire) == nullptr) return nullptr;
  g_thread_table.active_walkers.fetch_add(1U, std::memory_order_seq_cst);
  EngineThreadSlot* found = nullptr;
  for (EngineThreadSegment* seg = g_thread_table.overflow_head.load(std::memory_order_seq_cst);
       seg != nullptr && found == nullptr; seg = seg->next.load(std::memory_order_seq_cst)) {
    for (size_t i = 0U; i != EngineThreadSegment::kCap; ++i) {
      if (pred(seg->slots[i])) {
        found = &seg->slots[i];
        break;
      }
    }
  }
  g_thread_table.active_walkers.fetch_sub(1U, std::memory_order_release);
  return found;
}

[[nodiscard]] bool reserve_free_slot(EngineThreadSlot& slot, uint64_t& state) noexcept {
  if (EngineThreadSlot::owner_state_tid(state) != 0) return false;
  const auto reserved = EngineThreadSlot::pack_owner_state(
      EngineThreadSlot::owner_state_gen(state) + 1U, kInitializingTid);
  return slot.owner_state.compare_exchange_strong(state, reserved, std::memory_order_acq_rel,
                                                  std::memory_order_acquire);
}

void finish_reserved_slot(EngineThreadSlot& slot, pid_t self, bool allow_pthread_tls) noexcept {
  slot.stack_vma_lo = slot.stack_vma_hi = 0U;
  bind_slot_to_current_thread(slot, self, allow_pthread_tls);
  const uint32_t gen =
      EngineThreadSlot::owner_state_gen(slot.owner_state.load(std::memory_order_relaxed));
  slot.owner_state.store(EngineThreadSlot::pack_owner_state(gen + 1U, self),
                         std::memory_order_release);
}

[[nodiscard]] EngineThreadSlot* find_current_thread_slot(bool non_blocking) noexcept {
  const pid_t self = raw_sys::sys_gettid();
  if (self <= 0) return nullptr;
  const pid_t raw_pid = raw_sys::sys_getpid();
  const uint32_t cur_pid = raw_pid > 0 ? static_cast<uint32_t>(raw_pid) : 1U;
  const uintptr_t tp = zero_tls::hw_thread_tp();
  if (tp != 0U) {
    FastThreadSlotCacheEntry& ce = g_fast_slot_cache[fast_cache_index(tp, self)];
    if (ce.tp.load(std::memory_order_acquire) == tp &&
        ce.pid.load(std::memory_order_relaxed) == cur_pid &&
        ce.tid.load(std::memory_order_relaxed) == self) {
      EngineThreadSlot* cached = ce.slot.load(std::memory_order_acquire);
      const uint64_t cached_cookie = ce.cookie.load(std::memory_order_relaxed);
      const uint64_t cached_start = ce.starttime.load(std::memory_order_relaxed);
      if (cached != nullptr && is_inline_thread_slot(cached) && cached_cookie != 0ULL &&
          cached->load_owner_tid(std::memory_order_acquire) == self &&
          cached->owner_tp.load(std::memory_order_acquire) == tp &&
          cached->owner_pid.load(std::memory_order_relaxed) == cur_pid &&
          cached->owner_cookie.load(std::memory_order_acquire) == cached_cookie &&
          cached->owner_starttime.load(std::memory_order_acquire) == cached_start) {
        bool tls_key_bound = false;
        bool tls_probe_reentered = false;
        bool tls_key_mismatch = false;
        if (!non_blocking && fast_slot_tls_key_is_ready()) {
          ScopedTlsProbeGuard tls_guard(tp);
          if (tls_guard.entered) {
            void* bound_val = get_fast_slot_tls_specific();
            tls_key_bound = (bound_val == cached);
            if (!tls_key_bound && cached->tls_key_bound.load(std::memory_order_acquire)) {
              tls_key_mismatch = true;
            }
          } else {
            tls_probe_reentered = true;
          }
        }
        if (tls_key_bound) {
          return cached;
        }
        if (tls_key_mismatch) {
          invalidate_fast_slot_cache_for_slot(cached);
        } else if (cached_start != 0ULL) {
          const uint64_t live_start = query_tid_starttime(raw_pid, self);
          if (live_start != 0ULL && live_start != cached_start) {
            invalidate_fast_slot_cache_for_slot(cached);
          } else {
            if (!non_blocking && !tls_probe_reentered && !current_thread_on_altstack()) {
              ScopedTlsProbeGuard tls_guard(tp);
              if (tls_guard.entered && ensure_fast_slot_tls_key_ready()) {
                if (set_fast_slot_tls_specific(cached)) {
                  cached->tls_key_bound.store(true, std::memory_order_release);
                }
              }
            }
            return cached;
          }
        } else {
          return cached;
        }
      }
    }
  }
  const size_t base =
      (static_cast<size_t>(self) * 2654435761U) & (EngineThreadTable::kInlineCap - 1U);
  for (size_t step = 0U; step != EngineThreadTable::kInlineCap; ++step) {
    EngineThreadSlot& slot =
        g_thread_table.inline_slots[(base + step) & (EngineThreadTable::kInlineCap - 1U)];
    const uint64_t st = slot.owner_state.load(std::memory_order_acquire);
    if (EngineThreadSlot::owner_state_tid(st) == self) {
      if (verify_slot_not_recycled(slot, self, st, non_blocking)) return &slot;
    }
  }
  if (EngineThreadSlot* found = find_in_overflow_segments([&](EngineThreadSlot& s) noexcept {
        const uint64_t st = s.owner_state.load(std::memory_order_acquire);
        return EngineThreadSlot::owner_state_tid(st) == self &&
               verify_slot_not_recycled(s, self, st, non_blocking);
      })) {
    return found;
  }

  // FORK_NONE fallback: if a worker thread (parent_tid != child_tid) forked inside a hooked call,
  // adopt its inherited slot matched by hardware thread pointer / live stack VMA.
  for (size_t i = 0U; i != EngineThreadTable::kInlineCap; ++i) {
    if (try_adopt_fork_inherited_slot(g_thread_table.inline_slots[i], cur_pid, raw_pid, self, tp,
                                      non_blocking)) {
      return &g_thread_table.inline_slots[i];
    }
  }
  return find_in_overflow_segments([&](EngineThreadSlot& s) noexcept {
    return try_adopt_fork_inherited_slot(s, cur_pid, raw_pid, self, tp, non_blocking);
  });
}

[[nodiscard]] EngineThreadSlot* get_or_alloc_thread_slot(bool avoid_pthread_tls) noexcept {
  if (EngineThreadSlot* existing = find_current_thread_slot(avoid_pthread_tls)) return existing;
  const pid_t self = raw_sys::sys_gettid();
  if (self <= 0) return nullptr;
  // Async signal interrupting slot allocation on this thread must not allocate a duplicate slot.
  if (g_initializing_tids.contains(self)) return nullptr;
  const size_t base =
      (static_cast<size_t>(self) * 2654435761U) & (EngineThreadTable::kInlineCap - 1U);
  for (size_t step = 0U; step != EngineThreadTable::kInlineCap; ++step) {
    EngineThreadSlot& slot =
        g_thread_table.inline_slots[(base + step) & (EngineThreadTable::kInlineCap - 1U)];
    uint64_t expected = slot.owner_state.load(std::memory_order_acquire);
    if (EngineThreadSlot::owner_state_tid(expected) == 0) {
      ScopedInitializingTid init_guard(self);
      std::atomic_signal_fence(std::memory_order_seq_cst);
      if (reserve_free_slot(slot, expected)) {
        finish_reserved_slot(slot, self, !avoid_pthread_tls);
        std::atomic_signal_fence(std::memory_order_seq_cst);
        return &slot;
      }
      std::atomic_signal_fence(std::memory_order_seq_cst);
    }
    if (EngineThreadSlot::owner_state_tid(expected) == self &&
        verify_slot_not_recycled(slot, self, expected, avoid_pthread_tls)) {
      return &slot;
    }
  }

  if (g_thread_table.mutex_owner_tid.load(std::memory_order_relaxed) == self) return nullptr;
  reclaim_dead_and_empty_thread_segments();
  EngineThreadSlot* claimed = nullptr;
  ScopedInitializingTid ov_init_guard(self);
  {
    std::atomic_signal_fence(std::memory_order_seq_cst);
    arena::LockGuard<arena::InternalMutex> lock(g_thread_table.overflow_mutex);
    g_thread_table.mutex_owner_tid.store(self, std::memory_order_relaxed);
    struct OverflowInitGuard {
      ~OverflowInitGuard() noexcept {
        g_thread_table.mutex_owner_tid.store(0, std::memory_order_relaxed);
        std::atomic_signal_fence(std::memory_order_seq_cst);
      }
    } ov_guard{};
    for (size_t i = 0U; i != EngineThreadTable::kInlineCap; ++i) {
      auto& slot = g_thread_table.inline_slots[i];
      uint64_t state = slot.owner_state.load(std::memory_order_acquire);
      if (reserve_free_slot(slot, state)) {
        claimed = &slot;
        break;
      }
    }
    for (EngineThreadSegment* seg = g_thread_table.overflow_head.load(std::memory_order_relaxed);
         claimed == nullptr && seg != nullptr; seg = seg->next.load(std::memory_order_relaxed)) {
      for (auto& slot : seg->slots) {
        uint64_t state = slot.owner_state.load(std::memory_order_acquire);
        if (reserve_free_slot(slot, state)) {
          claimed = &slot;
          break;
        }
      }
    }
    if (claimed == nullptr) {
      auto* extra = arena::alloc_obj<EngineThreadSegment>();
      if (extra == nullptr) {
        return nullptr;
      }
      for (size_t i = 0U; i != EngineThreadSegment::kCap; ++i) {
        extra->slots[i].is_overflow = true;
      }
      extra->slots[0].owner_state.store(EngineThreadSlot::pack_owner_state(1U, kInitializingTid),
                                        std::memory_order_relaxed);
      extra->next.store(g_thread_table.overflow_head.load(std::memory_order_relaxed),
                        std::memory_order_relaxed);
      g_thread_table.overflow_head.store(extra, std::memory_order_seq_cst);
      claimed = &extra->slots[0];
    }
  }
  // kInitializingTid keeps the slot and its segment alive until optional pthread
  // setup finishes outside the table lock.
  finish_reserved_slot(*claimed, self, !avoid_pthread_tls);
  return claimed;
}

[[nodiscard]] __attribute__((noinline)) bool current_stack_references_range(
    uintptr_t start, uintptr_t end) noexcept {
  if (start >= end) return false;
  return alloc_detail::current_stack_references_inverted_range(
      ~start, ~end, reinterpret_cast<uintptr_t>(__builtin_frame_address(0)));
}

#if defined(__aarch64__) || defined(__x86_64__) || defined(__i386__)
// overflow_mutex stabilizes the segment list, including slots that can gain their first frame.
template <typename Visit>
bool visit_fork_shadow_slots(Visit visit) noexcept {
  for (auto& slot : g_thread_table.inline_slots)
    if (!visit(slot)) return false;
  for (auto* seg = g_thread_table.overflow_head.load(std::memory_order_relaxed); seg != nullptr;
       seg = seg->next.load(std::memory_order_relaxed)) {
    for (auto& slot : seg->slots)
      if (!visit(slot)) return false;
  }
  return true;
}
#endif

void unlock_fork_thread_table([[maybe_unused]] pid_t self) noexcept {
#if defined(__aarch64__) || defined(__x86_64__) || defined(__i386__)
  visit_fork_shadow_slots([&](EngineThreadSlot& slot) {
    // On timeout only the successfully reserved prefix belongs to this prepare.
    if (slot.shadow_mut_tid.load(std::memory_order_relaxed) == -self)
      slot.shadow_mut_tid.store(0, std::memory_order_release);
    return true;
  });
#endif
  g_thread_table.mutex_owner_tid.store(0, std::memory_order_relaxed);
  std::atomic_signal_fence(std::memory_order_seq_cst);
  g_thread_table.overflow_mutex.unlock();
}

bool engine_try_lock_for_fork_prepare_until(uint64_t deadline_ns) noexcept {
  (void)get_or_alloc_thread_slot();
  const pid_t self = raw_sys::sys_gettid();
  if (self <= 0 || g_thread_table.mutex_owner_tid.load(std::memory_order_relaxed) == self)
    return false;
  if (!g_thread_table.overflow_mutex.try_lock_until_ns(deadline_ns)) return false;
  g_thread_table.mutex_owner_tid.store(self, std::memory_order_relaxed);
  std::atomic_signal_fence(std::memory_order_seq_cst);
#if defined(__aarch64__) || defined(__x86_64__) || defined(__i386__)
  // Writers may need the arena, so drain them before taking the remaining fork locks.
  if (!visit_fork_shadow_slots([&](EngineThreadSlot& slot) {
        for (;;) {
          pid_t expected = 0;
          if (slot.shadow_mut_tid.compare_exchange_strong(
                  expected, -self, std::memory_order_acquire, std::memory_order_relaxed))
            return true;
          const uint64_t now = raw_sys::sys_clock_monotonic_ns();
          if (expected == self || now == 0U || now >= deadline_ns) return false;
          raw_sys::sys_sched_yield();
        }
      })) {
    unlock_fork_thread_table(self);
    return false;
  }
#endif
  if (!g_tx_mutex.try_lock_until_ns(deadline_ns)) {
    unlock_fork_thread_table(self);
    return false;
  }
  g_tx_mutex_owner_tid.store(self, std::memory_order_release);
  if (!arena::try_lock_for_fork_prepare_until(deadline_ns)) {
    g_tx_mutex_owner_tid.store(0, std::memory_order_release);
    g_tx_mutex.unlock();
    unlock_fork_thread_table(self);
    return false;
  }
  return true;
}

void engine_unlock_after_fork_parent() noexcept {
  arena::unlock_after_fork_parent();
  g_tx_mutex_owner_tid.store(0, std::memory_order_release);
  g_tx_mutex.unlock();
  unlock_fork_thread_table(g_thread_table.mutex_owner_tid.load(std::memory_order_relaxed));
}

[[maybe_unused]] [[nodiscard]] bool single_threaded_and_outside_dispatch() noexcept {
  if (!single_threaded_process()) return false;
  const EngineThreadSlot* tslot = find_current_thread_slot();
  if (tslot == nullptr) return true;
  if (tslot->active_dispatch_depth != 0U) return false;
#if defined(__x86_64__) || defined(__i386__)
  if (tslot->proxy_stack.depth != 0U) return false;
#endif
#if YUKIIHOOK_ARCH_SUPPORTED
#if YUKIIHOOK_ENABLE_LISTENER
  if (tslot->proxy_stack.depth != 0U || tslot->listener_stack.depth != 0U) return false;
#else
  if (tslot->proxy_stack.depth != 0U) return false;
#endif
#endif
  return true;
}

#if YUKIIHOOK_ARCH_SUPPORTED
[[nodiscard]] bool query_rw_stack_vma(uintptr_t addr, bounds_detail::ParsedVma* out_vma) noexcept {
  if (addr == 0U || out_vma == nullptr) return false;
  if (bounds_detail::query_covering_vma(addr, out_vma) &&
      (out_vma->prot & (PROT_READ | PROT_WRITE)) == (PROT_READ | PROT_WRITE)) {
    return true;
  }
  if (addr > sizeof(void*) && bounds_detail::query_covering_vma(addr - sizeof(void*), out_vma) &&
      (out_vma->prot & (PROT_READ | PROT_WRITE)) == (PROT_READ | PROT_WRITE) &&
      addr <= out_vma->end) {
    return true;
  }
  return false;
}

[[nodiscard]] bool same_stack_region(EngineThreadSlot& tslot, uintptr_t sp_a,
                                     uintptr_t sp_b) noexcept {
  if (sp_a == 0U || sp_b == 0U) return false;
  uintptr_t ss_lo = 0U;
  uintptr_t ss_hi = 0U;
  if (raw_sys::sys_query_sigaltstack(&ss_lo, &ss_hi, nullptr)) {
    const bool a_in_ss = sp_a >= ss_lo && sp_a <= ss_hi;
    const bool b_in_ss = sp_b >= ss_lo && sp_b <= ss_hi;
    if (a_in_ss != b_in_ss) return false;
  }
  const uintptr_t lo = sp_a < sp_b ? sp_a : sp_b;
  const uintptr_t hi = sp_a < sp_b ? sp_b : sp_a;
  if (hi - lo > (uintptr_t{16U} << 20U)) return false;
  if (hi - lo <= (uintptr_t{512U} << 10U) && tslot.stack_vma_lo < tslot.stack_vma_hi &&
      lo >= tslot.stack_vma_lo && hi <= tslot.stack_vma_hi) {
    return true;
  }
  bounds_detail::ParsedVma vma{};
  if (!query_rw_stack_vma(lo, &vma)) {
    return false;
  }
  if (lo >= vma.begin && hi <= vma.end) {
    if (hi - lo > (uintptr_t{512U} << 10U) &&
        (vma.path[0] == '\0' || strstr(vma.path, "stack") == nullptr)) {
      return false;
    }
    tslot.stack_vma_lo = vma.begin;
    tslot.stack_vma_hi = vma.end;
    return true;
  }
  return false;
}

[[nodiscard]] bool frame_on_exited_altstack(uintptr_t frame_sp, uintptr_t current_sp) noexcept {
  if (frame_sp == 0U) return false;
  uintptr_t ss_lo = 0U;
  uintptr_t ss_hi = 0U;
  bool on_stack = false;
  if (raw_sys::sys_query_sigaltstack(&ss_lo, &ss_hi, &on_stack)) {
    const bool frame_in_ss = frame_sp >= ss_lo && frame_sp <= ss_hi;
    const bool cur_in_ss = current_sp >= ss_lo && current_sp <= ss_hi;
    if (frame_in_ss && (!on_stack || !cur_in_ss)) return true;
  }
  return false;
}

[[nodiscard]] bool frame_on_exited_altstack_or_unmapped(uintptr_t frame_sp,
                                                        uintptr_t current_sp) noexcept {
  if (frame_sp == 0U) return false;
  if (frame_on_exited_altstack(frame_sp, current_sp)) return true;
  bounds_detail::ParsedVma vma{};
  if (!query_rw_stack_vma(frame_sp, &vma)) {
    return true;
  }
  return false;
}

[[nodiscard]] bool pc_in_shadow_dispatch_transition(uintptr_t pc) noexcept {
#if defined(__x86_64__)
  const auto within = [pc](const void* begin, const void* end) noexcept {
    return pc >= reinterpret_cast<uintptr_t>(begin) && pc < reinterpret_cast<uintptr_t>(end);
  };
  return within(reinterpret_cast<const void*>(&yukiihook_proxy_dispatch_x64),
                reinterpret_cast<const void*>(&yukiihook_proxy_dispatch_x64_end)) ||
         within(reinterpret_cast<const void*>(&yukiihook_proxy_exit_x64),
                reinterpret_cast<const void*>(&yukiihook_proxy_exit_x64_end)) ||
         within(reinterpret_cast<const void*>(&yukiihook_x64_call_slots_base),
                reinterpret_cast<const void*>(&yukiihook_x64_call_slots_end));
#elif defined(__i386__)
  (void)pc;
  return false;
#else
  const uintptr_t clean = strip_pac_insn_ptr(pc) & ~uintptr_t{1};
  const uintptr_t asm_begin =
      reinterpret_cast<uintptr_t>(&yukiihook_asm_dispatch_begin) & ~uintptr_t{1};
  const uintptr_t asm_end =
      reinterpret_cast<uintptr_t>(&yukiihook_asm_dispatch_end) & ~uintptr_t{1};
  if (asm_begin >= asm_end || clean < asm_begin || clean >= asm_end) return false;
#if YUKIIHOOK_ENABLE_INSTRUMENT
#if defined(__aarch64__)
  const uintptr_t inst_begin =
      reinterpret_cast<uintptr_t>(&yukiihook_instrument_dispatch_a64) & ~uintptr_t{1};
  const uintptr_t inst_end =
      reinterpret_cast<uintptr_t>(&yukiihook_instrument_dispatch_a64_end) & ~uintptr_t{1};
#elif defined(__arm__)
  const uintptr_t inst_begin =
      reinterpret_cast<uintptr_t>(&yukiihook_instrument_dispatch_a32) & ~uintptr_t{1};
  const uintptr_t inst_end =
      reinterpret_cast<uintptr_t>(&yukiihook_instrument_dispatch_a32_end) & ~uintptr_t{1};
#else
  const uintptr_t inst_begin = 0U;
  const uintptr_t inst_end = 0U;
#endif
  if (inst_begin < inst_end && clean >= inst_begin && clean < inst_end) return false;
#endif
  return true;
#endif
}

#if defined(__aarch64__)
#if YUKIIHOOK_ENABLE_DWARF_SHADOW_UNWIND
[[nodiscard]] bool step_a64_eh_frame_cached(
    backtracer::detail::UnwindModuleTable& cached_tbl, uintptr_t lookup_pc, bool cur_is_exact_pc,
    bool avoid_dl_iterate, uint64_t (&regs)[backtracer::detail::DwarfState::kMaxRegs],
    uintptr_t cur_sp, uintptr_t max_sp_exclusive, uintptr_t* next_raw_pc_out, bool* reached_end_out,
    bool* sig_frame_out, uintptr_t* end_sp_out = nullptr) noexcept {
  const bool cached_hit =
      cached_tbl.eh_frame_hdr != 0U &&
      bounds_detail::ptr_in_vmas(cached_tbl.vmas, cached_tbl.vma_count, lookup_pc, 4U);
  if (!cached_hit && (!backtracer::detail::find_unwind_table_for_pc(
                          lookup_pc, avoid_dl_iterate, avoid_dl_iterate, &cached_tbl) ||
                      cached_tbl.eh_frame_hdr == 0U)) {
    return false;
  }
  uint64_t tmp_regs[backtracer::detail::DwarfState::kMaxRegs];
  raw_sys::raw_copy_bytes(tmp_regs, regs, sizeof(tmp_regs));
  const bool dwarf_ok =
      sig_guard::guarded_run([&]() noexcept {
        if (!backtracer::detail::step_dwarf_eh_frame(
                cached_tbl.vmas, cached_tbl.vma_count, cached_tbl.eh_frame_hdr, lookup_pc,
                cur_is_exact_pc, tmp_regs, next_raw_pc_out, reached_end_out, sig_frame_out)) {
          *next_raw_pc_out = 0U;
        }
      }) &&
      *next_raw_pc_out != 0U;
  if (end_sp_out != nullptr) *end_sp_out = static_cast<uintptr_t>(tmp_regs[31]);
  if (!dwarf_ok) return false;
  const uintptr_t next_sp = static_cast<uintptr_t>(tmp_regs[31]);
  if (max_sp_exclusive != 0U && next_sp >= max_sp_exclusive) {
    *end_sp_out = next_sp;
    return true;
  }
  if (next_sp >= cur_sp && next_sp - cur_sp <= (uintptr_t{16U} << 20U)) {
    raw_sys::raw_copy_bytes(regs, tmp_regs, sizeof(regs));
    return true;
  }
  return false;
}
#endif

[[nodiscard]] __attribute__((noinline)) bool a64_shadow_frame_still_on_stack(
    const EngineThreadSlot& tslot, uintptr_t target_sp, uintptr_t target_override_lr,
    uintptr_t start_pc, uintptr_t start_sp, uintptr_t start_fp, uintptr_t start_lr = 0U,
    bool start_is_exact_pc = false, const yukiihook_c_register_context* opt_ctx = nullptr,
    uintptr_t target_gcs_header = 0U, uintptr_t target_cpp_fp = 0U,
    bool force_no_dl_iterate = false, bool is_peer_unwind = false,
    const uintptr_t* external_caller_fp = nullptr) noexcept {
  target_override_lr = strip_pac_insn_ptr(target_override_lr);
  if (target_gcs_header == 0U && target_cpp_fp == 0U && target_override_lr == 0U) return true;
  if (start_pc == 0U || start_sp == 0U) return true;
  raw_sys::ScopedMteTagCheckOverride mte_tco;

  constexpr size_t kA64ShadowRegs = 35U;
  uint64_t regs[kA64ShadowRegs]{};
  if (opt_ctx != nullptr && opt_ctx->arch == YUKIIHOOK_C_ARCH_ARM64) {
    for (size_t i = 0U; i < 29U; ++i) regs[i] = opt_ctx->regs.arm64.x[i];
  }
  regs[29] = static_cast<uint64_t>(start_fp);
  regs[30] = static_cast<uint64_t>(start_lr);
  regs[31] = static_cast<uint64_t>(start_sp);

  const uintptr_t asm_begin =
      reinterpret_cast<uintptr_t>(&yukiihook_asm_dispatch_begin) & ~uintptr_t{1};
  const uintptr_t asm_end =
      reinterpret_cast<uintptr_t>(&yukiihook_asm_dispatch_end) & ~uintptr_t{1};
  const uintptr_t slots_base = reinterpret_cast<uintptr_t>(yukiihook_a64_unwind_slots_base);
  const uintptr_t slots_end = slots_base + (static_cast<uintptr_t>(kA64TotalUnwindSlots) * 16U);
  const uintptr_t p_exit =
      strip_pac_insn_ptr(reinterpret_cast<uintptr_t>(yukiihook_proxy_exit_a64));
  const uintptr_t pgcs_begin =
      strip_pac_insn_ptr(reinterpret_cast<uintptr_t>(&yukiihook_proxy_dispatch_gcs_a64)) &
      ~uintptr_t{1};
  const uintptr_t pgcs_end =
      strip_pac_insn_ptr(reinterpret_cast<uintptr_t>(&yukiihook_proxy_dispatch_gcs_a64_end)) &
      ~uintptr_t{1};
#if YUKIIHOOK_ENABLE_LISTENER
  const uintptr_t l_exit =
      strip_pac_insn_ptr(reinterpret_cast<uintptr_t>(yukiihook_listener_exit_a64));
  const uintptr_t lgcs_begin =
      strip_pac_insn_ptr(reinterpret_cast<uintptr_t>(&yukiihook_listener_dispatch_gcs_a64)) &
      ~uintptr_t{1};
  const uintptr_t lgcs_end =
      strip_pac_insn_ptr(reinterpret_cast<uintptr_t>(&yukiihook_listener_dispatch_gcs_a64_end)) &
      ~uintptr_t{1};
  uint32_t listener_consumed = 0U;
#endif
  uint64_t proxy_consumed = 0ULL;
#if YUKIIHOOK_ENABLE_DWARF_SHADOW_UNWIND
  const bool avoid_dl_iterate = force_no_dl_iterate || symbol_monitor_active_on_current_thread() ||
                                current_thread_on_altstack() ||
                                arena::is_locked_by_current_thread() ||
                                image_provider_detail::current_thread_in_provider();
  backtracer::detail::UnwindModuleTable cached_tbl{};
#else
  (void)force_no_dl_iterate;
#endif
  uintptr_t cur_pc = strip_pac_insn_ptr(start_pc);
  bool cur_is_exact_pc = start_is_exact_pc;
  bool sp_may_underestimate = false;
  bool saw_caller = external_caller_fp == nullptr;

  for (size_t step = 0U; step < 96U && cur_pc != 0U; ++step) {
    uintptr_t cur_sp = static_cast<uintptr_t>(regs[31]);
    uintptr_t cur_fp = static_cast<uintptr_t>(regs[29]);

    if (external_caller_fp != nullptr) {
      // Multiple nested dispatchers can forward at exactly the same SP. An unwind
      // inside any of them cannot prove which outer return records were abandoned.
      if (pc_in_shadow_dispatch_transition(cur_pc)) return true;
      // Recognize the physical caller activation. A walk ending on a sibling
      // stack in the same VMA, or jumping across the saved SP, is inconclusive.
      if (cur_sp == target_sp && cur_fp == *external_caller_fp) saw_caller = true;
    }
    if (target_gcs_header != 0U) {
      if ((regs[23] == target_gcs_header || regs[19] == target_gcs_header) && asm_begin < asm_end &&
          cur_pc >= asm_begin && cur_pc < asm_end) {
        return true;
      }
      // During entry helpers and their epilogues, x29 still names the native
      // dispatch frame. The header carrier is installed just before forwarding.
      const uintptr_t frame_size = target_sp - cur_fp;
      if (cur_pc >= pgcs_begin && cur_pc < pgcs_end && frame_size == 320U) return true;
#if YUKIIHOOK_ENABLE_LISTENER
      if (cur_pc >= lgcs_begin && cur_pc < lgcs_end && frame_size == 864U) return true;
#endif
      if (cur_sp > target_sp) return !saw_caller;
    }
    if (target_cpp_fp != 0U) {
      if (cur_fp == target_cpp_fp || cur_sp == target_cpp_fp) {
        return true;
      }
      if (cur_sp > target_cpp_fp) return false;
    }

    for (unsigned hop = 0U; hop < 96U && !cur_is_exact_pc; ++hop) {
      if (target_gcs_header == 0U && target_cpp_fp == 0U &&
          (cur_sp == target_sp || (sp_may_underestimate && cur_sp <= target_sp)) &&
          cur_pc == target_override_lr) {
        return true;
      }
      if (cur_pc >= slots_base && cur_pc < slots_end) {
        const size_t slot_idx = static_cast<size_t>((cur_pc - slots_base) / 16U);
        if (cur_sp <= target_sp && target_override_lr >= slots_base &&
            target_override_lr < slots_end &&
            static_cast<size_t>((target_override_lr - slots_base) / 16U) == slot_idx) {
          return true;
        }
        const uintptr_t orig_lr =
            __atomic_load_n(&yukiihook_a64_unwind_lr[slot_idx], __ATOMIC_RELAXED);
        if (orig_lr == 0U) return true;
        const uintptr_t next_lr = strip_pac_insn_ptr(orig_lr);
        if (next_lr == cur_pc) return true;
        cur_pc = next_lr;
        continue;
      }
      if (cur_pc == p_exit || cur_pc + 4U == p_exit) {
        bool matched = false;
        for (uint32_t i = tslot.proxy_stack.depth; i != 0U; --i) {
          const uint32_t idx = i - 1U;
          if (idx >= 64U || (proxy_consumed & (uint64_t{1} << idx)) != 0ULL) continue;
          const ProxyShadowFrame& pf = tslot.proxy_stack.frames[idx];
          if ((pf.entry_sp == cur_sp || (sp_may_underestimate && cur_sp <= pf.entry_sp)) &&
              strip_pac_insn_ptr(pf.override_lr) == p_exit) {
            proxy_consumed |= (uint64_t{1} << idx);
            cur_pc = strip_pac_insn_ptr(pf.caller_lr);
            matched = true;
            break;
          }
        }
        if (!matched) return true;
        continue;
      }
      if (sp_may_underestimate && pgcs_begin < pgcs_end && cur_pc >= pgcs_begin &&
          cur_pc < pgcs_end) {
        bool matched = false;
        for (uint32_t i = tslot.proxy_stack.depth; i != 0U; --i) {
          const uint32_t idx = i - 1U;
          if (idx >= 64U || (proxy_consumed & (uint64_t{1} << idx)) != 0ULL) continue;
          const ProxyShadowFrame& pf = tslot.proxy_stack.frames[idx];
          if (pf.override_lr != 0U || pf.gcs_header == 0U || cur_sp > pf.entry_sp) continue;
          uintptr_t saved_fp = 0U;
          if (sig_guard::safe_read_bytes(pf.gcs_header, &saved_fp, sizeof(saved_fp)) &&
              saved_fp != cur_fp) {
            continue;
          }
          if (pf.gcs_header == target_gcs_header) return true;
          proxy_consumed |= (uint64_t{1} << idx);
          cur_fp = pf.caller_fp;
          cur_sp = pf.entry_sp;
          regs[29] = static_cast<uint64_t>(cur_fp);
          regs[31] = static_cast<uint64_t>(cur_sp);
          cur_pc = strip_pac_insn_ptr(pf.caller_lr);
          sp_may_underestimate = false;
          matched = true;
          break;
        }
        if (!matched) return true;
        continue;
      }
#if YUKIIHOOK_ENABLE_LISTENER
      if (cur_pc == l_exit || cur_pc + 4U == l_exit) {
        bool matched = false;
        for (uint32_t i = tslot.listener_stack.depth; i != 0U; --i) {
          const uint32_t idx = i - 1U;
          if (idx >= 32U || (listener_consumed & (uint32_t{1} << idx)) != 0U) continue;
          const ListenerShadowFrame& lf = tslot.listener_stack.frames[idx];
          if ((lf.entry_sp == cur_sp || (sp_may_underestimate && cur_sp <= lf.entry_sp)) &&
              strip_pac_insn_ptr(lf.override_lr) == l_exit) {
            listener_consumed |= (uint32_t{1} << idx);
            cur_pc = strip_pac_insn_ptr(lf.caller_lr);
            matched = true;
            break;
          }
        }
        if (!matched) return true;
        continue;
      }
      if (sp_may_underestimate && lgcs_begin < lgcs_end && cur_pc >= lgcs_begin &&
          cur_pc < lgcs_end) {
        bool matched = false;
        for (uint32_t i = tslot.listener_stack.depth; i != 0U; --i) {
          const uint32_t idx = i - 1U;
          if (idx >= 32U || (listener_consumed & (uint32_t{1} << idx)) != 0U) continue;
          const ListenerShadowFrame& lf = tslot.listener_stack.frames[idx];
          if (lf.override_lr != 0U || lf.gcs_header == 0U || cur_sp > lf.entry_sp) continue;
          uintptr_t saved_fp = 0U;
          if (regs[23] != lf.gcs_header &&
              sig_guard::safe_read_bytes(lf.gcs_header, &saved_fp, sizeof(saved_fp)) &&
              saved_fp != cur_fp) {
            continue;
          }
          if (lf.gcs_header == target_gcs_header) return true;
          listener_consumed |= (uint32_t{1} << idx);
          cur_fp = lf.caller_fp;
          cur_sp = lf.entry_sp;
          regs[29] = static_cast<uint64_t>(cur_fp);
          regs[31] = static_cast<uint64_t>(cur_sp);
          cur_pc = strip_pac_insn_ptr(lf.caller_lr);
          sp_may_underestimate = false;
          matched = true;
          break;
        }
        if (!matched) return true;
        continue;
      }
#endif
      break;
    }

    if (target_cpp_fp == 0U && cur_sp > target_sp) return !saw_caller;
    if (target_cpp_fp == 0U && target_gcs_header == 0U && (cur_is_exact_pc || is_peer_unwind) &&
        pc_in_shadow_dispatch_transition(cur_pc)) {
      return true;
    }

    uintptr_t next_raw_pc = 0U;
    bool stepped = false;
    bool sig_frame = false;

#if YUKIIHOOK_ENABLE_DWARF_SHADOW_UNWIND
    uintptr_t lookup_base = cur_pc;
    uintptr_t orig_pc = 0U;
    if (translate_trampoline_pc_for_unwind(cur_pc, &orig_pc) && orig_pc != 0U) {
      lookup_base = orig_pc;
    }
    const uintptr_t lookup_pc =
        cur_is_exact_pc ? (lookup_base & ~uintptr_t{3}) : ((lookup_base & ~uintptr_t{3}) - 1U);
    bool reached_end = false;
    if (step_a64_eh_frame_cached(cached_tbl, lookup_pc, cur_is_exact_pc, avoid_dl_iterate, regs,
                                 cur_sp, 0U, &next_raw_pc, &reached_end, &sig_frame)) {
      sp_may_underestimate = false;
      stepped = true;
    }
    if (reached_end) return !saw_caller || (target_cpp_fp == 0U && cur_sp < target_sp);
#endif

    if (!stepped) {
      if (cur_is_exact_pc) {
        uintptr_t fp_saved_lr = 0U;
        const bool fp_valid = cur_fp != 0U && (cur_fp & 7U) == 0U && cur_fp <= UINTPTR_MAX - 16U &&
                              sig_guard::safe_read_bytes(cur_fp + 8U, &fp_saved_lr, 8U);
        const uintptr_t live_lr = strip_pac_insn_ptr(static_cast<uintptr_t>(regs[30]));
        if (live_lr != 0U && (!fp_valid || strip_pac_insn_ptr(fp_saved_lr) != live_lr)) {
          next_raw_pc = static_cast<uintptr_t>(regs[30]);
          regs[30] = 0U;
          sp_may_underestimate = true;
          stepped = true;
        }
      }
      if (!stepped) {
        if (cur_fp == 0U || (cur_fp & 7U) != 0U || cur_fp > UINTPTR_MAX - 16U || cur_fp < cur_sp ||
            cur_fp - cur_sp > (uintptr_t{1U} << 20U)) {
          return true;
        }
        uintptr_t pair[2]{};
        if (!sig_guard::safe_read_bytes(cur_fp, pair, sizeof(pair))) return true;
        if (pair[1] == 0U) {
          return !saw_caller || pair[0] != 0U || (target_cpp_fp == 0U && cur_fp + 16U < target_sp);
        }
        next_raw_pc = pair[1];
        regs[29] = (pair[0] > cur_fp && pair[0] - cur_fp <= (uintptr_t{1U} << 20U)) ? pair[0] : 0U;
        regs[31] = cur_fp + 16U;
        sp_may_underestimate = true;
        stepped = true;
      }
    }

    if (!stepped || next_raw_pc == 0U) return true;
    const uintptr_t next_clean_pc = strip_pac_insn_ptr(next_raw_pc);
    if (!cur_is_exact_pc && next_clean_pc == cur_pc && static_cast<uintptr_t>(regs[31]) == cur_sp &&
        static_cast<uintptr_t>(regs[29]) == cur_fp) {
      return true;
    }
    cur_pc = next_clean_pc;
    cur_is_exact_pc = sig_frame;
  }
  return true;
}
#elif defined(__arm__)
#if YUKIIHOOK_ENABLE_DWARF_SHADOW_UNWIND
[[nodiscard]] bool step_a32_unwind_cached(backtracer::detail::UnwindModuleTable& cached_tbl,
                                          uintptr_t lookup_pc, bool cur_is_exact_pc,
                                          bool avoid_dl_iterate, uint32_t (&regs)[16],
                                          uintptr_t cur_sp, uintptr_t max_sp_exclusive,
                                          uintptr_t* next_raw_pc_out, bool* reached_end_out,
                                          bool* cantunwind_out, bool* sig_frame_out,
                                          uintptr_t* end_sp_out = nullptr) noexcept {
  *cantunwind_out = false;
  const bool cached_hit =
      (cached_tbl.eh_frame_hdr != 0U || cached_tbl.arm_exidx != 0U) &&
      bounds_detail::ptr_in_vmas(cached_tbl.vmas, cached_tbl.vma_count, lookup_pc, 2U);
  if (!cached_hit && (!backtracer::detail::find_unwind_table_for_pc(
                          lookup_pc, avoid_dl_iterate, avoid_dl_iterate, &cached_tbl) ||
                      (cached_tbl.eh_frame_hdr == 0U && cached_tbl.arm_exidx == 0U))) {
    return false;
  }
  if (cached_tbl.eh_frame_hdr != 0U) {
    uint32_t tmp_regs[16];
    raw_sys::raw_copy_bytes(tmp_regs, regs, sizeof(tmp_regs));
    const bool dwarf_ok =
        sig_guard::guarded_run([&]() noexcept {
          if (!backtracer::detail::step_arm32_dwarf_eh_frame(
                  cached_tbl.vmas, cached_tbl.vma_count, cached_tbl.eh_frame_hdr, lookup_pc,
                  cur_is_exact_pc, tmp_regs, next_raw_pc_out, reached_end_out, sig_frame_out)) {
            *next_raw_pc_out = 0U;
          }
        }) &&
        *next_raw_pc_out != 0U;
    if (end_sp_out != nullptr) *end_sp_out = static_cast<uintptr_t>(tmp_regs[13]);
    if (*reached_end_out) return false;
    if (dwarf_ok) {
      const uintptr_t next_sp = static_cast<uintptr_t>(tmp_regs[13]);
      if (max_sp_exclusive != 0U && next_sp >= max_sp_exclusive) return true;
      if (next_sp >= cur_sp && next_sp - cur_sp <= (uintptr_t{16U} << 20U)) {
        raw_sys::raw_copy_bytes(regs, tmp_regs, sizeof(regs));
        return true;
      }
    }
  }
  if (cached_tbl.arm_exidx != 0U) {
    uint32_t tmp_regs[16];
    raw_sys::raw_copy_bytes(tmp_regs, regs, sizeof(tmp_regs));
    const bool exidx_ok = sig_guard::guarded_run([&]() noexcept {
                            if (!backtracer::detail::step_arm_exidx(
                                    cached_tbl.vmas, cached_tbl.vma_count, cached_tbl.arm_exidx,
                                    cached_tbl.arm_exidx_bytes, lookup_pc, cur_is_exact_pc,
                                    tmp_regs, next_raw_pc_out, cantunwind_out)) {
                              *next_raw_pc_out = 0U;
                            }
                          }) &&
                          *next_raw_pc_out != 0U;
    if (*cantunwind_out) return false;
    if (exidx_ok) {
      const uintptr_t next_sp = static_cast<uintptr_t>(tmp_regs[13]);
      if (end_sp_out != nullptr) *end_sp_out = next_sp;
      if (max_sp_exclusive != 0U && next_sp >= max_sp_exclusive) return true;
      if (next_sp >= cur_sp && next_sp - cur_sp <= (uintptr_t{16U} << 20U)) {
        raw_sys::raw_copy_bytes(regs, tmp_regs, sizeof(regs));
        return true;
      }
    }
  }
  return false;
}
#endif

[[nodiscard]] bool arm32_shadow_frame_still_live(const EngineThreadSlot& tslot,
                                                 uintptr_t frame_entry_sp, uintptr_t override_lr,
                                                 uintptr_t current_entry_sp,
                                                 uintptr_t current_caller_lr) noexcept;

[[nodiscard]] bool a32_shadow_frame_still_on_stack(const EngineThreadSlot& tslot,
                                                   uintptr_t target_sp,
                                                   uintptr_t target_override_lr,
                                                   const void* uctx_raw,
                                                   uintptr_t target_cpp_fp = 0U) noexcept {
  target_override_lr &= ~uintptr_t{1};
  if ((target_cpp_fp == 0U && target_override_lr == 0U) || uctx_raw == nullptr) return true;
  const auto* uc = static_cast<const ucontext_t*>(uctx_raw);
  uint32_t regs[16]{
      static_cast<uint32_t>(uc->uc_mcontext.arm_r0),  static_cast<uint32_t>(uc->uc_mcontext.arm_r1),
      static_cast<uint32_t>(uc->uc_mcontext.arm_r2),  static_cast<uint32_t>(uc->uc_mcontext.arm_r3),
      static_cast<uint32_t>(uc->uc_mcontext.arm_r4),  static_cast<uint32_t>(uc->uc_mcontext.arm_r5),
      static_cast<uint32_t>(uc->uc_mcontext.arm_r6),  static_cast<uint32_t>(uc->uc_mcontext.arm_r7),
      static_cast<uint32_t>(uc->uc_mcontext.arm_r8),  static_cast<uint32_t>(uc->uc_mcontext.arm_r9),
      static_cast<uint32_t>(uc->uc_mcontext.arm_r10), static_cast<uint32_t>(uc->uc_mcontext.arm_fp),
      static_cast<uint32_t>(uc->uc_mcontext.arm_ip),  static_cast<uint32_t>(uc->uc_mcontext.arm_sp),
      static_cast<uint32_t>(uc->uc_mcontext.arm_lr),  static_cast<uint32_t>(uc->uc_mcontext.arm_pc),
  };
  if (regs[13] == 0U || regs[15] == 0U) return true;

  const uintptr_t p_exit = reinterpret_cast<uintptr_t>(yukiihook_proxy_exit_a32) & ~uintptr_t{1};
#if YUKIIHOOK_ENABLE_LISTENER
  const uintptr_t l_exit = reinterpret_cast<uintptr_t>(yukiihook_listener_exit_a32) & ~uintptr_t{1};
  uint32_t listener_consumed = 0U;
#endif
  uint64_t proxy_consumed = 0ULL;
#if YUKIIHOOK_ENABLE_DWARF_SHADOW_UNWIND
  backtracer::detail::UnwindModuleTable cached_tbl{};
#else
  bool cur_thumb = (uc->uc_mcontext.arm_cpsr & 0x20U) != 0U || (regs[15] & 1U) != 0U;
#endif
  uintptr_t cur_pc = static_cast<uintptr_t>(regs[15]) & ~uintptr_t{1};
  bool cur_is_exact_pc = true;

  for (size_t step = 0U; step < 96U && cur_pc != 0U; ++step) {
    const uintptr_t cur_sp = static_cast<uintptr_t>(regs[13]);
    if (target_cpp_fp != 0U) {
      if (static_cast<uintptr_t>(regs[7]) == target_cpp_fp ||
          static_cast<uintptr_t>(regs[11]) == target_cpp_fp || cur_sp == target_cpp_fp) {
        return true;
      }
      if (cur_sp > target_cpp_fp) return false;
    }

    for (unsigned hop = 0U; hop < 96U && !cur_is_exact_pc; ++hop) {
      if (target_cpp_fp == 0U && cur_sp == target_sp && cur_pc == target_override_lr) {
        return true;
      }
      if (cur_pc == p_exit) {
        bool matched = false;
        for (uint32_t i = tslot.proxy_stack.depth; i != 0U; --i) {
          const uint32_t idx = i - 1U;
          if (idx >= 64U || (proxy_consumed & (uint64_t{1} << idx)) != 0ULL) continue;
          const ProxyShadowFrame& pf = tslot.proxy_stack.frames[idx];
          if (pf.entry_sp == cur_sp && (pf.override_lr & ~uintptr_t{1}) == p_exit) {
            proxy_consumed |= (uint64_t{1} << idx);
            cur_pc = pf.caller_lr & ~uintptr_t{1};
#if !YUKIIHOOK_ENABLE_DWARF_SHADOW_UNWIND
            cur_thumb = (pf.caller_lr & 1U) != 0U;
#endif
            matched = true;
            break;
          }
        }
        if (!matched) return true;
        continue;
      }
#if YUKIIHOOK_ENABLE_LISTENER
      if (l_exit != 0U && cur_pc == l_exit) {
        bool matched = false;
        for (uint32_t i = tslot.listener_stack.depth; i != 0U; --i) {
          const uint32_t idx = i - 1U;
          if (idx >= 32U || (listener_consumed & (uint32_t{1} << idx)) != 0U) continue;
          const ListenerShadowFrame& lf = tslot.listener_stack.frames[idx];
          if (lf.entry_sp == cur_sp && (lf.override_lr & ~uintptr_t{1}) == l_exit) {
            listener_consumed |= (uint32_t{1} << idx);
            cur_pc = lf.caller_lr & ~uintptr_t{1};
#if !YUKIIHOOK_ENABLE_DWARF_SHADOW_UNWIND
            cur_thumb = (lf.caller_lr & 1U) != 0U;
#endif
            matched = true;
            break;
          }
        }
        if (!matched) return true;
        continue;
      }
#endif
      break;
    }

    if (target_cpp_fp == 0U && cur_sp > target_sp) return false;
    if (target_cpp_fp == 0U && pc_in_shadow_dispatch_transition(cur_pc)) {
      return true;
    }

    uintptr_t next_raw_pc = 0U;
    bool stepped = false;
    bool sig_frame = false;
#if YUKIIHOOK_ENABLE_DWARF_SHADOW_UNWIND
    uintptr_t lookup_base = cur_pc;
    uintptr_t orig_pc = 0U;
    if (translate_trampoline_pc_for_unwind(cur_pc, &orig_pc) && orig_pc != 0U) {
      lookup_base = orig_pc & ~uintptr_t{1};
    }
    const uintptr_t lookup_pc = cur_is_exact_pc ? lookup_base : (lookup_base - 1U);
    bool reached_end = false;
    bool cantunwind = false;
    stepped = step_a32_unwind_cached(cached_tbl, lookup_pc, cur_is_exact_pc, true, regs, cur_sp, 0U,
                                     &next_raw_pc, &reached_end, &cantunwind, &sig_frame);
    if (reached_end || cantunwind) return target_cpp_fp == 0U && cur_sp < target_sp;
    if (!stepped && cur_is_exact_pc && regs[14] != 0U) {
      next_raw_pc = static_cast<uintptr_t>(regs[14]);
      regs[14] = 0U;
      stepped = true;
    }
#else
    if (target_cpp_fp == 0U) {
      return arm32_shadow_frame_still_live(tslot, target_sp, target_override_lr, cur_sp,
                                           static_cast<uintptr_t>(regs[14]));
    }
    const uint32_t primary_fp = cur_thumb ? regs[7] : regs[11];
    uint32_t pair[2]{};
    const bool fp_valid =
        primary_fp != 0U && (primary_fp & 3U) == 0U && primary_fp <= UINT32_MAX - 8U &&
        primary_fp >= cur_sp && primary_fp - cur_sp <= (1U << 20U) &&
        sig_guard::safe_read_bytes(primary_fp, pair, sizeof(pair)) &&
        !(pair[1] == 0U && pair[0] != 0U) &&
        (pair[0] == 0U ||
         ((pair[0] & 3U) == 0U && pair[0] > primary_fp && pair[0] - primary_fp <= (1U << 20U)));
    if (cur_is_exact_pc && regs[14] != 0U &&
        (!fp_valid || (pair[1] & ~uint32_t{1U}) != (regs[14] & ~uint32_t{1U}))) {
      if (((regs[14] & 1U) != 0U) != cur_thumb) return true;
      next_raw_pc = static_cast<uintptr_t>(regs[14]);
      regs[14] = 0U;
      stepped = true;
    } else if (fp_valid) {
      if (pair[1] == 0U) return false;
      if (((pair[1] & 1U) != 0U) != cur_thumb) return true;
      next_raw_pc = static_cast<uintptr_t>(pair[1]);
      regs[cur_thumb ? 7 : 11] = pair[0];
      regs[13] = primary_fp + 8U;
      stepped = true;
    }
#endif
    if (!stepped || next_raw_pc == 0U) return true;
#if !YUKIIHOOK_ENABLE_DWARF_SHADOW_UNWIND
    cur_thumb = (next_raw_pc & 1U) != 0U;
#endif
    const uintptr_t next_clean_pc = next_raw_pc & ~uintptr_t{1};
    if (!cur_is_exact_pc && next_clean_pc == cur_pc && static_cast<uintptr_t>(regs[13]) == cur_sp) {
      return true;
    }
    cur_pc = next_clean_pc;
    cur_is_exact_pc = sig_frame;
  }
  return true;
}
#endif

#if defined(__arm__)
[[nodiscard]] __attribute__((noinline)) bool arm32_stack_window_references_range(
    uintptr_t scan_lo, uintptr_t scan_hi, uintptr_t start, uintptr_t end) noexcept {
  if (start >= end || scan_lo == 0U) return false;
  const uintptr_t inv_start = ~start;
  const uintptr_t inv_end = ~end;
  const uintptr_t aligned_lo = scan_lo & ~(sizeof(uintptr_t) - 1U);
  uintptr_t scan_end = scan_hi;
  const uintptr_t max_end = aligned_lo <= UINTPTR_MAX - (uintptr_t{2U} << 20U)
                                ? aligned_lo + (uintptr_t{2U} << 20U)
                                : UINTPTR_MAX;
  if (scan_end > max_end) scan_end = max_end;
  bounds_detail::ParsedVma vma{};
  if (bounds_detail::query_covering_vma(aligned_lo, &vma) && vma.end < scan_end) {
    scan_end = vma.end;
  }
  if (aligned_lo >= scan_end) return false;
  const size_t ps = raw_sys::page_size();
  uintptr_t cur = aligned_lo;
  while (cur <= scan_end - sizeof(uintptr_t)) {
    const size_t rem = ps - (cur & (ps - 1U));
    const uintptr_t page_end = cur <= UINTPTR_MAX - rem ? cur + rem : UINTPTR_MAX;
    const uintptr_t chunk_end = page_end < scan_end ? page_end : scan_end;
    bool hit = false;
#if YUKIIHOOK_ENABLE_SIG_GUARD
    const bool ok = sig_guard::guarded_run([cur, chunk_end, inv_start, inv_end, &hit]() noexcept {
      for (uintptr_t a = cur; a <= chunk_end - sizeof(uintptr_t); a += sizeof(uintptr_t)) {
        const uintptr_t word = *reinterpret_cast<const volatile uintptr_t*>(a);
        const uintptr_t code_pc = word & ~uintptr_t{1};
        if (code_pc >= (~inv_start) && code_pc < (~inv_end)) {
          hit = true;
          return;
        }
        if (UINTPTR_MAX - a < sizeof(uintptr_t)) break;
      }
    });
#else
    bool ok = true;
    uintptr_t words[32];
    for (uintptr_t a = cur; a <= chunk_end - sizeof(uintptr_t);) {
      const size_t rem_words = (chunk_end - a) / sizeof(uintptr_t);
      const size_t n = rem_words < 32U ? rem_words : 32U;
      if (!sig_guard::safe_read_bytes(a, words, n * sizeof(uintptr_t))) {
        ok = false;
        break;
      }
      for (size_t i = 0U; i != n; ++i) {
        const uintptr_t code_pc = words[i] & ~uintptr_t{1};
        if (code_pc >= (~inv_start) && code_pc < (~inv_end)) {
          hit = true;
          break;
        }
      }
      if (hit || UINTPTR_MAX - a < n * sizeof(uintptr_t)) break;
      a += n * sizeof(uintptr_t);
    }
#endif
    if (hit || !ok) return true;
    if (chunk_end <= cur) break;
    cur = chunk_end;
  }
  return false;
}

[[nodiscard]] bool arm32_override_lr_chain_matches(const EngineThreadSlot& tslot,
                                                   uintptr_t frame_entry_sp, uintptr_t override_lr,
                                                   uintptr_t scan_lo, uintptr_t scan_hi,
                                                   uintptr_t clean_cur_lr) noexcept {
  const uintptr_t init_lr = override_lr & ~uintptr_t{1};
  if (init_lr == 0U) return false;
  uintptr_t queue[8]{init_lr};
  size_t q_head = 0U;
  size_t q_tail = 1U;
  auto enqueue = [&](uintptr_t lr) noexcept {
    const uintptr_t clean = lr & ~uintptr_t{1};
    if (clean == 0U || q_tail >= 8U) return;
    for (size_t i = 0U; i != q_tail; ++i) {
      if (queue[i] == clean) return;
    }
    queue[q_tail++] = clean;
  };
  while (q_head < q_tail) {
    const uintptr_t lr = queue[q_head++];
    if (clean_cur_lr != 0U && clean_cur_lr == lr) return true;
    if (scan_hi > scan_lo && arm32_stack_window_references_range(scan_lo, scan_hi, lr, lr + 4U)) {
      return true;
    }
    // Follow tail-call stacked frames at the same entry_sp that hijacked LR from `lr`.
    for (uint32_t i = 0U; i != tslot.proxy_stack.depth; ++i) {
      const ProxyShadowFrame& pf = tslot.proxy_stack.frames[i];
      if (pf.entry_sp == frame_entry_sp && (pf.caller_lr & ~uintptr_t{1}) == lr) {
        enqueue(pf.override_lr);
      }
    }
#if YUKIIHOOK_ENABLE_LISTENER
    for (uint32_t i = 0U; i != tslot.listener_stack.depth; ++i) {
      const ListenerShadowFrame& lf = tslot.listener_stack.frames[i];
      if (lf.entry_sp == frame_entry_sp && (lf.caller_lr & ~uintptr_t{1}) == lr) {
        enqueue(lf.override_lr);
      }
    }
#endif
  }
  return false;
}

[[nodiscard]] bool arm32_shadow_frame_still_live(const EngineThreadSlot& tslot,
                                                 uintptr_t frame_entry_sp, uintptr_t override_lr,
                                                 uintptr_t current_entry_sp,
                                                 uintptr_t current_caller_lr) noexcept {
  return arm32_override_lr_chain_matches(tslot, frame_entry_sp, override_lr, current_entry_sp,
                                         frame_entry_sp, current_caller_lr & ~uintptr_t{1});
}
#endif

// Detects a suspended coroutine stack occupying lower addresses inside a shared/merged anonymous
// VMA when another coroutine executes at `current_entry_sp > frame_entry_sp`. On a genuine single
// stack unwind (`siglongjmp`), unwinding upward from `(frame_entry_sp, genuine_caller_lr)` crosses
// `>= current_entry_sp`; on a separate coroutine slab, it reaches end-of-stack strictly below
// `current_entry_sp`.
[[nodiscard]] __attribute__((noinline)) bool shadow_frame_is_separate_lower_coro_stack(
    const EngineThreadSlot& tslot, uintptr_t frame_entry_sp, uintptr_t frame_caller_lr,
    uintptr_t frame_caller_fp, uintptr_t frame_caller_alt_fp, uintptr_t frame_override_lr,
    uint64_t frame_seq, uintptr_t current_entry_sp,
    [[maybe_unused]] bool peer_paused = false) noexcept {
  if (frame_entry_sp == 0U || current_entry_sp <= frame_entry_sp ||
      current_entry_sp - frame_entry_sp < 4096U) {
    return false;
  }
  bounds_detail::ParsedVma vma;
  if (!query_rw_stack_vma(frame_entry_sp, &vma)) return false;
  if (vma.path[0] != '\0' && strstr(vma.path, "stack") != nullptr) return false;

  const uintptr_t genuine_lr =
      unwrap_genuine_caller_lr(tslot, frame_entry_sp, frame_caller_lr, frame_seq);
  if (genuine_lr == 0U) return false;

#if !YUKIIHOOK_ENABLE_DWARF_SHADOW_UNWIND
#if defined(__aarch64__)
  (void)frame_caller_alt_fp;
  (void)frame_override_lr;
  raw_sys::ScopedMteTagCheckOverride mte_tco;
  uintptr_t cur_fp = frame_caller_fp;
  if (cur_fp == 0U || (cur_fp & 7U) != 0U || cur_fp < frame_entry_sp ||
      cur_fp >= current_entry_sp) {
    return false;
  }
  for (size_t step = 0U; step < 32U; ++step) {
    if (cur_fp > UINTPTR_MAX - 16U) return false;
    uintptr_t pair[2]{};
    if (!sig_guard::safe_read_bytes(cur_fp, pair, sizeof(pair))) return false;
    if (step == 0U && pair[1] == 0U) return false;
    const uintptr_t next_fp = pair[0];
    if (next_fp == 0U) return cur_fp < current_entry_sp;
    if ((next_fp & 7U) != 0U || next_fp <= cur_fp || next_fp - cur_fp > (1U << 20U) ||
        next_fp >= current_entry_sp) {
      return false;
    }
    cur_fp = next_fp;
  }
  return false;
#elif defined(__arm__)
  if ((frame_override_lr & ~uintptr_t{1}) != 0U) {
    const uintptr_t scan_lo = frame_entry_sp > 1024U ? (frame_entry_sp - 1024U) : 0U;
    if (!arm32_override_lr_chain_matches(tslot, frame_entry_sp, frame_override_lr, scan_lo,
                                         frame_entry_sp, 0U)) {
      return false;
    }
  }
  auto walk_coro_fp = [&](uintptr_t start_fp, bool gcc_arm_layout) noexcept -> bool {
    uintptr_t cur_fp = start_fp;
    const uintptr_t off = gcc_arm_layout ? 4U : 0U;
    if (cur_fp <= off || (cur_fp & 3U) != 0U || cur_fp - off < frame_entry_sp ||
        cur_fp >= current_entry_sp) {
      return false;
    }
    for (size_t step = 0U; step < 32U; ++step) {
      const uintptr_t rec_addr = cur_fp - off;
      if (rec_addr > UINTPTR_MAX - 8U) return false;
      uintptr_t pair[2]{};
      if (!sig_guard::safe_read_bytes(rec_addr, pair, sizeof(pair))) return false;
      if (step == 0U && pair[1] == 0U) return false;
      const uintptr_t next_fp = pair[0];
      if (next_fp == 0U) return cur_fp < current_entry_sp;
      if ((next_fp & 3U) != 0U || next_fp <= cur_fp || next_fp - cur_fp > (1U << 20U) ||
          next_fp >= current_entry_sp) {
        return false;
      }
      cur_fp = next_fp;
    }
    return false;
  };
  const bool is_thumb = (genuine_lr & 1U) != 0U;
  const uintptr_t primary_fp = is_thumb ? frame_caller_alt_fp : frame_caller_fp;
  const uintptr_t secondary_fp = is_thumb ? frame_caller_fp : frame_caller_alt_fp;
  if (walk_coro_fp(primary_fp, false)) return true;
  if (!is_thumb && walk_coro_fp(frame_caller_fp, true)) return true;
  if (secondary_fp != primary_fp && walk_coro_fp(secondary_fp, false)) return true;
  return is_thumb && secondary_fp != primary_fp && walk_coro_fp(frame_caller_fp, true);
#else
  (void)frame_caller_fp;
  (void)frame_caller_alt_fp;
  (void)frame_override_lr;
  return false;
#endif
#else
  [[maybe_unused]] const bool avoid_dl_iterate =
      peer_paused || symbol_monitor_active_on_current_thread() || current_thread_on_altstack() ||
      arena::is_locked_by_current_thread() || image_provider_detail::current_thread_in_provider();
  [[maybe_unused]] backtracer::detail::UnwindModuleTable cached_tbl{};

#if defined(__aarch64__)
  (void)frame_caller_alt_fp;
  (void)frame_override_lr;
  raw_sys::ScopedMteTagCheckOverride mte_tco;
  uint64_t regs[backtracer::detail::DwarfState::kMaxRegs];
  raw_sys::raw_zero_bytes(regs, sizeof(regs));
  regs[29] = static_cast<uint64_t>(frame_caller_fp);
  regs[31] = static_cast<uint64_t>(frame_entry_sp);
  uintptr_t cur_pc = strip_pac_insn_ptr(genuine_lr);
  for (size_t step = 0U; step < 16U && cur_pc != 0U; ++step) {
    const uintptr_t cur_sp = static_cast<uintptr_t>(regs[31]);
    if (cur_sp >= current_entry_sp) return false;
    if (step > 0U) {
      cur_pc = strip_pac_insn_ptr(unwrap_genuine_caller_lr(tslot, cur_sp, cur_pc, frame_seq));
      if (cur_pc == 0U) return false;
    }
    uintptr_t lookup_base = cur_pc;
    uintptr_t orig_pc = 0U;
    if (translate_trampoline_pc_for_unwind(cur_pc, &orig_pc) && orig_pc != 0U) {
      lookup_base = orig_pc;
    }
    const uintptr_t lookup_pc = (lookup_base & ~uintptr_t{3}) - 1U;
    uintptr_t next_raw_pc = 0U;
    bool reached_end = false;
    bool sig_frame = false;
    bool stepped = false;
    uintptr_t end_sp = 0U;
    const bool eh_stepped =
        step_a64_eh_frame_cached(cached_tbl, lookup_pc, false, avoid_dl_iterate, regs, cur_sp,
                                 current_entry_sp, &next_raw_pc, &reached_end, &sig_frame, &end_sp);
    if (reached_end) return end_sp < current_entry_sp;
    if (eh_stepped) {
      if (end_sp >= current_entry_sp) return false;
      stepped = true;
    }
    if (!stepped) {
      if (step > 0U && regs[29] == 0U && cur_sp < current_entry_sp) return true;
      return false;
    }
    cur_pc = strip_pac_insn_ptr(next_raw_pc);
  }
  return false;
#elif defined(__arm__)
  if ((frame_override_lr & ~uintptr_t{1}) != 0U) {
    const uintptr_t scan_lo = frame_entry_sp > 1024U ? (frame_entry_sp - 1024U) : 0U;
    if (!arm32_override_lr_chain_matches(tslot, frame_entry_sp, frame_override_lr, scan_lo,
                                         frame_entry_sp, 0U)) {
      return false;
    }
  }
  uint32_t regs[16];
  raw_sys::raw_zero_bytes(regs, sizeof(regs));
  regs[7] = static_cast<uint32_t>(frame_caller_alt_fp);
  regs[11] = static_cast<uint32_t>(frame_caller_fp);
  regs[13] = static_cast<uint32_t>(frame_entry_sp);
  uintptr_t cur_pc = genuine_lr & ~uintptr_t{1};
  for (size_t step = 0U; step < 16U && cur_pc != 0U; ++step) {
    const uintptr_t cur_sp = static_cast<uintptr_t>(regs[13]);
    if (cur_sp >= current_entry_sp) return false;
    if (step > 0U) {
      cur_pc = unwrap_genuine_caller_lr(tslot, cur_sp, cur_pc, frame_seq) & ~uintptr_t{1};
      if (cur_pc == 0U) return false;
    }
    uintptr_t lookup_base = cur_pc;
    uintptr_t orig_pc = 0U;
    if (translate_trampoline_pc_for_unwind(cur_pc, &orig_pc) && orig_pc != 0U) {
      lookup_base = orig_pc & ~uintptr_t{1};
    }
    const uintptr_t lookup_pc = lookup_base - 1U;
    uintptr_t next_raw_pc = 0U;
    bool reached_end = false;
    bool sig_frame = false;
    bool stepped = false;
    bool cantunwind = false;
    uintptr_t end_sp = 0U;
    const bool a32_stepped = step_a32_unwind_cached(cached_tbl, lookup_pc, false, avoid_dl_iterate,
                                                    regs, cur_sp, current_entry_sp, &next_raw_pc,
                                                    &reached_end, &cantunwind, &sig_frame, &end_sp);
    if (reached_end) return end_sp < current_entry_sp;
    if (cantunwind) return step > 0U && cur_sp < current_entry_sp;
    if (a32_stepped) {
      if (end_sp >= current_entry_sp) return false;
      stepped = true;
    }
    if (!stepped) return false;
    cur_pc = next_raw_pc & ~uintptr_t{1};
  }
  return false;
#else
  (void)frame_caller_fp;
  (void)frame_caller_alt_fp;
  (void)frame_override_lr;
  return false;
#endif
#endif
}

#if defined(__aarch64__)
template <typename Frame>
bool external_gcs_frame_live(EngineThreadSlot& slot, const Frame& frame, uintptr_t address,
                             uintptr_t sp, uintptr_t pc, uintptr_t fp, uintptr_t lr, bool exact,
                             const yukiihook_c_register_context* ctx, bool peer) noexcept {
  const size_t page_size = raw_sys::page_size();
  if (unmapped_stack_page(address & ~(page_size - 1U), page_size)) return false;
  const uintptr_t entry = address + 1U;
  const uintptr_t current = sig_guard::detail::strip_tbi_addr(sp);
  if (on_recorded_pthread_stack(slot, sp) || !same_stack_region(slot, entry, current)) return true;
  if (current > entry) {
    // This synchronous dispatch occupies the interval between its incoming SP and our
    // native frame. A suspended call on a sibling fiber cannot occupy the same bytes.
    const auto here = reinterpret_cast<uintptr_t>(__builtin_frame_address(0));
    return peer || exact || sig_guard::detail::strip_tbi_addr(here) >= entry;
  }
  if (peer && ctx == nullptr) return true;
  return a64_shadow_frame_still_on_stack(slot, frame.entry_sp, frame.override_lr, pc, sp, fp, lr,
                                         exact, ctx, frame.gcs_header, 0U, peer, peer,
                                         &frame.caller_fp);
}
#endif

template <typename Frame>
[[nodiscard]] bool shadow_frame_keep_on_prune(
    EngineThreadSlot& tslot, const Frame& top, uintptr_t current_entry_sp,
    uintptr_t current_caller_lr, [[maybe_unused]] uintptr_t current_caller_fp,
    [[maybe_unused]] uintptr_t current_exact_lr, [[maybe_unused]] bool start_is_exact_pc,
    [[maybe_unused]] const yukiihook_c_register_context* opt_ctx,
    bool* settled_cur_stack) noexcept {
  if (top.entry_sp == 0U) return true;
#if defined(__aarch64__)
  // Multiple live stacks can occupy one VMA. A different SP or a failed
  // unwind on another stack cannot invalidate an external GCS return record.
  if (const uintptr_t addr = external_gcs_stack_address(tslot, top); addr != 0U) {
    return !frame_on_exited_altstack(top.entry_sp, current_entry_sp) &&
           external_gcs_frame_live(tslot, top, addr, current_entry_sp, current_caller_lr,
                                   current_caller_fp, current_exact_lr, start_is_exact_pc, opt_ctx,
                                   false);
  }
#endif
  if (!same_stack_region(tslot, top.entry_sp, current_entry_sp)) {
    return !frame_on_exited_altstack_or_unmapped(top.entry_sp, current_entry_sp);
  }
  if (*settled_cur_stack) return true;
  if (current_entry_sp > top.entry_sp) {
    return shadow_frame_is_separate_lower_coro_stack(tslot, top.entry_sp, top.caller_lr,
                                                     top.caller_fp, top.caller_alt_fp,
                                                     top.override_lr, top.seq, current_entry_sp);
  }
  bool live = top.gcs_header == 0U && !start_is_exact_pc && top.entry_sp == current_entry_sp &&
              strip_pac_insn_ptr(current_caller_lr) == strip_pac_insn_ptr(top.override_lr);
  if (!live) {
#if defined(__aarch64__)
    live = a64_shadow_frame_still_on_stack(tslot, top.entry_sp, top.override_lr, current_caller_lr,
                                           current_entry_sp, current_caller_fp, current_exact_lr,
                                           start_is_exact_pc, opt_ctx, top.gcs_header);
#elif defined(__arm__)
    live = arm32_shadow_frame_still_live(tslot, top.entry_sp, top.override_lr, current_entry_sp,
                                         current_caller_lr);
#endif
  }
  if (live) *settled_cur_stack = true;
  return live;
}

void prune_unwound_proxy_frames(
    EngineThreadSlot& tslot, uintptr_t current_entry_sp, uintptr_t current_caller_lr,
    [[maybe_unused]] uintptr_t current_caller_fp, [[maybe_unused]] uintptr_t current_exact_lr,
    [[maybe_unused]] bool start_is_exact_pc,
    [[maybe_unused]] const yukiihook_c_register_context* opt_ctx) noexcept {
  // Intel frames own immutable native return leases. SP ordering cannot prove
  // that a coroutine has finished, and moving a frame invalidates its identity.
  if constexpr (YUKIIHOOK_ARCH_X64 || YUKIIHOOK_ARCH_X86) return;
  if (tslot.bypassed_thunk_target != 0U &&
      (!same_stack_region(tslot, tslot.bypassed_thunk_sp, current_entry_sp) ||
       current_entry_sp > tslot.bypassed_thunk_sp)) {
    tslot.bypassed_thunk_target = 0U;
    tslot.bypassed_thunk_sp = 0U;
    tslot.bypassed_thunk_lr = 0U;
  }
  const pid_t self_tid = raw_sys::sys_gettid();
  void* free_ext = nullptr;
  {
    ScopedShadowMut mut(&tslot, self_tid);
    if (!mut.acquired) return;
    bool settled_cur_stack = false;
    for (uint32_t rem = tslot.proxy_stack.depth; rem != 0U; --rem) {
      const uint32_t idx = rem - 1U;
      const ProxyShadowFrame top = tslot.proxy_stack.frames[idx];
      if (shadow_frame_keep_on_prune(tslot, top, current_entry_sp, current_caller_lr,
                                     current_caller_fp, current_exact_lr, start_is_exact_pc,
                                     opt_ctx, &settled_cur_stack)) {
        continue;
      }
      const uint32_t cur_depth = tslot.proxy_stack.depth;
      const ProxyShadowFrame popped = tslot.proxy_stack.frames[idx];
      for (uint32_t k = idx; k + 1U < cur_depth; ++k) {
        tslot.proxy_stack.frames[k] = tslot.proxy_stack.frames[k + 1U];
      }
      const uint32_t next_depth = cur_depth - 1U;
      tslot.proxy_stack.depth = next_depth;
      std::atomic_signal_fence(std::memory_order_acq_rel);
      tslot.proxy_stack.frames[next_depth] = {};
      tslot.proxy_stack.frames[next_depth].unwind_slot = -1;
      if (idx == next_depth) {
        tslot.hook_ctx = popped.prev_ctx;
      }
#if defined(__aarch64__)
      free_a64_unwind_slot(&tslot, popped.unwind_slot, false);
      if (popped.full_sve) dec_a64_full_sve_exits();
#endif
      if (popped.record != nullptr) {
        if (popped.record->chain_pin != nullptr) {
          popped.record->chain_pin->active_calls.fetch_sub(1U, std::memory_order_release);
        }
        popped.record->active_calls.fetch_sub(1U, std::memory_order_release);
      }
    }
    if (tslot.proxy_stack.depth == 0U) {
      free_ext = tslot.proxy_stack.detach_ext_raw();
    }
  }
  if (free_ext != nullptr) arena::free_bytes(free_ext);
}

#if YUKIIHOOK_ENABLE_LISTENER
void prune_unwound_listener_frames(
    EngineThreadSlot& tslot, uintptr_t current_entry_sp, uintptr_t current_caller_lr,
    [[maybe_unused]] uintptr_t current_caller_fp, [[maybe_unused]] uintptr_t current_exact_lr,
    [[maybe_unused]] bool start_is_exact_pc,
    [[maybe_unused]] const yukiihook_c_register_context* opt_ctx) noexcept {
  if constexpr (YUKIIHOOK_ARCH_X64 || YUKIIHOOK_ARCH_X86) return;
  const pid_t self_tid = raw_sys::sys_gettid();
  void* free_ext = nullptr;
  void* deferred_overflows = nullptr;
  {
    ScopedShadowMut mut(&tslot, self_tid);
    if (!mut.acquired) return;
    bool settled_cur_stack = false;
    for (uint32_t rem = tslot.listener_stack.depth; rem != 0U; --rem) {
      const uint32_t idx = rem - 1U;
      const ListenerShadowFrame& top = tslot.listener_stack.frames[idx];
      if (shadow_frame_keep_on_prune(tslot, top, current_entry_sp, current_caller_lr,
                                     current_caller_fp, current_exact_lr, start_is_exact_pc,
                                     opt_ctx, &settled_cur_stack)) {
        continue;
      }
      const uint32_t cur_depth = tslot.listener_stack.depth;
      ListenerShadowFrame popped;
      raw_sys::raw_copy_bytes(&popped, &tslot.listener_stack.frames[idx], sizeof(popped));
      for (uint32_t k = idx; k + 1U < cur_depth; ++k) {
        raw_sys::raw_copy_bytes(&tslot.listener_stack.frames[k],
                                &tslot.listener_stack.frames[k + 1U], sizeof(ListenerShadowFrame));
      }
      const uint32_t next_depth = cur_depth - 1U;
      ListenerShadowFrame& tail_ref = tslot.listener_stack.frames[next_depth];
      tail_ref.hub = nullptr;
      tail_ref.entry_sp = 0U;
      tail_ref.unwind_slot = -1;
      tail_ref.full_sve = false;
      tail_ref.slot_count = 0U;
      tail_ref.overflow_slots = nullptr;
      std::atomic_signal_fence(std::memory_order_acq_rel);
      tslot.listener_stack.depth = next_depth;
      if (popped.overflow_slots != nullptr) {
        *reinterpret_cast<void**>(popped.overflow_slots) = deferred_overflows;
        deferred_overflows = popped.overflow_slots;
      }
#if defined(__aarch64__)
      free_a64_unwind_slot(&tslot, popped.unwind_slot, false);
      if (popped.full_sve) dec_a64_full_sve_exits();
#endif
      if (popped.hub != nullptr) {
        if (popped.hub->chain_pin != nullptr) {
          popped.hub->chain_pin->active_calls.fetch_sub(1U, std::memory_order_release);
        }
        popped.hub->active_calls.fetch_sub(1U, std::memory_order_release);
      }
    }
    if (tslot.listener_stack.depth == 0U) {
      free_ext = tslot.listener_stack.detach_ext_raw();
    }
  }
  while (deferred_overflows != nullptr) {
    void* next = *reinterpret_cast<void**>(deferred_overflows);
    arena::free_bytes(deferred_overflows);
    deferred_overflows = next;
  }
  if (free_ext != nullptr) arena::free_bytes(free_ext);
}
#endif

bool is_frame_sp_unwound(EngineThreadSlot& tslot, uintptr_t frame_sp,
                         uintptr_t current_sp) noexcept {
  if (frame_sp == 0U || current_sp == 0U) return false;
  if (!same_stack_region(tslot, frame_sp, current_sp)) {
    return frame_on_exited_altstack_or_unmapped(frame_sp, current_sp);
  }
  return current_sp > frame_sp;
}

void prune_unwound_dispatch_frames(
    EngineThreadSlot& tslot, uintptr_t current_sp, [[maybe_unused]] uintptr_t current_caller_lr,
    [[maybe_unused]] uintptr_t current_caller_fp, [[maybe_unused]] uintptr_t current_exact_lr,
    [[maybe_unused]] bool start_is_exact_pc,
    [[maybe_unused]] const yukiihook_c_register_context* opt_ctx) noexcept {
  if constexpr (YUKIIHOOK_ARCH_X64 || YUKIIHOOK_ARCH_X86) return;
  if (tslot.bypassed_thunk_target != 0U &&
      (!same_stack_region(tslot, tslot.bypassed_thunk_sp, current_sp) ||
       current_sp > tslot.bypassed_thunk_sp)) {
    tslot.bypassed_thunk_target = 0U;
    tslot.bypassed_thunk_sp = 0U;
    tslot.bypassed_thunk_lr = 0U;
  }
#if YUKIIHOOK_ENABLE_LISTENER || YUKIIHOOK_ENABLE_INSTRUMENT
  auto frame_unwound = [&](uintptr_t fsp) noexcept -> bool {
    if (fsp == 0U || current_sp == 0U) return false;
    if (!same_stack_region(tslot, fsp, current_sp)) {
      return frame_on_exited_altstack_or_unmapped(fsp, current_sp);
    }
    if (current_sp > fsp) return true;
#if defined(__aarch64__)
    if (current_caller_lr != 0U) {
      return !a64_shadow_frame_still_on_stack(tslot, 0U, 0U, current_caller_lr, current_sp,
                                              current_caller_fp, current_exact_lr,
                                              start_is_exact_pc, opt_ctx, 0U, fsp);
    }
#endif
    return false;
  };
#if YUKIIHOOK_ENABLE_LISTENER
  listener_prune_tls_fallback_invocation(tslot, current_sp);
  while (ActiveInvocationOverflowNode* ov = tslot.active_inv_stack.overflow_top) {
    if (!frame_unwound(ov->frame.frame_sp)) break;
    yukiihook_c_listener* lnode = ov->frame.listener_node;
    tslot.active_inv_stack.overflow_top = ov->prev;
    std::atomic_signal_fence(std::memory_order_acq_rel);
    arena::free_obj(ov);
    if (lnode != nullptr) {
      lnode->active_callbacks.fetch_sub(1U, std::memory_order_release);
    }
  }
  if (tslot.active_inv_stack.overflow_top == nullptr) {
    while (tslot.active_inv_stack.depth != 0U) {
      const uint32_t idx = tslot.active_inv_stack.depth - 1U;
      const ActiveInvocationFrame inv_top = tslot.active_inv_stack.frames[idx];
      if (!frame_unwound(inv_top.frame_sp)) break;
      tslot.active_inv_stack.frames[idx] = {};
      std::atomic_signal_fence(std::memory_order_acq_rel);
      tslot.active_inv_stack.depth = idx;
      if (inv_top.listener_node != nullptr) {
        inv_top.listener_node->active_callbacks.fetch_sub(1U, std::memory_order_release);
      }
    }
  }
#endif
  while (ActiveDispatchOverflowChunk* top = tslot.dispatch_stack.overflow_top) {
    if (top->count == 0U) {
      tslot.dispatch_stack.overflow_top = top->prev;
      std::atomic_signal_fence(std::memory_order_acq_rel);
      arena::free_obj(top);
      continue;
    }
    const ActiveDispatchFrame d = top->frames[top->count - 1U];
    if (!frame_unwound(d.frame_sp)) break;
    if (top->count <= 1U) {
      tslot.dispatch_stack.overflow_top = top->prev;
      std::atomic_signal_fence(std::memory_order_acq_rel);
      arena::free_obj(top);
    } else {
      const uint32_t next_cnt = top->count - 1U;
      top->frames[next_cnt] = {};
      std::atomic_signal_fence(std::memory_order_acq_rel);
      top->count = next_cnt;
    }
    if (tslot.active_dispatch_depth != 0U) --tslot.active_dispatch_depth;
    if (tslot.dispatch_stack.pushed_depth != 0U) --tslot.dispatch_stack.pushed_depth;
    release_dispatch_frame_pins(d);
    free_dispatch_frame_heaps(d);
  }
  if (tslot.dispatch_stack.overflow_top == nullptr) {
    while (tslot.dispatch_stack.depth != 0U) {
      const uint32_t idx = tslot.dispatch_stack.depth - 1U;
      const ActiveDispatchFrame top = tslot.dispatch_stack.frames[idx];
      if (!frame_unwound(top.frame_sp)) break;
      tslot.dispatch_stack.frames[idx] = {};
      std::atomic_signal_fence(std::memory_order_acq_rel);
      tslot.dispatch_stack.depth = idx;
      if (tslot.active_dispatch_depth != 0U) --tslot.active_dispatch_depth;
      if (tslot.dispatch_stack.pushed_depth != 0U) --tslot.dispatch_stack.pushed_depth;
      release_dispatch_frame_pins(top);
      free_dispatch_frame_heaps(top);
    }
    if (tslot.dispatch_stack.depth == 0U) {
      tslot.active_dispatch_depth = 0U;
      tslot.dispatch_stack.pushed_depth = 0U;
      tslot.dispatch_stack.failed_push_count = 0U;
    } else {
      while (tslot.dispatch_stack.failed_push_count != 0U &&
             tslot.dispatch_stack.failed_pushes[tslot.dispatch_stack.failed_push_count - 1U] >
                 tslot.active_dispatch_depth) {
        --tslot.dispatch_stack.failed_push_count;
      }
    }
  }
#endif
}

#if defined(__aarch64__)
__attribute__((noinline)) void prune_a64_frames_from_registers(EngineThreadSlot& tslot,
                                                               uintptr_t fp_val, uintptr_t sp_val,
                                                               uintptr_t lr_val, uintptr_t pc_val,
                                                               const uint64_t* saved_callee,
                                                               bool exact_pc) noexcept {
  yukiihook_c_register_context live_ctx;
  raw_sys::raw_zero_bytes(&live_ctx, sizeof(live_ctx));
  live_ctx.struct_size = sizeof(live_ctx);
  live_ctx.arch = YUKIIHOOK_C_ARCH_ARM64;
  raw_sys::raw_copy_bytes(&live_ctx.regs.arm64.x[19], saved_callee, 10U * sizeof(*saved_callee));
  prune_unwound_dispatch_frames(tslot, sp_val, pc_val, fp_val, lr_val, exact_pc, &live_ctx);
  prune_unwound_proxy_frames(tslot, sp_val, pc_val, fp_val, lr_val, exact_pc, &live_ctx);
  prune_unwound_listener_frames(tslot, sp_val, pc_val, fp_val, lr_val, exact_pc, &live_ctx);
#if YUKIIHOOK_ENABLE_LISTENER
  if (tslot.proxy_stack.depth == 0U && tslot.listener_stack.depth == 0U)
#else
  if (tslot.proxy_stack.depth == 0U)
#endif
  {
    flush_deferred_a64_unwind_slot(&tslot);
  }
}
#endif

__attribute__((noinline)) void prune_current_thread_unwound_frames() noexcept {
  EngineThreadSlot* tslot = find_current_thread_slot();
  if (tslot == nullptr) return;
  bool inline_empty = (tslot->proxy_stack.depth == 0U && tslot->active_dispatch_depth == 0U);
#if YUKIIHOOK_ENABLE_LISTENER
  inline_empty = inline_empty && tslot->listener_stack.depth == 0U &&
                 tslot->active_inv_stack.depth == 0U &&
                 tslot->active_inv_stack.overflow_top == nullptr;
#endif
#if YUKIIHOOK_ENABLE_LISTENER || YUKIIHOOK_ENABLE_INSTRUMENT
  inline_empty = inline_empty && tslot->dispatch_stack.depth == 0U &&
                 tslot->dispatch_stack.overflow_top == nullptr;
#endif
  if (inline_empty) {
#if YUKIIHOOK_ENABLE_LISTENER
    const uintptr_t cur_sp = reinterpret_cast<uintptr_t>(__builtin_frame_address(0));
    listener_prune_tls_fallback_invocation(*tslot, cur_sp);
#endif
    return;
  }
#if defined(__aarch64__)
  raw_sys::ScopedMteTagCheckOverride mte_tco;
  uintptr_t fp_val = 0U;
  uintptr_t sp_val = 0U;
  uintptr_t lr_val = 0U;
  uintptr_t pc_val = 0U;
  uint64_t saved_callee[10]{};
  __asm__ volatile(
      "stp x19, x20, [%4, #0]\n\t"
      "stp x21, x22, [%4, #16]\n\t"
      "stp x23, x24, [%4, #32]\n\t"
      "stp x25, x26, [%4, #48]\n\t"
      "stp x27, x28, [%4, #64]\n\t"
      "mov %0, x29\n\t"
      "mov %1, sp\n\t"
      "mov %2, x30\n\t"
      "adr %3, .\n\t"
      : "=&r"(fp_val), "=&r"(sp_val), "=&r"(lr_val), "=&r"(pc_val)
      : "r"(saved_callee)
      : "memory");
  prune_a64_frames_from_registers(*tslot, fp_val, sp_val, lr_val, pc_val, saved_callee, true);
#elif defined(__arm__)
  const uintptr_t cur_sp = reinterpret_cast<uintptr_t>(__builtin_frame_address(0));
  prune_unwound_dispatch_frames(*tslot, cur_sp);
  prune_unwound_proxy_frames(*tslot, cur_sp, 0U);
  prune_unwound_listener_frames(*tslot, cur_sp, 0U);
#endif
}

class ProxyReclaimQueue {
 public:
#if YUKIIHOOK_PROFILE_LITE
  static constexpr size_t kInlineMax = 32U;
#else
  static constexpr size_t kInlineMax = 256U;
#endif

  void retire(const RetiredProxyItem& item) noexcept {
    if (item.proxy == nullptr && item.instrument == nullptr && item.provider_lease_token == 0U &&
        item.extra_pin == nullptr && !is_static_dispatch_stub(item.proxy_stub))
      return;
    RetiredProxyItem to_store = item;
    if (!item.lease_only && alloc_detail::current_reclaim_mode() == YUKIIHOOK_C_RECLAIM_NEVER) {
      to_store = RetiredProxyItem{};
      if (item.proxy != nullptr) proxy_acquire(item.proxy);
      to_store.proxy = item.proxy;
      to_store.instrument = item.instrument;
      to_store.extra_pin = item.extra_pin;
      to_store.provider_lease_token = item.provider_lease_token;
      to_store.target_address = item.target_address;
      to_store.instance_token = item.instance_token;
      to_store.lease_only = true;
      to_store.ready_ns = item.provider_lease_token != 0U ? item.ready_ns : 0ULL;
    }
    arena::LockGuard<arena::InternalMutex> lock(mutex_);
    drain_locked(false);
    enqueue_locked(to_store);
  }

  void drain(bool force) noexcept {
    arena::LockGuard<arena::InternalMutex> lock(mutex_);
    drain_locked(force);
  }

  [[nodiscard]] bool idle() noexcept {
    arena::LockGuard<arena::InternalMutex> lock(mutex_);
    drain_locked(false);
    return draining_in_progress_ == 0U && count_ == 0U && overflow_head_ == nullptr;
  }

  [[nodiscard]] bool has_active_calls_in_range(uint64_t instance_token, uintptr_t start,
                                               uintptr_t end) noexcept {
    arena::LockGuard<arena::InternalMutex> lock(mutex_);
    auto check_item = [&](const RetiredProxyItem& item) noexcept -> bool {
      if (item.proxy != nullptr && item.proxy->active_calls.load(std::memory_order_acquire) != 0U) {
        const uintptr_t addr = item.proxy->target_address & ~uintptr_t{1};
        if ((instance_token != 0U && item.proxy->instance_token == instance_token) ||
            (start < end && addr >= start && addr < end)) {
          return true;
        }
      }
      if (item.instrument != nullptr &&
          item.instrument->active_calls.load(std::memory_order_acquire) != 0U) {
        const uintptr_t addr = item.instrument->address & ~uintptr_t{1};
        if ((instance_token != 0U && item.instrument->instance_token == instance_token) ||
            (start < end && addr >= start && addr < end)) {
          return true;
        }
      }
      if (item.extra_pin != nullptr &&
          item.extra_pin->active_calls.load(std::memory_order_acquire) != 0U) {
        const uint64_t tok = item.instance_token != 0U
                                 ? item.instance_token
                                 : (item.proxy != nullptr ? item.proxy->instance_token : 0U);
        const uintptr_t addr = (item.target_address != 0U
                                    ? item.target_address
                                    : (item.proxy != nullptr ? item.proxy->target_address : 0U)) &
                               ~uintptr_t{1};
        if ((instance_token != 0U && tok == instance_token) ||
            (start < end && addr >= start && addr < end)) {
          return true;
        }
      }
      return false;
    };
    for (size_t i = 0U; i != count_; ++i) {
      if (check_item(items_[i])) return true;
    }
    for (const OverflowChunk* c = overflow_head_; c != nullptr; c = c->next) {
      for (size_t i = 0U; i != c->count; ++i) {
        if (check_item(c->items[i])) return true;
      }
    }
    return false;
  }

 private:
  struct OverflowChunk {
    static constexpr size_t kCap = 64U;
    RetiredProxyItem items[kCap]{};
    size_t count = 0U;
    OverflowChunk* next = nullptr;
  };

  [[nodiscard]] static bool item_is_ready_and_clear(const RetiredProxyItem& item, uint64_t now,
                                                    bool force, uintptr_t caller_fp) noexcept {
    const bool time_ok = force || (item.ready_ns != UINT64_MAX && now >= item.ready_ns);
    const bool proxy_done =
        item.proxy == nullptr || item.proxy->active_calls.load(std::memory_order_acquire) == 0U;
    const bool inst_done = item.instrument == nullptr ||
                           item.instrument->active_calls.load(std::memory_order_acquire) == 0U;
    const bool extra_done = item.extra_pin == nullptr ||
                            item.extra_pin->active_calls.load(std::memory_order_acquire) == 0U;
    if (!time_ok || !proxy_done || !inst_done || !extra_done) return false;
    if (!item.lease_only && item.trampoline != nullptr &&
        item.tramp_ret_hi_off > item.tramp_ret_lo_off) {
      const uintptr_t inv_tbase = ~(reinterpret_cast<uintptr_t>(item.trampoline) & ~uintptr_t{1});
      if ((~inv_tbase) > UINTPTR_MAX - 512U ||
          alloc_detail::any_stack_references_inverted_range(
              inv_tbase - item.tramp_ret_lo_off, inv_tbase - item.tramp_ret_hi_off, caller_fp)) {
        return false;
      }
    }
    return true;
  }

  static void release_verified_item(const RetiredProxyItem& item) noexcept {
    if (item.lease_only) {
      if (item.provider_lease_token != 0U) {
        image_provider_detail::release_lease(item.provider_lease_token);
      }
      if (item.proxy != nullptr) proxy_release(item.proxy);
      if (item.instrument != nullptr) instrument_release(item.instrument);
      if (item.extra_pin != nullptr) chain_pin_release(item.extra_pin);
      return;
    }
#if defined(__arm__)
    if (item.deflector_key != 0U) {
      arm32_deflector::release_route_immediate(item.deflector_key, item.deflector_gen, false,
                                               false);
    }
#endif
    if (item.trampoline != nullptr) {
      trampoline_pool().release_slot_expected(item.trampoline, item.trampoline_pooled,
                                              item.trampoline_gen);
    }
#if defined(__aarch64__)
    for (uint8_t k = 0; k != item.island_count; ++k) {
      if (item.islands[k] != nullptr) {
        if (item.island_mini[k]) {
          mini_island_pool().release_slot_expected(item.islands[k], item.island_pooled[k],
                                                   item.island_gens[k]);
        } else {
          island_pool().release_slot_expected(item.islands[k], item.island_pooled[k],
                                              item.island_gens[k]);
        }
      }
    }
#elif defined(__arm__)
    if (item.island != nullptr) {
      if (item.island_mini) {
        mini_island_pool().release_slot_expected(item.island, item.island_pooled, item.island_gen);
      } else {
        island_pool().release_slot_expected(item.island, item.island_pooled, item.island_gen);
      }
    }
#endif
    if (item.proxy_stub != nullptr) {
      release_dispatch_stub_after_quiescence(item.proxy_stub, item.proxy_stub_pooled,
                                             item.proxy_stub_gen);
    }
    if (item.proxy != nullptr) proxy_release(item.proxy);
    if (item.extra_pin != nullptr) chain_pin_release(item.extra_pin);
    if (item.instrument != nullptr) instrument_release(item.instrument);
    if (item.provider_lease_token != 0U) {
      image_provider_detail::release_lease(item.provider_lease_token);
    }
  }

  void enqueue_locked(const RetiredProxyItem& item) noexcept {
    if (count_ < kInlineMax) {
      items_[count_++] = item;
      return;
    }
    OverflowChunk* chunk = overflow_tail_;
    if (chunk == nullptr || chunk->count >= OverflowChunk::kCap) {
      chunk = arena::alloc_obj<OverflowChunk>();
      if (chunk == nullptr) return;
      if (overflow_tail_ != nullptr)
        overflow_tail_->next = chunk;
      else
        overflow_head_ = chunk;
      overflow_tail_ = chunk;
    }
    chunk->items[chunk->count++] = item;
  }

  static bool collect_item_guards(const RetiredProxyItem& item, quiesce_detail::GuardRange* ranges,
                                  size_t* range_count, size_t range_cap, bool* need_proxy,
                                  bool* need_inst) noexcept {
    if (item.lease_only) return true;
    if (item.proxy != nullptr || is_static_dispatch_stub(item.proxy_stub)) *need_proxy = true;
    if (item.instrument != nullptr) *need_inst = true;
    if (item.trampoline != nullptr) {
      const uintptr_t tbase = reinterpret_cast<uintptr_t>(item.trampoline) & ~uintptr_t{1};
      uintptr_t ret_lo = 0U;
      uintptr_t ret_hi = 0U;
      if (tbase != 0U && tbase <= UINTPTR_MAX - 512U) {
        if (item.tramp_ret_hi_off > item.tramp_ret_lo_off && item.tramp_ret_hi_off <= 512U) {
          ret_lo = tbase + item.tramp_ret_lo_off;
          ret_hi = tbase + item.tramp_ret_hi_off;
        } else if (item.instrument != nullptr) {
          ret_lo = tbase;
          ret_hi = tbase + 512U;
        }
        if (!append_guard_range_checked(ranges, range_count, range_cap, tbase, tbase + 512U, ret_lo,
                                        ret_hi)) {
          return false;
        }
      }
    }
    if (!append_stub_guard_range(item.proxy_stub, 64U, ranges, range_count, range_cap)) {
      return false;
    }
#if defined(__aarch64__)
    for (uint8_t k = 0U; k != item.island_count; ++k) {
      if (!append_stub_guard_range(item.islands[k], item.island_mini[k] ? 24U : 64U, ranges,
                                   range_count, range_cap)) {
        return false;
      }
    }
#elif defined(__arm__)
    if (!append_stub_guard_range(item.island, item.island_mini ? 8U : 64U, ranges, range_count,
                                 range_cap)) {
      return false;
    }
#endif
    return true;
  }

  // Separate noinline frame with scrubbed stack buffer so plaintext ret_guard addresses
  // never linger on drain_locked()'s stack frame and cause self-matches.
  [[nodiscard]] __attribute__((noinline)) bool verify_peer_guards_locked(
      const RetiredProxyItem* batch, size_t batch_count) noexcept {
    constexpr size_t kRangeCap = 64U;
    quiesce_detail::GuardRange ranges[kRangeCap]{};
    size_t range_count = 0U;
    bool need_proxy = false;
    bool need_inst = false;
    bool overflowed = false;
    for (size_t i = 0U; i != batch_count; ++i) {
      if (!collect_item_guards(batch[i], ranges, &range_count, kRangeCap, &need_proxy,
                               &need_inst)) {
        overflowed = true;
        break;
      }
    }
    if (!overflowed && range_count != 0U) {
      if (!append_dispatch_guard_ranges(need_proxy, false, need_inst, ranges, &range_count,
                                        kRangeCap)) {
        overflowed = true;
      }
    }
    bool peer_clear = !overflowed;
    if (peer_clear && range_count != 0U) {
      ++draining_in_progress_;
      mutex_.unlock();
      QuiesceGuard q;
      peer_clear = q.acquire_batch(ranges, range_count);
      q.release();
      mutex_.lock();
      if (draining_in_progress_ != 0U) --draining_in_progress_;
    }
    scrub_guard_ranges(ranges, kRangeCap);
    return peer_clear;
  }

  void drain_locked(bool force) noexcept {
    if (force) {
      while (draining_in_progress_ != 0U) {
        mutex_.unlock();
        raw_sys::sys_sched_yield();
        mutex_.lock();
      }
    }
    if (count_ == 0U && overflow_head_ == nullptr) return;
    const uintptr_t caller_fp = reinterpret_cast<uintptr_t>(__builtin_frame_address(0));
    const uint64_t now = force ? UINT64_MAX : alloc_detail::monotonic_ns();
    const bool allow_mt_quiesce = !single_threaded_process() && !detail::is_thread_batch_quiesced();
    const bool backend_quiesces_all = detail::active_backend_allows_userspace_quiesce();
    auto batch_has_static_stub = [](const RetiredProxyItem* items, size_t n) noexcept -> bool {
      for (size_t i = 0U; i != n; ++i) {
        if (is_static_dispatch_stub(items[i].proxy_stub)) return true;
      }
      return false;
    };
    for (;;) {
      constexpr size_t kBatchCap = 8U;
      RetiredProxyItem batch[kBatchCap]{};
      size_t batch_count = 0U;

      size_t write_idx = 0U;
      for (size_t i = 0U; i != count_; ++i) {
        if (batch_count < kBatchCap && item_is_ready_and_clear(items_[i], now, force, caller_fp)) {
          batch[batch_count++] = items_[i];
        } else {
          items_[write_idx++] = items_[i];
        }
      }
      count_ = write_idx;

      OverflowChunk* prev = nullptr;
      OverflowChunk* cur = overflow_head_;
      overflow_tail_ = nullptr;
      while (cur != nullptr) {
        size_t c_write = 0U;
        for (size_t i = 0U; i != cur->count; ++i) {
          if (batch_count < kBatchCap &&
              item_is_ready_and_clear(cur->items[i], now, force, caller_fp)) {
            batch[batch_count++] = cur->items[i];
          } else if (count_ < kInlineMax) {
            items_[count_++] = cur->items[i];
          } else {
            cur->items[c_write++] = cur->items[i];
          }
        }
        cur->count = c_write;
        OverflowChunk* next = cur->next;
        if (c_write == 0U) {
          if (prev != nullptr)
            prev->next = next;
          else
            overflow_head_ = next;
          arena::free_obj(cur);
        } else {
          prev = cur;
          overflow_tail_ = cur;
        }
        cur = next;
      }

      if (batch_count == 0U) break;
      bool deferred_peer_busy = false;
      if (allow_mt_quiesce && (backend_quiesces_all || batch_has_static_stub(batch, batch_count))) {
        if (!verify_peer_guards_locked(batch, batch_count)) {
          deferred_peer_busy = true;
          size_t safe_count = 0U;
          if (batch_count == 1U) {
            enqueue_locked(batch[0]);
          } else {
            for (size_t i = 0U; i != batch_count; ++i) {
              if ((!backend_quiesces_all && !batch_has_static_stub(&batch[i], 1U)) ||
                  verify_peer_guards_locked(&batch[i], 1U)) {
                batch[safe_count++] = batch[i];
              } else {
                enqueue_locked(batch[i]);
              }
            }
          }
          batch_count = safe_count;
          if (batch_count == 0U) break;
        }
      }
      for (size_t i = 0U; i != batch_count; ++i) {
        if (item_is_ready_and_clear(batch[i], now, force, caller_fp)) {
          release_verified_item(batch[i]);
        } else {
          enqueue_locked(batch[i]);
        }
      }
      if (deferred_peer_busy) break;
    }
  }

 public:
  void sanitize_after_fork_child() noexcept {
    mutex_.reset_after_fork();
    draining_in_progress_ = 0U;
    auto clear_item = [](RetiredProxyItem& it) noexcept {
      reset_proxy_fork_counts(it.proxy);
      if (it.instrument != nullptr)
        it.instrument->active_calls.store(0U, std::memory_order_relaxed);
      reset_chain_pin_fork_counts(it.extra_pin);
    };
    for (size_t i = 0U; i != count_; ++i) clear_item(items_[i]);
    for (OverflowChunk* oc = overflow_head_; oc != nullptr; oc = oc->next) {
      for (size_t i = 0U; i != oc->count; ++i) clear_item(oc->items[i]);
    }
  }

 private:
  arena::InternalMutex mutex_{};
  RetiredProxyItem items_[kInlineMax]{};
  size_t count_ = 0U;
  uint32_t draining_in_progress_ = 0U;
  OverflowChunk* overflow_head_ = nullptr;
  OverflowChunk* overflow_tail_ = nullptr;
};

static_assert(std::is_trivially_destructible_v<ProxyReclaimQueue>,
              "ProxyReclaimQueue must remain trivially destructible");

[[nodiscard]] ProxyReclaimQueue& proxy_reclaim_queue() noexcept {
  static ProxyReclaimQueue queue;
  return queue;
}

void proxy_reclaim_retire(const RetiredProxyItem& item) noexcept {
  proxy_reclaim_queue().retire(item);
}
void proxy_reclaim_drain(bool force) noexcept { proxy_reclaim_queue().drain(force); }
bool proxy_reclaim_idle() noexcept { return proxy_reclaim_queue().idle(); }
bool proxy_reclaim_has_active_calls_in_range(uint64_t instance_token, uintptr_t start,
                                             uintptr_t end) noexcept {
  return proxy_reclaim_queue().has_active_calls_in_range(instance_token, start, end);
}

void prune_peer_unwound_frames_via_quiesce() noexcept {
  // Pausing a native thread does not retire native CALL metadata or callbacks
  // suspended on another stack. Their exact return paths release those pins.
  if constexpr (YUKIIHOOK_ARCH_X64 || YUKIIHOOK_ARCH_X86) return;
  if (is_thread_batch_quiesced() || arena::is_locked_by_current_thread() ||
      current_thread_on_altstack()) {
    return;
  }
  const pid_t self_tid = raw_sys::sys_gettid();
  if (self_tid <= 0 || g_initializing_tids.contains(self_tid) ||
      g_thread_table.mutex_owner_tid.load(std::memory_order_relaxed) == self_tid) {
    return;
  }

  void* deferred_bytes = nullptr;
#if YUKIIHOOK_ENABLE_LISTENER || YUKIIHOOK_ENABLE_INSTRUMENT
  ActiveDispatchOverflowChunk* deferred_disp = nullptr;
#endif
#if YUKIIHOOK_ENABLE_LISTENER
  ActiveInvocationOverflowNode* deferred_inv = nullptr;
#endif
  auto defer_bytes = [&](void* raw) noexcept {
    if (raw == nullptr) return;
    *reinterpret_cast<void**>(raw) = deferred_bytes;
    deferred_bytes = raw;
  };

  // Pre-warm current thread's sig_guard probe slot before pausing peer threads so stack reads
  // inside QuiesceGuard never contend on zero_tls locks or arena allocation.
  (void)sig_guard::guarded_run([]() noexcept {});

  {
    QuiesceGuard quiesce;
    if (!quiesce.acquire(0U, 0U)) return;

    auto find_peer_slot_paused = [&](pid_t peer_tid) noexcept -> EngineThreadSlot* {
      for (size_t i = 0U; i != EngineThreadTable::kInlineCap; ++i) {
        if (g_thread_table.inline_slots[i].load_owner_tid(std::memory_order_acquire) == peer_tid) {
          return &g_thread_table.inline_slots[i];
        }
      }
      for (EngineThreadSegment* seg = g_thread_table.overflow_head.load(std::memory_order_acquire);
           seg != nullptr; seg = seg->next.load(std::memory_order_acquire)) {
        for (size_t i = 0U; i != EngineThreadSegment::kCap; ++i) {
          if (seg->slots[i].load_owner_tid(std::memory_order_acquire) == peer_tid) {
            return &seg->slots[i];
          }
        }
      }
      return nullptr;
    };

    quiesce.for_each_paused_peer([&](pid_t peer_tid, uintptr_t peer_sp, uintptr_t peer_pc,
                                     uintptr_t peer_lr, [[maybe_unused]] const void* peer_uctx,
                                     bool peer_on_alt) noexcept {
      if (peer_on_alt || peer_sp == 0U) return;
      if (pc_in_shadow_dispatch_transition(peer_pc)) return;
      EngineThreadSlot* pslot = find_peer_slot_paused(peer_tid);
      if (pslot == nullptr) return;

#if defined(__aarch64__)
      // A paused peer (or the fork coordinator) may own a partially updated stack.
      if (pslot->shadow_mut_tid.load(std::memory_order_acquire) != 0) return;
      ScopedShadowMut mut(pslot, self_tid);
      if (!mut.acquired) return;
      yukiihook_c_register_context peer_ctx{};
      uintptr_t peer_fp = 0U;
      const yukiihook_c_register_context* peer_ctx_ptr = nullptr;
      if (peer_uctx != nullptr) {
        const auto* uc = static_cast<const ucontext_t*>(peer_uctx);
        peer_ctx.struct_size = sizeof(peer_ctx);
        peer_ctx.arch = YUKIIHOOK_C_ARCH_ARM64;
        for (size_t r = 0U; r < 29U; ++r) {
          peer_ctx.regs.arm64.x[r] = static_cast<uint64_t>(uc->uc_mcontext.regs[r]);
        }
        peer_fp = static_cast<uintptr_t>(uc->uc_mcontext.regs[29]);
        peer_ctx_ptr = &peer_ctx;
      }
#else
      (void)peer_pc;
      (void)peer_lr;
#endif

#if YUKIIHOOK_ENABLE_LISTENER || YUKIIHOOK_ENABLE_INSTRUMENT
      auto peer_cpp_frame_unwound = [&](uintptr_t frame_sp) noexcept -> bool {
        if (frame_sp == 0U || !same_stack_region(*pslot, frame_sp, peer_sp)) return false;
        if (peer_sp > frame_sp) return true;
#if defined(__aarch64__)
        if (peer_uctx != nullptr && peer_pc != 0U) {
          return !a64_shadow_frame_still_on_stack(*pslot, 0U, 0U, peer_pc, peer_sp, peer_fp,
                                                  peer_lr, true, peer_ctx_ptr, 0U, frame_sp, true,
                                                  true);
        }
#elif defined(__arm__)
        if (peer_uctx != nullptr) {
          return !a32_shadow_frame_still_on_stack(*pslot, 0U, 0U, peer_uctx, frame_sp);
        }
#endif
        return false;
      };
#endif

      auto peer_shadow_frame_unwound = [&](const auto& frame) noexcept -> bool {
        const uintptr_t entry_sp = frame.entry_sp;
#if defined(__aarch64__)
        if (const uintptr_t addr = external_gcs_stack_address(*pslot, frame); addr != 0U) {
          return !external_gcs_frame_live(*pslot, frame, addr, peer_sp, peer_pc, peer_fp, peer_lr,
                                          true, peer_ctx_ptr, true);
        }
#endif
        if (entry_sp == 0U || !same_stack_region(*pslot, entry_sp, peer_sp)) return false;
        if (peer_sp > entry_sp) {
          return !shadow_frame_is_separate_lower_coro_stack(
              *pslot, entry_sp, frame.caller_lr, frame.caller_fp, frame.caller_alt_fp,
              frame.override_lr, frame.seq, peer_sp, true);
        }
#if defined(__aarch64__)
        if (peer_uctx != nullptr && peer_pc != 0U) {
          return !a64_shadow_frame_still_on_stack(*pslot, entry_sp, frame.override_lr, peer_pc,
                                                  peer_sp, peer_fp, peer_lr, true, peer_ctx_ptr,
                                                  frame.gcs_header, 0U, true, true);
        }
#elif defined(__arm__)
        if (peer_uctx != nullptr) {
          return !a32_shadow_frame_still_on_stack(*pslot, entry_sp, frame.override_lr, peer_uctx,
                                                  0U);
        }
#endif
        return false;
      };

      raw_sys::ScopedMteTagCheckOverride mte_tco;
#if YUKIIHOOK_ENABLE_LISTENER
      listener_prune_peer_tls_fallback_invocation(peer_tid, *pslot, peer_sp);
      while (ActiveInvocationOverflowNode* ov = pslot->active_inv_stack.overflow_top) {
        if (!peer_cpp_frame_unwound(ov->frame.frame_sp)) break;
        yukiihook_c_listener* lnode = ov->frame.listener_node;
        pslot->active_inv_stack.overflow_top = ov->prev;
        ov->prev = deferred_inv;
        deferred_inv = ov;
        if (lnode != nullptr) {
          lnode->active_callbacks.fetch_sub(1U, std::memory_order_release);
        }
      }
      if (pslot->active_inv_stack.overflow_top == nullptr) {
        while (pslot->active_inv_stack.depth != 0U) {
          const uint32_t idx = pslot->active_inv_stack.depth - 1U;
          const ActiveInvocationFrame inv_top = pslot->active_inv_stack.frames[idx];
          if (!peer_cpp_frame_unwound(inv_top.frame_sp)) break;
          pslot->active_inv_stack.frames[idx] = {};
          pslot->active_inv_stack.depth = idx;
          if (inv_top.listener_node != nullptr) {
            inv_top.listener_node->active_callbacks.fetch_sub(1U, std::memory_order_release);
          }
        }
      }
#endif
#if YUKIIHOOK_ENABLE_LISTENER || YUKIIHOOK_ENABLE_INSTRUMENT
      while (ActiveDispatchOverflowChunk* top = pslot->dispatch_stack.overflow_top) {
        if (top->count == 0U) {
          pslot->dispatch_stack.overflow_top = top->prev;
          top->prev = deferred_disp;
          deferred_disp = top;
          continue;
        }
        const ActiveDispatchFrame d = top->frames[top->count - 1U];
        if (!peer_cpp_frame_unwound(d.frame_sp)) break;
        if (top->count <= 1U) {
          pslot->dispatch_stack.overflow_top = top->prev;
          top->prev = deferred_disp;
          deferred_disp = top;
        } else {
          const uint32_t next_cnt = top->count - 1U;
          top->frames[next_cnt] = {};
          top->count = next_cnt;
        }
        if (pslot->active_dispatch_depth != 0U) --pslot->active_dispatch_depth;
        if (pslot->dispatch_stack.pushed_depth != 0U) --pslot->dispatch_stack.pushed_depth;
        release_dispatch_frame_pins(d);
        defer_bytes(d.leave_overflow_slots);
        defer_bytes(d.enter_snap_heap);
        defer_bytes(d.enter_leave_heap);
      }
      if (pslot->dispatch_stack.overflow_top == nullptr) {
        while (pslot->dispatch_stack.depth != 0U) {
          const uint32_t idx = pslot->dispatch_stack.depth - 1U;
          const ActiveDispatchFrame d = pslot->dispatch_stack.frames[idx];
          if (!peer_cpp_frame_unwound(d.frame_sp)) break;
          pslot->dispatch_stack.frames[idx] = {};
          pslot->dispatch_stack.depth = idx;
          if (pslot->active_dispatch_depth != 0U) --pslot->active_dispatch_depth;
          if (pslot->dispatch_stack.pushed_depth != 0U) --pslot->dispatch_stack.pushed_depth;
          release_dispatch_frame_pins(d);
          defer_bytes(d.leave_overflow_slots);
          defer_bytes(d.enter_snap_heap);
          defer_bytes(d.enter_leave_heap);
        }
      }
#endif
      while (pslot->proxy_stack.depth != 0U) {
        const uint32_t idx = pslot->proxy_stack.depth - 1U;
        const ProxyShadowFrame f = pslot->proxy_stack.frames[idx];
        if (!peer_shadow_frame_unwound(f)) break;
        pslot->proxy_stack.frames[idx] = {};
        pslot->proxy_stack.frames[idx].unwind_slot = -1;
        pslot->proxy_stack.depth = idx;
        pslot->hook_ctx = f.prev_ctx;
#if defined(__aarch64__)
        release_a64_unwind_slot_bit(f.unwind_slot);
        if (f.full_sve) dec_a64_full_sve_exits();
#endif
        if (f.record != nullptr) {
          if (f.record->chain_pin != nullptr) {
            f.record->chain_pin->active_calls.fetch_sub(1U, std::memory_order_release);
          }
          f.record->active_calls.fetch_sub(1U, std::memory_order_release);
        }
      }
      if (pslot->proxy_stack.depth == 0U) {
        defer_bytes(pslot->proxy_stack.detach_ext_raw());
      }
#if YUKIIHOOK_ENABLE_LISTENER
      while (pslot->listener_stack.depth != 0U) {
        const uint32_t idx = pslot->listener_stack.depth - 1U;
        ListenerShadowFrame& lref = pslot->listener_stack.frames[idx];
        if (!peer_shadow_frame_unwound(lref)) break;
        ListenerTargetHub* hub = lref.hub;
        int32_t uslot = lref.unwind_slot;
        bool full_sve = lref.full_sve;
        defer_bytes(lref.overflow_slots);
        lref.hub = nullptr;
        lref.caller_lr = 0U;
        lref.entry_sp = 0U;
        lref.override_lr = 0U;
        lref.unwind_slot = -1;
        lref.full_sve = false;
        lref.target_address = nullptr;
        lref.slot_count = 0U;
        lref.overflow_slots = nullptr;
        lref.gcs_header = 0U;
        pslot->listener_stack.depth = idx;
#if defined(__aarch64__)
        release_a64_unwind_slot_bit(uslot);
        if (full_sve) dec_a64_full_sve_exits();
#else
        (void)uslot;
        (void)full_sve;
#endif
        if (hub != nullptr) {
          if (hub->chain_pin != nullptr) {
            hub->chain_pin->active_calls.fetch_sub(1U, std::memory_order_release);
          }
          hub->active_calls.fetch_sub(1U, std::memory_order_release);
        }
      }
      if (pslot->listener_stack.depth == 0U) {
        defer_bytes(pslot->listener_stack.detach_ext_raw());
      }
#endif
    });
  }

  while (deferred_bytes != nullptr) {
    void* next = *reinterpret_cast<void**>(deferred_bytes);
    arena::free_bytes(deferred_bytes);
    deferred_bytes = next;
  }
#if YUKIIHOOK_ENABLE_LISTENER || YUKIIHOOK_ENABLE_INSTRUMENT
  while (deferred_disp != nullptr) {
    ActiveDispatchOverflowChunk* next = deferred_disp->prev;
    arena::free_obj(deferred_disp);
    deferred_disp = next;
  }
#endif
#if YUKIIHOOK_ENABLE_LISTENER
  while (deferred_inv != nullptr) {
    ActiveInvocationOverflowNode* next = deferred_inv->prev;
    arena::free_obj(deferred_inv);
    deferred_inv = next;
  }
#endif
}
#endif

}  // namespace yukiihook::detail::engine_internal

namespace yukiihook::detail {

bool engine_sanitize_after_fork_child(pid_t parent_tid, pid_t child_tid) noexcept {
  using namespace engine_internal;
  arena::sanitize_after_fork_child();
  bool need_deferred_tx = patch_backend_sanitize_after_fork_child();
  sanitize_all_pools_after_fork_child(parent_tid, child_tid);
  image_provider_detail::sanitize_after_fork_child(parent_tid);
  bounds_detail::sanitize_after_fork_child();
#if defined(__linux__) && defined(__x86_64__)
  x64_carrier::sanitize_after_fork_child();
  need_deferred_tx = sanitize_x64_inline_retired_after_fork_child() || need_deferred_tx;
#if YUKIIHOOK_ENABLE_INSTRUMENT
  engine_internal::sanitize_intel_instrument_transfers_after_fork_child();
#endif
#elif defined(__linux__) && defined(__i386__)
  x64_carrier::sanitize_after_fork_child();
  need_deferred_tx = sanitize_x86_inline_retired_after_fork_child() || need_deferred_tx;
#if YUKIIHOOK_ENABLE_INSTRUMENT
  engine_internal::sanitize_intel_instrument_transfers_after_fork_child();
#endif
#endif
#if YUKIIHOOK_ENABLE_SYMBOL_RESOLVER
  sym_cache::sanitize_after_fork_child();
#endif
#if YUKIIHOOK_ARCH_SUPPORTED
  trap_dispatch::sanitize_after_fork_child();
#endif
#if defined(__arm__)
  arm32_deflector::sanitize_after_fork_child();
#endif
  g_tx_mutex.reset_after_fork();
  g_tx_mutex_owner_tid.store(0, std::memory_order_release);
  g_thread_table.overflow_mutex.reset_after_fork();
  g_thread_table.active_walkers.store(0U, std::memory_order_release);
  g_thread_table.mutex_owner_tid.store(0, std::memory_order_release);
  g_initializing_tids.reset_after_fork();
#if YUKIIHOOK_ENABLE_PTHREAD_TSD
  if (g_fast_slot_tls_key_state.load(std::memory_order_relaxed) == 1U) {
    // Another parent thread may have held libc's internal pthread_key_create lock at fork time.
    g_fast_slot_tls_key_state.store(3U, std::memory_order_release);
  }
#endif
  for (size_t i = 0U; i != 64U; ++i) {
    g_tls_probe_active_tps[i].store(0U, std::memory_order_relaxed);
  }
  clear_all_fast_slot_caches();

  core_hook_sanitize_after_fork_child();
  chain_manager_sanitize_after_fork_child();
  slot_manager_sanitize_after_fork_child();
  backtrace_sanitize_after_fork_child();
#if YUKIIHOOK_ARCH_SUPPORTED
  listener_manager_sanitize_after_fork_child();
  listener_sanitize_tls_fallback_after_fork_child(parent_tid);
  proxy_reclaim_queue().sanitize_after_fork_child();
#endif
#if YUKIIHOOK_ARCH_SUPPORTED
  g_errno_probe_active_count.store(0U, std::memory_order_relaxed);
  for (size_t i = 0U; i != kErrnoProbeCap; ++i) {
    g_errno_probe_active_keys[i].store(0U, std::memory_order_relaxed);
  }
#endif
#if defined(__aarch64__) || defined(__arm__)
  dispatch_vec_and_unwind_sanitize_after_fork_child();
#endif

  const pid_t child_pid = raw_sys::sys_getpid();
  const uint32_t child_pid_u32 = child_pid > 0 ? static_cast<uint32_t>(child_pid) : 1U;
  const uintptr_t child_tp = zero_tls::hw_thread_tp();
  const uint64_t child_start = query_tid_starttime(child_pid, child_tid);
#if defined(__linux__) && defined(__x86_64__)
  uint64_t retained_x64_calls[(arch::x64::kCallCount + 63U) / 64U]{};
  uintptr_t poisoned_x64_owners[32]{};
  size_t poisoned_x64_count = 0U;
  bool poisoned_x64_overflow = false;
#elif defined(__linux__) && defined(__i386__)
  uint64_t retained_x86_returns[(arch::x86::kTotalReturnCount + 63U) / 64U]{};
  const EngineThreadSlot* poisoned_x86_slots[32]{};
  size_t poisoned_x86_count = 0U;
  bool poisoned_x86_overflow = false;
#endif
#if YUKIIHOOK_ARCH_SUPPORTED
  auto restore_shadow_call = [&](const auto& frame, auto* owner) {
    if (owner != nullptr) {
      owner->active_calls.fetch_add(1U, std::memory_order_relaxed);
      if (owner->chain_pin != nullptr)
        owner->chain_pin->active_calls.fetch_add(1U, std::memory_order_relaxed);
#if defined(__x86_64__) || defined(__i386__)
      if (frame.fork_uncertain) {
        owner->fork_uncertain_calls.fetch_add(1U, std::memory_order_relaxed);
        if (owner->chain_pin != nullptr)
          owner->chain_pin->fork_uncertain_calls.fetch_add(1U, std::memory_order_relaxed);
      }
#endif
    }
#if defined(__aarch64__)
    mark_a64_unwind_slot_bit(frame.unwind_slot);
    if (frame.full_sve) inc_a64_full_sve_exits();
#elif defined(__linux__) && defined(__x86_64__)
    if (frame.call_identity.token.index < arch::x64::kCallCount &&
        frame.call_identity.token.generation != 0U) {
      const uint32_t idx = frame.call_identity.token.index;
      retained_x64_calls[idx / 64U] |= (uint64_t{1} << (idx % 64U));
    }
#elif defined(__linux__) && defined(__i386__)
    if (frame.unwind_slot >= 0 &&
        static_cast<uint32_t>(frame.unwind_slot) < arch::x86::kTotalReturnCount) {
      const auto idx = static_cast<uint32_t>(frame.unwind_slot);
      retained_x86_returns[idx / 64U] |= (uint64_t{1} << (idx % 64U));
    }
#else
    (void)frame;
#endif
  };
#endif
  bool kept_child_slot = false;
  auto process_slot = [&](EngineThreadSlot& slot) noexcept {
    const uint64_t st = slot.owner_state.load(std::memory_order_relaxed);
    const pid_t tid = EngineThreadSlot::owner_state_tid(st);
    const uint32_t gen = EngineThreadSlot::owner_state_gen(st);
    const pid_t mutator = slot.shadow_mut_tid.exchange(0, std::memory_order_acq_rel);
    if (tid == 0) return;
    const bool is_surviving_child = !kept_child_slot && tid != kReclaimingTid &&
                                    (parent_tid > 0 ? (tid == parent_tid) : (tid == child_tid));
#if defined(__aarch64__) || defined(__x86_64__) || defined(__i386__)
    // A rejected or unprepared fork can interrupt a frame copy on a vanished peer.
    // A foreign peer's read-only shadow lock on the surviving child's own slot
    // (mutator != tid) never mutates the surviving thread's frames and must not poison it.
    if (tid == kReclaimingTid || (mutator > 0 && (!is_surviving_child || mutator == tid))) {
      slot.owner_state.store(EngineThreadSlot::pack_owner_state(gen + 1U, kReclaimingTid),
                             std::memory_order_release);
#if defined(__linux__) && defined(__x86_64__)
      if (poisoned_x64_count < 32U)
        poisoned_x64_owners[poisoned_x64_count++] = reinterpret_cast<uintptr_t>(&slot);
      else
        poisoned_x64_overflow = true;
#elif defined(__linux__) && defined(__i386__)
      if (poisoned_x86_count < 32U)
        poisoned_x86_slots[poisoned_x86_count++] = &slot;
      else
        poisoned_x86_overflow = true;
#endif
      return;
    }
#else
    (void)mutator;
#endif
    slot.committing_tx_head = nullptr;
    slot.errno_access_depth.store(0U, std::memory_order_relaxed);
    if (is_surviving_child) {
      kept_child_slot = true;
      slot.owner_pid.store(child_pid_u32, std::memory_order_relaxed);
      slot.owner_tp.store(child_tp, std::memory_order_relaxed);
      slot.owner_state.store(EngineThreadSlot::pack_owner_state(gen + 1U, child_tid),
                             std::memory_order_release);
      slot.owner_starttime.store(child_start, std::memory_order_release);
      uint64_t cookie = slot.owner_cookie.load(std::memory_order_relaxed);
      if (cookie == 0ULL) {
        cookie = g_next_slot_cookie.fetch_add(1ULL, std::memory_order_relaxed) + 1ULL;
        slot.owner_cookie.store(cookie, std::memory_order_release);
      }
      publish_fast_slot_cache(child_tp, child_pid_u32, child_tid, cookie, child_start, &slot,
                              /*allow_pthread_tls=*/false);
#if YUKIIHOOK_ENABLE_LISTENER && YUKIIHOOK_ARCH_SUPPORTED
      for (const ActiveInvocationOverflowNode* ov = slot.active_inv_stack.overflow_top;
           ov != nullptr; ov = ov->prev) {
        if (ov->frame.listener_node != nullptr) {
          ov->frame.listener_node->active_callbacks.fetch_add(1U, std::memory_order_relaxed);
        }
      }
      for (uint32_t k = 0U; k < slot.active_inv_stack.depth && k < ActiveInvocationStack::kCap;
           ++k) {
        if (slot.active_inv_stack.frames[k].listener_node != nullptr) {
          slot.active_inv_stack.frames[k].listener_node->active_callbacks.fetch_add(
              1U, std::memory_order_relaxed);
        }
      }
#endif
      auto rebind_tx_tid = [&](TxBatchList::Chunk* head) noexcept {
        for (TxBatchList::Chunk* c = head; c != nullptr; c = c->next) {
          for (size_t i = 0U; i != c->count; ++i) {
            if (c->items[i].hook != nullptr &&
                c->items[i].hook->tx_owner_tid.load(std::memory_order_relaxed) == parent_tid) {
              c->items[i].hook->tx_owner_tid.store(child_tid, std::memory_order_release);
            }
          }
        }
      };
      rebind_tx_tid(slot.tx.head);
      for (uint32_t s = 0U; s < slot.suspended_tx_count && s < EngineThreadSlot::kMaxSuspendedTx;
           ++s) {
        rebind_tx_tid(slot.suspended_tx[s].head);
      }
      for (SuspendedTxOverflowNode* ov = slot.suspended_tx_overflow; ov != nullptr; ov = ov->next) {
        rebind_tx_tid(ov->tx.head);
      }
#if defined(__aarch64__)
      if (slot.deferred_a64_unwind_slot_plus1 != 0U) {
        mark_a64_unwind_slot_bit(static_cast<int32_t>(slot.deferred_a64_unwind_slot_plus1 - 1U));
      }
#endif
#if YUKIIHOOK_ARCH_SUPPORTED
      for (uint32_t k = 0U; k < slot.proxy_stack.depth && k < ProxyShadowStack::kMaxCap; ++k) {
        const ProxyShadowFrame& frame = slot.proxy_stack.frames[k];
        restore_shadow_call(frame, frame.record);
      }
#if YUKIIHOOK_ENABLE_LISTENER
      for (uint32_t k = 0U; k < slot.listener_stack.depth && k < 32U; ++k) {
        const ListenerShadowFrame& frame = slot.listener_stack.frames[k];
        restore_shadow_call(frame, frame.hub);
      }
#endif
#if YUKIIHOOK_ENABLE_LISTENER || YUKIIHOOK_ENABLE_INSTRUMENT
      for (uint32_t k = 0U; k < slot.dispatch_stack.depth && k < ActiveDispatchStack::kCap; ++k) {
        const ActiveDispatchFrame& d = slot.dispatch_stack.frames[k];
        if (d.inst_rec != nullptr) {
          d.inst_rec->active_calls.fetch_add(1U, std::memory_order_relaxed);
        }
        if (d.enter_only_hub != nullptr) {
          d.enter_only_hub->active_calls.fetch_add(1U, std::memory_order_relaxed);
          if (d.enter_only_hub->chain_pin != nullptr) {
            d.enter_only_hub->chain_pin->active_calls.fetch_add(1U, std::memory_order_relaxed);
          }
        }
      }
      for (ActiveDispatchOverflowChunk* oc = slot.dispatch_stack.overflow_top; oc != nullptr;
           oc = oc->prev) {
        for (uint32_t k = 0U; k < oc->count && k < ActiveDispatchOverflowChunk::kCap; ++k) {
          const ActiveDispatchFrame& d = oc->frames[k];
          if (d.inst_rec != nullptr) {
            d.inst_rec->active_calls.fetch_add(1U, std::memory_order_relaxed);
          }
          if (d.enter_only_hub != nullptr) {
            d.enter_only_hub->active_calls.fetch_add(1U, std::memory_order_relaxed);
            if (d.enter_only_hub->chain_pin != nullptr) {
              d.enter_only_hub->chain_pin->active_calls.fetch_add(1U, std::memory_order_relaxed);
            }
          }
        }
      }
#endif
#endif
      return;
    }

    while (SuspendedTxOverflowNode* ov = slot.suspended_tx_overflow) {
      slot.suspended_tx_overflow = ov->next;
      if (ov->tx.depth != 0U || ov->tx.head != nullptr) {
        defer_abandoned_tx_chunks_unlocked(ov->tx.head, tid > 0 ? tid : 0);
        ov->tx = {};
      }
      ov->next = g_post_fork_dead_suspended_tx_overflows;
      g_post_fork_dead_suspended_tx_overflows = ov;
      need_deferred_tx = true;
    }
    for (uint32_t s = 0U; s < slot.suspended_tx_count && s < EngineThreadSlot::kMaxSuspendedTx;
         ++s) {
      if (slot.suspended_tx[s].depth != 0U || slot.suspended_tx[s].head != nullptr) {
        defer_abandoned_tx_chunks_unlocked(slot.suspended_tx[s].head, tid > 0 ? tid : 0);
        slot.suspended_tx[s] = {};
        need_deferred_tx = true;
      }
    }
    slot.suspended_tx_count = 0U;
    if (slot.tx.depth != 0U || slot.tx.head != nullptr) {
      defer_abandoned_tx_chunks_unlocked(slot.tx.head, tid > 0 ? tid : 0);
      slot.tx = {};
      need_deferred_tx = true;
    }
    pid_t next_owner = 0;
#if defined(__aarch64__)
    // A migrated fiber can still return through a foreign slot in the child.
    // Keep its headers and pins without adopting the dead thread's other state.
    auto retain_foreign = [&](const auto& frame, auto* owner) {
      if (!EngineThreadSlot::can_hold_return_frames(tid) ||
          external_gcs_stack_address(slot, frame) == 0U)
        return false;
      restore_shadow_call(frame, owner);
      next_owner = tid > 0 ? EngineThreadSlot::detached_tid(tid) : tid;
      return true;
    };
    slot.deferred_a64_unwind_slot_plus1 = 0U;
#endif
#if YUKIIHOOK_ARCH_SUPPORTED
    // Never call arena::free_bytes() / arena::free_obj() inside atfork_child; detach dead-thread
    // overflow allocations onto deferred lists freed by engine_run_deferred_post_fork_cleanup().
    auto defer_dead_buf = [&](void* raw_buf) noexcept {
      if (raw_buf == nullptr) return;
      *reinterpret_cast<void**>(raw_buf) = g_post_fork_dead_listener_overflows;
      g_post_fork_dead_listener_overflows = raw_buf;
      need_deferred_tx = true;
    };
#if YUKIIHOOK_ENABLE_LISTENER || YUKIIHOOK_ENABLE_INSTRUMENT
    while (ActiveDispatchOverflowChunk* oc = slot.dispatch_stack.overflow_top) {
      for (uint32_t k = 0U; k < oc->count && k < ActiveDispatchOverflowChunk::kCap; ++k) {
        defer_dispatch_frame_heaps(oc->frames[k], defer_dead_buf);
      }
      slot.dispatch_stack.overflow_top = oc->prev;
      oc->prev = g_post_fork_dead_dispatch_chunks;
      g_post_fork_dead_dispatch_chunks = oc;
      need_deferred_tx = true;
    }
    for (uint32_t k = 0U; k < slot.dispatch_stack.depth && k < ActiveDispatchStack::kCap; ++k) {
      defer_dispatch_frame_heaps(slot.dispatch_stack.frames[k], defer_dead_buf);
    }
    slot.dispatch_stack.depth = 0U;
    slot.dispatch_stack.pushed_depth = 0U;
    slot.dispatch_stack.failed_push_count = 0U;
#endif
    slot.active_dispatch_depth = 0U;
#if YUKIIHOOK_ARCH_X86
    slot.x86_callee_pop_resolving = 0U;
#endif
#if YUKIIHOOK_ENABLE_LISTENER
    while (ActiveInvocationOverflowNode* ov = slot.active_inv_stack.overflow_top) {
      slot.active_inv_stack.overflow_top = ov->prev;
      ov->prev = g_post_fork_dead_inv_overflows;
      g_post_fork_dead_inv_overflows = ov;
      need_deferred_tx = true;
    }
    slot.active_inv_stack.depth = 0U;
#endif
#if defined(__x86_64__) || defined(__i386__)
    auto defer_release_proxy = [&](ProxyRecord* rec) noexcept {
      if (rec != nullptr && rec->owners.fetch_sub(1U, std::memory_order_acq_rel) == 1U) {
        rec->fork_dead_next = g_post_fork_dead_proxies;
        g_post_fork_dead_proxies = rec;
        need_deferred_tx = true;
      }
    };
#if YUKIIHOOK_ENABLE_LISTENER
    auto defer_release_hub = [&](ListenerTargetHub* hub) noexcept {
      if (hub != nullptr && hub->hub_refs.fetch_sub(1U, std::memory_order_acq_rel) == 1U) {
        hub->fork_dead_next = g_post_fork_dead_hubs;
        g_post_fork_dead_hubs = hub;
        need_deferred_tx = true;
      }
    };
#endif
    const uintptr_t peer_stack_lo = slot.pthread_stack_begin.load(std::memory_order_relaxed);
    const uintptr_t peer_stack_hi = slot.pthread_stack_end.load(std::memory_order_relaxed);
    const bool have_peer_stack = peer_stack_lo != 0U && peer_stack_hi > peer_stack_lo;
    auto is_dead_peer_os_frame = [&](uintptr_t sp) noexcept {
      return have_peer_stack && sp >= peer_stack_lo && sp < peer_stack_hi;
    };
    auto is_known_external_fiber_frame = [&](uintptr_t sp) noexcept {
      return have_peer_stack && sp != 0U && (sp < peer_stack_lo || sp >= peer_stack_hi);
    };

    // Never compact-shift Intel frames: x86_64 CallMetadata pins &frame.
    // Clear dead ordinary-pthread-stack frames in place and trim trailing holes.
    const uint32_t proxy_depth = slot.proxy_stack.depth < ProxyShadowStack::kMaxCap
                                     ? slot.proxy_stack.depth
                                     : ProxyShadowStack::kMaxCap;
    for (uint32_t k = 0U; k < proxy_depth; ++k) {
      ProxyShadowFrame& frame = slot.proxy_stack.frames[k];
      if (frame.record == nullptr) continue;
      if (is_dead_peer_os_frame(frame.entry_sp)) {
#if defined(__x86_64__)
        (void)arch::x64::abandon_call_after_quiescence(frame.call_identity);
#else
        if (frame.unwind_slot >= 0) {
          (void)release_x86_proxy_return(static_cast<uint32_t>(frame.unwind_slot), &slot,
                                         frame.entry_sp, frame.caller_lr, frame.seq);
        }
#endif
        ProxyRecord* const dead_rec = frame.record;
        raw_sys::raw_zero_bytes(&frame, sizeof(frame));
        frame.unwind_slot = -1;
        defer_release_proxy(dead_rec);
      } else if (is_known_external_fiber_frame(frame.entry_sp)) {
        restore_shadow_call(frame, frame.record);
      } else {
        frame.fork_uncertain = true;
        restore_shadow_call(frame, frame.record);
      }
    }
    uint32_t next_proxy_depth = proxy_depth;
    while (next_proxy_depth != 0U &&
           slot.proxy_stack.frames[next_proxy_depth - 1U].record == nullptr) {
      --next_proxy_depth;
    }
    slot.proxy_stack.depth = next_proxy_depth;
    if (next_proxy_depth == 0U) {
      defer_dead_buf(slot.proxy_stack.detach_ext_raw());
    }

#if YUKIIHOOK_ENABLE_LISTENER
    const uint32_t listener_depth = slot.listener_stack.depth < ListenerShadowStack::kMaxCap
                                        ? slot.listener_stack.depth
                                        : ListenerShadowStack::kMaxCap;
    for (uint32_t k = 0U; k < listener_depth; ++k) {
      ListenerShadowFrame& frame = slot.listener_stack.frames[k];
      if (frame.hub == nullptr) continue;
      if (is_dead_peer_os_frame(frame.entry_sp)) {
#if defined(__x86_64__)
        (void)arch::x64::abandon_call_after_quiescence(frame.call_identity);
#else
        if (frame.unwind_slot >= 0) {
          (void)release_x86_listener_return(static_cast<uint32_t>(frame.unwind_slot), &slot,
                                            frame.entry_sp, frame.caller_lr, frame.seq);
        }
#endif
        ListenerTargetHub* const dead_hub = frame.hub;
        defer_dead_buf(frame.overflow_slots);
        raw_sys::raw_zero_bytes(&frame, sizeof(frame));
        frame.unwind_slot = -1;
        defer_release_hub(dead_hub);
      } else if (is_known_external_fiber_frame(frame.entry_sp)) {
        restore_shadow_call(frame, frame.hub);
      } else {
        frame.fork_uncertain = true;
        restore_shadow_call(frame, frame.hub);
      }
    }
    uint32_t next_listener_depth = listener_depth;
    while (next_listener_depth != 0U &&
           slot.listener_stack.frames[next_listener_depth - 1U].hub == nullptr) {
      --next_listener_depth;
    }
    slot.listener_stack.depth = next_listener_depth;
    if (next_listener_depth == 0U) {
      defer_dead_buf(slot.listener_stack.detach_ext_raw());
    }
#endif

    const bool keep_intel_return_leases = slot.proxy_stack.depth != 0U
#if YUKIIHOOK_ENABLE_LISTENER
                                          || slot.listener_stack.depth != 0U
#endif
        ;
    if (keep_intel_return_leases) {
      const pid_t detached = tid > 0 ? EngineThreadSlot::detached_tid(tid) : tid;
      slot.owner_pid.store(child_pid_u32, std::memory_order_relaxed);
      slot.owner_tp.store(0U, std::memory_order_relaxed);
      slot.owner_starttime.store(0ULL, std::memory_order_relaxed);
      slot.tls_key_bound.store(false, std::memory_order_relaxed);
      slot.owner_state.store(EngineThreadSlot::pack_owner_state(gen + 1U, detached),
                             std::memory_order_release);
      return;
    }
#endif
#if YUKIIHOOK_ENABLE_LISTENER
#if defined(__aarch64__)
    filter_shadow_stack(
        slot.listener_stack, [&](const auto& frame) { return retain_foreign(frame, frame.hub); },
        [&](const auto& frame) { defer_dead_buf(frame.overflow_slots); }, defer_dead_buf);
#else
    for (uint32_t k = 0U; k < slot.listener_stack.depth && k < 32U; ++k) {
      if (slot.listener_stack.frames[k].overflow_slots != nullptr) {
        // Reuse first pointer-sized word of the dead listener overflow buffer as intrusive link.
        auto* raw_buf = slot.listener_stack.frames[k].overflow_slots;
        slot.listener_stack.frames[k].overflow_slots = nullptr;
        defer_dead_buf(raw_buf);
      }
    }
    slot.listener_stack.depth = 0U;
    defer_dead_buf(slot.listener_stack.detach_ext_raw());
#endif
#endif
#if defined(__aarch64__)
    filter_shadow_stack(
        slot.proxy_stack, [&](const auto& frame) { return retain_foreign(frame, frame.record); },
        [](const auto&) {}, defer_dead_buf);
#else
    slot.proxy_stack.depth = 0U;
    defer_dead_buf(slot.proxy_stack.detach_ext_raw());
#endif
#endif
    reset_slot_runtime_fields(slot);
    slot.owner_state.store(EngineThreadSlot::pack_owner_state(gen + 1U, next_owner),
                           std::memory_order_release);
  };

  for (size_t i = 0U; i != EngineThreadTable::kInlineCap; ++i) {
    process_slot(g_thread_table.inline_slots[i]);
  }
  for (EngineThreadSegment* seg = g_thread_table.overflow_head.load(std::memory_order_relaxed);
       seg != nullptr; seg = seg->next.load(std::memory_order_relaxed)) {
    for (size_t i = 0U; i != EngineThreadSegment::kCap; ++i) {
      process_slot(seg->slots[i]);
    }
  }
#if defined(__linux__) && defined(__x86_64__)
  engine_internal::sanitize_x64_unwind_after_fork_child();
  arch::x64::sanitize_calls_after_fork_child(retained_x64_calls, poisoned_x64_owners,
                                             poisoned_x64_count, poisoned_x64_overflow);
#elif defined(__linux__) && defined(__i386__)
  engine_internal::sanitize_x86_returns_after_fork_child(retained_x86_returns, poisoned_x86_slots,
                                                         poisoned_x86_count, poisoned_x86_overflow);
#endif
  return need_deferred_tx;
}

void engine_run_deferred_post_fork_cleanup() noexcept {
#if YUKIIHOOK_ARCH_SUPPORTED
  {
    void* l_list = engine_internal::g_post_fork_dead_listener_overflows;
    engine_internal::g_post_fork_dead_listener_overflows = nullptr;
    while (l_list != nullptr) {
      void* next = *reinterpret_cast<void**>(l_list);
      arena::free_bytes(l_list);
      l_list = next;
    }
    engine_internal::ProxyRecord* dead_proxies = engine_internal::g_post_fork_dead_proxies;
    engine_internal::g_post_fork_dead_proxies = nullptr;
    while (dead_proxies != nullptr) {
      engine_internal::ProxyRecord* next = dead_proxies->fork_dead_next;
      dead_proxies->fork_dead_next = nullptr;
      engine_internal::chain_pin_release(dead_proxies->chain_pin);
      arena::free_obj(dead_proxies);
      dead_proxies = next;
    }
    engine_internal::ListenerTargetHub* dead_hubs = engine_internal::g_post_fork_dead_hubs;
    engine_internal::g_post_fork_dead_hubs = nullptr;
    while (dead_hubs != nullptr) {
      engine_internal::ListenerTargetHub* next = dead_hubs->fork_dead_next;
      dead_hubs->fork_dead_next = nullptr;
      if (dead_hubs->entry_stub != nullptr) {
        engine_internal::release_dispatch_stub_after_quiescence(
            dead_hubs->entry_stub, dead_hubs->entry_stub_pooled, dead_hubs->entry_stub_gen);
      }
      engine_internal::chain_pin_release(dead_hubs->chain_pin);
      arena::free_obj(dead_hubs);
      dead_hubs = next;
    }
#if YUKIIHOOK_ENABLE_LISTENER || YUKIIHOOK_ENABLE_INSTRUMENT
    engine_internal::ActiveDispatchOverflowChunk* d_list =
        engine_internal::g_post_fork_dead_dispatch_chunks;
    engine_internal::g_post_fork_dead_dispatch_chunks = nullptr;
    while (d_list != nullptr) {
      engine_internal::ActiveDispatchOverflowChunk* next = d_list->prev;
      arena::free_obj(d_list);
      d_list = next;
    }
#endif
  }
#endif
  {
#if YUKIIHOOK_ENABLE_LISTENER
    engine_internal::ActiveInvocationOverflowNode* inv_list =
        engine_internal::g_post_fork_dead_inv_overflows;
    engine_internal::g_post_fork_dead_inv_overflows = nullptr;
    while (inv_list != nullptr) {
      engine_internal::ActiveInvocationOverflowNode* next = inv_list->prev;
      arena::free_obj(inv_list);
      inv_list = next;
    }
#endif
    engine_internal::SuspendedTxOverflowNode* stx_list =
        engine_internal::g_post_fork_dead_suspended_tx_overflows;
    engine_internal::g_post_fork_dead_suspended_tx_overflows = nullptr;
    while (stx_list != nullptr) {
      engine_internal::SuspendedTxOverflowNode* next = stx_list->next;
      engine_internal::free_suspended_tx_overflow_node(stx_list);
      stx_list = next;
    }
  }
  patch_backend_drain_deferred_fork_cleanup();
  engine_internal::drain_abandoned_tx_rollbacks();
  (void)finalize_all_foreign_tx_pool_pages(raw_sys::sys_gettid());
#if defined(__linux__) && defined(__x86_64__)
  engine_internal::drain_x64_inline_retired(false);
#elif defined(__linux__) && defined(__i386__)
  engine_internal::drain_x86_inline_retired(false);
#endif
}

void engine_notify_parent_forked() noexcept { notify_all_pools_parent_forked(); }

bool engine_try_lock_for_fork_prepare_until(uint64_t deadline_ns) noexcept {
  return engine_internal::engine_try_lock_for_fork_prepare_until(deadline_ns);
}

void engine_unlock_after_fork_parent() noexcept {
  engine_internal::engine_unlock_after_fork_parent();
}

}  // namespace yukiihook::detail

#if defined(__aarch64__) || defined(__arm__)
namespace yukiihook::detail {
using namespace engine_internal;
extern "C" {

__attribute__((visibility("hidden"), used, noinline)) uintptr_t yukiihook_resolve_thunk_caller_lr(
    uintptr_t target_addr, uintptr_t live_lr, uintptr_t current_sp) noexcept {
  EngineThreadSlot* tslot = find_current_thread_slot();
  if (tslot == nullptr) return live_lr;
  const uintptr_t clean_target = strip_pac_insn_ptr(target_addr) & ~uintptr_t{1};
  const bool have_bypassed = tslot->bypassed_thunk_target == clean_target &&
                             tslot->bypassed_thunk_sp >= current_sp &&
                             same_stack_region(*tslot, tslot->bypassed_thunk_sp, current_sp);
  for (uint32_t i = tslot->proxy_stack.depth; i != 0U; --i) {
    const ProxyShadowFrame& pf = tslot->proxy_stack.frames[i - 1U];
    if (pf.record == nullptr || !pf.record->is_entry_hook) continue;
    if ((pf.record->target_address & ~uintptr_t{1}) != clean_target) continue;
    if (pf.entry_sp < current_sp || !same_stack_region(*tslot, pf.entry_sp, current_sp)) continue;
    if (have_bypassed && tslot->bypassed_thunk_sp <= pf.entry_sp) {
      const uintptr_t lr = tslot->bypassed_thunk_lr;
      tslot->bypassed_thunk_target = 0U;
      return strip_pac_insn_ptr(lr);
    }
    return strip_pac_insn_ptr(unwrap_genuine_caller_lr(*tslot, pf.entry_sp, pf.caller_lr, pf.seq));
  }
  if (have_bypassed) {
    const uintptr_t lr = tslot->bypassed_thunk_lr;
    tslot->bypassed_thunk_target = 0U;
    return strip_pac_insn_ptr(lr);
  }
  return live_lr;
}

}  // extern "C"
}  // namespace yukiihook::detail
#endif

#pragma GCC visibility pop
