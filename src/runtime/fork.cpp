// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Rouyashiki <https://rouyashiki.org>

#include <pthread.h>

#include <atomic>
#include <cerrno>
#include <climits>
#include <cstdint>

#include "internal/config.hpp"
#include "internal/fork_guard.hpp"
#include "internal/pool.hpp"
#include "internal/quiesce.hpp"
#include "internal/raw_sys.hpp"
#include "internal/recorder.hpp"
#include "internal/sig_guard.hpp"
#include "internal/zero_tls.hpp"

namespace yukiihook::detail {

#if defined(__aarch64__) || defined(__arm__)
namespace engine_internal {
[[nodiscard]] int read_errno_no_recurse() noexcept;
void write_errno_no_recurse(int err_val) noexcept;
}  // namespace engine_internal
#endif

namespace {

[[nodiscard]] inline int fork_read_errno() noexcept {
#if defined(__aarch64__) || defined(__arm__)
  return engine_internal::read_errno_no_recurse();
#else
  return errno;
#endif
}

inline void fork_write_errno(int err_val) noexcept {
#if defined(__aarch64__) || defined(__arm__)
  engine_internal::write_errno_no_recurse(err_val);
#else
  errno = err_val;
#endif
}

static_assert(std::atomic<uint32_t>::is_always_lock_free, "fork counters must be lock-free");
static_assert(sizeof(std::atomic<uint32_t>) == sizeof(uint32_t),
              "atomic uint32_t must match futex word width");

std::atomic<uint32_t> g_owner_pid{0U};
std::atomic<uint32_t> g_mode{YUKIIHOOK_C_FORK_NONE};
std::atomic<uint32_t> g_phase{YUKIIHOOK_C_FORK_READY};
std::atomic<uint32_t> g_reason{YUKIIHOOK_C_FORK_REASON_NONE};
std::atomic<uint32_t> g_generation{0U};
std::atomic<uint32_t> g_active_ops{0U};
std::atomic<bool> g_manual{false};
std::atomic<bool> g_configuring{false};
// 0 = idle/done, 1 = pending post-fork cleanup, 2 = cleanup in progress.
std::atomic<uint32_t> g_child_cleanup_state{0U};
std::atomic<pid_t> g_child_cleanup_owner_tid{0};
std::atomic<bool> g_prepare_locks_held{false};
std::atomic<uint32_t> g_timeout_ms{5000U};
std::atomic<pid_t> g_forking_parent_tid{0};
std::atomic<uint32_t> g_fork_nest_depth{0U};

std::atomic_flag g_list_lock = ATOMIC_FLAG_INIT;
std::atomic_flag g_control_lock = ATOMIC_FLAG_INIT;
std::atomic_flag g_fork_cycle_lock = ATOMIC_FLAG_INIT;

yukiihook_c_fork_config g_config{};
uint64_t g_subscription = 0U;
#if YUKIIHOOK_ENABLE_RAW_ATFORK
bool g_native_registered = false;
#endif
std::atomic<bool> g_any_native_atfork_installed{false};
std::atomic<uint32_t> g_cycle_backend{0U};
std::atomic<bool> g_rejected_before_cycle{false};
std::atomic<uint32_t> g_prev_reason_before_cycle{YUKIIHOOK_C_FORK_REASON_NONE};
std::atomic<uint32_t> g_cycle_reason{YUKIIHOOK_C_FORK_REASON_NONE};

struct ForkTlsDepth {
  uint32_t total_depth = 0U;
  uint32_t blocking_depth = 0U;
  std::atomic<uint32_t> op_active{0U};
  std::atomic<uintptr_t> entry_sp{0U};

  ForkTlsDepth() noexcept = default;
  ForkTlsDepth(const ForkTlsDepth& other) noexcept
      : total_depth(other.total_depth),
        blocking_depth(other.blocking_depth),
        op_active(other.op_active.load(std::memory_order_relaxed)),
        entry_sp(other.entry_sp.load(std::memory_order_relaxed)) {}
  ForkTlsDepth& operator=(const ForkTlsDepth& other) noexcept {
    total_depth = other.total_depth;
    blocking_depth = other.blocking_depth;
    op_active.store(other.op_active.load(std::memory_order_relaxed), std::memory_order_relaxed);
    entry_sp.store(other.entry_sp.load(std::memory_order_relaxed), std::memory_order_relaxed);
    return *this;
  }
};

// Fallback table for threads whose zero_tls slot could not be allocated (never points to stack).
struct FallbackActiveOp {
  std::atomic<pid_t> tid{0};
  std::atomic<uintptr_t> tp{0U};
  std::atomic<uintptr_t> entry_sp{0U};
};
inline constexpr size_t kFallbackOpCap = 32U;
FallbackActiveOp g_fallback_ops[kFallbackOpCap]{};

void wake_active_ops() noexcept {
  raw_sys::sys_futex_wake_private(reinterpret_cast<uint32_t*>(&g_active_ops), INT_MAX);
}

inline void dec_active_ops_locked() noexcept {
  uint32_t cur = g_active_ops.load(std::memory_order_acquire);
  while (cur != 0U && !g_active_ops.compare_exchange_weak(cur, cur - 1U, std::memory_order_acq_rel,
                                                          std::memory_order_acquire)) {
  }
}

inline void cleanup_fork_tls_slot(ForkTlsDepth& tls) noexcept {
  if (tls.op_active.exchange(0U, std::memory_order_acq_rel) != 0U) {
    dec_active_ops_locked();
    if (g_active_ops.load(std::memory_order_acquire) == 0U) {
      wake_active_ops();
    }
  }
  tls.entry_sp.store(0U, std::memory_order_relaxed);
  tls.total_depth = 0U;
  tls.blocking_depth = 0U;
}

zero_tls::ThreadTable<ForkTlsDepth, 64U, cleanup_fork_tls_slot>& fork_tls_table() noexcept {
  static zero_tls::ThreadTable<ForkTlsDepth, 64U, cleanup_fork_tls_slot> table;
  return table;
}

[[nodiscard]] uint32_t current_pid() noexcept {
  const pid_t p = raw_sys::sys_getpid();
  return p > 0 ? static_cast<uint32_t>(p) : 1U;
}

[[nodiscard]] pid_t current_tid() noexcept {
  const pid_t t = raw_sys::sys_gettid();
  return t > 0 ? t : 1;
}

[[nodiscard]] uint64_t now_ns() noexcept { return raw_sys::sys_clock_monotonic_ns(); }

struct ListLock {
  bool held = false;

  explicit ListLock(uint64_t deadline = 0U, bool nonblocking = false) noexcept {
    uint64_t nb_deadline = deadline;
    while (g_list_lock.test_and_set(std::memory_order_acquire)) {
      if (nonblocking) {
        if (g_manual.load(std::memory_order_acquire) ||
            g_phase.load(std::memory_order_acquire) == YUKIIHOOK_C_FORK_DRAINING ||
            g_configuring.load(std::memory_order_acquire)) {
          return;
        }
        if (nb_deadline == 0U) {
          const uint64_t start = now_ns();
          if (start == 0U) return;
          nb_deadline = start + 20000000ULL;
        }
      }
      if (nb_deadline != 0U) {
        const uint64_t now = now_ns();
        if (now == 0U || now >= nb_deadline) return;
      }
      raw_sys::sys_sched_yield();
    }
    held = true;
  }

  ~ListLock() {
    if (held) g_list_lock.clear(std::memory_order_release);
  }
};

struct ControlLock {
  bool held = !g_control_lock.test_and_set(std::memory_order_acquire);
  ~ControlLock() {
    if (held) g_control_lock.clear(std::memory_order_release);
  }
};

inline void prune_dead_active_ops_locked() noexcept {
  const uint32_t pid = current_pid();
  fork_tls_table().reclaim_dead_slots([](ForkTlsDepth& tls) noexcept {
    if (tls.op_active.exchange(0U, std::memory_order_acq_rel) != 0U) {
      dec_active_ops_locked();
    }
    tls.entry_sp.store(0U, std::memory_order_relaxed);
    tls.total_depth = 0U;
    tls.blocking_depth = 0U;
  });
  for (size_t i = 0U; i != kFallbackOpCap; ++i) {
    const pid_t t = g_fallback_ops[i].tid.load(std::memory_order_acquire);
    if (t > 0 && zero_tls::tid_is_dead_in_process(pid, t)) {
      g_fallback_ops[i].entry_sp.store(0U, std::memory_order_relaxed);
      g_fallback_ops[i].tp.store(0U, std::memory_order_relaxed);
      g_fallback_ops[i].tid.store(0, std::memory_order_release);
      dec_active_ops_locked();
    }
  }
}

[[nodiscard]] bool is_unwound_op_sp(uintptr_t saved_sp, uintptr_t cur_sp) noexcept {
  if (saved_sp == 0U || cur_sp == 0U || cur_sp <= saved_sp) return false;
  // Same-thread stack unwind (C++ exception / longjmp out of -fno-exceptions frame):
  // stacks grow downward on ARM64/ARM32/x86_64; guard against cross-altstack comparisons.
  return (cur_sp - saved_sp) < (16U << 20U);
}

inline void prune_self_unwound_op_locked(pid_t self_tid, uintptr_t cur_sp,
                                         ForkTlsDepth* tls) noexcept {
  if (tls != nullptr && tls->op_active.load(std::memory_order_acquire) != 0U) {
    const uintptr_t saved_sp = tls->entry_sp.load(std::memory_order_acquire);
    if (is_unwound_op_sp(saved_sp, cur_sp)) {
      if (tls->op_active.exchange(0U, std::memory_order_acq_rel) != 0U) {
        dec_active_ops_locked();
      }
      tls->entry_sp.store(0U, std::memory_order_relaxed);
      tls->total_depth = 0U;
      tls->blocking_depth = 0U;
    }
  }
  const uintptr_t self_tp = zero_tls::hw_thread_tp();
  for (size_t i = 0U; i != kFallbackOpCap; ++i) {
    if (g_fallback_ops[i].tid.load(std::memory_order_acquire) == self_tid) {
      const uintptr_t saved_tp = g_fallback_ops[i].tp.load(std::memory_order_acquire);
      const uintptr_t saved_sp = g_fallback_ops[i].entry_sp.load(std::memory_order_acquire);
      const bool tp_mismatch = (self_tp != 0U && saved_tp != 0U && saved_tp != self_tp);
      if (tp_mismatch || is_unwound_op_sp(saved_sp, cur_sp)) {
        g_fallback_ops[i].entry_sp.store(0U, std::memory_order_relaxed);
        g_fallback_ops[i].tp.store(0U, std::memory_order_relaxed);
        g_fallback_ops[i].tid.store(0, std::memory_order_release);
        dec_active_ops_locked();
      }
    }
  }
}

struct ConfigurationWindow {
  bool held = false;
  ConfigurationWindow() noexcept {
    ListLock lock;
    prune_dead_active_ops_locked();
    const uintptr_t cur_sp = reinterpret_cast<uintptr_t>(__builtin_frame_address(0));
    prune_self_unwound_op_locked(current_tid(), cur_sp, fork_tls_table().find_current());
    if (g_active_ops.load(std::memory_order_acquire) != 0U ||
        g_phase.load(std::memory_order_acquire) == YUKIIHOOK_C_FORK_DRAINING) {
      return;
    }
    g_configuring.store(true, std::memory_order_release);
    held = true;
  }
  ~ConfigurationWindow() {
    if (held) g_configuring.store(false, std::memory_order_release);
  }
};

[[nodiscard]] bool admitted_locked(pid_t tid, uintptr_t cur_sp = 0U) noexcept {
  const pid_t self_tid = current_tid();
  const uintptr_t self_tp = (tid == self_tid) ? zero_tls::hw_thread_tp() : 0U;
  bool found = false;
  fork_tls_table().for_each_live_slot_with_tp(
      [&](pid_t slot_tid, uintptr_t slot_tp, ForkTlsDepth& tls) noexcept {
        if (slot_tid == tid && tls.op_active.load(std::memory_order_acquire) != 0U) {
          const uintptr_t saved_sp = tls.entry_sp.load(std::memory_order_acquire);
          const bool tp_mismatch = (self_tp != 0U && slot_tp != 0U && slot_tp != self_tp);
          if (tp_mismatch || (cur_sp != 0U && is_unwound_op_sp(saved_sp, cur_sp))) {
            if (tls.op_active.exchange(0U, std::memory_order_acq_rel) != 0U) {
              dec_active_ops_locked();
            }
            tls.entry_sp.store(0U, std::memory_order_relaxed);
            tls.total_depth = 0U;
            tls.blocking_depth = 0U;
          } else {
            found = true;
          }
        }
      });
  if (found) return true;
  for (size_t i = 0U; i != kFallbackOpCap; ++i) {
    if (g_fallback_ops[i].tid.load(std::memory_order_acquire) == tid) {
      const uintptr_t saved_tp = g_fallback_ops[i].tp.load(std::memory_order_acquire);
      const uintptr_t saved_sp = g_fallback_ops[i].entry_sp.load(std::memory_order_acquire);
      const bool tp_mismatch = (self_tp != 0U && saved_tp != 0U && saved_tp != self_tp);
      if (tp_mismatch || (cur_sp != 0U && is_unwound_op_sp(saved_sp, cur_sp))) {
        g_fallback_ops[i].entry_sp.store(0U, std::memory_order_relaxed);
        g_fallback_ops[i].tp.store(0U, std::memory_order_relaxed);
        g_fallback_ops[i].tid.store(0, std::memory_order_release);
        dec_active_ops_locked();
      } else {
        return true;
      }
    }
  }
  return false;
}

[[nodiscard]] int32_t process_check_pid_and_phase() noexcept {
  const uint32_t pid = current_pid();
  if (g_owner_pid.load(std::memory_order_acquire) == 0U) {
    uint32_t empty = 0U;
    (void)g_owner_pid.compare_exchange_strong(empty, pid, std::memory_order_acq_rel,
                                              std::memory_order_acquire);
  }
  const uint32_t owner = g_owner_pid.load(std::memory_order_acquire);
  if (owner != pid) {
    g_reason.store(YUKIIHOOK_C_FORK_REASON_PROTOCOL, std::memory_order_release);
    g_phase.store(YUKIIHOOK_C_FORK_REJECTED, std::memory_order_release);
    return YUKIIHOOK_C_FORK_CHILD_UNAVAILABLE;
  }
  if (g_phase.load(std::memory_order_acquire) == YUKIIHOOK_C_FORK_REJECTED) {
    return YUKIIHOOK_C_FORK_CHILD_UNAVAILABLE;
  }
  return YUKIIHOOK_C_SUCCESS;
}

[[nodiscard]] int32_t process_check() noexcept {
  const int32_t rc = process_check_pid_and_phase();
  if (rc != YUKIIHOOK_C_SUCCESS) return rc;
  if (g_manual.load(std::memory_order_acquire)) {
    return YUKIIHOOK_C_FORK_IN_PROGRESS;
  }
  return YUKIIHOOK_C_SUCCESS;
}

[[nodiscard]] bool drain_active_ops_until(uint64_t deadline) noexcept {
  for (unsigned iter = 0U;; ++iter) {
    if ((iter & 3U) == 0U && g_active_ops.load(std::memory_order_acquire) != 0U) {
      ListLock lock(deadline);
      if (lock.held) prune_dead_active_ops_locked();
    }
    const uint32_t count = g_active_ops.load(std::memory_order_acquire);
    if (count == 0U) return true;
    const uint64_t now = now_ns();
    if (now == 0U || now >= deadline) return false;
    const uint64_t remaining = deadline - now;
    const uint64_t wait_ns = remaining > 50000000ULL ? 50000000ULL : remaining;
    raw_sys::sys_futex_wait_private_timeout(reinterpret_cast<uint32_t*>(&g_active_ops), count,
                                            wait_ns);
  }
}

void sanitize_all_after_fork_child(pid_t parent_tid, pid_t child_tid,
                                   bool allow_deferred_cleanup = true) noexcept {
  const bool had_pending_cleanup = (g_child_cleanup_state.load(std::memory_order_relaxed) != 0U);
  sig_guard::sanitize_after_fork_child(parent_tid, child_tid);
  sanitize_quiesce_after_fork_child();
#if YUKIIHOOK_ENABLE_RECORDER
  recorder::sanitize_after_fork_child();
#endif
  bool need_deferred_tx =
      engine_sanitize_after_fork_child(parent_tid, child_tid) || had_pending_cleanup;
#if YUKIIHOOK_ENABLE_SYMBOL_HOOK
  if (symbol_hook_sanitize_after_fork_child(parent_tid, child_tid)) {
    need_deferred_tx = true;
  }
#endif
  g_child_cleanup_state.store((allow_deferred_cleanup && need_deferred_tx) ? 1U : 0U,
                              std::memory_order_release);
}

void atfork_prepare(void* backend) noexcept {
  const int saved_errno = fork_read_errno();
  const uint32_t requested = static_cast<uint32_t>(reinterpret_cast<uintptr_t>(backend));
  if (g_mode.load(std::memory_order_acquire) != requested) {
    fork_write_errno(saved_errno);
    return;
  }
  const pid_t self_tid = current_tid();
  // Prevent same-thread nested fork() from deadlocking on g_fork_cycle_lock or prematurely
  // unlocking the outer fork cycle in atfork_parent().
  if (g_forking_parent_tid.load(std::memory_order_acquire) == self_tid) {
    g_fork_nest_depth.fetch_add(1U, std::memory_order_acq_rel);
    fork_write_errno(saved_errno);
    return;
  }
  while (g_fork_cycle_lock.test_and_set(std::memory_order_acquire)) {
    raw_sys::sys_sched_yield();
  }
  if (g_mode.load(std::memory_order_acquire) != requested) {
    g_fork_cycle_lock.clear(std::memory_order_release);
    fork_write_errno(saved_errno);
    return;
  }
  const uint64_t start = now_ns();
  const uint64_t deadline =
      start + (static_cast<uint64_t>(g_timeout_ms.load(std::memory_order_acquire)) * 1000000ULL);
  const uint32_t previous = g_phase.exchange(YUKIIHOOK_C_FORK_DRAINING, std::memory_order_acq_rel);
  g_forking_parent_tid.store(self_tid, std::memory_order_release);
  g_cycle_backend.store(requested, std::memory_order_release);
  uint32_t cycle_reason = YUKIIHOOK_C_FORK_REASON_NONE;
  const bool rejected_before = (previous == YUKIIHOOK_C_FORK_REJECTED);
  g_rejected_before_cycle.store(rejected_before, std::memory_order_release);
  g_prev_reason_before_cycle.store(g_reason.load(std::memory_order_acquire),
                                   std::memory_order_release);
  const uintptr_t self_sp = reinterpret_cast<uintptr_t>(__builtin_frame_address(0));

  {
    ListLock lock(deadline);
    if (g_mode.load(std::memory_order_acquire) != requested) {
      g_cycle_backend.store(0U, std::memory_order_release);
      g_forking_parent_tid.store(0, std::memory_order_release);
      g_phase.store(previous, std::memory_order_release);
      g_fork_cycle_lock.clear(std::memory_order_release);
      fork_write_errno(saved_errno);
      return;
    }
    if (lock.held) {
      prune_dead_active_ops_locked();
    }
    if (g_configuring.load(std::memory_order_acquire) ||
        (lock.held && start != 0U && previous == YUKIIHOOK_C_FORK_DRAINING)) {
      cycle_reason = YUKIIHOOK_C_FORK_REASON_PROTOCOL;
    } else if (!lock.held || start == 0U) {
      cycle_reason = YUKIIHOOK_C_FORK_REASON_TIMEOUT;
    } else if (rejected_before) {
      cycle_reason = g_reason.load(std::memory_order_acquire);
    } else if (admitted_locked(self_tid, self_sp)) {
      cycle_reason = YUKIIHOOK_C_FORK_REASON_REENTRY;
    }
  }

  if (cycle_reason == YUKIIHOOK_C_FORK_REASON_NONE) {
    if (!drain_active_ops_until(deadline)) {
      cycle_reason = YUKIIHOOK_C_FORK_REASON_TIMEOUT;
    } else {
      bool rec_locked = true;
#if YUKIIHOOK_ENABLE_RECORDER
      rec_locked = recorder::try_lock_for_fork_prepare_until(deadline);
#endif
      if (!rec_locked) {
        cycle_reason = YUKIIHOOK_C_FORK_REASON_TIMEOUT;
      } else if (!engine_try_lock_for_fork_prepare_until(deadline)) {
#if YUKIIHOOK_ENABLE_RECORDER
        recorder::unlock_after_fork_parent();
#endif
        cycle_reason = YUKIIHOOK_C_FORK_REASON_TIMEOUT;
      } else {
        g_prepare_locks_held.store(true, std::memory_order_release);
      }
    }
  }
  g_cycle_reason.store(cycle_reason, std::memory_order_release);
  g_reason.store(cycle_reason, std::memory_order_release);
  fork_write_errno(saved_errno);
}

void atfork_parent(void* backend) noexcept {
  const int saved_errno = fork_read_errno();
  if (g_cycle_backend.load(std::memory_order_acquire) ==
      static_cast<uint32_t>(reinterpret_cast<uintptr_t>(backend))) {
    if (g_forking_parent_tid.load(std::memory_order_acquire) == current_tid()) {
      uint32_t nest = g_fork_nest_depth.load(std::memory_order_acquire);
      if (nest != 0U) {
        g_fork_nest_depth.store(nest - 1U, std::memory_order_release);
        fork_write_errno(saved_errno);
        return;
      }
    }
    if (g_prepare_locks_held.exchange(false, std::memory_order_acq_rel)) {
      engine_unlock_after_fork_parent();
#if YUKIIHOOK_ENABLE_RECORDER
      recorder::unlock_after_fork_parent();
#endif
    }
    engine_notify_parent_forked();
    const bool rejected_before = g_rejected_before_cycle.load(std::memory_order_acquire);
    const uint32_t prev_reason = g_prev_reason_before_cycle.load(std::memory_order_acquire);
    g_forking_parent_tid.store(0, std::memory_order_release);
    g_reason.store(
        rejected_before ? prev_reason : static_cast<uint32_t>(YUKIIHOOK_C_FORK_REASON_NONE),
        std::memory_order_release);
    g_phase.store(rejected_before ? static_cast<uint32_t>(YUKIIHOOK_C_FORK_REJECTED)
                                  : static_cast<uint32_t>(YUKIIHOOK_C_FORK_READY),
                  std::memory_order_release);
    g_cycle_backend.store(0U, std::memory_order_release);
    g_fork_cycle_lock.clear(std::memory_order_release);
  }
  fork_write_errno(saved_errno);
}

void atfork_child(void* backend) noexcept {
  const int saved_errno = fork_read_errno();
  if (g_cycle_backend.load(std::memory_order_acquire) ==
      static_cast<uint32_t>(reinterpret_cast<uintptr_t>(backend))) {
    g_prepare_locks_held.store(false, std::memory_order_release);
    g_fork_nest_depth.store(0U, std::memory_order_release);
    g_list_lock.clear(std::memory_order_release);
    g_control_lock.clear(std::memory_order_release);
    g_configuring.store(false, std::memory_order_release);
    g_manual.store(false, std::memory_order_release);
    for (size_t i = 0U; i != kFallbackOpCap; ++i) {
      g_fallback_ops[i].tid.store(0, std::memory_order_relaxed);
      g_fallback_ops[i].tp.store(0U, std::memory_order_relaxed);
      g_fallback_ops[i].entry_sp.store(0U, std::memory_order_relaxed);
    }
    g_child_cleanup_owner_tid.store(0, std::memory_order_release);
    g_active_ops.store(0U, std::memory_order_release);
    fork_tls_table().reset_all_after_fork_child(false);

    const pid_t parent_tid = g_forking_parent_tid.exchange(0, std::memory_order_acq_rel);
    const pid_t child_tid = current_tid();
    g_owner_pid.store(current_pid(), std::memory_order_release);
    const uint32_t next_gen = g_generation.load(std::memory_order_relaxed) + 1U;
    uint32_t cycle_reason = g_cycle_reason.load(std::memory_order_acquire);
    if (next_gen == 0U) cycle_reason = YUKIIHOOK_C_FORK_REASON_PROTOCOL;
    g_generation.store(next_gen, std::memory_order_release);

    // Always sanitize internal locks and rebind the surviving thread's EngineThreadSlot so
    // already-installed inline hooks returning in a rejected fork child do not jump to 0x0.
    sanitize_all_after_fork_child(parent_tid, child_tid,
                                  cycle_reason == YUKIIHOOK_C_FORK_REASON_NONE);

    g_cycle_reason.store(cycle_reason, std::memory_order_release);
    g_reason.store(cycle_reason, std::memory_order_release);
    g_phase.store(cycle_reason != YUKIIHOOK_C_FORK_REASON_NONE ? YUKIIHOOK_C_FORK_REJECTED
                                                               : YUKIIHOOK_C_FORK_READY,
                  std::memory_order_release);
    g_cycle_backend.store(0U, std::memory_order_release);
    g_fork_cycle_lock.clear(std::memory_order_release);
  }
  fork_write_errno(saved_errno);
}

#if YUKIIHOOK_ENABLE_RAW_ATFORK
void native_prepare() noexcept {
  atfork_prepare(reinterpret_cast<void*>(static_cast<uintptr_t>(YUKIIHOOK_C_FORK_NATIVE)));
}
void native_parent() noexcept {
  atfork_parent(reinterpret_cast<void*>(static_cast<uintptr_t>(YUKIIHOOK_C_FORK_NATIVE)));
}
void native_child() noexcept {
  atfork_child(reinterpret_cast<void*>(static_cast<uintptr_t>(YUKIIHOOK_C_FORK_NATIVE)));
}
#endif

}  // namespace

ForkOpGuard::ForkOpGuard(bool nonblocking) noexcept : nonblocking_(nonblocking) {
  error_ = process_check_pid_and_phase();
  if (error_ != YUKIIHOOK_C_SUCCESS) return;
  auto run_post_fork_cleanup = []() noexcept {
    // Drain deferred abandons BEFORE rolling back abandoned transactions so staged handles
    // abandoned during fork() disarm their pre_publish_* slots prior to rollback.
    if (engine_has_deferred_abandons()) {
      engine_drain_deferred_abandons();
    }
    uint32_t st = g_child_cleanup_state.load(std::memory_order_acquire);
    if (st != 0U) {
      const pid_t cur_tid = current_tid();
      uint32_t expected = 1U;
      if (st == 1U && g_child_cleanup_state.compare_exchange_strong(
                          expected, 2U, std::memory_order_acq_rel, std::memory_order_acquire)) {
        g_child_cleanup_owner_tid.store(cur_tid, std::memory_order_release);
        engine_run_deferred_post_fork_cleanup();
#if YUKIIHOOK_ENABLE_SYMBOL_HOOK
        symbol_hook_drain_deferred_fork_cleanup();
#endif
        g_child_cleanup_owner_tid.store(0, std::memory_order_release);
        g_child_cleanup_state.store(0U, std::memory_order_release);
        raw_sys::sys_futex_wake_private(reinterpret_cast<uint32_t*>(&g_child_cleanup_state),
                                        INT_MAX);
      } else if (g_child_cleanup_owner_tid.load(std::memory_order_acquire) != cur_tid) {
        while (g_child_cleanup_state.load(std::memory_order_acquire) == 2U) {
          raw_sys::sys_futex_wait_private_timeout(
              reinterpret_cast<uint32_t*>(&g_child_cleanup_state), 2U, 10000000ULL);
        }
      }
    }
    if (engine_has_deferred_abandons()) {
      engine_drain_deferred_abandons();
    }
  };
  entry_sp_ = reinterpret_cast<uintptr_t>(__builtin_frame_address(0));
  tid_ = current_tid();
  // Use lock-free lookup before the DRAINING gate so a nonblocking caller or a new thread
  // arriving during atfork_prepare never blocks on arena::mutex inside get_or_create().
  ForkTlsDepth* tls = fork_tls_table().find_current();
  if (tls != nullptr && tls->total_depth != 0U) {
    const uintptr_t saved_sp = tls->entry_sp.load(std::memory_order_acquire);
    if (is_unwound_op_sp(saved_sp, entry_sp_)) {
      ListLock lock(0U, nonblocking);
      if (lock.held) {
        prune_self_unwound_op_locked(tid_, entry_sp_, tls);
      }
    } else {
      ++tls->total_depth;
      const bool first_blocking = !nonblocking && (tls->blocking_depth == 0U);
      if (!nonblocking) ++tls->blocking_depth;
      reentrant_ = true;
      if (first_blocking) {
        run_post_fork_cleanup();
      }
      return;
    }
  }
  const uintptr_t self_tp = zero_tls::hw_thread_tp();
  for (size_t i = 0U; i != kFallbackOpCap; ++i) {
    if (g_fallback_ops[i].tid.load(std::memory_order_acquire) == tid_) {
      const uintptr_t saved_tp = g_fallback_ops[i].tp.load(std::memory_order_acquire);
      const uintptr_t saved_sp = g_fallback_ops[i].entry_sp.load(std::memory_order_acquire);
      const bool tp_mismatch = (self_tp != 0U && saved_tp != 0U && saved_tp != self_tp);
      if (!tp_mismatch && !is_unwound_op_sp(saved_sp, entry_sp_)) {
        reentrant_ = true;
        if (!nonblocking) {
          run_post_fork_cleanup();
        }
        return;
      }
      break;
    }
  }
  if (g_manual.load(std::memory_order_acquire) ||
      g_phase.load(std::memory_order_acquire) == YUKIIHOOK_C_FORK_DRAINING ||
      g_configuring.load(std::memory_order_acquire)) {
    error_ = YUKIIHOOK_C_FORK_IN_PROGRESS;
    return;
  }
  if (tls == nullptr) {
    tls = fork_tls_table().get_or_create(!nonblocking);
  }
  {
    ListLock lock(0U, nonblocking);
    if (!lock.held) {
      error_ = YUKIIHOOK_C_FORK_IN_PROGRESS;
      return;
    }
    prune_self_unwound_op_locked(tid_, entry_sp_, tls);
    if (admitted_locked(tid_, entry_sp_)) {
      bool first_blocking = false;
      if (tls != nullptr) {
        ++tls->total_depth;
        first_blocking = !nonblocking && (tls->blocking_depth == 0U);
        if (!nonblocking) ++tls->blocking_depth;
      }
      reentrant_ = true;
      lock.held = false;
      g_list_lock.clear(std::memory_order_release);
      if (first_blocking) {
        run_post_fork_cleanup();
      }
      return;
    }
    if (g_manual.load(std::memory_order_acquire) ||
        g_phase.load(std::memory_order_acquire) == YUKIIHOOK_C_FORK_DRAINING ||
        g_configuring.load(std::memory_order_acquire)) {
      error_ = YUKIIHOOK_C_FORK_IN_PROGRESS;
      return;
    }
    if (g_active_ops.load(std::memory_order_relaxed) == UINT32_MAX) {
      error_ = YUKIIHOOK_C_OUT_OF_MEMORY;
      return;
    }
    if (tls != nullptr) {
      tls->total_depth = 1U;
      tls->blocking_depth = nonblocking ? 0U : 1U;
      tls->entry_sp.store(entry_sp_, std::memory_order_release);
      tls->op_active.store(1U, std::memory_order_release);
      owns_ = true;
      g_active_ops.fetch_add(1U, std::memory_order_release);
    } else {
      bool placed = false;
      for (size_t i = 0U; i != kFallbackOpCap; ++i) {
        if (g_fallback_ops[i].tid.load(std::memory_order_relaxed) == 0) {
          g_fallback_ops[i].entry_sp.store(entry_sp_, std::memory_order_release);
          g_fallback_ops[i].tp.store(self_tp, std::memory_order_release);
          g_fallback_ops[i].tid.store(tid_, std::memory_order_release);
          placed = true;
          break;
        }
      }
      if (!placed) {
        error_ = YUKIIHOOK_C_OUT_OF_MEMORY;
        return;
      }
      owns_ = true;
      g_active_ops.fetch_add(1U, std::memory_order_release);
    }
  }
  if (!nonblocking) {
    run_post_fork_cleanup();
  }
}

ForkOpGuard::~ForkOpGuard() {
  if (reentrant_) {
    if (ForkTlsDepth* tls = fork_tls_table().find_current()) {
      if (!nonblocking_ && tls->blocking_depth != 0U) --tls->blocking_depth;
      if (tls->total_depth != 0U) --tls->total_depth;
    }
    return;
  }
  if (!owns_) return;
  if (g_owner_pid.load(std::memory_order_acquire) != current_pid()) return;
  bool notify = false;
  {
    ListLock lock;
    bool released = false;
    if (ForkTlsDepth* tls = fork_tls_table().find_current()) {
      if (!nonblocking_ && tls->blocking_depth != 0U) --tls->blocking_depth;
      if (tls->total_depth != 0U) --tls->total_depth;
      if (tls->op_active.exchange(0U, std::memory_order_acq_rel) != 0U) {
        tls->entry_sp.store(0U, std::memory_order_relaxed);
        released = true;
      }
    }
    if (!released) {
      for (size_t i = 0U; i != kFallbackOpCap; ++i) {
        if (g_fallback_ops[i].tid.load(std::memory_order_acquire) == tid_) {
          g_fallback_ops[i].entry_sp.store(0U, std::memory_order_relaxed);
          g_fallback_ops[i].tp.store(0U, std::memory_order_relaxed);
          g_fallback_ops[i].tid.store(0, std::memory_order_release);
          released = true;
          break;
        }
      }
    }
    if (!released) return;
    const uint32_t previous = g_active_ops.fetch_sub(1U, std::memory_order_acq_rel);
    notify =
        (previous == 1U && g_phase.load(std::memory_order_acquire) == YUKIIHOOK_C_FORK_DRAINING);
  }
  if (notify) wake_active_ops();
}

int32_t fork_enable_atfork(const yukiihook_c_fork_config* config) noexcept {
  if (config == nullptr) return YUKIIHOOK_C_NULL_POINTER;
  ControlLock control;
  if (!control.held) return YUKIIHOOK_C_FORK_IN_PROGRESS;
  const int32_t pcheck = process_check();
  if (pcheck != YUKIIHOOK_C_SUCCESS) return pcheck;
  if (g_phase.load(std::memory_order_acquire) == YUKIIHOOK_C_FORK_DRAINING ||
      g_configuring.load(std::memory_order_acquire)) {
    return YUKIIHOOK_C_FORK_IN_PROGRESS;
  }
  if (config->struct_size != sizeof(*config) || config->reserved != 0U ||
      (config->mode != YUKIIHOOK_C_FORK_NATIVE &&
       config->mode != YUKIIHOOK_C_FORK_HOST_DISPATCHER) ||
      (config->mode == YUKIIHOOK_C_FORK_HOST_DISPATCHER &&
       (config->subscribe == nullptr || config->unsubscribe_and_drain == nullptr))) {
    return YUKIIHOOK_C_INVALID_ARGUMENT;
  }
#if !YUKIIHOOK_ENABLE_RAW_ATFORK
  if (config->mode == YUKIIHOOK_C_FORK_NATIVE) {
    return YUKIIHOOK_C_FEATURE_DISABLED;
  }
#endif

  yukiihook_c_fork_config next = *config;
  if (next.timeout_ms == 0U) next.timeout_ms = 5000U;

  if (g_mode.load(std::memory_order_acquire) != YUKIIHOOK_C_FORK_NONE) {
    const bool same = g_config.mode == next.mode && g_config.timeout_ms == next.timeout_ms &&
                      g_config.context == next.context && g_config.subscribe == next.subscribe &&
                      g_config.unsubscribe_and_drain == next.unsubscribe_and_drain;
    return same ? YUKIIHOOK_C_SUCCESS : YUKIIHOOK_C_INVALID_ARGUMENT;
  }

  int rc = 0;
  {
    ConfigurationWindow window;
    if (!window.held) return YUKIIHOOK_C_FORK_IN_PROGRESS;

    g_config = next;
    g_timeout_ms.store(next.timeout_ms, std::memory_order_release);

    if (next.mode == YUKIIHOOK_C_FORK_NATIVE) {
#if YUKIIHOOK_ENABLE_RAW_ATFORK
      if (!g_native_registered) {
        rc = pthread_atfork(native_prepare, native_parent, native_child);
        if (rc == 0) {
          g_native_registered = true;
          g_any_native_atfork_installed.store(true, std::memory_order_release);
        }
      }
#else
      rc = ENOTSUP;
#endif
    } else {
      const yukiihook_c_fork_callbacks cbs{
          atfork_prepare, atfork_parent, atfork_child,
          reinterpret_cast<void*>(static_cast<uintptr_t>(YUKIIHOOK_C_FORK_HOST_DISPATCHER))};
      rc = next.subscribe(next.context, &cbs, &g_subscription);
    }
    if (rc != 0) {
      g_config = {};
      return rc == ENOMEM ? YUKIIHOOK_C_OUT_OF_MEMORY : YUKIIHOOK_C_INVALID_ARGUMENT;
    }
  }
  // Publish g_mode only after g_configuring is cleared so a concurrent fork() never trips
  // FORK_REASON_PROTOCOL during atfork registration.
  set_pools_host_fork_dispatcher_active(next.mode == YUKIIHOOK_C_FORK_HOST_DISPATCHER);
  g_mode.store(next.mode, std::memory_order_release);
  return YUKIIHOOK_C_SUCCESS;
}

int32_t fork_disable_atfork() noexcept {
  ControlLock control;
  if (!control.held || g_phase.load(std::memory_order_acquire) == YUKIIHOOK_C_FORK_DRAINING) {
    return YUKIIHOOK_C_FORK_IN_PROGRESS;
  }
  if (g_manual.load(std::memory_order_acquire)) return YUKIIHOOK_C_INVALID_ARGUMENT;
  const uint32_t owner = g_owner_pid.load(std::memory_order_acquire);
  if (owner != 0U && owner != current_pid()) return YUKIIHOOK_C_FORK_CHILD_UNAVAILABLE;
  const uint32_t cur_mode = g_mode.load(std::memory_order_acquire);
  if (cur_mode == YUKIIHOOK_C_FORK_NONE) return YUKIIHOOK_C_SUCCESS;

  if (cur_mode == YUKIIHOOK_C_FORK_NATIVE) {
    // Transition NATIVE -> NONE directly under ListLock without exposing g_configuring.
    ListLock lock;
    if (g_active_ops.load(std::memory_order_acquire) != 0U ||
        g_phase.load(std::memory_order_acquire) == YUKIIHOOK_C_FORK_DRAINING) {
      return YUKIIHOOK_C_FORK_IN_PROGRESS;
    }
    g_mode.store(YUKIIHOOK_C_FORK_NONE, std::memory_order_release);
    g_config = {};
    return YUKIIHOOK_C_SUCCESS;
  }

  ConfigurationWindow window;
  if (!window.held) return YUKIIHOOK_C_FORK_IN_PROGRESS;

  {
    ListLock lock;
    if (g_phase.load(std::memory_order_acquire) == YUKIIHOOK_C_FORK_DRAINING) {
      return YUKIIHOOK_C_FORK_IN_PROGRESS;
    }
  }
  const int rc = g_config.unsubscribe_and_drain(g_config.context, g_subscription);
  if (rc != 0) return YUKIIHOOK_C_INVALID_ARGUMENT;
  g_subscription = 0U;
  set_pools_host_fork_dispatcher_active(false);
  {
    ListLock lock;
    g_mode.store(YUKIIHOOK_C_FORK_NONE, std::memory_order_release);
  }
  g_config = {};
  return YUKIIHOOK_C_SUCCESS;
}

int32_t fork_get_status(yukiihook_c_fork_status* out_status) noexcept {
  if (out_status == nullptr) return YUKIIHOOK_C_NULL_POINTER;
  if (out_status->struct_size != sizeof(*out_status)) return YUKIIHOOK_C_INVALID_ARGUMENT;
  const uint32_t pid = current_pid();
  out_status->mode = g_mode.load(std::memory_order_acquire);
  out_status->phase = g_phase.load(std::memory_order_acquire);
  out_status->reason = g_reason.load(std::memory_order_acquire);
  out_status->pid = pid;
  out_status->generation = g_generation.load(std::memory_order_acquire);
  const uint32_t owner = g_owner_pid.load(std::memory_order_acquire);
  if (owner != 0U && owner != pid) {
    out_status->phase = YUKIIHOOK_C_FORK_REJECTED;
    out_status->reason = YUKIIHOOK_C_FORK_REASON_PROTOCOL;
  }
  return YUKIIHOOK_C_SUCCESS;
}

int32_t fork_prepare_manual() noexcept {
  ControlLock control;
  if (!control.held) return YUKIIHOOK_C_FORK_IN_PROGRESS;
  if (g_mode.load(std::memory_order_acquire) != YUKIIHOOK_C_FORK_NONE) {
    return YUKIIHOOK_C_INVALID_ARGUMENT;
  }
  const int32_t pcheck = process_check();
  if (pcheck != YUKIIHOOK_C_SUCCESS) return pcheck;

  const uint64_t start = now_ns();
  if (start == 0U) return YUKIIHOOK_C_FORK_IN_PROGRESS;
  const uint64_t deadline =
      start + (static_cast<uint64_t>(g_timeout_ms.load(std::memory_order_acquire)) * 1000000ULL);
  while (g_fork_cycle_lock.test_and_set(std::memory_order_acquire)) {
    const uint64_t now = now_ns();
    if (now == 0U || now >= deadline) return YUKIIHOOK_C_FORK_IN_PROGRESS;
    raw_sys::sys_sched_yield();
  }
  if (g_mode.load(std::memory_order_acquire) != YUKIIHOOK_C_FORK_NONE) {
    g_fork_cycle_lock.clear(std::memory_order_release);
    return YUKIIHOOK_C_INVALID_ARGUMENT;
  }
  const pid_t self_tid = current_tid();

  const uint32_t previous = g_phase.exchange(YUKIIHOOK_C_FORK_DRAINING, std::memory_order_acq_rel);
  if (previous != YUKIIHOOK_C_FORK_READY) {
    g_phase.store(previous, std::memory_order_release);
    g_fork_cycle_lock.clear(std::memory_order_release);
    return previous == YUKIIHOOK_C_FORK_REJECTED ? YUKIIHOOK_C_FORK_CHILD_UNAVAILABLE
                                                 : YUKIIHOOK_C_FORK_IN_PROGRESS;
  }
  g_manual.store(true, std::memory_order_release);
  g_forking_parent_tid.store(self_tid, std::memory_order_release);

  const uintptr_t self_sp = reinterpret_cast<uintptr_t>(__builtin_frame_address(0));
  bool reentered = false;
  bool blocked = false;
  {
    ListLock lock(deadline);
    if (!lock.held || g_configuring.load(std::memory_order_acquire)) {
      blocked = true;
    } else {
      prune_dead_active_ops_locked();
      reentered = admitted_locked(self_tid, self_sp);
    }
  }
  if (blocked || reentered || !drain_active_ops_until(deadline)) {
    g_forking_parent_tid.store(0, std::memory_order_release);
    g_manual.store(false, std::memory_order_release);
    g_phase.store(YUKIIHOOK_C_FORK_READY, std::memory_order_release);
    g_fork_cycle_lock.clear(std::memory_order_release);
    return YUKIIHOOK_C_FORK_IN_PROGRESS;
  }
  bool rec_locked = true;
#if YUKIIHOOK_ENABLE_RECORDER
  rec_locked = recorder::try_lock_for_fork_prepare_until(deadline);
#endif
  if (!rec_locked || !engine_try_lock_for_fork_prepare_until(deadline)) {
#if YUKIIHOOK_ENABLE_RECORDER
    if (rec_locked) recorder::unlock_after_fork_parent();
#endif
    g_forking_parent_tid.store(0, std::memory_order_release);
    g_manual.store(false, std::memory_order_release);
    g_phase.store(YUKIIHOOK_C_FORK_READY, std::memory_order_release);
    g_fork_cycle_lock.clear(std::memory_order_release);
    return YUKIIHOOK_C_FORK_IN_PROGRESS;
  }
  g_prepare_locks_held.store(true, std::memory_order_release);
  return YUKIIHOOK_C_SUCCESS;
}

int32_t fork_after_parent_manual() noexcept {
  ControlLock control;
  if (!control.held) return YUKIIHOOK_C_FORK_IN_PROGRESS;
  if (g_mode.load(std::memory_order_acquire) != YUKIIHOOK_C_FORK_NONE ||
      !g_manual.load(std::memory_order_acquire) ||
      g_owner_pid.load(std::memory_order_acquire) != current_pid()) {
    return YUKIIHOOK_C_INVALID_ARGUMENT;
  }
  if (g_prepare_locks_held.exchange(false, std::memory_order_acq_rel)) {
    engine_unlock_after_fork_parent();
#if YUKIIHOOK_ENABLE_RECORDER
    recorder::unlock_after_fork_parent();
#endif
  }
  engine_notify_parent_forked();
  g_forking_parent_tid.store(0, std::memory_order_release);
  g_manual.store(false, std::memory_order_release);
  g_phase.store(YUKIIHOOK_C_FORK_READY, std::memory_order_release);
  g_fork_cycle_lock.clear(std::memory_order_release);
  return YUKIIHOOK_C_SUCCESS;
}

int32_t fork_after_child_manual() noexcept {
  const uint32_t pid = current_pid();
  if (g_mode.load(std::memory_order_acquire) != YUKIIHOOK_C_FORK_NONE ||
      !g_manual.load(std::memory_order_acquire) ||
      g_owner_pid.load(std::memory_order_acquire) == pid) {
    return YUKIIHOOK_C_INVALID_ARGUMENT;
  }
  g_prepare_locks_held.store(false, std::memory_order_release);
  g_list_lock.clear(std::memory_order_release);
  g_control_lock.clear(std::memory_order_release);
  g_fork_cycle_lock.clear(std::memory_order_release);
  g_configuring.store(false, std::memory_order_release);
  for (size_t i = 0U; i != kFallbackOpCap; ++i) {
    g_fallback_ops[i].tid.store(0, std::memory_order_relaxed);
    g_fallback_ops[i].tp.store(0U, std::memory_order_relaxed);
    g_fallback_ops[i].entry_sp.store(0U, std::memory_order_relaxed);
  }
  g_child_cleanup_owner_tid.store(0, std::memory_order_release);
  g_active_ops.store(0U, std::memory_order_release);
  fork_tls_table().reset_all_after_fork_child();

  const pid_t parent_tid = g_forking_parent_tid.exchange(0, std::memory_order_acq_rel);
  const pid_t child_tid = current_tid();
  g_owner_pid.store(pid, std::memory_order_release);
  const uint32_t next_gen = g_generation.load(std::memory_order_relaxed) + 1U;
  g_generation.store(next_gen, std::memory_order_release);
  if (next_gen == 0U) {
    sanitize_all_after_fork_child(parent_tid, child_tid, false);
    g_reason.store(YUKIIHOOK_C_FORK_REASON_PROTOCOL, std::memory_order_release);
    g_manual.store(false, std::memory_order_release);
    g_phase.store(YUKIIHOOK_C_FORK_REJECTED, std::memory_order_release);
    return YUKIIHOOK_C_FORK_CHILD_UNAVAILABLE;
  }

  sanitize_all_after_fork_child(parent_tid, child_tid);

  g_reason.store(YUKIIHOOK_C_FORK_REASON_NONE, std::memory_order_release);
  g_manual.store(false, std::memory_order_release);
  g_phase.store(YUKIIHOOK_C_FORK_READY, std::memory_order_release);
  return YUKIIHOOK_C_SUCCESS;
}

uint32_t fork_current_mode() noexcept { return g_mode.load(std::memory_order_acquire); }

bool fork_has_native_atfork_installed() noexcept {
  return g_any_native_atfork_installed.load(std::memory_order_acquire) ||
         pools_registered_native_atfork();
}

int32_t fork_trim_idle_tls(bool single_threaded) noexcept {
  ControlLock control;
  if (!control.held || g_phase.load(std::memory_order_acquire) == YUKIIHOOK_C_FORK_DRAINING ||
      g_configuring.load(std::memory_order_acquire) || g_manual.load(std::memory_order_acquire)) {
    return YUKIIHOOK_C_FORK_IN_PROGRESS;
  }
  ListLock lock;
  if (!lock.held) return YUKIIHOOK_C_FORK_IN_PROGRESS;
  if (g_active_ops.load(std::memory_order_acquire) != 0U) {
    return YUKIIHOOK_C_CONCURRENT_UNSAFE;
  }
  if (!fork_tls_table().trim_idle_storage(single_threaded)) {
    return YUKIIHOOK_C_CONCURRENT_UNSAFE;
  }
  return YUKIIHOOK_C_SUCCESS;
}

}  // namespace yukiihook::detail
