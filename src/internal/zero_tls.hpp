// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Rouyashiki <https://rouyashiki.org>

#ifndef YUKIIHOOK_SRC_INTERNAL_ZERO_TLS_HPP_
#define YUKIIHOOK_SRC_INTERNAL_ZERO_TLS_HPP_

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <type_traits>

#include "internal/arena.hpp"
#include "internal/raw_sys.hpp"

#if defined(__GNUC__) || defined(__clang__)
#pragma GCC visibility push(hidden)
#endif

namespace yukiihook::zero_tls {

[[nodiscard]] inline uintptr_t hw_thread_tp() noexcept {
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

[[nodiscard]] inline bool tid_is_dead_in_process(uint32_t cur_pid, pid_t tid) noexcept {
  if (tid <= 0) return true;
#if defined(__linux__)
  return raw_sys::sys_tgkill(static_cast<pid_t>(cur_pid), tid, 0) == -ESRCH;
#else
  (void)cur_pid;
  return false;
#endif
}

// Zero-heap, emutls-free per-thread storage safe on Android API 23+ when malloc/calloc/pthread
// functions are hooked. Never invokes libc TLS helpers or heap allocators.
template <typename PayloadT, size_t InlineCap = 128U, void (*CleanupFn)(PayloadT&) = nullptr>
class ThreadTable {
  static_assert((InlineCap & (InlineCap - 1U)) == 0U, "InlineCap must be power of two");
  static_assert(std::is_trivially_destructible_v<PayloadT>,
                "PayloadT must remain trivially destructible");

  static constexpr uint32_t kClaimingLow = 0xffffffffU;
  static constexpr uint32_t kRetainedLow = 0xfffffffeU;

  [[nodiscard]] static constexpr uint64_t pack_owner(uint32_t gen, uint32_t tid_low) noexcept {
    return (static_cast<uint64_t>(gen) << 32U) | static_cast<uint64_t>(tid_low);
  }
  [[nodiscard]] static constexpr uint32_t unpack_gen(uint64_t state) noexcept {
    return static_cast<uint32_t>(state >> 32U);
  }
  [[nodiscard]] static constexpr pid_t unpack_tid(uint64_t state) noexcept {
    const uint32_t low = static_cast<uint32_t>(state & 0xffffffffULL);
    return low == kClaimingLow ? static_cast<pid_t>(-1) : static_cast<pid_t>(low);
  }

 public:
  struct Slot {
    std::atomic<uint64_t> owner_state{0ULL};
    std::atomic<uint32_t> pid{0U};
    std::atomic<uintptr_t> tp{0U};
    PayloadT value{};
  };

  struct Segment {
    static constexpr size_t kCap = 64U;
    Slot slots[kCap]{};
    std::atomic<Segment*> next{nullptr};
  };

  constexpr ThreadTable() noexcept = default;

  [[nodiscard]] PayloadT* find_current() noexcept {
    const pid_t self = raw_sys::sys_gettid();
    if (self <= 0) return nullptr;
    const uint32_t cur_pid = current_pid();
    const uintptr_t tp = hw_thread_tp();
    if (tp != 0U) {
      const size_t hint = hash_u64(static_cast<uint64_t>(tp)) & (InlineCap - 1U);
      Slot& fast = inline_slots_[hint];
      if (unpack_tid(fast.owner_state.load(std::memory_order_acquire)) == self &&
          fast.pid.load(std::memory_order_acquire) == cur_pid &&
          fast.tp.load(std::memory_order_acquire) == tp) {
        return &fast.value;
      }
    }
    return find_by_tid_readonly(cur_pid, self, tp);
  }

  [[nodiscard]] PayloadT* find_by_parent_tid_for_fork_child(pid_t parent_tid) noexcept {
    if (parent_tid <= 0) return nullptr;
    for (size_t i = 0U; i != InlineCap; ++i) {
      Slot& s = inline_slots_[i];
      if (unpack_tid(s.owner_state.load(std::memory_order_relaxed)) == parent_tid) {
        return &s.value;
      }
    }
    for (Segment* seg = overflow_head_.load(std::memory_order_relaxed); seg != nullptr;
         seg = seg->next.load(std::memory_order_relaxed)) {
      for (size_t i = 0U; i != Segment::kCap; ++i) {
        Slot& s = seg->slots[i];
        if (unpack_tid(s.owner_state.load(std::memory_order_relaxed)) == parent_tid) {
          return &s.value;
        }
      }
    }
    return nullptr;
  }

  // Child-only, before new threads start. Preserve the surviving payload at
  // its exact address: an interrupted callback may still hold that pointer.
  // Foreign live continuations retain their storage and cleanup ownership;
  // ordinary dead-slot reclamation must not recycle them based on TID alone.
  // This path does not allocate or invoke cleanup on a retained payload.
  template <typename KeepForeign>
  [[nodiscard]] PayloadT* rebind_after_fork_child(pid_t parent_tid, KeepForeign&& keep_foreign,
                                                  bool run_cleanup = true) noexcept {
    const pid_t self = raw_sys::sys_gettid();
    if (parent_tid <= 0 || self <= 0) return nullptr;
    const uint32_t pid = current_pid();
    const uintptr_t tp = hw_thread_tp();
    overflow_walkers_.store(0U, std::memory_order_relaxed);
    PayloadT* survivor = nullptr;
    auto should_keep_foreign = [&](pid_t foreign_owner, Slot& s) noexcept -> bool {
      if constexpr (std::is_invocable_v<KeepForeign&, pid_t, PayloadT&>) {
        return keep_foreign(foreign_owner, s.value);
      } else {
        return keep_foreign(s.value);
      }
    };
    auto rebind = [&](Slot& slot) noexcept {
      const uint64_t state = slot.owner_state.load(std::memory_order_relaxed);
      const pid_t owner = unpack_tid(state);
      const uint32_t generation = unpack_gen(state) + 1U;
      if (owner == parent_tid && survivor == nullptr) {
        survivor = &slot.value;
        slot.pid.store(pid, std::memory_order_relaxed);
        slot.tp.store(tp, std::memory_order_relaxed);
        slot.owner_state.store(pack_owner(generation, static_cast<uint32_t>(self)),
                               std::memory_order_release);
      } else if (owner < 0) {
        // In particular, do not reinterpret a half-published claiming slot as
        // an ordinary retained payload that a later empty-payload trim allows.
        slot.pid.store(pid, std::memory_order_relaxed);
        slot.tp.store(0U, std::memory_order_relaxed);
        slot.owner_state.store(pack_owner(generation, static_cast<uint32_t>(owner)),
                               std::memory_order_release);
      } else if (owner > 0 && should_keep_foreign(owner, slot)) {
        slot.pid.store(pid, std::memory_order_relaxed);
        slot.tp.store(0U, std::memory_order_relaxed);
        slot.owner_state.store(pack_owner(generation, kRetainedLow), std::memory_order_release);
      } else {
        reset_slot_unsafe(slot, run_cleanup);
      }
    };
    for (size_t i = 0U; i != InlineCap; ++i) rebind(inline_slots_[i]);
    for (Segment* seg = overflow_head_.load(std::memory_order_relaxed); seg != nullptr;
         seg = seg->next.load(std::memory_order_relaxed)) {
      for (size_t i = 0U; i != Segment::kCap; ++i) rebind(seg->slots[i]);
    }
    return survivor;
  }

  [[nodiscard]] PayloadT* get_or_create(bool allow_alloc = true) noexcept {
    const pid_t self = raw_sys::sys_gettid();
    if (self <= 0) return nullptr;
    const uint32_t cur_pid = current_pid();
    const uintptr_t tp = hw_thread_tp();
    if (tp != 0U) {
      const size_t hint = hash_u64(static_cast<uint64_t>(tp)) & (InlineCap - 1U);
      Slot& fast = inline_slots_[hint];
      if (unpack_tid(fast.owner_state.load(std::memory_order_acquire)) == self &&
          fast.pid.load(std::memory_order_acquire) == cur_pid &&
          fast.tp.load(std::memory_order_acquire) == tp) {
        return &fast.value;
      }
    }
    if (PayloadT* existing = find_by_tid(cur_pid, self, tp)) {
      return existing;
    }

    const size_t base =
        (tp != 0U ? hash_u64(static_cast<uint64_t>(tp)) : hash_u64(static_cast<uint64_t>(self))) &
        (InlineCap - 1U);

    // Mask async signals across the cold slot-claim window and re-check after masking so a
    // signal arriving before masking cannot leave a duplicate slot for the same thread.
    // Release the signal mask before arena allocation so QuiesceGuard cannot deadlock with a
    // thread sleeping in futex_wait on arena::mutex.
    {
      ScopedClaimSignalMask sig_mask;
      if (PayloadT* existing = find_by_tid(cur_pid, self, tp)) {
        return existing;
      }

      // 1. Claim an empty inline slot.
      for (size_t step = 0U; step != InlineCap; ++step) {
        Slot& s = inline_slots_[(base + step) & (InlineCap - 1U)];
        uint64_t cur_st = s.owner_state.load(std::memory_order_acquire);
        if (unpack_tid(cur_st) != 0) continue;
        const uint32_t next_gen = unpack_gen(cur_st) + 1U;
        if (s.owner_state.compare_exchange_strong(cur_st, pack_owner(next_gen, kClaimingLow),
                                                  std::memory_order_acq_rel,
                                                  std::memory_order_relaxed)) {
          init_claimed_slot(s, cur_pid, self, tp, next_gen);
          return &s.value;
        }
      }

      // 2. Reclaim stale post-fork or dead-thread inline slots.
      for (size_t step = 0U; step != InlineCap; ++step) {
        Slot& s = inline_slots_[(base + step) & (InlineCap - 1U)];
        if (try_reclaim_slot(s, cur_pid, self, tp)) {
          return &s.value;
        }
      }

      // 3. Search/claim/reclaim overflow segments allocated via raw mmap arena.
      if (overflow_head_.load(std::memory_order_acquire) != nullptr) {
        ScopedOverflowWalk walk(overflow_walkers_);
        for (Segment* seg = overflow_head_.load(std::memory_order_acquire); seg != nullptr;
             seg = seg->next.load(std::memory_order_acquire)) {
          for (size_t i = 0U; i != Segment::kCap; ++i) {
            Slot& s = seg->slots[(base + i) & (Segment::kCap - 1U)];
            uint64_t cur_st = s.owner_state.load(std::memory_order_acquire);
            if (unpack_tid(cur_st) == 0) {
              const uint32_t next_gen = unpack_gen(cur_st) + 1U;
              if (s.owner_state.compare_exchange_strong(cur_st, pack_owner(next_gen, kClaimingLow),
                                                        std::memory_order_acq_rel,
                                                        std::memory_order_relaxed)) {
                init_claimed_slot(s, cur_pid, self, tp, next_gen);
                return &s.value;
              }
            }
            if (try_reclaim_slot(s, cur_pid, self, tp)) {
              return &s.value;
            }
          }
        }
      }
    }

    if (!allow_alloc || arena::is_locked_by_current_thread()) return nullptr;
    auto* fresh = arena::alloc_obj<Segment>();
    if (fresh == nullptr) return nullptr;
    arena::mark_bypassed_pinned(fresh);

    ScopedClaimSignalMask pub_mask;
    PayloadT* result = find_by_tid(cur_pid, self, tp);
    if (result == nullptr) {
      Slot& chosen = fresh->slots[base & (Segment::kCap - 1U)];
      chosen.owner_state.store(pack_owner(1U, kClaimingLow), std::memory_order_relaxed);
      init_claimed_slot(chosen, cur_pid, self, tp, 1U);
      result = &chosen.value;
    }

    Segment* head = overflow_head_.load(std::memory_order_relaxed);
    do {
      fresh->next.store(head, std::memory_order_relaxed);
    } while (!overflow_head_.compare_exchange_weak(head, fresh, std::memory_order_release,
                                                   std::memory_order_relaxed));
    return result;
  }

  template <typename Fn>
  void for_each_live_slot(Fn&& fn) noexcept {
    const uint32_t cur_pid = current_pid();
    auto visit = [&](Slot& s) noexcept {
      const uint64_t st = s.owner_state.load(std::memory_order_acquire);
      const pid_t owner = unpack_tid(st);
      if (owner > 0 && s.pid.load(std::memory_order_acquire) == cur_pid) {
        fn(owner, s.value);
      }
    };
    for (size_t i = 0U; i != InlineCap; ++i) visit(inline_slots_[i]);
    if (overflow_head_.load(std::memory_order_acquire) != nullptr) {
      ScopedOverflowWalk walk(overflow_walkers_);
      for (Segment* seg = overflow_head_.load(std::memory_order_acquire); seg != nullptr;
           seg = seg->next.load(std::memory_order_acquire)) {
        for (size_t i = 0U; i != Segment::kCap; ++i) visit(seg->slots[i]);
      }
    }
  }

  template <typename Fn>
  void for_each_populated_slot(Fn&& fn) noexcept {
    const uint32_t cur_pid = current_pid();
    auto visit = [&](Slot& s) noexcept {
      const uint64_t st = s.owner_state.load(std::memory_order_acquire);
      const pid_t owner = unpack_tid(st);
      if ((owner > 0 || static_cast<uint32_t>(owner) == kRetainedLow) &&
          s.pid.load(std::memory_order_acquire) == cur_pid) {
        fn(owner, s.value);
      }
    };
    for (size_t i = 0U; i != InlineCap; ++i) visit(inline_slots_[i]);
    if (overflow_head_.load(std::memory_order_acquire) != nullptr) {
      ScopedOverflowWalk walk(overflow_walkers_);
      for (Segment* seg = overflow_head_.load(std::memory_order_acquire); seg != nullptr;
           seg = seg->next.load(std::memory_order_acquire)) {
        for (size_t i = 0U; i != Segment::kCap; ++i) visit(seg->slots[i]);
      }
    }
  }

  template <typename Fn>
  void for_each_live_slot_with_tp(Fn&& fn) noexcept {
    const uint32_t cur_pid = current_pid();
    auto visit = [&](Slot& s) noexcept {
      const uint64_t st = s.owner_state.load(std::memory_order_acquire);
      const pid_t owner = unpack_tid(st);
      if (owner > 0 && s.pid.load(std::memory_order_acquire) == cur_pid) {
        fn(owner, s.tp.load(std::memory_order_acquire), s.value);
      }
    };
    for (size_t i = 0U; i != InlineCap; ++i) visit(inline_slots_[i]);
    if (overflow_head_.load(std::memory_order_acquire) != nullptr) {
      ScopedOverflowWalk walk(overflow_walkers_);
      for (Segment* seg = overflow_head_.load(std::memory_order_acquire); seg != nullptr;
           seg = seg->next.load(std::memory_order_acquire)) {
        for (size_t i = 0U; i != Segment::kCap; ++i) visit(seg->slots[i]);
      }
    }
  }

  template <typename Fn>
  void reclaim_dead_slots(Fn&& on_dead) noexcept {
    const pid_t self = raw_sys::sys_gettid();
    const uint32_t cur_pid = current_pid();
    auto check_slot = [&](Slot& s) noexcept {
      uint64_t cur_st = s.owner_state.load(std::memory_order_acquire);
      const pid_t owner = unpack_tid(cur_st);
      if (owner <= 0 || owner == self) return;
      const uint32_t owner_pid = s.pid.load(std::memory_order_acquire);
      const bool stale = (owner_pid != cur_pid) || tid_is_dead_in_process(cur_pid, owner);
      if (!stale) return;
      const uint32_t next_gen = unpack_gen(cur_st) + 1U;
      if (!s.owner_state.compare_exchange_strong(cur_st, pack_owner(next_gen, kClaimingLow),
                                                 std::memory_order_acq_rel,
                                                 std::memory_order_relaxed)) {
        return;
      }
      s.tp.store(0U, std::memory_order_release);
      on_dead(s.value);
      if (CleanupFn != nullptr) {
        CleanupFn(s.value);
      }
      s.value = PayloadT{};
      s.pid.store(0U, std::memory_order_release);
      s.owner_state.store(pack_owner(next_gen, 0U), std::memory_order_release);
    };
    for (size_t i = 0U; i != InlineCap; ++i) check_slot(inline_slots_[i]);
    if (overflow_head_.load(std::memory_order_acquire) != nullptr) {
      ScopedOverflowWalk walk(overflow_walkers_);
      for (Segment* seg = overflow_head_.load(std::memory_order_acquire); seg != nullptr;
           seg = seg->next.load(std::memory_order_acquire)) {
        for (size_t i = 0U; i != Segment::kCap; ++i) check_slot(seg->slots[i]);
      }
    }
  }

  void reset_all_after_fork_child(bool run_cleanup = true) noexcept {
    overflow_walkers_.store(0U, std::memory_order_relaxed);
    for (size_t i = 0U; i != InlineCap; ++i) {
      reset_slot_unsafe(inline_slots_[i], run_cleanup);
    }
    for (Segment* seg = overflow_head_.load(std::memory_order_relaxed); seg != nullptr;
         seg = seg->next.load(std::memory_order_relaxed)) {
      for (size_t i = 0U; i != Segment::kCap; ++i) {
        reset_slot_unsafe(seg->slots[i], run_cleanup);
      }
    }
  }

  template <typename Fn>
  void for_each_slot_after_fork_child(Fn&& fn) noexcept {
    for (size_t i = 0U; i != InlineCap; ++i) {
      if (unpack_tid(inline_slots_[i].owner_state.load(std::memory_order_relaxed)) > 0) {
        fn(inline_slots_[i].value);
      }
    }
    for (Segment* seg = overflow_head_.load(std::memory_order_relaxed); seg != nullptr;
         seg = seg->next.load(std::memory_order_relaxed)) {
      for (size_t i = 0U; i != Segment::kCap; ++i) {
        if (unpack_tid(seg->slots[i].owner_state.load(std::memory_order_relaxed)) > 0) {
          fn(seg->slots[i].value);
        }
      }
    }
  }

  template <typename IsIdleFn>
  [[nodiscard]] bool trim_idle_storage_if(bool can_unlink_overflow, IsIdleFn&& is_idle) noexcept {
    reclaim_dead_slots([](PayloadT&) noexcept {});
    ScopedClaimSignalMask sig_mask;
    const pid_t self = raw_sys::sys_gettid();
    const uint32_t cur_pid = current_pid();
    bool all_clear = true;
    auto drain_slot = [&](Slot& s) noexcept {
      uint64_t cur_st = s.owner_state.load(std::memory_order_acquire);
      const pid_t owner = unpack_tid(cur_st);
      if (owner == 0) return;
      // The caller's quiescent trim permission and an empty retained payload
      // allow storage inherited from a finished foreign continuation to retire.
      // An interrupted claim has no such proof and must remain quarantined.
      if (owner < 0 && (static_cast<uint32_t>(owner) != kRetainedLow || !can_unlink_overflow ||
                        !is_idle(s.value))) {
        all_clear = false;
        return;
      }
      const uint32_t owner_pid = s.pid.load(std::memory_order_acquire);
      const bool stale =
          (owner_pid != cur_pid) || (owner != self && tid_is_dead_in_process(cur_pid, owner));
      if (!stale && !is_idle(s.value)) {
        all_clear = false;
        return;
      }
      if (!stale && owner != self && !can_unlink_overflow) {
        return;
      }
      const uint32_t next_gen = unpack_gen(cur_st) + 1U;
      if (!s.owner_state.compare_exchange_strong(cur_st, pack_owner(next_gen, kClaimingLow),
                                                 std::memory_order_acq_rel,
                                                 std::memory_order_relaxed)) {
        if (unpack_tid(cur_st) != 0) all_clear = false;
        return;
      }
      s.tp.store(0U, std::memory_order_release);
      if (CleanupFn != nullptr) {
        CleanupFn(s.value);
      }
      s.value = PayloadT{};
      s.pid.store(0U, std::memory_order_release);
      s.owner_state.store(pack_owner(next_gen, 0U), std::memory_order_release);
    };
    for (size_t i = 0U; i != InlineCap; ++i) drain_slot(inline_slots_[i]);
    if (overflow_head_.load(std::memory_order_acquire) != nullptr) {
      ScopedOverflowWalk walk(overflow_walkers_);
      for (Segment* seg = overflow_head_.load(std::memory_order_acquire); seg != nullptr;
           seg = seg->next.load(std::memory_order_acquire)) {
        for (size_t i = 0U; i != Segment::kCap; ++i) drain_slot(seg->slots[i]);
      }
    }
    if (!all_clear) return false;
    if (overflow_head_.load(std::memory_order_acquire) != nullptr) {
      if (!can_unlink_overflow || overflow_walkers_.load(std::memory_order_seq_cst) != 0U) {
        return false;
      }
      Segment* seg = overflow_head_.exchange(nullptr, std::memory_order_seq_cst);
      if (seg != nullptr) {
        for (unsigned spin = 0U;
             overflow_walkers_.load(std::memory_order_seq_cst) != 0U && spin != 4096U; ++spin) {
          raw_sys::sys_sched_yield();
        }
        if (overflow_walkers_.load(std::memory_order_seq_cst) != 0U) {
          Segment* tail = seg;
          while (tail->next.load(std::memory_order_relaxed) != nullptr) {
            tail = tail->next.load(std::memory_order_relaxed);
          }
          Segment* cur_head = overflow_head_.load(std::memory_order_relaxed);
          do {
            tail->next.store(cur_head, std::memory_order_relaxed);
          } while (!overflow_head_.compare_exchange_weak(cur_head, seg, std::memory_order_release,
                                                         std::memory_order_relaxed));
          return false;
        }
        for (Segment* check = seg; check != nullptr;
             check = check->next.load(std::memory_order_relaxed)) {
          for (size_t i = 0U; i != Segment::kCap; ++i) {
            if (unpack_tid(check->slots[i].owner_state.load(std::memory_order_acquire)) != 0) {
              Segment* tail = seg;
              while (tail->next.load(std::memory_order_relaxed) != nullptr) {
                tail = tail->next.load(std::memory_order_relaxed);
              }
              Segment* cur_head = overflow_head_.load(std::memory_order_relaxed);
              do {
                tail->next.store(cur_head, std::memory_order_relaxed);
              } while (!overflow_head_.compare_exchange_weak(
                  cur_head, seg, std::memory_order_release, std::memory_order_relaxed));
              return false;
            }
          }
        }
      }
      while (seg != nullptr) {
        Segment* next = seg->next.load(std::memory_order_relaxed);
        arena::unmark_bypassed_pinned(seg);
        arena::free_obj(seg);
        seg = next;
      }
    }
    return true;
  }

  [[nodiscard]] bool trim_idle_storage(bool can_unlink_overflow) noexcept {
    return trim_idle_storage_if(can_unlink_overflow, [](const PayloadT&) noexcept { return true; });
  }

 private:
  struct ScopedClaimSignalMask {
    uint64_t prev_mask = 0ULL;
    bool active = false;
    ScopedClaimSignalMask() noexcept {
#if defined(__linux__) && defined(SYS_rt_sigprocmask)
      constexpr uint64_t kSyncMask =
          (uint64_t{1} << (SIGSEGV - 1)) | (uint64_t{1} << (SIGBUS - 1)) |
          (uint64_t{1} << (SIGILL - 1)) | (uint64_t{1} << (SIGFPE - 1)) |
          (uint64_t{1} << (SIGTRAP - 1)) | (uint64_t{1} << (SIGABRT - 1));
      const uint64_t block = ~kSyncMask;
      active = raw_sys::sys_sigprocmask64(SIG_BLOCK, &block, &prev_mask);
#endif
    }
    ~ScopedClaimSignalMask() noexcept {
#if defined(__linux__) && defined(SYS_rt_sigprocmask)
      if (active) {
        (void)raw_sys::sys_sigprocmask64(SIG_SETMASK, &prev_mask, nullptr);
      }
#endif
    }
    ScopedClaimSignalMask(const ScopedClaimSignalMask&) = delete;
    ScopedClaimSignalMask& operator=(const ScopedClaimSignalMask&) = delete;
  };

  [[nodiscard]] static uint32_t current_pid() noexcept {
    const pid_t p = raw_sys::sys_getpid();
    return p > 0 ? static_cast<uint32_t>(p) : 1U;
  }

  [[nodiscard]] static size_t hash_u64(uint64_t x) noexcept {
    x ^= x >> 33U;
    x *= 0xff51afd7ed558ccdULL;
    x ^= x >> 33U;
    return static_cast<size_t>(x);
  }

  static void init_claimed_slot(Slot& s, uint32_t cur_pid, pid_t self, uintptr_t tp,
                                uint32_t gen) noexcept {
    // Clear tp before resetting payload so concurrent readers cannot match stale metadata.
    s.tp.store(0U, std::memory_order_release);
    if (CleanupFn != nullptr) {
      CleanupFn(s.value);
    }
    s.value = PayloadT{};
    s.pid.store(cur_pid, std::memory_order_release);
    s.tp.store(tp, std::memory_order_release);
    s.owner_state.store(pack_owner(gen, static_cast<uint32_t>(self)), std::memory_order_release);
  }

  static void reset_slot_unsafe(Slot& s, bool run_cleanup) noexcept {
    const uint64_t cur_st = s.owner_state.load(std::memory_order_relaxed);
    if (CleanupFn != nullptr && run_cleanup && unpack_tid(cur_st) > 0) {
      CleanupFn(s.value);
    }
    s.value = PayloadT{};
    s.tp.store(0U, std::memory_order_relaxed);
    s.pid.store(0U, std::memory_order_relaxed);
    s.owner_state.store(pack_owner(unpack_gen(cur_st) + 1U, 0U), std::memory_order_release);
  }

  [[nodiscard]] static bool try_reclaim_slot(Slot& s, uint32_t cur_pid, pid_t self,
                                             uintptr_t tp) noexcept {
    uint64_t cur_st = s.owner_state.load(std::memory_order_acquire);
    const pid_t owner = unpack_tid(cur_st);
    if (owner <= 0 || owner == self) return false;
    const uint32_t owner_pid = s.pid.load(std::memory_order_acquire);
    const bool stale = (owner_pid != cur_pid) || tid_is_dead_in_process(cur_pid, owner);
    if (!stale) return false;
    // Generation-tagged 64-bit CAS prevents ABA from ever hiding a live thread's slot.
    const uint32_t next_gen = unpack_gen(cur_st) + 1U;
    if (!s.owner_state.compare_exchange_strong(cur_st, pack_owner(next_gen, kClaimingLow),
                                               std::memory_order_acq_rel,
                                               std::memory_order_relaxed)) {
      return false;
    }
    init_claimed_slot(s, cur_pid, self, tp, next_gen);
    return true;
  }

  [[nodiscard]] PayloadT* match_slot_readonly(Slot& s, uint32_t cur_pid, pid_t self,
                                              uintptr_t tp) noexcept {
    const uint64_t cur_st = s.owner_state.load(std::memory_order_acquire);
    if (unpack_tid(cur_st) != self) return nullptr;
    const uint32_t slot_pid = s.pid.load(std::memory_order_acquire);
    const uintptr_t slot_tp = s.tp.load(std::memory_order_acquire);
    if (slot_pid != cur_pid) return nullptr;
    if (tp != 0U && slot_tp != 0U && slot_tp != tp) return nullptr;
    return &s.value;
  }

  [[nodiscard]] PayloadT* find_by_tid_readonly(uint32_t cur_pid, pid_t self,
                                               uintptr_t tp) noexcept {
    for (size_t i = 0U; i != InlineCap; ++i) {
      if (PayloadT* v = match_slot_readonly(inline_slots_[i], cur_pid, self, tp)) {
        return v;
      }
    }
    if (overflow_head_.load(std::memory_order_acquire) != nullptr) {
      ScopedOverflowWalk walk(overflow_walkers_);
      for (Segment* seg = overflow_head_.load(std::memory_order_acquire); seg != nullptr;
           seg = seg->next.load(std::memory_order_acquire)) {
        for (size_t i = 0U; i != Segment::kCap; ++i) {
          if (PayloadT* v = match_slot_readonly(seg->slots[i], cur_pid, self, tp)) {
            return v;
          }
        }
      }
    }
    return nullptr;
  }

  [[nodiscard]] PayloadT* match_or_reset_slot(Slot& s, uint32_t cur_pid, pid_t self,
                                              uintptr_t tp) noexcept {
    uint64_t cur_st = s.owner_state.load(std::memory_order_acquire);
    if (unpack_tid(cur_st) != self) return nullptr;
    const uint32_t slot_pid = s.pid.load(std::memory_order_acquire);
    const uintptr_t slot_tp = s.tp.load(std::memory_order_acquire);
    const bool same_pid = (slot_pid == cur_pid);
    const bool recycled_tid = same_pid && tp != 0U && slot_tp != 0U && slot_tp != tp;
    if (same_pid && !recycled_tid) {
      if (tp != 0U && slot_tp == 0U) {
        s.tp.store(tp, std::memory_order_release);
      }
      return &s.value;
    }
    // Same numerical TID after fork or kernel TID reuse: cleanly reset inherited state.
    ScopedClaimSignalMask sig_mask;
    const uint32_t next_gen = unpack_gen(cur_st) + 1U;
    if (s.owner_state.compare_exchange_strong(cur_st, pack_owner(next_gen, kClaimingLow),
                                              std::memory_order_acq_rel,
                                              std::memory_order_relaxed)) {
      init_claimed_slot(s, cur_pid, self, tp, next_gen);
      return &s.value;
    }
    return nullptr;
  }

  struct ScopedOverflowWalk {
    std::atomic<uint32_t>& counter;
    explicit ScopedOverflowWalk(std::atomic<uint32_t>& c) noexcept : counter(c) {
      counter.fetch_add(1U, std::memory_order_seq_cst);
    }
    ~ScopedOverflowWalk() noexcept { counter.fetch_sub(1U, std::memory_order_seq_cst); }
  };

  [[nodiscard]] PayloadT* find_by_tid(uint32_t cur_pid, pid_t self, uintptr_t tp) noexcept {
    for (size_t i = 0U; i != InlineCap; ++i) {
      if (PayloadT* v = match_or_reset_slot(inline_slots_[i], cur_pid, self, tp)) {
        return v;
      }
    }
    if (overflow_head_.load(std::memory_order_acquire) != nullptr) {
      ScopedOverflowWalk walk(overflow_walkers_);
      for (Segment* seg = overflow_head_.load(std::memory_order_acquire); seg != nullptr;
           seg = seg->next.load(std::memory_order_acquire)) {
        for (size_t i = 0U; i != Segment::kCap; ++i) {
          if (PayloadT* v = match_or_reset_slot(seg->slots[i], cur_pid, self, tp)) {
            return v;
          }
        }
      }
    }
    return nullptr;
  }

  Slot inline_slots_[InlineCap]{};
  std::atomic<Segment*> overflow_head_{nullptr};
  std::atomic<uint32_t> overflow_walkers_{0U};
};

}  // namespace yukiihook::zero_tls

#if defined(__GNUC__) || defined(__clang__)
#pragma GCC visibility pop
#endif

#endif  // YUKIIHOOK_SRC_INTERNAL_ZERO_TLS_HPP_
