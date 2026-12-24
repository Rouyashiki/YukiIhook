// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Rouyashiki <https://rouyashiki.org>

#include "internal/trap_dispatch.hpp"

#if YUKIIHOOK_ENABLE_TRAP_FALLBACK

#include <sys/syscall.h>
#include <ucontext.h>

#include <atomic>
#include <cstddef>
#include <type_traits>

#include "internal/arena.hpp"
#include "internal/raw_sys.hpp"
#include "internal/sig_guard.hpp"

namespace yukiihook::trap_dispatch {

namespace detail {
namespace {

struct TrapSlot {
  // Even seq = quiescent snapshot; odd seq = writer mutating slot.
  std::atomic<uint32_t> seq{0U};
  // 0: empty, otherwise untagged trap PC.
  std::atomic<uintptr_t> trap_pc{0U};
  std::atomic<uintptr_t> landing_target{0U};
  std::atomic<uint64_t> generation{0ULL};
  std::atomic<uint32_t> clear_it{0U};
  std::atomic<uint32_t> bypassed{0U};
  std::atomic<uint32_t> grace_retries{0U};
  std::atomic<uint64_t> retired_ns{0ULL};
  bool prev_bypassed_saved = false;
  uintptr_t prev_bypassed_target = 0U;
  uint64_t prev_bypassed_gen = 0ULL;
  uint32_t prev_bypassed_clear_it = 0U;
};

struct TrapChunk {
  static constexpr size_t kCap = 256U;
  TrapSlot slots[kCap]{};
  std::atomic<TrapChunk*> next{nullptr};
};

struct TrapRegistry {
  arena::InternalMutex mutex{};
  std::atomic<bool> handler_installed{false};
  std::atomic<uint32_t> active_count{0U};
  std::atomic<uint32_t> bypassed_count{0U};
  std::atomic<uint32_t> has_entries{0U};
  std::atomic<uint32_t> in_handler{0U};
  std::atomic<pid_t> writer_tid{0};
  std::atomic<uint64_t> prev_gen{0ULL};
  std::atomic<uint64_t> last_unregister_ns{0ULL};
  std::atomic<bool> global_fallback{false};
  TrapChunk inline_chunk{};
};

static_assert(std::is_trivially_destructible_v<TrapRegistry>,
              "TrapRegistry must remain trivially destructible");

TrapRegistry& registry() noexcept {
  static TrapRegistry instance;
  return instance;
}

[[nodiscard]] uintptr_t normalize_trap_pc(uintptr_t pc) noexcept {
#if defined(__arm__)
  return pc & ~uintptr_t{1};
#else
  return pc;
#endif
}

[[nodiscard]] size_t hash_pc(uintptr_t pc) noexcept {
  uint64_t x = static_cast<uint64_t>(pc);
  x ^= x >> 33U;
  x *= 0xff51afd7ed558ccdULL;
  x ^= x >> 33U;
  return static_cast<size_t>(x);
}

[[nodiscard]] bool ensure_sigill_installed_locked(TrapRegistry& reg) noexcept {
  if (reg.handler_installed.load(std::memory_order_relaxed)) {
    return sig_guard::ensure_sigill_with_first_chance(&try_handle_trap_sigill);
  }
  if (!sig_guard::ensure_sigill_with_first_chance(&try_handle_trap_sigill)) {
    return false;
  }
  reg.handler_installed.store(true, std::memory_order_release);
  return true;
}

}  // namespace

bool try_handle_trap_sigill(int sig, siginfo_t* info, void* raw_uctx) noexcept {
  (void)sig;
  (void)info;
  TrapRegistry& reg = registry();
  reg.in_handler.fetch_add(1U, std::memory_order_seq_cst);
  if (raw_uctx != nullptr && reg.has_entries.load(std::memory_order_seq_cst) != 0U) {
    auto* uc = static_cast<ucontext_t*>(raw_uctx);
    uintptr_t fault_pc = 0U;
#if defined(__aarch64__) && defined(__linux__)
    fault_pc = static_cast<uintptr_t>(uc->uc_mcontext.pc);
#elif defined(__arm__) && defined(__linux__)
    fault_pc = static_cast<uintptr_t>(uc->uc_mcontext.arm_pc) & ~uintptr_t{1};
#elif defined(__x86_64__) && defined(__linux__)
    fault_pc = static_cast<uintptr_t>(uc->uc_mcontext.gregs[REG_RIP]);
#elif defined(__i386__) && defined(__linux__)
    fault_pc = static_cast<uintptr_t>(uc->uc_mcontext.gregs[REG_EIP]);
#endif
    if (fault_pc > 1U) {
      const pid_t self_tid = raw_sys::sys_gettid();
      const size_t base = hash_pc(fault_pc);
      for (TrapChunk* chunk = &reg.inline_chunk; chunk != nullptr;
           chunk = chunk->next.load(std::memory_order_acquire)) {
        for (size_t step = 0U; step != TrapChunk::kCap; ++step) {
          TrapSlot& slot = chunk->slots[(base + step) & (TrapChunk::kCap - 1U)];
          for (;;) {
            uintptr_t key = 0U;
            uintptr_t dst = 0U;
            uint32_t clear_it_val = 0U;
            uint32_t s1 = 0U;
            bool read_ok = false;
            for (unsigned tries = 0U;; ++tries) {
              s1 = slot.seq.load(std::memory_order_acquire);
              if ((s1 & 1U) != 0U) {
                if (self_tid > 0 && reg.writer_tid.load(std::memory_order_acquire) == self_tid) {
                  break;
                }
                if ((tries & 15U) == 15U) raw_sys::sys_sched_yield();
                continue;
              }
              key = slot.trap_pc.load(std::memory_order_relaxed);
              dst = slot.landing_target.load(std::memory_order_relaxed);
              clear_it_val = slot.clear_it.load(std::memory_order_relaxed);
              std::atomic_thread_fence(std::memory_order_acquire);
              if (slot.seq.load(std::memory_order_relaxed) == s1) {
                read_ok = true;
                break;
              }
              if ((tries & 15U) == 15U) raw_sys::sys_sched_yield();
            }
            if (!read_ok) break;
            if (key == 0U) {
              step = TrapChunk::kCap - 1U;
              break;
            }
            if (key == fault_pc) {
              if (dst != 0U) {
#if defined(__aarch64__) && defined(__linux__)
                (void)clear_it_val;
                uc->uc_mcontext.pc = static_cast<uint64_t>(dst);
                // Clear PSTATE.BTYPE (bits [11:10]) so indirect entry into a trapped BTI landing
                // resumes cleanly at landing_target via rt_sigreturn.
                uc->uc_mcontext.pstate &= ~uint64_t{0x00000c00U};
                reg.in_handler.fetch_sub(1U, std::memory_order_release);
                return true;
#elif defined(__arm__) && defined(__linux__)
                constexpr unsigned long kPsrTBit = 1UL << 5U;
                constexpr unsigned long kPsrItMask = 0x0600fc00UL;
                uc->uc_mcontext.arm_pc = static_cast<unsigned long>(dst & ~uintptr_t{1});
                if ((dst & 1U) != 0U)
                  uc->uc_mcontext.arm_cpsr |= kPsrTBit;
                else
                  uc->uc_mcontext.arm_cpsr &= ~kPsrTBit;
                if (clear_it_val != 0U) {
                  uc->uc_mcontext.arm_cpsr &= ~kPsrItMask;
                }
                reg.in_handler.fetch_sub(1U, std::memory_order_release);
                return true;
#elif defined(__x86_64__) && defined(__linux__)
                (void)clear_it_val;
                (void)raw_sys::raw_flush_icache_range(1U, 2U);
                uc->uc_mcontext.gregs[REG_RIP] = static_cast<greg_t>(dst);
                reg.in_handler.fetch_sub(1U, std::memory_order_release);
                return true;
#elif defined(__i386__) && defined(__linux__)
                (void)clear_it_val;
                (void)raw_sys::raw_flush_icache_range(1U, 2U);
                uc->uc_mcontext.gregs[REG_EIP] = static_cast<greg_t>(dst);
                reg.in_handler.fetch_sub(1U, std::memory_order_release);
                return true;
#endif
              }
              // Newly restored trap slot: allow in-flight kernel SIGILL deliveries to resume at
              // the restored instruction without reading XOM pages.
              uint32_t retries = slot.grace_retries.load(std::memory_order_acquire);
              while (retries != 0U) {
                if (slot.grace_retries.compare_exchange_weak(retries, retries - 1U,
                                                             std::memory_order_relaxed)) {
#if defined(__x86_64__) || defined(__i386__)
                  // Resume restored code only after this executing core has serialized.
                  (void)raw_sys::raw_flush_icache_range(1U, 2U);
#endif
                  reg.in_handler.fetch_sub(1U, std::memory_order_release);
                  return true;
                }
              }
              if (slot.seq.load(std::memory_order_acquire) != s1) {
                continue;
              }
            }
            break;
          }
        }
      }
    }
  }
  reg.in_handler.fetch_sub(1U, std::memory_order_release);
  return false;
}

}  // namespace detail

void sanitize_after_fork_child() noexcept {
  detail::TrapRegistry& reg = detail::registry();
  reg.mutex.reset_after_fork();
  reg.in_handler.store(0U, std::memory_order_release);
  reg.writer_tid.store(0, std::memory_order_release);
  for (detail::TrapChunk* chunk = &reg.inline_chunk; chunk != nullptr;
       chunk = chunk->next.load(std::memory_order_relaxed)) {
    for (size_t i = 0U; i != detail::TrapChunk::kCap; ++i) {
      detail::TrapSlot& slot = chunk->slots[i];
      const uint32_t s = slot.seq.load(std::memory_order_relaxed);
      if ((s & 1U) != 0U) {
        slot.seq.store(s + 1U, std::memory_order_release);
      }
    }
  }
}

void set_global_fallback(bool enabled) noexcept {
  detail::registry().global_fallback.store(enabled, std::memory_order_release);
}

bool get_global_fallback() noexcept {
  return detail::registry().global_fallback.load(std::memory_order_acquire);
}

bool register_trap(uintptr_t raw_pc, uintptr_t landing_target, bool clear_it_state,
                   uint64_t* out_gen) noexcept {
  if (out_gen != nullptr) *out_gen = 0ULL;
  const uintptr_t key_pc = detail::normalize_trap_pc(raw_pc);
  if (key_pc <= 1U || landing_target == 0U) return false;

  detail::TrapRegistry& reg = detail::registry();
  arena::LockGuard<arena::InternalMutex> lock(reg.mutex);
  if (!detail::ensure_sigill_installed_locked(reg)) return false;

  uint64_t assigned_gen = reg.prev_gen.fetch_add(1ULL, std::memory_order_relaxed) + 1ULL;
  if (assigned_gen == 0ULL) {
    assigned_gen = reg.prev_gen.fetch_add(1ULL, std::memory_order_relaxed) + 1ULL;
  }

  constexpr uint64_t kTombstoneReuseGraceNs = 50000000ULL;
  const uint64_t now_ns = raw_sys::sys_clock_monotonic_ns();
  const size_t base = detail::hash_pc(key_pc);
  detail::TrapSlot* first_free = nullptr;
  detail::TrapChunk* tail = &reg.inline_chunk;

  auto write_slot_seqlock = [&](detail::TrapSlot* s, uintptr_t pc, uintptr_t dst, uint64_t gen,
                                uint32_t clear_it_val) noexcept {
#if defined(__linux__) && \
    (defined(__aarch64__) || defined(__arm__) || defined(__x86_64__) || defined(__i386__))
    constexpr uint64_t kSyncMask = (uint64_t{1} << (SIGSEGV - 1)) | (uint64_t{1} << (SIGBUS - 1)) |
                                   (uint64_t{1} << (SIGILL - 1)) | (uint64_t{1} << (SIGFPE - 1)) |
                                   (uint64_t{1} << (SIGTRAP - 1)) | (uint64_t{1} << (SIGABRT - 1));
    const uint64_t block = ~kSyncMask;
    uint64_t prev_mask = 0ULL;
    const bool masked =
        raw_sys::raw_call6(__NR_rt_sigprocmask, 0U /* SIG_BLOCK */,
                           reinterpret_cast<uintptr_t>(&block),
                           reinterpret_cast<uintptr_t>(&prev_mask), sizeof(prev_mask)) == 0;
#endif
    reg.writer_tid.store(raw_sys::sys_gettid(), std::memory_order_release);
    uint32_t cur_seq = s->seq.load(std::memory_order_relaxed);
    if ((cur_seq & 1U) != 0U) ++cur_seq;
    s->seq.store(cur_seq + 1U, std::memory_order_release);
    std::atomic_thread_fence(std::memory_order_acq_rel);
    s->grace_retries.store(0U, std::memory_order_relaxed);
    s->retired_ns.store(0ULL, std::memory_order_relaxed);
    s->bypassed.store(0U, std::memory_order_relaxed);
    s->generation.store(gen, std::memory_order_relaxed);
    s->clear_it.store(clear_it_val, std::memory_order_relaxed);
    s->trap_pc.store(pc, std::memory_order_relaxed);
    s->landing_target.store(dst, std::memory_order_relaxed);
    s->seq.store(cur_seq + 2U, std::memory_order_release);
    reg.writer_tid.store(0, std::memory_order_release);
#if defined(__linux__) && \
    (defined(__aarch64__) || defined(__arm__) || defined(__x86_64__) || defined(__i386__))
    if (masked) {
      (void)raw_sys::raw_call6(__NR_rt_sigprocmask, 2U /* SIG_SETMASK */,
                               reinterpret_cast<uintptr_t>(&prev_mask), 0U, sizeof(prev_mask));
    }
#endif
  };

  for (detail::TrapChunk* chunk = &reg.inline_chunk; chunk != nullptr;
       chunk = chunk->next.load(std::memory_order_relaxed)) {
    tail = chunk;
    for (size_t step = 0U; step != detail::TrapChunk::kCap; ++step) {
      detail::TrapSlot& slot = chunk->slots[(base + step) & (detail::TrapChunk::kCap - 1U)];
      const uintptr_t cur = slot.trap_pc.load(std::memory_order_relaxed);
      if (cur == key_pc) {
        const bool was_inactive = slot.landing_target.load(std::memory_order_relaxed) == 0U;
        const bool was_bypassed =
            !was_inactive && slot.bypassed.load(std::memory_order_relaxed) != 0U;
        if (was_bypassed) {
          slot.prev_bypassed_saved = true;
          slot.prev_bypassed_target = slot.landing_target.load(std::memory_order_relaxed);
          slot.prev_bypassed_gen = slot.generation.load(std::memory_order_relaxed);
          slot.prev_bypassed_clear_it = slot.clear_it.load(std::memory_order_relaxed);
        } else {
          slot.prev_bypassed_saved = false;
          slot.prev_bypassed_target = 0U;
          slot.prev_bypassed_gen = 0ULL;
          slot.prev_bypassed_clear_it = 0U;
        }
        write_slot_seqlock(&slot, key_pc, landing_target, assigned_gen, clear_it_state ? 1U : 0U);
        reg.has_entries.store(1U, std::memory_order_release);
        if (was_inactive) reg.active_count.fetch_add(1U, std::memory_order_acq_rel);
        if (was_bypassed) {
          reg.bypassed_count.fetch_sub(1U, std::memory_order_acq_rel);
          if (chunk != &reg.inline_chunk) {
            bool any_bypassed = false;
            for (size_t k = 0U; k != detail::TrapChunk::kCap; ++k) {
              if (chunk->slots[k].bypassed.load(std::memory_order_relaxed) != 0U) {
                any_bypassed = true;
                break;
              }
            }
            if (!any_bypassed) arena::unmark_bypassed_pinned(chunk);
          }
        }
        if (out_gen != nullptr) *out_gen = assigned_gen;
        return true;
      }
      if (cur == 0U) {
        if (first_free == nullptr) first_free = &slot;
        break;
      }
      if (slot.landing_target.load(std::memory_order_relaxed) == 0U && first_free == nullptr) {
        const uint32_t gr = slot.grace_retries.load(std::memory_order_relaxed);
        const uint64_t rns = slot.retired_ns.load(std::memory_order_relaxed);
        const bool expired =
            gr == 0U || (rns != 0ULL && now_ns >= rns && now_ns - rns >= kTombstoneReuseGraceNs);
        if (expired) first_free = &slot;
      }
    }
  }

  if (first_free == nullptr) {
    auto* next_chunk = arena::alloc_obj<detail::TrapChunk>();
    if (next_chunk == nullptr) return false;
    first_free = &next_chunk->slots[base & (detail::TrapChunk::kCap - 1U)];
    write_slot_seqlock(first_free, key_pc, landing_target, assigned_gen, clear_it_state ? 1U : 0U);
    tail->next.store(next_chunk, std::memory_order_release);
    reg.has_entries.store(1U, std::memory_order_release);
    reg.active_count.fetch_add(1U, std::memory_order_acq_rel);
    if (out_gen != nullptr) *out_gen = assigned_gen;
    return true;
  }

  write_slot_seqlock(first_free, key_pc, landing_target, assigned_gen, clear_it_state ? 1U : 0U);
  reg.has_entries.store(1U, std::memory_order_release);
  reg.active_count.fetch_add(1U, std::memory_order_acq_rel);
  if (out_gen != nullptr) *out_gen = assigned_gen;
  return true;
}

bool redirect_trap(uintptr_t raw_pc, uintptr_t new_landing_target, uint64_t expected_gen) noexcept {
  const uintptr_t key_pc = detail::normalize_trap_pc(raw_pc);
  if (key_pc <= 1U || new_landing_target == 0U) return false;

  detail::TrapRegistry& reg = detail::registry();
  arena::LockGuard<arena::InternalMutex> lock(reg.mutex);
  const size_t base = detail::hash_pc(key_pc);
  for (detail::TrapChunk* chunk = &reg.inline_chunk; chunk != nullptr;
       chunk = chunk->next.load(std::memory_order_relaxed)) {
    for (size_t step = 0U; step != detail::TrapChunk::kCap; ++step) {
      detail::TrapSlot& slot = chunk->slots[(base + step) & (detail::TrapChunk::kCap - 1U)];
      const uintptr_t cur = slot.trap_pc.load(std::memory_order_relaxed);
      if (cur == 0U) break;
      if (cur == key_pc && slot.landing_target.load(std::memory_order_relaxed) != 0U) {
        if (expected_gen != 0ULL &&
            slot.generation.load(std::memory_order_relaxed) != expected_gen) {
          return false;
        }
        // Single release store atomically redirects handlers without an odd-seqlock window.
        slot.landing_target.store(new_landing_target, std::memory_order_release);
        return true;
      }
    }
  }
  return false;
}

void commit_trap(uintptr_t raw_pc, uint64_t expected_gen) noexcept {
  const uintptr_t key_pc = detail::normalize_trap_pc(raw_pc);
  if (key_pc <= 1U) return;
  detail::TrapRegistry& reg = detail::registry();
  arena::LockGuard<arena::InternalMutex> lock(reg.mutex);
  const size_t base = detail::hash_pc(key_pc);
  for (detail::TrapChunk* chunk = &reg.inline_chunk; chunk != nullptr;
       chunk = chunk->next.load(std::memory_order_relaxed)) {
    for (size_t step = 0U; step != detail::TrapChunk::kCap; ++step) {
      detail::TrapSlot& slot = chunk->slots[(base + step) & (detail::TrapChunk::kCap - 1U)];
      const uintptr_t cur = slot.trap_pc.load(std::memory_order_relaxed);
      if (cur == 0U) break;
      if (cur == key_pc) {
        if (expected_gen != 0ULL &&
            slot.generation.load(std::memory_order_relaxed) != expected_gen) {
          return;
        }
        slot.prev_bypassed_saved = false;
        slot.prev_bypassed_target = 0U;
        slot.prev_bypassed_gen = 0ULL;
        slot.prev_bypassed_clear_it = 0U;
        return;
      }
    }
  }
}

void unregister_trap(uintptr_t raw_pc, uint64_t expected_gen, bool restore_prev_bypassed) noexcept {
  const uintptr_t key_pc = detail::normalize_trap_pc(raw_pc);
  if (key_pc <= 1U) return;

  detail::TrapRegistry& reg = detail::registry();
  arena::LockGuard<arena::InternalMutex> lock(reg.mutex);
  const size_t base = detail::hash_pc(key_pc);
  for (detail::TrapChunk* chunk = &reg.inline_chunk; chunk != nullptr;
       chunk = chunk->next.load(std::memory_order_relaxed)) {
    for (size_t step = 0U; step != detail::TrapChunk::kCap; ++step) {
      detail::TrapSlot& slot = chunk->slots[(base + step) & (detail::TrapChunk::kCap - 1U)];
      const uintptr_t cur = slot.trap_pc.load(std::memory_order_relaxed);
      if (cur == 0U) break;
      if (cur == key_pc) {
        if (expected_gen != 0ULL &&
            slot.generation.load(std::memory_order_relaxed) != expected_gen) {
          return;
        }
        if (restore_prev_bypassed && slot.prev_bypassed_saved && slot.prev_bypassed_target != 0U) {
          const uintptr_t prev_target = slot.prev_bypassed_target;
          const uint64_t prev_gen = slot.prev_bypassed_gen;
          const uint32_t prev_clear_it = slot.prev_bypassed_clear_it;
          slot.prev_bypassed_saved = false;
          slot.prev_bypassed_target = 0U;
          slot.prev_bypassed_gen = 0ULL;
          slot.prev_bypassed_clear_it = 0U;
#if defined(__linux__) && \
    (defined(__aarch64__) || defined(__arm__) || defined(__x86_64__) || defined(__i386__))
          constexpr uint64_t kSyncMaskRestore =
              (uint64_t{1} << (SIGSEGV - 1)) | (uint64_t{1} << (SIGBUS - 1)) |
              (uint64_t{1} << (SIGILL - 1)) | (uint64_t{1} << (SIGFPE - 1)) |
              (uint64_t{1} << (SIGTRAP - 1)) | (uint64_t{1} << (SIGABRT - 1));
          const uint64_t block_r = ~kSyncMaskRestore;
          uint64_t prev_mask_r = 0ULL;
          const bool masked_r =
              raw_sys::raw_call6(__NR_rt_sigprocmask, 0U /* SIG_BLOCK */,
                                 reinterpret_cast<uintptr_t>(&block_r),
                                 reinterpret_cast<uintptr_t>(&prev_mask_r), sizeof(block_r)) == 0;
#endif
          reg.writer_tid.store(raw_sys::sys_gettid(), std::memory_order_release);
          uint32_t cur_seq = slot.seq.load(std::memory_order_relaxed);
          if ((cur_seq & 1U) != 0U) ++cur_seq;
          slot.seq.store(cur_seq + 1U, std::memory_order_release);
          std::atomic_thread_fence(std::memory_order_acq_rel);
          slot.grace_retries.store(0U, std::memory_order_relaxed);
          slot.retired_ns.store(0ULL, std::memory_order_relaxed);
          const uint32_t prev_byp_r = slot.bypassed.exchange(1U, std::memory_order_relaxed);
          slot.generation.store(prev_gen, std::memory_order_relaxed);
          slot.clear_it.store(prev_clear_it, std::memory_order_relaxed);
          slot.trap_pc.store(key_pc, std::memory_order_relaxed);
          slot.landing_target.store(prev_target, std::memory_order_relaxed);
          slot.seq.store(cur_seq + 2U, std::memory_order_release);
          reg.writer_tid.store(0, std::memory_order_release);
#if defined(__linux__) && \
    (defined(__aarch64__) || defined(__arm__) || defined(__x86_64__) || defined(__i386__))
          if (masked_r) {
            (void)raw_sys::raw_call6(__NR_rt_sigprocmask, 2U /* SIG_SETMASK */,
                                     reinterpret_cast<uintptr_t>(&prev_mask_r), 0U,
                                     sizeof(prev_mask_r));
          }
#endif
          if (prev_byp_r == 0U) {
            reg.bypassed_count.fetch_add(1U, std::memory_order_acq_rel);
          }
          if (chunk != &reg.inline_chunk) arena::mark_bypassed_pinned(chunk);
          return;
        }
        slot.prev_bypassed_saved = false;
        slot.prev_bypassed_target = 0U;
        slot.prev_bypassed_gen = 0ULL;
        slot.prev_bypassed_clear_it = 0U;
        const uint64_t now = raw_sys::sys_clock_monotonic_ns();
#if defined(__linux__) && \
    (defined(__aarch64__) || defined(__arm__) || defined(__x86_64__) || defined(__i386__))
        constexpr uint64_t kSyncMask =
            (uint64_t{1} << (SIGSEGV - 1)) | (uint64_t{1} << (SIGBUS - 1)) |
            (uint64_t{1} << (SIGILL - 1)) | (uint64_t{1} << (SIGFPE - 1)) |
            (uint64_t{1} << (SIGTRAP - 1)) | (uint64_t{1} << (SIGABRT - 1));
        const uint64_t block = ~kSyncMask;
        uint64_t prev_mask = 0ULL;
        const bool masked =
            raw_sys::raw_call6(__NR_rt_sigprocmask, 0U /* SIG_BLOCK */,
                               reinterpret_cast<uintptr_t>(&block),
                               reinterpret_cast<uintptr_t>(&prev_mask), sizeof(prev_mask)) == 0;
#endif
        reg.writer_tid.store(raw_sys::sys_gettid(), std::memory_order_release);
        uint32_t cur_seq = slot.seq.load(std::memory_order_relaxed);
        if ((cur_seq & 1U) != 0U) ++cur_seq;
        slot.seq.store(cur_seq + 1U, std::memory_order_release);
        std::atomic_thread_fence(std::memory_order_acq_rel);
        const uint32_t prev_byp = slot.bypassed.exchange(0U, std::memory_order_relaxed);
        slot.grace_retries.store(64U, std::memory_order_relaxed);
        slot.retired_ns.store(now, std::memory_order_relaxed);
        const uintptr_t prev_dst = slot.landing_target.exchange(0U, std::memory_order_acq_rel);
        slot.seq.store(cur_seq + 2U, std::memory_order_release);
        reg.writer_tid.store(0, std::memory_order_release);
#if defined(__linux__) && \
    (defined(__aarch64__) || defined(__arm__) || defined(__x86_64__) || defined(__i386__))
        if (masked) {
          (void)raw_sys::raw_call6(__NR_rt_sigprocmask, 2U /* SIG_SETMASK */,
                                   reinterpret_cast<uintptr_t>(&prev_mask), 0U, sizeof(prev_mask));
        }
#endif
        reg.last_unregister_ns.store(now, std::memory_order_release);
        if (prev_dst != 0U) {
          reg.active_count.fetch_sub(1U, std::memory_order_acq_rel);
          if (prev_byp != 0U) {
            reg.bypassed_count.fetch_sub(1U, std::memory_order_acq_rel);
            if (chunk != &reg.inline_chunk) {
              bool any_bypassed = false;
              for (size_t k = 0U; k != detail::TrapChunk::kCap; ++k) {
                if (chunk->slots[k].bypassed.load(std::memory_order_relaxed) != 0U) {
                  any_bypassed = true;
                  break;
                }
              }
              if (!any_bypassed) arena::unmark_bypassed_pinned(chunk);
            }
          }
        }
        return;
      }
    }
  }
}

void mark_trap_bypassed(uintptr_t raw_pc, uint64_t expected_gen, bool bypassed) noexcept {
  const uintptr_t key_pc = detail::normalize_trap_pc(raw_pc);
  if (key_pc <= 1U) return;
  detail::TrapRegistry& reg = detail::registry();
  arena::LockGuard<arena::InternalMutex> lock(reg.mutex);
  const size_t base = detail::hash_pc(key_pc);
  for (detail::TrapChunk* chunk = &reg.inline_chunk; chunk != nullptr;
       chunk = chunk->next.load(std::memory_order_relaxed)) {
    for (size_t step = 0U; step != detail::TrapChunk::kCap; ++step) {
      detail::TrapSlot& slot = chunk->slots[(base + step) & (detail::TrapChunk::kCap - 1U)];
      const uintptr_t cur = slot.trap_pc.load(std::memory_order_relaxed);
      if (cur == 0U) break;
      if (cur == key_pc && slot.landing_target.load(std::memory_order_relaxed) != 0U) {
        if (expected_gen != 0ULL &&
            slot.generation.load(std::memory_order_relaxed) != expected_gen) {
          return;
        }
        if (bypassed) {
          slot.prev_bypassed_saved = false;
          slot.prev_bypassed_target = 0U;
          slot.prev_bypassed_gen = 0ULL;
          slot.prev_bypassed_clear_it = 0U;
          if (slot.bypassed.exchange(1U, std::memory_order_relaxed) == 0U) {
            reg.bypassed_count.fetch_add(1U, std::memory_order_acq_rel);
          }
          if (chunk != &reg.inline_chunk) {
            arena::mark_bypassed_pinned(chunk);
          }
        } else {
          if (slot.bypassed.exchange(0U, std::memory_order_relaxed) != 0U) {
            reg.bypassed_count.fetch_sub(1U, std::memory_order_acq_rel);
          }
          if (chunk != &reg.inline_chunk) {
            bool any_bypassed = false;
            for (size_t k = 0U; k != detail::TrapChunk::kCap; ++k) {
              if (chunk->slots[k].bypassed.load(std::memory_order_relaxed) != 0U) {
                any_bypassed = true;
                break;
              }
            }
            if (!any_bypassed) arena::unmark_bypassed_pinned(chunk);
          }
        }
        return;
      }
    }
  }
}

void drain_trap_tombstones(bool immediate_if_quiesced, uint64_t grace_ns) noexcept {
  detail::TrapRegistry& reg = detail::registry();
  if (reg.active_count.load(std::memory_order_acquire) != 0U ||
      reg.has_entries.load(std::memory_order_acquire) == 0U ||
      reg.in_handler.load(std::memory_order_acquire) != 0U) {
    return;
  }
  arena::LockGuard<arena::InternalMutex> lock(reg.mutex);
  if (reg.active_count.load(std::memory_order_relaxed) != 0U ||
      reg.in_handler.load(std::memory_order_acquire) != 0U) {
    return;
  }
  if (!immediate_if_quiesced && grace_ns != 0ULL) {
    const uint64_t last_unreg = reg.last_unregister_ns.load(std::memory_order_acquire);
    const uint64_t now = raw_sys::sys_clock_monotonic_ns();
    if (last_unreg != 0ULL && now >= last_unreg && now - last_unreg < grace_ns) {
      return;
    }
  }
  reg.has_entries.store(0U, std::memory_order_seq_cst);
  while (reg.in_handler.load(std::memory_order_seq_cst) != 0U) {
    raw_sys::sys_sched_yield();
  }
  detail::TrapChunk* extra = reg.inline_chunk.next.exchange(nullptr, std::memory_order_acq_rel);
  for (size_t i = 0U; i != detail::TrapChunk::kCap; ++i) {
    reg.inline_chunk.slots[i].landing_target.store(0U, std::memory_order_relaxed);
    reg.inline_chunk.slots[i].bypassed.store(0U, std::memory_order_relaxed);
    reg.inline_chunk.slots[i].grace_retries.store(0U, std::memory_order_relaxed);
    reg.inline_chunk.slots[i].trap_pc.store(0U, std::memory_order_release);
  }
  while (extra != nullptr) {
    detail::TrapChunk* next = extra->next.load(std::memory_order_relaxed);
    arena::free_obj(extra);
    extra = next;
  }
}

bool handlers_idle() noexcept {
  return detail::registry().in_handler.load(std::memory_order_acquire) == 0U;
}

bool trap_idle() noexcept {
  const detail::TrapRegistry& reg = detail::registry();
  return reg.active_count.load(std::memory_order_acquire) ==
         reg.bypassed_count.load(std::memory_order_acquire);
}

bool trap_has_active_or_bypassed() noexcept {
  const detail::TrapRegistry& reg = detail::registry();
  return reg.active_count.load(std::memory_order_acquire) != 0U ||
         reg.bypassed_count.load(std::memory_order_acquire) != 0U;
}

bool trap_strictly_empty() noexcept {
  detail::TrapRegistry& reg = detail::registry();
  arena::LockGuard<arena::InternalMutex> lock(reg.mutex);
  if (reg.active_count.load(std::memory_order_acquire) != 0U ||
      reg.bypassed_count.load(std::memory_order_acquire) != 0U ||
      reg.has_entries.load(std::memory_order_acquire) != 0U ||
      reg.in_handler.load(std::memory_order_acquire) != 0U ||
      reg.inline_chunk.next.load(std::memory_order_acquire) != nullptr) {
    return false;
  }
  reg.handler_installed.store(false, std::memory_order_release);
  return true;
}

}  // namespace yukiihook::trap_dispatch

#endif  // YUKIIHOOK_ENABLE_TRAP_FALLBACK
