// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Rouyashiki <https://rouyashiki.org>

#if defined(__aarch64__)
#include <sys/auxv.h>
#endif

#include "engine/internal_state.hpp"

#if defined(__arm__)
extern "C" _Unwind_Reason_Code __gnu_unwind_frame(  // NOLINT(bugprone-reserved-identifier)
    _Unwind_Control_Block*, _Unwind_Context*);
#if defined(__ANDROID__)
extern "C" int unw_get_proc_info(void*, void*);
#else
extern "C" __attribute__((weak)) int unw_get_proc_info(void*, void*);
#endif
#endif

#pragma GCC visibility push(hidden)

#if defined(__aarch64__)
#if defined(__clang__)
#define YUKIIHOOK_ASM_GLOBAL_NO_HWASAN __attribute__((no_sanitize("hwaddress")))
#else
#define YUKIIHOOK_ASM_GLOBAL_NO_HWASAN
#endif
extern "C" {
YUKIIHOOK_ASM_GLOBAL_NO_HWASAN
__attribute__((visibility("hidden"), used,
               aligned(64))) uintptr_t yukiihook_a64_unwind_lr[kA64TotalUnwindSlots]{};
YUKIIHOOK_ASM_GLOBAL_NO_HWASAN
__attribute__((visibility("hidden"), used)) uint32_t yukiihook_a64_vec_caps = 0U;
YUKIIHOOK_ASM_GLOBAL_NO_HWASAN
__attribute__((visibility("hidden"), used)) uint32_t yukiihook_a64_active_full_sve_exits = 0U;
}  // extern "C"
#undef YUKIIHOOK_ASM_GLOBAL_NO_HWASAN
#elif defined(__arm__)
extern "C" {
__attribute__((visibility("hidden"), used)) uint32_t yukiihook_a32_vfp_mode = 0U;
__attribute__((visibility("hidden"), used, noinline)) uintptr_t
yukiihook_a32_deflector_lookup(uintptr_t return_key) noexcept {
  return yukiihook::arm32_deflector::lookup_or_fallback(return_key);
}
}  // extern "C"
#endif

namespace yukiihook::detail::engine_internal {

#if defined(__aarch64__) || defined(__arm__)
#if defined(__aarch64__)
#ifndef HWCAP_SVE
#define HWCAP_SVE (1UL << 22)
#endif
#ifndef HWCAP2_SME
#define HWCAP2_SME (1UL << 23)
#endif
#ifndef HWCAP2_SME_FA64
#define HWCAP2_SME_FA64 (1UL << 31)
#endif

std::atomic<uint32_t> g_a64_vec_caps_init_state{0U};

void ensure_a64_vec_caps_initialized() noexcept {
  if (g_a64_vec_caps_init_state.load(std::memory_order_acquire) == 2U) return;
  uint32_t expected = 0U;
  if (g_a64_vec_caps_init_state.compare_exchange_strong(expected, 1U, std::memory_order_acq_rel)) {
    const unsigned long hw1 = getauxval(AT_HWCAP);
    const unsigned long hw2 = getauxval(AT_HWCAP2);
    uint32_t caps = 0U;
#if YUKIIHOOK_ENABLE_SVE_PRESERVE
    if ((hw1 & HWCAP_SVE) != 0UL) caps |= 1U;
    if ((hw2 & HWCAP2_SME) != 0UL) caps |= 2U;
    if ((hw2 & HWCAP2_SME_FA64) != 0UL) caps |= 4U;
#else
    (void)hw1;
    (void)hw2;
#endif
    if (raw_sys::cpu_supports_mte()) caps |= 8U;
    __atomic_store_n(&yukiihook_a64_vec_caps, caps, __ATOMIC_RELEASE);
    g_a64_vec_caps_init_state.store(2U, std::memory_order_release);
    return;
  }
  while (g_a64_vec_caps_init_state.load(std::memory_order_acquire) != 2U) {
    raw_sys::sys_sched_yield();
  }
}

std::atomic<uint64_t> g_a64_unwind_bits[kA64UnwindBitWords]{};

void inc_a64_full_sve_exits() noexcept {
  __atomic_fetch_add(&yukiihook_a64_active_full_sve_exits, 1U, __ATOMIC_ACQ_REL);
}

void dec_a64_full_sve_exits() noexcept {
  uint32_t cur = __atomic_load_n(&yukiihook_a64_active_full_sve_exits, __ATOMIC_RELAXED);
  while (cur != 0U) {
    if (__atomic_compare_exchange_n(&yukiihook_a64_active_full_sve_exits, &cur, cur - 1U, true,
                                    __ATOMIC_RELEASE, __ATOMIC_RELAXED)) {
      break;
    }
  }
}

void mark_a64_unwind_slot_bit(int32_t slot) noexcept {
  if (slot < 0 || static_cast<uint32_t>(slot) >= kA64TotalUnwindSlots) return;
  const uint32_t word = static_cast<uint32_t>(slot) >> 6U;
  const uint64_t mask = uint64_t{1} << (static_cast<uint32_t>(slot) & 63U);
  g_a64_unwind_bits[word].fetch_or(mask, std::memory_order_relaxed);
}

void release_a64_unwind_slot_bit(int32_t slot) noexcept {
  if (slot < 0 || static_cast<uint32_t>(slot) >= kA64TotalUnwindSlots) return;
  const uint32_t word = static_cast<uint32_t>(slot) >> 6U;
  const uint64_t mask = uint64_t{1} << (static_cast<uint32_t>(slot) & 63U);
  g_a64_unwind_bits[word].fetch_and(~mask, std::memory_order_release);
}
#elif defined(__arm__)
std::atomic<uint32_t> g_a32_vfp_init_state{0U};

void ensure_a32_vfp_mode_initialized() noexcept {
  if (g_a32_vfp_init_state.load(std::memory_order_acquire) == 2U) return;
  uint32_t expected = 0U;
  if (g_a32_vfp_init_state.compare_exchange_strong(expected, 1U, std::memory_order_acq_rel)) {
    __atomic_store_n(&yukiihook_a32_vfp_mode, arm32_vfp_mode(), __ATOMIC_RELEASE);
    g_a32_vfp_init_state.store(2U, std::memory_order_release);
    return;
  }
  while (g_a32_vfp_init_state.load(std::memory_order_acquire) != 2U) {
    raw_sys::sys_sched_yield();
  }
}
#endif
#endif

#if defined(__aarch64__) || defined(__arm__)

void dispatch_vec_and_unwind_sanitize_after_fork_child() noexcept {
#if defined(__aarch64__)
  if (g_a64_vec_caps_init_state.load(std::memory_order_relaxed) == 1U) {
    g_a64_vec_caps_init_state.store(0U, std::memory_order_release);
  }
  for (size_t w = 0U; w != kA64UnwindBitWords; ++w) {
    g_a64_unwind_bits[w].store(0ULL, std::memory_order_relaxed);
  }
  __atomic_store_n(&yukiihook_a64_active_full_sve_exits, 0U, __ATOMIC_RELAXED);
#elif defined(__arm__)
  if (g_a32_vfp_init_state.load(std::memory_order_relaxed) == 1U) {
    g_a32_vfp_init_state.store(0U, std::memory_order_release);
  }
#endif
}
#endif

#if defined(__aarch64__)
[[nodiscard]] size_t compute_gcs_stack_copy_bytes(EngineThreadSlot* tslot,
                                                  uintptr_t caller_sp) noexcept {
  if (caller_sp == 0U) return 0U;
  uintptr_t vma_hi = 0U;
  if (tslot != nullptr && tslot->stack_vma_lo < tslot->stack_vma_hi &&
      caller_sp >= tslot->stack_vma_lo && caller_sp <= tslot->stack_vma_hi) {
    vma_hi = tslot->stack_vma_hi;
  } else {
    bounds_detail::ParsedVma vma{};
    if (bounds_detail::query_covering_vma(caller_sp, &vma) &&
        (vma.prot & (PROT_READ | PROT_WRITE)) == (PROT_READ | PROT_WRITE) &&
        caller_sp >= vma.begin && caller_sp <= vma.end) {
      vma_hi = vma.end;
      if (tslot != nullptr) {
        tslot->stack_vma_lo = vma.begin;
        tslot->stack_vma_hi = vma.end;
      }
    }
  }
  if (vma_hi <= caller_sp) return 0U;
  const size_t avail = static_cast<size_t>(vma_hi - caller_sp);
  const size_t clamped = avail < kGcsMaxStackArgWindow ? avail : kGcsMaxStackArgWindow;
  return clamped & ~size_t{15U};
}
#endif

#if defined(__aarch64__)
void flush_deferred_a64_unwind_slot(EngineThreadSlot* tslot) noexcept {
  if (tslot != nullptr && tslot->deferred_a64_unwind_slot_plus1 != 0U) {
    release_a64_unwind_slot_bit(static_cast<int32_t>(tslot->deferred_a64_unwind_slot_plus1 - 1U));
    tslot->deferred_a64_unwind_slot_plus1 = 0U;
  }
}

void free_a64_unwind_slot(EngineThreadSlot* tslot, int32_t slot, bool defer_for_step) noexcept {
  if (slot < 0 || static_cast<uint32_t>(slot) >= kA64TotalUnwindSlots) return;
  if (defer_for_step && tslot != nullptr) {
    flush_deferred_a64_unwind_slot(tslot);
    tslot->deferred_a64_unwind_slot_plus1 = static_cast<uint32_t>(slot) + 1U;
    return;
  }
  release_a64_unwind_slot_bit(slot);
}

[[nodiscard]] uintptr_t alloc_a64_unwind_exit(EngineThreadSlot* tslot, bool is_listener,
                                              uintptr_t caller_lr, int32_t* slot_out) noexcept {
  flush_deferred_a64_unwind_slot(tslot);
  const uint32_t first_word = is_listener ? kA64ProxyUnwindBitWords : 0U;
  if (first_word < kA64UnwindBitWords) {
    for (uint32_t w = first_word; w != first_word + kA64ProxyUnwindBitWords; ++w) {
      uint64_t cur = g_a64_unwind_bits[w].load(std::memory_order_relaxed);
      while (~cur != 0ULL) {
        const unsigned bit = static_cast<unsigned>(__builtin_ctzll(~cur));
        const uint64_t mask = uint64_t{1} << bit;
        if (g_a64_unwind_bits[w].compare_exchange_weak(cur, cur | mask, std::memory_order_acq_rel,
                                                       std::memory_order_relaxed)) {
          const uint32_t idx = (w * 64U) + bit;
          yukiihook_a64_unwind_lr[idx] = caller_lr;
          *slot_out = static_cast<int32_t>(idx);
          return reinterpret_cast<uintptr_t>(yukiihook_a64_unwind_slots_base) +
                 (static_cast<uintptr_t>(idx) * 16U) + 8U;
        }
      }
    }
  }
  *slot_out = -1;
#if YUKIIHOOK_ENABLE_LISTENER
  return is_listener ? reinterpret_cast<uintptr_t>(yukiihook_listener_exit_a64)
                     : reinterpret_cast<uintptr_t>(yukiihook_proxy_exit_a64);
#else
  (void)is_listener;
  return reinterpret_cast<uintptr_t>(yukiihook_proxy_exit_a64);
#endif
}
#endif

#if defined(__aarch64__) || defined(__arm__)
#if YUKIIHOOK_ENABLE_LISTENER || YUKIIHOOK_ENABLE_INSTRUMENT
void push_active_dispatch(EngineThreadSlot* tslot, uintptr_t frame_sp, InstrumentRecord* inst_rec,
                          ListenerTargetHub* enter_only_hub, uintptr_t leave_entry_sp,
                          uintptr_t leave_caller_lr, ListenerCallSlot* leave_overflow_slots,
                          void* enter_snap_heap, void* enter_leave_heap) noexcept {
  if (tslot == nullptr) return;
  const uint32_t new_depth = ++tslot->active_dispatch_depth;
  const ActiveDispatchFrame entry{frame_sp,        inst_rec,        enter_only_hub,
                                  leave_entry_sp,  leave_caller_lr, leave_overflow_slots,
                                  enter_snap_heap, enter_leave_heap};
  if (tslot->dispatch_stack.depth < ActiveDispatchStack::kCap &&
      tslot->dispatch_stack.overflow_top == nullptr) {
    const uint32_t d = tslot->dispatch_stack.depth;
    tslot->dispatch_stack.frames[d] = {};
    std::atomic_signal_fence(std::memory_order_release);
    tslot->dispatch_stack.depth = d + 1U;
    ++tslot->dispatch_stack.pushed_depth;
    std::atomic_signal_fence(std::memory_order_acq_rel);
    ActiveDispatchFrame& dst = tslot->dispatch_stack.frames[d];
    dst.inst_rec = entry.inst_rec;
    dst.enter_only_hub = entry.enter_only_hub;
    dst.leave_entry_sp = entry.leave_entry_sp;
    dst.leave_caller_lr = entry.leave_caller_lr;
    dst.leave_overflow_slots = entry.leave_overflow_slots;
    dst.enter_snap_heap = entry.enter_snap_heap;
    dst.enter_leave_heap = entry.enter_leave_heap;
    std::atomic_signal_fence(std::memory_order_release);
    dst.frame_sp = entry.frame_sp;
    std::atomic_signal_fence(std::memory_order_acq_rel);
    return;
  }
  ActiveDispatchOverflowChunk* top = tslot->dispatch_stack.overflow_top;
  if (top == nullptr || top->count >= ActiveDispatchOverflowChunk::kCap) {
    auto* next_chunk = arena::alloc_obj<ActiveDispatchOverflowChunk>();
    if (next_chunk == nullptr) {
      if (tslot->dispatch_stack.failed_push_count < ActiveDispatchStack::kMaxFailedPushes) {
        tslot->dispatch_stack.failed_pushes[tslot->dispatch_stack.failed_push_count++] = new_depth;
      }
      return;
    }
    next_chunk->frames[0] = entry;
    next_chunk->count = 1U;
    next_chunk->prev = top;
    std::atomic_signal_fence(std::memory_order_release);
    tslot->dispatch_stack.overflow_top = next_chunk;
    ++tslot->dispatch_stack.pushed_depth;
    return;
  }
  const uint32_t idx = top->count;
  top->frames[idx] = {};
  std::atomic_signal_fence(std::memory_order_release);
  top->count = idx + 1U;
  ++tslot->dispatch_stack.pushed_depth;
  std::atomic_signal_fence(std::memory_order_acq_rel);
  ActiveDispatchFrame& dst = top->frames[idx];
  dst.inst_rec = entry.inst_rec;
  dst.enter_only_hub = entry.enter_only_hub;
  dst.leave_entry_sp = entry.leave_entry_sp;
  dst.leave_caller_lr = entry.leave_caller_lr;
  dst.leave_overflow_slots = entry.leave_overflow_slots;
  dst.enter_snap_heap = entry.enter_snap_heap;
  dst.enter_leave_heap = entry.enter_leave_heap;
  std::atomic_signal_fence(std::memory_order_release);
  dst.frame_sp = entry.frame_sp;
  std::atomic_signal_fence(std::memory_order_acq_rel);
}

void clear_active_dispatch_enter_heaps(EngineThreadSlot* tslot, void* snap_heap,
                                       void* leave_heap) noexcept {
  if (tslot == nullptr || (snap_heap == nullptr && leave_heap == nullptr)) return;
  ActiveDispatchFrame* top = nullptr;
  if (ActiveDispatchOverflowChunk* oc = tslot->dispatch_stack.overflow_top) {
    if (oc->count != 0U) top = &oc->frames[oc->count - 1U];
  } else if (tslot->dispatch_stack.depth != 0U) {
    top = &tslot->dispatch_stack.frames[tslot->dispatch_stack.depth - 1U];
  }
  if (top == nullptr) return;
  if (snap_heap != nullptr && top->enter_snap_heap == snap_heap) top->enter_snap_heap = nullptr;
  if (leave_heap != nullptr && top->enter_leave_heap == leave_heap) top->enter_leave_heap = nullptr;
}

void pop_active_dispatch(EngineThreadSlot* tslot) noexcept {
  if (tslot == nullptr || tslot->active_dispatch_depth == 0U) return;
  const uint32_t cur_depth = tslot->active_dispatch_depth;
  --tslot->active_dispatch_depth;
  if (tslot->dispatch_stack.failed_push_count != 0U &&
      tslot->dispatch_stack.failed_pushes[tslot->dispatch_stack.failed_push_count - 1U] ==
          cur_depth) {
    --tslot->dispatch_stack.failed_push_count;
    return;
  }
  if (cur_depth > tslot->dispatch_stack.pushed_depth + tslot->dispatch_stack.failed_push_count) {
    return;
  }
  if (tslot->dispatch_stack.pushed_depth == 0U) return;
  --tslot->dispatch_stack.pushed_depth;
  if (ActiveDispatchOverflowChunk* top = tslot->dispatch_stack.overflow_top) {
    if (top->count <= 1U) {
      tslot->dispatch_stack.overflow_top = top->prev;
      std::atomic_signal_fence(std::memory_order_acq_rel);
      arena::free_obj(top);
    } else {
      const uint32_t next_cnt = top->count - 1U;
      top->frames[next_cnt] = {};
      std::atomic_signal_fence(std::memory_order_acq_rel);
      top->count = next_cnt;
    }
    return;
  }
  if (tslot->dispatch_stack.depth != 0U) {
    const uint32_t next_d = tslot->dispatch_stack.depth - 1U;
    tslot->dispatch_stack.frames[next_d] = {};
    std::atomic_signal_fence(std::memory_order_acq_rel);
    tslot->dispatch_stack.depth = next_d;
  }
}
#endif  // YUKIIHOOK_ENABLE_LISTENER || YUKIIHOOK_ENABLE_INSTRUMENT

[[nodiscard]] uintptr_t unwrap_genuine_caller_lr(const EngineThreadSlot& tslot, uintptr_t entry_sp,
                                                 uintptr_t candidate_lr,
                                                 uint64_t max_seq) noexcept {
  uint64_t proxy_seen = 0ULL;
#if YUKIIHOOK_ENABLE_LISTENER
  uint32_t listener_seen = 0U;
#endif
  uint64_t cur_max_seq = max_seq;
  uintptr_t cur = candidate_lr;
#if defined(__aarch64__)
  const uintptr_t asm_begin =
      reinterpret_cast<uintptr_t>(&yukiihook_asm_dispatch_begin) & ~uintptr_t{1};
  const uintptr_t asm_end =
      reinterpret_cast<uintptr_t>(&yukiihook_asm_dispatch_end) & ~uintptr_t{1};
  const uintptr_t pgcs_begin =
      reinterpret_cast<uintptr_t>(&yukiihook_proxy_dispatch_gcs_a64) & ~uintptr_t{1};
  const uintptr_t pgcs_end =
      reinterpret_cast<uintptr_t>(&yukiihook_proxy_dispatch_gcs_a64_end) & ~uintptr_t{1};
#if YUKIIHOOK_ENABLE_LISTENER
  const uintptr_t lgcs_begin =
      reinterpret_cast<uintptr_t>(&yukiihook_listener_dispatch_gcs_a64) & ~uintptr_t{1};
  const uintptr_t lgcs_end =
      reinterpret_cast<uintptr_t>(&yukiihook_listener_dispatch_gcs_a64_end) & ~uintptr_t{1};
#else
  const uintptr_t lgcs_begin = 0U;
  const uintptr_t lgcs_end = 0U;
#endif
#endif
  for (unsigned hop = 0U; hop < 96U && cur != 0U; ++hop) {
    const uintptr_t clean_cur = strip_pac_insn_ptr(cur) & ~uintptr_t{1};
    bool unwrapped = false;
    for (uint32_t i = tslot.proxy_stack.depth; i != 0U; --i) {
      const uint32_t idx = i - 1U;
      if (idx >= 64U || (proxy_seen & (uint64_t{1} << idx)) != 0ULL) continue;
      const ProxyShadowFrame& pf = tslot.proxy_stack.frames[idx];
      if (pf.entry_sp == entry_sp && pf.override_lr != 0U &&
          (pf.seq == 0ULL || pf.seq < cur_max_seq) &&
          (strip_pac_insn_ptr(pf.override_lr) & ~uintptr_t{1}) == clean_cur) {
        proxy_seen |= (uint64_t{1} << idx);
        if (pf.seq != 0ULL) cur_max_seq = pf.seq;
        cur = pf.caller_lr;
        unwrapped = true;
        break;
      }
    }
    if (unwrapped) continue;
#if YUKIIHOOK_ENABLE_LISTENER
    for (uint32_t i = tslot.listener_stack.depth; i != 0U; --i) {
      const uint32_t idx = i - 1U;
      if (idx >= 32U || (listener_seen & (uint32_t{1} << idx)) != 0U) continue;
      const ListenerShadowFrame& lf = tslot.listener_stack.frames[idx];
      if (lf.entry_sp == entry_sp && lf.override_lr != 0U &&
          (lf.seq == 0ULL || lf.seq < cur_max_seq) &&
          (strip_pac_insn_ptr(lf.override_lr) & ~uintptr_t{1}) == clean_cur) {
        listener_seen |= (uint32_t{1} << idx);
        if (lf.seq != 0ULL) cur_max_seq = lf.seq;
        cur = lf.caller_lr;
        unwrapped = true;
        break;
      }
    }
    if (unwrapped) continue;
#endif
#if defined(__aarch64__)
    const bool in_asm_dispatch =
        asm_begin < asm_end && clean_cur >= asm_begin && clean_cur < asm_end;
    if (in_asm_dispatch) {
      const bool in_pgcs = pgcs_begin < pgcs_end && clean_cur >= pgcs_begin && clean_cur < pgcs_end;
      const bool in_lgcs = lgcs_begin < lgcs_end && clean_cur >= lgcs_begin && clean_cur < lgcs_end;
      const bool allow_proxy = in_pgcs || !in_lgcs;
      bool best_is_listener = false;
      uint32_t best_idx = 0U;
      uintptr_t best_dist = UINTPTR_MAX;
      uint64_t best_seq = 0ULL;
      bool have_best = false;
      if (allow_proxy) {
        for (uint32_t i = tslot.proxy_stack.depth; i != 0U; --i) {
          const uint32_t idx = i - 1U;
          if (idx >= 64U || (proxy_seen & (uint64_t{1} << idx)) != 0ULL) continue;
          const ProxyShadowFrame& pf = tslot.proxy_stack.frames[idx];
          if (pf.override_lr == 0U && pf.gcs_frame_fp != 0U && pf.gcs_frame_fp >= entry_sp &&
              (pf.seq == 0ULL || pf.seq < cur_max_seq)) {
            const uintptr_t dist = pf.gcs_frame_fp - entry_sp;
            if (!have_best || dist < best_dist || (dist == best_dist && pf.seq > best_seq)) {
              have_best = true;
              best_is_listener = false;
              best_idx = idx;
              best_dist = dist;
              best_seq = pf.seq;
            }
          }
        }
      }
#if YUKIIHOOK_ENABLE_LISTENER
      const bool allow_listener = in_lgcs || !in_pgcs;
      if (allow_listener) {
        for (uint32_t i = tslot.listener_stack.depth; i != 0U; --i) {
          const uint32_t idx = i - 1U;
          if (idx >= 32U || (listener_seen & (uint32_t{1} << idx)) != 0U) continue;
          const ListenerShadowFrame& lf = tslot.listener_stack.frames[idx];
          if (lf.override_lr == 0U && lf.gcs_frame_fp != 0U && lf.gcs_frame_fp >= entry_sp &&
              (lf.seq == 0ULL || lf.seq < cur_max_seq)) {
            const uintptr_t dist = lf.gcs_frame_fp - entry_sp;
            if (!have_best || dist < best_dist || (dist == best_dist && lf.seq > best_seq)) {
              have_best = true;
              best_is_listener = true;
              best_idx = idx;
              best_dist = dist;
              best_seq = lf.seq;
            }
          }
        }
      }
#endif
      if (have_best) {
        if (best_seq != 0ULL) cur_max_seq = best_seq;
#if YUKIIHOOK_ENABLE_LISTENER
        if (best_is_listener) {
          listener_seen |= (uint32_t{1} << best_idx);
          cur = tslot.listener_stack.frames[best_idx].caller_lr;
        } else
#endif
        {
          (void)best_is_listener;
          proxy_seen |= (uint64_t{1} << best_idx);
          cur = tslot.proxy_stack.frames[best_idx].caller_lr;
        }
        continue;
      }
    }
#endif
    break;
  }
  return cur;
}

inline void spin_or_yield_wait(uint32_t spin) noexcept {
  if (spin < 64U) {
#if defined(__aarch64__) || defined(__arm__)
    asm volatile("yield" ::: "memory");
#else
    std::atomic_signal_fence(std::memory_order_seq_cst);
#endif
  } else {
    raw_sys::sys_sched_yield();
  }
}

inline void wait_for_active_count_below(const std::atomic<uint32_t>& counter, uint32_t self_calls,
                                        bool reclaim_listener_tls = false) noexcept {
  for (uint32_t spin = 0U; counter.load(std::memory_order_seq_cst) > self_calls; ++spin) {
    if ((spin & 63U) == 63U) {
      reclaim_dead_and_empty_thread_segments();
      if (reclaim_listener_tls) listener_reclaim_dead_tls_fallback_entries();
    }
    if ((spin & 255U) == 255U) {
      prune_peer_unwound_frames_via_quiesce();
    }
    spin_or_yield_wait(spin);
  }
}

void wait_for_proxy_callbacks(ProxyRecord* rec) noexcept {
  if (rec == nullptr) return;
  prune_current_thread_unwound_frames();
  uint32_t self_calls = 0U;
  if (const EngineThreadSlot* tslot = find_current_thread_slot()) {
    for (uint32_t i = 0U; i < tslot->proxy_stack.depth && i < 64U; ++i) {
      if (tslot->proxy_stack.frames[i].record == rec) ++self_calls;
    }
  }
  wait_for_active_count_below(rec->active_calls, self_calls);
}

void wait_for_instrument_callbacks(InstrumentRecord* rec) noexcept {
#if YUKIIHOOK_ENABLE_INSTRUMENT
  if (rec == nullptr) return;
  prune_current_thread_unwound_frames();
  uint32_t self_calls = 0U;
  if (const EngineThreadSlot* tslot = find_current_thread_slot()) {
    for (uint32_t i = 0U; i < tslot->dispatch_stack.depth && i < ActiveDispatchStack::kCap; ++i) {
      if (tslot->dispatch_stack.frames[i].inst_rec == rec) ++self_calls;
    }
    for (const ActiveDispatchOverflowChunk* oc = tslot->dispatch_stack.overflow_top; oc != nullptr;
         oc = oc->prev) {
      for (uint32_t i = 0U; i < oc->count && i < ActiveDispatchOverflowChunk::kCap; ++i) {
        if (oc->frames[i].inst_rec == rec) ++self_calls;
      }
    }
  }
  wait_for_active_count_below(rec->active_calls, self_calls);
#else
  (void)rec;
#endif
}

void wait_for_chain_pin_callbacks(ChainActivePin* pin) noexcept {
  if (pin == nullptr) return;
  prune_current_thread_unwound_frames();
  uint32_t self_calls = 0U;
  if (const EngineThreadSlot* tslot = find_current_thread_slot()) {
    for (uint32_t i = 0U; i < tslot->proxy_stack.depth && i < 64U; ++i) {
      const ProxyRecord* pr = tslot->proxy_stack.frames[i].record;
      if (pr != nullptr && pr->chain_pin == pin) ++self_calls;
    }
#if YUKIIHOOK_ENABLE_LISTENER
    for (uint32_t i = 0U; i < tslot->listener_stack.depth && i < 32U; ++i) {
      const ListenerTargetHub* hub = tslot->listener_stack.frames[i].hub;
      if (hub != nullptr && hub->chain_pin == pin) ++self_calls;
    }
    for (uint32_t i = 0U; i < tslot->dispatch_stack.depth && i < ActiveDispatchStack::kCap; ++i) {
      const ListenerTargetHub* hub = tslot->dispatch_stack.frames[i].enter_only_hub;
      if (hub != nullptr && hub->chain_pin == pin) ++self_calls;
    }
    for (const ActiveDispatchOverflowChunk* oc = tslot->dispatch_stack.overflow_top; oc != nullptr;
         oc = oc->prev) {
      for (uint32_t i = 0U; i < oc->count && i < ActiveDispatchOverflowChunk::kCap; ++i) {
        const ListenerTargetHub* hub = oc->frames[i].enter_only_hub;
        if (hub != nullptr && hub->chain_pin == pin) ++self_calls;
      }
    }
#endif
  }
  wait_for_active_count_below(pin->active_calls, self_calls);
}

void wait_for_listener_callbacks(yukiihook_c_listener* node) noexcept {
#if YUKIIHOOK_ENABLE_LISTENER
  if (node == nullptr) return;
  prune_current_thread_unwound_frames();
  uint32_t self_calls = listener_count_tls_fallback_callbacks(node);
  if (const EngineThreadSlot* tslot = find_current_thread_slot()) {
    for (const ActiveInvocationOverflowNode* ov = tslot->active_inv_stack.overflow_top;
         ov != nullptr; ov = ov->prev) {
      if (ov->frame.listener_node == node) ++self_calls;
    }
    for (uint32_t i = 0U; i < tslot->active_inv_stack.depth && i < ActiveInvocationStack::kCap;
         ++i) {
      if (tslot->active_inv_stack.frames[i].listener_node == node) ++self_calls;
    }
  }
  wait_for_active_count_below(node->active_callbacks, self_calls, true);
#else
  (void)node;
#endif
}

[[nodiscard]] bool alloc_dispatch_stub(void* record_or_hub, void* dispatch_fn, void** stub_out,
                                       bool* pooled_out, bool allow_mprotect_reuse,
                                       bool* indeterminate_out, bool thumb_callable,
                                       uint64_t* gen_out, PoolCommitMode commit_mode) noexcept {
  if (indeterminate_out != nullptr) *indeterminate_out = false;
  if (gen_out != nullptr) *gen_out = 0U;
  if (record_or_hub == nullptr || dispatch_fn == nullptr || stub_out == nullptr ||
      pooled_out == nullptr) {
    return false;
  }
  *stub_out = nullptr;
  *pooled_out = false;
  const pid_t tx_tid = (commit_mode == PoolCommitMode::kDeferToTx) ? raw_sys::sys_gettid() : 0;
#if defined(__aarch64__)
  (void)thumb_callable;
  uint8_t code[32]{};
  const uint32_t bti_jc = 0xd50324dfU;
  const uint32_t ldr_x17 = 0x58000071U;  // ldr x17, #12 (+16)
  const uint32_t ldr_x16 = 0x58000090U;  // ldr x16, #16 (+24)
  const uint32_t br_x16 = 0xd61f0200U;   // br x16
  const uint64_t rec_ptr = static_cast<uint64_t>(reinterpret_cast<uintptr_t>(record_or_hub));
  const uint64_t disp_ptr = static_cast<uint64_t>(reinterpret_cast<uintptr_t>(dispatch_fn));
  memcpy(code + 0U, &bti_jc, sizeof(bti_jc));
  memcpy(code + 4U, &ldr_x17, sizeof(ldr_x17));
  memcpy(code + 8U, &ldr_x16, sizeof(ldr_x16));
  memcpy(code + 12U, &br_x16, sizeof(br_x16));
  memcpy(code + 16U, &rec_ptr, sizeof(rec_ptr));
  memcpy(code + 24U, &disp_ptr, sizeof(disp_ptr));
  auto accept_fn = [](uintptr_t hint) { return (hint & 7U) == 0; };
  IslandSlot slot =
      island_pool().alloc_any(trampoline_protection(), accept_fn, allow_mprotect_reuse, tx_tid);
  bool commit_indeterminate = false;
  bool committed = slot && island_pool().commit_slot(slot, code, sizeof(code),
                                                     &commit_indeterminate, commit_mode);
  if (!committed && !commit_indeterminate && slot && !slot.is_fresh_page()) {
    slot.reset();
    slot = island_pool().alloc_any(trampoline_protection(), accept_fn, false, tx_tid);
    committed = slot && island_pool().commit_slot(slot, code, sizeof(code), &commit_indeterminate,
                                                  commit_mode);
  }
  if (!committed) {
    if (commit_indeterminate) {
      (void)slot.release();
      if (indeterminate_out != nullptr) *indeterminate_out = true;
    }
    return false;
  }
  *stub_out = slot.release(pooled_out, gen_out);
  return true;
#elif defined(__arm__)
  ensure_a32_vfp_mode_initialized();
  uint8_t code[16]{};
  const uint32_t rec_ptr = static_cast<uint32_t>(reinterpret_cast<uintptr_t>(record_or_hub));
  const uint32_t disp_ptr =
      static_cast<uint32_t>(reinterpret_cast<uintptr_t>(dispatch_fn) & ~uintptr_t{1});
  if (thumb_callable) {
    // T32: ldr.w r12, [pc, #4] (+8); ldr.w pc, [pc, #4] (+12)
    const uint16_t hw[4] = {0xf8dfU, 0xc004U, 0xf8dfU, 0xf004U};
    memcpy(code + 0U, hw, sizeof(hw));
  } else {
    const uint32_t insns[2] = {0xe59fc000U, 0xe59ff000U};  // ldr r12, [pc, #0]; ldr pc, [pc, #0]
    memcpy(code + 0U, insns, sizeof(insns));
  }
  memcpy(code + 8U, &rec_ptr, sizeof(rec_ptr));
  memcpy(code + 12U, &disp_ptr, sizeof(disp_ptr));
  auto accept_fn = [](uintptr_t hint) { return (hint & 3U) == 0; };
  IslandSlot slot =
      island_pool().alloc_any(PROT_READ | PROT_EXEC, accept_fn, allow_mprotect_reuse, tx_tid);
  bool commit_indeterminate = false;
  bool committed = slot && island_pool().commit_slot(slot, code, sizeof(code),
                                                     &commit_indeterminate, commit_mode);
  if (!committed && !commit_indeterminate && slot && !slot.is_fresh_page()) {
    slot.reset();
    slot = island_pool().alloc_any(PROT_READ | PROT_EXEC, accept_fn, false, tx_tid);
    committed = slot && island_pool().commit_slot(slot, code, sizeof(code), &commit_indeterminate,
                                                  commit_mode);
  }
  if (!committed) {
    if (commit_indeterminate) {
      (void)slot.release();
      if (indeterminate_out != nullptr) *indeterminate_out = true;
    }
    return false;
  }
  void* raw = slot.release(pooled_out, gen_out);
  *stub_out = thumb_callable ? reinterpret_cast<void*>(reinterpret_cast<uintptr_t>(raw) | 1U) : raw;
  return true;
#endif
}

[[nodiscard]] bool alloc_proxy_stub(ProxyRecord* record, void** stub_out, bool* pooled_out,
                                    bool allow_mprotect_reuse, bool* indeterminate_out,
                                    bool thumb_callable, uint64_t* gen_out,
                                    PoolCommitMode commit_mode) noexcept {
#if defined(__aarch64__)
  void* disp = (process_gcs_mode() == GcsMode::kEnabledStrict)
                   ? reinterpret_cast<void*>(yukiihook_proxy_dispatch_gcs_a64)
                   : reinterpret_cast<void*>(yukiihook_proxy_dispatch_a64);
#elif defined(__arm__)
  void* disp = reinterpret_cast<void*>(yukiihook_proxy_dispatch_a32);
#endif
  return alloc_dispatch_stub(record, disp, stub_out, pooled_out, allow_mprotect_reuse,
                             indeterminate_out, thumb_callable, gen_out, commit_mode);
}
#endif

}  // namespace yukiihook::detail::engine_internal

namespace yukiihook::detail {
using namespace engine_internal;

#if defined(__aarch64__) || defined(__arm__)
namespace {

struct ScopedProxyCallPin {
  ProxyRecord* rec;
  ChainActivePin* cpin;
  explicit ScopedProxyCallPin(ProxyRecord* r) noexcept
      : rec(r), cpin(__atomic_load_n(&r->chain_pin, __ATOMIC_ACQUIRE)) {
    rec->active_calls.fetch_add(1U, std::memory_order_seq_cst);
    if (cpin != nullptr) {
      cpin->active_calls.fetch_add(1U, std::memory_order_seq_cst);
    }
  }
  ScopedProxyCallPin(const ScopedProxyCallPin&) = delete;
  ScopedProxyCallPin& operator=(const ScopedProxyCallPin&) = delete;
  void transfer_to_shadow_frame() noexcept {
    rec = nullptr;
    cpin = nullptr;
  }
  ~ScopedProxyCallPin() noexcept {
    if (rec != nullptr) {
      if (cpin != nullptr) {
        cpin->active_calls.fetch_sub(1U, std::memory_order_release);
      }
      rec->active_calls.fetch_sub(1U, std::memory_order_release);
    }
  }
};

}  // namespace

extern "C" {

#if defined(__aarch64__)
YukiihookDispatchEnterResult proxy_enter_a64_impl(void* raw_record, uintptr_t caller_lr,
                                                  uintptr_t entry_sp, uintptr_t caller_fp,
                                                  uintptr_t gcs_frame_fp, bool is_gcs) noexcept {
  auto* rec = static_cast<ProxyRecord*>(raw_record);
  if (rec == nullptr) return {nullptr, 0U};
  if (in_internal_errno_access()) {
    void* bypass = rec->bypass_target.load(std::memory_order_acquire);
    return {bypass != nullptr ? bypass : rec->target.load(std::memory_order_acquire), 0U};
  }
  ScopedErrno errno_guard;

  ScopedProxyCallPin call_pin(rec);
  bool bypassed_flag = rec->bypassed.load(std::memory_order_seq_cst);
  void* target = rec->target.load(std::memory_order_seq_cst);
  if (!bypassed_flag && rec->bypassed.load(std::memory_order_seq_cst)) {
    bypassed_flag = true;
    target = rec->target.load(std::memory_order_seq_cst);
  }
  void* bypass = rec->bypass_target.load(std::memory_order_acquire);
  const bool is_bypassed = bypassed_flag || (bypass != nullptr && target == bypass);
  if (is_bypassed) {
    return {target, 0U};
  }
  EngineThreadSlot* tslot = get_or_alloc_thread_slot();
  if (tslot != nullptr) {
    (void)caller_fp;
    bool has_any_shadow = (tslot->proxy_stack.depth != 0U);
#if YUKIIHOOK_ENABLE_LISTENER
    has_any_shadow = has_any_shadow || tslot->listener_stack.depth != 0U ||
                     tslot->active_inv_stack.depth != 0U ||
                     tslot->active_inv_stack.overflow_top != nullptr;
#endif
#if YUKIIHOOK_ENABLE_LISTENER || YUKIIHOOK_ENABLE_INSTRUMENT
    has_any_shadow = has_any_shadow || tslot->dispatch_stack.depth != 0U ||
                     tslot->dispatch_stack.overflow_top != nullptr;
#endif
    if (has_any_shadow) {
      prune_current_thread_unwound_frames();
    } else if (tslot->bypassed_thunk_target != 0U) {
      prune_unwound_dispatch_frames(*tslot, entry_sp);
    }
    if (tslot->bypassed_thunk_target != 0U &&
        (tslot->bypassed_thunk_sp != entry_sp ||
         tslot->bypassed_thunk_target != (rec->target_address & ~uintptr_t{1}))) {
      tslot->bypassed_thunk_target = 0U;
      tslot->bypassed_thunk_sp = 0U;
      tslot->bypassed_thunk_lr = 0U;
    }
    auto record_bypass = [&]() noexcept {
      if (rec->target_address != 0U &&
          (rec->is_entry_hook || !rec->is_chain_subsequent.load(std::memory_order_acquire))) {
        tslot->bypassed_thunk_target = rec->target_address & ~uintptr_t{1};
        tslot->bypassed_thunk_sp = entry_sp;
        tslot->bypassed_thunk_lr = unwrap_genuine_caller_lr(*tslot, entry_sp, caller_lr);
      }
    };
    if (tslot->ignore_depth != 0U && bypass != nullptr &&
        rec->unignorable_downstream.load(std::memory_order_acquire) == 0U) {
      record_bypass();
      return {bypass, 0U};
    }
    if (rec->no_reentrant && !is_bypassed && bypass != nullptr) {
      for (uint32_t i = 0U; i != tslot->proxy_stack.depth; ++i) {
        if (tslot->proxy_stack.frames[i].record == rec) {
          record_bypass();
          return {bypass, 0U};
        }
      }
    }

    if (rec->need_exit && tslot->proxy_stack.depth >= 64U) {
      if (bypass != nullptr) {
        record_bypass();
        return {bypass, 0U};
      }
      return {target, 0U};
    }
    if (!rec->need_exit || tslot->proxy_stack.depth < 64U) {
      const CurrentHookContext prev = tslot->hook_ctx;
      const uintptr_t outer_lr = unwrap_genuine_caller_lr(*tslot, entry_sp, caller_lr);
      const bool pred_bypassed_here =
          rec->target_address != 0U &&
          tslot->bypassed_thunk_target == (rec->target_address & ~uintptr_t{1}) &&
          tslot->bypassed_thunk_sp == entry_sp;
      void* clean_caller = (rec->is_chain_subsequent.load(std::memory_order_acquire) &&
                            !pred_bypassed_here && prev.caller_address != nullptr)
                               ? prev.caller_address
                               : reinterpret_cast<void*>(strip_pac_insn_ptr(
                                     pred_bypassed_here ? tslot->bypassed_thunk_lr : outer_lr));
      if (!is_bypassed) {
        if (rec->has_closure) {
          tslot->hook_ctx = {rec->user_data, bypass, clean_caller};
        } else if (rec->need_exit) {
          tslot->hook_ctx = {nullptr, nullptr, clean_caller};
        } else {
          tslot->hook_ctx.caller_address = clean_caller;
        }
      }

      if (rec->need_exit) {
        ScopedShadowMut mut(tslot, raw_sys::sys_gettid());
        if (!mut.acquired || !tslot->proxy_stack.ensure_slot(tslot->proxy_stack.depth)) {
          tslot->hook_ctx = prev;
          if (bypass != nullptr) {
            record_bypass();
            return {bypass, 0U};
          }
          return {target, 0U};
        }
        int32_t slot = -1;
        const bool full_sve = rec->full_pcs != 0U;
        if (full_sve) inc_a64_full_sve_exits();
        const uintptr_t exit_addr =
            is_gcs ? 0U : alloc_a64_unwind_exit(tslot, false, caller_lr, &slot);
        uint64_t seq = ++tslot->next_shadow_seq;
        if (seq == 0ULL) seq = ++tslot->next_shadow_seq;
        if (pred_bypassed_here && !is_bypassed && rec->is_entry_hook) {
          tslot->bypassed_thunk_target = 0U;
        }
        const uint32_t frame_idx = tslot->proxy_stack.depth;
        tslot->proxy_stack.frames[frame_idx] = {};
        tslot->proxy_stack.frames[frame_idx].unwind_slot = -1;
        std::atomic_signal_fence(std::memory_order_release);
        tslot->proxy_stack.depth = frame_idx + 1U;
        std::atomic_signal_fence(std::memory_order_acq_rel);
        ProxyShadowFrame& pf = tslot->proxy_stack.frames[frame_idx];
        pf.record = rec;
        pf.caller_lr = caller_lr;
        pf.caller_fp = caller_fp;
        pf.caller_alt_fp = 0U;
        pf.override_lr = exit_addr;
        pf.seq = seq;
        pf.unwind_slot = slot;
        pf.full_sve = full_sve;
        pf.prev_ctx = prev;
        pf.gcs_frame_fp = is_gcs ? gcs_frame_fp : 0U;
        std::atomic_signal_fence(std::memory_order_release);
        pf.entry_sp = entry_sp;
        std::atomic_signal_fence(std::memory_order_acq_rel);
        call_pin.transfer_to_shadow_frame();
        if (is_gcs) {
          const size_t copy_bytes = compute_gcs_stack_copy_bytes(tslot, entry_sp);
          return {target, static_cast<uintptr_t>(copy_bytes & ~size_t{15U}) | uintptr_t{1U}};
        }
        const uintptr_t ret_override = (process_gcs_mode() == GcsMode::kEnabledWithPush)
                                           ? (exit_addr | kOverrideLrGcsPushmFlag)
                                           : exit_addr;
        return {target, ret_override};
      }
    }
  } else if ((rec->has_closure || rec->no_reentrant || rec->need_exit) && bypass != nullptr) {
    return {bypass, 0U};
  }
  return {target, 0U};
}

__attribute__((visibility("hidden"), used)) YukiihookDispatchEnterResult yukiihook_proxy_enter(
    void* raw_record, uintptr_t caller_lr, uintptr_t entry_sp, uintptr_t caller_fp) noexcept {
  return proxy_enter_a64_impl(raw_record, caller_lr, entry_sp, caller_fp, 0U, false);
}

__attribute__((visibility("hidden"), used)) YukiihookDispatchEnterResult
yukiihook_proxy_enter_gcs(void* raw_record, uintptr_t caller_lr, uintptr_t entry_sp,
                          uintptr_t caller_fp, uintptr_t gcs_frame_fp) noexcept {
  return proxy_enter_a64_impl(raw_record, caller_lr, entry_sp, caller_fp, gcs_frame_fp, true);
}

__attribute__((visibility("hidden"), used)) void yukiihook_proxy_exit_gcs(
    uintptr_t exit_sp) noexcept {
  (void)yukiihook_proxy_exit(exit_sp);
}
#elif defined(__arm__)
struct LocalUnwProcInfo {
  uint32_t start_ip;
  uint32_t end_ip;
  uint32_t lsda;
  uint32_t handler;
  uint32_t gp;
  uint32_t flags;
  uint32_t format;
  uint32_t unwind_info_size;
  uint32_t unwind_info;
  uint32_t extra;
};

[[nodiscard]] inline bool query_ehabi_proc_info(void* context, LocalUnwProcInfo* info) noexcept {
#if defined(__ANDROID__)
  return unw_get_proc_info(context, info) == 0;
#else
  return unw_get_proc_info != nullptr && unw_get_proc_info(context, info) == 0;
#endif
}

[[nodiscard]] _Unwind_Reason_Code finish_ehabi_unwind_step(_Unwind_State state,
                                                           _Unwind_Control_Block* ucbp,
                                                           _Unwind_Context* context, uint32_t vsp,
                                                           uint32_t caller_lr) noexcept {
  if (_Unwind_VRS_Set(context, _UVRSC_CORE, 14, _UVRSD_UINT32, &caller_lr) != _UVRSR_OK) {
    return _URC_FAILURE;
  }
  if (__gnu_unwind_frame(ucbp, context) != _URC_OK) return _URC_FAILURE;
  const uint32_t action = static_cast<uint32_t>(state) & static_cast<uint32_t>(_US_ACTION_MASK);
  if ((action == static_cast<uint32_t>(_US_UNWIND_FRAME_STARTING) ||
       action == static_cast<uint32_t>(_US_UNWIND_FRAME_RESUME)) &&
      vsp == ucbp->barrier_cache.sp) {
    LocalUnwProcInfo info{};
    if (query_ehabi_proc_info(context, &info) && info.handler != 0U) {
      ucbp->pr_cache.fnstart = info.start_ip;
      ucbp->pr_cache.ehtp = reinterpret_cast<_Unwind_EHT_Header*>(info.unwind_info);
      ucbp->pr_cache.additional = info.flags;
      using PersonalityFn =
          _Unwind_Reason_Code (*)(_Unwind_State, _Unwind_Control_Block*, _Unwind_Context*);
      return reinterpret_cast<PersonalityFn>(info.handler)(state, ucbp, context);
    }
  }
  return _URC_CONTINUE_UNWIND;
}

inline void update_ehabi_phase1_cursor(EngineThreadSlot* tslot, uint32_t action,
                                       _Unwind_Control_Block* ucbp, uintptr_t target_sp,
                                       uintptr_t next_lr, uint64_t matched_seq) noexcept {
  if (action != static_cast<uint32_t>(_US_VIRTUAL_UNWIND_FRAME)) {
    tslot->ehabi_phase1_ucbp = 0U;
    tslot->ehabi_phase1_max_seq = 0ULL;
    return;
  }
  const uintptr_t clean_next = next_lr & ~uintptr_t{1};
  const uintptr_t p_exit = reinterpret_cast<uintptr_t>(yukiihook_proxy_exit_a32) & ~uintptr_t{1};
#if YUKIIHOOK_ENABLE_LISTENER
  const uintptr_t l_exit = reinterpret_cast<uintptr_t>(yukiihook_listener_exit_a32) & ~uintptr_t{1};
#else
  const uintptr_t l_exit = 0U;
#endif
  if (clean_next == p_exit || (l_exit != 0U && clean_next == l_exit)) {
    tslot->ehabi_phase1_ucbp = reinterpret_cast<uintptr_t>(ucbp);
    tslot->ehabi_phase1_sp = target_sp;
    tslot->ehabi_phase1_expected_pc = clean_next;
    tslot->ehabi_phase1_max_seq = matched_seq;
  } else {
    tslot->ehabi_phase1_ucbp = 0U;
    tslot->ehabi_phase1_max_seq = 0ULL;
  }
}

__attribute__((visibility("hidden"), used)) _Unwind_Reason_Code yukiihook_proxy_ehabi_personality(
    _Unwind_State state, _Unwind_Control_Block* ucbp, _Unwind_Context* context) noexcept {
  if (ucbp == nullptr || context == nullptr) return _URC_FAILURE;
  EngineThreadSlot* tslot = find_current_thread_slot();
  if (tslot == nullptr) return _URC_FAILURE;
  uint32_t vsp = 0;
  if (_Unwind_VRS_Get(context, _UVRSC_CORE, 13, _UVRSD_UINT32, &vsp) != _UVRSR_OK) {
    return _URC_FAILURE;
  }
  const uint32_t action = static_cast<uint32_t>(state) & static_cast<uint32_t>(_US_ACTION_MASK);
  const uintptr_t p_exit = reinterpret_cast<uintptr_t>(yukiihook_proxy_exit_a32) & ~uintptr_t{1};
  const uint64_t max_seq =
      (action == static_cast<uint32_t>(_US_VIRTUAL_UNWIND_FRAME) &&
       tslot->ehabi_phase1_ucbp == reinterpret_cast<uintptr_t>(ucbp) &&
       tslot->ehabi_phase1_sp == static_cast<uintptr_t>(vsp) &&
       tslot->ehabi_phase1_expected_pc == p_exit && tslot->ehabi_phase1_max_seq != 0ULL)
          ? tslot->ehabi_phase1_max_seq
          : UINT64_MAX;
  int32_t match = -1;
  for (uint32_t i = tslot->proxy_stack.depth; i != 0U; --i) {
    const ProxyShadowFrame& cand = tslot->proxy_stack.frames[i - 1U];
    if (cand.entry_sp == static_cast<uintptr_t>(vsp) && cand.seq < max_seq) {
      match = static_cast<int32_t>(i - 1U);
      break;
    }
  }
  if (match < 0 && max_seq != UINT64_MAX) {
    for (uint32_t i = tslot->proxy_stack.depth; i != 0U; --i) {
      if (tslot->proxy_stack.frames[i - 1U].entry_sp == static_cast<uintptr_t>(vsp)) {
        match = static_cast<int32_t>(i - 1U);
        break;
      }
    }
  }
  if (match < 0) return _URC_FAILURE;
  while (match > 0 &&
         tslot->proxy_stack.frames[match - 1].entry_sp == static_cast<uintptr_t>(vsp) &&
         (tslot->proxy_stack.frames[match].caller_lr & ~uintptr_t{1}) ==
             (tslot->proxy_stack.frames[match - 1].override_lr & ~uintptr_t{1})) {
    --match;
  }
  const uint64_t matched_seq = tslot->proxy_stack.frames[match].seq;
  const uint32_t caller_lr = static_cast<uint32_t>(tslot->proxy_stack.frames[match].caller_lr);
  update_ehabi_phase1_cursor(tslot, action, ucbp, static_cast<uintptr_t>(vsp), caller_lr,
                             matched_seq);
  if (action == static_cast<uint32_t>(_US_UNWIND_FRAME_STARTING) ||
      action == static_cast<uint32_t>(_US_UNWIND_FRAME_RESUME)) {
    while (tslot->proxy_stack.depth > static_cast<uint32_t>(match)) {
      const uint32_t pop_idx = tslot->proxy_stack.depth - 1U;
      const ProxyShadowFrame popped = tslot->proxy_stack.frames[pop_idx];
      tslot->proxy_stack.depth = pop_idx;
      std::atomic_signal_fence(std::memory_order_acq_rel);
      tslot->proxy_stack.frames[pop_idx] = {};
      tslot->hook_ctx = popped.prev_ctx;
      if (popped.record != nullptr) {
        if (popped.record->chain_pin != nullptr) {
          popped.record->chain_pin->active_calls.fetch_sub(1U, std::memory_order_release);
        }
        popped.record->active_calls.fetch_sub(1U, std::memory_order_release);
      }
    }
  }
  return finish_ehabi_unwind_step(state, ucbp, context, vsp, caller_lr);
}

#if YUKIIHOOK_ENABLE_INSTRUMENT
__attribute__((visibility("hidden"), used)) _Unwind_Reason_Code
yukiihook_instrument_ehabi_personality(_Unwind_State state, _Unwind_Control_Block* ucbp,
                                       _Unwind_Context* context) noexcept {
  if (ucbp == nullptr || context == nullptr) return _URC_FAILURE;
  uint32_t r11_val = 0U;
  uint32_t r4_val = 0U;
  uint32_t vsp = 0U;
  if (_Unwind_VRS_Get(context, _UVRSC_CORE, 11, _UVRSD_UINT32, &r11_val) != _UVRSR_OK ||
      _Unwind_VRS_Get(context, _UVRSC_CORE, 4, _UVRSD_UINT32, &r4_val) != _UVRSR_OK ||
      _Unwind_VRS_Get(context, _UVRSC_CORE, 13, _UVRSD_UINT32, &vsp) != _UVRSR_OK) {
    return _URC_FAILURE;
  }
  if (r11_val == 0U || vsp > r11_val || r11_val - vsp > 1024U) return _URC_FAILURE;
  uint32_t saved_frame[10]{};
  if (!sig_guard::safe_read_bytes(static_cast<uintptr_t>(r11_val), saved_frame,
                                  sizeof(saved_frame))) {
    return _URC_FAILURE;
  }
  uint32_t rec_raw = 0U;
  InstrumentRecord* rec = nullptr;
  if (r4_val != 0U && vsp <= r4_val && r4_val <= r11_val &&
      sig_guard::safe_read_bytes(static_cast<uintptr_t>(r4_val) + 804U, &rec_raw,
                                 sizeof(rec_raw))) {
    rec = reinterpret_cast<InstrumentRecord*>(static_cast<uintptr_t>(rec_raw));
  }
  bool is_entry = true;
  uint32_t orig_pc = 0U;
  if (rec != nullptr) {
    uintptr_t rec_addr = 0U;
    bool rec_entry = true;
    if (sig_guard::safe_read_bytes(reinterpret_cast<uintptr_t>(&rec->address), &rec_addr,
                                   sizeof(rec_addr)) &&
        sig_guard::safe_read_bytes(reinterpret_cast<uintptr_t>(&rec->is_func_entry), &rec_entry,
                                   sizeof(rec_entry))) {
      orig_pc = static_cast<uint32_t>(rec_addr);
      is_entry = rec_entry;
    }
  }
  for (uint32_t reg = 4U; reg <= 11U; ++reg) {
    if (_Unwind_VRS_Set(context, _UVRSC_CORE, reg, _UVRSD_UINT32, &saved_frame[reg - 4U]) !=
        _UVRSR_OK) {
      return _URC_FAILURE;
    }
  }
  (void)_Unwind_VRS_Set(context, _UVRSC_CORE, 12, _UVRSD_UINT32, &saved_frame[8]);
  uint32_t orig_sp = r11_val + 40U;
  if (_Unwind_VRS_Set(context, _UVRSC_CORE, 13, _UVRSD_UINT32, &orig_sp) != _UVRSR_OK) {
    return _URC_FAILURE;
  }
  const uint32_t action = static_cast<uint32_t>(state) & static_cast<uint32_t>(_US_ACTION_MASK);
  if (action == static_cast<uint32_t>(_US_UNWIND_FRAME_STARTING) ||
      action == static_cast<uint32_t>(_US_UNWIND_FRAME_RESUME)) {
    if (EngineThreadSlot* tslot = find_current_thread_slot()) {
      prune_unwound_dispatch_frames(*tslot, static_cast<uintptr_t>(orig_sp));
    }
  }
  uint32_t resume_pc = (!is_entry && orig_pc != 0U) ? (orig_pc + 2U) : saved_frame[9];
  if (resume_pc == 0U) return _URC_FAILURE;
  (void)_Unwind_VRS_Set(context, _UVRSC_CORE, 14, _UVRSD_UINT32, &saved_frame[9]);
  if (_Unwind_VRS_Set(context, _UVRSC_CORE, 15, _UVRSD_UINT32, &resume_pc) != _UVRSR_OK) {
    return _URC_FAILURE;
  }
  if ((action == static_cast<uint32_t>(_US_UNWIND_FRAME_STARTING) ||
       action == static_cast<uint32_t>(_US_UNWIND_FRAME_RESUME)) &&
      orig_sp == ucbp->barrier_cache.sp) {
    LocalUnwProcInfo info{};
    if (query_ehabi_proc_info(context, &info) && info.handler != 0U) {
      ucbp->pr_cache.fnstart = info.start_ip;
      ucbp->pr_cache.ehtp = reinterpret_cast<_Unwind_EHT_Header*>(info.unwind_info);
      ucbp->pr_cache.additional = info.flags;
      using PersonalityFn =
          _Unwind_Reason_Code (*)(_Unwind_State, _Unwind_Control_Block*, _Unwind_Context*);
      return reinterpret_cast<PersonalityFn>(info.handler)(state, ucbp, context);
    }
  }
  return _URC_CONTINUE_UNWIND;
}
#endif

#if YUKIIHOOK_ENABLE_LISTENER
__attribute__((visibility("hidden"), used)) _Unwind_Reason_Code
yukiihook_listener_ehabi_personality(_Unwind_State state, _Unwind_Control_Block* ucbp,
                                     _Unwind_Context* context) noexcept {
  if (ucbp == nullptr || context == nullptr) return _URC_FAILURE;
  EngineThreadSlot* tslot = find_current_thread_slot();
  if (tslot == nullptr) return _URC_FAILURE;
  uint32_t vsp = 0;
  if (_Unwind_VRS_Get(context, _UVRSC_CORE, 13, _UVRSD_UINT32, &vsp) != _UVRSR_OK) {
    return _URC_FAILURE;
  }
  uint32_t cur_pc = 0U;
  (void)_Unwind_VRS_Get(context, _UVRSC_CORE, 15, _UVRSD_UINT32, &cur_pc);
  const uintptr_t exit_call_lo =
      reinterpret_cast<uintptr_t>(yukiihook_listener_exit_a32_call_begin) & ~uintptr_t{1};
  const uintptr_t exit_call_hi =
      reinterpret_cast<uintptr_t>(yukiihook_listener_exit_a32_call_end) & ~uintptr_t{1};
  const uintptr_t norm_pc = static_cast<uintptr_t>(cur_pc) & ~uintptr_t{1};
  const bool pc_in_exit_call =
      (exit_call_lo < exit_call_hi && norm_pc >= exit_call_lo && norm_pc <= exit_call_hi);
  uint32_t r4_val = 0U;
  uint32_t ctx_saved_sp = 0U;
  if (pc_in_exit_call) {
    (void)_Unwind_VRS_Get(context, _UVRSC_CORE, 4, _UVRSD_UINT32, &r4_val);
    if (r4_val != 0U && vsp <= r4_val && r4_val - vsp <= 16U) {
      if (!sig_guard::safe_read_bytes(static_cast<uintptr_t>(r4_val) + 68U, &ctx_saved_sp,
                                      sizeof(ctx_saved_sp)) ||
          ctx_saved_sp < r4_val + 816U || ctx_saved_sp > r4_val + 824U) {
        ctx_saved_sp = r4_val + 816U;
      }
    }
  }

  const uint32_t action = static_cast<uint32_t>(state) & static_cast<uint32_t>(_US_ACTION_MASK);
  const uintptr_t l_exit = reinterpret_cast<uintptr_t>(yukiihook_listener_exit_a32) & ~uintptr_t{1};
  uint64_t max_seq =
      (action == static_cast<uint32_t>(_US_VIRTUAL_UNWIND_FRAME) &&
       tslot->ehabi_phase1_ucbp == reinterpret_cast<uintptr_t>(ucbp) &&
       tslot->ehabi_phase1_sp == static_cast<uintptr_t>(vsp) &&
       tslot->ehabi_phase1_expected_pc == l_exit && tslot->ehabi_phase1_max_seq != 0ULL)
          ? tslot->ehabi_phase1_max_seq
          : UINT64_MAX;

  uint32_t target_entry_sp = vsp;
  bool from_on_leave = false;
  bool matched_dispatch_leave = false;
  uint32_t dispatch_leave_caller_lr = 0U;
  uint32_t matched_dispatch_pop_count = 0U;
  int32_t match = -1;
  // When unwinding out of an on_leave callback (ctx_saved_sp != 0), search dispatch_stack top-down
  // FIRST across all overflow chunks and inline frames so nested hook exceptions inside on_leave
  // and tail-call stacked on_leave frames always match their exact ActiveDispatchFrame.
  if (ctx_saved_sp != 0U) {
    const uintptr_t wanted_sp = static_cast<uintptr_t>(ctx_saved_sp);
    uint32_t scanned = 0U;
    for (ActiveDispatchOverflowChunk* oc = tslot->dispatch_stack.overflow_top; oc != nullptr;
         oc = oc->prev) {
      for (uint32_t i = oc->count; i != 0U; --i) {
        ++scanned;
        const ActiveDispatchFrame& df = oc->frames[i - 1U];
        if (df.leave_entry_sp == wanted_sp) {
          matched_dispatch_leave = true;
          from_on_leave = true;
          target_entry_sp = ctx_saved_sp;
          dispatch_leave_caller_lr = static_cast<uint32_t>(df.leave_caller_lr);
          matched_dispatch_pop_count = scanned;
          break;
        }
      }
      if (matched_dispatch_leave) break;
    }
    if (!matched_dispatch_leave) {
      for (uint32_t i = tslot->dispatch_stack.depth; i != 0U; --i) {
        ++scanned;
        const ActiveDispatchFrame& df = tslot->dispatch_stack.frames[i - 1U];
        if (df.leave_entry_sp == wanted_sp) {
          matched_dispatch_leave = true;
          from_on_leave = true;
          target_entry_sp = ctx_saved_sp;
          dispatch_leave_caller_lr = static_cast<uint32_t>(df.leave_caller_lr);
          matched_dispatch_pop_count = scanned;
          break;
        }
      }
    }
  }
  if (!matched_dispatch_leave) {
    for (uint32_t i = tslot->listener_stack.depth; i != 0U; --i) {
      const ListenerShadowFrame& lf = tslot->listener_stack.frames[i - 1U];
      const uintptr_t f_sp = lf.entry_sp;
      if (f_sp == static_cast<uintptr_t>(vsp) && lf.seq < max_seq) {
        match = static_cast<int32_t>(i - 1U);
        break;
      }
      if (ctx_saved_sp != 0U && f_sp == static_cast<uintptr_t>(ctx_saved_sp)) {
        match = static_cast<int32_t>(i - 1U);
        target_entry_sp = ctx_saved_sp;
        from_on_leave = true;
        break;
      }
    }
  }
  if (!matched_dispatch_leave && match < 0 && max_seq != UINT64_MAX) {
    for (uint32_t i = tslot->listener_stack.depth; i != 0U; --i) {
      if (tslot->listener_stack.frames[i - 1U].entry_sp == static_cast<uintptr_t>(vsp)) {
        match = static_cast<int32_t>(i - 1U);
        break;
      }
    }
  }
  if (match < 0 && !matched_dispatch_leave) return _URC_FAILURE;
  if (match >= 0) {
    while (match > 0 &&
           tslot->listener_stack.frames[match - 1].entry_sp ==
               static_cast<uintptr_t>(target_entry_sp) &&
           (tslot->listener_stack.frames[match].caller_lr & ~uintptr_t{1}) ==
               (tslot->listener_stack.frames[match - 1].override_lr & ~uintptr_t{1})) {
      --match;
    }
  }
  if (from_on_leave) {
    uint32_t saved_callee_regs[8]{};
    if (!sig_guard::safe_read_bytes(static_cast<uintptr_t>(r4_val) + 32U, saved_callee_regs,
                                    sizeof(saved_callee_regs))) {
      return _URC_FAILURE;
    }
    for (uint32_t reg = 4U; reg <= 11U; ++reg) {
      if (_Unwind_VRS_Set(context, _UVRSC_CORE, reg, _UVRSD_UINT32, &saved_callee_regs[reg - 4U]) !=
          _UVRSR_OK) {
        return _URC_FAILURE;
      }
    }
    if (_Unwind_VRS_Set(context, _UVRSC_CORE, 13, _UVRSD_UINT32, &target_entry_sp) != _UVRSR_OK) {
      return _URC_FAILURE;
    }
  }
  const uint64_t matched_seq =
      matched_dispatch_leave ? UINT64_MAX : tslot->listener_stack.frames[match].seq;
  const uint32_t caller_lr =
      matched_dispatch_leave ? dispatch_leave_caller_lr
                             : static_cast<uint32_t>(tslot->listener_stack.frames[match].caller_lr);
  update_ehabi_phase1_cursor(tslot, action, ucbp, static_cast<uintptr_t>(target_entry_sp),
                             caller_lr, matched_seq);
  if (action == static_cast<uint32_t>(_US_UNWIND_FRAME_STARTING) ||
      action == static_cast<uint32_t>(_US_UNWIND_FRAME_RESUME)) {
    auto pop_and_release_top_dispatch = [&]() noexcept {
      ActiveDispatchFrame df{};
      bool have_df = false;
      if (ActiveDispatchOverflowChunk* oc = tslot->dispatch_stack.overflow_top) {
        if (oc->count != 0U) {
          df = oc->frames[oc->count - 1U];
          have_df = true;
        }
      } else if (tslot->dispatch_stack.depth != 0U) {
        df = tslot->dispatch_stack.frames[tslot->dispatch_stack.depth - 1U];
        have_df = true;
      }
      pop_active_dispatch(tslot);
      if (!have_df) return;
      if (df.leave_overflow_slots != nullptr) arena::free_bytes(df.leave_overflow_slots);
      if (df.enter_snap_heap != nullptr) arena::free_bytes(df.enter_snap_heap);
      if (df.enter_leave_heap != nullptr) arena::free_bytes(df.enter_leave_heap);
      if (df.inst_rec != nullptr) {
        df.inst_rec->active_calls.fetch_sub(1U, std::memory_order_release);
      }
      if (df.enter_only_hub != nullptr) {
        if (df.enter_only_hub->chain_pin != nullptr) {
          df.enter_only_hub->chain_pin->active_calls.fetch_sub(1U, std::memory_order_release);
        }
        df.enter_only_hub->active_calls.fetch_sub(1U, std::memory_order_release);
      }
    };
    // Release active invocation callbacks above target_entry_sp so WAIT_CALLBACKS cannot hang.
    listener_prune_tls_fallback_invocation(*tslot, static_cast<uintptr_t>(target_entry_sp));
    while (ActiveInvocationOverflowNode* ov = tslot->active_inv_stack.overflow_top) {
      if (!is_frame_sp_unwound(*tslot, ov->frame.frame_sp,
                               static_cast<uintptr_t>(target_entry_sp))) {
        break;
      }
      yukiihook_c_listener* lnode = ov->frame.listener_node;
      tslot->active_inv_stack.overflow_top = ov->prev;
      std::atomic_signal_fence(std::memory_order_acq_rel);
      if (lnode != nullptr) {
        lnode->active_callbacks.fetch_sub(1U, std::memory_order_release);
      }
      arena::free_obj(ov);
    }
    if (tslot->active_inv_stack.overflow_top == nullptr) {
      while (tslot->active_inv_stack.depth != 0U) {
        const uint32_t next_inv_d = tslot->active_inv_stack.depth - 1U;
        const ActiveInvocationFrame inv_top = tslot->active_inv_stack.frames[next_inv_d];
        if (!is_frame_sp_unwound(*tslot, inv_top.frame_sp,
                                 static_cast<uintptr_t>(target_entry_sp))) {
          break;
        }
        yukiihook_c_listener* lnode = inv_top.listener_node;
        tslot->active_inv_stack.frames[next_inv_d] = {};
        std::atomic_signal_fence(std::memory_order_acq_rel);
        tslot->active_inv_stack.depth = next_inv_d;
        if (lnode != nullptr) {
          lnode->active_callbacks.fetch_sub(1U, std::memory_order_release);
        }
      }
    }
    if (matched_dispatch_leave) {
      for (uint32_t k = 0U; k != matched_dispatch_pop_count; ++k) {
        pop_and_release_top_dispatch();
      }
    } else {
      if (from_on_leave) pop_and_release_top_dispatch();
      while (tslot->listener_stack.depth > static_cast<uint32_t>(match)) {
        const uint32_t next_d = tslot->listener_stack.depth - 1U;
        ListenerShadowFrame popped = tslot->listener_stack.frames[next_d];
        tslot->listener_stack.frames[next_d].overflow_slots = nullptr;
        std::atomic_signal_fence(std::memory_order_acq_rel);
        tslot->listener_stack.depth = next_d;
        free_listener_frame_overflow(popped);
        if (popped.hub != nullptr) {
          if (popped.hub->chain_pin != nullptr) {
            popped.hub->chain_pin->active_calls.fetch_sub(1U, std::memory_order_release);
          }
          popped.hub->active_calls.fetch_sub(1U, std::memory_order_release);
        }
      }
    }
  }
  return finish_ehabi_unwind_step(state, ucbp, context, target_entry_sp, caller_lr);
}
#endif

__attribute__((visibility("hidden"),
               used)) uint64_t yukiihook_proxy_enter(void* raw_record, uintptr_t caller_lr,
                                                     uintptr_t entry_sp, uintptr_t caller_r11,
                                                     uintptr_t caller_r7) noexcept {
  auto* rec = static_cast<ProxyRecord*>(raw_record);
  if (rec == nullptr) return 0ULL;
  if (in_internal_errno_access()) {
    void* bypass = rec->bypass_target.load(std::memory_order_acquire);
    void* fb = bypass != nullptr ? bypass : rec->target.load(std::memory_order_acquire);
    return static_cast<uint64_t>(reinterpret_cast<uintptr_t>(fb));
  }
  ScopedErrno errno_guard;

  ScopedProxyCallPin call_pin(rec);
  bool bypassed_flag = rec->bypassed.load(std::memory_order_seq_cst);
  void* target = rec->target.load(std::memory_order_seq_cst);
  if (!bypassed_flag && rec->bypassed.load(std::memory_order_seq_cst)) {
    bypassed_flag = true;
    target = rec->target.load(std::memory_order_seq_cst);
  }
  void* bypass = rec->bypass_target.load(std::memory_order_acquire);
  const bool is_bypassed = bypassed_flag || (bypass != nullptr && target == bypass);
  const uint64_t low = static_cast<uint64_t>(reinterpret_cast<uintptr_t>(target));
  if (is_bypassed) {
    return low;
  }
  EngineThreadSlot* tslot = get_or_alloc_thread_slot();
  if (tslot != nullptr) {
    prune_unwound_dispatch_frames(*tslot, entry_sp);
    prune_unwound_proxy_frames(*tslot, entry_sp, caller_lr);
    prune_unwound_listener_frames(*tslot, entry_sp, caller_lr);
    if (tslot->bypassed_thunk_target != 0U &&
        (tslot->bypassed_thunk_sp != entry_sp ||
         tslot->bypassed_thunk_target != (rec->target_address & ~uintptr_t{1}))) {
      tslot->bypassed_thunk_target = 0U;
      tslot->bypassed_thunk_sp = 0U;
      tslot->bypassed_thunk_lr = 0U;
    }
    auto record_bypass = [&]() noexcept {
      if (rec->target_address != 0U &&
          (rec->is_entry_hook || !rec->is_chain_subsequent.load(std::memory_order_acquire))) {
        tslot->bypassed_thunk_target = rec->target_address & ~uintptr_t{1};
        tslot->bypassed_thunk_sp = entry_sp;
        tslot->bypassed_thunk_lr = unwrap_genuine_caller_lr(*tslot, entry_sp, caller_lr);
      }
    };
    if (tslot->ignore_depth != 0U && bypass != nullptr &&
        rec->unignorable_downstream.load(std::memory_order_acquire) == 0U) {
      record_bypass();
      return static_cast<uint64_t>(reinterpret_cast<uintptr_t>(bypass));
    }
    if (rec->no_reentrant && !is_bypassed && bypass != nullptr) {
      for (uint32_t i = 0U; i != tslot->proxy_stack.depth; ++i) {
        if (tslot->proxy_stack.frames[i].record == rec) {
          record_bypass();
          return static_cast<uint64_t>(reinterpret_cast<uintptr_t>(bypass));
        }
      }
    }

    if (rec->need_exit && tslot->proxy_stack.depth >= 64U) {
      if (bypass != nullptr) {
        record_bypass();
        return static_cast<uint64_t>(reinterpret_cast<uintptr_t>(bypass));
      }
      return low;
    }
    if (!rec->need_exit || tslot->proxy_stack.depth < 64U) {
      const CurrentHookContext prev = tslot->hook_ctx;
      const uintptr_t outer_lr = unwrap_genuine_caller_lr(*tslot, entry_sp, caller_lr);
      const bool pred_bypassed_here =
          rec->target_address != 0U &&
          tslot->bypassed_thunk_target == (rec->target_address & ~uintptr_t{1}) &&
          tslot->bypassed_thunk_sp == entry_sp;
      void* clean_caller = (rec->is_chain_subsequent.load(std::memory_order_acquire) &&
                            !pred_bypassed_here && prev.caller_address != nullptr)
                               ? prev.caller_address
                               : reinterpret_cast<void*>(strip_pac_insn_ptr(
                                     pred_bypassed_here ? tslot->bypassed_thunk_lr : outer_lr));
      if (!is_bypassed) {
        if (rec->has_closure) {
          tslot->hook_ctx = {rec->user_data, bypass, clean_caller};
        } else if (rec->need_exit) {
          tslot->hook_ctx = {nullptr, nullptr, clean_caller};
        } else {
          tslot->hook_ctx.caller_address = clean_caller;
        }
      }

      if (rec->need_exit) {
        ScopedShadowMut mut(tslot, raw_sys::sys_gettid());
        if (!mut.acquired || !tslot->proxy_stack.ensure_slot(tslot->proxy_stack.depth)) {
          tslot->hook_ctx = prev;
          if (bypass != nullptr) {
            record_bypass();
            return static_cast<uint64_t>(reinterpret_cast<uintptr_t>(bypass));
          }
          return low;
        }
        const uintptr_t exit_addr =
            reinterpret_cast<uintptr_t>(yukiihook_proxy_exit_a32) & ~uintptr_t{1};
        uint64_t seq = ++tslot->next_shadow_seq;
        if (seq == 0ULL) seq = ++tslot->next_shadow_seq;
        if (pred_bypassed_here && !is_bypassed && rec->is_entry_hook) {
          tslot->bypassed_thunk_target = 0U;
        }
        const uint32_t frame_idx = tslot->proxy_stack.depth;
        tslot->proxy_stack.frames[frame_idx] = {};
        tslot->proxy_stack.frames[frame_idx].unwind_slot = -1;
        std::atomic_signal_fence(std::memory_order_release);
        tslot->proxy_stack.depth = frame_idx + 1U;
        std::atomic_signal_fence(std::memory_order_acq_rel);
        ProxyShadowFrame& pf = tslot->proxy_stack.frames[frame_idx];
        pf.record = rec;
        pf.caller_lr = caller_lr;
        pf.caller_fp = caller_r11;
        pf.caller_alt_fp = caller_r7;
        pf.override_lr = exit_addr;
        pf.seq = seq;
        pf.unwind_slot = -1;
        pf.full_sve = false;
        pf.prev_ctx = prev;
        pf.gcs_frame_fp = 0U;
        std::atomic_signal_fence(std::memory_order_release);
        pf.entry_sp = entry_sp;
        std::atomic_signal_fence(std::memory_order_acq_rel);
        call_pin.transfer_to_shadow_frame();
        return low | (static_cast<uint64_t>(exit_addr) << 32U);
      }
    }
  } else if ((rec->has_closure || rec->no_reentrant || rec->need_exit) && bypass != nullptr) {
    return static_cast<uint64_t>(reinterpret_cast<uintptr_t>(bypass));
  }
  return low;
}
#endif

__attribute__((visibility("hidden"),
               used)) uintptr_t yukiihook_proxy_exit(uintptr_t raw_exit_sp) noexcept {
  ScopedErrno errno_guard;
  const uintptr_t exit_sp = sig_guard::detail::strip_tbi_addr(raw_exit_sp);
  const pid_t self_tid = raw_sys::sys_gettid();
  EngineThreadSlot* tslot = find_current_thread_slot();
  EngineThreadSlot* owner_slot = nullptr;
  ProxyShadowFrame frame;
  raw_sys::raw_zero_bytes(&frame, sizeof(frame));
  frame.unwind_slot = -1;

  auto try_pop_from_slot = [&](EngineThreadSlot& slot, bool allow_any_top) noexcept -> bool {
    void* free_ext = nullptr;
    bool matched = false;
    {
      ScopedShadowMut mut(&slot, self_tid);
      if (!mut.acquired || slot.proxy_stack.depth == 0U) return false;
      const uint32_t cur_depth = slot.proxy_stack.depth;
      uint32_t match_idx = cur_depth;
      if (allow_any_top && exit_sp == 0U) {
        match_idx = cur_depth - 1U;
      } else if (exit_sp != 0U) {
        for (uint32_t rem = cur_depth; rem != 0U; --rem) {
          const uint32_t idx = rem - 1U;
          if (sig_guard::detail::strip_tbi_addr(slot.proxy_stack.frames[idx].entry_sp) == exit_sp) {
            match_idx = idx;
            break;
          }
        }
      }
      if (match_idx < cur_depth) {
        raw_sys::raw_copy_bytes(&frame, &slot.proxy_stack.frames[match_idx], sizeof(frame));
        for (uint32_t k = match_idx; k + 1U < cur_depth; ++k) {
          raw_sys::raw_copy_bytes(&slot.proxy_stack.frames[k], &slot.proxy_stack.frames[k + 1U],
                                  sizeof(ProxyShadowFrame));
        }
        const uint32_t next_depth = cur_depth - 1U;
        ProxyShadowFrame& tail_ref = slot.proxy_stack.frames[next_depth];
        raw_sys::raw_zero_bytes(&tail_ref, sizeof(tail_ref));
        tail_ref.unwind_slot = -1;
        std::atomic_signal_fence(std::memory_order_acq_rel);
        slot.proxy_stack.depth = next_depth;
        if (match_idx == next_depth) {
          slot.hook_ctx = frame.prev_ctx;
        }
        if (slot.bypassed_thunk_target != 0U && frame.entry_sp >= slot.bypassed_thunk_sp) {
          slot.bypassed_thunk_target = 0U;
          slot.bypassed_thunk_sp = 0U;
          slot.bypassed_thunk_lr = 0U;
        }
        if (next_depth == 0U) {
          free_ext = slot.proxy_stack.detach_ext_raw();
        }
        matched = true;
      }
    }
    if (free_ext != nullptr) arena::free_bytes(free_ext);
    if (matched) owner_slot = &slot;
    return matched;
  };

  bool popped_ok = (tslot != nullptr && try_pop_from_slot(*tslot, true));
  if (!popped_ok && exit_sp != 0U) {
    g_thread_table.active_walkers.fetch_add(1U, std::memory_order_seq_cst);
    for (size_t i = 0U; i != EngineThreadTable::kInlineCap && !popped_ok; ++i) {
      EngineThreadSlot& s = g_thread_table.inline_slots[i];
      if (&s == tslot || s.load_owner_tid(std::memory_order_acquire) <= 0) continue;
      popped_ok = try_pop_from_slot(s, false);
    }
    for (EngineThreadSegment* seg = g_thread_table.overflow_head.load(std::memory_order_acquire);
         seg != nullptr && !popped_ok; seg = seg->next.load(std::memory_order_acquire)) {
      for (size_t i = 0U; i != EngineThreadSegment::kCap && !popped_ok; ++i) {
        EngineThreadSlot& s = seg->slots[i];
        if (&s == tslot || s.load_owner_tid(std::memory_order_acquire) <= 0) continue;
        popped_ok = try_pop_from_slot(s, false);
      }
    }
    g_thread_table.active_walkers.fetch_sub(1U, std::memory_order_release);
  }
  if (!popped_ok) return 0U;

#if defined(__aarch64__)
  if (owner_slot == tslot && tslot != nullptr) {
    free_a64_unwind_slot(tslot, frame.unwind_slot, false);
#if YUKIIHOOK_ENABLE_LISTENER
    if (tslot->proxy_stack.depth == 0U && tslot->listener_stack.depth == 0U)
#else
    if (tslot->proxy_stack.depth == 0U)
#endif
    {
      flush_deferred_a64_unwind_slot(tslot);
    }
  } else {
    release_a64_unwind_slot_bit(frame.unwind_slot);
  }
  if (frame.full_sve) dec_a64_full_sve_exits();
#endif
  if (frame.record != nullptr) {
    if (frame.record->chain_pin != nullptr) {
      frame.record->chain_pin->active_calls.fetch_sub(1U, std::memory_order_release);
    }
    frame.record->active_calls.fetch_sub(1U, std::memory_order_release);
  }
  return frame.caller_lr;
}
#if YUKIIHOOK_ENABLE_INSTRUMENT

static inline void zero_u64_words_no_simd(void* dst, size_t byte_len) noexcept {
  auto* p = static_cast<volatile uint64_t*>(dst);
  const size_t n = byte_len / sizeof(uint64_t);
  for (size_t i = 0U; i != n; ++i) {
    p[i] = 0ULL;
    __asm__ volatile("" ::: "memory");
  }
}

__attribute__((visibility("hidden"), used, noinline)) uintptr_t
yukiihook_instrument_invoke(void* raw_record, yukiihook_c_register_context* ctx) noexcept {
  auto* rec = static_cast<InstrumentRecord*>(raw_record);
  if (rec == nullptr || ctx == nullptr || in_internal_errno_access()) return 0U;
  const int saved_err = read_errno_no_recurse();
  ctx->struct_size = sizeof(*ctx);
  rec->active_calls.fetch_add(1U, std::memory_order_seq_cst);
  const uintptr_t orig_addr = rec->address;
#if defined(__aarch64__)
  ctx->arch = YUKIIHOOK_C_ARCH_ARM64;
  ctx->address = static_cast<uint64_t>(orig_addr);
  ctx->regs.arm64.pc = static_cast<uint64_t>(orig_addr);
  if (rec->no_simd != 0U) {
    zero_u64_words_no_simd(ctx->regs.arm64.q, sizeof(ctx->regs.arm64.q));
  }
#elif defined(__arm__)
  ctx->arch = YUKIIHOOK_C_ARCH_ARM32;
  ctx->address = static_cast<uint64_t>(orig_addr);
  ctx->regs.arm32.pc = static_cast<uint32_t>(orig_addr);
  const uint32_t vfp_mode = __atomic_load_n(&yukiihook_a32_vfp_mode, __ATOMIC_RELAXED);
  if (rec->no_simd != 0U || vfp_mode == 0U) {
    zero_u64_words_no_simd(ctx->regs.arm32.d, sizeof(ctx->regs.arm32.d));
  } else if (vfp_mode < 2U) {
    zero_u64_words_no_simd(&ctx->regs.arm32.d[16], 16U * sizeof(uint64_t));
  }
#endif
  EngineThreadSlot* tslot = get_or_alloc_thread_slot();
  if (tslot != nullptr) {
    prune_unwound_dispatch_frames(*tslot, reinterpret_cast<uintptr_t>(ctx));
#if defined(__aarch64__)
    const uintptr_t target_sp = static_cast<uintptr_t>(ctx->regs.arm64.sp);
    const uintptr_t target_fp = static_cast<uintptr_t>(ctx->regs.arm64.fp);
    const uintptr_t target_lr = static_cast<uintptr_t>(ctx->regs.arm64.lr);
    prune_unwound_proxy_frames(*tslot, target_sp, orig_addr, target_fp, target_lr, true, ctx);
#if YUKIIHOOK_ENABLE_LISTENER
    prune_unwound_listener_frames(*tslot, target_sp, orig_addr, target_fp, target_lr, true, ctx);
#endif
#elif defined(__arm__)
    const uintptr_t target_sp = static_cast<uintptr_t>(ctx->regs.arm32.sp);
    const uintptr_t target_lr = static_cast<uintptr_t>(ctx->regs.arm32.lr);
    prune_unwound_proxy_frames(*tslot, target_sp, target_lr);
#if YUKIIHOOK_ENABLE_LISTENER
    prune_unwound_listener_frames(*tslot, target_sp, target_lr);
#endif
#endif
  }
  bool reentered = false;
  if (rec->no_reentrant && tslot != nullptr) {
    const uint32_t inline_n = tslot->dispatch_stack.depth < ActiveDispatchStack::kCap
                                  ? tslot->dispatch_stack.depth
                                  : ActiveDispatchStack::kCap;
    for (uint32_t i = 0U; i != inline_n; ++i) {
      if (tslot->dispatch_stack.frames[i].inst_rec == rec) {
        reentered = true;
        break;
      }
    }
    for (const ActiveDispatchOverflowChunk* oc = tslot->dispatch_stack.overflow_top;
         !reentered && oc != nullptr; oc = oc->prev) {
      for (uint32_t i = 0U; i < oc->count && i < ActiveDispatchOverflowChunk::kCap; ++i) {
        if (oc->frames[i].inst_rec == rec) {
          reentered = true;
          break;
        }
      }
    }
  }
  const bool ignored = tslot != nullptr && tslot->ignore_depth != 0U;
  if (!ignored && !reentered && rec->active.load(std::memory_order_seq_cst) &&
      rec->callback != nullptr) {
    push_active_dispatch(tslot, reinterpret_cast<uintptr_t>(__builtin_frame_address(0)), rec,
                         nullptr);
    write_errno_no_recurse(saved_err);
    rec->callback(ctx, rec->user_data);
    pop_active_dispatch(tslot);
  }
  uintptr_t redirect_pc = 0U;
#if defined(__aarch64__)
  if (ctx->regs.arm64.pc != static_cast<uint64_t>(orig_addr)) {
    redirect_pc = static_cast<uintptr_t>(ctx->regs.arm64.pc);
  }
#elif defined(__arm__)
  if (ctx->regs.arm32.pc != static_cast<uint32_t>(orig_addr)) {
    redirect_pc = static_cast<uintptr_t>(ctx->regs.arm32.pc);
  }
#endif
  rec->active_calls.fetch_sub(1U, std::memory_order_release);
  write_errno_no_recurse(saved_err);
  return redirect_pc;
}
#endif
}  // extern "C"
#endif

void* get_current_hook_data() noexcept {
#if defined(__aarch64__) || defined(__arm__)
  prune_current_thread_unwound_frames();
#endif
  const EngineThreadSlot* tslot = find_current_thread_slot();
  return tslot != nullptr ? tslot->hook_ctx.user_data : nullptr;
}

void* get_current_original() noexcept {
#if defined(__aarch64__) || defined(__arm__)
  prune_current_thread_unwound_frames();
#endif
  const EngineThreadSlot* tslot = find_current_thread_slot();
  return tslot != nullptr ? tslot->hook_ctx.original : nullptr;
}

void* get_current_caller_address() noexcept {
#if defined(__aarch64__) || defined(__arm__)
  prune_current_thread_unwound_frames();
#endif
  const EngineThreadSlot* tslot = find_current_thread_slot();
  if (tslot == nullptr) return nullptr;
#if defined(__aarch64__) || defined(__arm__)
  if (tslot->proxy_stack.depth != 0U) {
    const ProxyShadowFrame& top = tslot->proxy_stack.frames[tslot->proxy_stack.depth - 1U];
    if (top.record != nullptr && top.record->is_chain_subsequent.load(std::memory_order_acquire) &&
        tslot->hook_ctx.caller_address != nullptr) {
      return reinterpret_cast<void*>(
          strip_pac_insn_ptr(reinterpret_cast<uintptr_t>(tslot->hook_ctx.caller_address)));
    }
  }
  for (uint32_t i = tslot->proxy_stack.depth; i != 0U; --i) {
    const ProxyShadowFrame& pf = tslot->proxy_stack.frames[i - 1U];
    if (pf.record != nullptr && pf.record->is_chain_subsequent.load(std::memory_order_acquire)) {
      continue;
    }
    return reinterpret_cast<void*>(
        strip_pac_insn_ptr(unwrap_genuine_caller_lr(*tslot, pf.entry_sp, pf.caller_lr, pf.seq)));
  }
#endif
  return reinterpret_cast<void*>(
      strip_pac_insn_ptr(reinterpret_cast<uintptr_t>(tslot->hook_ctx.caller_address)));
}

void ignore_current_thread() noexcept {
  if (EngineThreadSlot* tslot = get_or_alloc_thread_slot()) {
    ++tslot->ignore_depth;
  }
}

void unignore_current_thread() noexcept {
  if (EngineThreadSlot* tslot = find_current_thread_slot()) {
    if (tslot->ignore_depth != 0U) --tslot->ignore_depth;
  }
}

bool is_current_thread_ignored() noexcept {
  const EngineThreadSlot* tslot = find_current_thread_slot();
  return tslot != nullptr && tslot->ignore_depth != 0U;
}

}  // namespace yukiihook::detail

#pragma GCC visibility pop
