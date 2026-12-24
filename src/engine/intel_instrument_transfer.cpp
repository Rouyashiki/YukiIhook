// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Rouyashiki <https://rouyashiki.org>

#include "internal/intel_instrument_transfer.hpp"

#include "engine/internal_state.hpp"
#include "internal/bounds.hpp"
#include "internal/sig_guard.hpp"

#if defined(__linux__) && (defined(__x86_64__) || defined(__i386__)) && YUKIIHOOK_ENABLE_INSTRUMENT
#pragma GCC visibility push(hidden)

#if defined(__x86_64__)
extern "C" {
__attribute__((used, aligned(64))) uintptr_t yukiihook_x64_instrument_transfer_sp[256]{};
__attribute__((used, aligned(64))) uintptr_t yukiihook_x64_instrument_transfer_pc[256]{};
__attribute__((used, aligned(64))) uint32_t yukiihook_x64_static_transfer_handoff = 0U;
void yukiihook_x64_instrument_transfer_stubs_begin() noexcept;
void yukiihook_x64_instrument_transfer_stubs_end() noexcept;
}

asm(".pushsection .text.yukiihook_x64_instrument_transfers,\"ax\",@progbits\n"
    ".hidden yukiihook_x64_instrument_transfer_sp\n"
    ".hidden yukiihook_x64_instrument_transfer_pc\n"
    ".globl yukiihook_x64_instrument_transfer_stubs_begin\n"
    ".hidden yukiihook_x64_instrument_transfer_stubs_begin\n"
    ".type yukiihook_x64_instrument_transfer_stubs_begin,@function\n"
    ".balign 32\n"
    "yukiihook_x64_instrument_transfer_stubs_begin:\n"
    ".set .Lyh_it_slot,0\n"
    ".macro YH_X64_TRANSFER_SLOT\n"
    ".byte 0xf3,0x0f,0x1e,0xfa\n"
    // The dispatcher jumped through this private word below the red zone.
    // A growing caller stack must not retain it as a live slot reference.
    "movq $0,(%rsp)\n"
    "movq yukiihook_x64_instrument_transfer_sp+8*.Lyh_it_slot(%rip),%rsp\n"
    ".byte 0x3e,0xf2\n"
    "jmp *yukiihook_x64_instrument_transfer_pc+8*.Lyh_it_slot(%rip)\n"
    ".balign 32,0xcc\n"
    ".set .Lyh_it_slot,.Lyh_it_slot+1\n"
    ".endm\n"
    ".rept 256\n"
    "YH_X64_TRANSFER_SLOT\n"
    ".endr\n"
    ".globl yukiihook_x64_instrument_transfer_stubs_end\n"
    ".hidden yukiihook_x64_instrument_transfer_stubs_end\n"
    "yukiihook_x64_instrument_transfer_stubs_end:\n"
    ".size "
    "yukiihook_x64_instrument_transfer_stubs_begin,.-yukiihook_x64_instrument_transfer_stubs_"
    "begin\n"
    ".popsection\n");
#else
extern "C" {
__attribute__((used, aligned(64))) uint32_t yukiihook_x86_dynamic_transfer_handoff = 0U;
}
#endif

namespace yukiihook::detail::engine_internal {
struct IntelInstrumentTransfer {
  IntelInstrumentTransfer* next = nullptr;
  uintptr_t target = 0U;
  uintptr_t stack = 0U;
  void* code = nullptr;
  uint64_t generation = 0U;
  uint64_t seq = 0U;
  bool absolute_stack = false;
  bool pooled = false;
  bool usable = false;
};

namespace {
struct CurrentThreadStackScanContext {
  uintptr_t self_fp = 0U;
  uintptr_t cur_vma_hi = 0U;
  uintptr_t pthread_lo = 0U;
  uintptr_t pthread_hi = 0U;
  bool have_cur_vma = false;
  bool altstack_unknown_primary = false;
};

__attribute__((noinline)) bool range_has_unaligned_inverted_ref(uintptr_t scan_lo,
                                                                uintptr_t scan_hi, uintptr_t inv_lo,
                                                                uintptr_t inv_hi) noexcept {
  if (scan_lo >= scan_hi || scan_hi - scan_lo < sizeof(uintptr_t) || inv_lo <= inv_hi) {
    return false;
  }
  bool found = false;
  raw_sys::ScopedMteTagCheckOverride mte_tco;
  const bool ok = sig_guard::guarded_run([scan_lo, scan_hi, inv_lo, inv_hi, &found]() noexcept {
    for (uintptr_t p = scan_lo; p <= scan_hi - sizeof(uintptr_t); ++p) {
      const uintptr_t inv_w = ~raw_sys::raw_load_untagged_uptr(p);
      if (inv_w <= inv_lo && inv_w > inv_hi) {
        found = true;
        return;
      }
    }
  });
  return !ok || found;
}

CurrentThreadStackScanContext capture_current_thread_stack_scan(uintptr_t self_fp) noexcept {
  CurrentThreadStackScanContext ctx{};
  ctx.self_fp = self_fp;
  bool on_alt = false;
  const bool on_altstack = raw_sys::sys_query_sigaltstack(nullptr, nullptr, &on_alt) && on_alt;
  bounds_detail::ParsedVma cur_vma{};
  if (bounds_detail::query_covering_vma(self_fp, &cur_vma) && self_fp < cur_vma.end) {
    const uintptr_t vma_hi = raw_sys::clamp_stack_vma_end(cur_vma.begin, cur_vma.end, self_fp);
    constexpr size_t kMaxCurrentStackScan = 1U << 20U;
    ctx.cur_vma_hi =
        (vma_hi - self_fp > kMaxCurrentStackScan) ? (self_fp + kMaxCurrentStackScan) : vma_hi;
    ctx.have_cur_vma = true;
  }
  const EngineThreadSlot* self_slot = find_current_thread_slot(true);
  if (self_slot != nullptr) {
    const uintptr_t p_lo = self_slot->pthread_stack_begin.load(std::memory_order_acquire);
    const uintptr_t raw_p_hi = self_slot->pthread_stack_end.load(std::memory_order_acquire);
    if (p_lo < raw_p_hi) {
      const uintptr_t p_hi = raw_sys::clamp_stack_vma_end(p_lo, raw_p_hi, p_lo);
      constexpr size_t kMaxPrimaryStackScan = 8U << 20U;
      ctx.pthread_lo = (p_hi - p_lo > kMaxPrimaryStackScan) ? (p_hi - kMaxPrimaryStackScan) : p_lo;
      ctx.pthread_hi = p_hi;
    }
  }
  if (on_altstack && ctx.pthread_lo >= ctx.pthread_hi) {
    ctx.altstack_unknown_primary = true;
  }
  return ctx;
}

bool current_thread_references_inverted_range(const CurrentThreadStackScanContext& ctx,
                                              uintptr_t inv_lo, uintptr_t inv_hi) noexcept {
  if (ctx.altstack_unknown_primary) return true;
  if (alloc_detail::current_stack_references_inverted_range(inv_lo, inv_hi, ctx.self_fp)) {
    return true;
  }
  if (!ctx.have_cur_vma ||
      range_has_unaligned_inverted_ref(ctx.self_fp, ctx.cur_vma_hi, inv_lo, inv_hi)) {
    return true;
  }
  if (ctx.pthread_lo < ctx.pthread_hi &&
      !(ctx.self_fp >= ctx.pthread_lo && ctx.self_fp < ctx.pthread_hi)) {
    if (range_has_unaligned_inverted_ref(ctx.pthread_lo, ctx.pthread_hi, inv_lo, inv_hi)) {
      return true;
    }
  }
  return false;
}

bool wait_handoff_zero(uint32_t* word, pid_t start_pid) noexcept {
  constexpr uint32_t kMaxWaitSpins = 65536U;
  for (uint32_t spin = 0U; __atomic_load_n(word, __ATOMIC_ACQUIRE) != 0U; ++spin) {
    if (raw_sys::sys_getpid() != start_pid || spin >= kMaxWaitSpins) return false;
    if (spin < 64U)
      asm volatile("pause" ::: "memory");
    else
      raw_sys::sys_sched_yield();
  }
  return true;
}

#if defined(__x86_64__)
constexpr size_t kX64StaticTransferSlots = 256U;
constexpr size_t kX64StaticTransferStride = 32U;
constexpr size_t kX64MaxSlotsPerThread = 4U;

arena::InternalMutex g_x64_reclaim_mutex{};
arena::InternalMutex g_x64_transfer_mutex{};
pid_t g_x64_slot_owner[kX64StaticTransferSlots]{};
uint64_t g_x64_slot_seq[kX64StaticTransferSlots]{};
uint64_t g_x64_next_seq = 0U;

IntelInstrumentTransferResult acquire_x64_static_transfer(InstrumentRecord* record,
                                                          uintptr_t target,
                                                          uintptr_t desired_stack) noexcept {
  const pid_t self_pid = raw_sys::sys_getpid();
  const pid_t self_tid = raw_sys::sys_gettid();
  if (self_pid <= 0 || self_tid <= 0) return {};
  const uintptr_t stubs_base =
      reinterpret_cast<uintptr_t>(&yukiihook_x64_instrument_transfer_stubs_begin);
  // Scan callers (including interrupted transfers), excluding our own spilled slot bounds.
  const uintptr_t self_fp = reinterpret_cast<uintptr_t>(__builtin_frame_address(0));
  CurrentThreadStackScanContext stack_scan{};
  bool have_stack_scan = false;
  auto self_slot_referenced = [&](size_t idx) noexcept -> bool {
    const uintptr_t s_lo = stubs_base + idx * kX64StaticTransferStride;
    const uintptr_t s_hi = s_lo + kX64StaticTransferStride;
    return current_thread_references_inverted_range(stack_scan, ~s_lo, ~s_hi);
  };
  auto try_select_locked = [&](bool* out_need_stack_scan,
                               IntelInstrumentTransferResult* out_res) noexcept -> bool {
    auto handoff = [&](size_t i) noexcept -> IntelInstrumentTransferResult {
      g_x64_slot_seq[i] = ++g_x64_next_seq;
      __atomic_fetch_add(&yukiihook_x64_static_transfer_handoff, 1U, __ATOMIC_ACQ_REL);
      record->intel_used_static_transfers.store(true, std::memory_order_seq_cst);
      return {stubs_base + i * kX64StaticTransferStride, true};
    };
    size_t free_idx = kX64StaticTransferSlots;
    size_t self_indices[kX64StaticTransferSlots]{};
    size_t self_count = 0U;
    for (size_t i = 0U; i != kX64StaticTransferSlots; ++i) {
      if (g_x64_slot_owner[i] == 0) {
        if (free_idx == kX64StaticTransferSlots) free_idx = i;
      } else if (g_x64_slot_owner[i] == self_tid) {
        // An identical transfer needs no writes, even if an interrupted
        // invocation can still reach this slot from another stack.
        if (yukiihook_x64_instrument_transfer_sp[i] == desired_stack &&
            yukiihook_x64_instrument_transfer_pc[i] == target) {
          *out_res = handoff(i);
          return true;
        }
        self_indices[self_count++] = i;
      }
    }
    size_t self_oldest_safe = kX64StaticTransferSlots;
    if (self_count >= kX64MaxSlotsPerThread) {
      if (!have_stack_scan) {
        *out_need_stack_scan = true;
        return false;
      }
      uint64_t oldest_seq = UINT64_MAX;
      for (size_t k = 0U; k != self_count; ++k) {
        const size_t i = self_indices[k];
        if (g_x64_slot_seq[i] < oldest_seq && !self_slot_referenced(i)) {
          oldest_seq = g_x64_slot_seq[i];
          self_oldest_safe = i;
        }
      }
    }
    const size_t chosen =
        (self_count >= kX64MaxSlotsPerThread && self_oldest_safe != kX64StaticTransferSlots)
            ? self_oldest_safe
            : free_idx;
    if (chosen < kX64StaticTransferSlots) {
      g_x64_slot_owner[chosen] = self_tid;
      yukiihook_x64_instrument_transfer_sp[chosen] = desired_stack;
      yukiihook_x64_instrument_transfer_pc[chosen] = target;
      *out_res = handoff(chosen);
      return true;
    }
    return false;
  };

  for (unsigned attempt = 0U; attempt != 64U;) {
    bool need_stack_scan = false;
    IntelInstrumentTransferResult res{};
    {
      arena::LockGuard<arena::InternalMutex> lock(g_x64_transfer_mutex);
      if (try_select_locked(&need_stack_scan, &res)) return res;
    }
    if (need_stack_scan) {
      stack_scan = capture_current_thread_stack_scan(self_fp);
      have_stack_scan = true;
      continue;
    }
    // Serialize cross-thread reclamation on g_x64_reclaim_mutex so concurrent
    // callers block cleanly via futex and reuse slots freed by the active pass.
    arena::LockGuard<arena::InternalMutex> reclaim_lock(g_x64_reclaim_mutex);
    if (raw_sys::sys_getpid() != self_pid) return {};
    bool pending[kX64StaticTransferSlots]{};
    {
      arena::LockGuard<arena::InternalMutex> lock(g_x64_transfer_mutex);
      if (try_select_locked(&need_stack_scan, &res)) return res;
      if (!need_stack_scan) {
        for (size_t i = 0U; i != kX64StaticTransferSlots; ++i)
          pending[i] = (g_x64_slot_owner[i] != 0 && g_x64_slot_owner[i] != self_tid);
      }
    }
    if (need_stack_scan) {
      stack_scan = capture_current_thread_stack_scan(self_fp);
      have_stack_scan = true;
      continue;
    }
    ++attempt;
    const bool drained = wait_handoff_zero(&yukiihook_x64_static_transfer_handoff, self_pid);
    if (raw_sys::sys_getpid() != self_pid) return {};
    bool quiesced = false;
    if (drained) {
      quiesce_detail::GuardRange ranges[2]{};
      size_t count = 0U;
      // Guard only the post-capture epilogue [ep0, d1) so peer threads inside
      // yukiihook_instrument_capture_x64 callbacks do not self-block ret_guard.
      const uintptr_t ep0 = reinterpret_cast<uintptr_t>(&yukiihook_instrument_epilogue_x64);
      const uintptr_t d1 = reinterpret_cast<uintptr_t>(&yukiihook_instrument_dispatch_x64_end);
      const uintptr_t s0 =
          reinterpret_cast<uintptr_t>(&yukiihook_x64_instrument_transfer_stubs_begin);
      const uintptr_t s1 =
          reinterpret_cast<uintptr_t>(&yukiihook_x64_instrument_transfer_stubs_end);
      (void)append_guard_range_checked(ranges, &count, 2U, ep0, d1, ep0, d1);
      (void)append_guard_range_checked(ranges, &count, 2U, s0, s1, s0, s1);
      QuiesceGuard guard;
      quiesced = guard.acquire_batch(ranges, count);
      guard.release();
    }
    if (quiesced) {
      arena::LockGuard<arena::InternalMutex> lock(g_x64_transfer_mutex);
      for (size_t i = 0U; i != kX64StaticTransferSlots; ++i) {
        if (pending[i] && g_x64_slot_owner[i] != self_tid) g_x64_slot_owner[i] = 0;
      }
      if (try_select_locked(&need_stack_scan, &res)) return res;
    } else {
      raw_sys::sys_sched_yield();
    }
  }
  return {};
}
#else
constexpr size_t kMaxI386DynamicTransfers = 16U;
constexpr size_t kMaxI386TotalTransfers = 256U;
arena::InternalMutex g_x86_evict_mutex{};
arena::InternalMutex g_x86_transfer_mutex{};
uint64_t g_x86_transfer_seq = 0U;
#endif
}  // namespace

IntelInstrumentTransferResult get_intel_instrument_transfer(InstrumentRecord* record,
                                                            uintptr_t target, bool absolute_stack,
                                                            uintptr_t desired_stack) noexcept {
  if (record == nullptr || target == 0U) return {};
#if defined(__x86_64__)
  if (!absolute_stack && target == record->intel_continuation) {
    for (auto* node = record->intel_transfers.load(std::memory_order_acquire); node != nullptr;
         node = node->next) {
      if (node->usable && node->target == target && !node->absolute_stack && node->stack == 0U)
        return {reinterpret_cast<uintptr_t>(node->code), false};
    }
  }
  return acquire_x64_static_transfer(record, target, desired_stack);
#else
  if (!absolute_stack) return {target, false};
  const pid_t self_pid = raw_sys::sys_getpid();
  if (self_pid <= 0) return {};
  const uintptr_t self_fp = reinterpret_cast<uintptr_t>(__builtin_frame_address(0));
  CurrentThreadStackScanContext stack_scan{};
  bool have_stack_scan = false;
  auto alloc_new_node_locked = [&]() noexcept -> IntelInstrumentTransferResult {
    auto* node = arena::alloc_obj<IntelInstrumentTransfer>();
    if (node == nullptr) return {};
    auto accept = [](uintptr_t address) { return (address & 7U) == 0U; };
    const bool reuse_rx =
        record->intel_allow_mprotect_reuse && !symbol_monitor_active_on_current_thread();
    IslandSlot slot = island_pool().alloc_any(PROT_READ | PROT_EXEC, accept, reuse_rx);
    if (!slot) {
      arena::free_obj(node);
      return {};
    }
    uint8_t code[kIntelInstrumentTransferSize]{0xf3, 0x0f, 0x1e, 0xfb};
    size_t cursor = 4U;
    code[cursor++] = 0xbcU;
    raw_sys::raw_store_unaligned(code + cursor, static_cast<uint32_t>(desired_stack));
    cursor += sizeof(uint32_t);
    code[cursor++] = 0xe9U;
    const uintptr_t next_pc = reinterpret_cast<uintptr_t>(slot.get()) + cursor + 4U;
    raw_sys::raw_store_unaligned(code + cursor, static_cast<uint32_t>(target - next_pc));
    bool indeterminate = false;
    const bool committed = island_pool().commit_slot(slot, code, sizeof(code), &indeterminate);
    if (!committed && !indeterminate) {
      arena::free_obj(node);
      return {};
    }
    node->target = target;
    node->stack = desired_stack;
    node->absolute_stack = true;
    node->usable = committed;
    node->seq = ++g_x86_transfer_seq;
    node->code = slot.release(&node->pooled, &node->generation);
    node->next = record->intel_transfers.load(std::memory_order_acquire);
    record->intel_transfers.store(node, std::memory_order_release);
    if (!committed) return {};
    __atomic_fetch_add(&yukiihook_x86_dynamic_transfer_handoff, 1U, __ATOMIC_ACQ_REL);
    return {reinterpret_cast<uintptr_t>(node->code), true};
  };

  for (unsigned attempt = 0U; attempt != 32U;) {
    bool need_stack_scan = false;
    bool hard_failed = false;
    {
      arena::LockGuard<arena::InternalMutex> lock(g_x86_transfer_mutex);
      size_t total_count = 0U;
      size_t usable_count = 0U;
      for (auto* node = record->intel_transfers.load(std::memory_order_acquire); node != nullptr;
           node = node->next) {
        ++total_count;
        if (!node->usable) continue;
        ++usable_count;
        if (node->target == target && node->absolute_stack && node->stack == desired_stack) {
          node->seq = ++g_x86_transfer_seq;
          __atomic_fetch_add(&yukiihook_x86_dynamic_transfer_handoff, 1U, __ATOMIC_ACQ_REL);
          return {reinterpret_cast<uintptr_t>(node->code), true};
        }
      }
      if (usable_count < kMaxI386DynamicTransfers && total_count < kMaxI386TotalTransfers) {
        const auto allocated = alloc_new_node_locked();
        if (allocated.address != 0U) return allocated;
        hard_failed = true;
      } else if (!have_stack_scan) {
        need_stack_scan = true;
      }
    }
    if (hard_failed) return {};
    if (need_stack_scan) {
      stack_scan = capture_current_thread_stack_scan(self_fp);
      have_stack_scan = true;
      continue;
    }

    arena::LockGuard<arena::InternalMutex> evict_lock(g_x86_evict_mutex);
    if (raw_sys::sys_getpid() != self_pid) return {};
    IntelInstrumentTransfer* victim = nullptr;
    {
      arena::LockGuard<arena::InternalMutex> lock(g_x86_transfer_mutex);
      size_t total_count = 0U;
      size_t usable_count = 0U;
      IntelInstrumentTransfer* oldest = nullptr;
      for (auto* node = record->intel_transfers.load(std::memory_order_acquire); node != nullptr;
           node = node->next) {
        ++total_count;
        if (!node->usable) continue;
        ++usable_count;
        if (node->target == target && node->absolute_stack && node->stack == desired_stack) {
          node->seq = ++g_x86_transfer_seq;
          __atomic_fetch_add(&yukiihook_x86_dynamic_transfer_handoff, 1U, __ATOMIC_ACQ_REL);
          return {reinterpret_cast<uintptr_t>(node->code), true};
        }
        const uintptr_t s_lo = reinterpret_cast<uintptr_t>(node->code);
        const uintptr_t s_hi = s_lo + kIntelInstrumentTransferSize;
        if ((oldest == nullptr || node->seq < oldest->seq) &&
            !current_thread_references_inverted_range(stack_scan, ~s_lo, ~s_hi)) {
          oldest = node;
        }
      }
      if (usable_count < kMaxI386DynamicTransfers && total_count < kMaxI386TotalTransfers) {
        return alloc_new_node_locked();
      }
      if (oldest == nullptr && total_count < kMaxI386TotalTransfers) {
        return alloc_new_node_locked();
      }
      if (oldest != nullptr) {
        oldest->usable = false;
        victim = oldest;
      }
    }
    ++attempt;
    if (victim == nullptr) {
      raw_sys::sys_sched_yield();
      continue;
    }
    const bool drained = wait_handoff_zero(&yukiihook_x86_dynamic_transfer_handoff, self_pid);
    bool quiesced = false;
    if (drained && raw_sys::sys_getpid() == self_pid) {
      quiesce_detail::GuardRange ranges[2]{};
      size_t rcount = 0U;
      const uintptr_t ep0 = reinterpret_cast<uintptr_t>(&yukiihook_instrument_epilogue_x86);
      const uintptr_t d1 = reinterpret_cast<uintptr_t>(&yukiihook_instrument_dispatch_x86_end);
      const uintptr_t s0 = reinterpret_cast<uintptr_t>(victim->code);
      (void)append_guard_range_checked(ranges, &rcount, 2U, ep0, d1, ep0, d1);
      (void)append_guard_range_checked(ranges, &rcount, 2U, s0, s0 + kIntelInstrumentTransferSize,
                                       s0, s0 + kIntelInstrumentTransferSize);
      QuiesceGuard guard;
      quiesced = guard.acquire_batch(ranges, rcount);
      guard.release();
    }
    if (quiesced &&
        island_pool().release_slot_expected_checked(
            victim->code, victim->pooled, victim->generation) != SlotReleaseResult::kRetained) {
      arena::LockGuard<arena::InternalMutex> lock(g_x86_transfer_mutex);
      auto* head = record->intel_transfers.load(std::memory_order_acquire);
      if (head == victim) {
        record->intel_transfers.store(victim->next, std::memory_order_release);
      } else {
        for (auto* prev = head; prev != nullptr; prev = prev->next) {
          if (prev->next == victim) {
            prev->next = victim->next;
            break;
          }
        }
      }
      arena::free_obj(victim);
      const auto allocated = alloc_new_node_locked();
      if (allocated.address != 0U) return allocated;
    } else {
      if (!quiesced) {
        arena::LockGuard<arena::InternalMutex> lock(g_x86_transfer_mutex);
        victim->usable = true;
      }
      raw_sys::sys_sched_yield();
    }
  }
  return {};
#endif
}

bool prepare_intel_instrument_transfers(InstrumentRecord* record,
                                        bool allow_mprotect_reuse) noexcept {
  if (record == nullptr || record->intel_continuation == 0U) return false;
  record->intel_allow_mprotect_reuse = allow_mprotect_reuse;
#if defined(__i386__)
  return true;
#else
  auto* node = arena::alloc_obj<IntelInstrumentTransfer>();
  if (node == nullptr) return false;
  auto accept = [](uintptr_t address) { return (address & 7U) == 0U; };
  IslandSlot slot = island_pool().alloc_any(PROT_READ | PROT_EXEC, accept, allow_mprotect_reuse);
  if (!slot) {
    arena::free_obj(node);
    return false;
  }
  uint8_t code[kIntelInstrumentTransferSize]{};
  const uint8_t endbr[] = {0xf3, 0x0f, 0x1e, 0xfa};
  raw_sys::raw_copy_bytes(code, endbr, sizeof(endbr));
  size_t cursor = sizeof(endbr);
  const uint8_t restore_sp[] = {0x48, 0x8d, 0xa4, 0x24, 0x88, 0x00, 0x00, 0x00};
  raw_sys::raw_copy_bytes(code + cursor, restore_sp, sizeof(restore_sp));
  cursor += sizeof(restore_sp);
  const uint8_t jump[] = {0x3e, 0xf2, 0xff, 0x25, 0, 0, 0, 0};
  raw_sys::raw_copy_bytes(code + cursor, jump, sizeof(jump));
  cursor += sizeof(jump);
  raw_sys::raw_store_unaligned(code + cursor, record->intel_continuation);
  bool indeterminate = false;
  const bool committed = island_pool().commit_slot(slot, code, sizeof(code), &indeterminate);
  if (!committed && !indeterminate) {
    arena::free_obj(node);
    return false;
  }
  node->target = record->intel_continuation;
  node->stack = 0U;
  node->absolute_stack = false;
  node->usable = committed;
  node->code = slot.release(&node->pooled, &node->generation);
  node->next = record->intel_transfers.load(std::memory_order_acquire);
  record->intel_transfers.store(node, std::memory_order_release);
  return committed;
#endif
}

size_t count_intel_instrument_transfers(const InstrumentRecord* record) noexcept {
  size_t count = 0U;
  if (record != nullptr) {
#if defined(__i386__)
    arena::LockGuard<arena::InternalMutex> lock(g_x86_transfer_mutex);
#endif
    for (const auto* node = record->intel_transfers.load(std::memory_order_acquire);
         node != nullptr; node = node->next)
      ++count;
#if defined(__x86_64__)
    if (record->intel_used_static_transfers.load(std::memory_order_acquire)) ++count;
#endif
  }
  return count;
}

bool append_intel_instrument_transfer_guards(const InstrumentRecord* record,
                                             quiesce_detail::GuardRange* ranges, size_t* count,
                                             size_t capacity) noexcept {
  if (record == nullptr) return true;
  if (ranges == nullptr || count == nullptr) return false;
#if defined(__i386__)
  arena::LockGuard<arena::InternalMutex> lock(g_x86_transfer_mutex);
#endif
  for (auto* node = record->intel_transfers.load(std::memory_order_acquire); node != nullptr;
       node = node->next) {
    const uintptr_t begin = reinterpret_cast<uintptr_t>(node->code);
    if (!append_guard_range_checked(ranges, count, capacity, begin,
                                    begin + kIntelInstrumentTransferSize, begin,
                                    begin + kIntelInstrumentTransferSize))
      return false;
  }
#if defined(__x86_64__)
  if (record->intel_used_static_transfers.load(std::memory_order_acquire)) {
    const uintptr_t s0 =
        reinterpret_cast<uintptr_t>(&yukiihook_x64_instrument_transfer_stubs_begin);
    const uintptr_t s1 = reinterpret_cast<uintptr_t>(&yukiihook_x64_instrument_transfer_stubs_end);
    if (!append_guard_range_checked(ranges, count, capacity, s0, s1, s0, s1)) return false;
  }
#endif
  return true;
}

bool release_intel_instrument_transfers_after_quiescence(InstrumentRecord* record) noexcept {
  if (record == nullptr) return true;
  if (record->active_calls.load(std::memory_order_acquire) != 0U) return false;
#if defined(__i386__)
  arena::LockGuard<arena::InternalMutex> lock(g_x86_transfer_mutex);
#endif
  auto* node = record->intel_transfers.load(std::memory_order_acquire);
  while (node != nullptr) {
    if (island_pool().release_slot_expected_checked(node->code, node->pooled, node->generation) ==
        SlotReleaseResult::kRetained)
      return false;
    auto* next = node->next;
    record->intel_transfers.store(next, std::memory_order_release);
    arena::free_obj(node);
    node = next;
  }
  return true;
}

void sanitize_intel_instrument_transfers_after_fork_child() noexcept {
#if defined(__x86_64__)
  g_x64_reclaim_mutex.reset_after_fork();
  g_x64_transfer_mutex.reset_after_fork();
  for (size_t i = 0U; i != kX64StaticTransferSlots; ++i) {
    g_x64_slot_owner[i] = 0;
    g_x64_slot_seq[i] = 0U;
  }
  __atomic_store_n(&yukiihook_x64_static_transfer_handoff, 0U, __ATOMIC_RELEASE);
#else
  g_x86_evict_mutex.reset_after_fork();
  g_x86_transfer_mutex.reset_after_fork();
  __atomic_store_n(&yukiihook_x86_dynamic_transfer_handoff, 0U, __ATOMIC_RELEASE);
#endif
}

}  // namespace yukiihook::detail::engine_internal
#pragma GCC visibility pop
#else
namespace yukiihook::detail::engine_internal {
void sanitize_intel_instrument_transfers_after_fork_child() noexcept {}
}  // namespace yukiihook::detail::engine_internal
#endif
