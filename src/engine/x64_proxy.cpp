// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Rouyashiki <https://rouyashiki.org>

#include "internal/x64_proxy.hpp"

#if defined(__linux__) && defined(__x86_64__)

#include <cstdint>

#include "engine/internal_state.hpp"
#include "internal/unwind_provider.hpp"
#include "internal/x64_call.hpp"

#pragma GCC visibility push(hidden)

extern "C" {
yukiihook::arch::x64_state::Layout yukiihook_x64_proxy_layout{};
}

namespace yukiihook::detail::engine_internal {
namespace {

// 0: idle, 2: published; an initializer owns (PID << 32) | 1. A forked
// child can retry an unpublished layout without waiting for a vanished parent.
alignas(8) uint64_t layout_state = 0U;
alignas(4) uint32_t layout_seq = 0U;
alignas(4) uint32_t g_x64_volatile_scrub_bytes = 576U;

struct ProxyCallPin {
  ProxyRecord* record;
  ChainActivePin* chain;

  explicit ProxyCallPin(ProxyRecord* rec) noexcept
      : record(rec), chain(__atomic_load_n(&rec->chain_pin, __ATOMIC_ACQUIRE)) {
    proxy_acquire(record);
    record->active_calls.fetch_add(1U, std::memory_order_seq_cst);
    if (chain != nullptr) chain->active_calls.fetch_add(1U, std::memory_order_seq_cst);
  }

  ProxyCallPin(const ProxyCallPin&) = delete;
  ProxyCallPin& operator=(const ProxyCallPin&) = delete;

  void transfer() noexcept {
    record = nullptr;
    chain = nullptr;
  }

  ~ProxyCallPin() noexcept {
    if (record == nullptr) return;
    if (chain != nullptr) chain->active_calls.fetch_sub(1U, std::memory_order_release);
    record->active_calls.fetch_sub(1U, std::memory_order_release);
    proxy_release(record);
  }
};

// Sensitive records require a callable bypass before an entry can be published.
// Resource exhaustion must never invoke a closure without its own context.
[[nodiscard]] X64ProxyEnterResult fallback(const ProxyRecord& record, void* target,
                                           void* bypass) noexcept {
  if (record.managed_original) return {nullptr, 0U};
  if (bypass != nullptr) return {bypass, 0U};
  if (record.has_closure || record.no_reentrant || record.need_exit) return {nullptr, 0U};
  return {target, 0U};
}

// The caller holds its current slot's shadow lock. Foreign reads must never
// wait for another owner while that lock is held.
struct ForeignShadowRead {
  EngineThreadSlot& slot;
  const pid_t process = raw_sys::sys_getpid();
  const pid_t tid;
  bool acquired;
  ForeignShadowRead(EngineThreadSlot& owner, pid_t self) noexcept
      : slot(owner), tid(self), acquired(false) {
    pid_t expected = 0;
    acquired =
        self > 0 && slot.shadow_mut_tid.compare_exchange_strong(
                        expected, self, std::memory_order_acquire, std::memory_order_relaxed);
  }
  ~ForeignShadowRead() noexcept {
    if (acquired && raw_sys::sys_getpid() == process) {
      pid_t expected = tid;
      (void)slot.shadow_mut_tid.compare_exchange_strong(expected, 0, std::memory_order_release,
                                                        std::memory_order_relaxed);
    }
  }
};

[[nodiscard]] bool copy_caller(const EngineThreadSlot& slot, uintptr_t entry_sp, uintptr_t caller,
                               uint32_t index, uintptr_t* out) noexcept {
  if (!EngineThreadSlot::can_hold_return_frames(slot.load_owner_tid()) ||
      slot.proxy_stack.depth > ProxyShadowStack::kMaxCap)
    return false;
#if YUKIIHOOK_ENABLE_LISTENER
  if (slot.listener_stack.depth > ListenerShadowStack::kMaxCap) return false;
#endif
  const uint64_t cookie = slot.owner_cookie.load(std::memory_order_acquire);
  if (cookie == 0U) return false;
  for (uint32_t i = 0U; i != slot.proxy_stack.depth; ++i) {
    const ProxyShadowFrame& frame = slot.proxy_stack.frames[i];
    const auto& identity = frame.call_identity;
    if (frame.record == nullptr || frame.entry_sp != entry_sp || frame.override_lr != caller ||
        frame.owner_cookie != cookie || frame.seq == 0U || frame.caller_lr == 0U ||
        identity.owner != reinterpret_cast<uintptr_t>(&slot) || identity.seq != frame.seq ||
        identity.entry_sp != entry_sp || identity.token.index != index ||
        identity.token.reserved != 0U || identity.token.generation == 0U ||
        !arch::x64::call_token_is_live(identity.token))
      continue;
    // Copy scalars only: the locked frame owns the immutable CALL lease.
    *out = frame.caller_lr;
    return true;
  }
#if YUKIIHOOK_ENABLE_LISTENER
  for (uint32_t i = 0U; i != slot.listener_stack.depth; ++i) {
    const ListenerShadowFrame& frame = slot.listener_stack.frames[i];
    const auto& identity = frame.call_identity;
    if (frame.hub == nullptr || frame.entry_sp != entry_sp || frame.override_lr != caller ||
        frame.owner_cookie != cookie || frame.seq == 0U || frame.caller_lr == 0U ||
        identity.owner != reinterpret_cast<uintptr_t>(&slot) || identity.seq != frame.seq ||
        identity.entry_sp != entry_sp || identity.token.index != index ||
        identity.token.reserved != 0U || identity.token.generation == 0U ||
        !arch::x64::call_token_is_live(identity.token))
      continue;
    *out = frame.caller_lr;
    return true;
  }
#endif
  return false;
}

[[nodiscard]] bool genuine_caller(EngineThreadSlot& current, uintptr_t entry_sp, uintptr_t caller,
                                  uintptr_t* out) noexcept {
  const uintptr_t base = reinterpret_cast<uintptr_t>(&yukiihook_x64_call_slots_base);
  const uintptr_t end = reinterpret_cast<uintptr_t>(&yukiihook_x64_call_slots_end);
  uint64_t visited[(arch::x64::kCallCount + 63U) / 64U]{};
  const pid_t self = raw_sys::sys_gettid();
  for (size_t hop = 0U; hop <= arch::x64::kCallCount; ++hop) {
    if (caller < base || caller >= end) {
      *out = caller;
      return true;
    }
    if (hop == arch::x64::kCallCount ||
        (caller - base) % arch::x64::kCallStride != arch::x64::kCallReturnOffset)
      return false;
    const auto index = static_cast<uint32_t>((caller - base) / arch::x64::kCallStride);
    if (index >= arch::x64::kCallCount) return false;
    const uint64_t bit = uint64_t{1} << (index % 64U);
    if ((visited[index / 64U] & bit) != 0U) return false;
    visited[index / 64U] |= bit;
    uintptr_t next = 0U;
    auto read = [&](EngineThreadSlot& owner, bool local) noexcept {
      if (local) return copy_caller(owner, entry_sp, caller, index, &next);
      ForeignShadowRead held(owner, self);
      return held.acquired && copy_caller(owner, entry_sp, caller, index, &next);
    };
    if (!pop_from_shadow_owner(&current, entry_sp, 0U, read)) return false;
    caller = next;
  }
  return false;
}

uintptr_t thunk_caller(EngineThreadSlot& slot, uintptr_t target, uintptr_t live,
                       uintptr_t current_sp, const void* saved_raw,
                       bool fallback_to_live = true) noexcept {
  // A direct ignored/no-reentrant tail handoff preserves the exact entry SP.
  if (slot.bypassed_thunk_target == target && slot.bypassed_thunk_sp == current_sp) {
    const uintptr_t caller = slot.bypassed_thunk_lr;
    slot.bypassed_thunk_target = 0U;
    slot.bypassed_thunk_sp = 0U;
    slot.bypassed_thunk_lr = 0U;
    return caller;
  }
  uintptr_t saved[15]{};
  raw_sys::raw_copy_bytes(saved, saved_raw, sizeof(saved));
  const uint64_t regs[17]{saved[14], saved[12], saved[13], saved[11],
                          saved[9],  saved[8],  saved[10], current_sp + sizeof(uintptr_t),
                          saved[7],  saved[6],  saved[5],  saved[4],
                          saved[3],  saved[2],  saved[1],  saved[0],
                          live};
  const uintptr_t caller = intel_proxy_ancestor_caller(&slot, target, live, regs);
  return caller != 0U || !fallback_to_live ? caller : live;
}

void record_bypass(EngineThreadSlot& slot, const ProxyRecord& record, uintptr_t entry_sp,
                   uintptr_t caller) noexcept {
  if (record.managed_original) return;
  if (record.target_address != 0U &&
      (record.is_entry_hook || !record.is_chain_subsequent.load(std::memory_order_acquire))) {
    slot.bypassed_thunk_target = record.target_address;
    slot.bypassed_thunk_sp = entry_sp;
    uintptr_t clean_caller = 0U;
    if (!genuine_caller(slot, entry_sp, caller, &clean_caller)) {
      slot.bypassed_thunk_target = slot.bypassed_thunk_sp = slot.bypassed_thunk_lr = 0U;
      return;
    }
    slot.bypassed_thunk_lr = clean_caller;
  }
}

}  // namespace

bool prepare_x64_proxy_dispatch(size_t max_stack_bytes) noexcept {
  if (!x64_proxy_unwind_ready() || !unwind_providers_ready()) return false;
  if (__atomic_load_n(&layout_state, __ATOMIC_ACQUIRE) == 2U)
    return yukiihook_x64_proxy_layout.stack_bytes <= max_stack_bytes;
  const pid_t pid = raw_sys::sys_getpid();
  if (pid <= 0) return false;
  const uint64_t initializing = (static_cast<uint64_t>(static_cast<uint32_t>(pid)) << 32U) | 1U;
  constexpr uint64_t kWaitBudgetNs = 5000000000ULL;
  constexpr uint64_t kSliceNs = 50000000ULL;
  const uint64_t start = raw_sys::sys_clock_monotonic_ns();
  const uint64_t deadline =
      start <= UINT64_MAX - kWaitBudgetNs ? start + kWaitBudgetNs : UINT64_MAX;
  for (;;) {
    const uint32_t seq = __atomic_load_n(&layout_seq, __ATOMIC_ACQUIRE);
    uint64_t state = __atomic_load_n(&layout_state, __ATOMIC_ACQUIRE);
    if (state == 2U) return yukiihook_x64_proxy_layout.stack_bytes <= max_stack_bytes;
    if (state != 0U) {
      if (static_cast<uint32_t>(state) != 1U) return false;
      if (static_cast<uint32_t>(state >> 32U) != static_cast<uint32_t>(pid)) {
        (void)__atomic_compare_exchange_n(&layout_state, &state, 0U, false, __ATOMIC_ACQ_REL,
                                          __ATOMIC_ACQUIRE);
        continue;
      }
      const uint64_t now = raw_sys::sys_clock_monotonic_ns();
      if (now >= deadline) return false;
      const uint64_t remaining = deadline - now;
      const uint64_t wait_ns = remaining < kSliceNs ? remaining : kSliceNs;
      (void)raw_sys::sys_futex_wait_private_timeout(&layout_seq, seq, wait_ns);
      continue;
    }
    uint64_t expected = 0U;
    if (!__atomic_compare_exchange_n(&layout_state, &expected, initializing, false,
                                     __ATOMIC_ACQUIRE, __ATOMIC_ACQUIRE)) {
      continue;
    }
    arch::x64_state::Capabilities caps;
    arch::x64_state::Layout layout;
    if (arch::x64_state::probe_capabilities(&caps) != arch::x64_state::Error::kNone ||
        arch::x64_state::make_layout(caps, max_stack_bytes, &layout) !=
            arch::x64_state::Error::kNone) {
      __atomic_store_n(&layout_state, 0U, __ATOMIC_RELEASE);
      __atomic_fetch_add(&layout_seq, 1U, __ATOMIC_RELEASE);
      raw_sys::sys_futex_wake_private(&layout_seq, 0x7fffffff);
      return false;
    }
    raw_sys::raw_copy_bytes(&yukiihook_x64_proxy_layout, &layout, sizeof(layout));
    uint32_t scrub_bytes = 576U;
    if (layout.mode == arch::x64_state::SaveMode::kXsave64) {
      for (unsigned comp : {2U, 5U, 6U, 7U}) {
        const uint64_t bit = uint64_t{1} << comp;
        if ((layout.mask & ~layout.xfd_mask & bit) != 0U &&
            caps.components[comp].offset <= UINT32_MAX - caps.components[comp].size) {
          const uint32_t end = caps.components[comp].offset + caps.components[comp].size;
          if (end > scrub_bytes) scrub_bytes = end;
        }
      }
    }
    __atomic_store_n(&g_x64_volatile_scrub_bytes, scrub_bytes, __ATOMIC_RELEASE);
    __atomic_store_n(&layout_state, 2U, __ATOMIC_RELEASE);
    __atomic_fetch_add(&layout_seq, 1U, __ATOMIC_RELEASE);
    raw_sys::sys_futex_wake_private(&layout_seq, 0x7fffffff);
    return true;
  }
}

__attribute__((noinline)) void scrub_x64_volatile_simd_regs() noexcept {
  if (__atomic_load_n(&layout_state, __ATOMIC_ACQUIRE) == 2U &&
      yukiihook_x64_proxy_layout.mode == arch::x64_state::SaveMode::kXsave64) {
    // Standard-format XRSTOR reads through the end of every RFBM-selected component even when
    // XSTATE_BV = 0, so the buffer must cover the highest active volatile component span
    // (AVX/AVX-512 up to 2688 bytes). Preserve live MXCSR at legacy offset 24 across reset.
    constexpr uint64_t kVolatileVectorComponents =
        (uint64_t{1} << 2U) | (uint64_t{1} << 5U) | (uint64_t{1} << 6U) | (uint64_t{1} << 7U);
    const uint64_t mask = (yukiihook_x64_proxy_layout.mask & ~yukiihook_x64_proxy_layout.xfd_mask) &
                          kVolatileVectorComponents;
    if (mask != 0U) {
      uint32_t scrub_bytes = __atomic_load_n(&g_x64_volatile_scrub_bytes, __ATOMIC_ACQUIRE);
      if (scrub_bytes < 576U) scrub_bytes = 576U;
      constexpr uint32_t kInlineScrubCap = 4096U;
      uint32_t saved_mxcsr = 0U;
      asm volatile("stmxcsr %0" : "=m"(saved_mxcsr));
      const auto lo = static_cast<uint32_t>(mask);
      const auto hi = static_cast<uint32_t>(mask >> 32U);
      if (scrub_bytes <= kInlineScrubCap) {
        alignas(64) uint8_t init_xsave[kInlineScrubCap];
        raw_sys::raw_zero_bytes(init_xsave, scrub_bytes);
        raw_sys::raw_copy_bytes(&init_xsave[24], &saved_mxcsr, sizeof(saved_mxcsr));
        asm volatile("xrstor64 (%0)" : : "r"(init_xsave), "a"(lo), "d"(hi) : "memory");
      } else if (void* raw =
                     yukiihook::arena::alloc_bytes(static_cast<size_t>(scrub_bytes) + 63U)) {
        const uintptr_t aligned = (reinterpret_cast<uintptr_t>(raw) + 63U) & ~uintptr_t{63U};
        auto* xsave_buf = reinterpret_cast<uint8_t*>(aligned);
        raw_sys::raw_zero_bytes(xsave_buf, scrub_bytes);
        raw_sys::raw_copy_bytes(&xsave_buf[24], &saved_mxcsr, sizeof(saved_mxcsr));
        asm volatile("xrstor64 (%0)" : : "r"(xsave_buf), "a"(lo), "d"(hi) : "memory");
        yukiihook::arena::free_bytes(raw);
      }
    }
  }
  asm volatile(
      "pxor %%xmm0, %%xmm0\n\t"
      "pxor %%xmm1, %%xmm1\n\t"
      "pxor %%xmm2, %%xmm2\n\t"
      "pxor %%xmm3, %%xmm3\n\t"
      "pxor %%xmm4, %%xmm4\n\t"
      "pxor %%xmm5, %%xmm5\n\t"
      "pxor %%xmm6, %%xmm6\n\t"
      "pxor %%xmm7, %%xmm7\n\t"
      "pxor %%xmm8, %%xmm8\n\t"
      "pxor %%xmm9, %%xmm9\n\t"
      "pxor %%xmm10, %%xmm10\n\t"
      "pxor %%xmm11, %%xmm11\n\t"
      "pxor %%xmm12, %%xmm12\n\t"
      "pxor %%xmm13, %%xmm13\n\t"
      "pxor %%xmm14, %%xmm14\n\t"
      "pxor %%xmm15, %%xmm15"
      :
      :
      : "xmm0", "xmm1", "xmm2", "xmm3", "xmm4", "xmm5", "xmm6", "xmm7", "xmm8", "xmm9", "xmm10",
        "xmm11", "xmm12", "xmm13", "xmm14", "xmm15");
}

}  // namespace yukiihook::detail::engine_internal

extern "C" {

__attribute__((visibility("hidden"), used)) yukiihook::detail::engine_internal::X64ProxyEnterResult
yukiihook_proxy_enter_x64(void* raw_record, uintptr_t caller_rip, uintptr_t entry_sp,
                          uintptr_t caller_rbp, void* saved_registers) noexcept {
  using namespace yukiihook::detail::engine_internal;
  auto* record = static_cast<ProxyRecord*>(raw_record);
  if (record == nullptr) return {nullptr, 0U};
  if (!record->managed_original && in_internal_errno_access()) {
    void* bypass = record->bypass_target.load(std::memory_order_acquire);
    return fallback(*record, record->target.load(std::memory_order_acquire), bypass);
  }
  ScopedErrno errno_guard;
  ProxyCallPin pin(record);

  bool bypassed = record->bypassed.load(std::memory_order_seq_cst);
  void* target = record->target.load(std::memory_order_seq_cst);
  if (!bypassed && record->bypassed.load(std::memory_order_seq_cst)) {
    bypassed = true;
    target = record->target.load(std::memory_order_seq_cst);
  }
  void* bypass = record->bypass_target.load(std::memory_order_acquire);
  // Bootstrap callbacks may themselves be hooked and need a managed original.
  // Publish the slot identity before any optional pthread TLS binding occurs.
  EngineThreadSlot* slot = get_or_alloc_thread_slot(true);
  if (slot == nullptr) return fallback(*record, target, bypass);
  if (!record->managed_original && slot->pthread_stack_end.load(std::memory_order_acquire) == 0U) {
    remember_pthread_stack(*slot);
  }
  const pid_t self = yukiihook::raw_sys::sys_gettid();
  ScopedShadowMut mutation(slot, self);
  if (!mutation.acquired) return fallback(*record, target, bypass);

  if (record->is_entry_hook) {
    slot->bypassed_thunk_target = 0U;
    slot->bypassed_thunk_sp = 0U;
    slot->bypassed_thunk_lr = 0U;
  }

  if (!record->managed_original && (bypassed || (bypass != nullptr && target == bypass))) {
    record_bypass(*slot, *record, entry_sp, caller_rip);
    return {target, 0U};
  }

  if (record->managed_original) {
    if (record->intel_caller_register != 0xffU) {
      const uint8_t reg = record->intel_caller_register;
      if (saved_registers == nullptr || (reg != 1U && reg != 2U)) return {nullptr, 0U};
      const uintptr_t resolved_caller =
          thunk_caller(*slot, record->target_address, caller_rip, entry_sp, saved_registers);
      yukiihook::raw_sys::raw_store_unaligned(
          static_cast<uint8_t*>(saved_registers) + (14U - reg) * sizeof(uintptr_t),
          resolved_caller);
    }
    slot->bypassed_thunk_target = 0U;
    slot->bypassed_thunk_sp = 0U;
    slot->bypassed_thunk_lr = 0U;
  }

  if (!record->managed_original && slot->bypassed_thunk_target != 0U &&
      (slot->bypassed_thunk_sp != entry_sp ||
       slot->bypassed_thunk_target != record->target_address)) {
    slot->bypassed_thunk_target = 0U;
    slot->bypassed_thunk_sp = 0U;
    slot->bypassed_thunk_lr = 0U;
  }
  if (!record->managed_original && slot->ignore_depth.load(std::memory_order_relaxed) != 0U &&
      bypass != nullptr && record->unignorable_downstream.load(std::memory_order_acquire) == 0U) {
    record_bypass(*slot, *record, entry_sp, caller_rip);
    return {bypass, 0U};
  }
  if (!record->managed_original && record->no_reentrant && bypass != nullptr &&
      intel_proxy_has_active_ancestor(slot, record, caller_rip, entry_sp, caller_rbp,
                                      saved_registers)) {
    record_bypass(*slot, *record, entry_sp, caller_rip);
    return {bypass, 0U};
  }

  uint32_t index = 0U;
  while (index != slot->proxy_stack.depth && slot->proxy_stack.frames[index].record != nullptr)
    ++index;
  auto out_of_slots = [&]() noexcept -> X64ProxyEnterResult {
    // An authenticated recursive original owns this exact carrier until the
    // outer return. A tail transfer leaves both caller stacks intact.
    if (record->managed_original &&
        intel_proxy_has_active_ancestor(slot, record, caller_rip, entry_sp, caller_rbp,
                                        saved_registers))
      return {target, 0U};
    record_bypass(*slot, *record, entry_sp, caller_rip);
    return fallback(*record, target, bypass);
  };
  if ((index >= ProxyShadowStack::kRegularCap && !in_internal_errno_access()) ||
      slot->next_shadow_seq == UINT64_MAX || !slot->proxy_stack.ensure_slot(index))
    return out_of_slots();
  const uint64_t cookie = slot->owner_cookie.load(std::memory_order_acquire);
  if (cookie == 0U) return fallback(*record, target, bypass);
  const uint64_t seq = ++slot->next_shadow_seq;
  ProxyShadowFrame& frame = slot->proxy_stack.frames[index];
  yukiihook::raw_sys::raw_zero_bytes(&frame, sizeof(frame));
  frame.unwind_slot = -1;

  const CurrentHookContext previous = slot->hook_ctx;
  const bool predecessor_bypassed = record->target_address != 0U &&
                                    slot->bypassed_thunk_target == record->target_address &&
                                    slot->bypassed_thunk_sp == entry_sp;
  uintptr_t clean_caller = predecessor_bypassed ? slot->bypassed_thunk_lr : caller_rip;
  if (!record->managed_original && !predecessor_bypassed &&
      !genuine_caller(*slot, entry_sp, caller_rip, &clean_caller)) {
    // No new CALL or context is published when the original caller is unknown.
    return fallback(*record, target, bypass);
  }
  if (record->is_chain_subsequent.load(std::memory_order_acquire) && !predecessor_bypassed &&
      saved_registers != nullptr) {
    const uintptr_t ancestor =
        thunk_caller(*slot, record->target_address, caller_rip, entry_sp, saved_registers, false);
    if (ancestor != 0U) clean_caller = ancestor;
  }
  const yukiihook::arch::x64::CallRequest request{
      caller_rip,
      entry_sp,
      reinterpret_cast<uintptr_t>(slot),
      seq,
      reinterpret_cast<uintptr_t>(&frame),
      reinterpret_cast<uintptr_t>(record),
      reinterpret_cast<uintptr_t>(&yukiihook_proxy_exit_x64)};
  yukiihook::arch::x64::CallLease lease;
  if (!yukiihook::arch::x64::reserve_call(request, &lease)) return out_of_slots();

  frame.record = record;
  frame.caller_lr = caller_rip;
  frame.entry_sp = entry_sp;
  frame.caller_fp = caller_rbp;
  frame.override_lr = lease.return_pc;
  frame.seq = seq;
  frame.prev_ctx = previous;
  frame.owner_cookie = cookie;
  yukiihook::raw_sys::raw_copy_bytes(&frame.call_identity, &lease.identity,
                                     sizeof(frame.call_identity));
  if (!record->managed_original)
    slot->hook_ctx = {record->has_closure ? record->user_data : nullptr,
                      record->has_closure ? bypass : nullptr,
                      reinterpret_cast<void*>(clean_caller)};
  frame.own_ctx = slot->hook_ctx;
  if (!record->managed_original && predecessor_bypassed) {
    slot->bypassed_thunk_target = 0U;
    slot->bypassed_thunk_sp = 0U;
    slot->bypassed_thunk_lr = 0U;
  }
  std::atomic_signal_fence(std::memory_order_release);
  if (index == slot->proxy_stack.depth) slot->proxy_stack.depth = index + 1U;
  std::atomic_signal_fence(std::memory_order_acq_rel);
  pin.transfer();
  return {target, lease.address};
}

__attribute__((visibility("hidden"), used)) bool yukiihook_proxy_complete_x64(
    uint64_t index, uintptr_t entry_sp, uintptr_t caller_rip) noexcept {
  using namespace yukiihook::detail::engine_internal;
  if (index >= yukiihook::arch::x64::kCallCount || entry_sp == 0U || caller_rip == 0U) return false;
  ScopedErrno errno_guard;
  const pid_t self = yukiihook::raw_sys::sys_gettid();
  EngineThreadSlot* current = find_current_thread_slot(true);
  ProxyRecord* retired_record = nullptr;
  bool retired_fork_uncertain = false;
  void* retired_ext = nullptr;

  auto try_return = [&](EngineThreadSlot& owner, bool) noexcept {
    ScopedShadowMut mutation(&owner, self, true);
    if (!mutation.acquired || !EngineThreadSlot::can_hold_return_frames(owner.load_owner_tid()))
      return false;
    const uint64_t cookie = owner.owner_cookie.load(std::memory_order_acquire);
    for (uint32_t i = 0U; i != owner.proxy_stack.depth; ++i) {
      ProxyShadowFrame& frame = owner.proxy_stack.frames[i];
      const auto& identity = frame.call_identity;
      if (frame.record == nullptr || frame.entry_sp != entry_sp || frame.caller_lr != caller_rip ||
          frame.owner_cookie != cookie || cookie == 0U || identity.token.index != index ||
          identity.token.reserved != 0U || identity.token.generation == 0U ||
          identity.owner != reinterpret_cast<uintptr_t>(&owner) || identity.seq != frame.seq ||
          identity.entry_sp != entry_sp || frame.seq == 0U) {
        continue;
      }
      yukiihook::arch::x64::CallSnapshot snapshot;
      if (!yukiihook::arch::x64::begin_call_return(identity, &snapshot)) return false;
      if (snapshot.caller_rip != caller_rip ||
          snapshot.frame != reinterpret_cast<uintptr_t>(&frame) ||
          snapshot.record != reinterpret_cast<uintptr_t>(frame.record) ||
          snapshot.exit_dispatcher != reinterpret_cast<uintptr_t>(&yukiihook_proxy_exit_x64)) {
        return false;
      }

      ProxyRecord* record = frame.record;
      const bool frame_fork_uncertain = frame.fork_uncertain;
      const CurrentHookContext previous = frame.prev_ctx;
      const uint64_t seq = frame.seq;
      // The permanent exit already uses local-stack CFI. This real frame owns
      // the record reference and active pins until after metadata retirement.
      if (!yukiihook::arch::x64::release_call_after_local_cfi(snapshot)) return false;

      bool newest = true;
      for (uint32_t j = 0U; j != owner.proxy_stack.depth; ++j) {
        if (j != i && owner.proxy_stack.frames[j].record != nullptr &&
            !owner.proxy_stack.frames[j].record->managed_original &&
            owner.proxy_stack.frames[j].seq > seq) {
          newest = false;
          break;
        }
      }
      if (!record->managed_original && newest) owner.hook_ctx = previous;
      if (owner.bypassed_thunk_target != 0U && entry_sp >= owner.bypassed_thunk_sp) {
        owner.bypassed_thunk_target = 0U;
        owner.bypassed_thunk_sp = 0U;
        owner.bypassed_thunk_lr = 0U;
      }
      yukiihook::raw_sys::raw_zero_bytes(&frame, sizeof(frame));
      frame.unwind_slot = -1;
      uint32_t depth = owner.proxy_stack.depth;
      while (depth != 0U && owner.proxy_stack.frames[depth - 1U].record == nullptr) --depth;
      std::atomic_signal_fence(std::memory_order_release);
      owner.proxy_stack.depth = depth;
      std::atomic_signal_fence(std::memory_order_acq_rel);
      if (depth == 0U) retired_ext = owner.proxy_stack.detach_ext_raw();
      retired_record = record;
      retired_fork_uncertain = frame_fork_uncertain;
      return true;
    }
    return false;
  };

  if (!pop_from_shadow_owner(current, entry_sp, 0U, try_return)) return false;
  if (retired_ext != nullptr) yukiihook::arena::free_bytes(retired_ext);
  if (retired_fork_uncertain) {
    if (retired_record->chain_pin != nullptr) {
      dec_atomic_saturated(retired_record->chain_pin->fork_uncertain_calls);
    }
    dec_atomic_saturated(retired_record->fork_uncertain_calls);
  }
  if (retired_record->chain_pin != nullptr)
    retired_record->chain_pin->active_calls.fetch_sub(1U, std::memory_order_release);
  retired_record->active_calls.fetch_sub(1U, std::memory_order_release);
  proxy_release(retired_record);
  return true;
}

__attribute__((visibility("hidden"), used)) void yukiihook_proxy_leave_x64(
    uint64_t index, uintptr_t entry_sp, uintptr_t caller_rip) noexcept {
  (void)yukiihook_proxy_complete_x64(index, entry_sp, caller_rip);
}

}  // extern "C"

#pragma GCC visibility pop

#else

namespace yukiihook::detail::engine_internal {
bool prepare_x64_proxy_dispatch(size_t max_stack_bytes) noexcept {
  (void)max_stack_bytes;
  return false;
}
void scrub_x64_volatile_simd_regs() noexcept {}
}  // namespace yukiihook::detail::engine_internal

#endif
