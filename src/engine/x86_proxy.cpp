// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Rouyashiki <https://rouyashiki.org>

#include "internal/x86_dispatch.hpp"

#if defined(__linux__) && defined(__i386__)

#include <cpuid.h>
#include <unwind.h>

#include "engine/internal_state.hpp"
#include "internal/intel_instrument_transfer.hpp"
#include "internal/unwind_provider.hpp"
#include "internal/x64_state.hpp"

#pragma GCC visibility push(hidden)

extern "C" {
__attribute__((used, aligned(64))) uintptr_t
    yukiihook_x86_unwind_lr[yukiihook::arch::x86::kTotalReturnCount]{};
}

namespace yukiihook::detail::engine_internal {
namespace {

struct ReturnSlot {
  std::atomic<uint32_t> state{0U};
  uintptr_t entry_sp = 0U;
  EngineThreadSlot* owner = nullptr;
  uint64_t owner_cookie = 0U;
  uint64_t sequence = 0U;
  uintptr_t resume = 0U;
  uintptr_t thunk_caller = 0U;
};

ReturnSlot returns[arch::x86::kTotalReturnCount];

struct ProxyPin {
  ProxyRecord* record;
  explicit ProxyPin(ProxyRecord* value) noexcept : record(value) {
    proxy_acquire(record);
    record->active_calls.fetch_add(1U, std::memory_order_seq_cst);
    if (record->chain_pin != nullptr)
      record->chain_pin->active_calls.fetch_add(1U, std::memory_order_seq_cst);
  }
  ~ProxyPin() noexcept {
    if (record == nullptr) return;
    if (record->chain_pin != nullptr)
      record->chain_pin->active_calls.fetch_sub(1U, std::memory_order_release);
    record->active_calls.fetch_sub(1U, std::memory_order_release);
    proxy_release(record);
  }
  ProxyPin(const ProxyPin&) = delete;
  ProxyPin& operator=(const ProxyPin&) = delete;
};

[[nodiscard]] uint64_t fallback(const ProxyRecord& record, void* target, void* bypass) noexcept {
  if (record.managed_original) return 0U;
  if (bypass != nullptr) return reinterpret_cast<uintptr_t>(bypass);
  return record.has_closure || record.no_reentrant || record.need_exit
             ? 0U
             : reinterpret_cast<uintptr_t>(target);
}

[[nodiscard]] uintptr_t genuine_caller(uintptr_t caller, uintptr_t entry_sp) noexcept {
  for (uint32_t hop = 0U; hop != arch::x86::kTotalReturnCount; ++hop) {
    uint32_t index = 0U;
    if (!arch::x86::return_slot_index(caller, &index)) return caller;
    const ReturnSlot& slot = returns[index];
    if (slot.state.load(std::memory_order_acquire) != 1U || slot.entry_sp != entry_sp) return 0U;
    const uintptr_t next = yukiihook_x86_unwind_lr[index];
    if (next == caller || next == 0U) return 0U;
    caller = next;
  }
  return 0U;
}

uintptr_t thunk_caller(EngineThreadSlot& owner, uintptr_t target, uintptr_t live,
                       uintptr_t current_sp, const void* saved_raw,
                       bool fallback_to_live = true) noexcept {
  if (owner.bypassed_thunk_target == target && owner.bypassed_thunk_sp == current_sp) {
    const uintptr_t caller = owner.bypassed_thunk_lr;
    owner.bypassed_thunk_target = 0U;
    owner.bypassed_thunk_sp = 0U;
    owner.bypassed_thunk_lr = 0U;
    return caller;
  }
  uintptr_t saved[8]{};
  raw_sys::raw_copy_bytes(saved, saved_raw, sizeof(saved));
  const uint64_t regs[9]{saved[7], saved[6], saved[5], saved[4], current_sp + sizeof(uintptr_t),
                         saved[2], saved[1], saved[0], live};
  const uintptr_t caller = intel_proxy_ancestor_caller(&owner, target, live, regs);
  return caller != 0U || !fallback_to_live ? caller : live;
}

void record_bypass(EngineThreadSlot& owner, const ProxyRecord& record, uintptr_t entry_sp,
                   uintptr_t caller) noexcept {
  if (record.managed_original) return;
  if (record.target_address != 0U &&
      (record.is_entry_hook || !record.is_chain_subsequent.load(std::memory_order_acquire))) {
    const uintptr_t resolved = genuine_caller(caller, entry_sp);
    owner.bypassed_thunk_target = resolved != 0U ? record.target_address : 0U;
    owner.bypassed_thunk_sp = resolved != 0U ? entry_sp : 0U;
    owner.bypassed_thunk_lr = resolved;
  }
}

[[nodiscard]] uint32_t reserve_return(EngineThreadSlot& owner, uintptr_t entry_sp, uintptr_t caller,
                                      uint64_t sequence, bool listener = false,
                                      uintptr_t resolved_thunk_caller = 0U) noexcept {
  const uint32_t first = listener ? arch::x86::kReturnCount : 0U;
  const uint32_t end = listener ? arch::x86::kTotalReturnCount : arch::x86::kReturnCount;
  for (uint32_t index = first; index != end; ++index) {
    uint32_t free = 0U;
    if (!returns[index].state.compare_exchange_strong(free, 2U, std::memory_order_acquire,
                                                      std::memory_order_relaxed))
      continue;
    ReturnSlot& slot = returns[index];
    slot.entry_sp = entry_sp;
    slot.owner = &owner;
    slot.owner_cookie = owner.owner_cookie.load(std::memory_order_acquire);
    slot.sequence = sequence;
    slot.resume = 0U;
    slot.thunk_caller = resolved_thunk_caller;
    yukiihook_x86_unwind_lr[index] = caller;
    slot.state.store(1U, std::memory_order_release);
    return index;
  }
  return arch::x86::kTotalReturnCount;
}

[[nodiscard]] uintptr_t complete_return(uint32_t index, uintptr_t final_sp) noexcept {
  if (index >= arch::x86::kReturnCount) return 0U;
  ReturnSlot& ret = returns[index];
  if (ret.state.load(std::memory_order_acquire) != 1U || ret.owner == nullptr ||
      (final_sp != 0U && final_sp < ret.entry_sp + sizeof(uintptr_t)))
    return 0U;
  ScopedErrno errno_guard;
  ProxyRecord* retired = nullptr;
  bool retired_fork_uncertain = false;
  void* extension = nullptr;
  uintptr_t caller = 0U;
  {
    EngineThreadSlot& owner = *ret.owner;
    ScopedShadowMut mutation(&owner, raw_sys::sys_gettid(), true);
    if (!mutation.acquired || !EngineThreadSlot::can_hold_return_frames(owner.load_owner_tid()) ||
        owner.owner_cookie.load(std::memory_order_acquire) != ret.owner_cookie)
      return 0U;
    for (uint32_t i = 0U; i != owner.proxy_stack.depth; ++i) {
      ProxyShadowFrame& frame = owner.proxy_stack.frames[i];
      if (frame.record == nullptr || frame.unwind_slot != static_cast<int32_t>(index) ||
          frame.seq != ret.sequence || frame.entry_sp != ret.entry_sp ||
          frame.caller_lr != yukiihook_x86_unwind_lr[index])
        continue;
      uint32_t active = 1U;
      if (!ret.state.compare_exchange_strong(active, 2U, std::memory_order_acq_rel,
                                             std::memory_order_relaxed))
        return 0U;
      caller = frame.caller_lr;
      retired = frame.record;
      retired_fork_uncertain = frame.fork_uncertain;
      bool newest = true;
      for (uint32_t j = 0U; j != owner.proxy_stack.depth; ++j) {
        const auto& other = owner.proxy_stack.frames[j];
        if (j != i && other.record != nullptr && !other.record->managed_original &&
            other.seq > frame.seq) {
          newest = false;
          break;
        }
      }
      if (!retired->managed_original && newest) owner.hook_ctx = frame.prev_ctx;
      if (owner.bypassed_thunk_target != 0U && ret.entry_sp >= owner.bypassed_thunk_sp) {
        owner.bypassed_thunk_target = 0U;
        owner.bypassed_thunk_sp = 0U;
        owner.bypassed_thunk_lr = 0U;
      }
      raw_sys::raw_zero_bytes(&frame, sizeof(frame));
      frame.unwind_slot = -1;
      uint32_t depth = owner.proxy_stack.depth;
      while (depth != 0U && owner.proxy_stack.frames[depth - 1U].record == nullptr) --depth;
      std::atomic_signal_fence(std::memory_order_release);
      owner.proxy_stack.depth = depth;
      if (depth == 0U) extension = owner.proxy_stack.detach_ext_raw();
      ret.owner = nullptr;
      ret.thunk_caller = 0U;
      ret.state.store(0U, std::memory_order_release);
      break;
    }
  }
  if (extension != nullptr) arena::free_bytes(extension);
  if (retired != nullptr) {
    if (retired_fork_uncertain) {
      if (retired->chain_pin != nullptr) {
        dec_atomic_saturated(retired->chain_pin->fork_uncertain_calls);
      }
      dec_atomic_saturated(retired->fork_uncertain_calls);
    }
    if (retired->chain_pin != nullptr)
      retired->chain_pin->active_calls.fetch_sub(1U, std::memory_order_release);
    retired->active_calls.fetch_sub(1U, std::memory_order_release);
    proxy_release(retired);
  }
  return caller;
}

}  // namespace

bool prepare_x86_proxy_dispatch() noexcept {
  // Each IA-32 dispatcher saves an FXSAVE image including MXCSR and the XMM registers.
  unsigned eax, ebx, ecx, edx;
  constexpr unsigned required = bit_FXSAVE | bit_SSE;
  return __get_cpuid(1, &eax, &ebx, &ecx, &edx) && (edx & required) == required &&
         unwind_providers_ready();
}

bool x86_return_identity_matches(const EngineThreadSlot& owner, uint32_t index, uintptr_t entry_sp,
                                 uintptr_t caller, uint64_t sequence) noexcept {
  if (index >= arch::x86::kTotalReturnCount || sequence == 0U) return false;
  const ReturnSlot& ret = returns[index];
  return ret.state.load(std::memory_order_acquire) == 1U && ret.owner == &owner &&
         ret.entry_sp == entry_sp && ret.sequence == sequence && ret.owner_cookie != 0U &&
         ret.owner_cookie == owner.owner_cookie.load(std::memory_order_acquire) &&
         yukiihook_x86_unwind_lr[index] == caller;
}

int32_t reserve_x86_listener_return(EngineThreadSlot* owner, uintptr_t entry_sp,
                                    uintptr_t caller_eip, uint64_t sequence) noexcept {
#if YUKIIHOOK_ENABLE_LISTENER
  if (owner == nullptr || entry_sp == 0U || caller_eip == 0U || sequence == 0U ||
      owner->owner_cookie.load(std::memory_order_acquire) == 0U)
    return -1;
  const uint32_t index = reserve_return(*owner, entry_sp, caller_eip, sequence, true);
  return index < arch::x86::kTotalReturnCount ? static_cast<int32_t>(index) : -1;
#else
  (void)owner;
  (void)entry_sp;
  (void)caller_eip;
  (void)sequence;
  return -1;
#endif
}

EngineThreadSlot* x86_listener_return_owner(uint32_t index) noexcept {
  if (index < arch::x86::kReturnCount || index >= arch::x86::kTotalReturnCount) return nullptr;
  const ReturnSlot& ret = returns[index];
  // A published return lease pins its owner and shadow-frame storage. The
  // caller still authenticates the complete identity while holding its lock.
  return ret.state.load(std::memory_order_acquire) == 1U ? ret.owner : nullptr;
}

bool release_x86_listener_return(uint32_t index, EngineThreadSlot* owner, uintptr_t entry_sp,
                                 uintptr_t caller_eip, uint64_t sequence) noexcept {
  if (index < arch::x86::kReturnCount || index >= arch::x86::kTotalReturnCount || owner == nullptr)
    return false;
  ReturnSlot& ret = returns[index];
  if (ret.state.load(std::memory_order_acquire) != 1U || ret.owner != owner ||
      ret.entry_sp != entry_sp || yukiihook_x86_unwind_lr[index] != caller_eip ||
      ret.sequence != sequence || sequence == 0U ||
      ret.owner_cookie != owner->owner_cookie.load(std::memory_order_acquire))
    return false;
  uint32_t active = 1U;
  if (!ret.state.compare_exchange_strong(active, 2U, std::memory_order_acq_rel,
                                         std::memory_order_relaxed))
    return false;
  ret.owner = nullptr;
  ret.thunk_caller = 0U;
  ret.state.store(0U, std::memory_order_release);
  return true;
}

bool release_x86_proxy_return(uint32_t index, EngineThreadSlot* owner, uintptr_t entry_sp,
                              uintptr_t caller_eip, uint64_t sequence) noexcept {
  if (index >= arch::x86::kReturnCount || owner == nullptr) return false;
  ReturnSlot& ret = returns[index];
  if (ret.state.load(std::memory_order_acquire) != 1U || ret.owner != owner ||
      ret.entry_sp != entry_sp || yukiihook_x86_unwind_lr[index] != caller_eip ||
      ret.sequence != sequence || sequence == 0U ||
      ret.owner_cookie != owner->owner_cookie.load(std::memory_order_acquire))
    return false;
  uint32_t active = 1U;
  if (!ret.state.compare_exchange_strong(active, 2U, std::memory_order_acq_rel,
                                         std::memory_order_relaxed))
    return false;
  ret.owner = nullptr;
  ret.thunk_caller = 0U;
  ret.state.store(0U, std::memory_order_release);
  return true;
}

void sanitize_x86_returns_after_fork_child(const uint64_t* retained_bits,
                                           const EngineThreadSlot* const* poisoned_slots,
                                           size_t poisoned_count, bool keep_all_live) noexcept {
  for (uint32_t index = 0U; index != arch::x86::kTotalReturnCount; ++index) {
    ReturnSlot& ret = returns[index];
    ret.resume = 0U;
    const uint32_t cur = ret.state.load(std::memory_order_relaxed);
    if (cur == 0U) continue;
    bool keep =
        retained_bits != nullptr && ((retained_bits[index / 64U] >> (index % 64U)) & 1ULL) != 0ULL;
    if (!keep && cur == 1U) {
      if (keep_all_live) {
        keep = true;
      } else if (poisoned_slots != nullptr) {
        for (size_t i = 0U; i != poisoned_count; ++i) {
          if (ret.owner != nullptr && ret.owner == poisoned_slots[i]) {
            keep = true;
            break;
          }
        }
      }
    }
    if (!keep) {
      ret.owner = nullptr;
      ret.owner_cookie = 0U;
      ret.sequence = 0U;
      ret.thunk_caller = 0U;
      ret.entry_sp = 0U;
      yukiihook_x86_unwind_lr[index] = 0U;
      ret.state.store(0U, std::memory_order_release);
    }
  }
}

}  // namespace yukiihook::detail::engine_internal

extern "C" {

__attribute__((used)) uint64_t yukiihook_proxy_enter_x86(void* raw_record, uintptr_t caller_eip,
                                                         uintptr_t entry_sp, uintptr_t caller_ebp,
                                                         void* saved_registers) noexcept {
  using namespace yukiihook::detail::engine_internal;
  auto* record = static_cast<ProxyRecord*>(raw_record);
  if (record == nullptr) return 0U;
  if (!record->managed_original && in_internal_errno_access())
    return fallback(*record, record->target.load(std::memory_order_acquire),
                    record->bypass_target.load(std::memory_order_acquire));
  ScopedErrno errno_guard;
  ProxyPin pin(record);
  bool bypassed = record->bypassed.load(std::memory_order_seq_cst);
  void* target = record->target.load(std::memory_order_seq_cst);
  if (!bypassed && record->bypassed.load(std::memory_order_seq_cst)) {
    bypassed = true;
    target = record->target.load(std::memory_order_seq_cst);
  }
  void* bypass = record->bypass_target.load(std::memory_order_acquire);
  EngineThreadSlot* owner = get_or_alloc_thread_slot(true);
  if (owner == nullptr) return fallback(*record, target, bypass);
  if (!record->managed_original && owner->pthread_stack_end.load(std::memory_order_acquire) == 0U) {
    remember_pthread_stack(*owner);
  }
  ScopedShadowMut mutation(owner, yukiihook::raw_sys::sys_gettid());
  if (!mutation.acquired) return fallback(*record, target, bypass);
  if (record->is_entry_hook) {
    owner->bypassed_thunk_target = 0U;
    owner->bypassed_thunk_sp = 0U;
    owner->bypassed_thunk_lr = 0U;
  }
  if (!record->managed_original && (bypassed || (bypass != nullptr && target == bypass))) {
    record_bypass(*owner, *record, entry_sp, caller_eip);
    return reinterpret_cast<uintptr_t>(target);
  }
  uintptr_t pushed_thunk_caller = 0U;
  if (record->managed_original) {
    if (record->intel_caller_thunk_push) {
      if (saved_registers == nullptr) return 0U;
      pushed_thunk_caller =
          thunk_caller(*owner, record->target_address, caller_eip, entry_sp, saved_registers);
    }
    if (record->intel_caller_register != 0xffU) {
      const uint8_t reg = record->intel_caller_register;
      if (saved_registers == nullptr || reg > 2U) return 0U;
      const uintptr_t resolved_caller =
          thunk_caller(*owner, record->target_address, caller_eip, entry_sp, saved_registers);
      yukiihook::raw_sys::raw_store_unaligned(
          static_cast<uint8_t*>(saved_registers) + (7U - reg) * sizeof(uintptr_t), resolved_caller);
    }
    owner->bypassed_thunk_target = 0U;
    owner->bypassed_thunk_sp = 0U;
    owner->bypassed_thunk_lr = 0U;
  }
  if (!record->managed_original && owner->bypassed_thunk_target != 0U &&
      (owner->bypassed_thunk_target != record->target_address ||
       owner->bypassed_thunk_sp != entry_sp)) {
    owner->bypassed_thunk_target = 0U;
    owner->bypassed_thunk_sp = 0U;
    owner->bypassed_thunk_lr = 0U;
  }
  if (!record->managed_original && owner->ignore_depth != 0U && bypass != nullptr &&
      record->unignorable_downstream.load(std::memory_order_acquire) == 0U) {
    record_bypass(*owner, *record, entry_sp, caller_eip);
    return reinterpret_cast<uintptr_t>(bypass);
  }
  if (!record->managed_original && record->no_reentrant && bypass != nullptr &&
      intel_proxy_has_active_ancestor(owner, record, caller_eip, entry_sp, caller_ebp,
                                      saved_registers)) {
    record_bypass(*owner, *record, entry_sp, caller_eip);
    return reinterpret_cast<uintptr_t>(bypass);
  }
  uint32_t frame_index = 0U;
  while (frame_index != owner->proxy_stack.depth &&
         owner->proxy_stack.frames[frame_index].record != nullptr)
    ++frame_index;
  auto out_of_slots = [&]() noexcept -> uint64_t {
    // PUSH thunks need their own return slot to supply the caller argument.
    // Other recursive originals can borrow an authenticated ancestor's pin.
    if (record->managed_original && !record->intel_caller_thunk_push &&
        intel_proxy_has_active_ancestor(owner, record, caller_eip, entry_sp, caller_ebp,
                                        saved_registers))
      return reinterpret_cast<uintptr_t>(target);
    record_bypass(*owner, *record, entry_sp, caller_eip);
    return fallback(*record, target, bypass);
  };
  if ((frame_index >= ProxyShadowStack::kRegularCap && !in_internal_errno_access()) ||
      owner->next_shadow_seq == UINT64_MAX || !owner->proxy_stack.ensure_slot(frame_index))
    return out_of_slots();
  if (owner->owner_cookie.load(std::memory_order_acquire) == 0U)
    return fallback(*record, target, bypass);
  const bool predecessor_bypassed = record->target_address != 0U &&
                                    owner->bypassed_thunk_target == record->target_address &&
                                    owner->bypassed_thunk_sp == entry_sp;
  const uintptr_t clean_caller =
      predecessor_bypassed ? owner->bypassed_thunk_lr : genuine_caller(caller_eip, entry_sp);
  if (clean_caller == 0U) return fallback(*record, target, bypass);
  const uint64_t sequence = ++owner->next_shadow_seq;
  const uint32_t index =
      reserve_return(*owner, entry_sp, caller_eip, sequence, false, pushed_thunk_caller);
  if (index >= yukiihook::arch::x86::kReturnCount) return out_of_slots();
  ProxyShadowFrame& frame = owner->proxy_stack.frames[frame_index];
  yukiihook::raw_sys::raw_zero_bytes(&frame, sizeof(frame));
  frame.record = record;
  frame.caller_lr = caller_eip;
  frame.entry_sp = entry_sp;
  frame.caller_fp = caller_ebp;
  frame.override_lr = yukiihook::arch::x86::return_slot_address(index);
  frame.unwind_slot = static_cast<int32_t>(index);
  frame.seq = sequence;
  frame.prev_ctx = owner->hook_ctx;
  if (!record->managed_original) {
    void* caller = reinterpret_cast<void*>(clean_caller);
    if (!predecessor_bypassed && record->is_chain_subsequent.load(std::memory_order_acquire) &&
        saved_registers != nullptr) {
      const uintptr_t ancestor = thunk_caller(*owner, record->target_address, caller_eip, entry_sp,
                                              saved_registers, false);
      if (ancestor != 0U) caller = reinterpret_cast<void*>(ancestor);
    }
    owner->hook_ctx = {record->has_closure ? record->user_data : nullptr,
                       record->has_closure ? bypass : nullptr, caller};
  }
  frame.own_ctx = owner->hook_ctx;
  if (!record->managed_original && predecessor_bypassed) {
    owner->bypassed_thunk_target = 0U;
    owner->bypassed_thunk_sp = 0U;
    owner->bypassed_thunk_lr = 0U;
  }
  std::atomic_signal_fence(std::memory_order_release);
  if (frame_index == owner->proxy_stack.depth) owner->proxy_stack.depth = frame_index + 1U;
  pin.record = nullptr;
  return static_cast<uint64_t>(reinterpret_cast<uintptr_t>(target)) |
         (static_cast<uint64_t>(frame.override_lr) << 32U);
}

__attribute__((used)) uintptr_t yukiihook_proxy_leave_x86(uint32_t index,
                                                          uintptr_t final_sp) noexcept {
  return yukiihook::detail::engine_internal::complete_return(index, final_sp);
}

__attribute__((used)) uintptr_t yukiihook_proxy_cleanup_x86(uint32_t index) noexcept {
  using namespace yukiihook::detail::engine_internal;
  if (index >= yukiihook::arch::x86::kTotalReturnCount) __builtin_trap();
  const uintptr_t resume = returns[index].resume;
  uintptr_t caller = 0U;
#if YUKIIHOOK_ENABLE_LISTENER
  if (index >= yukiihook::arch::x86::kReturnCount)
    caller = yukiihook_listener_leave_x86(index, nullptr, 0U);
  else
#endif
    caller = complete_return(index, 0U);
  if (resume == 0U || caller == 0U) __builtin_trap();
  return resume;
}

__attribute__((used)) uintptr_t
yukiihook_x86_resolve_pushed_caller(uintptr_t live_caller) noexcept {
  using namespace yukiihook::detail::engine_internal;
  uint32_t index = 0U;
  if (!yukiihook::arch::x86::return_slot_index(live_caller, &index)) return live_caller;
  const ReturnSlot& ret = returns[index];
  if (ret.state.load(std::memory_order_acquire) != 1U) return live_caller;
  const uintptr_t resolved = ret.thunk_caller;
  return resolved != 0U ? resolved : live_caller;
}

#if YUKIIHOOK_ENABLE_LISTENER || YUKIIHOOK_ENABLE_INSTRUMENT
static void export_saved_context(const void* saved_raw, const void* image,
                                 yukiihook_c_register_context* context) noexcept {
  uint32_t saved[10]{};
  yukiihook::raw_sys::raw_copy_bytes(saved, saved_raw, sizeof(saved));
  context->struct_size = sizeof(*context);
  context->arch = YUKIIHOOK_C_ARCH_X86;
  auto& regs = context->regs.x86;
  regs.eax = saved[7];
  regs.ecx = saved[6];
  regs.edx = saved[5];
  regs.ebx = saved[4];
  regs.esp = reinterpret_cast<uintptr_t>(saved_raw) + 10U * sizeof(uint32_t);
  regs.ebp = saved[2];
  regs.esi = saved[1];
  regs.edi = saved[0];
  regs.eflags = saved[8];
  if (yukiihook::arch::x64_state::export_fxsave32(image, 512U, &regs) !=
      yukiihook::arch::x64_state::Error::kNone)
    __builtin_trap();
}

static void import_saved_context(
    const yukiihook_c_register_context& context, void* saved_raw, void* image, bool allow_fpu_ret,
    bool pop_existing_st0_on_ret,
    const yukiihook::detail::engine_internal::X86St0CarrierState* st0_carrier = nullptr) noexcept {
  uint32_t saved[10]{};
  yukiihook::raw_sys::raw_copy_bytes(saved, saved_raw, sizeof(saved));
  const auto& regs = context.regs.x86;
  saved[7] = regs.eax;
  saved[6] = regs.ecx;
  saved[5] = regs.edx;
  saved[4] = regs.ebx;
  saved[2] = regs.ebp;
  saved[1] = regs.esi;
  saved[0] = regs.edi;
  saved[8] = regs.eflags;
  yukiihook::raw_sys::raw_copy_bytes(saved_raw, saved, sizeof(saved));
  auto flags = yukiihook::arch::x64_state::ImportFlags::kNone;
  if (!allow_fpu_ret && regs.fpu_ret_mode != YUKIIHOOK_C_X86_FPU_RET_NONE) {
    flags = yukiihook::arch::x64_state::ImportFlags::kKeepSt0;
  } else if (regs.fpu_ret_mode == YUKIIHOOK_C_X86_FPU_RET_NONE && st0_carrier != nullptr &&
             st0_carrier->has_carrier) {
    bool same_as_carrier = true;
    for (size_t i = 0U; i != 10U; ++i) {
      if (regs.st0[i] != st0_carrier->carrier_st0[i]) {
        same_as_carrier = false;
        break;
      }
    }
    flags = same_as_carrier ? yukiihook::arch::x64_state::ImportFlags::kKeepSt0
                            : yukiihook::arch::x64_state::ImportFlags::kWriteSt0;
  }
  if (yukiihook::arch::x64_state::import_fxsave32(&regs, image, 512U, flags) !=
      yukiihook::arch::x64_state::Error::kNone)
    __builtin_trap();
  const uint16_t effective_mode =
      allow_fpu_ret ? regs.fpu_ret_mode : static_cast<uint16_t>(YUKIIHOOK_C_X86_FPU_RET_NONE);
  if (effective_mode != YUKIIHOOK_C_X86_FPU_RET_F32 &&
      effective_mode != YUKIIHOOK_C_X86_FPU_RET_F64) {
    return;
  }
  uint8_t ext80[10]{};
  if (effective_mode == YUKIIHOOK_C_X86_FPU_RET_F32) {
    uint32_t bits = 0U;
    yukiihook::raw_sys::raw_copy_bytes(&bits, regs.st0, sizeof(bits));
    const uint16_t sign = static_cast<uint16_t>((bits >> 16U) & 0x8000U);
    const uint32_t exp = (bits >> 23U) & 0xffU;
    const uint32_t frac = bits & 0x7fffffU;
    uint64_t mant = 0ULL;
    uint16_t sexp = sign;
    if (exp == 0xffU) {
      mant = 0x8000000000000000ULL | (static_cast<uint64_t>(frac) << 40U);
      sexp = static_cast<uint16_t>(sign | 0x7fffU);
    } else if (exp != 0U) {
      mant = 0x8000000000000000ULL | (static_cast<uint64_t>(frac) << 40U);
      sexp = static_cast<uint16_t>(sign | static_cast<uint16_t>(exp + 16256U));
    } else if (frac != 0U) {
      const unsigned k = 31U - static_cast<unsigned>(__builtin_clz(frac));
      mant = static_cast<uint64_t>(frac) << (63U - k);
      sexp = static_cast<uint16_t>(sign | static_cast<uint16_t>(16234U + k));
    }
    yukiihook::raw_sys::raw_copy_bytes(ext80, &mant, sizeof(mant));
    yukiihook::raw_sys::raw_copy_bytes(ext80 + 8U, &sexp, sizeof(sexp));
  } else {
    uint64_t bits = 0ULL;
    yukiihook::raw_sys::raw_copy_bytes(&bits, regs.st0, sizeof(bits));
    const uint16_t sign = static_cast<uint16_t>((bits >> 48U) & 0x8000U);
    const uint32_t exp = static_cast<uint32_t>((bits >> 52U) & 0x7ffULL);
    const uint64_t frac = bits & 0xfffffffffffffULL;
    uint64_t mant = 0ULL;
    uint16_t sexp = sign;
    if (exp == 0x7ffU) {
      mant = 0x8000000000000000ULL | (frac << 11U);
      sexp = static_cast<uint16_t>(sign | 0x7fffU);
    } else if (exp != 0U) {
      mant = 0x8000000000000000ULL | (frac << 11U);
      sexp = static_cast<uint16_t>(sign | static_cast<uint16_t>(exp + 15360U));
    } else if (frac != 0ULL) {
      const unsigned k = 63U - static_cast<unsigned>(__builtin_clzll(frac));
      mant = frac << (63U - k);
      sexp = static_cast<uint16_t>(sign | static_cast<uint16_t>(15309U + k));
    }
    yukiihook::raw_sys::raw_copy_bytes(ext80, &mant, sizeof(mant));
    yukiihook::raw_sys::raw_copy_bytes(ext80 + 8U, &sexp, sizeof(sexp));
  }

  auto* bytes = static_cast<uint8_t*>(image);
  uint16_t fsw = 0U;
  yukiihook::raw_sys::raw_copy_bytes(&fsw, bytes + 2U, sizeof(fsw));
  const unsigned top = (fsw >> 11U) & 7U;
  const uint8_t ftw = bytes[4];
  if (pop_existing_st0_on_ret && (ftw & static_cast<uint8_t>(1U << top)) != 0U) {
    yukiihook::raw_sys::raw_copy_bytes(bytes + 32U, ext80, sizeof(ext80));
    yukiihook::raw_sys::raw_zero_bytes(bytes + 42U, 6U);
    return;
  }
  for (size_t s = 7U; s != 0U; --s) {
    yukiihook::raw_sys::raw_copy_bytes(bytes + 32U + s * 16U, bytes + 32U + (s - 1U) * 16U, 16U);
  }
  yukiihook::raw_sys::raw_copy_bytes(bytes + 32U, ext80, sizeof(ext80));
  yukiihook::raw_sys::raw_zero_bytes(bytes + 42U, 6U);
  const unsigned new_top = (top - 1U) & 7U;
  fsw = static_cast<uint16_t>((fsw & ~uint16_t{0x3800U}) | static_cast<uint16_t>(new_top << 11U));
  yukiihook::raw_sys::raw_copy_bytes(bytes + 2U, &fsw, sizeof(fsw));
  bytes[4] = static_cast<uint8_t>(ftw | static_cast<uint8_t>(1U << new_top));
}
#endif

#if YUKIIHOOK_ENABLE_LISTENER
__attribute__((used)) uint64_t yukiihook_x86_listener_enter_saved(void* hub, void* saved,
                                                                  void* image) noexcept {
  yukiihook_c_register_context context{};
  export_saved_context(saved, image, &context);
  yukiihook::detail::engine_internal::X86St0CarrierState st0_carrier{};
  yukiihook::raw_sys::raw_copy_bytes(st0_carrier.initial_st0, context.regs.x86.st0, 10U);
  const uint64_t result = yukiihook_listener_enter_x86(
      hub, &context, reinterpret_cast<uintptr_t>(saved) + 10U * sizeof(uint32_t), &st0_carrier);
  const bool skipped = (result & 0xffffffffULL) == 0U;
  import_saved_context(context, saved, image, skipped, false, &st0_carrier);
  return result;
}

__attribute__((used)) uintptr_t yukiihook_x86_listener_leave_saved(uint32_t index, void* saved,
                                                                   void* image) noexcept {
  yukiihook_c_register_context context{};
  export_saved_context(saved, image, &context);
  context.regs.x86.eip = yukiihook::raw_sys::raw_load_unaligned<uint32_t>(
      static_cast<const uint8_t*>(saved) + 3U * sizeof(uint32_t));
  const uintptr_t caller = yukiihook_listener_leave_x86(
      index, &context, reinterpret_cast<uintptr_t>(saved) + 10U * sizeof(uint32_t));
  import_saved_context(context, saved, image, true, true);
  return caller;
}
#endif

#if YUKIIHOOK_ENABLE_INSTRUMENT
__attribute__((used)) uint64_t yukiihook_x86_instrument_saved(void* raw_record, void* saved,
                                                              void* image) noexcept {
  using yukiihook::detail::engine_internal::InstrumentRecord;
  auto* record = static_cast<InstrumentRecord*>(raw_record);
  record->active_calls.fetch_add(1U, std::memory_order_seq_cst);
  const uintptr_t continuation = record->intel_continuation;
  const bool preserve_only = record->no_simd != 0U;
  yukiihook_c_register_context context{};
  export_saved_context(saved, image, &context);
  const uintptr_t original_sp = context.regs.x86.esp;
  const uintptr_t redirect = yukiihook_instrument_invoke(record, &context);
  if (preserve_only) {
    if (yukiihook::arch::x64_state::export_fxsave32(image, 512U, &context.regs.x86) !=
        yukiihook::arch::x64_state::Error::kNone)
      __builtin_trap();
  }
  import_saved_context(context, saved, image, false, false);
  const bool edited_stack = context.regs.x86.esp != original_sp;
  const auto transfer = yukiihook::detail::engine_internal::get_intel_instrument_transfer(
      record, redirect != 0U ? redirect : continuation, edited_stack,
      edited_stack ? context.regs.x86.esp : 0U);
  if (transfer.address == 0U) __builtin_trap();
  record->active_calls.fetch_sub(1U, std::memory_order_release);
  return static_cast<uint64_t>(transfer.address) |
         (static_cast<uint64_t>(transfer.uses_handoff ? 1U : 0U) << 32U);
}
#endif

[[noreturn]] __attribute__((used, noinline)) void yukiihook_x86_resume_exception(void* exception,
                                                                                 uintptr_t resume) {
  reinterpret_cast<void (*)(_Unwind_Exception*)>(resume)(
      static_cast<_Unwind_Exception*>(exception));
  __builtin_trap();
}

__attribute__((used, noinline)) _Unwind_Reason_Code
yukiihook_x86_proxy_personality(int version, _Unwind_Action actions, uint64_t,
                                _Unwind_Exception* exception, _Unwind_Context* context) noexcept {
  using namespace yukiihook::detail::engine_internal;
  const bool search = (actions & _UA_SEARCH_PHASE) != 0;
  const auto fatal = search ? _URC_FATAL_PHASE1_ERROR : _URC_FATAL_PHASE2_ERROR;
  if (version != 1 || exception == nullptr || context == nullptr ||
      (actions & _UA_FORCE_UNWIND) != 0)
    return fatal;
  const uintptr_t origin =
      reinterpret_cast<uintptr_t>(__builtin_extract_return_addr(__builtin_return_address(0)));
  const auto* provider = yukiihook::detail::find_unwind_provider(origin);
  if (provider == nullptr) return fatal;
  uint32_t index = 0U;
  if (!yukiihook::arch::x86::return_slot_index(provider->get_ip(context), &index) ||
      returns[index].state.load(std::memory_order_acquire) != 1U)
    return fatal;
  if (search) return _URC_CONTINUE_UNWIND;
  ReturnSlot& slot = returns[index];
  slot.resume = reinterpret_cast<uintptr_t>(provider->resume);
  provider->set_gr(context, __builtin_eh_return_data_regno(0),
                   reinterpret_cast<uintptr_t>(exception));
  provider->set_gr(context, __builtin_eh_return_data_regno(1), index);
  provider->set_ip(context, reinterpret_cast<uintptr_t>(&yukiihook_x86_unwind_landingpad));
  return _URC_INSTALL_CONTEXT;
}

}  // extern "C"

#pragma GCC visibility pop
#endif
