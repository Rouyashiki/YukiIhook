// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Rouyashiki <https://rouyashiki.org>

#include "engine/internal_state.hpp"

#if YUKIIHOOK_ENABLE_BACKTRACER
#include "internal/backtracer.hpp"
#if defined(__i386__)
#include <unwind.h>

#include "internal/x86_dispatch.hpp"
extern "C" __attribute__((visibility("hidden"))) _Unwind_Reason_Code
yukiihook_x86_proxy_personality(int version, _Unwind_Action actions, uint64_t exception_class,
                                _Unwind_Exception* exception, _Unwind_Context* context) noexcept;
#endif
#if defined(__x86_64__)
#include <unwind.h>

#include "internal/x64_listener.hpp"
#include "internal/x64_proxy.hpp"
extern "C" __attribute__((visibility("hidden"))) uintptr_t
yukiihook_x64_unwind_take_resume(uint64_t index) noexcept;
extern "C" __attribute__((visibility("hidden"))) bool yukiihook_x64_unwind_cleanup(
    uint64_t index, uintptr_t entry_sp, uintptr_t caller_rip, uintptr_t metadata_address) noexcept;
extern "C" __attribute__((visibility("hidden"))) _Unwind_Reason_Code
yukiihook_x64_call_unwind_personality(int version, _Unwind_Action actions, uint64_t exception_class,
                                      _Unwind_Exception* exception,
                                      _Unwind_Context* context) noexcept;
#if YUKIIHOOK_ENABLE_INSTRUMENT
extern "C" __attribute__((
    visibility("hidden"))) void yukiihook_x64_instrument_transfer_stubs_begin() noexcept;
extern "C" __attribute__((visibility("hidden"))) void
yukiihook_x64_instrument_transfer_stubs_end() noexcept;
#endif
#endif

#pragma GCC visibility push(hidden)

#if defined(__aarch64__)
extern "C" __attribute__((visibility("hidden"))) const char yukiihook_proxy_gcs_target_return_a64[];
#if YUKIIHOOK_ENABLE_LISTENER
extern "C" __attribute__((visibility("hidden")))
const char yukiihook_listener_gcs_target_return_a64[];
#endif
#endif

namespace yukiihook::detail {
using namespace engine_internal;

namespace {

#if YUKIIHOOK_ARCH_SUPPORTED
#if defined(__x86_64__)
constexpr size_t kInternalDispatchCount = 14U;
#elif defined(__i386__)
constexpr size_t kInternalDispatchCount = 14U;
#else
constexpr size_t kInternalDispatchCount = 5U;
#endif
struct InternalDispatchRange {
  std::atomic<uintptr_t> begin{0U};
  std::atomic<uintptr_t> end{0U};
};

struct InternalDispatchTable {
  std::atomic<uint32_t> state{0U};
  std::atomic<uint32_t> upgrade_lock{0U};
  std::atomic<pid_t> initializer_tid{0};
  InternalDispatchRange ranges[kInternalDispatchCount]{};
};

InternalDispatchTable g_internal_dispatch_table{};

void ensure_internal_dispatch_ranges(bool allow_blocking = true) noexcept {
  if (g_internal_dispatch_table.state.load(std::memory_order_acquire) == 2U) return;
  const pid_t self = raw_sys::sys_gettid();
  uint32_t expected_state = 0U;
  if (g_internal_dispatch_table.state.load(std::memory_order_acquire) == 0U) {
    uint32_t ul = 0U;
    if (g_internal_dispatch_table.upgrade_lock.compare_exchange_strong(
            ul, 1U, std::memory_order_acq_rel, std::memory_order_acquire)) {
      g_internal_dispatch_table.initializer_tid.store(self, std::memory_order_release);
      if (g_internal_dispatch_table.state.compare_exchange_strong(
              expected_state, 1U, std::memory_order_acq_rel, std::memory_order_acquire)) {
        const uintptr_t fns[kInternalDispatchCount] = {
#if defined(__x86_64__)
            reinterpret_cast<uintptr_t>(&yukiihook_proxy_enter_x64),
            reinterpret_cast<uintptr_t>(&yukiihook_proxy_leave_x64),
            reinterpret_cast<uintptr_t>(&capture_engine_backtrace),
            reinterpret_cast<uintptr_t>(&backtracer::capture_backtrace),
            reinterpret_cast<uintptr_t>(&yukiihook_proxy_complete_x64),
            reinterpret_cast<uintptr_t>(&yukiihook_x64_unwind_take_resume),
            reinterpret_cast<uintptr_t>(&yukiihook_x64_unwind_cleanup),
            reinterpret_cast<uintptr_t>(&yukiihook_x64_call_unwind_personality),
#if YUKIIHOOK_ENABLE_LISTENER
            reinterpret_cast<uintptr_t>(&yukiihook_listener_enter_x64),
            reinterpret_cast<uintptr_t>(&yukiihook_listener_complete_x64),
            reinterpret_cast<uintptr_t>(&yukiihook_listener_capture_enter_x64),
            reinterpret_cast<uintptr_t>(&yukiihook_listener_capture_leave_x64),
#else
            0U,
            0U,
            0U,
            0U,
#endif
#if YUKIIHOOK_ENABLE_INSTRUMENT
            reinterpret_cast<uintptr_t>(&yukiihook_instrument_invoke),
            reinterpret_cast<uintptr_t>(&yukiihook_instrument_capture_x64),
#else
            0U,
            0U,
#endif
#elif defined(__i386__)
            reinterpret_cast<uintptr_t>(&yukiihook_proxy_enter_x86),
            reinterpret_cast<uintptr_t>(&yukiihook_proxy_leave_x86),
            reinterpret_cast<uintptr_t>(&yukiihook_proxy_cleanup_x86),
            reinterpret_cast<uintptr_t>(&yukiihook_x86_proxy_personality),
            reinterpret_cast<uintptr_t>(&yukiihook_x86_resume_exception),
            reinterpret_cast<uintptr_t>(&yukiihook_x86_resolve_pushed_caller),
            reinterpret_cast<uintptr_t>(&capture_engine_backtrace),
            reinterpret_cast<uintptr_t>(&backtracer::capture_backtrace),
#if YUKIIHOOK_ENABLE_LISTENER
            reinterpret_cast<uintptr_t>(&yukiihook_listener_enter_x86),
            reinterpret_cast<uintptr_t>(&yukiihook_listener_leave_x86),
            reinterpret_cast<uintptr_t>(&yukiihook_x86_listener_enter_saved),
            reinterpret_cast<uintptr_t>(&yukiihook_x86_listener_leave_saved),
#else
            0U,
            0U,
            0U,
            0U,
#endif
#if YUKIIHOOK_ENABLE_INSTRUMENT
            reinterpret_cast<uintptr_t>(&yukiihook_instrument_invoke),
            reinterpret_cast<uintptr_t>(&yukiihook_x86_instrument_saved),
#else
            0U,
            0U,
#endif
#else
#if YUKIIHOOK_ENABLE_LISTENER
            reinterpret_cast<uintptr_t>(&yukiihook_listener_enter) & ~uintptr_t{1},
            reinterpret_cast<uintptr_t>(&yukiihook_listener_exit) & ~uintptr_t{1},
#if defined(__aarch64__)
            reinterpret_cast<uintptr_t>(&yukiihook_listener_enter_gcs) & ~uintptr_t{1},
            reinterpret_cast<uintptr_t>(&yukiihook_listener_exit_gcs) & ~uintptr_t{1},
#else
            0U,
            0U,
#endif
#else
            0U, 0U, 0U, 0U,
#endif
#if YUKIIHOOK_ENABLE_INSTRUMENT
            reinterpret_cast<uintptr_t>(&yukiihook_instrument_invoke) & ~uintptr_t{1},
#else
            0U,
#endif
#endif
        };
        for (size_t i = 0U; i < kInternalDispatchCount; ++i) {
          if (fns[i] == 0U) continue;
          size_t len = 0U;
          TargetBounds b{};
          query_target_bounds(fns[i], &b, allow_blocking);
          if (b.have_symbol_size && b.symbol_size != 0U) {
            len = b.symbol_size;
          }
#if !defined(__x86_64__) && !defined(__i386__)
          else if (allow_blocking) {
            len = 4096U;
          }
#endif
          g_internal_dispatch_table.ranges[i].begin.store(fns[i], std::memory_order_relaxed);
          g_internal_dispatch_table.ranges[i].end.store(len != 0U ? (fns[i] + len) : 0U,
                                                        std::memory_order_release);
        }
        g_internal_dispatch_table.state.store(allow_blocking ? 2U : 3U, std::memory_order_release);
        g_internal_dispatch_table.initializer_tid.store(0, std::memory_order_release);
        g_internal_dispatch_table.upgrade_lock.store(0U, std::memory_order_release);
        return;
      }
      g_internal_dispatch_table.initializer_tid.store(0, std::memory_order_release);
      g_internal_dispatch_table.upgrade_lock.store(0U, std::memory_order_release);
    }
  }
  if (!allow_blocking) return;
  if (g_internal_dispatch_table.state.load(std::memory_order_acquire) == 3U) {
    uint32_t ul = 0U;
    if (g_internal_dispatch_table.upgrade_lock.compare_exchange_strong(
            ul, 1U, std::memory_order_acq_rel, std::memory_order_acquire)) {
      g_internal_dispatch_table.initializer_tid.store(self, std::memory_order_release);
      if (g_internal_dispatch_table.state.load(std::memory_order_acquire) == 3U) {
        for (size_t i = 0U; i < kInternalDispatchCount; ++i) {
          const uintptr_t fn =
              g_internal_dispatch_table.ranges[i].begin.load(std::memory_order_acquire);
          if (fn == 0U) continue;
          TargetBounds b{};
          query_target_bounds(fn, &b);
          if (b.have_symbol_size && b.symbol_size != 0U) {
            g_internal_dispatch_table.ranges[i].end.store(fn + b.symbol_size,
                                                          std::memory_order_release);
          }
        }
        g_internal_dispatch_table.state.store(2U, std::memory_order_release);
      }
      g_internal_dispatch_table.initializer_tid.store(0, std::memory_order_release);
      g_internal_dispatch_table.upgrade_lock.store(0U, std::memory_order_release);
      return;
    }
  }
  if (self > 0 &&
      g_internal_dispatch_table.initializer_tid.load(std::memory_order_acquire) == self) {
    return;
  }
  while (g_internal_dispatch_table.state.load(std::memory_order_acquire) == 1U) {
    if (self > 0 &&
        g_internal_dispatch_table.initializer_tid.load(std::memory_order_acquire) == self) {
      return;
    }
    raw_sys::sys_sched_yield();
  }
}
#endif

}  // namespace

namespace engine_internal {

void backtrace_sanitize_after_fork_child() noexcept {
#if YUKIIHOOK_ARCH_SUPPORTED
  g_internal_dispatch_table.initializer_tid.store(0, std::memory_order_release);
  g_internal_dispatch_table.upgrade_lock.store(0U, std::memory_order_release);
  if (g_internal_dispatch_table.state.load(std::memory_order_relaxed) == 1U) {
    g_internal_dispatch_table.state.store(0U, std::memory_order_release);
  }
#endif
}

}  // namespace engine_internal

namespace {

struct EngineBacktraceCtx {
  yukiihook_c_owned_mapping rx_pools[64]{};
  size_t rx_pool_count = 0U;
};

#if defined(__x86_64__) || defined(__i386__)
struct IntelShadowRead {
  EngineThreadSlot& owner;
  const pid_t process;
  const pid_t tid;
  pid_t reservation = 0;
  bool locked = false;
  bool acquired = false;

  IntelShadowRead(EngineThreadSlot& slot, pid_t self, bool is_current_slot) noexcept
      : owner(slot), process(raw_sys::sys_getpid()), tid(self) {
    if (tid <= 0 || process <= 0) return;
    pid_t expected = 0;
    locked = owner.shadow_mut_tid.compare_exchange_strong(expected, tid, std::memory_order_acquire,
                                                          std::memory_order_relaxed);
    if (!locked && is_current_slot && expected == -tid) {
      expected = -tid;
      locked = owner.shadow_mut_tid.compare_exchange_strong(
          expected, tid, std::memory_order_acquire, std::memory_order_relaxed);
      if (locked) reservation = -tid;
    }
    acquired = locked && raw_sys::sys_getpid() == process &&
               EngineThreadSlot::can_hold_return_frames(owner.load_owner_tid());
  }
  IntelShadowRead(const IntelShadowRead&) = delete;
  IntelShadowRead& operator=(const IntelShadowRead&) = delete;
  ~IntelShadowRead() noexcept {
    if (locked && raw_sys::sys_getpid() == process) {
      pid_t expected = tid;
      (void)owner.shadow_mut_tid.compare_exchange_strong(
          expected, reservation, std::memory_order_release, std::memory_order_relaxed);
    }
  }
};
#endif

#if defined(__x86_64__)
enum class X64CallPc { kUnrelated, kVirtual, kInvalid };

X64CallPc x64_call_pc(uintptr_t pc, uint32_t* index) noexcept {
  const uintptr_t base = reinterpret_cast<uintptr_t>(&yukiihook_x64_call_slots_base);
  if (pc < base || pc - base >= arch::x64::kCallCount * arch::x64::kCallStride)
    return X64CallPc::kUnrelated;
  const uintptr_t offset = (pc - base) % arch::x64::kCallStride;
  if (offset >= arch::x64::kCallLocalCfiOffset) return X64CallPc::kUnrelated;
  // The four instruction boundaries before local-stack CFI all have RSP=S+8.
  static_assert(arch::x64::kCallEntryOffset == 8U && arch::x64::kCallReturnOffset == 16U &&
                arch::x64::kCallLocalCfiOffset == 26U);
  if (offset != 8U && offset != 12U && offset != 16U && offset != 20U) return X64CallPc::kInvalid;
  *index = static_cast<uint32_t>((pc - base) / arch::x64::kCallStride);
  return X64CallPc::kVirtual;
}

backtracer::ShadowReturnResult bt_restore_x64_return(uintptr_t pc, uintptr_t sp,
                                                     uintptr_t* original_pc, bool,
                                                     uintptr_t* adjusted_sp_out, void*) noexcept {
  uint64_t visited[(arch::x64::kCallCount + 63U) / 64U]{};
  bool restored = false;
  EngineThreadSlot* current = nullptr;
  pid_t self = 0;
  for (size_t hop = 0U; hop <= arch::x64::kCallCount; ++hop) {
    uint32_t index = 0U;
    const X64CallPc kind = x64_call_pc(pc, &index);
    if (kind == X64CallPc::kUnrelated) {
      if (restored) {
        *original_pc = pc;
        if (adjusted_sp_out != nullptr) *adjusted_sp_out = sp;
      }
      return restored ? backtracer::ShadowReturnResult::kRestored
                      : backtracer::ShadowReturnResult::kUnrelated;
    }
    if (kind == X64CallPc::kInvalid || hop == arch::x64::kCallCount || sp < sizeof(uintptr_t))
      return backtracer::ShadowReturnResult::kUnavailable;
    const uint64_t bit = uint64_t{1} << (index % 64U);
    if ((visited[index / 64U] & bit) != 0U) return backtracer::ShadowReturnResult::kUnavailable;
    visited[index / 64U] |= bit;
    if (self == 0) {
      self = raw_sys::sys_gettid();
      current = find_current_thread_slot(true);
    }
    uintptr_t caller = 0U;
    const uintptr_t entry_sp = sp - sizeof(uintptr_t);
    auto copy_from_owner = [&](EngineThreadSlot& owner, bool) noexcept {
      IntelShadowRead read(owner, self, &owner == current);
      if (!read.acquired) return false;
      const uint64_t cookie = owner.owner_cookie.load(std::memory_order_acquire);
      if (cookie == 0U || owner.proxy_stack.depth > ProxyShadowStack::kMaxCap) return false;
      for (uint32_t i = 0U; i != owner.proxy_stack.depth; ++i) {
        const ProxyShadowFrame& frame = owner.proxy_stack.frames[i];
        const auto& identity = frame.call_identity;
        if (frame.record == nullptr || frame.entry_sp != entry_sp || frame.owner_cookie != cookie ||
            frame.seq == 0U || frame.caller_lr == 0U || identity.token.index != index ||
            identity.token.reserved != 0U || identity.token.generation == 0U ||
            identity.owner != reinterpret_cast<uintptr_t>(&owner) || identity.seq != frame.seq ||
            identity.entry_sp != entry_sp || !arch::x64::call_token_is_live(identity.token) ||
            frame.override_lr != reinterpret_cast<uintptr_t>(&yukiihook_x64_call_slots_base) +
                                     index * arch::x64::kCallStride + arch::x64::kCallReturnOffset)
          continue;
        caller = frame.caller_lr;
        return true;
      }
#if YUKIIHOOK_ENABLE_LISTENER
      if (owner.listener_stack.depth > ListenerShadowStack::kMaxCap) return false;
      for (uint32_t i = 0U; i != owner.listener_stack.depth; ++i) {
        const ListenerShadowFrame& frame = owner.listener_stack.frames[i];
        const auto& identity = frame.call_identity;
        if (frame.hub == nullptr || frame.entry_sp != entry_sp || frame.owner_cookie != cookie ||
            frame.seq == 0U || frame.caller_lr == 0U || identity.token.index != index ||
            identity.token.reserved != 0U || identity.token.generation == 0U ||
            identity.owner != reinterpret_cast<uintptr_t>(&owner) || identity.seq != frame.seq ||
            identity.entry_sp != entry_sp || !arch::x64::call_token_is_live(identity.token) ||
            frame.override_lr != reinterpret_cast<uintptr_t>(&yukiihook_x64_call_slots_base) +
                                     index * arch::x64::kCallStride + arch::x64::kCallReturnOffset)
          continue;
        caller = frame.caller_lr;
        return true;
      }
#endif
      return false;
    };
    // Only copied scalar C/S identities survive the nonblocking owner lock.
    // Never read reusable CALL metadata or expose its address to the unwinder.
    if (!pop_from_shadow_owner(current, entry_sp, 0U, copy_from_owner))
      return backtracer::ShadowReturnResult::kUnavailable;
    pc = caller;
    restored = true;
  }
  return backtracer::ShadowReturnResult::kUnavailable;
}
#endif

#if defined(__i386__)
backtracer::ShadowReturnResult bt_restore_x86_return(uintptr_t pc, uintptr_t sp,
                                                     uintptr_t* original_pc, bool is_return_address,
                                                     uintptr_t* adjusted_sp_out, void*) noexcept {
  uint32_t visited[(arch::x86::kTotalReturnCount + 31U) / 32U]{};
  const uintptr_t base = reinterpret_cast<uintptr_t>(&yukiihook_x86_unwind_slots_base);
  const uintptr_t end = reinterpret_cast<uintptr_t>(&yukiihook_x86_unwind_slots_end);
  auto result = backtracer::ShadowReturnResult::kUnrelated;
  uintptr_t adjusted_initial_sp = sp;
  uintptr_t tracked_entry_sp = 0U;
  const pid_t self = raw_sys::sys_gettid();
  EngineThreadSlot* current = find_current_thread_slot(true);
  for (uint32_t hop = 0U; hop <= arch::x86::kTotalReturnCount; ++hop) {
    if (pc < base || pc >= end) {
      if (result != backtracer::ShadowReturnResult::kUnrelated) {
        *original_pc = pc;
        if (adjusted_sp_out != nullptr) *adjusted_sp_out = adjusted_initial_sp;
      }
      return result;
    }
    uint32_t index = 0U;
    bool index_pushed = false;
    if (hop == arch::x86::kTotalReturnCount ||
        !arch::x86::classify_return_slot_pc(pc, &index, &index_pushed)) {
      return backtracer::ShadowReturnResult::kUnavailable;
    }
    if (index_pushed && (hop != 0U || is_return_address)) {
      return backtracer::ShadowReturnResult::kUnavailable;
    }
    if (index_pushed && sp > UINTPTR_MAX - sizeof(uintptr_t)) {
      return backtracer::ShadowReturnResult::kUnavailable;
    }
    const uintptr_t effective_sp = index_pushed ? (sp + sizeof(uintptr_t)) : sp;
    if (hop == 0U) {
      adjusted_initial_sp = effective_sp;
      if (effective_sp < sizeof(uintptr_t)) return backtracer::ShadowReturnResult::kUnavailable;
      tracked_entry_sp = effective_sp - sizeof(uintptr_t);
    }
    const uint32_t bit = uint32_t{1} << (index % 32U);
    if ((visited[index / 32U] & bit) != 0U) return backtracer::ShadowReturnResult::kUnavailable;
    visited[index / 32U] |= bit;

    const uintptr_t expected_override = arch::x86::return_slot_address(index);
    const bool allow_ret_pop_match = (hop == 0U && !is_return_address);
    uintptr_t caller = 0U;
    uintptr_t next_tracked_entry_sp = tracked_entry_sp;
    auto copy_from_owner = [&](EngineThreadSlot& owner, bool) noexcept {
      IntelShadowRead read(owner, self, &owner == current);
      if (!read.acquired) return false;
      uintptr_t fuzzy_caller = 0U;
      uintptr_t fuzzy_entry_sp = 0U;
      size_t fuzzy_matches = 0U;
      auto visit_frame = [&](uintptr_t frame_ptr, uintptr_t entry_sp, int32_t unwind_slot,
                             uintptr_t override_lr, uintptr_t caller_lr, uint64_t seq) noexcept {
        if (frame_ptr == 0U || unwind_slot != static_cast<int32_t>(index) || seq == 0U ||
            caller_lr == 0U || override_lr != expected_override) {
          return;
        }
        if (entry_sp == tracked_entry_sp) {
          caller = caller_lr;
          return;
        }
        if (allow_ret_pop_match && entry_sp < tracked_entry_sp &&
            (tracked_entry_sp - entry_sp) <= 4096U &&
            ((tracked_entry_sp - entry_sp) % sizeof(uintptr_t)) == 0U &&
            x86_return_identity_matches(owner, index, entry_sp, caller_lr, seq)) {
          fuzzy_caller = caller_lr;
          fuzzy_entry_sp = entry_sp;
          ++fuzzy_matches;
        }
      };
      if (owner.proxy_stack.depth <= ProxyShadowStack::kMaxCap) {
        for (uint32_t i = 0U; i != owner.proxy_stack.depth && caller == 0U; ++i) {
          const ProxyShadowFrame& frame = owner.proxy_stack.frames[i];
          visit_frame(reinterpret_cast<uintptr_t>(frame.record), frame.entry_sp, frame.unwind_slot,
                      frame.override_lr, frame.caller_lr, frame.seq);
        }
#if YUKIIHOOK_ENABLE_LISTENER
        if (caller == 0U && owner.listener_stack.depth <= ListenerShadowStack::kMaxCap) {
          for (uint32_t i = 0U; i != owner.listener_stack.depth && caller == 0U; ++i) {
            const ListenerShadowFrame& frame = owner.listener_stack.frames[i];
            visit_frame(reinterpret_cast<uintptr_t>(frame.hub), frame.entry_sp, frame.unwind_slot,
                        frame.override_lr, frame.caller_lr, frame.seq);
          }
        }
#endif
      }
      if (caller != 0U) return true;
      if (fuzzy_matches == 1U && fuzzy_caller != 0U) {
        caller = fuzzy_caller;
        next_tracked_entry_sp = fuzzy_entry_sp;
        return true;
      }
      return false;
    };
    if (!pop_from_shadow_owner(current, tracked_entry_sp, 0U, copy_from_owner))
      return backtracer::ShadowReturnResult::kUnavailable;
    if (hop == 0U) {
      // RET imm16 has already removed the arguments. The caller's CFI at
      // the resume PC describes this SP, while the CALL row still includes them.
      result = next_tracked_entry_sp < tracked_entry_sp
                   ? backtracer::ShadowReturnResult::kRestoredAfterCalleeCleanup
                   : backtracer::ShadowReturnResult::kRestored;
    }
    pc = caller;
    tracked_entry_sp = next_tracked_entry_sp;
  }
  return backtracer::ShadowReturnResult::kUnavailable;
}
#endif

bool bt_translate_trampoline_cb(uintptr_t pc, uintptr_t* out_orig_pc, bool is_return_address,
                                void*) noexcept {
  return translate_trampoline_pc_for_unwind(pc, out_orig_pc, nullptr, is_return_address);
}

bool bt_is_internal_pc_cb(uintptr_t pc, void* raw_ctx) noexcept {
#if defined(__aarch64__) || defined(__arm__)
  const uintptr_t pc_raw = strip_pac_insn_ptr(pc) & ~uintptr_t{1};
  const uintptr_t asm_begin =
      reinterpret_cast<uintptr_t>(&yukiihook_asm_dispatch_begin) & ~uintptr_t{1};
  const uintptr_t asm_end =
      reinterpret_cast<uintptr_t>(&yukiihook_asm_dispatch_end) & ~uintptr_t{1};
  if (asm_begin < asm_end && pc_raw >= asm_begin && pc_raw < asm_end) return true;
  const uint32_t rstate = g_internal_dispatch_table.state.load(std::memory_order_acquire);
  if (rstate == 2U || rstate == 3U) {
    for (size_t i = 0U; i < 5U; ++i) {
      const uintptr_t r_begin =
          g_internal_dispatch_table.ranges[i].begin.load(std::memory_order_acquire);
      const uintptr_t r_end =
          g_internal_dispatch_table.ranges[i].end.load(std::memory_order_acquire);
      if (r_begin < r_end && pc_raw >= r_begin && pc_raw < r_end) return true;
    }
  }
  bool is_stub_hdr = false;
  (void)translate_trampoline_pc_for_unwind(pc_raw, nullptr, &is_stub_hdr);
  if (is_stub_hdr) return true;
  const auto* c = static_cast<const EngineBacktraceCtx*>(raw_ctx);
  if (c != nullptr) {
    for (size_t i = 0U; i < c->rx_pool_count; ++i) {
      if (pc_raw >= c->rx_pools[i].base && pc_raw < c->rx_pools[i].base + c->rx_pools[i].size) {
        return true;
      }
    }
  }
  return false;
#elif defined(__x86_64__) || defined(__i386__)
  const uintptr_t pc_raw = pc;
  const uintptr_t ranges[][2] = {
#if defined(__x86_64__)
      {reinterpret_cast<uintptr_t>(&yukiihook_x64_entry_slots_base),
       reinterpret_cast<uintptr_t>(&yukiihook_x64_entry_slots_end)},
      {reinterpret_cast<uintptr_t>(&yukiihook_x64_call_slots_base),
       reinterpret_cast<uintptr_t>(&yukiihook_x64_call_slots_end)},
      {reinterpret_cast<uintptr_t>(&yukiihook_proxy_dispatch_x64),
       reinterpret_cast<uintptr_t>(&yukiihook_proxy_dispatch_x64_end)},
      {reinterpret_cast<uintptr_t>(&yukiihook_proxy_exit_x64),
       reinterpret_cast<uintptr_t>(&yukiihook_proxy_exit_x64_end)},
#if YUKIIHOOK_ENABLE_LISTENER
      {reinterpret_cast<uintptr_t>(&yukiihook_listener_dispatch_x64),
       reinterpret_cast<uintptr_t>(&yukiihook_listener_dispatch_x64_end)},
      {reinterpret_cast<uintptr_t>(&yukiihook_listener_exit_x64),
       reinterpret_cast<uintptr_t>(&yukiihook_listener_exit_x64_end)},
#endif
#if YUKIIHOOK_ENABLE_INSTRUMENT
      {reinterpret_cast<uintptr_t>(&yukiihook_instrument_dispatch_x64),
       reinterpret_cast<uintptr_t>(&yukiihook_instrument_dispatch_x64_end)},
      {reinterpret_cast<uintptr_t>(&yukiihook_x64_instrument_transfer_stubs_begin),
       reinterpret_cast<uintptr_t>(&yukiihook_x64_instrument_transfer_stubs_end)},
#endif
      {reinterpret_cast<uintptr_t>(&yukiihook_x64_unwind_landingpad),
       reinterpret_cast<uintptr_t>(&yukiihook_x64_unwind_landingpad_end)}
#else
      {reinterpret_cast<uintptr_t>(&yukiihook_x86_unwind_slots_base),
       reinterpret_cast<uintptr_t>(&yukiihook_x86_unwind_slots_end)},
      {reinterpret_cast<uintptr_t>(&yukiihook_proxy_dispatch_x86),
       reinterpret_cast<uintptr_t>(&yukiihook_proxy_dispatch_x86_end)},
      {reinterpret_cast<uintptr_t>(&yukiihook_proxy_exit_x86),
       reinterpret_cast<uintptr_t>(&yukiihook_proxy_exit_x86_end)},
      {reinterpret_cast<uintptr_t>(&yukiihook_x86_push_thunk_caller),
       reinterpret_cast<uintptr_t>(&yukiihook_x86_push_thunk_caller_end)},
#if YUKIIHOOK_ENABLE_LISTENER
      {reinterpret_cast<uintptr_t>(&yukiihook_listener_dispatch_x86),
       reinterpret_cast<uintptr_t>(&yukiihook_listener_dispatch_x86_end)},
      {reinterpret_cast<uintptr_t>(&yukiihook_listener_exit_x86),
       reinterpret_cast<uintptr_t>(&yukiihook_listener_exit_x86_end)},
#endif
#if YUKIIHOOK_ENABLE_INSTRUMENT
      {reinterpret_cast<uintptr_t>(&yukiihook_instrument_dispatch_x86),
       reinterpret_cast<uintptr_t>(&yukiihook_instrument_dispatch_x86_end)},
#endif
      {reinterpret_cast<uintptr_t>(&yukiihook_x86_unwind_landingpad),
       reinterpret_cast<uintptr_t>(&yukiihook_x86_unwind_landingpad_end)}
#endif
  };
  for (const auto& range : ranges) {
    if (pc_raw >= range[0] && pc_raw < range[1]) return true;
  }
  const uint32_t rstate = g_internal_dispatch_table.state.load(std::memory_order_acquire);
  if (rstate == 2U || rstate == 3U) {
    for (const auto& range : g_internal_dispatch_table.ranges) {
      if (pc_raw >= range.begin.load(std::memory_order_acquire) &&
          pc_raw < range.end.load(std::memory_order_acquire))
        return true;
    }
  }
  bool is_stub_header = false;
  (void)translate_trampoline_pc_for_unwind(pc_raw, nullptr, &is_stub_header);
  if (is_stub_header) return true;
  const auto* ctx = static_cast<const EngineBacktraceCtx*>(raw_ctx);
  if (ctx != nullptr) {
    for (size_t i = 0U; i < ctx->rx_pool_count; ++i) {
      if (pc_raw >= ctx->rx_pools[i].base && pc_raw - ctx->rx_pools[i].base < ctx->rx_pools[i].size)
        return true;
    }
  }
  return false;
#else
  (void)pc;
  (void)raw_ctx;
  return false;
#endif
}

#if defined(__arm__) && YUKIIHOOK_ENABLE_LISTENER
bool bt_step_custom_arm32_cb(uintptr_t lookup_pc, uint32_t regs[16],
                             const backtracer::UnwindHooks& hooks,
                             uintptr_t* next_pc_out) noexcept {
  const uintptr_t begin = reinterpret_cast<uintptr_t>(&yukiihook_listener_exit_a32) & ~uintptr_t{1};
  const uintptr_t end =
      reinterpret_cast<uintptr_t>(&yukiihook_listener_exit_a32_end) & ~uintptr_t{1};
  if (begin >= end || lookup_pc <= begin || lookup_pc >= end) return false;

  uint32_t ctx_sp = 0U;
  uint32_t resolved_sp = 0U;
  const uint32_t r4_val = regs[4];
  const uint32_t vsp = regs[13];
  if (r4_val != 0U && vsp <= r4_val && r4_val - vsp <= 8U) {
    uint32_t saved_sp = 0U;
    if (sig_guard::safe_read_bytes(static_cast<uintptr_t>(r4_val) + 68U, &saved_sp,
                                   sizeof(saved_sp)) &&
        (saved_sp == r4_val + 816U || saved_sp == r4_val + 820U)) {
      ctx_sp = r4_val;
      resolved_sp = saved_sp;
    }
  }
  if (ctx_sp == 0U && hooks.shadow_frames != nullptr) {
    for (size_t i = 0U; i < hooks.shadow_count; ++i) {
      const backtracer::ShadowFrameEntry& sf = hooks.shadow_frames[i];
      if (sf.consumed || (sf.override_lr & ~uintptr_t{1}) != begin || sf.entry_sp <= 816U) continue;
      const uint32_t cand_ctx = static_cast<uint32_t>((sf.entry_sp & ~uintptr_t{7}) - 816U);
      if (vsp <= cand_ctx + 64U && cand_ctx - (vsp < cand_ctx ? vsp : cand_ctx) <= 128U) {
        uint32_t saved_sp = 0U;
        if (sig_guard::safe_read_bytes(static_cast<uintptr_t>(cand_ctx) + 68U, &saved_sp,
                                       sizeof(saved_sp)) &&
            saved_sp == static_cast<uint32_t>(sf.entry_sp)) {
          ctx_sp = cand_ctx;
          resolved_sp = saved_sp;
          break;
        }
      }
    }
  }
  if (ctx_sp == 0U) return false;
  uint32_t saved_callee[8]{};
  if (!sig_guard::safe_read_bytes(static_cast<uintptr_t>(ctx_sp) + 32U, saved_callee,
                                  sizeof(saved_callee))) {
    return false;
  }
  for (size_t i = 0U; i < 8U; ++i) regs[4U + i] = saved_callee[i];
  regs[13] = resolved_sp;
  regs[14] = 0U;
  *next_pc_out = begin;
  return true;
}
#endif

#if (defined(__x86_64__) || defined(__i386__)) && YUKIIHOOK_ENABLE_LISTENER
bool bt_find_live_invocation(const yukiihook_c_register_context* context,
                             ActiveInvocationFrame* out_frame) noexcept {
  return listener_find_live_invocation(context, out_frame);
}
#endif

}  // namespace

__attribute__((noinline)) int32_t
capture_engine_backtrace(const yukiihook_c_register_context* optional_context, uint32_t flags,
                         yukiihook_c_backtrace_frame* out_frames, size_t capacity,
                         size_t* out_total, uintptr_t skip_below_sp) noexcept {
  (void)skip_below_sp;
  const void* fp_pin = __builtin_frame_address(0);
  __asm__ volatile("" : : "r"(fp_pin) : "memory");
  const uintptr_t wrapper_ret_pc =
      strip_pac_insn_ptr(reinterpret_cast<uintptr_t>(__builtin_return_address(0)));

  EngineBacktraceCtx bt_ctx{};
#if defined(__aarch64__) || defined(__arm__)
  backtracer::ShadowFrameEntry shadow_entries[96]{};
#else
  backtracer::ShadowFrameEntry* shadow_entries = nullptr;
#endif
  size_t shadow_count = 0U;

  const bool in_monitor = symbol_monitor_active_on_current_thread();
  bool on_altstack = false;
  (void)raw_sys::sys_query_sigaltstack(nullptr, nullptr, &on_altstack);
  const bool non_blocking = (optional_context != nullptr) || in_monitor || on_altstack ||
                            arena::is_locked_by_current_thread();

#if defined(__aarch64__) || defined(__arm__)
  if (!non_blocking) {
    prune_current_thread_unwound_frames();
  }
  const uint32_t eff_flags =
      flags == 0U ? static_cast<uint32_t>(YUKIIHOOK_C_BACKTRACE_DEFAULT) : flags;
  if ((eff_flags & YUKIIHOOK_C_BACKTRACE_SKIP_INTERNAL) != 0U) {
    ensure_internal_dispatch_ranges(!non_blocking);
    auto collect_rx = [&](const yukiihook_c_owned_mapping& rec) noexcept {
      if (rec.kind == YUKIIHOOK_C_MAPPING_ISLAND_RX && bt_ctx.rx_pool_count < 64U) {
        bt_ctx.rx_pools[bt_ctx.rx_pool_count++] = rec;
      }
    };
    if (non_blocking) {
      (void)island_pool().try_enumerate_mappings(YUKIIHOOK_C_MAPPING_ISLAND_RX,
                                                 YUKIIHOOK_C_MAPPING_ISLAND_RW, collect_rx);
      (void)mini_island_pool().try_enumerate_mappings(YUKIIHOOK_C_MAPPING_ISLAND_RX,
                                                      YUKIIHOOK_C_MAPPING_ISLAND_RW, collect_rx);
    } else {
      island_pool().enumerate_mappings(YUKIIHOOK_C_MAPPING_ISLAND_RX, YUKIIHOOK_C_MAPPING_ISLAND_RW,
                                       collect_rx);
      mini_island_pool().enumerate_mappings(YUKIIHOOK_C_MAPPING_ISLAND_RX,
                                            YUKIIHOOK_C_MAPPING_ISLAND_RW, collect_rx);
    }
  }
  if (const EngineThreadSlot* tslot = find_current_thread_slot(non_blocking)) {
    uint32_t proxies = tslot->proxy_stack.depth;
#if YUKIIHOOK_ENABLE_LISTENER
    uint32_t listeners = tslot->listener_stack.depth;
#endif
    // A listener and a proxy can forward at the same SP. Preserve their actual
    // nesting order when both saved header registers are visible to the unwinder.
    while (shadow_count < 96U) {
#if YUKIIHOOK_ENABLE_LISTENER
      if (listeners != 0U && (proxies == 0U || tslot->listener_stack.frames[listeners - 1U].seq >
                                                   tslot->proxy_stack.frames[proxies - 1U].seq)) {
        const auto& lf = tslot->listener_stack.frames[--listeners];
        shadow_entries[shadow_count++] = {lf.override_lr, lf.caller_lr, lf.entry_sp,
                                          lf.gcs_header,  false,        23U};
        continue;
      }
#endif
      if (proxies == 0U) break;
      const auto& pf = tslot->proxy_stack.frames[--proxies];
      shadow_entries[shadow_count++] = {pf.override_lr, pf.caller_lr, pf.entry_sp,
                                        pf.gcs_header,  false,        19U};
    }
#if YUKIIHOOK_ENABLE_LISTENER
    const uintptr_t listener_exit_pc =
#if defined(__aarch64__)
        reinterpret_cast<uintptr_t>(&yukiihook_listener_exit_a64) & ~uintptr_t{1};
#else
        reinterpret_cast<uintptr_t>(&yukiihook_listener_exit_a32) & ~uintptr_t{1};
#endif
    for (const ActiveDispatchOverflowChunk* chunk = tslot->dispatch_stack.overflow_top;
         chunk != nullptr && shadow_count < 96U; chunk = chunk->prev) {
      for (uint32_t i = chunk->count; i != 0U && shadow_count < 96U; --i) {
        const ActiveDispatchFrame& df = chunk->frames[i - 1U];
        if (df.leave_caller_lr != 0U) {
          shadow_entries[shadow_count++] = {listener_exit_pc, df.leave_caller_lr, df.leave_entry_sp,
                                            0U, false};
        }
      }
    }
    const uint32_t inline_disp = tslot->dispatch_stack.depth < ActiveDispatchStack::kCap
                                     ? tslot->dispatch_stack.depth
                                     : ActiveDispatchStack::kCap;
    for (uint32_t i = inline_disp; i != 0U && shadow_count < 96U; --i) {
      const ActiveDispatchFrame& df = tslot->dispatch_stack.frames[i - 1U];
      if (df.leave_caller_lr != 0U) {
        shadow_entries[shadow_count++] = {listener_exit_pc, df.leave_caller_lr, df.leave_entry_sp,
                                          0U, false};
      }
    }
#endif
    if (shadow_count > 1U) {
      // Sort by ascending entry_sp (innermost frame first), keeping stable LIFO order for ties.
      for (size_t i = 1U; i < shadow_count; ++i) {
        const backtracer::ShadowFrameEntry key = shadow_entries[i];
        size_t j = i;
        while (j > 0U && shadow_entries[j - 1U].entry_sp > key.entry_sp) {
          shadow_entries[j] = shadow_entries[j - 1U];
          --j;
        }
        shadow_entries[j] = key;
      }
    }
  }
#elif defined(__x86_64__) || defined(__i386__)
  const uint32_t eff_flags =
      flags == 0U ? static_cast<uint32_t>(YUKIIHOOK_C_BACKTRACE_DEFAULT) : flags;
  if ((eff_flags & YUKIIHOOK_C_BACKTRACE_SKIP_INTERNAL) != 0U) {
    ensure_internal_dispatch_ranges(!non_blocking);
    auto collect_rx = [&](const yukiihook_c_owned_mapping& rec) noexcept {
      if (rec.kind == YUKIIHOOK_C_MAPPING_ISLAND_RX && bt_ctx.rx_pool_count < 64U)
        bt_ctx.rx_pools[bt_ctx.rx_pool_count++] = rec;
    };
    if (non_blocking) {
      (void)island_pool().try_enumerate_mappings(YUKIIHOOK_C_MAPPING_ISLAND_RX,
                                                 YUKIIHOOK_C_MAPPING_ISLAND_RW, collect_rx);
      (void)mini_island_pool().try_enumerate_mappings(YUKIIHOOK_C_MAPPING_ISLAND_RX,
                                                      YUKIIHOOK_C_MAPPING_ISLAND_RW, collect_rx);
    } else {
      island_pool().enumerate_mappings(YUKIIHOOK_C_MAPPING_ISLAND_RX, YUKIIHOOK_C_MAPPING_ISLAND_RW,
                                       collect_rx);
      mini_island_pool().enumerate_mappings(YUKIIHOOK_C_MAPPING_ISLAND_RX,
                                            YUKIIHOOK_C_MAPPING_ISLAND_RW, collect_rx);
    }
  }
#endif

  backtracer::UnwindHooks hooks{};
#if defined(__x86_64__)
  hooks.restore_shadow_return = &bt_restore_x64_return;
#elif defined(__i386__)
  hooks.restore_shadow_return = &bt_restore_x86_return;
#endif
#if defined(__aarch64__)
  hooks.proxy_gcs_return = reinterpret_cast<uintptr_t>(yukiihook_proxy_gcs_target_return_a64);
#if YUKIIHOOK_ENABLE_LISTENER
  hooks.listener_gcs_return = reinterpret_cast<uintptr_t>(yukiihook_listener_gcs_target_return_a64);
#endif
#endif
  hooks.shadow_frames = shadow_entries;
  hooks.shadow_count = shadow_count;
  hooks.translate_trampoline = &bt_translate_trampoline_cb;
  hooks.is_internal_pc = &bt_is_internal_pc_cb;
#if defined(__arm__) && YUKIIHOOK_ENABLE_LISTENER
  hooks.step_custom_arm32 = &bt_step_custom_arm32_cb;
#endif
  hooks.ctx = &bt_ctx;
  hooks.skip_exact_pc = optional_context == nullptr ? wrapper_ret_pc : 0U;
  hooks.avoid_dl_iterate_phdr = non_blocking;
  hooks.avoid_blocking_locks = non_blocking;

#if (defined(__x86_64__) || defined(__i386__)) && YUKIIHOOK_ENABLE_LISTENER
  yukiihook_c_register_context return_context{};
  ActiveInvocationFrame invocation{};
  if (optional_context != nullptr && bt_find_live_invocation(optional_context, &invocation) &&
      invocation.pub_ctx != nullptr) {
    const uintptr_t caller = reinterpret_cast<uintptr_t>(invocation.pub_ctx->caller_lr);
#if defined(__x86_64__)
    const uintptr_t pc = optional_context->regs.x64.rip;
    const uintptr_t sp = optional_context->regs.x64.rsp;
#else
    const uintptr_t pc = optional_context->regs.x86.eip;
    const uintptr_t sp = optional_context->regs.x86.esp;
#endif
    if (caller != 0U && sp <= UINTPTR_MAX - sizeof(uintptr_t)) {
      if (invocation.in_on_enter) {
        hooks.initial_frame_pc = pc;
        hooks.initial_frame_sp = sp;
        hooks.initial_caller_pc = caller;
        hooks.initial_caller_sp = sp + sizeof(uintptr_t);
      } else {
        raw_sys::raw_copy_bytes(&return_context, optional_context, sizeof(return_context));
#if defined(__x86_64__)
        // x64 exits retain the real return word until their final RET.
        return_context.regs.x64.rsp = sp + sizeof(uintptr_t);
        return_context.regs.x64.rip = caller;
#else
        // IA32 normal and short-circuit exits both set SP after RET + callee cleanup.
        return_context.regs.x86.eip = caller;
        if (invocation.entry_sp != 0U && invocation.entry_sp <= UINTPTR_MAX - sizeof(uintptr_t) &&
            sp > invocation.entry_sp + sizeof(uintptr_t)) {
          hooks.context_post_callee_cleanup = true;
        }
#endif
        optional_context = &return_context;
        hooks.context_is_return_pc = true;
      }
    }
  }
#endif

  const int32_t rc = backtracer::capture_backtrace(optional_context, flags, hooks, out_frames,
                                                   capacity, out_total);
  __asm__ volatile("" : : : "memory");
  return rc;
}

}  // namespace yukiihook::detail

#pragma GCC visibility pop

#else
#pragma GCC visibility push(hidden)
namespace yukiihook::detail {
namespace engine_internal {
void backtrace_sanitize_after_fork_child() noexcept {}
}  // namespace engine_internal

int32_t capture_engine_backtrace(const yukiihook_c_register_context*, uint32_t,
                                 yukiihook_c_backtrace_frame*, size_t, size_t* out_total,
                                 uintptr_t) noexcept {
  if (out_total != nullptr) *out_total = 0U;
  return YUKIIHOOK_C_FEATURE_DISABLED;
}
}  // namespace yukiihook::detail
#pragma GCC visibility pop
#endif
