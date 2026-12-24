// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Rouyashiki <https://rouyashiki.org>

#if defined(__aarch64__)
#include <sys/auxv.h>
#endif

#include "engine/internal_state.hpp"
#if defined(__linux__) && (defined(__x86_64__) || defined(__i386__))
#include "internal/backtracer.hpp"
#if defined(__i386__)
#include "internal/x86_dispatch.hpp"
#endif
#endif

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

#if defined(__linux__) && (defined(__x86_64__) || defined(__i386__))
namespace {
// Current TID liveness keeps this slot's storage from dead-owner reclamation.
// Pair every context read with the same release/acquire lock used by reclaim.
struct IntelCurrentShadowAccess {
  EngineThreadSlot* slot;
  const pid_t process = raw_sys::sys_getpid();
  const pid_t tid = raw_sys::sys_gettid();
  pid_t reservation = 0;
  bool locked = false;
  bool acquired = false;

  explicit IntelCurrentShadowAccess(EngineThreadSlot* owner, bool current_only = true) noexcept
      : slot(owner) {
    if (slot == nullptr || tid <= 0 || process <= 0) return;
    pid_t expected = 0;
    locked = slot->shadow_mut_tid.compare_exchange_strong(expected, tid, std::memory_order_acquire,
                                                          std::memory_order_relaxed);
    if (!locked && expected == -tid) {
      expected = -tid;
      locked = slot->shadow_mut_tid.compare_exchange_strong(
          expected, tid, std::memory_order_acquire, std::memory_order_relaxed);
      if (locked) reservation = -tid;
    }
    acquired = locked && raw_sys::sys_getpid() == process &&
               (current_only ? slot->load_owner_tid() == tid
                             : EngineThreadSlot::can_hold_return_frames(slot->load_owner_tid()));
  }
  IntelCurrentShadowAccess(const IntelCurrentShadowAccess&) = delete;
  IntelCurrentShadowAccess& operator=(const IntelCurrentShadowAccess&) = delete;
  ~IntelCurrentShadowAccess() noexcept {
    if (locked && raw_sys::sys_getpid() == process) {
      pid_t expected = tid;
      (void)slot->shadow_mut_tid.compare_exchange_strong(
          expected, reservation, std::memory_order_release, std::memory_order_relaxed);
    }
  }
};

struct IntelContextFrame {
  CurrentHookContext context{};
  uintptr_t caller = 0U;
  uintptr_t caller_fp = 0U;
  bool supplies_context = false;
  uintptr_t entry_target = 0U;
  const ProxyRecord* record = nullptr;
  const EngineThreadSlot* owner = nullptr;
  uint64_t seq = 0ULL;
#if YUKIIHOOK_ENABLE_LISTENER
  const ListenerTargetHub* hub = nullptr;
#endif
};

template <typename Frame>
bool matches_intel_return(const EngineThreadSlot& owner, const Frame& frame, uintptr_t pc,
                          uintptr_t sp, uint32_t index) noexcept {
  if (frame.seq == 0U || frame.caller_lr == 0U || frame.override_lr != pc ||
      sp < sizeof(uintptr_t) || frame.entry_sp != sp - sizeof(uintptr_t))
    return false;
#if defined(__x86_64__)
  const auto& identity = frame.call_identity;
  return frame.owner_cookie != 0U &&
         frame.owner_cookie == owner.owner_cookie.load(std::memory_order_acquire) &&
         identity.owner == reinterpret_cast<uintptr_t>(&owner) && identity.seq == frame.seq &&
         identity.entry_sp == frame.entry_sp && identity.token.index == index &&
         identity.token.reserved == 0U && identity.token.generation != 0U &&
         arch::x64::call_token_is_live(identity.token);
#else
  return frame.unwind_slot == static_cast<int32_t>(index) &&
         x86_return_identity_matches(owner, index, frame.entry_sp, frame.caller_lr, frame.seq);
#endif
}

bool read_intel_context_frame(uintptr_t pc, uintptr_t sp, uint32_t index,
                              EngineThreadSlot* locked_owner, IntelContextFrame* out,
                              bool block_on_foreign = false) noexcept {
  auto copy = [&](EngineThreadSlot& owner) noexcept {
    if (!EngineThreadSlot::can_hold_return_frames(owner.load_owner_tid()) ||
        owner.proxy_stack.depth > ProxyShadowStack::kMaxCap)
      return false;
    for (uint32_t i = 0U; i != owner.proxy_stack.depth; ++i) {
      const ProxyShadowFrame& frame = owner.proxy_stack.frames[i];
      if (frame.record == nullptr || !matches_intel_return(owner, frame, pc, sp, index)) continue;
      *out = {frame.own_ctx,
              frame.caller_lr,
              frame.caller_fp,
              !frame.record->managed_original,
              frame.record->is_entry_hook ? frame.record->target_address : 0U,
              frame.record,
              &owner,
              frame.seq,
#if YUKIIHOOK_ENABLE_LISTENER
              nullptr
#endif
      };
      return true;
    }
#if YUKIIHOOK_ENABLE_LISTENER
    if (owner.listener_stack.depth > ListenerShadowStack::kMaxCap) return false;
    for (uint32_t i = 0U; i != owner.listener_stack.depth; ++i) {
      const ListenerShadowFrame& frame = owner.listener_stack.frames[i];
      if (frame.hub == nullptr || !matches_intel_return(owner, frame, pc, sp, index)) continue;
      *out = {{},      frame.caller_lr, frame.caller_fp, false,    0U,
              nullptr, &owner,          frame.seq,       frame.hub};
      return true;
    }
#endif
    return false;
  };
  auto read = [&](EngineThreadSlot& owner, bool) noexcept {
    if (&owner == locked_owner) return copy(owner);
    if (block_on_foreign) {
      alloc_detail::ScopedAsyncSignalMask mask(true);
      ScopedShadowMut held(&owner, raw_sys::sys_gettid(), true);
      return held.acquired && EngineThreadSlot::can_hold_return_frames(owner.load_owner_tid()) &&
             copy(owner);
    }
    IntelCurrentShadowAccess held(&owner, false);
    return held.acquired && copy(owner);
  };
  return pop_from_shadow_owner(locked_owner != nullptr ? locked_owner : find_current_thread_slot(),
                               sp, 0U, read);
}

#if defined(__i386__)
__attribute__((noinline)) uintptr_t intel_context_pc() noexcept {
  return reinterpret_cast<uintptr_t>(__builtin_return_address(0));
}
#endif

// Deep helper calls can separate a closure, a recursive original or a callback
// waiting for itself from its native return. A fixed cutoff loses that return.
// Extend the walk in batches only while the SP advances on the same stack.
// The stack bounds never substitute for a matching return identity.
struct IntelStackWalk {
  static constexpr size_t kBatch = 128U;
  const uintptr_t start_sp;
  uintptr_t progress_sp = start_sp;
  uintptr_t stack_end = 0U;
  size_t remaining = kBatch;

  [[nodiscard]] bool next(uintptr_t sp, const EngineThreadSlot* owner = nullptr) noexcept {
    if (remaining == 0U) {
      if (sp <= progress_sp || sp - progress_sp < kBatch * sizeof(uintptr_t)) return false;
      if (stack_end == 0U) stack_end = limit(owner);
      if (sp > stack_end) return false;
      progress_sp = sp;
      remaining = kBatch;
    }
    --remaining;
    return true;
  }

  // Query a fiber's mapping only on a deep walk. Keep the VMA parser and
  // its scratch space off the dispatcher's common path.
  [[nodiscard]] __attribute__((noinline)) uintptr_t
  limit(const EngineThreadSlot* owner) const noexcept {
    if (owner != nullptr) {
      const uintptr_t hi = owner->pthread_stack_end.load(std::memory_order_acquire);
      const uintptr_t lo = owner->pthread_stack_begin.load(std::memory_order_acquire);
      if (start_sp >= lo && start_sp < hi) return hi;
    }
    bounds_detail::ParsedVma vma{};
    return query_rw_stack_vma(start_sp, &vma) ? vma.end : 0U;
  }
};

// Only a real native call chain can select a context. Address ordering or a
// matching return word alone cannot distinguish adjacent, suspended fibers.
// Unverifiable/nonlocal frames keep their leases but never supply stale data.
__attribute__((noinline)) CurrentHookContext
walk_intel_context(const uint64_t* seed, uintptr_t seed_pc, EngineThreadSlot* locked_owner,
                   uintptr_t entry_target, IntelProxyBridgePresence* bridge_presence) noexcept {
  if (bridge_presence != nullptr) *bridge_presence = IntelProxyBridgePresence::kUnknown;
  constexpr size_t kSp = YUKIIHOOK_ARCH_X64 ? 7U : 4U;
  constexpr size_t kFp = YUKIIHOOK_ARCH_X64 ? 6U : 5U;
  constexpr size_t kIp = YUKIIHOOK_ARCH_X64 ? 16U : 8U;
  uint64_t regs[backtracer::detail::DwarfState::kMaxRegs]{};
  uintptr_t pc = 0U;
  uint64_t known = 0U;
#if defined(__x86_64__)
  known = (1ULL << 3U) | (1ULL << 6U) | (1ULL << 7U) | (0xfULL << 12U);
#else
  known = 0x1fULL << 3U;
#endif
  if (seed != nullptr) {
    raw_sys::raw_copy_bytes(regs, seed, sizeof(regs));
    pc = seed_pc;
  } else {
#if defined(__x86_64__)
    uint64_t saved[5]{};
    uintptr_t fp, sp;
    asm volatile(
        "mov %%rbx, 0(%3)\n\t"
        "mov %%r12, 8(%3)\n\t"
        "mov %%r13, 16(%3)\n\t"
        "mov %%r14, 24(%3)\n\t"
        "mov %%r15, 32(%3)\n\t"
        "mov %%rbp, %0\n\t"
        "mov %%rsp, %1\n\t"
        "lea (%%rip), %2"
        : "=&r"(fp), "=&r"(sp), "=&r"(pc)
        : "r"(saved)
        : "memory");
    regs[3] = saved[0];
    regs[6] = fp;
    regs[7] = sp;
    regs[12] = saved[1];
    regs[13] = saved[2];
    regs[14] = saved[3];
    regs[15] = saved[4];
#else
    uintptr_t bx, bp, si, di, sp;
    pc = intel_context_pc();
    asm volatile(
        "movl %%ebx, %0\n\t"
        "movl %%ebp, %1\n\t"
        "movl %%esi, %2\n\t"
        "movl %%edi, %3\n\t"
        "movl %%esp, %4"
        : "=m"(bx), "=m"(bp), "=m"(si), "=m"(di), "=m"(sp)
        :
        : "memory");
    regs[3] = bx;
    regs[4] = sp;
    regs[5] = bp;
    regs[6] = si;
    regs[7] = di;
#endif
  }
  bool exact = seed == nullptr;
  backtracer::detail::UnwindModuleTable table{};
  IntelStackWalk walk{static_cast<uintptr_t>(regs[kSp])};
  while (pc != 0U && walk.next(static_cast<uintptr_t>(regs[kSp]), locked_owner)) {
    if (bridge_presence != nullptr) {
#if defined(__x86_64__)
      const auto entry_begin = reinterpret_cast<uintptr_t>(&yukiihook_proxy_dispatch_x64);
      const auto entry_end = reinterpret_cast<uintptr_t>(&yukiihook_proxy_dispatch_x64_end);
      const auto exit_begin = reinterpret_cast<uintptr_t>(&yukiihook_proxy_exit_x64);
      const auto exit_end = reinterpret_cast<uintptr_t>(&yukiihook_proxy_exit_x64_end);
#else
      const auto entry_begin = reinterpret_cast<uintptr_t>(&yukiihook_proxy_dispatch_x86);
      const auto entry_end = reinterpret_cast<uintptr_t>(&yukiihook_proxy_dispatch_x86_end);
      const auto exit_begin = reinterpret_cast<uintptr_t>(&yukiihook_proxy_exit_x86);
      const auto exit_end = reinterpret_cast<uintptr_t>(&yukiihook_proxy_exit_x86_end);
#endif
      if ((pc >= entry_begin && pc < entry_end) || (pc >= exit_begin && pc < exit_end)) {
        *bridge_presence = IntelProxyBridgePresence::kInRange;
        return {};
      }
    }
    const uintptr_t previous_sp = static_cast<uintptr_t>(regs[kSp]);
    uint32_t index = 0U;
    bool native_return = false;
#if defined(__x86_64__)
    const uintptr_t base = reinterpret_cast<uintptr_t>(&yukiihook_x64_call_slots_base);
    const uintptr_t end = reinterpret_cast<uintptr_t>(&yukiihook_x64_call_slots_end);
    if (pc >= base && pc < end) {
      if ((pc - base) % arch::x64::kCallStride != arch::x64::kCallReturnOffset) return {};
      index = static_cast<uint32_t>((pc - base) / arch::x64::kCallStride);
      native_return = true;
    }
#else
    native_return = arch::x86::return_slot_index(pc, &index);
#endif
    if (native_return) {
      IntelContextFrame frame;
      if (!read_intel_context_frame(pc, previous_sp, index, locked_owner, &frame)) {
        return {};
      }
      if (bridge_presence == nullptr && frame.supplies_context &&
          (entry_target == 0U || frame.entry_target == entry_target))
        return frame.context;
      // CALL/RET veneers preserve callee-saved registers. Their authenticated
      // frame carries the original return PC and BP; never parse reusable CFI
      // after releasing its owner lock.
      if (frame.caller == pc) return {};
      pc = frame.caller;
      regs[kFp] = frame.caller_fp;
      known |= uint64_t{1} << kFp;
      exact = false;
      continue;
    }
    regs[kIp] = pc;
    known |= uint64_t{1} << kIp;
    uintptr_t lookup = exact ? pc : pc - 1U;
    auto find_table = [&](uintptr_t probe) noexcept -> bool {
      for (size_t i = 0U; i != table.vma_count; ++i) {
        if (probe >= table.vmas[i].begin && probe < table.vmas[i].end) {
          return table.eh_frame_hdr != 0U;
        }
      }
      return backtracer::detail::find_unwind_table_for_pc(probe, true, true, &table) &&
             table.eh_frame_hdr != 0U;
    };
    bool have_table = find_table(lookup);
    if (!have_table) {
      uintptr_t orig_pc = 0U;
      if (translate_trampoline_pc_for_unwind(pc, &orig_pc, nullptr, !exact) && orig_pc != 0U &&
          orig_pc != pc) {
        const uintptr_t mapped_lookup = exact ? orig_pc : orig_pc - 1U;
        if (find_table(mapped_lookup)) {
          lookup = mapped_lookup;
          have_table = true;
        }
      }
    }
    if (!have_table) {
      return {};
    }
    uintptr_t next = 0U;
    bool reached_end = false, signal = false, stepped = false;
    const bool safe = sig_guard::guarded_run([&]() noexcept {
      stepped = backtracer::detail::step_dwarf_eh_frame(table.vmas, table.vma_count,
                                                        table.eh_frame_hdr, lookup, exact, regs,
                                                        &next, &reached_end, &signal, &known);
    });
    const uintptr_t next_sp = static_cast<uintptr_t>(regs[kSp]);
    // The DWARF step API returns false for an explicitly undefined return
    // column or a known null return PC, while setting reached_end. Other
    // failed steps never certify the absence of a live bridge.
    if (safe && reached_end && bridge_presence != nullptr) {
      *bridge_presence = IntelProxyBridgePresence::kClear;
      return {};
    }
    if (!safe || !stepped || reached_end || next == 0U || (!signal && next_sp < previous_sp) ||
        (next == pc && next_sp == previous_sp)) {
      return {};
    }
    pc = next;
    exact = signal;
  }
  return {};
}

CurrentHookContext current_intel_context(IntelProxyBridgePresence* presence = nullptr) noexcept {
  ScopedErrno errno_guard;
  return walk_intel_context(nullptr, 0U, nullptr, 0U, presence);
}
}  // namespace

uintptr_t intel_proxy_ancestor_caller(EngineThreadSlot* locked_owner, uintptr_t entry_target,
                                      uintptr_t caller_pc, const uint64_t* dwarf_regs) noexcept {
  if (locked_owner == nullptr || entry_target == 0U || caller_pc == 0U || dwarf_regs == nullptr ||
      locked_owner->shadow_mut_tid.load(std::memory_order_acquire) != raw_sys::sys_gettid())
    return 0U;
  // Both locked walks run inside the dispatcher's ScopedErrno. A second
  // accessor can itself enter a managed original while the shadow lock is held.
  return reinterpret_cast<uintptr_t>(
      walk_intel_context(dwarf_regs, caller_pc, locked_owner, entry_target, nullptr)
          .caller_address);
}

bool intel_proxy_has_active_ancestor(EngineThreadSlot* locked_owner,
                                     const ProxyRecord* target_record, uintptr_t caller_pc,
                                     uintptr_t entry_sp, uintptr_t caller_fp,
                                     const void* saved_registers) noexcept {
  if (locked_owner == nullptr || target_record == nullptr || caller_pc == 0U ||
      locked_owner->shadow_mut_tid.load(std::memory_order_acquire) != raw_sys::sys_gettid()) {
    return false;
  }
  // Caller already pins active_calls >= 1; <= 1 means no other call frame for target_record exists.
  if (target_record->active_calls.load(std::memory_order_acquire) <= 1U) {
    return false;
  }

  constexpr size_t kSp = YUKIIHOOK_ARCH_X64 ? 7U : 4U;
  constexpr size_t kFp = YUKIIHOOK_ARCH_X64 ? 6U : 5U;
  constexpr size_t kIp = YUKIIHOOK_ARCH_X64 ? 16U : 8U;
  uint64_t regs[backtracer::detail::DwarfState::kMaxRegs]{};
  uint64_t known = 0ULL;
  const uintptr_t seed_sp = entry_sp != 0U ? entry_sp + sizeof(uintptr_t) : 0U;

#if defined(__x86_64__)
  if (saved_registers != nullptr) {
    uintptr_t saved[15]{};
    raw_sys::raw_copy_bytes(saved, saved_registers, sizeof(saved));
    regs[0] = saved[14];
    regs[1] = saved[12];
    regs[2] = saved[13];
    regs[3] = saved[11];
    regs[4] = saved[9];
    regs[5] = saved[8];
    regs[6] = caller_fp != 0U ? caller_fp : saved[10];
    regs[7] = seed_sp;
    regs[8] = saved[7];
    regs[9] = saved[6];
    regs[10] = saved[5];
    regs[11] = saved[4];
    regs[12] = saved[3];
    regs[13] = saved[2];
    regs[14] = saved[1];
    regs[15] = saved[0];
    known = 0xffffULL;
  } else {
    regs[kSp] = seed_sp;
    regs[kFp] = caller_fp;
    known = (seed_sp != 0U ? (uint64_t{1} << kSp) : 0ULL) |
            (caller_fp != 0U ? (uint64_t{1} << kFp) : 0ULL);
  }
#else
  if (saved_registers != nullptr) {
    uintptr_t saved[8]{};
    raw_sys::raw_copy_bytes(saved, saved_registers, sizeof(saved));
    regs[0] = saved[7];
    regs[1] = saved[6];
    regs[2] = saved[5];
    regs[3] = saved[4];
    regs[4] = seed_sp;
    regs[5] = caller_fp != 0U ? caller_fp : saved[2];
    regs[6] = saved[1];
    regs[7] = saved[0];
    known = 0xffULL;
  } else {
    regs[kSp] = seed_sp;
    regs[kFp] = caller_fp;
    known = (seed_sp != 0U ? (uint64_t{1} << kSp) : 0ULL) |
            (caller_fp != 0U ? (uint64_t{1} << kFp) : 0ULL);
  }
#endif

  uintptr_t pc = caller_pc;
  bool exact = false;
  backtracer::detail::UnwindModuleTable table{};
  IntelStackWalk walk{seed_sp};
  while (pc != 0U && walk.next(static_cast<uintptr_t>(regs[kSp]), locked_owner)) {
    const uintptr_t previous_sp = static_cast<uintptr_t>(regs[kSp]);
    uint32_t index = 0U;
    bool native_return = false;
#if defined(__x86_64__)
    const uintptr_t base = reinterpret_cast<uintptr_t>(&yukiihook_x64_call_slots_base);
    const uintptr_t end = reinterpret_cast<uintptr_t>(&yukiihook_x64_call_slots_end);
    if (pc >= base && pc < end) {
      if ((pc - base) % arch::x64::kCallStride != arch::x64::kCallReturnOffset) return false;
      index = static_cast<uint32_t>((pc - base) / arch::x64::kCallStride);
      native_return = true;
    }
#else
    native_return = arch::x86::return_slot_index(pc, &index);
#endif
    if (native_return) {
      IntelContextFrame frame;
      if (!read_intel_context_frame(pc, previous_sp, index, locked_owner, &frame)) {
        return false;
      }
      if (frame.record == target_record) return true;
      if (frame.caller == 0U || frame.caller == pc) return false;
      pc = frame.caller;
      regs[kFp] = frame.caller_fp;
      known |= uint64_t{1} << kFp;
      exact = false;
      continue;
    }

    regs[kIp] = pc;
    known |= uint64_t{1} << kIp;
    uintptr_t lookup = exact ? pc : pc - 1U;
    auto find_table = [&](uintptr_t probe) noexcept -> bool {
      for (size_t i = 0U; i != table.vma_count; ++i) {
        if (probe >= table.vmas[i].begin && probe < table.vmas[i].end) {
          return table.eh_frame_hdr != 0U;
        }
      }
      return backtracer::detail::find_unwind_table_for_pc(probe, true, true, &table) &&
             table.eh_frame_hdr != 0U;
    };
    bool have_table = find_table(lookup);
    if (!have_table) {
      uintptr_t orig_pc = 0U;
      if (translate_trampoline_pc_for_unwind(pc, &orig_pc, nullptr, !exact) && orig_pc != 0U &&
          orig_pc != pc) {
        const uintptr_t mapped_lookup = exact ? orig_pc : orig_pc - 1U;
        if (find_table(mapped_lookup)) {
          lookup = mapped_lookup;
          have_table = true;
        }
      }
    }

    bool reached_end = false;
    if (have_table) {
      uint64_t step_regs[backtracer::detail::DwarfState::kMaxRegs]{};
      raw_sys::raw_copy_bytes(step_regs, regs, sizeof(step_regs));
      uint64_t step_known = known;
      uintptr_t next = 0U;
      bool signal = false;
      bool stepped = false;
      const bool safe = sig_guard::guarded_run([&]() noexcept {
        stepped = backtracer::detail::step_dwarf_eh_frame(
            table.vmas, table.vma_count, table.eh_frame_hdr, lookup, exact, step_regs, &next,
            &reached_end, &signal, &step_known);
      });
      if (safe && reached_end) return false;
      const uintptr_t next_sp = static_cast<uintptr_t>(step_regs[kSp]);
      if (safe && stepped && next != 0U && (signal || next_sp >= previous_sp) &&
          !(next == pc && next_sp == previous_sp)) {
        raw_sys::raw_copy_bytes(regs, step_regs, sizeof(regs));
        known = step_known;
        pc = next;
        exact = signal;
        continue;
      }
    }

    // Borrowing an original's lifetime pin requires an authenticated CALL
    // chain. A frame-pointer guess may belong to an inactive stack.
    if (target_record->managed_original || (known & (uint64_t{1} << kFp)) == 0U) return false;
    const uintptr_t fp = static_cast<uintptr_t>(regs[kFp]);
    if (fp < previous_sp || (fp - previous_sp) > (static_cast<uintptr_t>(64U) * 1024U) ||
        (fp % sizeof(uintptr_t)) != 0U || fp > UINTPTR_MAX - 2U * sizeof(uintptr_t)) {
      return false;
    }
    uintptr_t pair[2]{};
    if (!sig_guard::safe_read_bytes(fp, pair, sizeof(pair)) || pair[1] == 0U) return false;
    const uintptr_t next_sp = fp + 2U * sizeof(uintptr_t);
    if (next_sp <= previous_sp) return false;
    regs[kFp] = pair[0];
    regs[kSp] = next_sp;
    known = (uint64_t{1} << kSp) | (pair[0] != 0U ? (uint64_t{1} << kFp) : 0ULL);
    pc = pair[1];
    exact = false;
  }
  return false;
}

IntelProxyBridgePresence intel_current_proxy_bridge_presence() noexcept {
  IntelProxyBridgePresence presence = IntelProxyBridgePresence::kUnknown;
  (void)current_intel_context(&presence);
  return presence;
}

#endif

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

#if YUKIIHOOK_ARCH_SUPPORTED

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

#if YUKIIHOOK_ARCH_SUPPORTED
#if YUKIIHOOK_ENABLE_LISTENER || YUKIIHOOK_ENABLE_INSTRUMENT
namespace {
std::atomic<uint64_t> g_next_active_dispatch_token{1ULL};

[[nodiscard]] uint64_t next_active_dispatch_token() noexcept {
  uint64_t tok = g_next_active_dispatch_token.fetch_add(1ULL, std::memory_order_relaxed);
  if (tok == 0ULL) tok = g_next_active_dispatch_token.fetch_add(1ULL, std::memory_order_relaxed);
  return tok;
}

void remove_dispatch_frame_locked(EngineThreadSlot* tslot, uint64_t token,
                                  ActiveDispatchOverflowChunk** freed_chunk_out) noexcept {
  *freed_chunk_out = nullptr;
  if (token == 0ULL) {
    if (tslot->active_dispatch_depth == 0U) return;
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
        *freed_chunk_out = top;
      } else {
        const uint32_t next_cnt = top->count - 1U;
        top->frames[next_cnt] = {};
        top->count = next_cnt;
      }
      return;
    }
    if (tslot->dispatch_stack.depth != 0U) {
      const uint32_t next_d = tslot->dispatch_stack.depth - 1U;
      tslot->dispatch_stack.frames[next_d] = {};
      tslot->dispatch_stack.depth = next_d;
    }
    return;
  }

  // Exact-token removal supports migrated fibers popping out of LIFO order.
  ActiveDispatchOverflowChunk** link = &tslot->dispatch_stack.overflow_top;
  while (*link != nullptr) {
    ActiveDispatchOverflowChunk* oc = *link;
    const uint32_t count = oc->count < ActiveDispatchOverflowChunk::kCap
                               ? oc->count
                               : ActiveDispatchOverflowChunk::kCap;
    for (uint32_t i = count; i != 0U; --i) {
      if (oc->frames[i - 1U].token != token) continue;
      for (uint32_t j = i; j < count; ++j) {
        oc->frames[j - 1U] = oc->frames[j];
      }
      oc->frames[count - 1U] = {};
      oc->count = count - 1U;
      if (oc->count == 0U) {
        *link = oc->prev;
        *freed_chunk_out = oc;
      }
      if (tslot->dispatch_stack.pushed_depth != 0U) --tslot->dispatch_stack.pushed_depth;
      if (tslot->active_dispatch_depth != 0U) --tslot->active_dispatch_depth;
      return;
    }
    link = &oc->prev;
  }
  const uint32_t depth = tslot->dispatch_stack.depth < ActiveDispatchStack::kCap
                             ? tslot->dispatch_stack.depth
                             : ActiveDispatchStack::kCap;
  for (uint32_t i = depth; i != 0U; --i) {
    if (tslot->dispatch_stack.frames[i - 1U].token != token) continue;
    for (uint32_t j = i; j < depth; ++j) {
      tslot->dispatch_stack.frames[j - 1U] = tslot->dispatch_stack.frames[j];
    }
    tslot->dispatch_stack.frames[depth - 1U] = {};
    tslot->dispatch_stack.depth = depth - 1U;
    if (tslot->dispatch_stack.pushed_depth != 0U) --tslot->dispatch_stack.pushed_depth;
    if (tslot->active_dispatch_depth != 0U) --tslot->active_dispatch_depth;
    return;
  }
}
}  // namespace

uint64_t push_active_dispatch(EngineThreadSlot* tslot, uintptr_t frame_sp,
                              InstrumentRecord* inst_rec, ListenerTargetHub* enter_only_hub,
                              uintptr_t leave_entry_sp, uintptr_t leave_caller_lr,
                              ListenerCallSlot* leave_overflow_slots, void* enter_snap_heap,
                              void* enter_leave_heap) noexcept {
  if (tslot == nullptr) return 0ULL;
  const pid_t self_tid = raw_sys::sys_gettid();
  const uint64_t token = next_active_dispatch_token();
  const ActiveDispatchFrame entry{frame_sp,        inst_rec,         enter_only_hub,
                                  leave_entry_sp,  leave_caller_lr,  leave_overflow_slots,
                                  enter_snap_heap, enter_leave_heap, token};
  bool need_chunk = false;
  {
    ScopedShadowMut mut(tslot, self_tid, true);
    if (!mut.acquired) return 0ULL;
    if (tslot->dispatch_stack.depth < ActiveDispatchStack::kCap &&
        tslot->dispatch_stack.overflow_top == nullptr) {
      const uint32_t d = tslot->dispatch_stack.depth;
      tslot->dispatch_stack.frames[d] = entry;
      tslot->dispatch_stack.depth = d + 1U;
      ++tslot->dispatch_stack.pushed_depth;
      ++tslot->active_dispatch_depth;
      return token;
    }
    ActiveDispatchOverflowChunk* top = tslot->dispatch_stack.overflow_top;
    if (top != nullptr && top->count < ActiveDispatchOverflowChunk::kCap) {
      top->frames[top->count++] = entry;
      ++tslot->dispatch_stack.pushed_depth;
      ++tslot->active_dispatch_depth;
      return token;
    }
    need_chunk = true;
  }
  if (!need_chunk) return 0ULL;
  // Allocate outside ScopedShadowMut to preserve lock ordering with arena::mutex.
  auto* next_chunk = arena::alloc_obj<ActiveDispatchOverflowChunk>();
  bool consumed_chunk = false;
  uint64_t pushed_token = 0ULL;
  {
    ScopedShadowMut mut(tslot, self_tid, true);
    if (mut.acquired) {
      if (tslot->dispatch_stack.depth < ActiveDispatchStack::kCap &&
          tslot->dispatch_stack.overflow_top == nullptr) {
        const uint32_t d = tslot->dispatch_stack.depth;
        tslot->dispatch_stack.frames[d] = entry;
        tslot->dispatch_stack.depth = d + 1U;
        ++tslot->dispatch_stack.pushed_depth;
        ++tslot->active_dispatch_depth;
        pushed_token = token;
      } else if (ActiveDispatchOverflowChunk* top = tslot->dispatch_stack.overflow_top;
                 top != nullptr && top->count < ActiveDispatchOverflowChunk::kCap) {
        top->frames[top->count++] = entry;
        ++tslot->dispatch_stack.pushed_depth;
        ++tslot->active_dispatch_depth;
        pushed_token = token;
      } else if (next_chunk != nullptr) {
        next_chunk->frames[0] = entry;
        next_chunk->count = 1U;
        next_chunk->prev = tslot->dispatch_stack.overflow_top;
        tslot->dispatch_stack.overflow_top = next_chunk;
        ++tslot->dispatch_stack.pushed_depth;
        ++tslot->active_dispatch_depth;
        consumed_chunk = true;
        pushed_token = token;
      }
    }
  }
  if (next_chunk != nullptr && !consumed_chunk) arena::free_obj(next_chunk);
  return pushed_token;
}

void clear_active_dispatch_enter_heaps(EngineThreadSlot* tslot, void* snap_heap,
                                       void* leave_heap) noexcept {
  if (tslot == nullptr || (snap_heap == nullptr && leave_heap == nullptr)) return;
  ScopedShadowMut mut(tslot, raw_sys::sys_gettid(), true);
  if (!mut.acquired) return;
  auto clear_frame = [&](ActiveDispatchFrame& f) noexcept -> bool {
    bool hit = false;
    if (snap_heap != nullptr && f.enter_snap_heap == snap_heap) {
      f.enter_snap_heap = nullptr;
      hit = true;
    }
    if (leave_heap != nullptr && f.enter_leave_heap == leave_heap) {
      f.enter_leave_heap = nullptr;
      hit = true;
    }
    return hit;
  };
  for (ActiveDispatchOverflowChunk* oc = tslot->dispatch_stack.overflow_top; oc != nullptr;
       oc = oc->prev) {
    for (uint32_t i = oc->count; i != 0U; --i) {
      if (clear_frame(oc->frames[i - 1U])) return;
    }
  }
  const uint32_t depth = tslot->dispatch_stack.depth < ActiveDispatchStack::kCap
                             ? tslot->dispatch_stack.depth
                             : ActiveDispatchStack::kCap;
  for (uint32_t i = depth; i != 0U; --i) {
    if (clear_frame(tslot->dispatch_stack.frames[i - 1U])) return;
  }
}

void pop_active_dispatch(EngineThreadSlot* tslot, uint64_t token) noexcept {
  if (tslot == nullptr) return;
  ActiveDispatchOverflowChunk* freed_chunk = nullptr;
  {
    ScopedShadowMut mut(tslot, raw_sys::sys_gettid(), true);
    if (!mut.acquired) return;
    remove_dispatch_frame_locked(tslot, token, &freed_chunk);
  }
  if (freed_chunk != nullptr) arena::free_obj(freed_chunk);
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
    const uintptr_t clean_cur = strip_pac_insn_ptr(cur) & code_pointer_mask();
    bool unwrapped = false;
    for (uint32_t i = tslot.proxy_stack.depth; i != 0U; --i) {
      const uint32_t idx = i - 1U;
      if (idx >= 64U || (proxy_seen & (uint64_t{1} << idx)) != 0ULL) continue;
      const ProxyShadowFrame& pf = tslot.proxy_stack.frames[idx];
      if (pf.entry_sp == entry_sp && pf.override_lr != 0U &&
          (pf.seq == 0ULL || pf.seq < cur_max_seq) &&
          (strip_pac_insn_ptr(pf.override_lr) & code_pointer_mask()) == clean_cur) {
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
          (strip_pac_insn_ptr(lf.override_lr) & code_pointer_mask()) == clean_cur) {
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
          if (pf.override_lr == 0U && pf.gcs_header != 0U && pf.entry_sp >= entry_sp &&
              (pf.seq == 0ULL || pf.seq < cur_max_seq)) {
            const uintptr_t dist = pf.entry_sp - entry_sp;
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
          if (lf.override_lr == 0U && lf.gcs_header != 0U && lf.entry_sp >= entry_sp &&
              (lf.seq == 0ULL || lf.seq < cur_max_seq)) {
            const uintptr_t dist = lf.entry_sp - entry_sp;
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

inline bool wait_for_active_count_below(const std::atomic<uint32_t>& counter, uint32_t self_calls,
                                        bool reclaim_listener_tls = false,
                                        const std::atomic<uint32_t>* uncertain = nullptr) noexcept {
  const pid_t process = raw_sys::sys_getpid();
  if (process <= 0) return false;
  for (uint32_t spin = 0U;; ++spin) {
    const uint32_t uncertain_cnt =
        uncertain != nullptr ? uncertain->load(std::memory_order_seq_cst) : 0U;
    const uint32_t limit =
        uncertain_cnt <= UINT32_MAX - self_calls ? self_calls + uncertain_cnt : UINT32_MAX;
    if (counter.load(std::memory_order_seq_cst) <= limit) {
      return uncertain_cnt == 0U;
    }
    if (raw_sys::sys_getpid() != process) return false;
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

// Current callbacks own the local dispatch stack. Native return frames can be
// completed by a migrated fiber on another thread, so count under their lock.
template <typename Count>
bool count_current_calls(Count&& count, uint32_t* output) noexcept {
#if defined(__linux__) && (defined(__x86_64__) || defined(__i386__))
  const pid_t process = raw_sys::sys_getpid();
  const pid_t tid = raw_sys::sys_gettid();
  EngineThreadSlot* const slot = find_current_thread_slot(true);
  if (process <= 0 || tid <= 0) return false;
  if (slot == nullptr) {
    *output = count(nullptr);
    return true;
  }
  for (;;) {
    {
      alloc_detail::ScopedAsyncSignalMask mask(true);
      IntelCurrentShadowAccess access(slot);
      if (access.acquired) {
        *output = count(slot);
        return true;
      }
    }
    if (raw_sys::sys_getpid() != process || slot->load_owner_tid() != tid ||
        slot->shadow_mut_tid.load(std::memory_order_acquire) == tid) {
      return false;
    }
    raw_sys::sys_sched_yield();
  }
#else
  *output = count(find_current_thread_slot());
  return true;
#endif
}

#if defined(__linux__) && (defined(__x86_64__) || defined(__i386__))
namespace {

struct IntelLiveReturnEntry {
  const EngineThreadSlot* owner = nullptr;
  uint64_t seq = 0ULL;
  const ProxyRecord* record = nullptr;
#if YUKIIHOOK_ENABLE_LISTENER
  const ListenerTargetHub* hub = nullptr;
#endif
};

struct IntelStackSpan {
  uintptr_t lo = 0U;
  uintptr_t hi = 0U;
};

struct IntelLiveCallChainSnapshot {
  static constexpr size_t kMaxReturns = ProxyShadowStack::kMaxCap + ListenerShadowStack::kMaxCap;
  static constexpr size_t kMaxSpans = 64U;
  uintptr_t current_sp = 0U;
  IntelLiveReturnEntry returns[kMaxReturns]{};
  size_t return_count = 0U;
  IntelStackSpan spans[kMaxSpans]{};
  size_t span_count = 0U;

  [[nodiscard]] bool contains_return(const EngineThreadSlot* owner, uint64_t seq) const noexcept {
    if (owner == nullptr || seq == 0ULL) return false;
    for (size_t i = 0U; i != return_count; ++i) {
      if (returns[i].owner == owner && returns[i].seq == seq) return true;
    }
    return false;
  }

  void add_return(const IntelContextFrame& frame) noexcept {
    if (frame.owner == nullptr || frame.seq == 0ULL || return_count >= kMaxReturns) return;
    if (contains_return(frame.owner, frame.seq)) return;
    returns[return_count++] = {frame.owner, frame.seq, frame.record,
#if YUKIIHOOK_ENABLE_LISTENER
                               frame.hub
#endif
    };
  }

  void add_span(uintptr_t lo, uintptr_t hi) noexcept {
    if (lo == 0U || hi < lo || hi - lo > (size_t{2U} * 1024U * 1024U)) return;
    if (span_count != 0U) {
      IntelStackSpan& prev = spans[span_count - 1U];
      if (lo >= prev.lo && lo <= prev.hi && hi - prev.lo <= (size_t{8U} * 1024U * 1024U)) {
        if (hi > prev.hi) prev.hi = hi;
        return;
      }
    }
    if (span_count < kMaxSpans) spans[span_count++] = {lo, hi};
  }

  [[nodiscard]] bool contains_stack_addr(uintptr_t addr) const noexcept {
    if (addr == 0U) return false;
    for (size_t i = 0U; i != span_count; ++i) {
      if (addr >= spans[i].lo && addr <= spans[i].hi) return true;
    }
    return false;
  }
};

__attribute__((noinline)) void collect_intel_live_call_chain(
    IntelLiveCallChainSnapshot* out) noexcept {
  *out = {};
  ScopedErrno errno_guard;
  constexpr size_t kSp = YUKIIHOOK_ARCH_X64 ? 7U : 4U;
  constexpr size_t kFp = YUKIIHOOK_ARCH_X64 ? 6U : 5U;
  constexpr size_t kIp = YUKIIHOOK_ARCH_X64 ? 16U : 8U;
  uint64_t regs[backtracer::detail::DwarfState::kMaxRegs]{};
  uintptr_t pc = 0U;
  uint64_t known = 0ULL;
#if defined(__x86_64__)
  uint64_t saved[5]{};
  uintptr_t fp = 0U;
  uintptr_t sp = 0U;
  asm volatile(
      "mov %%rbx, 0(%3)\n\t"
      "mov %%r12, 8(%3)\n\t"
      "mov %%r13, 16(%3)\n\t"
      "mov %%r14, 24(%3)\n\t"
      "mov %%r15, 32(%3)\n\t"
      "mov %%rbp, %0\n\t"
      "mov %%rsp, %1\n\t"
      "lea (%%rip), %2"
      : "=&r"(fp), "=&r"(sp), "=&r"(pc)
      : "r"(saved)
      : "memory");
  regs[3] = saved[0];
  regs[6] = fp;
  regs[7] = sp;
  regs[12] = saved[1];
  regs[13] = saved[2];
  regs[14] = saved[3];
  regs[15] = saved[4];
  known = (1ULL << 3U) | (1ULL << 6U) | (1ULL << 7U) | (0xfULL << 12U);
#else
  uintptr_t bx = 0U;
  uintptr_t bp = 0U;
  uintptr_t si = 0U;
  uintptr_t di = 0U;
  uintptr_t sp = 0U;
  pc = intel_context_pc();
  asm volatile(
      "movl %%ebx, %0\n\t"
      "movl %%ebp, %1\n\t"
      "movl %%esi, %2\n\t"
      "movl %%edi, %3\n\t"
      "movl %%esp, %4"
      : "=m"(bx), "=m"(bp), "=m"(si), "=m"(di), "=m"(sp)
      :
      : "memory");
  regs[3] = bx;
  regs[4] = sp;
  regs[5] = bp;
  regs[6] = si;
  regs[7] = di;
  known = 0x1fULL << 3U;
#endif
  out->current_sp = sp;
  out->add_span(sp, sp);

  bool exact = true;
  backtracer::detail::UnwindModuleTable table{};
  IntelStackWalk walk{sp};
  while (pc != 0U && walk.next(static_cast<uintptr_t>(regs[kSp]))) {
    const uintptr_t previous_sp = static_cast<uintptr_t>(regs[kSp]);
    uint32_t index = 0U;
    bool native_return = false;
#if defined(__x86_64__)
    const uintptr_t base = reinterpret_cast<uintptr_t>(&yukiihook_x64_call_slots_base);
    const uintptr_t end = reinterpret_cast<uintptr_t>(&yukiihook_x64_call_slots_end);
    if (pc >= base && pc < end) {
      if ((pc - base) % arch::x64::kCallStride != arch::x64::kCallReturnOffset) break;
      index = static_cast<uint32_t>((pc - base) / arch::x64::kCallStride);
      native_return = true;
    }
#else
    native_return = arch::x86::return_slot_index(pc, &index);
#endif
    if (native_return) {
      IntelContextFrame frame;
      if (!read_intel_context_frame(pc, previous_sp, index, nullptr, &frame, true)) break;
      if (previous_sp >= sizeof(uintptr_t)) {
        out->add_span(previous_sp - sizeof(uintptr_t), previous_sp);
      }
      out->add_return(frame);
      if (frame.caller == 0U || frame.caller == pc) break;
      pc = frame.caller;
      regs[kFp] = frame.caller_fp;
      if (frame.caller_fp != 0U) {
        known |= uint64_t{1} << kFp;
      } else {
        known &= ~(uint64_t{1} << kFp);
      }
      exact = false;
      continue;
    }

    regs[kIp] = pc;
    known |= uint64_t{1} << kIp;
    uintptr_t lookup = exact ? pc : pc - 1U;
    auto find_table = [&](uintptr_t probe) noexcept -> bool {
      for (size_t i = 0U; i != table.vma_count; ++i) {
        if (probe >= table.vmas[i].begin && probe < table.vmas[i].end) {
          return table.eh_frame_hdr != 0U;
        }
      }
      return backtracer::detail::find_unwind_table_for_pc(probe, true, true, &table) &&
             table.eh_frame_hdr != 0U;
    };
    bool have_table = find_table(lookup);
    if (!have_table) {
      uintptr_t orig_pc = 0U;
      if (translate_trampoline_pc_for_unwind(pc, &orig_pc, nullptr, !exact) && orig_pc != 0U &&
          orig_pc != pc) {
        const uintptr_t mapped_lookup = exact ? orig_pc : orig_pc - 1U;
        if (find_table(mapped_lookup)) {
          lookup = mapped_lookup;
          have_table = true;
        }
      }
    }

    bool reached_end = false;
    if (have_table) {
      uint64_t step_regs[backtracer::detail::DwarfState::kMaxRegs]{};
      raw_sys::raw_copy_bytes(step_regs, regs, sizeof(step_regs));
      uint64_t step_known = known;
      uintptr_t next = 0U;
      bool signal = false;
      bool stepped = false;
      const bool safe = sig_guard::guarded_run([&]() noexcept {
        stepped = backtracer::detail::step_dwarf_eh_frame(
            table.vmas, table.vma_count, table.eh_frame_hdr, lookup, exact, step_regs, &next,
            &reached_end, &signal, &step_known);
      });
      if (safe && reached_end) break;
      const uintptr_t next_sp = static_cast<uintptr_t>(step_regs[kSp]);
      if (safe && stepped && next != 0U && (signal || next_sp >= previous_sp) &&
          !(next == pc && next_sp == previous_sp)) {
        if (!signal) out->add_span(previous_sp, next_sp);
        raw_sys::raw_copy_bytes(regs, step_regs, sizeof(regs));
        known = step_known;
        pc = next;
        exact = signal;
        continue;
      }
    }

    if ((known & (uint64_t{1} << kFp)) == 0U) break;
    const uintptr_t fp_val = static_cast<uintptr_t>(regs[kFp]);
    if (fp_val < previous_sp || (fp_val - previous_sp) > (static_cast<uintptr_t>(64U) * 1024U) ||
        (fp_val % sizeof(uintptr_t)) != 0U || fp_val > UINTPTR_MAX - 2U * sizeof(uintptr_t)) {
      break;
    }
    uintptr_t pair[2]{};
    if (!sig_guard::safe_read_bytes(fp_val, pair, sizeof(pair)) || pair[1] == 0U) break;
    const uintptr_t next_sp = fp_val + 2U * sizeof(uintptr_t);
    if (next_sp <= previous_sp) break;
    out->add_span(previous_sp, next_sp);
    regs[kFp] = pair[0];
    regs[kSp] = next_sp;
    known = (uint64_t{1} << kSp) | (pair[0] != 0U ? (uint64_t{1} << kFp) : 0ULL);
    pc = pair[1];
    exact = false;
  }
}

struct IntelThreadStackState {
  EngineThreadSlot* self_slot = nullptr;
  uintptr_t os_stack_lo = 0U;
  uintptr_t os_stack_hi = 0U;
  bool on_own_os_stack = false;
};

[[nodiscard]] IntelThreadStackState capture_intel_thread_stack_state(
    const IntelLiveCallChainSnapshot& chain) noexcept {
  IntelThreadStackState state{};
  state.self_slot = find_current_thread_slot(true);
  if (state.self_slot != nullptr) {
    if (state.self_slot->pthread_stack_end.load(std::memory_order_acquire) == 0U)
      remember_pthread_stack(*state.self_slot);
    state.os_stack_lo = state.self_slot->pthread_stack_begin.load(std::memory_order_acquire);
    state.os_stack_hi = state.self_slot->pthread_stack_end.load(std::memory_order_acquire);
    state.on_own_os_stack = state.os_stack_lo < state.os_stack_hi &&
                            chain.current_sp >= state.os_stack_lo &&
                            chain.current_sp < state.os_stack_hi;
  }
  return state;
}

[[nodiscard]] bool intel_os_stack_frame_self(const IntelThreadStackState& state,
                                             uintptr_t sp) noexcept {
  return state.on_own_os_stack && sp >= state.os_stack_lo && sp < state.os_stack_hi;
}

#if YUKIIHOOK_ENABLE_LISTENER || YUKIIHOOK_ENABLE_INSTRUMENT
[[nodiscard]] bool intel_dispatch_frame_self(const IntelLiveCallChainSnapshot& chain,
                                             const IntelThreadStackState& state,
                                             const EngineThreadSlot* owner,
                                             uintptr_t frame_sp) noexcept {
  if (frame_sp == 0U) return false;
  if (chain.contains_stack_addr(frame_sp)) return true;
  return owner == state.self_slot && intel_os_stack_frame_self(state, frame_sp);
}
#endif

template <typename CountSlot>
[[nodiscard]] bool walk_intel_slots_with_self(EngineThreadSlot* self_slot, CountSlot&& count_slot,
                                              uint32_t* total_out) noexcept {
  const pid_t process = raw_sys::sys_getpid();
  const pid_t self_tid = raw_sys::sys_gettid();
  if (process <= 0 || self_tid <= 0) return false;
  uint32_t total = 0U;
  if (self_slot != nullptr) {
    for (;;) {
      bool step_done = false;
      {
        alloc_detail::ScopedAsyncSignalMask mask(true);
        IntelCurrentShadowAccess access(self_slot, true);
        if (access.acquired) {
          if (!count_slot(*self_slot, &total)) return false;
          step_done = true;
        }
      }
      if (step_done) break;
      if (raw_sys::sys_getpid() != process || self_slot->load_owner_tid() != self_tid ||
          self_slot->shadow_mut_tid.load(std::memory_order_acquire) == self_tid) {
        return false;
      }
      raw_sys::sys_sched_yield();
    }
  }
  g_thread_table.active_walkers.fetch_add(1U, std::memory_order_seq_cst);
  auto visit_slot = [&](EngineThreadSlot& slot) noexcept -> bool {
    if (&slot == self_slot || !EngineThreadSlot::can_hold_return_frames(slot.load_owner_tid()))
      return true;
    for (uint32_t spin = 0U;; ++spin) {
      bool done = false;
      bool slot_ok = true;
      {
        alloc_detail::ScopedAsyncSignalMask mask(true);
        ScopedShadowMut held(&slot, self_tid, false);
        if (held.acquired) {
          if (EngineThreadSlot::can_hold_return_frames(slot.load_owner_tid())) {
            slot_ok = count_slot(slot, &total);
          }
          done = true;
        }
      }
      if (done) return slot_ok;
      if (raw_sys::sys_getpid() != process) return false;
      const pid_t owner_mut = slot.shadow_mut_tid.load(std::memory_order_acquire);
      if (owner_mut == self_tid) return true;
      if (spin >= 64U) {
        const pid_t holder = owner_mut < 0 ? -owner_mut : owner_mut;
        if (holder > 0 && raw_sys::sys_tgkill(process, holder, 0) == -ESRCH &&
            slot.shadow_mut_tid.load(std::memory_order_acquire) == owner_mut) {
          return true;
        }
        raw_sys::sys_sched_yield();
        spin = 0U;
      }
    }
  };
  bool ok = true;
  for (size_t i = 0U; i != EngineThreadTable::kInlineCap && ok; ++i) {
    ok = visit_slot(g_thread_table.inline_slots[i]);
  }
  for (EngineThreadSegment* seg = g_thread_table.overflow_head.load(std::memory_order_acquire);
       seg != nullptr && ok; seg = seg->next.load(std::memory_order_acquire)) {
    for (size_t i = 0U; i != EngineThreadSegment::kCap && ok; ++i) {
      ok = visit_slot(seg->slots[i]);
    }
  }
  g_thread_table.active_walkers.fetch_sub(1U, std::memory_order_release);
  if (!ok) return false;
  *total_out = total;
  return true;
}

[[nodiscard]] bool count_intel_self_calls_for_proxy(const ProxyRecord* rec,
                                                    uint32_t* out_self) noexcept {
  if (rec == nullptr || !can_wait_for_callbacks_on_current_thread()) return false;
  IntelLiveCallChainSnapshot chain;
  collect_intel_live_call_chain(&chain);
  uint32_t self_calls = 0U;
  for (size_t i = 0U; i != chain.return_count; ++i) {
    if (chain.returns[i].record == rec) ++self_calls;
  }
  const IntelThreadStackState state = capture_intel_thread_stack_state(chain);
  if (state.on_own_os_stack) {
    uint32_t unwound_os_calls = 0U;
    bool valid_depth = true;
    const bool counted = count_current_calls(
        [&](const EngineThreadSlot* tslot) noexcept {
          uint32_t extra = 0U;
          if (tslot == nullptr) return extra;
          const uint32_t depth = tslot->proxy_stack.depth;
          if (depth > ProxyShadowStack::kMaxCap) {
            valid_depth = false;
            return extra;
          }
          for (uint32_t i = 0U; i != depth; ++i) {
            const ProxyShadowFrame& pf = tslot->proxy_stack.frames[i];
            if (pf.record == rec && !chain.contains_return(tslot, pf.seq) &&
                (pf.entry_sp == 0U || intel_os_stack_frame_self(state, pf.entry_sp))) {
              ++extra;
            }
          }
          return extra;
        },
        &unwound_os_calls);
    if (!counted || !valid_depth) {
      return false;
    }
    self_calls += unwound_os_calls;
  }
  *out_self = self_calls;
  return true;
}

[[maybe_unused]] [[nodiscard]] bool count_intel_self_calls_for_chain_pin(
    const ChainActivePin* pin, uint32_t* out_self) noexcept {
  if (pin == nullptr || !can_wait_for_callbacks_on_current_thread()) return false;
  IntelLiveCallChainSnapshot chain;
  collect_intel_live_call_chain(&chain);
  uint32_t self_calls = 0U;
  for (size_t i = 0U; i != chain.return_count; ++i) {
    const IntelLiveReturnEntry& e = chain.returns[i];
    if (e.record != nullptr && e.record->chain_pin == pin) ++self_calls;
#if YUKIIHOOK_ENABLE_LISTENER
    if (e.hub != nullptr && e.hub->chain_pin == pin) ++self_calls;
#endif
  }
  const IntelThreadStackState state = capture_intel_thread_stack_state(chain);
  uint32_t extra_calls = 0U;
  auto count_slot = [&](const EngineThreadSlot& slot, uint32_t* accum) noexcept -> bool {
    if (&slot == state.self_slot && state.on_own_os_stack) {
      if (slot.proxy_stack.depth > ProxyShadowStack::kMaxCap) return false;
      for (uint32_t i = 0U; i != slot.proxy_stack.depth; ++i) {
        const ProxyShadowFrame& pf = slot.proxy_stack.frames[i];
        if (pf.record != nullptr && pf.record->chain_pin == pin &&
            !chain.contains_return(&slot, pf.seq) &&
            (pf.entry_sp == 0U || intel_os_stack_frame_self(state, pf.entry_sp))) {
          ++(*accum);
        }
      }
#if YUKIIHOOK_ENABLE_LISTENER
      if (slot.listener_stack.depth > ListenerShadowStack::kMaxCap) return false;
      for (uint32_t i = 0U; i != slot.listener_stack.depth; ++i) {
        const ListenerShadowFrame& lf = slot.listener_stack.frames[i];
        if (lf.hub != nullptr && lf.hub->chain_pin == pin &&
            !chain.contains_return(&slot, lf.seq) &&
            (lf.entry_sp == 0U || intel_os_stack_frame_self(state, lf.entry_sp))) {
          ++(*accum);
        }
      }
#endif
    }
#if YUKIIHOOK_ENABLE_LISTENER
    for (uint32_t i = 0U; i < slot.dispatch_stack.depth && i < ActiveDispatchStack::kCap; ++i) {
      const ActiveDispatchFrame& df = slot.dispatch_stack.frames[i];
      if (df.enter_only_hub != nullptr && df.enter_only_hub->chain_pin == pin &&
          intel_dispatch_frame_self(chain, state, &slot, df.frame_sp)) {
        ++(*accum);
      }
    }
    for (const ActiveDispatchOverflowChunk* oc = slot.dispatch_stack.overflow_top; oc != nullptr;
         oc = oc->prev) {
      for (uint32_t i = 0U; i < oc->count && i < ActiveDispatchOverflowChunk::kCap; ++i) {
        const ActiveDispatchFrame& df = oc->frames[i];
        if (df.enter_only_hub != nullptr && df.enter_only_hub->chain_pin == pin &&
            intel_dispatch_frame_self(chain, state, &slot, df.frame_sp)) {
          ++(*accum);
        }
      }
    }
#endif
    return true;
  };
  if (!walk_intel_slots_with_self(state.self_slot, count_slot, &extra_calls)) return false;
  *out_self = self_calls + extra_calls;
  return true;
}

#if YUKIIHOOK_ENABLE_INSTRUMENT
[[nodiscard]] bool count_intel_self_calls_for_instrument(const InstrumentRecord* rec,
                                                         uint32_t* out_self) noexcept {
  if (rec == nullptr || !can_wait_for_callbacks_on_current_thread()) return false;
  IntelLiveCallChainSnapshot chain;
  collect_intel_live_call_chain(&chain);
  const IntelThreadStackState state = capture_intel_thread_stack_state(chain);
  return walk_intel_slots_with_self(
      state.self_slot,
      [&](const EngineThreadSlot& slot, uint32_t* accum) noexcept {
        for (uint32_t i = 0U; i < slot.dispatch_stack.depth && i < ActiveDispatchStack::kCap; ++i) {
          const ActiveDispatchFrame& df = slot.dispatch_stack.frames[i];
          if (df.inst_rec == rec && intel_dispatch_frame_self(chain, state, &slot, df.frame_sp)) {
            ++(*accum);
          }
        }
        for (const ActiveDispatchOverflowChunk* oc = slot.dispatch_stack.overflow_top;
             oc != nullptr; oc = oc->prev) {
          for (uint32_t i = 0U; i < oc->count && i < ActiveDispatchOverflowChunk::kCap; ++i) {
            const ActiveDispatchFrame& df = oc->frames[i];
            if (df.inst_rec == rec && intel_dispatch_frame_self(chain, state, &slot, df.frame_sp)) {
              ++(*accum);
            }
          }
        }
        return true;
      },
      out_self);
}
#endif

#if YUKIIHOOK_ENABLE_LISTENER
[[nodiscard]] bool count_intel_self_calls_for_listener(const yukiihook_c_listener* node,
                                                       uint32_t* out_self) noexcept {
  if (node == nullptr || !can_wait_for_callbacks_on_current_thread()) return false;
  IntelLiveCallChainSnapshot chain;
  collect_intel_live_call_chain(&chain);
  const IntelThreadStackState state = capture_intel_thread_stack_state(chain);
  uint32_t slot_calls = 0U;
  if (!walk_intel_slots_with_self(
          state.self_slot,
          [&](const EngineThreadSlot& slot, uint32_t* accum) noexcept {
            for (const ActiveInvocationOverflowNode* ov = slot.active_inv_stack.overflow_top;
                 ov != nullptr; ov = ov->prev) {
              if (ov->frame.listener_node == node &&
                  intel_dispatch_frame_self(chain, state, &slot, ov->frame.frame_sp)) {
                ++(*accum);
              }
            }
            for (uint32_t i = 0U;
                 i < slot.active_inv_stack.depth && i < ActiveInvocationStack::kCap; ++i) {
              const ActiveInvocationFrame& f = slot.active_inv_stack.frames[i];
              if (f.listener_node == node &&
                  intel_dispatch_frame_self(chain, state, &slot, f.frame_sp)) {
                ++(*accum);
              }
            }
            return true;
          },
          &slot_calls)) {
    return false;
  }
  struct FallbackFilterCtx {
    const IntelLiveCallChainSnapshot* chain;
    const IntelThreadStackState* state;
  } fb_ctx{&chain, &state};
  const uint32_t fb_calls = listener_count_intel_fallback_callbacks(
      node,
      +[](uintptr_t frame_sp, bool same_tid, void* raw) noexcept {
        const auto* c = static_cast<const FallbackFilterCtx*>(raw);
        if (frame_sp == 0U) return false;
        if (c->chain->contains_stack_addr(frame_sp)) return true;
        return same_tid && intel_os_stack_frame_self(*c->state, frame_sp);
      },
      &fb_ctx);
  *out_self = slot_calls + fb_calls;
  return true;
}
#endif

}  // namespace
#endif

bool can_wait_for_callbacks_on_current_thread() noexcept {
  const pid_t process = raw_sys::sys_getpid();
  const pid_t tid = raw_sys::sys_gettid();
  if (process <= 0 || tid <= 0) return false;
#if defined(__linux__) && (defined(__x86_64__) || defined(__i386__))
  EngineThreadSlot* const slot = find_current_thread_slot(true);
  if (slot != nullptr && slot->shadow_mut_tid.load(std::memory_order_acquire) == tid) return false;
#endif
  return true;
}

bool wait_for_proxy_callbacks(ProxyRecord* rec) noexcept {
  if (rec == nullptr) return true;
  if (rec->active_calls.load(std::memory_order_seq_cst) == 0U) return true;
#if defined(__linux__) && (defined(__x86_64__) || defined(__i386__))
  uint32_t self_calls = 0U;
  if (!count_intel_self_calls_for_proxy(rec, &self_calls)) return false;
  return wait_for_active_count_below(rec->active_calls, self_calls, false,
                                     &rec->fork_uncertain_calls);
#else
  prune_current_thread_unwound_frames();
  uint32_t self_calls = 0U;
  if (!count_current_calls(
          [rec](const EngineThreadSlot* tslot) noexcept {
            uint32_t count = 0U;
            if (tslot != nullptr) {
              for (uint32_t i = 0U; i < tslot->proxy_stack.depth && i < ProxyShadowStack::kMaxCap;
                   ++i)
                if (tslot->proxy_stack.frames[i].record == rec) ++count;
            }
            return count;
          },
          &self_calls))
    return false;
  return wait_for_active_count_below(rec->active_calls, self_calls);
#endif
}

bool wait_for_instrument_callbacks(InstrumentRecord* rec) noexcept {
#if YUKIIHOOK_ENABLE_INSTRUMENT
  if (rec == nullptr) return true;
  if (rec->active_calls.load(std::memory_order_seq_cst) == 0U) return true;
#if defined(__linux__) && (defined(__x86_64__) || defined(__i386__))
  uint32_t self_calls = 0U;
  if (!count_intel_self_calls_for_instrument(rec, &self_calls)) return false;
  return wait_for_active_count_below(rec->active_calls, self_calls);
#else
  prune_current_thread_unwound_frames();
  uint32_t self_calls = 0U;
  if (!count_current_calls(
          [rec](const EngineThreadSlot* tslot) noexcept {
            uint32_t count = 0U;
            if (tslot == nullptr) return count;
            for (uint32_t i = 0U; i < tslot->dispatch_stack.depth && i < ActiveDispatchStack::kCap;
                 ++i) {
              if (tslot->dispatch_stack.frames[i].inst_rec == rec) ++count;
            }
            for (const ActiveDispatchOverflowChunk* oc = tslot->dispatch_stack.overflow_top;
                 oc != nullptr; oc = oc->prev) {
              for (uint32_t i = 0U; i < oc->count && i < ActiveDispatchOverflowChunk::kCap; ++i) {
                if (oc->frames[i].inst_rec == rec) ++count;
              }
            }
            return count;
          },
          &self_calls))
    return false;
  return wait_for_active_count_below(rec->active_calls, self_calls);
#endif
#else
  (void)rec;
  return true;
#endif
}

bool wait_for_chain_pin_callbacks(ChainActivePin* pin) noexcept {
  if (pin == nullptr) return true;
  if (pin->active_calls.load(std::memory_order_seq_cst) == 0U) return true;
#if defined(__linux__) && (defined(__x86_64__) || defined(__i386__))
  uint32_t self_calls = 0U;
  if (!count_intel_self_calls_for_chain_pin(pin, &self_calls)) return false;
  return wait_for_active_count_below(pin->active_calls, self_calls, false,
                                     &pin->fork_uncertain_calls);
#else
  prune_current_thread_unwound_frames();
  uint32_t self_calls = 0U;
  if (!count_current_calls(
          [pin](const EngineThreadSlot* tslot) noexcept {
            uint32_t count = 0U;
            if (tslot == nullptr) return count;
            for (uint32_t i = 0U; i < tslot->proxy_stack.depth && i < ProxyShadowStack::kMaxCap;
                 ++i) {
              const ProxyRecord* pr = tslot->proxy_stack.frames[i].record;
              if (pr != nullptr && pr->chain_pin == pin) ++count;
            }
#if YUKIIHOOK_ENABLE_LISTENER
            for (uint32_t i = 0U;
                 i < tslot->listener_stack.depth && i < ListenerShadowStack::kMaxCap; ++i) {
              const ListenerTargetHub* hub = tslot->listener_stack.frames[i].hub;
              if (hub != nullptr && hub->chain_pin == pin) ++count;
            }
            for (uint32_t i = 0U; i < tslot->dispatch_stack.depth && i < ActiveDispatchStack::kCap;
                 ++i) {
              const ListenerTargetHub* hub = tslot->dispatch_stack.frames[i].enter_only_hub;
              if (hub != nullptr && hub->chain_pin == pin) ++count;
            }
            for (const ActiveDispatchOverflowChunk* oc = tslot->dispatch_stack.overflow_top;
                 oc != nullptr; oc = oc->prev) {
              for (uint32_t i = 0U; i < oc->count && i < ActiveDispatchOverflowChunk::kCap; ++i) {
                const ListenerTargetHub* hub = oc->frames[i].enter_only_hub;
                if (hub != nullptr && hub->chain_pin == pin) ++count;
              }
            }
#endif
            return count;
          },
          &self_calls))
    return false;
  return wait_for_active_count_below(pin->active_calls, self_calls);
#endif
}

bool wait_for_listener_callbacks(yukiihook_c_listener* node) noexcept {
#if YUKIIHOOK_ENABLE_LISTENER
  if (node == nullptr) return true;
  if (node->active_callbacks.load(std::memory_order_seq_cst) == 0U) return true;
#if defined(__linux__) && (defined(__x86_64__) || defined(__i386__))
  uint32_t self_calls = 0U;
  if (!count_intel_self_calls_for_listener(node, &self_calls)) return false;
  return wait_for_active_count_below(node->active_callbacks, self_calls, true);
#else
  prune_current_thread_unwound_frames();
  uint32_t self_calls = 0U;
  if (!count_current_calls(
          [node](const EngineThreadSlot* tslot) noexcept {
            uint32_t count = listener_count_tls_fallback_callbacks(node);
            if (tslot == nullptr) return count;
            for (const ActiveInvocationOverflowNode* ov = tslot->active_inv_stack.overflow_top;
                 ov != nullptr; ov = ov->prev) {
              if (ov->frame.listener_node == node) ++count;
            }
            for (uint32_t i = 0U;
                 i < tslot->active_inv_stack.depth && i < ActiveInvocationStack::kCap; ++i) {
              if (tslot->active_inv_stack.frames[i].listener_node == node) ++count;
            }
            return count;
          },
          &self_calls))
    return false;
  return wait_for_active_count_below(node->active_callbacks, self_calls, true);
#endif
#else
  (void)node;
  return true;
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
#elif defined(__linux__) && defined(__x86_64__)
  (void)allow_mprotect_reuse;
  (void)tx_tid;
  if (thumb_callable || gen_out == nullptr) return false;
  constexpr size_t kImageStackBudget = size_t{64} * 1024U;
  if (!prepare_x64_proxy_dispatch(kImageStackBudget)) return false;
  arch::x64::EntryLease lease;
  if (!arch::x64::reserve_entry(record_or_hub, dispatch_fn, &lease)) return false;
  *stub_out = reinterpret_cast<void*>(lease.address);
  *gen_out = lease.generation;
  return true;
#elif defined(__linux__) && defined(__i386__)
  if (thumb_callable || gen_out == nullptr || !prepare_x86_proxy_dispatch()) return false;
  auto accept = [](uintptr_t address) { return (address & 3U) == 0U; };
  auto allocate = [&](bool reuse) {
    return island_pool().alloc_any(PROT_READ | PROT_EXEC, accept, reuse, tx_tid);
  };
  auto commit = [&](const IslandSlot& slot, bool* uncertain) {
    uint8_t code[arch::x86::kDispatchEntrySize]{};
    return arch::x86::emit_dispatch_entry(code, sizeof(code),
                                          reinterpret_cast<uintptr_t>(slot.get()), record_or_hub,
                                          dispatch_fn) &&
           island_pool().commit_slot(slot, code, sizeof(code), uncertain, commit_mode);
  };
  IslandSlot slot = allocate(allow_mprotect_reuse);
  bool uncertain = false;
  bool committed = slot && commit(slot, &uncertain);
  if (!committed && !uncertain && slot && !slot.is_fresh_page()) {
    slot.reset();
    slot = allocate(false);
    committed = slot && commit(slot, &uncertain);
  }
  if (!committed) {
    if (uncertain) {
      (void)slot.release();
      if (indeterminate_out != nullptr) *indeterminate_out = true;
    }
    return false;
  }
  *stub_out = slot.release(pooled_out, gen_out);
  return true;
#else
  (void)allow_mprotect_reuse;
  (void)thumb_callable;
  (void)tx_tid;
  return false;
#endif
}

#endif

#if YUKIIHOOK_ARCH_SUPPORTED
[[nodiscard]] bool alloc_proxy_stub(ProxyRecord* record, void** stub_out, bool* pooled_out,
                                    bool allow_mprotect_reuse, bool* indeterminate_out,
                                    bool thumb_callable, uint64_t* gen_out,
                                    PoolCommitMode commit_mode) noexcept {
#if defined(__linux__) && defined(__x86_64__)
  (void)allow_mprotect_reuse;
  (void)commit_mode;
  if (indeterminate_out != nullptr) *indeterminate_out = false;
  if (record == nullptr || stub_out == nullptr || pooled_out == nullptr || gen_out == nullptr ||
      thumb_callable || record->full_pcs != 0U ||
      record->target.load(std::memory_order_acquire) == nullptr ||
      record->bypass_target.load(std::memory_order_acquire) == nullptr) {
    return false;
  }
  // This is a checked resource budget, not a hardware image truncation limit.
  // A larger future XCR0 image fails before any callable entry is published.
  constexpr size_t kImageStackBudget = size_t{64} * 1024U;
  if (!prepare_x64_proxy_dispatch(kImageStackBudget)) return false;
  arch::x64::EntryLease lease;
  if (!arch::x64::reserve_entry(record, reinterpret_cast<void*>(&yukiihook_proxy_dispatch_x64),
                                &lease)) {
    return false;
  }
  *stub_out = reinterpret_cast<void*>(lease.address);
  *pooled_out = false;
  *gen_out = lease.generation;
  return true;
#elif defined(__aarch64__) || defined(__arm__)
#if defined(__aarch64__)
  void* disp = (process_gcs_mode() == GcsMode::kEnabledStrict)
                   ? reinterpret_cast<void*>(yukiihook_proxy_dispatch_gcs_a64)
                   : reinterpret_cast<void*>(yukiihook_proxy_dispatch_a64);
#elif defined(__arm__)
  void* disp = reinterpret_cast<void*>(yukiihook_proxy_dispatch_a32);
#endif
  return alloc_dispatch_stub(record, disp, stub_out, pooled_out, allow_mprotect_reuse,
                             indeterminate_out, thumb_callable, gen_out, commit_mode);
#elif defined(__linux__) && defined(__i386__)
  return alloc_dispatch_stub(record, reinterpret_cast<void*>(&yukiihook_proxy_dispatch_x86),
                             stub_out, pooled_out, allow_mprotect_reuse, indeterminate_out,
                             thumb_callable, gen_out, commit_mode);
#else
  (void)record;
  (void)stub_out;
  (void)pooled_out;
  (void)allow_mprotect_reuse;
  (void)indeterminate_out;
  (void)thumb_callable;
  (void)gen_out;
  (void)commit_mode;
  return false;
#endif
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
                                                  uintptr_t native_header,
                                                  const uint64_t* saved_callee) noexcept {
  const bool is_gcs = saved_callee != nullptr;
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
    if (is_gcs && tslot->pthread_stack_end.load(std::memory_order_acquire) == 0U)
      remember_pthread_stack(*tslot);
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
    if (has_any_shadow && is_gcs) {
      // The incoming dispatcher's native frame may reuse the address of a longjmp'd call.
      // Start at its actual caller, before this new invocation has a shadow record.
      prune_a64_frames_from_registers(*tslot, caller_fp, entry_sp, 0U, caller_lr, saved_callee,
                                      false);
    } else if (has_any_shadow) {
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
        const uintptr_t saved_header =
            is_gcs ? save_gcs_frame(*tslot, tslot->proxy_stack, native_header, entry_sp) : 0U;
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
        pf.gcs_header = saved_header;
        std::atomic_signal_fence(std::memory_order_release);
        pf.entry_sp = entry_sp;
        std::atomic_signal_fence(std::memory_order_acq_rel);
        call_pin.transfer_to_shadow_frame();
        if (is_gcs) {
          return {target, saved_header};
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
  return proxy_enter_a64_impl(raw_record, caller_lr, entry_sp, caller_fp, 0U, nullptr);
}

__attribute__((visibility("hidden"), used)) YukiihookDispatchEnterResult yukiihook_proxy_enter_gcs(
    void* raw_record, uintptr_t caller_lr, uintptr_t entry_sp, uintptr_t caller_fp,
    uintptr_t native_header, const uint64_t* saved_callee) noexcept {
  return proxy_enter_a64_impl(raw_record, caller_lr, entry_sp, caller_fp, native_header,
                              saved_callee);
}

__attribute__((visibility("hidden"), used)) void yukiihook_proxy_exit_gcs(
    uintptr_t exit_sp, uintptr_t gcs_header) noexcept {
  (void)yukiihook_proxy_exit(exit_sp, gcs_header);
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
        pf.gcs_header = 0U;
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
               used)) uintptr_t yukiihook_proxy_exit(uintptr_t raw_exit_sp,
                                                     uintptr_t gcs_header) noexcept {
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
      ScopedShadowMut mut(&slot, self_tid, gcs_header != 0U);
      if (!mut.acquired || !EngineThreadSlot::can_hold_return_frames(slot.load_owner_tid()) ||
          slot.proxy_stack.depth == 0U)
        return false;
      const uint32_t cur_depth = slot.proxy_stack.depth;
      uint32_t match_idx = cur_depth;
      if (allow_any_top && exit_sp == 0U) {
        match_idx = cur_depth - 1U;
      } else if (exit_sp != 0U) {
        for (uint32_t rem = cur_depth; rem != 0U; --rem) {
          const uint32_t idx = rem - 1U;
          const auto& candidate = slot.proxy_stack.frames[idx];
          if (candidate.gcs_header == gcs_header &&
              sig_guard::detail::strip_tbi_addr(candidate.entry_sp) == exit_sp) {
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

  if (!pop_from_shadow_owner(tslot, exit_sp, gcs_header, try_pop_from_slot)) return 0U;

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
}  // extern "C"
#endif

#if YUKIIHOOK_ARCH_SUPPORTED && YUKIIHOOK_ENABLE_INSTRUMENT
extern "C" {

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
#if !YUKIIHOOK_ARCH_X64 && !YUKIIHOOK_ARCH_X86
  rec->active_calls.fetch_add(1U, std::memory_order_seq_cst);
#endif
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
#elif defined(__x86_64__)
  ctx->arch = YUKIIHOOK_C_ARCH_X64;
  ctx->address = static_cast<uint64_t>(orig_addr);
  ctx->regs.x64.rip = static_cast<uint64_t>(orig_addr);
  if (rec->no_simd != 0U) zero_u64_words_no_simd(ctx->regs.x64.xmm, sizeof(ctx->regs.x64.xmm));
#elif defined(__i386__)
  ctx->arch = YUKIIHOOK_C_ARCH_X86;
  ctx->address = static_cast<uint64_t>(orig_addr);
  ctx->regs.x86.eip = static_cast<uint32_t>(orig_addr);
  if (rec->no_simd != 0U) zero_u64_words_no_simd(ctx->regs.x86.xmm, sizeof(ctx->regs.x86.xmm));
#endif
  EngineThreadSlot* tslot = get_or_alloc_thread_slot();
  if (tslot != nullptr) {
#if defined(__linux__) && (defined(__x86_64__) || defined(__i386__))
    if (tslot->pthread_stack_end.load(std::memory_order_acquire) == 0U) {
      remember_pthread_stack(*tslot);
    }
#endif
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
    ScopedShadowMut mut(tslot, raw_sys::sys_gettid(), true);
    if (mut.acquired) {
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
  }
  const bool ignored = tslot != nullptr && tslot->ignore_depth != 0U;
  if (!ignored && !reentered && rec->active.load(std::memory_order_seq_cst) &&
      rec->callback != nullptr) {
    const uint64_t disp_token = push_active_dispatch(
        tslot, reinterpret_cast<uintptr_t>(__builtin_frame_address(0)), rec, nullptr);
    write_errno_no_recurse(saved_err);
    rec->callback(ctx, rec->user_data);
    if (disp_token != 0ULL) pop_active_dispatch(tslot, disp_token);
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
#elif defined(__x86_64__)
  if (ctx->regs.x64.rip != static_cast<uint64_t>(orig_addr))
    redirect_pc = static_cast<uintptr_t>(ctx->regs.x64.rip);
#elif defined(__i386__)
  if (ctx->regs.x86.eip != static_cast<uint32_t>(orig_addr))
    redirect_pc = static_cast<uintptr_t>(ctx->regs.x86.eip);
#endif
#if !YUKIIHOOK_ARCH_X64 && !YUKIIHOOK_ARCH_X86
  rec->active_calls.fetch_sub(1U, std::memory_order_release);
#endif
  write_errno_no_recurse(saved_err);
  return redirect_pc;
}
}  // extern "C"
#endif

#if defined(__linux__) && (defined(__x86_64__) || defined(__i386__))
namespace engine_internal {
namespace {
bool wait_for_intel_proxy_callbacks(ProxyRecord* record) noexcept {
  if (record == nullptr) return true;
  const pid_t process = raw_sys::sys_getpid();
  if (process <= 0 || !can_wait_for_callbacks_on_current_thread()) return false;
  if (record->active_calls.load(std::memory_order_seq_cst) == 0U) return true;
  uint32_t self_calls = 0U;
  if (!count_intel_self_calls_for_proxy(record, &self_calls)) return false;
  // Release the owner lock before another thread completes a migrated call.
  for (uint32_t spin = 0U;; ++spin) {
    const uint32_t uncertain_cnt = record->fork_uncertain_calls.load(std::memory_order_seq_cst);
    const uint32_t limit =
        uncertain_cnt <= UINT32_MAX - self_calls ? self_calls + uncertain_cnt : UINT32_MAX;
    if (record->active_calls.load(std::memory_order_seq_cst) <= limit) {
      return uncertain_cnt == 0U;
    }
    if (raw_sys::sys_getpid() != process) return false;
    if (spin < 64U)
      asm volatile("pause" ::: "memory");
    else
      raw_sys::sys_sched_yield();
  }
}
}  // namespace
#if defined(__x86_64__)
bool wait_for_x64_proxy_callbacks(ProxyRecord* record) noexcept {
  return wait_for_intel_proxy_callbacks(record);
}
#elif defined(__i386__)
bool wait_for_x86_proxy_callbacks(ProxyRecord* record) noexcept {
  return wait_for_intel_proxy_callbacks(record);
}
#endif
}  // namespace engine_internal
#endif

void* get_current_hook_data() noexcept {
#if defined(__aarch64__) || defined(__arm__)
  prune_current_thread_unwound_frames();
#endif
#if defined(__linux__) && (defined(__x86_64__) || defined(__i386__))
  return current_intel_context().user_data;
#else
  const EngineThreadSlot* tslot = find_current_thread_slot();
  return tslot != nullptr ? tslot->hook_ctx.user_data : nullptr;
#endif
}

void* get_current_original() noexcept {
#if defined(__aarch64__) || defined(__arm__)
  prune_current_thread_unwound_frames();
#endif
#if defined(__linux__) && (defined(__x86_64__) || defined(__i386__))
  return current_intel_context().original;
#else
  const EngineThreadSlot* tslot = find_current_thread_slot();
  return tslot != nullptr ? tslot->hook_ctx.original : nullptr;
#endif
}

void* get_current_caller_address() noexcept {
#if defined(__aarch64__) || defined(__arm__)
  prune_current_thread_unwound_frames();
#endif
#if defined(__linux__) && (defined(__x86_64__) || defined(__i386__))
  return current_intel_context().caller_address;
#else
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
#endif
}

void ignore_current_thread() noexcept {
  if (EngineThreadSlot* tslot = get_or_alloc_thread_slot()) {
#if defined(__linux__) && defined(__x86_64__)
    uint32_t depth = tslot->ignore_depth.load(std::memory_order_relaxed);
    while (depth != UINT32_MAX &&
           !tslot->ignore_depth.compare_exchange_weak(depth, depth + 1U, std::memory_order_relaxed,
                                                      std::memory_order_relaxed)) {
    }
#else
    ++tslot->ignore_depth;
#endif
  }
}

void unignore_current_thread() noexcept {
  if (EngineThreadSlot* tslot = find_current_thread_slot()) {
#if defined(__linux__) && defined(__x86_64__)
    uint32_t depth = tslot->ignore_depth.load(std::memory_order_relaxed);
    while (depth != 0U && depth != UINT32_MAX &&
           !tslot->ignore_depth.compare_exchange_weak(depth, depth - 1U, std::memory_order_relaxed,
                                                      std::memory_order_relaxed)) {
    }
#else
    if (tslot->ignore_depth != 0U) --tslot->ignore_depth;
#endif
  }
}

bool is_current_thread_ignored() noexcept {
  const EngineThreadSlot* tslot = find_current_thread_slot();
#if defined(__linux__) && defined(__x86_64__)
  return tslot != nullptr && tslot->ignore_depth.load(std::memory_order_relaxed) != 0U;
#else
  return tslot != nullptr && tslot->ignore_depth != 0U;
#endif
}

}  // namespace yukiihook::detail

#pragma GCC visibility pop
