// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Rouyashiki <https://rouyashiki.org>

#include "engine/internal_state.hpp"

#if YUKIIHOOK_ENABLE_BACKTRACER
#include "internal/backtracer.hpp"

#pragma GCC visibility push(hidden)

namespace yukiihook::detail {
using namespace engine_internal;

namespace {

#if defined(__aarch64__) || defined(__arm__)
struct InternalDispatchRange {
  std::atomic<uintptr_t> begin{0U};
  std::atomic<uintptr_t> end{0U};
};

struct InternalDispatchTable {
  std::atomic<uint32_t> state{0U};
  std::atomic<uint32_t> upgrade_lock{0U};
  std::atomic<pid_t> initializer_tid{0};
  InternalDispatchRange ranges[5]{};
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
        const uintptr_t fns[5] = {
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
        };
        for (size_t i = 0U; i < 5U; ++i) {
          if (fns[i] == 0U) continue;
          size_t len = 0U;
          TargetBounds b{};
          query_target_bounds(fns[i], &b, /*allow_dl_iterate=*/allow_blocking);
          if (b.have_symbol_size && b.symbol_size != 0U) {
            len = b.symbol_size;
          } else if (allow_blocking) {
            len = 4096U;
          }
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
        for (size_t i = 0U; i < 5U; ++i) {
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
#if defined(__aarch64__) || defined(__arm__)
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

bool bt_translate_trampoline_cb(uintptr_t pc, uintptr_t* out_orig_pc, void*) noexcept {
  return translate_trampoline_pc_for_unwind(pc, out_orig_pc, nullptr);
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
  backtracer::ShadowFrameEntry shadow_entries[96]{};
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
#endif

  backtracer::UnwindHooks hooks{};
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
