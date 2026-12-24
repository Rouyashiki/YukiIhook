// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Rouyashiki <https://rouyashiki.org>

#ifndef YUKIIHOOK_SRC_ENGINE_INTERNAL_STATE_HPP_
#define YUKIIHOOK_SRC_ENGINE_INTERNAL_STATE_HPP_

#include <errno.h>
#include <sys/mman.h>
#if defined(__arm__)
#include <unwind.h>
#endif

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <new>
#include <type_traits>
#include <utility>

#include "internal/arena.hpp"
#if defined(__arm__)
#include "internal/arm32_deflector.hpp"
#endif
#include "internal/bounds.hpp"
#include "internal/config.hpp"
#include "internal/engine.hpp"
#include "internal/fork_guard.hpp"
#include "internal/patch_backend.hpp"
#include "internal/pool.hpp"
#include "internal/quiesce.hpp"
#include "internal/raw_sys.hpp"
#include "internal/recorder.hpp"
#include "internal/sig_guard.hpp"
#if YUKIIHOOK_ENABLE_SYMBOL_RESOLVER
#include "internal/sym_cache.hpp"
#endif
#include "internal/symbol_hook.hpp"
#include "internal/trap_dispatch.hpp"
#include "internal/unwind_provider.hpp"
#include "internal/x86_dispatch.hpp"
#if defined(__x86_64__) || defined(__i386__)
#include "internal/x64_call.hpp"
#include "internal/x64_listener.hpp"
#include "internal/x64_proxy.hpp"
#endif

#pragma GCC visibility push(hidden)

struct yukiihook_c_chain_node {
  uint8_t opaque = 0U;
};

struct InlineChainNodeHandle {
  void* target = nullptr;
  uint64_t node_id = 0;
  std::atomic<bool> rolled_back{false};
  std::atomic<bool> tx_indeterminate{false};
  std::atomic<uint32_t> refs{1U};
  std::atomic<bool> deferred_abandon_queued{false};
  InlineChainNodeHandle* deferred_abandon_next = nullptr;
};

inline void inline_chain_node_acquire(InlineChainNodeHandle* h) noexcept {
  if (h != nullptr) h->refs.fetch_add(1U, std::memory_order_relaxed);
}

inline void inline_chain_node_release(InlineChainNodeHandle* h) noexcept {
  if (h != nullptr && h->refs.fetch_sub(1U, std::memory_order_acq_rel) == 1U) {
    yukiihook::arena::free_obj(h);
  }
}

[[nodiscard]] inline bool is_slot_chain_node_token(const yukiihook_c_chain_node* node) noexcept {
  return (reinterpret_cast<uintptr_t>(node) & uintptr_t{1}) != 0U;
}

[[nodiscard]] inline yukiihook_c_chain_node* encode_slot_chain_node_token(
    uintptr_t token_id) noexcept {
  return reinterpret_cast<yukiihook_c_chain_node*>((token_id << 1U) | uintptr_t{1});
}

[[nodiscard]] inline uint64_t decode_slot_chain_node_token(
    const yukiihook_c_chain_node* node) noexcept {
  return static_cast<uint64_t>(reinterpret_cast<uintptr_t>(node) >> 1U);
}

[[nodiscard]] inline yukiihook_c_chain_node* to_opaque_chain_node(
    InlineChainNodeHandle* handle) noexcept {
  return reinterpret_cast<yukiihook_c_chain_node*>(handle);
}

[[nodiscard]] inline InlineChainNodeHandle* as_inline_chain_node(
    yukiihook_c_chain_node* node) noexcept {
  return reinterpret_cast<InlineChainNodeHandle*>(node);
}

[[nodiscard]] inline const InlineChainNodeHandle* as_inline_chain_node(
    const yukiihook_c_chain_node* node) noexcept {
  return reinterpret_cast<const InlineChainNodeHandle*>(node);
}

enum class SlotInterceptorKind : uint8_t { kClosure = 0, kChain = 1, kListener = 2 };

struct yukiihook_c_slot_interceptor {
  SlotInterceptorKind kind = SlotInterceptorKind::kClosure;
  bool thumb_callable = false;
  bool released = false;
  void* original_value = nullptr;
  void* downstream_stub = nullptr;
  uint64_t downstream_stub_gen = 0U;
  bool downstream_stub_pooled = false;
  void* entry_stub = nullptr;
  uint64_t entry_stub_gen = 0U;
  bool entry_stub_pooled = false;
  void* closure_proxy = nullptr;
  void* head_target = nullptr;
  void* chain_entry_proxy = nullptr;
  void* chain_relay_stub = nullptr;
  uint64_t chain_relay_stub_gen = 0U;
  bool chain_relay_stub_pooled = false;
  void* chain_head = nullptr;
  void* oom_retired_head = nullptr;
  void* listener_hub = nullptr;
  void* retired_listener_hub = nullptr;
  uint64_t ready_ns = 0;
  yukiihook_c_slot_interceptor* next = nullptr;
};

struct yukiihook_c_listener {
  uint64_t id = 0;
  void* target = nullptr;
  uint32_t flags = 0U;
  int32_t target_tid = 0;
  yukiihook_c_on_enter_fn on_enter = nullptr;
  yukiihook_c_on_leave_fn on_leave = nullptr;
  void* user_data = nullptr;
  std::atomic<bool> active{true};
  std::atomic<pid_t> detached_by_tid{0};
  std::atomic<uint32_t> refs{1U};
  std::atomic<uint32_t> active_callbacks{0U};
  std::atomic<bool> tx_indeterminate{false};
  bool pending_tx_commit = false;
  std::atomic<bool> deferred_abandon_queued{false};
  yukiihook_c_listener* deferred_abandon_next = nullptr;
  yukiihook_c_listener* next = nullptr;
};

inline void listener_node_acquire(yukiihook_c_listener* n) noexcept {
  if (n != nullptr) n->refs.fetch_add(1U, std::memory_order_relaxed);
}

inline void listener_node_release(yukiihook_c_listener* n) noexcept {
  if (n != nullptr && n->refs.fetch_sub(1U, std::memory_order_acq_rel) == 1U) {
    yukiihook::arena::free_obj(n);
  }
}

#if defined(__aarch64__)
#if YUKIIHOOK_PROFILE_LITE
inline constexpr uint32_t kA64ProxyUnwindSlots = 64U;
#else
inline constexpr uint32_t kA64ProxyUnwindSlots = 512U;
#endif
#if YUKIIHOOK_ENABLE_LISTENER
inline constexpr uint32_t kA64TotalUnwindSlots = kA64ProxyUnwindSlots * 2U;
#else
inline constexpr uint32_t kA64TotalUnwindSlots = kA64ProxyUnwindSlots;
#endif
inline constexpr uint32_t kA64ProxyUnwindBitWords = kA64ProxyUnwindSlots / 64U;
inline constexpr uint32_t kA64UnwindBitWords = kA64TotalUnwindSlots / 64U;
#endif

#if defined(__aarch64__) || defined(__arm__)
extern "C" {

__attribute__((visibility("hidden"))) void yukiihook_asm_dispatch_begin() noexcept;
__attribute__((visibility("hidden"))) void yukiihook_asm_dispatch_end() noexcept;

#if defined(__aarch64__)
struct YukiihookDispatchEnterResult {
  void* target;
  uintptr_t override_lr;
};

__attribute__((visibility("hidden"), used)) YukiihookDispatchEnterResult yukiihook_proxy_enter(
    void* raw_record, uintptr_t caller_lr, uintptr_t entry_sp, uintptr_t caller_fp) noexcept;
__attribute__((visibility("hidden"), used)) YukiihookDispatchEnterResult yukiihook_proxy_enter_gcs(
    void* raw_record, uintptr_t caller_lr, uintptr_t entry_sp, uintptr_t caller_fp,
    uintptr_t native_header, const uint64_t* saved_callee) noexcept;
__attribute__((visibility("hidden"), used)) void yukiihook_proxy_exit_gcs(
    uintptr_t exit_sp, uintptr_t gcs_header) noexcept;
__attribute__((visibility("hidden"))) void yukiihook_proxy_dispatch_a64() noexcept;
__attribute__((visibility("hidden"))) void yukiihook_proxy_dispatch_a64_end() noexcept;
__attribute__((visibility("hidden"))) void yukiihook_proxy_dispatch_gcs_a64() noexcept;
__attribute__((visibility("hidden"))) void yukiihook_proxy_dispatch_gcs_a64_end() noexcept;
__attribute__((visibility("hidden"))) void yukiihook_proxy_exit_a64() noexcept;
#if YUKIIHOOK_ENABLE_INSTRUMENT
__attribute__((visibility("hidden"))) void yukiihook_instrument_dispatch_a64() noexcept;
__attribute__((visibility("hidden"))) void yukiihook_instrument_dispatch_a64_end() noexcept;
#endif

#if YUKIIHOOK_ENABLE_LISTENER
__attribute__((visibility("hidden"), used)) YukiihookDispatchEnterResult yukiihook_listener_enter(
    void* raw_hub, yukiihook_c_register_context* ctx, uintptr_t entry_sp) noexcept;
__attribute__((visibility("hidden"), used)) YukiihookDispatchEnterResult
yukiihook_listener_enter_gcs(void* raw_hub, yukiihook_c_register_context* ctx, uintptr_t entry_sp,
                             uintptr_t native_header) noexcept;
__attribute__((visibility("hidden"), used)) uintptr_t
yukiihook_listener_exit(yukiihook_c_register_context* ctx, uintptr_t gcs_header) noexcept;
__attribute__((visibility("hidden"), used)) void yukiihook_listener_exit_gcs(
    yukiihook_c_register_context* ctx, uintptr_t gcs_header) noexcept;
__attribute__((visibility("hidden"))) void yukiihook_listener_dispatch_a64() noexcept;
__attribute__((visibility("hidden"))) void yukiihook_listener_dispatch_a64_end() noexcept;
__attribute__((visibility("hidden"))) void yukiihook_listener_dispatch_gcs_a64() noexcept;
__attribute__((visibility("hidden"))) void yukiihook_listener_dispatch_gcs_a64_end() noexcept;
__attribute__((visibility("hidden"))) void yukiihook_listener_exit_a64() noexcept;
#endif
__attribute__((visibility("hidden"))) void yukiihook_a64_unwind_slots_base() noexcept;
#elif defined(__arm__)
// Return uint64_t so AAPCS32 places target in r0 and override_lr in r1 without sret.
__attribute__((visibility("hidden"), used)) uint64_t
yukiihook_proxy_enter(void* raw_record, uintptr_t caller_lr, uintptr_t entry_sp,
                      uintptr_t caller_r11, uintptr_t caller_r7) noexcept;
__attribute__((visibility("hidden"), target("arm"))) void yukiihook_proxy_dispatch_a32() noexcept;
__attribute__((visibility("hidden"))) void yukiihook_proxy_dispatch_a32_end() noexcept;
__attribute__((visibility("hidden"), target("arm"))) void yukiihook_proxy_exit_a32() noexcept;
#if YUKIIHOOK_ENABLE_INSTRUMENT
__attribute__((visibility("hidden"),
               target("arm"))) void yukiihook_instrument_dispatch_a32() noexcept;
__attribute__((visibility("hidden"))) void yukiihook_instrument_dispatch_a32_end() noexcept;
__attribute__((visibility("hidden"), used)) _Unwind_Reason_Code
yukiihook_instrument_ehabi_personality(_Unwind_State state, _Unwind_Control_Block* ucbp,
                                       _Unwind_Context* context) noexcept;
#endif

#if YUKIIHOOK_ENABLE_LISTENER
__attribute__((visibility("hidden"), used)) uint64_t yukiihook_listener_enter(
    void* raw_hub, yukiihook_c_register_context* ctx, uintptr_t entry_sp) noexcept;
__attribute__((visibility("hidden"), used)) uintptr_t
yukiihook_listener_exit(yukiihook_c_register_context* ctx, uintptr_t gcs_header) noexcept;
__attribute__((visibility("hidden"), target("arm"))) void
yukiihook_listener_dispatch_a32() noexcept;
__attribute__((visibility("hidden"))) void yukiihook_listener_dispatch_a32_end() noexcept;
__attribute__((visibility("hidden"), target("arm"))) void yukiihook_listener_exit_a32() noexcept;
__attribute__((visibility("hidden"))) void yukiihook_listener_exit_a32_call_begin() noexcept;
__attribute__((visibility("hidden"))) void yukiihook_listener_exit_a32_call_end() noexcept;
__attribute__((visibility("hidden"))) void yukiihook_listener_exit_a32_end() noexcept;
__attribute__((visibility("hidden"), used)) _Unwind_Reason_Code
yukiihook_listener_ehabi_personality(_Unwind_State state, _Unwind_Control_Block* ucbp,
                                     _Unwind_Context* context) noexcept;
#endif
__attribute__((visibility("hidden"), used)) _Unwind_Reason_Code yukiihook_proxy_ehabi_personality(
    _Unwind_State state, _Unwind_Control_Block* ucbp, _Unwind_Context* context) noexcept;
__attribute__((visibility("hidden"), target("arm"))) void
yukiihook_a32_deflector_dispatch() noexcept;
__attribute__((visibility("hidden"), used)) uintptr_t
yukiihook_a32_deflector_lookup(uintptr_t return_key) noexcept;
#endif
__attribute__((visibility("hidden"),
               used)) uintptr_t yukiihook_proxy_exit(uintptr_t exit_sp,
                                                     uintptr_t gcs_header) noexcept;
#if YUKIIHOOK_ENABLE_INSTRUMENT
__attribute__((visibility("hidden"), used)) uintptr_t
yukiihook_instrument_invoke(void* raw_record, yukiihook_c_register_context* ctx) noexcept;
#endif
__attribute__((visibility("hidden"), used)) uintptr_t yukiihook_resolve_thunk_caller_lr(
    uintptr_t target_addr, uintptr_t live_lr, uintptr_t current_sp) noexcept;

}  // extern "C"
#endif

namespace yukiihook::detail::engine_internal {

[[nodiscard]] inline int32_t prepare_engine_dispatch() noexcept {
#if defined(__linux__) && (defined(__x86_64__) || defined(__i386__))
  if (!unwind_providers_ready() && symbol_monitor_active_on_current_thread() &&
      !symbol_native_operation_allowed_on_current_thread()) {
    return YUKIIHOOK_C_CONCURRENT_UNSAFE;
  }
  UnwindProviderError error{};
  if (!prepare_unwind_providers_if_needed(&error)) return unwind_preflight_error(error);
#endif
  return YUKIIHOOK_C_SUCCESS;
}

struct CurrentHookContext {
  void* user_data = nullptr;
  void* original = nullptr;
  void* caller_address = nullptr;
};

[[nodiscard]] inline constexpr uintptr_t code_pointer_mask() noexcept {
#if defined(__arm__)
  return ~uintptr_t{1};
#else
  return UINTPTR_MAX;
#endif
}

[[maybe_unused]] [[nodiscard]] inline void* raw_stub_ptr(void* stub) noexcept {
#if defined(__arm__)
  return reinterpret_cast<void*>(reinterpret_cast<uintptr_t>(stub) & ~uintptr_t{1});
#else
  return stub;
#endif
}

#if YUKIIHOOK_ARCH_SUPPORTED
// The entire permanent text range is reserved, including interior addresses.
// A malformed or stale static lease must never fall through to pool munmap.
[[nodiscard]] inline bool is_static_dispatch_stub(const void* stub) noexcept {
#if defined(__linux__) && defined(__x86_64__)
  const uintptr_t address = reinterpret_cast<uintptr_t>(stub);
  const uintptr_t begin = reinterpret_cast<uintptr_t>(&yukiihook_x64_entry_slots_base);
  const uintptr_t end = reinterpret_cast<uintptr_t>(&yukiihook_x64_entry_slots_end);
  return address >= begin && address < end;
#else
  (void)stub;
  return false;
#endif
}

// All entry users, metadata references and unwind readers must already be
// retired. This helper routes ownership; it does not establish quiescence.
inline void release_dispatch_stub_after_quiescence(void* stub, bool pooled,
                                                   uint64_t generation) noexcept {
  if (stub == nullptr) return;
#if defined(__linux__) && defined(__x86_64__)
  if (is_static_dispatch_stub(stub)) {
    (void)arch::x64::release_entry_after_quiescence(
        {reinterpret_cast<uintptr_t>(stub), generation});
    return;
  }
#endif
  island_pool().release_slot_expected(raw_stub_ptr(stub), pooled, generation);
}

[[maybe_unused]] [[nodiscard]] inline bool append_guard_range_checked(
    quiesce_detail::GuardRange* out, size_t* count_io, size_t cap, uintptr_t start, uintptr_t end,
    uintptr_t ret_start = 0U, uintptr_t ret_end = 0U) noexcept {
  if (start == 0U || end <= start) return true;
  if (*count_io >= cap) return false;
  out[(*count_io)++] = {start, end, ret_start, ret_end, nullptr, 0U, false};
  return true;
}

[[maybe_unused]] [[nodiscard]] inline bool append_stub_guard_range(
    void* stub, size_t span_bytes, quiesce_detail::GuardRange* out, size_t* count_io, size_t cap,
    uintptr_t ret_start = 0U, uintptr_t ret_end = 0U) noexcept {
  if (stub == nullptr) return true;
#if defined(__linux__) && defined(__x86_64__)
  if (is_static_dispatch_stub(stub)) span_bytes = arch::x64::kEntryStride;
#endif
  const uintptr_t base = reinterpret_cast<uintptr_t>(raw_stub_ptr(stub));
  if (base == 0U || base > UINTPTR_MAX - span_bytes) return true;
  return append_guard_range_checked(out, count_io, cap, base, base + span_bytes, ret_start,
                                    ret_end);
}

[[maybe_unused]] [[nodiscard]] inline bool append_dispatch_guard_ranges(
    bool include_proxy, bool include_listener, bool include_instrument,
    quiesce_detail::GuardRange* out, size_t* count_io, size_t cap) noexcept {
#if defined(__aarch64__)
  if (include_proxy) {
    const uintptr_t p0 =
        strip_pac_insn_ptr(reinterpret_cast<uintptr_t>(&yukiihook_proxy_dispatch_a64));
    const uintptr_t p1 =
        strip_pac_insn_ptr(reinterpret_cast<uintptr_t>(&yukiihook_proxy_dispatch_a64_end));
    const uintptr_t g0 =
        strip_pac_insn_ptr(reinterpret_cast<uintptr_t>(&yukiihook_proxy_dispatch_gcs_a64));
    const uintptr_t g1 =
        strip_pac_insn_ptr(reinterpret_cast<uintptr_t>(&yukiihook_proxy_dispatch_gcs_a64_end));
    if (!append_guard_range_checked(out, count_io, cap, p0, p1) ||
        !append_guard_range_checked(out, count_io, cap, g0, g1)) {
      return false;
    }
  }
#if YUKIIHOOK_ENABLE_LISTENER
  if (include_listener) {
    const uintptr_t l0 =
        strip_pac_insn_ptr(reinterpret_cast<uintptr_t>(&yukiihook_listener_dispatch_a64));
    const uintptr_t l1 =
        strip_pac_insn_ptr(reinterpret_cast<uintptr_t>(&yukiihook_listener_dispatch_a64_end));
    const uintptr_t lg0 =
        strip_pac_insn_ptr(reinterpret_cast<uintptr_t>(&yukiihook_listener_dispatch_gcs_a64));
    const uintptr_t lg1 =
        strip_pac_insn_ptr(reinterpret_cast<uintptr_t>(&yukiihook_listener_dispatch_gcs_a64_end));
    if (!append_guard_range_checked(out, count_io, cap, l0, l1) ||
        !append_guard_range_checked(out, count_io, cap, lg0, lg1)) {
      return false;
    }
  }
#else
  (void)include_listener;
#endif
#if YUKIIHOOK_ENABLE_INSTRUMENT
  if (include_instrument) {
    const uintptr_t i0 =
        strip_pac_insn_ptr(reinterpret_cast<uintptr_t>(&yukiihook_instrument_dispatch_a64));
    const uintptr_t i1 =
        strip_pac_insn_ptr(reinterpret_cast<uintptr_t>(&yukiihook_instrument_dispatch_a64_end));
    if (!append_guard_range_checked(out, count_io, cap, i0, i1)) return false;
  }
#else
  (void)include_instrument;
#endif
#elif defined(__arm__)
  if (include_proxy) {
    const uintptr_t p0 = reinterpret_cast<uintptr_t>(&yukiihook_proxy_dispatch_a32) & ~uintptr_t{1};
    const uintptr_t p1 =
        reinterpret_cast<uintptr_t>(&yukiihook_proxy_dispatch_a32_end) & ~uintptr_t{1};
    if (!append_guard_range_checked(out, count_io, cap, p0, p1)) return false;
  }
#if YUKIIHOOK_ENABLE_LISTENER
  if (include_listener) {
    const uintptr_t l0 =
        reinterpret_cast<uintptr_t>(&yukiihook_listener_dispatch_a32) & ~uintptr_t{1};
    const uintptr_t l1 =
        reinterpret_cast<uintptr_t>(&yukiihook_listener_dispatch_a32_end) & ~uintptr_t{1};
    if (!append_guard_range_checked(out, count_io, cap, l0, l1)) return false;
  }
#else
  (void)include_listener;
#endif
#if YUKIIHOOK_ENABLE_INSTRUMENT
  if (include_instrument) {
    const uintptr_t i0 =
        reinterpret_cast<uintptr_t>(&yukiihook_instrument_dispatch_a32) & ~uintptr_t{1};
    const uintptr_t i1 =
        reinterpret_cast<uintptr_t>(&yukiihook_instrument_dispatch_a32_end) & ~uintptr_t{1};
    if (!append_guard_range_checked(out, count_io, cap, i0, i1)) return false;
  }
#else
  (void)include_instrument;
#endif
#elif defined(__linux__) && defined(__x86_64__)

#if YUKIIHOOK_ENABLE_LISTENER
  if (include_listener) {
    const uintptr_t l0 = reinterpret_cast<uintptr_t>(&yukiihook_listener_dispatch_x64);
    const uintptr_t l1 = reinterpret_cast<uintptr_t>(&yukiihook_listener_dispatch_x64_end);
    const uintptr_t e0 = reinterpret_cast<uintptr_t>(&yukiihook_listener_exit_x64);
    const uintptr_t e1 = reinterpret_cast<uintptr_t>(&yukiihook_listener_exit_x64_end);
    if (!append_guard_range_checked(out, count_io, cap, l0, l1, l0, l1) ||
        !append_guard_range_checked(out, count_io, cap, e0, e1, e0, e1))
      return false;
  }
#else
  (void)include_listener;
#endif
#if YUKIIHOOK_ENABLE_INSTRUMENT
  if (include_instrument) {
    const uintptr_t i0 = reinterpret_cast<uintptr_t>(&yukiihook_instrument_dispatch_x64);
    const uintptr_t i1 = reinterpret_cast<uintptr_t>(&yukiihook_instrument_dispatch_x64_end);
    if (!append_guard_range_checked(out, count_io, cap, i0, i1, i0, i1)) return false;
  }
#else
  (void)include_instrument;
#endif
  if (include_proxy || include_listener) {
    const uintptr_t p0 = reinterpret_cast<uintptr_t>(&yukiihook_proxy_dispatch_x64);
    const uintptr_t p1 = reinterpret_cast<uintptr_t>(&yukiihook_proxy_dispatch_x64_end);
    const uintptr_t e0 = reinterpret_cast<uintptr_t>(&yukiihook_proxy_exit_x64);
    const uintptr_t e1 = reinterpret_cast<uintptr_t>(&yukiihook_proxy_exit_x64_end);
    const uintptr_t c0 = reinterpret_cast<uintptr_t>(&yukiihook_x64_call_slots_base);
    const uintptr_t c1 = reinterpret_cast<uintptr_t>(&yukiihook_x64_call_slots_end);
    if (!append_guard_range_checked(out, count_io, cap, p0, p1, p0, p1) ||
        !append_guard_range_checked(out, count_io, cap, e0, e1, e0, e1) ||
        !append_guard_range_checked(out, count_io, cap, c0, c1, c0, c1)) {
      return false;
    }
  }
#elif defined(__linux__) && defined(__i386__)

#if YUKIIHOOK_ENABLE_LISTENER
  if (include_listener) {
    const uintptr_t l0 = reinterpret_cast<uintptr_t>(&yukiihook_listener_dispatch_x86);
    const uintptr_t l1 = reinterpret_cast<uintptr_t>(&yukiihook_listener_dispatch_x86_end);
    const uintptr_t e0 = reinterpret_cast<uintptr_t>(&yukiihook_listener_exit_x86);
    const uintptr_t e1 = reinterpret_cast<uintptr_t>(&yukiihook_listener_exit_x86_end);
    if (!append_guard_range_checked(out, count_io, cap, l0, l1, l0, l1) ||
        !append_guard_range_checked(out, count_io, cap, e0, e1, e0, e1))
      return false;
  }
#else
  (void)include_listener;
#endif
#if YUKIIHOOK_ENABLE_INSTRUMENT
  if (include_instrument) {
    const uintptr_t i0 = reinterpret_cast<uintptr_t>(&yukiihook_instrument_dispatch_x86);
    const uintptr_t i1 = reinterpret_cast<uintptr_t>(&yukiihook_instrument_dispatch_x86_end);
    if (!append_guard_range_checked(out, count_io, cap, i0, i1, i0, i1)) return false;
  }
#else
  (void)include_instrument;
#endif
  if (include_proxy || include_listener) {
    const uintptr_t p0 = reinterpret_cast<uintptr_t>(&yukiihook_proxy_dispatch_x86);
    const uintptr_t p1 = reinterpret_cast<uintptr_t>(&yukiihook_proxy_dispatch_x86_end);
    const uintptr_t e0 = reinterpret_cast<uintptr_t>(&yukiihook_proxy_exit_x86);
    const uintptr_t e1 = reinterpret_cast<uintptr_t>(&yukiihook_proxy_exit_x86_end);
    const uintptr_t c0 = reinterpret_cast<uintptr_t>(&yukiihook_x86_unwind_slots_base);
    const uintptr_t c1 = reinterpret_cast<uintptr_t>(&yukiihook_x86_unwind_slots_end);
    if (!append_guard_range_checked(out, count_io, cap, p0, p1, p0, p1) ||
        !append_guard_range_checked(out, count_io, cap, e0, e1, e0, e1) ||
        !append_guard_range_checked(out, count_io, cap, c0, c1, c0, c1))
      return false;
  }
#endif
  return true;
}

inline void scrub_guard_ranges(quiesce_detail::GuardRange* ranges, size_t cap) noexcept {
  volatile uint8_t* p = reinterpret_cast<volatile uint8_t*>(ranges);
  for (size_t i = 0U; i != cap * sizeof(quiesce_detail::GuardRange); ++i) p[i] = 0U;
}

inline void scrub_pc_relocs(quiesce_detail::PcRelocEntry* relocs, size_t cap) noexcept {
  volatile uint8_t* p = reinterpret_cast<volatile uint8_t*>(relocs);
  for (size_t i = 0U; i != cap * sizeof(quiesce_detail::PcRelocEntry); ++i) p[i] = 0U;
}
#endif

struct TxQueuedInstall {
  uint32_t tx_depth = 0U;
  yukiihook_c_hook* hook = nullptr;
  uintptr_t write_addr = 0;
  size_t write_off = 0;
  size_t write_len = 0;
  uintptr_t guard_start = 0;
  uintptr_t guard_end = 0;
  uintptr_t ret_guard_start = 0;
  uintptr_t ret_guard_end = 0;
  bool single_word_atomic = false;
  uint32_t selected_path = 0;
  uintptr_t caller_pc = 0;
  struct TxPreSlot {
    void** slot = nullptr;
    void* prev_val = nullptr;
  };
  static constexpr size_t kMaxPreSlots = 4U;
  TxPreSlot pre_slots[kMaxPreSlots]{};
  uint8_t pre_slot_count = 0U;
  void* rollback_chain_target = nullptr;
  void* rollback_chain_handler = nullptr;
  uint64_t rollback_chain_node_id = 0;
  yukiihook_c_chain_node* rollback_chain_handle = nullptr;
  yukiihook_c_listener* rollback_listener = nullptr;
  TxLifecycleCallbackFn lifecycle_cb = nullptr;
  void* lifecycle_ctx = nullptr;
  uint8_t patch_result = YUKIIHOOK_C_PATCH_RESULT_REJECTED;
#if YUKIIHOOK_ARCH_X64 || YUKIIHOOK_ARCH_X86
  uint8_t publish_result = YUKIIHOOK_C_PATCH_RESULT_REJECTED;
  uint8_t restore_result = YUKIIHOOK_C_PATCH_RESULT_REJECTED;
  PatchMigrationObservation migration{};
#endif
  bool concurrent_rejected = false;
  bool sync_done = false;
  bool undo_sync_done = false;
  std::atomic<bool>* published_flag = nullptr;
};

inline void append_tx_pre_slot(TxQueuedInstall& it, void** slot, void* prev_val) noexcept {
  if (slot == nullptr) return;
  for (uint8_t k = 0U; k < it.pre_slot_count; ++k) {
    if (it.pre_slots[k].slot == slot) return;
  }
  if (it.pre_slot_count < TxQueuedInstall::kMaxPreSlots) {
    it.pre_slots[it.pre_slot_count++] = {slot, prev_val};
  }
}

struct TxBatchList {
  static constexpr size_t kChunkCap = 32U;
  struct Chunk {
    TxQueuedInstall items[kChunkCap]{};
    size_t count = 0U;
    pid_t owner_tid = 0;
    Chunk* next = nullptr;
  };
  uint32_t depth = 0U;
  Chunk* head = nullptr;
  Chunk* tail = nullptr;
  size_t total = 0U;
};

static_assert(std::is_trivially_destructible_v<TxBatchList>,
              "TxBatchList must remain trivially destructible");

inline arena::InternalMutex g_tx_mutex{};
inline std::atomic<pid_t> g_tx_mutex_owner_tid{0};

#if YUKIIHOOK_ARCH_SUPPORTED
struct ChainActivePin {
  std::atomic<uint32_t> active_calls{0U};
  std::atomic<uint32_t> refs{1U};
  std::atomic<uint32_t> fork_uncertain_calls{0U};
};

inline void dec_atomic_saturated(std::atomic<uint32_t>& counter) noexcept {
  uint32_t cur = counter.load(std::memory_order_acquire);
  while (cur != 0U) {
    if (counter.compare_exchange_weak(cur, cur - 1U, std::memory_order_acq_rel,
                                      std::memory_order_acquire)) {
      return;
    }
  }
}

inline void reset_chain_pin_fork_counts(ChainActivePin* pin) noexcept {
  if (pin == nullptr) return;
  pin->active_calls.store(0U, std::memory_order_relaxed);
  pin->fork_uncertain_calls.store(0U, std::memory_order_relaxed);
}

inline void chain_pin_acquire(ChainActivePin* pin) noexcept {
  if (pin != nullptr) pin->refs.fetch_add(1U, std::memory_order_relaxed);
}

inline void chain_pin_release(ChainActivePin* pin) noexcept {
  if (pin != nullptr && pin->refs.fetch_sub(1U, std::memory_order_acq_rel) == 1U) {
    arena::free_obj(pin);
  }
}

struct ProxyRecord {
  uint32_t full_pcs = 0U;  // Offset 0: read directly by yukiihook_proxy_dispatch_a64.
  uint32_t record_pad = 0U;
  std::atomic<void*> target{nullptr};
  std::atomic<void*> bypass_target{nullptr};
  void* user_data = nullptr;
  uintptr_t target_address = 0;
  uint64_t instance_token = 0;
  bool has_closure = false;
  bool no_reentrant = false;
  bool need_exit = false;
  bool is_entry_hook = false;
  std::atomic<bool> is_chain_subsequent{false};
  std::atomic<bool> bypassed{false};
  std::atomic<uint32_t> active_calls{0};
  std::atomic<uint32_t> owners{1};
  ChainActivePin* chain_pin = nullptr;
  std::atomic<uint32_t> unignorable_downstream{0};
#if defined(__x86_64__) || defined(__i386__)
  // A hidden original call owns a real return frame without changing hook_ctx.
  bool managed_original = false;
  bool intel_caller_thunk_push = false;
  uint8_t intel_caller_register = 0xffU;
#endif
  std::atomic<uint32_t> fork_uncertain_calls{0U};
  ProxyRecord* fork_dead_next = nullptr;
};

inline void reset_proxy_fork_counts(ProxyRecord* rec) noexcept {
  if (rec == nullptr) return;
  rec->active_calls.store(0U, std::memory_order_relaxed);
  rec->fork_uncertain_calls.store(0U, std::memory_order_relaxed);
}

static_assert(offsetof(ProxyRecord, full_pcs) == 0U,
              "ProxyRecord::full_pcs must stay at offset 0 for ARM64 asm");

inline void proxy_acquire(ProxyRecord* rec) noexcept {
  if (rec != nullptr) rec->owners.fetch_add(1U, std::memory_order_relaxed);
}

inline void proxy_release(ProxyRecord* rec) noexcept {
  if (rec != nullptr && rec->owners.fetch_sub(1U, std::memory_order_acq_rel) == 1U) {
    chain_pin_release(rec->chain_pin);
    arena::free_obj(rec);
  }
}
#endif

#if YUKIIHOOK_ARCH_SUPPORTED
struct IntelInstrumentTransfer;
struct InstrumentRecord {
  uint32_t has_vfpd32 = 0;  // Offset 0: read directly by yukiihook_instrument_dispatch_a32.
  uint32_t no_simd = 0;     // Offset 4: read directly by ARM64 & ARM32 instrument dispatchers.
  yukiihook_c_instrument_fn callback = nullptr;
  void* user_data = nullptr;
  uintptr_t address = 0;
  uint64_t instance_token = 0;
  bool is_func_entry = true;
#if YUKIIHOOK_ARCH_X64 || YUKIIHOOK_ARCH_X86
  uintptr_t intel_continuation = 0U;
#endif
#if YUKIIHOOK_ARCH_SUPPORTED
  std::atomic<uint32_t> owners{1U};
#endif
#if YUKIIHOOK_ARCH_X64 || YUKIIHOOK_ARCH_X86
  // Published tails are immutable and remain owned until full dispatcher/PC quiescence.
  std::atomic<IntelInstrumentTransfer*> intel_transfers{nullptr};
  std::atomic<bool> intel_used_static_transfers{false};
  bool intel_allow_mprotect_reuse = true;
#endif
  std::atomic<bool> active{true};
  std::atomic<uint32_t> active_calls{0};
  bool no_reentrant = false;
};

#if YUKIIHOOK_ARCH_SUPPORTED
inline void instrument_acquire(InstrumentRecord* record) noexcept {
  if (record != nullptr) record->owners.fetch_add(1U, std::memory_order_relaxed);
}
inline void instrument_release(InstrumentRecord* record) noexcept {
  if (record != nullptr && record->owners.fetch_sub(1U, std::memory_order_acq_rel) == 1U)
    arena::free_obj(record);
}
#endif

static_assert(offsetof(InstrumentRecord, has_vfpd32) == 0U,
              "has_vfpd32 must stay at offset 0 for ARM32 asm");
static_assert(offsetof(InstrumentRecord, no_simd) == 4U,
              "no_simd must stay at offset 4 for ARM64/ARM32 asm");
#if defined(__aarch64__)
static_assert(offsetof(InstrumentRecord, address) == 24U,
              "InstrumentRecord::address must stay at offset 24 for ARM64 asm");
#elif defined(__arm__) || defined(__i386__)
static_assert(offsetof(InstrumentRecord, address) == 16U,
              "InstrumentRecord::address must stay at offset 16 for ARM32 and i386 asm");
#endif

#if defined(__aarch64__)
struct EngineThreadSlot;
struct GcsReturnFrame {
  a64::GcsFrameHeader header;
  EngineThreadSlot* owner;
  uint32_t index;
};
static_assert(offsetof(GcsReturnFrame, header) == 0U);
#endif
inline constexpr uintptr_t kOverrideLrGcsPushmFlag = uintptr_t{1};
#endif

#if YUKIIHOOK_ARCH_SUPPORTED
struct ProxyShadowFrame {
  ProxyRecord* record = nullptr;
  uintptr_t caller_lr = 0U;
  uintptr_t entry_sp = 0U;
  uintptr_t caller_fp = 0U;
  uintptr_t caller_alt_fp = 0U;
  uintptr_t override_lr = 0U;
  uint64_t seq = 0ULL;
  int32_t unwind_slot = 0;
  bool full_sve = false;
  CurrentHookContext prev_ctx{};
#if defined(__x86_64__) || defined(__i386__)
  // A thread can suspend several fibers; its most recently entered context is
  // not necessarily the context of the fiber currently executing.
  CurrentHookContext own_ctx{};
  bool fork_uncertain = false;
#endif
  uintptr_t gcs_header = 0U;
#if defined(__x86_64__)
  // Bound to this real frame before the CALL entry is published. owner is the
  // stable EngineThreadSlot address, never the returning thread's current TLS.
  arch::x64::CallIdentity call_identity{};
  uint64_t owner_cookie = 0ULL;
#endif
};

struct ProxyShadowExt {
  static constexpr uint32_t kInlineCap = YUKIIHOOK_PROFILE_LITE ? 4U : 8U;
  static constexpr uint32_t kRegularCap = 64U;
#if defined(__x86_64__) || defined(__i386__)
  // The dispatcher's own errno access can call a hooked accessor even when
  // all regular frames are in use, including frames on suspended fibers.
  static constexpr uint32_t kExtCap = kRegularCap - kInlineCap + 1U;
#else
  static constexpr uint32_t kExtCap = kRegularCap - kInlineCap;
#endif
  ProxyShadowFrame frames[kExtCap]{};
#if defined(__aarch64__)
  GcsReturnFrame gcs_headers[kExtCap];
#endif
};

struct ProxyShadowStack {
  static constexpr uint32_t kInlineCap = ProxyShadowExt::kInlineCap;
  static constexpr uint32_t kRegularCap = ProxyShadowExt::kRegularCap;
  static constexpr uint32_t kMaxCap = kInlineCap + ProxyShadowExt::kExtCap;

  struct FrameArray {
    ProxyShadowFrame inline_buf[kInlineCap]{};
#if defined(__aarch64__)
    GcsReturnFrame gcs_headers[kInlineCap];
#endif
    std::atomic<ProxyShadowExt*> ext{nullptr};

    [[nodiscard]] ProxyShadowFrame& operator[](size_t idx) noexcept {
      if (idx < kInlineCap) return inline_buf[idx];
      ProxyShadowExt* p = ext.load(std::memory_order_acquire);
      if (p != nullptr && idx < kMaxCap) return p->frames[idx - kInlineCap];
      static ProxyShadowFrame dummy{};
      dummy = {};
      return dummy;
    }

    [[nodiscard]] const ProxyShadowFrame& operator[](size_t idx) const noexcept {
      if (idx < kInlineCap) return inline_buf[idx];
      const ProxyShadowExt* p = ext.load(std::memory_order_acquire);
      if (p != nullptr && idx < kMaxCap) return p->frames[idx - kInlineCap];
      static const ProxyShadowFrame kEmpty{};
      return kEmpty;
    }
  } frames{};
  uint32_t depth = 0U;

  [[nodiscard]] bool ensure_slot(uint32_t idx) noexcept {
    if (idx < kInlineCap) return true;
    if (idx >= kMaxCap) return false;
    if (frames.ext.load(std::memory_order_acquire) != nullptr) return true;
    auto* raw = static_cast<ProxyShadowExt*>(arena::alloc_bytes(sizeof(ProxyShadowExt)));
    if (raw == nullptr) return false;
    raw_sys::raw_zero_bytes(raw, sizeof(*raw));
    for (uint32_t i = 0U; i != ProxyShadowExt::kExtCap; ++i) {
      raw->frames[i].unwind_slot = -1;
    }
    ProxyShadowExt* expected = nullptr;
    if (!frames.ext.compare_exchange_strong(expected, raw, std::memory_order_acq_rel,
                                            std::memory_order_acquire)) {
      arena::free_bytes(raw);
    }
    return true;
  }

  [[nodiscard]] void* detach_ext_raw() noexcept {
    return frames.ext.exchange(nullptr, std::memory_order_acq_rel);
  }
};

static_assert(std::is_trivially_destructible_v<ProxyShadowStack>,
              "ProxyShadowStack must remain trivially destructible");
#endif

#if YUKIIHOOK_ARCH_X86
enum class X86CalleePopState : uint8_t { kUnresolved = 0U, kUnknown = 1U, kKnown = 2U };
#endif

#if YUKIIHOOK_ARCH_SUPPORTED
struct ListenerTargetHub {
  uint32_t has_vfpd32 = 0;  // Offset 0: read directly by yukiihook_listener_dispatch_a32.
  std::atomic<uint32_t> full_simd_count{0};  // Offset 4: read directly by A64 & A32 dispatchers.
  std::atomic<uint32_t> unignorable_count{0};
  bool is_variant_pcs = false;
  uint8_t lr_thunk_reg = 0xffU;
  bool indeterminate = false;
  uint8_t hub_pad = 0U;
  uintptr_t lr_thunk_callee = 0;
  void* target = nullptr;
  uintptr_t raw_target_addr = 0;
  uint64_t instance_token = 0;
  void* next_callable = nullptr;
  void* entry_stub = nullptr;
  uint64_t entry_stub_gen = 0U;
  bool entry_stub_pooled = false;
  std::atomic<uint32_t> on_leave_count{0};
  std::atomic<uint32_t> active_calls{0};
  std::atomic<uint32_t> hub_refs{1};
  bool standalone_retired = false;
  yukiihook_c_listener* head = nullptr;
  ListenerTargetHub* next = nullptr;
  ChainActivePin* chain_pin = nullptr;
#if YUKIIHOOK_ARCH_X86
  std::atomic<void* const*> slot_original_cell{nullptr};
  std::atomic<uint32_t> x86_callee_pop_seq{0U};
  std::atomic<uintptr_t> x86_callee_pop_target{0U};
  std::atomic<uint32_t> x86_callee_pop_meta{0U};
#endif
  std::atomic<uint32_t> fork_uncertain_calls{0U};
  ListenerTargetHub* fork_dead_next = nullptr;
};

inline void reset_hub_fork_counts(ListenerTargetHub* hub) noexcept {
  if (hub == nullptr) return;
  hub->active_calls.store(0U, std::memory_order_relaxed);
  hub->fork_uncertain_calls.store(0U, std::memory_order_relaxed);
}

static_assert(offsetof(ListenerTargetHub, has_vfpd32) == 0U,
              "ListenerTargetHub::has_vfpd32 must stay at offset 0 for ARM32 asm");
static_assert(offsetof(ListenerTargetHub, full_simd_count) == 4U,
              "ListenerTargetHub::full_simd_count must stay at offset 4 for ARM64/ARM32 asm");
static_assert(offsetof(ListenerTargetHub, is_variant_pcs) == 12U,
              "ListenerTargetHub::is_variant_pcs must stay at offset 12 for AArch64 asm");
static_assert(sizeof(std::atomic<uint32_t>) == 4U,
              "atomic uint32_t must be 4 bytes for assembly access");

inline void hub_acquire(ListenerTargetHub* hub) noexcept {
  if (hub != nullptr) hub->hub_refs.fetch_add(1U, std::memory_order_relaxed);
}

inline void hub_release(ListenerTargetHub* hub) noexcept {
  if (hub != nullptr && hub->hub_refs.fetch_sub(1U, std::memory_order_acq_rel) == 1U) {
    if (hub->entry_stub != nullptr) {
      release_dispatch_stub_after_quiescence(hub->entry_stub, hub->entry_stub_pooled,
                                             hub->entry_stub_gen);
    }
    chain_pin_release(hub->chain_pin);
    arena::free_obj(hub);
  }
}

struct ListenerSnapshotItem {
  yukiihook_c_listener* node = nullptr;
  yukiihook_c_on_enter_fn on_enter = nullptr;
  yukiihook_c_on_leave_fn on_leave = nullptr;
  void* user_data = nullptr;
  uint32_t flags = 0U;
};

constexpr size_t kMaxListenersPerCall = 16U;
constexpr size_t kInlineListenerSlots = 2U;

struct ListenerCallSlot {
  yukiihook_c_listener* node;
  yukiihook_c_on_leave_fn on_leave;
  void* user_data;
  bool unignorable;
  uint64_t invocation_data[8];
};

struct ListenerShadowFrame {
  ListenerTargetHub* hub;
  uintptr_t caller_lr;
  uintptr_t entry_sp;
  uintptr_t caller_fp;
  uintptr_t caller_alt_fp;
  uintptr_t override_lr;
  uint64_t seq;
  int32_t unwind_slot;
  bool full_sve;
  void* target_address;
  uint32_t slot_count;
  ListenerCallSlot* overflow_slots;
  ListenerCallSlot slots[kInlineListenerSlots];
  uintptr_t gcs_header;
#if defined(__x86_64__)
  arch::x64::CallIdentity call_identity{};
#endif
#if defined(__x86_64__) || defined(__i386__)
  uint64_t owner_cookie = 0U;
  bool fork_uncertain = false;
#endif
#if defined(__aarch64__)
  uintptr_t gcs_leave_x23;
#endif
};

inline void free_listener_frame_overflow(ListenerShadowFrame& frame) noexcept {
  if (frame.overflow_slots != nullptr) {
    arena::free_bytes(frame.overflow_slots);
    frame.overflow_slots = nullptr;
  }
}

struct ListenerShadowExt {
  static constexpr uint32_t kExtCap = 28U;
  ListenerShadowFrame frames[kExtCap];
#if defined(__aarch64__)
  GcsReturnFrame gcs_headers[kExtCap];
#endif
};

struct ListenerShadowStack {
  static constexpr uint32_t kInlineCap = 4U;
  static constexpr uint32_t kMaxCap = kInlineCap + ListenerShadowExt::kExtCap;

  struct FrameArray {
    ListenerShadowFrame inline_buf[kInlineCap];
#if defined(__aarch64__)
    GcsReturnFrame gcs_headers[kInlineCap];
#endif
    std::atomic<ListenerShadowExt*> ext{nullptr};

    [[nodiscard]] ListenerShadowFrame& operator[](size_t idx) noexcept {
      if (idx < kInlineCap) return inline_buf[idx];
      ListenerShadowExt* p = ext.load(std::memory_order_acquire);
      if (p != nullptr && idx < kMaxCap) return p->frames[idx - kInlineCap];
      static ListenerShadowFrame dummy{};
      raw_sys::raw_zero_bytes(&dummy, sizeof(dummy));
      return dummy;
    }

    [[nodiscard]] const ListenerShadowFrame& operator[](size_t idx) const noexcept {
      if (idx < kInlineCap) return inline_buf[idx];
      const ListenerShadowExt* p = ext.load(std::memory_order_acquire);
      if (p != nullptr && idx < kMaxCap) return p->frames[idx - kInlineCap];
      static const ListenerShadowFrame kEmpty{};
      return kEmpty;
    }
  } frames;
  uint32_t depth;

  [[nodiscard]] bool ensure_slot(uint32_t idx) noexcept {
    if (idx < kInlineCap) return true;
    if (idx >= kMaxCap) return false;
    if (frames.ext.load(std::memory_order_acquire) != nullptr) return true;
    auto* raw = static_cast<ListenerShadowExt*>(arena::alloc_bytes(sizeof(ListenerShadowExt)));
    if (raw == nullptr) return false;
    raw_sys::raw_zero_bytes(raw, sizeof(*raw));
    for (uint32_t i = 0U; i != ListenerShadowExt::kExtCap; ++i) {
      raw->frames[i].unwind_slot = -1;
    }
    ListenerShadowExt* expected = nullptr;
    if (!frames.ext.compare_exchange_strong(expected, raw, std::memory_order_acq_rel,
                                            std::memory_order_acquire)) {
      arena::free_bytes(raw);
    }
    return true;
  }

  [[nodiscard]] void* detach_ext_raw() noexcept {
    return frames.ext.exchange(nullptr, std::memory_order_acq_rel);
  }
};

static_assert(std::is_trivially_destructible_v<ListenerShadowStack>,
              "ListenerShadowStack must remain trivially destructible");

struct ActiveDispatchFrame {
  uintptr_t frame_sp;
  InstrumentRecord* inst_rec;
  ListenerTargetHub* enter_only_hub;
  uintptr_t leave_entry_sp;
  uintptr_t leave_caller_lr;
  ListenerCallSlot* leave_overflow_slots;
  void* enter_snap_heap;
  void* enter_leave_heap;
  uint64_t token;
};

struct ActiveDispatchOverflowChunk {
  static constexpr uint32_t kCap = 32U;
  ActiveDispatchFrame frames[kCap]{};
  uint32_t count = 0U;
  ActiveDispatchOverflowChunk* prev = nullptr;
};

struct ActiveDispatchStack {
  static constexpr uint32_t kCap = 8U;
  static constexpr uint32_t kMaxFailedPushes = 8U;
  ActiveDispatchFrame frames[kCap];
  uint32_t depth;
  uint32_t pushed_depth;
  uint32_t failed_pushes[kMaxFailedPushes];
  uint32_t failed_push_count;
  ActiveDispatchOverflowChunk* overflow_top;
};

static_assert(std::is_trivially_destructible_v<ActiveDispatchStack>,
              "ActiveDispatchStack must remain trivially destructible");

struct RetiredProxyItem {
  ProxyRecord* proxy = nullptr;
  InstrumentRecord* instrument = nullptr;
  ChainActivePin* extra_pin = nullptr;
  void* proxy_stub = nullptr;
  void* trampoline = nullptr;
  uintptr_t target_address = 0U;
  uint64_t proxy_stub_gen = 0U;
  uint64_t trampoline_gen = 0U;
  uint64_t instance_token = 0U;
#if defined(__aarch64__)
  void* islands[a64::kMaxStolen + 1U]{};
  uint64_t island_gens[a64::kMaxStolen + 1U]{};
  bool island_pooled[a64::kMaxStolen + 1U]{};
  bool island_mini[a64::kMaxStolen + 1U]{};
  uint8_t island_count = 0;
#elif defined(__arm__)
  void* island = nullptr;
  uint64_t island_gen = 0U;
  bool island_pooled = false;
  bool island_mini = false;
  uintptr_t deflector_key = 0U;
  uint64_t deflector_gen = 0U;
#endif
  uint64_t provider_lease_token = 0;
  uint64_t ready_ns = 0;
  uint16_t tramp_ret_lo_off = 0U;
  uint16_t tramp_ret_hi_off = 0U;
  bool proxy_stub_pooled = false;
  bool trampoline_pooled = false;
  bool lease_only = false;
};
#endif

struct ActiveInvocationFrame {
  const yukiihook_c_invocation_context* pub_ctx = nullptr;
  bool* skip_original_flag = nullptr;
  bool in_on_enter = false;
  uintptr_t frame_sp = 0U;
  yukiihook_c_listener* listener_node = nullptr;
#if YUKIIHOOK_ARCH_X86
  X86St0CarrierState* x86_st0_carrier = nullptr;
  ListenerTargetHub* hub = nullptr;
  uint16_t* callee_pop_bytes_out = nullptr;
  uintptr_t entry_sp = 0U;
#endif
  uint64_t generation = 0ULL;
};

struct ActiveInvocationOverflowNode {
  ActiveInvocationFrame frame{};
  ActiveInvocationOverflowNode* prev = nullptr;
};

struct ActiveInvocationStack {
  static constexpr uint32_t kCap = 8U;
  ActiveInvocationFrame frames[kCap]{};
  uint32_t depth = 0U;
  ActiveInvocationOverflowNode* overflow_top = nullptr;
};

static_assert(std::is_trivially_destructible_v<ActiveInvocationStack>,
              "ActiveInvocationStack must remain trivially destructible");

struct SuspendedTxOverflowNode {
  TxBatchList tx{};
  SuspendedTxOverflowNode* next = nullptr;
  bool is_emergency = false;
};

struct EmergencySuspendedTxPool {
#if YUKIIHOOK_PROFILE_LITE
  static constexpr size_t kCap = 4U;
#else
  static constexpr size_t kCap = 16U;
#endif
  std::atomic<uint8_t> in_use[kCap]{};
  SuspendedTxOverflowNode nodes[kCap]{};
};

inline EmergencySuspendedTxPool& emergency_suspended_tx_pool() noexcept {
  static EmergencySuspendedTxPool pool;
  return pool;
}

[[nodiscard]] inline SuspendedTxOverflowNode* alloc_suspended_tx_overflow_node() noexcept {
  if (auto* ov = arena::alloc_obj<SuspendedTxOverflowNode>()) {
    ov->is_emergency = false;
    return ov;
  }
  EmergencySuspendedTxPool& pool = emergency_suspended_tx_pool();
  for (size_t i = 0U; i != EmergencySuspendedTxPool::kCap; ++i) {
    uint8_t expected = 0U;
    if (pool.in_use[i].compare_exchange_strong(expected, 1U, std::memory_order_acq_rel,
                                               std::memory_order_relaxed)) {
      pool.nodes[i] = {};
      pool.nodes[i].is_emergency = true;
      return &pool.nodes[i];
    }
  }
  return nullptr;
}

inline void free_suspended_tx_overflow_node(SuspendedTxOverflowNode* ov) noexcept {
  if (ov == nullptr) return;
  if (ov->is_emergency) {
    EmergencySuspendedTxPool& pool = emergency_suspended_tx_pool();
    const ptrdiff_t idx = ov - &pool.nodes[0];
    if (idx >= 0 && static_cast<size_t>(idx) < EmergencySuspendedTxPool::kCap) {
      pool.nodes[idx] = {};
      pool.in_use[idx].store(0U, std::memory_order_release);
      return;
    }
  }
  arena::free_obj(ov);
}

struct CommittingTxNode {
  TxBatchList::Chunk* head = nullptr;
  CommittingTxNode* next = nullptr;
};

struct EngineThreadSlot {
  // -1 and -2 are transient owners. A detached slot remains searchable by returning
  // fibers but cannot be mistaken for a new thread with the same numerical TID.
  static constexpr bool can_hold_return_frames(pid_t tid) noexcept { return tid > 0 || tid < -2; }
  // The same transform recovers the original TID for abandoned transaction cleanup.
  static constexpr pid_t detached_tid(pid_t tid) noexcept { return -(tid + 2); }
  static constexpr uint64_t pack_owner_state(uint32_t gen, pid_t tid) noexcept {
    return (static_cast<uint64_t>(gen) << 32U) | static_cast<uint64_t>(static_cast<uint32_t>(tid));
  }
  static constexpr uint32_t owner_state_gen(uint64_t st) noexcept {
    return static_cast<uint32_t>(st >> 32U);
  }
  static constexpr pid_t owner_state_tid(uint64_t st) noexcept {
    return static_cast<pid_t>(static_cast<uint32_t>(st & 0xffffffffULL));
  }
  [[nodiscard]] pid_t load_owner_tid(
      std::memory_order mo = std::memory_order_acquire) const noexcept {
    return owner_state_tid(owner_state.load(mo));
  }

  std::atomic<uint64_t> owner_state{0ULL};
  std::atomic<uint32_t> owner_pid{0U};
  std::atomic<uintptr_t> owner_tp{0U};
  std::atomic<uint64_t> owner_cookie{0ULL};
  std::atomic<uint64_t> owner_starttime{0ULL};
  std::atomic<bool> tls_key_bound{false};
  bool is_overflow = false;
  std::atomic<uint32_t> errno_access_depth{0U};
  std::atomic<pid_t> shadow_mut_tid{0};
  CurrentHookContext hook_ctx{};
#if YUKIIHOOK_ENABLE_LISTENER
  ActiveInvocationStack active_inv_stack{};
#endif
#if defined(__linux__) && defined(__x86_64__)
  // Saturation is sticky until owner reset; no nested ignore can wrap to enabled.
  std::atomic<uint32_t> ignore_depth{0U};
#else
  uint32_t ignore_depth = 0U;
#endif
  uint32_t active_dispatch_depth = 0U;
  uintptr_t stack_vma_lo = 0U;
  uintptr_t stack_vma_hi = 0U;
  uintptr_t bypassed_thunk_target = 0U;
  uintptr_t bypassed_thunk_sp = 0U;
  uintptr_t bypassed_thunk_lr = 0U;
  uint64_t next_shadow_seq = 0ULL;
#if defined(__arm__)
  uintptr_t ehabi_phase1_ucbp = 0U;
  uintptr_t ehabi_phase1_sp = 0U;
  uintptr_t ehabi_phase1_expected_pc = 0U;
  uint64_t ehabi_phase1_max_seq = 0ULL;
#endif
  TxBatchList tx{};
  static constexpr uint32_t kMaxSuspendedTx = 2U;
  TxBatchList suspended_tx[kMaxSuspendedTx]{};
  uint32_t suspended_tx_count = 0U;
  SuspendedTxOverflowNode* suspended_tx_overflow = nullptr;
  CommittingTxNode* committing_tx_head = nullptr;
#if defined(__aarch64__) || (defined(__linux__) && (defined(__x86_64__) || defined(__i386__)))
  std::atomic<uintptr_t> pthread_stack_begin{0U};
  std::atomic<uintptr_t> pthread_stack_end{0U};
#endif
#if defined(__aarch64__)
  uint32_t deferred_a64_unwind_slot_plus1 = 0U;
#endif
#if YUKIIHOOK_ARCH_SUPPORTED
  ProxyShadowStack proxy_stack{};
#endif
#if YUKIIHOOK_ARCH_SUPPORTED
#if YUKIIHOOK_ENABLE_LISTENER
  ListenerShadowStack listener_stack{};
#endif
#if YUKIIHOOK_ENABLE_LISTENER || YUKIIHOOK_ENABLE_INSTRUMENT
  ActiveDispatchStack dispatch_stack{};
#endif
#endif
#if YUKIIHOOK_ARCH_X86
  uint32_t x86_callee_pop_resolving = 0U;
#endif
};

static_assert(std::is_trivially_destructible_v<EngineThreadSlot>,
              "EngineThreadSlot must remain trivially destructible");

struct ScopedShadowMut {
  EngineThreadSlot* slot = nullptr;
  pid_t reservation = 0;
  bool acquired = false;

  ScopedShadowMut(EngineThreadSlot* s, pid_t self_tid, bool wait_for_owner = false) noexcept
      : slot(s) {
    if (s == nullptr || self_tid <= 0) return;
    if (s->shadow_mut_tid.load(std::memory_order_acquire) == self_tid) return;
    for (uint32_t spin = 0U;; ++spin) {
      pid_t expected = 0;
      if (s->shadow_mut_tid.compare_exchange_weak(expected, self_tid, std::memory_order_acquire,
                                                  std::memory_order_relaxed)) {
        acquired = true;
        return;
      }
      if (expected == self_tid) return;
      if (expected == -self_tid &&
          s->shadow_mut_tid.compare_exchange_strong(expected, self_tid, std::memory_order_acquire,
                                                    std::memory_order_relaxed)) {
        // Other atfork callbacks on this thread can invoke hooks before the snapshot.
        reservation = -self_tid;
        acquired = true;
        return;
      }
      if (spin == 4095U) {
        if (!wait_for_owner && expected >= 0) return;
        // A fork without atfork handlers can leave a vanished lock holder.
        const pid_t holder = expected < 0 ? -expected : expected;
        if (holder > 0 && raw_sys::sys_tgkill(raw_sys::sys_getpid(), holder, 0) == -ESRCH &&
            s->shadow_mut_tid.load(std::memory_order_acquire) == expected)
          return;
        raw_sys::sys_sched_yield();
        spin = 0U;
      }
#if defined(__aarch64__) || defined(__arm__)
      asm volatile("yield" ::: "memory");
#elif defined(__x86_64__)
      asm volatile("pause" ::: "memory");
#endif
    }
  }
  ScopedShadowMut(const ScopedShadowMut&) = delete;
  ScopedShadowMut& operator=(const ScopedShadowMut&) = delete;
  ~ScopedShadowMut() noexcept {
    if (acquired && slot != nullptr) {
      slot->shadow_mut_tid.store(reservation, std::memory_order_release);
    }
  }
};

struct EngineThreadSegment {
  static constexpr size_t kCap = 16U;
  EngineThreadSlot slots[kCap]{};
  std::atomic<EngineThreadSegment*> next{nullptr};
  EngineThreadSegment* retired_next = nullptr;
};

struct EngineThreadTable {
#if YUKIIHOOK_PROFILE_LITE
  static constexpr size_t kInlineCap = 16U;
#else
  static constexpr size_t kInlineCap = 64U;
#endif
  EngineThreadSlot inline_slots[kInlineCap]{};
  std::atomic<EngineThreadSegment*> overflow_head{nullptr};
  std::atomic<uint32_t> active_walkers{0U};
  std::atomic<pid_t> mutex_owner_tid{0};
  EngineThreadSegment* retired_segments = nullptr;
  arena::InternalMutex overflow_mutex{};
};

static_assert(std::is_trivially_destructible_v<EngineThreadTable>,
              "EngineThreadTable must remain trivially destructible");

inline EngineThreadTable g_thread_table{};

template <typename TryPop>
[[nodiscard]] bool pop_from_shadow_owner(EngineThreadSlot* cur_slot, uintptr_t exit_sp,
                                         [[maybe_unused]] uintptr_t gcs_header,
                                         TryPop&& try_pop_from_slot) noexcept {
#if defined(__aarch64__)
  // The live return frame pins its owner and its storage until this pop.
  if (gcs_header != 0U) {
    auto* owner = reinterpret_cast<const GcsReturnFrame*>(gcs_header)->owner;
    return try_pop_from_slot(*owner, false);
  }
#endif
  if (cur_slot != nullptr && try_pop_from_slot(*cur_slot, true)) {
    return true;
  }
  if (exit_sp == 0U) return false;

  g_thread_table.active_walkers.fetch_add(1U, std::memory_order_seq_cst);
  bool found = false;
  for (size_t i = 0U; i != EngineThreadTable::kInlineCap && !found; ++i) {
    EngineThreadSlot& s = g_thread_table.inline_slots[i];
    if (&s == cur_slot || !EngineThreadSlot::can_hold_return_frames(s.load_owner_tid())) continue;
    found = try_pop_from_slot(s, false);
  }
  for (EngineThreadSegment* seg = g_thread_table.overflow_head.load(std::memory_order_acquire);
       seg != nullptr && !found; seg = seg->next.load(std::memory_order_acquire)) {
    for (size_t i = 0U; i != EngineThreadSegment::kCap && !found; ++i) {
      EngineThreadSlot& s = seg->slots[i];
      if (&s == cur_slot || !EngineThreadSlot::can_hold_return_frames(s.load_owner_tid())) continue;
      found = try_pop_from_slot(s, false);
    }
  }
  g_thread_table.active_walkers.fetch_sub(1U, std::memory_order_release);
  return found;
}

struct ParsedOptions {
  bool prefer_relative = true;
  bool follow_thunk = false;
  bool safe_reclaim_proxy = false;
  bool allow_elf_gaps = false;
  bool no_reentrant = false;
  bool instrument_no_simd = false;
  bool allow_trap = false;
  bool force_trap = false;
  bool chain_append = false;
  bool allow_dead_init_caves = false;
  bool allow_tango_multithread = false;
  bool penetrate_foreign_stub = false;
  size_t max_patch_size = 0;
  void** pre_publish_trampoline_slot = nullptr;
  void** pre_publish_entry_slot = nullptr;
  yukiihook_c_install_diagnostics* diagnostics = nullptr;
  yukiihook_c_patch_backend backend{};
};

// Cross-TU functions provided by thread_table.cpp and proxy_dispatch.cpp
#if defined(__aarch64__)
void ensure_a64_vec_caps_initialized() noexcept;
void inc_a64_full_sve_exits() noexcept;
void dec_a64_full_sve_exits() noexcept;
void mark_a64_unwind_slot_bit(int32_t slot) noexcept;
void release_a64_unwind_slot_bit(int32_t slot) noexcept;
void flush_deferred_a64_unwind_slot(EngineThreadSlot* tslot) noexcept;
void free_a64_unwind_slot(EngineThreadSlot* tslot, int32_t slot, bool defer_for_step) noexcept;
[[nodiscard]] uintptr_t alloc_a64_unwind_exit(EngineThreadSlot* tslot, bool is_listener,
                                              uintptr_t caller_lr, int32_t* slot_out) noexcept;
#elif defined(__arm__)
void ensure_a32_vfp_mode_initialized() noexcept;
#endif
#if YUKIIHOOK_ARCH_SUPPORTED
void dispatch_vec_and_unwind_sanitize_after_fork_child() noexcept;
[[nodiscard]] bool query_rw_stack_vma(uintptr_t addr, bounds_detail::ParsedVma* out_vma) noexcept;
[[nodiscard]] bool same_stack_region(EngineThreadSlot& tslot, uintptr_t sp_a,
                                     uintptr_t sp_b) noexcept;
#endif

void reclaim_dead_and_empty_thread_segments() noexcept;
[[nodiscard]] int32_t trim_thread_table_if_idle(bool single_threaded) noexcept;
#if defined(__aarch64__) || (defined(__linux__) && (defined(__x86_64__) || defined(__i386__)))
void remember_pthread_stack(EngineThreadSlot& slot) noexcept;
#endif
#if defined(__aarch64__)
void prune_a64_frames_from_registers(EngineThreadSlot& slot, uintptr_t fp, uintptr_t sp,
                                     uintptr_t lr, uintptr_t pc, const uint64_t* saved_callee,
                                     bool exact_pc) noexcept;

template <typename Stack>
[[nodiscard]] uintptr_t save_gcs_frame(EngineThreadSlot& owner, Stack& stack,
                                       uintptr_t native_header, uintptr_t entry_sp,
                                       uintptr_t x23 = 0U) noexcept {
  // Frames can be removed out of order. A surviving invocation keeps its header
  // address even if the corresponding shadow frame moves down a slot.
  static_assert(Stack::kMaxCap <= 64U);
  uint64_t used = 0U;
  for (uint32_t i = 0U; i < stack.depth; ++i) {
    const auto* hdr = reinterpret_cast<const GcsReturnFrame*>(stack.frames[i].gcs_header);
    if (hdr != nullptr) used |= uint64_t{1} << hdr->index;
  }
  const uint32_t i = static_cast<uint32_t>(__builtin_ctzll(~used));
  GcsReturnFrame& frame =
      i < Stack::kInlineCap
          ? stack.frames.gcs_headers[i]
          : stack.frames.ext.load(std::memory_order_relaxed)->gcs_headers[i - Stack::kInlineCap];
  auto& hdr = frame.header;
  raw_sys::raw_copy_bytes(&hdr, reinterpret_cast<const void*>(native_header),
                          offsetof(a64::GcsFrameHeader, entry_sp));
  hdr.entry_sp = entry_sp;
  hdr.x23 = x23;
  frame.owner = &owner;
  frame.index = i;
  return reinterpret_cast<uintptr_t>(&hdr);
}
#endif
[[nodiscard]] EngineThreadSlot* find_current_thread_slot(bool non_blocking = false) noexcept;
// Dispatching pthread TLS hooks must not invoke their probes or binding callbacks.
[[nodiscard]] EngineThreadSlot* get_or_alloc_thread_slot(bool avoid_pthread_tls = false) noexcept;
[[nodiscard]] bool single_threaded_and_outside_dispatch() noexcept;

#if YUKIIHOOK_ARCH_SUPPORTED
[[nodiscard]] uintptr_t unwrap_genuine_caller_lr(const EngineThreadSlot& tslot, uintptr_t entry_sp,
                                                 uintptr_t lr,
                                                 uint64_t max_seq = UINT64_MAX) noexcept;
void prune_unwound_proxy_frames(EngineThreadSlot& tslot, uintptr_t current_entry_sp,
                                uintptr_t current_caller_lr, uintptr_t current_caller_fp = 0U,
                                uintptr_t current_exact_lr = 0U, bool start_is_exact_pc = false,
                                const yukiihook_c_register_context* opt_ctx = nullptr) noexcept;
#if YUKIIHOOK_ENABLE_LISTENER
void prune_unwound_listener_frames(EngineThreadSlot& tslot, uintptr_t current_entry_sp,
                                   uintptr_t current_caller_lr, uintptr_t current_caller_fp = 0U,
                                   uintptr_t current_exact_lr = 0U, bool start_is_exact_pc = false,
                                   const yukiihook_c_register_context* opt_ctx = nullptr) noexcept;
#else
inline void prune_unwound_listener_frames(EngineThreadSlot&, uintptr_t, uintptr_t, uintptr_t = 0U,
                                          uintptr_t = 0U, bool = false,
                                          const yukiihook_c_register_context* = nullptr) noexcept {}
#endif
#if YUKIIHOOK_ENABLE_LISTENER || YUKIIHOOK_ENABLE_INSTRUMENT
[[nodiscard]] uint64_t push_active_dispatch(
    EngineThreadSlot* tslot, uintptr_t frame_sp, InstrumentRecord* inst_rec,
    ListenerTargetHub* enter_only_hub, uintptr_t leave_entry_sp = 0U,
    uintptr_t leave_caller_lr = 0U, ListenerCallSlot* leave_overflow_slots = nullptr,
    void* enter_snap_heap = nullptr, void* enter_leave_heap = nullptr) noexcept;
void clear_active_dispatch_enter_heaps(EngineThreadSlot* tslot, void* snap_heap,
                                       void* leave_heap) noexcept;
void pop_active_dispatch(EngineThreadSlot* tslot, uint64_t token = 0ULL) noexcept;
#endif
[[nodiscard]] bool is_frame_sp_unwound(EngineThreadSlot& tslot, uintptr_t frame_sp,
                                       uintptr_t current_sp) noexcept;
void prune_unwound_dispatch_frames(EngineThreadSlot& tslot, uintptr_t current_sp,
                                   uintptr_t current_caller_lr = 0U,
                                   uintptr_t current_caller_fp = 0U,
                                   uintptr_t current_exact_lr = 0U, bool start_is_exact_pc = false,
                                   const yukiihook_c_register_context* opt_ctx = nullptr) noexcept;
void prune_current_thread_unwound_frames() noexcept;
void prune_peer_unwound_frames_via_quiesce() noexcept;
#endif
#if YUKIIHOOK_ARCH_SUPPORTED
[[nodiscard]] bool in_internal_errno_access() noexcept;
[[nodiscard]] int read_errno_no_recurse() noexcept;
void write_errno_no_recurse(int err_val) noexcept;

struct ScopedErrno {
  int saved = read_errno_no_recurse();
  ~ScopedErrno() noexcept { write_errno_no_recurse(saved); }
};
#endif

#if YUKIIHOOK_ARCH_SUPPORTED
[[nodiscard]] bool pop_matching_listener_shadow_frame(EngineThreadSlot* cur_slot, uintptr_t exit_sp,
                                                      uintptr_t gcs_header,
                                                      ListenerShadowFrame* out_frame,
                                                      EngineThreadSlot** out_owner_slot) noexcept;

[[nodiscard]] bool alloc_dispatch_stub(
    void* record_or_hub, void* dispatch_fn, void** stub_out, bool* pooled_out,
    bool allow_mprotect_reuse, bool* indeterminate_out = nullptr, bool thumb_callable = false,
    uint64_t* gen_out = nullptr, PoolCommitMode commit_mode = PoolCommitMode::kImmediate) noexcept;
#endif
#if YUKIIHOOK_ARCH_SUPPORTED
[[nodiscard]] bool alloc_proxy_stub(
    ProxyRecord* record, void** stub_out, bool* pooled_out, bool allow_mprotect_reuse,
    bool* indeterminate_out = nullptr, bool thumb_callable = false, uint64_t* gen_out = nullptr,
    PoolCommitMode commit_mode = PoolCommitMode::kImmediate) noexcept;
#endif

#if YUKIIHOOK_ARCH_SUPPORTED
void proxy_reclaim_retire(const RetiredProxyItem& item) noexcept;
void proxy_reclaim_drain(bool force) noexcept;
[[nodiscard]] bool proxy_reclaim_idle() noexcept;
[[nodiscard]] bool proxy_reclaim_has_active_calls_in_range(uint64_t instance_token, uintptr_t start,
                                                           uintptr_t end) noexcept;
[[nodiscard]] bool can_wait_for_callbacks_on_current_thread() noexcept;
bool wait_for_proxy_callbacks(ProxyRecord* rec) noexcept;
bool wait_for_instrument_callbacks(InstrumentRecord* rec) noexcept;
bool wait_for_chain_pin_callbacks(ChainActivePin* pin) noexcept;
bool wait_for_listener_callbacks(yukiihook_c_listener* node) noexcept;
#if defined(__linux__) && (defined(__x86_64__) || defined(__i386__))
// Seed is the caller's native DWARF integer register array (17 columns on x64,
// nine on x86), including SP immediately after the original CALL return slot.
// The caller holds locked_owner's shadow mutation lock. Zero means no proven
// entry ancestor; suspended fibers and nonlocal exits are never guessed.
[[nodiscard]] uintptr_t intel_proxy_ancestor_caller(EngineThreadSlot* locked_owner,
                                                    uintptr_t entry_target, uintptr_t caller_pc,
                                                    const uint64_t* dwarf_regs) noexcept;
[[nodiscard]] bool intel_proxy_has_active_ancestor(EngineThreadSlot* locked_owner,
                                                   const ProxyRecord* target_record,
                                                   uintptr_t caller_pc, uintptr_t entry_sp,
                                                   uintptr_t caller_fp,
                                                   const void* saved_registers) noexcept;
enum class IntelProxyBridgePresence : uint8_t { kUnknown, kInRange, kClear };
// Clear requires a complete native CFI walk to a proven root. Unsupported or
// interrupted walks never authorize retirement of an unpinned entry bridge.
[[nodiscard]] IntelProxyBridgePresence intel_current_proxy_bridge_presence() noexcept;
#endif
#endif

// Cross-TU functions provided by hook_install.cpp and hook_lifecycle.cpp
#if defined(__aarch64__)
inline constexpr size_t kArm64EntryStubSize = 24U;
inline constexpr size_t kArm64InstrumentStubSize = 72U;
inline constexpr uint16_t kArm64InstrumentRetOff = 36U;
inline constexpr size_t kArm64CallerLrTrampSize = 188U;
#elif defined(__arm__)
inline constexpr size_t kArm32EntryStubSize = 12U;
inline constexpr size_t kArm32InstrumentStubSize = 32U;
inline constexpr uint16_t kArm32ThumbInstrumentRetOff = 14U;
inline constexpr uint16_t kArm32ArmInstrumentRetOff = 16U;
#endif

void reset_diagnostics(yukiihook_c_install_diagnostics* diag) noexcept;
void set_diag_result(yukiihook_c_install_diagnostics* diag, int32_t error, uint32_t stage,
                     uint32_t selected_path = YUKIIHOOK_C_PATH_NONE) noexcept;
void record_early_diag(const yukiihook_c_install_options* options, int32_t error,
                       uint32_t stage) noexcept;
[[nodiscard]] int32_t parse_install_options(const yukiihook_c_install_options* options,
                                            ParsedOptions* parsed) noexcept;
void publish_pointer_slot(void** slot, uintptr_t value) noexcept;
#if YUKIIHOOK_ARCH_SUPPORTED
[[nodiscard]] size_t build_hook_pc_relocs(const yukiihook_c_hook& h, uintptr_t target_base,
                                          uintptr_t tramp_base,
                                          quiesce_detail::PcRelocEntry* out_relocs,
                                          size_t capacity) noexcept;
#endif
[[nodiscard]] int32_t target_registry_reserve(uintptr_t start, size_t size,
                                              const yukiihook_c_hook* owner) noexcept;
struct TargetOwnerTransferIdentity {
  const void* intel_state = nullptr;
  const void* dispatch_entry = nullptr;
  uint64_t dispatch_generation = 0U;
  bool allow_current_transaction = false;
};
// Management-only ownership transfer. The destination must already contain the
// same complete installation. No allocation, resource release or queue callback
// occurs under the registry mutex. Failure leaves both registry owners intact.
[[nodiscard]] bool target_registry_retarget_owner(
    const yukiihook_c_hook* from, const yukiihook_c_hook* to,
    const TargetOwnerTransferIdentity& identity) noexcept;
void target_registry_release_owner(const yukiihook_c_hook* owner) noexcept;
void target_registry_mark_unmapped_owner(const yukiihook_c_hook* owner) noexcept;
[[nodiscard]] std::atomic<bool>* target_registry_prepare_publish_owner(
    const yukiihook_c_hook* owner) noexcept;
void target_registry_publish_owner(const yukiihook_c_hook* owner) noexcept;
[[nodiscard]] bool target_registry_contains_target(uintptr_t raw_addr) noexcept;
[[nodiscard]] bool is_yukiihook_internal_code_range(uintptr_t addr, size_t len) noexcept;
#if defined(__linux__) && defined(__i386__)
void target_registry_apply_original_overlay(uintptr_t addr, uint8_t* buf, size_t len) noexcept;
#endif
[[nodiscard]] void* resolve_target_thunk(void* target,
                                         bool penetrate_foreign_stub = false) noexcept;
[[nodiscard]] bool translate_trampoline_pc_for_unwind(uintptr_t pc, uintptr_t* out_orig_pc,
                                                      bool* is_stub_header_out = nullptr,
                                                      bool is_return_address = true) noexcept;
#if YUKIIHOOK_ARCH_SUPPORTED
[[nodiscard]] bool current_thread_in_transaction() noexcept;
[[nodiscard]] bool hook_queued_in_active_current_tx(const yukiihook_c_hook* hook) noexcept;
[[nodiscard]] bool chain_node_queued_in_active_current_tx(uint64_t node_id) noexcept;
[[nodiscard]] bool enqueue_tx_install(TxQueuedInstall item) noexcept;
[[nodiscard]] bool bind_tx_chain_rollback(yukiihook_c_hook* hook, void* chain_target,
                                          void* chain_handler, uint64_t node_id, void** caller_slot,
                                          void* prev_caller_val, void** caller_entry_slot = nullptr,
                                          void* prev_caller_entry = nullptr) noexcept;
void bind_tx_chain_handle(uint64_t node_id, yukiihook_c_chain_node* handle) noexcept;
[[nodiscard]] bool bind_tx_listener_rollback(void* target, yukiihook_c_listener* listener,
                                             bool is_new_hub, void** caller_tramp_slot = nullptr,
                                             void* prev_caller_tramp = nullptr,
                                             void** caller_entry_slot = nullptr,
                                             void* prev_caller_entry = nullptr) noexcept;
[[nodiscard]] bool cancel_queued_tx_install(yukiihook_c_hook* hook) noexcept;
void cancel_queued_tx_chain_node(uint64_t node_id) noexcept;
void cancel_queued_tx_listener(yukiihook_c_listener* listener) noexcept;
void disarm_abandoned_tx_chain_pre_slots(uint64_t node_id) noexcept;
void disarm_abandoned_tx_listener_pre_slots(yukiihook_c_listener* listener) noexcept;
#else
[[nodiscard]] inline bool hook_queued_in_active_current_tx(const yukiihook_c_hook*) noexcept {
  return false;
}
[[nodiscard]] inline bool chain_node_queued_in_active_current_tx(uint64_t) noexcept {
  return false;
}
#endif
void rollback_tx_chunk_list(TxBatchList::Chunk* head) noexcept;
void defer_abandoned_tx_chunks_unlocked(TxBatchList::Chunk* head, pid_t owner_tid = 0) noexcept;
void drain_abandoned_tx_rollbacks() noexcept;
void core_hook_sanitize_after_fork_child() noexcept;
[[nodiscard]] bool engine_try_lock_for_fork_prepare_until(uint64_t deadline_ns) noexcept;
void engine_unlock_after_fork_parent() noexcept;
[[nodiscard]] bool current_stack_references_range(uintptr_t start, uintptr_t end) noexcept;

[[nodiscard]] int32_t install_direct_impl(void* target, void* replacement, bool has_closure,
                                          void* closure_user_data,
#if YUKIIHOOK_ARCH_SUPPORTED
                                          InstrumentRecord* inst_rec,
#else
                                          void* inst_rec,
#endif
                                          const yukiihook_c_install_options* options,
                                          yukiihook_c_hook* out, void** out_original,
                                          uintptr_t caller_pc,
                                          bool caller_holds_engine_lock = false) noexcept;

struct HookNode {
  uint64_t node_id = 0;
  void* handler = nullptr;
  void* dispatch_target = nullptr;
  void* next_target = nullptr;
  void* next_stub = nullptr;
  uint64_t next_stub_gen = 0U;
  bool next_stub_pooled = false;
#if YUKIIHOOK_ARCH_SUPPORTED
  ProxyRecord* node_proxy = nullptr;
  void* node_proxy_stub = nullptr;
  uint64_t node_proxy_stub_gen = 0U;
  bool node_proxy_stub_pooled = false;
#endif
  yukiihook_c_slot_interceptor* owner_slot = nullptr;
  HookNode* next = nullptr;
  HookNode* live_next_node = nullptr;
  uint64_t oom_ready_ns = 0ULL;
  bool pending_tx_commit = false;
  bool is_listener_hub_node = false;
};

#if YUKIIHOOK_ARCH_SUPPORTED
inline void recompute_chain_subsequent(HookNode* head, bool has_entry_proxy) noexcept {
  bool seen_proxy = has_entry_proxy;
  for (HookNode* n = head; n != nullptr; n = n->next) {
    if (n->node_proxy != nullptr) {
      n->node_proxy->is_chain_subsequent.store(seen_proxy, std::memory_order_release);
      seen_proxy = true;
    }
  }
}
#endif

// Cross-TU functions provided by chain_hook.cpp and listener.cpp
namespace chain_detail {
#if YUKIIHOOK_ARCH_SUPPORTED
[[nodiscard]] bool alloc_relay_stub(
    uintptr_t slot_target_addr, bool thumb_callable, void** stub_out, bool* pooled_out,
    bool allow_mprotect_reuse, bool* indeterminate_out = nullptr, uint64_t* gen_out = nullptr,
    PoolCommitMode commit_mode = PoolCommitMode::kImmediate) noexcept;
void retire_relay_stub(void* stub, bool pooled, bool defer, uint64_t expected_gen = 0U) noexcept;
#endif
}  // namespace chain_detail

[[nodiscard]] bool validate_listener_spec(const yukiihook_c_invocation_listener* spec,
                                          uint32_t* flags_out, int32_t* tid_out) noexcept;
#if YUKIIHOOK_ARCH_SUPPORTED
[[nodiscard]] bool listener_needs_full_simd(const ListenerTargetHub* hub,
                                            uint32_t listener_flags) noexcept;
#endif

[[nodiscard]] int32_t chain_manager_hook(void* target, void* handler, bool has_closure,
                                         void* user_data,
                                         const yukiihook_c_install_options* options,
                                         void** original_out, uint64_t* node_id_out = nullptr,
                                         void** canonical_target_out = nullptr,
                                         bool skip_provider_lease = false,
                                         void** pre_publish_chain_pin_out = nullptr,
                                         bool is_listener_hub_node = false) noexcept;
[[nodiscard]] int32_t chain_manager_unhook(void* target, void* handler, uint64_t match_node_id,
                                           uint32_t unhook_mode) noexcept;
[[nodiscard]] bool chain_manager_is_target_tx_committing(const void* target) noexcept;
[[nodiscard]] bool chain_manager_is_target_staged_in_foreign_tx(
    const void* target, const void* hub_entry_stub = nullptr) noexcept;
[[nodiscard]] bool chain_manager_is_target_staged_in_current_tx(
    const void* target, const void* hub_entry_stub = nullptr) noexcept;
[[nodiscard]] bool chain_manager_detach_if_staged_in_tx(void* target, void* handler) noexcept;
#if YUKIIHOOK_ARCH_SUPPORTED
void chain_manager_set_unignorable_listeners(void* target, uint32_t count) noexcept;
#endif
void chain_manager_detach_unmapped(void* target, void* handler, uint64_t node_id,
                                   bool restore_if_installed = false) noexcept;
void chain_node_acquire_active_refs(const yukiihook_c_chain_node* node, ProxyRecord** proxy_out,
                                    ChainActivePin** pin_out) noexcept;
void chain_manager_commit_tx_node(void* target, uint64_t node_id) noexcept;
void chain_manager_complete_abandoned_tx_chain(yukiihook_c_hook* embedded_hook) noexcept;
void chain_manager_purge_unmapped_orphans_in_range(uint64_t instance_token, uintptr_t start,
                                                   uintptr_t end) noexcept;
[[nodiscard]] bool chain_manager_has_active_calls_in_range(uint64_t instance_token, uintptr_t start,
                                                           uintptr_t end) noexcept;
[[nodiscard]] bool chain_manager_can_unhook_now(const void* target, const void* handler,
                                                uint64_t node_id) noexcept;
void chain_manager_drain_retired(bool force) noexcept;
[[nodiscard]] bool chain_manager_idle() noexcept;
[[nodiscard]] bool chain_manager_has_any_chains() noexcept;
[[nodiscard]] bool chain_manager_strictly_empty() noexcept;
void chain_manager_sanitize_after_fork_child() noexcept;

#if YUKIIHOOK_ARCH_SUPPORTED
void listener_manager_detach_unmapped(yukiihook_c_listener* handle,
                                      bool restore_if_installed = false,
                                      void* target_hint = nullptr) noexcept;
void listener_manager_commit_tx_node(yukiihook_c_listener* handle) noexcept;
void listener_manager_purge_unmapped_orphans_in_range(uint64_t instance_token, uintptr_t start,
                                                      uintptr_t end) noexcept;
[[nodiscard]] bool listener_manager_has_active_calls_in_range(uint64_t instance_token,
                                                              uintptr_t start,
                                                              uintptr_t end) noexcept;
[[nodiscard]] bool listener_manager_can_detach_now(const yukiihook_c_listener* handle) noexcept;
void listener_manager_drain_retired(bool force) noexcept;
[[nodiscard]] bool listener_manager_idle() noexcept;
[[nodiscard]] bool listener_manager_has_active_hubs() noexcept;
[[nodiscard]] bool listener_manager_strictly_empty() noexcept;
[[nodiscard]] bool listener_trim_idle_tls(bool single_threaded) noexcept;
void listener_manager_sanitize_after_fork_child() noexcept;
[[nodiscard]] int32_t listener_manager_attach_standalone(
    ListenerTargetHub* hub, const yukiihook_c_invocation_listener* spec,
    yukiihook_c_listener** out_listener) noexcept;
[[nodiscard]] int32_t listener_manager_detach_standalone(ListenerTargetHub* hub,
                                                         yukiihook_c_listener* listener) noexcept;
void listener_manager_retire_standalone(ListenerTargetHub* hub) noexcept;
void listener_prune_tls_fallback_invocation(EngineThreadSlot& tslot, uintptr_t current_sp) noexcept;
void listener_prune_peer_tls_fallback_invocation(pid_t peer_tid, EngineThreadSlot& peer_slot,
                                                 uintptr_t peer_sp) noexcept;
[[nodiscard]] uint32_t listener_count_tls_fallback_callbacks(
    const yukiihook_c_listener* node) noexcept;
void listener_reclaim_dead_tls_fallback_entries() noexcept;
void listener_sanitize_tls_fallback_after_fork_child(pid_t parent_tid) noexcept;
[[nodiscard]] bool listener_current_thread_in_node_on_enter(
    const yukiihook_c_listener* node) noexcept;
#if defined(__linux__) && (defined(__x86_64__) || defined(__i386__))
[[nodiscard]] uint32_t listener_count_intel_fallback_callbacks(
    const yukiihook_c_listener* node,
    bool (*keep_frame_sp)(uintptr_t frame_sp, bool same_tid, void* ctx) noexcept,
    void* ctx) noexcept;
[[nodiscard]] bool listener_find_live_invocation(const yukiihook_c_register_context* context,
                                                 ActiveInvocationFrame* out_frame) noexcept;
#endif
#endif

// Cross-TU functions provided by slot_interceptor.cpp
[[nodiscard]] int32_t slot_manager_remove_chain_token(uint64_t token_id,
                                                      bool wait_callbacks = false) noexcept;
void slot_manager_drain_retired(bool force) noexcept;
[[nodiscard]] bool slot_manager_idle() noexcept;
[[nodiscard]] bool slot_manager_has_active_interceptors() noexcept;
[[nodiscard]] bool slot_manager_strictly_empty() noexcept;
void slot_manager_sanitize_after_fork_child() noexcept;
void backtrace_sanitize_after_fork_child() noexcept;

}  // namespace yukiihook::detail::engine_internal

#pragma GCC visibility pop

#endif  // YUKIIHOOK_SRC_ENGINE_INTERNAL_STATE_HPP_
