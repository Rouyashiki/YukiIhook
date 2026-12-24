// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Rouyashiki <https://rouyashiki.org>

#ifndef YUKIIHOOK_SRC_INTERNAL_ENGINE_HPP_
#define YUKIIHOOK_SRC_INTERNAL_ENGINE_HPP_

#include <cstddef>
#include <cstdint>

#include "arch/arm32.hpp"
#include "arch/arm64.hpp"
#include "internal/lifecycle.hpp"
#include "internal/sync.hpp"
#include "yukiihook.h"

#if defined(__GNUC__) || defined(__clang__)
#pragma GCC visibility push(hidden)
#endif

struct yukiihook_c_hook {
#if defined(__aarch64__)
  uint32_t* target = nullptr;
  uint32_t saved[yukiihook::a64::kMaxStolen] = {};
  uint32_t patch[yukiihook::a64::kMaxStolen] = {};
  void* trampoline = nullptr;
  void* islands[yukiihook::a64::kMaxStolen + 1U] = {};
  uint64_t trampoline_pool_gen = 0;
  uint64_t island_pool_gens[yukiihook::a64::kMaxStolen + 1U] = {};
  bool trampoline_pooled = false;
  bool island_pooled[yukiihook::a64::kMaxStolen + 1U] = {};
  bool island_mini[yukiihook::a64::kMaxStolen + 1U] = {};
  uint8_t island_count = 0;
  uint8_t patched_size = 0;
  bool active = false;
  bool restored = false;
  yukiihook::detail::HookPhase phase = yukiihook::detail::HookPhase::Released;
  yukiihook::InstructionSyncPlan sync_plan{};
#elif defined(__arm__)
  uint32_t* target = nullptr;
  uint8_t saved[yukiihook::arm32::kMaxCoveredBytes] = {};
  uint8_t patch[12] = {};
  void* trampoline = nullptr;
  void* island = nullptr;
  uint64_t trampoline_pool_gen = 0;
  uint64_t island_pool_gen = 0;
  uint64_t deflector_gen = 0;
  bool trampoline_pooled = false;
  bool island_pooled = false;
  bool island_mini = false;
  bool is_deflector = false;
  bool thumb = false;
  uint8_t patched_size = 0;
  uint8_t saved_size = 0;
  bool active = false;
  bool restored = false;
  yukiihook::detail::HookPhase phase = yukiihook::detail::HookPhase::Released;
  yukiihook::InstructionSyncPlan sync_plan{};
#elif defined(__x86_64__) || defined(__i386__)
  uint8_t* target = nullptr;
  uint8_t saved[64] = {};
  uint8_t patch[64] = {};
  void* trampoline = nullptr;
  uint64_t trampoline_pool_gen = 0;
  bool trampoline_pooled = false;
  bool active = false;
  bool restored = false;
  uint8_t patched_size = 0;
  yukiihook::detail::HookPhase phase = yukiihook::detail::HookPhase::Released;
  yukiihook::InstructionSyncPlan sync_plan{};
  void* intel_state = nullptr;
  // Borrowed from intel_state; the complete installation owns this record.
  void* intel_original_record = nullptr;
#else
  void* target = nullptr;
  bool active = false;
  bool restored = false;
  uint8_t patched_size = 0;
  yukiihook::detail::HookPhase phase = yukiihook::detail::HookPhase::Released;
#endif
  void* original = nullptr;
  void* proxy_record = nullptr;
  void* proxy_stub = nullptr;
  uint64_t proxy_stub_pool_gen = 0;
  bool proxy_stub_pooled = false;
  void* instrument_record = nullptr;
  uint64_t provider_instance_token = 0;
  uint64_t provider_lease_token = 0;
  bool skip_provider_lease = false;
  bool is_trap = false;
  bool disallow_pc_migration = false;
  uint64_t trap_gen = 0;
  std::atomic<bool> tx_committing{false};
  uint16_t whole_func_guard_size = 0;
  uint16_t tramp_code_off = 0;
  uint16_t tramp_code_size = 0;
  uint16_t copied_size = 0;
  uint16_t tramp_cont_off = 0;
  uint8_t reloc_map_count = 0;
  uint8_t min_migratable_src_off = 0;
  uint8_t reloc_src_off[64] = {};
  uint16_t reloc_dst_off[64] = {};
  std::atomic<bool> queued_in_tx{false};
  std::atomic<pid_t> tx_owner_tid{0};
  bool abandoned_in_tx = false;
  bool embedded_in_chain = false;
  bool bypassed_on_foreign_overwrite = false;
  void* extra_active_pin = nullptr;
  void* wait_proxy_record = nullptr;
  void* wait_instrument_record = nullptr;
  void* wait_extra_pin = nullptr;
  std::atomic<bool> deferred_abandon_queued{false};
  yukiihook_c_hook* deferred_abandon_next = nullptr;
  yukiihook_c_patch_backend backend{};
};

namespace yukiihook::detail {

void set_trap_fallback(bool enabled) noexcept;
[[nodiscard]] bool get_trap_fallback() noexcept;

[[nodiscard]] int32_t slot_interceptor_create_closure(
    void* replacement, void* user_data, uint32_t flags, void** out_stub_entry,
    void*** out_original_slot, yukiihook_c_slot_interceptor** out_handle) noexcept;
[[nodiscard]] int32_t slot_interceptor_create_chain(
    uint32_t flags, void** out_stub_entry, void*** out_original_slot,
    yukiihook_c_slot_interceptor** out_handle) noexcept;
[[nodiscard]] int32_t slot_chain_add(yukiihook_c_slot_interceptor* interceptor, void* replacement,
                                     void* user_data, uint32_t flags, void** out_next_callable,
                                     yukiihook_c_chain_node** out_node) noexcept;
[[nodiscard]] int32_t slot_chain_remove(yukiihook_c_slot_interceptor* interceptor,
                                        yukiihook_c_chain_node* node) noexcept;
[[nodiscard]] int32_t slot_interceptor_create_listener(
    uint32_t flags, void** out_stub_entry, void*** out_original_slot,
    yukiihook_c_slot_interceptor** out_handle) noexcept;
[[nodiscard]] int32_t slot_listener_add(yukiihook_c_slot_interceptor* interceptor,
                                        const yukiihook_c_invocation_listener* listener,
                                        yukiihook_c_listener** out_listener) noexcept;
[[nodiscard]] int32_t slot_listener_remove(yukiihook_c_slot_interceptor* interceptor,
                                           yukiihook_c_listener* listener) noexcept;
[[nodiscard]] int32_t slot_interceptor_active_calls(const yukiihook_c_slot_interceptor* interceptor,
                                                    uint32_t* out_active_calls) noexcept;
[[nodiscard]] int32_t slot_interceptor_release(yukiihook_c_slot_interceptor* interceptor) noexcept;

[[nodiscard]] yukiihook_c_hook* alloc_hook_handle() noexcept;
void free_hook_handle(yukiihook_c_hook* hook) noexcept;

[[nodiscard]] int32_t install_direct(void* target, void* replacement,
                                     const yukiihook_c_install_options* options,
                                     yukiihook_c_hook* hook, void** out_original,
                                     uintptr_t caller_pc = 0U) noexcept;

[[nodiscard]] int32_t install_closure_direct(void* target, void* replacement, void* user_data,
                                             const yukiihook_c_install_options* options,
                                             yukiihook_c_hook* hook, void** out_original,
                                             uintptr_t caller_pc = 0U) noexcept;

[[nodiscard]] int32_t install_instrument(void* address, yukiihook_c_instrument_fn callback,
                                         void* user_data,
                                         const yukiihook_c_install_options* options,
                                         yukiihook_c_hook* hook, uintptr_t caller_pc = 0U) noexcept;

[[nodiscard]] int32_t uninstall_direct(yukiihook_c_hook* hook, uint32_t unhook_mode,
                                       uintptr_t caller_pc = 0U,
                                       bool force_defer_reclaim = false) noexcept;

// Returns true if the caller may immediately free `hook`; returns false when the hook is
// currently committing inside end_transaction() and ownership was transferred to end_transaction().
bool detach_unmapped_direct(yukiihook_c_hook* hook, bool clear_tx_committing = true) noexcept;

void abandon_direct(yukiihook_c_hook* hook) noexcept;
void enqueue_deferred_abandon_hook(yukiihook_c_hook* hook) noexcept;
void enqueue_deferred_abandon_chain_node(yukiihook_c_chain_node* node) noexcept;
void enqueue_deferred_abandon_listener(yukiihook_c_listener* handle) noexcept;

[[nodiscard]] int32_t query_hook_status(const yukiihook_c_hook* hook,
                                        yukiihook_c_hook_status* out_status) noexcept;

[[nodiscard]] int32_t inspect_target_stub(const void* target,
                                          yukiihook_c_stub_info* out_info) noexcept;

[[nodiscard]] int32_t chain_hook_install(void* target, void* replacement,
                                         const yukiihook_c_install_options* options,
                                         void** out_original, bool skip_provider_lease = false,
                                         uintptr_t caller_pc = 0U,
                                         yukiihook_c_chain_node** out_node = nullptr) noexcept;

[[nodiscard]] int32_t chain_hook_closure_install(void* target, void* replacement, void* user_data,
                                                 const yukiihook_c_install_options* options,
                                                 void** out_original,
                                                 yukiihook_c_chain_node** out_node,
                                                 bool skip_provider_lease = false,
                                                 uintptr_t caller_pc = 0U) noexcept;

[[nodiscard]] int32_t chain_hook_uninstall(void* target, void* replacement, uint32_t unhook_mode,
                                           uintptr_t caller_pc = 0U) noexcept;

[[nodiscard]] int32_t chain_hook_uninstall_node(yukiihook_c_chain_node* node, uint32_t unhook_mode,
                                                uintptr_t caller_pc = 0U) noexcept;

void detach_unmapped_chain(void* target, void* replacement) noexcept;
void detach_unmapped_chain_node(yukiihook_c_chain_node* node) noexcept;
void abandon_chain_node(yukiihook_c_chain_node* node) noexcept;
[[nodiscard]] bool chain_node_is_tx_indeterminate(const yukiihook_c_chain_node* node) noexcept;

[[nodiscard]] int32_t attach_listener(void* target, const yukiihook_c_invocation_listener* listener,
                                      const yukiihook_c_install_options* options,
                                      yukiihook_c_listener** out_handle,
                                      bool skip_provider_lease = false,
                                      uintptr_t caller_pc = 0U) noexcept;

[[nodiscard]] int32_t detach_listener(yukiihook_c_listener* handle, uint32_t unhook_mode,
                                      uintptr_t caller_pc = 0U) noexcept;
void detach_unmapped_listener(yukiihook_c_listener* handle) noexcept;
void abandon_listener(yukiihook_c_listener* handle) noexcept;
[[nodiscard]] bool listener_is_tx_indeterminate(const yukiihook_c_listener* handle) noexcept;
[[nodiscard]] int32_t invocation_skip_original(yukiihook_c_invocation_context* ctx) noexcept;
[[nodiscard]] int32_t invocation_is_original_skipped(
    const yukiihook_c_invocation_context* ctx) noexcept;
[[nodiscard]] int32_t invocation_return_u64(yukiihook_c_invocation_context* ctx,
                                            uint64_t value) noexcept;
[[nodiscard]] int32_t invocation_return_f32(yukiihook_c_invocation_context* ctx,
                                            float value) noexcept;
[[nodiscard]] int32_t invocation_return_f64(yukiihook_c_invocation_context* ctx,
                                            double value) noexcept;

[[nodiscard]] int32_t capture_engine_backtrace(const yukiihook_c_register_context* optional_context,
                                               uint32_t flags,
                                               yukiihook_c_backtrace_frame* out_frames,
                                               size_t capacity, size_t* out_total,
                                               uintptr_t skip_below_sp = 0U) noexcept;

[[nodiscard]] void* get_current_hook_data() noexcept;
[[nodiscard]] void* get_current_original() noexcept;
[[nodiscard]] void* get_current_caller_address() noexcept;

void ignore_current_thread() noexcept;
void unignore_current_thread() noexcept;
[[nodiscard]] bool is_current_thread_ignored() noexcept;

[[nodiscard]] int32_t begin_transaction() noexcept;
[[nodiscard]] int32_t end_transaction(uintptr_t caller_pc = 0U) noexcept;
[[nodiscard]] int32_t abort_transaction(uintptr_t caller_pc = 0U) noexcept;

struct SuspendedTransactionState {
  uint32_t depth = 0U;
  uint32_t slot_idx = 0U;
  void* head = nullptr;
  void* tail = nullptr;
  size_t total = 0U;
  void* overflow_node = nullptr;
};

[[nodiscard]] SuspendedTransactionState suspend_current_transaction() noexcept;
void resume_current_transaction(const SuspendedTransactionState& saved) noexcept;
[[nodiscard]] bool in_current_transaction() noexcept;
using TxLifecycleCallbackFn = void (*)(void* ctx, bool committed) noexcept;
[[nodiscard]] bool register_tx_lifecycle_callback(TxLifecycleCallbackFn fn, void* ctx) noexcept;
[[nodiscard]] bool attach_tx_extra_pre_slots(const yukiihook_c_hook* direct_h,
                                             const yukiihook_c_chain_node* chain_n,
                                             void** tramp_slot, void* prev_tramp, void** entry_slot,
                                             void* prev_entry) noexcept;

[[nodiscard]] bool has_active_calls_in_image(uint64_t instance_token, uintptr_t mapping_start,
                                             size_t mapping_size) noexcept;
[[nodiscard]] bool drain_and_check_intel_retired_in_image(uint64_t instance_token,
                                                          uintptr_t mapping_start,
                                                          size_t mapping_size) noexcept;
[[nodiscard]] bool can_unhook_direct_now(const yukiihook_c_hook* hook) noexcept;
[[nodiscard]] bool can_unhook_chain_node_now(const yukiihook_c_chain_node* node) noexcept;
[[nodiscard]] bool can_unhook_chain_now(const void* target, const void* replacement) noexcept;
[[nodiscard]] bool can_detach_listener_now(const yukiihook_c_listener* handle) noexcept;
void purge_unmapped_orphans_in_range(uintptr_t mapping_start, size_t mapping_size,
                                     uint64_t instance_token) noexcept;
[[nodiscard]] int32_t notify_image_event_minimal(uint32_t event,
                                                 const yukiihook_c_image_view* view) noexcept;

void drain_retired_state(bool force) noexcept;
[[nodiscard]] bool engine_is_idle() noexcept;
[[nodiscard]] int32_t engine_trim_idle_storage() noexcept;
[[nodiscard]] bool gcs_enabled() noexcept;

[[nodiscard]] int32_t set_reclaim_policy(const yukiihook_c_reclaim_policy* policy) noexcept;
[[nodiscard]] int32_t get_reclaim_policy(yukiihook_c_reclaim_policy* out_policy) noexcept;

}  // namespace yukiihook::detail

#if defined(__GNUC__) || defined(__clang__)
#pragma GCC visibility pop
#endif

#endif  // YUKIIHOOK_SRC_INTERNAL_ENGINE_HPP_
