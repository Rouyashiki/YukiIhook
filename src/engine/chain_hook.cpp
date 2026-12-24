// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Rouyashiki <https://rouyashiki.org>

#include "engine/internal_state.hpp"

#pragma GCC visibility push(hidden)

namespace yukiihook::detail::engine_internal {

namespace chain_detail {

#if YUKIIHOOK_ARCH_SUPPORTED
[[nodiscard]] bool alloc_relay_stub(uintptr_t slot_target_addr, bool thumb_callable,
                                    void** stub_out, bool* pooled_out, bool allow_mprotect_reuse,
                                    bool* indeterminate_out, uint64_t* gen_out,
                                    PoolCommitMode commit_mode) noexcept {
  if (indeterminate_out != nullptr) *indeterminate_out = false;
  if (gen_out != nullptr) *gen_out = 0U;
  if (stub_out == nullptr || pooled_out == nullptr) return false;
  *stub_out = nullptr;
  *pooled_out = false;
  const pid_t tx_tid = (commit_mode == PoolCommitMode::kDeferToTx) ? raw_sys::sys_gettid() : 0;
#if defined(__aarch64__)
  (void)thumb_callable;
  uint8_t code[48]{};
  const uint32_t insns[10] = {
      0xd50324dfU,  // bti jc
      0xd50339bfU,  // dmb ishld (orders preceding relaxed GOT/slot load)
      0x58000110U,  // ldr x16, #32 (+40)
      0xc8dffe10U,  // ldar x16, [x16]
      0xaa1e03f1U,  // mov x17, x30
      0xaa1003feU,  // mov x30, x16
      0xd50320ffU,  // hint #7 (xpaclri: strips PAC from x30; NOP pre-ARMv8.3)
      0xaa1e03f0U,  // mov x16, x30
      0xaa1103feU,  // mov x30, x17
      0xd61f0200U,  // br x16
  };
  const uint64_t ptr = static_cast<uint64_t>(slot_target_addr);
  memcpy(code, insns, sizeof(insns));
  memcpy(code + 40U, &ptr, sizeof(ptr));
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
  uint8_t code[24]{};
  if (thumb_callable) {
    const uint16_t hw[10] = {0xf3bfU, 0x8f5bU, 0xf8dfU, 0xc00cU, 0xf8dcU,
                             0xc000U, 0xf3bfU, 0x8f5bU, 0x4760U, 0xbf00U};
    memcpy(code, hw, sizeof(hw));
    const uint32_t ptr = static_cast<uint32_t>(slot_target_addr);
    memcpy(code + 20U, &ptr, sizeof(ptr));
  } else {
    const uint32_t insns[5] = {0xf57ff05bU, 0xe59fc008U, 0xe59cc000U, 0xf57ff05bU, 0xe12fff1cU};
    memcpy(code, insns, sizeof(insns));
    const uint32_t ptr = static_cast<uint32_t>(slot_target_addr);
    memcpy(code + 20U, &ptr, sizeof(ptr));
  }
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
#elif defined(__x86_64__)
  // The caller owns the aligned pointer cell through every relay activation.
  // Aligned x86 loads observe atomic pointer stores without touching GPRs,
  // FLAGS, or the regular/shadow stack. Deferred transactions remain separate.
  if (thumb_callable || slot_target_addr == 0U || (slot_target_addr & 7U) != 0U ||
      slot_target_addr > UINTPTR_MAX - sizeof(uintptr_t))
    return false;
  constexpr size_t kCodeSize = 11U;
  auto accept_fn = [slot_target_addr](uintptr_t address) {
    if (address > UINTPTR_MAX - kCodeSize) return false;
    const uintptr_t next = address + kCodeSize;
    return slot_target_addr >= next ? slot_target_addr - next <= uintptr_t{INT32_MAX}
                                    : next - slot_target_addr <= uintptr_t{INT32_MAX} + 1U;
  };
  constexpr uintptr_t kReach = uintptr_t{INT32_MAX} - 64U;
  const uintptr_t low =
      slot_target_addr > kReach ? slot_target_addr - kReach : raw_sys::page_size();
  const uintptr_t high =
      slot_target_addr <= UINTPTR_MAX - kReach ? slot_target_addr + kReach : UINTPTR_MAX;
  auto allocate = [&](bool reuse) {
    return island_pool().alloc_near(low, high, slot_target_addr, PROT_READ | PROT_EXEC, accept_fn,
                                    reuse, false, false, false, tx_tid);
  };
  auto commit = [&](const IslandSlot& slot, bool* indeterminate) {
    uint8_t code[kCodeSize] = {0xf3U, 0x0fU, 0x1eU, 0xfaU, 0xf2U, 0xffU, 0x25U, 0U, 0U, 0U, 0U};
    const uintptr_t next = reinterpret_cast<uintptr_t>(slot.get()) + kCodeSize;
    const uint32_t displacement = static_cast<uint32_t>(slot_target_addr - next);
    memcpy(code + 7U, &displacement, sizeof(displacement));
    return island_pool().commit_slot(slot, code, sizeof(code), indeterminate, commit_mode);
  };
  IslandSlot slot = allocate(allow_mprotect_reuse);
  bool commit_indeterminate = false;
  bool committed = slot && commit(slot, &commit_indeterminate);
  if (!committed && !commit_indeterminate && slot && !slot.is_fresh_page()) {
    slot.reset();
    slot = allocate(false);
    committed = slot && commit(slot, &commit_indeterminate);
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
#elif defined(__i386__)
  if (thumb_callable || slot_target_addr == 0U ||
      (slot_target_addr & (alignof(uintptr_t) - 1U)) != 0U)
    return false;
  uint8_t code[10] = {0xf3U, 0x0fU, 0x1eU, 0xfbU, 0xffU, 0x25U, 0U, 0U, 0U, 0U};
  memcpy(code + 6U, &slot_target_addr, sizeof(slot_target_addr));
  auto accept = [](uintptr_t address) { return (address & 3U) == 0U; };
  IslandSlot slot =
      island_pool().alloc_any(PROT_READ | PROT_EXEC, accept, allow_mprotect_reuse, tx_tid);
  bool uncertain = false;
  bool committed =
      slot && island_pool().commit_slot(slot, code, sizeof(code), &uncertain, commit_mode);
  if (!committed && !uncertain && slot && !slot.is_fresh_page()) {
    slot.reset();
    slot = island_pool().alloc_any(PROT_READ | PROT_EXEC, accept, false, tx_tid);
    committed =
        slot && island_pool().commit_slot(slot, code, sizeof(code), &uncertain, commit_mode);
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
#endif
}
#endif

void retire_relay_stub(void* stub, bool pooled, bool defer, uint64_t expected_gen) noexcept {
  if (stub == nullptr) return;
  void* raw = reinterpret_cast<void*>(reinterpret_cast<uintptr_t>(stub) & code_pointer_mask());
  island_pool().retire_slot_expected(raw, pooled, expected_gen, defer);
}

}  // namespace chain_detail

struct HookChain {
  void* target = nullptr;
  yukiihook_c_hook hook{};
  void* trampoline = nullptr;
  void* head_target = nullptr;
  void* entry_stub = nullptr;
  uint64_t entry_stub_gen = 0U;
  uint64_t provider_instance_token = 0U;
  bool entry_stub_pooled = false;
  bool is_variant_pcs = false;
  bool pending_unmapped_retire = false;
#if YUKIIHOOK_ARCH_SUPPORTED
  ProxyRecord* proxy = nullptr;
  ChainActivePin* active_pin = nullptr;
  uint32_t unignorable_listeners = 0U;
#endif
  HookNode* head = nullptr;
  HookChain* next = nullptr;
};

class HookChainManager {
 public:
  static constexpr size_t kInlineMaxRetired = 256U;

  [[nodiscard]] int32_t hook(void* target, void* handler, bool has_closure, void* user_data,
                             const yukiihook_c_install_options* options, void** original_out,
                             uint64_t* node_id_out = nullptr, void** canonical_target_out = nullptr,
                             bool skip_provider_lease = false,
                             void** pre_publish_chain_pin_out = nullptr,
                             bool is_listener_hub_node = false) noexcept {
    bool preserve_orig_slot = false;
    if (options != nullptr && original_out != nullptr) {
      uint32_t opt_sz = 0U;
      raw_sys::raw_copy_bytes(&opt_sz, options, sizeof(opt_sz));
      if (opt_sz == offsetof(yukiihook_c_install_options, diagnostics) ||
          opt_sz == sizeof(yukiihook_c_install_options)) {
        yukiihook_c_install_options local_opts{};
        raw_sys::raw_copy_bytes(&local_opts, options, opt_sz);
        preserve_orig_slot = original_out == local_opts.pre_publish_trampoline_slot ||
                             original_out == local_opts.pre_publish_entry_slot;
      }
    }
    if (original_out != nullptr && !preserve_orig_slot) *original_out = nullptr;
    if (node_id_out != nullptr) *node_id_out = 0U;
    if (canonical_target_out != nullptr) *canonical_target_out = nullptr;
    if (target == nullptr || handler == nullptr) {
      record_early_diag(options, YUKIIHOOK_C_NULL_POINTER, YUKIIHOOK_C_STAGE_VALIDATE);
      return YUKIIHOOK_C_NULL_POINTER;
    }

    ParsedOptions parsed{};
    const int32_t opt_rc = parse_install_options(options, &parsed);
    if (opt_rc != YUKIIHOOK_C_SUCCESS) return opt_rc;
    const int32_t dispatch_rc = prepare_engine_dispatch();
    if (dispatch_rc != YUKIIHOOK_C_SUCCESS) {
      set_diag_result(parsed.diagnostics, dispatch_rc, YUKIIHOOK_C_STAGE_VALIDATE);
      return dispatch_rc;
    }
    if (parsed.instrument_no_simd) {
      set_diag_result(parsed.diagnostics, YUKIIHOOK_C_INVALID_ARGUMENT, YUKIIHOOK_C_STAGE_VALIDATE);
      return YUKIIHOOK_C_INVALID_ARGUMENT;
    }
#if !YUKIIHOOK_ARCH_SUPPORTED
    (void)has_closure;
    (void)user_data;
    (void)skip_provider_lease;
    (void)pre_publish_chain_pin_out;
    (void)is_listener_hub_node;
    set_diag_result(parsed.diagnostics, YUKIIHOOK_C_UNSUPPORTED_ARCHITECTURE,
                    YUKIIHOOK_C_STAGE_VALIDATE);
    return YUKIIHOOK_C_UNSUPPORTED_ARCHITECTURE;
#else
    handler = reinterpret_cast<void*>(strip_pac_insn_ptr(reinterpret_cast<uintptr_t>(handler)));
    const uintptr_t raw_target_addr =
        strip_pac_insn_ptr(reinterpret_cast<uintptr_t>(target)) & code_pointer_mask();
    if (raw_target_addr != 0U && is_yukiihook_internal_code_range(raw_target_addr, 1U)) {
      set_diag_result(parsed.diagnostics, YUKIIHOOK_C_INVALID_ARGUMENT, YUKIIHOOK_C_STAGE_VALIDATE);
      return YUKIIHOOK_C_INVALID_ARGUMENT;
    }
    if (parsed.follow_thunk) {
      target = resolve_target_thunk(target, parsed.penetrate_foreign_stub);
    } else {
      target = reinterpret_cast<void*>(strip_pac_insn_ptr(reinterpret_cast<uintptr_t>(target)));
    }
    if (parsed.diagnostics != nullptr) parsed.diagnostics->resolved_target = target;
    const uintptr_t resolved_target_addr =
        reinterpret_cast<uintptr_t>(target) & code_pointer_mask();
    if (resolved_target_addr != 0U && is_yukiihook_internal_code_range(resolved_target_addr, 1U)) {
      set_diag_result(parsed.diagnostics, YUKIIHOOK_C_INVALID_ARGUMENT, YUKIIHOOK_C_STAGE_VALIDATE);
      return YUKIIHOOK_C_INVALID_ARGUMENT;
    }
    if (canonical_target_out != nullptr) *canonical_target_out = target;

    reclaim_dead_and_empty_thread_segments();
    arena::LockGuard<arena::InternalMutex> lock(mutex_);
    drain_retired_locked(false);

    const bool single_thread = single_threaded_process();
    const uintptr_t requested = reinterpret_cast<uintptr_t>(target) & code_pointer_mask();
#if defined(__arm__)
    const bool thumb_callable = (reinterpret_cast<uintptr_t>(target) & 1U) != 0;
    const bool trap_allowed =
        parsed.allow_trap || parsed.force_trap || trap_dispatch::get_global_fallback();
    const size_t min_probe_span = (thumb_callable && trap_allowed) ? 2U : 4U;
#elif YUKIIHOOK_ARCH_X64 || YUKIIHOOK_ARCH_X86
    const bool thumb_callable = false;
    const bool trap_allowed =
        parsed.allow_trap || parsed.force_trap || trap_dispatch::get_global_fallback();
    const bool short_allowed = parsed.allow_elf_gaps || parsed.allow_dead_init_caves;
    const size_t min_probe_span = (trap_allowed || short_allowed) ? 2U : 5U;
#else
    const bool thumb_callable = false;
    const size_t min_probe_span = 4U;
#endif

    HookChain* exact_chain = nullptr;
    size_t max_patch_size = parsed.max_patch_size;
    for (HookChain* c = chains_; c != nullptr; c = c->next) {
      if (c->target == target) {
        exact_chain = c;
        continue;
      }
      const uintptr_t existing =
          (c->hook.target != nullptr ? reinterpret_cast<uintptr_t>(c->hook.target)
                                     : reinterpret_cast<uintptr_t>(c->target)) &
          code_pointer_mask();
#if defined(__arm__)
      const size_t existing_span =
          c->hook.saved_size > c->hook.patched_size ? c->hook.saved_size : c->hook.patched_size;
#elif YUKIIHOOK_ARCH_X64 || YUKIIHOOK_ARCH_X86
      const size_t existing_span =
          c->hook.copied_size > c->hook.patched_size ? c->hook.copied_size : c->hook.patched_size;
#else
      const size_t existing_span = c->hook.patched_size;
#endif
      if (hook_ranges_overlap(requested, min_probe_span, existing, existing_span)) {
        set_diag_result(parsed.diagnostics, YUKIIHOOK_C_OVERLAPPING_TARGET,
                        YUKIIHOOK_C_STAGE_RESERVE_TARGET);
        return YUKIIHOOK_C_OVERLAPPING_TARGET;
      }
      if (existing > requested && existing - requested < max_patch_size)
        max_patch_size = existing - requested;
    }

    (void)single_thread;
    const bool need_node_proxy = has_closure || parsed.no_reentrant;
    auto setup_node_proxy = [&](HookNode* node, bool variant_pcs, PoolCommitMode cmode,
                                bool* indet_out) noexcept -> int32_t {
      *indet_out = false;
      if (!need_node_proxy) {
        node->dispatch_target = handler;
        return YUKIIHOOK_C_SUCCESS;
      }
      auto* prec = arena::alloc_obj<ProxyRecord>();
      if (prec == nullptr) return YUKIIHOOK_C_OUT_OF_MEMORY;
      prec->full_pcs = variant_pcs ? 1U : 0U;
      prec->target.store(handler, std::memory_order_relaxed);
      prec->bypass_target.store(node->next_stub, std::memory_order_relaxed);
      prec->user_data = user_data;
      prec->target_address = requested;
      prec->has_closure = has_closure;
      prec->no_reentrant = parsed.no_reentrant;
      prec->need_exit = parsed.no_reentrant || has_closure;
      if (!alloc_proxy_stub(prec, &node->node_proxy_stub, &node->node_proxy_stub_pooled, true,
                            indet_out, false, &node->node_proxy_stub_gen, cmode)) {
        proxy_release(prec);
        return *indet_out ? YUKIIHOOK_C_INDETERMINATE : YUKIIHOOK_C_NO_TRAMPOLINE_MAPPING;
      }
      node->node_proxy = prec;
      node->dispatch_target = node->node_proxy_stub;
      return YUKIIHOOK_C_SUCCESS;
    };

    void* const prev_caller_tramp =
        parsed.pre_publish_trampoline_slot != nullptr
            ? __atomic_load_n(parsed.pre_publish_trampoline_slot, __ATOMIC_RELAXED)
            : nullptr;
    void* const prev_caller_entry =
        parsed.pre_publish_entry_slot != nullptr
            ? __atomic_load_n(parsed.pre_publish_entry_slot, __ATOMIC_RELAXED)
            : nullptr;

    if (exact_chain != nullptr) {
      const bool committing_in_tx = exact_chain->hook.phase == detail::HookPhase::Prepared &&
                                    exact_chain->hook.tx_committing.load(std::memory_order_acquire);
      const bool staged_in_tx =
          exact_chain->hook.phase == detail::HookPhase::Prepared &&
          (exact_chain->hook.queued_in_tx.load(std::memory_order_acquire) || committing_in_tx);
      const bool staged_in_current_tx =
          staged_in_tx && !committing_in_tx && hook_queued_in_active_current_tx(&exact_chain->hook);
      if (staged_in_tx && !staged_in_current_tx) {
        set_diag_result(parsed.diagnostics, YUKIIHOOK_C_CONCURRENT_UNSAFE,
                        YUKIIHOOK_C_STAGE_RESERVE_TARGET);
        return YUKIIHOOK_C_CONCURRENT_UNSAFE;
      }
      if (exact_chain->hook.phase != detail::HookPhase::Installed && !staged_in_tx) {
        set_diag_result(parsed.diagnostics, YUKIIHOOK_C_INDETERMINATE,
                        YUKIIHOOK_C_STAGE_RESERVE_TARGET);
        return YUKIIHOOK_C_INDETERMINATE;
      }
      if (parsed.safe_reclaim_proxy && exact_chain->proxy == nullptr) {
        set_diag_result(parsed.diagnostics, YUKIIHOOK_C_INVALID_ARGUMENT,
                        YUKIIHOOK_C_STAGE_VALIDATE);
        return YUKIIHOOK_C_INVALID_ARGUMENT;
      }
      auto* node = arena::alloc_obj<HookNode>();
      if (node == nullptr) {
        set_diag_result(parsed.diagnostics, YUKIIHOOK_C_OUT_OF_MEMORY,
                        YUKIIHOOK_C_STAGE_ALLOC_TRAMPOLINE);
        return YUKIIHOOK_C_OUT_OF_MEMORY;
      }
      node->node_id = ++next_node_id_;
      node->handler = handler;
      node->is_listener_hub_node = is_listener_hub_node;
      if (parsed.chain_append) {
        __atomic_store_n(&node->next_target, exact_chain->trampoline, __ATOMIC_RELAXED);
      } else {
        void* prev_head = __atomic_load_n(&exact_chain->head_target, __ATOMIC_RELAXED);
        __atomic_store_n(&node->next_target, prev_head, __ATOMIC_RELAXED);
      }
      const PoolCommitMode append_cmode =
          staged_in_current_tx ? PoolCommitMode::kDeferToTx : PoolCommitMode::kImmediate;
      bool relay_indeterminate = false;
      if (!chain_detail::alloc_relay_stub(reinterpret_cast<uintptr_t>(&node->next_target),
                                          thumb_callable, &node->next_stub, &node->next_stub_pooled,
                                          true, &relay_indeterminate, &node->next_stub_gen,
                                          append_cmode)) {
        arena::free_obj(node);
        const int32_t rc =
            relay_indeterminate ? YUKIIHOOK_C_INDETERMINATE : YUKIIHOOK_C_NO_TRAMPOLINE_MAPPING;
        set_diag_result(parsed.diagnostics, rc, YUKIIHOOK_C_STAGE_ALLOC_TRAMPOLINE);
        return rc;
      }
      bool proxy_indeterminate = false;
      const int32_t prc =
          setup_node_proxy(node, exact_chain->is_variant_pcs, append_cmode, &proxy_indeterminate);
      if (prc != YUKIIHOOK_C_SUCCESS) {
        chain_detail::retire_relay_stub(node->next_stub, node->next_stub_pooled, false,
                                        node->next_stub_gen);
        arena::free_obj(node);
        set_diag_result(parsed.diagnostics, prc, YUKIIHOOK_C_STAGE_ALLOC_TRAMPOLINE);
        return prc;
      }
      if (node->node_proxy != nullptr) {
        node->node_proxy->instance_token = exact_chain->hook.provider_instance_token;
        if (exact_chain->active_pin != nullptr) {
          chain_pin_acquire(exact_chain->active_pin);
          node->node_proxy->chain_pin = exact_chain->active_pin;
        }
      }
      HookNode* appended_tail = nullptr;
      if (parsed.chain_append && exact_chain->head != nullptr) {
        appended_tail = exact_chain->head;
        while (appended_tail->next != nullptr) appended_tail = appended_tail->next;
      }
      const bool in_tx = current_thread_in_transaction();
      if (in_tx) {
        if (!bind_tx_chain_rollback(nullptr, target, handler, node->node_id,
                                    parsed.pre_publish_trampoline_slot, prev_caller_tramp,
                                    parsed.pre_publish_entry_slot, prev_caller_entry)) {
          if (node->node_proxy_stub != nullptr) {
            release_dispatch_stub_after_quiescence(
                node->node_proxy_stub, node->node_proxy_stub_pooled, node->node_proxy_stub_gen);
          }
          proxy_release(node->node_proxy);
          chain_detail::retire_relay_stub(node->next_stub, node->next_stub_pooled, false,
                                          node->next_stub_gen);
          arena::free_obj(node);
          set_diag_result(parsed.diagnostics, YUKIIHOOK_C_OUT_OF_MEMORY,
                          YUKIIHOOK_C_STAGE_ALLOC_TRAMPOLINE);
          return YUKIIHOOK_C_OUT_OF_MEMORY;
        }
        node->pending_tx_commit = !staged_in_current_tx;
      }
      publish_pointer_slot(parsed.pre_publish_trampoline_slot,
                           reinterpret_cast<uintptr_t>(node->next_stub));
      publish_pointer_slot(parsed.pre_publish_entry_slot,
                           reinterpret_cast<uintptr_t>(node->next_stub));
      if (pre_publish_chain_pin_out != nullptr && exact_chain->active_pin != nullptr) {
        chain_pin_acquire(exact_chain->active_pin);
        __atomic_store_n(pre_publish_chain_pin_out, exact_chain->active_pin, __ATOMIC_RELEASE);
      }
      if (original_out != nullptr)
        __atomic_store_n(original_out, node->next_stub, __ATOMIC_RELEASE);
      if (node_id_out != nullptr) *node_id_out = node->node_id;
      if (appended_tail != nullptr) {
        node->next = nullptr;
        appended_tail->next = node;
      } else {
        node->next = exact_chain->head;
        exact_chain->head = node;
      }
      sync_chain_live_targets_locked(exact_chain);
      if (parsed.diagnostics != nullptr) {
        parsed.diagnostics->error = YUKIIHOOK_C_SUCCESS;
        parsed.diagnostics->stage = YUKIIHOOK_C_STAGE_NONE;
        parsed.diagnostics->patched_size = exact_chain->hook.patched_size;
      }
      return YUKIIHOOK_C_SUCCESS;
    }

    auto* chain = arena::alloc_obj<HookChain>();
    auto* node = arena::alloc_obj<HookNode>();
    auto* active_pin = arena::alloc_obj<ChainActivePin>();
    if (chain == nullptr || node == nullptr || active_pin == nullptr) {
      arena::free_obj(chain);
      arena::free_obj(node);
      chain_pin_release(active_pin);
      set_diag_result(parsed.diagnostics, YUKIIHOOK_C_OUT_OF_MEMORY,
                      YUKIIHOOK_C_STAGE_ALLOC_TRAMPOLINE);
      return YUKIIHOOK_C_OUT_OF_MEMORY;
    }
    chain->active_pin = active_pin;
    TargetBounds target_bounds{};
    query_target_bounds(requested, &target_bounds);
    chain->is_variant_pcs = target_bounds.is_variant_pcs;
    node->node_id = ++next_node_id_;
    node->is_listener_hub_node = is_listener_hub_node;
    chain->target = target;
    chain->hook.embedded_in_chain = true;
    chain->hook.skip_provider_lease = skip_provider_lease;
    __atomic_store_n(&chain->head_target, nullptr, __ATOMIC_RELAXED);
    const PoolCommitMode new_cmode =
        current_thread_in_transaction() ? PoolCommitMode::kDeferToTx : PoolCommitMode::kImmediate;
    bool relay_indeterminate = false;
    if (!chain_detail::alloc_relay_stub(reinterpret_cast<uintptr_t>(&chain->head_target),
                                        thumb_callable, &chain->entry_stub,
                                        &chain->entry_stub_pooled, true, &relay_indeterminate,
                                        &chain->entry_stub_gen, new_cmode)) {
      chain_pin_release(chain->active_pin);
      arena::free_obj(chain);
      arena::free_obj(node);
      const int32_t rc =
          relay_indeterminate ? YUKIIHOOK_C_INDETERMINATE : YUKIIHOOK_C_NO_TRAMPOLINE_MAPPING;
      set_diag_result(parsed.diagnostics, rc, YUKIIHOOK_C_STAGE_ALLOC_TRAMPOLINE);
      return rc;
    }
    if (!chain_detail::alloc_relay_stub(
            reinterpret_cast<uintptr_t>(&node->next_target), thumb_callable, &node->next_stub,
            &node->next_stub_pooled, true, &relay_indeterminate, &node->next_stub_gen, new_cmode)) {
      chain_detail::retire_relay_stub(chain->entry_stub, chain->entry_stub_pooled, false,
                                      chain->entry_stub_gen);
      chain_pin_release(chain->active_pin);
      arena::free_obj(chain);
      arena::free_obj(node);
      const int32_t rc =
          relay_indeterminate ? YUKIIHOOK_C_INDETERMINATE : YUKIIHOOK_C_NO_TRAMPOLINE_MAPPING;
      set_diag_result(parsed.diagnostics, rc, YUKIIHOOK_C_STAGE_ALLOC_TRAMPOLINE);
      return rc;
    }
    bool proxy_indeterminate = false;
    const int32_t prc =
        setup_node_proxy(node, chain->is_variant_pcs, new_cmode, &proxy_indeterminate);
    if (prc != YUKIIHOOK_C_SUCCESS) {
      chain_detail::retire_relay_stub(node->next_stub, node->next_stub_pooled, false,
                                      node->next_stub_gen);
      chain_detail::retire_relay_stub(chain->entry_stub, chain->entry_stub_pooled, false,
                                      chain->entry_stub_gen);
      chain_pin_release(chain->active_pin);
      arena::free_obj(chain);
      arena::free_obj(node);
      set_diag_result(parsed.diagnostics, prc, YUKIIHOOK_C_STAGE_ALLOC_TRAMPOLINE);
      return prc;
    }

    yukiihook_c_install_options local_opts{};
    local_opts.struct_size = sizeof(local_opts);
    local_opts.flags =
        (parsed.prefer_relative ? static_cast<uint32_t>(YUKIIHOOK_C_INSTALL_PREFER_RELATIVE) : 0U) |
        (parsed.safe_reclaim_proxy ? static_cast<uint32_t>(YUKIIHOOK_C_INSTALL_SAFE_RECLAIM_PROXY)
                                   : 0U) |
        (parsed.allow_elf_gaps ? static_cast<uint32_t>(YUKIIHOOK_C_INSTALL_ALLOW_ELF_GAPS) : 0U) |
        (parsed.allow_trap ? static_cast<uint32_t>(YUKIIHOOK_C_INSTALL_ALLOW_TRAP) : 0U) |
        (parsed.force_trap ? static_cast<uint32_t>(YUKIIHOOK_C_INSTALL_FORCE_TRAP) : 0U) |
        (parsed.allow_dead_init_caves
             ? static_cast<uint32_t>(YUKIIHOOK_C_INSTALL_ALLOW_DEAD_INIT_CAVES)
             : 0U) |
        (parsed.allow_tango_multithread
             ? static_cast<uint32_t>(YUKIIHOOK_C_INSTALL_ALLOW_TANGO_MULTITHREAD)
             : 0U);
    local_opts.max_patch_size = max_patch_size;
    local_opts.backend_override = &parsed.backend;
    local_opts.pre_publish_trampoline_slot = &node->next_target;
    local_opts.pre_publish_entry_slot = &chain->head_target;
    local_opts.diagnostics = parsed.diagnostics;

    // Pre-publish active_pin before patching .text so concurrent callers entering the hook
    // immediately after the patch observe a consistent pin on both enter and exit.
    chain_pin_acquire(chain->active_pin);
    chain->hook.extra_active_pin = chain->active_pin;
    if (node->node_proxy != nullptr) {
      chain_pin_acquire(chain->active_pin);
      node->node_proxy->chain_pin = chain->active_pin;
    }
    if (pre_publish_chain_pin_out != nullptr) {
      chain_pin_acquire(chain->active_pin);
      __atomic_store_n(pre_publish_chain_pin_out, chain->active_pin, __ATOMIC_RELEASE);
    }

    void* orig = nullptr;
    const uintptr_t caller_pc =
        strip_pac_insn_ptr(reinterpret_cast<uintptr_t>(__builtin_return_address(0)));
#if YUKIIHOOK_ARCH_X64 || YUKIIHOOK_ARCH_X86
    // The private chain is not linked yet. Native source/carrier preparation
    // may enter the loader, whose constructors can wait for another manager
    // operation. Target reservation arbitrates competing installs while unlocked.
    const pid_t install_pid = raw_sys::sys_getpid();
    ++pending_installs_;
    mutex_.unlock();
#endif
    int32_t rc = install_direct_impl(target, chain->entry_stub, false, nullptr, nullptr,
                                     &local_opts, &chain->hook, &orig, caller_pc, true);
#if YUKIIHOOK_ARCH_X64 || YUKIIHOOK_ARCH_X86
    mutex_.lock();
    if (raw_sys::sys_getpid() == install_pid) {
      --pending_installs_;
    } else {
      // A backend callback can fork despite rejected prepare_fork admission.
      // Child sanitization already cleared pending work; do not publish its
      // handler or decrement the new process's accounting. The failure path
      // below retains any native owner whose patch/storage may be observable.
      rc = YUKIIHOOK_C_FORK_CHILD_UNAVAILABLE;
      set_diag_result(parsed.diagnostics, rc, YUKIIHOOK_C_STAGE_PATCH_BYTES);
    }
#endif
    if (rc != YUKIIHOOK_C_SUCCESS) {
      if (pre_publish_chain_pin_out != nullptr) {
        auto* pub_pin = static_cast<ChainActivePin*>(
            __atomic_load_n(pre_publish_chain_pin_out, __ATOMIC_RELAXED));
        __atomic_store_n(pre_publish_chain_pin_out, nullptr, __ATOMIC_RELEASE);
        chain_pin_release(pub_pin);
      }
      if (node->node_proxy_stub != nullptr) {
        release_dispatch_stub_after_quiescence(node->node_proxy_stub, node->node_proxy_stub_pooled,
                                               node->node_proxy_stub_gen);
      }
      proxy_release(node->node_proxy);
      chain_detail::retire_relay_stub(node->next_stub, node->next_stub_pooled, false,
                                      node->next_stub_gen);
      arena::free_obj(node);
      const bool indeterminate_active =
          chain->hook.phase == detail::HookPhase::Indeterminate && chain->hook.active;
      bool retains_native_owner = false;
#if defined(__x86_64__) || defined(__i386__)
      retains_native_owner = chain->hook.intel_state != nullptr;
#endif
      if (indeterminate_active || retains_native_owner) {
        chain->provider_instance_token = chain->hook.provider_instance_token;
        chain->trampoline = chain->hook.original;
        __atomic_store_n(&chain->head_target, chain->trampoline, __ATOMIC_RELEASE);
        if (chain->hook.proxy_record != nullptr) {
          chain->proxy = static_cast<ProxyRecord*>(chain->hook.proxy_record);
          proxy_acquire(chain->proxy);
          chain->proxy->target.store(chain->trampoline, std::memory_order_seq_cst);
          chain->proxy->bypassed.store(true, std::memory_order_seq_cst);
        }
        if (retains_native_owner && chain->hook.restored && !chain->hook.active) {
          // Restored source bytes do not release the native CFI owner, its
          // embedded hook address, or published relay storage. Keep those
          // objects while allowing a new chain to reserve this source again.
#if YUKIIHOOK_ARCH_X64 || YUKIIHOOK_ARCH_X86
          const bool same_process = raw_sys::sys_getpid() == install_pid;
#else
          const bool same_process = true;
#endif
          if (same_process && chain->hook.phase != detail::HookPhase::Released) {
            abandon_direct(&chain->hook);
          }
          park_bypassed_chain_locked(chain);
        } else {
          chain->next = chains_;
          chains_ = chain;
        }
        return indeterminate_active ? YUKIIHOOK_C_INDETERMINATE : rc;
      }
      if (chain->hook.extra_active_pin != nullptr) {
        chain_pin_release(static_cast<ChainActivePin*>(chain->hook.extra_active_pin));
        chain->hook.extra_active_pin = nullptr;
      }
      chain_detail::retire_relay_stub(chain->entry_stub, chain->entry_stub_pooled, false,
                                      chain->entry_stub_gen);
      chain_pin_release(chain->active_pin);
      arena::free_obj(chain);
      return rc;
    }

    chain->provider_instance_token = chain->hook.provider_instance_token;
    if (chain->hook.proxy_record != nullptr) {
      chain->proxy = static_cast<ProxyRecord*>(chain->hook.proxy_record);
      proxy_acquire(chain->proxy);
      if (chain->unignorable_listeners != 0U) {
        chain->proxy->unignorable_downstream.store(chain->unignorable_listeners,
                                                   std::memory_order_release);
      }
    }
    if (node->node_proxy != nullptr) {
      node->node_proxy->instance_token = chain->hook.provider_instance_token;
    }
    node->handler = handler;
    node->live_next_node = nullptr;
    __atomic_store_n(&node->next_target, orig, __ATOMIC_RELEASE);
    chain->trampoline = orig;
    chain->head = node;
    recompute_chain_subsequent(chain->head, chain->proxy != nullptr);
    if (chain->hook.queued_in_tx) {
      if (!bind_tx_chain_rollback(&chain->hook, target, handler, node->node_id,
                                  parsed.pre_publish_trampoline_slot, prev_caller_tramp,
                                  parsed.pre_publish_entry_slot, prev_caller_entry)) {
        (void)cancel_queued_tx_install(&chain->hook);
        detach_unmapped_direct(&chain->hook);
        ProxyRecord* cproxy = chain->proxy;
        chain->proxy = nullptr;
        destroy_objects(chain, node, false);
        if (cproxy != nullptr) proxy_release(cproxy);
        set_diag_result(parsed.diagnostics, YUKIIHOOK_C_OUT_OF_MEMORY,
                        YUKIIHOOK_C_STAGE_ALLOC_TRAMPOLINE);
        return YUKIIHOOK_C_OUT_OF_MEMORY;
      }
    }
    chain->next = chains_;
    chains_ = chain;
    publish_pointer_slot(parsed.pre_publish_trampoline_slot,
                         reinterpret_cast<uintptr_t>(node->next_stub));
    publish_pointer_slot(parsed.pre_publish_entry_slot,
                         reinterpret_cast<uintptr_t>(node->next_stub));
    if (original_out != nullptr) __atomic_store_n(original_out, node->next_stub, __ATOMIC_RELEASE);
    if (node_id_out != nullptr) *node_id_out = node->node_id;
    __atomic_store_n(&chain->head_target, node->dispatch_target, __ATOMIC_RELEASE);
    return YUKIIHOOK_C_SUCCESS;
#endif
  }

#if YUKIIHOOK_ARCH_SUPPORTED
  [[nodiscard]] ChainActivePin* acquire_chain_pin(void* target) noexcept {
    if (target == nullptr) return nullptr;
    target = reinterpret_cast<void*>(strip_pac_insn_ptr(reinterpret_cast<uintptr_t>(target)));
    arena::LockGuard<arena::InternalMutex> lock(mutex_);
    HookChain* chain = find_chain_locked(target);
    if (chain == nullptr || chain->active_pin == nullptr) return nullptr;
    chain_pin_acquire(chain->active_pin);
    return chain->active_pin;
  }
#endif

#if YUKIIHOOK_ARCH_SUPPORTED
  void acquire_node_active_refs(void* target, uint64_t node_id, ProxyRecord** proxy_out,
                                ChainActivePin** pin_out) noexcept {
    if (proxy_out != nullptr) *proxy_out = nullptr;
    if (pin_out != nullptr) *pin_out = nullptr;
    if (target == nullptr) return;
    target = reinterpret_cast<void*>(strip_pac_insn_ptr(reinterpret_cast<uintptr_t>(target)));
    arena::LockGuard<arena::InternalMutex> lock(mutex_);
    HookChain* chain = find_chain_locked(target);
    if (chain == nullptr) return;
    ProxyRecord* chosen_proxy = nullptr;
    if (node_id != 0U) {
      for (HookNode* cur = chain->head; cur != nullptr; cur = cur->next) {
        if (cur->node_id == node_id) {
          chosen_proxy = cur->node_proxy;
          break;
        }
      }
    }
    if (chosen_proxy == nullptr) chosen_proxy = chain->proxy;
    if (proxy_out != nullptr && chosen_proxy != nullptr) {
      proxy_acquire(chosen_proxy);
      *proxy_out = chosen_proxy;
    }
    if (pin_out != nullptr && chain->active_pin != nullptr) {
      chain_pin_acquire(chain->active_pin);
      *pin_out = chain->active_pin;
    }
  }
#endif

  [[nodiscard]] bool is_sole_handler(void* target, void* handler) noexcept {
    if (!mutex_.try_lock()) return false;
    target = reinterpret_cast<void*>(strip_pac_insn_ptr(reinterpret_cast<uintptr_t>(target)));
    if (handler != nullptr) {
      handler = reinterpret_cast<void*>(strip_pac_insn_ptr(reinterpret_cast<uintptr_t>(handler)));
    }
    bool sole = false;
    for (const HookChain* c = chains_; c != nullptr; c = c->next) {
      if (c->target == target) {
        sole = c->head != nullptr && c->head->next == nullptr && c->head->handler == handler;
        break;
      }
    }
    mutex_.unlock();
    return sole;
  }

  [[nodiscard]] HookChain* find_chain_locked(void* target,
                                             HookChain** out_prev = nullptr) noexcept {
    auto scan = [&](void* wanted) noexcept -> HookChain* {
      HookChain* prev = nullptr;
      for (HookChain* c = chains_; c != nullptr; prev = c, c = c->next) {
        if (c->target == wanted) {
          if (out_prev != nullptr) *out_prev = prev;
          return c;
        }
      }
      return nullptr;
    };
    if (out_prev != nullptr) *out_prev = nullptr;
    if (HookChain* exact = scan(target)) return exact;
    void* std_canonical = resolve_target_thunk(target, false);
    if (std_canonical != target) {
      if (HookChain* resolved = scan(std_canonical)) return resolved;
    }
    void* pen_canonical = resolve_target_thunk(target, true);
    if (pen_canonical != target && pen_canonical != std_canonical) {
      if (HookChain* penetrated = scan(pen_canonical)) return penetrated;
    }
    return nullptr;
  }

  [[nodiscard]] bool can_unhook_now(const void* raw_target, const void* raw_handler,
                                    uint64_t match_node_id) noexcept {
    if (raw_target == nullptr) return true;
    if (match_node_id == 0U && raw_handler == nullptr) return false;
    void* target =
        reinterpret_cast<void*>(strip_pac_insn_ptr(reinterpret_cast<uintptr_t>(raw_target)));
    void* handler =
        raw_handler != nullptr
            ? reinterpret_cast<void*>(strip_pac_insn_ptr(reinterpret_cast<uintptr_t>(raw_handler)))
            : nullptr;
    arena::LockGuard<arena::InternalMutex> lock(mutex_);
    HookChain* chain = find_chain_locked(target);
    if (chain == nullptr || chain->head == nullptr) return true;
    HookNode* node = chain->head;
    if (match_node_id != 0U) {
      while (node != nullptr && node->node_id != match_node_id) node = node->next;
      if (node == nullptr) return true;
    } else if (handler != nullptr) {
      while (node != nullptr && node->handler != handler) node = node->next;
      if (node == nullptr) return true;
    } else {
      while (node != nullptr && node->is_listener_hub_node) node = node->next;
      if (node == nullptr) return true;
    }
    if (chain->hook.tx_committing.load(std::memory_order_acquire)) return false;
    if (chain->head->next != nullptr) return true;
    return can_unhook_direct_now(&chain->hook);
  }

  void commit_tx_node(void* target, uint64_t node_id) noexcept {
    if (target == nullptr || node_id == 0U) return;
    target = reinterpret_cast<void*>(strip_pac_insn_ptr(reinterpret_cast<uintptr_t>(target)));
    arena::LockGuard<arena::InternalMutex> lock(mutex_);
    HookChain* chain = find_chain_locked(target);
    if (chain == nullptr) return;
    for (HookNode* cur = chain->head; cur != nullptr; cur = cur->next) {
      if (cur->node_id == node_id) {
        cur->pending_tx_commit = false;
        sync_chain_live_targets_locked(chain);
        return;
      }
    }
  }

  [[nodiscard]] int32_t unhook(void* target, void* handler, uint64_t match_node_id,
                               uint32_t unhook_mode) noexcept {
    if (target == nullptr) return YUKIIHOOK_C_NULL_POINTER;
    target = reinterpret_cast<void*>(strip_pac_insn_ptr(reinterpret_cast<uintptr_t>(target)));
    if (handler != nullptr) {
      handler = reinterpret_cast<void*>(strip_pac_insn_ptr(reinterpret_cast<uintptr_t>(handler)));
    }
    const bool wait_callbacks = (unhook_mode & YUKIIHOOK_C_UNHOOK_WAIT_CALLBACKS) != 0U;
    const uint32_t base_mode = unhook_mode & ~uint32_t{YUKIIHOOK_C_UNHOOK_WAIT_CALLBACKS};
    if (base_mode != YUKIIHOOK_C_UNHOOK_RESTORE_BYTES &&
        base_mode != YUKIIHOOK_C_UNHOOK_DISCARD_COW_PAGES &&
        base_mode != YUKIIHOOK_C_UNHOOK_BYPASS_ON_FOREIGN_OVERWRITE)
      return YUKIIHOOK_C_INVALID_ARGUMENT;

#if YUKIIHOOK_ARCH_SUPPORTED
    if (wait_callbacks && !can_wait_for_callbacks_on_current_thread())
      return YUKIIHOOK_C_CONCURRENT_UNSAFE;
    prune_current_thread_unwound_frames();
    ProxyRecord* wait_node_proxy = nullptr;
    ProxyRecord* wait_chain_proxy = nullptr;
    ChainActivePin* wait_pin = nullptr;
    void* wait_plain_entry_stub = nullptr;
    void* wait_plain_next_stub = nullptr;
#endif
    reclaim_dead_and_empty_thread_segments();
    int32_t result_rc = YUKIIHOOK_C_SUCCESS;
    {
      arena::LockGuard<arena::InternalMutex> lock(mutex_);
      drain_retired_locked(false);
      const bool sync_reclaim = single_threaded_and_outside_dispatch();

      HookChain* prev_chain = nullptr;
      HookChain* chain = find_chain_locked(target, &prev_chain);
      if (chain == nullptr || chain->head == nullptr) return YUKIIHOOK_C_NOT_FOUND;
      if (chain->hook.tx_committing.load(std::memory_order_acquire)) {
        return YUKIIHOOK_C_CONCURRENT_UNSAFE;
      }

      HookNode* prev_node = nullptr;
      HookNode* node = chain->head;
      if (match_node_id != 0U) {
        while (node != nullptr && node->node_id != match_node_id) {
          prev_node = node;
          node = node->next;
        }
        if (node == nullptr) return YUKIIHOOK_C_NOT_FOUND;
      } else if (handler != nullptr) {
        while (node != nullptr && node->handler != handler) {
          prev_node = node;
          node = node->next;
        }
        if (node == nullptr) return YUKIIHOOK_C_NOT_FOUND;
      } else {
        while (node != nullptr && node->is_listener_hub_node) {
          prev_node = node;
          node = node->next;
        }
        if (node == nullptr) return YUKIIHOOK_C_NOT_FOUND;
      }

      if (chain->head->next != nullptr) {
        HookNode* next_live = node->next;
        while (next_live != nullptr && next_live->pending_tx_commit) next_live = next_live->next;
        void* next_fn = next_live != nullptr ? next_live->dispatch_target : chain->trampoline;
        if (prev_node == nullptr) {
          chain->head = node->next;
        } else {
          prev_node->next = node->next;
        }
        sync_chain_live_targets_locked(chain);
        redirect_retired_next_target_locked(node, next_fn, next_live);
#if YUKIIHOOK_ARCH_SUPPORTED
        cancel_queued_tx_chain_node(node->node_id);
        if (node->node_proxy != nullptr) {
          node->node_proxy->target.store(next_fn, std::memory_order_seq_cst);
          node->node_proxy->bypassed.store(true, std::memory_order_seq_cst);
          if (wait_callbacks) {
            wait_node_proxy = node->node_proxy;
            proxy_acquire(wait_node_proxy);
          }
        } else if (wait_callbacks) {
          // Plain chain nodes rely on the chain-level proxy / active_pin for SAFE_RECLAIM_PROXY.
          if (chain->proxy != nullptr) {
            wait_chain_proxy = chain->proxy;
            proxy_acquire(wait_chain_proxy);
          } else {
            wait_plain_entry_stub = chain->entry_stub;
            wait_plain_next_stub = node->next_stub;
          }
          if (chain->active_pin != nullptr) {
            wait_pin = chain->active_pin;
            chain_pin_acquire(wait_pin);
          }
        }
        retire_object_locked(nullptr, node, !sync_reclaim, chain->proxy, false, chain->active_pin);
#else
        retire_object_locked(nullptr, node, !sync_reclaim);
#endif
        result_rc = YUKIIHOOK_C_SUCCESS;
      } else {
        void* saved_head = __atomic_load_n(&chain->head_target, __ATOMIC_RELAXED);
        __atomic_store_n(&chain->head_target, chain->trampoline, __ATOMIC_RELEASE);
#if YUKIIHOOK_ARCH_SUPPORTED
        const bool force_defer_reclaim = (node->node_proxy == nullptr && chain->proxy == nullptr) ||
                                         has_retired_plain_node_referencing_locked(node);
#else
        const bool force_defer_reclaim = false;
#endif
        const int32_t rc = uninstall_direct(&chain->hook, base_mode, 0U, force_defer_reclaim);
        if (rc != YUKIIHOOK_C_SUCCESS) {
          if (rc == YUKIIHOOK_C_INDETERMINATE) {
            chain->head = nullptr;
            redirect_retired_next_target_locked(node, chain->trampoline, nullptr);
#if YUKIIHOOK_ARCH_SUPPORTED
            cancel_queued_tx_chain_node(node->node_id);
            recompute_chain_subsequent(nullptr, chain->proxy != nullptr);
            if (node->node_proxy != nullptr) {
              node->node_proxy->target.store(chain->trampoline, std::memory_order_seq_cst);
              node->node_proxy->bypassed.store(true, std::memory_order_seq_cst);
              if (wait_callbacks) {
                wait_node_proxy = node->node_proxy;
                proxy_acquire(wait_node_proxy);
              }
            }
            if (wait_callbacks) {
              if (chain->proxy != nullptr) {
                wait_chain_proxy = chain->proxy;
                proxy_acquire(wait_chain_proxy);
              }
              if (chain->active_pin != nullptr) {
                wait_pin = chain->active_pin;
                chain_pin_acquire(wait_pin);
              }
            }
            retire_object_locked(nullptr, node, !sync_reclaim, chain->proxy, false,
                                 chain->active_pin);
#else
            retire_object_locked(nullptr, node, !sync_reclaim);
#endif
            result_rc = rc;
          } else {
            __atomic_store_n(&chain->head_target, saved_head, __ATOMIC_RELEASE);
            return rc;
          }
        } else {
          if (prev_chain == nullptr)
            chains_ = chain->next;
          else
            prev_chain->next = chain->next;
          redirect_retired_next_target_locked(node, chain->trampoline, nullptr);
#if YUKIIHOOK_ARCH_SUPPORTED
          cancel_queued_tx_chain_node(node->node_id);
          if (node->node_proxy != nullptr) {
            node->node_proxy->target.store(chain->trampoline, std::memory_order_seq_cst);
            node->node_proxy->bypassed.store(true, std::memory_order_seq_cst);
            if (wait_callbacks) {
              wait_node_proxy = node->node_proxy;
              proxy_acquire(wait_node_proxy);
            }
          }
          if (wait_callbacks) {
            if (chain->proxy != nullptr) {
              wait_chain_proxy = chain->proxy;
              proxy_acquire(wait_chain_proxy);
            } else if (node->node_proxy == nullptr) {
              wait_plain_entry_stub = chain->entry_stub;
              wait_plain_next_stub = node->next_stub;
            }
            if (chain->active_pin != nullptr) {
              wait_pin = chain->active_pin;
              chain_pin_acquire(wait_pin);
            }
          }
          if (chain->hook.bypassed_on_foreign_overwrite) {
            park_bypassed_chain_locked(chain);
            retire_object_locked(nullptr, node, !sync_reclaim, chain->proxy, false,
                                 chain->active_pin);
          } else {
            ProxyRecord* chain_proxy = chain->proxy;
            chain->proxy = nullptr;
            retire_object_locked(chain, node, !sync_reclaim, chain_proxy, true, chain->active_pin);
          }
#else
          retire_object_locked(chain, node, !sync_reclaim);
#endif
          result_rc = YUKIIHOOK_C_SUCCESS;
        }
      }
    }

#if YUKIIHOOK_ARCH_SUPPORTED
    if (wait_callbacks) {
      const pid_t start_pid = raw_sys::sys_getpid();
      if (!wait_for_proxy_callbacks(wait_node_proxy) ||
          !wait_for_proxy_callbacks(wait_chain_proxy) || !wait_for_chain_pin_callbacks(wait_pin)) {
        result_rc = (raw_sys::sys_getpid() != start_pid) ? YUKIIHOOK_C_FORK_CHILD_UNAVAILABLE
                                                         : YUKIIHOOK_C_CONCURRENT_UNSAFE;
      }
      if (wait_node_proxy == nullptr && wait_chain_proxy == nullptr &&
          (wait_plain_entry_stub != nullptr || wait_plain_next_stub != nullptr) &&
          !single_threaded_process() && active_backend_allows_userspace_quiesce()) {
        quiesce_detail::GuardRange relay_guards[2]{};
        size_t rg_count = 0U;
        (void)append_stub_guard_range(wait_plain_entry_stub, 64U, relay_guards, &rg_count, 2U);
        (void)append_stub_guard_range(wait_plain_next_stub, 64U, relay_guards, &rg_count, 2U);
        if (rg_count != 0U) {
          QuiesceGuard qguard;
          (void)qguard.acquire_batch(relay_guards, rg_count);
        }
      }
      proxy_release(wait_node_proxy);
      proxy_release(wait_chain_proxy);
      chain_pin_release(wait_pin);
      drain_retired(false);
    }
#else
    (void)wait_callbacks;
#endif
    return result_rc;
  }

#if YUKIIHOOK_ARCH_SUPPORTED
  void set_unignorable_listeners(void* target, uint32_t count) noexcept {
    if (target == nullptr) return;
    target = reinterpret_cast<void*>(strip_pac_insn_ptr(reinterpret_cast<uintptr_t>(target)));
    arena::LockGuard<arena::InternalMutex> lock(mutex_);
    HookChain* chain = find_chain_locked(target);
    if (chain == nullptr) return;
    chain->unignorable_listeners = count;
    if (chain->proxy != nullptr) {
      chain->proxy->unignorable_downstream.store(count, std::memory_order_release);
    }
  }
#endif

  void detach_unmapped(void* target, void* handler, uint64_t match_node_id = 0U,
                       bool restore_if_installed = false) noexcept {
    if (target == nullptr) return;
    target = reinterpret_cast<void*>(strip_pac_insn_ptr(reinterpret_cast<uintptr_t>(target)));
    if (handler != nullptr) {
      handler = reinterpret_cast<void*>(strip_pac_insn_ptr(reinterpret_cast<uintptr_t>(handler)));
    }
    reclaim_dead_and_empty_thread_segments();
    arena::LockGuard<arena::InternalMutex> lock(mutex_);
    detach_unmapped_locked(target, handler, match_node_id, restore_if_installed);
  }

  void detach_unmapped_locked(void* target, void* handler, uint64_t match_node_id = 0U,
                              bool restore_if_installed = false) noexcept {
    drain_retired_locked(false);
    const bool sync_reclaim = single_threaded_and_outside_dispatch();

    HookChain* prev_chain = nullptr;
    HookChain* chain = find_chain_locked(target, &prev_chain);
    if (chain == nullptr) return;
    if (chain->head == nullptr) {
      if (restore_if_installed && chain->hook.phase == detail::HookPhase::Installed) {
        __atomic_store_n(&chain->head_target, chain->trampoline, __ATOMIC_RELEASE);
        const int32_t urc = uninstall_direct(&chain->hook, YUKIIHOOK_C_UNHOOK_RESTORE_BYTES);
        if (urc != YUKIIHOOK_C_SUCCESS) {
          return;
        }
        if (chain->hook.bypassed_on_foreign_overwrite) {
          if (prev_chain == nullptr)
            chains_ = chain->next;
          else
            prev_chain->next = chain->next;
          park_bypassed_chain_locked(chain);
          return;
        }
      } else {
        if (!detach_unmapped_direct(&chain->hook)) {
          __atomic_store_n(&chain->head_target, chain->trampoline, __ATOMIC_RELEASE);
          chain->pending_unmapped_retire = true;
          return;
        }
      }
      if (prev_chain == nullptr)
        chains_ = chain->next;
      else
        prev_chain->next = chain->next;
#if YUKIIHOOK_ARCH_SUPPORTED
      ProxyRecord* chain_proxy = chain->proxy;
      chain->proxy = nullptr;
      retire_object_locked(chain, nullptr, !sync_reclaim, chain_proxy, true, chain->active_pin);
#else
      retire_object_locked(chain, nullptr, !sync_reclaim);
#endif
      return;
    }

    HookNode* prev_node = nullptr;
    HookNode* node = chain->head;
    if (match_node_id != 0U) {
      while (node != nullptr && node->node_id != match_node_id) {
        prev_node = node;
        node = node->next;
      }
      if (node == nullptr) return;
    } else if (handler != nullptr) {
      while (node != nullptr && node->handler != handler) {
        prev_node = node;
        node = node->next;
      }
      if (node == nullptr) return;
    }

    if (chain->head->next != nullptr) {
      HookNode* next_live = node->next;
      while (next_live != nullptr && next_live->pending_tx_commit) next_live = next_live->next;
      void* next_fn = next_live != nullptr ? next_live->dispatch_target : chain->trampoline;
      if (prev_node == nullptr) {
        chain->head = node->next;
      } else {
        prev_node->next = node->next;
      }
      sync_chain_live_targets_locked(chain);
      redirect_retired_next_target_locked(node, next_fn, next_live);
#if YUKIIHOOK_ARCH_SUPPORTED
      cancel_queued_tx_chain_node(node->node_id);
      if (node->node_proxy != nullptr) {
        node->node_proxy->target.store(next_fn, std::memory_order_seq_cst);
        node->node_proxy->bypassed.store(true, std::memory_order_seq_cst);
      }
      retire_object_locked(nullptr, node, !sync_reclaim, chain->proxy, false, chain->active_pin);
#else
      retire_object_locked(nullptr, node, !sync_reclaim);
#endif
      return;
    }

    redirect_retired_next_target_locked(node, chain->trampoline, nullptr);
#if YUKIIHOOK_ARCH_SUPPORTED
    cancel_queued_tx_chain_node(node->node_id);
    if (node->node_proxy != nullptr) {
      node->node_proxy->target.store(chain->trampoline, std::memory_order_seq_cst);
      node->node_proxy->bypassed.store(true, std::memory_order_seq_cst);
    }
    const bool force_defer_reclaim = (node->node_proxy == nullptr && chain->proxy == nullptr) ||
                                     has_retired_plain_node_referencing_locked(node);
#else
    const bool force_defer_reclaim = false;
#endif
    if (restore_if_installed && chain->hook.phase == detail::HookPhase::Installed) {
      __atomic_store_n(&chain->head_target, chain->trampoline, __ATOMIC_RELEASE);
      const int32_t urc =
          uninstall_direct(&chain->hook, YUKIIHOOK_C_UNHOOK_RESTORE_BYTES, 0U, force_defer_reclaim);
      if (urc != YUKIIHOOK_C_SUCCESS || chain->hook.bypassed_on_foreign_overwrite) {
        chain->head = nullptr;
        if (urc == YUKIIHOOK_C_SUCCESS && chain->hook.bypassed_on_foreign_overwrite) {
          if (prev_chain == nullptr)
            chains_ = chain->next;
          else
            prev_chain->next = chain->next;
          park_bypassed_chain_locked(chain);
        }
#if YUKIIHOOK_ARCH_SUPPORTED
        recompute_chain_subsequent(nullptr, chain->proxy != nullptr);
        retire_object_locked(nullptr, node, !sync_reclaim, chain->proxy, false, chain->active_pin);
#else
        retire_object_locked(nullptr, node, !sync_reclaim);
#endif
        return;
      }
    } else {
      if (!detach_unmapped_direct(&chain->hook)) {
        chain->head = nullptr;
        sync_chain_live_targets_locked(chain);
        chain->pending_unmapped_retire = true;
#if YUKIIHOOK_ARCH_SUPPORTED
        retire_object_locked(nullptr, node, !sync_reclaim, chain->proxy, false, chain->active_pin);
#else
        retire_object_locked(nullptr, node, !sync_reclaim);
#endif
        return;
      }
    }
    if (prev_chain == nullptr)
      chains_ = chain->next;
    else
      prev_chain->next = chain->next;
#if YUKIIHOOK_ARCH_SUPPORTED
    ProxyRecord* chain_proxy = chain->proxy;
    chain->proxy = nullptr;
    retire_object_locked(chain, node, !sync_reclaim, chain_proxy, true, chain->active_pin);
#else
    retire_object_locked(chain, node, !sync_reclaim);
#endif
  }

  [[nodiscard]] bool is_target_tx_committing(const void* target) noexcept {
    if (target == nullptr) return false;
    arena::LockGuard<arena::InternalMutex> lock(mutex_);
    for (const HookChain* cur = chains_; cur != nullptr; cur = cur->next) {
      if (cur->target == target && cur->hook.tx_committing.load(std::memory_order_acquire)) {
        return true;
      }
    }
    return false;
  }

  [[nodiscard]] bool is_target_staged_in_foreign_tx(const void* target,
                                                    const void* hub_entry_stub = nullptr) noexcept {
    if (target == nullptr) return false;
    arena::LockGuard<arena::InternalMutex> lock(mutex_);
    for (const HookChain* cur = chains_; cur != nullptr; cur = cur->next) {
      if (cur->target != target) continue;
      if (cur->hook.phase == detail::HookPhase::Prepared) {
        const bool committing = cur->hook.tx_committing.load(std::memory_order_acquire);
        const bool queued = cur->hook.queued_in_tx.load(std::memory_order_acquire);
        if (committing || (queued && !hook_queued_in_active_current_tx(&cur->hook))) {
          return true;
        }
      } else if (cur->hook.tx_committing.load(std::memory_order_acquire)) {
        return true;
      }
      if (hub_entry_stub != nullptr) {
        for (const HookNode* n = cur->head; n != nullptr; n = n->next) {
          if (n->handler == hub_entry_stub && n->pending_tx_commit &&
              !chain_node_queued_in_active_current_tx(n->node_id)) {
            return true;
          }
        }
      }
    }
    return false;
  }

  [[nodiscard]] bool is_target_staged_in_current_tx(const void* target,
                                                    const void* hub_entry_stub = nullptr) noexcept {
    if (target == nullptr) return false;
    arena::LockGuard<arena::InternalMutex> lock(mutex_);
    for (const HookChain* cur = chains_; cur != nullptr; cur = cur->next) {
      if (cur->target != target) continue;
      if (cur->hook.phase == detail::HookPhase::Prepared &&
          !cur->hook.tx_committing.load(std::memory_order_acquire) &&
          hook_queued_in_active_current_tx(&cur->hook)) {
        return true;
      }
      if (hub_entry_stub != nullptr) {
        for (const HookNode* n = cur->head; n != nullptr; n = n->next) {
          if (n->handler == hub_entry_stub && n->pending_tx_commit &&
              chain_node_queued_in_active_current_tx(n->node_id)) {
            return true;
          }
        }
      }
    }
    return false;
  }

  [[nodiscard]] bool detach_if_staged_in_tx(void* target, void* handler) noexcept {
    if (target == nullptr) return false;
    target = reinterpret_cast<void*>(strip_pac_insn_ptr(reinterpret_cast<uintptr_t>(target)));
    if (handler != nullptr) {
      handler = reinterpret_cast<void*>(strip_pac_insn_ptr(reinterpret_cast<uintptr_t>(handler)));
    }
    reclaim_dead_and_empty_thread_segments();
    arena::LockGuard<arena::InternalMutex> lock(mutex_);
    HookChain* chain = chains_;
    while (chain != nullptr && chain->target != target) chain = chain->next;
    if (chain == nullptr) return false;
    if (chain->hook.phase == detail::HookPhase::Prepared &&
        (chain->hook.queued_in_tx.load(std::memory_order_acquire) ||
         chain->hook.tx_committing.load(std::memory_order_acquire))) {
      detach_unmapped_locked(target, handler, 0U, false);
      return true;
    }
    if (handler != nullptr) {
      for (HookNode* n = chain->head; n != nullptr; n = n->next) {
        if (n->handler == handler && n->pending_tx_commit) {
          detach_unmapped_locked(target, handler, n->node_id, true);
          return true;
        }
      }
    }
    return false;
  }

  void abandon_node(void* target, uint64_t match_node_id) noexcept {
    if (target == nullptr || match_node_id == 0U) return;
    target = reinterpret_cast<void*>(strip_pac_insn_ptr(reinterpret_cast<uintptr_t>(target)));
#if YUKIIHOOK_ARCH_SUPPORTED
    prune_current_thread_unwound_frames();
#endif
    reclaim_dead_and_empty_thread_segments();
    arena::LockGuard<arena::InternalMutex> lock(mutex_);
    drain_retired_locked(false);
    const bool sync_reclaim = single_threaded_and_outside_dispatch();
    HookChain* chain = chains_;
    while (chain != nullptr && chain->target != target) chain = chain->next;
    if (chain == nullptr) {
      void* canonical = resolve_target_thunk(target);
      if (canonical != target) {
        chain = chains_;
        while (chain != nullptr && chain->target != canonical) chain = chain->next;
      }
    }
    if (chain == nullptr || chain->head == nullptr) return;
    HookNode* prev_node = nullptr;
    HookNode* node = chain->head;
    while (node != nullptr && node->node_id != match_node_id) {
      prev_node = node;
      node = node->next;
    }
    if (node == nullptr) return;
    HookNode* next_live = node->next;
    while (next_live != nullptr && next_live->pending_tx_commit) next_live = next_live->next;
    void* next_fn = next_live != nullptr ? next_live->dispatch_target : chain->trampoline;
    if (prev_node == nullptr) {
      chain->head = node->next;
    } else {
      prev_node->next = node->next;
    }
    sync_chain_live_targets_locked(chain);
    redirect_retired_next_target_locked(node, next_fn, next_live);
#if YUKIIHOOK_ARCH_SUPPORTED
    disarm_abandoned_tx_chain_pre_slots(node->node_id);
    cancel_queued_tx_chain_node(node->node_id);
    if (chain->head == nullptr && chain->hook.phase == detail::HookPhase::Prepared &&
        (chain->hook.queued_in_tx.load(std::memory_order_acquire) ||
         chain->hook.tx_committing.load(std::memory_order_acquire))) {
      if (node->node_proxy != nullptr) {
        node->node_proxy->target.store(next_fn, std::memory_order_seq_cst);
        node->node_proxy->bypassed.store(true, std::memory_order_seq_cst);
      }
      if (!detach_unmapped_direct(&chain->hook)) {
        chain->pending_unmapped_retire = true;
        retire_object_locked(nullptr, node, !sync_reclaim, chain->proxy, false, chain->active_pin);
        return;
      }
      HookChain* prev_c = nullptr;
      HookChain* cur_c = chains_;
      while (cur_c != nullptr && cur_c != chain) {
        prev_c = cur_c;
        cur_c = cur_c->next;
      }
      if (cur_c == chain) {
        if (prev_c == nullptr)
          chains_ = chain->next;
        else
          prev_c->next = chain->next;
      }
      ProxyRecord* chain_proxy = chain->proxy;
      chain->proxy = nullptr;
      retire_object_locked(chain, node, !sync_reclaim, chain_proxy, true, chain->active_pin);
      return;
    }
    recompute_chain_subsequent(chain->head, chain->proxy != nullptr);
    if (node->node_proxy != nullptr) {
      node->node_proxy->target.store(next_fn, std::memory_order_seq_cst);
      node->node_proxy->bypassed.store(true, std::memory_order_seq_cst);
    }
    retire_object_locked(nullptr, node, !sync_reclaim, chain->proxy, false, chain->active_pin);
#else
    retire_object_locked(nullptr, node, !sync_reclaim);
#endif
  }

  void complete_abandoned_tx_chain(yukiihook_c_hook* embedded_hook) noexcept {
    if (embedded_hook == nullptr) return;
    arena::LockGuard<arena::InternalMutex> lock(mutex_);
    drain_retired_locked(false);
    const bool sync_reclaim = single_threaded_and_outside_dispatch();
    HookChain* prev = nullptr;
    HookChain* cur = chains_;
    while (cur != nullptr && &cur->hook != embedded_hook) {
      prev = cur;
      cur = cur->next;
    }
    if (cur == nullptr) {
      if (embedded_hook->phase == detail::HookPhase::Installed ||
          embedded_hook->phase == detail::HookPhase::Indeterminate) {
        abandon_direct(embedded_hook);
      } else {
        (void)detach_unmapped_direct(embedded_hook);
      }
      return;
    }
    if (!cur->pending_unmapped_retire && cur->head != nullptr) {
      return;
    }
    cur->pending_unmapped_retire = false;
    if (cur->hook.phase == detail::HookPhase::Installed) {
      __atomic_store_n(&cur->head_target, cur->trampoline, __ATOMIC_RELEASE);
      const int32_t urc =
          uninstall_direct(&cur->hook, YUKIIHOOK_C_UNHOOK_BYPASS_ON_FOREIGN_OVERWRITE, 0U, true);
      if (urc == YUKIIHOOK_C_SUCCESS && !cur->hook.bypassed_on_foreign_overwrite) {
        if (prev == nullptr)
          chains_ = cur->next;
        else
          prev->next = cur->next;
#if YUKIIHOOK_ARCH_SUPPORTED
        ProxyRecord* cproxy = cur->proxy;
        cur->proxy = nullptr;
        retire_object_locked(cur, nullptr, !sync_reclaim, cproxy, true, cur->active_pin);
#else
        retire_object_locked(cur, nullptr, !sync_reclaim);
#endif
      } else {
        if (!cur->hook.bypassed_on_foreign_overwrite) {
          abandon_direct(&cur->hook);
        }
        if (prev == nullptr)
          chains_ = cur->next;
        else
          prev->next = cur->next;
        park_bypassed_chain_locked(cur);
      }
      return;
    }
    if (cur->hook.phase == detail::HookPhase::Indeterminate) {
      __atomic_store_n(&cur->head_target, cur->trampoline, __ATOMIC_RELEASE);
      abandon_direct(&cur->hook);
      if (prev == nullptr)
        chains_ = cur->next;
      else
        prev->next = cur->next;
      park_bypassed_chain_locked(cur);
      return;
    }
    if (!detach_unmapped_direct(&cur->hook)) {
      cur->pending_unmapped_retire = true;
      return;
    }
    if (prev == nullptr)
      chains_ = cur->next;
    else
      prev->next = cur->next;
#if YUKIIHOOK_ARCH_SUPPORTED
    ProxyRecord* cproxy = cur->proxy;
    cur->proxy = nullptr;
    retire_object_locked(cur, nullptr, !sync_reclaim, cproxy, true, cur->active_pin);
#else
    retire_object_locked(cur, nullptr, !sync_reclaim);
#endif
  }

  void purge_unmapped_orphans_in_range(uint64_t instance_token, uintptr_t start,
                                       uintptr_t end) noexcept {
    arena::LockGuard<arena::InternalMutex> lock(mutex_);
    drain_retired_locked(false);
    const bool sync_reclaim = single_threaded_and_outside_dispatch();
    HookChain* prev = nullptr;
    HookChain* cur = chains_;
    while (cur != nullptr) {
      HookChain* next = cur->next;
      const uintptr_t addr = reinterpret_cast<uintptr_t>(cur->target) & code_pointer_mask();
      const uint64_t tok = cur->hook.provider_instance_token != 0U
                               ? cur->hook.provider_instance_token
                               : cur->provider_instance_token;
      const bool in_img = (instance_token != 0U && tok == instance_token) ||
                          (start < end && addr >= start && addr < end);
      if (in_img && cur->head == nullptr) {
        if (!detach_unmapped_direct(&cur->hook)) {
          cur->pending_unmapped_retire = true;
          prev = cur;
        } else {
          if (prev == nullptr)
            chains_ = next;
          else
            prev->next = next;
#if YUKIIHOOK_ARCH_SUPPORTED
          ProxyRecord* cproxy = cur->proxy;
          cur->proxy = nullptr;
          retire_object_locked(cur, nullptr, !sync_reclaim, cproxy, true, cur->active_pin);
#else
          retire_object_locked(cur, nullptr, !sync_reclaim);
#endif
        }
      } else {
        prev = cur;
      }
      cur = next;
    }

    HookChain* bprev = nullptr;
    HookChain* bcur = bypassed_chains_;
    while (bcur != nullptr) {
      HookChain* bnext = bcur->next;
      const uintptr_t addr = reinterpret_cast<uintptr_t>(bcur->target) & code_pointer_mask();
      const bool in_img =
          (instance_token != 0U && bcur->provider_instance_token == instance_token) ||
          (start < end && addr >= start && addr < end);
      if (in_img) {
        if (!detach_unmapped_direct(&bcur->hook)) {
          bcur->pending_unmapped_retire = true;
          bprev = bcur;
        } else {
          if (bcur->hook.phase != detail::HookPhase::Released) {
            abandon_direct(&bcur->hook);
          }
          if (bcur->hook.phase != detail::HookPhase::Released) {
            bcur->pending_unmapped_retire = true;
            bprev = bcur;
          } else {
            if (bprev == nullptr)
              bypassed_chains_ = bnext;
            else
              bprev->next = bnext;
#if YUKIIHOOK_ARCH_SUPPORTED
            ProxyRecord* cproxy = bcur->proxy;
            bcur->proxy = nullptr;
            retire_object_locked(bcur, nullptr, !sync_reclaim, cproxy, true, bcur->active_pin);
#else
            retire_object_locked(bcur, nullptr, !sync_reclaim);
#endif
          }
        }
      } else {
        bprev = bcur;
      }
      bcur = bnext;
    }
  }

  void drain_retired(bool force = false) noexcept {
    arena::LockGuard<arena::InternalMutex> lock(mutex_);
    drain_retired_locked(force);
  }

  [[nodiscard]] bool has_active_calls_in_range(uint64_t instance_token, uintptr_t start,
                                               uintptr_t end) noexcept {
#if YUKIIHOOK_ARCH_SUPPORTED
    arena::LockGuard<arena::InternalMutex> lock(mutex_);
    auto proxy_in_range_and_busy = [&](const ProxyRecord* p) noexcept -> bool {
      if (p == nullptr || p->active_calls.load(std::memory_order_acquire) == 0U) return false;
      const uintptr_t paddr = p->target_address & code_pointer_mask();
      return (instance_token != 0U && p->instance_token == instance_token) ||
             (start < end && paddr >= start && paddr < end);
    };
    for (const HookChain* c = chains_; c != nullptr; c = c->next) {
      const uintptr_t addr = reinterpret_cast<uintptr_t>(c->target) & code_pointer_mask();
      const bool in_img =
          (instance_token != 0U && c->hook.provider_instance_token == instance_token) ||
          (start < end && addr >= start && addr < end);
      if (!in_img) continue;
      if (c->proxy != nullptr && c->proxy->active_calls.load(std::memory_order_acquire) != 0U) {
        return true;
      }
      if (c->active_pin != nullptr &&
          c->active_pin->active_calls.load(std::memory_order_acquire) != 0U) {
        return true;
      }
      for (const HookNode* n = c->head; n != nullptr; n = n->next) {
        if (n->node_proxy != nullptr &&
            n->node_proxy->active_calls.load(std::memory_order_acquire) != 0U) {
          return true;
        }
      }
    }
    for (const HookChain* c = bypassed_chains_; c != nullptr; c = c->next) {
      const uintptr_t addr = reinterpret_cast<uintptr_t>(c->target) & code_pointer_mask();
      const bool in_img = (instance_token != 0U && c->provider_instance_token == instance_token) ||
                          (start < end && addr >= start && addr < end);
      if (!in_img) continue;
      if (c->proxy != nullptr && c->proxy->active_calls.load(std::memory_order_acquire) != 0U) {
        return true;
      }
      if (c->active_pin != nullptr &&
          c->active_pin->active_calls.load(std::memory_order_acquire) != 0U) {
        return true;
      }
    }
    auto check_retired = [&](const RetiredObject& item) noexcept -> bool {
      if (proxy_in_range_and_busy(item.proxy)) return true;
      if (item.node != nullptr && proxy_in_range_and_busy(item.node->node_proxy)) return true;
      if (item.chain != nullptr && item.active_pin != nullptr &&
          item.active_pin->active_calls.load(std::memory_order_acquire) != 0U) {
        const uintptr_t addr =
            reinterpret_cast<uintptr_t>(item.chain->target) & code_pointer_mask();
        if ((instance_token != 0U && item.chain->hook.provider_instance_token == instance_token) ||
            (start < end && addr >= start && addr < end)) {
          return true;
        }
      }
      return false;
    };
    for (size_t i = 0U; i != retired_count_; ++i) {
      if (check_retired(retired_[i])) return true;
    }
    for (const OverflowChunk* chunk = overflow_head_; chunk != nullptr; chunk = chunk->next) {
      for (size_t i = 0U; i != chunk->count; ++i) {
        if (check_retired(chunk->items[i])) return true;
      }
    }
#else
    (void)instance_token;
    (void)start;
    (void)end;
#endif
    return false;
  }

  [[nodiscard]] bool idle() noexcept {
    reclaim_dead_and_empty_thread_segments();
    arena::LockGuard<arena::InternalMutex> lock(mutex_);
    drain_retired_locked(false);
    return pending_installs_ == 0U && draining_in_progress_ == 0U && chains_ == nullptr &&
           retired_count_ == 0U && overflow_head_ == nullptr;
  }

  [[nodiscard]] bool has_any_chains() noexcept {
    arena::LockGuard<arena::InternalMutex> lock(mutex_);
    return pending_installs_ != 0U || chains_ != nullptr || bypassed_chains_ != nullptr;
  }

  [[nodiscard]] bool strictly_empty() noexcept {
    arena::LockGuard<arena::InternalMutex> lock(mutex_);
    return pending_installs_ == 0U && draining_in_progress_ == 0U && chains_ == nullptr &&
           bypassed_chains_ == nullptr && retired_count_ == 0U && overflow_head_ == nullptr;
  }

 private:
  struct RetiredObject {
    HookChain* chain = nullptr;
    HookNode* node = nullptr;
#if YUKIIHOOK_ARCH_SUPPORTED
    ProxyRecord* proxy = nullptr;
    ChainActivePin* active_pin = nullptr;
#endif
    uint64_t ready_ns = 0;
  };

  struct OverflowChunk {
    static constexpr size_t kCap = 64U;
    RetiredObject items[kCap]{};
    size_t count = 0U;
    OverflowChunk* next = nullptr;
  };

  static void sync_chain_live_targets_locked(HookChain* chain) noexcept {
    if (chain == nullptr) return;
    HookNode* first_live = chain->head;
    while (first_live != nullptr && first_live->pending_tx_commit) {
      first_live = first_live->next;
    }
    void* const live_head = first_live != nullptr ? first_live->dispatch_target : chain->trampoline;
    [[maybe_unused]] void* const prev_live_head =
        __atomic_load_n(&chain->head_target, __ATOMIC_RELAXED);

    // Phase 1: Clear is_chain_subsequent on newly promoted heads and set it on newly appended
    // non-head nodes before publishing next_target / head_target. Defer setting it on the
    // previous live head until after head_target flips away from it.
#if YUKIIHOOK_ARCH_SUPPORTED
    {
      bool seen_proxy = chain->proxy != nullptr;
      for (HookNode* cur = chain->head; cur != nullptr; cur = cur->next) {
        if (cur->node_proxy != nullptr) {
          const bool desired = seen_proxy;
          if (!desired || cur->dispatch_target != prev_live_head) {
            cur->node_proxy->is_chain_subsequent.store(desired, std::memory_order_release);
          }
          if (!cur->pending_tx_commit) seen_proxy = true;
        }
      }
    }
#endif

    // Phase 2: Publish next_target strictly tail-to-head so a newly committed or appended node's
    // own next_target is already live before any predecessor publishes a jump to it.
    size_t count = 0U;
    for (HookNode* cur = chain->head; cur != nullptr; cur = cur->next) ++count;
    HookNode* inline_nodes[64]{};
    HookNode** nodes = inline_nodes;
    void* heap_nodes = nullptr;
    if (count > 64U) {
      heap_nodes = arena::alloc_bytes(count * sizeof(HookNode*));
      if (heap_nodes != nullptr) nodes = static_cast<HookNode**>(heap_nodes);
    }
    if (count <= 64U || heap_nodes != nullptr) {
      size_t idx = 0U;
      for (HookNode* cur = chain->head; cur != nullptr; cur = cur->next) {
        nodes[idx++] = cur;
      }
      HookNode* next_live = nullptr;
      for (size_t i = count; i != 0U; --i) {
        HookNode* cur = nodes[i - 1U];
        void* const live_next =
            next_live != nullptr ? next_live->dispatch_target : chain->trampoline;
        cur->live_next_node = next_live;
        __atomic_store_n(&cur->next_target, live_next, __ATOMIC_RELEASE);
        if (!cur->pending_tx_commit) {
          next_live = cur;
        }
      }
      if (heap_nodes != nullptr) arena::free_bytes(heap_nodes);
    } else {
      // OOM fallback for unusually deep (>64) chains: O(N^2) tail-to-head walk without allocation.
      HookNode* next_live = nullptr;
      for (size_t remain = count; remain != 0U; --remain) {
        HookNode* cur = chain->head;
        for (size_t k = 1U; k < remain && cur != nullptr; ++k) cur = cur->next;
        if (cur == nullptr) break;
        void* const live_next =
            next_live != nullptr ? next_live->dispatch_target : chain->trampoline;
        cur->live_next_node = next_live;
        __atomic_store_n(&cur->next_target, live_next, __ATOMIC_RELEASE);
        if (!cur->pending_tx_commit) {
          next_live = cur;
        }
      }
    }

    __atomic_store_n(&chain->head_target, live_head, __ATOMIC_RELEASE);

    // Phase 3: Now that head_target points to live_head, mark any displaced previous head as
    // subsequent.
#if YUKIIHOOK_ARCH_SUPPORTED
    {
      bool seen_proxy = chain->proxy != nullptr;
      for (HookNode* cur = chain->head; cur != nullptr; cur = cur->next) {
        if (cur->node_proxy != nullptr) {
          if (seen_proxy) {
            cur->node_proxy->is_chain_subsequent.store(true, std::memory_order_release);
          }
          if (!cur->pending_tx_commit) seen_proxy = true;
        }
      }
    }
#endif
  }

  void park_bypassed_chain_locked(HookChain* chain) noexcept {
    if (chain == nullptr) return;
    chain->head = nullptr;
    arena::mark_bypassed_pinned(chain);
#if YUKIIHOOK_ARCH_SUPPORTED
    if (chain->active_pin != nullptr) arena::mark_bypassed_pinned(chain->active_pin);
    if (chain->proxy != nullptr) arena::mark_bypassed_pinned(chain->proxy);
    if (chain->entry_stub != nullptr) {
      island_pool().set_slot_bypassed_expected(
          raw_stub_ptr(chain->entry_stub), chain->entry_stub_pooled, chain->entry_stub_gen, true);
    }
#endif
    chain->next = bypassed_chains_;
    bypassed_chains_ = chain;
  }

  static void destroy_objects(HookChain* chain, HookNode* node, bool defer) noexcept {
    if (node != nullptr) {
#if YUKIIHOOK_ARCH_SUPPORTED
      if (node->node_proxy_stub != nullptr) {
        if (is_static_dispatch_stub(node->node_proxy_stub)) {
          // The caller must retire all entry users and metadata/CFI readers.
          release_dispatch_stub_after_quiescence(
              node->node_proxy_stub, node->node_proxy_stub_pooled, node->node_proxy_stub_gen);
        } else {
          island_pool().retire_slot_expected(raw_stub_ptr(node->node_proxy_stub),
                                             node->node_proxy_stub_pooled,
                                             node->node_proxy_stub_gen, defer);
        }
      }
      proxy_release(node->node_proxy);
#endif
      chain_detail::retire_relay_stub(node->next_stub, node->next_stub_pooled, defer,
                                      node->next_stub_gen);
      arena::free_obj(node);
    }
    if (chain != nullptr) {
#if YUKIIHOOK_ARCH_SUPPORTED
      chain_pin_release(chain->active_pin);
      chain->active_pin = nullptr;
#endif
      chain_detail::retire_relay_stub(chain->entry_stub, chain->entry_stub_pooled, defer,
                                      chain->entry_stub_gen);
      arena::free_obj(chain);
    }
  }

  [[nodiscard]] bool has_retired_plain_node_referencing_locked(
      const HookNode* removed_node) const noexcept {
    if (removed_node == nullptr) return false;
#if YUKIIHOOK_ARCH_SUPPORTED
    auto matches = [&](const HookNode* n) noexcept -> bool {
      return n != nullptr && n->node_proxy == nullptr && n->live_next_node == removed_node;
    };
    for (size_t i = 0U; i != retired_count_; ++i) {
      if (matches(retired_[i].node)) return true;
    }
    for (const OverflowChunk* chunk = overflow_head_; chunk != nullptr; chunk = chunk->next) {
      for (size_t i = 0U; i != chunk->count; ++i) {
        if (matches(chunk->items[i].node)) return true;
      }
    }
#endif
    return false;
  }

  void redirect_retired_next_target_locked(const HookNode* removed_node, void* new_target,
                                           HookNode* new_next_node) noexcept {
    if (removed_node == nullptr) return;
    [[maybe_unused]] void* const old_target = removed_node->dispatch_target;
    auto patch_node = [&](HookNode* n) noexcept {
      if (n == nullptr) return;
      if (n->live_next_node == removed_node) {
        n->live_next_node = new_next_node;
        __atomic_store_n(&n->next_target, new_target, __ATOMIC_RELEASE);
#if YUKIIHOOK_ARCH_SUPPORTED
        if (n->node_proxy != nullptr && old_target != nullptr &&
            n->node_proxy->target.load(std::memory_order_acquire) == old_target) {
          n->node_proxy->target.store(new_target, std::memory_order_seq_cst);
          n->node_proxy->bypassed.store(true, std::memory_order_seq_cst);
        }
#endif
      }
    };
    for (size_t i = 0U; i != retired_count_; ++i) patch_node(retired_[i].node);
    for (OverflowChunk* chunk = overflow_head_; chunk != nullptr; chunk = chunk->next) {
      for (size_t i = 0U; i != chunk->count; ++i) patch_node(chunk->items[i].node);
    }
  }

  void push_retired_locked(const RetiredObject& obj) noexcept {
    if (retired_count_ < kInlineMaxRetired) {
      retired_[retired_count_++] = obj;
      return;
    }
    OverflowChunk* chunk = overflow_tail_;
    if (chunk == nullptr || chunk->count >= OverflowChunk::kCap) {
      chunk = arena::alloc_obj<OverflowChunk>();
      if (chunk == nullptr) return;
      if (overflow_tail_ != nullptr)
        overflow_tail_->next = chunk;
      else
        overflow_head_ = chunk;
      overflow_tail_ = chunk;
    }
    chunk->items[chunk->count++] = obj;
  }

#if YUKIIHOOK_ARCH_SUPPORTED
  void retire_object_locked(HookChain* chain, HookNode* node, bool defer, ProxyRecord* proxy,
                            bool take_proxy_ref, ChainActivePin* active_pin) noexcept {
    if (node != nullptr && node->node_proxy == nullptr && proxy == nullptr) {
      // Plain chain handlers have no exit shadow frame, so single_threaded_and_outside_dispatch()
      // cannot detect self-unhook inside the handler itself; always defer node/stub reclamation.
      defer = true;
    }
    const uint32_t mode = alloc_detail::current_reclaim_mode();
    const bool never_reclaim = mode == YUKIIHOOK_C_RECLAIM_NEVER;
    const bool manual_only = mode == YUKIIHOOK_C_RECLAIM_MANUAL_ONLY || never_reclaim;
    const bool has_node_proxy = node != nullptr && node->node_proxy != nullptr;
    if (proxy != nullptr || has_node_proxy || active_pin != nullptr) {
      if (!defer && !manual_only) {
        std::atomic_thread_fence(std::memory_order_seq_cst);
      }
      const bool node_proxy_busy =
          has_node_proxy && node->node_proxy->active_calls.load(std::memory_order_acquire) != 0U;
      const bool pin_busy =
          active_pin != nullptr && active_pin->active_calls.load(std::memory_order_acquire) != 0U;
      if (proxy != nullptr && !take_proxy_ref) proxy_acquire(proxy);
      const uint64_t ready_ns =
          manual_only
              ? UINT64_MAX
              : (!defer ? 0ULL
                        : alloc_detail::ready_ns_after(alloc_detail::current_reclaim_grace_ns()));
      if (!defer && !manual_only && !node_proxy_busy && !pin_busy &&
          (proxy == nullptr || proxy->active_calls.load(std::memory_order_acquire) == 0U)) {
        destroy_objects(chain, node, false);
        if (proxy != nullptr) proxy_release(proxy);
        return;
      }
      if (active_pin != nullptr) chain_pin_acquire(active_pin);
      push_retired_locked({chain, node, proxy, active_pin, ready_ns});
      return;
    }
    if (!defer && !manual_only) {
      destroy_objects(chain, node, false);
      return;
    }
    const uint64_t grace = manual_only ? UINT64_MAX : alloc_detail::current_reclaim_grace_ns();
    if (!never_reclaim) {
      if (node != nullptr && node->next_stub != nullptr) {
        void* raw = reinterpret_cast<void*>(reinterpret_cast<uintptr_t>(node->next_stub) &
                                            code_pointer_mask());
        island_pool().retire_slot_expected(raw, node->next_stub_pooled, node->next_stub_gen, true,
                                           grace);
        node->next_stub = nullptr;
        node->next_stub_gen = 0U;
        node->next_stub_pooled = false;
      }
      if (node != nullptr && node->node_proxy_stub != nullptr &&
          !is_static_dispatch_stub(node->node_proxy_stub)) {
        island_pool().retire_slot_expected(raw_stub_ptr(node->node_proxy_stub),
                                           node->node_proxy_stub_pooled, node->node_proxy_stub_gen,
                                           true, grace);
        node->node_proxy_stub = nullptr;
        node->node_proxy_stub_gen = 0U;
        node->node_proxy_stub_pooled = false;
      }
      if (chain != nullptr && chain->entry_stub != nullptr) {
        void* raw = reinterpret_cast<void*>(reinterpret_cast<uintptr_t>(chain->entry_stub) &
                                            code_pointer_mask());
        island_pool().retire_slot_expected(raw, chain->entry_stub_pooled, chain->entry_stub_gen,
                                           true, grace);
        chain->entry_stub = nullptr;
        chain->entry_stub_gen = 0U;
        chain->entry_stub_pooled = false;
      }
    }
    push_retired_locked({chain, node, nullptr, nullptr,
                         manual_only ? UINT64_MAX : alloc_detail::ready_ns_after(grace)});
  }
#else
  void retire_object_locked(HookChain* chain, HookNode* node, bool defer) noexcept {
    const uint32_t mode = alloc_detail::current_reclaim_mode();
    const bool manual_only =
        mode == YUKIIHOOK_C_RECLAIM_MANUAL_ONLY || mode == YUKIIHOOK_C_RECLAIM_NEVER;
    if (!defer && !manual_only) {
      destroy_objects(chain, node, false);
      return;
    }
    const uint64_t grace = manual_only ? UINT64_MAX : alloc_detail::current_reclaim_grace_ns();
    push_retired_locked(
        {chain, node, manual_only ? UINT64_MAX : alloc_detail::ready_ns_after(grace)});
  }
#endif

  [[nodiscard]] static bool is_retired_ready(const RetiredObject& item, uint64_t now,
                                             bool force) noexcept {
    const bool time_ok = force || (item.ready_ns != UINT64_MAX && now >= item.ready_ns);
    if (!time_ok) return false;
#if YUKIIHOOK_ARCH_SUPPORTED
    const bool chain_done =
        item.proxy == nullptr || item.proxy->active_calls.load(std::memory_order_seq_cst) == 0U;
    const bool node_done =
        item.node == nullptr || item.node->node_proxy == nullptr ||
        item.node->node_proxy->active_calls.load(std::memory_order_seq_cst) == 0U;
    const bool pin_done = item.active_pin == nullptr ||
                          item.active_pin->active_calls.load(std::memory_order_seq_cst) == 0U;
    return chain_done && node_done && pin_done;
#else
    return true;
#endif
  }

  static void destroy_retired_item(const RetiredObject& item) noexcept {
#if YUKIIHOOK_ARCH_SUPPORTED
    destroy_objects(item.chain, item.node, false);
    if (item.proxy != nullptr) proxy_release(item.proxy);
    if (item.active_pin != nullptr) chain_pin_release(item.active_pin);
#else
    arena::free_obj(item.node);
    arena::free_obj(item.chain);
#endif
  }

#if YUKIIHOOK_ARCH_SUPPORTED
  static bool collect_retired_guards(const RetiredObject& item, quiesce_detail::GuardRange* ranges,
                                     size_t* range_count, size_t range_cap,
                                     bool* need_proxy) noexcept {
    if (item.proxy != nullptr ||
        (item.node != nullptr && (item.node->node_proxy != nullptr ||
                                  is_static_dispatch_stub(item.node->node_proxy_stub)))) {
      *need_proxy = true;
    }
    if (item.chain != nullptr &&
        !append_stub_guard_range(item.chain->entry_stub, 64U, ranges, range_count, range_cap)) {
      return false;
    }
    if (item.node != nullptr) {
      if (!append_stub_guard_range(item.node->node_proxy_stub, 64U, ranges, range_count,
                                   range_cap) ||
          !append_stub_guard_range(item.node->next_stub, 64U, ranges, range_count, range_cap)) {
        return false;
      }
    }
    return true;
  }

  [[nodiscard]] __attribute__((noinline)) bool verify_peer_guards_locked(
      const RetiredObject* batch, size_t batch_count) noexcept {
    constexpr size_t kRangeCap = 64U;
    quiesce_detail::GuardRange ranges[kRangeCap]{};
    size_t range_count = 0U;
    bool need_proxy = false;
    bool overflowed = false;
    for (size_t i = 0U; i != batch_count; ++i) {
      if (!collect_retired_guards(batch[i], ranges, &range_count, kRangeCap, &need_proxy)) {
        overflowed = true;
        break;
      }
    }
    if (!overflowed && (range_count != 0U || need_proxy)) {
      if (!append_dispatch_guard_ranges(need_proxy, false, false, ranges, &range_count,
                                        kRangeCap)) {
        overflowed = true;
      }
    }
    bool peer_clear = !overflowed;
    if (peer_clear && range_count != 0U) {
      ++draining_in_progress_;
      mutex_.unlock();
      QuiesceGuard q;
      peer_clear = q.acquire_batch(ranges, range_count);
      q.release();
      mutex_.lock();
      if (draining_in_progress_ != 0U) --draining_in_progress_;
    }
    scrub_guard_ranges(ranges, kRangeCap);
    return peer_clear;
  }
#endif

  void drain_retired_locked(bool force) noexcept {
    if (alloc_detail::current_reclaim_mode() == YUKIIHOOK_C_RECLAIM_NEVER) return;
    if (force) {
      while (draining_in_progress_ != 0U) {
        mutex_.unlock();
        raw_sys::sys_sched_yield();
        mutex_.lock();
      }
    }
    if (retired_count_ == 0U && overflow_head_ == nullptr) return;
    const uint64_t now = force ? UINT64_MAX : alloc_detail::monotonic_ns();
#if YUKIIHOOK_ARCH_SUPPORTED
    const bool allow_mt_quiesce = !single_threaded_process() && !detail::is_thread_batch_quiesced();
    const bool backend_quiesces_all = detail::active_backend_allows_userspace_quiesce();
    auto batch_has_static_stub = [](const RetiredObject* items, size_t n) noexcept -> bool {
      for (size_t i = 0U; i != n; ++i) {
        if (items[i].node != nullptr && is_static_dispatch_stub(items[i].node->node_proxy_stub))
          return true;
      }
      return false;
    };
#endif
    for (;;) {
      constexpr size_t kBatchCap = 16U;
      RetiredObject batch[kBatchCap]{};
      size_t batch_count = 0U;

      size_t write_idx = 0U;
      for (size_t i = 0U; i != retired_count_; ++i) {
        if (batch_count < kBatchCap && is_retired_ready(retired_[i], now, force)) {
          batch[batch_count++] = retired_[i];
        } else {
          retired_[write_idx++] = retired_[i];
        }
      }
      retired_count_ = write_idx;

      OverflowChunk* prev = nullptr;
      OverflowChunk* cur = overflow_head_;
      overflow_tail_ = nullptr;
      while (cur != nullptr) {
        size_t c_write = 0U;
        for (size_t i = 0U; i != cur->count; ++i) {
          if (batch_count < kBatchCap && is_retired_ready(cur->items[i], now, force)) {
            batch[batch_count++] = cur->items[i];
          } else if (retired_count_ < kInlineMaxRetired) {
            retired_[retired_count_++] = cur->items[i];
          } else {
            cur->items[c_write++] = cur->items[i];
          }
        }
        cur->count = c_write;
        OverflowChunk* next = cur->next;
        if (c_write == 0U) {
          if (prev != nullptr)
            prev->next = next;
          else
            overflow_head_ = next;
          arena::free_obj(cur);
        } else {
          prev = cur;
          overflow_tail_ = cur;
        }
        cur = next;
      }

      if (batch_count == 0U) break;
      bool deferred_peer_busy = false;
#if YUKIIHOOK_ARCH_SUPPORTED
      if (allow_mt_quiesce && (backend_quiesces_all || batch_has_static_stub(batch, batch_count))) {
        if (!verify_peer_guards_locked(batch, batch_count)) {
          deferred_peer_busy = true;
          size_t safe_count = 0U;
          if (batch_count == 1U) {
            push_retired_locked(batch[0]);
          } else {
            for (size_t i = 0U; i != batch_count; ++i) {
              if ((!backend_quiesces_all && !batch_has_static_stub(&batch[i], 1U)) ||
                  verify_peer_guards_locked(&batch[i], 1U)) {
                batch[safe_count++] = batch[i];
              } else {
                push_retired_locked(batch[i]);
              }
            }
          }
          batch_count = safe_count;
          if (batch_count == 0U) break;
        }
      }
#endif
      for (size_t i = 0U; i != batch_count; ++i) {
        if (is_retired_ready(batch[i], now, force)) {
          destroy_retired_item(batch[i]);
        } else {
          push_retired_locked(batch[i]);
        }
      }
      if (deferred_peer_busy) break;
    }
  }

 public:
  void sanitize_after_fork_child() noexcept {
    mutex_.reset_after_fork();
    pending_installs_ = 0U;
    draining_in_progress_ = 0U;
#if YUKIIHOOK_ARCH_SUPPORTED
    for (HookChain* c = chains_; c != nullptr; c = c->next) {
      reset_proxy_fork_counts(c->proxy);
      reset_chain_pin_fork_counts(c->active_pin);
      for (HookNode* n = c->head; n != nullptr; n = n->next) {
        reset_proxy_fork_counts(n->node_proxy);
      }
    }
    for (HookChain* c = bypassed_chains_; c != nullptr; c = c->next) {
      reset_proxy_fork_counts(c->proxy);
      reset_chain_pin_fork_counts(c->active_pin);
    }
    for (size_t i = 0U; i != retired_count_; ++i) {
      reset_proxy_fork_counts(retired_[i].proxy);
      reset_chain_pin_fork_counts(retired_[i].active_pin);
      if (retired_[i].node != nullptr) {
        reset_proxy_fork_counts(retired_[i].node->node_proxy);
      }
    }
    for (OverflowChunk* oc = overflow_head_; oc != nullptr; oc = oc->next) {
      for (size_t i = 0U; i != oc->count; ++i) {
        reset_proxy_fork_counts(oc->items[i].proxy);
        reset_chain_pin_fork_counts(oc->items[i].active_pin);
        if (oc->items[i].node != nullptr) {
          reset_proxy_fork_counts(oc->items[i].node->node_proxy);
        }
      }
    }
#endif
  }

 private:
  arena::InternalMutex mutex_{};
  size_t pending_installs_ = 0U;
  HookChain* chains_ = nullptr;
  HookChain* bypassed_chains_ = nullptr;
#if YUKIIHOOK_ARCH_SUPPORTED
  uint64_t next_node_id_ = 0U;
#endif
  RetiredObject retired_[kInlineMaxRetired]{};
  size_t retired_count_ = 0U;
  uint32_t draining_in_progress_ = 0U;
  OverflowChunk* overflow_head_ = nullptr;
  OverflowChunk* overflow_tail_ = nullptr;
};

static_assert(std::is_trivially_destructible_v<HookChainManager>,
              "HookChainManager must remain trivially destructible");

[[nodiscard]] HookChainManager& chain_manager() noexcept {
  static HookChainManager manager;
  return manager;
}

void chain_manager_detach_unmapped(void* target, void* handler, uint64_t node_id,
                                   bool restore_if_installed) noexcept {
  (void)chain_manager().detach_unmapped(target, handler, node_id, restore_if_installed);
}
void chain_manager_commit_tx_node(void* target, uint64_t node_id) noexcept {
  chain_manager().commit_tx_node(target, node_id);
}
void chain_manager_complete_abandoned_tx_chain(yukiihook_c_hook* embedded_hook) noexcept {
  chain_manager().complete_abandoned_tx_chain(embedded_hook);
}
void chain_manager_purge_unmapped_orphans_in_range(uint64_t instance_token, uintptr_t start,
                                                   uintptr_t end) noexcept {
  chain_manager().purge_unmapped_orphans_in_range(instance_token, start, end);
}
bool chain_manager_has_active_calls_in_range(uint64_t instance_token, uintptr_t start,
                                             uintptr_t end) noexcept {
  return chain_manager().has_active_calls_in_range(instance_token, start, end);
}
bool chain_manager_can_unhook_now(const void* target, const void* handler,
                                  uint64_t node_id) noexcept {
  return chain_manager().can_unhook_now(target, handler, node_id);
}
void chain_manager_drain_retired(bool force) noexcept { chain_manager().drain_retired(force); }
bool chain_manager_idle() noexcept { return chain_manager().idle(); }
bool chain_manager_has_any_chains() noexcept { return chain_manager().has_any_chains(); }
bool chain_manager_strictly_empty() noexcept { return chain_manager().strictly_empty(); }
void chain_manager_sanitize_after_fork_child() noexcept {
  chain_manager().sanitize_after_fork_child();
}

int32_t chain_manager_hook(void* target, void* handler, bool has_closure, void* user_data,
                           const yukiihook_c_install_options* options, void** original_out,
                           uint64_t* node_id_out, void** canonical_target_out,
                           bool skip_provider_lease, void** pre_publish_chain_pin_out,
                           bool is_listener_hub_node) noexcept {
  return chain_manager().hook(target, handler, has_closure, user_data, options, original_out,
                              node_id_out, canonical_target_out, skip_provider_lease,
                              pre_publish_chain_pin_out, is_listener_hub_node);
}

int32_t chain_manager_unhook(void* target, void* handler, uint64_t match_node_id,
                             uint32_t unhook_mode) noexcept {
  return chain_manager().unhook(target, handler, match_node_id, unhook_mode);
}

bool chain_manager_is_target_tx_committing(const void* target) noexcept {
  return chain_manager().is_target_tx_committing(target);
}

bool chain_manager_is_target_staged_in_foreign_tx(const void* target,
                                                  const void* hub_entry_stub) noexcept {
  return chain_manager().is_target_staged_in_foreign_tx(target, hub_entry_stub);
}

bool chain_manager_is_target_staged_in_current_tx(const void* target,
                                                  const void* hub_entry_stub) noexcept {
  return chain_manager().is_target_staged_in_current_tx(target, hub_entry_stub);
}

bool chain_manager_detach_if_staged_in_tx(void* target, void* handler) noexcept {
  return chain_manager().detach_if_staged_in_tx(target, handler);
}

#if YUKIIHOOK_ARCH_SUPPORTED
void chain_manager_set_unignorable_listeners(void* target, uint32_t count) noexcept {
  chain_manager().set_unignorable_listeners(target, count);
}
#endif

}  // namespace yukiihook::detail::engine_internal

namespace yukiihook::detail {
using namespace engine_internal;

namespace {

inline void finalize_chain_node_handle(InlineChainNodeHandle* handle, int32_t rc, void* target,
                                       void* canonical, uint64_t nid,
                                       yukiihook_c_chain_node** out_node) noexcept {
  if (handle == nullptr) return;
  if (rc != YUKIIHOOK_C_SUCCESS) {
    arena::free_obj(handle);
    return;
  }
  handle->target = canonical != nullptr ? canonical : target;
  handle->node_id = nid;
  yukiihook_c_chain_node* opaque = to_opaque_chain_node(handle);
#if YUKIIHOOK_ARCH_SUPPORTED
  if (current_thread_in_transaction()) {
    bind_tx_chain_handle(nid, opaque);
  }
#endif
  *out_node = opaque;
}

}  // namespace

int32_t chain_hook_install(void* target, void* replacement,
                           const yukiihook_c_install_options* options, void** out_original,
                           bool skip_provider_lease, uintptr_t caller_pc,
                           yukiihook_c_chain_node** out_node) noexcept {
  if (caller_pc == 0U) {
    caller_pc = strip_pac_insn_ptr(reinterpret_cast<uintptr_t>(__builtin_return_address(0)));
  }
  if (out_node != nullptr) *out_node = nullptr;
  InlineChainNodeHandle* handle = nullptr;
  if (out_node != nullptr) {
    handle = arena::alloc_obj<InlineChainNodeHandle>();
    if (handle == nullptr) {
      record_early_diag(options, YUKIIHOOK_C_OUT_OF_MEMORY, YUKIIHOOK_C_STAGE_ALLOC_TRAMPOLINE);
      return YUKIIHOOK_C_OUT_OF_MEMORY;
    }
  }
  uint64_t nid = 0U;
  void* canonical = nullptr;
  const int32_t rc =
      chain_manager().hook(target, replacement, false, nullptr, options, out_original,
                           out_node != nullptr ? &nid : nullptr,
                           out_node != nullptr ? &canonical : nullptr, skip_provider_lease);
  finalize_chain_node_handle(handle, rc, target, canonical, nid, out_node);
  recorder::record_event(YUKIIHOOK_C_REC_CHAIN_HOOK, rc, 0U, 0U, 0U,
                         reinterpret_cast<uintptr_t>(target),
                         out_original != nullptr ? reinterpret_cast<uintptr_t>(*out_original) : 0U,
                         caller_pc, nullptr, nullptr, nullptr);
  return rc;
}

int32_t chain_hook_closure_install(void* target, void* replacement, void* user_data,
                                   const yukiihook_c_install_options* options, void** out_original,
                                   yukiihook_c_chain_node** out_node, bool skip_provider_lease,
                                   uintptr_t caller_pc) noexcept {
  if (caller_pc == 0U) {
    caller_pc = strip_pac_insn_ptr(reinterpret_cast<uintptr_t>(__builtin_return_address(0)));
  }
  bool preserve_orig_slot = false;
  if (options != nullptr && out_original != nullptr) {
    uint32_t opt_sz = 0U;
    raw_sys::raw_copy_bytes(&opt_sz, options, sizeof(opt_sz));
    if (opt_sz == offsetof(yukiihook_c_install_options, diagnostics) ||
        opt_sz == sizeof(yukiihook_c_install_options)) {
      yukiihook_c_install_options local_opts{};
      raw_sys::raw_copy_bytes(&local_opts, options, opt_sz);
      preserve_orig_slot = out_original == local_opts.pre_publish_trampoline_slot ||
                           out_original == local_opts.pre_publish_entry_slot;
    }
  }
  if (out_original != nullptr && !preserve_orig_slot) *out_original = nullptr;
  if (out_node != nullptr) *out_node = nullptr;
  if (target == nullptr || replacement == nullptr || out_node == nullptr) {
    record_early_diag(options, YUKIIHOOK_C_NULL_POINTER, YUKIIHOOK_C_STAGE_VALIDATE);
    return YUKIIHOOK_C_NULL_POINTER;
  }
  auto* handle = arena::alloc_obj<InlineChainNodeHandle>();
  if (handle == nullptr) {
    record_early_diag(options, YUKIIHOOK_C_OUT_OF_MEMORY, YUKIIHOOK_C_STAGE_ALLOC_TRAMPOLINE);
    return YUKIIHOOK_C_OUT_OF_MEMORY;
  }
  uint64_t nid = 0U;
  void* canonical = nullptr;
  const int32_t rc = chain_manager().hook(target, replacement, true, user_data, options,
                                          out_original, &nid, &canonical, skip_provider_lease);
  finalize_chain_node_handle(handle, rc, target, canonical, nid, out_node);
  recorder::record_event(YUKIIHOOK_C_REC_CHAIN_HOOK, rc, 0U, 0U, 0U,
                         reinterpret_cast<uintptr_t>(target), 0U, caller_pc, nullptr, nullptr,
                         nullptr);
  return rc;
}

int32_t chain_hook_uninstall(void* target, void* replacement, uint32_t unhook_mode,
                             uintptr_t caller_pc) noexcept {
  if (caller_pc == 0U) {
    caller_pc = strip_pac_insn_ptr(reinterpret_cast<uintptr_t>(__builtin_return_address(0)));
  }
  const int32_t rc = chain_manager().unhook(target, replacement, 0U, unhook_mode);
  recorder::record_event(YUKIIHOOK_C_REC_CHAIN_UNHOOK, rc, 0U, 0U, 0U,
                         reinterpret_cast<uintptr_t>(target), 0U, caller_pc, nullptr, nullptr,
                         nullptr);
  return rc;
}

int32_t chain_hook_uninstall_node(yukiihook_c_chain_node* node, uint32_t unhook_mode,
                                  uintptr_t caller_pc) noexcept {
  if (caller_pc == 0U) {
    caller_pc = strip_pac_insn_ptr(reinterpret_cast<uintptr_t>(__builtin_return_address(0)));
  }
  if (node == nullptr) return YUKIIHOOK_C_NULL_POINTER;
  const bool wait_callbacks = (unhook_mode & YUKIIHOOK_C_UNHOOK_WAIT_CALLBACKS) != 0U;
  const uint32_t base_mode = unhook_mode & ~uint32_t{YUKIIHOOK_C_UNHOOK_WAIT_CALLBACKS};
  if (is_slot_chain_node_token(node)) {
    if (base_mode != YUKIIHOOK_C_UNHOOK_RESTORE_BYTES &&
        base_mode != YUKIIHOOK_C_UNHOOK_DISCARD_COW_PAGES &&
        base_mode != YUKIIHOOK_C_UNHOOK_BYPASS_ON_FOREIGN_OVERWRITE) {
      return YUKIIHOOK_C_INVALID_ARGUMENT;
    }
    const int32_t rc =
        slot_manager_remove_chain_token(decode_slot_chain_node_token(node), wait_callbacks);
    recorder::record_event(YUKIIHOOK_C_REC_CHAIN_UNHOOK, rc, 0U, 0U, 0U, 0U, 0U, caller_pc, nullptr,
                           nullptr, nullptr);
    return rc;
  }
  InlineChainNodeHandle* h = as_inline_chain_node(node);
  if (h->rolled_back.load(std::memory_order_acquire)) {
    if (base_mode != YUKIIHOOK_C_UNHOOK_RESTORE_BYTES &&
        base_mode != YUKIIHOOK_C_UNHOOK_DISCARD_COW_PAGES &&
        base_mode != YUKIIHOOK_C_UNHOOK_BYPASS_ON_FOREIGN_OVERWRITE) {
      return YUKIIHOOK_C_INVALID_ARGUMENT;
    }
#if YUKIIHOOK_ARCH_SUPPORTED
    if (wait_callbacks && !can_wait_for_callbacks_on_current_thread()) {
      return YUKIIHOOK_C_CONCURRENT_UNSAFE;
    }
#else
    (void)wait_callbacks;
#endif
    inline_chain_node_release(h);
    return YUKIIHOOK_C_SUCCESS;
  }
  if (h->target == nullptr || h->node_id == 0U) return YUKIIHOOK_C_INVALID_ARGUMENT;
  const uintptr_t taddr = reinterpret_cast<uintptr_t>(h->target);
  const int32_t rc = chain_manager().unhook(h->target, nullptr, h->node_id, unhook_mode);
  if (rc == YUKIIHOOK_C_SUCCESS || rc == YUKIIHOOK_C_INDETERMINATE || rc == YUKIIHOOK_C_NOT_FOUND) {
    inline_chain_node_release(h);
  }
  recorder::record_event(YUKIIHOOK_C_REC_CHAIN_UNHOOK, rc, 0U, 0U, 0U, taddr, 0U, caller_pc,
                         nullptr, nullptr, nullptr);
  return rc;
}

void detach_unmapped_chain(void* target, void* replacement) noexcept {
  chain_manager().detach_unmapped(target, replacement);
}

void detach_unmapped_chain_node(yukiihook_c_chain_node* node) noexcept {
  if (node == nullptr) return;
  if (is_slot_chain_node_token(node)) {
    (void)slot_manager_remove_chain_token(decode_slot_chain_node_token(node));
    return;
  }
  InlineChainNodeHandle* h = as_inline_chain_node(node);
  if (!h->rolled_back.load(std::memory_order_acquire) && h->target != nullptr && h->node_id != 0U) {
    chain_manager().detach_unmapped(h->target, nullptr, h->node_id);
  }
  inline_chain_node_release(h);
}

void abandon_chain_node(yukiihook_c_chain_node* node) noexcept {
  if (node == nullptr) return;
  if (is_slot_chain_node_token(node)) {
    (void)slot_manager_remove_chain_token(decode_slot_chain_node_token(node));
    return;
  }
  InlineChainNodeHandle* h = as_inline_chain_node(node);
  if (!h->rolled_back.load(std::memory_order_acquire) && h->target != nullptr && h->node_id != 0U) {
    chain_manager().abandon_node(h->target, h->node_id);
  }
  inline_chain_node_release(h);
}

bool chain_node_is_tx_indeterminate(const yukiihook_c_chain_node* node) noexcept {
  if (node == nullptr || is_slot_chain_node_token(node)) return false;
  return as_inline_chain_node(node)->tx_indeterminate.load(std::memory_order_acquire);
}

namespace engine_internal {
void chain_node_acquire_active_refs(const yukiihook_c_chain_node* node, ProxyRecord** proxy_out,
                                    ChainActivePin** pin_out) noexcept {
  if (proxy_out != nullptr) *proxy_out = nullptr;
  if (pin_out != nullptr) *pin_out = nullptr;
#if YUKIIHOOK_ARCH_SUPPORTED
  if (node == nullptr || is_slot_chain_node_token(node)) return;
  const InlineChainNodeHandle* h = as_inline_chain_node(node);
  if (h->rolled_back.load(std::memory_order_acquire) || h->target == nullptr || h->node_id == 0U) {
    return;
  }
  chain_manager().acquire_node_active_refs(h->target, h->node_id, proxy_out, pin_out);
#else
  (void)node;
#endif
}
}  // namespace engine_internal

}  // namespace yukiihook::detail

#pragma GCC visibility pop
