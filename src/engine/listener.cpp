// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Rouyashiki <https://rouyashiki.org>

#include "engine/internal_state.hpp"

#pragma GCC visibility push(hidden)

namespace yukiihook::detail::engine_internal {

[[nodiscard]] bool validate_listener_spec(const yukiihook_c_invocation_listener* spec,
                                          uint32_t* flags_out, int32_t* tid_out) noexcept {
  if (spec == nullptr) return false;
  constexpr size_t kBaseSz = offsetof(yukiihook_c_invocation_listener, target_tid);
  if (spec->struct_size != kBaseSz && spec->struct_size != sizeof(*spec)) return false;
  if (spec->on_enter == nullptr && spec->on_leave == nullptr) return false;
  constexpr uint32_t kKnownFlags = YUKIIHOOK_C_LISTENER_NO_SIMD | YUKIIHOOK_C_LISTENER_UNIGNORABLE |
                                   YUKIIHOOK_C_LISTENER_FILTER_TID;
  if ((spec->flags & ~kKnownFlags) != 0U) return false;
  int32_t tid = 0;
  if ((spec->flags & YUKIIHOOK_C_LISTENER_FILTER_TID) != 0U) {
    if (spec->struct_size < sizeof(*spec) || spec->target_tid <= 0 || spec->reserved != 0U) {
      return false;
    }
    tid = spec->target_tid;
  } else if (spec->struct_size >= sizeof(*spec)) {
    if (spec->target_tid != 0 || spec->reserved != 0U) return false;
  }
  if (flags_out != nullptr) *flags_out = spec->flags;
  if (tid_out != nullptr) *tid_out = tid;
  return true;
}

#if defined(__aarch64__) || defined(__arm__)
[[nodiscard]] bool listener_needs_full_simd(const ListenerTargetHub* hub,
                                            uint32_t listener_flags) noexcept {
  return hub->is_variant_pcs || (listener_flags & YUKIIHOOK_C_LISTENER_NO_SIMD) == 0U;
}

#if YUKIIHOOK_ENABLE_LISTENER
bool pop_matching_listener_shadow_frame(EngineThreadSlot* cur_slot, uintptr_t raw_exit_sp,
                                        ListenerShadowFrame* out_frame,
                                        EngineThreadSlot** out_owner_slot) noexcept {
  if (out_owner_slot != nullptr) *out_owner_slot = nullptr;
  if (out_frame == nullptr) return false;
  const uintptr_t exit_sp = sig_guard::detail::strip_tbi_addr(raw_exit_sp);
  const pid_t self_tid = raw_sys::sys_gettid();

  auto try_pop_from_slot = [&](EngineThreadSlot& slot, bool allow_any_top) noexcept -> bool {
    void* free_ext = nullptr;
    bool matched = false;
    {
      ScopedShadowMut mut(&slot, self_tid);
      if (!mut.acquired || slot.listener_stack.depth == 0U) return false;
      const uint32_t cur_depth = slot.listener_stack.depth;
      uint32_t match_idx = cur_depth;
      if (allow_any_top && exit_sp == 0U) {
        match_idx = cur_depth - 1U;
      } else if (exit_sp != 0U) {
        for (uint32_t rem = cur_depth; rem != 0U; --rem) {
          const uint32_t idx = rem - 1U;
          if (sig_guard::detail::strip_tbi_addr(slot.listener_stack.frames[idx].entry_sp) ==
              exit_sp) {
            match_idx = idx;
            break;
          }
        }
      }
      if (match_idx < cur_depth) {
        raw_sys::raw_copy_bytes(out_frame, &slot.listener_stack.frames[match_idx],
                                sizeof(*out_frame));
        for (uint32_t k = match_idx; k + 1U < cur_depth; ++k) {
          raw_sys::raw_copy_bytes(&slot.listener_stack.frames[k],
                                  &slot.listener_stack.frames[k + 1U], sizeof(ListenerShadowFrame));
        }
        const uint32_t next_depth = cur_depth - 1U;
        ListenerShadowFrame& tail_ref = slot.listener_stack.frames[next_depth];
        tail_ref.hub = nullptr;
        tail_ref.caller_lr = 0U;
        tail_ref.entry_sp = 0U;
        tail_ref.override_lr = 0U;
        tail_ref.unwind_slot = -1;
        tail_ref.full_sve = false;
        tail_ref.target_address = nullptr;
        tail_ref.slot_count = 0U;
        tail_ref.overflow_slots = nullptr;
        tail_ref.gcs_frame_fp = 0U;
        std::atomic_signal_fence(std::memory_order_acq_rel);
        slot.listener_stack.depth = next_depth;
        if (next_depth == 0U) {
          free_ext = slot.listener_stack.detach_ext_raw();
        }
        matched = true;
      }
    }
    if (free_ext != nullptr) arena::free_bytes(free_ext);
    if (matched && out_owner_slot != nullptr) *out_owner_slot = &slot;
    return matched;
  };

  if (cur_slot != nullptr && try_pop_from_slot(*cur_slot, true)) {
    return true;
  }
  if (exit_sp == 0U) return false;

  g_thread_table.active_walkers.fetch_add(1U, std::memory_order_seq_cst);
  bool found = false;
  for (size_t i = 0U; i != EngineThreadTable::kInlineCap && !found; ++i) {
    EngineThreadSlot& s = g_thread_table.inline_slots[i];
    if (&s == cur_slot || s.load_owner_tid(std::memory_order_acquire) <= 0) continue;
    found = try_pop_from_slot(s, false);
  }
  for (EngineThreadSegment* seg = g_thread_table.overflow_head.load(std::memory_order_acquire);
       seg != nullptr && !found; seg = seg->next.load(std::memory_order_acquire)) {
    for (size_t i = 0U; i != EngineThreadSegment::kCap && !found; ++i) {
      EngineThreadSlot& s = seg->slots[i];
      if (&s == cur_slot || s.load_owner_tid(std::memory_order_acquire) <= 0) continue;
      found = try_pop_from_slot(s, false);
    }
  }
  g_thread_table.active_walkers.fetch_sub(1U, std::memory_order_release);
  return found;
}

class ListenerManager {
 public:
  [[nodiscard]] int32_t attach(void* target, const yukiihook_c_invocation_listener* spec,
                               const yukiihook_c_install_options* options,
                               yukiihook_c_listener** out_handle,
                               bool skip_provider_lease = false) noexcept {
    if (out_handle != nullptr) *out_handle = nullptr;
    if (target == nullptr || spec == nullptr || out_handle == nullptr) {
      record_early_diag(options, YUKIIHOOK_C_NULL_POINTER, YUKIIHOOK_C_STAGE_VALIDATE);
      return YUKIIHOOK_C_NULL_POINTER;
    }
    uint32_t lflags = 0U;
    int32_t filter_tid = 0;
    if (!validate_listener_spec(spec, &lflags, &filter_tid)) {
      record_early_diag(options, YUKIIHOOK_C_INVALID_ARGUMENT, YUKIIHOOK_C_STAGE_VALIDATE);
      return YUKIIHOOK_C_INVALID_ARGUMENT;
    }
#if defined(__aarch64__)
    ensure_a64_vec_caps_initialized();
#endif

    ParsedOptions parsed{};
    const int32_t opt_rc = parse_install_options(options, &parsed);
    if (opt_rc != YUKIIHOOK_C_SUCCESS) return opt_rc;
    if (parsed.instrument_no_simd || parsed.chain_append || parsed.no_reentrant) {
      set_diag_result(parsed.diagnostics, YUKIIHOOK_C_INVALID_ARGUMENT, YUKIIHOOK_C_STAGE_VALIDATE);
      return YUKIIHOOK_C_INVALID_ARGUMENT;
    }
    if (parsed.follow_thunk) {
      target = resolve_target_thunk(target, parsed.penetrate_foreign_stub);
    } else {
      target = reinterpret_cast<void*>(strip_pac_insn_ptr(reinterpret_cast<uintptr_t>(target)));
    }

    reclaim_dead_and_empty_thread_segments();
    arena::LockGuard<arena::InternalMutex> lock(mutex_);
    drain_retired_locked(false);

    ListenerTargetHub* hub = hubs_;
    while (hub != nullptr && hub->target != target) hub = hub->next;

    auto* node = arena::alloc_obj<yukiihook_c_listener>();
    if (node == nullptr) {
      set_diag_result(parsed.diagnostics, YUKIIHOOK_C_OUT_OF_MEMORY,
                      YUKIIHOOK_C_STAGE_ALLOC_TRAMPOLINE);
      return YUKIIHOOK_C_OUT_OF_MEMORY;
    }
    node->id = ++next_id_;
    node->target = target;
    node->flags = lflags;
    node->target_tid = filter_tid;
    node->on_enter = spec->on_enter != nullptr
                         ? reinterpret_cast<yukiihook_c_on_enter_fn>(
                               strip_pac_insn_ptr(reinterpret_cast<uintptr_t>(spec->on_enter)))
                         : nullptr;
    node->on_leave = spec->on_leave != nullptr
                         ? reinterpret_cast<yukiihook_c_on_leave_fn>(
                               strip_pac_insn_ptr(reinterpret_cast<uintptr_t>(spec->on_leave)))
                         : nullptr;
    node->user_data = spec->user_data;

    void* const prev_caller_tramp =
        parsed.pre_publish_trampoline_slot != nullptr
            ? __atomic_load_n(parsed.pre_publish_trampoline_slot, __ATOMIC_RELAXED)
            : nullptr;
    void* const prev_caller_entry =
        parsed.pre_publish_entry_slot != nullptr
            ? __atomic_load_n(parsed.pre_publish_entry_slot, __ATOMIC_RELAXED)
            : nullptr;

    if (hub != nullptr) {
      if (hub->indeterminate) {
        arena::free_obj(node);
        set_diag_result(parsed.diagnostics, YUKIIHOOK_C_INDETERMINATE,
                        YUKIIHOOK_C_STAGE_RESERVE_TARGET);
        return YUKIIHOOK_C_INDETERMINATE;
      }
      if (chain_manager_is_target_staged_in_foreign_tx(target, hub->entry_stub)) {
        arena::free_obj(node);
        set_diag_result(parsed.diagnostics, YUKIIHOOK_C_CONCURRENT_UNSAFE,
                        YUKIIHOOK_C_STAGE_RESERVE_TARGET);
        return YUKIIHOOK_C_CONCURRENT_UNSAFE;
      }
      if (current_thread_in_transaction()) {
        if (!bind_tx_listener_rollback(target, node, false, parsed.pre_publish_trampoline_slot,
                                       prev_caller_tramp, parsed.pre_publish_entry_slot,
                                       prev_caller_entry)) {
          arena::free_obj(node);
          set_diag_result(parsed.diagnostics, YUKIIHOOK_C_OUT_OF_MEMORY,
                          YUKIIHOOK_C_STAGE_ALLOC_TRAMPOLINE);
          return YUKIIHOOK_C_OUT_OF_MEMORY;
        }
        const bool staged_in_own_tx =
            chain_manager_is_target_staged_in_current_tx(target, hub->entry_stub);
        __atomic_store_n(&node->pending_tx_commit, !staged_in_own_tx, __ATOMIC_RELAXED);
      }
      void* const hub_next = __atomic_load_n(&hub->next_callable, __ATOMIC_ACQUIRE);
      publish_pointer_slot(parsed.pre_publish_trampoline_slot,
                           reinterpret_cast<uintptr_t>(hub_next));
      publish_pointer_slot(parsed.pre_publish_entry_slot, reinterpret_cast<uintptr_t>(hub_next));
      if (listener_needs_full_simd(hub, node->flags)) {
        hub->full_simd_count.fetch_add(1U, std::memory_order_acq_rel);
      }
      if ((node->flags & YUKIIHOOK_C_LISTENER_UNIGNORABLE) != 0U) {
        const uint32_t next_unig =
            hub->unignorable_count.fetch_add(1U, std::memory_order_acq_rel) + 1U;
        chain_manager_set_unignorable_listeners(hub->target, next_unig);
      }
      __atomic_store_n(&node->next, hub->head, __ATOMIC_RELAXED);
      __atomic_store_n(&hub->head, node, __ATOMIC_RELEASE);
      if (node->on_leave != nullptr) {
        hub->on_leave_count.fetch_add(1U, std::memory_order_acq_rel);
      }
      if (parsed.diagnostics != nullptr) {
        parsed.diagnostics->resolved_target = hub->target;
        parsed.diagnostics->error = YUKIIHOOK_C_SUCCESS;
        parsed.diagnostics->stage = YUKIIHOOK_C_STAGE_NONE;
      }
      *out_handle = node;
      return YUKIIHOOK_C_SUCCESS;
    }

    hub = arena::alloc_obj<ListenerTargetHub>();
    if (hub == nullptr) {
      arena::free_obj(node);
      set_diag_result(parsed.diagnostics, YUKIIHOOK_C_OUT_OF_MEMORY,
                      YUKIIHOOK_C_STAGE_ALLOC_TRAMPOLINE);
      return YUKIIHOOK_C_OUT_OF_MEMORY;
    }
    hub->target = target;
    hub->raw_target_addr = reinterpret_cast<uintptr_t>(target) & ~uintptr_t{1};
#if defined(__arm__)
    ensure_a32_vfp_mode_initialized();
    hub->has_vfpd32 = arm32_has_vfpd32() ? 1U : 0U;
    void* disp = reinterpret_cast<void*>(yukiihook_listener_dispatch_a32);
#else
    void* disp = (process_gcs_mode() == GcsMode::kEnabledStrict)
                     ? reinterpret_cast<void*>(yukiihook_listener_dispatch_gcs_a64)
                     : reinterpret_cast<void*>(yukiihook_listener_dispatch_a64);
#endif
    TargetBounds bounds{};
    query_target_bounds(hub->raw_target_addr, &bounds);
    hub->instance_token = bounds.provider_instance_token;
    hub->is_variant_pcs = bounds.is_variant_pcs;

    bool stub_indeterminate = false;
    if (!alloc_dispatch_stub(hub, disp, &hub->entry_stub, &hub->entry_stub_pooled, true,
                             &stub_indeterminate, false, &hub->entry_stub_gen)) {
      arena::free_obj(node);
      arena::free_obj(hub);
      const int32_t rc =
          stub_indeterminate ? YUKIIHOOK_C_INDETERMINATE : YUKIIHOOK_C_NO_TRAMPOLINE_MAPPING;
      set_diag_result(parsed.diagnostics, rc, YUKIIHOOK_C_STAGE_ALLOC_TRAMPOLINE);
      return rc;
    }

    hub->head = node;
    if (listener_needs_full_simd(hub, node->flags)) {
      hub->full_simd_count.store(1U, std::memory_order_relaxed);
    }
    if ((node->flags & YUKIIHOOK_C_LISTENER_UNIGNORABLE) != 0U) {
      hub->unignorable_count.store(1U, std::memory_order_relaxed);
    }
    if (node->on_leave != nullptr) hub->on_leave_count.store(1U, std::memory_order_relaxed);

    yukiihook_c_install_options chain_opts{};
    chain_opts.struct_size = sizeof(chain_opts);
    chain_opts.flags =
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
    chain_opts.max_patch_size = parsed.max_patch_size;
    chain_opts.backend_override = &parsed.backend;
    chain_opts.pre_publish_trampoline_slot = &hub->next_callable;
    chain_opts.pre_publish_entry_slot = nullptr;
    chain_opts.diagnostics = parsed.diagnostics;

    void* next_fn = nullptr;
    const int32_t rc = chain_manager_hook(target, hub->entry_stub, false, nullptr, &chain_opts,
                                          &next_fn, nullptr, nullptr, skip_provider_lease,
                                          reinterpret_cast<void**>(&hub->chain_pin), true);
    if (rc != YUKIIHOOK_C_SUCCESS) {
      island_pool().release_slot_expected(raw_stub_ptr(hub->entry_stub), hub->entry_stub_pooled,
                                          hub->entry_stub_gen);
      chain_pin_release(hub->chain_pin);
      hub->entry_stub = nullptr;
      hub->chain_pin = nullptr;
      arena::free_obj(node);
      arena::free_obj(hub);
      return rc;
    }
    __atomic_store_n(&hub->next_callable, next_fn, __ATOMIC_RELEASE);
    if (current_thread_in_transaction()) {
      if (!bind_tx_listener_rollback(target, node, true, parsed.pre_publish_trampoline_slot,
                                     prev_caller_tramp, parsed.pre_publish_entry_slot,
                                     prev_caller_entry)) {
        node->detached_by_tid.store(static_cast<pid_t>(-1), std::memory_order_relaxed);
        node->active.store(false, std::memory_order_release);
        __atomic_store_n(&hub->head, nullptr, __ATOMIC_RELEASE);
        chain_manager_detach_unmapped(hub->target, hub->entry_stub, 0U, true);
        retire_locked(hub, node, !single_threaded_and_outside_dispatch(), true);
        set_diag_result(parsed.diagnostics, YUKIIHOOK_C_OUT_OF_MEMORY,
                        YUKIIHOOK_C_STAGE_ALLOC_TRAMPOLINE);
        return YUKIIHOOK_C_OUT_OF_MEMORY;
      }
    }
    if (parsed.pre_publish_trampoline_slot != nullptr) {
      publish_pointer_slot(parsed.pre_publish_trampoline_slot,
                           reinterpret_cast<uintptr_t>(next_fn));
    }
    if (parsed.pre_publish_entry_slot != nullptr) {
      publish_pointer_slot(parsed.pre_publish_entry_slot, reinterpret_cast<uintptr_t>(next_fn));
    }
    const uint32_t init_unig = hub->unignorable_count.load(std::memory_order_relaxed);
    if (init_unig != 0U) {
      chain_manager_set_unignorable_listeners(hub->target, init_unig);
    }
    hub->next = hubs_;
    hubs_ = hub;
    *out_handle = node;
    return YUKIIHOOK_C_SUCCESS;
  }

  void commit_tx_node(yukiihook_c_listener* handle) noexcept {
    if (handle == nullptr) return;
    arena::LockGuard<arena::InternalMutex> lock(mutex_);
    for (ListenerTargetHub* hub = hubs_; hub != nullptr; hub = hub->next) {
      for (yukiihook_c_listener* cur = hub->head; cur != nullptr; cur = cur->next) {
        if (cur == handle) {
          __atomic_store_n(&cur->pending_tx_commit, false, __ATOMIC_RELEASE);
          return;
        }
      }
    }
  }

  [[nodiscard]] bool can_detach_now(const yukiihook_c_listener* handle) noexcept {
    if (handle == nullptr) return true;
    arena::LockGuard<arena::InternalMutex> lock(mutex_);
    const ListenerTargetHub* hub = hubs_;
    const yukiihook_c_listener* cur_node = nullptr;
    while (hub != nullptr) {
      cur_node = hub->head;
      while (cur_node != nullptr && cur_node != handle) cur_node = cur_node->next;
      if (cur_node != nullptr) break;
      hub = hub->next;
    }
    if (hub == nullptr || cur_node == nullptr) return true;
    if (hub->indeterminate) return false;
    if (hub->head->next != nullptr) return true;
    return chain_manager_can_unhook_now(hub->target, hub->entry_stub, 0U);
  }

  [[nodiscard]] int32_t detach(yukiihook_c_listener* handle, uint32_t unhook_mode,
                               uintptr_t* target_addr_out = nullptr) noexcept {
    if (target_addr_out != nullptr) *target_addr_out = 0U;
    if (handle == nullptr) return YUKIIHOOK_C_NULL_POINTER;
    const bool wait_callbacks = (unhook_mode & YUKIIHOOK_C_UNHOOK_WAIT_CALLBACKS) != 0U;
    const uint32_t base_mode = unhook_mode & ~uint32_t{YUKIIHOOK_C_UNHOOK_WAIT_CALLBACKS};
    if (base_mode != YUKIIHOOK_C_UNHOOK_RESTORE_BYTES &&
        base_mode != YUKIIHOOK_C_UNHOOK_DISCARD_COW_PAGES &&
        base_mode != YUKIIHOOK_C_UNHOOK_BYPASS_ON_FOREIGN_OVERWRITE) {
      return YUKIIHOOK_C_INVALID_ARGUMENT;
    }

    prune_current_thread_unwound_frames();
    reclaim_dead_and_empty_thread_segments();
    yukiihook_c_listener* wait_node = nullptr;
    int32_t result_rc = YUKIIHOOK_C_SUCCESS;
    {
      arena::LockGuard<arena::InternalMutex> lock(mutex_);
      drain_retired_locked(false);

      ListenerTargetHub* prev_hub = nullptr;
      ListenerTargetHub* hub = hubs_;
      yukiihook_c_listener* prev_node = nullptr;
      yukiihook_c_listener* cur_node = nullptr;
      while (hub != nullptr) {
        prev_node = nullptr;
        cur_node = hub->head;
        while (cur_node != nullptr && cur_node != handle) {
          prev_node = cur_node;
          cur_node = cur_node->next;
        }
        if (cur_node != nullptr) break;
        prev_hub = hub;
        hub = hub->next;
      }
      if (hub == nullptr || cur_node == nullptr) return YUKIIHOOK_C_NOT_FOUND;
      if (chain_manager_is_target_tx_committing(hub->target)) {
        return YUKIIHOOK_C_CONCURRENT_UNSAFE;
      }
      if (target_addr_out != nullptr) {
        *target_addr_out = reinterpret_cast<uintptr_t>(cur_node->target);
      }
      const bool sync_reclaim = single_threaded_and_outside_dispatch();

      // Only allow same-thread paired on_leave continuation when detaching without WAIT_CALLBACKS
      // from inside this listener's own on_enter callback.
      const bool allow_self_leave =
          !wait_callbacks && listener_current_thread_in_node_on_enter(cur_node);
      cur_node->detached_by_tid.store(allow_self_leave ? raw_sys::sys_gettid() : 0,
                                      std::memory_order_relaxed);
      cur_node->active.store(false, std::memory_order_seq_cst);
      if (hub->head->next != nullptr) {
        yukiihook_c_listener* const next_node = cur_node->next;
        if (prev_node == nullptr)
          __atomic_store_n(&hub->head, next_node, __ATOMIC_SEQ_CST);
        else
          __atomic_store_n(&prev_node->next, next_node, __ATOMIC_SEQ_CST);
        if (cur_node->on_leave != nullptr) {
          hub->on_leave_count.fetch_sub(1U, std::memory_order_acq_rel);
        }
        if (listener_needs_full_simd(hub, cur_node->flags)) {
          hub->full_simd_count.fetch_sub(1U, std::memory_order_acq_rel);
        }
        if ((cur_node->flags & YUKIIHOOK_C_LISTENER_UNIGNORABLE) != 0U) {
          const uint32_t prev_unig =
              hub->unignorable_count.fetch_sub(1U, std::memory_order_acq_rel);
          chain_manager_set_unignorable_listeners(hub->target,
                                                  prev_unig > 0U ? (prev_unig - 1U) : 0U);
        }
        cancel_queued_tx_listener(cur_node);
        if (wait_callbacks) {
          wait_node = cur_node;
          listener_node_acquire(wait_node);
        }
        retire_locked(hub, cur_node, !sync_reclaim, false);
        result_rc = YUKIIHOOK_C_SUCCESS;
      } else {
        const int32_t rc = chain_manager_unhook(hub->target, hub->entry_stub, 0U, base_mode);
        if (rc != YUKIIHOOK_C_SUCCESS) {
          if (rc == YUKIIHOOK_C_INDETERMINATE) {
            hub->indeterminate = true;
            __atomic_store_n(&hub->head, nullptr, __ATOMIC_RELEASE);
            if (cur_node->on_leave != nullptr) {
              hub->on_leave_count.fetch_sub(1U, std::memory_order_acq_rel);
            }
            if (listener_needs_full_simd(hub, cur_node->flags)) {
              hub->full_simd_count.fetch_sub(1U, std::memory_order_acq_rel);
            }
            if ((cur_node->flags & YUKIIHOOK_C_LISTENER_UNIGNORABLE) != 0U) {
              const uint32_t prev_unig =
                  hub->unignorable_count.fetch_sub(1U, std::memory_order_acq_rel);
              chain_manager_set_unignorable_listeners(hub->target,
                                                      prev_unig > 0U ? (prev_unig - 1U) : 0U);
            }
            cancel_queued_tx_listener(cur_node);
            if (wait_callbacks) {
              wait_node = cur_node;
              listener_node_acquire(wait_node);
            }
            retire_locked(hub, cur_node, !sync_reclaim, false);
            result_rc = rc;
          } else {
            cur_node->detached_by_tid.store(0, std::memory_order_relaxed);
            cur_node->active.store(true, std::memory_order_release);
            return rc;
          }
        } else {
          chain_manager_set_unignorable_listeners(hub->target, 0U);
          if (prev_hub == nullptr)
            hubs_ = hub->next;
          else
            prev_hub->next = hub->next;
          cancel_queued_tx_listener(cur_node);
          if (wait_callbacks) {
            wait_node = cur_node;
            listener_node_acquire(wait_node);
          }
          retire_locked(hub, cur_node, !sync_reclaim, true);
          result_rc = YUKIIHOOK_C_SUCCESS;
        }
      }
    }
    if (wait_node != nullptr) {
      wait_for_listener_callbacks(wait_node);
      listener_node_release(wait_node);
      drain_retired(false);
    }
    return result_rc;
  }

  void detach_unmapped(yukiihook_c_listener* handle, bool restore_if_installed = false,
                       void* target_hint = nullptr) noexcept {
    if (handle == nullptr && target_hint == nullptr) return;
    reclaim_dead_and_empty_thread_segments();
    arena::LockGuard<arena::InternalMutex> lock(mutex_);
    drain_retired_locked(false);

    ListenerTargetHub* prev_hub = nullptr;
    ListenerTargetHub* hub = hubs_;
    yukiihook_c_listener* prev_node = nullptr;
    yukiihook_c_listener* cur_node = nullptr;
    if (handle != nullptr) {
      while (hub != nullptr) {
        prev_node = nullptr;
        cur_node = hub->head;
        while (cur_node != nullptr && cur_node != handle) {
          prev_node = cur_node;
          cur_node = cur_node->next;
        }
        if (cur_node != nullptr) break;
        prev_hub = hub;
        hub = hub->next;
      }
    } else {
      hub = nullptr;
    }
    if (hub == nullptr || cur_node == nullptr) {
      if (target_hint != nullptr) {
        void* const norm_hint =
            reinterpret_cast<void*>(strip_pac_insn_ptr(reinterpret_cast<uintptr_t>(target_hint)));
        ListenerTargetHub* p = nullptr;
        ListenerTargetHub* h = hubs_;
        while (h != nullptr) {
          if (h->head == nullptr && h->target == norm_hint) {
            const bool sync_reclaim = single_threaded_and_outside_dispatch();
            chain_manager_detach_unmapped(h->target, h->entry_stub, 0U, restore_if_installed);
            if (p == nullptr)
              hubs_ = h->next;
            else
              p->next = h->next;
            retire_locked(h, nullptr, !sync_reclaim, true);
            break;
          }
          p = h;
          h = h->next;
        }
      }
      return;
    }
    const bool sync_reclaim = single_threaded_and_outside_dispatch();

    cur_node->detached_by_tid.store(static_cast<pid_t>(-1), std::memory_order_relaxed);
    cur_node->active.store(false, std::memory_order_release);
    if (hub->head->next != nullptr) {
      yukiihook_c_listener* const next_node = cur_node->next;
      if (prev_node == nullptr)
        __atomic_store_n(&hub->head, next_node, __ATOMIC_RELEASE);
      else
        __atomic_store_n(&prev_node->next, next_node, __ATOMIC_RELEASE);
      if (cur_node->on_leave != nullptr) {
        hub->on_leave_count.fetch_sub(1U, std::memory_order_acq_rel);
      }
      if (listener_needs_full_simd(hub, cur_node->flags)) {
        hub->full_simd_count.fetch_sub(1U, std::memory_order_acq_rel);
      }
      if ((cur_node->flags & YUKIIHOOK_C_LISTENER_UNIGNORABLE) != 0U) {
        const uint32_t prev_unig = hub->unignorable_count.fetch_sub(1U, std::memory_order_acq_rel);
        chain_manager_set_unignorable_listeners(hub->target,
                                                prev_unig > 0U ? (prev_unig - 1U) : 0U);
      }
      cancel_queued_tx_listener(cur_node);
      retire_locked(hub, cur_node, !sync_reclaim, false);
      return;
    }

    cancel_queued_tx_listener(cur_node);
    chain_manager_set_unignorable_listeners(hub->target, 0U);
    chain_manager_detach_unmapped(hub->target, hub->entry_stub, 0U, restore_if_installed);
    if (prev_hub == nullptr)
      hubs_ = hub->next;
    else
      prev_hub->next = hub->next;
    retire_locked(hub, cur_node, !sync_reclaim, true);
  }

  void purge_unmapped_orphans_in_range(uint64_t instance_token, uintptr_t start,
                                       uintptr_t end) noexcept {
    arena::LockGuard<arena::InternalMutex> lock(mutex_);
    drain_retired_locked(false);
    const bool sync_reclaim = single_threaded_and_outside_dispatch();
    ListenerTargetHub* prev = nullptr;
    ListenerTargetHub* cur = hubs_;
    while (cur != nullptr) {
      ListenerTargetHub* next = cur->next;
      const bool in_img =
          (instance_token != 0U && cur->instance_token == instance_token) ||
          (start < end && cur->raw_target_addr >= start && cur->raw_target_addr < end);
      if (in_img && cur->head == nullptr) {
        if (prev == nullptr)
          hubs_ = next;
        else
          prev->next = next;
        (void)chain_manager_detach_unmapped(cur->target, cur->entry_stub, 0U, false);
        retire_locked(cur, nullptr, !sync_reclaim, true);
      } else {
        prev = cur;
      }
      cur = next;
    }
  }

  void abandon(yukiihook_c_listener* handle) noexcept {
    if (handle == nullptr) return;
    prune_current_thread_unwound_frames();
    reclaim_dead_and_empty_thread_segments();
    arena::LockGuard<arena::InternalMutex> lock(mutex_);
    drain_retired_locked(false);
    ListenerTargetHub* prev_hub = nullptr;
    ListenerTargetHub* hub = hubs_;
    yukiihook_c_listener* prev_node = nullptr;
    yukiihook_c_listener* cur_node = nullptr;
    while (hub != nullptr) {
      prev_node = nullptr;
      cur_node = hub->head;
      while (cur_node != nullptr && cur_node != handle) {
        prev_node = cur_node;
        cur_node = cur_node->next;
      }
      if (cur_node != nullptr) break;
      prev_hub = hub;
      hub = hub->next;
    }
    if (hub == nullptr || cur_node == nullptr) return;
    cur_node->detached_by_tid.store(static_cast<pid_t>(-1), std::memory_order_relaxed);
    cur_node->active.store(false, std::memory_order_release);
    yukiihook_c_listener* const next_node = cur_node->next;
    if (prev_node == nullptr)
      __atomic_store_n(&hub->head, next_node, __ATOMIC_RELEASE);
    else
      __atomic_store_n(&prev_node->next, next_node, __ATOMIC_RELEASE);
    if (cur_node->on_leave != nullptr) {
      hub->on_leave_count.fetch_sub(1U, std::memory_order_acq_rel);
    }
    if (listener_needs_full_simd(hub, cur_node->flags)) {
      hub->full_simd_count.fetch_sub(1U, std::memory_order_acq_rel);
    }
    if ((cur_node->flags & YUKIIHOOK_C_LISTENER_UNIGNORABLE) != 0U) {
      const uint32_t prev_unig = hub->unignorable_count.fetch_sub(1U, std::memory_order_acq_rel);
      chain_manager_set_unignorable_listeners(hub->target, prev_unig > 0U ? (prev_unig - 1U) : 0U);
    }
    disarm_abandoned_tx_listener_pre_slots(cur_node);
    cancel_queued_tx_listener(cur_node);
    if (hub->head == nullptr &&
        chain_manager_detach_if_staged_in_tx(hub->target, hub->entry_stub)) {
      const bool sync_reclaim = single_threaded_and_outside_dispatch();
      if (prev_hub == nullptr)
        hubs_ = hub->next;
      else
        prev_hub->next = hub->next;
      retire_locked(hub, cur_node, !sync_reclaim, true);
      return;
    }
    retire_locked(hub, cur_node, !single_threaded_and_outside_dispatch(), false);
  }

  [[nodiscard]] bool is_tx_indeterminate(const yukiihook_c_listener* handle) noexcept {
    if (handle == nullptr) return false;
    arena::LockGuard<arena::InternalMutex> lock(mutex_);
    for (ListenerTargetHub* hub = hubs_; hub != nullptr; hub = hub->next) {
      for (yukiihook_c_listener* cur = hub->head; cur != nullptr; cur = cur->next) {
        if (cur == handle) {
          return cur->tx_indeterminate.load(std::memory_order_acquire);
        }
      }
    }
    return false;
  }

  void snapshot_hub_listeners(ListenerTargetHub* hub, bool only_unignorable, bool saved_full_simd,
                              int32_t current_tid, ListenerSnapshotItem* inline_list,
                              size_t inline_cap, ListenerSnapshotItem** heap_out,
                              size_t* heap_cap_out, const ListenerSnapshotItem** active_list_out,
                              size_t* out_count, bool* any_on_leave_out) noexcept {
    *heap_out = nullptr;
    *heap_cap_out = 0U;
    *active_list_out = inline_list;
    *out_count = 0U;
    *any_on_leave_out = false;
    if (hub == nullptr || inline_list == nullptr || inline_cap == 0U) return;
    auto eligible = [&](const yukiihook_c_listener* item) noexcept -> bool {
      if (!item->active.load(std::memory_order_acquire)) return false;
      if (__atomic_load_n(&item->pending_tx_commit, __ATOMIC_ACQUIRE)) return false;
      if (only_unignorable && (item->flags & YUKIIHOOK_C_LISTENER_UNIGNORABLE) == 0U) return false;
      if (!saved_full_simd && listener_needs_full_simd(hub, item->flags)) return false;
      if ((item->flags & YUKIIHOOK_C_LISTENER_FILTER_TID) != 0U &&
          item->target_tid != current_tid) {
        return false;
      }
      return true;
    };
    yukiihook_c_listener* n = __atomic_load_n(&hub->head, __ATOMIC_SEQ_CST);
    for (; n != nullptr && *out_count < inline_cap;
         n = __atomic_load_n(&n->next, __ATOMIC_SEQ_CST)) {
      if (!eligible(n)) continue;
      if (n->on_leave != nullptr) *any_on_leave_out = true;
      inline_list[*out_count] = {n, n->on_enter, n->on_leave, n->user_data, n->flags};
      ++(*out_count);
    }
    if (n == nullptr) return;
    size_t extra = 0U;
    for (yukiihook_c_listener* p = n; p != nullptr;
         p = __atomic_load_n(&p->next, __ATOMIC_ACQUIRE)) {
      if (!eligible(p)) continue;
      ++extra;
    }
    if (extra == 0U) return;
    size_t cap = inline_cap + extra;
    auto* heap =
        static_cast<ListenerSnapshotItem*>(arena::alloc_bytes(cap * sizeof(ListenerSnapshotItem)));
    if (heap == nullptr) return;
    raw_sys::raw_copy_bytes(heap, inline_list, inline_cap * sizeof(ListenerSnapshotItem));
    size_t idx = inline_cap;
    for (yukiihook_c_listener* p = n; p != nullptr;
         p = __atomic_load_n(&p->next, __ATOMIC_ACQUIRE)) {
      if (!eligible(p)) continue;
      if (idx == cap) {
        const size_t new_cap = cap * 2U;
        auto* grown = static_cast<ListenerSnapshotItem*>(
            arena::alloc_bytes(new_cap * sizeof(ListenerSnapshotItem)));
        if (grown == nullptr) break;
        raw_sys::raw_copy_bytes(grown, heap, idx * sizeof(ListenerSnapshotItem));
        arena::free_bytes(heap);
        heap = grown;
        cap = new_cap;
      }
      if (p->on_leave != nullptr) *any_on_leave_out = true;
      heap[idx++] = {p, p->on_enter, p->on_leave, p->user_data, p->flags};
    }
    *heap_out = heap;
    *heap_cap_out = cap;
    *active_list_out = heap;
    *out_count = idx;
  }

  [[nodiscard]] int32_t attach_on_standalone_hub(ListenerTargetHub* hub,
                                                 const yukiihook_c_invocation_listener* spec,
                                                 yukiihook_c_listener** out_handle) noexcept {
    if (out_handle != nullptr) *out_handle = nullptr;
    if (hub == nullptr || spec == nullptr || out_handle == nullptr) return YUKIIHOOK_C_NULL_POINTER;
    uint32_t lflags = 0U;
    int32_t filter_tid = 0;
    if (!validate_listener_spec(spec, &lflags, &filter_tid)) {
      return YUKIIHOOK_C_INVALID_ARGUMENT;
    }
#if defined(__aarch64__)
    ensure_a64_vec_caps_initialized();
#endif

    reclaim_dead_and_empty_thread_segments();
    arena::LockGuard<arena::InternalMutex> lock(mutex_);
    drain_retired_locked(false);
    if (hub->standalone_retired) return YUKIIHOOK_C_INVALID_ARGUMENT;
    auto* node = arena::alloc_obj<yukiihook_c_listener>();
    if (node == nullptr) return YUKIIHOOK_C_OUT_OF_MEMORY;
    node->id = ++next_id_;
    node->target = hub->target;
    node->flags = lflags;
    node->target_tid = filter_tid;
    node->on_enter = spec->on_enter != nullptr
                         ? reinterpret_cast<yukiihook_c_on_enter_fn>(
                               strip_pac_insn_ptr(reinterpret_cast<uintptr_t>(spec->on_enter)))
                         : nullptr;
    node->on_leave = spec->on_leave != nullptr
                         ? reinterpret_cast<yukiihook_c_on_leave_fn>(
                               strip_pac_insn_ptr(reinterpret_cast<uintptr_t>(spec->on_leave)))
                         : nullptr;
    node->user_data = spec->user_data;
    if (listener_needs_full_simd(hub, node->flags)) {
      hub->full_simd_count.fetch_add(1U, std::memory_order_acq_rel);
    }
    if ((node->flags & YUKIIHOOK_C_LISTENER_UNIGNORABLE) != 0U) {
      hub->unignorable_count.fetch_add(1U, std::memory_order_acq_rel);
    }
    __atomic_store_n(&node->next, hub->head, __ATOMIC_RELAXED);
    __atomic_store_n(&hub->head, node, __ATOMIC_RELEASE);
    if (node->on_leave != nullptr) {
      hub->on_leave_count.fetch_add(1U, std::memory_order_acq_rel);
    }
    *out_handle = node;
    return YUKIIHOOK_C_SUCCESS;
  }

  [[nodiscard]] int32_t detach_from_standalone_hub(ListenerTargetHub* hub,
                                                   yukiihook_c_listener* handle) noexcept {
    if (hub == nullptr || handle == nullptr) return YUKIIHOOK_C_NULL_POINTER;
    prune_current_thread_unwound_frames();
    reclaim_dead_and_empty_thread_segments();
    arena::LockGuard<arena::InternalMutex> lock(mutex_);
    drain_retired_locked(false);
    yukiihook_c_listener* prev = nullptr;
    yukiihook_c_listener* cur = hub->head;
    while (cur != nullptr && cur != handle) {
      prev = cur;
      cur = cur->next;
    }
    if (cur == nullptr) return YUKIIHOOK_C_NOT_FOUND;
    // Standalone slot remove_listener() has no WAIT_CALLBACKS mode, so detaching inside on_enter
    // suppresses paired on_leave to keep post-remove user_data teardown safe.
    cur->detached_by_tid.store(static_cast<pid_t>(-1), std::memory_order_relaxed);
    cur->active.store(false, std::memory_order_release);
    yukiihook_c_listener* const next_node = cur->next;
    if (prev == nullptr)
      __atomic_store_n(&hub->head, next_node, __ATOMIC_RELEASE);
    else
      __atomic_store_n(&prev->next, next_node, __ATOMIC_RELEASE);
    if (cur->on_leave != nullptr) {
      hub->on_leave_count.fetch_sub(1U, std::memory_order_acq_rel);
    }
    if (listener_needs_full_simd(hub, cur->flags)) {
      hub->full_simd_count.fetch_sub(1U, std::memory_order_acq_rel);
    }
    if ((cur->flags & YUKIIHOOK_C_LISTENER_UNIGNORABLE) != 0U) {
      hub->unignorable_count.fetch_sub(1U, std::memory_order_acq_rel);
    }
    retire_locked(hub, cur, !single_threaded_and_outside_dispatch(), false);
    return YUKIIHOOK_C_SUCCESS;
  }

  void retire_standalone_hub(ListenerTargetHub* hub) noexcept {
    if (hub == nullptr) return;
    prune_current_thread_unwound_frames();
    reclaim_dead_and_empty_thread_segments();
    arena::LockGuard<arena::InternalMutex> lock(mutex_);
    drain_retired_locked(false);
    hub->standalone_retired = true;
    const bool defer = !single_threaded_and_outside_dispatch();
    yukiihook_c_listener* cur = hub->head;
    __atomic_store_n(&hub->head, nullptr, __ATOMIC_RELEASE);
    hub->on_leave_count.store(0U, std::memory_order_release);
    hub->full_simd_count.store(0U, std::memory_order_release);
    hub->unignorable_count.store(0U, std::memory_order_release);
    while (cur != nullptr) {
      yukiihook_c_listener* next = cur->next;
      cur->detached_by_tid.store(static_cast<pid_t>(-1), std::memory_order_relaxed);
      cur->active.store(false, std::memory_order_release);
      retire_locked(hub, cur, defer, false);
      cur = next;
    }
    retire_locked(hub, nullptr, defer, true);
  }

  void drain_retired(bool force) noexcept {
    arena::LockGuard<arena::InternalMutex> lock(mutex_);
    drain_retired_locked(force);
  }

  [[nodiscard]] bool has_active_calls_in_range(uint64_t instance_token, uintptr_t start,
                                               uintptr_t end) noexcept {
    arena::LockGuard<arena::InternalMutex> lock(mutex_);
    for (const ListenerTargetHub* h = hubs_; h != nullptr; h = h->next) {
      if (h->active_calls.load(std::memory_order_acquire) == 0U) continue;
      if ((instance_token != 0U && h->instance_token == instance_token) ||
          (start < end && h->raw_target_addr >= start && h->raw_target_addr < end)) {
        return true;
      }
    }
    for (const RetiredListener* r = retired_head_; r != nullptr; r = r->next) {
      if (r->hub == nullptr || r->hub->active_calls.load(std::memory_order_acquire) == 0U) continue;
      if ((instance_token != 0U && r->hub->instance_token == instance_token) ||
          (start < end && r->hub->raw_target_addr >= start && r->hub->raw_target_addr < end)) {
        return true;
      }
    }
    return false;
  }

  [[nodiscard]] bool idle() noexcept {
    reclaim_dead_and_empty_thread_segments();
    arena::LockGuard<arena::InternalMutex> lock(mutex_);
    drain_retired_locked(false);
    return draining_in_progress_ == 0U && hubs_ == nullptr && retired_head_ == nullptr;
  }

  [[nodiscard]] bool has_active_hubs() noexcept {
    arena::LockGuard<arena::InternalMutex> lock(mutex_);
    return hubs_ != nullptr;
  }

  [[nodiscard]] bool strictly_empty() noexcept {
    arena::LockGuard<arena::InternalMutex> lock(mutex_);
    return draining_in_progress_ == 0U && hubs_ == nullptr && retired_head_ == nullptr;
  }

 private:
  struct RetiredListener {
    ListenerTargetHub* hub = nullptr;
    yukiihook_c_listener* node = nullptr;
    uint64_t ready_ns = 0;
    RetiredListener* next = nullptr;
  };

  void retire_locked(ListenerTargetHub* hub, yukiihook_c_listener* node, bool defer,
                     bool take_hub_ref) noexcept {
    const uint32_t mode = alloc_detail::current_reclaim_mode();
    const bool manual_only =
        mode == YUKIIHOOK_C_RECLAIM_MANUAL_ONLY || mode == YUKIIHOOK_C_RECLAIM_NEVER;
    if (!defer && !manual_only) {
      std::atomic_thread_fence(std::memory_order_seq_cst);
    }
    const bool hub_busy = hub != nullptr && hub->active_calls.load(std::memory_order_acquire) != 0U;
    const bool node_busy =
        node != nullptr && node->active_callbacks.load(std::memory_order_acquire) != 0U;
    if (!defer && !manual_only && !hub_busy && !node_busy) {
      listener_node_release(node);
      if (hub != nullptr && take_hub_ref) hub_release(hub);
      return;
    }
    auto* r = arena::alloc_obj<RetiredListener>();
    if (r == nullptr) {
      return;
    }
    if (hub != nullptr && !take_hub_ref) hub_acquire(hub);
    r->hub = hub;
    r->node = node;
    r->ready_ns =
        manual_only
            ? UINT64_MAX
            : (!defer ? 0ULL
                      : alloc_detail::ready_ns_after(alloc_detail::current_reclaim_grace_ns()));
    r->next = retired_head_;
    retired_head_ = r;
  }

  [[nodiscard]] static bool retired_listener_ready(const RetiredListener* r, uint64_t now,
                                                   bool force) noexcept {
    const bool time_ok = force || (r->ready_ns != UINT64_MAX && now >= r->ready_ns);
    const bool calls_done =
        (r->hub == nullptr || r->hub->active_calls.load(std::memory_order_seq_cst) == 0U) &&
        (r->node == nullptr || r->node->active_callbacks.load(std::memory_order_seq_cst) == 0U);
    return time_ok && calls_done;
  }

  [[nodiscard]] __attribute__((noinline)) bool verify_peer_listener_guards_locked(
      RetiredListener* const* batch, size_t batch_count) noexcept {
    constexpr size_t kRangeCap = 64U;
    quiesce_detail::GuardRange ranges[kRangeCap]{};
    size_t range_count = 0U;
    bool need_listener_dispatch = false;
    bool overflowed = false;
    for (size_t i = 0U; i != batch_count; ++i) {
      const RetiredListener* r = batch[i];
      if (r->hub != nullptr || r->node != nullptr) need_listener_dispatch = true;
      if (r->hub != nullptr &&
          !append_stub_guard_range(r->hub->entry_stub, 64U, ranges, &range_count, kRangeCap)) {
        overflowed = true;
        break;
      }
    }
    if (!overflowed && need_listener_dispatch) {
      if (!append_dispatch_guard_ranges(false, true, false, ranges, &range_count, kRangeCap)) {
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

  void drain_retired_locked(bool force) noexcept {
    if (alloc_detail::current_reclaim_mode() == YUKIIHOOK_C_RECLAIM_NEVER) return;
    if (force) {
      while (draining_in_progress_ != 0U) {
        mutex_.unlock();
        raw_sys::sys_sched_yield();
        mutex_.lock();
      }
    }
    if (retired_head_ == nullptr) return;
    const uint64_t now = force ? UINT64_MAX : alloc_detail::monotonic_ns();
    const bool need_mt_quiesce = !single_threaded_process() &&
                                 !detail::is_thread_batch_quiesced() &&
                                 detail::active_backend_allows_userspace_quiesce();
    for (;;) {
      constexpr size_t kBatchCap = 32U;
      RetiredListener* batch[kBatchCap]{};
      size_t batch_count = 0U;

      RetiredListener* prev = nullptr;
      RetiredListener* cur = retired_head_;
      while (cur != nullptr) {
        RetiredListener* next = cur->next;
        if (batch_count < kBatchCap && retired_listener_ready(cur, now, force)) {
          if (prev != nullptr)
            prev->next = next;
          else
            retired_head_ = next;
          cur->next = nullptr;
          batch[batch_count++] = cur;
        } else {
          prev = cur;
        }
        cur = next;
      }
      if (batch_count == 0U) break;

      bool deferred_peer_busy = false;
      if (need_mt_quiesce) {
        if (!verify_peer_listener_guards_locked(batch, batch_count)) {
          deferred_peer_busy = true;
          size_t safe_count = 0U;
          if (batch_count == 1U) {
            batch[0]->next = retired_head_;
            retired_head_ = batch[0];
          } else {
            for (size_t i = 0U; i != batch_count; ++i) {
              if (verify_peer_listener_guards_locked(&batch[i], 1U)) {
                batch[safe_count++] = batch[i];
              } else {
                batch[i]->next = retired_head_;
                retired_head_ = batch[i];
              }
            }
          }
          batch_count = safe_count;
          if (batch_count == 0U) break;
        }
      }

      for (size_t i = 0U; i != batch_count; ++i) {
        RetiredListener* r = batch[i];
        if (retired_listener_ready(r, now, force)) {
          listener_node_release(r->node);
          hub_release(r->hub);
          arena::free_obj(r);
        } else {
          r->next = retired_head_;
          retired_head_ = r;
        }
      }
      if (deferred_peer_busy) break;
    }
  }

 public:
  void sanitize_after_fork_child() noexcept {
    mutex_.reset_after_fork();
    draining_in_progress_ = 0U;
    for (ListenerTargetHub* h = hubs_; h != nullptr; h = h->next) {
      h->active_calls.store(0U, std::memory_order_relaxed);
      if (h->chain_pin != nullptr) {
        h->chain_pin->active_calls.store(0U, std::memory_order_relaxed);
      }
      for (yukiihook_c_listener* n = h->head; n != nullptr; n = n->next) {
        n->active_callbacks.store(0U, std::memory_order_relaxed);
      }
    }
    for (RetiredListener* r = retired_head_; r != nullptr; r = r->next) {
      if (r->hub != nullptr) {
        r->hub->active_calls.store(0U, std::memory_order_relaxed);
        if (r->hub->chain_pin != nullptr) {
          r->hub->chain_pin->active_calls.store(0U, std::memory_order_relaxed);
        }
      }
      if (r->node != nullptr) {
        r->node->active_callbacks.store(0U, std::memory_order_relaxed);
        r->node->detached_by_tid.store(static_cast<pid_t>(-1), std::memory_order_relaxed);
      }
    }
  }

 private:
  arena::InternalMutex mutex_{};
  ListenerTargetHub* hubs_ = nullptr;
  RetiredListener* retired_head_ = nullptr;
  uint32_t draining_in_progress_ = 0U;
  uint64_t next_id_ = 0U;
};

static_assert(std::is_trivially_destructible_v<ListenerManager>,
              "ListenerManager must remain trivially destructible");

ListenerManager& listener_manager() noexcept {
  static ListenerManager manager;
  return manager;
}

void listener_manager_detach_unmapped(yukiihook_c_listener* handle, bool restore_if_installed,
                                      void* target_hint) noexcept {
  listener_manager().detach_unmapped(handle, restore_if_installed, target_hint);
}
void listener_manager_commit_tx_node(yukiihook_c_listener* handle) noexcept {
  listener_manager().commit_tx_node(handle);
}
void listener_manager_purge_unmapped_orphans_in_range(uint64_t instance_token, uintptr_t start,
                                                      uintptr_t end) noexcept {
  listener_manager().purge_unmapped_orphans_in_range(instance_token, start, end);
}
bool listener_manager_has_active_calls_in_range(uint64_t instance_token, uintptr_t start,
                                                uintptr_t end) noexcept {
  return listener_manager().has_active_calls_in_range(instance_token, start, end);
}
bool listener_manager_can_detach_now(const yukiihook_c_listener* handle) noexcept {
  return listener_manager().can_detach_now(handle);
}
void listener_manager_drain_retired(bool force) noexcept {
  listener_manager().drain_retired(force);
}
bool listener_manager_idle() noexcept { return listener_manager().idle(); }
bool listener_manager_has_active_hubs() noexcept { return listener_manager().has_active_hubs(); }
bool listener_manager_strictly_empty() noexcept { return listener_manager().strictly_empty(); }
void listener_manager_sanitize_after_fork_child() noexcept {
  listener_manager().sanitize_after_fork_child();
}
int32_t listener_manager_attach_standalone(ListenerTargetHub* hub,
                                           const yukiihook_c_invocation_listener* spec,
                                           yukiihook_c_listener** out_listener) noexcept {
  return listener_manager().attach_on_standalone_hub(hub, spec, out_listener);
}
int32_t listener_manager_detach_standalone(ListenerTargetHub* hub,
                                           yukiihook_c_listener* listener) noexcept {
  return listener_manager().detach_from_standalone_hub(hub, listener);
}
void listener_manager_retire_standalone(ListenerTargetHub* hub) noexcept {
  listener_manager().retire_standalone_hub(hub);
}
#else
void listener_manager_detach_unmapped(yukiihook_c_listener*, bool, void*) noexcept {}
void listener_manager_commit_tx_node(yukiihook_c_listener*) noexcept {}
void listener_manager_purge_unmapped_orphans_in_range(uint64_t, uintptr_t, uintptr_t) noexcept {}
bool listener_manager_has_active_calls_in_range(uint64_t, uintptr_t, uintptr_t) noexcept {
  return false;
}
bool listener_manager_can_detach_now(const yukiihook_c_listener*) noexcept { return true; }
void listener_manager_drain_retired(bool) noexcept {}
bool listener_manager_idle() noexcept { return true; }
bool listener_manager_has_active_hubs() noexcept { return false; }
bool listener_manager_strictly_empty() noexcept { return true; }
void listener_manager_sanitize_after_fork_child() noexcept {}
int32_t listener_manager_attach_standalone(ListenerTargetHub*,
                                           const yukiihook_c_invocation_listener*,
                                           yukiihook_c_listener** out_listener) noexcept {
  if (out_listener != nullptr) *out_listener = nullptr;
  return YUKIIHOOK_C_FEATURE_DISABLED;
}
int32_t listener_manager_detach_standalone(ListenerTargetHub*, yukiihook_c_listener*) noexcept {
  return YUKIIHOOK_C_FEATURE_DISABLED;
}
void listener_manager_retire_standalone(ListenerTargetHub*) noexcept {}
#endif
#endif

#if YUKIIHOOK_ENABLE_LISTENER
struct FallbackInvStack {
  static constexpr uint32_t kCap = 8U;
  ActiveInvocationFrame frames[kCap]{};
  uint32_t depth = 0U;
};

static_assert(std::is_trivially_destructible_v<FallbackInvStack>,
              "FallbackInvStack must remain trivially destructible");

inline void cleanup_fallback_inv_stack(FallbackInvStack& st) noexcept {
  const uint32_t depth = st.depth < FallbackInvStack::kCap ? st.depth : FallbackInvStack::kCap;
  for (uint32_t i = 0U; i < depth; ++i) {
    if (st.frames[i].listener_node != nullptr) {
      st.frames[i].listener_node->active_callbacks.fetch_sub(1U, std::memory_order_release);
    }
    st.frames[i] = {};
  }
  st.depth = 0U;
}

zero_tls::ThreadTable<FallbackInvStack, 64U, cleanup_fallback_inv_stack>&
tls_fallback_inv_table() noexcept {
  static zero_tls::ThreadTable<FallbackInvStack, 64U, cleanup_fallback_inv_stack> table;
  return table;
}
#endif

#if defined(__aarch64__) || defined(__arm__)
void listener_prune_tls_fallback_invocation(EngineThreadSlot& tslot,
                                            uintptr_t current_sp) noexcept {
#if YUKIIHOOK_ENABLE_LISTENER
  if (FallbackInvStack* st = tls_fallback_inv_table().find_current()) {
    while (st->depth != 0U) {
      const ActiveInvocationFrame& top = st->frames[st->depth - 1U];
      if (!is_frame_sp_unwound(tslot, top.frame_sp, current_sp)) break;
      yukiihook_c_listener* lnode = top.listener_node;
      st->frames[st->depth - 1U] = {};
      std::atomic_signal_fence(std::memory_order_acq_rel);
      --st->depth;
      if (lnode != nullptr) {
        lnode->active_callbacks.fetch_sub(1U, std::memory_order_release);
      }
    }
  }
#else
  (void)tslot;
  (void)current_sp;
#endif
}

void listener_prune_peer_tls_fallback_invocation(pid_t peer_tid, EngineThreadSlot& peer_slot,
                                                 uintptr_t peer_sp) noexcept {
#if YUKIIHOOK_ENABLE_LISTENER
  if (peer_tid <= 0 || peer_sp == 0U) return;
  tls_fallback_inv_table().for_each_live_slot([&](pid_t slot_tid, FallbackInvStack& st) noexcept {
    if (slot_tid != peer_tid) return;
    while (st.depth != 0U) {
      const uint32_t idx = st.depth - 1U;
      if (idx >= FallbackInvStack::kCap) {
        st.depth = FallbackInvStack::kCap;
        continue;
      }
      const ActiveInvocationFrame& top = st.frames[idx];
      if (top.frame_sp == 0U || !is_frame_sp_unwound(peer_slot, top.frame_sp, peer_sp)) break;
      yukiihook_c_listener* lnode = top.listener_node;
      st.frames[idx] = {};
      std::atomic_signal_fence(std::memory_order_acq_rel);
      st.depth = idx;
      if (lnode != nullptr) {
        lnode->active_callbacks.fetch_sub(1U, std::memory_order_release);
      }
    }
  });
#else
  (void)peer_tid;
  (void)peer_slot;
  (void)peer_sp;
#endif
}

uint32_t listener_count_tls_fallback_callbacks(const yukiihook_c_listener* node) noexcept {
#if YUKIIHOOK_ENABLE_LISTENER
  if (node == nullptr) return 0U;
  uint32_t cnt = 0U;
  if (const FallbackInvStack* st = tls_fallback_inv_table().find_current()) {
    for (uint32_t i = 0U; i < st->depth && i < FallbackInvStack::kCap; ++i) {
      if (st->frames[i].listener_node == node) ++cnt;
    }
  }
  return cnt;
#else
  (void)node;
  return 0U;
#endif
}

void listener_reclaim_dead_tls_fallback_entries() noexcept {
#if YUKIIHOOK_ENABLE_LISTENER
  tls_fallback_inv_table().reclaim_dead_slots([](FallbackInvStack& st) noexcept {
    const uint32_t depth = st.depth < FallbackInvStack::kCap ? st.depth : FallbackInvStack::kCap;
    for (uint32_t i = 0U; i < depth; ++i) {
      if (st.frames[i].listener_node != nullptr) {
        st.frames[i].listener_node->active_callbacks.fetch_sub(1U, std::memory_order_release);
      }
      st.frames[i] = {};
    }
    st.depth = 0U;
  });
#endif
}

bool listener_trim_idle_tls(bool single_threaded) noexcept {
#if YUKIIHOOK_ENABLE_LISTENER
  return tls_fallback_inv_table().trim_idle_storage_if(
      single_threaded, [](const FallbackInvStack& st) noexcept { return st.depth == 0U; });
#else
  (void)single_threaded;
  return true;
#endif
}

void listener_sanitize_tls_fallback_after_fork_child(pid_t parent_tid) noexcept {
#if YUKIIHOOK_ENABLE_LISTENER
  FallbackInvStack saved{};
  if (const FallbackInvStack* src =
          tls_fallback_inv_table().find_by_parent_tid_for_fork_child(parent_tid)) {
    saved = *src;
  }
  tls_fallback_inv_table().reset_all_after_fork_child(false);
  if (saved.depth != 0U) {
    if (FallbackInvStack* dst = tls_fallback_inv_table().get_or_create()) {
      *dst = saved;
    }
    for (uint32_t i = 0U; i < saved.depth && i < FallbackInvStack::kCap; ++i) {
      if (saved.frames[i].listener_node != nullptr) {
        saved.frames[i].listener_node->active_callbacks.fetch_add(1U, std::memory_order_relaxed);
      }
    }
  }
#else
  (void)parent_tid;
#endif
}

bool listener_current_thread_in_node_on_enter(const yukiihook_c_listener* node) noexcept {
#if YUKIIHOOK_ENABLE_LISTENER
  if (node == nullptr) return false;
  if (const EngineThreadSlot* tslot = find_current_thread_slot()) {
    for (const ActiveInvocationOverflowNode* ov = tslot->active_inv_stack.overflow_top;
         ov != nullptr; ov = ov->prev) {
      if (ov->frame.listener_node == node && ov->frame.in_on_enter) return true;
    }
    for (uint32_t i = tslot->active_inv_stack.depth; i != 0U; --i) {
      const ActiveInvocationFrame& f = tslot->active_inv_stack.frames[i - 1U];
      if (f.listener_node == node && f.in_on_enter) return true;
    }
  }
  if (const FallbackInvStack* st = tls_fallback_inv_table().find_current()) {
    for (uint32_t i = st->depth; i != 0U; --i) {
      const ActiveInvocationFrame& f = st->frames[i - 1U];
      if (f.listener_node == node && f.in_on_enter) return true;
    }
  }
  return false;
#else
  (void)node;
  return false;
#endif
}
#endif

}  // namespace yukiihook::detail::engine_internal

namespace yukiihook::detail {
using namespace engine_internal;

#if YUKIIHOOK_ENABLE_LISTENER
namespace {

struct ScopedActiveInvocation {
  EngineThreadSlot* tslot = nullptr;
  FallbackInvStack* fallback_stack = nullptr;
  ActiveInvocationOverflowNode* overflow_node = nullptr;
  yukiihook_c_listener* tracked_node = nullptr;
  bool used_slot = false;
  bool used_fallback = false;

  ScopedActiveInvocation(EngineThreadSlot* ts, const yukiihook_c_invocation_context* pub,
                         bool* skip_flag, bool in_enter, uintptr_t sp,
                         yukiihook_c_listener* lnode = nullptr) noexcept
      : tslot(ts), tracked_node(lnode) {
    if (ts != nullptr && ts->active_inv_stack.depth < ActiveInvocationStack::kCap &&
        ts->active_inv_stack.overflow_top == nullptr) {
      const uint32_t d = ts->active_inv_stack.depth;
      ts->active_inv_stack.frames[d] = {};
      std::atomic_signal_fence(std::memory_order_release);
      ts->active_inv_stack.depth = d + 1U;
      std::atomic_signal_fence(std::memory_order_acq_rel);
      ActiveInvocationFrame& dst = ts->active_inv_stack.frames[d];
      dst.pub_ctx = pub;
      dst.skip_original_flag = skip_flag;
      dst.in_on_enter = in_enter;
      dst.listener_node = lnode;
      std::atomic_signal_fence(std::memory_order_release);
      dst.frame_sp = sp;
      std::atomic_signal_fence(std::memory_order_acq_rel);
      used_slot = true;
    } else if (ts != nullptr) {
      if (auto* ov = arena::alloc_obj<ActiveInvocationOverflowNode>()) {
        ov->frame = {pub, skip_flag, in_enter, sp, lnode};
        ov->prev = ts->active_inv_stack.overflow_top;
        std::atomic_signal_fence(std::memory_order_release);
        ts->active_inv_stack.overflow_top = ov;
        overflow_node = ov;
      } else if (FallbackInvStack* fb = tls_fallback_inv_table().get_or_create()) {
        if (fb->depth < FallbackInvStack::kCap) {
          const uint32_t d = fb->depth;
          fb->depth = d + 1U;
          std::atomic_signal_fence(std::memory_order_acq_rel);
          fb->frames[d] = {pub, skip_flag, in_enter, sp, lnode};
          std::atomic_signal_fence(std::memory_order_release);
          fallback_stack = fb;
          used_fallback = true;
        }
      }
    } else if (FallbackInvStack* fb = tls_fallback_inv_table().get_or_create()) {
      if (fb->depth < FallbackInvStack::kCap) {
        const uint32_t d = fb->depth;
        fb->depth = d + 1U;
        std::atomic_signal_fence(std::memory_order_acq_rel);
        fb->frames[d] = {pub, skip_flag, in_enter, sp, lnode};
        std::atomic_signal_fence(std::memory_order_release);
        fallback_stack = fb;
        used_fallback = true;
      }
    }
  }

  ScopedActiveInvocation(const ScopedActiveInvocation&) = delete;
  ScopedActiveInvocation& operator=(const ScopedActiveInvocation&) = delete;

  ~ScopedActiveInvocation() noexcept {
    if (overflow_node != nullptr && tslot != nullptr) {
      ActiveInvocationOverflowNode* top = tslot->active_inv_stack.overflow_top;
      if (top == overflow_node) {
        tslot->active_inv_stack.overflow_top = top->prev;
        std::atomic_signal_fence(std::memory_order_acq_rel);
        arena::free_obj(top);
      }
    } else if (used_slot) {
      if (tslot != nullptr && tslot->active_inv_stack.depth != 0U) {
        const uint32_t next_d = tslot->active_inv_stack.depth - 1U;
        tslot->active_inv_stack.frames[next_d] = {};
        std::atomic_signal_fence(std::memory_order_acq_rel);
        tslot->active_inv_stack.depth = next_d;
      }
    } else if (used_fallback && fallback_stack != nullptr && fallback_stack->depth != 0U) {
      const uint32_t next_d = fallback_stack->depth - 1U;
      fallback_stack->frames[next_d] = {};
      std::atomic_signal_fence(std::memory_order_acq_rel);
      fallback_stack->depth = next_d;
    }
    if (tracked_node != nullptr) {
      tracked_node->active_callbacks.fetch_sub(1U, std::memory_order_release);
    }
  }
};

[[nodiscard]] const ActiveInvocationFrame* find_active_invocation_frame(
    const yukiihook_c_invocation_context* ctx) noexcept {
  if (ctx == nullptr) return nullptr;
  if (const EngineThreadSlot* tslot = find_current_thread_slot()) {
    for (const ActiveInvocationOverflowNode* ov = tslot->active_inv_stack.overflow_top;
         ov != nullptr; ov = ov->prev) {
      if (ov->frame.pub_ctx == ctx) return &ov->frame;
    }
    for (uint32_t i = tslot->active_inv_stack.depth; i != 0U; --i) {
      const ActiveInvocationFrame& f = tslot->active_inv_stack.frames[i - 1U];
      if (f.pub_ctx == ctx) return &f;
    }
  }
  if (const FallbackInvStack* fb = tls_fallback_inv_table().find_current()) {
    for (uint32_t i = fb->depth; i != 0U; --i) {
      const ActiveInvocationFrame& f = fb->frames[i - 1U];
      if (f.pub_ctx == ctx) return &f;
    }
  }
  return nullptr;
}

#if defined(__aarch64__) || defined(__arm__)
struct ScopedSnapshotHeap {
  ListenerSnapshotItem* ptr = nullptr;
  size_t cap = 0U;
  ~ScopedSnapshotHeap() noexcept {
    if (ptr != nullptr) arena::free_bytes(ptr);
  }
};

struct ScopedLeaveSlotsHeap {
  ListenerCallSlot* ptr = nullptr;
  size_t cap = 0U;
  void release() noexcept {
    ptr = nullptr;
    cap = 0U;
  }
  ~ScopedLeaveSlotsHeap() noexcept {
    if (ptr != nullptr) arena::free_bytes(ptr);
  }
};
#endif

}  // namespace

#if defined(__aarch64__) || defined(__arm__)
extern "C" {

#if defined(__aarch64__)
__attribute__((always_inline)) static inline YukiihookDispatchEnterResult listener_enter_a64_impl(
    void* raw_hub, yukiihook_c_register_context* ctx, uintptr_t entry_sp, bool balanced_gcs,
    uintptr_t gcs_frame_fp) noexcept {
  auto* hub = static_cast<ListenerTargetHub*>(raw_hub);
  if (hub == nullptr || ctx == nullptr) return {nullptr, 0U};
  if (in_internal_errno_access()) {
    return {__atomic_load_n(&hub->next_callable, __ATOMIC_ACQUIRE), 0U};
  }

  hub->active_calls.fetch_add(1U, std::memory_order_seq_cst);
  ChainActivePin* const cpin = __atomic_load_n(&hub->chain_pin, __ATOMIC_ACQUIRE);
  if (cpin != nullptr) {
    cpin->active_calls.fetch_add(1U, std::memory_order_seq_cst);
  }
  auto release_hub_call = [&]() noexcept {
    if (cpin != nullptr) {
      cpin->active_calls.fetch_sub(1U, std::memory_order_release);
    }
    hub->active_calls.fetch_sub(1U, std::memory_order_release);
  };
  const uintptr_t init_caller_lr = static_cast<uintptr_t>(ctx->regs.arm64.lr);
  const uintptr_t init_caller_fp = static_cast<uintptr_t>(ctx->regs.arm64.fp);
  const uint32_t saved_full_simd =
      raw_sys::raw_load_unaligned<uint32_t>(reinterpret_cast<const uint8_t*>(ctx) + 800U);
  if (saved_full_simd == 0U) {
    raw_sys::raw_zero_bytes(&ctx->regs.arm64.q[8], size_t{24U} * 16U);
  }
  EngineThreadSlot* tslot = get_or_alloc_thread_slot();
  if (tslot != nullptr) {
    ctx->arch = YUKIIHOOK_C_ARCH_ARM64;
    prune_unwound_dispatch_frames(*tslot, entry_sp, init_caller_lr, init_caller_fp, 0U, false, ctx);
    prune_unwound_proxy_frames(*tslot, entry_sp, init_caller_lr, init_caller_fp, 0U, false, ctx);
    prune_unwound_listener_frames(*tslot, entry_sp, init_caller_lr, init_caller_fp, 0U, false, ctx);
  }

  void* next_fn = __atomic_load_n(&hub->next_callable, __ATOMIC_ACQUIRE);
  const bool thread_ignored = tslot != nullptr && tslot->ignore_depth != 0U;
  if (thread_ignored && hub->unignorable_count.load(std::memory_order_acquire) == 0U) {
    release_hub_call();
    return {next_fn, 0U};
  }

  int saved_err = read_errno_no_recurse();
  const int32_t tid = static_cast<int32_t>(raw_sys::sys_gettid());
  ListenerSnapshotItem inline_list[kMaxListenersPerCall];
  ScopedSnapshotHeap snap_heap{};
  const ListenerSnapshotItem* list = inline_list;
  size_t count = 0U;
  bool any_on_leave = false;
  listener_manager().snapshot_hub_listeners(hub, thread_ignored, saved_full_simd != 0U, tid,
                                            inline_list, kMaxListenersPerCall, &snap_heap.ptr,
                                            &snap_heap.cap, &list, &count, &any_on_leave);
  if (count == 0U) {
    release_hub_call();
    write_errno_no_recurse(saved_err);
    return {next_fn, 0U};
  }

  ctx->struct_size = sizeof(*ctx);
  ctx->arch = YUKIIHOOK_C_ARCH_ARM64;
  ctx->address = static_cast<uint64_t>(reinterpret_cast<uintptr_t>(hub->target));
  ctx->regs.arm64.pc = static_cast<uint64_t>(reinterpret_cast<uintptr_t>(next_fn));
  const uintptr_t caller_lr = init_caller_lr;
  const uintptr_t visible_caller_lr =
      tslot != nullptr ? unwrap_genuine_caller_lr(*tslot, entry_sp, caller_lr) : caller_lr;

  const bool can_push_leave =
      tslot != nullptr && tslot->listener_stack.depth < ListenerShadowStack::kMaxCap;
  ListenerCallSlot inline_slots[kMaxListenersPerCall];
  ScopedLeaveSlotsHeap leave_heap{};
  ListenerCallSlot* local_slots = inline_slots;
  size_t leave_cap = can_push_leave ? kMaxListenersPerCall : 0U;
  if (any_on_leave && can_push_leave && count > kMaxListenersPerCall) {
    leave_heap.ptr =
        static_cast<ListenerCallSlot*>(arena::alloc_bytes(count * sizeof(ListenerCallSlot)));
    if (leave_heap.ptr != nullptr) {
      raw_sys::raw_zero_bytes(leave_heap.ptr, count * sizeof(ListenerCallSlot));
      leave_heap.cap = count;
      local_slots = leave_heap.ptr;
      leave_cap = count;
    }
  }
  const size_t leave_count = count < leave_cap ? count : leave_cap;
  if (any_on_leave && local_slots == inline_slots && leave_count != 0U) {
    raw_sys::raw_zero_bytes(inline_slots, leave_count * sizeof(ListenerCallSlot));
  }
  bool skip_original = false;
  const uintptr_t frame_sp = reinterpret_cast<uintptr_t>(__builtin_frame_address(0));

  // Invoke on_enter in attachment order before publishing ListenerShadowFrame so nested
  // prune_unwound_listener_frames() calls during on_enter cannot falsely prune this live frame.
  push_active_dispatch(tslot, frame_sp, nullptr, hub, 0U, 0U, nullptr, snap_heap.ptr,
                       leave_heap.ptr);
  for (size_t i = 0U; i != count; ++i) {
    if (tslot != nullptr && tslot->ignore_depth != 0U &&
        (list[i].flags & YUKIIHOOK_C_LISTENER_UNIGNORABLE) == 0U) {
      continue;
    }
    if (list[i].on_leave != nullptr && i >= leave_cap) {
      continue;
    }
    yukiihook_c_listener* const lnode = list[i].node;
    if (lnode != nullptr && (!lnode->active.load(std::memory_order_acquire) ||
                             __atomic_load_n(&lnode->pending_tx_commit, __ATOMIC_ACQUIRE))) {
      continue;
    }
    yukiihook_c_invocation_context inv;
    raw_sys::raw_zero_bytes(&inv, sizeof(inv));
    inv.struct_size = sizeof(inv);
    inv.arch = ctx->arch;
    inv.target_address = hub->target;
    inv.caller_lr = reinterpret_cast<void*>(strip_pac_insn_ptr(visible_caller_lr));
    inv.thread_id = tid;
    inv.saved_errno = saved_err;
    inv.listener_user_data = list[i].user_data;
    inv.cpu_context = ctx;
    if (list[i].on_enter != nullptr) {
      if (lnode != nullptr) {
        lnode->active_callbacks.fetch_add(1U, std::memory_order_seq_cst);
        if (!lnode->active.load(std::memory_order_seq_cst)) {
          lnode->active_callbacks.fetch_sub(1U, std::memory_order_release);
          continue;
        }
      }
      write_errno_no_recurse(saved_err);
      ScopedActiveInvocation active_inv(tslot, &inv, &skip_original, true, frame_sp, lnode);
      list[i].on_enter(&inv);
      saved_err = inv.saved_errno;
    }
    if (any_on_leave && i < leave_count) {
      local_slots[i].node = lnode;
      local_slots[i].on_leave = list[i].on_leave;
      local_slots[i].user_data = list[i].user_data;
      local_slots[i].unignorable = (list[i].flags & YUKIIHOOK_C_LISTENER_UNIGNORABLE) != 0U;
      raw_sys::raw_copy_bytes(local_slots[i].invocation_data, inv.invocation_data,
                              sizeof(inv.invocation_data));
    }
  }

  if (skip_original) {
    if (any_on_leave) {
      ctx->regs.arm64.lr = 0ULL;
      ctx->regs.arm64.pc = static_cast<uint64_t>(caller_lr);
      for (size_t rev = leave_count; rev != 0U; --rev) {
        const ListenerCallSlot& slot = local_slots[rev - 1U];
        if (slot.on_leave == nullptr) continue;
        if (tslot != nullptr && tslot->ignore_depth != 0U && !slot.unignorable) continue;
        if (slot.node != nullptr) {
          slot.node->active_callbacks.fetch_add(1U, std::memory_order_seq_cst);
          if (!slot.node->active.load(std::memory_order_seq_cst) &&
              slot.node->detached_by_tid.load(std::memory_order_acquire) !=
                  static_cast<pid_t>(tid)) {
            slot.node->active_callbacks.fetch_sub(1U, std::memory_order_release);
            continue;
          }
        }
        yukiihook_c_invocation_context inv;
        raw_sys::raw_zero_bytes(&inv, sizeof(inv));
        inv.struct_size = sizeof(inv);
        inv.arch = ctx->arch;
        inv.target_address = hub->target;
        inv.caller_lr = reinterpret_cast<void*>(strip_pac_insn_ptr(visible_caller_lr));
        inv.thread_id = tid;
        inv.saved_errno = saved_err;
        inv.listener_user_data = slot.user_data;
        inv.cpu_context = ctx;
        raw_sys::raw_copy_bytes(inv.invocation_data, slot.invocation_data,
                                sizeof(inv.invocation_data));
        write_errno_no_recurse(saved_err);
        ScopedActiveInvocation leave_inv(tslot, &inv, &skip_original, false, frame_sp, slot.node);
        slot.on_leave(&inv);
        saved_err = inv.saved_errno;
      }
    }
    pop_active_dispatch(tslot);
    ctx->regs.arm64.lr = static_cast<uint64_t>(caller_lr);
    release_hub_call();
    write_errno_no_recurse(saved_err);
    return {nullptr, 0U};
  }

  pop_active_dispatch(tslot);
  write_errno_no_recurse(saved_err);

  const bool collect_leave = tslot != nullptr && any_on_leave && leave_count != 0U;
  void* target_out = reinterpret_cast<void*>(static_cast<uintptr_t>(ctx->regs.arm64.pc));
  if (collect_leave && tslot->listener_stack.depth < ListenerShadowStack::kMaxCap) {
    if (leave_heap.ptr == nullptr && leave_count > kInlineListenerSlots) {
      leave_heap.ptr = static_cast<ListenerCallSlot*>(
          arena::alloc_bytes(leave_count * sizeof(ListenerCallSlot)));
      if (leave_heap.ptr != nullptr) {
        raw_sys::raw_copy_bytes(leave_heap.ptr, inline_slots,
                                leave_count * sizeof(ListenerCallSlot));
        leave_heap.cap = leave_count;
      }
    }
    if (leave_heap.ptr != nullptr || leave_count <= kInlineListenerSlots) {
      ScopedShadowMut mut(tslot, static_cast<pid_t>(tid));
      if (mut.acquired && tslot->listener_stack.ensure_slot(tslot->listener_stack.depth)) {
        int32_t slot = -1;
        bool leave_needs_full_simd = false;
        for (size_t i = 0U; i != leave_count; ++i) {
          if (local_slots[i].on_leave != nullptr && local_slots[i].node != nullptr &&
              listener_needs_full_simd(hub, local_slots[i].node->flags)) {
            leave_needs_full_simd = true;
            break;
          }
        }
        const bool full_sve = hub->is_variant_pcs || leave_needs_full_simd ||
                              hub->full_simd_count.load(std::memory_order_relaxed) != 0U;
        if (full_sve) inc_a64_full_sve_exits();
        uintptr_t override_lr = 0U;
        uintptr_t second_out = 0U;
        if (balanced_gcs) {
          const size_t copy_bytes = compute_gcs_stack_copy_bytes(tslot, entry_sp);
          second_out = static_cast<uintptr_t>(copy_bytes & ~size_t{15U}) | uintptr_t{1U};
        } else {
          override_lr = alloc_a64_unwind_exit(tslot, true, caller_lr, &slot);
          second_out = (process_gcs_mode() == GcsMode::kEnabledWithPush)
                           ? (override_lr | kOverrideLrGcsPushmFlag)
                           : override_lr;
        }
        const uint32_t frame_idx = tslot->listener_stack.depth;
        ListenerShadowFrame* frame = &tslot->listener_stack.frames[frame_idx];
        frame->entry_sp = 0U;
        frame->hub = nullptr;
        frame->unwind_slot = -1;
        frame->full_sve = false;
        frame->slot_count = 0U;
        frame->overflow_slots = nullptr;
        frame->gcs_frame_fp = 0U;
        std::atomic_signal_fence(std::memory_order_release);
        tslot->listener_stack.depth = frame_idx + 1U;
        std::atomic_signal_fence(std::memory_order_acq_rel);
        frame->hub = hub;
        frame->caller_lr = caller_lr;
        frame->caller_fp = static_cast<uintptr_t>(ctx->regs.arm64.fp);
        frame->caller_alt_fp = 0U;
        frame->override_lr = override_lr;
        uint64_t seq = ++tslot->next_shadow_seq;
        if (seq == 0ULL) seq = ++tslot->next_shadow_seq;
        frame->seq = seq;
        frame->unwind_slot = slot;
        frame->full_sve = full_sve;
        frame->target_address = hub->target;
        frame->slot_count = static_cast<uint32_t>(leave_count);
        frame->gcs_frame_fp = balanced_gcs ? gcs_frame_fp : 0U;
        if (leave_heap.ptr != nullptr) {
          frame->overflow_slots = leave_heap.ptr;
          leave_heap.release();
        } else {
          frame->overflow_slots = nullptr;
          raw_sys::raw_copy_bytes(frame->slots, inline_slots,
                                  leave_count * sizeof(ListenerCallSlot));
        }
        std::atomic_signal_fence(std::memory_order_release);
        frame->entry_sp = entry_sp;
        std::atomic_signal_fence(std::memory_order_acq_rel);
        return {target_out, second_out};
      }
    }
  }
  release_hub_call();
  return {target_out, 0U};
}

__attribute__((visibility("hidden"), used, noinline)) YukiihookDispatchEnterResult
yukiihook_listener_enter(void* raw_hub, yukiihook_c_register_context* ctx,
                         uintptr_t entry_sp) noexcept {
  return listener_enter_a64_impl(raw_hub, ctx, entry_sp, false, 0U);
}

__attribute__((visibility("hidden"), used, noinline)) YukiihookDispatchEnterResult
yukiihook_listener_enter_gcs(void* raw_hub, yukiihook_c_register_context* ctx, uintptr_t entry_sp,
                             uintptr_t gcs_frame_fp) noexcept {
  return listener_enter_a64_impl(raw_hub, ctx, entry_sp, true, gcs_frame_fp);
}
#elif defined(__arm__)
__attribute__((visibility("hidden"), used, noinline)) uint64_t yukiihook_listener_enter(
    void* raw_hub, yukiihook_c_register_context* ctx, uintptr_t entry_sp) noexcept {
  auto* hub = static_cast<ListenerTargetHub*>(raw_hub);
  if (hub == nullptr || ctx == nullptr) {
    return 0ULL;
  }
  if (in_internal_errno_access()) {
    void* next_fn = __atomic_load_n(&hub->next_callable, __ATOMIC_ACQUIRE);
    return static_cast<uint64_t>(reinterpret_cast<uintptr_t>(next_fn));
  }

  hub->active_calls.fetch_add(1U, std::memory_order_seq_cst);
  ChainActivePin* const cpin = __atomic_load_n(&hub->chain_pin, __ATOMIC_ACQUIRE);
  if (cpin != nullptr) {
    cpin->active_calls.fetch_add(1U, std::memory_order_seq_cst);
  }
  auto release_hub_call = [&]() noexcept {
    if (cpin != nullptr) {
      cpin->active_calls.fetch_sub(1U, std::memory_order_release);
    }
    hub->active_calls.fetch_sub(1U, std::memory_order_release);
  };
  const uintptr_t init_caller_lr = static_cast<uintptr_t>(ctx->regs.arm32.lr);
  const uint32_t saved_full_simd =
      raw_sys::raw_load_unaligned<uint32_t>(reinterpret_cast<const uint8_t*>(ctx) + 816U);
  const uint32_t vfp_mode = __atomic_load_n(&yukiihook_a32_vfp_mode, __ATOMIC_RELAXED);
  if (vfp_mode == 0U) {
    raw_sys::raw_zero_bytes(ctx->regs.arm32.d, sizeof(ctx->regs.arm32.d));
  } else if (saved_full_simd == 0U) {
    raw_sys::raw_zero_bytes(&ctx->regs.arm32.d[8], 24U * sizeof(uint64_t));
  } else if (vfp_mode < 2U) {
    raw_sys::raw_zero_bytes(&ctx->regs.arm32.d[16], 16U * sizeof(uint64_t));
  }
  EngineThreadSlot* tslot = get_or_alloc_thread_slot();
  if (tslot != nullptr) {
    prune_unwound_dispatch_frames(*tslot, entry_sp);
    prune_unwound_proxy_frames(*tslot, entry_sp, init_caller_lr);
    prune_unwound_listener_frames(*tslot, entry_sp, init_caller_lr);
  }

  void* next_fn = __atomic_load_n(&hub->next_callable, __ATOMIC_ACQUIRE);
  const bool thread_ignored = tslot != nullptr && tslot->ignore_depth != 0U;
  if (thread_ignored && hub->unignorable_count.load(std::memory_order_acquire) == 0U) {
    release_hub_call();
    return static_cast<uint64_t>(reinterpret_cast<uintptr_t>(next_fn));
  }

  int saved_err = read_errno_no_recurse();
  const int32_t tid = static_cast<int32_t>(raw_sys::sys_gettid());
  ListenerSnapshotItem inline_list[kMaxListenersPerCall];
  ScopedSnapshotHeap snap_heap{};
  const ListenerSnapshotItem* list = inline_list;
  size_t count = 0U;
  bool any_on_leave = false;
  listener_manager().snapshot_hub_listeners(
      hub, thread_ignored, saved_full_simd != 0U || vfp_mode == 0U, tid, inline_list,
      kMaxListenersPerCall, &snap_heap.ptr, &snap_heap.cap, &list, &count, &any_on_leave);
  if (count == 0U) {
    release_hub_call();
    write_errno_no_recurse(saved_err);
    return static_cast<uint64_t>(reinterpret_cast<uintptr_t>(next_fn));
  }

  ctx->struct_size = sizeof(*ctx);
  ctx->arch = YUKIIHOOK_C_ARCH_ARM32;
  ctx->address = static_cast<uint64_t>(reinterpret_cast<uintptr_t>(hub->target));
  ctx->regs.arm32.pc = static_cast<uint32_t>(reinterpret_cast<uintptr_t>(next_fn));
  const uintptr_t caller_lr = init_caller_lr;
  const uintptr_t visible_caller_lr =
      tslot != nullptr ? unwrap_genuine_caller_lr(*tslot, entry_sp, caller_lr) : caller_lr;

  const bool can_push_leave =
      tslot != nullptr && tslot->listener_stack.depth < ListenerShadowStack::kMaxCap;
  ListenerCallSlot inline_slots[kMaxListenersPerCall];
  ScopedLeaveSlotsHeap leave_heap{};
  ListenerCallSlot* local_slots = inline_slots;
  size_t leave_cap = can_push_leave ? kMaxListenersPerCall : 0U;
  if (any_on_leave && can_push_leave && count > kMaxListenersPerCall) {
    leave_heap.ptr =
        static_cast<ListenerCallSlot*>(arena::alloc_bytes(count * sizeof(ListenerCallSlot)));
    if (leave_heap.ptr != nullptr) {
      raw_sys::raw_zero_bytes(leave_heap.ptr, count * sizeof(ListenerCallSlot));
      leave_heap.cap = count;
      local_slots = leave_heap.ptr;
      leave_cap = count;
    }
  }
  const size_t leave_count = count < leave_cap ? count : leave_cap;
  if (any_on_leave && local_slots == inline_slots && leave_count != 0U) {
    raw_sys::raw_zero_bytes(inline_slots, leave_count * sizeof(ListenerCallSlot));
  }
  bool skip_original = false;
  const uintptr_t frame_sp = reinterpret_cast<uintptr_t>(__builtin_frame_address(0));

  // Invoke on_enter in attachment order (newest to oldest matches chain order).
  push_active_dispatch(tslot, frame_sp, nullptr, hub, 0U, 0U, nullptr, snap_heap.ptr,
                       leave_heap.ptr);
  for (size_t i = 0U; i != count; ++i) {
    if (tslot != nullptr && tslot->ignore_depth != 0U &&
        (list[i].flags & YUKIIHOOK_C_LISTENER_UNIGNORABLE) == 0U) {
      continue;
    }
    if (list[i].on_leave != nullptr && i >= leave_cap) {
      continue;
    }
    yukiihook_c_listener* const lnode = list[i].node;
    if (lnode != nullptr && (!lnode->active.load(std::memory_order_acquire) ||
                             __atomic_load_n(&lnode->pending_tx_commit, __ATOMIC_ACQUIRE))) {
      continue;
    }
    yukiihook_c_invocation_context inv;
    raw_sys::raw_zero_bytes(&inv, sizeof(inv));
    inv.struct_size = sizeof(inv);
    inv.arch = ctx->arch;
    inv.target_address = hub->target;
    inv.caller_lr = reinterpret_cast<void*>(strip_pac_insn_ptr(visible_caller_lr));
    inv.thread_id = tid;
    inv.saved_errno = saved_err;
    inv.listener_user_data = list[i].user_data;
    inv.cpu_context = ctx;
    if (list[i].on_enter != nullptr) {
      if (lnode != nullptr) {
        lnode->active_callbacks.fetch_add(1U, std::memory_order_seq_cst);
        if (!lnode->active.load(std::memory_order_seq_cst)) {
          lnode->active_callbacks.fetch_sub(1U, std::memory_order_release);
          continue;
        }
      }
      write_errno_no_recurse(saved_err);
      ScopedActiveInvocation active_inv(tslot, &inv, &skip_original, true, frame_sp, lnode);
      list[i].on_enter(&inv);
      saved_err = inv.saved_errno;
    }
    if (any_on_leave && i < leave_count) {
      local_slots[i].node = lnode;
      local_slots[i].on_leave = list[i].on_leave;
      local_slots[i].user_data = list[i].user_data;
      local_slots[i].unignorable = (list[i].flags & YUKIIHOOK_C_LISTENER_UNIGNORABLE) != 0U;
      raw_sys::raw_copy_bytes(local_slots[i].invocation_data, inv.invocation_data,
                              sizeof(inv.invocation_data));
    }
  }

  if (skip_original) {
    if (any_on_leave) {
      ctx->regs.arm32.lr = 0U;
      ctx->regs.arm32.pc = static_cast<uint32_t>(caller_lr);
      for (size_t rev = leave_count; rev != 0U; --rev) {
        const ListenerCallSlot& slot = local_slots[rev - 1U];
        if (slot.on_leave == nullptr) continue;
        if (tslot != nullptr && tslot->ignore_depth != 0U && !slot.unignorable) continue;
        if (slot.node != nullptr) {
          slot.node->active_callbacks.fetch_add(1U, std::memory_order_seq_cst);
          if (!slot.node->active.load(std::memory_order_seq_cst) &&
              slot.node->detached_by_tid.load(std::memory_order_acquire) !=
                  static_cast<pid_t>(tid)) {
            slot.node->active_callbacks.fetch_sub(1U, std::memory_order_release);
            continue;
          }
        }
        yukiihook_c_invocation_context inv;
        raw_sys::raw_zero_bytes(&inv, sizeof(inv));
        inv.struct_size = sizeof(inv);
        inv.arch = ctx->arch;
        inv.target_address = hub->target;
        inv.caller_lr = reinterpret_cast<void*>(strip_pac_insn_ptr(visible_caller_lr));
        inv.thread_id = tid;
        inv.saved_errno = saved_err;
        inv.listener_user_data = slot.user_data;
        inv.cpu_context = ctx;
        raw_sys::raw_copy_bytes(inv.invocation_data, slot.invocation_data,
                                sizeof(inv.invocation_data));
        write_errno_no_recurse(saved_err);
        ScopedActiveInvocation leave_inv(tslot, &inv, &skip_original, false, frame_sp, slot.node);
        slot.on_leave(&inv);
        saved_err = inv.saved_errno;
      }
    }
    pop_active_dispatch(tslot);
    ctx->regs.arm32.lr = static_cast<uint32_t>(caller_lr);
    release_hub_call();
    write_errno_no_recurse(saved_err);
    return 0ULL;
  }

  pop_active_dispatch(tslot);
  write_errno_no_recurse(saved_err);

  const uintptr_t target_out = static_cast<uintptr_t>(ctx->regs.arm32.pc);
  if (tslot != nullptr && any_on_leave && leave_count != 0U &&
      tslot->listener_stack.depth < ListenerShadowStack::kMaxCap) {
    if (leave_heap.ptr == nullptr && leave_count > kInlineListenerSlots) {
      leave_heap.ptr = static_cast<ListenerCallSlot*>(
          arena::alloc_bytes(leave_count * sizeof(ListenerCallSlot)));
      if (leave_heap.ptr != nullptr) {
        raw_sys::raw_copy_bytes(leave_heap.ptr, inline_slots,
                                leave_count * sizeof(ListenerCallSlot));
        leave_heap.cap = leave_count;
      }
    }
    if (leave_heap.ptr != nullptr || leave_count <= kInlineListenerSlots) {
      ScopedShadowMut mut(tslot, static_cast<pid_t>(tid));
      if (mut.acquired && tslot->listener_stack.ensure_slot(tslot->listener_stack.depth)) {
        const uintptr_t listener_exit_addr =
            reinterpret_cast<uintptr_t>(yukiihook_listener_exit_a32) & ~uintptr_t{1};
        const uint32_t frame_idx = tslot->listener_stack.depth;
        ListenerShadowFrame* frame = &tslot->listener_stack.frames[frame_idx];
        frame->entry_sp = 0U;
        frame->hub = nullptr;
        frame->unwind_slot = -1;
        frame->full_sve = false;
        frame->slot_count = 0U;
        frame->overflow_slots = nullptr;
        frame->gcs_frame_fp = 0U;
        std::atomic_signal_fence(std::memory_order_release);
        tslot->listener_stack.depth = frame_idx + 1U;
        std::atomic_signal_fence(std::memory_order_acq_rel);
        frame->hub = hub;
        frame->caller_lr = caller_lr;
        frame->caller_fp = static_cast<uintptr_t>(ctx->regs.arm32.r[11]);
        frame->caller_alt_fp = static_cast<uintptr_t>(ctx->regs.arm32.r[7]);
        frame->override_lr = listener_exit_addr;
        uint64_t seq = ++tslot->next_shadow_seq;
        if (seq == 0ULL) seq = ++tslot->next_shadow_seq;
        frame->seq = seq;
        frame->unwind_slot = -1;
        frame->full_sve = false;
        frame->target_address = hub->target;
        frame->slot_count = static_cast<uint32_t>(leave_count);
        frame->gcs_frame_fp = 0U;
        if (leave_heap.ptr != nullptr) {
          frame->overflow_slots = leave_heap.ptr;
          leave_heap.release();
        } else {
          frame->overflow_slots = nullptr;
          raw_sys::raw_copy_bytes(frame->slots, inline_slots,
                                  leave_count * sizeof(ListenerCallSlot));
        }
        std::atomic_signal_fence(std::memory_order_release);
        frame->entry_sp = entry_sp;
        std::atomic_signal_fence(std::memory_order_acq_rel);
        const uint64_t low = static_cast<uint64_t>(target_out);
        return low | (static_cast<uint64_t>(listener_exit_addr) << 32U);
      }
    }
  }
  const uint64_t low = static_cast<uint64_t>(target_out);
  release_hub_call();
  return low;
}
#endif

__attribute__((visibility("hidden"), used, noinline)) uintptr_t
yukiihook_listener_exit(yukiihook_c_register_context* ctx) noexcept {
  uintptr_t exit_sp = 0U;
#if defined(__aarch64__)
  if (ctx != nullptr) exit_sp = static_cast<uintptr_t>(ctx->regs.arm64.sp);
#elif defined(__arm__)
  if (ctx != nullptr) exit_sp = static_cast<uintptr_t>(ctx->regs.arm32.sp);
#endif
  EngineThreadSlot* tslot = find_current_thread_slot();
  EngineThreadSlot* owner_slot = nullptr;
  ListenerShadowFrame popped;
  if (!pop_matching_listener_shadow_frame(tslot, exit_sp, &popped, &owner_slot)) {
    return 0U;
  }
  if (tslot == nullptr) {
    tslot = get_or_alloc_thread_slot();
  }
  const ListenerCallSlot* const frame_slots =
      popped.overflow_slots != nullptr ? popped.overflow_slots : popped.slots;
  const uint32_t slot_count = popped.slot_count;
  const uintptr_t caller_lr = popped.caller_lr;
  const uintptr_t frame_entry_sp = popped.entry_sp;
  void* const frame_target_addr = popped.target_address;
#if defined(__aarch64__)
  if (ctx != nullptr && popped.gcs_frame_fp == 0U) {
    const uint64_t u64_lr = static_cast<uint64_t>(caller_lr);
    raw_sys::raw_store_unaligned(reinterpret_cast<uint8_t*>(ctx) + 800U, u64_lr);
  }
  if (owner_slot == tslot && tslot != nullptr) {
    free_a64_unwind_slot(tslot, popped.unwind_slot, false);
    if (tslot->proxy_stack.depth == 0U && tslot->listener_stack.depth == 0U) {
      flush_deferred_a64_unwind_slot(tslot);
    }
  } else {
    release_a64_unwind_slot_bit(popped.unwind_slot);
  }
  if (popped.full_sve) dec_a64_full_sve_exits();
#endif
  const bool thread_ignored = tslot != nullptr && tslot->ignore_depth != 0U;
  bool any_to_run = !thread_ignored;
  if (thread_ignored) {
    for (uint32_t i = 0U; i < slot_count; ++i) {
      if (frame_slots[i].on_leave != nullptr && frame_slots[i].unignorable) {
        any_to_run = true;
        break;
      }
    }
  }

  if (ctx != nullptr && any_to_run) {
    const uintptr_t visible_caller_lr =
        tslot != nullptr ? unwrap_genuine_caller_lr(*tslot, frame_entry_sp, caller_lr, popped.seq)
                         : caller_lr;
    ctx->struct_size = sizeof(*ctx);
#if defined(__aarch64__)
    ctx->arch = YUKIIHOOK_C_ARCH_ARM64;
    ctx->regs.arm64.lr = 0ULL;
    ctx->regs.arm64.pc = static_cast<uint64_t>(caller_lr);
#elif defined(__arm__)
    ctx->arch = YUKIIHOOK_C_ARCH_ARM32;
    ctx->regs.arm32.lr = 0U;
    ctx->regs.arm32.pc = static_cast<uint32_t>(caller_lr);
    const uint32_t vfp_mode = __atomic_load_n(&yukiihook_a32_vfp_mode, __ATOMIC_RELAXED);
    if (vfp_mode == 0U) {
      raw_sys::raw_zero_bytes(ctx->regs.arm32.d, sizeof(ctx->regs.arm32.d));
    } else if (vfp_mode < 2U) {
      raw_sys::raw_zero_bytes(&ctx->regs.arm32.d[16], 16U * sizeof(uint64_t));
    }
#endif
    ctx->address = static_cast<uint64_t>(reinterpret_cast<uintptr_t>(frame_target_addr));
    int saved_err = read_errno_no_recurse();
    const int32_t tid = static_cast<int32_t>(raw_sys::sys_gettid());
    const uintptr_t exit_frame_sp = reinterpret_cast<uintptr_t>(__builtin_frame_address(0));
    bool not_skipped = false;
    push_active_dispatch(tslot, exit_frame_sp, nullptr, popped.hub, frame_entry_sp, caller_lr,
                         popped.overflow_slots);
    for (uint32_t rev = slot_count; rev != 0U; --rev) {
      const ListenerCallSlot& slot = frame_slots[rev - 1U];
      if (slot.on_leave == nullptr) continue;
      if (tslot != nullptr && tslot->ignore_depth != 0U && !slot.unignorable) continue;
      if (slot.node != nullptr) {
        slot.node->active_callbacks.fetch_add(1U, std::memory_order_seq_cst);
        if (!slot.node->active.load(std::memory_order_seq_cst) &&
            slot.node->detached_by_tid.load(std::memory_order_acquire) != static_cast<pid_t>(tid)) {
          slot.node->active_callbacks.fetch_sub(1U, std::memory_order_release);
          continue;
        }
      }
      yukiihook_c_invocation_context inv;
      raw_sys::raw_zero_bytes(&inv, sizeof(inv));
      inv.struct_size = sizeof(inv);
      inv.arch = ctx->arch;
      inv.target_address = frame_target_addr;
      inv.caller_lr = reinterpret_cast<void*>(strip_pac_insn_ptr(visible_caller_lr));
      inv.thread_id = tid;
      inv.saved_errno = saved_err;
      inv.listener_user_data = slot.user_data;
      inv.cpu_context = ctx;
      raw_sys::raw_copy_bytes(inv.invocation_data, slot.invocation_data,
                              sizeof(inv.invocation_data));
      write_errno_no_recurse(saved_err);
      ScopedActiveInvocation leave_inv(tslot, &inv, &not_skipped, false, exit_frame_sp, slot.node);
      slot.on_leave(&inv);
      saved_err = inv.saved_errno;
    }
    pop_active_dispatch(tslot);
#if defined(__aarch64__)
    ctx->regs.arm64.lr = static_cast<uint64_t>(caller_lr);
#elif defined(__arm__)
    ctx->regs.arm32.lr = static_cast<uint32_t>(caller_lr);
#endif
    write_errno_no_recurse(saved_err);
  }

  free_listener_frame_overflow(popped);
  if (popped.hub != nullptr) {
    if (popped.hub->chain_pin != nullptr) {
      popped.hub->chain_pin->active_calls.fetch_sub(1U, std::memory_order_release);
    }
    popped.hub->active_calls.fetch_sub(1U, std::memory_order_release);
  }
  return caller_lr;
}

#if defined(__aarch64__)
__attribute__((visibility("hidden"), used, noinline)) void yukiihook_listener_exit_gcs(
    yukiihook_c_register_context* ctx) noexcept {
  (void)yukiihook_listener_exit(ctx);
}
#endif

}  // extern "C"
#endif

#endif

#if YUKIIHOOK_ENABLE_LISTENER
int32_t attach_listener(void* target, const yukiihook_c_invocation_listener* listener,
                        const yukiihook_c_install_options* options,
                        yukiihook_c_listener** out_handle, bool skip_provider_lease,
                        uintptr_t caller_pc) noexcept {
  if (caller_pc == 0U) {
    caller_pc = strip_pac_insn_ptr(reinterpret_cast<uintptr_t>(__builtin_return_address(0)));
  }
#if defined(__aarch64__) || defined(__arm__)
  const int32_t rc =
      listener_manager().attach(target, listener, options, out_handle, skip_provider_lease);
  recorder::record_event(YUKIIHOOK_C_REC_ATTACH, rc, 0U, 0U, 0U,
                         reinterpret_cast<uintptr_t>(target), 0U, caller_pc, nullptr, nullptr,
                         nullptr);
  return rc;
#else
  (void)skip_provider_lease;
  if (out_handle != nullptr) *out_handle = nullptr;
  if (target == nullptr || listener == nullptr || out_handle == nullptr) {
    record_early_diag(options, YUKIIHOOK_C_NULL_POINTER, YUKIIHOOK_C_STAGE_VALIDATE);
    return YUKIIHOOK_C_NULL_POINTER;
  }
  if (!validate_listener_spec(listener, nullptr, nullptr)) {
    record_early_diag(options, YUKIIHOOK_C_INVALID_ARGUMENT, YUKIIHOOK_C_STAGE_VALIDATE);
    return YUKIIHOOK_C_INVALID_ARGUMENT;
  }
  ParsedOptions parsed{};
  const int32_t opt_rc = parse_install_options(options, &parsed);
  if (opt_rc != YUKIIHOOK_C_SUCCESS) return opt_rc;
  set_diag_result(parsed.diagnostics, YUKIIHOOK_C_UNSUPPORTED_ARCHITECTURE,
                  YUKIIHOOK_C_STAGE_VALIDATE);
  recorder::record_event(YUKIIHOOK_C_REC_ATTACH, YUKIIHOOK_C_UNSUPPORTED_ARCHITECTURE,
                         YUKIIHOOK_C_STAGE_VALIDATE, 0U, 0U, reinterpret_cast<uintptr_t>(target),
                         0U, caller_pc, nullptr, nullptr, nullptr);
  return YUKIIHOOK_C_UNSUPPORTED_ARCHITECTURE;
#endif
}

int32_t detach_listener(yukiihook_c_listener* handle, uint32_t unhook_mode,
                        uintptr_t caller_pc) noexcept {
  if (caller_pc == 0U) {
    caller_pc = strip_pac_insn_ptr(reinterpret_cast<uintptr_t>(__builtin_return_address(0)));
  }
#if defined(__aarch64__) || defined(__arm__)
  uintptr_t taddr = 0U;
  const int32_t rc = listener_manager().detach(handle, unhook_mode, &taddr);
  recorder::record_event(YUKIIHOOK_C_REC_DETACH, rc, 0U, 0U, 0U, taddr, 0U, caller_pc, nullptr,
                         nullptr, nullptr);
  return rc;
#else
  (void)caller_pc;
  if (handle == nullptr) return YUKIIHOOK_C_NULL_POINTER;
  const uint32_t base_mode = unhook_mode & ~uint32_t{YUKIIHOOK_C_UNHOOK_WAIT_CALLBACKS};
  if (base_mode != YUKIIHOOK_C_UNHOOK_RESTORE_BYTES &&
      base_mode != YUKIIHOOK_C_UNHOOK_DISCARD_COW_PAGES &&
      base_mode != YUKIIHOOK_C_UNHOOK_BYPASS_ON_FOREIGN_OVERWRITE) {
    return YUKIIHOOK_C_INVALID_ARGUMENT;
  }
  return YUKIIHOOK_C_UNSUPPORTED_ARCHITECTURE;
#endif
}

void detach_unmapped_listener(yukiihook_c_listener* handle) noexcept {
#if defined(__aarch64__) || defined(__arm__)
  listener_manager().detach_unmapped(handle);
#else
  (void)handle;
#endif
}

void abandon_listener(yukiihook_c_listener* handle) noexcept {
#if defined(__aarch64__) || defined(__arm__)
  listener_manager().abandon(handle);
#else
  (void)handle;
#endif
}

bool listener_is_tx_indeterminate(const yukiihook_c_listener* handle) noexcept {
#if defined(__aarch64__) || defined(__arm__)
  return listener_manager().is_tx_indeterminate(handle);
#else
  (void)handle;
  return false;
#endif
}

int32_t invocation_skip_original(yukiihook_c_invocation_context* ctx) noexcept {
  if (ctx == nullptr) return YUKIIHOOK_C_NULL_POINTER;
  const ActiveInvocationFrame* frame = find_active_invocation_frame(ctx);
  if (frame == nullptr || !frame->in_on_enter || frame->skip_original_flag == nullptr ||
      ctx->cpu_context == nullptr) {
    return YUKIIHOOK_C_INVALID_ARGUMENT;
  }
  *frame->skip_original_flag = true;
  return YUKIIHOOK_C_SUCCESS;
}

int32_t invocation_is_original_skipped(const yukiihook_c_invocation_context* ctx) noexcept {
  const ActiveInvocationFrame* frame = find_active_invocation_frame(ctx);
  if (frame == nullptr || frame->skip_original_flag == nullptr) return 0;
  return *frame->skip_original_flag ? 1 : 0;
}

int32_t invocation_return_u64(yukiihook_c_invocation_context* ctx, uint64_t value) noexcept {
  const int32_t rc = invocation_skip_original(ctx);
  if (rc != YUKIIHOOK_C_SUCCESS) return rc;
#if defined(__aarch64__)
  ctx->cpu_context->regs.arm64.x[0] = value;
  return YUKIIHOOK_C_SUCCESS;
#elif defined(__arm__)
  ctx->cpu_context->regs.arm32.r[0] = static_cast<uint32_t>(value & 0xffffffffULL);
  ctx->cpu_context->regs.arm32.r[1] = static_cast<uint32_t>(value >> 32U);
  return YUKIIHOOK_C_SUCCESS;
#else
  (void)value;
  return YUKIIHOOK_C_UNSUPPORTED_ARCHITECTURE;
#endif
}

int32_t invocation_return_f32(yukiihook_c_invocation_context* ctx, float value) noexcept {
  const int32_t rc = invocation_skip_original(ctx);
  if (rc != YUKIIHOOK_C_SUCCESS) return rc;
#if defined(__aarch64__)
  const uint32_t bits = raw_sys::raw_load_unaligned<uint32_t>(&value);
  raw_sys::raw_zero_bytes(ctx->cpu_context->regs.arm64.q[0], 16U);
  raw_sys::raw_store_unaligned(ctx->cpu_context->regs.arm64.q[0], bits);
  return YUKIIHOOK_C_SUCCESS;
#elif defined(__arm__)
  const uint32_t bits = raw_sys::raw_load_unaligned<uint32_t>(&value);
#if defined(__ARM_PCS_VFP)
  ctx->cpu_context->regs.arm32.d[0] =
      (ctx->cpu_context->regs.arm32.d[0] & 0xffffffff00000000ULL) | uint64_t{bits};
#else
  ctx->cpu_context->regs.arm32.r[0] = bits;
#endif
  return YUKIIHOOK_C_SUCCESS;
#else
  (void)value;
  return YUKIIHOOK_C_UNSUPPORTED_ARCHITECTURE;
#endif
}

int32_t invocation_return_f64(yukiihook_c_invocation_context* ctx, double value) noexcept {
  const int32_t rc = invocation_skip_original(ctx);
  if (rc != YUKIIHOOK_C_SUCCESS) return rc;
#if defined(__aarch64__)
  const uint64_t bits = raw_sys::raw_load_unaligned<uint64_t>(&value);
  raw_sys::raw_zero_bytes(ctx->cpu_context->regs.arm64.q[0], 16U);
  raw_sys::raw_store_unaligned(ctx->cpu_context->regs.arm64.q[0], bits);
  return YUKIIHOOK_C_SUCCESS;
#elif defined(__arm__)
  const uint64_t bits = raw_sys::raw_load_unaligned<uint64_t>(&value);
#if defined(__ARM_PCS_VFP)
  ctx->cpu_context->regs.arm32.d[0] = bits;
#else
  ctx->cpu_context->regs.arm32.r[0] = static_cast<uint32_t>(bits & 0xffffffffULL);
  ctx->cpu_context->regs.arm32.r[1] = static_cast<uint32_t>(bits >> 32U);
#endif
  return YUKIIHOOK_C_SUCCESS;
#else
  (void)value;
  return YUKIIHOOK_C_UNSUPPORTED_ARCHITECTURE;
#endif
}

#else
int32_t attach_listener(void*, const yukiihook_c_invocation_listener*,
                        const yukiihook_c_install_options* options,
                        yukiihook_c_listener** out_handle, bool, uintptr_t) noexcept {
  if (out_handle != nullptr) *out_handle = nullptr;
  record_early_diag(options, YUKIIHOOK_C_FEATURE_DISABLED, YUKIIHOOK_C_STAGE_VALIDATE);
  return YUKIIHOOK_C_FEATURE_DISABLED;
}
int32_t detach_listener(yukiihook_c_listener* handle, uint32_t, uintptr_t) noexcept {
  return handle == nullptr ? YUKIIHOOK_C_NULL_POINTER : YUKIIHOOK_C_FEATURE_DISABLED;
}
void detach_unmapped_listener(yukiihook_c_listener*) noexcept {}
void abandon_listener(yukiihook_c_listener*) noexcept {}
bool listener_is_tx_indeterminate(const yukiihook_c_listener*) noexcept { return false; }
int32_t invocation_skip_original(yukiihook_c_invocation_context* ctx) noexcept {
  return ctx == nullptr ? YUKIIHOOK_C_NULL_POINTER : YUKIIHOOK_C_FEATURE_DISABLED;
}
int32_t invocation_is_original_skipped(const yukiihook_c_invocation_context*) noexcept { return 0; }
int32_t invocation_return_u64(yukiihook_c_invocation_context* ctx, uint64_t) noexcept {
  return ctx == nullptr ? YUKIIHOOK_C_NULL_POINTER : YUKIIHOOK_C_FEATURE_DISABLED;
}
int32_t invocation_return_f32(yukiihook_c_invocation_context* ctx, float) noexcept {
  return ctx == nullptr ? YUKIIHOOK_C_NULL_POINTER : YUKIIHOOK_C_FEATURE_DISABLED;
}
int32_t invocation_return_f64(yukiihook_c_invocation_context* ctx, double) noexcept {
  return ctx == nullptr ? YUKIIHOOK_C_NULL_POINTER : YUKIIHOOK_C_FEATURE_DISABLED;
}
#endif

}  // namespace yukiihook::detail

#pragma GCC visibility pop
