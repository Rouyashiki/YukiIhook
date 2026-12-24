// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Rouyashiki <https://rouyashiki.org>

#include "engine/internal_state.hpp"
#include "internal/x64_listener.hpp"

#pragma GCC visibility push(hidden)

#if YUKIIHOOK_ENABLE_SLOT_INTERCEPTOR
namespace yukiihook::detail::engine_internal {

class SlotInterceptorManager {
 public:
  [[nodiscard]] int32_t create_closure(void* replacement, void* user_data, uint32_t flags,
                                       void** out_stub_entry, void*** out_original_slot,
                                       yukiihook_c_slot_interceptor** out_handle) noexcept {
    if (out_stub_entry != nullptr) *out_stub_entry = nullptr;
    if (out_original_slot != nullptr) *out_original_slot = nullptr;
    if (out_handle != nullptr) *out_handle = nullptr;
    if (replacement == nullptr || out_stub_entry == nullptr || out_original_slot == nullptr ||
        out_handle == nullptr) {
      return YUKIIHOOK_C_NULL_POINTER;
    }
    constexpr uint32_t kKnownFlags = YUKIIHOOK_C_SLOT_SAFE_RECLAIM | YUKIIHOOK_C_SLOT_NO_REENTRANT |
                                     YUKIIHOOK_C_SLOT_THUMB_CALLABLE;
    if ((flags & ~kKnownFlags) != 0U) return YUKIIHOOK_C_INVALID_ARGUMENT;

#if YUKIIHOOK_ARCH_SUPPORTED
    const int32_t prepared = prepare_engine_dispatch();
    if (prepared != YUKIIHOOK_C_SUCCESS) return prepared;
    replacement =
        reinterpret_cast<void*>(strip_pac_insn_ptr(reinterpret_cast<uintptr_t>(replacement)));
#if defined(__aarch64__)
    ensure_a64_vec_caps_initialized();
#elif defined(__arm__)
    ensure_a32_vfp_mode_initialized();
#endif
#if defined(__arm__)
    const bool thumb_callable = (flags & YUKIIHOOK_C_SLOT_THUMB_CALLABLE) != 0U;
#else
    const bool thumb_callable = false;
#endif

    auto* slot = arena::alloc_obj<yukiihook_c_slot_interceptor>();
    auto* prec = arena::alloc_obj<ProxyRecord>();
    if (slot == nullptr || prec == nullptr) {
      arena::free_obj(slot);
      proxy_release(prec);
      return YUKIIHOOK_C_OUT_OF_MEMORY;
    }
    slot->kind = SlotInterceptorKind::kClosure;
    slot->thumb_callable = thumb_callable;
    bool indet = false;
    if (!chain_detail::alloc_relay_stub(reinterpret_cast<uintptr_t>(&slot->original_value),
                                        thumb_callable, &slot->downstream_stub,
                                        &slot->downstream_stub_pooled, true, &indet,
                                        &slot->downstream_stub_gen)) {
      arena::free_obj(slot);
      proxy_release(prec);
      return indet ? YUKIIHOOK_C_INDETERMINATE : YUKIIHOOK_C_NO_TRAMPOLINE_MAPPING;
    }
    prec->target.store(replacement, std::memory_order_relaxed);
    prec->bypass_target.store(slot->downstream_stub, std::memory_order_relaxed);
    prec->user_data = user_data;
    prec->has_closure = true;
    prec->no_reentrant = (flags & YUKIIHOOK_C_SLOT_NO_REENTRANT) != 0U;
    prec->need_exit = true;
    if (!alloc_proxy_stub(prec, &slot->entry_stub, &slot->entry_stub_pooled, true, &indet,
                          thumb_callable, &slot->entry_stub_gen)) {
      chain_detail::retire_relay_stub(slot->downstream_stub, slot->downstream_stub_pooled, false,
                                      slot->downstream_stub_gen);
      arena::free_obj(slot);
      proxy_release(prec);
      return indet ? YUKIIHOOK_C_INDETERMINATE : YUKIIHOOK_C_NO_TRAMPOLINE_MAPPING;
    }
    slot->closure_proxy = prec;

    {
      arena::LockGuard<arena::InternalMutex> lock(mutex_);
      drain_retired_locked(false);
      slot->next = active_head_;
      active_head_ = slot;
    }
    *out_stub_entry = slot->entry_stub;
    *out_original_slot = &slot->original_value;
    *out_handle = slot;
    return YUKIIHOOK_C_SUCCESS;
#else
    (void)user_data;
    return YUKIIHOOK_C_UNSUPPORTED_ARCHITECTURE;
#endif
  }

  [[nodiscard]] int32_t create_chain(uint32_t flags, void** out_stub_entry,
                                     void*** out_original_slot,
                                     yukiihook_c_slot_interceptor** out_handle) noexcept {
    if (out_stub_entry != nullptr) *out_stub_entry = nullptr;
    if (out_original_slot != nullptr) *out_original_slot = nullptr;
    if (out_handle != nullptr) *out_handle = nullptr;
    if (out_stub_entry == nullptr || out_original_slot == nullptr || out_handle == nullptr) {
      return YUKIIHOOK_C_NULL_POINTER;
    }
    constexpr uint32_t kKnownFlags =
        YUKIIHOOK_C_SLOT_SAFE_RECLAIM | YUKIIHOOK_C_SLOT_THUMB_CALLABLE;
    if ((flags & ~kKnownFlags) != 0U) return YUKIIHOOK_C_INVALID_ARGUMENT;

#if YUKIIHOOK_ARCH_SUPPORTED
    const int32_t prepared = prepare_engine_dispatch();
    if (prepared != YUKIIHOOK_C_SUCCESS) return prepared;
#if defined(__aarch64__)
    ensure_a64_vec_caps_initialized();
#elif defined(__arm__)
    ensure_a32_vfp_mode_initialized();
#endif
    const bool safe_reclaim = (flags & YUKIIHOOK_C_SLOT_SAFE_RECLAIM) != 0U;
#if defined(__arm__)
    const bool thumb_callable = (flags & YUKIIHOOK_C_SLOT_THUMB_CALLABLE) != 0U;
#else
    const bool thumb_callable = false;
#endif

    auto* slot = arena::alloc_obj<yukiihook_c_slot_interceptor>();
    if (slot == nullptr) return YUKIIHOOK_C_OUT_OF_MEMORY;
    slot->kind = SlotInterceptorKind::kChain;
    slot->thumb_callable = thumb_callable;
    bool indet = false;
    if (!chain_detail::alloc_relay_stub(reinterpret_cast<uintptr_t>(&slot->original_value),
                                        thumb_callable, &slot->downstream_stub,
                                        &slot->downstream_stub_pooled, true, &indet,
                                        &slot->downstream_stub_gen)) {
      arena::free_obj(slot);
      return indet ? YUKIIHOOK_C_INDETERMINATE : YUKIIHOOK_C_NO_TRAMPOLINE_MAPPING;
    }
    __atomic_store_n(&slot->head_target, slot->downstream_stub, __ATOMIC_RELAXED);
    if (!chain_detail::alloc_relay_stub(reinterpret_cast<uintptr_t>(&slot->head_target),
                                        thumb_callable, &slot->chain_relay_stub,
                                        &slot->chain_relay_stub_pooled, true, &indet,
                                        &slot->chain_relay_stub_gen)) {
      chain_detail::retire_relay_stub(slot->downstream_stub, slot->downstream_stub_pooled, false,
                                      slot->downstream_stub_gen);
      arena::free_obj(slot);
      return indet ? YUKIIHOOK_C_INDETERMINATE : YUKIIHOOK_C_NO_TRAMPOLINE_MAPPING;
    }
    if (safe_reclaim) {
      auto* prec = arena::alloc_obj<ProxyRecord>();
      if (prec == nullptr) {
        chain_detail::retire_relay_stub(slot->chain_relay_stub, slot->chain_relay_stub_pooled,
                                        false, slot->chain_relay_stub_gen);
        chain_detail::retire_relay_stub(slot->downstream_stub, slot->downstream_stub_pooled, false,
                                        slot->downstream_stub_gen);
        arena::free_obj(slot);
        return YUKIIHOOK_C_OUT_OF_MEMORY;
      }
      prec->target.store(slot->chain_relay_stub, std::memory_order_relaxed);
      prec->bypass_target.store(slot->downstream_stub, std::memory_order_relaxed);
      prec->need_exit = true;
      if (!alloc_proxy_stub(prec, &slot->entry_stub, &slot->entry_stub_pooled, true, &indet,
                            thumb_callable, &slot->entry_stub_gen)) {
        proxy_release(prec);
        chain_detail::retire_relay_stub(slot->chain_relay_stub, slot->chain_relay_stub_pooled,
                                        false, slot->chain_relay_stub_gen);
        chain_detail::retire_relay_stub(slot->downstream_stub, slot->downstream_stub_pooled, false,
                                        slot->downstream_stub_gen);
        arena::free_obj(slot);
        return indet ? YUKIIHOOK_C_INDETERMINATE : YUKIIHOOK_C_NO_TRAMPOLINE_MAPPING;
      }
      slot->chain_entry_proxy = prec;
    } else {
      slot->entry_stub = slot->chain_relay_stub;
      slot->entry_stub_gen = slot->chain_relay_stub_gen;
      slot->entry_stub_pooled = slot->chain_relay_stub_pooled;
      slot->chain_relay_stub = nullptr;
      slot->chain_relay_stub_gen = 0U;
      slot->chain_relay_stub_pooled = false;
    }

    {
      arena::LockGuard<arena::InternalMutex> lock(mutex_);
      drain_retired_locked(false);
      slot->next = active_head_;
      active_head_ = slot;
    }
    *out_stub_entry = slot->entry_stub;
    *out_original_slot = &slot->original_value;
    *out_handle = slot;
    return YUKIIHOOK_C_SUCCESS;
#else
    return YUKIIHOOK_C_UNSUPPORTED_ARCHITECTURE;
#endif
  }

  [[nodiscard]] int32_t chain_add(yukiihook_c_slot_interceptor* interceptor, void* replacement,
                                  void* user_data, uint32_t flags, void** out_next_callable,
                                  yukiihook_c_chain_node** out_node) noexcept {
    if (out_next_callable != nullptr) *out_next_callable = nullptr;
    if (out_node != nullptr) *out_node = nullptr;
    if (interceptor == nullptr || replacement == nullptr || out_node == nullptr) {
      return YUKIIHOOK_C_NULL_POINTER;
    }
    constexpr uint32_t kKnownFlags = YUKIIHOOK_C_SLOT_SAFE_RECLAIM | YUKIIHOOK_C_SLOT_NO_REENTRANT |
                                     YUKIIHOOK_C_SLOT_CHAIN_APPEND;
    if ((flags & ~kKnownFlags) != 0U) return YUKIIHOOK_C_INVALID_ARGUMENT;

#if YUKIIHOOK_ARCH_SUPPORTED
    replacement =
        reinterpret_cast<void*>(strip_pac_insn_ptr(reinterpret_cast<uintptr_t>(replacement)));
#if defined(__aarch64__)
    ensure_a64_vec_caps_initialized();
#elif defined(__arm__)
    ensure_a32_vfp_mode_initialized();
#endif
    const bool no_reentrant = (flags & YUKIIHOOK_C_SLOT_NO_REENTRANT) != 0U;
    const bool chain_append = (flags & YUKIIHOOK_C_SLOT_CHAIN_APPEND) != 0U;

    arena::LockGuard<arena::InternalMutex> lock(mutex_);
    drain_retired_locked(false);
    if (!is_active_locked(interceptor) || interceptor->kind != SlotInterceptorKind::kChain) {
      return YUKIIHOOK_C_INVALID_ARGUMENT;
    }

    if (next_node_id_ >= (UINTPTR_MAX >> 1U)) {
      return YUKIIHOOK_C_OUT_OF_MEMORY;
    }
    auto* node = arena::alloc_obj<HookNode>();
    if (node == nullptr) {
      return YUKIIHOOK_C_OUT_OF_MEMORY;
    }
    const uintptr_t tok = static_cast<uintptr_t>(++next_node_id_);
    node->node_id = tok;
    node->handler = replacement;
    node->owner_slot = interceptor;
    if (chain_append && interceptor->chain_head != nullptr) {
      __atomic_store_n(&node->next_target, interceptor->downstream_stub, __ATOMIC_RELAXED);
    } else {
      void* prev_head = __atomic_load_n(&interceptor->head_target, __ATOMIC_RELAXED);
      __atomic_store_n(&node->next_target, prev_head, __ATOMIC_RELAXED);
    }

    bool indet = false;
    if (!chain_detail::alloc_relay_stub(
            reinterpret_cast<uintptr_t>(&node->next_target), interceptor->thumb_callable,
            &node->next_stub, &node->next_stub_pooled, true, &indet, &node->next_stub_gen)) {
      arena::free_obj(node);
      return indet ? YUKIIHOOK_C_INDETERMINATE : YUKIIHOOK_C_NO_TRAMPOLINE_MAPPING;
    }

    auto* prec = arena::alloc_obj<ProxyRecord>();
    if (prec == nullptr) {
      chain_detail::retire_relay_stub(node->next_stub, node->next_stub_pooled, false,
                                      node->next_stub_gen);
      arena::free_obj(node);
      return YUKIIHOOK_C_OUT_OF_MEMORY;
    }
    prec->target.store(replacement, std::memory_order_relaxed);
    prec->bypass_target.store(node->next_stub, std::memory_order_relaxed);
    prec->target_address = reinterpret_cast<uintptr_t>(interceptor);
    prec->user_data = user_data;
    prec->has_closure = true;
    prec->no_reentrant = no_reentrant;
    prec->need_exit = true;
    if (!alloc_proxy_stub(prec, &node->node_proxy_stub, &node->node_proxy_stub_pooled, true, &indet,
                          interceptor->thumb_callable, &node->node_proxy_stub_gen)) {
      proxy_release(prec);
      chain_detail::retire_relay_stub(node->next_stub, node->next_stub_pooled, false,
                                      node->next_stub_gen);
      arena::free_obj(node);
      return indet ? YUKIIHOOK_C_INDETERMINATE : YUKIIHOOK_C_NO_TRAMPOLINE_MAPPING;
    }
    node->node_proxy = prec;
    node->dispatch_target = node->node_proxy_stub;

    if (out_next_callable != nullptr) {
      __atomic_store_n(out_next_callable, node->next_stub, __ATOMIC_RELEASE);
    }
    if (chain_append && interceptor->chain_head != nullptr) {
      node->next = nullptr;
      node->live_next_node = nullptr;
      auto* tail = static_cast<HookNode*>(interceptor->chain_head);
      while (tail->next != nullptr) tail = tail->next;
      tail->next = node;
      tail->live_next_node = node;
      recompute_chain_subsequent(static_cast<HookNode*>(interceptor->chain_head),
                                 interceptor->chain_entry_proxy != nullptr);
      __atomic_store_n(&tail->next_target, node->dispatch_target, __ATOMIC_RELEASE);
    } else {
      auto* old_head = static_cast<HookNode*>(interceptor->chain_head);
      node->next = old_head;
      node->live_next_node = old_head;
      interceptor->chain_head = node;
      if (node->node_proxy != nullptr) {
        node->node_proxy->is_chain_subsequent.store(interceptor->chain_entry_proxy != nullptr,
                                                    std::memory_order_release);
      }
      __atomic_store_n(&interceptor->head_target, node->dispatch_target, __ATOMIC_RELEASE);
      recompute_chain_subsequent(static_cast<HookNode*>(interceptor->chain_head),
                                 interceptor->chain_entry_proxy != nullptr);
    }
    *out_node = encode_slot_chain_node_token(tok);
    return YUKIIHOOK_C_SUCCESS;
#else
    (void)user_data;
    return YUKIIHOOK_C_UNSUPPORTED_ARCHITECTURE;
#endif
  }

  [[nodiscard]] int32_t chain_remove(yukiihook_c_slot_interceptor* interceptor,
                                     yukiihook_c_chain_node* node_handle) noexcept {
    if (interceptor == nullptr || node_handle == nullptr) return YUKIIHOOK_C_NULL_POINTER;
#if YUKIIHOOK_ARCH_SUPPORTED
    if (!is_slot_chain_node_token(node_handle)) return YUKIIHOOK_C_NOT_FOUND;
    const uint64_t token_id = decode_slot_chain_node_token(node_handle);
    if (token_id == 0U) return YUKIIHOOK_C_NOT_FOUND;
    prune_current_thread_unwound_frames();
    reclaim_dead_and_empty_thread_segments();
    arena::LockGuard<arena::InternalMutex> lock(mutex_);
    drain_retired_locked(false);
    if (!is_active_locked(interceptor) || interceptor->kind != SlotInterceptorKind::kChain) {
      return YUKIIHOOK_C_NOT_FOUND;
    }
    return remove_node_from_interceptor_locked(interceptor, token_id) ? YUKIIHOOK_C_SUCCESS
                                                                      : YUKIIHOOK_C_NOT_FOUND;
#else
    return YUKIIHOOK_C_UNSUPPORTED_ARCHITECTURE;
#endif
  }

  [[nodiscard]] int32_t chain_remove_by_token(uint64_t token_id,
                                              bool wait_callbacks = false) noexcept {
    if (token_id == 0U) return YUKIIHOOK_C_NOT_FOUND;
#if YUKIIHOOK_ARCH_SUPPORTED
    prune_current_thread_unwound_frames();
    reclaim_dead_and_empty_thread_segments();
    ProxyRecord* wait_proxy = nullptr;
    {
      arena::LockGuard<arena::InternalMutex> lock(mutex_);
      drain_retired_locked(false);
      for (yukiihook_c_slot_interceptor* cur = active_head_; cur != nullptr; cur = cur->next) {
        if (cur->released || cur->kind != SlotInterceptorKind::kChain) continue;
        if (remove_node_from_interceptor_locked(cur, token_id,
                                                wait_callbacks ? &wait_proxy : nullptr)) {
          if (wait_proxy == nullptr) return YUKIIHOOK_C_SUCCESS;
          break;
        }
      }
      if (wait_proxy == nullptr) return YUKIIHOOK_C_NOT_FOUND;
    }
    const bool waited = wait_for_proxy_callbacks(wait_proxy);
    proxy_release(wait_proxy);
    drain_retired(false);
    return waited ? YUKIIHOOK_C_SUCCESS : YUKIIHOOK_C_CONCURRENT_UNSAFE;
#else
    (void)wait_callbacks;
    return YUKIIHOOK_C_NOT_FOUND;
#endif
  }

  [[nodiscard]] int32_t create_listener(uint32_t flags, void** out_stub_entry,
                                        void*** out_original_slot,
                                        yukiihook_c_slot_interceptor** out_handle) noexcept {
#if !YUKIIHOOK_ENABLE_LISTENER
    (void)flags;
    if (out_stub_entry != nullptr) *out_stub_entry = nullptr;
    if (out_original_slot != nullptr) *out_original_slot = nullptr;
    if (out_handle != nullptr) *out_handle = nullptr;
    return YUKIIHOOK_C_FEATURE_DISABLED;
#else
    if (out_stub_entry != nullptr) *out_stub_entry = nullptr;
    if (out_original_slot != nullptr) *out_original_slot = nullptr;
    if (out_handle != nullptr) *out_handle = nullptr;
    if (out_stub_entry == nullptr || out_original_slot == nullptr || out_handle == nullptr) {
      return YUKIIHOOK_C_NULL_POINTER;
    }
    if ((flags & ~uint32_t{YUKIIHOOK_C_SLOT_THUMB_CALLABLE}) != 0U) {
      return YUKIIHOOK_C_INVALID_ARGUMENT;
    }

#if YUKIIHOOK_ARCH_SUPPORTED
    const int32_t prepared = prepare_engine_dispatch();
    if (prepared != YUKIIHOOK_C_SUCCESS) return prepared;
#if defined(__aarch64__)
    ensure_a64_vec_caps_initialized();
#endif
#if defined(__arm__)
    const bool thumb_callable = (flags & YUKIIHOOK_C_SLOT_THUMB_CALLABLE) != 0U;
#else
    const bool thumb_callable = false;
#endif
    auto* slot = arena::alloc_obj<yukiihook_c_slot_interceptor>();
    auto* hub = arena::alloc_obj<ListenerTargetHub>();
    if (slot == nullptr || hub == nullptr) {
      arena::free_obj(slot);
      arena::free_obj(hub);
      return YUKIIHOOK_C_OUT_OF_MEMORY;
    }
    slot->kind = SlotInterceptorKind::kListener;
    slot->thumb_callable = thumb_callable;
    bool indet = false;
    if (!chain_detail::alloc_relay_stub(reinterpret_cast<uintptr_t>(&slot->original_value),
                                        thumb_callable, &slot->downstream_stub,
                                        &slot->downstream_stub_pooled, true, &indet,
                                        &slot->downstream_stub_gen)) {
      arena::free_obj(slot);
      arena::free_obj(hub);
      return indet ? YUKIIHOOK_C_INDETERMINATE : YUKIIHOOK_C_NO_TRAMPOLINE_MAPPING;
    }
    hub->target = slot->downstream_stub;
#if YUKIIHOOK_ARCH_X86
    hub->slot_original_cell.store(&slot->original_value, std::memory_order_release);
#endif
    hub->raw_target_addr = 0U;
    hub->lr_thunk_reg = 0xffU;
    __atomic_store_n(&hub->next_callable, slot->downstream_stub, __ATOMIC_RELAXED);
#if defined(__arm__)
    ensure_a32_vfp_mode_initialized();
    hub->has_vfpd32 = arm32_has_vfpd32() ? 1U : 0U;
#if YUKIIHOOK_ENABLE_LISTENER
    void* disp = reinterpret_cast<void*>(yukiihook_listener_dispatch_a32);
#else
    void* disp = nullptr;
#endif
#elif defined(__x86_64__)
    void* disp = reinterpret_cast<void*>(yukiihook_listener_dispatch_x64);
#elif defined(__i386__)
    void* disp = reinterpret_cast<void*>(yukiihook_listener_dispatch_x86);
#else
#if YUKIIHOOK_ENABLE_LISTENER
    void* disp = (process_gcs_mode() == GcsMode::kEnabledStrict)
                     ? reinterpret_cast<void*>(yukiihook_listener_dispatch_gcs_a64)
                     : reinterpret_cast<void*>(yukiihook_listener_dispatch_a64);
#else
    void* disp = nullptr;
#endif
#endif
    if (!alloc_dispatch_stub(hub, disp, &hub->entry_stub, &hub->entry_stub_pooled, true, &indet,
                             thumb_callable, &hub->entry_stub_gen)) {
      chain_detail::retire_relay_stub(slot->downstream_stub, slot->downstream_stub_pooled, false,
                                      slot->downstream_stub_gen);
      arena::free_obj(slot);
      arena::free_obj(hub);
      return indet ? YUKIIHOOK_C_INDETERMINATE : YUKIIHOOK_C_NO_TRAMPOLINE_MAPPING;
    }
    slot->entry_stub = hub->entry_stub;
    slot->listener_hub = hub;

    {
      arena::LockGuard<arena::InternalMutex> lock(mutex_);
      drain_retired_locked(false);
      slot->next = active_head_;
      active_head_ = slot;
    }
    *out_stub_entry = slot->entry_stub;
    *out_original_slot = &slot->original_value;
    *out_handle = slot;
    return YUKIIHOOK_C_SUCCESS;
#else
    return YUKIIHOOK_C_UNSUPPORTED_ARCHITECTURE;
#endif
#endif
  }

  [[nodiscard]] int32_t listener_add(yukiihook_c_slot_interceptor* interceptor,
                                     const yukiihook_c_invocation_listener* spec,
                                     yukiihook_c_listener** out_listener) noexcept {
    if (out_listener != nullptr) *out_listener = nullptr;
    if (interceptor == nullptr || spec == nullptr || out_listener == nullptr) {
      return YUKIIHOOK_C_NULL_POINTER;
    }
#if YUKIIHOOK_ARCH_SUPPORTED
    ListenerTargetHub* hub = nullptr;
    {
      arena::LockGuard<arena::InternalMutex> lock(mutex_);
      if (!is_active_locked(interceptor) || interceptor->kind != SlotInterceptorKind::kListener) {
        return YUKIIHOOK_C_INVALID_ARGUMENT;
      }
      hub = static_cast<ListenerTargetHub*>(interceptor->listener_hub);
      hub_acquire(hub);
    }
    const int32_t rc = listener_manager_attach_standalone(hub, spec, out_listener);
    hub_release(hub);
    return rc;
#else
    return YUKIIHOOK_C_UNSUPPORTED_ARCHITECTURE;
#endif
  }

  [[nodiscard]] int32_t listener_remove(yukiihook_c_slot_interceptor* interceptor,
                                        yukiihook_c_listener* listener) noexcept {
    if (interceptor == nullptr || listener == nullptr) return YUKIIHOOK_C_NULL_POINTER;
#if YUKIIHOOK_ARCH_SUPPORTED
    ListenerTargetHub* hub = nullptr;
    {
      arena::LockGuard<arena::InternalMutex> lock(mutex_);
      if (!is_active_locked(interceptor) || interceptor->kind != SlotInterceptorKind::kListener) {
        return YUKIIHOOK_C_NOT_FOUND;
      }
      hub = static_cast<ListenerTargetHub*>(interceptor->listener_hub);
      hub_acquire(hub);
    }
    const int32_t rc = listener_manager_detach_standalone(hub, listener);
    hub_release(hub);
    return rc;
#else
    return YUKIIHOOK_C_UNSUPPORTED_ARCHITECTURE;
#endif
  }

  [[nodiscard]] int32_t active_calls(const yukiihook_c_slot_interceptor* interceptor,
                                     uint32_t* out_active_calls) noexcept {
    if (interceptor == nullptr || out_active_calls == nullptr) return YUKIIHOOK_C_NULL_POINTER;
    *out_active_calls = 0U;
#if YUKIIHOOK_ARCH_SUPPORTED
    prune_current_thread_unwound_frames();
    reclaim_dead_and_empty_thread_segments();
    arena::LockGuard<arena::InternalMutex> lock(mutex_);
    if (!is_active_locked(interceptor)) return YUKIIHOOK_C_NOT_FOUND;
    *out_active_calls = compute_slot_active_calls_locked(interceptor);
    return YUKIIHOOK_C_SUCCESS;
#else
    return YUKIIHOOK_C_UNSUPPORTED_ARCHITECTURE;
#endif
  }

  [[nodiscard]] int32_t release(yukiihook_c_slot_interceptor* interceptor) noexcept {
    if (interceptor == nullptr) return YUKIIHOOK_C_NULL_POINTER;
#if YUKIIHOOK_ARCH_SUPPORTED
    prune_current_thread_unwound_frames();
    ListenerTargetHub* detach_hub = nullptr;
    {
      arena::LockGuard<arena::InternalMutex> lock(mutex_);
      drain_retired_locked(false);
      yukiihook_c_slot_interceptor* prev = nullptr;
      yukiihook_c_slot_interceptor* cur = active_head_;
      while (cur != nullptr && cur != interceptor) {
        prev = cur;
        cur = cur->next;
      }
      if (cur == nullptr) return YUKIIHOOK_C_NOT_FOUND;
      if (prev == nullptr)
        active_head_ = cur->next;
      else
        prev->next = cur->next;
      cur->next = nullptr;
      cur->released = true;

      if (cur->closure_proxy != nullptr) {
        auto* cproxy = static_cast<ProxyRecord*>(cur->closure_proxy);
        cproxy->target.store(cur->downstream_stub, std::memory_order_seq_cst);
        cproxy->bypassed.store(true, std::memory_order_seq_cst);
      }
      if (cur->kind == SlotInterceptorKind::kChain) {
        __atomic_store_n(&cur->head_target, cur->downstream_stub, __ATOMIC_RELEASE);
        if (cur->chain_entry_proxy != nullptr) {
          auto* eproxy = static_cast<ProxyRecord*>(cur->chain_entry_proxy);
          eproxy->target.store(cur->downstream_stub, std::memory_order_seq_cst);
          eproxy->bypassed.store(true, std::memory_order_seq_cst);
        }
        auto* n = static_cast<HookNode*>(cur->chain_head);
        cur->chain_head = nullptr;
        const bool defer = !single_threaded_and_outside_dispatch();
        while (n != nullptr) {
          HookNode* next_n = n->next;
          __atomic_store_n(&n->next_target, cur->downstream_stub, __ATOMIC_RELEASE);
          if (n->node_proxy != nullptr) {
            n->node_proxy->target.store(cur->downstream_stub, std::memory_order_seq_cst);
            n->node_proxy->bypassed.store(true, std::memory_order_seq_cst);
          }
          retire_chain_node_locked(n, static_cast<ProxyRecord*>(cur->chain_entry_proxy), defer);
          n = next_n;
        }
        for (RetiredChainNode* rn = retired_nodes_; rn != nullptr; rn = rn->next) {
          auto* hn = static_cast<HookNode*>(rn->node);
          if (hn != nullptr && hn->owner_slot == cur) {
            __atomic_store_n(&hn->next_target, cur->downstream_stub, __ATOMIC_RELEASE);
            if (hn->node_proxy != nullptr) {
              hn->node_proxy->target.store(cur->downstream_stub, std::memory_order_seq_cst);
              hn->node_proxy->bypassed.store(true, std::memory_order_seq_cst);
            }
          }
        }
        for (HookNode* hn = static_cast<HookNode*>(cur->oom_retired_head); hn != nullptr;
             hn = hn->next) {
          __atomic_store_n(&hn->next_target, cur->downstream_stub, __ATOMIC_RELEASE);
          if (hn->node_proxy != nullptr) {
            hn->node_proxy->target.store(cur->downstream_stub, std::memory_order_seq_cst);
            hn->node_proxy->bypassed.store(true, std::memory_order_seq_cst);
          }
        }
      }
      if (cur->listener_hub != nullptr) {
        detach_hub = static_cast<ListenerTargetHub*>(cur->listener_hub);
#if YUKIIHOOK_ARCH_X86
        detach_hub->slot_original_cell.store(nullptr, std::memory_order_release);
#endif
        hub_acquire(detach_hub);
        cur->retired_listener_hub = detach_hub;
        cur->listener_hub = nullptr;
      }

      const uint32_t mode = alloc_detail::current_reclaim_mode();
      const bool sync_reclaim = single_threaded_and_outside_dispatch();
      const bool manual_only =
          mode == YUKIIHOOK_C_RECLAIM_MANUAL_ONLY || mode == YUKIIHOOK_C_RECLAIM_NEVER;
      if (sync_reclaim && !manual_only && detach_hub == nullptr) {
        std::atomic_thread_fence(std::memory_order_seq_cst);
      }
      if (sync_reclaim && !manual_only && detach_hub == nullptr &&
          !slot_has_active_refs_locked(cur)) {
        destroy_slot(cur);
      } else {
        cur->ready_ns =
            manual_only
                ? UINT64_MAX
                : (sync_reclaim
                       ? 0ULL
                       : alloc_detail::ready_ns_after(alloc_detail::current_reclaim_grace_ns()));
        cur->next = retired_slots_;
        retired_slots_ = cur;
      }
    }
    if (detach_hub != nullptr) {
      listener_manager_retire_standalone(detach_hub);
    }
    return YUKIIHOOK_C_SUCCESS;
#else
    return YUKIIHOOK_C_UNSUPPORTED_ARCHITECTURE;
#endif
  }

  void drain_retired(bool force) noexcept {
    arena::LockGuard<arena::InternalMutex> lock(mutex_);
    drain_retired_locked(force);
  }

  [[nodiscard]] bool idle() noexcept {
    arena::LockGuard<arena::InternalMutex> lock(mutex_);
    drain_retired_locked(false);
    return draining_in_progress_ == 0U && active_head_ == nullptr && retired_slots_ == nullptr &&
           retired_nodes_ == nullptr;
  }

  [[nodiscard]] bool has_active_interceptors() noexcept {
    arena::LockGuard<arena::InternalMutex> lock(mutex_);
    return active_head_ != nullptr;
  }

  [[nodiscard]] bool strictly_empty() noexcept {
    arena::LockGuard<arena::InternalMutex> lock(mutex_);
    return draining_in_progress_ == 0U && active_head_ == nullptr && retired_slots_ == nullptr &&
           retired_nodes_ == nullptr;
  }

 private:
  struct RetiredChainNode {
    void* node = nullptr;
    void* entry_proxy = nullptr;
    uint64_t ready_ns = 0;
    RetiredChainNode* next = nullptr;
  };

#if YUKIIHOOK_ARCH_SUPPORTED
  [[nodiscard]] bool remove_node_from_interceptor_locked(
      yukiihook_c_slot_interceptor* interceptor, uint64_t token_id,
      ProxyRecord** out_wait_proxy = nullptr) noexcept {
    HookNode* prev = nullptr;
    auto* cur = static_cast<HookNode*>(interceptor->chain_head);
    while (cur != nullptr && cur->node_id != token_id) {
      prev = cur;
      cur = cur->next;
    }
    if (cur == nullptr) return false;
    void* next_fn = __atomic_load_n(&cur->next_target, __ATOMIC_RELAXED);
    if (prev == nullptr) {
      interceptor->chain_head = cur->next;
      // Clear is_chain_subsequent on the new head before publishing head_target so concurrent
      // callers entering the new head do not inherit an unrelated outer caller address.
      recompute_chain_subsequent(static_cast<HookNode*>(interceptor->chain_head),
                                 interceptor->chain_entry_proxy != nullptr);
      __atomic_store_n(&interceptor->head_target, next_fn, __ATOMIC_RELEASE);
    } else {
      prev->next = cur->next;
      prev->live_next_node = cur->next;
      __atomic_store_n(&prev->next_target, next_fn, __ATOMIC_RELEASE);
      recompute_chain_subsequent(static_cast<HookNode*>(interceptor->chain_head),
                                 interceptor->chain_entry_proxy != nullptr);
    }
    for (RetiredChainNode* rn = retired_nodes_; rn != nullptr; rn = rn->next) {
      auto* hn = static_cast<HookNode*>(rn->node);
      if (hn == nullptr || hn->live_next_node != cur) continue;
      hn->live_next_node = cur->next;
      __atomic_store_n(&hn->next_target, next_fn, __ATOMIC_RELEASE);
      if (hn->node_proxy != nullptr &&
          hn->node_proxy->target.load(std::memory_order_acquire) == cur->dispatch_target) {
        hn->node_proxy->target.store(next_fn, std::memory_order_seq_cst);
        hn->node_proxy->bypassed.store(true, std::memory_order_seq_cst);
      }
    }
    for (HookNode* hn = static_cast<HookNode*>(interceptor->oom_retired_head); hn != nullptr;
         hn = hn->next) {
      if (hn->live_next_node != cur) continue;
      hn->live_next_node = cur->next;
      __atomic_store_n(&hn->next_target, next_fn, __ATOMIC_RELEASE);
      if (hn->node_proxy != nullptr &&
          hn->node_proxy->target.load(std::memory_order_acquire) == cur->dispatch_target) {
        hn->node_proxy->target.store(next_fn, std::memory_order_seq_cst);
        hn->node_proxy->bypassed.store(true, std::memory_order_seq_cst);
      }
    }
    if (cur->node_proxy != nullptr) {
      cur->node_proxy->target.store(next_fn, std::memory_order_seq_cst);
      cur->node_proxy->bypassed.store(true, std::memory_order_seq_cst);
      if (out_wait_proxy != nullptr) {
        *out_wait_proxy = cur->node_proxy;
        proxy_acquire(cur->node_proxy);
      }
    }
    retire_chain_node_locked(cur, static_cast<ProxyRecord*>(interceptor->chain_entry_proxy),
                             !single_threaded_and_outside_dispatch());
    return true;
  }

  [[nodiscard]] bool is_active_locked(const yukiihook_c_slot_interceptor* target) const noexcept {
    for (const yukiihook_c_slot_interceptor* c = active_head_; c != nullptr; c = c->next) {
      if (c == target) return !c->released;
    }
    return false;
  }

  [[nodiscard]] uint32_t compute_slot_active_calls_locked(
      const yukiihook_c_slot_interceptor* s) const noexcept {
    uint32_t total = 0U;
    if (s->closure_proxy != nullptr) {
      total += static_cast<const ProxyRecord*>(s->closure_proxy)
                   ->active_calls.load(std::memory_order_acquire);
    }
    if (s->chain_entry_proxy != nullptr) {
      total += static_cast<const ProxyRecord*>(s->chain_entry_proxy)
                   ->active_calls.load(std::memory_order_seq_cst);
    } else if (s->kind == SlotInterceptorKind::kChain) {
      uint32_t head_calls = 0U;
      uint32_t max_node_calls = 0U;
      for (const auto* n = static_cast<const HookNode*>(s->chain_head); n != nullptr; n = n->next) {
        if (n->node_proxy != nullptr) {
          const uint32_t c = n->node_proxy->active_calls.load(std::memory_order_seq_cst);
          if (!n->node_proxy->is_chain_subsequent.load(std::memory_order_acquire)) {
            head_calls += c;
          }
          if (c > max_node_calls) max_node_calls = c;
        }
      }
      for (const RetiredChainNode* r = retired_nodes_; r != nullptr; r = r->next) {
        const auto* n = static_cast<const HookNode*>(r->node);
        if (n != nullptr && n->owner_slot == s && n->node_proxy != nullptr) {
          const uint32_t c = n->node_proxy->active_calls.load(std::memory_order_seq_cst);
          if (c > max_node_calls) max_node_calls = c;
        }
      }
      for (const auto* n = static_cast<const HookNode*>(s->oom_retired_head); n != nullptr;
           n = n->next) {
        if (n->node_proxy != nullptr) {
          const uint32_t c = n->node_proxy->active_calls.load(std::memory_order_seq_cst);
          if (c > max_node_calls) max_node_calls = c;
        }
      }
      total += (head_calls > max_node_calls) ? head_calls : max_node_calls;
    }
    const auto* hub = static_cast<const ListenerTargetHub*>(
        s->listener_hub != nullptr ? s->listener_hub : s->retired_listener_hub);
    if (hub != nullptr) {
      total += hub->active_calls.load(std::memory_order_acquire);
    }
    return total;
  }

  [[nodiscard]] bool slot_has_active_refs_locked(
      const yukiihook_c_slot_interceptor* s) const noexcept {
    if (compute_slot_active_calls_locked(s) != 0U) return true;
    for (const auto* n = static_cast<const HookNode*>(s->chain_head); n != nullptr; n = n->next) {
      if (n->node_proxy != nullptr &&
          n->node_proxy->active_calls.load(std::memory_order_seq_cst) != 0U) {
        return true;
      }
    }
    if (s->retired_listener_hub != nullptr) {
      const auto* rhub = static_cast<const ListenerTargetHub*>(s->retired_listener_hub);
      if (rhub->hub_refs.load(std::memory_order_acquire) > 1U) return true;
    }
    for (const RetiredChainNode* r = retired_nodes_; r != nullptr; r = r->next) {
      const auto* n = static_cast<const HookNode*>(r->node);
      if (n != nullptr && n->owner_slot == s) {
        return true;
      }
    }
    if (s->oom_retired_head != nullptr) return true;
    return false;
  }

  static void destroy_slot(yukiihook_c_slot_interceptor* s) noexcept {
    if (s == nullptr) return;
    auto* oom_n = static_cast<HookNode*>(s->oom_retired_head);
    s->oom_retired_head = nullptr;
    while (oom_n != nullptr) {
      HookNode* next_n = oom_n->next;
      if (oom_n->node_proxy_stub != nullptr) {
        release_dispatch_stub_after_quiescence(
            oom_n->node_proxy_stub, oom_n->node_proxy_stub_pooled, oom_n->node_proxy_stub_gen);
      }
      proxy_release(oom_n->node_proxy);
      chain_detail::retire_relay_stub(oom_n->next_stub, oom_n->next_stub_pooled, false,
                                      oom_n->next_stub_gen);
      arena::free_obj(oom_n);
      oom_n = next_n;
    }
    if (s->retired_listener_hub != nullptr) {
      hub_release(static_cast<ListenerTargetHub*>(s->retired_listener_hub));
      s->retired_listener_hub = nullptr;
    }
    if (s->closure_proxy != nullptr) {
      if (s->entry_stub != nullptr) {
        release_dispatch_stub_after_quiescence(s->entry_stub, s->entry_stub_pooled,
                                               s->entry_stub_gen);
      }
      proxy_release(static_cast<ProxyRecord*>(s->closure_proxy));
    } else if (s->kind == SlotInterceptorKind::kChain) {
      if (s->chain_entry_proxy != nullptr) {
        if (s->entry_stub != nullptr) {
          release_dispatch_stub_after_quiescence(s->entry_stub, s->entry_stub_pooled,
                                                 s->entry_stub_gen);
        }
        proxy_release(static_cast<ProxyRecord*>(s->chain_entry_proxy));
      } else if (s->entry_stub != nullptr) {
        chain_detail::retire_relay_stub(s->entry_stub, s->entry_stub_pooled, false,
                                        s->entry_stub_gen);
      }
      if (s->chain_relay_stub != nullptr) {
        chain_detail::retire_relay_stub(s->chain_relay_stub, s->chain_relay_stub_pooled, false,
                                        s->chain_relay_stub_gen);
      }
    }
    if (s->downstream_stub != nullptr) {
      chain_detail::retire_relay_stub(s->downstream_stub, s->downstream_stub_pooled, false,
                                      s->downstream_stub_gen);
    }
    arena::free_obj(s);
  }

  void retire_chain_node_locked(HookNode* node, ProxyRecord* entry_proxy, bool defer) noexcept {
    if (node == nullptr) return;
    const uint32_t mode = alloc_detail::current_reclaim_mode();
    const bool never_reclaim = mode == YUKIIHOOK_C_RECLAIM_NEVER;
    const bool manual_only = mode == YUKIIHOOK_C_RECLAIM_MANUAL_ONLY || never_reclaim;
    if (!defer && !manual_only) {
      std::atomic_thread_fence(std::memory_order_seq_cst);
    }
    const bool node_busy = node->node_proxy != nullptr &&
                           node->node_proxy->active_calls.load(std::memory_order_acquire) != 0U;
    const bool entry_busy =
        entry_proxy != nullptr && entry_proxy->active_calls.load(std::memory_order_acquire) != 0U;
    if (!defer && !manual_only && !node_busy && !entry_busy) {
      if (node->node_proxy_stub != nullptr) {
        release_dispatch_stub_after_quiescence(node->node_proxy_stub, node->node_proxy_stub_pooled,
                                               node->node_proxy_stub_gen);
      }
      proxy_release(node->node_proxy);
      chain_detail::retire_relay_stub(node->next_stub, node->next_stub_pooled, false,
                                      node->next_stub_gen);
      arena::free_obj(node);
      return;
    }
    auto* r = arena::alloc_obj<RetiredChainNode>();
    if (r == nullptr) {
      // OOM: park the bypassed node on owner_slot->oom_retired_head (separate from live chain_head)
      // while preserving reclaim mode / grace-period deadline semantics.
      if (node->owner_slot != nullptr) {
        node->oom_ready_ns =
            manual_only
                ? UINT64_MAX
                : (!defer ? 0ULL
                          : alloc_detail::ready_ns_after(alloc_detail::current_reclaim_grace_ns()));
        node->next = static_cast<HookNode*>(node->owner_slot->oom_retired_head);
        node->owner_slot->oom_retired_head = node;
      }
      return;
    }
    if (entry_proxy != nullptr) proxy_acquire(entry_proxy);
    r->node = node;
    r->entry_proxy = entry_proxy;
    r->ready_ns =
        manual_only
            ? UINT64_MAX
            : (!defer ? 0ULL
                      : alloc_detail::ready_ns_after(alloc_detail::current_reclaim_grace_ns()));
    r->next = retired_nodes_;
    retired_nodes_ = r;
  }

  [[nodiscard]] static bool retired_chain_node_ready(const RetiredChainNode* cur, uint64_t now,
                                                     bool force) noexcept {
    const bool time_ok = force || (cur->ready_ns != UINT64_MAX && now >= cur->ready_ns);
    auto* n = static_cast<HookNode*>(cur->node);
    auto* ep = static_cast<ProxyRecord*>(cur->entry_proxy);
    const bool n_done = n == nullptr || n->node_proxy == nullptr ||
                        n->node_proxy->active_calls.load(std::memory_order_seq_cst) == 0U;
    const bool e_done = ep == nullptr || ep->active_calls.load(std::memory_order_seq_cst) == 0U;
    return time_ok && n_done && e_done;
  }

  [[nodiscard]] __attribute__((noinline)) bool verify_peer_chain_node_guards_locked(
      RetiredChainNode* const* batch, size_t batch_count, size_t proxy_guard_bytes,
      size_t relay_guard_bytes) noexcept {
    constexpr size_t kRangeCap = 64U;
    quiesce_detail::GuardRange ranges[kRangeCap]{};
    size_t range_count = 0U;
    bool need_proxy_dispatch = false;
    bool overflowed = false;
    for (size_t i = 0U; i != batch_count; ++i) {
      auto* n = static_cast<HookNode*>(batch[i]->node);
      auto* ep = static_cast<ProxyRecord*>(batch[i]->entry_proxy);
      if (ep != nullptr || (n != nullptr && (n->node_proxy != nullptr ||
                                             is_static_dispatch_stub(n->node_proxy_stub)))) {
        need_proxy_dispatch = true;
      }
      if (n != nullptr) {
        if (!append_stub_guard_range(n->node_proxy_stub, proxy_guard_bytes, ranges, &range_count,
                                     kRangeCap) ||
            !append_stub_guard_range(n->next_stub, relay_guard_bytes, ranges, &range_count,
                                     kRangeCap)) {
          overflowed = true;
          break;
        }
      }
    }
    if (!overflowed && (range_count != 0U || need_proxy_dispatch)) {
      if (!append_dispatch_guard_ranges(need_proxy_dispatch, false, false, ranges, &range_count,
                                        kRangeCap)) {
        overflowed = true;
      }
    }
    bool peer_clear = !overflowed;
    if (peer_clear && range_count != 0U) {
      ++draining_in_progress_;
      mutex_.unlock();
      QuiesceGuard node_q;
      peer_clear = node_q.acquire_batch(ranges, range_count);
      node_q.release();
      mutex_.lock();
      if (draining_in_progress_ != 0U) --draining_in_progress_;
    }
    scrub_guard_ranges(ranges, kRangeCap);
    return peer_clear;
  }
#endif

  void drain_retired_locked(bool force) noexcept {
#if YUKIIHOOK_ARCH_SUPPORTED
    if (alloc_detail::current_reclaim_mode() == YUKIIHOOK_C_RECLAIM_NEVER) return;
    if (force) {
      while (draining_in_progress_ != 0U) {
        mutex_.unlock();
        raw_sys::sys_sched_yield();
        mutex_.lock();
      }
    }
    const uint64_t now = force ? UINT64_MAX : alloc_detail::monotonic_ns();
#if defined(__aarch64__)
    constexpr size_t kRelayStubGuardBytes = 48U;
#else
    constexpr size_t kRelayStubGuardBytes = 32U;
#endif
    constexpr size_t kProxyStubGuardBytes = 32U;
    const bool allow_mt_quiesce = !single_threaded_process() && !detail::is_thread_batch_quiesced();
    const bool backend_quiesces_all = detail::active_backend_allows_userspace_quiesce();
    auto node_batch_has_static_stub = [](RetiredChainNode* const* items,
                                         size_t n) noexcept -> bool {
      for (size_t i = 0U; i != n; ++i) {
        auto* hn = static_cast<HookNode*>(items[i]->node);
        if (hn != nullptr && is_static_dispatch_stub(hn->node_proxy_stub)) return true;
      }
      return false;
    };

    for (;;) {
      constexpr size_t kBatchCap = 24U;
      RetiredChainNode* batch[kBatchCap]{};
      size_t batch_count = 0U;

      RetiredChainNode* prev = nullptr;
      RetiredChainNode* cur = retired_nodes_;
      while (cur != nullptr) {
        RetiredChainNode* next = cur->next;
        if (batch_count < kBatchCap && retired_chain_node_ready(cur, now, force)) {
          if (prev == nullptr)
            retired_nodes_ = next;
          else
            prev->next = next;
          cur->next = nullptr;
          batch[batch_count++] = cur;
        } else {
          prev = cur;
        }
        cur = next;
      }
      if (batch_count == 0U) break;

      bool deferred_peer_busy = false;
      if (allow_mt_quiesce &&
          (backend_quiesces_all || node_batch_has_static_stub(batch, batch_count))) {
        if (!verify_peer_chain_node_guards_locked(batch, batch_count, kProxyStubGuardBytes,
                                                  kRelayStubGuardBytes)) {
          deferred_peer_busy = true;
          size_t safe_count = 0U;
          if (batch_count == 1U) {
            batch[0]->next = retired_nodes_;
            retired_nodes_ = batch[0];
          } else {
            for (size_t i = 0U; i != batch_count; ++i) {
              if ((!backend_quiesces_all && !node_batch_has_static_stub(&batch[i], 1U)) ||
                  verify_peer_chain_node_guards_locked(&batch[i], 1U, kProxyStubGuardBytes,
                                                       kRelayStubGuardBytes)) {
                batch[safe_count++] = batch[i];
              } else {
                batch[i]->next = retired_nodes_;
                retired_nodes_ = batch[i];
              }
            }
          }
          batch_count = safe_count;
          if (batch_count == 0U) break;
        }
      }

      for (size_t i = 0U; i != batch_count; ++i) {
        RetiredChainNode* item = batch[i];
        if (!retired_chain_node_ready(item, now, force)) {
          item->next = retired_nodes_;
          retired_nodes_ = item;
          continue;
        }
        auto* n = static_cast<HookNode*>(item->node);
        auto* ep = static_cast<ProxyRecord*>(item->entry_proxy);
        if (n != nullptr) {
          if (n->node_proxy_stub != nullptr) {
            release_dispatch_stub_after_quiescence(n->node_proxy_stub, n->node_proxy_stub_pooled,
                                                   n->node_proxy_stub_gen);
          }
          proxy_release(n->node_proxy);
          chain_detail::retire_relay_stub(n->next_stub, n->next_stub_pooled, false,
                                          n->next_stub_gen);
          arena::free_obj(n);
        }
        proxy_release(ep);
        arena::free_obj(item);
      }
      if (deferred_peer_busy) break;
    }

    {
      constexpr size_t kMaxOomRanges = 64U;
      quiesce_detail::GuardRange oom_ranges[kMaxOomRanges]{};
      size_t oom_range_count = 0U;
      HookNode* oom_candidates[kMaxOomRanges]{};
      size_t oom_cand_count = 0U;
      bool oom_overflowed = false;
      bool oom_has_static_stub = false;
      auto collect_oom_from_slot = [&](yukiihook_c_slot_interceptor* s,
                                       bool slot_time_ok) noexcept {
        if (s->oom_retired_head == nullptr) return;
        auto* ep = static_cast<ProxyRecord*>(s->chain_entry_proxy);
        if (ep != nullptr && ep->active_calls.load(std::memory_order_seq_cst) != 0U) return;
        for (HookNode* hn = static_cast<HookNode*>(s->oom_retired_head); hn != nullptr;
             hn = hn->next) {
          const bool node_time_ok =
              force || slot_time_ok || (hn->oom_ready_ns != UINT64_MAX && now >= hn->oom_ready_ns);
          if (!node_time_ok) continue;
          if (hn->node_proxy != nullptr &&
              hn->node_proxy->active_calls.load(std::memory_order_seq_cst) != 0U) {
            continue;
          }
          if (oom_cand_count >= kMaxOomRanges) {
            oom_overflowed = true;
            return;
          }
          const bool static_node = is_static_dispatch_stub(hn->node_proxy_stub);
          if (static_node) oom_has_static_stub = true;
          if (allow_mt_quiesce && (backend_quiesces_all || static_node)) {
            if ((backend_quiesces_all || static_node) &&
                !append_stub_guard_range(hn->node_proxy_stub, kProxyStubGuardBytes, oom_ranges,
                                         &oom_range_count, kMaxOomRanges)) {
              oom_overflowed = true;
              return;
            }
            if (backend_quiesces_all &&
                !append_stub_guard_range(hn->next_stub, kRelayStubGuardBytes, oom_ranges,
                                         &oom_range_count, kMaxOomRanges)) {
              oom_overflowed = true;
              return;
            }
          }
          oom_candidates[oom_cand_count++] = hn;
        }
      };
      for (yukiihook_c_slot_interceptor* act = active_head_; act != nullptr && !oom_overflowed;
           act = act->next) {
        collect_oom_from_slot(act, false);
      }
      for (yukiihook_c_slot_interceptor* ret = retired_slots_; ret != nullptr && !oom_overflowed;
           ret = ret->next) {
        const bool ret_time_ok = force || (ret->ready_ns != UINT64_MAX && now >= ret->ready_ns);
        collect_oom_from_slot(ret, ret_time_ok);
      }
      bool oom_quiesce_ok = true;
      const bool oom_need_quiesce =
          allow_mt_quiesce && (backend_quiesces_all || oom_has_static_stub);
      if (oom_cand_count != 0U && oom_need_quiesce &&
          (oom_range_count != 0U || oom_has_static_stub)) {
        if (oom_overflowed || !append_dispatch_guard_ranges(true, false, false, oom_ranges,
                                                            &oom_range_count, kMaxOomRanges)) {
          oom_quiesce_ok = false;
        } else if (oom_range_count != 0U) {
          ++draining_in_progress_;
          mutex_.unlock();
          QuiesceGuard oom_q;
          oom_quiesce_ok = oom_q.acquire_batch(oom_ranges, oom_range_count);
          oom_q.release();
          mutex_.lock();
          if (draining_in_progress_ != 0U) --draining_in_progress_;
        }
      }
      if (oom_cand_count != 0U && oom_quiesce_ok) {
        auto in_candidates = [&](HookNode* target) noexcept -> bool {
          for (size_t i = 0U; i != oom_cand_count; ++i) {
            if (oom_candidates[i] == target) return true;
          }
          return false;
        };
        auto drain_verified_oom = [&](yukiihook_c_slot_interceptor* s, bool slot_time_ok) noexcept {
          if (s->oom_retired_head == nullptr) return;
          auto* ep = static_cast<ProxyRecord*>(s->chain_entry_proxy);
          if (ep != nullptr && ep->active_calls.load(std::memory_order_seq_cst) != 0U) return;
          HookNode** pp = reinterpret_cast<HookNode**>(&s->oom_retired_head);
          while (*pp != nullptr) {
            HookNode* hn = *pp;
            const bool node_time_ok = force || slot_time_ok ||
                                      (hn->oom_ready_ns != UINT64_MAX && now >= hn->oom_ready_ns);
            const bool hn_done = hn->node_proxy == nullptr ||
                                 hn->node_proxy->active_calls.load(std::memory_order_seq_cst) == 0U;
            if (node_time_ok && hn_done && in_candidates(hn)) {
              *pp = hn->next;
              if (hn->node_proxy_stub != nullptr) {
                release_dispatch_stub_after_quiescence(
                    hn->node_proxy_stub, hn->node_proxy_stub_pooled, hn->node_proxy_stub_gen);
              }
              proxy_release(hn->node_proxy);
              chain_detail::retire_relay_stub(hn->next_stub, hn->next_stub_pooled, false,
                                              hn->next_stub_gen);
              arena::free_obj(hn);
            } else {
              pp = &hn->next;
            }
          }
        };
        for (yukiihook_c_slot_interceptor* act = active_head_; act != nullptr; act = act->next) {
          drain_verified_oom(act, false);
        }
        for (yukiihook_c_slot_interceptor* ret = retired_slots_; ret != nullptr; ret = ret->next) {
          const bool ret_time_ok = force || (ret->ready_ns != UINT64_MAX && now >= ret->ready_ns);
          drain_verified_oom(ret, ret_time_ok);
        }
      }
    }
    {
      yukiihook_c_slot_interceptor* ready_head = nullptr;
      yukiihook_c_slot_interceptor* prev = nullptr;
      yukiihook_c_slot_interceptor* cur = retired_slots_;
      while (cur != nullptr) {
        yukiihook_c_slot_interceptor* next = cur->next;
        const bool time_ok = force || (cur->ready_ns != UINT64_MAX && now >= cur->ready_ns);
        if (time_ok && !slot_has_active_refs_locked(cur)) {
          if (prev == nullptr)
            retired_slots_ = next;
          else
            prev->next = next;
          cur->next = ready_head;
          ready_head = cur;
        } else {
          prev = cur;
        }
        cur = next;
      }
      if (ready_head != nullptr) {
        auto slot_has_static_stub = [](const yukiihook_c_slot_interceptor* s) noexcept -> bool {
          return is_static_dispatch_stub(s->entry_stub);
        };
        auto collect_slot_ranges = [&](const yukiihook_c_slot_interceptor* s, bool static_only,
                                       quiesce_detail::GuardRange* out_ranges, size_t* count_io,
                                       size_t cap, bool* need_proxy_out,
                                       bool* need_listener_out) noexcept -> bool {
          const size_t entry_guard_bytes =
              (s->kind == SlotInterceptorKind::kChain && s->chain_entry_proxy == nullptr)
                  ? kRelayStubGuardBytes
                  : kProxyStubGuardBytes;
          const bool pure_chain_relay =
              s->kind == SlotInterceptorKind::kChain && s->chain_entry_proxy == nullptr;
          if (!static_only || is_static_dispatch_stub(s->entry_stub)) {
            if (s->kind == SlotInterceptorKind::kListener)
              *need_listener_out = true;
            else if (!pure_chain_relay)
              *need_proxy_out = true;
          }
          if (static_only) {
            return !is_static_dispatch_stub(s->entry_stub) ||
                   append_stub_guard_range(s->entry_stub, entry_guard_bytes, out_ranges, count_io,
                                           cap);
          }
          return append_stub_guard_range(s->downstream_stub, kRelayStubGuardBytes, out_ranges,
                                         count_io, cap) &&
                 append_stub_guard_range(s->entry_stub, entry_guard_bytes, out_ranges, count_io,
                                         cap) &&
                 append_stub_guard_range(s->chain_relay_stub, kRelayStubGuardBytes, out_ranges,
                                         count_io, cap);
        };
        bool slots_have_static_stub = false;
        for (yukiihook_c_slot_interceptor* s = ready_head; s != nullptr; s = s->next) {
          if (slot_has_static_stub(s)) {
            slots_have_static_stub = true;
            break;
          }
        }
        const bool slots_need_quiesce =
            allow_mt_quiesce && (backend_quiesces_all || slots_have_static_stub);
        bool batch_safe = true;
        if (slots_need_quiesce) {
          constexpr size_t kMaxRanges = 64U;
          quiesce_detail::GuardRange ranges[kMaxRanges]{};
          size_t range_count = 0U;
          bool need_proxy_disp = false;
          bool need_listener_disp = false;
          bool overflowed = false;
          for (yukiihook_c_slot_interceptor* s = ready_head; s != nullptr; s = s->next) {
            if (!collect_slot_ranges(s, !backend_quiesces_all, ranges, &range_count, kMaxRanges,
                                     &need_proxy_disp, &need_listener_disp)) {
              overflowed = true;
              break;
            }
          }
          if (!overflowed && (need_proxy_disp || need_listener_disp)) {
            if (!append_dispatch_guard_ranges(need_proxy_disp, need_listener_disp, false, ranges,
                                              &range_count, kMaxRanges)) {
              overflowed = true;
            }
          }
          if (overflowed) {
            batch_safe = false;
          } else if (range_count != 0U) {
            ++draining_in_progress_;
            mutex_.unlock();
            QuiesceGuard slot_q;
            batch_safe = slot_q.acquire_batch(ranges, range_count);
            slot_q.release();
            mutex_.lock();
            if (draining_in_progress_ != 0U) --draining_in_progress_;
          }
        }
        while (ready_head != nullptr) {
          yukiihook_c_slot_interceptor* s = ready_head;
          ready_head = ready_head->next;
          s->next = nullptr;
          const bool this_has_static = slot_has_static_stub(s);
          bool slot_safe = batch_safe || (!backend_quiesces_all && !this_has_static);
          if (!slot_safe && allow_mt_quiesce && (backend_quiesces_all || this_has_static)) {
            quiesce_detail::GuardRange single_ranges[12]{};
            size_t single_count = 0U;
            bool need_proxy_disp = false;
            bool need_listener_disp = false;
            if (collect_slot_ranges(s, !backend_quiesces_all, single_ranges, &single_count, 12U,
                                    &need_proxy_disp, &need_listener_disp) &&
                (!need_proxy_disp && !need_listener_disp
                     ? true
                     : append_dispatch_guard_ranges(need_proxy_disp, need_listener_disp, false,
                                                    single_ranges, &single_count, 12U))) {
              if (single_count == 0U) {
                slot_safe = true;
              } else {
                ++draining_in_progress_;
                mutex_.unlock();
                QuiesceGuard single_q;
                slot_safe = single_q.acquire_batch(single_ranges, single_count);
                single_q.release();
                mutex_.lock();
                if (draining_in_progress_ != 0U) --draining_in_progress_;
              }
            }
          }
          if (slot_safe && !slot_has_active_refs_locked(s)) {
            destroy_slot(s);
          } else {
            s->next = retired_slots_;
            retired_slots_ = s;
          }
        }
      }
    }
#else
    (void)force;
#endif
  }

 public:
  void sanitize_after_fork_child() noexcept {
    mutex_.reset_after_fork();
    draining_in_progress_ = 0U;
#if YUKIIHOOK_ARCH_SUPPORTED
    auto zero_slot = [](yukiihook_c_slot_interceptor* s) noexcept {
      if (s == nullptr) return;
      if (s->closure_proxy != nullptr) {
        reset_proxy_fork_counts(static_cast<ProxyRecord*>(s->closure_proxy));
      }
      if (s->chain_entry_proxy != nullptr) {
        reset_proxy_fork_counts(static_cast<ProxyRecord*>(s->chain_entry_proxy));
      }
      for (HookNode* n = static_cast<HookNode*>(s->chain_head); n != nullptr; n = n->next) {
        reset_proxy_fork_counts(n->node_proxy);
      }
      for (HookNode* n = static_cast<HookNode*>(s->oom_retired_head); n != nullptr; n = n->next) {
        reset_proxy_fork_counts(n->node_proxy);
      }
      if (s->listener_hub != nullptr) {
        auto* lhub = static_cast<ListenerTargetHub*>(s->listener_hub);
        reset_hub_fork_counts(lhub);
        for (yukiihook_c_listener* ln = lhub->head; ln != nullptr; ln = ln->next) {
          ln->active_callbacks.store(0U, std::memory_order_relaxed);
        }
      }
      if (s->retired_listener_hub != nullptr) {
        auto* rhub = static_cast<ListenerTargetHub*>(s->retired_listener_hub);
        reset_hub_fork_counts(rhub);
        for (yukiihook_c_listener* ln = rhub->head; ln != nullptr; ln = ln->next) {
          ln->active_callbacks.store(0U, std::memory_order_relaxed);
        }
      }
    };
    for (yukiihook_c_slot_interceptor* s = active_head_; s != nullptr; s = s->next) zero_slot(s);
    for (yukiihook_c_slot_interceptor* s = retired_slots_; s != nullptr; s = s->next) zero_slot(s);
    for (RetiredChainNode* r = retired_nodes_; r != nullptr; r = r->next) {
      auto* n = static_cast<HookNode*>(r->node);
      if (n != nullptr) reset_proxy_fork_counts(n->node_proxy);
      reset_proxy_fork_counts(static_cast<ProxyRecord*>(r->entry_proxy));
    }
#endif
  }

 private:
  arena::InternalMutex mutex_{};
  yukiihook_c_slot_interceptor* active_head_ = nullptr;
  yukiihook_c_slot_interceptor* retired_slots_ = nullptr;
  RetiredChainNode* retired_nodes_ = nullptr;
  uint32_t draining_in_progress_ = 0U;
#if YUKIIHOOK_ARCH_SUPPORTED
  uint64_t next_node_id_ = 0U;
#endif
};

static_assert(std::is_trivially_destructible_v<SlotInterceptorManager>,
              "SlotInterceptorManager must remain trivially destructible");

SlotInterceptorManager& slot_manager() noexcept {
  static SlotInterceptorManager instance;
  return instance;
}

int32_t slot_manager_remove_chain_token(uint64_t token_id, bool wait_callbacks) noexcept {
  return slot_manager().chain_remove_by_token(token_id, wait_callbacks);
}
void slot_manager_drain_retired(bool force) noexcept { slot_manager().drain_retired(force); }
bool slot_manager_idle() noexcept { return slot_manager().idle(); }
bool slot_manager_has_active_interceptors() noexcept {
  return slot_manager().has_active_interceptors();
}
bool slot_manager_strictly_empty() noexcept { return slot_manager().strictly_empty(); }
void slot_manager_sanitize_after_fork_child() noexcept {
  slot_manager().sanitize_after_fork_child();
}

}  // namespace yukiihook::detail::engine_internal

namespace yukiihook::detail {
using namespace engine_internal;

int32_t slot_interceptor_create_closure(void* replacement, void* user_data, uint32_t flags,
                                        void** out_stub_entry, void*** out_original_slot,
                                        yukiihook_c_slot_interceptor** out_handle) noexcept {
  return slot_manager().create_closure(replacement, user_data, flags, out_stub_entry,
                                       out_original_slot, out_handle);
}

int32_t slot_interceptor_create_chain(uint32_t flags, void** out_stub_entry,
                                      void*** out_original_slot,
                                      yukiihook_c_slot_interceptor** out_handle) noexcept {
  return slot_manager().create_chain(flags, out_stub_entry, out_original_slot, out_handle);
}

int32_t slot_chain_add(yukiihook_c_slot_interceptor* interceptor, void* replacement,
                       void* user_data, uint32_t flags, void** out_next_callable,
                       yukiihook_c_chain_node** out_node) noexcept {
  return slot_manager().chain_add(interceptor, replacement, user_data, flags, out_next_callable,
                                  out_node);
}

int32_t slot_chain_remove(yukiihook_c_slot_interceptor* interceptor,
                          yukiihook_c_chain_node* node) noexcept {
  return slot_manager().chain_remove(interceptor, node);
}

int32_t slot_interceptor_create_listener(uint32_t flags, void** out_stub_entry,
                                         void*** out_original_slot,
                                         yukiihook_c_slot_interceptor** out_handle) noexcept {
  return slot_manager().create_listener(flags, out_stub_entry, out_original_slot, out_handle);
}

int32_t slot_listener_add(yukiihook_c_slot_interceptor* interceptor,
                          const yukiihook_c_invocation_listener* listener,
                          yukiihook_c_listener** out_listener) noexcept {
  return slot_manager().listener_add(interceptor, listener, out_listener);
}

int32_t slot_listener_remove(yukiihook_c_slot_interceptor* interceptor,
                             yukiihook_c_listener* listener) noexcept {
  return slot_manager().listener_remove(interceptor, listener);
}

int32_t slot_interceptor_active_calls(const yukiihook_c_slot_interceptor* interceptor,
                                      uint32_t* out_active_calls) noexcept {
  return slot_manager().active_calls(interceptor, out_active_calls);
}

int32_t slot_interceptor_release(yukiihook_c_slot_interceptor* interceptor) noexcept {
  return slot_manager().release(interceptor);
}

}  // namespace yukiihook::detail
#else
namespace yukiihook::detail::engine_internal {
int32_t slot_manager_remove_chain_token(uint64_t, bool) noexcept { return YUKIIHOOK_C_NOT_FOUND; }
void slot_manager_drain_retired(bool) noexcept {}
bool slot_manager_idle() noexcept { return true; }
bool slot_manager_has_active_interceptors() noexcept { return false; }
bool slot_manager_strictly_empty() noexcept { return true; }
void slot_manager_sanitize_after_fork_child() noexcept {}
}  // namespace yukiihook::detail::engine_internal

namespace yukiihook::detail {
int32_t slot_interceptor_create_closure(void*, void*, uint32_t, void** out_stub, void*** out_orig,
                                        yukiihook_c_slot_interceptor** out_h) noexcept {
  if (out_stub != nullptr) *out_stub = nullptr;
  if (out_orig != nullptr) *out_orig = nullptr;
  if (out_h != nullptr) *out_h = nullptr;
  return YUKIIHOOK_C_FEATURE_DISABLED;
}
int32_t slot_interceptor_create_chain(uint32_t, void** out_stub, void*** out_orig,
                                      yukiihook_c_slot_interceptor** out_h) noexcept {
  if (out_stub != nullptr) *out_stub = nullptr;
  if (out_orig != nullptr) *out_orig = nullptr;
  if (out_h != nullptr) *out_h = nullptr;
  return YUKIIHOOK_C_FEATURE_DISABLED;
}
int32_t slot_chain_add(yukiihook_c_slot_interceptor*, void*, void*, uint32_t, void** out_next,
                       yukiihook_c_chain_node** out_node) noexcept {
  if (out_next != nullptr) *out_next = nullptr;
  if (out_node != nullptr) *out_node = nullptr;
  return YUKIIHOOK_C_FEATURE_DISABLED;
}
int32_t slot_chain_remove(yukiihook_c_slot_interceptor*, yukiihook_c_chain_node*) noexcept {
  return YUKIIHOOK_C_FEATURE_DISABLED;
}
int32_t slot_interceptor_create_listener(uint32_t, void** out_stub, void*** out_orig,
                                         yukiihook_c_slot_interceptor** out_h) noexcept {
  if (out_stub != nullptr) *out_stub = nullptr;
  if (out_orig != nullptr) *out_orig = nullptr;
  if (out_h != nullptr) *out_h = nullptr;
  return YUKIIHOOK_C_FEATURE_DISABLED;
}
int32_t slot_listener_add(yukiihook_c_slot_interceptor*, const yukiihook_c_invocation_listener*,
                          yukiihook_c_listener** out_l) noexcept {
  if (out_l != nullptr) *out_l = nullptr;
  return YUKIIHOOK_C_FEATURE_DISABLED;
}
int32_t slot_listener_remove(yukiihook_c_slot_interceptor*, yukiihook_c_listener*) noexcept {
  return YUKIIHOOK_C_FEATURE_DISABLED;
}
int32_t slot_interceptor_active_calls(const yukiihook_c_slot_interceptor*,
                                      uint32_t* out_calls) noexcept {
  if (out_calls != nullptr) *out_calls = 0U;
  return YUKIIHOOK_C_FEATURE_DISABLED;
}
int32_t slot_interceptor_release(yukiihook_c_slot_interceptor*) noexcept {
  return YUKIIHOOK_C_FEATURE_DISABLED;
}
}  // namespace yukiihook::detail
#endif

#pragma GCC visibility pop
