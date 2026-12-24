// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Rouyashiki <https://rouyashiki.org>

#include "engine/internal_state.hpp"
#if defined(__linux__) && (defined(__x86_64__) || defined(__i386__))
#include "internal/x64_inline.hpp"
#include "internal/x86_inline.hpp"
#endif

#pragma GCC visibility push(hidden)

namespace yukiihook::detail::engine_internal {

struct ActiveTargetNode {
  uintptr_t start = 0;
  size_t size = 0;
  const yukiihook_c_hook* owner = nullptr;
  std::atomic<bool> published{false};
  bool orphaned = false;
  bool bypassed = false;
  bool unmapped = false;
  bool reservation_active = true;
  bool thumb = false;
  bool is_trap = false;
  uint8_t patched_size = 0;
  uint64_t trap_gen = 0;
  uint64_t provider_instance_token = 0;
  uint64_t provider_lease_token = 0;
  void* proxy_record = nullptr;
#if defined(__linux__) && (defined(__x86_64__) || defined(__i386__))
  const void* intel_state = nullptr;
  void* intel_original_record = nullptr;
#endif
  void* proxy_stub = nullptr;
  uint64_t proxy_stub_pool_gen = 0;
  bool proxy_stub_pooled = false;
  void* instrument_record = nullptr;
  void* trampoline = nullptr;
  uint64_t trampoline_pool_gen = 0;
  bool trampoline_pooled = false;
#if defined(__aarch64__)
  void* islands[a64::kMaxStolen + 1U]{};
  uint64_t island_pool_gens[a64::kMaxStolen + 1U]{};
  bool island_pooled[a64::kMaxStolen + 1U]{};
  bool island_mini[a64::kMaxStolen + 1U]{};
  uint8_t island_count = 0;
#elif defined(__arm__)
  void* island = nullptr;
  uint64_t island_pool_gen = 0;
  uint64_t deflector_gen = 0;
  bool island_pooled = false;
  bool island_mini = false;
  bool is_deflector = false;
#endif
  uint16_t tramp_code_off = 0;
  uint16_t tramp_code_size = 0;
  uint16_t copied_size = 0;
  uint16_t tramp_cont_off = 0;
  uint8_t reloc_map_count = 0;
  uint8_t reloc_src_off[64]{};
  uint16_t reloc_dst_off[64]{};
  ActiveTargetNode* next = nullptr;
};

class ActiveTargetRegistry {
 public:
  [[nodiscard]] int32_t reserve(uintptr_t start, size_t size,
                                const yukiihook_c_hook* owner) noexcept {
    if (size == 0 || owner == nullptr) return YUKIIHOOK_C_INVALID_ARGUMENT;
    arena::LockGuard<arena::InternalMutex> lock(mutex_);
    for (ActiveTargetNode* n = head_; n != nullptr; n = n->next) {
      if (n->bypassed || n->unmapped) continue;
      if (!n->reservation_active) {
        // An exposed old original can still resume at source + copied_size.
        // Reinstalling the same prefix is safe; widening or moving the patch
        // into that continuation must wait for the old owner to retire.
        if (hook_ranges_overlap(start, size, n->start, n->size) &&
            (start != n->start || size > n->copied_size))
          return YUKIIHOOK_C_OVERLAPPING_TARGET;
        continue;
      }
      if (hook_ranges_overlap(start, size, n->start, n->size)) {
        return (n->start == start) ? YUKIIHOOK_C_ALREADY_HOOKED : YUKIIHOOK_C_OVERLAPPING_TARGET;
      }
    }
    auto* node = arena::alloc_obj<ActiveTargetNode>();
    if (node == nullptr) return YUKIIHOOK_C_OUT_OF_MEMORY;
    node->start = start;
    node->size = size;
    node->owner = owner;
    node->next = head_;
    head_ = node;
    return YUKIIHOOK_C_SUCCESS;
  }

  void release_owner(const yukiihook_c_hook* owner) noexcept {
    if (owner == nullptr) return;
    arena::LockGuard<arena::InternalMutex> lock(mutex_);
    ActiveTargetNode* prev = nullptr;
    ActiveTargetNode* cur = head_;
    while (cur != nullptr) {
      if (cur->owner == owner) {
        if (prev == nullptr)
          head_ = cur->next;
        else
          prev->next = cur->next;
        arena::free_obj(cur);
        break;
      }
      prev = cur;
      cur = cur->next;
    }
  }

  static void sync_node_from_owner(ActiveTargetNode* cur, const yukiihook_c_hook* owner) noexcept {
    if (owner->bypassed_on_foreign_overwrite) {
      cur->bypassed = true;
      cur->reservation_active = false;
      cur->published.store(false, std::memory_order_release);
      arena::mark_bypassed_pinned(cur);
    }
    cur->is_trap = owner->is_trap;
    cur->trap_gen = owner->trap_gen;
    cur->patched_size = owner->patched_size;
    cur->provider_instance_token = owner->provider_instance_token;
    cur->provider_lease_token = owner->provider_lease_token;
    cur->proxy_record = owner->proxy_record;
#if defined(__linux__) && (defined(__x86_64__) || defined(__i386__))
    cur->intel_state = owner->intel_state;
    cur->intel_original_record = owner->intel_original_record;
#endif
    cur->proxy_stub = owner->proxy_stub;
    cur->proxy_stub_pool_gen = owner->proxy_stub_pool_gen;
    cur->proxy_stub_pooled = owner->proxy_stub_pooled;
    cur->instrument_record = owner->instrument_record;
#if YUKIIHOOK_ARCH_SUPPORTED || defined(__i386__)
    cur->trampoline = owner->trampoline;
    cur->trampoline_pool_gen = owner->trampoline_pool_gen;
    cur->trampoline_pooled = owner->trampoline_pooled;
#endif
#if defined(__aarch64__)
    cur->island_count = owner->island_count;
    for (uint8_t k = 0U; k < owner->island_count; ++k) {
      cur->islands[k] = owner->islands[k];
      cur->island_pool_gens[k] = owner->island_pool_gens[k];
      cur->island_pooled[k] = owner->island_pooled[k];
      cur->island_mini[k] = owner->island_mini[k];
    }
#elif defined(__arm__)
    cur->thumb = owner->thumb;
    cur->island = owner->island;
    cur->island_pool_gen = owner->island_pool_gen;
    cur->deflector_gen = owner->deflector_gen;
    cur->island_pooled = owner->island_pooled;
    cur->island_mini = owner->island_mini;
    cur->is_deflector = owner->is_deflector;
#endif
    cur->tramp_code_off = owner->tramp_code_off;
    cur->tramp_code_size = owner->tramp_code_size;
    cur->copied_size = owner->copied_size;
    cur->tramp_cont_off = owner->tramp_cont_off;
    cur->reloc_map_count = owner->reloc_map_count;
    memcpy(cur->reloc_src_off, owner->reloc_src_off, sizeof(cur->reloc_src_off));
    memcpy(cur->reloc_dst_off, owner->reloc_dst_off, sizeof(cur->reloc_dst_off));
  }

  [[nodiscard]] std::atomic<bool>* prepare_publish_owner(const yukiihook_c_hook* owner) noexcept {
    if (owner == nullptr) return nullptr;
    arena::LockGuard<arena::InternalMutex> lock(mutex_);
    for (ActiveTargetNode* cur = head_; cur != nullptr; cur = cur->next) {
      if (cur->owner == owner) {
        sync_node_from_owner(cur, owner);
        return &cur->published;
      }
    }
    return nullptr;
  }

  void publish_owner(const yukiihook_c_hook* owner) noexcept {
    if (std::atomic<bool>* pub = prepare_publish_owner(owner)) {
      pub->store(owner->active, std::memory_order_release);
    }
  }

  [[nodiscard]] bool retarget_owner(const yukiihook_c_hook* from, const yukiihook_c_hook* to,
                                    const TargetOwnerTransferIdentity& identity) noexcept {
#if defined(__linux__) && (defined(__x86_64__) || defined(__i386__))
    if (from == nullptr || to == nullptr || from == to || identity.intel_state == nullptr ||
        identity.dispatch_entry == nullptr || identity.dispatch_generation == 0U)
      return false;
    arena::LockGuard<arena::InternalMutex> lock(mutex_);
    ActiveTargetNode* selected = nullptr;
    for (ActiveTargetNode* cur = head_; cur != nullptr; cur = cur->next) {
      if (cur->owner == to) return false;
      if (cur->owner == from) {
        if (selected != nullptr) return false;
        selected = cur;
      }
    }
    if (selected == nullptr || selected->orphaned || selected->bypassed || selected->unmapped ||
        selected->start != reinterpret_cast<uintptr_t>(from->target) || selected->size == 0U ||
        selected->intel_state != identity.intel_state ||
        selected->proxy_stub != identity.dispatch_entry ||
        selected->proxy_stub_pool_gen != identity.dispatch_generation ||
        from->intel_state != identity.intel_state || to->intel_state != identity.intel_state ||
        from->proxy_stub != identity.dispatch_entry || to->proxy_stub != identity.dispatch_entry ||
        from->proxy_stub_pool_gen != identity.dispatch_generation ||
        to->proxy_stub_pool_gen != identity.dispatch_generation ||
        selected->proxy_record != from->proxy_record ||
        selected->intel_original_record != from->intel_original_record ||
        selected->trampoline != from->trampoline ||
        selected->provider_instance_token != from->provider_instance_token ||
        selected->provider_lease_token != from->provider_lease_token ||
        from->target != to->target || from->proxy_record != to->proxy_record ||
        from->intel_original_record != to->intel_original_record ||
        from->instrument_record != to->instrument_record ||
        from->extra_active_pin != to->extra_active_pin || from->original != to->original ||
        from->trampoline != to->trampoline ||
        from->trampoline_pool_gen != to->trampoline_pool_gen ||
        from->trampoline_pooled != to->trampoline_pooled ||
        from->proxy_stub_pooled != to->proxy_stub_pooled ||
        from->provider_instance_token != to->provider_instance_token ||
        from->provider_lease_token != to->provider_lease_token ||
        from->skip_provider_lease != to->skip_provider_lease || from->is_trap != to->is_trap ||
        from->trap_gen != to->trap_gen || from->patched_size != to->patched_size ||
        from->disallow_pc_migration != to->disallow_pc_migration ||
        from->whole_func_guard_size != to->whole_func_guard_size ||
        from->tramp_code_off != to->tramp_code_off ||
        from->tramp_code_size != to->tramp_code_size || from->copied_size != to->copied_size ||
        from->tramp_cont_off != to->tramp_cont_off ||
        from->reloc_map_count != to->reloc_map_count || from->reloc_map_count > 64U ||
        from->min_migratable_src_off != to->min_migratable_src_off || from->active != to->active ||
        from->restored != to->restored || from->phase != to->phase || to->embedded_in_chain ||
        from->bypassed_on_foreign_overwrite || to->bypassed_on_foreign_overwrite ||
        from->backend.struct_size != to->backend.struct_size ||
        from->backend.kind != to->backend.kind ||
        from->backend.patch_checked != to->backend.patch_checked ||
        from->backend.discard_cow != to->backend.discard_cow ||
        from->backend.user_data != to->backend.user_data ||
        from->backend.capabilities != to->backend.capabilities ||
        from->backend.reserved != to->backend.reserved ||
        from->queued_in_tx.load(std::memory_order_acquire) ||
        (from->tx_committing.load(std::memory_order_acquire) &&
         !(identity.allow_current_transaction &&
           from->tx_owner_tid.load(std::memory_order_acquire) == raw_sys::sys_gettid())) ||
        from->deferred_abandon_queued.load(std::memory_order_acquire) ||
        to->queued_in_tx.load(std::memory_order_acquire) ||
        to->tx_committing.load(std::memory_order_acquire) ||
        to->deferred_abandon_queued.load(std::memory_order_acquire))
      return false;
    for (size_t i = 0U; i != 64U; ++i) {
      if (from->reloc_src_off[i] != to->reloc_src_off[i] ||
          from->reloc_dst_off[i] != to->reloc_dst_off[i])
        return false;
    }
    // Keep metadata and the published-flag address until all old continuations
    // retire. Confirmed restoration permits a new installation at the source.
    sync_node_from_owner(selected, to);
    selected->owner = to;
    selected->published.store(to->active, std::memory_order_release);
    if (!to->active && to->restored && to->phase == HookPhase::RestoredPendingReclaim)
      selected->reservation_active = false;
    return true;
#else
    (void)from;
    (void)to;
    (void)identity;
    return false;
#endif
  }

  void mark_unmapped_owner(const yukiihook_c_hook* owner) noexcept {
    if (owner == nullptr) return;
    arena::LockGuard<arena::InternalMutex> lock(mutex_);
    for (ActiveTargetNode* cur = head_; cur != nullptr; cur = cur->next) {
      if (cur->owner == owner) {
        cur->unmapped = true;
        cur->reservation_active = false;
        cur->published.store(false, std::memory_order_release);
        break;
      }
    }
  }

  void orphan_owner(const yukiihook_c_hook* owner) noexcept {
    if (owner == nullptr) return;
    arena::LockGuard<arena::InternalMutex> lock(mutex_);
    for (ActiveTargetNode* cur = head_; cur != nullptr; cur = cur->next) {
      if (cur->owner == owner) {
        cur->published.store(owner->active, std::memory_order_release);
        cur->orphaned = owner->active;
        cur->bypassed = owner->bypassed_on_foreign_overwrite;
        sync_node_from_owner(cur, owner);
        cur->owner = nullptr;
        if (cur->bypassed) {
          arena::mark_bypassed_pinned(cur);
        }
        break;
      }
    }
  }

  [[nodiscard]] ActiveTargetNode* detach_orphans_in_range(uint64_t instance_token, uintptr_t start,
                                                          uintptr_t end) noexcept {
    arena::LockGuard<arena::InternalMutex> lock(mutex_);
    ActiveTargetNode* detached = nullptr;
    ActiveTargetNode* prev = nullptr;
    ActiveTargetNode* cur = head_;
    while (cur != nullptr) {
      ActiveTargetNode* next = cur->next;
#if defined(__linux__) && (defined(__x86_64__) || defined(__i386__))
      if (cur->intel_state != nullptr && cur->owner != nullptr) {
        prev = cur;
        cur = next;
        continue;
      }
#endif
      const bool in_img =
          (cur->owner == nullptr || cur->bypassed) &&
          ((instance_token != 0U && cur->provider_instance_token == instance_token) ||
           (start < end && cur->start >= start && cur->start < end));
      if (in_img) {
        if (prev == nullptr)
          head_ = next;
        else
          prev->next = next;
        cur->next = detached;
        detached = cur;
      } else {
        prev = cur;
      }
      cur = next;
    }
    return detached;
  }

  [[nodiscard]] bool has_active_calls_in_range(uint64_t instance_token, uintptr_t start,
                                               uintptr_t end) noexcept {
#if YUKIIHOOK_ARCH_SUPPORTED
    arena::LockGuard<arena::InternalMutex> lock(mutex_);
    for (const ActiveTargetNode* cur = head_; cur != nullptr; cur = cur->next) {
      if (cur->unmapped) continue;
#if !defined(__x86_64__) && !defined(__i386__)
      if (!cur->published.load(std::memory_order_acquire) && !cur->orphaned) continue;
#endif
      const uint64_t tok = cur->provider_instance_token;
      const void* prec = cur->proxy_record;
      const bool in_img = (instance_token != 0U && tok == instance_token) ||
                          (start < end && cur->start >= start && cur->start < end);
      if (!in_img) continue;
      if (prec != nullptr && static_cast<const ProxyRecord*>(prec)->active_calls.load(
                                 std::memory_order_acquire) != 0U) {
        return true;
      }
#if defined(__linux__) && (defined(__x86_64__) || defined(__i386__))
      const void* original = cur->intel_original_record;
      if (original != nullptr && static_cast<const ProxyRecord*>(original)->active_calls.load(
                                     std::memory_order_acquire) != 0U)
        return true;
#endif
#if YUKIIHOOK_ARCH_SUPPORTED
      const void* irec = cur->instrument_record;
      if (irec != nullptr && static_cast<const InstrumentRecord*>(irec)->active_calls.load(
                                 std::memory_order_acquire) != 0U) {
        return true;
      }
#endif
    }
#else
    (void)instance_token;
    (void)start;
    (void)end;
#endif
    return false;
  }

  [[nodiscard]] bool empty() noexcept {
    arena::LockGuard<arena::InternalMutex> lock(mutex_);
    return head_ == nullptr;
  }

#if defined(__linux__) && defined(__i386__)
  void apply_original_overlay(uintptr_t addr, uint8_t* buf, size_t len) noexcept {
    if (addr == 0U || buf == nullptr || len == 0U || addr > UINTPTR_MAX - len) return;
    const uintptr_t q_end = addr + len;
    arena::LockGuard<arena::InternalMutex> lock(mutex_);
    for (const ActiveTargetNode* cur = head_; cur != nullptr; cur = cur->next) {
      if (cur->unmapped || cur->bypassed || !cur->published.load(std::memory_order_acquire) ||
          cur->intel_state == nullptr) {
        continue;
      }
      uintptr_t entry = 0U;
      uint8_t saved[64]{};
      size_t saved_len = 0U;
      if (!x86_inline_copy_original_bytes(cur->intel_state, &entry, saved, sizeof(saved),
                                          &saved_len)) {
        continue;
      }
      if (entry > UINTPTR_MAX - saved_len) continue;
      const uintptr_t h_end = entry + saved_len;
      const uintptr_t ov_begin = entry > addr ? entry : addr;
      const uintptr_t ov_end = h_end < q_end ? h_end : q_end;
      if (ov_begin < ov_end) {
        raw_sys::raw_copy_bytes(buf + (ov_begin - addr), saved + (ov_begin - entry),
                                ov_end - ov_begin);
      }
    }
  }
#endif

  [[nodiscard]] bool idle() noexcept {
    arena::LockGuard<arena::InternalMutex> lock(mutex_);
    for (const ActiveTargetNode* cur = head_; cur != nullptr; cur = cur->next) {
      if (!cur->bypassed && !cur->unmapped) return false;
    }
    return true;
  }

  [[nodiscard]] bool has_any_entries() noexcept {
    arena::LockGuard<arena::InternalMutex> lock(mutex_);
    return head_ != nullptr;
  }

  [[nodiscard]] bool strictly_empty() noexcept {
    arena::LockGuard<arena::InternalMutex> lock(mutex_);
    return head_ == nullptr;
  }

  [[nodiscard]] bool translate_trampoline_pc(uintptr_t pc, uintptr_t* orig_pc_out,
                                             bool* is_stub_header_out = nullptr,
                                             bool is_return_address = true) noexcept {
    if (is_stub_header_out != nullptr) *is_stub_header_out = false;
#if YUKIIHOOK_ARCH_SUPPORTED
    (void)is_return_address;
    if (!mutex_.try_lock()) return false;
    bool mapped = false;
#if defined(__arm__)
    const uintptr_t pc_raw = pc & ~uintptr_t{1};
#else
    const uintptr_t pc_raw = pc;
#endif
    for (const ActiveTargetNode* cur = head_; cur != nullptr; cur = cur->next) {
#if defined(__x86_64__) || defined(__i386__)
      const bool active = cur->trampoline != nullptr;
#else
      const bool active = cur->published.load(std::memory_order_acquire) || cur->orphaned;
#endif
      void* const tramp = cur->trampoline;
      const uint16_t t_off = cur->tramp_code_off;
      const uint16_t t_sz = cur->tramp_code_size;
      const uint16_t c_sz = cur->copied_size;
      const uint16_t cont_off = cur->tramp_cont_off;
      const uint8_t rcount = cur->reloc_map_count;
      const uint8_t* rsrc = cur->reloc_src_off;
      const uint16_t* rdst = cur->reloc_dst_off;
#if defined(__arm__)
      const bool is_thumb = cur->thumb;
#endif
      if (!active || tramp == nullptr || t_sz == 0U) {
        continue;
      }
      const uintptr_t tramp_base = reinterpret_cast<uintptr_t>(tramp);
#if defined(__linux__) && defined(__x86_64__)
      if (translate_x64_inline_relay_pc(cur->intel_state, pc_raw, orig_pc_out) ||
          translate_x64_inline_landing_pc(cur->intel_state, tramp_base, pc_raw, orig_pc_out) ||
          translate_x64_inline_trampoline_pc(cur->intel_state, tramp_base, pc_raw,
                                             is_return_address, orig_pc_out)) {
        mapped = true;
        break;
      }
#elif defined(__linux__) && defined(__i386__)
      if (translate_x86_inline_landing_pc(cur->intel_state, tramp_base, pc_raw, orig_pc_out)) {
        mapped = true;
        break;
      }
#endif
      const uintptr_t code_start = tramp_base + t_off;
      const uintptr_t code_end = code_start + t_sz;
#if defined(__aarch64__)
      const uintptr_t co_entry = t_off >= 4U ? (code_start - 4U) : code_start;
#else
      const uintptr_t co_entry = code_start;
#endif
      if (pc_raw >= tramp_base && pc_raw < co_entry) {
        if (is_stub_header_out != nullptr) *is_stub_header_out = true;
        break;
      }
      if (pc_raw >= co_entry && pc_raw < code_start) {
        uintptr_t orig = cur->start;
#if defined(__arm__)
        if (is_thumb) orig |= 1U;
#endif
        if (orig_pc_out != nullptr) *orig_pc_out = orig;
        mapped = true;
        break;
      }
      if (pc_raw >= code_start && pc_raw < code_end && rcount != 0U) {
        const size_t rel = pc_raw - code_start;
        uintptr_t orig = 0U;
        if (cont_off != 0U && rel >= cont_off) {
          orig = cur->start + c_sz;
        } else {
          size_t best_k = 0U;
          for (uint8_t k = 0U; k < rcount; ++k) {
            if (rdst[k] <= rel) best_k = k;
          }
          orig = cur->start + rsrc[best_k];
        }
#if defined(__arm__)
        if (is_thumb) orig |= 1U;
#endif
        if (orig_pc_out != nullptr) *orig_pc_out = orig;
        mapped = true;
        break;
      }
    }
    mutex_.unlock();
    return mapped;
#else
    (void)pc;
    (void)orig_pc_out;
    (void)is_return_address;
    return false;
#endif
  }

  [[nodiscard]] bool contains_target(uintptr_t raw_addr) noexcept {
    arena::LockGuard<arena::InternalMutex> lock(mutex_);
    for (const ActiveTargetNode* cur = head_; cur != nullptr; cur = cur->next) {
      if (!cur->bypassed && !cur->unmapped &&
          (cur->published.load(std::memory_order_acquire) || cur->orphaned) &&
          cur->start == raw_addr)
        return true;
    }
    return false;
  }

  void sanitize_after_fork_child() noexcept {
    mutex_.reset_after_fork();
    uint32_t surviving_leases = 0U;
    for (ActiveTargetNode* cur = head_; cur != nullptr; cur = cur->next) {
      const yukiihook_c_hook* h = cur->owner;
      const uint64_t ltok = (h != nullptr && h->provider_lease_token != 0U)
                                ? h->provider_lease_token
                                : cur->provider_lease_token;
      if (ltok != 0U) ++surviving_leases;
#if YUKIIHOOK_ARCH_SUPPORTED
      void* prec = h != nullptr ? h->proxy_record : cur->proxy_record;
      void* irec = h != nullptr ? h->instrument_record : cur->instrument_record;
      if (prec != nullptr) {
        reset_proxy_fork_counts(static_cast<ProxyRecord*>(prec));
      }
      if (irec != nullptr) {
        static_cast<InstrumentRecord*>(irec)->active_calls.store(0U, std::memory_order_relaxed);
      }
#if defined(__linux__) && (defined(__x86_64__) || defined(__i386__))
      void* orec = h != nullptr ? h->intel_original_record : cur->intel_original_record;
      if (orec != nullptr) {
        reset_proxy_fork_counts(static_cast<ProxyRecord*>(orec));
      }
#endif
#endif
    }
    image_provider_detail::add_surviving_leases_after_fork(surviving_leases);
  }

 private:
  arena::InternalMutex mutex_{};
  ActiveTargetNode* head_ = nullptr;
};

static_assert(std::is_trivially_destructible_v<ActiveTargetRegistry>,
              "ActiveTargetRegistry must remain trivially destructible");

[[nodiscard]] ActiveTargetRegistry& target_registry() noexcept {
  static ActiveTargetRegistry registry;
  return registry;
}

int32_t target_registry_reserve(uintptr_t start, size_t size,
                                const yukiihook_c_hook* owner) noexcept {
  return target_registry().reserve(start, size, owner);
}

bool target_registry_retarget_owner(const yukiihook_c_hook* from, const yukiihook_c_hook* to,
                                    const TargetOwnerTransferIdentity& identity) noexcept {
  return target_registry().retarget_owner(from, to, identity);
}

void target_registry_release_owner(const yukiihook_c_hook* owner) noexcept {
  target_registry().release_owner(owner);
}

void target_registry_mark_unmapped_owner(const yukiihook_c_hook* owner) noexcept {
  target_registry().mark_unmapped_owner(owner);
}

std::atomic<bool>* target_registry_prepare_publish_owner(const yukiihook_c_hook* owner) noexcept {
  return target_registry().prepare_publish_owner(owner);
}

void target_registry_publish_owner(const yukiihook_c_hook* owner) noexcept {
  target_registry().publish_owner(owner);
}

bool target_registry_contains_target(uintptr_t raw_addr) noexcept {
  return target_registry().contains_target(raw_addr);
}

#if defined(__linux__) && defined(__i386__)
void target_registry_apply_original_overlay(uintptr_t addr, uint8_t* buf, size_t len) noexcept {
  target_registry().apply_original_overlay(addr, buf, len);
}
#endif

[[nodiscard]] inline bool append_tx_chunk_item_unlocked(TxBatchList& tx, pid_t self_tid,
                                                        const TxQueuedInstall& item) noexcept {
  TxBatchList::Chunk* chunk = tx.tail;
  if (chunk == nullptr || chunk->count >= TxBatchList::kChunkCap) {
    chunk = arena::alloc_obj<TxBatchList::Chunk>();
    if (chunk == nullptr) return false;
    chunk->owner_tid = self_tid;
    if (tx.tail != nullptr)
      tx.tail->next = chunk;
    else
      tx.head = chunk;
    tx.tail = chunk;
  } else if (chunk->owner_tid == 0) {
    chunk->owner_tid = self_tid;
  }
  chunk->items[chunk->count++] = item;
  ++tx.total;
  return true;
}

inline void clear_tx_pre_slots(TxQueuedInstall& it) noexcept {
  for (uint8_t k = 0U; k < TxQueuedInstall::kMaxPreSlots; ++k) {
    it.pre_slots[k] = {};
  }
  it.pre_slot_count = 0U;
}

#if YUKIIHOOK_ARCH_SUPPORTED
[[nodiscard]] bool hook_queued_in_active_current_tx(const yukiihook_c_hook* hook) noexcept {
  if (hook == nullptr) return false;
  EngineThreadSlot* tslot = find_current_thread_slot();
  if (tslot == nullptr) return false;
  arena::LockGuard<arena::InternalMutex> tx_lock(g_tx_mutex);
  if (tslot->tx.depth == 0U) return false;
  for (TxBatchList::Chunk* c = tslot->tx.head; c != nullptr; c = c->next) {
    for (size_t i = 0U; i != c->count; ++i) {
      if (c->items[i].hook == hook) return true;
    }
  }
  return false;
}

[[nodiscard]] bool chain_node_queued_in_active_current_tx(uint64_t node_id) noexcept {
  if (node_id == 0U) return false;
  EngineThreadSlot* tslot = find_current_thread_slot();
  if (tslot == nullptr) return false;
  arena::LockGuard<arena::InternalMutex> tx_lock(g_tx_mutex);
  if (tslot->tx.depth == 0U) return false;
  for (TxBatchList::Chunk* c = tslot->tx.head; c != nullptr; c = c->next) {
    for (size_t i = 0U; i != c->count; ++i) {
      if (c->items[i].rollback_chain_node_id == node_id) return true;
    }
  }
  return false;
}

[[nodiscard]] bool current_thread_in_transaction() noexcept {
  const EngineThreadSlot* tslot = find_current_thread_slot();
  if (tslot == nullptr) return false;
  arena::LockGuard<arena::InternalMutex> tx_lock(g_tx_mutex);
  return tslot->tx.depth != 0U;
}

[[nodiscard]] bool enqueue_tx_install(TxQueuedInstall item) noexcept {
  EngineThreadSlot* tslot = get_or_alloc_thread_slot();
  if (tslot == nullptr) return false;
  const pid_t self_tid = raw_sys::sys_gettid();
  arena::LockGuard<arena::InternalMutex> tx_lock(g_tx_mutex);
  TxBatchList& tx = tslot->tx;
  if (tx.depth == 0U) return false;
  item.tx_depth = tx.depth;
  if (!append_tx_chunk_item_unlocked(tx, self_tid, item)) return false;
  if (item.hook != nullptr) {
    item.hook->tx_owner_tid.store(self_tid, std::memory_order_release);
    item.hook->queued_in_tx.store(true, std::memory_order_release);
  }
  return true;
}

extern TxBatchList::Chunk* g_abandoned_tx_chunks;

namespace {

template <typename Fn>
bool walk_all_tx_lists_unlocked(Fn&& fn) noexcept {
  auto walk_slot = [&](EngineThreadSlot& slot) noexcept -> bool {
    if (slot.tx.head != nullptr && fn(slot.tx.head, &slot.tx.total)) return true;
    for (uint32_t s = 0U; s < slot.suspended_tx_count && s < EngineThreadSlot::kMaxSuspendedTx;
         ++s) {
      if (slot.suspended_tx[s].head != nullptr &&
          fn(slot.suspended_tx[s].head, &slot.suspended_tx[s].total)) {
        return true;
      }
    }
    for (SuspendedTxOverflowNode* ov = slot.suspended_tx_overflow; ov != nullptr; ov = ov->next) {
      if (ov->tx.head != nullptr && fn(ov->tx.head, &ov->tx.total)) {
        return true;
      }
    }
    for (CommittingTxNode* cn = slot.committing_tx_head; cn != nullptr; cn = cn->next) {
      if (cn->head != nullptr && fn(cn->head, nullptr)) {
        return true;
      }
    }
    return false;
  };
  for (size_t i = 0U; i != EngineThreadTable::kInlineCap; ++i) {
    if (g_thread_table.inline_slots[i].load_owner_tid(std::memory_order_acquire) != 0 &&
        walk_slot(g_thread_table.inline_slots[i])) {
      return true;
    }
  }
  bool found = false;
  g_thread_table.active_walkers.fetch_add(1U, std::memory_order_seq_cst);
  for (EngineThreadSegment* seg = g_thread_table.overflow_head.load(std::memory_order_seq_cst);
       seg != nullptr && !found; seg = seg->next.load(std::memory_order_seq_cst)) {
    for (size_t i = 0U; i != EngineThreadSegment::kCap && !found; ++i) {
      if (seg->slots[i].load_owner_tid(std::memory_order_acquire) != 0) {
        found = walk_slot(seg->slots[i]);
      }
    }
  }
  g_thread_table.active_walkers.fetch_sub(1U, std::memory_order_release);
  if (!found && g_abandoned_tx_chunks != nullptr) {
    found = fn(g_abandoned_tx_chunks, nullptr);
  }
  return found;
}

void extract_cancelled_tx_slots_unlocked(TxBatchList::Chunk* start_c, size_t start_i,
                                         TxQueuedInstall::TxPreSlot* out_slots,
                                         uint8_t* out_count) noexcept {
  *out_count = 0U;
  TxQueuedInstall& cur = start_c->items[start_i];
  TxQueuedInstall::TxPreSlot pending[TxQueuedInstall::kMaxPreSlots]{};
  uint8_t pending_count = cur.pre_slot_count;
  if (pending_count > TxQueuedInstall::kMaxPreSlots) {
    pending_count = TxQueuedInstall::kMaxPreSlots;
  }
  for (uint8_t k = 0U; k < pending_count; ++k) {
    pending[k] = cur.pre_slots[k];
  }
  clear_tx_pre_slots(cur);

  for (uint8_t k = 0U; k < pending_count; ++k) {
    if (pending[k].slot == nullptr) continue;
    bool transferred = false;
    for (TxBatchList::Chunk* c = start_c; c != nullptr && !transferred; c = c->next) {
      const size_t begin_idx = (c == start_c) ? (start_i + 1U) : 0U;
      for (size_t j = begin_idx; j < c->count; ++j) {
        TxQueuedInstall& later = c->items[j];
        for (uint8_t m = 0U; m < later.pre_slot_count; ++m) {
          if (later.pre_slots[m].slot == pending[k].slot) {
            later.pre_slots[m].prev_val = pending[k].prev_val;
            transferred = true;
            break;
          }
        }
        if (transferred) break;
      }
    }
    if (!transferred) {
      out_slots[(*out_count)++] = pending[k];
    }
  }
}

void restore_tx_slots(const TxQueuedInstall::TxPreSlot* slots, uint8_t count) noexcept {
  for (uint8_t k = count; k != 0U; --k) {
    if (slots[k - 1U].slot != nullptr) {
      __atomic_store_n(slots[k - 1U].slot, slots[k - 1U].prev_val, __ATOMIC_RELEASE);
    }
  }
}

void transfer_tx_hook_to_surviving_target_unlocked(TxBatchList::Chunk* start_c, size_t start_i,
                                                   void* target) noexcept {
  TxQueuedInstall& src = start_c->items[start_i];
  if (src.hook == nullptr || target == nullptr) return;
  const uintptr_t clean_target = strip_pac_insn_ptr(reinterpret_cast<uintptr_t>(target));
  for (TxBatchList::Chunk* c = start_c; c != nullptr; c = c->next) {
    const size_t begin_idx = (c == start_c) ? (start_i + 1U) : 0U;
    for (size_t j = begin_idx; j < c->count; ++j) {
      TxQueuedInstall& dst = c->items[j];
      if (dst.hook != nullptr) continue;
      const uintptr_t chain_t =
          dst.rollback_chain_target != nullptr
              ? strip_pac_insn_ptr(reinterpret_cast<uintptr_t>(dst.rollback_chain_target))
              : 0U;
      const uintptr_t list_t =
          (dst.rollback_listener != nullptr && dst.rollback_listener->target != nullptr)
              ? strip_pac_insn_ptr(reinterpret_cast<uintptr_t>(dst.rollback_listener->target))
              : 0U;
      if ((chain_t != 0U && chain_t == clean_target) || (list_t != 0U && list_t == clean_target)) {
        dst.hook = src.hook;
        dst.write_addr = src.write_addr;
        dst.write_off = src.write_off;
        dst.write_len = src.write_len;
        dst.guard_start = src.guard_start;
        dst.guard_end = src.guard_end;
        dst.ret_guard_start = src.ret_guard_start;
        dst.ret_guard_end = src.ret_guard_end;
        dst.single_word_atomic = src.single_word_atomic;
        dst.selected_path = src.selected_path;
        dst.caller_pc = src.caller_pc;
        src.hook = nullptr;
        if (src.rollback_chain_handle == nullptr && src.rollback_chain_target != nullptr &&
            dst.rollback_chain_target == nullptr) {
          dst.rollback_chain_target = src.rollback_chain_target;
          dst.rollback_chain_handler = src.rollback_chain_handler;
          dst.rollback_chain_node_id = src.rollback_chain_node_id;
          src.rollback_chain_target = nullptr;
          src.rollback_chain_handler = nullptr;
          src.rollback_chain_node_id = 0U;
        }
        return;
      }
    }
  }
}

struct CancelledTxHookCleanup {
  InlineChainNodeHandle* chain_handle = nullptr;
  yukiihook_c_listener* listener = nullptr;
  TxQueuedInstall::TxPreSlot restore_slots[TxQueuedInstall::kMaxPreSlots]{};
  uint8_t restore_slot_count = 0U;
};

[[nodiscard]] bool cancel_queued_tx_hook_unlocked(yukiihook_c_hook* hook,
                                                  CancelledTxHookCleanup* out) noexcept {
  if (hook == nullptr || !hook->queued_in_tx.load(std::memory_order_acquire)) return false;
  return walk_all_tx_lists_unlocked([&](TxBatchList::Chunk* head_chunk,
                                        size_t* total_ptr) noexcept -> bool {
    for (TxBatchList::Chunk* c = head_chunk; c != nullptr; c = c->next) {
      for (size_t i = 0U; i != c->count; ++i) {
        if (c->items[i].hook == hook) {
          if (c->items[i].rollback_chain_handle != nullptr &&
              !is_slot_chain_node_token(c->items[i].rollback_chain_handle)) {
            out->chain_handle = as_inline_chain_node(c->items[i].rollback_chain_handle);
          }
          out->listener = c->items[i].rollback_listener;
          extract_cancelled_tx_slots_unlocked(c, i, out->restore_slots, &out->restore_slot_count);
          c->items[i] = {};
          hook->queued_in_tx.store(false, std::memory_order_release);
          hook->tx_owner_tid.store(0, std::memory_order_release);
          if (total_ptr != nullptr && *total_ptr > 0U) --(*total_ptr);
          return true;
        }
      }
    }
    return false;
  });
}

void finish_cancelled_tx_hook_cleanup(const CancelledTxHookCleanup& c) noexcept {
  restore_tx_slots(c.restore_slots, c.restore_slot_count);
  inline_chain_node_release(c.chain_handle);
  listener_node_release(c.listener);
}

}  // namespace

[[nodiscard]] bool bind_tx_chain_rollback(yukiihook_c_hook* hook, void* chain_target,
                                          void* chain_handler, uint64_t node_id, void** caller_slot,
                                          void* prev_caller_val, void** caller_entry_slot,
                                          void* prev_caller_entry) noexcept {
  EngineThreadSlot* tslot = find_current_thread_slot();
  if (tslot == nullptr) return false;
  const pid_t self_tid = raw_sys::sys_gettid();
  arena::LockGuard<arena::InternalMutex> tx_lock(g_tx_mutex);
  if (tslot->tx.depth == 0U) return false;
  if (hook != nullptr) {
    for (TxBatchList::Chunk* c = tslot->tx.head; c != nullptr; c = c->next) {
      for (size_t i = 0U; i != c->count; ++i) {
        if (c->items[i].hook == hook) {
          c->items[i].rollback_chain_target = chain_target;
          c->items[i].rollback_chain_handler = chain_handler;
          c->items[i].rollback_chain_node_id = node_id;
          clear_tx_pre_slots(c->items[i]);
          append_tx_pre_slot(c->items[i], caller_slot, prev_caller_val);
          append_tx_pre_slot(c->items[i], caller_entry_slot, prev_caller_entry);
          return true;
        }
      }
    }
  }
  TxQueuedInstall meta{};
  meta.tx_depth = tslot->tx.depth;
  meta.rollback_chain_target = chain_target;
  meta.rollback_chain_handler = chain_handler;
  meta.rollback_chain_node_id = node_id;
  append_tx_pre_slot(meta, caller_slot, prev_caller_val);
  append_tx_pre_slot(meta, caller_entry_slot, prev_caller_entry);
  return append_tx_chunk_item_unlocked(tslot->tx, self_tid, meta);
}

void bind_tx_chain_handle(uint64_t node_id, yukiihook_c_chain_node* handle) noexcept {
  if (node_id == 0U || handle == nullptr) return;
  EngineThreadSlot* tslot = find_current_thread_slot();
  if (tslot == nullptr) return;
  arena::LockGuard<arena::InternalMutex> tx_lock(g_tx_mutex);
  for (TxBatchList::Chunk* c = tslot->tx.head; c != nullptr; c = c->next) {
    for (size_t i = 0U; i != c->count; ++i) {
      if (c->items[i].rollback_chain_node_id == node_id) {
        if (!is_slot_chain_node_token(handle)) {
          inline_chain_node_acquire(as_inline_chain_node(handle));
        }
        c->items[i].rollback_chain_handle = handle;
        return;
      }
    }
  }
}

[[nodiscard]] bool bind_tx_listener_rollback(void* target, yukiihook_c_listener* listener,
                                             bool created_new_hub, void** caller_tramp_slot,
                                             void* prev_caller_tramp, void** caller_entry_slot,
                                             void* prev_caller_entry) noexcept {
  if (listener == nullptr) return false;
  EngineThreadSlot* tslot = find_current_thread_slot();
  if (tslot == nullptr) return false;
  const pid_t self_tid = raw_sys::sys_gettid();
  arena::LockGuard<arena::InternalMutex> tx_lock(g_tx_mutex);
  if (tslot->tx.depth == 0U) return false;
  if (created_new_hub) {
    TxQueuedInstall* latest = nullptr;
    for (TxBatchList::Chunk* c = tslot->tx.head; c != nullptr; c = c->next) {
      for (size_t i = 0U; i != c->count; ++i) {
        // Only adopt a chain entry that has no external user handle attached.
        if (c->items[i].rollback_chain_target == target &&
            c->items[i].rollback_chain_handle == nullptr &&
            c->items[i].rollback_listener == nullptr)
          latest = &c->items[i];
      }
    }
    if (latest != nullptr) {
      // Preserve rollback_chain_target / rollback_chain_node_id so end_transaction() still
      // commits the hub's newly staged HookNode on an already-installed chain.
      listener_node_acquire(listener);
      latest->rollback_listener = listener;
      clear_tx_pre_slots(*latest);
      append_tx_pre_slot(*latest, caller_tramp_slot, prev_caller_tramp);
      append_tx_pre_slot(*latest, caller_entry_slot, prev_caller_entry);
      return true;
    }
  }
  TxQueuedInstall meta{};
  meta.tx_depth = tslot->tx.depth;
  meta.rollback_listener = listener;
  append_tx_pre_slot(meta, caller_tramp_slot, prev_caller_tramp);
  append_tx_pre_slot(meta, caller_entry_slot, prev_caller_entry);
  if (!append_tx_chunk_item_unlocked(tslot->tx, self_tid, meta)) return false;
  listener_node_acquire(listener);
  return true;
}

[[nodiscard]] bool cancel_queued_tx_install(yukiihook_c_hook* hook) noexcept {
  if (hook == nullptr) return false;
  CancelledTxHookCleanup cleanup{};
  bool found = false;
  {
    arena::LockGuard<arena::InternalMutex> tx_lock(g_tx_mutex);
    found = cancel_queued_tx_hook_unlocked(hook, &cleanup);
  }
  if (found) finish_cancelled_tx_hook_cleanup(cleanup);
  return found;
}

void cancel_queued_tx_chain_node(uint64_t node_id) noexcept {
  if (node_id == 0U) return;
  InlineChainNodeHandle* to_release = nullptr;
  TxQueuedInstall::TxPreSlot restore_slots[TxQueuedInstall::kMaxPreSlots]{};
  uint8_t restore_slot_count = 0U;
  {
    arena::LockGuard<arena::InternalMutex> tx_lock(g_tx_mutex);
    (void)walk_all_tx_lists_unlocked(
        [&](TxBatchList::Chunk* head_chunk, size_t* total_ptr) noexcept -> bool {
          for (TxBatchList::Chunk* c = head_chunk; c != nullptr; c = c->next) {
            for (size_t i = 0U; i != c->count; ++i) {
              if (c->items[i].rollback_chain_node_id == node_id) {
                void* const chain_target = c->items[i].rollback_chain_target;
                if (c->items[i].rollback_chain_handle != nullptr &&
                    !is_slot_chain_node_token(c->items[i].rollback_chain_handle)) {
                  to_release = as_inline_chain_node(c->items[i].rollback_chain_handle);
                }
                extract_cancelled_tx_slots_unlocked(c, i, restore_slots, &restore_slot_count);
                if (c->items[i].hook != nullptr) {
                  transfer_tx_hook_to_surviving_target_unlocked(c, i, chain_target);
                }
                c->items[i].rollback_chain_target = nullptr;
                c->items[i].rollback_chain_handler = nullptr;
                c->items[i].rollback_chain_node_id = 0U;
                c->items[i].rollback_chain_handle = nullptr;
                if (c->items[i].hook == nullptr && c->items[i].lifecycle_cb == nullptr &&
                    c->items[i].rollback_listener == nullptr && c->items[i].pre_slot_count == 0U) {
                  c->items[i] = {};
                  if (total_ptr != nullptr && *total_ptr > 0U) --(*total_ptr);
                }
                return true;
              }
            }
          }
          return false;
        });
  }
  restore_tx_slots(restore_slots, restore_slot_count);
  inline_chain_node_release(to_release);
}

void cancel_queued_tx_listener(yukiihook_c_listener* listener) noexcept {
  if (listener == nullptr) return;
  yukiihook_c_listener* listener_to_release = nullptr;
  TxQueuedInstall::TxPreSlot restore_slots[TxQueuedInstall::kMaxPreSlots]{};
  uint8_t restore_slot_count = 0U;
  {
    arena::LockGuard<arena::InternalMutex> tx_lock(g_tx_mutex);
    (void)walk_all_tx_lists_unlocked([&](TxBatchList::Chunk* head_chunk,
                                         size_t* total_ptr) noexcept -> bool {
      for (TxBatchList::Chunk* c = head_chunk; c != nullptr; c = c->next) {
        for (size_t i = 0U; i != c->count; ++i) {
          if (c->items[i].rollback_listener == listener) {
            listener_to_release = c->items[i].rollback_listener;
            extract_cancelled_tx_slots_unlocked(c, i, restore_slots, &restore_slot_count);
            if (c->items[i].hook != nullptr) {
              transfer_tx_hook_to_surviving_target_unlocked(c, i, listener->target);
            }
            if (c->items[i].rollback_chain_handle == nullptr &&
                c->items[i].rollback_chain_target != nullptr && listener->target != nullptr) {
              const uintptr_t clean_t =
                  strip_pac_insn_ptr(reinterpret_cast<uintptr_t>(listener->target));
              bool transferred_chain = false;
              for (TxBatchList::Chunk* nc = c; nc != nullptr && !transferred_chain; nc = nc->next) {
                const size_t begin_j = (nc == c) ? (i + 1U) : 0U;
                for (size_t j = begin_j; j < nc->count; ++j) {
                  TxQueuedInstall& dst = nc->items[j];
                  if (dst.rollback_listener != nullptr &&
                      dst.rollback_listener->target != nullptr &&
                      dst.rollback_chain_target == nullptr &&
                      strip_pac_insn_ptr(
                          reinterpret_cast<uintptr_t>(dst.rollback_listener->target)) == clean_t) {
                    dst.rollback_chain_target = c->items[i].rollback_chain_target;
                    dst.rollback_chain_handler = c->items[i].rollback_chain_handler;
                    dst.rollback_chain_node_id = c->items[i].rollback_chain_node_id;
                    transferred_chain = true;
                    break;
                  }
                }
              }
            }
            c->items[i].rollback_listener = nullptr;
            if (c->items[i].rollback_chain_handle == nullptr) {
              c->items[i].rollback_chain_target = nullptr;
              c->items[i].rollback_chain_handler = nullptr;
              c->items[i].rollback_chain_node_id = 0U;
            }
            if (c->items[i].hook == nullptr && c->items[i].lifecycle_cb == nullptr &&
                c->items[i].rollback_chain_target == nullptr && c->items[i].pre_slot_count == 0U) {
              c->items[i] = {};
              if (total_ptr != nullptr && *total_ptr > 0U) --(*total_ptr);
            }
            return true;
          }
        }
      }
      return false;
    });
  }
  restore_tx_slots(restore_slots, restore_slot_count);
  listener_node_release(listener_to_release);
}

void disarm_abandoned_tx_chain_pre_slots(uint64_t node_id) noexcept {
  if (node_id == 0U) return;
  arena::LockGuard<arena::InternalMutex> tx_lock(g_tx_mutex);
  (void)walk_all_tx_lists_unlocked([&](TxBatchList::Chunk* head_chunk, size_t*) noexcept -> bool {
    for (TxBatchList::Chunk* c = head_chunk; c != nullptr; c = c->next) {
      for (size_t i = 0U; i != c->count; ++i) {
        if (c->items[i].rollback_chain_node_id == node_id) {
          clear_tx_pre_slots(c->items[i]);
          return true;
        }
      }
    }
    return false;
  });
}

void disarm_abandoned_tx_listener_pre_slots(yukiihook_c_listener* listener) noexcept {
  if (listener == nullptr) return;
  arena::LockGuard<arena::InternalMutex> tx_lock(g_tx_mutex);
  (void)walk_all_tx_lists_unlocked([&](TxBatchList::Chunk* head_chunk, size_t*) noexcept -> bool {
    for (TxBatchList::Chunk* c = head_chunk; c != nullptr; c = c->next) {
      for (size_t i = 0U; i != c->count; ++i) {
        if (c->items[i].rollback_listener == listener) {
          clear_tx_pre_slots(c->items[i]);
          return true;
        }
      }
    }
    return false;
  });
}
#endif

TxBatchList::Chunk* g_abandoned_tx_chunks = nullptr;
TxBatchList::Chunk* g_abandoned_tx_tail = nullptr;
pid_t g_abandoned_tx_tids[64]{};
size_t g_abandoned_tx_tid_count = 0U;

void defer_abandoned_tx_chunks_unlocked(TxBatchList::Chunk* head, pid_t owner_tid) noexcept {
  if (head != nullptr) {
    TxBatchList::Chunk* tail = head;
    for (TxBatchList::Chunk* c = head; c != nullptr; c = c->next) {
      if (owner_tid > 0 && c->owner_tid == 0) c->owner_tid = owner_tid;
      tail = c;
    }
    tail->next = nullptr;
    if (g_abandoned_tx_tail != nullptr) {
      g_abandoned_tx_tail->next = head;
    } else {
      g_abandoned_tx_chunks = head;
    }
    g_abandoned_tx_tail = tail;
  }
  if (owner_tid > 0) {
    bool seen = false;
    for (size_t i = 0U; i != g_abandoned_tx_tid_count; ++i) {
      if (g_abandoned_tx_tids[i] == owner_tid) {
        seen = true;
        break;
      }
    }
    if (!seen && g_abandoned_tx_tid_count < 64U) {
      g_abandoned_tx_tids[g_abandoned_tx_tid_count++] = owner_tid;
    }
  }
}

void reset_deferred_abandon_slot_count_after_fork() noexcept;

void core_hook_sanitize_after_fork_child() noexcept {
  target_registry().sanitize_after_fork_child();
  reset_deferred_abandon_slot_count_after_fork();
}

void drain_abandoned_tx_rollbacks() noexcept {
  TxBatchList::Chunk* head = nullptr;
  pid_t tids[64]{};
  size_t tid_count = 0U;
  {
    arena::LockGuard<arena::InternalMutex> tx_lock(g_tx_mutex);
    head = g_abandoned_tx_chunks;
    g_abandoned_tx_chunks = nullptr;
    g_abandoned_tx_tail = nullptr;
    tid_count = g_abandoned_tx_tid_count;
    for (size_t i = 0U; i != tid_count; ++i) tids[i] = g_abandoned_tx_tids[i];
    g_abandoned_tx_tid_count = 0U;
    // Mark hooks committing before dropping g_tx_mutex so concurrent uninstall/abandon cannot
    // free them while rollback_tx_chunk_list() is still running.
    for (TxBatchList::Chunk* c = head; c != nullptr; c = c->next) {
      for (size_t i = 0U; i != c->count; ++i) {
        if (c->items[i].hook != nullptr) {
          c->items[i].hook->tx_committing.store(true, std::memory_order_release);
        }
      }
    }
  }
  // Collect per-chunk owner_tids before rollback frees the chunks (handles >64 abandoned threads).
  for (TxBatchList::Chunk* c = head; c != nullptr; c = c->next) {
    if (c->owner_tid > 0) {
      (void)finalize_all_tx_pool_pages(c->owner_tid);
    }
  }
  if (head != nullptr) rollback_tx_chunk_list(head);
  for (size_t i = 0U; i != tid_count; ++i) {
    (void)finalize_all_tx_pool_pages(tids[i]);
  }
}

bool translate_trampoline_pc_for_unwind(uintptr_t pc, uintptr_t* out_orig_pc,
                                        bool* is_stub_header_out, bool is_return_address) noexcept {
  return target_registry().translate_trampoline_pc(pc, out_orig_pc, is_stub_header_out,
                                                   is_return_address);
}

void rollback_tx_item(TxQueuedInstall& item, bool run_lifecycle_cb = true) noexcept {
  auto restore_pre_slots = [&]() noexcept {
    restore_tx_slots(item.pre_slots, item.pre_slot_count);
    clear_tx_pre_slots(item);
  };
  auto finish_hook_tx_flags = [](yukiihook_c_hook* h) noexcept {
    if (h == nullptr) return;
    bool was_abandoned = false;
    {
      arena::LockGuard<arena::InternalMutex> tx_lock(g_tx_mutex);
      h->queued_in_tx.store(false, std::memory_order_release);
      h->tx_owner_tid.store(0, std::memory_order_release);
      h->tx_committing.store(false, std::memory_order_release);
      was_abandoned = h->abandoned_in_tx;
      h->abandoned_in_tx = false;
    }
    if (was_abandoned) {
      if (h->embedded_in_chain) {
        chain_manager_complete_abandoned_tx_chain(h);
      } else {
        // Native cancellation may retain resources if retirement admission or
        // allocation failed. Abandon transfers that complete owner before the
        // public handle can be freed, or queues another attempt.
        abandon_direct(h);
      }
    }
  };
#if YUKIIHOOK_ARCH_SUPPORTED
  if (item.rollback_listener != nullptr) {
    yukiihook_c_hook* h = item.hook;
    yukiihook_c_listener* l_rel = item.rollback_listener;
    item.hook = nullptr;
    item.rollback_listener = nullptr;
    if (h != nullptr) {
      arena::LockGuard<arena::InternalMutex> tx_lock(g_tx_mutex);
      h->queued_in_tx.store(false, std::memory_order_release);
      h->tx_committing.store(false, std::memory_order_release);
      h->tx_owner_tid.store(raw_sys::sys_gettid(), std::memory_order_release);
      h->abandoned_in_tx = false;
    }
    void* const listener_target_hint =
        item.rollback_chain_target != nullptr ? item.rollback_chain_target : l_rel->target;
    listener_manager_detach_unmapped(l_rel, true, listener_target_hint);
    listener_node_release(l_rel);
    item.rollback_chain_target = nullptr;
    item.rollback_chain_handler = nullptr;
    item.rollback_chain_node_id = 0U;
    restore_pre_slots();
    if (run_lifecycle_cb && item.lifecycle_cb != nullptr) {
      item.lifecycle_cb(item.lifecycle_ctx, false);
      item.lifecycle_cb = nullptr;
      item.lifecycle_ctx = nullptr;
    }
    return;
  }
#endif
  if (item.rollback_chain_target != nullptr) {
    yukiihook_c_hook* h = item.hook;
    item.hook = nullptr;
    if (h != nullptr) {
      arena::LockGuard<arena::InternalMutex> tx_lock(g_tx_mutex);
      h->queued_in_tx.store(false, std::memory_order_release);
      h->tx_committing.store(false, std::memory_order_release);
      h->tx_owner_tid.store(raw_sys::sys_gettid(), std::memory_order_release);
      h->abandoned_in_tx = false;
    }
    if (item.rollback_chain_handle != nullptr &&
        !is_slot_chain_node_token(item.rollback_chain_handle)) {
      InlineChainNodeHandle* ch = as_inline_chain_node(item.rollback_chain_handle);
      item.rollback_chain_handle = nullptr;
      ch->rolled_back.store(true, std::memory_order_release);
      inline_chain_node_release(ch);
    }
    chain_manager_detach_unmapped(item.rollback_chain_target, item.rollback_chain_handler,
                                  item.rollback_chain_node_id, true);
    item.rollback_chain_target = nullptr;
    item.rollback_chain_handler = nullptr;
    item.rollback_chain_node_id = 0U;
    item.rollback_chain_handle = nullptr;
    restore_pre_slots();
    if (run_lifecycle_cb && item.lifecycle_cb != nullptr) {
      item.lifecycle_cb(item.lifecycle_ctx, false);
      item.lifecycle_cb = nullptr;
      item.lifecycle_ctx = nullptr;
    }
    return;
  }
  if (item.hook != nullptr) {
    yukiihook_c_hook* h = item.hook;
    item.hook = nullptr;
    {
      arena::LockGuard<arena::InternalMutex> tx_lock(g_tx_mutex);
      h->queued_in_tx.store(false, std::memory_order_release);
      h->tx_owner_tid.store(raw_sys::sys_gettid(), std::memory_order_release);
    }
    (void)detach_unmapped_direct(h, /*clear_tx_committing=*/false);
    finish_hook_tx_flags(h);
  }
  restore_pre_slots();
  if (run_lifecycle_cb && item.lifecycle_cb != nullptr) {
    item.lifecycle_cb(item.lifecycle_ctx, false);
    item.lifecycle_cb = nullptr;
    item.lifecycle_ctx = nullptr;
  }
}

[[nodiscard]] TxBatchList::Chunk* reverse_tx_chunk_list(TxBatchList::Chunk* head) noexcept {
  TxBatchList::Chunk* prev = nullptr;
  TxBatchList::Chunk* cur = head;
  while (cur != nullptr) {
    TxBatchList::Chunk* next = cur->next;
    cur->next = prev;
    prev = cur;
    cur = next;
  }
  return prev;
}

void rollback_tx_chunk_list_reversed_pass(TxBatchList::Chunk* rev_head,
                                          bool lifecycle_pass) noexcept {
  for (TxBatchList::Chunk* c = rev_head; c != nullptr; c = c->next) {
    for (size_t i = c->count; i != 0U; --i) {
      TxQueuedInstall& it = c->items[i - 1U];
      if (!lifecycle_pass) {
        rollback_tx_item(it, false);
      } else if (it.lifecycle_cb != nullptr) {
        it.lifecycle_cb(it.lifecycle_ctx, false);
        it.lifecycle_cb = nullptr;
        it.lifecycle_ctx = nullptr;
      }
    }
  }
}

void rollback_tx_chunk_list(TxBatchList::Chunk* head) noexcept {
  // Detach queued hooks/chains/listeners before running lifecycle callbacks so callbacks cannot
  // free a direct hook handle prior to its own detach_unmapped_direct().
  TxBatchList::Chunk* rev = reverse_tx_chunk_list(head);
  rollback_tx_chunk_list_reversed_pass(rev, false);
  rollback_tx_chunk_list_reversed_pass(rev, true);
  while (rev != nullptr) {
    TxBatchList::Chunk* next = rev->next;
    arena::free_obj(rev);
    rev = next;
  }
}

}  // namespace yukiihook::detail::engine_internal

namespace yukiihook::detail {
using namespace engine_internal;

void clear_hook_wait_pins(yukiihook_c_hook* h) noexcept {
#if YUKIIHOOK_ARCH_SUPPORTED
  if (h == nullptr) return;
  auto* proxy = static_cast<ProxyRecord*>(h->wait_proxy_record);
  auto* inst = static_cast<InstrumentRecord*>(h->wait_instrument_record);
  auto* extra_pin = static_cast<ChainActivePin*>(h->wait_extra_pin);
  h->wait_proxy_record = nullptr;
  h->wait_instrument_record = nullptr;
  h->wait_extra_pin = nullptr;
  chain_pin_release(extra_pin);
  instrument_release(inst);
  proxy_release(proxy);
#else
  (void)h;
#endif
}

#if YUKIIHOOK_ARCH_SUPPORTED
void store_hook_wait_pins(yukiihook_c_hook* h, ProxyRecord* proxy, InstrumentRecord* inst,
                          ChainActivePin* extra_pin) noexcept {
  clear_hook_wait_pins(h);
  if (h == nullptr) {
    chain_pin_release(extra_pin);
    instrument_release(inst);
    proxy_release(proxy);
    return;
  }
  h->wait_proxy_record = proxy;
  h->wait_instrument_record = inst;
  h->wait_extra_pin = extra_pin;
}

int32_t wait_for_hook_callback_pins(ProxyRecord* proxy, InstrumentRecord* inst,
                                    ChainActivePin* extra_pin, pid_t start_pid) noexcept {
#if defined(__linux__) && (defined(__x86_64__) || defined(__i386__))
#if YUKIIHOOK_ARCH_X64
  const bool proxy_waited = wait_for_x64_proxy_callbacks(proxy);
#else
  const bool proxy_waited = wait_for_x86_proxy_callbacks(proxy);
#endif
#else
  const bool proxy_waited = wait_for_proxy_callbacks(proxy);
#endif
  if (!proxy_waited || !wait_for_instrument_callbacks(inst) ||
      !wait_for_chain_pin_callbacks(extra_pin)) {
    return (raw_sys::sys_getpid() != start_pid) ? YUKIIHOOK_C_FORK_CHILD_UNAVAILABLE
                                                : YUKIIHOOK_C_CONCURRENT_UNSAFE;
  }
  return YUKIIHOOK_C_SUCCESS;
}
#endif

yukiihook_c_hook* alloc_hook_handle() noexcept { return arena::alloc_obj<yukiihook_c_hook>(); }

void free_hook_handle(yukiihook_c_hook* hook) noexcept {
  if (hook == nullptr) return;
  clear_hook_wait_pins(hook);
  arena::free_obj(hook);
}

#if defined(__aarch64__) || defined(__arm__)
namespace {

template <typename Owner>
void retire_target_owner_resources(Owner* h, uintptr_t raw_target_addr, ChainActivePin* extra_pin,
                                   uintptr_t defl_key, uint64_t defl_gen, uint32_t mode,
                                   bool single_thread, bool drain_grace_now) noexcept {
#if defined(__aarch64__)
  (void)defl_key;
  (void)defl_gen;
#endif
  if (h->proxy_record != nullptr || h->instrument_record != nullptr ||
      h->provider_lease_token != 0U || extra_pin != nullptr) {
    if (mode != YUKIIHOOK_C_RECLAIM_NEVER) {
      RetiredProxyItem item{};
      item.proxy = static_cast<ProxyRecord*>(h->proxy_record);
      item.instrument = static_cast<InstrumentRecord*>(h->instrument_record);
      item.extra_pin = extra_pin;
      item.proxy_stub = h->proxy_stub;
      item.proxy_stub_gen = h->proxy_stub_pool_gen;
      item.proxy_stub_pooled = h->proxy_stub_pooled;
      item.trampoline = h->trampoline;
      item.trampoline_gen = h->trampoline_pool_gen;
      item.trampoline_pooled = h->trampoline_pooled;
      const uint16_t raw_hi =
          h->tramp_code_size > 2U
              ? static_cast<uint16_t>(h->tramp_code_off + h->tramp_code_size + 1U)
              : 0U;
      const uint16_t clamped_hi = raw_hi > 512U ? 512U : raw_hi;
      if (h->instrument_record != nullptr) {
#if defined(__aarch64__)
        item.tramp_ret_lo_off = kArm64InstrumentRetOff;
#elif defined(__arm__)
        item.tramp_ret_lo_off = h->thumb ? kArm32ThumbInstrumentRetOff : kArm32ArmInstrumentRetOff;
#endif
        item.tramp_ret_hi_off = clamped_hi != 0U ? clamped_hi : h->tramp_code_off;
      } else {
        item.tramp_ret_lo_off =
            h->tramp_code_size > 2U ? static_cast<uint16_t>(h->tramp_code_off + 2U) : 0U;
        item.tramp_ret_hi_off = clamped_hi;
      }
      item.target_address = raw_target_addr & ~uintptr_t{1};
      item.instance_token = h->provider_instance_token;
      item.provider_lease_token = h->provider_lease_token;
#if defined(__aarch64__)
      item.island_count = h->island_count;
      for (uint8_t k = 0; k != h->island_count; ++k) {
        item.islands[k] = h->islands[k];
        item.island_gens[k] = h->island_pool_gens[k];
        item.island_pooled[k] = h->island_pooled[k];
        item.island_mini[k] = h->island_mini[k];
      }
#elif defined(__arm__)
      item.island = h->island;
      item.island_gen = h->island_pool_gen;
      item.island_pooled = h->island_pooled;
      item.island_mini = h->island_mini;
      item.deflector_key = defl_key;
      item.deflector_gen = defl_gen;
#endif
      item.ready_ns =
          mode == YUKIIHOOK_C_RECLAIM_MANUAL_ONLY
              ? UINT64_MAX
              : (single_thread
                     ? 0ULL
                     : alloc_detail::ready_ns_after(alloc_detail::current_reclaim_grace_ns()));
      proxy_reclaim_retire(item);
      if (drain_grace_now && single_thread && mode == YUKIIHOOK_C_RECLAIM_GRACE_PERIOD) {
        proxy_reclaim_drain(false);
      }
    } else if (h->provider_lease_token != 0U) {
      auto* prec = static_cast<ProxyRecord*>(h->proxy_record);
      auto* irec = static_cast<InstrumentRecord*>(h->instrument_record);
      if (single_thread) std::atomic_thread_fence(std::memory_order_seq_cst);
      const bool calls_done =
          (prec == nullptr || prec->active_calls.load(std::memory_order_acquire) == 0U) &&
          (irec == nullptr || irec->active_calls.load(std::memory_order_acquire) == 0U) &&
          (extra_pin == nullptr || extra_pin->active_calls.load(std::memory_order_acquire) == 0U);
      if (single_thread && calls_done) {
        image_provider_detail::release_lease(h->provider_lease_token);
        chain_pin_release(extra_pin);
      } else {
        if (prec != nullptr) proxy_acquire(prec);
        if (irec != nullptr) instrument_acquire(irec);
        RetiredProxyItem lease_item{};
        lease_item.proxy = prec;
        lease_item.instrument = irec;
        lease_item.extra_pin = extra_pin;
        lease_item.target_address = raw_target_addr & ~uintptr_t{1};
        lease_item.instance_token = h->provider_instance_token;
        lease_item.provider_lease_token = h->provider_lease_token;
        lease_item.lease_only = true;
        lease_item.ready_ns =
            single_thread ? 0ULL
                          : alloc_detail::ready_ns_after(alloc_detail::current_reclaim_grace_ns());
        proxy_reclaim_retire(lease_item);
      }
    } else if (extra_pin != nullptr) {
      chain_pin_release(extra_pin);
    }
  } else {
    const uint16_t raw_hi = h->tramp_code_size > 2U
                                ? static_cast<uint16_t>(h->tramp_code_off + h->tramp_code_size + 1U)
                                : 0U;
    const uint16_t ret_lo =
        h->tramp_code_size > 2U ? static_cast<uint16_t>(h->tramp_code_off + 2U) : 0U;
    const uint16_t ret_hi = raw_hi > 512U ? 512U : raw_hi;
    trampoline_pool().retire_published_slot_expected(
        h->trampoline, h->trampoline_pooled, h->trampoline_pool_gen, single_thread, ret_lo, ret_hi);
#if defined(__aarch64__)
    for (uint8_t k = 0; k != h->island_count; ++k) {
      if (h->island_mini[k]) {
        mini_island_pool().retire_published_slot_expected(h->islands[k], h->island_pooled[k],
                                                          h->island_pool_gens[k], single_thread);
      } else {
        island_pool().retire_published_slot_expected(h->islands[k], h->island_pooled[k],
                                                     h->island_pool_gens[k], single_thread);
      }
    }
#elif defined(__arm__)
    if (defl_key != 0U) {
      arm32_deflector::retire_route(defl_key, single_thread, defl_gen);
    }
    if (h->island_mini) {
      mini_island_pool().retire_published_slot_expected(h->island, h->island_pooled,
                                                        h->island_pool_gen, single_thread);
    } else {
      island_pool().retire_published_slot_expected(h->island, h->island_pooled, h->island_pool_gen,
                                                   single_thread);
    }
#endif
  }
  h->proxy_record = nullptr;
  h->instrument_record = nullptr;
  h->proxy_stub = nullptr;
  h->proxy_stub_pool_gen = 0U;
  h->proxy_stub_pooled = false;
  h->trampoline = nullptr;
  h->trampoline_pool_gen = 0U;
  h->trampoline_pooled = false;
  h->provider_lease_token = 0U;
  h->provider_instance_token = 0U;
#if defined(__aarch64__)
  for (uint8_t k = 0; k != h->island_count; ++k) {
    h->islands[k] = nullptr;
    h->island_pool_gens[k] = 0U;
    h->island_pooled[k] = false;
    h->island_mini[k] = false;
  }
#elif defined(__arm__)
  h->island = nullptr;
  h->island_pool_gen = 0U;
  h->island_pooled = false;
  h->island_mini = false;
#endif
}

void retire_hook_resources(yukiihook_c_hook* h, bool single_thread) noexcept {
  uintptr_t defl_key = 0U;
  uint64_t defl_gen = 0U;
#if defined(__arm__)
  defl_key = (h->is_deflector && h->target != nullptr)
                 ? arm32_deflector::make_return_key(reinterpret_cast<uintptr_t>(h->target))
                 : 0U;
  defl_gen = h->deflector_gen;
  h->is_deflector = false;
  h->deflector_gen = 0ULL;
#endif
  auto* extra_pin = static_cast<ChainActivePin*>(h->extra_active_pin);
  h->extra_active_pin = nullptr;
  retire_target_owner_resources(h, reinterpret_cast<uintptr_t>(h->target), extra_pin, defl_key,
                                defl_gen, alloc_detail::current_reclaim_mode(), single_thread,
                                true);
}

}  // namespace
#endif

inline void reset_released_hook_metadata(yukiihook_c_hook* h) noexcept {
  h->patched_size = 0U;
  h->disallow_pc_migration = false;
  h->whole_func_guard_size = 0U;
  h->tramp_code_off = 0U;
  h->tramp_code_size = 0U;
  h->copied_size = 0U;
  h->tramp_cont_off = 0U;
  h->reloc_map_count = 0U;
  h->active = false;
  h->original = nullptr;
  h->phase = HookPhase::Released;
}

#if defined(__aarch64__) || defined(__arm__)
int32_t finalize_bypassed_hook_orphan(yukiihook_c_hook* h, ProxyRecord* proxy,
                                      InstrumentRecord* inst, uintptr_t target, uintptr_t trap_pc,
                                      uintptr_t defl_key, uint64_t defl_gen, bool wait_callbacks,
                                      uintptr_t caller_pc) noexcept {
  if (proxy != nullptr) {
    proxy->bypassed.store(true, std::memory_order_seq_cst);
    arena::mark_bypassed_pinned(proxy);
    if (proxy->chain_pin != nullptr) arena::mark_bypassed_pinned(proxy->chain_pin);
  }
  if (inst != nullptr) {
    arena::mark_bypassed_pinned(inst);
  }
  if (h->proxy_stub != nullptr) {
    island_pool().set_slot_bypassed_expected(raw_stub_ptr(h->proxy_stub), h->proxy_stub_pooled,
                                             h->proxy_stub_pool_gen, true);
  }
  if (h->trampoline != nullptr) {
    trampoline_pool().set_slot_bypassed_expected(h->trampoline, h->trampoline_pooled,
                                                 h->trampoline_pool_gen, true);
  }
#if defined(__aarch64__)
  (void)defl_key;
  (void)defl_gen;
  for (uint8_t k = 0; k != h->island_count; ++k) {
    if (h->island_mini[k]) {
      mini_island_pool().set_slot_bypassed_expected(h->islands[k], h->island_pooled[k],
                                                    h->island_pool_gens[k], true);
    } else {
      island_pool().set_slot_bypassed_expected(h->islands[k], h->island_pooled[k],
                                               h->island_pool_gens[k], true);
    }
  }
#elif defined(__arm__)
  if (h->island != nullptr) {
    if (h->island_mini) {
      mini_island_pool().set_slot_bypassed_expected(h->island, h->island_pooled, h->island_pool_gen,
                                                    true);
    } else {
      island_pool().set_slot_bypassed_expected(h->island, h->island_pooled, h->island_pool_gen,
                                               true);
    }
  }
  if (defl_key != 0U) {
    arm32_deflector::mark_route_bypassed(defl_key, defl_gen, true);
  }
#endif
  if (h->is_trap) {
    trap_dispatch::mark_trap_bypassed(trap_pc, h->trap_gen, true);
  }
  auto* extra_pin = static_cast<ChainActivePin*>(h->extra_active_pin);
  int32_t wait_result = YUKIIHOOK_C_SUCCESS;
  ProxyRecord* wait_proxy = nullptr;
  InstrumentRecord* wait_inst = nullptr;
  ChainActivePin* wait_pin = nullptr;
  if (wait_callbacks) {
    proxy_acquire(proxy);
    instrument_acquire(inst);
    chain_pin_acquire(extra_pin);
    wait_proxy = proxy;
    wait_inst = inst;
    wait_pin = extra_pin;
    wait_result = wait_for_hook_callback_pins(proxy, inst, extra_pin, raw_sys::sys_getpid());
  }
  h->bypassed_on_foreign_overwrite = true;
  target_registry().orphan_owner(h);
  if (extra_pin != nullptr) {
    chain_pin_release(extra_pin);
    h->extra_active_pin = nullptr;
  }
  h->proxy_record = nullptr;
  h->instrument_record = nullptr;
  h->proxy_stub = nullptr;
  h->proxy_stub_pool_gen = 0U;
  h->proxy_stub_pooled = false;
  h->trampoline = nullptr;
  h->trampoline_pool_gen = 0U;
  h->trampoline_pooled = false;
#if defined(__aarch64__)
  for (uint8_t k = 0; k != h->island_count; ++k) {
    h->islands[k] = nullptr;
    h->island_pool_gens[k] = 0U;
    h->island_pooled[k] = false;
    h->island_mini[k] = false;
  }
  h->island_count = 0U;
#elif defined(__arm__)
  h->island = nullptr;
  h->island_pool_gen = 0U;
  h->island_pooled = false;
  h->island_mini = false;
  h->is_deflector = false;
  h->deflector_gen = 0U;
  h->saved_size = 0U;
#endif
  h->provider_lease_token = 0U;
  h->provider_instance_token = 0U;
  h->is_trap = false;
  h->trap_gen = 0U;
  reset_released_hook_metadata(h);
  if (wait_result != YUKIIHOOK_C_SUCCESS) {
    store_hook_wait_pins(h, wait_proxy, wait_inst, wait_pin);
  } else {
    chain_pin_release(wait_pin);
    instrument_release(wait_inst);
    proxy_release(wait_proxy);
  }
  recorder::record_event(YUKIIHOOK_C_REC_UNINSTALL, wait_result, 0U, 0U, 0U, target, 0U, caller_pc,
                         nullptr, nullptr, nullptr);
  return wait_result;
}
#endif

int32_t uninstall_direct(yukiihook_c_hook* h, uint32_t unhook_mode, uintptr_t caller_pc,
                         bool force_defer_reclaim) noexcept {
  if (caller_pc == 0U) {
    caller_pc = strip_pac_insn_ptr(reinterpret_cast<uintptr_t>(__builtin_return_address(0)));
  }
  if (h == nullptr) return YUKIIHOOK_C_NULL_POINTER;
  const bool wait_callbacks = (unhook_mode & YUKIIHOOK_C_UNHOOK_WAIT_CALLBACKS) != 0U;
  const uint32_t base_mode = unhook_mode & ~uint32_t{YUKIIHOOK_C_UNHOOK_WAIT_CALLBACKS};
  if (base_mode != YUKIIHOOK_C_UNHOOK_RESTORE_BYTES &&
      base_mode != YUKIIHOOK_C_UNHOOK_DISCARD_COW_PAGES &&
      base_mode != YUKIIHOOK_C_UNHOOK_BYPASS_ON_FOREIGN_OVERWRITE)
    return YUKIIHOOK_C_INVALID_ARGUMENT;
  if (wait_callbacks && !can_wait_for_callbacks_on_current_thread())
    return YUKIIHOOK_C_CONCURRENT_UNSAFE;

#if YUKIIHOOK_ARCH_SUPPORTED
  const pid_t self_tid = raw_sys::sys_gettid();
  {
    CancelledTxHookCleanup cleanup{};
    bool cancelled = false;
    {
      arena::LockGuard<arena::InternalMutex> tx_lock(g_tx_mutex);
      if (h->tx_committing.load(std::memory_order_acquire) &&
          h->tx_owner_tid.load(std::memory_order_acquire) != self_tid)
        return YUKIIHOOK_C_CONCURRENT_UNSAFE;
      cancelled = cancel_queued_tx_hook_unlocked(h, &cleanup);
    }
    if (cancelled) {
      finish_cancelled_tx_hook_cleanup(cleanup);
      return detach_unmapped_direct(h) ? YUKIIHOOK_C_SUCCESS : YUKIIHOOK_C_CONCURRENT_UNSAFE;
    }
  }
#endif
  if (h->phase == HookPhase::Released) {
#if YUKIIHOOK_ARCH_SUPPORTED
    if (wait_callbacks) {
      const int32_t wait_rc = wait_for_hook_callback_pins(
          static_cast<ProxyRecord*>(h->wait_proxy_record),
          static_cast<InstrumentRecord*>(h->wait_instrument_record),
          static_cast<ChainActivePin*>(h->wait_extra_pin), raw_sys::sys_getpid());
      if (wait_rc != YUKIIHOOK_C_SUCCESS) return wait_rc;
    }
    clear_hook_wait_pins(h);
#endif
    return YUKIIHOOK_C_SUCCESS;
  }
#if defined(__linux__) && (defined(__x86_64__) || defined(__i386__))
  if (h->intel_state != nullptr) {
    const uintptr_t target = reinterpret_cast<uintptr_t>(h->target);
    auto* record = static_cast<ProxyRecord*>(h->proxy_record);
    auto* instrument = static_cast<InstrumentRecord*>(h->instrument_record);
    auto* extra_pin = static_cast<ChainActivePin*>(h->extra_active_pin);
    proxy_acquire(record);
    instrument_acquire(instrument);
    chain_pin_acquire(extra_pin);
    const pid_t start_pid = raw_sys::sys_getpid();
#if YUKIIHOOK_ARCH_X64
    int32_t result = uninstall_x64_inline(h, nullptr, base_mode);
#else
    int32_t result = uninstall_x86_inline(h, nullptr, base_mode);
#endif
    bool wait_failed_after_release = false;
    if (result == YUKIIHOOK_C_SUCCESS && wait_callbacks) {
      const int32_t wait_rc = wait_for_hook_callback_pins(record, instrument, extra_pin, start_pid);
      if (wait_rc != YUKIIHOOK_C_SUCCESS) {
        result = wait_rc;
        if (h->phase == HookPhase::Released) {
          store_hook_wait_pins(h, record, instrument, extra_pin);
          wait_failed_after_release = true;
        }
      }
    }
    if (!wait_failed_after_release) {
      chain_pin_release(extra_pin);
      instrument_release(instrument);
      proxy_release(record);
    }
    recorder::record_event(YUKIIHOOK_C_REC_UNINSTALL, result, 0U, 0U, 0U, target, 0U, caller_pc,
                           nullptr, nullptr, nullptr);
    return result;
  }
#endif

#if !defined(__aarch64__) && !defined(__arm__)
  (void)force_defer_reclaim;
#endif

  if (h->phase != HookPhase::Installed && h->phase != HookPhase::RestoredPendingReclaim) {
    h->phase = HookPhase::Indeterminate;
    return YUKIIHOOK_C_INDETERMINATE;
  }

#if defined(__aarch64__)
  prune_current_thread_unwound_frames();
  bool sync_reclaim = !force_defer_reclaim && single_threaded_and_outside_dispatch();
  if (sync_reclaim && h->trampoline != nullptr) {
    const uintptr_t tbase = reinterpret_cast<uintptr_t>(h->trampoline);
    const uintptr_t lo = h->instrument_record != nullptr ? (tbase + kArm64InstrumentRetOff)
                                                         : (tbase + h->tramp_code_off + 2U);
    const uintptr_t hi = h->tramp_code_size > 2U
                             ? (tbase + h->tramp_code_off + h->tramp_code_size + 1U)
                             : (h->instrument_record != nullptr ? (tbase + h->tramp_code_off) : lo);
    if (lo < hi && current_stack_references_range(lo, hi)) {
      sync_reclaim = false;
    }
  }
  const uintptr_t target = reinterpret_cast<uintptr_t>(h->target);
  if (h->phase == HookPhase::Installed) {
    const bool kernel_icache_sync =
        (h->backend.capabilities & YUKIIHOOK_C_BACKEND_CAP_KERNEL_ICACHE_SYNC) != 0U &&
        h->sync_plan.backend == sync_detail::Backend::Native;
    if (!kernel_icache_sync && !instruction_sync_still_supported(h->sync_plan))
      return YUKIIHOOK_C_CONCURRENT_UNSAFE;
    auto* proxy = static_cast<ProxyRecord*>(h->proxy_record);
    void* saved_proxy_target = nullptr;
    if (proxy != nullptr) {
      saved_proxy_target = proxy->target.exchange(h->original, std::memory_order_seq_cst);
    }
    auto* inst = static_cast<InstrumentRecord*>(h->instrument_record);
    const bool prev_inst_active =
        inst != nullptr ? inst->active.exchange(false, std::memory_order_seq_cst) : false;
    const size_t patch_size = h->patched_size;
    const size_t guard_span =
        h->whole_func_guard_size != 0U ? static_cast<size_t>(h->whole_func_guard_size) : patch_size;
    size_t write_off = 0;
    size_t write_len = patch_size;
    if (patch_size == 8U && h->patch[0] == h->saved[0]) {
      write_off = 4U;
      write_len = 4U;
    }
    const uintptr_t write_addr = target + write_off;
    const bool single_word_atomic = write_len == 4U && (write_addr & 3U) == 0U;
    const auto* exp_bytes = reinterpret_cast<const uint8_t*>(h->patch) + write_off;
    const auto* rep_bytes = reinterpret_cast<const uint8_t*>(h->saved) + write_off;
    bool prefix_overwritten = false;
    if (write_off != 0U) {
      // When the leading BTI/PAC word at +0 was preserved and only +4 was patched, still verify
      // that no foreign hook overwrote [target, target + write_off) before restoring +4.
      uint8_t live_prefix[8]{};
      if (write_off > sizeof(live_prefix) ||
          !read_executable_bytes(target, live_prefix, write_off) ||
          memcmp(live_prefix, h->patch, write_off) != 0) {
        prefix_overwritten = true;
      }
    }
    const bool cmodx_safe = is_cmodx_safe_patch(exp_bytes, rep_bytes, write_len, false);
    bool discard_indeterminate = false;
    const bool discarded = !prefix_overwritten &&
                           base_mode == YUKIIHOOK_C_UNHOOK_DISCARD_COW_PAGES &&
                           discard_cow_checked(h->backend, write_addr, exp_bytes, rep_bytes,
                                               write_len, &discard_indeterminate, target,
                                               target + guard_span, single_word_atomic, cmodx_safe);
    if (discard_indeterminate) {
      h->phase = HookPhase::Indeterminate;
      return YUKIIHOOK_C_INDETERMINATE;
    }
    bool concurrent_rejected = false;
    bool sync_done = false;
    const uint8_t restored =
        prefix_overwritten
            ? static_cast<uint8_t>(YUKIIHOOK_C_PATCH_RESULT_REJECTED)
            : (discarded
                   ? static_cast<uint8_t>(YUKIIHOOK_C_PATCH_RESULT_APPLIED)
                   : patch_bytes_checked(h->backend, write_addr, exp_bytes, rep_bytes, write_len,
                                         single_word_atomic, target, target + guard_span,
                                         &concurrent_rejected, 0U, 0U, nullptr, 0U, &h->sync_plan,
                                         SyncOperation::Restore, &sync_done, cmodx_safe));
    if (restored == YUKIIHOOK_C_PATCH_RESULT_REJECTED) {
      if (!concurrent_rejected && base_mode == YUKIIHOOK_C_UNHOOK_BYPASS_ON_FOREIGN_OVERWRITE) {
        bool tramp_bypassed = false;
        if (inst == nullptr && !h->is_trap && h->trampoline != nullptr && h->original != nullptr) {
          tramp_bypassed = trampoline_pool().atomic_patch_live_literal(
              h->trampoline, 16U, reinterpret_cast<uintptr_t>(h->original));
        }
        const uintptr_t trap_pc = h->patched_size == 8U ? (target + 4U) : target;
        bool trap_bypassed = false;
        if (h->is_trap && h->original != nullptr) {
          trap_bypassed = trap_dispatch::redirect_trap(
              trap_pc, reinterpret_cast<uintptr_t>(h->original), h->trap_gen);
        }
        const bool bypass_ok =
            h->is_trap ? trap_bypassed : (proxy != nullptr || inst != nullptr || tramp_bypassed);
        if (bypass_ok) {
          return finalize_bypassed_hook_orphan(h, proxy, inst, target, trap_pc, 0U, 0U,
                                               wait_callbacks, caller_pc);
        }
      }
      if (proxy != nullptr) proxy->target.store(saved_proxy_target, std::memory_order_release);
      if (inst != nullptr) inst->active.store(prev_inst_active, std::memory_order_seq_cst);
      return concurrent_rejected ? YUKIIHOOK_C_CONCURRENT_UNSAFE : YUKIIHOOK_C_PATCH_REJECTED;
    }
    if (restored == YUKIIHOOK_C_PATCH_RESULT_INDETERMINATE) {
      h->phase = HookPhase::Indeterminate;
      return YUKIIHOOK_C_INDETERMINATE;
    }
    h->restored = true;
    h->phase = HookPhase::RestoredPendingSync;
    const bool used_kernel_restore = !discarded || h->backend.discard_cow != nullptr;
    if (!(kernel_icache_sync && used_kernel_restore) && !sync_done &&
        synchronize_instruction_view(h->sync_plan, SyncOperation::Restore) !=
            SyncResult::Confirmed) {
      h->phase = HookPhase::Indeterminate;
      return YUKIIHOOK_C_INDETERMINATE;
    }
    h->phase = HookPhase::RestoredPendingReclaim;
    if (h->is_trap) {
      const uintptr_t trap_pc = h->patched_size == 8U ? (target + 4U) : target;
      trap_dispatch::unregister_trap(trap_pc, h->trap_gen);
      h->is_trap = false;
      h->trap_gen = 0U;
    }
  }
  int32_t result = YUKIIHOOK_C_SUCCESS;
  ProxyRecord* wait_proxy = nullptr;
  InstrumentRecord* wait_inst = nullptr;
  ChainActivePin* wait_pin = nullptr;
  if (wait_callbacks) {
    wait_proxy = static_cast<ProxyRecord*>(h->proxy_record);
    wait_inst = static_cast<InstrumentRecord*>(h->instrument_record);
    wait_pin = static_cast<ChainActivePin*>(h->extra_active_pin);
    proxy_acquire(wait_proxy);
    instrument_acquire(wait_inst);
    chain_pin_acquire(wait_pin);
    result = wait_for_hook_callback_pins(wait_proxy, wait_inst, wait_pin, raw_sys::sys_getpid());
  }
  target_registry().release_owner(h);
  retire_hook_resources(h, sync_reclaim);
  h->island_count = 0;
  reset_released_hook_metadata(h);
  if (result != YUKIIHOOK_C_SUCCESS) {
    store_hook_wait_pins(h, wait_proxy, wait_inst, wait_pin);
  } else {
    chain_pin_release(wait_pin);
    instrument_release(wait_inst);
    proxy_release(wait_proxy);
  }
  if (h->tx_committing.load(std::memory_order_acquire) &&
      h->tx_owner_tid.load(std::memory_order_acquire) == self_tid) {
    arena::LockGuard<arena::InternalMutex> tx_lock(g_tx_mutex);
    h->tx_owner_tid.store(0, std::memory_order_release);
    h->tx_committing.store(false, std::memory_order_release);
  }
  recorder::record_event(YUKIIHOOK_C_REC_UNINSTALL, result, 0U, 0U, 0U, target, 0U, caller_pc,
                         nullptr, nullptr, nullptr);
  return result;

#elif defined(__arm__)
  prune_current_thread_unwound_frames();
  bool sync_reclaim = !force_defer_reclaim && single_threaded_and_outside_dispatch();
  if (sync_reclaim && h->trampoline != nullptr) {
    const uintptr_t tbase = reinterpret_cast<uintptr_t>(h->trampoline);
    const uintptr_t lo =
        h->instrument_record != nullptr
            ? (tbase + (h->thumb ? kArm32ThumbInstrumentRetOff : kArm32ArmInstrumentRetOff))
            : (tbase + h->tramp_code_off + 2U);
    const uintptr_t hi = h->tramp_code_size > 2U
                             ? (tbase + h->tramp_code_off + h->tramp_code_size + 1U)
                             : (h->instrument_record != nullptr ? (tbase + h->tramp_code_off) : lo);
    if (lo < hi && current_stack_references_range(lo, hi)) {
      sync_reclaim = false;
    }
  }
  const uintptr_t target = reinterpret_cast<uintptr_t>(h->target);
  if (h->phase == HookPhase::Installed) {
    const bool kernel_icache_sync =
        (h->backend.capabilities & YUKIIHOOK_C_BACKEND_CAP_KERNEL_ICACHE_SYNC) != 0U &&
        h->sync_plan.backend == sync_detail::Backend::Native;
    if (!kernel_icache_sync && !instruction_sync_still_supported(h->sync_plan))
      return YUKIIHOOK_C_CONCURRENT_UNSAFE;
    auto* proxy = static_cast<ProxyRecord*>(h->proxy_record);
    void* saved_proxy_target = nullptr;
    if (proxy != nullptr) {
      saved_proxy_target = proxy->target.exchange(h->original, std::memory_order_seq_cst);
    }
    auto* inst = static_cast<InstrumentRecord*>(h->instrument_record);
    const bool prev_inst_active =
        inst != nullptr ? inst->active.exchange(false, std::memory_order_seq_cst) : false;
    const uintptr_t defl_key = h->is_deflector ? arm32_deflector::make_return_key(target) : 0U;
    const uint64_t defl_gen = h->deflector_gen;
    uintptr_t saved_deflector_target = 0U;
    if (defl_key != 0U && h->original != nullptr) {
      saved_deflector_target = arm32_deflector::set_route_target(
          defl_key, reinterpret_cast<uintptr_t>(h->original), defl_gen);
    }
    const bool single_word_atomic = (!h->thumb && h->patched_size == 4U && (target & 3U) == 0U) ||
                                    (h->thumb && h->patched_size == 2U && (target & 1U) == 0U);
    const size_t default_guard = h->saved_size > h->patched_size ? h->saved_size : h->patched_size;
    const size_t guard_span = h->whole_func_guard_size != 0U
                                  ? static_cast<size_t>(h->whole_func_guard_size)
                                  : default_guard;
    const bool cmodx_safe = is_cmodx_safe_patch(h->patch, h->saved, h->patched_size, h->thumb);
    bool discard_indeterminate = false;
    const bool can_discard_cow =
        base_mode == YUKIIHOOK_C_UNHOOK_DISCARD_COW_PAGES &&
        (h->sync_plan.backend != sync_detail::Backend::Tango || single_threaded_process());
    const bool discarded =
        can_discard_cow && discard_cow_checked(h->backend, target, h->patch, h->saved,
                                               h->patched_size, &discard_indeterminate, target,
                                               target + guard_span, single_word_atomic, cmodx_safe);
    if (discard_indeterminate) {
      h->phase = HookPhase::Indeterminate;
      return YUKIIHOOK_C_INDETERMINATE;
    }
    bool concurrent_rejected = false;
    bool sync_done = false;
    const uint8_t restored =
        discarded ? static_cast<uint8_t>(YUKIIHOOK_C_PATCH_RESULT_APPLIED)
                  : patch_bytes_checked(h->backend, target, h->patch, h->saved, h->patched_size,
                                        single_word_atomic, target, target + guard_span,
                                        &concurrent_rejected, 0U, 0U, nullptr, 0U, &h->sync_plan,
                                        SyncOperation::Restore, &sync_done, cmodx_safe);
    if (restored == YUKIIHOOK_C_PATCH_RESULT_REJECTED) {
      if (!concurrent_rejected && base_mode == YUKIIHOOK_C_UNHOOK_BYPASS_ON_FOREIGN_OVERWRITE) {
        bool tramp_bypassed = false;
        if (inst == nullptr && !h->is_trap && h->trampoline != nullptr && h->original != nullptr) {
          tramp_bypassed = trampoline_pool().atomic_patch_live_literal(
              h->trampoline, 8U, reinterpret_cast<uintptr_t>(h->original));
        }
        bool trap_bypassed = false;
        if (h->is_trap && h->original != nullptr) {
          trap_bypassed = trap_dispatch::redirect_trap(
              target, reinterpret_cast<uintptr_t>(h->original), h->trap_gen);
        }
        const bool defl_bypassed = (defl_key != 0U && saved_deflector_target != 0U);
        const bool bypass_ok =
            h->is_trap ? trap_bypassed
                       : (proxy != nullptr || inst != nullptr || defl_bypassed || tramp_bypassed);
        if (bypass_ok) {
          return finalize_bypassed_hook_orphan(h, proxy, inst, target, target, defl_key, defl_gen,
                                               wait_callbacks, caller_pc);
        }
      }
      if (proxy != nullptr) proxy->target.store(saved_proxy_target, std::memory_order_release);
      if (inst != nullptr) inst->active.store(prev_inst_active, std::memory_order_seq_cst);
      if (defl_key != 0U && saved_deflector_target != 0U) {
        (void)arm32_deflector::set_route_target(defl_key, saved_deflector_target, defl_gen);
      }
      return concurrent_rejected ? YUKIIHOOK_C_CONCURRENT_UNSAFE : YUKIIHOOK_C_PATCH_REJECTED;
    }
    if (restored == YUKIIHOOK_C_PATCH_RESULT_INDETERMINATE) {
      h->phase = HookPhase::Indeterminate;
      return YUKIIHOOK_C_INDETERMINATE;
    }
    h->restored = true;
    h->phase = HookPhase::RestoredPendingSync;
    const bool used_kernel_restore = !discarded || h->backend.discard_cow != nullptr;
    if (!(kernel_icache_sync && used_kernel_restore) && !sync_done &&
        synchronize_instruction_view(h->sync_plan, SyncOperation::Restore) !=
            SyncResult::Confirmed) {
      h->phase = HookPhase::Indeterminate;
      return YUKIIHOOK_C_INDETERMINATE;
    }
    h->phase = HookPhase::RestoredPendingReclaim;
    if (h->is_trap) {
      trap_dispatch::unregister_trap(target, h->trap_gen);
      h->is_trap = false;
      h->trap_gen = 0U;
    }
  }
  int32_t result = YUKIIHOOK_C_SUCCESS;
  ProxyRecord* wait_proxy = nullptr;
  InstrumentRecord* wait_inst = nullptr;
  ChainActivePin* wait_pin = nullptr;
  if (wait_callbacks) {
    wait_proxy = static_cast<ProxyRecord*>(h->proxy_record);
    wait_inst = static_cast<InstrumentRecord*>(h->instrument_record);
    wait_pin = static_cast<ChainActivePin*>(h->extra_active_pin);
    proxy_acquire(wait_proxy);
    instrument_acquire(wait_inst);
    chain_pin_acquire(wait_pin);
    result = wait_for_hook_callback_pins(wait_proxy, wait_inst, wait_pin, raw_sys::sys_getpid());
  }
  target_registry().release_owner(h);
  retire_hook_resources(h, sync_reclaim);
  h->saved_size = 0;
  reset_released_hook_metadata(h);
  if (result != YUKIIHOOK_C_SUCCESS) {
    store_hook_wait_pins(h, wait_proxy, wait_inst, wait_pin);
  } else {
    chain_pin_release(wait_pin);
    instrument_release(wait_inst);
    proxy_release(wait_proxy);
  }
  if (h->tx_committing.load(std::memory_order_acquire) &&
      h->tx_owner_tid.load(std::memory_order_acquire) == self_tid) {
    arena::LockGuard<arena::InternalMutex> tx_lock(g_tx_mutex);
    h->tx_owner_tid.store(0, std::memory_order_release);
    h->tx_committing.store(false, std::memory_order_release);
  }
  recorder::record_event(YUKIIHOOK_C_REC_UNINSTALL, result, 0U, 0U, 0U, target, 0U, caller_pc,
                         nullptr, nullptr, nullptr);
  return result;

#else
  (void)caller_pc;
  (void)wait_callbacks;
  return YUKIIHOOK_C_UNSUPPORTED_ARCHITECTURE;
#endif
}

bool detach_unmapped_direct(yukiihook_c_hook* h, bool clear_tx_committing) noexcept {
  if (h == nullptr || h->phase == HookPhase::Released) return true;
#if YUKIIHOOK_ARCH_SUPPORTED
  const pid_t self_tid = raw_sys::sys_gettid();
  CancelledTxHookCleanup cleanup{};
  bool cancelled_tx = false;
  {
    arena::LockGuard<arena::InternalMutex> tx_lock(g_tx_mutex);
    if (h->tx_committing.load(std::memory_order_acquire) &&
        h->tx_owner_tid.load(std::memory_order_acquire) != self_tid) {
      h->abandoned_in_tx = true;
      return false;
    }
    cancelled_tx = cancel_queued_tx_hook_unlocked(h, &cleanup);
  }
  if (cancelled_tx) finish_cancelled_tx_hook_cleanup(cleanup);
#if YUKIIHOOK_ARCH_X64
  if (!detach_unmapped_x64_inline(h)) return false;
#elif YUKIIHOOK_ARCH_X86
  if (!detach_unmapped_x86_inline(h)) return false;
#else
  if (h->is_trap && h->target != nullptr) {
    const uintptr_t base = reinterpret_cast<uintptr_t>(h->target);
#if defined(__aarch64__)
    const uintptr_t trap_pc = h->patched_size == 8U ? (base + 4U) : base;
#else
    const uintptr_t trap_pc = base;
#endif
    trap_dispatch::unregister_trap(trap_pc, h->trap_gen);
    h->is_trap = false;
    h->trap_gen = 0U;
  }
#if defined(__arm__)
  if (h->is_deflector && h->target != nullptr) {
    const uintptr_t dkey = arm32_deflector::make_return_key(reinterpret_cast<uintptr_t>(h->target));
    if (!h->active && !h->restored) {
      arm32_deflector::release_route_immediate(dkey, h->deflector_gen);
      h->is_deflector = false;
      h->deflector_gen = 0ULL;
    } else if (h->original != nullptr) {
      (void)arm32_deflector::set_route_target(dkey, reinterpret_cast<uintptr_t>(h->original),
                                              h->deflector_gen);
    }
  }
#endif
  if (h->proxy_record != nullptr) {
    auto* prec = static_cast<ProxyRecord*>(h->proxy_record);
    prec->target.store(h->original, std::memory_order_seq_cst);
    prec->bypassed.store(true, std::memory_order_seq_cst);
  }
  if (h->instrument_record != nullptr) {
    static_cast<InstrumentRecord*>(h->instrument_record)
        ->active.store(false, std::memory_order_seq_cst);
  }
  target_registry().release_owner(h);
  retire_hook_resources(h, single_threaded_and_outside_dispatch());
#if defined(__aarch64__)
  h->island_count = 0;
#elif defined(__arm__)
  h->saved_size = 0;
  h->thumb = false;
#endif
#endif
#else
  target_registry().release_owner(h);
#endif
  h->restored = false;
  reset_released_hook_metadata(h);
#if YUKIIHOOK_ARCH_SUPPORTED
  if (clear_tx_committing && h->tx_committing.load(std::memory_order_acquire) &&
      h->tx_owner_tid.load(std::memory_order_acquire) == self_tid) {
    arena::LockGuard<arena::InternalMutex> tx_lock(g_tx_mutex);
    h->tx_owner_tid.store(0, std::memory_order_release);
    h->tx_committing.store(false, std::memory_order_release);
  }
#else
  (void)clear_tx_committing;
#endif
  return true;
}

void abandon_direct(yukiihook_c_hook* hook) noexcept {
  if (hook == nullptr) return;
  {
    arena::LockGuard<arena::InternalMutex> tx_lock(g_tx_mutex);
    if (hook->queued_in_tx.load(std::memory_order_acquire) ||
        hook->tx_committing.load(std::memory_order_acquire)) {
      hook->abandoned_in_tx = true;
#if YUKIIHOOK_ARCH_SUPPORTED
      if (hook->queued_in_tx.load(std::memory_order_relaxed)) {
        (void)walk_all_tx_lists_unlocked(
            [&](TxBatchList::Chunk* head_chunk, size_t*) noexcept -> bool {
              for (TxBatchList::Chunk* c = head_chunk; c != nullptr; c = c->next) {
                for (size_t i = 0U; i != c->count; ++i) {
                  if (c->items[i].hook == hook) {
                    clear_tx_pre_slots(c->items[i]);
                    return true;
                  }
                }
              }
              return false;
            });
      }
#endif
      return;
    }
  }
#if defined(__linux__) && (defined(__x86_64__) || defined(__i386__))
  if (hook->intel_state != nullptr) {
    // Permanent x64 registrations keep their complete state in a stable owner.
    // An unsuccessful transfer must leave the caller's handle and registry node
    // alive; orphaning only a raw snapshot would discard the carrier ledger.
#if YUKIIHOOK_ARCH_X64
    const int32_t abandon_rc = abandon_x64_inline(hook);
#else
    const int32_t abandon_rc = abandon_x86_inline(hook);
#endif
    if (abandon_rc != YUKIIHOOK_C_SUCCESS) {
      enqueue_deferred_abandon_hook(hook);
      return;
    }
    if (!hook->embedded_in_chain) free_hook_handle(hook);
    return;
  }
#endif
  clear_hook_wait_pins(hook);
  if (hook->active || hook->phase != HookPhase::Released) {
    target_registry().orphan_owner(hook);
  } else {
    target_registry().release_owner(hook);
  }
  if (!hook->embedded_in_chain) {
    free_hook_handle(hook);
  }
}

int32_t query_hook_status(const yukiihook_c_hook* hook,
                          yukiihook_c_hook_status* out_status) noexcept {
  if (hook == nullptr || out_status == nullptr) return YUKIIHOOK_C_NULL_POINTER;
  if (out_status->struct_size != sizeof(yukiihook_c_hook_status))
    return YUKIIHOOK_C_INVALID_ARGUMENT;

  out_status->phase = static_cast<uint32_t>(hook->phase);
  out_status->backend_kind = hook->backend.kind;
  out_status->active = hook->active ? 1U : 0U;
  out_status->restored = hook->restored ? 1U : 0U;
  out_status->patched_size = hook->patched_size;
  out_status->reserved = 0U;
#if defined(__arm__)
  if (hook->target != nullptr) {
    out_status->target = reinterpret_cast<void*>(reinterpret_cast<uintptr_t>(hook->target) |
                                                 (hook->thumb ? uintptr_t{1} : uintptr_t{0}));
  } else {
    out_status->target = nullptr;
  }
#else
  out_status->target = hook->target;
#endif
  out_status->original = hook->original;
  return YUKIIHOOK_C_SUCCESS;
}

int32_t begin_transaction() noexcept {
  drain_abandoned_tx_rollbacks();
  EngineThreadSlot* tslot = get_or_alloc_thread_slot();
  if (tslot == nullptr) return YUKIIHOOK_C_OUT_OF_MEMORY;
  arena::LockGuard<arena::InternalMutex> tx_lock(g_tx_mutex);
  if (tslot->tx.depth == UINT32_MAX) return YUKIIHOOK_C_INSUFFICIENT_CAPACITY;
  ++tslot->tx.depth;
  return YUKIIHOOK_C_SUCCESS;
}

SuspendedTransactionState suspend_current_transaction() noexcept {
  EngineThreadSlot* tslot = find_current_thread_slot();
  if (tslot == nullptr) return {};
  arena::LockGuard<arena::InternalMutex> tx_lock(g_tx_mutex);
  if (tslot->tx.depth == 0U && tslot->tx.head == nullptr) return {};
  SuspendedTransactionState saved{};
  saved.depth = tslot->tx.depth;
  saved.head = tslot->tx.head;
  saved.tail = tslot->tx.tail;
  saved.total = tslot->tx.total;
  if (tslot->suspended_tx_count < EngineThreadSlot::kMaxSuspendedTx) {
    const uint32_t idx = tslot->suspended_tx_count++;
    tslot->suspended_tx[idx] = tslot->tx;
    saved.slot_idx = idx + 1U;
  } else if (auto* ov = alloc_suspended_tx_overflow_node()) {
    ov->tx = tslot->tx;
    ov->next = tslot->suspended_tx_overflow;
    tslot->suspended_tx_overflow = ov;
    saved.overflow_node = ov;
  }
  tslot->tx = {};
  return saved;
}

void resume_current_transaction(const SuspendedTransactionState& saved) noexcept {
  EngineThreadSlot* tslot = (saved.depth != 0U || saved.head != nullptr || saved.slot_idx != 0U ||
                             saved.overflow_node != nullptr)
                                ? get_or_alloc_thread_slot()
                                : find_current_thread_slot();
  if (tslot == nullptr) return;
  TxBatchList::Chunk* leaked_head = nullptr;
  SuspendedTxOverflowNode* free_ov = nullptr;
  bool had_leaked_tx = false;
  const pid_t self_tid = raw_sys::sys_gettid();
  {
    arena::LockGuard<arena::InternalMutex> tx_lock(g_tx_mutex);
    if (tslot->tx.depth != 0U || tslot->tx.head != nullptr) {
      had_leaked_tx = true;
      leaked_head = tslot->tx.head;
      for (TxBatchList::Chunk* c = leaked_head; c != nullptr; c = c->next) {
        for (size_t i = 0U; i != c->count; ++i) {
          if (c->items[i].hook != nullptr) {
            c->items[i].hook->tx_owner_tid.store(self_tid, std::memory_order_release);
            c->items[i].hook->tx_committing.store(true, std::memory_order_release);
            c->items[i].hook->queued_in_tx.store(false, std::memory_order_release);
          }
        }
      }
      tslot->tx = {};
    }
    if (saved.slot_idx != 0U && saved.slot_idx <= tslot->suspended_tx_count &&
        saved.slot_idx <= EngineThreadSlot::kMaxSuspendedTx) {
      const uint32_t idx = saved.slot_idx - 1U;
      tslot->tx = tslot->suspended_tx[idx];
      tslot->suspended_tx[idx] = {};
      while (tslot->suspended_tx_count > 0U &&
             tslot->suspended_tx[tslot->suspended_tx_count - 1U].depth == 0U &&
             tslot->suspended_tx[tslot->suspended_tx_count - 1U].head == nullptr) {
        --tslot->suspended_tx_count;
      }
    } else if (saved.overflow_node != nullptr) {
      auto* target_ov = static_cast<SuspendedTxOverflowNode*>(saved.overflow_node);
      SuspendedTxOverflowNode** pp = &tslot->suspended_tx_overflow;
      while (*pp != nullptr) {
        if (*pp == target_ov) {
          *pp = target_ov->next;
          tslot->tx = target_ov->tx;
          target_ov->tx = {};
          target_ov->next = nullptr;
          free_ov = target_ov;
          break;
        }
        pp = &(*pp)->next;
      }
    } else if (saved.depth != 0U || saved.head != nullptr) {
      tslot->tx.depth = saved.depth;
      tslot->tx.head = static_cast<TxBatchList::Chunk*>(saved.head);
      tslot->tx.tail = static_cast<TxBatchList::Chunk*>(saved.tail);
      tslot->tx.total = saved.total;
    }
  }
  if (free_ov != nullptr) {
    free_suspended_tx_overflow_node(free_ov);
  }
  if (leaked_head != nullptr) {
    rollback_tx_chunk_list(leaked_head);
  }
  if (had_leaked_tx && saved.depth == 0U && saved.head == nullptr && saved.slot_idx == 0U &&
      saved.overflow_node == nullptr) {
    (void)finalize_all_tx_pool_pages(raw_sys::sys_gettid());
  }
}

bool in_current_transaction() noexcept {
  const EngineThreadSlot* tslot = find_current_thread_slot();
  if (tslot == nullptr) return false;
  arena::LockGuard<arena::InternalMutex> tx_lock(g_tx_mutex);
  return tslot->tx.depth != 0U;
}

bool register_tx_lifecycle_callback(TxLifecycleCallbackFn fn, void* ctx) noexcept {
  if (fn == nullptr) return false;
  EngineThreadSlot* tslot = get_or_alloc_thread_slot();
  if (tslot == nullptr) return false;
  const pid_t self_tid = raw_sys::sys_gettid();
  arena::LockGuard<arena::InternalMutex> tx_lock(g_tx_mutex);
  if (tslot->tx.depth == 0U) return false;
  TxQueuedInstall meta{};
  meta.tx_depth = tslot->tx.depth;
  meta.lifecycle_cb = fn;
  meta.lifecycle_ctx = ctx;
  return append_tx_chunk_item_unlocked(tslot->tx, self_tid, meta);
}

bool attach_tx_extra_pre_slots(const yukiihook_c_hook* direct_h,
                               const yukiihook_c_chain_node* chain_n, void** tramp_slot,
                               void* prev_tramp, void** entry_slot, void* prev_entry) noexcept {
#if YUKIIHOOK_ARCH_SUPPORTED
  if (tramp_slot == nullptr && entry_slot == nullptr) return true;
  EngineThreadSlot* tslot = find_current_thread_slot();
  if (tslot == nullptr) return false;
  arena::LockGuard<arena::InternalMutex> tx_lock(g_tx_mutex);
  if (tslot->tx.depth == 0U) return false;
  for (TxBatchList::Chunk* c = tslot->tx.head; c != nullptr; c = c->next) {
    for (size_t i = 0U; i != c->count; ++i) {
      TxQueuedInstall& it = c->items[i];
      if ((direct_h != nullptr && it.hook == direct_h) ||
          (chain_n != nullptr && it.rollback_chain_handle == chain_n)) {
        append_tx_pre_slot(it, tramp_slot, prev_tramp);
        append_tx_pre_slot(it, entry_slot, prev_entry);
        return true;
      }
    }
  }
  return false;
#else
  (void)direct_h;
  (void)chain_n;
  (void)tramp_slot;
  (void)prev_tramp;
  (void)entry_slot;
  (void)prev_entry;
  return false;
#endif
}

int32_t end_transaction(uintptr_t caller_pc) noexcept {
#if YUKIIHOOK_ARCH_X64 || YUKIIHOOK_ARCH_X86
  // The transaction manager necessarily materializes source addresses. Scan
  // its return address and callers, excluding these management-frame locals.
  const uintptr_t caller_stack_floor = reinterpret_cast<uintptr_t>(__builtin_frame_address(0));
#endif
  if (caller_pc == 0U) {
    caller_pc = strip_pac_insn_ptr(reinterpret_cast<uintptr_t>(__builtin_return_address(0)));
  }
  drain_abandoned_tx_rollbacks();
  EngineThreadSlot* tslot = find_current_thread_slot();
  if (tslot == nullptr) return YUKIIHOOK_C_INVALID_ARGUMENT;

  TxBatchList::Chunk* head = nullptr;
  size_t total = 0U;
#if YUKIIHOOK_ARCH_SUPPORTED
  size_t patch_count = 0U;
  size_t total_relocs = 0U;
  quiesce_detail::GuardRange* ranges = nullptr;
  quiesce_detail::PcRelocEntry* reloc_pool = nullptr;
#endif
  struct ScopedCommittingTxLink {
    EngineThreadSlot* slot = nullptr;
    CommittingTxNode node{};
    bool linked = false;
    void unlink() noexcept {
      if (!linked || slot == nullptr) return;
      arena::LockGuard<arena::InternalMutex> tx_lock(g_tx_mutex);
      CommittingTxNode** pp = &slot->committing_tx_head;
      while (*pp != nullptr) {
        if (*pp == &node) {
          *pp = node.next;
          break;
        }
        pp = &(*pp)->next;
      }
      node.head = nullptr;
      node.next = nullptr;
      linked = false;
    }
    ~ScopedCommittingTxLink() noexcept { unlink(); }
  } commit_link{tslot, {}, false};
  {
    arena::LockGuard<arena::InternalMutex> tx_lock(g_tx_mutex);
    if (tslot->tx.depth == 0U) return YUKIIHOOK_C_INVALID_ARGUMENT;
    if (tslot->tx.depth > 1U) {
      --tslot->tx.depth;
      const uint32_t outer_depth = tslot->tx.depth;
      for (TxBatchList::Chunk* c = tslot->tx.head; c != nullptr; c = c->next) {
        for (size_t i = 0U; i != c->count; ++i) {
          if (c->items[i].tx_depth > outer_depth) c->items[i].tx_depth = outer_depth;
        }
      }
      return YUKIIHOOK_C_SUCCESS;
    }
#if YUKIIHOOK_ARCH_SUPPORTED
    for (TxBatchList::Chunk* c = tslot->tx.head; c != nullptr; c = c->next) {
      for (size_t i = 0U; i != c->count; ++i) {
        if (c->items[i].hook != nullptr) {
          ++patch_count;
          total_relocs += c->items[i].hook->reloc_map_count;
#if YUKIIHOOK_ARCH_X64 || YUKIIHOOK_ARCH_X86
          if (c->items[i].hook->reloc_map_count != 0U && c->items[i].hook->reloc_src_off[0] != 0U)
            ++total_relocs;
#endif
        }
      }
    }
    if (patch_count != 0U) {
      ranges = static_cast<quiesce_detail::GuardRange*>(
          arena::alloc_bytes(patch_count * sizeof(quiesce_detail::GuardRange)));
      if (ranges == nullptr) {
        recorder::record_event(YUKIIHOOK_C_REC_TRANSACTION, YUKIIHOOK_C_OUT_OF_MEMORY, 0U, 0U,
                               static_cast<uint32_t>(tslot->tx.total), 0U, 0U, caller_pc, nullptr,
                               nullptr, nullptr);
        return YUKIIHOOK_C_OUT_OF_MEMORY;
      }
      if (total_relocs != 0U) {
        reloc_pool = static_cast<quiesce_detail::PcRelocEntry*>(
            arena::alloc_bytes(total_relocs * sizeof(quiesce_detail::PcRelocEntry)));
      }
    }
#endif
    head = tslot->tx.head;
    total = tslot->tx.total;
    tslot->tx = {};
    if (head != nullptr) {
      commit_link.node.head = head;
      commit_link.node.next = tslot->committing_tx_head;
      tslot->committing_tx_head = &commit_link.node;
      commit_link.linked = true;
    }
    const pid_t commit_tid = raw_sys::sys_gettid();
    for (TxBatchList::Chunk* c = head; c != nullptr; c = c->next) {
      for (size_t i = 0U; i != c->count; ++i) {
        yukiihook_c_hook* h = c->items[i].hook;
        if (h != nullptr) {
          h->tx_owner_tid.store(commit_tid, std::memory_order_release);
          h->tx_committing.store(true, std::memory_order_release);
          h->queued_in_tx.store(false, std::memory_order_release);
        }
      }
    }
  }

  const pid_t self_tid = raw_sys::sys_gettid();
  if (head == nullptr || total == 0U) {
    commit_link.unlink();
#if YUKIIHOOK_ARCH_SUPPORTED
    if (ranges != nullptr) arena::free_bytes(ranges);
    if (reloc_pool != nullptr) arena::free_bytes(reloc_pool);
#endif
    (void)finalize_all_tx_pool_pages(self_tid);
    while (head != nullptr) {
      TxBatchList::Chunk* next = head->next;
      arena::free_obj(head);
      head = next;
    }
    recorder::record_event(YUKIIHOOK_C_REC_TRANSACTION, YUKIIHOOK_C_SUCCESS, 0U, 0U, 0U, 0U, 0U,
                           caller_pc, nullptr, nullptr, nullptr);
    return YUKIIHOOK_C_SUCCESS;
  }

  if (!finalize_all_tx_pool_pages(self_tid)) {
    commit_link.unlink();
#if YUKIIHOOK_ARCH_SUPPORTED
    if (ranges != nullptr) arena::free_bytes(ranges);
    if (reloc_pool != nullptr) arena::free_bytes(reloc_pool);
#endif
    rollback_tx_chunk_list(head);
    recorder::record_event(YUKIIHOOK_C_REC_TRANSACTION, YUKIIHOOK_C_TRAMPOLINE_PROTECTION, 0U, 0U,
                           static_cast<uint32_t>(total), 0U, 0U, caller_pc, nullptr, nullptr,
                           nullptr);
    return YUKIIHOOK_C_TRAMPOLINE_PROTECTION;
  }

  int32_t final_rc = YUKIIHOOK_C_SUCCESS;
#if YUKIIHOOK_ARCH_SUPPORTED
  size_t rcount = 0U;
  bool need_quiesce = false;
  bool tango_sync_disallowed = false;
  if (patch_count != 0U) {
    size_t reloc_cursor = 0U;
    for (TxBatchList::Chunk* c = head; c != nullptr; c = c->next) {
      for (size_t i = 0U; i != c->count; ++i) {
        const TxQueuedInstall& item = c->items[i];
        if (item.hook == nullptr) continue;
        quiesce_detail::PcRelocEntry* slice = nullptr;
        size_t slice_cnt = 0U;
        if (reloc_pool != nullptr && item.hook->trampoline != nullptr &&
            item.hook->reloc_map_count != 0U &&
            reloc_cursor + item.hook->reloc_map_count <= total_relocs) {
          slice = reloc_pool + reloc_cursor;
          slice_cnt = build_hook_pc_relocs(*item.hook, item.guard_start,
                                           reinterpret_cast<uintptr_t>(item.hook->trampoline),
                                           slice, total_relocs - reloc_cursor);
          reloc_cursor += slice_cnt;
        }
        if (rcount < patch_count) {
          ranges[rcount++] = {item.guard_start,   item.guard_end, item.ret_guard_start,
                              item.ret_guard_end, slice,          slice_cnt,
                              slice_cnt != 0U};
        }
        const size_t ps = raw_sys::page_size();
        const bool item_cross_page =
            ps == 0U || item.write_len == 0U || ((item.write_addr % ps) + item.write_len > ps);
        const bool native_cross_page =
            (item.hook->backend.capabilities & YUKIIHOOK_C_BACKEND_CAP_CROSS_PAGE) != 0U;
        if ((item.hook->backend.capabilities & YUKIIHOOK_C_BACKEND_CAP_NO_USERSPACE_QUIESCE) ==
                0U ||
            item.ret_guard_start < item.ret_guard_end || (item_cross_page && !native_cross_page) ||
            item.hook->sync_plan.backend == sync_detail::Backend::Tango) {
          need_quiesce = true;
          if (item.hook->sync_plan.backend == sync_detail::Backend::Tango &&
              !instruction_sync_still_supported(item.hook->sync_plan)) {
            tango_sync_disallowed = true;
          }
        }
      }
    }
  }

  bool batch_aborted = false;
  bool restore_had_indeterminate = false;
  int32_t abort_rc = YUKIIHOOK_C_PATCH_REJECTED;
  TxBatchList::Chunk* fail_chunk = nullptr;
  size_t fail_idx = 0U;

  if (patch_count != 0U) {
    clear_batch_bti_cache();
    prewarm_patch_backend_tls();
    for (TxBatchList::Chunk* c = head; c != nullptr; c = c->next) {
      for (size_t i = 0U; i != c->count; ++i) {
        TxQueuedInstall& item = c->items[i];
        if (item.hook != nullptr) {
          item.published_flag = target_registry().prepare_publish_owner(item.hook);
#if defined(__aarch64__)
          if (item.hook->backend.kind == YUKIIHOOK_C_BACKEND_USERSPACE ||
              is_builtin_userspace_patch_fn(item.hook->backend.patch_checked)) {
            prewarm_batch_bti_range(item.write_addr, item.write_len);
          }
#endif
        }
      }
    }
    ActivePeerQuiescer batch_quiescer{};
    bool batch_quiescer_seen = false;
    bool batch_quiescer_uniform = true;
    for (TxBatchList::Chunk* c = head; c != nullptr; c = c->next) {
      for (size_t i = 0U; i != c->count; ++i) {
        const TxQueuedInstall& item = c->items[i];
        if (item.hook == nullptr) continue;
        const ActivePeerQuiescer q = peer_quiescer_from_backend(item.hook->backend);
        if (!q.valid() || (batch_quiescer_seen && batch_quiescer != q)) {
          batch_quiescer_uniform = false;
        } else if (!batch_quiescer_seen) {
          batch_quiescer = q;
          batch_quiescer_seen = true;
        }
      }
    }
    if (!batch_quiescer_uniform) batch_quiescer = {};
    acquire_userspace_patch_lock();
    ScopedPeerQuiescerOverride batch_quiescer_scope(batch_quiescer);
    QuiesceGuard batch_quiesce;
    bool batch_quiesced = single_threaded_process();
    if (tango_sync_disallowed) {
      batch_quiesced = false;
    } else if (!batch_quiesced && need_quiesce && rcount != 0U) {
      batch_quiesced = batch_quiesce.acquire_batch(ranges, rcount);
    }
    if (need_quiesce && !batch_quiesced) {
      clear_batch_bti_cache();
      release_userspace_patch_lock();
      commit_link.unlink();
      arena::free_bytes(ranges);
      if (reloc_pool != nullptr) arena::free_bytes(reloc_pool);
      rollback_tx_chunk_list(head);
      recorder::record_event(YUKIIHOOK_C_REC_TRANSACTION, YUKIIHOOK_C_CONCURRENT_UNSAFE, 0U, 0U,
                             static_cast<uint32_t>(total), 0U, 0U, caller_pc, nullptr, nullptr,
                             nullptr);
      return YUKIIHOOK_C_CONCURRENT_UNSAFE;
    }
    if (batch_quiesced) set_thread_batch_quiesced(true);
#if YUKIIHOOK_ARCH_X64 || YUKIIHOOK_ARCH_X86
    const bool signal_unverified = batch_quiesce.signal_context_unverified();
    const PcMigrationStatus clean_migration_status = (batch_quiesced && !signal_unverified)
                                                         ? PcMigrationStatus::kNone
                                                         : PcMigrationStatus::kUnknown;
    auto record_item_migration = [&](TxQueuedInstall& target_item, size_t migrated) noexcept {
      target_item.migration.signal_context_unverified = signal_unverified;
      if (!batch_quiesced || signal_unverified) {
        target_item.migration.status = PcMigrationStatus::kUnknown;
        target_item.migration.committed = 0U;
      } else {
        target_item.migration.status =
            migrated != 0U ? PcMigrationStatus::kCommitted : PcMigrationStatus::kNone;
        target_item.migration.committed = migrated;
      }
    };
#endif

    // Strictly lock-free inside QuiesceGuard: apply patches, and if any item is rejected, undo all
    // preceding APPLIED items inside the same quiesced window so the transaction stays atomic.
    for (TxBatchList::Chunk* c = head; c != nullptr && !batch_aborted; c = c->next) {
      for (size_t i = 0U; i != c->count; ++i) {
        TxQueuedInstall& item = c->items[i];
        yukiihook_c_hook* h = item.hook;
        if (h == nullptr) continue;
        item.concurrent_rejected = false;
        item.sync_done = false;
        item.undo_sync_done = false;
        const bool self_reference =
            item.ret_guard_start < item.ret_guard_end &&
#if YUKIIHOOK_ARCH_X64 || YUKIIHOOK_ARCH_X86
            alloc_detail::current_stack_references_inverted_range(
                ~item.ret_guard_start, ~item.ret_guard_end, caller_stack_floor);
#else
            current_stack_references_range(item.ret_guard_start, item.ret_guard_end);
#endif
        if (self_reference) {
          item.concurrent_rejected = true;
          item.patch_result = YUKIIHOOK_C_PATCH_RESULT_REJECTED;
          batch_aborted = true;
          abort_rc = YUKIIHOOK_C_CONCURRENT_UNSAFE;
          fail_chunk = c;
          fail_idx = i;
          break;
        }
        const auto* exp_bytes = reinterpret_cast<const uint8_t*>(h->saved) + item.write_off;
        const auto* rep_bytes = reinterpret_cast<const uint8_t*>(h->patch) + item.write_off;
        const bool item_thumb =
#if defined(__arm__)
            h->thumb;
#else
            false;
#endif
        const bool item_cmodx_safe =
            is_cmodx_safe_patch(exp_bytes, rep_bytes, item.write_len, item_thumb);
        item.patch_result = patch_bytes_checked(
            h->backend, item.write_addr, exp_bytes, rep_bytes, item.write_len,
            item.single_word_atomic, item.guard_start, item.guard_end, &item.concurrent_rejected,
            item.ret_guard_start, item.ret_guard_end, nullptr, 0U, &h->sync_plan,
            SyncOperation::Publish, &item.sync_done, item_cmodx_safe);
#if YUKIIHOOK_ARCH_X64 || YUKIIHOOK_ARCH_X86
        item.publish_result = item.patch_result;
#endif
        if (item.patch_result == YUKIIHOOK_C_PATCH_RESULT_REJECTED) {
          batch_aborted = true;
          abort_rc =
              item.concurrent_rejected ? YUKIIHOOK_C_CONCURRENT_UNSAFE : YUKIIHOOK_C_PATCH_REJECTED;
          fail_chunk = c;
          fail_idx = i;
          break;
        }
        if (item.patch_result == YUKIIHOOK_C_PATCH_RESULT_INDETERMINATE) {
          batch_aborted = true;
          abort_rc = YUKIIHOOK_C_INDETERMINATE;
          restore_had_indeterminate = true;
          fail_chunk = c;
          fail_idx = i;
          break;
        }
      }
    }

    if (batch_aborted) {
#if YUKIIHOOK_ARCH_X64 || YUKIIHOOK_ARCH_X86
      for (TxBatchList::Chunk* c = head; c != nullptr; c = c->next) {
        for (size_t i = 0U; i != c->count; ++i) {
          c->items[i].migration = {clean_migration_status, 0U, signal_unverified};
        }
      }
#endif
      for (TxBatchList::Chunk* c = head; c != nullptr; c = c->next) {
        const size_t limit = (c == fail_chunk) ? fail_idx : c->count;
        for (size_t i = 0U; i != limit; ++i) {
          TxQueuedInstall& prev = c->items[i];
          yukiihook_c_hook* ph = prev.hook;
          if (ph == nullptr) continue;
          if (prev.patch_result != YUKIIHOOK_C_PATCH_RESULT_APPLIED) {
            restore_had_indeterminate = true;
            ph->active = true;
            ph->restored = false;
            if (prev.published_flag != nullptr) {
              prev.published_flag->store(true, std::memory_order_release);
            }
            const size_t migrated =
                batch_quiesce.commit_migrations_for_range(prev.guard_start, prev.guard_end);
#if YUKIIHOOK_ARCH_X64 || YUKIIHOOK_ARCH_X86
            record_item_migration(prev, migrated);
#else
            (void)migrated;
#endif
            continue;
          }
          const auto* exp_patched = reinterpret_cast<const uint8_t*>(ph->patch) + prev.write_off;
          const auto* rep_saved = reinterpret_cast<const uint8_t*>(ph->saved) + prev.write_off;
          const bool prev_thumb =
#if defined(__arm__)
              ph->thumb;
#else
              false;
#endif
          const bool undo_cmodx_safe =
              is_cmodx_safe_patch(exp_patched, rep_saved, prev.write_len, prev_thumb);
          bool undo_conc = false;
          const uint8_t undo_res =
              patch_bytes_checked(ph->backend, prev.write_addr, exp_patched, rep_saved,
                                  prev.write_len, prev.single_word_atomic, prev.guard_start,
                                  prev.guard_end, &undo_conc, 0U, 0U, nullptr, 0U, &ph->sync_plan,
                                  SyncOperation::Restore, &prev.undo_sync_done, undo_cmodx_safe);
#if YUKIIHOOK_ARCH_X64 || YUKIIHOOK_ARCH_X86
          prev.restore_result = undo_res;
#endif
          if (undo_res == YUKIIHOOK_C_PATCH_RESULT_APPLIED) {
            prev.patch_result = YUKIIHOOK_C_PATCH_RESULT_REJECTED;
          } else {
            prev.patch_result = YUKIIHOOK_C_PATCH_RESULT_INDETERMINATE;
            restore_had_indeterminate = true;
            ph->active = true;
            ph->restored = false;
            if (prev.published_flag != nullptr) {
              prev.published_flag->store(true, std::memory_order_release);
            }
            const size_t migrated =
                batch_quiesce.commit_migrations_for_range(prev.guard_start, prev.guard_end);
#if YUKIIHOOK_ARCH_X64 || YUKIIHOOK_ARCH_X86
            record_item_migration(prev, migrated);
#else
            (void)migrated;
#endif
          }
        }
        if (c == fail_chunk) break;
      }
      if (fail_chunk != nullptr && fail_idx < fail_chunk->count) {
        TxQueuedInstall& fitem = fail_chunk->items[fail_idx];
        if (fitem.hook != nullptr && fitem.patch_result == YUKIIHOOK_C_PATCH_RESULT_INDETERMINATE) {
          fitem.hook->active = true;
          fitem.hook->restored = false;
          if (fitem.published_flag != nullptr) {
            fitem.published_flag->store(true, std::memory_order_release);
          }
          const size_t migrated =
              batch_quiesce.commit_migrations_for_range(fitem.guard_start, fitem.guard_end);
#if YUKIIHOOK_ARCH_X64 || YUKIIHOOK_ARCH_X86
          record_item_migration(fitem, migrated);
#else
          (void)migrated;
#endif
        }
      }
    } else {
      for (TxBatchList::Chunk* c = head; c != nullptr; c = c->next) {
        for (size_t i = 0U; i != c->count; ++i) {
          TxQueuedInstall& item = c->items[i];
          if (item.hook != nullptr && item.patch_result == YUKIIHOOK_C_PATCH_RESULT_APPLIED) {
            item.hook->active = true;
            item.hook->restored = false;
            if (item.published_flag != nullptr) {
              item.published_flag->store(true, std::memory_order_release);
            }
#if YUKIIHOOK_ARCH_X64 || YUKIIHOOK_ARCH_X86
            const size_t migrated =
                batch_quiesce.count_staged_migrations_for_range(item.guard_start, item.guard_end);
            record_item_migration(item, migrated);
#endif
          }
        }
      }
      (void)batch_quiesce.commit_migrations();
    }

    set_thread_batch_quiesced(false);
    batch_quiesce.release();
    clear_batch_bti_cache();
    release_userspace_patch_lock();
  }
  if (ranges != nullptr) arena::free_bytes(ranges);
  if (reloc_pool != nullptr) arena::free_bytes(reloc_pool);

  if (batch_aborted) {
#if YUKIIHOOK_ARCH_X64 || YUKIIHOOK_ARCH_X86
    for (TxBatchList::Chunk* c = head; c != nullptr; c = c->next) {
      for (size_t i = 0U; i != c->count; ++i) {
        TxQueuedInstall& item = c->items[i];
        yukiihook_c_hook* h = item.hook;
        if (h == nullptr) continue;
        const bool kernel_sync =
            (h->backend.capabilities & YUKIIHOOK_C_BACKEND_CAP_KERNEL_ICACHE_SYNC) != 0U &&
            h->sync_plan.backend == sync_detail::Backend::Native;
        const bool publish_confirmed = item.publish_result == YUKIIHOOK_C_PATCH_RESULT_APPLIED &&
                                       (kernel_sync || item.sync_done);
        if constexpr (YUKIIHOOK_ARCH_X64)
          note_x64_inline_transaction(h, item.publish_result, publish_confirmed, false,
                                      item.migration);
        else
          note_x86_inline_transaction(h, item.publish_result, publish_confirmed, false,
                                      item.migration);
        if (item.restore_result == YUKIIHOOK_C_PATCH_RESULT_REJECTED) continue;
        const bool restore_confirmed =
            item.restore_result == YUKIIHOOK_C_PATCH_RESULT_APPLIED &&
            (kernel_sync || item.undo_sync_done ||
             synchronize_instruction_view(h->sync_plan, SyncOperation::Restore) ==
                 SyncResult::Confirmed);
        if constexpr (YUKIIHOOK_ARCH_X64)
          note_x64_inline_transaction(h, item.restore_result, restore_confirmed, true,
                                      item.migration);
        else
          note_x86_inline_transaction(h, item.restore_result, restore_confirmed, true,
                                      item.migration);
        if (restore_confirmed) {
          h->active = false;
          h->restored = true;
          // Native cancellation also withdraws trap routes and instrument
          // admission while confirming the restored state.
          h->phase = HookPhase::RestoredPendingSync;
        } else {
          item.patch_result = YUKIIHOOK_C_PATCH_RESULT_INDETERMINATE;
          restore_had_indeterminate = true;
        }
      }
    }
#else
    for (TxBatchList::Chunk* c = head; c != nullptr; c = c->next) {
      const size_t limit = (c == fail_chunk) ? fail_idx : c->count;
      for (size_t i = 0U; i != limit; ++i) {
        TxQueuedInstall& prev = c->items[i];
        yukiihook_c_hook* ph = prev.hook;
        if (ph == nullptr || prev.patch_result != YUKIIHOOK_C_PATCH_RESULT_REJECTED) continue;
        const bool kernel_icache =
            (ph->backend.capabilities & YUKIIHOOK_C_BACKEND_CAP_KERNEL_ICACHE_SYNC) != 0U &&
            ph->sync_plan.backend == sync_detail::Backend::Native;
        if (!kernel_icache && !prev.undo_sync_done &&
            synchronize_instruction_view(ph->sync_plan, SyncOperation::Restore) !=
                SyncResult::Confirmed) {
          prev.patch_result = YUKIIHOOK_C_PATCH_RESULT_INDETERMINATE;
          restore_had_indeterminate = true;
        }
      }
      if (c == fail_chunk) break;
    }
#endif
    if (!restore_had_indeterminate) {
      commit_link.unlink();
      rollback_tx_chunk_list(head);
      recorder::record_event(YUKIIHOOK_C_REC_TRANSACTION, abort_rc, 0U, 0U,
                             static_cast<uint32_t>(total), 0U, 0U, caller_pc, nullptr, nullptr,
                             nullptr);
      return abort_rc;
    }
  }

  bool past_fail = false;
  bool last_hook_ok = !batch_aborted;
  bool need_lifo_rollback = false;
  for (TxBatchList::Chunk* c = head; c != nullptr; c = c->next) {
    for (size_t i = 0U; i != c->count; ++i) {
      const bool at_fail = batch_aborted && c == fail_chunk && i == fail_idx;
      TxQueuedInstall& item = c->items[i];
      yukiihook_c_hook* h = nullptr;
      uint8_t item_patch_result = YUKIIHOOK_C_PATCH_RESULT_REJECTED;
      bool item_concurrent_rejected = false;
      bool item_sync_done = false;
      uint32_t item_selected_path = 0U;
      uintptr_t item_caller_pc = 0U;
      void* commit_chain_target = nullptr;
      uint64_t commit_chain_node_id = 0U;
      InlineChainNodeHandle* commit_chain_handle = nullptr;
      yukiihook_c_listener* commit_listener = nullptr;
      TxLifecycleCallbackFn item_lifecycle_cb = nullptr;
      void* item_lifecycle_ctx = nullptr;
      bool skip_to_lifo = false;
      {
        arena::LockGuard<arena::InternalMutex> tx_lock(g_tx_mutex);
        h = item.hook;
        item_patch_result = item.patch_result;
        item_concurrent_rejected = item.concurrent_rejected;
        item_sync_done = item.sync_done;
        item_selected_path = item.selected_path;
        item_caller_pc = item.caller_pc;
        if (batch_aborted &&
            (past_fail ||
             (at_fail && item_patch_result != YUKIIHOOK_C_PATCH_RESULT_INDETERMINATE) ||
             h == nullptr)) {
          if (at_fail) past_fail = true;
          skip_to_lifo = true;
        } else {
          if (at_fail) past_fail = true;
          if (h != nullptr && item_patch_result == YUKIIHOOK_C_PATCH_RESULT_REJECTED) {
            skip_to_lifo = true;
          } else {
            commit_chain_target = item.rollback_chain_target;
            commit_chain_node_id = item.rollback_chain_node_id;
            if (item.rollback_chain_handle != nullptr &&
                !is_slot_chain_node_token(item.rollback_chain_handle)) {
              commit_chain_handle = as_inline_chain_node(item.rollback_chain_handle);
            }
            commit_listener = item.rollback_listener;
            item_lifecycle_cb = item.lifecycle_cb;
            item_lifecycle_ctx = item.lifecycle_ctx;
            item.rollback_chain_handle = nullptr;
            item.rollback_chain_target = nullptr;
            item.rollback_chain_handler = nullptr;
            item.rollback_chain_node_id = 0U;
            item.rollback_listener = nullptr;
            clear_tx_pre_slots(item);
            item.lifecycle_cb = nullptr;
            item.lifecycle_ctx = nullptr;
          }
        }
      }
      if (skip_to_lifo) {
        if (h != nullptr && item_patch_result == YUKIIHOOK_C_PATCH_RESULT_REJECTED) {
          if (final_rc == YUKIIHOOK_C_SUCCESS) {
            final_rc = batch_aborted ? abort_rc
                                     : (item_concurrent_rejected ? YUKIIHOOK_C_CONCURRENT_UNSAFE
                                                                 : YUKIIHOOK_C_PATCH_REJECTED);
          }
          last_hook_ok = false;
        }
        need_lifo_rollback = true;
        continue;
      }
      if (h == nullptr) {
        bool meta_committed = false;
        if (commit_chain_target != nullptr && commit_chain_node_id != 0U) {
          chain_manager_commit_tx_node(commit_chain_target, commit_chain_node_id);
          meta_committed = true;
        }
        if (commit_listener != nullptr) {
          listener_manager_commit_tx_node(commit_listener);
          meta_committed = true;
        }
        inline_chain_node_release(commit_chain_handle);
        listener_node_release(commit_listener);
        if (meta_committed) {
          last_hook_ok = true;
        }
        if (item_lifecycle_cb != nullptr) {
          item_lifecycle_cb(item_lifecycle_ctx, last_hook_ok);
        }
        continue;
      }

      h->active = true;
      h->restored = false;
      target_registry().publish_owner(h);
      if (commit_chain_target != nullptr && commit_chain_node_id != 0U) {
        chain_manager_commit_tx_node(commit_chain_target, commit_chain_node_id);
      }
      if (commit_listener != nullptr) {
        listener_manager_commit_tx_node(commit_listener);
      }
      bool item_committed_ok = false;
      if (item_patch_result == YUKIIHOOK_C_PATCH_RESULT_INDETERMINATE) {
        h->phase = HookPhase::Indeterminate;
        final_rc = YUKIIHOOK_C_INDETERMINATE;
        item_committed_ok = false;
      } else {
        h->phase = HookPhase::PublishedPendingSync;
        const bool kernel_icache =
            (h->backend.capabilities & YUKIIHOOK_C_BACKEND_CAP_KERNEL_ICACHE_SYNC) != 0U &&
            h->sync_plan.backend == sync_detail::Backend::Native;
        if (!kernel_icache && !item_sync_done &&
            synchronize_instruction_view(h->sync_plan, SyncOperation::Publish) !=
                SyncResult::Confirmed) {
          h->phase = HookPhase::Indeterminate;
          final_rc = YUKIIHOOK_C_INDETERMINATE;
          item_committed_ok = false;
        } else {
          h->phase = HookPhase::Installed;
          if (h->is_trap && h->target != nullptr) {
            const uintptr_t tbase = reinterpret_cast<uintptr_t>(h->target);
#if defined(__aarch64__)
            const uintptr_t trap_pc = h->patched_size == 8U ? (tbase + 4U) : tbase;
#elif YUKIIHOOK_ARCH_X64 || YUKIIHOOK_ARCH_X86
            const uintptr_t trap_pc = tbase + (h->reloc_map_count != 0U ? h->reloc_src_off[0] : 0U);
#else
            const uintptr_t trap_pc = tbase;
#endif
            trap_dispatch::commit_trap(trap_pc, h->trap_gen);
          }
#if defined(__arm__)
          if (h->is_deflector && h->target != nullptr) {
            const uintptr_t dkey =
                arm32_deflector::make_return_key(reinterpret_cast<uintptr_t>(h->target));
            arm32_deflector::commit_route(dkey, h->deflector_gen);
          }
#endif
          item_committed_ok = true;
          uint32_t orig_w[2] = {};
#if defined(__aarch64__)
          orig_w[0] = h->saved[0];
          orig_w[1] = h->patched_size >= 8U ? h->saved[1] : 0U;
#elif defined(__arm__)
          memcpy(orig_w, h->saved, h->saved_size < 8U ? h->saved_size : 8U);
#elif YUKIIHOOK_ARCH_X64 || YUKIIHOOK_ARCH_X86
          memcpy(orig_w, h->saved, h->copied_size < 8U ? h->copied_size : 8U);
#endif
          recorder::record_event(
              h->instrument_record != nullptr ? YUKIIHOOK_C_REC_INSTRUMENT
                                              : YUKIIHOOK_C_REC_INSTALL,
              YUKIIHOOK_C_SUCCESS, YUKIIHOOK_C_STAGE_NONE, item_selected_path, h->patched_size,
              reinterpret_cast<uintptr_t>(h->target), reinterpret_cast<uintptr_t>(h->trampoline),
              item_caller_pc != 0U ? item_caller_pc : caller_pc, orig_w, nullptr, nullptr);
        }
      }
#if YUKIIHOOK_ARCH_X64 || YUKIIHOOK_ARCH_X86
      if (!batch_aborted) {
        if constexpr (YUKIIHOOK_ARCH_X64)
          note_x64_inline_transaction(h, item_patch_result, item_committed_ok, false,
                                      item.migration);
        else
          note_x86_inline_transaction(h, item_patch_result, item_committed_ok, false,
                                      item.migration);
      }
#endif
      if (h->phase == HookPhase::Indeterminate) {
        if (commit_chain_handle != nullptr) {
          commit_chain_handle->tx_indeterminate.store(true, std::memory_order_release);
        }
        if (commit_listener != nullptr) {
          commit_listener->tx_indeterminate.store(true, std::memory_order_release);
        }
      }
      inline_chain_node_release(commit_chain_handle);
      listener_node_release(commit_listener);
      last_hook_ok = item_committed_ok;
      bool should_abandon = false;
      {
        arena::LockGuard<arena::InternalMutex> tx_lock(g_tx_mutex);
        item.hook = nullptr;
        h->tx_committing.store(false, std::memory_order_release);
        should_abandon = h->abandoned_in_tx;
        h->abandoned_in_tx = false;
      }
      if (item_lifecycle_cb != nullptr) {
        item_lifecycle_cb(item_lifecycle_ctx, item_committed_ok);
      }
      if (should_abandon) {
        if (h->embedded_in_chain) {
          chain_manager_complete_abandoned_tx_chain(h);
        } else {
          abandon_direct(h);
        }
      }
    }
  }
  commit_link.unlink();
  if (need_lifo_rollback) {
    // Roll back remaining rejected / past-fail items in LIFO order to preserve pre_publish slots.
    head = reverse_tx_chunk_list(head);
    rollback_tx_chunk_list_reversed_pass(head, false);
    rollback_tx_chunk_list_reversed_pass(head, true);
    head = reverse_tx_chunk_list(head);
  }
#endif

  while (head != nullptr) {
    for (size_t i = 0U; i != head->count; ++i) {
      TxQueuedInstall& item = head->items[i];
      if (item.rollback_chain_handle != nullptr &&
          !is_slot_chain_node_token(item.rollback_chain_handle)) {
        inline_chain_node_release(as_inline_chain_node(item.rollback_chain_handle));
        item.rollback_chain_handle = nullptr;
      }
      if (item.rollback_listener != nullptr) {
        listener_node_release(item.rollback_listener);
        item.rollback_listener = nullptr;
      }
      if (item.lifecycle_cb != nullptr) {
        item.lifecycle_cb(item.lifecycle_ctx, true);
        item.lifecycle_cb = nullptr;
        item.lifecycle_ctx = nullptr;
      }
    }
    TxBatchList::Chunk* next = head->next;
    arena::free_obj(head);
    head = next;
  }

  recorder::record_event(YUKIIHOOK_C_REC_TRANSACTION, final_rc, 0U, 0U,
                         static_cast<uint32_t>(total), 0U, 0U, caller_pc, nullptr, nullptr,
                         nullptr);
  return final_rc;
}

int32_t abort_transaction(uintptr_t caller_pc) noexcept {
  if (caller_pc == 0U) {
    caller_pc = strip_pac_insn_ptr(reinterpret_cast<uintptr_t>(__builtin_return_address(0)));
  }
  drain_abandoned_tx_rollbacks();
  EngineThreadSlot* tslot = find_current_thread_slot();
  if (tslot == nullptr) return YUKIIHOOK_C_INVALID_ARGUMENT;

  TxBatchList::Chunk* extracted_head = nullptr;
  size_t aborted_count = 0U;
  uint32_t abort_depth = 0U;
  const pid_t self_tid = raw_sys::sys_gettid();
  {
    arena::LockGuard<arena::InternalMutex> tx_lock(g_tx_mutex);
    if (tslot->tx.depth == 0U) return YUKIIHOOK_C_INVALID_ARGUMENT;
    abort_depth = tslot->tx.depth--;
    if (tslot->tx.depth == 0U) {
      extracted_head = tslot->tx.head;
      aborted_count = tslot->tx.total;
      tslot->tx = {};
      for (TxBatchList::Chunk* c = extracted_head; c != nullptr; c = c->next) {
        for (size_t i = 0U; i != c->count; ++i) {
          if (c->items[i].hook != nullptr) {
            c->items[i].hook->tx_owner_tid.store(self_tid, std::memory_order_release);
            c->items[i].hook->tx_committing.store(true, std::memory_order_release);
            c->items[i].hook->queued_in_tx.store(false, std::memory_order_release);
          }
        }
      }
    }
  }

  if (extracted_head != nullptr) {
    rollback_tx_chunk_list(extracted_head);
    (void)finalize_all_tx_pool_pages(self_tid);
  } else if (abort_depth == 1U) {
    (void)finalize_all_tx_pool_pages(self_tid);
  } else if (abort_depth > 1U) {
    for (unsigned pass = 0U; pass != 2U; ++pass) {
      const bool lifecycle_pass = (pass == 1U);
      for (;;) {
        TxQueuedInstall popped{};
        bool have_popped = false;
        {
          arena::LockGuard<arena::InternalMutex> tx_lock(g_tx_mutex);
          TxBatchList::Chunk* best_c = nullptr;
          size_t best_i = 0U;
          for (TxBatchList::Chunk* c = tslot->tx.head; c != nullptr; c = c->next) {
            for (size_t i = 0U; i != c->count; ++i) {
              const TxQueuedInstall& it = c->items[i];
              if (it.tx_depth < abort_depth) continue;
              const bool has_non_lc = it.hook != nullptr || it.rollback_chain_target != nullptr ||
                                      it.rollback_listener != nullptr || it.pre_slot_count != 0U;
              if (!lifecycle_pass) {
                if (!has_non_lc) continue;
              } else {
                if (it.lifecycle_cb == nullptr) continue;
              }
              best_c = c;
              best_i = i;
            }
          }
          if (best_c != nullptr) {
            TxQueuedInstall& slot_it = best_c->items[best_i];
            if (!lifecycle_pass) {
              popped = slot_it;
              popped.lifecycle_cb = nullptr;
              popped.lifecycle_ctx = nullptr;
              if (popped.hook != nullptr) {
                popped.hook->tx_owner_tid.store(self_tid, std::memory_order_release);
                popped.hook->tx_committing.store(true, std::memory_order_release);
                popped.hook->queued_in_tx.store(false, std::memory_order_release);
              }
              slot_it.hook = nullptr;
              slot_it.rollback_chain_target = nullptr;
              slot_it.rollback_chain_handler = nullptr;
              slot_it.rollback_chain_node_id = 0U;
              slot_it.rollback_chain_handle = nullptr;
              slot_it.rollback_listener = nullptr;
              clear_tx_pre_slots(slot_it);
            } else {
              popped.lifecycle_cb = slot_it.lifecycle_cb;
              popped.lifecycle_ctx = slot_it.lifecycle_ctx;
              slot_it.lifecycle_cb = nullptr;
              slot_it.lifecycle_ctx = nullptr;
            }
            const bool slot_now_empty =
                slot_it.hook == nullptr && slot_it.rollback_chain_target == nullptr &&
                slot_it.rollback_listener == nullptr && slot_it.lifecycle_cb == nullptr &&
                slot_it.pre_slot_count == 0U;
            if (slot_now_empty) {
              slot_it = {};
              while (best_c->count > 0U) {
                const TxQueuedInstall& tail_it = best_c->items[best_c->count - 1U];
                if (tail_it.hook != nullptr || tail_it.rollback_chain_target != nullptr ||
                    tail_it.rollback_listener != nullptr || tail_it.lifecycle_cb != nullptr ||
                    tail_it.pre_slot_count != 0U) {
                  break;
                }
                --best_c->count;
              }
              if (tslot->tx.total > 0U) --tslot->tx.total;
            }
            have_popped = true;
            if (!lifecycle_pass) ++aborted_count;
          }
        }
        if (!have_popped) break;
        if (!lifecycle_pass) {
          rollback_tx_item(popped, false);
        } else if (popped.lifecycle_cb != nullptr) {
          popped.lifecycle_cb(popped.lifecycle_ctx, false);
        }
      }
    }
  }

  recorder::record_event(YUKIIHOOK_C_REC_TRANSACTION, YUKIIHOOK_C_SUCCESS, 0U, 0U,
                         static_cast<uint32_t>(aborted_count), 0U, 0U, caller_pc, nullptr, nullptr,
                         nullptr);
  return YUKIIHOOK_C_SUCCESS;
}

bool has_active_calls_in_image(uint64_t instance_token, uintptr_t mapping_start,
                               size_t mapping_size) noexcept {
#if YUKIIHOOK_ARCH_SUPPORTED
  prune_current_thread_unwound_frames();
  reclaim_dead_and_empty_thread_segments();
#endif
  const uintptr_t end =
      mapping_size <= UINTPTR_MAX - mapping_start ? mapping_start + mapping_size : UINTPTR_MAX;
  if (target_registry().has_active_calls_in_range(instance_token, mapping_start, end)) return true;
  if (chain_manager_has_active_calls_in_range(instance_token, mapping_start, end)) return true;
#if YUKIIHOOK_ARCH_SUPPORTED
  if (proxy_reclaim_has_active_calls_in_range(instance_token, mapping_start, end)) return true;
  if (listener_manager_has_active_calls_in_range(instance_token, mapping_start, end)) return true;
#endif
  return false;
}

bool drain_and_check_intel_retired_in_image(uint64_t instance_token, uintptr_t mapping_start,
                                            size_t mapping_size) noexcept {
#if defined(__linux__) && (defined(__x86_64__) || defined(__i386__))
  const uintptr_t end =
      mapping_size <= UINTPTR_MAX - mapping_start ? mapping_start + mapping_size : UINTPTR_MAX;
  for (;;) {
    if constexpr (YUKIIHOOK_ARCH_X64) {
      if (!engine_internal::x64_inline_retired_source_in_use(mapping_start, end, instance_token))
        return false;
      if (engine_internal::drain_x64_inline_retired_in_range(mapping_start, end, instance_token) ==
          0U)
        break;
    } else {
      if (!engine_internal::x86_inline_retired_source_in_use(mapping_start, end, instance_token))
        return false;
      if (engine_internal::drain_x86_inline_retired_in_range(mapping_start, end, instance_token) ==
          0U)
        break;
    }
  }
  if constexpr (YUKIIHOOK_ARCH_X64)
    return engine_internal::x64_inline_retired_source_in_use(mapping_start, end, instance_token);
  else
    return engine_internal::x86_inline_retired_source_in_use(mapping_start, end, instance_token);
#else
  (void)instance_token;
  (void)mapping_start;
  (void)mapping_size;
  return false;
#endif
}

bool can_unhook_direct_now(const yukiihook_c_hook* h) noexcept {
  if (h == nullptr || h->phase == HookPhase::Released) return true;
#if defined(__linux__) && (defined(__x86_64__) || defined(__i386__))
  if (h->intel_state != nullptr) {
    {
      arena::LockGuard<arena::InternalMutex> tx_lock(g_tx_mutex);
      if (h->tx_committing.load(std::memory_order_acquire)) return false;
      if (h->queued_in_tx.load(std::memory_order_acquire)) return true;
    }
#if YUKIIHOOK_ARCH_X64
    return can_unhook_x64_inline_now(h);
#else
    return can_unhook_x86_inline_now(h);
#endif
  }
#endif
#if defined(__aarch64__) || defined(__arm__)
  {
    arena::LockGuard<arena::InternalMutex> tx_lock(g_tx_mutex);
    if (h->tx_committing.load(std::memory_order_acquire)) return false;
    if (h->queued_in_tx.load(std::memory_order_acquire)) return true;
  }
  if (h->phase == HookPhase::RestoredPendingReclaim) return true;
  if (h->phase != HookPhase::Installed) return false;
  const bool kernel_icache_sync =
      (h->backend.capabilities & YUKIIHOOK_C_BACKEND_CAP_KERNEL_ICACHE_SYNC) != 0U &&
      h->sync_plan.backend == sync_detail::Backend::Native;
  if (!kernel_icache_sync && !instruction_sync_still_supported(h->sync_plan)) return false;
  const uintptr_t target = reinterpret_cast<uintptr_t>(h->target);
#if defined(__aarch64__)
  const size_t patch_size = h->patched_size;
  const size_t guard_span =
      h->whole_func_guard_size != 0U ? static_cast<size_t>(h->whole_func_guard_size) : patch_size;
  size_t write_off = 0U;
  size_t write_len = patch_size;
  if (patch_size == 8U && h->patch[0] == h->saved[0]) {
    write_off = 4U;
    write_len = 4U;
  }
  const uintptr_t write_addr = target + write_off;
  const bool single_word_atomic = write_len == 4U && (write_addr & 3U) == 0U;
#elif defined(__arm__)
  constexpr size_t write_off = 0U;
  const size_t write_len = h->patched_size;
  const uintptr_t write_addr = target;
  const bool single_word_atomic = (!h->thumb && write_len == 4U && (target & 3U) == 0U) ||
                                  (h->thumb && write_len == 2U && (target & 1U) == 0U);
  const size_t default_guard = h->saved_size > h->patched_size ? h->saved_size : h->patched_size;
  const size_t guard_span = h->whole_func_guard_size != 0U
                                ? static_cast<size_t>(h->whole_func_guard_size)
                                : default_guard;
  const auto* exp_bytes = h->patch;
#endif
  if (write_len == 0U || write_len > 32U) return false;
  uint8_t live[32]{};
#if defined(__aarch64__)
  if (patch_size == 0U || patch_size > 32U || !read_executable_bytes(target, live, patch_size) ||
      memcmp(live, h->patch, patch_size) != 0) {
    return false;
  }
#else
  if (!read_executable_bytes(write_addr, live, write_len) ||
      memcmp(live, exp_bytes, write_len) != 0) {
    return false;
  }
#endif
  const size_t page_mask = ~(raw_sys::page_size() - 1U);
  const bool cross_page = ((write_addr ^ (write_addr + write_len - 1U)) & page_mask) != 0U;
#if defined(__aarch64__)
  const auto* exp_cmodx = reinterpret_cast<const uint8_t*>(h->patch) + write_off;
  const auto* rep_cmodx = reinterpret_cast<const uint8_t*>(h->saved) + write_off;
  const bool cmodx_safe = is_cmodx_safe_patch(exp_cmodx, rep_cmodx, write_len, false);
#else
  const bool cmodx_safe = is_cmodx_safe_patch(h->patch, h->saved, write_len, h->thumb);
#endif
  const bool need_quiesce =
      h->sync_plan.backend == sync_detail::Backend::Tango ||
      ((h->backend.capabilities & YUKIIHOOK_C_BACKEND_CAP_NO_USERSPACE_QUIESCE) == 0U &&
       (!single_word_atomic || !cmodx_safe || cross_page || guard_span > write_off + write_len));
  if (need_quiesce && !single_threaded_process() && !is_thread_batch_quiesced()) {
    prewarm_patch_backend_tls();
    acquire_userspace_patch_lock();
    ScopedPeerQuiescerOverride quiescer_scope(h->backend);
    QuiesceGuard guard;
    const bool ok = guard.acquire(target, target + guard_span);
    guard.release();
    release_userspace_patch_lock();
    if (!ok) return false;
  }
  return true;
#else
  return false;
#endif
}

bool can_unhook_chain_node_now(const yukiihook_c_chain_node* node) noexcept {
  if (node == nullptr) return true;
  if (is_slot_chain_node_token(node)) return true;
  const InlineChainNodeHandle* h = as_inline_chain_node(node);
  if (h->rolled_back.load(std::memory_order_acquire)) return true;
  if (h->target == nullptr || h->node_id == 0U) return false;
  return chain_manager_can_unhook_now(h->target, nullptr, h->node_id);
}

bool can_unhook_chain_now(const void* target, const void* replacement) noexcept {
  return chain_manager_can_unhook_now(target, replacement, 0U);
}

bool can_detach_listener_now(const yukiihook_c_listener* handle) noexcept {
#if YUKIIHOOK_ARCH_SUPPORTED
  return listener_manager_can_detach_now(handle);
#else
  (void)handle;
  return true;
#endif
}

void purge_unmapped_orphans_in_range(uintptr_t mapping_start, size_t mapping_size,
                                     uint64_t instance_token) noexcept {
  const uintptr_t end =
      mapping_size <= UINTPTR_MAX - mapping_start ? mapping_start + mapping_size : UINTPTR_MAX;
#if YUKIIHOOK_ARCH_SUPPORTED
  listener_manager_purge_unmapped_orphans_in_range(instance_token, mapping_start, end);
#endif
  chain_manager_purge_unmapped_orphans_in_range(instance_token, mapping_start, end);
#if defined(__linux__) && (defined(__x86_64__) || defined(__i386__))
  if constexpr (YUKIIHOOK_ARCH_X64)
    purge_unmapped_x64_inline_in_range(instance_token, mapping_start, end);
  else
    purge_unmapped_x86_inline_in_range(instance_token, mapping_start, end);
#endif
  ActiveTargetNode* list =
      target_registry().detach_orphans_in_range(instance_token, mapping_start, end);
  if (list == nullptr) return;
#if defined(__aarch64__) || defined(__arm__)
  const bool single_thread = single_threaded_and_outside_dispatch();
  const uint32_t mode = alloc_detail::current_reclaim_mode();
#endif
  while (list != nullptr) {
    ActiveTargetNode* cur = list;
    list = list->next;
#if defined(__aarch64__) || defined(__arm__)
    if (cur->is_trap && cur->start != 0U) {
#if defined(__aarch64__)
      const uintptr_t trap_pc = cur->patched_size == 8U ? (cur->start + 4U) : cur->start;
#else
      const uintptr_t trap_pc = cur->start;
#endif
      trap_dispatch::unregister_trap(trap_pc, cur->trap_gen);
    }
    if (cur->instrument_record != nullptr) {
      static_cast<InstrumentRecord*>(cur->instrument_record)
          ->active.store(false, std::memory_order_seq_cst);
    }
    uintptr_t orphan_defl_key = 0U;
    uint64_t orphan_defl_gen = 0U;
#if defined(__arm__)
    orphan_defl_key =
        (cur->is_deflector && cur->start != 0U) ? arm32_deflector::make_return_key(cur->start) : 0U;
    orphan_defl_gen = cur->deflector_gen;
#endif
    retire_target_owner_resources(cur, cur->start, nullptr, orphan_defl_key, orphan_defl_gen, mode,
                                  single_thread, false);
#elif defined(__linux__) && (defined(__x86_64__) || defined(__i386__))
    if (cur->instrument_record != nullptr) {
      static_cast<InstrumentRecord*>(cur->instrument_record)
          ->active.store(false, std::memory_order_seq_cst);
    }
#endif
    arena::free_obj(cur);
  }
}

int32_t notify_image_event_minimal(uint32_t event, const yukiihook_c_image_view* view) noexcept {
  if (view == nullptr) return YUKIIHOOK_C_NULL_POINTER;
  if (view->struct_size != sizeof(yukiihook_c_image_view)) return YUKIIHOOK_C_INVALID_ARGUMENT;
  if (event != YUKIIHOOK_C_IMAGE_EVENT_PRE_INIT && event != YUKIIHOOK_C_IMAGE_EVENT_PRE_UNMAP &&
      event != YUKIIHOOK_C_IMAGE_EVENT_UNMAPPED) {
    return YUKIIHOOK_C_INVALID_ARGUMENT;
  }
  if (event == YUKIIHOOK_C_IMAGE_EVENT_PRE_INIT) {
    return YUKIIHOOK_C_SUCCESS;
  }
  if (event == YUKIIHOOK_C_IMAGE_EVENT_PRE_UNMAP) {
    if (has_active_calls_in_image(view->instance_token, view->mapping_start, view->mapping_size)) {
      return YUKIIHOOK_C_CONCURRENT_UNSAFE;
    }
    if (drain_and_check_intel_retired_in_image(view->instance_token, view->mapping_start,
                                               view->mapping_size)) {
      return YUKIIHOOK_C_CONCURRENT_UNSAFE;
    }
    invalidate_elf_gaps_in_range(view->mapping_start, view->mapping_size, view->instance_token);
#if defined(__arm__)
    arm32_deflector::invalidate_range(view->mapping_start, view->mapping_size,
                                      view->instance_token);
#endif
    return YUKIIHOOK_C_SUCCESS;
  }
  invalidate_elf_gaps_in_range(view->mapping_start, view->mapping_size, view->instance_token);
#if defined(__arm__)
  arm32_deflector::invalidate_range(view->mapping_start, view->mapping_size, view->instance_token);
#endif
  purge_unmapped_orphans_in_range(view->mapping_start, view->mapping_size, view->instance_token);
  return YUKIIHOOK_C_SUCCESS;
}

void set_trap_fallback(bool enabled) noexcept { trap_dispatch::set_global_fallback(enabled); }

bool get_trap_fallback() noexcept { return trap_dispatch::get_global_fallback(); }

namespace {

std::atomic<yukiihook_c_hook*> g_deferred_abandon_hooks{nullptr};
std::atomic<InlineChainNodeHandle*> g_deferred_abandon_chain_nodes{nullptr};
std::atomic<yukiihook_c_listener*> g_deferred_abandon_listeners{nullptr};
constexpr size_t kDeferredSlotTokenCap = 1024U;
std::atomic<uint64_t> g_deferred_abandon_slot_tokens[kDeferredSlotTokenCap]{};
std::atomic<uint32_t> g_deferred_abandon_slot_pending{0U};

template <typename Node>
void push_deferred_abandon_node(std::atomic<Node*>& list_head, Node* node) noexcept {
  if (node == nullptr || node->deferred_abandon_queued.exchange(true, std::memory_order_acq_rel)) {
    return;
  }
  Node* head = list_head.load(std::memory_order_relaxed);
  do {
    node->deferred_abandon_next = head;
  } while (!list_head.compare_exchange_weak(head, node, std::memory_order_release,
                                            std::memory_order_relaxed));
}

template <typename Node, typename Fn>
void drain_deferred_abandon_list(std::atomic<Node*>& list_head, Fn&& fn) noexcept {
  Node* cur = list_head.exchange(nullptr, std::memory_order_acq_rel);
  while (cur != nullptr) {
    Node* next = cur->deferred_abandon_next;
    cur->deferred_abandon_next = nullptr;
    fn(cur);
    cur = next;
  }
}

}  // namespace

void engine_internal::reset_deferred_abandon_slot_count_after_fork() noexcept {
  uint32_t count = 0U;
  for (size_t i = 0U; i != kDeferredSlotTokenCap; ++i) {
    if (g_deferred_abandon_slot_tokens[i].load(std::memory_order_relaxed) != 0ULL) ++count;
  }
  g_deferred_abandon_slot_pending.store(count, std::memory_order_release);
}

void enqueue_deferred_abandon_hook(yukiihook_c_hook* hook) noexcept {
  push_deferred_abandon_node(g_deferred_abandon_hooks, hook);
}

void enqueue_deferred_abandon_chain_node(yukiihook_c_chain_node* node) noexcept {
  if (node == nullptr) return;
  if (is_slot_chain_node_token(node)) {
    const uint64_t tok = decode_slot_chain_node_token(node);
    if (tok == 0U) return;
    // Increment pending before publishing slot so a concurrent consumer can never underflow.
    // Never call arena::alloc_obj here because ForkOpGuard routes FORK_IN_PROGRESS abandons here
    // while fork_prepare holds the arena mutex.
    g_deferred_abandon_slot_pending.fetch_add(1U, std::memory_order_acq_rel);
    for (size_t i = 0U; i != kDeferredSlotTokenCap; ++i) {
      uint64_t zero = 0ULL;
      if (g_deferred_abandon_slot_tokens[i].compare_exchange_strong(
              zero, tok, std::memory_order_acq_rel, std::memory_order_relaxed)) {
        return;
      }
    }
    g_deferred_abandon_slot_pending.fetch_sub(1U, std::memory_order_acq_rel);
    return;
  }
  push_deferred_abandon_node(g_deferred_abandon_chain_nodes, as_inline_chain_node(node));
}

void enqueue_deferred_abandon_listener(yukiihook_c_listener* handle) noexcept {
  push_deferred_abandon_node(g_deferred_abandon_listeners, handle);
}

bool engine_has_deferred_abandons() noexcept {
  return g_deferred_abandon_hooks.load(std::memory_order_acquire) != nullptr ||
         g_deferred_abandon_chain_nodes.load(std::memory_order_acquire) != nullptr ||
         g_deferred_abandon_listeners.load(std::memory_order_acquire) != nullptr ||
         g_deferred_abandon_slot_pending.load(std::memory_order_acquire) != 0U ||
         has_deferred_abandon_symbol_hooks();
}

void engine_drain_deferred_abandons() noexcept {
  drain_deferred_abandon_symbol_hooks();
  drain_deferred_abandon_list(g_deferred_abandon_hooks, [](yukiihook_c_hook* h) noexcept {
#if defined(__linux__) && (defined(__x86_64__) || defined(__i386__))
    // The node is no longer in the detached batch. Handoff may now consume its
    // ownership; a failed handoff can enqueue it for a later bounded drain.
    h->deferred_abandon_queued.store(false, std::memory_order_release);
#endif
    abandon_direct(h);
  });
  drain_deferred_abandon_list(
      g_deferred_abandon_chain_nodes,
      [](InlineChainNodeHandle* n) noexcept { abandon_chain_node(to_opaque_chain_node(n)); });
  drain_deferred_abandon_list(g_deferred_abandon_listeners,
                              [](yukiihook_c_listener* l) noexcept { abandon_listener(l); });

  if (g_deferred_abandon_slot_pending.load(std::memory_order_acquire) != 0U) {
    for (size_t i = 0U; i != kDeferredSlotTokenCap; ++i) {
      const uint64_t tok =
          g_deferred_abandon_slot_tokens[i].exchange(0ULL, std::memory_order_acq_rel);
      if (tok != 0ULL) {
        g_deferred_abandon_slot_pending.fetch_sub(1U, std::memory_order_acq_rel);
        abandon_chain_node(encode_slot_chain_node_token(static_cast<uintptr_t>(tok)));
      }
    }
  }
}

void drain_retired_state(bool force) noexcept {
#if defined(__aarch64__) || defined(__arm__)
  prune_current_thread_unwound_frames();
  if (EngineThreadSlot* tslot = find_current_thread_slot()) {
#if defined(__aarch64__)
    flush_deferred_a64_unwind_slot(tslot);
#else
    (void)tslot;
#endif
  }
#endif
  engine_drain_deferred_abandons();
  reclaim_dead_and_empty_thread_segments();
  drain_abandoned_tx_rollbacks();
#if YUKIIHOOK_ENABLE_SYMBOL_HOOK
  drain_symbol_orig_relays(force);
#endif
#if YUKIIHOOK_ARCH_SUPPORTED
  listener_manager_drain_retired(force);
#endif
  slot_manager_drain_retired(force);
  chain_manager_drain_retired(force);
#if defined(__linux__) && (defined(__x86_64__) || defined(__i386__))
  if constexpr (YUKIIHOOK_ARCH_X64)
    drain_x64_inline_retired(force);
  else
    drain_x86_inline_retired(force);
#endif
#if YUKIIHOOK_ARCH_SUPPORTED
  proxy_reclaim_drain(force);
  if (force && !single_threaded_process() &&
      (!listener_manager_idle() || !slot_manager_idle() || !chain_manager_idle() ||
       !proxy_reclaim_idle()
#if YUKIIHOOK_ENABLE_SYMBOL_HOOK
       || !symbol_hook_is_idle()
#endif
           )) {
    prune_peer_unwound_frames_via_quiesce();
#if YUKIIHOOK_ENABLE_SYMBOL_HOOK
    drain_symbol_orig_relays(true);
#endif
    listener_manager_drain_retired(true);
    slot_manager_drain_retired(true);
    chain_manager_drain_retired(true);
#if defined(__linux__) && (defined(__x86_64__) || defined(__i386__))
    if constexpr (YUKIIHOOK_ARCH_X64)
      drain_x64_inline_retired(true);
    else
      drain_x86_inline_retired(true);
#endif
    proxy_reclaim_drain(true);
  }
#endif
#if defined(__arm__)
  arm32_deflector::drain_retired(force, single_threaded_and_outside_dispatch());
#endif
  drain_all_retired(force);
#if YUKIIHOOK_ENABLE_SYMBOL_RESOLVER
  if (force) sym_cache::flush_all_cached_elfs();
#endif
  trap_dispatch::drain_trap_tombstones(force || single_threaded_and_outside_dispatch());
}

bool engine_is_idle() noexcept {
#if defined(__aarch64__) || defined(__arm__)
  prune_current_thread_unwound_frames();
#endif
  engine_drain_deferred_abandons();
  reclaim_dead_and_empty_thread_segments();
  drain_abandoned_tx_rollbacks();
#if YUKIIHOOK_ENABLE_SYMBOL_HOOK
  drain_symbol_orig_relays(false);
#endif
#if defined(__linux__) && (defined(__x86_64__) || defined(__i386__))
  if constexpr (YUKIIHOOK_ARCH_X64)
    drain_x64_inline_retired(false);
  else
    drain_x86_inline_retired(false);
#endif
  const bool can_free_tables = single_threaded_and_outside_dispatch();
#if defined(__arm__)
  arm32_deflector::drain_retired(false, can_free_tables);
#endif
  trap_dispatch::drain_trap_tombstones(can_free_tables);
  const bool arch_idle =
#if defined(__aarch64__)
      listener_manager_idle() && proxy_reclaim_idle();
#elif defined(__arm__)
      listener_manager_idle() && proxy_reclaim_idle() && arm32_deflector::idle();
#elif defined(__linux__) && defined(__x86_64__)
      listener_manager_idle() && proxy_reclaim_idle() && x64_inline_retired_idle() &&
      !engine_has_deferred_abandons();
#elif defined(__linux__) && defined(__i386__)
      listener_manager_idle() && proxy_reclaim_idle() && x86_inline_retired_idle() &&
      !engine_has_deferred_abandons();
#else
      true;
#endif
  return symbol_hook_is_idle() && slot_manager_idle() && chain_manager_idle() &&
         target_registry().idle() && trap_dispatch::trap_idle() && arch_idle && pools_idle() &&
         quiesce_idle() && arena::arena_idle();
}

int32_t engine_trim_idle_storage() noexcept {
  {
    ForkOpGuard fork_guard;
    if (!fork_guard.ok()) return fork_guard.error();

#if defined(__aarch64__) || defined(__arm__)
    prune_current_thread_unwound_frames();
#endif
    engine_run_deferred_post_fork_cleanup();
    engine_drain_deferred_abandons();
    reclaim_dead_and_empty_thread_segments();
    drain_abandoned_tx_rollbacks();
#if defined(__linux__) && (defined(__x86_64__) || defined(__i386__))
    // Retired x64 owners intentionally retain their registry span. Sweep before
    // the active-registry early exit so eligible owners can actually leave it.
    if constexpr (YUKIIHOOK_ARCH_X64)
      drain_x64_inline_retired(true);
    else
      drain_x86_inline_retired(true);
#endif

    if (fork_current_mode() != YUKIIHOOK_C_FORK_NONE || fork_has_native_atfork_installed()) {
      return YUKIIHOOK_C_INVALID_ARGUMENT;
    }
    if (in_current_transaction()) {
      return YUKIIHOOK_C_INVALID_ARGUMENT;
    }

    const int32_t sym_rc = symbol_hook_prepare_trim_idle();
    if (sym_rc != YUKIIHOOK_C_SUCCESS) {
      return sym_rc;
    }

    const bool has_arch_hooks =
#if defined(__aarch64__)
        listener_manager_has_active_hubs();
#elif defined(__arm__)
        listener_manager_has_active_hubs() || arm32_deflector::has_active_or_bypassed();
#elif defined(__linux__) && defined(__x86_64__)
        listener_manager_has_active_hubs() || !x64_inline_retired_strictly_empty() ||
        engine_has_deferred_abandons();
#elif defined(__linux__) && defined(__i386__)
        listener_manager_has_active_hubs() || !x86_inline_retired_strictly_empty() ||
        engine_has_deferred_abandons();
#else
        false;
#endif
    if (target_registry().has_any_entries() || chain_manager_has_any_chains() ||
        slot_manager_has_active_interceptors() || trap_dispatch::trap_has_active_or_bypassed() ||
        has_arch_hooks) {
      return YUKIIHOOK_C_INVALID_ARGUMENT;
    }

    drain_retired_state(true);
#if defined(__arm__)
    arm32_deflector::drain_retired(true, true);
#endif
    trap_dispatch::drain_trap_tombstones(true, 0ULL);

    if (alloc_detail::current_reclaim_mode() == YUKIIHOOK_C_RECLAIM_NEVER &&
        (!chain_manager_strictly_empty() || !slot_manager_strictly_empty() ||
#if YUKIIHOOK_ARCH_SUPPORTED
         !listener_manager_strictly_empty() || !proxy_reclaim_idle() ||
#endif
#if defined(__linux__) && defined(__x86_64__)
         !x64_inline_retired_strictly_empty() ||
#elif defined(__linux__) && defined(__i386__)
         !x86_inline_retired_strictly_empty() ||
#endif
         !pools_strictly_empty())) {
      return YUKIIHOOK_C_INVALID_ARGUMENT;
    }

    const int32_t rec_rc = recorder::trim_idle_storage();
    if (rec_rc != YUKIIHOOK_C_SUCCESS && rec_rc != YUKIIHOOK_C_FEATURE_DISABLED) {
      return rec_rc;
    }
    if (!quiesce_idle()) {
      return YUKIIHOOK_C_CONCURRENT_UNSAFE;
    }

    int32_t tls_rc = trim_thread_table_if_idle(true);
    if (tls_rc != YUKIIHOOK_C_SUCCESS) return tls_rc;
    tls_rc = image_provider_detail::trim_idle_tls(true);
    if (tls_rc != YUKIIHOOK_C_SUCCESS) return tls_rc;
    tls_rc = patch_backend_trim_idle_storage(true);
    if (tls_rc != YUKIIHOOK_C_SUCCESS) return tls_rc;
    tls_rc = symbol_hook_trim_idle_tls(true);
    if (tls_rc != YUKIIHOOK_C_SUCCESS) return tls_rc;
#if YUKIIHOOK_ARCH_SUPPORTED
    if (!listener_trim_idle_tls(true)) {
      return YUKIIHOOK_C_CONCURRENT_UNSAFE;
    }
#endif

    const bool arch_empty =
#if defined(__aarch64__)
        listener_manager_strictly_empty() && proxy_reclaim_idle();
#elif defined(__arm__)
        listener_manager_strictly_empty() && proxy_reclaim_idle() &&
        arm32_deflector::strictly_empty();
#elif defined(__linux__) && defined(__x86_64__)
        listener_manager_strictly_empty() && proxy_reclaim_idle() &&
        x64_inline_retired_strictly_empty() && !engine_has_deferred_abandons();
#elif defined(__linux__) && defined(__i386__)
        listener_manager_strictly_empty() && proxy_reclaim_idle() &&
        x86_inline_retired_strictly_empty() && !engine_has_deferred_abandons();
#else
        true;
#endif
    if (!symbol_hook_is_idle() || !slot_manager_strictly_empty() ||
        !chain_manager_strictly_empty() || !target_registry().strictly_empty() ||
        !trap_dispatch::trap_strictly_empty() || !arch_empty || !pools_strictly_empty()) {
      return YUKIIHOOK_C_CONCURRENT_UNSAFE;
    }

    const int32_t sig_rc = sig_guard::teardown_if_idle();
    if (sig_rc != YUKIIHOOK_C_SUCCESS) {
      return sig_rc;
    }
  }

  const int32_t fork_rc = fork_trim_idle_tls(true);
  if (fork_rc != YUKIIHOOK_C_SUCCESS) {
    return fork_rc;
  }

  size_t owned_total = 0U;
  if (!quiesce_idle() || !pools_strictly_empty() || !arena::arena_strictly_empty() ||
      enumerate_owned_mappings_internal(nullptr, 0U, &owned_total) != YUKIIHOOK_C_SUCCESS ||
      owned_total != 0U) {
    return YUKIIHOOK_C_CONCURRENT_UNSAFE;
  }
  return YUKIIHOOK_C_SUCCESS;
}

bool gcs_enabled() noexcept { return process_gcs_enabled(); }

int32_t set_reclaim_policy(const yukiihook_c_reclaim_policy* policy) noexcept {
  uint32_t mode = YUKIIHOOK_C_RECLAIM_GRACE_PERIOD;
  uint64_t grace_ns = alloc_detail::ReclaimPolicyState::kDefaultGraceNs;
  if (policy != nullptr) {
    if (policy->struct_size != sizeof(yukiihook_c_reclaim_policy))
      return YUKIIHOOK_C_INVALID_ARGUMENT;
    if (policy->mode != YUKIIHOOK_C_RECLAIM_GRACE_PERIOD &&
        policy->mode != YUKIIHOOK_C_RECLAIM_MANUAL_ONLY &&
        policy->mode != YUKIIHOOK_C_RECLAIM_NEVER)
      return YUKIIHOOK_C_INVALID_ARGUMENT;
    mode = policy->mode;
    grace_ns = policy->grace_period_ns != 0ULL ? policy->grace_period_ns
                                               : alloc_detail::ReclaimPolicyState::kDefaultGraceNs;
  }
  alloc_detail::ReclaimPolicyState& state = alloc_detail::reclaim_policy_state();
  state.grace_ns.store(grace_ns, std::memory_order_release);
  state.mode.store(mode, std::memory_order_release);
  return YUKIIHOOK_C_SUCCESS;
}

int32_t get_reclaim_policy(yukiihook_c_reclaim_policy* out_policy) noexcept {
  if (out_policy == nullptr) return YUKIIHOOK_C_NULL_POINTER;
  if (out_policy->struct_size != sizeof(yukiihook_c_reclaim_policy))
    return YUKIIHOOK_C_INVALID_ARGUMENT;
  alloc_detail::ReclaimPolicyState& state = alloc_detail::reclaim_policy_state();
  out_policy->mode = state.mode.load(std::memory_order_acquire);
  out_policy->grace_period_ns = state.grace_ns.load(std::memory_order_acquire);
  return YUKIIHOOK_C_SUCCESS;
}

}  // namespace yukiihook::detail
#pragma GCC visibility pop
