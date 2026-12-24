// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Rouyashiki <https://rouyashiki.org>

#if defined(__linux__) && !defined(_GNU_SOURCE)
#define _GNU_SOURCE
#endif

#include "symbol/symbol_internal.hpp"

#if YUKIIHOOK_ENABLE_SYMBOL_HOOK

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <cstring>

#include "internal/bounds.hpp"
#include "internal/fork_guard.hpp"
#include "internal/patch_backend.hpp"
#include "internal/pool.hpp"
#include "internal/quiesce.hpp"
#include "internal/raw_sys.hpp"
#include "internal/recorder.hpp"
#include "internal/unwind_provider.hpp"

#pragma GCC visibility push(hidden)

namespace yukiihook::detail::symbol_internal {

namespace {

[[nodiscard]] uint64_t register_pending_installed_cb(yukiihook_c_symbol_hook* h,
                                                     pid_t owner_tid) noexcept {
  if (h == nullptr) return 0ULL;
  arena::LockGuard<arena::InternalMutex> cb_lock(h->cb_mutex);
  const uint64_t epoch = ++h->next_cb_install_epoch;
  if (h->pending_installed_inline_count < yukiihook_c_symbol_hook::kInlinePendingInstalled) {
    h->pending_installed_items[h->pending_installed_inline_count++] = {owner_tid, epoch, false};
  } else {
    auto* ov = arena::alloc_obj<PendingInstalledOverflow>();
    if (ov != nullptr) {
      ov->item = {owner_tid, epoch, false};
      ov->next = h->pending_installed_overflow;
      h->pending_installed_overflow = ov;
    } else {
      ++h->pending_installed_untracked;
    }
  }
  h->pending_installed_cbs.fetch_add(1U, std::memory_order_acq_rel);
  return epoch;
}

void release_callback_dispatch(CallbackDispatch& cb) noexcept {
  if (cb.handle != nullptr) {
    if (cb.event == YUKIIHOOK_C_SYM_EVENT_INSTALLED) {
      arena::LockGuard<arena::InternalMutex> cb_lock(cb.handle->cb_mutex);
      bool removed = false;
      for (size_t i = 0U; i != cb.handle->pending_installed_inline_count; ++i) {
        if (cb.handle->pending_installed_items[i].epoch == cb.install_epoch) {
          const size_t last = --cb.handle->pending_installed_inline_count;
          if (i != last) {
            cb.handle->pending_installed_items[i] = cb.handle->pending_installed_items[last];
          }
          cb.handle->pending_installed_items[last] = {};
          removed = true;
          break;
        }
      }
      if (!removed) {
        PendingInstalledOverflow** pp = &cb.handle->pending_installed_overflow;
        while (*pp != nullptr) {
          if ((*pp)->item.epoch == cb.install_epoch) {
            PendingInstalledOverflow* dead = *pp;
            *pp = dead->next;
            arena::free_obj(dead);
            removed = true;
            break;
          }
          pp = &(*pp)->next;
        }
      }
      if (!removed && cb.handle->pending_installed_untracked != 0U) {
        --cb.handle->pending_installed_untracked;
        removed = true;
      }
      if (removed) {
        const uint32_t prev = cb.handle->pending_installed_cbs.load(std::memory_order_relaxed);
        if (prev != 0U) {
          cb.handle->pending_installed_cbs.store(prev - 1U, std::memory_order_release);
        }
      }
    }
    release_symbol_hook(cb.handle);
    cb.handle = nullptr;
    cb.install_epoch = 0ULL;
  }
}

#if defined(__ANDROID__) && YUKIIHOOK_ARCH_SUPPORTED
struct DeferredCbNode {
  CallbackDispatch cb{};
  DeferredCbNode* next = nullptr;
};

struct DeferredCbQueue {
  DeferredCbNode* head = nullptr;
  DeferredCbNode* tail = nullptr;
};

static_assert(std::is_trivially_destructible_v<DeferredCbQueue>,
              "DeferredCbQueue must remain trivially destructible");

void cleanup_deferred_cb_queue(DeferredCbQueue& q) noexcept {
  DeferredCbNode* node = q.head;
  q.head = nullptr;
  q.tail = nullptr;
  while (node != nullptr) {
    DeferredCbNode* next = node->next;
    release_callback_dispatch(node->cb);
    arena::free_obj(node);
    node = next;
  }
}

using DeferredCbTable = zero_tls::ThreadTable<DeferredCbQueue, 64U, &cleanup_deferred_cb_queue>;

DeferredCbTable& dlclose_deferred_cbs_table() noexcept {
  static DeferredCbTable table;
  return table;
}

DeferredCbTable& dlopen_deferred_cbs_table() noexcept {
  static DeferredCbTable table;
  return table;
}

void enqueue_deferred_cb_in(DeferredCbTable& table, CallbackDispatch& cb) noexcept {
  if (cb.handle == nullptr) return;
  DeferredCbQueue* q = table.get_or_create();
  auto* node = q != nullptr ? arena::alloc_obj<DeferredCbNode>() : nullptr;
  if (node == nullptr) {
    release_callback_dispatch(cb);
    return;
  }
  node->cb = cb;
  node->next = nullptr;
  cb = {};
  if (q->tail != nullptr) {
    q->tail->next = node;
    q->tail = node;
  } else {
    q->head = node;
    q->tail = node;
  }
}

void drain_deferred_cbs_in(DeferredCbTable& table) noexcept {
  DeferredCbQueue* q = table.find_current();
  if (q == nullptr || q->head == nullptr) return;
  DeferredCbNode* list = q->head;
  q->head = nullptr;
  q->tail = nullptr;
  while (list != nullptr) {
    DeferredCbNode* next = list->next;
    CallbackDispatch cb = list->cb;
    arena::free_obj(list);
    invoke_and_release_callback(cb);
    list = next;
  }
}

void sanitize_deferred_cbs_after_fork_child(DeferredCbTable& table, pid_t parent_tid) noexcept {
  DeferredCbQueue saved{};
  if (parent_tid > 0) {
    if (const DeferredCbQueue* src = table.find_by_parent_tid_for_fork_child(parent_tid)) {
      saved = *src;
    }
  }
  table.reset_all_after_fork_child(false);
  if (saved.head != nullptr) {
    if (DeferredCbQueue* dst = table.get_or_create()) {
      *dst = saved;
    }
  }
}

[[nodiscard]] bool trim_all_deferred_cbs_tables(bool single_threaded) noexcept {
  auto is_empty = [](const DeferredCbQueue& q) noexcept { return q.head == nullptr; };
  const bool ok0 = dlclose_deferred_cbs_table().trim_idle_storage_if(single_threaded, is_empty);
  const bool ok1 = dlopen_deferred_cbs_table().trim_idle_storage_if(single_threaded, is_empty);
  return ok0 && ok1;
}

#endif

}  // namespace

void invoke_and_release_callback(CallbackDispatch& cb) noexcept {
  if (cb.callback != nullptr && cb.handle != nullptr) {
    const pid_t self_tid = raw_sys::sys_gettid();
    if (cb.event == YUKIIHOOK_C_SYM_EVENT_UNLOADED) {
      const pid_t pid = raw_sys::sys_getpid();
      for (unsigned spin = 0U;; ++spin) {
        if (cb.handle->cb_disarmed.load(std::memory_order_acquire)) break;
        if (cb.handle->pending_installed_cbs.load(std::memory_order_acquire) == 0U) break;
        const bool probe_liveness = (spin & 63U) == 63U;
        bool self_in_installed = false;
        bool live_peer_waiting = false;
        {
          arena::LockGuard<arena::InternalMutex> cb_lock(cb.handle->cb_mutex);
          for (ActiveObserverCall* c = cb.handle->active_calls; c != nullptr; c = c->next) {
            if (!c->is_installed_cb) continue;
            if (c->tid == self_tid) {
              self_in_installed = true;
              break;
            }
            if (!probe_liveness || c->tid <= 0 || raw_sys::sys_tgkill(pid, c->tid, 0) != -ESRCH) {
              live_peer_waiting = true;
            }
          }
          if (!self_in_installed) {
            auto check_pending = [&](PendingInstalledItem& item) noexcept {
              if (item.suppressed) return;
              if (item.tid == self_tid) {
                item.suppressed = true;
                return;
              }
              if (probe_liveness && item.tid > 0 &&
                  raw_sys::sys_tgkill(pid, item.tid, 0) == -ESRCH) {
                item.suppressed = true;
                return;
              }
              live_peer_waiting = true;
            };
            for (size_t i = 0U; i != cb.handle->pending_installed_inline_count; ++i) {
              check_pending(cb.handle->pending_installed_items[i]);
            }
            for (PendingInstalledOverflow* ov = cb.handle->pending_installed_overflow;
                 ov != nullptr; ov = ov->next) {
              check_pending(ov->item);
            }
            if (cb.handle->pending_installed_untracked != 0U && !probe_liveness) {
              live_peer_waiting = true;
            }
          }
        }
        if (self_in_installed || !live_peer_waiting) break;
        raw_sys::sys_sched_yield();
      }
    }
    ActiveObserverCall call_node{self_tid, nullptr, cb.event == YUKIIHOOK_C_SYM_EVENT_INSTALLED};
    bool should_run = false;
    {
      arena::LockGuard<arena::InternalMutex> cb_lock(cb.handle->cb_mutex);
      bool suppressed = false;
      if (cb.event == YUKIIHOOK_C_SYM_EVENT_INSTALLED) {
        for (size_t i = 0U; i != cb.handle->pending_installed_inline_count; ++i) {
          if (cb.handle->pending_installed_items[i].epoch == cb.install_epoch) {
            suppressed = cb.handle->pending_installed_items[i].suppressed;
            break;
          }
        }
        if (!suppressed) {
          for (const PendingInstalledOverflow* ov = cb.handle->pending_installed_overflow;
               ov != nullptr; ov = ov->next) {
            if (ov->item.epoch == cb.install_epoch) {
              suppressed = ov->item.suppressed;
              break;
            }
          }
        }
      }
      if (!suppressed && !cb.handle->cb_disarmed.load(std::memory_order_relaxed)) {
        call_node.next = cb.handle->active_calls;
        cb.handle->active_calls = &call_node;
        should_run = true;
      }
    }
    if (should_run) {
      cb.callback(cb.handle, cb.event, cb.error, cb.resolved_addr, cb.original, cb.user_data);
      arena::LockGuard<arena::InternalMutex> cb_lock(cb.handle->cb_mutex);
      ActiveObserverCall** pp = &cb.handle->active_calls;
      while (*pp != nullptr) {
        if (*pp == &call_node) {
          *pp = call_node.next;
          break;
        }
        pp = &(*pp)->next;
      }
    }
  }
  release_callback_dispatch(cb);
}

#if defined(__ANDROID__) && YUKIIHOOK_ARCH_SUPPORTED
void enqueue_dlclose_deferred_cb(CallbackDispatch& cb) noexcept {
  enqueue_deferred_cb_in(dlclose_deferred_cbs_table(), cb);
}

void drain_dlclose_deferred_cbs() noexcept { drain_deferred_cbs_in(dlclose_deferred_cbs_table()); }

void enqueue_dlopen_deferred_cb(CallbackDispatch& cb) noexcept {
  enqueue_deferred_cb_in(dlopen_deferred_cbs_table(), cb);
}

void drain_dlopen_deferred_cbs() noexcept { drain_deferred_cbs_in(dlopen_deferred_cbs_table()); }

void sanitize_all_deferred_cbs_after_fork_child(pid_t parent_tid) noexcept {
  sanitize_deferred_cbs_after_fork_child(dlopen_deferred_cbs_table(), parent_tid);
  sanitize_deferred_cbs_after_fork_child(dlclose_deferred_cbs_table(), parent_tid);
}
#endif

SymbolHookManager& symbol_manager() noexcept {
  static SymbolHookManager manager;
  return manager;
}

[[nodiscard]] int32_t SymbolHookManager::install_common(
    SymHookKind kind, const char* lib_name, const char* sym_name, void* replacement,
    void* hook_user_data, const yukiihook_c_invocation_listener* listener, size_t offset_bytes,
    yukiihook_c_instrument_fn instrument_fn, const yukiihook_c_symbol_hook_options* options,
    void** out_original, yukiihook_c_symbol_hook** out_handle, uintptr_t caller_pc) noexcept {
  yukiihook_c_install_diagnostics* early_diag = nullptr;
  bool preserve_out_original = false;
  constexpr size_t kV1BaseSymOpts = offsetof(yukiihook_c_symbol_hook_options, sym_version);
  constexpr size_t kV1BaseOpts = offsetof(yukiihook_c_install_options, diagnostics);
  if (options != nullptr) {
    uint32_t sym_opt_size = 0U;
    memcpy(&sym_opt_size, static_cast<const void*>(options), sizeof(sym_opt_size));
    if (sym_opt_size == kV1BaseSymOpts || sym_opt_size == sizeof(yukiihook_c_symbol_hook_options)) {
      yukiihook_c_symbol_hook_options early_sym{};
      memcpy(&early_sym, static_cast<const void*>(options), sym_opt_size);
      if (early_sym.install_options != nullptr) {
        uint32_t iopt_size = 0U;
        memcpy(&iopt_size, static_cast<const void*>(early_sym.install_options), sizeof(iopt_size));
        if (iopt_size == sizeof(yukiihook_c_install_options) || iopt_size == kV1BaseOpts) {
          yukiihook_c_install_options early_iopts{};
          memcpy(&early_iopts, static_cast<const void*>(early_sym.install_options), iopt_size);
          if (iopt_size == sizeof(yukiihook_c_install_options) &&
              early_iopts.diagnostics != nullptr) {
            uint32_t diag_size = 0U;
            memcpy(&diag_size, static_cast<const void*>(early_iopts.diagnostics),
                   sizeof(diag_size));
            if (diag_size == sizeof(yukiihook_c_install_diagnostics)) {
              early_diag = early_iopts.diagnostics;
            }
          }
          if (out_original != nullptr && (early_iopts.pre_publish_trampoline_slot == out_original ||
                                          early_iopts.pre_publish_entry_slot == out_original)) {
            preserve_out_original = true;
          }
        }
      }
    }
  }
  if (out_original != nullptr && !preserve_out_original) {
    __atomic_store_n(out_original, nullptr, __ATOMIC_RELEASE);
  }
  if (out_handle != nullptr) *out_handle = nullptr;

  auto fail_validate = [&](int32_t err, yukiihook_c_install_diagnostics* diag) noexcept {
    if (diag != nullptr) {
      const uint32_t sz = diag->struct_size;
      *diag = {};
      diag->struct_size = sz;
      diag->error = err;
      diag->stage = YUKIIHOOK_C_STAGE_VALIDATE;
    }
    recorder::record_event(YUKIIHOOK_C_REC_SYM_INSTALL, err, YUKIIHOOK_C_STAGE_VALIDATE, 0U, 0U, 0U,
                           0U, caller_pc, nullptr, lib_name, sym_name);
    return err;
  };

  if (lib_name == nullptr || sym_name == nullptr || out_handle == nullptr) {
    return fail_validate(YUKIIHOOK_C_NULL_POINTER, early_diag);
  }
  if ((kind == SymHookKind::kReplace || kind == SymHookKind::kClosure) && replacement == nullptr) {
    return fail_validate(YUKIIHOOK_C_NULL_POINTER, early_diag);
  }
  yukiihook_c_invocation_listener normalized_listener{};
  bool have_normalized_listener = false;
  if (kind == SymHookKind::kAttach) {
    if (listener == nullptr) {
      return fail_validate(YUKIIHOOK_C_NULL_POINTER, early_diag);
    }
    constexpr size_t kListenerSizeV1Base = offsetof(yukiihook_c_invocation_listener, target_tid);
    constexpr uint32_t kKnownListenerFlags = YUKIIHOOK_C_LISTENER_NO_SIMD |
                                             YUKIIHOOK_C_LISTENER_UNIGNORABLE |
                                             YUKIIHOOK_C_LISTENER_FILTER_TID;
    uint32_t listener_size = 0U;
    memcpy(&listener_size, static_cast<const void*>(listener), sizeof(listener_size));
    const bool valid_sz =
        listener_size == kListenerSizeV1Base || listener_size == sizeof(*listener);
    if (!valid_sz) {
      return fail_validate(YUKIIHOOK_C_INVALID_ARGUMENT, early_diag);
    }
    memcpy(&normalized_listener, static_cast<const void*>(listener), listener_size);
    normalized_listener.struct_size = sizeof(normalized_listener);
    const bool valid_flags = (normalized_listener.flags & ~kKnownListenerFlags) == 0U;
    bool valid_ext = true;
    if ((normalized_listener.flags & YUKIIHOOK_C_LISTENER_FILTER_TID) != 0U) {
      valid_ext = listener_size >= sizeof(*listener) && normalized_listener.target_tid > 0 &&
                  normalized_listener.reserved == 0U;
    } else if (listener_size >= sizeof(*listener)) {
      valid_ext = normalized_listener.target_tid == 0 && normalized_listener.reserved == 0U;
    }
    if (!valid_flags || !valid_ext ||
        (normalized_listener.on_enter == nullptr && normalized_listener.on_leave == nullptr)) {
      return fail_validate(YUKIIHOOK_C_INVALID_ARGUMENT, early_diag);
    }
    have_normalized_listener = true;
  }
  if (kind == SymHookKind::kInstrument && instrument_fn == nullptr) {
    return fail_validate(YUKIIHOOK_C_NULL_POINTER, early_diag);
  }

  const size_t lib_len = strlen(lib_name);
  const size_t sym_len = strlen(sym_name);
  if (lib_len == 0 || lib_len > kMaxNameLen || sym_len == 0 || sym_len > kMaxNameLen) {
    return fail_validate(YUKIIHOOK_C_INVALID_ARGUMENT, early_diag);
  }

  uint32_t sym_flags = YUKIIHOOK_C_SYM_HOOK_AUTO_REHOOK;
  const yukiihook_c_install_options* install_opts = nullptr;
  yukiihook_c_symbol_hook_callback_fn callback = nullptr;
  void* user_data = nullptr;
  const char* sym_version = nullptr;
  uint32_t resolve_flags = YUKIIHOOK_C_RESOLVE_DEFAULT;
  if (options != nullptr) {
    uint32_t sym_opt_size = 0U;
    memcpy(&sym_opt_size, static_cast<const void*>(options), sizeof(sym_opt_size));
    if (sym_opt_size != kV1BaseSymOpts && sym_opt_size != sizeof(yukiihook_c_symbol_hook_options)) {
      return fail_validate(YUKIIHOOK_C_INVALID_ARGUMENT, nullptr);
    }
    yukiihook_c_symbol_hook_options local_sym_opts{};
    memcpy(&local_sym_opts, static_cast<const void*>(options), sym_opt_size);
    constexpr uint32_t kKnownSymFlags =
        YUKIIHOOK_C_SYM_HOOK_CHAIN | YUKIIHOOK_C_SYM_HOOK_AUTO_REHOOK;
    if ((local_sym_opts.flags & ~kKnownSymFlags) != 0U) {
      return fail_validate(YUKIIHOOK_C_INVALID_ARGUMENT, early_diag);
    }
    if ((kind == SymHookKind::kAttach || kind == SymHookKind::kInstrument) &&
        (local_sym_opts.flags & YUKIIHOOK_C_SYM_HOOK_CHAIN) != 0U) {
      return fail_validate(YUKIIHOOK_C_INVALID_ARGUMENT, early_diag);
    }
    sym_flags = local_sym_opts.flags;
    install_opts = local_sym_opts.install_options;
    callback = local_sym_opts.callback;
    user_data = local_sym_opts.user_data;
    if (sym_opt_size >= sizeof(yukiihook_c_symbol_hook_options)) {
      if (local_sym_opts.reserved != 0U ||
          (local_sym_opts.resolve_flags & ~elf_sym::kAllKnownResolveFlags) != 0U) {
        return fail_validate(YUKIIHOOK_C_INVALID_ARGUMENT, early_diag);
      }
      if (local_sym_opts.resolve_flags != 0U) {
        resolve_flags = local_sym_opts.resolve_flags;
        if ((resolve_flags & elf_sym::kAllResolveSourcesMask) == 0U) {
          resolve_flags |= YUKIIHOOK_C_RESOLVE_DEFAULT;
        }
      }
      if (local_sym_opts.sym_version != nullptr && local_sym_opts.sym_version[0] != '\0') {
        if (strlen(local_sym_opts.sym_version) >= 64U) {
          return fail_validate(YUKIIHOOK_C_INVALID_ARGUMENT, early_diag);
        }
        sym_version = local_sym_opts.sym_version;
      }
    }
  }

  yukiihook_c_install_diagnostics* caller_diag = nullptr;
  yukiihook_c_install_options normalized_iopts{};
  bool have_normalized_iopts = false;
  yukiihook_c_patch_backend normalized_backend_override{};
  bool have_normalized_backend_override = false;
  if (install_opts != nullptr) {
    uint32_t iopt_size = 0U;
    memcpy(&iopt_size, static_cast<const void*>(install_opts), sizeof(iopt_size));
    if (iopt_size != kV1BaseOpts && iopt_size != sizeof(yukiihook_c_install_options)) {
      return fail_validate(YUKIIHOOK_C_INVALID_ARGUMENT, nullptr);
    }
    memcpy(&normalized_iopts, static_cast<const void*>(install_opts), iopt_size);
    normalized_iopts.struct_size = sizeof(yukiihook_c_install_options);
    if (iopt_size >= sizeof(yukiihook_c_install_options) &&
        normalized_iopts.diagnostics != nullptr) {
      uint32_t diag_size = 0U;
      memcpy(&diag_size, static_cast<const void*>(normalized_iopts.diagnostics), sizeof(diag_size));
      if (diag_size != sizeof(yukiihook_c_install_diagnostics)) {
        return fail_validate(YUKIIHOOK_C_INVALID_ARGUMENT, nullptr);
      }
      caller_diag = normalized_iopts.diagnostics;
    }
    constexpr uint32_t kKnownInstallFlags =
        YUKIIHOOK_C_INSTALL_PREFER_RELATIVE | YUKIIHOOK_C_INSTALL_FOLLOW_THUNK |
        YUKIIHOOK_C_INSTALL_SAFE_RECLAIM_PROXY | YUKIIHOOK_C_INSTALL_ALLOW_ELF_GAPS |
        YUKIIHOOK_C_INSTALL_NO_REENTRANT | YUKIIHOOK_C_INSTALL_INSTRUMENT_NO_SIMD |
        YUKIIHOOK_C_INSTALL_ALLOW_TRAP | YUKIIHOOK_C_INSTALL_FORCE_TRAP |
        YUKIIHOOK_C_INSTALL_CHAIN_APPEND | YUKIIHOOK_C_INSTALL_ALLOW_DEAD_INIT_CAVES |
        YUKIIHOOK_C_INSTALL_ALLOW_TANGO_MULTITHREAD | YUKIIHOOK_C_INSTALL_PENETRATE_FOREIGN_STUB;
    constexpr size_t kMinPatchSize =
#if defined(__aarch64__)
        4U;
#else
        2U;
#endif
    if ((normalized_iopts.flags & ~kKnownInstallFlags) != 0U ||
        (normalized_iopts.max_patch_size != 0U &&
         normalized_iopts.max_patch_size < kMinPatchSize) ||
        (kind != SymHookKind::kInstrument &&
         (normalized_iopts.flags & YUKIIHOOK_C_INSTALL_INSTRUMENT_NO_SIMD) != 0U) ||
        ((normalized_iopts.flags & YUKIIHOOK_C_INSTALL_CHAIN_APPEND) != 0U &&
         (sym_flags & YUKIIHOOK_C_SYM_HOOK_CHAIN) == 0U)) {
      return fail_validate(YUKIIHOOK_C_INVALID_ARGUMENT, caller_diag);
    }
#if !YUKIIHOOK_ENABLE_TRAP_FALLBACK
    if ((normalized_iopts.flags & YUKIIHOOK_C_INSTALL_FORCE_TRAP) != 0U) {
      return fail_validate(YUKIIHOOK_C_FEATURE_DISABLED, caller_diag);
    }
#endif
    if (normalized_iopts.backend_override != nullptr) {
      const int32_t brc =
          resolve_backend(normalized_iopts.backend_override, &normalized_backend_override);
      if (brc != YUKIIHOOK_C_SUCCESS) {
        return fail_validate(brc, caller_diag);
      }
      have_normalized_backend_override = true;
    }
    normalized_iopts.diagnostics = nullptr;
    have_normalized_iopts = true;
  }

  auto* entry = arena::alloc_obj<yukiihook_c_symbol_hook>();
  if (entry == nullptr) {
    if (caller_diag != nullptr) {
      const uint32_t sz = caller_diag->struct_size;
      *caller_diag = {};
      caller_diag->struct_size = sz;
      caller_diag->error = YUKIIHOOK_C_OUT_OF_MEMORY;
      caller_diag->stage = YUKIIHOOK_C_STAGE_ALLOC_TRAMPOLINE;
    }
    return YUKIIHOOK_C_OUT_OF_MEMORY;
  }
  entry->kind = kind;
  memcpy(entry->lib_name, lib_name, lib_len + 1U);
  memcpy(entry->sym_name, sym_name, sym_len + 1U);
  if (sym_version != nullptr) {
    const size_t vlen = strlen(sym_version);
    memcpy(entry->sym_version, sym_version, vlen + 1U);
    entry->has_sym_version = true;
  }
  entry->resolve_flags = resolve_flags;
  entry->replacement = replacement;
  entry->hook_user_data = hook_user_data;
  entry->offset_bytes = offset_bytes;
  if (have_normalized_listener) {
    entry->saved_listener = normalized_listener;
  }
  entry->instrument_fn = instrument_fn;
  entry->sym_flags = sym_flags;
  entry->callback = callback;
  entry->user_data = user_data;
  if (have_normalized_iopts) {
    entry->saved_install_opts = normalized_iopts;
    if (have_normalized_backend_override) {
      entry->saved_backend_override = normalized_backend_override;
      entry->has_backend_override = true;
      entry->saved_install_opts.backend_override = &entry->saved_backend_override;
    }
    entry->has_install_opts = true;
  }

  const bool have_provider = image_provider_detail::has_provider();
  const bool native_supported = native_linker_monitor_supported_by_platform();
  const bool provider_only_request = (resolve_flags & kElfTableResolveFlags) == 0U &&
                                     (resolve_flags & YUKIIHOOK_C_RESOLVE_PROVIDER) != 0U;
  const bool need_native_monitor = native_supported && !provider_only_request;

#if YUKIIHOOK_ARCH_SUPPORTED
  if (need_native_monitor) {
    ensure_linker_symbols_resolved();
  }
#endif
  PendingResolveItem pre_item{};
  fill_pending_item_from_entry(pre_item, *entry);
  resolve_pending_batch(&pre_item, 1U);

  if (!pre_item.dso_found && !native_supported && !have_provider) {
    release_pending_batch_leases(&pre_item, 1U);
    {
      arena::LockGuard<arena::InternalMutex> st_lock(state_mutex_);
      if (!monitor_initialized_) monitor_mode_ = YUKIIHOOK_C_LINKER_MONITOR_UNSUPPORTED_API;
    }
    arena::free_obj(entry);
    if (caller_diag != nullptr) {
      const uint32_t sz = caller_diag->struct_size;
      *caller_diag = {};
      caller_diag->struct_size = sz;
      caller_diag->error = YUKIIHOOK_C_UNSUPPORTED_PLATFORM;
      caller_diag->stage = YUKIIHOOK_C_STAGE_VALIDATE;
    }
    return YUKIIHOOK_C_UNSUPPORTED_PLATFORM;
  }

  CallbackDispatch cb_dispatch{};
  uint64_t entry_id = 0;
  bool still_pending = false;
  void* installed_orig = nullptr;

  retain_symbol_hook(entry);

  EffDsoResolveReq eff_req{};
  {
    image_provider_detail::AmbientOpScope prov_op_scope;
    arena::LockGuard<arena::InternalMutex> op_lock(op_mutex_);
    MonitorGuard guard;
    if (need_native_monitor) {
      if (monitor_operation_) {
        // A concurrent bootstrap has not yet established event coverage.
        // Do not publish a pending request that could miss the next load.
        const NativeManagerUnlock unlocked(op_mutex_);
        release_pending_batch_leases(&pre_item, 1U);
        release_symbol_hook(entry);
        release_symbol_hook(entry);
        return fail_validate(YUKIIHOOK_C_CONCURRENT_UNSAFE, caller_diag);
      }
      ensure_monitor_locked();
    } else {
      arena::LockGuard<arena::InternalMutex> st_lock(state_mutex_);
      if (!monitor_initialized_) {
        monitor_mode_ = have_provider ? YUKIIHOOK_C_LINKER_MONITOR_PROVIDER_ONLY
                                      : YUKIIHOOK_C_LINKER_MONITOR_UNSUPPORTED_API;
      }
    }

    {
      arena::LockGuard<arena::InternalMutex> st_lock(state_mutex_);
      entry_id = ++next_id_;
      entry->id = entry_id;
      entry->next = entries_;
      entries_ = entry;
    }

    if (pre_item.dso_found) {
      (void)activate_resolved_entry_locked(entry, pre_item, caller_diag, &cb_dispatch, caller_pc,
                                           &eff_req);
    }

    {
      arena::LockGuard<arena::InternalMutex> st_lock(state_mutex_);
      still_pending = !entry->unlinked && (entry->state == YUKIIHOOK_C_SYM_STATE_PENDING);
    }
  }
  release_pending_batch_leases(&pre_item, 1U);

  EffDsoResolveReq post_eff_req{};
  if (still_pending) {
    PendingResolveItem post_item{};
    fill_pending_item_from_entry(post_item, *entry);
    resolve_pending_batch(&post_item, 1U);
    if (post_item.dso_found) {
      {
        image_provider_detail::AmbientOpScope prov_op_scope;
        arena::LockGuard<arena::InternalMutex> op_lock(op_mutex_);
        MonitorGuard guard;
        yukiihook_c_symbol_hook* found = find_by_id_locked(entry_id);
        if (found != nullptr && found->state == YUKIIHOOK_C_SYM_STATE_PENDING) {
          (void)activate_resolved_entry_locked(found, post_item, caller_diag, &cb_dispatch,
                                               caller_pc, &post_eff_req);
        }
      }
      release_pending_batch_leases(&post_item, 1U);
    } else {
      release_pending_batch_leases(&post_item, 1U);
    }
  }

  if (eff_req.entry_id != 0U) resolve_effective_dso_unlocked(&eff_req, 1U);
  if (post_eff_req.entry_id != 0U) resolve_effective_dso_unlocked(&post_eff_req, 1U);
  invoke_and_release_callback(cb_dispatch);

  bool alive = false;
  uintptr_t rec_target = 0U;
  {
    arena::LockGuard<arena::InternalMutex> st_lock(state_mutex_);
    alive = !entry->unlinked;
    installed_orig =
        (alive && entry->state == YUKIIHOOK_C_SYM_STATE_INSTALLED) ? entry->original : nullptr;
    rec_target = reinterpret_cast<uintptr_t>(entry->resolved_addr);
    if (out_original != nullptr) {
      if (alive && installed_orig != nullptr) {
        __atomic_store_n(out_original, installed_orig, __ATOMIC_RELEASE);
      } else if (!preserve_out_original) {
        __atomic_store_n(out_original, nullptr, __ATOMIC_RELEASE);
      }
    }
    *out_handle = alive ? entry : nullptr;
    if (alive) {
      // Drop install_common's local pin while holding state_mutex_ so entry->refs >= 1 is
      // guaranteed at the moment *out_handle is published; cannot reach 0 while still linked.
      release_symbol_hook(entry);
    }
  }

  recorder::record_event(YUKIIHOOK_C_REC_SYM_INSTALL, YUKIIHOOK_C_SUCCESS, 0U, 0U, 0U, rec_target,
                         reinterpret_cast<uintptr_t>(installed_orig), caller_pc, nullptr, lib_name,
                         sym_name);
  if (!alive) {
    release_symbol_hook(entry);
  }
  return YUKIIHOOK_C_SUCCESS;
}

[[nodiscard]] int32_t SymbolHookManager::install(const char* lib_name, const char* sym_name,
                                                 void* replacement,
                                                 const yukiihook_c_symbol_hook_options* options,
                                                 void** out_original,
                                                 yukiihook_c_symbol_hook** out_handle,
                                                 uintptr_t caller_pc) noexcept {
  if (caller_pc == 0U) {
    caller_pc = strip_pac_insn_ptr(reinterpret_cast<uintptr_t>(__builtin_return_address(0)));
  }
  return install_common(SymHookKind::kReplace, lib_name, sym_name, replacement, nullptr, nullptr,
                        0U, nullptr, options, out_original, out_handle, caller_pc);
}

[[nodiscard]] int32_t SymbolHookManager::install_closure(
    const char* lib_name, const char* sym_name, void* replacement, void* hook_user_data,
    const yukiihook_c_symbol_hook_options* options, void** out_original,
    yukiihook_c_symbol_hook** out_handle, uintptr_t caller_pc) noexcept {
  if (caller_pc == 0U) {
    caller_pc = strip_pac_insn_ptr(reinterpret_cast<uintptr_t>(__builtin_return_address(0)));
  }
  return install_common(SymHookKind::kClosure, lib_name, sym_name, replacement, hook_user_data,
                        nullptr, 0U, nullptr, options, out_original, out_handle, caller_pc);
}

[[nodiscard]] int32_t SymbolHookManager::attach(const char* lib_name, const char* sym_name,
                                                const yukiihook_c_invocation_listener* listener,
                                                const yukiihook_c_symbol_hook_options* options,
                                                yukiihook_c_symbol_hook** out_handle,
                                                uintptr_t caller_pc) noexcept {
  if (caller_pc == 0U) {
    caller_pc = strip_pac_insn_ptr(reinterpret_cast<uintptr_t>(__builtin_return_address(0)));
  }
  return install_common(SymHookKind::kAttach, lib_name, sym_name, nullptr, nullptr, listener, 0U,
                        nullptr, options, nullptr, out_handle, caller_pc);
}

[[nodiscard]] int32_t SymbolHookManager::instrument(const char* lib_name, const char* sym_name,
                                                    size_t offset_bytes,
                                                    yukiihook_c_instrument_fn callback,
                                                    void* instrument_user_data,
                                                    const yukiihook_c_symbol_hook_options* options,
                                                    yukiihook_c_symbol_hook** out_handle,
                                                    uintptr_t caller_pc) noexcept {
  if (caller_pc == 0U) {
    caller_pc = strip_pac_insn_ptr(reinterpret_cast<uintptr_t>(__builtin_return_address(0)));
  }
  return install_common(SymHookKind::kInstrument, lib_name, sym_name, nullptr, instrument_user_data,
                        nullptr, offset_bytes, callback, options, nullptr, out_handle, caller_pc);
}

[[nodiscard]] int32_t SymbolHookManager::uninstall(yukiihook_c_symbol_hook* handle,
                                                   uint32_t unhook_mode,
                                                   uintptr_t caller_pc) noexcept {
  if (caller_pc == 0U) {
    caller_pc = strip_pac_insn_ptr(reinterpret_cast<uintptr_t>(__builtin_return_address(0)));
  }
  if (handle == nullptr) return YUKIIHOOK_C_NULL_POINTER;
  const uint32_t base_mode = unhook_mode & ~uint32_t{YUKIIHOOK_C_UNHOOK_WAIT_CALLBACKS};
  if (base_mode != YUKIIHOOK_C_UNHOOK_RESTORE_BYTES &&
      base_mode != YUKIIHOOK_C_UNHOOK_DISCARD_COW_PAGES &&
      base_mode != YUKIIHOOK_C_UNHOOK_BYPASS_ON_FOREIGN_OVERWRITE) {
    return YUKIIHOOK_C_INVALID_ARGUMENT;
  }

  int32_t rc = YUKIIHOOK_C_SUCCESS;
  char rec_lib[64]{};
  char rec_sym[64]{};
  uintptr_t rec_addr = 0U;
  bool need_live_teardown = false;
  SymHookKind live_kind = SymHookKind::kReplace;
  uint32_t live_sym_flags = 0U;
  yukiihook_c_hook* live_direct = nullptr;
  yukiihook_c_chain_node* live_chain_node = nullptr;
  yukiihook_c_listener* live_listener = nullptr;
  yukiihook_c_hook* inactive_abandon_direct = nullptr;
  yukiihook_c_chain_node* inactive_abandon_chain = nullptr;
  yukiihook_c_listener* inactive_abandon_listener = nullptr;
  void* live_resolved_addr = nullptr;
  void* live_replacement = nullptr;
  ActiveMappedCheck live_mapped_check{};
  uint64_t target_id = 0;
  uint64_t temp_lease = 0ULL;
  uint64_t armed_suppress_id = 0U;
  struct SuppressRehookScope {
    SymbolHookManager* mgr;
    uint64_t* id_ptr;
    const yukiihook_c_symbol_hook* handle;
    SuppressRehookScope(SymbolHookManager* m, uint64_t* p,
                        const yukiihook_c_symbol_hook* h) noexcept
        : mgr(m), id_ptr(p), handle(h) {}
    SuppressRehookScope(const SuppressRehookScope&) = delete;
    SuppressRehookScope& operator=(const SuppressRehookScope&) = delete;
    ~SuppressRehookScope() noexcept {
      if (*id_ptr != 0U) mgr->disarm_suppress_rehook(*id_ptr, handle);
    }
  } suppress_scope(this, &armed_suppress_id, handle);

  bool resolved_in_lock = false;
  for (unsigned attempt = 0U; attempt != 8U; ++attempt) {
    ActiveMappedCheck mapped_check{};
    bool was_installed = false;
    target_id = 0U;
    {
      arena::LockGuard<arena::InternalMutex> st_lock(state_mutex_);
      for (yukiihook_c_symbol_hook* cur = entries_; cur != nullptr; cur = cur->next) {
        if (cur == handle) {
          if (cur->uninstalling || cur->installing) return YUKIIHOOK_C_CONCURRENT_UNSAFE;
          target_id = cur->id;
          if (armed_suppress_id == 0U) {
            ++cur->suppress_rehook_count;
            armed_suppress_id = cur->id;
          }
          if (cur->state == YUKIIHOOK_C_SYM_STATE_INSTALLED) {
            was_installed = true;
            mapped_check = ActiveMappedCheck::from_entry(*cur);
          }
          break;
        }
      }
    }
    if (target_id == 0U) return YUKIIHOOK_C_NOT_FOUND;

    temp_lease = 0ULL;
    if (was_installed) {
      if (mapped_check.instance_token != 0U) {
        if (image_provider_detail::try_acquire_lease_if_supported(
                mapped_check.instance_token, mapped_check.namespace_id, &temp_lease)) {
          check_active_mapped_batch(&mapped_check, 1U);
        } else {
          mapped_check.still_mapped = false;
        }
      } else {
        check_active_mapped_batch(&mapped_check, 1U);
      }
    }

    bool retry_snapshot = false;
    {
      image_provider_detail::AmbientOpScope prov_op_scope;
      arena::LockGuard<arena::InternalMutex> op_lock(op_mutex_);
      MonitorGuard guard;

      yukiihook_c_symbol_hook* cur = find_by_id_locked(target_id);
      if (cur == nullptr || cur != handle) {
        if (temp_lease != 0ULL) image_provider_detail::release_lease(temp_lease);
        return YUKIIHOOK_C_NOT_FOUND;
      }
      {
        arena::LockGuard<arena::InternalMutex> st_lock(state_mutex_);
        if (cur->uninstalling || cur->installing) {
          if (temp_lease != 0ULL) image_provider_detail::release_lease(temp_lease);
          return YUKIIHOOK_C_CONCURRENT_UNSAFE;
        }
      }
      memcpy(rec_lib, cur->lib_name, sizeof(rec_lib) - 1U);
      memcpy(rec_sym, cur->sym_name, sizeof(rec_sym) - 1U);
      rec_addr = reinterpret_cast<uintptr_t>(cur->resolved_addr);

      if (cur->state == YUKIIHOOK_C_SYM_STATE_INSTALLED) {
        const bool same_mapping =
            was_installed && cur->resolved_addr == mapped_check.resolved_addr &&
            cur->dso_base == mapped_check.dso_base && cur->dso_end == mapped_check.dso_end &&
            cur->instance_token == mapped_check.instance_token &&
            cur->namespace_id == mapped_check.namespace_id &&
            cur->target_is_anonymous == mapped_check.target_is_anonymous;
        if (!same_mapping) {
          // Re-snapshot and re-acquire any provider lease for the newly installed mapping.
          retry_snapshot = true;
        } else {
          bool still_mapped = false;
          if (cur->instance_token != 0U) {
            still_mapped = mapped_check.still_mapped;
          } else {
            still_mapped =
                mapped_check.still_mapped &&
                verify_live_mapping_identity(
                    reinterpret_cast<uintptr_t>(cur->resolved_addr), cur->have_vma_id,
                    cur->vma_inode, cur->vma_dev_major, cur->vma_dev_minor, cur->vma_file_offset,
                    cur->target_is_anonymous ? nullptr : cur->dso_phdr,
                    cur->target_is_anonymous ? 0U : cur->dso_phnum,
                    cur->target_is_anonymous ? false : cur->have_phdr_hash, cur->phdr_hash);
          }

          if (!still_mapped) {
            rc = teardown_installed_entry_locked(cur, false, base_mode, caller_pc);
            if (rc != YUKIIHOOK_C_CONCURRENT_UNSAFE) {
              unlink_entry_locked(cur);
              armed_suppress_id = 0U;
            }
          } else {
            arena::LockGuard<arena::InternalMutex> st_lock(state_mutex_);
            cur->uninstalling = true;
#if YUKIIHOOK_ARCH_X64 || YUKIIHOOK_ARCH_X86
            if (cur->orig_relay != nullptr && cur->orig_relay->active_proxy == nullptr &&
                cur->orig_relay->active_chain_pin == nullptr && cur->direct_hook != nullptr) {
              cur->orig_relay->active_proxy =
                  static_cast<engine_internal::ProxyRecord*>(cur->direct_hook->proxy_record);
              engine_internal::proxy_acquire(cur->orig_relay->active_proxy);
              cur->orig_relay->active_chain_pin =
                  static_cast<engine_internal::ChainActivePin*>(cur->direct_hook->extra_active_pin);
              engine_internal::chain_pin_acquire(cur->orig_relay->active_chain_pin);
            }
#endif
            need_live_teardown = true;
            live_kind = cur->kind;
            live_sym_flags = cur->sym_flags;
            live_direct = cur->direct_hook;
            live_chain_node = cur->chain_node;
            live_listener = cur->listener_handle;
            live_resolved_addr = cur->resolved_addr;
            live_replacement = cur->replacement;
            live_mapped_check = mapped_check;
          }
        }
      } else {
        {
          arena::LockGuard<arena::InternalMutex> st_lock(state_mutex_);
          inactive_abandon_listener = cur->listener_handle;
          cur->listener_handle = nullptr;
          inactive_abandon_chain = cur->chain_node;
          cur->chain_node = nullptr;
          inactive_abandon_direct = cur->direct_hook;
          cur->direct_hook = nullptr;
        }
        unlink_entry_locked(cur);
        armed_suppress_id = 0U;
      }
    }
    if (!retry_snapshot) {
      resolved_in_lock = true;
      break;
    }
    if (temp_lease != 0ULL) {
      image_provider_detail::release_lease(temp_lease);
      temp_lease = 0ULL;
    }
    raw_sys::sys_sched_yield();
  }
  if (!resolved_in_lock) {
    if (temp_lease != 0ULL) image_provider_detail::release_lease(temp_lease);
    return YUKIIHOOK_C_CONCURRENT_UNSAFE;
  }
  if (!need_live_teardown && rc == YUKIIHOOK_C_CONCURRENT_UNSAFE) {
    if (temp_lease != 0ULL) image_provider_detail::release_lease(temp_lease);
    return rc;
  }
  if (inactive_abandon_listener != nullptr) abandon_listener(inactive_abandon_listener);
  if (inactive_abandon_chain != nullptr) abandon_chain_node(inactive_abandon_chain);
  if (inactive_abandon_direct != nullptr) abandon_direct(inactive_abandon_direct);

  if (need_live_teardown) {
    if (live_kind == SymHookKind::kAttach) {
      if (live_listener != nullptr) {
        rc = detach_listener(live_listener, unhook_mode, caller_pc);
      }
    } else if ((live_sym_flags & YUKIIHOOK_C_SYM_HOOK_CHAIN) != 0U) {
      if (live_chain_node != nullptr) {
        rc = chain_hook_uninstall_node(live_chain_node, unhook_mode, caller_pc);
      } else {
        rc = chain_hook_uninstall(live_resolved_addr, live_replacement, unhook_mode, caller_pc);
      }
    } else if (live_direct != nullptr) {
      rc = uninstall_direct(live_direct, unhook_mode, caller_pc);
    }

    if (temp_lease != 0ULL) {
      image_provider_detail::release_lease(temp_lease);
      temp_lease = 0ULL;
    }

    bool recheck_still_mapped = true;
    if (rc == YUKIIHOOK_C_CONCURRENT_UNSAFE || rc == YUKIIHOOK_C_PATCH_REJECTED) {
      ActiveMappedCheck recheck = live_mapped_check;
      recheck.still_mapped = false;
      check_active_mapped_batch(&recheck, 1U);
      recheck_still_mapped = recheck.still_mapped;
    }

    bool abort_stay_active = false;
    yukiihook_c_listener* post_abandon_listener = nullptr;
    yukiihook_c_chain_node* post_abandon_chain = nullptr;
    yukiihook_c_chain_node* post_detach_chain = nullptr;
    yukiihook_c_hook* post_abandon_direct = nullptr;
    yukiihook_c_hook* post_free_direct = nullptr;
    {
      image_provider_detail::AmbientOpScope prov_op_scope;
      arena::LockGuard<arena::InternalMutex> op_lock(op_mutex_);
      MonitorGuard guard;
      yukiihook_c_symbol_hook* cur = find_by_id_locked(target_id);
      if (cur != nullptr && cur == handle) {
        bool tx_done = false;
        bool tx_rolled_back = false;
        bool tx_indeterminate = false;
        {
          arena::LockGuard<arena::InternalMutex> st_lock(state_mutex_);
          cur->uninstalling = false;
          tx_done = cur->tx_done_while_uninstalling;
          tx_rolled_back = cur->tx_rolled_back_while_uninstalling;
          tx_indeterminate = cur->tx_indeterminate_while_uninstalling;
          cur->tx_done_while_uninstalling = false;
          cur->tx_rolled_back_while_uninstalling = false;
          cur->tx_indeterminate_while_uninstalling = false;
        }
        auto detach_all_inner = [&]() noexcept {
          post_abandon_listener = cur->listener_handle;
          cur->listener_handle = nullptr;
          post_abandon_chain = cur->chain_node;
          cur->chain_node = nullptr;
          post_abandon_direct = cur->direct_hook;
          cur->direct_hook = nullptr;
        };
        if (tx_done && tx_indeterminate && rc != YUKIIHOOK_C_SUCCESS) {
          if ((live_sym_flags & YUKIIHOOK_C_SYM_HOOK_CHAIN) != 0U &&
              (rc == YUKIIHOOK_C_INDETERMINATE || rc == YUKIIHOOK_C_NOT_FOUND)) {
            // chain_hook_uninstall_node already released cur->chain_node.
            cur->chain_node = nullptr;
          }
#if YUKIIHOOK_ARCH_X64 || YUKIIHOOK_ARCH_X86
          {
            arena::LockGuard<arena::InternalMutex> st_lock(state_mutex_);
            if (cur->orig_relay != nullptr &&
                __atomic_load_n(&cur->orig_relay->target, __ATOMIC_ACQUIRE) != nullptr) {
              cur->orig_relay->pinned_live = true;
            }
          }
#endif
          detach_all_inner();
          unlink_entry_locked(cur);
          rc = YUKIIHOOK_C_INDETERMINATE;
        } else if (tx_done && tx_rolled_back && rc != YUKIIHOOK_C_SUCCESS) {
          if (live_kind == SymHookKind::kAttach) {
            cur->listener_handle = nullptr;
          } else if ((live_sym_flags & YUKIIHOOK_C_SYM_HOOK_CHAIN) != 0U) {
            if (cur->chain_node != nullptr &&
                (rc == YUKIIHOOK_C_CONCURRENT_UNSAFE || rc == YUKIIHOOK_C_PATCH_REJECTED)) {
              post_detach_chain = cur->chain_node;
            }
            cur->chain_node = nullptr;
          } else if (cur->direct_hook != nullptr) {
            if (cur->direct_hook->active || cur->direct_hook->phase != HookPhase::Released) {
              post_abandon_direct = cur->direct_hook;
            } else {
              post_free_direct = cur->direct_hook;
            }
            cur->direct_hook = nullptr;
          }
          unlink_entry_locked(cur);
          rc = YUKIIHOOK_C_SUCCESS;
        } else if (rc == YUKIIHOOK_C_CONCURRENT_UNSAFE || rc == YUKIIHOOK_C_PATCH_REJECTED) {
          if (cur->abandoned.load(std::memory_order_acquire)) {
            detach_all_inner();
            unlink_entry_locked(cur);
            rc = YUKIIHOOK_C_SUCCESS;
          } else if (!recheck_still_mapped) {
            (void)teardown_installed_entry_locked(cur, false, base_mode, caller_pc);
            unlink_entry_locked(cur);
            rc = YUKIIHOOK_C_SUCCESS;
          } else {
            abort_stay_active = true;
          }
        } else {
          if (live_kind == SymHookKind::kAttach) {
            cur->listener_handle = nullptr;
          } else if ((live_sym_flags & YUKIIHOOK_C_SYM_HOOK_CHAIN) != 0U) {
            cur->chain_node = nullptr;
          } else if (cur->direct_hook != nullptr) {
            if (rc == YUKIIHOOK_C_SUCCESS || cur->direct_hook->phase == HookPhase::Released) {
              post_free_direct = cur->direct_hook;
            } else {
              post_abandon_direct = cur->direct_hook;
            }
            cur->direct_hook = nullptr;
          }
#if YUKIIHOOK_ARCH_X64 || YUKIIHOOK_ARCH_X86
          if (rc == YUKIIHOOK_C_INDETERMINATE || post_abandon_direct != nullptr) {
            arena::LockGuard<arena::InternalMutex> st_lock(state_mutex_);
            if (cur->orig_relay != nullptr &&
                __atomic_load_n(&cur->orig_relay->target, __ATOMIC_ACQUIRE) != nullptr) {
              cur->orig_relay->pinned_live = true;
            }
          }
#endif
          unlink_entry_locked(cur);
        }
      }
    }
    if (post_abandon_listener != nullptr) abandon_listener(post_abandon_listener);
    if (post_abandon_chain != nullptr) abandon_chain_node(post_abandon_chain);
    if (post_detach_chain != nullptr) detach_unmapped_chain_node(post_detach_chain);
    if (post_abandon_direct != nullptr) abandon_direct(post_abandon_direct);
    if (post_free_direct != nullptr) free_hook_handle(post_free_direct);
    if (abort_stay_active) {
      recorder::record_event(YUKIIHOOK_C_REC_SYM_UNINSTALL, rc, 0U, 0U, 0U, rec_addr, 0U, caller_pc,
                             nullptr, rec_lib, rec_sym);
      return rc;
    }
    armed_suppress_id = 0U;
  } else if (temp_lease != 0ULL) {
    image_provider_detail::release_lease(temp_lease);
    temp_lease = 0ULL;
  }

  drain_entry_observer_calls(handle);

  recorder::record_event(YUKIIHOOK_C_REC_SYM_UNINSTALL, rc, 0U, 0U, 0U, rec_addr, 0U, caller_pc,
                         nullptr, rec_lib, rec_sym);
  release_symbol_hook(handle);
  return rc;
}

void SymbolHookManager::abandon(yukiihook_c_symbol_hook* handle) noexcept {
  if (handle == nullptr) return;
  bool wait_install = false;
  const pid_t self_tid = raw_sys::sys_gettid();
  const SymbolHookPin call_pin(handle);
  {
    image_provider_detail::AmbientOpScope prov_op_scope;
    arena::LockGuard<arena::InternalMutex> op_lock(op_mutex_);
    MonitorGuard guard;
    yukiihook_c_symbol_hook* cur = nullptr;
    for (yukiihook_c_symbol_hook* e = entries_; e != nullptr; e = e->next) {
      if (e == handle) {
        cur = e;
        break;
      }
    }
    if (cur == nullptr) return;
    cur->abandoned.store(true, std::memory_order_release);
    bool drain_concurrent_uninstall = false;
    {
      arena::LockGuard<arena::InternalMutex> cb_lock(cur->cb_mutex);
      cur->cb_disarmed.store(true, std::memory_order_release);
    }
    {
      arena::LockGuard<arena::InternalMutex> st_lock(state_mutex_);
      if (cur->installing) {
        // The installer owns an immutable snapshot until its native operation
        // finishes. Other threads wait outside both manager locks; recursive
        // callbacks leave final cleanup to the installing thread.
        wait_install = cur->installing_tid != self_tid;
        drain_concurrent_uninstall = true;
        retain_symbol_hook(cur);
      }
      if (!cur->installing) {
        cur->saved_install_opts.pre_publish_trampoline_slot = nullptr;
        cur->saved_install_opts.pre_publish_entry_slot = nullptr;
        cur->callback = nullptr;
        cur->user_data = nullptr;
        cur->hook_user_data = nullptr;
        cur->saved_listener = {};
        if (cur->uninstalling) {
          retain_symbol_hook(cur);
          drain_concurrent_uninstall = true;
        }
      }
    }
    if (!drain_concurrent_uninstall) {
      yukiihook_c_listener* ab_listener = nullptr;
      yukiihook_c_chain_node* ab_chain = nullptr;
      yukiihook_c_hook* ab_direct = nullptr;
      {
        arena::LockGuard<arena::InternalMutex> st_lock(state_mutex_);
        cur->uninstalling = true;
        ab_listener = cur->listener_handle;
        cur->listener_handle = nullptr;
        ab_chain = cur->chain_node;
        cur->chain_node = nullptr;
        ab_direct = cur->direct_hook;
        cur->direct_hook = nullptr;
      }
      {
        const NativeManagerUnlock unlocked(op_mutex_);
        if (ab_listener != nullptr) abandon_listener(ab_listener);
        if (ab_chain != nullptr) abandon_chain_node(ab_chain);
        if (ab_direct != nullptr) abandon_direct(ab_direct);
      }
      {
        arena::LockGuard<arena::InternalMutex> st_lock(state_mutex_);
        cur->uninstalling = false;
      }
      unlink_entry_locked(cur);
    }
  }
  while (wait_install) {
    {
      arena::LockGuard<arena::InternalMutex> st_lock(state_mutex_);
      wait_install = handle->installing;
    }
    if (wait_install) raw_sys::sys_sched_yield();
  }
  // Both the unlinked entry and a concurrent uninstall leave one reference here.
  drain_entry_observer_calls(handle);
  release_symbol_hook(handle);
}

[[nodiscard]] int32_t SymbolHookManager::status_query(
    const yukiihook_c_symbol_hook* handle, yukiihook_c_symbol_hook_status* out_status) noexcept {
  if (handle == nullptr || out_status == nullptr) return YUKIIHOOK_C_NULL_POINTER;
  if (out_status->struct_size != sizeof(yukiihook_c_symbol_hook_status))
    return YUKIIHOOK_C_INVALID_ARGUMENT;

  arena::LockGuard<arena::InternalMutex> st_lock(state_mutex_);
  out_status->state = handle->state;
  out_status->last_error = handle->last_error;
  out_status->reserved = 0U;
  out_status->resolved_addr = handle->resolved_addr;
  out_status->original = handle->original;
  return YUKIIHOOK_C_SUCCESS;
}

[[nodiscard]] bool SymbolHookManager::idle() noexcept {
  {
    arena::LockGuard<arena::InternalMutex> st_lock(state_mutex_);
    if (entries_ != nullptr || observers_ != nullptr || monitor_initialized_ ||
        monitor_operation_) {
      return false;
    }
  }
#if YUKIIHOOK_ARCH_X64 || YUKIIHOOK_ARCH_X86
  arena::LockGuard<arena::InternalMutex> relay_lock(retired_relay_mutex_);
  if (retired_relays_ != nullptr) return false;
#endif
  return true;
}

[[nodiscard]] int32_t SymbolHookManager::prepare_trim_idle() noexcept {
  drain_deferred_fork_overflows();
#if YUKIIHOOK_ARCH_X64 || YUKIIHOOK_ARCH_X86
  drain_orig_relays(true);
#endif
  bool need_shutdown = false;
  {
    arena::LockGuard<arena::InternalMutex> st_lock(state_mutex_);
    if (entries_ != nullptr || observers_ != nullptr || monitor_operation_) {
      return YUKIIHOOK_C_INVALID_ARGUMENT;
    }
    need_shutdown = monitor_initialized_ ||
                    monitor_ctor_target_.load(std::memory_order_acquire) != nullptr ||
                    monitor_dtor_target_.load(std::memory_order_acquire) != nullptr ||
                    monitor_dlopen_target_.load(std::memory_order_acquire) != nullptr ||
                    monitor_dlopen_ext_target_.load(std::memory_order_acquire) != nullptr ||
                    monitor_dlclose_target_.load(std::memory_order_acquire) != nullptr;
  }
  if (need_shutdown) {
    shutdown_monitor();
  }
  {
    arena::LockGuard<arena::InternalMutex> st_lock(state_mutex_);
    if (entries_ != nullptr || observers_ != nullptr) {
      return YUKIIHOOK_C_INVALID_ARGUMENT;
    }
    if (monitor_initialized_ || monitor_operation_ || seen_sys_images_ != nullptr) {
      return YUKIIHOOK_C_CONCURRENT_UNSAFE;
    }
  }
#if YUKIIHOOK_ARCH_X64 || YUKIIHOOK_ARCH_X86
  {
    arena::LockGuard<arena::InternalMutex> relay_lock(retired_relay_mutex_);
    if (retired_relays_ != nullptr) return YUKIIHOOK_C_INVALID_ARGUMENT;
  }
#endif
  return YUKIIHOOK_C_SUCCESS;
}

bool SymbolHookManager::entry_matches_view(const yukiihook_c_symbol_hook& e,
                                           const yukiihook_c_image_view& view) noexcept {
  if (view.instance_token != 0U || e.instance_token != 0U) {
    return view.instance_token != 0U && e.instance_token == view.instance_token;
  }
  if (view.mapping_size != 0U) {
    const uintptr_t view_end = view.mapping_size <= UINTPTR_MAX - view.mapping_start
                                   ? view.mapping_start + view.mapping_size
                                   : UINTPTR_MAX;
    if (e.target_is_anonymous && e.dso_base < e.dso_end) {
      return e.dso_base >= view.mapping_start && e.dso_end <= view_end;
    }
    if (e.resolved_addr != nullptr) {
      const uintptr_t addr = clean_code_address(reinterpret_cast<uintptr_t>(e.resolved_addr));
      return addr >= view.mapping_start && addr < view_end;
    }
  }
  return false;
}

void SymbolHookManager::set_installing_state_locked(yukiihook_c_symbol_hook* e, pid_t tid,
                                                    uint64_t instance_token, uintptr_t dso_base,
                                                    uintptr_t dso_end, void* target_addr,
                                                    bool is_anonymous) noexcept {
  e->installing = true;
  e->installing_tid = tid;
  e->installing_instance_token = instance_token;
  e->installing_dso_base = dso_base;
  e->installing_dso_end = dso_end;
  e->installing_target_addr = target_addr;
  e->installing_target_is_anonymous = is_anonymous;
}

void SymbolHookManager::clear_installing_state_locked(yukiihook_c_symbol_hook* e) noexcept {
  e->installing = false;
  e->installing_tid = 0;
  e->installing_instance_token = 0U;
  e->installing_dso_base = 0U;
  e->installing_dso_end = 0U;
  e->installing_target_addr = nullptr;
  e->installing_target_is_anonymous = false;
}

bool SymbolHookManager::installing_entry_matches_view_locked(
    const yukiihook_c_symbol_hook& e, const yukiihook_c_image_view& view) noexcept {
  if (!e.installing) return false;
  if (view.instance_token != 0U || e.installing_instance_token != 0U) {
    return view.instance_token != 0U && e.installing_instance_token == view.instance_token;
  }
  if (view.mapping_size != 0U) {
    const uintptr_t view_end = view.mapping_size <= UINTPTR_MAX - view.mapping_start
                                   ? view.mapping_start + view.mapping_size
                                   : UINTPTR_MAX;
    if (e.installing_dso_base < e.installing_dso_end) {
      if (e.installing_target_is_anonymous) {
        return e.installing_dso_base >= view.mapping_start && e.installing_dso_end <= view_end;
      }
      if (e.installing_dso_base < view_end && view.mapping_start < e.installing_dso_end) {
        return true;
      }
    }
    if (e.installing_target_addr != nullptr) {
      const uintptr_t addr =
          clean_code_address(reinterpret_cast<uintptr_t>(e.installing_target_addr));
      return addr >= view.mapping_start && addr < view_end;
    }
  }
  return false;
}

[[nodiscard]] bool SymbolHookManager::reset_entry_on_unload(yukiihook_c_symbol_hook* e) noexcept {
#if YUKIIHOOK_ARCH_X64 || YUKIIHOOK_ARCH_X86
  SymOrigRelay* relay_to_retire = nullptr;
  engine_internal::ProxyRecord* old_proxy = nullptr;
  engine_internal::ChainActivePin* old_pin = nullptr;
#endif
  bool was_notified = false;
  {
    arena::LockGuard<arena::InternalMutex> st_lock(state_mutex_);
    was_notified = e->notified_installed;
    e->install_epoch = ++next_install_epoch_;
    e->resolved_addr = nullptr;
    clear_entry_inactive_metadata_locked(e);
    e->last_error = YUKIIHOOK_C_SUCCESS;
    e->state = (e->sym_flags & YUKIIHOOK_C_SYM_HOOK_AUTO_REHOOK) != 0U
                   ? YUKIIHOOK_C_SYM_STATE_PENDING
                   : YUKIIHOOK_C_SYM_STATE_CANCELLED;
#if YUKIIHOOK_ARCH_X64 || YUKIIHOOK_ARCH_X86
    if (e->orig_relay != nullptr) {
      const bool active = relay_has_active_calls(e->orig_relay);
      if ((e->sym_flags & YUKIIHOOK_C_SYM_HOOK_AUTO_REHOOK) == 0U || active) {
        if (!active && !e->orig_relay->pinned_live && e->orig_relay->active_proxy == nullptr &&
            e->orig_relay->active_chain_pin == nullptr) {
          __atomic_store_n(&e->orig_relay->target, nullptr, __ATOMIC_RELEASE);
        }
        relay_to_retire = e->orig_relay;
        e->orig_relay = nullptr;
      } else {
        if (!e->orig_relay->pinned_live) {
          __atomic_store_n(&e->orig_relay->target, nullptr, __ATOMIC_RELEASE);
        }
        old_proxy = e->orig_relay->active_proxy;
        e->orig_relay->active_proxy = nullptr;
        old_pin = e->orig_relay->active_chain_pin;
        e->orig_relay->active_chain_pin = nullptr;
      }
    }
#endif
  }
#if YUKIIHOOK_ARCH_X64 || YUKIIHOOK_ARCH_X86
  release_orig_relay_refs(old_proxy, old_pin);
  if (relay_to_retire != nullptr) retire_orig_relay(relay_to_retire, false);
#endif
  return was_notified;
}

void SymbolHookManager::drain_entry_observer_calls(yukiihook_c_symbol_hook* handle) noexcept {
  const pid_t self_tid = raw_sys::sys_gettid();
  const pid_t pid = raw_sys::sys_getpid();
  unsigned spin = 0U;
  for (;;) {
    bool other_in_flight = false;
    {
      arena::LockGuard<arena::InternalMutex> cb_lock(handle->cb_mutex);
      for (const ActiveObserverCall* c = handle->active_calls; c != nullptr; c = c->next) {
        if (c->tid != self_tid) {
          if ((spin & 63U) == 63U && raw_sys::sys_tgkill(pid, c->tid, 0) == -ESRCH) {
            continue;
          }
          other_in_flight = true;
          break;
        }
      }
    }
    if (!other_in_flight) break;
    ++spin;
    raw_sys::sys_sched_yield();
  }
}

void SymbolHookManager::abandon_inner_handles_locked(yukiihook_c_symbol_hook* cur) noexcept {
  if (cur->listener_handle != nullptr) {
    abandon_listener(cur->listener_handle);
    cur->listener_handle = nullptr;
  }
  if (cur->chain_node != nullptr) {
    abandon_chain_node(cur->chain_node);
    cur->chain_node = nullptr;
  }
  if (cur->direct_hook != nullptr) {
    abandon_direct(cur->direct_hook);
    cur->direct_hook = nullptr;
  }
}

[[nodiscard]] yukiihook_c_symbol_hook* SymbolHookManager::find_by_id_locked(uint64_t id) noexcept {
  for (yukiihook_c_symbol_hook* cur = entries_; cur != nullptr; cur = cur->next) {
    if (cur->id == id) return cur;
  }
  return nullptr;
}

void SymbolHookManager::disarm_suppress_rehook(uint64_t target_id,
                                               const yukiihook_c_symbol_hook* expected) noexcept {
  if (target_id == 0U) return;
  arena::LockGuard<arena::InternalMutex> st_lock(state_mutex_);
  for (yukiihook_c_symbol_hook* cur = entries_; cur != nullptr; cur = cur->next) {
    if (cur->id == target_id && cur == expected) {
      if (cur->suppress_rehook_count > 0U) --cur->suppress_rehook_count;
      break;
    }
  }
}

void SymbolHookManager::unlink_entry_locked(yukiihook_c_symbol_hook* target) noexcept {
#if YUKIIHOOK_ARCH_X64 || YUKIIHOOK_ARCH_X86
  SymOrigRelay* relay_to_retire = nullptr;
  const bool was_abandoned = target != nullptr && target->abandoned.load(std::memory_order_acquire);
#endif
  {
    arena::LockGuard<arena::InternalMutex> st_lock(state_mutex_);
    yukiihook_c_symbol_hook* prev = nullptr;
    yukiihook_c_symbol_hook* cur = entries_;
    while (cur != nullptr && cur != target) {
      prev = cur;
      cur = cur->next;
    }
    if (cur != nullptr) {
      {
        arena::LockGuard<arena::InternalMutex> cb_lock(cur->cb_mutex);
        cur->cb_disarmed.store(true, std::memory_order_release);
      }
      if (prev == nullptr)
        entries_ = cur->next;
      else
        prev->next = cur->next;
      cur->next = nullptr;
      cur->unlinked = true;
      cur->suppress_rehook_count = 0U;
      cur->notified_installed = false;
      cur->tx_pending = false;
      cur->install_epoch = ++next_install_epoch_;
      clear_installing_state_locked(cur);
      cur->state = YUKIIHOOK_C_SYM_STATE_CANCELLED;
#if YUKIIHOOK_ARCH_X64 || YUKIIHOOK_ARCH_X86
      relay_to_retire = cur->orig_relay;
      cur->orig_relay = nullptr;
#endif
    }
  }
#if YUKIIHOOK_ARCH_X64 || YUKIIHOOK_ARCH_X86
  if (relay_to_retire != nullptr) retire_orig_relay(relay_to_retire, was_abandoned);
#endif
}

bool SymbolHookManager::can_teardown_entry_now_locked(const yukiihook_c_symbol_hook& e) noexcept {
  if (e.kind == SymHookKind::kAttach) {
    return e.listener_handle == nullptr || can_detach_listener_now(e.listener_handle);
  }
  if ((e.sym_flags & YUKIIHOOK_C_SYM_HOOK_CHAIN) != 0U) {
    if (e.chain_node != nullptr) return can_unhook_chain_node_now(e.chain_node);
    return can_unhook_chain_now(e.resolved_addr, e.replacement);
  }
  return e.direct_hook == nullptr || can_unhook_direct_now(e.direct_hook);
}

bool SymbolHookManager::entry_owned_by_tx_locked(const yukiihook_c_symbol_hook& e) noexcept {
  if (e.tx_pending) return true;
  if (e.direct_hook != nullptr && (e.direct_hook->queued_in_tx.load(std::memory_order_acquire) ||
                                   e.direct_hook->tx_committing.load(std::memory_order_acquire))) {
    return true;
  }
  return false;
}

[[nodiscard]] int32_t SymbolHookManager::teardown_installed_entry_locked(
    yukiihook_c_symbol_hook* e, bool still_mapped, uint32_t unhook_mode,
    uintptr_t caller_pc) noexcept {
  const SymbolHookPin teardown_pin(e);
  yukiihook_c_image_view eview{};
  char dso_name_copy[sizeof(e->dso_image_name)]{};
  bool have_eview = false;
  SymHookKind kind = SymHookKind::kReplace;
  uint32_t sym_flags = 0U;
  void* resolved_addr = nullptr;
  void* replacement = nullptr;
  yukiihook_c_listener* listener_h = nullptr;
  yukiihook_c_chain_node* chain_n = nullptr;
  yukiihook_c_hook* direct_h = nullptr;
  {
    arena::LockGuard<arena::InternalMutex> st_lock(state_mutex_);
    if (e->installing || e->uninstalling) return YUKIIHOOK_C_CONCURRENT_UNSAFE;
    e->uninstalling = true;
    kind = e->kind;
    sym_flags = e->sym_flags;
    resolved_addr = e->resolved_addr;
    replacement = e->replacement;
    listener_h = e->listener_handle;
    chain_n = e->chain_node;
    direct_h = e->direct_hook;
    if (e->instance_token != 0U && e->dso_end > e->dso_base) {
      eview.struct_size = sizeof(eview);
      eview.flags = e->dso_image_flags |
                    (!still_mapped ? static_cast<uint32_t>(YUKIIHOOK_C_IMAGE_FLAG_CLOSING) : 0U);
      eview.instance_token = e->instance_token;
      eview.namespace_id = e->namespace_id;
      eview.load_bias = e->dso_load_bias;
      eview.mapping_start = e->dso_base;
      eview.mapping_size = e->dso_end - e->dso_base;
      eview.program_headers = e->dso_phdr;
      eview.program_header_count = e->dso_phnum;
      memcpy(dso_name_copy, e->dso_image_name, sizeof(dso_name_copy));
      dso_name_copy[sizeof(dso_name_copy) - 1U] = '\0';
      eview.name = dso_name_copy;
      have_eview = true;
    }
  }
  bool clear_listener = false;
  bool clear_chain = false;
  bool clear_direct = false;
  int32_t result = YUKIIHOOK_C_CONCURRENT_UNSAFE;
  {
    const NativeManagerUnlock unlocked(op_mutex_);
    result = [&]() noexcept -> int32_t {
      ScopedBindAmbientView amb_bind(have_eview ? &eview : nullptr);

      int32_t rc = YUKIIHOOK_C_SUCCESS;
      if (kind == SymHookKind::kAttach) {
        if (listener_h != nullptr) {
          if (still_mapped) {
            rc = detach_listener(listener_h, unhook_mode, caller_pc);
            if (rc == YUKIIHOOK_C_SUCCESS || rc == YUKIIHOOK_C_INDETERMINATE ||
                rc == YUKIIHOOK_C_NOT_FOUND) {
              clear_listener = true;
            }
          } else {
            detach_unmapped_listener(listener_h);
            clear_listener = true;
          }
        }
        return rc;
      }

      if ((sym_flags & YUKIIHOOK_C_SYM_HOOK_CHAIN) != 0U) {
        if (chain_n != nullptr) {
          if (still_mapped) {
            rc = chain_hook_uninstall_node(chain_n, unhook_mode, caller_pc);
            if (rc == YUKIIHOOK_C_SUCCESS || rc == YUKIIHOOK_C_INDETERMINATE ||
                rc == YUKIIHOOK_C_NOT_FOUND) {
              clear_chain = true;
            }
          } else {
            detach_unmapped_chain_node(chain_n);
            clear_chain = true;
          }
          return rc;
        }
        if (still_mapped) {
          rc = chain_hook_uninstall(resolved_addr, replacement, unhook_mode, caller_pc);
        } else {
          detach_unmapped_chain(resolved_addr, replacement);
        }
        return rc;
      }

      if (direct_h != nullptr) {
        if (still_mapped) {
          rc = uninstall_direct(direct_h, unhook_mode, caller_pc);
          if (rc == YUKIIHOOK_C_SUCCESS) {
            free_hook_handle(direct_h);
            clear_direct = true;
          } else if (rc != YUKIIHOOK_C_INVALID_ARGUMENT && rc != YUKIIHOOK_C_CONCURRENT_UNSAFE &&
                     rc != YUKIIHOOK_C_FORK_CHILD_UNAVAILABLE && rc != YUKIIHOOK_C_PATCH_REJECTED) {
            abandon_direct(direct_h);
            clear_direct = true;
          }
        } else {
          if (detach_unmapped_direct(direct_h)) {
            free_hook_handle(direct_h);
            clear_direct = true;
          } else {
            return YUKIIHOOK_C_CONCURRENT_UNSAFE;
          }
        }
      }
      return rc;
    }();
  }
  {
    arena::LockGuard<arena::InternalMutex> st_lock(state_mutex_);
    if (clear_listener && e->listener_handle == listener_h) e->listener_handle = nullptr;
    if (clear_chain && e->chain_node == chain_n) e->chain_node = nullptr;
    if (clear_direct && e->direct_hook == direct_h) e->direct_hook = nullptr;
    e->uninstalling = false;
  }
  if (e->abandoned.load(std::memory_order_acquire)) enqueue_deferred_abandon_symbol_hook(e);
  return result;
}

[[nodiscard]] int32_t SymbolHookManager::activate_resolved_entry_locked(
    yukiihook_c_symbol_hook* entry, const PendingResolveItem& query,
    yukiihook_c_install_diagnostics* caller_diag, CallbackDispatch* cb_out, uintptr_t caller_pc,
    EffDsoResolveReq* eff_req_out, bool skip_live_vma_recheck,
    bool suppress_installed_cb) noexcept {
  if (eff_req_out != nullptr) *eff_req_out = {};
  if (entry->abandoned.load(std::memory_order_acquire) || entry->unlinked) {
    return YUKIIHOOK_C_NOT_FOUND;
  }
  {
    arena::LockGuard<arena::InternalMutex> st_lock(state_mutex_);
    if (entry->installing || entry->uninstalling) return YUKIIHOOK_C_CONCURRENT_UNSAFE;
    if (entry->suppress_rehook_count != 0U) return YUKIIHOOK_C_SUCCESS;
  }
  if (!query.dso_found) return YUKIIHOOK_C_SUCCESS;

  auto fail_activation = [&](int32_t err, void* fail_addr, bool set_resolved,
                             const yukiihook_c_install_diagnostics* diag) noexcept -> int32_t {
    if (diag != nullptr && caller_diag != nullptr &&
        caller_diag->struct_size == sizeof(yukiihook_c_install_diagnostics)) {
      *caller_diag = *diag;
    }
    {
      arena::LockGuard<arena::InternalMutex> st_lock(state_mutex_);
      clear_entry_inactive_metadata_locked(entry);
#if YUKIIHOOK_ARCH_X64 || YUKIIHOOK_ARCH_X86
      if (entry->orig_relay != nullptr && !entry->orig_relay->pinned_live &&
          !relay_has_active_calls(entry->orig_relay)) {
        __atomic_store_n(&entry->orig_relay->target, nullptr, __ATOMIC_RELEASE);
      }
#endif
      if (set_resolved) entry->resolved_addr = fail_addr;
      entry->last_error = err;
      entry->state = YUKIIHOOK_C_SYM_STATE_FAILED;
    }
    if (cb_out != nullptr && entry->callback != nullptr) {
      if (cb_out->handle != nullptr) release_symbol_hook(cb_out->handle);
      retain_symbol_hook(entry);
      *cb_out = {entry, entry->callback, entry->user_data, YUKIIHOOK_C_SYM_EVENT_INSTALL_FAILED,
                 err,   fail_addr,       nullptr};
    }
    return err;
  };

  if (query.unhookable_raw_ifunc) {
    yukiihook_c_install_diagnostics ifunc_diag{};
    ifunc_diag.struct_size = sizeof(ifunc_diag);
    ifunc_diag.error = YUKIIHOOK_C_UNSUPPORTED_INSTRUCTION;
    ifunc_diag.stage = YUKIIHOOK_C_STAGE_VALIDATE;
    ifunc_diag.resolved_target = query.resolved_addr;
    return fail_activation(YUKIIHOOK_C_UNSUPPORTED_INSTRUCTION, query.resolved_addr, true,
                           &ifunc_diag);
  }

  if (query.resolved_addr == nullptr) {
    const bool have_provider = image_provider_detail::has_provider();
    const bool keep_pending_for_multi_instance =
        (entry->sym_flags & YUKIIHOOK_C_SYM_HOOK_AUTO_REHOOK) != 0U &&
        (strchr(entry->lib_name, '/') == nullptr ||
         ((entry->resolve_flags & YUKIIHOOK_C_RESOLVE_PROVIDER) != 0U && have_provider));
    if (keep_pending_for_multi_instance) {
      arena::LockGuard<arena::InternalMutex> st_lock(state_mutex_);
      clear_entry_inactive_metadata_locked(entry);
#if YUKIIHOOK_ARCH_X64 || YUKIIHOOK_ARCH_X86
      if (entry->orig_relay != nullptr && !entry->orig_relay->pinned_live &&
          !relay_has_active_calls(entry->orig_relay)) {
        __atomic_store_n(&entry->orig_relay->target, nullptr, __ATOMIC_RELEASE);
      }
#endif
      entry->resolved_addr = nullptr;
      entry->last_error = YUKIIHOOK_C_NOT_FOUND;
      return YUKIIHOOK_C_NOT_FOUND;
    }
    return fail_activation(YUKIIHOOK_C_NOT_FOUND, nullptr, false, nullptr);
  }

  if (!skip_live_vma_recheck && query.instance_token == 0U &&
      !verify_live_mapping_identity(reinterpret_cast<uintptr_t>(query.resolved_addr),
                                    query.have_vma_id, query.vma_inode, query.vma_dev_major,
                                    query.vma_dev_minor, query.vma_file_offset, query.dso_phdr,
                                    query.dso_phnum, query.have_phdr_hash, query.phdr_hash)) {
    if ((entry->sym_flags & YUKIIHOOK_C_SYM_HOOK_AUTO_REHOOK) != 0U) {
      arena::LockGuard<arena::InternalMutex> st_lock(state_mutex_);
      clear_entry_inactive_metadata_locked(entry);
#if YUKIIHOOK_ARCH_X64 || YUKIIHOOK_ARCH_X86
      if (entry->orig_relay != nullptr && !entry->orig_relay->pinned_live &&
          !relay_has_active_calls(entry->orig_relay)) {
        __atomic_store_n(&entry->orig_relay->target, nullptr, __ATOMIC_RELEASE);
      }
#endif
      entry->resolved_addr = nullptr;
      entry->state = YUKIIHOOK_C_SYM_STATE_PENDING;
      return YUKIIHOOK_C_SUCCESS;
    }
    return fail_activation(YUKIIHOOK_C_NOT_FOUND, nullptr, false, nullptr);
  }

  yukiihook_c_image_view qview{};
  const yukiihook_c_image_view* bind_view = nullptr;
  if (query.instance_token != 0U && query.dso_end > query.dso_base) {
    qview.struct_size = sizeof(qview);
    qview.flags = query.dso_image_flags;
    qview.instance_token = query.instance_token;
    qview.namespace_id = query.namespace_id;
    qview.load_bias = query.dso_load_bias;
    qview.mapping_start = query.dso_base;
    qview.mapping_size = query.dso_end - query.dso_base;
    qview.program_headers = query.dso_phdr;
    qview.program_header_count = query.dso_phnum;
    qview.name = query.dso_image_name;
    bind_view = &qview;
  }
  ScopedBindAmbientView amb_bind(bind_view);

  yukiihook_c_install_diagnostics local_diag{};
  local_diag.struct_size = sizeof(local_diag);

  yukiihook_c_install_options local_opts{};
  if (entry->has_install_opts) {
    local_opts = entry->saved_install_opts;
  } else {
    local_opts.struct_size = sizeof(local_opts);
    local_opts.flags = YUKIIHOOK_C_INSTALL_PREFER_RELATIVE;
  }
  local_opts.diagnostics = &local_diag;

  void* target_for_install = query.resolved_addr;
  if (entry->kind == SymHookKind::kInstrument) {
    const uintptr_t raw_base = strip_pac_insn_ptr(reinterpret_cast<uintptr_t>(query.resolved_addr));
#if defined(__arm__)
    const uintptr_t thumb_bit = raw_base & uintptr_t{1};
    const uintptr_t base_clean = raw_base & ~uintptr_t{1};
    const bool bad_align =
        thumb_bit != 0U ? ((entry->offset_bytes & 1U) != 0U) : ((entry->offset_bytes & 3U) != 0U);
#elif defined(__aarch64__)
    const uintptr_t thumb_bit = 0U;
    const uintptr_t base_clean = raw_base;
    const bool bad_align = (entry->offset_bytes & 3U) != 0U;
#else
    const uintptr_t thumb_bit = 0U;
    const uintptr_t base_clean = raw_base;
    const bool bad_align = false;
#endif
    if (bad_align || entry->offset_bytes > UINTPTR_MAX - base_clean) {
      local_diag.error = YUKIIHOOK_C_INVALID_ARGUMENT;
      local_diag.stage = YUKIIHOOK_C_STAGE_VALIDATE;
      return fail_activation(YUKIIHOOK_C_INVALID_ARGUMENT, query.resolved_addr, true, &local_diag);
    }
    const bool out_of_sym =
        entry->offset_bytes != 0U && query.sym_size != 0U && entry->offset_bytes >= query.sym_size;
    const bool out_of_dso = entry->offset_bytes != 0U && query.sym_size == 0U &&
                            query.dso_base < query.dso_end &&
                            (base_clean + entry->offset_bytes >= query.dso_end);
    if (out_of_sym || out_of_dso) {
      local_diag.error = YUKIIHOOK_C_SYMBOL_TOO_SHORT;
      local_diag.stage = YUKIIHOOK_C_STAGE_BOUNDS;
      local_diag.symbol_bound = query.sym_size;
      return fail_activation(YUKIIHOOK_C_SYMBOL_TOO_SHORT, query.resolved_addr, true, &local_diag);
    }
    target_for_install = reinterpret_cast<void*>((base_clean + entry->offset_bytes) | thumb_bit);
    if (entry->offset_bytes != 0U) {
      local_opts.flags &=
          ~uint32_t{YUKIIHOOK_C_INSTALL_FOLLOW_THUNK | YUKIIHOOK_C_INSTALL_PENETRATE_FOREIGN_STUB};
    }
  }

  const bool active_tx = in_current_transaction();
  const SymHookKind kind = entry->kind;
  const uint32_t sym_flags = entry->sym_flags;
#if YUKIIHOOK_ARCH_X64 || YUKIIHOOK_ARCH_X86
  SymOrigRelay* active_orig_relay = nullptr;
  const bool use_orig_relay = (kind == SymHookKind::kReplace || kind == SymHookKind::kClosure);
  if (use_orig_relay) {
    const int32_t relay_rc = ensure_orig_relay(entry, &active_orig_relay);
    if (relay_rc != YUKIIHOOK_C_SUCCESS) {
      local_diag.error = relay_rc;
      local_diag.stage = YUKIIHOOK_C_STAGE_ALLOC_TRAMPOLINE;
      return fail_activation(relay_rc, target_for_install, true, &local_diag);
    }
  }
#endif
  SymTxCtx* tx_ctx = active_tx ? arena::alloc_obj<SymTxCtx>() : nullptr;
  if (active_tx && tx_ctx == nullptr) {
    local_diag.error = YUKIIHOOK_C_OUT_OF_MEMORY;
    local_diag.stage = YUKIIHOOK_C_STAGE_ALLOC_TRAMPOLINE;
    return fail_activation(YUKIIHOOK_C_OUT_OF_MEMORY, target_for_install, true, &local_diag);
  }
  void* orig = nullptr;
  int32_t rc = YUKIIHOOK_C_CONCURRENT_UNSAFE;
  yukiihook_c_hook* direct_h = nullptr;
  yukiihook_c_chain_node* chain_n = nullptr;
  yukiihook_c_listener* listener_h = nullptr;
#if YUKIIHOOK_ARCH_X64 || YUKIIHOOK_ARCH_X86
  void* prev_relay_target = nullptr;
  void** user_pre_tramp_slot = nullptr;
  void* prev_user_tramp = nullptr;
  bool has_user_pre_tramp = false;
  void** user_pre_entry_slot = nullptr;
  void* prev_user_entry = nullptr;
  bool has_user_pre_entry = false;
  if (active_orig_relay != nullptr) {
    prev_relay_target = __atomic_load_n(&active_orig_relay->target, __ATOMIC_ACQUIRE);
    if (local_opts.struct_size >=
            offsetof(yukiihook_c_install_options, pre_publish_trampoline_slot) +
                sizeof(local_opts.pre_publish_trampoline_slot) &&
        local_opts.pre_publish_trampoline_slot != nullptr) {
      user_pre_tramp_slot = local_opts.pre_publish_trampoline_slot;
      prev_user_tramp = __atomic_load_n(user_pre_tramp_slot, __ATOMIC_ACQUIRE);
      has_user_pre_tramp = true;
      __atomic_store_n(user_pre_tramp_slot, active_orig_relay->code, __ATOMIC_RELEASE);
    }
    if (local_opts.struct_size >= offsetof(yukiihook_c_install_options, pre_publish_entry_slot) +
                                      sizeof(local_opts.pre_publish_entry_slot) &&
        local_opts.pre_publish_entry_slot != nullptr) {
      user_pre_entry_slot = local_opts.pre_publish_entry_slot;
      if (user_pre_entry_slot != user_pre_tramp_slot) {
        prev_user_entry = __atomic_load_n(user_pre_entry_slot, __ATOMIC_ACQUIRE);
        has_user_pre_entry = true;
        __atomic_store_n(user_pre_entry_slot, active_orig_relay->code, __ATOMIC_RELEASE);
      }
    }
    local_opts.struct_size = sizeof(local_opts);
    local_opts.pre_publish_trampoline_slot = &active_orig_relay->target;
    local_opts.pre_publish_entry_slot = nullptr;
  }
#endif
  void* const replacement = entry->replacement;
  void* const hook_data = entry->hook_user_data;
  const auto instrument_fn = entry->instrument_fn;
  const auto saved_listener = entry->saved_listener;
  const pid_t install_pid = raw_sys::sys_getpid();
  const SymbolHookPin install_pin(entry);
  auto handle_failed_direct = [&]() noexcept -> bool {
    if (direct_h->phase == HookPhase::RestoredPendingReclaim) {
      if (uninstall_direct(direct_h, YUKIIHOOK_C_UNHOOK_RESTORE_BYTES, caller_pc) ==
          YUKIIHOOK_C_SUCCESS) {
        free_hook_handle(direct_h);
      } else {
        abandon_direct(direct_h);
      }
      direct_h = nullptr;
      return true;
    }
    if (direct_h->phase == HookPhase::Indeterminate
#if YUKIIHOOK_ARCH_X64 || YUKIIHOOK_ARCH_X86
        || direct_h->intel_state != nullptr
#endif
    ) {
      abandon_direct(direct_h);
      direct_h = nullptr;
      return true;
    }
    free_hook_handle(direct_h);
    direct_h = nullptr;
    return false;
  };
  {
    arena::LockGuard<arena::InternalMutex> st_lock(state_mutex_);
    set_installing_state_locked(entry, raw_sys::sys_gettid(), query.instance_token, query.dso_base,
                                query.dso_end, target_for_install, query.target_is_anonymous);
  }
#if YUKIIHOOK_ARCH_X64 || YUKIIHOOK_ARCH_X86
  struct ActiveRelayRefsGuard {
    engine_internal::ProxyRecord* proxy = nullptr;
    engine_internal::ChainActivePin* pin = nullptr;
    ~ActiveRelayRefsGuard() { release_orig_relay_refs(proxy, pin); }
  } active_refs{};
#endif
  {
    const NativeManagerUnlock unlocked(op_mutex_);
    for (unsigned attempt = 0U; attempt != 12U; ++attempt) {
      local_diag = {};
      local_diag.struct_size = sizeof(local_diag);
#if YUKIIHOOK_ARCH_X64 || YUKIIHOOK_ARCH_X86
      UnwindProviderError provider_error{};
      if (!prepare_unwind_providers_if_needed(&provider_error)) {
        rc = unwind_preflight_error(provider_error);
        local_diag.error = rc;
        local_diag.stage = YUKIIHOOK_C_STAGE_VALIDATE;
        break;
      }
#endif
      if (kind == SymHookKind::kAttach) {
        rc = attach_listener(target_for_install, &saved_listener, &local_opts, &listener_h, true,
                             caller_pc);
      } else if (kind == SymHookKind::kInstrument) {
        direct_h = alloc_hook_handle();
        if (direct_h == nullptr) {
          rc = YUKIIHOOK_C_OUT_OF_MEMORY;
          break;
        }
        direct_h->skip_provider_lease = true;
        rc = install_instrument(target_for_install, instrument_fn, hook_data, &local_opts, direct_h,
                                caller_pc);
        if (rc != YUKIIHOOK_C_SUCCESS && handle_failed_direct()) break;
      } else if ((sym_flags & YUKIIHOOK_C_SYM_HOOK_CHAIN) != 0U) {
        void** chain_slot = local_opts.pre_publish_trampoline_slot != nullptr
                                ? local_opts.pre_publish_trampoline_slot
                                : &orig;
        if (kind == SymHookKind::kClosure) {
          rc = chain_hook_closure_install(target_for_install, replacement, hook_data, &local_opts,
                                          chain_slot, &chain_n, true, caller_pc);
        } else {
          rc = chain_hook_install(target_for_install, replacement, &local_opts, chain_slot, true,
                                  caller_pc, &chain_n);
        }
        if (rc == YUKIIHOOK_C_SUCCESS && chain_slot != &orig) {
          orig = __atomic_load_n(chain_slot, __ATOMIC_ACQUIRE);
        }
      } else {
        direct_h = alloc_hook_handle();
        if (direct_h == nullptr) {
          rc = YUKIIHOOK_C_OUT_OF_MEMORY;
          break;
        }
        direct_h->skip_provider_lease = true;
        if (kind == SymHookKind::kClosure) {
          rc = install_closure_direct(target_for_install, replacement, hook_data, &local_opts,
                                      direct_h, &orig, caller_pc);
        } else {
          rc = install_direct(target_for_install, replacement, &local_opts, direct_h, &orig,
                              caller_pc);
        }
        if (rc != YUKIIHOOK_C_SUCCESS && handle_failed_direct()) break;
      }
      if (rc != YUKIIHOOK_C_CONCURRENT_UNSAFE) break;
      raw_sys::sys_sched_yield();
    }
    if (rc != YUKIIHOOK_C_SUCCESS) {
      if (listener_h != nullptr) {
        abandon_listener(listener_h);
        listener_h = nullptr;
      }
      if (chain_n != nullptr) {
        abandon_chain_node(chain_n);
        chain_n = nullptr;
      }
      if (direct_h != nullptr) {
        abandon_direct(direct_h);
        direct_h = nullptr;
      }
    }
#if YUKIIHOOK_ARCH_X64 || YUKIIHOOK_ARCH_X86
    else if (active_orig_relay != nullptr && raw_sys::sys_getpid() == install_pid &&
             !entry->abandoned.load(std::memory_order_acquire)) {
      if (direct_h != nullptr) {
        active_refs.proxy = static_cast<engine_internal::ProxyRecord*>(direct_h->proxy_record);
        engine_internal::proxy_acquire(active_refs.proxy);
        active_refs.pin = static_cast<engine_internal::ChainActivePin*>(direct_h->extra_active_pin);
        engine_internal::chain_pin_acquire(active_refs.pin);
      } else if (chain_n != nullptr) {
        engine_internal::chain_node_acquire_active_refs(chain_n, &active_refs.proxy,
                                                        &active_refs.pin);
      }
    }
#endif
  }
  if (raw_sys::sys_getpid() != install_pid) {
    // Reentrant fork invalidates the in-flight admission. Preserve native
    // owners in the child without announcing a completed SymbolHook.
    {
      arena::LockGuard<arena::InternalMutex> st_lock(state_mutex_);
      entry->direct_hook = direct_h;
      entry->chain_node = chain_n;
      entry->listener_handle = listener_h;
      clear_installing_state_locked(entry);
    }
    arena::free_obj(tx_ctx);
    return fail_activation(YUKIIHOOK_C_FORK_CHILD_UNAVAILABLE, target_for_install, true, nullptr);
  }
#if YUKIIHOOK_ARCH_X64 || YUKIIHOOK_ARCH_X86
  const bool indeterminate_relay_published =
      active_orig_relay != nullptr && rc == YUKIIHOOK_C_INDETERMINATE && [&]() noexcept {
        void* const cur = __atomic_load_n(&active_orig_relay->target, __ATOMIC_ACQUIRE);
        return cur != nullptr && cur != prev_relay_target;
      }();
  if (indeterminate_relay_published) {
    active_orig_relay->pinned_live = true;
  }
#endif
  if (entry->abandoned.load(std::memory_order_acquire)) {
#if YUKIIHOOK_ARCH_X64 || YUKIIHOOK_ARCH_X86
    if (active_orig_relay != nullptr && rc != YUKIIHOOK_C_SUCCESS &&
        !indeterminate_relay_published) {
      if (has_user_pre_tramp && user_pre_tramp_slot != nullptr) {
        __atomic_store_n(user_pre_tramp_slot, prev_user_tramp, __ATOMIC_RELEASE);
      }
      if (has_user_pre_entry && user_pre_entry_slot != nullptr) {
        __atomic_store_n(user_pre_entry_slot, prev_user_entry, __ATOMIC_RELEASE);
      }
      if (!active_orig_relay->pinned_live && !relay_has_active_calls(active_orig_relay)) {
        __atomic_store_n(&active_orig_relay->target, nullptr, __ATOMIC_RELEASE);
      }
    }
#endif
    {
      const NativeManagerUnlock unlocked(op_mutex_);
      if (listener_h != nullptr) abandon_listener(listener_h);
      if (chain_n != nullptr) abandon_chain_node(chain_n);
      if (direct_h != nullptr) abandon_direct(direct_h);
    }
    {
      arena::LockGuard<arena::InternalMutex> st_lock(state_mutex_);
      clear_installing_state_locked(entry);
    }
    unlink_entry_locked(entry);
    release_symbol_hook(entry);
    arena::free_obj(tx_ctx);
    return YUKIIHOOK_C_NOT_FOUND;
  }
#if YUKIIHOOK_ARCH_X64 || YUKIIHOOK_ARCH_X86
  if (active_orig_relay != nullptr) {
    if (rc == YUKIIHOOK_C_SUCCESS) {
      orig = active_orig_relay->code;
    } else if (!indeterminate_relay_published) {
      if (has_user_pre_tramp && user_pre_tramp_slot != nullptr) {
        __atomic_store_n(user_pre_tramp_slot, prev_user_tramp, __ATOMIC_RELEASE);
      }
      if (has_user_pre_entry && user_pre_entry_slot != nullptr) {
        __atomic_store_n(user_pre_entry_slot, prev_user_entry, __ATOMIC_RELEASE);
      }
      if (!active_orig_relay->pinned_live && !relay_has_active_calls(active_orig_relay)) {
        __atomic_store_n(&active_orig_relay->target, nullptr, __ATOMIC_RELEASE);
      }
    }
  }
#endif
  {
    arena::LockGuard<arena::InternalMutex> st_lock(state_mutex_);
    clear_installing_state_locked(entry);
  }

  if (caller_diag != nullptr &&
      caller_diag->struct_size == sizeof(yukiihook_c_install_diagnostics)) {
    *caller_diag = local_diag;
  }

  void* effective_target =
      local_diag.resolved_target != nullptr ? local_diag.resolved_target : target_for_install;

  if (rc == YUKIIHOOK_C_SUCCESS) {
    bool provisional_anon = query.target_is_anonymous;
    bool eff_have_vma = query.have_vma_id;
    uint64_t eff_inode = query.vma_inode;
    uint32_t eff_dev_maj = query.vma_dev_major;
    uint32_t eff_dev_min = query.vma_dev_minor;
    uint64_t eff_file_off = query.vma_file_offset;
    if (effective_target != query.resolved_addr && effective_target != nullptr) {
      const uintptr_t eff_raw = clean_code_address(reinterpret_cast<uintptr_t>(effective_target));
      if (query.instance_token == 0U) {
        snapshot_vma_identity(eff_raw, &eff_have_vma, &eff_inode, &eff_dev_maj, &eff_dev_min,
                              &eff_file_off);
      }
      const bool in_origin_dso =
          query.dso_base < query.dso_end && eff_raw >= query.dso_base && eff_raw < query.dso_end;
      if (!in_origin_dso) {
        provisional_anon = true;
        if (eff_req_out != nullptr) {
          eff_req_out->entry_id = entry->id;
          eff_req_out->effective_target = effective_target;
        }
      }
    }
    uint64_t epoch = 0ULL;
    {
      arena::LockGuard<arena::InternalMutex> st_lock(state_mutex_);
      epoch = ++next_install_epoch_;
      entry->install_epoch = epoch;
      entry->tx_pending = active_tx;
      entry->tx_done_while_uninstalling = false;
      entry->tx_rolled_back_while_uninstalling = false;
      entry->tx_indeterminate_while_uninstalling = false;
      entry->notified_installed = !active_tx || suppress_installed_cb;
      entry->direct_hook = direct_h;
      entry->chain_node = chain_n;
      entry->listener_handle = listener_h;
      entry->resolved_addr = effective_target;
      entry->symbol_addr = query.resolved_addr;
      entry->original = orig;
      entry->dso_load_bias = query.dso_load_bias;
      entry->dso_base = query.dso_base;
      entry->dso_end = query.dso_end;
      entry->dso_phdr = query.dso_phdr;
      entry->dso_phnum = query.dso_phnum;
      entry->dso_image_flags = query.dso_image_flags;
      memcpy(entry->dso_image_name, query.dso_image_name, sizeof(entry->dso_image_name));
      entry->instance_token = query.instance_token;
      entry->namespace_id = query.namespace_id;
      entry->phdr_hash = query.phdr_hash;
      entry->have_phdr_hash = query.have_phdr_hash;
      entry->have_vma_id = eff_have_vma;
      entry->vma_inode = eff_inode;
      entry->vma_dev_major = eff_dev_maj;
      entry->vma_dev_minor = eff_dev_min;
      entry->vma_file_offset = eff_file_off;
      entry->target_is_anonymous = provisional_anon;
      entry->last_error = YUKIIHOOK_C_SUCCESS;
      entry->state = YUKIIHOOK_C_SYM_STATE_INSTALLED;
#if YUKIIHOOK_ARCH_X64 || YUKIIHOOK_ARCH_X86
      if (active_orig_relay != nullptr) {
        engine_internal::ProxyRecord* swap_proxy = active_orig_relay->active_proxy;
        active_orig_relay->active_proxy = active_refs.proxy;
        active_refs.proxy = swap_proxy;
        engine_internal::ChainActivePin* swap_pin = active_orig_relay->active_chain_pin;
        active_orig_relay->active_chain_pin = active_refs.pin;
        active_refs.pin = swap_pin;
      }
#endif
    }
#if YUKIIHOOK_ARCH_X64 || YUKIIHOOK_ARCH_X86
    release_orig_relay_refs(active_refs.proxy, active_refs.pin);
#endif
    bool deferred_cb_to_tx = false;
    if (active_tx && tx_ctx != nullptr) {
      retain_symbol_hook(entry);
      tx_ctx->mgr = this;
      tx_ctx->entry = entry;
      tx_ctx->epoch = epoch;
      tx_ctx->resolved_addr = effective_target;
      tx_ctx->orig = orig;
      tx_ctx->direct_h = direct_h;
      tx_ctx->chain_n = chain_n;
      tx_ctx->listener_h = listener_h;
#if YUKIIHOOK_ARCH_X64 || YUKIIHOOK_ARCH_X86
      tx_ctx->orig_relay = active_orig_relay;
      if (tx_ctx->orig_relay != nullptr) {
        tx_ctx->orig_relay->tx_refs.fetch_add(1U, std::memory_order_relaxed);
      }
      const bool attached_user_slots =
          (!has_user_pre_tramp && !has_user_pre_entry)
              ? true
              : attach_tx_extra_pre_slots(
                    direct_h, chain_n, has_user_pre_tramp ? user_pre_tramp_slot : nullptr,
                    prev_user_tramp, has_user_pre_entry ? user_pre_entry_slot : nullptr,
                    prev_user_entry);
#else
      const bool attached_user_slots = true;
#endif
      if (attached_user_slots &&
          register_tx_lifecycle_callback(
              [](void* raw, bool committed) noexcept {
                auto* c = static_cast<SymTxCtx*>(raw);
                CallbackDispatch deferred_cb{};
                if (!committed) {
                  yukiihook_c_hook* to_free = nullptr;
                  yukiihook_c_hook* to_abandon = nullptr;
                  yukiihook_c_chain_node* chain_to_release = nullptr;
                  yukiihook_c_chain_node* chain_to_abandon = nullptr;
                  yukiihook_c_listener* listener_to_abandon = nullptr;
                  {
                    image_provider_detail::AmbientOpScope prov_op_scope;
                    arena::LockGuard<arena::InternalMutex> op_lock(c->mgr->op_mutex_);
                    arena::LockGuard<arena::InternalMutex> st_lock(c->mgr->state_mutex_);
                    yukiihook_c_symbol_hook* e = c->entry;
                    if (!e->abandoned.load(std::memory_order_acquire) && !e->unlinked &&
                        e->state == YUKIIHOOK_C_SYM_STATE_INSTALLED &&
                        e->install_epoch == c->epoch && e->resolved_addr == c->resolved_addr &&
                        e->direct_hook == c->direct_h && e->chain_node == c->chain_n &&
                        e->listener_handle == c->listener_h) {
                      yukiihook_c_hook* dh = e->direct_hook;
                      const bool direct_indet =
                          dh != nullptr && (dh->active || dh->phase != HookPhase::Released);
                      const bool chain_indet = chain_node_is_tx_indeterminate(e->chain_node);
                      const bool listener_indet = listener_is_tx_indeterminate(e->listener_handle);
                      const bool any_indet = direct_indet || chain_indet || listener_indet;
                      if (e->uninstalling) {
                        // Hand off teardown ownership to the in-flight uninstall() call.
                        e->tx_pending = false;
                        e->tx_done_while_uninstalling = true;
                        e->tx_rolled_back_while_uninstalling = true;
                        if (any_indet) e->tx_indeterminate_while_uninstalling = true;
                      } else {
                        e->tx_pending = false;
                        if (direct_indet) {
                          to_abandon = dh;
                        } else {
                          to_free = dh;
                        }
                        if (chain_indet) {
                          chain_to_abandon = e->chain_node;
                        } else {
                          chain_to_release = e->chain_node;
                        }
                        if (listener_indet) {
                          listener_to_abandon = e->listener_handle;
                        }
#if YUKIIHOOK_ARCH_X64 || YUKIIHOOK_ARCH_X86
                        if (e->orig_relay != nullptr) {
                          if (any_indet) {
                            if (__atomic_load_n(&e->orig_relay->target, __ATOMIC_ACQUIRE) !=
                                nullptr) {
                              e->orig_relay->pinned_live = true;
                            }
                          } else if (!e->orig_relay->pinned_live &&
                                     !relay_has_active_calls(e->orig_relay)) {
                            __atomic_store_n(&e->orig_relay->target, nullptr, __ATOMIC_RELEASE);
                          }
                        }
#endif
                        e->direct_hook = nullptr;
                        e->chain_node = nullptr;
                        e->listener_handle = nullptr;
                        e->resolved_addr = nullptr;
                        e->original = nullptr;
                        e->dso_load_bias = 0;
                        e->dso_base = 0;
                        e->dso_end = 0;
                        e->dso_phdr = nullptr;
                        e->dso_phnum = 0;
                        e->dso_image_flags = 0U;
                        e->dso_image_name[0] = '\0';
                        e->instance_token = 0;
                        e->namespace_id = 0;
                        e->phdr_hash = 0ULL;
                        e->have_phdr_hash = false;
                        e->have_vma_id = false;
                        e->target_is_anonymous = false;
                        e->notified_installed = false;
                        e->install_epoch = ++c->mgr->next_install_epoch_;
                        e->last_error = any_indet ? YUKIIHOOK_C_INDETERMINATE : YUKIIHOOK_C_SUCCESS;
                        if (any_indet) {
                          e->state = YUKIIHOOK_C_SYM_STATE_FAILED;
                        } else if ((e->sym_flags & YUKIIHOOK_C_SYM_HOOK_AUTO_REHOOK) != 0U) {
                          e->state = YUKIIHOOK_C_SYM_STATE_PENDING;
                        } else {
                          e->state = YUKIIHOOK_C_SYM_STATE_CANCELLED;
                        }
                        if (any_indet && e->callback != nullptr) {
                          retain_symbol_hook(e);
                          deferred_cb = {e,
                                         e->callback,
                                         e->user_data,
                                         YUKIIHOOK_C_SYM_EVENT_INSTALL_FAILED,
                                         YUKIIHOOK_C_INDETERMINATE,
                                         c->resolved_addr,
                                         nullptr};
                        }
                      }
                    }
                  }
                  if (chain_to_abandon != nullptr) abandon_chain_node(chain_to_abandon);
                  if (chain_to_release != nullptr) detach_unmapped_chain_node(chain_to_release);
                  if (listener_to_abandon != nullptr) abandon_listener(listener_to_abandon);
                  if (to_abandon != nullptr) abandon_direct(to_abandon);
                  if (to_free != nullptr) free_hook_handle(to_free);
                } else {
                  yukiihook_c_hook* to_abandon = nullptr;
                  yukiihook_c_chain_node* chain_to_abandon = nullptr;
                  yukiihook_c_listener* listener_to_abandon = nullptr;
                  {
                    image_provider_detail::AmbientOpScope prov_op_scope;
                    arena::LockGuard<arena::InternalMutex> op_lock(c->mgr->op_mutex_);
                    arena::LockGuard<arena::InternalMutex> st_lock(c->mgr->state_mutex_);
                    yukiihook_c_symbol_hook* e = c->entry;
                    if (!e->abandoned.load(std::memory_order_acquire) && !e->unlinked &&
                        e->state == YUKIIHOOK_C_SYM_STATE_INSTALLED &&
                        e->install_epoch == c->epoch && e->resolved_addr == c->resolved_addr &&
                        e->direct_hook == c->direct_h && e->chain_node == c->chain_n &&
                        e->listener_handle == c->listener_h) {
                      const bool direct_indet =
                          c->direct_h != nullptr && c->direct_h->phase == HookPhase::Indeterminate;
                      const bool chain_indet = chain_node_is_tx_indeterminate(e->chain_node);
                      const bool listener_indet = listener_is_tx_indeterminate(e->listener_handle);
                      const bool any_indet = direct_indet || chain_indet || listener_indet;
                      if (e->uninstalling) {
                        e->tx_pending = false;
                        e->tx_done_while_uninstalling = true;
                        if (any_indet) e->tx_indeterminate_while_uninstalling = true;
                      } else if (any_indet) {
                        e->tx_pending = false;
#if YUKIIHOOK_ARCH_X64 || YUKIIHOOK_ARCH_X86
                        if (e->orig_relay != nullptr &&
                            __atomic_load_n(&e->orig_relay->target, __ATOMIC_ACQUIRE) != nullptr) {
                          e->orig_relay->pinned_live = true;
                        }
#endif
                        to_abandon = e->direct_hook;
                        chain_to_abandon = e->chain_node;
                        listener_to_abandon = e->listener_handle;
                        e->direct_hook = nullptr;
                        e->chain_node = nullptr;
                        e->listener_handle = nullptr;
                        e->original = nullptr;
                        e->notified_installed = false;
                        e->last_error = YUKIIHOOK_C_INDETERMINATE;
                        e->state = YUKIIHOOK_C_SYM_STATE_FAILED;
                        if (e->callback != nullptr) {
                          retain_symbol_hook(e);
                          deferred_cb = {e,
                                         e->callback,
                                         e->user_data,
                                         YUKIIHOOK_C_SYM_EVENT_INSTALL_FAILED,
                                         YUKIIHOOK_C_INDETERMINATE,
                                         c->resolved_addr,
                                         nullptr};
                        }
                      } else {
                        e->tx_pending = false;
                        e->notified_installed = true;
                        if (e->callback != nullptr) {
                          retain_symbol_hook(e);
                          const uint64_t cb_epoch =
                              register_pending_installed_cb(e, raw_sys::sys_gettid());
                          deferred_cb = {e,
                                         e->callback,
                                         e->user_data,
                                         YUKIIHOOK_C_SYM_EVENT_INSTALLED,
                                         YUKIIHOOK_C_SUCCESS,
                                         c->resolved_addr,
                                         c->orig,
                                         cb_epoch};
                        }
                      }
                    }
                  }
                  if (chain_to_abandon != nullptr) abandon_chain_node(chain_to_abandon);
                  if (listener_to_abandon != nullptr) abandon_listener(listener_to_abandon);
                  if (to_abandon != nullptr) abandon_direct(to_abandon);
                }
                invoke_and_release_callback(deferred_cb);
#if YUKIIHOOK_ARCH_X64 || YUKIIHOOK_ARCH_X86
                if (c->orig_relay != nullptr) {
                  c->orig_relay->tx_refs.fetch_sub(1U, std::memory_order_acq_rel);
                }
#endif
                release_symbol_hook(c->entry);
                arena::free_obj(c);
              },
              tx_ctx)) {
        deferred_cb_to_tx = true;
      } else {
#if YUKIIHOOK_ARCH_X64 || YUKIIHOOK_ARCH_X86
        if (tx_ctx->orig_relay != nullptr) {
          tx_ctx->orig_relay->tx_refs.fetch_sub(1U, std::memory_order_acq_rel);
        }
#endif
        release_symbol_hook(entry);
        arena::free_obj(tx_ctx);
        (void)teardown_installed_entry_locked(entry, true, YUKIIHOOK_C_UNHOOK_RESTORE_BYTES);
        {
          arena::LockGuard<arena::InternalMutex> st_lock(state_mutex_);
          entry->resolved_addr = effective_target;
          entry->original = nullptr;
#if YUKIIHOOK_ARCH_X64 || YUKIIHOOK_ARCH_X86
          if (!attached_user_slots) {
            if (has_user_pre_tramp && user_pre_tramp_slot != nullptr) {
              __atomic_store_n(user_pre_tramp_slot, prev_user_tramp, __ATOMIC_RELEASE);
            }
            if (has_user_pre_entry && user_pre_entry_slot != nullptr) {
              __atomic_store_n(user_pre_entry_slot, prev_user_entry, __ATOMIC_RELEASE);
            }
          }
          if (entry->orig_relay != nullptr && !entry->orig_relay->pinned_live &&
              !relay_has_active_calls(entry->orig_relay)) {
            __atomic_store_n(&entry->orig_relay->target, nullptr, __ATOMIC_RELEASE);
          }
#endif
          entry->notified_installed = false;
          entry->tx_pending = false;
          entry->last_error = YUKIIHOOK_C_OUT_OF_MEMORY;
          entry->state = YUKIIHOOK_C_SYM_STATE_FAILED;
        }
        if (eff_req_out != nullptr) *eff_req_out = {};
        if (cb_out != nullptr && entry->callback != nullptr) {
          if (cb_out->handle != nullptr) release_symbol_hook(cb_out->handle);
          retain_symbol_hook(entry);
          *cb_out = {entry,
                     entry->callback,
                     entry->user_data,
                     YUKIIHOOK_C_SYM_EVENT_INSTALL_FAILED,
                     YUKIIHOOK_C_OUT_OF_MEMORY,
                     effective_target,
                     nullptr};
        }
        return YUKIIHOOK_C_OUT_OF_MEMORY;
      }
    }
    if (!suppress_installed_cb && !deferred_cb_to_tx && cb_out != nullptr &&
        entry->callback != nullptr) {
      release_callback_dispatch(*cb_out);
      retain_symbol_hook(entry);
      const uint64_t cb_epoch = register_pending_installed_cb(entry, raw_sys::sys_gettid());
      *cb_out = {entry,
                 entry->callback,
                 entry->user_data,
                 YUKIIHOOK_C_SYM_EVENT_INSTALLED,
                 YUKIIHOOK_C_SUCCESS,
                 effective_target,
                 orig,
                 cb_epoch};
    }
  } else {
    if (tx_ctx != nullptr) arena::free_obj(tx_ctx);
#if defined(__x86_64__) || defined(__i386__)
    constexpr size_t kMinExecProbe = 1U;
#else
    constexpr size_t kMinExecProbe = 2U;
#endif
    const bool unmapped_mid_install =
        rc != YUKIIHOOK_C_INDETERMINATE && rc != YUKIIHOOK_C_UNSUPPORTED_ARCHITECTURE &&
        (entry->sym_flags & YUKIIHOOK_C_SYM_HOOK_AUTO_REHOOK) != 0U &&
        !bounds_detail::exec_addr_readable(
            clean_code_address(reinterpret_cast<uintptr_t>(effective_target)), kMinExecProbe);
    if (unmapped_mid_install) {
      arena::LockGuard<arena::InternalMutex> st_lock(state_mutex_);
      clear_entry_inactive_metadata_locked(entry);
      entry->direct_hook = nullptr;
      entry->chain_node = nullptr;
      entry->listener_handle = nullptr;
      entry->resolved_addr = nullptr;
      entry->last_error = YUKIIHOOK_C_SUCCESS;
      entry->state = YUKIIHOOK_C_SYM_STATE_PENDING;
      return YUKIIHOOK_C_SUCCESS;
    }
    {
      arena::LockGuard<arena::InternalMutex> st_lock(state_mutex_);
      clear_entry_inactive_metadata_locked(entry);
      entry->direct_hook = nullptr;
      entry->chain_node = nullptr;
      entry->listener_handle = nullptr;
      entry->resolved_addr = effective_target;
      entry->last_error = rc;
      entry->state = YUKIIHOOK_C_SYM_STATE_FAILED;
    }
    if (cb_out != nullptr && entry->callback != nullptr) {
      if (cb_out->handle != nullptr) release_symbol_hook(cb_out->handle);
      retain_symbol_hook(entry);
      *cb_out = {entry, entry->callback,  entry->user_data, YUKIIHOOK_C_SYM_EVENT_INSTALL_FAILED,
                 rc,    effective_target, nullptr};
    }
  }
  return rc;
}

void SymbolHookManager::sanitize_after_fork_child(pid_t parent_tid, pid_t child_tid) noexcept {
  sync_sys_mutex_.reset_after_fork();
  op_mutex_.reset_after_fork();
  state_mutex_.reset_after_fork();
#if YUKIIHOOK_ARCH_X64 || YUKIIHOOK_ARCH_X86
  retired_relay_mutex_.reset_after_fork();
#endif
  monitor_operation_ = false;
  for (yukiihook_c_symbol_hook* e = entries_; e != nullptr; e = e->next) {
    e->uninstalling = false;
    clear_installing_state_locked(e);
    e->suppress_rehook_count = 0U;
#if YUKIIHOOK_ARCH_X64 || YUKIIHOOK_ARCH_X86
    if (e->orig_relay != nullptr) {
      engine_internal::reset_proxy_fork_counts(e->orig_relay->active_proxy);
      engine_internal::reset_chain_pin_fork_counts(e->orig_relay->active_chain_pin);
    }
#endif
    e->cb_mutex.reset_after_fork();
    ActiveObserverCall** pp = &e->active_calls;
    while (*pp != nullptr) {
      if (parent_tid > 0 && (*pp)->tid == parent_tid) {
        (*pp)->tid = child_tid;
        pp = &(*pp)->next;
      } else {
        *pp = (*pp)->next;
      }
    }
    uint32_t surviving_pending = 0U;
    size_t out_inline = 0U;
    for (size_t i = 0U; i != e->pending_installed_inline_count; ++i) {
      if (parent_tid > 0 && e->pending_installed_items[i].tid == parent_tid) {
        e->pending_installed_items[i].tid = child_tid;
        e->pending_installed_items[i].suppressed = false;
        e->pending_installed_items[out_inline++] = e->pending_installed_items[i];
        ++surviving_pending;
      }
    }
    for (size_t i = out_inline; i != yukiihook_c_symbol_hook::kInlinePendingInstalled; ++i) {
      e->pending_installed_items[i] = {};
    }
    e->pending_installed_inline_count = out_inline;
    PendingInstalledOverflow** opp = &e->pending_installed_overflow;
    while (*opp != nullptr) {
      if (parent_tid > 0 && (*opp)->item.tid == parent_tid) {
        (*opp)->item.tid = child_tid;
        (*opp)->item.suppressed = false;
        ++surviving_pending;
        opp = &(*opp)->next;
      } else {
        PendingInstalledOverflow* dead = *opp;
        *opp = dead->next;
        dead->next = dead_fork_overflows_;
        dead_fork_overflows_ = dead;
      }
    }
    e->pending_installed_untracked = 0U;
    e->pending_installed_cbs.store(surviving_pending, std::memory_order_release);
  }
  for (yukiihook_c_image_observer* o = observers_; o != nullptr; o = o->next) {
    o->cb_mutex.reset_after_fork();
    ActiveObserverCall** pp = &o->active_calls;
    while (*pp != nullptr) {
      if (parent_tid > 0 && (*pp)->tid == parent_tid) {
        (*pp)->tid = child_tid;
        pp = &(*pp)->next;
      } else {
        *pp = (*pp)->next;
      }
    }
  }
#if YUKIIHOOK_ARCH_X64 || YUKIIHOOK_ARCH_X86
  for (SymOrigRelay* r = retired_relays_; r != nullptr; r = r->retired_next) {
    engine_internal::reset_proxy_fork_counts(r->active_proxy);
    engine_internal::reset_chain_pin_fork_counts(r->active_chain_pin);
  }
#endif
}

[[nodiscard]] bool SymbolHookManager::has_deferred_fork_overflows() const noexcept {
  return dead_fork_overflows_ != nullptr;
}

void SymbolHookManager::drain_deferred_fork_overflows() noexcept {
  PendingInstalledOverflow* cur =
      __atomic_exchange_n(&dead_fork_overflows_, nullptr, __ATOMIC_ACQ_REL);
  while (cur != nullptr) {
    PendingInstalledOverflow* next = cur->next;
    arena::free_obj(cur);
    cur = next;
  }
}

#if YUKIIHOOK_ARCH_X64 || YUKIIHOOK_ARCH_X86
int32_t SymbolHookManager::ensure_orig_relay(yukiihook_c_symbol_hook* entry,
                                             SymOrigRelay** out_relay) noexcept {
  if (out_relay == nullptr) return YUKIIHOOK_C_INVALID_ARGUMENT;
  {
    arena::LockGuard<arena::InternalMutex> st_lock(state_mutex_);
    if (entry->orig_relay != nullptr) {
      *out_relay = entry->orig_relay;
      return YUKIIHOOK_C_SUCCESS;
    }
  }
  auto* relay = arena::alloc_obj<SymOrigRelay>();
  if (relay == nullptr) return YUKIIHOOK_C_OUT_OF_MEMORY;
  auto slot = island_pool().alloc_any(
      PROT_READ | PROT_EXEC, [](uintptr_t) noexcept { return true; },
      !symbol_monitor_active_on_current_thread(), 0);
  if (!slot) {
    arena::free_obj(relay);
    return YUKIIHOOK_C_NO_TRAMPOLINE_MAPPING;
  }
  const uintptr_t slot_addr = reinterpret_cast<uintptr_t>(&relay->target);
#if YUKIIHOOK_ARCH_X64
  uint8_t stub[18]{0xf3U, 0x0fU, 0x1eU, 0xfaU, 0x49U, 0xbbU};
  const uint64_t val64 = static_cast<uint64_t>(slot_addr);
  for (size_t i = 0U; i != 8U; ++i)
    stub[6U + i] = static_cast<uint8_t>((val64 >> (i * 8U)) & 0xffU);
  stub[14] = 0x3eU;
  stub[15] = 0x41U;
  stub[16] = 0xffU;
  stub[17] = 0x23U;
#else
  uint8_t stub[11]{0xf3U, 0x0fU, 0x1eU, 0xfbU, 0x3eU, 0xffU, 0x25U};
  const uint32_t val32 = static_cast<uint32_t>(slot_addr);
  for (size_t i = 0U; i != 4U; ++i)
    stub[7U + i] = static_cast<uint8_t>((val32 >> (i * 8U)) & 0xffU);
#endif
  bool indeterminate = false;
  if (!island_pool().commit_slot(slot, stub, sizeof(stub), &indeterminate)) {
    if (indeterminate) {
      arena::mark_bypassed_pinned(relay);
      void* dead_code = slot.release(&relay->pooled, &relay->pool_gen);
      relay->code = dead_code;
      island_pool().set_slot_bypassed_expected(dead_code, relay->pooled, relay->pool_gen, true);
      return YUKIIHOOK_C_INDETERMINATE;
    }
    arena::free_obj(relay);
    return YUKIIHOOK_C_NO_TRAMPOLINE_MAPPING;
  }
  relay->code = slot.release(&relay->pooled, &relay->pool_gen);
  arena::LockGuard<arena::InternalMutex> st_lock(state_mutex_);
  entry->orig_relay = relay;
  *out_relay = relay;
  return YUKIIHOOK_C_SUCCESS;
}

void SymbolHookManager::retire_orig_relay(SymOrigRelay* relay, bool abandoned_live) noexcept {
  if (relay == nullptr) return;
  if ((abandoned_live || relay->pinned_live) &&
      __atomic_load_n(&relay->target, __ATOMIC_ACQUIRE) != nullptr) {
    release_orig_relay_refs(relay->active_proxy, relay->active_chain_pin);
    arena::mark_bypassed_pinned(relay);
    if (relay->code != nullptr) {
      island_pool().set_slot_bypassed_expected(relay->code, relay->pooled, relay->pool_gen, true);
    }
    return;
  }
  if (relay->active_proxy == nullptr && relay->active_chain_pin == nullptr) {
    __atomic_store_n(&relay->target, nullptr, __ATOMIC_RELEASE);
  }
  relay->retired_ready_ns = alloc_detail::ready_ns_after(alloc_detail::current_reclaim_grace_ns());
  arena::LockGuard<arena::InternalMutex> lock(retired_relay_mutex_);
  relay->retired_next = retired_relays_;
  retired_relays_ = relay;
}

void SymbolHookManager::drain_orig_relays(bool force) noexcept {
  if (alloc_detail::current_reclaim_mode() == YUKIIHOOK_C_RECLAIM_NEVER) return;
  const uint64_t now = raw_sys::sys_clock_monotonic_ns();
  for (;;) {
    SymOrigRelay* candidate = nullptr;
    {
      arena::LockGuard<arena::InternalMutex> lock(retired_relay_mutex_);
      SymOrigRelay** pp = &retired_relays_;
      while (*pp != nullptr) {
        SymOrigRelay* cur = *pp;
        if (cur->tx_refs.load(std::memory_order_acquire) == 0U && !relay_has_active_calls(cur) &&
            (force || now >= cur->retired_ready_ns)) {
          *pp = cur->retired_next;
          cur->retired_next = nullptr;
          candidate = cur;
          break;
        }
        pp = &cur->retired_next;
      }
    }
    if (candidate == nullptr) break;
    __atomic_store_n(&candidate->target, nullptr, __ATOMIC_RELEASE);
    bool busy = false;
    if (candidate->code != nullptr && !single_threaded_process() && !is_thread_batch_quiesced()) {
      const uintptr_t begin = reinterpret_cast<uintptr_t>(candidate->code);
      const uintptr_t end = begin + (YUKIIHOOK_ARCH_X64 ? 18U : 11U);
      quiesce_detail::GuardRange range{begin, end, 0U, 0U, nullptr, 0U, false};
      acquire_userspace_patch_lock();
      QuiesceGuard guard;
      busy = !guard.acquire_batch(&range, 1U);
      guard.release();
      release_userspace_patch_lock();
    }
    if (busy) {
      candidate->retired_ready_ns =
          alloc_detail::ready_ns_after(alloc_detail::current_reclaim_grace_ns());
      arena::LockGuard<arena::InternalMutex> lock(retired_relay_mutex_);
      candidate->retired_next = retired_relays_;
      retired_relays_ = candidate;
      break;
    }
    release_orig_relay_refs(candidate->active_proxy, candidate->active_chain_pin);
    if (candidate->code != nullptr) {
      island_pool().release_slot_expected(candidate->code, candidate->pooled, candidate->pool_gen);
      candidate->code = nullptr;
    }
    arena::free_obj(candidate);
  }
}

void retire_symbol_orig_relay(SymOrigRelay* relay, bool abandoned_live) noexcept {
  symbol_manager().retire_orig_relay(relay, abandoned_live);
}
#endif

}  // namespace yukiihook::detail::symbol_internal

namespace yukiihook::detail {

int32_t symbol_hook_install(const char* lib_name, const char* sym_name, void* replacement,
                            const yukiihook_c_symbol_hook_options* options, void** out_original,
                            yukiihook_c_symbol_hook** out_handle, uintptr_t caller_pc) noexcept {
  return symbol_internal::symbol_manager().install(lib_name, sym_name, replacement, options,
                                                   out_original, out_handle, caller_pc);
}

int32_t symbol_hook_install_closure(const char* lib_name, const char* sym_name, void* replacement,
                                    void* hook_user_data,
                                    const yukiihook_c_symbol_hook_options* options,
                                    void** out_original, yukiihook_c_symbol_hook** out_handle,
                                    uintptr_t caller_pc) noexcept {
  return symbol_internal::symbol_manager().install_closure(lib_name, sym_name, replacement,
                                                           hook_user_data, options, out_original,
                                                           out_handle, caller_pc);
}

int32_t symbol_attach(const char* lib_name, const char* sym_name,
                      const yukiihook_c_invocation_listener* listener,
                      const yukiihook_c_symbol_hook_options* options,
                      yukiihook_c_symbol_hook** out_handle, uintptr_t caller_pc) noexcept {
  return symbol_internal::symbol_manager().attach(lib_name, sym_name, listener, options, out_handle,
                                                  caller_pc);
}

int32_t symbol_instrument(const char* lib_name, const char* sym_name, size_t offset_bytes,
                          yukiihook_c_instrument_fn callback, void* instrument_user_data,
                          const yukiihook_c_symbol_hook_options* options,
                          yukiihook_c_symbol_hook** out_handle, uintptr_t caller_pc) noexcept {
  return symbol_internal::symbol_manager().instrument(lib_name, sym_name, offset_bytes, callback,
                                                      instrument_user_data, options, out_handle,
                                                      caller_pc);
}

int32_t symbol_hook_uninstall(yukiihook_c_symbol_hook* handle, uint32_t unhook_mode,
                              uintptr_t caller_pc) noexcept {
  return symbol_internal::symbol_manager().uninstall(handle, unhook_mode, caller_pc);
}

namespace {
std::atomic<yukiihook_c_symbol_hook*> g_deferred_abandon_sym_hooks{nullptr};
}  // namespace

void symbol_hook_abandon(yukiihook_c_symbol_hook* handle) noexcept {
  symbol_internal::symbol_manager().abandon(handle);
}

void enqueue_deferred_abandon_symbol_hook(yukiihook_c_symbol_hook* handle) noexcept {
  if (handle == nullptr) return;
  handle->abandoned.store(true, std::memory_order_release);
  handle->cb_disarmed.store(true, std::memory_order_release);
  if (handle->deferred_abandon_queued.exchange(true, std::memory_order_acq_rel)) return;
  symbol_internal::retain_symbol_hook(handle);
  yukiihook_c_symbol_hook* head = g_deferred_abandon_sym_hooks.load(std::memory_order_relaxed);
  do {
    handle->deferred_abandon_next = head;
  } while (!g_deferred_abandon_sym_hooks.compare_exchange_weak(
      head, handle, std::memory_order_release, std::memory_order_relaxed));
}

bool has_deferred_abandon_symbol_hooks() noexcept {
  return g_deferred_abandon_sym_hooks.load(std::memory_order_acquire) != nullptr;
}

void drain_deferred_abandon_symbol_hooks() noexcept {
  yukiihook_c_symbol_hook* cur =
      g_deferred_abandon_sym_hooks.exchange(nullptr, std::memory_order_acq_rel);
  while (cur != nullptr) {
    yukiihook_c_symbol_hook* next = cur->deferred_abandon_next;
    cur->deferred_abandon_next = nullptr;
    symbol_internal::symbol_manager().abandon(cur);
    symbol_internal::release_symbol_hook(cur);
    cur = next;
  }
}

int32_t symbol_hook_status_query(const yukiihook_c_symbol_hook* handle,
                                 yukiihook_c_symbol_hook_status* out_status) noexcept {
  return symbol_internal::symbol_manager().status_query(handle, out_status);
}

bool symbol_hook_is_idle() noexcept { return symbol_internal::symbol_manager().idle(); }

int32_t symbol_hook_prepare_trim_idle() noexcept {
  drain_deferred_abandon_symbol_hooks();
  return symbol_internal::symbol_manager().prepare_trim_idle();
}

int32_t symbol_hook_trim_idle_tls(bool single_threaded) noexcept {
  if (!symbol_internal::linker_monitor_trim_idle_tables(single_threaded)) {
    return YUKIIHOOK_C_CONCURRENT_UNSAFE;
  }
#if defined(__ANDROID__) && YUKIIHOOK_ARCH_SUPPORTED
  if (!symbol_internal::trim_all_deferred_cbs_tables(single_threaded)) {
    return YUKIIHOOK_C_CONCURRENT_UNSAFE;
  }
#endif
  return YUKIIHOOK_C_SUCCESS;
}

bool symbol_hook_sanitize_after_fork_child(pid_t parent_tid, pid_t child_tid) noexcept {
  symbol_internal::linker_monitor_sanitize_after_fork_child(parent_tid, child_tid);
#if defined(__ANDROID__) && YUKIIHOOK_ARCH_SUPPORTED
  symbol_internal::sanitize_all_deferred_cbs_after_fork_child(parent_tid);
#endif
  symbol_internal::symbol_manager().sanitize_after_fork_child(parent_tid, child_tid);
  return symbol_internal::symbol_manager().has_deferred_fork_overflows();
}

void symbol_hook_drain_deferred_fork_cleanup() noexcept {
  symbol_internal::symbol_manager().drain_deferred_fork_overflows();
}

void drain_symbol_orig_relays(bool force) noexcept {
#if YUKIIHOOK_ARCH_X64 || YUKIIHOOK_ARCH_X86
  symbol_internal::symbol_manager().drain_orig_relays(force);
#else
  (void)force;
#endif
}

}  // namespace yukiihook::detail

#pragma GCC visibility pop

#endif  // YUKIIHOOK_ENABLE_SYMBOL_HOOK
