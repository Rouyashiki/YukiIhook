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
#include "internal/raw_sys.hpp"
#include "internal/recorder.hpp"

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

#if defined(__ANDROID__) && (defined(__aarch64__) || defined(__arm__))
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

#if defined(__ANDROID__) && (defined(__aarch64__) || defined(__arm__))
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
  if (options != nullptr) {
    constexpr size_t kV1BaseSymOpts = offsetof(yukiihook_c_symbol_hook_options, sym_version);
    if ((options->struct_size == kV1BaseSymOpts ||
         options->struct_size == sizeof(yukiihook_c_symbol_hook_options)) &&
        options->install_options != nullptr) {
      const yukiihook_c_install_options* iopts = options->install_options;
      constexpr size_t kV1BaseOpts = offsetof(yukiihook_c_install_options, diagnostics);
      if (iopts->struct_size == sizeof(yukiihook_c_install_options) ||
          iopts->struct_size == kV1BaseOpts) {
        if (iopts->struct_size == sizeof(yukiihook_c_install_options) &&
            iopts->diagnostics != nullptr &&
            iopts->diagnostics->struct_size == sizeof(yukiihook_c_install_diagnostics)) {
          early_diag = iopts->diagnostics;
        }
        if (out_original != nullptr && (iopts->pre_publish_trampoline_slot == out_original ||
                                        iopts->pre_publish_entry_slot == out_original)) {
          preserve_out_original = true;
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
  if (kind == SymHookKind::kAttach) {
    if (listener == nullptr) {
      return fail_validate(YUKIIHOOK_C_NULL_POINTER, early_diag);
    }
    constexpr size_t kListenerSizeV1Base = offsetof(yukiihook_c_invocation_listener, target_tid);
    constexpr uint32_t kKnownListenerFlags = YUKIIHOOK_C_LISTENER_NO_SIMD |
                                             YUKIIHOOK_C_LISTENER_UNIGNORABLE |
                                             YUKIIHOOK_C_LISTENER_FILTER_TID;
    const bool valid_sz =
        listener->struct_size == kListenerSizeV1Base || listener->struct_size == sizeof(*listener);
    const bool valid_flags = (listener->flags & ~kKnownListenerFlags) == 0U;
    bool valid_ext = true;
    if ((listener->flags & YUKIIHOOK_C_LISTENER_FILTER_TID) != 0U) {
      valid_ext = listener->struct_size >= sizeof(*listener) && listener->target_tid > 0 &&
                  listener->reserved == 0U;
    } else if (listener->struct_size >= sizeof(*listener)) {
      valid_ext = listener->target_tid == 0 && listener->reserved == 0U;
    }
    if (!valid_sz || !valid_flags || !valid_ext ||
        (listener->on_enter == nullptr && listener->on_leave == nullptr)) {
      return fail_validate(YUKIIHOOK_C_INVALID_ARGUMENT, early_diag);
    }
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
    constexpr size_t kV1BaseSymOpts = offsetof(yukiihook_c_symbol_hook_options, sym_version);
    if (options->struct_size != kV1BaseSymOpts &&
        options->struct_size != sizeof(yukiihook_c_symbol_hook_options)) {
      return fail_validate(YUKIIHOOK_C_INVALID_ARGUMENT, nullptr);
    }
    constexpr uint32_t kKnownSymFlags =
        YUKIIHOOK_C_SYM_HOOK_CHAIN | YUKIIHOOK_C_SYM_HOOK_AUTO_REHOOK;
    if ((options->flags & ~kKnownSymFlags) != 0U) {
      return fail_validate(YUKIIHOOK_C_INVALID_ARGUMENT, early_diag);
    }
    if ((kind == SymHookKind::kAttach || kind == SymHookKind::kInstrument) &&
        (options->flags & YUKIIHOOK_C_SYM_HOOK_CHAIN) != 0U) {
      return fail_validate(YUKIIHOOK_C_INVALID_ARGUMENT, early_diag);
    }
    sym_flags = options->flags;
    install_opts = options->install_options;
    callback = options->callback;
    user_data = options->user_data;
    if (options->struct_size >= sizeof(yukiihook_c_symbol_hook_options)) {
      if (options->reserved != 0U ||
          (options->resolve_flags & ~elf_sym::kAllKnownResolveFlags) != 0U) {
        return fail_validate(YUKIIHOOK_C_INVALID_ARGUMENT, early_diag);
      }
      if (options->resolve_flags != 0U) {
        resolve_flags = options->resolve_flags;
        if ((resolve_flags & elf_sym::kAllResolveSourcesMask) == 0U) {
          resolve_flags |= YUKIIHOOK_C_RESOLVE_DEFAULT;
        }
      }
      if (options->sym_version != nullptr && options->sym_version[0] != '\0') {
        if (strlen(options->sym_version) >= 64U) {
          return fail_validate(YUKIIHOOK_C_INVALID_ARGUMENT, early_diag);
        }
        sym_version = options->sym_version;
      }
    }
  }

  yukiihook_c_install_diagnostics* caller_diag = nullptr;
  if (install_opts != nullptr) {
    constexpr size_t kV1BaseOpts = offsetof(yukiihook_c_install_options, diagnostics);
    if (install_opts->struct_size != kV1BaseOpts &&
        install_opts->struct_size != sizeof(yukiihook_c_install_options)) {
      return fail_validate(YUKIIHOOK_C_INVALID_ARGUMENT, nullptr);
    }
    if (install_opts->struct_size >= sizeof(yukiihook_c_install_options) &&
        install_opts->diagnostics != nullptr) {
      if (install_opts->diagnostics->struct_size != sizeof(yukiihook_c_install_diagnostics)) {
        return fail_validate(YUKIIHOOK_C_INVALID_ARGUMENT, nullptr);
      }
      caller_diag = install_opts->diagnostics;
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
    if ((install_opts->flags & ~kKnownInstallFlags) != 0U ||
        (install_opts->max_patch_size != 0U && install_opts->max_patch_size < kMinPatchSize) ||
        (kind != SymHookKind::kInstrument &&
         (install_opts->flags & YUKIIHOOK_C_INSTALL_INSTRUMENT_NO_SIMD) != 0U) ||
        ((install_opts->flags & YUKIIHOOK_C_INSTALL_CHAIN_APPEND) != 0U &&
         (sym_flags & YUKIIHOOK_C_SYM_HOOK_CHAIN) == 0U)) {
      return fail_validate(YUKIIHOOK_C_INVALID_ARGUMENT, caller_diag);
    }
    if (install_opts->backend_override != nullptr) {
      yukiihook_c_patch_backend resolved_backend{};
      const int32_t brc = resolve_backend(install_opts->backend_override, &resolved_backend);
      if (brc != YUKIIHOOK_C_SUCCESS) {
        return fail_validate(brc, caller_diag);
      }
    }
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
  if (listener != nullptr) {
    entry->saved_listener = {};
    memcpy(&entry->saved_listener, listener, listener->struct_size);
    entry->saved_listener.struct_size = sizeof(yukiihook_c_invocation_listener);
  }
  entry->instrument_fn = instrument_fn;
  entry->sym_flags = sym_flags;
  entry->callback = callback;
  entry->user_data = user_data;
  if (install_opts != nullptr) {
    entry->saved_install_opts = {};
    memcpy(&entry->saved_install_opts, install_opts, install_opts->struct_size);
    entry->saved_install_opts.struct_size = sizeof(yukiihook_c_install_options);
    entry->saved_install_opts.diagnostics = nullptr;
    if (install_opts->backend_override != nullptr) {
      const uint32_t bsz = install_opts->backend_override->struct_size;
      entry->saved_backend_override = {};
      memcpy(&entry->saved_backend_override, install_opts->backend_override, bsz);
      entry->saved_backend_override.struct_size = sizeof(yukiihook_c_patch_backend);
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

#if defined(__aarch64__) || defined(__arm__)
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
          if (cur->uninstalling) return YUKIIHOOK_C_CONCURRENT_UNSAFE;
          target_id = cur->id;
          if (armed_suppress_id == 0U) {
            ++cur->suppress_rehook_count;
            armed_suppress_id = cur->id;
          }
          if (cur->state == YUKIIHOOK_C_SYM_STATE_INSTALLED) {
            was_installed = true;
            mapped_check = {cur->id,
                            cur->resolved_addr,
                            cur->dso_base,
                            cur->dso_end,
                            cur->dso_phdr,
                            cur->dso_phnum,
                            cur->instance_token,
                            cur->namespace_id,
                            cur->target_is_anonymous,
                            false};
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
        if (cur->uninstalling) {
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
            unlink_entry_locked(cur);
            armed_suppress_id = 0U;
          } else {
            arena::LockGuard<arena::InternalMutex> st_lock(state_mutex_);
            cur->uninstalling = true;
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
        if (tx_done && tx_indeterminate && rc != YUKIIHOOK_C_SUCCESS) {
          if ((live_sym_flags & YUKIIHOOK_C_SYM_HOOK_CHAIN) != 0U &&
              (rc == YUKIIHOOK_C_INDETERMINATE || rc == YUKIIHOOK_C_NOT_FOUND)) {
            // chain_hook_uninstall_node already released cur->chain_node.
            cur->chain_node = nullptr;
          }
          abandon_inner_handles_locked(cur);
          unlink_entry_locked(cur);
          rc = YUKIIHOOK_C_INDETERMINATE;
        } else if (tx_done && tx_rolled_back && rc != YUKIIHOOK_C_SUCCESS) {
          if (live_kind == SymHookKind::kAttach) {
            cur->listener_handle = nullptr;
          } else if ((live_sym_flags & YUKIIHOOK_C_SYM_HOOK_CHAIN) != 0U) {
            if (cur->chain_node != nullptr &&
                (rc == YUKIIHOOK_C_CONCURRENT_UNSAFE || rc == YUKIIHOOK_C_PATCH_REJECTED)) {
              detach_unmapped_chain_node(cur->chain_node);
            }
            cur->chain_node = nullptr;
          } else if (cur->direct_hook != nullptr) {
            if (cur->direct_hook->active || cur->direct_hook->phase != HookPhase::Released) {
              abandon_direct(cur->direct_hook);
            } else {
              free_hook_handle(cur->direct_hook);
            }
            cur->direct_hook = nullptr;
          }
          unlink_entry_locked(cur);
          rc = YUKIIHOOK_C_SUCCESS;
        } else if (rc == YUKIIHOOK_C_CONCURRENT_UNSAFE || rc == YUKIIHOOK_C_PATCH_REJECTED) {
          if (cur->abandoned.load(std::memory_order_acquire)) {
            abandon_inner_handles_locked(cur);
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
            if (rc == YUKIIHOOK_C_SUCCESS) {
              free_hook_handle(cur->direct_hook);
            } else {
              abandon_direct(cur->direct_hook);
            }
            cur->direct_hook = nullptr;
          }
          unlink_entry_locked(cur);
        }
      }
    }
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
  bool unlinked_here = false;
  bool drain_concurrent_uninstall = false;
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
    {
      arena::LockGuard<arena::InternalMutex> cb_lock(cur->cb_mutex);
      cur->cb_disarmed.store(true, std::memory_order_release);
    }
    {
      arena::LockGuard<arena::InternalMutex> st_lock(state_mutex_);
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
    if (!drain_concurrent_uninstall) {
      abandon_inner_handles_locked(cur);
      unlink_entry_locked(cur);
      unlinked_here = true;
    }
  }
  if (drain_concurrent_uninstall) {
    drain_entry_observer_calls(handle);
    release_symbol_hook(handle);
  } else if (unlinked_here) {
    drain_entry_observer_calls(handle);
    release_symbol_hook(handle);
  }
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
  arena::LockGuard<arena::InternalMutex> st_lock(state_mutex_);
  return entries_ == nullptr && observers_ == nullptr && !monitor_initialized_;
}

[[nodiscard]] int32_t SymbolHookManager::prepare_trim_idle() noexcept {
  drain_deferred_fork_overflows();
  bool need_shutdown = false;
  {
    arena::LockGuard<arena::InternalMutex> st_lock(state_mutex_);
    if (entries_ != nullptr || observers_ != nullptr) {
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
  arena::LockGuard<arena::InternalMutex> st_lock(state_mutex_);
  if (entries_ != nullptr || observers_ != nullptr) {
    return YUKIIHOOK_C_INVALID_ARGUMENT;
  }
  if (monitor_initialized_ || seen_sys_images_ != nullptr) {
    return YUKIIHOOK_C_CONCURRENT_UNSAFE;
  }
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
      const uintptr_t addr =
          strip_pac_insn_ptr(reinterpret_cast<uintptr_t>(e.resolved_addr)) & ~uintptr_t{1};
      return addr >= view.mapping_start && addr < view_end;
    }
  }
  return false;
}

[[nodiscard]] bool SymbolHookManager::reset_entry_on_unload(yukiihook_c_symbol_hook* e) noexcept {
  arena::LockGuard<arena::InternalMutex> st_lock(state_mutex_);
  const bool was_notified = e->notified_installed;
  e->notified_installed = false;
  e->install_epoch = ++next_install_epoch_;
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
  e->vma_inode = 0ULL;
  e->vma_dev_major = 0U;
  e->vma_dev_minor = 0U;
  e->vma_file_offset = 0ULL;
  e->target_is_anonymous = false;
  e->last_error = YUKIIHOOK_C_SUCCESS;
  e->state = (e->sym_flags & YUKIIHOOK_C_SYM_HOOK_AUTO_REHOOK) != 0U
                 ? YUKIIHOOK_C_SYM_STATE_PENDING
                 : YUKIIHOOK_C_SYM_STATE_CANCELLED;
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
    cur->install_epoch = ++next_install_epoch_;
    cur->state = YUKIIHOOK_C_SYM_STATE_CANCELLED;
  }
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

[[nodiscard]] int32_t SymbolHookManager::teardown_installed_entry_locked(
    yukiihook_c_symbol_hook* e, bool still_mapped, uint32_t unhook_mode,
    uintptr_t caller_pc) noexcept {
  yukiihook_c_image_view eview{};
  const yukiihook_c_image_view* bind_view = nullptr;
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
    eview.name = e->dso_image_name;
    bind_view = &eview;
  }
  ScopedBindAmbientView amb_bind(bind_view);

  int32_t rc = YUKIIHOOK_C_SUCCESS;
  if (e->kind == SymHookKind::kAttach) {
    if (e->listener_handle != nullptr) {
      if (still_mapped) {
        rc = detach_listener(e->listener_handle, unhook_mode, caller_pc);
        if (rc == YUKIIHOOK_C_SUCCESS || rc == YUKIIHOOK_C_INDETERMINATE ||
            rc == YUKIIHOOK_C_NOT_FOUND) {
          e->listener_handle = nullptr;
        }
      } else {
        detach_unmapped_listener(e->listener_handle);
        e->listener_handle = nullptr;
      }
    }
    return rc;
  }

  if ((e->sym_flags & YUKIIHOOK_C_SYM_HOOK_CHAIN) != 0U) {
    if (e->chain_node != nullptr) {
      if (still_mapped) {
        rc = chain_hook_uninstall_node(e->chain_node, unhook_mode, caller_pc);
        if (rc == YUKIIHOOK_C_SUCCESS || rc == YUKIIHOOK_C_INDETERMINATE ||
            rc == YUKIIHOOK_C_NOT_FOUND) {
          e->chain_node = nullptr;
        }
      } else {
        detach_unmapped_chain_node(e->chain_node);
        e->chain_node = nullptr;
      }
      return rc;
    }
    if (still_mapped) {
      rc = chain_hook_uninstall(e->resolved_addr, e->replacement, unhook_mode, caller_pc);
    } else {
      detach_unmapped_chain(e->resolved_addr, e->replacement);
    }
    return rc;
  }

  if (e->direct_hook != nullptr) {
    if (still_mapped) {
      rc = uninstall_direct(e->direct_hook, unhook_mode, caller_pc);
      if (rc == YUKIIHOOK_C_SUCCESS) {
        free_hook_handle(e->direct_hook);
        e->direct_hook = nullptr;
      } else if (rc != YUKIIHOOK_C_CONCURRENT_UNSAFE && rc != YUKIIHOOK_C_PATCH_REJECTED) {
        abandon_direct(e->direct_hook);
        e->direct_hook = nullptr;
      }
    } else {
      if (detach_unmapped_direct(e->direct_hook)) {
        free_hook_handle(e->direct_hook);
      }
      e->direct_hook = nullptr;
    }
  }
  return rc;
}

[[nodiscard]] int32_t SymbolHookManager::activate_resolved_entry_locked(
    yukiihook_c_symbol_hook* entry, const PendingResolveItem& query,
    yukiihook_c_install_diagnostics* caller_diag, CallbackDispatch* cb_out, uintptr_t caller_pc,
    EffDsoResolveReq* eff_req_out, bool skip_live_vma_recheck) noexcept {
  if (eff_req_out != nullptr) *eff_req_out = {};
  if (entry->abandoned.load(std::memory_order_acquire) || entry->unlinked) {
    return YUKIIHOOK_C_NOT_FOUND;
  }
  {
    arena::LockGuard<arena::InternalMutex> st_lock(state_mutex_);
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
  for (unsigned attempt = 0U; attempt != 12U; ++attempt) {
    local_diag = {};
    local_diag.struct_size = sizeof(local_diag);
    if (entry->kind == SymHookKind::kAttach) {
      rc = attach_listener(target_for_install, &entry->saved_listener, &local_opts, &listener_h,
                           true, caller_pc);
    } else if (entry->kind == SymHookKind::kInstrument) {
      direct_h = alloc_hook_handle();
      if (direct_h == nullptr) {
        rc = YUKIIHOOK_C_OUT_OF_MEMORY;
        break;
      }
      direct_h->skip_provider_lease = true;
      rc = install_instrument(target_for_install, entry->instrument_fn, entry->hook_user_data,
                              &local_opts, direct_h, caller_pc);
      if (rc != YUKIIHOOK_C_SUCCESS) {
        if (direct_h->phase == HookPhase::Indeterminate) {
          abandon_direct(direct_h);
          direct_h = nullptr;
          break;
        }
        free_hook_handle(direct_h);
        direct_h = nullptr;
      }
    } else if ((entry->sym_flags & YUKIIHOOK_C_SYM_HOOK_CHAIN) != 0U) {
      void** chain_slot = entry->has_install_opts &&
                                  entry->saved_install_opts.pre_publish_trampoline_slot != nullptr
                              ? entry->saved_install_opts.pre_publish_trampoline_slot
                              : &orig;
      if (entry->kind == SymHookKind::kClosure) {
        rc = chain_hook_closure_install(target_for_install, entry->replacement,
                                        entry->hook_user_data, &local_opts, chain_slot, &chain_n,
                                        true, caller_pc);
      } else {
        rc = chain_hook_install(target_for_install, entry->replacement, &local_opts, chain_slot,
                                true, caller_pc, &chain_n);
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
      if (entry->kind == SymHookKind::kClosure) {
        rc = install_closure_direct(target_for_install, entry->replacement, entry->hook_user_data,
                                    &local_opts, direct_h, &orig, caller_pc);
      } else {
        rc = install_direct(target_for_install, entry->replacement, &local_opts, direct_h, &orig,
                            caller_pc);
      }
      if (rc != YUKIIHOOK_C_SUCCESS) {
        if (direct_h->phase == HookPhase::Indeterminate) {
          abandon_direct(direct_h);
          direct_h = nullptr;
          break;
        }
        free_hook_handle(direct_h);
        direct_h = nullptr;
      }
    }
    if (rc != YUKIIHOOK_C_CONCURRENT_UNSAFE) break;
    raw_sys::sys_sched_yield();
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
    if (effective_target != target_for_install && effective_target != nullptr) {
      const uintptr_t eff_raw =
          strip_pac_insn_ptr(reinterpret_cast<uintptr_t>(effective_target)) & ~uintptr_t{1};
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
      entry->tx_done_while_uninstalling = false;
      entry->tx_rolled_back_while_uninstalling = false;
      entry->tx_indeterminate_while_uninstalling = false;
      entry->notified_installed = !active_tx;
      entry->direct_hook = direct_h;
      entry->chain_node = chain_n;
      entry->listener_handle = listener_h;
      entry->resolved_addr = effective_target;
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
    }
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
      if (register_tx_lifecycle_callback(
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
                    if (!e->unlinked && e->state == YUKIIHOOK_C_SYM_STATE_INSTALLED &&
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
                        e->tx_done_while_uninstalling = true;
                        e->tx_rolled_back_while_uninstalling = true;
                        if (any_indet) e->tx_indeterminate_while_uninstalling = true;
                      } else {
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
                    if (!e->unlinked && e->state == YUKIIHOOK_C_SYM_STATE_INSTALLED &&
                        e->install_epoch == c->epoch && e->resolved_addr == c->resolved_addr &&
                        e->direct_hook == c->direct_h && e->chain_node == c->chain_n &&
                        e->listener_handle == c->listener_h) {
                      const bool direct_indet =
                          c->direct_h != nullptr && c->direct_h->phase == HookPhase::Indeterminate;
                      const bool chain_indet = chain_node_is_tx_indeterminate(e->chain_node);
                      const bool listener_indet = listener_is_tx_indeterminate(e->listener_handle);
                      const bool any_indet = direct_indet || chain_indet || listener_indet;
                      if (e->uninstalling) {
                        e->tx_done_while_uninstalling = true;
                        if (any_indet) e->tx_indeterminate_while_uninstalling = true;
                      } else if (any_indet) {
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
                release_symbol_hook(c->entry);
                arena::free_obj(c);
              },
              tx_ctx)) {
        deferred_cb_to_tx = true;
      } else {
        release_symbol_hook(entry);
        arena::free_obj(tx_ctx);
        (void)teardown_installed_entry_locked(entry, true, YUKIIHOOK_C_UNHOOK_RESTORE_BYTES);
        {
          arena::LockGuard<arena::InternalMutex> st_lock(state_mutex_);
          entry->resolved_addr = effective_target;
          entry->original = nullptr;
          entry->notified_installed = false;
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
    if (!deferred_cb_to_tx && cb_out != nullptr && entry->callback != nullptr) {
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
    const bool unmapped_mid_install =
        rc != YUKIIHOOK_C_INDETERMINATE && rc != YUKIIHOOK_C_UNSUPPORTED_ARCHITECTURE &&
        (entry->sym_flags & YUKIIHOOK_C_SYM_HOOK_AUTO_REHOOK) != 0U &&
        !bounds_detail::exec_addr_readable(
            strip_pac_insn_ptr(reinterpret_cast<uintptr_t>(effective_target)) & ~uintptr_t{1}, 2U);
    if (unmapped_mid_install) {
      arena::LockGuard<arena::InternalMutex> st_lock(state_mutex_);
      entry->resolved_addr = nullptr;
      entry->last_error = YUKIIHOOK_C_SUCCESS;
      entry->state = YUKIIHOOK_C_SYM_STATE_PENDING;
      return YUKIIHOOK_C_SUCCESS;
    }
    {
      arena::LockGuard<arena::InternalMutex> st_lock(state_mutex_);
      entry->chain_node = chain_n;
      entry->listener_handle = listener_h;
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
  for (yukiihook_c_symbol_hook* e = entries_; e != nullptr; e = e->next) {
    e->uninstalling = false;
    e->suppress_rehook_count = 0U;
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
#if defined(__ANDROID__) && (defined(__aarch64__) || defined(__arm__))
  if (!symbol_internal::trim_all_deferred_cbs_tables(single_threaded)) {
    return YUKIIHOOK_C_CONCURRENT_UNSAFE;
  }
#endif
  return YUKIIHOOK_C_SUCCESS;
}

bool symbol_hook_sanitize_after_fork_child(pid_t parent_tid, pid_t child_tid) noexcept {
  symbol_internal::linker_monitor_sanitize_after_fork_child(parent_tid, child_tid);
#if defined(__ANDROID__) && (defined(__aarch64__) || defined(__arm__))
  symbol_internal::sanitize_all_deferred_cbs_after_fork_child(parent_tid);
#endif
  symbol_internal::symbol_manager().sanitize_after_fork_child(parent_tid, child_tid);
  return symbol_internal::symbol_manager().has_deferred_fork_overflows();
}

void symbol_hook_drain_deferred_fork_cleanup() noexcept {
  symbol_internal::symbol_manager().drain_deferred_fork_overflows();
}

}  // namespace yukiihook::detail

#pragma GCC visibility pop

#endif  // YUKIIHOOK_ENABLE_SYMBOL_HOOK
