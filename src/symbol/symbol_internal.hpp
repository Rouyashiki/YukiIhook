// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Rouyashiki <https://rouyashiki.org>

#ifndef YUKIIHOOK_SRC_SYMBOL_SYMBOL_INTERNAL_HPP_
#define YUKIIHOOK_SRC_SYMBOL_SYMBOL_INTERNAL_HPP_

#include <sys/types.h>

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <type_traits>

#include "engine/internal_state.hpp"
#include "internal/arena.hpp"
#include "internal/bounds.hpp"
#include "internal/config.hpp"
#include "internal/elf_sym.hpp"
#include "internal/engine.hpp"
#include "internal/sig_guard.hpp"
#include "internal/symbol_hook.hpp"
#include "yukiihook.h"

#if YUKIIHOOK_ENABLE_SYMBOL_HOOK

#pragma GCC visibility push(hidden)

enum class SymHookKind : uint8_t {
  kReplace = 0,
  kClosure = 1,
  kAttach = 2,
  kInstrument = 3,
};

struct ActiveObserverCall {
  pid_t tid = 0;
  ActiveObserverCall* next = nullptr;
  bool is_installed_cb = false;
};

#if YUKIIHOOK_ARCH_X64 || YUKIIHOOK_ARCH_X86
struct SymOrigRelay {
  void* target = nullptr;
  void* code = nullptr;
  yukiihook::detail::engine_internal::ProxyRecord* active_proxy = nullptr;
  yukiihook::detail::engine_internal::ChainActivePin* active_chain_pin = nullptr;
  uint64_t pool_gen = 0U;
  uint64_t retired_ready_ns = 0ULL;
  SymOrigRelay* retired_next = nullptr;
  std::atomic<uint32_t> tx_refs{0U};
  bool pooled = false;
  bool pinned_live = false;
};
static_assert(offsetof(SymOrigRelay, target) == 0U, "SymOrigRelay::target must stay at offset 0");
#endif

struct PendingInstalledItem {
  pid_t tid = 0;
  uint64_t epoch = 0ULL;
  bool suppressed = false;
};

struct PendingInstalledOverflow {
  PendingInstalledItem item{};
  PendingInstalledOverflow* next = nullptr;
};

struct yukiihook_c_symbol_hook {
  static constexpr size_t kInlinePendingInstalled = 8U;
  uint64_t id = 0;
  void* replacement = nullptr;
  void* hook_user_data = nullptr;
  size_t offset_bytes = 0U;
  yukiihook_c_instrument_fn instrument_fn = nullptr;
  yukiihook_c_symbol_hook_callback_fn callback = nullptr;
  void* user_data = nullptr;
  uint64_t install_epoch = 0ULL;
  uint64_t next_cb_install_epoch = 0ULL;
  yukiihook_c_symbol_hook* deferred_abandon_next = nullptr;
  ActiveObserverCall* active_calls = nullptr;
  PendingInstalledItem pending_installed_items[kInlinePendingInstalled]{};
  size_t pending_installed_inline_count = 0U;
  PendingInstalledOverflow* pending_installed_overflow = nullptr;
  uint32_t pending_installed_untracked = 0U;
  void* resolved_addr = nullptr;
  void* symbol_addr = nullptr;
  void* original = nullptr;
  uintptr_t dso_load_bias = 0;
  uintptr_t dso_base = 0;
  uintptr_t dso_end = 0;
  const void* dso_phdr = nullptr;
  size_t dso_phnum = 0;
  uint64_t instance_token = 0;
  uint64_t namespace_id = 0;
  uint64_t phdr_hash = 0ULL;
  uint64_t vma_inode = 0ULL;
  uint64_t vma_file_offset = 0ULL;
  yukiihook_c_hook* direct_hook = nullptr;
  yukiihook_c_chain_node* chain_node = nullptr;
  yukiihook_c_listener* listener_handle = nullptr;
#if YUKIIHOOK_ARCH_X64 || YUKIIHOOK_ARCH_X86
  SymOrigRelay* orig_relay = nullptr;
#endif
  yukiihook_c_symbol_hook* next = nullptr;
  yukiihook_c_invocation_listener saved_listener{};
  yukiihook_c_patch_backend saved_backend_override{};
  yukiihook_c_install_options saved_install_opts{};
  std::atomic<uint32_t> refs{1};
  uint32_t resolve_flags = YUKIIHOOK_C_RESOLVE_DEFAULT;
  uint32_t sym_flags = 0;
  uint32_t state = YUKIIHOOK_C_SYM_STATE_PENDING;
  int32_t last_error = YUKIIHOOK_C_SUCCESS;
  yukiihook::arena::InternalMutex cb_mutex{};
  uint32_t dso_image_flags = 0U;
  uint32_t vma_dev_major = 0U;
  uint32_t vma_dev_minor = 0U;
  uint32_t suppress_rehook_count = 0U;
  SymHookKind kind = SymHookKind::kReplace;
  bool has_sym_version = false;
  bool has_install_opts = false;
  bool has_backend_override = false;
  bool unlinked = false;
  bool installing = false;
  pid_t installing_tid = 0;
  uint64_t installing_instance_token = 0U;
  uintptr_t installing_dso_base = 0U;
  uintptr_t installing_dso_end = 0U;
  void* installing_target_addr = nullptr;
  bool installing_target_is_anonymous = false;
  bool uninstalling = false;
  bool tx_pending = false;
  bool tx_done_while_uninstalling = false;
  bool tx_rolled_back_while_uninstalling = false;
  bool tx_indeterminate_while_uninstalling = false;
  bool notified_installed = false;
  std::atomic<bool> abandoned{false};
  std::atomic<bool> deferred_abandon_queued{false};
  std::atomic<bool> cb_disarmed{false};
  std::atomic<uint32_t> pending_installed_cbs{0U};
  bool have_phdr_hash = false;
  bool have_vma_id = false;
  bool target_is_anonymous = false;
  char sym_version[64]{};
  char dso_image_name[256]{};
  char lib_name[1024]{};
  char sym_name[1024]{};
};

struct yukiihook_c_image_observer {
  std::atomic<uint32_t> refs{1};
  uint64_t id = 0;
  yukiihook_c_image_event_fn callback = nullptr;
  void* user_data = nullptr;
  std::atomic<bool> active{true};
  yukiihook::arena::InternalMutex cb_mutex{};
  ActiveObserverCall* active_calls = nullptr;
  yukiihook_c_image_observer* next = nullptr;
};

namespace yukiihook::detail::symbol_internal {

inline constexpr size_t kMaxNameLen = 1023U;
inline constexpr size_t kChunkSize = 8U;
inline constexpr uint32_t kElfTableResolveFlags =
    YUKIIHOOK_C_RESOLVE_DYNSYM | YUKIIHOOK_C_RESOLVE_SYMTAB | YUKIIHOOK_C_RESOLVE_DEBUGDATA;

inline void retain_symbol_hook(yukiihook_c_symbol_hook* h) noexcept {
  if (h != nullptr) h->refs.fetch_add(1U, std::memory_order_relaxed);
}

#if YUKIIHOOK_ARCH_X64 || YUKIIHOOK_ARCH_X86
[[nodiscard]] inline bool relay_has_active_calls(const SymOrigRelay* relay) noexcept {
  if (relay == nullptr) return false;
  return (relay->active_proxy != nullptr &&
          relay->active_proxy->active_calls.load(std::memory_order_acquire) != 0U) ||
         (relay->active_chain_pin != nullptr &&
          relay->active_chain_pin->active_calls.load(std::memory_order_acquire) != 0U);
}

inline void release_orig_relay_refs(
    yukiihook::detail::engine_internal::ProxyRecord*& proxy,
    yukiihook::detail::engine_internal::ChainActivePin*& pin) noexcept {
  if (proxy != nullptr) {
    yukiihook::detail::engine_internal::proxy_release(proxy);
    proxy = nullptr;
  }
  if (pin != nullptr) {
    yukiihook::detail::engine_internal::chain_pin_release(pin);
    pin = nullptr;
  }
}

void retire_symbol_orig_relay(SymOrigRelay* relay, bool abandoned_live = false) noexcept;
#endif

inline void release_symbol_hook(yukiihook_c_symbol_hook* h) noexcept {
  if (h != nullptr && h->refs.fetch_sub(1U, std::memory_order_acq_rel) == 1U) {
#if YUKIIHOOK_ARCH_X64 || YUKIIHOOK_ARCH_X86
    if (h->orig_relay != nullptr) {
      retire_symbol_orig_relay(h->orig_relay, h->abandoned.load(std::memory_order_acquire));
      h->orig_relay = nullptr;
    }
#endif
    PendingInstalledOverflow* ov = h->pending_installed_overflow;
    h->pending_installed_overflow = nullptr;
    while (ov != nullptr) {
      PendingInstalledOverflow* next = ov->next;
      arena::free_obj(ov);
      ov = next;
    }
    arena::free_obj(h);
  }
}

struct SymbolHookPin {
  explicit SymbolHookPin(yukiihook_c_symbol_hook* handle) noexcept : handle_(handle) {
    retain_symbol_hook(handle_);
  }
  SymbolHookPin(const SymbolHookPin&) = delete;
  SymbolHookPin& operator=(const SymbolHookPin&) = delete;
  ~SymbolHookPin() { release_symbol_hook(handle_); }
  yukiihook_c_symbol_hook* handle_;
};

inline void retain_image_observer(yukiihook_c_image_observer* obs) noexcept {
  if (obs != nullptr) obs->refs.fetch_add(1U, std::memory_order_relaxed);
}

inline void release_image_observer(yukiihook_c_image_observer* obs) noexcept {
  if (obs != nullptr && obs->refs.fetch_sub(1U, std::memory_order_acq_rel) == 1U) {
    arena::free_obj(obs);
  }
}

inline void clear_entry_inactive_metadata_locked(yukiihook_c_symbol_hook* e) noexcept {
  e->notified_installed = false;
  e->tx_pending = false;
  e->symbol_addr = nullptr;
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
}

struct ScopedSuspendTransaction {
  SuspendedTransactionState saved{};
  ScopedSuspendTransaction() noexcept : saved(suspend_current_transaction()) {}
  ScopedSuspendTransaction(const ScopedSuspendTransaction&) = delete;
  ScopedSuspendTransaction& operator=(const ScopedSuspendTransaction&) = delete;
  ~ScopedSuspendTransaction() noexcept { resume_current_transaction(saved); }
};

class ScopedBindAmbientView {
 public:
  explicit ScopedBindAmbientView(const yukiihook_c_image_view* view) noexcept
      : scope_(image_provider_detail::current_ambient_op_scope()) {
    if (scope_ != nullptr) {
      prev_ = scope_->view();
      scope_->set_view(view);
    }
  }
  ScopedBindAmbientView(const ScopedBindAmbientView&) = delete;
  ScopedBindAmbientView& operator=(const ScopedBindAmbientView&) = delete;
  ~ScopedBindAmbientView() {
    if (scope_ != nullptr) scope_->set_view(prev_);
  }

 private:
  image_provider_detail::AmbientOpScope* scope_ = nullptr;
  const yukiihook_c_image_view* prev_ = nullptr;
};

struct SeenSystemImage {
  uintptr_t load_bias = 0;
  uintptr_t mapping_start = 0;
  size_t mapping_size = 0;
  const void* program_headers = nullptr;
  size_t program_header_count = 0;
  char name[1024]{};
  bool still_present = false;
  SeenSystemImage* next = nullptr;
};

struct PendingResolveItem {
  uint64_t id = 0;
  uint64_t instance_token = 0;
  uint64_t namespace_id = 0;
  uint64_t lease_token = 0ULL;
  void* resolved_addr = nullptr;
  size_t sym_size = 0U;
  uintptr_t dso_load_bias = 0;
  uintptr_t dso_base = 0;
  uintptr_t dso_end = 0;
  const void* dso_phdr = nullptr;
  size_t dso_phnum = 0;
  uint64_t phdr_hash = 0ULL;
  uint64_t vma_inode = 0ULL;
  uint64_t vma_file_offset = 0ULL;
  uint32_t dso_image_flags = 0U;
  uint32_t vma_dev_major = 0U;
  uint32_t vma_dev_minor = 0U;
  uint32_t resolve_flags = YUKIIHOOK_C_RESOLVE_DEFAULT;
  bool have_phdr_hash = false;
  bool have_vma_id = false;
  bool has_sym_version = false;
  bool dso_found = false;
  bool unhookable_raw_ifunc = false;
  bool target_is_anonymous = false;
  char sym_version[64]{};
  char dso_image_name[256]{};
  char lib_name[1024]{};
  char sym_name[1024]{};
};

struct ActiveMappedCheck {
  uint64_t id = 0;
  uint64_t instance_token = 0;
  uint64_t namespace_id = 0;
  void* resolved_addr = nullptr;
  uintptr_t dso_base = 0;
  uintptr_t dso_end = 0;
  const void* dso_phdr = nullptr;
  size_t dso_phnum = 0;
  bool target_is_anonymous = false;
  bool still_mapped = false;

  [[nodiscard]] static ActiveMappedCheck from_entry(const yukiihook_c_symbol_hook& e) noexcept {
    return {e.id,      e.instance_token, e.namespace_id, e.resolved_addr,       e.dso_base,
            e.dso_end, e.dso_phdr,       e.dso_phnum,    e.target_is_anonymous, false};
  }
};

struct EffDsoResolveReq {
  uint64_t entry_id = 0;
  void* effective_target = nullptr;
};

#if YUKIIHOOK_ARCH_X64 || YUKIIHOOK_ARCH_X86
struct ClosingSymbol {
  yukiihook_c_symbol_hook* entry = nullptr;
  uint64_t epoch = 0;
  ActiveMappedCheck mapping{};
  PendingResolveItem query{};
  void* symbol_address = nullptr;
  void* teardown_resolved = nullptr;
  int32_t teardown_error = YUKIIHOOK_C_SUCCESS;
  bool matched = false;
  bool suspended = false;
  bool teardown_failed = false;
  bool was_notified = false;
  ClosingSymbol* next = nullptr;
};
#endif

struct CallbackDispatch {
  yukiihook_c_symbol_hook* handle = nullptr;
  yukiihook_c_symbol_hook_callback_fn callback = nullptr;
  void* user_data = nullptr;
  uint32_t event = 0;
  int32_t error = YUKIIHOOK_C_SUCCESS;
  void* resolved_addr = nullptr;
  void* original = nullptr;
  uint64_t install_epoch = 0ULL;
};

void enter_monitor_reentry() noexcept;
void leave_monitor_reentry() noexcept;
void enter_native_operation() noexcept;
void leave_native_operation() noexcept;

// Native Intel CFI preparation enters the OS loader. Keep notification
// recursion suppressed, but release the manager lock before entering it.
struct NativeManagerUnlock {
  explicit NativeManagerUnlock(arena::InternalMutex& mutex) noexcept : mutex_(mutex) {
#if YUKIIHOOK_ARCH_X64 || YUKIIHOOK_ARCH_X86
    mutex_.unlock();
    enter_native_operation();
#endif
  }
  NativeManagerUnlock(const NativeManagerUnlock&) = delete;
  NativeManagerUnlock& operator=(const NativeManagerUnlock&) = delete;
  ~NativeManagerUnlock() {
#if YUKIIHOOK_ARCH_X64 || YUKIIHOOK_ARCH_X86
    leave_native_operation();
    mutex_.lock();
#endif
  }
  arena::InternalMutex& mutex_;
};

[[nodiscard]] inline uintptr_t clean_code_address(uintptr_t address) noexcept {
  address = strip_pac_insn_ptr(address);
#if defined(__arm__)
  address &= ~uintptr_t{1};
#endif
  return address;
}

struct MonitorGuard {
  MonitorGuard() noexcept { enter_monitor_reentry(); }
  MonitorGuard(const MonitorGuard&) = delete;
  MonitorGuard& operator=(const MonitorGuard&) = delete;
  ~MonitorGuard() { leave_monitor_reentry(); }
};

void snapshot_vma_identity(uintptr_t addr, bool* have_out, uint64_t* inode_out,
                           uint32_t* dev_major_out, uint32_t* dev_minor_out,
                           uint64_t* file_off_out) noexcept;

[[nodiscard]] bool verify_live_mapping_identity(uintptr_t addr, bool have_vma_id,
                                                uint64_t exp_inode, uint32_t exp_dev_major,
                                                uint32_t exp_dev_minor, uint64_t exp_file_off,
                                                const void* exp_phdr, size_t exp_phnum,
                                                bool have_phdr_hash,
                                                uint64_t exp_phdr_hash) noexcept;

void release_pending_batch_leases(PendingResolveItem* items, size_t count) noexcept;
void fill_pending_item_from_entry(PendingResolveItem& dst,
                                  const yukiihook_c_symbol_hook& src) noexcept;
void resolve_pending_batch(PendingResolveItem* items, size_t count,
                           bool allow_provider = true) noexcept;
void check_active_mapped_batch(ActiveMappedCheck* items, size_t count) noexcept;

[[nodiscard]] bool native_linker_monitor_supported_by_platform() noexcept;
#if YUKIIHOOK_ARCH_SUPPORTED
void ensure_linker_symbols_resolved() noexcept;
#endif
void linker_monitor_sanitize_after_fork_child(pid_t parent_tid, pid_t child_tid) noexcept;
[[nodiscard]] bool linker_monitor_trim_idle_tables(bool single_threaded) noexcept;

void invoke_and_release_callback(CallbackDispatch& cb) noexcept;
#if defined(__ANDROID__) && YUKIIHOOK_ARCH_SUPPORTED
void enqueue_dlclose_deferred_cb(CallbackDispatch& cb) noexcept;
void drain_dlclose_deferred_cbs() noexcept;
void enqueue_dlopen_deferred_cb(CallbackDispatch& cb) noexcept;
void drain_dlopen_deferred_cbs() noexcept;
#endif

class SymbolHookManager {
 public:
  [[nodiscard]] int32_t install_common(SymHookKind kind, const char* lib_name, const char* sym_name,
                                       void* replacement, void* hook_user_data,
                                       const yukiihook_c_invocation_listener* listener,
                                       size_t offset_bytes, yukiihook_c_instrument_fn instrument_fn,
                                       const yukiihook_c_symbol_hook_options* options,
                                       void** out_original, yukiihook_c_symbol_hook** out_handle,
                                       uintptr_t caller_pc) noexcept;

  [[nodiscard]] int32_t install(const char* lib_name, const char* sym_name, void* replacement,
                                const yukiihook_c_symbol_hook_options* options, void** out_original,
                                yukiihook_c_symbol_hook** out_handle, uintptr_t caller_pc) noexcept;

  [[nodiscard]] int32_t install_closure(const char* lib_name, const char* sym_name,
                                        void* replacement, void* hook_user_data,
                                        const yukiihook_c_symbol_hook_options* options,
                                        void** out_original, yukiihook_c_symbol_hook** out_handle,
                                        uintptr_t caller_pc) noexcept;

  [[nodiscard]] int32_t attach(const char* lib_name, const char* sym_name,
                               const yukiihook_c_invocation_listener* listener,
                               const yukiihook_c_symbol_hook_options* options,
                               yukiihook_c_symbol_hook** out_handle, uintptr_t caller_pc) noexcept;

  [[nodiscard]] int32_t instrument(const char* lib_name, const char* sym_name, size_t offset_bytes,
                                   yukiihook_c_instrument_fn callback, void* instrument_user_data,
                                   const yukiihook_c_symbol_hook_options* options,
                                   yukiihook_c_symbol_hook** out_handle,
                                   uintptr_t caller_pc) noexcept;

  [[nodiscard]] int32_t uninstall(yukiihook_c_symbol_hook* handle, uint32_t unhook_mode,
                                  uintptr_t caller_pc) noexcept;

  void abandon(yukiihook_c_symbol_hook* handle) noexcept;

  [[nodiscard]] int32_t status_query(const yukiihook_c_symbol_hook* handle,
                                     yukiihook_c_symbol_hook_status* out_status) noexcept;

  [[nodiscard]] int32_t register_observer(yukiihook_c_image_event_fn callback, void* user_data,
                                          yukiihook_c_image_observer** out_handle) noexcept;

  [[nodiscard]] int32_t unregister_observer(yukiihook_c_image_observer* handle) noexcept;

  [[nodiscard]] int32_t notify_image_event(uint32_t event,
                                           const yukiihook_c_image_view* view) noexcept;

  void process_dlopen(bool allow_provider = true, bool defer_callbacks_in_dlopen = false) noexcept;

#if defined(__ANDROID__) && YUKIIHOOK_ARCH_SUPPORTED
  void process_system_pre_init(void* soinfo_this) noexcept;
  void process_system_pre_unmap(void* soinfo_this) noexcept;
#endif

  void process_dlclose() noexcept;
#if YUKIIHOOK_ARCH_X64 || YUKIIHOOK_ARCH_X86
  [[nodiscard]] bool prepare_native_dlclose(void* handle, ClosingSymbol** batch) noexcept;
  void finish_native_dlclose(ClosingSymbol* batch, bool closed) noexcept;
#endif
  void shutdown_monitor() noexcept;
  [[nodiscard]] int32_t query_monitor_info(yukiihook_c_linker_monitor_info* out_info) noexcept;
  [[nodiscard]] bool idle() noexcept;
  [[nodiscard]] int32_t prepare_trim_idle() noexcept;

  void sanitize_after_fork_child(pid_t parent_tid, pid_t child_tid) noexcept;
  [[nodiscard]] bool has_deferred_fork_overflows() const noexcept;
  void drain_deferred_fork_overflows() noexcept;
#if YUKIIHOOK_ARCH_X64 || YUKIIHOOK_ARCH_X86
  [[nodiscard]] int32_t ensure_orig_relay(yukiihook_c_symbol_hook* entry,
                                          SymOrigRelay** out_relay) noexcept;
  void retire_orig_relay(SymOrigRelay* relay, bool abandoned_live) noexcept;
  void drain_orig_relays(bool force) noexcept;
#endif

 private:
  template <typename T, typename = void>
  struct HasDlpiCounters : std::false_type {};

  template <typename T>
  struct HasDlpiCounters<T, std::void_t<decltype(std::declval<const T*>()->dlpi_adds),
                                        decltype(std::declval<const T*>()->dlpi_subs)>>
      : std::true_type {};

  template <typename InfoT>
  static void extract_dlpi_counters(const InfoT* info, size_t size, uint64_t* adds_out,
                                    uint64_t* subs_out, bool* have_out) noexcept {
    if constexpr (HasDlpiCounters<InfoT>::value) {
      if (size >= offsetof(InfoT, dlpi_subs) + sizeof(info->dlpi_subs)) {
        *adds_out = static_cast<uint64_t>(info->dlpi_adds);
        *subs_out = static_cast<uint64_t>(info->dlpi_subs);
        *have_out = true;
      }
    } else {
      (void)info;
      (void)size;
      (void)adds_out;
      (void)subs_out;
      (void)have_out;
    }
  }

  struct SystemImageSnapshot {
    SeenSystemImage* head = nullptr;
    uint64_t adds = 0U;
    uint64_t subs = 0U;
    bool have_gen = false;
  };

  static void free_seen_system_images(SeenSystemImage* head) noexcept;
  [[nodiscard]] static SystemImageSnapshot snapshot_live_system_images() noexcept;
  [[nodiscard]] __attribute__((noinline)) int32_t
  notify_image_pre_init(const yukiihook_c_image_view& view) noexcept;
  [[nodiscard]] __attribute__((noinline)) bool teardown_pre_unmap_entries(
      const yukiihook_c_image_view& view) noexcept;
  [[nodiscard]] __attribute__((noinline)) int32_t
  notify_image_pre_unmap(const yukiihook_c_image_view& view) noexcept;
  [[nodiscard]] __attribute__((noinline)) int32_t
  notify_image_unmapped(const yukiihook_c_image_view& view) noexcept;

  void sync_system_images_for_observers() noexcept;
  [[nodiscard]] int32_t broadcast_image_event(uint32_t event,
                                              const yukiihook_c_image_view& view) noexcept;
  [[nodiscard]] static bool entry_matches_view(const yukiihook_c_symbol_hook& e,
                                               const yukiihook_c_image_view& view) noexcept;
  static void set_installing_state_locked(yukiihook_c_symbol_hook* e, pid_t tid,
                                          uint64_t instance_token, uintptr_t dso_base,
                                          uintptr_t dso_end, void* target_addr,
                                          bool is_anonymous) noexcept;
  static void clear_installing_state_locked(yukiihook_c_symbol_hook* e) noexcept;
  [[nodiscard]] static bool installing_entry_matches_view_locked(
      const yukiihook_c_symbol_hook& e, const yukiihook_c_image_view& view) noexcept;
  [[nodiscard]] bool reset_entry_on_unload(yukiihook_c_symbol_hook* e) noexcept;
  static void drain_entry_observer_calls(yukiihook_c_symbol_hook* handle) noexcept;
  static void abandon_inner_handles_locked(yukiihook_c_symbol_hook* cur) noexcept;
  [[nodiscard]] yukiihook_c_symbol_hook* find_by_id_locked(uint64_t id) noexcept;
  void disarm_suppress_rehook(uint64_t target_id, const yukiihook_c_symbol_hook* expected) noexcept;
  void unlink_entry_locked(yukiihook_c_symbol_hook* target) noexcept;
  void ensure_monitor_locked() noexcept;
  [[nodiscard]] static bool can_teardown_entry_now_locked(
      const yukiihook_c_symbol_hook& e) noexcept;
  [[nodiscard]] static bool entry_owned_by_tx_locked(const yukiihook_c_symbol_hook& e) noexcept;
  [[nodiscard]] int32_t teardown_installed_entry_locked(yukiihook_c_symbol_hook* e,
                                                        bool still_mapped, uint32_t unhook_mode,
                                                        uintptr_t caller_pc = 0U) noexcept;
  void resolve_effective_dso_unlocked(const EffDsoResolveReq* reqs, size_t count,
                                      bool allow_provider = true,
                                      bool allow_dl_iterate = true) noexcept;

  struct SymTxCtx {
    SymbolHookManager* mgr;
    yukiihook_c_symbol_hook* entry;
    uint64_t epoch;
    void* resolved_addr;
    void* orig;
    yukiihook_c_hook* direct_h;
    yukiihook_c_chain_node* chain_n;
    yukiihook_c_listener* listener_h;
#if YUKIIHOOK_ARCH_X64 || YUKIIHOOK_ARCH_X86
    SymOrigRelay* orig_relay;
#endif
  };

  [[nodiscard]] int32_t activate_resolved_entry_locked(
      yukiihook_c_symbol_hook* entry, const PendingResolveItem& query,
      yukiihook_c_install_diagnostics* caller_diag, CallbackDispatch* cb_out,
      uintptr_t caller_pc = 0U, EffDsoResolveReq* eff_req_out = nullptr,
      bool skip_live_vma_recheck = false, bool suppress_installed_cb = false) noexcept;

  arena::InternalMutex sync_sys_mutex_{};
  arena::InternalMutex op_mutex_{};
  arena::InternalMutex state_mutex_{};
#if YUKIIHOOK_ARCH_X64 || YUKIIHOOK_ARCH_X86
  arena::InternalMutex retired_relay_mutex_{};
  SymOrigRelay* retired_relays_ = nullptr;
#endif
  PendingInstalledOverflow* dead_fork_overflows_ = nullptr;
  yukiihook_c_symbol_hook* entries_ = nullptr;
  yukiihook_c_image_observer* observers_ = nullptr;
  SeenSystemImage* seen_sys_images_ = nullptr;
  uint64_t seen_dlpi_adds_ = 0U;
  uint64_t seen_dlpi_subs_ = 0U;
  uint64_t sys_image_mutation_seq_ = 0U;
  bool seen_have_dlpi_gen_ = false;
  uint64_t next_id_ = 0;
  uint64_t next_observer_id_ = 0;
  uint64_t next_install_epoch_ = 0ULL;
  bool monitor_initialized_ = false;
  bool monitor_operation_ = false;
  uint32_t monitor_mode_ = YUKIIHOOK_C_LINKER_MONITOR_UNINITIALIZED;
  std::atomic<void*> monitor_ctor_target_{nullptr};
  void* monitor_ctor_handler_ = nullptr;
  std::atomic<void*> monitor_dtor_target_{nullptr};
  void* monitor_dtor_handler_ = nullptr;
  std::atomic<void*> monitor_dlopen_target_{nullptr};
  void* monitor_dlopen_handler_ = nullptr;
  std::atomic<void*> monitor_dlopen_ext_target_{nullptr};
  void* monitor_dlopen_ext_handler_ = nullptr;
  std::atomic<void*> monitor_dlclose_target_{nullptr};
  void* monitor_dlclose_handler_ = nullptr;
};

static_assert(std::is_trivially_destructible_v<SymbolHookManager>,
              "SymbolHookManager must remain trivially destructible");

SymbolHookManager& symbol_manager() noexcept;

}  // namespace yukiihook::detail::symbol_internal

#pragma GCC visibility pop

#endif  // YUKIIHOOK_ENABLE_SYMBOL_HOOK

#endif  // YUKIIHOOK_SRC_SYMBOL_SYMBOL_INTERNAL_HPP_
