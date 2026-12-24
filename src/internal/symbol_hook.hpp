// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Rouyashiki <https://rouyashiki.org>

#ifndef YUKIIHOOK_SRC_INTERNAL_SYMBOL_HOOK_HPP_
#define YUKIIHOOK_SRC_INTERNAL_SYMBOL_HOOK_HPP_

#include <cstddef>
#include <cstdint>

#include "internal/config.hpp"
#include "internal/engine.hpp"
#include "yukiihook.h"

#pragma GCC visibility push(hidden)
namespace yukiihook::detail {

#if !YUKIIHOOK_ENABLE_SYMBOL_HOOK
[[nodiscard]] inline int32_t symbol_hook_install(const char*, const char*, void*,
                                                 const yukiihook_c_symbol_hook_options*,
                                                 void** out_original,
                                                 yukiihook_c_symbol_hook** out_handle,
                                                 uintptr_t = 0U) noexcept {
  if (out_original != nullptr) *out_original = nullptr;
  if (out_handle != nullptr) *out_handle = nullptr;
  return YUKIIHOOK_C_FEATURE_DISABLED;
}

[[nodiscard]] inline int32_t symbol_hook_install_closure(const char*, const char*, void*, void*,
                                                         const yukiihook_c_symbol_hook_options*,
                                                         void** out_original,
                                                         yukiihook_c_symbol_hook** out_handle,
                                                         uintptr_t = 0U) noexcept {
  if (out_original != nullptr) *out_original = nullptr;
  if (out_handle != nullptr) *out_handle = nullptr;
  return YUKIIHOOK_C_FEATURE_DISABLED;
}

[[nodiscard]] inline int32_t symbol_attach(const char*, const char*,
                                           const yukiihook_c_invocation_listener*,
                                           const yukiihook_c_symbol_hook_options*,
                                           yukiihook_c_symbol_hook** out_handle,
                                           uintptr_t = 0U) noexcept {
  if (out_handle != nullptr) *out_handle = nullptr;
  return YUKIIHOOK_C_FEATURE_DISABLED;
}

[[nodiscard]] inline int32_t symbol_instrument(const char*, const char*, size_t,
                                               yukiihook_c_instrument_fn, void*,
                                               const yukiihook_c_symbol_hook_options*,
                                               yukiihook_c_symbol_hook** out_handle,
                                               uintptr_t = 0U) noexcept {
  if (out_handle != nullptr) *out_handle = nullptr;
  return YUKIIHOOK_C_FEATURE_DISABLED;
}

[[nodiscard]] inline bool symbol_monitor_active_on_current_thread() noexcept { return false; }
inline void symbol_monitor_bypass_enter() noexcept {}
inline void symbol_monitor_bypass_leave() noexcept {}
[[nodiscard]] inline bool symbol_native_operation_allowed_on_current_thread() noexcept {
  return false;
}
[[nodiscard]] inline void* symbol_native_pin_begin(uintptr_t) noexcept { return nullptr; }
inline void symbol_native_pin_end(void*) noexcept {}

[[nodiscard]] inline int32_t symbol_hook_uninstall(yukiihook_c_symbol_hook*, uint32_t,
                                                   uintptr_t = 0U) noexcept {
  return YUKIIHOOK_C_FEATURE_DISABLED;
}

inline void symbol_hook_abandon(yukiihook_c_symbol_hook*) noexcept {}
inline void enqueue_deferred_abandon_symbol_hook(yukiihook_c_symbol_hook*) noexcept {}
[[nodiscard]] inline bool has_deferred_abandon_symbol_hooks() noexcept { return false; }
inline void drain_deferred_abandon_symbol_hooks() noexcept {}
inline void drain_symbol_orig_relays(bool) noexcept {}

[[nodiscard]] inline int32_t symbol_hook_status_query(const yukiihook_c_symbol_hook*,
                                                      yukiihook_c_symbol_hook_status*) noexcept {
  return YUKIIHOOK_C_FEATURE_DISABLED;
}

[[nodiscard]] inline int32_t symbol_notify_image_event(
    uint32_t event, const yukiihook_c_image_view* view) noexcept {
  return notify_image_event_minimal(event, view);
}

[[nodiscard]] inline int32_t register_image_observer(
    yukiihook_c_image_event_fn, void*, yukiihook_c_image_observer** out_handle) noexcept {
  if (out_handle != nullptr) *out_handle = nullptr;
  return YUKIIHOOK_C_FEATURE_DISABLED;
}

[[nodiscard]] inline int32_t unregister_image_observer(yukiihook_c_image_observer*) noexcept {
  return YUKIIHOOK_C_FEATURE_DISABLED;
}

inline void linker_monitor_shutdown() noexcept {}

[[nodiscard]] inline int32_t get_linker_monitor_info(yukiihook_c_linker_monitor_info*) noexcept {
  return YUKIIHOOK_C_FEATURE_DISABLED;
}

[[nodiscard]] inline bool symbol_hook_is_idle() noexcept { return true; }
[[nodiscard]] inline int32_t symbol_hook_prepare_trim_idle() noexcept {
  return YUKIIHOOK_C_SUCCESS;
}
[[nodiscard]] inline int32_t symbol_hook_trim_idle_tls(bool) noexcept {
  return YUKIIHOOK_C_SUCCESS;
}
#else

[[nodiscard]] int32_t symbol_hook_install(const char* lib_name, const char* sym_name,
                                          void* replacement,
                                          const yukiihook_c_symbol_hook_options* options,
                                          void** out_original, yukiihook_c_symbol_hook** out_handle,
                                          uintptr_t caller_pc = 0U) noexcept;

[[nodiscard]] int32_t symbol_hook_install_closure(const char* lib_name, const char* sym_name,
                                                  void* replacement, void* hook_user_data,
                                                  const yukiihook_c_symbol_hook_options* options,
                                                  void** out_original,
                                                  yukiihook_c_symbol_hook** out_handle,
                                                  uintptr_t caller_pc = 0U) noexcept;

[[nodiscard]] int32_t symbol_attach(const char* lib_name, const char* sym_name,
                                    const yukiihook_c_invocation_listener* listener,
                                    const yukiihook_c_symbol_hook_options* options,
                                    yukiihook_c_symbol_hook** out_handle,
                                    uintptr_t caller_pc = 0U) noexcept;

[[nodiscard]] int32_t symbol_instrument(const char* lib_name, const char* sym_name,
                                        size_t offset_bytes, yukiihook_c_instrument_fn callback,
                                        void* instrument_user_data,
                                        const yukiihook_c_symbol_hook_options* options,
                                        yukiihook_c_symbol_hook** out_handle,
                                        uintptr_t caller_pc = 0U) noexcept;

[[nodiscard]] bool symbol_monitor_active_on_current_thread() noexcept;
void symbol_monitor_bypass_enter() noexcept;
void symbol_monitor_bypass_leave() noexcept;
[[nodiscard]] bool symbol_native_operation_allowed_on_current_thread() noexcept;
[[nodiscard]] void* symbol_native_pin_begin(uintptr_t address) noexcept;
void symbol_native_pin_end(void* token) noexcept;

// Release one loader reference owned by a native source Lease after its code
// and unwind readers are quiescent. Only this exact close bypasses the user
// preclose restore/drain protocol; nested user closes keep that protocol.
[[nodiscard]] int symbol_native_source_pin_close(void* handle) noexcept;

[[nodiscard]] int32_t symbol_hook_uninstall(yukiihook_c_symbol_hook* handle, uint32_t unhook_mode,
                                            uintptr_t caller_pc = 0U) noexcept;

void symbol_hook_abandon(yukiihook_c_symbol_hook* handle) noexcept;
void enqueue_deferred_abandon_symbol_hook(yukiihook_c_symbol_hook* handle) noexcept;
[[nodiscard]] bool has_deferred_abandon_symbol_hooks() noexcept;
void drain_deferred_abandon_symbol_hooks() noexcept;
void drain_symbol_orig_relays(bool force) noexcept;

[[nodiscard]] int32_t symbol_hook_status_query(const yukiihook_c_symbol_hook* handle,
                                               yukiihook_c_symbol_hook_status* out_status) noexcept;

[[nodiscard]] int32_t symbol_notify_image_event(uint32_t event,
                                                const yukiihook_c_image_view* view) noexcept;

[[nodiscard]] int32_t register_image_observer(yukiihook_c_image_event_fn callback, void* user_data,
                                              yukiihook_c_image_observer** out_handle) noexcept;

[[nodiscard]] int32_t unregister_image_observer(yukiihook_c_image_observer* handle) noexcept;

void linker_monitor_shutdown() noexcept;

[[nodiscard]] int32_t get_linker_monitor_info(yukiihook_c_linker_monitor_info* out_info) noexcept;

void set_android_api_level_override_for_test(uint32_t api_level) noexcept;
void clear_android_api_level_override_for_test() noexcept;

[[nodiscard]] bool symbol_hook_is_idle() noexcept;
[[nodiscard]] int32_t symbol_hook_prepare_trim_idle() noexcept;
[[nodiscard]] int32_t symbol_hook_trim_idle_tls(bool single_threaded) noexcept;

#endif  // YUKIIHOOK_ENABLE_SYMBOL_HOOK

}  // namespace yukiihook::detail
#pragma GCC visibility pop

#endif  // YUKIIHOOK_SRC_INTERNAL_SYMBOL_HOOK_HPP_
