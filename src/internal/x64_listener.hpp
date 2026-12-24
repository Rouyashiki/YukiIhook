// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Rouyashiki <https://rouyashiki.org>

#ifndef YUKIIHOOK_SRC_INTERNAL_X64_LISTENER_HPP_
#define YUKIIHOOK_SRC_INTERNAL_X64_LISTENER_HPP_

#include "internal/intel_instrument_transfer.hpp"
#include "internal/x64_proxy.hpp"
#include "yukiihook.h"

#if defined(__linux__) && defined(__x86_64__)
namespace yukiihook::arch::x64_saved {
struct SavedRegisters;
}
#endif

#if defined(__linux__) && defined(__x86_64__) && YUKIIHOOK_ENABLE_LISTENER
#pragma GCC visibility push(hidden)
extern "C" {
void yukiihook_listener_dispatch_x64() noexcept;
void yukiihook_listener_dispatch_x64_end() noexcept;
void yukiihook_listener_exit_x64() noexcept;
void yukiihook_listener_exit_x64_end() noexcept;
yukiihook::detail::engine_internal::X64ProxyEnterResult yukiihook_listener_capture_enter_x64(
    void* saved, void* image) noexcept;
bool yukiihook_listener_capture_leave_x64(void* saved, void* image) noexcept;
yukiihook::detail::engine_internal::X64ProxyEnterResult yukiihook_listener_enter_x64(
    void* hub, yukiihook_c_register_context* context, uintptr_t entry_sp,
    uintptr_t caller_rip) noexcept;
[[nodiscard]] bool yukiihook_listener_complete_x64(uint64_t index, uintptr_t entry_sp,
                                                   uintptr_t caller_rip,
                                                   yukiihook_c_register_context* context) noexcept;
}
#pragma GCC visibility pop
#endif

#if defined(__linux__) && defined(__x86_64__) && YUKIIHOOK_ENABLE_INSTRUMENT
#pragma GCC visibility push(hidden)
struct X64InstrumentReturn {
  uintptr_t transfer;
  uintptr_t uses_handoff;
};

extern "C" {
void yukiihook_instrument_dispatch_x64() noexcept;
void yukiihook_instrument_epilogue_x64() noexcept;
void yukiihook_instrument_dispatch_x64_end() noexcept;
X64InstrumentReturn yukiihook_instrument_capture_x64(void* saved, void* image) noexcept;
uintptr_t yukiihook_instrument_invoke(void* record, yukiihook_c_register_context* context) noexcept;
}
#pragma GCC visibility pop
#endif

#endif  // YUKIIHOOK_SRC_INTERNAL_X64_LISTENER_HPP_
