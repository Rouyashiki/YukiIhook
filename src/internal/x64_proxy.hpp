// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Rouyashiki <https://rouyashiki.org>

#ifndef YUKIIHOOK_SRC_INTERNAL_X64_PROXY_HPP_
#define YUKIIHOOK_SRC_INTERNAL_X64_PROXY_HPP_

#include <cstddef>
#include <cstdint>

#include "internal/x64_entry.hpp"
#include "internal/x64_state.hpp"

#pragma GCC visibility push(hidden)

namespace yukiihook::detail::engine_internal {

struct ProxyRecord;

// Prepare once before publishing any entry. A later caller may impose a smaller
// budget only if the published full-XCR0 image also fits that budget.
[[nodiscard]] bool prepare_x64_proxy_dispatch(size_t max_stack_bytes) noexcept;

// Clear caller-saved SIMD/XSAVE vector state after patch/unwind setup so
// copied NativeUnwindRow or guard addresses cannot linger in ZMM/YMM/XMM
// across clone() and surface in peer xsave64 frames during QuiesceGuard scans.
void scrub_x64_volatile_simd_regs() noexcept;

// Link-time immutable policy anchor. No FDE or personality pointer is written
// at runtime. Proxy publication requires the engine cleanup personality.
[[nodiscard]] bool x64_proxy_unwind_ready() noexcept;
void sanitize_x64_unwind_after_fork_child() noexcept;

// The caller retains the record and has stopped admission before waiting.
// Current-thread calls may finish after self-uninstall returns. Reentrant
// access during shadow mutation is rejected instead of waiting on itself.
[[nodiscard]] bool wait_for_x64_proxy_callbacks(ProxyRecord* record) noexcept;

struct X64ProxyEnterResult {
  void* target;
  uintptr_t call_entry;
};
static_assert(sizeof(X64ProxyEnterResult) == sizeof(void*) + sizeof(uintptr_t));
#if defined(__x86_64__)
static_assert(sizeof(X64ProxyEnterResult) == 16);
#endif

}  // namespace yukiihook::detail::engine_internal

#if defined(__linux__) && defined(__x86_64__)
extern "C" {
void yukiihook_proxy_dispatch_x64() noexcept;
void yukiihook_proxy_dispatch_x64_end() noexcept;
void yukiihook_proxy_exit_x64() noexcept;
void yukiihook_proxy_exit_x64_end() noexcept;
void yukiihook_x64_unwind_landingpad() noexcept;
void yukiihook_x64_unwind_landingpad_end() noexcept;

yukiihook::detail::engine_internal::X64ProxyEnterResult yukiihook_proxy_enter_x64(
    void* record, uintptr_t caller_rip, uintptr_t entry_sp, uintptr_t caller_rbp,
    void* saved_registers = nullptr) noexcept;
void yukiihook_proxy_leave_x64(uint64_t index, uintptr_t entry_sp, uintptr_t caller_rip) noexcept;
// Shared normal/exception completion; the caller already owns local CFI and
// has retained every value needed after the CALL metadata can be reused.
[[nodiscard]] bool yukiihook_proxy_complete_x64(uint64_t index, uintptr_t entry_sp,
                                                uintptr_t caller_rip) noexcept;
}
#endif

#pragma GCC visibility pop

#endif  // YUKIIHOOK_SRC_INTERNAL_X64_PROXY_HPP_
