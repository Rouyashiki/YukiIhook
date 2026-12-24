// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Rouyashiki <https://rouyashiki.org>

#ifndef YUKIIHOOK_SRC_INTERNAL_TRAP_DISPATCH_HPP_
#define YUKIIHOOK_SRC_INTERNAL_TRAP_DISPATCH_HPP_

#include <signal.h>

#include <cstdint>

#include "internal/config.hpp"

#pragma GCC visibility push(hidden)

namespace yukiihook::trap_dispatch {

// Architecturally permanently-undefined encodings that raise SIGILL without colliding with
// ptrace/debugger BRK/BKPT software breakpoints.
inline constexpr uint32_t kA64TrapUdf = 0x00005949U;  // UDF #0x5949
inline constexpr uint32_t kA32TrapUdf = 0xe7f594f9U;  // UDF #0x5949
inline constexpr uint16_t kT16TrapUdf = 0xde59U;      // UDF #0x59 (2 bytes)
inline constexpr uint16_t kT32TrapUdfHw0 = 0xf7f5U;   // UDF.W #0x5949 (4 bytes, hw0)
inline constexpr uint16_t kT32TrapUdfHw1 = 0xa949U;   // UDF.W #0x5949 (4 bytes, hw1)

#if !YUKIIHOOK_ENABLE_TRAP_FALLBACK
namespace detail {
[[nodiscard]] inline bool try_handle_trap_sigill(int, siginfo_t*, void*) noexcept { return false; }
}  // namespace detail

inline void set_global_fallback(bool) noexcept {}
[[nodiscard]] inline bool get_global_fallback() noexcept { return false; }
[[nodiscard]] inline bool register_trap(uintptr_t, uintptr_t, bool = true,
                                        uint64_t* out_gen = nullptr) noexcept {
  if (out_gen != nullptr) *out_gen = 0ULL;
  return false;
}
[[nodiscard]] inline bool redirect_trap(uintptr_t, uintptr_t, uint64_t = 0ULL) noexcept {
  return false;
}
inline void commit_trap(uintptr_t, uint64_t = 0ULL) noexcept {}
inline void unregister_trap(uintptr_t, uint64_t = 0ULL, bool = true) noexcept {}
inline void mark_trap_bypassed(uintptr_t, uint64_t = 0ULL, bool = false) noexcept {}
inline void drain_trap_tombstones(bool = false, uint64_t = 20000000ULL) noexcept {}
[[nodiscard]] inline bool trap_idle() noexcept { return true; }
[[nodiscard]] inline bool trap_has_active_or_bypassed() noexcept { return false; }
[[nodiscard]] inline bool trap_strictly_empty() noexcept { return true; }
[[nodiscard]] inline bool handlers_idle() noexcept { return true; }
inline void sanitize_after_fork_child() noexcept {}
#else
namespace detail {
[[nodiscard]] bool try_handle_trap_sigill(int sig, siginfo_t* info, void* raw_uctx) noexcept;
}  // namespace detail

void set_global_fallback(bool enabled) noexcept;
[[nodiscard]] bool get_global_fallback() noexcept;
[[nodiscard]] bool register_trap(uintptr_t raw_pc, uintptr_t landing_target,
                                 bool clear_it_state = true, uint64_t* out_gen = nullptr) noexcept;
[[nodiscard]] bool redirect_trap(uintptr_t raw_pc, uintptr_t new_landing_target,
                                 uint64_t expected_gen = 0ULL) noexcept;
void commit_trap(uintptr_t raw_pc, uint64_t expected_gen = 0ULL) noexcept;
void unregister_trap(uintptr_t raw_pc, uint64_t expected_gen = 0ULL,
                     bool restore_prev_bypassed = true) noexcept;
void mark_trap_bypassed(uintptr_t raw_pc, uint64_t expected_gen = 0ULL,
                        bool bypassed = true) noexcept;
void drain_trap_tombstones(bool immediate_if_quiesced = false,
                           uint64_t grace_ns = 20000000ULL) noexcept;
[[nodiscard]] bool trap_idle() noexcept;
[[nodiscard]] bool trap_has_active_or_bypassed() noexcept;
[[nodiscard]] bool trap_strictly_empty() noexcept;
// Observe only after excluding new entries; it does not itself retire handlers.
[[nodiscard]] bool handlers_idle() noexcept;
void sanitize_after_fork_child() noexcept;
#endif  // YUKIIHOOK_ENABLE_TRAP_FALLBACK

}  // namespace yukiihook::trap_dispatch

#pragma GCC visibility pop

#endif  // YUKIIHOOK_SRC_INTERNAL_TRAP_DISPATCH_HPP_
