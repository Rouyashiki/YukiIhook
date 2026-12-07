// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Rouyashiki <https://rouyashiki.org>

#ifndef YUKIIHOOK_SRC_INTERNAL_ARM32_DEFLECTOR_HPP_
#define YUKIIHOOK_SRC_INTERNAL_ARM32_DEFLECTOR_HPP_

#include <cstddef>
#include <cstdint>

#include "internal/config.hpp"

#pragma GCC visibility push(hidden)

namespace yukiihook::arm32_deflector {

struct AcquiredCave {
  uint32_t cave_id = 0U;
  uintptr_t cave_addr = 0U;
  bool used_elf_gap = false;
};

[[nodiscard]] inline constexpr uintptr_t make_return_key(uintptr_t target_address) noexcept {
  return ((target_address & ~uintptr_t{1}) + 6U) | uintptr_t{1};
}

#if defined(__arm__)

void sanitize_after_fork_child() noexcept;
[[nodiscard]] uintptr_t lookup_route_exact(uintptr_t return_key) noexcept;
[[nodiscard]] uintptr_t lookup_or_fallback(uintptr_t return_key) noexcept;
[[nodiscard]] bool register_route(uintptr_t return_key, uintptr_t target_callable,
                                  uint32_t cave_id = 0U, uint64_t* gen_out = nullptr) noexcept;
void mark_route_bypassed(uintptr_t return_key, uint64_t expected_gen = 0ULL,
                         bool bypassed = true) noexcept;
void commit_route(uintptr_t return_key, uint64_t expected_gen = 0ULL) noexcept;
uintptr_t set_route_target(uintptr_t return_key, uintptr_t new_target,
                           uint64_t expected_gen = 0ULL) noexcept;
void release_route_immediate(uintptr_t return_key, uint64_t expected_gen = 0ULL,
                             bool allow_free_chunks = false,
                             bool restore_prev_bypassed = true) noexcept;
void retire_route(uintptr_t return_key, bool single_thread, uint64_t expected_gen = 0ULL) noexcept;
void release_cave_ref(uint32_t cave_id, bool immediate) noexcept;
void invalidate_range(uintptr_t start, size_t size, uint64_t instance_token) noexcept;
void drain_retired(bool force = false, bool allow_free_chunks = false) noexcept;
[[nodiscard]] bool idle() noexcept;
[[nodiscard]] bool has_active_or_bypassed() noexcept;
[[nodiscard]] bool strictly_empty() noexcept;
[[nodiscard]] uint32_t active_cave_count() noexcept;
[[nodiscard]] AcquiredCave acquire_or_alloc_cave(uintptr_t target_address,
                                                 uintptr_t dispatch_fn_a32,
                                                 bool allow_mprotect_reuse, bool allow_elf_gaps,
                                                 bool allow_dead_init_caves, bool allow_dl_iterate,
                                                 bool* indeterminate_out = nullptr) noexcept;

#else

inline void sanitize_after_fork_child() noexcept {}
[[nodiscard]] inline uintptr_t lookup_route_exact(uintptr_t) noexcept { return 0U; }
[[nodiscard]] inline uintptr_t lookup_or_fallback(uintptr_t return_key) noexcept {
  if (return_key <= 6U) return 0U;
  return ((return_key & ~uintptr_t{1}) - 6U) | uintptr_t{1};
}
[[nodiscard]] inline bool register_route(uintptr_t, uintptr_t, uint32_t = 0U,
                                         uint64_t* gen_out = nullptr) noexcept {
  if (gen_out != nullptr) *gen_out = 0ULL;
  return false;
}
inline void mark_route_bypassed(uintptr_t, uint64_t = 0ULL, bool = true) noexcept {}
inline void commit_route(uintptr_t, uint64_t = 0ULL) noexcept {}
inline uintptr_t set_route_target(uintptr_t, uintptr_t, uint64_t = 0ULL) noexcept { return 0U; }
inline void release_route_immediate(uintptr_t, uint64_t = 0ULL, bool = false,
                                    bool = true) noexcept {}
inline void retire_route(uintptr_t, bool, uint64_t = 0ULL) noexcept {}
inline void release_cave_ref(uint32_t, bool) noexcept {}
inline void invalidate_range(uintptr_t, size_t, uint64_t) noexcept {}
inline void drain_retired(bool = false, bool = false) noexcept {}
[[nodiscard]] inline bool idle() noexcept { return true; }
[[nodiscard]] inline bool has_active_or_bypassed() noexcept { return false; }
[[nodiscard]] inline bool strictly_empty() noexcept { return true; }
[[nodiscard]] inline uint32_t active_cave_count() noexcept { return 0U; }
[[nodiscard]] inline AcquiredCave acquire_or_alloc_cave(
    uintptr_t, uintptr_t, bool, bool, bool, bool, bool* indeterminate_out = nullptr) noexcept {
  if (indeterminate_out != nullptr) *indeterminate_out = false;
  return {};
}

#endif  // defined(__arm__)

}  // namespace yukiihook::arm32_deflector

#pragma GCC visibility pop

#endif  // YUKIIHOOK_SRC_INTERNAL_ARM32_DEFLECTOR_HPP_
