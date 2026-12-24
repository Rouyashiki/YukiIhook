// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Rouyashiki <https://rouyashiki.org>

#ifndef YUKIIHOOK_SRC_INTERNAL_X64_ENTRY_HPP_
#define YUKIIHOOK_SRC_INTERNAL_X64_ENTRY_HPP_

#include <cstddef>
#include <cstdint>

#include "internal/config.hpp"

#pragma GCC visibility push(hidden)

namespace yukiihook::arch::x64 {

inline constexpr size_t kEntryStride = 32U;
#if YUKIIHOOK_PROFILE_LITE
inline constexpr size_t kEntryCount = 64U;
#else
inline constexpr size_t kEntryCount = 512U;
#endif

struct EntryLease {
  uintptr_t address = 0U;
  uint64_t generation = 0U;
};

// The dispatcher receives the original RSP minus 136, with record at [RSP].
// All GPRs and flags are unchanged; the original 128-byte Red Zone is intact.
// Its first instruction must save flags before CLD or any flag-changing work.
// Both pointers remain immutable while leased. Publish the returned entry only
// after reserving all resources needed by the dispatcher. Failure preserves out.
// Cross-thread lease publication requires a release/acquire channel.
[[nodiscard]] bool reserve_entry(void* record, void* dispatcher, EntryLease* out) noexcept;

// The caller must first retire every possible entry user and metadata reference.
// A successful release permits immediate metadata reuse, but never unmaps code.
// Stale generations fail without changing the current lease or its metadata.
[[nodiscard]] bool release_entry_after_quiescence(EntryLease lease) noexcept;

[[nodiscard]] bool is_entry_address(uintptr_t address) noexcept;

}  // namespace yukiihook::arch::x64

#if defined(__linux__) && defined(__x86_64__)
extern "C" void yukiihook_x64_entry_slots_base() noexcept;
extern "C" void yukiihook_x64_entry_slots_end() noexcept;
#endif

#pragma GCC visibility pop

#endif  // YUKIIHOOK_SRC_INTERNAL_X64_ENTRY_HPP_
