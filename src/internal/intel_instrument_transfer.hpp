// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Rouyashiki <https://rouyashiki.org>

#ifndef YUKIIHOOK_SRC_INTERNAL_INTEL_INSTRUMENT_TRANSFER_HPP_
#define YUKIIHOOK_SRC_INTERNAL_INTEL_INSTRUMENT_TRANSFER_HPP_

#include <cstddef>
#include <cstdint>

#include "internal/config.hpp"
#include "internal/quiesce.hpp"

#if defined(__linux__) && (defined(__x86_64__) || defined(__i386__)) && YUKIIHOOK_ENABLE_INSTRUMENT
#pragma GCC visibility push(hidden)
#if defined(__x86_64__)
extern "C" {
void yukiihook_x64_instrument_transfer_stubs_begin() noexcept;
void yukiihook_x64_instrument_transfer_stubs_end() noexcept;
}
#endif
namespace yukiihook::detail::engine_internal {
struct InstrumentRecord;
inline constexpr size_t kIntelInstrumentTransferSize = 32U;
struct IntelInstrumentTransferResult {
  uintptr_t address = 0U;
  bool uses_handoff = false;
};
[[nodiscard]] IntelInstrumentTransferResult get_intel_instrument_transfer(
    InstrumentRecord* record, uintptr_t target, bool absolute_stack,
    uintptr_t desired_stack) noexcept;
[[nodiscard]] bool prepare_intel_instrument_transfers(InstrumentRecord* record,
                                                      bool allow_mprotect_reuse) noexcept;
[[nodiscard]] size_t count_intel_instrument_transfers(const InstrumentRecord* record) noexcept;
[[nodiscard]] bool append_intel_instrument_transfer_guards(const InstrumentRecord* record,
                                                           quiesce_detail::GuardRange* ranges,
                                                           size_t* count, size_t capacity) noexcept;
// Call only after excluding dispatcher PCs, all transfer PCs, and saved/fiber continuations.
// A failed release retains its node and every remaining resource for a later retry.
[[nodiscard]] bool release_intel_instrument_transfers_after_quiescence(
    InstrumentRecord* record) noexcept;
void sanitize_intel_instrument_transfers_after_fork_child() noexcept;
}  // namespace yukiihook::detail::engine_internal
#pragma GCC visibility pop
#endif
#endif  // YUKIIHOOK_SRC_INTERNAL_INTEL_INSTRUMENT_TRANSFER_HPP_
