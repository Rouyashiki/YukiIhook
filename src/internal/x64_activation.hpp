// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Rouyashiki <https://rouyashiki.org>

#ifndef YUKIIHOOK_SRC_INTERNAL_X64_ACTIVATION_HPP_
#define YUKIIHOOK_SRC_INTERNAL_X64_ACTIVATION_HPP_

#include "internal/quiesce.hpp"
#include "internal/x64_source.hpp"

#pragma GCC visibility push(hidden)

namespace yukiihook::x64_activation {

enum class Error : uint8_t {
  kNone,
  kInvalidArgument,
  kAlreadyPrepared,
  kSourceUnavailable,
  kInvalidRow,
  kUnsupportedCfa,
  kUnsupportedReturn,
  kUnsupportedRbp,
  kStalePeer,
  kContextMismatch,
  kOutsideRow,
  kAddressOverflow,
  kOutsideStack,
  kCallerUnavailable,
  kUnsupportedStackPointer
};

#if defined(__linux__) && defined(__x86_64__)
// Management owns this object and its source lease exclusively. prepare parses
// native CFI before pausing peers. The source lease must stay ready and immutable
// through every recover call; this object borrows it and never acquires a pin.
class PreparedRow {
 public:
  PreparedRow() noexcept = default;
  PreparedRow(const PreparedRow&) = delete;
  PreparedRow& operator=(const PreparedRow&) = delete;
  [[nodiscard]] Error prepare(const x64_source::Lease& source, uintptr_t exact_pc) noexcept;

 private:
  friend struct RowAccess;
  const x64_source::Lease* source_ = nullptr;
  backtracer::detail::NativeUnwindRow row_{};
  bounds_detail::VmaRange executable_source_{};
  pid_t pid_ = 0;
};

// Both snapshots are prepared before pausing. Management keeps the complete
// stack range readable and stable while peers are paused. Caller ranges were
// checked executable during preflight and remain executable and held. They
// need a separately held module/code lease: a nonnull identity records that
// contract, it does not prove or obtain a pin. No loader lookup occurs here.
struct BorrowedMemory {
  uintptr_t stack_begin = 0U;
  uintptr_t stack_end = 0U;
  const bounds_detail::VmaRange* caller_ranges = nullptr;
  size_t caller_range_count = 0U;
  const void* caller_lease_identity = nullptr;
};

// Data valid only within the authenticated guard/source/caller borrow. This is
// neither an owner/frame receipt nor a native-context write/migration permit.
struct Activation {
  quiesce_detail::PausedPeerIdentity peer{};
  const void* source_lease_identity = nullptr;
  const void* caller_lease_identity = nullptr;
  uintptr_t cfa = 0U;
  uintptr_t entry_sp = 0U;
  uintptr_t caller_rip = 0U;
  uintptr_t caller_rbp = 0U;
};

// Guard and descriptor are manager-exclusive. Only ordinary nonsignal rows with
// CFA=RSP/RBP+constant, RIP=[CFA-8], RSP=default-same-value/CFA+0, and
// RBP=same-value/[CFA+constant] are supported.
// All other rules fail explicitly. No parser/loader/heap/TLS operation, context
// write or migration staging occurs while paused. Failure preserves *output.
[[nodiscard]] Error recover(const QuiesceGuard& guard,
                            const quiesce_detail::PausedPeerIdentity& peer, const PreparedRow& row,
                            const BorrowedMemory& memory, Activation* output) noexcept;
#endif

}  // namespace yukiihook::x64_activation

#pragma GCC visibility pop

#endif  // YUKIIHOOK_SRC_INTERNAL_X64_ACTIVATION_HPP_
