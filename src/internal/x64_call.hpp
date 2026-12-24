// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Rouyashiki <https://rouyashiki.org>

#ifndef YUKIIHOOK_SRC_INTERNAL_X64_CALL_HPP_
#define YUKIIHOOK_SRC_INTERNAL_X64_CALL_HPP_

#include <cstddef>
#include <cstdint>

#include "internal/intel_return_slots.hpp"

#pragma GCC visibility push(hidden)

namespace yukiihook::arch::x64 {

inline constexpr size_t kCallStride = 64U;
inline constexpr size_t kCallEntryOffset = 8U;
inline constexpr size_t kCallReturnOffset = 16U;
inline constexpr size_t kCallLocalCfiOffset = 26U;
inline constexpr size_t kCallCodeSize = 38U;
inline constexpr size_t kCallCount = YUKIIHOOK_INTEL_RETURN_COUNT;

struct alignas(64) CallMetadata {
  uint64_t caller_rip;
  uint64_t entry_sp;
  uint64_t owner;
  uint64_t seq;
  uint64_t generation;
  uint64_t frame;
  uint64_t record;
  uint64_t exit_dispatcher;
};
static_assert(sizeof(CallMetadata) == 64U && alignof(CallMetadata) == 64U);
static_assert(offsetof(CallMetadata, caller_rip) == 0U);
static_assert(offsetof(CallMetadata, entry_sp) == 8U);
static_assert(offsetof(CallMetadata, owner) == 16U);
static_assert(offsetof(CallMetadata, seq) == 24U);
static_assert(offsetof(CallMetadata, generation) == 32U);
static_assert(offsetof(CallMetadata, frame) == 40U);
static_assert(offsetof(CallMetadata, record) == 48U);
static_assert(offsetof(CallMetadata, exit_dispatcher) == 56U);

// No default clearing: dispatcher callers provide uninitialized output storage.
// These routines publish every field explicitly only after success is known.
struct CallRequest {
  uint64_t caller_rip;
  uint64_t entry_sp;
  uint64_t owner;
  uint64_t seq;
  uint64_t frame;
  uint64_t record;
  uint64_t exit_dispatcher;
};

struct CallToken {
  uint32_t index;
  uint32_t reserved;
  uint64_t generation;
};

struct CallIdentity {
  CallToken token;
  uint64_t owner;
  uint64_t seq;
  uint64_t entry_sp;
};

struct CallLease {
  uintptr_t address;
  uintptr_t return_pc;
  const CallMetadata* metadata;
  CallIdentity identity;
};

struct CallSnapshot {
  CallIdentity identity;
  uint64_t caller_rip;
  uint64_t frame;
  uint64_t record;
  uint64_t exit_dispatcher;
};

// Trusted function-boundary dispatcher only: target is in R11, RSP=S+8, all
// argument registers (including AL) and original stack arguments are restored.
// exit_dispatcher must name a permanent ENDBR assembly entry. It receives
// RSP=S-8, index at [RSP], original caller RIP at [RSP+8], and intact return
// payload. Its CFI starts with CFA=RSP+16 and RIP at CFA-8. Save that payload
// before C++ calls; the final helper return must be a real F2 RET.
// C/S/owner/seq/frame/record/exit remain immutable while leased. Metadata and
// output must be disjoint. Cross-thread publication needs release/acquire.
// All failures preserve output. The allocator never waits on another writer.
// frame and record are opaque and may be zero. These are try operations: a
// competing writer can cause a transient failure even for a current identity.
[[nodiscard]] bool reserve_call(const CallRequest& request, CallLease* out) noexcept;

// Only before any execution/CFI reader can enter the call slot. Not a general
// live-call release operation. All identity fields must match the current lease.
[[nodiscard]] bool cancel_call_unentered(const CallIdentity& identity) noexcept;

// The exit has already copied C to its real stack and switched to local CFI.
// Logical frame lookup supplies the expected owner/seq/S/generation. On success
// the snapshot owns all metadata needed later; it must not alias the metadata.
[[nodiscard]] bool begin_call_return(const CallIdentity& identity, CallSnapshot* out) noexcept;

// After the local-CFI snapshot and required engine ownership have been retained.
// No later callback or CFI reader may access reusable slot metadata. Reentrant
// callers can immediately reuse the slot; stale snapshots cannot release it.
[[nodiscard]] bool release_call_after_local_cfi(const CallSnapshot& snapshot) noexcept;

// Exception/longjmp/owner cleanup only, after proving that no executing PC,
// real return PC, paused fiber, or active unwind reader can reference this lease.
[[nodiscard]] bool abandon_call_after_quiescence(const CallIdentity& identity) noexcept;

[[nodiscard]] bool is_call_entry(uintptr_t address) noexcept;
// Point-in-time token observation only. Does not pin metadata or authenticate
// owner/seq/S. A concurrent Writing state is deliberately not reported live.
[[nodiscard]] bool call_token_is_live(const CallToken& token) noexcept;
// Diagnostic observation only; concurrent publishers require external quiescence.
[[nodiscard]] bool call_slots_idle() noexcept;
void sanitize_calls_after_fork_child(const uint64_t* retained_bits,
                                     const uintptr_t* poisoned_owners, size_t poisoned_count,
                                     bool keep_all_live) noexcept;

}  // namespace yukiihook::arch::x64

#if defined(__linux__) && defined(__x86_64__)
extern "C" void yukiihook_x64_call_slots_base() noexcept;
extern "C" void yukiihook_x64_call_slots_end() noexcept;
#endif

#pragma GCC visibility pop

#endif  // YUKIIHOOK_SRC_INTERNAL_X64_CALL_HPP_
