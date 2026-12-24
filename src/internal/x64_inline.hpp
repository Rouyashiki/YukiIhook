// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Rouyashiki <https://rouyashiki.org>

#ifndef YUKIIHOOK_SRC_INTERNAL_X64_INLINE_HPP_
#define YUKIIHOOK_SRC_INTERNAL_X64_INLINE_HPP_

#include "internal/engine.hpp"

namespace yukiihook::detail {
struct PatchMigrationObservation;
}

#pragma GCC visibility push(hidden)

namespace yukiihook::detail::engine_internal {
struct InstrumentRecord;

// Read under the target-registry lock, which retains the active or retired
// inline state. Landing bindings are immutable after original publication.
[[nodiscard]] bool translate_x64_inline_landing_pc(const void* state, uintptr_t trampoline,
                                                   uintptr_t pc, uintptr_t* original) noexcept;
[[nodiscard]] bool translate_x64_inline_relay_pc(const void* state, uintptr_t pc,
                                                 uintptr_t* original) noexcept;
[[nodiscard]] bool translate_x64_inline_trampoline_pc(const void* state, uintptr_t trampoline,
                                                      uintptr_t pc, bool is_return_address,
                                                      uintptr_t* original) noexcept;

// Management callers preflight unwind providers before taking subsystem locks.
// Installation also acquires source/module leases and loads original carriers;
// call it outside subsystem locks and loader callbacks. Provider descriptors are
// observed, including fork inheritance, never lazily initialized.
// One management owner serializes operations on each handle.

// Finalized publication history only. This is not an execution-reader lease.
// Unknown is sticky; a later success or restore cannot certify earlier raw PCs.
enum class X64PublicationAdmission : uint8_t { kUnpublished, kNoRawPublication, kUnknownOrRaw };

class X64PublicationAdmissionLedger {
 public:
  [[nodiscard]] X64PublicationAdmission value() const noexcept { return value_; }
  void note_publish_result(uint8_t patch_result, bool sync_confirmed,
                           const yukiihook_c_patch_backend& backend,
                           const InstructionSyncPlan& sync_plan,
                           const PatchMigrationObservation& observation) noexcept;

 private:
  X64PublicationAdmission value_ = X64PublicationAdmission::kUnpublished;
};

// Restoration can expose a native source entry without creating a tracked
// frame. A self-PC mapping is therefore a migration, even if its address is
// unchanged. This history is independent of the installation's publication.
class X64RestorationAdmissionLedger {
 public:
  void note_restore_result(uint8_t result, bool sync_confirmed,
                           const yukiihook_c_patch_backend& backend,
                           const InstructionSyncPlan& plan,
                           const PatchMigrationObservation& observation) noexcept {
    if (result != YUKIIHOOK_C_PATCH_RESULT_REJECTED)
      history_.note_publish_result(result, sync_confirmed, backend, plan, observation);
  }
  void note_unattributed_restoration() noexcept { unattributed_ = true; }
  [[nodiscard]] bool certified_no_raw_entries() const noexcept {
    return !unattributed_ && history_.value() == X64PublicationAdmission::kNoRawPublication;
  }

 private:
  X64PublicationAdmissionLedger history_{};
  bool unattributed_ = false;
};

// One management owner serializes access. Failure preserves output. An in-flight
// publication is unknown; no result here admits readers or permits reclamation.
[[nodiscard]] bool inspect_x64_inline_publication_admission(
    const yukiihook_c_hook* hook, X64PublicationAdmission* output) noexcept;

// Borrowed only during installation. Each native carrier attempt invokes create
// synchronously outside subsystem locks and loader callbacks. A nonnegative FD
// transfers on every prepare return; it must be a fresh empty unlinked regular
// file with exclusive write ownership and no aliases or mappings. A negative
// result fails preparation without falling back to memfd. Null selects memfd.
// No backing callback is invoked for an original without native unwind metadata.
struct X64OriginalBacking {
  int (*create)(void*) noexcept = nullptr;
  void* user_data = nullptr;
};

// Native backend entry points shared by the public Intel engine and its
// lifecycle tests.
// Engine planning may request an extended original prefix (bytes after a kept
// ENDBR, at most the bounded source window). This changes relocation coverage,
// not the logical 5/14/2-byte entry patch. Zero selects the minimal prefix.
// Originals normally use a hidden managed CALL that preserves the visible
// context. On exhaustion, a recursive original may reuse the lifetime pin
// of a verified ancestor for the same record. Without a pin it raises UD2.
[[nodiscard]] int32_t install_x64_inline(
    void* target, void* replacement, bool closure, void* user_data,
    const yukiihook_c_install_options* options, yukiihook_c_hook* hook, void** original,
    size_t minimum_original_bytes = 0U, const X64OriginalBacking* backing = nullptr,
    InstrumentRecord* instrument = nullptr, bool internal_slots = false) noexcept;
// Management-only diagnostic for this invocation's restore helper. Reset before
// any early return; attempted=false never certifies a restore or refusal cause.
// The reason comes only from that helper's PatchMigrationObservation.
struct X64RestoreAttemptObservation {
  bool attempted = false;
  uint8_t result = YUKIIHOOK_C_PATCH_RESULT_REJECTED;
  bool signal_context_unverified = false;
};
[[nodiscard]] int32_t uninstall_x64_inline(
    yukiihook_c_hook* hook, X64RestoreAttemptObservation* restore_attempt = nullptr,
    uint32_t mode = YUKIIHOOK_C_UNHOOK_RESTORE_BYTES) noexcept;
[[nodiscard]] bool can_unhook_x64_inline_now(const yukiihook_c_hook* hook) noexcept;
[[nodiscard]] int32_t reclaim_x64_inline(yukiihook_c_hook* hook) noexcept;
void note_x64_inline_transaction(yukiihook_c_hook* hook, uint8_t result, bool synchronized,
                                 bool restoring,
                                 const PatchMigrationObservation& observation) noexcept;
[[nodiscard]] bool cancel_x64_inline_transaction(yukiihook_c_hook* hook) noexcept;
[[nodiscard]] bool detach_unmapped_x64_inline(yukiihook_c_hook* hook) noexcept;

// Restored installations own all executable/metadata resources independently
// of the released public control handle. Force bypasses time, never execution
// eligibility or Never. No loader operation runs under the queue mutex.
void drain_x64_inline_retired(bool force) noexcept;
[[nodiscard]] size_t drain_x64_inline_retired_in_range(uintptr_t image_begin, uintptr_t image_end,
                                                       uint64_t instance_token = 0U) noexcept;
[[nodiscard]] size_t x64_inline_retired_count() noexcept;
[[nodiscard]] bool x64_inline_retired_idle() noexcept;
[[nodiscard]] bool x64_inline_retired_strictly_empty() noexcept;
// After restoring all SymbolHooks in a loader image, check whether any of their
// retired owners still retain source storage. This includes cleanup in progress;
// false does not describe other live hooks or unrelated metadata dependencies.
[[nodiscard]] bool x64_inline_retired_source_in_use(uintptr_t image_begin, uintptr_t image_end,
                                                    uint64_t instance_token = 0U) noexcept;
void purge_unmapped_x64_inline_in_range(uint64_t instance_token, uintptr_t start,
                                        uintptr_t end) noexcept;
[[nodiscard]] bool sanitize_x64_inline_retired_after_fork_child() noexcept;
// Preserve an intentionally permanent registration and its complete ledger.
[[nodiscard]] int32_t abandon_x64_inline(yukiihook_c_hook* hook) noexcept;

struct X64OriginalRetirement {
  void* original = nullptr;
  void* dispatch_entry = nullptr;
  uint64_t dispatch_generation = 0;
};

// Explicit external proof for a queued installation, identified without the
// former control handle. Never and in-progress cleanup remain ineligible;
// inherited loader-cleanup uncertainty requires a separate ownership proof.
[[nodiscard]] int32_t reclaim_retired_x64_inline_after_external_quiescence(
    const X64OriginalRetirement& retirement) noexcept;

// Internal lifecycle/test coordinator boundary. Withdraw future original-call
// admission and establish that raw callers, suspended fibers, external unwind
// cursors and handler/exception metadata users have finished before calling.
// Empty proxy stacks or code/return snapshots alone do not establish this.
// Identity rejects a stale installation. This entry applies while the control
// handle still owns its resources. A successful normal uninstall transfers
// resources into the retired queue; use the handle-independent proof above.
// Once this operation begins, do not use the original callable again, including
// after indeterminate cleanup; only retry resource retirement with its identity.
[[nodiscard]] int32_t reclaim_x64_inline_after_external_quiescence(
    yukiihook_c_hook* hook, const X64OriginalRetirement& retirement) noexcept;

}  // namespace yukiihook::detail::engine_internal

#pragma GCC visibility pop

#endif  // YUKIIHOOK_SRC_INTERNAL_X64_INLINE_HPP_
