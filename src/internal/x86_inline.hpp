// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Rouyashiki <https://rouyashiki.org>

#ifndef YUKIIHOOK_SRC_INTERNAL_X86_INLINE_HPP_
#define YUKIIHOOK_SRC_INTERNAL_X86_INLINE_HPP_

#include "internal/engine.hpp"

namespace yukiihook::detail {
struct PatchMigrationObservation;
}

#pragma GCC visibility push(hidden)
namespace yukiihook::detail::engine_internal {
// Called with the target-registry lock retaining the immutable inline state.
// trampoline is the registry snapshot; no mutable loader lease is inspected.
[[nodiscard]] bool translate_x86_inline_landing_pc(const void* state, uintptr_t trampoline,
                                                   uintptr_t pc, uintptr_t* original) noexcept;
[[nodiscard]] bool x86_inline_copy_original_bytes(const void* state, uintptr_t* out_entry,
                                                  uint8_t* out_bytes, size_t out_cap,
                                                  size_t* out_len) noexcept;
struct InstrumentRecord;

enum class X86PublicationAdmission : uint8_t { kUnpublished, kNoRawPublication, kUnknownOrRaw };

// Publication history excludes untracked PC migration from automatic retirement.
// A later successful write cannot erase a previous indeterminate publication.
class X86PublicationAdmissionLedger {
 public:
  [[nodiscard]] X86PublicationAdmission value() const noexcept { return value_; }
  void note_publish_result(uint8_t result, bool synchronized,
                           const yukiihook_c_patch_backend& backend,
                           const InstructionSyncPlan& plan,
                           const PatchMigrationObservation& observation) noexcept;

 private:
  X86PublicationAdmission value_ = X86PublicationAdmission::kUnpublished;
};

class X86RestorationAdmissionLedger {
 public:
  void note_restore_result(uint8_t result, bool synchronized,
                           const yukiihook_c_patch_backend& backend,
                           const InstructionSyncPlan& plan,
                           const PatchMigrationObservation& observation) noexcept {
    if (result != YUKIIHOOK_C_PATCH_RESULT_REJECTED)
      history_.note_publish_result(result, synchronized, backend, plan, observation);
  }
  void note_unattributed_restoration() noexcept { unattributed_ = true; }
  [[nodiscard]] bool certified_no_raw_entries() const noexcept {
    return !unattributed_ && history_.value() == X86PublicationAdmission::kNoRawPublication;
  }

 private:
  X86PublicationAdmissionLedger history_{};
  bool unattributed_ = false;
};

// Management calls serialize operations on one handle. Managed originals
// preserve the visible closure context. Only a verified recursive ancestor
// can supply a missing lifetime pin. PUSH thunks always need a return slot.
[[nodiscard]] int32_t install_x86_inline(void* target, void* replacement, bool closure,
                                         void* user_data,
                                         const yukiihook_c_install_options* options,
                                         yukiihook_c_hook* hook, void** original,
                                         size_t minimum_original_bytes = 0U,
                                         InstrumentRecord* instrument = nullptr,
                                         bool internal_slots = false) noexcept;

struct X86RestoreAttemptObservation {
  bool attempted = false;
  uint8_t result = YUKIIHOOK_C_PATCH_RESULT_REJECTED;
  bool signal_context_unverified = false;
};
[[nodiscard]] int32_t uninstall_x86_inline(
    yukiihook_c_hook* hook, X86RestoreAttemptObservation* observation = nullptr,
    uint32_t mode = YUKIIHOOK_C_UNHOOK_RESTORE_BYTES) noexcept;
[[nodiscard]] bool can_unhook_x86_inline_now(const yukiihook_c_hook* hook) noexcept;
[[nodiscard]] int32_t reclaim_x86_inline(yukiihook_c_hook* hook) noexcept;
void note_x86_inline_transaction(yukiihook_c_hook* hook, uint8_t result, bool synchronized,
                                 bool restoring,
                                 const PatchMigrationObservation& observation) noexcept;
[[nodiscard]] bool cancel_x86_inline_transaction(yukiihook_c_hook* hook) noexcept;
[[nodiscard]] bool detach_unmapped_x86_inline(yukiihook_c_hook* hook) noexcept;
[[nodiscard]] int32_t abandon_x86_inline(yukiihook_c_hook* hook) noexcept;

void drain_x86_inline_retired(bool force) noexcept;
[[nodiscard]] size_t drain_x86_inline_retired_in_range(uintptr_t image_begin, uintptr_t image_end,
                                                       uint64_t instance_token = 0U) noexcept;
[[nodiscard]] size_t x86_inline_retired_count() noexcept;
[[nodiscard]] bool x86_inline_retired_idle() noexcept;
[[nodiscard]] bool x86_inline_retired_strictly_empty() noexcept;
// Covers retired owners and cleanup in progress whose original tails still
// reference this image. Live hooks and unrelated metadata are checked separately.
[[nodiscard]] bool x86_inline_retired_source_in_use(uintptr_t image_begin, uintptr_t image_end,
                                                    uint64_t instance_token = 0U) noexcept;
void purge_unmapped_x86_inline_in_range(uint64_t instance_token, uintptr_t start,
                                        uintptr_t end) noexcept;
[[nodiscard]] bool sanitize_x86_inline_retired_after_fork_child() noexcept;
[[nodiscard]] bool inspect_x86_inline_publication_admission(
    const yukiihook_c_hook* hook, X86PublicationAdmission* output) noexcept;

struct X86OriginalRetirement {
  void* original = nullptr;
  void* dispatch_entry = nullptr;
  uint64_t dispatch_generation = 0U;
};

// The caller has withdrawn all callable aliases and finished suspended code,
// foreign stack/unwind readers and callbacks before providing this proof.
[[nodiscard]] int32_t reclaim_x86_inline_after_external_quiescence(
    yukiihook_c_hook* hook, const X86OriginalRetirement& retirement) noexcept;
[[nodiscard]] int32_t reclaim_retired_x86_inline_after_external_quiescence(
    const X86OriginalRetirement& retirement) noexcept;

}  // namespace yukiihook::detail::engine_internal
#pragma GCC visibility pop

#endif  // YUKIIHOOK_SRC_INTERNAL_X86_INLINE_HPP_
