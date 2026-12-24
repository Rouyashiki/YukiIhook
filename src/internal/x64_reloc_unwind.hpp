// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Rouyashiki <https://rouyashiki.org>

#ifndef YUKIIHOOK_SRC_INTERNAL_X64_RELOC_UNWIND_HPP_
#define YUKIIHOOK_SRC_INTERNAL_X64_RELOC_UNWIND_HPP_

#include "arch/x86.hpp"
#include "internal/backtracer.hpp"
#include "internal/x64_elf_image.hpp"

#pragma GCC visibility push(hidden)

namespace yukiihook::reloc_unwind {

enum class Error : uint8_t {
  kNone,
  kInvalidArgument,
  kInvalidSource,
  kUnsupported,
  kLanguageDataRequired,
  kCapacity
};

#if defined(__x86_64__) || defined(__i386__)
struct Spec {
  const arch::x86::BlockPlan* plan = nullptr;
  backtracer::detail::NativeUnwindSource source{};
  uint32_t code_rva = elf_image::kTextOffset;
  uint32_t cfi_rva = elf_image::eh_frame_offset(1U);
  // Nonzero only after the original LSDA has been rewritten for this block.
  // This points into the carrier's separately owned read-only language payload.
  uint32_t lsda_rva = 0;
};

struct Result {
  size_t size = 0;
  elf_image::FdeIndex fde{};
  uintptr_t personality = 0;
  uintptr_t source_lsda = 0;
};

#if defined(__x86_64__)
// Normalize leased source CFI into one position-independent carrier CIE/FDE.
// Preserves all GPR rules and GNU argument size, including expansion-internal
// RSP/scratch states. The successful BlockPlan and source remain immutable for
// both validation and emission. No loader operations or allocations occur here.
// Every used indirect/resume relay needs its separately emitted FDE before the
// block is published. RIP-dependent expressions remain unsupported. Missing
// native CFI is never replaced with guessed rules.
// LOOP helper rows require its taken target to have CFI in the same source FDE.
// Failure leaves output and result unchanged; output cannot overlap any input.
[[nodiscard]] Error build_x64(const Spec& spec, uint8_t* output, size_t capacity,
                              Result* result) noexcept;

// Build the CIE/FDE for one original indirect CALL/JMP relay or the continuation
// relay. The Spec RVAs refer to that relay's own carrier, not the main block.
// CALL rows distinguish the executing source instruction from its return path;
// resume rows require the source continuation to belong to the same source FDE.
// Source LSDA requires an independently rewritten relay LSDA at lsda_rva; the
// main block's rewritten language table cannot be reused for a different PC map.
// These builders do not publish code, pin source images, or replace the caller's
// obligation to retain every relay through pending calls and unwind readers.
// Input immutability, no-overlap and failure atomicity match build_x64().
[[nodiscard]] Error build_indirect_relay_x64(const Spec& spec, size_t instruction_index,
                                             uint8_t* output, size_t capacity,
                                             Result* result) noexcept;
[[nodiscard]] Error build_resume_relay_x64(const Spec& spec, uint8_t* output, size_t capacity,
                                           Result* result) noexcept;

// Carrier-local landing stub: ENDBR64 followed by a NOTRACK RIP-indirect jump
// through its adjacent absolute target. The stub changes no stack or register
// state. Its FDE preserves the native source_pc row without personality/LSDA.
// The caller owns the target's source-PC mapping and all referenced lifetimes.
[[nodiscard]] Error build_x64_landing(const backtracer::detail::NativeUnwindSource& source,
                                      uintptr_t source_pc, const uint8_t* code, size_t code_size,
                                      uint32_t code_rva, uint32_t cfi_rva, uint8_t* output,
                                      size_t capacity, Result* result) noexcept;
#endif
#if defined(__i386__)
[[nodiscard]] Error build_x86(const Spec& spec, uint8_t* output, size_t capacity,
                              Result* result) noexcept;
#endif
#endif

}  // namespace yukiihook::reloc_unwind

#pragma GCC visibility pop

#endif  // YUKIIHOOK_SRC_INTERNAL_X64_RELOC_UNWIND_HPP_
