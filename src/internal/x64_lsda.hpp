// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Rouyashiki <https://rouyashiki.org>

#ifndef YUKIIHOOK_SRC_INTERNAL_X64_LSDA_HPP_
#define YUKIIHOOK_SRC_INTERNAL_X64_LSDA_HPP_

#include <cstddef>
#include <cstdint>

#include "arch/x86.hpp"
#include "internal/backtracer.hpp"

#pragma GCC visibility push(hidden)

namespace yukiihook::lsda {

inline constexpr size_t kMaxSourceBytes = 65536U;
inline constexpr size_t kMaxOutputBytes = 16384U;
inline constexpr size_t kMaxActionBytes = 4096U;
inline constexpr size_t kMaxSpecBytes = 4096U;
inline constexpr size_t kMaxActions = 256U;
inline constexpr size_t kMaxTypes = 256U;
inline constexpr size_t kMaxReferences = kMaxTypes + arch::x86::kMaxBlockInstructions + 2U;

enum class Error : uint8_t { kNone, kInvalidArgument, kMalformed, kUnsupported, kCapacity };

struct Reference {
  uintptr_t address = 0U;
  bool executable = false;
};

struct X86LandingBinding {
  uintptr_t source_pc = 0U;
  uint32_t code_offset = 0U;
  uint32_t code_size = 0U;
};

struct X86PicLandingMap {
  const X86LandingBinding* bindings = nullptr;
  size_t count = 0U;
  // Complete immutable text size, including the separately described landing
  // stubs. Offsets are relative to the main FDE start, plan.destination.
  uint32_t code_size = 0U;
};

using X64LandingBinding = X86LandingBinding;
using X64PicLandingMap = X86PicLandingMap;

// Management-only conversion of positively identified GCC/LLVM Itanium Intel
// tables. A personality pointer alone does not establish this language format.
// The leased source contract of NativeUnwindSource applies throughout this call;
// the caller must also retain the defining code, personality and all referenced
// typeinfo images for every use of the result (including cached exception data).
//
// Output call-site offsets are relative to plan.destination, its FDE region start.
// Explicit absolute LPStart=1 and strictly positive landing-pad offsets support
// mapped internal and original external pads, including older LLVM personalities
// which incorrectly treat an explicit zero LPStart as omitted. Type pointers
// become native-width absolute pointers (64 bits for x64, 32 bits for x86).
// The destination must therefore
// be the final, verified load address. This function does not acquire any lease.
// Missing call-site ranges remain missing, preserving native terminate behavior.
//
// Supports bounded direct/far inline expansions. Separate indirect CALL relays
// need their own FDE and rewrite_indirect_relay_x64 table. Source call-site bounds
// must fall on instruction boundaries. Uses an internal anonymous mmap scratch
// workspace; no loader, libc allocator or callback is used.
// Output storage and written must be disjoint from inputs and each other;
// failure preserves both outputs. Non-x64 hosts report kUnsupported.
[[nodiscard]] Error rewrite_x64(const backtracer::detail::NativeUnwindSource& source,
                                const backtracer::detail::NativeUnwindDescriptor& descriptor,
                                const arch::x86::BlockPlan& plan, uint8_t* output, size_t capacity,
                                size_t* written) noexcept;

// Relay-local call-site offsets with landing pads mapped through the main plan.
// The main destination must be final even for a position-independent plan. CALL
// return PCs belong to the copied instruction; its return jump uses the next
// source row. A resume relay uses the source continuation's call-site semantics.
// Each result belongs to that relay's own FDE, never the main carrier's FDE.
// The same source lifetime, bounds, alias and failure-atomicity rules apply.
[[nodiscard]] Error rewrite_indirect_relay_x64(
    const backtracer::detail::NativeUnwindSource& source,
    const backtracer::detail::NativeUnwindDescriptor& descriptor, const arch::x86::BlockPlan& plan,
    size_t instruction_index, uint8_t* output, size_t capacity, size_t* written) noexcept;
[[nodiscard]] Error rewrite_resume_relay_x64(
    const backtracer::detail::NativeUnwindSource& source,
    const backtracer::detail::NativeUnwindDescriptor& descriptor, const arch::x86::BlockPlan& plan,
    uint8_t* output, size_t capacity, size_t* written) noexcept;

// IA-32 uses the same bounded Itanium call-site/action/filter grammar. Native
// pointer encodings and the normalized LPStart/type table use four bytes; fixed
// udata8/sdata8 source fields still use eight. It accepts Mode::kX86 plans only.
// Other architectures report kUnsupported without changing either output.
[[nodiscard]] Error rewrite_x86(const backtracer::detail::NativeUnwindSource& source,
                                const backtracer::detail::NativeUnwindDescriptor& descriptor,
                                const arch::x86::BlockPlan& plan, uint8_t* output, size_t capacity,
                                size_t* written) noexcept;

// Loader-placement-independent IA-32 language data. LPStart is omitted and all
// landing offsets are relative to the main FDE's native region start. Internal
// pads must be original instruction boundaries; each used external source pad
// requires exactly one caller-provided, nonoverlapping carrier-local stub with
// valid native CFI at source_pc. Stubs lie beyond the main block and need their
// own FDEs preserving that source row, without a personality or LSDA. The caller
// must emit a state-neutral jump from each stub to its pinned source_pc.
// Missing, duplicate, overlapping or unused bindings are rejected. Main LSDA
// call-site ranges cover plan.code_size only, never the added landing stubs.
// The same failure/alias/lifetime rules as rewrite_x86 apply, also to the map.
[[nodiscard]] Error rewrite_x86_pic(const backtracer::detail::NativeUnwindSource& source,
                                    const backtracer::detail::NativeUnwindDescriptor& descriptor,
                                    const arch::x86::BlockPlan& plan,
                                    const X86PicLandingMap& landings, uint8_t* output,
                                    size_t capacity, size_t* written) noexcept;

// The x64 counterpart uses native-width type pointers and carrier-local landing
// stubs with x64 source CFI. It has the same strict binding and lifetime contract.
[[nodiscard]] Error rewrite_x64_pic(const backtracer::detail::NativeUnwindSource& source,
                                    const backtracer::detail::NativeUnwindDescriptor& descriptor,
                                    const arch::x86::BlockPlan& plan,
                                    const X64PicLandingMap& landings, uint8_t* output,
                                    size_t capacity, size_t* written) noexcept;

// Relay PIC tables route every used landing through a relay-local stub, also
// when the landing is inside the main block. After main placement, its stub
// jumps to that block's mapped instruction or the pinned external source pad.
// No main address is embedded in the immutable LSDA. Bindings are relative to
// the relay entry and must lie beyond its own emitted code, with native CFI.
[[nodiscard]] Error rewrite_indirect_relay_x64_pic(
    const backtracer::detail::NativeUnwindSource& source,
    const backtracer::detail::NativeUnwindDescriptor& descriptor, const arch::x86::BlockPlan& plan,
    size_t instruction_index, const X64PicLandingMap& landings, uint8_t* output, size_t capacity,
    size_t* written) noexcept;
[[nodiscard]] Error rewrite_resume_relay_x64_pic(
    const backtracer::detail::NativeUnwindSource& source,
    const backtracer::detail::NativeUnwindDescriptor& descriptor, const arch::x86::BlockPlan& plan,
    const X64PicLandingMap& landings, uint8_t* output, size_t capacity, size_t* written) noexcept;
[[nodiscard]] Error collect_indirect_relay_x64_pic_references(
    const backtracer::detail::NativeUnwindSource& source,
    const backtracer::detail::NativeUnwindDescriptor& descriptor, const arch::x86::BlockPlan& plan,
    size_t instruction_index, Reference* references, size_t capacity, size_t* written) noexcept;
[[nodiscard]] Error collect_resume_relay_x64_pic_references(
    const backtracer::detail::NativeUnwindSource& source,
    const backtracer::detail::NativeUnwindDescriptor& descriptor, const arch::x86::BlockPlan& plan,
    Reference* references, size_t capacity, size_t* written) noexcept;

// Collect the nonnull typeinfo addresses copied into normalized metadata and
// external original landing pads needed by that same conversion. Mapped internal
// pads (including the source-end continuation) name the future carrier and are
// excluded. Addresses are deduplicated; executable is true if any use is code.
// This uses the same bounded parser and language/source lease contract as rewrite,
// and does not call a loader or acquire leases. The caller retains each defining
// module before publishing or using the resulting original. Requires nonzero LSDA.
// Failure leaves references and written unchanged. Their storage must be disjoint
// from all inputs and each other; capacity is a count of Reference objects.
[[nodiscard]] Error collect_x64_references(
    const backtracer::detail::NativeUnwindSource& source,
    const backtracer::detail::NativeUnwindDescriptor& descriptor, const arch::x86::BlockPlan& plan,
    Reference* references, size_t capacity, size_t* written) noexcept;

[[nodiscard]] Error collect_x86_references(
    const backtracer::detail::NativeUnwindSource& source,
    const backtracer::detail::NativeUnwindDescriptor& descriptor, const arch::x86::BlockPlan& plan,
    Reference* references, size_t capacity, size_t* written) noexcept;

// Runs before the caller allocates cells/stubs: executable references are the
// external source landing PCs requiring bindings. It validates their exact
// native CFI rows but does not require or invent a destination mapping.
[[nodiscard]] Error collect_x86_pic_references(
    const backtracer::detail::NativeUnwindSource& source,
    const backtracer::detail::NativeUnwindDescriptor& descriptor, const arch::x86::BlockPlan& plan,
    Reference* references, size_t capacity, size_t* written) noexcept;

[[nodiscard]] Error collect_x64_pic_references(
    const backtracer::detail::NativeUnwindSource& source,
    const backtracer::detail::NativeUnwindDescriptor& descriptor, const arch::x86::BlockPlan& plan,
    Reference* references, size_t capacity, size_t* written) noexcept;

}  // namespace yukiihook::lsda

#pragma GCC visibility pop

#endif  // YUKIIHOOK_SRC_INTERNAL_X64_LSDA_HPP_
