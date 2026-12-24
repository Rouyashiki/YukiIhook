// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Rouyashiki <https://rouyashiki.org>

#ifndef YUKIIHOOK_SRC_INTERNAL_X64_SOURCE_HPP_
#define YUKIIHOOK_SRC_INTERNAL_X64_SOURCE_HPP_

#include "internal/x64_original.hpp"

struct dl_phdr_info;

#pragma GCC visibility push(hidden)

namespace yukiihook::x64_source {

enum class Error : uint8_t {
  kNone,
  kInvalidArgument,
  kAlreadyAcquired,
  kUnsupported,
  kNoImage,
  kNoUnwind,
  kNoFde,
  kModuleUnavailable,
  kIdentityUnavailable,
  kInvalidMetadata,
  kUnsupportedPersonality,
  kUnsupportedReference,
  kCapacity,
  kOutOfMemory,
  kReleaseFailed
};

#if defined(__x86_64__) || defined(__i386__)
inline constexpr size_t kModuleCapacity = 16U;
inline constexpr size_t kRangeCapacity = 256U;
enum class Phase : uint8_t { kEmpty, kAcquiring, kReady, kReleasePending };

// Stable exclusive management ownership: do not copy/move a live Lease. Source
// expressions and source.ranges borrow this object's owned snapshot and pinned
// modules. There is deliberately no destructor calling the loader from an
// arbitrary engine lock/reader context. release is explicit and management-only.
struct Lease {
  Lease() noexcept = default;
  Lease(const Lease&) = delete;
  Lease& operator=(const Lease&) = delete;
  backtracer::detail::NativeUnwindSource source{};
  backtracer::detail::NativeUnwindRow row{};
  x64_original::Language language = x64_original::Language::kUnknown;
  Phase phase = Phase::kEmpty;
  uintptr_t target = 0U;
  bounds_detail::VmaRange ranges[kRangeCapacity]{};
  size_t range_count = 0U;
  void* handles[kModuleCapacity]{};
  uintptr_t module_bases[kModuleCapacity]{};
  size_t module_count = 0U;
  [[nodiscard]] bool active() const noexcept { return phase != Phase::kEmpty; }
  [[nodiscard]] bool ready() const noexcept { return phase == Phase::kReady; }
};

// Outside subsystem locks, with target initially valid. Native SymbolHook
// operations may run inside the monitor's matched PRE_INIT scope: its exact
// source pin guard defers only a recursive constructor call for that image.
// Other loader callbacks require their own lifetime and reentry proof.
// Uses only real OS-loader images; custom/provider-only mappings are not pins.
// Main is identified by kernel auxv PHDR identity. A DSO handle must prove its
// actual source identity; a loader name, readable bytes or PHDR rescan alone is
// insufficient. No loader operations or allocation occur in iterator callbacks.
//
// A source/P-module handle retains conventional bound DT_NEEDED dependencies.
// This does not establish arbitrary user-fabricated RTTI/table ownership: such
// references require retain_reference before publication. Unknown hidden/native
// personalities are rejected, never inferred to have the GCC/LLVM table format.
// NoImage/NoUnwind/NoFde are clean absence; present malformed/unsupported native
// metadata is InvalidMetadata, not permission for an anonymous unwind fallback.
// Failure clears output after confirmed release. ReleaseFailed leaves explicit
// retained ownership in output and forbids freeing the Lease or using its rows.
[[nodiscard]] Error acquire(uintptr_t exact_pc, Lease* output) noexcept;

// Explicit code-only lease for a source already established to have cleanly
// absent native CFI. Uses the same actual OS-module identity/pin rules. Ready
// output has an empty row and unknown language; this is not an unwind-capable
// source and never authorizes ignoring present unsupported/malformed metadata.
[[nodiscard]] Error acquire_code(uintptr_t exact_pc, Lease* output) noexcept;

// Verify an existing non-main reference against the current iterator entry
// without entering the host's PHDR iterator again or taking ownership.
[[nodiscard]] Error verify_dso_handle(void* handle, const dl_phdr_info& image,
                                      uintptr_t pc) noexcept;

enum class HandleRefResult : uint8_t { kNo, kYes, kIndeterminate };

// Read the actual OS image identity and bounded exported witnesses to determine
// whether a loader handle resolves that image, including DT_NEEDED dependencies.
// Ambiguous dependency names conservatively retain all matching image candidates;
// interposed symbol bindings cannot establish that another candidate is unrelated.
// Returns kIndeterminate if bounded metadata or unresolved loader paths prevent
// a complete dependency graph. Filesystem lookup failures are not negative
// witnesses: aliases may have changed since the loader bound a dependency.
// A public root identity does not expose all retained images: even without
// DT_NEEDED, lazy symbol bindings can retain another image. An unmatched graph
// remains indeterminate instead of proving that the handle is unrelated.
// Without a proven root handle identity, failed exported lookups are also
// indeterminate; a parent can have no exports or have all witnesses shadowed.
// This does not acquire or release an image reference and is not a lifetime pin.
[[nodiscard]] HandleRefResult handle_references_image(void* handle, uintptr_t address) noexcept;

// Retain an additional resolved immutable metadata/typeinfo defining OS module.
// Call only before publication and outside subsystem locks, under the same
// matched PRE_INIT/reentry rules as acquire().
[[nodiscard]] Error retain_reference(Lease* lease, uintptr_t address,
                                     bool executable = false) noexcept;

// Caller has established that no code, unwind reader or cached exception data
// uses the source. Failed dlclose leaves its handle and kReleasePending intact;
// a later release may retry. The monitor identifies this exact owned-reference
// close separately from a user dlclose, avoiding recursive restore/drain while
// retaining unload notifications and the protocol for nested user closes.
// No blind mapping operations are performed.
[[nodiscard]] Error release(Lease* lease) noexcept;
#endif

}  // namespace yukiihook::x64_source

#pragma GCC visibility pop

#endif  // YUKIIHOOK_SRC_INTERNAL_X64_SOURCE_HPP_
