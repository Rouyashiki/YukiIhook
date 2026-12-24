// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Rouyashiki <https://rouyashiki.org>

#ifndef YUKIIHOOK_SRC_INTERNAL_X64_ORIGINAL_HPP_
#define YUKIIHOOK_SRC_INTERNAL_X64_ORIGINAL_HPP_

#include "internal/intel_caller_thunk.hpp"
#include "internal/x64_carrier.hpp"
#include "internal/x64_lsda.hpp"
#include "internal/x64_reloc_unwind.hpp"

#pragma GCC visibility push(hidden)

namespace yukiihook::x64_original {

enum class Language : uint8_t { kUnknown, kGccLlvmItanium };
enum class Error : uint8_t {
  kNone,
  kInvalidArgument,
  kUnsupported,
  kNoMemory,
  kInvalidCfi,
  kInvalidLanguageData,
  kCapacity,
  kBackingUnavailable,
  kLoadFailed,
  kAddressMismatch,
  kOwnershipIndeterminate,
  kRetryPlacement
};

#if defined(__x86_64__) || defined(__i386__)
// Borrowed during preparation. Each cell contains its landing's source_pc and
// remains immutable/alive with the resulting carrier. Stub offsets are relative
// to the main entry; their code and source-derived FDEs belong to this image.
struct X86PicExtras {
  lsda::X86PicLandingMap landings{};
  const uint32_t* pointer_cells = nullptr;
};
struct X64PicExtras {
  lsda::X64PicLandingMap landings{};
};
// Management-only composition of native CFI, rewritten LSDA and an exact-address
// original-code carrier. plan.destination must be the reservation's text start.
// Language is a positive identification of its personality, never inferred from
// a nonzero LSDA/personality pointer. Finish preparation before target patching,
// outside subsystem locks and loader callbacks.
//
// The caller retains source code, personality and typeinfo modules for all uses,
// including unwind readers and exception objects caching language tables. The
// resulting carrier lease does not acquire those source or execution leases.
// Follow carrier.load's reservation/FD/error ownership rules on every return.
[[nodiscard]] Error prepare(const backtracer::detail::NativeUnwindSource& source,
                            const arch::x86::BlockPlan& plan, Language language,
                            x64_carrier::Reservation* reservation, x64_carrier::Lease* output,
                            int owned_backing_fd = -1,
                            const arch::x86::CallerThunk* caller_thunk = nullptr) noexcept;

// The same producer using ordinary loader placement and an immutable ELF RVA0.
// observed_base is required and must not alias the inputs or output. It changes
// only after validating an actual loaded image. Position-independent plans may
// load at any base; their execution metadata must use output->entry afterward.
// Other plans require entry == plan.destination. A different placement is never callable: checked
// retirement must clear every loader/FD ownership field before kRetryPlacement
// returns an empty lease and the observed base for replanning. A failed close
// returns kOwnershipIndeterminate with a cleanup-only lease (entry == nullptr),
// which must be retired before attempting another load. Other producer/load
// failures leave observed_base unchanged. The source lifetime, management-only
// and transferred-FD contracts above also apply.
[[nodiscard]] Error prepare_owned(const backtracer::detail::NativeUnwindSource& source,
                                  const arch::x86::BlockPlan& plan, Language language,
                                  x64_carrier::Lease* output, uintptr_t* observed_base,
                                  int owned_backing_fd = -1,
                                  const arch::x86::CallerThunk* caller_thunk = nullptr,
                                  const X86PicExtras* extras = nullptr,
                                  const X64PicExtras* x64_extras = nullptr) noexcept;
#if defined(__x86_64__)
// Owns one unpublished native-loader relay and its immutable landing map.
// The source/reference leases remain with the installation. No main entry may
// be published until all of its relays have finalized successfully.
struct StagedRelay {
  x64_carrier::StagedText text{};
  lsda::X64LandingBinding landings[elf_image::kMaxFdes - 1U]{};
  size_t landing_count = 0U;
  size_t instruction_index = 0U;
  size_t cfi_size = 0U;
  size_t language_size = 0U;
  bool resume = false;
};
// The provisional plan must already select this relay with a valid near address.
// stage_* loads immutable CFI/LSDA but only ENDBR/UD2 placeholder text. Replan
// against text.lease.address + kTextOffset before loading the main carrier.
// A failed placement is retired through the retained carrier owner.
[[nodiscard]] Error stage_indirect_relay(const backtracer::detail::NativeUnwindSource& source,
                                         const arch::x86::BlockPlan& plan, size_t instruction_index,
                                         Language language, StagedRelay* output,
                                         int owned_backing_fd = -1) noexcept;
[[nodiscard]] Error stage_resume_relay(const backtracer::detail::NativeUnwindSource& source,
                                       const arch::x86::BlockPlan& plan, Language language,
                                       StagedRelay* output, int owned_backing_fd = -1) noexcept;
// The final main/relay addresses must be set in plan. Rebuild and compare all
// native metadata before changing only the unpublished text. A changed source
// row, call-site map or landing layout is rejected with ownership retained.
[[nodiscard]] Error finalize_relay(const backtracer::detail::NativeUnwindSource& source,
                                   const arch::x86::BlockPlan& plan, Language language,
                                   StagedRelay* relay) noexcept;
// Compose one independently owned relay image using its source-derived native
// FDE and relay-local LSDA. The main plan's destination must already be final;
// the selected relay address must equal this reservation's text start. Retain
// every relay together with the main original and all source/reference leases.
// No callable main entry may be published until every used relay has loaded.
// The reservation and transferred-FD contracts of prepare() also apply here.
[[nodiscard]] Error prepare_indirect_relay(const backtracer::detail::NativeUnwindSource& source,
                                           const arch::x86::BlockPlan& plan,
                                           size_t instruction_index, Language language,
                                           x64_carrier::Reservation* reservation,
                                           x64_carrier::Lease* output,
                                           int owned_backing_fd = -1) noexcept;
[[nodiscard]] Error prepare_resume_relay(const backtracer::detail::NativeUnwindSource& source,
                                         const arch::x86::BlockPlan& plan, Language language,
                                         x64_carrier::Reservation* reservation,
                                         x64_carrier::Lease* output,
                                         int owned_backing_fd = -1) noexcept;
#endif
#endif

}  // namespace yukiihook::x64_original

#pragma GCC visibility pop

#endif  // YUKIIHOOK_SRC_INTERNAL_X64_ORIGINAL_HPP_
