// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Rouyashiki <https://rouyashiki.org>

#ifndef YUKIIHOOK_SRC_INTERNAL_X64_CARRIER_HPP_
#define YUKIIHOOK_SRC_INTERNAL_X64_CARRIER_HPP_

#include <cstddef>
#include <cstdint>

#include "internal/x64_elf_image.hpp"

#pragma GCC visibility push(hidden)

namespace yukiihook::x64_carrier {

// glibc reserves maplength + PT_LOAD alignment while choosing an aligned base.
// Own that complete span before encoding addresses, including its temporary pad.
inline constexpr size_t kReservationSize = elf_image::kMappedSize + elf_image::kSegmentSize;

enum class Error : uint8_t {
  kNone,
  kInvalidArgument,
  kUnsupported,
  kNoMapping,
  kBackingUnavailable,
  kInvalidImage,
  kLoadFailed,
  kAddressMismatch,
  kOwnershipIndeterminate,
  kProtectionFailed,
  kCacheSyncFailed,
  kStillReferenced
};

enum class ReservationState : uint8_t { kEmpty, kReserved, kLoaderIndeterminate };

// Exclusive management-thread ownership. No destructor unmaps memory: after an
// indeterminate Android loader failure that ownership cannot safely be inferred.
struct Reservation {
  Reservation() noexcept = default;
  Reservation(const Reservation&) = delete;
  Reservation& operator=(const Reservation&) = delete;
  uintptr_t address = 0;
  ReservationState state = ReservationState::kEmpty;
};

// This lease acquires loader/backing ownership, not execution-reader admission.
// Keep it until all original calls, native unwind readers, suspended fibers and
// exception objects borrowing its language tables have finished. Its destructor
// deliberately does not unload code. Management callers explicitly retire it.
struct Lease {
  Lease() noexcept = default;
  Lease(const Lease&) = delete;
  Lease& operator=(const Lease&) = delete;
  void* module = nullptr;
  int backing_fd = -1;
  // A reserved-address Android load may leave a caller mapping after dlclose.
  bool reservation_may_remain = false;
  bool loader_owned = false;
  // Android API24-36 preserves caller reservations across load failure/close.
  // This span remains exclusively ours until explicit retirement confirms the
  // image is absent from the loader (including foreign pins) and unmaps it.
  size_t caller_span = 0U;
  uintptr_t address = 0;
  void* entry = nullptr;
};

// An ordinary loader owner whose text is not yet callable. Metadata is final
// before loading; only unpublished text may change. No other thread may enter
// or inspect this owner's text until finalize_text has published lease.entry.
struct StagedText {
  Lease lease{};
  size_t code_size = 0U;
  bool require_seals = false;
};

[[nodiscard]] Error reserve_at(uintptr_t address, Reservation* output) noexcept;
// [low, high) must contain kReservationSize, including loader alignment padding.
[[nodiscard]] Error reserve_near(uintptr_t low, uintptr_t high, uintptr_t hint,
                                 Reservation* output) noexcept;
[[nodiscard]] Error cancel(Reservation* reservation) noexcept;

// Management-only: invokes the native loader and must run outside subsystem
// locks and loader callbacks. Spec inputs remain immutable/readable for this call.
// The builder's preferred base and soname are replaced by the reservation base
// and a process-unique name. Exact actual placement is checked before publication.
//
// An optional FD transfers ownership on every return, including invalid inputs.
// It must refer to a fresh, empty, unlinked regular file with exclusive write
// ownership and no external aliases/mappings. The caller chooses its permitted
// backing policy. Otherwise sealed memfd is attempted; ENOSYS/SELinux denial is
// reported, with no assumed writable-directory fallback. API23 support therefore
// does not imply a universally available default backing file on old kernels.
//
// Failure before invoking the loader preserves output and the reservation.
// Placement rejection closes only the acquired loader handle. A failed close
// retains a cleanup-only loader_owned lease with no callable entry; retirement
// must consume it before another load. Linux consumes the reservation. An
// Android failure after loader entry records kLoaderIndeterminate: old/new bionic
// versions have different failure/unload ownership, so no blind munmap follows.
[[nodiscard]] Error load(Reservation* reservation, const elf_image::Spec& spec, Lease* output,
                         int owned_backing_fd = -1) noexcept;

// Ordinary loader placement, without a caller reservation. The ELF virtual base
// is zero; actual placement is validated against the file and real PHDR image.
// A successful address need only satisfy the runtime page alignment. Before
// executing, the caller must separately confirm that this is the destination
// used to encode its code/language tables. The FD contract is the same as load.
// Failure before loading preserves output. A failed validation closes the owned
// module; if that close fails, output retains a cleanup-only loader_owned lease
// with no callable entry. Explicit retirement can retry the close.
[[nodiscard]] Error load_owned(const elf_image::Spec& spec, Lease* output,
                               int owned_backing_fd = -1) noexcept;

// The staged entry must start with ENDBR/UD2 and entry_offset must be zero.
// Acquires ordinary loader ownership with no caller reservation. The FD and
// failed-close contracts of load_owned apply; failure may retain a non-callable
// owner. All source FDE/LSDA/reference leases remain the producer's responsibility.
[[nodiscard]] Error stage_owned(const elf_image::Spec& spec, StagedText* output,
                                int owned_backing_fd = -1) noexcept;
// Android uses an owned reservation on the audited API24-36 loader contract.
// Other loaders hint a nearby ELF base and the producer range-checks actual placement.
[[nodiscard]] Error stage_near(const elf_image::Spec& spec, uintptr_t low, uintptr_t high,
                               uintptr_t hint, StagedText* output,
                               int owned_backing_fd = -1) noexcept;
// Management-only, once, before publishing any reference to this carrier.
// The producer validates that final code matches the immutable native metadata.
// On Android, update only the exclusively owned backing's text, make the backing
// immutable, verify the RX view and serialize. No executable mapping becomes
// writable. Other loaders use RX -> RW -> RX. A failure keeps entry null and
// retains the full owner. Retirement or a checked retry is required.
[[nodiscard]] Error finalize_text(StagedText* staged, const uint8_t* code, size_t size) noexcept;
[[nodiscard]] Error retire_staged_after_quiescence(StagedText* staged) noexcept;

// The caller has established the lifetime barrier described above. No active
// count or empty proxy stack alone proves this. On old Android, dlclose may have
// unmapped the reservation; on newer Android it may remain PROT_NONE. This API
// does not guess ownership and never unmaps that address after dlclose. When it
// returns kOwnershipIndeterminate it retains address/reservation_may_remain as an
// audit record; subsequent retirement calls do not repeat dlclose or close.
// Loader-owned leases have no caller reservation and are cleared after a
// successful native close, including a cleanup-only lease from load_owned.
// A stage_near caller_span instead survives until the loader drops its final
// reference; kStillReferenced retains a cleanup-only lease without double-close.
[[nodiscard]] Error retire_after_quiescence(Lease* lease) noexcept;

// Lock-free reader queries over active loaded carriers (safe inside loader callbacks).
[[nodiscard]] bool contains_address_range(uintptr_t addr, size_t len) noexcept;
[[nodiscard]] bool is_carrier_phdr_image(uintptr_t load_bias, const void* phdrs,
                                         size_t phnum) noexcept;
void sanitize_after_fork_child() noexcept;

}  // namespace yukiihook::x64_carrier

#pragma GCC visibility pop

#endif  // YUKIIHOOK_SRC_INTERNAL_X64_CARRIER_HPP_
