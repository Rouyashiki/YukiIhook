// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Rouyashiki <https://rouyashiki.org>

#ifndef YUKIIHOOK_SRC_INTERNAL_X64_ELF_IMAGE_HPP_
#define YUKIIHOOK_SRC_INTERNAL_X64_ELF_IMAGE_HPP_

#include <cstddef>
#include <cstdint>

#include "internal/config.hpp"

#pragma GCC visibility push(hidden)

namespace yukiihook::elf_image {

inline constexpr size_t kSegmentSize = 0x4000U;
inline constexpr size_t kTextOffset = kSegmentSize;
inline constexpr size_t kUnwindOffset = 2U * kSegmentSize;
inline constexpr size_t kMappedSize = 3U * kSegmentSize;
// Keep every segment end strictly before EOF for API23 loader validation.
inline constexpr size_t kImageSize = kMappedSize + 1U;
inline constexpr size_t kMaxFdes = 64U;
#if YUKIIHOOK_ENABLE_VMA_NAMING
inline constexpr char kEntrySymbol[] = "yukiihook_original";
#else
inline constexpr char kEntrySymbol[] = "_tr_orig";
#endif

enum class Error : uint8_t { kNone, kNullPointer, kInvalidArgument, kCapacity, kInvalidCfi };

struct FdeIndex {
  uint32_t code_offset = 0;
  uint32_t code_size = 0;
  uint32_t fde_offset = 0;
};

struct Spec {
  const uint8_t* code = nullptr;
  size_t code_size = 0;
  const uint8_t* eh_frame = nullptr;
  size_t eh_frame_size = 0;
  const FdeIndex* fdes = nullptr;
  size_t fde_count = 0;
  const char* soname = nullptr;
  size_t soname_size = 0;
  // A nonzero ELF virtual base is a loader hint; callers must verify placement.
  uint64_t preferred_address = 0;
  uint32_t entry_offset = 0;
  uint32_t cet_features = 0;
  // Immutable, copied language tables. Nonzero pcrel L references must name
  // bytes in this area; references within the tables remain producer-validated.
  const uint8_t* language_data = nullptr;
  size_t language_data_size = 0;
};

// Carrier output uses DWARF32 CIE v1, z[PLRS], code alignment 1, data alignment
// -8/RIP column 16 for x64 or -4/EIP column 8 for i386. R is pcrel/sdata4;
// optional P uses a native-width absolute address. L uses an external native-
// width absolute address or pcrel/sdata4 into the
// owned language area. Source encodings are normalized by the CFI producer.
// CFI programs/language data remain the caller's validated, leased inputs.
[[nodiscard]] constexpr size_t eh_frame_offset(size_t fde_count) noexcept {
  return kUnwindOffset + ((12U + 8U * fde_count + 15U) & ~size_t{15U});
}
// Use with a validated fde_count/eh_frame_size that fit the unwind segment.
[[nodiscard]] constexpr size_t language_data_offset(size_t fde_count,
                                                    size_t eh_frame_size) noexcept {
  return (eh_frame_offset(fde_count) + eh_frame_size + 7U) & ~size_t{7U};
}

// Builds an immutable ELF64 carrier, without loading it or acquiring any lease.
// Inputs and outputs must not overlap. Failure leaves both outputs unchanged.
[[nodiscard]] Error build_x64(const Spec& spec, uint8_t* output, size_t capacity,
                              size_t* output_size) noexcept;
// The same immutable layout using ELF32/EM_386, ENDBR32 and i386 CIE rules.
// Both builders are available on every host; neither truncates input addresses.
[[nodiscard]] Error build_x86(const Spec& spec, uint8_t* output, size_t capacity,
                              size_t* output_size) noexcept;

}  // namespace yukiihook::elf_image

#pragma GCC visibility pop

#endif  // YUKIIHOOK_SRC_INTERNAL_X64_ELF_IMAGE_HPP_
