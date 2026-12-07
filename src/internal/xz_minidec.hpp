// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Rouyashiki <https://rouyashiki.org>

#ifndef YUKIIHOOK_SRC_INTERNAL_XZ_MINIDEC_HPP_
#define YUKIIHOOK_SRC_INTERNAL_XZ_MINIDEC_HPP_

#include <cstddef>
#include <cstdint>

#include "internal/config.hpp"

#pragma GCC visibility push(hidden)

namespace yukiihook::xz_minidec {

#if !YUKIIHOOK_ENABLE_DEBUGDATA_XZ
struct MappedBuffer {
  uint8_t* data = nullptr;
  size_t size = 0;
  size_t mapped_bytes = 0;
  void reset() noexcept {}
};

struct XzScratchBuffers {};

[[nodiscard]] inline bool decompress_xz_preallocated(const uint8_t*, size_t, MappedBuffer* out,
                                                     XzScratchBuffers*,
                                                     bool* oom_out = nullptr) noexcept {
  if (oom_out != nullptr) *oom_out = false;
  if (out != nullptr) out->reset();
  return false;
}

[[nodiscard]] inline bool decompress_xz(const uint8_t*, size_t, MappedBuffer* out) noexcept {
  if (out != nullptr) out->reset();
  return false;
}
#else

inline constexpr size_t kMaxDecompressedBytes = size_t{32U} * 1024U * 1024U;
inline constexpr size_t kMaxDictBytes = size_t{64U} * 1024U * 1024U;

struct MappedBuffer {
  uint8_t* data = nullptr;
  size_t size = 0;
  size_t mapped_bytes = 0;
  bool last_alloc_oom = false;

  MappedBuffer() noexcept = default;
  MappedBuffer(const MappedBuffer&) = delete;
  MappedBuffer& operator=(const MappedBuffer&) = delete;
  MappedBuffer(MappedBuffer&& other) noexcept;
  MappedBuffer& operator=(MappedBuffer&& other) noexcept;
  ~MappedBuffer() { reset(); }

  void reset() noexcept;
  [[nodiscard]] bool reserve(size_t min_bytes) noexcept;
};

struct XzScratchBuffers {
  MappedBuffer dec_buf{};
  MappedBuffer idx_buf{};
};

namespace detail {

enum class BcjFilter : uint8_t { None = 0, Arm64 = 1, Arm = 2, ArmThumb = 3, X86 = 4 };

inline constexpr size_t kTotalProbs = 14134U;

struct Lzma2Decoder {
  uint16_t probs[kTotalProbs];
  uint32_t lc = 0;
  uint32_t lp = 0;
  uint32_t pb = 0;
  uint32_t state = 0;
  uint32_t rep0 = 1;
  uint32_t rep1 = 1;
  uint32_t rep2 = 1;
  uint32_t rep3 = 1;
  bool have_props = false;
  bool need_dict_reset = true;
  bool need_state_reset = true;
  size_t dict_start = 0;

  void init_block() noexcept;
  void reset_state() noexcept;
};

[[nodiscard]] uint32_t crc32_calc(const uint8_t* buf, size_t len) noexcept;
[[nodiscard]] uint64_t crc64_calc(const uint8_t* buf, size_t len) noexcept;
void sha256_calc(const uint8_t* data, size_t len, uint8_t out[32]) noexcept;
void apply_bcj(BcjFilter filter, uint32_t start_offset, uint8_t* data, size_t size) noexcept;
[[nodiscard]] bool decode_lzma2_stream(Lzma2Decoder& dec, size_t dict_cap, const uint8_t* src,
                                       size_t limit, size_t* pos_io, MappedBuffer& out) noexcept;

}  // namespace detail

[[nodiscard]] bool decompress_xz_preallocated(const uint8_t* src, size_t src_len, MappedBuffer* out,
                                              XzScratchBuffers* scratch,
                                              bool* oom_out = nullptr) noexcept;
[[nodiscard]] bool decompress_xz(const uint8_t* src, size_t src_len, MappedBuffer* out) noexcept;

#endif  // YUKIIHOOK_ENABLE_DEBUGDATA_XZ

}  // namespace yukiihook::xz_minidec

#pragma GCC visibility pop

#endif  // YUKIIHOOK_SRC_INTERNAL_XZ_MINIDEC_HPP_
