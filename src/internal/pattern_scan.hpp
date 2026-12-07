// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Rouyashiki <https://rouyashiki.org>

#ifndef YUKIIHOOK_SRC_INTERNAL_PATTERN_SCAN_HPP_
#define YUKIIHOOK_SRC_INTERNAL_PATTERN_SCAN_HPP_

#include <cstddef>
#include <cstdint>

#include "internal/config.hpp"

#if YUKIIHOOK_ENABLE_PATTERN_SCAN

#pragma GCC visibility push(hidden)

namespace yukiihook::pattern_scan {

inline constexpr size_t kMaxPatternBytes = 128U;

[[nodiscard]] int32_t scan_pattern_range(const void* base, size_t size, const char* pattern,
                                         uint32_t flags, void** out_matches, size_t capacity,
                                         size_t* out_total) noexcept;

[[nodiscard]] int32_t scan_masked_range(const void* base, size_t size, const uint8_t* bytes,
                                        const uint8_t* masks, size_t pattern_len, uint32_t flags,
                                        void** out_matches, size_t capacity,
                                        size_t* out_total) noexcept;

[[nodiscard]] int32_t scan_image(const char* lib_name, const char* pattern, uint32_t flags,
                                 void** out_matches, size_t capacity, size_t* out_total) noexcept;

}  // namespace yukiihook::pattern_scan

#pragma GCC visibility pop

#endif  // YUKIIHOOK_ENABLE_PATTERN_SCAN

#endif  // YUKIIHOOK_SRC_INTERNAL_PATTERN_SCAN_HPP_
