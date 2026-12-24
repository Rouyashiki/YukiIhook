// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Rouyashiki <https://rouyashiki.org>

#ifndef YUKIIHOOK_SRC_INTERNAL_PROC_MAPS_HPP_
#define YUKIIHOOK_SRC_INTERNAL_PROC_MAPS_HPP_

#include <cstdint>

#pragma GCC visibility push(hidden)

namespace yukiihook::bounds_detail {

[[nodiscard]] inline bool parse_hex_u64(const char* p, uint64_t* val_out,
                                        const char** next_out) noexcept {
  if (p == nullptr || val_out == nullptr || next_out == nullptr) return false;
  const char* start = p;
  uint64_t val = 0;
  for (;; ++p) {
    const unsigned char c = static_cast<unsigned char>(*p);
    unsigned digit;
    if (c >= '0' && c <= '9') {
      digit = c - '0';
    } else if (c >= 'a' && c <= 'f') {
      digit = 10U + (c - 'a');
    } else if (c >= 'A' && c <= 'F') {
      digit = 10U + (c - 'A');
    } else {
      break;
    }
    if (val > (UINT64_MAX >> 4U)) return false;
    val = (val << 4U) | digit;
  }
  if (p == start) return false;
  *val_out = val;
  *next_out = p;
  return true;
}

[[nodiscard]] inline bool parse_hex_range(const char* line, uintptr_t* start_out,
                                          uintptr_t* end_out, const char** rest_out) noexcept {
  if (start_out == nullptr || end_out == nullptr) return false;
  const char* p = line;
  uint64_t start, end;
  if (!parse_hex_u64(p, &start, &p) || *p != '-' || !parse_hex_u64(p + 1, &end, &p) ||
      start >= end || end > UINTPTR_MAX) {
    return false;
  }
  *start_out = static_cast<uintptr_t>(start);
  *end_out = static_cast<uintptr_t>(end);
  if (rest_out != nullptr) *rest_out = p;
  return true;
}

// Returns the four permission characters in the input line.
[[nodiscard]] inline const char* parse_maps_permissions(const char* line, uintptr_t* start,
                                                        uintptr_t* end) noexcept {
  const char* p;
  if (!parse_hex_range(line, start, end, &p) || *p != ' ') return nullptr;
  while (*p == ' ') ++p;
  if ((p[0] != 'r' && p[0] != '-') || (p[1] != 'w' && p[1] != '-') ||
      (p[2] != 'x' && p[2] != '-') || (p[3] != 'p' && p[3] != 's') ||
      (p[4] != ' ' && p[4] != '\t' && p[4] != '\0')) {
    return nullptr;
  }
  return p;
}

}  // namespace yukiihook::bounds_detail

#pragma GCC visibility pop

#endif  // YUKIIHOOK_SRC_INTERNAL_PROC_MAPS_HPP_
