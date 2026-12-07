// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Rouyashiki <https://rouyashiki.org>

#ifndef YUKIIHOOK_SRC_INTERNAL_SYSTEM_PHDR_HPP_
#define YUKIIHOOK_SRC_INTERNAL_SYSTEM_PHDR_HPP_

#include <cstddef>

#include "internal/config.hpp"

#if defined(__linux__) || defined(__ANDROID__)
#include <link.h>
#if defined(YUKIIHOOK_SYSTEM_PHDR_ITERATOR)
#define YUKIIHOOK_HAS_CUSTOM_SYSTEM_PHDR_ITERATOR 1
extern "C" int YUKIIHOOK_SYSTEM_PHDR_ITERATOR(int (*)(struct dl_phdr_info*, size_t, void*), void*);
#else
#define YUKIIHOOK_HAS_CUSTOM_SYSTEM_PHDR_ITERATOR 0
#define YUKIIHOOK_SYSTEM_PHDR_ITERATOR dl_iterate_phdr
#endif
#else
#define YUKIIHOOK_HAS_CUSTOM_SYSTEM_PHDR_ITERATOR 0
#endif

#pragma GCC visibility push(hidden)

namespace yukiihook::system_phdr {

#if defined(__linux__) || defined(__ANDROID__)
inline int iterate(int (*callback)(struct dl_phdr_info*, size_t, void*), void* data) noexcept {
  return YUKIIHOOK_SYSTEM_PHDR_ITERATOR(callback, data);
}
#endif

[[nodiscard]] inline constexpr bool has_custom_iterator() noexcept {
  return YUKIIHOOK_HAS_CUSTOM_SYSTEM_PHDR_ITERATOR != 0;
}

}  // namespace yukiihook::system_phdr

#pragma GCC visibility pop

#endif  // YUKIIHOOK_SRC_INTERNAL_SYSTEM_PHDR_HPP_
