// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Rouyashiki <https://rouyashiki.org>

#ifndef YUKIIHOOK_SRC_INTERNAL_INTEL_RETURN_SLOTS_HPP_
#define YUKIIHOOK_SRC_INTERNAL_INTEL_RETURN_SLOTS_HPP_

#include "internal/config.hpp"

// A single installed hook can occupy two return slots per active thread
// (replacement and managed original), plus nested calls such as errno access.
// Keep the assembly tables and their C++ metadata at the same capacity.
#if YUKIIHOOK_PROFILE_LITE
#define YUKIIHOOK_INTEL_RETURN_COUNT 256
#else
#define YUKIIHOOK_INTEL_RETURN_COUNT 512
#endif

#define YUKIIHOOK_INTEL_STRINGIFY_IMPL(value) #value
#define YUKIIHOOK_INTEL_STRINGIFY(value) YUKIIHOOK_INTEL_STRINGIFY_IMPL(value)
#define YUKIIHOOK_INTEL_RETURN_COUNT_ASM YUKIIHOOK_INTEL_STRINGIFY(YUKIIHOOK_INTEL_RETURN_COUNT)

#endif  // YUKIIHOOK_SRC_INTERNAL_INTEL_RETURN_SLOTS_HPP_
