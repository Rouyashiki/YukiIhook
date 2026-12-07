// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Rouyashiki <https://rouyashiki.org>

#ifndef YUKIIHOOK_SRC_INTERNAL_INSN_DECODE_HPP_
#define YUKIIHOOK_SRC_INTERNAL_INSN_DECODE_HPP_

#include <cstddef>
#include <cstdint>

#include "internal/config.hpp"
#include "yukiihook.h"

#if YUKIIHOOK_ENABLE_PATTERN_SCAN

#pragma GCC visibility push(hidden)

namespace yukiihook::insn_decode {

using ReadWord32Fn = bool (*)(uintptr_t addr, uint32_t* out_word, void* user_data);

[[nodiscard]] bool decode_arm64_bytes(const uint8_t* code, size_t len, uint64_t pc, uint32_t flags,
                                      yukiihook_c_insn_target_info* out,
                                      bool* is_ptr_load_out = nullptr) noexcept;

[[nodiscard]] bool decode_arm32_bytes(const uint8_t* code, size_t len, uint32_t pc, bool thumb,
                                      uint32_t flags, ReadWord32Fn read_lit_fn, void* read_lit_ctx,
                                      yukiihook_c_insn_target_info* out,
                                      bool* is_ptr_load_out = nullptr) noexcept;

[[nodiscard]] int32_t decode_live_insn_target(const void* insn_address, uint32_t flags,
                                              yukiihook_c_insn_target_info* out_info) noexcept;

}  // namespace yukiihook::insn_decode

#pragma GCC visibility pop

#endif  // YUKIIHOOK_ENABLE_PATTERN_SCAN

#endif  // YUKIIHOOK_SRC_INTERNAL_INSN_DECODE_HPP_
