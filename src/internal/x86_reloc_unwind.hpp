// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Rouyashiki <https://rouyashiki.org>

#ifndef YUKIIHOOK_SRC_INTERNAL_X86_RELOC_UNWIND_HPP_
#define YUKIIHOOK_SRC_INTERNAL_X86_RELOC_UNWIND_HPP_

#include "internal/x64_reloc_unwind.hpp"

#pragma GCC visibility push(hidden)

namespace yukiihook::reloc_unwind {
#if defined(__i386__)
// One immutable ENDBR32 followed by JMP [absolute pointer cell], optionally
// NOTRACK. Neither instruction changes the source landing frame. The caller
// owns a read-only cell containing source_pc and retains it together with the
// source lease and carrier. No CALL, scratch register or stack adjustment is
// permitted. The stub is not a new language frame, so its CIE has no P/L fields.
// Source CFI is read at exact source_pc; entry/prologue rows are never guessed.
// Output/result and all inputs must be disjoint; failure preserves outputs.
[[nodiscard]] Error build_x86_landing(const backtracer::detail::NativeUnwindSource& source,
                                      uintptr_t source_pc, const uint8_t* code, size_t code_size,
                                      uint32_t code_rva, uint32_t cfi_rva, uint8_t* output,
                                      size_t capacity, Result* result) noexcept;
#endif
}  // namespace yukiihook::reloc_unwind

#pragma GCC visibility pop

#endif  // YUKIIHOOK_SRC_INTERNAL_X86_RELOC_UNWIND_HPP_
