// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Rouyashiki <https://rouyashiki.org>

#ifndef YUKIIHOOK_SRC_INTERNAL_ELF_HEADER_HPP_
#define YUKIIHOOK_SRC_INTERNAL_ELF_HEADER_HPP_

#include <elf.h>
#include <link.h>

#include <cstring>

#pragma GCC visibility push(hidden)

namespace yukiihook::elf_detail {

[[nodiscard]] inline bool is_native_header(const ElfW(Ehdr) & header) noexcept {
  constexpr auto elf_class = sizeof(ElfW(Addr)) == 8U ? ELFCLASS64 : ELFCLASS32;
  constexpr auto data = __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__ ? ELFDATA2LSB : ELFDATA2MSB;
  if (std::memcmp(header.e_ident, ELFMAG, SELFMAG) != 0 || header.e_ident[EI_CLASS] != elf_class ||
      header.e_ident[EI_DATA] != data || header.e_ident[EI_VERSION] != EV_CURRENT ||
      header.e_version != EV_CURRENT) {
    return false;
  }
#if defined(__x86_64__)
  return header.e_machine == EM_X86_64;
#elif defined(__i386__)
  return header.e_machine == EM_386;
#elif defined(__aarch64__)
  return header.e_machine == EM_AARCH64;
#elif defined(__arm__)
  return header.e_machine == EM_ARM;
#else
  return true;
#endif
}

}  // namespace yukiihook::elf_detail

#pragma GCC visibility pop

#endif  // YUKIIHOOK_SRC_INTERNAL_ELF_HEADER_HPP_
