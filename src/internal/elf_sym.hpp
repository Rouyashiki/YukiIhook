// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Rouyashiki <https://rouyashiki.org>

#ifndef YUKIIHOOK_SRC_INTERNAL_ELF_SYM_HPP_
#define YUKIIHOOK_SRC_INTERNAL_ELF_SYM_HPP_

#include <elf.h>
#include <link.h>

#include <cstddef>
#include <cstdint>

#include "yukiihook.h"

#pragma GCC visibility push(hidden)

namespace yukiihook::elf_sym {

enum class EnumerationResult : uint8_t { kComplete, kStopped, kOutOfMemory };

[[nodiscard]] constexpr int32_t enumeration_status(EnumerationResult result) noexcept {
  return result == EnumerationResult::kOutOfMemory ? YUKIIHOOK_C_OUT_OF_MEMORY
                                                   : YUKIIHOOK_C_SUCCESS;
}

struct ResolvedSymbol {
  void* address = nullptr;
  size_t symbol_size = 0;
  uintptr_t load_bias = 0;
  uintptr_t dso_base = 0;
  uintptr_t dso_end = 0;
  uint64_t instance_token = 0;
  uint64_t namespace_id = 0;
  uint32_t sym_type = 0;
  bool is_ifunc = false;
  bool is_variant_pcs = false;
  char resolved_object[256]{};
};

namespace detail {

struct DlImageSnapshot {
  uintptr_t load_bias = 0U;
  uintptr_t min_addr = UINTPTR_MAX;
  const void* live_phdr = nullptr;
  ElfW(Phdr) phdrs[64] {};
  size_t phnum = 0U;
  char name[1024]{};
};

class SymDedupTable {
 public:
  struct Entry {
    uintptr_t raw_addr;
    uint64_t name_hash;
  };

  SymDedupTable() noexcept = default;
  SymDedupTable(const SymDedupTable&) = delete;
  SymDedupTable& operator=(const SymDedupTable&) = delete;
  ~SymDedupTable();

  enum class InsertResult : uint8_t { kInserted, kDuplicate, kOutOfMemory };
  [[nodiscard]] InsertResult insert(uintptr_t raw_addr, const char* name) noexcept;

 private:
  [[nodiscard]] bool rehash(size_t new_cap) noexcept;

  Entry* entries_ = nullptr;
  size_t cap_ = 0U;
  size_t count_ = 0U;
  size_t map_bytes_ = 0U;
};

[[nodiscard]] uintptr_t first_load_addr(uintptr_t load_bias, const ElfW(Phdr) * phdrs,
                                        size_t phnum) noexcept;
void copy_dl_image_snapshot(const struct dl_phdr_info* info, const char* resolved_name,
                            uintptr_t min_addr, DlImageSnapshot* out) noexcept;
[[nodiscard]] bool find_apk_stored_entry(int apk_fd, uint64_t apk_size, const char* entry_name,
                                         uint64_t* offset_out, uint64_t* size_out) noexcept;

}  // namespace detail

inline constexpr uint32_t kElfTableResolveFlags =
    YUKIIHOOK_C_RESOLVE_DYNSYM | YUKIIHOOK_C_RESOLVE_SYMTAB | YUKIIHOOK_C_RESOLVE_DEBUGDATA;

inline constexpr uint32_t kAllResolveSourcesMask =
    YUKIIHOOK_C_RESOLVE_DYNSYM | YUKIIHOOK_C_RESOLVE_SYMTAB | YUKIIHOOK_C_RESOLVE_DEBUGDATA |
    YUKIIHOOK_C_RESOLVE_PROVIDER;

inline constexpr uint32_t kAllKnownResolveFlags = YUKIIHOOK_C_RESOLVE_DEFAULT |
                                                  YUKIIHOOK_C_RESOLVE_ALLOW_CLONE_SUFFIX |
                                                  YUKIIHOOK_C_RESOLVE_NO_CACHE;

[[nodiscard]] bool match_dso_name(const char* actual_name, const char* want) noexcept;
[[nodiscard]] bool resolve_dynsym_in_image(uintptr_t load_bias, const ElfW(Phdr) * phdrs,
                                           size_t phnum, const char* image_name,
                                           const char* sym_name, const char* sym_version,
                                           uint32_t flags, ResolvedSymbol* out,
                                           bool include_objects = false) noexcept;
[[nodiscard]] EnumerationResult enumerate_dynsym_in_image(uintptr_t load_bias,
                                                          const ElfW(Phdr) * phdrs, size_t phnum,
                                                          uint64_t instance_token,
                                                          const char* image_name, uint32_t flags,
                                                          yukiihook_c_symbol_visit_fn visitor,
                                                          void* user_data) noexcept;
[[nodiscard]] bool resolve_in_loaded_image(uintptr_t load_bias, const ElfW(Phdr) * phdrs,
                                           size_t phnum, const char* image_name,
                                           const char* sym_name, const char* sym_version,
                                           uint32_t flags, ResolvedSymbol* out,
                                           bool include_objects = false) noexcept;
[[nodiscard]] EnumerationResult enumerate_in_loaded_image(uintptr_t load_bias,
                                                          const ElfW(Phdr) * phdrs, size_t phnum,
                                                          uint64_t instance_token,
                                                          const char* image_name, uint32_t flags,
                                                          yukiihook_c_symbol_visit_fn visitor,
                                                          void* user_data) noexcept;
[[nodiscard]] int32_t resolve_symbol_global(const char* lib_name, const char* sym_name,
                                            const char* sym_version, uint32_t flags,
                                            ResolvedSymbol* out,
                                            bool include_objects = false) noexcept;
[[nodiscard]] int32_t enumerate_symbols_global(const char* lib_name, uint32_t flags,
                                               yukiihook_c_symbol_visit_fn visitor,
                                               void* user_data) noexcept;
[[nodiscard]] int32_t resolve_address_global(const void* address, uint32_t flags,
                                             yukiihook_c_address_info* out) noexcept;

}  // namespace yukiihook::elf_sym

#pragma GCC visibility pop

#endif  // YUKIIHOOK_SRC_INTERNAL_ELF_SYM_HPP_
