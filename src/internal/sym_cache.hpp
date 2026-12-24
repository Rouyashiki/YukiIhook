// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Rouyashiki <https://rouyashiki.org>

#ifndef YUKIIHOOK_SRC_INTERNAL_SYM_CACHE_HPP_
#define YUKIIHOOK_SRC_INTERNAL_SYM_CACHE_HPP_

#include <elf.h>
#include <link.h>
#include <sys/mman.h>

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <type_traits>

#include "internal/arena.hpp"
#include "internal/raw_sys.hpp"

#ifndef STT_GNU_IFUNC
#define STT_GNU_IFUNC 10
#endif
#ifndef STO_AARCH64_VARIANT_PCS
#define STO_AARCH64_VARIANT_PCS 0x80
#endif

#pragma GCC visibility push(hidden)

namespace yukiihook::sym_cache {

inline constexpr uint8_t kSourceSymtab = 1U << 0;
inline constexpr uint8_t kSourceDebugdata = 1U << 1;

struct CachedSym {
  uint64_t value = 0;
  uint64_t size = 0;
  uint32_t name_off = 0;
  uint32_t name_hash = 0;
  uint16_t shndx = 0;
  uint8_t info = 0;
  uint8_t other = 0;
  uint8_t source_mask = 0;
  uint8_t pad[3]{};
};
static_assert(sizeof(CachedSym) == 32U, "CachedSym layout must remain 32 bytes");

[[nodiscard]] inline int sym_rank(uint8_t st_info, bool include_objects = false) noexcept {
  const uint8_t type = ELF32_ST_TYPE(st_info);
  const uint8_t bind = ELF32_ST_BIND(st_info);
  const int bind_prio = (bind == STB_GLOBAL) ? 3 : ((bind == STB_WEAK) ? 2 : 1);
  if (type == STT_FUNC || type == STT_GNU_IFUNC) return 3 + bind_prio;
  if (type == STT_NOTYPE || (include_objects && type == STT_OBJECT)) return bind_prio;
  return 0;
}

[[nodiscard]] inline bool is_code_sym(uint8_t st_info) noexcept {
  const uint8_t type = ELF32_ST_TYPE(st_info);
  return type == STT_FUNC || type == STT_GNU_IFUNC;
}

[[nodiscard]] inline uint64_t symbol_address_key(uint64_t val, uint8_t st_info) noexcept {
#if defined(__arm__)
  if (is_code_sym(st_info)) return val & ~uint64_t{1};
#elif defined(__aarch64__)
  // HWASan stores its software tag in the top byte of data symbol values.
  if (ELF32_ST_TYPE(st_info) == STT_OBJECT) return val & UINT64_C(0x00ffffffffffffff);
#else
  (void)st_info;
#endif
  return val;
}

struct LoadSegments {
  const ElfW(Phdr) * phdrs;
  size_t count;

  [[nodiscard]] bool contains_object(uint8_t info, uint16_t shndx, uint64_t value, uint64_t size,
                                     bool exclude_elf_header = false) const noexcept {
    if (ELF32_ST_TYPE(info) != STT_OBJECT || shndx == SHN_ABS) return true;
    if (shndx == SHN_UNDEF || shndx >= SHN_LORESERVE) return false;
    value = symbol_address_key(value, info);
    for (size_t i = 0U; i < count; ++i) {
      const auto& ph = phdrs[i];
      if (ph.p_type != PT_LOAD || value < ph.p_vaddr) continue;
      const uint64_t delta = value - ph.p_vaddr;
      if (delta >= ph.p_memsz || size > ph.p_memsz - delta) continue;
      if (exclude_elf_header && ph.p_offset == 0U && delta < sizeof(ElfW(Ehdr))) continue;
      return true;
    }
    return false;
  }

  [[nodiscard]] bool contains_object(const ElfW(Sym) & sym,
                                     bool exclude_elf_header = false) const noexcept {
    return contains_object(sym.st_info, sym.st_shndx, sym.st_value, sym.st_size,
                           exclude_elf_header);
  }
};

// File section headers can be unaligned, including inside .gnu_debugdata.
[[nodiscard]] inline bool object_has_runtime_address(const ElfW(Sym) & sym, const uint8_t* sections,
                                                     size_t section_count) noexcept {
  if (ELF32_ST_TYPE(sym.st_info) != STT_OBJECT || sym.st_shndx == SHN_ABS) return true;
  if (sym.st_shndx == SHN_UNDEF || sym.st_shndx >= section_count) return false;
  ElfW(Shdr) section{};
  std::memcpy(&section, sections + size_t{sym.st_shndx} * sizeof(section), sizeof(section));
  return (section.sh_flags & SHF_ALLOC) != 0U;
}

[[nodiscard]] bool is_safe_clone_suffix(const char* suffix) noexcept;
[[nodiscard]] bool matches_clone_name(const char* cand, const char* want, size_t want_len) noexcept;

namespace detail {

[[nodiscard]] bool find_apk_stored_entry(int apk_fd, uint64_t apk_size, const char* entry_name,
                                         uint64_t* offset_out, uint64_t* size_out,
                                         bool* oom_out = nullptr) noexcept;

struct FileIdentity {
  uint32_t dev_major = 0;
  uint32_t dev_minor = 0;
  uint64_t inode = 0;
  uint64_t file_size = 0;
  int64_t mtime_sec = 0;
  int64_t mtime_nsec = 0;
  uint64_t slice_offset = 0;
  char zip_entry[512]{};
};

struct alignas(16) CacheBlob {
  std::atomic<uint32_t> refs{1U};
  // Older Android kernels retain the userspace pointer for the lifetime of the mapping.
  char vma_name[32]{};
  size_t map_bytes = 0;
  uint64_t generation = 0;
  FileIdentity key{};
  uintptr_t min_load_vaddr = UINTPTR_MAX;
  bool have_min_vaddr = false;
  bool parsed_debugdata = false;
  bool has_debugdata_section = false;
  uint32_t sym_count = 0;
  uint32_t bucket_count = 0;
  uint32_t clone_count = 0;
  uint32_t str_size = 0;
  size_t syms_off = 0;
  size_t prefix_max_end_off = 0;
  size_t buckets_off = 0;
  size_t clones_off = 0;
  size_t strs_off = 0;

  [[nodiscard]] const CachedSym* syms() const noexcept {
    return reinterpret_cast<const CachedSym*>(reinterpret_cast<const uint8_t*>(this) + syms_off);
  }
  [[nodiscard]] const uint64_t* prefix_max_end() const noexcept {
    return reinterpret_cast<const uint64_t*>(reinterpret_cast<const uint8_t*>(this) +
                                             prefix_max_end_off);
  }
  [[nodiscard]] const uint32_t* buckets() const noexcept {
    return reinterpret_cast<const uint32_t*>(reinterpret_cast<const uint8_t*>(this) + buckets_off);
  }
  [[nodiscard]] const uint32_t* clones() const noexcept {
    return reinterpret_cast<const uint32_t*>(reinterpret_cast<const uint8_t*>(this) + clones_off);
  }
  [[nodiscard]] const char* strs() const noexcept {
    return reinterpret_cast<const char*>(this) + strs_off;
  }
};

void retain_blob(CacheBlob* blob) noexcept;
void release_blob(CacheBlob* blob) noexcept;

class ScopedBlobRef {
 public:
  ScopedBlobRef() noexcept = default;
  explicit ScopedBlobRef(CacheBlob* b) noexcept : blob_(b) {}
  ScopedBlobRef(const ScopedBlobRef&) = delete;
  ScopedBlobRef& operator=(const ScopedBlobRef&) = delete;
  ScopedBlobRef(ScopedBlobRef&& other) noexcept : blob_(other.blob_) { other.blob_ = nullptr; }
  ScopedBlobRef& operator=(ScopedBlobRef&& other) noexcept {
    if (this != &other) {
      release_blob(blob_);
      blob_ = other.blob_;
      other.blob_ = nullptr;
    }
    return *this;
  }
  ~ScopedBlobRef() { release_blob(blob_); }

  [[nodiscard]] const CacheBlob* get() const noexcept { return blob_; }
  [[nodiscard]] const CacheBlob* operator->() const noexcept { return blob_; }
  [[nodiscard]] const CacheBlob& operator*() const noexcept { return *blob_; }
  [[nodiscard]] explicit operator bool() const noexcept { return blob_ != nullptr; }

 private:
  CacheBlob* blob_ = nullptr;
};

struct ScopedFileWindow {
  bool oom = false;
  void* map_base = MAP_FAILED;
  size_t map_len = 0U;
  const uint8_t* ptr = nullptr;
  size_t size = 0U;

  ScopedFileWindow() noexcept = default;
  ScopedFileWindow(const ScopedFileWindow&) = delete;
  ScopedFileWindow& operator=(const ScopedFileWindow&) = delete;
  ~ScopedFileWindow() {
    if (map_base != MAP_FAILED && map_len != 0U) {
      (void)raw_sys::sys_munmap(map_base, map_len);
    }
  }

  [[nodiscard]] bool map(int fd, uint64_t abs_offset, uint64_t byte_len) noexcept {
    if (fd < 0 || byte_len == 0ULL) return false;
    constexpr uint64_t kMaxWindow =
        sizeof(void*) == 8 ? (512ULL * 1024ULL * 1024ULL) : (128ULL * 1024ULL * 1024ULL);
    if (byte_len > kMaxWindow) return false;
    const size_t ps = raw_sys::page_size();
    if (ps == 0U) return false;
    const uint64_t page_off = abs_offset & ~static_cast<uint64_t>(ps - 1U);
    const size_t intra = static_cast<size_t>(abs_offset - page_off);
    if (byte_len > SIZE_MAX - intra) return false;
    const size_t total = intra + static_cast<size_t>(byte_len);
    void* mem = raw_sys::sys_mmap(nullptr, total, PROT_READ, MAP_PRIVATE, fd, page_off, &oom);
    if (mem == MAP_FAILED) return false;
    map_base = mem;
    map_len = total;
    ptr = static_cast<const uint8_t*>(mem) + intra;
    size = static_cast<size_t>(byte_len);
    return true;
  }
};

using EnumerateMappingsFn = void (*)(const arena::OwnedMappingSnapshot& snap, void* ctx) noexcept;
void enumerate_cached_mappings_raw(EnumerateMappingsFn visit, void* ctx) noexcept;

}  // namespace detail

using ScopedBlobRef = detail::ScopedBlobRef;
using CacheBlob = detail::CacheBlob;

// File-backed mapping failures can also be I/O errors. Only ENOMEM counts
// as allocation failure for those mappings.
enum class CacheError { kNone, kUnavailable, kOutOfMemory, kLimitExceeded };

void sanitize_after_fork_child() noexcept;
[[nodiscard]] ScopedBlobRef acquire_cached_elf(const char* raw_path, uint64_t known_slice_offset,
                                               bool have_known_slice_offset, bool want_debugdata,
                                               uint64_t expected_inode = 0ULL,
                                               uint32_t expected_dev_major = 0U,
                                               uint32_t expected_dev_minor = 0U,
                                               CacheError* error_out = nullptr) noexcept;
void invalidate_cached_inode(uint32_t dev_major, uint32_t dev_minor, uint64_t inode) noexcept;
void flush_all_cached_elfs() noexcept;

template <typename EmitFn>
inline void enumerate_cached_mappings(EmitFn&& emit) noexcept {
  using Fn = std::remove_reference_t<EmitFn>;
  Fn* fn_ptr = &emit;
  detail::enumerate_cached_mappings_raw([](const arena::OwnedMappingSnapshot& snap,
                                           void* ctx) noexcept { (*static_cast<Fn*>(ctx))(snap); },
                                        fn_ptr);
}

[[nodiscard]] bool lookup_symbol_in_blob(const CacheBlob& blob, const char* sym_name,
                                         uint8_t allowed_sources, bool allow_clone_suffix,
                                         ElfW(Sym) * sym_out, bool include_objects = false,
                                         const LoadSegments* loads = nullptr) noexcept;
void query_bounds_in_blob(const CacheBlob& blob, uintptr_t load_bias, uintptr_t target_addr,
                          size_t* exact_size, size_t* next_gap, bool* variant_pcs_out,
                          uintptr_t* containing_start_out = nullptr) noexcept;

}  // namespace yukiihook::sym_cache

#pragma GCC visibility pop

#endif  // YUKIIHOOK_SRC_INTERNAL_SYM_CACHE_HPP_
