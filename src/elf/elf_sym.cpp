// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Rouyashiki <https://rouyashiki.org>

#include "internal/elf_sym.hpp"

#include <sys/mman.h>

#include <algorithm>
#include <cstring>
#include <iterator>

#if defined(__aarch64__) || defined(__arm__)
#include <sys/auxv.h>
#endif

#if defined(__aarch64__) && defined(__ANDROID__)
#include <sys/ifunc.h>
#endif

#include "internal/arena.hpp"
#include "internal/bounds.hpp"
#include "internal/elf_header.hpp"
#include "internal/raw_sys.hpp"
#include "internal/sig_guard.hpp"
#include "internal/sym_cache.hpp"
#include "internal/system_phdr.hpp"
#if defined(__linux__) && (defined(__x86_64__) || defined(__i386__))
#include "internal/x64_carrier.hpp"
#endif
#include "internal/xz_minidec.hpp"

#pragma GCC visibility push(hidden)

namespace yukiihook::elf_sym {

namespace detail {

namespace {

template <typename T>
[[nodiscard]] T read_unaligned(uintptr_t addr) noexcept {
  T value{};
  memcpy(&value, reinterpret_cast<const void*>(addr), sizeof(value));
  return value;
}

[[nodiscard]] uint32_t calc_gnu_hash(const char* name) noexcept {
  uint32_t h = 5381U;
  for (const auto* p = reinterpret_cast<const unsigned char*>(name); *p != '\0'; ++p) {
    h = (h << 5U) + h + *p;
  }
  return h;
}

[[nodiscard]] uint32_t calc_sysv_hash(const char* name) noexcept {
  uint32_t h = 0U;
  for (const auto* p = reinterpret_cast<const unsigned char*>(name); *p != '\0'; ++p) {
    h = (h << 4U) + *p;
    const uint32_t g = h & 0xf0000000U;
    h ^= g >> 24U;
    h &= ~g;
  }
  return h;
}

[[nodiscard]] bool is_mapping_symbol_name(const char* name) noexcept {
  if (name == nullptr || name[0] != '$') return false;
  const char c = name[1];
  if (c != 'a' && c != 't' && c != 'd' && c != 'x' && c != 'v') return false;
  return name[2] == '\0' || name[2] == '.';
}

[[nodiscard]] bool is_enumerable_sym_type(uint8_t st_info) noexcept {
  const uint8_t type = ELF32_ST_TYPE(st_info);
  return type == STT_FUNC || type == STT_GNU_IFUNC || type == STT_OBJECT || type == STT_NOTYPE;
}

[[nodiscard]] uint64_t hash_name_fnv1a(const char* s) noexcept {
  uint64_t h = 14695981039346656037ULL;
  if (s == nullptr) return h;
  for (const auto* p = reinterpret_cast<const unsigned char*>(s); *p != '\0'; ++p) {
    h ^= static_cast<uint64_t>(*p);
    h *= 1099511628211ULL;
  }
  return h;
}

[[nodiscard]] size_t sysv_hash_sym_count(const bounds_detail::VmaRange* segs, size_t seg_count,
                                         uintptr_t hash_addr) noexcept {
  if (hash_addr == 0U || !bounds_detail::ptr_in_vmas(segs, seg_count, hash_addr, 8U)) return 0U;
  uint32_t hdr[2]{};
  memcpy(hdr, reinterpret_cast<const void*>(hash_addr), sizeof(hdr));
  const uint32_t nbuckets = hdr[0];
  const uint32_t nchains = hdr[1];
  if (nbuckets == 0U || nchains == 0U || nbuckets > 262144U || nchains > 524288U) return 0U;
  const size_t total_bytes = 8U + (static_cast<size_t>(nbuckets) + nchains) * 4U;
  if (!bounds_detail::ptr_in_vmas(segs, seg_count, hash_addr, total_bytes)) return 0U;
  return nchains;
}

[[nodiscard]] bool cstr_in_bounds(const char* strtab, size_t limit, size_t offset) noexcept {
  if (strtab == nullptr || offset >= limit) return false;
  const char* p = strtab + offset;
  if (*p == '\0') return false;
  return memchr(p, '\0', limit - offset) != nullptr;
}

void find_sym_version(const bounds_detail::VmaRange* segs, size_t seg_count, uintptr_t versym_addr,
                      uintptr_t verdef_addr, size_t verdef_num, size_t sym_idx, bool* is_local_out,
                      size_t* name_offset) noexcept {
  *is_local_out = false;
  *name_offset = 0U;
  if (versym_addr == 0U || sym_idx > (UINTPTR_MAX - versym_addr) / sizeof(uint16_t)) return;
  const uintptr_t vs_ptr = versym_addr + (sym_idx * sizeof(uint16_t));
  if (!bounds_detail::ptr_in_vmas(segs, seg_count, vs_ptr, sizeof(uint16_t))) return;
  uint16_t ver_raw = 0U;
  memcpy(&ver_raw, reinterpret_cast<const void*>(vs_ptr), sizeof(ver_raw));
  const uint16_t ver_ndx = ver_raw & 0x7fffU;
  if (ver_ndx == 0U) {
    *is_local_out = true;
    return;
  }
  if (ver_ndx <= 1U || verdef_addr == 0U || verdef_num == 0U) return;
  const size_t max_ver = verdef_num < 4096U ? verdef_num : 4096U;
  uintptr_t vd_cur = verdef_addr;
  for (size_t v = 0U; v != max_ver && vd_cur != 0U; ++v) {
    if (!bounds_detail::ptr_in_vmas(segs, seg_count, vd_cur, sizeof(ElfW(Verdef)))) return;
    ElfW(Verdef) vd{};
    memcpy(&vd, reinterpret_cast<const void*>(vd_cur), sizeof(vd));
    if ((vd.vd_flags & VER_FLG_BASE) == 0U && vd.vd_ndx == ver_ndx && vd.vd_cnt != 0U) {
      if (vd.vd_aux < sizeof(ElfW(Verdef)) || vd.vd_aux > UINTPTR_MAX - vd_cur) return;
      const uintptr_t vda_cur = vd_cur + vd.vd_aux;
      if (!bounds_detail::ptr_in_vmas(segs, seg_count, vda_cur, sizeof(ElfW(Verdaux)))) return;
      ElfW(Verdaux) vda{};
      memcpy(&vda, reinterpret_cast<const void*>(vda_cur), sizeof(vda));
      *name_offset = vda.vda_name;
      return;
    }
    if (vd.vd_next < sizeof(ElfW(Verdef)) || vd.vd_next > UINTPTR_MAX - vd_cur) break;
    vd_cur += vd.vd_next;
  }
}

struct MteVmaCache {
#if defined(__aarch64__) && !YUKIIHOOK_ENABLE_SIG_GUARD
  struct Entry {
    uintptr_t begin = 0U;
    uintptr_t end = 0U;
    bool allowed = false;
  };
  static constexpr size_t kCap = 4U;
  Entry entries[kCap]{};
  size_t count = 0U;
  size_t next = 0U;

  [[nodiscard]] bool lookup(uintptr_t addr, bool* allowed_out) const noexcept {
    for (size_t i = 0U; i != count; ++i) {
      if (addr >= entries[i].begin && addr < entries[i].end) {
        *allowed_out = entries[i].allowed;
        return true;
      }
    }
    return false;
  }

  void insert(uintptr_t begin, uintptr_t end, bool allowed) noexcept {
    if (begin >= end) return;
    for (size_t i = 0U; i != count; ++i) {
      if (entries[i].begin == begin && entries[i].end == end) {
        entries[i].allowed = allowed;
        return;
      }
    }
    if (count < kCap) {
      entries[count++] = {begin, end, allowed};
    } else {
      entries[next] = {begin, end, allowed};
      next = (next + 1U) % kCap;
    }
  }
#endif
};

[[nodiscard]] void* object_address_with_tag(uintptr_t address,
                                            MteVmaCache* mte_cache = nullptr) noexcept {
#if defined(__aarch64__)
  if (address != 0U && address == sig_guard::detail::strip_tbi_addr(address) &&
      raw_sys::cpu_supports_mte()) {
#if YUKIIHOOK_ENABLE_SIG_GUARD
    (void)mte_cache;
    const bool ok = sig_guard::guarded_run([&]() noexcept {
      asm volatile(".arch_extension memtag\n ldg %0, [%0]" : "+r"(address) : : "memory");
    });
    if (!ok) return nullptr;
#else
    bool allowed = false;
    if (mte_cache != nullptr && mte_cache->lookup(address, &allowed)) {
      if (!allowed) return nullptr;
    } else {
      uintptr_t begin = 0U;
      uintptr_t end = 0U;
      if (!bounds_detail::readable_mapping_without_mte_range(address, &begin, &end, &allowed)) {
        return nullptr;
      }
      if (mte_cache != nullptr) mte_cache->insert(begin, end, allowed);
      if (!allowed) return nullptr;
    }
#endif
  }
#else
  (void)mte_cache;
#endif
  return reinterpret_cast<void*>(address);
}

[[nodiscard]] void* materialize_symbol_address(uintptr_t load_bias, const ElfW(Sym) & sym,
                                               bool eval_ifunc, bool* ifunc_ok_out = nullptr,
                                               MteVmaCache* mte_cache = nullptr) noexcept {
  if (ifunc_ok_out != nullptr) *ifunc_ok_out = true;
  const uintptr_t raw = sym.st_shndx == SHN_ABS
                            ? static_cast<uintptr_t>(sym.st_value)
                            : (load_bias + static_cast<uintptr_t>(sym.st_value));
  if (ELF32_ST_TYPE(sym.st_info) == STT_OBJECT && sym.st_shndx != SHN_ABS) {
    if (raw == 0U) return nullptr;
    return object_address_with_tag(raw, mte_cache);
  }
  if (ELF32_ST_TYPE(sym.st_info) != STT_GNU_IFUNC || !eval_ifunc) {
    return reinterpret_cast<void*>(raw);
  }
#if defined(__arm__)
  const uintptr_t resolver_pc = raw & ~uintptr_t{1};
#else
  const uintptr_t resolver_pc = raw;
#endif
#if defined(__x86_64__) || defined(__i386__)
  constexpr size_t kMinResolverBytes = 1U;
#else
  constexpr size_t kMinResolverBytes = 2U;
#endif
  if (!bounds_detail::exec_addr_readable(resolver_pc, kMinResolverBytes)) {
    if (ifunc_ok_out != nullptr) *ifunc_ok_out = false;
    return nullptr;
  }
  void* resolved = nullptr;
  auto invoke_ifunc = [&]() noexcept {
#if defined(__aarch64__)
    struct LocalIfuncArg {
      unsigned long size;
      unsigned long hwcap;
      unsigned long hwcap2;
      unsigned long hwcap3;
      unsigned long hwcap4;
    };
    constexpr unsigned long kIfuncArgHwcap = 1UL << 62U;
    constexpr unsigned long kAtHwcap3 = 29UL;
    constexpr unsigned long kAtHwcap4 = 30UL;
    const unsigned long hwcap = getauxval(AT_HWCAP);
    const unsigned long hwcap2 = getauxval(AT_HWCAP2);
    const unsigned long hwcap3 = getauxval(kAtHwcap3);
    const unsigned long hwcap4 = getauxval(kAtHwcap4);
    LocalIfuncArg arg{sizeof(LocalIfuncArg), hwcap, hwcap2, hwcap3, hwcap4};
    using ResolverFn = void* (*)(uint64_t, LocalIfuncArg*);
    auto fn = reinterpret_cast<ResolverFn>(raw);
    resolved = fn(static_cast<uint64_t>(hwcap | kIfuncArgHwcap), &arg);
#elif defined(__arm__)
    const unsigned long hwcap = getauxval(AT_HWCAP);
    using ResolverFn = void* (*)(unsigned long);
    auto fn = reinterpret_cast<ResolverFn>(raw);
    resolved = fn(hwcap);
#else
    using ResolverFn = void* (*)();
    auto fn = reinterpret_cast<ResolverFn>(raw);
    resolved = fn();
#endif
  };
#if YUKIIHOOK_ENABLE_SIG_GUARD
  const bool ok = sig_guard::guarded_run_sigill(invoke_ifunc);
#else
  invoke_ifunc();
  const bool ok = true;
#endif
  if (!ok || resolved == nullptr) {
    if (ifunc_ok_out != nullptr) *ifunc_ok_out = false;
    return nullptr;
  }
  return resolved;
}

[[nodiscard]] bool version_matches(const bounds_detail::VmaRange* segs, size_t seg_count,
                                   uintptr_t versym_addr, uintptr_t verdef_addr, size_t verdef_num,
                                   const char* strtab, size_t str_limit, size_t sym_idx,
                                   const char* want_version) noexcept {
  if (versym_addr == 0U) return want_version == nullptr || want_version[0] == '\0';
  if (sym_idx > (UINTPTR_MAX - versym_addr) / sizeof(uint16_t)) return false;
  const uintptr_t vs_ptr = versym_addr + (sym_idx * sizeof(uint16_t));
  if (!bounds_detail::ptr_in_vmas(segs, seg_count, vs_ptr, sizeof(uint16_t))) return false;
  uint16_t ver_raw = 0;
  memcpy(&ver_raw, reinterpret_cast<const void*>(vs_ptr), sizeof(ver_raw));
  const bool hidden = (ver_raw & 0x8000U) != 0U;
  const uint16_t ver_ndx = ver_raw & 0x7fffU;
  if (ver_ndx == 0U) return false;
  if (want_version == nullptr || want_version[0] == '\0') {
    return !hidden;
  }
  if (ver_ndx <= 1U || verdef_addr == 0U || verdef_num == 0U) return false;

  const size_t max_ver = verdef_num < 4096U ? verdef_num : 4096U;
  uintptr_t vd_cur = verdef_addr;
  for (size_t v = 0; v != max_ver && vd_cur != 0U; ++v) {
    if (!bounds_detail::ptr_in_vmas(segs, seg_count, vd_cur, sizeof(ElfW(Verdef)))) return false;
    ElfW(Verdef) vd{};
    memcpy(&vd, reinterpret_cast<const void*>(vd_cur), sizeof(vd));
    if ((vd.vd_flags & VER_FLG_BASE) == 0U && vd.vd_ndx == ver_ndx && vd.vd_cnt != 0U) {
      if (vd.vd_aux < sizeof(ElfW(Verdef)) || vd.vd_aux > UINTPTR_MAX - vd_cur) return false;
      const uintptr_t vda_cur = vd_cur + vd.vd_aux;
      if (!bounds_detail::ptr_in_vmas(segs, seg_count, vda_cur, sizeof(ElfW(Verdaux))))
        return false;
      ElfW(Verdaux) vda{};
      memcpy(&vda, reinterpret_cast<const void*>(vda_cur), sizeof(vda));
      if (vda.vda_name >= str_limit) return false;
      const size_t wlen = strlen(want_version);
      return wlen < (str_limit - vda.vda_name) &&
             memcmp(strtab + vda.vda_name, want_version, wlen + 1U) == 0;
    }
    if (vd.vd_next < sizeof(ElfW(Verdef)) || vd.vd_next > UINTPTR_MAX - vd_cur) break;
    vd_cur += vd.vd_next;
  }
  return false;
}

struct MappedElfSlice {
  bool oom = false;
  void* map_base = MAP_FAILED;
  size_t map_len = 0;
  const uint8_t* elf_ptr = nullptr;
  size_t elf_len = 0;

  ~MappedElfSlice() {
    if (map_base != MAP_FAILED && map_len != 0U) {
      (void)raw_sys::sys_munmap(map_base, map_len);
    }
  }
};

[[nodiscard]] bool infer_elf_slice_offset(const bounds_detail::ParsedVma& vma, uintptr_t min_addr,
                                          uint64_t min_p_offset, uint64_t* out_off) noexcept {
  if (vma.inode == 0ULL || min_addr < vma.begin) return false;
  const uint64_t delta = static_cast<uint64_t>(min_addr - vma.begin);
  if (vma.offset > UINT64_MAX - delta) return false;
  const uint64_t addr_file_off = vma.offset + delta;
  if (addr_file_off < min_p_offset) return false;
  *out_off = addr_file_off - min_p_offset;
  return true;
}

[[nodiscard]] uint64_t bound_raw_elf_slice_len(int fd, uint64_t slice_off, uint64_t max_avail,
                                               const ElfW(Ehdr) & eh) noexcept {
  uint64_t end_off = sizeof(eh);
  if (eh.e_phoff != 0U && eh.e_phentsize == sizeof(ElfW(Phdr)) && eh.e_phnum > 0U &&
      eh.e_phnum <= 64U) {
    const uint64_t ph_bytes = static_cast<uint64_t>(eh.e_phnum) * sizeof(ElfW(Phdr));
    if (eh.e_phoff <= max_avail && ph_bytes <= max_avail - eh.e_phoff) {
      end_off = std::max<uint64_t>(end_off, static_cast<uint64_t>(eh.e_phoff) + ph_bytes);
      ElfW(Phdr) phdrs[64]{};
      if (raw_sys::sys_pread64_exact(fd, phdrs, static_cast<size_t>(ph_bytes),
                                     slice_off + eh.e_phoff)) {
        for (unsigned i = 0U; i != eh.e_phnum; ++i) {
          if (phdrs[i].p_filesz == 0U) continue;
          if (phdrs[i].p_offset <= max_avail &&
              phdrs[i].p_filesz <= max_avail - phdrs[i].p_offset) {
            end_off = std::max<uint64_t>(
                end_off, static_cast<uint64_t>(phdrs[i].p_offset) + phdrs[i].p_filesz);
          }
        }
      }
    }
  }
  if (eh.e_shoff != 0U && eh.e_shentsize == sizeof(ElfW(Shdr)) && eh.e_shnum > 0U &&
      eh.e_shnum <= 4096U) {
    const uint64_t sh_bytes = static_cast<uint64_t>(eh.e_shnum) * sizeof(ElfW(Shdr));
    if (eh.e_shoff <= max_avail && sh_bytes <= max_avail - eh.e_shoff) {
      end_off = std::max<uint64_t>(end_off, static_cast<uint64_t>(eh.e_shoff) + sh_bytes);
      for (unsigned s = 0U; s != eh.e_shnum; ++s) {
        ElfW(Shdr) sh{};
        const uint64_t sh_pos = slice_off + eh.e_shoff + (static_cast<uint64_t>(s) * sizeof(sh));
        if (!raw_sys::sys_pread64_exact(fd, &sh, sizeof(sh), sh_pos)) break;
        if (sh.sh_type == SHT_NOBITS || sh.sh_size == 0U) continue;
        if (sh.sh_offset <= max_avail && sh.sh_size <= max_avail - sh.sh_offset) {
          end_off = std::max<uint64_t>(end_off, static_cast<uint64_t>(sh.sh_offset) + sh.sh_size);
        }
      }
    }
  }
  return end_off <= max_avail ? end_off : max_avail;
}

[[nodiscard]] bool open_elf_file_slice(const char* raw_path, uintptr_t min_load_addr,
                                       MappedElfSlice* out, uint64_t min_p_offset = 0ULL) noexcept {
  if (raw_path == nullptr || raw_path[0] != '/' || out == nullptr) return false;

  char file_path[1024]{};
  const char* bang = strstr(raw_path, "!/");
  const char* zip_entry = nullptr;
  if (bang != nullptr) {
    const size_t prefix_len = static_cast<size_t>(bang - raw_path);
    if (prefix_len == 0U || prefix_len >= sizeof(file_path)) return false;
    memcpy(file_path, raw_path, prefix_len);
    file_path[prefix_len] = '\0';
    zip_entry = bang + 2U;
  } else {
    const size_t len = strlen(raw_path);
    if (len >= sizeof(file_path)) return false;
    memcpy(file_path, raw_path, len + 1U);
  }

  const int fd = raw_sys::sys_openat_ro(file_path);
  if (fd < 0) return false;
  uint64_t full_size = 0;
  if (!raw_sys::sys_regular_file_size(fd, &full_size) || full_size < sizeof(ElfW(Ehdr))) {
    (void)raw_sys::sys_close(fd);
    return false;
  }

  bounds_detail::ParsedVma vma{};
  const bool have_vma =
      min_load_addr != 0U && bounds_detail::query_covering_vma(min_load_addr, &vma);
  if (have_vma) {
    if (vma.is_deleted || !bounds_detail::verify_fd_matches_vma(fd, vma)) {
      (void)raw_sys::sys_close(fd);
      return false;
    }
  }

  uint64_t slice_off = 0U;
  uint64_t slice_len = full_size;
  if (zip_entry != nullptr) {
    if (!sym_cache::detail::find_apk_stored_entry(fd, full_size, zip_entry, &slice_off, &slice_len,
                                                  &out->oom)) {
      (void)raw_sys::sys_close(fd);
      return false;
    }
  } else {
    uint8_t magic[4]{};
    if (!raw_sys::sys_pread64_exact(fd, magic, 4U, 0U) || memcmp(magic, ELFMAG, SELFMAG) != 0) {
      uint64_t cand_off = 0ULL;
      if (!have_vma || !infer_elf_slice_offset(vma, min_load_addr, min_p_offset, &cand_off) ||
          cand_off == 0ULL || cand_off >= full_size ||
          !raw_sys::sys_pread64_exact(fd, magic, 4U, cand_off) ||
          memcmp(magic, ELFMAG, SELFMAG) != 0) {
        (void)raw_sys::sys_close(fd);
        return false;
      }
      slice_off = cand_off;
      slice_len = full_size - slice_off;
    }
  }

  ElfW(Ehdr) eh{};
  if (slice_len < sizeof(eh) || !raw_sys::sys_pread64_exact(fd, &eh, sizeof(eh), slice_off) ||
      !elf_detail::is_native_header(eh)) {
    (void)raw_sys::sys_close(fd);
    return false;
  }
  if (zip_entry == nullptr && slice_off != 0) {
    slice_len = bound_raw_elf_slice_len(fd, slice_off, slice_len, eh);
  }
  const size_t ps = raw_sys::page_size();
  const uint64_t page_off = slice_off & ~static_cast<uint64_t>(ps - 1U);
  const size_t intra_off = static_cast<size_t>(slice_off - page_off);
  if (slice_len > SIZE_MAX - intra_off) {
    (void)raw_sys::sys_close(fd);
    return false;
  }
  const size_t map_len = intra_off + static_cast<size_t>(slice_len);
  void* mapped =
      raw_sys::sys_mmap(nullptr, map_len, PROT_READ, MAP_PRIVATE, fd, page_off, &out->oom);
  (void)raw_sys::sys_close(fd);
  if (mapped == MAP_FAILED) return false;

  out->map_base = mapped;
  out->map_len = map_len;
  out->elf_ptr = static_cast<const uint8_t*>(mapped) + intra_off;
  out->elf_len = static_cast<size_t>(slice_len);
  return true;
}

// Section headers are optional at runtime. Consult the matching ELF file or
// mapped section table when available, without requiring either for stripped images.
struct DynObjectDefinitions {
  const ElfW(Phdr) * phdrs;
  size_t phnum;
  uintptr_t bias;
  const char* path;
  uintptr_t min_addr;
  uint64_t min_offset;
  MappedElfSlice file{};
  const uint8_t* sections = nullptr;
  size_t section_count = 0U;
  bool opened = false;
  bool invalid = false;

  const uint8_t* file_bytes(uint64_t offset, uint64_t bytes) const noexcept {
    if (file.elf_ptr != nullptr) {
      if (offset > file.elf_len || bytes > file.elf_len - offset) return nullptr;
      return file.elf_ptr + offset;
    }
    for (size_t i = 0; i < phnum; ++i) {
      const auto& ph = phdrs[i];
      if (ph.p_type != PT_LOAD || !(ph.p_flags & PF_R) || offset < ph.p_offset) continue;
      const uint64_t delta = offset - ph.p_offset;
      const uintptr_t seg_start = bias + static_cast<uintptr_t>(ph.p_vaddr);
      if (delta > ph.p_filesz || bytes > ph.p_filesz - delta || delta > ph.p_memsz ||
          bytes > ph.p_memsz - delta || seg_start == 0U || ph.p_memsz > UINTPTR_MAX - seg_start ||
          delta > UINTPTR_MAX - seg_start)
        continue;
      const uintptr_t addr = seg_start + static_cast<uintptr_t>(delta);
      if (bytes <= UINTPTR_MAX - addr) return reinterpret_cast<const uint8_t*>(addr);
    }
    return nullptr;
  }

  bool read_sections() noexcept {
    ElfW(Ehdr) eh{};
    const auto* header = file_bytes(0U, sizeof(eh));
    if (header == nullptr ||
        !sig_guard::safe_read_bytes(reinterpret_cast<uintptr_t>(header), &eh, sizeof(eh)) ||
        !elf_detail::is_native_header(eh))
      return false;
    if (eh.e_shoff == 0U) return eh.e_shnum == 0U;
    if (eh.e_shentsize != sizeof(ElfW(Shdr))) return false;

    uint64_t count = eh.e_shnum;
    if (count == 0U) {
      // Extended section numbering stores the count in section zero.
      ElfW(Shdr) zero{};
      const auto* first = file_bytes(eh.e_shoff, sizeof(zero));
      if (first == nullptr ||
          !sig_guard::safe_read_bytes(reinterpret_cast<uintptr_t>(first), &zero, sizeof(zero)))
        return false;
      count = zero.sh_size;
    }
    if (count == 0U || count > SIZE_MAX / sizeof(ElfW(Shdr))) return false;
    const size_t size = static_cast<size_t>(count) * sizeof(ElfW(Shdr));
    const auto* table = file_bytes(eh.e_shoff, size);
    if (table == nullptr) return false;
#if !YUKIIHOOK_ENABLE_SIG_GUARD
    if (file.elf_ptr == nullptr &&
        !raw_sys::sys_addr_range_readable(reinterpret_cast<uintptr_t>(table), size))
      return false;
#endif
    sections = table;
    section_count = static_cast<size_t>(count);
    return true;
  }

  void open_sections() noexcept {
    opened = true;
    if (read_sections()) return;
    bounds_detail::ParsedVma vma;
    const char* filename = path;
    if (filename == nullptr || filename[0] != '/') {
      if (!bounds_detail::query_covering_vma(min_addr, &vma) || vma.is_deleted) return;
      filename = vma.path;
    }
    if (open_elf_file_slice(filename, min_addr, &file, min_offset)) invalid = !read_sections();
  }

  bool accepts(const ElfW(Sym) & sym) noexcept {
    if (sym.st_shndx == SHN_UNDEF || (sym.st_shndx != SHN_ABS && sym.st_shndx >= SHN_LORESERVE))
      return false;
    if (ELF32_ST_TYPE(sym.st_info) != STT_OBJECT || sym.st_shndx == SHN_ABS) return true;
    if (!opened) open_sections();
    if (invalid ||
        (sections && !sym_cache::object_has_runtime_address(sym, sections, section_count)))
      return false;
    return sym_cache::LoadSegments{phdrs, phnum}.contains_object(sym, sections == nullptr);
  }
};

[[nodiscard]] bool scan_elf_image_symtab(const uint8_t* base, size_t size, uintptr_t load_bias,
                                         const sym_cache::LoadSegments& loads, const char* sym_name,
                                         bool allow_symtab, bool allow_debugdata, bool eval_ifunc,
                                         ElfW(Sym) * best_sym_out, void** addr_out,
                                         bool allow_clone_suffix, bool include_objects) noexcept {
  if (base == nullptr || size < sizeof(ElfW(Ehdr)) || sym_name == nullptr) return false;

  bool found = false;
  int best_rank = 0;
  ElfW(Sym) best_sym{};
  bool found_clone = false;
  int best_clone_rank = 0;
  ElfW(Sym) best_clone_sym{};

  const uint8_t* debugdata_ptr = nullptr;
  size_t debugdata_len = 0U;

  (void)sig_guard::guarded_run([&]() noexcept {
    ElfW(Ehdr) eh{};
    memcpy(&eh, base, sizeof(eh));
    if (!elf_detail::is_native_header(eh) || eh.e_shoff == 0 ||
        eh.e_shentsize != sizeof(ElfW(Shdr)) || eh.e_shnum == 0 || eh.e_shnum > 4096U ||
        static_cast<uint64_t>(eh.e_shoff) > size ||
        static_cast<uint64_t>(eh.e_shnum) * sizeof(ElfW(Shdr)) >
            size - static_cast<uint64_t>(eh.e_shoff)) {
      return;
    }
    const size_t shoff = static_cast<size_t>(eh.e_shoff);
    const char* shstrtab = nullptr;
    size_t shstr_len = 0U;
    if (eh.e_shstrndx < eh.e_shnum) {
      ElfW(Shdr) shs{};
      memcpy(&shs, base + shoff + (static_cast<size_t>(eh.e_shstrndx) * sizeof(ElfW(Shdr))),
             sizeof(shs));
      if (shs.sh_offset <= size && shs.sh_size <= size - shs.sh_offset) {
        shstrtab = reinterpret_cast<const char*>(base + shs.sh_offset);
        shstr_len = static_cast<size_t>(shs.sh_size);
      }
    }

    const size_t want_len = strlen(sym_name);
    for (unsigned s = 0; s != eh.e_shnum; ++s) {
      ElfW(Shdr) sh{};
      memcpy(&sh, base + shoff + (static_cast<size_t>(s) * sizeof(ElfW(Shdr))), sizeof(sh));
      if (allow_symtab && sh.sh_type == SHT_SYMTAB && sh.sh_entsize == sizeof(ElfW(Sym)) &&
          sh.sh_link < eh.e_shnum) {
        ElfW(Shdr) str_sh{};
        memcpy(&str_sh, base + shoff + (static_cast<size_t>(sh.sh_link) * sizeof(ElfW(Shdr))),
               sizeof(str_sh));
        if (sh.sh_offset > size || sh.sh_size > size - sh.sh_offset || str_sh.sh_offset > size ||
            str_sh.sh_size > size - str_sh.sh_offset) {
          continue;
        }
        const uint8_t* sym_bytes = base + sh.sh_offset;
        const size_t sym_count = static_cast<size_t>(sh.sh_size / sizeof(ElfW(Sym)));
        const char* strtab = reinterpret_cast<const char*>(base + str_sh.sh_offset);
        const size_t str_size = static_cast<size_t>(str_sh.sh_size);
        for (size_t i = 0; i != sym_count; ++i) {
          ElfW(Sym) sym{};
          memcpy(&sym, sym_bytes + (i * sizeof(ElfW(Sym))), sizeof(sym));
          const int rank = sym_cache::sym_rank(sym.st_info, include_objects);
          if (rank == 0 || sym.st_shndx == SHN_UNDEF ||
              (sym.st_shndx != SHN_ABS && sym.st_shndx >= SHN_LORESERVE) || sym.st_value == 0 ||
              sym.st_name >= str_size ||
              !sym_cache::object_has_runtime_address(sym, base + shoff, eh.e_shnum) ||
              !loads.contains_object(sym)) {
            continue;
          }
          if (want_len < (str_size - sym.st_name) &&
              memcmp(strtab + sym.st_name, sym_name, want_len + 1U) == 0) {
            if (rank > best_rank) {
              best_sym = sym;
              best_rank = rank;
              found = true;
              if (rank == 6) break;
            }
          } else if (!found && allow_clone_suffix && sym_cache::is_code_sym(sym.st_info)) {
            if (cstr_in_bounds(strtab, str_size, sym.st_name) &&
                sym_cache::matches_clone_name(strtab + sym.st_name, sym_name, want_len)) {
              const uint64_t cand_val = sym_cache::symbol_address_key(sym.st_value, sym.st_info);
              const uint64_t best_val =
                  sym_cache::symbol_address_key(best_clone_sym.st_value, best_clone_sym.st_info);
              const bool better =
                  !found_clone || rank > best_clone_rank ||
                  (rank == best_clone_rank &&
                   ((sym.st_size > 0 && best_clone_sym.st_size == 0) ||
                    ((sym.st_size > 0) == (best_clone_sym.st_size > 0) && cand_val < best_val)));
              if (better) {
                best_clone_sym = sym;
                best_clone_rank = rank;
                found_clone = true;
              }
            }
          }
        }
      } else if (allow_debugdata && shstrtab != nullptr && sh.sh_name < shstr_len &&
                 sh.sh_offset <= size && sh.sh_size <= size - sh.sh_offset && sh.sh_size >= 24U) {
        if (shstr_len - sh.sh_name >= 15U &&
            memcmp(shstrtab + sh.sh_name, ".gnu_debugdata", 15U) == 0) {
          debugdata_ptr = base + sh.sh_offset;
          debugdata_len = static_cast<size_t>(sh.sh_size);
        }
      }
    }
  });

  if (found) {
    bool ifunc_ok = true;
    void* addr = materialize_symbol_address(load_bias, best_sym, eval_ifunc, &ifunc_ok);
    if (!ifunc_ok || addr == nullptr) return false;
    if (best_sym_out != nullptr) *best_sym_out = best_sym;
    if (addr_out != nullptr) *addr_out = addr;
    return true;
  }

  if (allow_debugdata && debugdata_ptr != nullptr && debugdata_len != 0U) {
    xz_minidec::MappedBuffer inner_elf;
    xz_minidec::XzScratchBuffers xz_scratch;
    bool decompressed = false;
    (void)sig_guard::guarded_run([&]() noexcept {
      decompressed = xz_minidec::decompress_xz_preallocated(debugdata_ptr, debugdata_len,
                                                            &inner_elf, &xz_scratch);
    });
    if (decompressed && scan_elf_image_symtab(inner_elf.data, inner_elf.size, load_bias, loads,
                                              sym_name, true, false, eval_ifunc, best_sym_out,
                                              addr_out, allow_clone_suffix, include_objects)) {
      return true;
    }
  }

  if (found_clone) {
    bool ifunc_ok = true;
    void* addr = materialize_symbol_address(load_bias, best_clone_sym, eval_ifunc, &ifunc_ok);
    if (!ifunc_ok || addr == nullptr) return false;
    if (best_sym_out != nullptr) *best_sym_out = best_clone_sym;
    if (addr_out != nullptr) *addr_out = addr;
    return true;
  }
  return false;
}

// A batch owns the copies while the visitor runs outside the guarded read.
// A fault during memcpy also returns through the batch's normal destructor.
template <size_t LocalSize, bool FilterMappingSymbols>
class EnumerationString {
 public:
  EnumerationString() noexcept = default;
  EnumerationString(const EnumerationString&) = delete;
  EnumerationString& operator=(const EnumerationString&) = delete;
  ~EnumerationString() {
    if (mapped_) (void)raw_sys::sys_munmap(mapped_, bytes_);
  }

  enum class Read { kOk, kInvalid, kOutOfMemory };
  [[nodiscard]] Read copy(const char* table, size_t size, size_t offset) noexcept {
    if (!table || offset >= size) return Read::kInvalid;
    const char* start = table + offset;
    const size_t available = size - offset;
    const size_t length = strnlen(start, available);
    if (!length || length == available || (FilterMappingSymbols && is_mapping_symbol_name(start)))
      return Read::kInvalid;
    char* destination = local_;
    if (length >= sizeof(local_)) {
      // The terminator is inside the table, so length + 1 cannot wrap.
      bytes_ = length + 1U;
      void* storage = raw_sys::sys_mmap(nullptr, bytes_, PROT_READ | PROT_WRITE,
                                        MAP_PRIVATE | MAP_ANONYMOUS, -1, 0U);
      if (storage == MAP_FAILED) return Read::kOutOfMemory;
      mapped_ = static_cast<char*>(storage);
      destination = mapped_;
    }
    memcpy(destination, start, length);
    destination[length] = '\0';
    return Read::kOk;
  }

  [[nodiscard]] const char* data() const noexcept { return mapped_ ? mapped_ : local_; }
  [[nodiscard]] bool mapped() const noexcept { return mapped_ != nullptr; }

 private:
  char local_[LocalSize]{};
  char* mapped_ = nullptr;
  size_t bytes_ = 0;
};

using EnumerationName = EnumerationString<1024U, true>;
using EnumerationVersion = EnumerationString<64U, false>;

[[nodiscard]] bool emit_enumerated_symbol(
    uintptr_t load_bias, uint64_t instance_token, const char* object_name, uint64_t st_value,
    uint64_t st_size, uint8_t st_info, uint8_t st_other, uint16_t st_shndx, const char* sym_name,
    const char* sym_ver, bool eval_ifunc, MteVmaCache* mte_cache,
    yukiihook_c_symbol_visit_fn visitor, void* user_data) noexcept {
  ElfW(Sym) esym{};
  esym.st_value = static_cast<ElfW(Addr)>(st_value);
  esym.st_size = static_cast<ElfW(Xword)>(st_size);
  esym.st_info = st_info;
  esym.st_other = st_other;
  esym.st_shndx = st_shndx;
  bool ifunc_ok = true;
  void* addr = materialize_symbol_address(load_bias, esym, eval_ifunc, &ifunc_ok, mte_cache);
  if (!ifunc_ok || addr == nullptr) return true;
  yukiihook_c_symbol_info info{};
  info.struct_size = sizeof(info);
  info.sym_type = ELF32_ST_TYPE(st_info);
  info.address = addr;
  info.is_ifunc = info.sym_type == STT_GNU_IFUNC ? 1U : 0U;
  info.symbol_size = (info.is_ifunc != 0U && eval_ifunc) ? 0U : static_cast<size_t>(st_size);
  info.load_bias = load_bias;
  info.instance_token = instance_token;
  info.is_variant_pcs = (st_other & STO_AARCH64_VARIANT_PCS) != 0U ? 1U : 0U;
  if (object_name != nullptr) {
    size_t olen = strlen(object_name);
    if (olen >= sizeof(info.resolved_object)) olen = sizeof(info.resolved_object) - 1U;
    memcpy(info.resolved_object, object_name, olen);
    info.resolved_object[olen] = '\0';
  }
  return visitor(&info, sym_name, sym_ver != nullptr ? sym_ver : "", user_data) == 0;
}

[[nodiscard]] EnumerationResult enumerate_elf_file_symtab(
    const uint8_t* base, size_t size, uintptr_t load_bias, const sym_cache::LoadSegments& loads,
    uint64_t instance_token, const char* object_name, bool allow_symtab, bool allow_debugdata,
    bool eval_ifunc, SymDedupTable* dedup, MteVmaCache* mte_cache,
    yukiihook_c_symbol_visit_fn visitor, void* user_data) noexcept {
  if (base == nullptr || size < sizeof(ElfW(Ehdr)) || visitor == nullptr)
    return EnumerationResult::kComplete;
  const uint8_t* debugdata_ptr = nullptr;
  size_t debugdata_len = 0U;

  struct RawSymCopy {
    ElfW(Sym) sym;
    EnumerationName name;
  };

  bool have_symtab = false;
  const uint8_t* sections = nullptr;
  size_t section_count = 0U;
  ElfW(Shdr) sym_shdr_val{};
  ElfW(Shdr) str_shdr_val{};
  (void)sig_guard::guarded_run([&]() noexcept {
    ElfW(Ehdr) eh{};
    memcpy(&eh, base, sizeof(eh));
    if (!elf_detail::is_native_header(eh) || eh.e_shoff == 0 ||
        eh.e_shentsize != sizeof(ElfW(Shdr)) || eh.e_shnum == 0 || eh.e_shnum > 4096U ||
        static_cast<uint64_t>(eh.e_shoff) > size ||
        static_cast<uint64_t>(eh.e_shnum) * sizeof(ElfW(Shdr)) >
            size - static_cast<uint64_t>(eh.e_shoff)) {
      return;
    }
    const size_t shoff = static_cast<size_t>(eh.e_shoff);
    const char* shstrtab = nullptr;
    size_t shstr_len = 0U;
    if (eh.e_shstrndx < eh.e_shnum) {
      ElfW(Shdr) shs{};
      memcpy(&shs, base + shoff + (static_cast<size_t>(eh.e_shstrndx) * sizeof(ElfW(Shdr))),
             sizeof(shs));
      if (shs.sh_offset <= size && shs.sh_size <= size - shs.sh_offset) {
        shstrtab = reinterpret_cast<const char*>(base + shs.sh_offset);
        shstr_len = static_cast<size_t>(shs.sh_size);
      }
    }
    for (unsigned s = 0U; s != eh.e_shnum; ++s) {
      ElfW(Shdr) sh{};
      memcpy(&sh, base + shoff + (static_cast<size_t>(s) * sizeof(ElfW(Shdr))), sizeof(sh));
      if (allow_symtab && !have_symtab && sh.sh_type == SHT_SYMTAB &&
          sh.sh_entsize == sizeof(ElfW(Sym)) && sh.sh_link < eh.e_shnum) {
        ElfW(Shdr) cand_str{};
        memcpy(&cand_str, base + shoff + (static_cast<size_t>(sh.sh_link) * sizeof(ElfW(Shdr))),
               sizeof(cand_str));
        if (sh.sh_offset <= size && sh.sh_size <= size - sh.sh_offset &&
            cand_str.sh_offset <= size && cand_str.sh_size <= size - cand_str.sh_offset) {
          sections = base + shoff;
          section_count = eh.e_shnum;
          sym_shdr_val = sh;
          str_shdr_val = cand_str;
          have_symtab = true;
        }
      } else if (allow_debugdata && shstrtab != nullptr && sh.sh_name < shstr_len &&
                 sh.sh_offset <= size && sh.sh_size <= size - sh.sh_offset && sh.sh_size >= 24U) {
        if (shstr_len - sh.sh_name >= 15U &&
            memcmp(shstrtab + sh.sh_name, ".gnu_debugdata", 15U) == 0) {
          debugdata_ptr = base + sh.sh_offset;
          debugdata_len = static_cast<size_t>(sh.sh_size);
        }
      }
    }
  });

  if (have_symtab) {
    const uint8_t* sym_bytes = base + sym_shdr_val.sh_offset;
    const size_t total_syms = static_cast<size_t>(sym_shdr_val.sh_size / sizeof(ElfW(Sym)));
    const char* strtab = reinterpret_cast<const char*>(base + str_shdr_val.sh_offset);
    const size_t str_size = static_cast<size_t>(str_shdr_val.sh_size);
    constexpr size_t kBatch = 8U;
    for (size_t cursor = 0U; cursor < total_syms;) {
      RawSymCopy batch[kBatch]{};
      bool oom = false;
      size_t got = 0U;
      size_t next_cursor = cursor;
      const bool batch_ok = sig_guard::guarded_run([&]() noexcept {
        while (next_cursor < total_syms && got < kBatch) {
          ElfW(Sym) sym{};
          memcpy(&sym, sym_bytes + ((next_cursor++) * sizeof(ElfW(Sym))), sizeof(sym));
          if (!is_enumerable_sym_type(sym.st_info) || sym.st_shndx == SHN_UNDEF ||
              (sym.st_shndx != SHN_ABS && sym.st_shndx >= SHN_LORESERVE) || sym.st_value == 0 ||
              !sym_cache::object_has_runtime_address(sym, sections, section_count) ||
              !loads.contains_object(sym)) {
            continue;
          }
          auto& item = batch[got];
          const auto read = item.name.copy(strtab, str_size, sym.st_name);
          if (read == EnumerationName::Read::kInvalid) continue;
          if (read == EnumerationName::Read::kOutOfMemory) {
            oom = true;
            break;
          }
          item.sym = sym;
          ++got;
          if (item.name.mapped()) break;
        }
      });
      cursor = next_cursor;

      for (size_t i = 0U; i != got; ++i) {
        const uintptr_t raw_addr =
            batch[i].sym.st_shndx == SHN_ABS
                ? static_cast<uintptr_t>(batch[i].sym.st_value)
                : (load_bias + static_cast<uintptr_t>(batch[i].sym.st_value));
        if (dedup) {
          const auto added = dedup->insert(
              sym_cache::symbol_address_key(raw_addr, batch[i].sym.st_info), batch[i].name.data());
          if (added == SymDedupTable::InsertResult::kOutOfMemory)
            return EnumerationResult::kOutOfMemory;
          if (added == SymDedupTable::InsertResult::kDuplicate) continue;
        }
        if (!emit_enumerated_symbol(
                load_bias, instance_token, object_name, batch[i].sym.st_value, batch[i].sym.st_size,
                batch[i].sym.st_info, batch[i].sym.st_other, batch[i].sym.st_shndx,
                batch[i].name.data(), "", eval_ifunc, mte_cache, visitor, user_data)) {
          return EnumerationResult::kStopped;
        }
      }
      if (oom) return EnumerationResult::kOutOfMemory;
      if (!batch_ok) break;
    }
  }

  if (allow_debugdata && debugdata_ptr != nullptr && debugdata_len != 0U) {
    xz_minidec::MappedBuffer inner_elf;
    xz_minidec::XzScratchBuffers xz_scratch;
    bool oom = false;
    bool decompressed = false;
    (void)sig_guard::guarded_run([&]() noexcept {
      decompressed = xz_minidec::decompress_xz_preallocated(debugdata_ptr, debugdata_len,
                                                            &inner_elf, &xz_scratch, &oom);
    });
    if (oom) return EnumerationResult::kOutOfMemory;
    if (decompressed) {
      return enumerate_elf_file_symtab(inner_elf.data, inner_elf.size, load_bias, loads,
                                       instance_token, object_name, true, false, eval_ifunc, dedup,
                                       mte_cache, visitor, user_data);
    }
  }
  return EnumerationResult::kComplete;
}

template <typename AcceptFn>
[[nodiscard]] EnumerationResult enumerate_dynsym_with_accept(
    uintptr_t load_bias, const ElfW(Phdr) * phdrs, size_t phnum,
    const bounds_detail::VmaRange* segs, size_t seg_count, const ElfW(Phdr) * dyn_phdr,
    uint64_t instance_token, const char* effective_name, bool eval_ifunc, AcceptFn&& accept_sym,
    MteVmaCache* mte_cache, SymDedupTable* dedup, yukiihook_c_symbol_visit_fn visitor,
    void* user_data) noexcept {
  if (dyn_phdr == nullptr || dyn_phdr->p_memsz == 0U) return EnumerationResult::kComplete;

  uintptr_t symtab_addr = 0U;
  uintptr_t strtab_addr = 0U;
  size_t str_limit = 0U;
  size_t sym_count = 0U;
  uintptr_t versym_addr = 0U;
  uintptr_t verdef_addr = 0U;
  size_t verdef_num = 0U;

  (void)sig_guard::guarded_run([&]() noexcept {
    const uintptr_t dyn_addr = load_bias + static_cast<uintptr_t>(dyn_phdr->p_vaddr);
    if (dyn_addr == 0U || dyn_phdr->p_memsz > UINTPTR_MAX - dyn_addr) return;
    const size_t dyn_bytes = static_cast<size_t>(dyn_phdr->p_memsz);
    if (!bounds_detail::ptr_in_vmas(segs, seg_count, dyn_addr, dyn_bytes)) return;
    uintptr_t raw_symtab = 0U;
    uintptr_t raw_strtab = 0U;
    size_t strsz = 0U;
    size_t syment = sizeof(ElfW(Sym));
    uintptr_t raw_hash = 0U;
    uintptr_t raw_gnu_hash = 0U;
    uintptr_t raw_versym = 0U;
    uintptr_t raw_verdef = 0U;
    const size_t dyn_count = dyn_bytes / sizeof(ElfW(Dyn));
    for (size_t i = 0U; i != dyn_count; ++i) {
      const auto d = read_unaligned<ElfW(Dyn)>(dyn_addr + (i * sizeof(ElfW(Dyn))));
      if (d.d_tag == DT_NULL) break;
      const uintptr_t val = static_cast<uintptr_t>(d.d_un.d_ptr);
      switch (d.d_tag) {
        case DT_SYMTAB:
          raw_symtab = val;
          break;
        case DT_STRTAB:
          raw_strtab = val;
          break;
        case DT_STRSZ:
          strsz = static_cast<size_t>(d.d_un.d_val);
          break;
        case DT_SYMENT:
          syment = static_cast<size_t>(d.d_un.d_val);
          break;
        case DT_HASH:
          raw_hash = val;
          break;
        case DT_GNU_HASH:
          raw_gnu_hash = val;
          break;
        case DT_VERSYM:
          raw_versym = val;
          break;
        case DT_VERDEF:
          raw_verdef = val;
          break;
        case DT_VERDEFNUM:
          verdef_num = static_cast<size_t>(d.d_un.d_val);
          break;
        default:
          break;
      }
    }
    const bool dyn_relocated = bounds_detail::are_dyn_ptrs_relocated(
        segs, seg_count, load_bias, phdrs, phnum, raw_symtab, raw_strtab, raw_hash, raw_gnu_hash);
    auto relocate_dyn = [&](uintptr_t val) noexcept -> uintptr_t {
      if (val == 0U) return 0U;
      return dyn_relocated ? val : (load_bias + val);
    };
    auto relocate_verdef = [&](uintptr_t val) noexcept -> uintptr_t {
      if (val == 0U) return 0U;
      uintptr_t addr = relocate_dyn(val);
      if (dyn_relocated && load_bias != 0U &&
          !bounds_detail::ptr_in_vmas(segs, seg_count, val, sizeof(ElfW(Verdef))) &&
          (load_bias + val) != 0U &&
          bounds_detail::ptr_in_vmas(segs, seg_count, load_bias + val, sizeof(ElfW(Verdef)))) {
        addr = load_bias + val;
      }
      return addr;
    };
    symtab_addr = relocate_dyn(raw_symtab);
    strtab_addr = relocate_dyn(raw_strtab);
    const uintptr_t hash_addr = relocate_dyn(raw_hash);
    const uintptr_t gnu_hash_addr = relocate_dyn(raw_gnu_hash);
    versym_addr = relocate_dyn(raw_versym);
    verdef_addr = relocate_verdef(raw_verdef);
    if (symtab_addr == 0U || strtab_addr == 0U || syment != sizeof(ElfW(Sym))) return;
    const size_t sym_tail = bounds_detail::vma_tail_from(segs, seg_count, symtab_addr);
    const size_t str_tail = bounds_detail::vma_tail_from(segs, seg_count, strtab_addr);
    str_limit = strsz != 0U ? std::min(strsz, str_tail) : str_tail;
    if (sym_tail < syment || str_limit == 0U) return;
    const size_t max_syms = sym_tail / syment;
    sym_count = sysv_hash_sym_count(segs, seg_count, hash_addr);
    if (sym_count == 0U && gnu_hash_addr != 0U) {
      sym_count = bounds_detail::gnu_hash_sym_count(segs, seg_count, gnu_hash_addr);
    }
    if (sym_count == 0U) {
      sym_count = bounds_detail::bound_hashless_dynsym_count(
          segs, seg_count, dyn_count, dyn_relocated, load_bias, dyn_addr, symtab_addr, syment,
          str_limit, max_syms);
    }
    sym_count = std::min(sym_count, max_syms);
  });

  if (sym_count == 0U) return EnumerationResult::kComplete;

  struct DynItem {
    ElfW(Sym) sym;
    EnumerationName name;
    EnumerationVersion version;
  };
  constexpr size_t kBatch = 8U;
  const char* strtab = reinterpret_cast<const char*>(strtab_addr);
  for (size_t cursor = 0U; cursor < sym_count;) {
    DynItem batch[kBatch]{};
    bool oom = false;
    size_t got = 0U;
    size_t next_cursor = cursor;
    const bool batch_ok = sig_guard::guarded_run([&]() noexcept {
      while (next_cursor < sym_count && got < kBatch) {
        const size_t idx = next_cursor++;
        const auto sym = read_unaligned<ElfW(Sym)>(symtab_addr + (idx * sizeof(ElfW(Sym))));
        if (!is_enumerable_sym_type(sym.st_info) || sym.st_shndx == SHN_UNDEF ||
            (sym.st_shndx != SHN_ABS && sym.st_shndx >= SHN_LORESERVE) || sym.st_value == 0 ||
            !accept_sym(sym, oom)) {
          if (oom) break;
          continue;
        }
        bool is_local = false;
        size_t version_offset = 0U;
        find_sym_version(segs, seg_count, versym_addr, verdef_addr, verdef_num, idx, &is_local,
                         &version_offset);
        if (is_local) continue;
        auto& item = batch[got];
        const auto read = item.name.copy(strtab, str_limit, sym.st_name);
        if (read == EnumerationName::Read::kInvalid) continue;
        if (read == EnumerationName::Read::kOutOfMemory ||
            (version_offset != 0U && item.version.copy(strtab, str_limit, version_offset) ==
                                         EnumerationVersion::Read::kOutOfMemory)) {
          oom = true;
          break;
        }
        item.sym = sym;
        ++got;
        if (item.name.mapped() || item.version.mapped()) break;
      }
    });
    cursor = next_cursor;

    for (size_t i = 0U; i != got; ++i) {
      if (dedup != nullptr) {
        const uintptr_t raw_addr =
            batch[i].sym.st_shndx == SHN_ABS
                ? static_cast<uintptr_t>(batch[i].sym.st_value)
                : (load_bias + static_cast<uintptr_t>(batch[i].sym.st_value));
        const auto added = dedup->insert(
            sym_cache::symbol_address_key(raw_addr, batch[i].sym.st_info), batch[i].name.data());
        if (added == SymDedupTable::InsertResult::kOutOfMemory)
          return EnumerationResult::kOutOfMemory;
      }
      if (!emit_enumerated_symbol(load_bias, instance_token, effective_name, batch[i].sym.st_value,
                                  batch[i].sym.st_size, batch[i].sym.st_info, batch[i].sym.st_other,
                                  batch[i].sym.st_shndx, batch[i].name.data(),
                                  batch[i].version.data(), eval_ifunc, mte_cache, visitor,
                                  user_data)) {
        return EnumerationResult::kStopped;
      }
    }
    if (oom) return EnumerationResult::kOutOfMemory;
    if (!batch_ok) break;
  }
  return EnumerationResult::kComplete;
}

struct BestAddressMatch {
  int tier = 0;
  int type_prio = 0;
  uintptr_t sym_raw = 0U;
  void* sym_addr = nullptr;
  size_t sym_size = 0U;
  size_t sym_offset = 0U;
  uint32_t sym_type = 0U;
  char name[1024]{};
  uintptr_t highest_ended_before = 0U;
  uintptr_t next_after = UINTPTR_MAX;

  void consider(uintptr_t queried_addr, uintptr_t load_bias, const ElfW(Sym) & sym,
                const char* cand_name) noexcept {
    if (!is_enumerable_sym_type(sym.st_info) || sym.st_shndx == SHN_UNDEF ||
        sym.st_shndx == SHN_ABS || sym.st_shndx >= SHN_LORESERVE || sym.st_value == 0 ||
        is_mapping_symbol_name(cand_name)) {
      return;
    }
    const uintptr_t full = load_bias + static_cast<uintptr_t>(sym.st_value);
    const uint8_t stype = ELF32_ST_TYPE(sym.st_info);
#if defined(__arm__)
    const bool strip_thumb = (stype == STT_FUNC || stype == STT_GNU_IFUNC) ||
                             (stype == STT_NOTYPE &&
                              ((full & uintptr_t{1}) != 0U || (queried_addr & uintptr_t{1}) != 0U));
    const uintptr_t raw = strip_thumb ? (full & ~uintptr_t{1}) : full;
    const uintptr_t addr_eff = strip_thumb ? (queried_addr & ~uintptr_t{1}) : queried_addr;
#elif defined(__aarch64__)
    const uintptr_t raw = sig_guard::detail::strip_tbi_addr(full);
    const uintptr_t addr_eff = sig_guard::detail::strip_tbi_addr(queried_addr);
#else
    const uintptr_t raw = full;
    const uintptr_t addr_eff = queried_addr;
#endif
    const size_t sz = static_cast<size_t>(sym.st_size);
    const int tprio = (stype == STT_FUNC || stype == STT_GNU_IFUNC) ? 3
                      : (stype == STT_OBJECT)                       ? 2
                                                                    : 1;

    if (raw > addr_eff) {
      if (raw < next_after) next_after = raw;
      return;
    }
    if (sz > 0U && sz <= UINTPTR_MAX - raw) {
      const uintptr_t end = raw + sz;
      if (end <= addr_eff) {
        if (end > highest_ended_before) highest_ended_before = end;
        return;
      }
      const bool better =
          (tier < 3) || (tier == 3 && tprio > type_prio) ||
          (tier == 3 && tprio == type_prio && (raw > sym_raw || (raw == sym_raw && sz < sym_size)));
      if (better) {
        tier = 3;
        type_prio = tprio;
        sym_raw = raw;
        sym_addr = reinterpret_cast<void*>(full);
        sym_size = sz;
        sym_offset = static_cast<size_t>(addr_eff - raw);
        sym_type = stype;
        size_t nlen = strlen(cand_name);
        if (nlen >= sizeof(name)) nlen = sizeof(name) - 1U;
        memcpy(name, cand_name, nlen);
        name[nlen] = '\0';
      }
      return;
    }

    if (raw == addr_eff) {
      if (tier < 2 || (tier == 2 && tprio > type_prio)) {
        tier = 2;
        type_prio = tprio;
        sym_raw = raw;
        sym_addr = reinterpret_cast<void*>(full);
        sym_size = 0U;
        sym_offset = 0U;
        sym_type = stype;
        size_t nlen = strlen(cand_name);
        if (nlen >= sizeof(name)) nlen = sizeof(name) - 1U;
        memcpy(name, cand_name, nlen);
        name[nlen] = '\0';
      }
    } else if (addr_eff - raw <= 65536U && tier <= 1) {
      if (tier == 0 || raw > sym_raw || (raw == sym_raw && tprio > type_prio)) {
        tier = 1;
        type_prio = tprio;
        sym_raw = raw;
        sym_addr = reinterpret_cast<void*>(full);
        sym_size = 0U;
        sym_offset = static_cast<size_t>(addr_eff - raw);
        sym_type = stype;
        size_t nlen = strlen(cand_name);
        if (nlen >= sizeof(name)) nlen = sizeof(name) - 1U;
        memcpy(name, cand_name, nlen);
        name[nlen] = '\0';
      }
    }
  }

  void finalize() noexcept {
    if (tier == 1 && sym_raw < highest_ended_before) {
      tier = 0;
      sym_raw = 0U;
      sym_addr = nullptr;
      sym_size = 0U;
      sym_offset = 0U;
      sym_type = 0U;
      name[0] = '\0';
    }
  }
};

void scan_elf_file_for_address(const uint8_t* base, size_t size, uintptr_t load_bias,
                               uintptr_t addr_raw, bool allow_symtab, bool allow_debugdata,
                               const sym_cache::LoadSegments& loads,
                               BestAddressMatch* match) noexcept {
  if (base == nullptr || size < sizeof(ElfW(Ehdr)) || match == nullptr) return;

  const uint8_t* debugdata_ptr = nullptr;
  size_t debugdata_len = 0U;

  (void)sig_guard::guarded_run([&]() noexcept {
    ElfW(Ehdr) eh{};
    memcpy(&eh, base, sizeof(eh));
    if (!elf_detail::is_native_header(eh) || eh.e_shoff == 0 ||
        eh.e_shentsize != sizeof(ElfW(Shdr)) || eh.e_shnum == 0 || eh.e_shnum > 4096U ||
        static_cast<uint64_t>(eh.e_shoff) > size ||
        static_cast<uint64_t>(eh.e_shnum) * sizeof(ElfW(Shdr)) >
            size - static_cast<uint64_t>(eh.e_shoff)) {
      return;
    }
    const size_t shoff = static_cast<size_t>(eh.e_shoff);
    const char* shstrtab = nullptr;
    size_t shstr_len = 0U;
    if (eh.e_shstrndx < eh.e_shnum) {
      ElfW(Shdr) shs{};
      memcpy(&shs, base + shoff + (static_cast<size_t>(eh.e_shstrndx) * sizeof(ElfW(Shdr))),
             sizeof(shs));
      if (shs.sh_offset <= size && shs.sh_size <= size - shs.sh_offset) {
        shstrtab = reinterpret_cast<const char*>(base + shs.sh_offset);
        shstr_len = static_cast<size_t>(shs.sh_size);
      }
    }
    for (unsigned s = 0U; s != eh.e_shnum; ++s) {
      ElfW(Shdr) sh{};
      memcpy(&sh, base + shoff + (static_cast<size_t>(s) * sizeof(ElfW(Shdr))), sizeof(sh));
      if (allow_symtab && sh.sh_type == SHT_SYMTAB && sh.sh_entsize == sizeof(ElfW(Sym)) &&
          sh.sh_link < eh.e_shnum) {
        ElfW(Shdr) str_sh{};
        memcpy(&str_sh, base + shoff + (static_cast<size_t>(sh.sh_link) * sizeof(ElfW(Shdr))),
               sizeof(str_sh));
        if (sh.sh_offset > size || sh.sh_size > size - sh.sh_offset || str_sh.sh_offset > size ||
            str_sh.sh_size > size - str_sh.sh_offset) {
          continue;
        }
        const uint8_t* sym_bytes = base + sh.sh_offset;
        const size_t sym_count = static_cast<size_t>(sh.sh_size / sizeof(ElfW(Sym)));
        const char* strtab = reinterpret_cast<const char*>(base + str_sh.sh_offset);
        const size_t str_size = static_cast<size_t>(str_sh.sh_size);
        for (size_t i = 0U; i != sym_count; ++i) {
          ElfW(Sym) sym{};
          memcpy(&sym, sym_bytes + (i * sizeof(ElfW(Sym))), sizeof(sym));
          if (!cstr_in_bounds(strtab, str_size, sym.st_name)) continue;
          if (sym_cache::object_has_runtime_address(sym, base + shoff, eh.e_shnum) &&
              loads.contains_object(sym))
            match->consider(addr_raw, load_bias, sym, strtab + sym.st_name);
        }
      } else if (allow_debugdata && shstrtab != nullptr && sh.sh_name < shstr_len &&
                 sh.sh_offset <= size && sh.sh_size <= size - sh.sh_offset && sh.sh_size >= 24U) {
        if (shstr_len - sh.sh_name >= 15U &&
            memcmp(shstrtab + sh.sh_name, ".gnu_debugdata", 15U) == 0) {
          debugdata_ptr = base + sh.sh_offset;
          debugdata_len = static_cast<size_t>(sh.sh_size);
        }
      }
    }
  });

  if (match->tier < 3 && allow_debugdata && debugdata_ptr != nullptr && debugdata_len != 0U) {
    xz_minidec::MappedBuffer inner_elf;
    xz_minidec::XzScratchBuffers xz_scratch;
    bool decompressed = false;
    (void)sig_guard::guarded_run([&]() noexcept {
      decompressed = xz_minidec::decompress_xz_preallocated(debugdata_ptr, debugdata_len,
                                                            &inner_elf, &xz_scratch);
    });
    if (decompressed) {
      scan_elf_file_for_address(inner_elf.data, inner_elf.size, load_bias, addr_raw, true, false,
                                loads, match);
    }
  }
}

void resolve_address_in_phdrs(uintptr_t addr_raw, uintptr_t load_bias, const ElfW(Phdr) * phdrs,
                              size_t phnum, const char* image_path, uint32_t flags,
                              BestAddressMatch* match) noexcept {
  if (phdrs == nullptr || phnum == 0U || phnum > 64U || match == nullptr) return;
  const sym_cache::LoadSegments loads{phdrs, phnum};
  constexpr size_t kMaxSegs = 32U;
  bounds_detail::VmaRange segs[kMaxSegs]{};
  size_t seg_count = 0U;
  uintptr_t min_addr = UINTPTR_MAX;
  uint64_t min_p_offset = 0ULL;
  const ElfW(Phdr)* dyn_phdr = nullptr;

  (void)sig_guard::guarded_run([&]() noexcept {
    for (size_t i = 0U; i != phnum; ++i) {
      const ElfW(Phdr) & ph = phdrs[i];
      if (ph.p_type == PT_LOAD && ph.p_memsz != 0U) {
        const uintptr_t b = load_bias + static_cast<uintptr_t>(ph.p_vaddr);
        if (b == 0U || ph.p_memsz > UINTPTR_MAX - b) continue;
        const uintptr_t e = b + static_cast<uintptr_t>(ph.p_memsz);
        if (b < e) {
          if (b < min_addr) {
            min_addr = b;
            min_p_offset = static_cast<uint64_t>(ph.p_offset);
          }
          if ((ph.p_flags & PF_R) != 0U && seg_count < kMaxSegs) segs[seg_count++] = {b, e};
        }
      } else if (ph.p_type == PT_DYNAMIC) {
        dyn_phdr = &ph;
      }
    }
  });

  if ((flags & YUKIIHOOK_C_RESOLVE_DYNSYM) != 0U && dyn_phdr != nullptr &&
      dyn_phdr->p_memsz != 0U) {
    DynObjectDefinitions definitions{phdrs, phnum, load_bias, image_path, min_addr, min_p_offset};
    (void)sig_guard::guarded_run([&]() noexcept {
      const uintptr_t dyn_addr = load_bias + static_cast<uintptr_t>(dyn_phdr->p_vaddr);
      if (dyn_addr == 0U || dyn_phdr->p_memsz > UINTPTR_MAX - dyn_addr) return;
      const size_t dyn_bytes = static_cast<size_t>(dyn_phdr->p_memsz);
      if (!bounds_detail::ptr_in_vmas(segs, seg_count, dyn_addr, dyn_bytes)) return;
      uintptr_t raw_symtab = 0U;
      uintptr_t raw_strtab = 0U;
      size_t strsz = 0U;
      size_t syment = sizeof(ElfW(Sym));
      uintptr_t raw_hash = 0U;
      uintptr_t raw_gnu_hash = 0U;
      const size_t dyn_count = dyn_bytes / sizeof(ElfW(Dyn));
      for (size_t i = 0U; i != dyn_count; ++i) {
        const auto d = read_unaligned<ElfW(Dyn)>(dyn_addr + (i * sizeof(ElfW(Dyn))));
        if (d.d_tag == DT_NULL) break;
        const uintptr_t val = static_cast<uintptr_t>(d.d_un.d_ptr);
        switch (d.d_tag) {
          case DT_SYMTAB:
            raw_symtab = val;
            break;
          case DT_STRTAB:
            raw_strtab = val;
            break;
          case DT_STRSZ:
            strsz = static_cast<size_t>(d.d_un.d_val);
            break;
          case DT_SYMENT:
            syment = static_cast<size_t>(d.d_un.d_val);
            break;
          case DT_HASH:
            raw_hash = val;
            break;
          case DT_GNU_HASH:
            raw_gnu_hash = val;
            break;
          default:
            break;
        }
      }
      const bool dyn_relocated = bounds_detail::are_dyn_ptrs_relocated(
          segs, seg_count, load_bias, phdrs, phnum, raw_symtab, raw_strtab, raw_hash, raw_gnu_hash);
      auto relocate_dyn = [&](uintptr_t val) noexcept -> uintptr_t {
        if (val == 0U) return 0U;
        return dyn_relocated ? val : (load_bias + val);
      };
      const uintptr_t symtab_addr = relocate_dyn(raw_symtab);
      const uintptr_t strtab_addr = relocate_dyn(raw_strtab);
      const uintptr_t hash_addr = relocate_dyn(raw_hash);
      const uintptr_t gnu_hash_addr = relocate_dyn(raw_gnu_hash);
      if (symtab_addr == 0U || strtab_addr == 0U || syment != sizeof(ElfW(Sym))) return;
      const size_t sym_tail = bounds_detail::vma_tail_from(segs, seg_count, symtab_addr);
      const size_t str_tail = bounds_detail::vma_tail_from(segs, seg_count, strtab_addr);
      const size_t str_limit = strsz != 0U ? std::min(strsz, str_tail) : str_tail;
      if (sym_tail < syment || str_limit == 0U) return;
      const size_t max_syms = sym_tail / syment;
      size_t sym_count = sysv_hash_sym_count(segs, seg_count, hash_addr);
      if (sym_count == 0U && gnu_hash_addr != 0U) {
        sym_count = bounds_detail::gnu_hash_sym_count(segs, seg_count, gnu_hash_addr);
      }
      if (sym_count == 0U) {
        sym_count = bounds_detail::bound_hashless_dynsym_count(
            segs, seg_count, dyn_count, dyn_relocated, load_bias, dyn_addr, symtab_addr, syment,
            str_limit, max_syms);
      }
      sym_count = std::min(sym_count, max_syms);
      const char* strtab = reinterpret_cast<const char*>(strtab_addr);
      for (size_t i = 0U; i != sym_count; ++i) {
        const auto sym = read_unaligned<ElfW(Sym)>(symtab_addr + (i * sizeof(ElfW(Sym))));
        if (!cstr_in_bounds(strtab, str_limit, sym.st_name)) continue;
        if (definitions.accepts(sym))
          match->consider(addr_raw, load_bias, sym, strtab + sym.st_name);
      }
    });
  }

  const bool want_symtab = (flags & YUKIIHOOK_C_RESOLVE_SYMTAB) != 0U;
  const bool want_debugdata = (flags & YUKIIHOOK_C_RESOLVE_DEBUGDATA) != 0U;
  if (match->tier < 3 && (want_symtab || want_debugdata)) {
    char file_buf[1024]{};
    const char* fpath = image_path;
    uint64_t known_slice_off = 0ULL;
    bool have_known_slice_off = false;
    uint64_t expected_inode = 0ULL;
    uint32_t expected_dev_major = 0U;
    uint32_t expected_dev_minor = 0U;
    bool file_unlinked = false;
    bounds_detail::ParsedVma vma{};
    const bool have_vma =
        min_addr != UINTPTR_MAX && bounds_detail::query_covering_vma(min_addr, &vma);
    if (have_vma) {
      if (vma.is_deleted) {
        file_unlinked = true;
      } else if (vma.inode != 0ULL) {
        expected_inode = vma.inode;
        expected_dev_major = vma.dev_major;
        expected_dev_minor = vma.dev_minor;
      }
    }
    if ((fpath == nullptr || fpath[0] != '/') && min_addr != UINTPTR_MAX) {
      if (have_vma && !vma.is_deleted && vma.path[0] == '/') {
        memcpy(file_buf, vma.path, sizeof(file_buf));
        fpath = file_buf;
        if (infer_elf_slice_offset(vma, min_addr, min_p_offset, &known_slice_off)) {
          have_known_slice_off = true;
        }
      }
    } else if (fpath != nullptr && fpath[0] == '/' && strstr(fpath, "!/") == nullptr &&
               min_addr != UINTPTR_MAX) {
      if (have_vma && !vma.is_deleted &&
          infer_elf_slice_offset(vma, min_addr, min_p_offset, &known_slice_off)) {
        have_known_slice_off = true;
      }
    }
    if (!file_unlinked && fpath != nullptr && fpath[0] == '/') {
      const uint8_t allowed_sources = (want_symtab ? sym_cache::kSourceSymtab : 0U) |
                                      (want_debugdata ? sym_cache::kSourceDebugdata : 0U);
      const bool use_cache = (flags & YUKIIHOOK_C_RESOLVE_NO_CACHE) == 0U;
      sym_cache::ScopedBlobRef cached =
          use_cache ? sym_cache::acquire_cached_elf(fpath, known_slice_off, have_known_slice_off,
                                                    want_debugdata, expected_inode,
                                                    expected_dev_major, expected_dev_minor)
                    : sym_cache::ScopedBlobRef{};
      if (cached) {
        if (cached->sym_count != 0U) {
          const uint64_t rel_addr =
              static_cast<uint64_t>(static_cast<uintptr_t>(addr_raw - load_bias));
#if defined(__arm__)
          const uint64_t rel_addr_lo =
              static_cast<uint64_t>(static_cast<uintptr_t>((addr_raw & ~uintptr_t{1}) - load_bias));
#else
          const uint64_t rel_addr_lo = rel_addr;
#endif
          const sym_cache::CachedSym* csyms = cached->syms();
          const uint64_t* pmax = cached->prefix_max_end();
          const char* cstrs = cached->strs();
          const size_t n = cached->sym_count;

          size_t lo = 0U;
          size_t hi = n;
          while (lo < hi) {
            const size_t mid = lo + ((hi - lo) / 2U);
            if (sym_cache::symbol_address_key(csyms[mid].value, csyms[mid].info) <= rel_addr)
              lo = mid + 1U;
            else
              hi = mid;
          }
          bool saw_greater = false;
          for (size_t j = lo; j < n; ++j) {
            const sym_cache::CachedSym& cs = csyms[j];
            if ((cs.source_mask & allowed_sources) == 0U || cs.shndx == SHN_UNDEF ||
                cs.shndx == SHN_ABS || cs.shndx >= SHN_LORESERVE ||
                !loads.contains_object(cs.info, cs.shndx, cs.value, cs.size))
              continue;
            const uint64_t cv = sym_cache::symbol_address_key(cs.value, cs.info);
            ElfW(Sym) esym{};
            esym.st_value = static_cast<ElfW(Addr)>(cs.value);
            esym.st_size = static_cast<ElfW(Xword)>(cs.size);
            esym.st_info = cs.info;
            esym.st_other = cs.other;
            esym.st_shndx = cs.shndx;
            match->consider(addr_raw, load_bias, esym, cstrs + cs.name_off);
            if (cv > rel_addr + 1ULL) {
              if (saw_greater) break;
              saw_greater = true;
            }
          }
          for (size_t i = lo; i != 0U; --i) {
            const size_t idx = i - 1U;
            const uint64_t rv = sym_cache::symbol_address_key(csyms[idx].value, csyms[idx].info);
            if (rel_addr_lo > rv && rel_addr_lo - rv > 65536ULL && pmax[idx] <= rel_addr_lo) {
              if (match->tier != 1) break;
              const uint64_t match_rel =
                  static_cast<uint64_t>(static_cast<uintptr_t>(match->sym_raw - load_bias));
              if (pmax[idx] <= match_rel || match->highest_ended_before > match->sym_raw) {
                break;
              }
            }
            const sym_cache::CachedSym& cs = csyms[idx];
            if ((cs.source_mask & allowed_sources) == 0U || cs.shndx == SHN_UNDEF ||
                cs.shndx == SHN_ABS || cs.shndx >= SHN_LORESERVE ||
                !loads.contains_object(cs.info, cs.shndx, cs.value, cs.size))
              continue;
            ElfW(Sym) esym{};
            esym.st_value = static_cast<ElfW(Addr)>(cs.value);
            esym.st_size = static_cast<ElfW(Xword)>(cs.size);
            esym.st_info = cs.info;
            esym.st_other = cs.other;
            esym.st_shndx = cs.shndx;
            match->consider(addr_raw, load_bias, esym, cstrs + cs.name_off);
          }
        }
      } else {
        MappedElfSlice slice;
        if (open_elf_file_slice(fpath, min_addr != UINTPTR_MAX ? min_addr : load_bias, &slice,
                                min_addr != UINTPTR_MAX ? min_p_offset : 0ULL)) {
          scan_elf_file_for_address(slice.elf_ptr, slice.elf_len, load_bias, addr_raw, want_symtab,
                                    want_debugdata, loads, match);
        }
      }
    }
  }
  match->finalize();
}

}  // namespace

SymDedupTable::~SymDedupTable() {
  if (entries_ != nullptr && map_bytes_ != 0U) {
    (void)raw_sys::sys_munmap(entries_, map_bytes_);
  }
}

SymDedupTable::InsertResult SymDedupTable::insert(uintptr_t raw_addr, const char* name) noexcept {
  if (!entries_ && !rehash(4096U)) return InsertResult::kOutOfMemory;
  uint64_t nh = hash_name_fnv1a(name);
  if (nh == 0U) nh = 1U;
  const size_t mask = cap_ - 1U;
  size_t idx = static_cast<size_t>((nh ^ (raw_addr * 11400714819323198485ULL)) & mask);
  for (size_t step = 0U; step != cap_; ++step) {
    Entry& e = entries_[idx];
    if (e.name_hash == 0U) {
      // Probe before allocating so an existing key cannot cause a spurious failure.
      if (count_ >= cap_ - (cap_ >> 2U)) {
        if (cap_ > (SIZE_MAX >> 1U) || !rehash(cap_ << 1U)) return InsertResult::kOutOfMemory;
        return insert(raw_addr, name);
      }
      if (count_ + 1U >= cap_) return InsertResult::kOutOfMemory;
      e.raw_addr = raw_addr;
      e.name_hash = nh;
      ++count_;
      return InsertResult::kInserted;
    }
    if (e.raw_addr == raw_addr && e.name_hash == nh) return InsertResult::kDuplicate;
    idx = (idx + 1U) & mask;
  }
  return InsertResult::kOutOfMemory;
}

bool SymDedupTable::rehash(size_t new_cap) noexcept {
  const size_t ps = raw_sys::page_size();
  if (ps == 0U || new_cap == 0U || (new_cap & (new_cap - 1U)) != 0U ||
      new_cap > (SIZE_MAX - (ps - 1U)) / sizeof(Entry)) {
    return false;
  }
  const size_t bytes = ((new_cap * sizeof(Entry)) + ps - 1U) & ~(ps - 1U);
  void* mem = raw_sys::sys_mmap(nullptr, bytes, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS,
                                -1, 0U);
  if (mem == MAP_FAILED) return false;
  auto* next_entries = static_cast<Entry*>(mem);
  const size_t mask = new_cap - 1U;
  for (size_t i = 0U; i != cap_; ++i) {
    const Entry& old_e = entries_[i];
    if (old_e.name_hash == 0U) continue;
    size_t idx =
        static_cast<size_t>((old_e.name_hash ^ (old_e.raw_addr * 11400714819323198485ULL)) & mask);
    while (next_entries[idx].name_hash != 0U) idx = (idx + 1U) & mask;
    next_entries[idx] = old_e;
  }
  if (entries_ != nullptr && map_bytes_ != 0U) {
    (void)raw_sys::sys_munmap(entries_, map_bytes_);
  }
  entries_ = next_entries;
  cap_ = new_cap;
  map_bytes_ = bytes;
  return true;
}

#if defined(__linux__)
// Mappings discovered through /proc/self/maps have no loader lifetime pin.
bool snapshot_mapped_headers(const bounds_detail::ParsedVma& vma, DlImageSnapshot& snap) noexcept {
  ElfW(Ehdr) eh{};
  const size_t len = vma.end - vma.begin;

  if (len < sizeof(eh) || !sig_guard::safe_read_bytes(vma.begin, &eh, sizeof(eh)) ||
      !elf_detail::is_native_header(eh) || eh.e_phentsize != sizeof(ElfW(Phdr)) ||
      eh.e_phnum == 0U || eh.e_phnum > sizeof(snap.phdrs) / sizeof(snap.phdrs[0]) ||
      eh.e_phoff > len)
    return false;
  const size_t bytes = size_t{eh.e_phnum} * sizeof(ElfW(Phdr));
  if (bytes > len - eh.e_phoff ||
      !sig_guard::safe_read_bytes(vma.begin + eh.e_phoff, snap.phdrs, bytes))
    return false;
  uintptr_t min_vaddr = UINTPTR_MAX;
  for (size_t i = 0; i < eh.e_phnum; ++i) {
    const auto& ph = snap.phdrs[i];
    if (ph.p_type == PT_LOAD) min_vaddr = std::min(min_vaddr, static_cast<uintptr_t>(ph.p_vaddr));
  }
  if (min_vaddr == UINTPTR_MAX) return false;
  snap.phnum = eh.e_phnum;
  snap.load_bias = vma.begin - (min_vaddr & ~(raw_sys::page_size() - 1U));
  return true;
}
#endif

uintptr_t first_load_addr(uintptr_t load_bias, const ElfW(Phdr) * phdrs, size_t phnum) noexcept {
  if (phdrs == nullptr || phnum == 0U || phnum > 64U) return load_bias;
  uintptr_t min_addr = UINTPTR_MAX;
  (void)sig_guard::guarded_run([&]() noexcept {
    for (size_t i = 0U; i != phnum; ++i) {
      if (phdrs[i].p_type == PT_LOAD && phdrs[i].p_memsz != 0U) {
        const uintptr_t b = load_bias + static_cast<uintptr_t>(phdrs[i].p_vaddr);
        if (b < min_addr) min_addr = b;
      }
    }
  });
  return min_addr != UINTPTR_MAX ? min_addr : load_bias;
}

void copy_dl_image_snapshot(const struct dl_phdr_info* info, const char* resolved_name,
                            uintptr_t min_addr, DlImageSnapshot* out) noexcept {
  out->load_bias = static_cast<uintptr_t>(info->dlpi_addr);
  out->min_addr = min_addr;
  const auto* phdrs = info->dlpi_phdr;
  out->live_phdr = phdrs;
  out->phnum = 0U;
  if (phdrs != nullptr && info->dlpi_phnum <= std::size(out->phdrs)) {
    out->phnum = info->dlpi_phnum;
    memcpy(out->phdrs, phdrs, out->phnum * sizeof(*phdrs));
  }
  out->name[0] = '\0';
  if (resolved_name != nullptr) {
    size_t nlen = strlen(resolved_name);
    if (nlen >= sizeof(out->name)) nlen = sizeof(out->name) - 1U;
    memcpy(out->name, resolved_name, nlen);
    out->name[nlen] = '\0';
  }
}

bool find_apk_stored_entry(int apk_fd, uint64_t apk_size, const char* entry_name,
                           uint64_t* offset_out, uint64_t* size_out) noexcept {
  return sym_cache::detail::find_apk_stored_entry(apk_fd, apk_size, entry_name, offset_out,
                                                  size_out);
}

}  // namespace detail

bool match_dso_name(const char* actual_name, const char* want) noexcept {
  if (actual_name == nullptr || want == nullptr || actual_name[0] == '\0' || want[0] == '\0')
    return false;
  if (strcmp(actual_name, want) == 0) return true;
  if (strchr(want, '/') == nullptr) {
    const char* slash = strrchr(actual_name, '/');
    const char* base = slash != nullptr ? (slash + 1) : actual_name;
    return strcmp(base, want) == 0;
  }
  const size_t dlen = strlen(actual_name);
  const size_t wlen = strlen(want);
  if (dlen > wlen && actual_name[dlen - wlen - 1U] == '/' &&
      memcmp(actual_name + (dlen - wlen), want, wlen) == 0) {
    return true;
  }
  return false;
}

namespace detail {

class ScopedProviderLease {
 public:
  ScopedProviderLease() noexcept = default;
  ScopedProviderLease(const ScopedProviderLease&) = delete;
  ScopedProviderLease& operator=(const ScopedProviderLease&) = delete;
  ~ScopedProviderLease() noexcept { release(); }

  [[nodiscard]] bool acquire(uint64_t instance_token, uint64_t namespace_id) noexcept {
    release();
    if (instance_token == 0U) return true;
    uint64_t token = 0U;
    if (!image_provider_detail::try_acquire_lease_if_supported(instance_token, namespace_id,
                                                               &token)) {
      return false;
    }
    lease_token_ = token;
    return true;
  }

  void release() noexcept {
    if (lease_token_ != 0U) {
      image_provider_detail::release_lease(lease_token_);
      lease_token_ = 0U;
    }
  }

 private:
  uint64_t lease_token_ = 0U;
};

[[nodiscard]] bool populate_resolved_symbol(uintptr_t load_bias, const ElfW(Sym) & sym,
                                            bool eval_ifunc, ResolvedSymbol* out) noexcept {
  bool ifunc_ok = true;
  void* addr = materialize_symbol_address(load_bias, sym, eval_ifunc, &ifunc_ok);
  if (!ifunc_ok || addr == nullptr) return false;
  out->address = addr;
  out->sym_type = ELF32_ST_TYPE(sym.st_info);
  out->is_ifunc = out->sym_type == STT_GNU_IFUNC;
  out->symbol_size = (out->is_ifunc && eval_ifunc) ? 0U : static_cast<size_t>(sym.st_size);
  out->is_variant_pcs = (sym.st_other & STO_AARCH64_VARIANT_PCS) != 0U;
  return true;
}

[[nodiscard]] bool collect_loaded_image_phdrs(uintptr_t load_bias, const ElfW(Phdr) * phdrs,
                                              size_t phnum, const char* image_name,
                                              bounds_detail::VmaRange* segs, size_t max_segs,
                                              size_t* seg_count_out, uintptr_t* min_addr_out,
                                              uint64_t* min_p_offset_out, uintptr_t* max_addr_out,
                                              const ElfW(Phdr) * *dyn_phdr_out,
                                              ResolvedSymbol* base_out) noexcept {
  size_t seg_count = 0U;
  uintptr_t min_addr = UINTPTR_MAX;
  uint64_t min_p_offset = 0ULL;
  uintptr_t max_addr = 0U;
  const ElfW(Phdr)* dyn_phdr = nullptr;

  bool phdr_ok = false;
  (void)sig_guard::guarded_run([&]() noexcept {
    for (size_t i = 0U; i != phnum; ++i) {
      const ElfW(Phdr) & ph = phdrs[i];
      if (ph.p_type == PT_LOAD && ph.p_memsz != 0U) {
        const uintptr_t b = load_bias + static_cast<uintptr_t>(ph.p_vaddr);
        if (b == 0U || ph.p_memsz > UINTPTR_MAX - b) continue;
        const uintptr_t e = b + static_cast<uintptr_t>(ph.p_memsz);
        if (b < e) {
          if (b < min_addr) {
            min_addr = b;
            min_p_offset = static_cast<uint64_t>(ph.p_offset);
          }
          if (e > max_addr) max_addr = e;
          if ((ph.p_flags & PF_R) != 0U && seg_count < max_segs) segs[seg_count++] = {b, e};
        }
      } else if (ph.p_type == PT_DYNAMIC) {
        dyn_phdr = &ph;
      }
    }
    phdr_ok = min_addr < max_addr;
  });
  if (!phdr_ok) return false;

  *seg_count_out = seg_count;
  *min_addr_out = min_addr;
  *min_p_offset_out = min_p_offset;
  *max_addr_out = max_addr;
  *dyn_phdr_out = dyn_phdr;

  *base_out = {};
  base_out->load_bias = load_bias;
  base_out->dso_base = min_addr;
  base_out->dso_end = max_addr;
  if (image_name != nullptr) {
    size_t nlen = strlen(image_name);
    if (nlen >= sizeof(base_out->resolved_object)) nlen = sizeof(base_out->resolved_object) - 1U;
    memcpy(base_out->resolved_object, image_name, nlen);
    base_out->resolved_object[nlen] = '\0';
  }
  return true;
}

template <bool AllowClone, typename AcceptFn>
[[nodiscard]] bool lookup_dynsym_in_image(uintptr_t load_bias, const ElfW(Phdr) * phdrs,
                                          size_t phnum, const bounds_detail::VmaRange* segs,
                                          size_t seg_count, const ElfW(Phdr) * dyn_phdr,
                                          const char* sym_name, const char* sym_version,
                                          bool eval_ifunc, bool include_objects,
                                          AcceptFn&& accept_sym, ResolvedSymbol* candidate,
                                          ElfW(Sym) * clone_sym_out = nullptr,
                                          bool* found_clone_out = nullptr) noexcept {
  if (found_clone_out != nullptr) *found_clone_out = false;
  if (dyn_phdr == nullptr || dyn_phdr->p_memsz == 0U || sym_name[0] == '\0') return false;

  ElfW(Sym) matched_sym{};
  bool found_dyn = false;
  ElfW(Sym) dyn_clone_sym{};
  bool found_dyn_clone = false;

  (void)sig_guard::guarded_run([&]() noexcept {
    const uintptr_t dyn_addr = load_bias + static_cast<uintptr_t>(dyn_phdr->p_vaddr);
    if (dyn_addr == 0U || dyn_phdr->p_memsz > UINTPTR_MAX - dyn_addr) return;
    const size_t dyn_bytes = static_cast<size_t>(dyn_phdr->p_memsz);
    if (!bounds_detail::ptr_in_vmas(segs, seg_count, dyn_addr, dyn_bytes)) return;

    uintptr_t raw_symtab = 0;
    uintptr_t raw_strtab = 0;
    size_t strsz = 0;
    size_t syment = sizeof(ElfW(Sym));
    uintptr_t raw_hash = 0;
    uintptr_t raw_gnu_hash = 0;
    uintptr_t raw_versym = 0;
    uintptr_t raw_verdef = 0;
    size_t verdef_num = 0;

    const size_t dyn_count = dyn_bytes / sizeof(ElfW(Dyn));
    for (size_t i = 0; i != dyn_count; ++i) {
      const auto d = read_unaligned<ElfW(Dyn)>(dyn_addr + (i * sizeof(ElfW(Dyn))));
      if (d.d_tag == DT_NULL) break;
      const uintptr_t val = static_cast<uintptr_t>(d.d_un.d_ptr);
      switch (d.d_tag) {
        case DT_SYMTAB:
          raw_symtab = val;
          break;
        case DT_STRTAB:
          raw_strtab = val;
          break;
        case DT_STRSZ:
          strsz = static_cast<size_t>(d.d_un.d_val);
          break;
        case DT_SYMENT:
          syment = static_cast<size_t>(d.d_un.d_val);
          break;
        case DT_HASH:
          raw_hash = val;
          break;
        case DT_GNU_HASH:
          raw_gnu_hash = val;
          break;
        case DT_VERSYM:
          raw_versym = val;
          break;
        case DT_VERDEF:
          raw_verdef = val;
          break;
        case DT_VERDEFNUM:
          verdef_num = static_cast<size_t>(d.d_un.d_val);
          break;
        default:
          break;
      }
    }

    const bool dyn_relocated = bounds_detail::are_dyn_ptrs_relocated(
        segs, seg_count, load_bias, phdrs, phnum, raw_symtab, raw_strtab, raw_hash, raw_gnu_hash);
    auto relocate_dyn = [&](uintptr_t val) noexcept -> uintptr_t {
      if (val == 0U) return 0U;
      return dyn_relocated ? val : (load_bias + val);
    };
    auto relocate_verdef = [&](uintptr_t val) noexcept -> uintptr_t {
      if (val == 0U) return 0U;
      uintptr_t addr = relocate_dyn(val);
      if (dyn_relocated && load_bias != 0U &&
          !bounds_detail::ptr_in_vmas(segs, seg_count, val, sizeof(ElfW(Verdef))) &&
          (load_bias + val) != 0U &&
          bounds_detail::ptr_in_vmas(segs, seg_count, load_bias + val, sizeof(ElfW(Verdef)))) {
        addr = load_bias + val;
      }
      return addr;
    };
    const uintptr_t symtab_addr = relocate_dyn(raw_symtab);
    const uintptr_t strtab_addr = relocate_dyn(raw_strtab);
    const uintptr_t hash_addr = relocate_dyn(raw_hash);
    const uintptr_t gnu_hash_addr = relocate_dyn(raw_gnu_hash);
    const uintptr_t versym_addr = relocate_dyn(raw_versym);
    const uintptr_t verdef_addr = relocate_verdef(raw_verdef);

    if (symtab_addr == 0U || strtab_addr == 0U || syment != sizeof(ElfW(Sym))) return;
    const size_t sym_tail = bounds_detail::vma_tail_from(segs, seg_count, symtab_addr);
    const size_t str_tail = bounds_detail::vma_tail_from(segs, seg_count, strtab_addr);
    const size_t str_limit = strsz != 0U ? std::min(strsz, str_tail) : str_tail;
    if (sym_tail < syment || str_limit == 0U) return;

    const size_t max_syms = sym_tail / syment;
    const char* strtab = reinterpret_cast<const char*>(strtab_addr);
    const size_t want_len = strlen(sym_name);
    int best_rank = 0;

    auto check_idx = [&](size_t idx) noexcept {
      if (idx >= max_syms) return;
      const auto sym = read_unaligned<ElfW(Sym)>(symtab_addr + (idx * sizeof(ElfW(Sym))));
      const int rank = sym_cache::sym_rank(sym.st_info, include_objects);
      if (rank <= best_rank || sym.st_shndx == SHN_UNDEF ||
          (sym.st_shndx != SHN_ABS && sym.st_shndx >= SHN_LORESERVE) || sym.st_value == 0 ||
          sym.st_name >= str_limit) {
        return;
      }
      if (want_len >= (str_limit - sym.st_name) ||
          memcmp(strtab + sym.st_name, sym_name, want_len + 1U) != 0) {
        return;
      }
      if (!version_matches(segs, seg_count, versym_addr, verdef_addr, verdef_num, strtab, str_limit,
                           idx, sym_version)) {
        return;
      }
      if (!accept_sym(sym)) return;
      matched_sym = sym;
      best_rank = rank;
      found_dyn = true;
    };

    bool used_hash = false;
    if (gnu_hash_addr != 0U && bounds_detail::ptr_in_vmas(segs, seg_count, gnu_hash_addr, 16U)) {
      uint32_t gh[4]{};
      memcpy(gh, reinterpret_cast<const void*>(gnu_hash_addr), sizeof(gh));
      const uint32_t nbuckets = gh[0];
      const uint32_t symoffset = gh[1];
      const uint32_t bloom_size = gh[2];
      const uint32_t bloom_shift = gh[3];
      constexpr unsigned kClassBits = sizeof(uintptr_t) * 8U;
      if (nbuckets > 0U && bloom_size > 0U && (bloom_size & (bloom_size - 1U)) == 0U &&
          nbuckets <= 524288U && bloom_size <= 524288U && bloom_shift < kClassBits) {
        const size_t bloom_bytes = static_cast<size_t>(bloom_size) * sizeof(uintptr_t);
        const size_t buckets_bytes = static_cast<size_t>(nbuckets) * sizeof(uint32_t);
        const size_t header_and_bloom = 16U + bloom_bytes;
        if (header_and_bloom <= SIZE_MAX - buckets_bytes &&
            bounds_detail::ptr_in_vmas(segs, seg_count, gnu_hash_addr,
                                       header_and_bloom + buckets_bytes)) {
          const uintptr_t buckets_addr = gnu_hash_addr + header_and_bloom;
          used_hash = true;
          const uint32_t h1 = calc_gnu_hash(sym_name);
          const size_t bloom_idx = (h1 / kClassBits) & (bloom_size - 1U);
          const auto word =
              read_unaligned<uintptr_t>(gnu_hash_addr + 16U + (bloom_idx * sizeof(uintptr_t)));
          const uintptr_t mask =
              (uintptr_t{1U} << (h1 % kClassBits)) |
              (uintptr_t{1U} << ((static_cast<uintptr_t>(h1) >> bloom_shift) % kClassBits));
          if ((word & mask) == mask) {
            uint32_t idx = read_unaligned<uint32_t>(
                buckets_addr + (static_cast<size_t>(h1 % nbuckets) * sizeof(uint32_t)));
            if (idx >= symoffset) {
              const uintptr_t chains_addr = buckets_addr + buckets_bytes;
              for (size_t step = 0U; step != 262144U; ++step, ++idx) {
                if (idx < symoffset) break;
                const uint32_t rel_idx = idx - symoffset;
                if (rel_idx > (UINTPTR_MAX - chains_addr) / sizeof(uint32_t)) break;
                const uintptr_t c_ptr =
                    chains_addr + (static_cast<uintptr_t>(rel_idx) * sizeof(uint32_t));
                if (!bounds_detail::ptr_in_vmas(segs, seg_count, c_ptr, sizeof(uint32_t))) break;
                const uint32_t h2 = read_unaligned<uint32_t>(c_ptr);
                if (((h1 ^ h2) & ~uint32_t{1U}) == 0U) {
                  check_idx(idx);
                  if (best_rank == 6) break;
                }
                if ((h2 & 1U) != 0U) break;
              }
            }
          }
        }
      }
    }

    if (!used_hash && hash_addr != 0U &&
        bounds_detail::ptr_in_vmas(segs, seg_count, hash_addr, 8U)) {
      uint32_t sh_hdr[2]{};
      memcpy(sh_hdr, reinterpret_cast<const void*>(hash_addr), sizeof(sh_hdr));
      const uint32_t nbuckets = sh_hdr[0];
      const uint32_t nchains = sh_hdr[1];
      if (nbuckets > 0U && nchains > 0U && nbuckets <= 262144U && nchains <= 524288U) {
        const size_t total_bytes = 8U + (static_cast<size_t>(nbuckets) + nchains) * 4U;
        if (bounds_detail::ptr_in_vmas(segs, seg_count, hash_addr, total_bytes)) {
          used_hash = true;
          const uintptr_t buckets_base = hash_addr + 8U;
          const uintptr_t chains_base = buckets_base + (static_cast<size_t>(nbuckets) * 4U);
          const uint32_t h = calc_sysv_hash(sym_name);
          uint32_t idx = 0U;
          memcpy(&idx,
                 reinterpret_cast<const void*>(buckets_base +
                                               (static_cast<size_t>(h % nbuckets) * 4U)),
                 sizeof(idx));
          for (size_t step = 0U; idx != 0U && idx < nchains && step != nchains; ++step) {
            check_idx(idx);
            if (best_rank == 6) break;
            memcpy(&idx,
                   reinterpret_cast<const void*>(chains_base + (static_cast<size_t>(idx) * 4U)),
                   sizeof(idx));
          }
        }
      }
    }

    if (!used_hash) {
      const size_t linear_limit = bounds_detail::bound_hashless_dynsym_count(
          segs, seg_count, dyn_count, dyn_relocated, load_bias, dyn_addr, symtab_addr, syment,
          str_limit, max_syms);
      for (size_t idx = 0U; idx != linear_limit; ++idx) {
        check_idx(idx);
        if (best_rank == 6) break;
      }
    }

    if constexpr (AllowClone) {
      if (!found_dyn) {
        size_t clone_limit = sysv_hash_sym_count(segs, seg_count, hash_addr);
        if (clone_limit == 0U && gnu_hash_addr != 0U) {
          clone_limit = bounds_detail::gnu_hash_sym_count(segs, seg_count, gnu_hash_addr);
        }
        if (clone_limit == 0U) {
          clone_limit = bounds_detail::bound_hashless_dynsym_count(
              segs, seg_count, dyn_count, dyn_relocated, load_bias, dyn_addr, symtab_addr, syment,
              str_limit, max_syms);
        }
        clone_limit = std::min(clone_limit, max_syms);
        int best_clone_rank = 0;
        for (size_t idx = 0U; idx != clone_limit; ++idx) {
          const auto sym = read_unaligned<ElfW(Sym)>(symtab_addr + (idx * sizeof(ElfW(Sym))));
          if (!sym_cache::is_code_sym(sym.st_info) || sym.st_shndx == SHN_UNDEF ||
              (sym.st_shndx != SHN_ABS && sym.st_shndx >= SHN_LORESERVE) || sym.st_value == 0 ||
              sym.st_name >= str_limit) {
            continue;
          }
          if (!cstr_in_bounds(strtab, str_limit, sym.st_name) ||
              !sym_cache::matches_clone_name(strtab + sym.st_name, sym_name, want_len)) {
            continue;
          }
          if (!version_matches(segs, seg_count, versym_addr, verdef_addr, verdef_num, strtab,
                               str_limit, idx, sym_version)) {
            continue;
          }
          const int crank = sym_cache::sym_rank(sym.st_info);
          if (!found_dyn_clone || crank > best_clone_rank ||
              (crank == best_clone_rank && sym.st_size > 0 && dyn_clone_sym.st_size == 0) ||
              (crank == best_clone_rank && (sym.st_size > 0) == (dyn_clone_sym.st_size > 0) &&
               sym.st_value < dyn_clone_sym.st_value)) {
            dyn_clone_sym = sym;
            best_clone_rank = crank;
            found_dyn_clone = true;
          }
        }
      }
    }
  });

  if (found_dyn && populate_resolved_symbol(load_bias, matched_sym, eval_ifunc, candidate)) {
    return true;
  }
  if constexpr (AllowClone) {
    if (found_dyn_clone && found_clone_out != nullptr && clone_sym_out != nullptr) {
      *clone_sym_out = dyn_clone_sym;
      *found_clone_out = true;
    }
  }
  return false;
}

}  // namespace detail

bool resolve_dynsym_in_image(uintptr_t load_bias, const ElfW(Phdr) * phdrs, size_t phnum,
                             const char* image_name, const char* sym_name, const char* sym_version,
                             uint32_t flags, ResolvedSymbol* out, bool include_objects) noexcept {
  if (phdrs == nullptr || phnum == 0U || phnum > 64U || sym_name == nullptr ||
      sym_name[0] == '\0' || out == nullptr) {
    return false;
  }

  constexpr size_t kMaxSegs = 32U;
  bounds_detail::VmaRange segs[kMaxSegs]{};
  size_t seg_count = 0U;
  uintptr_t min_addr = UINTPTR_MAX;
  uint64_t min_p_offset = 0ULL;
  uintptr_t max_addr = 0U;
  const ElfW(Phdr)* dyn_phdr = nullptr;
  ResolvedSymbol candidate{};
  if (!detail::collect_loaded_image_phdrs(load_bias, phdrs, phnum, image_name, segs, kMaxSegs,
                                          &seg_count, &min_addr, &min_p_offset, &max_addr,
                                          &dyn_phdr, &candidate)) {
    return false;
  }

  const sym_cache::LoadSegments loads{phdrs, phnum};
  auto accept_in_memory = [&](const ElfW(Sym) & sym) noexcept -> bool {
    if (ELF32_ST_TYPE(sym.st_info) == STT_OBJECT) return loads.contains_object(sym, true);
    if (sym.st_shndx == SHN_ABS) return true;
    if (sym.st_shndx >= SHN_LORESERVE) return false;
    const uint64_t key = sym_cache::symbol_address_key(sym.st_value, sym.st_info);
    for (size_t i = 0U; i != phnum; ++i) {
      const ElfW(Phdr) & ph = phdrs[i];
      const uintptr_t seg_b = load_bias + static_cast<uintptr_t>(ph.p_vaddr);
      if (ph.p_type != PT_LOAD || ph.p_memsz == 0U || seg_b == 0U ||
          ph.p_memsz > UINTPTR_MAX - seg_b || key < ph.p_vaddr) {
        continue;
      }
      if (key - ph.p_vaddr < ph.p_memsz) return true;
    }
    return false;
  };

  const bool eval_ifunc = (flags & YUKIIHOOK_C_RESOLVE_EVAL_IFUNC) != 0U;
  if (!detail::lookup_dynsym_in_image<false>(load_bias, phdrs, phnum, segs, seg_count, dyn_phdr,
                                             sym_name, sym_version, eval_ifunc, include_objects,
                                             accept_in_memory, &candidate)) {
    return false;
  }
  *out = candidate;
  return true;
}

EnumerationResult enumerate_dynsym_in_image(uintptr_t load_bias, const ElfW(Phdr) * phdrs,
                                            size_t phnum, uint64_t instance_token,
                                            const char* image_name, uint32_t flags,
                                            yukiihook_c_symbol_visit_fn visitor,
                                            void* user_data) noexcept {
  if (phdrs == nullptr || phnum == 0U || phnum > 64U || visitor == nullptr ||
      (flags & YUKIIHOOK_C_RESOLVE_DYNSYM) == 0U) {
    return EnumerationResult::kComplete;
  }

  constexpr size_t kMaxSegs = 32U;
  bounds_detail::VmaRange segs[kMaxSegs]{};
  size_t seg_count = 0U;
  uintptr_t min_addr = UINTPTR_MAX;
  uint64_t min_p_offset = 0ULL;
  uintptr_t max_addr = 0U;
  const ElfW(Phdr)* dyn_phdr = nullptr;
  ResolvedSymbol base_info{};
  if (!detail::collect_loaded_image_phdrs(load_bias, phdrs, phnum, image_name, segs, kMaxSegs,
                                          &seg_count, &min_addr, &min_p_offset, &max_addr,
                                          &dyn_phdr, &base_info)) {
    return EnumerationResult::kComplete;
  }
  if (dyn_phdr == nullptr || dyn_phdr->p_memsz == 0U) return EnumerationResult::kComplete;

  const sym_cache::LoadSegments loads{phdrs, phnum};
  auto accept_in_memory = [&](const ElfW(Sym) & sym, bool&) noexcept -> bool {
    if (ELF32_ST_TYPE(sym.st_info) == STT_OBJECT) return loads.contains_object(sym, true);
    if (sym.st_shndx == SHN_ABS) return true;
    if (sym.st_shndx >= SHN_LORESERVE) return false;
    const uint64_t key = sym_cache::symbol_address_key(sym.st_value, sym.st_info);
    for (size_t i = 0U; i != phnum; ++i) {
      const ElfW(Phdr) & ph = phdrs[i];
      const uintptr_t seg_b = load_bias + static_cast<uintptr_t>(ph.p_vaddr);
      if (ph.p_type != PT_LOAD || ph.p_memsz == 0U || seg_b == 0U ||
          ph.p_memsz > UINTPTR_MAX - seg_b || key < ph.p_vaddr) {
        continue;
      }
      if (key - ph.p_vaddr < ph.p_memsz) return true;
    }
    return false;
  };

  detail::MteVmaCache mte_cache{};
  const bool eval_ifunc = (flags & YUKIIHOOK_C_RESOLVE_EVAL_IFUNC) != 0U;
  return detail::enumerate_dynsym_with_accept(
      load_bias, phdrs, phnum, segs, seg_count, dyn_phdr, instance_token, image_name, eval_ifunc,
      accept_in_memory, &mte_cache, nullptr, visitor, user_data);
}

EnumerationResult enumerate_in_loaded_image(uintptr_t load_bias, const ElfW(Phdr) * phdrs,
                                            size_t phnum, uint64_t instance_token,
                                            const char* image_name, uint32_t flags,
                                            yukiihook_c_symbol_visit_fn visitor,
                                            void* user_data) noexcept {
  if (phdrs == nullptr || phnum == 0U || phnum > 64U || visitor == nullptr)
    return EnumerationResult::kComplete;

  const sym_cache::LoadSegments loads{phdrs, phnum};
  constexpr size_t kMaxSegs = 32U;
  bounds_detail::VmaRange segs[kMaxSegs]{};
  size_t seg_count = 0U;
  uintptr_t min_addr = UINTPTR_MAX;
  uint64_t min_p_offset = 0ULL;
  uintptr_t max_addr = 0U;
  const ElfW(Phdr)* dyn_phdr = nullptr;
  ResolvedSymbol base_info{};
  if (!detail::collect_loaded_image_phdrs(load_bias, phdrs, phnum, image_name, segs, kMaxSegs,
                                          &seg_count, &min_addr, &min_p_offset, &max_addr,
                                          &dyn_phdr, &base_info)) {
    return EnumerationResult::kComplete;
  }

  char path_buf[1024]{};
  const char* effective_name = image_name;
  if (effective_name == nullptr || effective_name[0] == '\0') {
    bounds_detail::ParsedVma vma{};
    if (bounds_detail::query_covering_vma(min_addr, &vma) && vma.path[0] != '\0') {
      memcpy(path_buf, vma.path, sizeof(path_buf));
      effective_name = path_buf;
    }
  }

  const bool eval_ifunc = (flags & YUKIIHOOK_C_RESOLVE_EVAL_IFUNC) != 0U;
  const bool want_dynsym = (flags & YUKIIHOOK_C_RESOLVE_DYNSYM) != 0U;
  const bool want_symtab = (flags & YUKIIHOOK_C_RESOLVE_SYMTAB) != 0U;
  const bool want_debugdata = (flags & YUKIIHOOK_C_RESOLVE_DEBUGDATA) != 0U;
  const bool use_cache = (flags & YUKIIHOOK_C_RESOLVE_NO_CACHE) == 0U;

  detail::MteVmaCache mte_cache{};
  detail::SymDedupTable dedup;

  if (want_dynsym && dyn_phdr != nullptr && dyn_phdr->p_memsz != 0U) {
    detail::DynObjectDefinitions definitions{phdrs,          phnum,    load_bias,
                                             effective_name, min_addr, min_p_offset};
    auto accept_loaded = [&](const ElfW(Sym) & sym, bool& oom) noexcept {
      const bool accepted = definitions.accepts(sym);
      oom = definitions.file.oom;
      return accepted && !oom;
    };
    const auto result = detail::enumerate_dynsym_with_accept(
        load_bias, phdrs, phnum, segs, seg_count, dyn_phdr, instance_token, effective_name,
        eval_ifunc, accept_loaded, &mte_cache, &dedup, visitor, user_data);
    if (result != EnumerationResult::kComplete) return result;
  }

  if (want_symtab || want_debugdata) {
    char file_buf[1024]{};
    const char* file_path = effective_name;
    uint64_t known_slice_off = 0ULL;
    bool have_known_slice_off = false;
    uint64_t expected_inode = 0ULL;
    uint32_t expected_dev_major = 0U;
    uint32_t expected_dev_minor = 0U;
    bool file_unlinked = false;
    bounds_detail::ParsedVma vma{};
    const bool have_vma =
        min_addr != UINTPTR_MAX && bounds_detail::query_covering_vma(min_addr, &vma);
    if (have_vma) {
      if (vma.is_deleted) {
        file_unlinked = true;
      } else if (vma.inode != 0ULL) {
        expected_inode = vma.inode;
        expected_dev_major = vma.dev_major;
        expected_dev_minor = vma.dev_minor;
      }
    }
    if (file_path == nullptr || file_path[0] != '/') {
      if (have_vma && !vma.is_deleted && vma.path[0] == '/') {
        memcpy(file_buf, vma.path, sizeof(file_buf));
        file_path = file_buf;
        if (detail::infer_elf_slice_offset(vma, min_addr, min_p_offset, &known_slice_off)) {
          have_known_slice_off = true;
        }
      }
    } else if (strstr(file_path, "!/") == nullptr) {
      if (have_vma && !vma.is_deleted &&
          detail::infer_elf_slice_offset(vma, min_addr, min_p_offset, &known_slice_off)) {
        have_known_slice_off = true;
      }
    }
    if (!file_unlinked && file_path != nullptr && file_path[0] == '/') {
      const char* obj_label = effective_name != nullptr ? effective_name : file_path;
      const uint8_t allowed_sources = (want_symtab ? sym_cache::kSourceSymtab : 0U) |
                                      (want_debugdata ? sym_cache::kSourceDebugdata : 0U);
      sym_cache::CacheError cache_error{};
      sym_cache::ScopedBlobRef cached =
          use_cache ? sym_cache::acquire_cached_elf(
                          file_path, known_slice_off, have_known_slice_off, want_debugdata,
                          expected_inode, expected_dev_major, expected_dev_minor, &cache_error)
                    : sym_cache::ScopedBlobRef{};
      if (cache_error == sym_cache::CacheError::kOutOfMemory)
        return EnumerationResult::kOutOfMemory;
      if (cached) {
        const sym_cache::CachedSym* csyms = cached->syms();
        const char* cstrs = cached->strs();
        for (size_t i = 0U; i != cached->sym_count; ++i) {
          const sym_cache::CachedSym& cs = csyms[i];
          if ((cs.source_mask & allowed_sources) == 0U ||
              !loads.contains_object(cs.info, cs.shndx, cs.value, cs.size))
            continue;
          const char* cname = cstrs + cs.name_off;
          const uintptr_t raw_addr = cs.shndx == SHN_ABS
                                         ? static_cast<uintptr_t>(cs.value)
                                         : (load_bias + static_cast<uintptr_t>(cs.value));
          const auto added = dedup.insert(sym_cache::symbol_address_key(raw_addr, cs.info), cname);
          using Insert = detail::SymDedupTable::InsertResult;
          if (added == Insert::kOutOfMemory) return EnumerationResult::kOutOfMemory;
          if (added == Insert::kDuplicate) continue;
          if (!detail::emit_enumerated_symbol(load_bias, instance_token, obj_label, cs.value,
                                              cs.size, cs.info, cs.other, cs.shndx, cname, "",
                                              eval_ifunc, &mte_cache, visitor, user_data)) {
            return EnumerationResult::kStopped;
          }
        }
      } else {
        detail::MappedElfSlice slice;
        if (detail::open_elf_file_slice(file_path, min_addr, &slice, min_p_offset)) {
          return detail::enumerate_elf_file_symtab(
              slice.elf_ptr, slice.elf_len, load_bias, loads, instance_token, obj_label,
              want_symtab, want_debugdata, eval_ifunc, &dedup, &mte_cache, visitor, user_data);
        }
        if (slice.oom) return EnumerationResult::kOutOfMemory;
      }
    }
  }
  return EnumerationResult::kComplete;
}

bool resolve_in_loaded_image(uintptr_t load_bias, const ElfW(Phdr) * phdrs, size_t phnum,
                             const char* image_name, const char* sym_name, const char* sym_version,
                             uint32_t flags, ResolvedSymbol* out, bool include_objects) noexcept {
  if (phdrs == nullptr || phnum == 0U || phnum > 64U || sym_name == nullptr || out == nullptr)
    return false;

  const sym_cache::LoadSegments loads{phdrs, phnum};
  constexpr size_t kMaxSegs = 32U;
  bounds_detail::VmaRange segs[kMaxSegs]{};
  size_t seg_count = 0U;
  uintptr_t min_addr = UINTPTR_MAX;
  uint64_t min_p_offset = 0ULL;
  uintptr_t max_addr = 0U;
  const ElfW(Phdr)* dyn_phdr = nullptr;
  ResolvedSymbol candidate{};
  if (!detail::collect_loaded_image_phdrs(load_bias, phdrs, phnum, image_name, segs, kMaxSegs,
                                          &seg_count, &min_addr, &min_p_offset, &max_addr,
                                          &dyn_phdr, &candidate)) {
    return false;
  }

  const bool eval_ifunc = (flags & YUKIIHOOK_C_RESOLVE_EVAL_IFUNC) != 0U;
  const bool want_dynsym = (flags & YUKIIHOOK_C_RESOLVE_DYNSYM) != 0U;
  const bool want_symtab = (flags & YUKIIHOOK_C_RESOLVE_SYMTAB) != 0U;
  const bool want_debugdata = (flags & YUKIIHOOK_C_RESOLVE_DEBUGDATA) != 0U;
  const bool allow_clone = (flags & YUKIIHOOK_C_RESOLVE_ALLOW_CLONE_SUFFIX) != 0U;
  ElfW(Sym) dyn_clone_sym{};
  bool found_dyn_clone = false;

  if (want_dynsym && dyn_phdr != nullptr && dyn_phdr->p_memsz != 0U) {
    detail::DynObjectDefinitions definitions{phdrs,      phnum,    load_bias,
                                             image_name, min_addr, min_p_offset};
    auto accept_loaded = [&](const ElfW(Sym) & sym) noexcept { return definitions.accepts(sym); };
    const bool matched_exact =
        allow_clone
            ? detail::lookup_dynsym_in_image<true>(load_bias, phdrs, phnum, segs, seg_count,
                                                   dyn_phdr, sym_name, sym_version, eval_ifunc,
                                                   include_objects, accept_loaded, &candidate,
                                                   &dyn_clone_sym, &found_dyn_clone)
            : detail::lookup_dynsym_in_image<false>(load_bias, phdrs, phnum, segs, seg_count,
                                                    dyn_phdr, sym_name, sym_version, eval_ifunc,
                                                    include_objects, accept_loaded, &candidate);
    if (matched_exact) {
      *out = candidate;
      return true;
    }
  }

  auto try_return_dyn_clone = [&]() noexcept -> bool {
    if (!found_dyn_clone) return false;
    if (detail::populate_resolved_symbol(load_bias, dyn_clone_sym, eval_ifunc, &candidate)) {
      *out = candidate;
      return true;
    }
    return false;
  };

  if ((want_symtab || want_debugdata) && (sym_version == nullptr || sym_version[0] == '\0')) {
    char path_buf[1024]{};
    const char* effective_path = image_name;
    uint64_t known_slice_off = 0ULL;
    bool have_known_slice_off = false;
    uint64_t expected_inode = 0ULL;
    uint32_t expected_dev_major = 0U;
    uint32_t expected_dev_minor = 0U;
    bool file_unlinked = false;
    bounds_detail::ParsedVma vma{};
    const bool have_vma =
        min_addr != UINTPTR_MAX && bounds_detail::query_covering_vma(min_addr, &vma);
    if (have_vma) {
      if (vma.is_deleted) {
        file_unlinked = true;
      } else if (vma.inode != 0ULL) {
        expected_inode = vma.inode;
        expected_dev_major = vma.dev_major;
        expected_dev_minor = vma.dev_minor;
      }
    }
    if (effective_path == nullptr || effective_path[0] != '/') {
      if (have_vma && !vma.is_deleted && vma.path[0] == '/') {
        memcpy(path_buf, vma.path, sizeof(path_buf));
        effective_path = path_buf;
        if (detail::infer_elf_slice_offset(vma, min_addr, min_p_offset, &known_slice_off)) {
          have_known_slice_off = true;
        }
        if (candidate.resolved_object[0] == '\0') {
          size_t plen = strlen(effective_path);
          if (plen >= sizeof(candidate.resolved_object)) {
            plen = sizeof(candidate.resolved_object) - 1U;
          }
          memcpy(candidate.resolved_object, effective_path, plen);
          candidate.resolved_object[plen] = '\0';
        }
      }
    } else if (strstr(effective_path, "!/") == nullptr) {
      if (have_vma && !vma.is_deleted &&
          detail::infer_elf_slice_offset(vma, min_addr, min_p_offset, &known_slice_off)) {
        have_known_slice_off = true;
      }
    }
    if (!file_unlinked && effective_path != nullptr && effective_path[0] == '/') {
      const uint8_t allowed_sources = (want_symtab ? sym_cache::kSourceSymtab : 0U) |
                                      (want_debugdata ? sym_cache::kSourceDebugdata : 0U);
      const bool use_cache = (flags & YUKIIHOOK_C_RESOLVE_NO_CACHE) == 0U;
      sym_cache::ScopedBlobRef cached =
          use_cache ? sym_cache::acquire_cached_elf(
                          effective_path, known_slice_off, have_known_slice_off, want_debugdata,
                          expected_inode, expected_dev_major, expected_dev_minor)
                    : sym_cache::ScopedBlobRef{};
      if (cached) {
        ElfW(Sym) file_sym{};
        auto commit_file_sym = [&](const ElfW(Sym) & fsym) noexcept -> bool {
          bool ifunc_ok = true;
          void* addr = detail::materialize_symbol_address(load_bias, fsym, eval_ifunc, &ifunc_ok);
          if (ifunc_ok && addr != nullptr) {
            candidate.address = addr;
            candidate.sym_type = ELF32_ST_TYPE(fsym.st_info);
            candidate.is_ifunc = candidate.sym_type == STT_GNU_IFUNC;
            candidate.symbol_size =
                (candidate.is_ifunc && eval_ifunc) ? 0U : static_cast<size_t>(fsym.st_size);
            candidate.is_variant_pcs = (fsym.st_other & STO_AARCH64_VARIANT_PCS) != 0U;
            *out = candidate;
            return true;
          }
          return false;
        };
        if (sym_cache::lookup_symbol_in_blob(*cached, sym_name, allowed_sources, false, &file_sym,
                                             include_objects, &loads) &&
            commit_file_sym(file_sym)) {
          return true;
        }
        if (try_return_dyn_clone()) return true;
        if (allow_clone &&
            sym_cache::lookup_symbol_in_blob(*cached, sym_name, allowed_sources, true, &file_sym,
                                             include_objects, &loads) &&
            commit_file_sym(file_sym)) {
          return true;
        }
      } else {
        detail::MappedElfSlice slice;
        if (detail::open_elf_file_slice(effective_path, min_addr, &slice, min_p_offset)) {
          ElfW(Sym) file_sym{};
          void* addr = nullptr;
          if (detail::scan_elf_image_symtab(slice.elf_ptr, slice.elf_len, load_bias, loads,
                                            sym_name, want_symtab, want_debugdata, eval_ifunc,
                                            &file_sym, &addr, false, include_objects)) {
            candidate.address = addr;
            candidate.sym_type = ELF32_ST_TYPE(file_sym.st_info);
            candidate.is_ifunc = candidate.sym_type == STT_GNU_IFUNC;
            candidate.symbol_size =
                (candidate.is_ifunc && eval_ifunc) ? 0U : static_cast<size_t>(file_sym.st_size);
            candidate.is_variant_pcs = (file_sym.st_other & STO_AARCH64_VARIANT_PCS) != 0U;
            *out = candidate;
            return true;
          }
          if (try_return_dyn_clone()) return true;
          if (allow_clone &&
              detail::scan_elf_image_symtab(slice.elf_ptr, slice.elf_len, load_bias, loads,
                                            sym_name, want_symtab, want_debugdata, eval_ifunc,
                                            &file_sym, &addr, true, include_objects)) {
            candidate.address = addr;
            candidate.sym_type = ELF32_ST_TYPE(file_sym.st_info);
            candidate.is_ifunc = candidate.sym_type == STT_GNU_IFUNC;
            candidate.symbol_size =
                (candidate.is_ifunc && eval_ifunc) ? 0U : static_cast<size_t>(file_sym.st_size);
            candidate.is_variant_pcs = (file_sym.st_other & STO_AARCH64_VARIANT_PCS) != 0U;
            *out = candidate;
            return true;
          }
        }
      }
    }
  }

  return try_return_dyn_clone();
}

int32_t resolve_symbol_global(const char* lib_name, const char* sym_name, const char* sym_version,
                              uint32_t flags, ResolvedSymbol* out, bool include_objects) noexcept {
  if (sym_name == nullptr || out == nullptr) return YUKIIHOOK_C_NULL_POINTER;
  if (sym_name[0] == '\0' || (flags & ~kAllKnownResolveFlags) != 0U)
    return YUKIIHOOK_C_INVALID_ARGUMENT;
  if ((flags & kAllResolveSourcesMask) == 0U) {
    flags |= YUKIIHOOK_C_RESOLVE_DEFAULT;
  }
  *out = {};

  bool found = false;
  bool need_dl_owner_fixup = false;
  if ((flags & YUKIIHOOK_C_RESOLVE_PROVIDER) != 0U) {
    image_provider_detail::ScopedProvider prov;
    if (prov.acquire() && prov.table().iterate_images != nullptr) {
      struct ProvViewSnapshot {
        uintptr_t load_bias = 0U;
        uintptr_t mapping_start = 0U;
        size_t mapping_size = 0U;
        uint64_t instance_token = 0U;
        uint64_t namespace_id = 0U;
        ElfW(Phdr) phdrs[64] {};
        size_t phnum = 0U;
        char name[1024]{};
      };
      constexpr size_t kInlineViews = 1U;
      ProvViewSnapshot inline_views[kInlineViews]{};
      ProvViewSnapshot* views = inline_views;
      size_t view_count = 0U;
      size_t view_cap = kInlineViews;
      bool heap_views = false;

      struct SnapCtx {
        const char* lib_name;
        ProvViewSnapshot** views;
        size_t* count;
        size_t* cap;
        bool* heap;
      } sctx{lib_name, &views, &view_count, &view_cap, &heap_views};

      (void)prov.table().iterate_images(
          prov.table().context,
          [](const yukiihook_c_image_view* view, void* data) -> int {
            auto* c = static_cast<SnapCtx*>(data);
            if (view == nullptr || view->struct_size < sizeof(*view) ||
                (view->flags & YUKIIHOOK_C_IMAGE_FLAG_CLOSING) != 0U) {
              return 0;
            }
            if (c->lib_name != nullptr && c->lib_name[0] != '\0' &&
                !match_dso_name(view->name, c->lib_name)) {
              return 0;
            }
            if (*c->count == *c->cap) {
              const size_t new_cap = *c->cap == 1U ? 16U : *c->cap * 2U;
              if (new_cap > 4096U) return 1;
              auto* grown = static_cast<ProvViewSnapshot*>(
                  arena::alloc_bytes(new_cap * sizeof(ProvViewSnapshot)));
              if (grown == nullptr) return 1;
              memcpy(grown, *c->views, (*c->count) * sizeof(ProvViewSnapshot));
              if (*c->heap) arena::free_bytes(*c->views);
              *c->views = grown;
              *c->cap = new_cap;
              *c->heap = true;
            }
            ProvViewSnapshot& dst = (*c->views)[(*c->count)++];
            dst = {};
            dst.load_bias = view->load_bias;
            dst.mapping_start = view->mapping_start;
            dst.mapping_size = view->mapping_size;
            dst.instance_token = view->instance_token;
            dst.namespace_id = view->namespace_id;
            if (view->program_headers != nullptr && view->program_header_count != 0U &&
                view->program_header_count <= 64U) {
              bool ph_ok = false;
              (void)sig_guard::guarded_run([&]() noexcept {
                memcpy(dst.phdrs, view->program_headers,
                       view->program_header_count * sizeof(ElfW(Phdr)));
                ph_ok = true;
              });
              if (ph_ok) dst.phnum = view->program_header_count;
            }
            if (view->name != nullptr) {
              size_t nlen = strlen(view->name);
              if (nlen >= sizeof(dst.name)) nlen = sizeof(dst.name) - 1U;
              memcpy(dst.name, view->name, nlen);
              dst.name[nlen] = '\0';
            }
            return 0;
          },
          &sctx);

      auto assign_owner_for_addr = [&](const ProvViewSnapshot& snap, void* addr) noexcept {
#if defined(__arm__)
        const uintptr_t insn_addr =
            strip_pac_insn_ptr(reinterpret_cast<uintptr_t>(addr)) & ~uintptr_t{1};
#else
        const uintptr_t insn_addr = strip_pac_insn_ptr(reinterpret_cast<uintptr_t>(addr));
#endif
        const uintptr_t addr_raw =
            out->sym_type == STT_OBJECT
                ? sig_guard::detail::strip_tbi_addr(reinterpret_cast<uintptr_t>(addr))
                : insn_addr;
        const uintptr_t view_end = snap.mapping_size <= UINTPTR_MAX - snap.mapping_start
                                       ? snap.mapping_start + snap.mapping_size
                                       : UINTPTR_MAX;
        const bool in_view =
            (snap.mapping_start != 0U && addr_raw >= snap.mapping_start && addr_raw < view_end) ||
            (snap.mapping_start == 0U && out->dso_base != 0U && addr_raw >= out->dso_base &&
             addr_raw < out->dso_end);
        if (in_view) {
          if (out->dso_base == 0U && snap.mapping_start != 0U) {
            out->load_bias = snap.load_bias;
            out->dso_base = snap.mapping_start;
            out->dso_end = view_end;
          }
          out->instance_token = snap.instance_token;
          out->namespace_id = snap.namespace_id;
          if (out->resolved_object[0] == '\0' && snap.name[0] != '\0') {
            size_t nlen = strlen(snap.name);
            if (nlen >= sizeof(out->resolved_object)) nlen = sizeof(out->resolved_object) - 1U;
            memcpy(out->resolved_object, snap.name, nlen);
            out->resolved_object[nlen] = '\0';
          }
        } else {
          yukiihook_c_image_view owner_view{};
          owner_view.struct_size = sizeof(owner_view);
          if (prov.table().find_by_address != nullptr &&
              prov.table().find_by_address(prov.table().context, addr_raw, &owner_view) != 0 &&
              owner_view.struct_size >= sizeof(owner_view)) {
            out->load_bias = owner_view.load_bias;
            out->dso_base = owner_view.mapping_start;
            out->dso_end = owner_view.mapping_size <= UINTPTR_MAX - owner_view.mapping_start
                               ? owner_view.mapping_start + owner_view.mapping_size
                               : UINTPTR_MAX;
            out->instance_token = owner_view.instance_token;
            out->namespace_id = owner_view.namespace_id;
            out->resolved_object[0] = '\0';
            if (owner_view.name != nullptr) {
              size_t nlen = strlen(owner_view.name);
              if (nlen >= sizeof(out->resolved_object)) nlen = sizeof(out->resolved_object) - 1U;
              memcpy(out->resolved_object, owner_view.name, nlen);
              out->resolved_object[nlen] = '\0';
            }
          } else {
            out->load_bias = 0U;
            out->dso_base = 0U;
            out->dso_end = 0U;
            out->instance_token = 0U;
            out->namespace_id = 0U;
            out->resolved_object[0] = '\0';
            need_dl_owner_fixup = true;
          }
        }
      };

      for (size_t i = 0U; i != view_count && !found; ++i) {
        const ProvViewSnapshot& snap = views[i];
        detail::ScopedProviderLease lease;
        if (snap.instance_token != 0U && !lease.acquire(snap.instance_token, snap.namespace_id)) {
          continue;
        }
        if ((flags & kElfTableResolveFlags) != 0U && snap.phnum != 0U) {
          if (resolve_in_loaded_image(snap.load_bias, snap.phdrs, snap.phnum,
                                      snap.name[0] != '\0' ? snap.name : nullptr, sym_name,
                                      sym_version, flags, out, include_objects)) {
            assign_owner_for_addr(snap, out->address);
            found = true;
            break;
          }
        }
        if (prov.table().lookup_symbol != nullptr && snap.instance_token != 0U) {
          void* addr = nullptr;
          size_t sz = 0U;
          if (prov.table().lookup_symbol(prov.table().context, snap.instance_token,
                                         snap.namespace_id, sym_name, sym_version, &addr,
                                         &sz) != 0 &&
              addr != nullptr) {
            *out = {};
            out->address = addr;
            out->symbol_size = sz;
            out->sym_type = STT_FUNC;
            assign_owner_for_addr(snap, addr);
            found = true;
            break;
          }
        }
      }
      if (heap_views) arena::free_bytes(views);
    }
  }

#if defined(__linux__)
  if (found && need_dl_owner_fixup && out->address != nullptr) {
#if defined(__arm__)
    const uintptr_t insn_addr =
        strip_pac_insn_ptr(reinterpret_cast<uintptr_t>(out->address)) & ~uintptr_t{1};
#else
    const uintptr_t insn_addr = strip_pac_insn_ptr(reinterpret_cast<uintptr_t>(out->address));
#endif
    const uintptr_t addr_raw =
        out->sym_type == STT_OBJECT
            ? sig_guard::detail::strip_tbi_addr(reinterpret_cast<uintptr_t>(out->address))
            : insn_addr;
    struct DlOwnerFixupCtx {
      uintptr_t addr_raw;
      ResolvedSymbol* out;
      bool matched;
    } fctx{addr_raw, out, false};
    (void)system_phdr::iterate(
        [](struct dl_phdr_info* info, size_t, void* raw) -> int {
          auto* c = static_cast<DlOwnerFixupCtx*>(raw);
          if (info == nullptr || info->dlpi_phdr == nullptr || info->dlpi_phnum == 0U ||
              info->dlpi_phnum > 64U) {
            return 0;
          }
          const uintptr_t bias = static_cast<uintptr_t>(info->dlpi_addr);
#if defined(__x86_64__) || defined(__i386__)
          if (x64_carrier::is_carrier_phdr_image(bias, info->dlpi_phdr, info->dlpi_phnum)) return 0;
#endif
          uintptr_t min_a = UINTPTR_MAX;
          uintptr_t max_a = 0U;
          bool hit = false;
          (void)sig_guard::guarded_run([&]() noexcept {
            for (size_t i = 0U; i != info->dlpi_phnum; ++i) {
              const ElfW(Phdr) & ph = info->dlpi_phdr[i];
              if (ph.p_type != PT_LOAD || ph.p_memsz == 0U) continue;
              const uintptr_t b = bias + static_cast<uintptr_t>(ph.p_vaddr);
              if (b == 0U || ph.p_memsz > UINTPTR_MAX - b) continue;
              const uintptr_t e = b + static_cast<uintptr_t>(ph.p_memsz);
              if (b >= e) continue;
              if (b < min_a) min_a = b;
              if (e > max_a) max_a = e;
              if (c->addr_raw >= b && c->addr_raw < e) hit = true;
            }
          });
          if (!hit) return 0;
          c->out->load_bias = bias;
          c->out->dso_base = min_a;
          c->out->dso_end = max_a;
          if (info->dlpi_name != nullptr && info->dlpi_name[0] != '\0') {
            size_t nlen = strlen(info->dlpi_name);
            if (nlen >= sizeof(c->out->resolved_object))
              nlen = sizeof(c->out->resolved_object) - 1U;
            memcpy(c->out->resolved_object, info->dlpi_name, nlen);
            c->out->resolved_object[nlen] = '\0';
          }
          c->matched = true;
          return 1;
        },
        &fctx);
    bounds_detail::ParsedVma ovma{};
    if (bounds_detail::query_covering_vma(addr_raw, &ovma)) {
      if (!fctx.matched) {
        out->dso_base = ovma.begin;
        out->dso_end = ovma.end;
      }
      if (out->resolved_object[0] == '\0' && ovma.path[0] != '\0') {
        size_t nlen = strlen(ovma.path);
        if (nlen >= sizeof(out->resolved_object)) nlen = sizeof(out->resolved_object) - 1U;
        memcpy(out->resolved_object, ovma.path, nlen);
        out->resolved_object[nlen] = '\0';
      }
    }
  }

  if (!found && (flags & kElfTableResolveFlags) != 0U) {
    struct SeenDlKey {
      uintptr_t load_bias = 0U;
      const void* live_phdr = nullptr;
    };
    constexpr size_t kHeapBatch = 16U;
    void* heap_buf = arena::alloc_bytes(kHeapBatch * sizeof(detail::DlImageSnapshot));
    detail::DlImageSnapshot fallback_one{};
    detail::DlImageSnapshot* snaps =
        heap_buf != nullptr ? static_cast<detail::DlImageSnapshot*>(heap_buf) : &fallback_one;
    const size_t cap = heap_buf != nullptr ? kHeapBatch : 1U;

    SeenDlKey inline_seen[64]{};
    SeenDlKey* seen_keys = inline_seen;
    size_t seen_cap = 64U;
    size_t seen_count = 0U;
    bool seen_full = false;

    for (unsigned pass = 0U; pass < 512U; ++pass) {
      struct DlSnapCtx {
        const char* lib_name;
        detail::DlImageSnapshot* snaps;
        size_t cap;
        const SeenDlKey* seen_keys;
        size_t seen_count;
        size_t count;
        bool has_more;
      } sctx{lib_name, snaps, cap, seen_keys, seen_count, 0U, false};

      (void)system_phdr::iterate(
          [](struct dl_phdr_info* info, size_t, void* data) -> int {
            auto* c = static_cast<DlSnapCtx*>(data);
            if (info == nullptr || info->dlpi_phdr == nullptr || info->dlpi_phnum == 0U ||
                info->dlpi_phnum > 64U) {
              return 0;
            }
            const uintptr_t bias = static_cast<uintptr_t>(info->dlpi_addr);
#if defined(__x86_64__) || defined(__i386__)
            if (x64_carrier::is_carrier_phdr_image(bias, info->dlpi_phdr, info->dlpi_phnum)) {
              return 0;
            }
#endif
            const void* raw_phdr = info->dlpi_phdr;
            for (size_t k = 0U; k != c->seen_count; ++k) {
              if (c->seen_keys[k].load_bias == bias && c->seen_keys[k].live_phdr == raw_phdr) {
                return 0;
              }
            }
            const char* dname = info->dlpi_name;
            char exe_buf[1024]{};
            if ((dname == nullptr || dname[0] == '\0') && c->lib_name != nullptr &&
                c->lib_name[0] != '\0') {
              const uintptr_t probe_addr =
                  detail::first_load_addr(bias, info->dlpi_phdr, info->dlpi_phnum);
              if (bounds_detail::cached_main_exe_path(probe_addr, exe_buf, sizeof(exe_buf))) {
                dname = exe_buf;
              }
            }
            if (c->lib_name != nullptr && c->lib_name[0] != '\0' &&
                !match_dso_name(dname, c->lib_name)) {
              return 0;
            }
            if (c->count == c->cap) {
              c->has_more = true;
              return 1;
            }
            detail::copy_dl_image_snapshot(info, dname, UINTPTR_MAX, &c->snaps[c->count++]);
            return 0;
          },
          &sctx);

      const size_t snap_count = sctx.count <= cap ? sctx.count : cap;
      if (snap_count == 0U) break;
      if (seen_count + snap_count > seen_cap) {
        size_t next_cap = seen_cap * 2U;
        while (next_cap < seen_count + snap_count) next_cap *= 2U;
        auto* grown = static_cast<SeenDlKey*>(arena::alloc_bytes(next_cap * sizeof(SeenDlKey)));
        if (grown != nullptr) {
          memcpy(grown, seen_keys, seen_count * sizeof(SeenDlKey));
          if (seen_keys != inline_seen) arena::free_bytes(seen_keys);
          seen_keys = grown;
          seen_cap = next_cap;
        } else {
          seen_full = true;
        }
      }
      for (size_t i = 0U; i != snap_count; ++i) {
        if (seen_count < seen_cap) {
          seen_keys[seen_count++] = {snaps[i].load_bias, snaps[i].live_phdr};
        } else {
          seen_full = true;
        }
        if (resolve_in_loaded_image(snaps[i].load_bias, snaps[i].phdrs, snaps[i].phnum,
                                    snaps[i].name, sym_name, sym_version, flags, out,
                                    include_objects)) {
          found = true;
          break;
        }
      }
      if (found || !sctx.has_more || seen_full) break;
    }

    if (seen_keys != inline_seen) arena::free_bytes(seen_keys);
    if (heap_buf != nullptr) {
      arena::free_bytes(heap_buf);
    }
  }

  if (!found && (flags & kElfTableResolveFlags) != 0U && lib_name != nullptr &&
      (match_dso_name("linker64", lib_name) || match_dso_name("linker", lib_name) ||
       strstr(lib_name, "linker") != nullptr)) {
    bounds_detail::RawProcReader reader("/proc/self/maps");
    if (reader.valid()) {
      char line[1536];
      bounds_detail::ParsedVma cur{};
      while (reader.next_line(line, sizeof(line))) {
        if (!bounds_detail::parse_maps_full_line(line, &cur)) continue;
        if (cur.offset != 0ULL || (cur.prot & PROT_READ) == 0 || cur.path[0] != '/') continue;
        if (!match_dso_name(cur.path, lib_name)) continue;
        detail::DlImageSnapshot snap{};
        if (detail::snapshot_mapped_headers(cur, snap) &&
            resolve_in_loaded_image(snap.load_bias, snap.phdrs, snap.phnum, cur.path, sym_name,
                                    sym_version, flags, out, include_objects)) {
          found = true;
          break;
        }
      }
    }
  }
#endif

  return found ? YUKIIHOOK_C_SUCCESS : YUKIIHOOK_C_NOT_FOUND;
}

int32_t enumerate_symbols_global(const char* lib_name, uint32_t flags,
                                 yukiihook_c_symbol_visit_fn visitor, void* user_data) noexcept {
  if (lib_name == nullptr || visitor == nullptr) return YUKIIHOOK_C_NULL_POINTER;
  if (lib_name[0] == '\0' || (flags & ~kAllKnownResolveFlags) != 0U) {
    return YUKIIHOOK_C_INVALID_ARGUMENT;
  }
  if ((flags & kAllResolveSourcesMask) == 0U) {
    flags |= YUKIIHOOK_C_RESOLVE_DYNSYM | YUKIIHOOK_C_RESOLVE_SYMTAB |
             YUKIIHOOK_C_RESOLVE_DEBUGDATA | YUKIIHOOK_C_RESOLVE_PROVIDER;
  }

  bool matched_image = false;
  EnumerationResult result = EnumerationResult::kComplete;

  if ((flags & YUKIIHOOK_C_RESOLVE_PROVIDER) != 0U) {
    struct ProvImageSnap {
      uintptr_t load_bias = 0U;
      uint64_t instance_token = 0U;
      uint64_t namespace_id = 0U;
      ElfW(Phdr) phdrs[64] {};
      size_t phnum = 0U;
      char name[1024]{};
      bool matched = false;
    };
    ProvImageSnap psnap{};
    {
      image_provider_detail::ScopedProvider prov;
      if (prov.acquire() && prov.table().iterate_images != nullptr) {
        struct ProvEnumCtx {
          const char* lib_name;
          ProvImageSnap* snap;
        } pctx{lib_name, &psnap};

        (void)prov.table().iterate_images(
            prov.table().context,
            [](const yukiihook_c_image_view* view, void* raw) -> int {
              auto* c = static_cast<ProvEnumCtx*>(raw);
              if (view == nullptr || view->struct_size < sizeof(*view) ||
                  (view->flags & YUKIIHOOK_C_IMAGE_FLAG_CLOSING) != 0U ||
                  !match_dso_name(view->name, c->lib_name)) {
                return 0;
              }
              if (view->program_headers == nullptr || view->program_header_count == 0U ||
                  view->program_header_count > 64U) {
                return 0;
              }
              bool copied = false;
              (void)sig_guard::guarded_run([&]() noexcept {
                memcpy(c->snap->phdrs, view->program_headers,
                       view->program_header_count * sizeof(ElfW(Phdr)));
                copied = true;
              });
              if (!copied) return 0;
              c->snap->load_bias = view->load_bias;
              c->snap->instance_token = view->instance_token;
              c->snap->namespace_id = view->namespace_id;
              c->snap->phnum = view->program_header_count;
              c->snap->name[0] = '\0';
              if (view->name != nullptr) {
                size_t nlen = strlen(view->name);
                if (nlen >= sizeof(c->snap->name)) nlen = sizeof(c->snap->name) - 1U;
                memcpy(c->snap->name, view->name, nlen);
                c->snap->name[nlen] = '\0';
              }
              c->snap->matched = true;
              return 1;
            },
            &pctx);
      }
    }
    if (psnap.matched) {
      detail::ScopedProviderLease lease;
      if (psnap.instance_token == 0U || lease.acquire(psnap.instance_token, psnap.namespace_id)) {
        matched_image = true;
        result =
            enumerate_in_loaded_image(psnap.load_bias, psnap.phdrs, psnap.phnum,
                                      psnap.instance_token, psnap.name, flags, visitor, user_data);
      }
    }
  }

#if defined(__linux__)
  if (!matched_image && (flags & kElfTableResolveFlags) != 0U) {
    struct DlEnumSnapCtx {
      const char* lib_name;
      detail::DlImageSnapshot* snap;
      bool matched;
    };
    detail::DlImageSnapshot snap{};
    DlEnumSnapCtx dctx{lib_name, &snap, false};

    (void)system_phdr::iterate(
        [](struct dl_phdr_info* info, size_t, void* raw) -> int {
          auto* c = static_cast<DlEnumSnapCtx*>(raw);
          if (info == nullptr || info->dlpi_phdr == nullptr || info->dlpi_phnum == 0U ||
              info->dlpi_phnum > 64U) {
            return 0;
          }
#if defined(__x86_64__) || defined(__i386__)
          if (x64_carrier::is_carrier_phdr_image(static_cast<uintptr_t>(info->dlpi_addr),
                                                 info->dlpi_phdr, info->dlpi_phnum)) {
            return 0;
          }
#endif
          const char* dname = info->dlpi_name;
          char exe_buf[1024]{};
          if (dname == nullptr || dname[0] == '\0') {
            const uintptr_t probe_addr = detail::first_load_addr(
                static_cast<uintptr_t>(info->dlpi_addr), info->dlpi_phdr, info->dlpi_phnum);
            if (bounds_detail::cached_main_exe_path(probe_addr, exe_buf, sizeof(exe_buf))) {
              dname = exe_buf;
            }
          }
          if (!match_dso_name(dname, c->lib_name)) return 0;
          detail::copy_dl_image_snapshot(info, dname, UINTPTR_MAX, c->snap);
          c->matched = true;
          return 1;
        },
        &dctx);
    if (dctx.matched) {
      matched_image = true;
      result = enumerate_in_loaded_image(snap.load_bias, snap.phdrs, snap.phnum, 0U, snap.name,
                                         flags, visitor, user_data);
    }
  }

  if (!matched_image && (flags & kElfTableResolveFlags) != 0U &&
      (match_dso_name("linker64", lib_name) || match_dso_name("linker", lib_name) ||
       strstr(lib_name, "linker") != nullptr)) {
    bounds_detail::RawProcReader reader("/proc/self/maps");
    if (reader.valid()) {
      char line[1536];
      bounds_detail::ParsedVma cur{};
      while (reader.next_line(line, sizeof(line))) {
        if (!bounds_detail::parse_maps_full_line(line, &cur)) continue;
        if (cur.offset != 0ULL || (cur.prot & PROT_READ) == 0 || cur.path[0] != '/') continue;
        if (!match_dso_name(cur.path, lib_name)) continue;
        detail::DlImageSnapshot snap{};
        if (detail::snapshot_mapped_headers(cur, snap)) {
          matched_image = true;
          result = enumerate_in_loaded_image(snap.load_bias, snap.phdrs, snap.phnum, 0U, cur.path,
                                             flags, visitor, user_data);
          break;
        }
      }
    }
  }
#endif

  return matched_image ? enumeration_status(result) : YUKIIHOOK_C_NOT_FOUND;
}

int32_t resolve_address_global(const void* address, uint32_t flags,
                               yukiihook_c_address_info* out) noexcept {
  if (address == nullptr || out == nullptr) return YUKIIHOOK_C_NULL_POINTER;
  if (out->struct_size != sizeof(*out) || (flags & ~kAllKnownResolveFlags) != 0U) {
    return YUKIIHOOK_C_INVALID_ARGUMENT;
  }
  if ((flags & kAllResolveSourcesMask) == 0U) flags |= YUKIIHOOK_C_RESOLVE_DEFAULT;

  const uint32_t sz = out->struct_size;
  *out = {};
  out->struct_size = sz;

#if defined(__aarch64__)
  const uintptr_t queried =
      strip_pac_insn_ptr(reinterpret_cast<uintptr_t>(address)) & UINT64_C(0x00ffffffffffffff);
#else
  const uintptr_t queried = strip_pac_insn_ptr(reinterpret_cast<uintptr_t>(address));
#endif
  if (queried == 0U) return YUKIIHOOK_C_NOT_FOUND;
  out->queried_address = reinterpret_cast<void*>(queried);
#if defined(__arm__)
  const uintptr_t addr_probe = queried & ~uintptr_t{1};
#else
  const uintptr_t addr_probe = queried;
#endif

  detail::DlImageSnapshot snap{};
  detail::BestAddressMatch match{};
  bool found_image = false;

  if ((flags & YUKIIHOOK_C_RESOLVE_PROVIDER) != 0U) {
    yukiihook_c_image_view prov_view{};
    char prov_name_buf[1024]{};
    if (image_provider_detail::find_by_address_copy_name(addr_probe, &prov_view, prov_name_buf,
                                                         sizeof(prov_name_buf))) {
      detail::ScopedProviderLease lease;
      if (prov_view.instance_token == 0U ||
          lease.acquire(prov_view.instance_token, prov_view.namespace_id)) {
        found_image = true;
        out->flags = prov_view.flags | YUKIIHOOK_C_IMAGE_FLAG_PRIVATE;
        out->image_base = prov_view.mapping_start;
        out->load_bias = prov_view.load_bias;
        out->instance_token = prov_view.instance_token;
        if (prov_view.name != nullptr) {
          size_t nlen = strlen(prov_view.name);
          if (nlen >= sizeof(out->object_path)) nlen = sizeof(out->object_path) - 1U;
          memcpy(out->object_path, prov_view.name, nlen);
          out->object_path[nlen] = '\0';
        }
        if (prov_view.program_header_count != 0U &&
            prov_view.program_header_count <= sizeof(snap.phdrs) / sizeof(snap.phdrs[0]) &&
            sig_guard::safe_read_bytes(reinterpret_cast<uintptr_t>(prov_view.program_headers),
                                       snap.phdrs,
                                       prov_view.program_header_count * sizeof(snap.phdrs[0]))) {
          detail::resolve_address_in_phdrs(queried, prov_view.load_bias, snap.phdrs,
                                           prov_view.program_header_count, prov_view.name, flags,
                                           &match);
        }
      }
    }
  }

#if defined(__linux__)
  if (!found_image) {
    struct DlAddrSnapCtx {
      uintptr_t addr_probe;
      detail::DlImageSnapshot* snap;
      bool found;
    };
    DlAddrSnapCtx dctx{addr_probe, &snap, false};

    (void)system_phdr::iterate(
        [](struct dl_phdr_info* info, size_t, void* raw) -> int {
          auto* c = static_cast<DlAddrSnapCtx*>(raw);
          if (info == nullptr || info->dlpi_phdr == nullptr || info->dlpi_phnum == 0U ||
              info->dlpi_phnum > 64U) {
            return 0;
          }
          const uintptr_t bias = static_cast<uintptr_t>(info->dlpi_addr);
#if defined(__x86_64__) || defined(__i386__)
          if (x64_carrier::is_carrier_phdr_image(bias, info->dlpi_phdr, info->dlpi_phnum)) {
            return 0;
          }
#endif
          bool in_seg = false;
          uintptr_t min_addr = UINTPTR_MAX;
          (void)sig_guard::guarded_run([&]() noexcept {
            for (size_t i = 0U; i != info->dlpi_phnum; ++i) {
              const ElfW(Phdr) & ph = info->dlpi_phdr[i];
              if (ph.p_type != PT_LOAD || ph.p_memsz == 0U) continue;
              const uintptr_t b = bias + static_cast<uintptr_t>(ph.p_vaddr);
              if (b == 0U || ph.p_memsz > UINTPTR_MAX - b) continue;
              const uintptr_t e = b + static_cast<uintptr_t>(ph.p_memsz);
              if (b >= e) continue;
              if (b < min_addr) min_addr = b;
              if (c->addr_probe >= b && c->addr_probe < e) in_seg = true;
            }
          });
          if (!in_seg) return 0;
          detail::copy_dl_image_snapshot(info, info->dlpi_name, min_addr, c->snap);
          c->found = true;
          return 1;
        },
        &dctx);
    if (dctx.found) {
      found_image = true;
      out->flags = YUKIIHOOK_C_IMAGE_FLAG_FILE_BACKED | YUKIIHOOK_C_IMAGE_FLAG_SYSTEM;
      out->image_base = snap.min_addr != UINTPTR_MAX ? snap.min_addr : snap.load_bias;
      out->load_bias = snap.load_bias;
      out->instance_token = 0U;
      const char* dname = snap.name;
      char exe_buf[1024]{};
      if (dname[0] == '\0') {
        bounds_detail::ParsedVma vma{};
        if (bounds_detail::query_covering_vma(addr_probe, &vma) && vma.path[0] != '\0') {
          memcpy(exe_buf, vma.path, sizeof(exe_buf));
          dname = exe_buf;
        }
      }
      if (dname[0] != '\0') {
        size_t nlen = strlen(dname);
        if (nlen >= sizeof(out->object_path)) nlen = sizeof(out->object_path) - 1U;
        memcpy(out->object_path, dname, nlen);
        out->object_path[nlen] = '\0';
      }
      detail::resolve_address_in_phdrs(queried, snap.load_bias, snap.phdrs, snap.phnum, dname,
                                       flags, &match);
    }
  }

  if (!found_image) {
    bounds_detail::ParsedVma target_vma{};
    if (bounds_detail::query_covering_vma(addr_probe, &target_vma)) {
      found_image = true;
      out->image_base = target_vma.begin;
      out->load_bias = 0U;
      bool is_carrier_vma = false;
#if defined(__x86_64__) || defined(__i386__)
      is_carrier_vma = x64_carrier::contains_address_range(addr_probe, 1U);
#endif
      if (is_carrier_vma) {
        out->flags = 0U;
      } else {
        out->flags = target_vma.path[0] == '/'
                         ? static_cast<uint32_t>(YUKIIHOOK_C_IMAGE_FLAG_FILE_BACKED)
                         : 0U;
        if (target_vma.path[0] != '\0') {
          size_t nlen = strlen(target_vma.path);
          if (nlen >= sizeof(out->object_path)) nlen = sizeof(out->object_path) - 1U;
          memcpy(out->object_path, target_vma.path, nlen);
          out->object_path[nlen] = '\0';
        }
      }
      if (!is_carrier_vma && target_vma.inode != 0ULL && target_vma.path[0] == '/') {
        bounds_detail::RawProcReader reader("/proc/self/maps");
        if (reader.valid()) {
          char line[1536];
          bounds_detail::ParsedVma cur{};
          while (reader.next_line(line, sizeof(line))) {
            if (!bounds_detail::parse_maps_full_line(line, &cur)) continue;
            if (cur.begin > addr_probe || cur.offset > target_vma.offset ||
                (cur.prot & PROT_READ) == 0 || cur.inode != target_vma.inode ||
                cur.dev_major != target_vma.dev_major || cur.dev_minor != target_vma.dev_minor) {
              continue;
            }
            if (!detail::snapshot_mapped_headers(cur, snap)) continue;
            bool contains_address = false;
            for (size_t i = 0U; i < snap.phnum; ++i) {
              const auto& ph = snap.phdrs[i];
              if (ph.p_type != PT_LOAD || ph.p_memsz == 0U) continue;
              const uintptr_t begin = snap.load_bias + static_cast<uintptr_t>(ph.p_vaddr);
              if (begin == 0U || ph.p_memsz > UINTPTR_MAX - begin) continue;
              if (addr_probe >= begin && addr_probe - begin < ph.p_memsz) {
                contains_address = true;
                break;
              }
            }
            if (!contains_address) continue;
            out->image_base = cur.begin;
            out->load_bias = snap.load_bias;
            match = {};
            detail::resolve_address_in_phdrs(queried, snap.load_bias, snap.phdrs, snap.phnum,
                                             target_vma.path, flags, &match);
            if (cur.offset == 0ULL) break;
          }
        }
      }
    }
  }
#endif

  if (!found_image) return YUKIIHOOK_C_NOT_FOUND;

  if (match.tier > 0) {
    out->symbol_address =
        match.sym_type == STT_OBJECT
            ? detail::object_address_with_tag(reinterpret_cast<uintptr_t>(match.sym_addr))
            : match.sym_addr;
    if (out->symbol_address == nullptr) return YUKIIHOOK_C_SUCCESS;
    out->symbol_size = match.sym_size;
    out->symbol_offset = match.sym_offset;
    out->sym_type = match.sym_type;
    size_t slen = strlen(match.name);
    if (slen >= sizeof(out->symbol_name)) slen = sizeof(out->symbol_name) - 1U;
    memcpy(out->symbol_name, match.name, slen);
    out->symbol_name[slen] = '\0';
  }
  return YUKIIHOOK_C_SUCCESS;
}

}  // namespace yukiihook::elf_sym

#pragma GCC visibility pop
