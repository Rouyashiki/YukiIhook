// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Rouyashiki <https://rouyashiki.org>

#include "internal/sym_cache.hpp"

#include <sys/stat.h>
#if defined(__linux__)
#include <sys/sysmacros.h>
#endif

#include <algorithm>
#include <cstring>
#include <new>

#include "internal/config.hpp"
#include "internal/raw_sys.hpp"
#include "internal/sig_guard.hpp"
#include "internal/xz_minidec.hpp"

#pragma GCC visibility push(hidden)

namespace yukiihook::sym_cache {

namespace {

[[nodiscard]] uint32_t hash_name_fnv1a_32(const char* s) noexcept {
  uint32_t h = 2166136261U;
  if (s == nullptr) return h;
  for (const auto* p = reinterpret_cast<const unsigned char*>(s); *p != '\0'; ++p) {
    h ^= static_cast<uint32_t>(*p);
    h *= 16777619U;
  }
  return h == 0U ? 1U : h;
}

[[nodiscard]] int sym_rank(uint8_t st_info) noexcept {
  const uint8_t type = ELF32_ST_TYPE(st_info);
  const uint8_t bind = ELF32_ST_BIND(st_info);
  const int bind_prio = (bind == STB_GLOBAL) ? 3 : ((bind == STB_WEAK) ? 2 : 1);
  if (type == STT_FUNC || type == STT_GNU_IFUNC) return 3 + bind_prio;
  if (type == STT_NOTYPE) return bind_prio;
  return 0;
}

[[nodiscard]] bool is_enumerable_sym(uint8_t st_info) noexcept {
  const uint8_t type = ELF32_ST_TYPE(st_info);
  return type == STT_FUNC || type == STT_GNU_IFUNC || type == STT_OBJECT || type == STT_NOTYPE;
}

[[nodiscard]] bool is_mapping_sym_name(const char* name) noexcept {
  if (name == nullptr || name[0] != '$') return false;
  const char c = name[1];
  if (c != 'a' && c != 't' && c != 'd' && c != 'x' && c != 'v') return false;
  return name[2] == '\0' || name[2] == '.';
}

}  // namespace

bool is_safe_clone_suffix(const char* suffix) noexcept {
  if (suffix == nullptr || suffix[0] != '.') return false;
  const char* p = suffix;
  bool any_segment = false;
  while (*p != '\0') {
    if (strncmp(p, ".__uniq.", 8U) == 0) {
      p += 8U;
      if (*p < '0' || *p > '9') return false;
      while (*p >= '0' && *p <= '9') ++p;
      any_segment = true;
    } else if (strncmp(p, ".llvm.", 6U) == 0) {
      p += 6U;
      if (*p < '0' || *p > '9') return false;
      while (*p >= '0' && *p <= '9') ++p;
      any_segment = true;
    } else if (strncmp(p, ".cfi", 4U) == 0 && (p[4] == '\0' || p[4] == '.')) {
      p += 4U;
      any_segment = true;
    } else {
      return false;
    }
  }
  return any_segment;
}

bool matches_clone_name(const char* cand, const char* want, size_t want_len) noexcept {
  if (cand == nullptr || want == nullptr || want_len == 0U) return false;
  if (strncmp(cand, want, want_len) != 0 || cand[want_len] != '.') return false;
  return is_safe_clone_suffix(cand + want_len);
}

namespace detail {

namespace {

[[nodiscard]] uint16_t read_u16_le(const uint8_t* p) noexcept {
  return static_cast<uint16_t>(p[0]) | static_cast<uint16_t>(static_cast<uint16_t>(p[1]) << 8U);
}

[[nodiscard]] uint32_t read_u32_le(const uint8_t* p) noexcept {
  return static_cast<uint32_t>(p[0]) | (static_cast<uint32_t>(p[1]) << 8U) |
         (static_cast<uint32_t>(p[2]) << 16U) | (static_cast<uint32_t>(p[3]) << 24U);
}

[[nodiscard]] uint64_t read_u64_le(const uint8_t* p) noexcept {
  return static_cast<uint64_t>(read_u32_le(p)) |
         (static_cast<uint64_t>(read_u32_le(p + 4U)) << 32U);
}

struct DynBuildBuf {
  uint8_t* ptr = nullptr;
  size_t len = 0;
  size_t cap = 0;

  ~DynBuildBuf() {
    if (ptr != nullptr && cap != 0U) (void)raw_sys::sys_munmap(ptr, cap);
  }

  [[nodiscard]] bool reserve(size_t want) noexcept {
    if (want <= cap) return true;
    const size_t ps = raw_sys::page_size();
    size_t next_cap = cap == 0U ? (ps < 16384U ? 16384U : ps) : cap;
    while (next_cap < want) {
      if (next_cap > SIZE_MAX / 2U) return false;
      next_cap *= 2U;
    }
    next_cap = (next_cap + ps - 1U) & ~(ps - 1U);
    void* mem = raw_sys::sys_mmap(nullptr, next_cap, PROT_READ | PROT_WRITE,
                                  MAP_PRIVATE | MAP_ANONYMOUS, -1, 0U);
    if (mem == MAP_FAILED) return false;
    if (len != 0U && ptr != nullptr) memcpy(mem, ptr, len);
    if (ptr != nullptr && cap != 0U) (void)raw_sys::sys_munmap(ptr, cap);
    ptr = static_cast<uint8_t*>(mem);
    cap = next_cap;
    return true;
  }

  [[nodiscard]] bool append(const void* src, size_t n, size_t* off_out = nullptr) noexcept {
    if (n > SIZE_MAX - len || !reserve(len + n)) return false;
    if (off_out != nullptr) *off_out = len;
    if (n != 0U) memcpy(ptr + len, src, n);
    len += n;
    return true;
  }
};

struct BuilderState {
  DynBuildBuf sym_buf{};
  DynBuildBuf str_buf{};
  bool has_debugdata_section = false;
  bool parsed_debugdata = false;
  bool had_transient_failure = false;
  uintptr_t min_load_vaddr = UINTPTR_MAX;
  bool have_min_vaddr = false;

  [[nodiscard]] size_t count() const noexcept { return sym_buf.len / sizeof(CachedSym); }
  [[nodiscard]] CachedSym* syms() noexcept { return reinterpret_cast<CachedSym*>(sym_buf.ptr); }
  [[nodiscard]] const char* strs() const noexcept {
    return reinterpret_cast<const char*>(str_buf.ptr);
  }
};

constexpr size_t kMaxCachedSymsPerElf = 524288U;
constexpr size_t kMaxCachedStrBytes = size_t{32U} * 1024U * 1024U;
constexpr size_t kMaxSymNameLen = 1024U;

void append_symtab_entries_raw(const uint8_t* sym_bytes, size_t sym_count, const char* strtab,
                               size_t str_size, uint8_t source_bit, BuilderState* st) noexcept {
  for (size_t i = 0U; i != sym_count; ++i) {
    if (st->count() >= kMaxCachedSymsPerElf || st->str_buf.len >= kMaxCachedStrBytes) break;
    ElfW(Sym) sym{};
    memcpy(&sym, sym_bytes + (i * sizeof(ElfW(Sym))), sizeof(sym));
    if (!is_enumerable_sym(sym.st_info) || sym.st_shndx == SHN_UNDEF || sym.st_value == 0 ||
        sym.st_name >= str_size) {
      continue;
    }
    const char* raw_name = strtab + sym.st_name;
    const size_t avail = str_size - sym.st_name;
    const size_t max_scan = avail < kMaxSymNameLen ? avail : kMaxSymNameLen;
    size_t nlen = 0U;
    while (nlen < max_scan && raw_name[nlen] != '\0') ++nlen;
    if (nlen == 0U || nlen >= kMaxSymNameLen || (nlen == avail && raw_name[nlen - 1U] != '\0')) {
      continue;
    }
    if (is_mapping_sym_name(raw_name)) continue;

    size_t name_off = 0U;
    if (!st->str_buf.append(raw_name, nlen + 1U, &name_off) || name_off > UINT32_MAX) {
      st->had_transient_failure = true;
      break;
    }
    CachedSym csym{};
    csym.value = static_cast<uint64_t>(sym.st_value);
    csym.size = static_cast<uint64_t>(sym.st_size);
    csym.name_off = static_cast<uint32_t>(name_off);
    csym.name_hash = hash_name_fnv1a_32(st->strs() + name_off);
    csym.shndx = sym.st_shndx;
    csym.info = sym.st_info;
    csym.other = sym.st_other;
    csym.source_mask = source_bit;
    if (!st->sym_buf.append(&csym, sizeof(csym))) {
      st->had_transient_failure = true;
      break;
    }
  }
}

#if YUKIIHOOK_ENABLE_DEBUGDATA_XZ
void collect_syms_from_elf_bytes(const uint8_t* base, size_t size, uint8_t source_bit,
                                 bool inspect_phdrs, bool want_debugdata,
                                 BuilderState* st) noexcept {
  if (base == nullptr || size < sizeof(ElfW(Ehdr)) || st == nullptr) return;
  constexpr uint8_t kWantClass = sizeof(void*) == 8 ? ELFCLASS64 : ELFCLASS32;
  const uint8_t* debugdata_ptr = nullptr;
  size_t debugdata_len = 0U;

  (void)sig_guard::guarded_run([&]() noexcept {
    ElfW(Ehdr) eh{};
    memcpy(&eh, base, sizeof(eh));
    if (memcmp(eh.e_ident, ELFMAG, SELFMAG) != 0 || eh.e_ident[EI_CLASS] != kWantClass) return;

    if (inspect_phdrs && eh.e_phoff != 0U && eh.e_phentsize == sizeof(ElfW(Phdr)) &&
        eh.e_phnum > 0U && eh.e_phnum <= 64U && static_cast<uint64_t>(eh.e_phoff) <= size &&
        static_cast<uint64_t>(eh.e_phnum) * sizeof(ElfW(Phdr)) <=
            size - static_cast<uint64_t>(eh.e_phoff)) {
      for (unsigned i = 0U; i != eh.e_phnum; ++i) {
        ElfW(Phdr) ph{};
        memcpy(&ph, base + eh.e_phoff + (static_cast<size_t>(i) * sizeof(ElfW(Phdr))), sizeof(ph));
        if (ph.p_type == PT_LOAD && ph.p_vaddr < st->min_load_vaddr) {
          st->min_load_vaddr = static_cast<uintptr_t>(ph.p_vaddr);
          st->have_min_vaddr = true;
        }
      }
    }

    if (eh.e_shoff == 0U || eh.e_shentsize != sizeof(ElfW(Shdr)) || eh.e_shnum == 0U ||
        eh.e_shnum > 4096U || static_cast<uint64_t>(eh.e_shoff) > size ||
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
      if (sh.sh_type == SHT_SYMTAB && sh.sh_entsize == sizeof(ElfW(Sym)) &&
          sh.sh_link < eh.e_shnum) {
        ElfW(Shdr) str_sh{};
        memcpy(&str_sh, base + shoff + (static_cast<size_t>(sh.sh_link) * sizeof(ElfW(Shdr))),
               sizeof(str_sh));
        if (sh.sh_offset > size || sh.sh_size > size - sh.sh_offset || str_sh.sh_offset > size ||
            str_sh.sh_size > size - str_sh.sh_offset) {
          continue;
        }
        append_symtab_entries_raw(base + sh.sh_offset,
                                  static_cast<size_t>(sh.sh_size / sizeof(ElfW(Sym))),
                                  reinterpret_cast<const char*>(base + str_sh.sh_offset),
                                  static_cast<size_t>(str_sh.sh_size), source_bit, st);
      } else if (source_bit == kSourceSymtab && shstrtab != nullptr && sh.sh_name < shstr_len &&
                 sh.sh_offset <= size && sh.sh_size <= size - sh.sh_offset && sh.sh_size >= 24U) {
        if (shstr_len - sh.sh_name >= 15U &&
            memcmp(shstrtab + sh.sh_name, ".gnu_debugdata", 15U) == 0) {
          st->has_debugdata_section = true;
          debugdata_ptr = base + sh.sh_offset;
          debugdata_len = static_cast<size_t>(sh.sh_size);
        }
      }
    }
  });

  if (source_bit == kSourceSymtab && want_debugdata) {
    if (debugdata_ptr != nullptr && debugdata_len != 0U) {
      xz_minidec::MappedBuffer inner_elf;
      xz_minidec::XzScratchBuffers xz_scratch;
      bool decompressed = false;
      bool xz_oom = false;
      const bool no_fault = sig_guard::guarded_run([&]() noexcept {
        decompressed = xz_minidec::decompress_xz_preallocated(debugdata_ptr, debugdata_len,
                                                              &inner_elf, &xz_scratch, &xz_oom);
      });
      if (no_fault && decompressed) {
        collect_syms_from_elf_bytes(inner_elf.data, inner_elf.size, kSourceDebugdata, false, false,
                                    st);
        if (!st->had_transient_failure) st->parsed_debugdata = true;
      } else if (!no_fault || xz_oom) {
        st->had_transient_failure = true;
      } else {
        st->parsed_debugdata = true;
      }
    } else {
      st->parsed_debugdata = true;
    }
  }
}
#endif

void collect_syms_from_elf_fd(int fd, uint64_t slice_off, uint64_t slice_len, bool want_debugdata,
                              BuilderState* st) noexcept {
  if (fd < 0 || slice_len < sizeof(ElfW(Ehdr)) || st == nullptr) return;
  constexpr uint8_t kWantClass = sizeof(void*) == 8 ? ELFCLASS64 : ELFCLASS32;
  ElfW(Ehdr) eh{};
  const ssize_t eh_read = raw_sys::sys_pread64(fd, &eh, sizeof(eh), slice_off);
  if (eh_read != static_cast<ssize_t>(sizeof(eh))) {
    st->had_transient_failure = true;
    return;
  }
  if (memcmp(eh.e_ident, ELFMAG, SELFMAG) != 0 || eh.e_ident[EI_CLASS] != kWantClass) {
    return;
  }

  if (eh.e_phoff != 0U && eh.e_phentsize == sizeof(ElfW(Phdr)) && eh.e_phnum > 0U &&
      eh.e_phnum <= 64U && static_cast<uint64_t>(eh.e_phoff) <= slice_len &&
      static_cast<uint64_t>(eh.e_phnum) * sizeof(ElfW(Phdr)) <=
          slice_len - static_cast<uint64_t>(eh.e_phoff)) {
    for (unsigned i = 0U; i != eh.e_phnum; ++i) {
      ElfW(Phdr) ph{};
      const uint64_t ph_off =
          slice_off + static_cast<uint64_t>(eh.e_phoff) + (static_cast<uint64_t>(i) * sizeof(ph));
      if (raw_sys::sys_pread64(fd, &ph, sizeof(ph), ph_off) != static_cast<ssize_t>(sizeof(ph))) {
        st->had_transient_failure = true;
        break;
      }
      if (ph.p_type == PT_LOAD && ph.p_vaddr < st->min_load_vaddr) {
        st->min_load_vaddr = static_cast<uintptr_t>(ph.p_vaddr);
        st->have_min_vaddr = true;
      }
    }
  }

  if (eh.e_shoff == 0U || eh.e_shentsize != sizeof(ElfW(Shdr)) || eh.e_shnum == 0U ||
      eh.e_shnum > 4096U) {
    return;
  }
  const uint64_t sh_table_bytes = static_cast<uint64_t>(eh.e_shnum) * sizeof(ElfW(Shdr));
  if (eh.e_shoff > slice_len || sh_table_bytes > slice_len - eh.e_shoff) return;

  ScopedFileWindow shdr_win{};
  if (!shdr_win.map(fd, slice_off + eh.e_shoff, sh_table_bytes)) {
    st->had_transient_failure = true;
    return;
  }

  ScopedFileWindow shstr_win{};
  const char* shstrtab = nullptr;
  size_t shstr_len = 0U;
  if (eh.e_shstrndx < eh.e_shnum) {
    ElfW(Shdr) shs{};
    bool shs_ok = false;
    (void)sig_guard::guarded_run([&]() noexcept {
      memcpy(&shs, shdr_win.ptr + (static_cast<size_t>(eh.e_shstrndx) * sizeof(ElfW(Shdr))),
             sizeof(shs));
      shs_ok = true;
    });
    if (shs_ok && shs.sh_offset <= slice_len && shs.sh_size <= slice_len - shs.sh_offset &&
        shs.sh_size > 0U && shstr_win.map(fd, slice_off + shs.sh_offset, shs.sh_size)) {
      shstrtab = reinterpret_cast<const char*>(shstr_win.ptr);
      shstr_len = shstr_win.size;
    }
  }

  uint64_t debugdata_off = 0ULL;
  uint64_t debugdata_size = 0ULL;

  for (unsigned s = 0U; s != eh.e_shnum; ++s) {
    ElfW(Shdr) sh{};
    bool sh_ok = false;
    (void)sig_guard::guarded_run([&]() noexcept {
      memcpy(&sh, shdr_win.ptr + (static_cast<size_t>(s) * sizeof(ElfW(Shdr))), sizeof(sh));
      sh_ok = true;
    });
    if (!sh_ok) {
      st->had_transient_failure = true;
      break;
    }

    if (sh.sh_type == SHT_SYMTAB && sh.sh_entsize == sizeof(ElfW(Sym)) && sh.sh_link < eh.e_shnum &&
        sh.sh_size >= sizeof(ElfW(Sym))) {
      ElfW(Shdr) str_sh{};
      bool str_ok = false;
      (void)sig_guard::guarded_run([&]() noexcept {
        memcpy(&str_sh, shdr_win.ptr + (static_cast<size_t>(sh.sh_link) * sizeof(ElfW(Shdr))),
               sizeof(str_sh));
        str_ok = true;
      });
      if (!str_ok || sh.sh_offset > slice_len || sh.sh_size > slice_len - sh.sh_offset ||
          str_sh.sh_offset > slice_len || str_sh.sh_size > slice_len - str_sh.sh_offset ||
          str_sh.sh_size == 0U) {
        if (!str_ok) st->had_transient_failure = true;
        continue;
      }
      ScopedFileWindow sym_win{};
      ScopedFileWindow str_win{};
      if (sym_win.map(fd, slice_off + sh.sh_offset, sh.sh_size) &&
          str_win.map(fd, slice_off + str_sh.sh_offset, str_sh.sh_size)) {
        if (!sig_guard::guarded_run([&]() noexcept {
              append_symtab_entries_raw(sym_win.ptr, sym_win.size / sizeof(ElfW(Sym)),
                                        reinterpret_cast<const char*>(str_win.ptr), str_win.size,
                                        kSourceSymtab, st);
            })) {
          st->had_transient_failure = true;
        }
      } else {
        st->had_transient_failure = true;
      }
    } else if (shstrtab != nullptr && sh.sh_offset <= slice_len &&
               sh.sh_size <= slice_len - sh.sh_offset && sh.sh_size >= 24U) {
      bool is_dbg = false;
      (void)sig_guard::guarded_run([&]() noexcept {
        if (sh.sh_name < shstr_len && shstr_len - sh.sh_name >= 15U &&
            memcmp(shstrtab + sh.sh_name, ".gnu_debugdata", 15U) == 0) {
          is_dbg = true;
        }
      });
      if (is_dbg) {
        st->has_debugdata_section = true;
        debugdata_off = sh.sh_offset;
        debugdata_size = sh.sh_size;
      }
    }
  }

  if (want_debugdata) {
#if !YUKIIHOOK_ENABLE_DEBUGDATA_XZ
    (void)debugdata_off;
    (void)debugdata_size;
    st->parsed_debugdata = true;
#else
    if (debugdata_size == 0ULL) {
      st->parsed_debugdata = true;
    } else {
      ScopedFileWindow dbg_win{};
      if (dbg_win.map(fd, slice_off + debugdata_off, debugdata_size)) {
        xz_minidec::MappedBuffer inner_elf;
        xz_minidec::XzScratchBuffers xz_scratch;
        bool decompressed = false;
        bool xz_oom = false;
        const bool no_fault = sig_guard::guarded_run([&]() noexcept {
          decompressed = xz_minidec::decompress_xz_preallocated(dbg_win.ptr, dbg_win.size,
                                                                &inner_elf, &xz_scratch, &xz_oom);
        });
        if (no_fault && decompressed) {
          collect_syms_from_elf_bytes(inner_elf.data, inner_elf.size, kSourceDebugdata, false,
                                      false, st);
          if (!st->had_transient_failure) st->parsed_debugdata = true;
        } else if (!no_fault || xz_oom) {
          st->had_transient_failure = true;
        } else {
          st->parsed_debugdata = true;
        }
      } else {
        st->had_transient_failure = true;
      }
    }
#endif
  }
}

[[nodiscard]] size_t align16(size_t v) noexcept { return (v + 15U) & ~size_t{15U}; }

[[nodiscard]] CacheBlob* finalize_cache_blob(BuilderState& st, const FileIdentity& key,
                                             uint64_t generation) noexcept {
  const char nul = '\0';
  if (st.str_buf.len == 0U && !st.str_buf.append(&nul, 1U)) return nullptr;

  CachedSym* raw_syms = st.syms();
  size_t n = st.count();
  const char* raw_strs = st.strs();

  if (n > 1U) {
    std::sort(raw_syms, raw_syms + n, [&](const CachedSym& a, const CachedSym& b) noexcept {
      const uint64_t va = strip_code_sym_thumb(a.value, a.info);
      const uint64_t vb = strip_code_sym_thumb(b.value, b.info);
      if (va != vb) return va < vb;
      if (a.shndx != b.shndx) return a.shndx < b.shndx;
      if (a.name_hash != b.name_hash) return a.name_hash < b.name_hash;
      const int cmp = strcmp(raw_strs + a.name_off, raw_strs + b.name_off);
      if (cmp != 0) return cmp < 0;
      const int ra = sym_rank(a.info);
      const int rb = sym_rank(b.info);
      if (ra != rb) return ra > rb;
      return a.source_mask < b.source_mask;
    });

    size_t out_idx = 0U;
    for (size_t i = 0U; i != n; ++i) {
      if (out_idx > 0U) {
        CachedSym& prev = raw_syms[out_idx - 1U];
        const CachedSym& cur = raw_syms[i];
        if (strip_code_sym_thumb(prev.value, prev.info) ==
                strip_code_sym_thumb(cur.value, cur.info) &&
            prev.shndx == cur.shndx && prev.name_hash == cur.name_hash &&
            strcmp(raw_strs + prev.name_off, raw_strs + cur.name_off) == 0) {
          if (is_code_sym(prev.info) && is_code_sym(cur.info)) {
            prev.value |= (cur.value & uint64_t{1});
          }
          prev.source_mask |= cur.source_mask;
          if (prev.size == 0U && cur.size != 0U) prev.size = cur.size;
          prev.other |= static_cast<uint8_t>(cur.other & STO_AARCH64_VARIANT_PCS);
          continue;
        }
      }
      raw_syms[out_idx++] = raw_syms[i];
    }
    n = out_idx;
  }

  size_t bucket_count = 0U;
  if (n != 0U) {
    bucket_count = 16U;
    while (bucket_count < n * 2U) bucket_count *= 2U;
  }

  DynBuildBuf clone_idx_buf{};
  for (size_t i = 0U; i != n; ++i) {
    if (!is_code_sym(raw_syms[i].info)) continue;
    const char* nm = raw_strs + raw_syms[i].name_off;
    if (strchr(nm, '.') != nullptr) {
      const uint32_t idx32 = static_cast<uint32_t>(i);
      if (!clone_idx_buf.append(&idx32, sizeof(idx32))) break;
    }
  }
  const size_t clone_count = clone_idx_buf.len / sizeof(uint32_t);
  auto* clone_arr = reinterpret_cast<uint32_t*>(clone_idx_buf.ptr);
  if (clone_count > 1U) {
    std::sort(clone_arr, clone_arr + clone_count, [&](uint32_t ia, uint32_t ib) noexcept {
      const int cmp = strcmp(raw_strs + raw_syms[ia].name_off, raw_strs + raw_syms[ib].name_off);
      if (cmp != 0) return cmp < 0;
      return ia < ib;
    });
  }

  const size_t off_syms = align16(sizeof(CacheBlob));
  const size_t off_pmax = align16(off_syms + (n * sizeof(CachedSym)));
  const size_t off_buckets = align16(off_pmax + (n * sizeof(uint64_t)));
  const size_t off_clones = align16(off_buckets + (bucket_count * sizeof(uint32_t)));
  const size_t off_strs = align16(off_clones + (clone_count * sizeof(uint32_t)));
  const size_t total_raw = off_strs + st.str_buf.len;
  const size_t ps = raw_sys::page_size();
  const size_t map_bytes = (total_raw + ps - 1U) & ~(ps - 1U);

  void* mem = raw_sys::sys_mmap(nullptr, map_bytes, PROT_READ | PROT_WRITE,
                                MAP_PRIVATE | MAP_ANONYMOUS, -1, 0U);
  if (mem == MAP_FAILED) return nullptr;
  arena::apply_arena_vma_naming(mem, map_bytes);

  auto* blob = new (mem) CacheBlob();
  blob->map_bytes = map_bytes;
  blob->generation = generation;
  blob->key = key;
  blob->min_load_vaddr = st.min_load_vaddr;
  blob->have_min_vaddr = st.have_min_vaddr;
  blob->parsed_debugdata = st.parsed_debugdata;
  blob->has_debugdata_section = st.has_debugdata_section;
  blob->sym_count = static_cast<uint32_t>(n);
  blob->bucket_count = static_cast<uint32_t>(bucket_count);
  blob->clone_count = static_cast<uint32_t>(clone_count);
  blob->str_size = static_cast<uint32_t>(st.str_buf.len);
  blob->syms_off = off_syms;
  blob->prefix_max_end_off = off_pmax;
  blob->buckets_off = off_buckets;
  blob->clones_off = off_clones;
  blob->strs_off = off_strs;

  auto* base = static_cast<uint8_t*>(mem);
  if (n != 0U) {
    memcpy(base + off_syms, raw_syms, n * sizeof(CachedSym));
    auto* pmax = reinterpret_cast<uint64_t*>(base + off_pmax);
    uint64_t running_max = 0ULL;
    for (size_t i = 0U; i != n; ++i) {
      if (raw_syms[i].shndx != SHN_ABS && raw_syms[i].size != 0ULL) {
        const uint64_t raw_v = strip_code_sym_thumb(raw_syms[i].value, raw_syms[i].info);
        const uint64_t end_v =
            raw_syms[i].size <= UINT64_MAX - raw_v ? (raw_v + raw_syms[i].size) : UINT64_MAX;
        if (end_v > running_max) running_max = end_v;
      }
      pmax[i] = running_max;
    }
    auto* bkts = reinterpret_cast<uint32_t*>(base + off_buckets);
    const size_t mask = bucket_count - 1U;
    for (size_t i = 0U; i != n; ++i) {
      size_t slot = static_cast<size_t>(raw_syms[i].name_hash) & mask;
      while (bkts[slot] != 0U) slot = (slot + 1U) & mask;
      bkts[slot] = static_cast<uint32_t>(i + 1U);
    }
  }
  if (clone_count != 0U) {
    memcpy(base + off_clones, clone_arr, clone_count * sizeof(uint32_t));
  }
  if (st.str_buf.len != 0U) {
    memcpy(base + off_strs, st.str_buf.ptr, st.str_buf.len);
  }
  return blob;
}

class CacheRegistry {
 public:
  static constexpr size_t kMaxSlots = 16U;
  static constexpr size_t kMaxBudgetBytes = size_t{64U} * 1024U * 1024U;

  [[nodiscard]] ScopedBlobRef get_or_build(const char* raw_path, uint64_t known_slice_offset,
                                           bool have_known_slice_offset, bool want_debugdata,
                                           uint64_t expected_inode, uint32_t expected_dev_major,
                                           uint32_t expected_dev_minor) noexcept {
    if (raw_path == nullptr || raw_path[0] != '/') return {};

    char file_path[1024]{};
    char zip_entry[512]{};
    const char* bang = strstr(raw_path, "!/");
    if (bang != nullptr) {
      const size_t prefix_len = static_cast<size_t>(bang - raw_path);
      const size_t entry_len = strlen(bang + 2U);
      if (prefix_len == 0U || prefix_len >= sizeof(file_path) || entry_len == 0U ||
          entry_len >= sizeof(zip_entry)) {
        return {};
      }
      memcpy(file_path, raw_path, prefix_len);
      file_path[prefix_len] = '\0';
      memcpy(zip_entry, bang + 2U, entry_len + 1U);
    } else {
      const size_t len = strlen(raw_path);
      if (len >= sizeof(file_path)) return {};
      memcpy(file_path, raw_path, len + 1U);
    }

    const int fd = raw_sys::sys_openat_ro(file_path);
    if (fd < 0) return {};
    raw_sys::RawFileIdentity fid{};
    uint64_t full_size = 0ULL;
    if (!raw_sys::sys_fstat_identity(fd, &fid) || !fid.is_reg ||
        !raw_sys::sys_regular_file_size(fd, &full_size) || full_size < sizeof(ElfW(Ehdr))) {
      (void)raw_sys::sys_close(fd);
      return {};
    }

    FileIdentity key{};
    key.inode = fid.ino;
    key.file_size = full_size;
    key.dev_major = fid.dev_major;
    key.dev_minor = fid.dev_minor;
    key.mtime_sec = fid.mtime_sec;
    key.mtime_nsec = fid.mtime_nsec;
    if (expected_inode != 0ULL &&
        (key.inode != expected_inode || key.dev_major != expected_dev_major ||
         key.dev_minor != expected_dev_minor)) {
      (void)raw_sys::sys_close(fd);
      return {};
    }

    bool have_slice_off = have_known_slice_offset;
    uint64_t slice_off = have_known_slice_offset ? known_slice_offset : 0ULL;
    uint64_t slice_len = full_size;
    if (zip_entry[0] != '\0') {
      memcpy(key.zip_entry, zip_entry, sizeof(zip_entry));
    }
    if (have_slice_off) {
      if (slice_off >= full_size) {
        (void)raw_sys::sys_close(fd);
        return {};
      }
      slice_len = full_size - slice_off;
      key.slice_offset = slice_off;
    } else if (zip_entry[0] == '\0') {
      have_slice_off = true;
      key.slice_offset = 0ULL;
    }

    {
      arena::LockGuard<arena::InternalMutex> lock(mutex_);
      for (size_t i = 0U; i != kMaxSlots; ++i) {
        CacheBlob* b = slots_[i].blob;
        if (b == nullptr || !same_file_meta(b->key, key)) continue;
        const bool match = have_slice_off ? (b->key.slice_offset == key.slice_offset)
                                          : (b->key.zip_entry[0] != '\0' &&
                                             strcmp(b->key.zip_entry, key.zip_entry) == 0);
        if (!match) continue;
        if (want_debugdata && b->has_debugdata_section && !b->parsed_debugdata) break;
        if (key.zip_entry[0] != '\0' && b->key.zip_entry[0] == '\0') {
          memcpy(b->key.zip_entry, key.zip_entry, sizeof(b->key.zip_entry));
        }
        slots_[i].lru_tick = ++tick_;
        retain_blob(b);
        (void)raw_sys::sys_close(fd);
        return ScopedBlobRef(b);
      }
    }

    if (!have_slice_off) {
      if (!find_apk_stored_entry(fd, full_size, zip_entry, &slice_off, &slice_len)) {
        (void)raw_sys::sys_close(fd);
        return {};
      }
      key.slice_offset = slice_off;

      arena::LockGuard<arena::InternalMutex> lock(mutex_);
      for (size_t i = 0U; i != kMaxSlots; ++i) {
        CacheBlob* b = slots_[i].blob;
        if (b == nullptr || !same_file_meta(b->key, key) ||
            b->key.slice_offset != key.slice_offset) {
          continue;
        }
        if (want_debugdata && b->has_debugdata_section && !b->parsed_debugdata) break;
        if (b->key.zip_entry[0] == '\0') {
          memcpy(b->key.zip_entry, key.zip_entry, sizeof(b->key.zip_entry));
        }
        slots_[i].lru_tick = ++tick_;
        retain_blob(b);
        (void)raw_sys::sys_close(fd);
        return ScopedBlobRef(b);
      }
    }

    if (zip_entry[0] == '\0') {
      uint8_t magic[4]{};
      if (raw_sys::sys_pread64(fd, magic, 4U, slice_off) != 4 ||
          memcmp(magic, ELFMAG, SELFMAG) != 0) {
        (void)raw_sys::sys_close(fd);
        return {};
      }
    }

    BuilderState builder{};
    collect_syms_from_elf_fd(fd, slice_off, slice_len, want_debugdata, &builder);
    (void)raw_sys::sys_close(fd);

    if (builder.had_transient_failure) {
      return ScopedBlobRef(nullptr);
    }

    CacheBlob* to_release[kMaxSlots]{};
    size_t rel_count = 0U;
    CacheBlob* built = nullptr;
    {
      arena::LockGuard<arena::InternalMutex> lock(mutex_);
      for (size_t i = 0U; i != kMaxSlots; ++i) {
        CacheBlob* b = slots_[i].blob;
        if (b == nullptr || !same_key(b->key, key)) continue;
        if (!want_debugdata || !b->has_debugdata_section || b->parsed_debugdata) {
          slots_[i].lru_tick = ++tick_;
          retain_blob(b);
          return ScopedBlobRef(b);
        }
      }

      built = finalize_cache_blob(builder, key, next_generation_++);
      if (built != nullptr) {
        for (size_t i = 0U; i != kMaxSlots; ++i) {
          CacheBlob* b = slots_[i].blob;
          if (b == nullptr || !same_key(b->key, key)) continue;
          to_release[rel_count++] = b;
          total_bytes_ -= b->map_bytes;
          slots_[i] = {};
        }
        while (built->map_bytes <= kMaxBudgetBytes &&
               total_bytes_ + built->map_bytes > kMaxBudgetBytes) {
          const size_t victim = pick_lru_slot_locked();
          if (victim == kMaxSlots || slots_[victim].blob == nullptr) break;
          to_release[rel_count++] = slots_[victim].blob;
          total_bytes_ -= slots_[victim].blob->map_bytes;
          slots_[victim] = {};
        }

        size_t dst = kMaxSlots;
        for (size_t i = 0U; i != kMaxSlots; ++i) {
          if (slots_[i].blob == nullptr) {
            dst = i;
            break;
          }
        }
        if (dst == kMaxSlots && built->map_bytes <= kMaxBudgetBytes) {
          dst = pick_lru_slot_locked();
          if (dst < kMaxSlots && slots_[dst].blob != nullptr) {
            to_release[rel_count++] = slots_[dst].blob;
            total_bytes_ -= slots_[dst].blob->map_bytes;
            slots_[dst] = {};
          }
        }
        if (dst < kMaxSlots && total_bytes_ + built->map_bytes <= kMaxBudgetBytes) {
          retain_blob(built);
          slots_[dst].blob = built;
          slots_[dst].lru_tick = ++tick_;
          total_bytes_ += built->map_bytes;
        }
      }
    }

    for (size_t i = 0U; i != rel_count; ++i) release_blob(to_release[i]);
    return ScopedBlobRef(built);
  }

  void invalidate_inode(uint32_t dev_major, uint32_t dev_minor, uint64_t inode) noexcept {
    if (inode == 0ULL) return;
    CacheBlob* to_release[kMaxSlots]{};
    size_t rel_count = 0U;
    {
      arena::LockGuard<arena::InternalMutex> lock(mutex_);
      for (size_t i = 0U; i != kMaxSlots; ++i) {
        CacheBlob* b = slots_[i].blob;
        if (b == nullptr) continue;
        if (b->key.inode == inode && b->key.dev_major == dev_major &&
            b->key.dev_minor == dev_minor) {
          to_release[rel_count++] = b;
          total_bytes_ -= b->map_bytes;
          slots_[i] = {};
        }
      }
    }
    for (size_t i = 0U; i != rel_count; ++i) release_blob(to_release[i]);
  }

  void flush_all() noexcept {
    CacheBlob* to_release[kMaxSlots]{};
    size_t rel_count = 0U;
    {
      arena::LockGuard<arena::InternalMutex> lock(mutex_);
      for (size_t i = 0U; i != kMaxSlots; ++i) {
        if (slots_[i].blob != nullptr) {
          to_release[rel_count++] = slots_[i].blob;
          slots_[i] = {};
        }
      }
      total_bytes_ = 0U;
    }
    for (size_t i = 0U; i != rel_count; ++i) release_blob(to_release[i]);
  }

  void enumerate_mappings(EnumerateMappingsFn visit, void* ctx) noexcept {
    if (visit == nullptr) return;
    arena::LockGuard<arena::InternalMutex> lock(mutex_);
    for (size_t i = 0U; i != kMaxSlots; ++i) {
      const CacheBlob* b = slots_[i].blob;
      if (b == nullptr) continue;
      visit(
          arena::OwnedMappingSnapshot{reinterpret_cast<uintptr_t>(b), b->map_bytes, b->generation},
          ctx);
    }
  }

  void sanitize_after_fork_child() noexcept {
    if (mutex_.is_locked()) {
      for (size_t i = 0U; i != kMaxSlots; ++i) slots_[i] = {};
      total_bytes_ = 0U;
    }
    mutex_.reset_after_fork();
  }

 private:
  struct Slot {
    CacheBlob* blob = nullptr;
    uint64_t lru_tick = 0;
  };

  [[nodiscard]] static bool same_file_meta(const FileIdentity& a, const FileIdentity& b) noexcept {
    return a.inode != 0ULL && a.inode == b.inode && a.dev_major == b.dev_major &&
           a.dev_minor == b.dev_minor && a.file_size == b.file_size && a.mtime_sec == b.mtime_sec &&
           a.mtime_nsec == b.mtime_nsec;
  }

  [[nodiscard]] static bool same_key(const FileIdentity& a, const FileIdentity& b) noexcept {
    return same_file_meta(a, b) && a.slice_offset == b.slice_offset;
  }

  [[nodiscard]] size_t pick_lru_slot_locked() const noexcept {
    size_t best = kMaxSlots;
    uint64_t min_tick = UINT64_MAX;
    for (size_t i = 0U; i != kMaxSlots; ++i) {
      if (slots_[i].blob != nullptr && slots_[i].lru_tick < min_tick) {
        min_tick = slots_[i].lru_tick;
        best = i;
      }
    }
    return best;
  }

  arena::InternalMutex mutex_{};
  Slot slots_[kMaxSlots]{};
  size_t total_bytes_ = 0U;
  uint64_t tick_ = 0U;
  uint64_t next_generation_ = 0x10000000ULL;
};

static_assert(std::is_trivially_destructible_v<CacheRegistry>,
              "CacheRegistry must remain trivially destructible");

CacheRegistry g_cache_registry{};

}  // namespace

bool find_apk_stored_entry(int apk_fd, uint64_t apk_size, const char* entry_name,
                           uint64_t* offset_out, uint64_t* size_out) noexcept {
  if (apk_fd < 0 || entry_name == nullptr || apk_size < 22ULL) return false;
  const size_t entry_len = strlen(entry_name);
  if (entry_len == 0U || entry_len > 1024U) return false;

  const size_t tail_len = apk_size < 65557ULL ? static_cast<size_t>(apk_size) : 65557U;
  const uint64_t tail_off = apk_size - tail_len;
  const size_t ps = raw_sys::page_size();
  const size_t map_bytes = (tail_len + ps - 1U) & ~(ps - 1U);
  void* buf_mem = raw_sys::sys_mmap(nullptr, map_bytes, PROT_READ | PROT_WRITE,
                                    MAP_PRIVATE | MAP_ANONYMOUS, -1, 0U);
  if (buf_mem == MAP_FAILED) return false;
  auto* tail = static_cast<uint8_t*>(buf_mem);

  bool found = false;
  if (raw_sys::sys_pread64_exact(apk_fd, tail, tail_len, tail_off)) {
    size_t eocd_pos = tail_len;
    for (size_t i = tail_len - 22U;; --i) {
      if (read_u32_le(tail + i) == 0x06054b50U) {
        const uint16_t eocd_comment = read_u16_le(tail + i + 20U);
        if (i + 22U + eocd_comment == tail_len) {
          eocd_pos = i;
          break;
        }
      }
      if (i == 0U) break;
    }
    if (eocd_pos < tail_len) {
      uint64_t cd_size = read_u32_le(tail + eocd_pos + 12U);
      uint64_t cd_off = read_u32_le(tail + eocd_pos + 16U);
      if ((cd_size == 0xffffffffULL || cd_off == 0xffffffffULL) && eocd_pos >= 20U) {
        const uint8_t* loc = tail + (eocd_pos - 20U);
        if (read_u32_le(loc) == 0x07064b50U) {
          const uint64_t z64_off = read_u64_le(loc + 8U);
          uint8_t z64[56]{};
          if (z64_off <= apk_size && apk_size - z64_off >= sizeof(z64) &&
              raw_sys::sys_pread64_exact(apk_fd, z64, sizeof(z64), z64_off) &&
              read_u32_le(z64) == 0x06064b50U) {
            cd_size = read_u64_le(z64 + 40U);
            cd_off = read_u64_le(z64 + 48U);
          }
        }
      }
      if (cd_size > 0ULL && cd_size <= 16ULL * 1024ULL * 1024ULL && cd_off <= apk_size &&
          cd_size <= apk_size - cd_off) {
        const size_t cd_size_sz = static_cast<size_t>(cd_size);
        const size_t cd_map_bytes = (cd_size_sz + ps - 1U) & ~(ps - 1U);
        void* cd_mem = raw_sys::sys_mmap(nullptr, cd_map_bytes, PROT_READ | PROT_WRITE,
                                         MAP_PRIVATE | MAP_ANONYMOUS, -1, 0U);
        if (cd_mem != MAP_FAILED) {
          auto* cd = static_cast<uint8_t*>(cd_mem);
          if (raw_sys::sys_pread64_exact(apk_fd, cd, cd_size_sz, cd_off)) {
            size_t pos = 0U;
            while (pos + 46U <= cd_size_sz) {
              if (read_u32_le(cd + pos) != 0x02014b50U) break;
              const uint16_t method = read_u16_le(cd + pos + 10U);
              uint64_t comp_sz = read_u32_le(cd + pos + 20U);
              uint64_t uncomp_sz = read_u32_le(cd + pos + 24U);
              const uint16_t fname_len = read_u16_le(cd + pos + 28U);
              const uint16_t extra_len = read_u16_le(cd + pos + 30U);
              const uint16_t comment_len = read_u16_le(cd + pos + 32U);
              uint64_t lfh_off = read_u32_le(cd + pos + 42U);
              const size_t rec_len = 46U + fname_len + extra_len + comment_len;
              if (pos + rec_len > cd_size_sz) break;
              if (fname_len == entry_len && memcmp(cd + pos + 46U, entry_name, entry_len) == 0) {
                if (uncomp_sz == 0xffffffffULL || comp_sz == 0xffffffffULL ||
                    lfh_off == 0xffffffffULL) {
                  const uint8_t* ex = cd + pos + 46U + fname_len;
                  size_t ep = 0U;
                  while (ep + 4U <= extra_len) {
                    const uint16_t eid = read_u16_le(ex + ep);
                    const uint16_t esz = read_u16_le(ex + ep + 2U);
                    ep += 4U;
                    if (esz > extra_len - ep) break;
                    if (eid == 0x0001U) {
                      size_t zp = 0U;
                      if (uncomp_sz == 0xffffffffULL && zp + 8U <= esz) {
                        uncomp_sz = read_u64_le(ex + ep + zp);
                        zp += 8U;
                      }
                      if (comp_sz == 0xffffffffULL && zp + 8U <= esz) {
                        comp_sz = read_u64_le(ex + ep + zp);
                        zp += 8U;
                      }
                      if (lfh_off == 0xffffffffULL && zp + 8U <= esz) {
                        lfh_off = read_u64_le(ex + ep + zp);
                      }
                      break;
                    }
                    ep += esz;
                  }
                }
                if (method == 0U && comp_sz == uncomp_sz && comp_sz >= sizeof(ElfW(Ehdr)) &&
                    uncomp_sz != 0xffffffffULL && lfh_off != 0xffffffffULL) {
                  uint8_t lfh[30]{};
                  if (lfh_off <= apk_size && apk_size - lfh_off >= 30ULL &&
                      raw_sys::sys_pread64_exact(apk_fd, lfh, 30U, lfh_off) &&
                      read_u32_le(lfh) == 0x04034b50U) {
                    const uint16_t l_name = read_u16_le(lfh + 26U);
                    const uint16_t l_extra = read_u16_le(lfh + 28U);
                    const uint64_t hdr_bytes = 30ULL + l_name + l_extra;
                    if (hdr_bytes <= apk_size - lfh_off) {
                      const uint64_t data_off = lfh_off + hdr_bytes;
                      if (uncomp_sz <= apk_size - data_off) {
                        *offset_out = data_off;
                        *size_out = uncomp_sz;
                        found = true;
                      }
                    }
                  }
                }
                break;
              }
              pos += rec_len;
            }
          }
          (void)raw_sys::sys_munmap(cd_mem, cd_map_bytes);
        }
      }
    }
  }
  (void)raw_sys::sys_munmap(buf_mem, map_bytes);
  return found;
}

void retain_blob(CacheBlob* blob) noexcept {
  if (blob != nullptr) blob->refs.fetch_add(1U, std::memory_order_relaxed);
}

void release_blob(CacheBlob* blob) noexcept {
  if (blob != nullptr && blob->refs.fetch_sub(1U, std::memory_order_acq_rel) == 1U) {
    (void)raw_sys::sys_munmap(blob, blob->map_bytes);
  }
}

ScopedFileWindow::~ScopedFileWindow() {
  if (map_base != MAP_FAILED && map_len != 0U) {
    (void)raw_sys::sys_munmap(map_base, map_len);
  }
}

bool ScopedFileWindow::map(int fd, uint64_t abs_offset, uint64_t byte_len) noexcept {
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
  void* mem = raw_sys::sys_mmap(nullptr, total, PROT_READ, MAP_PRIVATE, fd, page_off);
  if (mem == MAP_FAILED) return false;
  map_base = mem;
  map_len = total;
  ptr = static_cast<const uint8_t*>(mem) + intra;
  size = static_cast<size_t>(byte_len);
  return true;
}

void enumerate_cached_mappings_raw(EnumerateMappingsFn visit, void* ctx) noexcept {
  g_cache_registry.enumerate_mappings(visit, ctx);
}

}  // namespace detail

void sanitize_after_fork_child() noexcept { detail::g_cache_registry.sanitize_after_fork_child(); }

ScopedBlobRef acquire_cached_elf(const char* raw_path, uint64_t known_slice_offset,
                                 bool have_known_slice_offset, bool want_debugdata,
                                 uint64_t expected_inode, uint32_t expected_dev_major,
                                 uint32_t expected_dev_minor) noexcept {
  return detail::g_cache_registry.get_or_build(
      raw_path, known_slice_offset, have_known_slice_offset, want_debugdata, expected_inode,
      expected_dev_major, expected_dev_minor);
}

void invalidate_cached_inode(uint32_t dev_major, uint32_t dev_minor, uint64_t inode) noexcept {
  detail::g_cache_registry.invalidate_inode(dev_major, dev_minor, inode);
}

void flush_all_cached_elfs() noexcept { detail::g_cache_registry.flush_all(); }

bool lookup_symbol_in_blob(const CacheBlob& blob, const char* sym_name, uint8_t allowed_sources,
                           bool allow_clone_suffix, ElfW(Sym) * sym_out) noexcept {
  if (sym_name == nullptr || sym_name[0] == '\0' || blob.sym_count == 0U || allowed_sources == 0U) {
    return false;
  }

  const CachedSym* syms = blob.syms();
  const uint32_t* buckets = blob.buckets();
  const char* strs = blob.strs();
  const uint32_t h = hash_name_fnv1a_32(sym_name);
  const size_t mask = blob.bucket_count - 1U;

  bool found = false;
  int best_rank = 0;
  uint8_t best_src_prio = 0U;
  const CachedSym* best = nullptr;

  if (blob.bucket_count != 0U) {
    size_t slot = static_cast<size_t>(h) & mask;
    for (size_t step = 0U; step != blob.bucket_count; ++step) {
      const uint32_t raw_idx = buckets[slot];
      if (raw_idx == 0U) break;
      const CachedSym& cand = syms[raw_idx - 1U];
      if (cand.name_hash == h && (cand.source_mask & allowed_sources) != 0U) {
        const int rank = sym_rank(cand.info);
        const uint8_t src_prio =
            (cand.source_mask & allowed_sources & kSourceSymtab) != 0U ? 2U : 1U;
        if (rank > 0 && (rank > best_rank || (rank == best_rank && src_prio > best_src_prio)) &&
            strcmp(strs + cand.name_off, sym_name) == 0) {
          best = &cand;
          best_rank = rank;
          best_src_prio = src_prio;
          found = true;
          if (best_rank == 6 && best_src_prio == 2U) break;
        }
      }
      slot = (slot + 1U) & mask;
    }
  }

  if (!found && allow_clone_suffix && blob.clone_count != 0U) {
    const uint32_t* clones = blob.clones();
    const size_t want_len = strlen(sym_name);
    size_t lo = 0U;
    size_t hi = blob.clone_count;
    while (lo < hi) {
      const size_t mid = lo + ((hi - lo) / 2U);
      const char* mname = strs + syms[clones[mid]].name_off;
      if (strcmp(mname, sym_name) < 0)
        lo = mid + 1U;
      else
        hi = mid;
    }
    for (size_t k = lo; k < blob.clone_count; ++k) {
      const CachedSym& cand = syms[clones[k]];
      const char* cname = strs + cand.name_off;
      if (strncmp(cname, sym_name, want_len) != 0) break;
      if ((cand.source_mask & allowed_sources) == 0U || !is_code_sym(cand.info)) continue;
      if (!is_safe_clone_suffix(cname + want_len)) continue;
      const int rank = sym_rank(cand.info);
      const uint8_t src_prio = (cand.source_mask & allowed_sources & kSourceSymtab) != 0U ? 2U : 1U;
      const bool better = best == nullptr || rank > best_rank ||
                          (rank == best_rank && src_prio > best_src_prio) ||
                          (rank == best_rank && src_prio == best_src_prio &&
                           (cand.size > 0U && best->size == 0U)) ||
                          (rank == best_rank && src_prio == best_src_prio &&
                           (cand.size > 0U) == (best->size > 0U) &&
                           strip_code_sym_thumb(cand.value, cand.info) <
                               strip_code_sym_thumb(best->value, best->info));
      if (better) {
        best = &cand;
        best_rank = rank;
        best_src_prio = src_prio;
        found = true;
      }
    }
  }

  if (!found || best == nullptr) return false;
  if (sym_out != nullptr) {
    *sym_out = {};
    sym_out->st_value = static_cast<ElfW(Addr)>(best->value);
    sym_out->st_size = static_cast<ElfW(Xword)>(best->size);
    sym_out->st_info = best->info;
    sym_out->st_other = best->other;
    sym_out->st_shndx = best->shndx;
  }
  return true;
}

void query_bounds_in_blob(const CacheBlob& blob, uintptr_t load_bias, uintptr_t target_addr,
                          size_t* exact_size, size_t* next_gap, bool* variant_pcs_out,
                          uintptr_t* containing_start_out) noexcept {
  if (blob.sym_count == 0U || exact_size == nullptr || next_gap == nullptr) {
    return;
  }
  const uint64_t rel_target =
      static_cast<uint64_t>(static_cast<uintptr_t>(target_addr - load_bias));
  const CachedSym* syms = blob.syms();
  const uint64_t* pmax = blob.prefix_max_end();
  const size_t n = blob.sym_count;

  size_t lo = 0U;
  size_t hi = n;
  while (lo < hi) {
    const size_t mid = lo + ((hi - lo) / 2U);
    if (strip_code_sym_thumb(syms[mid].value, syms[mid].info) <= rel_target)
      lo = mid + 1U;
    else
      hi = mid;
  }

  for (size_t j = lo; j < n; ++j) {
    const CachedSym& s = syms[j];
    if (!is_code_sym(s.info) || s.shndx == SHN_ABS) continue;
    const uint64_t rv = strip_code_sym_thumb(s.value, s.info);
    if (rv > rel_target) {
      const uint64_t diff = rv - rel_target;
      if (diff < *next_gap) *next_gap = static_cast<size_t>(diff);
      break;
    }
  }

  for (size_t i = lo; i != 0U; --i) {
    const size_t idx = i - 1U;
    if (pmax[idx] <= rel_target &&
        strip_code_sym_thumb(syms[idx].value, syms[idx].info) < rel_target) {
      break;
    }
    const CachedSym& s = syms[idx];
    if (!is_code_sym(s.info) || s.shndx == SHN_ABS) continue;
    const uint64_t rv = strip_code_sym_thumb(s.value, s.info);
    if (rv == rel_target) {
      if (variant_pcs_out != nullptr && (s.other & STO_AARCH64_VARIANT_PCS) != 0U) {
        *variant_pcs_out = true;
      }
      if (s.size != 0ULL && s.size <= SIZE_MAX) {
        const size_t sz = static_cast<size_t>(s.size);
        *exact_size = *exact_size == 0U ? sz : std::min(sz, *exact_size);
      }
    } else if (rv < rel_target && s.size != 0ULL && s.size <= UINT64_MAX - rv &&
               rel_target < rv + s.size) {
      const uint64_t rem = (rv + s.size) - rel_target;
      if (rem < *next_gap) *next_gap = static_cast<size_t>(rem);
      if (containing_start_out != nullptr) {
        const uintptr_t sym_start = load_bias + static_cast<uintptr_t>(rv);
        if (sym_start > *containing_start_out) *containing_start_out = sym_start;
      }
    }
  }
}

}  // namespace yukiihook::sym_cache

#pragma GCC visibility pop
