// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Rouyashiki <https://rouyashiki.org>

#include <cassert>
#include <cstddef>
#include <cstring>

#include "elf_cache_faults.hpp"
#include "internal/bounds.hpp"
#include "internal/elf_sym.hpp"
#include "internal/sym_cache.hpp"

namespace {
bool mock_zero_inode_vma = false;
uintptr_t mock_zero_inode_begin = 0U;
uintptr_t mock_zero_inode_end = 0U;
const char* mock_zero_inode_path = nullptr;
}  // namespace

// Synthetic read-only data has no associated process mapping. Keep even the
// optional identity check offline while retaining the real ELF range checks.
namespace yukiihook::elf_sym::bounds_detail {
using namespace ::yukiihook::bounds_detail;
bool query_covering_vma(uintptr_t addr, ParsedVma* out) noexcept {
  if (mock_zero_inode_vma && out != nullptr && mock_zero_inode_path != nullptr &&
      addr >= mock_zero_inode_begin && addr < mock_zero_inode_end) {
    out->reset_fields();
    out->begin = mock_zero_inode_begin;
    out->end = mock_zero_inode_end;
    const size_t len = std::strlen(mock_zero_inode_path);
    if (len < sizeof(out->path)) std::memcpy(out->path, mock_zero_inode_path, len + 1U);
    return true;
  }
  return false;
}
bool exec_addr_readable(uintptr_t, size_t) noexcept { return false; }
#if defined(__aarch64__)
bool readable_mapping_without_mte_range(uintptr_t, uintptr_t*, uintptr_t*, bool*) noexcept {
  return false;
}
#endif
}  // namespace yukiihook::elf_sym::bounds_detail

#include "elf/elf_sym.cpp"  // NOLINT(bugprone-suspicious-include)

namespace {
namespace elf = yukiihook::elf_sym;
using elf::EnumerationResult;

static_assert(elf::enumeration_status(EnumerationResult::kComplete) == YUKIIHOOK_C_SUCCESS);
static_assert(elf::enumeration_status(EnumerationResult::kStopped) == YUKIIHOOK_C_SUCCESS);
static_assert(elf::enumeration_status(EnumerationResult::kOutOfMemory) ==
              YUKIIHOOK_C_OUT_OF_MEMORY);

// Match the ordinary symbols in elf_cache.py, including the dot in name #2.
constexpr size_t kLengths[] = {1023U, 1024U, 1300U, 4096U};
constexpr size_t kCount = sizeof(kLengths) / sizeof(kLengths[0]);
constexpr uint64_t kToken = 42U;

struct Visits {
  uintptr_t bias;
  const char* version;
  size_t stop_after;
  size_t seen = 0;
};

int visit(const yukiihook_c_symbol_info* info, const char* name, const char* version,
          void* data) noexcept {
  auto& visits = *static_cast<Visits*>(data);
  const size_t i = visits.seen++;
  assert(i < kCount);
  assert(info && info->struct_size == sizeof(*info) && info->instance_token == kToken);
  assert(info->sym_type == STT_FUNC && info->symbol_size == i + 1U);
  assert(info->load_bias == visits.bias);
  assert(reinterpret_cast<uintptr_t>(info->address) == visits.bias + 0x100U + i * 32U);
  const char* expected_version = visits.version && i % 2 == 1 ? visits.version : "";
  assert(name && version && std::strcmp(version, expected_version) == 0);
  for (size_t j = 0; j < kLengths[i]; ++j) {
    const char expected = i == 1 && j == 1 ? '.' : static_cast<char>('a' + i);
    assert(name[j] == expected);
  }
  assert(name[kLengths[i]] == '\0');
  return visits.seen == visits.stop_after;
}

void check_cleanup() {
  assert(cache_io::descriptors == 0 && cache_io::mappings == 0 && cache_io::bytes == 0);
}

template <typename Enumerate>
void check_stream(uintptr_t bias, uint32_t flags, Enumerate enumerate,
                  const char* version = nullptr) {
  const bool cached = (flags & YUKIIHOOK_C_RESOLVE_NO_CACHE) == 0;
  auto run = [&](size_t fail_at, size_t stop_after, bool keep_cache = false) {
    cache_io::attempts = 0;
    cache_io::fail_at = fail_at;
    cache_io::failed_allocation = false;
    Visits visits{bias, version, stop_after};
    const auto result = enumerate(flags, &visits);
    cache_io::fail_at = 0;
    if (keep_cache) {
      assert(cache_io::descriptors == 0 && cache_io::mappings != 0 && cache_io::bytes != 0);
    } else {
#if YUKIIHOOK_TEST_ELF_FILES
      if (cached) yukiihook::sym_cache::flush_all_cached_elfs();
#endif
      check_cleanup();
    }
    if (fail_at != 0) {
      assert(cache_io::attempts >= fail_at);
      if (cache_io::failed_allocation) {
        assert(result == EnumerationResult::kOutOfMemory && visits.seen < kCount);
      } else {
        // An unavailable file mapping permits a fresh uncached read.
        assert(result == EnumerationResult::kComplete && visits.seen == (cached ? kCount : 0));
      }
    } else if (stop_after != 0) {
      assert(result == EnumerationResult::kStopped && visits.seen == stop_after);
    } else {
      assert(result == EnumerationResult::kComplete && visits.seen == kCount);
    }
  };
  run(0, 0, cached);
  const size_t attempts = cache_io::attempts;
  run(0, 2);
  if (cached) assert(cache_io::attempts < attempts);
  for (size_t i = 1; i <= attempts; ++i) {
    run(i, 0);
    if (!cache_io::failed_allocation) {
      cache_io::file_oom = true;
      run(i, 0);
      cache_io::file_oom = false;
    }
    run(0, 0);
  }
}

#if YUKIIHOOK_TEST_ELF_FILES
void check_file(const char* path, uint32_t source) {
  const unsigned char data[512]{};
  ElfW(Phdr) ph{};
  ph.p_type = PT_LOAD;
  ph.p_flags = PF_R;
  ph.p_memsz = sizeof(data);
  const auto bias = reinterpret_cast<uintptr_t>(data);
  cache_io::reads = 0;
  auto enumerate = [&](uint32_t flags, Visits* visits) {
    return elf::enumerate_in_loaded_image(bias, &ph, 1, kToken, path, flags, visit, visits);
  };
  check_stream(bias, source | YUKIIHOOK_C_RESOLVE_NO_CACHE, enumerate);
  assert(cache_io::reads != 0 && cache_io::attempts > 1U);
  check_stream(bias, source, enumerate);
}

void check_zero_inode_file(const char* path) {
  const unsigned char data[512]{};
  ElfW(Phdr) ph{};
  ph.p_type = PT_LOAD;
  ph.p_flags = PF_R;
  ph.p_memsz = sizeof(data);
  const auto bias = reinterpret_cast<uintptr_t>(data);
  mock_zero_inode_begin = bias;
  mock_zero_inode_end = bias + sizeof(data);
  mock_zero_inode_path = path;
  mock_zero_inode_vma = true;
  char long_sym[4097];
  std::memset(long_sym, 'd', 4096U);
  long_sym[4096U] = '\0';
  elf::ResolvedSymbol resolved{};
  const bool found = elf::resolve_in_loaded_image(
      bias, &ph, 1U, path, long_sym, nullptr,
      YUKIIHOOK_C_RESOLVE_SYMTAB | YUKIIHOOK_C_RESOLVE_NO_CACHE, &resolved);
  assert(found && resolved.address == reinterpret_cast<void*>(bias + 0x160U));
  elf::detail::BestAddressMatch match{};
  elf::detail::resolve_address_in_phdrs(bias + 0x160U, bias, &ph, 1U, path,
                                        YUKIIHOOK_C_RESOLVE_SYMTAB | YUKIIHOOK_C_RESOLVE_NO_CACHE,
                                        &match);
  assert(match.tier == 3 && match.sym_raw == bias + 0x160U &&
         std::strncmp(match.name, "dddd", 4U) == 0);
  check_cleanup();

  cache_io::zero_inode = true;
  resolved = {};
  assert(elf::resolve_in_loaded_image(bias, &ph, 1U, path, long_sym, nullptr,
                                      YUKIIHOOK_C_RESOLVE_SYMTAB, &resolved) &&
         resolved.address == reinterpret_cast<void*>(bias + 0x160U));
  check_cleanup();
  match = {};
  elf::detail::resolve_address_in_phdrs(bias + 0x160U, bias, &ph, 1U, path,
                                        YUKIIHOOK_C_RESOLVE_SYMTAB, &match);
  cache_io::zero_inode = false;
  mock_zero_inode_vma = false;
  assert(match.tier == 3 && match.sym_raw == bias + 0x160U &&
         std::strncmp(match.name, "dddd", 4U) == 0);
  check_cleanup();
}

void check_long_dynsym_resolution() {
  constexpr size_t kBaseLen = 1030U;
  constexpr char kSuffix[] = ".llvm.0";
  constexpr size_t kFullLen = kBaseLen + sizeof(kSuffix) - 1U;
  struct Image {
    ElfW(Dyn) dynamic[5];
    ElfW(Sym) symbols[2];
    uint32_t hash[5];
    char strings[kFullLen + 2U];
  };
  Image image{};
  image.dynamic[0] = {DT_SYMTAB, {offsetof(Image, symbols)}};
  image.dynamic[1] = {DT_STRTAB, {offsetof(Image, strings)}};
  image.dynamic[2] = {DT_STRSZ, {sizeof(image.strings)}};
  image.dynamic[3] = {DT_HASH, {offsetof(Image, hash)}};
  image.hash[0] = 1U;
  image.hash[1] = 2U;
  image.hash[2] = 1U;
  image.hash[4] = 1U;
  std::memset(image.strings + 1U, 'c', kBaseLen);
  std::memcpy(image.strings + 1U + kBaseLen, kSuffix, sizeof(kSuffix));
  image.symbols[1].st_name = 1U;
  image.symbols[1].st_info = ELF32_ST_INFO(STB_GLOBAL, STT_FUNC);
  image.symbols[1].st_shndx = 1U;
  image.symbols[1].st_value = 0x200U;
  image.symbols[1].st_size = 16U;
  ElfW(Phdr) ph[2]{};
  ph[0].p_type = PT_LOAD;
  ph[0].p_flags = PF_R;
  ph[0].p_memsz = sizeof(image);
  ph[1].p_type = PT_DYNAMIC;
  ph[1].p_memsz = sizeof(image.dynamic);
  const auto bias = reinterpret_cast<uintptr_t>(&image);
  char base_name[kBaseLen + 1U];
  std::memset(base_name, 'c', kBaseLen);
  base_name[kBaseLen] = '\0';
  elf::ResolvedSymbol resolved{};
  const bool found = elf::resolve_in_loaded_image(bias, ph, 2U, "synthetic", base_name, nullptr,
                                                  YUKIIHOOK_C_RESOLVE_DYNSYM |
                                                      YUKIIHOOK_C_RESOLVE_ALLOW_CLONE_SUFFIX |
                                                      YUKIIHOOK_C_RESOLVE_NO_CACHE,
                                                  &resolved);
  assert(found && resolved.address == reinterpret_cast<void*>(bias + 0x200U));
  elf::detail::BestAddressMatch match{};
  elf::detail::resolve_address_in_phdrs(bias + 0x200U, bias, ph, 2U, "synthetic",
                                        YUKIIHOOK_C_RESOLVE_DYNSYM | YUKIIHOOK_C_RESOLVE_NO_CACHE,
                                        &match);
  const size_t nlen = std::strlen(match.name);
  assert(match.tier == 3 && match.sym_raw == bias + 0x200U && nlen == sizeof(match.name) - 1U &&
         std::strncmp(match.name, base_name, nlen) == 0);
}
#endif

void check_dynsym([[maybe_unused]] const char* file) {
  struct Image {
    ElfW(Dyn) dynamic[8];
    ElfW(Sym) symbols[kCount + 2];
    ElfW(Half) versions[kCount + 2];
    ElfW(Verdef) definition;
    ElfW(Verdaux) auxiliary;
    // SysV hash header, one bucket and one chain per symbol.
    uint32_t hash[3 + kCount + 2];
    char strings[16384];
  };
  Image image{};
  image.dynamic[0] = {DT_SYMTAB, {offsetof(Image, symbols)}};
  image.dynamic[1] = {DT_STRTAB, {offsetof(Image, strings)}};
  image.dynamic[2] = {DT_HASH, {offsetof(Image, hash)}};
  image.dynamic[3] = {DT_VERSYM, {offsetof(Image, versions)}};
  image.dynamic[4] = {DT_VERDEF, {offsetof(Image, definition)}};
  image.dynamic[5] = {DT_VERDEFNUM, {1}};
  image.definition.vd_version = VER_DEF_CURRENT;
  image.definition.vd_ndx = 2;
  image.definition.vd_cnt = 1;
  image.definition.vd_aux = offsetof(Image, auxiliary) - offsetof(Image, definition);
  image.auxiliary.vda_name = 1;
  char version[4097]{};
  image.hash[0] = 1;
  image.hash[1] = kCount + 2;
  image.hash[2] = 1;
  size_t offset = 1 + sizeof(version);
  for (size_t i = 0; i <= kCount; ++i) {
    image.versions[i + 1] = 1 + i % 2;
    auto& sym = image.symbols[i + 1];
    sym.st_name = offset;
    sym.st_info = ELF32_ST_INFO(STB_GLOBAL, STT_FUNC);
    sym.st_shndx = 1;
    sym.st_value = 0x100U + i * 32U;
    sym.st_size = i + 1U;
    if (i == kCount) break;
    image.hash[4 + i] = i + 2;
    assert(offset + kLengths[i] + 1 + sizeof("bad") <= sizeof(image.strings));
    std::memset(image.strings + offset, static_cast<int>('a' + i), kLengths[i]);
    if (i == 1) image.strings[offset + 1] = '.';
    offset += kLengths[i] + 1;
  }
  // The zero padding after DT_STRSZ must not terminate the last entry.
  std::memcpy(image.strings + offset, "bad", 3);
  image.dynamic[6] = {DT_STRSZ, {offset + 3}};
  ElfW(Phdr) ph[2]{};
  ph[0].p_type = PT_LOAD;
  ph[0].p_flags = PF_R;
  ph[0].p_memsz = sizeof(image);
  ph[1].p_type = PT_DYNAMIC;
  ph[1].p_memsz = sizeof(image.dynamic);
  const auto bias = reinterpret_cast<uintptr_t>(&image);
  cache_io::reads = 0;
  for (size_t length : {2U, 63U, 64U, 4096U}) {
    // Mapping-symbol filtering applies to names only, even for a version named "$d".
    std::memset(version, 'v', length);
    version[0] = '$';
    version[1] = 'd';
    version[length] = '\0';
    std::memcpy(image.strings + 1, version, length + 1);
    check_stream(
        bias, YUKIIHOOK_C_RESOLVE_DYNSYM | YUKIIHOOK_C_RESOLVE_NO_CACHE,
        [&](uint32_t flags, Visits* visits) {
          return elf::enumerate_dynsym_in_image(bias, ph, 2, kToken, "synthetic", flags, visit,
                                                visits);
        },
        version);
  }
  assert(cache_io::reads == 0);
#if YUKIIHOOK_TEST_ELF_FILES
  // Object section metadata may need a separate file window. Reject a
  // failed allocation before delivering any entries from this batch.
  image.symbols[1].st_info = ELF32_ST_INFO(STB_GLOBAL, STT_OBJECT);
  cache_io::attempts = 0;
  cache_io::failed_allocation = false;
  cache_io::file_oom = true;
  cache_io::fail_at = 1;
  Visits visits{bias, version, 0};
  const auto result = elf::enumerate_in_loaded_image(
      bias, ph, 2, kToken, file, YUKIIHOOK_C_RESOLVE_DYNSYM | YUKIIHOOK_C_RESOLVE_NO_CACHE, visit,
      &visits);
  cache_io::fail_at = 0;
  cache_io::file_oom = false;
  assert(cache_io::reads && cache_io::failed_allocation && visits.seen == 0);
  assert(result == EnumerationResult::kOutOfMemory);
  check_cleanup();
#endif
}

void check_dedup_growth() {
  using Table = elf::detail::SymDedupTable;
  using Result = Table::InsertResult;
  constexpr size_t kThreshold = 4096U * 3U / 4U;
  cache_io::attempts = 0;
  cache_io::failed_allocation = false;
  {
    Table table;
    assert(table.insert(0U, "zero") == Result::kInserted);
    assert(table.insert(0U, "zero") == Result::kDuplicate);
    for (size_t i = 1; i <= kThreshold - 1U; ++i) {
      assert(table.insert(i, "entry") == Result::kInserted);
    }
    const size_t bytes = cache_io::bytes;
    assert(cache_io::attempts == 1 && cache_io::mappings == 1 && bytes != 0);
    cache_io::fail_at = 2;
    assert(table.insert(kThreshold - 1U, "entry") == Result::kDuplicate);
    assert(cache_io::attempts == 1);
    assert(table.insert(kThreshold, "entry") == Result::kOutOfMemory);
    cache_io::fail_at = 0;
    assert(cache_io::failed_allocation && cache_io::mappings == 1 && cache_io::bytes == bytes);
    assert(table.insert(0U, "zero") == Result::kDuplicate);
    for (size_t i = 1; i <= kThreshold - 1U; ++i) {
      assert(table.insert(i, "entry") == Result::kDuplicate);
    }
    assert(cache_io::attempts == 2);
    assert(table.insert(kThreshold, "entry") == Result::kInserted);
    assert(cache_io::mappings == 1 && cache_io::bytes > bytes);
    assert(table.insert(0U, "zero") == Result::kDuplicate);
    for (size_t i = 1; i <= kThreshold; ++i) {
      assert(table.insert(i, "entry") == Result::kDuplicate);
    }
    assert(cache_io::attempts == 3);
  }
  check_cleanup();
}
}  // namespace

int main([[maybe_unused]] int argc, [[maybe_unused]] char** argv) {
#if YUKIIHOOK_TEST_ELF_FILES
  assert(argc == 6 || argc == 7);
  check_file(argv[1], YUKIIHOOK_C_RESOLVE_SYMTAB);
  check_file(argv[2], YUKIIHOOK_C_RESOLVE_SYMTAB);
  check_file(argv[5], YUKIIHOOK_C_RESOLVE_SYMTAB);
  if (argc == 7) check_file(argv[6], YUKIIHOOK_C_RESOLVE_DEBUGDATA);
  check_zero_inode_file(argv[1]);
  check_long_dynsym_resolution();
#endif
  check_dynsym(argc > 1 ? argv[1] : nullptr);
  check_dedup_growth();
}
