// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Rouyashiki <https://rouyashiki.org>

#include <cassert>
#include <cstring>

#include "elf_cache_faults.hpp"
#include "internal/sym_cache.hpp"

namespace {
namespace cache = yukiihook::sym_cache;
using cache::CacheError;

void check_file(const char* path, uint8_t source) {
  const bool debug = source == cache::kSourceDebugdata;
  CacheError error = CacheError::kOutOfMemory;
  const auto blob = cache::acquire_cached_elf(path, 0U, false, debug, 0, 0, 0, &error);
  assert(error == CacheError::kNone);
  constexpr size_t kLengths[] = {1023U, 1024U, 1300U, 4096U};
  assert(blob && blob->sym_count == 4U && blob->clone_count == 1U);
  for (size_t i = 0; i < blob->sym_count; ++i) {
    const auto& symbol = blob->syms()[i];
    const char* name = blob->strs() + symbol.name_off;
    assert(symbol.source_mask == source);
    assert(symbol.value == 0x100U + i * 32U);
    assert(symbol.size == i + 1U);
    assert(std::strlen(name) == kLengths[i]);
    for (size_t j = 0; j < kLengths[i]; ++j) {
      const char expected = i == 1 && j == 1 ? '.' : static_cast<char>('a' + i);
      assert(name[j] == expected);
    }
  }
  const auto second = cache::acquire_cached_elf(path, 0U, false, debug);
  assert(second.get() == blob.get());
}

void check_cleanup() {
  assert(cache_io::descriptors == 0);
  assert(cache_io::mappings == 0 && cache_io::bytes == 0);
}

void check_retries(const char* path, uint8_t source) {
  cache_io::attempts = 0;
  cache_io::reads = 0;
  check_file(path, source);
  const size_t count = cache_io::attempts;
  const size_t reads = cache_io::reads;
  assert(count != 0);
  assert(reads != 0);
  cache::flush_all_cached_elfs();
  check_cleanup();
  for (size_t i = 1; i <= count + reads; ++i) {
    cache_io::attempts = 0;
    cache_io::reads = 0;
    cache_io::fail_at = i <= count ? i : 0;
    cache_io::short_read_at = i > count ? i - count : 0;
    cache_io::failed_allocation = false;
    CacheError error = CacheError::kNone;
    assert(!cache::acquire_cached_elf(path, 0U, false, source == cache::kSourceDebugdata, 0, 0, 0,
                                      &error));
    assert(error ==
           (cache_io::failed_allocation ? CacheError::kOutOfMemory : CacheError::kUnavailable));
    check_cleanup();
    cache_io::fail_at = 0;
    cache_io::short_read_at = 0;
    check_file(path, source);
    cache::flush_all_cached_elfs();
    check_cleanup();
  }
}
}  // namespace

int main(int argc, char** argv) {
  assert(argc == 6 || argc == 7);
  check_retries(argv[1], cache::kSourceSymtab);
  check_file(argv[2], cache::kSourceSymtab);
  cache::flush_all_cached_elfs();
  check_cleanup();
  {
    const auto exact = cache::acquire_cached_elf(argv[3], 0U, false, false);
    assert(exact && exact->sym_count == 512 && exact->str_size == 32U * 1024U * 1024U);
    // Reject even one excess byte and leave the previous entry intact.
    CacheError error = CacheError::kNone;
    assert(!cache::acquire_cached_elf(argv[4], 0U, false, false, 0, 0, 0, &error));
    assert(error == CacheError::kLimitExceeded);
    assert(cache::acquire_cached_elf(argv[3], 0U, false, false).get() == exact.get());
  }
  cache::flush_all_cached_elfs();
  check_cleanup();
  check_retries(argv[5], cache::kSourceSymtab);
  if (argc == 7) check_retries(argv[6], cache::kSourceDebugdata);
}
