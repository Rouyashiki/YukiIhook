// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Rouyashiki <https://rouyashiki.org>

#pragma once

#include <cassert>

#include "internal/raw_sys.hpp"

// Interpose on the inline system calls only in this test binary.
namespace cache_io {
namespace sys = yukiihook::raw_sys;
using sys::cpu_supports_mte;
using sys::page_size;
using sys::RawFileIdentity;
using sys::sys_addr_range_readable;
using sys::sys_regular_file_size;

inline size_t attempts = 0;
inline size_t fail_at = 0;
inline size_t mappings = 0;
inline size_t bytes = 0;
inline size_t descriptors = 0;
inline size_t reads = 0;
inline size_t short_read_at = 0;
inline bool failed_allocation = false;
inline bool file_oom = false;
inline bool zero_inode = false;

inline bool sys_fstat_identity(int fd, RawFileIdentity* out) noexcept {
  if (!sys::sys_fstat_identity(fd, out)) return false;
  if (zero_inode && out != nullptr) out->ino = 0ULL;
  return true;
}

inline ssize_t sys_pread64(int fd, void* buf, size_t len, uint64_t offset) noexcept {
  if (++reads == short_read_at && len != 0) --len;
  return sys::sys_pread64(fd, buf, len, offset);
}

inline bool sys_pread64_exact(int fd, void* buf, size_t len, uint64_t offset) noexcept {
  if (++reads == short_read_at && len != 0) return false;
  return sys::sys_pread64_exact(fd, buf, len, offset);
}

inline int sys_openat_ro(const char* path) noexcept {
  const int fd = sys::sys_openat_ro(path);
  if (fd >= 0) ++descriptors;
  return fd;
}

inline int sys_close(int fd) noexcept {
  const int rc = sys::sys_close(fd);
  assert(rc == 0 && descriptors != 0);
  --descriptors;
  return rc;
}

inline void* sys_mmap(void* addr, size_t length, int prot, int flags, int fd, uint64_t offset,
                      bool* oom_out = nullptr) noexcept {
  if (oom_out) *oom_out = false;
  if (++attempts == fail_at) {
    failed_allocation = file_oom || (flags & MAP_ANONYMOUS) != 0;
    if (oom_out) *oom_out = failed_allocation;
    return MAP_FAILED;
  }
  void* mem = sys::sys_mmap(addr, length, prot, flags, fd, offset);
  assert(mem != MAP_FAILED);
  ++mappings;
  bytes += length;
  return mem;
}

inline bool sys_munmap(void* addr, size_t length) noexcept {
  const bool ok = sys::sys_munmap(addr, length);
  assert(ok && mappings != 0 && bytes >= length);
  --mappings;
  bytes -= length;
  return ok;
}
}  // namespace cache_io

namespace yukiihook::sym_cache {
namespace raw_sys = ::cache_io;
}
namespace yukiihook::xz_minidec {
namespace raw_sys = ::cache_io;
}
namespace yukiihook::elf_sym::detail {
namespace raw_sys = ::cache_io;
}
