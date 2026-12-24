// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Rouyashiki <https://rouyashiki.org>

#ifndef YUKIIHOOK_SRC_INTERNAL_RAW_SYS_HPP_
#define YUKIIHOOK_SRC_INTERNAL_RAW_SYS_HPP_

#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

#if defined(__linux__) && defined(__i386__)
#include <sys/stat.h>
#endif
#if defined(__linux__)
#include <sys/uio.h>
#endif

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <type_traits>

#include "internal/proc_maps.hpp"

#if defined(__aarch64__) || defined(__arm__)
#include <sys/auxv.h>
#endif

#ifndef AT_FDCWD
#define AT_FDCWD (-100)
#endif

#ifndef O_LARGEFILE
#if defined(__arm__)
#define O_LARGEFILE 0400000
#elif defined(__i386__)
#define O_LARGEFILE 0100000
#else
#define O_LARGEFILE 0
#endif
#endif

#ifndef PR_SET_VMA
#define PR_SET_VMA 0x53564d41
#endif

#ifndef PR_SET_VMA_ANON_NAME
#define PR_SET_VMA_ANON_NAME 0
#endif

#ifndef FUTEX_WAIT_PRIVATE
#define FUTEX_WAIT_PRIVATE 128
#endif

#ifndef FUTEX_WAKE_PRIVATE
#define FUTEX_WAKE_PRIVATE 129
#endif

#if defined(__GNUC__) || defined(__clang__)
#pragma GCC visibility push(hidden)
#endif

namespace yukiihook::raw_sys {

#if defined(__linux__) && defined(__i386__)
extern "C" __attribute__((cdecl, regparm(0), visibility("hidden"))) long yukiihook_raw_call6_i386(
    long number, uintptr_t a1, uintptr_t a2, uintptr_t a3, uintptr_t a4, uintptr_t a5,
    uintptr_t a6) noexcept;

// A dedicated PIC entry keeps the sixth argument out of the compiler's frame
// pointer and describes every saved register even if a signal interrupts int80.
asm(".pushsection .text.yukiihook_raw_call6_i386,\"axG\",@progbits,"
    "yukiihook_raw_call6_i386,comdat\n"
    ".weak yukiihook_raw_call6_i386\n"
    ".hidden yukiihook_raw_call6_i386\n"
    ".type yukiihook_raw_call6_i386,@function\n"
    "yukiihook_raw_call6_i386:\n"
    ".cfi_startproc\n"
    ".byte 0xf3,0x0f,0x1e,0xfb\n"  // ENDBR32 for CET-aware callers.
    "pushl %ebp\n"
    ".cfi_adjust_cfa_offset 4\n"
    ".cfi_offset %ebp,-8\n"
    "pushl %edi\n"
    ".cfi_adjust_cfa_offset 4\n"
    ".cfi_offset %edi,-12\n"
    "pushl %esi\n"
    ".cfi_adjust_cfa_offset 4\n"
    ".cfi_offset %esi,-16\n"
    "pushl %ebx\n"
    ".cfi_adjust_cfa_offset 4\n"
    ".cfi_offset %ebx,-20\n"
    "movl 20(%esp),%eax\n"
    "movl 24(%esp),%ebx\n"
    "movl 28(%esp),%ecx\n"
    "movl 32(%esp),%edx\n"
    "movl 36(%esp),%esi\n"
    "movl 40(%esp),%edi\n"
    "movl 44(%esp),%ebp\n"
    "int $0x80\n"
    "popl %ebx\n"
    ".cfi_restore %ebx\n"
    ".cfi_adjust_cfa_offset -4\n"
    "popl %esi\n"
    ".cfi_restore %esi\n"
    ".cfi_adjust_cfa_offset -4\n"
    "popl %edi\n"
    ".cfi_restore %edi\n"
    ".cfi_adjust_cfa_offset -4\n"
    "popl %ebp\n"
    ".cfi_restore %ebp\n"
    ".cfi_adjust_cfa_offset -4\n"
    "ret\n"
    ".cfi_endproc\n"
    ".size yukiihook_raw_call6_i386,.-yukiihook_raw_call6_i386\n"
    ".popsection\n");
#endif

#if defined(__linux__) && \
    (defined(__aarch64__) || defined(__arm__) || defined(__x86_64__) || defined(__i386__))
inline constexpr bool kHasRawSyscalls = true;

#if defined(__GNUC__) && !defined(__clang__) && defined(__arm__)
#pragma GCC push_options
#pragma GCC target("arm")
[[nodiscard]] __attribute__((noinline, no_stack_protector))
#elif defined(__arm__)
[[nodiscard]] __attribute__((target("arm"), noinline, no_stack_protector))
#else
[[nodiscard]] __attribute__((noinline, no_stack_protector))
#endif
inline long raw_call6(long number, uintptr_t a1 = 0, uintptr_t a2 = 0, uintptr_t a3 = 0,
                      uintptr_t a4 = 0, uintptr_t a5 = 0, uintptr_t a6 = 0) noexcept {
#if defined(__aarch64__)
  register long x0 asm("x0") = static_cast<long>(a1);
  register long x1 asm("x1") = static_cast<long>(a2);
  register long x2 asm("x2") = static_cast<long>(a3);
  register long x3 asm("x3") = static_cast<long>(a4);
  register long x4 asm("x4") = static_cast<long>(a5);
  register long x5 asm("x5") = static_cast<long>(a6);
  register long x8 asm("x8") = number;
  asm volatile("svc #0"
               : "+r"(x0)
               : "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x5), "r"(x8)
               : "memory", "cc");
  return x0;
#elif defined(__arm__)
  register long r0 asm("r0") = static_cast<long>(a1);
  register long r1 asm("r1") = static_cast<long>(a2);
  register long r2 asm("r2") = static_cast<long>(a3);
  register long r3 asm("r3") = static_cast<long>(a4);
  register long r4 asm("r4") = static_cast<long>(a5);
  register long r5 asm("r5") = static_cast<long>(a6);
  register long r12 asm("r12") = number;
  asm volatile(
      "eor r12, r12, r7\n\t"
      "eor r7, r12, r7\n\t"
      "eor r12, r12, r7\n\t"
      "svc #0\n\t"
      "mov r7, r12"
      : "+r"(r0), "+r"(r12)
      : "r"(r1), "r"(r2), "r"(r3), "r"(r4), "r"(r5)
      : "memory", "cc");
  return r0;
#elif defined(__i386__)
  return yukiihook_raw_call6_i386(number, a1, a2, a3, a4, a5, a6);
#else
  register uintptr_t r10 asm("r10") = a4;
  register uintptr_t r8 asm("r8") = a5;
  register uintptr_t r9 asm("r9") = a6;
  long result;
  asm volatile("syscall"
               : "=a"(result)
               : "a"(number), "D"(a1), "S"(a2), "d"(a3), "r"(r10), "r"(r8), "r"(r9)
               : "rcx", "r11", "memory", "cc");
  return result;
#endif
}
#if defined(__GNUC__) && !defined(__clang__) && defined(__arm__)
#pragma GCC pop_options
#endif
#else
inline constexpr bool kHasRawSyscalls = false;
#endif

[[nodiscard]] inline bool is_syscall_error(long rc) noexcept {
  return static_cast<unsigned long>(rc) >= static_cast<unsigned long>(-4095L);
}

// Query the calling thread without changing its CET state. Zero means the query
// succeeded; negative errno values include unsupported kernels/architectures.
// The feature mask is written only on success; bit 0 denotes enabled SHSTK.
[[nodiscard]] inline long raw_x64_shstk_status(uint64_t* features_out) noexcept {
  if (features_out == nullptr) return -EINVAL;
#if defined(__linux__) && defined(__x86_64__) && defined(__NR_arch_prctl)
  // Linux UAPI: ARCH_SHSTK_STATUS is 0x5005; 0x5001 enables SHSTK.
  constexpr uintptr_t kArchShstkStatus = 0x5005U;
  unsigned long features = 0UL;
  const long rc =
      raw_call6(__NR_arch_prctl, kArchShstkStatus, reinterpret_cast<uintptr_t>(&features));
  if (rc == 0) *features_out = static_cast<uint64_t>(features);
  return rc;
#else
  return -ENOSYS;
#endif
}

[[nodiscard]] inline pid_t sys_gettid() noexcept {
#if defined(__linux__) && \
    (defined(__aarch64__) || defined(__arm__) || defined(__x86_64__) || defined(__i386__))
  return static_cast<pid_t>(raw_call6(__NR_gettid));
#else
  return static_cast<pid_t>(syscall(SYS_gettid));
#endif
}

[[nodiscard]] inline pid_t sys_getpid() noexcept {
#if defined(__linux__) && \
    (defined(__aarch64__) || defined(__arm__) || defined(__x86_64__) || defined(__i386__))
  return static_cast<pid_t>(raw_call6(__NR_getpid));
#else
  return getpid();
#endif
}

[[nodiscard]] inline uid_t sys_getuid() noexcept {
#if defined(__linux__) && (defined(__aarch64__) || defined(__x86_64__))
  return static_cast<uid_t>(raw_call6(__NR_getuid));
#elif defined(__linux__) && (defined(__arm__) || defined(__i386__))
  return static_cast<uid_t>(raw_call6(__NR_getuid32));
#else
  return getuid();
#endif
}

inline void sys_sched_yield() noexcept {
#if defined(__linux__) && \
    (defined(__aarch64__) || defined(__arm__) || defined(__x86_64__) || defined(__i386__))
  (void)raw_call6(__NR_sched_yield);
#else
  (void)usleep(0);
#endif
}

[[nodiscard]] inline long sys_tgkill(pid_t tgid, pid_t tid, int sig) noexcept {
#if defined(__linux__) && \
    (defined(__aarch64__) || defined(__arm__) || defined(__x86_64__) || defined(__i386__))
  return raw_call6(__NR_tgkill, static_cast<uintptr_t>(tgid), static_cast<uintptr_t>(tid),
                   static_cast<uintptr_t>(sig));
#else
  const long rc = syscall(SYS_tgkill, tgid, tid, sig);
  return rc < 0 ? -errno : rc;
#endif
}

[[nodiscard]] inline int sys_openat_ro(const char* path, int extra_flags = 0) noexcept {
  if (path == nullptr) return -1;
  int flags = O_RDONLY | O_CLOEXEC | extra_flags;
#if defined(__linux__) && (defined(__arm__) || defined(__i386__))
  flags |= O_LARGEFILE;
#endif
#if defined(__linux__) && \
    (defined(__aarch64__) || defined(__arm__) || defined(__x86_64__) || defined(__i386__))
  long rc = -EINTR;
  while (rc == -EINTR) {
    rc = raw_call6(__NR_openat, static_cast<uintptr_t>(AT_FDCWD), reinterpret_cast<uintptr_t>(path),
                   static_cast<uintptr_t>(flags), 0);
  }
  return rc >= 0 ? static_cast<int>(rc) : -1;
#else
  int fd = -1;
  do {
#if defined(__linux__) && defined(__i386__)
    fd = open64(path, flags);
#else
    fd = open(path, flags);
#endif
  } while (fd < 0 && errno == EINTR);
  return fd;
#endif
}

inline int sys_close(int fd) noexcept {
  if (fd < 0) return -1;
#if defined(__linux__) && \
    (defined(__aarch64__) || defined(__arm__) || defined(__x86_64__) || defined(__i386__))
  // Linux close() always releases the descriptor entry before returning EINTR.
  return raw_call6(__NR_close, static_cast<uintptr_t>(fd)) == 0 ? 0 : -1;
#else
  return close(fd);
#endif
}

[[nodiscard]] inline ssize_t sys_read(int fd, void* buf, size_t len) noexcept {
  if (fd < 0 || buf == nullptr) return -1;
  if (len == 0) return 0;
#if defined(__linux__) && \
    (defined(__aarch64__) || defined(__arm__) || defined(__x86_64__) || defined(__i386__))
  long rc = -EINTR;
  while (rc == -EINTR) {
    rc = raw_call6(__NR_read, static_cast<uintptr_t>(fd), reinterpret_cast<uintptr_t>(buf), len);
  }
  return rc >= 0 ? static_cast<ssize_t>(rc) : -1;
#else
  ssize_t rc = -1;
  do {
    rc = read(fd, buf, len);
  } while (rc < 0 && errno == EINTR);
  return rc;
#endif
}

[[nodiscard]] inline ssize_t sys_pread64(int fd, void* buf, size_t len, uint64_t offset) noexcept {
  if (fd < 0 || buf == nullptr || offset > static_cast<uint64_t>(INT64_MAX)) return -1;
  if (len == 0) return 0;
#if defined(__linux__) && (defined(__aarch64__) || defined(__x86_64__))
  long rc = -EINTR;
  while (rc == -EINTR) {
    rc = raw_call6(__NR_pread64, static_cast<uintptr_t>(fd), reinterpret_cast<uintptr_t>(buf), len,
                   static_cast<uintptr_t>(offset));
  }
  return rc >= 0 ? static_cast<ssize_t>(rc) : -1;
#elif defined(__linux__) && defined(__arm__)
  // ARM EABI aligns the 64-bit offset to the (r4, r5) register pair, leaving r3 as padding.
  long rc = -EINTR;
  while (rc == -EINTR) {
    rc = raw_call6(__NR_pread64, static_cast<uintptr_t>(fd), reinterpret_cast<uintptr_t>(buf), len,
                   0U, static_cast<uintptr_t>(offset & 0xffffffffULL),
                   static_cast<uintptr_t>(offset >> 32U));
  }
  return rc >= 0 ? static_cast<ssize_t>(rc) : -1;
#elif defined(__linux__) && defined(__i386__)
  // IA-32 packs the low/high offset words into ESI/EDI without ARM EABI padding.
  long rc = -EINTR;
  while (rc == -EINTR) {
    rc = raw_call6(__NR_pread64, static_cast<uintptr_t>(fd), reinterpret_cast<uintptr_t>(buf), len,
                   static_cast<uintptr_t>(offset & 0xffffffffULL),
                   static_cast<uintptr_t>(offset >> 32U));
  }
  return rc >= 0 ? static_cast<ssize_t>(rc) : -1;
#else
  ssize_t rc = -1;
  do {
    rc = pread(fd, buf, len, static_cast<off_t>(offset));
  } while (rc < 0 && errno == EINTR);
  return rc;
#endif
}

[[nodiscard]] inline bool sys_pread64_exact(int fd, void* buf, size_t len,
                                            uint64_t offset) noexcept {
  if (fd < 0 || (buf == nullptr && len != 0U)) return false;
  auto* dst = static_cast<uint8_t*>(buf);
  size_t done = 0U;
  while (done < len) {
    if (offset > static_cast<uint64_t>(INT64_MAX) - done) return false;
    const ssize_t n = sys_pread64(fd, dst + done, len - done, offset + done);
    if (n <= 0) return false;
    done += static_cast<size_t>(n);
  }
  return true;
}

[[nodiscard]] inline ssize_t sys_write(int fd, const void* buf, size_t len) noexcept {
  if (fd < 0 || buf == nullptr) return -1;
  if (len == 0) return 0;
#if defined(__linux__) && \
    (defined(__aarch64__) || defined(__arm__) || defined(__x86_64__) || defined(__i386__))
  long rc = -EINTR;
  while (rc == -EINTR) {
    rc = raw_call6(__NR_write, static_cast<uintptr_t>(fd), reinterpret_cast<uintptr_t>(buf), len);
  }
  return rc >= 0 ? static_cast<ssize_t>(rc) : -1;
#else
  ssize_t rc = -1;
  do {
    rc = write(fd, buf, len);
  } while (rc < 0 && errno == EINTR);
  return rc;
#endif
}

inline bool sys_write_all(int fd, const void* buf, size_t len) noexcept {
  const auto* p = static_cast<const uint8_t*>(buf);
  size_t remaining = len;
  while (remaining != 0) {
    const ssize_t n = sys_write(fd, p, remaining);
    if (n <= 0) return false;
    p += static_cast<size_t>(n);
    remaining -= static_cast<size_t>(n);
  }
  return true;
}

struct RawFileIdentity {
  uint64_t dev = 0ULL;
  uint64_t ino = 0ULL;
  uint64_t size = 0ULL;
  uint64_t nlink = 0ULL;
  int64_t mtime_sec = 0;
  int64_t mtime_nsec = 0;
  uint32_t dev_major = 0U;
  uint32_t dev_minor = 0U;
  uint32_t mode = 0U;
  uint32_t uid = 0U;
  bool is_reg = false;
};

[[nodiscard]] inline bool sys_fstat_identity(int fd, RawFileIdentity* out) noexcept {
  if (fd < 0 || out == nullptr) return false;
  *out = {};
  auto split_dev = [](uint64_t dev, uint32_t* maj_out, uint32_t* min_out) noexcept {
    *maj_out = static_cast<uint32_t>(((dev >> 8U) & 0xfffULL) | ((dev >> 32U) & ~0xfffULL));
    *min_out = static_cast<uint32_t>((dev & 0xffULL) | ((dev >> 12U) & ~0xffULL));
  };
#if defined(__linux__) && defined(__aarch64__)
  struct KernelStatA64 {
    uint64_t st_dev;
    uint64_t st_ino;
    uint32_t st_mode;
    uint32_t st_nlink;
    uint32_t st_uid;
    uint32_t st_gid;
    uint64_t st_rdev;
    uint64_t pad1;
    int64_t st_size;
    int32_t st_blksize;
    int32_t pad2;
    int64_t st_blocks;
    int64_t k_atime;
    int64_t k_atime_nsec;
    int64_t k_mtime;
    int64_t k_mtime_nsec;
    int64_t k_ctime;
    int64_t k_ctime_nsec;
    uint32_t unused[2];
  };
  static_assert(sizeof(KernelStatA64) == 128U, "AArch64 kernel stat size mismatch");
  KernelStatA64 kst{};
  long rc = -EINTR;
  while (rc == -EINTR) {
    rc = raw_call6(__NR_fstat, static_cast<uintptr_t>(fd), reinterpret_cast<uintptr_t>(&kst));
  }
  if (rc != 0) return false;
  out->dev = kst.st_dev;
  out->ino = kst.st_ino;
  out->size = kst.st_size >= 0 ? static_cast<uint64_t>(kst.st_size) : 0ULL;
  out->nlink = kst.st_nlink;
  out->mtime_sec = static_cast<int64_t>(kst.k_mtime);
  out->mtime_nsec = static_cast<int64_t>(kst.k_mtime_nsec);
  out->mode = kst.st_mode;
  out->uid = kst.st_uid;
  out->is_reg = (kst.st_mode & 0170000U) == 0100000U;
  split_dev(out->dev, &out->dev_major, &out->dev_minor);
  return true;
#elif defined(__linux__) && defined(__x86_64__)
  struct KernelStatX64 {
    uint64_t st_dev;
    uint64_t st_ino;
    uint64_t st_nlink;
    uint32_t st_mode;
    uint32_t st_uid;
    uint32_t st_gid;
    uint32_t pad0;
    uint64_t st_rdev;
    int64_t st_size;
    int64_t st_blksize;
    int64_t st_blocks;
    uint64_t k_atime;
    uint64_t k_atime_nsec;
    uint64_t k_mtime;
    uint64_t k_mtime_nsec;
    uint64_t k_ctime;
    uint64_t k_ctime_nsec;
    int64_t unused[3];
  };
  static_assert(sizeof(KernelStatX64) == 144U, "x86_64 kernel stat size mismatch");
  KernelStatX64 kst{};
  long rc = -EINTR;
  while (rc == -EINTR) {
    rc = raw_call6(__NR_fstat, static_cast<uintptr_t>(fd), reinterpret_cast<uintptr_t>(&kst));
  }
  if (rc != 0) return false;
  out->dev = kst.st_dev;
  out->ino = kst.st_ino;
  out->size = kst.st_size >= 0 ? static_cast<uint64_t>(kst.st_size) : 0ULL;
  out->nlink = kst.st_nlink;
  out->mtime_sec = static_cast<int64_t>(kst.k_mtime);
  out->mtime_nsec = static_cast<int64_t>(kst.k_mtime_nsec);
  out->mode = kst.st_mode;
  out->uid = kst.st_uid;
  out->is_reg = (kst.st_mode & 0170000U) == 0100000U;
  split_dev(out->dev, &out->dev_major, &out->dev_minor);
  return true;
#elif defined(__linux__) && defined(__arm__)
  struct KernelStat64Arm {
    uint64_t st_dev;
    uint8_t pad0[4];
    uint32_t st_ino_low;
    uint32_t st_mode;
    uint32_t st_nlink;
    uint32_t st_uid;
    uint32_t st_gid;
    uint64_t st_rdev;
    uint8_t pad3[4];
    uint32_t pad4;
    int64_t st_size;
    uint32_t st_blksize;
    uint32_t pad5;
    uint64_t st_blocks;
    uint32_t k_atime;
    uint32_t k_atime_nsec;
    uint32_t k_mtime;
    uint32_t k_mtime_nsec;
    uint32_t k_ctime;
    uint32_t k_ctime_nsec;
    uint64_t st_ino;
  };
  static_assert(sizeof(KernelStat64Arm) == 104U, "ARM32 kernel stat64 size mismatch");
  KernelStat64Arm kst{};
  constexpr long kNrFstat64 = 197L;
  long rc = -EINTR;
  while (rc == -EINTR) {
    rc = raw_call6(kNrFstat64, static_cast<uintptr_t>(fd), reinterpret_cast<uintptr_t>(&kst));
  }
  if (rc != 0) return false;
  out->dev = kst.st_dev;
  out->ino = kst.st_ino;
  out->size = kst.st_size >= 0 ? static_cast<uint64_t>(kst.st_size) : 0ULL;
  out->nlink = kst.st_nlink;
  out->mtime_sec = static_cast<int64_t>(kst.k_mtime);
  out->mtime_nsec = static_cast<int64_t>(kst.k_mtime_nsec);
  out->mode = kst.st_mode;
  out->uid = kst.st_uid;
  out->is_reg = (kst.st_mode & 0170000U) == 0100000U;
  split_dev(out->dev, &out->dev_major, &out->dev_minor);
  return true;
#elif defined(__linux__) && defined(__i386__)
#if !defined(__ANDROID__) && defined(__NR_statx) && defined(AT_EMPTY_PATH) && \
    defined(STATX_MTIME) && defined(STATX_NLINK)
  // The i386 fstat64 layout widens file sizes but still uses 32-bit timestamps.
  if constexpr (sizeof(time_t) > 4U) {
    constexpr uint32_t mask =
        STATX_TYPE | STATX_MODE | STATX_NLINK | STATX_UID | STATX_INO | STATX_SIZE | STATX_MTIME;
    // Kernel output only. Read fields after success and a complete mask.
    struct statx info;
    long result;
    do {
      result = raw_call6(__NR_statx, static_cast<uintptr_t>(fd), reinterpret_cast<uintptr_t>(""),
                         AT_EMPTY_PATH, mask, reinterpret_cast<uintptr_t>(&info));
    } while (result == -EINTR);
    if (result == 0 && (info.stx_mask & mask) == mask) {
      const uint64_t maj = info.stx_dev_major;
      const uint64_t min = info.stx_dev_minor;
      out->dev = ((maj & 0xfffULL) << 8U) | ((maj & ~0xfffULL) << 32U) | (min & 0xffULL) |
                 ((min & ~0xffULL) << 12U);
      out->dev_major = info.stx_dev_major;
      out->dev_minor = info.stx_dev_minor;
      out->ino = info.stx_ino;
      out->size = info.stx_size;
      out->nlink = info.stx_nlink;
      out->mtime_sec = info.stx_mtime.tv_sec;
      out->mtime_nsec = info.stx_mtime.tv_nsec;
      out->mode = info.stx_mode;
      out->uid = info.stx_uid;
      out->is_reg = S_ISREG(info.stx_mode);
      return true;
    }
    // Use the original layout for older kernels or incomplete filesystem metadata.
    if (result != 0 && result != -ENOSYS && result != -EOPNOTSUPP) return false;
  }
#endif
  struct __attribute__((packed, aligned(4))) KernelStat64X86 {
    uint64_t st_dev;
    uint8_t pad0[4];
    uint32_t st_ino_low;
    uint32_t st_mode;
    uint32_t st_nlink;
    uint32_t st_uid;
    uint32_t st_gid;
    uint64_t st_rdev;
    uint8_t pad3[4];
    int64_t st_size;
    uint32_t st_blksize;
    uint64_t st_blocks;
    uint32_t k_atime;
    uint32_t k_atime_nsec;
    uint32_t k_mtime;
    uint32_t k_mtime_nsec;
    uint32_t k_ctime;
    uint32_t k_ctime_nsec;
    uint64_t st_ino;
  };
  static_assert(sizeof(KernelStat64X86) == 96U && alignof(KernelStat64X86) == 4U);
  static_assert(
      offsetof(KernelStat64X86, st_mode) == 16U && offsetof(KernelStat64X86, st_uid) == 24U &&
      offsetof(KernelStat64X86, st_size) == 44U && offsetof(KernelStat64X86, k_mtime) == 72U &&
      offsetof(KernelStat64X86, k_mtime_nsec) == 76U && offsetof(KernelStat64X86, st_ino) == 88U);
  KernelStat64X86 kst{};
  long rc = -EINTR;
  while (rc == -EINTR) {
    rc = raw_call6(__NR_fstat64, static_cast<uintptr_t>(fd), reinterpret_cast<uintptr_t>(&kst));
  }
  if (rc != 0) return false;
  out->dev = kst.st_dev;
  out->ino = kst.st_ino;
  out->size = kst.st_size >= 0 ? static_cast<uint64_t>(kst.st_size) : 0ULL;
  out->nlink = kst.st_nlink;
  // Preserve the signed legacy time32 interpretation, including pre-epoch times.
  out->mtime_sec = static_cast<int64_t>(static_cast<int32_t>(kst.k_mtime));
  out->mtime_nsec = static_cast<int64_t>(kst.k_mtime_nsec);
  out->mode = kst.st_mode;
  out->uid = kst.st_uid;
  out->is_reg = (kst.st_mode & 0170000U) == 0100000U;
  split_dev(out->dev, &out->dev_major, &out->dev_minor);
  return true;
#else
  (void)split_dev;
  return false;
#endif
}

[[nodiscard]] inline bool sys_regular_file_size(int fd, uint64_t* size_out) noexcept {
  if (fd < 0 || size_out == nullptr) return false;
#if defined(__linux__) && (defined(__i386__) || defined(__x86_64__))
  // Seeking to EOF changes the offset shared by dup and fork. Use the native
  // stat layout for the size and keep the positioned read as an access check.
  RawFileIdentity identity{};
  if (!sys_fstat_identity(fd, &identity) || !identity.is_reg) return false;
#endif
  uint8_t probe = 0;
  if (sys_pread64(fd, &probe, 1U, 0U) < 0) return false;
#if defined(__linux__) && (defined(__i386__) || defined(__x86_64__))
  *size_out = identity.size;
  return true;
#elif defined(__linux__) && defined(__aarch64__)
  const long end_rc = raw_call6(__NR_lseek, static_cast<uintptr_t>(fd), 0U, SEEK_END);
  if (end_rc < 0) return false;
  *size_out = static_cast<uint64_t>(end_rc);
  return true;
#elif defined(__linux__) && defined(__arm__)
  uint64_t end_pos = 0;
  const long rc = raw_call6(__NR__llseek, static_cast<uintptr_t>(fd), 0U, 0U,
                            reinterpret_cast<uintptr_t>(&end_pos), SEEK_END);
  if (rc != 0) return false;
  *size_out = end_pos;
  return true;
#else
  const off_t end_rc = lseek(fd, 0, SEEK_END);
  if (end_rc < 0) return false;
  *size_out = static_cast<uint64_t>(end_rc);
  return true;
#endif
}

[[nodiscard]] inline bool sys_ftruncate(int fd, size_t length) noexcept {
  if (fd < 0) return false;
#if defined(__linux__) && (defined(__aarch64__) || defined(__arm__) || defined(__x86_64__))
  long rc = -EINTR;
  while (rc == -EINTR) {
    rc = raw_call6(__NR_ftruncate, static_cast<uintptr_t>(fd), length);
  }
  return rc == 0;
#elif defined(__linux__) && defined(__i386__)
  long rc = -EINTR;
  while (rc == -EINTR) {
    rc = raw_call6(__NR_ftruncate64, static_cast<uintptr_t>(fd), length, 0U);
  }
  return rc == 0;
#else
  int rc = -1;
  do {
    rc = ftruncate(fd, static_cast<off_t>(length));
  } while (rc != 0 && errno == EINTR);
  return rc == 0;
#endif
}

[[nodiscard]] inline void* sys_mmap(void* addr, size_t length, int prot, int flags, int fd,
                                    uint64_t offset, bool* oom_out = nullptr) noexcept {
  if (oom_out) *oom_out = false;
  if (length == 0) return MAP_FAILED;
#if defined(__linux__) && (defined(__aarch64__) || defined(__x86_64__))
  const long rc =
      raw_call6(__NR_mmap, reinterpret_cast<uintptr_t>(addr), length, static_cast<uintptr_t>(prot),
                static_cast<uintptr_t>(flags), static_cast<uintptr_t>(static_cast<long>(fd)),
                static_cast<uintptr_t>(offset));
  if (is_syscall_error(rc)) {
    if (oom_out) *oom_out = rc == -ENOMEM;
    return MAP_FAILED;
  }
  return reinterpret_cast<void*>(static_cast<uintptr_t>(rc));
#elif defined(__linux__) && (defined(__arm__) || defined(__i386__))
  if ((offset & 0xfffULL) != 0ULL) return MAP_FAILED;
  const uint64_t pgoff = offset >> 12U;
  if (pgoff > UINT32_MAX) return MAP_FAILED;
  const long rc =
      raw_call6(__NR_mmap2, reinterpret_cast<uintptr_t>(addr), length, static_cast<uintptr_t>(prot),
                static_cast<uintptr_t>(flags), static_cast<uintptr_t>(static_cast<long>(fd)),
                static_cast<uintptr_t>(pgoff));
  if (is_syscall_error(rc)) {
    if (oom_out) *oom_out = rc == -ENOMEM;
    return MAP_FAILED;
  }
  return reinterpret_cast<void*>(static_cast<uintptr_t>(rc));
#else
  void* result = mmap(addr, length, prot, flags, fd, static_cast<off_t>(offset));
  if (oom_out && result == MAP_FAILED) *oom_out = errno == ENOMEM;
  return result;
#endif
}

inline bool sys_munmap(void* addr, size_t length) noexcept {
  if (addr == nullptr || length == 0) return false;
#if defined(__linux__) && \
    (defined(__aarch64__) || defined(__arm__) || defined(__x86_64__) || defined(__i386__))
  return raw_call6(__NR_munmap, reinterpret_cast<uintptr_t>(addr), length) == 0;
#else
  return munmap(addr, length) == 0;
#endif
}

[[nodiscard]] inline bool sys_mprotect(void* addr, size_t length, int prot) noexcept {
  if (addr == nullptr || length == 0) return false;
#if defined(__linux__) && \
    (defined(__aarch64__) || defined(__arm__) || defined(__x86_64__) || defined(__i386__))
  return raw_call6(__NR_mprotect, reinterpret_cast<uintptr_t>(addr), length,
                   static_cast<uintptr_t>(prot)) == 0;
#else
  return mprotect(addr, length, prot) == 0;
#endif
}

[[nodiscard]] inline bool sys_madvise(void* addr, size_t length, int advice) noexcept {
  if (addr == nullptr || length == 0) return false;
#if defined(__linux__) && \
    (defined(__aarch64__) || defined(__arm__) || defined(__x86_64__) || defined(__i386__))
  return raw_call6(__NR_madvise, reinterpret_cast<uintptr_t>(addr), length,
                   static_cast<uintptr_t>(advice)) == 0;
#else
  return madvise(addr, length, advice) == 0;
#endif
}

inline long sys_prctl(int option, uintptr_t arg2 = 0, uintptr_t arg3 = 0, uintptr_t arg4 = 0,
                      uintptr_t arg5 = 0) noexcept {
#if defined(__linux__) && \
    (defined(__aarch64__) || defined(__arm__) || defined(__x86_64__) || defined(__i386__))
  return raw_call6(__NR_prctl, static_cast<uintptr_t>(option), arg2, arg3, arg4, arg5);
#else
  return prctl(option, arg2, arg3, arg4, arg5);
#endif
}

// Pre-5.17 Android kernels store the raw userspace pointer without copying;
// callers must pass storage that stays mapped and NUL-terminated for the VMA lifetime.
inline void sys_set_vma_anon_name(void* addr, size_t length, const char* name) noexcept {
  if (addr == nullptr || length == 0 || name == nullptr) return;
  (void)sys_prctl(PR_SET_VMA, PR_SET_VMA_ANON_NAME, reinterpret_cast<uintptr_t>(addr), length,
                  reinterpret_cast<uintptr_t>(name));
}

#if defined(__linux__) && (defined(__arm__) || defined(__i386__))
inline long futex_private32(uint32_t* word, int op, uint32_t value, const void* timeout32 = nullptr,
                            const void* timeout64 = nullptr) noexcept {
#ifdef __NR_futex_time64
  constexpr long kNrFutexTime64 = __NR_futex_time64;
#else
  constexpr long kNrFutexTime64 = 422;  // ARM EABI and i386 with older kernel headers.
#endif
  // Older Android releases allow the legacy futex. Retry only if that syscall is absent.
  const long rc =
      raw_call6(__NR_futex, reinterpret_cast<uintptr_t>(word), static_cast<uintptr_t>(op), value,
                reinterpret_cast<uintptr_t>(timeout32));
  if (rc != -ENOSYS) return rc;
  return raw_call6(kNrFutexTime64, reinterpret_cast<uintptr_t>(word), static_cast<uintptr_t>(op),
                   value, reinterpret_cast<uintptr_t>(timeout64));
}
#endif

inline void sys_futex_wait_private(uint32_t* word, uint32_t expected) noexcept {
#if defined(__linux__) && (defined(__aarch64__) || defined(__x86_64__))
  (void)raw_call6(__NR_futex, reinterpret_cast<uintptr_t>(word), FUTEX_WAIT_PRIVATE, expected, 0U,
                  0U, 0U);
#elif defined(__linux__) && (defined(__arm__) || defined(__i386__))
  (void)futex_private32(word, FUTEX_WAIT_PRIVATE, expected);
#else
  (void)syscall(SYS_futex, word, FUTEX_WAIT_PRIVATE, expected, nullptr, nullptr, 0);
#endif
}

// Return the kernel result directly. Callers decide whether to retry after -EINTR.
inline long sys_futex_wait_private_timeout(uint32_t* word, uint32_t expected,
                                           uint64_t timeout_ns) noexcept {
#if defined(__linux__) && (defined(__aarch64__) || defined(__x86_64__))
  struct {
    int64_t tv_sec;
    int64_t tv_nsec;
  } ts{static_cast<int64_t>(timeout_ns / 1000000000ULL),
       static_cast<int64_t>(timeout_ns % 1000000000ULL)};
  return raw_call6(__NR_futex, reinterpret_cast<uintptr_t>(word), FUTEX_WAIT_PRIVATE, expected,
                   reinterpret_cast<uintptr_t>(&ts), 0U, 0U);
#elif defined(__linux__) && (defined(__arm__) || defined(__i386__))
  const struct {
    int64_t tv_sec;
    int64_t tv_nsec;
  } ts64{static_cast<int64_t>(timeout_ns / 1000000000ULL),
         static_cast<int64_t>(timeout_ns % 1000000000ULL)};
  // The legacy syscall takes two 32-bit fields even when libc uses 64-bit time_t.
  const struct {
    int32_t tv_sec;
    int32_t tv_nsec;
  } ts32{ts64.tv_sec > INT32_MAX ? INT32_MAX : static_cast<int32_t>(ts64.tv_sec),
         static_cast<int32_t>(ts64.tv_nsec)};
  return futex_private32(word, FUTEX_WAIT_PRIVATE, expected, &ts32, &ts64);
#else
  timespec ts{static_cast<time_t>(timeout_ns / 1000000000ULL),
              static_cast<long>(timeout_ns % 1000000000ULL)};
  const int saved_errno = errno;
  const long rc = syscall(SYS_futex, word, FUTEX_WAIT_PRIVATE, expected, &ts, nullptr, 0);
  const long result = rc < 0 ? -errno : rc;
  errno = saved_errno;
  return result;
#endif
}

inline void sys_futex_wake_private(uint32_t* word, int count) noexcept {
#if defined(__linux__) && (defined(__aarch64__) || defined(__x86_64__))
  (void)raw_call6(__NR_futex, reinterpret_cast<uintptr_t>(word), FUTEX_WAKE_PRIVATE,
                  static_cast<uintptr_t>(count), 0U, 0U, 0U);
#elif defined(__linux__) && (defined(__arm__) || defined(__i386__))
  (void)futex_private32(word, FUTEX_WAKE_PRIVATE, static_cast<uint32_t>(count));
#else
  (void)syscall(SYS_futex, word, FUTEX_WAKE_PRIVATE, count, nullptr, nullptr, 0);
#endif
}

[[nodiscard]] inline long sys_ioctl(int fd, unsigned long request, void* arg) noexcept {
  if (fd < 0) return -EBADF;
#if defined(__linux__) && \
    (defined(__aarch64__) || defined(__arm__) || defined(__x86_64__) || defined(__i386__))
  return raw_call6(__NR_ioctl, static_cast<uintptr_t>(fd), static_cast<uintptr_t>(request),
                   reinterpret_cast<uintptr_t>(arg));
#else
  const int rc = ioctl(fd, request, arg);
  return rc < 0 ? -errno : rc;
#endif
}

[[nodiscard]] inline long sys_getdents64(int fd, void* dirp, size_t count) noexcept {
#if defined(__linux__) && \
    (defined(__aarch64__) || defined(__arm__) || defined(__x86_64__) || defined(__i386__))
  long rc = -EINTR;
  while (rc == -EINTR) {
    rc = raw_call6(__NR_getdents64, static_cast<uintptr_t>(fd), reinterpret_cast<uintptr_t>(dirp),
                   count);
  }
  return rc;
#else
  (void)fd;
  (void)dirp;
  (void)count;
  return -ENOSYS;
#endif
}

[[nodiscard]] inline uint64_t sys_clock_monotonic_ns() noexcept {
#if defined(__linux__) && (defined(__aarch64__) || defined(__x86_64__))
  struct {
    int64_t tv_sec;
    int64_t tv_nsec;
  } ts{};
  if (raw_call6(__NR_clock_gettime, CLOCK_MONOTONIC, reinterpret_cast<uintptr_t>(&ts)) != 0 ||
      ts.tv_sec < 0)
    return 0;
  return (static_cast<uint64_t>(ts.tv_sec) * 1000000000ULL) + static_cast<uint64_t>(ts.tv_nsec);
#elif defined(__linux__) && (defined(__arm__) || defined(__i386__))
  constexpr long kNrClockGettime64 = 403L;
  struct {
    int32_t tv_sec;
    int32_t tv_nsec;
  } ts32{};
  const long rc32 =
      raw_call6(__NR_clock_gettime, CLOCK_MONOTONIC, reinterpret_cast<uintptr_t>(&ts32));
  if (rc32 == 0 && ts32.tv_sec >= 0) {
    return (static_cast<uint64_t>(ts32.tv_sec) * 1000000000ULL) +
           static_cast<uint64_t>(ts32.tv_nsec);
  }
  if (rc32 == -ENOSYS) {
    struct {
      int64_t tv_sec;
      int64_t tv_nsec;
    } ts64{};
    if (raw_call6(kNrClockGettime64, CLOCK_MONOTONIC, reinterpret_cast<uintptr_t>(&ts64)) == 0 &&
        ts64.tv_sec >= 0) {
      return (static_cast<uint64_t>(ts64.tv_sec) * 1000000000ULL) +
             static_cast<uint64_t>(ts64.tv_nsec);
    }
  }
  return 0;
#else
  timespec ts{};
  if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0 || ts.tv_sec < 0) return 0;
  return (static_cast<uint64_t>(ts.tv_sec) * 1000000000ULL) + static_cast<uint64_t>(ts.tv_nsec);
#endif
}

[[nodiscard]] inline size_t page_size() noexcept {
  static std::atomic<size_t> cached{0};
  size_t ps = cached.load(std::memory_order_relaxed);
  if (ps != 0) return ps;
#if defined(__aarch64__) || defined(__arm__)
  const unsigned long aux = getauxval(AT_PAGESZ);
  if (aux >= 4096UL && (aux & (aux - 1UL)) == 0UL) ps = static_cast<size_t>(aux);
#endif
  if (ps == 0) {
    const int legacy = getpagesize();
    ps = legacy > 0 ? static_cast<size_t>(legacy) : 4096U;
  }
  cached.store(ps, std::memory_order_relaxed);
  return ps;
}

[[nodiscard]] inline uintptr_t initial_stack_aux_ceiling() noexcept {
#if defined(__linux__)
  static std::atomic<uintptr_t> cached{0U};
  const uintptr_t cur = cached.load(std::memory_order_relaxed);
  if (cur != 0U) return cur == UINTPTR_MAX ? 0U : cur;
  uintptr_t found = 0U;
  const int fd = sys_openat_ro("/proc/self/auxv");
  if (fd >= 0) {
    constexpr size_t kEntryBytes = 2U * sizeof(uintptr_t);
    alignas(uintptr_t) uint8_t raw[128U * sizeof(uintptr_t)]{};
    size_t filled = 0U;
    bool done = false;
    while (!done) {
      const ssize_t n = sys_read(fd, raw + filled, sizeof(raw) - filled);
      if (n <= 0) break;
      filled += static_cast<size_t>(n);
      const size_t pairs = filled / kEntryBytes;
      const auto* words = reinterpret_cast<const uintptr_t*>(raw);
      for (size_t i = 0U; i != pairs; ++i) {
        const uintptr_t type = words[i * 2U];
        const uintptr_t val = words[i * 2U + 1U];
        if (type == 0U) {
          done = true;
          break;
        }
        if (type == 25U && val != 0U) {  // AT_RANDOM sits below argv/envp string storage.
          found = val & ~(sizeof(uintptr_t) - 1U);
          done = true;
          break;
        }
      }
      if (!done) {
        const size_t consumed = pairs * kEntryBytes;
        const size_t rem = filled - consumed;
        for (size_t j = 0U; j != rem; ++j) raw[j] = raw[consumed + j];
        filled = rem;
      }
    }
    (void)sys_close(fd);
  }
  cached.store(found != 0U ? found : UINTPTR_MAX, std::memory_order_relaxed);
  return found;
#else
  return 0U;
#endif
}

[[nodiscard]] inline uintptr_t clamp_stack_vma_end(uintptr_t vma_begin, uintptr_t vma_end,
                                                   uintptr_t scan_lo) noexcept {
  if (vma_begin >= vma_end) return vma_end;
  const uintptr_t ceiling = initial_stack_aux_ceiling();
  if (ceiling > vma_begin && ceiling < vma_end && ceiling > scan_lo) {
    return ceiling;
  }
  return vma_end;
}

// Linux uses an eight-byte kernel signal set on both ILP32 and LP64.
#if defined(__linux__) && defined(SYS_rt_sigprocmask)
[[nodiscard]] inline bool sys_sigprocmask64(int how, const uint64_t* set, uint64_t* old) noexcept {
#if defined(__aarch64__) || defined(__arm__) || defined(__x86_64__) || defined(__i386__)
  return raw_call6(__NR_rt_sigprocmask, static_cast<uintptr_t>(how),
                   reinterpret_cast<uintptr_t>(set), reinterpret_cast<uintptr_t>(old),
                   sizeof(uint64_t)) == 0;
#else
  return syscall(SYS_rt_sigprocmask, how, set, old, sizeof(uint64_t)) == 0;
#endif
}
#endif

inline void sys_unblock_signal(int sig) noexcept {
  if (sig <= 0 || sig > 64) return;
#if defined(__linux__) && defined(SYS_rt_sigprocmask)
  const uint64_t kMask = uint64_t{1} << static_cast<unsigned>(sig - 1);
  (void)sys_sigprocmask64(SIG_UNBLOCK, &kMask, nullptr);
#else
  sigset_t set{};
  sigemptyset(&set);
  sigaddset(&set, sig);
  (void)sigprocmask(SIG_UNBLOCK, &set, nullptr);
#endif
}

#if defined(__linux__) && (defined(__arm__) || defined(__i386__))
// Linux ARM32/IA-32 rt_sigaction layout (8-byte kernel sigset_t, 4-byte aligned).
struct Arm32KernelSigaction {
  uintptr_t k_sa_handler;
  unsigned long k_sa_flags;
  uintptr_t k_sa_restorer;
  uint32_t k_sa_mask[2];
};
static_assert(sizeof(Arm32KernelSigaction) == 20U && alignof(Arm32KernelSigaction) == 4U);
static_assert(offsetof(Arm32KernelSigaction, k_sa_restorer) == 8U &&
              offsetof(Arm32KernelSigaction, k_sa_mask) == 12U);

[[nodiscard]] inline bool sys_arm32_get_sigaction_mask64(int sig, uint64_t* mask_out) noexcept {
  if (mask_out == nullptr || sig <= 0 || sig > 64) return false;
  Arm32KernelSigaction ksa{};
  if (raw_call6(__NR_rt_sigaction, static_cast<uintptr_t>(sig), 0U,
                reinterpret_cast<uintptr_t>(&ksa), sizeof(ksa.k_sa_mask)) != 0) {
    return false;
  }
  *mask_out =
      static_cast<uint64_t>(ksa.k_sa_mask[0]) | (static_cast<uint64_t>(ksa.k_sa_mask[1]) << 32U);
  return true;
}

[[nodiscard]] inline bool sys_arm32_widen_sigaction_mask64(int sig, uint64_t mask64) noexcept {
  if (sig <= 0 || sig > 64) return false;
  Arm32KernelSigaction ksa{};
  if (raw_call6(__NR_rt_sigaction, static_cast<uintptr_t>(sig), 0U,
                reinterpret_cast<uintptr_t>(&ksa), sizeof(ksa.k_sa_mask)) != 0) {
    return false;
  }
  ksa.k_sa_mask[0] = static_cast<uint32_t>(mask64 & 0xffffffffULL);
  ksa.k_sa_mask[1] = static_cast<uint32_t>(mask64 >> 32U);
  return raw_call6(__NR_rt_sigaction, static_cast<uintptr_t>(sig),
                   reinterpret_cast<uintptr_t>(&ksa), 0U, sizeof(ksa.k_sa_mask)) == 0;
}
#endif

[[nodiscard]] inline int sys_sigaltstack(const stack_t* ss, stack_t* oss) noexcept {
#if defined(__linux__) &&                                                                     \
    (defined(__aarch64__) || defined(__arm__) || defined(__x86_64__) || defined(__i386__)) && \
    defined(__NR_sigaltstack)
  return raw_call6(__NR_sigaltstack, reinterpret_cast<uintptr_t>(ss),
                   reinterpret_cast<uintptr_t>(oss)) == 0
             ? 0
             : -1;
#else
  return sigaltstack(ss, oss);
#endif
}

[[nodiscard]] inline bool sys_query_sigaltstack(uintptr_t* ss_lo_out, uintptr_t* ss_hi_out,
                                                bool* on_stack_out) noexcept {
  stack_t oss{};
  if (sys_sigaltstack(nullptr, &oss) != 0) return false;
  const uintptr_t base = reinterpret_cast<uintptr_t>(oss.ss_sp);
  if (base == 0U || oss.ss_size == 0U || oss.ss_size > UINTPTR_MAX - base) return false;
  if (ss_lo_out != nullptr) *ss_lo_out = base;
  if (ss_hi_out != nullptr) *ss_hi_out = base + oss.ss_size;
  if (on_stack_out != nullptr) *on_stack_out = (oss.ss_flags & SS_ONSTACK) != 0;
  return true;
}

#if defined(__aarch64__) && defined(__linux__)
#ifndef HWCAP2_MTE
#define HWCAP2_MTE (1UL << 18)
#endif
#endif

[[nodiscard]] inline bool cpu_supports_mte() noexcept {
#if defined(__aarch64__) && defined(__linux__)
  static std::atomic<int> cached{-1};
  int v = cached.load(std::memory_order_relaxed);
  if (v < 0) {
    v = (getauxval(AT_HWCAP2) & HWCAP2_MTE) != 0UL ? 1 : 0;
    cached.store(v, std::memory_order_relaxed);
  }
  return v != 0;
#else
  return false;
#endif
}

// Temporarily sets PSTATE.TCO = 1 on AArch64 MTE CPUs while scanning untagged stack memory.
// Must be constructed outside sig_guard::guarded_run*() so siglongjmp still restores TCO.
class ScopedMteTagCheckOverride {
 public:
  ScopedMteTagCheckOverride() noexcept {
#if defined(__aarch64__) && defined(__linux__)
    if (cpu_supports_mte()) {
      uint64_t cur = 0ULL;
      asm volatile("mrs %0, s3_3_c4_c2_7" : "=r"(cur));
      prev_tco_ = cur;
      active_ = true;
      if ((cur & (uint64_t{1} << 25U)) == 0ULL) {
        const uint64_t set_val = cur | (uint64_t{1} << 25U);
        asm volatile("msr s3_3_c4_c2_7, %0" : : "r"(set_val) : "memory");
      }
    }
#endif
  }

  ScopedMteTagCheckOverride(const ScopedMteTagCheckOverride&) = delete;
  ScopedMteTagCheckOverride& operator=(const ScopedMteTagCheckOverride&) = delete;

  ~ScopedMteTagCheckOverride() noexcept {
#if defined(__aarch64__) && defined(__linux__)
    if (active_) {
      asm volatile("msr s3_3_c4_c2_7, %0" : : "r"(prev_tco_) : "memory");
    }
#endif
  }

#if defined(__aarch64__) && defined(__linux__)
 private:
  uint64_t prev_tco_ = 0ULL;
  bool active_ = false;
#endif
};

#if defined(__clang__) && defined(__aarch64__)
#define YUKIIHOOK_NO_SANITIZE_UNTAGGED_MEM \
  __attribute__((no_sanitize("address", "hwaddress", "memtag")))
#elif defined(__clang__)
#define YUKIIHOOK_NO_SANITIZE_UNTAGGED_MEM __attribute__((no_sanitize("address")))
#elif defined(__GNUC__)
#define YUKIIHOOK_NO_SANITIZE_UNTAGGED_MEM __attribute__((no_sanitize_address))
#else
#define YUKIIHOOK_NO_SANITIZE_UNTAGGED_MEM
#endif

[[nodiscard]] YUKIIHOOK_NO_SANITIZE_UNTAGGED_MEM inline uint8_t raw_load_untagged_u8(
    uintptr_t addr) noexcept {
#if defined(__aarch64__)
  uint32_t v = 0U;
  asm volatile("ldrb %w0, [%1]" : "=r"(v) : "r"(addr) : "memory");
  return static_cast<uint8_t>(v);
#else
  return *reinterpret_cast<const volatile uint8_t*>(addr);
#endif
}

[[nodiscard]] YUKIIHOOK_NO_SANITIZE_UNTAGGED_MEM inline uintptr_t raw_load_untagged_uptr(
    uintptr_t addr) noexcept {
#if defined(__aarch64__)
  uintptr_t v = 0U;
  asm volatile("ldr %0, [%1]" : "=r"(v) : "r"(addr) : "memory");
  return v;
#else
  uintptr_t v = 0U;
  auto* dst = reinterpret_cast<uint8_t*>(&v);
  const auto* src = reinterpret_cast<const volatile uint8_t*>(addr);
  for (size_t i = 0U; i != sizeof(uintptr_t); ++i) dst[i] = src[i];
  return v;
#endif
}

inline bool raw_flush_icache_range(uintptr_t start, uintptr_t end) noexcept {
  if (start >= end) return true;
#if defined(__aarch64__)
  uint64_t ctr = 0;
  asm volatile("mrs %0, ctr_el0" : "=r"(ctr));
  const uintptr_t dline = uintptr_t{4U} << ((ctr >> 16U) & 0xfU);
  const uintptr_t iline = uintptr_t{4U} << (ctr & 0xfU);
  if ((ctr & (uint64_t{1} << 28U)) == 0ULL) {
    for (uintptr_t p = start & ~(dline - 1U); p < end; p += dline) {
      asm volatile("dc cvau, %0" : : "r"(p) : "memory");
      if (UINTPTR_MAX - p < dline) break;
    }
  }
  asm volatile("dsb ish" : : : "memory");
  if ((ctr & (uint64_t{1} << 29U)) == 0ULL) {
    for (uintptr_t p = start & ~(iline - 1U); p < end; p += iline) {
      asm volatile("ic ivau, %0" : : "r"(p) : "memory");
      if (UINTPTR_MAX - p < iline) break;
    }
  }
  asm volatile("dsb ish\n\tisb" : : : "memory");
  return true;
#elif defined(__arm__) && defined(__linux__)
  return !is_syscall_error(raw_call6(0x0f0002 /* __ARM_NR_cacheflush */, start, end, 0U));
#elif defined(__x86_64__) || defined(__i386__)
  // Serialize this logical processor after code writes. The register outputs
  // preserve the PIC GOT/callee-saved EBX/RBX through the compiler's ABI rules.
  uint32_t eax = 0U;
  uint32_t ebx;
  uint32_t ecx;
  uint32_t edx;
  asm volatile("cpuid" : "+a"(eax), "=b"(ebx), "=c"(ecx), "=d"(edx) : : "memory");
  return true;
#else
  __builtin___clear_cache(reinterpret_cast<char*>(start), reinterpret_cast<char*>(end));
  return true;
#endif
}

inline void raw_zero_bytes(void* dst, size_t len) noexcept {
  if (dst == nullptr || len == 0U) return;
  auto* p = static_cast<uint8_t*>(dst);
  while (((reinterpret_cast<uintptr_t>(p) & (sizeof(uintptr_t) - 1U)) != 0U) && len != 0U) {
    *p++ = 0U;
    --len;
    asm volatile("" : "+r"(p) : : "memory");
  }
  auto* wp = reinterpret_cast<uintptr_t*>(p);
  while (len >= sizeof(uintptr_t)) {
    *wp++ = 0U;
    len -= sizeof(uintptr_t);
    asm volatile("" : "+r"(wp) : : "memory");
  }
  p = reinterpret_cast<uint8_t*>(wp);
  while (len != 0U) {
    *p++ = 0U;
    --len;
    asm volatile("" : "+r"(p) : : "memory");
  }
}

inline void raw_copy_bytes(void* dst, const void* src, size_t len) noexcept {
  if (dst == nullptr || src == nullptr || len == 0U) return;
  auto* d = static_cast<uint8_t*>(dst);
  const auto* s = static_cast<const uint8_t*>(src);
  if (((reinterpret_cast<uintptr_t>(d) | reinterpret_cast<uintptr_t>(s)) &
       (sizeof(uintptr_t) - 1U)) == 0U) {
    auto* wd = reinterpret_cast<uintptr_t*>(d);
    const auto* ws = reinterpret_cast<const uintptr_t*>(s);
    while (len >= sizeof(uintptr_t)) {
      *wd++ = *ws++;
      len -= sizeof(uintptr_t);
      asm volatile("" : "+r"(wd), "+r"(ws) : : "memory");
    }
    d = reinterpret_cast<uint8_t*>(wd);
    s = reinterpret_cast<const uint8_t*>(ws);
  }
  for (size_t i = 0U; i != len; ++i) {
    d[i] = s[i];
    asm volatile("" : "+r"(d), "+r"(s) : : "memory");
  }
}

[[nodiscard]] inline bool raw_bytes_equal(const void* lhs, const void* rhs, size_t len) noexcept {
  if (len == 0U) return true;
  if (lhs == nullptr || rhs == nullptr) return false;
  const auto* a = static_cast<const uint8_t*>(lhs);
  const auto* b = static_cast<const uint8_t*>(rhs);
  for (size_t i = 0U; i != len; ++i) {
    uint8_t ca = a[i];
    uint8_t cb = b[i];
    asm volatile("" : "+r"(ca), "+r"(cb));
    if (ca != cb) return false;
  }
  return true;
}

template <typename T, std::enable_if_t<!std::is_pointer_v<T>, int> = 0>
[[nodiscard]] inline T raw_load_unaligned(const void* src) noexcept {
  static_assert(std::is_trivially_copyable_v<T>, "T must be trivially copyable");
  T out{};
  raw_copy_bytes(static_cast<void*>(&out), src, sizeof(T));
  return out;
}

template <typename T, std::enable_if_t<std::is_pointer_v<T>, int> = 0>
[[nodiscard]] inline T raw_load_unaligned(const void* src) noexcept {
  return reinterpret_cast<T>(raw_load_unaligned<uintptr_t>(src));
}

template <typename T, std::enable_if_t<!std::is_pointer_v<T>, int> = 0>
inline void raw_store_unaligned(void* dst, const T& val) noexcept {
  static_assert(std::is_trivially_copyable_v<T>, "T must be trivially copyable");
  raw_copy_bytes(dst, static_cast<const void*>(&val), sizeof(T));
}

template <typename T, std::enable_if_t<std::is_pointer_v<T>, int> = 0>
inline void raw_store_unaligned(void* dst, T val) noexcept {
  raw_store_unaligned<uintptr_t>(dst, reinterpret_cast<uintptr_t>(val));
}

[[nodiscard]] inline const char* raw_find_last_char(const char* buf, size_t len,
                                                    char target) noexcept {
  if (buf == nullptr) return nullptr;
  for (size_t i = len; i != 0U; --i) {
    if (buf[i - 1U] == target) return buf + (i - 1U);
  }
  return nullptr;
}

// Kernel-assisted fault-free local memory copy via process_vm_readv(getpid(), ...).
// On Linux, __ptrace_may_access() short-circuits same_thread_group(task, current) before LSM
// ptrace hooks, so this works in Android zygote/app/isolated_app without installing SIGSEGV/SIGBUS.
[[nodiscard]] inline bool sys_read_self_memory(uintptr_t src_addr, void* dst, size_t len,
                                               bool* unsupported_out = nullptr) noexcept {
  if (unsupported_out != nullptr) *unsupported_out = false;
  if (dst == nullptr || len == 0U || src_addr == 0U) return false;
#if defined(__aarch64__) && defined(__linux__)
  src_addr &= 0x00ffffffffffffffULL;
#endif
  if (src_addr == 0U || src_addr > UINTPTR_MAX - len) return false;
#if defined(__linux__) &&                                                                     \
    (defined(__aarch64__) || defined(__arm__) || defined(__x86_64__) || defined(__i386__)) && \
    defined(__NR_process_vm_readv)
  static std::atomic<int> support_state{0};  // 0: unknown, 1: supported, -1: unsupported
  if (support_state.load(std::memory_order_relaxed) < 0) {
    if (unsupported_out != nullptr) *unsupported_out = true;
    return false;
  }
  const pid_t self_pid = sys_getpid();
  if (self_pid <= 0) return false;
  auto* out = static_cast<uint8_t*>(dst);
  size_t done = 0U;
  while (done < len) {
    const size_t chunk = len - done;
    iovec local_iov{out + done, chunk};
    iovec remote_iov{reinterpret_cast<void*>(src_addr + done), chunk};
    const long rc = raw_call6(__NR_process_vm_readv, static_cast<uintptr_t>(self_pid),
                              reinterpret_cast<uintptr_t>(&local_iov), 1U,
                              reinterpret_cast<uintptr_t>(&remote_iov), 1U, 0U);
    if (rc == -EINTR) continue;
    if (rc == -ENOSYS || rc == -EPERM || rc == -EACCES) {
      support_state.store(-1, std::memory_order_relaxed);
      if (unsupported_out != nullptr) *unsupported_out = true;
      return false;
    }
    if (rc <= 0) {
      return false;
    }
    support_state.store(1, std::memory_order_relaxed);
    done += static_cast<size_t>(rc);
  }
  return true;
#else
  if (unsupported_out != nullptr) *unsupported_out = true;
  return false;
#endif
}

[[nodiscard]] inline bool sys_addr_range_readable(uintptr_t addr, size_t len) noexcept {
  if (len == 0U || addr == 0U) return false;
#if defined(__aarch64__) && defined(__linux__)
  addr &= 0x00ffffffffffffffULL;
#endif
  if (addr == 0U || addr > UINTPTR_MAX - len) return false;
#if defined(__linux__)
  const int fd = sys_openat_ro("/proc/self/maps");
  if (fd < 0) return false;
  uintptr_t cur = addr;
  const uintptr_t target_end = addr + len;
  char buf[1024]{};
  size_t filled = 0U;
  size_t pos = 0U;
  auto next_line = [&](char* out, size_t cap) noexcept -> bool {
    size_t w = 0U;
    for (;;) {
      if (pos >= filled) {
        const ssize_t n = sys_read(fd, buf, sizeof(buf));
        if (n < 0) return false;
        if (n == 0) {
          out[w] = '\0';
          return w != 0U;
        }
        filled = static_cast<size_t>(n);
        pos = 0U;
      }
      const char ch = buf[pos++];
      if (ch == '\n') {
        out[w] = '\0';
        return true;
      }
      if (w + 1U < cap) out[w++] = ch;
    }
  };
  char line[512]{};
  bool ok = false;
  while (next_line(line, sizeof(line))) {
    uintptr_t lo = 0U;
    uintptr_t hi = 0U;
    const char* perms = bounds_detail::parse_maps_permissions(line, &lo, &hi);
    if (perms == nullptr) continue;
    if (hi <= cur) continue;
    if (lo > cur || perms[0] != 'r') break;
    if (hi >= target_end) {
      ok = true;
      break;
    }
    cur = hi;
  }
  (void)sys_close(fd);
  return ok;
#else
  return false;
#endif
}

}  // namespace yukiihook::raw_sys

#if defined(__GNUC__) || defined(__clang__)
#pragma GCC visibility pop
#endif

#endif  // YUKIIHOOK_SRC_INTERNAL_RAW_SYS_HPP_
