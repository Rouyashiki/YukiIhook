// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Rouyashiki <https://rouyashiki.org>

#ifndef YUKIIHOOK_SRC_INTERNAL_LIFECYCLE_HPP_
#define YUKIIHOOK_SRC_INTERNAL_LIFECYCLE_HPP_

#include <signal.h>

#include <cstdint>

#if defined(__GNUC__) || defined(__clang__)
#pragma GCC visibility push(hidden)
#endif

namespace yukiihook {

namespace detail {

enum class HookPhase : uint8_t {
  Prepared = 0,
  PublishedPendingSync = 1,
  Installed = 2,
  RestoredPendingSync = 3,
  RestoredPendingReclaim = 4,
  Released = 5,
  Indeterminate = 6,
};

}  // namespace detail

enum class SyncOperation : uint8_t { Prepare, Publish, Restore };
enum class SyncResult : uint8_t { Confirmed, Indeterminate };

namespace lifecycle_detail {

#if defined(__linux__) && (defined(__arm__) || defined(__aarch64__) || defined(__x86_64__))
#if defined(__GNUC__) && !defined(__clang__) && defined(__arm__)
#pragma GCC push_options
#pragma GCC target("arm")
[[nodiscard]] __attribute__((noinline, no_stack_protector))
#elif defined(__arm__)
[[nodiscard]] __attribute__((target("arm"), noinline, no_stack_protector))
#else
[[nodiscard]] __attribute__((noinline, no_stack_protector))
#endif
inline long raw_call(long number, uintptr_t first = 0, uintptr_t second = 0, uintptr_t third = 0,
                     uintptr_t fourth = 0) {
#if defined(__arm__)
  register long r0 asm("r0") = static_cast<long>(first);
  register long r1 asm("r1") = static_cast<long>(second);
  register long r2 asm("r2") = static_cast<long>(third);
  register long r3 asm("r3") = static_cast<long>(fourth);
  register long r12 asm("r12") = number;
  asm volatile(
      "str r7, [sp, #-8]!\n\t"
      "mov r7, r12\n\t"
      "svc #0\n\t"
      "ldr r7, [sp], #8"
      : "+r"(r0), "+r"(r12)
      : "r"(r1), "r"(r2), "r"(r3)
      : "memory", "cc");
  return r0;
#elif defined(__aarch64__)
  register long x0 asm("x0") = static_cast<long>(first);
  register long x1 asm("x1") = static_cast<long>(second);
  register long x2 asm("x2") = static_cast<long>(third);
  register long x3 asm("x3") = static_cast<long>(fourth);
  register long x8 asm("x8") = number;
  asm volatile("svc #0" : "+r"(x0) : "r"(x1), "r"(x2), "r"(x3), "r"(x8) : "memory", "cc");
  return x0;
#else
  register uintptr_t r10 asm("r10") = fourth;
  long result;
  asm volatile("syscall"
               : "=a"(result)
               : "a"(number), "D"(first), "S"(second), "d"(third), "r"(r10)
               : "rcx", "r11", "memory", "cc");
  return result;
#endif
}
#if defined(__GNUC__) && !defined(__clang__) && defined(__arm__)
#pragma GCC pop_options
#endif
#endif

}  // namespace lifecycle_detail

}  // namespace yukiihook

#if defined(__GNUC__) || defined(__clang__)
#pragma GCC visibility pop
#endif

#endif  // YUKIIHOOK_SRC_INTERNAL_LIFECYCLE_HPP_
