// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Rouyashiki <https://rouyashiki.org>

#ifndef YUKIIHOOK_TESTS_TEST_SANITIZERS_H_
#define YUKIIHOOK_TESTS_TEST_SANITIZERS_H_

#if defined(__SANITIZE_THREAD__)
#define YUKIIHOOK_TEST_TSAN 1
#elif defined(__has_feature)
#if __has_feature(thread_sanitizer)
#define YUKIIHOOK_TEST_TSAN 1
#else
#define YUKIIHOOK_TEST_TSAN 0
#endif
#else
#define YUKIIHOOK_TEST_TSAN 0
#endif

#if defined(__SANITIZE_ADDRESS__)
#define YUKIIHOOK_TEST_ASAN 1
#elif defined(__has_feature)
#if __has_feature(address_sanitizer)
#define YUKIIHOOK_TEST_ASAN 1
#else
#define YUKIIHOOK_TEST_ASAN 0
#endif
#else
#define YUKIIHOOK_TEST_ASAN 0
#endif

#if defined(__linux__)
#include <stdlib.h>
#include <unistd.h>

#if defined(__cplusplus)
#define YUKIIHOOK_TEST_NULL nullptr
#define YUKIIHOOK_TEST_NULL_CHAR (static_cast<char*>(nullptr))
#else
#define YUKIIHOOK_TEST_NULL NULL
#define YUKIIHOOK_TEST_NULL_CHAR ((char*)NULL)
#endif

static inline void yukiihook_test_reexec_self(const char* argv0, const char* arg1,
                                              const char* arg2) {
  const char* loader = getenv("YUKIIHOOK_TEST_RUNTIME_LOADER");
  const char* libpath = getenv("YUKIIHOOK_TEST_RUNTIME_LIBPATH");
  const char* self_exe = getenv("YUKIIHOOK_TEST_SELF_EXE");
  if (loader != YUKIIHOOK_TEST_NULL && loader[0] != '\0' && libpath != YUKIIHOOK_TEST_NULL &&
      self_exe != YUKIIHOOK_TEST_NULL && self_exe[0] != '\0') {
    if (arg2 != YUKIIHOOK_TEST_NULL) {
      // NOLINTNEXTLINE(clang-analyzer-optin.taint.GenericTaint)
      execl(loader, loader, "--library-path", libpath, self_exe, arg1, arg2,
            YUKIIHOOK_TEST_NULL_CHAR);
    } else {
      // NOLINTNEXTLINE(clang-analyzer-optin.taint.GenericTaint)
      execl(loader, loader, "--library-path", libpath, self_exe, arg1, YUKIIHOOK_TEST_NULL_CHAR);
    }
    _exit(127);
  }
  if (arg2 != YUKIIHOOK_TEST_NULL) {
    execl("/proc/self/exe", argv0, arg1, arg2, YUKIIHOOK_TEST_NULL_CHAR);
  } else {
    execl("/proc/self/exe", argv0, arg1, YUKIIHOOK_TEST_NULL_CHAR);
  }
  _exit(127);
}

#undef YUKIIHOOK_TEST_NULL
#undef YUKIIHOOK_TEST_NULL_CHAR
#endif

#if defined(__linux__) && YUKIIHOOK_TEST_TSAN
// TSan starts its signal-proxy helper in a fork child. Ordinary isolated tests
// re-exec before initialization so the built-in native transport remains usable.
// Tests specifically exercising fork continue to use the inherited process.
static inline void yukiihook_test_exec_isolated(const char* selector) {
  yukiihook_test_reexec_self("yukiihook-test", "--tsan-case", selector);
}
#endif

#ifdef __cplusplus
#include <utility>

struct CallAbiDefault {};
struct CallAbiRegparm1 {};
struct CallAbiRegparm3 {};
struct CallAbiStdcall {};

// Runtime-generated entries have no compiler function-type prefix. Suppress
// only that prefix read at this boundary; address/undefined checks stay enabled.
template <typename Tag = CallAbiDefault, typename Fn, typename... Args>
#if defined(__clang__)
__attribute__((no_sanitize("function")))
#endif
decltype(auto) call_generated_entry(Fn fn, Args&&... args) {
  return fn(std::forward<Args>(args)...);
}
#endif

#endif  // YUKIIHOOK_TESTS_TEST_SANITIZERS_H_
