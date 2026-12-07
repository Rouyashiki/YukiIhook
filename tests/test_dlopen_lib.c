// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Rouyashiki <https://rouyashiki.org>

#ifdef _FORTIFY_SOURCE
#undef _FORTIFY_SOURCE
#endif
#define _FORTIFY_SOURCE 0

#if defined(__linux__) && !defined(_GNU_SOURCE)
#define _GNU_SOURCE
#endif

#include <dlfcn.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#define DLOPEN_TEST_EXPORT __attribute__((visibility("default"), noinline))
#if defined(__clang__)
#define DLOPEN_DATA_EXPORT __attribute__((visibility("default"), no_sanitize("hwaddress")))
#else
#define DLOPEN_DATA_EXPORT __attribute__((visibility("default")))
#endif

typedef void (*ctor_cb_fn_t)(void);
typedef int (*has_dtor_cb_fn_t)(void);
typedef void (*dtor_cb_fn_t)(int, uintptr_t);

static int g_dlopen_ctor_result = 0;
static size_t g_dlopen_ctor_strlen = 0;
static int g_dlopen_local_arr[8] = {10, 20, 30, 40, 50, 60, 70, 80};

DLOPEN_DATA_EXPORT int yukiihook_dlopen_tagged_global = 5150;
DLOPEN_DATA_EXPORT int* yukiihook_dlopen_arr_end = &g_dlopen_local_arr[8];

DLOPEN_TEST_EXPORT int yukiihook_dlopen_read_globals(void) {
  return yukiihook_dlopen_tagged_global + g_dlopen_local_arr[0] + yukiihook_dlopen_arr_end[-1];
}

DLOPEN_TEST_EXPORT int yukiihook_dlopen_ctor_probe(int x) {
  volatile int v = x + 5;
  return v;
}

DLOPEN_TEST_EXPORT int yukiihook_dlopen_get_ctor_result(void) { return g_dlopen_ctor_result; }

DLOPEN_TEST_EXPORT size_t yukiihook_dlopen_get_ctor_strlen(void) { return g_dlopen_ctor_strlen; }

DLOPEN_TEST_EXPORT size_t yukiihook_dlopen_measure_str(const char* s) { return strlen(s); }

__attribute__((constructor)) static void yukiihook_dlopen_test_ctor(void) {
  const char* volatile sample = "payload";
  g_dlopen_ctor_result = yukiihook_dlopen_ctor_probe(10);
  g_dlopen_ctor_strlen = strlen(sample);
  void* sym = dlsym(RTLD_DEFAULT, "yukiihook_test_run_dlopen_ctor_cb");
  if (sym != 0) {
    ctor_cb_fn_t fn = (ctor_cb_fn_t)(uintptr_t)sym;
    fn();
  }
}

DLOPEN_TEST_EXPORT int yukiihook_dlopen_add(int a, int b) {
  volatile int x = a;
  volatile int y = b;
  return x + y;
}

DLOPEN_TEST_EXPORT int yukiihook_dlopen_mul(int a, int b) {
  volatile int x = a;
  volatile int y = b;
  return x * y;
}

DLOPEN_TEST_EXPORT int yukiihook_dlopen_mid_instr(int x) {
#if defined(__aarch64__) || defined(__arm__)
  __asm__ volatile("nop\n\tnop\n\tnop\n\tnop\n\t" : "+r"(x));
#endif
  volatile int y = x + 3;
  return y * 2;
}

__attribute__((destructor)) static void yukiihook_dlopen_test_dtor(void) {
  void* has_sym = dlsym(RTLD_DEFAULT, "yukiihook_test_has_dlopen_dtor_cb");
  if (has_sym == 0 || ((has_dtor_cb_fn_t)(uintptr_t)has_sym)() == 0) {
    return;
  }
  void* sym = dlsym(RTLD_DEFAULT, "yukiihook_test_run_dlopen_dtor_cb");
  if (sym != 0) {
    const char* volatile sample = "payload";
    const int add_res = yukiihook_dlopen_add(20, 22);
    const uintptr_t slen = (uintptr_t)strlen(sample);
    dtor_cb_fn_t fn = (dtor_cb_fn_t)(uintptr_t)sym;
    fn(add_res, slen);
  }
}
