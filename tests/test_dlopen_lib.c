// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Rouyashiki <https://rouyashiki.org>

#ifdef _FORTIFY_SOURCE
#undef _FORTIFY_SOURCE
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
static unsigned g_dlopen_ctor_count = 0;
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
DLOPEN_TEST_EXPORT unsigned yukiihook_dlopen_get_ctor_count(void) { return g_dlopen_ctor_count; }

DLOPEN_TEST_EXPORT size_t yukiihook_dlopen_get_ctor_strlen(void) { return g_dlopen_ctor_strlen; }

DLOPEN_TEST_EXPORT size_t yukiihook_dlopen_measure_str(const char* s) { return strlen(s); }

__attribute__((constructor)) static void yukiihook_dlopen_test_ctor(void) {
  ++g_dlopen_ctor_count;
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

__attribute__((visibility("hidden"), noinline)) int yukiihook_dlopen_hidden(int x) {
  __asm__ volatile(".rept 24\nnop\n.endr" : "+r"(x));
  return x + 9;
}

DLOPEN_TEST_EXPORT int yukiihook_dlopen_call_hidden(int x) { return yukiihook_dlopen_hidden(x); }

#if defined(__x86_64__)
__asm__(
    ".text\n.p2align 4\n"
    ".type yh_dlopen_call_leaf,@function\nyh_dlopen_call_leaf:\n"
    ".cfi_startproc\nmov $37,%eax\nret\n.cfi_endproc\n"
    ".size yh_dlopen_call_leaf,.-yh_dlopen_call_leaf\n"
    ".globl yukiihook_dlopen_native_call\n"
    ".type yukiihook_dlopen_native_call,@function\nyukiihook_dlopen_native_call:\n"
    ".cfi_startproc\nendbr64\npush %rbp\n.cfi_adjust_cfa_offset 8\n"
    ".cfi_offset %rbp,-16\ncall yh_dlopen_call_leaf\npop %rbp\n"
    ".cfi_adjust_cfa_offset -8\n.cfi_restore %rbp\nret\n.cfi_endproc\n"
    ".size yukiihook_dlopen_native_call,.-yukiihook_dlopen_native_call\n");
#elif defined(__i386__)
__asm__(
    ".text\n.p2align 4\n"
    ".type yh_dlopen_call_leaf,@function\nyh_dlopen_call_leaf:\n"
    ".cfi_startproc\nmov $37,%eax\nret\n.cfi_endproc\n"
    ".size yh_dlopen_call_leaf,.-yh_dlopen_call_leaf\n"
    ".globl yukiihook_dlopen_native_call\n"
    ".type yukiihook_dlopen_native_call,@function\nyukiihook_dlopen_native_call:\n"
    ".cfi_startproc\nendbr32\ncall yh_dlopen_call_leaf\nret\n.cfi_endproc\n"
    ".size yukiihook_dlopen_native_call,.-yukiihook_dlopen_native_call\n");
#endif

#if defined(__x86_64__)
__asm__(
    ".text\n.p2align 4\n"
    ".globl yukiihook_dlopen_no_cfi\n"
    ".type yukiihook_dlopen_no_cfi,@function\n"
    "yukiihook_dlopen_no_cfi:\n"
    "endbr64\n"
    ".rept 16\nnop\n.endr\n"
    "leal 41(%rdi),%eax\n"
    "ret\n"
    ".size yukiihook_dlopen_no_cfi,.-yukiihook_dlopen_no_cfi\n");
#elif defined(__i386__)
__asm__(
    ".text\n.p2align 4\n"
    ".globl yukiihook_dlopen_no_cfi\n"
    ".type yukiihook_dlopen_no_cfi,@function\n"
    "yukiihook_dlopen_no_cfi:\n"
    "endbr32\n"
    ".rept 16\nnop\n.endr\n"
    "movl 4(%esp),%eax\n"
    "addl $41,%eax\n"
    "ret\n"
    ".size yukiihook_dlopen_no_cfi,.-yukiihook_dlopen_no_cfi\n");
#endif

DLOPEN_TEST_EXPORT int yukiihook_dlopen_version_one(int x) {
  __asm__ volatile(".rept 24\nnop\n.endr" : "+r"(x));
  return x + 11;
}
DLOPEN_TEST_EXPORT int yukiihook_dlopen_version_two(int x) { return x + 22; }
__asm__(
    ".symver yukiihook_dlopen_version_one,yukiihook_dlopen_versioned@YUKIIHOOK_TEST_1\n"
    ".symver yukiihook_dlopen_version_two,yukiihook_dlopen_versioned@@YUKIIHOOK_TEST_2\n");
DLOPEN_TEST_EXPORT int yukiihook_dlopen_call_version_one(int x) {
  return yukiihook_dlopen_version_one(x);
}

#define DLOPEN_BUDGET_TARGET(index)                               \
  DLOPEN_TEST_EXPORT int yukiihook_dlopen_budget_##index(int x) { \
    __asm__ volatile(".rept 24\nnop\n.endr" : "+r"(x));           \
    return x + 100 + (index);                                     \
  }
DLOPEN_BUDGET_TARGET(0)
DLOPEN_BUDGET_TARGET(1)
DLOPEN_BUDGET_TARGET(2)
DLOPEN_BUDGET_TARGET(3)
DLOPEN_BUDGET_TARGET(4)
DLOPEN_BUDGET_TARGET(5)
DLOPEN_BUDGET_TARGET(6)
DLOPEN_BUDGET_TARGET(7)
DLOPEN_BUDGET_TARGET(8)
DLOPEN_BUDGET_TARGET(9)
DLOPEN_BUDGET_TARGET(10)
DLOPEN_BUDGET_TARGET(11)
DLOPEN_BUDGET_TARGET(12)
DLOPEN_BUDGET_TARGET(13)
DLOPEN_BUDGET_TARGET(14)
DLOPEN_BUDGET_TARGET(15)
DLOPEN_BUDGET_TARGET(16)
DLOPEN_BUDGET_TARGET(17)
DLOPEN_BUDGET_TARGET(18)
DLOPEN_BUDGET_TARGET(19)
#undef DLOPEN_BUDGET_TARGET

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
