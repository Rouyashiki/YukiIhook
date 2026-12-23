// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Rouyashiki <https://rouyashiki.org>

#if defined(__linux__) && !defined(_GNU_SOURCE)
#define _GNU_SOURCE  // NOLINT(bugprone-reserved-identifier)
#endif

#include <stdatomic.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#if defined(__linux__)
#include <dirent.h>
#include <link.h>
#include <pthread.h>
#include <sys/mman.h>
#include <unistd.h>
#endif

// Include twice to verify standalone C11 idempotence.
#include "yukiihook.h"
// Second include for header guard verification.
#include "yukiihook.h"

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

// C11 ABI v1 enum and struct layout contracts.
_Static_assert(YUKIIHOOK_C_ABI_VERSION == 1U, "ABI version mismatch");
_Static_assert(YUKIIHOOK_C_IMAGE_PROVIDER_VERSION == 1U, "Image provider version mismatch");
_Static_assert(YUKIIHOOK_ANDROID_NATIVE_LINKER_MIN_API == 31U, "Linker baseline mismatch");
_Static_assert(YUKIIHOOK_C_SUCCESS == 0, "Error enum mismatch");
_Static_assert(YUKIIHOOK_C_UNSUPPORTED_PLATFORM == 24, "Error enum tail mismatch");
_Static_assert(YUKIIHOOK_C_UNHOOK_WAIT_CALLBACKS == (1U << 8), "Unhook flag mismatch");
_Static_assert(YUKIIHOOK_C_FEATURE_LINKER_API_BASELINE == 54, "Feature baseline enum mismatch");
_Static_assert(YUKIIHOOK_C_FEATURE_IDLE_STORAGE == 55, "Feature enum tail mismatch");

_Static_assert(sizeof(yukiihook_c_reclaim_policy) == 16U, "reclaim_policy size");
_Static_assert(offsetof(yukiihook_c_reclaim_policy, grace_period_ns) == 8U, "reclaim_policy off");
_Static_assert(sizeof(yukiihook_c_arm64_context) == 784U, "arm64_context size");
_Static_assert(offsetof(yukiihook_c_arm64_context, q) == 272U, "arm64_context q off");
_Static_assert(sizeof(yukiihook_c_arm32_context) == 328U, "arm32_context size");
_Static_assert(offsetof(yukiihook_c_arm32_context, d) == 72U, "arm32_context d off");
_Static_assert(sizeof(yukiihook_c_register_context) == 800U, "register_context size");
_Static_assert(offsetof(yukiihook_c_register_context, regs) == 16U, "register_context regs off");
_Static_assert(sizeof(yukiihook_c_pool_policy) == 48U, "pool_policy size");
_Static_assert(sizeof(yukiihook_c_fork_status) == 24U, "fork_status size");
_Static_assert(sizeof(yukiihook_c_linker_monitor_info) == 24U, "linker_monitor_info size");

#if UINTPTR_MAX == UINT64_MAX
_Static_assert(sizeof(yukiihook_c_patch_backend) == 56U, "patch_backend 64b size");
_Static_assert(offsetof(yukiihook_c_patch_backend, capabilities) == 32U, "patch_backend caps off");
_Static_assert(offsetof(yukiihook_c_patch_backend, pause_blocked_peers) == 40U,
               "patch_backend pause off");
_Static_assert(offsetof(yukiihook_c_patch_backend, resume_blocked_peers) == 48U,
               "patch_backend resume off");
_Static_assert(sizeof(yukiihook_c_paused_peer_frame) == 40U, "paused_peer_frame 64b size");
_Static_assert(sizeof(yukiihook_c_install_diagnostics) == 56U, "install_diagnostics 64b size");
_Static_assert(sizeof(yukiihook_c_install_options) == 48U, "install_options 64b size");
_Static_assert(offsetof(yukiihook_c_install_options, diagnostics) == 40U, "install_options diag");
_Static_assert(sizeof(yukiihook_c_hook_status) == 32U, "hook_status 64b size");
_Static_assert(sizeof(yukiihook_c_symbol_hook_options) == 48U, "symbol_hook_options 64b size");
_Static_assert(sizeof(yukiihook_c_symbol_hook_status) == 32U, "symbol_hook_status 64b size");
_Static_assert(sizeof(yukiihook_c_owned_mapping) == 40U, "owned_mapping 64b size");
_Static_assert(sizeof(yukiihook_c_image_view) == 72U, "image_view 64b size");
_Static_assert(sizeof(yukiihook_c_image_provider) == 56U, "image_provider 64b size");
_Static_assert(sizeof(yukiihook_c_symbol_info) == 304U, "symbol_info 64b size");
_Static_assert(sizeof(yukiihook_c_invocation_context) == 112U, "invocation_context 64b size");
_Static_assert(sizeof(yukiihook_c_invocation_listener) == 40U, "invocation_listener 64b size");
_Static_assert(sizeof(yukiihook_c_flight_record) == 200U, "flight_record 64b size");
_Static_assert(sizeof(yukiihook_c_address_info) == 584U, "address_info 64b size");
_Static_assert(sizeof(yukiihook_c_insn_target_info) == 24U, "insn_target_info 64b size");
_Static_assert(sizeof(yukiihook_c_backtrace_frame) == 24U, "backtrace_frame 64b size");
_Static_assert(sizeof(yukiihook_c_fork_callbacks) == 32U, "fork_callbacks 64b size");
_Static_assert(sizeof(yukiihook_c_fork_config) == 40U, "fork_config 64b size");
_Static_assert(sizeof(yukiihook_c_stub_info) == 32U, "stub_info 64b size");
#elif UINTPTR_MAX == UINT32_MAX && defined(__ARM_EABI__)
_Static_assert(sizeof(yukiihook_c_patch_backend) == 36U, "patch_backend 32b size");
_Static_assert(offsetof(yukiihook_c_patch_backend, capabilities) == 20U, "patch_backend caps off");
_Static_assert(offsetof(yukiihook_c_patch_backend, pause_blocked_peers) == 28U,
               "patch_backend pause off");
_Static_assert(offsetof(yukiihook_c_patch_backend, resume_blocked_peers) == 32U,
               "patch_backend resume off");
_Static_assert(sizeof(yukiihook_c_paused_peer_frame) == 32U, "paused_peer_frame 32b size");
_Static_assert(sizeof(yukiihook_c_install_diagnostics) == 40U, "install_diagnostics 32b size");
_Static_assert(sizeof(yukiihook_c_install_options) == 28U, "install_options 32b size");
_Static_assert(offsetof(yukiihook_c_install_options, diagnostics) == 24U, "install_options diag");
_Static_assert(sizeof(yukiihook_c_hook_status) == 24U, "hook_status 32b size");
_Static_assert(sizeof(yukiihook_c_symbol_hook_options) == 32U, "symbol_hook_options 32b size");
_Static_assert(sizeof(yukiihook_c_symbol_hook_status) == 24U, "symbol_hook_status 32b size");
_Static_assert(sizeof(yukiihook_c_owned_mapping) == 32U, "owned_mapping 32b size");
_Static_assert(sizeof(yukiihook_c_image_view) == 48U, "image_view 32b size");
_Static_assert(sizeof(yukiihook_c_image_provider) == 32U, "image_provider 32b size");
_Static_assert(sizeof(yukiihook_c_symbol_info) == 296U, "symbol_info 32b size");
_Static_assert(sizeof(yukiihook_c_invocation_context) == 96U, "invocation_context 32b size");
_Static_assert(sizeof(yukiihook_c_invocation_listener) == 28U, "invocation_listener 32b size");
_Static_assert(sizeof(yukiihook_c_flight_record) == 192U, "flight_record 32b size");
_Static_assert(sizeof(yukiihook_c_address_info) == 568U, "address_info 32b size");
_Static_assert(sizeof(yukiihook_c_insn_target_info) == 20U, "insn_target_info 32b size");
_Static_assert(sizeof(yukiihook_c_backtrace_frame) == 16U, "backtrace_frame 32b size");
_Static_assert(sizeof(yukiihook_c_fork_callbacks) == 16U, "fork_callbacks 32b size");
_Static_assert(sizeof(yukiihook_c_fork_config) == 28U, "fork_config 32b size");
_Static_assert(sizeof(yukiihook_c_stub_info) == 28U, "stub_info 32b size");
#endif

#define TEST_CHECK(cond)                                                         \
  do {                                                                           \
    if (!(cond)) {                                                               \
      fprintf(stderr, "CHECK FAILED at %s:%d: %s\n", __FILE__, __LINE__, #cond); \
      abort();                                                                   \
    }                                                                            \
  } while (0)

static uint32_t g_mock_calls = 0;

static uint8_t mock_kernel_patch(uintptr_t addr, const void* expected, const void* replacement,
                                 size_t len, uint32_t flags, void* user_data) {
  uint32_t* counter = (uint32_t*)user_data;
  if (counter != NULL) ++(*counter);
  return yukiihook_c_userspace_patch_checked(addr, expected, replacement, len, flags, NULL);
}

static void* patch_fn_to_void_ptr(yukiihook_c_patch_checked_fn fn) {
  void* out = NULL;
  memcpy((void*)&out, (const void*)&fn, sizeof(out));
  return out;
}

#if defined(__linux__)
static int running_under_qemu_linux_user(void) {
  if (getenv("YUKIIHOOK_UNDER_QEMU") != NULL) return 1;
  DIR* dir = opendir("/proc/self/task");
  if (dir == NULL) return 0;
  unsigned total = 0U;
  int saw_qemu_comm = 0;
  struct dirent* ent = NULL;
  while ((ent = readdir(dir)) != NULL) {
    if (ent->d_name[0] < '0' || ent->d_name[0] > '9') continue;
    ++total;
    char path[300];
    snprintf(path, sizeof(path), "/proc/self/task/%.64s/comm", ent->d_name);
    FILE* f = fopen(path, "r");
    if (f != NULL) {
      char comm[64];
      memset(comm, 0, sizeof(comm));
      if (fgets(comm, (int)sizeof(comm), f) != NULL && strncmp(comm, "qemu-", 5U) == 0) {
        saw_qemu_comm = 1;
      }
      fclose(f);
    }
  }
  closedir(dir);
  return total > 1U && saw_qemu_comm != 0;
}

static atomic_int g_alloc_stop = 0;

static void* allocator_worker(void* arg) {
  (void)arg;
  while (atomic_load_explicit(&g_alloc_stop, memory_order_relaxed) == 0) {
    void* p = malloc(128U);
    TEST_CHECK(p != NULL);
    memset(p, 0x5a, 128U);
    free(p);
  }
  return NULL;
}

static void test_patch_and_quiesce(void) {
  const size_t page_size = (size_t)sysconf(_SC_PAGESIZE);
  void* page = mmap(NULL, page_size, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  TEST_CHECK(page != MAP_FAILED);

  uint8_t initial[16], rep12[12];
  for (size_t i = 0; i != sizeof(initial); ++i) initial[i] = (uint8_t)(0x10U + i);
  for (size_t i = 0; i != sizeof(rep12); ++i) rep12[i] = (uint8_t)(0xa0U + i);
  memcpy(page, initial, sizeof(initial));
  TEST_CHECK(mprotect(page, page_size, PROT_READ | PROT_EXEC) == 0);

  const uintptr_t addr = (uintptr_t)page;
  const uint32_t wrong_exp = 0xdeadbeefU, rep32 = 0x55667788U;
  uint32_t exp32 = 0;
  memcpy(&exp32, initial, sizeof(exp32));
  const uint32_t atomic_fl =
      YUKIIHOOK_C_PATCH_FLAG_SINGLE_WORD_ATOMIC | YUKIIHOOK_C_PATCH_FLAG_QUIESCED;
  TEST_CHECK(yukiihook_c_userspace_patch_checked(addr, &wrong_exp, &rep32, 4U, atomic_fl, NULL) ==
             YUKIIHOOK_C_PATCH_RESULT_REJECTED);
  TEST_CHECK(yukiihook_c_userspace_patch_checked(addr, &exp32, &rep32, 4U, atomic_fl, NULL) ==
             YUKIIHOOK_C_PATCH_RESULT_APPLIED);
  TEST_CHECK(yukiihook_c_userspace_patch_checked(addr, &rep32, &exp32, 4U, atomic_fl, NULL) ==
             YUKIIHOOK_C_PATCH_RESULT_APPLIED);

#if !YUKIIHOOK_TEST_TSAN
  const int under_qemu = running_under_qemu_linux_user();
  pthread_t worker;
  if (!under_qemu) {
    atomic_store_explicit(&g_alloc_stop, 0, memory_order_relaxed);
    TEST_CHECK(pthread_create(&worker, NULL, allocator_worker, NULL) == 0);
  }
#endif
  for (unsigned iter = 0; iter != 4U; ++iter) {
    TEST_CHECK(yukiihook_c_userspace_patch_checked(addr, initial, rep12, sizeof(rep12),
                                                   YUKIIHOOK_C_PATCH_FLAG_QUIESCED,
                                                   NULL) == YUKIIHOOK_C_PATCH_RESULT_APPLIED);
    TEST_CHECK(yukiihook_c_userspace_patch_checked(addr, rep12, initial, sizeof(rep12),
                                                   YUKIIHOOK_C_PATCH_FLAG_QUIESCED,
                                                   NULL) == YUKIIHOOK_C_PATCH_RESULT_APPLIED);
  }
#if !YUKIIHOOK_TEST_TSAN
  if (!under_qemu) {
    atomic_store_explicit(&g_alloc_stop, 1, memory_order_relaxed);
    TEST_CHECK(pthread_join(worker, NULL) == 0);
  }
#endif
  TEST_CHECK(memcmp(page, initial, sizeof(initial)) == 0 && munmap(page, page_size) == 0);

  void* shared_page =
      mmap(NULL, page_size, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
  TEST_CHECK(shared_page != MAP_FAILED);
  memcpy(shared_page, &exp32, sizeof(exp32));
  TEST_CHECK(mprotect(shared_page, page_size, PROT_READ | PROT_EXEC) == 0);
  TEST_CHECK(yukiihook_c_userspace_patch_checked((uintptr_t)shared_page, &exp32, &rep32, 4U,
                                                 atomic_fl,
                                                 NULL) == YUKIIHOOK_C_PATCH_RESULT_REJECTED);
  TEST_CHECK(munmap(shared_page, page_size) == 0);
}
#endif

// Use the link names an application compiled with the original v1 headers imports.
extern void legacy_install_init(void*) __asm__("yukiihook_c_install_options_init");
extern void legacy_symbol_init(void*) __asm__("yukiihook_c_symbol_hook_options_init");

#if defined(__linux__)
typedef struct {
  int found;
  yukiihook_c_image_view view;
  char name_buf[512];
} CHostImageLookup;

static int find_libc_phdr_cb(struct dl_phdr_info* info, size_t size, void* data) {
  (void)size;
  CHostImageLookup* out = (CHostImageLookup*)data;
  if (out->found || info == NULL || info->dlpi_phdr == NULL || info->dlpi_phnum == 0U ||
      info->dlpi_phnum > 64U) {
    return 0;
  }
  yukiihook_c_image_view v;
  memset(&v, 0, sizeof(v));
  v.struct_size = sizeof(v);
  v.flags = YUKIIHOOK_C_IMAGE_FLAG_SYSTEM;
  v.load_bias = (uintptr_t)info->dlpi_addr;
  v.program_headers = info->dlpi_phdr;
  v.program_header_count = (size_t)info->dlpi_phnum;
  if (info->dlpi_name != NULL && info->dlpi_name[0] != '\0') {
    snprintf(out->name_buf, sizeof(out->name_buf), "%s", info->dlpi_name);
    v.name = out->name_buf;
  }
  yukiihook_c_symbol_info sym_info;
  memset(&sym_info, 0, sizeof(sym_info));
  sym_info.struct_size = sizeof(sym_info);
  if (yukiihook_c_resolve_image_symbol(&v, "strlen", NULL, YUKIIHOOK_C_RESOLVE_DYNSYM, &sym_info) ==
      YUKIIHOOK_C_SUCCESS) {
    out->view = v;
    out->found = 1;
    return 1;
  }
  return 0;
}

typedef struct {
  int found_strlen;
  uintptr_t load_bias;
  size_t count;
  int stop_after_one;
} CHostEnumState;

static int visit_image_sym_cb(const yukiihook_c_symbol_info* info, const char* sym_name,
                              const char* sym_version, void* user_data) {
  (void)sym_version;
  CHostEnumState* st = (CHostEnumState*)user_data;
  if (info == NULL || sym_name == NULL || st == NULL) return 1;
  ++st->count;
  if (strcmp(sym_name, "strlen") == 0) {
    TEST_CHECK(info->address != NULL && info->load_bias == st->load_bias);
    st->found_strlen = 1;
  }
  return st->stop_after_one ? 1 : 0;
}

static void test_resolve_image_symbol_c(void) {
  CHostImageLookup lookup;
  memset(&lookup, 0, sizeof(lookup));
  dl_iterate_phdr(find_libc_phdr_cb, &lookup);
  TEST_CHECK(lookup.found == 1);

  yukiihook_c_symbol_info sym_info;
  memset(&sym_info, 0, sizeof(sym_info));
  sym_info.struct_size = sizeof(sym_info);
  TEST_CHECK(yukiihook_c_resolve_image_symbol(NULL, "strlen", NULL, 0U, &sym_info) ==
             YUKIIHOOK_C_NULL_POINTER);
  TEST_CHECK(yukiihook_c_resolve_image_symbol(&lookup.view, NULL, NULL, 0U, &sym_info) ==
             YUKIIHOOK_C_NULL_POINTER);
  TEST_CHECK(yukiihook_c_resolve_image_symbol(&lookup.view, "strlen", NULL, 0U, NULL) ==
             YUKIIHOOK_C_NULL_POINTER);
  TEST_CHECK(yukiihook_c_resolve_image_symbol(&lookup.view, "", NULL, 0U, &sym_info) ==
             YUKIIHOOK_C_INVALID_ARGUMENT);
  TEST_CHECK(yukiihook_c_resolve_image_symbol(&lookup.view, "strlen", NULL,
                                              YUKIIHOOK_C_RESOLVE_PROVIDER,
                                              &sym_info) == YUKIIHOOK_C_INVALID_ARGUMENT);

  TEST_CHECK(yukiihook_c_resolve_image_symbol(&lookup.view, "strlen", NULL, 0U, &sym_info) ==
             YUKIIHOOK_C_SUCCESS);
  TEST_CHECK(sym_info.address != NULL && sym_info.load_bias == lookup.view.load_bias);
  TEST_CHECK(yukiihook_c_resolve_image_symbol(&lookup.view, "__yukiihook_nonexistent_sym_xyz", NULL,
                                              YUKIIHOOK_C_RESOLVE_DYNSYM,
                                              &sym_info) == YUKIIHOOK_C_NOT_FOUND);
  if (!yukiihook_c_has_feature(YUKIIHOOK_C_FEATURE_SYMBOL_RESOLVER)) {
    TEST_CHECK(yukiihook_c_resolve_image_symbol(&lookup.view, "strlen", NULL,
                                                YUKIIHOOK_C_RESOLVE_SYMTAB,
                                                &sym_info) == YUKIIHOOK_C_FEATURE_DISABLED);
    TEST_CHECK(yukiihook_c_resolve_image_symbol(&lookup.view, "strlen", NULL,
                                                YUKIIHOOK_C_RESOLVE_ALLOW_CLONE_SUFFIX,
                                                &sym_info) == YUKIIHOOK_C_FEATURE_DISABLED);
  }

  CHostEnumState enum_st;
  memset(&enum_st, 0, sizeof(enum_st));
  enum_st.load_bias = lookup.view.load_bias;
  TEST_CHECK(yukiihook_c_enumerate_image_symbols(NULL, 0U, visit_image_sym_cb, &enum_st) ==
             YUKIIHOOK_C_NULL_POINTER);
  TEST_CHECK(yukiihook_c_enumerate_image_symbols(&lookup.view, 0U, NULL, &enum_st) ==
             YUKIIHOOK_C_NULL_POINTER);
  TEST_CHECK(yukiihook_c_enumerate_image_symbols(&lookup.view, YUKIIHOOK_C_RESOLVE_PROVIDER,
                                                 visit_image_sym_cb,
                                                 &enum_st) == YUKIIHOOK_C_INVALID_ARGUMENT);
  TEST_CHECK(yukiihook_c_enumerate_image_symbols(
                 &lookup.view, YUKIIHOOK_C_RESOLVE_ALLOW_CLONE_SUFFIX, visit_image_sym_cb,
                 &enum_st) == YUKIIHOOK_C_INVALID_ARGUMENT);
  TEST_CHECK(yukiihook_c_enumerate_image_symbols(
                 &lookup.view, YUKIIHOOK_C_RESOLVE_DYNSYM | YUKIIHOOK_C_RESOLVE_NO_CACHE,
                 visit_image_sym_cb, &enum_st) == YUKIIHOOK_C_SUCCESS);
  TEST_CHECK(enum_st.found_strlen == 1 && enum_st.count >= 1U);

  enum_st.count = 0U;
  enum_st.found_strlen = 0;
  enum_st.stop_after_one = 1;
  TEST_CHECK(yukiihook_c_enumerate_image_symbols(
                 &lookup.view, YUKIIHOOK_C_RESOLVE_DYNSYM | YUKIIHOOK_C_RESOLVE_NO_CACHE,
                 visit_image_sym_cb, &enum_st) == YUKIIHOOK_C_SUCCESS);
  TEST_CHECK(enum_st.count == 1U);

  yukiihook_c_image_view closing_view = lookup.view;
  closing_view.flags |= YUKIIHOOK_C_IMAGE_FLAG_CLOSING;
  enum_st.count = 0U;
  enum_st.stop_after_one = 0;
  TEST_CHECK(yukiihook_c_enumerate_image_symbols(&closing_view, YUKIIHOOK_C_RESOLVE_DYNSYM,
                                                 visit_image_sym_cb,
                                                 &enum_st) == YUKIIHOOK_C_NOT_FOUND);
  TEST_CHECK(enum_st.count == 0U);
  if (!yukiihook_c_has_feature(YUKIIHOOK_C_FEATURE_SYMBOL_RESOLVER)) {
    TEST_CHECK(yukiihook_c_enumerate_image_symbols(&lookup.view, YUKIIHOOK_C_RESOLVE_SYMTAB,
                                                   visit_image_sym_cb,
                                                   &enum_st) == YUKIIHOOK_C_FEATURE_DISABLED);
  }
}
#endif

static void test_abi_and_policies(void) {
  yukiihook_c_install_options install_init;
  yukiihook_c_symbol_hook_options symbol_init;
  memset(&install_init, 0xa5, sizeof(install_init));
  memset(&symbol_init, 0xa5, sizeof(symbol_init));
  legacy_install_init(&install_init);
  legacy_symbol_init(&symbol_init);
  TEST_CHECK(install_init.struct_size == sizeof(install_init) && install_init.diagnostics == NULL);
  TEST_CHECK(symbol_init.struct_size == sizeof(symbol_init) && symbol_init.sym_version == NULL &&
             symbol_init.resolve_flags == 0U && symbol_init.reserved == 0U);
  memset(&install_init, 0xa5, sizeof(install_init));
  memset(&symbol_init, 0xa5, sizeof(symbol_init));
  yukiihook_c_install_options_init_sized(&install_init,
                                         offsetof(yukiihook_c_install_options, diagnostics));
  yukiihook_c_symbol_hook_options_init_sized(
      &symbol_init, offsetof(yukiihook_c_symbol_hook_options, sym_version));
  TEST_CHECK(install_init.struct_size == offsetof(yukiihook_c_install_options, diagnostics));
  TEST_CHECK(symbol_init.struct_size == offsetof(yukiihook_c_symbol_hook_options, sym_version));
  for (size_t i = install_init.struct_size; i < sizeof(install_init); ++i)
    TEST_CHECK(((unsigned char*)&install_init)[i] == 0xa5);
  for (size_t i = symbol_init.struct_size; i < sizeof(symbol_init); ++i)
    TEST_CHECK(((unsigned char*)&symbol_init)[i] == 0xa5);
  yukiihook_c_install_options_init(&install_init);
  yukiihook_c_symbol_hook_options_init(&symbol_init);
  TEST_CHECK(install_init.struct_size == sizeof(install_init) && install_init.diagnostics == NULL);
  TEST_CHECK(symbol_init.struct_size == sizeof(symbol_init) && symbol_init.sym_version == NULL &&
             symbol_init.resolve_flags == 0U && symbol_init.reserved == 0U);

  TEST_CHECK(yukiihook_c_get_abi_version() == YUKIIHOOK_C_ABI_VERSION &&
             yukiihook_c_has_feature(YUKIIHOOK_C_FEATURE_USERSPACE_BACKEND) == 1 &&
             yukiihook_c_has_feature(YUKIIHOOK_C_FEATURE_ARM64_ENGINE) == YUKIIHOOK_ARCH_ARM64 &&
             yukiihook_c_has_feature(YUKIIHOOK_C_FEATURE_ARM32_ENGINE) == YUKIIHOOK_ARCH_ARM32 &&
             yukiihook_c_has_feature(YUKIIHOOK_C_FEATURE_HOOK_CHAIN) == YUKIIHOOK_ARCH_SUPPORTED &&
             yukiihook_c_has_feature(YUKIIHOOK_C_FEATURE_FORK_SAFETY) == 1 &&
             yukiihook_c_has_feature(YUKIIHOOK_C_FEATURE_LINKER_API_BASELINE) ==
                 yukiihook_c_has_feature(YUKIIHOOK_C_FEATURE_SYMBOL_HOOK) &&
             yukiihook_c_has_feature(YUKIIHOOK_C_FEATURE_IDLE_STORAGE) == 1 &&
             yukiihook_c_has_feature(9999U) == 0);

  TEST_CHECK(yukiihook_c_begin_transaction() == YUKIIHOOK_C_SUCCESS);
  TEST_CHECK(yukiihook_c_trim_idle_storage() == YUKIIHOOK_C_INVALID_ARGUMENT);
  TEST_CHECK(yukiihook_c_abort_transaction() == YUKIIHOOK_C_SUCCESS);

  TEST_CHECK(strcmp(yukiihook_c_error_name(YUKIIHOOK_C_SUCCESS), "success") == 0 &&
             strcmp(yukiihook_c_error_name(YUKIIHOOK_C_INDETERMINATE), "indeterminate") == 0 &&
             strcmp(yukiihook_c_error_name(YUKIIHOOK_C_FORK_IN_PROGRESS), "fork_in_progress") == 0);

  yukiihook_c_hook_abandon(NULL);
  yukiihook_c_chain_abandon_node(NULL);
  yukiihook_c_listener_abandon(NULL);
  yukiihook_c_symbol_hook_abandon(NULL);

  yukiihook_c_invocation_context forged_ctx;
  memset(&forged_ctx, 0, sizeof(forged_ctx));
  forged_ctx.struct_size = sizeof(forged_ctx);
  if (yukiihook_c_has_feature(YUKIIHOOK_C_FEATURE_LISTENER_SHORT_CIRCUIT)) {
    TEST_CHECK(
        yukiihook_c_invocation_skip_original(NULL) == YUKIIHOOK_C_NULL_POINTER &&
        yukiihook_c_invocation_return_u64(&forged_ctx, 7ULL) == YUKIIHOOK_C_INVALID_ARGUMENT &&
        yukiihook_c_invocation_return_f32(&forged_ctx, 1.5f) == YUKIIHOOK_C_INVALID_ARGUMENT &&
        yukiihook_c_invocation_return_f64(&forged_ctx, 2.5) == YUKIIHOOK_C_INVALID_ARGUMENT &&
        yukiihook_c_invocation_is_original_skipped(&forged_ctx) == 0);
  } else if (YUKIIHOOK_ARCH_SUPPORTED) {
    TEST_CHECK(
        yukiihook_c_invocation_skip_original(&forged_ctx) == YUKIIHOOK_C_FEATURE_DISABLED &&
        yukiihook_c_invocation_return_u64(&forged_ctx, 7ULL) == YUKIIHOOK_C_FEATURE_DISABLED &&
        yukiihook_c_invocation_return_f32(&forged_ctx, 1.5f) == YUKIIHOOK_C_FEATURE_DISABLED &&
        yukiihook_c_invocation_return_f64(&forged_ctx, 2.5) == YUKIIHOOK_C_FEATURE_DISABLED &&
        yukiihook_c_invocation_is_original_skipped(&forged_ctx) == 0);
  } else {
    const int32_t rc = yukiihook_c_invocation_return_u64(&forged_ctx, 7ULL);
    TEST_CHECK((rc == YUKIIHOOK_C_INVALID_ARGUMENT || rc == YUKIIHOOK_C_FEATURE_DISABLED) &&
               yukiihook_c_invocation_is_original_skipped(&forged_ctx) == 0);
  }

  void* slot_val = (void*)(uintptr_t)0x12345678U;
  TEST_CHECK(yukiihook_c_load_original_slot(&slot_val) == slot_val &&
             yukiihook_c_load_original_slot(NULL) == NULL);
#if YUKIIHOOK_ARCH_ARM64
  void* untagged = (void*)(((uintptr_t)&slot_val) & (uintptr_t)0x00ffffffffffffffULL);
  TEST_CHECK(yukiihook_c_strip_pac((void*)(((uintptr_t)untagged) | ((uintptr_t)0x55U << 56U))) ==
             untagged);
#else
  TEST_CHECK(yukiihook_c_strip_pac((void*)&slot_val) == (void*)&slot_val);
#endif

  const uint8_t scan_buf[16] = {0x10U, 0x20U, 0x3aU, 0x4bU, 0x00U, 0x99U, 0x10U, 0x20U,
                                0x3fU, 0x4bU, 0x77U, 0x88U, 0x00U, 0x00U, 0x00U, 0x00U};
  void* scan_hits[4] = {NULL, NULL, NULL, NULL};
  size_t scan_total = 99U;
  if (yukiihook_c_has_feature(YUKIIHOOK_C_FEATURE_PATTERN_SCAN)) {
    TEST_CHECK(yukiihook_c_scan_pattern(scan_buf, sizeof(scan_buf), "10 20 3? 4B", 0U, scan_hits,
                                        4U, &scan_total) == YUKIIHOOK_C_SUCCESS &&
               scan_total == 2U && scan_hits[0] == (void*)(scan_buf + 0U) &&
               scan_hits[1] == (void*)(scan_buf + 6U));
  } else {
    TEST_CHECK(yukiihook_c_scan_pattern(scan_buf, sizeof(scan_buf), "10 20 3? 4B", 0U, scan_hits,
                                        4U, &scan_total) == YUKIIHOOK_C_FEATURE_DISABLED &&
               scan_total == 0U);
  }

  TEST_CHECK(yukiihook_c_userspace_discard_cow(0U, NULL, NULL, 4U, NULL) ==
             YUKIIHOOK_C_PATCH_RESULT_REJECTED);

#if defined(__linux__)
  test_resolve_image_symbol_c();
#endif

  yukiihook_c_pool_policy pool_pol;
  memset(&pool_pol, 0, sizeof(pool_pol));
  pool_pol.struct_size = sizeof(pool_pol);
  TEST_CHECK(yukiihook_c_get_pool_policy(&pool_pol) == YUKIIHOOK_C_SUCCESS);
  pool_pol.mapping_mode = 99U;
  TEST_CHECK(yukiihook_c_set_pool_policy(&pool_pol) == YUKIIHOOK_C_INVALID_ARGUMENT &&
             yukiihook_c_set_pool_policy(NULL) == YUKIIHOOK_C_SUCCESS);

  yukiihook_c_reclaim_policy rpol;
  memset(&rpol, 0, sizeof(rpol));
  rpol.struct_size = sizeof(rpol);
  TEST_CHECK(yukiihook_c_get_reclaim_policy(&rpol) == YUKIIHOOK_C_SUCCESS);
  rpol.mode = YUKIIHOOK_C_RECLAIM_MANUAL_ONLY;
  rpol.grace_period_ns = 1000000ULL;
  TEST_CHECK(yukiihook_c_set_reclaim_policy(&rpol) == YUKIIHOOK_C_SUCCESS &&
             yukiihook_c_set_reclaim_policy(NULL) == YUKIIHOOK_C_SUCCESS);

  yukiihook_c_ignore_current_thread();
  yukiihook_c_ignore_current_thread();
  TEST_CHECK(yukiihook_c_is_current_thread_ignored() == 1);
  yukiihook_c_unignore_current_thread();
  yukiihook_c_unignore_current_thread();
  TEST_CHECK(yukiihook_c_is_current_thread_ignored() == 0);

  TEST_CHECK(yukiihook_c_abort_transaction() == YUKIIHOOK_C_INVALID_ARGUMENT &&
             yukiihook_c_begin_transaction() == YUKIIHOOK_C_SUCCESS &&
             yukiihook_c_abort_transaction() == YUKIIHOOK_C_SUCCESS);

  yukiihook_c_patch_backend v1_backend;
  memset(&v1_backend, 0, sizeof(v1_backend));
  v1_backend.struct_size = (uint32_t)offsetof(yukiihook_c_patch_backend, capabilities);
  v1_backend.kind = YUKIIHOOK_C_BACKEND_KERNEL;
  v1_backend.patch_checked = mock_kernel_patch;
  v1_backend.user_data = &g_mock_calls;
  TEST_CHECK(yukiihook_c_set_backend(&v1_backend) == YUKIIHOOK_C_SUCCESS);
  TEST_CHECK(yukiihook_c_set_backend(NULL) == YUKIIHOOK_C_SUCCESS);

  // Truncated v1-sized install_options must not read past struct_size.
  const size_t v1_opts_sz = offsetof(yukiihook_c_install_options, diagnostics);
  uint8_t* raw_v1 = (uint8_t*)calloc(1U, v1_opts_sz);
  TEST_CHECK(raw_v1 != NULL);
  const uint32_t sz_field = (uint32_t)v1_opts_sz;
  memcpy(raw_v1, &sz_field, sizeof(sz_field));
  void* orig_dummy = (void*)(uintptr_t)0x1234U;
  yukiihook_c_hook* hook_dummy = NULL;
  TEST_CHECK(yukiihook_c_hook_install(NULL, NULL, (const yukiihook_c_install_options*)raw_v1,
                                      &orig_dummy, &hook_dummy) == YUKIIHOOK_C_NULL_POINTER);
  TEST_CHECK(orig_dummy == NULL && hook_dummy == NULL);
  free(raw_v1);

  void* mock_raw = patch_fn_to_void_ptr(mock_kernel_patch);
  yukiihook_c_install_options bad_inst;
  yukiihook_c_install_options_init(&bad_inst);
  bad_inst.max_patch_size = 1U;
  yukiihook_c_symbol_hook_options sym_opts;
  yukiihook_c_symbol_hook_options_init(&sym_opts);
  sym_opts.install_options = &bad_inst;
  yukiihook_c_symbol_hook* sym_h = NULL;
  if (yukiihook_c_has_feature(YUKIIHOOK_C_FEATURE_SYMBOL_HOOK)) {
    TEST_CHECK(yukiihook_c_symbol_hook_install("libmissing_c_test.so", "sym", mock_raw, &sym_opts,
                                               NULL, &sym_h) == YUKIIHOOK_C_INVALID_ARGUMENT);
    sym_opts.install_options = NULL;
    TEST_CHECK(yukiihook_c_symbol_hook_install("libmissing_c_test.so", "sym", mock_raw, &sym_opts,
                                               NULL, &sym_h) == YUKIIHOOK_C_SUCCESS);
    yukiihook_c_symbol_hook_status sym_st;
    memset(&sym_st, 0, sizeof(sym_st));
    sym_st.struct_size = sizeof(sym_st);
    TEST_CHECK(yukiihook_c_symbol_hook_status_query(sym_h, &sym_st) == YUKIIHOOK_C_SUCCESS);
    TEST_CHECK(sym_st.state == YUKIIHOOK_C_SYM_STATE_PENDING);
    TEST_CHECK(yukiihook_c_symbol_hook_uninstall(sym_h, YUKIIHOOK_C_UNHOOK_RESTORE_BYTES) ==
               YUKIIHOOK_C_SUCCESS);
    yukiihook_c_linker_monitor_shutdown();
  } else {
    sym_opts.install_options = NULL;
    TEST_CHECK(yukiihook_c_symbol_hook_install("libmissing_c_test.so", "sym", mock_raw, &sym_opts,
                                               NULL, &sym_h) == YUKIIHOOK_C_FEATURE_DISABLED &&
               sym_h == NULL);
  }
}

#if YUKIIHOOK_ARCH_SUPPORTED
typedef int (*sample_fn_t)(int);

static void* g_orig_sample_slot = NULL;
static void* g_chain_orig_1_slot = NULL;
static void* g_chain_orig_2_slot = NULL;
static uint32_t g_sc_orig_runs = 0U;

static void* sample_fn_to_void_ptr(sample_fn_t fn) {
  void* out = NULL;
  memcpy((void*)&out, (const void*)&fn, sizeof(out));
  return out;
}

static sample_fn_t void_ptr_to_sample_fn(void* raw) {
  sample_fn_t fn = NULL;
  memcpy((void*)&fn, (const void*)&raw, sizeof(fn));
  return fn;
}

__attribute__((noinline)) static int sample_target(int x) {
  volatile int acc = x + 10;
  return acc + 3;
}

__attribute__((noinline)) static int sample_hook(int x) {
  return void_ptr_to_sample_fn(yukiihook_c_load_original_slot(&g_orig_sample_slot))(x) * 2;
}

__attribute__((noinline)) static int chain_target(int x) {
  volatile int acc = x + 5;
  return acc + 1;
}

__attribute__((noinline)) static int chain_hook_1(int x) {
  return void_ptr_to_sample_fn(yukiihook_c_load_original_slot(&g_chain_orig_1_slot))(x) + 100;
}

__attribute__((noinline)) static int chain_hook_2(int x) {
  return void_ptr_to_sample_fn(yukiihook_c_load_original_slot(&g_chain_orig_2_slot))(x) + 1000;
}

__attribute__((noinline)) static int closure_replacement_c(int x) {
  const int* delta = (const int*)yukiihook_c_get_current_hook_data();
  sample_fn_t orig = void_ptr_to_sample_fn(yukiihook_c_get_current_original());
  TEST_CHECK(delta != NULL && orig != NULL && yukiihook_c_get_current_caller_address() != NULL);
  return orig(x) + *delta;
}

__attribute__((noinline)) static int sc_c_target(int x) {
  ++g_sc_orig_runs;
  volatile int acc = x * 3 + 1;
  return acc;
}

__attribute__((noinline)) static double sc_c_f64_target(double x) {
  ++g_sc_orig_runs;
  volatile double acc = x * 3.0 + 0.25;
  return acc;
}

static void c_listener_enter(yukiihook_c_invocation_context* ctx) {
  uint32_t* hits = (uint32_t*)ctx->listener_user_data;
  ++(*hits);
  ctx->invocation_data[0] = 0x55aaU;
}

static void c_listener_leave(yukiihook_c_invocation_context* ctx) {
  TEST_CHECK(ctx->invocation_data[0] == 0x55aaU);
  uint32_t* hits = (uint32_t*)ctx->listener_user_data;
  *hits += 10U;
}

static void c_sc_enter(yukiihook_c_invocation_context* ctx) {
  const int* mode = (const int*)ctx->listener_user_data;
  if (*mode == 1) {
    TEST_CHECK(yukiihook_c_invocation_return_u64(ctx, 987ULL) == YUKIIHOOK_C_SUCCESS);
    TEST_CHECK(yukiihook_c_invocation_is_original_skipped(ctx) == 1);
  } else if (*mode == 2) {
    TEST_CHECK(yukiihook_c_invocation_return_f64(ctx, -19.5) == YUKIIHOOK_C_SUCCESS);
  }
}

static void test_live_c_lifecycle(void) {
  int qemu_bypass = 0;
  yukiihook_c_patch_backend kernel_backend;
  memset(&kernel_backend, 0, sizeof(kernel_backend));
  kernel_backend.struct_size = sizeof(kernel_backend);
  kernel_backend.kind = YUKIIHOOK_C_BACKEND_KERNEL;
  kernel_backend.patch_checked = mock_kernel_patch;
  kernel_backend.user_data = &g_mock_calls;
  kernel_backend.capabilities = YUKIIHOOK_C_BACKEND_CAP_NO_COW;
#if defined(__linux__)
  if (running_under_qemu_linux_user()) {
    yukiihook_c_patch_backend qb = kernel_backend;
    qb.patch_checked = yukiihook_c_userspace_patch_checked;
    qb.user_data = NULL;
    qb.capabilities = YUKIIHOOK_C_BACKEND_CAP_NO_USERSPACE_QUIESCE;
    TEST_CHECK(yukiihook_c_set_backend(&qb) == YUKIIHOOK_C_SUCCESS);
    kernel_backend.capabilities |= YUKIIHOOK_C_BACKEND_CAP_NO_USERSPACE_QUIESCE;
    qemu_bypass = 1;
  }
#endif

  void* sample_raw = sample_fn_to_void_ptr(sample_target);
  void* hook_raw = sample_fn_to_void_ptr(sample_hook);
  void* chain_raw = sample_fn_to_void_ptr(chain_target);
  void* ch1_raw = sample_fn_to_void_ptr(chain_hook_1);
  void* ch2_raw = sample_fn_to_void_ptr(chain_hook_2);
  void* closure_raw = sample_fn_to_void_ptr(closure_replacement_c);

  // Transaction abort rolls back staged install and pre_publish_trampoline_slot.
  g_orig_sample_slot = NULL;
  yukiihook_c_install_options tx_opts;
  yukiihook_c_install_options_init(&tx_opts);
  tx_opts.pre_publish_trampoline_slot = &g_orig_sample_slot;
  TEST_CHECK(yukiihook_c_begin_transaction() == YUKIIHOOK_C_SUCCESS);
  yukiihook_c_hook* aborted_hook = NULL;
  TEST_CHECK(yukiihook_c_hook_install(sample_raw, hook_raw, &tx_opts, NULL, &aborted_hook) ==
             YUKIIHOOK_C_SUCCESS);
  TEST_CHECK(g_orig_sample_slot != NULL && sample_target(7) == 20);
  TEST_CHECK(yukiihook_c_abort_transaction() == YUKIIHOOK_C_SUCCESS);
  TEST_CHECK(g_orig_sample_slot == NULL && sample_target(7) == 20);
  yukiihook_c_hook_abandon(aborted_hook);

  // Direct install, diagnostics, status query, flight recorder, and uninstall.
  yukiihook_c_clear_records();
  g_mock_calls = 0U;
  yukiihook_c_install_diagnostics diag;
  memset(&diag, 0, sizeof(diag));
  diag.struct_size = sizeof(diag);
  yukiihook_c_install_options opts;
  yukiihook_c_install_options_init(&opts);
  opts.backend_override = &kernel_backend;
  opts.pre_publish_trampoline_slot = &g_orig_sample_slot;
  opts.diagnostics = &diag;
  void* orig = NULL;
  yukiihook_c_hook* hook = NULL;
  TEST_CHECK(yukiihook_c_hook_install(sample_raw, hook_raw, &opts, &orig, &hook) ==
             YUKIIHOOK_C_SUCCESS);
  TEST_CHECK(orig != NULL && hook != NULL && diag.selected_path != YUKIIHOOK_C_PATH_NONE);
  TEST_CHECK(g_mock_calls == 1U && sample_target(7) == 40);

  yukiihook_c_hook_status st;
  memset(&st, 0, sizeof(st));
  st.struct_size = sizeof(st);
  TEST_CHECK(yukiihook_c_hook_status_query(hook, &st) == YUKIIHOOK_C_SUCCESS);
  TEST_CHECK(st.phase == YUKIIHOOK_C_PHASE_INSTALLED && st.active == 1U);

  yukiihook_c_flight_record recs[4];
  size_t rec_count = 99U;
  if (yukiihook_c_has_feature(YUKIIHOOK_C_FEATURE_FLIGHT_RECORDER)) {
    TEST_CHECK(yukiihook_c_get_records(recs, 4U, &rec_count) == YUKIIHOOK_C_SUCCESS);
    TEST_CHECK(rec_count >= 1U && recs[rec_count - 1U].caller_addr != 0U);
  } else {
    TEST_CHECK(yukiihook_c_get_records(recs, 4U, &rec_count) == YUKIIHOOK_C_FEATURE_DISABLED &&
               rec_count == 0U);
  }
  TEST_CHECK(yukiihook_c_trim_idle_storage() == YUKIIHOOK_C_INVALID_ARGUMENT);
  TEST_CHECK(yukiihook_c_hook_uninstall(hook, YUKIIHOOK_C_UNHOOK_RESTORE_BYTES) ==
             YUKIIHOOK_C_SUCCESS);
  TEST_CHECK(g_mock_calls == 2U && sample_target(7) == 20);

  // Chain hook + transaction commit.
  g_chain_orig_1_slot = NULL;
  g_chain_orig_2_slot = NULL;
  TEST_CHECK(yukiihook_c_begin_transaction() == YUKIIHOOK_C_SUCCESS);
  tx_opts.pre_publish_trampoline_slot = &g_chain_orig_1_slot;
  TEST_CHECK(yukiihook_c_chain_hook(chain_raw, ch1_raw, &tx_opts, NULL) == YUKIIHOOK_C_SUCCESS);
  tx_opts.pre_publish_trampoline_slot = &g_chain_orig_2_slot;
  TEST_CHECK(yukiihook_c_chain_hook(chain_raw, ch2_raw, &tx_opts, NULL) == YUKIIHOOK_C_SUCCESS);
  TEST_CHECK(chain_target(4) == 10);
  TEST_CHECK(yukiihook_c_end_transaction() == YUKIIHOOK_C_SUCCESS);
  TEST_CHECK(chain_target(4) == 1110);
  TEST_CHECK(yukiihook_c_chain_unhook(chain_raw, ch1_raw, YUKIIHOOK_C_UNHOOK_RESTORE_BYTES) ==
             YUKIIHOOK_C_SUCCESS);
  TEST_CHECK(chain_target(4) == 1010);
  TEST_CHECK(yukiihook_c_chain_unhook(chain_raw, ch2_raw, YUKIIHOOK_C_UNHOOK_RESTORE_BYTES) ==
             YUKIIHOOK_C_SUCCESS);
  TEST_CHECK(chain_target(4) == 10);

  // Closure direct + closure chain + UNIGNORABLE listener + short-circuit return.
  int delta_a = 300, delta_b = 700;
  yukiihook_c_hook* chook = NULL;
  TEST_CHECK(
      yukiihook_c_hook_install_closure(sample_raw, closure_raw, &delta_a, NULL, NULL, &chook) ==
          YUKIIHOOK_C_SUCCESS &&
      sample_target(7) == 320 &&
      yukiihook_c_hook_uninstall(chook, YUKIIHOOK_C_UNHOOK_RESTORE_BYTES) == YUKIIHOOK_C_SUCCESS);
  yukiihook_c_chain_node *node_a = NULL, *node_b = NULL;
  TEST_CHECK(yukiihook_c_chain_hook_closure(chain_raw, closure_raw, &delta_a, NULL, NULL,
                                            &node_a) == YUKIIHOOK_C_SUCCESS &&
             yukiihook_c_chain_hook_closure(chain_raw, closure_raw, &delta_b, NULL, NULL,
                                            &node_b) == YUKIIHOOK_C_SUCCESS &&
             chain_target(4) == 1010);
  TEST_CHECK(yukiihook_c_chain_unhook_node(node_a, YUKIIHOOK_C_UNHOOK_WAIT_CALLBACKS) ==
                 YUKIIHOOK_C_SUCCESS &&
             yukiihook_c_chain_unhook_node(node_b, YUKIIHOOK_C_UNHOOK_WAIT_CALLBACKS) ==
                 YUKIIHOOK_C_SUCCESS);

  uint32_t reg_hits = 0U, unig_hits = 0U;
  yukiihook_c_invocation_listener ldesc;
  memset(&ldesc, 0, sizeof(ldesc));
  ldesc.struct_size = sizeof(ldesc);
  ldesc.on_enter = c_listener_enter;
  ldesc.on_leave = c_listener_leave;
  ldesc.user_data = &reg_hits;
  yukiihook_c_listener *lh1 = NULL, *lh2 = NULL;
  if (yukiihook_c_has_feature(YUKIIHOOK_C_FEATURE_INVOCATION_LISTENER)) {
    TEST_CHECK(yukiihook_c_attach(sample_raw, &ldesc, NULL, &lh1) == YUKIIHOOK_C_SUCCESS);
    ldesc.user_data = &unig_hits;
    ldesc.flags = YUKIIHOOK_C_LISTENER_UNIGNORABLE | YUKIIHOOK_C_LISTENER_NO_SIMD;
    TEST_CHECK(yukiihook_c_attach(sample_raw, &ldesc, NULL, &lh2) == YUKIIHOOK_C_SUCCESS);
    yukiihook_c_ignore_current_thread();
    TEST_CHECK(sample_target(7) == 20);
    yukiihook_c_unignore_current_thread();
    TEST_CHECK(reg_hits == 0U && unig_hits == 11U &&
               yukiihook_c_detach(lh2, YUKIIHOOK_C_UNHOOK_RESTORE_BYTES) == YUKIIHOOK_C_SUCCESS &&
               yukiihook_c_detach(lh1, YUKIIHOOK_C_UNHOOK_RESTORE_BYTES) == YUKIIHOOK_C_SUCCESS);

    int sc_mode = 1;
    memset(&ldesc, 0, sizeof(ldesc));
    ldesc.struct_size = sizeof(ldesc);
    ldesc.on_enter = c_sc_enter;
    ldesc.user_data = &sc_mode;
    yukiihook_c_listener* sc_lh = NULL;
    TEST_CHECK(yukiihook_c_attach(sample_fn_to_void_ptr(sc_c_target), &ldesc, NULL, &sc_lh) ==
               YUKIIHOOK_C_SUCCESS);
    g_sc_orig_runs = 0U;
    TEST_CHECK(sc_c_target(10) == 987 && g_sc_orig_runs == 0U &&
               yukiihook_c_detach(sc_lh, YUKIIHOOK_C_UNHOOK_RESTORE_BYTES) == YUKIIHOOK_C_SUCCESS);

    void* sc_f64_raw = NULL;
    double (*sc_f64_fp)(double) = sc_c_f64_target;
    memcpy((void*)&sc_f64_raw, (const void*)&sc_f64_fp, sizeof(sc_f64_raw));
    sc_mode = 2;
    TEST_CHECK(yukiihook_c_attach(sc_f64_raw, &ldesc, NULL, &sc_lh) == YUKIIHOOK_C_SUCCESS);
    g_sc_orig_runs = 0U;
    TEST_CHECK(sc_c_f64_target(2.0) == -19.5 && g_sc_orig_runs == 0U &&
               yukiihook_c_detach(sc_lh, YUKIIHOOK_C_UNHOOK_RESTORE_BYTES) == YUKIIHOOK_C_SUCCESS);
  } else {
    TEST_CHECK(yukiihook_c_attach(sample_raw, &ldesc, NULL, &lh1) == YUKIIHOOK_C_FEATURE_DISABLED &&
               lh1 == NULL);
    (void)c_sc_enter;
    (void)sc_c_target;
    (void)sc_c_f64_target;
  }

  if (qemu_bypass) {
    yukiihook_c_drain_retired(1);
    TEST_CHECK(yukiihook_c_set_backend(NULL) == YUKIIHOOK_C_SUCCESS);
  }
}
#endif

int main(void) {
  test_abi_and_policies();
#if defined(__linux__)
  test_patch_and_quiesce();
#endif
#if YUKIIHOOK_ARCH_SUPPORTED
  test_live_c_lifecycle();
#else
  int dummy_a = 0;
  int dummy_b = 0;
  void* orig = NULL;
  yukiihook_c_hook* hook = NULL;
  TEST_CHECK(yukiihook_c_hook_install(&dummy_a, &dummy_b, NULL, &orig, &hook) ==
             YUKIIHOOK_C_UNSUPPORTED_ARCHITECTURE);
#endif
#if defined(__linux__)
  yukiihook_c_symbol_info sym_info;
  memset(&sym_info, 0, sizeof(sym_info));
  sym_info.struct_size = sizeof(sym_info);
  yukiihook_c_address_info addr_info;
  memset(&addr_info, 0, sizeof(addr_info));
  addr_info.struct_size = sizeof(addr_info);
  if (yukiihook_c_has_feature(YUKIIHOOK_C_FEATURE_SYMBOL_RESOLVER)) {
    TEST_CHECK(yukiihook_c_resolve_symbol(NULL, "strlen", NULL, YUKIIHOOK_C_RESOLVE_DEFAULT,
                                          &sym_info) == YUKIIHOOK_C_SUCCESS);
    TEST_CHECK(yukiihook_c_resolve_address(sym_info.address, YUKIIHOOK_C_RESOLVE_DEFAULT,
                                           &addr_info) == YUKIIHOOK_C_SUCCESS);
  } else {
    TEST_CHECK(yukiihook_c_resolve_symbol(NULL, "strlen", NULL, YUKIIHOOK_C_RESOLVE_DEFAULT,
                                          &sym_info) == YUKIIHOOK_C_FEATURE_DISABLED);
    TEST_CHECK(yukiihook_c_resolve_address((const void*)&sym_info, YUKIIHOOK_C_RESOLVE_DEFAULT,
                                           &addr_info) == YUKIIHOOK_C_FEATURE_DISABLED);
  }
  yukiihook_c_backtrace_frame bt[8];
  size_t bt_total = 99U;
  if (yukiihook_c_has_feature(YUKIIHOOK_C_FEATURE_BACKTRACER)) {
    TEST_CHECK(yukiihook_c_backtrace(NULL, YUKIIHOOK_C_BACKTRACE_DEFAULT, bt, 8U, &bt_total) ==
                   YUKIIHOOK_C_SUCCESS &&
               bt_total >= 1U);
  } else {
    TEST_CHECK(yukiihook_c_backtrace(NULL, YUKIIHOOK_C_BACKTRACE_DEFAULT, bt, 8U, &bt_total) ==
                   YUKIIHOOK_C_FEATURE_DISABLED &&
               bt_total == 0U);
  }
#endif
  yukiihook_c_linker_monitor_shutdown();
  yukiihook_c_clear_records();
  yukiihook_c_drain_retired(1);
  TEST_CHECK(yukiihook_c_is_idle() == 1);
  TEST_CHECK(yukiihook_c_trim_idle_storage() == YUKIIHOOK_C_SUCCESS);
  size_t owned_total = 99U;
  TEST_CHECK(yukiihook_c_enumerate_owned_mappings(NULL, 0U, &owned_total) == YUKIIHOOK_C_SUCCESS &&
             owned_total == 0U && yukiihook_c_is_idle() == 1);
  puts("PASS c_host");
  return 0;
}
