// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Rouyashiki <https://rouyashiki.org>

#if defined(__linux__) && !defined(_GNU_SOURCE)
#define _GNU_SOURCE  // NOLINT(bugprone-reserved-identifier)
#endif

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstring>

#if defined(__linux__)
#include <elf.h>
#include <link.h>
#include <pthread.h>
#include <signal.h>
#endif

#include "internal/config.hpp"
#include "test_sanitizers.h"
#include "yukiihook.h"

#if defined(__linux__)

extern "C" {

// NOLINTNEXTLINE(bugprone-reserved-identifier,cert-dcl37-c,cert-dcl51-cpp)
extern const ElfW(Ehdr) __ehdr_start __attribute__((visibility("hidden")));

// NOLINTNEXTLINE(bugprone-reserved-identifier,cert-dcl37-c,cert-dcl51-cpp)
int __real_dl_iterate_phdr(int (*callback)(struct dl_phdr_info*, size_t, void*), void* data);
// NOLINTNEXTLINE(bugprone-reserved-identifier,cert-dcl37-c,cert-dcl51-cpp)
int __real_pthread_key_create(pthread_key_t* key, void (*dtor)(void*));
// NOLINTNEXTLINE(bugprone-reserved-identifier,cert-dcl37-c,cert-dcl51-cpp)
int __real_pthread_key_delete(pthread_key_t key);

}  // extern "C"

namespace {

std::atomic<uint32_t> g_tsd_create_calls{0U};
std::atomic<int32_t> g_tsd_live_keys{0};

struct HostForkDispatcher {
  yukiihook_c_fork_callbacks cbs{};
  bool subscribed = false;
  uint32_t unsub_calls = 0U;
};

int host_fork_subscribe(void* ctx, const yukiihook_c_fork_callbacks* cbs, uint64_t* out_id) {
  if (ctx == nullptr || cbs == nullptr || out_id == nullptr) return -1;
  auto* disp = static_cast<HostForkDispatcher*>(ctx);
  disp->cbs = *cbs;
  disp->subscribed = true;
  *out_id = 0x5948ULL;
  return 0;
}

int host_fork_unsubscribe(void* ctx, uint64_t id) {
  auto* disp = static_cast<HostForkDispatcher*>(ctx);
  if (disp == nullptr || !disp->subscribed || id != 0x5948ULL) return -1;
  disp->subscribed = false;
  ++disp->unsub_calls;
  return 0;
}

#if YUKIIHOOK_ARCH_SUPPORTED
using BinaryAddFn = int (*)(int, int);

int embedded_closure_add(int a, int b) {
  const auto* delta = static_cast<const int*>(yukiihook_c_get_current_hook_data());
  void* orig_raw = yukiihook_c_get_current_original();
  auto orig_fn = reinterpret_cast<BinaryAddFn>(reinterpret_cast<uintptr_t>(orig_raw));
  return call_generated_entry(orig_fn, a, b) + (delta != nullptr ? *delta : 0);
}

__attribute__((noinline)) int exercise_hooks_in_subframe(void* target_fn_raw,
                                                         HostForkDispatcher& disp) {
  auto target_fn = reinterpret_cast<BinaryAddFn>(reinterpret_cast<uintptr_t>(target_fn_raw));
  void* repl_raw = reinterpret_cast<void*>(reinterpret_cast<uintptr_t>(&embedded_closure_add));

  int direct_delta = 100;
  yukiihook_c_hook* direct_hook = nullptr;
  yukiihook_c_install_options direct_options;
  yukiihook_c_install_options_init(&direct_options);
  yukiihook_c_install_diagnostics diagnostic{};
  diagnostic.struct_size = sizeof(diagnostic);
  direct_options.diagnostics = &diagnostic;
  const int32_t direct_result = yukiihook_c_hook_install_closure(
      target_fn_raw, repl_raw, &direct_delta, &direct_options, nullptr, &direct_hook);
  if (direct_result != YUKIIHOOK_C_SUCCESS) {
    std::fprintf(stderr, "embedded install failed, result=%d stage=%u path=%u\n", direct_result,
                 diagnostic.stage, diagnostic.selected_path);
    return 111;
  }
  if (target_fn(3, 4) != 107 || yukiihook_c_trim_idle_storage() != YUKIIHOOK_C_INVALID_ARGUMENT ||
      yukiihook_c_hook_uninstall(direct_hook, YUKIIHOOK_C_UNHOOK_RESTORE_BYTES) !=
          YUKIIHOOK_C_SUCCESS ||
      target_fn(3, 4) != 7) {
    return 112;
  }

  int chain_delta = 250;
  yukiihook_c_chain_node* chain_node = nullptr;
  const int32_t chain_result = yukiihook_c_chain_hook_closure(
      target_fn_raw, repl_raw, &chain_delta, &direct_options, nullptr, &chain_node);
  if (chain_result != YUKIIHOOK_C_SUCCESS) {
    std::fprintf(stderr, "embedded chain failed, result=%d stage=%u path=%u\n", chain_result,
                 diagnostic.stage, diagnostic.selected_path);
    return 116;
  }
  if (target_fn(3, 4) != 257) return 117;
  disp.cbs.prepare(disp.cbs.context);
  disp.cbs.parent(disp.cbs.context);
  if (target_fn(3, 4) != 257 ||
      yukiihook_c_chain_unhook_node(chain_node, YUKIIHOOK_C_UNHOOK_RESTORE_BYTES) !=
          YUKIIHOOK_C_SUCCESS ||
      target_fn(3, 4) != 7) {
    return 118;
  }
  return 0;
}

__attribute__((noinline)) void scrub_subframe_stack() {
  volatile uintptr_t scrub[128]{};
  for (size_t i = 0U; i != 128U; ++i) scrub[i] = 0U;
  (void)scrub[0];
}
#endif

}  // namespace

extern "C" {

int yh_test_host_system_iterate_phdr(int (*callback)(struct dl_phdr_info*, size_t, void*),
                                     void* data) {
  return __real_dl_iterate_phdr(callback, data);
}

// NOLINTNEXTLINE(bugprone-reserved-identifier,cert-dcl37-c,cert-dcl51-cpp)
int __wrap_dl_iterate_phdr(int (*callback)(struct dl_phdr_info*, size_t, void*), void* data) {
  if (callback == nullptr) return 0;
  const auto eh_addr = reinterpret_cast<uintptr_t>(&__ehdr_start);
  const auto* phdrs = reinterpret_cast<const ElfW(Phdr)*>(eh_addr + __ehdr_start.e_phoff);
  const size_t phnum = __ehdr_start.e_phnum;
  uintptr_t load_bias = eh_addr;
  for (size_t i = 0U; i != phnum; ++i) {
    if (phdrs[i].p_type == PT_LOAD && phdrs[i].p_offset == 0U) {
      load_bias = eh_addr - static_cast<uintptr_t>(phdrs[i].p_vaddr);
      break;
    }
  }
  struct dl_phdr_info info{};
  info.dlpi_addr = static_cast<ElfW(Addr)>(load_bias),
  info.dlpi_name = "libyukiihook_embed_host_anon.so", info.dlpi_phdr = phdrs,
  info.dlpi_phnum = static_cast<ElfW(Half)>(phnum);
  return callback(&info, sizeof(info), data);
}

// NOLINTNEXTLINE(bugprone-reserved-identifier,cert-dcl37-c,cert-dcl51-cpp)
int __wrap_pthread_key_create(pthread_key_t* key, void (*dtor)(void*)) {
  g_tsd_create_calls.fetch_add(1U, std::memory_order_acq_rel);
  const int rc = __real_pthread_key_create(key, dtor);
  if (rc == 0) g_tsd_live_keys.fetch_add(1, std::memory_order_acq_rel);
  return rc;
}

// NOLINTNEXTLINE(bugprone-reserved-identifier,cert-dcl37-c,cert-dcl51-cpp)
int __wrap_pthread_key_delete(pthread_key_t key) {
  const int rc = __real_pthread_key_delete(key);
  if (rc == 0) g_tsd_live_keys.fetch_sub(1, std::memory_order_acq_rel);
  return rc;
}

__attribute__((visibility("default"))) int yh_embed_host_exercise_and_retire(
    void* target_fn_raw, int under_qemu, uintptr_t* out_dso_code_addr) {
  if (out_dso_code_addr != nullptr)
    *out_dso_code_addr =
        reinterpret_cast<uintptr_t>(&yh_embed_host_exercise_and_retire) & ~uintptr_t{1};

#if !YUKIIHOOK_ENABLE_SIG_GUARD
  struct sigaction pre_segv{};
  if (sigaction(SIGSEGV, nullptr, &pre_segv) != 0) return 101;
#endif

  int wrapped_count = 0, system_count = 0;
  auto count_phdr = [](struct dl_phdr_info*, size_t, void* arg) -> int {
    return ++(*static_cast<int*>(arg)), 0;
  };
  (void)dl_iterate_phdr(count_phdr, &wrapped_count);
  (void)yh_test_host_system_iterate_phdr(count_phdr, &system_count);
  if (wrapped_count != 1 || system_count <= 1 ||
      yukiihook_c_has_feature(YUKIIHOOK_C_FEATURE_IDLE_STORAGE) != 1) {
    return 102;
  }

#if !YUKIIHOOK_ENABLE_RAW_ATFORK
  {
    yukiihook_c_fork_config native_cfg{};
    native_cfg.struct_size = sizeof(native_cfg), native_cfg.mode = YUKIIHOOK_C_FORK_NATIVE,
    native_cfg.timeout_ms = 1000U;
    if (yukiihook_c_enable_atfork(&native_cfg) != YUKIIHOOK_C_FEATURE_DISABLED) return 105;
  }
#endif

  if (under_qemu != 0) {
    yukiihook_c_patch_backend qb{};
    qb.struct_size = sizeof(qb), qb.kind = YUKIIHOOK_C_BACKEND_KERNEL,
    qb.patch_checked = yukiihook_c_userspace_patch_checked,
    qb.capabilities = YUKIIHOOK_C_BACKEND_CAP_NO_USERSPACE_QUIESCE;
    if (yukiihook_c_set_backend(&qb) != YUKIIHOOK_C_SUCCESS) return 106;
  }

  HostForkDispatcher disp{};
  yukiihook_c_fork_config fcfg{};
  fcfg.struct_size = sizeof(fcfg), fcfg.mode = YUKIIHOOK_C_FORK_HOST_DISPATCHER,
  fcfg.timeout_ms = 2000U, fcfg.context = &disp, fcfg.subscribe = host_fork_subscribe,
  fcfg.unsubscribe_and_drain = host_fork_unsubscribe;
  if (yukiihook_c_enable_atfork(&fcfg) != YUKIIHOOK_C_SUCCESS || !disp.subscribed) return 107;

  yukiihook_c_pool_policy init_pol{};
  init_pol.struct_size = sizeof(init_pol);
  if (yukiihook_c_get_pool_policy(&init_pol) != YUKIIHOOK_C_SUCCESS) return 107;
#if YUKIIHOOK_ENABLE_VMA_NAMING
  if (init_pol.name_vmas != 1U || init_pol.vma_name[0] == '\0') return 128;
#else
  if (init_pol.name_vmas != 0U || init_pol.vma_name[0] != '\0') return 128;
#endif

  yukiihook_c_pool_policy pol{};
  pol.struct_size = sizeof(pol), pol.mapping_mode = YUKIIHOOK_C_POOL_MAP_MEMFD_STEALTH,
  pol.name_vmas = 1U;
  std::snprintf(pol.vma_name, sizeof(pol.vma_name), "embed_host");
  if (yukiihook_c_set_pool_policy(&pol) != YUKIIHOOK_C_SUCCESS) {
    return 108;
  }

  if (yukiihook_c_has_feature(YUKIIHOOK_C_FEATURE_SYMBOL_RESOLVER) == 1) {
    yukiihook_c_symbol_info sym_info{};
    sym_info.struct_size = sizeof(sym_info);
    if (yukiihook_c_resolve_symbol(nullptr, "strlen", nullptr, YUKIIHOOK_C_RESOLVE_DEFAULT,
                                   &sym_info) != YUKIIHOOK_C_SUCCESS ||
        sym_info.address == nullptr) {
      return 109;
    }
    struct EmbedEnumState {
      uintptr_t load_bias = 0U;
      bool found_strlen = false;
    };
    struct LibcSearch {
      bool found_libc = false;
    } search{};
    yh_test_host_system_iterate_phdr(
        [](struct dl_phdr_info* info, size_t, void* data) -> int {
          auto* s = static_cast<LibcSearch*>(data);
          if (s->found_libc || info == nullptr || info->dlpi_phdr == nullptr ||
              info->dlpi_phnum == 0U) {
            return 0;
          }
          yukiihook_c_image_view view{};
          view.struct_size = sizeof(view);
          view.flags = YUKIIHOOK_C_IMAGE_FLAG_SYSTEM;
          view.load_bias = static_cast<uintptr_t>(info->dlpi_addr);
          view.program_headers = info->dlpi_phdr;
          view.program_header_count = info->dlpi_phnum;
          view.name = info->dlpi_name;
          EmbedEnumState st{view.load_bias, false};
          if (yukiihook_c_enumerate_image_symbols(
                  &view,
                  YUKIIHOOK_C_RESOLVE_DYNSYM | YUKIIHOOK_C_RESOLVE_SYMTAB |
                      YUKIIHOOK_C_RESOLVE_DEBUGDATA | YUKIIHOOK_C_RESOLVE_NO_CACHE,
                  [](const yukiihook_c_symbol_info* sym, const char* name, const char*,
                     void* arg) -> int {
                    auto* est = static_cast<EmbedEnumState*>(arg);
                    if (sym != nullptr && name != nullptr && std::strcmp(name, "strlen") == 0) {
                      if (sym->address != nullptr && sym->load_bias == est->load_bias) {
                        est->found_strlen = true;
                      }
                      return 1;
                    }
                    return 0;
                  },
                  &st) == YUKIIHOOK_C_SUCCESS &&
              st.found_strlen) {
            s->found_libc = true;
            return 1;
          }
          return 0;
        },
        &search);
    if (!search.found_libc) return 136;
  }
  if (yukiihook_c_has_feature(YUKIIHOOK_C_FEATURE_BACKTRACER) == 1) {
    yukiihook_c_backtrace_frame bt[8]{};
    size_t bt_total = 0U;
    if (yukiihook_c_backtrace(nullptr, YUKIIHOOK_C_BACKTRACE_DEFAULT, bt, 8U, &bt_total) !=
            YUKIIHOOK_C_SUCCESS ||
        bt_total == 0U)
      return 110;
  }

#if YUKIIHOOK_ARCH_SUPPORTED
  if (target_fn_raw != nullptr) {
    const int hrc = exercise_hooks_in_subframe(target_fn_raw, disp);
    scrub_subframe_stack();
    if (hrc != 0) return hrc;
  }
#else
  (void)target_fn_raw;
  disp.cbs.prepare(disp.cbs.context), disp.cbs.parent(disp.cbs.context);
#endif

  if (yukiihook_c_has_feature(YUKIIHOOK_C_FEATURE_FLIGHT_RECORDER) == 1 &&
      yukiihook_c_set_record_capacity(512U) != YUKIIHOOK_C_SUCCESS)
    return 121;
#if !YUKIIHOOK_ENABLE_PTHREAD_TSD
  if (g_tsd_create_calls.load(std::memory_order_acquire) != 0U) return 122;
#endif
  if (yukiihook_c_set_pool_policy(nullptr) != YUKIIHOOK_C_SUCCESS) return 123;
  yukiihook_c_pool_policy reset_pol{};
  reset_pol.struct_size = sizeof(reset_pol);
  if (yukiihook_c_get_pool_policy(&reset_pol) != YUKIIHOOK_C_SUCCESS) return 129;
#if YUKIIHOOK_ENABLE_VMA_NAMING
  if (reset_pol.name_vmas != 1U || reset_pol.vma_name[0] == '\0') return 130;
#else
  if (reset_pol.name_vmas != 0U || reset_pol.vma_name[0] != '\0') return 130;
#endif

  // Must reject while HOST_DISPATCHER is still subscribed.
  if (yukiihook_c_trim_idle_storage() != YUKIIHOOK_C_INVALID_ARGUMENT) return 125;
  if (yukiihook_c_disable_atfork() != YUKIIHOOK_C_SUCCESS || disp.unsub_calls != 1U) return 126;
  const int32_t trim_rc = yukiihook_c_trim_idle_storage();
  size_t owned_total = 99U;
  if ((under_qemu != 0 && yukiihook_c_set_backend(nullptr) != YUKIIHOOK_C_SUCCESS) ||
      trim_rc != YUKIIHOOK_C_SUCCESS ||
      yukiihook_c_enumerate_owned_mappings(nullptr, 0U, &owned_total) != YUKIIHOOK_C_SUCCESS ||
      owned_total != 0U || yukiihook_c_is_idle() != 1 ||
      g_tsd_live_keys.load(std::memory_order_acquire) != 0)
    return 127;

#if !YUKIIHOOK_ENABLE_SIG_GUARD
  struct sigaction post_segv{};
  if (sigaction(SIGSEGV, nullptr, &post_segv) != 0 ||
      ((pre_segv.sa_flags ^ post_segv.sa_flags) & SA_SIGINFO) != 0 ||
      ((pre_segv.sa_flags & SA_SIGINFO) != 0 ? (pre_segv.sa_sigaction != post_segv.sa_sigaction)
                                             : (pre_segv.sa_handler != post_segv.sa_handler)))
    return 132;
#endif
  return 0;
}

}  // extern "C"

#endif  // defined(__linux__)
