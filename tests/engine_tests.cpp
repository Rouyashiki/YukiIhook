// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Rouyashiki <https://rouyashiki.org>

#if defined(__linux__) && !defined(_GNU_SOURCE)
#define _GNU_SOURCE
#endif

#include <algorithm>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <initializer_list>
#include <stdexcept>
#include <thread>
#include <utility>
#include <vector>

#if defined(__linux__)
#include <dirent.h>
#include <dlfcn.h>
#include <errno.h>
#include <link.h>
#include <pthread.h>
#include <setjmp.h>
#include <signal.h>
#include <sys/auxv.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>
#endif

#if defined(YUKIIHOOK_TEST_STRICT_GCS_FIBERS)
#include <unwind.h>

#include "engine/internal_state.hpp"
#endif
#include "yukiihook.hpp"

extern "C" {
int yukiihook_test_file_backed_add(int a, int b);
int yukiihook_test_concurrent_fn(int x);
void yukiihook_test_set_dlopen_ctor_cb(void (*cb)());
void yukiihook_test_set_dlopen_dtor_cb(void (*cb)(int, uintptr_t));
void* yukiihook_test_get_hidden_fn();
int yukiihook_test_recursive_sum(int n);
void* yukiihook_test_get_batch_fn(unsigned idx);
#if defined(__linux__) && (defined(__aarch64__) || defined(__arm__) || defined(__x86_64__))
int yukiihook_test_ifunc_op(int x);
#endif
#if defined(__aarch64__)
int yukiihook_test_a64_thunk_dst(int x);
int yukiihook_test_a64_thunk(int x);
int yukiihook_test_a64_pcrel_fn(int x);
int yukiihook_test_a64_instr_fn(int a, int b);
void* yukiihook_test_a64_get_instr_mid();
void* yukiihook_test_a64_get_instr_redirect();
void yukiihook_test_a64_tiny_ret();
int yukiihook_test_a64_adjacent_after_tiny(int x);
int yukiihook_test_a64_post_bti_fde(int x);
int yukiihook_test_a64_bti_4b_stub(int x);
int yukiihook_test_a64_after_bti_4b(int x);
void* yukiihook_test_a64_get_post_bti_local();
void* yukiihook_test_a64_get_bti_4b_stripped();
int yukiihook_test_a64_leaf_loop_sum(int n);
int yukiihook_test_a64_nonleaf_loop(int n);
int yukiihook_test_a64_internal_bl_loop(int x);
#elif defined(__arm__)
int yukiihook_test_a32_fn(int x);
int yukiihook_test_thumb_fn(int x);
int yukiihook_test_arm32_thunk_dst(int x);
int yukiihook_test_arm32_thunk(int x);
int yukiihook_test_a32_instr_fn(int a, int b);
void* yukiihook_test_a32_get_instr_mid();
void* yukiihook_test_a32_get_instr_redirect();
int yukiihook_test_t32_instr_fn(int a, int b);
void* yukiihook_test_t32_get_instr_mid();
void* yukiihook_test_t32_get_instr_redirect();
int yukiihook_test_a32_misaligned_sp_fn(int x);
void* yukiihook_test_a32_get_misaligned_mid();
void yukiihook_test_t16_tiny_bx_lr();
int yukiihook_test_t16_adjacent_fn(int x);
int yukiihook_test_t16_leaf_loop_sum(int n);
int yukiihook_test_t16_nonleaf_loop(int x);
int yukiihook_test_a32_nonleaf_loop(int x);
int yukiihook_test_t16_internal_bl_loop(int x);
#endif
}

#define TEST_CHECK(cond)                                                              \
  do {                                                                                \
    if (!(cond)) {                                                                    \
      std::fprintf(stderr, "CHECK FAILED at %s:%d: %s\n", __FILE__, __LINE__, #cond); \
      std::abort();                                                                   \
    }                                                                                 \
  } while (false)

#if defined(__GNUC__) && !defined(__clang__)
#define TEST_NOINLINE_TARGET __attribute__((noinline, noipa))
#else
#define TEST_NOINLINE_TARGET __attribute__((noinline))
#endif

#if YUKIIHOOK_ARCH_SUPPORTED && defined(__linux__)

#if defined(__aarch64__)
#if defined(__clang__)
#define YH_ENGINE_NO_HWASAN __attribute__((no_sanitize("hwaddress")))
#else
#define YH_ENGINE_NO_HWASAN
#endif
extern "C" YH_ENGINE_NO_HWASAN __attribute__((visibility("hidden"))) void* yh_engine_x16_orig =
    nullptr;
#undef YH_ENGINE_NO_HWASAN
extern "C" uint64_t yh_engine_call_with_x16(const void* fn, uint64_t arg0, uint64_t x16_val);
extern "C" uint64_t yh_engine_x16_repl(uint64_t arg0);
extern "C" int yh_engine_a64_llsc_inc(int* ptr);
extern "C" uint64_t yh_engine_afp_target(uint64_t x);
extern "C" uint64_t yh_engine_afp_call(uint64_t (*fn)(uint64_t), uint64_t arg, uint64_t fpcr_in,
                                       uint64_t fpsr_in, uint64_t use_sme_sm, uint64_t* fpcr_out,
                                       uint64_t* fpsr_out, uint64_t* svcr_out);

__asm__(
    ".pushsection .text, \"ax\", %progbits\n"
    ".balign 16\n.globl yh_engine_call_with_x16\n.type yh_engine_call_with_x16, %function\n"
    "yh_engine_call_with_x16:\n"
    "  hint #34\n  stp x29, x30, [sp, #-16]!\n  mov x29, sp\n"
    "  mov x9, x0\n  mov x0, x1\n  mov x16, x2\n  blr x9\n"
    "  ldp x29, x30, [sp], #16\n  ret\n"
    ".size yh_engine_call_with_x16, .-yh_engine_call_with_x16\n"
    ".balign 16\n.globl yh_engine_x16_repl\n.type yh_engine_x16_repl, %function\n"
    "yh_engine_x16_repl:\n"
    "  hint #34\n  stp x29, x30, [sp, #-16]!\n  mov x29, sp\n"
    "  adrp x17, yh_engine_x16_orig\n  ldr x17, [x17, :lo12:yh_engine_x16_orig]\n  blr x17\n"
    "  add x0, x0, #1000\n  ldp x29, x30, [sp], #16\n  ret\n"
    ".size yh_engine_x16_repl, .-yh_engine_x16_repl\n"
    ".balign 16\n.globl yh_engine_a64_llsc_inc\n.type yh_engine_a64_llsc_inc, %function\n"
    "yh_engine_a64_llsc_inc:\n"
    "  hint #34\n"
    "1:\n  ldaxr w1, [x0]\n  add w2, w1, #1\n  stlxr w3, w2, [x0]\n  cbnz w3, 1b\n"
    "  mov w0, w1\n  ret\n"
    ".size yh_engine_a64_llsc_inc, .-yh_engine_a64_llsc_inc\n"
    ".balign 16\n.globl yh_engine_afp_target\n.type yh_engine_afp_target, %function\n"
    "yh_engine_afp_target:\n"
    "  hint #34\n  nop\n  nop\n  nop\n  nop\n  nop\n  nop\n  nop\n  nop\n  nop\n"
    "  add x0, x0, #37\n  ret\n"
    ".size yh_engine_afp_target, .-yh_engine_afp_target\n"
    ".balign 16\n.globl yh_engine_afp_call\n.type yh_engine_afp_call, %function\n"
    "yh_engine_afp_call:\n"
    "  hint #34\n  stp x29, x30, [sp, #-128]!\n  mov x29, sp\n"
    "  stp x19, x20, [sp, #16]\n  stp x21, x22, [sp, #32]\n  stp x23, x24, [sp, #48]\n"
    "  stp d8, d9, [sp, #64]\n  stp d10, d11, [sp, #80]\n"
    "  stp d12, d13, [sp, #96]\n  stp d14, d15, [sp, #112]\n"
    "  mov x19, x4\n  mov x20, x5\n  mov x21, x6\n  mov x22, x7\n"
    "  mrs x23, fpcr\n  mrs x24, fpsr\n  cbz x19, 1f\n  .inst 0xd503437f\n"
    "1:\n  msr fpcr, x2\n  msr fpsr, x3\n  mov x8, x0\n  mov x0, x1\n  blr x8\n"
    "  mrs x9, fpcr\n  mrs x10, fpsr\n  mov x11, #0\n  cbz x19, 2f\n"
    "  .inst 0xd53b424b\n  .inst 0xd503427f\n"
    "2:\n  msr fpcr, x23\n  msr fpsr, x24\n"
    "  str x9, [x20]\n  str x10, [x21]\n  str x11, [x22]\n"
    "  ldp d14, d15, [sp, #112]\n  ldp d12, d13, [sp, #96]\n"
    "  ldp d10, d11, [sp, #80]\n  ldp d8, d9, [sp, #64]\n"
    "  ldp x23, x24, [sp, #48]\n  ldp x21, x22, [sp, #32]\n"
    "  ldp x19, x20, [sp, #16]\n  ldp x29, x30, [sp], #128\n  ret\n"
    ".size yh_engine_afp_call, .-yh_engine_afp_call\n"
    ".popsection\n");
#elif defined(__arm__)
extern "C" int yh_engine_a32_llsc_inc(int* ptr);
__asm__(
    ".pushsection .text, \"ax\", %progbits\n.syntax unified\n.arm\n.balign 4\n"
    ".globl yh_engine_a32_llsc_inc\n.type yh_engine_a32_llsc_inc, %function\n"
    "yh_engine_a32_llsc_inc:\n"
    "1:\n  ldrex r1, [r0]\n  add r2, r1, #1\n  strex r3, r2, [r0]\n"
    "  cmp r3, #0\n  bne 1b\n  mov r0, r1\n  bx lr\n"
    ".size yh_engine_a32_llsc_inc, .-yh_engine_a32_llsc_inc\n"
#if defined(__thumb__)
    ".thumb\n"
#endif
    ".popsection\n");
#endif

struct alignas(16) FiberCtx {
#if defined(__aarch64__)
  uint64_t gpr[12]{};
  uint64_t sp = 0U;
  uint64_t vreg[8]{};
#else
  uint32_t gpr[10]{};
  uint64_t vreg[8]{};
#endif
};

extern "C" void yh_engine_fiber_switch(FiberCtx* from, const FiberCtx* to);
extern "C" void yh_engine_fiber_entry();

#if defined(__aarch64__)
__asm__(
    ".pushsection .text, \"ax\", %progbits\n"
    ".balign 16\n.globl yh_engine_fiber_switch\n.type yh_engine_fiber_switch, %function\n"
    "yh_engine_fiber_switch:\n"
    "  hint #34\n  stp x19, x20, [x0, #0]\n  stp x21, x22, [x0, #16]\n"
    "  stp x23, x24, [x0, #32]\n  stp x25, x26, [x0, #48]\n"
    "  stp x27, x28, [x0, #64]\n  stp x29, x30, [x0, #80]\n"
    "  mov x9, sp\n  str x9, [x0, #96]\n"
    "  stp d8, d9, [x0, #104]\n  stp d10, d11, [x0, #120]\n"
    "  stp d12, d13, [x0, #136]\n  stp d14, d15, [x0, #152]\n"
    "  ldp x19, x20, [x1, #0]\n  ldp x21, x22, [x1, #16]\n"
    "  ldp x23, x24, [x1, #32]\n  ldp x25, x26, [x1, #48]\n"
    "  ldp x27, x28, [x1, #64]\n  ldp x29, x30, [x1, #80]\n"
    "  ldr x9, [x1, #96]\n  mov sp, x9\n"
    "  ldp d8, d9, [x1, #104]\n  ldp d10, d11, [x1, #120]\n"
    "  ldp d12, d13, [x1, #136]\n  ldp d14, d15, [x1, #152]\n  ret\n"
    ".size yh_engine_fiber_switch, .-yh_engine_fiber_switch\n"
    ".balign 16\n.globl yh_engine_fiber_entry\n.type yh_engine_fiber_entry, %function\n"
    "yh_engine_fiber_entry:\n"
    "  .cfi_startproc\n  .cfi_undefined x30\n  hint #34\n"
    "  stp xzr, xzr, [sp, #-16]!\n  mov x29, #0\n  mov x0, x19\n  blr x20\n  brk #1\n"
    "  .cfi_endproc\n.size yh_engine_fiber_entry, .-yh_engine_fiber_entry\n.popsection\n");
#else
__asm__(
    ".pushsection .text, \"ax\", %progbits\n.syntax unified\n.arm\n.fpu vfpv3-d16\n"
    ".balign 16\n.globl yh_engine_fiber_switch\n.type yh_engine_fiber_switch, %function\n"
    "yh_engine_fiber_switch:\n"
    "  stmia r0, {r4-r11}\n  mov r2, sp\n  str r2, [r0, #32]\n  str lr, [r0, #36]\n"
    "  add r2, r0, #40\n  vstmia r2, {d8-d15}\n"
    "  ldmia r1, {r4-r11}\n  ldr r2, [r1, #32]\n  mov sp, r2\n  ldr lr, [r1, #36]\n"
    "  add r2, r1, #40\n  vldmia r2, {d8-d15}\n  bx lr\n"
    ".size yh_engine_fiber_switch, .-yh_engine_fiber_switch\n"
    ".balign 16\n.globl yh_engine_fiber_entry\n.type yh_engine_fiber_entry, %function\n"
    "yh_engine_fiber_entry:\n"
    "  .fnstart\n  .cantunwind\n"
    "  mov r7, #0\n  mov r11, #0\n"
    "  mov r0, r4\n  blx r5\n  .inst 0xe7f000f0\n  .fnend\n"
    ".size yh_engine_fiber_entry, .-yh_engine_fiber_entry\n"
#if defined(__thumb__)
    ".thumb\n"
#endif
    ".popsection\n");
#endif

#endif  // YUKIIHOOK_ARCH_SUPPORTED && defined(__linux__)

namespace {

#if defined(__SANITIZE_ADDRESS__) || defined(__SANITIZE_THREAD__)
#define YUKIIHOOK_TEST_SANITIZER 1
#elif defined(__has_feature)
#if __has_feature(address_sanitizer) || __has_feature(hwaddress_sanitizer) || \
    __has_feature(thread_sanitizer)
#define YUKIIHOOK_TEST_SANITIZER 1
#else
#define YUKIIHOOK_TEST_SANITIZER 0
#endif
#else
#define YUKIIHOOK_TEST_SANITIZER 0
#endif

template <typename Fn>
void* fn_to_void(Fn fn) noexcept {
  return reinterpret_cast<void*>(reinterpret_cast<uintptr_t>(fn));
}

#if defined(__linux__)

bool object_tag_may_be_unavailable() {
#if defined(__aarch64__)
  constexpr unsigned long kHwcap2Mte = 1UL << 18U;
  return (getauxval(AT_HWCAP2) & kHwcap2Mte) != 0U &&
         !yukiihook::has_feature(yukiihook::Feature::kSignalGuard);
#else
  return false;
#endif
}

bool running_under_qemu_linux_user() {
  if (std::getenv("YUKIIHOOK_UNDER_QEMU") != nullptr) return true;
  DIR* dir = opendir("/proc/self/task");
  if (dir == nullptr) return false;
  unsigned total = 0U;
  bool saw_qemu_comm = false;
  while (const dirent* ent = readdir(dir)) {
    if (ent->d_name[0] < '0' || ent->d_name[0] > '9') continue;
    ++total;
    char path[300]{};
    std::snprintf(path, sizeof(path), "/proc/self/task/%s/comm", ent->d_name);
    if (FILE* f = std::fopen(path, "r")) {
      char comm[64]{};
      if (std::fgets(comm, sizeof(comm), f) != nullptr && std::strncmp(comm, "qemu-", 5U) == 0) {
        saw_qemu_comm = true;
      }
      std::fclose(f);
    }
  }
  closedir(dir);
  return total > 1U && saw_qemu_comm;
}

bool addr_is_mapped_in_proc_maps(uintptr_t addr) {
  FILE* f = std::fopen("/proc/self/maps", "r");
  TEST_CHECK(f != nullptr);
  char line[512]{};
  bool found = false;
  while (std::fgets(line, sizeof(line), f) != nullptr) {
    unsigned long long lo = 0ULL;
    unsigned long long hi = 0ULL;
    if (std::sscanf(line, "%llx-%llx", &lo, &hi) == 2) {
      if (addr >= static_cast<uintptr_t>(lo) && addr < static_cast<uintptr_t>(hi)) {
        found = true;
        break;
      }
    }
  }
  std::fclose(f);
  return found;
}

void* open_sibling_dso(const char* name) {
  void* h = dlopen(name, RTLD_NOW | RTLD_LOCAL);
  if (h == nullptr) {
    char rel[256]{};
    std::snprintf(rel, sizeof(rel), "./%s", name);
    h = dlopen(rel, RTLD_NOW | RTLD_LOCAL);
  }
  return h;
}

#if !YUKIIHOOK_TEST_SANITIZER
sigjmp_buf g_host_segv_jmp{};
std::atomic<uint32_t> g_host_segv_hits{0U};

void host_mock_sigchain_segv(int, siginfo_t*, void*) {
  g_host_segv_hits.fetch_add(1U, std::memory_order_relaxed);
  siglongjmp(g_host_segv_jmp, 1);
}
#endif

void test_embedded_host_dso_unmap_retirement(bool under_qemu) {
  using EmbedEntryFn = int (*)(void*, int, uintptr_t*);
  const size_t ps = static_cast<size_t>(sysconf(_SC_PAGESIZE));
  void* guard_page = mmap(nullptr, ps, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  TEST_CHECK(guard_page != MAP_FAILED);

#if !YUKIIHOOK_TEST_SANITIZER
  struct sigaction host_sa{}, prev_segv{};
  host_sa.sa_sigaction = host_mock_sigchain_segv;
  sigemptyset(&host_sa.sa_mask);
  host_sa.sa_flags = SA_SIGINFO;
  TEST_CHECK(sigaction(SIGSEGV, &host_sa, &prev_segv) == 0);
#endif

  const char* dso_names[2] = {
      "libyukiihook_embed_host_default.so",
      "libyukiihook_embed_host_stealth.so",
  };
  for (const char* dso_name : dso_names) {
    for (unsigned iter = 0U; iter != 8U; ++iter) {
      void* dso = open_sibling_dso(dso_name);
      if (dso == nullptr) {
        std::fprintf(stderr, "dlopen(%s) failed: %s\n", dso_name, dlerror());
      }
      TEST_CHECK(dso != nullptr);
      void* sym = dlsym(dso, "yh_embed_host_exercise_and_retire");
      TEST_CHECK(sym != nullptr);
      auto entry_fn = reinterpret_cast<EmbedEntryFn>(reinterpret_cast<uintptr_t>(sym));

      uintptr_t dso_code_addr = 0U;
      const int rc =
          entry_fn(fn_to_void(yukiihook_test_file_backed_add), under_qemu ? 1 : 0, &dso_code_addr);
      if (rc != 0) {
        std::fprintf(stderr, "%s failed at iter %u with rc=%d\n", dso_name, iter, rc);
      }
      TEST_CHECK(rc == 0 && yukiihook_test_file_backed_add(3, 4) == 7);
      TEST_CHECK(dso_code_addr != 0U && addr_is_mapped_in_proc_maps(dso_code_addr));
      TEST_CHECK(dlclose(dso) == 0);

#if !YUKIIHOOK_TEST_SANITIZER
      TEST_CHECK(!addr_is_mapped_in_proc_maps(dso_code_addr));
      const uint32_t before_hits = g_host_segv_hits.load(std::memory_order_relaxed);
      if (sigsetjmp(g_host_segv_jmp, 1) == 0) {
        volatile uint8_t sink = *static_cast<const volatile uint8_t*>(guard_page);
        (void)sink;
      }
      TEST_CHECK(g_host_segv_hits.load(std::memory_order_relaxed) == before_hits + 1U);

      if ((iter & 3U) == 0U) {
        const pid_t pid = fork();
        TEST_CHECK(pid >= 0);
        if (pid == 0) {
          _exit(yukiihook_test_file_backed_add(3, 4) == 7 ? 0 : 91);
        }
        int status = 0;
        pid_t wrc = -1;
        do {
          wrc = waitpid(pid, &status, 0);
        } while (wrc < 0 && errno == EINTR);
        TEST_CHECK(wrc == pid && WIFEXITED(status) && WEXITSTATUS(status) == 0);
      }
#endif
    }
  }

#if !YUKIIHOOK_TEST_SANITIZER
  TEST_CHECK(sigaction(SIGSEGV, &prev_segv, nullptr) == 0);
#endif
  TEST_CHECK(munmap(guard_page, ps) == 0);
}

#endif  // defined(__linux__)

#if YUKIIHOOK_ARCH_SUPPORTED && defined(__linux__)

using AddFn = int (*)(int, int);
using UnaryFn = int (*)(int);
using VoidFn = void (*)();
using DlopenFn = void* (*)(const char*, int);
using DlsymFn = void* (*)(void*, const char*);

bool drain_and_wait_idle() {
  for (int i = 0; i < 500; ++i) {
    yukiihook::drain_retired(true);
    if (yukiihook::is_idle()) return true;
    usleep(200);
  }
  yukiihook::drain_retired(true);
  return yukiihook::is_idle();
}

yukiihook::PatchBackend make_qemu_quiesced_backend() {
  yukiihook::PatchBackend be{};
  be.kind = yukiihook::BackendKind::kKernel;
  be.capabilities = yukiihook::BackendCapabilities::kNoUserspaceQuiesce;
  be.patch_checked = [](uintptr_t addr, const void* exp, const void* rep, size_t len, uint32_t fl,
                        void* ud) -> uint8_t {
    return yukiihook_c_userspace_patch_checked(addr, exp, rep, len,
                                               fl | YUKIIHOOK_C_PATCH_FLAG_QUIESCED, ud);
  };
  return be;
}

TEST_NOINLINE_TARGET int target_calc(int a, int b) {
  __asm__ volatile("" : "+r"(a), "+r"(b) : : "memory");
  return a * 10 + b;
}
TEST_NOINLINE_TARGET double target_fp_add(double a, double b) {
  volatile double va = a;
  volatile double vb = b;
  return va + vb;
}
TEST_NOINLINE_TARGET float target_f32_mul(float a, float b) {
  volatile float va = a;
  volatile float vb = b;
  return va * vb;
}
#if defined(__aarch64__)
TEST_NOINLINE_TARGET uint64_t target_sum12_u64(uint64_t a0, uint64_t a1, uint64_t a2, uint64_t a3,
                                               uint64_t a4, uint64_t a5, uint64_t a6, uint64_t a7,
                                               uint64_t a8, uint64_t a9, uint64_t a10,
                                               uint64_t a11) {
  volatile uint64_t acc = a0 + a1 + a2 + a3 + a4 + a5 + a6 + a7;
  return acc + a8 * 2ULL + a9 * 3ULL + a10 * 5ULL + a11 * 7ULL;
}
#endif

yukiihook::OriginalSlot<AddFn> g_orig_add;
yukiihook::OriginalSlot<UnaryFn> g_orig_unary;
yukiihook::OriginalSlot<UnaryFn> g_orig_thunk;
yukiihook::OriginalSlot<UnaryFn> g_orig_ifunc;
yukiihook::OriginalSlot<UnaryFn> g_chain_lifo_1;
yukiihook::OriginalSlot<UnaryFn> g_chain_lifo_2;

TEST_NOINLINE_TARGET int repl_add_1000(int a, int b) { return g_orig_add.load()(a, b) + 1000; }
TEST_NOINLINE_TARGET int repl_unary_100(int x) { return g_orig_unary.load()(x) + 100; }
TEST_NOINLINE_TARGET int repl_thunk_200(int x) { return g_orig_thunk.load()(x) + 200; }
TEST_NOINLINE_TARGET int repl_ifunc_300(int x) { return g_orig_ifunc.load()(x) + 300; }
TEST_NOINLINE_TARGET int repl_chain_10(int x) { return g_chain_lifo_1.load()(x) + 10; }
TEST_NOINLINE_TARGET int repl_chain_20(int x) { return g_chain_lifo_2.load()(x) + 20; }

struct ClosureCtx {
  int bias = 0;
  uintptr_t last_caller = 0U;
};

TEST_NOINLINE_TARGET int repl_closure_calc(int a, int b) {
  auto* ctx = yukiihook::current_hook_data<ClosureCtx>();
  auto orig = yukiihook::current_original<AddFn>();
  TEST_CHECK(ctx != nullptr && orig != nullptr);
  ctx->last_caller = reinterpret_cast<uintptr_t>(yukiihook::current_caller_address());
  return orig(a, b) + ctx->bias;
}

TEST_NOINLINE_TARGET int call_target_calc_wrapper(int a, int b) {
  __asm__ volatile("" : "+r"(a), "+r"(b) : : "memory");
  int r = target_calc(a, b);
  __asm__ volatile("" : "+r"(r) : : "memory");
  return r;
}

std::atomic<void*> g_wait_next1{nullptr}, g_wait_next2{nullptr};
std::atomic<bool> g_in_wait_cb{false}, g_release_wait_cb{false}, g_wait_cb_done{false};

TEST_NOINLINE_TARGET int wait_cb_target(int x) {
  __asm__ volatile("" : "+r"(x) : : "memory");
  return x + 19;
}
TEST_NOINLINE_TARGET int wait_cb_repl1(int x) {
  g_in_wait_cb.store(true, std::memory_order_release);
  while (!g_release_wait_cb.load(std::memory_order_acquire)) std::this_thread::yield();
  auto next = reinterpret_cast<UnaryFn>(
      reinterpret_cast<uintptr_t>(g_wait_next1.load(std::memory_order_acquire)));
  const int r = next(x) + 10;
  g_wait_cb_done.store(true, std::memory_order_release);
  return r;
}
TEST_NOINLINE_TARGET int wait_cb_repl2(int x) {
  auto next = reinterpret_cast<UnaryFn>(
      reinterpret_cast<uintptr_t>(g_wait_next2.load(std::memory_order_acquire)));
  return next(x) + 20;
}

yukiihook::OriginalSlot<UnaryFn> g_orig_rec_sum;
std::atomic<uint32_t> g_rec_hits{0U};
TEST_NOINLINE_TARGET int repl_rec_no_reent(int n) {
  g_rec_hits.fetch_add(1U, std::memory_order_relaxed);
  return g_orig_rec_sum.load()(n) + 100;
}

struct InstrState {
  int expected_a = 0;
  int expected_b = 0;
  uintptr_t redirect_pc = 0U;
  uint32_t hits = 0U;
};

#if defined(__aarch64__)
void a64_mid_instr_cb(yukiihook_c_register_context* ctx, void* raw) {
  auto* st = static_cast<InstrState*>(raw);
  ++st->hits;
  uint64_t d0_lo = 0ULL, d0_hi = 0ULL;
  std::memcpy(&d0_lo, ctx->regs.arm64.q[0], 8U);
  std::memcpy(&d0_hi, ctx->regs.arm64.q[0] + 8U, 8U);
  TEST_CHECK(static_cast<int>(d0_lo) == st->expected_a &&
             static_cast<int>(d0_hi) == st->expected_b);
  d0_lo += 10ULL;
  std::memcpy(ctx->regs.arm64.q[0], &d0_lo, 8U);
  if (st->redirect_pc != 0U) ctx->regs.arm64.pc = st->redirect_pc;
}
#elif defined(__arm__)
void arm32_mid_instr_cb(yukiihook_c_register_context* ctx, void* raw) {
  auto* st = static_cast<InstrState*>(raw);
  ++st->hits;
  const uint64_t d0 = ctx->regs.arm32.d[0];
  TEST_CHECK(static_cast<int>(d0 & 0xffffffffU) == st->expected_a &&
             static_cast<int>(d0 >> 32U) == st->expected_b);
  ctx->regs.arm32.d[0] = (d0 & 0xffffffff00000000ULL) | ((d0 + 10ULL) & 0xffffffffULL);
  if (st->redirect_pc != 0U) ctx->regs.arm32.pc = static_cast<uint32_t>(st->redirect_pc);
}
void arm32_misaligned_sp_cb(yukiihook_c_register_context* ctx, void* raw) {
  uintptr_t cur_sp = 0U;
  __asm__ volatile("mov %0, sp" : "=r"(cur_sp));
  TEST_CHECK((cur_sp & 7U) == 0U && (ctx->regs.arm32.sp & 7U) == 4U);
  ctx->regs.arm32.r[0] += 10U;
  ++(*static_cast<uint32_t*>(raw));
}
#endif

void test_direct_closure_chain_listener_instrument_and_slots(bool under_qemu) {
  // 1. Direct install, CoW page discard, hidden stripped fn bounds, IFUNC, and follow_thunk.
  TEST_CHECK(yukiihook_test_file_backed_add(3, 4) == 7);
  auto h_add = yukiihook::install(yukiihook_test_file_backed_add, repl_add_1000, &g_orig_add);
  TEST_CHECK(h_add.ok() && yukiihook_test_file_backed_add(3, 4) == 1007);
  auto st_add = h_add.value.status();
  TEST_CHECK(st_add.ok() && st_add.value.active &&
             st_add.value.phase == yukiihook::HookPhase::kInstalled);
  TEST_CHECK(h_add.value.uninstall(yukiihook::UnhookMode::kRestoreBytes |
                                   yukiihook::UnhookMode::kDiscardCowPages) ==
             yukiihook::Error::kSuccess);
  TEST_CHECK(yukiihook_test_file_backed_add(3, 4) == 7);

  auto hidden_fn =
      reinterpret_cast<UnaryFn>(reinterpret_cast<uintptr_t>(yukiihook_test_get_hidden_fn()));
  TEST_CHECK(hidden_fn(9) == 42);
  auto h_hid = yukiihook::install(hidden_fn, repl_unary_100, &g_orig_unary);
  TEST_CHECK(h_hid.ok() && hidden_fn(9) == 142);
  TEST_CHECK(h_hid.value.uninstall() == yukiihook::Error::kSuccess && hidden_fn(9) == 42);

  TEST_CHECK(yukiihook_test_ifunc_op(5) == 29);
  auto h_ifunc = yukiihook::install(yukiihook_test_ifunc_op, repl_ifunc_300, &g_orig_ifunc);
  TEST_CHECK(h_ifunc.ok() && yukiihook_test_ifunc_op(5) == 329);
  TEST_CHECK(h_ifunc.value.uninstall() == yukiihook::Error::kSuccess &&
             yukiihook_test_ifunc_op(5) == 29);

  yukiihook::InstallOptions thunk_opts{};
  thunk_opts.follow_thunk = true;
#if defined(__aarch64__)
  auto h_th =
      yukiihook::install(yukiihook_test_a64_thunk, repl_thunk_200, &g_orig_thunk, thunk_opts);
  TEST_CHECK(h_th.ok() && yukiihook_test_a64_thunk(4) == 219 &&
             yukiihook_test_a64_thunk_dst(4) == 219);
  TEST_CHECK(h_th.value.uninstall() == yukiihook::Error::kSuccess &&
             yukiihook_test_a64_thunk(4) == 19);
#elif defined(__arm__)
  auto h_th =
      yukiihook::install(yukiihook_test_arm32_thunk, repl_thunk_200, &g_orig_thunk, thunk_opts);
  TEST_CHECK(h_th.ok() && yukiihook_test_arm32_thunk(4) == 221 &&
             yukiihook_test_arm32_thunk_dst(4) == 221);
  TEST_CHECK(h_th.value.uninstall() == yukiihook::Error::kSuccess &&
             yukiihook_test_arm32_thunk(4) == 21);
#endif

  // 2. Closure hook (current_hook_data, current_original, current_caller_address) & NO_REENTRANT.
  ClosureCtx cctx{500, 0U};
  yukiihook::InstallOptions proxy_opts{};
  proxy_opts.safe_reclaim_proxy = true;
  auto h_cl = yukiihook::install_closure(target_calc, repl_closure_calc, &cctx, proxy_opts);
  TEST_CHECK(h_cl.ok() && call_target_calc_wrapper(3, 4) == 534);
  const uintptr_t wrapper_base =
      reinterpret_cast<uintptr_t>(yukiihook::strip_pac(&call_target_calc_wrapper)) & ~uintptr_t{1};
  const uintptr_t caller_pc =
      reinterpret_cast<uintptr_t>(yukiihook::strip_pac(reinterpret_cast<void*>(cctx.last_caller))) &
      ~uintptr_t{1};
  TEST_CHECK(caller_pc >= wrapper_base && caller_pc < wrapper_base + 128U);
  TEST_CHECK(h_cl.value.uninstall() == yukiihook::Error::kSuccess && target_calc(3, 4) == 34);

  yukiihook::InstallOptions nr_opts{};
  nr_opts.no_reentrant = true;
  nr_opts.safe_reclaim_proxy = true;
  g_rec_hits.store(0U, std::memory_order_relaxed);
  auto h_nr =
      yukiihook::install(yukiihook_test_recursive_sum, repl_rec_no_reent, &g_orig_rec_sum, nr_opts);
  TEST_CHECK(h_nr.ok() && yukiihook_test_recursive_sum(5) == 115 && g_rec_hits.load() == 1U);
  TEST_CHECK(h_nr.value.uninstall() == yukiihook::Error::kSuccess &&
             yukiihook_test_recursive_sum(5) == 15);

  // 3. LIFO & CHAIN_APPEND FIFO chain_hook + UNHOOK_WAIT_CALLBACKS relay fence.
  TEST_CHECK(yukiihook::chain_hook(yukiihook_test_concurrent_fn, repl_chain_10, &g_chain_lifo_1) ==
             yukiihook::Error::kSuccess);
  TEST_CHECK(yukiihook::chain_hook(yukiihook_test_concurrent_fn, repl_chain_20, &g_chain_lifo_2) ==
             yukiihook::Error::kSuccess);
  TEST_CHECK(yukiihook_test_concurrent_fn(5) == 36);
  TEST_CHECK(yukiihook::chain_unhook(yukiihook_test_concurrent_fn, repl_chain_10) ==
             yukiihook::Error::kSuccess);
  TEST_CHECK(yukiihook_test_concurrent_fn(5) == 26);
  TEST_CHECK(yukiihook::chain_unhook(yukiihook_test_concurrent_fn) == yukiihook::Error::kSuccess);
  TEST_CHECK(yukiihook_test_concurrent_fn(5) == 6);

  static uint32_t s_fifo_order = 0U;
  s_fifo_order = 0U;
  int id1 = 1, id2 = 2;
  auto fifo_node_fn = +[](int x) -> int {
    const int id = *yukiihook::current_hook_data<int>();
    s_fifo_order = s_fifo_order * 10U + static_cast<uint32_t>(id);
    return yukiihook::current_original<UnaryFn>()(x) + id * 100;
  };
  yukiihook::InstallOptions append_opts{};
  append_opts.chain_append = true;
  append_opts.safe_reclaim_proxy = true;
  auto fn1 =
      yukiihook::chain_hook_closure(yukiihook_test_concurrent_fn, fifo_node_fn, &id1, append_opts);
  auto fn2 =
      yukiihook::chain_hook_closure(yukiihook_test_concurrent_fn, fifo_node_fn, &id2, append_opts);
  TEST_CHECK(fn1.ok() && fn2.ok() && yukiihook_test_concurrent_fn(5) == 306 && s_fifo_order == 12U);
  TEST_CHECK(fn1.value.unhook() == yukiihook::Error::kSuccess &&
             fn2.value.unhook() == yukiihook::Error::kSuccess);

  if (!under_qemu) {
    g_in_wait_cb.store(false);
    g_release_wait_cb.store(false);
    g_wait_cb_done.store(false);
    yukiihook_c_install_options wopts{};
    yukiihook_c_install_options_init(&wopts);
    wopts.flags |= YUKIIHOOK_C_INSTALL_SAFE_RECLAIM_PROXY;
    void *wn1 = nullptr, *wn2 = nullptr;
    TEST_CHECK(yukiihook_c_chain_hook(fn_to_void(wait_cb_target), fn_to_void(wait_cb_repl2), &wopts,
                                      &wn2) == YUKIIHOOK_C_SUCCESS);
    g_wait_next2.store(wn2, std::memory_order_release);
    TEST_CHECK(yukiihook_c_chain_hook(fn_to_void(wait_cb_target), fn_to_void(wait_cb_repl1), &wopts,
                                      &wn1) == YUKIIHOOK_C_SUCCESS);
    g_wait_next1.store(wn1, std::memory_order_release);

    std::atomic<int> peer_res{0};
    std::thread caller([&]() { peer_res.store(wait_cb_target(1), std::memory_order_release); });
    while (!g_in_wait_cb.load(std::memory_order_acquire)) std::this_thread::yield();
    std::thread releaser([&]() {
      usleep(3000);
      g_release_wait_cb.store(true, std::memory_order_release);
    });
    TEST_CHECK(yukiihook::chain_unhook(
                   wait_cb_target, wait_cb_repl1,
                   yukiihook::UnhookMode::kRestoreBytes | yukiihook::UnhookMode::kWaitCallbacks) ==
               yukiihook::Error::kSuccess);
    TEST_CHECK(g_wait_cb_done.load(std::memory_order_acquire));
    releaser.join();
    caller.join();
    TEST_CHECK(peer_res.load(std::memory_order_acquire) == 50);
    TEST_CHECK(yukiihook::chain_unhook(wait_cb_target) == yukiihook::Error::kSuccess);
  }

  // 4. InvocationListener: UNIGNORABLE under ThreadIgnoreGuard, NO_SIMD, FILTER_TID, short-circuit.
  if (yukiihook::has_feature(yukiihook::Feature::kInvocationListener)) {
    struct ListenerProbe {
      uint32_t normal_hits = 0U;
      uint32_t unign_hits = 0U;
      uint32_t tid_hits = 0U;
    } lp{};
    yukiihook::InvocationListener ls_norm{};
    ls_norm.flags = yukiihook::ListenerFlags::kNoSimd;
    ls_norm.user_data = &lp;
    ls_norm.on_enter = [](yukiihook_c_invocation_context* ctx) {
      ++static_cast<ListenerProbe*>(ctx->listener_user_data)->normal_hits;
    };
    yukiihook::InvocationListener ls_unign{};
    ls_unign.flags = yukiihook::ListenerFlags::kUnignorable;
    ls_unign.user_data = &lp;
    ls_unign.on_enter = [](yukiihook_c_invocation_context* ctx) {
      ++static_cast<ListenerProbe*>(ctx->listener_user_data)->unign_hits;
    };
    yukiihook::InvocationListener ls_tid{};
    ls_tid.flags = yukiihook::ListenerFlags::kFilterTid;
    ls_tid.target_tid = static_cast<int32_t>(syscall(SYS_gettid));
    ls_tid.user_data = &lp;
    ls_tid.on_leave = [](yukiihook_c_invocation_context* ctx) {
      ++static_cast<ListenerProbe*>(ctx->listener_user_data)->tid_hits;
    };
    auto l1 = yukiihook::attach(target_calc, ls_norm);
    auto l2 = yukiihook::attach(target_calc, ls_unign);
    auto l3 = yukiihook::attach(target_calc, ls_tid);
    TEST_CHECK(l1.ok() && l2.ok() && l3.ok());
    TEST_CHECK(target_calc(2, 3) == 23 && lp.normal_hits == 1U && lp.unign_hits == 1U &&
               lp.tid_hits == 1U);
    {
      yukiihook::ThreadIgnoreGuard guard;
      TEST_CHECK(yukiihook::is_current_thread_ignored());
      TEST_CHECK(target_calc(2, 3) == 23 && lp.normal_hits == 1U && lp.unign_hits == 2U &&
                 lp.tid_hits == 1U);
    }
    std::thread([&]() { TEST_CHECK(target_calc(2, 3) == 23); }).join();
    TEST_CHECK(lp.normal_hits == 2U && lp.unign_hits == 3U && lp.tid_hits == 1U);
    TEST_CHECK(l1.value.detach() == yukiihook::Error::kSuccess &&
               l2.value.detach() == yukiihook::Error::kSuccess &&
               l3.value.detach() == yukiihook::Error::kSuccess);

    // Short-circuit return_early (int, double, float).
    yukiihook::InvocationListener sc_i{};
    sc_i.on_enter = [](yukiihook_c_invocation_context* ctx) {
      TEST_CHECK(yukiihook::return_early(ctx, 777) == yukiihook::Error::kSuccess);
    };
    auto l_sci = yukiihook::attach(target_calc, sc_i);
    TEST_CHECK(l_sci.ok() && target_calc(1, 2) == 777 &&
               l_sci.value.detach() == yukiihook::Error::kSuccess);

    yukiihook::InvocationListener sc_d{};
    sc_d.on_enter = [](yukiihook_c_invocation_context* ctx) {
      TEST_CHECK(yukiihook::return_early(ctx, 42.5) == yukiihook::Error::kSuccess);
    };
    auto l_scd = yukiihook::attach(target_fp_add, sc_d);
    TEST_CHECK(l_scd.ok() && target_fp_add(1.0, 2.0) == 42.5 &&
               l_scd.value.detach() == yukiihook::Error::kSuccess);

    yukiihook::InvocationListener sc_f{};
    sc_f.on_enter = [](yukiihook_c_invocation_context* ctx) {
      TEST_CHECK(yukiihook::return_early(ctx, 9.5f) == yukiihook::Error::kSuccess);
    };
    auto l_scf = yukiihook::attach(target_f32_mul, sc_f);
    TEST_CHECK(l_scf.ok() && target_f32_mul(2.0f, 3.0f) == 9.5f &&
               l_scf.value.detach() == yukiihook::Error::kSuccess);
  }

  // 5. Instruction instrument (GPR + FP + PC redirect + ARMv9 FEAT_AFP / SME Streaming Mode).
  if (yukiihook::has_feature(yukiihook::Feature::kInstrument)) {
#if defined(__aarch64__)
    {
      InstrState st{};
      auto ih = yukiihook::instrument(yukiihook_test_a64_get_instr_mid(), a64_mid_instr_cb, &st);
      TEST_CHECK(ih.ok());
      st.expected_a = 5;
      st.expected_b = 6;
      TEST_CHECK(yukiihook_test_a64_instr_fn(5, 6) == 127 && st.hits == 1U);
      st.redirect_pc = reinterpret_cast<uintptr_t>(yukiihook_test_a64_get_instr_redirect());
      TEST_CHECK(yukiihook_test_a64_instr_fn(5, 6) == 777 && st.hits == 2U);
      TEST_CHECK(ih.value.uninstall() == yukiihook::Error::kSuccess &&
                 yukiihook_test_a64_instr_fn(5, 6) == 117);

      const unsigned long hwcap2 = getauxval(AT_HWCAP2);
      const bool has_afp = (hwcap2 & (1UL << 20U)) != 0UL;
      const bool has_sme = (hwcap2 & (1UL << 23U)) != 0UL;
      if (has_afp && yukiihook::has_feature(yukiihook::Feature::kInvocationListener)) {
        uint32_t afp_hits = 0U;
        yukiihook::InvocationListener afp_ls{};
        afp_ls.user_data = &afp_hits;
        afp_ls.on_enter = [](yukiihook_c_invocation_context* ctx) {
          __asm__ volatile("movi v0.2d, #0\n  msr fpcr, xzr\n  msr fpsr, xzr" ::: "v0");
          ++(*static_cast<uint32_t*>(ctx->listener_user_data));
        };
        afp_ls.on_leave = [](yukiihook_c_invocation_context* ctx) {
          __asm__ volatile("movi v0.2d, #0\n  msr fpcr, xzr\n  msr fpsr, xzr" ::: "v0");
          *static_cast<uint32_t*>(ctx->listener_user_data) += 10U;
        };
        auto alh = yukiihook::attach(yh_engine_afp_target, afp_ls);
        const uintptr_t mid_nop =
            (reinterpret_cast<uintptr_t>(yukiihook::strip_pac(&yh_engine_afp_target)) &
             ~uintptr_t{1}) +
            20U;
        auto aih = yukiihook::instrument(
            reinterpret_cast<void*>(mid_nop),
            [](yukiihook_c_register_context*, void* d) {
              __asm__ volatile("movi v0.2d, #0\n  msr fpcr, xzr\n  msr fpsr, xzr" ::: "v0");
              *static_cast<uint32_t*>(d) += 100U;
            },
            &afp_hits);
        TEST_CHECK(alh.ok() && aih.ok());
        uint64_t base_fpcr = 0ULL;
        __asm__ volatile("mrs %0, fpcr" : "=r"(base_fpcr));
        const uint64_t want_fpcr = base_fpcr | 0x7ULL, want_fpsr = 1ULL << 27U;
        for (uint64_t sm_mode : {uint64_t{0ULL}, uint64_t{has_sme ? 1ULL : 0ULL}}) {
          afp_hits = 0U;
          uint64_t got_fpcr = 0ULL, got_fpsr = 0ULL, got_svcr = 0ULL;
          TEST_CHECK(yh_engine_afp_call(&yh_engine_afp_target, 100ULL, want_fpcr, want_fpsr,
                                        sm_mode, &got_fpcr, &got_fpsr, &got_svcr) == 137ULL);
          TEST_CHECK(afp_hits == 111U && (got_fpcr & 0x7ULL) == 0x7ULL &&
                     (got_fpsr & want_fpsr) == want_fpsr);
          if (sm_mode != 0ULL) TEST_CHECK((got_svcr & 1ULL) == 1ULL);
          if (!has_sme) break;
        }
        TEST_CHECK(aih.value.uninstall() == yukiihook::Error::kSuccess &&
                   alh.value.detach() == yukiihook::Error::kSuccess);
      }
    }
#elif defined(__arm__)
    {
      InstrState st{};
      auto ih_a =
          yukiihook::instrument(yukiihook_test_a32_get_instr_mid(), arm32_mid_instr_cb, &st);
      TEST_CHECK(ih_a.ok());
      st.expected_a = 5;
      st.expected_b = 6;
      TEST_CHECK(yukiihook_test_a32_instr_fn(5, 6) == 127 && st.hits == 1U);
      st.redirect_pc = reinterpret_cast<uintptr_t>(yukiihook_test_a32_get_instr_redirect());
      TEST_CHECK(yukiihook_test_a32_instr_fn(5, 6) == 777 && st.hits == 2U);
      TEST_CHECK(ih_a.value.uninstall() == yukiihook::Error::kSuccess);

      st = {};
      auto ih_t =
          yukiihook::instrument(yukiihook_test_t32_get_instr_mid(), arm32_mid_instr_cb, &st);
      TEST_CHECK(ih_t.ok());
      st.expected_a = 5;
      st.expected_b = 8;
      TEST_CHECK(yukiihook_test_t32_instr_fn(5, 8) == 229 && st.hits == 1U);
      st.expected_b = 6;
      st.redirect_pc = reinterpret_cast<uintptr_t>(yukiihook_test_t32_get_instr_redirect());
      TEST_CHECK(yukiihook_test_t32_instr_fn(5, 6) == 777 && st.hits == 2U);
      TEST_CHECK(ih_t.value.uninstall() == yukiihook::Error::kSuccess);

      uint32_t mis_hits = 0U;
      auto ih_sp = yukiihook::instrument(yukiihook_test_a32_get_misaligned_mid(),
                                         arm32_misaligned_sp_cb, &mis_hits);
      TEST_CHECK(ih_sp.ok() && yukiihook_test_a32_misaligned_sp_fn(7) == 18 && mis_hits == 1U);
      TEST_CHECK(ih_sp.value.uninstall() == yukiihook::Error::kSuccess);
    }
#endif
  }

  // 6. SlotInterceptor (Closure, Chain with kChainAppend, Listener).
  if (yukiihook::has_feature(yukiihook::Feature::kSlotInterceptor)) {
    int bonus = 400;
    auto sc = yukiihook::create_slot_closure(
        +[](int x) -> int {
          return yukiihook::current_original<UnaryFn>()(x) + *yukiihook::current_hook_data<int>();
        },
        &bonus);
    TEST_CHECK(sc.ok());
    *sc.value.original_slot() = fn_to_void(yukiihook_test_concurrent_fn);
    auto sfn = reinterpret_cast<UnaryFn>(reinterpret_cast<uintptr_t>(sc.value.stub_entry()));
    TEST_CHECK(sfn(7) == 408 && sc.value.active_calls().value == 0U);
    TEST_CHECK(sc.value.release() == yukiihook::Error::kSuccess);

    auto sch = yukiihook::create_slot_chain();
    TEST_CHECK(sch.ok());
    *sch.value.original_slot() = fn_to_void(yukiihook_test_concurrent_fn);
    int b1 = 100, b2 = 200;
    auto sn_fn = +[](int x) -> int {
      return yukiihook::current_original<UnaryFn>()(x) + *yukiihook::current_hook_data<int>();
    };
    auto sn1 = sch.value.add_chain_node(fn_to_void(sn_fn), &b1, yukiihook::SlotFlags::kChainAppend);
    auto sn2 = sch.value.add_chain_node(fn_to_void(sn_fn), &b2, yukiihook::SlotFlags::kChainAppend);
    TEST_CHECK(sn1.ok() && sn2.ok());
    auto cfn = reinterpret_cast<UnaryFn>(reinterpret_cast<uintptr_t>(sch.value.stub_entry()));
    TEST_CHECK(cfn(7) == 308);
    TEST_CHECK(sch.value.remove_chain_node(sn1.value) == yukiihook::Error::kSuccess &&
               cfn(7) == 208);
    TEST_CHECK(sch.value.release() == yukiihook::Error::kSuccess);

    if (yukiihook::has_feature(yukiihook::Feature::kInvocationListener)) {
      uint32_t sl_hits = 0U;
      auto sl = yukiihook::create_slot_listener();
      TEST_CHECK(sl.ok());
      *sl.value.original_slot() = fn_to_void(yukiihook_test_concurrent_fn);
      yukiihook::InvocationListener sl_spec{};
      sl_spec.user_data = &sl_hits;
      sl_spec.on_enter = [](yukiihook_c_invocation_context* ctx) {
        ++(*static_cast<uint32_t*>(ctx->listener_user_data));
      };
      sl_spec.on_leave = [](yukiihook_c_invocation_context* ctx) {
        *static_cast<uint32_t*>(ctx->listener_user_data) += 10U;
      };
      auto sln = sl.value.add_listener(sl_spec);
      TEST_CHECK(sln.ok());
      auto lfn = reinterpret_cast<UnaryFn>(reinterpret_cast<uintptr_t>(sl.value.stub_entry()));
      TEST_CHECK(lfn(7) == 8 && sl_hits == 11U);
      TEST_CHECK(sl.value.remove_listener(sln.value) == yukiihook::Error::kSuccess &&
                 sl.value.release() == yukiihook::Error::kSuccess);
    }
  }

  TEST_CHECK(drain_and_wait_idle());
}

void test_transactions_commit_abort_and_raii() {
  static yukiihook::OriginalSlot<UnaryFn> s_batch_origs[8];
  static int s_batch_ids[8] = {0, 1, 2, 3, 4, 5, 6, 7};
  auto batch_repl = +[](int x) -> int {
    const int idx = *yukiihook::current_hook_data<int>();
    return s_batch_origs[idx].load()(x) + 1000;
  };

  // 1. Batch commit across 8 targets + cross-thread uncommitted append kConcurrentUnsafe check.
  std::vector<yukiihook::Hook> hooks;
  {
    yukiihook::Transaction tx;
    TEST_CHECK(tx.active());
    for (unsigned i = 0U; i < 8U; ++i) {
      s_batch_origs[i].clear();
      yukiihook::InstallOptions opts{};
      opts.pre_publish_trampoline_slot = s_batch_origs[i].output_address();
      auto h = yukiihook::install_closure(yukiihook_test_get_batch_fn(i), fn_to_void(batch_repl),
                                          &s_batch_ids[i], opts);
      TEST_CHECK(h.ok());
      auto bfn =
          reinterpret_cast<UnaryFn>(reinterpret_cast<uintptr_t>(yukiihook_test_get_batch_fn(i)));
      TEST_CHECK(bfn(3) == static_cast<int>((3 + i + 1U) * 2U));
      hooks.push_back(std::move(h.value));
    }

    yukiihook::OriginalSlot<AddFn> tx_chain_orig;
    TEST_CHECK(yukiihook::chain_hook(target_calc, repl_add_1000, &tx_chain_orig) ==
               yukiihook::Error::kSuccess);
    yukiihook::Error peer_direct_err = yukiihook::Error::kSuccess;
    yukiihook::Error peer_chain_err = yukiihook::Error::kSuccess;
    std::thread([&]() {
      peer_direct_err = yukiihook::install_closure(yukiihook_test_get_batch_fn(0U),
                                                   fn_to_void(batch_repl), &s_batch_ids[0])
                            .error;
      yukiihook::OriginalSlot<AddFn> p_orig;
      peer_chain_err =
          yukiihook::chain_hook(target_calc, +[](int a, int b) { return a + b; }, &p_orig);
    }).join();
    TEST_CHECK(peer_direct_err == yukiihook::Error::kAlreadyHooked &&
               peer_chain_err == yukiihook::Error::kConcurrentUnsafe);
    TEST_CHECK(yukiihook::chain_unhook(target_calc, repl_add_1000) == yukiihook::Error::kSuccess);
    TEST_CHECK(tx.commit() == yukiihook::Error::kSuccess);
  }
  for (unsigned i = 0U; i < 8U; ++i) {
    auto bfn =
        reinterpret_cast<UnaryFn>(reinterpret_cast<uintptr_t>(yukiihook_test_get_batch_fn(i)));
    TEST_CHECK(bfn(3) == static_cast<int>((3 + i + 1U) * 2U) + 1000);
  }
  hooks.clear();

  // 2. Explicit abort() and RAII scope-exit rollback.
  void* const sentinel = reinterpret_cast<void*>(uintptr_t{0xdeadU});
  void* pre_pub = sentinel;
  {
    yukiihook::Transaction tx;
    yukiihook::InstallOptions opts{};
    opts.pre_publish_trampoline_slot = &pre_pub;
    auto h = yukiihook::install(fn_to_void(target_calc),
                                fn_to_void(+[](int a, int b) { return a + b + 999; }), opts);
    TEST_CHECK(h.ok() && pre_pub != nullptr && pre_pub != sentinel && target_calc(2, 3) == 23);
    TEST_CHECK(tx.abort() == yukiihook::Error::kSuccess);
    TEST_CHECK(pre_pub == sentinel && target_calc(2, 3) == 23);
  }
  {
    yukiihook::Transaction raii_tx;
    auto h = yukiihook::install(fn_to_void(target_calc),
                                fn_to_void(+[](int a, int b) { return a + b + 999; }));
    TEST_CHECK(h.ok() && target_calc(2, 3) == 23);
  }
  TEST_CHECK(target_calc(2, 3) == 23);
  yukiihook::drain_retired(true);
  TEST_CHECK(yukiihook::is_idle());
}

sigjmp_buf g_sigill_resethand_jmp{};
std::atomic<uint32_t> g_sigill_resethand_hits{0U};
void sigill_resethand_handler(int, siginfo_t*, void*) {
  g_sigill_resethand_hits.fetch_add(1U, std::memory_order_relaxed);
  siglongjmp(g_sigill_resethand_jmp, 1);
}

void test_arch_edges_tiny_whole_func_trap_and_stubs(bool under_qemu) {
  const auto qemu_be = make_qemu_quiesced_backend();

  // 1. Adjacent 4B/2B tiny functions (SYMBOL_TOO_SHORT without trap vs allow_trap preserving
  // neighbor).
  static std::atomic<uint32_t> s_tiny_hits{0U};
  static yukiihook::OriginalSlot<VoidFn> s_tiny_orig;
  s_tiny_hits.store(0U, std::memory_order_relaxed);
  auto tiny_repl = +[]() {
    s_tiny_hits.fetch_add(1U, std::memory_order_relaxed);
    s_tiny_orig.load()();
  };
  yukiihook::InstallOptions no_trap_opts{};
  no_trap_opts.prefer_relative = false;
  no_trap_opts.allow_trap = false;
  yukiihook::InstallOptions trap_opts{};
  trap_opts.prefer_relative = false;
  trap_opts.allow_trap = true;
#if defined(__aarch64__)
  TEST_CHECK(yukiihook::install(yukiihook_test_a64_tiny_ret, tiny_repl, &s_tiny_orig, no_trap_opts)
                 .error == yukiihook::Error::kSymbolTooShort);
  if (yukiihook::has_feature(yukiihook::Feature::kTrapHook)) {
    auto ht = yukiihook::install(yukiihook_test_a64_tiny_ret, tiny_repl, &s_tiny_orig, trap_opts);
    TEST_CHECK(ht.ok());
    yukiihook_test_a64_tiny_ret();
    TEST_CHECK(s_tiny_hits.load() == 1U && yukiihook_test_a64_adjacent_after_tiny(5) == 12);
    TEST_CHECK(ht.value.uninstall() == yukiihook::Error::kSuccess &&
               yukiihook_test_a64_adjacent_after_tiny(5) == 12);
  }

  // Bionic-style ARM64 assembly functions emit `bti c` before `.cfi_startproc` (FDE at +4).
  {
    static yukiihook::OriginalSlot<UnaryFn> s_pb_orig;
    static void* s_pb_chain_orig = nullptr;
    auto pb_repl = +[](int x) { return s_pb_orig.load()(x) + 100; };
    auto pb_chain_repl = +[](int x) {
      auto fn = reinterpret_cast<UnaryFn>(__atomic_load_n(&s_pb_chain_orig, __ATOMIC_ACQUIRE));
      return fn(x) + 200;
    };
    yukiihook::InstallDiagnostics pb_diag{};
    yukiihook::InstallOptions pb_opts{};
    pb_opts.prefer_relative = true;
    pb_opts.allow_trap = false;
    if (under_qemu) pb_opts.backend_override = &qemu_be;
    pb_opts.diagnostics = &pb_diag;

    auto h_exp = yukiihook::install(yukiihook_test_a64_post_bti_fde, pb_repl, &s_pb_orig, pb_opts);
    TEST_CHECK(h_exp.ok() && pb_diag.symbol_bound == 24U);
    TEST_CHECK(yukiihook_test_a64_post_bti_fde(10) == 113 &&
               yukiihook_test_a64_post_bti_fde(-10) == 107);
    TEST_CHECK(h_exp.value.uninstall() == yukiihook::Error::kSuccess &&
               yukiihook_test_a64_post_bti_fde(10) == 13);

    void* local_post_bti = yukiihook_test_a64_get_post_bti_local();
    auto local_fn = reinterpret_cast<UnaryFn>(local_post_bti);
    yukiihook_c_install_diagnostics c_diag{};
    c_diag.struct_size = sizeof(c_diag);
    yukiihook_c_install_options c_opts{};
    yukiihook_c_install_options_init(&c_opts);
    c_opts.flags = YUKIIHOOK_C_INSTALL_PREFER_RELATIVE;
    c_opts.diagnostics = &c_diag;
    yukiihook_c_patch_backend c_qemu_be{};
    if (under_qemu) {
      c_qemu_be.struct_size = sizeof(c_qemu_be);
      c_qemu_be.kind = static_cast<uint32_t>(qemu_be.kind);
      c_qemu_be.patch_checked = qemu_be.patch_checked;
      c_qemu_be.discard_cow = qemu_be.discard_cow;
      c_qemu_be.user_data = qemu_be.user_data;
      c_qemu_be.capabilities = qemu_be.capabilities;
      c_opts.backend_override = &c_qemu_be;
    }
    TEST_CHECK(yukiihook_c_chain_hook(local_post_bti, reinterpret_cast<void*>(pb_chain_repl),
                                      &c_opts, &s_pb_chain_orig) == YUKIIHOOK_C_SUCCESS);
    TEST_CHECK(c_diag.symbol_bound == 24U);
    TEST_CHECK(local_fn(10) == 215 && local_fn(-10) == 205);
    TEST_CHECK(yukiihook_c_chain_unhook(local_post_bti, reinterpret_cast<void*>(pb_chain_repl),
                                        YUKIIHOOK_C_UNHOOK_RESTORE_BYTES) == YUKIIHOOK_C_SUCCESS &&
               local_fn(10) == 15);

    // Genuine 4-byte BTI fallthrough stubs before an adjacent function at +4 remain rejected.
    TEST_CHECK(
        yukiihook::install(yukiihook_test_a64_bti_4b_stub, pb_repl, &s_pb_orig, pb_opts).error ==
        yukiihook::Error::kSymbolTooShort);
    TEST_CHECK(yukiihook_test_a64_after_bti_4b(4) == 13);
    void* stripped_4b = yukiihook_test_a64_get_bti_4b_stripped();
    TEST_CHECK(yukiihook_c_chain_hook(stripped_4b, reinterpret_cast<void*>(pb_chain_repl), &c_opts,
                                      &s_pb_chain_orig) == YUKIIHOOK_C_SYMBOL_TOO_SHORT);
  }
#elif defined(__arm__)
  TEST_CHECK(
      yukiihook::install(yukiihook_test_t16_tiny_bx_lr, tiny_repl, &s_tiny_orig, no_trap_opts)
          .error == yukiihook::Error::kSymbolTooShort);
  if (yukiihook::has_feature(yukiihook::Feature::kTrapHook)) {
    auto ht = yukiihook::install(yukiihook_test_t16_tiny_bx_lr, tiny_repl, &s_tiny_orig, trap_opts);
    TEST_CHECK(ht.ok());
    yukiihook_test_t16_tiny_bx_lr();
    TEST_CHECK(s_tiny_hits.load() == 1U && yukiihook_test_t16_adjacent_fn(5) == 12);
    TEST_CHECK(ht.value.uninstall() == yukiihook::Error::kSuccess &&
               yukiihook_test_t16_adjacent_fn(5) == 12);
  }
#endif

  // 2. WHOLE_FUNC live execution (leaf loop, non-leaf BL loop, and multithreaded LL/SC increment).
  static yukiihook::OriginalSlot<UnaryFn> s_wf_orig;
  auto wf_repl = +[](int x) { return s_wf_orig.load()(x) + 1000; };
  yukiihook::InstallOptions wf_opts{};
  wf_opts.prefer_relative = false;
  if (under_qemu) wf_opts.backend_override = &qemu_be;
#if defined(__aarch64__)
  if (!under_qemu) {
    auto h_leaf =
        yukiihook::install(yukiihook_test_a64_leaf_loop_sum, wf_repl, &s_wf_orig, wf_opts);
    TEST_CHECK(h_leaf.ok() && yukiihook_test_a64_leaf_loop_sum(5) == 1015);
    TEST_CHECK(h_leaf.value.uninstall() == yukiihook::Error::kSuccess);

    auto h_nl = yukiihook::install(yukiihook_test_a64_nonleaf_loop, wf_repl, &s_wf_orig, wf_opts);
    TEST_CHECK(h_nl.ok() && yukiihook_test_a64_nonleaf_loop(2) == 1023);
    TEST_CHECK(h_nl.value.uninstall() == yukiihook::Error::kSuccess);
  }
  TEST_CHECK(
      !yukiihook::install(yukiihook_test_a64_internal_bl_loop, wf_repl, &s_wf_orig, wf_opts).ok());

  static yukiihook::OriginalSlot<int (*)(int*)> s_llsc_orig;
  static std::atomic<int> s_llsc_calls{0};
  s_llsc_calls.store(0);
  yukiihook::InstallDiagnostics llsc_diag{};
  yukiihook::InstallOptions llsc_opts{};
  if (under_qemu) llsc_opts.backend_override = &qemu_be;
  llsc_opts.diagnostics = &llsc_diag;
  auto h_llsc = yukiihook::install(
      yh_engine_a64_llsc_inc,
      +[](int* p) {
        s_llsc_calls.fetch_add(1, std::memory_order_relaxed);
        return s_llsc_orig.load()(p);
      },
      &s_llsc_orig, llsc_opts);
  TEST_CHECK(h_llsc.ok() && llsc_diag.selected_path == yukiihook::SelectedPath::kA64WholeFunc);
  int counter = 0;
  std::thread ts[4];
  for (auto& th : ts) {
    th = std::thread([&]() {
      for (int i = 0; i < 1000; ++i) (void)yh_engine_a64_llsc_inc(&counter);
    });
  }
  for (auto& th : ts) th.join();
  TEST_CHECK(counter == 4000 && s_llsc_calls.load() == 4000);
  TEST_CHECK(h_llsc.value.uninstall() == yukiihook::Error::kSuccess);
#elif defined(__arm__)
  if (!under_qemu) {
    auto h_leaf =
        yukiihook::install(yukiihook_test_t16_leaf_loop_sum, wf_repl, &s_wf_orig, wf_opts);
    TEST_CHECK(h_leaf.ok() && yukiihook_test_t16_leaf_loop_sum(5) == 1015);
    TEST_CHECK(h_leaf.value.uninstall() == yukiihook::Error::kSuccess);

    auto h_nl = yukiihook::install(yukiihook_test_t16_nonleaf_loop, wf_repl, &s_wf_orig, wf_opts);
    TEST_CHECK(h_nl.ok() && yukiihook_test_t16_nonleaf_loop(1) == 1031);
    TEST_CHECK(h_nl.value.uninstall() == yukiihook::Error::kSuccess);
  }
  TEST_CHECK(
      !yukiihook::install(yukiihook_test_t16_internal_bl_loop, wf_repl, &s_wf_orig, wf_opts).ok());

  static yukiihook::OriginalSlot<int (*)(int*)> s_llsc_orig;
  static std::atomic<int> s_llsc_calls{0};
  s_llsc_calls.store(0);
  yukiihook::InstallDiagnostics llsc_diag{};
  yukiihook::InstallOptions llsc_opts{};
  if (under_qemu) llsc_opts.backend_override = &qemu_be;
  llsc_opts.diagnostics = &llsc_diag;
  auto h_llsc = yukiihook::install(
      yh_engine_a32_llsc_inc,
      +[](int* p) {
        s_llsc_calls.fetch_add(1, std::memory_order_relaxed);
        return s_llsc_orig.load()(p);
      },
      &s_llsc_orig, llsc_opts);
  TEST_CHECK(h_llsc.ok() && llsc_diag.selected_path == yukiihook::SelectedPath::kA32WholeFunc);
  int counter = 0;
  std::thread ts[4];
  for (auto& th : ts) {
    th = std::thread([&]() {
      for (int i = 0; i < 1000; ++i) (void)yh_engine_a32_llsc_inc(&counter);
    });
  }
  for (auto& th : ts) th.join();
  TEST_CHECK(counter == 4000 && s_llsc_calls.load() == 4000);
  TEST_CHECK(h_llsc.value.uninstall() == yukiihook::Error::kSuccess);
#endif

  // 3. UDF trap fallback + SA_RESETHAND SIGILL chaining coexistence.
  if (yukiihook::has_feature(yukiihook::Feature::kTrapHook)) {
    struct sigaction sa_new{}, sa_prev{};
    sa_new.sa_sigaction = sigill_resethand_handler;
    sigemptyset(&sa_new.sa_mask);
    sa_new.sa_flags = SA_SIGINFO | SA_RESETHAND;
    TEST_CHECK(sigaction(SIGILL, &sa_new, &sa_prev) == 0);

    yukiihook::InstallOptions ftrap{};
    ftrap.allow_trap = true;
    ftrap.force_trap = true;
    auto h_ft = yukiihook::install(target_calc, repl_add_1000, &g_orig_add, ftrap);
    TEST_CHECK(h_ft.ok() && target_calc(2, 5) == 1025);

    const size_t ps = static_cast<size_t>(sysconf(_SC_PAGESIZE));
    void* ud_page = mmap(nullptr, ps, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    TEST_CHECK(ud_page != MAP_FAILED);
#if defined(__aarch64__)
    const uint32_t bad_udf = 0x0000deadU;
    std::memcpy(ud_page, &bad_udf, sizeof(bad_udf));
    const uintptr_t bad_entry = reinterpret_cast<uintptr_t>(ud_page);
#else
    const uint32_t bad_udf = 0xe7fdeadfU;
    std::memcpy(ud_page, &bad_udf, sizeof(bad_udf));
    const uintptr_t bad_entry = reinterpret_cast<uintptr_t>(ud_page);
#endif
    __builtin___clear_cache(static_cast<char*>(ud_page), static_cast<char*>(ud_page) + 16U);
    TEST_CHECK(mprotect(ud_page, ps, PROT_READ | PROT_EXEC) == 0);

    g_sigill_resethand_hits.store(0U, std::memory_order_relaxed);
    if (sigsetjmp(g_sigill_resethand_jmp, 1) == 0) {
      reinterpret_cast<VoidFn>(bad_entry)();
    }
    TEST_CHECK(g_sigill_resethand_hits.load() == 1U && target_calc(2, 5) == 1025);
    TEST_CHECK(h_ft.value.uninstall() == yukiihook::Error::kSuccess);
    (void)sigaction(SIGILL, &sa_prev, nullptr);
    TEST_CHECK(munmap(ud_page, ps) == 0);
  }

  // 4. Foreign stub inspection, stacking, and penetrate_foreign_stub.
  {
    const size_t ps = static_cast<size_t>(sysconf(_SC_PAGESIZE));
    void* page = mmap(nullptr, ps, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    TEST_CHECK(page != MAP_FAILED);
    auto* bytes = static_cast<uint8_t*>(page);
#if defined(__aarch64__)
    const uint32_t dst_fn[3] = {0xd503245fU, 0x11001c00U, 0xd65f03c0U};
    std::memcpy(bytes + 128U, dst_fn, sizeof(dst_fn));
    const uint64_t dst_addr = reinterpret_cast<uint64_t>(bytes + 128U);
    const uint32_t stub_w[2] = {0x58000050U, 0xd61f0200U};
    std::memcpy(bytes, stub_w, sizeof(stub_w));
    std::memcpy(bytes + 8U, &dst_addr, sizeof(dst_addr));
    const uintptr_t stub_entry = reinterpret_cast<uintptr_t>(bytes);
#else
    const uint32_t dst_fn[2] = {0xe2800007U, 0xe12fff1eU};
    std::memcpy(bytes + 128U, dst_fn, sizeof(dst_fn));
    const uint32_t dst_addr = static_cast<uint32_t>(reinterpret_cast<uintptr_t>(bytes + 128U));
    const uint32_t ldr_pc = 0xe51ff004U;
    std::memcpy(bytes, &ldr_pc, 4U);
    std::memcpy(bytes + 4U, &dst_addr, 4U);
    const uintptr_t stub_entry = reinterpret_cast<uintptr_t>(bytes);
#endif
    __builtin___clear_cache(reinterpret_cast<char*>(bytes), reinterpret_cast<char*>(bytes + 256U));
    TEST_CHECK(mprotect(page, ps, PROT_READ | PROT_EXEC) == 0);

    auto stub_fn = reinterpret_cast<UnaryFn>(stub_entry);
    TEST_CHECK(stub_fn(5) == 12);
    const auto sinfo = yukiihook::inspect_target_stub(reinterpret_cast<const void*>(stub_entry));
    TEST_CHECK(sinfo.ok() && sinfo.value.kind == YUKIIHOOK_C_STUB_LITERAL_JUMP);

    static yukiihook::OriginalSlot<UnaryFn> s_stub_orig;
    yukiihook::InstallOptions sopts{};
    if (under_qemu) sopts.backend_override = &qemu_be;
    auto hs = yukiihook::install(
        stub_fn, +[](int x) { return s_stub_orig.load()(x) + 100; }, &s_stub_orig, sopts);
    TEST_CHECK(hs.ok() && stub_fn(5) == 112);
    TEST_CHECK(hs.value.uninstall() == yukiihook::Error::kSuccess && stub_fn(5) == 12);

    sopts.penetrate_foreign_stub = true;
    auto hp = yukiihook::install(
        stub_fn, +[](int x) { return s_stub_orig.load()(x) + 200; }, &s_stub_orig, sopts);
    TEST_CHECK(hp.ok() && stub_fn(5) == 212);
    TEST_CHECK(hp.value.uninstall() == yukiihook::Error::kSuccess && stub_fn(5) == 12);
    TEST_CHECK(munmap(page, ps) == 0);
  }

#if defined(__aarch64__)
  // 5. ARM64 BTI c + live-in x16 (with x9..x15 live-in & x17 killed -> selects x17; all live ->
  // rejects),
  //    4096B interior-branch scan, PAC canonicalization, and XOM live hook.
  {
    const size_t ps = static_cast<size_t>(sysconf(_SC_PAGESIZE));
    void* mem = mmap(nullptr, ps, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    TEST_CHECK(mem != MAP_FAILED);
    auto* code = static_cast<uint8_t*>(mem);
    const uint32_t fn_x16_live[8] = {0xd503245fU, 0x8b0a0129U, 0x8b0c016bU, 0x8b0e01adU,
                                     0x8b0f0129U, 0x8b100000U, 0xd2800011U, 0xd65f03c0U};
    const uint32_t fn_all_live[7] = {0xd503245fU, 0x8b0a0129U, 0x8b0c016bU, 0x8b0e01adU,
                                     0x8b0f0129U, 0x8b100000U, 0x8b110000U};
    std::memcpy(code, fn_x16_live, sizeof(fn_x16_live));
    std::memcpy(code + 256U, fn_all_live, sizeof(fn_all_live));
    for (size_t off = sizeof(fn_all_live); off < 300U; off += 4U) {
      const uint32_t nop = 0xd503201fU;
      std::memcpy(code + 256U + off, &nop, 4U);
    }
    const uint32_t ret_w = 0xd65f03c0U;
    std::memcpy(code + 256U + 300U, &ret_w, 4U);

    // At +1024: 2000B of NOPs with backward branch at +2000 targeting +4 -> INTERIOR_BRANCH_TARGET.
    for (size_t off = 0U; off < 2000U; off += 4U) {
      const uint32_t nop = 0xd503201fU;
      std::memcpy(code + 1024U + off, &nop, 4U);
    }
    const uint32_t b_back = 0x17fffe0dU;
    std::memcpy(code + 1024U + 2000U, &b_back, 4U);
    std::memcpy(code + 1024U + 2004U, &ret_w, 4U);

    __builtin___clear_cache(reinterpret_cast<char*>(code), reinterpret_cast<char*>(code + ps));
    TEST_CHECK(mprotect(mem, ps, PROT_READ | PROT_EXEC) == 0);
    TEST_CHECK(yh_engine_call_with_x16(code, 10ULL, 77ULL) == 87ULL);

    yh_engine_x16_orig = nullptr;
    yukiihook::InstallOptions bti_opts{};
    bti_opts.prefer_relative = false;
    if (under_qemu) bti_opts.backend_override = &qemu_be;
    bti_opts.pre_publish_trampoline_slot = &yh_engine_x16_orig;
    auto h_ok = yukiihook::install(code, fn_to_void(yh_engine_x16_repl), bti_opts);
    TEST_CHECK(h_ok.ok());
    yh_engine_x16_orig = h_ok.value.original();
    TEST_CHECK(yh_engine_call_with_x16(code, 10ULL, 77ULL) == 1087ULL);
    TEST_CHECK(h_ok.value.uninstall() == yukiihook::Error::kSuccess &&
               yh_engine_call_with_x16(code, 10ULL, 77ULL) == 87ULL);

    void* dummy_orig = nullptr;
    bti_opts.pre_publish_trampoline_slot = &dummy_orig;
    TEST_CHECK(!yukiihook::install(code + 256U, fn_to_void(yh_engine_x16_repl), bti_opts).ok());
    TEST_CHECK(yukiihook::install(code + 1024U, fn_to_void(yh_engine_x16_repl), bti_opts).error ==
               yukiihook::Error::kInteriorBranchTarget);
    TEST_CHECK(munmap(mem, ps) == 0);

    // XOM (PROT_EXEC only) live hook + TBI/PAC strip check.
    const uintptr_t raw_calc = reinterpret_cast<uintptr_t>(&target_calc);
    const uintptr_t forged_tbi = (raw_calc & 0x00ffffffffffffffULL) | (0x5aULL << 56U);
    TEST_CHECK(yukiihook::strip_pac(reinterpret_cast<void*>(forged_tbi)) ==
               yukiihook::strip_pac(fn_to_void(target_calc)));
    if ((getauxval(AT_HWCAP) & (1UL << 30U)) != 0UL) {
      const uintptr_t forged_pac = (raw_calc & 0x0000ffffffffffffULL) | (0x5a5aULL << 48U);
      TEST_CHECK(yukiihook::strip_pac(reinterpret_cast<void*>(forged_pac)) ==
                 yukiihook::strip_pac(fn_to_void(target_calc)));
    }

    void* xom = mmap(nullptr, ps, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    TEST_CHECK(xom != MAP_FAILED);
    const uint32_t xom_fn[4] = {0xd503245fU, 0x11002400U, 0xd503201fU, 0xd65f03c0U};
    std::memcpy(xom, xom_fn, sizeof(xom_fn));
    __builtin___clear_cache(static_cast<char*>(xom), static_cast<char*>(xom) + sizeof(xom_fn));
    if (mprotect(xom, ps, PROT_EXEC) == 0) {
      auto xfn = reinterpret_cast<UnaryFn>(reinterpret_cast<uintptr_t>(xom));
      TEST_CHECK(xfn(5) == 14);
      static yukiihook::OriginalSlot<UnaryFn> s_xom_orig;
      auto hx = yukiihook::install(
          xfn, +[](int x) { return s_xom_orig.load()(x) + 300; }, &s_xom_orig,
          under_qemu ? wf_opts : yukiihook::InstallOptions{});
      TEST_CHECK(hx.ok() && xfn(5) == 314);
      TEST_CHECK(hx.value.uninstall() == yukiihook::Error::kSuccess && xfn(5) == 14);
    }
    TEST_CHECK(munmap(xom, ps) == 0);

    // 12-argument stack-frame proxy & listener check (covers Strict GCS hardware when active).
    unsigned long gcs_status = 0UL;
    (void)syscall(__NR_prctl, 74 /* PR_GET_SHADOW_STACK_STATUS */, &gcs_status, 0, 0, 0);
    const uint64_t base12 = target_sum12_u64(1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12);
    yukiihook::InstallOptions gcs_popts = wf_opts;
    gcs_popts.prefer_relative = true;
    gcs_popts.safe_reclaim_proxy = true;
    auto h12 = yukiihook::install_closure(
        target_sum12_u64,
        +[](uint64_t a0, uint64_t a1, uint64_t a2, uint64_t a3, uint64_t a4, uint64_t a5,
            uint64_t a6, uint64_t a7, uint64_t a8, uint64_t a9, uint64_t a10,
            uint64_t a11) -> uint64_t {
          return yukiihook::current_original<decltype(&target_sum12_u64)>()(
                     a0, a1, a2, a3, a4, a5, a6, a7, a8, a9, a10, a11) +
                 uint64_t{1000};
        },
        nullptr, gcs_popts);
    TEST_CHECK(h12.ok() &&
               target_sum12_u64(1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12) == base12 + 1000ULL);
    TEST_CHECK(h12.value.uninstall() == yukiihook::Error::kSuccess);
  }
#elif defined(__arm__)
  // ARM32 6B Thumb shared deflector live hook on compact 6-byte Thumb prologue.
  {
    const size_t ps = static_cast<size_t>(sysconf(_SC_PAGESIZE));
    void* mem = mmap(nullptr, ps, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    TEST_CHECK(mem != MAP_FAILED);
    const uint16_t thumb_6b[4] = {0x3005U, 0x3004U, 0x4770U, 0xbe00U};
    std::memcpy(mem, thumb_6b, sizeof(thumb_6b));
    __builtin___clear_cache(static_cast<char*>(mem), static_cast<char*>(mem) + sizeof(thumb_6b));
    TEST_CHECK(mprotect(mem, ps, PROT_READ | PROT_EXEC) == 0);
    auto tfn = reinterpret_cast<UnaryFn>(reinterpret_cast<uintptr_t>(mem) | 1U);
    TEST_CHECK(tfn(3) == 12);
    static yukiihook::OriginalSlot<UnaryFn> s_defl_orig;
    yukiihook::InstallDiagnostics ddiag{};
    yukiihook::InstallOptions dopts{};
    dopts.max_patch_size = 6U;
    dopts.diagnostics = &ddiag;
    if (under_qemu) dopts.backend_override = &qemu_be;
    auto hd = yukiihook::install(
        tfn, +[](int x) { return s_defl_orig.load()(x) + 400; }, &s_defl_orig, dopts);
    TEST_CHECK(hd.ok() && tfn(3) == 412);
    TEST_CHECK(hd.value.uninstall() == yukiihook::Error::kSuccess && tfn(3) == 12);
    TEST_CHECK(munmap(mem, ps) == 0);
  }
#endif

  yukiihook::drain_retired(true);
  TEST_CHECK(yukiihook::is_idle());
}

TEST_NOINLINE_TARGET void hot_buf_copy(uint8_t* dst, const uint8_t* src, size_t n) {
  std::memcpy(dst, src, n);
  __asm__ volatile("" : : "r"(dst) : "memory");
}
TEST_NOINLINE_TARGET int quiesce_churn_target(int x) {
  __asm__ volatile("nop\n\tnop\n\tnop\n\tnop" : "+r"(x) : : "memory");
  return x + 5;
}
TEST_NOINLINE_TARGET int errno_inner_target(int v) {
  __asm__ volatile("" : "+r"(v) : : "memory");
  return v + 7;
}

void test_memcpy_quiesce_and_80_thread_errno(bool under_qemu) {
  const auto qemu_be = make_qemu_quiesced_backend();
  yukiihook::InstallOptions lopts{};
  if (under_qemu) lopts.backend_override = &qemu_be;

  // 1. >2 Listener overflow spill + hooked memcpy + concurrent QuiesceGuard install/uninstall.
  if (yukiihook::has_feature(yukiihook::Feature::kInvocationListener)) {
    struct SpillState {
      std::atomic<uint32_t> enters[3]{{0U}, {0U}, {0U}};
      std::atomic<uint32_t> leaves[3]{{0U}, {0U}, {0U}};
    } sp{};
    struct Tag {
      SpillState* st;
      uint32_t idx;
    } tags[3] = {{&sp, 0U}, {&sp, 1U}, {&sp, 2U}};

    yukiihook::Listener lhs[3];
    for (size_t i = 0U; i != 3U; ++i) {
      yukiihook::InvocationListener spec{};
      spec.user_data = &tags[i];
      spec.on_enter = [](yukiihook_c_invocation_context* ctx) {
        auto* t = static_cast<Tag*>(ctx->listener_user_data);
        ctx->invocation_data[0] = 0x55aa0000ULL + t->idx;
        ctx->invocation_data[7] = 0x99cc0000ULL + t->idx * 7ULL;
        t->st->enters[t->idx].fetch_add(1U, std::memory_order_relaxed);
      };
      spec.on_leave = [](yukiihook_c_invocation_context* ctx) {
        auto* t = static_cast<Tag*>(ctx->listener_user_data);
        TEST_CHECK(ctx->invocation_data[0] == 0x55aa0000ULL + t->idx &&
                   ctx->invocation_data[7] == 0x99cc0000ULL + t->idx * 7ULL);
        t->st->leaves[t->idx].fetch_add(1U, std::memory_order_relaxed);
      };
      auto r = yukiihook::attach(fn_to_void(hot_buf_copy), spec, lopts);
      TEST_CHECK(r.ok());
      lhs[i] = std::move(r.value);
    }

    yukiihook::Listener memcpy_lh;
    std::atomic<uint32_t> memcpy_hits{0U};
    if (void* libc_memcpy = dlsym(RTLD_DEFAULT, "memcpy")) {
      yukiihook::InvocationListener mspec{};
      mspec.user_data = &memcpy_hits;
      mspec.on_enter = [](yukiihook_c_invocation_context* ctx) {
        ctx->invocation_data[0] = 0x12345678ULL;
      };
      mspec.on_leave = [](yukiihook_c_invocation_context* ctx) {
        if (ctx->invocation_data[0] == 0x12345678ULL)
          static_cast<std::atomic<uint32_t>*>(ctx->listener_user_data)
              ->fetch_add(1U, std::memory_order_relaxed);
      };
      auto mr = yukiihook::attach(libc_memcpy, mspec, lopts);
      if (mr.ok()) memcpy_lh = std::move(mr.value);
    }

    std::atomic<bool> stop_workers{false};
    std::vector<std::thread> workers;
    for (int t = 0; t < 4; ++t) {
      workers.emplace_back([&]() {
        uint8_t a[64]{}, b[64]{};
        for (size_t i = 0U; i != sizeof(a); ++i) a[i] = static_cast<uint8_t>(i + 1U);
        for (int iter = 0; iter < 60 || !stop_workers.load(std::memory_order_acquire); ++iter) {
          hot_buf_copy(b, a, sizeof(a));
          TEST_CHECK(b[63] == 64U);
          if (iter >= 60 && stop_workers.load(std::memory_order_acquire)) break;
        }
      });
    }

    if (!under_qemu) {
      static yukiihook::OriginalSlot<UnaryFn> s_q_orig;
      yukiihook::InstallOptions qopts{};
      qopts.prefer_relative = false;
      for (int q = 0; q < 6; ++q) {
        auto qh = yukiihook::install(
            quiesce_churn_target, +[](int x) { return s_q_orig.load()(x) + 50; }, &s_q_orig, qopts);
        if (qh.ok()) {
          TEST_CHECK(quiesce_churn_target(3) == 58);
          TEST_CHECK(qh.value.uninstall() == yukiihook::Error::kSuccess);
        }
      }
    }
    stop_workers.store(true, std::memory_order_release);
    for (auto& th : workers) th.join();

    for (size_t i = 0U; i != 3U; ++i) {
      const uint32_t e = sp.enters[i].load(std::memory_order_acquire);
      TEST_CHECK(e >= 240U && e == sp.leaves[i].load(std::memory_order_acquire));
    }
    if (memcpy_lh.valid()) TEST_CHECK(memcpy_lh.detach() == yukiihook::Error::kSuccess);
    for (auto& l : lhs) TEST_CHECK(l.detach() == yukiihook::Error::kSuccess);
    yukiihook::drain_retired(true);
    TEST_CHECK(yukiihook::is_idle());
  }

  // 2. 80 concurrent threads (>64 inline slots) with hooked __errno_location / __errno.
  {
    static yukiihook::OriginalSlot<UnaryFn> s_errno_orig;
    yukiihook::InstallOptions eopts = lopts;
    eopts.safe_reclaim_proxy = true;
    auto inner_h = yukiihook::install(
        errno_inner_target, +[](int v) { return s_errno_orig.load()(v) + 100; }, &s_errno_orig,
        eopts);
    TEST_CHECK(inner_h.ok());

    void* errno_sym = dlsym(RTLD_DEFAULT, "__errno_location");
    if (errno_sym == nullptr) errno_sym = dlsym(RTLD_DEFAULT, "__errno");
    yukiihook::Listener errno_lh;
    std::atomic<uint32_t> errno_hits{0U};
    if (errno_sym != nullptr) {
      yukiihook::InvocationListener espec{};
      espec.user_data = &errno_hits;
      espec.on_enter = [](yukiihook_c_invocation_context* ctx) {
        static_cast<std::atomic<uint32_t>*>(ctx->listener_user_data)
            ->fetch_add(1U, std::memory_order_relaxed);
      };
      espec.on_leave = [](yukiihook_c_invocation_context*) {};
      auto er = yukiihook::attach(errno_sym, espec, lopts);
      if (er.ok()) errno_lh = std::move(er.value);
    }

    constexpr size_t kThreadCount = 80U;
    struct ThreadArg {
      pthread_mutex_t* mtx;
      pthread_cond_t* cv;
      size_t* arrived;
      bool* go;
      int idx;
    };
    pthread_mutex_t bmtx = PTHREAD_MUTEX_INITIALIZER;
    pthread_cond_t bcv = PTHREAD_COND_INITIALIZER;
    size_t arrived = 0U;
    bool go = false;
    pthread_t tids[kThreadCount]{};
    ThreadArg args[kThreadCount]{};
    pthread_attr_t attr;
    TEST_CHECK(pthread_attr_init(&attr) == 0);
    (void)pthread_attr_setstacksize(&attr, 256U * 1024U);

    auto worker = +[](void* raw) -> void* {
      auto* a = static_cast<ThreadArg*>(raw);
      const int base_err = 3000 + a->idx;
      errno = base_err;
      TEST_CHECK(errno_inner_target(a->idx) == a->idx + 107 && errno == base_err);

      pthread_mutex_lock(a->mtx);
      if (++(*a->arrived) == kThreadCount) {
        *a->go = true;
        pthread_cond_broadcast(a->cv);
      } else {
        while (!*a->go) pthread_cond_wait(a->cv, a->mtx);
      }
      pthread_mutex_unlock(a->mtx);

      for (int it = 0; it < 16; ++it) {
        errno = base_err + it;
        TEST_CHECK(errno_inner_target(it) == it + 107 && errno == base_err + it);
      }
      return nullptr;
    };

    for (size_t i = 0U; i != kThreadCount; ++i) {
      args[i] = {&bmtx, &bcv, &arrived, &go, static_cast<int>(i)};
      TEST_CHECK(pthread_create(&tids[i], &attr, worker, &args[i]) == 0);
    }
    for (size_t i = 0U; i != kThreadCount; ++i) TEST_CHECK(pthread_join(tids[i], nullptr) == 0);
    pthread_attr_destroy(&attr);
    pthread_cond_destroy(&bcv);
    pthread_mutex_destroy(&bmtx);

    if (errno_lh.valid()) {
      TEST_CHECK(errno_hits.load(std::memory_order_acquire) >= kThreadCount);
      TEST_CHECK(errno_lh.detach() == yukiihook::Error::kSuccess);
    }
    TEST_CHECK(inner_h.value.uninstall() == yukiihook::Error::kSuccess);
    TEST_CHECK(drain_and_wait_idle());
  }
}

struct FiberTask {
  FiberCtx ctx{};
  FiberCtx* sched = nullptr;
  int id = 0;
  int out = 0;
  bool done = false;
#if defined(YUKIIHOOK_TEST_STRICT_GCS_FIBERS)
  std::atomic<bool>* returning = nullptr;
#endif
#if defined(YUKIIHOOK_TEST_STRICT_GCS_FIBERS) && YUKIIHOOK_ENABLE_RAW_ATFORK
  bool fork_on_resume = false;
  pid_t fork_result = -1;
#endif
};

thread_local FiberTask* g_tls_active_fiber = nullptr;

void init_fiber(FiberCtx* ctx, void* stack_mem, size_t stack_bytes, void (*fn)(void*), void* arg) {
  *ctx = {};
  const uintptr_t top =
      (reinterpret_cast<uintptr_t>(stack_mem) + stack_bytes - 64U) & ~uintptr_t{15U};
#if defined(__aarch64__)
  ctx->gpr[0] = reinterpret_cast<uint64_t>(arg);
  ctx->gpr[1] = reinterpret_cast<uint64_t>(fn);
  ctx->gpr[10] = 0ULL;
  ctx->gpr[11] = reinterpret_cast<uint64_t>(&yh_engine_fiber_entry);
  ctx->sp = top;
#else
  ctx->gpr[0] = static_cast<uint32_t>(reinterpret_cast<uintptr_t>(arg));
  ctx->gpr[1] = static_cast<uint32_t>(reinterpret_cast<uintptr_t>(fn));
  ctx->gpr[7] = 0U;
  ctx->gpr[8] = static_cast<uint32_t>(top);
  ctx->gpr[9] = static_cast<uint32_t>(reinterpret_cast<uintptr_t>(&yh_engine_fiber_entry));
#endif
}

#if defined(__aarch64__)
#define FIBER_MIGRATABLE_FN __attribute__((target("branch-protection=bti")))
#else
#define FIBER_MIGRATABLE_FN
#endif

#if defined(YUKIIHOOK_TEST_STRICT_GCS_FIBERS) && YUKIIHOOK_ENABLE_RAW_ATFORK
// Keep the stack-protected fork status query entirely on the resuming thread.
TEST_NOINLINE_TARGET void fork_in_fiber(FiberTask& task) {
  task.fork_result = fork();
  TEST_CHECK(task.fork_result >= 0);
  if (task.fork_result == 0) {
    const auto status = yukiihook::get_fork_status();
    TEST_CHECK(status.ok() && status.value.phase == YUKIIHOOK_C_FORK_READY);
    yukiihook::drain_retired(true);
  }
}
#endif

#if defined(YUKIIHOOK_TEST_STRICT_GCS_FIBERS) && YUKIIHOOK_ENABLE_BACKTRACER
extern "C" const char yh_fiber_call_begin[], yh_fiber_call_end[];
TEST_NOINLINE_TARGET void check_migrated_fiber_backtrace() {
  yukiihook::BacktraceFrame frames[32]{};
  size_t count = 0U;
  TEST_CHECK(yukiihook::backtrace(frames, 32U, &count) == yukiihook::Error::kSuccess);
  const auto begin = reinterpret_cast<uintptr_t>(yh_fiber_call_begin);
  const auto end = reinterpret_cast<uintptr_t>(yh_fiber_call_end);
  for (size_t i = 0U; i < std::min<size_t>(count, 32U); ++i) {
    const auto pc = reinterpret_cast<uintptr_t>(frames[i].pc);
    if (pc > begin && pc <= end) return;
  }
  TEST_CHECK(false && "missing caller of migrated hooked target");
}
#endif

FIBER_MIGRATABLE_FN TEST_NOINLINE_TARGET int fiber_hooked_target(int x) {
  __asm__ volatile("" : "+r"(x) : : "memory");
  FiberTask* t = g_tls_active_fiber;
  TEST_CHECK(t != nullptr && t->sched != nullptr);
  yh_engine_fiber_switch(&t->ctx, t->sched);
#if defined(YUKIIHOOK_TEST_STRICT_GCS_FIBERS) && YUKIIHOOK_ENABLE_BACKTRACER
  if (t->id == 33 || t->id == 60) check_migrated_fiber_backtrace();
#endif
#if defined(YUKIIHOOK_TEST_STRICT_GCS_FIBERS) && YUKIIHOOK_ENABLE_RAW_ATFORK
  if (t->fork_on_resume) fork_in_fiber(*t);
#endif
  __asm__ volatile("" : "+r"(x) : : "memory");
#if defined(YUKIIHOOK_TEST_STRICT_GCS_FIBERS)
  if (t->returning != nullptr) t->returning->store(true);
#endif
  return x * 10 + 3;
}

FIBER_MIGRATABLE_FN TEST_NOINLINE_TARGET int fiber_closure_repl(int x) {
  const int add = *yukiihook::current_hook_data<int>();
  const UnaryFn orig = yukiihook::current_original<UnaryFn>();
  return orig(x) + add;
}

FIBER_MIGRATABLE_FN TEST_NOINLINE_TARGET void fiber_body_fn(void* raw) {
  auto* t = static_cast<FiberTask*>(raw);
#if defined(YUKIIHOOK_TEST_STRICT_GCS_FIBERS) && YUKIIHOOK_ENABLE_BACKTRACER
  asm volatile(".globl yh_fiber_call_begin\nyh_fiber_call_begin:" ::: "memory");
#endif
  t->out = fiber_hooked_target(t->id);
#if defined(YUKIIHOOK_TEST_STRICT_GCS_FIBERS) && YUKIIHOOK_ENABLE_BACKTRACER
  asm volatile(".globl yh_fiber_call_end\nyh_fiber_call_end:" ::: "memory");
#endif
  t->done = true;
  yh_engine_fiber_switch(&t->ctx, t->sched);
}

#if defined(YUKIIHOOK_TEST_STRICT_GCS_FIBERS) && defined(__clang__) && YUKIIHOOK_ENABLE_LISTENER
__attribute__((swiftcall)) TEST_NOINLINE_TARGET void* swift_context_target(
    void* __attribute__((swift_context)) self) {
  asm volatile("nop\n nop\n nop\n nop" : "+r"(self) : : "memory");
  return self;
}

void test_strict_listener_swift_context() {
  struct Context {
    bool replace = false;
    int original, replacement;
  } state{};
  yukiihook::InvocationListener spec{};
  spec.user_data = &state;
  spec.on_enter = [](yukiihook_c_invocation_context* ctx) {
    auto& s = *static_cast<Context*>(ctx->listener_user_data);
    TEST_CHECK(ctx->cpu_context->regs.arm64.x[20] == reinterpret_cast<uintptr_t>(&s.original));
    if (s.replace) ctx->cpu_context->regs.arm64.x[20] = reinterpret_cast<uintptr_t>(&s.replacement);
  };
  spec.on_leave = [](yukiihook_c_invocation_context* ctx) {
    auto& s = *static_cast<Context*>(ctx->listener_user_data);
    TEST_CHECK(ctx->cpu_context->regs.arm64.x[20] ==
               reinterpret_cast<uintptr_t>(s.replace ? &s.replacement : &s.original));
    ctx->cpu_context->regs.arm64.x[20] = reinterpret_cast<uintptr_t>(&s.original);
  };
  auto listener = yukiihook::attach(fn_to_void(swift_context_target), spec);
  TEST_CHECK(listener.ok());
  TEST_CHECK(swift_context_target(&state.original) == &state.original);
  state.replace = true;
  TEST_CHECK(swift_context_target(&state.original) == &state.replacement);
  TEST_CHECK(listener.value.detach() == yukiihook::Error::kSuccess);
}
#endif

#if defined(YUKIIHOOK_TEST_STRICT_GCS_FIBERS)
sigjmp_buf g_abandon_call;
TEST_NOINLINE_TARGET int abandon_native_call(int x) {
  asm volatile("" : "+r"(x) : : "memory");
  if (x < 0) throw std::runtime_error("fiber unwind");
  if (x != 0) siglongjmp(g_abandon_call, 1);
  return x;
}

TEST_NOINLINE_TARGET int abandon_from_deeper_caller(UnaryFn invoke) {
  uint8_t padding[256];
  asm volatile("" : : "r"(padding) : "memory");
  const int result = invoke(1);
  asm volatile("" : : "r"(padding) : "memory");
  return result;
}

#if YUKIIHOOK_ENABLE_LISTENER
extern "C" const char yh_x23_call_begin[], yh_x23_call_end[];
void test_listener_leave_unwind_x23() {
  constexpr uintptr_t sentinel = 0x2345U;
  bool reached = false;
  yukiihook::InvocationListener spec{};
  spec.user_data = &reached;
  spec.on_enter = [](yukiihook_c_invocation_context* ctx) {
    TEST_CHECK(ctx->cpu_context->regs.arm64.x[23] == sentinel);
    ctx->cpu_context->regs.arm64.x[23] = 0x5678U;
  };
  spec.on_leave = [](yukiihook_c_invocation_context* ctx) {
    TEST_CHECK(ctx->cpu_context->regs.arm64.x[23] == 0x5678U);
    _Unwind_Backtrace(
        +[](_Unwind_Context* frame, void* arg) {
          const uintptr_t pc = _Unwind_GetIP(frame);
          if (pc <= reinterpret_cast<uintptr_t>(yh_x23_call_begin) ||
              pc > reinterpret_cast<uintptr_t>(yh_x23_call_end))
            return _URC_NO_REASON;
          TEST_CHECK(_Unwind_GetGR(frame, 23) == sentinel);
          *static_cast<bool*>(arg) = true;
          return _URC_END_OF_STACK;
        },
        ctx->listener_user_data);
    ctx->cpu_context->regs.arm64.x[23] = sentinel;
  };
  auto listener = yukiihook::attach(fn_to_void(abandon_native_call), spec);
  TEST_CHECK(listener.ok());
  register uintptr_t saved asm("x23") = sentinel;
  asm volatile(".globl yh_x23_call_begin\nyh_x23_call_begin:" : "+r"(saved) : : "memory");
  int result = abandon_native_call(0);
  asm volatile(".globl yh_x23_call_end\nyh_x23_call_end:" : "+r"(saved), "+r"(result) : : "memory");
  TEST_CHECK(result == 0 && saved == sentinel && reached);
  TEST_CHECK(listener.value.detach() == yukiihook::Error::kSuccess);
}
#endif

void test_fiber_longjmp_reentry() {
  using namespace yukiihook::detail::engine_internal;
  yukiihook::InstallOptions options{};
  options.no_reentrant = true;
  auto hook = yukiihook::chain_hook_closure(
      abandon_native_call, +[](int x) { return yukiihook::current_original<UnaryFn>()(x) + 1; },
      nullptr, options);
  TEST_CHECK(hook.ok());
#if YUKIIHOOK_ENABLE_LISTENER
  unsigned leaves = 0U;
  yukiihook::InvocationListener spec{};
  spec.user_data = &leaves;
  spec.on_leave = [](yukiihook_c_invocation_context* ctx) {
    ++*static_cast<unsigned*>(ctx->listener_user_data);
  };
  auto listener = yukiihook::attach(fn_to_void(abandon_native_call), spec);
  TEST_CHECK(listener.ok());
#endif
  std::vector<uint8_t> stack(128U * 1024U);
  FiberCtx scheduler{};
  FiberTask task{};
  task.sched = &scheduler;
  init_fiber(
      &task.ctx, stack.data(), stack.size(),
      +[](void* raw) {
        auto* t = static_cast<FiberTask*>(raw);
        volatile UnaryFn invoke = abandon_native_call;
        for (unsigned i = 0U; i < ProxyShadowStack::kMaxCap + 1U; ++i) {
          if (sigsetjmp(g_abandon_call, 1) == 0) (void)invoke(1);
        }
        TEST_CHECK(invoke(0) == 1);
        if (sigsetjmp(g_abandon_call, 1) == 0) (void)abandon_from_deeper_caller(invoke);
        TEST_CHECK(invoke(0) == 1);
        try {
          (void)invoke(-1);
          TEST_CHECK(false);
        } catch (const std::runtime_error&) {
          TEST_CHECK(invoke(0) == 1);
        }
        auto* slot = find_current_thread_slot();
        TEST_CHECK(slot != nullptr && slot->proxy_stack.depth == 0U);
#if YUKIIHOOK_ENABLE_LISTENER
        TEST_CHECK(slot->listener_stack.depth == 0U);
#endif
        yh_engine_fiber_switch(&t->ctx, t->sched);
      },
      &task);
  yh_engine_fiber_switch(&scheduler, &task.ctx);
#if YUKIIHOOK_ENABLE_LISTENER
  TEST_CHECK(leaves == 3U && listener.value.detach() == yukiihook::Error::kSuccess);
#endif
  TEST_CHECK(hook.value.unhook() == yukiihook::Error::kSuccess);
  TEST_CHECK(drain_and_wait_idle());
}

void test_deferred_pthread_stack_bounds() {
  using namespace yukiihook::detail::engine_internal;
  struct sigaction action{}, previous{};
  action.sa_handler = +[](int) { TEST_CHECK(get_or_alloc_thread_slot() != nullptr); };
  action.sa_flags = SA_ONSTACK;
  sigemptyset(&action.sa_mask);
  TEST_CHECK(sigaction(SIGUSR1, &action, &previous) == 0);

  auto abandon = [&](bool bind_on_altstack) {
    EngineThreadSlot* slot = nullptr;
    std::thread([&] {
      if (bind_on_altstack) {
        std::vector<uint8_t> mem(64U * 1024U);
        stack_t alt{}, previous_alt{};
        alt.ss_sp = mem.data();
        alt.ss_size = mem.size();
        TEST_CHECK(sigaltstack(&alt, &previous_alt) == 0 && raise(SIGUSR1) == 0);
        TEST_CHECK(sigaltstack(&previous_alt, nullptr) == 0);
      } else {
        yukiihook::set_gcs_override_for_test(0);
        TEST_CHECK(get_or_alloc_thread_slot() != nullptr);
        yukiihook::set_gcs_override_for_test(1);
      }
      slot = find_current_thread_slot(true);
      TEST_CHECK(slot && !slot->is_overflow && slot->pthread_stack_end == 0U);
      if (sigsetjmp(g_abandon_call, 1) == 0) (void)abandon_native_call(1);
      const auto native_sp = reinterpret_cast<uintptr_t>(__builtin_frame_address(0));
      TEST_CHECK(slot->pthread_stack_begin <= native_sp && native_sp < slot->pthread_stack_end);
    }).join();
    for (int i = 0; i < 500 && slot->load_owner_tid() != 0; ++i) {
      yukiihook::drain_retired(true);
      usleep(200);
    }
    TEST_CHECK(slot->load_owner_tid() == 0);
  };

  auto hook = yukiihook::chain_hook_closure(
      abandon_native_call, +[](int x) { return yukiihook::current_original<UnaryFn>()(x); },
      nullptr);
  TEST_CHECK(hook.ok());
  abandon(true);
  TEST_CHECK(hook.value.unhook() == yukiihook::Error::kSuccess);
#if YUKIIHOOK_ENABLE_LISTENER
  yukiihook::InvocationListener spec{};
  spec.on_leave = +[](yukiihook_c_invocation_context*) {};
  auto listener = yukiihook::attach(fn_to_void(abandon_native_call), spec);
  TEST_CHECK(listener.ok());
  abandon(false);
  TEST_CHECK(listener.value.detach() == yukiihook::Error::kSuccess);
#endif
  TEST_CHECK(sigaction(SIGUSR1, &previous, nullptr) == 0);
  TEST_CHECK(drain_and_wait_idle());
}

void test_overflow_slot_pthread_stack() {
  using namespace yukiihook::detail::engine_internal;
  constexpr size_t workers = EngineThreadTable::kInlineCap + 2U;
  std::atomic<size_t> ready{0U}, overflow{0U};
  std::atomic<bool> release{false};
  std::vector<std::thread> threads;
  for (size_t i = 0; i < workers; ++i) {
    threads.emplace_back([&, i] {
      auto* slot = get_or_alloc_thread_slot();
      TEST_CHECK(slot != nullptr);
      const auto sp = reinterpret_cast<uintptr_t>(&slot);
      TEST_CHECK(slot->pthread_stack_begin <= sp && sp < slot->pthread_stack_end);
      if (slot->is_overflow) ++overflow;
      // Hold the last overflow slot across prepare's deadline.
      ScopedShadowMut mut(i + 1U == workers ? slot : nullptr, yukiihook::raw_sys::sys_gettid());
      TEST_CHECK(i + 1U != workers || (slot->is_overflow && mut.acquired));
      ++ready;
      while (!release.load()) usleep(1000);
    });
    while (ready.load() <= i) usleep(200);
  }
  TEST_CHECK(overflow.load() >= 2U);
  TEST_CHECK(!engine_try_lock_for_fork_prepare_until(yukiihook::raw_sys::sys_clock_monotonic_ns() +
                                                     2000000U));
  for (const auto& slot : g_thread_table.inline_slots) TEST_CHECK(slot.shadow_mut_tid.load() == 0);
  release.store(true);
  for (auto& t : threads) t.join();
  TEST_CHECK(engine_try_lock_for_fork_prepare_until(yukiihook::raw_sys::sys_clock_monotonic_ns() +
                                                    1000000000U));
  engine_unlock_after_fork_parent();
  yukiihook::drain_retired(true);
}
#endif

void test_fibers_bidirectional_and_cross_thread_migration(bool under_qemu) {
  const auto qemu_be = make_qemu_quiesced_backend();
  yukiihook::InstallOptions copts{};
  copts.safe_reclaim_proxy = true;
  if (under_qemu) copts.backend_override = &qemu_be;

  int bias = 500;
  auto cn = yukiihook::chain_hook_closure(fiber_hooked_target, fiber_closure_repl, &bias, copts);
  TEST_CHECK(cn.ok());

  struct LeaveOrder {
    std::atomic<uint32_t> ids[16]{};
    std::atomic<uint32_t> count{0U};
  } tracker{};
  yukiihook::InvocationListener cspec{};
  cspec.user_data = &tracker;
  cspec.on_enter = [](yukiihook_c_invocation_context* ctx) {
#if defined(__aarch64__)
    ctx->invocation_data[0] = ctx->cpu_context->regs.arm64.x[0];
#else
    ctx->invocation_data[0] = ctx->cpu_context->regs.arm32.r[0];
#endif
  };
  cspec.on_leave = [](yukiihook_c_invocation_context* ctx) {
    auto* tr = static_cast<LeaveOrder*>(ctx->listener_user_data);
    const uint32_t slot = tr->count.fetch_add(1U, std::memory_order_acq_rel);
    if (slot < sizeof(tr->ids) / sizeof(tr->ids[0]))
      tr->ids[slot].store(static_cast<uint32_t>(ctx->invocation_data[0]),
                          std::memory_order_release);
  };
  const bool has_fiber_listener = yukiihook::has_feature(yukiihook::Feature::kInvocationListener);
  yukiihook::InstallOptions lopts{};
  if (under_qemu) lopts.backend_override = &qemu_be;
  yukiihook::Listener lh;
  if (has_fiber_listener) {
    auto lres = yukiihook::attach(fiber_hooked_target, cspec, lopts);
    TEST_CHECK(lres.ok());
    lh = std::move(lres.value);
  }

  constexpr size_t kStackBytes = 64U * 1024U;
  int stack_fd = -1;
#if defined(YUKIIHOOK_TEST_STRICT_GCS_FIBERS) && defined(__NR_memfd_create)
  // Give the shared VMA a stack-like name even on kernels without PR_SET_VMA.
  stack_fd = static_cast<int>(syscall(__NR_memfd_create, "fiber-stack", 1U));
  if (stack_fd >= 0) TEST_CHECK(ftruncate(stack_fd, 3U * kStackBytes) == 0);
#endif
  void* slab = mmap(nullptr, 3U * kStackBytes, PROT_READ | PROT_WRITE,
                    MAP_PRIVATE | (stack_fd < 0 ? MAP_ANONYMOUS : 0), stack_fd, 0);
  TEST_CHECK(slab != MAP_FAILED);
  if (stack_fd >= 0) close(stack_fd);
#if defined(YUKIIHOOK_TEST_STRICT_GCS_FIBERS)
  if (stack_fd < 0)
    yukiihook::raw_sys::sys_set_vma_anon_name(slab, 3U * kStackBytes, "fiber-stack");
#endif
  void* stack_a = static_cast<uint8_t*>(slab);
  void* stack_b = static_cast<uint8_t*>(slab) + kStackBytes;
  void* stack_c = static_cast<uint8_t*>(slab) + 2U * kStackBytes;

  void (*fiber_body)(void*) = &fiber_body_fn;

  // 1. Forward merged-slab order: A -> B -> resume A -> resume B.
  FiberCtx sched{};
  FiberTask ta{}, tb{};
  uint32_t expected_tracker_count = 0U;
  if (yukiihook::has_feature(yukiihook::Feature::kBacktracer)) {
    ta.sched = &sched;
    ta.id = 11;
    init_fiber(&ta.ctx, stack_a, kStackBytes, fiber_body, &ta);
    tb.sched = &sched;
    tb.id = 22;
    init_fiber(&tb.ctx, stack_b, kStackBytes, fiber_body, &tb);

    for (FiberTask* step : {&ta, &tb, &ta, &tb}) {
      g_tls_active_fiber = step;
      yh_engine_fiber_switch(&sched, &step->ctx);
#if defined(YUKIIHOOK_TEST_STRICT_GCS_FIBERS) && YUKIIHOOK_ENABLE_LISTENER
      if (step == &tb && !ta.done)
        TEST_CHECK(
            yukiihook::detail::engine_internal::find_current_thread_slot()->listener_stack.depth ==
            2U);
#endif
    }
    g_tls_active_fiber = nullptr;
    TEST_CHECK(ta.done && ta.out == 613 && tb.done && tb.out == 723);
    if (has_fiber_listener) {
      TEST_CHECK(tracker.count.load() == 2U && tracker.ids[0].load() == 11U &&
                 tracker.ids[1].load() == 22U);
      expected_tracker_count = 2U;
    }
  }

  // 2. Reverse merged-slab order: B -> A -> resume B -> resume A.
  ta = {};
  ta.sched = &sched;
  ta.id = 44;
  init_fiber(&ta.ctx, stack_a, kStackBytes, fiber_body, &ta);
  tb = {};
  tb.sched = &sched;
  tb.id = 55;
  init_fiber(&tb.ctx, stack_b, kStackBytes, fiber_body, &tb);

  for (FiberTask* step : {&tb, &ta, &tb, &ta}) {
    g_tls_active_fiber = step;
    yh_engine_fiber_switch(&sched, &step->ctx);
  }
  g_tls_active_fiber = nullptr;
  TEST_CHECK(tb.done && tb.out == 1053 && ta.done && ta.out == 943);
  if (has_fiber_listener) {
    TEST_CHECK(tracker.count.load() == expected_tracker_count + 2U &&
               tracker.ids[expected_tracker_count].load() == 55U &&
               tracker.ids[expected_tracker_count + 1U].load() == 44U);
    expected_tracker_count += 2U;
  }

  // 3. Cross-OS-thread fiber migration: enter on T1, resume and exit on T2 while T1 stays alive.
  FiberTask tc{};
  tc.id = 33;
  init_fiber(&tc.ctx, stack_c, kStackBytes, fiber_body, &tc);
  pthread_mutex_t cmtx = PTHREAD_MUTEX_INITIALIZER;
  pthread_cond_t ccv = PTHREAD_COND_INITIALIZER;
  bool yielded_t1 = false, finished_t2 = false;

  std::thread t1([&]() {
    FiberCtx s1{};
    tc.sched = &s1;
    g_tls_active_fiber = &tc;
    yh_engine_fiber_switch(&s1, &tc.ctx);
    g_tls_active_fiber = nullptr;
    TEST_CHECK(!tc.done);
    pthread_mutex_lock(&cmtx);
    yielded_t1 = true;
    pthread_cond_broadcast(&ccv);
    while (!finished_t2) pthread_cond_wait(&ccv, &cmtx);
    pthread_mutex_unlock(&cmtx);
  });
  std::thread t2([&]() {
    pthread_mutex_lock(&cmtx);
    while (!yielded_t1) pthread_cond_wait(&ccv, &cmtx);
    pthread_mutex_unlock(&cmtx);
    FiberCtx s2{};
    tc.sched = &s2;
    g_tls_active_fiber = &tc;
    yh_engine_fiber_switch(&s2, &tc.ctx);
    g_tls_active_fiber = nullptr;
    TEST_CHECK(tc.done && tc.out == 833);
    pthread_mutex_lock(&cmtx);
    finished_t2 = true;
    pthread_cond_broadcast(&ccv);
    pthread_mutex_unlock(&cmtx);
  });
  t2.join();
  t1.join();
  pthread_cond_destroy(&ccv);
  pthread_mutex_destroy(&cmtx);
  if (has_fiber_listener) {
    TEST_CHECK(tracker.count.load() == expected_tracker_count + 1U &&
               tracker.ids[expected_tracker_count].load() == 33U);
  }
#if defined(YUKIIHOOK_TEST_STRICT_GCS_FIBERS)
  // Exceed both inline capacities and exercise partial reclamation, migrated
  // returns and fork while the exited worker's extension storage is still live.
  constexpr size_t kFibers = 11U;
  auto* stacks = static_cast<uint8_t*>(mmap(nullptr, kFibers * kStackBytes, PROT_READ | PROT_WRITE,
                                            MAP_PRIVATE | MAP_ANONYMOUS, -1, 0));
  TEST_CHECK(stacks != MAP_FAILED);
  FiberTask tasks[kFibers]{};
  using namespace yukiihook::detail::engine_internal;
  EngineThreadSlot* origin = nullptr;
  yukiihook::Hook pending_hook;
  auto switch_task = [](FiberTask& task) {
    FiberCtx worker_sched{};
    task.sched = &worker_sched;
    g_tls_active_fiber = &task;
    yh_engine_fiber_switch(&worker_sched, &task.ctx);
    g_tls_active_fiber = nullptr;
  };
#if YUKIIHOOK_ENABLE_LISTENER
  yukiihook::InvocationListener native_spec{};
  constexpr unsigned native_depth = ActiveInvocationStack::kCap + 2U;
  native_spec.on_enter = +[](yukiihook_c_invocation_context* ctx) {
    const auto remaining = static_cast<unsigned>(ctx->cpu_context->regs.arm64.x[0]);
    if (remaining == 0U) siglongjmp(g_abandon_call, 1);
    (void)abandon_native_call(static_cast<int>(remaining - 1U));
  };
  auto native_listener = yukiihook::attach(fn_to_void(abandon_native_call), native_spec, lopts);
  TEST_CHECK(native_listener.ok());
#endif
  std::thread([&] {
    for (size_t i = kFibers; i-- > 0;) {
      tasks[i].id = 60 + static_cast<int>(i);
      init_fiber(&tasks[i].ctx, stacks + i * kStackBytes, kStackBytes, fiber_body, &tasks[i]);
      switch_task(tasks[i]);
      TEST_CHECK(!tasks[i].done);
    }
    origin = find_current_thread_slot();
    TEST_CHECK(yukiihook_c_begin_transaction() == YUKIIHOOK_C_SUCCESS);
    auto pending = yukiihook::install(fn_to_void(target_calc), fn_to_void(repl_add_1000), copts);
    TEST_CHECK(pending.ok());
    pending_hook = std::move(pending.value);
#if YUKIIHOOK_ENABLE_LISTENER
    if (sigsetjmp(g_abandon_call, 1) == 0) (void)abandon_native_call(native_depth - 1U);
    TEST_CHECK(native_listener.value.native_handle()->active_callbacks.load() == native_depth);
#endif
  }).join();
  TEST_CHECK(origin != nullptr);
  const uint32_t proxy_depth = origin->proxy_stack.depth;
  TEST_CHECK(proxy_depth >= kFibers && proxy_depth % kFibers == 0U);
#if YUKIIHOOK_ENABLE_LISTENER
  const uint32_t listener_depth = origin->listener_stack.depth;
  TEST_CHECK(listener_depth == kFibers);
#endif
  // join() observes CLONE_CHILD_CLEARTID before the kernel removes the TID.
  for (int attempt = 0; attempt < 500 && origin->load_owner_tid() > 0; ++attempt) {
    yukiihook::drain_retired(true);
    if (origin->load_owner_tid() > 0) usleep(200);
  }
  TEST_CHECK(origin->load_owner_tid() < -2);
#if YUKIIHOOK_ENABLE_LISTENER
  TEST_CHECK(native_listener.value.native_handle()->active_callbacks.load() == 0U);
  TEST_CHECK(origin->active_inv_stack.depth == 0U && origin->active_dispatch_depth == 0U);
  TEST_CHECK(native_listener.value.detach(yukiihook::UnhookMode::kRestoreBytes |
                                          yukiihook::UnhookMode::kWaitCallbacks) ==
             yukiihook::Error::kSuccess);
#endif
  yukiihook::drain_retired(true);
  auto retry = yukiihook::install(fn_to_void(target_calc), fn_to_void(repl_add_1000), copts);
  TEST_CHECK(retry.ok() && retry.value.uninstall() == yukiihook::Error::kSuccess);
  pending_hook.abandon();
  // Discard a middle stack while other calls from the same owner remain live.
  constexpr size_t kDiscard = 3U;
  TEST_CHECK(munmap(stacks + kDiscard * kStackBytes, kStackBytes) == 0);
  yukiihook::drain_retired(true);
  TEST_CHECK(origin->proxy_stack.depth == proxy_depth - proxy_depth / kFibers);
#if YUKIIHOOK_ENABLE_LISTENER
  TEST_CHECK(origin->listener_stack.depth == listener_depth - 1U);
#endif
#if YUKIIHOOK_ENABLE_RAW_ATFORK
  TEST_CHECK(yukiihook::enable_native_atfork() == yukiihook::Error::kSuccess);
  tasks[0].fork_on_resume = true;  // This call uses the original worker's extension storage.
#endif
  std::thread([&] {
    size_t idx = expected_tracker_count + 1U;
    for (size_t i = kFibers - 1U; i-- > 0;) {
      if (i == kDiscard) continue;
      if (i == kFibers - 2U) {
        std::atomic<bool> locked{false}, returning{false};
        tasks[i].returning = &returning;
        std::thread holder([&] {
          ScopedShadowMut mut(origin, yukiihook::raw_sys::sys_gettid());
          TEST_CHECK(mut.acquired);
          locked.store(true);
          while (!returning.load()) usleep(100);
          usleep(100000);  // Exceed the bounded probe used for unrelated slots.
        });
        while (!locked.load()) usleep(100);
        switch_task(tasks[i]);
        holder.join();
        TEST_CHECK(origin->proxy_stack.depth == proxy_depth - 2U * (proxy_depth / kFibers));
#if YUKIIHOOK_ENABLE_LISTENER
        TEST_CHECK(origin->listener_stack.depth == listener_depth - 2U);
#endif
      } else {
        switch_task(tasks[i]);
      }
      TEST_CHECK(tasks[i].done && tasks[i].out == tasks[i].id * 10 + 503);
      if (has_fiber_listener) {
        TEST_CHECK(tracker.count.load() == idx + 1U &&
                   tracker.ids[idx].load() == static_cast<uint32_t>(tasks[i].id));
        ++idx;
      }
#if YUKIIHOOK_ENABLE_RAW_ATFORK
      if (tasks[i].fork_on_resume) {
        if (tasks[i].fork_result == 0) _exit(0);
        int status = 0;
        TEST_CHECK(waitpid(tasks[i].fork_result, &status, 0) == tasks[i].fork_result &&
                   WIFEXITED(status) && WEXITSTATUS(status) == 0);
      }
#endif
    }
  }).join();
#if YUKIIHOOK_ENABLE_RAW_ATFORK
  TEST_CHECK(yukiihook::disable_atfork() == yukiihook::Error::kSuccess);
#endif
  TEST_CHECK(munmap(stacks, kDiscard * kStackBytes) == 0);
  TEST_CHECK(
      munmap(stacks + (kDiscard + 1U) * kStackBytes, (kFibers - kDiscard - 1U) * kStackBytes) == 0);
  yukiihook::drain_retired(true);

  // Reuse an abandoned stack, then resume on the thread with the stale matching SP.
  FiberTask cancelled{}, replacement{};
  const auto before_reuse = tracker.count.load();
  std::thread([&] {
    cancelled.id = 80;
    init_fiber(&cancelled.ctx, stack_c, kStackBytes, fiber_body, &cancelled);
    switch_task(cancelled);
    std::thread([&] {
      replacement.id = 81;
      init_fiber(&replacement.ctx, stack_c, kStackBytes, fiber_body, &replacement);
      switch_task(replacement);
    }).join();
    yukiihook::drain_retired(true);
    const auto* stale_owner = find_current_thread_slot();
    TEST_CHECK(stale_owner != nullptr && stale_owner->proxy_stack.depth != 0U);
    const uint32_t stale_depth = stale_owner->proxy_stack.depth;
    switch_task(replacement);
    TEST_CHECK(replacement.done && replacement.out == 1313);
    TEST_CHECK(stale_owner->proxy_stack.depth == stale_depth);
    if (has_fiber_listener) {
      TEST_CHECK(tracker.count.load() == before_reuse + 1U &&
                 tracker.ids[before_reuse].load() == 81U);
    }
  }).join();
#endif
  if (has_fiber_listener) {
    TEST_CHECK(lh.detach() == yukiihook::Error::kSuccess);
  }
  TEST_CHECK(cn.value.unhook() == yukiihook::Error::kSuccess);
  TEST_CHECK(munmap(slab, 3U * kStackBytes) == 0);
  TEST_CHECK(drain_and_wait_idle());
}

TEST_NOINLINE_TARGET int unwind_target_fn(int x) {
  __asm__ volatile("" : "+r"(x) : : "memory");
  if (x == -1) throw std::runtime_error("proxy_unwind");
  return x * 3;
}

sigjmp_buf g_peer_unwind_jmp{};
TEST_NOINLINE_TARGET int peer_longjmp_target(int x) {
  __asm__ volatile("" : "+r"(x) : : "memory");
  return x + 1;
}

struct DeepBtCapture {
  yukiihook::BacktraceFrame live_leaf[32]{};
  size_t live_leaf_count = 0U;
  yukiihook::BacktraceFrame enter_ctx[32]{};
  size_t enter_ctx_count = 0U;
  yukiihook::BacktraceFrame leave_ctx[32]{};
  size_t leave_ctx_count = 0U;
  yukiihook::BacktraceFrame inst_ctx[32]{};
  size_t inst_ctx_count = 0U;
} g_bt{};

TEST_NOINLINE_TARGET int bt_leaf(int x) {
  TEST_CHECK(yukiihook::backtrace(g_bt.live_leaf, 32U, &g_bt.live_leaf_count) ==
             yukiihook::Error::kSuccess);
  return x + 1;
}
TEST_NOINLINE_TARGET int bt_mid_listener(int x) {
  int r = bt_leaf(x) + 2;
  __asm__ volatile("" : "+r"(r) : : "memory");
  return r;
}
TEST_NOINLINE_TARGET int bt_mid_closure(int x) {
  int r = bt_mid_listener(x) + 4;
  __asm__ volatile("" : "+r"(r) : : "memory");
  return r;
}
TEST_NOINLINE_TARGET int bt_outer(int x) {
  int r = bt_mid_closure(x);
  __asm__ volatile("" : "+r"(r) : : "memory");
  return r;
}

bool frames_contain_fn(const yukiihook::BacktraceFrame* frames, size_t count, const void* fn_ptr,
                       uint32_t* out_flags = nullptr) {
  const uintptr_t target =
      reinterpret_cast<uintptr_t>(yukiihook::strip_pac(const_cast<void*>(fn_ptr))) & ~uintptr_t{1};
  for (size_t i = 0U; i < count; ++i) {
    const uintptr_t pc =
        reinterpret_cast<uintptr_t>(yukiihook::strip_pac(frames[i].pc)) & ~uintptr_t{1};
    const auto sym = yukiihook::resolve_address(frames[i].pc);
    const uintptr_t sym_base =
        sym.ok() && sym.value.symbol_address != nullptr
            ? (reinterpret_cast<uintptr_t>(yukiihook::strip_pac(sym.value.symbol_address)) &
               ~uintptr_t{1})
            : 0U;
    if (sym_base == target || (sym_base == 0U && pc >= target && pc < target + 48U)) {
      if (out_flags != nullptr) *out_flags = frames[i].flags;
      return true;
    }
  }
  return false;
}

void test_unwind_idle_peer_reclaim_and_backtracer(bool under_qemu) {
  const auto qemu_be = make_qemu_quiesced_backend();
  // 1. C++ exception unwind across proxy, listener, and trap frames.
  static yukiihook::OriginalSlot<UnaryFn> s_uw_orig;
  yukiihook::InstallOptions popts{};
  popts.safe_reclaim_proxy = true;
  if (under_qemu) popts.backend_override = &qemu_be;
  auto uw_repl = +[](int x) { return s_uw_orig.load()(x) + 1; };
  TEST_CHECK(yukiihook::chain_hook(unwind_target_fn, uw_repl, &s_uw_orig, popts) ==
             yukiihook::Error::kSuccess);
  yukiihook::InvocationListener uls{};
  uint32_t leave_hits = 0U;
  uls.user_data = &leave_hits;
  uls.on_leave = [](yukiihook_c_invocation_context* ctx) {
    ++(*static_cast<uint32_t*>(ctx->listener_user_data));
  };
  const bool has_uw_listener = yukiihook::has_feature(yukiihook::Feature::kInvocationListener);
  yukiihook::InstallOptions uls_opts{};
  if (under_qemu) uls_opts.backend_override = &qemu_be;
  yukiihook::Listener l_uw;
  if (has_uw_listener) {
    auto lres = yukiihook::attach(unwind_target_fn, uls, uls_opts);
    TEST_CHECK(lres.ok());
    l_uw = std::move(lres.value);
  }
  TEST_CHECK(unwind_target_fn(4) == 13 && (!has_uw_listener || leave_hits == 1U));

  bool caught = false;
  try {
    (void)unwind_target_fn(-1);
  } catch (const std::runtime_error&) {
    caught = true;
  }
  TEST_CHECK(caught && unwind_target_fn(5) == 16 && (!has_uw_listener || leave_hits == 2U));
  if (has_uw_listener) TEST_CHECK(l_uw.detach() == yukiihook::Error::kSuccess);
  TEST_CHECK(yukiihook::chain_unhook(unwind_target_fn, uw_repl) == yukiihook::Error::kSuccess);

  // Trap-hook exception unwind.
  if (yukiihook::has_feature(yukiihook::Feature::kTrapHook)) {
    yukiihook::InstallOptions ftrap{};
    ftrap.allow_trap = true;
    ftrap.force_trap = true;
    auto h_tuw = yukiihook::install(
        unwind_target_fn, +[](int x) { return s_uw_orig.load()(x) + 2; }, &s_uw_orig, ftrap);
    TEST_CHECK(h_tuw.ok());
    caught = false;
    try {
      (void)unwind_target_fn(-1);
    } catch (const std::runtime_error&) {
      caught = true;
    }
    TEST_CHECK(caught && unwind_target_fn(3) == 11 &&
               h_tuw.value.uninstall() == yukiihook::Error::kSuccess);
  }

  // 2. Idle-peer unwound shadow-frame reclamation (drain_retired(true) -> is_idle() == true).
  if (!under_qemu) {
    static yukiihook::OriginalSlot<UnaryFn> s_peer_orig;
    auto peer_opts = popts;
    // The worker has left the hook and waits for the uninstall before it can exit.
    peer_opts.allow_tango_multithread = true;
    auto ph = yukiihook::install(
        peer_longjmp_target,
        +[](int x) -> int {
          if (x == 7) siglongjmp(g_peer_unwind_jmp, 1);
          return s_peer_orig.load()(x);
        },
        &s_peer_orig, peer_opts);
    TEST_CHECK(ph.ok());

    pthread_mutex_t mtx = PTHREAD_MUTEX_INITIALIZER;
    pthread_cond_t cv = PTHREAD_COND_INITIALIZER;
    bool unwound = false, release_peer = false;
    std::thread peer([&]() {
      if (sigsetjmp(g_peer_unwind_jmp, 1) == 0) (void)peer_longjmp_target(7);
      pthread_mutex_lock(&mtx);
      unwound = true;
      pthread_cond_broadcast(&cv);
      while (!release_peer) pthread_cond_wait(&cv, &mtx);
      pthread_mutex_unlock(&mtx);
    });

    pthread_mutex_lock(&mtx);
    while (!unwound) pthread_cond_wait(&cv, &mtx);
    pthread_mutex_unlock(&mtx);

    TEST_CHECK(ph.value.uninstall() == yukiihook::Error::kSuccess);
    yukiihook::drain_retired(true);
    TEST_CHECK(yukiihook::is_idle());

    pthread_mutex_lock(&mtx);
    release_peer = true;
    pthread_cond_broadcast(&cv);
    pthread_mutex_unlock(&mtx);
    peer.join();
    pthread_cond_destroy(&cv);
    pthread_mutex_destroy(&mtx);
  }

  // 3. Backtracer shadow-stack LR restoration (kShadowRestored & kTrampolineMapped).
  if (yukiihook::has_feature(yukiihook::Feature::kBacktracer) &&
      yukiihook::has_feature(yukiihook::Feature::kInvocationListener) &&
      yukiihook::has_feature(yukiihook::Feature::kInstrument)) {
    g_bt = {};
    int dummy_ud = 1;
    auto h_cl = yukiihook::install_closure(
        bt_mid_closure, +[](int x) { return yukiihook::current_original<UnaryFn>()(x) + 100; },
        &dummy_ud, popts);
    yukiihook::InvocationListener bt_ls{};
    bt_ls.on_enter = [](yukiihook_c_invocation_context* ctx) {
      TEST_CHECK(yukiihook::backtrace(g_bt.enter_ctx, 32U, &g_bt.enter_ctx_count,
                                      yukiihook::BacktraceFlags::kDefault,
                                      ctx->cpu_context) == yukiihook::Error::kSuccess);
    };
    bt_ls.on_leave = [](yukiihook_c_invocation_context* ctx) {
      TEST_CHECK(yukiihook::backtrace(g_bt.leave_ctx, 32U, &g_bt.leave_ctx_count,
                                      yukiihook::BacktraceFlags::kDefault,
                                      ctx->cpu_context) == yukiihook::Error::kSuccess);
    };
    auto h_att = yukiihook::attach(bt_mid_listener, bt_ls);
    auto h_inst = yukiihook::instrument(bt_leaf, [](yukiihook_c_register_context* ctx, void*) {
      TEST_CHECK(yukiihook::backtrace(g_bt.inst_ctx, 32U, &g_bt.inst_ctx_count,
                                      yukiihook::BacktraceFlags::kDefault,
                                      ctx) == yukiihook::Error::kSuccess);
    });
    TEST_CHECK(h_cl.ok() && h_att.ok() && h_inst.ok() && bt_outer(5) == 112);

    uint32_t f_listener = 0U, f_closure = 0U;
    TEST_CHECK(g_bt.live_leaf_count >= 4U &&
               frames_contain_fn(g_bt.live_leaf, g_bt.live_leaf_count, fn_to_void(bt_mid_closure),
                                 &f_listener) &&
               (f_listener & yukiihook::BacktraceFrameFlags::kShadowRestored) != 0U);
    TEST_CHECK(
        frames_contain_fn(g_bt.live_leaf, g_bt.live_leaf_count, fn_to_void(bt_outer), &f_closure) &&
        (f_closure & yukiihook::BacktraceFrameFlags::kShadowRestored) != 0U);
    TEST_CHECK(frames_contain_fn(g_bt.enter_ctx, g_bt.enter_ctx_count, fn_to_void(bt_outer)) &&
               frames_contain_fn(g_bt.leave_ctx, g_bt.leave_ctx_count, fn_to_void(bt_outer)) &&
               frames_contain_fn(g_bt.inst_ctx, g_bt.inst_ctx_count, fn_to_void(bt_outer)));
    TEST_CHECK(h_inst.value.uninstall() == yukiihook::Error::kSuccess &&
               h_att.value.detach() == yukiihook::Error::kSuccess &&
               h_cl.value.uninstall() == yukiihook::Error::kSuccess);

    if (!under_qemu) {
      yukiihook::BacktraceFrame wf_bt[32]{};
      size_t wf_bt_count = 0U;
#if defined(__aarch64__)
      const void* wf_fn_ptr = fn_to_void(yukiihook_test_a64_nonleaf_loop);
      const void* wf_callee = fn_to_void(yukiihook_test_a64_thunk_dst);
      yukiihook::InstallOptions wfo{};
      wfo.prefer_relative = false;
      auto h_wf =
          yukiihook::install(yukiihook_test_a64_nonleaf_loop, repl_unary_100, &g_orig_unary, wfo);
#elif defined(__arm__)
      const void* wf_fn_ptr = fn_to_void(yukiihook_test_t16_nonleaf_loop);
      const void* wf_callee = fn_to_void(yukiihook_test_arm32_thunk_dst);
      auto h_wf =
          yukiihook::install(yukiihook_test_t16_nonleaf_loop, repl_unary_100, &g_orig_unary);
#endif
      TEST_CHECK(h_wf.ok());
      std::pair<yukiihook::BacktraceFrame*, size_t*> wf_pair{wf_bt, &wf_bt_count};
      auto h_ci = yukiihook::instrument(
          const_cast<void*>(wf_callee),
          [](yukiihook_c_register_context* ctx, void* raw) {
            auto* p = static_cast<std::pair<yukiihook::BacktraceFrame*, size_t*>*>(raw);
            if (*p->second == 0U)
              TEST_CHECK(yukiihook::backtrace(p->first, 32U, p->second,
                                              yukiihook::BacktraceFlags::kDefault,
                                              ctx) == yukiihook::Error::kSuccess);
          },
          &wf_pair);
      TEST_CHECK(h_ci.ok());
#if defined(__aarch64__)
      TEST_CHECK(yukiihook_test_a64_nonleaf_loop(2) == 123);
#elif defined(__arm__)
      TEST_CHECK(yukiihook_test_t16_nonleaf_loop(1) == 131);
#endif
      uint32_t wf_flags = 0U;
      TEST_CHECK(wf_bt_count >= 2U && frames_contain_fn(wf_bt, wf_bt_count, wf_fn_ptr, &wf_flags) &&
                 (wf_flags & yukiihook::BacktraceFrameFlags::kTrampolineMapped) != 0U);
      TEST_CHECK(h_ci.value.uninstall() == yukiihook::Error::kSuccess &&
                 h_wf.value.uninstall() == yukiihook::Error::kSuccess);
    }
  }

  yukiihook::drain_retired(true);
  TEST_CHECK(yukiihook::is_idle());
}

struct DtorProbe {
  bool dtor_ran = false;
  bool pre_unmap_saw_phdr = false;
  bool unloaded_after_dtor = false;
  bool unloaded_dl_iterate_ok = false;
  int dtor_add_res = 0;
} g_dtor{};

void record_dtor_cb(int add_res, uintptr_t) {
  g_dtor.dtor_ran = true;
  g_dtor.dtor_add_res = add_res;
}

void* open_dlopen_dso() {
  void* h = dlopen("libyukiihook_dlopen_target.so", RTLD_NOW);
  if (h == nullptr) h = dlopen("./libyukiihook_dlopen_target.so", RTLD_NOW);
  return h;
}

TEST_NOINLINE_TARGET void* invoke_dlopen_with_bounds(DlopenFn fn, const char* name, int flags,
                                                     uintptr_t* lo, uintptr_t* hi) {
  *lo =
      reinterpret_cast<uintptr_t>(yukiihook::strip_pac(&invoke_dlopen_with_bounds)) & ~uintptr_t{1};
  *hi = *lo + 256U;
  void* res = fn(name, flags);
  __asm__ volatile("" : "+r"(res));
  return res;
}

void test_symbol_hook_lifecycle_and_caller_lr() {
  // 1. Live dlopen & dlsym Caller-LR thunk translation preserving Bionic caller namespace.
  auto real_dlopen =
      reinterpret_cast<DlopenFn>(reinterpret_cast<uintptr_t>(dlsym(RTLD_DEFAULT, "dlopen")));
  auto real_dlsym =
      reinterpret_cast<DlsymFn>(reinterpret_cast<uintptr_t>(dlsym(RTLD_DEFAULT, "dlsym")));
  TEST_CHECK(real_dlopen != nullptr && real_dlsym != nullptr);

  static uintptr_t s_dlopen_caller = 0U;
  static yukiihook::OriginalSlot<DlsymFn> s_orig_dlsym;
  static std::atomic<uint32_t> s_dlsym_hits{0U};
  s_dlopen_caller = 0U;
  s_dlsym_hits.store(0U);
  {
    yukiihook::InstallOptions app_opts{};
    app_opts.chain_append = true;
    auto ch = yukiihook::chain_hook_closure(
        real_dlopen,
        +[](const char* name, int flags) -> void* {
          s_dlopen_caller = reinterpret_cast<uintptr_t>(
                                yukiihook::strip_pac(yukiihook::current_caller_address())) &
                            ~uintptr_t{1};
          return yukiihook::current_original<DlopenFn>()(name, flags);
        },
        nullptr, app_opts);
    auto dsh = yukiihook::install(
        real_dlsym,
        +[](void* h, const char* sym) -> void* {
          s_dlsym_hits.fetch_add(1U, std::memory_order_relaxed);
          return s_orig_dlsym.load()(h, sym);
        },
        &s_orig_dlsym);
    TEST_CHECK(ch.ok() && dsh.ok());

    uintptr_t lo = 0U, hi = 0U;
    void* dh =
        invoke_dlopen_with_bounds(real_dlopen, "libyukiihook_dlopen_target.so", RTLD_NOW, &lo, &hi);
    if (dh == nullptr)
      dh = invoke_dlopen_with_bounds(real_dlopen, "./libyukiihook_dlopen_target.so", RTLD_NOW, &lo,
                                     &hi);
    TEST_CHECK(dh != nullptr && s_dlopen_caller >= lo && s_dlopen_caller < hi);
    TEST_CHECK(real_dlsym(RTLD_DEFAULT, "yukiihook_test_file_backed_add") ==
                   fn_to_void(yukiihook_test_file_backed_add) &&
               s_dlsym_hits.load() >= 1U);
    TEST_CHECK(ch.value.unhook() == yukiihook::Error::kSuccess &&
               dsh.value.uninstall() == yukiihook::Error::kSuccess);
    TEST_CHECK(dlclose(dh) == 0);
  }

  // 2. SymbolHook: PRE_INIT before .init_array, hook_symbol_closure, attach_symbol,
  //    instrument_symbol, dlclose PRE_UNMAP before .fini_array, deferred UNLOADED without deadlock,
  //    and AUTO_REHOOK on reload.
  if (yukiihook::has_feature(yukiihook::Feature::kSymbolHook) &&
      yukiihook::has_feature(yukiihook::Feature::kInvocationListener) &&
      yukiihook::has_feature(yukiihook::Feature::kInstrument)) {
    g_dtor = {};
    yukiihook_test_set_dlopen_dtor_cb(record_dtor_cb);

    uint32_t pre_init_hits = 0U;
    auto obs = yukiihook::register_image_observer(
        [](uint32_t ev, const yukiihook_c_image_view* view, void* ud) -> int32_t {
          if (view != nullptr && view->name != nullptr &&
              std::strstr(view->name, "libyukiihook_dlopen_target.so") != nullptr) {
            if (ev == YUKIIHOOK_C_IMAGE_EVENT_PRE_INIT) ++(*static_cast<uint32_t*>(ud));
            if (ev == YUKIIHOOK_C_IMAGE_EVENT_PRE_UNMAP && !g_dtor.dtor_ran &&
                view->program_headers != nullptr && view->program_header_count != 0U) {
              g_dtor.pre_unmap_saw_phdr = true;
            }
          }
          return YUKIIHOOK_C_SUCCESS;
        },
        &pre_init_hits);
    TEST_CHECK(obs.ok());

    static yukiihook::OriginalSlot<UnaryFn> s_ctor_orig;
    auto sh_ctor = yukiihook::hook_symbol(
        "libyukiihook_dlopen_target.so", "yukiihook_dlopen_ctor_probe",
        +[](int x) { return s_ctor_orig.load()(x) + 500; }, &s_ctor_orig);
    TEST_CHECK(sh_ctor.ok());

    int add_delta_200 = 200, add_delta_500 = 500;
    auto sym_cl_fn = +[](int a, int b) {
      return yukiihook::current_original<AddFn>()(a, b) + *yukiihook::current_hook_data<int>();
    };
    yukiihook::SymbolHookOptions cl_opts{};
    cl_opts.use_chain = true;
    cl_opts.auto_rehook = true;
    cl_opts.callback = [](yukiihook_c_symbol_hook*, uint32_t ev, int32_t, void*, void*, void*) {
      if (ev == YUKIIHOOK_C_SYM_EVENT_UNLOADED && g_dtor.dtor_ran) {
        g_dtor.unloaded_after_dtor = true;
        int visited = 0;
        (void)dl_iterate_phdr(
            [](struct dl_phdr_info*, size_t, void* arg) -> int {
              ++(*static_cast<int*>(arg));
              return 1;
            },
            &visited);
        g_dtor.unloaded_dl_iterate_ok = (visited > 0);
      }
    };
    auto sh_cl1 =
        yukiihook::hook_symbol_closure("libyukiihook_dlopen_target.so", "yukiihook_dlopen_add",
                                       sym_cl_fn, &add_delta_200, cl_opts);
    cl_opts.callback = nullptr;
    auto sh_cl2 =
        yukiihook::hook_symbol_closure("libyukiihook_dlopen_target.so", "yukiihook_dlopen_add",
                                       sym_cl_fn, &add_delta_500, cl_opts);

    uint32_t mul_hits = 0U, mid_hits = 0U;
    yukiihook::InvocationListener mul_ls{};
    mul_ls.user_data = &mul_hits;
    mul_ls.on_enter = [](yukiihook_c_invocation_context* ctx) {
      ++(*static_cast<uint32_t*>(ctx->listener_user_data));
    };
    mul_ls.on_leave = [](yukiihook_c_invocation_context* ctx) {
      *static_cast<uint32_t*>(ctx->listener_user_data) += 10U;
    };
    auto sh_att =
        yukiihook::attach_symbol("libyukiihook_dlopen_target.so", "yukiihook_dlopen_mul", mul_ls);
    auto sh_inst = yukiihook::instrument_symbol(
        "libyukiihook_dlopen_target.so", "yukiihook_dlopen_mid_instr", 4U,
        [](yukiihook_c_register_context*, void* d) { ++(*static_cast<uint32_t*>(d)); }, &mid_hits);
    TEST_CHECK(sh_cl1.ok() && sh_cl2.ok() && sh_att.ok() && sh_inst.ok());

    void* dh1 = open_dlopen_dso();
    TEST_CHECK(dh1 != nullptr);
    void* const tagged_global = dlsym(dh1, "yukiihook_dlopen_tagged_global");
    for (uint32_t source : {YUKIIHOOK_C_RESOLVE_DYNSYM, YUKIIHOOK_C_RESOLVE_SYMTAB}) {
      const auto object = yukiihook::resolve_symbol(
          "libyukiihook_dlopen_target.so", "yukiihook_dlopen_tagged_global", nullptr, source);
      if (object.error == yukiihook::Error::kNotFound && object_tag_may_be_unavailable()) continue;
      TEST_CHECK(object.ok() && object.value.address == tagged_global &&
                 *static_cast<const int*>(object.value.address) == 5150);
    }
#if defined(__ANDROID__)
    auto get_ctor_res = reinterpret_cast<int (*)()>(
        reinterpret_cast<uintptr_t>(dlsym(dh1, "yukiihook_dlopen_get_ctor_result")));
    TEST_CHECK(pre_init_hits >= 1U && get_ctor_res != nullptr && get_ctor_res() == 515);
#endif
    auto add_fn =
        reinterpret_cast<AddFn>(reinterpret_cast<uintptr_t>(dlsym(dh1, "yukiihook_dlopen_add")));
    auto mul_fn =
        reinterpret_cast<AddFn>(reinterpret_cast<uintptr_t>(dlsym(dh1, "yukiihook_dlopen_mul")));
    auto mid_fn = reinterpret_cast<UnaryFn>(
        reinterpret_cast<uintptr_t>(dlsym(dh1, "yukiihook_dlopen_mid_instr")));
    TEST_CHECK(add_fn(3, 4) == 707 && mul_fn(3, 5) == 15 && mul_hits == 11U && mid_fn(10) == 26 &&
               mid_hits == 1U);

    TEST_CHECK(dlclose(dh1) == 0 && g_dtor.dtor_ran);
#if defined(__ANDROID__)
    TEST_CHECK(g_dtor.pre_unmap_saw_phdr && g_dtor.dtor_add_res == 42 &&
               g_dtor.unloaded_after_dtor && g_dtor.unloaded_dl_iterate_ok);
#endif
    TEST_CHECK(sh_cl1.value.status().value.state == yukiihook::SymbolHookState::kPending);

    void* dh2 = open_dlopen_dso();
    TEST_CHECK(dh2 != nullptr);
    add_fn =
        reinterpret_cast<AddFn>(reinterpret_cast<uintptr_t>(dlsym(dh2, "yukiihook_dlopen_add")));
    mul_fn =
        reinterpret_cast<AddFn>(reinterpret_cast<uintptr_t>(dlsym(dh2, "yukiihook_dlopen_mul")));
    mid_fn = reinterpret_cast<UnaryFn>(
        reinterpret_cast<uintptr_t>(dlsym(dh2, "yukiihook_dlopen_mid_instr")));
    TEST_CHECK(add_fn(3, 4) == 707 && mul_fn(3, 5) == 15 && mul_hits == 22U && mid_fn(10) == 26 &&
               mid_hits == 2U);

    TEST_CHECK(sh_ctor.value.uninstall() == yukiihook::Error::kSuccess &&
               sh_cl1.value.uninstall() == yukiihook::Error::kSuccess &&
               sh_cl2.value.uninstall() == yukiihook::Error::kSuccess &&
               sh_att.value.uninstall() == yukiihook::Error::kSuccess &&
               sh_inst.value.uninstall() == yukiihook::Error::kSuccess);
    TEST_CHECK(obs.value.unregister() == yukiihook::Error::kSuccess && dlclose(dh2) == 0);
    yukiihook_test_set_dlopen_dtor_cb(nullptr);
    yukiihook::linker_monitor_shutdown();
  }
  yukiihook::drain_retired(true);
  TEST_CHECK(yukiihook::is_idle());
}

void test_foreign_overwrite_bypass_and_abandon_terminal() {
  // Run last: BYPASS_ON_FOREIGN_OVERWRITE and abandon() intentionally keep passthrough stubs live.
  const size_t ps = static_cast<size_t>(sysconf(_SC_PAGESIZE));
  void* page = mmap(nullptr, ps, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  TEST_CHECK(page != MAP_FAILED);
#if defined(__aarch64__)
  const uint32_t fn_words[4] = {0xd503245fU, 0x11001000U, 0xd503201fU, 0xd65f03c0U};
  std::memcpy(page, fn_words, sizeof(fn_words));
  const uintptr_t entry = reinterpret_cast<uintptr_t>(page);
#else
  const uint32_t fn_words[3] = {0xe2800004U, 0xe320f000U, 0xe12fff1eU};
  std::memcpy(page, fn_words, sizeof(fn_words));
  const uintptr_t entry = reinterpret_cast<uintptr_t>(page);
#endif
  __builtin___clear_cache(static_cast<char*>(page), static_cast<char*>(page) + 32U);
  TEST_CHECK(mprotect(page, ps, PROT_READ | PROT_EXEC) == 0);

  auto dyn_fn = reinterpret_cast<UnaryFn>(entry);
  TEST_CHECK(dyn_fn(6) == 10);
  static yukiihook::OriginalSlot<UnaryFn> s_dyn_orig;
  auto h =
      yukiihook::install(dyn_fn, +[](int x) { return s_dyn_orig.load()(x) + 50; }, &s_dyn_orig);
  TEST_CHECK(h.ok() && dyn_fn(6) == 60);

  // Simulate foreign agent overwriting prologue bytes back to original words.
  TEST_CHECK(mprotect(page, ps, PROT_READ | PROT_WRITE | PROT_EXEC) == 0);
  std::memcpy(page, fn_words, sizeof(fn_words));
  __builtin___clear_cache(static_cast<char*>(page), static_cast<char*>(page) + 32U);
  TEST_CHECK(mprotect(page, ps, PROT_READ | PROT_EXEC) == 0);

  TEST_CHECK(h.value.uninstall(yukiihook::UnhookMode::kRestoreBytes) ==
             yukiihook::Error::kPatchRejected);
  TEST_CHECK(h.value.uninstall(yukiihook::UnhookMode::kBypassOnForeignOverwrite) ==
             yukiihook::Error::kSuccess);
  TEST_CHECK(dyn_fn(6) == 10);
  TEST_CHECK(munmap(page, ps) == 0);
}

#else
void test_standalone_provider_and_observer_contract() {
  TEST_CHECK(yukiihook::has_feature(yukiihook::Feature::kImageProvider));
  uint32_t seen_events = 0U;
  auto obs = yukiihook::register_image_observer(
      [](uint32_t ev, const yukiihook_c_image_view*, void* ud) -> int32_t {
        if (ev == YUKIIHOOK_C_IMAGE_EVENT_PRE_INIT || ev == YUKIIHOOK_C_IMAGE_EVENT_UNMAPPED) {
          ++(*static_cast<uint32_t*>(ud));
        }
        return YUKIIHOOK_C_SUCCESS;
      },
      &seen_events);
  if (yukiihook::has_feature(yukiihook::Feature::kSymbolHook)) {
    TEST_CHECK(obs.ok() && obs.value.valid());
    yukiihook_c_image_view view{};
    view.struct_size = sizeof(view);
    view.instance_token = 0x123456ULL;
    view.name = "libsynthetic_observer_probe.so";
    TEST_CHECK(yukiihook::notify_image_event(yukiihook::ImageEvent::kPreInit, view) ==
               yukiihook::Error::kSuccess);
    TEST_CHECK(yukiihook::notify_image_event(yukiihook::ImageEvent::kUnmapped, view) ==
               yukiihook::Error::kSuccess);
    TEST_CHECK(seen_events == 2U);
    TEST_CHECK(obs.value.unregister() == yukiihook::Error::kSuccess);
    yukiihook::linker_monitor_shutdown();
    yukiihook::drain_retired(true);
  } else {
    TEST_CHECK(obs.error == yukiihook::Error::kFeatureDisabled);
  }
}
#endif  // YUKIIHOOK_ARCH_SUPPORTED && defined(__linux__)

}  // namespace

int main() {
#if defined(YUKIIHOOK_TEST_STRICT_GCS_FIBERS)
  const bool simulate_under_qemu = running_under_qemu_linux_user();
  if (simulate_under_qemu) {
    TEST_CHECK(yukiihook::set_backend(make_qemu_quiesced_backend()) == yukiihook::Error::kSuccess);
  }
  yukiihook::set_gcs_override_for_test(1);
#if defined(__clang__) && YUKIIHOOK_ENABLE_LISTENER
  test_strict_listener_swift_context();
#endif
  test_fibers_bidirectional_and_cross_thread_migration(simulate_under_qemu);
  test_overflow_slot_pthread_stack();
  test_deferred_pthread_stack_bounds();
  test_fiber_longjmp_reentry();
#if YUKIIHOOK_ENABLE_LISTENER
  test_listener_leave_unwind_x23();
#endif
  return 0;
#endif
  TEST_CHECK(yukiihook::abi_version() == YUKIIHOOK_C_ABI_VERSION);
  TEST_CHECK(yukiihook_test_file_backed_add(3, 4) == 7);

#if defined(__linux__)
  if (yukiihook_c_has_feature(YUKIIHOOK_C_FEATURE_SYMBOL_HOOK)) {
    auto resolve_data = +[](void*) -> void* {
      yukiihook_c_symbol_info data{};
      data.struct_size = sizeof(data);
      const auto rc =
          yukiihook_c_resolve_symbol("libyukiihook_test_target.so", "yukiihook_test_exported_data",
                                     nullptr, YUKIIHOOK_C_RESOLVE_DYNSYM, &data);
      if (rc == YUKIIHOOK_C_NOT_FOUND && object_tag_may_be_unavailable()) {
        data.struct_size = sizeof(data);
        TEST_CHECK(yukiihook_c_resolve_symbol(
                       "libyukiihook_test_target.so", "yukiihook_test_file_backed_add", nullptr,
                       YUKIIHOOK_C_RESOLVE_DYNSYM, &data) == YUKIIHOOK_C_SUCCESS &&
                   data.sym_type == STT_FUNC);
      } else {
        TEST_CHECK(rc == YUKIIHOOK_C_SUCCESS && data.sym_type == STT_OBJECT &&
                   data.symbol_size == sizeof(uint32_t) &&
                   *static_cast<const uint32_t*>(data.address) == 73U);
      }
      TEST_CHECK(yukiihook_c_resolve_symbol(
                     "libyukiihook_test_target.so", "yukiihook_test_file_metadata", nullptr,
                     YUKIIHOOK_C_RESOLVE_DYNSYM, &data) == YUKIIHOOK_C_NOT_FOUND);
      return nullptr;
    };
    pthread_attr_t attr;
    pthread_t worker;
    TEST_CHECK(pthread_attr_init(&attr) == 0);
    const size_t stack_size = std::max<size_t>(64U * 1024U, PTHREAD_STACK_MIN);
    TEST_CHECK(pthread_attr_setstacksize(&attr, stack_size) == 0);
    TEST_CHECK(pthread_create(&worker, &attr, resolve_data, nullptr) == 0);
    TEST_CHECK(pthread_attr_destroy(&attr) == 0);
    TEST_CHECK(pthread_join(worker, nullptr) == 0);
  }
  const bool under_qemu = running_under_qemu_linux_user();
  test_embedded_host_dso_unmap_retirement(under_qemu);
#endif

#if YUKIIHOOK_ARCH_SUPPORTED && defined(__linux__)
  if (under_qemu) {
    yukiihook::PatchBackend qemu_be{};
    qemu_be.kind = yukiihook::BackendKind::kKernel;
    qemu_be.patch_checked = yukiihook_c_userspace_patch_checked;
    qemu_be.capabilities = yukiihook::BackendCapabilities::kNoUserspaceQuiesce;
    TEST_CHECK(yukiihook::set_backend(qemu_be) == yukiihook::Error::kSuccess);
  }

  test_direct_closure_chain_listener_instrument_and_slots(under_qemu);
  test_transactions_commit_abort_and_raii();
  test_arch_edges_tiny_whole_func_trap_and_stubs(under_qemu);
  test_memcpy_quiesce_and_80_thread_errno(under_qemu);
  test_fibers_bidirectional_and_cross_thread_migration(under_qemu);
  test_unwind_idle_peer_reclaim_and_backtracer(under_qemu);
  test_symbol_hook_lifecycle_and_caller_lr();

  yukiihook::clear_records();
  TEST_CHECK(drain_and_wait_idle());
  TEST_CHECK(yukiihook::trim_idle_storage() == yukiihook::Error::kSuccess);
  size_t owned_total = 99U;
  TEST_CHECK(yukiihook_c_enumerate_owned_mappings(nullptr, 0U, &owned_total) ==
                 YUKIIHOOK_C_SUCCESS &&
             owned_total == 0U);

  test_foreign_overwrite_bypass_and_abandon_terminal();
  TEST_CHECK(yukiihook::trim_idle_storage() == yukiihook::Error::kInvalidArgument);

  if (under_qemu) {
    TEST_CHECK(yukiihook::reset_backend() == yukiihook::Error::kSuccess);
  }
#else
  test_standalone_provider_and_observer_contract();
  auto unsupported = yukiihook::install(fn_to_void(yukiihook_test_file_backed_add),
                                        fn_to_void(yukiihook_test_file_backed_add));
  TEST_CHECK(unsupported.error == yukiihook::Error::kUnsupportedArchitecture);
#endif

  std::puts("PASS engine_tests");
  return 0;
}
