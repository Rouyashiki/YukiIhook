// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Rouyashiki <https://rouyashiki.org>

#include <algorithm>
#include <atomic>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <exception>
#include <initializer_list>
#include <stdexcept>
#include <thread>
#include <utility>
#include <vector>

#if defined(__linux__)
#include <dirent.h>
#if defined(__ANDROID__) && defined(__i386__)
#include <dlfcn.h>
#endif
#include <elf.h>
#include <errno.h>
#include <fcntl.h>
#include <link.h>
#include <pthread.h>
#include <setjmp.h>
#include <signal.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/ptrace.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <sys/user.h>
#include <sys/wait.h>
#include <ucontext.h>
#include <unistd.h>
#if defined(__aarch64__) || defined(__arm__)
#include <asm/ptrace.h>
#endif
#endif

#include "internal/arena.hpp"
#include "internal/arm32_deflector.hpp"
#include "internal/backtracer.hpp"
#include "internal/bounds.hpp"
#include "internal/elf_header.hpp"
#include "internal/elf_sym.hpp"
#include "internal/engine.hpp"
#include "internal/fork_guard.hpp"
#include "internal/insn_decode.hpp"
#include "internal/patch_backend.hpp"
#include "internal/pattern_scan.hpp"
#include "internal/pool.hpp"
#include "internal/quiesce.hpp"
#include "internal/raw_sys.hpp"
#include "internal/recorder.hpp"
#include "internal/sig_guard.hpp"
#include "internal/sym_cache.hpp"
#include "internal/symbol_hook.hpp"
#include "internal/trap_dispatch.hpp"
#include "internal/xz_minidec.hpp"
#include "internal/zero_tls.hpp"
#include "test_sanitizers.h"
#include "yukiihook.hpp"
#if defined(__linux__) && YUKIIHOOK_ARCH_SUPPORTED
#include "engine/internal_state.hpp"
#endif
#if defined(__linux__) && (YUKIIHOOK_ARCH_X64 || YUKIIHOOK_ARCH_X86)
#if YUKIIHOOK_ARCH_X64
#include "internal/x64_call.hpp"
#include "internal/x64_inline.hpp"
#else
#include "internal/x86_inline.hpp"
#endif
#include "internal/x64_state.hpp"
#include "internal/x86_dispatch.hpp"
#include "internal/x86_reloc_unwind.hpp"
#endif

#define TEST_CHECK(cond)                                                              \
  do {                                                                                \
    if (!(cond)) {                                                                    \
      std::fprintf(stderr, "CHECK FAILED at %s:%d: %s\n", __FILE__, __LINE__, #cond); \
      std::abort();                                                                   \
    }                                                                                 \
  } while (false)

namespace {

#if defined(__linux__)

template <size_t N>
void temp_file_template(char (&path)[N], const char* name) {
  const char* dir = std::getenv("TMPDIR");
  if (dir == nullptr || dir[0] == '\0') {
#if defined(__ANDROID__)
    dir = "/data/local/tmp";
#else
    dir = "/tmp";
#endif
  }
  const int len = std::snprintf(path, N, "%s/%s", dir, name);
  TEST_CHECK(len > 0 && static_cast<size_t>(len) < N);
}

bool has_qemu_helper_thread() {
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

bool running_under_qemu_linux_user() {
  return std::getenv("YUKIIHOOK_UNDER_QEMU") != nullptr || has_qemu_helper_thread();
}

bool wait_quiesce_idle() {
  for (int i = 0; i < 500; ++i) {
    if (yukiihook::quiesce_idle()) return true;
    usleep(200);
  }
  return yukiihook::quiesce_idle();
}

void write_le16(uint8_t* p, uint16_t v) {
  p[0] = static_cast<uint8_t>(v & 0xffU);
  p[1] = static_cast<uint8_t>((v >> 8U) & 0xffU);
}
void write_le32(uint8_t* p, uint32_t v) {
  p[0] = static_cast<uint8_t>(v & 0xffU);
  p[1] = static_cast<uint8_t>((v >> 8U) & 0xffU);
  p[2] = static_cast<uint8_t>((v >> 16U) & 0xffU);
  p[3] = static_cast<uint8_t>((v >> 24U) & 0xffU);
}
[[maybe_unused]] void write_le64(uint8_t* p, uint64_t v) {
  write_le32(p, static_cast<uint32_t>(v & 0xffffffffULL));
  write_le32(p + 4U, static_cast<uint32_t>(v >> 32U));
}

#if defined(__aarch64__)
extern "C" int yh_rt_a64_post_bti_fde(int x);
__asm__(
    ".text\n"
    ".balign 16\n"
    ".type yh_rt_a64_post_bti_fde, %function\n"
    "yh_rt_a64_post_bti_fde:\n"
    "  hint #34\n"
    "  .cfi_startproc\n"
    "  add w0, w0, #1\n"
    "  nop\n"
    "  nop\n"
    "  nop\n"
    "  ret\n"
    "  .cfi_endproc\n"
    ".size yh_rt_a64_post_bti_fde, .-yh_rt_a64_post_bti_fde\n");
#endif

static unsigned g_rebind_cleanup_hits = 0U;
void zero_tls_rebind_cleanup_test(uint32_t& v) noexcept {
  if (v != 0U) ++g_rebind_cleanup_hits;
}

void test_raw_sys_mutex_and_zero_tls() {
  uint8_t src[256]{};
  uint8_t dst[256]{};
  for (size_t i = 0U; i != sizeof(src); ++i)
    src[i] = static_cast<uint8_t>((i * 131U + 17U) & 0xffU);
  for (size_t s_off = 0U; s_off < 8U; ++s_off) {
    for (size_t d_off = 0U; d_off < 8U; ++d_off) {
      for (size_t len :
           {size_t{0}, size_t{1}, size_t{7}, size_t{8}, size_t{15}, size_t{64}, size_t{137}}) {
        std::memset(dst, 0xa5, sizeof(dst));
        yukiihook::raw_sys::raw_copy_bytes(dst + 16U + d_off, src + 8U + s_off, len);
        for (size_t k = 0U; k != sizeof(dst); ++k)
          TEST_CHECK(k >= 16U + d_off && k < 16U + d_off + len ? true : dst[k] == 0xa5U);
        TEST_CHECK(yukiihook::raw_sys::raw_bytes_equal(dst + 16U + d_off, src + 8U + s_off, len));
        if (len > 0U) {
          dst[16U + d_off + (len / 2U)] ^= 0x01U;
          TEST_CHECK(
              !yukiihook::raw_sys::raw_bytes_equal(dst + 16U + d_off, src + 8U + s_off, len));
        }
        yukiihook::raw_sys::raw_zero_bytes(dst + 16U + d_off, len);
        for (size_t k = 0U; k != len; ++k) TEST_CHECK(dst[16U + d_off + k] == 0U);
      }
    }
  }

  alignas(16) uint8_t ubuf[32]{};
  constexpr uint64_t kMagic64 = 0x0123456789abcdefULL;
  for (size_t off = 0U; off < 8U; ++off) {
    yukiihook::raw_sys::raw_store_unaligned<uint64_t>(ubuf + off, kMagic64);
    TEST_CHECK(yukiihook::raw_sys::raw_load_unaligned<uint64_t>(ubuf + off) == kMagic64);
  }
  const char* stat_sample = "1234 (weird)comm)name) S 1 1234";
  const size_t stat_len = std::strlen(stat_sample);
  TEST_CHECK(yukiihook::raw_sys::raw_find_last_char(stat_sample, stat_len, ')') ==
                 stat_sample + 21 &&
             yukiihook::raw_sys::raw_find_last_char(stat_sample, stat_len, 'Z') == nullptr &&
             yukiihook::raw_sys::raw_find_last_char(nullptr, 0U, ')') == nullptr);

  yukiihook::arena::InternalMutex mtx;
  for (int round = 0; round < 3; ++round) {
    mtx.lock();
    std::atomic<bool> b_started{false}, c_started{false}, c_acquired{false};
    std::thread tb([&]() {
      b_started.store(true, std::memory_order_release);
      if (mtx.try_lock_until_ns(yukiihook::alloc_detail::monotonic_ns() + 2000000ULL)) mtx.unlock();
    });
    std::thread tc([&]() {
      c_started.store(true, std::memory_order_release);
      mtx.lock(), c_acquired.store(true, std::memory_order_release), mtx.unlock();
    });
    while (!b_started.load(std::memory_order_acquire) || !c_started.load(std::memory_order_acquire))
      std::this_thread::yield();
    usleep(2500);
    mtx.unlock(), tb.join(), tc.join();
    TEST_CHECK(c_acquired.load(std::memory_order_acquire));
  }

  static yukiihook::zero_tls::ThreadTable<uint32_t, 64U> table;
  constexpr size_t kThreads = 72U;
  std::atomic<size_t> ready{0U};
  std::atomic<bool> release{false};
  std::vector<std::thread> workers;
  workers.reserve(kThreads);
  for (size_t i = 0U; i != kThreads; ++i) {
    workers.emplace_back([&, i]() {
      uint32_t* slot = table.get_or_create();
      TEST_CHECK(slot != nullptr);
      *slot = static_cast<uint32_t>(i + 1U);
      ready.fetch_add(1U, std::memory_order_acq_rel);
      while (!release.load(std::memory_order_acquire)) std::this_thread::yield();
      TEST_CHECK(*slot == static_cast<uint32_t>(i + 1U));
    });
  }
  while (ready.load(std::memory_order_acquire) < kThreads) {
    table.for_each_live_slot([](pid_t, uint32_t&) noexcept {});
    std::this_thread::yield();
  }
  size_t live_count = 0U, reclaimed = 0U;
  table.for_each_live_slot([&](pid_t, uint32_t& v) noexcept { live_count += v != 0U; });
  TEST_CHECK(live_count >= kThreads);
  release.store(true, std::memory_order_release);
  for (auto& w : workers) w.join();
  for (int attempt = 0; attempt < 200 && reclaimed < kThreads; ++attempt) {
    table.reclaim_dead_slots([&](uint32_t&) noexcept { ++reclaimed; });
    if (reclaimed < kThreads) usleep(1000);
  }
  TEST_CHECK(reclaimed >= kThreads && table.trim_idle_storage(true));

  g_rebind_cleanup_hits = 0U;
  static yukiihook::zero_tls::ThreadTable<uint32_t, 4U, zero_tls_rebind_cleanup_test> rebind_table;
  std::thread([&]() {
    uint32_t* p = rebind_table.get_or_create();
    TEST_CHECK(p != nullptr);
    *p = 0x55U;
  }).join();
  uint32_t* cur = rebind_table.get_or_create();
  TEST_CHECK(cur != nullptr);
  *cur = 0x77U;
  size_t populated = 0U, remaining = 0U;
  rebind_table.for_each_populated_slot([&](pid_t, uint32_t& v) noexcept { populated += v != 0U; });
  TEST_CHECK(populated == 2U &&
             rebind_table.rebind_after_fork_child(
                 yukiihook::raw_sys::sys_gettid(),
                 [](const uint32_t& v) noexcept { return v == 0x77U; }, false) &&
             g_rebind_cleanup_hits == 0U);
  rebind_table.for_each_populated_slot([&](pid_t, uint32_t& v) noexcept {
    if (v != 0U) ++remaining, v = 0U;
  });
  TEST_CHECK(remaining == 1U && rebind_table.trim_idle_storage_if(
                                    true, [](const uint32_t& v) noexcept { return v == 0U; }));
}

sigjmp_buf g_resethand_segv_jmp{};
std::atomic<uint32_t> g_resethand_segv_hits{0U};
#if YUKIIHOOK_ENABLE_SIG_GUARD
void test_signal_restart_policy() {
  constexpr int signals[] = {SIGSEGV, SIGBUS, SIGILL};
  struct sigaction saved[3]{};
  TEST_CHECK(yukiihook::sig_guard::teardown_if_idle() == YUKIIHOOK_C_SUCCESS);
  for (size_t i = 0; i < 3U; ++i) TEST_CHECK(sigaction(signals[i], nullptr, &saved[i]) == 0);

  for (size_t pass = 0; pass < 3U; ++pass) {
    struct sigaction host[3]{};
    for (size_t i = 0; i < 3U; ++i) {
      const size_t mode = (pass + i) % 3U;
      host[i].sa_handler = mode == 2U ? SIG_IGN : +[](int) {};
      host[i].sa_flags = mode == 1U ? SA_RESTART : 0;
      sigemptyset(&host[i].sa_mask);
      TEST_CHECK(sigaction(signals[i], &host[i], nullptr) == 0);
    }
    TEST_CHECK(yukiihook::sig_guard::ensure_installed());
    TEST_CHECK(yukiihook::sig_guard::ensure_sigill_with_first_chance(nullptr));
    for (size_t i = 0; i < 3U; ++i) {
      struct sigaction active{};
      TEST_CHECK(sigaction(signals[i], nullptr, &active) == 0);
      const bool restart = host[i].sa_handler == SIG_IGN || (host[i].sa_flags & SA_RESTART) != 0;
      TEST_CHECK(((active.sa_flags & SA_RESTART) != 0) == restart);
    }
    TEST_CHECK(yukiihook::sig_guard::teardown_if_idle() == YUKIIHOOK_C_SUCCESS);
    for (size_t i = 0; i < 3U; ++i) {
      struct sigaction restored{};
      TEST_CHECK(sigaction(signals[i], nullptr, &restored) == 0);
      TEST_CHECK(restored.sa_handler == host[i].sa_handler &&
                 ((restored.sa_flags ^ host[i].sa_flags) & SA_RESTART) == 0);
    }
  }
  for (size_t i = 0; i < 3U; ++i) TEST_CHECK(sigaction(signals[i], &saved[i], nullptr) == 0);
}
#endif

#if defined(__i386__) && YUKIIHOOK_ENABLE_SIG_GUARD
void test_i386_signal_stacks() {
  constexpr size_t kStackSize = 128U * 1024U;
  stack_t alt{}, saved_alt{};
  alt.ss_sp = mmap(nullptr, kStackSize, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  alt.ss_size = kStackSize;
  TEST_CHECK(alt.ss_sp != MAP_FAILED && sigaltstack(&alt, &saved_alt) == 0 &&
             yukiihook::sig_guard::teardown_if_idle() == YUKIIHOOK_C_SUCCESS);
  static std::atomic<uintptr_t> handler_sp{0U};
  struct sigaction host{}, saved_segv{}, saved_bus{}, saved_ill{};
  host.sa_handler = [](int) {
    handler_sp.store(reinterpret_cast<uintptr_t>(__builtin_frame_address(0)),
                     std::memory_order_relaxed);
  };
  sigemptyset(&host.sa_mask);
  TEST_CHECK(sigaction(SIGSEGV, &host, &saved_segv) == 0 &&
             sigaction(SIGILL, &host, &saved_ill) == 0);
  host.sa_flags = SA_ONSTACK;
  TEST_CHECK(sigaction(SIGBUS, &host, &saved_bus) == 0 &&
             yukiihook::sig_guard::ensure_installed() &&
             yukiihook::sig_guard::ensure_sigill_with_first_chance(nullptr));
  const uintptr_t lo = reinterpret_cast<uintptr_t>(alt.ss_sp);
  for (const int sig : {SIGSEGV, SIGBUS, SIGILL}) {
    handler_sp.store(0U, std::memory_order_relaxed);
    TEST_CHECK(raise(sig) == 0);
    const uintptr_t sp = handler_sp.load(std::memory_order_relaxed);
    TEST_CHECK(sp != 0U && (sp >= lo && sp - lo < kStackSize) == (sig == SIGBUS));
  }
  TEST_CHECK(yukiihook::sig_guard::teardown_if_idle() == YUKIIHOOK_C_SUCCESS &&
             sigaction(SIGSEGV, &saved_segv, nullptr) == 0 &&
             sigaction(SIGBUS, &saved_bus, nullptr) == 0 &&
             sigaction(SIGILL, &saved_ill, nullptr) == 0 && sigaltstack(&saved_alt, nullptr) == 0 &&
             munmap(alt.ss_sp, kStackSize) == 0);
}

#if defined(__ANDROID__)
void test_i386_bionic_signal_masks() {
  using WideAction = int (*)(int, const struct sigaction64*, struct sigaction64*);
  auto wide_action = reinterpret_cast<WideAction>(dlsym(RTLD_DEFAULT, "sigaction64"));
  if (wide_action == nullptr) return;
  constexpr int signals[] = {SIGSEGV, SIGBUS, SIGILL};
  struct sigaction64 originals[3]{}, host{};
  uint64_t masks[3]{}, saved_thread_mask = 0U;
  static volatile sig_atomic_t observed_high_signal = 0;
  host.sa_handler = [](int) {
    uint64_t mask = 0U;
    if (yukiihook::raw_sys::sys_sigprocmask64(SIG_BLOCK, nullptr, &mask))
      observed_high_signal = static_cast<sig_atomic_t>((mask >> 60U) & 7U);
  };
  constexpr uint64_t high_signals = uint64_t{7} << 60U;
  TEST_CHECK(
      yukiihook::raw_sys::sys_sigprocmask64(SIG_UNBLOCK, &high_signals, &saved_thread_mask) &&
      yukiihook::sig_guard::teardown_if_idle() == YUKIIHOOK_C_SUCCESS);
  for (size_t i = 0; i != 3U; ++i) {
    masks[i] = uint64_t{1} << (60U + i);
    static_assert(sizeof(host.sa_mask) == sizeof(masks[i]));
    std::memcpy(&host.sa_mask, &masks[i], sizeof(host.sa_mask));
    TEST_CHECK(wide_action(signals[i], &host, &originals[i]) == 0);
  }
  TEST_CHECK(yukiihook::sig_guard::ensure_installed() &&
             yukiihook::sig_guard::ensure_sigill_with_first_chance(nullptr));
  for (size_t i = 0; i != 3U; ++i) {
    observed_high_signal = 0;
    TEST_CHECK(raise(signals[i]) == 0 &&
               observed_high_signal == static_cast<sig_atomic_t>(1U << i));
  }
  TEST_CHECK(yukiihook::sig_guard::teardown_if_idle() == YUKIIHOOK_C_SUCCESS);
  for (size_t i = 0; i != 3U; ++i) {
    struct sigaction64 restored{};
    TEST_CHECK(wide_action(signals[i], nullptr, &restored) == 0 &&
               restored.sa_handler == host.sa_handler &&
               std::memcmp(&restored.sa_mask, &masks[i], sizeof(restored.sa_mask)) == 0 &&
               wide_action(signals[i], &originals[i], nullptr) == 0);
  }
  TEST_CHECK(yukiihook::raw_sys::sys_sigprocmask64(SIG_SETMASK, &saved_thread_mask, nullptr));
}
#endif
#endif

#if defined(__x86_64__)
std::atomic<uintptr_t> g_resethand_handler_sp{0U};
#endif
void resethand_segv_handler(int, siginfo_t*, void*) {
#if defined(__x86_64__)
  g_resethand_handler_sp.store(reinterpret_cast<uintptr_t>(__builtin_frame_address(0)),
                               std::memory_order_relaxed);
#endif
  g_resethand_segv_hits.fetch_add(1U, std::memory_order_relaxed);
  siglongjmp(g_resethand_segv_jmp, 1);
}

#if defined(__aarch64__)
__attribute__((noinline)) void fault_with_tagged_stack_frame(const volatile uint8_t* guard_page) {
  volatile uint64_t tagged_locals[64];
  for (size_t i = 0U; i != 64U; ++i) tagged_locals[i] = 0x1122334455667788ULL ^ i;
  (void)tagged_locals[0];
  volatile uint8_t sink = *guard_page;
  (void)sink;
}
#if defined(__clang__)
__attribute__((no_sanitize("memtag"), noinline))
#else
__attribute__((noinline))
#endif
uint64_t reuse_untagged_stack_frame(uint64_t seed) {
  volatile uint64_t untagged_locals[64];
  uint64_t acc = 0ULL;
  for (size_t i = 0U; i != 64U; ++i) {
    untagged_locals[i] = seed + i;
    acc += untagged_locals[i];
  }
  return acc;
}
#endif

void test_arena_and_sig_guard() {
#if YUKIIHOOK_ENABLE_SIG_GUARD
  test_signal_restart_policy();
#if defined(__i386__)
  test_i386_signal_stacks();
#if defined(__ANDROID__)
  test_i386_bionic_signal_masks();
#endif
#endif
#endif
  TEST_CHECK(yukiihook::arena::arena_idle());
  void* small_ptrs[64]{};
  for (void*& p : small_ptrs) {
    p = yukiihook::arena::alloc_bytes(48U);
    TEST_CHECK(p != nullptr);
    std::memset(p, 0xa5, 48U);
  }
  void* big_a = yukiihook::arena::alloc_bytes(65536U);
  void* big_b = yukiihook::arena::alloc_bytes(98304U);
  TEST_CHECK(big_a != nullptr && big_b != nullptr && !yukiihook::arena::arena_idle());
  yukiihook::arena::free_bytes(big_a), yukiihook::arena::free_bytes(big_b);
  for (void* p : small_ptrs) yukiihook::arena::free_bytes(p);
  TEST_CHECK(yukiihook::arena::arena_idle());

  const size_t ps = yukiihook::raw_sys::page_size();
  void* two = mmap(nullptr, ps * 2U, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  TEST_CHECK(two != MAP_FAILED);
  auto* bytes = static_cast<uint8_t*>(two);
  const uintptr_t base = reinterpret_cast<uintptr_t>(bytes);
  uint8_t tmp[16]{};
  TEST_CHECK(mprotect(bytes + ps, ps, PROT_READ) == 0 &&
             yukiihook::raw_sys::sys_addr_range_readable(base, ps * 2U) &&
             mprotect(bytes + ps, ps, PROT_NONE) == 0 &&
             yukiihook::raw_sys::sys_addr_range_readable(base, ps) &&
             !yukiihook::raw_sys::sys_addr_range_readable(base, ps + 1U) &&
             yukiihook::sig_guard::safe_read_bytes(base, tmp, 16U) &&
             yukiihook::sig_guard::safe_verify_zero_range(base, 64U) &&
             !yukiihook::sig_guard::safe_read_bytes(base + ps - 4U, tmp, 16U));

#if YUKIIHOOK_ENABLE_SIG_GUARD
  auto touch_guard = [&]() noexcept {
    volatile uint8_t sink = *reinterpret_cast<const volatile uint8_t*>(bytes + ps);
    (void)sink;
  };
  bool inner_ok = true, outer_continued = false;
  TEST_CHECK(yukiihook::sig_guard::guarded_run([&]() {
    inner_ok = yukiihook::sig_guard::guarded_run(touch_guard);
    outer_continued = true;
  }));
  TEST_CHECK(!inner_ok && outer_continued);

  sigset_t block_set{}, prev_set{}, after_set{};
  sigemptyset(&block_set);
  sigaddset(&block_set, SIGSEGV);
  TEST_CHECK(pthread_sigmask(SIG_BLOCK, &block_set, &prev_set) == 0 &&
             !yukiihook::sig_guard::guarded_run_no_plt(touch_guard) &&
             pthread_sigmask(SIG_SETMASK, nullptr, &after_set) == 0 &&
             sigismember(&after_set, SIGSEGV) == 1 &&
             pthread_sigmask(SIG_SETMASK, &prev_set, nullptr) == 0);

  std::vector<std::thread> storm;
  storm.reserve(4U);
  for (int t = 0; t < 4; ++t) {
    storm.emplace_back([&]() {
      for (int i = 0; i < 8; ++i)
        TEST_CHECK(!yukiihook::sig_guard::guarded_run_no_plt(touch_guard));
    });
  }
  for (auto& th : storm) th.join();

#if defined(__x86_64__)
  stack_t alt{}, old_alt{};
  alt.ss_size = size_t{128U} * 1024U;
  alt.ss_sp =
      mmap(nullptr, alt.ss_size, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  TEST_CHECK(alt.ss_sp != MAP_FAILED && sigaltstack(&alt, &old_alt) == 0);
#endif
  struct sigaction rh{};
  rh.sa_sigaction = resethand_segv_handler;
  sigemptyset(&rh.sa_mask);
  rh.sa_flags = SA_SIGINFO | SA_RESETHAND;
  TEST_CHECK(yukiihook::sig_guard::ensure_installed());
  auto& sg = yukiihook::sig_guard::detail::global_state();
  const struct sigaction saved_old = sg.old_segv;
  const bool saved_reset = sg.segv_reset_done.load(std::memory_order_acquire);
  sg.old_segv = rh;
  sg.segv_reset_done.store(false, std::memory_order_release);
  g_resethand_segv_hits.store(0U, std::memory_order_relaxed);
  if (sigsetjmp(g_resethand_segv_jmp, 1) == 0) touch_guard();
  TEST_CHECK(g_resethand_segv_hits.load(std::memory_order_relaxed) == 1U &&
             sg.segv_reset_done.load(std::memory_order_acquire));
#if defined(__x86_64__)
  const uintptr_t sp = g_resethand_handler_sp.load(std::memory_order_relaxed);
  const uintptr_t lo = reinterpret_cast<uintptr_t>(alt.ss_sp);
  TEST_CHECK(sp != 0 && (sp < lo || sp - lo >= alt.ss_size) &&
             sigaltstack(&old_alt, nullptr) == 0 && munmap(alt.ss_sp, alt.ss_size) == 0);
#endif
  TEST_CHECK(!yukiihook::sig_guard::safe_read_bytes(base + ps, tmp, 16U));
  sg.old_segv = saved_old;
  sg.segv_reset_done.store(saved_reset, std::memory_order_release);

  {
    yukiihook::sig_guard::detail::SigGuardGlobal local_sg{};
    const pid_t self = yukiihook::raw_sys::sys_gettid();
    alignas(16) volatile uint64_t sent_a[2] = {
        yukiihook::sig_guard::detail::kSigillChainSentinelMagic, 1ULL};
    alignas(16) volatile uint64_t sent_b[2] = {
        yukiihook::sig_guard::detail::kSigillChainSentinelMagic, 2ULL};
    const uintptr_t base_sp = reinterpret_cast<uintptr_t>(sent_a) - 0x40U;
    size_t idx1 = 0U, idx2 = 0U;
    TEST_CHECK(yukiihook::sig_guard::detail::enter_sigill_chain(local_sg, self, base_sp, sent_a,
                                                                1ULL, true, &idx1));
    TEST_CHECK(!yukiihook::sig_guard::detail::enter_sigill_chain(local_sg, self, base_sp - 0x200U,
                                                                 sent_b, 2ULL, true, &idx2));
    sent_a[0] = 0ULL;
    TEST_CHECK(yukiihook::sig_guard::detail::enter_sigill_chain(local_sg, self, base_sp + 0x100U,
                                                                sent_b, 3ULL, true, &idx2));
    yukiihook::sig_guard::detail::leave_sigill_chain(local_sg, idx2, self);
  }

#if defined(__aarch64__)
  TEST_CHECK(yukiihook::sig_guard::detail::strip_tbi_addr(0x5500000012345678ULL) ==
             0x0000000012345678ULL);
  alignas(16) uint8_t mte_scratch[64]{};
  const auto mte_lo = reinterpret_cast<uintptr_t>(mte_scratch);
  yukiihook::sig_guard::detail::clear_unwound_mte_stack_tags(mte_lo, mte_lo + sizeof(mte_scratch));
  if (yukiihook::raw_sys::cpu_supports_mte()) {
    uintptr_t fault_at = 0U;
    TEST_CHECK(!yukiihook::sig_guard::guarded_run(
        [&]() noexcept { fault_with_tagged_stack_frame(bytes + ps); }, &fault_at));
    TEST_CHECK((fault_at & 0x00ffffffffffffffULL) == reinterpret_cast<uintptr_t>(bytes + ps));
    TEST_CHECK(reuse_untagged_stack_frame(0x5a5a0000ULL) != 0ULL);
  }
#endif
#else
  (void)resethand_segv_handler;
#if defined(__aarch64__)
  (void)fault_with_tagged_stack_frame;
  (void)reuse_untagged_stack_frame;
#endif
#endif  // YUKIIHOOK_ENABLE_SIG_GUARD
  TEST_CHECK(munmap(two, ps * 2U) == 0);
}

struct CapProbeState {
  uint32_t calls = 0;
  uint32_t seen_flags = 0;
};

uint8_t cross_page_mock_patch(uintptr_t addr, const void* expected, const void* replacement,
                              size_t len, uint32_t flags, void* user_data) {
  if (auto* st = static_cast<CapProbeState*>(user_data)) {
    ++st->calls;
    st->seen_flags |= flags;
  }
  const size_t ps = static_cast<size_t>(getpagesize());
  const uintptr_t start_page = addr - (addr % ps);
  const size_t span = static_cast<size_t>(((addr + len + ps - 1U) & ~(ps - 1U)) - start_page);
  if (std::memcmp(reinterpret_cast<const void*>(addr), expected, len) != 0)
    return YUKIIHOOK_C_PATCH_RESULT_REJECTED;
  if (mprotect(reinterpret_cast<void*>(start_page), span, PROT_READ | PROT_WRITE) != 0)
    return YUKIIHOOK_C_PATCH_RESULT_REJECTED;
  std::memcpy(reinterpret_cast<void*>(addr), replacement, len);
  return mprotect(reinterpret_cast<void*>(start_page), span, PROT_READ | PROT_EXEC) == 0
             ? YUKIIHOOK_C_PATCH_RESULT_APPLIED
             : YUKIIHOOK_C_PATCH_RESULT_INDETERMINATE;
}

uint8_t cross_page_second_indet(uintptr_t addr, const void* expected, const void* replacement,
                                size_t len, uint32_t flags, void* user_data) {
  if (++(*static_cast<uint32_t*>(user_data)) == 1U)
    return cross_page_mock_patch(addr, expected, replacement, len, flags, nullptr);
  return YUKIIHOOK_C_PATCH_RESULT_INDETERMINATE;
}

void test_cross_page_backend(bool under_qemu) {
  const size_t ps = yukiihook::raw_sys::page_size();
  void* two_pages =
      mmap(nullptr, ps * 2U, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  TEST_CHECK(two_pages != MAP_FAILED);
  const uintptr_t cross_addr = reinterpret_cast<uintptr_t>(two_pages) + ps - 4U;
  uint8_t orig[12]{}, patched[12]{};
  for (size_t i = 0; i != sizeof(orig); ++i) {
    orig[i] = static_cast<uint8_t>(0x40U + i);
    patched[i] = static_cast<uint8_t>(0xd0U + i);
  }
  std::memcpy(reinterpret_cast<void*>(cross_addr), orig, sizeof(orig));
  TEST_CHECK(mprotect(two_pages, ps * 2U, PROT_READ | PROT_EXEC) == 0);

  bool concurrent_rejected = false;
  CapProbeState split_state{}, native_state{};
  yukiihook_c_patch_backend split_be{sizeof(split_be),
                                     YUKIIHOOK_C_BACKEND_KERNEL,
                                     cross_page_mock_patch,
                                     nullptr,
                                     &split_state,
                                     YUKIIHOOK_C_BACKEND_CAP_NO_USERSPACE_QUIESCE,
                                     0U,
                                     nullptr,
                                     nullptr};
  if (!under_qemu) {
    TEST_CHECK(yukiihook::detail::patch_bytes_checked(
                   split_be, cross_addr, orig, patched, sizeof(patched), false, cross_addr,
                   cross_addr + sizeof(patched),
                   &concurrent_rejected) == YUKIIHOOK_C_PATCH_RESULT_APPLIED &&
               split_state.calls == 2U &&
               (split_state.seen_flags & YUKIIHOOK_C_PATCH_FLAG_CROSS_PAGE_SPLIT) != 0U &&
               (split_state.seen_flags & YUKIIHOOK_C_PATCH_FLAG_QUIESCED) != 0U);
    uint32_t indet_calls = 0U;
    yukiihook_c_patch_backend indet_be{sizeof(indet_be),
                                       YUKIIHOOK_C_BACKEND_CUSTOM,
                                       cross_page_second_indet,
                                       nullptr,
                                       &indet_calls,
                                       0U,
                                       0U,
                                       nullptr,
                                       nullptr};
    TEST_CHECK(yukiihook::detail::patch_bytes_checked(
                   indet_be, cross_addr, patched, orig, sizeof(orig), false, cross_addr,
                   cross_addr + sizeof(orig),
                   &concurrent_rejected) == YUKIIHOOK_C_PATCH_RESULT_INDETERMINATE &&
               indet_calls == 2U && yukiihook::quiesce_idle());
  }
  TEST_CHECK(mprotect(two_pages, ps * 2U, PROT_READ | PROT_WRITE) == 0);
  std::memcpy(reinterpret_cast<void*>(cross_addr), patched, sizeof(patched));
  TEST_CHECK(mprotect(two_pages, ps * 2U, PROT_READ | PROT_EXEC) == 0);

  yukiihook_c_patch_backend native_be{sizeof(native_be),
                                      YUKIIHOOK_C_BACKEND_KERNEL,
                                      cross_page_mock_patch,
                                      nullptr,
                                      &native_state,
                                      YUKIIHOOK_C_BACKEND_CAP_CROSS_PAGE |
                                          YUKIIHOOK_C_BACKEND_CAP_NO_USERSPACE_QUIESCE |
                                          YUKIIHOOK_C_BACKEND_CAP_NO_COW,
                                      0U,
                                      nullptr,
                                      nullptr};
  TEST_CHECK(yukiihook::detail::patch_bytes_checked(
                 native_be, cross_addr, patched, orig, sizeof(orig), false, cross_addr,
                 cross_addr + sizeof(orig),
                 &concurrent_rejected) == YUKIIHOOK_C_PATCH_RESULT_APPLIED &&
             native_state.calls == 1U &&
             (native_state.seen_flags & YUKIIHOOK_C_PATCH_FLAG_QUIESCED) == 0U &&
             munmap(two_pages, ps * 2U) == 0);
}

void test_blocked_quiesce_peer() {
  std::atomic<pid_t> mtid{0};
  alignas(4) uint32_t mstop_word = 0U;
  std::thread mpeer([&]() {
    uint64_t rt_mask = 0ULL;
    for (int s = SIGRTMIN; s <= SIGRTMAX; ++s)
      if (s >= 1 && s <= 64) rt_mask |= (uint64_t{1} << static_cast<unsigned>(s - 1));
    TEST_CHECK(syscall(__NR_rt_sigprocmask, SIG_BLOCK, &rt_mask, nullptr, sizeof(rt_mask)) == 0);
    mtid.store(yukiihook::raw_sys::sys_gettid(), std::memory_order_release);
    while (__atomic_load_n(&mstop_word, __ATOMIC_ACQUIRE) == 0U)
      yukiihook::raw_sys::sys_futex_wait_private(&mstop_word, 0U);
  });
  pid_t ptid = 0;
  while ((ptid = mtid.load(std::memory_order_acquire)) == 0) sched_yield();
  bool peer_sleeping = false;
  for (int tries = 0; tries < 200 && !peer_sleeping; ++tries) {
    peer_sleeping = yukiihook::quiesce_detail::is_peer_sleeping_with_sig_blocked(ptid, SIGRTMIN);
    if (!peer_sleeping) usleep(1000);
  }
  TEST_CHECK(peer_sleeping);
  {
    yukiihook::QuiesceGuard g;
    TEST_CHECK(!g.acquire(0x10000U, 0x10008U));
  }
  const size_t ps = yukiihook::raw_sys::page_size();
  void* pages = mmap(nullptr, 2U * ps, PROT_READ | PROT_EXEC, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  TEST_CHECK(pages != MAP_FAILED);
  const uintptr_t cross_addr = reinterpret_cast<uintptr_t>(pages) + ps - 4U;
  const uint8_t orig[8]{}, patched[8]{1U};
  bool concurrent_rejected = false;
  uint32_t calls = 0U;
  auto count_cb = [](uintptr_t, const void*, const void*, size_t, uint32_t, void* data) -> uint8_t {
    ++*static_cast<uint32_t*>(data);
    return YUKIIHOOK_C_PATCH_RESULT_REJECTED;
  };
  yukiihook_c_patch_backend split_be{sizeof(split_be),
                                     YUKIIHOOK_C_BACKEND_KERNEL,
                                     count_cb,
                                     nullptr,
                                     &calls,
                                     YUKIIHOOK_C_BACKEND_CAP_NO_USERSPACE_QUIESCE,
                                     0U,
                                     nullptr,
                                     nullptr};
  TEST_CHECK(yukiihook::detail::patch_bytes_checked(
                 split_be, cross_addr, orig, patched, sizeof(patched), false, cross_addr,
                 cross_addr + sizeof(patched),
                 &concurrent_rejected) == YUKIIHOOK_C_PATCH_RESULT_REJECTED &&
             concurrent_rejected && calls == 0U &&
             std::memcmp(reinterpret_cast<const void*>(cross_addr), orig, sizeof(orig)) == 0);
#if YUKIIHOOK_ARCH_X64 || YUKIIHOOK_ARCH_X86
  const uintptr_t intel_addr = reinterpret_cast<uintptr_t>(pages) + 64U;
  const uint8_t intel_original[14]{}, intel_replacement[14]{0xeb, 0};
  auto apply_cb = [](uintptr_t, const void*, const void*, size_t, uint32_t, void* d) -> uint8_t {
    return ++*static_cast<uint32_t*>(d), YUKIIHOOK_C_PATCH_RESULT_APPLIED;
  };
  auto cow_cb = [](uintptr_t, const void*, const void*, size_t, void* d) -> uint8_t {
    return ++*static_cast<uint32_t*>(d), YUKIIHOOK_C_PATCH_RESULT_APPLIED;
  };
  yukiihook_c_patch_backend intel_backend{sizeof(intel_backend),
                                          YUKIIHOOK_C_BACKEND_CUSTOM,
                                          apply_cb,
                                          cow_cb,
                                          &calls,
                                          0U,
                                          0U,
                                          nullptr,
                                          nullptr};
  for (const size_t len : {size_t{2}, size_t{4}, size_t{5}, size_t{14}}) {
    calls = 0U, concurrent_rejected = false;
    TEST_CHECK(yukiihook::detail::patch_bytes_checked(
                   intel_backend, intel_addr, intel_original, intel_replacement, len, true,
                   intel_addr, intel_addr + len, &concurrent_rejected, 0U, 0U, nullptr, 0U, nullptr,
                   yukiihook::SyncOperation::Publish, nullptr,
                   true) == YUKIIHOOK_C_PATCH_RESULT_REJECTED &&
               concurrent_rejected && calls == 0U &&
               std::memcmp(reinterpret_cast<const void*>(intel_addr), intel_original, len) == 0);
    bool indeterminate = true;
    TEST_CHECK(!yukiihook::detail::discard_cow_checked(intel_backend, intel_addr, intel_original,
                                                       intel_replacement, len, &indeterminate,
                                                       intel_addr, intel_addr + len, true, true) &&
               !indeterminate && calls == 0U &&
               std::memcmp(reinterpret_cast<const void*>(intel_addr), intel_original, len) == 0);
  }
#endif
  TEST_CHECK(munmap(pages, 2U * ps) == 0);
  __atomic_store_n(&mstop_word, 1U, __ATOMIC_RELEASE);
  yukiihook::raw_sys::sys_futex_wake_private(&mstop_word, 1);
  mpeer.join();
  if (!wait_quiesce_idle()) {
    TEST_CHECK(!yukiihook::single_threaded_process());
    auto& st = yukiihook::quiesce_detail::state();
    yukiihook::arena::LockGuard<yukiihook::arena::InternalMutex> lock(st.mutex);
    TEST_CHECK(st.has_unacked_signal && st.installed_sig > 0 &&
               st.phase.load(std::memory_order_acquire) == 0U &&
               st.in_handler.load(std::memory_order_acquire) == 0 && st.dyn_paused == nullptr);
  }
}

#if !YUKIIHOOK_TEST_TSAN
bool read_task_sig_pnd(pid_t tid, uint64_t* out_pnd) {
  char path[64]{};
  std::snprintf(path, sizeof(path), "/proc/self/task/%d/status", static_cast<int>(tid));
  FILE* f = std::fopen(path, "r");
  if (f == nullptr) return false;
  char line[256]{};
  bool found = false;
  while (std::fgets(line, sizeof(line), f) != nullptr) {
    if (std::strncmp(line, "SigPnd:\t", 8U) == 0) {
      *out_pnd = std::strtoull(line + 8U, nullptr, 16);
      found = true;
      break;
    }
  }
  std::fclose(f);
  return found;
}

bool sock_write_all(int fd, const void* buf, size_t len) {
  const auto* p = static_cast<const uint8_t*>(buf);
  while (len != 0U) {
    const ssize_t n = write(fd, p, len);
    if (n < 0 && errno == EINTR) continue;
    if (n <= 0) return false;
    p += static_cast<size_t>(n);
    len -= static_cast<size_t>(n);
  }
  return true;
}

bool sock_read_all(int fd, void* buf, size_t len) {
  auto* p = static_cast<uint8_t*>(buf);
  while (len != 0U) {
    const ssize_t n = read(fd, p, len);
    if (n < 0 && errno == EINTR) continue;
    if (n <= 0) return false;
    p += static_cast<size_t>(n);
    len -= static_cast<size_t>(n);
  }
  return true;
}

bool helper_read_frame(pid_t tid, yukiihook_c_paused_peer_frame* out) {
  *out = {};
  out->tid = tid;
#if defined(__aarch64__)
  struct user_pt_regs regs{};
  struct iovec iov{&regs, sizeof(regs)};
  if (ptrace(PTRACE_GETREGSET, tid, reinterpret_cast<void*>(NT_PRSTATUS), &iov) != 0 ||
      iov.iov_len < sizeof(regs)) {
    return false;
  }
  out->pc = static_cast<uintptr_t>(regs.pc);
  out->sp = static_cast<uintptr_t>(regs.sp);
  out->lr = static_cast<uintptr_t>(regs.regs[30]);
  out->arch_flags = static_cast<uint64_t>(regs.pstate);
  return true;
#elif defined(__arm__)
  struct pt_regs regs{};
  struct iovec iov{&regs, sizeof(regs)};
  if (ptrace(PTRACE_GETREGSET, tid, reinterpret_cast<void*>(NT_PRSTATUS), &iov) != 0 ||
      iov.iov_len < sizeof(regs)) {
    return false;
  }
  out->pc = static_cast<uintptr_t>(regs.ARM_pc & ~1UL);
  out->sp = static_cast<uintptr_t>(regs.ARM_sp);
  out->lr = static_cast<uintptr_t>(regs.ARM_lr & ~1UL);
  out->arch_flags = static_cast<uint64_t>(regs.ARM_cpsr);
  return true;
#elif defined(__x86_64__)
  struct user_regs_struct regs{};
  struct iovec iov{&regs, sizeof(regs)};
  if (ptrace(PTRACE_GETREGSET, tid, reinterpret_cast<void*>(NT_PRSTATUS), &iov) != 0 ||
      iov.iov_len < sizeof(regs)) {
    return false;
  }
  out->pc = static_cast<uintptr_t>(regs.rip);
  out->sp = static_cast<uintptr_t>(regs.rsp);
  out->arch_flags = static_cast<uint64_t>(regs.eflags);
  return true;
#elif defined(__i386__)
  struct user_regs_struct regs{};
  struct iovec iov{&regs, sizeof(regs)};
  if (ptrace(PTRACE_GETREGSET, tid, reinterpret_cast<void*>(NT_PRSTATUS), &iov) != 0 ||
      iov.iov_len < sizeof(regs)) {
    return false;
  }
  out->pc = static_cast<uintptr_t>(regs.eip);
  out->sp = static_cast<uintptr_t>(regs.esp);
  out->arch_flags = static_cast<uint64_t>(regs.eflags);
  return true;
#else
  (void)tid;
  return false;
#endif
}

struct ExtPtraceHelper {
  pid_t child = -1;
  int sock = -1;
  std::atomic<uint32_t> pause_calls{0U};
  std::atomic<uint32_t> resume_calls{0U};

  void start() {
    int fds[2]{-1, -1};
    TEST_CHECK(socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, fds) == 0);
    const pid_t pid = fork();
    TEST_CHECK(pid >= 0);
    if (pid == 0) {
      close(fds[0]);
      const int cfd = fds[1];
      uint32_t count = 0U;
      while (sock_read_all(cfd, &count, sizeof(count))) {
        if (count == 0U || count > 64U) _exit(2);
        std::vector<int32_t> tids(count);
        if (!sock_read_all(cfd, tids.data(), count * sizeof(int32_t))) _exit(2);
        std::vector<yukiihook_c_paused_peer_frame> frames(count);
        std::vector<std::pair<int32_t, int>> attached;
        bool ok = true;
        for (uint32_t i = 0U; i != count; ++i) {
          const pid_t tid = tids[i];
          if (ptrace(PTRACE_SEIZE, tid, nullptr, nullptr) != 0) {
            ok = false;
            break;
          }
          attached.emplace_back(tid, 0);
          if (ptrace(PTRACE_INTERRUPT, tid, nullptr, nullptr) != 0) {
            ok = false;
            break;
          }
          int status = 0;
          bool stopped = false;
          for (int k = 0; k < 1000; ++k) {
            const pid_t r = wait4(tid, &status, __WALL | WNOHANG, nullptr);
            if (r == tid) {
              if (WIFSTOPPED(status)) {
                if ((status >> 16) != PTRACE_EVENT_STOP) {
                  attached.back().second = WSTOPSIG(status);
                }
                if (!helper_read_frame(tid, &frames[i])) ok = false;
                stopped = true;
                break;
              }
              ok = false;
              break;
            }
            if (r < 0 && errno != EINTR) {
              ok = false;
              break;
            }
            usleep(200);
          }
          if (!stopped || !ok) {
            ok = false;
            break;
          }
        }
        auto detach_all = [&]() {
          for (auto it = attached.rbegin(); it != attached.rend(); ++it) {
            (void)ptrace(PTRACE_DETACH, it->first, nullptr,
                         reinterpret_cast<void*>(static_cast<uintptr_t>(it->second)));
          }
          attached.clear();
        };
        uint8_t ok_byte = ok ? 1U : 0U;
        if (!sock_write_all(cfd, &ok_byte, 1U)) {
          detach_all();
          _exit(3);
        }
        if (!ok) {
          detach_all();
          continue;
        }
        if (!sock_write_all(cfd, frames.data(), count * sizeof(frames[0]))) {
          detach_all();
          _exit(3);
        }
        uint8_t cmd = 0U;
        (void)sock_read_all(cfd, &cmd, 1U);
        detach_all();
        uint8_t ack = 1U;
        if (!sock_write_all(cfd, &ack, 1U)) _exit(3);
      }
      close(cfd);
      _exit(0);
    }
    close(fds[1]);
    child = pid;
    sock = fds[0];
#ifdef PR_SET_PTRACER
    (void)prctl(PR_SET_PTRACER, child, 0, 0, 0);
#endif
  }

  void stop() {
    if (sock >= 0) {
      close(sock);
      sock = -1;
    }
    if (child > 0) {
      int st = 0;
      (void)waitpid(child, &st, 0);
      child = -1;
    }
  }

  static int pause_cb(const int32_t* tids, size_t count, yukiihook_c_paused_peer_frame* out_frames,
                      uint64_t* out_session, void* user_data) {
    auto* self = static_cast<ExtPtraceHelper*>(user_data);
    self->pause_calls.fetch_add(1U, std::memory_order_relaxed);
    const uint32_t cnt = static_cast<uint32_t>(count);
    uint8_t ok = 0U;
    if (!sock_write_all(self->sock, &cnt, sizeof(cnt)) ||
        !sock_write_all(self->sock, tids, count * sizeof(int32_t)) ||
        !sock_read_all(self->sock, &ok, 1U) || ok == 0U ||
        !sock_read_all(self->sock, out_frames, count * sizeof(yukiihook_c_paused_peer_frame))) {
      return YUKIIHOOK_C_CONCURRENT_UNSAFE;
    }
    *out_session = 1ULL;
    return YUKIIHOOK_C_SUCCESS;
  }

  static void resume_cb(uint64_t session, void* user_data) {
    auto* self = static_cast<ExtPtraceHelper*>(user_data);
    if (session == 0ULL) return;
    self->resume_calls.fetch_add(1U, std::memory_order_relaxed);
    const uint8_t cmd = 1U;
    uint8_t ack = 0U;
    TEST_CHECK(sock_write_all(self->sock, &cmd, 1U));
    TEST_CHECK(sock_read_all(self->sock, &ack, 1U) && ack == 1U);
  }
};

extern "C" __attribute__((noinline)) int yh_ext_quiesce_target(int x) {
  volatile int v = x;
  v = v * 3;
  v = v + 7;
  v = v ^ 0x55;
  v = v + 11;
  return v;
}

extern "C" __attribute__((noinline)) int yh_ext_quiesce_target2(int x) {
  volatile int v = x + 3;
  v = v * 5;
  v = v ^ 0x33;
  v = v + 17;
  return v;
}

extern "C" __attribute__((noinline)) int yh_ext_quiesce_target3(int x) {
  volatile int v = x + 9;
  v = v * 7;
  v = v ^ 0x1f;
  v = v + 23;
  return v;
}

extern "C" __attribute__((noinline)) int yh_ext_quiesce_target4(int x) {
  volatile int v = x + 13;
  v = v * 11;
  v = v ^ 0x2a;
  v = v + 29;
  return v;
}

using ExtQuiesceFn = int (*)(int);
ExtQuiesceFn g_ext_quiesce_orig = nullptr;
ExtQuiesceFn g_ext_quiesce_orig2 = nullptr;
ExtQuiesceFn g_ext_quiesce_orig3 = nullptr;
ExtQuiesceFn g_ext_quiesce_orig4 = nullptr;

int yh_ext_quiesce_replacement(int x) { return g_ext_quiesce_orig(x) + 1000; }
int yh_ext_quiesce_replacement2(int x) { return g_ext_quiesce_orig2(x) + 2000; }
int yh_ext_quiesce_replacement3(int x) { return g_ext_quiesce_orig3(x) + 3000; }
int yh_ext_quiesce_replacement4(int x) { return g_ext_quiesce_orig4(x) + 4000; }

#if (defined(__aarch64__) || defined(__arm__)) && YUKIIHOOK_ENABLE_LISTENER
extern "C"
    __attribute__((noinline)) int yh_ext_quiesce_listener_target(int x,
                                                                 std::atomic<pid_t>* ready_tid,
                                                                 uint32_t* stop_word) {
  uint64_t rt_mask = 0ULL;
  for (int s = SIGRTMIN; s <= SIGRTMAX; ++s) {
    if (s >= 1 && s <= 64) rt_mask |= (uint64_t{1} << static_cast<unsigned>(s - 1));
  }
  uint64_t prev_mask = 0ULL;
  (void)syscall(__NR_rt_sigprocmask, SIG_BLOCK, &rt_mask, &prev_mask, sizeof(rt_mask));
  ready_tid->store(yukiihook::raw_sys::sys_gettid(), std::memory_order_release);
  while (__atomic_load_n(stop_word, __ATOMIC_ACQUIRE) == 0U) {
    yukiihook::raw_sys::sys_futex_wait_private(stop_word, 0U);
  }
  (void)syscall(__NR_rt_sigprocmask, SIG_SETMASK, &prev_mask, nullptr, sizeof(prev_mask));
  volatile int v = x + 42;
  return v;
}
#endif

void test_partial_rt_blocked_signal_rotation() {
  const int blocked_sig = SIGRTMAX - 2;
  if (blocked_sig <= SIGRTMIN) return;
  TEST_CHECK(wait_quiesce_idle());
  std::atomic<pid_t> mtid{0};
  alignas(4) uint32_t stop_word = 0U;
  std::thread peer([&]() {
    uint64_t mask = uint64_t{1} << static_cast<unsigned>(blocked_sig - 1);
    TEST_CHECK(syscall(__NR_rt_sigprocmask, SIG_BLOCK, &mask, nullptr, sizeof(mask)) == 0);
    mtid.store(yukiihook::raw_sys::sys_gettid(), std::memory_order_release);
    while (__atomic_load_n(&stop_word, __ATOMIC_ACQUIRE) == 0U) {
      yukiihook::raw_sys::sys_futex_wait_private(&stop_word, 0U);
    }
  });
  pid_t ptid = 0;
  while ((ptid = mtid.load(std::memory_order_acquire)) == 0) sched_yield();
  bool sleeping = false;
  for (int i = 0; i < 200 && !sleeping; ++i) {
    sleeping = yukiihook::quiesce_detail::is_peer_sleeping_with_sig_blocked(ptid, blocked_sig);
    if (!sleeping) usleep(1000);
  }
  TEST_CHECK(sleeping);
  {
    yukiihook::QuiesceGuard g;
    TEST_CHECK(g.acquire(0x10000U, 0x10008U));
    TEST_CHECK(yukiihook::quiesce_detail::state().installed_sig != blocked_sig);
  }
  __atomic_store_n(&stop_word, 1U, __ATOMIC_RELEASE);
  yukiihook::raw_sys::sys_futex_wake_private(&stop_word, 1);
  peer.join();
  TEST_CHECK(wait_quiesce_idle());

  // With one peer masking all RT signals and another masking only the currently installed signal,
  // rotation must still avoid the partially blocked signal and route only the all-RT-blocked peer
  // to the external quiescer.
  const int prev_sig = yukiihook::quiesce_detail::state().installed_sig > 0
                           ? yukiihook::quiesce_detail::state().installed_sig
                           : blocked_sig;
  struct PartialRotateCtx {
    std::atomic<pid_t> all_tid{0};
    std::atomic<pid_t> part_tid{0};
    std::atomic<uint32_t> pauses{0U};
    std::atomic<uint32_t> resumes{0U};
    std::atomic<bool> saw_all{false};
    std::atomic<bool> saw_part{false};
  } pctx;
  alignas(4) uint32_t stop_word2 = 0U;
  std::thread all_rt_peer([&]() {
    uint64_t rt_mask = 0ULL;
    for (int s = SIGRTMIN; s <= SIGRTMAX; ++s) {
      if (s >= 1 && s <= 64) rt_mask |= (uint64_t{1} << static_cast<unsigned>(s - 1));
    }
    TEST_CHECK(syscall(__NR_rt_sigprocmask, SIG_BLOCK, &rt_mask, nullptr, sizeof(rt_mask)) == 0);
    pctx.all_tid.store(yukiihook::raw_sys::sys_gettid(), std::memory_order_release);
    while (__atomic_load_n(&stop_word2, __ATOMIC_ACQUIRE) == 0U) {
      yukiihook::raw_sys::sys_futex_wait_private(&stop_word2, 0U);
    }
  });
  std::thread partial_peer([&]() {
    uint64_t mask = uint64_t{1} << static_cast<unsigned>(prev_sig - 1);
    TEST_CHECK(syscall(__NR_rt_sigprocmask, SIG_BLOCK, &mask, nullptr, sizeof(mask)) == 0);
    pctx.part_tid.store(yukiihook::raw_sys::sys_gettid(), std::memory_order_release);
    while (__atomic_load_n(&stop_word2, __ATOMIC_ACQUIRE) == 0U) {
      yukiihook::raw_sys::sys_futex_wait_private(&stop_word2, 0U);
    }
  });
  pid_t atid = 0, part_tid = 0;
  while ((atid = pctx.all_tid.load(std::memory_order_acquire)) == 0) sched_yield();
  while ((part_tid = pctx.part_tid.load(std::memory_order_acquire)) == 0) sched_yield();
  bool both_sleeping = false;
  for (int i = 0; i < 200 && !both_sleeping; ++i) {
    both_sleeping =
        yukiihook::quiesce_detail::is_peer_sleeping_with_sig_blocked(atid, prev_sig) &&
        yukiihook::quiesce_detail::is_peer_sleeping_with_sig_blocked(part_tid, prev_sig);
    if (!both_sleeping) usleep(1000);
  }
  TEST_CHECK(both_sleeping);
  auto part_pause = [](const int32_t* tids, size_t count, yukiihook_c_paused_peer_frame* out_frames,
                       uint64_t* out_session, void* user_data) -> int {
    auto* c = static_cast<PartialRotateCtx*>(user_data);
    c->pauses.fetch_add(1U, std::memory_order_relaxed);
    for (size_t i = 0U; i != count; ++i) {
      if (tids[i] == c->all_tid.load(std::memory_order_relaxed)) c->saw_all.store(true);
      if (tids[i] == c->part_tid.load(std::memory_order_relaxed)) c->saw_part.store(true);
      out_frames[i] = {};
      out_frames[i].tid = tids[i];
      out_frames[i].pc = 0x1000U;
    }
    *out_session = 66ULL;
    return YUKIIHOOK_C_SUCCESS;
  };
  auto part_resume = [](uint64_t session, void* user_data) {
    TEST_CHECK(session == 66ULL);
    static_cast<PartialRotateCtx*>(user_data)->resumes.fetch_add(1U, std::memory_order_relaxed);
  };
  yukiihook_c_patch_backend part_be{};
  part_be.struct_size = sizeof(part_be);
  part_be.kind = YUKIIHOOK_C_BACKEND_KERNEL;
  part_be.patch_checked = yukiihook_c_userspace_patch_checked;
  part_be.user_data = &pctx;
  part_be.pause_blocked_peers = part_pause;
  part_be.resume_blocked_peers = part_resume;
  TEST_CHECK(yukiihook_c_set_backend(&part_be) == YUKIIHOOK_C_SUCCESS);
  {
    yukiihook::QuiesceGuard g;
    TEST_CHECK(g.acquire(0x10000U, 0x10008U));
    TEST_CHECK(yukiihook::quiesce_detail::state().installed_sig != prev_sig);
  }
  TEST_CHECK(pctx.pauses.load() >= 1U && pctx.resumes.load() == pctx.pauses.load());
  TEST_CHECK(pctx.saw_all.load() && !pctx.saw_part.load());
  TEST_CHECK(yukiihook_c_set_backend(nullptr) == YUKIIHOOK_C_SUCCESS);
  __atomic_store_n(&stop_word2, 1U, __ATOMIC_RELEASE);
  yukiihook::raw_sys::sys_futex_wake_private(&stop_word2, 2);
  all_rt_peer.join();
  partial_peer.join();
  TEST_CHECK(wait_quiesce_idle());
}
#endif

void test_external_quiescer_contracts(bool under_qemu) {
  auto dummy_patch = [](uintptr_t addr, const void* exp, const void* rep, size_t len,
                        uint32_t flags, void*) -> uint8_t {
    return yukiihook_c_userspace_patch_checked(addr, exp, rep, len, flags, nullptr);
  };
  auto dummy_pause = [](const int32_t*, size_t, yukiihook_c_paused_peer_frame*, uint64_t*,
                        void*) -> int { return YUKIIHOOK_C_CONCURRENT_UNSAFE; };
  auto dummy_resume = [](uint64_t, void*) {};

  // Reject unpaired callbacks and userspace/auto backends carrying external quiescers.
  yukiihook_c_patch_backend bad_be{};
  bad_be.struct_size = sizeof(bad_be);
  bad_be.kind = YUKIIHOOK_C_BACKEND_KERNEL;
  bad_be.patch_checked = dummy_patch;
  bad_be.pause_blocked_peers = dummy_pause;
  TEST_CHECK(yukiihook_c_set_backend(&bad_be) == YUKIIHOOK_C_INVALID_ARGUMENT);
  bad_be.pause_blocked_peers = nullptr;
  bad_be.resume_blocked_peers = dummy_resume;
  TEST_CHECK(yukiihook_c_set_backend(&bad_be) == YUKIIHOOK_C_INVALID_ARGUMENT);
  bad_be.kind = YUKIIHOOK_C_BACKEND_USERSPACE;
  bad_be.pause_blocked_peers = dummy_pause;
  TEST_CHECK(yukiihook_c_set_backend(&bad_be) == YUKIIHOOK_C_INVALID_ARGUMENT);
  bad_be.kind = YUKIIHOOK_C_BACKEND_AUTO;
  bad_be.patch_checked = nullptr;
  TEST_CHECK(yukiihook_c_set_backend(&bad_be) == YUKIIHOOK_C_INVALID_ARGUMENT);

  // V2-sized backend descriptors remain valid.
  yukiihook_c_patch_backend v2_be{};
  v2_be.struct_size =
      static_cast<uint32_t>(offsetof(yukiihook_c_patch_backend, pause_blocked_peers));
  v2_be.kind = YUKIIHOOK_C_BACKEND_KERNEL;
  v2_be.patch_checked = dummy_patch;
  TEST_CHECK(yukiihook_c_set_backend(&v2_be) == YUKIIHOOK_C_SUCCESS);
  TEST_CHECK(yukiihook_c_set_backend(nullptr) == YUKIIHOOK_C_SUCCESS);

  // Stack VMA classification contracts for external ptrace frames (P2-1).
  TEST_CHECK(yukiihook::quiesce_detail::is_verified_android_primary_stack_vma("[stack]"));
  TEST_CHECK(yukiihook::quiesce_detail::is_verified_android_primary_stack_vma("[stack:1234]"));
  TEST_CHECK(yukiihook::quiesce_detail::is_verified_android_primary_stack_vma(
      "[anon:stack_and_tls:1234]"));
  TEST_CHECK(!yukiihook::quiesce_detail::is_verified_android_primary_stack_vma(""));
  TEST_CHECK(!yukiihook::quiesce_detail::is_verified_android_primary_stack_vma(nullptr));
  TEST_CHECK(!yukiihook::quiesce_detail::is_verified_android_primary_stack_vma("[heap]"));
  TEST_CHECK(
      !yukiihook::quiesce_detail::is_verified_android_primary_stack_vma("[anon:signal stack]"));
  TEST_CHECK(
      !yukiihook::quiesce_detail::is_verified_android_primary_stack_vma("[anon:scudo:primary]"));
  TEST_CHECK(
      !yukiihook::quiesce_detail::is_verified_android_primary_stack_vma("[anon:libc_malloc]"));
  TEST_CHECK(yukiihook::quiesce_detail::is_known_non_primary_stack_vma("[heap]"));
  TEST_CHECK(yukiihook::quiesce_detail::is_known_non_primary_stack_vma("[anon:scudo:primary]"));
  TEST_CHECK(yukiihook::quiesce_detail::is_known_non_primary_stack_vma("[anon:libc_malloc]"));
  TEST_CHECK(yukiihook::quiesce_detail::is_known_non_primary_stack_vma("[anon:signal stack]"));
  TEST_CHECK(yukiihook::quiesce_detail::is_known_non_primary_stack_vma("[anon:altstack]"));
  TEST_CHECK(!yukiihook::quiesce_detail::is_known_non_primary_stack_vma("[stack]"));
  TEST_CHECK(
      !yukiihook::quiesce_detail::is_known_non_primary_stack_vma("[anon:stack_and_tls:1234]"));
  TEST_CHECK(!yukiihook::quiesce_detail::is_known_non_primary_stack_vma(""));
  TEST_CHECK(!yukiihook::quiesce_detail::is_known_non_primary_stack_vma(nullptr));

  // TLS OOM suppression must fail closed when a thread lacks a TLS override slot (P3-1).
  {
    yukiihook_c_patch_backend oom_be{};
    oom_be.struct_size = sizeof(oom_be);
    oom_be.kind = YUKIIHOOK_C_BACKEND_KERNEL;
    oom_be.patch_checked = dummy_patch;
    oom_be.pause_blocked_peers = dummy_pause;
    oom_be.resume_blocked_peers = dummy_resume;
    TEST_CHECK(yukiihook_c_set_backend(&oom_be) == YUKIIHOOK_C_SUCCESS);
    yukiihook::detail::adjust_peer_quiescer_oom_suppressed_for_test(1);
    std::atomic<bool> saw_valid_suppressed{true};
    std::thread t1([&]() {
      saw_valid_suppressed.store(yukiihook::detail::resolve_active_peer_quiescer().valid(),
                                 std::memory_order_release);
    });
    t1.join();
    TEST_CHECK(!saw_valid_suppressed.load(std::memory_order_acquire));
    yukiihook::detail::adjust_peer_quiescer_oom_suppressed_for_test(-1);
    std::atomic<bool> saw_valid_restored{false};
    std::thread t2([&]() {
      saw_valid_restored.store(yukiihook::detail::resolve_active_peer_quiescer().valid(),
                               std::memory_order_release);
    });
    t2.join();
    TEST_CHECK(saw_valid_restored.load(std::memory_order_acquire));
    TEST_CHECK(yukiihook_c_set_backend(nullptr) == YUKIIHOOK_C_SUCCESS);
  }

#if !YUKIIHOOK_TEST_TSAN
  // QEMU translates guest RT signals in host /proc/<pid>/status SigBlk.
  if (under_qemu) return;

  // Mock external quiescer returning a PC inside [guard_start, guard_end) must reject even with
  // relocs.
  struct ConflictCtx {
    std::atomic<uint32_t> pauses{0U};
    std::atomic<uint32_t> resumes{0U};
  } cctx;
  auto conflict_pause = [](const int32_t* tids, size_t count,
                           yukiihook_c_paused_peer_frame* out_frames, uint64_t* out_session,
                           void* user_data) -> int {
    auto* c = static_cast<ConflictCtx*>(user_data);
    c->pauses.fetch_add(1U, std::memory_order_relaxed);
    for (size_t i = 0U; i != count; ++i) {
      out_frames[i] = {};
      out_frames[i].tid = tids[i];
      out_frames[i].pc = 0x20004U;
    }
    *out_session = 77ULL;
    return YUKIIHOOK_C_SUCCESS;
  };
  auto conflict_resume = [](uint64_t session, void* user_data) {
    TEST_CHECK(session == 77ULL);
    static_cast<ConflictCtx*>(user_data)->resumes.fetch_add(1U, std::memory_order_relaxed);
  };
  yukiihook_c_patch_backend conflict_be{};
  conflict_be.struct_size = sizeof(conflict_be);
  conflict_be.kind = YUKIIHOOK_C_BACKEND_KERNEL;
  conflict_be.patch_checked = dummy_patch;
  conflict_be.user_data = &cctx;
  conflict_be.pause_blocked_peers = conflict_pause;
  conflict_be.resume_blocked_peers = conflict_resume;
  TEST_CHECK(yukiihook_c_set_backend(&conflict_be) == YUKIIHOOK_C_SUCCESS);

  std::atomic<pid_t> mtid{0};
  alignas(4) uint32_t stop_word = 0U;
  std::thread blocked_peer([&]() {
    uint64_t rt_mask = 0ULL;
    for (int s = SIGRTMIN; s <= SIGRTMAX; ++s) {
      if (s >= 1 && s <= 64) rt_mask |= (uint64_t{1} << static_cast<unsigned>(s - 1));
    }
    TEST_CHECK(syscall(__NR_rt_sigprocmask, SIG_BLOCK, &rt_mask, nullptr, sizeof(rt_mask)) == 0);
    mtid.store(yukiihook::raw_sys::sys_gettid(), std::memory_order_release);
    while (__atomic_load_n(&stop_word, __ATOMIC_ACQUIRE) == 0U) {
      yukiihook::raw_sys::sys_futex_wait_private(&stop_word, 0U);
    }
  });
  pid_t ptid = 0;
  while ((ptid = mtid.load(std::memory_order_acquire)) == 0) sched_yield();
  bool peer_sleeping = false;
  for (int i = 0; i < 200 && !peer_sleeping; ++i) {
    peer_sleeping = yukiihook::quiesce_detail::is_peer_sleeping_with_sig_blocked(ptid, SIGRTMIN);
    if (!peer_sleeping) usleep(1000);
  }
  TEST_CHECK(peer_sleeping);
  uint64_t pnd_before = 0ULL;
  TEST_CHECK(read_task_sig_pnd(ptid, &pnd_before));

  {
    const yukiihook::quiesce_detail::PcRelocEntry reloc{0x20004U, 0x30004U, 0U};
    yukiihook::QuiesceGuard g;
    TEST_CHECK(!g.acquire(0x20000U, 0x20010U, 0U, 0U, &reloc, 1U));
    TEST_CHECK(cctx.pauses.load() >= 1U && cctx.resumes.load() == cctx.pauses.load());
  }
  uint64_t pnd_after_mock = 0ULL;
  TEST_CHECK(read_task_sig_pnd(ptid, &pnd_after_mock) && pnd_after_mock == pnd_before);
  TEST_CHECK(yukiihook_c_set_backend(nullptr) == YUKIIHOOK_C_SUCCESS);

  // External peer paused inside quiesce_handler entry prologue must be treated as a race and
  // retried/rejected; resume_blocked_peers must observe phase == 2U (P1-1).
  {
    struct PrologueCtx {
      std::atomic<uint32_t> pauses{0U};
      std::atomic<uint32_t> resumes{0U};
      std::atomic<uint32_t> bad_phase{0U};
    } pctx;
    auto prologue_pause = [](const int32_t* tids, size_t count,
                             yukiihook_c_paused_peer_frame* out_frames, uint64_t* out_session,
                             void* user_data) -> int {
      static_cast<PrologueCtx*>(user_data)->pauses.fetch_add(1U, std::memory_order_relaxed);
      const uintptr_t hpc =
          reinterpret_cast<uintptr_t>(&yukiihook::quiesce_detail::quiesce_handler) + 4U;
      for (size_t i = 0U; i != count; ++i) {
        out_frames[i] = {};
        out_frames[i].tid = tids[i];
        out_frames[i].pc = hpc;
      }
      *out_session = 78ULL;
      return YUKIIHOOK_C_SUCCESS;
    };
    auto prologue_resume = [](uint64_t session, void* user_data) {
      TEST_CHECK(session == 78ULL);
      auto* c = static_cast<PrologueCtx*>(user_data);
      if (yukiihook::quiesce_detail::state().phase.load(std::memory_order_acquire) != 2U) {
        c->bad_phase.fetch_add(1U, std::memory_order_relaxed);
      }
      c->resumes.fetch_add(1U, std::memory_order_relaxed);
    };
    yukiihook_c_patch_backend prologue_be{};
    prologue_be.struct_size = sizeof(prologue_be);
    prologue_be.kind = YUKIIHOOK_C_BACKEND_KERNEL;
    prologue_be.patch_checked = dummy_patch;
    prologue_be.user_data = &pctx;
    prologue_be.pause_blocked_peers = prologue_pause;
    prologue_be.resume_blocked_peers = prologue_resume;
    TEST_CHECK(yukiihook_c_set_backend(&prologue_be) == YUKIIHOOK_C_SUCCESS);
    {
      yukiihook::QuiesceGuard g;
      TEST_CHECK(!g.acquire(0x10000U, 0x10008U));
    }
    TEST_CHECK(pctx.pauses.load() >= 1U && pctx.resumes.load() == pctx.pauses.load());
    TEST_CHECK(pctx.bad_phase.load() == 0U);
    TEST_CHECK(yukiihook_c_set_backend(nullptr) == YUKIIHOOK_C_SUCCESS);
  }

  // External peer with SP on a non-primary stack VMA must reject when ret_guard is active (P2-1).
  {
    void* heap_buf = std::malloc(4096U);
    void* named_map = nullptr;
    uintptr_t non_primary_sp = 0U;
    yukiihook::bounds_detail::ParsedVma vma{};
    if (heap_buf != nullptr &&
        yukiihook::bounds_detail::query_covering_vma(reinterpret_cast<uintptr_t>(heap_buf), &vma) &&
        yukiihook::quiesce_detail::is_known_non_primary_stack_vma(vma.path)) {
      non_primary_sp = reinterpret_cast<uintptr_t>(heap_buf) + 2048U;
    } else {
      named_map = mmap(nullptr, 4096U, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
      if (named_map != MAP_FAILED) {
        (void)prctl(0x53564d41, 0, reinterpret_cast<unsigned long>(named_map), 4096UL, "altstack");
        vma = {};
        if (yukiihook::bounds_detail::query_covering_vma(reinterpret_cast<uintptr_t>(named_map),
                                                         &vma) &&
            yukiihook::quiesce_detail::is_known_non_primary_stack_vma(vma.path)) {
          non_primary_sp = reinterpret_cast<uintptr_t>(named_map) + 2048U;
        }
      }
    }
    if (non_primary_sp != 0U) {
      struct AltSpCtx {
        uintptr_t sp;
        std::atomic<uint32_t> pauses{0U};
        std::atomic<uint32_t> resumes{0U};
      } actx{non_primary_sp};
      auto alt_pause = [](const int32_t* tids, size_t count,
                          yukiihook_c_paused_peer_frame* out_frames, uint64_t* out_session,
                          void* user_data) -> int {
        auto* c = static_cast<AltSpCtx*>(user_data);
        c->pauses.fetch_add(1U, std::memory_order_relaxed);
        for (size_t i = 0U; i != count; ++i) {
          out_frames[i] = {};
          out_frames[i].tid = tids[i];
          out_frames[i].pc = 0x1000U;
          out_frames[i].sp = c->sp;
        }
        *out_session = 79ULL;
        return YUKIIHOOK_C_SUCCESS;
      };
      auto alt_resume = [](uint64_t session, void* user_data) {
        TEST_CHECK(session == 79ULL);
        TEST_CHECK(yukiihook::quiesce_detail::state().phase.load(std::memory_order_acquire) == 2U);
        static_cast<AltSpCtx*>(user_data)->resumes.fetch_add(1U, std::memory_order_relaxed);
      };
      yukiihook_c_patch_backend alt_be{};
      alt_be.struct_size = sizeof(alt_be);
      alt_be.kind = YUKIIHOOK_C_BACKEND_KERNEL;
      alt_be.patch_checked = dummy_patch;
      alt_be.user_data = &actx;
      alt_be.pause_blocked_peers = alt_pause;
      alt_be.resume_blocked_peers = alt_resume;
      TEST_CHECK(yukiihook_c_set_backend(&alt_be) == YUKIIHOOK_C_SUCCESS);
      {
        yukiihook::QuiesceGuard g;
        TEST_CHECK(!g.acquire(0x10000U, 0x10008U, 0x40000U, 0x40010U));
      }
      {
        yukiihook::QuiesceGuard g;
        TEST_CHECK(g.acquire(0x10000U, 0x10008U));
      }
      TEST_CHECK(actx.pauses.load() >= 2U && actx.resumes.load() == actx.pauses.load());
      TEST_CHECK(yukiihook_c_set_backend(nullptr) == YUKIIHOOK_C_SUCCESS);
    }
    if (named_map != nullptr && named_map != MAP_FAILED) munmap(named_map, 4096U);
    std::free(heap_buf);
  }

  // External peer frames with pc == 0 (always) or sp == 0 (under active ret_guard) must fail
  // closed instead of being ignored.
  {
    struct ZeroFrameCtx {
      uintptr_t pc = 0U;
      uintptr_t sp = 0U;
      std::atomic<uint32_t> pauses{0U};
      std::atomic<uint32_t> resumes{0U};
    } zctx;
    auto zero_pause = [](const int32_t* tids, size_t count, yukiihook_c_paused_peer_frame* out,
                         uint64_t* out_session, void* user_data) -> int {
      auto* c = static_cast<ZeroFrameCtx*>(user_data);
      c->pauses.fetch_add(1U, std::memory_order_relaxed);
      for (size_t i = 0U; i != count; ++i) {
        out[i] = {};
        out[i].tid = tids[i];
        out[i].pc = c->pc;
        out[i].sp = c->sp;
      }
      *out_session = 88ULL;
      return YUKIIHOOK_C_SUCCESS;
    };
    auto zero_resume = [](uint64_t session, void* user_data) {
      TEST_CHECK(session == 88ULL);
      static_cast<ZeroFrameCtx*>(user_data)->resumes.fetch_add(1U, std::memory_order_relaxed);
    };
    yukiihook_c_patch_backend zero_be{};
    zero_be.struct_size = sizeof(zero_be);
    zero_be.kind = YUKIIHOOK_C_BACKEND_KERNEL;
    zero_be.patch_checked = dummy_patch;
    zero_be.user_data = &zctx;
    zero_be.pause_blocked_peers = zero_pause;
    zero_be.resume_blocked_peers = zero_resume;
    TEST_CHECK(yukiihook_c_set_backend(&zero_be) == YUKIIHOOK_C_SUCCESS);
    {
      zctx.pc = 0U;
      zctx.sp = 0x10000U;
      yukiihook::QuiesceGuard g;
      TEST_CHECK(!g.acquire(0x10000U, 0x10008U));
    }
    {
      zctx.pc = 0x1000U;
      zctx.sp = 0U;
      yukiihook::QuiesceGuard g;
      TEST_CHECK(!g.acquire(0x10000U, 0x10008U, 0x40000U, 0x40010U));
    }
    TEST_CHECK(zctx.pauses.load() >= 2U && zctx.resumes.load() == zctx.pauses.load());
    TEST_CHECK(yukiihook_c_set_backend(nullptr) == YUKIIHOOK_C_SUCCESS);
  }

  {
    ExtPtraceHelper helper;
    helper.start();
    yukiihook_c_patch_backend ext_be{};
    ext_be.struct_size = sizeof(ext_be);
    ext_be.kind = YUKIIHOOK_C_BACKEND_KERNEL;
    ext_be.patch_checked = dummy_patch;
    ext_be.user_data = &helper;
    ext_be.pause_blocked_peers = ExtPtraceHelper::pause_cb;
    ext_be.resume_blocked_peers = ExtPtraceHelper::resume_cb;
    TEST_CHECK(yukiihook_c_set_backend(&ext_be) == YUKIIHOOK_C_SUCCESS);

    {
      yukiihook::QuiesceGuard g;
      TEST_CHECK(g.acquire(0x10000U, 0x10008U));
      TEST_CHECK(helper.pause_calls.load() == 1U && helper.resume_calls.load() == 0U);
    }
    TEST_CHECK(helper.resume_calls.load() == 1U);

    const int expected_base = yh_ext_quiesce_target(5);
    yukiihook_c_hook* hook = nullptr;
    void* orig = nullptr;
    TEST_CHECK(yukiihook_c_hook_install(reinterpret_cast<void*>(&yh_ext_quiesce_target),
                                        reinterpret_cast<void*>(&yh_ext_quiesce_replacement),
                                        nullptr, &orig, &hook) == YUKIIHOOK_C_SUCCESS);
    g_ext_quiesce_orig = reinterpret_cast<ExtQuiesceFn>(orig);
    TEST_CHECK(yh_ext_quiesce_target(5) == expected_base + 1000);
    TEST_CHECK(yukiihook_c_hook_uninstall(hook, YUKIIHOOK_C_UNHOOK_RESTORE_BYTES) ==
               YUKIIHOOK_C_SUCCESS);
    TEST_CHECK(yh_ext_quiesce_target(5) == expected_base);

#if (defined(__aarch64__) || defined(__arm__)) && YUKIIHOOK_ENABLE_LISTENER
    // Verify forced retirement with an externally ptraced peer (uctx == nullptr) preserves live
    // listener shadow return frames instead of mis-unwinding with zeroed GPRs (P1-2).
    {
      struct ListenerState {
        std::atomic<uint32_t> enters{0U};
        std::atomic<uint32_t> leaves{0U};
      } lst;
      yukiihook_c_invocation_listener lcb{};
      lcb.struct_size = sizeof(lcb);
      lcb.on_enter = [](yukiihook_c_invocation_context* ctx) {
        static_cast<ListenerState*>(ctx->listener_user_data)
            ->enters.fetch_add(1U, std::memory_order_acq_rel);
      };
      lcb.on_leave = [](yukiihook_c_invocation_context* ctx) {
        static_cast<ListenerState*>(ctx->listener_user_data)
            ->leaves.fetch_add(1U, std::memory_order_acq_rel);
      };
      lcb.user_data = &lst;
      yukiihook_c_listener* lhandle = nullptr;
      TEST_CHECK(yukiihook_c_attach(reinterpret_cast<void*>(&yh_ext_quiesce_listener_target), &lcb,
                                    nullptr, &lhandle) == YUKIIHOOK_C_SUCCESS);
      std::atomic<pid_t> ltid{0};
      alignas(4) uint32_t lstop = 0U;
      std::atomic<int> lret{0};
      std::thread lpeer([&]() {
        lret.store(yh_ext_quiesce_listener_target(7, &ltid, &lstop), std::memory_order_release);
      });
      pid_t lptid = 0;
      while ((lptid = ltid.load(std::memory_order_acquire)) == 0) sched_yield();
      bool lsleep = false;
      for (int i = 0; i < 200 && !lsleep; ++i) {
        lsleep = yukiihook::quiesce_detail::is_peer_sleeping_with_sig_blocked(lptid, SIGRTMIN);
        if (!lsleep) usleep(1000);
      }
      TEST_CHECK(lsleep && lst.enters.load(std::memory_order_acquire) == 1U &&
                 lst.leaves.load(std::memory_order_acquire) == 0U);
      TEST_CHECK(yukiihook_c_detach(lhandle, YUKIIHOOK_C_UNHOOK_RESTORE_BYTES) ==
                 YUKIIHOOK_C_SUCCESS);
      yukiihook_c_drain_retired(1);
      __atomic_store_n(&lstop, 1U, __ATOMIC_RELEASE);
      yukiihook::raw_sys::sys_futex_wake_private(&lstop, 1);
      lpeer.join();
      TEST_CHECK(lret.load(std::memory_order_acquire) == 49 &&
                 lst.leaves.load(std::memory_order_acquire) == 1U);
      yukiihook_c_drain_retired(1);
    }
#endif

    uint64_t pnd_after_real = 0ULL;
    TEST_CHECK(read_task_sig_pnd(ptid, &pnd_after_real) && pnd_after_real == pnd_before);
    TEST_CHECK(helper.pause_calls.load() == helper.resume_calls.load());
    TEST_CHECK(yukiihook_c_set_backend(nullptr) == YUKIIHOOK_C_SUCCESS);
    helper.stop();
  }

  __atomic_store_n(&stop_word, 1U, __ATOMIC_RELEASE);
  yukiihook::raw_sys::sys_futex_wake_private(&stop_word, 1);
  blocked_peer.join();
  TEST_CHECK(wait_quiesce_idle());

  // Verify per-hook backend_override external quiescer scoping across transactions and
  // can_unhook_direct_now() on a dedicated all-RT-blocked peer.
  struct CleanCtx {
    std::atomic<uintptr_t> peer_sp{0U};
    std::atomic<uint32_t> pauses{0U};
    std::atomic<uint32_t> resumes{0U};
  } clean_ctx;
  auto clean_pause = [](const int32_t* tids, size_t count,
                        yukiihook_c_paused_peer_frame* out_frames, uint64_t* out_session,
                        void* user_data) -> int {
    auto* c = static_cast<CleanCtx*>(user_data);
    c->pauses.fetch_add(1U, std::memory_order_relaxed);
    const uintptr_t sp = c->peer_sp.load(std::memory_order_acquire);
    for (size_t i = 0U; i != count; ++i) {
      out_frames[i] = {};
      out_frames[i].tid = tids[i];
      out_frames[i].pc = 0x1000U;
      out_frames[i].sp = sp;
    }
    *out_session = 88ULL;
    return YUKIIHOOK_C_SUCCESS;
  };
  auto clean_resume = [](uint64_t session, void* user_data) {
    TEST_CHECK(session == 88ULL);
    TEST_CHECK(yukiihook::quiesce_detail::state().phase.load(std::memory_order_acquire) == 2U);
    static_cast<CleanCtx*>(user_data)->resumes.fetch_add(1U, std::memory_order_relaxed);
  };
  yukiihook_c_patch_backend clean_be{};
  clean_be.struct_size = sizeof(clean_be);
  clean_be.kind = YUKIIHOOK_C_BACKEND_KERNEL;
  clean_be.patch_checked = dummy_patch;
  clean_be.user_data = &clean_ctx;
  clean_be.pause_blocked_peers = clean_pause;
  clean_be.resume_blocked_peers = clean_resume;

  yukiihook_c_patch_backend userspace_be{};
  userspace_be.struct_size = sizeof(userspace_be);
  userspace_be.kind = YUKIIHOOK_C_BACKEND_USERSPACE;

  yukiihook_c_install_options opts_us{};
  opts_us.struct_size = sizeof(opts_us);
  opts_us.backend_override = &userspace_be;
  yukiihook_c_install_options opts_clean{};
  opts_clean.struct_size = sizeof(opts_clean);
  opts_clean.backend_override = &clean_be;

  std::atomic<pid_t> ov_tid{0};
  alignas(4) uint32_t ov_stop = 0U;
  std::thread override_peer([&]() {
    alignas(16) uintptr_t peer_stack_anchor = 0U;
    clean_ctx.peer_sp.store(reinterpret_cast<uintptr_t>(&peer_stack_anchor),
                            std::memory_order_release);
    uint64_t rt_mask = 0ULL;
    for (int s = SIGRTMIN; s <= SIGRTMAX; ++s) {
      if (s >= 1 && s <= 64) rt_mask |= (uint64_t{1} << static_cast<unsigned>(s - 1));
    }
    TEST_CHECK(syscall(__NR_rt_sigprocmask, SIG_BLOCK, &rt_mask, nullptr, sizeof(rt_mask)) == 0);
    ov_tid.store(yukiihook::raw_sys::sys_gettid(), std::memory_order_release);
    while (__atomic_load_n(&ov_stop, __ATOMIC_ACQUIRE) == 0U) {
      yukiihook::raw_sys::sys_futex_wait_private(&ov_stop, 0U);
    }
  });
  pid_t otid = 0;
  while ((otid = ov_tid.load(std::memory_order_acquire)) == 0) sched_yield();
  bool ov_sleeping = false;
  for (int i = 0; i < 200 && !ov_sleeping; ++i) {
    ov_sleeping = yukiihook::quiesce_detail::is_peer_sleeping_with_sig_blocked(otid, SIGRTMIN);
    if (!ov_sleeping) usleep(1000);
  }
  TEST_CHECK(ov_sleeping);

  // Global KERNEL+quiescer with per-hook USERSPACE override must not invoke the external quiescer.
  // Use fresh targets because Intel retains unknown publication state on custom-backend targets.
  TEST_CHECK(yukiihook_c_set_backend(&clean_be) == YUKIIHOOK_C_SUCCESS);
  {
    yukiihook_c_hook* h1 = nullptr;
    void* orig1 = nullptr;
    TEST_CHECK(yukiihook_c_begin_transaction() == YUKIIHOOK_C_SUCCESS);
    TEST_CHECK(yukiihook_c_hook_install(reinterpret_cast<void*>(&yh_ext_quiesce_target2),
                                        reinterpret_cast<void*>(&yh_ext_quiesce_replacement2),
                                        &opts_us, &orig1, &h1) == YUKIIHOOK_C_SUCCESS);
    TEST_CHECK(yukiihook_c_end_transaction() == YUKIIHOOK_C_CONCURRENT_UNSAFE);
    TEST_CHECK(clean_ctx.pauses.load() == 0U);
  }
  // Mixed transaction (global KERNEL+quiescer hook + USERSPACE override hook) must not invoke it.
  {
    yukiihook_c_hook* h1 = nullptr;
    yukiihook_c_hook* h2 = nullptr;
    void* orig1 = nullptr;
    void* orig2 = nullptr;
    TEST_CHECK(yukiihook_c_begin_transaction() == YUKIIHOOK_C_SUCCESS);
    TEST_CHECK(yukiihook_c_hook_install(reinterpret_cast<void*>(&yh_ext_quiesce_target2),
                                        reinterpret_cast<void*>(&yh_ext_quiesce_replacement2),
                                        nullptr, &orig1, &h1) == YUKIIHOOK_C_SUCCESS);
    TEST_CHECK(yukiihook_c_hook_install(reinterpret_cast<void*>(&yh_ext_quiesce_target3),
                                        reinterpret_cast<void*>(&yh_ext_quiesce_replacement3),
                                        &opts_us, &orig2, &h2) == YUKIIHOOK_C_SUCCESS);
    TEST_CHECK(yukiihook_c_end_transaction() == YUKIIHOOK_C_CONCURRENT_UNSAFE);
    TEST_CHECK(clean_ctx.pauses.load() == 0U);
  }
  // Global USERSPACE with per-hook KERNEL+quiescer override must use it for tx commit and
  // can_unhook_direct_now().
  TEST_CHECK(yukiihook_c_set_backend(nullptr) == YUKIIHOOK_C_SUCCESS);
  const int expected_base4 = yh_ext_quiesce_target4(5);
  {
    yukiihook_c_hook* hook = nullptr;
    void* orig = nullptr;
    TEST_CHECK(yukiihook_c_begin_transaction() == YUKIIHOOK_C_SUCCESS);
    TEST_CHECK(yukiihook_c_hook_install(reinterpret_cast<void*>(&yh_ext_quiesce_target4),
                                        reinterpret_cast<void*>(&yh_ext_quiesce_replacement4),
                                        &opts_clean, &orig, &hook) == YUKIIHOOK_C_SUCCESS);
    TEST_CHECK(yukiihook_c_end_transaction() == YUKIIHOOK_C_SUCCESS);
    TEST_CHECK(clean_ctx.pauses.load() >= 1U &&
               clean_ctx.resumes.load() == clean_ctx.pauses.load());
    g_ext_quiesce_orig4 = reinterpret_cast<ExtQuiesceFn>(orig);
    TEST_CHECK(yh_ext_quiesce_target4(5) == expected_base4 + 4000);
    const uint32_t pauses_before = clean_ctx.pauses.load();
    TEST_CHECK(yukiihook::detail::can_unhook_direct_now(hook));
    TEST_CHECK(clean_ctx.pauses.load() > pauses_before &&
               clean_ctx.resumes.load() == clean_ctx.pauses.load());
    TEST_CHECK(yukiihook_c_hook_uninstall(hook, YUKIIHOOK_C_UNHOOK_RESTORE_BYTES) ==
               YUKIIHOOK_C_SUCCESS);
    TEST_CHECK(yh_ext_quiesce_target4(5) == expected_base4);
    TEST_CHECK(clean_ctx.resumes.load() == clean_ctx.pauses.load());
  }

  __atomic_store_n(&ov_stop, 1U, __ATOMIC_RELEASE);
  yukiihook::raw_sys::sys_futex_wake_private(&ov_stop, 1);
  override_peer.join();
  TEST_CHECK(wait_quiesce_idle());
#else
  (void)under_qemu;
#endif
}

#if YUKIIHOOK_ARCH_X64 || YUKIIHOOK_ARCH_X86
constexpr int kIntelPcRegister =
#if YUKIIHOOK_ARCH_X64
    REG_RIP;
constexpr int kIntelSpRegister = REG_RSP;
#else
    REG_EIP;
constexpr int kIntelSpRegister = REG_ESP;
#endif
constexpr uint32_t kIntelStatusMask =
    0x00000cc5U;  // CF, PF, ZF, SF, DF, OF; AF is undefined by XOR.
constexpr uint32_t kIntelExpectedStatus = 0x45U;

bool equal_object_bytes(const void* left, const void* right, size_t size) {
  const auto* a = static_cast<const unsigned char*>(left);
  const auto* b = static_cast<const unsigned char*>(right);
  return std::equal(a, a + size, b);
}

void test_x86_pc_context() {
  ucontext_t uc{};
  uc.uc_mcontext.gregs[kIntelPcRegister] = 0x1001;
  uc.uc_mcontext.gregs[kIntelSpRegister] = 0x3003;
  uc.uc_mcontext.gregs[REG_EFL] = 0x0ad7;
  ucontext_t expected = uc;
  expected.uc_mcontext.gregs[kIntelPcRegister] = 0x2001;
  yukiihook::quiesce_detail::apply_pc_redirect(
      &uc, 0x2001U,
      yukiihook::quiesce_detail::kRelocClearIt | yukiihook::quiesce_detail::kRelocClearBtype);
  TEST_CHECK(equal_object_bytes(&uc, &expected, sizeof(uc)));

  const int saved_errno = errno;
  errno = EDOM;
  TEST_CHECK(yukiihook::raw_sys::raw_flush_icache_range(1U, 2U) && errno == EDOM);
  constexpr uint64_t kSentinel = 0x1122334455667788ULL;
  uint64_t shstk = kSentinel;
  const long status = yukiihook::raw_sys::raw_x64_shstk_status(&shstk);
  TEST_CHECK(status <= 0 && errno == EDOM &&
             (status == 0 || (yukiihook::raw_sys::is_syscall_error(status) && shstk == kSentinel)));
  TEST_CHECK(yukiihook::raw_sys::raw_x64_shstk_status(nullptr) == -EINVAL && errno == EDOM);
  errno = saved_errno;
}

#if !YUKIIHOOK_TEST_TSAN
std::atomic<uint32_t> g_intel_high_rt_hits{0U};
std::atomic<pid_t> g_intel_high_rt_tid{0};

void intel_high_rt_handler(int, siginfo_t*, void*) {
  g_intel_high_rt_tid.store(yukiihook::raw_sys::sys_gettid(), std::memory_order_relaxed);
  g_intel_high_rt_hits.fetch_add(1U, std::memory_order_release);
}

void test_x86_peer_signal_mask() {
  const int high_signal = SIGRTMAX;
  TEST_CHECK(high_signal > 32 && high_signal <= 64);
  const uint64_t high_bit = uint64_t{1} << static_cast<unsigned>(high_signal - 1);
  struct sigaction action{}, previous{};
  action.sa_sigaction = intel_high_rt_handler;
  action.sa_flags = SA_SIGINFO;
  sigemptyset(&action.sa_mask);
#if YUKIIHOOK_ARCH_X86
  uint64_t previous_action_mask = 0U;
  TEST_CHECK(
      yukiihook::raw_sys::sys_arm32_get_sigaction_mask64(high_signal, &previous_action_mask));
#endif
  TEST_CHECK(sigaction(high_signal, &action, &previous) == 0);
  g_intel_high_rt_hits.store(0U, std::memory_order_relaxed);
  g_intel_high_rt_tid.store(0, std::memory_order_relaxed);
  alignas(uint32_t) uint32_t stop = 0U;
  std::atomic<pid_t> peer_tid{0};
  uint64_t before = 0U, after = 0U;
  std::thread peer([&]() {
    uint64_t saved = 0U;
    TEST_CHECK(yukiihook::raw_sys::sys_sigprocmask64(SIG_UNBLOCK, &high_bit, &saved) &&
               yukiihook::raw_sys::sys_sigprocmask64(SIG_BLOCK, nullptr, &before));
    peer_tid.store(yukiihook::raw_sys::sys_gettid(), std::memory_order_release);
    while (__atomic_load_n(&stop, __ATOMIC_ACQUIRE) == 0U)
      yukiihook::raw_sys::sys_futex_wait_private(&stop, 0U);
    TEST_CHECK(yukiihook::raw_sys::sys_sigprocmask64(SIG_BLOCK, nullptr, &after) &&
               yukiihook::raw_sys::sys_sigprocmask64(SIG_SETMASK, &saved, nullptr));
  });
  while (peer_tid.load(std::memory_order_acquire) == 0) sched_yield();
  const pid_t tid = peer_tid.load(std::memory_order_acquire);
  {
    yukiihook::QuiesceGuard guard;
    TEST_CHECK(guard.acquire());
    const int installed_signal = yukiihook::quiesce_detail::state().installed_sig;
    uint64_t action_mask = 0U, required_mask = 0U;
#if YUKIIHOOK_ARCH_X86
    TEST_CHECK(yukiihook::raw_sys::sys_arm32_get_sigaction_mask64(installed_signal, &action_mask));
#else
    struct sigaction installed{};
    TEST_CHECK(sigaction(installed_signal, nullptr, &installed) == 0);
    std::memcpy(&action_mask, &installed.sa_mask, sizeof(action_mask));
#endif
    for (int sig = SIGRTMIN; sig <= SIGRTMAX; ++sig)
      required_mask |= uint64_t{1} << static_cast<unsigned>(sig - 1);
#if defined(__ANDROID__) && YUKIIHOOK_ARCH_X86
    required_mask |= 0xffffffff00000000ULL;
#endif
    bool blocked = false;
    for (unsigned tries = 0U; tries != 10000U && !blocked; ++tries) {
      blocked = yukiihook::quiesce_detail::is_peer_sleeping_with_sig_blocked(tid, high_signal);
      if (!blocked) yukiihook::raw_sys::sys_sched_yield();
    }
    TEST_CHECK((action_mask & required_mask) == required_mask && blocked &&
               yukiihook::raw_sys::raw_call6(__NR_tgkill, yukiihook::raw_sys::sys_getpid(), tid,
                                             high_signal) == 0);
    for (unsigned tries = 0U; tries != 64U; ++tries) yukiihook::raw_sys::sys_sched_yield();
    TEST_CHECK(g_intel_high_rt_hits.load(std::memory_order_acquire) == 0U);
    guard.release();
  }
  for (unsigned tries = 0U;
       tries != 2000U && g_intel_high_rt_hits.load(std::memory_order_acquire) == 0U; ++tries)
    usleep(1000);
  __atomic_store_n(&stop, 1U, __ATOMIC_RELEASE);
  yukiihook::raw_sys::sys_futex_wake_private(&stop, 1);
  peer.join();
  TEST_CHECK(g_intel_high_rt_hits.load(std::memory_order_acquire) == 1U &&
             g_intel_high_rt_tid.load(std::memory_order_relaxed) == tid && before == after &&
             (before & high_bit) == 0U && wait_quiesce_idle() &&
             sigaction(high_signal, &previous, nullptr) == 0);
#if YUKIIHOOK_ARCH_X86
  TEST_CHECK(
      yukiihook::raw_sys::sys_arm32_widen_sigaction_mask64(high_signal, previous_action_mask));
#endif
}

void test_x86_peer_pc_migration() {
  const size_t ps = yukiihook::raw_sys::page_size();
  void* page = yukiihook::raw_sys::sys_mmap(nullptr, ps, PROT_READ | PROT_WRITE,
                                            MAP_PRIVATE | MAP_ANONYMOUS, -1, 0U);
  TEST_CHECK(page != MAP_FAILED);
  auto* code = static_cast<uint8_t*>(page) + 16U;
#if YUKIIHOOK_ARCH_X64
  const uint8_t insns[] = {0xf3, 0x0f, 0x1e, 0xfa, 0xc7, 0x07, 1,    0,    0,    0,
                           0x31, 0xc0, 0xf9, 0x90, 0xe8, 2,    0,    0,    0,    0xc3,
                           0x90, 0xeb, 0xfe, 0xf3, 0x0f, 0x1e, 0xfa, 0x9c, 0x58, 0xc3};
  constexpr size_t kReturnOffset = 19U, kSpinOffset = 21U, kLandingOffset = 23U;
#else
  const uint8_t insns[] = {0xf3, 0x0f, 0x1e, 0xfb, 0x8b, 0x44, 0x24, 4,    0xc7, 0x00, 1, 0,
                           0,    0,    0x31, 0xc0, 0xf9, 0x90, 0xe8, 2,    0,    0,    0, 0xc3,
                           0x90, 0xeb, 0xfe, 0xf3, 0x0f, 0x1e, 0xfb, 0x9c, 0x58, 0xc3};
  constexpr size_t kReturnOffset = 23U, kSpinOffset = 25U, kLandingOffset = 27U;
#endif
  std::memcpy(code, insns, sizeof(insns));
  TEST_CHECK(
      yukiihook::raw_sys::sys_mprotect(page, ps, PROT_READ | PROT_EXEC) &&
      yukiihook::raw_sys::raw_flush_icache_range(
          reinterpret_cast<uintptr_t>(code), reinterpret_cast<uintptr_t>(code + sizeof(insns))));
  const uintptr_t spin = reinterpret_cast<uintptr_t>(code + kSpinOffset),
                  landing = reinterpret_cast<uintptr_t>(code + kLandingOffset),
                  return_pc = reinterpret_cast<uintptr_t>(code + kReturnOffset);
  const yukiihook::quiesce_detail::PcRelocEntry reloc{spin, landing, 0U},
      interior{spin + 1U, landing, 0U};
  alignas(uint32_t) volatile uint32_t ready = 0U;
  std::atomic<int> result{-1};
  std::atomic<pid_t> peer_tid{0};
  std::thread peer([&]() {
    peer_tid.store(yukiihook::raw_sys::sys_gettid(), std::memory_order_release);
    result.store(reinterpret_cast<int (*)(volatile uint32_t*)>(code)(&ready),
                 std::memory_order_release);
  });
  while (__atomic_load_n(&ready, __ATOMIC_ACQUIRE) == 0U) sched_yield();
  usleep(1000);
  {
    yukiihook::QuiesceGuard guard;
    TEST_CHECK(!guard.acquire(0U, 0U, return_pc, return_pc + 1U) &&
               !guard.acquire(spin, spin + 2U, 0U, 0U, &interior, 1U) &&
               guard.acquire(spin, spin + 2U, 0U, 0U, &reloc, 1U) &&
               guard.staged_migration_count() == 1U);
    bool observed = false;
    guard.for_each_paused_peer([&](pid_t tid, uintptr_t sp, uintptr_t pc, uintptr_t lr,
                                   const void* raw_uc, bool) noexcept {
      if (tid != peer_tid.load(std::memory_order_acquire)) return;
      const auto* uc = static_cast<const ucontext_t*>(raw_uc);
      TEST_CHECK(pc == spin && (pc & 1U) != 0U && sp != 0U && lr == 0U && uc != nullptr &&
                 static_cast<uintptr_t>(uc->uc_mcontext.gregs[kIntelPcRegister]) == pc &&
                 static_cast<uintptr_t>(uc->uc_mcontext.gregs[kIntelSpRegister]) == sp &&
                 yukiihook::raw_sys::raw_load_untagged_uptr(sp) == return_pc &&
                 (uc->uc_mcontext.gregs[REG_EFL] & kIntelStatusMask) == kIntelExpectedStatus);
      observed = true;
    });
    TEST_CHECK(observed);
    guard.release();
    TEST_CHECK(result.load(std::memory_order_acquire) == -1 &&
               guard.acquire(spin, spin + 2U, 0U, 0U, &reloc, 1U) &&
               guard.commit_migrations_for_range(spin + 1U, spin + 2U) == 0U &&
               guard.commit_migrations_for_range(spin, spin + 1U) == 1U &&
               guard.commit_migrations_for_range(spin, spin + 1U) == 0U);
    guard.release();
  }
  peer.join();
  TEST_CHECK((result.load(std::memory_order_acquire) & kIntelStatusMask) == kIntelExpectedStatus &&
             yukiihook::raw_sys::sys_munmap(page, ps) && wait_quiesce_idle());
}
#endif

void test_x86_ud2_dispatch() {
#if YUKIIHOOK_ENABLE_TRAP_FALLBACK
  const size_t ps = yukiihook::raw_sys::page_size();
  void* page = yukiihook::raw_sys::sys_mmap(nullptr, ps, PROT_READ | PROT_WRITE,
                                            MAP_PRIVATE | MAP_ANONYMOUS, -1, 0U);
  TEST_CHECK(page != MAP_FAILED);
  auto* code = static_cast<uint8_t*>(page) + 16U;
  uint8_t insns[] = {0xf3, 0x0f, 0x1e, 0xfa, 0x31, 0xc0, 0xf9, 0x0f, 0x0b, 0xb8, 0,    0,
                     0,    0,    0xc3, 0xf3, 0x0f, 0x1e, 0xfa, 0x9c, 0x58, 0xc3, 0x90, 0x90,
                     0xf3, 0x0f, 0x1e, 0xfa, 0xb8, 11,   0,    0,    0,    0xc3};
#if YUKIIHOOK_ARCH_X86
  insns[3] = insns[18] = insns[27] = 0xfb;
#endif
  std::memcpy(code, insns, sizeof(insns));
  TEST_CHECK(
      yukiihook::raw_sys::sys_mprotect(page, ps, PROT_READ | PROT_EXEC) &&
      yukiihook::raw_sys::raw_flush_icache_range(
          reinterpret_cast<uintptr_t>(code), reinterpret_cast<uintptr_t>(code + sizeof(insns))));
  const uintptr_t trap = reinterpret_cast<uintptr_t>(code + 7U),
                  flags_landing = reinterpret_cast<uintptr_t>(code + 15U),
                  value_landing = reinterpret_cast<uintptr_t>(code + 24U);
  uint64_t generation = 0ULL, replacement = 0ULL;
  TEST_CHECK(yukiihook::trap_dispatch::register_trap(trap, value_landing, true, &generation));
  yukiihook::trap_dispatch::commit_trap(trap, generation);
  const auto stub = reinterpret_cast<int (*)()>(code);
  ucontext_t uc{}, expected{};
  uc.uc_mcontext.gregs[kIntelPcRegister] = static_cast<greg_t>(trap);
  uc.uc_mcontext.gregs[kIntelSpRegister] = 0x3003;
  uc.uc_mcontext.gregs[REG_EFL] = 0x0ad7;
  expected = uc;
  expected.uc_mcontext.gregs[kIntelPcRegister] = static_cast<greg_t>(flags_landing);
  TEST_CHECK(stub() == 11 &&
             yukiihook::trap_dispatch::redirect_trap(trap, flags_landing, generation) &&
             (stub() & kIntelStatusMask) == kIntelExpectedStatus &&
             yukiihook::trap_dispatch::detail::try_handle_trap_sigill(SIGILL, nullptr, &uc) &&
             equal_object_bytes(&uc, &expected, sizeof(uc)));
  yukiihook::trap_dispatch::mark_trap_bypassed(trap, generation);
  TEST_CHECK(yukiihook::trap_dispatch::register_trap(trap, value_landing, false, &replacement) &&
             replacement != generation && stub() == 11);
  yukiihook::trap_dispatch::unregister_trap(trap, replacement, true);
  TEST_CHECK((stub() & kIntelStatusMask) == kIntelExpectedStatus);
  yukiihook::trap_dispatch::unregister_trap(trap, generation, false);
  yukiihook::trap_dispatch::drain_trap_tombstones(true, 0ULL);
  TEST_CHECK(yukiihook::trap_dispatch::trap_idle() &&
             yukiihook::trap_dispatch::trap_strictly_empty() &&
             yukiihook::raw_sys::sys_munmap(page, ps));
#else
  std::puts("SKIP Intel UD2 dispatch: trap fallback disabled");
#endif
}

__attribute__((noinline)) void install_and_retire_intel_bridge_probe(void* target,
                                                                     void* replacement) {
  yukiihook_c_hook* hook = nullptr;
  void* orig = nullptr;
  TEST_CHECK(yukiihook_c_hook_install(target, replacement, nullptr, &orig, &hook) ==
             YUKIIHOOK_C_SUCCESS);
  TEST_CHECK(orig != nullptr &&
             call_generated_entry(reinterpret_cast<int (*)(int)>(target), 5) == 105);
  TEST_CHECK(yukiihook_c_hook_uninstall(hook, YUKIIHOOK_C_UNHOOK_RESTORE_BYTES) ==
             YUKIIHOOK_C_SUCCESS);
  TEST_CHECK(call_generated_entry(reinterpret_cast<int (*)(int)>(target), 5) == 12);
}

__attribute__((noinline)) void drain_with_stale_intel_bridge_words() {
  using yukiihook::detail::engine_internal::intel_current_proxy_bridge_presence;
  using yukiihook::detail::engine_internal::IntelProxyBridgePresence;
#if YUKIIHOOK_ARCH_X64
  uintptr_t stale_words[2] = {
      reinterpret_cast<uintptr_t>(&yukiihook_proxy_dispatch_x64) + 16U,
      reinterpret_cast<uintptr_t>(&yukiihook_proxy_exit_x64) + 16U,
  };
#else
  uintptr_t stale_words[2] = {
      reinterpret_cast<uintptr_t>(&yukiihook_proxy_dispatch_x86) + 16U,
      reinterpret_cast<uintptr_t>(&yukiihook_proxy_exit_x86) + 16U,
  };
#endif
  __asm__ volatile("" : "+m"(stale_words));
  TEST_CHECK(intel_current_proxy_bridge_presence() == IntelProxyBridgePresence::kClear);
  yukiihook_c_drain_retired(1);
  __asm__ volatile("" : "+m"(stale_words));
}

void test_x86_stale_bridge_stack_reclaim() {
  const size_t ps = yukiihook::raw_sys::page_size();
  void* page = yukiihook::raw_sys::sys_mmap(nullptr, ps, PROT_READ | PROT_WRITE,
                                            MAP_PRIVATE | MAP_ANONYMOUS, -1, 0U);
  TEST_CHECK(page != MAP_FAILED);
  auto* code = static_cast<uint8_t*>(page) + 16U;
#if YUKIIHOOK_ARCH_X64
  const uint8_t insns[] = {0xf3, 0x0f, 0x1e, 0xfa, 0x90, 0x90, 0x90, 0x90,
                           0x90, 0x90, 0x90, 0x90, 0x8d, 0x47, 0x07, 0xc3};
#else
  const uint8_t insns[] = {0xf3, 0x0f, 0x1e, 0xfb, 0x90, 0x90, 0x90, 0x90,
                           0x8b, 0x44, 0x24, 0x04, 0x83, 0xc0, 0x07, 0xc3};
#endif
  std::memcpy(code, insns, sizeof(insns));
  TEST_CHECK(
      yukiihook::raw_sys::sys_mprotect(page, ps, PROT_READ | PROT_EXEC) &&
      yukiihook::raw_sys::raw_flush_icache_range(
          reinterpret_cast<uintptr_t>(code), reinterpret_cast<uintptr_t>(code + sizeof(insns))));
  TEST_CHECK(call_generated_entry(reinterpret_cast<int (*)(int)>(code), 5) == 12);
  int (*const replacement)(int) = +[](int value) -> int { return value + 100; };
  install_and_retire_intel_bridge_probe(
      code, reinterpret_cast<void*>(reinterpret_cast<uintptr_t>(replacement)));
#if YUKIIHOOK_ARCH_X64
  TEST_CHECK(!yukiihook::detail::engine_internal::x64_inline_retired_idle());
#else
  TEST_CHECK(!yukiihook::detail::engine_internal::x86_inline_retired_idle());
#endif
  drain_with_stale_intel_bridge_words();
#if YUKIIHOOK_ARCH_X64
  TEST_CHECK(yukiihook::detail::engine_internal::x64_inline_retired_idle());
#else
  TEST_CHECK(yukiihook::detail::engine_internal::x86_inline_retired_idle());
#endif
  TEST_CHECK(yukiihook::raw_sys::sys_munmap(page, ps));
}

void test_x86_hook_runtime([[maybe_unused]] bool under_qemu) {
  test_x86_pc_context();
#if YUKIIHOOK_TEST_TSAN
  {
    std::fflush(nullptr);
    const pid_t child = fork();
    TEST_CHECK(child >= 0);
    if (child == 0) {
      yukiihook_test_reexec_self("runtime_tests", "--intel-stale-bridge-reclaim", nullptr);
    }
    int status = 0;
    TEST_CHECK(waitpid(child, &status, 0) == child && WIFEXITED(status) &&
               WEXITSTATUS(status) == 0);
  }
#else
  test_x86_stale_bridge_stack_reclaim();
#endif
#if !YUKIIHOOK_TEST_TSAN
  if (!under_qemu) {
    test_x86_peer_signal_mask();
    test_x86_peer_pc_migration();
  } else {
    std::puts("SKIP Intel peer migration under QEMU linux-user");
  }
#else
  std::puts("SKIP Intel peer migration under ThreadSanitizer");
#endif
  test_x86_ud2_dispatch();
}
#endif

void test_quiesce([[maybe_unused]] bool under_qemu) {
  {
    auto& st = yukiihook::quiesce_detail::state();
    yukiihook::arena::LockGuard<yukiihook::arena::InternalMutex> lk(st.mutex);
    TEST_CHECK(yukiihook::quiesce_detail::ensure_paused_capacity_locked(st, 1024U) &&
               st.dyn_paused != nullptr && st.dyn_paused_cap >= 1024U);
    yukiihook::quiesce_detail::release_dynamic_paused_locked(st);
    TEST_CHECK(st.dyn_paused == nullptr);
  }
  {
    yukiihook::quiesce_detail::PendingMigrationBuffer buf;
    for (uint32_t i = 0U; i < 200U; ++i) {
      TEST_CHECK(buf.push({i, static_cast<uintptr_t>(0x10000U + i * 4U),
                           yukiihook::quiesce_detail::kRelocClearBtype}));
    }
    TEST_CHECK(buf.count == 200U && buf.mapped != nullptr);
  }

#if defined(__aarch64__)
  {
    ucontext_t uc{};
    uc.uc_mcontext.pc = 0x1000ULL;
    uc.uc_mcontext.pstate = 0x00000c00ULL;
    yukiihook::quiesce_detail::apply_pc_redirect(&uc, 0x2000U,
                                                 yukiihook::quiesce_detail::kRelocClearBtype);
    TEST_CHECK(uc.uc_mcontext.pc == 0x2000ULL && (uc.uc_mcontext.pstate & 0x00000c00ULL) == 0ULL);
  }
#elif defined(__arm__)
  {
    ucontext_t uc{};
    uc.uc_mcontext.arm_pc = 0x1000UL;
    uc.uc_mcontext.arm_cpsr = 0x0600fc00UL;
    yukiihook::quiesce_detail::apply_pc_redirect(&uc, 0x2001U,
                                                 yukiihook::quiesce_detail::kRelocClearIt);
    TEST_CHECK(uc.uc_mcontext.arm_pc == 0x2000UL &&
               (uc.uc_mcontext.arm_cpsr & (1UL << 5U)) != 0UL &&
               (uc.uc_mcontext.arm_cpsr & 0x0600fc00UL) == 0UL);
  }
#endif

#if (defined(__aarch64__) || defined(__arm__)) && !YUKIIHOOK_TEST_TSAN
  if (!under_qemu) {
    const size_t ps = yukiihook::raw_sys::page_size();
    void* page = yukiihook::raw_sys::sys_mmap(nullptr, ps, PROT_READ | PROT_WRITE,
                                              MAP_PRIVATE | MAP_ANONYMOUS, -1, 0U);
    TEST_CHECK(page != MAP_FAILED);
    auto* code = static_cast<uint8_t*>(page);
#if defined(__aarch64__)
    const uint32_t insns[8] = {0x52800022U, 0xb9000002U, 0xb9400023U, 0x34ffffe3U,
                               0x52800000U, 0xd65f03c0U, 0x528009a0U, 0xd65f03c0U};
    std::memcpy(code, insns, sizeof(insns));
    const uintptr_t spin_pc = reinterpret_cast<uintptr_t>(code + 8U);
    const uintptr_t spin_end = reinterpret_cast<uintptr_t>(code + 16U);
    const uintptr_t migrate_pc = reinterpret_cast<uintptr_t>(code + 24U);
    const yukiihook::quiesce_detail::PcRelocEntry relocs[2] = {
        {spin_pc, migrate_pc, yukiihook::quiesce_detail::kRelocClearBtype},
        {spin_pc + 4U, migrate_pc, yukiihook::quiesce_detail::kRelocClearBtype}};
#else
    const uint32_t insns[9] = {0xe3a02001U, 0xe5802000U, 0xe5913000U, 0xe3530000U, 0x0afffffcU,
                               0xe3a00000U, 0xe12fff1eU, 0xe3a0004dU, 0xe12fff1eU};
    std::memcpy(code, insns, sizeof(insns));
    const uintptr_t spin_pc = reinterpret_cast<uintptr_t>(code + 8U);
    const uintptr_t spin_end = reinterpret_cast<uintptr_t>(code + 20U);
    const uintptr_t migrate_pc = reinterpret_cast<uintptr_t>(code + 28U);
    const yukiihook::quiesce_detail::PcRelocEntry relocs[3] = {
        {spin_pc, migrate_pc, 0U}, {spin_pc + 4U, migrate_pc, 0U}, {spin_pc + 8U, migrate_pc, 0U}};
#endif
    TEST_CHECK(yukiihook::raw_sys::sys_mprotect(page, ps, PROT_READ | PROT_EXEC));
    __builtin___clear_cache(reinterpret_cast<char*>(code), reinterpret_cast<char*>(code + 64U));

    using StubFn = int (*)(volatile uint32_t*, volatile uint32_t*);
    volatile uint32_t ready = 0U, stop = 0U;
    std::atomic<int> result{-1};
    std::thread peer([&]() {
      result.store(reinterpret_cast<StubFn>(page)(&ready, &stop), std::memory_order_release);
    });
    while (__atomic_load_n(&ready, __ATOMIC_ACQUIRE) == 0U) sched_yield();
    usleep(5000);
    {
      yukiihook::QuiesceGuard g;
      TEST_CHECK(g.acquire(spin_pc, spin_end, 0U, 0U, relocs, sizeof(relocs) / sizeof(relocs[0])) &&
                 g.staged_migration_count() >= 1U);
      g.release();
    }
    TEST_CHECK(result.load(std::memory_order_acquire) == -1);
    {
      yukiihook::QuiesceGuard g;
      TEST_CHECK(g.acquire(spin_pc, spin_end, 0U, 0U, relocs, sizeof(relocs) / sizeof(relocs[0])) &&
                 g.commit_migrations() >= 1U);
      g.release();
    }
    peer.join();
    TEST_CHECK(result.load(std::memory_order_acquire) == 77 &&
               yukiihook::raw_sys::sys_munmap(page, ps) && wait_quiesce_idle());
  }
#endif
  yukiihook::set_pauth_lr_override_for_test(1);
  TEST_CHECK(yukiihook::process_pauth_lr_enabled());
  yukiihook::set_pauth_lr_override_for_test(-1);
}

void test_pool_inline_storage() {
  using Pool = yukiihook::SlotPool<64, 13>;
  static_assert(yukiihook::SlotPool<64, 4>::pool_config().head_page_cap == 4U &&
                Pool::pool_config().head_page_cap == (YUKIIHOOK_PROFILE_LITE ? 8U : 13U) &&
                Pool::pool_config().inline_retired_cap == (YUKIIHOOK_PROFILE_LITE ? 32U : 256U));
  Pool pools[2];
  const auto& config = Pool::pool_config();
  for (Pool& pool : pools) {
    auto& core = *pool.core_ptr();
    const auto* pages = config.head_pages(core);
    auto* retired = config.inline_retired(core);
    const uintptr_t begin = reinterpret_cast<uintptr_t>(&pool), end = begin + sizeof(pool),
                    pages_begin = reinterpret_cast<uintptr_t>(pages),
                    retired_begin = reinterpret_cast<uintptr_t>(retired);
    const size_t pages_bytes = config.head_page_cap * sizeof(*pages),
                 retired_bytes = config.inline_retired_cap * sizeof(*retired);
    TEST_CHECK(pages_begin >= begin && pages_begin <= end && pages_bytes <= end - pages_begin &&
               retired_begin >= begin && retired_begin <= end &&
               retired_bytes <= end - retired_begin &&
               (pages_begin + pages_bytes <= retired_begin ||
                retired_begin + retired_bytes <= pages_begin) &&
               pages[config.head_page_cap - 1U].generation == 0U &&
               retired[config.inline_retired_cap - 1U].generation == 0U);
    retired[config.inline_retired_cap - 1U].generation = 7U;
  }
}

void test_checked_pool_release() {
  using Result = yukiihook::SlotReleaseResult;
  using Pool = yukiihook::SlotPool<512U, 3U>;
  Pool pool;
  const size_t page_size = yukiihook::raw_sys::page_size();
  const auto first_slot = [page_size](uintptr_t address) noexcept {
    return address % page_size == 0U;
  };
  auto a = pool.alloc_any(PROT_READ | PROT_EXEC, first_slot),
       b = pool.alloc_any(PROT_READ | PROT_EXEC, first_slot),
       c = pool.alloc_any(PROT_READ | PROT_EXEC, first_slot);
  TEST_CHECK(a && b && c && a.is_pooled() && b.is_pooled() && c.is_pooled() &&
             a.page_base() != b.page_base() && a.page_base() != c.page_base() &&
             b.page_base() != c.page_base());
  bool ap = false, bp = false, cp = false;
  uint64_t ag = 0U, bg = 0U, cg = 0U;
  void *const aa = a.release(&ap, &ag), *const ba = b.release(&bp, &bg),
              *const ca = c.release(&cp, &cg);
  const uint64_t wrong_gen = bg == UINT64_MAX ? bg - 1U : bg + 1U;
  TEST_CHECK(ap && bp && cp && ag != 0U && bg != 0U && cg != 0U &&
             pool.release_slot_expected_checked(nullptr, true, ag) == Result::kNoLongerOwned &&
             pool.release_slot_expected_checked(ba, bp, 0U) == Result::kRetained &&
             pool.release_slot_expected_checked(static_cast<uint8_t*>(ba) + 1U, bp, bg) ==
                 Result::kRetained &&
             pool.release_slot_expected_checked(ba, bp, wrong_gen) == Result::kNoLongerOwned &&
             pool.query_slot_generation(ba) == bg);
  pool.retire_slot_expected(aa, ap, ag, true, 0U);
  TEST_CHECK(pool.query_slot_generation(aa) == ag &&
             pool.release_slot_expected_checked(ba, bp, bg) == Result::kConsumed &&
             pool.query_slot_generation(aa) == ag &&
             pool.release_slot_expected_checked(ba, bp, bg) == Result::kNoLongerOwned);
  pool.release_slot_expected(ca, cp, cg);
  pool.release_slot_expected(aa, ap, ag);
  void* mapping = yukiihook::raw_sys::sys_mmap(nullptr, page_size, PROT_READ | PROT_WRITE,
                                               MAP_PRIVATE | MAP_ANONYMOUS, -1, 0U);
  TEST_CHECK(pool.query_slot_generation(aa) == 0U && pool.query_slot_generation(ca) == 0U &&
             pool.release_slot_expected_checked(ca, cp, cg) == Result::kNoLongerOwned &&
             mapping != MAP_FAILED);
  *static_cast<volatile uint8_t*>(mapping) = 0xa5U;
  TEST_CHECK(pool.release_slot_expected_checked(static_cast<uint8_t*>(mapping) + 1U, false, 0U) ==
                 Result::kRetained &&
             *static_cast<volatile uint8_t*>(mapping) == 0xa5U &&
             pool.release_slot_expected_checked(mapping, false, 0U) == Result::kConsumed);
}

void test_unpooled_slot_pool_fallback() {
  using Pool = yukiihook::SlotPool<64U, 1U>;
  Pool pool;
  const size_t ps = yukiihook::raw_sys::page_size();
  auto s1 = pool.alloc_any(PROT_READ | PROT_EXEC, [](uintptr_t) noexcept { return true; }, true);
  TEST_CHECK(static_cast<bool>(s1) && s1.is_pooled());
  const uintptr_t p1 = reinterpret_cast<uintptr_t>(s1.page_base());
  yukiihook::arena::lock_for_fork_prepare();
  auto s2 = pool.alloc_any(
      PROT_READ | PROT_EXEC, [p1, ps](uintptr_t a) noexcept { return a < p1 || a >= p1 + ps; },
      true);
  yukiihook::arena::unlock_after_fork_parent();
  const uint8_t stub[16]{0xc3, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90,
                         0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90};
  TEST_CHECK(
      static_cast<bool>(s2) && !s2.is_pooled() &&
      pool.commit_slot(s2, stub, sizeof(stub), nullptr, yukiihook::PoolCommitMode::kImmediate));
  bool p2 = true, p1b = false;
  uint64_t g2 = 0U, g1 = 0U;
  void* a2 = s2.release(&p2, &g2);
  const uintptr_t uaddr = reinterpret_cast<uintptr_t>(a2);
  size_t mapped_hits = 0U;
  const bool enum_ok =
      pool.try_enumerate_mappings(1U, 2U, [&](const yukiihook_c_owned_mapping& rec) noexcept {
        if (uaddr >= rec.base && uaddr - rec.base < rec.size) ++mapped_hits;
      });
  TEST_CHECK(a2 != nullptr && !p2 && g2 != 0U && pool.query_slot_generation(a2) == g2 &&
             pool.contains_address(uaddr, 1U) && enum_ok && mapped_hits != 0U);
  pool.retire_slot_expected(a2, false, g2, true, 0U);
  void* a1 = s1.release(&p1b, &g1);
  TEST_CHECK(pool.query_slot_generation(a2) == g2 &&
             pool.release_slot_expected_checked(a2, false, g2) ==
                 yukiihook::SlotReleaseResult::kConsumed &&
             pool.query_slot_generation(a2) == 0U && !pool.contains_address(uaddr, 1U) &&
             pool.release_slot_expected_checked(a1, p1b, g1) ==
                 yukiihook::SlotReleaseResult::kConsumed &&
             pool.active_page_count() == 0U && pool.query_slot_generation(a1) == 0U);
#if !YUKIIHOOK_TEST_TSAN
  // Checked release has already consumed both mappings. A stale retirement
  // receipt must not require a peer to acknowledge a management signal.
  std::atomic<bool> ready{false}, stop{false};
  std::thread blocked_peer([&]() {
    sigset_t blocked{};
    sigfillset(&blocked);
    TEST_CHECK(pthread_sigmask(SIG_BLOCK, &blocked, nullptr) == 0);
    ready.store(true, std::memory_order_release);
    while (!stop.load(std::memory_order_acquire)) usleep(1000);
  });
  while (!ready.load(std::memory_order_acquire)) usleep(1000);
  const bool idle_without_peer = pool.idle();
  stop.store(true, std::memory_order_release);
  blocked_peer.join();
  TEST_CHECK(idle_without_peer && pool.strictly_empty());
#endif
}

void test_pool_caves_deflector_and_trap(bool under_qemu) {
  yukiihook::alloc_detail::BorrowedRegionRegistry reg{};
  TEST_CHECK(reg.idle() && reg.try_claim(0x500000U, 0x500100U) &&
             !reg.try_claim(0x500080U, 0x500180U) && reg.try_claim(0x500100U, 0x500180U));
  reg.release_in_range(0x500000U, 0x500200U);
  using yukiihook::alloc_detail::classify_dead_init_symbol;
  using yukiihook::alloc_detail::DeadInitKind;
  TEST_CHECK(reg.idle() &&
             classify_dead_init_symbol("__dl___linker_init") == DeadInitKind::kLinkerBootstrap &&
             classify_dead_init_symbol("__dl___linker_init.cold") == DeadInitKind::kNone);

  {
    constexpr size_t kSegSize = 262144U;
    constexpr uint32_t kSegLo = 0x10000000U, kSymLo = kSegLo + 0x20000U, kSymHi = kSymLo + 0x200U;
    auto* seg = static_cast<uint8_t*>(std::calloc(1U, kSegSize));
    TEST_CHECK(seg != nullptr);
    auto reset_seg = [&]() {
      for (size_t i = 0U; i < kSegSize; i += 2U) write_le16(seg + i, 0xbf00U);
    };
    auto has_ref = [&]() {
      return yukiihook::alloc_detail::arm32_buffer_has_external_ref_to_cave(
          seg, kSegSize, kSegLo, kSymLo, kSymHi, kSymLo + 0x20U, kSymHi - 0x20U);
    };
    reset_seg();
    TEST_CHECK(!has_ref());
    write_le16(seg, 0xf020U), write_le16(seg + 2U, 0xb80eU);
    TEST_CHECK(has_ref());
    reset_seg(), write_le32(seg, 0xeb008006U);
    TEST_CHECK(has_ref());
    reset_seg(), write_le16(seg + (kSymLo - kSegLo), 0xe00eU);
    TEST_CHECK(!has_ref());
    std::free(seg);
  }
#if defined(__arm__)
  TEST_CHECK(yukiihook::arm32_deflector::idle());
  const size_t kDeflRoutes = under_qemu ? 200U : 300U;
  for (size_t i = 0U; i != kDeflRoutes; ++i)
    TEST_CHECK(yukiihook::arm32_deflector::register_route(
        yukiihook::arm32_deflector::make_return_key(0x08000000U + i * 8U), 0x09000001U + i * 16U,
        0U));
  for (size_t i = 1U; i < kDeflRoutes; i += 2U)
    yukiihook::arm32_deflector::retire_route(
        yukiihook::arm32_deflector::make_return_key(0x08000000U + i * 8U), true);
  for (size_t i = 0U; i < kDeflRoutes; i += 2U) {
    const uintptr_t rkey = yukiihook::arm32_deflector::make_return_key(0x08000000U + i * 8U);
    TEST_CHECK(yukiihook::arm32_deflector::lookup_route_exact(rkey) == 0x09000001U + i * 16U);
    yukiihook::arm32_deflector::retire_route(rkey, false);
  }
  yukiihook::arm32_deflector::drain_retired(true, true);
  uint64_t gen1 = 0ULL, gen2 = 0ULL;
  const uintptr_t rkey = yukiihook::arm32_deflector::make_return_key(0x0c000000U);
  TEST_CHECK(yukiihook::arm32_deflector::register_route(rkey, 0x0d000001U, 0U, &gen1) &&
             yukiihook::arm32_deflector::register_route(rkey, 0x0e000001U, 0U, &gen2));
  yukiihook::arm32_deflector::release_route_immediate(rkey, gen1, true);
  TEST_CHECK(yukiihook::arm32_deflector::lookup_route_exact(rkey) == 0x0e000001U);
  yukiihook::arm32_deflector::release_route_immediate(rkey, gen2, true);
  yukiihook::arm32_deflector::drain_retired(true, true);
  TEST_CHECK(yukiihook::arm32_deflector::idle() && yukiihook::arm32_deflector::strictly_empty());
#endif

#if YUKIIHOOK_ENABLE_TRAP_FALLBACK
  uint64_t tg1 = 0ULL, tg2 = 0ULL, tg3 = 0ULL;
  TEST_CHECK(yukiihook::trap_dispatch::trap_idle() &&
             yukiihook::trap_dispatch::register_trap(0x55559000U, 0x22220000U, false, &tg1));
  yukiihook::trap_dispatch::commit_trap(0x55559000U, tg1);
  yukiihook::trap_dispatch::mark_trap_bypassed(0x55559000U, tg1);
  TEST_CHECK(yukiihook::trap_dispatch::register_trap(0x55559000U, 0x33330000U, false, &tg2));
  yukiihook::trap_dispatch::commit_trap(0x55559000U, tg2);
  yukiihook::trap_dispatch::mark_trap_bypassed(0x55559000U, tg2);
  TEST_CHECK(yukiihook::trap_dispatch::register_trap(0x55559000U, 0x44440000U, false, &tg3));
  yukiihook::trap_dispatch::unregister_trap(0x55559000U, tg3, true);
  yukiihook::trap_dispatch::unregister_trap(0x55559000U, tg2, false);
  yukiihook::trap_dispatch::unregister_trap(0x55559000U, tg1, false);
  yukiihook::trap_dispatch::drain_trap_tombstones(true, 0ULL);
  TEST_CHECK(yukiihook::trap_dispatch::trap_idle() &&
             yukiihook::trap_dispatch::trap_strictly_empty());
#else
  uint64_t tg_disabled = 0ULL;
  TEST_CHECK(
      !yukiihook::trap_dispatch::register_trap(0x55559000U, 0x22220000U, false, &tg_disabled) &&
      yukiihook::trap_dispatch::trap_idle() && yukiihook::trap_dispatch::trap_strictly_empty());
#endif

  yukiihook::drain_all_retired(true);
  yukiihook_c_pool_policy anon_pol{};
  anon_pol.struct_size = sizeof(anon_pol);
  anon_pol.mapping_mode = YUKIIHOOK_C_POOL_MAP_ANONYMOUS_ONLY;
  TEST_CHECK(yukiihook::pools_idle() &&
             yukiihook::set_pool_policy_internal(&anon_pol) == YUKIIHOOK_C_SUCCESS);

  const pid_t self_tid = yukiihook::raw_sys::sys_gettid();
  const uint8_t dummy_code[16] = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16};
  yukiihook::TrampolineSlot tx_slots[6];
  for (auto& s : tx_slots) {
    s = yukiihook::trampoline_pool().alloc_any(
        PROT_READ | PROT_EXEC, [](uintptr_t) { return true; }, true, self_tid);
    TEST_CHECK(static_cast<bool>(s) &&
               yukiihook::trampoline_pool().commit_slot(s, dummy_code, sizeof(dummy_code), nullptr,
                                                        yukiihook::PoolCommitMode::kDeferToTx));
  }
  const size_t ps = yukiihook::raw_sys::page_size();
  const uintptr_t main_page = reinterpret_cast<uintptr_t>(tx_slots[0].get()) & ~(ps - 1U);
  bool isolated = false;
  std::thread([&]() {
    if (auto s = yukiihook::trampoline_pool().alloc_any(
            PROT_READ | PROT_EXEC, [](uintptr_t) { return true; }, true, 0))
      isolated = ((reinterpret_cast<uintptr_t>(s.get()) & ~(ps - 1U)) != main_page);
  }).join();
  TEST_CHECK(yukiihook::trampoline_pool().active_page_count() == 1U && isolated &&
             yukiihook::finalize_all_tx_pool_pages(self_tid));

  if (!under_qemu) {
    std::atomic<bool> ready{false}, stop{false};
    std::thread bg([&]() {
      ready.store(true, std::memory_order_release);
      while (!stop.load(std::memory_order_acquire)) usleep(1000);
    });
    while (!ready.load(std::memory_order_acquire)) sched_yield();
    auto mt_slot = yukiihook::trampoline_pool().alloc_any(
        PROT_READ | PROT_EXEC, [](uintptr_t) { return true; }, true, 0);
    TEST_CHECK(static_cast<bool>(mt_slot) &&
               (reinterpret_cast<uintptr_t>(mt_slot.get()) & ~(ps - 1U)) == main_page &&
               yukiihook::trampoline_pool().commit_slot(mt_slot, dummy_code, sizeof(dummy_code),
                                                        nullptr,
                                                        yukiihook::PoolCommitMode::kImmediate));
    mt_slot.reset(), stop.store(true, std::memory_order_release), bg.join();
  }
  for (auto& s : tx_slots) s.reset();
  TEST_CHECK(yukiihook::set_pool_policy_internal(nullptr) == YUKIIHOOK_C_SUCCESS);
  yukiihook::drain_all_retired(true);
  TEST_CHECK(yukiihook::pools_idle());
}

#if defined(__linux__)
__attribute__((noinline)) void clobber_vma_name_stack() noexcept {
  volatile uint8_t trash[4096];
  for (size_t i = 0U; i != sizeof(trash); ++i) {
    trash[i] = (i & 7U) == 0U ? static_cast<uint8_t>('\n') : static_cast<uint8_t>(0xffU);
  }
  asm volatile("" : : "r"(trash) : "memory");
}

void test_pool_anon_vma_name_stability() {
  yukiihook::drain_all_retired(true);
  TEST_CHECK(yukiihook::pools_idle());
  const size_t ps = yukiihook::raw_sys::page_size();
  bool kernel_names_anon_vma = false;
  void* probe = mmap(nullptr, ps, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  TEST_CHECK(probe != MAP_FAILED);
  if (prctl(PR_SET_VMA, PR_SET_VMA_ANON_NAME, reinterpret_cast<uintptr_t>(probe), ps,
            reinterpret_cast<uintptr_t>("yh_name_probe")) == 0) {
    yukiihook::bounds_detail::ParsedVma pvma{};
    kernel_names_anon_vma =
        yukiihook::bounds_detail::query_covering_vma(reinterpret_cast<uintptr_t>(probe), &pvma) &&
        std::strcmp(pvma.path, "[anon:yh_name_probe]") == 0;
  }
  TEST_CHECK(munmap(probe, ps) == 0);
  auto make_pol = [](const char* name) {
    yukiihook_c_pool_policy pol{};
    pol.struct_size = sizeof(pol);
    pol.mapping_mode = YUKIIHOOK_C_POOL_MAP_ANONYMOUS_ONLY;
    pol.name_vmas = 1U;
    std::snprintf(pol.vma_name, sizeof(pol.vma_name), "%s", name);
    return pol;
  };
  const auto pol = make_pol("yh_pool_stable"), other_pol = make_pol("yh_pool_other");
  TEST_CHECK(yukiihook::set_pool_policy_internal(&pol) == YUKIIHOOK_C_SUCCESS);
  auto any_slot = yukiihook::trampoline_pool().alloc_any(
      PROT_READ | PROT_EXEC, [](uintptr_t) { return true; }, true, 0);
  const uintptr_t pref =
      reinterpret_cast<uintptr_t>(&test_pool_anon_vma_name_stability) & ~(ps - 1U);
  auto near_slot = yukiihook::island_pool().alloc_near(
      ps, UINTPTR_MAX - ps, pref, PROT_READ | PROT_EXEC, [](uintptr_t) { return true; }, true,
      false, false, false, 0);
  TEST_CHECK(static_cast<bool>(any_slot) && static_cast<bool>(near_slot));
  clobber_vma_name_stack();
  TEST_CHECK(yukiihook::set_pool_policy_internal(&other_pol) == YUKIIHOOK_C_SUCCESS);
  clobber_vma_name_stack();
  yukiihook::bounds_detail::ParsedVma any_vma{}, near_vma{};
  const auto check_vma = [&](uintptr_t addr, yukiihook::bounds_detail::ParsedVma& v) {
    TEST_CHECK(yukiihook::bounds_detail::query_covering_vma(addr, &v) && addr >= v.begin &&
               addr < v.end);
    if (kernel_names_anon_vma) TEST_CHECK(std::strcmp(v.path, "[anon:yh_pool_stable]") == 0);
  };
  check_vma(reinterpret_cast<uintptr_t>(any_slot.get()), any_vma);
  check_vma(reinterpret_cast<uintptr_t>(near_slot.get()), near_vma);
  any_slot.reset(), near_slot.reset();
  TEST_CHECK(yukiihook::set_pool_policy_internal(nullptr) == YUKIIHOOK_C_SUCCESS);
  yukiihook::drain_all_retired(true);
  TEST_CHECK(yukiihook::pools_idle());
}
#endif

#if YUKIIHOOK_ENABLE_DEBUGDATA_XZ
size_t write_xz_vli(uint8_t* out, uint64_t val) {
  size_t n = 0U;
  while (val >= 0x80ULL) {
    out[n++] = static_cast<uint8_t>((val & 0x7fULL) | 0x80ULL);
    val >>= 7U;
  }
  out[n++] = static_cast<uint8_t>(val);
  return n;
}

size_t encode_xz_uncompressed(const uint8_t* payload, size_t payload_len, uint8_t* out, size_t cap,
                              uint8_t check_id) {
  const size_t check_len = check_id == 0x04U ? 8U : (check_id == 0x0aU ? 32U : 0U);
  if (payload == nullptr || payload_len == 0U || cap < payload_len + 112U) return 0U;
  size_t pos = 0U;
  const uint8_t magic[8] = {0xfdU, 0x37U, 0x7aU, 0x58U, 0x5aU, 0x00U, 0x00U, check_id};
  std::memcpy(out + pos, magic, sizeof(magic));
  write_le32(out + pos + 8U, yukiihook::xz_minidec::detail::crc32_calc(out + pos + 6U, 2U));
  pos += 12U;
  const uint8_t bhdr[8] = {0x02U, 0U, 0x21U, 0x01U, 0U, 0U, 0U, 0U};
  std::memcpy(out + pos, bhdr, sizeof(bhdr));
  write_le32(out + pos + 8U, yukiihook::xz_minidec::detail::crc32_calc(out + pos, 8U));
  pos += 12U;
  out[pos++] = 0x01U;
  out[pos++] = static_cast<uint8_t>((payload_len - 1U) >> 8U);
  out[pos++] = static_cast<uint8_t>((payload_len - 1U) & 0xffU);
  std::memcpy(out + pos, payload, payload_len);
  pos += payload_len;
  out[pos++] = 0x00U;
  const size_t unpadded_data = payload_len + 4U;
  for (size_t i = 0U; i < ((4U - (unpadded_data & 3U)) & 3U); ++i) out[pos++] = 0x00U;
  if (check_id == 0x04U) {
    write_le64(out + pos, yukiihook::xz_minidec::detail::crc64_calc(payload, payload_len));
    pos += 8U;
  } else if (check_id == 0x0aU) {
    yukiihook::xz_minidec::detail::sha256_calc(payload, payload_len, out + pos);
    pos += 32U;
  }
  const size_t idx_start = pos;
  out[pos++] = 0x00U;
  pos += write_xz_vli(out + pos, 1ULL);
  pos += write_xz_vli(out + pos, 12ULL + unpadded_data + check_len);
  pos += write_xz_vli(out + pos, payload_len);
  while ((pos - idx_start) % 4U != 0U) out[pos++] = 0x00U;
  write_le32(out + pos,
             yukiihook::xz_minidec::detail::crc32_calc(out + idx_start, pos - idx_start));
  pos += 4U;
  write_le32(out + pos + 4U, static_cast<uint32_t>(((pos - idx_start) / 4U) - 1U));
  out[pos + 8U] = 0x00U, out[pos + 9U] = check_id, out[pos + 10U] = 'Y', out[pos + 11U] = 'Z';
  write_le32(out + pos, yukiihook::xz_minidec::detail::crc32_calc(out + pos + 4U, 6U));
  return pos + 12U;
}
#endif

#if YUKIIHOOK_ENABLE_SYMBOL_RESOLVER && YUKIIHOOK_ENABLE_DEBUGDATA_XZ
extern "C" const ElfW(Ehdr) elf_header_start asm("__ehdr_start")
    __attribute__((visibility("hidden")));
struct SynthSymSpec {
  const char* name;
  ElfW(Addr) value;
  decltype(ElfW(Sym)::st_size) size;
  uint8_t info, other;
  uint16_t section = 4U;
};

size_t build_synthetic_elf_image(const SynthSymSpec* specs, size_t spec_count,
                                 const uint8_t* debugdata_xz, size_t debugdata_len, uint8_t* out,
                                 size_t cap) {
  std::memset(out, 0, cap);
  const char shstr[] = "\0.shstrtab\0.strtab\0.symtab\0.gnu_debugdata";
  char strtab[512]{};
  size_t str_len = 1U;
  ElfW(Sym) syms[9]{};
  for (size_t i = 0; i < spec_count; ++i) {
    const size_t n = std::strlen(specs[i].name) + 1U;
    syms[i + 1U].st_name = static_cast<uint32_t>(str_len);
    syms[i + 1U].st_value = specs[i].value, syms[i + 1U].st_size = specs[i].size;
    syms[i + 1U].st_info = specs[i].info, syms[i + 1U].st_other = specs[i].other;
    syms[i + 1U].st_shndx = specs[i].section;
    std::memcpy(strtab + str_len, specs[i].name, n);
    str_len += n;
  }
  const size_t sym_bytes = (spec_count + 1U) * sizeof(ElfW(Sym));
  const bool has_dbg = debugdata_xz != nullptr && debugdata_len != 0U;
  const uint16_t shnum = has_dbg ? 6U : 5U;
  auto align8 = [](size_t v) { return (v + 7U) & ~size_t{7U}; };
  auto push_blob = [&](size_t& cur, const void* src, size_t n) {
    const size_t off = cur;
    std::memcpy(out + off, src, n);
    cur = align8(cur + n);
    return off;
  };
  size_t cur = align8(sizeof(ElfW(Ehdr)) + sizeof(ElfW(Phdr))), dbg_off = 0U;
  const size_t shstr_off = push_blob(cur, shstr, sizeof(shstr)),
               str_off = push_blob(cur, strtab, str_len), sym_off = push_blob(cur, syms, sym_bytes);
  if (has_dbg) dbg_off = push_blob(cur, debugdata_xz, debugdata_len);
  const size_t shoff = cur;
  auto* shdrs = reinterpret_cast<ElfW(Shdr)*>(out + shoff);
  shdrs[1] = {1U, SHT_STRTAB, 0, 0, static_cast<ElfW(Off)>(shstr_off), sizeof(shstr), 0, 0, 0, 0};
  shdrs[2] = {11U, SHT_STRTAB, 0, 0, static_cast<ElfW(Off)>(str_off), str_len, 0, 0, 0, 0};
  shdrs[3] = {19U,       SHT_SYMTAB, 0,  0, static_cast<ElfW(Off)>(sym_off),
              sym_bytes, 2U,         0U, 0, sizeof(ElfW(Sym))};
  shdrs[4] = {0U, SHT_NOBITS, SHF_ALLOC, 0x100U, 0U, 0x300U, 0U, 0U, 1U, 0U};
  if (has_dbg)
    shdrs[5] = {27U, SHT_PROGBITS, 0, 0, static_cast<ElfW(Off)>(dbg_off), debugdata_len, 0, 0, 0,
                0};
  cur += shnum * sizeof(ElfW(Shdr));

  auto* eh = reinterpret_cast<ElfW(Ehdr)*>(out);
  std::memcpy(eh->e_ident, ELFMAG, SELFMAG);
  eh->e_ident[EI_CLASS] = sizeof(void*) == 8U ? ELFCLASS64 : ELFCLASS32;
  eh->e_ident[EI_DATA] = elf_header_start.e_ident[EI_DATA], eh->e_ident[EI_VERSION] = EV_CURRENT;
  eh->e_type = ET_DYN, eh->e_machine = elf_header_start.e_machine, eh->e_version = EV_CURRENT;
  eh->e_ehsize = sizeof(ElfW(Ehdr)), eh->e_phoff = sizeof(ElfW(Ehdr)),
  eh->e_phentsize = sizeof(ElfW(Phdr)), eh->e_phnum = 1U;
  eh->e_shoff = static_cast<ElfW(Off)>(shoff), eh->e_shentsize = sizeof(ElfW(Shdr)),
  eh->e_shnum = shnum, eh->e_shstrndx = 1U;
  auto* ph = reinterpret_cast<ElfW(Phdr)*>(out + sizeof(ElfW(Ehdr)));
  ph->p_type = PT_LOAD, ph->p_flags = PF_R | PF_X;
  ph->p_filesz = static_cast<ElfW(Xword)>(cur), ph->p_memsz = 0x1000U, ph->p_align = 0x1000U;
  return cur;
}
#endif

__attribute__((noinline)) int lsda_throwing_helper(int x) {
  if (x < 0) throw int{7};
  return x + 1;
}
__attribute__((noinline)) int lsda_with_catch(int x) {
  try {
    return lsda_throwing_helper(x) * 2;
  } catch (int v) {
    return v;
  }
}
__attribute__((noinline)) int lsda_noexcept_fn(int x) noexcept {
  volatile int y = x + 5;
  return y;
}
#if YUKIIHOOK_ENABLE_SYMBOL_HOOK
void dummy_symbol_repl() {}
#endif

[[nodiscard]] constexpr uintptr_t strip_thumb_bit(uintptr_t addr) noexcept {
#if defined(__arm__)
  return addr & ~uintptr_t{1};
#else
  return addr;
#endif
}

#if YUKIIHOOK_ARCH_X64 || YUKIIHOOK_ARCH_X86
extern "C" const uint8_t yh_rt_odd_lsda_fn[];
extern "C" const uint8_t yh_rt_odd_plain_fn[];
asm(".pushsection .rodata.yh_odd_lsda,\"a\",@progbits\n"
    ".Lyh_odd_personality_stub:\n"
    ".byte 0\n"
    ".Lyh_odd_lsda_table:\n"
    ".byte 0xff,0xff,0x01,0x00\n"
    ".popsection\n"
    ".pushsection .text.yh_odd_lsda,\"ax\",@progbits\n"
    ".p2align 4\n"
    ".byte 0x90\n"
    ".globl yh_rt_odd_lsda_fn\n.hidden yh_rt_odd_lsda_fn\n.type yh_rt_odd_lsda_fn,@function\n"
    "yh_rt_odd_lsda_fn:\n.cfi_startproc\n"
    ".cfi_personality 0x1b,.Lyh_odd_personality_stub\n"
    ".cfi_lsda 0x1b,.Lyh_odd_lsda_table\n"
    "nop\nnop\nnop\nret\n"
    ".cfi_endproc\n.size yh_rt_odd_lsda_fn,.-yh_rt_odd_lsda_fn\n"
    ".p2align 4\n"
    ".byte 0x90\n"
    ".globl yh_rt_odd_plain_fn\n.hidden yh_rt_odd_plain_fn\n.type yh_rt_odd_plain_fn,@function\n"
    "yh_rt_odd_plain_fn:\n.cfi_startproc\n"
    "nop\nnop\nnop\nret\n"
    ".cfi_endproc\n.size yh_rt_odd_plain_fn,.-yh_rt_odd_plain_fn\n"
    ".popsection\n");
#endif

void test_proc_maps_diagnostics() {
  using namespace yukiihook::bounds_detail;
  ParsedVma vma;
  TEST_CHECK(
      parse_maps_full_line("A000-b000 r--s 100000001 ab:cd 8589934593 /a b (deleted)", &vma) &&
      vma.begin == 0xa000 && vma.end == 0xb000 && vma.prot == PROT_READ && !vma.is_private &&
      vma.offset == 0x100000001ULL && vma.inode == 8589934593ULL && vma.dev_major == 0xab &&
      vma.dev_minor == 0xcd && vma.is_deleted && std::strcmp(vma.path, "/a b") == 0);
  TEST_CHECK(parse_maps_full_line("100001000-100002000 rw-p 0 00:00 0", &vma) ==
             (sizeof(uintptr_t) == 8U));
  for (const char* line :
       {"1000-2000 r", "1000-2000 rw?x 0 00:00 0", "1000-2000 r--z 0 00:00 0",
        "1000-2000 r--p 0 100000000:00 0", "1000-2000 r--p 0 00:100000000 0",
        "1000-2000 r--p 0 00:00 42/file", "1000-10000000000000000 r--p 0 00:00 0"})
    TEST_CHECK(!parse_maps_full_line(line, &vma) && vma.begin == 0U && vma.end == 0U &&
               vma.path[0] == '\0');
  int pipe_fds[2];
  TEST_CHECK(pipe(pipe_fds) == 0);
  char path[64], line[16];
  std::snprintf(path, sizeof(path), "/proc/self/fd/%d", pipe_fds[0]);
  RawProcReader reader(path);
  TEST_CHECK(reader.valid() && fcntl(reader.fd(), F_SETFL, O_NONBLOCK) == 0 &&
             write(pipe_fds[1], "partial", 7) == 7 && !reader.next_line(line, sizeof(line)) &&
             !reader.valid());
  RawProcReader eof_reader(path);
  constexpr char tail[] = " (deleted)\ncomplete\nlast";
  char input[2045 + sizeof(tail) - 1U];
  std::memset(input, 'a', 2045);
  std::memcpy(input + 2045, tail, sizeof(tail) - 1U);
  TEST_CHECK(eof_reader.valid() && close(pipe_fds[0]) == 0 &&
             write(pipe_fds[1], input, sizeof(input)) == static_cast<ssize_t>(sizeof(input)) &&
             close(pipe_fds[1]) == 0 && !reader.next_line(line, sizeof(line)) &&
             eof_reader.next_line(line, sizeof(line)) &&
             std::strcmp(line, "aaaaa (deleted)") == 0 &&
             eof_reader.next_line(line, sizeof(line)) && std::strcmp(line, "complete") == 0 &&
             eof_reader.next_line(line, 1U) && line[0] == '\0' &&
             !eof_reader.next_line(line, sizeof(line)));
#if !defined(__ANDROID__)
  const int fd = yukiihook::raw_sys::sys_openat_ro("/proc/self/maps");
  TEST_CHECK(fd >= 0);
  const uintptr_t stack = reinterpret_cast<uintptr_t>(&vma);
  bool supported = false;
  if (procmap_query_vma(fd, stack, 0, nullptr, &supported)) {
    TEST_CHECK(supported && !procmap_query_vma(fd, stack, UINT64_MAX, nullptr, &supported) &&
               !supported && procmap_query_vma(fd, stack, 0, &vma, &supported) && supported &&
               vma.begin <= stack && stack < vma.end && (vma.prot & PROT_READ));
  }
  TEST_CHECK(close(fd) == 0);
#endif
}

void test_xz_sym_cache_elf_and_bounds() {
  test_proc_maps_diagnostics();
#if YUKIIHOOK_ENABLE_DEBUGDATA_XZ
  static const uint8_t kXzArm64Vec[108] = {
      0xfdU, 0x37U, 0x7aU, 0x58U, 0x5aU, 0x00U, 0x00U, 0x01U, 0x69U, 0x22U, 0xdeU, 0x36U,
      0x02U, 0x01U, 0x0aU, 0x00U, 0x21U, 0x01U, 0x08U, 0x00U, 0xa2U, 0xd8U, 0x7eU, 0xf1U,
      0xe0U, 0x00U, 0x3fU, 0x00U, 0x34U, 0x5dU, 0x00U, 0x2cU, 0x95U, 0x45U, 0x78U, 0xe7U,
      0x79U, 0xb8U, 0x31U, 0x1bU, 0xfdU, 0x1eU, 0x33U, 0xedU, 0xdcU, 0x25U, 0x02U, 0x76U,
      0x55U, 0xf5U, 0xe9U, 0xe4U, 0x64U, 0x6cU, 0x3bU, 0x44U, 0x88U, 0xa3U, 0x4eU, 0x12U,
      0x20U, 0xfbU, 0xbfU, 0x96U, 0xefU, 0x5aU, 0x7eU, 0xc4U, 0x53U, 0x65U, 0x71U, 0x71U,
      0x44U, 0x4aU, 0xc0U, 0x45U, 0x58U, 0xc4U, 0x4dU, 0xaeU, 0xdcU, 0x80U, 0x00U, 0x00U,
      0x03U, 0x78U, 0x15U, 0x62U, 0x00U, 0x01U, 0x4cU, 0x40U, 0xb2U, 0xf4U, 0x96U, 0x0aU,
      0x90U, 0x42U, 0x99U, 0x0dU, 0x01U, 0x00U, 0x00U, 0x00U, 0x00U, 0x01U, 0x59U, 0x5aU};
  yukiihook::xz_minidec::MappedBuffer dec_out{};
  uint8_t concat_xz[sizeof(kXzArm64Vec) * 2U + 4U]{};
  std::memcpy(concat_xz, kXzArm64Vec, sizeof(kXzArm64Vec));
  std::memcpy(concat_xz + sizeof(kXzArm64Vec) + 4U, kXzArm64Vec, sizeof(kXzArm64Vec));
  TEST_CHECK(yukiihook::xz_minidec::decompress_xz(kXzArm64Vec, sizeof(kXzArm64Vec), &dec_out) &&
             dec_out.size == 64U);
  dec_out.reset();
  TEST_CHECK(yukiihook::xz_minidec::decompress_xz(concat_xz, sizeof(concat_xz), &dec_out) &&
             dec_out.size == 128U);
  dec_out.reset();
  TEST_CHECK(!yukiihook::xz_minidec::decompress_xz(concat_xz, sizeof(kXzArm64Vec) + 2U, &dec_out));

  const char sha_msg[] = "YukiIhook-SHA256-XZ-Payload";
  uint8_t sha_stream[256]{};
  const size_t sha_len =
      encode_xz_uncompressed(reinterpret_cast<const uint8_t*>(sha_msg), sizeof(sha_msg) - 1U,
                             sha_stream, sizeof(sha_stream), 0x0aU);
  TEST_CHECK(sha_len > 0U && yukiihook::xz_minidec::decompress_xz(sha_stream, sha_len, &dec_out));
  dec_out.reset();
  for (size_t len = 0; len < sha_len; ++len)
    TEST_CHECK(!yukiihook::xz_minidec::decompress_xz(sha_stream, len, &dec_out) &&
               dec_out.data == nullptr && dec_out.size == 0U);
  sha_stream[sha_len - 28U] ^= 0x01U;
  TEST_CHECK(!yukiihook::xz_minidec::decompress_xz(sha_stream, sha_len, &dec_out));

  uint8_t bcj_buf[16] = {0xe8U, 0x15U, 0x00U, 0x00U, 0x00U, 0x90U, 0xe8U, 0x11U,
                         0x22U, 0x33U, 0x44U, 0x90U, 0x90U, 0x90U, 0x90U, 0x90U};
  yukiihook::xz_minidec::detail::apply_bcj(yukiihook::xz_minidec::detail::BcjFilter::X86, 0U,
                                           bcj_buf, sizeof(bcj_buf));
  TEST_CHECK(bcj_buf[1] == 0x10U && bcj_buf[7] == 0x11U);

  // Positive and negative displacements, an unfiltered high byte and a truncated final operand.
  static constexpr char kX86Raw[] =
      "\xe8\x56\x34\x12\x00\xe9\xaa\xcb\xed\xff\xe8\x11\x22\x33\x44"
      "QQQQQQQQQQQQQQQQQQQQ\xe9\xaa\xbb\xcc";
  // lzma.compress(raw, filters=[dict(id=FILTER_X86, start_offset=291), dict(id=FILTER_LZMA2)])
  static constexpr uint8_t kXzX86Vec[] = {
      0xfdU, 0x37U, 0x7aU, 0x58U, 0x5aU, 0x00U, 0x00U, 0x04U, 0xe6U, 0xd6U, 0xb4U, 0x46U,
      0x03U, 0x01U, 0x04U, 0x04U, 0x23U, 0x01U, 0x00U, 0x00U, 0x21U, 0x01U, 0x16U, 0x00U,
      0x93U, 0x43U, 0x98U, 0x4dU, 0xe0U, 0x00U, 0x26U, 0x00U, 0x1cU, 0x5dU, 0x00U, 0x74U,
      0x1fU, 0x82U, 0xa1U, 0x20U, 0x03U, 0xbdU, 0x0eU, 0x40U, 0x52U, 0xbcU, 0x2aU, 0x1cU,
      0x8eU, 0x33U, 0xb4U, 0xd6U, 0x43U, 0xa3U, 0xc7U, 0xbfU, 0x62U, 0x67U, 0xa7U, 0xd4U,
      0x07U, 0x80U, 0x00U, 0x00U, 0x94U, 0x80U, 0xbcU, 0x4cU, 0xefU, 0xd3U, 0xd1U, 0x5aU,
      0x00U, 0x01U, 0x3cU, 0x27U, 0xbfU, 0x79U, 0x7fU, 0xf6U, 0x1fU, 0xb6U, 0xf3U, 0x7dU,
      0x01U, 0x00U, 0x00U, 0x00U, 0x00U, 0x04U, 0x59U, 0x5aU};
  TEST_CHECK(yukiihook::xz_minidec::decompress_xz(kXzX86Vec, sizeof(kXzX86Vec), &dec_out) &&
             dec_out.size == sizeof(kX86Raw) - 1U &&
             std::memcmp(dec_out.data, kX86Raw, dec_out.size) == 0);
  dec_out.reset();
#endif

#if YUKIIHOOK_ENABLE_SYMBOL_RESOLVER
#ifdef __NR_memfd_create
  const int mfd = static_cast<int>(syscall(__NR_memfd_create, "yukiihook_zip_test", 1U));
  if (mfd >= 0) {
    const char* kEntry = "lib/arm64-v8a/libdemo.so";
    const size_t nlen = std::strlen(kEntry);
    uint8_t payload[64]{0x7fU, 'E', 'L', 'F'}, zip_buf[384]{};
    write_le32(zip_buf, 0x04034b50U);
    write_le32(zip_buf + 18U, sizeof(payload));
    write_le32(zip_buf + 22U, sizeof(payload));
    write_le16(zip_buf + 26U, static_cast<uint16_t>(nlen));
    size_t pos = 30U;
    std::copy_n(reinterpret_cast<const uint8_t*>(kEntry), nlen, zip_buf + pos);
    pos += nlen;
    const size_t data_off = pos;
    std::memcpy(zip_buf + pos, payload, sizeof(payload));
    pos += sizeof(payload);
    const size_t cd_off = pos;
    write_le32(zip_buf + pos, 0x02014b50U);
    write_le32(zip_buf + pos + 20U, sizeof(payload));
    write_le32(zip_buf + pos + 24U, sizeof(payload));
    write_le16(zip_buf + pos + 28U, static_cast<uint16_t>(nlen));
    pos += 46U;
    std::copy_n(reinterpret_cast<const uint8_t*>(kEntry), nlen, zip_buf + pos);
    pos += nlen;
    const size_t cd_sz = pos - cd_off;
    write_le32(zip_buf + pos, 0x06054b50U);
    write_le16(zip_buf + pos + 8U, 1U);
    write_le16(zip_buf + pos + 10U, 1U);
    write_le32(zip_buf + pos + 12U, static_cast<uint32_t>(cd_sz));
    write_le32(zip_buf + pos + 16U, static_cast<uint32_t>(cd_off));
    pos += 22U;
    uint64_t off = 0, sz = 0;
    TEST_CHECK(write(mfd, zip_buf, pos) == static_cast<ssize_t>(pos) &&
               yukiihook::elf_sym::detail::find_apk_stored_entry(mfd, pos, kEntry, &off, &sz) &&
               off == data_off && sz == sizeof(payload));
    (void)close(mfd);
  }
#endif

  using namespace yukiihook::sym_cache;
  TEST_CHECK(is_safe_clone_suffix(".__uniq.123") && is_safe_clone_suffix(".llvm.9") &&
             is_safe_clone_suffix(".cfi") && !is_safe_clone_suffix(".cfi_jt") &&
             !is_safe_clone_suffix(".constprop.0") && !is_safe_clone_suffix(".cold"));

#if YUKIIHOOK_ENABLE_DEBUGDATA_XZ
  const uint8_t fn_info = static_cast<uint8_t>(ELF32_ST_INFO(STB_LOCAL, STT_FUNC));
  const SynthSymSpec inner_specs[4] = {
      {"dbg_only_fn", 0x180ULL, 0x48ULL, fn_info, STO_AARCH64_VARIANT_PCS},
      {"gamma.constprop.0", 0x240ULL, 0x20ULL, fn_info, 0U},
      {"dbg_outside_load", 0x2000U, 4U, ELF32_ST_INFO(STB_LOCAL, STT_OBJECT), 0U},
      {"dbg_metadata", 0x8ULL, 4U, ELF32_ST_INFO(STB_LOCAL, STT_OBJECT), 0U, 1U}};
  alignas(ElfW(Ehdr)) uint8_t inner_elf[4096]{}, outer_elf[8192]{};
  uint8_t inner_xz[4608]{};
  const size_t inner_len =
      build_synthetic_elf_image(inner_specs, 4U, nullptr, 0U, inner_elf, sizeof(inner_elf));
  const SynthSymSpec outer_specs[] = {
#if defined(__aarch64__)
      {"hwasan_data", 0x3300000000000360ULL, 4U, ELF32_ST_INFO(STB_GLOBAL, STT_OBJECT), 0U},
#endif
      {"alpha.__uniq.42", 0x100ULL, 0x30ULL, fn_info, 0U},
      {"delta.cold", 0x340ULL, 0x18ULL, fn_info, 0U},
      {"data_value", 0x380ULL, 4U, ELF32_ST_INFO(STB_GLOBAL, STT_OBJECT), 0U},
      {"data_crossing_load_end", 0xfffU, 4U, ELF32_ST_INFO(STB_GLOBAL, STT_OBJECT), 0U},
      {"metadata", 0x8ULL, 4U, ELF32_ST_INFO(STB_LOCAL, STT_OBJECT), 0U, 1U}};
  char tmp_path[128]{};
  temp_file_template(tmp_path, "yukiihook_linker_rt_XXXXXX");
  const int tmp_fd = mkstemp(tmp_path);
  TEST_CHECK(tmp_fd >= 0 && close(tmp_fd) == 0);
  auto write_images = [&](ElfW(Half) outer_machine, ElfW(Half) inner_machine) {
    reinterpret_cast<ElfW(Ehdr)*>(inner_elf)->e_machine = inner_machine;
    const size_t xz_len =
        encode_xz_uncompressed(inner_elf, inner_len, inner_xz, sizeof(inner_xz), 0x04U);
    const size_t len =
        build_synthetic_elf_image(outer_specs, sizeof(outer_specs) / sizeof(outer_specs[0]),
                                  inner_xz, xz_len, outer_elf, sizeof(outer_elf));
    reinterpret_cast<ElfW(Ehdr)*>(outer_elf)->e_machine = outer_machine;
    FILE* fp = std::fopen(tmp_path, "wb");
    TEST_CHECK(fp != nullptr && std::fwrite(outer_elf, 1U, len, fp) == len && std::fclose(fp) == 0);
    return len;
  };
  const auto machine = elf_header_start.e_machine;
  auto invalid = elf_header_start;
  invalid.e_ident[EI_DATA] = invalid.e_ident[EI_DATA] == ELFDATA2LSB ? ELFDATA2MSB : ELFDATA2LSB;
  TEST_CHECK(yukiihook::elf_detail::is_native_header(elf_header_start) &&
             !yukiihook::elf_detail::is_native_header(invalid));
  invalid = elf_header_start, invalid.e_version = EV_NONE;
  TEST_CHECK(!yukiihook::elf_detail::is_native_header(invalid));
#if YUKIIHOOK_ARCH_X64 || YUKIIHOOK_ARCH_X86 || YUKIIHOOK_ARCH_ARM64 || YUKIIHOOK_ARCH_ARM32
  const ElfW(Half) foreign = sizeof(void*) == 8U ? (machine == EM_X86_64 ? EM_AARCH64 : EM_X86_64)
                                                 : (machine == EM_386 ? EM_ARM : EM_386);
  write_images(foreign, machine);
  TEST_CHECK(!acquire_cached_elf(tmp_path, 0U, false, true));
  write_images(machine, foreign);
  {
    auto lease = acquire_cached_elf(tmp_path, 0U, false, true);
    ElfW(Sym) sym{};
    TEST_CHECK(
        lease &&
        lookup_symbol_in_blob(*lease.get(), "data_value", kSourceSymtab, false, &sym, true) &&
        !lookup_symbol_in_blob(*lease.get(), "dbg_only_fn", kSourceDebugdata, false, &sym));
  }
  flush_all_cached_elfs();
#endif
  const size_t outer_len = write_images(machine, machine);
  {
    yukiihook::arena::configure_arena_vma_naming(true, "yh_elf_cache");
    auto lease = acquire_cached_elf(tmp_path, 0U, false, true);
    yukiihook::arena::configure_arena_vma_naming(true, "yukiihook_arena");
    TEST_CHECK(static_cast<bool>(lease) && std::strcmp(lease->vma_name, "yh_elf_cache") == 0);
#if defined(__ANDROID__)
    const size_t page_bytes = yukiihook::raw_sys::page_size();
    void* probe =
        mmap(nullptr, page_bytes, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    TEST_CHECK(probe != MAP_FAILED);
    if (prctl(PR_SET_VMA, PR_SET_VMA_ANON_NAME, reinterpret_cast<uintptr_t>(probe), page_bytes,
              reinterpret_cast<uintptr_t>("yh_name_probe")) == 0) {
      yukiihook::bounds_detail::ParsedVma vma{};
      TEST_CHECK(yukiihook::bounds_detail::query_covering_vma(
                     reinterpret_cast<uintptr_t>(lease.get()), &vma) &&
                 std::strcmp(vma.path, "[anon:yh_elf_cache]") == 0);
    }
    TEST_CHECK(munmap(probe, page_bytes) == 0);
#endif
    ElfW(Sym) sym{};
    const uint8_t all_src = kSourceSymtab | kSourceDebugdata;
    size_t exact_sz = 0U, next_gap = 0x1000U;
    bool variant_pcs = false;
    query_bounds_in_blob(*lease.get(), 0x400000U, 0x400180U, &exact_sz, &next_gap, &variant_pcs);
    TEST_CHECK(!lookup_symbol_in_blob(*lease.get(), "metadata", all_src, false, &sym, true) &&
               !lookup_symbol_in_blob(*lease.get(), "dbg_metadata", all_src, false, &sym, true) &&
               lookup_symbol_in_blob(*lease.get(), "data_value", all_src, false, &sym, true) &&
               ELF32_ST_TYPE(sym.st_info) == STT_OBJECT &&
               !lookup_symbol_in_blob(*lease.get(), "data_value", all_src, false, &sym) &&
               lookup_symbol_in_blob(*lease.get(), "dbg_only_fn", all_src, false, &sym) &&
               sym.st_value == 0x180U &&
               lookup_symbol_in_blob(*lease.get(), "alpha", all_src, true, &sym) &&
               sym.st_value == 0x100U &&
               !lookup_symbol_in_blob(*lease.get(), "gamma", all_src, true, &sym) &&
               !lookup_symbol_in_blob(*lease.get(), "delta", all_src, true, &sym) &&
               exact_sz == 0x48U && variant_pcs);
  }
  const int fd = open(tmp_path, O_RDONLY);
  TEST_CHECK(fd >= 0);
  void* image = mmap(nullptr, outer_len, PROT_READ, MAP_PRIVATE, fd, 0);
  TEST_CHECK(image != MAP_FAILED && close(fd) == 0);
  const uintptr_t bias = reinterpret_cast<uintptr_t>(image);
  const auto* phdr = reinterpret_cast<const ElfW(Phdr)*>(bias + sizeof(ElfW(Ehdr)));
  auto lookup = [&](const char* name, uint32_t source) {
    yukiihook::elf_sym::ResolvedSymbol result{};
    return yukiihook::elf_sym::resolve_in_loaded_image(bias, phdr, 1U, tmp_path, name, nullptr,
                                                       source, &result, true);
  };
  bool expect_plain = true;
#if defined(__aarch64__) && !YUKIIHOOK_ENABLE_SIG_GUARD
  if (yukiihook::raw_sys::cpu_supports_mte()) {
    expect_plain = yukiihook::bounds_detail::readable_mapping_without_mte(bias);
    constexpr int kProtMte = 0x20;
    void* tagged_image = mmap(nullptr, outer_len, PROT_READ | PROT_WRITE | kProtMte,
                              MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    TEST_CHECK(tagged_image != MAP_FAILED);
    std::memcpy(tagged_image, image, outer_len);
    yukiihook::elf_sym::ResolvedSymbol data{};
    TEST_CHECK(!yukiihook::elf_sym::resolve_in_loaded_image(
        reinterpret_cast<uintptr_t>(tagged_image), phdr, 1U, tmp_path, "data_value", nullptr,
        YUKIIHOOK_C_RESOLVE_SYMTAB, &data, true));
    TEST_CHECK(munmap(tagged_image, outer_len) == 0);
  }
#endif
  TEST_CHECK(lookup("data_value", YUKIIHOOK_C_RESOLVE_SYMTAB) == expect_plain);
#if defined(__aarch64__)
  yukiihook::elf_sym::ResolvedSymbol tagged{};
  yukiihook_c_address_info info{};
  info.struct_size = sizeof(info);
  TEST_CHECK(yukiihook::elf_sym::resolve_in_loaded_image(bias, phdr, 1U, tmp_path, "hwasan_data",
                                                         nullptr, YUKIIHOOK_C_RESOLVE_SYMTAB,
                                                         &tagged, true) &&
             reinterpret_cast<uintptr_t>(tagged.address) == (bias + 0x360U + (0x33ULL << 56U)));
  const auto interior = reinterpret_cast<uintptr_t>(tagged.address) + 1U;
  TEST_CHECK(yukiihook::elf_sym::resolve_address_global(reinterpret_cast<void*>(interior),
                                                        YUKIIHOOK_C_RESOLVE_SYMTAB,
                                                        &info) == YUKIIHOOK_C_SUCCESS &&
             info.symbol_address == tagged.address && info.symbol_offset == 1U &&
             std::strcmp(info.symbol_name, "hwasan_data") == 0);
#endif
  TEST_CHECK(lookup("dbg_only_fn", YUKIIHOOK_C_RESOLVE_DEBUGDATA));
  TEST_CHECK(!lookup("data_crossing_load_end", YUKIIHOOK_C_RESOLVE_SYMTAB));
  TEST_CHECK(!lookup("dbg_outside_load", YUKIIHOOK_C_RESOLVE_DEBUGDATA));
  flush_all_cached_elfs();
  size_t cache_maps_before = 0U;
  enumerate_cached_mappings(
      [&cache_maps_before](const yukiihook::arena::OwnedMappingSnapshot&) { ++cache_maps_before; });
  TEST_CHECK(cache_maps_before == 0U);
  yukiihook_c_image_view synth_view{};
  synth_view.struct_size = sizeof(synth_view);
  synth_view.load_bias = bias;
  synth_view.program_headers = phdr;
  synth_view.program_header_count = 1U;
  synth_view.name = tmp_path;
  struct EnumSynthState {
    bool seen_dbg = false;
    bool seen_alpha = false;
    bool seen_data = false;
    bool seen_bad = false;
    size_t total = 0U;
  } enum_synth{};
  const uint32_t synth_flags = YUKIIHOOK_C_RESOLVE_DYNSYM | YUKIIHOOK_C_RESOLVE_SYMTAB |
                               YUKIIHOOK_C_RESOLVE_DEBUGDATA | YUKIIHOOK_C_RESOLVE_NO_CACHE;
  TEST_CHECK(
      yukiihook::enumerate_image_symbols(
          synth_view,
          [&](const yukiihook_c_symbol_info& sym_info, const char* name, const char*) noexcept {
            ++enum_synth.total;
            if (name != nullptr) {
              if (std::strcmp(name, "dbg_only_fn") == 0) {
                enum_synth.seen_dbg =
                    reinterpret_cast<uintptr_t>(sym_info.address) == (bias + 0x180U);
              } else if (std::strcmp(name, "alpha.__uniq.42") == 0) {
                enum_synth.seen_alpha =
                    reinterpret_cast<uintptr_t>(sym_info.address) == (bias + 0x100U);
              } else if (std::strcmp(name, "data_value") == 0) {
                enum_synth.seen_data = true;
              } else if (std::strcmp(name, "data_crossing_load_end") == 0 ||
                         std::strcmp(name, "dbg_outside_load") == 0 ||
                         std::strcmp(name, "metadata") == 0 ||
                         std::strcmp(name, "dbg_metadata") == 0) {
                enum_synth.seen_bad = true;
              }
            }
            return true;
          },
          synth_flags) == yukiihook::Error::kSuccess);
  TEST_CHECK(enum_synth.seen_dbg && enum_synth.seen_alpha && enum_synth.seen_data == expect_plain &&
             !enum_synth.seen_bad && enum_synth.total >= 2U);
  size_t cache_maps_after = 0U;
  enumerate_cached_mappings(
      [&cache_maps_after](const yukiihook::arena::OwnedMappingSnapshot&) { ++cache_maps_after; });
  TEST_CHECK(cache_maps_after == 0U);
  enum_synth.total = 0U;
  TEST_CHECK(yukiihook::enumerate_image_symbols(
                 synth_view,
                 [&](const yukiihook_c_symbol_info&, const char*, const char*) noexcept {
                   ++enum_synth.total;
                   return false;
                 },
                 synth_flags) == yukiihook::Error::kSuccess);
  TEST_CHECK(enum_synth.total == 1U);
  yukiihook_c_image_view closed_synth = synth_view;
  closed_synth.flags |= YUKIIHOOK_C_IMAGE_FLAG_CLOSING;
  TEST_CHECK(
      yukiihook::enumerate_image_symbols(
          closed_synth,
          [](const yukiihook_c_symbol_info&, const char*, const char*) noexcept { return true; },
          synth_flags) == yukiihook::Error::kNotFound);
  TEST_CHECK(
      yukiihook::enumerate_image_symbols(
          synth_view,
          [](const yukiihook_c_symbol_info&, const char*, const char*) noexcept { return true; },
          YUKIIHOOK_C_RESOLVE_ALLOW_CLONE_SUFFIX) == yukiihook::Error::kInvalidArgument);
  TEST_CHECK(
      yukiihook::enumerate_image_symbols(
          synth_view,
          [](const yukiihook_c_symbol_info&, const char*, const char*) noexcept { return true; },
          YUKIIHOOK_C_RESOLVE_PROVIDER) == yukiihook::Error::kInvalidArgument);
  // With no loader registration, the maps fallback must own its headers
  // across visitor calls. Revoke the source mapping during cached enumeration.
  struct Visit {
    void* image;
    size_t bytes;
    unsigned count;
  } visit{image, outer_len, 0U};
  auto revoke_headers = +[](const yukiihook_c_symbol_info*, const char*, const char*, void* arg) {
    auto& state = *static_cast<Visit*>(arg);
    if (state.count++ == 0U) TEST_CHECK(mprotect(state.image, state.bytes, PROT_NONE) == 0);
    return 0;
  };
  TEST_CHECK(lookup("dbg_only_fn", YUKIIHOOK_C_RESOLVE_DEBUGDATA) &&
             !lookup("data_crossing_load_end", YUKIIHOOK_C_RESOLVE_SYMTAB) &&
             !lookup("dbg_outside_load", YUKIIHOOK_C_RESOLVE_DEBUGDATA) &&
             yukiihook::elf_sym::enumerate_symbols_global(tmp_path, YUKIIHOOK_C_RESOLVE_SYMTAB,
                                                          revoke_headers,
                                                          &visit) == YUKIIHOOK_C_SUCCESS &&
             visit.count >= 2U && munmap(image, outer_len) == 0);
  flush_all_cached_elfs();
  (void)unlink(tmp_path);
#endif
#endif

  TEST_CHECK(
      yukiihook::alloc_detail::is_immortal_system_elf("/system/lib64/libc.so", 0U, nullptr, 0U) &&
      !yukiihook::alloc_detail::is_immortal_system_elf("/system/lib64/libc.so (deleted)", 0U,
                                                       nullptr, 0U));
#if YUKIIHOOK_ENABLE_SYMBOL_RESOLVER
  {
    struct dl_phdr_info info{};
    info.dlpi_phnum = 1U;
    yukiihook::elf_sym::detail::DlImageSnapshot snap{};
    snap.phnum = 1U;
    yukiihook::elf_sym::detail::copy_dl_image_snapshot(&info, "empty", 0U, &snap);
    TEST_CHECK(snap.phnum == 0U && snap.live_phdr == nullptr &&
               std::strcmp(snap.name, "empty") == 0);
    yukiihook::elf_sym::detail::SymDedupTable dedup;
    using Insert = decltype(dedup)::InsertResult;
    for (size_t i = 1U; i <= 70000U; ++i)
      TEST_CHECK(dedup.insert(static_cast<uintptr_t>(0x10000U + i * 4U), "sym_dedup") ==
                 Insert::kInserted);
    TEST_CHECK(dedup.insert(static_cast<uintptr_t>(0x10000U + 4U), "sym_dedup") ==
               Insert::kDuplicate);
  }
#endif

  alignas(8) uint8_t eh_buf[64]{};
  const int32_t neg_disp = -32;
  std::memcpy(eh_buf + 40U, &neg_disp, sizeof(neg_disp));
  const uintptr_t buf_base = reinterpret_cast<uintptr_t>(eh_buf);
  const yukiihook::bounds_detail::VmaRange vma{buf_base, buf_base + sizeof(eh_buf)};
  uintptr_t cur = buf_base + 40U, decoded = 0U;
  using yukiihook::bounds_detail::EhField;
  auto read_scalar = [&](uint64_t bits, uint8_t encoding, EhField field) {
    write_le64(eh_buf, bits);
    cur = buf_base;
    return yukiihook::bounds_detail::read_eh_encoded(&vma, 1U, &cur, encoding, 0U, &decoded, field);
  };
  TEST_CHECK(yukiihook::bounds_detail::read_eh_encoded(&vma, 1U, &cur, 0x1bU, 0U, &decoded) &&
             decoded == buf_base + 8U && read_scalar(UINT32_MAX, 0x0cU, EhField::kCountOrSize) &&
             decoded == UINT32_MAX && !read_scalar(UINT64_MAX, 0x0cU, EhField::kCountOrSize) &&
             decoded == UINT32_MAX && read_scalar(UINT64_MAX, 0x9cU, EhField::kSkip) &&
             cur == buf_base + 8U && !read_scalar(0U, 0x84U, EhField::kAddress) &&
             read_scalar(0U, 0x84U, EhField::kNullableAddress) && decoded == 0U);

  uint8_t leb[10];
  std::memset(leb, 0xff, sizeof(leb));
  const uintptr_t start = reinterpret_cast<uintptr_t>(leb);
  const yukiihook::bounds_detail::VmaRange block{start, start + sizeof(leb)};
  uint64_t unsigned_value = 0U;
  int64_t signed_value = 0;
  leb[9] = 1U, cur = start;
  TEST_CHECK(yukiihook::bounds_detail::read_uleb128(&block, 1U, &cur, &unsigned_value) &&
             unsigned_value == UINT64_MAX);
  leb[9] = 0U, cur = start;
  TEST_CHECK(yukiihook::bounds_detail::read_sleb128(&block, 1U, &cur, &signed_value) &&
             signed_value == INT64_MAX);
  std::memset(leb, 0x80, sizeof(leb));
  leb[9] = 0x7fU, cur = start;
  TEST_CHECK(yukiihook::bounds_detail::read_sleb128(&block, 1U, &cur, &signed_value) &&
             signed_value == INT64_MIN);
  leb[9] = 2U, cur = start;
  TEST_CHECK(!yukiihook::bounds_detail::read_uleb128(&block, 1U, &cur, &unsigned_value));
  cur = start;
  TEST_CHECK(!yukiihook::bounds_detail::read_sleb128(&block, 1U, &cur, &signed_value));

  yukiihook::TargetBounds b_catch{}, b_plain{};
  yukiihook::query_target_bounds(strip_thumb_bit(reinterpret_cast<uintptr_t>(&lsda_with_catch)),
                                 &b_catch);
  yukiihook::query_target_bounds(strip_thumb_bit(reinterpret_cast<uintptr_t>(&lsda_noexcept_fn)),
                                 &b_plain);
  TEST_CHECK(b_catch.has_lsda && !b_plain.has_lsda);
#if YUKIIHOOK_ARCH_X64 || YUKIIHOOK_ARCH_X86
  const uintptr_t odd_lsda_addr = reinterpret_cast<uintptr_t>(yh_rt_odd_lsda_fn),
                  odd_plain_addr = reinterpret_cast<uintptr_t>(yh_rt_odd_plain_fn);
  yukiihook::TargetBounds b_odd_catch{}, b_odd_plain{};
  yukiihook::query_target_bounds(odd_lsda_addr, &b_odd_catch);
  yukiihook::query_target_bounds(odd_plain_addr, &b_odd_plain);
  TEST_CHECK((odd_lsda_addr & 1U) == 1U && (odd_plain_addr & 1U) == 1U && b_odd_catch.has_lsda &&
             !b_odd_plain.has_lsda);
#endif
#if defined(__aarch64__)
  yukiihook::TargetBounds b_post_bti{};
  yukiihook::query_target_bounds(reinterpret_cast<uintptr_t>(&yh_rt_a64_post_bti_fde), &b_post_bti);
  TEST_CHECK(b_post_bti.have_symbol_size && b_post_bti.have_exact_symbol_size &&
             b_post_bti.symbol_size == 24U);
#endif

#if YUKIIHOOK_ENABLE_SYMBOL_RESOLVER
  uintptr_t probe_addr = strip_thumb_bit(reinterpret_cast<uintptr_t>(&lsda_noexcept_fn)) + 2U;
#if defined(__aarch64__)
  probe_addr = (probe_addr & 0x00ffffffffffffffULL) | (uintptr_t{0x3aU} << 56U);
#endif
  yukiihook_c_address_info addr_info{};
  addr_info.struct_size = sizeof(addr_info);
  TEST_CHECK(yukiihook::elf_sym::resolve_address_global(reinterpret_cast<const void*>(probe_addr),
                                                        YUKIIHOOK_C_RESOLVE_DEFAULT,
                                                        &addr_info) == YUKIIHOOK_C_SUCCESS &&
             addr_info.symbol_offset == 2U);
#if YUKIIHOOK_ARCH_X64 || YUKIIHOOK_ARCH_X86
  yukiihook_c_address_info odd_addr_info{};
  odd_addr_info.struct_size = sizeof(odd_addr_info);
  TEST_CHECK(
      yukiihook::elf_sym::resolve_address_global(
          reinterpret_cast<const void*>(reinterpret_cast<uintptr_t>(yh_rt_odd_plain_fn) + 2U),
          YUKIIHOOK_C_RESOLVE_DEFAULT, &odd_addr_info) == YUKIIHOOK_C_SUCCESS &&
      odd_addr_info.symbol_offset == 2U);
#endif
#endif

#if YUKIIHOOK_ENABLE_SYMBOL_HOOK
  for (uint32_t api : {24U, 28U, 30U}) {
    yukiihook::detail::set_android_api_level_override_for_test(api);
    yukiihook_c_linker_monitor_shutdown();
    auto linfo = yukiihook::get_linker_monitor_info();
    yukiihook_c_symbol_hook* sh = nullptr;
    TEST_CHECK(linfo.ok() && linfo.value.mode == YUKIIHOOK_C_LINKER_MONITOR_UNSUPPORTED_API &&
               yukiihook_c_symbol_hook_install("libmissing_api_floor.so", "sym",
                                               reinterpret_cast<void*>(&dummy_symbol_repl), nullptr,
                                               nullptr, &sh) == YUKIIHOOK_C_UNSUPPORTED_PLATFORM);
  }
  {
    yukiihook::detail::set_android_api_level_override_for_test(24U);
    yukiihook_c_image_provider prov{};
    prov.struct_size = sizeof(prov), prov.version = YUKIIHOOK_C_IMAGE_PROVIDER_VERSION;
    prov.iterate_images = [](void*, yukiihook_c_image_visit_fn, void*) -> int { return 0; };
    prov.find_by_address = [](void*, uintptr_t, yukiihook_c_image_view*) -> int { return 0; };
    TEST_CHECK(yukiihook_c_set_image_provider(&prov) == YUKIIHOOK_C_SUCCESS);
    auto linfo = yukiihook::get_linker_monitor_info();
    TEST_CHECK(linfo.ok() && linfo.value.mode == YUKIIHOOK_C_LINKER_MONITOR_PROVIDER_ONLY &&
               yukiihook_c_set_image_provider(nullptr) == YUKIIHOOK_C_SUCCESS);
  }
  yukiihook::detail::clear_android_api_level_override_for_test();
#endif
}

#if YUKIIHOOK_ENABLE_RECORDER
void test_concurrent_recorder() {
  using namespace yukiihook::recorder;
  std::atomic<bool> started{false}, done{false};
  std::thread reader([&] {
    started.store(true, std::memory_order_release);
    do {
      yukiihook_c_flight_record rec{};
      size_t count = 0U;
      TEST_CHECK(get_records(&rec, 1U, &count) == YUKIIHOOK_C_SUCCESS);
      if (count != 0U) TEST_CHECK(rec.trampoline_addr == rec.target_addr + 1U);
    } while (!done.load(std::memory_order_acquire));
  });
  while (!started.load(std::memory_order_acquire)) std::this_thread::yield();
  TEST_CHECK(set_capacity(1U) == YUKIIHOOK_C_SUCCESS);
  for (uintptr_t i = 0U; i < 2048U; ++i) {
    record_event(YUKIIHOOK_C_REC_INSTALL, 0, 0, 0, 4U, i, i + 1U, 0, nullptr, nullptr, nullptr);
  }
  done.store(true, std::memory_order_release);
  reader.join();
  clear();
  TEST_CHECK(set_capacity(kDefaultCapacity) == YUKIIHOOK_C_SUCCESS);
}
#endif

#if YUKIIHOOK_ENABLE_BACKTRACER && (YUKIIHOOK_ARCH_X64 || YUKIIHOOK_ARCH_X86)
__attribute__((noinline)) void x86_dwarf_leaf() { asm volatile("" ::: "memory"); }

// Use real compiler frames, with indirect calls to keep the declared ABI at
// every boundary. On x64 the same calls exercise SysV register and stack args.
#if YUKIIHOOK_ARCH_X86
#define YH_ABI_FRAME(convention) __attribute__((noinline, convention))
#else
#define YH_ABI_FRAME(convention) __attribute__((noinline))
#endif

struct IntelCaller {
  void* pc;
  uintptr_t sp;
};
struct IntelAggregate {
  uint64_t integer;
  double wide;
  float narrow;
  uint32_t marker;
};
static_assert(sizeof(IntelAggregate) == 24U);

YH_ABI_FRAME(regparm(3))
uint64_t abi_integer(IntelCaller* chain, uint32_t hi, uint32_t lo, int a, int b, int c, int d) {
  chain[0] = {__builtin_return_address(0), reinterpret_cast<uintptr_t>(__builtin_dwarf_cfa())};
  TEST_CHECK(a == -1 && b == 17 && c == -33 && d == 65);
  yukiihook_c_backtrace_frame frames[16]{};
  size_t total = 0;
  TEST_CHECK(yukiihook_c_backtrace(nullptr, YUKIIHOOK_C_BACKTRACE_ACCURATE, frames, 16, &total) ==
             YUKIIHOOK_C_SUCCESS);
  const size_t count = std::min<size_t>(total, 16U);
  size_t first = 0;
  while (first < count && frames[first].pc != chain[0].pc) ++first;
  TEST_CHECK(first + 4U <= count);
  for (size_t i = 0; i != 4U; ++i) {
    TEST_CHECK(frames[first + i].pc == chain[i].pc && frames[first + i].sp == chain[i].sp);
  }
  return (static_cast<uint64_t>(hi) << 32U) | lo;
}

YH_ABI_FRAME(fastcall)
double abi_double(IntelCaller* chain, IntelAggregate* out, uint32_t hi, uint32_t lo) {
  chain[1] = {__builtin_return_address(0), reinterpret_cast<uintptr_t>(__builtin_dwarf_cfa())};
  auto* volatile call = &abi_integer;
  out->integer = call(chain, hi, lo, -1, 17, -33, 65);
  return -17.25;
}

YH_ABI_FRAME(stdcall)
float abi_float(IntelCaller* chain, IntelAggregate* out, uint32_t lo) {
  chain[2] = {__builtin_return_address(0), reinterpret_cast<uintptr_t>(__builtin_dwarf_cfa())};
  auto* volatile call = &abi_double;
  out->wide = call(chain, out, 0xfedcba98U, lo);
  return 3.125F;
}

YH_ABI_FRAME(cdecl)
IntelAggregate abi_aggregate(IntelCaller* chain, uint32_t lo) {
  chain[3] = {__builtin_return_address(0), reinterpret_cast<uintptr_t>(__builtin_dwarf_cfa())};
  IntelAggregate result{};
  auto* volatile call = &abi_float;
  result.narrow = call(chain, &result, lo);
  result.marker = lo;
  return result;
}
#undef YH_ABI_FRAME

uintptr_t check_intel_caller_frames(uint32_t lo) {
  IntelCaller chain[4]{};
  auto* volatile call = &abi_aggregate;
  const auto result = call(chain, lo);
  TEST_CHECK(result.integer == (0xfedcba9800000000ULL | lo) && result.marker == lo);
  TEST_CHECK(result.wide == -17.25 && result.narrow == 3.125F);
  return chain[0].sp;
}

void test_intel_caller_frames() {
  for (uint32_t lo : {0x76543210U, 0x89abcdefU}) check_intel_caller_frames(lo);
  std::puts("PASS Intel ABI live backtrace across four compiler frames and aggregate return");
}

void test_intel_concurrent_backtrace() {
  constexpr unsigned kWorkers = 4;
  std::atomic<unsigned> ready{0};
  uintptr_t stacks[kWorkers]{};
  std::thread workers[kWorkers];
  for (unsigned i = 0; i < kWorkers; ++i) {
    workers[i] = std::thread([&, i] {
      ready.fetch_add(1U, std::memory_order_acq_rel);
      while (ready.load(std::memory_order_acquire) != kWorkers) std::this_thread::yield();
      for (unsigned j = 0; j < 8U; ++j) {
        const uintptr_t sp = check_intel_caller_frames(0x80000000U | (i << 16U) | j);
        if (j == 0U) stacks[i] = sp;
      }
    });
  }
  for (unsigned i = 0; i < kWorkers; ++i) {
    workers[i].join();
    TEST_CHECK(stacks[i] != 0U);
    for (unsigned j = 0; j < i; ++j) TEST_CHECK(stacks[i] != stacks[j]);
  }
  std::puts("PASS Intel concurrent backtraces across four distinct caller stacks");
}

void test_x86_eh_frame_header() {
  using yukiihook::backtracer::detail::DwarfState;
  constexpr uint8_t sp_col = YUKIIHOOK_ARCH_X64 ? 7U : 4U, ip_col = YUKIIHOOK_ARCH_X64 ? 16U : 8U;
  constexpr uint8_t cie = 64U, fde = 96U, pc = 192U;
  alignas(uintptr_t) uint8_t image[224] = {1, 0x1b, 0x04, 0x3b};
  write_le32(image + 4U, cie - 4U);
  write_le64(image + 8U, 2U);
  const uint8_t cie_body[] = {0,
                              0,
                              0,
                              0,
                              1,
                              'z',
                              'R',
                              'P',
                              0,
                              1,
                              0x80U - sizeof(uintptr_t),
                              ip_col,
                              6,
                              0x1b,
                              0x9b,
                              1,
                              0,
                              0,
                              0,
                              0x0c,
                              sp_col,
                              sizeof(uintptr_t),
                              static_cast<uint8_t>(0x80U | ip_col),
                              1};
  write_le32(image + cie, sizeof(cie_body));
  std::memcpy(image + cie + 4U, cie_body, sizeof(cie_body));
  write_le32(image + fde, 13U);
  write_le32(image + fde + 4U, fde + 4U - cie);
  write_le32(image + fde + 8U, pc - (fde + 8U));
  write_le32(image + fde + 12U, 4U);

  const uintptr_t base = reinterpret_cast<uintptr_t>(image);
  const yukiihook::bounds_detail::VmaRange vma{base, base + sizeof(image)};
  const uintptr_t saved_pc = 0x12345U, sp = reinterpret_cast<uintptr_t>(&saved_pc);
  auto step = [&]() {
    uint64_t regs[DwarfState::kMaxRegs]{};
    regs[sp_col] = sp;
    uintptr_t next = 0U;
    if (!yukiihook::backtracer::detail::step_dwarf_eh_frame(&vma, 1U, base, base + pc, true, regs,
                                                            &next)) {
      TEST_CHECK(next == 0U && regs[sp_col] == sp);
      return false;
    }
    TEST_CHECK(next == saved_pc && regs[sp_col] == sp + sizeof(uintptr_t));
    return true;
  };
  auto table = [&](uint8_t encoding, size_t width) {
    image[3] = encoding;
    const uint64_t entries[] = {pc - 8U, 0U, pc, fde};
    for (size_t i = 0; i < 4U; ++i) std::memcpy(image + 16U + i * width, &entries[i], width);
  };
  table(0x3bU, 4U);
  TEST_CHECK(step());
  write_le64(image + 8U, 0x100000002ULL);
  TEST_CHECK(!step());
  write_le64(image + 8U, 2U);
  const struct {
    uint8_t encoding;
    size_t width;
  } fmts[] = {{0x32, 2}, {0x3a, 2}, {0x33, 4}, {0x34, 8}, {0x3c, 8}, {0x30, sizeof(uintptr_t)}};
  for (const auto& f : fmts) {
    table(f.encoding, f.width);
    TEST_CHECK(step());
  }
  image[3] = 0x31U;
  TEST_CHECK(!step());
  table(0x3bU, 4U);
  image[cie + 4U + 12U] = 5U;
  TEST_CHECK(!step());

  constexpr uint8_t bx_col = 3U;
  constexpr uint8_t signal_cie[] = {0,
                                    0,
                                    0,
                                    0,
                                    1,
                                    'z',
                                    'R',
                                    'S',
                                    0,
                                    1,
                                    0x80U - sizeof(uintptr_t),
                                    ip_col,
                                    1,
                                    0x1b,
                                    0x0c,
                                    sp_col,
                                    sizeof(uintptr_t),
                                    static_cast<uint8_t>(0x80U | ip_col),
                                    1,
                                    0x09,
                                    sp_col,
                                    bx_col};
  constexpr uint8_t signal_rows[] = {0x08, sp_col, 0x41,   static_cast<uint8_t>(0xc0U | sp_col),
                                     0x41, 0x08,   sp_col, 0x41,
                                     0x06, sp_col};
  write_le32(image + cie, sizeof(signal_cie));
  std::memcpy(image + cie + 4U, signal_cie, sizeof(signal_cie));
  write_le32(image + fde, 13U + sizeof(signal_rows));
  std::memcpy(image + fde + 17U, signal_rows, sizeof(signal_rows));
  const uintptr_t bx = base + sizeof(uintptr_t);
  for (unsigned row = 0U; row != 4U; ++row) {
    const bool uses_bx = (row & 1U) != 0U;
    for (bool have_bx : {false, true}) {
      uint64_t regs[DwarfState::kMaxRegs]{};
      regs[sp_col] = sp;
      regs[bx_col] = bx;
      const uint64_t inputs = (1ULL << sp_col) | (have_bx ? 1ULL << bx_col : 0U);
      uint64_t known = inputs;
      uintptr_t next = 0U;
      bool signal = false, end = false;
      const bool ok = yukiihook::backtracer::detail::step_dwarf_eh_frame(
          &vma, 1U, base, base + pc + row, true, regs, &next, &end, &signal, &known);
      TEST_CHECK(!end && ok == (!uses_bx || have_bx));
      TEST_CHECK(ok ? (signal && next == saved_pc && regs[sp_col] == (uses_bx ? bx : sp) &&
                       (known & (1ULL << sp_col)) != 0U)
                    : (!signal && next == 0U && known == inputs && regs[sp_col] == sp));
    }
  }
}

// Each NOP selects a different assembler-generated DWARF row. The fixture is never executed.
extern "C" const uint8_t yh_cfi_register_rows[], yh_cfi_expression_rows[];
extern "C" const uint8_t yh_cfi_xmm_rows[];
extern "C" const uint8_t yh_cfi_constant_rows[], yh_cfi_realigned_row[];
extern "C" const uint8_t yh_cfi_inner_rows[], yh_cfi_caller_rows[];
extern "C" const uint8_t yh_cfi_signal_rows[], yh_cfi_stack_rows[];
extern "C" const uint8_t yh_cfi_plain_caller_row[], yh_cfi_unsupported_reg_rows[];
extern "C" const uint8_t yh_cfi_same_value_ra[];
asm(".pushsection .text.yh_cfi_rows,\"ax\",@progbits\n"
    ".globl yh_cfi_register_rows\n.hidden yh_cfi_register_rows\n.type "
    "yh_cfi_register_rows,@function\n"
    "yh_cfi_register_rows:\n.cfi_startproc\n"
#if YUKIIHOOK_ARCH_X64
    ".set .Lyh_ip,16\n.set .Lyh_sp,7\n.set .Lyh_fp,6\n.set .Lyh_word,8\n.set .Lyh_shift,3\n"
    ".set .Lyh_index,9\n"  // R9
    ".irp reg,0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15\n"
#else
    ".set .Lyh_ip,8\n.set .Lyh_sp,4\n.set .Lyh_fp,5\n.set .Lyh_word,4\n.set .Lyh_shift,2\n"
    ".set .Lyh_index,1\n"  // ECX
    ".irp reg,0,1,2,3,4,5,6,7\n"
#endif
    ".cfi_escape 0x16,.Lyh_ip,2,0x70+\\reg,0\nnop\n.endr\n"
    // The first column beyond IP and DW_OP_breg31 are outside the integer register set.
    ".cfi_escape 0x09,.Lyh_ip,.Lyh_ip+1\nnop\n"
    ".cfi_escape 0x16,.Lyh_ip,2,0x8f,1\nnop\n"
    ".cfi_endproc\n.size yh_cfi_register_rows,.-yh_cfi_register_rows\n"
    ".p2align 4\n.globl yh_cfi_xmm_rows\n.hidden yh_cfi_xmm_rows\n"
    ".type yh_cfi_xmm_rows,@function\nyh_cfi_xmm_rows:\n.cfi_startproc\n"
    ".cfi_register 3,%xmm0\nnop\n"
#if YUKIIHOOK_ARCH_X64
    ".cfi_register 3,%xmm15\nnop\n"
    ".cfi_register 16,%xmm0\nnop\n"
#else
    ".cfi_register 3,%xmm7\nnop\n"
    ".cfi_register 8,%xmm0\nnop\n"
#endif
    ".cfi_escape 0x06,.Lyh_ip\n.cfi_same_value 3\nnop\n"
    ".cfi_endproc\n.size yh_cfi_xmm_rows,.-yh_cfi_xmm_rows\n"
    ".p2align 4\n.globl yh_cfi_expression_rows\n.hidden yh_cfi_expression_rows\n"
    ".type yh_cfi_expression_rows,@function\n"
    "yh_cfi_expression_rows:\n.cfi_startproc\n"
    // The same stack adjustment pattern is emitted for x86 ELF PLT entries.
    ".cfi_escape 0x0f,11,0x70+.Lyh_sp,.Lyh_word,0x70+.Lyh_ip,0,0x3f,0x1a,0x38,0x2a,"
    "0x30+.Lyh_shift,0x24,0x22\n"
    ".cfi_escape 0x16,.Lyh_ip,2,0x23,1\n.rept 16\nnop\n.endr\n"
    ".cfi_escape 0x0f,1,0x70+.Lyh_sp\nnop\n"  // Truncated register offset.
    ".cfi_escape 0x0f,1,0x06\nnop\n"          // Empty evaluation stack.
    ".cfi_escape 0x0f,3,0x70,0,0x06\nnop\n"   // Dereference an unreadable word.
    ".cfi_escape 0x0f,1,0x9c\nnop\n"          // Circular DW_OP_call_frame_cfa.
    ".cfi_escape 0x0f,11,0x70,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,0x80,2\nnop\n"
    ".cfi_endproc\n.size yh_cfi_expression_rows,.-yh_cfi_expression_rows\n"
    ".p2align 4\n.globl yh_cfi_constant_rows\n.hidden yh_cfi_constant_rows\n"
    ".type yh_cfi_constant_rows,@function\nyh_cfi_constant_rows:\n.cfi_startproc\n"
    // Each row computes CFA = SP + 128, alternating unsigned addition and signed subtraction.
    ".cfi_escape 0x16,.Lyh_ip,2,0x23,1\n"
    ".cfi_escape 0x0f,5,0x70+.Lyh_sp,0,0x08,0x80,0x22\nnop\n"
    ".cfi_escape 0x0f,5,0x70+.Lyh_sp,0,0x09,0x80,0x1c\nnop\n"
    ".cfi_escape 0x0f,6,0x70+.Lyh_sp,0,0x0a,0x80,0,0x22\nnop\n"
    ".cfi_escape 0x0f,6,0x70+.Lyh_sp,0,0x0b,0x80,0xff,0x1c\nnop\n"
    ".cfi_escape 0x0f,8,0x70+.Lyh_sp,0,0x0c,0x80,0,0,0,0x22\nnop\n"
    ".cfi_escape 0x0f,8,0x70+.Lyh_sp,0,0x0d,0x80,0xff,0xff,0xff,0x1c\nnop\n"
    ".cfi_escape 0x0f,12,0x70+.Lyh_sp,0,0x0e,0x80,0,0,0,0,0,0,0,0x22\nnop\n"
    ".cfi_escape 0x0f,12,0x70+.Lyh_sp,0,0x0f,0x80,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0x1c\nnop\n"
    ".cfi_endproc\n.size yh_cfi_constant_rows,.-yh_cfi_constant_rows\n"
    ".p2align 4\n.globl yh_cfi_realigned_row\n.hidden yh_cfi_realigned_row\n"
    ".type yh_cfi_realigned_row,@function\nyh_cfi_realigned_row:\n.cfi_startproc\n"
    // CFA = SP - (SP & 15) + 16. Keep the default saved PC rule at CFA - one word.
    ".cfi_escape 0x0f,8,0x70+.Lyh_sp,0,0x12,0x3f,0x1a,0x1c,0x23,16\nnop\n"
    ".cfi_endproc\n.size yh_cfi_realigned_row,.-yh_cfi_realigned_row\n"
    ".p2align 4\n.globl yh_cfi_inner_rows\n.hidden yh_cfi_inner_rows\n"
    ".type yh_cfi_inner_rows,@function\nyh_cfi_inner_rows:\n.cfi_startproc\n"
    ".cfi_same_value 0\n.cfi_same_value 3\n.cfi_escape 0x08,.Lyh_fp\nnop\n"
    ".cfi_undefined 3\nnop\n.cfi_register 3,0\nnop\n"
    ".cfi_escape 0x07,.Lyh_fp\nnop\n.cfi_restore 0\nnop\n"
    ".cfi_escape 0x2d\nnop\n"  // AArch64 return-address state has no Intel rule.
    ".cfi_endproc\n.size yh_cfi_inner_rows,.-yh_cfi_inner_rows\n"
    ".p2align 4\n.globl yh_cfi_caller_rows\n.hidden yh_cfi_caller_rows\n"
    ".type yh_cfi_caller_rows,@function\nyh_cfi_caller_rows:\n.cfi_startproc\n"
    ".cfi_escape 0x09,.Lyh_ip,3\nnop\n"                        // Return PC comes from BX.
    ".cfi_escape 0x16,.Lyh_ip,5,0x73,0,0x31,0x1a,0x22\nnop\n"  // Return PC is CFA + (BX & 1).
    ".cfi_def_cfa 3,.Lyh_word\n.cfi_escape 0x09,.Lyh_ip,0\nnop\n"
    ".cfi_escape 0x0c,.Lyh_sp,.Lyh_word\n.cfi_escape 0x14,.Lyh_ip,0\n"
    ".cfi_escape 0x16,0,2,0x73,0\nnop\n"  // Unavailable BX affects AX only.
    ".cfi_def_cfa 3,.Lyh_word\n.cfi_escape 0x07,.Lyh_ip\nnop\n"
    ".cfi_escape 0x16,.Lyh_ip,3,0x13,0x70,0\nnop\n"  // Drop CFA and return AX.
    ".cfi_escape 0x10,.Lyh_ip,2,0x70,0\nnop\n"       // Return the word at AX.
    ".cfi_escape 0x16,.Lyh_ip,2,0x23,0\nnop\n"       // Return CFA + 0.
    ".cfi_escape 0x0f,2,0x73,0\n"                    // CFA also needs BX in expression form.
    ".cfi_escape 0x16,.Lyh_ip,3,0x70,0,0x22\nnop\n"  // Return CFA + AX.
    ".cfi_escape 0x16,.Lyh_ip,2,0x70,0\nnop\n"       // Return AX without consuming CFA.
    // BX and CFA are unavailable. Drop their results before selecting AX.
    ".cfi_escape 0x16,.Lyh_ip,5,0x73,0,0x13,0x70,0\nnop\n"
    ".cfi_escape 0x16,.Lyh_ip,4,0x06,0x13,0x70,0\nnop\n"
    ".cfi_escape 0x16,.Lyh_ip,6,0x92,3,0,0x13,0x70,0\nnop\n"
    ".cfi_escape 0x16,.Lyh_ip,4,0x73,0,0x06,0x96\nnop\n"
    ".cfi_endproc\n.size yh_cfi_caller_rows,.-yh_cfi_caller_rows\n"
    ".p2align 4\n.globl yh_cfi_stack_rows\n.hidden yh_cfi_stack_rows\n"
    ".type yh_cfi_stack_rows,@function\nyh_cfi_stack_rows:\n.cfi_startproc\n"
    ".cfi_escape 0x09,.Lyh_sp,3\nnop\n"  // Recover the ordinary caller SP from BX.
    ".cfi_escape 0x08,.Lyh_sp\nnop\n"    // Preserve SP in a frameless caller.
    ".cfi_escape 0x07,.Lyh_sp\nnop\n"    // No recoverable caller SP.
    ".cfi_escape 0x06,.Lyh_sp\n"
    // A dynamically aligned frame keeps its original SP at SP + (index + 1) * word.
    ".cfi_escape 0x0f,10,0x70+.Lyh_sp,.Lyh_word,0x70+.Lyh_index,0,0x30+.Lyh_word,"
    "0x1e,0x22,0x06,0x23,.Lyh_word\nnop\n"
    // SP is saved at [AX], which can be unreadable even when the return PC is known.
    ".cfi_escape 0x0c,.Lyh_sp,.Lyh_word\n.cfi_escape 0x10,.Lyh_sp,2,0x70,0\nnop\n"
    ".cfi_endproc\n.size yh_cfi_stack_rows,.-yh_cfi_stack_rows\n"
    ".p2align 4\n.globl yh_cfi_signal_rows\n.hidden yh_cfi_signal_rows\n"
    ".type yh_cfi_signal_rows,@function\nyh_cfi_signal_rows:\n.cfi_startproc\n.cfi_signal_frame\n"
    ".cfi_escape 0x08,.Lyh_sp\nnop\n"    // Preserve the interrupted SP.
    ".cfi_escape 0x06,.Lyh_sp\nnop\n"    // Restore the implicit caller SP.
    ".cfi_escape 0x09,.Lyh_sp,3\nnop\n"  // Recover SP from BX on another stack.
    ".cfi_endproc\n.size yh_cfi_signal_rows,.-yh_cfi_signal_rows\n"
    ".p2align 4\n.globl yh_cfi_plain_caller_row\n.hidden yh_cfi_plain_caller_row\n"
    ".type yh_cfi_plain_caller_row,@function\nyh_cfi_plain_caller_row:\n.cfi_startproc\n"
    "nop\n.cfi_endproc\n.size yh_cfi_plain_caller_row,.-yh_cfi_plain_caller_row\n"
    ".p2align 4\n.globl yh_cfi_unsupported_reg_rows\n.hidden yh_cfi_unsupported_reg_rows\n"
    ".type yh_cfi_unsupported_reg_rows,@function\n"
    "yh_cfi_unsupported_reg_rows:\n.cfi_startproc\n"
    ".cfi_escape 0x16,3,4,0x73,0,0x31,0x27\nnop\n"
    ".cfi_escape 0x10,3,1,0x20\nnop\n"
    ".cfi_escape 0x16,3,1,0x73\nnop\n"
    ".cfi_escape 0x10,3,2,0x13,0x13\nnop\n"
    ".cfi_endproc\n.size yh_cfi_unsupported_reg_rows,.-yh_cfi_unsupported_reg_rows\n"
    ".p2align 4\n.globl yh_cfi_same_value_ra\n.hidden yh_cfi_same_value_ra\n"
    ".type yh_cfi_same_value_ra,@function\n"
    "yh_cfi_same_value_ra:\n.cfi_startproc\n"
    ".cfi_escape 0x08,.Lyh_ip\nnop\n"
    ".cfi_endproc\n.size yh_cfi_same_value_ra,.-yh_cfi_same_value_ra\n"
    ".p2align 4\n.globl yh_cfi_bad_const_shl\n.hidden yh_cfi_bad_const_shl\n"
    ".type yh_cfi_bad_const_shl,@function\n"
    "yh_cfi_bad_const_shl:\n.cfi_startproc\n"
    ".cfi_escape 0x16,3,4,0x31,0x08,0x40,0x24\nnop\n"
    ".cfi_endproc\n.size yh_cfi_bad_const_shl,.-yh_cfi_bad_const_shl\n"
    ".p2align 4\n.globl yh_cfi_ud2_end\n.hidden yh_cfi_ud2_end\n"
    ".type yh_cfi_ud2_end,@function\n"
    "yh_cfi_ud2_end:\n.cfi_startproc\n"
#if YUKIIHOOK_ARCH_X64
    "endbr64\n"
#else
    "endbr32\n"
#endif
    "ud2\n"
    ".cfi_endproc\n.size yh_cfi_ud2_end,.-yh_cfi_ud2_end\n"
    ".byte 0x90,0x90,0x90,0x90\n"
#if YUKIIHOOK_ARCH_X86
    ".p2align 4\n.globl yh_cfi_x86_thunk_sp_expr\n.hidden yh_cfi_x86_thunk_sp_expr\n"
    ".type yh_cfi_x86_thunk_sp_expr,@function\n"
    "yh_cfi_x86_thunk_sp_expr:\n.cfi_startproc\n"
    ".cfi_escape 0x0f,2,0x74,4\n"
    ".cfi_escape 0x08,4\n"
    ".cfi_escape 0x09,3,4\n"
    "movl 4(%esp), %esi\n"
    "ret\n"
    ".cfi_endproc\n.size yh_cfi_x86_thunk_sp_expr,.-yh_cfi_x86_thunk_sp_expr\n"
#endif
    ".popsection\n");

extern "C" {
void yh_cfi_bad_const_shl();
void yh_cfi_ud2_end();
#if YUKIIHOOK_ARCH_X86
void yh_cfi_x86_thunk_sp_expr();
#endif
}

void test_x86_signal_rows() {
  uintptr_t stack[8]{};
  const uintptr_t interrupted = reinterpret_cast<uintptr_t>(yh_cfi_caller_rows) + 1U;
  stack[4] = interrupted;
  const uintptr_t base = reinterpret_cast<uintptr_t>(stack),
                  sp = reinterpret_cast<uintptr_t>(stack + 4);
  yukiihook_c_register_context ctx{
      sizeof(ctx), YUKIIHOOK_ARCH_X64 ? YUKIIHOOK_C_ARCH_X64 : YUKIIHOOK_C_ARCH_X86, 0U, {}};
#if YUKIIHOOK_ARCH_X64
  ctx.regs.x64.rsp = sp, ctx.regs.x64.rbx = base;
  auto& pc = ctx.regs.x64.rip;
#else
  ctx.regs.x86.esp = sp, ctx.regs.x86.ebx = base;
  auto& pc = ctx.regs.x86.eip;
#endif
  pc = reinterpret_cast<uintptr_t>(yh_cfi_signal_rows);
  yukiihook_c_backtrace_frame frames[3]{};
  size_t count = 0;
  for (uintptr_t resumed_sp : {sp, sp + sizeof(uintptr_t), base}) {
    TEST_CHECK(yukiihook_c_backtrace(&ctx, YUKIIHOOK_C_BACKTRACE_ACCURATE, frames, 3U, &count) ==
                   YUKIIHOOK_C_SUCCESS &&
               count == 3U && frames[1].sp == resumed_sp &&
               reinterpret_cast<uintptr_t>(frames[1].pc) == interrupted &&
               frames[2].sp == resumed_sp + sizeof(uintptr_t) &&
               reinterpret_cast<uintptr_t>(frames[2].pc) == frames[2].sp);
    ++pc;
  }
  pc = reinterpret_cast<uintptr_t>(yh_cfi_stack_rows);
  frames[1].struct_size = 0x12345678U;
  const auto trace = [&](size_t cap) {
    TEST_CHECK(yukiihook_c_backtrace(&ctx, YUKIIHOOK_C_BACKTRACE_ACCURATE, cap ? frames : nullptr,
                                     cap, &count) == YUKIIHOOK_C_SUCCESS);
    return count;
  };
  TEST_CHECK(trace(2U) == 1U && frames[0].sp == sp && frames[1].struct_size == 0x12345678U &&
             trace(0U) == 1U);
  stack[4] = static_cast<uintptr_t>(++pc);
  TEST_CHECK(trace(2U) == 1U && frames[1].struct_size == 0x12345678U);
  stack[4] = 0x12345U;
  TEST_CHECK(trace(2U) == 2U && frames[1].sp == sp &&
             reinterpret_cast<uintptr_t>(frames[1].pc) == stack[4]);
}

void test_x86_cfi_register_availability() {
  yukiihook_c_register_context ctx{};
  ctx.struct_size = sizeof(ctx);
#if YUKIIHOOK_ARCH_X64
  ctx.arch = YUKIIHOOK_C_ARCH_X64;
  auto &ip = ctx.regs.x64.rip, &sp = ctx.regs.x64.rsp, &fp = ctx.regs.x64.rbp,
       &bx = ctx.regs.x64.rbx, &ax = ctx.regs.x64.rax;
#else
  ctx.arch = YUKIIHOOK_C_ARCH_X86;
  auto &ip = ctx.regs.x86.eip, &sp = ctx.regs.x86.esp, &fp = ctx.regs.x86.ebp,
       &bx = ctx.regs.x86.ebx, &ax = ctx.regs.x86.eax;
#endif
  uintptr_t stack[8]{};
  const uintptr_t base = reinterpret_cast<uintptr_t>(stack);
  const uintptr_t inner = reinterpret_cast<uintptr_t>(yh_cfi_inner_rows);
  const uintptr_t caller = reinterpret_cast<uintptr_t>(yh_cfi_caller_rows);
  yukiihook_c_backtrace_frame frames[3]{};
  auto unwind = [&](uintptr_t pc) {
    ip = pc;
    sp = base;
    size_t count = 0U;
    TEST_CHECK(yukiihook_c_backtrace(&ctx, YUKIIHOOK_C_BACKTRACE_ACCURATE, frames, 3U, &count) ==
               YUKIIHOOK_C_SUCCESS);
    return count;
  };
  bx = base + 3U * sizeof(uintptr_t);
  ax = base + 4U * sizeof(uintptr_t);
  for (uintptr_t i = 0U; i < 3U; ++i) {
    stack[0] = caller + i + 1U;
    const uintptr_t cfa = base + 2U * sizeof(uintptr_t);
    const uintptr_t preserved_pc[] = {bx, cfa + (bx & 1U), ax};
    const uintptr_t recovered_pc[] = {ax, cfa + (ax & 1U), ax};
    TEST_CHECK(unwind(inner) == 3U && reinterpret_cast<uintptr_t>(frames[2].pc) == preserved_pc[i]);
    TEST_CHECK(unwind(inner + 1U) == 2U && reinterpret_cast<uintptr_t>(frames[1].pc) == stack[0]);
    TEST_CHECK(unwind(inner + 2U) == 3U &&
               reinterpret_cast<uintptr_t>(frames[2].pc) == recovered_pc[i]);
  }
  bx = 0U;
  stack[0] = caller + 2U;
  TEST_CHECK(unwind(inner) == 3U &&
             reinterpret_cast<uintptr_t>(frames[2].pc) == base + 2U * sizeof(uintptr_t));
  stack[0] = caller + 4U;
  TEST_CHECK(unwind(inner + 1U) == 3U &&
             reinterpret_cast<uintptr_t>(frames[2].pc) == base + 2U * sizeof(uintptr_t));
  bx = base;
  const uintptr_t xmm = reinterpret_cast<uintptr_t>(yh_cfi_xmm_rows);
  for (uintptr_t i = 0U; i < 2U; ++i) {
    stack[0] = caller + 1U;
    TEST_CHECK(unwind(xmm + i) == 2U && reinterpret_cast<uintptr_t>(frames[1].pc) == stack[0]);
    stack[0] = caller + 4U;
    TEST_CHECK(unwind(xmm + i) == 3U &&
               reinterpret_cast<uintptr_t>(frames[2].pc) == base + 2U * sizeof(uintptr_t));
  }
  stack[0] = caller + 1U;
  TEST_CHECK(unwind(xmm + 2U) == 1U && unwind(xmm + 3U) == 3U &&
             reinterpret_cast<uintptr_t>(frames[2].pc) == bx);
  stack[0] = 0x12340U;
  stack[5] = 0x23451U;
  fp = reinterpret_cast<uintptr_t>(&stack[4]);
  TEST_CHECK(unwind(xmm + 2U) == 2U && reinterpret_cast<uintptr_t>(frames[1].pc) == stack[5] &&
             unwind(inner) == 3U && unwind(inner + 3U) == 2U);
  stack[0] = caller + 1U;
  bx = 0U;
  TEST_CHECK(unwind(inner) == 2U && unwind(inner + 1U) == 3U);
  stack[0] = reinterpret_cast<uintptr_t>(yh_cfi_stack_rows) + 1U;
  TEST_CHECK(unwind(inner + 1U) == 2U);
  stack[1] = 0x12345U;
  TEST_CHECK(unwind(inner + 1U) == 3U);
  stack[1] = 0U;
  stack[0] = caller + 5U;
  TEST_CHECK(unwind(inner + 1U) == 2U);
  // The CFA needs unavailable BX. Only an independent null return address
  // in AX or at [AX] should suppress the readable frame-pointer fallback.
  for (uintptr_t offset : {3U, 6U, 7U, 10U, 11U, 12U, 13U}) {
    stack[0] = caller + offset;
    for (uintptr_t value : {1U, 0U}) {
      stack[2] = value;
      ax = offset == 7U ? reinterpret_cast<uintptr_t>(&stack[2]) : value;
      TEST_CHECK(unwind(inner + 1U) == (value == 0U ? 2U : 3U));
      if (value != 0U) TEST_CHECK(reinterpret_cast<uintptr_t>(frames[2].pc) == stack[5]);
    }
  }
  for (uintptr_t offset : {8U, 9U, 14U}) {
    stack[0] = caller + offset;
    TEST_CHECK(unwind(inner + 1U) == 3U && reinterpret_cast<uintptr_t>(frames[2].pc) == stack[5]);
  }
  fp = 0U;
  TEST_CHECK(unwind(inner + 5U) == 1U);
  constexpr uintptr_t bp_column = YUKIIHOOK_ARCH_X64 ? 6U : 5U;
  fp = reinterpret_cast<uintptr_t>(&stack[4]);
  stack[4] = base;
  stack[5] = reinterpret_cast<uintptr_t>(yh_cfi_register_rows) + bp_column + 1U;
  TEST_CHECK(unwind(0x12340U) == 3U && reinterpret_cast<uintptr_t>(frames[2].pc) == base &&
             frames[2].sp == reinterpret_cast<uintptr_t>(stack + 7));
  size_t count = 0U;
  TEST_CHECK(yukiihook_c_backtrace(&ctx, YUKIIHOOK_C_BACKTRACE_FAST_FP, frames, 3U, &count) ==
                 YUKIIHOOK_C_SUCCESS &&
             count == 2U && reinterpret_cast<uintptr_t>(frames[1].pc) == stack[5]);
  const auto sv_pc = reinterpret_cast<uintptr_t>(yh_cfi_same_value_ra);
  yukiihook::backtracer::detail::UnwindModuleTable table{};
  TEST_CHECK(yukiihook::backtracer::detail::find_unwind_table_for_pc(sv_pc, false, false, &table));
  uint64_t regs[yukiihook::backtracer::detail::DwarfState::kMaxRegs]{};
  regs[YUKIIHOOK_ARCH_X64 ? 7U : 4U] = base;
  regs[YUKIIHOOK_ARCH_X64 ? 16U : 8U] = caller + 1U;
  uintptr_t next = 0U;
  TEST_CHECK(!yukiihook::backtracer::detail::step_dwarf_eh_frame(
      table.vmas, table.vma_count, table.eh_frame_hdr, sv_pc, true, regs, &next));
  fp = 0U;
  TEST_CHECK(unwind(sv_pc) == 1U);
}

void test_x86_cfi_expressions() {
  yukiihook_c_register_context context{};
  context.struct_size = sizeof(context);
  const uintptr_t sp = reinterpret_cast<uintptr_t>(&context);
#if YUKIIHOOK_ARCH_X64
  context.arch = YUKIIHOOK_C_ARCH_X64;
  using Gpr = yukiihook_c_x64_context;
  auto& r = context.regs.x64;
  uint64_t Gpr::* const columns[] = {
      &Gpr::rax, &Gpr::rdx, &Gpr::rcx, &Gpr::rbx, &Gpr::rsi, &Gpr::rdi, &Gpr::rbp, &Gpr::rsp,
      &Gpr::r8,  &Gpr::r9,  &Gpr::r10, &Gpr::r11, &Gpr::r12, &Gpr::r13, &Gpr::r14, &Gpr::r15};
  auto &ctx_sp = r.rsp, &fp = r.rbp, &pc = r.rip;
#else
  context.arch = YUKIIHOOK_C_ARCH_X86;
  using Gpr = yukiihook_c_x86_context;
  auto& r = context.regs.x86;
  uint32_t Gpr::* const columns[] = {&Gpr::eax, &Gpr::ecx, &Gpr::edx, &Gpr::ebx,
                                     &Gpr::esp, &Gpr::ebp, &Gpr::esi, &Gpr::edi};
  auto &ctx_sp = r.esp, &fp = r.ebp, &pc = r.eip;
#endif
  uintptr_t value = 0x12345U;
  for (const auto reg : columns) r.*reg = value++;
  ctx_sp = sp;
  yukiihook_c_backtrace_frame frames[4]{};
  auto unwind = [&](uintptr_t ip) {
    pc = ip;
    size_t total = 0U;
    TEST_CHECK(yukiihook_c_backtrace(&context, YUKIIHOOK_C_BACKTRACE_ACCURATE, frames, 4U,
                                     &total) == YUKIIHOOK_C_SUCCESS);
    return total;
  };
  const uintptr_t register_rows = reinterpret_cast<uintptr_t>(yh_cfi_register_rows);
  size_t row = 0U;
  for (const auto reg : columns) {
    TEST_CHECK(unwind(register_rows + row++) == 2U &&
               reinterpret_cast<uintptr_t>(frames[1].pc) == r.*reg &&
               frames[1].sp == sp + sizeof(uintptr_t));
  }
  uintptr_t fallback[] = {0U, 0x23451U};
  ctx_sp = reinterpret_cast<uintptr_t>(fallback);
  r.*columns[0] = 0U;
  for (size_t i = 0U; i < 2U; ++i, ++row) {
    fp = 0U;
    TEST_CHECK(unwind(register_rows + row) == 1U);
    fp = ctx_sp;
    TEST_CHECK(unwind(register_rows + row) == 2U &&
               reinterpret_cast<uintptr_t>(frames[1].pc) == fallback[1]);
  }
  TEST_CHECK(unwind(register_rows) == 1U);
  ctx_sp = sp;
  fp = 0U;
  const uintptr_t expression_rows = reinterpret_cast<uintptr_t>(yh_cfi_expression_rows);
  for (size_t i : {size_t{0}, size_t{7}, size_t{8}, size_t{15}}) {
    const uintptr_t cfa = sp + sizeof(uintptr_t) * (i < 8U ? 1U : 2U);
    TEST_CHECK(unwind(expression_rows + i) == 2U && frames[1].sp == cfa &&
               reinterpret_cast<uintptr_t>(frames[1].pc) == cfa + 1U);
  }
  r.*columns[0] = 0U;
  for (size_t i = 16U; i < 21U; ++i) TEST_CHECK(unwind(expression_rows + i) == 1U);
  const uintptr_t constant_rows = reinterpret_cast<uintptr_t>(yh_cfi_constant_rows);
  for (size_t i = 0U; i < 8U; ++i) {
    TEST_CHECK(unwind(constant_rows + i) == 2U && frames[1].sp == sp + 128U &&
               reinterpret_cast<uintptr_t>(frames[1].pc) == sp + 129U);
  }
  constexpr size_t words = 16U / sizeof(uintptr_t);
  alignas(16) uintptr_t aligned[words]{};
  aligned[words - 1U] = 0x12345U;
  for (auto& slot : aligned) {
    ctx_sp = reinterpret_cast<uintptr_t>(&slot);
    TEST_CHECK(unwind(reinterpret_cast<uintptr_t>(yh_cfi_realigned_row)) == 2U &&
               frames[1].sp == reinterpret_cast<uintptr_t>(aligned + words) &&
               reinterpret_cast<uintptr_t>(frames[1].pc) == aligned[words - 1U]);
  }
  const uintptr_t unsupported_rows = reinterpret_cast<uintptr_t>(yh_cfi_unsupported_reg_rows);
  const uintptr_t plain_caller_pc = reinterpret_cast<uintptr_t>(yh_cfi_plain_caller_row) + 1U;
  uintptr_t bx_stack[2]{plain_caller_pc, 0U};
  const uintptr_t outer_pc = reinterpret_cast<uintptr_t>(&bx_stack[2]) + 1U;
  bx_stack[1] = outer_pc;
  yukiihook_c_register_context bx_ctx{};
  bx_ctx.struct_size = sizeof(bx_ctx);
  bx_ctx.arch = YUKIIHOOK_ARCH_X64 ? YUKIIHOOK_C_ARCH_X64 : YUKIIHOOK_C_ARCH_X86;
#if YUKIIHOOK_ARCH_X64
  auto &bx_pc = bx_ctx.regs.x64.rip, &bx_sp = bx_ctx.regs.x64.rsp, &bx_reg = bx_ctx.regs.x64.rbx;
#else
  auto &bx_pc = bx_ctx.regs.x86.eip, &bx_sp = bx_ctx.regs.x86.esp, &bx_reg = bx_ctx.regs.x86.ebx;
#endif
  bx_sp = reinterpret_cast<uintptr_t>(&bx_stack[0]);
  bx_reg = plain_caller_pc;
  size_t total = 0U;
  for (size_t bad_or_good : {size_t{0U}, size_t{1U}}) {
    bx_pc = unsupported_rows + bad_or_good;
    TEST_CHECK(yukiihook_c_backtrace(&bx_ctx, YUKIIHOOK_C_BACKTRACE_ACCURATE, frames, 4U, &total) ==
                   YUKIIHOOK_C_SUCCESS &&
               total == 3U && reinterpret_cast<uintptr_t>(frames[2].pc) == outer_pc);
  }
  for (size_t bad : {size_t{2U}, size_t{3U}}) {
    bx_pc = unsupported_rows + bad;
    TEST_CHECK(yukiihook_c_backtrace(&bx_ctx, YUKIIHOOK_C_BACKTRACE_ACCURATE, frames, 4U, &total) ==
                   YUKIIHOOK_C_SUCCESS &&
               total == 1U);
  }

  // Constant DW_OP_shl >= word width must fail strict native FDE validation, and UD2 at
  // descriptor.region_end (+ i386 kCallerThunkPush %esp-relative expressions) must build cleanly.
  const auto ud2_pc = reinterpret_cast<uintptr_t>(&yh_cfi_ud2_end);
  yukiihook::backtracer::detail::UnwindModuleTable mod_tbl{};
  TEST_CHECK(
      yukiihook::backtracer::detail::find_unwind_table_for_pc(ud2_pc, false, false, &mod_tbl));
  int lease_tag = 0;
  const yukiihook::backtracer::detail::NativeUnwindSource native_src{
      mod_tbl.vmas, mod_tbl.vma_count, mod_tbl.eh_frame_hdr, &lease_tag};
  yukiihook::backtracer::detail::NativeUnwindRow row_probe{};
  TEST_CHECK(!yukiihook::backtracer::detail::find_native_unwind_row(
      native_src, reinterpret_cast<uintptr_t>(&yh_cfi_bad_const_shl), &row_probe));
  TEST_CHECK(yukiihook::backtracer::detail::find_native_unwind_row(native_src, ud2_pc, &row_probe));
  {
    namespace intel = yukiihook::arch::x86;
    intel::BlockPlan ud2_plan{};
    uint8_t cfi_buf[512]{};
    yukiihook::reloc_unwind::Result cfi_res{};
#if YUKIIHOOK_ARCH_X64
    intel::BlockRelays relays{};
    relays.resume = ud2_pc + 0x1000U;
    TEST_CHECK(intel::plan_block(intel::Mode::kX64, reinterpret_cast<const uint8_t*>(ud2_pc), 6U,
                                 ud2_pc, ud2_pc + 0x800U, 6U, {}, relays,
                                 &ud2_plan) == intel::Error::kNone);
    const yukiihook::reloc_unwind::Spec spec{&ud2_plan, native_src};
    TEST_CHECK(yukiihook::reloc_unwind::build_x64(spec, cfi_buf, sizeof(cfi_buf), &cfi_res) ==
               yukiihook::reloc_unwind::Error::kNone);
    TEST_CHECK(
        yukiihook::reloc_unwind::build_resume_relay_x64(spec, cfi_buf, sizeof(cfi_buf), &cfi_res) ==
        yukiihook::reloc_unwind::Error::kNone);
#else
    TEST_CHECK(intel::plan_block(intel::Mode::kX86, reinterpret_cast<const uint8_t*>(ud2_pc), 6U,
                                 ud2_pc, ud2_pc + 0x800U, 6U, {},
                                 &ud2_plan) == intel::Error::kNone);
    const yukiihook::reloc_unwind::Spec spec{&ud2_plan, native_src};
    TEST_CHECK(yukiihook::reloc_unwind::build_x86(spec, cfi_buf, sizeof(cfi_buf), &cfi_res) ==
               yukiihook::reloc_unwind::Error::kNone);

    const auto thunk_pc = reinterpret_cast<uintptr_t>(&yh_cfi_x86_thunk_sp_expr);
    intel::BlockPolicy tpol{};
    tpol.caller_thunk_push_offset = 0U;
    tpol.caller_thunk_push_length = 4U;
    tpol.caller_thunk_pop_register = 6U;
    tpol.caller_thunk_push_target = reinterpret_cast<uintptr_t>(&yukiihook_x86_push_thunk_caller);
    intel::BlockPlan tplan{};
    TEST_CHECK(intel::plan_block(intel::Mode::kX86, reinterpret_cast<const uint8_t*>(thunk_pc), 5U,
                                 thunk_pc, thunk_pc + 0x800U, 5U, tpol,
                                 &tplan) == intel::Error::kNone &&
               tplan.instructions[0].form == intel::BlockForm::kCallerThunkPush);
    alignas(16) uint8_t carrier_sim[yukiihook::elf_image::kMappedSize]{};
    const yukiihook::reloc_unwind::Spec tspec{&tplan, native_src};
    yukiihook::reloc_unwind::Result tres{};
    TEST_CHECK(yukiihook::reloc_unwind::build_x86(tspec, carrier_sim + tspec.cfi_rva,
                                                  yukiihook::elf_image::kMappedSize - tspec.cfi_rva,
                                                  &tres) == yukiihook::reloc_unwind::Error::kNone);
    const uintptr_t sim_base = reinterpret_cast<uintptr_t>(carrier_sim);
    const yukiihook::bounds_detail::VmaRange sim_range{sim_base, sim_base + sizeof(carrier_sim)};
    const yukiihook::backtracer::detail::NativeUnwindSource sim_src{&sim_range, 1U, 0U, &lease_tag};
    const uintptr_t emitted_fde = sim_base + tspec.cfi_rva + tres.fde.fde_offset;
    const uintptr_t mid_pc = sim_base + tspec.code_rva + tplan.instructions[0].output_offset +
                             tplan.instructions[0].decoded.length;
    yukiihook::backtracer::detail::NativeUnwindRow mid_row{};
    TEST_CHECK(yukiihook::backtracer::detail::read_native_unwind_fde(sim_src, emitted_fde, mid_pc,
                                                                     &mid_row));
    // Verify intermediate post-push row has DW_CFA_def_cfa_expression and DW_CFA_val_expression
    // adjusting %esp by +4 across CFA, %esp (reg 4), and %ebx (reg 3 = reg 4).
    TEST_CHECK(mid_row.state.cfa_expression_size != 0U &&
               mid_row.state.rules[4].kind ==
                   yukiihook::backtracer::detail::DwarfState::RuleKind::kValExpression &&
               mid_row.state.rules[3].kind ==
                   yukiihook::backtracer::detail::DwarfState::RuleKind::kValExpression);
#endif
  }
}

void test_x86_backtrace_context() {
  const uintptr_t entry = reinterpret_cast<uintptr_t>(&x86_dwarf_leaf);
  uintptr_t stack[] = {0x12345U, 0U, 0U, 0x23457U};
  const uintptr_t sp = reinterpret_cast<uintptr_t>(stack);
  yukiihook_c_register_context ctx{};
  ctx.struct_size = sizeof(ctx);
  yukiihook_c_backtrace_frame frames[4]{};
  size_t total = 0;
  auto set_ctx = [&](uintptr_t pc, uintptr_t fp, uintptr_t stack_pointer) {
#if YUKIIHOOK_ARCH_X64
    ctx.arch = YUKIIHOOK_C_ARCH_X64;
    ctx.regs.x64.rip = pc;
    ctx.regs.x64.rbp = fp;
    ctx.regs.x64.rsp = stack_pointer;
#else
    ctx.arch = YUKIIHOOK_C_ARCH_X86;
    ctx.regs.x86.eip = pc;
    ctx.regs.x86.ebp = fp;
    ctx.regs.x86.esp = stack_pointer;
#endif
  };
  set_ctx(entry, 0U, sp);
  TEST_CHECK(yukiihook_c_backtrace(&ctx, YUKIIHOOK_C_BACKTRACE_ACCURATE, frames, 4, &total) ==
                 YUKIIHOOK_C_SUCCESS &&
             total == 2 && reinterpret_cast<uintptr_t>(frames[1].pc) == stack[0] &&
             frames[1].sp == sp + sizeof(uintptr_t));
  stack[0] = 0U;
  for (uintptr_t pc : {entry, reinterpret_cast<uintptr_t>(yh_cfi_stack_rows) + 2U,
                       reinterpret_cast<uintptr_t>(yh_cfi_stack_rows) + 4U}) {
    set_ctx(pc, reinterpret_cast<uintptr_t>(stack + 2), sp);
    TEST_CHECK(yukiihook_c_backtrace(&ctx, YUKIIHOOK_C_BACKTRACE_ACCURATE, frames, 4, &total) ==
                   YUKIIHOOK_C_SUCCESS &&
               total == 1);
  }
  TEST_CHECK(yukiihook_c_backtrace(&ctx, YUKIIHOOK_C_BACKTRACE_FAST_FP, frames, 4, &total) ==
                 YUKIIHOOK_C_SUCCESS &&
             total == 2 && reinterpret_cast<uintptr_t>(frames[1].pc) == stack[3]);
  set_ctx(reinterpret_cast<uintptr_t>(yh_cfi_stack_rows) + 3U, 0U, sp);
#if YUKIIHOOK_ARCH_X64
  ctx.regs.x64.r9 = 1U;
#else
  ctx.regs.x86.ecx = 1U;
#endif
  stack[2] = reinterpret_cast<uintptr_t>(&stack[3]);
  TEST_CHECK(yukiihook_c_backtrace(&ctx, YUKIIHOOK_C_BACKTRACE_ACCURATE, frames, 4, &total) ==
                 YUKIIHOOK_C_SUCCESS &&
             total == 2 && reinterpret_cast<uintptr_t>(frames[1].pc) == stack[3] &&
             frames[1].sp == sp + sizeof(stack));
  ctx.arch = YUKIIHOOK_C_ARCH_UNKNOWN;
  TEST_CHECK(yukiihook_c_backtrace(&ctx, YUKIIHOOK_C_BACKTRACE_ACCURATE, frames, 4, &total) ==
                 YUKIIHOOK_C_INVALID_ARGUMENT &&
             total == 0);
  const size_t page = yukiihook::raw_sys::page_size(), stride = (1U << 20U) + page;
  auto* base = static_cast<uint8_t*>(mmap(nullptr, 2U * stride + page, PROT_READ | PROT_WRITE,
                                          MAP_PRIVATE | MAP_ANONYMOUS, -1, 0));
  TEST_CHECK(base != MAP_FAILED);
  auto* first = reinterpret_cast<uintptr_t*>(base + stride);
  auto* second = reinterpret_cast<uintptr_t*>(base + 2U * stride);
  first[0] = reinterpret_cast<uintptr_t>(second);
  first[1] = 0x23457U;
  second[0] = 0U;
  second[1] = 0x34568U;
  set_ctx(0x12346U, reinterpret_cast<uintptr_t>(first), reinterpret_cast<uintptr_t>(base));
  TEST_CHECK(yukiihook_c_backtrace(&ctx, YUKIIHOOK_C_BACKTRACE_FAST_FP, frames, 4, &total) ==
                 YUKIIHOOK_C_SUCCESS &&
             total == 3U && reinterpret_cast<uintptr_t>(frames[2].pc) == second[1]);
  TEST_CHECK(mprotect(base + stride + page, page, PROT_NONE) == 0 &&
             yukiihook_c_backtrace(&ctx, YUKIIHOOK_C_BACKTRACE_ACCURATE, frames, 4, &total) ==
                 YUKIIHOOK_C_SUCCESS &&
             total == 2U);
  TEST_CHECK(munmap(base, 2U * stride + page) == 0);
}
#endif

#if YUKIIHOOK_ENABLE_PATTERN_SCAN && (YUKIIHOOK_ARCH_X64 || YUKIIHOOK_ARCH_X86)
void test_x86_live_insn_target() {
  const size_t ps = yukiihook::raw_sys::page_size();
  auto* pages = static_cast<uint8_t*>(
      mmap(nullptr, ps * 2, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0));
  TEST_CHECK(pages != MAP_FAILED);
  uint8_t* boundary = pages + ps;
  boundary[-2] = 0xeb;
  boundary[-1] = 0xf8;
  TEST_CHECK(mprotect(boundary, ps, PROT_NONE) == 0);
  yukiihook_c_insn_target_info info{};
  info.struct_size = sizeof(info);
  TEST_CHECK(yukiihook_c_decode_insn_target(boundary - 2, 0, &info) == YUKIIHOOK_C_SUCCESS &&
             info.ref_kind == YUKIIHOOK_C_INSN_REF_BRANCH && info.target_address == boundary - 8);
  boundary[-2] = 0xe8;
  TEST_CHECK(yukiihook_c_decode_insn_target(boundary - 2, 0, &info) ==
             YUKIIHOOK_C_INVALID_ARGUMENT);
  const uint8_t invalid_move[] = {0xc5, 0xea, 0x11, 0x05};
  std::memcpy(boundary - sizeof(invalid_move), invalid_move, sizeof(invalid_move));
  TEST_CHECK(yukiihook_c_decode_insn_target(boundary - sizeof(invalid_move), 0, &info) ==
             YUKIIHOOK_C_UNSUPPORTED_INSTRUCTION);
  TEST_CHECK(mprotect(boundary, ps, PROT_READ | PROT_WRITE) == 0);

  uint8_t *insn = boundary - 3, *slot = pages + 32;
  const uintptr_t pointee = reinterpret_cast<uintptr_t>(pages + 128);
  std::memcpy(slot, &pointee, sizeof(pointee));
  const uint32_t enc = YUKIIHOOK_ARCH_X64
                           ? static_cast<uint32_t>(slot - (insn + 6))
                           : static_cast<uint32_t>(reinterpret_cast<uintptr_t>(slot));
  std::memcpy(insn + 2, &enc, sizeof(enc));
  insn[0] = 0xff;
  insn[1] = 0x15;
  TEST_CHECK(yukiihook_c_decode_insn_target(insn, 0, &info) == YUKIIHOOK_C_SUCCESS &&
             info.target_address == slot);
  TEST_CHECK(yukiihook_c_decode_insn_target(insn, YUKIIHOOK_C_DECODE_DEREF_GOT, &info) ==
                 YUKIIHOOK_C_SUCCESS &&
             reinterpret_cast<uintptr_t>(info.target_address) == pointee);
  insn[0] = 0x8d;
  TEST_CHECK(yukiihook_c_decode_insn_target(insn, 0, &info) == YUKIIHOOK_C_SUCCESS &&
             info.ref_kind == YUKIIHOOK_C_INSN_REF_CODE_OR_DATA_ADDR &&
             info.target_address == slot);
  TEST_CHECK(yukiihook_c_decode_insn_target(insn, YUKIIHOOK_C_DECODE_ARM, &info) ==
             YUKIIHOOK_C_INVALID_ARGUMENT);
#if YUKIIHOOK_ARCH_X64
  auto* abs_seq = pages + 768U;
  constexpr uint64_t abs_target = 0x1122334455667788ULL;
  for (unsigned reg : {0U, 15U}) {
    abs_seq[0] = static_cast<uint8_t>(0x48U | (reg >> 3U));
    abs_seq[1] = static_cast<uint8_t>(0xb8U | (reg & 7U));
    std::memcpy(abs_seq + 2, &abs_target, sizeof(abs_target));
    size_t pos = 10U;
    if (reg >= 8U) abs_seq[pos++] = 0x41U;
    abs_seq[pos++] = 0xffU;
    abs_seq[pos++] = static_cast<uint8_t>(0xd0U | (reg & 7U));
    TEST_CHECK(yukiihook_c_decode_insn_target(abs_seq, YUKIIHOOK_C_DECODE_DEFAULT, &info) ==
                   YUKIIHOOK_C_SUCCESS &&
               info.insn_size == pos && info.ref_kind == YUKIIHOOK_C_INSN_REF_CALL &&
               reinterpret_cast<uintptr_t>(info.target_address) == abs_target);
  }
  TEST_CHECK(yukiihook_c_decode_insn_target(abs_seq, YUKIIHOOK_C_DECODE_SINGLE_INSN, &info) ==
             YUKIIHOOK_C_UNSUPPORTED_INSTRUCTION);
  auto* pabs = boundary - 11;
  pabs[0] = 0x49U;
  pabs[1] = 0xbfU;
  std::memcpy(pabs + 2, &abs_target, sizeof(abs_target));
  pabs[10] = 0x41U;
  boundary[0] = 0xffU;
  boundary[1] = 0xe7U;
  TEST_CHECK(mprotect(pages, ps * 2U, PROT_EXEC) == 0);
  yukiihook::bounds_detail::ParsedVma vb{}, va{};
  TEST_CHECK(yukiihook::bounds_detail::query_covering_vma(reinterpret_cast<uintptr_t>(pabs), &vb) &&
             yukiihook_c_decode_insn_target(pabs, 0U, &info) == YUKIIHOOK_C_SUCCESS &&
             info.insn_size == 13U && info.ref_kind == YUKIIHOOK_C_INSN_REF_BRANCH &&
             yukiihook::bounds_detail::query_covering_vma(reinterpret_cast<uintptr_t>(pabs), &va) &&
             va.prot == vb.prot);
  TEST_CHECK(mprotect(pages, ps * 2U, PROT_READ | PROT_WRITE) == 0);
#endif
#if YUKIIHOOK_ARCH_X86
  auto *seq = pages + 512U, *thunk = pages + 256U;
  const uint8_t thunk_bytes[] = {0xf3, 0x0f, 0x1e, 0xfb, 0x8b, 0x1c, 0x24, 0xc3};
  std::memcpy(thunk, thunk_bytes, sizeof(thunk_bytes));
  seq[0] = 0xe8;
  const uint32_t cdisp = static_cast<uint32_t>(reinterpret_cast<uintptr_t>(thunk) -
                                               reinterpret_cast<uintptr_t>(seq + 5));
  std::memcpy(seq + 1, &cdisp, 4);
  seq[5] = 0x81;
  seq[6] = 0xc3;
  const uint32_t adj = static_cast<uint32_t>(reinterpret_cast<uintptr_t>(slot) -
                                             reinterpret_cast<uintptr_t>(seq + 5) - 4U);
  std::memcpy(seq + 7, &adj, 4);
  seq[11] = 0x8b;
  seq[12] = 0x83;
  seq[13] = 0x04;
  seq[14] = 0;
  seq[15] = 0;
  seq[16] = 0;
  TEST_CHECK(yukiihook_c_decode_insn_target(seq, YUKIIHOOK_C_DECODE_SINGLE_INSN, &info) ==
                 YUKIIHOOK_C_SUCCESS &&
             info.insn_size == 5U && info.target_address == thunk);
  TEST_CHECK(yukiihook_c_decode_insn_target(seq, YUKIIHOOK_C_DECODE_DEFAULT, &info) ==
                 YUKIIHOOK_C_SUCCESS &&
             info.insn_size == 17U && info.target_address == slot);
  TEST_CHECK(yukiihook_c_decode_insn_target(seq, YUKIIHOOK_C_DECODE_DEREF_GOT, &info) ==
                 YUKIIHOOK_C_SUCCESS &&
             reinterpret_cast<uintptr_t>(info.target_address) == pointee);
  thunk[7] = 0x90;
  TEST_CHECK(yukiihook_c_decode_insn_target(seq, 0U, &info) == YUKIIHOOK_C_SUCCESS &&
             info.insn_size == 5U && info.target_address == thunk);
  thunk[7] = 0xc3;
  const uint32_t bad_disp = static_cast<uint32_t>(reinterpret_cast<uintptr_t>(boundary) -
                                                  reinterpret_cast<uintptr_t>(seq + 5) - adj);
  std::memcpy(seq + 13, &bad_disp, 4);
  TEST_CHECK(mprotect(boundary, ps, PROT_NONE) == 0 &&
             yukiihook_c_decode_insn_target(seq, YUKIIHOOK_C_DECODE_DEREF_GOT, &info) ==
                 YUKIIHOOK_C_NOT_FOUND);
  TEST_CHECK(mprotect(boundary, ps, PROT_READ | PROT_WRITE) == 0);
#endif
  insn[0] = 0xe9;
  const int32_t back = -9;
  std::memcpy(insn + 1, &back, sizeof(back));
  TEST_CHECK(mprotect(pages, ps * 2U, PROT_EXEC) == 0);
  yukiihook::bounds_detail::ParsedVma bf{}, bs{}, af{}, as{};
  TEST_CHECK(
      yukiihook::bounds_detail::query_covering_vma(reinterpret_cast<uintptr_t>(insn), &bf) &&
      yukiihook::bounds_detail::query_covering_vma(reinterpret_cast<uintptr_t>(boundary), &bs));
  TEST_CHECK(yukiihook_c_decode_insn_target(insn, 0, &info) == YUKIIHOOK_C_SUCCESS &&
             info.insn_size == 5U && info.target_address == insn - 4);
  TEST_CHECK(
      yukiihook::bounds_detail::query_covering_vma(reinterpret_cast<uintptr_t>(insn), &af) &&
      yukiihook::bounds_detail::query_covering_vma(reinterpret_cast<uintptr_t>(boundary), &as) &&
      af.prot == bf.prot && as.prot == bs.prot);
  TEST_CHECK(munmap(pages, ps * 2) == 0);
}
#endif

void test_pattern_scan_xom_insn_and_recorder() {
#if YUKIIHOOK_ENABLE_PATTERN_SCAN
  const size_t ps = yukiihook::raw_sys::page_size();
  void* page = mmap(nullptr, ps * 2U, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  TEST_CHECK(page != MAP_FAILED);
  auto* bytes = static_cast<uint8_t*>(page);
  std::memset(bytes, 0x90, ps * 2U);
  const uint8_t sig[8] = {0xfdU, 0x7bU, 0xbfU, 0xa9U, 0xfdU, 0x03U, 0x55U, 0xaaU};
  const uint8_t mask[8] = {0xffU, 0xffU, 0x00U, 0xffU, 0xffU, 0x0fU, 0xf0U, 0xffU};
  std::memcpy(bytes + 64U, sig, sizeof(sig));
  std::memcpy(bytes + ps - 16U, sig, sizeof(sig));
  std::memcpy(bytes + ps + 32U, sig, sizeof(sig));
  void* hits[4]{};
  size_t total = 0U;
  TEST_CHECK(yukiihook_c_scan_masked(bytes + ps - 20U, 64U, sig, mask, sizeof(sig), 0U, hits, 4U,
                                     &total) == YUKIIHOOK_C_SUCCESS &&
             total == 2U && mprotect(bytes, ps, PROT_NONE) == 0 &&
             yukiihook_c_scan_masked(bytes, ps * 2U, sig, mask, sizeof(sig), 0U, hits, 4U,
                                     &total) == YUKIIHOOK_C_SUCCESS &&
             total == 1U && hits[0] == bytes + ps + 32U);
  if (mprotect(bytes, ps, PROT_READ | PROT_EXEC) == 0 && mprotect(bytes + ps, ps, PROT_EXEC) == 0) {
    uint8_t rb[8]{};
    TEST_CHECK(yukiihook::pattern_scan::scan_pattern_range(
                   bytes, ps * 2U, "FD 7B ?? A9 FD ?3 5? AA",
                   YUKIIHOOK_C_SCAN_EXEC_ONLY | YUKIIHOOK_C_SCAN_ALLOW_XOM, hits, 4U,
                   &total) == YUKIIHOOK_C_SUCCESS &&
               total == 3U &&
               yukiihook::detail::read_executable_bytes(
                   reinterpret_cast<uintptr_t>(bytes + ps + 32U), rb, sizeof(rb)) &&
               std::memcmp(rb, sig, sizeof(sig)) == 0);
  }
  TEST_CHECK(munmap(page, ps * 2U) == 0);
  using namespace yukiihook::insn_decode;
  yukiihook_c_insn_target_info info{sizeof(info), 0U, 0U, 0U, nullptr};
  const uint32_t adrp_ldr[2] = {0x90000010U, 0xf9400211U}, adrp_str[2] = {0x90000010U, 0xf9000211U};
  bool is_ptr_load = false;
  TEST_CHECK(decode_arm64_bytes(reinterpret_cast<const uint8_t*>(adrp_ldr), 8U, 0x400000ULL,
                                YUKIIHOOK_C_DECODE_DEREF_GOT, &info, &is_ptr_load) &&
             is_ptr_load &&
             decode_arm64_bytes(reinterpret_cast<const uint8_t*>(adrp_str), 8U, 0x400000ULL,
                                YUKIIHOOK_C_DECODE_DEREF_GOT, &info, &is_ptr_load) &&
             !is_ptr_load);
  auto lit = +[](uintptr_t a, uint32_t* w, void*) -> bool {
    return *w = (a == 0x200018U) ? 0x1234U : 0x2000U, true;
  };
  const uint32_t a32_got[2] = {0xe59f1010U, 0xe79f1001U};
  const uint16_t pld_lit[2] = {0xf89fU, 0xf010U};
  uint8_t defl[6]{};
  TEST_CHECK(decode_arm32_bytes(reinterpret_cast<const uint8_t*>(a32_got), 8U, 0x200000U, false,
                                YUKIIHOOK_C_DECODE_DEFAULT, lit, nullptr, &info) &&
             info.insn_size == 8U &&
             reinterpret_cast<uintptr_t>(info.target_address) == 0x201240U &&
             decode_arm32_bytes(reinterpret_cast<const uint8_t*>(pld_lit), 4U, 0x2002U, true, 0U,
                                nullptr, nullptr, &info, &is_ptr_load) &&
             !is_ptr_load && reinterpret_cast<uintptr_t>(info.target_address) == 0x2014U &&
             yukiihook::arm32::emit_thumb_deflector_jump(defl, 6U, 0x400002U, 0x408008U) == 6U &&
             decode_arm32_bytes(defl, 6U, 0x400002U, true, YUKIIHOOK_C_DECODE_DEFAULT, nullptr,
                                nullptr, &info) &&
             info.ref_kind == YUKIIHOOK_C_INSN_REF_BRANCH && info.insn_size == 6U);
#endif
#if YUKIIHOOK_ENABLE_RECORDER
  yukiihook::recorder::clear();
  const uint32_t w2[2] = {0x11U, 0x22U};
  TEST_CHECK(yukiihook::recorder::set_capacity(64U) == YUKIIHOOK_C_SUCCESS);
  yukiihook::recorder::record_event(YUKIIHOOK_C_REC_INSTALL, 0, 0, 0, 4U, 0x1000U, 0x2000U, 0x3000U,
                                    w2, "liba.so", "s1");
  yukiihook::recorder::record_event(YUKIIHOOK_C_REC_ATTACH, 0, 0, 0, 4U, 0x1010U, 0x2010U, 0x3010U,
                                    w2, "libb.so", "s2");
  yukiihook::recorder::record_event(YUKIIHOOK_C_REC_DETACH, 0, 0, 0, 4U, 0x1020U, 0x2020U, 0x3020U,
                                    w2, "libc.so", "s3");
  yukiihook_c_flight_record recs[8]{};
  size_t written = 0U;
  int fds[2] = {-1, -1};
  char dump_buf[256]{};
  TEST_CHECK(yukiihook::recorder::set_capacity(512U) == YUKIIHOOK_C_SUCCESS &&
             yukiihook::recorder::get_records(recs, 8U, &written) == YUKIIHOOK_C_SUCCESS &&
             written == 3U && recs[0].target_addr == 0x1000U &&
             yukiihook::recorder::set_capacity(2U) == YUKIIHOOK_C_SUCCESS &&
             yukiihook::recorder::get_records(recs, 8U, &written) == YUKIIHOOK_C_SUCCESS &&
             written == 2U && recs[0].target_addr == 0x1010U && pipe(fds) == 0 &&
             yukiihook_c_dump_records_fd(fds[1]) == YUKIIHOOK_C_SUCCESS && close(fds[1]) == 0 &&
             read(fds[0], dump_buf, sizeof(dump_buf) - 1U) > 0 &&
             std::strstr(dump_buf, "YukiIhook Flight Recorder") != nullptr && close(fds[0]) == 0 &&
             yukiihook::recorder::set_capacity(yukiihook::recorder::kDefaultCapacity) ==
                 YUKIIHOOK_C_SUCCESS);
  yukiihook::recorder::clear();
#endif
}

#if defined(__aarch64__)
__attribute__((noinline)) uint64_t gcs_sim_sum12(uint64_t a0, uint64_t a1, uint64_t a2, uint64_t a3,
                                                 uint64_t a4, uint64_t a5, uint64_t a6, uint64_t a7,
                                                 uint64_t a8, uint64_t a9, uint64_t a10,
                                                 uint64_t a11) {
  volatile uint64_t acc = a0 + a1 + a2 + a3 + a4 + a5 + a6 + a7;
  acc += a8 * 2ULL + a9 * 3ULL + a10 * 5ULL + a11 * 7ULL;
  return acc;
}
[[maybe_unused]] __attribute__((noinline)) double gcs_sim_sum10_f64(double d0, double d1, double d2,
                                                                    double d3, double d4, double d5,
                                                                    double d6, double d7, double d8,
                                                                    double d9) {
  volatile double acc = d0 + d1 + d2 + d3 + d4 + d5 + d6 + d7 + d8 * 10.0 + d9 * 100.0;
  return acc;
}
__attribute__((noinline)) int gcs_sim_throw(int x) {
  volatile int v = x;
  if (v < 0) throw std::runtime_error("gcs_unwind");
  return v * 3;
}
__attribute__((noinline)) uint64_t gcs_sim_inner(uint64_t x) {
  asm volatile("" : "+r"(x) : : "memory");
  return x + 17ULL;
}
__attribute__((noinline)) uint64_t gcs_sim_outer(uint64_t x) {
  asm volatile("" : "+r"(x) : : "memory");
  return gcs_sim_inner(x * 3ULL) + 5ULL;
}

#if YUKIIHOOK_ENABLE_SLOT_INTERCEPTOR
#if YUKIIHOOK_ENABLE_LISTENER
extern "C" uintptr_t yh_rt_gcs_read_fp();
__asm__(
    ".pushsection .text, \"ax\", %progbits\n"
    ".global yh_rt_gcs_read_fp\n.hidden yh_rt_gcs_read_fp\n"
    ".balign 4\n.type yh_rt_gcs_read_fp, %function\n"
    "yh_rt_gcs_read_fp:\n  hint #34\n  mov x0, x29\n  ret\n"
    ".size yh_rt_gcs_read_fp, .-yh_rt_gcs_read_fp\n.popsection\n");

void test_gcs_listener_native_fp() {
  uintptr_t entry_fp = 0U;
  auto slot = yukiihook::create_slot_listener();
  TEST_CHECK(slot.ok());
  __atomic_store_n(slot.value.original_slot(), reinterpret_cast<void*>(&yh_rt_gcs_read_fp),
                   __ATOMIC_RELEASE);
  yukiihook::InvocationListener listener{};
  listener.user_data = &entry_fp;
  listener.on_enter = [](yukiihook_c_invocation_context* ctx) {
    auto& regs = ctx->cpu_context->regs.arm64;
    *static_cast<uintptr_t*>(ctx->listener_user_data) = regs.fp;
    ctx->invocation_data[0] = regs.x[20];
    regs.x[20] = 0x789aU;
  };
  listener.on_leave = [](yukiihook_c_invocation_context* ctx) {
    auto& regs = ctx->cpu_context->regs.arm64;
    TEST_CHECK(regs.x[20] == 0x789aU);
    regs.x[20] = ctx->invocation_data[0];
  };
  auto handle = slot.value.add_listener(listener);
  TEST_CHECK(handle.ok());
  auto call = reinterpret_cast<decltype(&yh_rt_gcs_read_fp)>(slot.value.stub_entry());
  const uintptr_t actual = call();
  TEST_CHECK(actual == entry_fp &&
             actual == reinterpret_cast<uintptr_t>(__builtin_frame_address(0)));
  TEST_CHECK(slot.value.remove_listener(handle.value) == yukiihook::Error::kSuccess);
}
#endif

template <size_t... I>
void test_gcs_stack_arguments(std::index_sequence<I...>) {
  // Eight register arguments followed by more than 256 bytes of stack arguments.
  auto check = +[](decltype(uint64_t{I})... args) -> uint64_t {
    if (((args == 0U) && ...)) throw std::runtime_error("gcs_nested_unwind");
    return ((args == I + 1U) && ...) ? 17U : 0U;
  };
  using Fn = decltype(check);
  auto closure = yukiihook::create_slot_closure(check);
  TEST_CHECK(closure.ok());
  Fn volatile call = reinterpret_cast<Fn>(closure.value.stub_entry());
  TEST_CHECK(call((I + 1U)...) == 17U);
#if YUKIIHOOK_ENABLE_LISTENER
  auto slot = yukiihook::create_slot_listener();
  TEST_CHECK(slot.ok());
  __atomic_store_n(slot.value.original_slot(), closure.value.stub_entry(), __ATOMIC_RELEASE);
  yukiihook::InvocationListener listener{};
  listener.on_leave = [](yukiihook_c_invocation_context* ctx) {
    ++ctx->cpu_context->regs.arm64.x[0];
  };
  auto handle = slot.value.add_listener(listener);
  TEST_CHECK(handle.ok());
  call = reinterpret_cast<Fn>(slot.value.stub_entry());
  bool caught = false;
  try {
    (void)call((I * 0U)...);
  } catch (const std::runtime_error&) {
    caught = true;
  }
  TEST_CHECK(caught && call((I + 1U)...) == 18U);
  TEST_CHECK(slot.value.remove_listener(handle.value) == yukiihook::Error::kSuccess);
#endif
}
#endif

void test_gcs_strict_simulation(bool under_qemu) {
  using Sum12Fn = decltype(&gcs_sim_sum12);
  bool qb = false;
  if (under_qemu) {
    yukiihook::PatchBackend be{};
    be.kind = yukiihook::BackendKind::kCustom;
    be.patch_checked = yukiihook_c_userspace_patch_checked;
    be.capabilities = yukiihook::BackendCapabilities::kNoUserspaceQuiesce;
    TEST_CHECK(yukiihook::set_backend(be) == yukiihook::Error::kSuccess);
    qb = true;
  }

  yukiihook::set_gcs_override_for_test(1);
  TEST_CHECK(yukiihook::process_gcs_mode() == yukiihook::GcsMode::kEnabledStrict);
#if YUKIIHOOK_ENABLE_SLOT_INTERCEPTOR
#if YUKIIHOOK_ENABLE_LISTENER
  test_gcs_listener_native_fp();
#endif
  test_gcs_stack_arguments(std::make_index_sequence<48>{});
  using Recurse = int (*)(int);
  Recurse next = nullptr;
  auto recursive = yukiihook::create_slot_closure(
      +[](int depth) {
        auto* entry = yukiihook::current_hook_data<Recurse>();
        return depth == 0 ? 1 : 1 + (*entry)(depth - 1);
      },
      static_cast<void*>(&next));
  TEST_CHECK(recursive.ok());
  next = reinterpret_cast<Recurse>(recursive.value.stub_entry());
  TEST_CHECK(next(12) == 13 && recursive.value.destroy() == yukiihook::Error::kSuccess);
#endif
  {
    static int s_magic = 77;
    auto proxy_repl = +[](uint64_t a0, uint64_t a1, uint64_t a2, uint64_t a3, uint64_t a4,
                          uint64_t a5, uint64_t a6, uint64_t a7, uint64_t a8, uint64_t a9,
                          uint64_t a10, uint64_t a11) -> uint64_t {
      TEST_CHECK(yukiihook::current_hook_data<int>() == &s_magic);
      return yukiihook::current_original<Sum12Fn>()(a0, a1, a2, a3, a4, a5, a6, a7, a8, a9, a10,
                                                    a11) +
             uint64_t{1000};
    };
    yukiihook::InstallOptions popts{};
    popts.safe_reclaim_proxy = true;
    const uint64_t base12 = gcs_sim_sum12(1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12);
    auto ph = yukiihook::install_closure(gcs_sim_sum12, proxy_repl, &s_magic, popts);
    TEST_CHECK(ph.ok() &&
               gcs_sim_sum12(1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12) == base12 + 1000ULL &&
               ph.value.uninstall() == yukiihook::Error::kSuccess);
  }

#if YUKIIHOOK_ENABLE_LISTENER
  for (int mode : {1, 2}) {
    yukiihook::set_gcs_override_for_test(mode);
    TEST_CHECK(yukiihook::process_gcs_mode() == (mode == 1 ? yukiihook::GcsMode::kEnabledStrict
                                                           : yukiihook::GcsMode::kEnabledWithPush));
    yukiihook::InvocationListener li_spec{}, lf_spec{};
    li_spec.on_enter = [](yukiihook_c_invocation_context* inv) {
      inv->invocation_data[0] = 0xcafebabeULL;
      TEST_CHECK(yukiihook::return_early(inv, uint64_t{5000ULL}) == yukiihook::Error::kSuccess &&
                 yukiihook::is_original_skipped(inv));
    };
    li_spec.on_leave = [](yukiihook_c_invocation_context* inv) {
      TEST_CHECK(inv->invocation_data[0] == 0xcafebabeULL);
      inv->cpu_context->regs.arm64.x[0] += 77ULL;
    };
    auto li = yukiihook::attach(gcs_sim_sum12, li_spec);
    TEST_CHECK(li.ok() && gcs_sim_sum12(1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12) == 5077ULL &&
               li.value.detach() == yukiihook::Error::kSuccess);

    lf_spec.on_enter = [](yukiihook_c_invocation_context* inv) {
      TEST_CHECK(yukiihook::return_early(inv, 41.5) == yukiihook::Error::kSuccess);
    };
    lf_spec.on_leave = [](yukiihook_c_invocation_context* inv) {
      double v = 0.0;
      std::memcpy(&v, inv->cpu_context->regs.arm64.q[0], sizeof(v));
      v += 0.5;
      std::memcpy(inv->cpu_context->regs.arm64.q[0], &v, sizeof(v));
    };
    auto lf = yukiihook::attach(gcs_sim_sum10_f64, lf_spec);
    TEST_CHECK(lf.ok() && gcs_sim_sum10_f64(1, 2, 3, 4, 5, 6, 7, 8, 9, 10) == 42.0 &&
               lf.value.detach() == yukiihook::Error::kSuccess);
  }
#endif

  yukiihook::set_gcs_override_for_test(1);
  static yukiihook::OriginalSlot<int (*)(int)> s_throw_orig;
  yukiihook::InstallOptions popts{};
  popts.safe_reclaim_proxy = true;
  auto th = yukiihook::install(
      gcs_sim_throw, +[](int x) { return s_throw_orig.load()(x) + 1; }, &s_throw_orig, popts);
  TEST_CHECK(th.ok() && gcs_sim_throw(4) == 13);
  bool caught = false;
  try {
    (void)gcs_sim_throw(-1);
  } catch (const std::runtime_error&) {
    caught = true;
  }
  TEST_CHECK(caught && gcs_sim_throw(5) == 16 &&
             th.value.uninstall() == yukiihook::Error::kSuccess);

  static yukiihook::OriginalSlot<uint64_t (*)(uint64_t)> s_out_orig;
  static uintptr_t s_proxy_caller = 0U, s_listener_caller = 0U;
  s_proxy_caller = s_listener_caller = 0U;
  auto h_out = yukiihook::install(
      gcs_sim_outer, +[](uint64_t x) -> uint64_t { return s_out_orig.load()(x) + uint64_t{100}; },
      &s_out_orig, popts);
  auto cn_in = yukiihook::chain_hook_closure(
      gcs_sim_inner,
      +[](uint64_t x) -> uint64_t {
        s_proxy_caller = reinterpret_cast<uintptr_t>(yukiihook::current_caller_address());
        return yukiihook::current_original<uint64_t (*)(uint64_t)>()(x) + uint64_t{1000};
      },
      nullptr, popts);
  const uintptr_t outer_base = reinterpret_cast<uintptr_t>(yukiihook::strip_pac(&gcs_sim_outer));
#if YUKIIHOOK_ENABLE_LISTENER
  yukiihook::InvocationListener l_in_spec{};
  l_in_spec.on_enter = [](yukiihook_c_invocation_context* inv) {
    s_listener_caller = reinterpret_cast<uintptr_t>(inv->caller_lr);
  };
  auto l_in = yukiihook::attach(gcs_sim_inner, l_in_spec);
  TEST_CHECK(h_out.ok() && cn_in.ok() && l_in.ok() && gcs_sim_outer(4ULL) == 1134ULL);
  const uintptr_t pc_p =
      reinterpret_cast<uintptr_t>(yukiihook::strip_pac(reinterpret_cast<void*>(s_proxy_caller)));
  const uintptr_t pc_l =
      reinterpret_cast<uintptr_t>(yukiihook::strip_pac(reinterpret_cast<void*>(s_listener_caller)));
  TEST_CHECK(pc_p == pc_l && pc_p >= outer_base && pc_p < outer_base + 256U &&
             l_in.value.detach() == yukiihook::Error::kSuccess);
#else
  (void)s_listener_caller;
  TEST_CHECK(h_out.ok() && cn_in.ok() && gcs_sim_outer(4ULL) == 1134ULL);
  const uintptr_t pc_p =
      reinterpret_cast<uintptr_t>(yukiihook::strip_pac(reinterpret_cast<void*>(s_proxy_caller)));
  TEST_CHECK(pc_p >= outer_base && pc_p < outer_base + 256U);
#endif
  TEST_CHECK(cn_in.value.unhook() == yukiihook::Error::kSuccess &&
             h_out.value.uninstall() == yukiihook::Error::kSuccess);
  yukiihook::set_gcs_override_for_test(-1);
  if (qb) {
    yukiihook::drain_retired(true);
    TEST_CHECK(yukiihook::reset_backend() == yukiihook::Error::kSuccess);
  }
  yukiihook::drain_all_retired(true);
}
#endif

int wait_child_exit_code(pid_t pid) {
  int status = 0;
  pid_t rc = -1;
  do {
    rc = waitpid(pid, &status, 0);
  } while (rc < 0 && errno == EINTR);
  TEST_CHECK(rc == pid);
  return WIFEXITED(status) ? WEXITSTATUS(status) : -1;
}

#if YUKIIHOOK_ARCH_SUPPORTED
#if defined(__GNUC__) && !defined(__clang__)
#define RT_NOINLINE_TARGET __attribute__((noinline, noipa))
#else
#define RT_NOINLINE_TARGET __attribute__((noinline))
#endif

using TargetFn = int (*)(int);
std::atomic<TargetFn> g_orig_fork_target{nullptr}, g_orig_fork_chain{nullptr},
    g_orig_stealth_target{nullptr}, g_orig_stealth_child{nullptr};

extern "C" int yukiihook_test_fork_target(int);
extern "C" int yukiihook_test_fork_chain(int);
extern "C" int yukiihook_test_fork_isolation(int);

RT_NOINLINE_TARGET int fork_replacement_fn(int x) {
  asm volatile("" : "+r"(x) : : "memory");
  return g_orig_fork_target.load(std::memory_order_acquire)(x) + 100;
}
RT_NOINLINE_TARGET int fork_chain_repl(int x) {
  asm volatile("" : "+r"(x) : : "memory");
  return g_orig_fork_chain.load(std::memory_order_acquire)(x) + 200;
}
RT_NOINLINE_TARGET int fork_stealth_parent_repl(int x) {
  asm volatile("" : "+r"(x) : : "memory");
  return g_orig_stealth_target.load(std::memory_order_acquire)(x) + 300;
}
RT_NOINLINE_TARGET int fork_stealth_child_repl(int x) {
  asm volatile("" : "+r"(x) : : "memory");
  return g_orig_stealth_child.load(std::memory_order_acquire)(x) + 700;
}
#endif

struct MockDispatcher {
  yukiihook_c_fork_callbacks cbs{};
  bool subscribed = false;
  int unsub_count = 0;
};
int mock_subscribe(void* ctx, const yukiihook_c_fork_callbacks* cbs, uint64_t* out_id) {
  auto* d = static_cast<MockDispatcher*>(ctx);
  d->cbs = *cbs;
  d->subscribed = true;
  *out_id = 1U;
  return 0;
}
int mock_unsubscribe(void* ctx, uint64_t id) {
  auto* d = static_cast<MockDispatcher*>(ctx);
  if (!d->subscribed || id != 1U) return -1;
  d->subscribed = false;
  ++d->unsub_count;
  return 0;
}

__attribute__((noinline)) void run_manual_and_host_dispatcher_fork_subtests() {
  {
    yukiihook::detail::ForkOpGuard g1(false), g2(true);
    TEST_CHECK(g1.ok() && g2.ok());
  }
  TEST_CHECK(yukiihook::prepare_fork() == yukiihook::Error::kSuccess &&
             yukiihook::prepare_fork() == yukiihook::Error::kForkInProgress);
  int32_t peer_nb_err = 0;
  std::thread([&]() {
    yukiihook::detail::ForkOpGuard nb(true);
    peer_nb_err = nb.error();
  }).join();
  TEST_CHECK(peer_nb_err == YUKIIHOOK_C_FORK_IN_PROGRESS &&
             yukiihook::after_fork_parent() == yukiihook::Error::kSuccess);

  if (const pid_t pid = fork(); pid == 0) {
    yukiihook_c_fork_status st{};
    st.struct_size = sizeof(st);
    _exit((yukiihook_c_get_fork_status(&st) == YUKIIHOOK_C_SUCCESS &&
           st.phase == YUKIIHOOK_C_FORK_REJECTED &&
           yukiihook_c_begin_transaction() == YUKIIHOOK_C_FORK_CHILD_UNAVAILABLE)
              ? 0
              : 11);
  } else {
    TEST_CHECK(pid > 0 && wait_child_exit_code(pid) == 0);
  }

  {
    yukiihook_c_image_provider prov{};
    prov.struct_size = sizeof(prov), prov.version = YUKIIHOOK_C_IMAGE_PROVIDER_VERSION;
    prov.iterate_images = [](void*, yukiihook_c_image_visit_fn, void*) -> int { return 0; };
    TEST_CHECK(yukiihook_c_set_image_provider(&prov) == YUKIIHOOK_C_SUCCESS &&
               yukiihook::prepare_fork() == yukiihook::Error::kSuccess);
    std::thread([]() {
      yukiihook_c_hook_abandon(nullptr), yukiihook_c_chain_abandon_node(nullptr);
    }).join();
    if (const pid_t pid = fork(); pid == 0) {
      if (yukiihook_c_set_image_provider(nullptr) != YUKIIHOOK_C_FORK_CHILD_UNAVAILABLE) _exit(21);
      if (yukiihook::after_fork_child() != yukiihook::Error::kSuccess) _exit(22);
      if (yukiihook_c_set_image_provider(nullptr) != YUKIIHOOK_C_SUCCESS) _exit(23);
      yukiihook::Transaction tx;
      _exit((tx.active() && tx.commit() == yukiihook::Error::kSuccess) ? 0 : 24);
    } else {
      TEST_CHECK(pid > 0 && yukiihook::after_fork_parent() == yukiihook::Error::kSuccess &&
                 wait_child_exit_code(pid) == 0 &&
                 yukiihook_c_set_image_provider(nullptr) == YUKIIHOOK_C_SUCCESS);
    }
  }

  {
    MockDispatcher disp{};
    yukiihook::ForkConfig cfg{};
    cfg.struct_size = sizeof(cfg), cfg.mode = YUKIIHOOK_C_FORK_HOST_DISPATCHER,
    cfg.timeout_ms = 2000U, cfg.context = &disp, cfg.subscribe = mock_subscribe,
    cfg.unsubscribe_and_drain = mock_unsubscribe;
    TEST_CHECK(yukiihook::enable_atfork(cfg) == yukiihook::Error::kSuccess && disp.subscribed);
    disp.cbs.prepare(disp.cbs.context);
    if (const pid_t pid = fork(); pid == 0) {
      disp.cbs.child(disp.cbs.context);
      auto st = yukiihook::get_fork_status();
      _exit((st.ok() && st.value.phase == YUKIIHOOK_C_FORK_READY) ? 0 : 30);
    } else {
      disp.cbs.parent(disp.cbs.context);
      TEST_CHECK(pid > 0 && wait_child_exit_code(pid) == 0 &&
                 yukiihook::disable_atfork() == yukiihook::Error::kSuccess &&
                 disp.unsub_count == 1);
    }
  }
}

__attribute__((noinline)) void scrub_caller_stack_words() {
  volatile uintptr_t scrub[96]{};
  asm volatile("" : : "m"(scrub) : "memory");
}

__attribute__((noinline)) void run_native_atfork_hook_isolation_subtest() {
  yukiihook_c_pool_policy prev_pol{};
  prev_pol.struct_size = sizeof(prev_pol);
  TEST_CHECK(yukiihook_c_get_pool_policy(&prev_pol) == YUKIIHOOK_C_SUCCESS);
  yukiihook_c_pool_policy stealth_pol = prev_pol;
  stealth_pol.mapping_mode = YUKIIHOOK_C_POOL_MAP_MEMFD_STEALTH, stealth_pol.name_vmas = 1U;
  std::snprintf(stealth_pol.vma_name, sizeof(stealth_pol.vma_name), "stealth_memfd");
  TEST_CHECK(yukiihook_c_set_pool_policy(&stealth_pol) == YUKIIHOOK_C_SUCCESS &&
             yukiihook::enable_native_atfork(3000U) == yukiihook::Error::kSuccess);

#if YUKIIHOOK_ARCH_SUPPORTED
  yukiihook_c_install_options opts{};
  yukiihook_c_install_options_init(&opts);
  opts.flags |= YUKIIHOOK_C_INSTALL_SAFE_RECLAIM_PROXY;
  yukiihook_c_hook *direct_h = nullptr, *stealth_h = nullptr;
  void *orig_ptr = nullptr, *chain_orig = nullptr, *stealth_orig = nullptr;
  TEST_CHECK(yukiihook_c_hook_install(reinterpret_cast<void*>(&yukiihook_test_fork_target),
                                      reinterpret_cast<void*>(&fork_replacement_fn), &opts,
                                      &orig_ptr, &direct_h) == YUKIIHOOK_C_SUCCESS &&
             yukiihook_c_chain_hook(reinterpret_cast<void*>(&yukiihook_test_fork_chain),
                                    reinterpret_cast<void*>(&fork_chain_repl), &opts,
                                    &chain_orig) == YUKIIHOOK_C_SUCCESS &&
             yukiihook_c_hook_install(reinterpret_cast<void*>(&yukiihook_test_fork_isolation),
                                      reinterpret_cast<void*>(&fork_stealth_parent_repl), nullptr,
                                      &stealth_orig, &stealth_h) == YUKIIHOOK_C_SUCCESS);
  g_orig_fork_target.store(reinterpret_cast<TargetFn>(orig_ptr), std::memory_order_release);
  g_orig_fork_chain.store(reinterpret_cast<TargetFn>(chain_orig), std::memory_order_release);
  g_orig_stealth_target.store(reinterpret_cast<TargetFn>(stealth_orig), std::memory_order_release);
#endif

  std::atomic<bool> stop{false};
  std::atomic<uint64_t> iters{0U};
  std::thread mgmt_worker([&]() {
    while (!stop.load(std::memory_order_relaxed)) {
      if (yukiihook_c_begin_transaction() == YUKIIHOOK_C_SUCCESS)
        (void)yukiihook_c_abort_transaction();
      yukiihook_c_drain_retired(0);
      iters.fetch_add(1U, std::memory_order_relaxed);
    }
  });
#if YUKIIHOOK_ARCH_SUPPORTED
  std::thread hot_worker([&]() {
    while (!stop.load(std::memory_order_relaxed))
      TEST_CHECK(yukiihook_test_fork_target(2) == 113 && yukiihook_test_fork_chain(2) == 213);
  });
#endif
  while (iters.load(std::memory_order_relaxed) < 16U) sched_yield();

  const pid_t pid = fork();
  TEST_CHECK(pid >= 0);
  if (pid == 0) {
    auto st = yukiihook::get_fork_status();
    if (!st.ok() || st.value.phase != YUKIIHOOK_C_FORK_READY) _exit(40);
#if YUKIIHOOK_ARCH_SUPPORTED
    if (yukiihook_test_fork_target(4) != 119 || yukiihook_test_fork_isolation(6) != 333) _exit(41);
    if (yukiihook_c_hook_uninstall(direct_h, YUKIIHOOK_C_UNHOOK_RESTORE_BYTES) !=
            YUKIIHOOK_C_SUCCESS ||
        yukiihook_c_chain_unhook(reinterpret_cast<void*>(&yukiihook_test_fork_chain),
                                 reinterpret_cast<void*>(&fork_chain_repl),
                                 YUKIIHOOK_C_UNHOOK_RESTORE_BYTES) != YUKIIHOOK_C_SUCCESS ||
        yukiihook_c_hook_uninstall(stealth_h, YUKIIHOOK_C_UNHOOK_RESTORE_BYTES) !=
            YUKIIHOOK_C_SUCCESS)
      _exit(42);
    yukiihook_c_drain_retired(1);
    void* c_orig = nullptr;
    yukiihook_c_hook* c_h = nullptr;
    if (yukiihook_c_hook_install(reinterpret_cast<void*>(&yukiihook_test_fork_isolation),
                                 reinterpret_cast<void*>(&fork_stealth_child_repl), nullptr,
                                 &c_orig, &c_h) != YUKIIHOOK_C_SUCCESS)
      _exit(43);
    g_orig_stealth_child.store(reinterpret_cast<TargetFn>(c_orig), std::memory_order_release);
    if (yukiihook_test_fork_isolation(6) != 733) _exit(44);
    if (yukiihook_c_hook_uninstall(c_h, YUKIIHOOK_C_UNHOOK_RESTORE_BYTES) != YUKIIHOOK_C_SUCCESS)
      _exit(45);
    yukiihook_c_drain_retired(1);
#endif
    _exit(0);
  }
  TEST_CHECK(wait_child_exit_code(pid) == 0);
  stop.store(true, std::memory_order_release);
  mgmt_worker.join();
#if YUKIIHOOK_ARCH_SUPPORTED
  hot_worker.join();
  TEST_CHECK(yukiihook_test_fork_isolation(6) == 333 &&
             yukiihook_c_hook_uninstall(stealth_h, YUKIIHOOK_C_UNHOOK_RESTORE_BYTES) ==
                 YUKIIHOOK_C_SUCCESS &&
             yukiihook_c_hook_uninstall(direct_h, YUKIIHOOK_C_UNHOOK_RESTORE_BYTES) ==
                 YUKIIHOOK_C_SUCCESS &&
             yukiihook_c_chain_unhook(reinterpret_cast<void*>(&yukiihook_test_fork_chain),
                                      reinterpret_cast<void*>(&fork_chain_repl),
                                      YUKIIHOOK_C_UNHOOK_RESTORE_BYTES) == YUKIIHOOK_C_SUCCESS);
  g_orig_fork_target.store(nullptr, std::memory_order_release),
      g_orig_fork_chain.store(nullptr, std::memory_order_release),
      g_orig_stealth_target.store(nullptr, std::memory_order_release),
      g_orig_stealth_child.store(nullptr, std::memory_order_release);
#endif
  TEST_CHECK(yukiihook::disable_atfork() == yukiihook::Error::kSuccess &&
             yukiihook_c_set_pool_policy(&prev_pol) == YUKIIHOOK_C_SUCCESS);
}

__attribute__((noinline)) void run_native_atfork_nested_idle_subtest() {
#if YUKIIHOOK_ENABLE_RECORDER
  TEST_CHECK(yukiihook_c_set_record_capacity(64U) == YUKIIHOOK_C_SUCCESS);
  yukiihook_c_clear_records();
#endif
  TEST_CHECK(yukiihook::enable_native_atfork(3000U) == yukiihook::Error::kSuccess);
  if (const pid_t pid = fork(); pid == 0) {
    for (int i = 0; i < 80; ++i)
      if (yukiihook_c_begin_transaction() != YUKIIHOOK_C_SUCCESS ||
          yukiihook_c_end_transaction() != YUKIIHOOK_C_SUCCESS)
        _exit(50);
#if YUKIIHOOK_ENABLE_RECORDER
    yukiihook_c_flight_record evs[128]{};
    size_t out_n = 0U;
    if (yukiihook_c_get_records(evs, 128U, &out_n) != YUKIIHOOK_C_SUCCESS || out_n != 64U)
      _exit(51);
#endif
    const pid_t gchild = fork();
    if (gchild < 0) _exit(52);
    if (gchild == 0) {
      if (yukiihook_c_begin_transaction() != YUKIIHOOK_C_SUCCESS ||
          yukiihook_c_end_transaction() != YUKIIHOOK_C_SUCCESS)
        _exit(53);
      yukiihook_c_drain_retired(1);
      _exit(yukiihook_c_is_idle() == 1 ? 0 : 54);
    }
    if (const int gc = wait_child_exit_code(gchild); gc != 0) _exit(gc);
    yukiihook_c_drain_retired(1);
    _exit(yukiihook_c_is_idle() == 1 ? 0 : 55);
  } else {
    TEST_CHECK(pid > 0 && wait_child_exit_code(pid) == 0 &&
               yukiihook::disable_atfork() == yukiihook::Error::kSuccess);
  }
#if YUKIIHOOK_ENABLE_RECORDER
  TEST_CHECK(yukiihook_c_set_record_capacity(yukiihook::recorder::kDefaultCapacity) ==
             YUKIIHOOK_C_SUCCESS);
  yukiihook_c_clear_records();
#endif
}

void foreign_dummy_sig_handler(int, siginfo_t*, void*) {}

void test_host_embedding_and_trim_idle_contracts() {
  TEST_CHECK(yukiihook::has_feature(yukiihook::Feature::kIdleStorage));
  yukiihook::clear_records(), yukiihook::linker_monitor_shutdown(),
      yukiihook::drain_all_retired(true);
  TEST_CHECK(wait_quiesce_idle() && yukiihook::trim_idle_storage() == yukiihook::Error::kSuccess);

  const size_t ps = yukiihook::raw_sys::page_size();
  void* two = mmap(nullptr, ps * 2U, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  TEST_CHECK(two != MAP_FAILED);
  auto* bytes = static_cast<uint8_t*>(two);
  for (size_t i = 0U; i != 32U; ++i) bytes[i] = static_cast<uint8_t>(0x30U + i);
  std::memset(bytes + 64U, 0, 64U);
  uint8_t read_buf[32]{};
  bool pvm_unsupported = false;
  const uintptr_t base = reinterpret_cast<uintptr_t>(bytes);
  const bool pvm_ok =
      yukiihook::raw_sys::sys_read_self_memory(base, read_buf, sizeof(read_buf), &pvm_unsupported);
  TEST_CHECK(mprotect(bytes + ps, ps, PROT_NONE) == 0 &&
             (pvm_unsupported || (pvm_ok && std::memcmp(read_buf, bytes, sizeof(read_buf)) == 0 &&
                                  !yukiihook::raw_sys::sys_read_self_memory(
                                      base + ps - 4U, read_buf, 16U, &pvm_unsupported) &&
                                  !pvm_unsupported)));
  std::memset(read_buf, 0, sizeof(read_buf));
  TEST_CHECK(yukiihook::sig_guard::safe_read_bytes(base, read_buf, 32U) &&
             std::memcmp(read_buf, bytes, 32U) == 0 &&
             yukiihook::sig_guard::safe_bytes_equal(base, bytes, 32U) &&
             yukiihook::sig_guard::safe_bytes_equal_no_plt(base, bytes, 32U) &&
             yukiihook::sig_guard::safe_verify_zero_range(base + 64U, 64U) &&
             !yukiihook::sig_guard::safe_read_bytes(base + ps - 4U, read_buf, 16U) &&
             !yukiihook::sig_guard::safe_bytes_equal(base + ps, bytes, 16U) &&
             !yukiihook::sig_guard::safe_verify_zero_range(base + ps, 16U));
#if YUKIIHOOK_ENABLE_SIG_GUARD
  TEST_CHECK((pvm_unsupported || !yukiihook::sig_guard::detail::global_state().installed.load(
                                     std::memory_order_acquire)) &&
             yukiihook::sig_guard::ensure_installed() &&
             yukiihook::sig_guard::ensure_sigill_with_first_chance(nullptr));
  struct sigaction foreign_sa{}, prev_segv{}, cur_sa{}, prev_ill{};
  foreign_sa.sa_sigaction = foreign_dummy_sig_handler, foreign_sa.sa_flags = SA_SIGINFO;
  sigemptyset(&foreign_sa.sa_mask);
  for (int sig : {SIGSEGV, SIGILL}) {
    struct sigaction* prev = sig == SIGSEGV ? &prev_segv : &prev_ill;
    TEST_CHECK(sigaction(sig, &foreign_sa, prev) == 0 &&
               yukiihook::sig_guard::teardown_if_idle() == YUKIIHOOK_C_CONCURRENT_UNSAFE &&
               sigaction(sig, nullptr, &cur_sa) == 0 &&
               cur_sa.sa_sigaction == foreign_dummy_sig_handler &&
               sigaction(sig, prev, nullptr) == 0);
  }
  TEST_CHECK(yukiihook::sig_guard::teardown_if_idle() == YUKIIHOOK_C_SUCCESS);
  for (int sig : {SIGSEGV, SIGBUS, SIGILL}) {
    struct sigaction post_sa{};
    TEST_CHECK(sigaction(sig, nullptr, &post_sa) == 0 &&
               ((post_sa.sa_flags & SA_SIGINFO) == 0 ||
                post_sa.sa_sigaction != &yukiihook::sig_guard::detail::probe_signal_handler));
  }
  static volatile sig_atomic_t delivered = 0;
  struct sigaction once{};
  once.sa_handler = [](int) { delivered = 1; }, once.sa_flags = SA_RESETHAND;
  sigemptyset(&once.sa_mask);
  TEST_CHECK(sigaction(SIGILL, &foreign_sa, &prev_ill) == 0 &&
             yukiihook::sig_guard::ensure_sigill_with_first_chance(nullptr) &&
             sigaction(SIGILL, &once, nullptr) == 0 &&
             yukiihook::sig_guard::ensure_sigill_with_first_chance(nullptr) &&
             yukiihook::sig_guard::teardown_if_idle() == YUKIIHOOK_C_CONCURRENT_UNSAFE &&
             raise(SIGILL) == 0 && delivered == 1 &&
             yukiihook::sig_guard::teardown_if_idle() == YUKIIHOOK_C_SUCCESS &&
             sigaction(SIGILL, nullptr, &cur_sa) == 0 && cur_sa.sa_handler == SIG_DFL &&
             sigaction(SIGILL, &prev_ill, nullptr) == 0);
#else
  (void)foreign_dummy_sig_handler;
#endif
  TEST_CHECK(munmap(two, ps * 2U) == 0);

  MockDispatcher disp{};
  yukiihook::ForkConfig cfg{};
  cfg.struct_size = sizeof(cfg), cfg.mode = YUKIIHOOK_C_FORK_HOST_DISPATCHER,
  cfg.timeout_ms = 2000U, cfg.context = &disp, cfg.subscribe = mock_subscribe,
  cfg.unsubscribe_and_drain = mock_unsubscribe;
  yukiihook_c_pool_policy stealth_pol{};
  stealth_pol.struct_size = sizeof(stealth_pol),
  stealth_pol.mapping_mode = YUKIIHOOK_C_POOL_MAP_MEMFD_STEALTH, stealth_pol.name_vmas = 1U;
  std::snprintf(stealth_pol.vma_name, sizeof(stealth_pol.vma_name), "host_disp_memfd");
  TEST_CHECK(yukiihook::enable_atfork(cfg) == yukiihook::Error::kSuccess && disp.subscribed &&
             yukiihook_c_set_pool_policy(&stealth_pol) == YUKIIHOOK_C_SUCCESS);
  {
    const uint8_t code[16] = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16};
    auto slot = yukiihook::trampoline_pool().alloc_any(
        PROT_READ | PROT_EXEC, [](uintptr_t) { return true; }, true, 0);
    TEST_CHECK(static_cast<bool>(slot) &&
               yukiihook::trampoline_pool().commit_slot(slot, code, sizeof(code), nullptr,
                                                        yukiihook::PoolCommitMode::kImmediate) &&
               !yukiihook::detail::fork_has_native_atfork_installed());
  }
  TEST_CHECK(yukiihook_c_set_pool_policy(nullptr) == YUKIIHOOK_C_SUCCESS);
  yukiihook::drain_all_retired(true);
  TEST_CHECK(yukiihook::trim_idle_storage() == yukiihook::Error::kInvalidArgument &&
             yukiihook::disable_atfork() == yukiihook::Error::kSuccess && disp.unsub_count == 1);

#if YUKIIHOOK_ENABLE_RECORDER
  constexpr auto kRecCapOk = YUKIIHOOK_C_SUCCESS;
#else
  constexpr auto kRecCapOk = YUKIIHOOK_C_FEATURE_DISABLED;
#endif
  TEST_CHECK(yukiihook_c_set_record_capacity(1024U) == kRecCapOk);
  std::vector<std::thread> tls_burst;
  tls_burst.reserve(72U);
  std::atomic<size_t> ready{0U};
  std::atomic<bool> release{false};
  for (size_t i = 0U; i != 72U; ++i) {
    tls_burst.emplace_back([&]() {
      yukiihook_c_ignore_current_thread();
      ready.fetch_add(1U, std::memory_order_acq_rel);
      while (!release.load(std::memory_order_acquire)) std::this_thread::yield();
      yukiihook_c_unignore_current_thread();
    });
  }
  while (ready.load(std::memory_order_acquire) < 72U) std::this_thread::yield();
  release.store(true, std::memory_order_release);
  for (auto& th : tls_burst) th.join();

  TEST_CHECK(wait_quiesce_idle());
  bool trimmed = false;
  for (int attempt = 0; attempt < 200 && !trimmed; ++attempt) {
    const auto rc = yukiihook::trim_idle_storage();
    if (rc == yukiihook::Error::kSuccess) {
      trimmed = true;
      break;
    }
    TEST_CHECK(rc == yukiihook::Error::kConcurrentUnsafe);
    usleep(1000);
  }
  size_t owned_total = 99U;
  TEST_CHECK(trimmed &&
             yukiihook_c_enumerate_owned_mappings(nullptr, 0U, &owned_total) ==
                 YUKIIHOOK_C_SUCCESS &&
             owned_total == 0U && yukiihook::arena::arena_strictly_empty() &&
             yukiihook::pools_strictly_empty() && yukiihook::is_idle());

  // Simulate multi-threaded Android app_process (unrelated Binder/GC background thread alive).
  std::atomic<bool> bg_ready{false}, bg_stop{false};
  std::thread host_bg_thread([&]() {
    bg_ready.store(true, std::memory_order_release);
    while (!bg_stop.load(std::memory_order_acquire)) usleep(1000);
  });
  while (!bg_ready.load(std::memory_order_acquire)) std::this_thread::yield();
  TEST_CHECK(yukiihook_c_set_record_capacity(512U) == kRecCapOk);
  yukiihook_c_ignore_current_thread();
  TEST_CHECK(yukiihook::trim_idle_storage() == yukiihook::Error::kInvalidArgument);
  yukiihook_c_unignore_current_thread();
  owned_total = 99U;
  TEST_CHECK(yukiihook::trim_idle_storage() == yukiihook::Error::kSuccess &&
             yukiihook_c_enumerate_owned_mappings(nullptr, 0U, &owned_total) ==
                 YUKIIHOOK_C_SUCCESS &&
             owned_total == 0U);
  bg_stop.store(true, std::memory_order_release), host_bg_thread.join();
}

extern "C" uintptr_t yukiihook_test_file_backed_add_address();

void test_userspace_discard_cow_and_image_sym() {
  yukiihook_c_pool_policy pol{};
  pol.struct_size = sizeof(pol);
  TEST_CHECK(yukiihook_c_get_pool_policy(&pol) == YUKIIHOOK_C_SUCCESS);
#if YUKIIHOOK_ENABLE_VMA_NAMING
  TEST_CHECK(pol.name_vmas == 1U && std::strcmp(pol.vma_name, "yukiihook") == 0);
#else
  TEST_CHECK(pol.name_vmas == 0U && pol.vma_name[0] == '\0');
#endif

  // Locate the stripped file-backed test DSO via dl_iterate_phdr.
  struct TargetViewLookup {
    uintptr_t target = strip_thumb_bit(yukiihook_test_file_backed_add_address());
    uintptr_t bias = 0U;
    const ElfW(Phdr) * phdrs = nullptr;
    size_t phnum = 0U;
    const char* name = nullptr;
  } found_dso{};
  const uintptr_t target_addr = found_dso.target;
  dl_iterate_phdr(
      [](struct dl_phdr_info* info, size_t, void* raw) -> int {
        auto* out = static_cast<TargetViewLookup*>(raw);
        if (info == nullptr || info->dlpi_phdr == nullptr) return 0;
        const uintptr_t bias = static_cast<uintptr_t>(info->dlpi_addr);
        for (size_t i = 0U; i != info->dlpi_phnum; ++i) {
          const ElfW(Phdr) & ph = info->dlpi_phdr[i];
          if (ph.p_type != PT_LOAD || ph.p_memsz == 0U) continue;
          const uintptr_t lo = bias + static_cast<uintptr_t>(ph.p_vaddr);
          const uintptr_t hi = lo + static_cast<uintptr_t>(ph.p_memsz);
          if (out->target >= lo && out->target < hi) {
            out->bias = bias;
            out->phdrs = info->dlpi_phdr;
            out->phnum = static_cast<size_t>(info->dlpi_phnum);
            out->name = info->dlpi_name;
            return 1;
          }
        }
        return 0;
      },
      &found_dso);
  TEST_CHECK(found_dso.phdrs != nullptr && found_dso.phnum != 0U);

  yukiihook::ImageView view{};
  view.struct_size = sizeof(view);
  view.flags = YUKIIHOOK_C_IMAGE_FLAG_SYSTEM;
  view.load_bias = found_dso.bias;
  view.program_headers = found_dso.phdrs;
  view.program_header_count = found_dso.phnum;
  view.name = found_dso.name;

  auto sym_res = yukiihook::resolve_image_symbol(view, "yukiihook_test_file_backed_add");
  TEST_CHECK(sym_res.ok() && sym_res.value.address != nullptr &&
             strip_thumb_bit(reinterpret_cast<uintptr_t>(sym_res.value.address)) == target_addr);
  auto obj_res = yukiihook::resolve_image_symbol(view, "yukiihook_test_exported_data");
  TEST_CHECK(obj_res.ok() && obj_res.value.address != nullptr &&
             obj_res.value.sym_type == STT_OBJECT);

  yukiihook_c_image_view closing_view = view;
  closing_view.flags |= YUKIIHOOK_C_IMAGE_FLAG_CLOSING;
  TEST_CHECK(
      yukiihook::resolve_image_symbol(closing_view, "yukiihook_test_file_backed_add").error ==
      yukiihook::Error::kNotFound);

  bool enum_found_fn = false;
  bool enum_found_obj = false;
  size_t enum_count = 0U;
  TEST_CHECK(
      yukiihook::enumerate_image_symbols(
          view,
          [&](const yukiihook_c_symbol_info& info, const char* name, const char*) noexcept {
            ++enum_count;
            if (name != nullptr && std::strcmp(name, "yukiihook_test_file_backed_add") == 0 &&
                strip_thumb_bit(reinterpret_cast<uintptr_t>(info.address)) == target_addr) {
              enum_found_fn = true;
            }
            if (name != nullptr && std::strcmp(name, "yukiihook_test_exported_data") == 0 &&
                info.sym_type == STT_OBJECT && info.address != nullptr) {
              enum_found_obj = true;
            }
            return true;
          },
          YUKIIHOOK_C_RESOLVE_DYNSYM | YUKIIHOOK_C_RESOLVE_NO_CACHE) == yukiihook::Error::kSuccess);
  TEST_CHECK(enum_found_fn && enum_found_obj && enum_count >= 2U);
  size_t stop_count = 0U;
  TEST_CHECK(yukiihook::enumerate_image_symbols(
                 view,
                 [&](const yukiihook_c_symbol_info&, const char*, const char*) noexcept {
                   ++stop_count;
                   return false;
                 },
                 YUKIIHOOK_C_RESOLVE_DYNSYM | YUKIIHOOK_C_RESOLVE_NO_CACHE) ==
             yukiihook::Error::kSuccess);
  TEST_CHECK(stop_count == 1U);
  TEST_CHECK(
      yukiihook::enumerate_image_symbols(
          closing_view,
          [](const yukiihook_c_symbol_info&, const char*, const char*) noexcept { return true; },
          YUKIIHOOK_C_RESOLVE_DYNSYM | YUKIIHOOK_C_RESOLVE_NO_CACHE) ==
      yukiihook::Error::kNotFound);
#if !YUKIIHOOK_ENABLE_SYMBOL_RESOLVER
  TEST_CHECK(
      yukiihook::enumerate_image_symbols(
          view,
          [](const yukiihook_c_symbol_info&, const char*, const char*) noexcept { return true; },
          YUKIIHOOK_C_RESOLVE_SYMTAB) == yukiihook::Error::kFeatureDisabled);
#endif

#if YUKIIHOOK_TEST_TSAN
  std::puts("SKIP userspace discard_cow: TSan maintains a background thread across fork");
#else
  // Exercise yukiihook_c_userspace_discard_cow on a real file-backed executable page in children.
  const size_t ps = yukiihook::raw_sys::page_size();
  const uintptr_t page_addr = target_addr & ~(ps - 1U);
  const size_t off = target_addr - page_addr;
  TEST_CHECK(off <= ps - 4U);

  uint8_t saved[4]{};
  uint8_t patched[4]{};
  std::memcpy(saved, reinterpret_cast<const void*>(target_addr), sizeof(saved));
  for (size_t i = 0U; i != sizeof(saved); ++i) {
    patched[i] = static_cast<uint8_t>(saved[i] ^ 0xffU);
  }

  auto run_in_child = [](auto&& body) {
    TEST_CHECK(yukiihook::prepare_fork() == yukiihook::Error::kSuccess);
    const pid_t child = fork();
    TEST_CHECK(child >= 0);
    if (child == 0) {
      if (yukiihook::after_fork_child() != yukiihook::Error::kSuccess) _exit(91);
      body();
      _exit(0);
    }
    TEST_CHECK(yukiihook::after_fork_parent() == yukiihook::Error::kSuccess);
    int status = 0;
    TEST_CHECK(waitpid(child, &status, 0) == child);
    TEST_CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 0);
  };
  auto allow_write_exec = [&]() {
    // NOLINTNEXTLINE(clang-analyzer-security.MmapWriteExec)
    return mprotect(reinterpret_cast<void*>(page_addr), ps, PROT_READ | PROT_WRITE | PROT_EXEC) ==
           0;
  };

  run_in_child([&]() {
    TEST_CHECK(allow_write_exec());
    std::memcpy(reinterpret_cast<void*>(target_addr), patched, sizeof(patched));
    TEST_CHECK(mprotect(reinterpret_cast<void*>(page_addr), ps, PROT_READ | PROT_EXEC) == 0);

    // Some QEMU linux-user versions start a helper even in a fresh fork child.
    const bool has_peer = has_qemu_helper_thread();
    const auto result =
        yukiihook_c_userspace_discard_cow(target_addr, patched, saved, sizeof(patched), nullptr);
    if (has_peer) {
      TEST_CHECK(result == YUKIIHOOK_C_PATCH_RESULT_REJECTED);
      TEST_CHECK(
          std::memcmp(reinterpret_cast<const void*>(target_addr), patched, sizeof(patched)) == 0);
      std::fputs("SKIP single-thread discard under QEMU: verified rejection with a helper thread\n",
                 stderr);
      return;
    }
    TEST_CHECK(result == YUKIIHOOK_C_PATCH_RESULT_APPLIED);
    TEST_CHECK(std::memcmp(reinterpret_cast<const void*>(target_addr), saved, sizeof(saved)) == 0);

    yukiihook::bounds_detail::RawProcReader smaps("/proc/self/smaps");
    TEST_CHECK(smaps.valid());
    char line[512]{};
    bool in_target = false;
    size_t private_dirty = 0U;
    size_t private_clean = 0U;
    size_t anon = 0U;
    while (smaps.next_line(line, sizeof(line))) {
      uintptr_t s = 0U, e = 0U;
      if (yukiihook::bounds_detail::parse_hex_range(line, &s, &e, nullptr)) {
        if (in_target) break;
        in_target = target_addr >= s && target_addr < e;
        continue;
      }
      if (!in_target) continue;
      uint64_t kb = 0ULL;
      if (std::strncmp(line, "Private_Dirty:", 14U) == 0) {
        if (yukiihook::bounds_detail::parse_dec_u64(line + 14U, &kb, nullptr))
          private_dirty = static_cast<size_t>(kb);
      } else if (std::strncmp(line, "Private_Clean:", 14U) == 0) {
        if (yukiihook::bounds_detail::parse_dec_u64(line + 14U, &kb, nullptr))
          private_clean = static_cast<size_t>(kb);
      } else if (std::strncmp(line, "Anonymous:", 10U) == 0) {
        if (yukiihook::bounds_detail::parse_dec_u64(line + 10U, &kb, nullptr))
          anon = static_cast<size_t>(kb);
      }
    }
    TEST_CHECK(in_target && private_dirty == 0U && private_clean == 0U && anon == 0U);
  });

  // Negative cases: patched-bytes mismatch, extra dirty byte on page, and multithreaded process.
  run_in_child([&]() {
    TEST_CHECK(allow_write_exec());
    std::memcpy(reinterpret_cast<void*>(target_addr), patched, sizeof(patched));
    TEST_CHECK(mprotect(reinterpret_cast<void*>(page_addr), ps, PROT_READ | PROT_EXEC) == 0);

    uint8_t wrong_patched[4]{};
    std::memcpy(wrong_patched, patched, sizeof(wrong_patched));
    wrong_patched[0] ^= 0x01U;
    TEST_CHECK(yukiihook_c_userspace_discard_cow(target_addr, wrong_patched, saved,
                                                 sizeof(wrong_patched),
                                                 nullptr) == YUKIIHOOK_C_PATCH_RESULT_REJECTED);

    const uintptr_t other_addr = (off + 8U <= ps) ? (target_addr + 4U) : (target_addr - 4U);
    TEST_CHECK(allow_write_exec());
    auto* other = reinterpret_cast<volatile uint8_t*>(other_addr);
    *other = static_cast<uint8_t>(*other ^ 0xffU);
    TEST_CHECK(mprotect(reinterpret_cast<void*>(page_addr), ps, PROT_READ | PROT_EXEC) == 0);
    TEST_CHECK(yukiihook_c_userspace_discard_cow(target_addr, patched, saved, sizeof(patched),
                                                 nullptr) == YUKIIHOOK_C_PATCH_RESULT_REJECTED);
  });

  run_in_child([&]() {
    TEST_CHECK(allow_write_exec());
    std::memcpy(reinterpret_cast<void*>(target_addr), patched, sizeof(patched));
    TEST_CHECK(mprotect(reinterpret_cast<void*>(page_addr), ps, PROT_READ | PROT_EXEC) == 0);

    std::atomic<bool> ready_flag{false};
    std::atomic<bool> stop_flag{false};
    std::thread peer([&]() {
      ready_flag.store(true, std::memory_order_release);
      while (!stop_flag.load(std::memory_order_acquire)) usleep(1000);
    });
    while (!ready_flag.load(std::memory_order_acquire)) usleep(1000);
    TEST_CHECK(yukiihook_c_userspace_discard_cow(target_addr, patched, saved, sizeof(patched),
                                                 nullptr) == YUKIIHOOK_C_PATCH_RESULT_REJECTED);
    stop_flag.store(true, std::memory_order_release);
    peer.join();
  });
#endif
}

void test_fork_safety_contracts(bool under_qemu) {
  bool qemu_bypass = false;
  if (under_qemu) {
    yukiihook::PatchBackend qb{};
    qb.kind = yukiihook::BackendKind::kKernel;
    qb.patch_checked = yukiihook_c_userspace_patch_checked;
    qb.capabilities = yukiihook::BackendCapabilities::kNoUserspaceQuiesce;
    TEST_CHECK(yukiihook::set_backend(qb) == yukiihook::Error::kSuccess);
    qemu_bypass = true;
  }
  run_manual_and_host_dispatcher_fork_subtests();
#if YUKIIHOOK_ENABLE_RAW_ATFORK
#if YUKIIHOOK_TEST_TSAN
  (void)run_native_atfork_hook_isolation_subtest;
  std::puts("SKIP native fork hook mutation: TSan helper uses an unauthenticated signal proxy");
#else
  run_native_atfork_hook_isolation_subtest();
#endif
  scrub_caller_stack_words();
  yukiihook_c_drain_retired(1);
  run_native_atfork_nested_idle_subtest();
#else
  (void)run_native_atfork_hook_isolation_subtest;
  (void)scrub_caller_stack_words;
  (void)run_native_atfork_nested_idle_subtest;
  TEST_CHECK(yukiihook::enable_native_atfork(3000U) == yukiihook::Error::kFeatureDisabled);
#endif
  if (qemu_bypass) TEST_CHECK(yukiihook::reset_backend() == yukiihook::Error::kSuccess);
  yukiihook::drain_all_retired(true);
}

#if YUKIIHOOK_ARCH_X64 || YUKIIHOOK_ARCH_X86
#if YUKIIHOOK_ARCH_X86 && YUKIIHOOK_ENABLE_BACKTRACER
extern "C" {
extern uint8_t yh_x86_ret_slot_resume[];
extern uintptr_t yukiihook_x86_unwind_lr[];
__attribute__((visibility("hidden"), noinline)) void yh_x86_ret_slot_check(
    uintptr_t slot_entry, uintptr_t post_ret_sp, uintptr_t caller_ebp) noexcept;
int __attribute__((stdcall)) yh_x86_ret_slot_callee(int x);
int yh_x86_ret_slot_caller(int x);
}

asm(".pushsection .text.yh_x86_ret_slot,\"ax\",@progbits\n"
    ".p2align 6\n.globl yh_x86_ret_slot_callee\n.hidden yh_x86_ret_slot_callee\n"
    ".type yh_x86_ret_slot_callee,@function\n"
    "yh_x86_ret_slot_callee:\n.cfi_startproc\nendbr32\n"
    ".rept 16\nnop\n.endr\n"
    "movl (%esp),%eax\nleal 8(%esp),%edx\n"
    "pushl %ebp\npushl %edx\npushl %eax\ncall yh_x86_ret_slot_check\naddl $12,%esp\n"
    "movl 4(%esp),%eax\naddl $1,%eax\nret $4\n.cfi_endproc\n"
    ".size yh_x86_ret_slot_callee,.-yh_x86_ret_slot_callee\n"
    ".p2align 4\n.globl yh_x86_ret_slot_caller\n.hidden yh_x86_ret_slot_caller\n"
    ".type yh_x86_ret_slot_caller,@function\n"
    "yh_x86_ret_slot_caller:\n.cfi_startproc\nendbr32\n"
    "pushl %ebp\n.cfi_adjust_cfa_offset 4\n.cfi_offset %ebp,-8\n"
    "movl %esp,%ebp\n.cfi_def_cfa_register %ebp\n"
    // The CFA changes across the call because RET pops the argument.
    "subl $4,%esp\n.cfi_def_cfa %esp,12\npushl 8(%ebp)\n.cfi_adjust_cfa_offset 4\n"
    "call yh_x86_ret_slot_callee\n"
    ".globl yh_x86_ret_slot_resume\n.hidden yh_x86_ret_slot_resume\n"
    "yh_x86_ret_slot_resume:\n.cfi_adjust_cfa_offset -4\naddl $4,%esp\n.cfi_adjust_cfa_offset -4\n"
    "popl %ebp\n.cfi_def_cfa %esp,4\n.cfi_restore %ebp\nret\n.cfi_endproc\n"
    ".size yh_x86_ret_slot_caller,.-yh_x86_ret_slot_caller\n"
    ".popsection\n");

static std::atomic<unsigned> g_x86_ret_slot_checks{0U};
static std::atomic<bool> g_x86_ret_slot_expect_proxy{false};

extern "C" void yh_x86_ret_slot_check(uintptr_t slot_entry, uintptr_t post_ret_sp,
                                      uintptr_t caller_ebp) noexcept {
  uint32_t idx = 0U;
  bool pushed = false;
  TEST_CHECK(yukiihook::arch::x86::classify_return_slot_pc(slot_entry, &idx, &pushed) && !pushed);
  const uintptr_t slot_base = slot_entry - yukiihook::arch::x86::kReturnEntryOffset;
  const uintptr_t expected_caller = reinterpret_cast<uintptr_t>(yh_x86_ret_slot_resume);

  auto verify_at = [&](uintptr_t eip, uintptr_t esp, uintptr_t expected_sp) {
    yukiihook_c_register_context ctx{};
    ctx.struct_size = sizeof(ctx);
    ctx.arch = YUKIIHOOK_C_ARCH_X86;
    ctx.regs.x86.eip = static_cast<uint32_t>(eip);
    ctx.regs.x86.esp = static_cast<uint32_t>(esp);
    ctx.regs.x86.ebp = static_cast<uint32_t>(caller_ebp);
    yukiihook_c_backtrace_frame frames[8]{};
    size_t total = 0U;
    TEST_CHECK(yukiihook_c_backtrace(&ctx, YUKIIHOOK_C_BACKTRACE_ACCURATE, frames, 8U, &total) ==
               YUKIIHOOK_C_SUCCESS);
    TEST_CHECK(total >= 2U);
    TEST_CHECK((frames[0].flags & YUKIIHOOK_C_BT_FRAME_SHADOW_RESTORED) != 0U);
    TEST_CHECK(frames[0].sp == expected_sp);
    if (g_x86_ret_slot_expect_proxy.load(std::memory_order_acquire)) {
      bool found_caller = false;
      const size_t n = total < 8U ? total : 8U;
      for (size_t i = 1U; i < n; ++i) {
        if (reinterpret_cast<uintptr_t>(frames[i].pc) == expected_caller) {
          found_caller = true;
          break;
        }
      }
      TEST_CHECK(reinterpret_cast<uintptr_t>(frames[0].pc) != expected_caller && found_caller);
    } else {
      TEST_CHECK(reinterpret_cast<uintptr_t>(frames[0].pc) == expected_caller);
      uintptr_t caller_pc = 0U;
      std::memcpy(&caller_pc, reinterpret_cast<const void*>(caller_ebp + 4U), sizeof(caller_pc));
      TEST_CHECK(reinterpret_cast<uintptr_t>(frames[1].pc) == caller_pc &&
                 frames[1].sp == caller_ebp + 8U);
    }
  };

  // Exercise an ordinary return slot with the argument still on the stack
  // as well as the resume context after the callee has popped it.
  for (uintptr_t sp : {post_ret_sp - sizeof(uintptr_t), post_ret_sp}) {
    verify_at(slot_base + 8U, sp, sp);
    verify_at(slot_base + 12U, sp, sp);
    verify_at(slot_base + (idx < 128U ? 14U : 17U), sp - sizeof(uintptr_t), sp);
  }

  // Read the actual dispatcher CFI while its return-slot lease is still live.
  // Shadow restoration above bypasses these rows and cannot validate them.
  auto verify_cfi = [&](uintptr_t eip, uintptr_t esp, uintptr_t ebp, uintptr_t expected_sp) {
    using namespace yukiihook::backtracer::detail;
    UnwindModuleTable table{};
    TEST_CHECK(find_unwind_table_for_pc(eip, false, false, &table));
    uint64_t regs[DwarfState::kMaxRegs]{};
    regs[2] = idx;
    regs[4] = esp;
    regs[5] = ebp;
    regs[8] = eip;
    uintptr_t next = 0U;
    TEST_CHECK(step_dwarf_eh_frame(table.vmas, table.vma_count, table.eh_frame_hdr, eip, true, regs,
                                   &next));
    TEST_CHECK(next == yukiihook_x86_unwind_lr[idx] && regs[4] == expected_sp);
  };
  verify_cfi(slot_base + 8U, post_ret_sp, caller_ebp, post_ret_sp);
  verify_cfi(slot_base + 12U, post_ret_sp, caller_ebp, post_ret_sp);
  verify_cfi(slot_base + (idx < 128U ? 14U : 17U), post_ret_sp - sizeof(uintptr_t), caller_ebp,
             post_ret_sp);
  uintptr_t saved[10]{};
  saved[9] = idx;
  const uintptr_t saved_sp = reinterpret_cast<uintptr_t>(saved);
  const uintptr_t final_sp = reinterpret_cast<uintptr_t>(saved + 10);
  const uintptr_t dispatchers[] = {
      reinterpret_cast<uintptr_t>(&yukiihook_proxy_exit_x86),
#if YUKIIHOOK_ENABLE_LISTENER
      reinterpret_cast<uintptr_t>(&yukiihook_listener_exit_x86),
#endif
  };
  for (uintptr_t dispatcher : dispatchers) {
    // This proxy returns directly to its replacement. The listener also has an
    // outer return-slot lease, which cannot be restored from this synthetic SP.
    if (g_x86_ret_slot_expect_proxy.load(std::memory_order_acquire)) {
      yukiihook_c_register_context ctx{};
      ctx.struct_size = sizeof(ctx);
      ctx.arch = YUKIIHOOK_C_ARCH_X86;
      ctx.regs.x86.eip = dispatcher;
      ctx.regs.x86.esp = saved_sp + 36U;
      yukiihook_c_backtrace_frame frames[2]{};
      size_t total = 0U;
      TEST_CHECK(yukiihook_c_backtrace(&ctx, YUKIIHOOK_C_BACKTRACE_ACCURATE, frames, 2U, &total) ==
                     YUKIIHOOK_C_SUCCESS &&
                 total >= 2U &&
                 reinterpret_cast<uintptr_t>(frames[1].pc) == yukiihook_x86_unwind_lr[idx] &&
                 frames[1].sp == final_sp);
    }
    verify_cfi(dispatcher, saved_sp + 36U, caller_ebp, final_sp);
    verify_cfi(dispatcher + 4U, saved_sp + 36U, caller_ebp, final_sp);
    verify_cfi(dispatcher + 5U, saved_sp + 32U, caller_ebp, final_sp);
    verify_cfi(dispatcher + 7U, saved_sp, caller_ebp, final_sp);
    verify_cfi(dispatcher + 9U, saved_sp, saved_sp, final_sp);
  }
  verify_cfi(reinterpret_cast<uintptr_t>(&yukiihook_x86_unwind_landingpad), saved_sp, caller_ebp,
             saved_sp);
  g_x86_ret_slot_checks.fetch_add(1U, std::memory_order_acq_rel);
}

int __attribute__((stdcall)) x86_ret_slot_proxy_repl(int x) {
  auto orig =
      reinterpret_cast<decltype(&yh_x86_ret_slot_callee)>(yukiihook_c_get_current_original());
  TEST_CHECK(orig != nullptr);
  g_x86_ret_slot_expect_proxy.store(true, std::memory_order_release);
  const int rc = call_generated_entry(orig, x) + 10;
  g_x86_ret_slot_expect_proxy.store(false, std::memory_order_release);
  return rc;
}

void test_x86_return_slot_backtrace() {
  uint32_t idx = 0U;
  bool pushed = false;
  const uintptr_t base = reinterpret_cast<uintptr_t>(&yukiihook_x86_unwind_slots_base);
  TEST_CHECK(yukiihook::arch::x86::classify_return_slot_pc(base + 14U, &idx, &pushed) &&
             idx == 0U && pushed);
#if !YUKIIHOOK_PROFILE_LITE
  TEST_CHECK(yukiihook::arch::x86::classify_return_slot_pc(
                 base + 128U * yukiihook::arch::x86::kReturnStride + 17U, &idx, &pushed) &&
             idx == 128U && pushed);
#endif
  g_x86_ret_slot_checks.store(0U, std::memory_order_release);
  yukiihook_c_install_options opts{};
  yukiihook_c_install_options_init(&opts);
  opts.flags = YUKIIHOOK_C_INSTALL_SAFE_RECLAIM_PROXY;
  yukiihook_c_hook* hook = nullptr;
  constexpr uint32_t kWait = YUKIIHOOK_C_UNHOOK_RESTORE_BYTES | YUKIIHOOK_C_UNHOOK_WAIT_CALLBACKS;
  TEST_CHECK(yukiihook_c_hook_install_closure(reinterpret_cast<void*>(&yh_x86_ret_slot_callee),
                                              reinterpret_cast<void*>(&x86_ret_slot_proxy_repl),
                                              nullptr, &opts, nullptr,
                                              &hook) == YUKIIHOOK_C_SUCCESS &&
             yh_x86_ret_slot_caller(5) == 16 &&
             g_x86_ret_slot_checks.load(std::memory_order_acquire) == 1U &&
             yukiihook_c_hook_uninstall(hook, kWait) == YUKIIHOOK_C_SUCCESS);
  yukiihook_c_drain_retired(1);
#if YUKIIHOOK_ENABLE_LISTENER
  yukiihook_c_invocation_listener spec{};
  spec.struct_size = sizeof(spec);
  spec.on_leave = +[](yukiihook_c_invocation_context*) {};
  yukiihook_c_listener* lh = nullptr;
  TEST_CHECK(yukiihook_c_attach(reinterpret_cast<void*>(&yh_x86_ret_slot_callee), &spec, nullptr,
                                &lh) == YUKIIHOOK_C_SUCCESS &&
             yh_x86_ret_slot_caller(7) == 8 &&
             g_x86_ret_slot_checks.load(std::memory_order_acquire) == 2U &&
             yukiihook_c_detach(lh, kWait) == YUKIIHOOK_C_SUCCESS);
  yukiihook_c_drain_retired(1);
#endif
  TEST_CHECK(yukiihook_c_is_idle() == 1);
  std::puts("PASS i386 return-slot backtrace restores caller PC/SP across all slot offsets");
}
#endif

#if YUKIIHOOK_ENABLE_BACKTRACER
void test_intel_backtrace() {
  test_x86_eh_frame_header();
  test_x86_backtrace_context();
  test_intel_caller_frames();
  test_x86_cfi_expressions();
  test_x86_cfi_register_availability();
  test_x86_signal_rows();
#if YUKIIHOOK_ARCH_X86
  test_x86_return_slot_backtrace();
#endif
}
#endif
#endif

#endif  // defined(__linux__)

}  // namespace

void test_fork_and_backend_abi_regressions() {
  // 1. PatchBackend::from_c respects V1/V2/V3 struct_size without reading tail poison bytes.
  alignas(yukiihook_c_patch_backend) uint8_t raw_buf[sizeof(yukiihook_c_patch_backend)];
  std::memset(raw_buf, 0xAA, sizeof(raw_buf));
  auto* raw_be = reinterpret_cast<yukiihook_c_patch_backend*>(raw_buf);
  raw_be->struct_size = static_cast<uint32_t>(offsetof(yukiihook_c_patch_backend, capabilities));
  raw_be->kind = YUKIIHOOK_C_BACKEND_KERNEL;
  raw_be->patch_checked = &yukiihook_c_userspace_patch_checked;
  raw_be->discard_cow = nullptr;
  raw_be->user_data = reinterpret_cast<void*>(uintptr_t{0x1234U});
  const auto v1_cpp = yukiihook::PatchBackend::from_c(*raw_be);
  TEST_CHECK(v1_cpp.kind == yukiihook::BackendKind::kKernel &&
             v1_cpp.patch_checked == &yukiihook_c_userspace_patch_checked &&
             v1_cpp.user_data == reinterpret_cast<void*>(uintptr_t{0x1234U}) &&
             v1_cpp.capabilities == yukiihook::BackendCapabilities::kNone &&
             v1_cpp.pause_blocked_peers == nullptr && v1_cpp.resume_blocked_peers == nullptr);

  raw_be->struct_size =
      static_cast<uint32_t>(offsetof(yukiihook_c_patch_backend, pause_blocked_peers));
  raw_be->capabilities = YUKIIHOOK_C_BACKEND_CAP_NO_COW;
  raw_be->reserved = 0U;
  const auto v2_cpp = yukiihook::PatchBackend::from_c(*raw_be);
  TEST_CHECK(v2_cpp.capabilities == YUKIIHOOK_C_BACKEND_CAP_NO_COW &&
             v2_cpp.pause_blocked_peers == nullptr && v2_cpp.resume_blocked_peers == nullptr);

  // 2. InternalRecursiveMutex::unlock() after reset_after_fork() neither underflows nor unlocks
  //    a lock subsequently acquired by the child or another owner.
  yukiihook::arena::InternalRecursiveMutex rmut{};
  rmut.lock();
  rmut.lock();
  rmut.reset_after_fork();
  rmut.unlock();
  rmut.unlock();
  rmut.lock();
  rmut.unlock();

  // 3. QuiesceGuard::release() in a fork child for a kLegacy guard leaves parent state intact.
#if !YUKIIHOOK_TEST_TSAN
  {
    yukiihook::QuiesceGuard legacy_guard;
    TEST_CHECK(legacy_guard.acquire(0U, 0U));
    std::fflush(nullptr);
    const pid_t child = fork();
    TEST_CHECK(child >= 0);
    if (child == 0) {
      legacy_guard.release();
      _exit(0);
    }
    int st = 0;
    TEST_CHECK(waitpid(child, &st, 0) == child && WIFEXITED(st) && WEXITSTATUS(st) == 0);
    legacy_guard.release();
  }
#endif

  // 4. Multi-page (>= 4 pages) contiguous PROT_EXEC check succeeds.
  const size_t psz = yukiihook::raw_sys::page_size();
  void* four_pages =
      mmap(nullptr, psz * 4U, PROT_READ | PROT_EXEC, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  TEST_CHECK(four_pages != MAP_FAILED);
  TEST_CHECK(yukiihook::page_range_executable(reinterpret_cast<uintptr_t>(four_pages) + 16U,
                                              psz * 3U + 64U));
  TEST_CHECK(munmap(four_pages, psz * 4U) == 0);

  // 5. Exact-sized heap allocations for V1/V2 C ABI prefix structs (must trigger zero ASan/UBSan
  //    object-size or out-of-bounds reads).
  {
    constexpr size_t kBeV1 = offsetof(yukiihook_c_patch_backend, capabilities);
    constexpr size_t kBeV2 = offsetof(yukiihook_c_patch_backend, pause_blocked_peers);
    void* be_v1 = std::malloc(kBeV1);
    void* be_v2 = std::malloc(kBeV2);
    void* be_out = std::malloc(kBeV1);
    TEST_CHECK(be_v1 != nullptr && be_v2 != nullptr && be_out != nullptr);
    std::memset(be_v1, 0, kBeV1);
    std::memset(be_v2, 0, kBeV2);
    std::memset(be_out, 0, kBeV1);
    const uint32_t sz_v1 = static_cast<uint32_t>(kBeV1);
    const uint32_t sz_v2 = static_cast<uint32_t>(kBeV2);
    std::memcpy(be_v1, &sz_v1, sizeof(sz_v1));
    std::memcpy(be_v2, &sz_v2, sizeof(sz_v2));
    yukiihook_c_patch_backend tmp_be{};
    tmp_be.struct_size = sz_v1;
    tmp_be.kind = YUKIIHOOK_C_BACKEND_KERNEL;
    tmp_be.patch_checked = &yukiihook_c_userspace_patch_checked;
    tmp_be.user_data = reinterpret_cast<void*>(uintptr_t{0x55aaU});
    std::memcpy(be_v1, &tmp_be, kBeV1);
    const auto cpp_v1 =
        yukiihook::PatchBackend::from_c(static_cast<const yukiihook_c_patch_backend*>(be_v1));
    TEST_CHECK(cpp_v1.kind == yukiihook::BackendKind::kKernel &&
               cpp_v1.user_data == reinterpret_cast<void*>(uintptr_t{0x55aaU}) &&
               cpp_v1.capabilities == yukiihook::BackendCapabilities::kNone);
    TEST_CHECK(yukiihook_c_set_backend(static_cast<const yukiihook_c_patch_backend*>(be_v1)) ==
               YUKIIHOOK_C_SUCCESS);
    tmp_be.struct_size = sz_v2;
    tmp_be.capabilities = YUKIIHOOK_C_BACKEND_CAP_NO_COW;
    std::memcpy(be_v2, &tmp_be, kBeV2);
    const auto cpp_v2 =
        yukiihook::PatchBackend::from_c(static_cast<const yukiihook_c_patch_backend*>(be_v2));
    TEST_CHECK(cpp_v2.capabilities == YUKIIHOOK_C_BACKEND_CAP_NO_COW);
    TEST_CHECK(yukiihook_c_set_backend(nullptr) == YUKIIHOOK_C_SUCCESS);
    std::memcpy(be_out, &sz_v1, sizeof(sz_v1));
    TEST_CHECK(yukiihook_c_get_backend(static_cast<yukiihook_c_patch_backend*>(be_out)) ==
               YUKIIHOOK_C_SUCCESS);
    yukiihook_c_patch_backend got_v1{};
    std::memcpy(&got_v1, be_out, kBeV1);
    TEST_CHECK(got_v1.struct_size == sz_v1 && got_v1.kind == YUKIIHOOK_C_BACKEND_USERSPACE &&
               got_v1.patch_checked == &yukiihook_c_userspace_patch_checked);
    std::free(be_out);
    std::free(be_v2);
    std::free(be_v1);

    constexpr size_t kIoptV1 = offsetof(yukiihook_c_install_options, diagnostics);
    constexpr size_t kSymV1 = offsetof(yukiihook_c_symbol_hook_options, sym_version);
    constexpr size_t kLisV1 = offsetof(yukiihook_c_invocation_listener, target_tid);
    void* iopt_mem = std::malloc(kIoptV1);
    void* sym_mem = std::malloc(kSymV1);
    void* lis_mem = std::malloc(kLisV1);
    TEST_CHECK(iopt_mem != nullptr && sym_mem != nullptr && lis_mem != nullptr);
    yukiihook_c_install_options_init_sized(static_cast<yukiihook_c_install_options*>(iopt_mem),
                                           kIoptV1);
    yukiihook_c_symbol_hook_options_init_sized(
        static_cast<yukiihook_c_symbol_hook_options*>(sym_mem), kSymV1);
    yukiihook_c_symbol_hook_options tmp_sym{};
    std::memcpy(&tmp_sym, sym_mem, kSymV1);
    tmp_sym.install_options = static_cast<const yukiihook_c_install_options*>(iopt_mem);
    std::memcpy(sym_mem, &tmp_sym, kSymV1);
    yukiihook_c_invocation_listener tmp_lis{};
    tmp_lis.struct_size = static_cast<uint32_t>(kLisV1);
    tmp_lis.on_enter = +[](yukiihook_c_invocation_context*) {};
    std::memcpy(lis_mem, &tmp_lis, kLisV1);

    TEST_CHECK(yukiihook_c_hook_install(nullptr, nullptr,
                                        static_cast<const yukiihook_c_install_options*>(iopt_mem),
                                        nullptr, nullptr) == YUKIIHOOK_C_NULL_POINTER);
    const int32_t expected_attach_rc =
        yukiihook_c_has_feature(YUKIIHOOK_C_FEATURE_INVOCATION_LISTENER)
            ? YUKIIHOOK_C_NULL_POINTER
            : YUKIIHOOK_C_FEATURE_DISABLED;
    TEST_CHECK(yukiihook_c_attach(nullptr,
                                  static_cast<const yukiihook_c_invocation_listener*>(lis_mem),
                                  static_cast<const yukiihook_c_install_options*>(iopt_mem),
                                  nullptr) == expected_attach_rc);
    if (yukiihook_c_has_feature(YUKIIHOOK_C_FEATURE_SYMBOL_HOOK)) {
      yukiihook_c_linker_monitor_info monitor{};
      monitor.struct_size = sizeof(monitor);
      TEST_CHECK(yukiihook_c_get_linker_monitor_info(&monitor) == YUKIIHOOK_C_SUCCESS);
      const bool need_temp_provider = (monitor.mode == YUKIIHOOK_C_LINKER_MONITOR_UNSUPPORTED_API);
      yukiihook_c_symbol_hook* sh = nullptr;
      if (need_temp_provider) {
        TEST_CHECK(monitor.detected_api < monitor.min_native_api && !monitor.has_image_provider);
        TEST_CHECK(yukiihook_c_symbol_hook_install(
                       "libnonexistent_yh_v1_prefix.so", "nonexistent_sym",
                       reinterpret_cast<void*>(uintptr_t{0x1000U}),
                       static_cast<const yukiihook_c_symbol_hook_options*>(sym_mem), nullptr,
                       &sh) == YUKIIHOOK_C_UNSUPPORTED_PLATFORM &&
                   sh == nullptr);
        if (yukiihook_c_has_feature(YUKIIHOOK_C_FEATURE_INVOCATION_LISTENER)) {
          TEST_CHECK(yukiihook_c_symbol_attach(
                         "libnonexistent_yh_v1_prefix.so", "nonexistent_sym",
                         static_cast<const yukiihook_c_invocation_listener*>(lis_mem),
                         static_cast<const yukiihook_c_symbol_hook_options*>(sym_mem),
                         &sh) == YUKIIHOOK_C_UNSUPPORTED_PLATFORM &&
                     sh == nullptr);
        }
        yukiihook_c_image_provider prov{};
        prov.struct_size = sizeof(prov);
        prov.version = YUKIIHOOK_C_IMAGE_PROVIDER_VERSION;
        prov.iterate_images = [](void*, yukiihook_c_image_visit_fn, void*) -> int { return 0; };
        prov.find_by_address = [](void*, uintptr_t, yukiihook_c_image_view*) -> int { return 0; };
        TEST_CHECK(yukiihook_c_set_image_provider(&prov) == YUKIIHOOK_C_SUCCESS);
      }
      TEST_CHECK(yukiihook_c_symbol_hook_install(
                     "libnonexistent_yh_v1_prefix.so", "nonexistent_sym",
                     reinterpret_cast<void*>(uintptr_t{0x1000U}),
                     static_cast<const yukiihook_c_symbol_hook_options*>(sym_mem), nullptr,
                     &sh) == YUKIIHOOK_C_SUCCESS &&
                 sh != nullptr && yukiihook_c_symbol_hook_uninstall(sh, 0U) == YUKIIHOOK_C_SUCCESS);
      if (!yukiihook_c_has_feature(YUKIIHOOK_C_FEATURE_TRAP_HOOK)) {
        yukiihook_c_install_options trap_iopts{};
        yukiihook_c_install_options_init(&trap_iopts);
        trap_iopts.flags = YUKIIHOOK_C_INSTALL_FORCE_TRAP;
        yukiihook_c_symbol_hook_options trap_sopts{};
        yukiihook_c_symbol_hook_options_init(&trap_sopts);
        trap_sopts.install_options = &trap_iopts;
        sh = nullptr;
        TEST_CHECK(yukiihook_c_symbol_hook_install(
                       "libnonexistent_yh_v1_prefix.so", "nonexistent_sym",
                       reinterpret_cast<void*>(uintptr_t{0x1000U}), &trap_sopts, nullptr,
                       &sh) == YUKIIHOOK_C_FEATURE_DISABLED &&
                   sh == nullptr);
      }
      if (yukiihook_c_has_feature(YUKIIHOOK_C_FEATURE_INVOCATION_LISTENER)) {
        sh = nullptr;
        TEST_CHECK(
            yukiihook_c_symbol_attach("libnonexistent_yh_v1_prefix.so", "nonexistent_sym",
                                      static_cast<const yukiihook_c_invocation_listener*>(lis_mem),
                                      static_cast<const yukiihook_c_symbol_hook_options*>(sym_mem),
                                      &sh) == YUKIIHOOK_C_SUCCESS &&
            sh != nullptr && yukiihook_c_symbol_hook_uninstall(sh, 0U) == YUKIIHOOK_C_SUCCESS);
      }
      yukiihook_c_linker_monitor_shutdown();
      if (need_temp_provider) {
        TEST_CHECK(yukiihook_c_set_image_provider(nullptr) == YUKIIHOOK_C_SUCCESS);
      }
    }
    std::free(lis_mem);
    std::free(sym_mem);
    std::free(iopt_mem);
  }

  // 6. exec_addr_readable spans contiguous executable VMAs (MAP_PRIVATE + MAP_SHARED cannot merge).
  {
    void* span = mmap(nullptr, psz * 2U, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    TEST_CHECK(span != MAP_FAILED);
    const auto base = reinterpret_cast<uintptr_t>(span);
    TEST_CHECK(mmap(span, psz, PROT_READ | PROT_EXEC, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1,
                    0) == span);
    TEST_CHECK(mmap(reinterpret_cast<void*>(base + psz), psz, PROT_READ | PROT_EXEC,
                    MAP_SHARED | MAP_ANONYMOUS | MAP_FIXED, -1,
                    0) == reinterpret_cast<void*>(base + psz));
    yukiihook::bounds_detail::ParsedVma first_vma{};
    TEST_CHECK(yukiihook::bounds_detail::query_covering_vma(base, &first_vma) &&
               first_vma.end == base + psz);
    TEST_CHECK(yukiihook::bounds_detail::exec_addr_readable(base + psz - 8U, 16U));
    TEST_CHECK(mprotect(reinterpret_cast<void*>(base + psz), psz, PROT_READ) == 0);
    TEST_CHECK(!yukiihook::bounds_detail::exec_addr_readable(base + psz - 8U, 16U));
    TEST_CHECK(munmap(span, psz * 2U) == 0);
  }

  // 6b. Main-thread stack VMA scan ceiling excludes auxv AT_RANDOM and argv/envp string storage
  //     without clamping anonymous fiber stack mappings.
  {
    volatile uintptr_t stack_anchor = 0U;
    const auto sp = reinterpret_cast<uintptr_t>(&stack_anchor);
    yukiihook::bounds_detail::ParsedVma stack_vma{};
    TEST_CHECK(yukiihook::bounds_detail::query_covering_vma(sp, &stack_vma) &&
               sp >= stack_vma.begin && sp < stack_vma.end);
    const uintptr_t aux_ceiling = yukiihook::raw_sys::initial_stack_aux_ceiling();
    TEST_CHECK(aux_ceiling != 0U && (aux_ceiling % sizeof(uintptr_t)) == 0U);
    if (aux_ceiling > stack_vma.begin && aux_ceiling < stack_vma.end) {
      TEST_CHECK(sp < aux_ceiling && yukiihook::raw_sys::clamp_stack_vma_end(
                                         stack_vma.begin, stack_vma.end, sp) == aux_ceiling);
    }
    void* anon_stack =
        mmap(nullptr, psz * 2U, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    TEST_CHECK(anon_stack != MAP_FAILED);
    const auto anon_lo = reinterpret_cast<uintptr_t>(anon_stack);
    const uintptr_t anon_hi = anon_lo + psz * 2U;
    TEST_CHECK(yukiihook::raw_sys::clamp_stack_vma_end(anon_lo, anon_hi, anon_lo) == anon_hi);
    TEST_CHECK(munmap(anon_stack, psz * 2U) == 0);
  }

  // 7. Post-fork surviving child preserves its EngineThreadSlot when a foreign peer held a
  //    read-only shadow_mut_tid lock, and releases vanished peer Intel call slots.
#if !YUKIIHOOK_TEST_TSAN && YUKIIHOOK_ARCH_SUPPORTED
  {
    (void)yukiihook::detail::engine_internal::get_or_alloc_thread_slot();
#if !YUKIIHOOK_ENABLE_RAW_ATFORK
    TEST_CHECK(yukiihook::prepare_fork() == yukiihook::Error::kSuccess);
#endif
    std::fflush(nullptr);
    const pid_t child = fork();
    TEST_CHECK(child >= 0);
    if (child == 0) {
#if !YUKIIHOOK_ENABLE_RAW_ATFORK
      if (yukiihook::after_fork_child() != yukiihook::Error::kSuccess) _exit(92);
#endif
      auto* cslot = yukiihook::detail::engine_internal::get_or_alloc_thread_slot();
      const pid_t ctid = yukiihook::raw_sys::sys_gettid();
      if (cslot == nullptr || ctid <= 0 || cslot->load_owner_tid() != ctid) _exit(93);
      cslot->shadow_mut_tid.store(ctid + 100000, std::memory_order_release);
#if YUKIIHOOK_ARCH_X64
      yukiihook::arch::x64::CallRequest creq{};
      creq.caller_rip = 0x1000U;
      creq.entry_sp = 0x2000U;
      creq.owner = 0xdeadbeef0ULL;
      creq.seq = 1U;
      creq.exit_dispatcher = reinterpret_cast<uintptr_t>(&yukiihook_proxy_exit_x64);
      yukiihook::arch::x64::CallLease clease{};
      if (!yukiihook::arch::x64::reserve_call(creq, &clease)) _exit(94);
#elif YUKIIHOOK_ARCH_X86 && YUKIIHOOK_ENABLE_LISTENER
      yukiihook::detail::engine_internal::EngineThreadSlot fake_owner{};
      fake_owner.owner_cookie.store(1ULL, std::memory_order_relaxed);
      const int32_t x86_idx = yukiihook::detail::engine_internal::reserve_x86_listener_return(
          &fake_owner, 0x2000U, 0x1000U, 1U);
      if (x86_idx < 0) _exit(94);
#endif
      (void)yukiihook::detail::engine_sanitize_after_fork_child(ctid, ctid);
      if (cslot->load_owner_tid() != ctid ||
          cslot->shadow_mut_tid.load(std::memory_order_acquire) != 0)
        _exit(95);
#if YUKIIHOOK_ARCH_X64
      if (!yukiihook::arch::x64::call_slots_idle()) _exit(96);
#elif YUKIIHOOK_ARCH_X86 && YUKIIHOOK_ENABLE_LISTENER
      if (yukiihook::detail::engine_internal::x86_listener_return_owner(
              static_cast<uint32_t>(x86_idx)) != nullptr)
        _exit(96);
#endif
      _exit(0);
    }
#if !YUKIIHOOK_ENABLE_RAW_ATFORK
    TEST_CHECK(yukiihook::after_fork_parent() == yukiihook::Error::kSuccess);
#endif
    int st = 0;
    const pid_t wrc = waitpid(child, &st, 0);
    if (wrc != child || !WIFEXITED(st) || WEXITSTATUS(st) != 0) {
      std::fprintf(stderr, "fork child subtest failed: wrc=%d status=%d exit=%d\n",
                   static_cast<int>(wrc), st, WIFEXITED(st) ? WEXITSTATUS(st) : -1);
    }
    TEST_CHECK(wrc == child && WIFEXITED(st) && WEXITSTATUS(st) == 0);
  }
#endif
}

int main(int argc, char** argv) try {
  if (argc != 1) {
#if defined(__linux__) && (YUKIIHOOK_ARCH_X64 || YUKIIHOOK_ARCH_X86)
    if (argc == 2 && std::strcmp(argv[1], "--intel-stale-bridge-reclaim") == 0) {
      test_x86_stale_bridge_stack_reclaim();
      return 0;
    }
#if YUKIIHOOK_ENABLE_BACKTRACER
    if (argc == 2 && std::strcmp(argv[1], "--intel-backtrace") == 0) {
#if YUKIIHOOK_ENABLE_SIG_GUARD
      TEST_CHECK(yukiihook::sig_guard::ensure_installed());
#endif
      test_intel_backtrace();
      return 0;
    }
    if (argc == 2 && std::strcmp(argv[1], "--intel-concurrent-backtrace") == 0) {
      test_intel_concurrent_backtrace();
      return 0;
    }
#endif
#endif
    (void)argv;
    return 2;
  }
#if defined(__linux__)
  const bool under_qemu = running_under_qemu_linux_user();
  // Exercise the single-threaded case before any suite starts a worker.
  test_cross_page_backend(under_qemu);
#if YUKIIHOOK_ENABLE_RECORDER
  test_concurrent_recorder();
#endif
  test_raw_sys_mutex_and_zero_tls();
  test_arena_and_sig_guard();
#if YUKIIHOOK_ARCH_X64 || YUKIIHOOK_ARCH_X86
  test_x86_hook_runtime(under_qemu);
#if YUKIIHOOK_ENABLE_BACKTRACER
  test_intel_backtrace();
#endif
#if YUKIIHOOK_ENABLE_PATTERN_SCAN
  test_x86_live_insn_target();
#endif
#endif
  test_quiesce(under_qemu), test_pool_inline_storage(), test_checked_pool_release(),
      test_unpooled_slot_pool_fallback(), test_pool_caves_deflector_and_trap(under_qemu),
      test_pool_anon_vma_name_stability(), test_xz_sym_cache_elf_and_bounds(),
      test_pattern_scan_xom_insn_and_recorder();
#if defined(__aarch64__)
  test_gcs_strict_simulation(under_qemu);
#endif
  test_host_embedding_and_trim_idle_contracts();
  test_userspace_discard_cow_and_image_sym();
  test_fork_safety_contracts(under_qemu);
#if YUKIIHOOK_ENABLE_RAW_ATFORK
  TEST_CHECK(yukiihook::trim_idle_storage() == yukiihook::Error::kInvalidArgument);
#else
  TEST_CHECK(yukiihook::trim_idle_storage() == yukiihook::Error::kSuccess);
#endif
  // This case can leave a signal pending on a persistent runtime thread.
  if (!under_qemu) test_blocked_quiesce_peer();
#if !YUKIIHOOK_TEST_TSAN
  if (!under_qemu) test_partial_rt_blocked_signal_rotation();
#endif
  test_external_quiescer_contracts(under_qemu);
  test_fork_and_backend_abi_regressions();
#endif
  std::puts("PASS runtime_tests");
  return 0;
} catch (const std::exception& error) {
  std::fprintf(stderr, "FAIL runtime_tests: unexpected exception: %s\n", error.what());
  return EXIT_FAILURE;
} catch (...) {
  std::fputs("FAIL runtime_tests: unexpected exception\n", stderr);
  return EXIT_FAILURE;
}
