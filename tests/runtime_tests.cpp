// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Rouyashiki <https://rouyashiki.org>

#include <atomic>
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
#include <sys/syscall.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <unistd.h>
#if defined(__aarch64__) || defined(__arm__)
#include <asm/ptrace.h>
#elif defined(__x86_64__)
#include <sys/user.h>
#endif
#endif

#include "internal/arena.hpp"
#include "internal/arm32_deflector.hpp"
#include "internal/bounds.hpp"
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
#include "yukiihook.hpp"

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

#define TEST_CHECK(cond)                                                              \
  do {                                                                                \
    if (!(cond)) {                                                                    \
      std::fprintf(stderr, "CHECK FAILED at %s:%d: %s\n", __FILE__, __LINE__, #cond); \
      std::abort();                                                                   \
    }                                                                                 \
  } while (false)

namespace {

#if defined(__linux__)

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
        for (size_t k = 0U; k != 16U + d_off; ++k) TEST_CHECK(dst[k] == 0xa5U);
        for (size_t k = 16U + d_off + len; k != sizeof(dst); ++k) TEST_CHECK(dst[k] == 0xa5U);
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
             stat_sample + 21);
  TEST_CHECK(yukiihook::raw_sys::raw_find_last_char(stat_sample, stat_len, 'Z') == nullptr);
  TEST_CHECK(yukiihook::raw_sys::raw_find_last_char(nullptr, 0U, ')') == nullptr);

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
      mtx.lock();
      c_acquired.store(true, std::memory_order_release);
      mtx.unlock();
    });
    while (!b_started.load(std::memory_order_acquire) || !c_started.load(std::memory_order_acquire))
      std::this_thread::yield();
    usleep(2500);
    mtx.unlock();
    tb.join();
    tc.join();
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
  size_t live_count = 0U;
  table.for_each_live_slot([&](pid_t, uint32_t& v) noexcept {
    if (v != 0U) ++live_count;
  });
  TEST_CHECK(live_count >= kThreads);
  release.store(true, std::memory_order_release);
  for (auto& w : workers) w.join();
  size_t reclaimed = 0U;
  for (int attempt = 0; attempt < 200 && reclaimed < kThreads; ++attempt) {
    table.reclaim_dead_slots([&](uint32_t&) noexcept { ++reclaimed; });
    if (reclaimed < kThreads) usleep(1000);
  }
  TEST_CHECK(reclaimed >= kThreads);
  TEST_CHECK(table.trim_idle_storage(true));
}

sigjmp_buf g_resethand_segv_jmp{};
std::atomic<uint32_t> g_resethand_segv_hits{0U};
void resethand_segv_handler(int, siginfo_t*, void*) {
  g_resethand_segv_hits.fetch_add(1U, std::memory_order_relaxed);
  siglongjmp(g_resethand_segv_jmp, 1);
}

#if defined(__aarch64__)
__attribute__((noinline)) void fault_with_tagged_stack_frame(const volatile uint8_t* guard_page) {
  volatile uint64_t tagged_locals[64];
  for (size_t i = 0U; i != 64U; ++i) tagged_locals[i] = 0x1122334455667788ULL ^ i;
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
  TEST_CHECK(yukiihook::arena::arena_idle());
  void* small_ptrs[64]{};
  for (size_t i = 0; i != 64U; ++i) {
    small_ptrs[i] = yukiihook::arena::alloc_bytes(48U);
    TEST_CHECK(small_ptrs[i] != nullptr);
    std::memset(small_ptrs[i], 0xa5, 48U);
  }
  void* big_a = yukiihook::arena::alloc_bytes(65536U);
  void* big_b = yukiihook::arena::alloc_bytes(98304U);
  TEST_CHECK(big_a != nullptr && big_b != nullptr && !yukiihook::arena::arena_idle());
  yukiihook::arena::free_bytes(big_a);
  yukiihook::arena::free_bytes(big_b);
  for (void* p : small_ptrs) yukiihook::arena::free_bytes(p);
  TEST_CHECK(yukiihook::arena::arena_idle());

  const size_t ps = yukiihook::raw_sys::page_size();
  void* two = mmap(nullptr, ps * 2U, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  TEST_CHECK(two != MAP_FAILED);
  auto* bytes = static_cast<uint8_t*>(two);
  TEST_CHECK(mprotect(bytes + ps, ps, PROT_NONE) == 0);

  uint8_t tmp[16]{};
  TEST_CHECK(yukiihook::sig_guard::safe_read_bytes(reinterpret_cast<uintptr_t>(bytes), tmp, 16U));
  TEST_CHECK(yukiihook::sig_guard::safe_verify_zero_range(reinterpret_cast<uintptr_t>(bytes), 64U));
  TEST_CHECK(!yukiihook::sig_guard::safe_read_bytes(reinterpret_cast<uintptr_t>(bytes + ps - 4U),
                                                    tmp, 16U));

#if YUKIIHOOK_ENABLE_SIG_GUARD
  bool inner_ok = true, outer_continued = false;
  TEST_CHECK(yukiihook::sig_guard::guarded_run([&]() {
    inner_ok = yukiihook::sig_guard::guarded_run([&]() {
      volatile uint8_t sink = *reinterpret_cast<const volatile uint8_t*>(bytes + ps);
      (void)sink;
    });
    outer_continued = true;
  }));
  TEST_CHECK(!inner_ok && outer_continued);

  sigset_t block_set{}, prev_set{}, after_set{};
  sigemptyset(&block_set);
  sigaddset(&block_set, SIGSEGV);
  TEST_CHECK(pthread_sigmask(SIG_BLOCK, &block_set, &prev_set) == 0);
  TEST_CHECK(!yukiihook::sig_guard::guarded_run_no_plt([&]() noexcept {
    volatile uint8_t v = *reinterpret_cast<const volatile uint8_t*>(bytes + ps);
    (void)v;
  }));
  TEST_CHECK(pthread_sigmask(SIG_SETMASK, nullptr, &after_set) == 0 &&
             sigismember(&after_set, SIGSEGV) == 1);
  TEST_CHECK(pthread_sigmask(SIG_SETMASK, &prev_set, nullptr) == 0);

  std::vector<std::thread> storm;
  for (int t = 0; t < 4; ++t) {
    storm.emplace_back([&]() {
      for (int i = 0; i < 8; ++i) {
        TEST_CHECK(!yukiihook::sig_guard::guarded_run_no_plt([&]() noexcept {
          volatile uint8_t v = *reinterpret_cast<const volatile uint8_t*>(bytes + ps);
          (void)v;
        }));
      }
    });
  }
  for (auto& th : storm) th.join();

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
  if (sigsetjmp(g_resethand_segv_jmp, 1) == 0) {
    volatile uint8_t sink = *reinterpret_cast<const volatile uint8_t*>(bytes + ps);
    (void)sink;
  }
  TEST_CHECK(g_resethand_segv_hits.load(std::memory_order_relaxed) == 1U &&
             sg.segv_reset_done.load(std::memory_order_acquire));
  TEST_CHECK(
      !yukiihook::sig_guard::safe_read_bytes(reinterpret_cast<uintptr_t>(bytes + ps), tmp, 16U));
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
                                                                1ULL, false, true, &idx1));
    TEST_CHECK(!yukiihook::sig_guard::detail::enter_sigill_chain(local_sg, self, base_sp - 0x200U,
                                                                 sent_b, 2ULL, false, true, &idx2));
    sent_a[0] = 0ULL;
    TEST_CHECK(yukiihook::sig_guard::detail::enter_sigill_chain(local_sg, self, base_sp + 0x100U,
                                                                sent_b, 3ULL, false, true, &idx2));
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

void test_quiesce_and_patch_backend(bool under_qemu) {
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
  if (!under_qemu) {
    CapProbeState split_state{};
    yukiihook_c_patch_backend split_be{};
    split_be.struct_size = sizeof(split_be);
    split_be.kind = YUKIIHOOK_C_BACKEND_KERNEL;
    split_be.patch_checked = cross_page_mock_patch;
    split_be.user_data = &split_state;
    split_be.capabilities = YUKIIHOOK_C_BACKEND_CAP_NO_USERSPACE_QUIESCE;
    TEST_CHECK(yukiihook::detail::patch_bytes_checked(
                   split_be, cross_addr, orig, patched, sizeof(patched), false, cross_addr,
                   cross_addr + sizeof(patched),
                   &concurrent_rejected) == YUKIIHOOK_C_PATCH_RESULT_APPLIED);
    TEST_CHECK(split_state.calls == 2U &&
               (split_state.seen_flags & YUKIIHOOK_C_PATCH_FLAG_CROSS_PAGE_SPLIT) != 0U &&
               (split_state.seen_flags & YUKIIHOOK_C_PATCH_FLAG_QUIESCED) != 0U);

    uint32_t indet_calls = 0U;
    yukiihook_c_patch_backend indet_be{};
    indet_be.struct_size = sizeof(indet_be);
    indet_be.kind = YUKIIHOOK_C_BACKEND_CUSTOM;
    indet_be.patch_checked = cross_page_second_indet;
    indet_be.user_data = &indet_calls;
    TEST_CHECK(yukiihook::detail::patch_bytes_checked(
                   indet_be, cross_addr, patched, orig, sizeof(orig), false, cross_addr,
                   cross_addr + sizeof(orig),
                   &concurrent_rejected) == YUKIIHOOK_C_PATCH_RESULT_INDETERMINATE);
    TEST_CHECK(indet_calls == 2U && yukiihook::quiesce_idle());
  }
  TEST_CHECK(mprotect(two_pages, ps * 2U, PROT_READ | PROT_WRITE) == 0);
  std::memcpy(reinterpret_cast<void*>(cross_addr), patched, sizeof(patched));
  TEST_CHECK(mprotect(two_pages, ps * 2U, PROT_READ | PROT_EXEC) == 0);

  CapProbeState native_state{};
  yukiihook_c_patch_backend native_be{};
  native_be.struct_size = sizeof(native_be);
  native_be.kind = YUKIIHOOK_C_BACKEND_KERNEL;
  native_be.patch_checked = cross_page_mock_patch;
  native_be.user_data = &native_state;
  native_be.capabilities = YUKIIHOOK_C_BACKEND_CAP_CROSS_PAGE |
                           YUKIIHOOK_C_BACKEND_CAP_NO_USERSPACE_QUIESCE |
                           YUKIIHOOK_C_BACKEND_CAP_NO_COW;
  TEST_CHECK(yukiihook::detail::patch_bytes_checked(
                 native_be, cross_addr, patched, orig, sizeof(orig), false, cross_addr,
                 cross_addr + sizeof(orig),
                 &concurrent_rejected) == YUKIIHOOK_C_PATCH_RESULT_APPLIED);
  TEST_CHECK(native_state.calls == 1U &&
             (native_state.seen_flags & YUKIIHOOK_C_PATCH_FLAG_QUIESCED) == 0U);
  TEST_CHECK(munmap(two_pages, ps * 2U) == 0);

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

#if !YUKIIHOOK_TEST_TSAN
  if (!under_qemu) {
    std::atomic<pid_t> mtid{0};
    alignas(4) uint32_t mstop_word = 0U;
    std::thread mpeer([&]() {
      uint64_t rt_mask = 0ULL;
      for (int s = SIGRTMIN; s <= SIGRTMAX; ++s) {
        if (s >= 1 && s <= 64) rt_mask |= (uint64_t{1} << static_cast<unsigned>(s - 1));
      }
      (void)syscall(__NR_rt_sigprocmask, SIG_BLOCK, &rt_mask, nullptr, sizeof(uint64_t));
      mtid.store(yukiihook::raw_sys::sys_gettid(), std::memory_order_release);
      while (__atomic_load_n(&mstop_word, __ATOMIC_ACQUIRE) == 0U) {
        yukiihook::raw_sys::sys_futex_wait_private(&mstop_word, 0U);
      }
    });
    pid_t ptid = 0;
    while ((ptid = mtid.load(std::memory_order_acquire)) == 0) sched_yield();
    bool peer_sleeping = false;
    for (int tries = 0; tries < 200; ++tries) {
      if (yukiihook::quiesce_detail::is_peer_sleeping_with_sig_blocked(ptid, SIGRTMIN)) {
        peer_sleeping = true;
        break;
      }
      usleep(1000);
    }
    TEST_CHECK(peer_sleeping);
    {
      yukiihook::QuiesceGuard g;
      TEST_CHECK(!g.acquire(0x10000U, 0x10008U));
    }
    __atomic_store_n(&mstop_word, 1U, __ATOMIC_RELEASE);
    yukiihook::raw_sys::sys_futex_wake_private(&mstop_word, 1);
    mpeer.join();
    TEST_CHECK(wait_quiesce_idle());
  }
#endif

#if (defined(__aarch64__) || defined(__arm__)) && !YUKIIHOOK_TEST_TSAN
  if (!under_qemu) {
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
    TEST_CHECK(result.load(std::memory_order_acquire) == 77);
    TEST_CHECK(yukiihook::raw_sys::sys_munmap(page, ps) && wait_quiesce_idle());
  }
#endif

  yukiihook::set_pauth_lr_override_for_test(1);
  TEST_CHECK(yukiihook::process_pauth_lr_enabled());
  yukiihook::set_pauth_lr_override_for_test(-1);
}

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

#if defined(__aarch64__) || defined(__arm__)
using ExtQuiesceFn = int (*)(int);
ExtQuiesceFn g_ext_quiesce_orig = nullptr;
ExtQuiesceFn g_ext_quiesce_orig2 = nullptr;

int yh_ext_quiesce_replacement(int x) { return g_ext_quiesce_orig(x) + 1000; }
int yh_ext_quiesce_replacement2(int x) { return g_ext_quiesce_orig2(x) + 2000; }

#if YUKIIHOOK_ENABLE_LISTENER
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

#if defined(__aarch64__) || defined(__arm__)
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
#if YUKIIHOOK_ENABLE_LISTENER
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
    std::atomic<uint32_t> pauses{0U};
    std::atomic<uint32_t> resumes{0U};
  } clean_ctx;
  auto clean_pause = [](const int32_t* tids, size_t count,
                        yukiihook_c_paused_peer_frame* out_frames, uint64_t* out_session,
                        void* user_data) -> int {
    static_cast<CleanCtx*>(user_data)->pauses.fetch_add(1U, std::memory_order_relaxed);
    for (size_t i = 0U; i != count; ++i) {
      out_frames[i] = {};
      out_frames[i].tid = tids[i];
      out_frames[i].pc = 0x1000U;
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

  std::atomic<pid_t> ov_tid{0};
  alignas(4) uint32_t ov_stop = 0U;
  std::thread override_peer([&]() {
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

  // ScopedPeerQuiescerOverride must suppress global external quiescer for USERSPACE and enable
  // per-operation external quiescer when global backend is USERSPACE.
  TEST_CHECK(yukiihook_c_set_backend(&clean_be) == YUKIIHOOK_C_SUCCESS);
  {
    yukiihook::detail::ScopedPeerQuiescerOverride scope(userspace_be);
    TEST_CHECK(!yukiihook::detail::resolve_active_peer_quiescer().valid());
    yukiihook::QuiesceGuard g;
    TEST_CHECK(!g.acquire(0x10000U, 0x10008U));
    TEST_CHECK(clean_ctx.pauses.load() == 0U);
  }
  TEST_CHECK(yukiihook_c_set_backend(nullptr) == YUKIIHOOK_C_SUCCESS);
  {
    yukiihook::detail::ScopedPeerQuiescerOverride scope(clean_be);
    TEST_CHECK(yukiihook::detail::resolve_active_peer_quiescer().valid());
    yukiihook::QuiesceGuard g;
    TEST_CHECK(g.acquire(0x10000U, 0x10008U));
  }
  TEST_CHECK(clean_ctx.pauses.load() >= 1U && clean_ctx.resumes.load() == clean_ctx.pauses.load());
  const uint32_t base_pauses = clean_ctx.pauses.load();

#if defined(__aarch64__) || defined(__arm__)
  yukiihook_c_install_options opts_us{};
  opts_us.struct_size = sizeof(opts_us);
  opts_us.backend_override = &userspace_be;
  yukiihook_c_install_options opts_clean{};
  opts_clean.struct_size = sizeof(opts_clean);
  opts_clean.backend_override = &clean_be;

  // Global KERNEL+quiescer with per-hook USERSPACE override must not invoke the external quiescer.
  TEST_CHECK(yukiihook_c_set_backend(&clean_be) == YUKIIHOOK_C_SUCCESS);
  const int expected_base = yh_ext_quiesce_target(5);
  {
    yukiihook_c_hook* h1 = nullptr;
    void* orig1 = nullptr;
    TEST_CHECK(yukiihook_c_begin_transaction() == YUKIIHOOK_C_SUCCESS);
    TEST_CHECK(yukiihook_c_hook_install(reinterpret_cast<void*>(&yh_ext_quiesce_target),
                                        reinterpret_cast<void*>(&yh_ext_quiesce_replacement),
                                        &opts_us, &orig1, &h1) == YUKIIHOOK_C_SUCCESS);
    TEST_CHECK(yukiihook_c_end_transaction() == YUKIIHOOK_C_CONCURRENT_UNSAFE);
    TEST_CHECK(clean_ctx.pauses.load() == base_pauses);
  }
  // Mixed transaction (global KERNEL+quiescer hook + USERSPACE override hook) must not invoke it.
  {
    yukiihook_c_hook* h1 = nullptr;
    yukiihook_c_hook* h2 = nullptr;
    void* orig1 = nullptr;
    void* orig2 = nullptr;
    TEST_CHECK(yukiihook_c_begin_transaction() == YUKIIHOOK_C_SUCCESS);
    TEST_CHECK(yukiihook_c_hook_install(reinterpret_cast<void*>(&yh_ext_quiesce_target),
                                        reinterpret_cast<void*>(&yh_ext_quiesce_replacement),
                                        nullptr, &orig1, &h1) == YUKIIHOOK_C_SUCCESS);
    TEST_CHECK(yukiihook_c_hook_install(reinterpret_cast<void*>(&yh_ext_quiesce_target2),
                                        reinterpret_cast<void*>(&yh_ext_quiesce_replacement2),
                                        &opts_us, &orig2, &h2) == YUKIIHOOK_C_SUCCESS);
    TEST_CHECK(yukiihook_c_end_transaction() == YUKIIHOOK_C_CONCURRENT_UNSAFE);
    TEST_CHECK(clean_ctx.pauses.load() == base_pauses);
  }
  // Global USERSPACE with per-hook KERNEL+quiescer override must use it for tx commit and
  // can_unhook_direct_now().
  TEST_CHECK(yukiihook_c_set_backend(nullptr) == YUKIIHOOK_C_SUCCESS);
  {
    yukiihook_c_hook* hook = nullptr;
    void* orig = nullptr;
    TEST_CHECK(yukiihook_c_begin_transaction() == YUKIIHOOK_C_SUCCESS);
    TEST_CHECK(yukiihook_c_hook_install(reinterpret_cast<void*>(&yh_ext_quiesce_target),
                                        reinterpret_cast<void*>(&yh_ext_quiesce_replacement),
                                        &opts_clean, &orig, &hook) == YUKIIHOOK_C_SUCCESS);
    TEST_CHECK(yukiihook_c_end_transaction() == YUKIIHOOK_C_SUCCESS);
    TEST_CHECK(clean_ctx.pauses.load() > base_pauses &&
               clean_ctx.resumes.load() == clean_ctx.pauses.load());
    g_ext_quiesce_orig = reinterpret_cast<ExtQuiesceFn>(orig);
    TEST_CHECK(yh_ext_quiesce_target(5) == expected_base + 1000);
    const uint32_t pauses_before = clean_ctx.pauses.load();
    TEST_CHECK(yukiihook::detail::can_unhook_direct_now(hook));
    TEST_CHECK(clean_ctx.pauses.load() > pauses_before &&
               clean_ctx.resumes.load() == clean_ctx.pauses.load());
    TEST_CHECK(yukiihook_c_hook_uninstall(hook, YUKIIHOOK_C_UNHOOK_RESTORE_BYTES) ==
               YUKIIHOOK_C_SUCCESS);
    TEST_CHECK(yh_ext_quiesce_target(5) == expected_base);
    TEST_CHECK(clean_ctx.resumes.load() == clean_ctx.pauses.load());
  }
#else
  (void)base_pauses;
#endif

  __atomic_store_n(&ov_stop, 1U, __ATOMIC_RELEASE);
  yukiihook::raw_sys::sys_futex_wake_private(&ov_stop, 1);
  override_peer.join();
  TEST_CHECK(wait_quiesce_idle());
}

void test_pool_caves_deflector_and_trap(bool under_qemu) {
  yukiihook::alloc_detail::BorrowedRegionRegistry reg{};
  TEST_CHECK(reg.idle() && reg.try_claim(0x500000U, 0x500100U));
  TEST_CHECK(!reg.try_claim(0x500080U, 0x500180U) && reg.try_claim(0x500100U, 0x500180U));
  reg.release_in_range(0x500000U, 0x500200U);
  TEST_CHECK(reg.idle());

  using yukiihook::alloc_detail::classify_dead_init_symbol;
  using yukiihook::alloc_detail::DeadInitKind;
  TEST_CHECK(classify_dead_init_symbol("__dl___linker_init") == DeadInitKind::kLinkerBootstrap &&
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
    write_le16(seg, 0xf020U);
    write_le16(seg + 2U, 0xb80eU);
    TEST_CHECK(has_ref());
    reset_seg();
    write_le32(seg, 0xeb008006U);
    TEST_CHECK(has_ref());
    reset_seg();
    write_le16(seg + (kSymLo - kSegLo), 0xe00eU);
    TEST_CHECK(!has_ref());
    std::free(seg);
  }

#if defined(__arm__)
  TEST_CHECK(yukiihook::arm32_deflector::idle());
  const size_t kDeflRoutes = under_qemu ? 200U : 300U;
  for (size_t i = 0U; i != kDeflRoutes; ++i) {
    TEST_CHECK(yukiihook::arm32_deflector::register_route(
        yukiihook::arm32_deflector::make_return_key(0x08000000U + i * 8U), 0x09000001U + i * 16U,
        0U));
  }
  for (size_t i = 1U; i < kDeflRoutes; i += 2U) {
    yukiihook::arm32_deflector::retire_route(
        yukiihook::arm32_deflector::make_return_key(0x08000000U + i * 8U), true);
  }
  for (size_t i = 0U; i < kDeflRoutes; i += 2U) {
    const uintptr_t rkey = yukiihook::arm32_deflector::make_return_key(0x08000000U + i * 8U);
    TEST_CHECK(yukiihook::arm32_deflector::lookup_route_exact(rkey) == 0x09000001U + i * 16U);
    yukiihook::arm32_deflector::retire_route(rkey, false);
  }
  yukiihook::arm32_deflector::drain_retired(true, true);
  uint64_t gen1 = 0ULL, gen2 = 0ULL;
  const uintptr_t rkey = yukiihook::arm32_deflector::make_return_key(0x0c000000U);
  TEST_CHECK(yukiihook::arm32_deflector::register_route(rkey, 0x0d000001U, 0U, &gen1));
  TEST_CHECK(yukiihook::arm32_deflector::register_route(rkey, 0x0e000001U, 0U, &gen2));
  yukiihook::arm32_deflector::release_route_immediate(rkey, gen1, true);
  TEST_CHECK(yukiihook::arm32_deflector::lookup_route_exact(rkey) == 0x0e000001U);
  yukiihook::arm32_deflector::release_route_immediate(rkey, gen2, true);
  yukiihook::arm32_deflector::drain_retired(true, true);
  TEST_CHECK(yukiihook::arm32_deflector::idle() && yukiihook::arm32_deflector::strictly_empty());
#endif

#if YUKIIHOOK_ENABLE_TRAP_FALLBACK
  TEST_CHECK(yukiihook::trap_dispatch::trap_idle());
  uint64_t tg1 = 0ULL, tg2 = 0ULL, tg3 = 0ULL;
  TEST_CHECK(yukiihook::trap_dispatch::register_trap(0x55559000U, 0x22220000U, false, &tg1));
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
  TEST_CHECK(yukiihook::pools_idle());
  yukiihook_c_pool_policy anon_pol{};
  anon_pol.struct_size = sizeof(anon_pol);
  anon_pol.mapping_mode = YUKIIHOOK_C_POOL_MAP_ANONYMOUS_ONLY;
  TEST_CHECK(yukiihook::set_pool_policy_internal(&anon_pol) == YUKIIHOOK_C_SUCCESS);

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
  TEST_CHECK(yukiihook::trampoline_pool().active_page_count() == 1U);
  const size_t ps = yukiihook::raw_sys::page_size();
  const uintptr_t main_page = reinterpret_cast<uintptr_t>(tx_slots[0].get()) & ~(ps - 1U);

  bool isolated = false;
  std::thread([&]() {
    if (auto s = yukiihook::trampoline_pool().alloc_any(
            PROT_READ | PROT_EXEC, [](uintptr_t) { return true; }, true, 0)) {
      isolated = ((reinterpret_cast<uintptr_t>(s.get()) & ~(ps - 1U)) != main_page);
    }
  }).join();
  TEST_CHECK(isolated && yukiihook::finalize_all_tx_pool_pages(self_tid));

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
               (reinterpret_cast<uintptr_t>(mt_slot.get()) & ~(ps - 1U)) == main_page);
    TEST_CHECK(yukiihook::trampoline_pool().commit_slot(
        mt_slot, dummy_code, sizeof(dummy_code), nullptr, yukiihook::PoolCommitMode::kImmediate));
    mt_slot.reset();
    stop.store(true, std::memory_order_release);
    bg.join();
  }
  for (auto& s : tx_slots) s.reset();
  TEST_CHECK(yukiihook::set_pool_policy_internal(nullptr) == YUKIIHOOK_C_SUCCESS);
  yukiihook::drain_all_retired(true);
  TEST_CHECK(yukiihook::pools_idle());
}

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
  const uint8_t bhdr[8] = {0x02U, 00U, 0x21U, 0x01U, 0, 0, 0, 0};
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
  out[pos + 8U] = 0x00U;
  out[pos + 9U] = check_id;
  out[pos + 10U] = 'Y';
  out[pos + 11U] = 'Z';
  write_le32(out + pos, yukiihook::xz_minidec::detail::crc32_calc(out + pos + 4U, 6U));
  return pos + 12U;
}
#endif

#if YUKIIHOOK_ENABLE_SYMBOL_RESOLVER && YUKIIHOOK_ENABLE_DEBUGDATA_XZ
struct SynthSymSpec {
  const char* name;
  uint64_t value;
  uint64_t size;
  uint8_t info;
  uint8_t other;
  uint16_t section = 4U;
};

size_t build_synthetic_elf_image(const SynthSymSpec* specs, size_t spec_count,
                                 const uint8_t* debugdata_xz, size_t debugdata_len, uint8_t* out,
                                 size_t cap) {
  std::memset(out, 0, cap);
  const char shstr[] = "\0.shstrtab\0.strtab\0.symtab\0.gnu_debugdata";
  char strtab[512]{};
  size_t str_len = 1U;
  uint32_t name_offs[8]{};
  for (size_t i = 0; i < spec_count; ++i) {
    const size_t n = std::strlen(specs[i].name) + 1U;
    name_offs[i] = static_cast<uint32_t>(str_len);
    std::memcpy(strtab + str_len, specs[i].name, n);
    str_len += n;
  }
  ElfW(Sym) syms[9]{};
  for (size_t i = 0; i < spec_count; ++i) {
    syms[i + 1U] = {};
    syms[i + 1U].st_name = name_offs[i];
    syms[i + 1U].st_value = static_cast<ElfW(Addr)>(specs[i].value);
    syms[i + 1U].st_size = static_cast<ElfW(Xword)>(specs[i].size);
    syms[i + 1U].st_info = specs[i].info;
    syms[i + 1U].st_other = specs[i].other;
    syms[i + 1U].st_shndx = specs[i].section;
  }
  const size_t sym_bytes = (spec_count + 1U) * sizeof(ElfW(Sym));
  const bool has_dbg = debugdata_xz != nullptr && debugdata_len != 0U;
  const uint16_t shnum = has_dbg ? 6U : 5U;

  size_t cur = (sizeof(ElfW(Ehdr)) + sizeof(ElfW(Phdr)) + 7U) & ~size_t{7U};
  const size_t shstr_off = cur;
  std::memcpy(out + cur, shstr, sizeof(shstr));
  cur = (cur + sizeof(shstr) + 7U) & ~size_t{7U};
  const size_t str_off = cur;
  std::memcpy(out + cur, strtab, str_len);
  cur = (cur + str_len + 7U) & ~size_t{7U};
  const size_t sym_off = cur;
  std::memcpy(out + cur, syms, sym_bytes);
  cur = (cur + sym_bytes + 7U) & ~size_t{7U};
  size_t dbg_off = 0U;
  if (has_dbg) {
    dbg_off = cur;
    std::memcpy(out + cur, debugdata_xz, debugdata_len);
    cur = (cur + debugdata_len + 7U) & ~size_t{7U};
  }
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
  eh->e_ident[EI_DATA] = ELFDATA2LSB;
  eh->e_ident[EI_VERSION] = EV_CURRENT;
  eh->e_type = ET_DYN;
  eh->e_version = EV_CURRENT;
  eh->e_ehsize = sizeof(ElfW(Ehdr));
  eh->e_phoff = sizeof(ElfW(Ehdr));
  eh->e_phentsize = sizeof(ElfW(Phdr));
  eh->e_phnum = 1U;
  eh->e_shoff = static_cast<ElfW(Off)>(shoff);
  eh->e_shentsize = sizeof(ElfW(Shdr));
  eh->e_shnum = shnum;
  eh->e_shstrndx = 1U;
  auto* ph = reinterpret_cast<ElfW(Phdr)*>(out + sizeof(ElfW(Ehdr)));
  ph->p_type = PT_LOAD;
  ph->p_flags = PF_R | PF_X;
  ph->p_filesz = static_cast<ElfW(Xword)>(cur);
  ph->p_memsz = 0x1000U;
  ph->p_align = 0x1000U;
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

void test_xz_sym_cache_elf_and_bounds() {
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
  TEST_CHECK(yukiihook::xz_minidec::decompress_xz(kXzArm64Vec, sizeof(kXzArm64Vec), &dec_out) &&
             dec_out.size == 64U);
  dec_out.reset();

  uint8_t concat_xz[sizeof(kXzArm64Vec) * 2U + 4U]{};
  std::memcpy(concat_xz, kXzArm64Vec, sizeof(kXzArm64Vec));
  std::memcpy(concat_xz + sizeof(kXzArm64Vec) + 4U, kXzArm64Vec, sizeof(kXzArm64Vec));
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
  sha_stream[sha_len - 28U] ^= 0x01U;
  TEST_CHECK(!yukiihook::xz_minidec::decompress_xz(sha_stream, sha_len, &dec_out));

  uint8_t bcj_buf[16] = {0xe8U, 0x15U, 0x00U, 0x00U, 0x00U, 0x90U, 0xe8U, 0x11U,
                         0x22U, 0x33U, 0x44U, 0x90U, 0x90U, 0x90U, 0x90U, 0x90U};
  yukiihook::xz_minidec::detail::apply_bcj(yukiihook::xz_minidec::detail::BcjFilter::X86, 0U,
                                           bcj_buf, sizeof(bcj_buf));
  TEST_CHECK(bcj_buf[1] == 0x10U && bcj_buf[7] == 0x11U);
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
    std::memcpy(zip_buf + pos, kEntry, nlen);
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
    std::memcpy(zip_buf + pos, kEntry, nlen);
    pos += nlen;
    const size_t cd_sz = pos - cd_off;
    write_le32(zip_buf + pos, 0x06054b50U);
    write_le16(zip_buf + pos + 8U, 1U);
    write_le16(zip_buf + pos + 10U, 1U);
    write_le32(zip_buf + pos + 12U, static_cast<uint32_t>(cd_sz));
    write_le32(zip_buf + pos + 16U, static_cast<uint32_t>(cd_off));
    pos += 22U;
    TEST_CHECK(write(mfd, zip_buf, pos) == static_cast<ssize_t>(pos));
    uint64_t off = 0, sz = 0;
    TEST_CHECK(yukiihook::elf_sym::detail::find_apk_stored_entry(mfd, pos, kEntry, &off, &sz) &&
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
  uint8_t inner_elf[4096]{}, inner_xz[4608]{}, outer_elf[8192]{};
  const size_t inner_len =
      build_synthetic_elf_image(inner_specs, 4U, nullptr, 0U, inner_elf, sizeof(inner_elf));
  const size_t xz_len =
      encode_xz_uncompressed(inner_elf, inner_len, inner_xz, sizeof(inner_xz), 0x04U);
  const SynthSymSpec outer_specs[] = {
#if defined(__aarch64__)
      {"hwasan_data", 0x3300000000000360ULL, 4U, ELF32_ST_INFO(STB_GLOBAL, STT_OBJECT), 0U},
#endif
      {"alpha.__uniq.42", 0x100ULL, 0x30ULL, fn_info, 0U},
      {"delta.cold", 0x340ULL, 0x18ULL, fn_info, 0U},
      {"data_value", 0x380ULL, 4U, ELF32_ST_INFO(STB_GLOBAL, STT_OBJECT), 0U},
      {"data_crossing_load_end", 0xfffU, 4U, ELF32_ST_INFO(STB_GLOBAL, STT_OBJECT), 0U},
      {"metadata", 0x8ULL, 4U, ELF32_ST_INFO(STB_LOCAL, STT_OBJECT), 0U, 1U}};
  const size_t outer_len =
      build_synthetic_elf_image(outer_specs, sizeof(outer_specs) / sizeof(outer_specs[0]), inner_xz,
                                xz_len, outer_elf, sizeof(outer_elf));

  char tmp_path[128]{};
  std::snprintf(tmp_path, sizeof(tmp_path), "/tmp/yukiihook_linker_rt_%ld.so",
                static_cast<long>(getpid()));
  FILE* fp = std::fopen(tmp_path, "wb");
  TEST_CHECK(fp != nullptr && std::fwrite(outer_elf, 1U, outer_len, fp) == outer_len &&
             std::fclose(fp) == 0);
  {
    auto lease = acquire_cached_elf(tmp_path, 0U, false, true);
    TEST_CHECK(static_cast<bool>(lease));
    ElfW(Sym) sym{};
    const uint8_t all_src = kSourceSymtab | kSourceDebugdata;
    TEST_CHECK(!lookup_symbol_in_blob(*lease.get(), "metadata", all_src, false, &sym, true) &&
               !lookup_symbol_in_blob(*lease.get(), "dbg_metadata", all_src, false, &sym, true));
    TEST_CHECK(lookup_symbol_in_blob(*lease.get(), "data_value", all_src, false, &sym, true) &&
               ELF32_ST_TYPE(sym.st_info) == STT_OBJECT &&
               !lookup_symbol_in_blob(*lease.get(), "data_value", all_src, false, &sym));
    TEST_CHECK(lookup_symbol_in_blob(*lease.get(), "dbg_only_fn", all_src, false, &sym) &&
               sym.st_value == 0x180U);
    TEST_CHECK(lookup_symbol_in_blob(*lease.get(), "alpha", all_src, true, &sym) &&
               sym.st_value == 0x100U);
    TEST_CHECK(!lookup_symbol_in_blob(*lease.get(), "gamma", all_src, true, &sym) &&
               !lookup_symbol_in_blob(*lease.get(), "delta", all_src, true, &sym));
    size_t exact_sz = 0U, next_gap = 0x1000U;
    bool variant_pcs = false;
    query_bounds_in_blob(*lease.get(), 0x400000U, 0x400180U, &exact_sz, &next_gap, &variant_pcs);
    TEST_CHECK(exact_sz == 0x48U && variant_pcs);
  }
  const int fd = open(tmp_path, O_RDONLY);
  TEST_CHECK(fd >= 0);
  void* image = mmap(nullptr, outer_len, PROT_READ, MAP_PRIVATE, fd, 0);
  TEST_CHECK(image != MAP_FAILED);
  close(fd);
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
    // A readable tagged mapping must never cause an unguarded LDG.
    constexpr int kProtMte = 0x20;
    void* tagged_image = mmap(nullptr, outer_len, PROT_READ | PROT_WRITE | kProtMte,
                              MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    TEST_CHECK(tagged_image != MAP_FAILED);
    std::memcpy(tagged_image, image, outer_len);
    const uintptr_t tagged_bias = reinterpret_cast<uintptr_t>(tagged_image);
    yukiihook::elf_sym::ResolvedSymbol data{};
    TEST_CHECK(!yukiihook::elf_sym::resolve_in_loaded_image(
        tagged_bias, phdr, 1U, tmp_path, "data_value", nullptr, YUKIIHOOK_C_RESOLVE_SYMTAB, &data,
        true));
    TEST_CHECK(munmap(tagged_image, outer_len) == 0);
  }
#endif
  TEST_CHECK(lookup("data_value", YUKIIHOOK_C_RESOLVE_SYMTAB) == expect_plain);
#if defined(__aarch64__)
  yukiihook::elf_sym::ResolvedSymbol tagged{};
  TEST_CHECK(yukiihook::elf_sym::resolve_in_loaded_image(
      bias, phdr, 1U, tmp_path, "hwasan_data", nullptr, YUKIIHOOK_C_RESOLVE_SYMTAB, &tagged, true));
  TEST_CHECK(reinterpret_cast<uintptr_t>(tagged.address) == (bias + 0x360U + (0x33ULL << 56U)));
  yukiihook_c_address_info info{};
  info.struct_size = sizeof(info);
  const auto interior = reinterpret_cast<uintptr_t>(tagged.address) + 1U;
  TEST_CHECK(yukiihook::elf_sym::resolve_address_global(reinterpret_cast<void*>(interior),
                                                        YUKIIHOOK_C_RESOLVE_SYMTAB,
                                                        &info) == YUKIIHOOK_C_SUCCESS);
  TEST_CHECK(info.symbol_address == tagged.address && info.symbol_offset == 1U &&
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
  TEST_CHECK(yukiihook::elf_sym::enumerate_symbols_global(tmp_path, YUKIIHOOK_C_RESOLVE_SYMTAB,
                                                          revoke_headers,
                                                          &visit) == YUKIIHOOK_C_SUCCESS);
  TEST_CHECK(visit.count >= 2U);
  TEST_CHECK(munmap(image, outer_len) == 0);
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
  TEST_CHECK(yukiihook::bounds_detail::read_eh_encoded(&vma, 1U, &cur, 0x1bU, 0U, &decoded) &&
             decoded == buf_base + 8U);

  yukiihook::TargetBounds b_catch{}, b_plain{};
  yukiihook::query_target_bounds(reinterpret_cast<uintptr_t>(&lsda_with_catch) & ~uintptr_t{1},
                                 &b_catch);
  yukiihook::query_target_bounds(reinterpret_cast<uintptr_t>(&lsda_noexcept_fn) & ~uintptr_t{1},
                                 &b_plain);
  TEST_CHECK(b_catch.has_lsda && !b_plain.has_lsda);
#if defined(__aarch64__)
  yukiihook::TargetBounds b_post_bti{};
  yukiihook::query_target_bounds(reinterpret_cast<uintptr_t>(&yh_rt_a64_post_bti_fde), &b_post_bti);
  TEST_CHECK(b_post_bti.have_symbol_size && b_post_bti.have_exact_symbol_size &&
             b_post_bti.symbol_size == 24U);
#endif

#if YUKIIHOOK_ENABLE_SYMBOL_RESOLVER
  uintptr_t probe_addr = (reinterpret_cast<uintptr_t>(&lsda_noexcept_fn) & ~uintptr_t{1}) + 2U;
#if defined(__aarch64__)
  probe_addr = (probe_addr & 0x00ffffffffffffffULL) | (uintptr_t{0x3aU} << 56U);
#endif
  yukiihook_c_address_info addr_info{};
  addr_info.struct_size = sizeof(addr_info);
  TEST_CHECK(yukiihook::elf_sym::resolve_address_global(reinterpret_cast<const void*>(probe_addr),
                                                        YUKIIHOOK_C_RESOLVE_DEFAULT,
                                                        &addr_info) == YUKIIHOOK_C_SUCCESS &&
             addr_info.symbol_offset == 2U);
#endif

#if YUKIIHOOK_ENABLE_SYMBOL_HOOK
  for (uint32_t api : {24U, 28U, 30U}) {
    yukiihook::detail::set_android_api_level_override_for_test(api);
    yukiihook_c_linker_monitor_shutdown();
    auto linfo = yukiihook::get_linker_monitor_info();
    TEST_CHECK(linfo.ok() && linfo.value.mode == YUKIIHOOK_C_LINKER_MONITOR_UNSUPPORTED_API);
    yukiihook_c_symbol_hook* sh = nullptr;
    TEST_CHECK(yukiihook_c_symbol_hook_install("libmissing_api_floor.so", "sym",
                                               reinterpret_cast<void*>(&dummy_symbol_repl), nullptr,
                                               nullptr, &sh) == YUKIIHOOK_C_UNSUPPORTED_PLATFORM);
  }
  {
    yukiihook::detail::set_android_api_level_override_for_test(24U);
    yukiihook_c_image_provider prov{};
    prov.struct_size = sizeof(prov);
    prov.version = YUKIIHOOK_C_IMAGE_PROVIDER_VERSION;
    prov.iterate_images = [](void*, yukiihook_c_image_visit_fn, void*) -> int { return 0; };
    prov.find_by_address = [](void*, uintptr_t, yukiihook_c_image_view*) -> int { return 0; };
    TEST_CHECK(yukiihook_c_set_image_provider(&prov) == YUKIIHOOK_C_SUCCESS);
    auto linfo = yukiihook::get_linker_monitor_info();
    TEST_CHECK(linfo.ok() && linfo.value.mode == YUKIIHOOK_C_LINKER_MONITOR_PROVIDER_ONLY);
    TEST_CHECK(yukiihook_c_set_image_provider(nullptr) == YUKIIHOOK_C_SUCCESS);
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
             total == 2U);

  TEST_CHECK(mprotect(bytes, ps, PROT_NONE) == 0);
  TEST_CHECK(yukiihook_c_scan_masked(bytes, ps * 2U, sig, mask, sizeof(sig), 0U, hits, 4U,
                                     &total) == YUKIIHOOK_C_SUCCESS &&
             total == 1U && hits[0] == bytes + ps + 32U);

  if (mprotect(bytes, ps, PROT_READ | PROT_EXEC) == 0 && mprotect(bytes + ps, ps, PROT_EXEC) == 0) {
    TEST_CHECK(yukiihook::pattern_scan::scan_pattern_range(
                   bytes, ps * 2U, "FD 7B ?? A9 FD ?3 5? AA",
                   YUKIIHOOK_C_SCAN_EXEC_ONLY | YUKIIHOOK_C_SCAN_ALLOW_XOM, hits, 4U,
                   &total) == YUKIIHOOK_C_SUCCESS &&
               total == 3U);
    uint8_t rb[8]{};
    TEST_CHECK(yukiihook::detail::read_executable_bytes(
                   reinterpret_cast<uintptr_t>(bytes + ps + 32U), rb, sizeof(rb)) &&
               std::memcmp(rb, sig, sizeof(sig)) == 0);
  }
  TEST_CHECK(munmap(page, ps * 2U) == 0);

  using namespace yukiihook::insn_decode;
  yukiihook_c_insn_target_info info{};
  info.struct_size = sizeof(info);
  const uint32_t adrp_ldr_x[2] = {0x90000010U, 0xf9400211U};
  const uint32_t adrp_str_x[2] = {0x90000010U, 0xf9000211U};
  bool is_ptr_load = false;
  TEST_CHECK(decode_arm64_bytes(reinterpret_cast<const uint8_t*>(adrp_ldr_x), 8U, 0x400000ULL,
                                YUKIIHOOK_C_DECODE_DEREF_GOT, &info, &is_ptr_load) &&
             is_ptr_load);
  TEST_CHECK(decode_arm64_bytes(reinterpret_cast<const uint8_t*>(adrp_str_x), 8U, 0x400000ULL,
                                YUKIIHOOK_C_DECODE_DEREF_GOT, &info, &is_ptr_load) &&
             !is_ptr_load);

  auto lit_reader = +[](uintptr_t addr, uint32_t* out_w, void*) -> bool {
    *out_w = (addr == 0x200018U) ? 0x00001234U : 0x00002000U;
    return true;
  };
  const uint32_t a32_pic_got[2] = {0xe59f1010U, 0xe79f1001U};
  TEST_CHECK(decode_arm32_bytes(reinterpret_cast<const uint8_t*>(a32_pic_got), 8U, 0x200000U, false,
                                YUKIIHOOK_C_DECODE_DEFAULT, lit_reader, nullptr, &info) &&
             info.insn_size == 8U && reinterpret_cast<uintptr_t>(info.target_address) == 0x201240U);
  const uint16_t pld_lit[2] = {0xf89fU, 0xf010U};
  TEST_CHECK(decode_arm32_bytes(reinterpret_cast<const uint8_t*>(pld_lit), 4U, 0x2002U, true, 0U,
                                nullptr, nullptr, &info, &is_ptr_load) &&
             !is_ptr_load && reinterpret_cast<uintptr_t>(info.target_address) == 0x2014U);

  uint8_t defl[6]{};
  TEST_CHECK(yukiihook::arm32::emit_thumb_deflector_jump(defl, 6U, 0x00400002U, 0x00408008U) == 6U);
  TEST_CHECK(decode_arm32_bytes(defl, 6U, 0x00400002U, true, YUKIIHOOK_C_DECODE_DEFAULT, nullptr,
                                nullptr, &info) &&
             info.ref_kind == YUKIIHOOK_C_INSN_REF_BRANCH && info.insn_size == 6U);
#endif

#if YUKIIHOOK_ENABLE_RECORDER
  yukiihook::recorder::clear();
  TEST_CHECK(yukiihook::recorder::set_capacity(64U) == YUKIIHOOK_C_SUCCESS);
  const uint32_t w2[2] = {0x11U, 0x22U};
  yukiihook::recorder::record_event(YUKIIHOOK_C_REC_INSTALL, 0, 0, 0, 4U, 0x1000U, 0x2000U, 0x3000U,
                                    w2, "liba.so", "s1");
  yukiihook::recorder::record_event(YUKIIHOOK_C_REC_ATTACH, 0, 0, 0, 4U, 0x1010U, 0x2010U, 0x3010U,
                                    w2, "libb.so", "s2");
  yukiihook::recorder::record_event(YUKIIHOOK_C_REC_DETACH, 0, 0, 0, 4U, 0x1020U, 0x2020U, 0x3020U,
                                    w2, "libc.so", "s3");
  TEST_CHECK(yukiihook::recorder::set_capacity(512U) == YUKIIHOOK_C_SUCCESS);
  yukiihook_c_flight_record recs[8]{};
  size_t written = 0U;
  TEST_CHECK(yukiihook::recorder::get_records(recs, 8U, &written) == YUKIIHOOK_C_SUCCESS &&
             written == 3U && recs[0].target_addr == 0x1000U);
  TEST_CHECK(yukiihook::recorder::set_capacity(2U) == YUKIIHOOK_C_SUCCESS);
  TEST_CHECK(yukiihook::recorder::get_records(recs, 8U, &written) == YUKIIHOOK_C_SUCCESS &&
             written == 2U && recs[0].target_addr == 0x1010U);

  int fds[2] = {-1, -1};
  TEST_CHECK(pipe(fds) == 0 && yukiihook_c_dump_records_fd(fds[1]) == YUKIIHOOK_C_SUCCESS);
  close(fds[1]);
  char dump_buf[256]{};
  TEST_CHECK(read(fds[0], dump_buf, sizeof(dump_buf) - 1U) > 0 &&
             std::strstr(dump_buf, "YukiIhook Flight Recorder") != nullptr);
  close(fds[0]);
  TEST_CHECK(yukiihook::recorder::set_capacity(yukiihook::recorder::kDefaultCapacity) ==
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
      &next);
  TEST_CHECK(recursive.ok());
  next = reinterpret_cast<Recurse>(recursive.value.stub_entry());
  TEST_CHECK(next(12) == 13);
  TEST_CHECK(recursive.value.destroy() == yukiihook::Error::kSuccess);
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
    TEST_CHECK(ph.ok() && gcs_sim_sum12(1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12) == base12 + 1000ULL);
    TEST_CHECK(ph.value.uninstall() == yukiihook::Error::kSuccess);
  }

#if YUKIIHOOK_ENABLE_LISTENER
  for (int mode : {1, 2}) {
    yukiihook::set_gcs_override_for_test(mode);
    TEST_CHECK(yukiihook::process_gcs_mode() == (mode == 1 ? yukiihook::GcsMode::kEnabledStrict
                                                           : yukiihook::GcsMode::kEnabledWithPush));

    yukiihook::InvocationListener li_spec{};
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
    TEST_CHECK(li.ok() && gcs_sim_sum12(1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12) == 5077ULL);
    TEST_CHECK(li.value.detach() == yukiihook::Error::kSuccess);

    yukiihook::InvocationListener lf_spec{};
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
    TEST_CHECK(lf.ok() && gcs_sim_sum10_f64(1, 2, 3, 4, 5, 6, 7, 8, 9, 10) == 42.0);
    TEST_CHECK(lf.value.detach() == yukiihook::Error::kSuccess);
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
  TEST_CHECK(caught && gcs_sim_throw(5) == 16);
  TEST_CHECK(th.value.uninstall() == yukiihook::Error::kSuccess);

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
#if YUKIIHOOK_ENABLE_LISTENER
  yukiihook::InvocationListener l_in_spec{};
  l_in_spec.on_enter = [](yukiihook_c_invocation_context* inv) {
    s_listener_caller = reinterpret_cast<uintptr_t>(inv->caller_lr);
  };
  auto l_in = yukiihook::attach(gcs_sim_inner, l_in_spec);
  TEST_CHECK(h_out.ok() && cn_in.ok() && l_in.ok() && gcs_sim_outer(4ULL) == 1134ULL);
  const uintptr_t outer_base = reinterpret_cast<uintptr_t>(yukiihook::strip_pac(&gcs_sim_outer));
  const uintptr_t pc_p =
      reinterpret_cast<uintptr_t>(yukiihook::strip_pac(reinterpret_cast<void*>(s_proxy_caller)));
  const uintptr_t pc_l =
      reinterpret_cast<uintptr_t>(yukiihook::strip_pac(reinterpret_cast<void*>(s_listener_caller)));
  TEST_CHECK(pc_p == pc_l && pc_p >= outer_base && pc_p < outer_base + 256U);
  TEST_CHECK(l_in.value.detach() == yukiihook::Error::kSuccess &&
             cn_in.value.unhook() == yukiihook::Error::kSuccess &&
             h_out.value.uninstall() == yukiihook::Error::kSuccess);
#else
  (void)s_listener_caller;
  TEST_CHECK(h_out.ok() && cn_in.ok() && gcs_sim_outer(4ULL) == 1134ULL);
  const uintptr_t outer_base = reinterpret_cast<uintptr_t>(yukiihook::strip_pac(&gcs_sim_outer));
  const uintptr_t pc_p =
      reinterpret_cast<uintptr_t>(yukiihook::strip_pac(reinterpret_cast<void*>(s_proxy_caller)));
  TEST_CHECK(pc_p >= outer_base && pc_p < outer_base + 256U);
  TEST_CHECK(cn_in.value.unhook() == yukiihook::Error::kSuccess &&
             h_out.value.uninstall() == yukiihook::Error::kSuccess);
#endif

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
  TEST_CHECK(yukiihook::prepare_fork() == yukiihook::Error::kSuccess);
  TEST_CHECK(yukiihook::prepare_fork() == yukiihook::Error::kForkInProgress);
  int32_t peer_nb_err = 0;
  std::thread([&]() {
    yukiihook::detail::ForkOpGuard nb(true);
    peer_nb_err = nb.error();
  }).join();
  TEST_CHECK(peer_nb_err == YUKIIHOOK_C_FORK_IN_PROGRESS);
  TEST_CHECK(yukiihook::after_fork_parent() == yukiihook::Error::kSuccess);

  {
    const pid_t pid = fork();
    TEST_CHECK(pid >= 0);
    if (pid == 0) {
      yukiihook_c_fork_status st{};
      st.struct_size = sizeof(st);
      if (yukiihook_c_get_fork_status(&st) != YUKIIHOOK_C_SUCCESS ||
          st.phase != YUKIIHOOK_C_FORK_REJECTED ||
          yukiihook_c_begin_transaction() != YUKIIHOOK_C_FORK_CHILD_UNAVAILABLE) {
        _exit(11);
      }
      _exit(0);
    }
    TEST_CHECK(wait_child_exit_code(pid) == 0);
  }

  {
    yukiihook_c_image_provider prov{};
    prov.struct_size = sizeof(prov);
    prov.version = YUKIIHOOK_C_IMAGE_PROVIDER_VERSION;
    prov.iterate_images = [](void*, yukiihook_c_image_visit_fn, void*) -> int { return 0; };
    TEST_CHECK(yukiihook_c_set_image_provider(&prov) == YUKIIHOOK_C_SUCCESS);
    TEST_CHECK(yukiihook::prepare_fork() == yukiihook::Error::kSuccess);
    std::thread([]() {
      yukiihook_c_hook_abandon(nullptr);
      yukiihook_c_chain_abandon_node(nullptr);
    }).join();

    const pid_t pid = fork();
    TEST_CHECK(pid >= 0);
    if (pid == 0) {
      if (yukiihook_c_set_image_provider(nullptr) != YUKIIHOOK_C_FORK_CHILD_UNAVAILABLE) _exit(21);
      if (yukiihook::after_fork_child() != yukiihook::Error::kSuccess) _exit(22);
      if (yukiihook_c_set_image_provider(nullptr) != YUKIIHOOK_C_SUCCESS) _exit(23);
      yukiihook::Transaction tx;
      _exit((tx.active() && tx.commit() == yukiihook::Error::kSuccess) ? 0 : 24);
    }
    TEST_CHECK(yukiihook::after_fork_parent() == yukiihook::Error::kSuccess &&
               wait_child_exit_code(pid) == 0 &&
               yukiihook_c_set_image_provider(nullptr) == YUKIIHOOK_C_SUCCESS);
  }

  {
    MockDispatcher disp{};
    yukiihook::ForkConfig cfg{};
    cfg.struct_size = sizeof(cfg);
    cfg.mode = YUKIIHOOK_C_FORK_HOST_DISPATCHER;
    cfg.timeout_ms = 2000U;
    cfg.context = &disp;
    cfg.subscribe = mock_subscribe;
    cfg.unsubscribe_and_drain = mock_unsubscribe;
    TEST_CHECK(yukiihook::enable_atfork(cfg) == yukiihook::Error::kSuccess && disp.subscribed);
    disp.cbs.prepare(disp.cbs.context);
    const pid_t pid = fork();
    TEST_CHECK(pid >= 0);
    if (pid == 0) {
      disp.cbs.child(disp.cbs.context);
      auto st = yukiihook::get_fork_status();
      _exit((st.ok() && st.value.phase == YUKIIHOOK_C_FORK_READY) ? 0 : 30);
    }
    disp.cbs.parent(disp.cbs.context);
    TEST_CHECK(wait_child_exit_code(pid) == 0);
    TEST_CHECK(yukiihook::disable_atfork() == yukiihook::Error::kSuccess && disp.unsub_count == 1);
  }
}

__attribute__((noinline)) void scrub_caller_stack_words() {
  volatile uintptr_t scrub[96]{};
  for (size_t i = 0; i < 96U; ++i) scrub[i] = 0U;
}

__attribute__((noinline)) void run_native_atfork_hook_isolation_subtest() {
  yukiihook_c_pool_policy prev_pol{};
  prev_pol.struct_size = sizeof(prev_pol);
  TEST_CHECK(yukiihook_c_get_pool_policy(&prev_pol) == YUKIIHOOK_C_SUCCESS);
  yukiihook_c_pool_policy stealth_pol = prev_pol;
  stealth_pol.mapping_mode = YUKIIHOOK_C_POOL_MAP_MEMFD_STEALTH;
  stealth_pol.name_vmas = 1U;
  std::snprintf(stealth_pol.vma_name, sizeof(stealth_pol.vma_name), "stealth_memfd");
  TEST_CHECK(yukiihook_c_set_pool_policy(&stealth_pol) == YUKIIHOOK_C_SUCCESS);
  TEST_CHECK(yukiihook::enable_native_atfork(3000U) == yukiihook::Error::kSuccess);

#if YUKIIHOOK_ARCH_SUPPORTED
  yukiihook_c_install_options opts{};
  yukiihook_c_install_options_init(&opts);
  opts.flags |= YUKIIHOOK_C_INSTALL_SAFE_RECLAIM_PROXY;
  yukiihook_c_hook *direct_h = nullptr, *stealth_h = nullptr;
  void *orig_ptr = nullptr, *chain_orig = nullptr, *stealth_orig = nullptr;
  TEST_CHECK(yukiihook_c_hook_install(reinterpret_cast<void*>(&yukiihook_test_fork_target),
                                      reinterpret_cast<void*>(&fork_replacement_fn), &opts,
                                      &orig_ptr, &direct_h) == YUKIIHOOK_C_SUCCESS);
  g_orig_fork_target.store(reinterpret_cast<TargetFn>(orig_ptr), std::memory_order_release);
  TEST_CHECK(yukiihook_c_chain_hook(reinterpret_cast<void*>(&yukiihook_test_fork_chain),
                                    reinterpret_cast<void*>(&fork_chain_repl), &opts,
                                    &chain_orig) == YUKIIHOOK_C_SUCCESS);
  g_orig_fork_chain.store(reinterpret_cast<TargetFn>(chain_orig), std::memory_order_release);
  TEST_CHECK(yukiihook_c_hook_install(reinterpret_cast<void*>(&yukiihook_test_fork_isolation),
                                      reinterpret_cast<void*>(&fork_stealth_parent_repl), nullptr,
                                      &stealth_orig, &stealth_h) == YUKIIHOOK_C_SUCCESS);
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
            YUKIIHOOK_C_SUCCESS) {
      _exit(42);
    }
    yukiihook_c_drain_retired(1);
    void* c_orig = nullptr;
    yukiihook_c_hook* c_h = nullptr;
    if (yukiihook_c_hook_install(reinterpret_cast<void*>(&yukiihook_test_fork_isolation),
                                 reinterpret_cast<void*>(&fork_stealth_child_repl), nullptr,
                                 &c_orig, &c_h) != YUKIIHOOK_C_SUCCESS) {
      _exit(43);
    }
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
  TEST_CHECK(yukiihook_test_fork_isolation(6) == 333);
  TEST_CHECK(yukiihook_c_hook_uninstall(stealth_h, YUKIIHOOK_C_UNHOOK_RESTORE_BYTES) ==
                 YUKIIHOOK_C_SUCCESS &&
             yukiihook_c_hook_uninstall(direct_h, YUKIIHOOK_C_UNHOOK_RESTORE_BYTES) ==
                 YUKIIHOOK_C_SUCCESS &&
             yukiihook_c_chain_unhook(reinterpret_cast<void*>(&yukiihook_test_fork_chain),
                                      reinterpret_cast<void*>(&fork_chain_repl),
                                      YUKIIHOOK_C_UNHOOK_RESTORE_BYTES) == YUKIIHOOK_C_SUCCESS);
  g_orig_fork_target.store(nullptr, std::memory_order_release);
  g_orig_fork_chain.store(nullptr, std::memory_order_release);
  g_orig_stealth_target.store(nullptr, std::memory_order_release);
  g_orig_stealth_child.store(nullptr, std::memory_order_release);
#endif
  TEST_CHECK(yukiihook::disable_atfork() == yukiihook::Error::kSuccess);
  TEST_CHECK(yukiihook_c_set_pool_policy(&prev_pol) == YUKIIHOOK_C_SUCCESS);
}

__attribute__((noinline)) void run_native_atfork_nested_idle_subtest() {
#if YUKIIHOOK_ENABLE_RECORDER
  TEST_CHECK(yukiihook_c_set_record_capacity(64U) == YUKIIHOOK_C_SUCCESS);
  yukiihook_c_clear_records();
#endif
  TEST_CHECK(yukiihook::enable_native_atfork(3000U) == yukiihook::Error::kSuccess);

  const pid_t pid = fork();
  TEST_CHECK(pid >= 0);
  if (pid == 0) {
    for (int i = 0; i < 80; ++i) {
      if (yukiihook_c_begin_transaction() != YUKIIHOOK_C_SUCCESS ||
          yukiihook_c_end_transaction() != YUKIIHOOK_C_SUCCESS) {
        _exit(50);
      }
    }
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
          yukiihook_c_end_transaction() != YUKIIHOOK_C_SUCCESS) {
        _exit(53);
      }
      yukiihook_c_drain_retired(1);
      _exit(yukiihook_c_is_idle() == 1 ? 0 : 54);
    }
    const int gc = wait_child_exit_code(gchild);
    if (gc != 0) _exit(gc);
    yukiihook_c_drain_retired(1);
    _exit(yukiihook_c_is_idle() == 1 ? 0 : 55);
  }
  TEST_CHECK(wait_child_exit_code(pid) == 0);

  TEST_CHECK(yukiihook::disable_atfork() == yukiihook::Error::kSuccess);
#if YUKIIHOOK_ENABLE_RECORDER
  TEST_CHECK(yukiihook_c_set_record_capacity(yukiihook::recorder::kDefaultCapacity) ==
             YUKIIHOOK_C_SUCCESS);
  yukiihook_c_clear_records();
#endif
}

void foreign_dummy_sig_handler(int, siginfo_t*, void*) {}

void test_host_embedding_and_trim_idle_contracts() {
  TEST_CHECK(yukiihook::has_feature(yukiihook::Feature::kIdleStorage));
  yukiihook::clear_records();
  yukiihook::linker_monitor_shutdown();
  yukiihook::drain_all_retired(true);
  TEST_CHECK(wait_quiesce_idle());
  TEST_CHECK(yukiihook::trim_idle_storage() == yukiihook::Error::kSuccess);

  const size_t ps = yukiihook::raw_sys::page_size();
  void* two = mmap(nullptr, ps * 2U, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  TEST_CHECK(two != MAP_FAILED);
  auto* bytes = static_cast<uint8_t*>(two);
  for (size_t i = 0U; i != 32U; ++i) bytes[i] = static_cast<uint8_t>(0x30U + i);
  std::memset(bytes + 64U, 0, 64U);
  TEST_CHECK(mprotect(bytes + ps, ps, PROT_NONE) == 0);

  uint8_t read_buf[32]{};
  bool pvm_unsupported = false;
  const bool pvm_ok = yukiihook::raw_sys::sys_read_self_memory(
      reinterpret_cast<uintptr_t>(bytes), read_buf, sizeof(read_buf), &pvm_unsupported);
  if (!pvm_unsupported) {
    TEST_CHECK(pvm_ok && std::memcmp(read_buf, bytes, sizeof(read_buf)) == 0);
    TEST_CHECK(!yukiihook::raw_sys::sys_read_self_memory(
        reinterpret_cast<uintptr_t>(bytes + ps - 4U), read_buf, 16U, &pvm_unsupported));
    TEST_CHECK(!pvm_unsupported);
  }

  std::memset(read_buf, 0, sizeof(read_buf));
  TEST_CHECK(
      yukiihook::sig_guard::safe_read_bytes(reinterpret_cast<uintptr_t>(bytes), read_buf, 32U) &&
      std::memcmp(read_buf, bytes, 32U) == 0);
  TEST_CHECK(
      yukiihook::sig_guard::safe_bytes_equal(reinterpret_cast<uintptr_t>(bytes), bytes, 32U) &&
      yukiihook::sig_guard::safe_bytes_equal_no_plt(reinterpret_cast<uintptr_t>(bytes), bytes,
                                                    32U));
  TEST_CHECK(
      yukiihook::sig_guard::safe_verify_zero_range(reinterpret_cast<uintptr_t>(bytes + 64U), 64U));
  TEST_CHECK(
      !yukiihook::sig_guard::safe_read_bytes(reinterpret_cast<uintptr_t>(bytes + ps - 4U), read_buf,
                                             16U) &&
      !yukiihook::sig_guard::safe_bytes_equal(reinterpret_cast<uintptr_t>(bytes + ps), bytes,
                                              16U) &&
      !yukiihook::sig_guard::safe_verify_zero_range(reinterpret_cast<uintptr_t>(bytes + ps), 16U));
#if YUKIIHOOK_ENABLE_SIG_GUARD
  if (!pvm_unsupported) {
    TEST_CHECK(
        !yukiihook::sig_guard::detail::global_state().installed.load(std::memory_order_acquire));
  }
  TEST_CHECK(yukiihook::sig_guard::ensure_installed() &&
             yukiihook::sig_guard::ensure_sigill_with_first_chance(nullptr));

  struct sigaction foreign_sa{}, prev_segv{}, cur_sa{}, prev_ill{};
  foreign_sa.sa_sigaction = foreign_dummy_sig_handler;
  sigemptyset(&foreign_sa.sa_mask);
  foreign_sa.sa_flags = SA_SIGINFO;
  TEST_CHECK(sigaction(SIGSEGV, &foreign_sa, &prev_segv) == 0);
  TEST_CHECK(yukiihook::sig_guard::teardown_if_idle() == YUKIIHOOK_C_CONCURRENT_UNSAFE);
  TEST_CHECK(sigaction(SIGSEGV, nullptr, &cur_sa) == 0 &&
             cur_sa.sa_sigaction == foreign_dummy_sig_handler);
  TEST_CHECK(sigaction(SIGSEGV, &prev_segv, nullptr) == 0);

  TEST_CHECK(sigaction(SIGILL, &foreign_sa, &prev_ill) == 0);
  TEST_CHECK(yukiihook::sig_guard::teardown_if_idle() == YUKIIHOOK_C_CONCURRENT_UNSAFE);
  TEST_CHECK(sigaction(SIGILL, nullptr, &cur_sa) == 0 &&
             cur_sa.sa_sigaction == foreign_dummy_sig_handler);
  TEST_CHECK(sigaction(SIGILL, &prev_ill, nullptr) == 0);

  TEST_CHECK(yukiihook::sig_guard::teardown_if_idle() == YUKIIHOOK_C_SUCCESS);
  for (int sig : {SIGSEGV, SIGBUS, SIGILL}) {
    struct sigaction post_sa{};
    TEST_CHECK(sigaction(sig, nullptr, &post_sa) == 0);
    if ((post_sa.sa_flags & SA_SIGINFO) != 0) {
      TEST_CHECK(post_sa.sa_sigaction != &yukiihook::sig_guard::detail::probe_signal_handler);
    }
  }

  // Reinstall over an intervening one-shot action. It blocks teardown until it fires,
  // at which point the disposition to restore is SIG_DFL.
  TEST_CHECK(sigaction(SIGILL, &foreign_sa, &prev_ill) == 0);
  TEST_CHECK(yukiihook::sig_guard::ensure_sigill_with_first_chance(nullptr));
  static volatile sig_atomic_t delivered = 0;
  struct sigaction once{};
  once.sa_handler = [](int) { delivered = 1; };
  sigemptyset(&once.sa_mask);
  once.sa_flags = SA_RESETHAND;
  TEST_CHECK(sigaction(SIGILL, &once, nullptr) == 0);
  TEST_CHECK(yukiihook::sig_guard::ensure_sigill_with_first_chance(nullptr));
  TEST_CHECK(yukiihook::sig_guard::teardown_if_idle() == YUKIIHOOK_C_CONCURRENT_UNSAFE);
  TEST_CHECK(raise(SIGILL) == 0 && delivered == 1);
  TEST_CHECK(yukiihook::sig_guard::teardown_if_idle() == YUKIIHOOK_C_SUCCESS);
  TEST_CHECK(sigaction(SIGILL, nullptr, &cur_sa) == 0 && cur_sa.sa_handler == SIG_DFL);
  TEST_CHECK(sigaction(SIGILL, &prev_ill, nullptr) == 0);
#else
  (void)foreign_dummy_sig_handler;
#endif
  TEST_CHECK(munmap(two, ps * 2U) == 0);

  MockDispatcher disp{};
  yukiihook::ForkConfig cfg{};
  cfg.struct_size = sizeof(cfg);
  cfg.mode = YUKIIHOOK_C_FORK_HOST_DISPATCHER;
  cfg.timeout_ms = 2000U;
  cfg.context = &disp;
  cfg.subscribe = mock_subscribe;
  cfg.unsubscribe_and_drain = mock_unsubscribe;
  TEST_CHECK(yukiihook::enable_atfork(cfg) == yukiihook::Error::kSuccess && disp.subscribed);

  yukiihook_c_pool_policy stealth_pol{};
  stealth_pol.struct_size = sizeof(stealth_pol);
  stealth_pol.mapping_mode = YUKIIHOOK_C_POOL_MAP_MEMFD_STEALTH;
  stealth_pol.name_vmas = 1U;
  std::snprintf(stealth_pol.vma_name, sizeof(stealth_pol.vma_name), "host_disp_memfd");
  TEST_CHECK(yukiihook_c_set_pool_policy(&stealth_pol) == YUKIIHOOK_C_SUCCESS);
  {
    const uint8_t code[16] = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16};
    auto slot = yukiihook::trampoline_pool().alloc_any(
        PROT_READ | PROT_EXEC, [](uintptr_t) { return true; }, true, 0);
    TEST_CHECK(static_cast<bool>(slot) &&
               yukiihook::trampoline_pool().commit_slot(slot, code, sizeof(code), nullptr,
                                                        yukiihook::PoolCommitMode::kImmediate));
    TEST_CHECK(!yukiihook::detail::fork_has_native_atfork_installed());
  }
  TEST_CHECK(yukiihook_c_set_pool_policy(nullptr) == YUKIIHOOK_C_SUCCESS);
  yukiihook::drain_all_retired(true);

  TEST_CHECK(yukiihook::trim_idle_storage() == yukiihook::Error::kInvalidArgument);
  TEST_CHECK(yukiihook::disable_atfork() == yukiihook::Error::kSuccess && disp.unsub_count == 1);

#if YUKIIHOOK_ENABLE_RECORDER
  TEST_CHECK(yukiihook_c_set_record_capacity(1024U) == YUKIIHOOK_C_SUCCESS);
#else
  TEST_CHECK(yukiihook_c_set_record_capacity(1024U) == YUKIIHOOK_C_FEATURE_DISABLED);
#endif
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
  TEST_CHECK(trimmed);
  size_t owned_total = 99U;
  TEST_CHECK(yukiihook_c_enumerate_owned_mappings(nullptr, 0U, &owned_total) ==
                 YUKIIHOOK_C_SUCCESS &&
             owned_total == 0U && yukiihook::arena::arena_strictly_empty() &&
             yukiihook::pools_strictly_empty() && yukiihook::is_idle());

  // Simulate multi-threaded Android app_process (unrelated Binder/GC background thread alive).
  std::atomic<bool> bg_ready{false};
  std::atomic<bool> bg_stop{false};
  std::thread host_bg_thread([&]() {
    bg_ready.store(true, std::memory_order_release);
    while (!bg_stop.load(std::memory_order_acquire)) {
      usleep(1000);
    }
  });
  while (!bg_ready.load(std::memory_order_acquire)) std::this_thread::yield();
#if YUKIIHOOK_ENABLE_RECORDER
  TEST_CHECK(yukiihook_c_set_record_capacity(512U) == YUKIIHOOK_C_SUCCESS);
#else
  TEST_CHECK(yukiihook_c_set_record_capacity(512U) == YUKIIHOOK_C_FEATURE_DISABLED);
#endif
  yukiihook_c_ignore_current_thread();
  TEST_CHECK(yukiihook::trim_idle_storage() == yukiihook::Error::kInvalidArgument);
  yukiihook_c_unignore_current_thread();
  TEST_CHECK(yukiihook::trim_idle_storage() == yukiihook::Error::kSuccess);
  owned_total = 99U;
  TEST_CHECK(yukiihook_c_enumerate_owned_mappings(nullptr, 0U, &owned_total) ==
                 YUKIIHOOK_C_SUCCESS &&
             owned_total == 0U);
  bg_stop.store(true, std::memory_order_release);
  host_bg_thread.join();
}

extern "C" int yukiihook_test_file_backed_add(int a, int b);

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
    uintptr_t bias = 0U;
    const ElfW(Phdr) * phdrs = nullptr;
    size_t phnum = 0U;
    const char* name = nullptr;
  } found_dso{};
  const uintptr_t target_addr =
      reinterpret_cast<uintptr_t>(&yukiihook_test_file_backed_add) & ~uintptr_t{1};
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
          if (reinterpret_cast<uintptr_t>(&yukiihook_test_file_backed_add) >= lo &&
              reinterpret_cast<uintptr_t>(&yukiihook_test_file_backed_add) < hi) {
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
             (reinterpret_cast<uintptr_t>(sym_res.value.address) & ~uintptr_t{1}) == target_addr);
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
                (reinterpret_cast<uintptr_t>(info.address) & ~uintptr_t{1}) == target_addr) {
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

  run_in_child([&]() {
    TEST_CHECK(
        mprotect(reinterpret_cast<void*>(page_addr), ps, PROT_READ | PROT_WRITE | PROT_EXEC) == 0);
    std::memcpy(reinterpret_cast<void*>(target_addr), patched, sizeof(patched));
    TEST_CHECK(mprotect(reinterpret_cast<void*>(page_addr), ps, PROT_READ | PROT_EXEC) == 0);

    TEST_CHECK(yukiihook_c_userspace_discard_cow(target_addr, patched, saved, sizeof(patched),
                                                 nullptr) == YUKIIHOOK_C_PATCH_RESULT_APPLIED);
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
    TEST_CHECK(
        mprotect(reinterpret_cast<void*>(page_addr), ps, PROT_READ | PROT_WRITE | PROT_EXEC) == 0);
    std::memcpy(reinterpret_cast<void*>(target_addr), patched, sizeof(patched));
    TEST_CHECK(mprotect(reinterpret_cast<void*>(page_addr), ps, PROT_READ | PROT_EXEC) == 0);

    uint8_t wrong_patched[4]{};
    std::memcpy(wrong_patched, patched, sizeof(wrong_patched));
    wrong_patched[0] ^= 0x01U;
    TEST_CHECK(yukiihook_c_userspace_discard_cow(target_addr, wrong_patched, saved,
                                                 sizeof(wrong_patched),
                                                 nullptr) == YUKIIHOOK_C_PATCH_RESULT_REJECTED);

    const uintptr_t other_addr = (off + 8U <= ps) ? (target_addr + 4U) : (target_addr - 4U);
    TEST_CHECK(
        mprotect(reinterpret_cast<void*>(page_addr), ps, PROT_READ | PROT_WRITE | PROT_EXEC) == 0);
    auto* other = reinterpret_cast<volatile uint8_t*>(other_addr);
    *other = static_cast<uint8_t>(*other ^ 0xffU);
    TEST_CHECK(mprotect(reinterpret_cast<void*>(page_addr), ps, PROT_READ | PROT_EXEC) == 0);
    TEST_CHECK(yukiihook_c_userspace_discard_cow(target_addr, patched, saved, sizeof(patched),
                                                 nullptr) == YUKIIHOOK_C_PATCH_RESULT_REJECTED);
  });

  run_in_child([&]() {
    TEST_CHECK(
        mprotect(reinterpret_cast<void*>(page_addr), ps, PROT_READ | PROT_WRITE | PROT_EXEC) == 0);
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
  run_native_atfork_hook_isolation_subtest();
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

#endif  // defined(__linux__)

}  // namespace

int main() {
#if defined(__linux__)
  const bool under_qemu = running_under_qemu_linux_user();
#if YUKIIHOOK_ENABLE_RECORDER
  test_concurrent_recorder();
#endif
  test_raw_sys_mutex_and_zero_tls();
  test_arena_and_sig_guard();
  test_quiesce_and_patch_backend(under_qemu);
  if (!under_qemu) test_partial_rt_blocked_signal_rotation();
  test_external_quiescer_contracts(under_qemu);
  test_pool_caves_deflector_and_trap(under_qemu);
  test_xz_sym_cache_elf_and_bounds();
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
#endif
  std::puts("PASS runtime_tests");
  return 0;
}
