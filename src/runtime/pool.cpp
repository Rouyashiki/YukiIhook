// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Rouyashiki <https://rouyashiki.org>

#include "internal/pool.hpp"

#include <dlfcn.h>
#include <fcntl.h>
#include <pthread.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <unistd.h>
#if defined(__GLIBC__)
#include <gnu/libc-version.h>
#endif

#include <algorithm>
#include <cstring>

#include "arch/arm32.hpp"
#include "internal/bounds.hpp"
#include "internal/elf_header.hpp"
#include "internal/lifecycle.hpp"
#include "internal/patch_backend.hpp"
#include "internal/quiesce.hpp"
#include "internal/raw_sys.hpp"
#include "internal/recorder.hpp"
#include "internal/sig_guard.hpp"
#if YUKIIHOOK_ENABLE_SYMBOL_RESOLVER
#include "internal/sym_cache.hpp"
#endif
#include "internal/sync.hpp"
#include "internal/system_phdr.hpp"

#ifndef MAP_FIXED_NOREPLACE
#define MAP_FIXED_NOREPLACE 0x100000
#endif

#ifndef MFD_CLOEXEC
#define MFD_CLOEXEC 0x0001U
#endif

#ifndef __NR_memfd_create
#if defined(__aarch64__)
#define __NR_memfd_create 279
#elif defined(__arm__)
#define __NR_memfd_create 385
#elif defined(__x86_64__)
#define __NR_memfd_create 319
#elif defined(__i386__)
#define __NR_memfd_create 356
#endif
#endif

#ifndef DF_1_NODELETE
#define DF_1_NODELETE 0x00000008U
#endif

namespace yukiihook {

namespace {
[[nodiscard]] uintptr_t pool_code_address(uintptr_t value) noexcept {
  const uintptr_t raw = strip_pac_insn_ptr(value);
#if defined(__arm__)
  return raw & ~uintptr_t{1};
#else
  return raw;
#endif
}
}  // namespace

namespace alloc_detail {

namespace {

[[nodiscard]] bool intel_padding_byte(uint8_t byte) noexcept {
  return byte == 0x90U || byte == 0xccU || byte == 0U;
}

[[nodiscard]] bool verify_gap_padding(uintptr_t address, size_t size) noexcept {
#if defined(__x86_64__) || defined(__i386__)
  if (size == 0U || address > UINTPTR_MAX - size) return false;
  bool padding = false;
  const bool readable = sig_guard::guarded_run([&]() noexcept {
    const auto* bytes = reinterpret_cast<const uint8_t*>(address);
    for (size_t i = 0; i != size; ++i) {
      if (!intel_padding_byte(bytes[i])) return;
    }
    padding = true;
  });
  return readable && padding;
#else
  return sig_guard::safe_verify_zero_range(address, size);
#endif
}

struct Gap {
  uintptr_t begin = 0;
  uintptr_t end = 0;
};

struct PoolPolicyState {
  static constexpr size_t kMaxStableAnonNames = 32U;
  arena::InternalMutex mutex{};
  uint32_t mapping_mode = YUKIIHOOK_C_POOL_MAP_AUTO;
#if YUKIIHOOK_ENABLE_VMA_NAMING
  uint32_t name_vmas = 1U;
  char vma_name[32]{"yukiihook"};
  // Pre-5.17 Android kernels retain the PR_SET_VMA_ANON_NAME userspace pointer
  // directly on the VMA, so published names stay pinned in immutable storage.
  char stable_anon_names[kMaxStableAnonNames][32]{{"yukiihook"}};
  size_t stable_anon_name_count = 1U;
#else
  uint32_t name_vmas = 0U;
  char vma_name[32]{""};
  char stable_anon_names[kMaxStableAnonNames][32]{};
  size_t stable_anon_name_count = 0U;
#endif
};

static_assert(std::is_trivially_destructible_v<PoolPolicyState>,
              "PoolPolicyState must remain trivially destructible");

[[nodiscard]] PoolPolicyState& pool_policy_state() noexcept {
  static PoolPolicyState state;
  return state;
}

[[nodiscard]] const char* intern_stable_anon_name_locked(PoolPolicyState& st) noexcept {
  if (st.name_vmas == 0U || st.vma_name[0] == '\0') return nullptr;
  for (size_t i = 0U; i < st.stable_anon_name_count; ++i) {
    if (strcmp(st.stable_anon_names[i], st.vma_name) == 0) {
      return st.stable_anon_names[i];
    }
  }
  if (st.stable_anon_name_count >= PoolPolicyState::kMaxStableAnonNames) return nullptr;
  char* slot = st.stable_anon_names[st.stable_anon_name_count];
  memset(slot, 0, sizeof(st.stable_anon_names[0]));
  size_t len = 0U;
  while (len + 1U < sizeof(st.stable_anon_names[0]) && st.vma_name[len] != '\0') {
    slot[len] = st.vma_name[len];
    ++len;
  }
  slot[len] = '\0';
  ++st.stable_anon_name_count;
  return slot;
}

void snapshot_pool_policy(uint32_t* mode_out, bool* name_vmas_out, char name_out[32],
                          const char** stable_anon_name_out = nullptr) noexcept {
  PoolPolicyState& st = pool_policy_state();
  arena::LockGuard<arena::InternalMutex> lock(st.mutex);
  *mode_out = st.mapping_mode;
  if (name_vmas_out != nullptr) *name_vmas_out = st.name_vmas != 0U;
  memcpy(name_out, st.vma_name, 32U);
  name_out[31] = '\0';
  if (stable_anon_name_out != nullptr) {
    *stable_anon_name_out = intern_stable_anon_name_locked(st);
  }
}

std::atomic<int>& memfd_exec_support_state() noexcept {
#if defined(__ANDROID__)
  // Android SELinux denies execute on tmpfs memfd mappings; keep AUTO on anonymous W^X pages.
  static std::atomic<int> state{-1};
#else
  static std::atomic<int> state{0};
#endif
  return state;
}

std::atomic<int>& anon_rwx_support_state() noexcept {
  static std::atomic<int> state{0};
  return state;
}

std::atomic<int>& anon_exec_support_state() noexcept {
  static std::atomic<int> state{0};
  return state;
}

[[nodiscard]] bool can_protect_anon_exec(size_t page_size, int exec_prot) noexcept {
  const int cached = anon_exec_support_state().load(std::memory_order_relaxed);
  if (cached != 0) return cached > 0;
  if (page_size == 0U) return false;
  void* probe = raw_sys::sys_mmap(nullptr, page_size, PROT_READ | PROT_WRITE,
                                  MAP_PRIVATE | MAP_ANONYMOUS, -1, 0U);
  if (probe == MAP_FAILED) return false;
  const bool ok = raw_sys::sys_mprotect(probe, page_size, exec_prot);
  (void)raw_sys::sys_munmap(probe, page_size);
  anon_exec_support_state().store(ok ? 1 : -1, std::memory_order_relaxed);
  return ok;
}

std::atomic<uint64_t>& memfd_fork_epoch_state() noexcept {
  static std::atomic<uint64_t> epoch{1ULL};
  return epoch;
}

void on_memfd_fork_bump() noexcept {
  memfd_fork_epoch_state().fetch_add(1ULL, std::memory_order_acq_rel);
}

std::atomic<uint32_t>& memfd_fork_reg_state() noexcept {
  static std::atomic<uint32_t> reg_state{0U};
  return reg_state;
}

std::atomic<bool>& host_fork_dispatcher_active_state() noexcept {
  static std::atomic<bool> active{false};
  return active;
}

std::atomic<bool>& memfd_native_atfork_installed_state() noexcept {
  static std::atomic<bool> installed{false};
  return installed;
}

void ensure_memfd_fork_tracker_registered() noexcept {
  if (host_fork_dispatcher_active_state().load(std::memory_order_acquire)) {
    return;
  }
#if YUKIIHOOK_ENABLE_RAW_ATFORK
  std::atomic<uint32_t>& reg_state = memfd_fork_reg_state();
  const uint32_t cur = reg_state.load(std::memory_order_acquire);
  if (cur == 2U) return;
  uint32_t expected = 0U;
  if (reg_state.compare_exchange_strong(expected, 1U, std::memory_order_acq_rel,
                                        std::memory_order_acquire)) {
    const int rc = pthread_atfork(nullptr, on_memfd_fork_bump, on_memfd_fork_bump);
    if (rc == 0) {
      memfd_native_atfork_installed_state().store(true, std::memory_order_release);
    }
    reg_state.store(rc == 0 ? 2U : 0U, std::memory_order_release);
    if (rc != 0) {
      on_memfd_fork_bump();
    }
    return;
  }
  while (reg_state.load(std::memory_order_acquire) == 1U) {
    raw_sys::sys_sched_yield();
  }
#endif
}

void sanitize_memfd_fork_tracker_after_fork_child() noexcept {
  std::atomic<uint32_t>& reg_state = memfd_fork_reg_state();
  if (reg_state.load(std::memory_order_relaxed) == 1U) {
    reg_state.store(0U, std::memory_order_release);
  }
  anon_exec_support_state().store(0, std::memory_order_relaxed);
  anon_rwx_support_state().store(0, std::memory_order_relaxed);
}

[[nodiscard]] uint64_t current_memfd_fork_epoch() noexcept {
  return memfd_fork_epoch_state().load(std::memory_order_acquire);
}

[[nodiscard]] bool addr_in_page_span(uintptr_t pc, uintptr_t page_base, size_t page_size) noexcept {
  const uintptr_t raw = pool_code_address(pc);
  return raw >= page_base && raw < page_base + page_size;
}

[[nodiscard]] bool try_backend_slot_write(uintptr_t slot_addr, uintptr_t page_base,
                                          size_t page_size, const uint8_t* staging, size_t size,
                                          bool* indeterminate_out) noexcept {
  if (size == 0U || size > 512U) return false;
  yukiihook_c_patch_backend backend{};
  backend.struct_size = sizeof(backend);
  if (detail::get_active_backend(&backend) != YUKIIHOOK_C_SUCCESS) return false;
  if (backend.kind == YUKIIHOOK_C_BACKEND_USERSPACE || backend.patch_checked == nullptr) {
    return false;
  }
  uint8_t exp_buf[512]{};
  if (!detail::read_executable_bytes(slot_addr, exp_buf, size)) return false;
  const uintptr_t guard_lo = page_base != 0U ? page_base : slot_addr;
  const uintptr_t guard_hi =
      (page_base != 0U && page_size != 0U) ? (page_base + page_size) : (slot_addr + size);
  bool sync_done = false;
  const uint8_t res = detail::patch_bytes_checked(backend, slot_addr, exp_buf, staging, size, false,
                                                  guard_lo, guard_hi, nullptr, 0U, 0U, nullptr, 0U,
                                                  nullptr, SyncOperation::Prepare, &sync_done);
  if (res == YUKIIHOOK_C_PATCH_RESULT_INDETERMINATE) {
    if (indeterminate_out != nullptr) *indeterminate_out = true;
    return false;
  }
  if (res != YUKIIHOOK_C_PATCH_RESULT_APPLIED) return false;
  const bool kernel_icache_sync =
      (backend.capabilities & YUKIIHOOK_C_BACKEND_CAP_KERNEL_ICACHE_SYNC) != 0U;
  if (!kernel_icache_sync && !sync_done &&
      synchronize_instruction_view(slot_addr, size, SyncOperation::Prepare) !=
          SyncResult::Confirmed) {
    if (indeterminate_out != nullptr) *indeterminate_out = true;
    return false;
  }
  return true;
}

[[nodiscard]] int create_memfd(size_t page_size, uint32_t mode, const char* custom_name,
                               int exec_prot = PROT_READ | PROT_EXEC,
                               bool register_fork_tracker = true) {
  if (mode == YUKIIHOOK_C_POOL_MAP_ANONYMOUS_ONLY) return -1;
  if (mode == YUKIIHOOK_C_POOL_MAP_AUTO && register_fork_tracker &&
      !host_fork_dispatcher_active_state().load(std::memory_order_acquire)) {
#if YUKIIHOOK_ENABLE_RAW_ATFORK
    if (can_protect_anon_exec(page_size, exec_prot)) {
      return -1;
    }
#else
    (void)exec_prot;
    return -1;
#endif
  }
  if (mode == YUKIIHOOK_C_POOL_MAP_AUTO &&
      memfd_exec_support_state().load(std::memory_order_relaxed) < 0) {
    return -1;
  }
#if defined(__NR_memfd_create) && defined(__linux__) && \
    (defined(__arm__) || defined(__aarch64__) || defined(__x86_64__) || defined(__i386__))
#if YUKIIHOOK_ENABLE_VMA_NAMING
  constexpr const char* kDefaultFdName = "yukiihook";
#else
  constexpr const char* kDefaultFdName = "";
#endif
  const char* fd_name =
      (mode == YUKIIHOOK_C_POOL_MAP_MEMFD_STEALTH)
          ? (custom_name != nullptr ? custom_name : "")
          : (custom_name != nullptr && custom_name[0] != '\0' ? custom_name : kDefaultFdName);
  const int fd = static_cast<int>(
      raw_sys::raw_call6(__NR_memfd_create, reinterpret_cast<uintptr_t>(fd_name), MFD_CLOEXEC));
  if (fd < 0) return -1;
  if (!raw_sys::sys_ftruncate(fd, page_size)) {
    (void)raw_sys::sys_close(fd);
    return -1;
  }
  if (register_fork_tracker) ensure_memfd_fork_tracker_registered();
  return fd;
#else
  (void)page_size;
  (void)custom_name;
  (void)register_fork_tracker;
  return -1;
#endif
}

[[nodiscard]] void* try_map_page_erased(uintptr_t hint, size_t page_size,
                                        SlotAcceptCallback accept_fn, void* accept_ctx, int fd = -1,
                                        int prot = PROT_READ | PROT_WRITE,
                                        const char* anon_name = nullptr) noexcept {
  if (!accept_fn(hint, accept_ctx)) return nullptr;
  const int flags = (fd >= 0 ? MAP_SHARED : (MAP_PRIVATE | MAP_ANONYMOUS)) | MAP_FIXED_NOREPLACE;
  void* p = raw_sys::sys_mmap(reinterpret_cast<void*>(hint), page_size, prot, flags, fd, 0U);
  if (p != MAP_FAILED && reinterpret_cast<uintptr_t>(p) == hint) {
    if (fd < 0 && anon_name != nullptr && anon_name[0] != '\0') {
      raw_sys::sys_set_vma_anon_name(p, page_size, anon_name);
    }
    return p;
  }
  if (p != MAP_FAILED) (void)raw_sys::sys_munmap(p, page_size);
  return nullptr;
}

[[nodiscard]] void* probe_gap_outward_erased(const Gap& gap, uintptr_t preferred, size_t page_size,
                                             SlotAcceptCallback accept_fn, void* accept_ctx,
                                             int fd = -1, int prot = PROT_READ | PROT_WRITE,
                                             const char* anon_name = nullptr) noexcept {
  if (gap.end <= gap.begin || gap.end - gap.begin < page_size) return nullptr;
  const uintptr_t last_page = gap.end - page_size;
  uintptr_t anchor = preferred;
  if (anchor < gap.begin)
    anchor = gap.begin;
  else if (anchor > last_page)
    anchor = last_page;
  anchor -= anchor % page_size;

  if (void* p =
          try_map_page_erased(anchor, page_size, accept_fn, accept_ctx, fd, prot, anon_name)) {
    return p;
  }

  const size_t max_steps = 64;
  for (size_t step = 1; step <= max_steps; ++step) {
    const uintptr_t delta = step * page_size;
    bool any = false;
    if (anchor - gap.begin >= delta) {
      any = true;
      if (void* p = try_map_page_erased(anchor - delta, page_size, accept_fn, accept_ctx, fd, prot,
                                        anon_name)) {
        return p;
      }
    }
    if (last_page - anchor >= delta) {
      any = true;
      if (void* p = try_map_page_erased(anchor + delta, page_size, accept_fn, accept_ctx, fd, prot,
                                        anon_name)) {
        return p;
      }
    }
    if (!any) break;
  }
  return nullptr;
}

[[nodiscard]] __attribute__((noinline)) void* alloc_near_gap_raw_erased(
    uintptr_t min_addr, uintptr_t max_addr, uintptr_t preferred, size_t page_size,
    SlotAcceptCallback accept_fn, void* accept_ctx, int fd = -1, int prot = PROT_READ | PROT_WRITE,
    const char* anon_name = nullptr) noexcept {
  if (page_size == 0 || min_addr > max_addr) return nullptr;
  const uintptr_t floor_addr = min_addr < page_size ? page_size : min_addr;
  const uintptr_t min_page = (floor_addr + page_size - 1U) / page_size * page_size;
  const uintptr_t max_page = max_addr - (max_addr % page_size);
  if (min_page == 0 || min_page > max_page) return nullptr;
  const uintptr_t search_end =
      max_page <= UINTPTR_MAX - page_size ? max_page + page_size : UINTPTR_MAX;

  constexpr size_t kMaxGaps = 128U;
  Gap gaps[kMaxGaps]{};
  size_t gap_count = 0U;
  bool have_gaps = false;
  auto gap_distance = [&](const Gap& g) noexcept -> uintptr_t {
    const uintptr_t lp = g.end - page_size;
    return preferred < g.begin ? (g.begin - preferred) : (preferred > lp ? (preferred - lp) : 0U);
  };
  auto record_gap = [&](uintptr_t begin, uintptr_t end) noexcept {
    if (end <= begin || end - begin < page_size) return;
    const Gap cand{begin, end};
    if (gap_count < kMaxGaps) {
      gaps[gap_count++] = cand;
      return;
    }
    const uintptr_t cand_dist = gap_distance(cand);
    size_t worst = kMaxGaps;
    uintptr_t worst_dist = cand_dist;
    for (size_t i = 0U; i != kMaxGaps; ++i) {
      const uintptr_t d = gap_distance(gaps[i]);
      if (d > worst_dist) {
        worst_dist = d;
        worst = i;
      }
    }
    if (worst < kMaxGaps) gaps[worst] = cand;
  };

  if (bounds_detail::procmap_support_state().load(std::memory_order_relaxed) >= 0) {
    const int maps_fd = raw_sys::sys_openat_ro("/proc/self/maps");
    if (maps_fd >= 0) {
      uintptr_t cursor = min_page;
      bool ioctl_ok = false;
      while (cursor < search_end) {
        bounds_detail::ParsedVma vma{};
        const bool found = bounds_detail::procmap_query_vma(
            maps_fd, cursor, bounds_detail::kProcmapQueryCoveringOrNextVma, &vma, &ioctl_ok);
        if (!ioctl_ok) break;
        if (!found || vma.begin >= search_end) {
          record_gap(cursor, search_end);
          break;
        }
        if (vma.begin > cursor) {
          const uintptr_t g_end = vma.begin - (vma.begin % page_size);
          record_gap(cursor, g_end);
        }
        if (vma.end >= search_end) {
          break;
        }
        const uintptr_t aligned_end = vma.end <= UINTPTR_MAX - (page_size - 1U)
                                          ? (vma.end + page_size - 1U) / page_size * page_size
                                          : UINTPTR_MAX;
        if (aligned_end <= cursor) break;
        cursor = aligned_end;
      }
      (void)raw_sys::sys_close(maps_fd);
      if (ioctl_ok) {
        have_gaps = true;
      } else {
        gap_count = 0U;
      }
    }
  }

  if (!have_gaps) {
    bounds_detail::RawProcReader reader("/proc/self/maps");
    if (reader.valid()) {
      uintptr_t cursor = min_page;
      char line[512];
      while (reader.next_line(line, sizeof(line))) {
        uintptr_t start = 0;
        uintptr_t end = 0;
        if (!bounds_detail::parse_hex_range(line, &start, &end, nullptr)) continue;
        if (end <= cursor) continue;
        if (start >= search_end) break;
        if (start > cursor) {
          const uintptr_t g_end = start < search_end ? (start - (start % page_size)) : search_end;
          record_gap(cursor, g_end);
        }
        if (end >= search_end) {
          cursor = search_end;
          break;
        }
        const uintptr_t aligned_end = end <= UINTPTR_MAX - (page_size - 1U)
                                          ? (end + page_size - 1U) / page_size * page_size
                                          : UINTPTR_MAX;
        cursor = aligned_end > cursor ? aligned_end : cursor;
      }
      if (cursor < search_end) {
        record_gap(cursor, search_end);
      }
    }
  }

  if (gap_count != 0U) {
    bool used[kMaxGaps]{};
    for (size_t attempted = 0; attempted != gap_count; ++attempted) {
      size_t best = gap_count;
      uintptr_t best_dist = UINTPTR_MAX;
      for (size_t i = 0; i != gap_count; ++i) {
        if (used[i]) continue;
        const uintptr_t dist = gap_distance(gaps[i]);
        if (best == gap_count || dist < best_dist) {
          best = i;
          best_dist = dist;
        }
      }
      if (best == gap_count) break;
      used[best] = true;
      if (void* p = probe_gap_outward_erased(gaps[best], preferred, page_size, accept_fn,
                                             accept_ctx, fd, prot, anon_name)) {
        return p;
      }
    }
  }

  uintptr_t base = preferred - (preferred % page_size);
  if (base < min_page) base = min_page;
  if (base > max_page) base = max_page;
  const uintptr_t step = (0x10000 + page_size - 1U) / page_size * page_size;
  const uintptr_t span_down = base > min_page ? base - min_page : 0;
  const uintptr_t span_up = max_page > base ? max_page - base : 0;
  const uintptr_t max_off = span_down > span_up ? span_down : span_up;
  for (uintptr_t off = 0;; off += step) {
    for (int up = 0; up < 2; ++up) {
      if ((!up && base - min_page < off) || (up && max_page - base < off)) continue;
      const uintptr_t hint = up ? base + off : base - off;
      if (void* p =
              try_map_page_erased(hint, page_size, accept_fn, accept_ctx, fd, prot, anon_name)) {
        return p;
      }
    }
    if (max_off - off < step) break;
  }
  return nullptr;
}

struct ScopedUserspacePatchLock {
  bool active = false;
  explicit ScopedUserspacePatchLock(bool enable) noexcept : active(enable) {
    if (active) detail::acquire_userspace_patch_lock();
  }
  ScopedUserspacePatchLock(const ScopedUserspacePatchLock&) = delete;
  ScopedUserspacePatchLock& operator=(const ScopedUserspacePatchLock&) = delete;
  ~ScopedUserspacePatchLock() {
    if (active) detail::release_userspace_patch_lock();
  }
};

[[nodiscard]] bool has_deleted_suffix(const char* path) noexcept {
  if (path == nullptr) return true;
  const size_t len = strlen(path);
  return len >= 10U && memcmp(path + len - 10U, " (deleted)", 10U) == 0;
}

[[nodiscard]] bool has_system_partition_prefix(const char* path) noexcept {
  if (path == nullptr || path[0] != '/' || has_deleted_suffix(path)) return false;
  return strncmp(path, "/apex/", 6U) == 0 || strncmp(path, "/system/", 8U) == 0 ||
         strncmp(path, "/system_ext/", 12U) == 0 || strncmp(path, "/vendor/", 8U) == 0 ||
         strncmp(path, "/odm/", 5U) == 0 || strncmp(path, "/lib/", 5U) == 0 ||
         strncmp(path, "/lib32/", 7U) == 0 || strncmp(path, "/lib64/", 7U) == 0 ||
         strncmp(path, "/usr/lib/", 9U) == 0 || strncmp(path, "/usr/lib32/", 11U) == 0 ||
         strncmp(path, "/usr/lib64/", 11U) == 0 ||
         strncmp(path, "/usr/i386-linux-gnu/lib/", 24U) == 0 ||
         strncmp(path, "/usr/x86_64-linux-gnu/lib/", 26U) == 0 ||
         strncmp(path, "/usr/aarch64-linux-gnu/lib/", 27U) == 0 ||
         strncmp(path, "/usr/arm-linux-gnueabihf/lib/", 29U) == 0;
}

[[nodiscard]] bool is_core_immortal_basename(const char* path) noexcept {
  if (path == nullptr) return false;
  const char* base = strrchr(path, '/');
  base = base != nullptr ? (base + 1) : path;
  return strcmp(base, "libc.so") == 0 || strcmp(base, "libc.so.6") == 0 ||
         strcmp(base, "libdl.so") == 0 || strcmp(base, "libdl.so.2") == 0 ||
         strcmp(base, "libm.so") == 0 || strcmp(base, "libm.so.6") == 0 ||
         strcmp(base, "libpthread.so.0") == 0 || strcmp(base, "libgcc_s.so.1") == 0 ||
         strcmp(base, "linker") == 0 || strcmp(base, "linker64") == 0 ||
         strncmp(base, "ld-linux", 8U) == 0;
}

[[nodiscard]] bool in_active_runtime_libc_dir(const char* path) noexcept {
#if defined(__GLIBC__)
  if (path == nullptr || path[0] != '/' || has_deleted_suffix(path)) return false;
  bounds_detail::ParsedVma vma{};
  if (!bounds_detail::query_covering_vma(reinterpret_cast<uintptr_t>(::gnu_get_libc_version()),
                                         &vma) ||
      vma.path[0] != '/' || has_deleted_suffix(vma.path) || !is_core_immortal_basename(vma.path)) {
    return false;
  }
  const char* slash = strrchr(vma.path, '/');
  if (slash == nullptr) return false;
  const size_t dir_len = static_cast<size_t>(slash - vma.path) + 1U;
  return strlen(path) > dir_len && memcmp(path, vma.path, dir_len) == 0 &&
         strchr(path + dir_len, '/') == nullptr;
#else
  (void)path;
  return false;
#endif
}

[[nodiscard]] bool is_trusted_system_path(const char* path) noexcept {
  return has_system_partition_prefix(path) || in_active_runtime_libc_dir(path);
}

#if YUKIIHOOK_ENABLE_SYMBOL_HOOK
[[nodiscard]]
__attribute__((noinline)) bool current_stack_references_range(uintptr_t lo, uintptr_t hi) noexcept {
  if (lo >= hi) return false;
  return current_stack_references_inverted_range(
      ~lo, ~hi, reinterpret_cast<uintptr_t>(__builtin_frame_address(0)));
}
#endif

[[nodiscard]]
__attribute__((noinline)) bool peer_stacks_reference_inverted_range(uintptr_t inv_lo,
                                                                    uintptr_t inv_hi) noexcept {
  if ((~inv_lo) >= (~inv_hi)) return false;
  const pid_t self_tid = raw_sys::sys_gettid();
  const int dir_fd = raw_sys::sys_openat_ro("/proc/self/task", O_DIRECTORY);
  if (dir_fd < 0) return true;
  struct LinuxDirent64 {
    uint64_t d_ino;
    int64_t d_off;
    unsigned short d_reclen;
    unsigned char d_type;
    char d_name[1];
  };
  alignas(uint64_t) uint8_t dbuf[1024]{};
  bool busy = false;
  for (;;) {
    const long nread = raw_sys::sys_getdents64(dir_fd, dbuf, sizeof(dbuf));
    if (nread <= 0) break;
    for (size_t bpos = 0U; bpos < static_cast<size_t>(nread);) {
      const auto* d = reinterpret_cast<const LinuxDirent64*>(dbuf + bpos);
      if (d->d_reclen == 0U) break;
      bpos += d->d_reclen;
      if (d->d_name[0] < '1' || d->d_name[0] > '9') continue;
      pid_t tid = 0;
      for (size_t k = 0U; d->d_name[k] >= '0' && d->d_name[k] <= '9'; ++k) {
        tid = static_cast<pid_t>((tid * 10) + (d->d_name[k] - '0'));
      }
      if (tid <= 0 || tid == self_tid) continue;
      char spath[64]{"/proc/self/task/"};
      size_t pos = 16U;
      for (size_t k = 0U; d->d_name[k] != '\0' && pos + 6U < sizeof(spath); ++k) {
        spath[pos++] = d->d_name[k];
      }
      memcpy(spath + pos, "/stat", 6U);
      const int sfd = raw_sys::sys_openat_ro(spath);
      if (sfd < 0) continue;
      char sbuf[512]{};
      const ssize_t sn = raw_sys::sys_read(sfd, sbuf, sizeof(sbuf) - 1U);
      (void)raw_sys::sys_close(sfd);
      if (sn <= 0) continue;
      const char* rparen = strrchr(sbuf, ')');
      if (rparen == nullptr) continue;
      const char* p = rparen + 1;
      while (*p == ' ') ++p;
      if (*p == 'Z' || *p == 'X' || *p == 'x') continue;
      unsigned field = 3U;
      uint64_t kstkesp = 0ULL;
      uint64_t kstkeip = 0ULL;
      while (*p != '\0' && field <= 30U) {
        if (field == 29U && *p >= '0' && *p <= '9') {
          while (*p >= '0' && *p <= '9') {
            kstkesp = (kstkesp * 10ULL) + static_cast<uint64_t>(*p - '0');
            ++p;
          }
        } else if (field == 30U && *p >= '0' && *p <= '9') {
          while (*p >= '0' && *p <= '9') {
            kstkeip = (kstkeip * 10ULL) + static_cast<uint64_t>(*p - '0');
            ++p;
          }
        } else {
          while (*p != '\0' && *p != ' ') ++p;
        }
        while (*p == ' ') ++p;
        ++field;
      }
      const uintptr_t pc = pool_code_address(static_cast<uintptr_t>(kstkeip));
      if (pc >= (~inv_lo) && pc < (~inv_hi)) {
        busy = true;
        break;
      }
      const uintptr_t sp = static_cast<uintptr_t>(kstkesp) & ~(sizeof(uintptr_t) - 1U);
      if (sp == 0U) continue;
      bounds_detail::ParsedVma vma{};
      if (!bounds_detail::query_covering_vma(sp, &vma) ||
          (vma.prot & (PROT_READ | PROT_WRITE)) != (PROT_READ | PROT_WRITE) || sp < vma.begin ||
          sp >= vma.end) {
        continue;
      }
      constexpr size_t kMaxStackScanBytes = 2097152U;
      const uintptr_t vma_hi = raw_sys::clamp_stack_vma_end(vma.begin, vma.end, sp);
      const uintptr_t end = (vma_hi - sp > kMaxStackScanBytes) ? (sp + kMaxStackScanBytes) : vma_hi;
      bool hit = false;
#if YUKIIHOOK_ENABLE_SIG_GUARD
      raw_sys::ScopedMteTagCheckOverride mte_tco;
      const bool ok = sig_guard::guarded_run([sp, end, inv_lo, inv_hi, &hit]() noexcept {
        for (uintptr_t a = sp; a + sizeof(uintptr_t) <= end; a += sizeof(uintptr_t)) {
          const uintptr_t w = raw_sys::raw_load_untagged_uptr(a);
          const uintptr_t code = pool_code_address(w);
          if (code >= (~inv_lo) && code < (~inv_hi)) {
            hit = true;
            return;
          }
        }
      });
#else
      bool ok = true;
      uintptr_t words[32];
      for (uintptr_t a = sp; a + sizeof(uintptr_t) <= end;) {
        const size_t rem_words = (end - a) / sizeof(uintptr_t);
        const size_t n = rem_words < 32U ? rem_words : 32U;
        if (!sig_guard::safe_read_bytes(a, words, n * sizeof(uintptr_t))) {
          ok = false;
          break;
        }
        for (size_t i = 0U; i != n; ++i) {
          const uintptr_t code = pool_code_address(words[i]);
          if (code >= (~inv_lo) && code < (~inv_hi)) {
            hit = true;
            break;
          }
        }
        if (hit) break;
        a += n * sizeof(uintptr_t);
      }
#endif
      if (!ok || hit) {
        busy = true;
        break;
      }
    }
    if (busy) break;
  }
  (void)raw_sys::sys_close(dir_fd);
  return busy;
}

#if YUKIIHOOK_ENABLE_SYMBOL_HOOK
[[nodiscard]] bool any_thread_pc_in_range(uintptr_t start, uintptr_t end) noexcept {
  if (start >= end) return false;
  if (current_stack_references_range(start, end)) return true;
  if (!single_threaded_process()) {
    QuiesceGuard q;
    if (!q.acquire(start, end, start, end)) return true;
  }
  const int dir_fd = raw_sys::sys_openat_ro("/proc/self/task", O_DIRECTORY);
  if (dir_fd < 0) return true;
  struct LinuxDirent64 {
    uint64_t d_ino;
    int64_t d_off;
    unsigned short d_reclen;
    unsigned char d_type;
    char d_name[1];
  };
  alignas(uint64_t) uint8_t dbuf[1024]{};
  bool busy = false;
  for (;;) {
    const long nread = raw_sys::sys_getdents64(dir_fd, dbuf, sizeof(dbuf));
    if (nread <= 0) break;
    for (size_t bpos = 0U; bpos < static_cast<size_t>(nread);) {
      const auto* d = reinterpret_cast<const LinuxDirent64*>(dbuf + bpos);
      if (d->d_reclen == 0U) break;
      bpos += d->d_reclen;
      if (d->d_name[0] < '1' || d->d_name[0] > '9') continue;
      char spath[64]{"/proc/self/task/"};
      size_t pos = 16U;
      for (size_t k = 0U; d->d_name[k] != '\0' && pos + 6U < sizeof(spath); ++k) {
        spath[pos++] = d->d_name[k];
      }
      memcpy(spath + pos, "/stat", 6U);
      const int sfd = raw_sys::sys_openat_ro(spath);
      if (sfd < 0) continue;
      char sbuf[512]{};
      const ssize_t sn = raw_sys::sys_read(sfd, sbuf, sizeof(sbuf) - 1U);
      (void)raw_sys::sys_close(sfd);
      if (sn <= 0) continue;
      const char* rparen = strrchr(sbuf, ')');
      if (rparen == nullptr) continue;
      const char* p = rparen + 1;
      while (*p == ' ') ++p;
      if (*p == 'Z' || *p == 'X' || *p == 'x') continue;
      unsigned field = 3U;
      while (*p != '\0' && field < 30U) {
        while (*p != '\0' && *p != ' ') ++p;
        while (*p == ' ') ++p;
        ++field;
      }
      if (field == 30U && *p >= '0' && *p <= '9') {
        uint64_t kstkeip = 0ULL;
        while (*p >= '0' && *p <= '9') {
          kstkeip = (kstkeip * 10ULL) + static_cast<uint64_t>(*p - '0');
          ++p;
        }
        const uintptr_t pc = pool_code_address(static_cast<uintptr_t>(kstkeip));
        if (pc >= start && pc < end) {
          busy = true;
          break;
        }
      }
    }
    if (busy) break;
  }
  (void)raw_sys::sys_close(dir_fd);
  return busy;
}

[[nodiscard]] bool dead_init_phase_completed(DeadInitKind kind, uintptr_t img_lo,
                                             uintptr_t img_hi) noexcept {
  if (kind == DeadInitKind::kLinkerBootstrap) {
    return !any_thread_pc_in_range(img_lo, img_hi);
  }
  if (kind == DeadInitKind::kAndroidVmInit) {
    void* sym = dlsym(RTLD_DEFAULT, "JNI_GetCreatedJavaVMs");
    if (sym == nullptr) return false;
    using GetCreatedVmsFn = int (*)(void**, int, int*);
    const auto fn = reinterpret_cast<GetCreatedVmsFn>(reinterpret_cast<uintptr_t>(sym));
    void* vm = nullptr;
    int count = 0;
    return fn != nullptr && fn(&vm, 1, &count) == 0 && vm != nullptr && count > 0;
  }
  return false;
}

[[maybe_unused, nodiscard]] bool no_external_code_refs_to_cave(uintptr_t seg_lo, uintptr_t seg_hi,
                                                               uintptr_t sym_lo, uintptr_t sym_hi,
                                                               uintptr_t cave_begin,
                                                               uintptr_t cave_end) noexcept {
  if (seg_lo >= seg_hi || cave_begin >= cave_end) return false;
#if defined(__aarch64__)
  bool clean = false;
  const bool ok = sig_guard::guarded_run([&]() noexcept {
    auto sxt = [](uint32_t v, unsigned bits) noexcept -> int64_t {
      const uint32_t m = uint32_t{1U} << (bits - 1U);
      const uint32_t masked = v & ((uint32_t{1U} << bits) - 1U);
      return static_cast<int64_t>(static_cast<int32_t>((masked ^ m) - m));
    };
    const uintptr_t aligned_lo = (seg_lo + 3U) & ~uintptr_t{3U};
    for (uintptr_t pc = aligned_lo; pc + 4U <= seg_hi; pc += 4U) {
      if (pc >= sym_lo && pc < sym_hi) continue;
      uint32_t w = 0U;
      memcpy(&w, reinterpret_cast<const void*>(pc), 4U);
      uintptr_t dst = 0U;
      size_t dst_width = 1U;
      bool has_dst = false;
      if ((w & 0x7c000000U) == 0x14000000U) {
        dst = static_cast<uintptr_t>(static_cast<int64_t>(pc) + sxt(w, 26U) * 4);
        has_dst = true;
      } else if ((w & 0xff000000U) == 0x54000000U || (w & 0x7e000000U) == 0x34000000U) {
        dst = static_cast<uintptr_t>(static_cast<int64_t>(pc) + sxt(w >> 5U, 19U) * 4);
        has_dst = true;
      } else if ((w & 0x3b000000U) == 0x18000000U) {
        dst = static_cast<uintptr_t>(static_cast<int64_t>(pc) + sxt(w >> 5U, 19U) * 4);
        const uint32_t opc = (w >> 30U) & 3U;
        const bool simd = ((w >> 26U) & 1U) != 0U;
        if (simd) {
          dst_width = opc == 0U ? 4U : (opc == 1U ? 8U : (opc == 2U ? 16U : 4U));
        } else {
          dst_width = (opc == 1U) ? 8U : 4U;
        }
        has_dst = true;
      } else if ((w & 0x7e000000U) == 0x36000000U) {
        dst = static_cast<uintptr_t>(static_cast<int64_t>(pc) + sxt(w >> 5U, 14U) * 4);
        has_dst = true;
      } else if ((w & 0x9f000000U) == 0x10000000U) {
        const uint32_t raw21 = (((w >> 5U) & 0x7ffffU) << 2U) | ((w >> 29U) & 3U);
        dst = static_cast<uintptr_t>(static_cast<int64_t>(pc) + sxt(raw21, 21U));
        has_dst = true;
      } else if ((w & 0x9f000000U) == 0x90000000U) {
        const uint32_t raw21 = (((w >> 5U) & 0x7ffffU) << 2U) | ((w >> 29U) & 3U);
        const uintptr_t dst_page = static_cast<uintptr_t>(
            static_cast<int64_t>(pc & ~uintptr_t{0xfffU}) + (sxt(raw21, 21U) * int64_t{4096}));
        const uintptr_t cave_page_lo = cave_begin & ~uintptr_t{0xfffU};
        const uintptr_t cave_page_hi = (cave_end - 1U) & ~uintptr_t{0xfffU};
        if (dst_page >= cave_page_lo && dst_page <= cave_page_hi) {
          const uint32_t rd = w & 31U;
          bool disambiguated = false;
          if (rd < 31U && pc + 8U <= seg_hi) {
            uint32_t w2 = 0U;
            memcpy(&w2, reinterpret_cast<const void*>(pc + 4U), 4U);
            if ((w2 & 0xffc00000U) == 0x91000000U && ((w2 >> 5U) & 31U) == rd) {
              const uintptr_t exact = dst_page + ((w2 >> 10U) & 0xfffU);
              if (exact >= cave_begin && exact < cave_end) return;
              if ((w2 & 31U) == rd) disambiguated = true;
            }
          }
          if (!disambiguated) return;
        }
      }
      if (has_dst && dst < cave_end &&
          (dst > UINTPTR_MAX - dst_width || dst + dst_width > cave_begin)) {
        return;
      }
    }
    clean = true;
  });
  return ok && clean;
#elif defined(__arm__)
  bool clean = false;
  const uintptr_t aligned_lo = seg_lo & ~uintptr_t{1U};
  if (aligned_lo >= seg_hi) return false;
  const bool ok = sig_guard::guarded_run([&]() noexcept {
    clean = !arm32_buffer_has_external_ref_to_cave(
        reinterpret_cast<const uint8_t*>(aligned_lo), static_cast<size_t>(seg_hi - aligned_lo),
        static_cast<uint32_t>(aligned_lo), static_cast<uint32_t>(sym_lo),
        static_cast<uint32_t>(sym_hi), static_cast<uint32_t>(cave_begin),
        static_cast<uint32_t>(cave_end));
  });
  return ok && clean;
#else
  (void)sym_lo;
  (void)sym_hi;
  return false;
#endif
}

#if defined(__x86_64__) || defined(__i386__)
[[nodiscard]] bool no_external_intel_image_refs(uintptr_t load_bias, const ElfW(Phdr) * phdrs,
                                                size_t phnum, const sym_cache::CacheBlob& blob,
                                                uintptr_t sym_lo, uintptr_t sym_hi,
                                                uintptr_t cave_begin, uintptr_t cave_end) noexcept {
  constexpr size_t kMaxSymbols = 65536U;
  constexpr uint64_t kMaxScanBytes = uint64_t{32U} * 1024U * 1024U;
  if (blob.sym_count == 0U || blob.sym_count > kMaxSymbols) return false;
  struct ScopedRanges {
    IntelCodeRange* data;
    ~ScopedRanges() { arena::free_bytes(data); }
  } ranges{static_cast<IntelCodeRange*>(
      arena::alloc_bytes(static_cast<size_t>(blob.sym_count) * sizeof(IntelCodeRange)))};
  if (ranges.data == nullptr) return false;
  bool proven = false;
  const bool readable = sig_guard::guarded_run([&]() noexcept {
    uint64_t total_bytes = 0U;
    bool have_code = false;
    for (size_t p = 0; p < phnum; ++p) {
      const auto& ph = phdrs[p];
      if (ph.p_type != PT_LOAD || (ph.p_flags & PF_X) == 0U || ph.p_memsz == 0U) continue;
      if ((ph.p_flags & PF_R) == 0U || ph.p_vaddr > UINTPTR_MAX - load_bias ||
          ph.p_memsz > UINTPTR_MAX - (load_bias + ph.p_vaddr) ||
          ph.p_memsz > kMaxScanBytes - total_bytes)
        return;
      total_bytes += ph.p_memsz;
      const uintptr_t begin = load_bias + static_cast<uintptr_t>(ph.p_vaddr);
      const uintptr_t end = begin + static_cast<uintptr_t>(ph.p_memsz);
      size_t count = 0U;
      for (uint32_t i = 0; i < blob.sym_count; ++i) {
        const auto& symbol = blob.syms()[i];
        if (!sym_cache::is_code_sym(symbol.info) || symbol.shndx == SHN_UNDEF) continue;
        const uint64_t bias = symbol.shndx == SHN_ABS ? 0U : load_bias;
        if (symbol.value > UINTPTR_MAX - bias || symbol.size > UINTPTR_MAX - (bias + symbol.value))
          return;
        const uint64_t first = bias + symbol.value;
        const uint64_t last = first + symbol.size;
        if (first >= end || (last <= begin && first < begin)) continue;
        if (symbol.size == 0U || first < begin || last > end) return;
        new (&ranges.data[count++]) IntelCodeRange{first, last};
      }
      std::sort(ranges.data, ranges.data + count,
                [](const IntelCodeRange& a, const IntelCodeRange& b) {
                  return a.begin < b.begin || (a.begin == b.begin && a.end < b.end);
                });
      constexpr auto mode = sizeof(void*) == 8U ? arch::x86::Mode::kX64 : arch::x86::Mode::kX86;
      if (intel_buffer_has_external_ref_to_cave(
              mode, reinterpret_cast<const uint8_t*>(begin), static_cast<size_t>(end - begin),
              begin, ranges.data, count, sym_lo, sym_hi, cave_begin, cave_end))
        return;
      have_code = true;
    }
    proven = have_code;
  });
  return readable && proven;
}
#endif
#endif  // YUKIIHOOK_ENABLE_SYMBOL_HOOK

struct ElfGapCandidate {
  uintptr_t gap_begin = 0;
  uintptr_t page_base = 0;
  size_t slot_count = 0;
  uint64_t instance_token = 0;
  uint64_t inode = 0;
  uint64_t vma_offset = 0;
  uint32_t dev_major = 0;
  uint32_t dev_minor = 0;
  uintptr_t img_lo = 0;
  uintptr_t img_hi = 0;
  uintptr_t dist = UINTPTR_MAX;
  bool immortal = false;
};

[[nodiscard]] __attribute__((noinline)) ElfGapCandidate find_best_elf_gap_candidate(
    uintptr_t min_addr, uintptr_t max_addr, uintptr_t preferred, size_t page_size, size_t slot_size,
    size_t max_slots_per_page, SlotAcceptCallback accept_fn, void* accept_ctx,
    bool allow_dl_iterate) noexcept {
  yukiihook_c_image_view target_view{};
  const bool have_view = image_provider_detail::find_by_address(preferred, &target_view);
  bounds_detail::ParsedVma target_vma{};
  const bool have_vma = bounds_detail::query_covering_vma(preferred, &target_vma);

  ElfGapCandidate best{};

  auto consider_phdrs = [&](uintptr_t load_bias, const ElfW(Phdr) * phdrs, size_t phnum,
                            uint64_t instance_token, uint64_t inode, uint32_t dev_maj,
                            uint32_t dev_min, bool immortal_dso) noexcept {
    if (phdrs == nullptr || phnum == 0U || phnum > 64U) return;
    (void)sig_guard::guarded_run([&]() noexcept {
      uintptr_t img_lo = UINTPTR_MAX;
      uintptr_t img_hi = 0U;
      bool covers_preferred = false;
      for (size_t i = 0; i != phnum; ++i) {
        if (phdrs[i].p_type != PT_LOAD || phdrs[i].p_memsz == 0U) continue;
        if (phdrs[i].p_vaddr > UINTPTR_MAX - load_bias ||
            phdrs[i].p_memsz > UINTPTR_MAX - (load_bias + phdrs[i].p_vaddr))
          return;
        const uintptr_t sb = load_bias + static_cast<uintptr_t>(phdrs[i].p_vaddr);
        const uintptr_t se = sb + static_cast<uintptr_t>(phdrs[i].p_memsz);
        if (sb >= se) continue;
        if (sb < img_lo) img_lo = sb;
        if (se > img_hi) img_hi = se;
        if (preferred >= sb && preferred < se) covers_preferred = true;
      }
      if ((!covers_preferred && !immortal_dso) || img_lo >= img_hi) return;
      if (img_hi > UINTPTR_MAX - (page_size - 1U) ||
          ((img_hi + page_size - 1U) & ~(page_size - 1U)) <= min_addr || img_lo > max_addr)
        return;

      for (size_t i = 0; i != phnum; ++i) {
        if (phdrs[i].p_type != PT_LOAD || (phdrs[i].p_flags & (PF_X | PF_R)) != (PF_X | PF_R) ||
            phdrs[i].p_memsz == 0U) {
          continue;
        }
        const uintptr_t seg_end = load_bias + static_cast<uintptr_t>(phdrs[i].p_vaddr) +
                                  static_cast<uintptr_t>(phdrs[i].p_memsz);
        if (seg_end > UINTPTR_MAX - (page_size - 1U)) continue;
        const uintptr_t page_end = (seg_end + page_size - 1U) & ~(page_size - 1U);
        uintptr_t gap_limit = page_end;
        for (size_t j = 0; j != phnum; ++j) {
          if (j == i || phdrs[j].p_type != PT_LOAD || phdrs[j].p_memsz == 0U) continue;
          const uintptr_t other_begin = load_bias + static_cast<uintptr_t>(phdrs[j].p_vaddr);
          const uintptr_t other_end = other_begin + static_cast<uintptr_t>(phdrs[j].p_memsz);
          if (other_begin < seg_end && other_end > seg_end) gap_limit = seg_end;
          if (other_begin >= seg_end && other_begin < gap_limit) {
            gap_limit = other_begin;
          }
        }
#if defined(__x86_64__) || defined(__i386__)
        const uintptr_t gap_begin = std::max(seg_end, min_addr);
#else
        const uintptr_t gap_begin = (seg_end + 15U) & ~uintptr_t{15U};
#endif
        if (gap_limit <= gap_begin || gap_limit - gap_begin < slot_size) continue;
        const uintptr_t page_base = page_end - page_size;
        if (gap_begin < page_base) continue;
        const size_t slots = std::min((gap_limit - gap_begin) / slot_size, max_slots_per_page);
        if (slots == 0U) continue;
#if defined(__x86_64__) || defined(__i386__)
        const uintptr_t cand_end = gap_limit;
#else
        const uintptr_t cand_end = gap_begin + (slots * slot_size);
#endif
        if (cand_end <= min_addr || gap_begin > max_addr) continue;
        bounds_detail::ParsedVma vma{};
        if (!bounds_detail::query_covering_vma(page_base, &vma) || !vma.is_private ||
            vma.is_deleted || (vma.prot & (PROT_READ | PROT_EXEC)) != (PROT_READ | PROT_EXEC) ||
            page_base < vma.begin || page_end > vma.end) {
          continue;
        }
        const uint64_t page_file_off = vma.offset + static_cast<uint64_t>(page_base - vma.begin);
#if defined(__x86_64__) || defined(__i386__)
        // Byte-granular placements need independent receipts: a grid rooted at
        // the first candidate would hide other rel8-reachable or unaligned runs.
        const size_t candidates = static_cast<size_t>(gap_limit - gap_begin - slot_size) + 1U;
        for (size_t s = 0; s != candidates; ++s) {
          const uintptr_t slot_addr = gap_begin + s;
#else
        for (size_t s = 0; s != slots; ++s) {
          const uintptr_t slot_addr = gap_begin + (s * slot_size);
#endif
          if (slot_addr < min_addr || slot_addr > max_addr || !accept_fn(slot_addr, accept_ctx)) {
            continue;
          }
          if (borrowed_region_registry().overlaps(slot_addr, slot_addr + slot_size)) continue;
          const uintptr_t dist =
              slot_addr < preferred ? preferred - slot_addr : slot_addr - preferred;
          if (dist < best.dist && verify_gap_padding(slot_addr, slot_size)) {
            best = {
#if defined(__x86_64__) || defined(__i386__)
                slot_addr,
                page_base,
                1U,
#else
                gap_begin,
                page_base,
                slots,
#endif
                instance_token,
                inode != 0ULL ? inode : vma.inode,
                page_file_off,
                inode != 0ULL ? dev_maj : vma.dev_major,
                inode != 0ULL ? dev_min : vma.dev_minor,
                img_lo,
                img_hi,
                dist,
                immortal_dso && !covers_preferred};
          }
        }
      }
    });
  };

  if (have_view && (target_view.flags & YUKIIHOOK_C_IMAGE_FLAG_CLOSING) == 0U &&
      target_view.program_headers != nullptr) {
    consider_phdrs(target_view.load_bias,
                   static_cast<const ElfW(Phdr)*>(target_view.program_headers),
                   target_view.program_header_count, target_view.instance_token,
                   have_vma ? target_vma.inode : 0ULL, have_vma ? target_vma.dev_major : 0U,
                   have_vma ? target_vma.dev_minor : 0U, false);
  }

  if (allow_dl_iterate) {
    struct DlGapCtx {
      decltype(consider_phdrs)* fn;
      uintptr_t min_addr;
      uintptr_t max_addr;
      uintptr_t preferred;
      size_t page_size;
    } dctx{&consider_phdrs, min_addr, max_addr, preferred, page_size};
    (void)system_phdr::iterate(
        [](struct dl_phdr_info* info, size_t, void* raw) -> int {
          if (info == nullptr || info->dlpi_phdr == nullptr || info->dlpi_phnum == 0U ||
              info->dlpi_phnum > 64U) {
            return 0;
          }
          auto* c = static_cast<DlGapCtx*>(raw);
          const uintptr_t lb = static_cast<uintptr_t>(info->dlpi_addr);
          bool near_window = false;
          bool covers_pref = false;
          for (size_t i = 0; i != info->dlpi_phnum; ++i) {
            if (info->dlpi_phdr[i].p_type != PT_LOAD || info->dlpi_phdr[i].p_memsz == 0U) continue;
            const uintptr_t sb = lb + static_cast<uintptr_t>(info->dlpi_phdr[i].p_vaddr);
            const uintptr_t se = sb + static_cast<uintptr_t>(info->dlpi_phdr[i].p_memsz);
            if (c->preferred >= sb && c->preferred < se) covers_pref = true;
            if (se <= UINTPTR_MAX - (c->page_size - 1U) &&
                ((se + c->page_size - 1U) & ~(c->page_size - 1U)) > c->min_addr &&
                sb <= c->max_addr)
              near_window = true;
          }
          if (!near_window) return 0;
          const bool immortal =
              !covers_pref &&
              is_immortal_system_elf(info->dlpi_name, lb, info->dlpi_phdr, info->dlpi_phnum);
          if (!covers_pref && !immortal) return 0;
          (*c->fn)(lb, info->dlpi_phdr, info->dlpi_phnum, 0U, 0ULL, 0U, 0U, immortal);
          return 0;
        },
        &dctx);
  }

#if defined(__linux__)
  if (best.gap_begin == 0U) {
    bounds_detail::RawProcReader reader("/proc/self/maps");
    if (reader.valid()) {
      char line[1024];
      bounds_detail::ParsedVma vma{};
      while (reader.next_line(line, sizeof(line))) {
        if (!bounds_detail::parse_maps_full_line(line, &vma)) continue;
        if ((vma.prot & PROT_READ) == 0 || vma.inode == 0ULL || vma.offset != 0ULL) continue;
        const bool same_target_file =
            have_vma && target_vma.inode != 0ULL && vma.inode == target_vma.inode &&
            vma.dev_major == target_vma.dev_major && vma.dev_minor == target_vma.dev_minor;
        const bool cand_immortal_path = !same_target_file && is_trusted_system_path(vma.path);
        if (!same_target_file && !cand_immortal_path) continue;
        uintptr_t load_bias = 0;
        const ElfW(Phdr)* phdrs = nullptr;
        size_t phnum = 0;
        bool valid_eh = false;
        (void)sig_guard::guarded_run([&]() noexcept {
          if (vma.end - vma.begin < sizeof(ElfW(Ehdr))) return;
          const auto* eh = reinterpret_cast<const ElfW(Ehdr)*>(vma.begin);

          if (!elf_detail::is_native_header(*eh) || eh->e_phentsize != sizeof(ElfW(Phdr)) ||
              eh->e_phnum == 0U || eh->e_phnum > 64U) {
            return;
          }
          const size_t ph_bytes = static_cast<size_t>(eh->e_phnum) * sizeof(ElfW(Phdr));
          if (eh->e_phoff > vma.end - vma.begin || ph_bytes > (vma.end - vma.begin) - eh->e_phoff) {
            return;
          }
          phdrs = reinterpret_cast<const ElfW(Phdr)*>(vma.begin + eh->e_phoff);
          phnum = eh->e_phnum;
          uintptr_t min_v = UINTPTR_MAX;
          for (size_t i = 0; i != phnum; ++i) {
            if (phdrs[i].p_type == PT_LOAD && phdrs[i].p_vaddr < min_v) {
              min_v = static_cast<uintptr_t>(phdrs[i].p_vaddr);
            }
          }
          if (min_v != UINTPTR_MAX) {
            const uintptr_t aligned_min_v = min_v & ~(page_size - 1U);
            if (vma.begin >= aligned_min_v) {
              load_bias = vma.begin - aligned_min_v;
              valid_eh = true;
            }
          }
        });
        if (!valid_eh) continue;
        const bool immortal =
            !same_target_file && is_immortal_system_elf(vma.path, load_bias, phdrs, phnum);
        if (!same_target_file && !immortal) continue;
        consider_phdrs(load_bias, phdrs, phnum,
                       (same_target_file && have_view) ? target_view.instance_token : 0U, vma.inode,
                       vma.dev_major, vma.dev_minor, immortal);
      }
    }
  }
#endif

  return best;
}

struct DeadInitCaveCandidate {
  uintptr_t cave_begin = 0;
  uintptr_t cave_end = 0;
  uintptr_t page_base = 0;
  size_t slot_count = 0;
  uint64_t inode = 0;
  uint64_t vma_offset = 0;
  uint32_t dev_major = 0;
  uint32_t dev_minor = 0;
  uintptr_t img_lo = 0;
  uintptr_t img_hi = 0;
  uintptr_t exec_lo = 0;
  uintptr_t exec_hi = 0;
  uintptr_t sym_lo = 0;
  uintptr_t sym_hi = 0;
  uintptr_t dist = UINTPTR_MAX;
  DeadInitKind kind = DeadInitKind::kNone;
  bool intel_refs_proven = false;
};

[[nodiscard]] __attribute__((noinline)) DeadInitCaveCandidate find_best_dead_init_cave_candidate(
    uintptr_t min_addr, uintptr_t max_addr, uintptr_t preferred, size_t page_size, size_t slot_size,
    size_t max_slots_per_page, SlotAcceptCallback accept_fn, void* accept_ctx) noexcept {
#if !YUKIIHOOK_ENABLE_SYMBOL_HOOK
  (void)min_addr;
  (void)max_addr;
  (void)preferred;
  (void)page_size;
  (void)slot_size;
  (void)max_slots_per_page;
  (void)accept_fn;
  (void)accept_ctx;
  return {};
#else
  DeadInitCaveCandidate best{};

  struct ScanCtx {
    uintptr_t min_addr;
    uintptr_t max_addr;
    uintptr_t preferred;
    size_t page_size;
    size_t slot_size;
    size_t max_slots_per_page;
    SlotAcceptCallback accept_fn;
    void* accept_ctx;
    DeadInitCaveCandidate* best;
  } sctx{min_addr,           max_addr,  preferred,  page_size, slot_size,
         max_slots_per_page, accept_fn, accept_ctx, &best};

  (void)system_phdr::iterate(
      [](struct dl_phdr_info* info, size_t, void* raw) -> int {
        if (info == nullptr || info->dlpi_phdr == nullptr || info->dlpi_phnum == 0U ||
            info->dlpi_phnum > 64U || info->dlpi_name == nullptr) {
          return 0;
        }
        auto* c = static_cast<ScanCtx*>(raw);
        const uintptr_t lb = static_cast<uintptr_t>(info->dlpi_addr);
        if (!is_immortal_system_elf(info->dlpi_name, lb, info->dlpi_phdr, info->dlpi_phnum)) {
          return 0;
        }
        uintptr_t img_lo = UINTPTR_MAX;
        uintptr_t img_hi = 0U;
        for (size_t i = 0; i != info->dlpi_phnum; ++i) {
          if (info->dlpi_phdr[i].p_type != PT_LOAD || info->dlpi_phdr[i].p_memsz == 0U) continue;
          const uintptr_t sb = lb + static_cast<uintptr_t>(info->dlpi_phdr[i].p_vaddr);
          const uintptr_t se = sb + static_cast<uintptr_t>(info->dlpi_phdr[i].p_memsz);
          if (sb < img_lo) img_lo = sb;
          if (se > img_hi) img_hi = se;
        }
        if (img_lo >= img_hi || img_hi <= c->min_addr || img_lo > c->max_addr) return 0;

        bounds_detail::ParsedVma fvma{};
        if (!bounds_detail::query_covering_vma(img_lo, &fvma) || fvma.inode == 0ULL) return 0;
        const bool exact_vma_start =
            fvma.begin == img_lo && strstr(info->dlpi_name, "!/") == nullptr;
        sym_cache::ScopedBlobRef blob_ref = sym_cache::acquire_cached_elf(
            info->dlpi_name, exact_vma_start ? fvma.offset : 0ULL, exact_vma_start, true,
            fvma.inode, fvma.dev_major, fvma.dev_minor);
        const sym_cache::CacheBlob* blob = blob_ref.get();
        if (blob == nullptr) return 0;

        const sym_cache::CachedSym* syms = blob->syms();
        const char* strtab = blob->strs();
        for (uint32_t i = 0U; i < blob->sym_count; ++i) {
          const sym_cache::CachedSym& sym = syms[i];
          if (ELF32_ST_TYPE(sym.info) != STT_FUNC || sym.size < c->slot_size + 32U ||
              sym.name_off >= blob->str_size) {
            continue;
          }
          const DeadInitKind kind = classify_dead_init_symbol(strtab + sym.name_off);
          if (kind == DeadInitKind::kNone) continue;
          const uintptr_t sym_lo =
              pool_code_address(sym.shndx == SHN_ABS ? static_cast<uintptr_t>(sym.value)
                                                     : (lb + static_cast<uintptr_t>(sym.value)));
          const uintptr_t sym_hi = sym_lo + static_cast<uintptr_t>(sym.size);
          if (sym_hi <= sym_lo || sym.size > UINTPTR_MAX ||
              (sym.shndx != SHN_ABS && sym.value > UINTPTR_MAX - lb))
            continue;
          if (c->preferred >= sym_lo && c->preferred < sym_hi) continue;
          uintptr_t exec_lo = 0U;
          uintptr_t exec_hi = 0U;
          for (size_t k = 0; k != info->dlpi_phnum; ++k) {
            if (info->dlpi_phdr[k].p_type != PT_LOAD ||
                (info->dlpi_phdr[k].p_flags & (PF_X | PF_R)) != (PF_X | PF_R)) {
              continue;
            }
            const uintptr_t sb = lb + static_cast<uintptr_t>(info->dlpi_phdr[k].p_vaddr);
            const uintptr_t se = sb + static_cast<uintptr_t>(info->dlpi_phdr[k].p_memsz);
            if (sym_lo >= sb && sym_hi <= se) {
              exec_lo = sb;
              exec_hi = se;
              break;
            }
          }
          if (exec_lo >= exec_hi) continue;
#if defined(__x86_64__) || defined(__i386__)
          const uintptr_t raw_begin = std::max(sym_lo + 16U, c->min_addr);
          const uintptr_t raw_end = sym_hi - 16U;
#else
          const uintptr_t raw_begin = (sym_lo + 16U + 15U) & ~uintptr_t{15U};
          const uintptr_t raw_end = (sym_hi - 16U) & ~uintptr_t{15U};
#endif
          if (raw_end <= raw_begin || raw_end - raw_begin < c->slot_size) continue;
          const uintptr_t page_base = raw_begin & ~(c->page_size - 1U);
          const uintptr_t page_end = page_base + c->page_size;
          const uintptr_t cave_end = raw_end < page_end ? raw_end : page_end;
          if (cave_end <= raw_begin || cave_end - raw_begin < c->slot_size) continue;
          const size_t slots =
              std::min((cave_end - raw_begin) / c->slot_size, c->max_slots_per_page);
          if (slots == 0U) continue;
          bounds_detail::ParsedVma cvma{};
          if (!bounds_detail::query_covering_vma(page_base, &cvma) || !cvma.is_private ||
              cvma.is_deleted || (cvma.prot & (PROT_READ | PROT_EXEC)) != (PROT_READ | PROT_EXEC) ||
              page_base < cvma.begin) {
            continue;
          }
          const uint64_t page_file_off =
              cvma.offset + static_cast<uint64_t>(page_base - cvma.begin);
#if defined(__x86_64__) || defined(__i386__)
          // Prove the complete candidate run once, rather than re-scanning the
          // image for every possible byte-aligned receipt within that run.
          if (!no_external_intel_image_refs(lb, info->dlpi_phdr, info->dlpi_phnum, *blob, sym_lo,
                                            sym_hi, raw_begin, cave_end))
            continue;
          const size_t candidates = static_cast<size_t>(cave_end - raw_begin - c->slot_size) + 1U;
          for (size_t s = 0U; s != candidates; ++s) {
            const uintptr_t cand = raw_begin + s;
#else
          for (size_t s = 0U; s != slots; ++s) {
            const uintptr_t cand = raw_begin + (s * c->slot_size);
#endif
            if (cand < c->min_addr || cand > c->max_addr || !c->accept_fn(cand, c->accept_ctx)) {
              continue;
            }
            if (borrowed_region_registry().overlaps(cand, cand + c->slot_size)) continue;
            const uintptr_t dist = cand < c->preferred ? c->preferred - cand : cand - c->preferred;
            if (dist < c->best->dist) {
#if defined(__x86_64__) || defined(__i386__)
              *c->best = {cand,
                          cand + c->slot_size,
                          page_base,
                          1U,
                          cvma.inode,
                          page_file_off,
                          cvma.dev_major,
                          cvma.dev_minor,
                          img_lo,
                          img_hi,
                          exec_lo,
                          exec_hi,
                          sym_lo,
                          sym_hi,
                          dist,
                          kind,
                          true};
#else
              *c->best = {raw_begin,  cave_end,      page_base,      slots,
                          cvma.inode, page_file_off, cvma.dev_major, cvma.dev_minor,
                          img_lo,     img_hi,        exec_lo,        exec_hi,
                          sym_lo,     sym_hi,        dist,           kind};
#endif
            }
          }
        }
        return 0;
      },
      &sctx);

  if (best.cave_begin == 0U || best.slot_count == 0U) return {};
  if (!dead_init_phase_completed(best.kind, best.img_lo, best.img_hi)) return {};
  if (any_thread_pc_in_range(best.sym_lo, best.sym_hi)) return {};
#if defined(__x86_64__) || defined(__i386__)
  if (!best.intel_refs_proven) return {};
#else
  if (!no_external_code_refs_to_cave(best.exec_lo, best.exec_hi, best.sym_lo, best.sym_hi,
                                     best.cave_begin, best.cave_end)) {
    return {};
  }
#endif
  return best;
#endif
}

}  // namespace

bool intel_buffer_has_external_ref_to_cave(arch::x86::Mode mode, const uint8_t* bytes, size_t size,
                                           uint64_t address, const IntelCodeRange* functions,
                                           size_t count, uint64_t sym_begin, uint64_t sym_end,
                                           uint64_t cave_begin, uint64_t cave_end) noexcept {
  using namespace arch::x86;
  constexpr size_t kMaxScanBytes = size_t{32U} * 1024U * 1024U;
  constexpr size_t kMaxFunctions = 65536U;
  const uint64_t mask = mode == Mode::kX64 ? UINT64_MAX : UINT32_MAX;
  if ((mode != Mode::kX64 && mode != Mode::kX86) || bytes == nullptr || size == 0U ||
      size > kMaxScanBytes || address > mask || size > mask - address || functions == nullptr ||
      count == 0U || count > kMaxFunctions || sym_begin >= sym_end || sym_end > mask ||
      cave_begin < sym_begin || cave_end > sym_end || cave_begin >= cave_end) {
    return true;
  }
  const uint64_t end = address + size;
  for (size_t i = 0U; i < count; ++i) {
    const auto& function = functions[i];
    if (function.begin < address || function.begin >= function.end || function.end > end)
      return true;
    if (i != 0U && function.begin < functions[i - 1U].end &&
        (function.begin != functions[i - 1U].begin || function.end != functions[i - 1U].end))
      return true;
  }
  const auto overlaps = [&](uint64_t target, uint64_t width) noexcept {
    return target < cave_end && (target > mask - width || target + width > cave_begin);
  };
  const auto padding = [&](uint64_t begin, uint64_t limit) noexcept {
    for (uint64_t pc = begin; pc < limit; ++pc) {
      if (!intel_padding_byte(bytes[static_cast<size_t>(pc - address)])) return false;
    }
    return true;
  };
  uint64_t cursor = address;
  size_t decode_budget = kMaxScanBytes;
  bool have_excluded_function = false;
  for (size_t i = 0; i < count; ++i) {
    const auto& function = functions[i];
    if (function.begin < address || function.begin >= function.end || function.end > end)
      return true;
    if (i != 0U && function.begin == functions[i - 1U].begin &&
        function.end == functions[i - 1U].end)
      continue;
    if (function.begin < cursor || !padding(cursor, function.begin)) return true;
    cursor = function.end;
    if (function.begin == sym_begin && function.end == sym_end) {
      have_excluded_function = true;
      continue;
    }
    if (function.begin < sym_end && sym_begin < function.end) return true;

    bool terminal = false;
    for (uint64_t pc = function.begin; pc < function.end;) {
      const auto* instruction = bytes + static_cast<size_t>(pc - address);
      DecodedInsn decoded{};
      if (decode_budget-- == 0U ||
          decode_one(mode, instruction, static_cast<size_t>(function.end - pc), pc, &decoded) !=
              Error::kNone ||
          decoded.length == 0U)
        return true;
      const bool legacy = decoded.encoding == Encoding::kLegacy;
      const bool ff = legacy && decoded.map == 0U && decoded.opcode == 0xffU;
      const uint8_t group =
          decoded.modrm_offset != 0U ? (instruction[decoded.modrm_offset] >> 3U) & 7U : 0U;
      // Unknown register/GOT targets cannot establish an absence of incoming
      // edges. The direct-edge check below never treats a pointer slot as a PC.
      if (ff && group >= 2U && group <= 5U) return true;
      const bool direct =
          decoded.relative_ip_size != 0U && !decoded.is_rip_relative &&
          (decoded.reference == Reference::kBranch || decoded.reference == Reference::kCall);
      if (direct) {
        if (overlaps(decoded.target, 1U)) return true;
        if (decoded.target >= address && decoded.target < end) {
          // Direct transfers within a function must land at real instruction
          // boundaries; cross-function transfers must use a declared entry.
          bool boundary = false;
          if (decoded.target >= function.begin && decoded.target < function.end) {
            uint64_t check = function.begin;
            while (check < decoded.target) {
              DecodedInsn prior{};
              if (decode_budget-- == 0U ||
                  decode_one(mode, bytes + static_cast<size_t>(check - address),
                             static_cast<size_t>(decoded.target - check), check,
                             &prior) != Error::kNone ||
                  prior.length == 0U)
                return true;
              check += prior.length;
            }
            boundary = check == decoded.target;
          } else {
            const auto* found = std::lower_bound(
                functions, functions + count, decoded.target,
                [](const IntelCodeRange& range, uint64_t target) { return range.begin < target; });
            boundary = found != functions + count && found->begin == decoded.target;
          }
          if (!boundary) return true;
        }
      }
      if (decoded.reference == Reference::kAddress && overlaps(decoded.target, 1U)) return true;
      const bool memory = decoded.modrm_offset != 0U && instruction[decoded.modrm_offset] < 0xc0U &&
                          !decoded.is_endbr;
      const bool moffs =
          legacy && decoded.map == 0U && decoded.opcode >= 0xa0U && decoded.opcode <= 0xa3U;
      const bool nop = legacy && decoded.map == 1U && decoded.opcode == 0x1fU;
      // Segmented moffs has no ModR/M. Its encoded offset cannot prove the
      // effective address without the executing thread's segment base.
      if ((memory || moffs) && !nop && decoded.reference == Reference::kNone) return true;
      if (decoded.reference == Reference::kMemory) {
        // Register bit indexes and architectural state saves have no bounded
        // access width here. Other decoded scalar/vector operands fit 128 B.
        if (legacy && decoded.map == 1U &&
            (decoded.opcode == 0xaeU || decoded.opcode == 0xc7U || decoded.opcode == 0xa3U ||
             decoded.opcode == 0xabU || decoded.opcode == 0xb3U || decoded.opcode == 0xbbU))
          return true;
        if (overlaps(decoded.target,
                     decoded.is_pointer_load ? (mode == Mode::kX64 ? 8U : 4U) : 128U))
          return true;
      }
      if (legacy && decoded.map == 0U &&
          ((decoded.opcode >= 0xa4U && decoded.opcode <= 0xa7U) ||
           (decoded.opcode >= 0xaaU && decoded.opcode <= 0xafU) || decoded.opcode == 0xd7U))
        return true;  // Implicit string/XLAT operands have no static address.
      if (!direct && decoded.imm_size >= 4U) {
        uint64_t immediate = 0U;
        for (size_t j = 0U; j < decoded.imm_size; ++j)
          immediate |= uint64_t{instruction[decoded.imm_offset + j]} << (j * 8U);
        if (overlaps(immediate, 128U)) return true;
        if (mode == Mode::kX64 && decoded.imm_size == 4U &&
            (immediate & UINT64_C(0x80000000)) != 0U &&
            overlaps(immediate | UINT64_C(0xffffffff00000000), 128U))
          return true;
      }
      terminal =
          decoded.is_ret ||
          (direct && decoded.map == 0U && (decoded.opcode == 0xe9U || decoded.opcode == 0xebU)) ||
          (legacy && decoded.map == 1U && decoded.opcode == 0x0bU) ||
          (legacy && decoded.map == 0U && decoded.opcode == 0xccU);
      pc += decoded.length;
    }
    if (!terminal) return true;  // No fallthrough into an unowned padding range.
  }
  if (sym_begin < end && address < sym_end && !have_excluded_function) return true;
  return !padding(cursor, end);
}

uint64_t monotonic_ns() { return raw_sys::sys_clock_monotonic_ns(); }

bool raw_mprotect(void* addr, size_t size, int prot) {
  return raw_sys::sys_mprotect(addr, size, prot);
}

ReclaimPolicyState& reclaim_policy_state() noexcept {
  static ReclaimPolicyState state;
  return state;
}

uint32_t current_reclaim_mode() noexcept {
  return reclaim_policy_state().mode.load(std::memory_order_acquire);
}

uint64_t current_reclaim_grace_ns() noexcept {
  const uint64_t ns = reclaim_policy_state().grace_ns.load(std::memory_order_acquire);
  if (ns == 0U) return ReclaimPolicyState::kDefaultGraceNs;
  return ns == UINT64_MAX ? (UINT64_MAX - uint64_t{1}) : ns;
}

uint64_t ready_ns_after(uint64_t grace_ns) noexcept {
  if (grace_ns == UINT64_MAX) return UINT64_MAX;
  const uint64_t now = monotonic_ns();
  constexpr uint64_t kMaxTimed = UINT64_MAX - uint64_t{1};
  return grace_ns >= kMaxTimed - now ? kMaxTimed : (now + grace_ns);
}

void ScopedAsyncSignalMask::engage() noexcept {
  if (active) return;
#if defined(__linux__) && \
    (defined(__aarch64__) || defined(__arm__) || defined(__x86_64__) || defined(__i386__))
  constexpr uint64_t kUnblockedFaults =
      (uint64_t{1} << (SIGSEGV - 1)) | (uint64_t{1} << (SIGBUS - 1)) |
      (uint64_t{1} << (SIGILL - 1)) | (uint64_t{1} << (SIGFPE - 1)) |
      (uint64_t{1} << (SIGTRAP - 1)) | (uint64_t{1} << (SIGABRT - 1))
#ifdef SIGSYS
      | (uint64_t{1} << (SIGSYS - 1))
#endif
      ;
  const uint64_t mask = ~kUnblockedFaults;
  if (!raw_sys::is_syscall_error(raw_sys::raw_call6(
          __NR_rt_sigprocmask, 0U /* SIG_BLOCK */, reinterpret_cast<uintptr_t>(&mask),
          reinterpret_cast<uintptr_t>(&saved_kset), sizeof(uint64_t)))) {
    active = true;
  }
#else
  sigset_t mask{};
  sigfillset(&mask);
  sigdelset(&mask, SIGSEGV);
  sigdelset(&mask, SIGBUS);
  sigdelset(&mask, SIGILL);
  sigdelset(&mask, SIGFPE);
  sigdelset(&mask, SIGTRAP);
  sigdelset(&mask, SIGABRT);
#ifdef SIGSYS
  sigdelset(&mask, SIGSYS);
#endif
  if (sigprocmask(SIG_BLOCK, &mask, &saved) == 0) active = true;
#endif
}

void ScopedAsyncSignalMask::restore() noexcept {
  if (!active) return;
  active = false;
#if defined(__linux__) && \
    (defined(__aarch64__) || defined(__arm__) || defined(__x86_64__) || defined(__i386__))
  (void)raw_sys::raw_call6(__NR_rt_sigprocmask, 2U /* SIG_SETMASK */,
                           reinterpret_cast<uintptr_t>(&saved_kset), 0U, sizeof(uint64_t));
#else
  (void)sigprocmask(SIG_SETMASK, &saved, nullptr);
#endif
}

bool is_immortal_system_elf(const char* path, uintptr_t load_bias, const ElfW(Phdr) * phdrs,
                            size_t phnum) noexcept {
  if (!is_trusted_system_path(path)) return false;
  if (is_core_immortal_basename(path)) return true;
  if (phdrs == nullptr || phnum == 0U || phnum > 64U) return false;
  bool nodelete = false;
  (void)sig_guard::guarded_run([&]() noexcept {
    constexpr size_t kMaxSegs = 32U;
    bounds_detail::VmaRange segs[kMaxSegs]{};
    size_t seg_count = 0U;
    const ElfW(Phdr)* dyn_ph = nullptr;
    for (size_t i = 0U; i != phnum; ++i) {
      if (phdrs[i].p_type == PT_LOAD && phdrs[i].p_memsz != 0U && (phdrs[i].p_flags & PF_R) != 0U &&
          seg_count < kMaxSegs) {
        const uintptr_t sb = load_bias + static_cast<uintptr_t>(phdrs[i].p_vaddr);
        const uintptr_t se = sb + static_cast<uintptr_t>(phdrs[i].p_memsz);
        if (sb < se) segs[seg_count++] = {sb, se};
      } else if (phdrs[i].p_type == PT_DYNAMIC) {
        dyn_ph = &phdrs[i];
      }
    }
    if (dyn_ph == nullptr || dyn_ph->p_memsz == 0U) return;
    const uintptr_t dyn_addr = load_bias + static_cast<uintptr_t>(dyn_ph->p_vaddr);
    const size_t dyn_bytes = static_cast<size_t>(dyn_ph->p_memsz);
    if (!bounds_detail::ptr_in_vmas(segs, seg_count, dyn_addr, dyn_bytes)) return;
    const auto* dyn = reinterpret_cast<const ElfW(Dyn)*>(dyn_addr);
    const size_t count = dyn_bytes / sizeof(ElfW(Dyn));
    for (size_t i = 0U; i != count && dyn[i].d_tag != DT_NULL; ++i) {
      if (dyn[i].d_tag == DT_FLAGS_1 &&
          (static_cast<uint64_t>(dyn[i].d_un.d_val) & DF_1_NODELETE) != 0ULL) {
        nodelete = true;
        break;
      }
    }
  });
  return nodelete;
}

DeadInitKind classify_dead_init_symbol(const char* name) noexcept {
  if (name == nullptr || name[0] == '\0') return DeadInitKind::kNone;
  if (strchr(name, '.') != nullptr) return DeadInitKind::kNone;
  if (strcmp(name, "__dl___linker_init") == 0 ||
      strncmp(name, "__dl__ZL29__linker_init_post_relocation", 37U) == 0) {
    return DeadInitKind::kLinkerBootstrap;
  }
  if ((strncmp(name, "_ZN3art7Runtime4InitE", 21U) == 0 && name[21] != '\0') ||
      (strncmp(name, "_ZN7android14AndroidRuntime7startVmE", 36U) == 0 && name[36] != '\0')) {
    return DeadInitKind::kAndroidVmInit;
  }
  return DeadInitKind::kNone;
}

bool page_contains_patcher_code(uintptr_t page_base, size_t page_size,
                                uintptr_t caller_ret_pc) noexcept {
#if defined(__linux__) && \
    (defined(__arm__) || defined(__aarch64__) || defined(__x86_64__) || defined(__i386__))
  const uintptr_t sys_pc = reinterpret_cast<uintptr_t>(raw_sys::raw_call6);
#else
  const uintptr_t sys_pc = reinterpret_cast<uintptr_t>(mprotect);
#endif
  const uintptr_t self_pc = reinterpret_cast<uintptr_t>(&page_contains_patcher_code);
  const uintptr_t sig_pc = reinterpret_cast<uintptr_t>(&sig_guard::detail::probe_signal_handler);
  if (addr_in_page_span(caller_ret_pc, page_base, page_size) ||
      addr_in_page_span(sys_pc, page_base, page_size) ||
      addr_in_page_span(self_pc, page_base, page_size) ||
      addr_in_page_span(sig_pc, page_base, page_size)) {
    return true;
  }
  bounds_detail::ParsedVma vma{};
  if (bounds_detail::query_covering_vma(page_base, &vma)) {
    const uintptr_t s_raw = pool_code_address(self_pc);
    const uintptr_t r_raw = pool_code_address(sys_pc);
    const uintptr_t c_raw = pool_code_address(caller_ret_pc);
    const uintptr_t h_raw = pool_code_address(sig_pc);
    if ((s_raw >= vma.begin && s_raw < vma.end) || (r_raw >= vma.begin && r_raw < vma.end) ||
        (c_raw >= vma.begin && c_raw < vma.end) || (h_raw >= vma.begin && h_raw < vma.end)) {
      return true;
    }
  }
  return false;
}

__attribute__((noinline)) bool current_stack_references_inverted_range(uintptr_t inv_lo,
                                                                       uintptr_t inv_hi,
                                                                       uintptr_t min_fp) noexcept {
  if ((~inv_lo) >= (~inv_hi)) return false;
  uintptr_t sp =
      reinterpret_cast<uintptr_t>(__builtin_frame_address(0)) & ~(sizeof(uintptr_t) - 1U);
  if (sp == 0U) {
    volatile uintptr_t anchor = 0U;
    sp = reinterpret_cast<uintptr_t>(&anchor) & ~(sizeof(uintptr_t) - 1U);
  }
  bounds_detail::ParsedVma vma{};
  if (!bounds_detail::query_covering_vma(sp, &vma)) return true;
  const uintptr_t vma_hi = raw_sys::clamp_stack_vma_end(vma.begin, vma.end, sp);
  if (min_fp > sp && min_fp < vma_hi) {
    sp = min_fp & ~(sizeof(uintptr_t) - 1U);
  }
  constexpr size_t kMaxStackScanBytes = 2097152U;
  const uintptr_t end = (vma_hi - sp > kMaxStackScanBytes) ? (sp + kMaxStackScanBytes) : vma_hi;
  bool found = false;
  raw_sys::ScopedMteTagCheckOverride mte_tco;
  const bool ok = sig_guard::guarded_run([sp, end, inv_lo, inv_hi, &found]() noexcept {
    for (uintptr_t p = sp; p + sizeof(uintptr_t) <= end; p += sizeof(uintptr_t)) {
      const uintptr_t w = raw_sys::raw_load_untagged_uptr(p);
      const uintptr_t code = pool_code_address(w);
      if (code >= (~inv_lo) && code < (~inv_hi)) {
        found = true;
        return;
      }
    }
  });
  return !ok || found;
}

__attribute__((noinline)) bool any_stack_references_inverted_range(uintptr_t inv_lo,
                                                                   uintptr_t inv_hi,
                                                                   uintptr_t min_fp) noexcept {
  const uintptr_t fp =
      min_fp != 0U ? min_fp : reinterpret_cast<uintptr_t>(__builtin_frame_address(0));
  return current_stack_references_inverted_range(inv_lo, inv_hi, fp) ||
         peer_stacks_reference_inverted_range(inv_lo, inv_hi);
}

bool arm32_buffer_has_external_ref_to_cave(const uint8_t* seg_bytes, size_t seg_len,
                                           uint32_t seg_lo, uint32_t sym_lo, uint32_t sym_hi,
                                           uint32_t cave_begin, uint32_t cave_end) noexcept {
  if (seg_bytes == nullptr || seg_len < 2U || cave_begin >= cave_end) return true;
  auto overlaps_cave = [&](uint32_t target, uint32_t width) noexcept -> bool {
    if (width == 0U) {
      const uint32_t addr = target & ~uint32_t{1U};
      return addr >= cave_begin && addr < cave_end;
    }
    const uint32_t end = (target <= UINT32_MAX - width) ? (target + width) : UINT32_MAX;
    return target < cave_end && end > cave_begin;
  };

  for (size_t off = (seg_lo & 1U) != 0U ? 1U : 0U; off + 2U <= seg_len; off += 2U) {
    const uint32_t pc = seg_lo + static_cast<uint32_t>(off);
    if (pc >= sym_lo && pc < sym_hi) continue;

    uint16_t hw1 = 0U;
    memcpy(&hw1, seg_bytes + off, sizeof(hw1));
    arm32::Instruction insn{};
    if (arm32::detail::decode_t16(hw1, pc, &insn) == arm32::Error::None) {
      switch (insn.kind) {
        case arm32::Kind::ThumbBranch16Cond:
        case arm32::Kind::ThumbBranch16:
        case arm32::Kind::ThumbCbz:
        case arm32::Kind::ThumbAdr16:
          if (overlaps_cave(insn.target, 0U)) return true;
          break;
        case arm32::Kind::ThumbLdrLit16:
          if (overlaps_cave(insn.target, insn.access_width != 0U ? insn.access_width : 4U)) {
            return true;
          }
          break;
        default:
          break;
      }
    }

    if (off + 4U <= seg_len) {
      if (arm32::thumb_is_32bit(hw1)) {
        uint16_t hw2 = 0U;
        memcpy(&hw2, seg_bytes + off + 2U, sizeof(hw2));
        if (arm32::detail::decode_t32(hw1, hw2, pc, &insn) == arm32::Error::None) {
          switch (insn.kind) {
            case arm32::Kind::ThumbBranch32Cond:
            case arm32::Kind::ThumbBranch32:
            case arm32::Kind::ThumbBl32:
            case arm32::Kind::ThumbBlx32:
            case arm32::Kind::ThumbAdr32:
            case arm32::Kind::ThumbPldPliLit32:
              if (overlaps_cave(insn.target, 0U)) return true;
              break;
            case arm32::Kind::ThumbLiteral32:
            case arm32::Kind::ThumbVldrLit32:
              if (overlaps_cave(insn.target, insn.access_width != 0U ? insn.access_width : 4U)) {
                return true;
              }
              break;
            default:
              break;
          }
        }
      }

      if ((pc & 3U) == 0U) {
        uint32_t w = 0U;
        memcpy(&w, seg_bytes + off, sizeof(w));
        if ((w & 0xfe7ff000U) == 0xf45ff000U) {
          const uint32_t base = pc + 8U;
          const uint32_t imm = w & 0xfffU;
          const uint32_t dst = (w & 0x00800000U) != 0U ? (base + imm) : (base - imm);
          if (overlaps_cave(dst, 0U)) return true;
        }
        if (arm32::detail::decode_a32(w, pc, &insn) == arm32::Error::None) {
          switch (insn.kind) {
            case arm32::Kind::ArmBranch:
            case arm32::Kind::ArmCall:
            case arm32::Kind::ArmBlxImm:
            case arm32::Kind::ArmAdr:
              if (overlaps_cave(insn.target, 0U)) return true;
              break;
            case arm32::Kind::ArmLiteral:
            case arm32::Kind::ArmVldrLit:
              if (overlaps_cave(insn.target, insn.access_width != 0U ? insn.access_width : 4U)) {
                return true;
              }
              break;
            default:
              break;
          }
        }
      }
    }
  }
  return false;
}

struct BorrowedRegionRegistry::Chunk {
  static constexpr size_t kCap = 128U;
  Span spans[kCap]{};
  Chunk* next = nullptr;
};

bool BorrowedRegionRegistry::overlaps(uintptr_t begin, uintptr_t end) noexcept {
  if (begin >= end) return true;
  arena::LockGuard<arena::InternalMutex> lock(mutex_);
  return overlaps_locked(begin, end);
}

bool BorrowedRegionRegistry::try_claim(uintptr_t begin, uintptr_t end) noexcept {
  if (begin >= end) return false;
  arena::LockGuard<arena::InternalMutex> lock(mutex_);
  if (overlaps_locked(begin, end)) return false;
  for (size_t i = 0U; i != kInlineCap; ++i) {
    if (inline_spans_[i].begin == inline_spans_[i].end) {
      inline_spans_[i] = {begin, end, false};
      return true;
    }
  }
  for (Chunk* c = head_; c != nullptr; c = c->next) {
    for (size_t i = 0U; i != Chunk::kCap; ++i) {
      if (c->spans[i].begin == c->spans[i].end) {
        c->spans[i] = {begin, end, false};
        return true;
      }
    }
  }
  auto* extra = arena::alloc_obj<Chunk>();
  if (extra == nullptr) return false;
  extra->spans[0] = {begin, end, false};
  extra->next = head_;
  head_ = extra;
  return true;
}

void BorrowedRegionRegistry::set_claim_bypassed(uintptr_t begin, uintptr_t end,
                                                bool bypassed) noexcept {
  if (begin >= end) return;
  arena::LockGuard<arena::InternalMutex> lock(mutex_);
  for (size_t i = 0U; i != kInlineCap; ++i) {
    if (inline_spans_[i].begin == begin && inline_spans_[i].end == end) {
      inline_spans_[i].bypassed = bypassed;
      return;
    }
  }
  for (Chunk* c = head_; c != nullptr; c = c->next) {
    for (size_t i = 0U; i != Chunk::kCap; ++i) {
      if (c->spans[i].begin == begin && c->spans[i].end == end) {
        c->spans[i].bypassed = bypassed;
        if (bypassed) {
          arena::mark_bypassed_pinned(c);
        } else {
          unmark_chunk_if_no_bypassed_locked(c);
        }
        return;
      }
    }
  }
}

void BorrowedRegionRegistry::release_claim(uintptr_t begin, uintptr_t end) noexcept {
  if (begin >= end) return;
  arena::LockGuard<arena::InternalMutex> lock(mutex_);
  for (size_t i = 0U; i != kInlineCap; ++i) {
    if (inline_spans_[i].begin == begin && inline_spans_[i].end == end) {
      inline_spans_[i] = {};
      return;
    }
  }
  for (Chunk* c = head_; c != nullptr; c = c->next) {
    for (size_t i = 0U; i != Chunk::kCap; ++i) {
      if (c->spans[i].begin == begin && c->spans[i].end == end) {
        const bool was_bypassed = c->spans[i].bypassed;
        c->spans[i] = {};
        if (was_bypassed) unmark_chunk_if_no_bypassed_locked(c);
        prune_empty_chunks_locked();
        return;
      }
    }
  }
}

void BorrowedRegionRegistry::release_in_range(uintptr_t start, uintptr_t end) noexcept {
  if (start >= end) return;
  arena::LockGuard<arena::InternalMutex> lock(mutex_);
  for (size_t i = 0U; i != kInlineCap; ++i) {
    if (inline_spans_[i].begin != inline_spans_[i].end && inline_spans_[i].begin < end &&
        start < inline_spans_[i].end) {
      inline_spans_[i] = {};
    }
  }
  for (Chunk* c = head_; c != nullptr; c = c->next) {
    bool cleared_bypassed = false;
    for (size_t i = 0U; i != Chunk::kCap; ++i) {
      if (c->spans[i].begin != c->spans[i].end && c->spans[i].begin < end &&
          start < c->spans[i].end) {
        if (c->spans[i].bypassed) cleared_bypassed = true;
        c->spans[i] = {};
      }
    }
    if (cleared_bypassed) unmark_chunk_if_no_bypassed_locked(c);
  }
  prune_empty_chunks_locked();
}

bool BorrowedRegionRegistry::idle() noexcept {
  arena::LockGuard<arena::InternalMutex> lock(mutex_);
  for (size_t i = 0U; i != kInlineCap; ++i) {
    if (inline_spans_[i].begin != inline_spans_[i].end && !inline_spans_[i].bypassed) {
      return false;
    }
  }
  for (Chunk* c = head_; c != nullptr; c = c->next) {
    for (size_t i = 0U; i != Chunk::kCap; ++i) {
      if (c->spans[i].begin != c->spans[i].end && !c->spans[i].bypassed) return false;
    }
  }
  return true;
}

bool BorrowedRegionRegistry::strictly_empty() noexcept {
  arena::LockGuard<arena::InternalMutex> lock(mutex_);
  prune_empty_chunks_locked();
  if (head_ != nullptr) return false;
  for (size_t i = 0U; i != kInlineCap; ++i) {
    if (inline_spans_[i].begin != inline_spans_[i].end) return false;
  }
  return true;
}

bool BorrowedRegionRegistry::overlaps_locked(uintptr_t begin, uintptr_t end) const noexcept {
  for (size_t i = 0U; i != kInlineCap; ++i) {
    if (inline_spans_[i].begin != inline_spans_[i].end && begin < inline_spans_[i].end &&
        inline_spans_[i].begin < end) {
      return true;
    }
  }
  for (const Chunk* c = head_; c != nullptr; c = c->next) {
    for (size_t i = 0U; i != Chunk::kCap; ++i) {
      if (c->spans[i].begin != c->spans[i].end && begin < c->spans[i].end &&
          c->spans[i].begin < end) {
        return true;
      }
    }
  }
  return false;
}

void BorrowedRegionRegistry::unmark_chunk_if_no_bypassed_locked(Chunk* c) noexcept {
  for (size_t i = 0U; i != Chunk::kCap; ++i) {
    if (c->spans[i].begin != c->spans[i].end && c->spans[i].bypassed) return;
  }
  arena::unmark_bypassed_pinned(c);
}

void BorrowedRegionRegistry::prune_empty_chunks_locked() noexcept {
  Chunk* prev = nullptr;
  Chunk* cur = head_;
  while (cur != nullptr) {
    bool any = false;
    for (size_t i = 0U; i != Chunk::kCap; ++i) {
      if (cur->spans[i].begin != cur->spans[i].end) {
        any = true;
        break;
      }
    }
    Chunk* next = cur->next;
    if (!any) {
      if (prev != nullptr)
        prev->next = next;
      else
        head_ = next;
      arena::free_obj(cur);
    } else {
      prev = cur;
    }
    cur = next;
  }
}

void BorrowedRegionRegistry::sanitize_after_fork_child() noexcept { mutex_.reset_after_fork(); }

BorrowedRegionRegistry& borrowed_region_registry() noexcept {
  static BorrowedRegionRegistry instance;
  return instance;
}

}  // namespace alloc_detail

namespace pool_detail {

struct alignas(PoolPage) DynPageSegment {
  DynPageSegment* next = nullptr;
  size_t page_cap = 0U;

  [[nodiscard]] PoolPage* pages() noexcept { return reinterpret_cast<PoolPage*>(this + 1); }
  [[nodiscard]] const PoolPage* pages() const noexcept {
    return reinterpret_cast<const PoolPage*>(this + 1);
  }
};

struct RetiredChunk {
  static constexpr size_t kCap = 128U;
  RetiredSlot items[kCap]{};
  size_t count = 0U;
  RetiredChunk* next = nullptr;
};

}  // namespace pool_detail

RawExecSlot::RawExecSlot(RawExecSlot&& other) noexcept
    : pool_(other.pool_),
      cfg_(other.cfg_),
      addr_(other.addr_),
      page_base_(other.page_base_),
      write_base_(other.write_base_),
      page_size_(other.page_size_),
      generation_(other.generation_),
      exec_prot_(other.exec_prot_),
      pooled_(other.pooled_),
      fresh_page_(other.fresh_page_),
      elf_gap_(other.elf_gap_) {
  other.clear_fields();
}

RawExecSlot& RawExecSlot::operator=(RawExecSlot&& other) noexcept {
  if (this != &other) {
    reset();
    pool_ = other.pool_;
    cfg_ = other.cfg_;
    addr_ = other.addr_;
    page_base_ = other.page_base_;
    write_base_ = other.write_base_;
    page_size_ = other.page_size_;
    generation_ = other.generation_;
    exec_prot_ = other.exec_prot_;
    pooled_ = other.pooled_;
    fresh_page_ = other.fresh_page_;
    elf_gap_ = other.elf_gap_;
    other.clear_fields();
  }
  return *this;
}

void* RawExecSlot::release(bool* pooled_out, uint64_t* gen_out) noexcept {
  if (pooled_out != nullptr) *pooled_out = pooled_;
  if (gen_out != nullptr) *gen_out = generation_;
  void* result = addr_;
  clear_fields();
  return result;
}

void RawExecSlot::clear_fields() noexcept {
  pool_ = nullptr;
  cfg_ = nullptr;
  addr_ = nullptr;
  page_base_ = nullptr;
  write_base_ = nullptr;
  page_size_ = 0;
  generation_ = 0;
  exec_prot_ = 0;
  pooled_ = false;
  fresh_page_ = false;
  elf_gap_ = false;
}

void RawExecSlot::reset() {
  if (addr_ != nullptr) {
    if (pool_ != nullptr && cfg_ != nullptr) {
      pool_->release_slot_expected(*static_cast<const SlotPoolCore::Config*>(cfg_), addr_, pooled_,
                                   generation_);
    } else if (!elf_gap_ && page_base_ != nullptr && page_size_ != 0) {
      (void)raw_sys::sys_munmap(page_base_, page_size_);
      if (write_base_ != nullptr) (void)raw_sys::sys_munmap(write_base_, page_size_);
    }
  }
  clear_fields();
}

struct SlotPoolCore::ScopedPoolLocks {
  SlotPoolCore* pool = nullptr;
  bool holds_patch_lock = false;
  explicit ScopedPoolLocks(SlotPoolCore* p) noexcept : pool(p) {
    holds_patch_lock = pool->needs_patch_lock_.load(std::memory_order_acquire);
    if (holds_patch_lock) detail::acquire_userspace_patch_lock();
    pool->mutex_.lock();
    if (!holds_patch_lock && pool->needs_patch_lock_.load(std::memory_order_acquire)) {
      pool->mutex_.unlock();
      detail::acquire_userspace_patch_lock();
      holds_patch_lock = true;
      pool->mutex_.lock();
    }
  }
  ScopedPoolLocks(const ScopedPoolLocks&) = delete;
  ScopedPoolLocks& operator=(const ScopedPoolLocks&) = delete;
  ~ScopedPoolLocks() {
    pool->mutex_.unlock();
    if (holds_patch_lock) detail::release_userspace_patch_lock();
  }
};

struct SlotPoolCore::SegmentCursor {
  pool_detail::PoolPage* pages = nullptr;
  size_t count = 0U;
  pool_detail::DynPageSegment* dyn_seg = nullptr;
  pool_detail::DynPageSegment* next_dyn = nullptr;
  bool done = false;

  void advance() noexcept {
    if (next_dyn == nullptr) {
      done = true;
      return;
    }
    dyn_seg = next_dyn;
    pages = dyn_seg->pages();
    count = dyn_seg->page_cap;
    next_dyn = dyn_seg->next;
  }
};

struct SlotPoolCore::ConstSegmentCursor {
  const pool_detail::PoolPage* pages = nullptr;
  size_t count = 0U;
  const pool_detail::DynPageSegment* dyn_seg = nullptr;
  const pool_detail::DynPageSegment* next_dyn = nullptr;
  bool done = false;

  void advance() noexcept {
    if (next_dyn == nullptr) {
      done = true;
      return;
    }
    dyn_seg = next_dyn;
    pages = dyn_seg->pages();
    count = dyn_seg->page_cap;
    next_dyn = dyn_seg->next;
  }
};

SlotPoolCore::SegmentCursor SlotPoolCore::first_segment(const Config& cfg) noexcept {
  return {head_pages(cfg), cfg.head_page_cap, nullptr, next_segment_, false};
}

SlotPoolCore::ConstSegmentCursor SlotPoolCore::first_segment_const(
    const Config& cfg) const noexcept {
  return {head_pages(cfg), cfg.head_page_cap, nullptr, next_segment_, false};
}

using pool_detail::DynPageSegment;
using pool_detail::PoolPage;
using pool_detail::RetiredChunk;
using pool_detail::RetiredSlot;

bool SlotPoolCore::query_slot_origin(const Config& cfg, const void* slot_addr,
                                     uint64_t expected_gen, SlotOriginInfo* out) noexcept {
  if (out != nullptr) *out = {};
  if (slot_addr == nullptr) return false;
  PoolPage snap{};
  {
    arena::LockGuard<arena::InternalMutex> lock(mutex_);
    const PoolPage* page = find_page_by_slot_locked(cfg, slot_addr);
    if (page == nullptr || page->unusable) return false;
    if (expected_gen != 0U && page->generation != expected_gen) return false;
    snap = *page;
  }
  if (snap.elf_gap && !verify_borrowed_page_vma(snap, true)) return false;
  if (out != nullptr) {
    out->elf_gap = snap.elf_gap;
    out->immortal_system = snap.immortal_system;
    out->dead_init_cave = snap.dead_init_cave;
    out->instance_token = snap.instance_token;
    out->inode = snap.inode;
    out->dev_major = snap.dev_major;
    out->dev_minor = snap.dev_minor;
    out->img_lo = snap.img_lo;
    out->img_hi = snap.img_hi;
  }
  return true;
}

RawExecSlot SlotPoolCore::alloc_near_erased(const Config& cfg, uintptr_t min_addr,
                                            uintptr_t max_addr, uintptr_t preferred, int exec_prot,
                                            alloc_detail::SlotAcceptCallback accept_fn,
                                            void* accept_ctx, bool allow_mprotect_reuse,
                                            bool allow_elf_gaps, bool allow_dead_init_caves,
                                            bool allow_dl_iterate, pid_t tx_tid) {
  const size_t page_size = raw_sys::page_size();
  uint64_t pref_token = 0U;
  bounds_detail::ParsedVma pref_vma{};
  bool have_pref_vma = false;
  if (allow_elf_gaps || allow_dead_init_caves) {
    yukiihook_c_image_view pref_view{};
    if (image_provider_detail::find_by_address(preferred, &pref_view)) {
      pref_token = pref_view.instance_token;
    }
    have_pref_vma = bounds_detail::query_covering_vma(preferred, &pref_vma);
  }
  {
    ScopedPoolLocks lock(this);
    drain_retired_locked(cfg, false);
    PoolPage* best_page = nullptr;
    size_t best_slot = kMaxSlotsPerPage;
    uintptr_t best_dist = UINTPTR_MAX;
    bool best_is_tx_rw = false;
    bool cleared_dyn_page = false;
    for (SegmentCursor seg = first_segment(cfg); !seg.done; seg.advance()) {
      const uint64_t cur_memfd_epoch = alloc_detail::current_memfd_fork_epoch();
      for (size_t p = 0U; p != seg.count; ++p) {
        PoolPage& page = seg.pages[p];
        if (page.base == nullptr || page.unusable || page.invalidated) continue;
        if (page.write_base != nullptr && page.memfd_epoch != cur_memfd_epoch) {
          page.fork_shared = true;
        }
        if (page.fork_shared) continue;
        if (page.pending_commit_tid != 0) continue;
        if (page.tx_owner_tid != 0 && page.tx_owner_tid != tx_tid) continue;
        const uintptr_t p_begin = reinterpret_cast<uintptr_t>(page.base);
        const uintptr_t p_end = p_begin + (page.slot_count * static_cast<size_t>(cfg.slot_size));
        const bool page_tx_rw =
            !page.elf_gap && !page.is_rx && page.tx_owner_tid != 0 && page.tx_owner_tid == tx_tid;
        if (page.elf_gap) {
          const bool have_tok =
              page.instance_token != 0U && pref_token != 0U && pref_token == page.instance_token;
          if (page.instance_token != 0U && page.inode == 0ULL && !have_tok) {
            continue;
          }
          if (!verify_borrowed_page_vma(page, false, pref_token, have_tok)) {
            alloc_detail::borrowed_region_registry().release_in_range(p_begin, p_end);
            const bool had_bypassed = (page.bypassed_words[0] | page.bypassed_words[1] |
                                       page.bypassed_words[2] | page.bypassed_words[3]) != 0ULL;
            page = PoolPage{};
            if (seg.dyn_seg != nullptr) {
              cleared_dyn_page = true;
              if (had_bypassed) {
                bool seg_has_byp = false;
                for (size_t pi = 0U; pi != seg.count; ++pi) {
                  if (seg.pages[pi].base != nullptr &&
                      (seg.pages[pi].bypassed_words[0] | seg.pages[pi].bypassed_words[1] |
                       seg.pages[pi].bypassed_words[2] | seg.pages[pi].bypassed_words[3]) != 0ULL) {
                    seg_has_byp = true;
                    break;
                  }
                }
                if (!seg_has_byp) arena::unmark_bypassed_pinned(seg.dyn_seg);
              }
            }
            continue;
          }
          if (page.dead_init_cave ? !allow_dead_init_caves : !allow_elf_gaps) continue;
          if ((page.exec_prot & (PROT_READ | PROT_EXEC)) != (PROT_READ | PROT_EXEC)) continue;
          if (!page.immortal_system) {
            if (preferred < page.img_lo || preferred >= page.img_hi) continue;
            const bool tok_ok = page.instance_token != 0U && pref_token == page.instance_token;
            const bool vma_ok = page.instance_token == 0U && page.inode != 0ULL && have_pref_vma &&
                                pref_vma.inode == page.inode &&
                                pref_vma.dev_major == page.dev_major &&
                                pref_vma.dev_minor == page.dev_minor;
            if (!tok_ok && !vma_ok) continue;
          }
        } else {
          if (page.exec_prot != exec_prot) continue;
          if (!page_tx_rw && !allow_mprotect_reuse && page.write_base == nullptr) continue;
        }
        if (p_end <= min_addr || p_begin > max_addr) continue;
        for (size_t s = 0; s != page.slot_count; ++s) {
          if (slot_used(page, s) || slot_poisoned(page, s)) continue;
          const uintptr_t candidate = p_begin + (s * static_cast<size_t>(cfg.slot_size));
          if (candidate < min_addr || candidate > max_addr) continue;
          if (page.elf_gap) {
            if (alloc_detail::borrowed_region_registry().overlaps(
                    candidate, candidate + static_cast<size_t>(cfg.slot_size))) {
              continue;
            }
            if (!page.dead_init_cave &&
                !alloc_detail::verify_gap_padding(candidate, static_cast<size_t>(cfg.slot_size))) {
              mark_slot_poisoned(page, s);
              continue;
            }
          }
          const uintptr_t dist =
              candidate < preferred ? preferred - candidate : candidate - preferred;
          const bool better = page_tx_rw ? (!best_is_tx_rw || dist < best_dist)
                                         : (!best_is_tx_rw && dist < best_dist);
          if (better && accept_fn(candidate, accept_ctx)) {
            best_page = &page;
            best_slot = s;
            best_dist = dist;
            best_is_tx_rw = page_tx_rw;
          }
        }
      }
    }
    if (best_page != nullptr) {
      const uintptr_t chosen = reinterpret_cast<uintptr_t>(best_page->base) +
                               (best_slot * static_cast<size_t>(cfg.slot_size));
      if (!best_page->elf_gap || alloc_detail::borrowed_region_registry().try_claim(
                                     chosen, chosen + static_cast<size_t>(cfg.slot_size))) {
        mark_slot(*best_page, best_slot, true);
        RawExecSlot res(this, &cfg, reinterpret_cast<void*>(chosen), best_page->page_base,
                        best_page->write_base, best_page->page_size, best_page->exec_prot, true,
                        false, best_page->elf_gap, best_page->generation);
        if (cleared_dyn_page) prune_empty_segments_locked();
        return res;
      }
    }
    if (cleared_dyn_page) prune_empty_segments_locked();
  }

  uint32_t map_mode = YUKIIHOOK_C_POOL_MAP_AUTO;
  char vma_name[32]{};
  const char* anon_name = nullptr;
  alloc_detail::snapshot_pool_policy(&map_mode, nullptr, vma_name, &anon_name);

  void* fresh_exec = nullptr;
  void* fresh_write = nullptr;
  const uint64_t created_memfd_epoch = alloc_detail::current_memfd_fork_epoch();
  const int fd = alloc_detail::create_memfd(page_size, map_mode, vma_name, exec_prot);
  if (fd >= 0) {
    void* probe = raw_sys::sys_mmap(nullptr, page_size, exec_prot, MAP_SHARED, fd, 0U);
    if (probe != MAP_FAILED) {
      if (map_mode == YUKIIHOOK_C_POOL_MAP_AUTO || map_mode == YUKIIHOOK_C_POOL_MAP_MEMFD_STEALTH) {
        alloc_detail::memfd_exec_support_state().store(1, std::memory_order_relaxed);
      }
      (void)raw_sys::sys_munmap(probe, page_size);
      fresh_exec = alloc_detail::alloc_near_gap_raw_erased(
          min_addr, max_addr, preferred, page_size, accept_fn, accept_ctx, fd, exec_prot, nullptr);
      if (fresh_exec != nullptr) {
        fresh_write =
            raw_sys::sys_mmap(nullptr, page_size, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0U);
        if (fresh_write == MAP_FAILED) {
          (void)raw_sys::sys_munmap(fresh_exec, page_size);
          fresh_exec = nullptr;
          fresh_write = nullptr;
        }
      }
    } else if (map_mode == YUKIIHOOK_C_POOL_MAP_AUTO) {
      alloc_detail::memfd_exec_support_state().store(-1, std::memory_order_relaxed);
    }
    (void)raw_sys::sys_close(fd);
  }
  if (fresh_exec == nullptr && alloc_detail::can_protect_anon_exec(page_size, exec_prot)) {
    fresh_exec =
        alloc_detail::alloc_near_gap_raw_erased(min_addr, max_addr, preferred, page_size, accept_fn,
                                                accept_ctx, -1, PROT_READ | PROT_WRITE, anon_name);
    fresh_write = nullptr;
  }
  if (fresh_exec != nullptr) {
    return register_fresh_page(cfg, fresh_exec, fresh_write, page_size, exec_prot, tx_tid,
                               created_memfd_epoch);
  }

  if (allow_elf_gaps) {
    if (auto gap = try_borrow_elf_gap(cfg, min_addr, max_addr, preferred, page_size, exec_prot,
                                      accept_fn, accept_ctx, allow_dl_iterate)) {
      return gap;
    }
  }
  if (allow_dead_init_caves && allow_dl_iterate) {
    if (auto cave = try_borrow_dead_init_cave(cfg, min_addr, max_addr, preferred, page_size,
                                              accept_fn, accept_ctx))
      return cave;
  }
  return {};
}

RawExecSlot SlotPoolCore::alloc_any_erased(const Config& cfg, int exec_prot,
                                           alloc_detail::SlotAcceptCallback accept_fn,
                                           void* accept_ctx, bool allow_mprotect_reuse,
                                           pid_t tx_tid) {
  const size_t page_size = raw_sys::page_size();
  {
    ScopedPoolLocks lock(this);
    drain_retired_locked(cfg, false);
    for (int pass = 0; pass != 2; ++pass) {
      const bool want_tx_rw = (pass == 0 && tx_tid != 0);
      if (pass == 0 && !want_tx_rw) continue;
      for (SegmentCursor seg = first_segment(cfg); !seg.done; seg.advance()) {
        const uint64_t cur_memfd_epoch = alloc_detail::current_memfd_fork_epoch();
        for (size_t p = 0U; p != seg.count; ++p) {
          PoolPage& page = seg.pages[p];
          if (page.base != nullptr && page.write_base != nullptr &&
              page.memfd_epoch != cur_memfd_epoch) {
            page.fork_shared = true;
          }
          if (page.base == nullptr || page.unusable || page.fork_shared || page.elf_gap ||
              page.exec_prot != exec_prot) {
            continue;
          }
          if (page.pending_commit_tid != 0) continue;
          if (page.tx_owner_tid != 0 && page.tx_owner_tid != tx_tid) continue;
          const bool page_tx_rw =
              !page.is_rx && page.tx_owner_tid != 0 && page.tx_owner_tid == tx_tid;
          if (want_tx_rw != page_tx_rw) continue;
          if (!page_tx_rw && !allow_mprotect_reuse && page.write_base == nullptr) continue;
          const uintptr_t p_begin = reinterpret_cast<uintptr_t>(page.base);
          for (size_t s = 0; s != page.slot_count; ++s) {
            if (slot_used(page, s)) continue;
            const uintptr_t candidate = p_begin + (s * static_cast<size_t>(cfg.slot_size));
            if (accept_fn(candidate, accept_ctx)) {
              mark_slot(page, s, true);
              void* addr =
                  static_cast<uint8_t*>(page.base) + (s * static_cast<size_t>(cfg.slot_size));
              return RawExecSlot(this, &cfg, addr, page.page_base, page.write_base, page.page_size,
                                 exec_prot, true, false, false, page.generation);
            }
          }
        }
      }
    }
  }

  uint32_t map_mode = YUKIIHOOK_C_POOL_MAP_AUTO;
  char vma_name[32]{};
  const char* anon_name = nullptr;
  alloc_detail::snapshot_pool_policy(&map_mode, nullptr, vma_name, &anon_name);

  void* fresh_exec = nullptr;
  void* fresh_write = nullptr;
  const uint64_t created_memfd_epoch = alloc_detail::current_memfd_fork_epoch();
  const int fd = alloc_detail::create_memfd(page_size, map_mode, vma_name, exec_prot);
  if (fd >= 0) {
    void* cand = raw_sys::sys_mmap(nullptr, page_size, exec_prot, MAP_SHARED, fd, 0U);
    if (cand != MAP_FAILED && accept_fn(reinterpret_cast<uintptr_t>(cand), accept_ctx)) {
      if (map_mode == YUKIIHOOK_C_POOL_MAP_AUTO || map_mode == YUKIIHOOK_C_POOL_MAP_MEMFD_STEALTH) {
        alloc_detail::memfd_exec_support_state().store(1, std::memory_order_relaxed);
      }
      void* w = raw_sys::sys_mmap(nullptr, page_size, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0U);
      if (w != MAP_FAILED) {
        fresh_exec = cand;
        fresh_write = w;
      } else {
        (void)raw_sys::sys_munmap(cand, page_size);
      }
    } else if (cand != MAP_FAILED) {
      (void)raw_sys::sys_munmap(cand, page_size);
    } else if (map_mode == YUKIIHOOK_C_POOL_MAP_AUTO) {
      alloc_detail::memfd_exec_support_state().store(-1, std::memory_order_relaxed);
    }
    (void)raw_sys::sys_close(fd);
  }
  if (fresh_exec == nullptr) {
    if (!alloc_detail::can_protect_anon_exec(page_size, exec_prot)) return {};
    void* cand = raw_sys::sys_mmap(nullptr, page_size, PROT_READ | PROT_WRITE,
                                   MAP_PRIVATE | MAP_ANONYMOUS, -1, 0U);
    if (cand == MAP_FAILED) return {};
    if (!accept_fn(reinterpret_cast<uintptr_t>(cand), accept_ctx)) {
      (void)raw_sys::sys_munmap(cand, page_size);
      return {};
    }
    if (anon_name != nullptr) raw_sys::sys_set_vma_anon_name(cand, page_size, anon_name);
    fresh_exec = cand;
    fresh_write = nullptr;
  }
  return register_fresh_page(cfg, fresh_exec, fresh_write, page_size, exec_prot, tx_tid,
                             created_memfd_epoch);
}

bool SlotPoolCore::commit_slot_raw(const Config& cfg, const RawExecSlot& slot,
                                   const uint8_t* staging, size_t size, bool* indeterminate_out,
                                   PoolCommitMode mode) {
  if (indeterminate_out != nullptr) *indeterminate_out = false;
  if (!slot || staging == nullptr || size == 0 || size > static_cast<size_t>(cfg.slot_size))
    return false;
  const uintptr_t caller_ret_pc =
      strip_pac_insn_ptr(reinterpret_cast<uintptr_t>(__builtin_return_address(0)));
  uint64_t preverified_token = 0U;
  bool have_preverified_token = false;
  if (slot.is_elf_gap()) {
    yukiihook_c_image_view view{};
    if (image_provider_detail::find_by_address(reinterpret_cast<uintptr_t>(slot.page_base()),
                                               &view)) {
      preverified_token = view.instance_token;
      have_preverified_token = true;
    }
  }
  const bool need_outer_patch_lock = slot.is_elf_gap() || slot.write_base() == nullptr ||
                                     needs_patch_lock_.load(std::memory_order_acquire);
  alloc_detail::ScopedUserspacePatchLock patch_lock(need_outer_patch_lock);
  arena::LockGuard<arena::InternalMutex> lock(mutex_);
  PoolPage* pooled_page = slot.is_pooled() ? find_page_by_slot_locked(cfg, slot.get()) : nullptr;
  pool_detail::UnpooledPage* unpooled_page =
      !slot.is_pooled() ? find_unpooled_page_locked(slot.get()) : nullptr;
  if (pooled_page != nullptr) {
    if (pooled_page->unusable || pooled_page->invalidated) return false;
    if (pooled_page->write_base != nullptr &&
        pooled_page->memfd_epoch != alloc_detail::current_memfd_fork_epoch()) {
      pooled_page->fork_shared = true;
    }
    if (pooled_page->fork_shared) {
      if (pooled_page->write_base == nullptr || !privatize_fork_shared_page_locked(*pooled_page)) {
        return false;
      }
    }
  }
  void* write_base = pooled_page != nullptr ? pooled_page->write_base : slot.write_base();
  if (write_base != nullptr) {
    if (pooled_page != nullptr && pooled_page->fork_shared) return false;
    const size_t slot_off = static_cast<size_t>(static_cast<const uint8_t*>(slot.get()) -
                                                static_cast<const uint8_t*>(slot.page_base()));
    auto* write_ptr = static_cast<uint8_t*>(write_base) + slot_off;
    alloc_detail::copy_executable_bytes(write_ptr, staging, size);
    const uintptr_t rw_addr = reinterpret_cast<uintptr_t>(write_ptr);
    raw_sys::raw_flush_icache_range(rw_addr, rw_addr + size);
#if defined(__arm__) && !defined(__ANDROID__)
    if (alloc_detail::raw_mprotect(slot.page_base(), slot.page_size(),
                                   slot.exec_prot() | PROT_WRITE)) {
      if (!alloc_detail::raw_mprotect(slot.page_base(), slot.page_size(), slot.exec_prot())) {
        if (pooled_page != nullptr) pooled_page->unusable = true;
        if (indeterminate_out != nullptr) *indeterminate_out = true;
        return false;
      }
    }
#endif
    const SyncResult synced = synchronize_instruction_view(reinterpret_cast<uintptr_t>(slot.get()),
                                                           size, SyncOperation::Prepare);
    if (synced != SyncResult::Confirmed) {
      if (indeterminate_out != nullptr) *indeterminate_out = true;
      return false;
    }
    return true;
  }

  const uintptr_t saddr = reinterpret_cast<uintptr_t>(slot.get());
  const uintptr_t pbase = reinterpret_cast<uintptr_t>(slot.page_base());
  const size_t psize = slot.page_size();

  if (!slot.is_elf_gap() && pooled_page != nullptr && !pooled_page->is_rx &&
      pooled_page->tx_owner_tid != 0) {
    alloc_detail::copy_executable_bytes(slot.get(), staging, size);
    if (mode == PoolCommitMode::kDeferToTx && pooled_page->tx_owner_tid == raw_sys::sys_gettid()) {
      pooled_page->tx_dirty = true;
      return true;
    }
    const bool protected_rx = alloc_detail::raw_mprotect(slot.page_base(), psize, slot.exec_prot());
    if (!protected_rx) {
      alloc_detail::anon_exec_support_state().store(-1, std::memory_order_relaxed);
    }
    const SyncResult synced =
        protected_rx ? synchronize_instruction_view(pbase, psize, SyncOperation::Prepare)
                     : SyncResult::Indeterminate;
    pooled_page->tx_owner_tid = 0;
    pooled_page->tx_dirty = false;
    pooled_page->is_rx = protected_rx;
    if (!protected_rx) {
      pooled_page->unusable = true;
      return false;
    }
    if (synced != SyncResult::Confirmed) {
      if (indeterminate_out != nullptr) *indeterminate_out = true;
      return false;
    }
    return true;
  }

  const bool shared_rx =
      pooled_page != nullptr
          ? pooled_page->is_rx
          : (unpooled_page != nullptr ? unpooled_page->is_rx : !slot.is_fresh_page());
  if (!slot.is_elf_gap() && !shared_rx) {
    alloc_detail::copy_executable_bytes(slot.get(), staging, size);
    const bool protected_rx = alloc_detail::raw_mprotect(slot.page_base(), psize, slot.exec_prot());
    if (!protected_rx) {
      alloc_detail::anon_exec_support_state().store(-1, std::memory_order_relaxed);
    }
    const SyncResult synced =
        protected_rx ? synchronize_instruction_view(saddr, size, SyncOperation::Prepare)
                     : SyncResult::Indeterminate;
    if (pooled_page != nullptr) {
      pooled_page->is_rx = protected_rx;
      pooled_page->pending_commit_tid = 0;
      pooled_page->tx_owner_tid = 0;
      pooled_page->tx_dirty = false;
      if (!protected_rx) pooled_page->unusable = true;
    } else if (unpooled_page != nullptr) {
      unpooled_page->is_rx = protected_rx;
      if (!protected_rx) unpooled_page->unusable = true;
    }
    if (!protected_rx) {
      return false;
    }
    if (synced != SyncResult::Confirmed) {
      if (indeterminate_out != nullptr) *indeterminate_out = true;
      return false;
    }
    return true;
  }

  if (slot.is_elf_gap()) {
    if (pooled_page == nullptr ||
        !verify_borrowed_page_vma(*pooled_page, false, preverified_token, have_preverified_token)) {
      return false;
    }
    refresh_borrowed_gap_prot_locked(*pooled_page);
  }

  const int target_exec_prot =
      (slot.is_elf_gap() && pooled_page != nullptr) ? pooled_page->exec_prot : slot.exec_prot();

  const int rwx_prot = target_exec_prot | PROT_READ | PROT_WRITE;
  if (alloc_detail::raw_mprotect(slot.page_base(), psize, rwx_prot)) {
    if (!slot.is_elf_gap()) {
      alloc_detail::anon_rwx_support_state().store(1, std::memory_order_relaxed);
    }
    bool wrote_ok = false;
    if (!slot.is_elf_gap()) {
      alloc_detail::copy_executable_bytes(slot.get(), staging, size);
      wrote_ok = true;
    } else {
      (void)sig_guard::guarded_run([&]() noexcept {
        alloc_detail::copy_executable_bytes(slot.get(), staging, size);
        wrote_ok = true;
      });
    }
    const bool protected_rx = alloc_detail::raw_mprotect(slot.page_base(), psize, target_exec_prot);
    const SyncResult synced = (wrote_ok && protected_rx) ? synchronize_instruction_view(
                                                               saddr, size, SyncOperation::Prepare)
                                                         : SyncResult::Indeterminate;
    if (pooled_page != nullptr) {
      pooled_page->is_rx = protected_rx;
      if (!protected_rx) pooled_page->unusable = true;
    } else if (unpooled_page != nullptr) {
      unpooled_page->is_rx = protected_rx;
      if (!protected_rx) unpooled_page->unusable = true;
    }
    if (!wrote_ok || !protected_rx || synced != SyncResult::Confirmed) {
      if (indeterminate_out != nullptr) *indeterminate_out = true;
      return false;
    }
    return true;
  }

  if (!slot.is_elf_gap()) {
    alloc_detail::anon_rwx_support_state().store(-1, std::memory_order_relaxed);
  }

  {
    const uint64_t pinned_gen = pooled_page != nullptr ? pooled_page->generation : 0U;
    if (pooled_page != nullptr) ++pooled_page->active_backend_writes;
    mutex_.unlock();
    bool backend_indet = false;
    const bool backend_ok =
        alloc_detail::try_backend_slot_write(saddr, pbase, psize, staging, size, &backend_indet);
    mutex_.lock();
    pooled_page = slot.is_pooled() ? find_page_by_slot_locked(cfg, slot.get()) : nullptr;
    unpooled_page = !slot.is_pooled() ? find_unpooled_page_locked(slot.get()) : nullptr;
    if (pooled_page != nullptr && pooled_page->generation == pinned_gen &&
        pooled_page->active_backend_writes != 0U) {
      --pooled_page->active_backend_writes;
    }
    if (pooled_page != nullptr && pooled_page->invalidated) {
      if (pooled_page->active_backend_writes == 0U && pooled_page->elf_gap) {
        const uintptr_t pb = reinterpret_cast<uintptr_t>(pooled_page->base);
        alloc_detail::borrowed_region_registry().release_in_range(
            pb, pb + (pooled_page->slot_count * static_cast<size_t>(cfg.slot_size)));
        *pooled_page = PoolPage{};
        prune_empty_segments_locked();
      }
      return false;
    }
    if (backend_ok) {
      return true;
    }
    if (backend_indet) {
      if (pooled_page != nullptr) pooled_page->unusable = true;
      if (indeterminate_out != nullptr) *indeterminate_out = true;
      return false;
    }
    if (slot.is_elf_gap() && (pooled_page == nullptr || pooled_page->invalidated ||
                              !verify_borrowed_page_vma(*pooled_page, false, preverified_token,
                                                        have_preverified_token))) {
      return false;
    }
  }

#if defined(__ANDROID__)
  if (slot.is_elf_gap()) {
    return false;
  }
#endif
  if (alloc_detail::page_contains_patcher_code(pbase, psize, caller_ret_pc) ||
      !sig_guard::ensure_installed()) {
    return false;
  }
  if (slot.is_elf_gap() && pooled_page != nullptr) {
    refresh_borrowed_gap_prot_locked(*pooled_page);
  }
  const bool pre_quiesced = detail::is_thread_batch_quiesced() || single_threaded_process();
  QuiesceGuard qguard;
  if (!pre_quiesced && !qguard.acquire(pbase, pbase + psize)) {
    return false;
  }
  if (slot.is_elf_gap() &&
      (pooled_page == nullptr || pooled_page->invalidated ||
       !verify_borrowed_page_vma(*pooled_page, false, preverified_token, have_preverified_token))) {
    qguard.release();
    return false;
  }
  const int restore_exec_prot =
      (slot.is_elf_gap() && pooled_page != nullptr) ? pooled_page->exec_prot : slot.exec_prot();
  alloc_detail::ScopedAsyncSignalMask sig_mask(true);
  if (!alloc_detail::raw_mprotect(slot.page_base(), psize, PROT_READ | PROT_WRITE)) {
    sig_mask.restore();
    if (pooled_page != nullptr && slot.is_elf_gap()) pooled_page->unusable = true;
    return false;
  }
  const bool wrote_ok = sig_guard::guarded_run_no_plt(
      [&]() noexcept { alloc_detail::copy_executable_bytes(slot.get(), staging, size); });
  const bool protected_rx = alloc_detail::raw_mprotect(slot.page_base(), psize, restore_exec_prot);
  bool flushed_ok = false;
  if (protected_rx && wrote_ok) {
    flushed_ok = raw_sys::raw_flush_icache_range(saddr, saddr + size);
  }
  sig_mask.restore();
  qguard.release();

  const SyncResult synced = (protected_rx && wrote_ok && flushed_ok)
                                ? synchronize_instruction_view(saddr, size, SyncOperation::Prepare)
                                : SyncResult::Indeterminate;
  if (pooled_page != nullptr) {
    pooled_page->is_rx = protected_rx;
    if (!protected_rx || !wrote_ok) pooled_page->unusable = true;
  } else if (unpooled_page != nullptr) {
    unpooled_page->is_rx = protected_rx;
    if (!protected_rx || !wrote_ok) unpooled_page->unusable = true;
  }
  if (!wrote_ok || !protected_rx || synced != SyncResult::Confirmed) {
    if (indeterminate_out != nullptr) *indeterminate_out = true;
    return false;
  }
  return true;
}

bool SlotPoolCore::finalize_tx_pages_for_tid(const Config& cfg, pid_t tid) noexcept {
  if (tid == 0) return true;
  ScopedPoolLocks lock(this);
  bool all_ok = true;
  for (SegmentCursor seg = first_segment(cfg); !seg.done; seg.advance()) {
    for (size_t p = 0U; p != seg.count; ++p) {
      PoolPage& page = seg.pages[p];
      if (page.base == nullptr || page.elf_gap || page.tx_owner_tid != tid) continue;
      page.tx_owner_tid = 0;
      if (page_empty(page)) {
#if defined(__aarch64__)
        anon_bti_registry::remove(reinterpret_cast<uintptr_t>(page.page_base));
#endif
        (void)raw_sys::sys_munmap(page.page_base, page.page_size);
        if (page.write_base != nullptr) (void)raw_sys::sys_munmap(page.write_base, page.page_size);
        page = PoolPage{};
        continue;
      }
      if (page.is_rx) {
        page.tx_dirty = false;
        continue;
      }
      const bool prot_ok =
          alloc_detail::raw_mprotect(page.page_base, page.page_size, page.exec_prot);
      const SyncResult synced =
          prot_ok ? synchronize_instruction_view(reinterpret_cast<uintptr_t>(page.page_base),
                                                 page.page_size, SyncOperation::Prepare)
                  : SyncResult::Indeterminate;
      page.tx_dirty = false;
      if (prot_ok && synced == SyncResult::Confirmed) {
        page.is_rx = true;
      } else {
        page.is_rx = false;
        page.unusable = true;
        all_ok = false;
      }
    }
  }
  prune_empty_segments_locked();
  return all_ok;
}

bool SlotPoolCore::finalize_foreign_tx_pages(const Config& cfg, pid_t keep_tid) noexcept {
  ScopedPoolLocks lock(this);
  bool all_ok = true;
  for (SegmentCursor seg = first_segment(cfg); !seg.done; seg.advance()) {
    for (size_t p = 0U; p != seg.count; ++p) {
      PoolPage& page = seg.pages[p];
      if (page.base == nullptr || page.elf_gap || page.tx_owner_tid == 0 ||
          page.tx_owner_tid == keep_tid)
        continue;
      page.tx_owner_tid = 0;
      if (page_empty(page)) {
#if defined(__aarch64__)
        anon_bti_registry::remove(reinterpret_cast<uintptr_t>(page.page_base));
#endif
        (void)raw_sys::sys_munmap(page.page_base, page.page_size);
        if (page.write_base != nullptr) (void)raw_sys::sys_munmap(page.write_base, page.page_size);
        page = PoolPage{};
        continue;
      }
      if (page.is_rx) {
        page.tx_dirty = false;
        continue;
      }
      const bool prot_ok =
          alloc_detail::raw_mprotect(page.page_base, page.page_size, page.exec_prot);
      const SyncResult synced =
          prot_ok ? synchronize_instruction_view(reinterpret_cast<uintptr_t>(page.page_base),
                                                 page.page_size, SyncOperation::Prepare)
                  : SyncResult::Indeterminate;
      page.tx_dirty = false;
      if (prot_ok && synced == SyncResult::Confirmed) {
        page.is_rx = true;
      } else {
        page.is_rx = false;
        page.unusable = true;
        all_ok = false;
      }
    }
  }
  prune_empty_segments_locked();
  return all_ok;
}

void SlotPoolCore::retire_slot_expected(const Config& cfg, void* addr, bool pooled,
                                        uint64_t expected_gen, bool defer, uint64_t grace_ns,
                                        uint16_t ret_guard_lo_off, uint16_t ret_guard_hi_off) {
  if (addr == nullptr) return;
  ScopedPoolLocks lock(this);
  drain_retired_locked(cfg, false);
  if (!defer) {
    release_slot_locked(cfg, addr, pooled, expected_gen);
    return;
  }
  uint64_t gen = expected_gen;
  if (pooled) {
    PoolPage* page = find_page_by_slot_locked(cfg, addr);
    if (page == nullptr || (expected_gen != 0U && page->generation != expected_gen)) return;
    gen = page->generation;
  } else if (pool_detail::UnpooledPage* upage = find_unpooled_page_locked(addr)) {
    if (expected_gen != 0U && upage->generation != expected_gen) return;
    gen = upage->generation;
  }
  const uint64_t ready_ns = alloc_detail::ready_ns_after(grace_ns);
  const RetiredSlot slot_entry{addr, pooled, ret_guard_lo_off, ret_guard_hi_off, ready_ns, gen};
  enqueue_retired_locked(cfg, slot_entry);
}

void SlotPoolCore::retire_published_slot_expected(const Config& cfg, void* addr, bool pooled,
                                                  uint64_t expected_gen, bool single_thread,
                                                  uint16_t ret_guard_lo_off,
                                                  uint16_t ret_guard_hi_off) {
  if (addr == nullptr) return;
  const uint32_t mode = alloc_detail::current_reclaim_mode();
  if (mode == YUKIIHOOK_C_RECLAIM_NEVER) return;
  if (mode == YUKIIHOOK_C_RECLAIM_MANUAL_ONLY) {
    retire_slot_expected(cfg, addr, pooled, expected_gen, true, UINT64_MAX, ret_guard_lo_off,
                         ret_guard_hi_off);
    return;
  }
  retire_slot_expected(cfg, addr, pooled, expected_gen, !single_thread,
                       alloc_detail::current_reclaim_grace_ns(), ret_guard_lo_off,
                       ret_guard_hi_off);
}

void SlotPoolCore::release_slot_expected(const Config& cfg, void* addr, bool pooled,
                                         uint64_t expected_gen) {
  if (addr == nullptr) return;
  ScopedPoolLocks lock(this);
  drain_retired_locked(cfg, false);
  release_slot_locked(cfg, addr, pooled, expected_gen);
}

SlotReleaseResult SlotPoolCore::release_slot_expected_checked(const Config& cfg, void* addr,
                                                              bool pooled, uint64_t expected_gen) {
  if (addr == nullptr) return SlotReleaseResult::kNoLongerOwned;
  ScopedPoolLocks lock(this);
  return release_slot_locked(cfg, addr, pooled, expected_gen, true);
}

uint64_t SlotPoolCore::query_slot_generation(const Config& cfg, const void* addr) noexcept {
  if (addr == nullptr) return 0U;
  arena::LockGuard<arena::InternalMutex> lock(mutex_);
  if (const PoolPage* page = find_page_by_slot_locked(cfg, addr)) return page->generation;
  const pool_detail::UnpooledPage* upage = find_unpooled_page_locked(addr);
  return upage != nullptr ? upage->generation : 0U;
}

void SlotPoolCore::notify_parent_forked(const Config& cfg) noexcept {
  arena::LockGuard<arena::InternalMutex> lock(mutex_);
  for (SegmentCursor seg = first_segment(cfg); !seg.done; seg.advance()) {
    for (size_t p = 0U; p != seg.count; ++p) {
      PoolPage& page = seg.pages[p];
      if (page.base != nullptr && page.write_base != nullptr) {
        page.fork_shared = true;
      }
    }
  }
}

void SlotPoolCore::sanitize_after_fork_child(const Config& cfg, pid_t parent_tid,
                                             pid_t child_tid) noexcept {
  mutex_.reset_after_fork();
  draining_in_progress_ = 0U;
  uint32_t map_mode = YUKIIHOOK_C_POOL_MAP_AUTO;
  const uint32_t raw_mode = alloc_detail::pool_policy_state().mapping_mode;
  if (raw_mode <= YUKIIHOOK_C_POOL_MAP_MEMFD_STEALTH) map_mode = raw_mode;
  const char* vma_name = alloc_detail::pool_policy_state().vma_name;

  for (SegmentCursor seg = first_segment(cfg); !seg.done; seg.advance()) {
    for (size_t p = 0U; p != seg.count; ++p) {
      PoolPage& page = seg.pages[p];
      if (page.base == nullptr) continue;
      page.active_backend_writes = 0U;
      if (parent_tid > 0 && parent_tid != child_tid) {
        if (page.tx_owner_tid == parent_tid) page.tx_owner_tid = child_tid;
        page.pending_commit_tid = (page.pending_commit_tid == parent_tid) ? child_tid : 0;
      } else if (page.pending_commit_tid != child_tid) {
        page.pending_commit_tid = 0;
      }
      if (page.write_base != nullptr && page.page_base != nullptr && page.page_size != 0U) {
        bool privatized = false;
        const uint32_t priv_mode =
            map_mode == static_cast<uint32_t>(YUKIIHOOK_C_POOL_MAP_MEMFD_STEALTH)
                ? map_mode
                : static_cast<uint32_t>(YUKIIHOOK_C_POOL_MAP_AUTO);
        const int new_fd =
            alloc_detail::create_memfd(page.page_size, priv_mode, vma_name, page.exec_prot, false);
        if (new_fd >= 0) {
          const void* src_bytes = page.write_base != nullptr ? page.write_base : page.page_base;
          if (raw_sys::sys_write_all(new_fd, src_bytes, page.page_size)) {
            void* new_rx = raw_sys::sys_mmap(page.page_base, page.page_size, page.exec_prot,
                                             MAP_SHARED | MAP_FIXED, new_fd, 0U);
            if (new_rx == page.page_base) {
              const uintptr_t pbase = reinterpret_cast<uintptr_t>(page.page_base);
              (void)raw_sys::raw_flush_icache_range(pbase, pbase + page.page_size);
              void* new_rw =
                  raw_sys::sys_mmap(page.write_base, page.page_size, PROT_READ | PROT_WRITE,
                                    MAP_SHARED | MAP_FIXED, new_fd, 0U);
              if (new_rw == page.write_base) {
                page.memfd_epoch = alloc_detail::current_memfd_fork_epoch();
                page.fork_shared = false;
                privatized = true;
              }
            }
          }
          (void)raw_sys::sys_close(new_fd);
        }
        if (!privatized) {
          (void)raw_sys::sys_munmap(page.write_base, page.page_size);
          page.write_base = nullptr;
          page.unusable = true;
          page.fork_shared = true;
        }
      }
    }
  }
}

bool SlotPoolCore::atomic_patch_live_literal(const Config& cfg, void* slot_addr, size_t byte_offset,
                                             uintptr_t new_value) noexcept {
  if (slot_addr == nullptr || cfg.slot_size < sizeof(uintptr_t) ||
      byte_offset > static_cast<size_t>(cfg.slot_size) - sizeof(uintptr_t))
    return false;
  const uintptr_t dst_addr = reinterpret_cast<uintptr_t>(slot_addr) + byte_offset;
  if ((dst_addr & (sizeof(uintptr_t) - 1U)) != 0U) return false;
  const uintptr_t caller_ret_pc =
      strip_pac_insn_ptr(reinterpret_cast<uintptr_t>(__builtin_return_address(0)));
  uint64_t preverified_token = 0U;
  bool have_preverified_token = false;
  if (alloc_detail::borrowed_region_registry().overlaps(dst_addr, dst_addr + sizeof(uintptr_t))) {
    yukiihook_c_image_view view{};
    if (image_provider_detail::find_by_address(dst_addr, &view)) {
      preverified_token = view.instance_token;
      have_preverified_token = true;
    }
  }
  detail::acquire_userspace_patch_lock();
  struct PatchLockGuard {
    ~PatchLockGuard() { detail::release_userspace_patch_lock(); }
  } patch_lock_guard{};
  arena::LockGuard<arena::InternalMutex> lock(mutex_);
  PoolPage* page = find_page_by_slot_locked(cfg, slot_addr);
  pool_detail::UnpooledPage* unpooled_page =
      page == nullptr ? find_unpooled_page_locked(slot_addr) : nullptr;
  if (page != nullptr && page->write_base != nullptr &&
      page->memfd_epoch != alloc_detail::current_memfd_fork_epoch()) {
    page->fork_shared = true;
  }
  if (page != nullptr && page->write_base != nullptr && !page->fork_shared) {
    const uintptr_t off = dst_addr - reinterpret_cast<uintptr_t>(page->page_base);
    const uintptr_t rw_addr = reinterpret_cast<uintptr_t>(page->write_base) + off;
    auto* cell = reinterpret_cast<uintptr_t*>(rw_addr);
    __atomic_store_n(cell, new_value, __ATOMIC_RELEASE);
    const bool ok1 = raw_sys::raw_flush_icache_range(rw_addr, rw_addr + sizeof(uintptr_t));
    const bool ok2 = raw_sys::raw_flush_icache_range(dst_addr, dst_addr + sizeof(uintptr_t));
    return ok1 && ok2;
  }
  if (page != nullptr && page->fork_shared && page->write_base != nullptr) {
    if (!privatize_fork_shared_page_locked(*page) || page->fork_shared) {
      return false;
    }
    const uintptr_t off = dst_addr - reinterpret_cast<uintptr_t>(page->page_base);
    const uintptr_t rw_addr = reinterpret_cast<uintptr_t>(page->write_base) + off;
    auto* cell = reinterpret_cast<uintptr_t*>(rw_addr);
    __atomic_store_n(cell, new_value, __ATOMIC_RELEASE);
    const bool ok1 = raw_sys::raw_flush_icache_range(rw_addr, rw_addr + sizeof(uintptr_t));
    const bool ok2 = raw_sys::raw_flush_icache_range(dst_addr, dst_addr + sizeof(uintptr_t));
    return ok1 && ok2;
  }
  if (page != nullptr && page->fork_shared) {
    return false;
  }
  if (page != nullptr && page->elf_gap) {
    if (!verify_borrowed_page_vma(*page, false, preverified_token, have_preverified_token)) {
      return false;
    }
    refresh_borrowed_gap_prot_locked(*page);
  }
  const size_t ps = raw_sys::page_size();
  const uintptr_t pstart = dst_addr & ~(ps - 1U);
  const uintptr_t pend = ((dst_addr + sizeof(uintptr_t) - 1U) & ~(ps - 1U)) + ps;
  const size_t plen = pend - pstart;
  int restore_prot = page != nullptr ? page->exec_prot
                                     : (unpooled_page != nullptr ? unpooled_page->exec_prot
                                                                 : (PROT_READ | PROT_EXEC));
#if defined(__aarch64__)
  if (page == nullptr && page_preserve_prot_bti(dst_addr, false)) {
    restore_prot |= PROT_BTI;
  }
#endif
  const int rwx_prot = restore_prot | PROT_READ | PROT_WRITE;
  if (raw_sys::sys_mprotect(reinterpret_cast<void*>(pstart), plen, rwx_prot)) {
    bool wrote = false;
    if (page != nullptr && page->elf_gap) {
      (void)sig_guard::ensure_installed();
      (void)sig_guard::guarded_run_no_plt([&]() noexcept {
        __atomic_store_n(reinterpret_cast<uintptr_t*>(dst_addr), new_value, __ATOMIC_RELEASE);
        wrote = true;
      });
    } else {
      __atomic_store_n(reinterpret_cast<uintptr_t*>(dst_addr), new_value, __ATOMIC_RELEASE);
      wrote = true;
    }
    const bool flushed =
        wrote && raw_sys::raw_flush_icache_range(dst_addr, dst_addr + sizeof(uintptr_t));
    const bool restored =
        raw_sys::sys_mprotect(reinterpret_cast<void*>(pstart), plen, restore_prot);
    if (page != nullptr) {
      page->is_rx = restored;
      if (!restored) page->unusable = true;
    } else if (unpooled_page != nullptr) {
      unpooled_page->is_rx = restored;
      if (!restored) unpooled_page->unusable = true;
    }
    return wrote && flushed && restored;
  }
#if defined(__ANDROID__)
  if (page != nullptr && page->elf_gap) {
    return false;
  }
#endif
  if (alloc_detail::page_contains_patcher_code(pstart, plen, caller_ret_pc) ||
      !sig_guard::ensure_installed()) {
    return false;
  }
  const bool single = single_threaded_process() || detail::is_thread_batch_quiesced();
  QuiesceGuard quiesce;
  if (!single && !quiesce.acquire(pstart, pstart + plen)) return false;
  if (page != nullptr && page->elf_gap &&
      !verify_borrowed_page_vma(*page, false, preverified_token, have_preverified_token)) {
    quiesce.release();
    return false;
  }
  alloc_detail::ScopedAsyncSignalMask sig_mask(true);
  if (!raw_sys::sys_mprotect(reinterpret_cast<void*>(pstart), plen, PROT_READ | PROT_WRITE)) {
    sig_mask.restore();
    quiesce.release();
    return false;
  }
  const bool wrote_ok = sig_guard::guarded_run_no_plt([&]() noexcept {
    __atomic_store_n(reinterpret_cast<uintptr_t*>(dst_addr), new_value, __ATOMIC_RELEASE);
  });
  const bool restored = raw_sys::sys_mprotect(reinterpret_cast<void*>(pstart), plen, restore_prot);
  bool flushed = false;
  if (restored && wrote_ok) {
    flushed = raw_sys::raw_flush_icache_range(dst_addr, dst_addr + sizeof(uintptr_t));
  }
  sig_mask.restore();
  quiesce.release();
  if (page != nullptr) {
    page->is_rx = restored;
    if (!restored || !wrote_ok) page->unusable = true;
  } else if (unpooled_page != nullptr) {
    unpooled_page->is_rx = restored;
    if (!restored || !wrote_ok) unpooled_page->unusable = true;
  }
  return wrote_ok && restored && flushed;
}

void SlotPoolCore::drain_retired(const Config& cfg, bool force) {
  ScopedPoolLocks lock(this);
  drain_retired_locked(cfg, force);
}

void SlotPoolCore::invalidate_range(const Config& cfg, uintptr_t start, size_t size,
                                    uint64_t instance_token) noexcept {
  const uintptr_t end = size <= UINTPTR_MAX - start ? start + size : UINTPTR_MAX;
  for (unsigned wait = 0U;; ++wait) {
    bool any_active_write = false;
    {
      arena::LockGuard<arena::InternalMutex> lock(mutex_);
      for (SegmentCursor seg = first_segment(cfg); !seg.done; seg.advance()) {
        for (size_t p = 0U; p != seg.count; ++p) {
          PoolPage& page = seg.pages[p];
          if (page.base == nullptr || !page.elf_gap) continue;
          const uintptr_t p_addr = reinterpret_cast<uintptr_t>(page.base);
          const uintptr_t p_end = p_addr + (page.slot_count * static_cast<size_t>(cfg.slot_size));
          const bool token_match = instance_token != 0U && page.instance_token == instance_token;
          const bool range_match = size != 0U && p_addr < end && start < p_end;
          if (token_match || range_match) {
            if (page.active_backend_writes != 0U) {
              page.invalidated = true;
              any_active_write = true;
            } else {
              alloc_detail::borrowed_region_registry().release_in_range(p_addr, p_end);
              page = PoolPage{};
            }
          }
        }
      }
      if (!any_active_write) {
        prune_empty_segments_locked();
        return;
      }
      prune_empty_segments_locked();
    }
    if (wait >= 1024U) return;
    raw_sys::sys_sched_yield();
  }
}

void SlotPoolCore::set_slot_bypassed_expected(const Config& cfg, void* addr, bool pooled,
                                              uint64_t expected_gen, bool bypassed) noexcept {
  if (!pooled || addr == nullptr) return;
  arena::LockGuard<arena::InternalMutex> lock(mutex_);
  const uintptr_t raw = reinterpret_cast<uintptr_t>(addr);
  for (SegmentCursor seg = first_segment(cfg); !seg.done; seg.advance()) {
    for (size_t p = 0U; p != seg.count; ++p) {
      PoolPage& page = seg.pages[p];
      if (page.base == nullptr) continue;
      const uintptr_t base = reinterpret_cast<uintptr_t>(page.base);
      const size_t span = page.slot_count * static_cast<size_t>(cfg.slot_size);
      if (raw < base || raw >= base + span) continue;
      if (expected_gen != 0U && page.generation != expected_gen) return;
      const size_t slot = static_cast<size_t>(raw - base) / static_cast<size_t>(cfg.slot_size);
      if (slot >= page.slot_count || !slot_used(page, slot)) return;
      const uint64_t bit = uint64_t{1} << (slot & 63U);
      if (bypassed) {
        page.bypassed_words[slot >> 6U] |= bit;
        if (seg.dyn_seg != nullptr) arena::mark_bypassed_pinned(seg.dyn_seg);
      } else {
        page.bypassed_words[slot >> 6U] &= ~bit;
        if (seg.dyn_seg != nullptr) {
          bool any_bypassed = false;
          for (size_t pi = 0U; pi != seg.count; ++pi) {
            const PoolPage& sp = seg.pages[pi];
            if (sp.base == nullptr) continue;
            if ((sp.bypassed_words[0] | sp.bypassed_words[1] | sp.bypassed_words[2] |
                 sp.bypassed_words[3]) != 0ULL) {
              any_bypassed = true;
              break;
            }
          }
          if (!any_bypassed) arena::unmark_bypassed_pinned(seg.dyn_seg);
        }
      }
      if (page.elf_gap) {
        alloc_detail::borrowed_region_registry().set_claim_bypassed(
            raw, raw + static_cast<size_t>(cfg.slot_size), bypassed);
      }
      return;
    }
  }
}

bool SlotPoolCore::idle(const Config& cfg) {
  ScopedPoolLocks lock(this);
  drain_retired_locked(cfg, false);
  if (draining_in_progress_ != 0U) return false;
  prune_empty_segments_locked();
  if (retired_count_ != 0U || overflow_head_ != nullptr) return false;
  for (SegmentCursor seg = first_segment(cfg); !seg.done; seg.advance()) {
    for (size_t p = 0U; p != seg.count; ++p) {
      const PoolPage& page = seg.pages[p];
      if (page.base == nullptr) continue;
      const uint64_t live = (page.used_words[0] & ~page.bypassed_words[0]) |
                            (page.used_words[1] & ~page.bypassed_words[1]) |
                            (page.used_words[2] & ~page.bypassed_words[2]) |
                            (page.used_words[3] & ~page.bypassed_words[3]);
      if (live != 0ULL) return false;
    }
  }
  for (size_t i = 0U; i != kMaxUnpooledPages; ++i) {
    if (unpooled_pages_[i].base != nullptr) return false;
  }
  return true;
}

bool SlotPoolCore::strictly_empty(const Config& cfg) noexcept {
  ScopedPoolLocks lock(this);
  if (draining_in_progress_ != 0U || retired_count_ != 0U || overflow_head_ != nullptr) {
    return false;
  }
  prune_empty_segments_locked();
  if (next_segment_ != nullptr) return false;
  const PoolPage* hpages = head_pages(cfg);
  for (size_t p = 0U; p != cfg.head_page_cap; ++p) {
    if (hpages[p].base != nullptr) return false;
  }
  for (size_t i = 0U; i != kMaxUnpooledPages; ++i) {
    if (unpooled_pages_[i].base != nullptr) return false;
  }
  return true;
}

size_t SlotPoolCore::active_page_count(const Config& cfg) {
  arena::LockGuard<arena::InternalMutex> lock(mutex_);
  size_t count = 0;
  for (SegmentCursor seg = first_segment(cfg); !seg.done; seg.advance()) {
    for (size_t p = 0U; p != seg.count; ++p) {
      if (seg.pages[p].base != nullptr) ++count;
    }
  }
  for (size_t i = 0U; i != kMaxUnpooledPages; ++i) {
    if (unpooled_pages_[i].base != nullptr) ++count;
  }
  return count;
}

bool SlotPoolCore::has_dual_mapped_pages(const Config& cfg) {
  arena::LockGuard<arena::InternalMutex> lock(mutex_);
  for (SegmentCursor seg = first_segment(cfg); !seg.done; seg.advance()) {
    for (size_t p = 0U; p != seg.count; ++p) {
      if (seg.pages[p].base != nullptr && seg.pages[p].write_base != nullptr) return true;
    }
  }
  return false;
}

bool SlotPoolCore::contains_address(const Config& cfg, uintptr_t addr, size_t len) noexcept {
  if (addr == 0U || len == 0U || addr > UINTPTR_MAX - len) return false;
  const uintptr_t end = addr + len;
  arena::LockGuard<arena::InternalMutex> lock(mutex_);
  for (ConstSegmentCursor seg = first_segment_const(cfg); !seg.done; seg.advance()) {
    for (size_t p = 0U; p != seg.count; ++p) {
      const PoolPage& page = seg.pages[p];
      if (page.base == nullptr || page.elf_gap) continue;
      const uintptr_t pbase = reinterpret_cast<uintptr_t>(page.page_base);
      if (pbase != 0U && pbase <= UINTPTR_MAX - page.page_size && addr < pbase + page.page_size &&
          end > pbase) {
        return true;
      }
      if (page.write_base != nullptr) {
        const uintptr_t wbase = reinterpret_cast<uintptr_t>(page.write_base);
        if (wbase <= UINTPTR_MAX - page.page_size && addr < wbase + page.page_size && end > wbase) {
          return true;
        }
      }
    }
  }
  for (size_t i = 0U; i != kMaxUnpooledPages; ++i) {
    const pool_detail::UnpooledPage& upage = unpooled_pages_[i];
    if (upage.base == nullptr) continue;
    const uintptr_t pbase = reinterpret_cast<uintptr_t>(upage.base);
    if (pbase != 0U && pbase <= UINTPTR_MAX - upage.page_size && addr < pbase + upage.page_size &&
        end > pbase) {
      return true;
    }
  }
  return false;
}

void SlotPoolCore::enumerate_mappings_erased(const Config& cfg, uint32_t rx_kind, uint32_t rw_kind,
                                             void (*emit)(const yukiihook_c_owned_mapping&,
                                                          void*) noexcept,
                                             void* ctx) {
  arena::LockGuard<arena::InternalMutex> lock(mutex_);
  enumerate_mappings_locked(cfg, rx_kind, rw_kind, emit, ctx);
}

bool SlotPoolCore::try_enumerate_mappings_erased(
    const Config& cfg, uint32_t rx_kind, uint32_t rw_kind,
    void (*emit)(const yukiihook_c_owned_mapping&, void*) noexcept, void* ctx) noexcept {
  if (!mutex_.try_lock()) return false;
  enumerate_mappings_locked(cfg, rx_kind, rw_kind, emit, ctx);
  mutex_.unlock();
  return true;
}

void SlotPoolCore::enumerate_mappings_locked(const Config& cfg, uint32_t rx_kind, uint32_t rw_kind,
                                             void (*emit)(const yukiihook_c_owned_mapping&,
                                                          void*) noexcept,
                                             void* ctx) const noexcept {
  if (emit == nullptr) return;
  for (ConstSegmentCursor seg = first_segment_const(cfg); !seg.done; seg.advance()) {
    for (size_t p = 0U; p != seg.count; ++p) {
      const PoolPage& page = seg.pages[p];
      if (page.base == nullptr || page.elf_gap) continue;
      yukiihook_c_owned_mapping rx{};
      rx.struct_size = sizeof(rx);
      rx.kind = rx_kind;
      rx.prot = static_cast<uint32_t>(page.is_rx ? page.exec_prot : (PROT_READ | PROT_WRITE));
      rx.generation = page.generation;
      rx.base = reinterpret_cast<uintptr_t>(page.page_base);
      rx.size = page.page_size;
      emit(rx, ctx);
      if (page.write_base != nullptr) {
        yukiihook_c_owned_mapping rw{};
        rw.struct_size = sizeof(rw);
        rw.kind = rw_kind;
        rw.prot = static_cast<uint32_t>(PROT_READ | PROT_WRITE);
        rw.generation = page.generation;
        rw.base = reinterpret_cast<uintptr_t>(page.write_base);
        rw.size = page.page_size;
        emit(rw, ctx);
      }
    }
  }
  for (size_t i = 0U; i != kMaxUnpooledPages; ++i) {
    const pool_detail::UnpooledPage& upage = unpooled_pages_[i];
    if (upage.base == nullptr) continue;
    yukiihook_c_owned_mapping rx{};
    rx.struct_size = sizeof(rx);
    rx.kind = rx_kind;
    rx.prot = static_cast<uint32_t>(upage.is_rx ? upage.exec_prot : (PROT_READ | PROT_WRITE));
    rx.generation = upage.generation;
    rx.base = reinterpret_cast<uintptr_t>(upage.base);
    rx.size = upage.page_size;
    emit(rx, ctx);
  }
}

bool SlotPoolCore::privatize_fork_shared_page_locked(PoolPage& page) noexcept {
  if (!page.fork_shared) return true;
  if (page.write_base == nullptr || page.page_base == nullptr || page.page_size == 0U) {
    return false;
  }
  uint32_t raw_mode = YUKIIHOOK_C_POOL_MAP_AUTO;
  bool name_vmas_unused = true;
  char vma_name[32]{};
  alloc_detail::snapshot_pool_policy(&raw_mode, &name_vmas_unused, vma_name);
  const uint32_t priv_mode = raw_mode == static_cast<uint32_t>(YUKIIHOOK_C_POOL_MAP_MEMFD_STEALTH)
                                 ? raw_mode
                                 : static_cast<uint32_t>(YUKIIHOOK_C_POOL_MAP_AUTO);
  const uintptr_t pbase = reinterpret_cast<uintptr_t>(page.page_base);
  alloc_detail::ensure_memfd_fork_tracker_registered();
  const bool single_q = single_threaded_process() || detail::is_thread_batch_quiesced();
  QuiesceGuard priv_quiesce;
  if (!single_q && !priv_quiesce.acquire(pbase, pbase + page.page_size)) {
    return false;
  }
  bool privatized = false;
  bool partial_rx_replaced = false;
  const uint64_t created_epoch = alloc_detail::current_memfd_fork_epoch();
  const int new_fd =
      alloc_detail::create_memfd(page.page_size, priv_mode, vma_name, page.exec_prot, false);
  if (new_fd >= 0) {
    if (raw_sys::sys_write_all(new_fd, page.write_base, page.page_size)) {
      void* new_rx = raw_sys::sys_mmap(page.page_base, page.page_size, page.exec_prot,
                                       MAP_SHARED | MAP_FIXED, new_fd, 0U);
      if (new_rx == page.page_base) {
        partial_rx_replaced = true;
        (void)raw_sys::raw_flush_icache_range(pbase, pbase + page.page_size);
        void* new_rw = raw_sys::sys_mmap(page.write_base, page.page_size, PROT_READ | PROT_WRITE,
                                         MAP_SHARED | MAP_FIXED, new_fd, 0U);
        if (new_rw == page.write_base) {
          page.memfd_epoch = created_epoch;
          page.fork_shared = (created_epoch != alloc_detail::current_memfd_fork_epoch());
          privatized = true;
        }
      }
    }
    (void)raw_sys::sys_close(new_fd);
  }
  priv_quiesce.release();
  if (!privatized && partial_rx_replaced) {
    (void)raw_sys::sys_munmap(page.write_base, page.page_size);
    page.write_base = nullptr;
    page.unusable = true;
  }
  return privatized;
}

bool SlotPoolCore::verify_borrowed_page_vma(const PoolPage& page, bool allow_provider,
                                            uint64_t preverified_token,
                                            bool have_preverified_token) noexcept {
  if (!page.elf_gap || page.page_base == nullptr) return false;
  const uintptr_t pbase = reinterpret_cast<uintptr_t>(page.page_base);
  bounds_detail::ParsedVma vma{};
  if (!bounds_detail::query_covering_vma(pbase, &vma) || !vma.is_private || vma.is_deleted ||
      (vma.prot & (PROT_READ | PROT_EXEC)) != (PROT_READ | PROT_EXEC) || pbase < vma.begin) {
    return false;
  }
  if (page.instance_token != 0U) {
    if (have_preverified_token) {
      if (preverified_token != page.instance_token) return false;
    } else if (allow_provider) {
      yukiihook_c_image_view view{};
      if (!image_provider_detail::find_by_address(pbase, &view) ||
          view.instance_token != page.instance_token) {
        return false;
      }
    } else if (page.inode == 0ULL) {
      return false;
    }
    if (page.inode == 0ULL) return true;
  }
  if (page.inode == 0ULL || vma.inode != page.inode || vma.dev_major != page.dev_major ||
      vma.dev_minor != page.dev_minor) {
    return false;
  }
  const uint64_t page_file_off = vma.offset + static_cast<uint64_t>(pbase - vma.begin);
  return page_file_off == page.vma_offset;
}

void SlotPoolCore::refresh_borrowed_gap_prot_locked(PoolPage& page) noexcept {
  if (!page.elf_gap || page.page_base == nullptr) return;
  const uintptr_t pbase = reinterpret_cast<uintptr_t>(page.page_base);
  bounds_detail::ParsedVma gvma{};
  if (!bounds_detail::query_covering_vma(pbase, &gvma)) return;
  int next_prot = (gvma.prot & (PROT_READ | PROT_WRITE | PROT_EXEC)) | PROT_EXEC;
#if defined(__aarch64__)
  if ((page.exec_prot & PROT_BTI) != 0 || page_preserve_prot_bti(pbase, false)) {
    next_prot |= PROT_BTI;
  }
#endif
  page.exec_prot = next_prot;
}

bool SlotPoolCore::slot_used(const PoolPage& page, size_t index) noexcept {
  return (page.used_words[index >> 6U] & (uint64_t{1} << (index & 63U))) != 0;
}

bool SlotPoolCore::slot_poisoned(const PoolPage& page, size_t index) noexcept {
  return (page.poisoned_words[index >> 6U] & (uint64_t{1} << (index & 63U))) != 0;
}

void SlotPoolCore::mark_slot_poisoned(PoolPage& page, size_t index) noexcept {
  page.poisoned_words[index >> 6U] |= (uint64_t{1} << (index & 63U));
}

void SlotPoolCore::mark_slot(PoolPage& page, size_t index, bool used) noexcept {
  const uint64_t bit = uint64_t{1} << (index & 63U);
  page.bypassed_words[index >> 6U] &= ~bit;
  if (used)
    page.used_words[index >> 6U] |= bit;
  else
    page.used_words[index >> 6U] &= ~bit;
}

bool SlotPoolCore::page_empty(const PoolPage& page) noexcept {
  return (page.used_words[0] | page.used_words[1] | page.used_words[2] | page.used_words[3]) == 0;
}

PoolPage* SlotPoolCore::find_page_by_slot_locked(const Config& cfg,
                                                 const void* slot_addr) noexcept {
  const uintptr_t raw = reinterpret_cast<uintptr_t>(slot_addr);
  for (SegmentCursor seg = first_segment(cfg); !seg.done; seg.advance()) {
    for (size_t p = 0U; p != seg.count; ++p) {
      PoolPage& page = seg.pages[p];
      if (page.base == nullptr) continue;
      const uintptr_t base = reinterpret_cast<uintptr_t>(page.base);
      const size_t span = page.slot_count * static_cast<size_t>(cfg.slot_size);
      if (raw >= base && raw < base + span) return &page;
    }
  }
  return nullptr;
}

pool_detail::UnpooledPage* SlotPoolCore::find_unpooled_page_locked(const void* slot_addr) noexcept {
  const uintptr_t raw = reinterpret_cast<uintptr_t>(slot_addr);
  for (size_t i = 0U; i != kMaxUnpooledPages; ++i) {
    pool_detail::UnpooledPage& upage = unpooled_pages_[i];
    if (upage.base == nullptr) continue;
    const uintptr_t base = reinterpret_cast<uintptr_t>(upage.base);
    if (raw >= base && raw < base + upage.page_size) return &upage;
  }
  return nullptr;
}

const pool_detail::UnpooledPage* SlotPoolCore::find_unpooled_page_locked(
    const void* slot_addr) const noexcept {
  const uintptr_t raw = reinterpret_cast<uintptr_t>(slot_addr);
  for (size_t i = 0U; i != kMaxUnpooledPages; ++i) {
    const pool_detail::UnpooledPage& upage = unpooled_pages_[i];
    if (upage.base == nullptr) continue;
    const uintptr_t base = reinterpret_cast<uintptr_t>(upage.base);
    if (raw >= base && raw < base + upage.page_size) return &upage;
  }
  return nullptr;
}

pool_detail::UnpooledPage* SlotPoolCore::allocate_unpooled_page_locked() noexcept {
  for (size_t i = 0U; i != kMaxUnpooledPages; ++i) {
    if (unpooled_pages_[i].base == nullptr) return &unpooled_pages_[i];
  }
  return nullptr;
}

void SlotPoolCore::prune_empty_segments_locked() noexcept {
  DynPageSegment* prev = nullptr;
  DynPageSegment* cur = next_segment_;
  while (cur != nullptr) {
    bool any_used = false;
    bool any_bypassed = false;
    const PoolPage* pages = cur->pages();
    for (size_t p = 0U; p != cur->page_cap; ++p) {
      if (pages[p].base != nullptr) {
        any_used = true;
        if ((pages[p].bypassed_words[0] | pages[p].bypassed_words[1] | pages[p].bypassed_words[2] |
             pages[p].bypassed_words[3]) != 0ULL) {
          any_bypassed = true;
        }
      }
    }
    DynPageSegment* next = cur->next;
    if (!any_used) {
      if (prev != nullptr) {
        prev->next = next;
      } else {
        next_segment_ = next;
      }
      arena::free_bytes(cur);
    } else {
      if (!any_bypassed) arena::unmark_bypassed_pinned(cur);
      prev = cur;
    }
    cur = next;
  }
}

PoolPage* SlotPoolCore::allocate_page_entry_locked(const Config& cfg) noexcept {
  PoolPage* hpages = head_pages(cfg);
  for (size_t p = 0U; p != cfg.head_page_cap; ++p) {
    if (hpages[p].base == nullptr) return &hpages[p];
  }
  DynPageSegment* tail = nullptr;
  for (DynPageSegment* seg = next_segment_; seg != nullptr; seg = seg->next) {
    PoolPage* pages = seg->pages();
    for (size_t p = 0U; p != seg->page_cap; ++p) {
      if (pages[p].base == nullptr) return &pages[p];
    }
    tail = seg;
  }
  const size_t bytes =
      sizeof(DynPageSegment) + (static_cast<size_t>(cfg.dyn_page_cap) * sizeof(PoolPage));
  void* mem = arena::alloc_bytes(bytes);
  if (mem == nullptr) return nullptr;
  memset(mem, 0, bytes);
  auto* extra = new (mem) DynPageSegment{};
  extra->page_cap = cfg.dyn_page_cap;
  if (tail != nullptr) {
    tail->next = extra;
  } else {
    next_segment_ = extra;
  }
  return &extra->pages()[0];
}

SlotReleaseResult SlotPoolCore::release_slot_locked(const Config& cfg, void* addr, bool pooled,
                                                    uint64_t expected_gen, bool checked) {
  if (addr == nullptr) return SlotReleaseResult::kNoLongerOwned;
  const pid_t release_pid = checked ? raw_sys::sys_getpid() : 0;
  if (checked && pooled && expected_gen == 0U) return SlotReleaseResult::kRetained;
  const size_t page_size = raw_sys::page_size();
  if (!pooled) {
    pool_detail::UnpooledPage* upage = find_unpooled_page_locked(addr);
    if (upage != nullptr) {
      if (checked && expected_gen == 0U) return SlotReleaseResult::kRetained;
      if (expected_gen != 0U && upage->generation != expected_gen) {
        return SlotReleaseResult::kNoLongerOwned;
      }
      if (checked &&
          reinterpret_cast<uintptr_t>(addr) != reinterpret_cast<uintptr_t>(upage->base)) {
        return SlotReleaseResult::kRetained;
      }
      const bool unmapped = raw_sys::sys_munmap(upage->base, upage->page_size);
      if (checked && !unmapped) return SlotReleaseResult::kRetained;
#if defined(__aarch64__)
      anon_bti_registry::remove(reinterpret_cast<uintptr_t>(upage->base));
#endif
      *upage = {};
      return unmapped ? SlotReleaseResult::kConsumed : SlotReleaseResult::kRetained;
    }
    if (expected_gen != 0U) return SlotReleaseResult::kNoLongerOwned;
    if (checked && (page_size == 0U || (reinterpret_cast<uintptr_t>(addr) % page_size) != 0U)) {
      return SlotReleaseResult::kRetained;
    }
#if defined(__aarch64__)
    anon_bti_registry::remove(reinterpret_cast<uintptr_t>(addr));
#endif
    const bool unmapped = raw_sys::sys_munmap(addr, page_size);
    return unmapped ? SlotReleaseResult::kConsumed : SlotReleaseResult::kRetained;
  }
  PoolPage* page = find_page_by_slot_locked(cfg, addr);
  if (page == nullptr || (expected_gen != 0U && page->generation != expected_gen))
    return SlotReleaseResult::kNoLongerOwned;
  const uint64_t pinned_gen = page->generation;
  const uintptr_t raw = reinterpret_cast<uintptr_t>(addr);
  const uintptr_t base = reinterpret_cast<uintptr_t>(page->base);
  size_t slot = static_cast<size_t>(raw - base) / static_cast<size_t>(cfg.slot_size);
  if (checked) {
    if ((raw - base) % static_cast<size_t>(cfg.slot_size) != 0U || slot >= page->slot_count)
      return SlotReleaseResult::kRetained;
    if (!slot_used(*page, slot)) return SlotReleaseResult::kNoLongerOwned;
  }
  if (page->elf_gap) {
    if (page->invalidated) {
      if (page->active_backend_writes == 0U) {
        alloc_detail::borrowed_region_registry().release_in_range(
            base, base + (page->slot_count * static_cast<size_t>(cfg.slot_size)));
        *page = PoolPage{};
        prune_empty_segments_locked();
        return SlotReleaseResult::kNoLongerOwned;
      }
      return SlotReleaseResult::kRetained;
    }
    uint64_t pre_tok = 0U;
    bool have_pre_tok = false;
    if (page->instance_token != 0U && page->inode == 0ULL) {
      const uintptr_t pbase_query = reinterpret_cast<uintptr_t>(page->page_base);
      mutex_.unlock();
      yukiihook_c_image_view view{};
      if (image_provider_detail::find_by_address(pbase_query, &view)) {
        pre_tok = view.instance_token;
        have_pre_tok = true;
      }
      mutex_.lock();
      if (checked && raw_sys::sys_getpid() != release_pid) return SlotReleaseResult::kRetained;
      page = find_page_by_slot_locked(cfg, addr);
      if (page == nullptr || page->generation != pinned_gen || !page->elf_gap)
        return SlotReleaseResult::kNoLongerOwned;
      slot = static_cast<size_t>(raw - reinterpret_cast<uintptr_t>(page->base)) /
             static_cast<size_t>(cfg.slot_size);
    }
    if (!verify_borrowed_page_vma(*page, false, pre_tok, have_pre_tok)) {
      if (checked) return SlotReleaseResult::kRetained;
      alloc_detail::borrowed_region_registry().release_in_range(
          base, base + (page->slot_count * static_cast<size_t>(cfg.slot_size)));
      *page = PoolPage{};
      prune_empty_segments_locked();
      return SlotReleaseResult::kNoLongerOwned;
    }
    refresh_borrowed_gap_prot_locked(*page);
    uint8_t fill_buf[kMaxSlotSize]{};
    if (page->dead_init_cave) {
#if defined(__arm__)
      constexpr uint32_t kTrapWord = 0xe7ffdeffU;
      for (size_t off = 0U; off + 4U <= static_cast<size_t>(cfg.slot_size); off += 4U) {
        memcpy(fill_buf + off, &kTrapWord, 4U);
      }
#endif
    }
    bool scrubbed = false;
    bool scrub_confirmed = false;
    if (alloc_detail::raw_mprotect(page->page_base, page->page_size,
                                   page->exec_prot | PROT_WRITE)) {
      (void)sig_guard::guarded_run([&]() noexcept {
        alloc_detail::copy_executable_bytes(addr, fill_buf, static_cast<size_t>(cfg.slot_size));
        scrubbed = true;
      });
      const SyncResult scrub_sync = synchronize_instruction_view(
          raw, static_cast<size_t>(cfg.slot_size), SyncOperation::Prepare);
      const bool restored_prot =
          alloc_detail::raw_mprotect(page->page_base, page->page_size, page->exec_prot);
      scrub_confirmed = scrubbed && scrub_sync == SyncResult::Confirmed && restored_prot;
      if (!restored_prot) {
        page->is_rx = false;
        page->unusable = true;
      }
    } else {
      const uintptr_t pbase = reinterpret_cast<uintptr_t>(page->page_base);
      const size_t psize = page->page_size;
      const int orig_prot = page->exec_prot;
      bool scrub_indet = false;
      ++page->active_backend_writes;
      mutex_.unlock();
      const bool backend_scrubbed = alloc_detail::try_backend_slot_write(
          raw, pbase, psize, fill_buf, static_cast<size_t>(cfg.slot_size), &scrub_indet);
      mutex_.lock();
      if (checked && raw_sys::sys_getpid() != release_pid) return SlotReleaseResult::kRetained;
      page = find_page_by_slot_locked(cfg, addr);
      if (page == nullptr || page->generation != pinned_gen || !page->elf_gap)
        return SlotReleaseResult::kNoLongerOwned;
      if (page->active_backend_writes != 0U) --page->active_backend_writes;
      if (page->invalidated) {
        if (page->active_backend_writes == 0U) {
          alloc_detail::borrowed_region_registry().release_in_range(
              reinterpret_cast<uintptr_t>(page->base),
              reinterpret_cast<uintptr_t>(page->base) +
                  (page->slot_count * static_cast<size_t>(cfg.slot_size)));
          *page = PoolPage{};
          prune_empty_segments_locked();
          return SlotReleaseResult::kNoLongerOwned;
        }
        return SlotReleaseResult::kRetained;
      }
      slot = static_cast<size_t>(raw - reinterpret_cast<uintptr_t>(page->base)) /
             static_cast<size_t>(cfg.slot_size);
      if (backend_scrubbed) {
        scrubbed = true;
        scrub_confirmed = true;
      } else if (scrub_indet) {
        page->unusable = true;
      } else {
#if !defined(__ANDROID__)
        const uintptr_t ret_pc =
            strip_pac_insn_ptr(reinterpret_cast<uintptr_t>(__builtin_return_address(0)));
        if (verify_borrowed_page_vma(*page, false, pre_tok, have_pre_tok) &&
            !alloc_detail::page_contains_patcher_code(pbase, psize, ret_pc) &&
            sig_guard::ensure_installed()) {
          const bool pre_q = detail::is_thread_batch_quiesced() || single_threaded_process();
          QuiesceGuard qguard;
          if (pre_q || qguard.acquire(pbase, pbase + psize)) {
            if (!verify_borrowed_page_vma(*page, false, pre_tok, have_pre_tok)) {
              qguard.release();
            } else {
              alloc_detail::ScopedAsyncSignalMask sig_mask(true);
              if (alloc_detail::raw_mprotect(page->page_base, psize, PROT_READ | PROT_WRITE)) {
                const bool wrote_ok = sig_guard::guarded_run_no_plt([&]() noexcept {
                  alloc_detail::copy_executable_bytes(addr, fill_buf,
                                                      static_cast<size_t>(cfg.slot_size));
                });
                scrubbed = wrote_ok;
                const bool prot_ok = alloc_detail::raw_mprotect(page->page_base, psize, orig_prot);
                bool raw_synced = false;
                if (prot_ok && wrote_ok) {
                  raw_synced = raw_sys::raw_flush_icache_range(
                      raw, raw + static_cast<size_t>(cfg.slot_size));
                } else {
                  page->is_rx = prot_ok;
                  page->unusable = true;
                }
                sig_mask.restore();
                qguard.release();
                if (prot_ok && wrote_ok) {
                  const SyncResult scrub_sync = synchronize_instruction_view(
                      raw, static_cast<size_t>(cfg.slot_size), SyncOperation::Prepare);
                  scrub_confirmed = raw_synced && scrub_sync == SyncResult::Confirmed;
                }
              } else {
                sig_mask.restore();
                qguard.release();
              }
            }
          }
        }
#else
        (void)orig_prot;
#endif
      }
    }
    if (!scrubbed || (checked && !scrub_confirmed)) {
      return SlotReleaseResult::kRetained;
    }
    alloc_detail::borrowed_region_registry().release_claim(
        raw, raw + static_cast<size_t>(cfg.slot_size));
  }
  const bool consumed = slot < page->slot_count && slot_used(*page, slot);
  const bool was_bypassed = slot < page->slot_count && (page->bypassed_words[slot >> 6U] &
                                                        (uint64_t{1} << (slot & 63U))) != 0ULL;
  if (slot < page->slot_count) mark_slot(*page, slot, false);
  if (checked && !page->elf_gap && page_empty(*page)) {
    const auto retain_mapping = [&]() noexcept {
      mark_slot(*page, slot, true);
      if (was_bypassed) page->bypassed_words[slot >> 6U] |= uint64_t{1} << (slot & 63U);
      page->unusable = true;
      return SlotReleaseResult::kRetained;
    };
    // Preserve the executable identity until every alias has been consumed.
    // A successful write-alias unmap is recorded immediately, so retry/fork
    // sanitization cannot replay it against a subsequently reused address.
    if (page->write_base != nullptr) {
      if (!raw_sys::sys_munmap(page->write_base, page->page_size)) return retain_mapping();
      page->write_base = nullptr;
    }
    if (!raw_sys::sys_munmap(page->page_base, page->page_size)) return retain_mapping();
#if defined(__aarch64__)
    anon_bti_registry::remove(reinterpret_cast<uintptr_t>(page->page_base));
#endif
    *page = PoolPage{};
    prune_empty_segments_locked();
    return SlotReleaseResult::kConsumed;
  }
  if (page_empty(*page) && !(page->elf_gap && page->unusable)) {
    if (!page->elf_gap) {
#if defined(__aarch64__)
      anon_bti_registry::remove(reinterpret_cast<uintptr_t>(page->page_base));
#endif
      (void)raw_sys::sys_munmap(page->page_base, page->page_size);
      if (page->write_base != nullptr) (void)raw_sys::sys_munmap(page->write_base, page->page_size);
    }
    *page = PoolPage{};
    prune_empty_segments_locked();
  } else if (was_bypassed && next_segment_ != nullptr) {
    prune_empty_segments_locked();
  }
  return consumed ? SlotReleaseResult::kConsumed : SlotReleaseResult::kNoLongerOwned;
}

void SlotPoolCore::enqueue_retired_locked(const Config& cfg,
                                          const RetiredSlot& slot_entry) noexcept {
  if (retired_count_ < cfg.inline_retired_cap) {
    cfg.inline_retired(*this)[retired_count_++] = slot_entry;
    return;
  }
  RetiredChunk* chunk = overflow_tail_;
  if (chunk == nullptr || chunk->count >= RetiredChunk::kCap) {
    chunk = arena::alloc_obj<RetiredChunk>();
    if (chunk == nullptr) {
      return;
    }
    if (overflow_tail_ != nullptr)
      overflow_tail_->next = chunk;
    else
      overflow_head_ = chunk;
    overflow_tail_ = chunk;
  }
  chunk->items[chunk->count++] = slot_entry;
}

__attribute__((noinline)) bool SlotPoolCore::verify_peer_ret_guards_locked(
    const Config& cfg, const RetiredSlot* batch, size_t batch_count) noexcept {
  constexpr size_t kBatchCap = 64U;
  quiesce_detail::GuardRange ret_ranges[kBatchCap]{};
  size_t ret_range_count = 0U;
  for (size_t i = 0U; i != batch_count && ret_range_count < kBatchCap; ++i) {
    const RetiredSlot& item = batch[i];
    if (item.addr == nullptr) continue;
    const uintptr_t base_addr = pool_code_address(reinterpret_cast<uintptr_t>(item.addr));
    if (base_addr == 0U || base_addr > UINTPTR_MAX - static_cast<size_t>(cfg.slot_size)) continue;
    uintptr_t ret_lo = 0U;
    uintptr_t ret_hi = 0U;
    if (item.ret_guard_hi_off > item.ret_guard_lo_off &&
        item.ret_guard_hi_off <= static_cast<size_t>(cfg.slot_size)) {
      ret_lo = base_addr + item.ret_guard_lo_off;
      ret_hi = base_addr + item.ret_guard_hi_off;
    }
    ret_ranges[ret_range_count++] = {
        base_addr, base_addr + static_cast<size_t>(cfg.slot_size), ret_lo, ret_hi, nullptr, 0U,
        false};
  }
  bool peer_clear = true;
  if (ret_range_count != 0U) {
    ++draining_in_progress_;
    mutex_.unlock();
    QuiesceGuard ret_q;
    peer_clear = ret_q.acquire_batch(ret_ranges, ret_range_count);
    ret_q.release();
    mutex_.lock();
    if (draining_in_progress_ != 0U) --draining_in_progress_;
  }
  volatile uint8_t* p = reinterpret_cast<volatile uint8_t*>(ret_ranges);
  const size_t bytes = sizeof(ret_ranges);
  for (size_t i = 0U; i != bytes; ++i) p[i] = 0U;
  return peer_clear;
}

void SlotPoolCore::drain_retired_locked(const Config& cfg, bool force) {
  if (force) {
    while (draining_in_progress_ != 0U) {
      mutex_.unlock();
      raw_sys::sys_sched_yield();
      mutex_.lock();
    }
  }
  if (retired_count_ == 0U && overflow_head_ == nullptr) return;
  RetiredSlot* const retired = cfg.inline_retired(*this);
  const uint64_t now = force ? UINT64_MAX : alloc_detail::monotonic_ns();
  const uintptr_t caller_fp = reinterpret_cast<uintptr_t>(__builtin_frame_address(0));
  const auto still_owned = [&](const RetiredSlot& item) noexcept {
    if (item.addr == nullptr) return false;
    // Generation-zero unpooled entries may describe legacy external pages.
    // Only a tagged receipt proves that an absent/replaced allocation is stale.
    if (item.generation == 0U) return true;
    if (!item.pooled) {
      const auto* page = find_unpooled_page_locked(item.addr);
      return page != nullptr && page->generation == item.generation;
    }
    const auto* page = find_page_by_slot_locked(cfg, item.addr);
    if (page == nullptr || page->generation != item.generation) return false;
    const uintptr_t offset =
        reinterpret_cast<uintptr_t>(item.addr) - reinterpret_cast<uintptr_t>(page->base);
    const size_t slot = static_cast<size_t>(offset / cfg.slot_size);
    return offset % cfg.slot_size == 0U && slot < page->slot_count && slot_used(*page, slot);
  };
  for (;;) {
    constexpr size_t kBatchCap = 64U;
    RetiredSlot batch[kBatchCap]{};
    size_t batch_count = 0U;

    const size_t slot_sz = cfg.slot_size;
    auto slot_on_current_stack = [caller_fp, slot_sz](const RetiredSlot& item) noexcept -> bool {
      if (slot_sz < 256U) {
        return false;
      }
      if (item.addr == nullptr || item.ret_guard_hi_off <= item.ret_guard_lo_off ||
          item.ret_guard_hi_off > slot_sz) {
        return false;
      }
      const uintptr_t inv_base = ~pool_code_address(reinterpret_cast<uintptr_t>(item.addr));
      if ((~inv_base) > UINTPTR_MAX - slot_sz) return true;
      return alloc_detail::any_stack_references_inverted_range(
          inv_base - item.ret_guard_lo_off, inv_base - item.ret_guard_hi_off, caller_fp);
    };

    size_t write_idx = 0U;
    for (size_t i = 0U; i != retired_count_; ++i) {
      const RetiredSlot item = retired[i];
      if (!still_owned(item)) continue;
      if (batch_count < kBatchCap &&
          (force || (item.ready_ns != UINT64_MAX && now >= item.ready_ns)) &&
          !slot_on_current_stack(item)) {
        batch[batch_count++] = item;
      } else {
        retired[write_idx++] = item;
      }
    }
    retired_count_ = write_idx;

    RetiredChunk* prev = nullptr;
    RetiredChunk* cur = overflow_head_;
    overflow_tail_ = nullptr;
    while (cur != nullptr) {
      size_t c_write = 0U;
      for (size_t i = 0U; i != cur->count; ++i) {
        const RetiredSlot item = cur->items[i];
        if (!still_owned(item)) continue;
        if (batch_count < kBatchCap &&
            (force || (item.ready_ns != UINT64_MAX && now >= item.ready_ns)) &&
            !slot_on_current_stack(item)) {
          batch[batch_count++] = item;
        } else if (retired_count_ < cfg.inline_retired_cap) {
          retired[retired_count_++] = item;
        } else {
          cur->items[c_write++] = item;
        }
      }
      cur->count = c_write;
      RetiredChunk* next = cur->next;
      if (c_write == 0U) {
        if (prev != nullptr)
          prev->next = next;
        else
          overflow_head_ = next;
        arena::free_obj(cur);
      } else {
        prev = cur;
        overflow_tail_ = cur;
      }
      cur = next;
    }

    if (batch_count == 0U) break;
    bool deferred_peer_busy = false;
    if (!single_threaded_process() && !detail::is_thread_batch_quiesced() &&
        detail::active_backend_allows_userspace_quiesce()) {
      if (!verify_peer_ret_guards_locked(cfg, batch, batch_count)) {
        deferred_peer_busy = true;
        size_t safe_count = 0U;
        if (batch_count == 1U) {
          enqueue_retired_locked(cfg, batch[0]);
        } else {
          for (size_t i = 0U; i != batch_count; ++i) {
            if (verify_peer_ret_guards_locked(cfg, &batch[i], 1U)) {
              batch[safe_count++] = batch[i];
            } else {
              enqueue_retired_locked(cfg, batch[i]);
            }
          }
        }
        batch_count = safe_count;
        if (batch_count == 0U) break;
      }
    }
    for (size_t i = 0U; i != batch_count; ++i) {
      release_slot_locked(cfg, batch[i].addr, batch[i].pooled, batch[i].generation);
    }
    if (deferred_peer_busy) break;
  }
}

RawExecSlot SlotPoolCore::register_fresh_page(const Config& cfg, void* fresh_exec,
                                              void* fresh_write, size_t page_size, int exec_prot,
                                              pid_t tx_tid, uint64_t created_memfd_epoch) {
  const size_t slots = std::min(page_size / static_cast<size_t>(cfg.slot_size), kMaxSlotsPerPage);
  if (slots == 0) {
    (void)raw_sys::sys_munmap(fresh_exec, page_size);
    if (fresh_write != nullptr) (void)raw_sys::sys_munmap(fresh_write, page_size);
    return {};
  }
  if (fresh_write == nullptr) {
    needs_patch_lock_.store(true, std::memory_order_release);
  }
  {
    ScopedPoolLocks lock(this);
    PoolPage* page = allocate_page_entry_locked(cfg);
    if (page != nullptr) {
      page->base = fresh_exec;
      page->page_base = fresh_exec;
      page->write_base = fresh_write;
      page->page_size = page_size;
      page->generation = alloc_generation_locked();
      page->memfd_epoch = fresh_write != nullptr ? created_memfd_epoch : 0ULL;
      page->fork_shared =
          fresh_write != nullptr && created_memfd_epoch != alloc_detail::current_memfd_fork_epoch();
      page->exec_prot = exec_prot;
      page->slot_count = slots;
      page->tx_owner_tid = (fresh_write == nullptr) ? tx_tid : 0;
      page->pending_commit_tid =
          (fresh_write == nullptr && tx_tid == 0) ? raw_sys::sys_gettid() : 0;
      page->tx_dirty = false;
      page->is_rx = fresh_write != nullptr;
      page->unusable = false;
      page->elf_gap = false;
#if defined(__aarch64__)
      if ((exec_prot & PROT_BTI) != 0) {
        anon_bti_registry::record(reinterpret_cast<uintptr_t>(fresh_exec), page_size);
      }
#endif
      mark_slot(*page, 0, true);
      return RawExecSlot(this, &cfg, fresh_exec, fresh_exec, fresh_write, page_size, exec_prot,
                         true, true, false, page->generation);
    }
  }
  if (fresh_write != nullptr) {
    if (!alloc_detail::can_protect_anon_exec(page_size, exec_prot)) {
      (void)raw_sys::sys_munmap(fresh_write, page_size);
      (void)raw_sys::sys_munmap(fresh_exec, page_size);
      return {};
    }
    (void)raw_sys::sys_munmap(fresh_write, page_size);
    fresh_write = nullptr;
    void* priv_exec = raw_sys::sys_mmap(fresh_exec, page_size, PROT_READ | PROT_WRITE,
                                        MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0U);
    if (priv_exec != fresh_exec) {
      (void)raw_sys::sys_munmap(fresh_exec, page_size);
      return {};
    }
    uint32_t raw_mode = YUKIIHOOK_C_POOL_MAP_AUTO;
    char vma_name[32]{};
    const char* anon_name = nullptr;
    alloc_detail::snapshot_pool_policy(&raw_mode, nullptr, vma_name, &anon_name);
    if (anon_name != nullptr) raw_sys::sys_set_vma_anon_name(fresh_exec, page_size, anon_name);
  }
  uint64_t unpooled_gen = 0U;
  {
    ScopedPoolLocks lock(this);
    pool_detail::UnpooledPage* upage = allocate_unpooled_page_locked();
    if (upage == nullptr) {
      (void)raw_sys::sys_munmap(fresh_exec, page_size);
      return {};
    }
    needs_patch_lock_.store(true, std::memory_order_release);
    unpooled_gen = alloc_generation_locked();
    upage->base = fresh_exec;
    upage->page_size = page_size;
    upage->generation = unpooled_gen;
    upage->exec_prot = exec_prot;
    upage->is_rx = false;
    upage->unusable = false;
  }
#if defined(__aarch64__)
  if ((exec_prot & PROT_BTI) != 0) {
    anon_bti_registry::record(reinterpret_cast<uintptr_t>(fresh_exec), page_size);
  }
#endif
  return RawExecSlot(this, &cfg, fresh_exec, fresh_exec, nullptr, page_size, exec_prot, false, true,
                     false, unpooled_gen);
}

RawExecSlot SlotPoolCore::try_borrow_elf_gap(const Config& cfg, uintptr_t min_addr,
                                             uintptr_t max_addr, uintptr_t preferred,
                                             size_t page_size, int exec_prot,
                                             alloc_detail::SlotAcceptCallback accept_fn,
                                             void* accept_ctx, bool allow_dl_iterate) noexcept {
  (void)exec_prot;
  const alloc_detail::ElfGapCandidate best = alloc_detail::find_best_elf_gap_candidate(
      min_addr, max_addr, preferred, page_size, static_cast<size_t>(cfg.slot_size),
      kMaxSlotsPerPage, accept_fn, accept_ctx, allow_dl_iterate);
  if (best.gap_begin == 0U || best.slot_count == 0U) return {};

  int gap_exec_prot = PROT_READ | PROT_EXEC;
  {
    bounds_detail::ParsedVma gvma{};
    if (bounds_detail::query_covering_vma(best.page_base, &gvma) && (gvma.prot & PROT_WRITE) != 0) {
      gap_exec_prot |= PROT_WRITE;
    }
  }
#if defined(__aarch64__)
  if (page_preserve_prot_bti(best.page_base)) gap_exec_prot |= PROT_BTI;
#endif

  alloc_detail::ScopedUserspacePatchLock patch_lock(true);
  arena::LockGuard<arena::InternalMutex> lock(mutex_);
  needs_patch_lock_.store(true, std::memory_order_release);
  PoolPage* page = find_page_by_slot_locked(cfg, reinterpret_cast<const void*>(best.gap_begin));
  bool newly_created = false;
  if (page == nullptr) {
    page = allocate_page_entry_locked(cfg);
    if (page == nullptr) return {};
    newly_created = true;
    page->base = reinterpret_cast<void*>(best.gap_begin);
    page->page_base = reinterpret_cast<void*>(best.page_base);
    page->write_base = nullptr;
    page->page_size = page_size;
    page->generation = alloc_generation_locked();
    page->instance_token = best.instance_token;
    page->inode = best.inode;
    page->vma_offset = best.vma_offset;
    page->dev_major = best.dev_major;
    page->dev_minor = best.dev_minor;
    page->img_lo = best.img_lo;
    page->img_hi = best.img_hi;
    page->exec_prot = gap_exec_prot;
    page->slot_count = best.slot_count;
    page->is_rx = true;
    page->unusable = false;
    page->elf_gap = true;
    page->immortal_system = best.immortal;
    page->dead_init_cave = false;
  } else {
    if (page->unusable) return {};
    if (best.immortal) page->immortal_system = true;
  }
  const bool preverified_tok = best.instance_token != 0U;
  if (!verify_borrowed_page_vma(*page, false, best.instance_token, preverified_tok)) {
    const bool page_is_empty = (page->used_words[0] | page->used_words[1] | page->used_words[2] |
                                page->used_words[3]) == 0ULL;
    if (newly_created || page_is_empty) {
      const uintptr_t pb = reinterpret_cast<uintptr_t>(page->base);
      alloc_detail::borrowed_region_registry().release_in_range(
          pb, pb + (page->slot_count * static_cast<size_t>(cfg.slot_size)));
      *page = PoolPage{};
      prune_empty_segments_locked();
    } else {
      page->unusable = true;
    }
    return {};
  }
  for (size_t s = 0; s != page->slot_count; ++s) {
    if (slot_used(*page, s) || slot_poisoned(*page, s)) continue;
    const uintptr_t cand =
        reinterpret_cast<uintptr_t>(page->base) + (s * static_cast<size_t>(cfg.slot_size));
    if (cand < min_addr || cand > max_addr || !accept_fn(cand, accept_ctx)) continue;
    if (alloc_detail::borrowed_region_registry().overlaps(
            cand, cand + static_cast<size_t>(cfg.slot_size)))
      continue;
    if (!alloc_detail::verify_gap_padding(cand, static_cast<size_t>(cfg.slot_size))) {
      mark_slot_poisoned(*page, s);
      continue;
    }
    if (!alloc_detail::borrowed_region_registry().try_claim(
            cand, cand + static_cast<size_t>(cfg.slot_size)))
      continue;
    mark_slot(*page, s, true);
    return RawExecSlot(this, &cfg, reinterpret_cast<void*>(cand), page->page_base, nullptr,
                       page->page_size, page->exec_prot, true, false, true, page->generation);
  }
  if (page_empty(*page)) {
    *page = PoolPage{};
    prune_empty_segments_locked();
  }
  return {};
}

RawExecSlot SlotPoolCore::try_borrow_dead_init_cave(const Config& cfg, uintptr_t min_addr,
                                                    uintptr_t max_addr, uintptr_t preferred,
                                                    size_t page_size,
                                                    alloc_detail::SlotAcceptCallback accept_fn,
                                                    void* accept_ctx) noexcept {
  const alloc_detail::DeadInitCaveCandidate best = alloc_detail::find_best_dead_init_cave_candidate(
      min_addr, max_addr, preferred, page_size, static_cast<size_t>(cfg.slot_size),
      kMaxSlotsPerPage, accept_fn, accept_ctx);
  if (best.cave_begin == 0U || best.slot_count == 0U) return {};

  int cave_exec_prot = PROT_READ | PROT_EXEC;
  {
    bounds_detail::ParsedVma cvma{};
    if (bounds_detail::query_covering_vma(best.page_base, &cvma) && (cvma.prot & PROT_WRITE) != 0) {
      cave_exec_prot |= PROT_WRITE;
    }
  }
#if defined(__aarch64__)
  if (page_preserve_prot_bti(best.page_base)) cave_exec_prot |= PROT_BTI;
#endif

  alloc_detail::ScopedUserspacePatchLock patch_lock(true);
  arena::LockGuard<arena::InternalMutex> lock(mutex_);
  needs_patch_lock_.store(true, std::memory_order_release);
  PoolPage* page = find_page_by_slot_locked(cfg, reinterpret_cast<const void*>(best.cave_begin));
  if (page == nullptr) {
    page = allocate_page_entry_locked(cfg);
    if (page == nullptr) return {};
    page->base = reinterpret_cast<void*>(best.cave_begin);
    page->page_base = reinterpret_cast<void*>(best.page_base);
    page->write_base = nullptr;
    page->page_size = page_size;
    page->generation = alloc_generation_locked();
    page->instance_token = 0U;
    page->inode = best.inode;
    page->vma_offset = best.vma_offset;
    page->dev_major = best.dev_major;
    page->dev_minor = best.dev_minor;
    page->img_lo = best.img_lo;
    page->img_hi = best.img_hi;
    page->exec_prot = cave_exec_prot;
    page->slot_count = best.slot_count;
    page->is_rx = true;
    page->unusable = false;
    page->elf_gap = true;
    page->immortal_system = true;
    page->dead_init_cave = true;
  } else if (page->unusable) {
    return {};
  }
  if (!verify_borrowed_page_vma(*page, false)) {
    if (page_empty(*page)) {
      const uintptr_t pb = reinterpret_cast<uintptr_t>(page->base);
      alloc_detail::borrowed_region_registry().release_in_range(
          pb, pb + (page->slot_count * static_cast<size_t>(cfg.slot_size)));
      *page = PoolPage{};
      prune_empty_segments_locked();
    } else {
      page->unusable = true;
    }
    return {};
  }
  for (size_t s = 0U; s != page->slot_count; ++s) {
    if (slot_used(*page, s)) continue;
    const uintptr_t cand =
        reinterpret_cast<uintptr_t>(page->base) + (s * static_cast<size_t>(cfg.slot_size));
    if (cand < min_addr || cand > max_addr || !accept_fn(cand, accept_ctx)) continue;
    if (!alloc_detail::borrowed_region_registry().try_claim(
            cand, cand + static_cast<size_t>(cfg.slot_size)))
      continue;
    mark_slot(*page, s, true);
    return RawExecSlot(this, &cfg, reinterpret_cast<void*>(cand), page->page_base, nullptr,
                       page->page_size, page->exec_prot, true, false, true, page->generation);
  }
  if (page_empty(*page)) {
    *page = PoolPage{};
    prune_empty_segments_locked();
  }
  return {};
}

uint64_t SlotPoolCore::alloc_generation_locked() noexcept {
  uint64_t g = ++last_generation_;
  if (g == 0U) g = ++last_generation_;
  return g;
}

TrampolinePool& trampoline_pool() {
  static TrampolinePool pool;
  return pool;
}

IslandPool& island_pool() {
  static IslandPool pool;
  return pool;
}

MiniIslandPool& mini_island_pool() {
  static MiniIslandPool pool;
  return pool;
}

bool pools_idle() {
  return trampoline_pool().idle() && island_pool().idle() && mini_island_pool().idle() &&
         alloc_detail::borrowed_region_registry().idle();
}

bool pools_strictly_empty() noexcept {
  return trampoline_pool().strictly_empty() && island_pool().strictly_empty() &&
         mini_island_pool().strictly_empty() &&
         alloc_detail::borrowed_region_registry().strictly_empty();
}

void drain_all_retired(bool force) {
  trampoline_pool().drain_retired(force);
  island_pool().drain_retired(force);
  mini_island_pool().drain_retired(force);
}

bool finalize_all_tx_pool_pages(pid_t tid) noexcept {
  const bool ok0 = trampoline_pool().finalize_tx_pages_for_tid(tid);
  const bool ok1 = island_pool().finalize_tx_pages_for_tid(tid);
  const bool ok2 = mini_island_pool().finalize_tx_pages_for_tid(tid);
  return ok0 && ok1 && ok2;
}

bool finalize_all_foreign_tx_pool_pages(pid_t keep_tid) noexcept {
  const bool ok0 = trampoline_pool().finalize_foreign_tx_pages(keep_tid);
  const bool ok1 = island_pool().finalize_foreign_tx_pages(keep_tid);
  const bool ok2 = mini_island_pool().finalize_foreign_tx_pages(keep_tid);
  return ok0 && ok1 && ok2;
}

void notify_all_pools_parent_forked() noexcept {
  alloc_detail::on_memfd_fork_bump();
  trampoline_pool().notify_parent_forked();
  island_pool().notify_parent_forked();
  mini_island_pool().notify_parent_forked();
}

void set_pools_host_fork_dispatcher_active(bool active) noexcept {
  alloc_detail::host_fork_dispatcher_active_state().store(active, std::memory_order_release);
}

bool pools_registered_native_atfork() noexcept {
  return alloc_detail::memfd_native_atfork_installed_state().load(std::memory_order_acquire);
}

void sanitize_all_pools_after_fork_child(pid_t parent_tid, pid_t child_tid) noexcept {
  alloc_detail::on_memfd_fork_bump();
  alloc_detail::sanitize_memfd_fork_tracker_after_fork_child();
  alloc_detail::pool_policy_state().mutex.reset_after_fork();
  alloc_detail::borrowed_region_registry().sanitize_after_fork_child();
  trampoline_pool().sanitize_after_fork_child(parent_tid, child_tid);
  island_pool().sanitize_after_fork_child(parent_tid, child_tid);
  mini_island_pool().sanitize_after_fork_child(parent_tid, child_tid);
}

void invalidate_elf_gaps_in_range(uintptr_t start, size_t size, uint64_t instance_token) noexcept {
#if YUKIIHOOK_ENABLE_SYMBOL_RESOLVER
  if (instance_token == 0U && size != 0U) {
    bounds_detail::ParsedVma vma{};
    if (bounds_detail::query_covering_vma(start, &vma) && vma.inode != 0ULL) {
      sym_cache::invalidate_cached_inode(vma.dev_major, vma.dev_minor, vma.inode);
    }
  }
#endif
  trampoline_pool().invalidate_range(start, size, instance_token);
  island_pool().invalidate_range(start, size, instance_token);
  mini_island_pool().invalidate_range(start, size, instance_token);
}

int32_t set_pool_policy_internal(const yukiihook_c_pool_policy* policy) noexcept {
  alloc_detail::PoolPolicyState& st = alloc_detail::pool_policy_state();
  if (policy == nullptr) {
    arena::LockGuard<arena::InternalMutex> lock(st.mutex);
    st.mapping_mode = YUKIIHOOK_C_POOL_MAP_AUTO;
#if YUKIIHOOK_ENABLE_VMA_NAMING
    st.name_vmas = 1U;
    memset(st.vma_name, 0, sizeof(st.vma_name));
    memcpy(st.vma_name, "yukiihook", 10U);
    arena::configure_arena_vma_naming(true, "yukiihook_arena");
#else
    st.name_vmas = 0U;
    memset(st.vma_name, 0, sizeof(st.vma_name));
    arena::configure_arena_vma_naming(false, "");
#endif
    return YUKIIHOOK_C_SUCCESS;
  }
  if (policy->struct_size != sizeof(*policy) || policy->reserved != 0U ||
      policy->mapping_mode > YUKIIHOOK_C_POOL_MAP_MEMFD_STEALTH || policy->name_vmas > 1U) {
    return YUKIIHOOK_C_INVALID_ARGUMENT;
  }
  bool has_nul = false;
  for (size_t i = 0; i != sizeof(policy->vma_name); ++i) {
    if (policy->vma_name[i] == '\0') {
      has_nul = true;
      break;
    }
  }
  if (!has_nul) return YUKIIHOOK_C_INVALID_ARGUMENT;
  {
    arena::LockGuard<arena::InternalMutex> lock(st.mutex);
    st.mapping_mode = policy->mapping_mode;
    st.name_vmas = policy->name_vmas;
    memset(st.vma_name, 0, sizeof(st.vma_name));
    size_t len = 0U;
    while (len + 1U < sizeof(st.vma_name) && policy->vma_name[len] != '\0') {
      st.vma_name[len] = policy->vma_name[len];
      ++len;
    }
    st.vma_name[len] = '\0';
  }
  arena::configure_arena_vma_naming(policy->name_vmas != 0U, policy->vma_name);
  return YUKIIHOOK_C_SUCCESS;
}

int32_t get_pool_policy_internal(yukiihook_c_pool_policy* out_policy) noexcept {
  if (out_policy == nullptr) return YUKIIHOOK_C_NULL_POINTER;
  if (out_policy->struct_size != sizeof(*out_policy)) return YUKIIHOOK_C_INVALID_ARGUMENT;
  alloc_detail::PoolPolicyState& st = alloc_detail::pool_policy_state();
  arena::LockGuard<arena::InternalMutex> lock(st.mutex);
  out_policy->mapping_mode = st.mapping_mode;
  out_policy->name_vmas = st.name_vmas;
  out_policy->reserved = 0U;
  memcpy(out_policy->vma_name, st.vma_name, sizeof(out_policy->vma_name));
  return YUKIIHOOK_C_SUCCESS;
}

int32_t enumerate_owned_mappings_internal(yukiihook_c_owned_mapping* out_records, size_t capacity,
                                          size_t* out_total) noexcept {
  if (out_total == nullptr || (capacity != 0U && out_records == nullptr))
    return YUKIIHOOK_C_NULL_POINTER;
  size_t count = 0U;
  auto emit_one = [&](const yukiihook_c_owned_mapping& rec) noexcept {
    if (count < capacity && out_records != nullptr) out_records[count] = rec;
    ++count;
  };
  trampoline_pool().enumerate_mappings(YUKIIHOOK_C_MAPPING_TRAMPOLINE_RX,
                                       YUKIIHOOK_C_MAPPING_TRAMPOLINE_RW, emit_one);
  island_pool().enumerate_mappings(YUKIIHOOK_C_MAPPING_ISLAND_RX, YUKIIHOOK_C_MAPPING_ISLAND_RW,
                                   emit_one);
  mini_island_pool().enumerate_mappings(YUKIIHOOK_C_MAPPING_ISLAND_RX,
                                        YUKIIHOOK_C_MAPPING_ISLAND_RW, emit_one);
  arena::enumerate_arena_mappings([&](const arena::OwnedMappingSnapshot& snap) noexcept {
    yukiihook_c_owned_mapping rec{};
    rec.struct_size = sizeof(rec);
    rec.kind = YUKIIHOOK_C_MAPPING_ARENA_RW;
    rec.prot = static_cast<uint32_t>(PROT_READ | PROT_WRITE);
    rec.generation = snap.generation;
    rec.base = snap.base;
    rec.size = snap.size;
    emit_one(rec);
  });
#if YUKIIHOOK_ENABLE_SYMBOL_RESOLVER
  sym_cache::enumerate_cached_mappings([&](const arena::OwnedMappingSnapshot& snap) noexcept {
    yukiihook_c_owned_mapping rec{};
    rec.struct_size = sizeof(rec);
    rec.kind = YUKIIHOOK_C_MAPPING_ARENA_RW;
    rec.prot = static_cast<uint32_t>(PROT_READ | PROT_WRITE);
    rec.generation = snap.generation;
    rec.base = snap.base;
    rec.size = snap.size;
    emit_one(rec);
  });
#endif
  {
    uintptr_t rec_base = 0U;
    size_t rec_size = 0U;
    if (recorder::enumerate_recorder_mapping(&rec_base, &rec_size)) {
      yukiihook_c_owned_mapping rec{};
      rec.struct_size = sizeof(rec);
      rec.kind = YUKIIHOOK_C_MAPPING_ARENA_RW;
      rec.prot = static_cast<uint32_t>(PROT_READ | PROT_WRITE);
      rec.generation = 0U;
      rec.base = rec_base;
      rec.size = rec_size;
      emit_one(rec);
    }
  }
  {
    uintptr_t q_base = 0U;
    size_t q_size = 0U;
    if (enumerate_quiesce_mapping(&q_base, &q_size)) {
      yukiihook_c_owned_mapping rec{};
      rec.struct_size = sizeof(rec);
      rec.kind = YUKIIHOOK_C_MAPPING_ARENA_RW;
      rec.prot = static_cast<uint32_t>(PROT_READ | PROT_WRITE);
      rec.generation = 0U;
      rec.base = q_base;
      rec.size = q_size;
      emit_one(rec);
    }
  }
  *out_total = count;
  return count <= capacity ? YUKIIHOOK_C_SUCCESS : YUKIIHOOK_C_INSUFFICIENT_CAPACITY;
}

}  // namespace yukiihook
