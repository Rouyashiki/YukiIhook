// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Rouyashiki <https://rouyashiki.org>

#include "internal/patch_backend.hpp"

#include <sys/mman.h>
#include <sys/syscall.h>
#include <unistd.h>

#include <atomic>
#include <cstring>
#include <type_traits>

#include "internal/arena.hpp"
#include "internal/bounds.hpp"
#include "internal/lifecycle.hpp"
#include "internal/pool.hpp"
#include "internal/quiesce.hpp"
#include "internal/raw_sys.hpp"
#include "internal/sig_guard.hpp"
#include "internal/sync.hpp"
#include "internal/zero_tls.hpp"

namespace yukiihook::detail {

namespace {

struct BackendRegistry {
  arena::InternalMutex mutex{};
  bool initialized = false;
  yukiihook_c_patch_backend active{};
};

static_assert(std::is_trivially_destructible_v<BackendRegistry>,
              "BackendRegistry must remain trivially destructible");

BackendRegistry& backend_registry() noexcept {
  static BackendRegistry registry;
  return registry;
}

std::atomic<yukiihook_c_patch_checked_fn> g_public_userspace_patch_fn{nullptr};
std::atomic<bool> g_active_backend_allows_userspace_quiesce{true};
std::atomic<uint32_t> g_quiescer_oom_suppressed{0U};

[[nodiscard]] yukiihook_c_patch_backend default_userspace_backend() noexcept {
  yukiihook_c_patch_backend backend{};
  backend.struct_size = sizeof(backend);
  backend.kind = YUKIIHOOK_C_BACKEND_USERSPACE;
  backend.patch_checked = userspace_patch_checked;
  backend.discard_cow = nullptr;
  backend.user_data = nullptr;
  backend.capabilities = YUKIIHOOK_C_BACKEND_CAP_NONE;
  backend.reserved = 0U;
  backend.pause_blocked_peers = nullptr;
  backend.resume_blocked_peers = nullptr;
  return backend;
}

constexpr size_t kBackendSizeV1Base = offsetof(yukiihook_c_patch_backend, capabilities);
constexpr size_t kBackendSizeV2Base = offsetof(yukiihook_c_patch_backend, pause_blocked_peers);
constexpr uint32_t kKnownBackendCaps =
    YUKIIHOOK_C_BACKEND_CAP_CROSS_PAGE | YUKIIHOOK_C_BACKEND_CAP_NO_USERSPACE_QUIESCE |
    YUKIIHOOK_C_BACKEND_CAP_KERNEL_ICACHE_SYNC | YUKIIHOOK_C_BACKEND_CAP_NO_COW;

[[nodiscard]] bool valid_backend_size(uint32_t struct_size) noexcept {
  return struct_size == kBackendSizeV1Base || struct_size == kBackendSizeV2Base ||
         struct_size == sizeof(yukiihook_c_patch_backend);
}

[[nodiscard]] int32_t normalize_backend(const void* raw_input,
                                        yukiihook_c_patch_backend* out) noexcept {
  if (raw_input == nullptr || out == nullptr) return YUKIIHOOK_C_NULL_POINTER;
  uint32_t input_size = 0U;
  memcpy(&input_size, raw_input, sizeof(input_size));
  if (!valid_backend_size(input_size)) return YUKIIHOOK_C_INVALID_ARGUMENT;

  yukiihook_c_patch_backend normalized{};
  memcpy(&normalized, raw_input, input_size);
  normalized.struct_size = sizeof(normalized);
  if ((normalized.capabilities & ~kKnownBackendCaps) != 0U || normalized.reserved != 0U)
    return YUKIIHOOK_C_INVALID_ARGUMENT;
  if ((normalized.pause_blocked_peers != nullptr) != (normalized.resume_blocked_peers != nullptr))
    return YUKIIHOOK_C_INVALID_ARGUMENT;

  switch (normalized.kind) {
    case YUKIIHOOK_C_BACKEND_USERSPACE:
      if (normalized.capabilities != YUKIIHOOK_C_BACKEND_CAP_NONE ||
          normalized.pause_blocked_peers != nullptr || normalized.resume_blocked_peers != nullptr)
        return YUKIIHOOK_C_INVALID_ARGUMENT;
      if (normalized.patch_checked == nullptr ||
          normalized.patch_checked == g_public_userspace_patch_fn.load(std::memory_order_acquire)) {
        normalized.patch_checked = userspace_patch_checked;
      }
      *out = normalized;
      return YUKIIHOOK_C_SUCCESS;
    case YUKIIHOOK_C_BACKEND_KERNEL:
    case YUKIIHOOK_C_BACKEND_CUSTOM:
      if (normalized.patch_checked == nullptr) return YUKIIHOOK_C_INVALID_ARGUMENT;
      *out = normalized;
      return YUKIIHOOK_C_SUCCESS;
    case YUKIIHOOK_C_BACKEND_AUTO:
      if (normalized.patch_checked != nullptr || normalized.discard_cow != nullptr ||
          normalized.capabilities != YUKIIHOOK_C_BACKEND_CAP_NONE ||
          normalized.pause_blocked_peers != nullptr || normalized.resume_blocked_peers != nullptr)
        return YUKIIHOOK_C_INVALID_ARGUMENT;
      *out = default_userspace_backend();
      return YUKIIHOOK_C_SUCCESS;
    default:
      return YUKIIHOOK_C_INVALID_ARGUMENT;
  }
}

struct PageMappingInfo {
  bool found = false;
  bool readable = false;
  bool is_private = false;
  bool is_file_backed = false;
  bool contains_patcher = false;
  int prot = 0;
};

[[nodiscard]] PageMappingInfo query_page_mapping(uintptr_t page, size_t page_size,
                                                 uintptr_t patcher_pc) noexcept {
  PageMappingInfo info{};
  const uintptr_t untagged_patcher = strip_pac_insn_ptr(patcher_pc) & ~uintptr_t{1};
  bounds_detail::ParsedVma vma{};
  if (bounds_detail::query_covering_vma(page, &vma)) {
    if (page >= vma.begin && page <= UINTPTR_MAX - page_size && page + page_size <= vma.end) {
      info.found = true;
      info.readable = (vma.prot & PROT_READ) != 0;
      info.is_private = vma.is_private;
      info.is_file_backed = vma.inode != 0ULL || vma.dev_major != 0U || vma.dev_minor != 0U;
      info.contains_patcher = untagged_patcher >= vma.begin && untagged_patcher < vma.end;
      info.prot = vma.prot;
    }
    return info;
  }

  bounds_detail::RawProcReader reader("/proc/self/maps");
  if (!reader.valid()) return info;
  char line[1536];
  while (reader.next_line(line, sizeof(line))) {
    if (!bounds_detail::parse_maps_full_line(line, &vma)) continue;
    if (page >= vma.begin && page <= UINTPTR_MAX - page_size && page + page_size <= vma.end) {
      info.found = true;
      info.readable = (vma.prot & PROT_READ) != 0;
      info.is_private = vma.is_private;
      info.is_file_backed = vma.inode != 0ULL || vma.dev_major != 0U || vma.dev_minor != 0U;
      info.contains_patcher = untagged_patcher >= vma.begin && untagged_patcher < vma.end;
      info.prot = vma.prot;
      break;
    }
    if (vma.begin > page) break;
  }
  return info;
}

[[nodiscard]] bool pc_in_page(uintptr_t pc, uintptr_t page, size_t page_size) noexcept {
  const uintptr_t untagged = strip_pac_insn_ptr(pc) & ~uintptr_t{1};
  return untagged >= page && untagged < page + page_size;
}

#if defined(__x86_64__) || defined(__i386__)
template <typename Word>
[[nodiscard]] bool compare_exchange_code_word(uintptr_t addr, Word expected,
                                              Word replacement) noexcept {
  static_assert(sizeof(Word) == 2U || sizeof(Word) == 4U ||
                (sizeof(uintptr_t) == 8U && sizeof(Word) == 8U));
  auto& destination = *reinterpret_cast<volatile Word*>(addr);
  uint8_t success = 0U;
  // Keep ordinary input reads instrumented, while the instruction-storage CAS
  // itself uses hardware flags and a full compiler/hardware memory barrier.
  asm volatile("lock cmpxchg %3,%1\n\tsete %0"
               : "=q"(success), "+m"(destination), "+a"(expected)
               : "r"(replacement)
               : "cc", "memory");
  return success != 0U;
}
#endif

[[nodiscard]] bool write_patch_bytes(uintptr_t addr, const void* expected, const void* replacement,
                                     size_t len, bool single_word_atomic) noexcept {
  if (len == 2U && (addr & 1U) == 0U) {
    uint16_t exp_hw = 0;
    uint16_t rep_hw = 0;
    memcpy(&exp_hw, expected, sizeof(exp_hw));
    memcpy(&rep_hw, replacement, sizeof(rep_hw));
#if defined(__x86_64__) || defined(__i386__)
    return compare_exchange_code_word(addr, exp_hw, rep_hw);
#else
    return __atomic_compare_exchange_n(reinterpret_cast<uint16_t*>(addr), &exp_hw, rep_hw, false,
                                       __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST);
#endif
  }
  if (len == 4U && (addr & 3U) == 0U) {
    uint32_t exp_word = 0;
    uint32_t rep_word = 0;
    memcpy(&exp_word, expected, sizeof(exp_word));
    memcpy(&rep_word, replacement, sizeof(rep_word));
#if defined(__x86_64__) || defined(__i386__)
    return compare_exchange_code_word(addr, exp_word, rep_word);
#else
    return __atomic_compare_exchange_n(reinterpret_cast<uint32_t*>(addr), &exp_word, rep_word,
                                       false, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST);
#endif
  }
#if UINTPTR_MAX == UINT64_MAX
  if (single_word_atomic && len == 8U && (addr & 7U) == 0U) {
    uint64_t exp_word = 0;
    uint64_t rep_word = 0;
    memcpy(&exp_word, expected, sizeof(exp_word));
    memcpy(&rep_word, replacement, sizeof(rep_word));
#if defined(__x86_64__)
    return compare_exchange_code_word(addr, exp_word, rep_word);
#else
    return __atomic_compare_exchange_n(reinterpret_cast<uint64_t*>(addr), &exp_word, rep_word,
                                       false, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST);
#endif
  }
#else
  (void)single_word_atomic;
#endif
  if (!sig_guard::safe_bytes_equal_no_plt(addr, expected, len)) return false;
  alloc_detail::copy_executable_bytes(reinterpret_cast<void*>(addr),
                                      static_cast<const uint8_t*>(replacement), len);
  __atomic_thread_fence(__ATOMIC_RELEASE);
  return true;
}

[[nodiscard]] bool write_patch_bytes_direct_rw(uintptr_t addr, const void* expected,
                                               const void* replacement, size_t len,
                                               bool single_word_atomic) noexcept {
  const auto* exp_b = static_cast<const uint8_t*>(expected);
  const auto* rep_b = static_cast<const uint8_t*>(replacement);
  if (len == 2U && (addr & 1U) == 0U) {
    uint16_t exp_hw = static_cast<uint16_t>(uint16_t{exp_b[0]} | (uint16_t{exp_b[1]} << 8U));
    uint16_t rep_hw = static_cast<uint16_t>(uint16_t{rep_b[0]} | (uint16_t{rep_b[1]} << 8U));
#if __BYTE_ORDER__ == __ORDER_BIG_ENDIAN__
    exp_hw = __builtin_bswap16(exp_hw);
    rep_hw = __builtin_bswap16(rep_hw);
#endif
#if defined(__x86_64__) || defined(__i386__)
    return compare_exchange_code_word(addr, exp_hw, rep_hw);
#else
    return __atomic_compare_exchange_n(reinterpret_cast<uint16_t*>(addr), &exp_hw, rep_hw, false,
                                       __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST);
#endif
  }
  if (len == 4U && (addr & 3U) == 0U) {
    uint32_t exp_word = uint32_t{exp_b[0]} | (uint32_t{exp_b[1]} << 8U) |
                        (uint32_t{exp_b[2]} << 16U) | (uint32_t{exp_b[3]} << 24U);
    uint32_t rep_word = uint32_t{rep_b[0]} | (uint32_t{rep_b[1]} << 8U) |
                        (uint32_t{rep_b[2]} << 16U) | (uint32_t{rep_b[3]} << 24U);
#if __BYTE_ORDER__ == __ORDER_BIG_ENDIAN__
    exp_word = __builtin_bswap32(exp_word);
    rep_word = __builtin_bswap32(rep_word);
#endif
#if defined(__x86_64__) || defined(__i386__)
    return compare_exchange_code_word(addr, exp_word, rep_word);
#else
    return __atomic_compare_exchange_n(reinterpret_cast<uint32_t*>(addr), &exp_word, rep_word,
                                       false, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST);
#endif
  }
#if UINTPTR_MAX == UINT64_MAX
  if (single_word_atomic && len == 8U && (addr & 7U) == 0U) {
    uint64_t exp_word = 0ULL;
    uint64_t rep_word = 0ULL;
    for (size_t i = 0U; i != 8U; ++i) {
      exp_word |= uint64_t{exp_b[i]} << (i * 8U);
      rep_word |= uint64_t{rep_b[i]} << (i * 8U);
    }
#if __BYTE_ORDER__ == __ORDER_BIG_ENDIAN__
    exp_word = __builtin_bswap64(exp_word);
    rep_word = __builtin_bswap64(rep_word);
#endif
#if defined(__x86_64__)
    return compare_exchange_code_word(addr, exp_word, rep_word);
#else
    return __atomic_compare_exchange_n(reinterpret_cast<uint64_t*>(addr), &exp_word, rep_word,
                                       false, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST);
#endif
  }
#else
  (void)single_word_atomic;
#endif
  auto* dst = reinterpret_cast<volatile uint8_t*>(addr);
  for (size_t i = 0U; i != len; ++i) {
    if (dst[i] != exp_b[i]) return false;
  }
#if defined(__x86_64__) || defined(__i386__)
  alloc_detail::copy_executable_bytes(reinterpret_cast<void*>(addr), rep_b, len);
#else
  for (size_t i = 0U; i != len; ++i) dst[i] = rep_b[i];
#endif
  __atomic_thread_fence(__ATOMIC_RELEASE);
  return true;
}

[[nodiscard]] bool flush_icache_while_quiesced(uintptr_t addr, size_t len) noexcept {
  if (len == 0 || addr > UINTPTR_MAX - len) return true;
#if defined(__arm__) && defined(__ANDROID__)
  return !raw_sys::is_syscall_error(lifecycle_detail::raw_call(0x0f0002, addr, addr + len, 0));
#else
  bool flushed = false;
  const bool ok = sig_guard::guarded_run_no_plt(
      [&]() noexcept { flushed = raw_sys::raw_flush_icache_range(addr, addr + len); });
  return ok && flushed;
#endif
}

#if defined(__aarch64__)
struct PreQuiesceBtiCache {
#if YUKIIHOOK_PROFILE_LITE
  static constexpr size_t kCap = 16U;
#else
  static constexpr size_t kCap = 64U;
#endif
  struct OverflowEntry {
    uintptr_t page = 0U;
    bool has_bti = false;
  };
  uintptr_t page[kCap]{};
  bool has_bti[kCap]{};
  uint8_t count = 0U;
  OverflowEntry* overflow = nullptr;
  size_t overflow_count = 0U;
  size_t overflow_cap = 0U;
  size_t overflow_map_bytes = 0U;
};

inline void release_bti_cache_overflow(PreQuiesceBtiCache& cache) noexcept {
  if (cache.overflow != nullptr && cache.overflow_map_bytes != 0U) {
    (void)raw_sys::sys_munmap(cache.overflow, cache.overflow_map_bytes);
  }
  cache.overflow = nullptr;
  cache.overflow_count = 0U;
  cache.overflow_cap = 0U;
  cache.overflow_map_bytes = 0U;
}
#endif

struct PatchBackendTlsState {
#if defined(__aarch64__)
  PreQuiesceBtiCache bti_cache{};
#endif
  bool xom_flushed = false;
  bool has_quiescer_override = false;
  ActivePeerQuiescer quiescer_override{};
};

inline void cleanup_patch_backend_tls(PatchBackendTlsState& st) noexcept {
#if defined(__aarch64__)
  release_bti_cache_overflow(st.bti_cache);
#else
  (void)st;
#endif
}

#if YUKIIHOOK_PROFILE_LITE
constexpr size_t kPatchBackendTlsInlineCap = 16U;
#else
constexpr size_t kPatchBackendTlsInlineCap = 64U;
#endif

inline zero_tls::ThreadTable<PatchBackendTlsState, kPatchBackendTlsInlineCap,
                             cleanup_patch_backend_tls>& patch_backend_tls_table() noexcept {
  static zero_tls::ThreadTable<PatchBackendTlsState, kPatchBackendTlsInlineCap,
                               cleanup_patch_backend_tls>
      table;
  return table;
}

inline bool get_tls_xom_flushed() noexcept {
  if (const PatchBackendTlsState* st = patch_backend_tls_table().find_current()) {
    return st->xom_flushed;
  }
  return false;
}

inline void set_tls_xom_flushed(bool v) noexcept {
  if (PatchBackendTlsState* st = patch_backend_tls_table().get_or_create()) {
    st->xom_flushed = v;
  }
}

#if defined(__aarch64__)
inline void record_bti_cache_page(uintptr_t target) noexcept {
  PatchBackendTlsState* tls = patch_backend_tls_table().get_or_create();
  if (tls == nullptr) return;
  PreQuiesceBtiCache& cache = tls->bti_cache;
  const size_t ps = raw_sys::page_size();
  if (ps == 0U) return;
  const uintptr_t p = target - (target % ps);
  for (uint8_t i = 0U; i != cache.count; ++i) {
    if (cache.page[i] == p) return;
  }
  for (size_t i = 0U; i != cache.overflow_count; ++i) {
    if (cache.overflow[i].page == p) return;
  }
  const bool bti = page_preserve_prot_bti(target, true);
  if (cache.count < PreQuiesceBtiCache::kCap) {
    const uint8_t idx = cache.count++;
    cache.page[idx] = p;
    cache.has_bti[idx] = bti;
    return;
  }
  if (cache.overflow_count >= cache.overflow_cap) {
    const size_t next_cap = cache.overflow_cap == 0U ? 128U : (cache.overflow_cap * 2U);
    if (next_cap > 65536U) return;
    const size_t raw_bytes = next_cap * sizeof(PreQuiesceBtiCache::OverflowEntry);
    const size_t map_bytes = (raw_bytes + ps - 1U) & ~(ps - 1U);
    void* mem = raw_sys::sys_mmap(nullptr, map_bytes, PROT_READ | PROT_WRITE,
                                  MAP_PRIVATE | MAP_ANONYMOUS, -1, 0U);
    if (mem == MAP_FAILED) return;
    auto* next_arr = static_cast<PreQuiesceBtiCache::OverflowEntry*>(mem);
    if (cache.overflow != nullptr && cache.overflow_count != 0U) {
      memcpy(next_arr, cache.overflow,
             cache.overflow_count * sizeof(PreQuiesceBtiCache::OverflowEntry));
    }
    if (cache.overflow != nullptr && cache.overflow_map_bytes != 0U) {
      (void)raw_sys::sys_munmap(cache.overflow, cache.overflow_map_bytes);
    }
    cache.overflow = next_arr;
    cache.overflow_cap = next_cap;
    cache.overflow_map_bytes = map_bytes;
  }
  cache.overflow[cache.overflow_count++] = {p, bti};
}

struct ScopedPreQuiesceBti {
  PreQuiesceBtiCache saved{};
  bool active = false;
  ScopedPreQuiesceBti(bool enable, uintptr_t target, bool is_single_page,
                      uintptr_t split_boundary) noexcept {
    if (!enable) return;
    PatchBackendTlsState* tls = patch_backend_tls_table().get_or_create();
    if (tls == nullptr) return;
    active = true;
    saved = tls->bti_cache;
    tls->bti_cache = {};
    record_bti_cache_page(target);
    if (!is_single_page && split_boundary != 0U) {
      record_bti_cache_page(split_boundary);
    }
  }
  ~ScopedPreQuiesceBti() noexcept {
    if (active) {
      if (PatchBackendTlsState* tls = patch_backend_tls_table().find_current()) {
        release_bti_cache_overflow(tls->bti_cache);
        tls->bti_cache = saved;
      }
    }
  }
};

[[nodiscard]] bool lookup_pre_quiesce_bti(uintptr_t page, bool* out_bti) noexcept {
  const PatchBackendTlsState* tls = patch_backend_tls_table().find_current();
  if (tls == nullptr) return false;
  const PreQuiesceBtiCache& cache = tls->bti_cache;
  for (uint8_t i = 0U; i != cache.count; ++i) {
    if (cache.page[i] == page) {
      *out_bti = cache.has_bti[i];
      return true;
    }
  }
  for (size_t i = 0U; i != cache.overflow_count; ++i) {
    if (cache.overflow[i].page == page) {
      *out_bti = cache.overflow[i].has_bti;
      return true;
    }
  }
  return false;
}
#endif

arena::InternalRecursiveMutex& userspace_patch_lock() noexcept {
  static arena::InternalRecursiveMutex instance;
  return instance;
}

std::atomic<pid_t> g_batch_quiesced_tid{0};

}  // namespace

void set_thread_batch_quiesced(bool active) noexcept {
  g_batch_quiesced_tid.store(active ? raw_sys::sys_gettid() : 0, std::memory_order_release);
}

bool is_thread_batch_quiesced() noexcept {
  const pid_t cur = g_batch_quiesced_tid.load(std::memory_order_acquire);
  return cur != 0 && cur == raw_sys::sys_gettid();
}

void prewarm_batch_bti_range(uintptr_t addr, size_t len) noexcept {
#if defined(__aarch64__)
  if (len == 0U || addr > UINTPTR_MAX - len) return;
  record_bti_cache_page(addr);
  const size_t ps = raw_sys::page_size();
  if (ps != 0U) {
    const uintptr_t last = addr + len - 1U;
    if ((last - (last % ps)) != (addr - (addr % ps))) {
      record_bti_cache_page(last);
    }
  }
#else
  (void)addr;
  (void)len;
#endif
}

void clear_batch_bti_cache() noexcept {
#if defined(__aarch64__)
  if (PatchBackendTlsState* tls = patch_backend_tls_table().find_current()) {
    release_bti_cache_overflow(tls->bti_cache);
    tls->bti_cache = {};
  }
#endif
}

void acquire_userspace_patch_lock() noexcept { userspace_patch_lock().lock(); }

void release_userspace_patch_lock() noexcept { userspace_patch_lock().unlock(); }

void register_public_userspace_patch_fn(yukiihook_c_patch_checked_fn fn) noexcept {
  g_public_userspace_patch_fn.store(fn, std::memory_order_release);
}

bool is_builtin_userspace_patch_fn(yukiihook_c_patch_checked_fn fn) noexcept {
  if (fn == nullptr) return false;
  if (fn == userspace_patch_checked) return true;
  const auto pub = g_public_userspace_patch_fn.load(std::memory_order_acquire);
  return pub != nullptr && fn == pub;
}

bool active_backend_allows_userspace_quiesce() noexcept {
  return g_active_backend_allows_userspace_quiesce.load(std::memory_order_acquire);
}

int32_t set_active_backend(const yukiihook_c_patch_backend* backend) noexcept {
  yukiihook_c_patch_backend resolved = default_userspace_backend();
  if (backend != nullptr) {
    const int32_t rc = normalize_backend(static_cast<const void*>(backend), &resolved);
    if (rc != YUKIIHOOK_C_SUCCESS) return rc;
  }
  BackendRegistry& reg = backend_registry();
  arena::LockGuard<arena::InternalMutex> lock(reg.mutex);
  reg.active = resolved;
  reg.initialized = true;
  g_active_backend_allows_userspace_quiesce.store(
      (resolved.capabilities & YUKIIHOOK_C_BACKEND_CAP_NO_USERSPACE_QUIESCE) == 0U,
      std::memory_order_release);
  return YUKIIHOOK_C_SUCCESS;
}

int32_t get_active_backend(yukiihook_c_patch_backend* out_backend) noexcept {
  if (out_backend == nullptr) return YUKIIHOOK_C_NULL_POINTER;
  uint32_t req_size = 0U;
  memcpy(&req_size, static_cast<const void*>(out_backend), sizeof(req_size));
  if (!valid_backend_size(req_size)) return YUKIIHOOK_C_INVALID_ARGUMENT;
  yukiihook_c_patch_backend snapshot{};
  {
    BackendRegistry& reg = backend_registry();
    arena::LockGuard<arena::InternalMutex> lock(reg.mutex);
    if (!reg.initialized) {
      reg.active = default_userspace_backend();
      reg.initialized = true;
    }
    snapshot = reg.active;
  }
  if (snapshot.kind == YUKIIHOOK_C_BACKEND_USERSPACE &&
      snapshot.patch_checked == userspace_patch_checked) {
    if (const auto pub_fn = g_public_userspace_patch_fn.load(std::memory_order_acquire);
        pub_fn != nullptr) {
      snapshot.patch_checked = pub_fn;
    }
  }
  snapshot.struct_size = req_size;
  memcpy(static_cast<void*>(out_backend), &snapshot, req_size);
  return YUKIIHOOK_C_SUCCESS;
}

ScopedPeerQuiescerOverride::ScopedPeerQuiescerOverride(
    ActivePeerQuiescer override_quiescer) noexcept {
  PatchBackendTlsState* tls = patch_backend_tls_table().get_or_create();
  if (tls == nullptr) {
    g_quiescer_oom_suppressed.fetch_add(1U, std::memory_order_acq_rel);
    oom_suppressed_ = true;
    owner_pid_ = raw_sys::sys_getpid();
    return;
  }
  active_ = true;
  prev_has_override_ = tls->has_quiescer_override;
  prev_override_ = tls->quiescer_override;
  tls->has_quiescer_override = true;
  tls->quiescer_override = override_quiescer.valid() ? override_quiescer : ActivePeerQuiescer{};
}

ScopedPeerQuiescerOverride::ScopedPeerQuiescerOverride(
    const yukiihook_c_patch_backend& backend) noexcept
    : ScopedPeerQuiescerOverride(peer_quiescer_from_backend(backend)) {}

ScopedPeerQuiescerOverride::~ScopedPeerQuiescerOverride() noexcept {
  if (oom_suppressed_) {
    if (owner_pid_ <= 0 || owner_pid_ == raw_sys::sys_getpid()) {
      g_quiescer_oom_suppressed.fetch_sub(1U, std::memory_order_acq_rel);
    }
    return;
  }
  if (!active_) return;
  if (PatchBackendTlsState* tls = patch_backend_tls_table().find_current()) {
    tls->has_quiescer_override = prev_has_override_;
    tls->quiescer_override = prev_override_;
  }
}

void adjust_peer_quiescer_oom_suppressed_for_test(int32_t delta) noexcept {
  if (delta > 0) {
    g_quiescer_oom_suppressed.fetch_add(static_cast<uint32_t>(delta), std::memory_order_acq_rel);
  } else if (delta < 0) {
    g_quiescer_oom_suppressed.fetch_sub(static_cast<uint32_t>(-delta), std::memory_order_acq_rel);
  }
}

ActivePeerQuiescer resolve_active_peer_quiescer() noexcept {
  if (const PatchBackendTlsState* tls = patch_backend_tls_table().find_current()) {
    if (tls->has_quiescer_override) return tls->quiescer_override;
  } else if (g_quiescer_oom_suppressed.load(std::memory_order_acquire) != 0U) {
    return {};
  }
  BackendRegistry& reg = backend_registry();
  arena::LockGuard<arena::InternalMutex> lock(reg.mutex);
  if (!reg.initialized || reg.active.kind == YUKIIHOOK_C_BACKEND_USERSPACE) return {};
  if (reg.active.pause_blocked_peers == nullptr || reg.active.resume_blocked_peers == nullptr)
    return {};
  return {reg.active.pause_blocked_peers, reg.active.resume_blocked_peers, reg.active.user_data};
}

int32_t resolve_backend(const yukiihook_c_patch_backend* override_backend,
                        yukiihook_c_patch_backend* resolved_out) noexcept {
  if (resolved_out == nullptr) return YUKIIHOOK_C_NULL_POINTER;
  if (override_backend == nullptr) {
    resolved_out->struct_size = sizeof(*resolved_out);
    return get_active_backend(resolved_out);
  }
  uint32_t ov_size = 0U;
  memcpy(&ov_size, static_cast<const void*>(override_backend), sizeof(ov_size));
  if (!valid_backend_size(ov_size)) return YUKIIHOOK_C_INVALID_ARGUMENT;
  yukiihook_c_patch_backend local_ov{};
  memcpy(&local_ov, static_cast<const void*>(override_backend), ov_size);
  if (local_ov.kind == YUKIIHOOK_C_BACKEND_AUTO && local_ov.patch_checked == nullptr &&
      local_ov.discard_cow == nullptr) {
    if (ov_size >= kBackendSizeV2Base && (local_ov.capabilities != 0U || local_ov.reserved != 0U)) {
      return YUKIIHOOK_C_INVALID_ARGUMENT;
    }
    if (ov_size >= sizeof(yukiihook_c_patch_backend) &&
        (local_ov.pause_blocked_peers != nullptr || local_ov.resume_blocked_peers != nullptr)) {
      return YUKIIHOOK_C_INVALID_ARGUMENT;
    }
    resolved_out->struct_size = sizeof(*resolved_out);
    return get_active_backend(resolved_out);
  }
  const int32_t nrc = normalize_backend(static_cast<const void*>(override_backend), resolved_out);
  if (nrc == YUKIIHOOK_C_SUCCESS && resolved_out->kind == YUKIIHOOK_C_BACKEND_USERSPACE &&
      resolved_out->patch_checked == userspace_patch_checked) {
    // Keep internal userspace patch pointer canonical inside resolved hook backends.
  }
  return nrc;
}

bool read_executable_bytes(uintptr_t addr, void* dst, size_t len) noexcept {
  if (dst == nullptr || len == 0U || addr == 0U || addr > UINTPTR_MAX - len) return false;
  if (sig_guard::safe_read_bytes(addr, dst, len)) return true;

  const size_t page_size = raw_sys::page_size();
  if (page_size == 0U) return false;
  const uintptr_t first_page = addr - (addr % page_size);
  const uintptr_t last_byte = addr + len - 1U;
  const uintptr_t last_page = last_byte - (last_byte % page_size);
  if (last_page < first_page || last_page - first_page > page_size * 4U) return false;

  arena::LockGuard<arena::InternalRecursiveMutex> lock_guard(userspace_patch_lock());
  const uintptr_t self_pc = reinterpret_cast<uintptr_t>(read_executable_bytes);

  struct RaisedPage {
    uintptr_t base = 0U;
    int orig_prot = 0;
    bool changed = false;
  };
  RaisedPage pages[6]{};
  size_t page_count = 0U;

  bool ok = true;
  for (uintptr_t p = first_page; p <= last_page; p += page_size) {
    const PageMappingInfo info = query_page_mapping(p, page_size, self_pc);
    if (!info.found || (info.prot & PROT_EXEC) == 0 || !info.is_private) {
      ok = false;
      break;
    }
    int orig_prot = info.prot;
#if defined(__aarch64__)
    if ((orig_prot & PROT_EXEC) != 0) {
      bool preserve_bti = false;
      if (!lookup_pre_quiesce_bti(p, &preserve_bti)) {
        preserve_bti = page_preserve_prot_bti(p, !is_thread_batch_quiesced());
      }
      if (preserve_bti) orig_prot |= PROT_BTI;
    }
#endif
    bool changed = false;
    if ((orig_prot & PROT_READ) == 0) {
      if (!alloc_detail::raw_mprotect(reinterpret_cast<void*>(p), page_size,
                                      orig_prot | PROT_READ)) {
        ok = false;
        break;
      }
      changed = true;
    }
    pages[page_count++] = {p, orig_prot, changed};
    if (p > UINTPTR_MAX - page_size) break;
  }

  if (ok) {
    ok = sig_guard::safe_read_bytes(addr, dst, len);
  }

  for (size_t i = page_count; i != 0U; --i) {
    const RaisedPage& rp = pages[i - 1U];
    if (rp.changed) {
      (void)alloc_detail::raw_mprotect(reinterpret_cast<void*>(rp.base), page_size, rp.orig_prot);
    }
  }
  return ok;
}

__attribute__((noinline)) uint8_t userspace_patch_checked(uintptr_t addr, const void* expected,
                                                          const void* replacement, size_t len,
                                                          uint32_t flags,
                                                          void* user_data) noexcept {
  (void)user_data;
  if (addr == 0 || expected == nullptr || replacement == nullptr || len == 0 ||
      !within_page(addr, len))
    return YUKIIHOOK_C_PATCH_RESULT_REJECTED;

  const size_t page_size = raw_sys::page_size();
  if (page_size == 0) return YUKIIHOOK_C_PATCH_RESULT_REJECTED;
  const uintptr_t page = addr - (addr % page_size);

  arena::LockGuard<arena::InternalRecursiveMutex> lock_guard(userspace_patch_lock());

  const uintptr_t self_pc = reinterpret_cast<uintptr_t>(userspace_patch_checked);
  const PageMappingInfo mapping = query_page_mapping(page, page_size, self_pc);
  if (!mapping.found || (!mapping.readable && (mapping.prot & PROT_EXEC) == 0) ||
      !mapping.is_private)
    return YUKIIHOOK_C_PATCH_RESULT_REJECTED;

  const bool quiesced = (flags & YUKIIHOOK_C_PATCH_FLAG_QUIESCED) != 0U;
  int orig_prot = mapping.prot;
#if defined(__aarch64__)
  if ((orig_prot & PROT_EXEC) != 0) {
    bool preserve_bti = false;
    if (!lookup_pre_quiesce_bti(page, &preserve_bti)) {
      preserve_bti = page_preserve_prot_bti(addr, !quiesced);
    }
    if (preserve_bti) orig_prot |= PROT_BTI;
  }
#endif

  if (!sig_guard::ensure_installed()) return YUKIIHOOK_C_PATCH_RESULT_REJECTED;

  if (mapping.readable && !sig_guard::safe_bytes_equal_no_plt(addr, expected, len))
    return YUKIIHOOK_C_PATCH_RESULT_REJECTED;

  bool changed_prot = false;
  int active_prot = orig_prot;
  alloc_detail::ScopedAsyncSignalMask wx_sig_mask(false);
  if ((orig_prot & (PROT_READ | PROT_WRITE)) != (PROT_READ | PROT_WRITE)) {
    const int desired_rw = orig_prot | PROT_READ | PROT_WRITE;
    if (alloc_detail::raw_mprotect(reinterpret_cast<void*>(page), page_size, desired_rw)) {
      changed_prot = true;
      active_prot = desired_rw;
    } else {
#if defined(__ANDROID__)
      // Dropping PROT_EXEC on a file-backed private VMA and writing triggers COW (anon_vma !=
      // NULL), which causes restoring PROT_EXEC to fail with SELinux FILE__EXECMOD (-EACCES) and
      // strands the code page in non-executable rw-p state.
      if (mapping.is_file_backed) {
        return YUKIIHOOK_C_PATCH_RESULT_REJECTED;
      }
#endif
      const uintptr_t ret_pc = reinterpret_cast<uintptr_t>(__builtin_return_address(0));
      const uintptr_t write_pc = reinterpret_cast<uintptr_t>(write_patch_bytes_direct_rw);
      const uintptr_t sig_pc =
          reinterpret_cast<uintptr_t>(&sig_guard::detail::probe_signal_handler);
#if defined(__linux__) && \
    (defined(__arm__) || defined(__aarch64__) || defined(__x86_64__) || defined(__i386__))
      const uintptr_t raw_pc = reinterpret_cast<uintptr_t>(raw_sys::raw_call6);
#else
      const uintptr_t raw_pc = reinterpret_cast<uintptr_t>(mprotect);
#endif
      if (!quiesced || mapping.contains_patcher || pc_in_page(self_pc, page, page_size) ||
          pc_in_page(ret_pc, page, page_size) || pc_in_page(raw_pc, page, page_size) ||
          pc_in_page(write_pc, page, page_size) || pc_in_page(sig_pc, page, page_size) ||
          !sig_guard::ensure_installed()) {
        return YUKIIHOOK_C_PATCH_RESULT_REJECTED;
      }
      wx_sig_mask.engage();
      if (!alloc_detail::raw_mprotect(reinterpret_cast<void*>(page), page_size,
                                      PROT_READ | PROT_WRITE)) {
        wx_sig_mask.restore();
        return YUKIIHOOK_C_PATCH_RESULT_REJECTED;
      }
      changed_prot = true;
      active_prot = PROT_READ | PROT_WRITE;
    }
  }

  const bool single_word_atomic = (flags & YUKIIHOOK_C_PATCH_FLAG_SINGLE_WORD_ATOMIC) != 0U;
  bool applied = false;
  if ((active_prot & PROT_EXEC) == 0) {
    // Use zero-PLT ucontext-resuming sig_guard while PROT_EXEC is temporarily dropped on a W^X
    // page so libc pages or hooked sigsetjmp/sigaltstack cannot NX-fault.
    const bool no_write_fault = sig_guard::guarded_run_no_plt([&]() noexcept {
      applied = write_patch_bytes_direct_rw(addr, expected, replacement, len, single_word_atomic);
    });
    if (!no_write_fault || !applied) {
      const bool prot_restored =
          !changed_prot ||
          alloc_detail::raw_mprotect(reinterpret_cast<void*>(page), page_size, orig_prot);
      wx_sig_mask.restore();
      if (!prot_restored) return YUKIIHOOK_C_PATCH_RESULT_INDETERMINATE;
      return no_write_fault ? YUKIIHOOK_C_PATCH_RESULT_REJECTED
                            : YUKIIHOOK_C_PATCH_RESULT_INDETERMINATE;
    }
  } else {
    if (!mapping.readable && !sig_guard::safe_bytes_equal_no_plt(addr, expected, len)) {
      if (changed_prot &&
          !alloc_detail::raw_mprotect(reinterpret_cast<void*>(page), page_size, orig_prot)) {
        return YUKIIHOOK_C_PATCH_RESULT_INDETERMINATE;
      }
      return YUKIIHOOK_C_PATCH_RESULT_REJECTED;
    }
    const bool no_write_fault = sig_guard::guarded_run_no_plt([&]() noexcept {
      applied = write_patch_bytes(addr, expected, replacement, len, single_word_atomic);
    });
    if (!no_write_fault && !applied) {
      const bool untouched =
          mapping.readable && sig_guard::safe_bytes_equal_no_plt(addr, expected, len);
      const bool prot_restored =
          !changed_prot ||
          alloc_detail::raw_mprotect(reinterpret_cast<void*>(page), page_size, orig_prot);
      wx_sig_mask.restore();
      return (untouched && prot_restored) ? YUKIIHOOK_C_PATCH_RESULT_REJECTED
                                          : YUKIIHOOK_C_PATCH_RESULT_INDETERMINATE;
    }
  }

  bool xom_flush_ok = true;
  if (applied && !mapping.readable && (orig_prot & PROT_EXEC) != 0) {
    // Flush D-cache / I-cache while PROT_READ is still present before returning to --xp.
    bool exec_restored = (active_prot & PROT_EXEC) != 0;
    if (!exec_restored) {
      exec_restored = alloc_detail::raw_mprotect(reinterpret_cast<void*>(page), page_size,
                                                 orig_prot | PROT_READ);
    }
    if (!exec_restored) {
      // Do not leave a code page stuck rw-p (non-executable) if orig_prot | PROT_READ fails.
      if (changed_prot) {
        (void)alloc_detail::raw_mprotect(reinterpret_cast<void*>(page), page_size, orig_prot);
      }
      wx_sig_mask.restore();
      return YUKIIHOOK_C_PATCH_RESULT_INDETERMINATE;
    }
    xom_flush_ok = flush_icache_while_quiesced(addr, len);
    if (xom_flush_ok) set_tls_xom_flushed(true);
  }

  if (changed_prot &&
      !alloc_detail::raw_mprotect(reinterpret_cast<void*>(page), page_size, orig_prot)) {
    wx_sig_mask.restore();
    return YUKIIHOOK_C_PATCH_RESULT_INDETERMINATE;
  }
  wx_sig_mask.restore();
  if (applied && !xom_flush_ok) return YUKIIHOOK_C_PATCH_RESULT_INDETERMINATE;

  return applied ? YUKIIHOOK_C_PATCH_RESULT_APPLIED : YUKIIHOOK_C_PATCH_RESULT_REJECTED;
}

uint8_t patch_bytes_checked(const yukiihook_c_patch_backend& backend, uintptr_t addr,
                            const void* expected, const void* replacement, size_t len,
                            bool single_word_atomic, uintptr_t guard_start, uintptr_t guard_end,
                            bool* concurrent_rejected, uintptr_t ret_guard_start,
                            uintptr_t ret_guard_end, const quiesce_detail::PcRelocEntry* relocs,
                            size_t reloc_count, const InstructionSyncPlan* tango_sync_plan,
                            SyncOperation tango_sync_op, bool* sync_confirmed_out,
                            bool cmodx_safe_word, std::atomic<bool>* publish_on_commit,
                            PatchMigrationObservation* migration_out) noexcept {
  if (concurrent_rejected != nullptr) *concurrent_rejected = false;
  if (sync_confirmed_out != nullptr) *sync_confirmed_out = false;
  if (migration_out != nullptr) *migration_out = {};
  if (len == 0 || expected == nullptr || replacement == nullptr || backend.patch_checked == nullptr)
    return YUKIIHOOK_C_PATCH_RESULT_REJECTED;
#if defined(__x86_64__) || defined(__i386__)
  // A caller's atomic-word hint does not prove Intel instruction boundaries.
  // Even 2-byte EB/UD2 needs the original first instruction's decoded length.
  cmodx_safe_word = false;
#endif

  const bool need_tango_quiesced_sync = tango_sync_plan != nullptr && tango_sync_plan->valid &&
                                        tango_sync_plan->backend == sync_detail::Backend::Tango;
  const bool single_page = within_page(addr, len);
  const bool native_cross_page = (backend.capabilities & YUKIIHOOK_C_BACKEND_CAP_CROSS_PAGE) != 0U;
  const bool skip_quiesce =
      (backend.capabilities & YUKIIHOOK_C_BACKEND_CAP_NO_USERSPACE_QUIESCE) != 0U &&
      (single_page || native_cross_page) && ret_guard_start >= ret_guard_end &&
      (!need_tango_quiesced_sync || single_threaded_process());
  uintptr_t boundary = 0;
  if (!single_page) {
    const uintptr_t page_size = raw_sys::page_size();
    if (page_size == 0) return YUKIIHOOK_C_PATCH_RESULT_REJECTED;
    boundary = addr - (addr % page_size) + page_size;
    if (boundary <= addr || boundary - addr >= len || len - (boundary - addr) > page_size ||
        !page_range_executable(addr, len))
      return YUKIIHOOK_C_PATCH_RESULT_REJECTED;
  }

  auto invoke_with_flags = [&](uint32_t base_flags, uintptr_t patch_addr,
                               const void* patch_expected, const void* patch_replacement,
                               size_t patch_len, uint32_t extra_flags) -> uint8_t {
    set_tls_xom_flushed(false);
    const uint8_t result =
        backend.patch_checked(patch_addr, patch_expected, patch_replacement, patch_len,
                              base_flags | extra_flags, backend.user_data);
    if (result <= YUKIIHOOK_C_PATCH_RESULT_INDETERMINATE) return result;
    return YUKIIHOOK_C_PATCH_RESULT_INDETERMINATE;
  };

  auto flush_with_xom_fallback_locked = [&](uintptr_t flush_addr, size_t flush_len,
                                            [[maybe_unused]] bool in_quiesce) noexcept -> bool {
    if (flush_icache_while_quiesced(flush_addr, flush_len)) return true;
    // XOM (--xp) pages fault on user-mode cache-maintenance reads; briefly add PROT_READ.
    const size_t ps = raw_sys::page_size();
    if (ps == 0U || flush_len == 0U || flush_addr > UINTPTR_MAX - flush_len) return false;
    const uintptr_t p0 = flush_addr - (flush_addr % ps);
    const uintptr_t last_byte = flush_addr + flush_len - 1U;
    const uintptr_t p1 = last_byte - (last_byte % ps);
    const uintptr_t self_pc = reinterpret_cast<uintptr_t>(patch_bytes_checked);
    for (uintptr_t p = p0;;) {
      const PageMappingInfo mi = query_page_mapping(p, ps, self_pc);
      if (!mi.found) return false;
      int oprot = mi.prot;
#if defined(__aarch64__)
      if ((oprot & PROT_EXEC) != 0) {
        bool preserve_bti = false;
        if (!lookup_pre_quiesce_bti(p, &preserve_bti)) {
          preserve_bti = page_preserve_prot_bti(p, !in_quiesce);
        }
        if (preserve_bti) oprot |= PROT_BTI;
      }
#endif
      bool chg = false;
      if ((oprot & PROT_READ) == 0) {
        if (!alloc_detail::raw_mprotect(reinterpret_cast<void*>(p), ps, oprot | PROT_READ)) {
          return false;
        }
        chg = true;
      }
      const uintptr_t seg_begin = p > flush_addr ? p : flush_addr;
      const uintptr_t page_end = (p > UINTPTR_MAX - ps) ? UINTPTR_MAX : (p + ps);
      const uintptr_t seg_end =
          (flush_addr + flush_len) < page_end ? (flush_addr + flush_len) : page_end;
      const bool seg_ok =
          seg_begin < seg_end &&
          flush_icache_while_quiesced(seg_begin, static_cast<size_t>(seg_end - seg_begin));
      bool restore_ok = true;
      if (chg) {
        restore_ok = alloc_detail::raw_mprotect(reinterpret_cast<void*>(p), ps, oprot);
      }
      if (!seg_ok || !restore_ok) return false;
      if (p >= p1 || p > UINTPTR_MAX - ps) break;
      p += ps;
    }
    return true;
  };

  if (skip_quiesce) {
    (void)sig_guard::ensure_installed();
    const uint32_t base_flags =
        single_word_atomic ? static_cast<uint32_t>(YUKIIHOOK_C_PATCH_FLAG_SINGLE_WORD_ATOMIC) : 0U;
    const uint8_t rc = invoke_with_flags(base_flags, addr, expected, replacement, len, 0U);
    if (rc == YUKIIHOOK_C_PATCH_RESULT_APPLIED) {
      if (need_tango_quiesced_sync) {
        if (synchronize_instruction_view(*tango_sync_plan, tango_sync_op, true) ==
            SyncResult::Confirmed) {
          if (sync_confirmed_out != nullptr) *sync_confirmed_out = true;
        } else {
          return YUKIIHOOK_C_PATCH_RESULT_INDETERMINATE;
        }
      } else if ((backend.capabilities & YUKIIHOOK_C_BACKEND_CAP_KERNEL_ICACHE_SYNC) == 0U) {
        bool flushed = get_tls_xom_flushed() || flush_icache_while_quiesced(addr, len);
        if (!flushed) {
          arena::LockGuard<arena::InternalRecursiveMutex> xom_lock(userspace_patch_lock());
          flushed = flush_with_xom_fallback_locked(addr, len, false);
        }
        if (!flushed) return YUKIIHOOK_C_PATCH_RESULT_INDETERMINATE;
        if (sync_confirmed_out != nullptr) *sync_confirmed_out = true;
      }
    }
    return rc;
  }

  arena::LockGuard<arena::InternalRecursiveMutex> patch_lock(userspace_patch_lock());

  const bool pre_quiesced = is_thread_batch_quiesced();
  bool single_thread = pre_quiesced || single_threaded_process();
  bool quiesced = single_thread;
  auto observe_committed = [&](size_t staged, size_t count) noexcept {
    if (migration_out != nullptr && !pre_quiesced && quiesced && staged == count) {
      migration_out->status =
          count == 0U ? PcMigrationStatus::kNone : PcMigrationStatus::kCommitted;
      migration_out->committed = count;
    }
  };

  // Pre-allocate the current thread's patch-backend TLS slot and ensure sig_guard is installed
  // before acquiring QuiesceGuard so no-PLT probes and TLS writes inside the quiesced window
  // never touch libc PLT or arena::mutex.
  if (!pre_quiesced) {
    prewarm_patch_backend_tls();
    (void)sig_guard::ensure_installed();
  }

#if defined(__aarch64__)
  const bool need_bti_prewarm =
      !pre_quiesced &&
      (backend.kind == YUKIIHOOK_C_BACKEND_USERSPACE ||
       is_builtin_userspace_patch_fn(backend.patch_checked) ||
       backend.kind == YUKIIHOOK_C_BACKEND_CUSTOM ||
       (backend.kind == YUKIIHOOK_C_BACKEND_KERNEL &&
        (backend.capabilities & YUKIIHOOK_C_BACKEND_CAP_KERNEL_ICACHE_SYNC) == 0U));
  ScopedPreQuiesceBti bti_guard(need_bti_prewarm, addr, single_page, boundary);
#endif

  QuiesceGuard quiesce;
  ScopedPeerQuiescerOverride quiescer_scope(backend);
  if (!single_thread) {
    if (need_tango_quiesced_sync && !tango_sync_plan->allow_multithread) {
      // Allow a just-joined thread's kernel task_struct to finish reaping from /proc/self/task.
      uint32_t dummy = 0U;
      for (unsigned retry = 0U; retry < 12U && !single_thread; ++retry) {
        raw_sys::sys_futex_wait_private_timeout(&dummy, 0U, 250000ULL);
        single_thread = single_threaded_process();
      }
      if (!single_thread) {
        if (concurrent_rejected != nullptr) *concurrent_rejected = true;
        return YUKIIHOOK_C_PATCH_RESULT_REJECTED;
      }
      quiesced = true;
    }
  }
  if (!single_thread) {
    if (quiesce.acquire(guard_start, guard_end, ret_guard_start, ret_guard_end, relocs,
                        reloc_count)) {
      quiesced = true;
    } else if (!single_page || !single_word_atomic || !cmodx_safe_word ||
               need_tango_quiesced_sync || ret_guard_start < ret_guard_end || len > 4U ||
               (guard_start < guard_end && guard_end > addr + len)) {
      if (concurrent_rejected != nullptr) *concurrent_rejected = true;
      if (migration_out != nullptr)
        migration_out->signal_context_unverified = quiesce.signal_context_unverified();
      return YUKIIHOOK_C_PATCH_RESULT_REJECTED;
    }
  }

  const uint32_t base_flags =
      (single_word_atomic ? static_cast<uint32_t>(YUKIIHOOK_C_PATCH_FLAG_SINGLE_WORD_ATOMIC) : 0U) |
      (quiesced ? static_cast<uint32_t>(YUKIIHOOK_C_PATCH_FLAG_QUIESCED) : 0U);

  auto invoke_patch = [&](uintptr_t patch_addr, const void* patch_expected,
                          const void* patch_replacement, size_t patch_len,
                          uint32_t extra_flags) -> uint8_t {
    return invoke_with_flags(base_flags, patch_addr, patch_expected, patch_replacement, patch_len,
                             extra_flags);
  };

  const bool flush_under_quiesce =
      (backend.capabilities & YUKIIHOOK_C_BACKEND_CAP_KERNEL_ICACHE_SYNC) == 0U;

  if (single_page || native_cross_page) {
    const uint8_t rc = invoke_patch(addr, expected, replacement, len, 0U);
    if (rc == YUKIIHOOK_C_PATCH_RESULT_APPLIED) {
      bool sync_ok = true;
      if (need_tango_quiesced_sync) {
        // Flip Tango's RX cache view while every peer thread is still paused.
        sync_ok = synchronize_instruction_view(*tango_sync_plan, tango_sync_op, true) ==
                  SyncResult::Confirmed;
        if (sync_ok && sync_confirmed_out != nullptr) *sync_confirmed_out = true;
      } else if (flush_under_quiesce) {
        sync_ok = get_tls_xom_flushed() || flush_with_xom_fallback_locked(addr, len, quiesced);
        if (sync_ok && sync_confirmed_out != nullptr) *sync_confirmed_out = true;
      }
      if (publish_on_commit != nullptr) {
        publish_on_commit->store(true, std::memory_order_release);
      }
      const size_t staged = quiesce.staged_migration_count();
      const size_t migrated = quiesce.commit_migrations();
      if (!sync_ok) return YUKIIHOOK_C_PATCH_RESULT_INDETERMINATE;
      observe_committed(staged, migrated);
    } else if (rc == YUKIIHOOK_C_PATCH_RESULT_INDETERMINATE && publish_on_commit != nullptr) {
      publish_on_commit->store(true, std::memory_order_release);
    }
    return rc;
  }

  const size_t first_len = static_cast<size_t>(boundary - addr);
  const size_t second_len = len - first_len;
  const auto* exp_bytes = static_cast<const uint8_t*>(expected);
  const auto* rep_bytes = static_cast<const uint8_t*>(replacement);

  const uint8_t second = invoke_patch(boundary, exp_bytes + first_len, rep_bytes + first_len,
                                      second_len, YUKIIHOOK_C_PATCH_FLAG_CROSS_PAGE_SPLIT);
  if (second != YUKIIHOOK_C_PATCH_RESULT_APPLIED) {
    if (second == YUKIIHOOK_C_PATCH_RESULT_INDETERMINATE && publish_on_commit != nullptr) {
      publish_on_commit->store(true, std::memory_order_release);
    }
    return second;
  }
  const bool second_xom_flushed = get_tls_xom_flushed();

  const uint8_t first =
      invoke_patch(addr, exp_bytes, rep_bytes, first_len, YUKIIHOOK_C_PATCH_FLAG_CROSS_PAGE_SPLIT);
  if (first == YUKIIHOOK_C_PATCH_RESULT_APPLIED) {
    bool sync_ok = true;
    if (flush_under_quiesce) {
      const bool ok1 =
          get_tls_xom_flushed() || flush_with_xom_fallback_locked(addr, first_len, quiesced);
      const bool ok2 =
          second_xom_flushed || flush_with_xom_fallback_locked(boundary, second_len, quiesced);
      sync_ok = ok1 && ok2;
      if (sync_ok && sync_confirmed_out != nullptr) *sync_confirmed_out = true;
    }
    if (publish_on_commit != nullptr) {
      publish_on_commit->store(true, std::memory_order_release);
    }
    const size_t staged = quiesce.staged_migration_count();
    const size_t migrated = quiesce.commit_migrations();
    if (sync_ok) observe_committed(staged, migrated);
    return sync_ok ? first : static_cast<uint8_t>(YUKIIHOOK_C_PATCH_RESULT_INDETERMINATE);
  }
  if (first == YUKIIHOOK_C_PATCH_RESULT_INDETERMINATE) {
    if (flush_under_quiesce && !second_xom_flushed) {
      (void)flush_with_xom_fallback_locked(boundary, second_len, quiesced);
    }
    if (publish_on_commit != nullptr) {
      publish_on_commit->store(true, std::memory_order_release);
    }
    return first;
  }

  const uint8_t rollback = invoke_patch(boundary, rep_bytes + first_len, exp_bytes + first_len,
                                        second_len, YUKIIHOOK_C_PATCH_FLAG_CROSS_PAGE_SPLIT);
  bool rollback_sync_ok = true;
  if (rollback == YUKIIHOOK_C_PATCH_RESULT_APPLIED && flush_under_quiesce &&
      !get_tls_xom_flushed()) {
    rollback_sync_ok = flush_with_xom_fallback_locked(boundary, second_len, quiesced);
  }
  if (rollback != YUKIIHOOK_C_PATCH_RESULT_APPLIED || !rollback_sync_ok) {
    if (publish_on_commit != nullptr) {
      publish_on_commit->store(true, std::memory_order_release);
    }
    return YUKIIHOOK_C_PATCH_RESULT_INDETERMINATE;
  }
  return YUKIIHOOK_C_PATCH_RESULT_REJECTED;
}

bool discard_cow_checked(const yukiihook_c_patch_backend& backend, uintptr_t addr,
                         const void* patched, const void* saved, size_t len,
                         bool* indeterminate_out, uintptr_t guard_start, uintptr_t guard_end,
                         bool single_word_atomic, bool cmodx_safe_word, uintptr_t ret_guard_start,
                         uintptr_t ret_guard_end) noexcept {
  if (indeterminate_out != nullptr) *indeterminate_out = false;
#if defined(__x86_64__) || defined(__i386__)
  cmodx_safe_word = false;
#endif
  if (backend.discard_cow != nullptr) {
    const bool has_ret_guard = ret_guard_start < ret_guard_end;
    const bool need_userspace_quiesce =
        (has_ret_guard ||
         (backend.capabilities & YUKIIHOOK_C_BACKEND_CAP_NO_USERSPACE_QUIESCE) == 0U) &&
        !is_thread_batch_quiesced() && !single_threaded_process() &&
        (has_ret_guard || !within_page(addr, len) || !single_word_atomic || !cmodx_safe_word ||
         len > 4U || (guard_start < guard_end && guard_end > addr + len));
    if (need_userspace_quiesce) {
      prewarm_patch_backend_tls();
      arena::LockGuard<arena::InternalRecursiveMutex> lock_guard(userspace_patch_lock());
      ScopedPeerQuiescerOverride quiescer_scope(backend);
      QuiesceGuard quiesce;
      const uintptr_t gs = guard_start < guard_end ? guard_start : addr;
      const uintptr_t ge = guard_start < guard_end ? guard_end : (addr + len);
      if (!quiesce.acquire(gs, ge, ret_guard_start, ret_guard_end)) return false;
      const uint8_t rc = backend.discard_cow(addr, patched, saved, len, backend.user_data);
      if (rc == YUKIIHOOK_C_PATCH_RESULT_APPLIED) return true;
      if (rc != YUKIIHOOK_C_PATCH_RESULT_REJECTED && indeterminate_out != nullptr)
        *indeterminate_out = true;
      return false;
    }
    const uint8_t rc = backend.discard_cow(addr, patched, saved, len, backend.user_data);
    if (rc == YUKIIHOOK_C_PATCH_RESULT_APPLIED) return true;
    if (rc != YUKIIHOOK_C_PATCH_RESULT_REJECTED && indeterminate_out != nullptr)
      *indeterminate_out = true;
    return false;
  }
  if ((backend.capabilities & YUKIIHOOK_C_BACKEND_CAP_NO_COW) != 0U) return false;
  if (backend.kind == YUKIIHOOK_C_BACKEND_USERSPACE || backend.kind == YUKIIHOOK_C_BACKEND_KERNEL) {
    arena::LockGuard<arena::InternalRecursiveMutex> lock_guard(userspace_patch_lock());
    return discard_cow_patch_pages_builtin(addr, patched, saved, len, indeterminate_out);
  }
  return false;
}

uint8_t userspace_discard_cow(uintptr_t addr, const void* patched, const void* saved, size_t len,
                              void* user_data) noexcept {
  (void)user_data;
  if (addr == 0U || patched == nullptr || saved == nullptr || len == 0U) {
    return YUKIIHOOK_C_PATCH_RESULT_REJECTED;
  }
  arena::LockGuard<arena::InternalRecursiveMutex> lock_guard(userspace_patch_lock());
  bool indeterminate = false;
  if (discard_cow_patch_pages_builtin(addr, patched, saved, len, &indeterminate)) {
    return YUKIIHOOK_C_PATCH_RESULT_APPLIED;
  }
  return indeterminate ? YUKIIHOOK_C_PATCH_RESULT_INDETERMINATE : YUKIIHOOK_C_PATCH_RESULT_REJECTED;
}

void prewarm_patch_backend_tls() noexcept { (void)patch_backend_tls_table().get_or_create(); }

namespace {
#if defined(__aarch64__)
struct DeferredBtiOverflowNode {
  DeferredBtiOverflowNode* next;
  size_t map_bytes;
};
DeferredBtiOverflowNode* g_post_fork_dead_bti_overflows = nullptr;
#endif
}  // namespace

bool patch_backend_sanitize_after_fork_child() noexcept {
  backend_registry().mutex.reset_after_fork();
  userspace_patch_lock().reset_after_fork();
  g_batch_quiesced_tid.store(0, std::memory_order_release);
  g_quiescer_oom_suppressed.store(0U, std::memory_order_release);
  bool queued_any = false;
#if defined(__aarch64__)
  // Detach dead BTI cache overflow mappings (allocated via raw sys_mmap) onto an intrusive list
  // unmapped safely after fork rather than inside atfork_child.
  patch_backend_tls_table().for_each_slot_after_fork_child([&](PatchBackendTlsState& st) noexcept {
    if (st.bti_cache.overflow != nullptr && st.bti_cache.overflow_map_bytes != 0U) {
      auto* node = reinterpret_cast<DeferredBtiOverflowNode*>(st.bti_cache.overflow);
      const size_t map_bytes = st.bti_cache.overflow_map_bytes;
      st.bti_cache.overflow = nullptr;
      st.bti_cache.overflow_count = 0U;
      st.bti_cache.overflow_cap = 0U;
      st.bti_cache.overflow_map_bytes = 0U;
      if (map_bytes >= sizeof(DeferredBtiOverflowNode)) {
        node->next = g_post_fork_dead_bti_overflows;
        node->map_bytes = map_bytes;
        g_post_fork_dead_bti_overflows = node;
        queued_any = true;
      }
    } else {
      st.bti_cache.overflow = nullptr;
      st.bti_cache.overflow_count = 0U;
      st.bti_cache.overflow_cap = 0U;
      st.bti_cache.overflow_map_bytes = 0U;
    }
  });
#endif
  patch_backend_tls_table().reset_all_after_fork_child(false);
  return queued_any;
}

void patch_backend_drain_deferred_fork_cleanup() noexcept {
#if defined(__aarch64__)
  DeferredBtiOverflowNode* cur =
      __atomic_exchange_n(&g_post_fork_dead_bti_overflows, nullptr, __ATOMIC_ACQ_REL);
  while (cur != nullptr) {
    DeferredBtiOverflowNode* next = cur->next;
    const size_t map_bytes = cur->map_bytes;
    if (map_bytes != 0U) {
      (void)raw_sys::sys_munmap(cur, map_bytes);
    }
    cur = next;
  }
#endif
}

int32_t patch_backend_trim_idle_storage(bool single_threaded) noexcept {
  if (g_batch_quiesced_tid.load(std::memory_order_acquire) != 0) {
    return YUKIIHOOK_C_CONCURRENT_UNSAFE;
  }
  patch_backend_drain_deferred_fork_cleanup();
  const bool ok = patch_backend_tls_table().trim_idle_storage_if(
      single_threaded, [](const PatchBackendTlsState& st) noexcept {
        if (st.has_quiescer_override) return false;
#if defined(__aarch64__)
        return st.bti_cache.count == 0U && st.bti_cache.overflow == nullptr;
#else
        return true;
#endif
      });
  return ok ? YUKIIHOOK_C_SUCCESS : YUKIIHOOK_C_CONCURRENT_UNSAFE;
}

}  // namespace yukiihook::detail
