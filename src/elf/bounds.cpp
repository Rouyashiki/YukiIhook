// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Rouyashiki <https://rouyashiki.org>

#include "internal/bounds.hpp"

#include <dirent.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#if defined(__linux__)
#include <sys/auxv.h>
#include <sys/sysmacros.h>
#endif

#include <algorithm>
#include <cerrno>
#include <cstring>
#include <type_traits>

#include "internal/arena.hpp"
#include "internal/raw_sys.hpp"
#include "internal/sig_guard.hpp"
#include "internal/sym_cache.hpp"
#include "internal/zero_tls.hpp"

#if defined(__aarch64__)
#include <asm/hwcap.h>
#ifndef PROT_MTE
#define PROT_MTE 0x20
#endif
#ifndef HWCAP_CPUID
#define HWCAP_CPUID (1UL << 11)
#endif
#ifndef HWCAP_PACA
#define HWCAP_PACA (1UL << 30)
#endif
#ifndef HWCAP_GCS
#define HWCAP_GCS (1UL << 32)
#endif
#ifndef HWCAP2_BTI
#define HWCAP2_BTI (1UL << 17)
#endif
#ifndef PR_GET_SHADOW_STACK_STATUS
#define PR_GET_SHADOW_STACK_STATUS 74
#endif
#ifndef PR_SHADOW_STACK_ENABLE
#define PR_SHADOW_STACK_ENABLE (1UL << 0)
#endif
#ifndef PR_SHADOW_STACK_PUSH
#define PR_SHADOW_STACK_PUSH (1UL << 2)
#endif
#elif defined(__arm__)
#include <asm/hwcap.h>
#ifndef HWCAP_VFP
#define HWCAP_VFP (1UL << 6)
#endif
#ifndef HWCAP_VFPD32
#define HWCAP_VFPD32 (1UL << 19)
#endif
#endif

#ifndef PT_GNU_PROPERTY
#define PT_GNU_PROPERTY 0x6474e553U
#endif

#pragma GCC visibility push(hidden)

namespace yukiihook {

namespace image_provider_detail {

namespace {

struct ProviderState {
  arena::InternalMutex mutex{};
  bool active = false;
  yukiihook_c_image_provider table{};
  std::atomic<uint32_t> active_calls{0U};
  std::atomic<uint32_t> active_leases{0U};
};

static_assert(std::is_trivially_destructible_v<ProviderState>,
              "ProviderState must remain trivially destructible");

ProviderState g_provider_state{};

void cleanup_provider_call_depth(uint32_t& depth) noexcept {
  if (depth != 0U) {
    uint32_t cur = g_provider_state.active_calls.load(std::memory_order_acquire);
    while (cur != 0U) {
      const uint32_t next = cur > depth ? (cur - depth) : 0U;
      if (g_provider_state.active_calls.compare_exchange_weak(cur, next, std::memory_order_acq_rel,
                                                              std::memory_order_acquire)) {
        break;
      }
    }
    depth = 0U;
  }
}

zero_tls::ThreadTable<uint32_t, 64U, cleanup_provider_call_depth> g_provider_call_depth_table{};
zero_tls::ThreadTable<AmbientOpScope*, 64U> g_ambient_op_tls{};

void release_lease_raw(uint64_t lease_token) noexcept {
  if (lease_token == 0U) return;
  ScopedProvider guard;
  if (!guard.acquire() || guard.table().release_lease == nullptr) return;
  const yukiihook_c_image_provider& prov = guard.table();
  prov.release_lease(prov.context, lease_token);
  uint32_t cur = g_provider_state.active_leases.load(std::memory_order_acquire);
  while (cur != 0U && !g_provider_state.active_leases.compare_exchange_weak(
                          cur, cur - 1U, std::memory_order_acq_rel, std::memory_order_acquire)) {
  }
}

}  // namespace

void sanitize_after_fork_child(pid_t parent_tid) noexcept {
  g_provider_state.mutex.reset_after_fork();
  uint32_t cur_depth = 0U;
  const uint32_t* d_ptr =
      parent_tid > 0 ? g_provider_call_depth_table.find_by_parent_tid_for_fork_child(parent_tid)
                     : g_provider_call_depth_table.find_current();
  if (d_ptr != nullptr) {
    cur_depth = *d_ptr;
  }
  g_provider_call_depth_table.reset_all_after_fork_child(false);
  if (cur_depth != 0U) {
    if (uint32_t* d = g_provider_call_depth_table.get_or_create()) {
      *d = cur_depth;
    }
  }
  g_provider_state.active_calls.store(cur_depth, std::memory_order_release);
  g_provider_state.active_leases.store(0U, std::memory_order_release);
  AmbientOpScope* cur_amb = nullptr;
  AmbientOpScope* const* amb_ptr =
      parent_tid > 0 ? g_ambient_op_tls.find_by_parent_tid_for_fork_child(parent_tid)
                     : g_ambient_op_tls.find_current();
  if (amb_ptr != nullptr) {
    cur_amb = *amb_ptr;
  }
  g_ambient_op_tls.reset_all_after_fork_child();
  if (cur_amb != nullptr) {
    if (AmbientOpScope** dst = g_ambient_op_tls.get_or_create()) {
      *dst = cur_amb;
    }
  }
}

void add_surviving_leases_after_fork(uint32_t count) noexcept {
  if (count != 0U) {
    g_provider_state.active_leases.fetch_add(count, std::memory_order_acq_rel);
  }
}

bool current_thread_in_provider() noexcept {
  const uint32_t* d = g_provider_call_depth_table.find_current();
  return d != nullptr && *d != 0U;
}

bool ScopedProvider::acquire(bool reserve_lease, bool* provider_active_out) noexcept {
  release();
  if (provider_active_out != nullptr) *provider_active_out = false;
  arena::LockGuard<arena::InternalMutex> lock(g_provider_state.mutex);
  if (!g_provider_state.active) return false;
  if (provider_active_out != nullptr) *provider_active_out = true;
  if (reserve_lease && g_provider_state.table.acquire_lease == nullptr) return false;
  table_ = g_provider_state.table;
  g_provider_state.active_calls.fetch_add(1U, std::memory_order_acq_rel);
  if (reserve_lease) {
    g_provider_state.active_leases.fetch_add(1U, std::memory_order_acq_rel);
  }
  if (uint32_t* d = g_provider_call_depth_table.get_or_create()) {
    ++(*d);
  }
  acquired_ = true;
  return true;
}

void ScopedProvider::release() noexcept {
  if (!acquired_) return;
  acquired_ = false;
  if (uint32_t* d = g_provider_call_depth_table.find_current()) {
    if (*d > 0U) --(*d);
  }
  g_provider_state.active_calls.fetch_sub(1U, std::memory_order_release);
}

int32_t set_provider(const yukiihook_c_image_provider* provider) noexcept {
  if (provider == nullptr) {
    {
      arena::LockGuard<arena::InternalMutex> lock(g_provider_state.mutex);
      if (g_provider_state.active_leases.load(std::memory_order_acquire) != 0U) {
        return YUKIIHOOK_C_CONCURRENT_UNSAFE;
      }
      g_provider_state.active = false;
      g_provider_state.table = {};
    }
    const uint32_t* cur_depth_ptr = g_provider_call_depth_table.find_current();
    const uint32_t self_depth = cur_depth_ptr != nullptr ? *cur_depth_ptr : 0U;
    while (g_provider_state.active_calls.load(std::memory_order_acquire) > self_depth) {
      raw_sys::sys_sched_yield();
    }
    return YUKIIHOOK_C_SUCCESS;
  }
  arena::LockGuard<arena::InternalMutex> lock(g_provider_state.mutex);
  if (provider->struct_size != sizeof(*provider) ||
      provider->version != YUKIIHOOK_C_IMAGE_PROVIDER_VERSION ||
      (provider->acquire_lease != nullptr) != (provider->release_lease != nullptr)) {
    return YUKIIHOOK_C_INVALID_ARGUMENT;
  }
  if (g_provider_state.active) return YUKIIHOOK_C_ALREADY_HOOKED;
  g_provider_state.table = *provider;
  g_provider_state.active = true;
  return YUKIIHOOK_C_SUCCESS;
}

bool has_provider() noexcept {
  arena::LockGuard<arena::InternalMutex> lock(g_provider_state.mutex);
  return g_provider_state.active;
}

int32_t trim_idle_tls(bool single_threaded) noexcept {
  if (g_provider_state.active_calls.load(std::memory_order_acquire) != 0U ||
      g_provider_state.active_leases.load(std::memory_order_acquire) != 0U) {
    return YUKIIHOOK_C_CONCURRENT_UNSAFE;
  }
  const bool depth_ok = g_provider_call_depth_table.trim_idle_storage_if(
      single_threaded, [](const uint32_t& depth) noexcept { return depth == 0U; });
  const bool amb_ok = g_ambient_op_tls.trim_idle_storage_if(
      single_threaded, [](AmbientOpScope* const& p) noexcept { return p == nullptr; });
  return (depth_ok && amb_ok) ? YUKIIHOOK_C_SUCCESS : YUKIIHOOK_C_CONCURRENT_UNSAFE;
}

AmbientOpScope* current_ambient_op_scope() noexcept {
  if (AmbientOpScope* const* p = g_ambient_op_tls.find_current()) return *p;
  return nullptr;
}

AmbientOpScope::AmbientOpScope(const yukiihook_c_image_view* view) noexcept
    : prev_(current_ambient_op_scope()), view_(view) {
  if (AmbientOpScope** dst = g_ambient_op_tls.get_or_create()) {
    slot_ = dst;
    *dst = this;
  }
}

AmbientOpScope::~AmbientOpScope() {
  if (slot_ != nullptr) {
    if (*slot_ == this) *slot_ = prev_;
    if (AmbientOpScope** dst = g_ambient_op_tls.find_current(); dst != nullptr && *dst == this) {
      *dst = prev_;
    }
  }
  if (slot_ != nullptr && prev_ != nullptr) {
    for (size_t i = 0U; i != deferred_count_; ++i) {
      prev_->defer_release(deferred_releases_[i]);
    }
    if (deferred_overflow_ != nullptr) {
      for (size_t i = 0U; i != deferred_overflow_count_; ++i) {
        prev_->defer_release(deferred_overflow_[i]);
      }
      arena::free_bytes(deferred_overflow_);
    }
    return;
  }
  for (size_t i = 0U; i != deferred_count_; ++i) {
    release_lease_raw(deferred_releases_[i]);
  }
  if (deferred_overflow_ != nullptr) {
    for (size_t i = 0U; i != deferred_overflow_count_; ++i) {
      release_lease_raw(deferred_overflow_[i]);
    }
    arena::free_bytes(deferred_overflow_);
  }
}

void AmbientOpScope::defer_release(uint64_t token) noexcept {
  if (token == 0U) return;
  if (deferred_count_ < kInlineCap) {
    deferred_releases_[deferred_count_++] = token;
    return;
  }
  if (deferred_overflow_count_ == deferred_overflow_cap_) {
    const size_t next_cap = deferred_overflow_cap_ == 0U ? 32U : deferred_overflow_cap_ * 2U;
    auto* grown = static_cast<uint64_t*>(arena::alloc_bytes(next_cap * sizeof(uint64_t)));
    if (grown == nullptr) return;
    if (deferred_overflow_ != nullptr) {
      memcpy(grown, deferred_overflow_, deferred_overflow_count_ * sizeof(uint64_t));
      arena::free_bytes(deferred_overflow_);
    }
    deferred_overflow_ = grown;
    deferred_overflow_cap_ = next_cap;
  }
  deferred_overflow_[deferred_overflow_count_++] = token;
}

bool find_by_address(uintptr_t address, yukiihook_c_image_view* out_view) noexcept {
  if (out_view == nullptr) return false;
  if (AmbientOpScope* amb = current_ambient_op_scope(); amb != nullptr) {
    for (const AmbientOpScope* cur = amb; cur != nullptr; cur = cur->prev()) {
      const yukiihook_c_image_view* v = cur->view();
      if (v != nullptr && v->mapping_size != 0U && address >= v->mapping_start &&
          address - v->mapping_start < v->mapping_size) {
        *out_view = *v;
        out_view->struct_size = sizeof(*out_view);
        return true;
      }
    }
    return false;
  }
  ScopedProvider guard;
  if (!guard.acquire() || guard.table().find_by_address == nullptr) return false;
  const yukiihook_c_image_provider& prov = guard.table();
  *out_view = {};
  out_view->struct_size = sizeof(*out_view);
  return prov.find_by_address(prov.context, address, out_view) != 0 &&
         out_view->struct_size == sizeof(*out_view) && out_view->mapping_size != 0U;
}

bool find_by_address_copy_name(uintptr_t address, yukiihook_c_image_view* out_view, char* name_buf,
                               size_t name_cap) noexcept {
  if (out_view == nullptr) return false;
  if (name_buf != nullptr && name_cap != 0U) name_buf[0] = '\0';
  auto copy_name = [&]() noexcept {
    if (out_view->name == nullptr) return;
    if (name_buf == nullptr || name_cap == 0U) {
      out_view->name = nullptr;
      return;
    }
    size_t n = 0U;
    while (n + 1U < name_cap && out_view->name[n] != '\0') {
      name_buf[n] = out_view->name[n];
      ++n;
    }
    name_buf[n] = '\0';
    out_view->name = name_buf;
  };
  if (const AmbientOpScope* amb = current_ambient_op_scope(); amb != nullptr) {
    for (const AmbientOpScope* cur = amb; cur != nullptr; cur = cur->prev()) {
      const yukiihook_c_image_view* v = cur->view();
      if (v != nullptr && v->mapping_size != 0U && address >= v->mapping_start &&
          address - v->mapping_start < v->mapping_size) {
        *out_view = *v;
        out_view->struct_size = sizeof(*out_view);
        copy_name();
        return true;
      }
    }
    return false;
  }
  ScopedProvider guard;
  if (!guard.acquire() || guard.table().find_by_address == nullptr) return false;
  const yukiihook_c_image_provider& prov = guard.table();
  *out_view = {};
  out_view->struct_size = sizeof(*out_view);
  if (prov.find_by_address(prov.context, address, out_view) == 0 ||
      out_view->struct_size != sizeof(*out_view) || out_view->mapping_size == 0U) {
    return false;
  }
  copy_name();
  return true;
}

bool acquire_lease(uint64_t instance_token, uint64_t namespace_id, uint64_t* out_lease) noexcept {
  if (out_lease == nullptr) return false;
  *out_lease = 0U;
  if (instance_token == 0U) return false;
  if (current_ambient_op_scope() != nullptr) return false;
  ScopedProvider guard;
  if (!guard.acquire(/*reserve_lease=*/true)) return false;
  const yukiihook_c_image_provider& prov = guard.table();
  const bool ok = prov.acquire_lease(prov.context, instance_token, namespace_id, out_lease) == 0 &&
                  *out_lease != 0U;
  if (!ok) {
    g_provider_state.active_leases.fetch_sub(1U, std::memory_order_acq_rel);
  }
  return ok;
}

bool try_acquire_lease_if_supported(uint64_t instance_token, uint64_t namespace_id,
                                    uint64_t* out_lease) noexcept {
  if (out_lease == nullptr) return false;
  *out_lease = 0U;
  if (instance_token == 0U) return true;
  if (current_ambient_op_scope() != nullptr) return true;
  ScopedProvider guard;
  bool provider_active = false;
  if (!guard.acquire(/*reserve_lease=*/true, &provider_active)) return provider_active;
  const yukiihook_c_image_provider& prov = guard.table();
  const bool ok = prov.acquire_lease(prov.context, instance_token, namespace_id, out_lease) == 0 &&
                  *out_lease != 0U;
  if (!ok) {
    g_provider_state.active_leases.fetch_sub(1U, std::memory_order_acq_rel);
  }
  return ok;
}

void release_lease(uint64_t lease_token) noexcept {
  if (lease_token == 0U) return;
  if (AmbientOpScope* amb = current_ambient_op_scope(); amb != nullptr) {
    amb->defer_release(lease_token);
    return;
  }
  release_lease_raw(lease_token);
}

}  // namespace image_provider_detail

#if defined(__aarch64__)
namespace anon_bti_registry {

namespace {

constexpr size_t kCap = 64U;

struct Entry {
  std::atomic<uint32_t> seq{0U};
  std::atomic<uintptr_t> start{0U};
  std::atomic<uintptr_t> end{0U};
};

Entry g_entries[kCap]{};
arena::InternalMutex g_write_mutex{};

}  // namespace

void sanitize_after_fork_child() noexcept {
  g_write_mutex.reset_after_fork();
  for (size_t i = 0U; i != kCap; ++i) {
    const uint32_t s = g_entries[i].seq.load(std::memory_order_relaxed);
    if ((s & 1U) != 0U) {
      g_entries[i].seq.store(s + 1U, std::memory_order_release);
    }
  }
}

void record(uintptr_t addr, size_t size) noexcept {
  if (addr == 0U || size == 0U || addr > UINTPTR_MAX - size) return;
  const uintptr_t end = addr + size;
  arena::LockGuard<arena::InternalMutex> lock(g_write_mutex);
  for (size_t i = 0U; i != kCap; ++i) {
    if (g_entries[i].start.load(std::memory_order_relaxed) == addr) {
      const uint32_t s = g_entries[i].seq.load(std::memory_order_relaxed);
      g_entries[i].seq.store(s + 1U, std::memory_order_relaxed);
      std::atomic_thread_fence(std::memory_order_release);
      g_entries[i].end.store(end, std::memory_order_relaxed);
      g_entries[i].seq.store(s + 2U, std::memory_order_release);
      return;
    }
  }
  for (size_t i = 0U; i != kCap; ++i) {
    if (g_entries[i].start.load(std::memory_order_relaxed) == 0U) {
      const uint32_t s = g_entries[i].seq.load(std::memory_order_relaxed);
      g_entries[i].seq.store(s + 1U, std::memory_order_relaxed);
      std::atomic_thread_fence(std::memory_order_release);
      g_entries[i].start.store(addr, std::memory_order_relaxed);
      g_entries[i].end.store(end, std::memory_order_relaxed);
      g_entries[i].seq.store(s + 2U, std::memory_order_release);
      return;
    }
  }
}

void remove(uintptr_t addr) noexcept {
  if (addr == 0U) return;
  arena::LockGuard<arena::InternalMutex> lock(g_write_mutex);
  for (size_t i = 0U; i != kCap; ++i) {
    if (g_entries[i].start.load(std::memory_order_relaxed) == addr) {
      const uint32_t s = g_entries[i].seq.load(std::memory_order_relaxed);
      g_entries[i].seq.store(s + 1U, std::memory_order_relaxed);
      std::atomic_thread_fence(std::memory_order_release);
      g_entries[i].end.store(0U, std::memory_order_relaxed);
      g_entries[i].start.store(0U, std::memory_order_relaxed);
      g_entries[i].seq.store(s + 2U, std::memory_order_release);
    }
  }
}

bool contains(uintptr_t target) noexcept {
  for (size_t i = 0U; i != kCap; ++i) {
    for (unsigned tries = 0U; tries < 256U; ++tries) {
      const uint32_t s1 = g_entries[i].seq.load(std::memory_order_acquire);
      if ((s1 & 1U) != 0U) continue;
      const uintptr_t s = g_entries[i].start.load(std::memory_order_relaxed);
      const uintptr_t e = g_entries[i].end.load(std::memory_order_relaxed);
      std::atomic_thread_fence(std::memory_order_acquire);
      const uint32_t s2 = g_entries[i].seq.load(std::memory_order_relaxed);
      if (s1 != s2) continue;
      if (s != 0U && target >= s && target < e) return true;
      break;
    }
  }
  return false;
}

}  // namespace anon_bti_registry
#endif

namespace bounds_detail {

namespace {

// Linux 6.11+ PROCMAP_QUERY ioctl ABI (_IOWR('f', 17, struct procmap_query)).
struct ProcmapQuery {
  uint64_t size;
  uint64_t query_flags;
  uint64_t query_addr;
  uint64_t vma_start;
  uint64_t vma_end;
  uint64_t vma_flags;
  uint64_t vma_page_size;
  uint64_t vma_offset;
  uint64_t inode;
  uint32_t dev_major;
  uint32_t dev_minor;
  uint32_t vma_name_size;
  uint32_t build_id_size;
  uint64_t vma_name_addr;
  uint64_t build_id_addr;
};
static_assert(sizeof(ProcmapQuery) == 104U, "Linux PROCMAP_QUERY struct layout");

constexpr unsigned long kProcmapQueryIoctl = 0xc0686611UL;
constexpr uint64_t kProcmapVmaRead = 0x01ULL;
constexpr uint64_t kProcmapVmaWrite = 0x02ULL;
constexpr uint64_t kProcmapVmaExec = 0x04ULL;
constexpr uint64_t kProcmapVmaShared = 0x08ULL;

#if defined(__ANDROID__)
// Android SELinux denies ioctl on /proc/self/maps and emits audit warnings; use /proc/self/maps.
std::atomic<int> g_procmap_support_state{-1};
#else
std::atomic<int> g_procmap_support_state{0};
#endif

struct MainExeCache {
  static constexpr size_t kMaxSpans = 16U;
  struct Span {
    uintptr_t begin = 0U;
    uintptr_t end = 0U;
  };
  arena::InternalMutex mutex{};
  std::atomic<uint32_t> ready{0U};
  Span spans[kMaxSpans]{};
  size_t span_count = 0U;
  char path[1024]{};
  size_t len = 0U;
};

static_assert(std::is_trivially_destructible_v<MainExeCache>,
              "MainExeCache must remain trivially destructible");

MainExeCache g_main_exe_cache{};

std::atomic<int> g_gcs_test_override{-1};
std::atomic<int> g_pauth_lr_test_override{-1};
#if defined(__aarch64__) && defined(__linux__)
std::atomic<int> g_pauth_lr_cached{-1};
#endif

[[nodiscard]] bool is_code_sym_type(uint8_t st_info) noexcept {
  const uint8_t type = ELF32_ST_TYPE(st_info);
  return type == STT_FUNC || type == STT_GNU_IFUNC;
}

#if defined(__aarch64__)
[[nodiscard]] bool is_a64_bti_landing_word(uint32_t bits) noexcept {
  return bits == 0xd503245fU || bits == 0xd503249fU || bits == 0xd50324dfU;
}
#endif

template <typename T>
[[nodiscard]] inline T read_unaligned(uintptr_t addr) noexcept {
  T value{};
  memcpy(&value, reinterpret_cast<const void*>(addr), sizeof(value));
  return value;
}

#if !defined(__ANDROID__)
[[nodiscard]] bool valid_dynsym0_and_strtab0(const VmaRange* vmas, size_t vma_count,
                                             uintptr_t cand_symtab,
                                             uintptr_t cand_strtab) noexcept {
  if (cand_symtab == 0U || !ptr_in_vmas(vmas, vma_count, cand_symtab, sizeof(ElfW(Sym)))) {
    return false;
  }
  ElfW(Sym) sym0{};
  memcpy(&sym0, reinterpret_cast<const void*>(cand_symtab), sizeof(sym0));
  if (sym0.st_name != 0U || sym0.st_value != 0U || sym0.st_size != 0U || sym0.st_info != 0U ||
      sym0.st_shndx != 0U) {
    return false;
  }
  if (cand_strtab != 0U) {
    if (!ptr_in_vmas(vmas, vma_count, cand_strtab, 1U) ||
        *reinterpret_cast<const char*>(cand_strtab) != '\0') {
      return false;
    }
  }
  return true;
}
#endif

void scan_file_symtab(const ParsedVma& target_vma, uintptr_t elf_base, uint64_t elf_file_offset,
                      uintptr_t target_addr, size_t* exact_size, size_t* next_gap,
                      bool* variant_pcs_out, uintptr_t* containing_start_out = nullptr) noexcept {
  if (target_vma.is_deleted || target_vma.path[0] != '/' || exact_size == nullptr ||
      next_gap == nullptr || target_vma.offset < elf_file_offset) {
    return;
  }
  const size_t ps = raw_sys::page_size();
  if (ps == 0U || (elf_file_offset % ps) != 0ULL) return;

#if YUKIIHOOK_ENABLE_SYMBOL_RESOLVER
  sym_cache::ScopedBlobRef cached =
      sym_cache::acquire_cached_elf(target_vma.path, elf_file_offset, true, true, target_vma.inode,
                                    target_vma.dev_major, target_vma.dev_minor);
  if (cached && elf_base != 0U && cached->have_min_vaddr) {
    const uintptr_t aligned_min_v = cached->min_load_vaddr & ~static_cast<uintptr_t>(ps - 1U);
    const uintptr_t bias = elf_base - aligned_min_v;
    sym_cache::query_bounds_in_blob(*cached, bias, target_addr, exact_size, next_gap,
                                    variant_pcs_out, containing_start_out);
    return;
  }
#endif

  const int fd = raw_sys::sys_openat_ro(target_vma.path);
  if (fd < 0) return;
  uint64_t file_size_u64 = 0;
  if (!verify_fd_matches_vma(fd, target_vma) ||
      !raw_sys::sys_regular_file_size(fd, &file_size_u64) || file_size_u64 <= elf_file_offset) {
    (void)raw_sys::sys_close(fd);
    return;
  }
  const uint64_t avail_u64 = file_size_u64 - elf_file_offset;
  if (avail_u64 < sizeof(ElfW(Ehdr))) {
    (void)raw_sys::sys_close(fd);
    return;
  }

  constexpr uint8_t kWantClass = sizeof(void*) == 8 ? ELFCLASS64 : ELFCLASS32;
  ElfW(Ehdr) eh{};
  if (raw_sys::sys_pread64(fd, &eh, sizeof(eh), elf_file_offset) !=
          static_cast<ssize_t>(sizeof(eh)) ||
      memcmp(eh.e_ident, ELFMAG, SELFMAG) != 0 || eh.e_ident[EI_CLASS] != kWantClass ||
      eh.e_phoff == 0 || eh.e_phentsize != sizeof(ElfW(Phdr)) || eh.e_phnum == 0 ||
      eh.e_phnum > 64U || static_cast<uint64_t>(eh.e_phoff) > avail_u64 ||
      static_cast<uint64_t>(eh.e_phnum) * sizeof(ElfW(Phdr)) >
          avail_u64 - static_cast<uint64_t>(eh.e_phoff)) {
    (void)raw_sys::sys_close(fd);
    return;
  }

  uintptr_t min_vaddr = UINTPTR_MAX;
  uintptr_t bias = 0;
  bool have_bias = false;
  const uint64_t target_file_off =
      (target_vma.offset - elf_file_offset) + static_cast<uint64_t>(target_addr - target_vma.begin);
  for (unsigned i = 0; i != eh.e_phnum; ++i) {
    ElfW(Phdr) ph{};
    const uint64_t ph_off = elf_file_offset + static_cast<uint64_t>(eh.e_phoff) +
                            (static_cast<uint64_t>(i) * sizeof(ElfW(Phdr)));
    if (raw_sys::sys_pread64(fd, &ph, sizeof(ph), ph_off) != static_cast<ssize_t>(sizeof(ph))) {
      (void)raw_sys::sys_close(fd);
      return;
    }
    if (ph.p_type != PT_LOAD) continue;
    if (ph.p_vaddr < min_vaddr) min_vaddr = static_cast<uintptr_t>(ph.p_vaddr);
    const uint64_t p_off = static_cast<uint64_t>(ph.p_offset);
    const uint64_t p_filesz = static_cast<uint64_t>(ph.p_filesz);
    if (p_filesz <= UINT64_MAX - p_off && target_file_off >= p_off &&
        target_file_off < p_off + p_filesz) {
      bias = target_addr -
             static_cast<uintptr_t>(static_cast<uint64_t>(ph.p_vaddr) + (target_file_off - p_off));
      have_bias = true;
    }
  }
  if (!have_bias && elf_base != 0 && min_vaddr != UINTPTR_MAX) {
    const uintptr_t aligned_min = min_vaddr & ~static_cast<uintptr_t>(ps - 1U);
    bias = elf_base - aligned_min;
    have_bias = true;
  }
#if YUKIIHOOK_ENABLE_SYMBOL_RESOLVER
  if (have_bias && cached) {
    (void)raw_sys::sys_close(fd);
    sym_cache::query_bounds_in_blob(*cached, bias, target_addr, exact_size, next_gap,
                                    variant_pcs_out, containing_start_out);
    return;
  }
#endif
  if (!have_bias || eh.e_shoff == 0 || eh.e_shentsize != sizeof(ElfW(Shdr)) || eh.e_shnum == 0 ||
      eh.e_shnum > 4096U || eh.e_shoff > avail_u64 ||
      static_cast<uint64_t>(eh.e_shnum) * sizeof(ElfW(Shdr)) > avail_u64 - eh.e_shoff) {
    (void)raw_sys::sys_close(fd);
    return;
  }

  sym_cache::detail::ScopedFileWindow shdr_win{};
  if (shdr_win.map(fd, elf_file_offset + eh.e_shoff,
                   static_cast<uint64_t>(eh.e_shnum) * sizeof(ElfW(Shdr)))) {
    for (unsigned s = 0; s != eh.e_shnum; ++s) {
      ElfW(Shdr) sh{};
      bool sh_ok = false;
      (void)sig_guard::guarded_run([&]() noexcept {
        memcpy(&sh, shdr_win.ptr + (static_cast<size_t>(s) * sizeof(ElfW(Shdr))), sizeof(sh));
        sh_ok = true;
      });
      if (!sh_ok) break;
      if (sh.sh_type != SHT_SYMTAB || sh.sh_entsize != sizeof(ElfW(Sym)) ||
          sh.sh_offset > avail_u64 || sh.sh_size > avail_u64 - sh.sh_offset ||
          sh.sh_size < sizeof(ElfW(Sym))) {
        continue;
      }
      sym_cache::detail::ScopedFileWindow sym_win{};
      if (!sym_win.map(fd, elf_file_offset + sh.sh_offset, sh.sh_size)) continue;
      (void)sig_guard::guarded_run([&]() noexcept {
        const uint8_t* sym_bytes = sym_win.ptr;
        const size_t sym_count = sym_win.size / sizeof(ElfW(Sym));
        for (size_t i = 0; i != sym_count; ++i) {
          ElfW(Sym) sym{};
          memcpy(&sym, sym_bytes + (i * sizeof(ElfW(Sym))), sizeof(sym));
          if (!is_code_sym_type(sym.st_info) || sym.st_shndx == SHN_UNDEF ||
              sym.st_shndx == SHN_ABS || sym.st_value == 0) {
            continue;
          }
          const uintptr_t addr = (bias + static_cast<uintptr_t>(sym.st_value)) & ~uintptr_t{1};
          if (addr == target_addr) {
            if (variant_pcs_out != nullptr && (sym.st_other & STO_AARCH64_VARIANT_PCS) != 0U) {
              *variant_pcs_out = true;
            }
            if (sym.st_size != 0) {
              const size_t sz = static_cast<size_t>(sym.st_size);
              *exact_size = *exact_size == 0 ? sz : std::min(sz, *exact_size);
            }
          } else if (addr < target_addr && sym.st_size != 0) {
            const size_t sz = static_cast<size_t>(sym.st_size);
            if (sz <= UINTPTR_MAX - addr && target_addr < addr + sz) {
              const size_t rem = static_cast<size_t>((addr + sz) - target_addr);
              *next_gap = std::min(rem, *next_gap);
              if (containing_start_out != nullptr && addr > *containing_start_out) {
                *containing_start_out = addr;
              }
            }
          } else if (addr > target_addr) {
            const size_t gap = static_cast<size_t>(addr - target_addr);
            *next_gap = std::min(gap, *next_gap);
          }
        }
      });
    }
  }
  (void)raw_sys::sys_close(fd);
}

void scan_eh_frame_hdr(const VmaRange* vmas, size_t vma_count, uintptr_t hdr_addr,
                       uintptr_t target_addr, size_t* exact_size, size_t* next_gap,
                       bool* has_lsda_out = nullptr, uintptr_t* containing_start_out = nullptr,
                       bool post_bti_fde_candidate = false) noexcept {
  if (!ptr_in_vmas(vmas, vma_count, hdr_addr, 4U)) return;
  const auto* hdr = reinterpret_cast<const uint8_t*>(hdr_addr);
  if (hdr[0] != 1U) return;
  const uint8_t eh_ptr_enc = hdr[1];
  const uint8_t fde_cnt_enc = hdr[2];
  const uint8_t tbl_enc = hdr[3];
  uintptr_t cur = hdr_addr + 4U;
  uintptr_t eh_frame_ptr = 0;
  uintptr_t fde_count = 0;
  if (!read_eh_encoded(vmas, vma_count, &cur, eh_ptr_enc, hdr_addr, &eh_frame_ptr) ||
      !read_eh_encoded(vmas, vma_count, &cur, fde_cnt_enc, hdr_addr, &fde_count, false)) {
    return;
  }
  if (fde_count == 0U || fde_count > 2000000U) return;
  const uint8_t fmt = tbl_enc & 0x0fU;
  if (fmt != 0x03U && fmt != 0x0bU) return;
  const size_t table_bytes = static_cast<size_t>(fde_count) * 8U;
  if (!ptr_in_vmas(vmas, vma_count, cur, table_bytes)) return;

  auto entry_pc = [&](size_t idx, uintptr_t* pc_out, uintptr_t* fde_out) noexcept -> bool {
    uintptr_t e_cur = cur + (idx * 8U);
    if (!read_eh_encoded(vmas, vma_count, &e_cur, tbl_enc, hdr_addr, pc_out)) return false;
    *pc_out &= ~uintptr_t{1};
    if (fde_out != nullptr && !read_eh_encoded(vmas, vma_count, &e_cur, tbl_enc, hdr_addr, fde_out))
      return false;
    return true;
  };

  size_t lo = 0;
  size_t hi = static_cast<size_t>(fde_count);
  while (lo < hi) {
    const size_t mid = lo + ((hi - lo) / 2U);
    uintptr_t mid_pc = 0;
    if (!entry_pc(mid, &mid_pc, nullptr)) return;
    if (mid_pc <= target_addr)
      lo = mid + 1U;
    else
      hi = mid;
  }
  bool prev_covered_target = false;
  if (lo > 0U) {
    uintptr_t prev_pc = 0;
    uintptr_t fde_addr = 0;
    if (entry_pc(lo - 1U, &prev_pc, &fde_addr)) {
      parse_fde_bounds(vmas, vma_count, fde_addr, hdr_addr, target_addr, exact_size, next_gap,
                       has_lsda_out, containing_start_out, 0U, &prev_covered_target);
    }
  }
  if (lo < static_cast<size_t>(fde_count)) {
    uintptr_t next_pc = 0;
    uintptr_t next_fde_addr = 0;
    if (entry_pc(lo, &next_pc, &next_fde_addr) && next_pc > target_addr) {
      bool consumed_post_bti_fde = false;
      // Bionic ARM64 assembly macros emit `bti` before `.cfi_startproc`, placing the function's
      // own FDE at `target_addr + 4`.
      if (!prev_covered_target && post_bti_fde_candidate && target_addr <= UINTPTR_MAX - 4U &&
          next_pc == target_addr + 4U) {
        parse_fde_bounds(vmas, vma_count, next_fde_addr, hdr_addr, target_addr, exact_size,
                         next_gap, has_lsda_out, containing_start_out, 4U, &consumed_post_bti_fde);
      }
      if (consumed_post_bti_fde) {
        if (lo + 1U < static_cast<size_t>(fde_count)) {
          uintptr_t after_pc = 0;
          if (entry_pc(lo + 1U, &after_pc, nullptr) && after_pc > target_addr) {
            *next_gap = std::min(static_cast<size_t>(after_pc - target_addr), *next_gap);
          }
        }
      } else {
        *next_gap = std::min(static_cast<size_t>(next_pc - target_addr), *next_gap);
      }
    }
  }
}

void scan_arm_exidx(const VmaRange* vmas, size_t vma_count, uintptr_t exidx_addr,
                    size_t exidx_bytes, uintptr_t target_addr, size_t* exact_size, size_t* next_gap,
                    bool* has_lsda_out = nullptr,
                    uintptr_t* containing_start_out = nullptr) noexcept {
  const size_t count = exidx_bytes / 8U;
  if (count == 0U || count > 2000000U || !ptr_in_vmas(vmas, vma_count, exidx_addr, count * 8U))
    return;

  auto decode_prel31 = [](uintptr_t field_addr, uint32_t raw_word,
                          uintptr_t* out_addr) noexcept -> bool {
    const uint32_t w = raw_word & 0x7fffffffU;
    const int32_t rel = (w & 0x40000000U) != 0U ? -static_cast<int32_t>((~w + 1U) & 0x7fffffffU)
                                                : static_cast<int32_t>(w);
    if (rel >= 0) {
      const uintptr_t mag = static_cast<uintptr_t>(rel);
      if (mag > UINTPTR_MAX - field_addr) return false;
      *out_addr = field_addr + mag;
    } else {
      const uintptr_t mag = static_cast<uintptr_t>(-static_cast<int64_t>(rel));
      if (mag > field_addr) return false;
      *out_addr = field_addr - mag;
    }
    return true;
  };

  auto decode_entry = [&](size_t idx, uintptr_t* pc_out, uint32_t* data_out) noexcept -> bool {
    const uintptr_t entry_addr = exidx_addr + (idx * 8U);
    uint32_t words[2]{};
    memcpy(words, reinterpret_cast<const void*>(entry_addr), sizeof(words));
    uintptr_t raw = 0;
    if (!decode_prel31(entry_addr, words[0], &raw)) return false;
    *pc_out = raw & ~uintptr_t{1};
    if (data_out != nullptr) *data_out = words[1];
    return true;
  };

  size_t lo = 0;
  size_t hi = count;
  while (lo < hi) {
    const size_t mid = lo + ((hi - lo) / 2U);
    uintptr_t mid_pc = 0;
    if (!decode_entry(mid, &mid_pc, nullptr)) return;
    if (mid_pc <= target_addr)
      lo = mid + 1U;
    else
      hi = mid;
  }
  if (lo > 0U) {
    uintptr_t prev_pc = 0;
    uint32_t prev_data = 0;
    if (decode_entry(lo - 1U, &prev_pc, &prev_data)) {
      if (prev_data != 1U && prev_pc < target_addr && containing_start_out != nullptr &&
          prev_pc > *containing_start_out) {
        *containing_start_out = prev_pc;
      }
      if (prev_data != 1U && (prev_data & 0x80000000U) == 0U && has_lsda_out != nullptr) {
        const uintptr_t data_field = exidx_addr + ((lo - 1U) * 8U) + 4U;
        uintptr_t extab_addr = 0;
        if (decode_prel31(data_field, prev_data, &extab_addr) &&
            ptr_in_vmas(vmas, vma_count, extab_addr, 4U)) {
          uint32_t extab_w0 = 0;
          memcpy(&extab_w0, reinterpret_cast<const void*>(extab_addr), sizeof(extab_w0));
          if ((extab_w0 & 0x80000000U) == 0U) {
            *has_lsda_out = true;
          } else {
            const uint32_t pr_idx = (extab_w0 >> 24U) & 0x0fU;
            if (pr_idx > 2U) {
              *has_lsda_out = true;
            } else if (pr_idx != 0U) {
              const size_t more_words = (extab_w0 >> 16U) & 0xffU;
              const uintptr_t lsda_addr = extab_addr + ((1U + more_words) * 4U);
              if (!ptr_in_vmas(vmas, vma_count, lsda_addr, 4U)) {
                *has_lsda_out = true;
              } else {
                uint32_t desc0 = 0U;
                memcpy(&desc0, reinterpret_cast<const void*>(lsda_addr), sizeof(desc0));
                if (desc0 != 0U) *has_lsda_out = true;
              }
            }
          }
        }
      }
    }
  }
  if (lo < count) {
    uintptr_t next_pc = 0;
    if (!decode_entry(lo, &next_pc, nullptr)) return;
    if (next_pc > target_addr) {
      const size_t gap = static_cast<size_t>(next_pc - target_addr);
      *next_gap = std::min(gap, *next_gap);
    }
  }
  (void)exact_size;
}

void scan_loaded_phdrs(const VmaRange* vmas, size_t vma_count, uintptr_t load_bias,
                       uintptr_t elf_base, const ElfW(Phdr) * phdrs, size_t phnum,
                       uintptr_t target_addr, size_t* exact_size, size_t* next_gap,
                       bool* variant_pcs_out, bool* has_lsda_out = nullptr,
                       uintptr_t* containing_start_out = nullptr,
                       bool post_bti_fde_candidate = false) noexcept {
  if (phdrs == nullptr || phnum == 0U || phnum > 64U) return;
  const ElfW(Phdr)* dyn_phdr = nullptr;
  const ElfW(Phdr)* eh_frame_hdr_phdr = nullptr;
  const ElfW(Phdr)* arm_exidx_phdr = nullptr;
  for (size_t i = 0; i != phnum; ++i) {
    if (phdrs[i].p_type == PT_DYNAMIC)
      dyn_phdr = &phdrs[i];
    else if (phdrs[i].p_type == PT_GNU_EH_FRAME)
      eh_frame_hdr_phdr = &phdrs[i];
    else if (phdrs[i].p_type == PT_ARM_EXIDX)
      arm_exidx_phdr = &phdrs[i];
  }
  if (eh_frame_hdr_phdr != nullptr && eh_frame_hdr_phdr->p_memsz >= 4U) {
    scan_eh_frame_hdr(vmas, vma_count,
                      load_bias + static_cast<uintptr_t>(eh_frame_hdr_phdr->p_vaddr), target_addr,
                      exact_size, next_gap, has_lsda_out, containing_start_out,
                      post_bti_fde_candidate);
  }
  if (arm_exidx_phdr != nullptr && arm_exidx_phdr->p_memsz >= 8U) {
    scan_arm_exidx(vmas, vma_count, load_bias + static_cast<uintptr_t>(arm_exidx_phdr->p_vaddr),
                   static_cast<size_t>(arm_exidx_phdr->p_memsz), target_addr, exact_size, next_gap,
                   has_lsda_out, containing_start_out);
  }
  if (dyn_phdr != nullptr && dyn_phdr->p_memsz != 0U) {
    const uintptr_t dyn_addr = load_bias + static_cast<uintptr_t>(dyn_phdr->p_vaddr);
    const size_t dyn_bytes = static_cast<size_t>(dyn_phdr->p_memsz);
    if (ptr_in_vmas(vmas, vma_count, dyn_addr, dyn_bytes)) {
      uintptr_t raw_symtab = 0;
      uintptr_t raw_strtab = 0;
      uintptr_t raw_hash = 0;
      uintptr_t raw_gnu_hash = 0;
      size_t strsz = 0;
      size_t syment = sizeof(ElfW(Sym));
      const size_t dyn_count = dyn_bytes / sizeof(ElfW(Dyn));
      for (size_t i = 0; i != dyn_count; ++i) {
        const auto d = read_unaligned<ElfW(Dyn)>(dyn_addr + (i * sizeof(ElfW(Dyn))));
        if (d.d_tag == DT_NULL) break;
        const uintptr_t val = static_cast<uintptr_t>(d.d_un.d_ptr);
        switch (d.d_tag) {
          case DT_SYMTAB:
            raw_symtab = val;
            break;
          case DT_STRTAB:
            raw_strtab = val;
            break;
          case DT_STRSZ:
            strsz = static_cast<size_t>(d.d_un.d_val);
            break;
          case DT_SYMENT:
            syment = static_cast<size_t>(d.d_un.d_val);
            break;
          case DT_HASH:
            raw_hash = val;
            break;
          case DT_GNU_HASH:
            raw_gnu_hash = val;
            break;
          default:
            break;
        }
      }
      (void)elf_base;
      const bool dyn_relocated = are_dyn_ptrs_relocated(
          vmas, vma_count, load_bias, phdrs, phnum, raw_symtab, raw_strtab, raw_hash, raw_gnu_hash);
      auto reloc_ptr = [&](uintptr_t v) noexcept -> uintptr_t {
        if (v == 0U) return 0U;
        return dyn_relocated ? v : (load_bias + v);
      };
      const uintptr_t symtab_addr = reloc_ptr(raw_symtab);
      const uintptr_t strtab_addr = reloc_ptr(raw_strtab);
      const uintptr_t hash_addr = reloc_ptr(raw_hash);
      const uintptr_t gnu_hash_addr = reloc_ptr(raw_gnu_hash);
      if (symtab_addr != 0U && syment == sizeof(ElfW(Sym))) {
        const size_t vma_sym_tail = vma_tail_from(vmas, vma_count, symtab_addr);
        const size_t str_tail =
            strtab_addr != 0U ? vma_tail_from(vmas, vma_count, strtab_addr) : 0U;
        const size_t str_limit = strsz != 0U ? std::min(strsz, str_tail) : str_tail;
        size_t sym_count = 0;
        if (hash_addr != 0U && ptr_in_vmas(vmas, vma_count, hash_addr, 8U)) {
          uint32_t nchain = 0U;
          memcpy(&nchain, reinterpret_cast<const void*>(hash_addr + 4U), sizeof(nchain));
          sym_count = nchain;
        }
        if (sym_count == 0U && gnu_hash_addr != 0U) {
          sym_count = gnu_hash_sym_count(vmas, vma_count, gnu_hash_addr);
        }
        if (sym_count == 0U && vma_sym_tail >= syment) {
          sym_count = bound_hashless_dynsym_count(vmas, vma_count, dyn_count, dyn_relocated,
                                                  load_bias, dyn_addr, symtab_addr, syment,
                                                  str_limit, vma_sym_tail / syment);
        }
        if (sym_count != 0U && vma_sym_tail >= syment) {
          sym_count = std::min(sym_count, vma_sym_tail / syment);
          for (size_t i = 0; i != sym_count; ++i) {
            const auto sym = read_unaligned<ElfW(Sym)>(symtab_addr + (i * sizeof(ElfW(Sym))));
            if (!is_code_sym_type(sym.st_info) || sym.st_shndx == SHN_UNDEF ||
                sym.st_shndx == SHN_ABS || sym.st_value == 0) {
              continue;
            }
            const uintptr_t addr =
                (load_bias + static_cast<uintptr_t>(sym.st_value)) & ~uintptr_t{1};
            if (addr == target_addr) {
              if (variant_pcs_out != nullptr && (sym.st_other & STO_AARCH64_VARIANT_PCS) != 0U) {
                *variant_pcs_out = true;
              }
              if (sym.st_size != 0) {
                const size_t sz = static_cast<size_t>(sym.st_size);
                *exact_size = *exact_size == 0 ? sz : std::min(sz, *exact_size);
              }
            } else if (addr < target_addr && sym.st_size != 0) {
              const size_t sz = static_cast<size_t>(sym.st_size);
              if (sz <= UINTPTR_MAX - addr && target_addr < addr + sz) {
                const size_t rem = static_cast<size_t>((addr + sz) - target_addr);
                *next_gap = std::min(rem, *next_gap);
                if (containing_start_out != nullptr && addr > *containing_start_out) {
                  *containing_start_out = addr;
                }
              }
            } else if (addr > target_addr) {
              const size_t gap = static_cast<size_t>(addr - target_addr);
              *next_gap = std::min(gap, *next_gap);
            }
          }
        }
      }
    }
  }
}

#if defined(__aarch64__)
[[nodiscard]] bool query_page_bti_from_elf_fallback(uintptr_t target, bool* has_bti_out,
                                                    bool allow_provider = true) noexcept {
  if (has_bti_out == nullptr) return false;
  yukiihook_c_image_view prov_view{};
  if (allow_provider && image_provider_detail::find_by_address(target, &prov_view) &&
      prov_view.program_headers != nullptr && prov_view.program_header_count > 0U &&
      prov_view.program_header_count <= 64U) {
    bool resolved = false;
    bool bti = false;
    (void)sig_guard::guarded_run([&]() noexcept {
      VmaRange segs[16]{};
      size_t seg_count = 0U;
      const auto* phdrs = static_cast<const ElfW(Phdr)*>(prov_view.program_headers);
      for (size_t i = 0U; i != prov_view.program_header_count && seg_count < 16U; ++i) {
        if (phdrs[i].p_type == PT_LOAD && (phdrs[i].p_flags & PF_R) != 0U &&
            phdrs[i].p_memsz != 0U) {
          const uintptr_t b = prov_view.load_bias + static_cast<uintptr_t>(phdrs[i].p_vaddr);
          if (b == 0U || phdrs[i].p_memsz > UINTPTR_MAX - b) continue;
          const uintptr_t e = b + static_cast<uintptr_t>(phdrs[i].p_memsz);
          if (b < e) segs[seg_count++] = {b, e};
        }
      }
      resolved = parse_phdrs_bti_property(prov_view.load_bias, phdrs,
                                          prov_view.program_header_count, segs, seg_count, &bti);
    });
    if (resolved) {
      *has_bti_out = bti;
      return true;
    }
  }

  ParsedVma target_vma{};
  if (!query_covering_vma(target, &target_vma) || target_vma.inode == 0ULL) return false;
  RawProcReader reader("/proc/self/maps");
  if (!reader.valid()) return false;
  char line[1536];
  ParsedVma cur{};
  uintptr_t best_ehdr = 0U;
  while (reader.next_line(line, sizeof(line))) {
    if (!parse_maps_full_line(line, &cur)) continue;
    if (cur.begin > target) break;
    if ((cur.prot & PROT_READ) == 0 || cur.inode != target_vma.inode ||
        cur.dev_major != target_vma.dev_major || cur.dev_minor != target_vma.dev_minor ||
        cur.offset > target_vma.offset) {
      continue;
    }
    bool covers = false;
    (void)sig_guard::guarded_run_no_plt([&]() noexcept {
      if (cur.end - cur.begin < sizeof(Elf64_Ehdr)) return;
      const auto* eh = reinterpret_cast<const Elf64_Ehdr*>(cur.begin);
      if (memcmp(eh->e_ident, ELFMAG, SELFMAG) != 0 || eh->e_ident[EI_CLASS] != ELFCLASS64 ||
          eh->e_phentsize != sizeof(Elf64_Phdr) || eh->e_phnum == 0U || eh->e_phnum > 64U) {
        return;
      }
      const size_t ph_bytes = static_cast<size_t>(eh->e_phnum) * sizeof(Elf64_Phdr);
      if (eh->e_phoff > cur.end - cur.begin || ph_bytes > (cur.end - cur.begin) - eh->e_phoff)
        return;
      const auto* phdrs = reinterpret_cast<const Elf64_Phdr*>(cur.begin + eh->e_phoff);
      uintptr_t min_v = UINTPTR_MAX;
      for (unsigned i = 0U; i != eh->e_phnum; ++i) {
        if (phdrs[i].p_type == PT_LOAD && phdrs[i].p_vaddr < min_v) min_v = phdrs[i].p_vaddr;
      }
      if (min_v == UINTPTR_MAX) return;
      const uintptr_t ps_mask = static_cast<uintptr_t>(raw_sys::page_size() - 1U);
      const uintptr_t aligned_min = min_v & ~ps_mask;
      const uintptr_t lb = cur.begin - aligned_min;
      for (unsigned i = 0U; i != eh->e_phnum; ++i) {
        if (phdrs[i].p_type != PT_LOAD || phdrs[i].p_memsz == 0U) continue;
        const uintptr_t sb = lb + phdrs[i].p_vaddr;
        if (sb == 0U || phdrs[i].p_memsz > UINTPTR_MAX - sb) continue;
        const uintptr_t se = sb + phdrs[i].p_memsz;
        if (sb < se && target >= sb && target < se) {
          covers = true;
          break;
        }
      }
    });
    if (covers) best_ehdr = cur.begin;
  }
  if (best_ehdr == 0U) return false;
  bool resolved = false;
  bool bti = false;
  (void)sig_guard::guarded_run_no_plt([&]() noexcept {
    const auto* eh = reinterpret_cast<const Elf64_Ehdr*>(best_ehdr);
    const auto* phdrs = reinterpret_cast<const Elf64_Phdr*>(best_ehdr + eh->e_phoff);
    uintptr_t min_v = UINTPTR_MAX;
    for (unsigned i = 0U; i != eh->e_phnum; ++i) {
      if (phdrs[i].p_type == PT_LOAD && phdrs[i].p_vaddr < min_v) min_v = phdrs[i].p_vaddr;
    }
    if (min_v == UINTPTR_MAX) return;
    const uintptr_t ps_mask = static_cast<uintptr_t>(raw_sys::page_size() - 1U);
    const uintptr_t aligned_min = min_v & ~ps_mask;
    const uintptr_t lb = best_ehdr - aligned_min;
    VmaRange segs[16]{};
    size_t seg_count = 0U;
    for (unsigned i = 0U; i != eh->e_phnum && seg_count < 16U; ++i) {
      if (phdrs[i].p_type == PT_LOAD && (phdrs[i].p_flags & PF_R) != 0U && phdrs[i].p_memsz != 0U) {
        const uintptr_t sb = lb + phdrs[i].p_vaddr;
        if (sb == 0U || phdrs[i].p_memsz > UINTPTR_MAX - sb) continue;
        const uintptr_t se = sb + phdrs[i].p_memsz;
        if (sb < se) segs[seg_count++] = {sb, se};
      }
    }
    resolved = parse_phdrs_bti_property(lb, phdrs, eh->e_phnum, segs, seg_count, &bti);
  });
  if (resolved) *has_bti_out = bti;
  return resolved;
}

[[nodiscard]] bool query_smaps_flag(uintptr_t target, const char (&flag)[3], bool* present,
                                    bool require_readable = false,
                                    uintptr_t* vma_start_out = nullptr,
                                    uintptr_t* vma_end_out = nullptr) noexcept {
  RawProcReader reader("/proc/self/smaps");
  if (!reader.valid()) return false;
  char line[1536];
  bool in_vma = false;
  uintptr_t cur_start = 0U;
  uintptr_t cur_end = 0U;
  while (reader.next_line(line, sizeof(line))) {
    uintptr_t start = 0;
    uintptr_t end = 0;
    const char* rest = nullptr;
    if (parse_hex_range(line, &start, &end, &rest) && *rest == ' ') {
      if (in_vma) break;
      in_vma = target >= start && target < end;
      if (in_vma) {
        cur_start = start;
        cur_end = end;
        if (require_readable) {
          while (*rest == ' ') ++rest;
          if (*rest != 'r') return false;
        }
      }
      continue;
    }
    if (!in_vma) continue;
    if (strncmp(line, "VmFlags:", 8) == 0) {
      bool found = false;
      const char* p = line + 8;
      while (*p != '\0' && *p != '\n' && *p != '\r') {
        while (*p == ' ' || *p == '\t') ++p;
        if (*p == '\0' || *p == '\n' || *p == '\r') break;
        if (p[0] == flag[0] && p[1] == flag[1] &&
            (p[2] == ' ' || p[2] == '\t' || p[2] == '\n' || p[2] == '\r' || p[2] == '\0')) {
          found = true;
          break;
        }
        while (*p != '\0' && *p != ' ' && *p != '\t' && *p != '\n' && *p != '\r') ++p;
      }
      *present = found;
      if (vma_start_out != nullptr) *vma_start_out = cur_start;
      if (vma_end_out != nullptr) *vma_end_out = cur_end;
      return true;
    }
  }
  return false;
}
#endif

}  // namespace

std::atomic<int>& procmap_support_state() noexcept { return g_procmap_support_state; }

RawProcReader::RawProcReader(const char* path) noexcept : fd_(raw_sys::sys_openat_ro(path)) {}

RawProcReader::~RawProcReader() {
  if (fd_ >= 0) (void)raw_sys::sys_close(fd_);
}

bool RawProcReader::next_line(char* out, size_t out_cap) noexcept {
  if (fd_ < 0 || out == nullptr || out_cap == 0) return false;
  size_t out_len = 0;
  const size_t out_max = out_cap - 1U;
  bool discarding = false;
  char tail_ring[16]{};
  size_t tail_count = 0U;
  auto finish_truncated_line = [&]() noexcept {
    if (discarding && out_max >= 10U && tail_count >= 10U) {
      char last10[10]{};
      const size_t start = tail_count - 10U;
      for (size_t i = 0U; i != 10U; ++i) {
        last10[i] = tail_ring[(start + i) & 15U];
      }
      if (raw_sys::raw_bytes_equal(last10, " (deleted)", 10U)) {
        raw_sys::raw_copy_bytes(out + (out_max - 10U), " (deleted)", 10U);
        out_len = out_max;
      }
    }
    out[out_len] = '\0';
  };
  for (;;) {
    if (pos_ == len_) {
      const ssize_t n = raw_sys::sys_read(fd_, buf_, sizeof(buf_));
      if (n <= 0) {
        if (out_len == 0) return false;
        finish_truncated_line();
        return true;
      }
      pos_ = 0;
      len_ = static_cast<size_t>(n);
    }
    const char ch = buf_[pos_++];
    if (ch == '\n') {
      finish_truncated_line();
      return true;
    }
    if (ch != '\r') {
      tail_ring[tail_count & 15U] = ch;
      ++tail_count;
    }
    if (!discarding) {
      if (out_len < out_max) {
        out[out_len++] = ch;
      } else {
        discarding = true;
      }
    }
  }
}

void ParsedVma::reset_fields() noexcept {
  begin = 0;
  end = 0;
  offset = 0;
  dev_major = 0;
  dev_minor = 0;
  inode = 0;
  prot = 0;
  is_private = false;
  is_deleted = false;
  path[0] = '\0';
}

bool parse_hex_u64(const char* p, uint64_t* val_out, const char** next_out) noexcept {
  if (p == nullptr || val_out == nullptr || next_out == nullptr) return false;
  uint64_t val = 0;
  bool any = false;
  while (*p != '\0') {
    const unsigned char c = static_cast<unsigned char>(*p);
    uint64_t digit = 0;
    if (c >= '0' && c <= '9') {
      digit = c - '0';
    } else if (c >= 'a' && c <= 'f') {
      digit = 10U + (c - 'a');
    } else if (c >= 'A' && c <= 'F') {
      digit = 10U + (c - 'A');
    } else {
      break;
    }
    if (val > (UINT64_MAX - digit) >> 4U) return false;
    val = (val << 4U) | digit;
    any = true;
    ++p;
  }
  if (!any) return false;
  *val_out = val;
  *next_out = p;
  return true;
}

bool parse_dec_u64(const char* p, uint64_t* val_out, const char** next_out) noexcept {
  if (p == nullptr || val_out == nullptr || next_out == nullptr) return false;
  uint64_t val = 0;
  bool any = false;
  while (*p >= '0' && *p <= '9') {
    const uint64_t digit = static_cast<uint64_t>(*p - '0');
    if (val > (UINT64_MAX - digit) / 10ULL) return false;
    val = (val * 10ULL) + digit;
    any = true;
    ++p;
  }
  if (!any) return false;
  *val_out = val;
  *next_out = p;
  return true;
}

bool parse_hex_uintptr(const char* p, uintptr_t* val_out, const char** next_out) noexcept {
  uint64_t v = 0;
  if (!parse_hex_u64(p, &v, next_out) || v > UINTPTR_MAX) return false;
  *val_out = static_cast<uintptr_t>(v);
  return true;
}

bool parse_hex_range(const char* line, uintptr_t* start_out, uintptr_t* end_out,
                     const char** rest_out) noexcept {
  if (line == nullptr || start_out == nullptr || end_out == nullptr) return false;
  const char* p = line;
  uintptr_t start = 0;
  if (!parse_hex_uintptr(p, &start, &p) || *p != '-') return false;
  ++p;
  uintptr_t end = 0;
  if (!parse_hex_uintptr(p, &end, &p) || start >= end) return false;
  *start_out = start;
  *end_out = end;
  if (rest_out != nullptr) *rest_out = p;
  return true;
}

bool parse_maps_range_perms(const char* line, uintptr_t* start_out, uintptr_t* end_out,
                            char perms_out[5]) noexcept {
  if (perms_out == nullptr) return false;
  const char* p = nullptr;
  if (!parse_hex_range(line, start_out, end_out, &p) || *p != ' ') return false;
  while (*p == ' ') ++p;
  for (size_t i = 0; i != 4U; ++i) {
    if (p[i] == '\0' || p[i] == ' ' || p[i] == '\t' || p[i] == '\r' || p[i] == '\n') return false;
    perms_out[i] = p[i];
  }
  if (p[4] != ' ' && p[4] != '\t' && p[4] != '\0') return false;
  perms_out[4] = '\0';
  return true;
}

bool verify_fd_matches_vma(int fd, const ParsedVma& vma) noexcept {
  if (fd < 0 || vma.is_deleted) return false;
  raw_sys::RawFileIdentity fid{};
  if (!raw_sys::sys_fstat_identity(fd, &fid) || !fid.is_reg) return false;
  if (vma.inode != 0ULL) {
    if (fid.ino != vma.inode) return false;
#if defined(__linux__)
    if (fid.dev_major != vma.dev_major || fid.dev_minor != vma.dev_minor) {
      return false;
    }
#endif
  }
  return true;
}

bool parse_maps_full_line(const char* line, ParsedVma* out) noexcept {
  if (line == nullptr || out == nullptr) return false;
  out->reset_fields();
  const char* p = line;
  uint64_t start = 0;
  uint64_t end = 0;
  if (!parse_hex_u64(p, &start, &p) || *p != '-') return false;
  ++p;
  if (!parse_hex_u64(p, &end, &p) || *p != ' ' || start >= end || end > UINTPTR_MAX) return false;
  while (*p == ' ') ++p;
  if (p[0] == '\0' || p[1] == '\0' || p[2] == '\0' || p[3] == '\0' ||
      (p[4] != ' ' && p[4] != '\t')) {
    return false;
  }
  out->begin = static_cast<uintptr_t>(start);
  out->end = static_cast<uintptr_t>(end);
  out->prot = (p[0] == 'r' ? PROT_READ : 0) | (p[1] == 'w' ? PROT_WRITE : 0) |
              (p[2] == 'x' ? PROT_EXEC : 0);
  out->is_private = p[3] == 'p';
  p += 5U;
  while (*p == ' ' || *p == '\t') ++p;
  uint64_t maj = 0;
  uint64_t min = 0;
  if (!parse_hex_u64(p, &out->offset, &p) || *p != ' ') return false;
  while (*p == ' ') ++p;
  if (!parse_hex_u64(p, &maj, &p) || *p != ':') return false;
  ++p;
  if (!parse_hex_u64(p, &min, &p) || *p != ' ') return false;
  while (*p == ' ') ++p;
  if (!parse_dec_u64(p, &out->inode, &p)) return false;
  out->dev_major = static_cast<uint32_t>(maj);
  out->dev_minor = static_cast<uint32_t>(min);
  while (*p == ' ' || *p == '\t') ++p;
  size_t plen = 0;
  while (p[plen] != '\0' && p[plen] != '\r' && p[plen] != '\n') ++plen;
  if (plen > 10U && raw_sys::raw_bytes_equal(p + plen - 10U, " (deleted)", 10U)) {
    plen -= 10U;
    out->is_deleted = true;
  }
  if (plen >= sizeof(out->path)) plen = sizeof(out->path) - 1U;
  raw_sys::raw_copy_bytes(out->path, p, plen);
  out->path[plen] = '\0';
  return true;
}

bool procmap_query_vma(int maps_fd, uintptr_t query_addr, uint64_t query_flags, ParsedVma* out,
                       bool* ioctl_supported) noexcept {
  *ioctl_supported = false;
  const int sup = g_procmap_support_state.load(std::memory_order_relaxed);
  if (sup < 0 || maps_fd < 0) return false;
  char name_buf[1024];
  name_buf[0] = '\0';
  ProcmapQuery q;
  raw_sys::raw_zero_bytes(&q, sizeof(q));
  q.size = sizeof(q);
  q.query_flags = query_flags;
  q.query_addr = static_cast<uint64_t>(query_addr);
  q.vma_name_size = sizeof(name_buf);
  q.vma_name_addr = reinterpret_cast<uint64_t>(name_buf);
  const long rc = raw_sys::sys_ioctl(maps_fd, kProcmapQueryIoctl, &q);
  if (rc != 0 && rc != -ENOENT) {
    if (rc != -ENAMETOOLONG) {
      g_procmap_support_state.store(-1, std::memory_order_relaxed);
    }
    return false;
  }
  *ioctl_supported = true;
  if (sup == 0) g_procmap_support_state.store(1, std::memory_order_relaxed);
  if (rc != 0 || q.vma_start >= q.vma_end || q.vma_end > UINTPTR_MAX) return false;
  if (out != nullptr) {
    out->reset_fields();
    out->begin = static_cast<uintptr_t>(q.vma_start);
    out->end = static_cast<uintptr_t>(q.vma_end);
    out->offset = q.vma_offset;
    out->dev_major = q.dev_major;
    out->dev_minor = q.dev_minor;
    out->inode = q.inode;
    out->prot = ((q.vma_flags & kProcmapVmaRead) != 0 ? PROT_READ : 0) |
                ((q.vma_flags & kProcmapVmaWrite) != 0 ? PROT_WRITE : 0) |
                ((q.vma_flags & kProcmapVmaExec) != 0 ? PROT_EXEC : 0);
    out->is_private = (q.vma_flags & kProcmapVmaShared) == 0;
    size_t plen = q.vma_name_size > 0 ? static_cast<size_t>(q.vma_name_size - 1U) : 0U;
    if (plen >= sizeof(name_buf)) plen = sizeof(name_buf) - 1U;
    if (plen > 10U && raw_sys::raw_bytes_equal(name_buf + plen - 10U, " (deleted)", 10U)) {
      plen -= 10U;
      out->is_deleted = true;
    }
    if (plen >= sizeof(out->path)) plen = sizeof(out->path) - 1U;
    raw_sys::raw_copy_bytes(out->path, name_buf, plen);
    out->path[plen] = '\0';
  }
  return true;
}

bool query_covering_vma(uintptr_t addr, ParsedVma* out) noexcept {
  if (g_procmap_support_state.load(std::memory_order_relaxed) >= 0) {
    const int fd = raw_sys::sys_openat_ro("/proc/self/maps");
    if (fd >= 0) {
      bool supported = false;
      const bool hit = procmap_query_vma(fd, addr, 0ULL, out, &supported);
      (void)raw_sys::sys_close(fd);
      if (supported) return hit;
    }
  }
  RawProcReader reader("/proc/self/maps");
  if (!reader.valid()) return false;
  char line[1536];
  ParsedVma cand;
  raw_sys::raw_zero_bytes(&cand, sizeof(cand));
  while (reader.next_line(line, sizeof(line))) {
    if (!parse_maps_full_line(line, &cand)) continue;
    if (addr >= cand.begin && addr < cand.end) {
      if (out != nullptr) raw_sys::raw_copy_bytes(out, &cand, sizeof(cand));
      return true;
    }
    if (cand.begin > addr) break;
  }
  return false;
}

bool cached_main_exe_path(uintptr_t probe_addr, char* out, size_t cap) noexcept {
  if (out == nullptr || cap == 0U || probe_addr == 0U) return false;
  if (g_main_exe_cache.ready.load(std::memory_order_acquire) == 0U) {
    arena::LockGuard<arena::InternalMutex> lock(g_main_exe_cache.mutex);
    if (g_main_exe_cache.ready.load(std::memory_order_relaxed) == 0U) {
      uintptr_t seed_addr = 0U;
#if defined(__linux__)
      seed_addr = static_cast<uintptr_t>(getauxval(AT_PHDR));
#endif
      if (seed_addr == 0U) seed_addr = probe_addr;
      ParsedVma vma{};
      if (seed_addr != 0U && query_covering_vma(seed_addr, &vma) && vma.path[0] == '/') {
        MainExeCache::Span collected[MainExeCache::kMaxSpans]{};
        size_t span_count = 0U;
        RawProcReader reader("/proc/self/maps");
        if (reader.valid()) {
          char line[1536];
          ParsedVma cur{};
          while (reader.next_line(line, sizeof(line))) {
            if (!parse_maps_full_line(line, &cur)) continue;
            const bool same_file =
                (vma.inode != 0ULL && cur.inode == vma.inode && cur.dev_major == vma.dev_major &&
                 cur.dev_minor == vma.dev_minor) ||
                (cur.path[0] == '/' && strcmp(cur.path, vma.path) == 0);
            if (same_file) {
              if (span_count != 0U && collected[span_count - 1U].end == cur.begin) {
                collected[span_count - 1U].end = cur.end;
              } else if (span_count < MainExeCache::kMaxSpans) {
                collected[span_count++] = {cur.begin, cur.end};
              }
            }
          }
        }
        if (span_count == 0U) {
          collected[span_count++] = {vma.begin, vma.end};
        }
        size_t n = strlen(vma.path);
        if (n >= sizeof(g_main_exe_cache.path)) n = sizeof(g_main_exe_cache.path) - 1U;
        memcpy(g_main_exe_cache.path, vma.path, n);
        g_main_exe_cache.path[n] = '\0';
        g_main_exe_cache.len = n;
        for (size_t i = 0U; i != span_count; ++i) g_main_exe_cache.spans[i] = collected[i];
        g_main_exe_cache.span_count = span_count;
        g_main_exe_cache.ready.store(1U, std::memory_order_release);
      }
    }
  }
  if (g_main_exe_cache.ready.load(std::memory_order_acquire) == 0U || g_main_exe_cache.len == 0U) {
    return false;
  }
  bool in_span = false;
  for (size_t i = 0U; i != g_main_exe_cache.span_count; ++i) {
    if (probe_addr >= g_main_exe_cache.spans[i].begin &&
        probe_addr < g_main_exe_cache.spans[i].end) {
      in_span = true;
      break;
    }
  }
  if (!in_span) return false;
  const size_t copy_len = g_main_exe_cache.len < (cap - 1U) ? g_main_exe_cache.len : (cap - 1U);
  memcpy(out, g_main_exe_cache.path, copy_len);
  out[copy_len] = '\0';
  return true;
}

void sanitize_after_fork_child() noexcept {
  g_main_exe_cache.mutex.reset_after_fork();
#if defined(__aarch64__)
  anon_bti_registry::sanitize_after_fork_child();
#endif
}

#if defined(__aarch64__) && !YUKIIHOOK_ENABLE_SIG_GUARD
bool readable_mapping_without_mte_range(uintptr_t address, uintptr_t* begin_out, uintptr_t* end_out,
                                        bool* non_mte_readable_out) noexcept {
  if (non_mte_readable_out != nullptr) *non_mte_readable_out = false;
  if (begin_out != nullptr) *begin_out = 0U;
  if (end_out != nullptr) *end_out = 0U;
  // Some user-mode emulators expose MTE in HWCAP2 but omit mt from guest smaps.
  // Absence of the flag is meaningful only after observing it on a known MTE mapping.
  static std::atomic<int> reports_mte{0};
  int support = reports_mte.load(std::memory_order_relaxed);
  if (support == 0) {
    const size_t size = raw_sys::page_size();
    void* probe = raw_sys::sys_mmap(nullptr, size, PROT_READ | PROT_WRITE | PROT_MTE,
                                    MAP_PRIVATE | MAP_ANONYMOUS, -1, 0U);
    if (probe == MAP_FAILED) return false;
    bool tagged = false;
    const bool known = query_smaps_flag(reinterpret_cast<uintptr_t>(probe), "mt", &tagged);
    (void)raw_sys::sys_munmap(probe, size);
    if (!known) return false;
    support = tagged ? 1 : -1;
    reports_mte.store(support, std::memory_order_relaxed);
  }
  if (support <= 0) return false;
  bool tagged = false;
  uintptr_t vma_begin = 0U;
  uintptr_t vma_end = 0U;
  if (!query_smaps_flag(address, "mt", &tagged, true, &vma_begin, &vma_end)) return false;
  if (begin_out != nullptr) *begin_out = vma_begin;
  if (end_out != nullptr) *end_out = vma_end;
  if (non_mte_readable_out != nullptr) *non_mte_readable_out = !tagged;
  return true;
}

bool readable_mapping_without_mte(uintptr_t address) noexcept {
  bool non_mte_readable = false;
  return readable_mapping_without_mte_range(address, nullptr, nullptr, &non_mte_readable) &&
         non_mte_readable;
}
#endif

bool ptr_in_vmas(const VmaRange* vmas, size_t count, uintptr_t addr, size_t size) noexcept {
  if (size == 0 || addr > UINTPTR_MAX - size) return false;
  const uintptr_t end = addr + size;
  for (size_t i = 0; i != count; ++i) {
    if (addr >= vmas[i].begin && end <= vmas[i].end) return true;
  }
  return false;
}

size_t vma_tail_from(const VmaRange* vmas, size_t count, uintptr_t addr) noexcept {
  for (size_t i = 0; i != count; ++i) {
    if (addr >= vmas[i].begin && addr < vmas[i].end) return static_cast<size_t>(vmas[i].end - addr);
  }
  return 0;
}

size_t gnu_hash_sym_count(const VmaRange* vmas, size_t vma_count,
                          uintptr_t gnu_hash_addr) noexcept {
  if (!ptr_in_vmas(vmas, vma_count, gnu_hash_addr, 16U)) return 0;
  uint32_t hdr[4]{};
  memcpy(hdr, reinterpret_cast<const void*>(gnu_hash_addr), sizeof(hdr));
  const uint32_t nbuckets = hdr[0];
  const uint32_t symoffset = hdr[1];
  const uint32_t bloom_size = hdr[2];
  const uint32_t bloom_shift = hdr[3];
  if (nbuckets == 0 || bloom_size == 0 || nbuckets > 524288U || bloom_size > 524288U ||
      bloom_shift >= (sizeof(uintptr_t) * 8U)) {
    return 0;
  }
  const size_t bloom_bytes = static_cast<size_t>(bloom_size) * sizeof(uintptr_t);
  const size_t buckets_bytes = static_cast<size_t>(nbuckets) * sizeof(uint32_t);
  if (gnu_hash_addr > UINTPTR_MAX - 16U - bloom_bytes) return 0;
  const uintptr_t buckets_addr = gnu_hash_addr + 16U + bloom_bytes;
  if (!ptr_in_vmas(vmas, vma_count, buckets_addr, buckets_bytes)) return 0;
  uint32_t max_sym = 0;
  for (uint32_t i = 0; i != nbuckets; ++i) {
    uint32_t bval = 0U;
    memcpy(&bval, reinterpret_cast<const void*>(buckets_addr + (static_cast<size_t>(i) * 4U)),
           sizeof(bval));
    max_sym = std::max(bval, max_sym);
  }
  if (max_sym < symoffset) return symoffset;
  const uintptr_t chains_addr = buckets_addr + buckets_bytes;
  size_t idx = static_cast<size_t>(max_sym - symoffset);
  for (size_t step = 0; step != 262144U; ++step) {
    if (idx > (SIZE_MAX - sizeof(uint32_t)) / sizeof(uint32_t)) return 0;
    const size_t chain_off = idx * sizeof(uint32_t);
    if (chains_addr > UINTPTR_MAX - chain_off) return 0;
    const uintptr_t entry_addr = chains_addr + chain_off;
    if (!ptr_in_vmas(vmas, vma_count, entry_addr, sizeof(uint32_t))) return 0;
    uint32_t chain_val = 0U;
    memcpy(&chain_val, reinterpret_cast<const void*>(entry_addr), sizeof(chain_val));
    if ((chain_val & 1U) != 0U) {
      if (idx >= SIZE_MAX - static_cast<size_t>(symoffset)) return 0;
      return static_cast<size_t>(symoffset) + idx + 1U;
    }
    ++idx;
  }
  return 0;
}

bool exec_addr_readable(uintptr_t address, size_t size) noexcept {
  if (size == 0 || address > UINTPTR_MAX - size) return false;
  ParsedVma vma{};
  if (!query_covering_vma(address, &vma)) return false;
  return (vma.prot & PROT_EXEC) != 0 && address + size <= vma.end;
}

bool read_uleb128(const VmaRange* vmas, size_t vma_count, uintptr_t* cursor,
                  uint64_t* value_out) noexcept {
  if (cursor == nullptr || value_out == nullptr) return false;
  uint64_t result = 0;
  unsigned shift = 0;
  for (unsigned step = 0; step != 10U; ++step) {
    if (!ptr_in_vmas(vmas, vma_count, *cursor, 1U)) return false;
    const uint8_t byte = *reinterpret_cast<const uint8_t*>(*cursor);
    ++(*cursor);
    if (shift < 64U) result |= static_cast<uint64_t>(byte & 0x7fU) << shift;
    if ((byte & 0x80U) == 0U) {
      *value_out = result;
      return true;
    }
    shift += 7U;
  }
  return false;
}

bool read_sleb128(const VmaRange* vmas, size_t vma_count, uintptr_t* cursor,
                  int64_t* value_out) noexcept {
  if (cursor == nullptr || value_out == nullptr) return false;
  uint64_t result = 0;
  unsigned shift = 0;
  uint8_t byte = 0;
  for (unsigned step = 0; step != 10U; ++step) {
    if (!ptr_in_vmas(vmas, vma_count, *cursor, 1U)) return false;
    byte = *reinterpret_cast<const uint8_t*>(*cursor);
    ++(*cursor);
    if (shift < 64U) result |= static_cast<uint64_t>(byte & 0x7fU) << shift;
    shift += 7U;
    if ((byte & 0x80U) == 0U) {
      if (shift < 64U && (byte & 0x40U) != 0U) result |= (~uint64_t{0}) << shift;
      *value_out = static_cast<int64_t>(result);
      return true;
    }
  }
  return false;
}

bool read_eh_encoded(const VmaRange* vmas, size_t vma_count, uintptr_t* cursor, uint8_t enc,
                     uintptr_t datarel_base, uintptr_t* value_out, bool apply_base,
                     bool zero_is_null) noexcept {
  if (cursor == nullptr || value_out == nullptr || enc == 0xffU) return false;
  const uintptr_t field_addr = *cursor;
  const uint8_t fmt = enc & 0x0fU;
  const uint8_t app = enc & 0x70U;
  int64_t sval = 0;
  uint64_t uval = 0;
  bool is_signed = false;
  switch (fmt) {
    case 0x00U: {
      if (!ptr_in_vmas(vmas, vma_count, field_addr, sizeof(uintptr_t))) return false;
      uintptr_t raw = 0;
      memcpy(&raw, reinterpret_cast<const void*>(field_addr), sizeof(raw));
      *cursor += sizeof(uintptr_t);
      uval = static_cast<uint64_t>(raw);
      break;
    }
    case 0x01U:
      if (!read_uleb128(vmas, vma_count, cursor, &uval)) return false;
      break;
    case 0x02U: {
      if (!ptr_in_vmas(vmas, vma_count, field_addr, 2U)) return false;
      uint16_t v = 0;
      memcpy(&v, reinterpret_cast<const void*>(field_addr), sizeof(v));
      *cursor += 2U;
      uval = v;
      break;
    }
    case 0x03U: {
      if (!ptr_in_vmas(vmas, vma_count, field_addr, 4U)) return false;
      uint32_t v = 0;
      memcpy(&v, reinterpret_cast<const void*>(field_addr), sizeof(v));
      *cursor += 4U;
      uval = v;
      break;
    }
    case 0x04U: {
      if (!ptr_in_vmas(vmas, vma_count, field_addr, 8U)) return false;
      uint64_t v = 0;
      memcpy(&v, reinterpret_cast<const void*>(field_addr), sizeof(v));
      *cursor += 8U;
      uval = v;
      break;
    }
    case 0x09U:
      if (!read_sleb128(vmas, vma_count, cursor, &sval)) return false;
      is_signed = true;
      break;
    case 0x0aU: {
      if (!ptr_in_vmas(vmas, vma_count, field_addr, 2U)) return false;
      int16_t v = 0;
      memcpy(&v, reinterpret_cast<const void*>(field_addr), sizeof(v));
      *cursor += 2U;
      sval = v;
      is_signed = true;
      break;
    }
    case 0x0bU: {
      if (!ptr_in_vmas(vmas, vma_count, field_addr, 4U)) return false;
      int32_t v = 0;
      memcpy(&v, reinterpret_cast<const void*>(field_addr), sizeof(v));
      *cursor += 4U;
      sval = v;
      is_signed = true;
      break;
    }
    case 0x0cU: {
      if (!ptr_in_vmas(vmas, vma_count, field_addr, 8U)) return false;
      int64_t v = 0;
      memcpy(&v, reinterpret_cast<const void*>(field_addr), sizeof(v));
      *cursor += 8U;
      sval = v;
      is_signed = true;
      break;
    }
    default:
      return false;
  }

  const bool raw_is_zero = is_signed ? (sval == 0) : (uval == 0ULL);
  if (!apply_base) {
    *value_out = is_signed ? static_cast<uintptr_t>(static_cast<uint64_t>(sval))
                           : static_cast<uintptr_t>(uval);
    return true;
  }
  if (zero_is_null && raw_is_zero) {
    *value_out = 0U;
    return true;
  }

  uintptr_t base = 0;
  if (app == 0x10U)
    base = field_addr;
  else if (app == 0x30U)
    base = datarel_base;
  else if (app != 0x00U)
    return false;

  uintptr_t resolved = 0;
  if (is_signed) {
    if (sval >= 0) {
      const uint64_t mag = static_cast<uint64_t>(sval);
      if (mag > UINTPTR_MAX - base) return false;
      resolved = base + static_cast<uintptr_t>(mag);
    } else {
      const uint64_t mag = static_cast<uint64_t>(-(sval + 1)) + 1ULL;
      if (mag > base) return false;
      resolved = base - static_cast<uintptr_t>(mag);
    }
  } else {
    if (uval > UINTPTR_MAX - base) return false;
    resolved = base + static_cast<uintptr_t>(uval);
  }

  if (apply_base && (enc & 0x80U) != 0U) {
    if (!ptr_in_vmas(vmas, vma_count, resolved, sizeof(uintptr_t))) return false;
    uintptr_t deref = 0;
    memcpy(&deref, reinterpret_cast<const void*>(resolved), sizeof(deref));
    resolved = deref;
  }
  *value_out = resolved;
  return true;
}

void parse_fde_bounds(const VmaRange* vmas, size_t vma_count, uintptr_t fde_addr,
                      uintptr_t hdr_addr, uintptr_t target_addr, size_t* exact_size,
                      size_t* next_gap, bool* has_lsda_out, uintptr_t* containing_start_out,
                      size_t entry_prefix_bytes, bool* matched_out) noexcept {
  if (matched_out != nullptr) *matched_out = false;
  if (!ptr_in_vmas(vmas, vma_count, fde_addr, 8U)) return;
  uint32_t fde_len = 0;
  int32_t cie_ptr = 0;
  memcpy(&fde_len, reinterpret_cast<const void*>(fde_addr), sizeof(fde_len));
  memcpy(&cie_ptr, reinterpret_cast<const void*>(fde_addr + 4U), sizeof(cie_ptr));
  if (fde_len == 0U || fde_len == 0xffffffffU || cie_ptr == 0) return;
  uintptr_t cie_addr = 0U;
  if (cie_ptr > 0) {
    const uintptr_t mag = static_cast<uintptr_t>(cie_ptr);
    if (mag > fde_addr + 4U) return;
    cie_addr = (fde_addr + 4U) - mag;
  } else {
    const uintptr_t mag = static_cast<uintptr_t>(-static_cast<int64_t>(cie_ptr));
    if (mag > UINTPTR_MAX - (fde_addr + 4U)) return;
    cie_addr = (fde_addr + 4U) + mag;
  }
  if (!ptr_in_vmas(vmas, vma_count, cie_addr, 9U)) return;
  uint32_t cie_len = 0;
  uint32_t cie_id = 0;
  memcpy(&cie_len, reinterpret_cast<const void*>(cie_addr), sizeof(cie_len));
  memcpy(&cie_id, reinterpret_cast<const void*>(cie_addr + 4U), sizeof(cie_id));
  if (cie_len < 5U || cie_len == 0xffffffffU || cie_id != 0U) return;
  const uint8_t version = *reinterpret_cast<const uint8_t*>(cie_addr + 8U);
  if (version != 1U && version != 3U && version != 4U) return;

  uintptr_t cur = cie_addr + 9U;
  char aug[16]{};
  size_t aug_len = 0;
  for (;;) {
    if (!ptr_in_vmas(vmas, vma_count, cur, 1U)) return;
    const char ch = *reinterpret_cast<const char*>(cur++);
    if (ch == '\0') break;
    if (aug_len + 1U < sizeof(aug)) aug[aug_len++] = ch;
    if (aug_len > 14U) return;
  }

  uint8_t fde_enc = 0x00U;
  bool cie_has_lsda = false;
  uint8_t lsda_enc = 0xffU;
  if (aug[0] == 'z') {
    if (version == 4U) {
      if (!ptr_in_vmas(vmas, vma_count, cur, 2U)) return;
      cur += 2U;
    }
    uint64_t code_align = 0;
    int64_t data_align = 0;
    uint64_t ret_reg = 0;
    uint64_t aug_data_len = 0;
    if (!read_uleb128(vmas, vma_count, &cur, &code_align) ||
        !read_sleb128(vmas, vma_count, &cur, &data_align)) {
      return;
    }
    if (version == 1U) {
      if (!ptr_in_vmas(vmas, vma_count, cur, 1U)) return;
      ++cur;
    } else if (!read_uleb128(vmas, vma_count, &cur, &ret_reg)) {
      return;
    }
    if (!read_uleb128(vmas, vma_count, &cur, &aug_data_len)) return;
    if (aug_data_len > 64U ||
        (aug_data_len != 0U &&
         !ptr_in_vmas(vmas, vma_count, cur, static_cast<size_t>(aug_data_len)))) {
      return;
    }
    const uintptr_t aug_end = cur + static_cast<uintptr_t>(aug_data_len);
    for (size_t i = 1U; i < aug_len && cur < aug_end; ++i) {
      if (aug[i] == 'R') {
        if (!ptr_in_vmas(vmas, vma_count, cur, 1U)) return;
        fde_enc = *reinterpret_cast<const uint8_t*>(cur++);
      } else if (aug[i] == 'L') {
        if (!ptr_in_vmas(vmas, vma_count, cur, 1U)) return;
        lsda_enc = *reinterpret_cast<const uint8_t*>(cur++);
        cie_has_lsda = true;
      } else if (aug[i] == 'P') {
        if (!ptr_in_vmas(vmas, vma_count, cur, 1U)) return;
        const uint8_t penc = *reinterpret_cast<const uint8_t*>(cur++);
        uintptr_t dummy = 0;
        if (!read_eh_encoded(vmas, vma_count, &cur, penc, hdr_addr, &dummy, false, true)) return;
      } else if (aug[i] == 'S' || aug[i] == 'B' || aug[i] == 'G') {
      } else {
        break;
      }
    }
  }

  uintptr_t fde_cur = fde_addr + 8U;
  uintptr_t pc_begin = 0;
  uintptr_t pc_range = 0;
  if (!read_eh_encoded(vmas, vma_count, &fde_cur, fde_enc, hdr_addr, &pc_begin, true) ||
      !read_eh_encoded(vmas, vma_count, &fde_cur, static_cast<uint8_t>(fde_enc & 0x0fU), hdr_addr,
                       &pc_range, false)) {
    return;
  }
  uintptr_t lsda_ptr = 0;
  if (aug[0] == 'z') {
    uint64_t fde_aug_len = 0;
    if (read_uleb128(vmas, vma_count, &fde_cur, &fde_aug_len) && fde_aug_len > 0U &&
        fde_aug_len <= 64U && cie_has_lsda && lsda_enc != 0xffU) {
      uintptr_t lsda_cur = fde_cur;
      (void)read_eh_encoded(vmas, vma_count, &lsda_cur, lsda_enc, hdr_addr, &lsda_ptr, true, true);
    }
  }
  pc_begin &= ~uintptr_t{1};
  if (pc_range == 0U || pc_begin > UINTPTR_MAX - pc_range) return;
  if (entry_prefix_bytes != 0U) {
    if (target_addr > UINTPTR_MAX - entry_prefix_bytes ||
        pc_begin != target_addr + entry_prefix_bytes ||
        static_cast<size_t>(pc_range) > SIZE_MAX - entry_prefix_bytes) {
      return;
    }
    const size_t sz = entry_prefix_bytes + static_cast<size_t>(pc_range);
    *exact_size = *exact_size == 0 ? sz : std::min(sz, *exact_size);
    if (has_lsda_out != nullptr && lsda_ptr != 0U) *has_lsda_out = true;
    if (matched_out != nullptr) *matched_out = true;
    return;
  }
  if (pc_begin == target_addr) {
    const size_t sz = static_cast<size_t>(pc_range);
    *exact_size = *exact_size == 0 ? sz : std::min(sz, *exact_size);
    if (has_lsda_out != nullptr && lsda_ptr != 0U) *has_lsda_out = true;
    if (matched_out != nullptr) *matched_out = true;
  } else if (pc_begin < target_addr && target_addr < pc_begin + pc_range) {
    const size_t rem = static_cast<size_t>((pc_begin + pc_range) - target_addr);
    *next_gap = std::min(rem, *next_gap);
    if (has_lsda_out != nullptr && lsda_ptr != 0U) *has_lsda_out = true;
    if (containing_start_out != nullptr && pc_begin > *containing_start_out) {
      *containing_start_out = pc_begin;
    }
    if (matched_out != nullptr) *matched_out = true;
  }
}

bool are_dyn_ptrs_relocated(const VmaRange* vmas, size_t vma_count, uintptr_t load_bias,
                            const ElfW(Phdr) * phdrs, size_t phnum, uintptr_t raw_symtab,
                            uintptr_t raw_strtab, uintptr_t raw_hash,
                            uintptr_t raw_gnu_hash) noexcept {
#if defined(__ANDROID__)
  (void)vmas;
  (void)vma_count;
  (void)load_bias;
  (void)phdrs;
  (void)phnum;
  (void)raw_symtab;
  (void)raw_strtab;
  (void)raw_hash;
  (void)raw_gnu_hash;
  return false;
#else
  if (load_bias == 0U) return true;
  uintptr_t min_vaddr = UINTPTR_MAX;
  uintptr_t max_vaddr = 0U;
  for (size_t i = 0U; i != phnum; ++i) {
    if (phdrs[i].p_type != PT_LOAD || phdrs[i].p_memsz == 0U) continue;
    const uintptr_t pv = static_cast<uintptr_t>(phdrs[i].p_vaddr);
    const uintptr_t pe = pv <= UINTPTR_MAX - static_cast<size_t>(phdrs[i].p_memsz)
                             ? (pv + static_cast<size_t>(phdrs[i].p_memsz))
                             : UINTPTR_MAX;
    if (pv < min_vaddr) min_vaddr = pv;
    if (pe > max_vaddr) max_vaddr = pe;
  }
  if (min_vaddr == UINTPTR_MAX) min_vaddr = 0U;
  uintptr_t min_ptr = UINTPTR_MAX;
  uintptr_t max_ptr = 0U;
  for (uintptr_t p : {raw_symtab, raw_strtab, raw_hash, raw_gnu_hash}) {
    if (p == 0U) continue;
    if (p < min_ptr) min_ptr = p;
    if (p > max_ptr) max_ptr = p;
  }
  if (min_ptr == UINTPTR_MAX) return false;
  const uintptr_t reloc_lo = load_bias + min_vaddr;
  const uintptr_t reloc_hi = load_bias + max_vaddr;
  const bool raw_in_load = (reloc_lo < reloc_hi) && min_ptr >= reloc_lo && max_ptr < reloc_hi &&
                           ptr_in_vmas(vmas, vma_count, raw_symtab, sizeof(ElfW(Sym)));
  const bool biased_in_load =
      min_ptr >= min_vaddr && max_ptr < max_vaddr &&
      ptr_in_vmas(vmas, vma_count, load_bias + raw_symtab, sizeof(ElfW(Sym)));
  if (raw_in_load && !biased_in_load) return true;
  if (!raw_in_load && biased_in_load) return false;
  if (raw_in_load && biased_in_load) {
    const bool raw_valid = valid_dynsym0_and_strtab0(vmas, vma_count, raw_symtab, raw_strtab);
    const bool biased_valid = valid_dynsym0_and_strtab0(
        vmas, vma_count, load_bias + raw_symtab, raw_strtab != 0U ? (load_bias + raw_strtab) : 0U);
    if (raw_valid != biased_valid) return raw_valid;
  }
  return raw_in_load;
#endif
}

size_t bound_hashless_dynsym_count(const VmaRange* vmas, size_t vma_count, size_t dyn_count,
                                   bool dyn_relocated, uintptr_t load_bias, uintptr_t dyn_addr,
                                   uintptr_t symtab_addr, size_t syment, size_t str_limit,
                                   size_t max_vma_syms) noexcept {
  if (syment == 0U || max_vma_syms == 0U || dyn_addr == 0U) return 0U;
  uintptr_t next_sec = UINTPTR_MAX;
  if (dyn_addr > symtab_addr) next_sec = dyn_addr;
  auto consider_ptr = [&](uintptr_t raw, bool may_be_unrelocated) noexcept {
    if (raw == 0U) return;
    uintptr_t addr = dyn_relocated ? raw : (load_bias + raw);
    if (dyn_relocated && may_be_unrelocated && load_bias != 0U &&
        !ptr_in_vmas(vmas, vma_count, raw, 4U) &&
        ptr_in_vmas(vmas, vma_count, load_bias + raw, 4U)) {
      addr = load_bias + raw;
    }
    if (addr > symtab_addr && addr < next_sec) next_sec = addr;
  };
  for (size_t i = 0U; i != dyn_count; ++i) {
    const auto d = read_unaligned<ElfW(Dyn)>(dyn_addr + (i * sizeof(ElfW(Dyn))));
    if (d.d_tag == DT_NULL) break;
    switch (d.d_tag) {
      case DT_VERDEF:
      case DT_VERNEED:
        consider_ptr(static_cast<uintptr_t>(d.d_un.d_ptr), true);
        break;
      case DT_STRTAB:
      case DT_HASH:
      case DT_GNU_HASH:
      case DT_VERSYM:
      case DT_REL:
      case DT_RELA:
      case DT_JMPREL:
      case DT_INIT_ARRAY:
      case DT_FINI_ARRAY:
      case DT_PREINIT_ARRAY:
#ifdef DT_RELR
      case DT_RELR:
#endif
#ifdef DT_ANDROID_REL
      case DT_ANDROID_REL:
      case DT_ANDROID_RELA:
#endif
        consider_ptr(static_cast<uintptr_t>(d.d_un.d_ptr), false);
        break;
      default:
        break;
    }
  }
  size_t limit = max_vma_syms;
  if (next_sec != UINTPTR_MAX) {
    limit = std::min(limit, static_cast<size_t>((next_sec - symtab_addr) / syment));
  } else {
    limit = std::min<size_t>(limit, 65536U);
  }
  if (str_limit != 0U && syment == sizeof(ElfW(Sym))) {
    size_t bad_run = 0U;
    for (size_t idx = 1U; idx < limit; ++idx) {
      const auto s = read_unaligned<ElfW(Sym)>(symtab_addr + (idx * sizeof(ElfW(Sym))));
      const uint8_t st_type = ELF32_ST_TYPE(s.st_info);
      const uint8_t st_bind = ELF32_ST_BIND(s.st_info);
      const bool plausible = s.st_name < str_limit && st_type <= 15U && st_bind <= 15U;
      if (!plausible) {
        if (++bad_run >= 8U) {
          return idx + 1U - bad_run;
        }
      } else {
        bad_run = 0U;
      }
    }
  }
  return limit;
}

#if defined(__aarch64__)
bool parse_phdrs_bti_property(uintptr_t load_bias, const ElfW(Phdr) * phdrs, size_t phnum,
                              const VmaRange* vmas, size_t vma_count, bool* has_bti_out) noexcept {
  if (phdrs == nullptr || phnum == 0U || phnum > 64U || has_bti_out == nullptr) return false;
  *has_bti_out = false;
  const ElfW(Phdr)* prop_ph = nullptr;
  for (size_t i = 0U; i != phnum; ++i) {
    if (phdrs[i].p_type == PT_GNU_PROPERTY) {
      prop_ph = &phdrs[i];
      break;
    }
  }
  if (prop_ph == nullptr || prop_ph->p_memsz < 16U) {
    return true;
  }
  const uintptr_t note_addr = load_bias + static_cast<uintptr_t>(prop_ph->p_vaddr);
  const size_t note_len = static_cast<size_t>(prop_ph->p_memsz);
  if (note_len > 4096U || !ptr_in_vmas(vmas, vma_count, note_addr, note_len)) return false;
  const size_t note_align = (prop_ph->p_align >= 8U) ? 8U : 4U;
  const size_t align_mask = note_align - 1U;
  size_t off = 0U;
  while (off + 16U <= note_len) {
    uint32_t namesz = 0U;
    uint32_t descsz = 0U;
    uint32_t ntype = 0U;
    memcpy(&namesz, reinterpret_cast<const void*>(note_addr + off), 4U);
    memcpy(&descsz, reinterpret_cast<const void*>(note_addr + off + 4U), 4U);
    memcpy(&ntype, reinterpret_cast<const void*>(note_addr + off + 8U), 4U);
    if (namesz > note_len - off - 12U) break;
    const size_t desc_rel = (12U + static_cast<size_t>(namesz) + align_mask) & ~align_mask;
    if (desc_rel > note_len - off || descsz > note_len - off - desc_rel) break;
    if (ntype == 5U && namesz == 4U &&
        memcmp(reinterpret_cast<const void*>(note_addr + off + 12U), "GNU", 4U) == 0) {
      const uintptr_t desc_base = note_addr + off + desc_rel;
      size_t poff = 0U;
      while (poff + 8U <= descsz) {
        uint32_t pr_type = 0U;
        uint32_t pr_datasz = 0U;
        memcpy(&pr_type, reinterpret_cast<const void*>(desc_base + poff), 4U);
        memcpy(&pr_datasz, reinterpret_cast<const void*>(desc_base + poff + 4U), 4U);
        if (pr_datasz > descsz - poff - 8U) break;
        if (pr_type == 0xc0000000U && pr_datasz >= 4U) {
          uint32_t feat = 0U;
          memcpy(&feat, reinterpret_cast<const void*>(desc_base + poff + 8U), 4U);
          *has_bti_out = (feat & 1U) != 0U;
          return true;
        }
        const size_t step = (static_cast<size_t>(pr_datasz) + 7U) & ~size_t{7U};
        if (step > descsz - poff - 8U) break;
        poff += 8U + step;
      }
    }
    const size_t next_rel = (desc_rel + static_cast<size_t>(descsz) + align_mask) & ~align_mask;
    if (next_rel == 0U || next_rel > note_len - off) break;
    off += next_rel;
  }
  return true;
}
#endif

}  // namespace bounds_detail

bool within_page(uintptr_t address, size_t size) noexcept {
  const uintptr_t page_size = raw_sys::page_size();
  return size != 0 && address <= UINTPTR_MAX - size && address % page_size + size <= page_size;
}

bool page_range_executable(uintptr_t address, size_t size) noexcept {
  if (size == 0 || address > UINTPTR_MAX - size) return false;
  const uintptr_t page_size = raw_sys::page_size();
  if (page_size == 0) return false;
  const uintptr_t first_page = address - (address % page_size);
  const uintptr_t last_byte = address + size - 1U;
  const uintptr_t last_page = last_byte - (last_byte % page_size);
  if (last_page != first_page && last_page != first_page + page_size) return false;

  bounds_detail::ParsedVma vma0{};
  if (bounds_detail::query_covering_vma(address, &vma0)) {
    if ((vma0.prot & PROT_EXEC) == 0) return false;
    if (address + size <= vma0.end) return true;
    bounds_detail::ParsedVma vma1{};
    return bounds_detail::query_covering_vma(vma0.end, &vma1) && vma1.begin == vma0.end &&
           (vma1.prot & PROT_EXEC) != 0 && address + size <= vma1.end;
  }
  return false;
}

bool hook_ranges_overlap(uintptr_t first, size_t first_size, uintptr_t second,
                         size_t second_size) noexcept {
  if (first_size == 0 || second_size == 0 || first > UINTPTR_MAX - first_size ||
      second > UINTPTR_MAX - second_size) {
    return true;
  }
  return first < second + second_size && second < first + first_size;
}

bool single_threaded_process() noexcept {
#if defined(__linux__) && (defined(__arm__) || defined(__aarch64__) || defined(__x86_64__))
  const int fd = raw_sys::sys_openat_ro("/proc/self/task", O_DIRECTORY);
  if (fd < 0) return false;
  unsigned count = 0;
  bool complete = false;
  for (;;) {
    alignas(uint64_t) uint8_t entries[1024]{};
    const long length = raw_sys::sys_getdents64(fd, entries, sizeof(entries));
    if (length == 0) {
      complete = true;
      break;
    }
    if (length < 0 || static_cast<size_t>(length) > sizeof(entries)) break;
    size_t offset = 0;
    bool valid = true;
    while (offset < static_cast<size_t>(length)) {
      if (static_cast<size_t>(length) - offset < 20U) {
        valid = false;
        break;
      }
      const size_t record = entries[offset + 16U] | (size_t{entries[offset + 17U]} << 8U);
      if (record < 20U || record > static_cast<size_t>(length) - offset) {
        valid = false;
        break;
      }
      const uint8_t initial = entries[offset + 19U];
      if (initial >= '0' && initial <= '9') ++count;
      offset += record;
    }
    if (!valid || count > 1U) break;
  }
  (void)raw_sys::sys_close(fd);
  return complete && count == 1U;
#else
  DIR* tasks = opendir("/proc/self/task");
  if (tasks == nullptr) return false;
  unsigned int count = 0;
  while (const dirent* entry = readdir(tasks)) {
    if (entry->d_name[0] >= '0' && entry->d_name[0] <= '9' && ++count > 1) break;
  }
  closedir(tasks);
  return count == 1;
#endif
}

bool is_special_mapping_path(const char* path) noexcept {
  if (path == nullptr) return false;
  return strcmp(path, "[vdso]") == 0 || strcmp(path, "[vdso32]") == 0 ||
         strcmp(path, "[vvar]") == 0 || strcmp(path, "[vvar_vclock]") == 0 ||
         strcmp(path, "[vectors]") == 0 || strcmp(path, "[sigpage]") == 0 ||
         strcmp(path, "[uprobes]") == 0 || strcmp(path, "[vsyscall]") == 0;
}

void query_target_bounds(uintptr_t target_addr, TargetBounds* out, bool allow_blocking) noexcept {
  if (out == nullptr) return;
  *out = TargetBounds{};

  bounds_detail::ParsedVma target_vma{};
  if (!bounds_detail::query_covering_vma(target_addr, &target_vma) ||
      (target_vma.prot & (PROT_READ | PROT_EXEC)) == 0) {
    return;
  }

  out->have_vma = true;
  out->vma_remaining = static_cast<size_t>(target_vma.end - target_addr);
  out->is_special_mapping = is_special_mapping_path(target_vma.path);
  bool post_bti_fde_candidate = false;
#if defined(__aarch64__)
  if ((target_addr & 3U) == 0U && out->vma_remaining >= 8U) {
    uint32_t entry_words[2]{};
    bool have_words = false;
    if ((target_vma.prot & PROT_READ) != 0) {
      have_words = sig_guard::safe_read_bytes(target_addr, entry_words, sizeof(entry_words));
    } else if (allow_blocking && !target_vma.is_deleted && target_vma.path[0] == '/') {
      const uint64_t delta = static_cast<uint64_t>(target_addr - target_vma.begin);
      if (target_vma.offset <= UINT64_MAX - delta) {
        const uint64_t file_off = target_vma.offset + delta;
        if (file_off <= static_cast<uint64_t>(INT64_MAX)) {
          const int fd = raw_sys::sys_openat_ro(target_vma.path);
          if (fd >= 0) {
            if (bounds_detail::verify_fd_matches_vma(fd, target_vma)) {
              have_words =
                  raw_sys::sys_pread64_exact(fd, entry_words, sizeof(entry_words), file_off);
            }
            (void)raw_sys::sys_close(fd);
          }
        }
      }
    }
    if (have_words && bounds_detail::is_a64_bti_landing_word(entry_words[0]) &&
        !bounds_detail::is_a64_bti_landing_word(entry_words[1])) {
      post_bti_fde_candidate = true;
    }
  }
#endif
  size_t exact_size = 0;
  size_t next_gap = SIZE_MAX;
  uintptr_t containing_start = 0U;

  yukiihook_c_image_view prov_view{};
  if (allow_blocking && image_provider_detail::find_by_address(target_addr, &prov_view)) {
    out->provider_instance_token = prov_view.instance_token;
    out->provider_namespace_id = prov_view.namespace_id;
    if (prov_view.program_headers != nullptr && prov_view.program_header_count > 0U &&
        prov_view.program_header_count <= 64U) {
      constexpr size_t kMaxSegVmas = 16U;
      bounds_detail::VmaRange seg_vmas[kMaxSegVmas]{};
      size_t seg_count = 0U;
      (void)sig_guard::guarded_run([&]() noexcept {
        const auto* phdrs = static_cast<const ElfW(Phdr)*>(prov_view.program_headers);
        for (size_t i = 0; i != prov_view.program_header_count && seg_count < kMaxSegVmas; ++i) {
          if (phdrs[i].p_type != PT_LOAD || (phdrs[i].p_flags & PF_R) == 0U ||
              phdrs[i].p_memsz == 0U) {
            continue;
          }
          const uintptr_t b = prov_view.load_bias + static_cast<uintptr_t>(phdrs[i].p_vaddr);
          if (b == 0U || phdrs[i].p_memsz > UINTPTR_MAX - b) continue;
          const uintptr_t e = b + static_cast<uintptr_t>(phdrs[i].p_memsz);
          if (b < e) seg_vmas[seg_count++] = {b, e};
        }
        bounds_detail::scan_loaded_phdrs(
            seg_vmas, seg_count, prov_view.load_bias, prov_view.mapping_start, phdrs,
            prov_view.program_header_count, target_addr, &exact_size, &next_gap,
            &out->is_variant_pcs, &out->has_lsda, &containing_start, post_bti_fde_candidate);
      });
    }
  }

  uintptr_t elf_base = 0;
  uint64_t elf_file_offset = 0ULL;

  if (target_vma.inode != 0ULL) {
    constexpr uint8_t kWantClass = sizeof(void*) == 8 ? ELFCLASS64 : ELFCLASS32;
    uintptr_t best_base = 0U;
    uint64_t best_off = 0ULL;
    uintptr_t best_bias = 0U;
    const ElfW(Phdr)* best_phdrs = nullptr;
    uint16_t best_phnum = 0U;

    bounds_detail::RawProcReader reader("/proc/self/maps");
    if (reader.valid()) {
      char line[1536];
      bounds_detail::ParsedVma cur{};
      while (reader.next_line(line, sizeof(line))) {
        if (!bounds_detail::parse_maps_full_line(line, &cur)) continue;
        if (cur.begin > target_addr) break;
        if ((cur.prot & PROT_READ) == 0 || cur.offset > target_vma.offset) continue;
        if (cur.inode != target_vma.inode || cur.dev_major != target_vma.dev_major ||
            cur.dev_minor != target_vma.dev_minor) {
          continue;
        }
        if (cur.end - cur.begin < sizeof(ElfW(Ehdr))) continue;
        (void)sig_guard::guarded_run([&]() noexcept {
          const auto* eh = reinterpret_cast<const ElfW(Ehdr)*>(cur.begin);
          if (memcmp(eh->e_ident, ELFMAG, SELFMAG) != 0 || eh->e_ident[EI_CLASS] != kWantClass ||
              eh->e_phentsize != sizeof(ElfW(Phdr)) || eh->e_phnum == 0U || eh->e_phnum > 64U) {
            return;
          }
          const uint64_t avail = static_cast<uint64_t>(cur.end - cur.begin);
          const uint64_t ph_bytes = static_cast<uint64_t>(eh->e_phnum) * sizeof(ElfW(Phdr));
          if (static_cast<uint64_t>(eh->e_phoff) > avail ||
              ph_bytes > avail - static_cast<uint64_t>(eh->e_phoff)) {
            return;
          }
          const auto* phdrs =
              reinterpret_cast<const ElfW(Phdr)*>(cur.begin + static_cast<uintptr_t>(eh->e_phoff));
          uintptr_t min_vaddr = UINTPTR_MAX;
          for (unsigned i = 0U; i != eh->e_phnum; ++i) {
            if (phdrs[i].p_type == PT_LOAD && phdrs[i].p_vaddr < min_vaddr) {
              min_vaddr = static_cast<uintptr_t>(phdrs[i].p_vaddr);
            }
          }
          if (min_vaddr == UINTPTR_MAX) return;
          const uintptr_t ps_mask = static_cast<uintptr_t>(raw_sys::page_size() - 1U);
          const uintptr_t aligned_min = min_vaddr & ~ps_mask;
          const uintptr_t load_bias = cur.begin - aligned_min;
          bool covers_target = false;
          for (unsigned i = 0U; i != eh->e_phnum; ++i) {
            if (phdrs[i].p_type != PT_LOAD || phdrs[i].p_memsz == 0U) continue;
            const uintptr_t seg_b = load_bias + static_cast<uintptr_t>(phdrs[i].p_vaddr);
            if (seg_b == 0U || phdrs[i].p_memsz > UINTPTR_MAX - seg_b) continue;
            const uintptr_t seg_e = seg_b + static_cast<uintptr_t>(phdrs[i].p_memsz);
            if (seg_b < seg_e && target_addr >= seg_b && target_addr < seg_e) {
              covers_target = true;
              break;
            }
          }
          if (covers_target && cur.begin >= best_base) {
            best_base = cur.begin;
            best_off = cur.offset;
            best_bias = load_bias;
            best_phdrs = phdrs;
            best_phnum = eh->e_phnum;
          }
        });
      }
    }

    if (best_base != 0U && best_phdrs != nullptr) {
      elf_base = best_base;
      elf_file_offset = best_off;
      if (exact_size == 0U) {
        constexpr size_t kMaxSegVmas = 32U;
        bounds_detail::VmaRange seg_vmas[kMaxSegVmas]{};
        size_t seg_count = 0U;
        (void)sig_guard::guarded_run([&]() noexcept {
          for (unsigned i = 0U; i != best_phnum && seg_count < kMaxSegVmas; ++i) {
            if (best_phdrs[i].p_type != PT_LOAD || (best_phdrs[i].p_flags & PF_R) == 0U ||
                best_phdrs[i].p_memsz == 0U) {
              continue;
            }
            const uintptr_t b = best_bias + static_cast<uintptr_t>(best_phdrs[i].p_vaddr);
            if (b == 0U || best_phdrs[i].p_memsz > UINTPTR_MAX - b) continue;
            const uintptr_t e = b + static_cast<uintptr_t>(best_phdrs[i].p_memsz);
            if (b < e) seg_vmas[seg_count++] = {b, e};
          }
          bounds_detail::scan_loaded_phdrs(seg_vmas, seg_count, best_bias, best_base, best_phdrs,
                                           best_phnum, target_addr, &exact_size, &next_gap,
                                           &out->is_variant_pcs, &out->has_lsda, &containing_start,
                                           post_bti_fde_candidate);
        });
      }
    }
  }

  if (allow_blocking && !target_vma.is_deleted && target_vma.path[0] == '/') {
    bounds_detail::scan_file_symtab(target_vma, elf_base, elf_file_offset, target_addr, &exact_size,
                                    &next_gap, &out->is_variant_pcs, &containing_start);
  }

  size_t bound = out->vma_remaining;
  if (exact_size != 0U) {
    bound = std::min(exact_size, bound);
    bound = std::min(next_gap, bound);
    out->symbol_size = bound;
    out->symbol_start = target_addr;
    out->have_symbol_size = true;
    out->have_exact_symbol_size = true;
    out->have_symbol_start = true;
  } else if (next_gap != SIZE_MAX) {
    out->symbol_size = std::min(next_gap, bound);
    out->have_symbol_size = true;
    out->have_exact_symbol_size = false;
    if (containing_start != 0U) {
      out->symbol_start = containing_start;
      out->have_symbol_start = true;
    }
  } else if (containing_start != 0U) {
    out->symbol_start = containing_start;
    out->have_symbol_start = true;
  }
}

bool discard_cow_patch_pages_builtin(uintptr_t address, const void* patched, const void* saved,
                                     size_t patch_size, bool* indeterminate_out) noexcept {
  if (indeterminate_out != nullptr) *indeterminate_out = false;
  if (!single_threaded_process() || !within_page(address, patch_size) ||
      !page_range_executable(address, patch_size) || patched == nullptr || saved == nullptr ||
      !sig_guard::safe_bytes_equal(address, patched, patch_size)) {
    return false;
  }
  const size_t page_size = raw_sys::page_size();
  const uintptr_t first_page = address - (address % page_size);
  bounds_detail::ParsedVma vma{};
  if (!bounds_detail::query_covering_vma(first_page, &vma) || vma.end - first_page < page_size ||
      (vma.prot & PROT_READ) == 0 || !vma.is_private || vma.is_deleted || vma.path[0] != '/') {
    return false;
  }

  const uint64_t delta = static_cast<uint64_t>(first_page - vma.begin);
  if (vma.offset > UINT64_MAX - delta) return false;
  const uint64_t file_offset_u64 = vma.offset + delta;
  if (file_offset_u64 > static_cast<uint64_t>(INT64_MAX)) return false;

  const int fd = raw_sys::sys_openat_ro(vma.path);
  if (fd < 0) return false;
  uint64_t file_size_u64 = 0;
  if (!bounds_detail::verify_fd_matches_vma(fd, vma) ||
      !raw_sys::sys_regular_file_size(fd, &file_size_u64) || file_offset_u64 >= file_size_u64) {
    (void)raw_sys::sys_close(fd);
    return false;
  }
  const uint64_t remaining_file = file_size_u64 - file_offset_u64;
  const size_t expected_read =
      remaining_file < page_size ? static_cast<size_t>(remaining_file) : page_size;
  if (expected_read < (address - first_page) + patch_size) {
    (void)raw_sys::sys_close(fd);
    return false;
  }
  void* scratch = raw_sys::sys_mmap(nullptr, page_size * 2U, PROT_READ | PROT_WRITE,
                                    MAP_PRIVATE | MAP_ANONYMOUS, -1, 0U);
  if (scratch == MAP_FAILED) {
    (void)raw_sys::sys_close(fd);
    return false;
  }
  auto* image = static_cast<uint8_t*>(scratch);
  auto* backing = image + page_size;
  memset(backing, 0, page_size);
  const bool copied = sig_guard::safe_read_bytes(first_page, image, page_size);
  if (copied) memcpy(image + (address - first_page), saved, patch_size);
  const bool file_read = raw_sys::sys_pread64_exact(fd, backing, expected_read, file_offset_u64);
  const bool unchanged = copied && file_read && memcmp(image, backing, page_size) == 0;
  (void)raw_sys::sys_munmap(scratch, page_size * 2U);
  (void)raw_sys::sys_close(fd);
  if (!unchanged) return false;
  if (!raw_sys::sys_madvise(reinterpret_cast<void*>(first_page), page_size, MADV_DONTNEED))
    return false;
  if (!sig_guard::safe_bytes_equal(address, saved, patch_size)) {
    if (indeterminate_out != nullptr) *indeterminate_out = true;
    return false;
  }
  return true;
}

#if defined(__aarch64__)
int trampoline_protection() noexcept {
  return PROT_READ | PROT_EXEC | ((getauxval(AT_HWCAP2) & HWCAP2_BTI) != 0 ? PROT_BTI : 0);
}

bool target_page_is_bti_guarded(uintptr_t target) noexcept {
  if ((getauxval(AT_HWCAP2) & HWCAP2_BTI) == 0) return false;
  bool guarded = false;
  if (bounds_detail::query_smaps_flag(target, "bt", &guarded)) return guarded;
  if (bounds_detail::query_page_bti_from_elf_fallback(target, &guarded)) return guarded;
  return true;
}

bool page_preserve_prot_bti(uintptr_t target, bool allow_provider) noexcept {
  if ((getauxval(AT_HWCAP2) & HWCAP2_BTI) == 0) return false;
  bool guarded = false;
  if (bounds_detail::query_smaps_flag(target, "bt", &guarded)) return guarded;
  if (bounds_detail::query_page_bti_from_elf_fallback(target, &guarded, allow_provider)) {
    return guarded;
  }
  if (anon_bti_registry::contains(target)) return true;
  return false;
}
#endif

void set_gcs_override_for_test(int state) noexcept {
  bounds_detail::g_gcs_test_override.store(state, std::memory_order_release);
}

void set_pauth_lr_override_for_test(int state) noexcept {
  bounds_detail::g_pauth_lr_test_override.store(state, std::memory_order_release);
}

bool process_pauth_lr_enabled() noexcept {
  const int ov = bounds_detail::g_pauth_lr_test_override.load(std::memory_order_acquire);
  if (ov >= 0) return ov != 0;
#if defined(__aarch64__) && defined(__linux__)
  int v = bounds_detail::g_pauth_lr_cached.load(std::memory_order_acquire);
  if (v >= 0) return v != 0;
  bool has_lr = false;
  const unsigned long hw1 = getauxval(AT_HWCAP);
  if ((hw1 & HWCAP_PACA) != 0UL && (hw1 & HWCAP_CPUID) != 0UL) {
    uint64_t isar1 = 0ULL;
    __asm__ volatile("mrs %0, S3_0_C0_C6_1" : "=r"(isar1));
    const unsigned apa = static_cast<unsigned>((isar1 >> 4U) & 0xfULL);
    const unsigned api = static_cast<unsigned>((isar1 >> 8U) & 0xfULL);
    if (apa >= 6U || api >= 6U) {
      has_lr = true;
    } else {
#if YUKIIHOOK_ENABLE_SIG_GUARD
      uint64_t isar2 = 0ULL;
      if (sig_guard::guarded_run_sigill([&]() noexcept {
            __asm__ volatile("mrs %0, S3_0_C0_C6_2" : "=r"(isar2));
          })) {
        const unsigned apa3 = static_cast<unsigned>((isar2 >> 12U) & 0xfULL);
        if (apa3 >= 6U) has_lr = true;
      }
#endif
    }
  }
  bounds_detail::g_pauth_lr_cached.store(has_lr ? 1 : 0, std::memory_order_release);
  return has_lr;
#else
  return false;
#endif
}

GcsMode process_gcs_mode() noexcept {
  const int ov = bounds_detail::g_gcs_test_override.load(std::memory_order_acquire);
  if (ov >= 0) {
    if (ov == 0) return GcsMode::kDisabled;
    if (ov == 2) return GcsMode::kEnabledWithPush;
    return GcsMode::kEnabledStrict;
  }
#if defined(__aarch64__) && defined(__linux__)
  if ((getauxval(AT_HWCAP) & HWCAP_GCS) == 0UL) return GcsMode::kDisabled;
  unsigned long status = 0;
  const long rc =
      raw_sys::sys_prctl(PR_GET_SHADOW_STACK_STATUS, reinterpret_cast<uintptr_t>(&status), 0, 0);
  if (rc == 0) {
    if ((status & PR_SHADOW_STACK_ENABLE) == 0UL) return GcsMode::kDisabled;
    return (status & PR_SHADOW_STACK_PUSH) != 0UL ? GcsMode::kEnabledWithPush
                                                  : GcsMode::kEnabledStrict;
  }
  if (rc == -EINVAL || rc == -ENOSYS) return GcsMode::kDisabled;
  return GcsMode::kEnabledStrict;
#else
  return GcsMode::kDisabled;
#endif
}

#if defined(__arm__)
uint32_t arm32_vfp_mode() noexcept {
  const unsigned long hw = getauxval(AT_HWCAP);
  if ((hw & HWCAP_VFPD32) != 0UL) return 2U;
  if ((hw & HWCAP_VFP) != 0UL) return 1U;
  return 0U;
}
#endif

}  // namespace yukiihook

#pragma GCC visibility pop
