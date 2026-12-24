// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Rouyashiki <https://rouyashiki.org>

#include "internal/arena.hpp"

#include <signal.h>
#include <sys/mman.h>
#include <sys/syscall.h>

#include <cstring>

#include "internal/raw_sys.hpp"

namespace yukiihook::arena {

bool InternalMutex::try_lock_until_ns(uint64_t deadline_ns) noexcept {
  uint32_t expected = 0U;
  if (state_.compare_exchange_strong(expected, 1U, std::memory_order_acquire,
                                     std::memory_order_relaxed)) {
    return true;
  }
  for (unsigned spin = 0; spin != 32U; ++spin) {
    if (expected == 0U && state_.compare_exchange_strong(expected, 1U, std::memory_order_acquire,
                                                         std::memory_order_relaxed)) {
      return true;
    }
    expected = state_.load(std::memory_order_relaxed);
  }
  bool waited = false;
  for (;;) {
    const uint64_t now = raw_sys::sys_clock_monotonic_ns();
    if (now == 0U || now >= deadline_ns) {
      if (waited) {
        raw_sys::sys_futex_wake_private(reinterpret_cast<uint32_t*>(&state_), 1);
      }
      return false;
    }
    if (expected == 0U) {
      if (state_.compare_exchange_strong(expected, 2U, std::memory_order_acquire,
                                         std::memory_order_relaxed)) {
        return true;
      }
      continue;
    }
    if (expected == 1U && !state_.compare_exchange_strong(expected, 2U, std::memory_order_acquire,
                                                          std::memory_order_relaxed)) {
      continue;
    }
    const uint64_t remaining = deadline_ns - now;
    const uint64_t wait_ns = remaining > 10000000ULL ? 10000000ULL : remaining;
    waited = true;
    raw_sys::sys_futex_wait_private_timeout(reinterpret_cast<uint32_t*>(&state_), 2U, wait_ns);
    expected = state_.load(std::memory_order_relaxed);
  }
}

void InternalMutex::wait_contended_once(uint64_t timeout_ns) noexcept {
  uint32_t cur = state_.load(std::memory_order_relaxed);
  if (cur == 0U) return;
  if (cur == 1U && !state_.compare_exchange_strong(cur, 2U, std::memory_order_relaxed,
                                                   std::memory_order_relaxed)) {
    if (cur == 0U) return;
  }
  if (timeout_ns == 0ULL) {
    raw_sys::sys_futex_wait_private(reinterpret_cast<uint32_t*>(&state_), 2U);
  } else {
    raw_sys::sys_futex_wait_private_timeout(reinterpret_cast<uint32_t*>(&state_), 2U, timeout_ns);
  }
}

void InternalMutex::wake_one_waiter() noexcept {
  raw_sys::sys_futex_wake_private(reinterpret_cast<uint32_t*>(&state_), 1);
}

void InternalMutex::lock_slow(uint32_t cur) noexcept {
  for (unsigned spin = 0; spin != 32U; ++spin) {
    if (cur == 0U && state_.compare_exchange_strong(cur, 1U, std::memory_order_acquire,
                                                    std::memory_order_relaxed)) {
      return;
    }
    cur = state_.load(std::memory_order_relaxed);
  }
  if (cur != 2U) {
    cur = state_.exchange(2U, std::memory_order_acquire);
  }
  while (cur != 0U) {
    raw_sys::sys_futex_wait_private(reinterpret_cast<uint32_t*>(&state_), 2U);
    cur = state_.exchange(2U, std::memory_order_acquire);
  }
}

void InternalMutex::unlock_slow() noexcept {
  state_.store(0U, std::memory_order_release);
  raw_sys::sys_futex_wake_private(reinterpret_cast<uint32_t*>(&state_), 1);
}

void InternalRecursiveMutex::lock() noexcept {
  const pid_t self = raw_sys::sys_gettid();
  if (self > 0 && owner_tid_.load(std::memory_order_relaxed) == self) {
    ++depth_;
    return;
  }
  mutex_.lock();
  owner_tid_.store(self > 0 ? self : -1, std::memory_order_release);
  depth_ = 1U;
}

void InternalRecursiveMutex::unlock() noexcept {
  const pid_t self = raw_sys::sys_gettid();
  const pid_t tag = self > 0 ? self : -1;
  if (depth_ == 0U || owner_tid_.load(std::memory_order_relaxed) != tag) return;
  if (--depth_ == 0U) {
    owner_tid_.store(0, std::memory_order_release);
    mutex_.unlock();
  }
}

void InternalRecursiveMutex::reset_after_fork() noexcept {
  depth_ = 0U;
  owner_tid_.store(0, std::memory_order_release);
  mutex_.reset_after_fork();
}

namespace detail {
namespace {

constexpr size_t kClassSizes[7] = {32U, 64U, 128U, 256U, 512U, 1024U, 2048U};
constexpr size_t kNumClasses = 7U;
constexpr uint32_t kLargeMagic = 0x59494c47U;
constexpr uint32_t kSlabMagic = 0x59495342U;
constexpr uint32_t kBypassedPinnedBit = 1U << 31U;

struct alignas(16) BlockHeader {
  void* owner;
  uint32_t magic;
  uint32_t cls_idx;
};
static_assert(sizeof(BlockHeader) == 16U, "16B aligned header");

struct FreeNode {
  FreeNode* next;
};

struct alignas(16) SlabHeader {
  SlabHeader* prev;
  SlabHeader* next;
  size_t map_bytes;
  uint64_t generation;
  FreeNode* free_list;
  uint32_t cls_idx;
  uint32_t used_count;
  uint32_t total_count;
  uint32_t bypassed_count;
};

struct alignas(16) LargeBlock {
  LargeBlock* prev;
  LargeBlock* next;
  size_t map_bytes;
  uint64_t generation;
};

struct ArenaState {
  static constexpr size_t kMaxStableAnonNames = 32U;
  InternalMutex mutex{};
  std::atomic<pid_t> owner_tid{0};
  SlabHeader* slabs[kNumClasses]{};
  LargeBlock* large_head = nullptr;
  uint64_t next_generation = 1U;
#if YUKIIHOOK_ENABLE_VMA_NAMING
  std::atomic<bool> name_vmas{true};
  char vma_name[32]{"yukiihook_arena"};
  // Pre-5.17 Android kernels retain the PR_SET_VMA_ANON_NAME userspace pointer
  // directly on the VMA, so published names stay pinned in immutable storage.
  char stable_anon_names[kMaxStableAnonNames][32]{{"yukiihook_arena"}};
  size_t stable_anon_name_count = 1U;
#else
  std::atomic<bool> name_vmas{false};
  char vma_name[32]{""};
  char stable_anon_names[kMaxStableAnonNames][32]{};
  size_t stable_anon_name_count = 0U;
#endif
};

static_assert(std::is_trivially_destructible_v<ArenaState>,
              "ArenaState must remain trivially destructible");

ArenaState& state() noexcept {
  static ArenaState instance;
  return instance;
}

[[nodiscard]] const char* intern_stable_anon_name_locked(ArenaState& st) noexcept {
  if (!st.name_vmas.load(std::memory_order_relaxed) || st.vma_name[0] == '\0') return nullptr;
  for (size_t i = 0U; i < st.stable_anon_name_count; ++i) {
    if (strcmp(st.stable_anon_names[i], st.vma_name) == 0) {
      return st.stable_anon_names[i];
    }
  }
  if (st.stable_anon_name_count >= ArenaState::kMaxStableAnonNames) return nullptr;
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

class ScopedEdgeSignalMask {
 public:
  ScopedEdgeSignalMask() noexcept {
#if defined(__linux__) && defined(SYS_rt_sigprocmask)
    constexpr uint64_t kSyncMask = (uint64_t{1} << (SIGSEGV - 1)) | (uint64_t{1} << (SIGBUS - 1)) |
                                   (uint64_t{1} << (SIGILL - 1)) | (uint64_t{1} << (SIGFPE - 1)) |
                                   (uint64_t{1} << (SIGTRAP - 1)) | (uint64_t{1} << (SIGABRT - 1));
    const uint64_t block = ~kSyncMask;
    active_ = raw_sys::sys_sigprocmask64(SIG_BLOCK, &block, &prev_mask_);
#endif
  }
  ~ScopedEdgeSignalMask() noexcept { restore(); }
  void restore() noexcept {
#if defined(__linux__) && defined(SYS_rt_sigprocmask)
    if (active_) {
      active_ = false;
      (void)raw_sys::sys_sigprocmask64(SIG_SETMASK, &prev_mask_, nullptr);
    }
#endif
  }
  ScopedEdgeSignalMask(const ScopedEdgeSignalMask&) = delete;
  ScopedEdgeSignalMask& operator=(const ScopedEdgeSignalMask&) = delete;

 private:
  uint64_t prev_mask_ = 0ULL;
  bool active_ = false;
};

void lock_arena_with_edge_mask(ArenaState& st, pid_t self) noexcept {
  const pid_t tag = self > 0 ? self : -1;
  {
    ScopedEdgeSignalMask edge_mask;
    if (st.mutex.try_lock()) {
      st.owner_tid.store(tag, std::memory_order_release);
      std::atomic_signal_fence(std::memory_order_seq_cst);
      return;
    }
  }
  for (unsigned spin = 0U; spin != 32U; ++spin) {
    if (!st.mutex.is_locked()) {
      ScopedEdgeSignalMask edge_mask;
      if (st.mutex.try_lock()) {
        st.owner_tid.store(tag, std::memory_order_release);
        std::atomic_signal_fence(std::memory_order_seq_cst);
        return;
      }
    }
  }
  for (;;) {
    {
      ScopedEdgeSignalMask edge_mask;
      if (st.mutex.try_lock_contended()) {
        st.owner_tid.store(tag, std::memory_order_release);
        std::atomic_signal_fence(std::memory_order_seq_cst);
        return;
      }
    }
    // Sleep in futex_wait with async/RT signals unmasked so QuiesceGuard cannot livelock.
    st.mutex.wait_contended_once(0ULL);
  }
}

[[nodiscard]] bool try_lock_arena_until_with_edge_mask(ArenaState& st, pid_t self,
                                                       uint64_t deadline_ns) noexcept {
  const pid_t tag = self > 0 ? self : -1;
  {
    ScopedEdgeSignalMask edge_mask;
    if (st.mutex.try_lock()) {
      st.owner_tid.store(tag, std::memory_order_release);
      std::atomic_signal_fence(std::memory_order_seq_cst);
      return true;
    }
  }
  for (unsigned spin = 0U; spin != 32U; ++spin) {
    if (!st.mutex.is_locked()) {
      ScopedEdgeSignalMask edge_mask;
      if (st.mutex.try_lock()) {
        st.owner_tid.store(tag, std::memory_order_release);
        std::atomic_signal_fence(std::memory_order_seq_cst);
        return true;
      }
    }
  }
  bool waited = false;
  for (;;) {
    const uint64_t now = raw_sys::sys_clock_monotonic_ns();
    if (now == 0U || now >= deadline_ns) {
      if (waited) st.mutex.wake_one_waiter();
      return false;
    }
    {
      ScopedEdgeSignalMask edge_mask;
      if (st.mutex.try_lock_contended()) {
        st.owner_tid.store(tag, std::memory_order_release);
        std::atomic_signal_fence(std::memory_order_seq_cst);
        return true;
      }
    }
    const uint64_t remaining = deadline_ns - now;
    const uint64_t wait_ns = remaining > 10000000ULL ? 10000000ULL : remaining;
    waited = true;
    st.mutex.wait_contended_once(wait_ns);
  }
}

class ScopedArenaMutex {
 public:
  explicit ScopedArenaMutex(ArenaState& st) noexcept : st_(st) {
    const pid_t self = raw_sys::sys_gettid();
    if (self > 0 && st_.owner_tid.load(std::memory_order_acquire) == self) {
      return;
    }
    lock_arena_with_edge_mask(st_, self);
    locked_ = true;
  }
  ScopedArenaMutex(const ScopedArenaMutex&) = delete;
  ScopedArenaMutex& operator=(const ScopedArenaMutex&) = delete;
  ~ScopedArenaMutex() noexcept {
    if (locked_) {
      ScopedEdgeSignalMask edge_mask;
      std::atomic_signal_fence(std::memory_order_seq_cst);
      st_.owner_tid.store(0, std::memory_order_release);
      st_.mutex.unlock();
    }
  }
  [[nodiscard]] bool acquired() const noexcept { return locked_; }

 private:
  ArenaState& st_;
  bool locked_ = false;
};

[[nodiscard]] size_t select_class(size_t payload_bytes) noexcept {
  const size_t total = payload_bytes <= SIZE_MAX - sizeof(BlockHeader)
                           ? payload_bytes + sizeof(BlockHeader)
                           : SIZE_MAX;
  for (size_t i = 0; i != kNumClasses; ++i) {
    if (total <= kClassSizes[i]) return i;
  }
  return kNumClasses;
}

void* map_internal_pages(size_t bytes, ArenaState& st) noexcept {
  void* mem = raw_sys::sys_mmap(nullptr, bytes, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS,
                                -1, 0U);
  if (mem == MAP_FAILED) return nullptr;
  const char* anon_name = intern_stable_anon_name_locked(st);
  if (anon_name != nullptr) {
    raw_sys::sys_set_vma_anon_name(mem, bytes, anon_name);
  }
  return mem;
}

}  // namespace

void enumerate_arena_mappings_erased(void (*emit)(const OwnedMappingSnapshot&, void*) noexcept,
                                     void* ctx) noexcept {
  if (emit == nullptr) return;
  ArenaState& st = state();
  ScopedArenaMutex lock(st);
  if (!lock.acquired()) return;
  for (size_t i = 0; i != kNumClasses; ++i) {
    for (const SlabHeader* slab = st.slabs[i]; slab != nullptr; slab = slab->next) {
      emit(OwnedMappingSnapshot{reinterpret_cast<uintptr_t>(slab), slab->map_bytes,
                                slab->generation},
           ctx);
    }
  }
  for (const LargeBlock* large = st.large_head; large != nullptr; large = large->next) {
    emit(OwnedMappingSnapshot{reinterpret_cast<uintptr_t>(large), large->map_bytes,
                              large->generation},
         ctx);
  }
}

}  // namespace detail

bool is_locked_by_current_thread() noexcept {
  const pid_t self = raw_sys::sys_gettid();
  return self > 0 && detail::state().owner_tid.load(std::memory_order_acquire) == self;
}

void lock_for_fork_prepare() noexcept {
  detail::ArenaState& st = detail::state();
  detail::lock_arena_with_edge_mask(st, raw_sys::sys_gettid());
}

bool try_lock_for_fork_prepare_until(uint64_t deadline_ns) noexcept {
  detail::ArenaState& st = detail::state();
  const pid_t self = raw_sys::sys_gettid();
  if (self > 0 && st.owner_tid.load(std::memory_order_acquire) == self) return false;
  return detail::try_lock_arena_until_with_edge_mask(st, self, deadline_ns);
}

void unlock_after_fork_parent() noexcept {
  detail::ArenaState& st = detail::state();
  detail::ScopedEdgeSignalMask edge_mask;
  std::atomic_signal_fence(std::memory_order_seq_cst);
  st.owner_tid.store(0, std::memory_order_release);
  st.mutex.unlock();
}

void sanitize_after_fork_child() noexcept {
  detail::ArenaState& st = detail::state();
  st.owner_tid.store(0, std::memory_order_release);
  st.mutex.reset_after_fork();
}

void configure_arena_vma_naming(bool enable, const char* custom_name) noexcept {
  detail::ArenaState& st = detail::state();
  detail::ScopedArenaMutex lock(st);
  if (!lock.acquired()) return;
  st.name_vmas.store(enable, std::memory_order_relaxed);
  if (custom_name != nullptr) {
    memset(st.vma_name, 0, sizeof(st.vma_name));
    size_t len = 0;
    while (len + 1U < sizeof(st.vma_name) && custom_name[len] != '\0') {
      st.vma_name[len] = custom_name[len];
      ++len;
    }
    st.vma_name[len] = '\0';
  }
}

void apply_arena_vma_naming(void* addr, size_t bytes, char (&mapping_name)[32]) noexcept {
  if (addr == nullptr || bytes == 0U) return;
  detail::ArenaState& st = detail::state();
  if (!st.name_vmas.load(std::memory_order_relaxed)) return;
  {
    detail::ScopedArenaMutex lock(st);
    if (!lock.acquired()) return;
    if (!st.name_vmas.load(std::memory_order_relaxed) || st.vma_name[0] == '\0') return;
    memcpy(mapping_name, st.vma_name, sizeof(mapping_name));
  }
  raw_sys::sys_set_vma_anon_name(addr, bytes, mapping_name);
}

void* alloc_bytes(size_t size) noexcept {
  const size_t req = size == 0U ? 1U : size;
  const size_t cls = detail::select_class(req);
  detail::ArenaState& st = detail::state();
  detail::ScopedArenaMutex lock(st);
  if (!lock.acquired()) return nullptr;

  if (cls < detail::kNumClasses) {
    detail::SlabHeader* slab = st.slabs[cls];
    while (slab != nullptr && slab->free_list == nullptr) {
      slab = slab->next;
    }
    if (slab == nullptr) {
      const size_t ps = raw_sys::page_size();
      const size_t slab_bytes = ps < 16384U ? 16384U : ps;
      void* raw = detail::map_internal_pages(slab_bytes, st);
      if (raw == nullptr) return nullptr;
      slab = static_cast<detail::SlabHeader*>(raw);
      raw_sys::raw_zero_bytes(slab, sizeof(*slab));
      slab->map_bytes = slab_bytes;
      slab->generation = st.next_generation++;
      slab->cls_idx = static_cast<uint32_t>(cls);
      const size_t stride = detail::kClassSizes[cls];
      const size_t header_end = (sizeof(detail::SlabHeader) + 15U) & ~size_t{15U};
      const size_t count = (slab_bytes - header_end) / stride;
      slab->total_count = static_cast<uint32_t>(count);
      auto* cursor = static_cast<uint8_t*>(raw) + header_end;
      for (size_t i = 0; i != count; ++i) {
        auto* node = reinterpret_cast<detail::FreeNode*>(cursor + (i * stride));
        node->next = slab->free_list;
        slab->free_list = node;
      }
      slab->next = st.slabs[cls];
      if (st.slabs[cls] != nullptr) st.slabs[cls]->prev = slab;
      st.slabs[cls] = slab;
    }
    detail::FreeNode* node = slab->free_list;
    if (node == nullptr) return nullptr;
    slab->free_list = node->next;
    ++slab->used_count;
    auto* hdr = reinterpret_cast<detail::BlockHeader*>(node);
    hdr->owner = slab;
    hdr->magic = detail::kSlabMagic;
    hdr->cls_idx = static_cast<uint32_t>(cls);
    auto* payload = reinterpret_cast<uint8_t*>(hdr) + sizeof(detail::BlockHeader);
    raw_sys::raw_zero_bytes(payload, detail::kClassSizes[cls] - sizeof(detail::BlockHeader));
    return payload;
  }

  const size_t overhead = sizeof(detail::LargeBlock) + sizeof(detail::BlockHeader);
  if (req > SIZE_MAX - overhead) return nullptr;
  const size_t ps = raw_sys::page_size();
  const size_t needed = req + overhead;
  if (needed > SIZE_MAX - (ps - 1U)) return nullptr;
  const size_t map_bytes = (needed + ps - 1U) & ~(ps - 1U);
  void* raw = detail::map_internal_pages(map_bytes, st);
  if (raw == nullptr) return nullptr;
  auto* large = static_cast<detail::LargeBlock*>(raw);
  large->prev = nullptr;
  large->next = st.large_head;
  large->map_bytes = map_bytes;
  large->generation = st.next_generation++;
  if (st.large_head != nullptr) st.large_head->prev = large;
  st.large_head = large;
  auto* hdr = reinterpret_cast<detail::BlockHeader*>(static_cast<uint8_t*>(raw) +
                                                     sizeof(detail::LargeBlock));
  hdr->owner = large;
  hdr->magic = detail::kLargeMagic;
  hdr->cls_idx = static_cast<uint32_t>(detail::kNumClasses);
  return reinterpret_cast<uint8_t*>(hdr) + sizeof(detail::BlockHeader);
}

void mark_bypassed_pinned(void* ptr) noexcept {
  if (ptr == nullptr) return;
  auto* hdr = reinterpret_cast<detail::BlockHeader*>(static_cast<uint8_t*>(ptr) -
                                                     sizeof(detail::BlockHeader));
  detail::ArenaState& st = detail::state();
  detail::ScopedArenaMutex lock(st);
  if (!lock.acquired()) return;
  if ((hdr->cls_idx & detail::kBypassedPinnedBit) != 0U) return;
  if (hdr->magic == detail::kSlabMagic) {
    hdr->cls_idx |= detail::kBypassedPinnedBit;
    auto* slab = static_cast<detail::SlabHeader*>(hdr->owner);
    ++slab->bypassed_count;
  } else if (hdr->magic == detail::kLargeMagic) {
    hdr->cls_idx |= detail::kBypassedPinnedBit;
  }
}

void unmark_bypassed_pinned(void* ptr) noexcept {
  if (ptr == nullptr) return;
  auto* hdr = reinterpret_cast<detail::BlockHeader*>(static_cast<uint8_t*>(ptr) -
                                                     sizeof(detail::BlockHeader));
  detail::ArenaState& st = detail::state();
  detail::ScopedArenaMutex lock(st);
  if (!lock.acquired()) return;
  if ((hdr->cls_idx & detail::kBypassedPinnedBit) == 0U) return;
  hdr->cls_idx &= ~detail::kBypassedPinnedBit;
  if (hdr->magic == detail::kSlabMagic) {
    auto* slab = static_cast<detail::SlabHeader*>(hdr->owner);
    if (slab->bypassed_count > 0U) --slab->bypassed_count;
  }
}

void free_bytes(void* ptr) noexcept {
  if (ptr == nullptr) return;
  auto* hdr = reinterpret_cast<detail::BlockHeader*>(static_cast<uint8_t*>(ptr) -
                                                     sizeof(detail::BlockHeader));
  detail::ArenaState& st = detail::state();
  detail::ScopedArenaMutex lock(st);
  if (!lock.acquired()) return;

  if (hdr->magic == detail::kSlabMagic) {
    auto* slab = static_cast<detail::SlabHeader*>(hdr->owner);
    const bool was_bypassed = (hdr->cls_idx & detail::kBypassedPinnedBit) != 0U;
    hdr->magic = 0U;
    hdr->cls_idx = 0U;
    auto* node = reinterpret_cast<detail::FreeNode*>(hdr);
    node->next = slab->free_list;
    slab->free_list = node;
    if (was_bypassed && slab->bypassed_count > 0U) --slab->bypassed_count;
    if (slab->used_count > 0U) --slab->used_count;
    if (slab->used_count == 0U) {
      const uint32_t cls = slab->cls_idx;
      if (slab->prev != nullptr)
        slab->prev->next = slab->next;
      else if (cls < detail::kNumClasses)
        st.slabs[cls] = slab->next;
      if (slab->next != nullptr) slab->next->prev = slab->prev;
      (void)raw_sys::sys_munmap(slab, slab->map_bytes);
    }
    return;
  }

  if (hdr->magic == detail::kLargeMagic) {
    auto* large = static_cast<detail::LargeBlock*>(hdr->owner);
    hdr->magic = 0U;
    hdr->cls_idx = 0U;
    if (large->prev != nullptr)
      large->prev->next = large->next;
    else
      st.large_head = large->next;
    if (large->next != nullptr) large->next->prev = large->prev;
    (void)raw_sys::sys_munmap(large, large->map_bytes);
  }
}

bool arena_idle() noexcept {
  detail::ArenaState& st = detail::state();
  detail::ScopedArenaMutex lock(st);
  if (!lock.acquired()) return false;
  for (const detail::LargeBlock* large = st.large_head; large != nullptr; large = large->next) {
    const auto* hdr = reinterpret_cast<const detail::BlockHeader*>(
        reinterpret_cast<const uint8_t*>(large) + sizeof(detail::LargeBlock));
    if ((hdr->cls_idx & detail::kBypassedPinnedBit) == 0U) return false;
  }
  for (size_t i = 0; i != detail::kNumClasses; ++i) {
    for (const detail::SlabHeader* slab = st.slabs[i]; slab != nullptr; slab = slab->next) {
      if (slab->used_count != slab->bypassed_count) return false;
    }
  }
  return true;
}

bool arena_strictly_empty() noexcept {
  detail::ArenaState& st = detail::state();
  detail::ScopedArenaMutex lock(st);
  if (!lock.acquired()) return false;
  if (st.large_head != nullptr) return false;
  for (size_t i = 0; i != detail::kNumClasses; ++i) {
    if (st.slabs[i] != nullptr) return false;
  }
  return true;
}

}  // namespace yukiihook::arena
