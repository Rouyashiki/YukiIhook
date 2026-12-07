// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Rouyashiki <https://rouyashiki.org>

#ifndef YUKIIHOOK_SRC_INTERNAL_POOL_HPP_
#define YUKIIHOOK_SRC_INTERNAL_POOL_HPP_

#include <link.h>
#include <signal.h>
#include <sys/types.h>

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <type_traits>

#include "internal/arena.hpp"
#include "internal/config.hpp"
#include "yukiihook.h"

#pragma GCC visibility push(hidden)

namespace yukiihook {

enum class PoolCommitMode : uint8_t { kImmediate = 0, kDeferToTx = 1 };

namespace alloc_detail {

using SlotAcceptCallback = bool (*)(uintptr_t, void*) noexcept;

[[nodiscard]] uint64_t monotonic_ns();
[[nodiscard]] bool raw_mprotect(void* addr, size_t size, int prot);

__attribute__((always_inline)) inline void copy_executable_bytes(void* destination,
                                                                 const uint8_t* source,
                                                                 size_t size) {
  auto* dst = static_cast<volatile uint8_t*>(destination);
  for (size_t i = 0; i != size; ++i) dst[i] = source[i];
}

struct ReclaimPolicyState {
  static constexpr uint64_t kDefaultGraceNs = 5000000000ULL;
  std::atomic<uint32_t> mode{YUKIIHOOK_C_RECLAIM_GRACE_PERIOD};
  std::atomic<uint64_t> grace_ns{kDefaultGraceNs};
};

static_assert(std::is_trivially_destructible_v<ReclaimPolicyState>,
              "ReclaimPolicyState must remain trivially destructible");

[[nodiscard]] ReclaimPolicyState& reclaim_policy_state() noexcept;
[[nodiscard]] uint32_t current_reclaim_mode() noexcept;
[[nodiscard]] uint64_t current_reclaim_grace_ns() noexcept;
[[nodiscard]] uint64_t ready_ns_after(uint64_t grace_ns) noexcept;

struct ScopedAsyncSignalMask {
#if defined(__linux__) && (defined(__aarch64__) || defined(__arm__) || defined(__x86_64__))
  uint64_t saved_kset = 0ULL;
#else
  sigset_t saved{};
#endif
  bool active = false;
  explicit ScopedAsyncSignalMask(bool enable) noexcept {
    if (enable) engage();
  }
  ScopedAsyncSignalMask(const ScopedAsyncSignalMask&) = delete;
  ScopedAsyncSignalMask& operator=(const ScopedAsyncSignalMask&) = delete;
  void engage() noexcept;
  void restore() noexcept;
  ~ScopedAsyncSignalMask() { restore(); }
};

enum class DeadInitKind : uint8_t { kNone = 0, kLinkerBootstrap = 1, kAndroidVmInit = 2 };

[[nodiscard]] bool is_immortal_system_elf(const char* path, uintptr_t load_bias,
                                          const ElfW(Phdr) * phdrs, size_t phnum) noexcept;
[[nodiscard]] DeadInitKind classify_dead_init_symbol(const char* name) noexcept;
[[nodiscard]] bool page_contains_patcher_code(uintptr_t page_base, size_t page_size,
                                              uintptr_t caller_ret_pc) noexcept;
[[nodiscard]] bool current_stack_references_inverted_range(uintptr_t inv_lo, uintptr_t inv_hi,
                                                           uintptr_t min_fp = 0U) noexcept;
[[nodiscard]] bool any_stack_references_inverted_range(uintptr_t inv_lo, uintptr_t inv_hi,
                                                       uintptr_t min_fp = 0U) noexcept;
[[nodiscard]] bool arm32_buffer_has_external_ref_to_cave(const uint8_t* seg_bytes, size_t seg_len,
                                                         uint32_t seg_lo, uint32_t sym_lo,
                                                         uint32_t sym_hi, uint32_t cave_begin,
                                                         uint32_t cave_end) noexcept;

class BorrowedRegionRegistry {
 public:
  [[nodiscard]] bool overlaps(uintptr_t begin, uintptr_t end) noexcept;
  [[nodiscard]] bool try_claim(uintptr_t begin, uintptr_t end) noexcept;
  void set_claim_bypassed(uintptr_t begin, uintptr_t end, bool bypassed) noexcept;
  void release_claim(uintptr_t begin, uintptr_t end) noexcept;
  void release_in_range(uintptr_t start, uintptr_t end) noexcept;
  [[nodiscard]] bool idle() noexcept;
  [[nodiscard]] bool strictly_empty() noexcept;
  void sanitize_after_fork_child() noexcept;

 private:
  struct Span {
    uintptr_t begin = 0U;
    uintptr_t end = 0U;
    bool bypassed = false;
  };
  struct Chunk;
  static constexpr size_t kInlineCap = 256U;

  [[nodiscard]] bool overlaps_locked(uintptr_t begin, uintptr_t end) const noexcept;
  void unmark_chunk_if_no_bypassed_locked(Chunk* c) noexcept;
  void prune_empty_chunks_locked() noexcept;

  arena::InternalMutex mutex_{};
  Span inline_spans_[kInlineCap]{};
  Chunk* head_ = nullptr;
};

static_assert(std::is_trivially_destructible_v<BorrowedRegionRegistry>,
              "BorrowedRegionRegistry must remain trivially destructible");

[[nodiscard]] BorrowedRegionRegistry& borrowed_region_registry() noexcept;

}  // namespace alloc_detail

template <size_t SlotSize, size_t MaxPages>
class SlotPool;

template <size_t SlotSize, size_t MaxPages>
class ExecSlot {
 public:
  ExecSlot() = default;
  ExecSlot(SlotPool<SlotSize, MaxPages>* pool, void* addr, void* page_base, void* write_base,
           size_t page_size, int exec_prot, bool pooled, bool fresh_page, bool elf_gap = false,
           uint64_t generation = 0U) noexcept;
  ExecSlot(const ExecSlot&) = delete;
  ExecSlot& operator=(const ExecSlot&) = delete;
  ExecSlot(ExecSlot&& other) noexcept;
  ExecSlot& operator=(ExecSlot&& other) noexcept;
  ~ExecSlot() { reset(); }

  [[nodiscard]] explicit operator bool() const { return addr_ != nullptr; }
  [[nodiscard]] void* get() const { return addr_; }
  [[nodiscard]] void* page_base() const { return page_base_; }
  [[nodiscard]] void* write_base() const { return write_base_; }
  [[nodiscard]] size_t page_size() const { return page_size_; }
  [[nodiscard]] uint64_t generation() const { return generation_; }
  [[nodiscard]] int exec_prot() const { return exec_prot_; }
  [[nodiscard]] bool is_pooled() const { return pooled_; }
  [[nodiscard]] bool is_fresh_page() const { return fresh_page_; }
  [[nodiscard]] bool is_elf_gap() const { return elf_gap_; }

  [[nodiscard]] void* release(bool* pooled_out = nullptr, uint64_t* gen_out = nullptr) noexcept;
  void reset();

 private:
  void clear_fields() noexcept;

  SlotPool<SlotSize, MaxPages>* pool_ = nullptr;
  void* addr_ = nullptr;
  void* page_base_ = nullptr;
  void* write_base_ = nullptr;
  size_t page_size_ = 0;
  uint64_t generation_ = 0;
  int exec_prot_ = 0;
  bool pooled_ = false;
  bool fresh_page_ = false;
  bool elf_gap_ = false;
};

struct SlotOriginInfo {
  bool elf_gap = false;
  bool immortal_system = false;
  bool dead_init_cave = false;
  uint64_t instance_token = 0;
  uint64_t inode = 0;
  uint32_t dev_major = 0;
  uint32_t dev_minor = 0;
  uintptr_t img_lo = 0;
  uintptr_t img_hi = 0;
};

template <size_t SlotSize, size_t MaxPages>
class SlotPool {
 public:
  static constexpr size_t kMaxSlotsPerPage = 256U;
  static constexpr size_t kInlineRetired = 256U;
  static constexpr uint64_t kDefaultGraceNs = 5000000000ULL;

  [[nodiscard]] bool query_slot_origin(const void* slot_addr, uint64_t expected_gen,
                                       SlotOriginInfo* out) noexcept;

  template <typename AcceptFn>
  [[nodiscard]] ExecSlot<SlotSize, MaxPages> alloc_near(
      uintptr_t min_addr, uintptr_t max_addr, uintptr_t preferred, int exec_prot, AcceptFn accept,
      bool allow_mprotect_reuse = true, bool allow_elf_gaps = false,
      bool allow_dead_init_caves = false, bool allow_dl_iterate = true, pid_t tx_tid = 0) {
    return alloc_near_erased(
        min_addr, max_addr, preferred, exec_prot,
        +[](uintptr_t addr, void* ctx) noexcept -> bool {
          return (*static_cast<AcceptFn*>(ctx))(addr);
        },
        &accept, allow_mprotect_reuse, allow_elf_gaps, allow_dead_init_caves, allow_dl_iterate,
        tx_tid);
  }

  template <typename AcceptFn>
  [[nodiscard]] ExecSlot<SlotSize, MaxPages> alloc_any(int exec_prot, AcceptFn accept,
                                                       bool allow_mprotect_reuse = true,
                                                       pid_t tx_tid = 0) {
    return alloc_any_erased(
        exec_prot,
        +[](uintptr_t addr, void* ctx) noexcept -> bool {
          return (*static_cast<AcceptFn*>(ctx))(addr);
        },
        &accept, allow_mprotect_reuse, tx_tid);
  }

  [[nodiscard]] bool commit_slot(const ExecSlot<SlotSize, MaxPages>& slot, const uint8_t* staging,
                                 size_t size, bool* indeterminate_out = nullptr,
                                 PoolCommitMode mode = PoolCommitMode::kImmediate);
  [[nodiscard]] bool finalize_tx_pages_for_tid(pid_t tid) noexcept;
  [[nodiscard]] bool finalize_foreign_tx_pages(pid_t keep_tid) noexcept;
  void retire_slot_expected(void* addr, bool pooled, uint64_t expected_gen, bool defer,
                            uint64_t grace_ns = kDefaultGraceNs, uint16_t ret_guard_lo_off = 0U,
                            uint16_t ret_guard_hi_off = 0U);
  void retire_slot(void* addr, bool pooled, bool defer, uint64_t grace_ns = kDefaultGraceNs);
  void retire_published_slot_expected(void* addr, bool pooled, uint64_t expected_gen,
                                      bool single_thread, uint16_t ret_guard_lo_off = 0U,
                                      uint16_t ret_guard_hi_off = 0U);
  void retire_published_slot(void* addr, bool pooled, bool single_thread);
  void release_slot(void* addr, bool pooled);
  void release_slot_expected(void* addr, bool pooled, uint64_t expected_gen);
  [[nodiscard]] uint64_t query_slot_generation(const void* addr) noexcept;
  void notify_parent_forked() noexcept;
  void sanitize_after_fork_child(pid_t parent_tid, pid_t child_tid) noexcept;
  [[nodiscard]] bool atomic_patch_live_literal(void* slot_addr, size_t byte_offset,
                                               uintptr_t new_value) noexcept;
  void drain_retired(bool force = false);
  void invalidate_range(uintptr_t start, size_t size, uint64_t instance_token) noexcept;
  void set_slot_bypassed_expected(void* addr, bool pooled, uint64_t expected_gen,
                                  bool bypassed) noexcept;
  [[nodiscard]] bool idle();
  [[nodiscard]] bool strictly_empty() noexcept;
  [[nodiscard]] size_t active_page_count();
  [[nodiscard]] bool has_dual_mapped_pages();
  [[nodiscard]] bool contains_address(uintptr_t addr, size_t len = 1U) noexcept;

  template <typename EmitFn>
  void enumerate_mappings(uint32_t rx_kind, uint32_t rw_kind, EmitFn&& emit) {
    enumerate_mappings_erased(
        rx_kind, rw_kind,
        +[](const yukiihook_c_owned_mapping& rec, void* ctx) noexcept {
          (*static_cast<std::remove_reference_t<EmitFn>*>(ctx))(rec);
        },
        const_cast<void*>(static_cast<const void*>(&emit)));
  }

  template <typename EmitFn>
  [[nodiscard]] bool try_enumerate_mappings(uint32_t rx_kind, uint32_t rw_kind,
                                            EmitFn&& emit) noexcept {
    return try_enumerate_mappings_erased(
        rx_kind, rw_kind,
        +[](const yukiihook_c_owned_mapping& rec, void* ctx) noexcept {
          (*static_cast<std::remove_reference_t<EmitFn>*>(ctx))(rec);
        },
        const_cast<void*>(static_cast<const void*>(&emit)));
  }

 private:
  struct ScopedPoolLocks;
  struct PoolPage {
    void* base = nullptr;
    void* page_base = nullptr;
    void* write_base = nullptr;
    size_t page_size = 0;
    uint64_t generation = 0;
    uint64_t memfd_epoch = 0;
    uint64_t instance_token = 0;
    uint64_t inode = 0;
    uint64_t vma_offset = 0;
    uint32_t dev_major = 0;
    uint32_t dev_minor = 0;
    uintptr_t img_lo = 0;
    uintptr_t img_hi = 0;
    uint64_t used_words[4] = {};
    uint64_t bypassed_words[4] = {};
    uint64_t poisoned_words[4] = {};
    int exec_prot = 0;
    size_t slot_count = 0;
    pid_t tx_owner_tid = 0;
    pid_t pending_commit_tid = 0;
    uint32_t active_backend_writes = 0U;
    bool tx_dirty = false;
    bool is_rx = false;
    bool unusable = false;
    bool invalidated = false;
    bool fork_shared = false;
    bool elf_gap = false;
    bool immortal_system = false;
    bool dead_init_cave = false;
  };
  struct PageSegment {
    PoolPage pages[MaxPages]{};
    PageSegment* next = nullptr;
  };
  struct RetiredSlot {
    void* addr = nullptr;
    bool pooled = false;
    uint16_t ret_guard_lo_off = 0U;
    uint16_t ret_guard_hi_off = 0U;
    uint64_t ready_ns = 0;
    uint64_t generation = 0;
  };
  struct RetiredChunk;

  [[nodiscard]] ExecSlot<SlotSize, MaxPages> alloc_near_erased(
      uintptr_t min_addr, uintptr_t max_addr, uintptr_t preferred, int exec_prot,
      alloc_detail::SlotAcceptCallback accept_fn, void* accept_ctx, bool allow_mprotect_reuse,
      bool allow_elf_gaps, bool allow_dead_init_caves, bool allow_dl_iterate, pid_t tx_tid);
  [[nodiscard]] ExecSlot<SlotSize, MaxPages> alloc_any_erased(
      int exec_prot, alloc_detail::SlotAcceptCallback accept_fn, void* accept_ctx,
      bool allow_mprotect_reuse, pid_t tx_tid);
  void enumerate_mappings_erased(uint32_t rx_kind, uint32_t rw_kind,
                                 void (*emit)(const yukiihook_c_owned_mapping&, void*) noexcept,
                                 void* ctx);
  [[nodiscard]] bool try_enumerate_mappings_erased(uint32_t rx_kind, uint32_t rw_kind,
                                                   void (*emit)(const yukiihook_c_owned_mapping&,
                                                                void*) noexcept,
                                                   void* ctx) noexcept;
  void enumerate_mappings_locked(uint32_t rx_kind, uint32_t rw_kind,
                                 void (*emit)(const yukiihook_c_owned_mapping&, void*) noexcept,
                                 void* ctx) const noexcept;
  [[nodiscard]] bool privatize_fork_shared_page_locked(PoolPage& page) noexcept;
  [[nodiscard]] static bool verify_borrowed_page_vma(const PoolPage& page,
                                                     bool allow_provider = true,
                                                     uint64_t preverified_token = 0U,
                                                     bool have_preverified_token = false) noexcept;
  static void refresh_borrowed_gap_prot_locked(PoolPage& page) noexcept;
  [[nodiscard]] static bool slot_used(const PoolPage& page, size_t index);
  [[nodiscard]] static bool slot_poisoned(const PoolPage& page, size_t index);
  static void mark_slot_poisoned(PoolPage& page, size_t index);
  static void mark_slot(PoolPage& page, size_t index, bool used);
  [[nodiscard]] static bool page_empty(const PoolPage& page);
  [[nodiscard]] PoolPage* find_page_by_slot_locked(const void* slot_addr) noexcept;
  void prune_empty_segments_locked() noexcept;
  [[nodiscard]] PoolPage* allocate_page_entry_locked() noexcept;
  void release_slot_locked(void* addr, bool pooled, uint64_t expected_gen);
  void enqueue_retired_locked(const RetiredSlot& slot_entry) noexcept;
  [[nodiscard]] bool verify_peer_ret_guards_locked(const RetiredSlot* batch,
                                                   size_t batch_count) noexcept;
  void drain_retired_locked(bool force);
  [[nodiscard]] ExecSlot<SlotSize, MaxPages> register_fresh_page(void* fresh_exec,
                                                                 void* fresh_write,
                                                                 size_t page_size, int exec_prot,
                                                                 pid_t tx_tid = 0,
                                                                 uint64_t created_memfd_epoch = 0);
  [[nodiscard]] ExecSlot<SlotSize, MaxPages> try_borrow_elf_gap(
      uintptr_t min_addr, uintptr_t max_addr, uintptr_t preferred, size_t page_size, int exec_prot,
      alloc_detail::SlotAcceptCallback accept_fn, void* accept_ctx, bool allow_dl_iterate) noexcept;
  [[nodiscard]] ExecSlot<SlotSize, MaxPages> try_borrow_dead_init_cave(
      uintptr_t min_addr, uintptr_t max_addr, uintptr_t preferred, size_t page_size,
      alloc_detail::SlotAcceptCallback accept_fn, void* accept_ctx) noexcept;
  [[nodiscard]] uint64_t alloc_generation_locked() noexcept;

  arena::InternalMutex mutex_{};
  std::atomic<bool> needs_patch_lock_{false};
  PageSegment head_segment_{};
  RetiredSlot retired_[kInlineRetired]{};
  size_t retired_count_ = 0U;
  uint32_t draining_in_progress_ = 0U;
  RetiredChunk* overflow_head_ = nullptr;
  RetiredChunk* overflow_tail_ = nullptr;
  uint64_t last_generation_ = 0U;
};

extern template class ExecSlot<512, 32>;
extern template class ExecSlot<64, 16>;
extern template class SlotPool<512, 32>;
extern template class SlotPool<64, 16>;
#if defined(__aarch64__)
extern template class ExecSlot<24, 16>;
extern template class SlotPool<24, 16>;
using MiniIslandPool = SlotPool<24, 16>;
using MiniIslandSlot = ExecSlot<24, 16>;
#else
extern template class ExecSlot<8, 16>;
extern template class SlotPool<8, 16>;
using MiniIslandPool = SlotPool<8, 16>;
using MiniIslandSlot = ExecSlot<8, 16>;
#endif

using TrampolinePool = SlotPool<512, 32>;
using IslandPool = SlotPool<64, 16>;
using TrampolineSlot = ExecSlot<512, 32>;
using IslandSlot = ExecSlot<64, 16>;

static_assert(std::is_trivially_destructible_v<TrampolinePool>,
              "TrampolinePool must remain trivially destructible");
static_assert(std::is_trivially_destructible_v<IslandPool>,
              "IslandPool must remain trivially destructible");
static_assert(std::is_trivially_destructible_v<MiniIslandPool>,
              "MiniIslandPool must remain trivially destructible");

[[nodiscard]] TrampolinePool& trampoline_pool();
[[nodiscard]] IslandPool& island_pool();
[[nodiscard]] MiniIslandPool& mini_island_pool();
[[nodiscard]] bool pools_idle();
[[nodiscard]] bool pools_strictly_empty() noexcept;
void drain_all_retired(bool force = false);
[[nodiscard]] bool finalize_all_tx_pool_pages(pid_t tid) noexcept;
[[nodiscard]] bool finalize_all_foreign_tx_pool_pages(pid_t keep_tid) noexcept;
void notify_all_pools_parent_forked() noexcept;
void sanitize_all_pools_after_fork_child(pid_t parent_tid, pid_t child_tid) noexcept;
void set_pools_host_fork_dispatcher_active(bool active) noexcept;
[[nodiscard]] bool pools_registered_native_atfork() noexcept;
void invalidate_elf_gaps_in_range(uintptr_t start, size_t size, uint64_t instance_token) noexcept;
[[nodiscard]] int32_t set_pool_policy_internal(const yukiihook_c_pool_policy* policy) noexcept;
[[nodiscard]] int32_t get_pool_policy_internal(yukiihook_c_pool_policy* out_policy) noexcept;
[[nodiscard]] int32_t enumerate_owned_mappings_internal(yukiihook_c_owned_mapping* out_records,
                                                        size_t capacity,
                                                        size_t* out_total) noexcept;

}  // namespace yukiihook

#pragma GCC visibility pop

#endif  // YUKIIHOOK_SRC_INTERNAL_POOL_HPP_
