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

#include "arch/x86.hpp"
#include "internal/arena.hpp"
#include "internal/config.hpp"
#include "yukiihook.h"

#pragma GCC visibility push(hidden)

namespace yukiihook {

enum class PoolCommitMode : uint8_t { kImmediate = 0, kDeferToTx = 1 };

// Result for an exclusively owned, unqueued slot receipt. Generation identifies
// the pool page, not arbitrary slot ABA. Neither success result admits execution.
enum class SlotReleaseResult : uint8_t { kConsumed, kNoLongerOwned, kRetained };

namespace alloc_detail {

using SlotAcceptCallback = bool (*)(uintptr_t, void*) noexcept;

[[nodiscard]] uint64_t monotonic_ns();
[[nodiscard]] bool raw_mprotect(void* addr, size_t size, int prot);

__attribute__((always_inline)) inline void copy_executable_bytes(void* destination,
                                                                 const uint8_t* source,
                                                                 size_t size) {
  auto* dst = static_cast<volatile uint8_t*>(destination);
  for (size_t i = 0; i != size; ++i) {
#if defined(__x86_64__) || defined(__i386__)
    // Executable mappings are instruction storage. Compiler-inserted stores can
    // touch a sanitizer's read-only code shadow before reaching the real byte.
    // The caller still owns quiescence, fault recovery and instruction sync.
    const uint8_t value = source[i];
    asm volatile("movb %1,%0" : "=m"(dst[i]) : "q"(value) : "memory");
#else
    dst[i] = source[i];
#endif
  }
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
#if defined(__linux__) && \
    (defined(__aarch64__) || defined(__arm__) || defined(__x86_64__) || defined(__i386__))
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

struct IntelCodeRange {
  uint64_t begin = 0;
  uint64_t end = 0;
};

// Conservatively checks static references using complete, sorted ELF function
// extents. Exact aliases are allowed. Uncovered bytes must be 90/CC/00 padding;
// unknown instructions, indirect transfers and inconsistent extents reject the
// proof. This does not establish that the excluded function is dead: its phase,
// active-thread and image-lifetime checks remain the caller's responsibility.
// Returns true on a reference OR insufficient evidence. Buffers must be readable.
[[nodiscard]] bool intel_buffer_has_external_ref_to_cave(arch::x86::Mode mode, const uint8_t* bytes,
                                                         size_t size, uint64_t address,
                                                         const IntelCodeRange* functions,
                                                         size_t count, uint64_t sym_begin,
                                                         uint64_t sym_end, uint64_t cave_begin,
                                                         uint64_t cave_end) noexcept;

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
#if YUKIIHOOK_PROFILE_LITE
  static constexpr size_t kInlineCap = 32U;
#else
  static constexpr size_t kInlineCap = 256U;
#endif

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

namespace pool_detail {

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

struct UnpooledPage {
  void* base = nullptr;
  size_t page_size = 0;
  uint64_t generation = 0;
  int exec_prot = 0;
  bool is_rx = false;
  bool unusable = false;
};

struct RetiredSlot {
  void* addr = nullptr;
  bool pooled = false;
  uint16_t ret_guard_lo_off = 0U;
  uint16_t ret_guard_hi_off = 0U;
  uint64_t ready_ns = 0;
  uint64_t generation = 0;
};

struct DynPageSegment;
struct RetiredChunk;

}  // namespace pool_detail

class SlotPoolCore;

class RawExecSlot {
 public:
  constexpr RawExecSlot() noexcept = default;
  constexpr RawExecSlot(SlotPoolCore* pool, const void* cfg, void* addr, void* page_base,
                        void* write_base, size_t page_size, int exec_prot, bool pooled,
                        bool fresh_page, bool elf_gap = false, uint64_t generation = 0U) noexcept
      : pool_(pool),
        cfg_(cfg),
        addr_(addr),
        page_base_(page_base),
        write_base_(write_base),
        page_size_(page_size),
        generation_(generation),
        exec_prot_(exec_prot),
        pooled_(pooled),
        fresh_page_(fresh_page),
        elf_gap_(elf_gap) {}
  RawExecSlot(const RawExecSlot&) = delete;
  RawExecSlot& operator=(const RawExecSlot&) = delete;
  RawExecSlot(RawExecSlot&& other) noexcept;
  RawExecSlot& operator=(RawExecSlot&& other) noexcept;
  ~RawExecSlot() { reset(); }

  [[nodiscard]] explicit operator bool() const noexcept { return addr_ != nullptr; }
  [[nodiscard]] void* get() const noexcept { return addr_; }
  [[nodiscard]] void* page_base() const noexcept { return page_base_; }
  [[nodiscard]] void* write_base() const noexcept { return write_base_; }
  [[nodiscard]] size_t page_size() const noexcept { return page_size_; }
  [[nodiscard]] uint64_t generation() const noexcept { return generation_; }
  [[nodiscard]] int exec_prot() const noexcept { return exec_prot_; }
  [[nodiscard]] bool is_pooled() const noexcept { return pooled_; }
  [[nodiscard]] bool is_fresh_page() const noexcept { return fresh_page_; }
  [[nodiscard]] bool is_elf_gap() const noexcept { return elf_gap_; }

  [[nodiscard]] void* release(bool* pooled_out = nullptr, uint64_t* gen_out = nullptr) noexcept;
  void reset();

 private:
  void clear_fields() noexcept;

  SlotPoolCore* pool_ = nullptr;
  const void* cfg_ = nullptr;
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

class SlotPoolCore {
 public:
  static constexpr size_t kMaxSlotSize = 512U;
  static constexpr size_t kMaxSlotsPerPage = 256U;
  static constexpr uint64_t kDefaultGraceNs = 5000000000ULL;

  struct Config {
    uint16_t slot_size;
    uint16_t head_page_cap;
    uint16_t dyn_page_cap;
    uint16_t inline_retired_cap;
    const pool_detail::PoolPage* (*head_pages)(const SlotPoolCore&) noexcept;
    pool_detail::RetiredSlot* (*inline_retired)(SlotPoolCore&) noexcept;
  };

  constexpr SlotPoolCore() noexcept = default;
  SlotPoolCore(const SlotPoolCore&) = delete;
  SlotPoolCore& operator=(const SlotPoolCore&) = delete;

  [[nodiscard]] bool query_slot_origin(const Config& cfg, const void* slot_addr,
                                       uint64_t expected_gen, SlotOriginInfo* out) noexcept;
  [[nodiscard]] RawExecSlot alloc_near_erased(
      const Config& cfg, uintptr_t min_addr, uintptr_t max_addr, uintptr_t preferred, int exec_prot,
      alloc_detail::SlotAcceptCallback accept_fn, void* accept_ctx, bool allow_mprotect_reuse,
      bool allow_elf_gaps, bool allow_dead_init_caves, bool allow_dl_iterate, pid_t tx_tid);
  [[nodiscard]] RawExecSlot alloc_any_erased(const Config& cfg, int exec_prot,
                                             alloc_detail::SlotAcceptCallback accept_fn,
                                             void* accept_ctx, bool allow_mprotect_reuse,
                                             pid_t tx_tid);
  [[nodiscard]] bool commit_slot_raw(const Config& cfg, const RawExecSlot& slot,
                                     const uint8_t* staging, size_t size, bool* indeterminate_out,
                                     PoolCommitMode mode);
  [[nodiscard]] bool finalize_tx_pages_for_tid(const Config& cfg, pid_t tid) noexcept;
  [[nodiscard]] bool finalize_foreign_tx_pages(const Config& cfg, pid_t keep_tid) noexcept;
  void retire_slot_expected(const Config& cfg, void* addr, bool pooled, uint64_t expected_gen,
                            bool defer, uint64_t grace_ns, uint16_t ret_guard_lo_off,
                            uint16_t ret_guard_hi_off);
  void retire_published_slot_expected(const Config& cfg, void* addr, bool pooled,
                                      uint64_t expected_gen, bool single_thread,
                                      uint16_t ret_guard_lo_off, uint16_t ret_guard_hi_off);
  void release_slot_expected(const Config& cfg, void* addr, bool pooled, uint64_t expected_gen);
  // Does not drain unrelated retired slots. A pooled receipt needs its nonzero
  // generation and exact slot start. Retained keeps the caller's cleanup ledger;
  // failed scrub/permission/sync/munmap is not consumption. A callback fork stops
  // checked cleanup, but callers must still check process/fork ownership before
  // interpreting any result or clearing their fields.
  [[nodiscard]] SlotReleaseResult release_slot_expected_checked(const Config& cfg, void* addr,
                                                                bool pooled, uint64_t expected_gen);
  [[nodiscard]] uint64_t query_slot_generation(const Config& cfg, const void* addr) noexcept;
  void notify_parent_forked(const Config& cfg) noexcept;
  void sanitize_after_fork_child(const Config& cfg, pid_t parent_tid, pid_t child_tid) noexcept;
  [[nodiscard]] bool atomic_patch_live_literal(const Config& cfg, void* slot_addr,
                                               size_t byte_offset, uintptr_t new_value) noexcept;
  void drain_retired(const Config& cfg, bool force);
  void invalidate_range(const Config& cfg, uintptr_t start, size_t size,
                        uint64_t instance_token) noexcept;
  void set_slot_bypassed_expected(const Config& cfg, void* addr, bool pooled, uint64_t expected_gen,
                                  bool bypassed) noexcept;
  [[nodiscard]] bool idle(const Config& cfg);
  [[nodiscard]] bool strictly_empty(const Config& cfg) noexcept;
  [[nodiscard]] size_t active_page_count(const Config& cfg);
  [[nodiscard]] bool has_dual_mapped_pages(const Config& cfg);
  [[nodiscard]] bool contains_address(const Config& cfg, uintptr_t addr, size_t len) noexcept;
  void enumerate_mappings_erased(const Config& cfg, uint32_t rx_kind, uint32_t rw_kind,
                                 void (*emit)(const yukiihook_c_owned_mapping&, void*) noexcept,
                                 void* ctx);
  [[nodiscard]] bool try_enumerate_mappings_erased(
      const Config& cfg, uint32_t rx_kind, uint32_t rw_kind,
      void (*emit)(const yukiihook_c_owned_mapping&, void*) noexcept, void* ctx) noexcept;

 private:
  friend class RawExecSlot;
  struct ScopedPoolLocks;
  struct SegmentCursor;
  struct ConstSegmentCursor;

  [[nodiscard]] pool_detail::PoolPage* head_pages(const Config& cfg) noexcept {
    return const_cast<pool_detail::PoolPage*>(cfg.head_pages(*this));
  }
  [[nodiscard]] const pool_detail::PoolPage* head_pages(const Config& cfg) const noexcept {
    return cfg.head_pages(*this);
  }
  [[nodiscard]] SegmentCursor first_segment(const Config& cfg) noexcept;
  [[nodiscard]] ConstSegmentCursor first_segment_const(const Config& cfg) const noexcept;

  void enumerate_mappings_locked(const Config& cfg, uint32_t rx_kind, uint32_t rw_kind,
                                 void (*emit)(const yukiihook_c_owned_mapping&, void*) noexcept,
                                 void* ctx) const noexcept;
  [[nodiscard]] bool privatize_fork_shared_page_locked(pool_detail::PoolPage& page) noexcept;
  [[nodiscard]] static bool verify_borrowed_page_vma(const pool_detail::PoolPage& page,
                                                     bool allow_provider = true,
                                                     uint64_t preverified_token = 0U,
                                                     bool have_preverified_token = false) noexcept;
  static void refresh_borrowed_gap_prot_locked(pool_detail::PoolPage& page) noexcept;
  [[nodiscard]] static bool slot_used(const pool_detail::PoolPage& page, size_t index) noexcept;
  [[nodiscard]] static bool slot_poisoned(const pool_detail::PoolPage& page, size_t index) noexcept;
  static void mark_slot_poisoned(pool_detail::PoolPage& page, size_t index) noexcept;
  static void mark_slot(pool_detail::PoolPage& page, size_t index, bool used) noexcept;
  [[nodiscard]] static bool page_empty(const pool_detail::PoolPage& page) noexcept;
  [[nodiscard]] pool_detail::PoolPage* find_page_by_slot_locked(const Config& cfg,
                                                                const void* slot_addr) noexcept;
  [[nodiscard]] pool_detail::UnpooledPage* find_unpooled_page_locked(
      const void* slot_addr) noexcept;
  [[nodiscard]] const pool_detail::UnpooledPage* find_unpooled_page_locked(
      const void* slot_addr) const noexcept;
  [[nodiscard]] pool_detail::UnpooledPage* allocate_unpooled_page_locked() noexcept;
  void prune_empty_segments_locked() noexcept;
  [[nodiscard]] pool_detail::PoolPage* allocate_page_entry_locked(const Config& cfg) noexcept;
  SlotReleaseResult release_slot_locked(const Config& cfg, void* addr, bool pooled,
                                        uint64_t expected_gen, bool checked = false);
  void enqueue_retired_locked(const Config& cfg,
                              const pool_detail::RetiredSlot& slot_entry) noexcept;
  [[nodiscard]] bool verify_peer_ret_guards_locked(const Config& cfg,
                                                   const pool_detail::RetiredSlot* batch,
                                                   size_t batch_count) noexcept;
  void drain_retired_locked(const Config& cfg, bool force);
  [[nodiscard]] RawExecSlot register_fresh_page(const Config& cfg, void* fresh_exec,
                                                void* fresh_write, size_t page_size, int exec_prot,
                                                pid_t tx_tid = 0, uint64_t created_memfd_epoch = 0);
  [[nodiscard]] RawExecSlot try_borrow_elf_gap(const Config& cfg, uintptr_t min_addr,
                                               uintptr_t max_addr, uintptr_t preferred,
                                               size_t page_size, int exec_prot,
                                               alloc_detail::SlotAcceptCallback accept_fn,
                                               void* accept_ctx, bool allow_dl_iterate) noexcept;
  [[nodiscard]] RawExecSlot try_borrow_dead_init_cave(const Config& cfg, uintptr_t min_addr,
                                                      uintptr_t max_addr, uintptr_t preferred,
                                                      size_t page_size,
                                                      alloc_detail::SlotAcceptCallback accept_fn,
                                                      void* accept_ctx) noexcept;
  [[nodiscard]] uint64_t alloc_generation_locked() noexcept;

  static constexpr size_t kMaxUnpooledPages = 64U;
  arena::InternalMutex mutex_{};
  std::atomic<bool> needs_patch_lock_{false};
  pool_detail::DynPageSegment* next_segment_ = nullptr;
  pool_detail::UnpooledPage unpooled_pages_[kMaxUnpooledPages]{};
  size_t retired_count_ = 0U;
  uint32_t draining_in_progress_ = 0U;
  pool_detail::RetiredChunk* overflow_head_ = nullptr;
  pool_detail::RetiredChunk* overflow_tail_ = nullptr;
  uint64_t last_generation_ = 0U;
};

static_assert(std::is_trivially_destructible_v<SlotPoolCore>,
              "SlotPoolCore must remain trivially destructible");
static_assert(std::is_standard_layout_v<SlotPoolCore>, "SlotPoolCore must remain standard-layout");

template <size_t SlotSize, size_t MaxPages>
class SlotPool;

template <size_t SlotSize, size_t MaxPages>
class ExecSlot : public RawExecSlot {
 public:
  constexpr ExecSlot() noexcept = default;
  ExecSlot(RawExecSlot&& raw) noexcept : RawExecSlot(std::move(raw)) {}
  ExecSlot(SlotPool<SlotSize, MaxPages>* pool, void* addr, void* page_base, void* write_base,
           size_t page_size, int exec_prot, bool pooled, bool fresh_page, bool elf_gap = false,
           uint64_t generation = 0U) noexcept;
  ExecSlot(const ExecSlot&) = delete;
  ExecSlot& operator=(const ExecSlot&) = delete;
  ExecSlot(ExecSlot&&) noexcept = default;
  ExecSlot& operator=(ExecSlot&&) noexcept = default;
};

template <size_t SlotSize, size_t MaxPages>
class SlotPool {
  static_assert(SlotSize > 0U && SlotSize <= SlotPoolCore::kMaxSlotSize,
                "SlotSize must fit within SlotPoolCore::kMaxSlotSize");
  static_assert(MaxPages > 0U && MaxPages <= UINT16_MAX, "MaxPages must fit within uint16_t");

 public:
#if YUKIIHOOK_PROFILE_LITE
  static constexpr size_t kInlineRetired = 32U;
#else
  static constexpr size_t kInlineRetired = 256U;
#endif

  [[nodiscard]] SlotPoolCore* core_ptr() noexcept { return &storage_.core; }
  [[nodiscard]] static constexpr const SlotPoolCore::Config& pool_config() noexcept {
    return kConfig;
  }

  [[nodiscard]] bool query_slot_origin(const void* slot_addr, uint64_t expected_gen,
                                       SlotOriginInfo* out) noexcept {
    return storage_.core.query_slot_origin(kConfig, slot_addr, expected_gen, out);
  }

  template <typename AcceptFn>
  [[nodiscard]] ExecSlot<SlotSize, MaxPages> alloc_near(
      uintptr_t min_addr, uintptr_t max_addr, uintptr_t preferred, int exec_prot, AcceptFn accept,
      bool allow_mprotect_reuse = true, bool allow_elf_gaps = false,
      bool allow_dead_init_caves = false, bool allow_dl_iterate = true, pid_t tx_tid = 0) {
    return ExecSlot<SlotSize, MaxPages>(storage_.core.alloc_near_erased(
        kConfig, min_addr, max_addr, preferred, exec_prot,
        +[](uintptr_t addr, void* ctx) noexcept -> bool {
          return (*static_cast<AcceptFn*>(ctx))(addr);
        },
        &accept, allow_mprotect_reuse, allow_elf_gaps, allow_dead_init_caves, allow_dl_iterate,
        tx_tid));
  }

  template <typename AcceptFn>
  [[nodiscard]] ExecSlot<SlotSize, MaxPages> alloc_any(int exec_prot, AcceptFn accept,
                                                       bool allow_mprotect_reuse = true,
                                                       pid_t tx_tid = 0) {
    return ExecSlot<SlotSize, MaxPages>(storage_.core.alloc_any_erased(
        kConfig, exec_prot,
        +[](uintptr_t addr, void* ctx) noexcept -> bool {
          return (*static_cast<AcceptFn*>(ctx))(addr);
        },
        &accept, allow_mprotect_reuse, tx_tid));
  }

  [[nodiscard]] bool commit_slot(const ExecSlot<SlotSize, MaxPages>& slot, const uint8_t* staging,
                                 size_t size, bool* indeterminate_out = nullptr,
                                 PoolCommitMode mode = PoolCommitMode::kImmediate) {
    return storage_.core.commit_slot_raw(kConfig, slot, staging, size, indeterminate_out, mode);
  }
  [[nodiscard]] bool finalize_tx_pages_for_tid(pid_t tid) noexcept {
    return storage_.core.finalize_tx_pages_for_tid(kConfig, tid);
  }
  [[nodiscard]] bool finalize_foreign_tx_pages(pid_t keep_tid) noexcept {
    return storage_.core.finalize_foreign_tx_pages(kConfig, keep_tid);
  }
  void retire_slot_expected(void* addr, bool pooled, uint64_t expected_gen, bool defer,
                            uint64_t grace_ns = SlotPoolCore::kDefaultGraceNs,
                            uint16_t ret_guard_lo_off = 0U, uint16_t ret_guard_hi_off = 0U) {
    storage_.core.retire_slot_expected(kConfig, addr, pooled, expected_gen, defer, grace_ns,
                                       ret_guard_lo_off, ret_guard_hi_off);
  }
  void retire_slot(void* addr, bool pooled, bool defer,
                   uint64_t grace_ns = SlotPoolCore::kDefaultGraceNs) {
    retire_slot_expected(addr, pooled, 0U, defer, grace_ns);
  }
  void retire_published_slot_expected(void* addr, bool pooled, uint64_t expected_gen,
                                      bool single_thread, uint16_t ret_guard_lo_off = 0U,
                                      uint16_t ret_guard_hi_off = 0U) {
    storage_.core.retire_published_slot_expected(kConfig, addr, pooled, expected_gen, single_thread,
                                                 ret_guard_lo_off, ret_guard_hi_off);
  }
  void retire_published_slot(void* addr, bool pooled, bool single_thread) {
    retire_published_slot_expected(addr, pooled, 0U, single_thread);
  }
  void release_slot(void* addr, bool pooled) { retire_slot(addr, pooled, false); }
  void release_slot_expected(void* addr, bool pooled, uint64_t expected_gen) {
    storage_.core.release_slot_expected(kConfig, addr, pooled, expected_gen);
  }
  [[nodiscard]] SlotReleaseResult release_slot_expected_checked(void* addr, bool pooled,
                                                                uint64_t expected_gen) {
    return storage_.core.release_slot_expected_checked(kConfig, addr, pooled, expected_gen);
  }
  [[nodiscard]] uint64_t query_slot_generation(const void* addr) noexcept {
    return storage_.core.query_slot_generation(kConfig, addr);
  }
  void notify_parent_forked() noexcept { storage_.core.notify_parent_forked(kConfig); }
  void sanitize_after_fork_child(pid_t parent_tid, pid_t child_tid) noexcept {
    storage_.core.sanitize_after_fork_child(kConfig, parent_tid, child_tid);
  }
  [[nodiscard]] bool atomic_patch_live_literal(void* slot_addr, size_t byte_offset,
                                               uintptr_t new_value) noexcept {
    return storage_.core.atomic_patch_live_literal(kConfig, slot_addr, byte_offset, new_value);
  }
  void drain_retired(bool force = false) { storage_.core.drain_retired(kConfig, force); }
  void invalidate_range(uintptr_t start, size_t size, uint64_t instance_token) noexcept {
    storage_.core.invalidate_range(kConfig, start, size, instance_token);
  }
  void set_slot_bypassed_expected(void* addr, bool pooled, uint64_t expected_gen,
                                  bool bypassed) noexcept {
    storage_.core.set_slot_bypassed_expected(kConfig, addr, pooled, expected_gen, bypassed);
  }
  [[nodiscard]] bool idle() { return storage_.core.idle(kConfig); }
  [[nodiscard]] bool strictly_empty() noexcept { return storage_.core.strictly_empty(kConfig); }
  [[nodiscard]] size_t active_page_count() { return storage_.core.active_page_count(kConfig); }
  [[nodiscard]] bool has_dual_mapped_pages() {
    return storage_.core.has_dual_mapped_pages(kConfig);
  }
  [[nodiscard]] bool contains_address(uintptr_t addr, size_t len = 1U) noexcept {
    return storage_.core.contains_address(kConfig, addr, len);
  }

  template <typename EmitFn>
  void enumerate_mappings(uint32_t rx_kind, uint32_t rw_kind, EmitFn&& emit) {
    storage_.core.enumerate_mappings_erased(
        kConfig, rx_kind, rw_kind,
        +[](const yukiihook_c_owned_mapping& rec, void* ctx) noexcept {
          (*static_cast<std::remove_reference_t<EmitFn>*>(ctx))(rec);
        },
        const_cast<void*>(static_cast<const void*>(&emit)));
  }

  template <typename EmitFn>
  [[nodiscard]] bool try_enumerate_mappings(uint32_t rx_kind, uint32_t rw_kind,
                                            EmitFn&& emit) noexcept {
    return storage_.core.try_enumerate_mappings_erased(
        kConfig, rx_kind, rw_kind,
        +[](const yukiihook_c_owned_mapping& rec, void* ctx) noexcept {
          (*static_cast<std::remove_reference_t<EmitFn>*>(ctx))(rec);
        },
        const_cast<void*>(static_cast<const void*>(&emit)));
  }

 private:
  static constexpr size_t head_page_capacity() noexcept {
    return YUKIIHOOK_PROFILE_LITE && MaxPages > 8U ? 8U : MaxPages;
  }

  struct Storage {
    SlotPoolCore core{};
    pool_detail::PoolPage head_pages[head_page_capacity()]{};
    pool_detail::RetiredSlot retired[kInlineRetired]{};
  };
  static_assert(std::is_standard_layout_v<Storage>, "SlotPool::Storage must be standard-layout");
  static_assert(offsetof(Storage, core) == 0U, "SlotPool::Storage must place SlotPoolCore at 0");
  static_assert(kInlineRetired > 0U && kInlineRetired <= UINT16_MAX,
                "kInlineRetired must fit within uint16_t");

  // The first member of a standard-layout object is pointer-interconvertible with its owner.
  static const pool_detail::PoolPage* storage_pages(const SlotPoolCore& core) noexcept {
    return reinterpret_cast<const Storage*>(&core)->head_pages;
  }
  static pool_detail::RetiredSlot* storage_retired(SlotPoolCore& core) noexcept {
    return reinterpret_cast<Storage*>(&core)->retired;
  }

  // RawExecSlot retains this address. NDK r30 diagnoses the dependent initializer
  // before instantiation, even though constexpr requires constant initialization.
  // NOLINTNEXTLINE(bugprone-dynamic-static-initializers)
  static constexpr SlotPoolCore::Config kConfig{
      static_cast<uint16_t>(SlotSize),
      static_cast<uint16_t>(head_page_capacity()),
      static_cast<uint16_t>(MaxPages),
      static_cast<uint16_t>(kInlineRetired),
      storage_pages,
      storage_retired,
  };
  static_assert(kConfig.head_page_cap == std::extent_v<decltype(Storage::head_pages)> &&
                kConfig.inline_retired_cap == std::extent_v<decltype(Storage::retired)>);

  Storage storage_{};
};

template <size_t SlotSize, size_t MaxPages>
inline ExecSlot<SlotSize, MaxPages>::ExecSlot(SlotPool<SlotSize, MaxPages>* pool, void* addr,
                                              void* page_base, void* write_base, size_t page_size,
                                              int exec_prot, bool pooled, bool fresh_page,
                                              bool elf_gap, uint64_t generation) noexcept
    : RawExecSlot(pool != nullptr ? pool->core_ptr() : nullptr,
                  pool != nullptr ? &SlotPool<SlotSize, MaxPages>::pool_config() : nullptr, addr,
                  page_base, write_base, page_size, exec_prot, pooled, fresh_page, elf_gap,
                  generation) {}

#if defined(__aarch64__)
using MiniIslandPool = SlotPool<24, 16>;
using MiniIslandSlot = ExecSlot<24, 16>;
#else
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
