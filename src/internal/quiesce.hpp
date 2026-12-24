// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Rouyashiki <https://rouyashiki.org>

#ifndef YUKIIHOOK_SRC_INTERNAL_QUIESCE_HPP_
#define YUKIIHOOK_SRC_INTERNAL_QUIESCE_HPP_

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

namespace quiesce_detail {

inline constexpr size_t kMaxDynamicPeerThreads = 32768U;
inline constexpr size_t kEpochSlots = 8U;
#if YUKIIHOOK_PROFILE_LITE
inline constexpr uint32_t kInlineRecordedPeers = 64U;
#else
inline constexpr uint32_t kInlineRecordedPeers = 512U;
#endif

inline constexpr uint32_t kRelocClearBtype = 1U << 0U;
inline constexpr uint32_t kRelocClearIt = 1U << 1U;

struct PcRelocEntry {
  uintptr_t src_pc = 0U;
  uintptr_t dst_pc = 0U;
  uint32_t flags = 0U;
};

struct GuardRange {
  uintptr_t start = 0;
  uintptr_t end = 0;
  uintptr_t ret_start = 0;
  uintptr_t ret_end = 0;
  const PcRelocEntry* relocs = nullptr;
  size_t reloc_count = 0U;
  bool allow_pc_migration = false;
};

struct PausedPeerFrame {
  std::atomic<pid_t> tid{0};
  std::atomic<uint32_t> epoch{0U};
  std::atomic<uintptr_t> pc{0};
  std::atomic<uintptr_t> sp{0};
  std::atomic<uintptr_t> lr{0};
  std::atomic<uint64_t> arch_flags{0};
  std::atomic<uintptr_t> redirect_pc{0};
  std::atomic<uint32_t> redirect_flags{0};
  std::atomic<uint32_t> on_altstack{0};
  std::atomic<const void*> uctx{nullptr};
};

// Private guard-scoped identity. Borrowed context is never a write permit.
struct PausedPeerIdentity {
  uint64_t guard_generation = 0U;
  pid_t process_id = 0;
  pid_t guard_tid = 0;
  uint32_t epoch = 0U;
  uint32_t peer_index = 0U;
  pid_t tid = 0;
  uintptr_t source_pc = 0U;
  uintptr_t source_sp = 0U;
  const void* native_context = nullptr;
  uint64_t arch_flags = 0U;
};

struct PreparedPeerBinding {
  PausedPeerIdentity peer{};
  uint64_t binding_generation = 0U;
  uintptr_t previous_destination = 0U;
  uintptr_t prepared_destination = 0U;
  uint32_t flags = 0U;
  uint32_t previous_flags = 0U;
};

enum class BindPeerResult : uint8_t {
  kReady,
  kStaleIdentity,
  kNotStaged,
  kDestinationConflict,
  kAlreadySealedOrCommitted,
  kCapacity,
  kInvalidDestination
};

struct PendingMigration {
  uint32_t peer_index;
  uintptr_t dst_pc;
  uint32_t flags;
  PausedPeerIdentity prepared_peer{};
  uintptr_t previous_destination = 0U;
  uint32_t previous_flags = 0U;
  uint64_t binding_generation = 0U;
};

struct PendingMigrationBuffer {
#if YUKIIHOOK_PROFILE_LITE
  static constexpr size_t kInlineCap = 16U;
#else
  static constexpr size_t kInlineCap = 64U;
#endif
  PendingMigration inline_items[kInlineCap];
  PendingMigration* items = inline_items;
  size_t count = 0U;
  size_t capacity = kInlineCap;
  void* mapped = nullptr;
  size_t mapped_bytes = 0U;

  PendingMigrationBuffer() noexcept = default;
  PendingMigrationBuffer(const PendingMigrationBuffer&) = delete;
  PendingMigrationBuffer& operator=(const PendingMigrationBuffer&) = delete;
  ~PendingMigrationBuffer() { reset(); }

  void clear() noexcept { count = 0U; }
  void reset() noexcept;
  [[nodiscard]] bool push(const PendingMigration& m) noexcept;
};

struct QuiesceState {
  arena::InternalMutex mutex{};
  // Protected by mutex. Inherited, never reset at fork; zero is invalid.
  uint64_t management_generation = 0U;
  std::atomic<uint32_t> phase{0U};
  std::atomic<uint32_t> active_epoch{0};
  std::atomic<uint32_t> entered[kEpochSlots]{};
  std::atomic<uint32_t> exited[kEpochSlots]{};
  std::atomic<uint32_t> in_handler{0};
  std::atomic<bool> use_sigqueue{false};
  std::atomic<uint32_t> paused_count{0};
  std::atomic<uint32_t> paused_overflow{0};
  std::atomic<PausedPeerFrame*> active_paused{nullptr};
  std::atomic<uint32_t> active_paused_cap{0U};
  std::atomic<uint64_t> total_pc_migrations{0ULL};
  PausedPeerFrame inline_paused[kInlineRecordedPeers]{};
  PausedPeerFrame* dyn_paused = nullptr;
  size_t dyn_paused_bytes = 0U;
  uint32_t dyn_paused_cap = 0U;
  int installed_sig = 0;
  bool has_unacked_signal = false;
  bool ignore_installed_for_restore = false;
  struct sigaction old_action{};

  [[nodiscard]] uint32_t* phase_futex_word() noexcept {
    return reinterpret_cast<uint32_t*>(&phase);
  }
};

static_assert(std::is_trivially_destructible_v<QuiesceState>,
              "QuiesceState must remain trivially destructible");
static_assert(sizeof(std::atomic<uint32_t>) == sizeof(uint32_t), "quiesce phase futex word layout");
static_assert(std::atomic<uint32_t>::is_always_lock_free, "quiesce counters must be lock-free");
static_assert(std::atomic<uintptr_t>::is_always_lock_free, "quiesce guard range must be lock-free");
static_assert(std::atomic<bool>::is_always_lock_free, "quiesce sigqueue flag must be lock-free");
static_assert(std::atomic<PausedPeerFrame*>::is_always_lock_free,
              "quiesce paused buffer pointer must be lock-free");

QuiesceState& state();
[[nodiscard]] uint64_t total_pc_migrations() noexcept;
// Read-only Intel kernel action check. libc may report a user handler while
// installing a proxy which later supplies a copied, non-resumable ucontext.
[[nodiscard]] bool kernel_handler_matches(int sig, uintptr_t expected_handler) noexcept;
using SigactionExchange = int (*)(int, const struct sigaction*, struct sigaction*);
#if defined(__linux__) && (defined(__x86_64__) || defined(__i386__))
void quiesce_handler(int sig, siginfo_t* info, void* uctx) asm("yukiihook_quiesce_signal_entry");
#else
void quiesce_handler(int sig, siginfo_t* info, void* uctx);
#endif
[[nodiscard]] uint64_t quiesce_handler_entries() noexcept;
[[nodiscard]] bool is_known_non_primary_stack_vma(const char* path) noexcept;
[[nodiscard]] bool is_verified_android_primary_stack_vma(const char* path) noexcept;
// Keeps the action ledger on query/restore failure, including a temporary IGN.
void uninstall_quiesce_signal_locked(QuiesceState& st,
                                     SigactionExchange exchange = &::sigaction) noexcept;
[[nodiscard]] bool ensure_paused_capacity_locked(QuiesceState& st, uint32_t min_cap) noexcept;
void release_dynamic_paused_locked(QuiesceState& st) noexcept;
void apply_pc_redirect(void* raw_uctx, uintptr_t dst_pc, uint32_t flags) noexcept;
[[nodiscard]] bool query_peer_sig_blk(pid_t tid, uint64_t* out_sig_blk,
                                      char* out_state = nullptr) noexcept;
[[nodiscard]] bool is_peer_sleeping_with_sig_blocked(pid_t tid, int sig) noexcept;
[[nodiscard]] bool tid_alive(pid_t pid, pid_t tid);

}  // namespace quiesce_detail

class QuiesceGuard {
 public:
  QuiesceGuard() = default;
  QuiesceGuard(const QuiesceGuard&) = delete;
  QuiesceGuard& operator=(const QuiesceGuard&) = delete;
  QuiesceGuard(QuiesceGuard&&) = delete;
  QuiesceGuard& operator=(QuiesceGuard&&) = delete;
  ~QuiesceGuard() { release(); }

  [[nodiscard]] bool acquire(uintptr_t guard_start = 0, uintptr_t guard_end = 0,
                             uintptr_t ret_guard_start = 0, uintptr_t ret_guard_end = 0,
                             const quiesce_detail::PcRelocEntry* relocs = nullptr,
                             size_t reloc_count = 0U);
  [[nodiscard]] bool acquire_batch(const quiesce_detail::GuardRange* ranges, size_t count);

  // Management-only opt-in, before acquire. Preallocates/prefaults the complete
  // pending budget; this mode never grows the buffer while peers are paused.
  // Prepared destinations must already be executable, held and ABI/CFI-ready;
  // this writer authenticates the peer, not arbitrary destination code.
  [[nodiscard]] bool arm_prepared_migrations(size_t max_peers) noexcept;
  [[nodiscard]] quiesce_detail::BindPeerResult try_bind_prepared_peer(
      const quiesce_detail::PausedPeerIdentity& peer, uintptr_t expected_previous_destination,
      uintptr_t prepared_destination, uint32_t flags,
      quiesce_detail::PreparedPeerBinding* output) noexcept;
  [[nodiscard]] bool seal_prepared_batch(size_t expected_count) noexcept;
  // Only after management has proved no target write/entry, or confirmed rollback.
  // Terminal and idempotent before any commit attempt. Does not release CALL owners.
  [[nodiscard]] bool cancel_prepared_batch_before_commit() noexcept;
  [[nodiscard]] uint64_t prepared_guard_generation() const noexcept {
    return prepared_mode_ != PreparedMode::kLegacy && prepared_context_valid() ? guard_generation_
                                                                               : 0U;
  }
  template <typename Fn>
  void for_each_prepared_peer(Fn&& fn) const noexcept {
    for_each_prepared_peer_erased(
        +[](const quiesce_detail::PausedPeerIdentity& peer, void* context) noexcept {
          (*static_cast<std::remove_reference_t<Fn>*>(context))(peer);
        },
        const_cast<void*>(static_cast<const void*>(&fn)));
  }

  size_t commit_migrations() noexcept;
  size_t commit_migrations_for_range(uintptr_t start, uintptr_t end) noexcept;
  [[nodiscard]] size_t count_staged_migrations_for_range(uintptr_t start,
                                                         uintptr_t end) const noexcept;
  [[nodiscard]] size_t staged_migration_count() const noexcept { return pending_migrations_.count; }
  [[nodiscard]] bool signal_context_unverified() const noexcept {
    return signal_context_unverified_;
  }

  template <typename Fn>
  void for_each_paused_peer(Fn&& fn) const noexcept {
    for_each_paused_peer_erased(
        +[](pid_t tid, uintptr_t sp, uintptr_t pc, uintptr_t lr, const void* uctx, bool on_alt,
            void* ctx) noexcept {
          (*static_cast<std::remove_reference_t<Fn>*>(ctx))(tid, sp, pc, lr, uctx, on_alt);
        },
        const_cast<void*>(static_cast<const void*>(&fn)));
  }

  void release();

 private:
  enum class PreparedMode : uint8_t {
    kLegacy,
    kArmed,
    kPreparing,
    kSealed,
    kCommitted,
    kCancelled,
    kBlocked
  };
  [[nodiscard]] bool prepared_context_valid() const noexcept;
  [[nodiscard]] bool prepared_peer_valid(const quiesce_detail::PausedPeerIdentity&) const noexcept;
  [[nodiscard]] bool begin_prepared_commit() noexcept;
  void for_each_prepared_peer_erased(void (*emit)(const quiesce_detail::PausedPeerIdentity&,
                                                  void*) noexcept,
                                     void* context) const noexcept;
  PreparedMode prepared_mode_ = PreparedMode::kLegacy;
  size_t prepared_budget_ = 0U;
  uint64_t guard_generation_ = 0U;
  uint64_t next_binding_generation_ = 0U;
  pid_t owner_pid_ = 0;
  pid_t owner_tid_ = 0;
  void for_each_paused_peer_erased(void (*emit)(pid_t, uintptr_t, uintptr_t, uintptr_t, const void*,
                                                bool, void*) noexcept,
                                   void* ctx) const noexcept;
  [[nodiscard]] bool frozen_stacks_hit_ret_guard(const quiesce_detail::QuiesceState& st,
                                                 const quiesce_detail::GuardRange* ranges,
                                                 size_t range_count) const noexcept;
  [[nodiscard]] bool evaluate_pc_conflicts_and_stage(const quiesce_detail::QuiesceState& st,
                                                     const quiesce_detail::GuardRange* ranges,
                                                     size_t range_count) noexcept;
  [[nodiscard]] bool acquire_impl(const quiesce_detail::GuardRange* ranges, size_t range_count);
  void release_external_peers() noexcept;
  bool resume_peers(uint32_t epoch, bool all_entered, bool uninstall_handler);

  bool locked_ = false;
  bool acquired_ = false;
  bool paused_ = false;
  bool all_entered_ = false;
  bool migrations_committed_ = false;
  bool signal_context_unverified_ = false;
  bool ext_active_ = false;
  int sig_ = -1;
  uint32_t epoch_ = 0U;
  uint64_t ext_session_ = 0ULL;
  yukiihook_c_resume_peers_fn ext_resume_ = nullptr;
  void* ext_user_data_ = nullptr;
  quiesce_detail::PendingMigrationBuffer pending_migrations_{};
};

void sanitize_quiesce_after_fork_child() noexcept;
[[nodiscard]] bool enumerate_quiesce_mapping(uintptr_t* base_out, size_t* size_out) noexcept;
[[nodiscard]] bool quiesce_idle();

}  // namespace yukiihook

#pragma GCC visibility pop

#endif  // YUKIIHOOK_SRC_INTERNAL_QUIESCE_HPP_
