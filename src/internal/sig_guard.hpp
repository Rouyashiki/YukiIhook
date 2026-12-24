// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Rouyashiki <https://rouyashiki.org>

#ifndef YUKIIHOOK_SRC_INTERNAL_SIG_GUARD_HPP_
#define YUKIIHOOK_SRC_INTERNAL_SIG_GUARD_HPP_

#if !(defined(__linux__) && (defined(__aarch64__) || defined(__arm__)))
#include <setjmp.h>
#endif
#include <signal.h>

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <type_traits>

#include "internal/arena.hpp"
#include "internal/config.hpp"

#pragma GCC visibility push(hidden)

namespace yukiihook::sig_guard {

using SigillFirstChanceFn = bool (*)(int, siginfo_t*, void*) noexcept;

namespace detail {

inline constexpr size_t kMaxProbeSlots = 256U;
inline constexpr uint32_t kMaxNestDepth = 8U;
inline constexpr uint32_t kReclaimingProbeLow = 0xffffffffU;
inline constexpr size_t kMaxSigillChainTids = 64U;
inline constexpr uint64_t kSigillChainSentinelMagic = 0x594b49485349474cULL;

using NoPltBodyFn = void (*)(void*) noexcept;

struct NoPltResumeState {
  volatile uintptr_t resume_pc = 0U;
  volatile uintptr_t resume_sp = 0U;
  std::atomic<uint32_t> active{0U};
};

struct ThreadProbeSlot {
  std::atomic<uint64_t> owner_state{0ULL};
  std::atomic<uint32_t> pid{0U};
  std::atomic<uintptr_t> tp{0U};
  std::atomic<uint32_t> depth{0U};
#if !(defined(__linux__) && (defined(__aarch64__) || defined(__arm__)))
  // The active invocation owns the jump buffer. The slot layout is the same
  // for x86_64 translation units with different compiler hardening flags.
  std::atomic<sigjmp_buf*> env_stack[kMaxNestDepth]{};
#endif
  volatile int fault_sig[kMaxNestDepth]{};
  volatile uintptr_t fault_addr[kMaxNestDepth]{};
  volatile uint8_t catch_sigill[kMaxNestDepth]{};
  std::atomic<uint8_t> armed[kMaxNestDepth]{};
  NoPltResumeState no_plt[kMaxNestDepth]{};
};

struct SigGuardGlobal {
  arena::InternalMutex install_mutex{};
  std::atomic<bool> installed{false};
  std::atomic<uint32_t> install_state{0U};
  std::atomic<pid_t> installer_tid{0};
  std::atomic<bool> ill_installed{false};
  std::atomic<uint32_t> ill_install_state{0U};
  std::atomic<pid_t> ill_installer_tid{0};
  std::atomic<SigillFirstChanceFn> sigill_first_chance{nullptr};
  std::atomic<uint32_t> active_probes{0U};
  struct sigaction old_segv{};
  struct sigaction old_bus{};
  uint64_t old_segv_mask64 = 0ULL;
  uint64_t old_bus_mask64 = 0ULL;
  struct sigaction old_ill_slots[2]{};
  uint64_t old_ill_mask64_slots[2]{};
  std::atomic<uint32_t> old_ill_active_idx{0U};
  std::atomic<uint32_t> ill_pending_idx{0U};
  struct sigaction initial_old_ill{};
  uint64_t initial_old_ill_mask64 = 0ULL;
  std::atomic<bool> initial_old_ill_valid{false};
  std::atomic<pid_t> ill_chain_tids[kMaxSigillChainTids]{};
  std::atomic<uint32_t> ill_chain_pids[kMaxSigillChainTids]{};
  std::atomic<uintptr_t> ill_chain_tps[kMaxSigillChainTids]{};
  std::atomic<uintptr_t> ill_chain_sp[kMaxSigillChainTids]{};
  std::atomic<uintptr_t> ill_chain_sentinel_ptr[kMaxSigillChainTids]{};
  std::atomic<uint64_t> ill_chain_gen[kMaxSigillChainTids]{};
  std::atomic<uint8_t> ill_chain_on_altstack[kMaxSigillChainTids]{};
  std::atomic<uint64_t> ill_chain_next_gen{0ULL};
  std::atomic<bool> old_segv_valid{false};
  std::atomic<bool> old_bus_valid{false};
  std::atomic<bool> old_ill_valid{false};
  std::atomic<bool> segv_reset_done{false};
  std::atomic<bool> bus_reset_done{false};
  std::atomic<bool> ill_reset_done{false};
  ThreadProbeSlot slots[kMaxProbeSlots]{};
};

[[nodiscard]] inline constexpr uintptr_t strip_tbi_addr(uintptr_t addr) noexcept {
#if defined(__aarch64__) && defined(__linux__)
  return addr & 0x00ffffffffffffffULL;
#else
  return addr;
#endif
}

SigGuardGlobal& global_state() noexcept;
void probe_signal_handler(int sig, siginfo_t* info, void* uctx);
#if defined(__aarch64__) && defined(__linux__)
void clear_unwound_mte_stack_tags(uintptr_t fault_sp, uintptr_t resume_sp) noexcept;
#endif

[[nodiscard]] bool enter_sigill_chain(SigGuardGlobal& st, pid_t self, uintptr_t cur_sp,
                                      volatile uint64_t* sentinel_slot, uint64_t gen,
                                      bool cur_on_altstack, size_t* slot_out) noexcept;
void leave_sigill_chain(SigGuardGlobal& st, size_t idx, pid_t self) noexcept;

[[nodiscard]] bool guarded_run_erased(NoPltBodyFn body_fn, void* body_arg,
                                      uintptr_t* fault_addr_out, bool allow_sigill) noexcept;
[[nodiscard]] bool guarded_run_no_plt_erased(NoPltBodyFn body_fn, void* body_arg,
                                             uintptr_t* fault_addr_out, bool allow_sigill) noexcept;

}  // namespace detail

[[nodiscard]] bool recovery_uses_libc() noexcept;
bool ensure_installed() noexcept;
[[nodiscard]] bool ensure_sigill_with_first_chance(SigillFirstChanceFn fn) noexcept;

template <typename Fn>
[[nodiscard]] inline bool guarded_run_no_plt(Fn&& fn, uintptr_t* fault_addr_out = nullptr,
                                             bool allow_sigill = false) noexcept {
  auto thunk = +[](void* raw) noexcept { (*static_cast<std::remove_reference_t<Fn>*>(raw))(); };
  return detail::guarded_run_no_plt_erased(thunk, const_cast<void*>(static_cast<const void*>(&fn)),
                                           fault_addr_out, allow_sigill);
}

template <typename Fn>
[[nodiscard]] inline bool guarded_run(Fn&& fn, uintptr_t* fault_addr_out = nullptr) noexcept {
  auto thunk = +[](void* raw) noexcept { (*static_cast<std::remove_reference_t<Fn>*>(raw))(); };
  return detail::guarded_run_erased(thunk, const_cast<void*>(static_cast<const void*>(&fn)),
                                    fault_addr_out, false);
}

template <typename Fn>
[[nodiscard]] inline bool guarded_run_sigill(Fn&& fn,
                                             uintptr_t* fault_addr_out = nullptr) noexcept {
  auto thunk = +[](void* raw) noexcept { (*static_cast<std::remove_reference_t<Fn>*>(raw))(); };
  return detail::guarded_run_erased(thunk, const_cast<void*>(static_cast<const void*>(&fn)),
                                    fault_addr_out, true);
}

[[nodiscard]] bool safe_read_bytes(uintptr_t src_addr, void* dst, size_t len) noexcept;
[[nodiscard]] bool safe_bytes_equal(uintptr_t src_addr, const void* expected, size_t len) noexcept;
[[nodiscard]] bool safe_bytes_equal_no_plt(uintptr_t src_addr, const void* expected,
                                           size_t len) noexcept;
[[nodiscard]] bool safe_verify_zero_range(uintptr_t src_addr, size_t len) noexcept;
[[nodiscard]] int32_t teardown_if_idle() noexcept;
void sanitize_after_fork_child(pid_t parent_tid, pid_t child_tid) noexcept;

}  // namespace yukiihook::sig_guard

#pragma GCC visibility pop

#endif  // YUKIIHOOK_SRC_INTERNAL_SIG_GUARD_HPP_
