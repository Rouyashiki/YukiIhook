// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Rouyashiki <https://rouyashiki.org>

#ifndef YUKIIHOOK_SRC_INTERNAL_FORK_GUARD_HPP_
#define YUKIIHOOK_SRC_INTERNAL_FORK_GUARD_HPP_

#include <sys/types.h>

#include <cstdint>

#include "internal/config.hpp"
#include "yukiihook.h"

#if defined(__GNUC__) || defined(__clang__)
#pragma GCC visibility push(hidden)
#endif

namespace yukiihook::detail {

// Subsystem post-fork child sanitization hooks (called in child() while single-threaded,
// async-signal-safe: must not allocate or free memory).
[[nodiscard]] bool engine_sanitize_after_fork_child(pid_t parent_tid, pid_t child_tid) noexcept;
void engine_lock_for_fork_prepare() noexcept;
[[nodiscard]] bool engine_try_lock_for_fork_prepare_until(uint64_t deadline_ns) noexcept;
void engine_unlock_after_fork_parent() noexcept;
void engine_notify_parent_forked() noexcept;
void engine_run_deferred_post_fork_cleanup() noexcept;
void engine_drain_deferred_abandons() noexcept;
[[nodiscard]] bool engine_has_deferred_abandons() noexcept;
#if YUKIIHOOK_ENABLE_SYMBOL_HOOK
[[nodiscard]] bool symbol_hook_sanitize_after_fork_child(pid_t parent_tid,
                                                         pid_t child_tid) noexcept;
void symbol_hook_drain_deferred_fork_cleanup() noexcept;
#endif

// Admission guard for all mutating/management APIs and linker monitor callbacks.
class ForkOpGuard {
 public:
  explicit ForkOpGuard(bool nonblocking = false) noexcept;
  ForkOpGuard(const ForkOpGuard&) = delete;
  ForkOpGuard& operator=(const ForkOpGuard&) = delete;
  ~ForkOpGuard();

  [[nodiscard]] int32_t error() const noexcept { return error_; }
  [[nodiscard]] bool ok() const noexcept { return error_ == YUKIIHOOK_C_SUCCESS; }

 private:
  pid_t tid_ = 0;
  uintptr_t entry_sp_ = 0U;
  int32_t error_ = YUKIIHOOK_C_SUCCESS;
  bool owns_ = false;
  bool reentrant_ = false;
  bool nonblocking_ = false;
};

[[nodiscard]] int32_t fork_enable_atfork(const yukiihook_c_fork_config* config) noexcept;
[[nodiscard]] int32_t fork_disable_atfork() noexcept;
[[nodiscard]] int32_t fork_get_status(yukiihook_c_fork_status* out_status) noexcept;
[[nodiscard]] int32_t fork_prepare_manual() noexcept;
[[nodiscard]] int32_t fork_after_parent_manual() noexcept;
[[nodiscard]] int32_t fork_after_child_manual() noexcept;
[[nodiscard]] uint32_t fork_current_mode() noexcept;
[[nodiscard]] bool fork_has_native_atfork_installed() noexcept;
[[nodiscard]] int32_t fork_trim_idle_tls(bool single_threaded) noexcept;

}  // namespace yukiihook::detail

#if defined(__GNUC__) || defined(__clang__)
#pragma GCC visibility pop
#endif

#endif  // YUKIIHOOK_SRC_INTERNAL_FORK_GUARD_HPP_
