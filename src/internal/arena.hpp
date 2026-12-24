// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Rouyashiki <https://rouyashiki.org>

#ifndef YUKIIHOOK_SRC_INTERNAL_ARENA_HPP_
#define YUKIIHOOK_SRC_INTERNAL_ARENA_HPP_

#include <sys/types.h>

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <new>
#include <type_traits>
#include <utility>

#include "internal/config.hpp"

#pragma GCC visibility push(hidden)

namespace yukiihook::arena {

// Three-state private futex mutex (0: unlocked, 1: locked, 2: contended).
class InternalMutex {
 public:
  constexpr InternalMutex() noexcept = default;
  InternalMutex(const InternalMutex&) = delete;
  InternalMutex& operator=(const InternalMutex&) = delete;

  [[nodiscard]] bool try_lock() noexcept {
    uint32_t expected = 0U;
    return state_.compare_exchange_strong(expected, 1U, std::memory_order_acquire,
                                          std::memory_order_relaxed);
  }

  void lock() noexcept {
    uint32_t expected = 0U;
    if (state_.compare_exchange_strong(expected, 1U, std::memory_order_acquire,
                                       std::memory_order_relaxed)) {
      return;
    }
    lock_slow(expected);
  }

  [[nodiscard]] bool try_lock_until_ns(uint64_t deadline_ns) noexcept;

  [[nodiscard]] bool try_lock_contended() noexcept {
    uint32_t expected = 0U;
    return state_.compare_exchange_strong(expected, 2U, std::memory_order_acquire,
                                          std::memory_order_relaxed);
  }

  void wait_contended_once(uint64_t timeout_ns = 0ULL) noexcept;
  void wake_one_waiter() noexcept;

  void unlock() noexcept {
    if (state_.fetch_sub(1U, std::memory_order_release) != 1U) {
      unlock_slow();
    }
  }

  [[nodiscard]] bool is_locked() const noexcept {
    return state_.load(std::memory_order_acquire) != 0U;
  }

  void reset_after_fork() noexcept { state_.store(0U, std::memory_order_release); }

 private:
  void lock_slow(uint32_t cur) noexcept;
  void unlock_slow() noexcept;

  std::atomic<uint32_t> state_{0U};
};

static_assert(std::is_trivially_destructible_v<InternalMutex>,
              "InternalMutex must remain trivially destructible");
static_assert(sizeof(std::atomic<uint32_t>) == sizeof(uint32_t),
              "atomic uint32_t must match futex word width");

class InternalRecursiveMutex {
 public:
  constexpr InternalRecursiveMutex() noexcept = default;
  InternalRecursiveMutex(const InternalRecursiveMutex&) = delete;
  InternalRecursiveMutex& operator=(const InternalRecursiveMutex&) = delete;

  void lock() noexcept;
  void unlock() noexcept;
  void reset_after_fork() noexcept;

 private:
  InternalMutex mutex_{};
  std::atomic<pid_t> owner_tid_{0};
  uint32_t depth_ = 0U;
};

static_assert(std::is_trivially_destructible_v<InternalRecursiveMutex>,
              "InternalRecursiveMutex must remain trivially destructible");

template <typename MutexT>
class LockGuard {
 public:
  explicit LockGuard(MutexT& mutex) noexcept : mutex_(mutex) { mutex_.lock(); }
  LockGuard(const LockGuard&) = delete;
  LockGuard& operator=(const LockGuard&) = delete;
  ~LockGuard() { mutex_.unlock(); }

 private:
  MutexT& mutex_;
};

struct OwnedMappingSnapshot {
  uintptr_t base = 0;
  size_t size = 0;
  uint64_t generation = 0;
};

[[nodiscard]] bool is_locked_by_current_thread() noexcept;
void lock_for_fork_prepare() noexcept;
[[nodiscard]] bool try_lock_for_fork_prepare_until(uint64_t deadline_ns) noexcept;
void unlock_after_fork_parent() noexcept;
void sanitize_after_fork_child() noexcept;

void configure_arena_vma_naming(bool enable, const char* custom_name = nullptr) noexcept;
void apply_arena_vma_naming(void* addr, size_t bytes, char (&mapping_name)[32]) noexcept;

[[nodiscard]] void* alloc_bytes(size_t size) noexcept;
void mark_bypassed_pinned(void* ptr) noexcept;
void unmark_bypassed_pinned(void* ptr) noexcept;
void free_bytes(void* ptr) noexcept;
[[nodiscard]] bool arena_idle() noexcept;
[[nodiscard]] bool arena_strictly_empty() noexcept;

template <typename T, typename... Args>
[[nodiscard]] inline T* alloc_obj(Args&&... args) noexcept {
  static_assert(alignof(T) <= 16U, "InternalArena guarantees 16-byte alignment");
  void* mem = alloc_bytes(sizeof(T));
  if (mem == nullptr) return nullptr;
  return new (mem) T(std::forward<Args>(args)...);
}

template <typename T>
inline void free_obj(T* obj) noexcept {
  if (obj == nullptr) return;
  obj->~T();
  free_bytes(obj);
}

namespace detail {
void enumerate_arena_mappings_erased(void (*emit)(const OwnedMappingSnapshot&, void*) noexcept,
                                     void* ctx) noexcept;
}  // namespace detail

template <typename EmitFn>
inline void enumerate_arena_mappings(EmitFn&& emit) noexcept {
  detail::enumerate_arena_mappings_erased(
      +[](const OwnedMappingSnapshot& snap, void* ctx) noexcept {
        (*static_cast<std::remove_reference_t<EmitFn>*>(ctx))(snap);
      },
      const_cast<void*>(static_cast<const void*>(&emit)));
}

}  // namespace yukiihook::arena

#pragma GCC visibility pop

#endif  // YUKIIHOOK_SRC_INTERNAL_ARENA_HPP_
