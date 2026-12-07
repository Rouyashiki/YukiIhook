// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Rouyashiki <https://rouyashiki.org>

#ifndef YUKIIHOOK_SRC_INTERNAL_RECORDER_HPP_
#define YUKIIHOOK_SRC_INTERNAL_RECORDER_HPP_

#include <cstddef>
#include <cstdint>

#include "internal/config.hpp"
#include "yukiihook.h"

#pragma GCC visibility push(hidden)

namespace yukiihook::recorder {

inline constexpr size_t kDefaultCapacity = 256U;
inline constexpr size_t kMaxCapacity = 16384U;

#if !YUKIIHOOK_ENABLE_RECORDER
inline void record_event(uint32_t, int32_t, uint32_t, uint32_t, uint32_t, uintptr_t, uintptr_t,
                         uintptr_t, const uint32_t[2], const char*, const char*) noexcept {}
[[nodiscard]] inline int32_t set_capacity(size_t) noexcept { return YUKIIHOOK_C_FEATURE_DISABLED; }
inline void clear() noexcept {}
[[nodiscard]] inline int32_t get_records(yukiihook_c_flight_record*, size_t,
                                         size_t* out_written) noexcept {
  if (out_written != nullptr) *out_written = 0U;
  return YUKIIHOOK_C_FEATURE_DISABLED;
}
[[nodiscard]] inline int32_t dump_records_fd(int) noexcept { return YUKIIHOOK_C_FEATURE_DISABLED; }
inline void lock_for_fork_prepare() noexcept {}
[[nodiscard]] inline bool try_lock_for_fork_prepare_until(uint64_t) noexcept { return true; }
inline void unlock_after_fork_parent() noexcept {}
inline void sanitize_after_fork_child() noexcept {}
[[nodiscard]] inline bool enumerate_recorder_mapping(uintptr_t* base_out,
                                                     size_t* size_out) noexcept {
  if (base_out != nullptr && size_out != nullptr) {
    *base_out = 0U;
    *size_out = 0U;
  }
  return false;
}
[[nodiscard]] inline int32_t trim_idle_storage() noexcept { return YUKIIHOOK_C_SUCCESS; }
#else
void record_event(uint32_t operation, int32_t error, uint32_t stage, uint32_t selected_path,
                  uint32_t patched_size, uintptr_t target_addr, uintptr_t trampoline_addr,
                  uintptr_t caller_addr, const uint32_t orig_words[2], const char* lib_name,
                  const char* sym_name) noexcept;
[[nodiscard]] int32_t set_capacity(size_t capacity) noexcept;
void clear() noexcept;
[[nodiscard]] int32_t get_records(yukiihook_c_flight_record* out_records, size_t capacity,
                                  size_t* out_written) noexcept;
[[nodiscard]] int32_t dump_records_fd(int fd) noexcept;
void lock_for_fork_prepare() noexcept;
[[nodiscard]] bool try_lock_for_fork_prepare_until(uint64_t deadline_ns) noexcept;
void unlock_after_fork_parent() noexcept;
void sanitize_after_fork_child() noexcept;
[[nodiscard]] bool enumerate_recorder_mapping(uintptr_t* base_out, size_t* size_out) noexcept;
[[nodiscard]] int32_t trim_idle_storage() noexcept;
#endif  // YUKIIHOOK_ENABLE_RECORDER

}  // namespace yukiihook::recorder

#pragma GCC visibility pop

#endif  // YUKIIHOOK_SRC_INTERNAL_RECORDER_HPP_
