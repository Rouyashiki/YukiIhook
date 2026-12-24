// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Rouyashiki <https://rouyashiki.org>

#ifndef YUKIIHOOK_SRC_INTERNAL_PATCH_BACKEND_HPP_
#define YUKIIHOOK_SRC_INTERNAL_PATCH_BACKEND_HPP_

#include <sys/types.h>

#include <atomic>
#include <cstddef>
#include <cstdint>

#include "internal/lifecycle.hpp"
#include "yukiihook.h"

#if defined(__GNUC__) || defined(__clang__)
#pragma GCC visibility push(hidden)
#endif

namespace yukiihook {
struct InstructionSyncPlan;
}

namespace yukiihook::quiesce_detail {
struct PcRelocEntry;
}

namespace yukiihook::detail {

[[nodiscard]] int32_t set_active_backend(const yukiihook_c_patch_backend* backend) noexcept;

[[nodiscard]] int32_t get_active_backend(yukiihook_c_patch_backend* out_backend) noexcept;

[[nodiscard]] int32_t resolve_backend(const yukiihook_c_patch_backend* override_backend,
                                      yukiihook_c_patch_backend* resolved_out) noexcept;

[[nodiscard]] uint8_t userspace_patch_checked(uintptr_t addr, const void* expected,
                                              const void* replacement, size_t len, uint32_t flags,
                                              void* user_data) noexcept;

[[nodiscard]] uint8_t userspace_discard_cow(uintptr_t addr, const void* patched, const void* saved,
                                            size_t len, void* user_data) noexcept;

struct ActivePeerQuiescer {
  yukiihook_c_pause_peers_fn pause_blocked_peers = nullptr;
  yukiihook_c_resume_peers_fn resume_blocked_peers = nullptr;
  void* user_data = nullptr;
  [[nodiscard]] bool valid() const noexcept {
    return pause_blocked_peers != nullptr && resume_blocked_peers != nullptr;
  }
  [[nodiscard]] bool operator==(const ActivePeerQuiescer& other) const noexcept {
    return pause_blocked_peers == other.pause_blocked_peers &&
           resume_blocked_peers == other.resume_blocked_peers && user_data == other.user_data;
  }
  [[nodiscard]] bool operator!=(const ActivePeerQuiescer& other) const noexcept {
    return !(*this == other);
  }
};

[[nodiscard]] inline ActivePeerQuiescer peer_quiescer_from_backend(
    const yukiihook_c_patch_backend& backend) noexcept {
  if (backend.kind != YUKIIHOOK_C_BACKEND_USERSPACE && backend.pause_blocked_peers != nullptr &&
      backend.resume_blocked_peers != nullptr) {
    return {backend.pause_blocked_peers, backend.resume_blocked_peers, backend.user_data};
  }
  return {};
}

class ScopedPeerQuiescerOverride {
 public:
  explicit ScopedPeerQuiescerOverride(ActivePeerQuiescer override_quiescer) noexcept;
  explicit ScopedPeerQuiescerOverride(const yukiihook_c_patch_backend& backend) noexcept;
  ~ScopedPeerQuiescerOverride() noexcept;
  ScopedPeerQuiescerOverride(const ScopedPeerQuiescerOverride&) = delete;
  ScopedPeerQuiescerOverride& operator=(const ScopedPeerQuiescerOverride&) = delete;

 private:
  bool active_ = false;
  bool oom_suppressed_ = false;
  bool prev_has_override_ = false;
  pid_t owner_pid_ = 0;
  ActivePeerQuiescer prev_override_{};
};

[[nodiscard]] ActivePeerQuiescer resolve_active_peer_quiescer() noexcept;
void adjust_peer_quiescer_oom_suppressed_for_test(int32_t delta) noexcept;

void register_public_userspace_patch_fn(yukiihook_c_patch_checked_fn fn) noexcept;
[[nodiscard]] bool is_builtin_userspace_patch_fn(yukiihook_c_patch_checked_fn fn) noexcept;
[[nodiscard]] bool active_backend_allows_userspace_quiesce() noexcept;

[[nodiscard]] inline bool is_cmodx_safe_a64_word(uint32_t w) noexcept {
  return (w & 0xfc000000U) == 0x14000000U ||  // B
         (w & 0xfc000000U) == 0x94000000U ||  // BL
         (w & 0xffe0001fU) == 0xd4200000U ||  // BRK
         (w & 0xffe0001fU) == 0xd4000001U ||  // SVC
         (w & 0xffe0001fU) == 0xd4000002U ||  // HVC
         (w & 0xffe0001fU) == 0xd4000003U ||  // SMC
         (w & 0xfffff0ffU) == 0xd50330dfU ||  // ISB
         w == 0xd503201fU;                    // NOP
}

[[nodiscard]] inline bool is_cmodx_safe_a32_word(uint32_t w) noexcept {
  const uint32_t cond = w >> 28U;
  if (cond != 0xeU) return false;
  return (w & 0x0e000000U) == 0x0a000000U ||  // Unconditional B / BL
         (w & 0xfff000f0U) == 0xe1200070U ||  // BKPT
         (w & 0xfff000f0U) == 0xe1400070U ||  // HVC
         (w & 0xfff000f0U) == 0xe1600070U ||  // SMC
         (w & 0xff000000U) == 0xef000000U ||  // SVC
         w == 0xe320f000U;                    // NOP
}

[[nodiscard]] inline bool is_cmodx_safe_t16_halfword(uint16_t hw) noexcept {
  return (hw & 0xf800U) == 0xe000U ||  // T16 B
         (hw & 0xff00U) == 0xbe00U ||  // BKPT
         (hw & 0xff00U) == 0xdf00U ||  // SVC
         hw == 0xbf00U;                // NOP
}

[[nodiscard]] inline bool is_cmodx_safe_patch(const void* expected, const void* replacement,
                                              size_t len, bool thumb = false) noexcept {
  if (expected == nullptr || replacement == nullptr) return false;
#if defined(__aarch64__)
  (void)thumb;
  if (len != 4U) return false;
  uint32_t old_w = 0U;
  uint32_t new_w = 0U;
  __builtin_memcpy(&old_w, expected, sizeof(old_w));
  __builtin_memcpy(&new_w, replacement, sizeof(new_w));
  return is_cmodx_safe_a64_word(old_w) && is_cmodx_safe_a64_word(new_w);
#elif defined(__arm__)
  if (thumb) {
    if (len != 2U) return false;
    uint16_t old_hw = 0U;
    uint16_t new_hw = 0U;
    __builtin_memcpy(&old_hw, expected, sizeof(old_hw));
    __builtin_memcpy(&new_hw, replacement, sizeof(new_hw));
    return is_cmodx_safe_t16_halfword(old_hw) && is_cmodx_safe_t16_halfword(new_hw);
  }
  if (len != 4U) return false;
  uint32_t old_w = 0U;
  uint32_t new_w = 0U;
  __builtin_memcpy(&old_w, expected, sizeof(old_w));
  __builtin_memcpy(&new_w, replacement, sizeof(new_w));
  return is_cmodx_safe_a32_word(old_w) && is_cmodx_safe_a32_word(new_w);
#else
  (void)len;
  (void)thumb;
  return false;
#endif
}

enum class PcMigrationStatus : uint8_t { kUnknown, kNone, kCommitted };

struct PatchMigrationObservation {
  PcMigrationStatus status = PcMigrationStatus::kUnknown;
  bool signal_context_unverified = false;
  size_t committed = 0U;
};

// The optional observation describes only this invocation's local guard after
// an applied patch. It does not certify a custom backend's private migrations.
// An outer batch guard or bypassed guard leaves it unknown. A rejected or
// indeterminate result also leaves it unknown, even when the count is zero.
// signal_context_unverified identifies a refusal before signaling because the
// installed kernel action could not certify direct native-context delivery.
// cmodx_safe_word is only an architecture-specific hint. Intel has no decoded
// first-instruction evidence even for 2-byte EB/UD2. Intel requires quiescence or
// an explicit backend capability instead of trusting this hint.
[[nodiscard]] uint8_t patch_bytes_checked(
    const yukiihook_c_patch_backend& backend, uintptr_t addr, const void* expected,
    const void* replacement, size_t len, bool single_word_atomic, uintptr_t guard_start,
    uintptr_t guard_end, bool* concurrent_rejected, uintptr_t ret_guard_start = 0U,
    uintptr_t ret_guard_end = 0U, const quiesce_detail::PcRelocEntry* relocs = nullptr,
    size_t reloc_count = 0U, const InstructionSyncPlan* tango_sync_plan = nullptr,
    SyncOperation tango_sync_op = SyncOperation::Publish, bool* sync_confirmed_out = nullptr,
    bool cmodx_safe_word = false, std::atomic<bool>* publish_on_commit = nullptr,
    PatchMigrationObservation* migration_out = nullptr) noexcept;

// The same Intel restriction applies when restoring bytes through discard_cow.
[[nodiscard]] bool discard_cow_checked(const yukiihook_c_patch_backend& backend, uintptr_t addr,
                                       const void* patched, const void* saved, size_t len,
                                       bool* indeterminate_out, uintptr_t guard_start = 0U,
                                       uintptr_t guard_end = 0U, bool single_word_atomic = false,
                                       bool cmodx_safe_word = false, uintptr_t ret_guard_start = 0U,
                                       uintptr_t ret_guard_end = 0U) noexcept;

[[nodiscard]] bool read_executable_bytes(uintptr_t addr, void* dst, size_t len) noexcept;

void set_thread_batch_quiesced(bool active) noexcept;
[[nodiscard]] bool is_thread_batch_quiesced() noexcept;
void prewarm_patch_backend_tls() noexcept;
void prewarm_batch_bti_range(uintptr_t addr, size_t len) noexcept;
void clear_batch_bti_cache() noexcept;
void acquire_userspace_patch_lock() noexcept;
void release_userspace_patch_lock() noexcept;
[[nodiscard]] bool patch_backend_sanitize_after_fork_child() noexcept;
void patch_backend_drain_deferred_fork_cleanup() noexcept;
[[nodiscard]] int32_t patch_backend_trim_idle_storage(bool single_threaded) noexcept;

}  // namespace yukiihook::detail

#if defined(__GNUC__) || defined(__clang__)
#pragma GCC visibility pop
#endif

#endif  // YUKIIHOOK_SRC_INTERNAL_PATCH_BACKEND_HPP_
