// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Rouyashiki <https://rouyashiki.org>

#ifndef YUKIIHOOK_SRC_INTERNAL_X86_DISPATCH_HPP_
#define YUKIIHOOK_SRC_INTERNAL_X86_DISPATCH_HPP_

#include <cstddef>
#include <cstdint>

#include "internal/intel_return_slots.hpp"
#include "yukiihook.h"

#pragma GCC visibility push(hidden)

namespace yukiihook::arch::x86 {

inline constexpr size_t kDispatchEntrySize = 14U;
inline constexpr size_t kReturnStride = 32U;
inline constexpr size_t kReturnEntryOffset = 8U;
inline constexpr uint32_t kReturnCount = YUKIIHOOK_INTEL_RETURN_COUNT;
#if YUKIIHOOK_ENABLE_LISTENER
inline constexpr uint32_t kTotalReturnCount = kReturnCount * 2U;
#else
inline constexpr uint32_t kTotalReturnCount = kReturnCount;
#endif

// The output is unpublished code at executable_address. The entry preserves all
// registers and flags, placing record immediately below the caller return slot.
[[nodiscard]] bool emit_dispatch_entry(void* output, size_t capacity, uintptr_t executable_address,
                                       void* record, void* dispatcher) noexcept;
[[nodiscard]] bool return_slot_index(uintptr_t pc, uint32_t* index) noexcept;
[[nodiscard]] bool classify_return_slot_pc(uintptr_t pc, uint32_t* index,
                                           bool* index_pushed) noexcept;
[[nodiscard]] uintptr_t return_slot_address(uint32_t index) noexcept;

}  // namespace yukiihook::arch::x86

namespace yukiihook::detail::engine_internal {
struct ProxyRecord;
struct EngineThreadSlot;
struct X86St0CarrierState {
  uint8_t initial_st0[10]{};
  uint8_t carrier_st0[10]{};
  bool has_carrier = false;
};
[[nodiscard]] bool prepare_x86_proxy_dispatch() noexcept;
[[nodiscard]] bool wait_for_x86_proxy_callbacks(ProxyRecord* record) noexcept;
// The caller holds owner's shadow mutation lock.
[[nodiscard]] bool x86_return_identity_matches(const EngineThreadSlot& owner, uint32_t index,
                                               uintptr_t entry_sp, uintptr_t caller,
                                               uint64_t sequence) noexcept;
[[nodiscard]] int32_t reserve_x86_listener_return(EngineThreadSlot* owner, uintptr_t entry_sp,
                                                  uintptr_t caller_eip, uint64_t sequence) noexcept;
// Only for an executing return/cleanup path whose live lease pins the owner.
[[nodiscard]] EngineThreadSlot* x86_listener_return_owner(uint32_t index) noexcept;
// The caller owns the shadow mutation lock and has installed local-stack CFI.
[[nodiscard]] bool release_x86_listener_return(uint32_t index, EngineThreadSlot* owner,
                                               uintptr_t entry_sp, uintptr_t caller_eip,
                                               uint64_t sequence) noexcept;
// Lock-free release for dead post-fork proxy return slots.
[[nodiscard]] bool release_x86_proxy_return(uint32_t index, EngineThreadSlot* owner,
                                            uintptr_t entry_sp, uintptr_t caller_eip,
                                            uint64_t sequence) noexcept;
void sanitize_x86_returns_after_fork_child(const uint64_t* retained_bits,
                                           const EngineThreadSlot* const* poisoned_slots,
                                           size_t poisoned_count, bool keep_all_live) noexcept;
}  // namespace yukiihook::detail::engine_internal

#if defined(__linux__) && defined(__i386__)
extern "C" {
void yukiihook_proxy_dispatch_x86() noexcept;
void yukiihook_proxy_dispatch_x86_end() noexcept;
void yukiihook_proxy_exit_x86() noexcept;
void yukiihook_proxy_exit_x86_end() noexcept;
void yukiihook_x86_push_thunk_caller() noexcept;
void yukiihook_x86_push_thunk_caller_end() noexcept;
void yukiihook_x86_unwind_slots_base() noexcept;
void yukiihook_x86_unwind_slots_end() noexcept;
void yukiihook_x86_unwind_landingpad() noexcept;
void yukiihook_x86_unwind_landingpad_end() noexcept;

uint64_t yukiihook_proxy_enter_x86(void* record, uintptr_t caller_eip, uintptr_t entry_sp,
                                   uintptr_t caller_ebp, void* saved_registers = nullptr) noexcept;
uintptr_t yukiihook_proxy_leave_x86(uint32_t index, uintptr_t final_sp) noexcept;
uintptr_t yukiihook_proxy_cleanup_x86(uint32_t index) noexcept;
uintptr_t yukiihook_x86_resolve_pushed_caller(uintptr_t live_caller) noexcept;
[[noreturn]] void yukiihook_x86_resume_exception(void* exception, uintptr_t resume);
#if YUKIIHOOK_ENABLE_INSTRUMENT
void yukiihook_instrument_dispatch_x86() noexcept;
void yukiihook_instrument_epilogue_x86() noexcept;
void yukiihook_instrument_dispatch_x86_end() noexcept;
uint64_t yukiihook_x86_instrument_saved(void* raw_record, void* saved, void* image) noexcept;
uintptr_t yukiihook_instrument_invoke(void* record, yukiihook_c_register_context* context) noexcept;
#endif
#if YUKIIHOOK_ENABLE_LISTENER
void yukiihook_listener_dispatch_x86() noexcept;
void yukiihook_listener_dispatch_x86_end() noexcept;
void yukiihook_listener_exit_x86() noexcept;
void yukiihook_listener_exit_x86_end() noexcept;
uint64_t yukiihook_x86_listener_enter_saved(void* hub, void* saved, void* image) noexcept;
uintptr_t yukiihook_x86_listener_leave_saved(uint32_t index, void* saved, void* image) noexcept;
uint64_t yukiihook_listener_enter_x86(
    void* hub, yukiihook_c_register_context* context, uintptr_t entry_sp,
    yukiihook::detail::engine_internal::X86St0CarrierState* st0_carrier = nullptr) noexcept;
uintptr_t yukiihook_listener_leave_x86(uint32_t index, yukiihook_c_register_context* context,
                                       uintptr_t final_sp) noexcept;
#endif
}
#endif

#pragma GCC visibility pop
#endif  // YUKIIHOOK_SRC_INTERNAL_X86_DISPATCH_HPP_
