// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Rouyashiki <https://rouyashiki.org>

#include "internal/x64_entry.hpp"

#if defined(__linux__) && defined(__x86_64__)

#include <atomic>
#include <climits>

namespace {

struct EntryPointers {
  std::atomic<void*> record{nullptr};
  std::atomic<void*> dispatcher{nullptr};
};
static_assert(sizeof(EntryPointers) == 16U);
static_assert(offsetof(EntryPointers, dispatcher) == 8U);
static_assert(std::atomic<void*>::is_always_lock_free);
static_assert(std::atomic<uint64_t>::is_always_lock_free);

// Even generations are free; odd generations are leased. UINT64_MAX is the
// exclusive release state, so two releases cannot clear a newly reserved slot.
std::atomic<uint64_t> generations[yukiihook::arch::x64::kEntryCount]{};

}  // namespace

extern "C" {
__attribute__((visibility("hidden"), used, aligned(16))) EntryPointers
    yukiihook_x64_entry_pointers[yukiihook::arch::x64::kEntryCount]{};
}

#if YUKIIHOOK_PROFILE_LITE
#define YUKIIHOOK_X64_ENTRY_COUNT_ASM "64"
#else
#define YUKIIHOOK_X64_ENTRY_COUNT_ASM "512"
#endif

asm(".pushsection .text.yukiihook_x64_entry_slots,\"ax\",@progbits\n"
    ".balign 32\n"
    ".hidden yukiihook_x64_entry_slots_base\n"
    ".globl yukiihook_x64_entry_slots_base\n"
    ".type yukiihook_x64_entry_slots_base,@function\n"
    ".hidden yukiihook_x64_entry_pointers\n"
    "yukiihook_x64_entry_slots_base:\n"
    ".set .Lyh_x64_entry_index,0\n"
    ".rept " YUKIIHOOK_X64_ENTRY_COUNT_ASM
    "\n"
    ".cfi_startproc\n"
    ".cfi_def_cfa %rsp,8\n"
    ".cfi_offset %rip,-8\n"
    ".byte 0xf3,0x0f,0x1e,0xfa\n"  // ENDBR64.
    "leaq -128(%rsp),%rsp\n"
    ".cfi_def_cfa_offset 136\n"
    "pushq yukiihook_x64_entry_pointers+16*.Lyh_x64_entry_index(%rip)\n"
    ".cfi_def_cfa_offset 144\n"
    ".byte 0xf2\n"  // Preserve MPX bounds across the auxiliary jump.
    "jmp *yukiihook_x64_entry_pointers+16*.Lyh_x64_entry_index+8(%rip)\n"
    ".cfi_endproc\n"
    ".balign 32,0xcc\n"
    ".set .Lyh_x64_entry_index,.Lyh_x64_entry_index+1\n"
    ".endr\n"
    ".hidden yukiihook_x64_entry_slots_end\n"
    ".globl yukiihook_x64_entry_slots_end\n"
    "yukiihook_x64_entry_slots_end:\n"
    ".size yukiihook_x64_entry_slots_base,.-yukiihook_x64_entry_slots_base\n"
    ".popsection\n");

#undef YUKIIHOOK_X64_ENTRY_COUNT_ASM

#endif

namespace yukiihook::arch::x64 {

bool is_entry_address(uintptr_t address) noexcept {
#if defined(__linux__) && defined(__x86_64__)
  const auto begin = reinterpret_cast<uintptr_t>(&yukiihook_x64_entry_slots_base);
  return address >= begin && address - begin < kEntryCount * kEntryStride &&
         (address - begin) % kEntryStride == 0U;
#else
  (void)address;
  return false;
#endif
}

bool reserve_entry(void* record, void* dispatcher, EntryLease* out) noexcept {
  if (record == nullptr || dispatcher == nullptr || out == nullptr) return false;
#if defined(__linux__) && defined(__x86_64__)
  for (size_t index = 0U; index != kEntryCount; ++index) {
    uint64_t available = generations[index].load(std::memory_order_relaxed);
    if ((available & 1U) != 0U || available >= UINT64_MAX - 1U) continue;
    const uint64_t leased = available + 1U;
    if (!generations[index].compare_exchange_strong(available, leased, std::memory_order_acquire,
                                                    std::memory_order_relaxed)) {
      continue;
    }
    yukiihook_x64_entry_pointers[index].record.store(record, std::memory_order_relaxed);
    yukiihook_x64_entry_pointers[index].dispatcher.store(dispatcher, std::memory_order_relaxed);
    std::atomic_thread_fence(std::memory_order_release);
    *out = {reinterpret_cast<uintptr_t>(&yukiihook_x64_entry_slots_base) + index * kEntryStride,
            leased};
    return true;
  }
#endif
  return false;
}

bool release_entry_after_quiescence(EntryLease lease) noexcept {
#if defined(__linux__) && defined(__x86_64__)
  if (!is_entry_address(lease.address) || (lease.generation & 1U) == 0U ||
      lease.generation == UINT64_MAX) {
    return false;
  }
  const auto begin = reinterpret_cast<uintptr_t>(&yukiihook_x64_entry_slots_base);
  const size_t index = (lease.address - begin) / kEntryStride;
  uint64_t expected = lease.generation;
  if (!generations[index].compare_exchange_strong(expected, UINT64_MAX, std::memory_order_acq_rel,
                                                  std::memory_order_relaxed)) {
    return false;
  }
  yukiihook_x64_entry_pointers[index].record.store(nullptr, std::memory_order_relaxed);
  yukiihook_x64_entry_pointers[index].dispatcher.store(nullptr, std::memory_order_relaxed);
  generations[index].store(lease.generation + 1U, std::memory_order_release);
  return true;
#else
  (void)lease;
  return false;
#endif
}

}  // namespace yukiihook::arch::x64
