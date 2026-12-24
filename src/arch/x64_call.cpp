// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Rouyashiki <https://rouyashiki.org>

#include "internal/x64_call.hpp"

#if defined(__linux__) && defined(__x86_64__)

namespace {
namespace x64 = yukiihook::arch::x64;

enum class Phase : uint64_t { kFree = 0U, kWriting = 1U, kLive = 2U, kReturning = 3U };
constexpr uint64_t kPhaseMask = 3U;
constexpr uint64_t kMaxGeneration = UINT64_MAX >> 2U;
// Keep even unoptimized source-embed builds independent of preemptible standard
// library memory_order helpers on this signal-reentrant dispatcher path.
struct alignas(uint64_t) Control {
  uint64_t value;

  uint64_t load(int order) const noexcept { return __atomic_load_n(&value, order); }

  void store(uint64_t desired, int order) noexcept { __atomic_store_n(&value, desired, order); }

  bool compare_exchange_strong(uint64_t& expected, uint64_t desired, int success,
                               int failure) noexcept {
    return __atomic_compare_exchange_n(&value, &expected, desired, false, success, failure);
  }
};
Control controls[x64::kCallCount]{};
static_assert(__atomic_always_lock_free(sizeof(uint64_t), nullptr));

constexpr uint64_t control(uint64_t generation, Phase phase) noexcept {
  return (generation << 2U) | static_cast<uint64_t>(phase);
}

bool valid_identity(const x64::CallIdentity& identity) noexcept {
  return identity.token.index < x64::kCallCount && identity.token.reserved == 0U &&
         identity.token.generation != 0U && identity.token.generation <= kMaxGeneration &&
         identity.owner != 0U && identity.seq != 0U && identity.entry_sp != 0U;
}
}  // namespace

extern "C" {
__attribute__((visibility("hidden"), used,
               aligned(64))) x64::CallMetadata yukiihook_x64_call_metadata[x64::kCallCount]{};
}

namespace {
bool matches(const volatile x64::CallMetadata& metadata,
             const x64::CallIdentity& identity) noexcept {
  return metadata.generation == identity.token.generation && metadata.owner == identity.owner &&
         metadata.seq == identity.seq && metadata.entry_sp == identity.entry_sp;
}

// Volatile scalar accesses prevent these copies/comparisons from becoming a
// hookable memcpy/memset/bcmp call on a dispatcher or signal-reentrant path.
void publish_identity(volatile x64::CallIdentity& out, uint32_t index, uint64_t generation,
                      const volatile x64::CallMetadata& metadata) noexcept {
  out.token.index = index;
  out.token.reserved = 0U;
  out.token.generation = generation;
  out.owner = metadata.owner;
  out.seq = metadata.seq;
  out.entry_sp = metadata.entry_sp;
}

bool release_identity(const x64::CallIdentity& identity, bool allow_returning) noexcept {
  if (!valid_identity(identity)) return false;
  auto& state = controls[identity.token.index];
  uint64_t expected = state.load(__ATOMIC_RELAXED);
  const Phase phase = static_cast<Phase>(expected & kPhaseMask);
  if ((phase != Phase::kLive && !(allow_returning && phase == Phase::kReturning)) ||
      (expected >> 2U) != identity.token.generation ||
      !state.compare_exchange_strong(expected, control(identity.token.generation, Phase::kWriting),
                                     __ATOMIC_ACQUIRE, __ATOMIC_RELAXED)) {
    return false;
  }
  const bool matched = matches(yukiihook_x64_call_metadata[identity.token.index], identity);
  state.store(control(identity.token.generation, matched ? Phase::kFree : phase), __ATOMIC_RELEASE);
  return matched;
}
}  // namespace

// A standalone call-core link has no unwind-runtime dependency. The engine's
// unwind module supplies a strong immutable definition when it is linked.
// Let LTO resolve the weak/strong pair before emitting assembly; two opaque
// assembly definitions can otherwise land in the same assembler input.
extern "C" __attribute__((weak, visibility("hidden"), used))
const uintptr_t yukiihook_x64_call_personality = 0U;

asm(".pushsection .text.yukiihook_x64_call_slots,\"ax\",@progbits\n"
    ".balign 64\n"
    ".hidden yukiihook_x64_call_slots_base\n"
    ".globl yukiihook_x64_call_slots_base\n"
    ".type yukiihook_x64_call_slots_base,@function\n"
    ".hidden yukiihook_x64_call_metadata\n"
    "yukiihook_x64_call_slots_base:\n"
    ".set .Lyh_x64_call_index,0\n"
    ".rept " YUKIIHOOK_INTEL_RETURN_COUNT_ASM
    "\n"
    ".quad yukiihook_x64_call_metadata+64*.Lyh_x64_call_index-.\n"
    ".cfi_startproc\n"
    ".cfi_personality 0x9b,yukiihook_x64_call_personality\n"
    // M = B + *B, where B = RIP & -64. Only standard, already supported ops.
    // CFA is a unique metadata address, not a possibly colliding stack value.
    ".cfi_escape 0x0f,14,0x80,0,0x11,0x40,0x1a,0x80,0,0x11,0x40,0x1a,0x06,0x22,0x23,24\n"
    ".cfi_escape "
    "0x16,7,17,0x80,0,0x11,0x40,0x1a,0x80,0,0x11,0x40,0x1a,0x06,0x22,0x23,8,0x06,0x23,8\n"
    ".cfi_escape 0x10,16,12,0x80,0,0x11,0x40,0x1a,0x80,0,0x11,0x40,0x1a,0x06,0x22\n"
    ".byte 0xf3,0x0f,0x1e,0xfa\n"
    ".byte 0xf2,0x41,0xff,0xd3\n"  // BND CALL *R11; U=base+16.
    ".byte 0xf3,0x0f,0x1e,0xfa\n"
    "pushq yukiihook_x64_call_metadata+64*.Lyh_x64_call_index(%rip)\n"
    ".cfi_def_cfa %rsp,8\n"
    ".cfi_offset %rip,-8\n"
    ".cfi_restore %rsp\n"
    ".byte 0x68\n"
    ".long .Lyh_x64_call_index\n"
    ".cfi_def_cfa_offset 16\n"
    ".byte 0xf2,0xff,0x25\n"
    ".long yukiihook_x64_call_metadata+64*.Lyh_x64_call_index+56-.-4\n"
    ".cfi_endproc\n"
    ".fill 26,1,0x90\n"
    ".set .Lyh_x64_call_index,.Lyh_x64_call_index+1\n"
    ".endr\n"
    ".hidden yukiihook_x64_call_slots_end\n"
    ".globl yukiihook_x64_call_slots_end\n"
    "yukiihook_x64_call_slots_end:\n"
    ".size yukiihook_x64_call_slots_base,.-yukiihook_x64_call_slots_base\n"
    ".popsection\n");

#endif

namespace yukiihook::arch::x64 {

bool reserve_call(const CallRequest& request, CallLease* out) noexcept {
  if (out == nullptr || request.caller_rip == 0U || request.entry_sp == 0U ||
      (request.entry_sp & 7U) != 0U || request.owner == 0U || request.seq == 0U ||
      request.exit_dispatcher == 0U) {
    return false;
  }
  // Bionic's internal assembly can call leaf routines such as __errno with
  // only natural stack alignment. The lease recreates the incoming SP exactly;
  // the native dispatcher independently aligns its own C++/XSAVE work area.
#if defined(__linux__) && defined(__x86_64__)
  for (uint32_t index = 0U; index != kCallCount; ++index) {
    uint64_t available = controls[index].load(__ATOMIC_RELAXED);
    if ((available & kPhaseMask) != static_cast<uint64_t>(Phase::kFree) ||
        (available >> 2U) == kMaxGeneration) {
      continue;
    }
    const uint64_t generation = (available >> 2U) + 1U;
    if (!controls[index].compare_exchange_strong(available, control(generation, Phase::kWriting),
                                                 __ATOMIC_ACQUIRE, __ATOMIC_RELAXED)) {
      continue;
    }
    volatile CallMetadata& metadata = yukiihook_x64_call_metadata[index];
    metadata.caller_rip = request.caller_rip;
    metadata.entry_sp = request.entry_sp;
    metadata.owner = request.owner;
    metadata.seq = request.seq;
    metadata.generation = generation;
    metadata.frame = request.frame;
    metadata.record = request.record;
    metadata.exit_dispatcher = request.exit_dispatcher;
    volatile CallLease& result = *out;
    result.address = reinterpret_cast<uintptr_t>(&yukiihook_x64_call_slots_base) +
                     index * kCallStride + kCallEntryOffset;
    result.return_pc = result.address + kCallReturnOffset - kCallEntryOffset;
    result.metadata = &yukiihook_x64_call_metadata[index];
    publish_identity(result.identity, index, generation, metadata);
    controls[index].store(control(generation, Phase::kLive), __ATOMIC_RELEASE);
    return true;
  }
#endif
  return false;
}

bool cancel_call_unentered(const CallIdentity& identity) noexcept {
#if defined(__linux__) && defined(__x86_64__)
  return release_identity(identity, false);
#else
  (void)identity;
  return false;
#endif
}

bool begin_call_return(const CallIdentity& identity, CallSnapshot* out) noexcept {
#if defined(__linux__) && defined(__x86_64__)
  if (out == nullptr || !valid_identity(identity)) return false;
  auto& state = controls[identity.token.index];
  uint64_t expected = control(identity.token.generation, Phase::kLive);
  if (!state.compare_exchange_strong(expected, control(identity.token.generation, Phase::kWriting),
                                     __ATOMIC_ACQUIRE, __ATOMIC_RELAXED)) {
    return false;
  }
  const volatile CallMetadata& metadata = yukiihook_x64_call_metadata[identity.token.index];
  if (!matches(metadata, identity)) {
    state.store(control(identity.token.generation, Phase::kLive), __ATOMIC_RELEASE);
    return false;
  }
  volatile CallSnapshot& result = *out;
  publish_identity(result.identity, identity.token.index, identity.token.generation, metadata);
  result.caller_rip = metadata.caller_rip;
  result.frame = metadata.frame;
  result.record = metadata.record;
  result.exit_dispatcher = metadata.exit_dispatcher;
  state.store(control(identity.token.generation, Phase::kReturning), __ATOMIC_RELEASE);
  return true;
#else
  (void)identity;
  (void)out;
  return false;
#endif
}

bool release_call_after_local_cfi(const CallSnapshot& snapshot) noexcept {
#if defined(__linux__) && defined(__x86_64__)
  const CallIdentity& identity = snapshot.identity;
  if (!valid_identity(identity)) return false;
  auto& state = controls[identity.token.index];
  uint64_t expected = control(identity.token.generation, Phase::kReturning);
  if (!state.compare_exchange_strong(expected, control(identity.token.generation, Phase::kWriting),
                                     __ATOMIC_ACQUIRE, __ATOMIC_RELAXED)) {
    return false;
  }
  const volatile CallMetadata& metadata = yukiihook_x64_call_metadata[identity.token.index];
  const bool matched = matches(metadata, identity) && metadata.caller_rip == snapshot.caller_rip &&
                       metadata.frame == snapshot.frame && metadata.record == snapshot.record &&
                       metadata.exit_dispatcher == snapshot.exit_dispatcher;
  state.store(control(identity.token.generation, matched ? Phase::kFree : Phase::kReturning),
              __ATOMIC_RELEASE);
  return matched;
#else
  (void)snapshot;
  return false;
#endif
}

bool abandon_call_after_quiescence(const CallIdentity& identity) noexcept {
#if defined(__linux__) && defined(__x86_64__)
  return release_identity(identity, true);
#else
  (void)identity;
  return false;
#endif
}

bool is_call_entry(uintptr_t address) noexcept {
#if defined(__linux__) && defined(__x86_64__)
  const auto begin = reinterpret_cast<uintptr_t>(&yukiihook_x64_call_slots_base);
  return address >= begin && address - begin < kCallCount * kCallStride &&
         (address - begin) % kCallStride == kCallEntryOffset;
#else
  (void)address;
  return false;
#endif
}

bool call_token_is_live(const CallToken& token) noexcept {
#if defined(__linux__) && defined(__x86_64__)
  if (token.index >= kCallCount || token.reserved != 0U || token.generation == 0U ||
      token.generation > kMaxGeneration) {
    return false;
  }
  const uint64_t state = controls[token.index].load(__ATOMIC_ACQUIRE);
  const Phase phase = static_cast<Phase>(state & kPhaseMask);
  return (state >> 2U) == token.generation && (phase == Phase::kLive || phase == Phase::kReturning);
#else
  (void)token;
  return false;
#endif
}

bool call_slots_idle() noexcept {
#if defined(__linux__) && defined(__x86_64__)
  for (const auto& state : controls)
    if ((state.load(__ATOMIC_ACQUIRE) & kPhaseMask) != static_cast<uint64_t>(Phase::kFree))
      return false;
#endif
  return true;
}

void sanitize_calls_after_fork_child(const uint64_t* retained_bits,
                                     const uintptr_t* poisoned_owners, size_t poisoned_count,
                                     bool keep_all_live) noexcept {
#if defined(__linux__) && defined(__x86_64__)
  for (uint32_t index = 0U; index != kCallCount; ++index) {
    const uint64_t cur = controls[index].load(__ATOMIC_RELAXED);
    const Phase phase = static_cast<Phase>(cur & kPhaseMask);
    if (phase == Phase::kFree) continue;
    bool keep =
        retained_bits != nullptr && ((retained_bits[index / 64U] >> (index % 64U)) & 1ULL) != 0ULL;
    if (!keep && (phase == Phase::kLive || phase == Phase::kReturning)) {
      if (keep_all_live) {
        keep = true;
      } else if (poisoned_owners != nullptr) {
        const uint64_t owner = yukiihook_x64_call_metadata[index].owner;
        for (size_t i = 0U; i != poisoned_count; ++i) {
          if (owner != 0U && owner == poisoned_owners[i]) {
            keep = true;
            break;
          }
        }
      }
    }
    if (!keep) {
      const uint64_t gen = cur >> 2U;
      controls[index].store(control(gen, Phase::kFree), __ATOMIC_RELEASE);
    }
  }
#else
  (void)retained_bits;
  (void)poisoned_owners;
  (void)poisoned_count;
  (void)keep_all_live;
#endif
}

}  // namespace yukiihook::arch::x64
