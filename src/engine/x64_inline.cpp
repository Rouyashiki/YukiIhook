// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Rouyashiki <https://rouyashiki.org>

#include "internal/x64_inline.hpp"

#include "internal/patch_backend.hpp"

namespace yukiihook::detail::engine_internal {
void X64PublicationAdmissionLedger::note_publish_result(
    uint8_t patch_result, bool sync_confirmed, const yukiihook_c_patch_backend& backend,
    const InstructionSyncPlan& sync_plan, const PatchMigrationObservation& observation) noexcept {
  if (value_ == X64PublicationAdmission::kUnknownOrRaw) return;
  const bool no_raw_publication =
      patch_result == YUKIIHOOK_C_PATCH_RESULT_APPLIED && sync_confirmed && sync_plan.valid &&
      sync_plan.backend == sync_detail::Backend::Native &&
      backend.kind == YUKIIHOOK_C_BACKEND_USERSPACE &&
      backend.capabilities == YUKIIHOOK_C_BACKEND_CAP_NONE &&
      is_builtin_userspace_patch_fn(backend.patch_checked) &&
      observation.status == PcMigrationStatus::kNone && observation.committed == 0U &&
      !observation.signal_context_unverified;
  value_ = no_raw_publication ? X64PublicationAdmission::kNoRawPublication
                              : X64PublicationAdmission::kUnknownOrRaw;
}
}  // namespace yukiihook::detail::engine_internal

#if defined(__linux__) && defined(__x86_64__)

#include "arch/x86.hpp"
#include "engine/internal_state.hpp"
#include "internal/intel_caller_thunk.hpp"
#include "internal/intel_instrument_transfer.hpp"
#include "internal/unwind_provider.hpp"
#include "internal/x64_lsda.hpp"
#include "internal/x64_original.hpp"
#include "internal/x64_source.hpp"

#pragma GCC visibility push(hidden)

namespace yukiihook::detail::engine_internal {
namespace {
namespace intel = arch::x86;
constexpr size_t kRelayOffset = 0;
constexpr size_t kOriginalOffset = 32;
constexpr size_t kSlotBytes = 512;
constexpr size_t kSourceWindow = 64;
constexpr size_t kWholeWindow = 256;

struct NativeRelay {
  x64_original::StagedRelay owner{};
  NativeRelay* next = nullptr;
  uintptr_t code_begin = 0U;
  std::atomic<bool> mapped{false};
};

struct InlineState {
  intel::CallerThunk caller_thunk{};
  InstructionSyncPlan sync_plan{};
  uintptr_t entry = 0;
  uintptr_t patch_pc = 0;
  uint32_t path = YUKIIHOOK_C_PATH_NONE;
  uint8_t prefix = 0;
  uint8_t patch_size = 0;
  uint16_t copied_size = 0;
  uint16_t whole_size = 0;
  uint8_t saved_size = 0;
  bool publication_attempted = false;
  bool native_original = false;
  bool original_observed = false;
  bool owns_instrument = false;
  bool target_reserved = false;
  X64PublicationAdmissionLedger publication_admission{};
  X64RestorationAdmissionLedger restoration_admission{};
  yukiihook_c_hook retired_owner{};
  InlineState* retired_next = nullptr;
  InlineState* cleaning_next = nullptr;
  uint64_t retired_ready_ns = 0;
  uint64_t last_drain_epoch = 0;
  uint32_t retired_mode = YUKIIHOOK_C_RECLAIM_GRACE_PERIOD;
  bool retired_owned = false;
  bool permanently_retained = false;
  bool queued = false;
  bool cleaning = false;
  bool fork_uncertain = false;
  bool detached_unmapped = false;
  bool unmapped_purged = false;
  ProxyRecord* original_record = nullptr;
  void* original_stub = nullptr;
  uint64_t original_generation = 0;
  bool original_pooled = false;
  void* relay = nullptr;
  uint64_t relay_generation = 0;
  bool relay_pooled = false;
  bool short_relay_pooled = false;
  void* short_relay = nullptr;
  uint64_t short_relay_generation = 0;
  x64_source::Lease source_lease{};
  x64_carrier::Reservation reservation{};
  x64_carrier::Lease carrier{};
  NativeRelay* native_relays = nullptr;
  size_t native_relay_count = 0U;
  lsda::X64LandingBinding landing_stubs[elf_image::kMaxFdes - 1U]{};
  size_t landing_count = 0U;
  uint8_t saved[kSourceWindow]{};
  uint8_t patch[kSourceWindow]{};
  intel::BlockPlan plan{};
  [[nodiscard]] size_t span() const noexcept { return saved_size; }
  [[nodiscard]] size_t guard_span() const noexcept { return size_t{prefix} + copied_size; }
  // Entry +0 can be a caller function pointer and is a valid boundary both
  // before and after patching; exclude only +0 from conservative stack scans.
  [[nodiscard]] uintptr_t ret_guard_start() const noexcept {
    return guard_span() > 1U ? entry + 1U : entry + guard_span();
  }
  [[nodiscard]] uintptr_t source_pc() const noexcept { return whole_size != 0U ? entry : patch_pc; }
};

struct RetiredInlineQueue {
  arena::InternalMutex mutex{};
  InlineState* head = nullptr;
  InlineState* in_progress = nullptr;
  size_t count = 0U;
  uint64_t drain_epoch = 0U;
  bool draining = false;
  pid_t drain_pid = 0;
  pid_t drain_tid = 0;

  void remove_cleaning_locked(InlineState* state) noexcept {
    InlineState** link = &in_progress;
    while (*link != nullptr && *link != state) link = &(*link)->cleaning_next;
    if (*link == state) *link = state->cleaning_next;
    state->cleaning_next = nullptr;
    state->cleaning = false;
  }
  void finish(InlineState* state) noexcept {
    arena::LockGuard<arena::InternalMutex> lock(mutex);
    remove_cleaning_locked(state);
    if (count != 0U) --count;
  }
  void retry(InlineState* state) noexcept {
    arena::LockGuard<arena::InternalMutex> lock(mutex);
    remove_cleaning_locked(state);
    if (!state->queued) {
      state->retired_next = head;
      head = state;
      state->queued = true;
    }
  }
  InlineState* take_locked(InlineState** link) noexcept {
    InlineState* state = *link;
    *link = state->retired_next;
    state->retired_next = nullptr;
    state->queued = false;
    state->cleaning = true;
    state->cleaning_next = in_progress;
    in_progress = state;
    return state;
  }
};
static_assert(std::is_trivially_destructible_v<RetiredInlineQueue>);
RetiredInlineQueue& retired_inline_queue() noexcept {
  static RetiredInlineQueue queue;
  return queue;
}

bool fits_rel32(uintptr_t from, uintptr_t to, size_t length) noexcept {
  if (from > UINTPTR_MAX - length) return false;
  const uintptr_t next = from + length;
  return to >= next ? to - next <= INT32_MAX : next - to <= uintptr_t{INT32_MAX} + 1;
}
void put32(uint8_t* where, uint32_t value) noexcept {
  for (unsigned i = 0; i < 4; ++i) where[i] = static_cast<uint8_t>(value >> (i * 8));
}
void put64(uint8_t* where, uint64_t value) noexcept {
  for (unsigned i = 0; i < 8; ++i) where[i] = static_cast<uint8_t>(value >> (i * 8));
}
void jump_near(uint8_t* where, uintptr_t from, uintptr_t to) noexcept {
  where[0] = 0xe9;
  put32(where + 1, static_cast<uint32_t>(to - (from + 5)));
}
void jump_absolute(uint8_t* where, uintptr_t to) noexcept {
  where[0] = 0xff;
  where[1] = 0x25;
  put32(where + 2, 0);
  put64(where + 6, to);
}
int32_t reloc_error(intel::Error error) noexcept {
  switch (error) {
    case intel::Error::kNone:
      return YUKIIHOOK_C_SUCCESS;
    case intel::Error::kTruncated:
      return YUKIIHOOK_C_SYMBOL_TOO_SHORT;
    case intel::Error::kUnreachable:
      return YUKIIHOOK_C_UNREACHABLE_BRANCH;
    case intel::Error::kInsufficientCapacity:
      return YUKIIHOOK_C_INSUFFICIENT_CAPACITY;
    case intel::Error::kInvalidBranchTarget:
      return YUKIIHOOK_C_INTERIOR_BRANCH_TARGET;
    default:
      return YUKIIHOOK_C_UNSUPPORTED_INSTRUCTION;
  }
}
bool code_reader(uint64_t pc, uint8_t* output, size_t size, void*) {
  return pc <= UINTPTR_MAX && read_executable_bytes(static_cast<uintptr_t>(pc), output, size);
}
bool bytes_equal(const uint8_t* a, const uint8_t* b, size_t length) noexcept {
  for (size_t i = 0; i < length; ++i)
    if (a[i] != b[i]) return false;
  return true;
}
void clear_handle(yukiihook_c_hook& hook) noexcept {
  hook.target = nullptr;
  hook.trampoline = nullptr;
  hook.trampoline_pool_gen = 0;
  hook.trampoline_pooled = false;
  hook.intel_state = nullptr;
  hook.intel_original_record = nullptr;
  hook.original = nullptr;
  hook.proxy_record = nullptr;
  hook.proxy_stub = nullptr;
  hook.proxy_stub_pool_gen = 0;
  hook.proxy_stub_pooled = false;
  hook.active = false;
  hook.restored = false;
  hook.patched_size = 0;
  hook.phase = HookPhase::Released;
  hook.provider_instance_token = 0;
  hook.provider_lease_token = 0;
  hook.is_trap = false;
  hook.trap_gen = 0;
  hook.reloc_map_count = 0;
  hook.min_migratable_src_off = 0;
  hook.copied_size = 0;
  hook.whole_func_guard_size = 0;
  hook.tramp_code_off = 0;
  hook.tramp_code_size = 0;
  hook.tramp_cont_off = 0;
  hook.instrument_record = nullptr;
  hook.extra_active_pin = nullptr;
  hook.skip_provider_lease = false;
  hook.bypassed_on_foreign_overwrite = false;
}
int32_t free_unpublished(yukiihook_c_hook& hook) noexcept {
  auto* state = static_cast<InlineState*>(hook.intel_state);
  // Ambient release is a void deferred operation with best-effort capacity.
  // Keep the complete owner before any partial cleanup in that context.
  if (hook.provider_lease_token != 0U &&
      image_provider_detail::current_ambient_op_scope() != nullptr)
    return YUKIIHOOK_C_CONCURRENT_UNSAFE;
  if (state != nullptr && state->retired_owned && !state->cleaning)
    return YUKIIHOOK_C_CONCURRENT_UNSAFE;
  const pid_t cleanup_pid = raw_sys::sys_getpid();
  auto fork_uncertain = [&]() noexcept {
    if (state == nullptr) return false;
    if (raw_sys::sys_getpid() != cleanup_pid) state->fork_uncertain = true;
    return state->fork_uncertain;
  };
  if (fork_uncertain()) return YUKIIHOOK_C_INDETERMINATE;
#if YUKIIHOOK_ENABLE_INSTRUMENT
  if (!release_intel_instrument_transfers_after_quiescence(
          static_cast<InstrumentRecord*>(hook.instrument_record)))
    return YUKIIHOOK_C_INDETERMINATE;
#endif

  // Release callback-capable borrowed slots while source/provider pins and
  // both execution records are still held. Never drain unrelated pool work.
  if (state != nullptr && state->short_relay != nullptr) {
    const SlotReleaseResult released = island_pool().release_slot_expected_checked(
        state->short_relay, state->short_relay_pooled, state->short_relay_generation);
    if (fork_uncertain()) return YUKIIHOOK_C_INDETERMINATE;
    if (released == SlotReleaseResult::kRetained) return YUKIIHOOK_C_INDETERMINATE;
    state->short_relay = nullptr;
    state->short_relay_pooled = false;
    state->short_relay_generation = 0U;
  }
  if (state != nullptr && state->relay != nullptr) {
    const SlotReleaseResult released = trampoline_pool().release_slot_expected_checked(
        state->relay, state->relay_pooled, state->relay_generation);
    if (fork_uncertain()) return YUKIIHOOK_C_INDETERMINATE;
    if (released == SlotReleaseResult::kRetained) return YUKIIHOOK_C_INDETERMINATE;
    state->relay = nullptr;
    state->relay_pooled = false;
    state->relay_generation = 0U;
  }
  if (hook.trampoline != nullptr && (state == nullptr || !state->native_original)) {
    const SlotReleaseResult released = trampoline_pool().release_slot_expected_checked(
        hook.trampoline, hook.trampoline_pooled, hook.trampoline_pool_gen);
    if (fork_uncertain()) return YUKIIHOOK_C_INDETERMINATE;
    if (released == SlotReleaseResult::kRetained) return YUKIIHOOK_C_INDETERMINATE;
    hook.trampoline = nullptr;
    hook.trampoline_pooled = false;
    hook.trampoline_pool_gen = 0U;
    hook.tramp_code_size = 0U;
    hook.reloc_map_count = 0U;
    target_registry_publish_owner(&hook);
  }
  if (state != nullptr) {
    if (fork_uncertain()) return YUKIIHOOK_C_INDETERMINATE;
    // Keep the main original and all source/language pins until every relay
    // loader has closed. Immutable translation nodes survive partial cleanup.
    for (NativeRelay* node = state->native_relays; node != nullptr; node = node->next) {
      const auto closed = x64_carrier::retire_staged_after_quiescence(&node->owner.text);
      if (node->owner.text.lease.module == nullptr && node->owner.text.lease.caller_span == 0U)
        node->mapped.store(false, std::memory_order_release);
      if (fork_uncertain() || closed != x64_carrier::Error::kNone) return YUKIIHOOK_C_INDETERMINATE;
    }
    const auto retired = x64_carrier::retire_after_quiescence(&state->carrier);
    if (state->native_original && state->carrier.module == nullptr &&
        state->carrier.entry == nullptr &&
        (retired == x64_carrier::Error::kNone ||
         retired == x64_carrier::Error::kOwnershipIndeterminate) &&
        (hook.tramp_code_size != 0U || hook.reloc_map_count != 0U)) {
      // Reservation audit ownership does not retain unloaded code identity.
      hook.tramp_code_size = 0U;
      hook.reloc_map_count = 0U;
      target_registry_publish_owner(&hook);
    }
    if (fork_uncertain()) return YUKIIHOOK_C_INDETERMINATE;
    if (retired != x64_carrier::Error::kNone ||
        x64_carrier::cancel(&state->reservation) != x64_carrier::Error::kNone ||
        x64_source::release(&state->source_lease) != x64_source::Error::kNone)
      return YUKIIHOOK_C_INDETERMINATE;
    if (fork_uncertain()) return YUKIIHOOK_C_INDETERMINATE;
  }
  if (hook.provider_lease_token != 0U) {
    const uint64_t token = hook.provider_lease_token;
    hook.provider_lease_token = 0U;
    // The fork recount falls back to the node snapshot when the owner is zero.
    // Publish consumption before entering the synchronous provider callback.
    target_registry_publish_owner(&hook);
    image_provider_detail::release_lease(token);
    if (fork_uncertain()) return YUKIIHOOK_C_INDETERMINATE;
  }
  // No callback-capable resource operation may follow record/stub destruction.
  if (state == nullptr || state->target_reserved) target_registry_release_owner(&hook);
  if (state != nullptr) state->target_reserved = false;
  if (hook.is_trap && state != nullptr)
    trap_dispatch::unregister_trap(state->patch_pc, hook.trap_gen);
  if (hook.proxy_stub != nullptr)
    release_dispatch_stub_after_quiescence(hook.proxy_stub, hook.proxy_stub_pooled,
                                           hook.proxy_stub_pool_gen);
  proxy_release(static_cast<ProxyRecord*>(hook.proxy_record));
  chain_pin_release(static_cast<ChainActivePin*>(hook.extra_active_pin));
  if (state != nullptr && state->owns_instrument)
    instrument_release(static_cast<InstrumentRecord*>(hook.instrument_record));
  if (state != nullptr) {
    if (state->original_stub != nullptr)
      release_dispatch_stub_after_quiescence(state->original_stub, state->original_pooled,
                                             state->original_generation);
    proxy_release(state->original_record);
    while (state->native_relays != nullptr) {
      NativeRelay* node = state->native_relays;
      state->native_relays = node->next;
      arena::free_obj(node);
    }
  }
  if (state != nullptr && state->retired_owned) retired_inline_queue().finish(state);
  clear_handle(hook);
  arena::free_obj(state);
  return YUKIIHOOK_C_SUCCESS;
}

void fill_retired_owner(yukiihook_c_hook& to, const yukiihook_c_hook& from) noexcept {
  // Atomics and queue/transaction membership belong to the fresh owner itself.
  to.target = from.target;
  raw_sys::raw_copy_bytes(to.saved, from.saved, sizeof(to.saved));
  raw_sys::raw_copy_bytes(to.patch, from.patch, sizeof(to.patch));
  to.sync_plan = from.sync_plan;
  to.trampoline = from.trampoline;
  to.trampoline_pool_gen = from.trampoline_pool_gen;
  to.trampoline_pooled = from.trampoline_pooled;
  to.active = from.active;
  to.restored = from.restored;
  to.patched_size = from.patched_size;
  to.phase = from.phase;
  to.intel_state = from.intel_state;
  to.intel_original_record = from.intel_original_record;
  to.original = from.original;
  to.proxy_record = from.proxy_record;
  to.proxy_stub = from.proxy_stub;
  to.proxy_stub_pool_gen = from.proxy_stub_pool_gen;
  to.proxy_stub_pooled = from.proxy_stub_pooled;
  to.provider_instance_token = from.provider_instance_token;
  to.provider_lease_token = from.provider_lease_token;
  to.skip_provider_lease = from.skip_provider_lease;
  to.is_trap = from.is_trap;
  to.trap_gen = from.trap_gen;
  to.disallow_pc_migration = from.disallow_pc_migration;
  to.whole_func_guard_size = from.whole_func_guard_size;
  to.tramp_code_off = from.tramp_code_off;
  to.tramp_code_size = from.tramp_code_size;
  to.copied_size = from.copied_size;
  to.tramp_cont_off = from.tramp_cont_off;
  to.reloc_map_count = from.reloc_map_count;
  to.min_migratable_src_off = from.min_migratable_src_off;
  raw_sys::raw_copy_bytes(to.reloc_src_off, from.reloc_src_off, sizeof(to.reloc_src_off));
  raw_sys::raw_copy_bytes(to.reloc_dst_off, from.reloc_dst_off, sizeof(to.reloc_dst_off));
  to.extra_active_pin = from.extra_active_pin;
  to.instrument_record = from.instrument_record;
  to.backend = from.backend;
}

int32_t transfer_to_retired(yukiihook_c_hook& hook, bool permanent,
                            bool allow_current_transaction = false) noexcept {
  auto* state = static_cast<InlineState*>(hook.intel_state);
  if (state == nullptr || state->retired_owned ||
      hook.queued_in_tx.load(std::memory_order_acquire) ||
      (hook.tx_committing.load(std::memory_order_acquire) &&
       !(allow_current_transaction &&
         hook.tx_owner_tid.load(std::memory_order_acquire) == raw_sys::sys_gettid())) ||
      hook.deferred_abandon_queued.load(std::memory_order_acquire))
    return YUKIIHOOK_C_CONCURRENT_UNSAFE;
  auto& queue = retired_inline_queue();
  arena::LockGuard<arena::InternalMutex> lock(queue.mutex);
  if (queue.count == SIZE_MAX) return YUKIIHOOK_C_INSUFFICIENT_CAPACITY;
  fill_retired_owner(state->retired_owner, hook);
  if (state->target_reserved) {
    const TargetOwnerTransferIdentity identity{state, hook.proxy_stub, hook.proxy_stub_pool_gen,
                                               allow_current_transaction};
    if (!target_registry_retarget_owner(&hook, &state->retired_owner, identity)) {
      clear_handle(state->retired_owner);
      return YUKIIHOOK_C_CONCURRENT_UNSAFE;
    }
  }
  state->retired_owned = true;
  state->permanently_retained = permanent;
  state->retired_mode = alloc_detail::current_reclaim_mode();
  state->retired_ready_ns = alloc_detail::ready_ns_after(alloc_detail::current_reclaim_grace_ns());
  state->retired_next = queue.head;
  state->queued = true;
  queue.head = state;
  ++queue.count;
  clear_handle(hook);
  return YUKIIHOOK_C_SUCCESS;
}

int32_t confirm_restore(yukiihook_c_hook& hook, InlineState& state) noexcept {
  if (state.publication_attempted &&
      synchronize_instruction_view(state.sync_plan, SyncOperation::Restore) !=
          SyncResult::Confirmed)
    return YUKIIHOOK_C_INDETERMINATE;
  if (hook.is_trap) {
    trap_dispatch::unregister_trap(state.patch_pc, hook.trap_gen);
    hook.is_trap = false;
    hook.trap_gen = 0;
  }
  hook.phase = HookPhase::RestoredPendingReclaim;
  // Pair with the proxy's pin-before-target-load protocol. A late entrant
  // must bypass the callback even if WAIT_CALLBACKS has already observed zero.
  if (auto* record = static_cast<ProxyRecord*>(hook.proxy_record)) {
    record->target.store(hook.original, std::memory_order_seq_cst);
    record->bypassed.store(true, std::memory_order_seq_cst);
  }
  if (hook.instrument_record != nullptr)
    static_cast<InstrumentRecord*>(hook.instrument_record)
        ->active.store(false, std::memory_order_seq_cst);
  return YUKIIHOOK_C_SUCCESS;
}

bool no_native_source(x64_source::Error error) noexcept {
  return error == x64_source::Error::kNoImage || error == x64_source::Error::kNoUnwind ||
         error == x64_source::Error::kNoFde;
}

int32_t retain_original_references(InlineState& state,
                                   x64_original::X64PicExtras* extras = nullptr) noexcept {
  if (extras != nullptr) {
    state.landing_count = 0U;
    extras->landings.bindings = state.landing_stubs;
    extras->landings.code_size = state.plan.code_size;
    extras->landings.count = 0U;
  }
  if (state.source_lease.row.descriptor.lsda.value == 0U) return YUKIIHOOK_C_SUCCESS;
  constexpr size_t kRefBytes = lsda::kMaxReferences * sizeof(lsda::Reference);
  struct ReferenceBuffer {
    lsda::Reference* data = nullptr;
    ReferenceBuffer() noexcept {
      void* mem = raw_sys::sys_mmap(nullptr, kRefBytes, PROT_READ | PROT_WRITE,
                                    MAP_PRIVATE | MAP_ANONYMOUS, -1, 0U);
      if (mem != MAP_FAILED) data = static_cast<lsda::Reference*>(mem);
    }
    ~ReferenceBuffer() noexcept {
      if (data != nullptr) (void)raw_sys::sys_munmap(data, kRefBytes);
    }
    ReferenceBuffer(const ReferenceBuffer&) = delete;
    ReferenceBuffer& operator=(const ReferenceBuffer&) = delete;
  } references;
  if (references.data == nullptr) return YUKIIHOOK_C_OUT_OF_MEMORY;
  size_t reference_count = 0;
  const auto collect =
      extras != nullptr ? &lsda::collect_x64_pic_references : &lsda::collect_x64_references;
  const auto collected =
      collect(state.source_lease.source, state.source_lease.row.descriptor, state.plan,
              references.data, lsda::kMaxReferences, &reference_count);
  if (collected != lsda::Error::kNone)
    return collected == lsda::Error::kCapacity ? YUKIIHOOK_C_INSUFFICIENT_CAPACITY
                                               : YUKIIHOOK_C_UNSUPPORTED_INSTRUCTION;
  for (size_t i = 0; i < reference_count; ++i) {
    const auto pinned = x64_source::retain_reference(
        &state.source_lease, references.data[i].address, references.data[i].executable);
    if (pinned != x64_source::Error::kNone)
      return pinned == x64_source::Error::kCapacity      ? YUKIIHOOK_C_INSUFFICIENT_CAPACITY
             : pinned == x64_source::Error::kOutOfMemory ? YUKIIHOOK_C_OUT_OF_MEMORY
                                                         : YUKIIHOOK_C_CONCURRENT_UNSAFE;
    if (extras != nullptr && references.data[i].executable) {
      if (state.landing_count == elf_image::kMaxFdes - 1U) return YUKIIHOOK_C_INSUFFICIENT_CAPACITY;
      const uint32_t offset = (extras->landings.code_size + 15U) & ~uint32_t{15U};
      state.landing_stubs[state.landing_count++] = {references.data[i].address, offset, 19U};
      extras->landings.code_size = offset + 19U;
    }
  }
  if (extras != nullptr) extras->landings.count = state.landing_count;
  return YUKIIHOOK_C_SUCCESS;
}

intel::Error plan_original(InlineState& state, const uint8_t* source, size_t available,
                           uintptr_t destination, size_t minimum, intel::BlockPolicy policy,
                           const intel::BlockPointerCells* cells = nullptr,
                           const intel::BlockRelays* relays = nullptr) noexcept {
  if (cells != nullptr && relays != nullptr) return intel::Error::kInvalidArgument;
  if (state.whole_size != 0U) {
    intel::WholeFuncPlan whole{};
    const bool has_lsda = state.source_lease.row.descriptor.lsda.value != 0U;
    const auto error =
        relays != nullptr
            ? intel::plan_whole_function(intel::Mode::kX64, source, available, state.entry,
                                         destination, policy, has_lsda, *relays, &whole)
        : cells != nullptr
            ? intel::plan_whole_function(intel::Mode::kX64, source, available, state.entry,
                                         destination, policy, has_lsda, *cells, &whole)
            : intel::plan_whole_function(intel::Mode::kX64, source, available, state.entry,
                                         destination, policy, has_lsda, &whole);
    if (error == intel::Error::kNone) state.plan = whole.block;
    return error;
  }
  return relays != nullptr ? intel::plan_block(intel::Mode::kX64, source, available, state.patch_pc,
                                               destination, minimum, policy, *relays, &state.plan)
         : cells != nullptr
             ? intel::plan_block(intel::Mode::kX64, source, available, state.patch_pc, destination,
                                 minimum, policy, *cells, &state.plan)
             : intel::plan_block(intel::Mode::kX64, source, available, state.patch_pc, destination,
                                 minimum, policy, &state.plan);
}

int32_t original_error(x64_original::Error error) noexcept {
  switch (error) {
    case x64_original::Error::kNone:
      return YUKIIHOOK_C_SUCCESS;
    case x64_original::Error::kOwnershipIndeterminate:
      return YUKIIHOOK_C_INDETERMINATE;
    case x64_original::Error::kCapacity:
      return YUKIIHOOK_C_INSUFFICIENT_CAPACITY;
    case x64_original::Error::kNoMemory:
      return YUKIIHOOK_C_OUT_OF_MEMORY;
    case x64_original::Error::kBackingUnavailable:
    case x64_original::Error::kLoadFailed:
      return YUKIIHOOK_C_NO_TRAMPOLINE_MAPPING;
    default:
      return YUKIIHOOK_C_UNSUPPORTED_INSTRUCTION;
  }
}

int32_t prepare_owned_original(InlineState& state, const uint8_t* source, size_t available,
                               size_t minimum, intel::BlockPolicy policy,
                               const X64OriginalBacking* backing) noexcept {
  // Decode the actual selected prefix without needing a far destination first.
  // Temporary relay addresses only validate metadata; they are never loaded or
  // published. Each ordinary loader address is checked by the final replan.
  intel::BlockRelays relays;
  const size_t required = state.whole_size != 0U ? available : minimum;
  size_t offset = 0U;
  for (size_t i = 0U; offset < required; ++i) {
    if (i == intel::kMaxBlockInstructions || offset >= available)
      return YUKIIHOOK_C_INSUFFICIENT_CAPACITY;
    const size_t source_offset = offset;
    intel::DecodedInsn decoded{};
    const auto decoded_error =
        intel::decode_one(intel::Mode::kX64, source + offset, available - offset,
                          state.source_pc() + offset, &decoded);
    if (decoded_error != intel::Error::kNone) return reloc_error(decoded_error);
    offset += decoded.length;
    if (!decoded.is_rip_relative || decoded.address_size != 8U || decoded.map != 0U ||
        decoded.encoding != intel::Encoding::kLegacy || decoded.opcode != 0xffU ||
        decoded.modrm_offset == 0U)
      continue;
    const uint8_t group = (source[source_offset + decoded.modrm_offset] >> 3U) & 7U;
    if (group != 2U && group != 4U) continue;
    const uintptr_t distance = 4096U + i * 64U;
    uint8_t scratch[intel::kMaxInsnSize]{};
    for (unsigned side = 0U; side < 2U; ++side) {
      const bool below = side != 0U;
      if (below ? state.source_pc() < distance
                : state.source_pc() > UINTPTR_MAX - distance - intel::kMaxIndirectRelaySize)
        continue;
      const uintptr_t candidate =
          below ? state.source_pc() - distance : state.source_pc() + distance;
      if (intel::rebase_relative_operand(intel::Mode::kX64, source + source_offset, decoded.length,
                                         state.source_pc() + source_offset, candidate + 4U, scratch,
                                         sizeof(scratch)) != intel::Error::kNone)
        continue;
      relays.branches[i] = candidate;
      break;
    }
    if (relays.branches[i] == 0U) return YUKIIHOOK_C_UNSUPPORTED_INSTRUCTION;
  }
  uintptr_t observed_base = 0U;
  // Bionic randomizes each independent load, so retrying a previously observed
  // base need not converge. PIC originals keep all external addresses absolute.
  policy.position_independent = true;
  auto planned =
      plan_original(state, source, available, state.source_pc(), minimum, policy, nullptr, &relays);
  if (planned != intel::Error::kNone) return reloc_error(planned);
  x64_original::X64PicExtras extras;
  const int32_t retained = retain_original_references(state, &extras);
  if (retained != YUKIIHOOK_C_SUCCESS) return retained;
  for (size_t i = 0U; i < state.plan.count; ++i) {
    if (state.plan.instructions[i].form != intel::BlockForm::kIndirectRelay) continue;
    auto* node = arena::alloc_obj<NativeRelay>();
    if (node == nullptr) return YUKIIHOOK_C_OUT_OF_MEMORY;
    node->next = state.native_relays;
    state.native_relays = node;
    ++state.native_relay_count;
    const int fd = backing != nullptr ? backing->create(backing->user_data) : -1;
    if (backing != nullptr && fd < 0) return YUKIIHOOK_C_NO_TRAMPOLINE_MAPPING;
    const auto staged = x64_original::stage_indirect_relay(
        state.source_lease.source, state.plan, i, state.source_lease.language, &node->owner, fd);
    if (staged != x64_original::Error::kNone) return original_error(staged);
    node->code_begin = node->owner.text.lease.address + elf_image::kTextOffset;
    relays.branches[i] = node->code_begin;
  }
  planned =
      plan_original(state, source, available, state.source_pc(), minimum, policy, nullptr, &relays);
  if (planned != intel::Error::kNone) return reloc_error(planned);
  const int owned_backing = backing != nullptr ? backing->create(backing->user_data) : -1;
  if (backing != nullptr && owned_backing < 0) return YUKIIHOOK_C_NO_TRAMPOLINE_MAPPING;
  const auto prepared = x64_original::prepare_owned(
      state.source_lease.source, state.plan, state.source_lease.language, &state.carrier,
      &observed_base, owned_backing,
      state.caller_thunk.instruction_size != 0U ? &state.caller_thunk : nullptr, nullptr, &extras);
  if (prepared != x64_original::Error::kNone && state.carrier.module != nullptr)
    return YUKIIHOOK_C_INDETERMINATE;
  if (prepared != x64_original::Error::kNone) return original_error(prepared);
  state.plan.destination = reinterpret_cast<uintptr_t>(state.carrier.entry);
  for (NativeRelay* node = state.native_relays; node != nullptr; node = node->next) {
    const auto finalized = x64_original::finalize_relay(state.source_lease.source, state.plan,
                                                        state.source_lease.language, &node->owner);
    if (finalized != x64_original::Error::kNone) return original_error(finalized);
    node->mapped.store(true, std::memory_order_release);
  }
  return YUKIIHOOK_C_SUCCESS;
}

int32_t prepare_native_original(InlineState& state, const uint8_t* source, size_t available,
                                size_t minimum, intel::BlockPolicy policy,
                                const X64OriginalBacking* backing) noexcept {
#if defined(__ANDROID__)
  return prepare_owned_original(state, source, available, minimum, policy, backing);
#else
  const uintptr_t reach = uintptr_t{INT32_MAX} - x64_carrier::kReservationSize;
  const uintptr_t low = state.entry > reach ? state.entry - reach : raw_sys::page_size();
  const uintptr_t high = state.entry <= UINTPTR_MAX - reach ? state.entry + reach : UINTPTR_MAX;
  for (unsigned attempt = 0; attempt < 16U; ++attempt) {
    const uintptr_t distance = uintptr_t{attempt / 2U} * 0x02000000U;
    uintptr_t hint = state.entry;
    if ((attempt & 1U) == 0U) {
      if (distance > high - state.entry) continue;
      hint += distance;
    } else {
      if (distance > state.entry - low) continue;
      hint -= distance;
    }
    if (x64_carrier::reserve_near(low, high, hint, &state.reservation) != x64_carrier::Error::kNone)
      continue;
    const auto planned =
        plan_original(state, source, available, state.reservation.address + elf_image::kTextOffset,
                      minimum, policy);
    if (planned != intel::Error::kNone) {
      if (x64_carrier::cancel(&state.reservation) != x64_carrier::Error::kNone)
        return YUKIIHOOK_C_INDETERMINATE;
      if (planned == intel::Error::kUnreachable) continue;
      return reloc_error(planned);
    }
    const int32_t retained = retain_original_references(state);
    if (retained != YUKIIHOOK_C_SUCCESS) return retained;
    const int owned_backing = backing != nullptr ? backing->create(backing->user_data) : -1;
    if (backing != nullptr && owned_backing < 0) return YUKIIHOOK_C_NO_TRAMPOLINE_MAPPING;
    const auto prepared = x64_original::prepare(
        state.source_lease.source, state.plan, state.source_lease.language, &state.reservation,
        &state.carrier, owned_backing,
        state.caller_thunk.instruction_size != 0U ? &state.caller_thunk : nullptr);
    switch (prepared) {
      case x64_original::Error::kNone:
        return YUKIIHOOK_C_SUCCESS;
      case x64_original::Error::kAddressMismatch:
        continue;
      case x64_original::Error::kOwnershipIndeterminate:
        return YUKIIHOOK_C_INDETERMINATE;
      case x64_original::Error::kCapacity:
        return YUKIIHOOK_C_INSUFFICIENT_CAPACITY;
      case x64_original::Error::kNoMemory:
        return YUKIIHOOK_C_OUT_OF_MEMORY;
      case x64_original::Error::kBackingUnavailable:
      case x64_original::Error::kLoadFailed:
        return YUKIIHOOK_C_NO_TRAMPOLINE_MAPPING;
      default:
        return YUKIIHOOK_C_UNSUPPORTED_INSTRUCTION;
    }
  }
  return prepare_owned_original(state, source, available, minimum, policy, backing);
#endif
}
}  // namespace

bool translate_x64_inline_landing_pc(const void* opaque, uintptr_t trampoline, uintptr_t pc,
                                     uintptr_t* original) noexcept {
  if (opaque == nullptr || trampoline == 0U || pc < trampoline) return false;
  const auto* state = static_cast<const InlineState*>(opaque);
  const uintptr_t offset = pc - trampoline;
  for (size_t i = 0U; i < state->landing_count; ++i) {
    const auto& landing = state->landing_stubs[i];
    if (offset >= landing.code_offset && offset - landing.code_offset < landing.code_size) {
      if (original != nullptr) *original = landing.source_pc;
      return true;
    }
  }
  return false;
}

bool translate_x64_inline_relay_pc(const void* opaque, uintptr_t pc, uintptr_t* original) noexcept {
  if (opaque == nullptr) return false;
  const auto* state = static_cast<const InlineState*>(opaque);
  for (const NativeRelay* node = state->native_relays; node != nullptr; node = node->next) {
    if (!node->mapped.load(std::memory_order_acquire) || pc < node->code_begin) continue;
    const uintptr_t offset = pc - node->code_begin;
    // Map only immutable code/landing extents, never padding or pointer data.
    const auto& relay = node->owner;
    for (size_t i = 0U; i < relay.landing_count; ++i) {
      const auto& landing = relay.landings[i];
      if (offset >= landing.code_offset && offset - landing.code_offset < 11U) {
        if (original != nullptr) *original = landing.source_pc;
        return true;
      }
    }
    const auto& insn = state->plan.instructions[relay.instruction_index];
    const uintptr_t tail = 4U + insn.decoded.length;
    if (offset < tail || (offset >= tail && offset - tail < 7U && insn.relay_size > tail)) {
      if (original != nullptr)
        *original =
            state->source_pc() + insn.source_offset + (offset < tail ? 0U : insn.decoded.length);
      return true;
    }
  }
  return false;
}

bool translate_x64_inline_trampoline_pc(const void* opaque, uintptr_t trampoline, uintptr_t pc,
                                        bool is_return_address, uintptr_t* original) noexcept {
  (void)is_return_address;
  if (opaque == nullptr || trampoline == 0U) return false;
  const auto* state = static_cast<const InlineState*>(opaque);
  if (state->plan.code_size == 0U) return false;
  const uintptr_t code_begin = trampoline + (state->native_original ? 0U : kOriginalOffset);
  if (pc < code_begin || pc - code_begin >= state->plan.code_size) return false;
  const uintptr_t rel = pc - code_begin;
  if (state->plan.continuation_offset != 0U && rel >= state->plan.continuation_offset) {
    if (original != nullptr) *original = state->plan.source + state->plan.copied_size;
    return true;
  }
  if (state->plan.count == 0U || rel < state->plan.instructions[0].output_offset) {
    if (original != nullptr) *original = state->plan.source;
    return true;
  }
  for (size_t i = 0U; i < state->plan.count; ++i) {
    const auto& insn = state->plan.instructions[i];
    if (rel < insn.output_offset || rel - insn.output_offset >= insn.output_size) continue;
    const uintptr_t inside = rel - insn.output_offset;
    uintptr_t off = insn.source_offset;
    if (insn.form == intel::BlockForm::kCall && insn.output_size >= 16U) {
      const uintptr_t call_len = state->plan.policy.notrack_direct_far ? 7U : 6U;
      if (inside >= call_len) {
        off += insn.decoded.length;
      }
    } else if (insn.form == intel::BlockForm::kIndirectRelay && insn.output_size >= 10U) {
      if (inside >= insn.output_size - 4U) {
        off += insn.decoded.length;
      }
    }
    if (original != nullptr) *original = state->plan.source + off;
    return true;
  }
  return false;
}

static int32_t install_x64_inline_attempt(
    void* target, void* replacement, bool closure, void* user_data,
    const yukiihook_c_install_options* options, yukiihook_c_hook* hook, void** original,
    size_t minimum_original_bytes, const X64OriginalBacking* backing, InstrumentRecord* instrument,
    bool force_trap, bool* retry_trap, bool internal_slots) noexcept {
  ForkOpGuard admission;
  if (!admission.ok()) return admission.error();
  bool preserve_original = false;
  if (options != nullptr && original != nullptr) {
    uint32_t opt_sz = 0U;
    raw_sys::raw_copy_bytes(&opt_sz, options, sizeof(opt_sz));
    if (opt_sz == offsetof(yukiihook_c_install_options, diagnostics) ||
        opt_sz == sizeof(yukiihook_c_install_options)) {
      yukiihook_c_install_options local_opts{};
      raw_sys::raw_copy_bytes(&local_opts, options, opt_sz);
      preserve_original = original == local_opts.pre_publish_trampoline_slot ||
                          original == local_opts.pre_publish_entry_slot;
    }
  }
  if (original != nullptr && !preserve_original) *original = nullptr;
  if (target == nullptr || (replacement == nullptr && instrument == nullptr) || hook == nullptr)
    return YUKIIHOOK_C_NULL_POINTER;
  if (hook->phase != HookPhase::Released || hook->intel_state != nullptr)
    return YUKIIHOOK_C_ALREADY_HOOKED;
  ParsedOptions parsed{};
  const int32_t parsed_rc = parse_install_options(options, &parsed);
  if (parsed_rc != YUKIIHOOK_C_SUCCESS) return parsed_rc;
  auto finish = [&](int32_t error, uint32_t stage, uint32_t path = YUKIIHOOK_C_PATH_NONE) {
    if (hook->intel_state != nullptr && hook->instrument_record != nullptr)
      static_cast<InlineState*>(hook->intel_state)->owns_instrument = true;
    set_diag_result(parsed.diagnostics, error, stage, path);
    return error;
  };
  if (parsed.chain_append || (parsed.instrument_no_simd && instrument == nullptr) ||
      target == replacement || minimum_original_bytes > kSourceWindow ||
      (backing != nullptr && backing->create == nullptr))
    return finish(YUKIIHOOK_C_INVALID_ARGUMENT, YUKIIHOOK_C_STAGE_VALIDATE);
  if (!unwind_providers_ready())
    return finish(YUKIIHOOK_C_CONCURRENT_UNSAFE, YUKIIHOOK_C_STAGE_VALIDATE);
  const bool trap_allowed =
      YUKIIHOOK_ENABLE_TRAP_FALLBACK &&
      (parsed.force_trap || parsed.allow_trap || trap_dispatch::get_global_fallback());
  const bool short_allowed =
      instrument == nullptr && (parsed.allow_elf_gaps || parsed.allow_dead_init_caves);
  bool use_trap = parsed.force_trap ||
                  (trap_allowed && (force_trap || (parsed.max_patch_size < 5U && !short_allowed)));
  size_t minimum = use_trap || (short_allowed && parsed.max_patch_size < 5U)
                       ? 2U
                       : (!parsed.prefer_relative && parsed.max_patch_size >= 14U ? 14U : 5U);
  size_t relocation_minimum = minimum_original_bytes > minimum ? minimum_original_bytes : minimum;
  if (parsed.max_patch_size < minimum)
    return finish(YUKIIHOOK_C_INVALID_ARGUMENT, YUKIIHOOK_C_STAGE_VALIDATE);
  if (use_trap && !YUKIIHOOK_ENABLE_TRAP_FALLBACK)
    return finish(YUKIIHOOK_C_FEATURE_DISABLED, YUKIIHOOK_C_STAGE_VALIDATE);
  const uintptr_t entry = reinterpret_cast<uintptr_t>(target);
  const size_t min_probe_span = trap_allowed || short_allowed ? 2U : minimum;
  if (is_yukiihook_internal_code_range(entry, min_probe_span))
    return finish(YUKIIHOOK_C_INVALID_ARGUMENT, YUKIIHOOK_C_STAGE_VALIDATE);
  if (entry > UINTPTR_MAX - kSourceWindow || !page_range_executable(entry, min_probe_span))
    return finish(YUKIIHOOK_C_PERMISSION_DENIED, YUKIIHOOK_C_STAGE_BOUNDS);
  if (target_registry_contains_target(entry))
    return finish(YUKIIHOOK_C_ALREADY_HOOKED, YUKIIHOOK_C_STAGE_RESERVE_TARGET);
  TargetBounds bounds{};
  query_target_bounds(entry, &bounds);
  if (parsed.diagnostics != nullptr) {
    parsed.diagnostics->resolved_target = target;
    parsed.diagnostics->symbol_bound = bounds.have_symbol_size ? bounds.symbol_size : 0U;
  }
  if (bounds.is_special_mapping && parsed.backend.kind == YUKIIHOOK_C_BACKEND_USERSPACE)
    return finish(YUKIIHOOK_C_PERMISSION_DENIED, YUKIIHOOK_C_STAGE_BOUNDS);
  size_t available = kSourceWindow;
  if (bounds.have_vma && bounds.executable_window_size < available)
    available = bounds.executable_window_size;
  if (bounds.have_symbol_size && bounds.symbol_size < available) available = bounds.symbol_size;
  uint8_t source[kWholeWindow]{};
  if (available < (trap_allowed || short_allowed ? 2U : minimum) ||
      !read_executable_bytes(entry, source, available))
    return finish(YUKIIHOOK_C_SYMBOL_TOO_SHORT, YUKIIHOOK_C_STAGE_BOUNDS);
  const size_t prefix = available >= 4 && source[0] == 0xf3 && source[1] == 0x0f &&
                                source[2] == 0x1e && source[3] == 0xfa
                            ? 4U
                            : 0U;
  if (parsed.max_patch_size < prefix + (trap_allowed || short_allowed ? 2U : 5U))
    return finish(YUKIIHOOK_C_SYMBOL_TOO_SHORT, YUKIIHOOK_C_STAGE_BOUNDS);
  if (!use_trap && trap_allowed && parsed.max_patch_size < prefix + 5U && !short_allowed)
    use_trap = true;
  minimum = use_trap ? 2U
                     : (!parsed.prefer_relative && parsed.max_patch_size >= prefix + 14U &&
                                available >= prefix + 14U
                            ? 14U
                            : 5U);
  relocation_minimum = minimum_original_bytes > minimum ? minimum_original_bytes : minimum;
  intel::CallerThunk caller_thunk{};
  if (instrument == nullptr &&
      intel::detect_caller_thunk(intel::Mode::kX64, source + prefix, available - prefix,
                                 entry + prefix, &caller_thunk)) {
    if (minimum_original_bytes < caller_thunk.minimum_bytes)
      minimum_original_bytes = caller_thunk.minimum_bytes;
    if (relocation_minimum < minimum_original_bytes) relocation_minimum = minimum_original_bytes;
  }
  bool short_jump = !use_trap && short_allowed &&
                    (parsed.max_patch_size < prefix + 5U || available < prefix + 5U);
  if (short_jump) {
    minimum = 2U;
    relocation_minimum = minimum_original_bytes > minimum ? minimum_original_bytes : minimum;
  }
  if (!use_trap && !short_jump && trap_allowed && available >= prefix + 2U &&
      parsed.max_patch_size >= prefix + 2U &&
      (available < prefix + relocation_minimum || parsed.max_patch_size < prefix + minimum) &&
      minimum_original_bytes <= available - prefix) {
    use_trap = true;
    minimum = 2U;
    relocation_minimum = minimum_original_bytes > minimum ? minimum_original_bytes : minimum;
  }
  if (available < prefix + relocation_minimum || parsed.max_patch_size < prefix + minimum)
    return finish(YUKIIHOOK_C_SYMBOL_TOO_SHORT, YUKIIHOOK_C_STAGE_BOUNDS);
  // A branch into the overwritten prefix needs a complete, exact function
  // graph. Keep the write span small while guarding and relocating every row.
  size_t whole_size = 0U;
  if (!use_trap && instrument == nullptr && caller_thunk.instruction_size == 0U &&
      bounds.have_exact_symbol_size && bounds.have_symbol_start && bounds.symbol_start == entry &&
      !bounds.has_lsda && bounds.symbol_size <= kWholeWindow &&
      bounds.symbol_size >= prefix + relocation_minimum &&
      page_range_executable(entry, bounds.symbol_size)) {
    uint8_t whole_source[kWholeWindow]{};
    bool interior = false;
    if (read_executable_bytes(entry, whole_source, bounds.symbol_size) &&
        bytes_equal(source, whole_source, available) &&
        intel::has_interior_branch(intel::Mode::kX64, whole_source, bounds.symbol_size, entry,
                                   prefix, minimum, &interior) == intel::Error::kNone &&
        (interior || short_jump)) {
      whole_size = bounds.symbol_size;
      available = whole_size;
      raw_sys::raw_copy_bytes(source, whole_source, available);
    }
  }
  if (short_jump && whole_size == 0U) {
    if (!trap_allowed || parsed.max_patch_size < prefix + 2U ||
        minimum_original_bytes > available - prefix)
      return finish(YUKIIHOOK_C_SYMBOL_TOO_SHORT, YUKIIHOOK_C_STAGE_BOUNDS);
    short_jump = false;
    use_trap = true;
  }
  const size_t source_offset = whole_size != 0U ? 0U : prefix;
  const size_t guard_check_span = whole_size != 0U ? whole_size : (prefix + minimum);
  if (is_yukiihook_internal_code_range(entry, guard_check_span))
    return finish(YUKIIHOOK_C_INVALID_ARGUMENT, YUKIIHOOK_C_STAGE_VALIDATE);
  auto* state = arena::alloc_obj<InlineState>();
  auto* record = arena::alloc_obj<ProxyRecord>();
  if (state == nullptr || record == nullptr) {
    arena::free_obj(state);
    proxy_release(record);
    return finish(YUKIIHOOK_C_OUT_OF_MEMORY, YUKIIHOOK_C_STAGE_ALLOC_TRAMPOLINE);
  }
  state->entry = entry;
  state->caller_thunk = caller_thunk;
  state->patch_pc = entry + prefix;
  state->prefix = static_cast<uint8_t>(prefix);
  state->whole_size = static_cast<uint16_t>(whole_size);
  state->patch_size = static_cast<uint8_t>(minimum);
  hook->intel_state = state;
  hook->instrument_record = instrument;
  hook->proxy_record = record;
  hook->target = reinterpret_cast<uint8_t*>(entry);
  hook->phase = HookPhase::Prepared;
  const pid_t install_pid = raw_sys::sys_getpid();
  auto abandon = [&](int32_t error, uint32_t stage, uint32_t path = YUKIIHOOK_C_PATH_NONE) {
    const bool forked = raw_sys::sys_getpid() != install_pid;
    if (forked || state->original_observed || free_unpublished(*hook) != YUKIIHOOK_C_SUCCESS) {
      if (forked) state->fork_uncertain = true;
      hook->active = false;
      hook->restored = true;
      hook->phase = HookPhase::RestoredPendingReclaim;
      target_registry_publish_owner(hook);
      return finish(forked ? YUKIIHOOK_C_FORK_CHILD_UNAVAILABLE : YUKIIHOOK_C_INDETERMINATE, stage,
                    path);
    }
    // Retry only a clean, unpublished relocation failure. An uncertain owner,
    // source race, patch rejection or synchronization failure keeps its result.
    *retry_trap =
        !use_trap && trap_allowed && minimum_original_bytes < minimum &&
        (stage == YUKIIHOOK_C_STAGE_ANALYZE || stage == YUKIIHOOK_C_STAGE_INTERIOR_BRANCH ||
         stage == YUKIIHOOK_C_STAGE_ALLOC_TRAMPOLINE) &&
        (error == YUKIIHOOK_C_UNSUPPORTED_INSTRUCTION || error == YUKIIHOOK_C_SYMBOL_TOO_SHORT ||
         error == YUKIIHOOK_C_INTERIOR_BRANCH_TARGET || error == YUKIIHOOK_C_NO_TRAMPOLINE_MAPPING);
    return finish(error, stage, path);
  };
  if (symbol_monitor_active_on_current_thread() &&
      !symbol_native_operation_allowed_on_current_thread())
    return abandon(YUKIIHOOK_C_CONCURRENT_UNSAFE, YUKIIHOOK_C_STAGE_VALIDATE);
  const auto source_result = x64_source::acquire(state->patch_pc, &state->source_lease);
  if (source_result == x64_source::Error::kNone) {
    state->native_original = true;
    uint8_t pinned[kWholeWindow]{};
    if (!read_executable_bytes(entry, pinned, available) || !bytes_equal(source, pinned, available))
      return abandon(YUKIIHOOK_C_CONCURRENT_UNSAFE, YUKIIHOOK_C_STAGE_BOUNDS);
  } else if (!no_native_source(source_result)) {
    return abandon(source_result == x64_source::Error::kCapacity ? YUKIIHOOK_C_INSUFFICIENT_CAPACITY
                   : source_result == x64_source::Error::kOutOfMemory
                       ? YUKIIHOOK_C_OUT_OF_MEMORY
                       : YUKIIHOOK_C_UNSUPPORTED_INSTRUCTION,
                   YUKIIHOOK_C_STAGE_ANALYZE);
  } else if (source_result != x64_source::Error::kNoImage) {
    const auto code_pin = x64_source::acquire_code(state->patch_pc, &state->source_lease);
    if (code_pin != x64_source::Error::kNone)
      return abandon(code_pin == x64_source::Error::kOutOfMemory ? YUKIIHOOK_C_OUT_OF_MEMORY
                                                                 : YUKIIHOOK_C_CONCURRENT_UNSAFE,
                     YUKIIHOOK_C_STAGE_ANALYZE);
    uint8_t pinned[kWholeWindow]{};
    if (!read_executable_bytes(entry, pinned, available) || !bytes_equal(source, pinned, available))
      return abandon(YUKIIHOOK_C_CONCURRENT_UNSAFE, YUKIIHOOK_C_STAGE_BOUNDS);
  }
  intel::BlockPolicy policy{};
  policy.read_code = &code_reader;
  if (state->native_original) {
    // Loader placement can be farther than rel32 reach on Android. These
    // immutable direct edges retain their original IBT semantics with NOTRACK.
    policy.allow_indirect_far = true;
    policy.notrack_direct_far = true;
    policy.allow_stack_scratch = true;
  }
  // Allocate the unpublished dispatch entry before choosing the entry branch.
  // Its stable address can avoid an island; records become callable only after
  // the original and all of their fields have been prepared below.
  bool stub_indeterminate = false;
  if (instrument != nullptr) {
#if YUKIIHOOK_ENABLE_INSTRUMENT
    if (!alloc_dispatch_stub(instrument,
                             reinterpret_cast<void*>(&yukiihook_instrument_dispatch_x64),
                             &hook->proxy_stub, &hook->proxy_stub_pooled, true, &stub_indeterminate,
                             false, &hook->proxy_stub_pool_gen))
      return abandon(YUKIIHOOK_C_NO_TRAMPOLINE_MAPPING, YUKIIHOOK_C_STAGE_ALLOC_TRAMPOLINE);
#else
    return abandon(YUKIIHOOK_C_FEATURE_DISABLED, YUKIIHOOK_C_STAGE_VALIDATE);
#endif
  } else if (!alloc_dispatch_stub(record, reinterpret_cast<void*>(&yukiihook_proxy_dispatch_x64),
                                  &hook->proxy_stub, &hook->proxy_stub_pooled, true,
                                  &stub_indeterminate, false, &hook->proxy_stub_pool_gen)) {
    return abandon(YUKIIHOOK_C_NO_TRAMPOLINE_MAPPING, YUKIIHOOK_C_STAGE_ALLOC_TRAMPOLINE);
  }
  const uintptr_t dispatch = reinterpret_cast<uintptr_t>(hook->proxy_stub);
  IslandSlot short_slot;
  if (short_jump) {
    const uintptr_t next = state->patch_pc + 2U;
    const uintptr_t short_low = next > 128U ? next - 128U : raw_sys::page_size();
    const uintptr_t short_high = next <= UINTPTR_MAX - 192U ? next + 192U : UINTPTR_MAX;
    short_slot = island_pool().alloc_near(
        short_low, short_high, next, PROT_READ | PROT_EXEC,
        [next](uintptr_t address) {
          return address >= next ? address - next <= 127U : next - address <= 128U;
        },
        !symbol_monitor_active_on_current_thread(), parsed.allow_elf_gaps,
        parsed.allow_dead_init_caves, true, 0);
    if (!short_slot)
      return abandon(YUKIIHOOK_C_NO_TRAMPOLINE_MAPPING, YUKIIHOOK_C_STAGE_ALLOC_TRAMPOLINE);
  }
  const bool direct_near =
      !use_trap && state->patch_size == 5U && fits_rel32(state->patch_pc, dispatch, 5U);
  bool needs_slot =
      !state->native_original || (!use_trap && state->patch_size == 5U && !direct_near);
  intel::Error plan_error = intel::Error::kUnreachable;
  auto accept = [&](uintptr_t address) {
    if (address > UINTPTR_MAX - kSlotBytes ||
        (state->patch_size == 5U && !direct_near &&
         !fits_rel32(state->patch_pc, address + kRelayOffset, 5)))
      return false;
    if (state->native_original) return true;
    plan_error = plan_original(*state, source + source_offset, available - source_offset,
                               address + kOriginalOffset, relocation_minimum, policy);
    return plan_error == intel::Error::kNone &&
           state->plan.code_size <= kSlotBytes - kOriginalOffset;
  };
  const uintptr_t reach = uintptr_t{INT32_MAX} - kSlotBytes;
  const uintptr_t low = entry > reach ? entry - reach : raw_sys::page_size();
  const uintptr_t high = entry <= UINTPTR_MAX - reach ? entry + reach : UINTPTR_MAX;
  ExecSlot<512, 32> slot;
  if (needs_slot) {
    slot = trampoline_pool().alloc_near(
        low, high, entry, PROT_READ | PROT_EXEC, accept, !symbol_monitor_active_on_current_thread(),
        parsed.allow_elf_gaps, parsed.allow_dead_init_caves, true, 0);
  }
  const bool can_upgrade_14 =
      !short_jump && parsed.max_patch_size >= prefix + 14U && available >= prefix + 14U;
  if (needs_slot && !slot && (use_trap || can_upgrade_14)) {
    state->patch_size = use_trap ? 2U : 14U;
    if (state->native_original) {
      needs_slot = false;
    } else {
      slot = trampoline_pool().alloc_any(
          PROT_READ | PROT_EXEC,
          [&](uintptr_t address) {
            if (address > UINTPTR_MAX - kSlotBytes) return false;
            plan_error =
                plan_original(*state, source + source_offset, available - source_offset,
                              address + kOriginalOffset,
                              minimum_original_bytes > state->patch_size ? minimum_original_bytes
                                                                         : state->patch_size,
                              policy);
            return plan_error == intel::Error::kNone &&
                   state->plan.code_size <= kSlotBytes - kOriginalOffset;
          },
          !symbol_monitor_active_on_current_thread(), 0);
    }
  }
  if (needs_slot && !slot) {
    return abandon(plan_error == intel::Error::kUnreachable ? YUKIIHOOK_C_NO_TRAMPOLINE_MAPPING
                                                            : reloc_error(plan_error),
                   YUKIIHOOK_C_STAGE_ANALYZE);
  }
  if (state->native_original) {
    const size_t required =
        minimum_original_bytes > state->patch_size ? minimum_original_bytes : state->patch_size;
    const int32_t prepared = prepare_native_original(
        *state, source + source_offset, available - source_offset, required, policy, backing);
    if (prepared != YUKIIHOOK_C_SUCCESS)
      return abandon(prepared, YUKIIHOOK_C_STAGE_ALLOC_TRAMPOLINE);
    hook->trampoline = state->carrier.entry;
    hook->original = state->carrier.entry;
  } else {
    for (size_t i = 0; i < state->plan.count; ++i) {
      const auto& instruction = state->plan.instructions[i];
      const auto& decoded = instruction.decoded;
      const uint8_t group =
          decoded.modrm_offset != 0U ? ((instruction.bytes[decoded.modrm_offset] >> 3U) & 7U) : 0U;
      if (decoded.reference == intel::Reference::kCall ||
          (decoded.map == 0U && decoded.opcode == 0xffU && (group == 2U || group == 3U)))
        return abandon(YUKIIHOOK_C_UNSUPPORTED_INSTRUCTION, YUKIIHOOK_C_STAGE_ANALYZE);
    }
  }
  state->copied_size =
      static_cast<uint16_t>(state->plan.copied_size - (whole_size != 0U ? prefix : 0U));
  size_t saved_size = prefix;
  for (size_t i = 0U; i < state->plan.count && saved_size < prefix + state->patch_size; ++i) {
    const auto& instruction = state->plan.instructions[i];
    saved_size = static_cast<size_t>(state->plan.source - entry) + instruction.source_offset +
                 instruction.decoded.length;
  }
  if (saved_size < prefix + state->patch_size || saved_size > sizeof(state->saved))
    return abandon(YUKIIHOOK_C_INSUFFICIENT_CAPACITY, YUKIIHOOK_C_STAGE_ANALYZE);
  state->saved_size = static_cast<uint8_t>(whole_size != 0U ? saved_size : state->guard_span());
  state->path = use_trap                                 ? YUKIIHOOK_C_PATH_X64_TRAP
                : whole_size != 0U                       ? YUKIIHOOK_C_PATH_X64_WHOLE_FUNC
                : state->patch_size == 5U && direct_near ? YUKIIHOOK_C_PATH_X64_NEAR
                : state->patch_size == 5U ? (slot.is_elf_gap() ? YUKIIHOOK_C_PATH_X64_ELF_GAP
                                                               : YUKIIHOOK_C_PATH_X64_NEAR_ISLAND)
                                          : YUKIIHOOK_C_PATH_X64_FAR_ABS;
  if (parsed.diagnostics != nullptr) {
    parsed.diagnostics->patched_size = state->patch_size;
    parsed.diagnostics->copied_size = prefix + state->copied_size;
  }
  size_t scan_size = available;
  if (bounds.have_symbol_size) {
    scan_size = bounds.symbol_size;
  }
  if (state->native_original) {
    // Restored file mappings can remain split at a page boundary inside an
    // instruction. Bound this scan by the pinned FDE rather than treating that
    // incidental VMA boundary as the end of a function.
    const uintptr_t native_end = state->source_lease.row.descriptor.region_end;
    if (native_end <= entry)
      return abandon(YUKIIHOOK_C_INVALID_ARGUMENT, YUKIIHOOK_C_STAGE_ANALYZE);
    const size_t extent = static_cast<size_t>(native_end - entry);
    if (!bounds.have_exact_symbol_size || extent > scan_size) scan_size = extent;
  }
  if (!bounds.have_symbol_size && !state->native_original && state->plan.count == 1U) {
    const auto& first = state->plan.instructions[0];
    const auto& decoded = first.decoded;
    // A standalone fixed-slot JMP has no fallthrough. Its adjacent pointer
    // literal is data, not evidence of later instruction boundaries.
    if (decoded.map == 0U && decoded.opcode == 0xffU && decoded.modrm_offset != 0U &&
        first.bytes[decoded.modrm_offset] == 0x25U && decoded.is_pointer_load &&
        decoded.reference == intel::Reference::kBranch && decoded.length == state->copied_size)
      scan_size = prefix + state->copied_size;
  }
  if (whole_size == 0U) {
    if (scan_size > UINTPTR_MAX - entry || !page_range_executable(entry, scan_size)) {
      return abandon(YUKIIHOOK_C_PERMISSION_DENIED, YUKIIHOOK_C_STAGE_INTERIOR_BRANCH);
    }
    struct ScanReaderCtx {
      bool read_failed = false;
    } reader_ctx{};
    auto scan_reader = +[](uint64_t pc, uint8_t* out, size_t size, void* raw) -> bool {
      auto* ctx = static_cast<ScanReaderCtx*>(raw);
      if (pc > UINTPTR_MAX || !read_executable_bytes(static_cast<uintptr_t>(pc), out, size)) {
        ctx->read_failed = true;
        return false;
      }
      return true;
    };
    intel::PatchHazards hazards{};
    const auto scan =
        intel::scan_patch_hazards(intel::Mode::kX64, scan_reader, &reader_ctx, scan_size, entry,
                                  prefix, state->patch_size, &hazards);
    if (reader_ctx.read_failed) {
      return abandon(YUKIIHOOK_C_PERMISSION_DENIED, YUKIIHOOK_C_STAGE_INTERIOR_BRANCH);
    }
    if (scan != intel::Error::kNone || hazards.interior_branch || hazards.memory_overlap) {
      const int32_t error =
          hazards.interior_branch
              ? YUKIIHOOK_C_INTERIOR_BRANCH_TARGET
              : (hazards.memory_overlap ? YUKIIHOOK_C_UNSUPPORTED_INSTRUCTION : reloc_error(scan));
      return abandon(error, YUKIIHOOK_C_STAGE_INTERIOR_BRANCH);
    }
  }
  const int32_t reserved = target_registry_reserve(entry, prefix + state->copied_size, hook);
  if (reserved != YUKIIHOOK_C_SUCCESS) {
    return abandon(reserved, YUKIIHOOK_C_STAGE_RESERVE_TARGET);
  }
  state->target_reserved = true;
  hook->intel_state = state;
  hook->instrument_record = instrument;
  hook->proxy_record = record;
  hook->target = reinterpret_cast<uint8_t*>(entry);
  hook->phase = HookPhase::Prepared;
  raw_sys::raw_copy_bytes(state->saved, source, state->span());
  raw_sys::raw_copy_bytes(state->patch, source, state->span());
  void* const raw_original =
      state->native_original
          ? state->carrier.entry
          : reinterpret_cast<void*>(reinterpret_cast<uintptr_t>(slot.get()) + kOriginalOffset);
  if (instrument != nullptr) {
#if YUKIIHOOK_ENABLE_INSTRUMENT
    instrument->address = entry;
    instrument->no_simd = parsed.instrument_no_simd ? 1U : 0U;
    instrument->no_reentrant = parsed.no_reentrant;
    instrument->intel_continuation = reinterpret_cast<uintptr_t>(raw_original);
    if (!prepare_intel_instrument_transfers(instrument, !symbol_monitor_active_on_current_thread()))
      return abandon(YUKIIHOOK_C_NO_TRAMPOLINE_MAPPING, YUKIIHOOK_C_STAGE_ALLOC_TRAMPOLINE);
    hook->original = raw_original;
#else
    return abandon(YUKIIHOOK_C_FEATURE_DISABLED, YUKIIHOOK_C_STAGE_VALIDATE);
#endif
  } else {
    state->original_record = arena::alloc_obj<ProxyRecord>();
    if (state->original_record == nullptr)
      return abandon(YUKIIHOOK_C_OUT_OF_MEMORY, YUKIIHOOK_C_STAGE_ALLOC_TRAMPOLINE);
    hook->intel_original_record = state->original_record;
    state->original_record->target.store(raw_original, std::memory_order_relaxed);
    state->original_record->bypass_target.store(raw_original, std::memory_order_relaxed);
    state->original_record->managed_original = true;
    state->original_record->target_address = entry;
    state->original_record->intel_caller_register = state->caller_thunk.caller_register;
    state->original_record->need_exit = true;
    bool indeterminate = false;
    if (!alloc_proxy_stub(state->original_record, &state->original_stub, &state->original_pooled,
                          true, &indeterminate, false, &state->original_generation))
      return abandon(YUKIIHOOK_C_NO_TRAMPOLINE_MAPPING, YUKIIHOOK_C_STAGE_ALLOC_TRAMPOLINE);
    hook->original = state->original_stub;
    record->target.store(replacement, std::memory_order_relaxed);
    record->bypass_target.store(hook->original, std::memory_order_relaxed);
    record->user_data = user_data;
    record->target_address = entry;
    record->instance_token = bounds.provider_instance_token;
    record->has_closure = closure;
    record->no_reentrant = parsed.no_reentrant;
    record->need_exit = true;
    record->is_entry_hook = true;
    record->chain_pin = static_cast<ChainActivePin*>(hook->extra_active_pin);
    chain_pin_acquire(record->chain_pin);
  }

  const uint32_t selected_path = state->path;
  const bool hide_reg_caller_thunk =
      state->caller_thunk.instruction_size != 0U && !state->caller_thunk.push;
  const size_t min_plan_src_off = hide_reg_caller_thunk
                                      ? (static_cast<size_t>(state->caller_thunk.source_offset) +
                                         state->caller_thunk.instruction_size)
                                      : 0U;
  auto sync_owner_metadata = [&]() noexcept {
    hook->patched_size = state->patch_size;
    hook->copied_size = static_cast<uint16_t>(state->guard_span());
    hook->whole_func_guard_size = state->whole_size;
    hook->tramp_code_off = state->native_original ? 0 : kOriginalOffset;
    hook->tramp_code_size = state->plan.code_size;
    hook->tramp_cont_off = state->plan.continuation_offset;
    hook->reloc_map_count = state->plan.count;
    hook->min_migratable_src_off =
        hide_reg_caller_thunk ? static_cast<uint8_t>(state->plan.source - entry + min_plan_src_off)
                              : 0U;
    for (size_t i = 0; i < state->plan.count; ++i) {
      hook->reloc_src_off[i] = static_cast<uint8_t>(state->plan.source - entry +
                                                    state->plan.instructions[i].source_offset);
      hook->reloc_dst_off[i] = state->plan.instructions[i].output_offset;
    }
    hook->backend = parsed.backend;
    hook->provider_instance_token = bounds.provider_instance_token;
    raw_sys::raw_copy_bytes(hook->saved, state->saved, state->span());
    raw_sys::raw_copy_bytes(hook->patch, state->patch, state->span());
    hook->sync_plan = state->sync_plan;
  };

  if (slot) {
    uint8_t staging[kSlotBytes]{};
    staging[0] = 0xf3;
    staging[1] = 0x0f;
    staging[2] = 0x1e;
    staging[3] = 0xfa;
    staging[4] = 0xf2;
    jump_absolute(staging + 5, reinterpret_cast<uintptr_t>(hook->proxy_stub));
    if (!state->native_original) {
      const auto emitted =
          intel::emit_block(state->plan, staging + kOriginalOffset, kSlotBytes - kOriginalOffset);
      if (emitted != intel::Error::kNone)
        return abandon(reloc_error(emitted), YUKIIHOOK_C_STAGE_ANALYZE);
      if (state->caller_thunk.instruction_size != 0U &&
          !intel::apply_caller_thunk(state->plan, state->caller_thunk, staging + kOriginalOffset,
                                     kSlotBytes - kOriginalOffset))
        return abandon(YUKIIHOOK_C_UNSUPPORTED_INSTRUCTION, YUKIIHOOK_C_STAGE_ANALYZE);
    }
    bool commit_indeterminate = false;
    const size_t staging_size =
        state->native_original ? kOriginalOffset : kOriginalOffset + state->plan.code_size;
    if (!trampoline_pool().commit_slot(slot, staging, staging_size, &commit_indeterminate)) {
      if (commit_indeterminate) {
        if (state->native_original)
          state->relay = slot.release(&state->relay_pooled, &state->relay_generation);
        else
          hook->trampoline = slot.release(&hook->trampoline_pooled, &hook->trampoline_pool_gen);
        sync_owner_metadata();
        (void)target_registry_prepare_publish_owner(hook);
        hook->phase = HookPhase::Indeterminate;
        return finish(YUKIIHOOK_C_INDETERMINATE, YUKIIHOOK_C_STAGE_COMMIT_TRAMPOLINE,
                      selected_path);
      }
      return abandon(YUKIIHOOK_C_TRAMPOLINE_PROTECTION, YUKIIHOOK_C_STAGE_COMMIT_TRAMPOLINE);
    }
    if (state->native_original) {
      state->relay = slot.release(&state->relay_pooled, &state->relay_generation);
    } else {
      hook->trampoline = slot.release(&hook->trampoline_pooled, &hook->trampoline_pool_gen);
    }
  }
  if (short_slot) {
    uint8_t branch[19] = {0xf3, 0x0f, 0x1e, 0xfa, 0xf2};
    jump_absolute(branch + 5U, dispatch);
    bool uncertain = false;
    if (!island_pool().commit_slot(short_slot, branch, sizeof(branch), &uncertain)) {
      if (uncertain) {
        state->short_relay =
            short_slot.release(&state->short_relay_pooled, &state->short_relay_generation);
        sync_owner_metadata();
        (void)target_registry_prepare_publish_owner(hook);
        hook->phase = HookPhase::Indeterminate;
        return finish(YUKIIHOOK_C_INDETERMINATE, YUKIIHOOK_C_STAGE_COMMIT_TRAMPOLINE,
                      selected_path);
      }
      return abandon(YUKIIHOOK_C_TRAMPOLINE_PROTECTION, YUKIIHOOK_C_STAGE_COMMIT_TRAMPOLINE);
    }
    state->short_relay =
        short_slot.release(&state->short_relay_pooled, &state->short_relay_generation);
  }
  sync_owner_metadata();
  if (!hook->skip_provider_lease && bounds.provider_instance_token != 0U &&
      !image_provider_detail::try_acquire_lease_if_supported(bounds.provider_instance_token,
                                                             bounds.provider_namespace_id,
                                                             &hook->provider_lease_token)) {
    return abandon(YUKIIHOOK_C_CONCURRENT_UNSAFE, YUKIIHOOK_C_STAGE_RESERVE_TARGET);
  }
  if (use_trap) {
    if (!trap_dispatch::register_trap(state->patch_pc,
                                      reinterpret_cast<uintptr_t>(hook->proxy_stub), false,
                                      &hook->trap_gen)) {
      return abandon(YUKIIHOOK_C_CONCURRENT_UNSAFE, YUKIIHOOK_C_STAGE_PREPARE_SYNC, selected_path);
    }
    hook->is_trap = true;
    state->patch[prefix] = 0x0f;
    state->patch[prefix + 1U] = 0x0b;
  } else if (short_jump) {
    state->patch[prefix] = 0xebU;
    state->patch[prefix + 1U] = static_cast<uint8_t>(
        reinterpret_cast<uintptr_t>(state->short_relay) - (state->patch_pc + 2U));
  } else if (state->patch_size == 5) {
    const uintptr_t destination =
        direct_near
            ? dispatch
            : reinterpret_cast<uintptr_t>(state->native_original ? state->relay : hook->trampoline);
    jump_near(state->patch + prefix, state->patch_pc, destination);
  } else {
    jump_absolute(state->patch + prefix, reinterpret_cast<uintptr_t>(hook->proxy_stub));
  }
  bool concurrent_rejected = false;
  if (!prepare_instruction_sync(state->entry, state->span(), &state->sync_plan,
                                parsed.allow_tango_multithread, &concurrent_rejected)) {
    return abandon(
        concurrent_rejected ? YUKIIHOOK_C_CONCURRENT_UNSAFE : YUKIIHOOK_C_UNSUPPORTED_PLATFORM,
        YUKIIHOOK_C_STAGE_PREPARE_SYNC);
  }
  raw_sys::raw_copy_bytes(hook->saved, state->saved, state->span());
  raw_sys::raw_copy_bytes(hook->patch, state->patch, state->span());
  hook->sync_plan = state->sync_plan;
  std::atomic<bool>* published = target_registry_prepare_publish_owner(hook);
  if (published == nullptr) {
    return abandon(YUKIIHOOK_C_CONCURRENT_UNSAFE, YUKIIHOOK_C_STAGE_RESERVE_TARGET);
  }
  void* previous_original =
      parsed.pre_publish_trampoline_slot != nullptr
          ? __atomic_load_n(parsed.pre_publish_trampoline_slot, __ATOMIC_ACQUIRE)
          : nullptr;
  void* previous_entry = parsed.pre_publish_entry_slot != nullptr
                             ? __atomic_load_n(parsed.pre_publish_entry_slot, __ATOMIC_ACQUIRE)
                             : nullptr;
  if (!internal_slots &&
      (parsed.pre_publish_trampoline_slot != nullptr || parsed.pre_publish_entry_slot != nullptr))
    state->original_observed = true;
  if (parsed.pre_publish_trampoline_slot != nullptr)
    __atomic_store_n(parsed.pre_publish_trampoline_slot, hook->original, __ATOMIC_RELEASE);
  if (parsed.pre_publish_entry_slot != nullptr)
    __atomic_store_n(parsed.pre_publish_entry_slot, hook->original, __ATOMIC_RELEASE);
  if (current_thread_in_transaction()) {
    TxQueuedInstall item{};
    item.hook = hook;
    item.write_addr = state->entry;
    item.write_len = state->span();
    item.guard_start = state->entry;
    item.guard_end = state->entry + state->guard_span();
    item.ret_guard_start = state->ret_guard_start();
    item.ret_guard_end = item.guard_end;
    item.selected_path = selected_path;
    append_tx_pre_slot(item, parsed.pre_publish_trampoline_slot, previous_original);
    append_tx_pre_slot(item, parsed.pre_publish_entry_slot, previous_entry);
    if (!enqueue_tx_install(item)) {
      publish_pointer_slot(parsed.pre_publish_trampoline_slot,
                           reinterpret_cast<uintptr_t>(previous_original));
      publish_pointer_slot(parsed.pre_publish_entry_slot,
                           reinterpret_cast<uintptr_t>(previous_entry));
      return abandon(YUKIIHOOK_C_OUT_OF_MEMORY, YUKIIHOOK_C_STAGE_COMMIT_TRAMPOLINE);
    }
    if (original != nullptr) {
      state->original_observed = true;
      __atomic_store_n(original, hook->original, __ATOMIC_RELEASE);
    }
    return finish(YUKIIHOOK_C_SUCCESS, YUKIIHOOK_C_STAGE_NONE, selected_path);
  }
  quiesce_detail::PcRelocEntry relocs[intel::kMaxBlockInstructions + 1U]{};
  size_t reloc_count = 0;
  if (prefix != 0U && whole_size == 0U) relocs[reloc_count++] = {state->entry, state->entry, 0};
  for (size_t i = 0; i < state->plan.count; ++i) {
    if (state->plan.instructions[i].source_offset < min_plan_src_off) continue;
    relocs[reloc_count++] = {
        static_cast<uintptr_t>(state->plan.source + state->plan.instructions[i].source_offset),
        state->plan.destination + state->plan.instructions[i].output_offset, 0};
  }
  bool synchronized = false;
  PatchMigrationObservation migration{};
  state->publication_attempted = true;
  const uint8_t result = patch_bytes_checked(
      parsed.backend, state->entry, state->saved, state->patch, state->span(), false, state->entry,
      state->entry + state->guard_span(), &concurrent_rejected, state->ret_guard_start(),
      state->entry + state->guard_span(), relocs, reloc_count, &state->sync_plan,
      SyncOperation::Publish, &synchronized, false, published, &migration);
  scrub_pc_relocs(relocs, intel::kMaxBlockInstructions + 1U);
  if (result == YUKIIHOOK_C_PATCH_RESULT_REJECTED) {
    // A failed local quiescence guard never invokes the backend or commits PCs.
    // An externally visible original still needs normal deferred retirement.
    state->publication_attempted = !concurrent_rejected;
    if (state->publication_attempted)
      state->publication_admission.note_publish_result(result, false, parsed.backend,
                                                       state->sync_plan, migration);
    if (parsed.pre_publish_trampoline_slot != nullptr)
      __atomic_store_n(parsed.pre_publish_trampoline_slot, previous_original, __ATOMIC_RELEASE);
    if (parsed.pre_publish_entry_slot != nullptr)
      __atomic_store_n(parsed.pre_publish_entry_slot, previous_entry, __ATOMIC_RELEASE);
    return abandon(concurrent_rejected ? YUKIIHOOK_C_CONCURRENT_UNSAFE : YUKIIHOOK_C_PATCH_REJECTED,
                   YUKIIHOOK_C_STAGE_PATCH_BYTES);
  }
  state->original_observed = true;
  hook->active = true;
  hook->phase = HookPhase::PublishedPendingSync;
  target_registry_publish_owner(hook);
  const bool kernel_sync =
      (parsed.backend.capabilities & YUKIIHOOK_C_BACKEND_CAP_KERNEL_ICACHE_SYNC) != 0U &&
      state->sync_plan.backend == sync_detail::Backend::Native;
  const bool publication_confirmed =
      result == YUKIIHOOK_C_PATCH_RESULT_APPLIED &&
      (kernel_sync || synchronized ||
       synchronize_instruction_view(state->sync_plan, SyncOperation::Publish) ==
           SyncResult::Confirmed);
  state->publication_admission.note_publish_result(result, publication_confirmed, parsed.backend,
                                                   state->sync_plan, migration);
  if (!publication_confirmed) {
    hook->phase = HookPhase::Indeterminate;
    return finish(YUKIIHOOK_C_INDETERMINATE, YUKIIHOOK_C_STAGE_SYNC_ICACHE, selected_path);
  }
  hook->phase = HookPhase::Installed;
  if (use_trap) trap_dispatch::commit_trap(state->patch_pc, hook->trap_gen);
  if (original != nullptr) __atomic_store_n(original, hook->original, __ATOMIC_RELEASE);
  return finish(YUKIIHOOK_C_SUCCESS, YUKIIHOOK_C_STAGE_NONE, selected_path);
}

struct ScopedX64SimdScrub {
  ~ScopedX64SimdScrub() noexcept { scrub_x64_volatile_simd_regs(); }
};

int32_t install_x64_inline(void* target, void* replacement, bool closure, void* user_data,
                           const yukiihook_c_install_options* options, yukiihook_c_hook* hook,
                           void** original, size_t minimum_original_bytes,
                           const X64OriginalBacking* backing, InstrumentRecord* instrument,
                           bool internal_slots) noexcept {
  ScopedX64SimdScrub simd_scrub;
  ForkOpGuard admission;
  if (!admission.ok()) return admission.error();
  // Failed preparation releases the handle's chain lease. Hold one across the
  // two independent attempts and transfer it only after complete cleanup.
  auto* pin = hook != nullptr ? static_cast<ChainActivePin*>(hook->extra_active_pin) : nullptr;
  chain_pin_acquire(pin);
  const bool skip_provider = hook != nullptr && hook->skip_provider_lease;
  bool retry_trap = false;
  int32_t result = install_x64_inline_attempt(target, replacement, closure, user_data, options,
                                              hook, original, minimum_original_bytes, backing,
                                              instrument, false, &retry_trap, internal_slots);
  if (retry_trap && hook != nullptr && hook->phase == HookPhase::Released &&
      hook->intel_state == nullptr) {
    hook->extra_active_pin = pin;
    pin = nullptr;
    hook->skip_provider_lease = skip_provider;
    retry_trap = false;
    result = install_x64_inline_attempt(target, replacement, closure, user_data, options, hook,
                                        original, minimum_original_bytes, backing, instrument, true,
                                        &retry_trap, internal_slots);
  }
  chain_pin_release(pin);
  return result;
}

namespace {
int32_t reclaim_x64_inline_impl(yukiihook_c_hook* hook, bool external_quiescence) noexcept {
  ScopedX64SimdScrub simd_scrub;
  ForkOpGuard admission;
  if (!admission.ok()) return admission.error();
  if (hook == nullptr) return YUKIIHOOK_C_NULL_POINTER;
  auto* state = static_cast<InlineState*>(hook->intel_state);
  if (state == nullptr || hook->phase == HookPhase::Released) return YUKIIHOOK_C_NOT_FOUND;
  if (hook->phase == HookPhase::Indeterminate) {
    uint8_t live[kSourceWindow]{};
    if (!read_executable_bytes(state->entry, live, state->span()) ||
        !bytes_equal(live, state->saved, state->span()))
      return YUKIIHOOK_C_INDETERMINATE;
    hook->active = false;
    state->restoration_admission.note_unattributed_restoration();
    hook->restored = true;
    hook->phase = HookPhase::RestoredPendingSync;
    target_registry_publish_owner(hook);
  }
  if (hook->phase == HookPhase::RestoredPendingSync) {
    const int32_t confirmed = confirm_restore(*hook, *state);
    if (confirmed != YUKIIHOOK_C_SUCCESS) return confirmed;
  }
  if (hook->phase != HookPhase::RestoredPendingReclaim) return YUKIIHOOK_C_INVALID_ARGUMENT;
  if (!state->original_observed && !state->publication_attempted) return free_unpublished(*hook);
  if (state->original_observed && state->publication_attempted && !external_quiescence &&
      !state->detached_unmapped &&
      (state->publication_admission.value() != X64PublicationAdmission::kNoRawPublication ||
       !state->restoration_admission.certified_no_raw_entries()))
    return YUKIIHOOK_C_CONCURRENT_UNSAFE;
  auto* record = static_cast<ProxyRecord*>(hook->proxy_record);
  auto* original_record = state->original_record;
  auto* instrument = static_cast<InstrumentRecord*>(hook->instrument_record);
  auto* extra_pin = static_cast<const ChainActivePin*>(hook->extra_active_pin);
  if (extra_pin != nullptr && extra_pin->active_calls.load(std::memory_order_seq_cst) != 0U)
    return YUKIIHOOK_C_CONCURRENT_UNSAFE;
  if (instrument != nullptr && instrument->active_calls.load(std::memory_order_acquire) != 0U)
    return YUKIIHOOK_C_CONCURRENT_UNSAFE;
  if ((record != nullptr && record->active_calls.load(std::memory_order_acquire) != 0U) ||
      (original_record != nullptr &&
       original_record->active_calls.load(std::memory_order_acquire) != 0U))
    return YUKIIHOOK_C_CONCURRENT_UNSAFE;
  const uintptr_t self_fp = reinterpret_cast<uintptr_t>(__builtin_frame_address(0));
  const uintptr_t inv_trampoline = ~reinterpret_cast<uintptr_t>(hook->trampoline);
  const bool guard_original =
      hook->trampoline != nullptr && (!state->native_original || state->carrier.module != nullptr ||
                                      state->carrier.entry != nullptr);
  const bool tracked_retirement =
      state->retired_owned &&
      state->publication_admission.value() == X64PublicationAdmission::kNoRawPublication &&
      state->restoration_admission.certified_no_raw_entries();
  for (const NativeRelay* node = state->native_relays; node != nullptr; node = node->next) {
    if (node->mapped.load(std::memory_order_acquire) &&
        alloc_detail::current_stack_references_inverted_range(
            ~node->code_begin, ~(node->code_begin + elf_image::kSegmentSize), self_fp))
      return YUKIIHOOK_C_CONCURRENT_UNSAFE;
  }
  // Publication PC migration can enter relocated code without a managed frame.
  // Include real return PCs before materializing ranges; the external barrier
  // also covers execution that has already continued outside these ranges.
  const bool raw_original =
      guard_original && alloc_detail::current_stack_references_inverted_range(
                            inv_trampoline - hook->tramp_code_off - 4U,
                            inv_trampoline - hook->tramp_code_off - state->plan.code_size, self_fp);
  const bool raw_dispatch = alloc_detail::current_stack_references_inverted_range(
      ~reinterpret_cast<uintptr_t>(&yukiihook_proxy_dispatch_x64),
      ~reinterpret_cast<uintptr_t>(&yukiihook_proxy_dispatch_x64_end), self_fp);
  const bool raw_exit = alloc_detail::current_stack_references_inverted_range(
      ~reinterpret_cast<uintptr_t>(&yukiihook_proxy_exit_x64),
      ~reinterpret_cast<uintptr_t>(&yukiihook_proxy_exit_x64_end), self_fp);
  const bool raw_calls = !tracked_retirement &&
                         alloc_detail::current_stack_references_inverted_range(
                             ~reinterpret_cast<uintptr_t>(&yukiihook_x64_call_slots_base),
                             ~reinterpret_cast<uintptr_t>(&yukiihook_x64_call_slots_end), self_fp);
  // Permanent bridges leave consumed return words in reused stack storage.
  // NoRaw retirement may ignore those words only after a complete native CFI
  // walk proves that no bridge is an actual ancestor.
  const auto presence = tracked_retirement && (raw_dispatch || raw_exit)
                            ? intel_current_proxy_bridge_presence()
                            : IntelProxyBridgePresence::kUnknown;
  if (raw_original || raw_calls ||
      ((raw_dispatch || raw_exit) &&
       (!tracked_retirement || presence != IntelProxyBridgePresence::kClear))) {
    return YUKIIHOOK_C_CONCURRENT_UNSAFE;
  }
  constexpr size_t kInlineRangeCapacity = 11U;
  size_t transfer_count = 0U;
#if YUKIIHOOK_ENABLE_INSTRUMENT
  transfer_count = count_intel_instrument_transfers(instrument);
#endif
  if (state->native_relay_count > intel::kMaxBlockInstructions ||
      transfer_count > SIZE_MAX / sizeof(quiesce_detail::GuardRange) - kInlineRangeCapacity -
                           state->native_relay_count)
    return YUKIIHOOK_C_INSUFFICIENT_CAPACITY;
  const size_t kRangeCapacity = kInlineRangeCapacity + transfer_count + state->native_relay_count;
  quiesce_detail::GuardRange inline_ranges[kInlineRangeCapacity]{};
  struct RangeStorage {
    void* heap = nullptr;
    ~RangeStorage() noexcept {
      if (heap != nullptr) arena::free_bytes(heap);
    }
  } storage;
  auto* ranges = inline_ranges;
  if (transfer_count != 0U || state->native_relay_count != 0U) {
    storage.heap = arena::alloc_bytes(kRangeCapacity * sizeof(*ranges));
    if (storage.heap == nullptr) return YUKIIHOOK_C_OUT_OF_MEMORY;
    ranges = static_cast<quiesce_detail::GuardRange*>(storage.heap);
    raw_sys::raw_zero_bytes(ranges, kRangeCapacity * sizeof(*ranges));
  }
  size_t count = 0;
  const uintptr_t trampoline = reinterpret_cast<uintptr_t>(hook->trampoline);
  const uintptr_t stub = reinterpret_cast<uintptr_t>(hook->proxy_stub);
  const uintptr_t original_stub = reinterpret_cast<uintptr_t>(state->original_stub);
  const size_t code_extent = state->native_original ? elf_image::kSegmentSize : kSlotBytes;
  const uintptr_t relay = reinterpret_cast<uintptr_t>(state->relay);
  const uintptr_t short_relay = reinterpret_cast<uintptr_t>(state->short_relay);
  for (const NativeRelay* node = state->native_relays; node != nullptr; node = node->next) {
    if (!node->mapped.load(std::memory_order_acquire)) continue;
    if (!append_guard_range_checked(ranges, &count, kRangeCapacity, node->code_begin,
                                    node->code_begin + elf_image::kSegmentSize, node->code_begin,
                                    node->code_begin + elf_image::kSegmentSize)) {
      scrub_guard_ranges(ranges, kRangeCapacity);
      return YUKIIHOOK_C_INSUFFICIENT_CAPACITY;
    }
  }
  if ((guard_original && !append_guard_range_checked(ranges, &count, kRangeCapacity, trampoline,
                                                     trampoline + code_extent, trampoline,
                                                     trampoline + code_extent)) ||
      (relay != 0U && !append_guard_range_checked(ranges, &count, kRangeCapacity, relay,
                                                  relay + kSlotBytes, relay, relay + kSlotBytes)) ||
      (short_relay != 0U &&
       !append_guard_range_checked(ranges, &count, kRangeCapacity, short_relay, short_relay + 64U,
                                   short_relay, short_relay + 64U)) ||
      !append_stub_guard_range(hook->proxy_stub, 32, ranges, &count, kRangeCapacity, stub,
                               stub + 32) ||
      !append_stub_guard_range(state->original_stub, 32, ranges, &count, kRangeCapacity,
                               original_stub, original_stub + 32) ||
      !append_dispatch_guard_ranges(true, false, instrument != nullptr, ranges, &count,
                                    kRangeCapacity))
    return YUKIIHOOK_C_INSUFFICIENT_CAPACITY;
#if YUKIIHOOK_ENABLE_INSTRUMENT
  if (!append_intel_instrument_transfer_guards(instrument, ranges, &count, kRangeCapacity)) {
    scrub_guard_ranges(ranges, kRangeCapacity);
    return YUKIIHOOK_C_INSUFFICIENT_CAPACITY;
  }
#endif
  if (tracked_retirement) {
    const uintptr_t calls_begin = reinterpret_cast<uintptr_t>(&yukiihook_x64_call_slots_base);
    const uintptr_t calls_end = reinterpret_cast<uintptr_t>(&yukiihook_x64_call_slots_end);
    bool found = false;
    for (size_t i = 0U; i != count; ++i) {
      if (ranges[i].start == calls_begin && ranges[i].end == calls_end &&
          ranges[i].ret_start == calls_begin && ranges[i].ret_end == calls_end) {
        // These slots are permanent text. This installation's CALL metadata
        // retires before its active pins, so an unrelated peer's CALL return
        // cannot own this carrier. Keep CALL PC and all other return guards.
        ranges[i].ret_start = ranges[i].ret_end = 0U;
        found = true;
      }
    }
    if (!found) {
      scrub_guard_ranges(ranges, kRangeCapacity);
      return YUKIIHOOK_C_CONCURRENT_UNSAFE;
    }
  }
  prewarm_patch_backend_tls();
  acquire_userspace_patch_lock();
  ScopedPeerQuiescerOverride quiescer_scope(hook->backend);
  QuiesceGuard quiescence;
  const bool acquired = quiescence.acquire_batch(ranges, count);
  const bool idle =
      acquired &&
#if YUKIIHOOK_ENABLE_INSTRUMENT
      count_intel_instrument_transfers(instrument) == transfer_count &&
#endif
      (instrument == nullptr || instrument->active_calls.load(std::memory_order_acquire) == 0U) &&
      (record == nullptr || record->active_calls.load(std::memory_order_acquire) == 0U) &&
      (original_record == nullptr ||
       original_record->active_calls.load(std::memory_order_acquire) == 0U) &&
      (extra_pin == nullptr || extra_pin->active_calls.load(std::memory_order_seq_cst) == 0U) &&
      (state->path != YUKIIHOOK_C_PATH_X64_TRAP || trap_dispatch::handlers_idle());
  quiescence.release();
  release_userspace_patch_lock();
  scrub_guard_ranges(ranges, kRangeCapacity);
  if (!idle) return YUKIIHOOK_C_CONCURRENT_UNSAFE;
  // NoRaw excludes untracked publication activations; tracked CALL/exception
  // users retain their pins through final CFI completion. Unknown history
  // still needs the external barrier. Loader cleanup follows peer resume.
  return free_unpublished(*hook);
}
}  // namespace

size_t x64_inline_retired_count() noexcept {
  auto& queue = retired_inline_queue();
  arena::LockGuard<arena::InternalMutex> lock(queue.mutex);
  return queue.count;
}
bool x64_inline_retired_idle() noexcept { return x64_inline_retired_count() == 0U; }
bool x64_inline_retired_strictly_empty() noexcept { return x64_inline_retired_idle(); }

static bool retired_state_matches_image(const InlineState* state, uintptr_t image_begin,
                                        uintptr_t image_end, uint64_t instance_token) noexcept {
  if (state == nullptr) return false;
  if (instance_token != 0U && state->retired_owner.provider_instance_token == instance_token) {
    return true;
  }
  return image_begin < image_end && state->entry >= image_begin && state->entry < image_end;
}

bool x64_inline_retired_source_in_use(uintptr_t image_begin, uintptr_t image_end,
                                      uint64_t instance_token) noexcept {
  if (instance_token == 0U && image_begin >= image_end) return true;
  auto& queue = retired_inline_queue();
  arena::LockGuard<arena::InternalMutex> lock(queue.mutex);
  for (const InlineState* state = queue.head; state != nullptr; state = state->retired_next)
    if (retired_state_matches_image(state, image_begin, image_end, instance_token)) return true;
  // Cleanup mutates the source lease outside this mutex. Its immutable entry
  // identity remains owned by this list until the entire cleanup completes.
  for (const InlineState* state = queue.in_progress; state != nullptr; state = state->cleaning_next)
    if (retired_state_matches_image(state, image_begin, image_end, instance_token)) return true;
  return false;
}

void purge_unmapped_x64_inline_in_range(uint64_t instance_token, uintptr_t start,
                                        uintptr_t end) noexcept {
  struct PurgeItem {
    const yukiihook_c_hook* owner = nullptr;
    uintptr_t patch_pc = 0U;
    uint64_t trap_gen = 0U;
    bool is_trap = false;
  };
  auto& queue = retired_inline_queue();
  for (;;) {
    PurgeItem batch[16]{};
    size_t batch_count = 0U;
    {
      arena::LockGuard<arena::InternalMutex> lock(queue.mutex);
      auto collect_state = [&](InlineState* state) noexcept {
        if (state->unmapped_purged ||
            !retired_state_matches_image(state, start, end, instance_token))
          return;
        state->unmapped_purged = true;
        state->detached_unmapped = true;
        state->permanently_retained = false;
        state->retired_owner.phase = HookPhase::RestoredPendingReclaim;
        state->retired_owner.active = false;
        state->retired_owner.restored = true;
        if (auto* rec = static_cast<ProxyRecord*>(state->retired_owner.proxy_record)) {
          rec->target.store(state->retired_owner.original, std::memory_order_seq_cst);
          rec->bypassed.store(true, std::memory_order_seq_cst);
        }
        if (auto* inst = static_cast<InstrumentRecord*>(state->retired_owner.instrument_record)) {
          inst->active.store(false, std::memory_order_seq_cst);
        }
        auto& out = batch[batch_count++];
        out.owner = &state->retired_owner;
        out.patch_pc = state->patch_pc;
        out.is_trap = state->retired_owner.is_trap;
        out.trap_gen = state->retired_owner.trap_gen;
        if (out.is_trap) {
          state->retired_owner.is_trap = false;
          state->retired_owner.trap_gen = 0U;
        }
      };
      for (InlineState* state = queue.head; state != nullptr && batch_count < 16U;
           state = state->retired_next) {
        collect_state(state);
      }
      for (InlineState* state = queue.in_progress; state != nullptr && batch_count < 16U;
           state = state->cleaning_next) {
        collect_state(state);
      }
    }
    if (batch_count == 0U) break;
    for (size_t i = 0U; i != batch_count; ++i) {
      if (batch[i].is_trap) {
        trap_dispatch::unregister_trap(batch[i].patch_pc, batch[i].trap_gen);
      }
      target_registry_mark_unmapped_owner(batch[i].owner);
    }
    if (batch_count < 16U) break;
  }
}

bool sanitize_x64_inline_retired_after_fork_child() noexcept {
  auto& queue = retired_inline_queue();
  queue.mutex.reset_after_fork();
  queue.draining = false;
  queue.drain_pid = queue.drain_tid = 0;
  auto zero_state_calls = [](InlineState* state) noexcept {
    if (auto* main = static_cast<ProxyRecord*>(state->retired_owner.proxy_record))
      reset_proxy_fork_counts(main);
    if (auto* inst = static_cast<InstrumentRecord*>(state->retired_owner.instrument_record))
      inst->active_calls.store(0U, std::memory_order_relaxed);
    if (auto* extra_pin = static_cast<ChainActivePin*>(state->retired_owner.extra_active_pin))
      reset_chain_pin_fork_counts(extra_pin);
    reset_proxy_fork_counts(state->original_record);
  };
  for (InlineState* state = queue.head; state != nullptr; state = state->retired_next)
    zero_state_calls(state);
  // Foreign loader cleanup continuations may have vanished. Keep their full
  // ledger and execution pins; the child must not replay an in-progress close.
  for (InlineState* state = queue.in_progress; state != nullptr; state = state->cleaning_next) {
    zero_state_calls(state);
    state->fork_uncertain = true;
  }
  return queue.count != 0U;
}

static size_t drain_x64_inline_retired_impl(bool force, bool filter_range, uintptr_t image_begin,
                                            uintptr_t image_end, uint64_t instance_token) noexcept {
  ForkOpGuard admission(true);
  if (!admission.ok()) return 0U;
  if (filter_range && instance_token == 0U && image_begin >= image_end) return 0U;
  auto& queue = retired_inline_queue();
  const pid_t pid = raw_sys::sys_getpid();
  const pid_t tid = raw_sys::sys_gettid();
  uint64_t pass_epoch = 0U;
  {
    arena::LockGuard<arena::InternalMutex> lock(queue.mutex);
    if (queue.draining) return 0U;
    queue.draining = true;
    queue.drain_pid = pid;
    queue.drain_tid = tid;
    pass_epoch = ++queue.drain_epoch;
  }
  constexpr size_t kBudget = 16U;
  size_t attempts = 0U;
  size_t reclaimed = 0U;
  while (force || attempts != kBudget) {
    InlineState* selected = nullptr;
    {
      arena::LockGuard<arena::InternalMutex> lock(queue.mutex);
      InlineState** link = &queue.head;
      const uint64_t now = raw_sys::sys_clock_monotonic_ns();
      while (*link != nullptr) {
        InlineState* state = *link;
        const bool in_range = !filter_range || retired_state_matches_image(
                                                   state, image_begin, image_end, instance_token);
        const bool seen = state->last_drain_epoch == pass_epoch;
        const auto* main = static_cast<const ProxyRecord*>(state->retired_owner.proxy_record);
        const auto* inst =
            static_cast<const InstrumentRecord*>(state->retired_owner.instrument_record);
        const auto* extra_pin =
            static_cast<const ChainActivePin*>(state->retired_owner.extra_active_pin);
        const bool active =
            (main != nullptr && main->active_calls.load(std::memory_order_seq_cst) != 0U) ||
            (inst != nullptr && inst->active_calls.load(std::memory_order_seq_cst) != 0U) ||
            (extra_pin != nullptr &&
             extra_pin->active_calls.load(std::memory_order_seq_cst) != 0U) ||
            (state->original_record != nullptr &&
             state->original_record->active_calls.load(std::memory_order_seq_cst) != 0U);
        const bool time_ready = force || (state->retired_mode == YUKIIHOOK_C_RECLAIM_GRACE_PERIOD &&
                                          now >= state->retired_ready_ns);
        if (in_range && !seen && !active && !state->permanently_retained &&
            !state->fork_uncertain && state->retired_mode != YUKIIHOOK_C_RECLAIM_NEVER &&
            time_ready && state->retired_owner.phase == HookPhase::RestoredPendingReclaim &&
            (state->detached_unmapped || !state->publication_attempted ||
             (state->restoration_admission.certified_no_raw_entries() &&
              state->publication_admission.value() ==
                  X64PublicationAdmission::kNoRawPublication))) {
          state->last_drain_epoch = pass_epoch;
          selected = queue.take_locked(link);
          break;
        }
        link = &state->retired_next;
      }
    }
    if (selected == nullptr) break;
    ++attempts;
    // Keep an in-progress owner across reentrant loader callbacks. On success
    // final cleanup unlinks it while alive, before freeing its embedded handle.
    const int32_t result = reclaim_x64_inline_impl(&selected->retired_owner, false);
    if (result != YUKIIHOOK_C_SUCCESS)
      queue.retry(selected);
    else
      ++reclaimed;
  }
  {
    arena::LockGuard<arena::InternalMutex> lock(queue.mutex);
    if (queue.drain_pid == pid && queue.drain_tid == tid) {
      queue.draining = false;
      queue.drain_pid = queue.drain_tid = 0;
    }
  }
  return reclaimed;
}

void drain_x64_inline_retired(bool force) noexcept {
  (void)drain_x64_inline_retired_impl(force, false, 0U, 0U, 0U);
}

size_t drain_x64_inline_retired_in_range(uintptr_t image_begin, uintptr_t image_end,
                                         uint64_t instance_token) noexcept {
  return drain_x64_inline_retired_impl(true, true, image_begin, image_end, instance_token);
}

int32_t reclaim_retired_x64_inline_after_external_quiescence(
    const X64OriginalRetirement& retirement) noexcept {
  ForkOpGuard admission(true);
  if (!admission.ok()) return admission.error();
  if (retirement.original == nullptr || retirement.dispatch_entry == nullptr ||
      retirement.dispatch_generation == 0U)
    return YUKIIHOOK_C_INVALID_ARGUMENT;
  auto& queue = retired_inline_queue();
  InlineState* selected = nullptr;
  {
    arena::LockGuard<arena::InternalMutex> lock(queue.mutex);
    InlineState** link = &queue.head;
    while (*link != nullptr) {
      InlineState* state = *link;
      const auto& owner = state->retired_owner;
      if (owner.original == retirement.original && owner.proxy_stub == retirement.dispatch_entry) {
        if (owner.proxy_stub_pool_gen != retirement.dispatch_generation)
          return YUKIIHOOK_C_INVALID_ARGUMENT;
        if (state->permanently_retained || state->retired_mode == YUKIIHOOK_C_RECLAIM_NEVER)
          return YUKIIHOOK_C_CONCURRENT_UNSAFE;
        // Execution quiescence cannot certify an inherited loader operation.
        if (state->fork_uncertain) return YUKIIHOOK_C_INDETERMINATE;
        if (owner.phase != HookPhase::RestoredPendingReclaim) return YUKIIHOOK_C_INVALID_ARGUMENT;
        selected = queue.take_locked(link);
        break;
      }
      link = &state->retired_next;
    }
    if (selected == nullptr) {
      for (InlineState* state = queue.in_progress; state != nullptr; state = state->cleaning_next) {
        const auto& owner = state->retired_owner;
        if (owner.original == retirement.original && owner.proxy_stub == retirement.dispatch_entry)
          return owner.proxy_stub_pool_gen == retirement.dispatch_generation
                     ? YUKIIHOOK_C_CONCURRENT_UNSAFE
                     : YUKIIHOOK_C_INVALID_ARGUMENT;
      }
      return YUKIIHOOK_C_NOT_FOUND;
    }
  }
  const int32_t result = reclaim_x64_inline_impl(&selected->retired_owner, true);
  if (result != YUKIIHOOK_C_SUCCESS) queue.retry(selected);
  return result;
}

int32_t abandon_x64_inline(yukiihook_c_hook* hook) noexcept {
  ForkOpGuard admission(true);
  if (!admission.ok()) return admission.error();
  if (hook == nullptr) return YUKIIHOOK_C_NULL_POINTER;
  return transfer_to_retired(*hook, true);
}

void note_x64_inline_transaction(yukiihook_c_hook* hook, uint8_t result, bool synchronized,
                                 bool restoring,
                                 const PatchMigrationObservation& observation) noexcept {
  if (hook == nullptr || hook->intel_state == nullptr) return;
  auto* state = static_cast<InlineState*>(hook->intel_state);
  if (restoring) {
    state->restoration_admission.note_restore_result(result, synchronized, hook->backend,
                                                     state->sync_plan, observation);
  } else if (result != YUKIIHOOK_C_PATCH_RESULT_REJECTED) {
    state->publication_attempted = true;
    state->original_observed = true;
    state->publication_admission.note_publish_result(result, synchronized, hook->backend,
                                                     state->sync_plan, observation);
  }
}

bool cancel_x64_inline_transaction(yukiihook_c_hook* hook) noexcept {
  if (hook == nullptr || hook->intel_state == nullptr) return true;
  auto* state = static_cast<InlineState*>(hook->intel_state);
  if (hook->phase == HookPhase::Prepared && !state->publication_attempted) {
    hook->active = false;
    hook->restored = true;
    hook->phase = HookPhase::RestoredPendingSync;
  }
  if (hook->phase == HookPhase::RestoredPendingSync &&
      confirm_restore(*hook, *state) != YUKIIHOOK_C_SUCCESS)
    return false;
  if (hook->phase != HookPhase::RestoredPendingReclaim || hook->active || !hook->restored)
    return false;
  if (!state->original_observed && !state->publication_attempted)
    return free_unpublished(*hook) == YUKIIHOOK_C_SUCCESS;
  return transfer_to_retired(*hook, false, true) == YUKIIHOOK_C_SUCCESS;
}

bool detach_unmapped_x64_inline(yukiihook_c_hook* hook) noexcept {
  if (hook == nullptr || hook->intel_state == nullptr || hook->phase == HookPhase::Released)
    return true;
  if (hook->phase == HookPhase::Prepared || hook->phase == HookPhase::RestoredPendingSync ||
      hook->phase == HookPhase::RestoredPendingReclaim) {
    return cancel_x64_inline_transaction(hook);
  }
  if (hook->phase != HookPhase::Installed && hook->phase != HookPhase::Indeterminate) return false;
  auto* state = static_cast<InlineState*>(hook->intel_state);
  if (state->retired_owned || hook->deferred_abandon_queued.load(std::memory_order_acquire))
    return false;
  auto* record = static_cast<ProxyRecord*>(hook->proxy_record);
  auto* instrument = static_cast<InstrumentRecord*>(hook->instrument_record);
  const HookPhase saved_phase = hook->phase;
  const bool saved_active = hook->active;
  const bool saved_restored = hook->restored;
  void* const saved_target =
      record != nullptr ? record->target.load(std::memory_order_acquire) : nullptr;
  const bool saved_bypassed =
      record != nullptr ? record->bypassed.load(std::memory_order_acquire) : false;
  const bool saved_inst_active =
      instrument != nullptr ? instrument->active.load(std::memory_order_acquire) : false;
  if (record != nullptr) {
    record->target.store(hook->original, std::memory_order_seq_cst);
    record->bypassed.store(true, std::memory_order_seq_cst);
  }
  if (instrument != nullptr) {
    instrument->active.store(false, std::memory_order_seq_cst);
  }
  state->detached_unmapped = true;
  hook->active = false;
  hook->restored = true;
  hook->phase = HookPhase::RestoredPendingReclaim;
  target_registry_publish_owner(hook);
  if (transfer_to_retired(*hook, false, true) != YUKIIHOOK_C_SUCCESS) {
    state->detached_unmapped = false;
    hook->phase = saved_phase;
    hook->active = saved_active;
    hook->restored = saved_restored;
    target_registry_publish_owner(hook);
    if (record != nullptr) {
      record->target.store(saved_target, std::memory_order_seq_cst);
      record->bypassed.store(saved_bypassed, std::memory_order_seq_cst);
    }
    if (instrument != nullptr) {
      instrument->active.store(saved_inst_active, std::memory_order_seq_cst);
    }
    return false;
  }
  if (state->retired_owner.is_trap) {
    trap_dispatch::unregister_trap(state->patch_pc, state->retired_owner.trap_gen);
    state->retired_owner.is_trap = false;
    state->retired_owner.trap_gen = 0U;
    target_registry_publish_owner(&state->retired_owner);
  }
  state->unmapped_purged = true;
  target_registry_mark_unmapped_owner(&state->retired_owner);
  return true;
}

bool inspect_x64_inline_publication_admission(const yukiihook_c_hook* hook,
                                              X64PublicationAdmission* output) noexcept {
  if (hook == nullptr || output == nullptr || hook->intel_state == nullptr ||
      hook->phase == HookPhase::Released)
    return false;
  const auto* state = static_cast<const InlineState*>(hook->intel_state);
  X64PublicationAdmission value = state->publication_admission.value();
  if (state->publication_attempted && value == X64PublicationAdmission::kUnpublished)
    value = X64PublicationAdmission::kUnknownOrRaw;
  *output = value;
  return true;
}

int32_t reclaim_x64_inline(yukiihook_c_hook* hook) noexcept {
  return reclaim_x64_inline_impl(hook, false);
}

int32_t reclaim_x64_inline_after_external_quiescence(
    yukiihook_c_hook* hook, const X64OriginalRetirement& retirement) noexcept {
  if (hook == nullptr) return YUKIIHOOK_C_NULL_POINTER;
  if (retirement.original == nullptr || retirement.dispatch_entry == nullptr ||
      retirement.dispatch_generation == 0U || retirement.original != hook->original ||
      retirement.dispatch_entry != hook->proxy_stub ||
      retirement.dispatch_generation != hook->proxy_stub_pool_gen)
    return YUKIIHOOK_C_INVALID_ARGUMENT;
  return reclaim_x64_inline_impl(hook, true);
}

int32_t uninstall_x64_inline(yukiihook_c_hook* hook, X64RestoreAttemptObservation* restore_attempt,
                             uint32_t mode) noexcept {
  ScopedX64SimdScrub simd_scrub;
  if (restore_attempt != nullptr) *restore_attempt = {};
  if (mode != YUKIIHOOK_C_UNHOOK_RESTORE_BYTES && mode != YUKIIHOOK_C_UNHOOK_DISCARD_COW_PAGES &&
      mode != YUKIIHOOK_C_UNHOOK_BYPASS_ON_FOREIGN_OVERWRITE)
    return YUKIIHOOK_C_FEATURE_DISABLED;
  ForkOpGuard admission;
  if (!admission.ok()) return admission.error();
  if (hook == nullptr) return YUKIIHOOK_C_NULL_POINTER;
  auto* state = static_cast<InlineState*>(hook->intel_state);
  if (state == nullptr || hook->phase == HookPhase::Released) return YUKIIHOOK_C_NOT_FOUND;
  if (hook->phase == HookPhase::RestoredPendingReclaim) {
    if (!state->original_observed && !state->publication_attempted) return free_unpublished(*hook);
    return state->retired_owned ? reclaim_x64_inline(hook) : transfer_to_retired(*hook, false);
  }
  if (hook->phase != HookPhase::Installed && hook->phase != HookPhase::Indeterminate &&
      hook->phase != HookPhase::RestoredPendingSync)
    return YUKIIHOOK_C_INVALID_ARGUMENT;
  if (!hook->restored) {
    uint8_t live[kSourceWindow]{};
    if (!read_executable_bytes(state->entry, live, state->span()))
      return YUKIIHOOK_C_PERMISSION_DENIED;
    if (hook->phase == HookPhase::Indeterminate && bytes_equal(live, state->saved, state->span())) {
      state->restoration_admission.note_unattributed_restoration();
      hook->restored = true;
    } else {
      if (!bytes_equal(live, state->patch, state->span())) {
        if (mode != YUKIIHOOK_C_UNHOOK_BYPASS_ON_FOREIGN_OVERWRITE)
          return hook->phase == HookPhase::Indeterminate ? YUKIIHOOK_C_INDETERMINATE
                                                         : YUKIIHOOK_C_PATCH_REJECTED;
        auto* record = static_cast<ProxyRecord*>(hook->proxy_record);
        auto* instrument = static_cast<InstrumentRecord*>(hook->instrument_record);
        void* const original = hook->original;
        void* const old_target = record != nullptr
                                     ? record->target.exchange(original, std::memory_order_seq_cst)
                                     : nullptr;
        const bool old_bypassed =
            record != nullptr ? record->bypassed.exchange(true, std::memory_order_seq_cst) : false;
        const bool old_active = instrument != nullptr
                                    ? instrument->active.exchange(false, std::memory_order_seq_cst)
                                    : false;
        const int32_t retained = transfer_to_retired(*hook, true);
        if (retained != YUKIIHOOK_C_SUCCESS) {
          if (record != nullptr) {
            record->target.store(old_target, std::memory_order_release);
            record->bypassed.store(old_bypassed, std::memory_order_seq_cst);
          }
          if (instrument != nullptr)
            instrument->active.store(old_active, std::memory_order_seq_cst);
          return retained;
        }
        // Foreign code may still branch to any previously published entry.
        // Keep every executable slot and native CFI owner permanently reachable.
        state->retired_owner.active = false;
        state->retired_owner.bypassed_on_foreign_overwrite = true;
        target_registry_publish_owner(&state->retired_owner);
        hook->bypassed_on_foreign_overwrite = true;
        return YUKIIHOOK_C_SUCCESS;
      }
      quiesce_detail::PcRelocEntry entries[2]{{state->entry, state->entry, 0},
                                              {state->patch_pc, state->patch_pc, 0}};
      bool concurrent = false, synchronized = false;
      PatchMigrationObservation migration{};
      bool discard_indeterminate = false;
      const bool discarded =
          mode == YUKIIHOOK_C_UNHOOK_DISCARD_COW_PAGES &&
          discard_cow_checked(hook->backend, state->entry, state->patch, state->saved,
                              state->span(), &discard_indeterminate, state->entry,
                              state->entry + state->guard_span(), false, false,
                              state->ret_guard_start(), state->entry + state->guard_span());
      if (discard_indeterminate) {
        state->restoration_admission.note_unattributed_restoration();
        hook->phase = HookPhase::Indeterminate;
        return YUKIIHOOK_C_INDETERMINATE;
      }
      if (discarded) {
        synchronized = synchronize_instruction_view(state->sync_plan, SyncOperation::Restore) ==
                       SyncResult::Confirmed;
        // The built-in discard performs no PC migration and only runs after
        // proving a single live thread. Custom callbacks retain unknown history.
        if (hook->backend.discard_cow == nullptr &&
            hook->backend.kind == YUKIIHOOK_C_BACKEND_USERSPACE &&
            hook->backend.capabilities == YUKIIHOOK_C_BACKEND_CAP_NONE &&
            is_builtin_userspace_patch_fn(hook->backend.patch_checked)) {
          migration.status = PcMigrationStatus::kNone;
          migration.committed = 0U;
        }
      }
      const uint8_t result =
          discarded ? static_cast<uint8_t>(YUKIIHOOK_C_PATCH_RESULT_APPLIED)
                    : patch_bytes_checked(
                          hook->backend, state->entry, state->patch, state->saved, state->span(),
                          false, state->entry, state->entry + state->guard_span(), &concurrent,
                          state->ret_guard_start(), state->entry + state->guard_span(), entries,
                          state->prefix != 0U ? 2U : 1U, &state->sync_plan, SyncOperation::Restore,
                          &synchronized, false, nullptr, &migration);
      if (restore_attempt != nullptr)
        *restore_attempt = {true, result, migration.signal_context_unverified};
      state->restoration_admission.note_restore_result(result, synchronized, hook->backend,
                                                       state->sync_plan, migration);
      if (result == YUKIIHOOK_C_PATCH_RESULT_REJECTED) {
        return concurrent ? YUKIIHOOK_C_CONCURRENT_UNSAFE : YUKIIHOOK_C_PATCH_REJECTED;
      }
      if (result != YUKIIHOOK_C_PATCH_RESULT_APPLIED) {
        hook->phase = HookPhase::Indeterminate;
        return YUKIIHOOK_C_INDETERMINATE;
      }
      hook->restored = true;
    }
    hook->active = false;
    hook->phase = HookPhase::RestoredPendingSync;
    target_registry_publish_owner(hook);
  }
  const int32_t confirmed = confirm_restore(*hook, *state);
  if (confirmed != YUKIIHOOK_C_SUCCESS) return confirmed;
  return state->retired_owned ? reclaim_x64_inline(hook) : transfer_to_retired(*hook, false);
}

bool can_unhook_x64_inline_now(const yukiihook_c_hook* hook) noexcept {
  if (hook == nullptr || hook->phase == HookPhase::Released) return true;
  const auto* state = static_cast<const InlineState*>(hook->intel_state);
  if (state == nullptr) return false;
  if (hook->phase == HookPhase::RestoredPendingReclaim) return true;
  const bool kernel_icache_sync =
      (hook->backend.capabilities & YUKIIHOOK_C_BACKEND_CAP_KERNEL_ICACHE_SYNC) != 0U &&
      state->sync_plan.backend == sync_detail::Backend::Native;
  if (hook->phase == HookPhase::RestoredPendingSync) {
    return !state->publication_attempted || kernel_icache_sync ||
           instruction_sync_still_supported(state->sync_plan);
  }
  if (hook->phase != HookPhase::Installed) return false;
  if (!hook->restored) {
    if (state->publication_attempted && !kernel_icache_sync &&
        !instruction_sync_still_supported(state->sync_plan))
      return false;
    uint8_t live[kSourceWindow]{};
    if (!read_executable_bytes(state->entry, live, state->span()) ||
        !bytes_equal(live, state->patch, state->span()))
      return false;
    const bool need_quiesce =
        state->sync_plan.backend == sync_detail::Backend::Tango ||
        state->ret_guard_start() < state->entry + state->guard_span() ||
        ((hook->backend.capabilities & YUKIIHOOK_C_BACKEND_CAP_NO_USERSPACE_QUIESCE) == 0U);
    if (need_quiesce && !single_threaded_process() && !is_thread_batch_quiesced()) {
      quiesce_detail::GuardRange range{state->entry,
                                       state->entry + state->guard_span(),
                                       state->ret_guard_start(),
                                       state->entry + state->guard_span(),
                                       nullptr,
                                       0U,
                                       false};
      prewarm_patch_backend_tls();
      acquire_userspace_patch_lock();
      ScopedPeerQuiescerOverride quiescer_scope(hook->backend);
      QuiesceGuard guard;
      const bool ok = guard.acquire_batch(&range, 1U);
      guard.release();
      release_userspace_patch_lock();
      if (!ok) return false;
    }
  }
  return true;
}
}  // namespace yukiihook::detail::engine_internal

#pragma GCC visibility pop

#else

namespace yukiihook::detail::engine_internal {
int32_t install_x64_inline(void*, void*, bool, void*, const yukiihook_c_install_options*,
                           yukiihook_c_hook*, void**, size_t, const X64OriginalBacking*,
                           InstrumentRecord*, bool) noexcept {
  return YUKIIHOOK_C_UNSUPPORTED_ARCHITECTURE;
}
void drain_x64_inline_retired(bool) noexcept {}
size_t drain_x64_inline_retired_in_range(uintptr_t, uintptr_t, uint64_t) noexcept { return 0U; }
bool translate_x64_inline_landing_pc(const void*, uintptr_t, uintptr_t, uintptr_t*) noexcept {
  return false;
}
bool translate_x64_inline_relay_pc(const void*, uintptr_t, uintptr_t*) noexcept { return false; }
bool translate_x64_inline_trampoline_pc(const void*, uintptr_t, uintptr_t, bool,
                                        uintptr_t*) noexcept {
  return false;
}
size_t x64_inline_retired_count() noexcept { return 0U; }
bool x64_inline_retired_idle() noexcept { return true; }
bool x64_inline_retired_strictly_empty() noexcept { return true; }
bool x64_inline_retired_source_in_use(uintptr_t, uintptr_t, uint64_t) noexcept { return false; }
void purge_unmapped_x64_inline_in_range(uint64_t, uintptr_t, uintptr_t) noexcept {}
bool sanitize_x64_inline_retired_after_fork_child() noexcept { return false; }
int32_t abandon_x64_inline(yukiihook_c_hook*) noexcept {
  return YUKIIHOOK_C_UNSUPPORTED_ARCHITECTURE;
}
int32_t reclaim_retired_x64_inline_after_external_quiescence(
    const X64OriginalRetirement&) noexcept {
  return YUKIIHOOK_C_UNSUPPORTED_ARCHITECTURE;
}
void note_x64_inline_transaction(yukiihook_c_hook*, uint8_t, bool, bool,
                                 const PatchMigrationObservation&) noexcept {}
bool cancel_x64_inline_transaction(yukiihook_c_hook*) noexcept { return false; }
bool detach_unmapped_x64_inline(yukiihook_c_hook*) noexcept { return false; }
bool inspect_x64_inline_publication_admission(const yukiihook_c_hook*,
                                              X64PublicationAdmission*) noexcept {
  return false;
}
int32_t uninstall_x64_inline(yukiihook_c_hook*, X64RestoreAttemptObservation* restore_attempt,
                             uint32_t mode) noexcept {
  if (restore_attempt != nullptr) *restore_attempt = {};
  if (mode != YUKIIHOOK_C_UNHOOK_RESTORE_BYTES && mode != YUKIIHOOK_C_UNHOOK_DISCARD_COW_PAGES &&
      mode != YUKIIHOOK_C_UNHOOK_BYPASS_ON_FOREIGN_OVERWRITE)
    return YUKIIHOOK_C_FEATURE_DISABLED;
  return YUKIIHOOK_C_UNSUPPORTED_ARCHITECTURE;
}
bool can_unhook_x64_inline_now(const yukiihook_c_hook*) noexcept { return false; }
int32_t reclaim_x64_inline(yukiihook_c_hook*) noexcept {
  return YUKIIHOOK_C_UNSUPPORTED_ARCHITECTURE;
}
int32_t reclaim_x64_inline_after_external_quiescence(yukiihook_c_hook*,
                                                     const X64OriginalRetirement&) noexcept {
  return YUKIIHOOK_C_UNSUPPORTED_ARCHITECTURE;
}
}  // namespace yukiihook::detail::engine_internal
#endif
