// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Rouyashiki <https://rouyashiki.org>

#include "engine/internal_state.hpp"

#if YUKIIHOOK_ARCH_X64 || YUKIIHOOK_ARCH_X86
#include "arch/x86.hpp"
#endif
#if defined(__linux__) && (defined(__x86_64__) || defined(__i386__))
#include "internal/intel_instrument_transfer.hpp"
#include "internal/x64_carrier.hpp"
#endif
#if defined(__linux__) && defined(__x86_64__)
#include "internal/x64_call.hpp"
#include "internal/x64_entry.hpp"
#include "internal/x64_inline.hpp"
#include "internal/x64_listener.hpp"
#include "internal/x64_proxy.hpp"
#endif

#if defined(__linux__) && defined(__i386__)
#include "internal/x86_dispatch.hpp"
#include "internal/x86_inline.hpp"
#endif

#pragma GCC visibility push(hidden)

namespace yukiihook::detail::engine_internal {

constexpr size_t kInstallOptionsSizeV1Base = offsetof(yukiihook_c_install_options, diagnostics);

void reset_diagnostics(yukiihook_c_install_diagnostics* diag) noexcept {
  if (diag == nullptr) return;
  const uint32_t sz = diag->struct_size;
  memset(diag, 0, sizeof(*diag));
  diag->struct_size = sz;
}

void set_diag_result(yukiihook_c_install_diagnostics* diag, int32_t error, uint32_t stage,
                     uint32_t selected_path) noexcept {
  if (diag == nullptr) return;
  diag->error = error;
  diag->stage = stage;
  if (selected_path != YUKIIHOOK_C_PATH_NONE) diag->selected_path = selected_path;
}

[[nodiscard]] bool copy_install_options_prefix(const yukiihook_c_install_options* options,
                                               yukiihook_c_install_options* out,
                                               uint32_t* size_out = nullptr) noexcept {
  if (options == nullptr || out == nullptr) return false;
  uint32_t opt_size = 0U;
  memcpy(&opt_size, static_cast<const void*>(options), sizeof(opt_size));
  if (opt_size != kInstallOptionsSizeV1Base && opt_size != sizeof(yukiihook_c_install_options))
    return false;
  *out = {};
  memcpy(out, static_cast<const void*>(options), opt_size);
  if (size_out != nullptr) *size_out = opt_size;
  return true;
}

void record_early_diag(const yukiihook_c_install_options* options, int32_t error,
                       uint32_t stage) noexcept {
  yukiihook_c_install_options local{};
  uint32_t opt_size = 0U;
  if (!copy_install_options_prefix(options, &local, &opt_size) ||
      opt_size != sizeof(yukiihook_c_install_options) || local.diagnostics == nullptr) {
    return;
  }
  uint32_t diag_size = 0U;
  memcpy(&diag_size, static_cast<const void*>(local.diagnostics), sizeof(diag_size));
  if (diag_size != sizeof(yukiihook_c_install_diagnostics)) return;
  reset_diagnostics(local.diagnostics);
  set_diag_result(local.diagnostics, error, stage);
}

[[nodiscard]] int32_t parse_install_options(const yukiihook_c_install_options* options,
                                            ParsedOptions* parsed) noexcept {
  if (parsed == nullptr) return YUKIIHOOK_C_NULL_POINTER;
  *parsed = {};
#if defined(__aarch64__)
  constexpr size_t kDefaultMaxPatch = 20U;
#elif defined(__arm__)
  constexpr size_t kDefaultMaxPatch = 10U;
#else
  constexpr size_t kDefaultMaxPatch = 20U;
#endif
  parsed->max_patch_size = kDefaultMaxPatch;

  const yukiihook_c_patch_backend* override_backend = nullptr;
  if (options != nullptr) {
    yukiihook_c_install_options local{};
    uint32_t opt_size = 0U;
    if (!copy_install_options_prefix(options, &local, &opt_size))
      return YUKIIHOOK_C_INVALID_ARGUMENT;
    if (opt_size >= sizeof(yukiihook_c_install_options) && local.diagnostics != nullptr) {
      uint32_t diag_size = 0U;
      memcpy(&diag_size, static_cast<const void*>(local.diagnostics), sizeof(diag_size));
      if (diag_size != sizeof(yukiihook_c_install_diagnostics)) return YUKIIHOOK_C_INVALID_ARGUMENT;
      parsed->diagnostics = local.diagnostics;
      reset_diagnostics(parsed->diagnostics);
    }
    constexpr uint32_t kKnownFlags =
        YUKIIHOOK_C_INSTALL_PREFER_RELATIVE | YUKIIHOOK_C_INSTALL_FOLLOW_THUNK |
        YUKIIHOOK_C_INSTALL_SAFE_RECLAIM_PROXY | YUKIIHOOK_C_INSTALL_ALLOW_ELF_GAPS |
        YUKIIHOOK_C_INSTALL_NO_REENTRANT | YUKIIHOOK_C_INSTALL_INSTRUMENT_NO_SIMD |
        YUKIIHOOK_C_INSTALL_ALLOW_TRAP | YUKIIHOOK_C_INSTALL_FORCE_TRAP |
        YUKIIHOOK_C_INSTALL_CHAIN_APPEND | YUKIIHOOK_C_INSTALL_ALLOW_DEAD_INIT_CAVES |
        YUKIIHOOK_C_INSTALL_ALLOW_TANGO_MULTITHREAD | YUKIIHOOK_C_INSTALL_PENETRATE_FOREIGN_STUB;
    if ((local.flags & ~kKnownFlags) != 0U) {
      set_diag_result(parsed->diagnostics, YUKIIHOOK_C_INVALID_ARGUMENT,
                      YUKIIHOOK_C_STAGE_VALIDATE);
      return YUKIIHOOK_C_INVALID_ARGUMENT;
    }
    parsed->prefer_relative = (local.flags & YUKIIHOOK_C_INSTALL_PREFER_RELATIVE) != 0U;
    parsed->follow_thunk = (local.flags & YUKIIHOOK_C_INSTALL_FOLLOW_THUNK) != 0U;
    parsed->safe_reclaim_proxy = (local.flags & YUKIIHOOK_C_INSTALL_SAFE_RECLAIM_PROXY) != 0U;
    parsed->allow_elf_gaps = (local.flags & YUKIIHOOK_C_INSTALL_ALLOW_ELF_GAPS) != 0U;
    parsed->no_reentrant = (local.flags & YUKIIHOOK_C_INSTALL_NO_REENTRANT) != 0U;
    parsed->instrument_no_simd = (local.flags & YUKIIHOOK_C_INSTALL_INSTRUMENT_NO_SIMD) != 0U;
    parsed->allow_trap = (local.flags & YUKIIHOOK_C_INSTALL_ALLOW_TRAP) != 0U;
    parsed->force_trap = (local.flags & YUKIIHOOK_C_INSTALL_FORCE_TRAP) != 0U;
#if !YUKIIHOOK_ENABLE_TRAP_FALLBACK
    if (parsed->force_trap) {
      set_diag_result(parsed->diagnostics, YUKIIHOOK_C_FEATURE_DISABLED,
                      YUKIIHOOK_C_STAGE_VALIDATE);
      return YUKIIHOOK_C_FEATURE_DISABLED;
    }
    parsed->allow_trap = false;
#endif
    parsed->chain_append = (local.flags & YUKIIHOOK_C_INSTALL_CHAIN_APPEND) != 0U;
    parsed->allow_dead_init_caves = (local.flags & YUKIIHOOK_C_INSTALL_ALLOW_DEAD_INIT_CAVES) != 0U;
    parsed->allow_tango_multithread =
        (local.flags & YUKIIHOOK_C_INSTALL_ALLOW_TANGO_MULTITHREAD) != 0U;
    parsed->penetrate_foreign_stub =
        (local.flags & YUKIIHOOK_C_INSTALL_PENETRATE_FOREIGN_STUB) != 0U;
    if (local.max_patch_size != 0U) parsed->max_patch_size = local.max_patch_size;
    override_backend = local.backend_override;
    parsed->pre_publish_trampoline_slot = local.pre_publish_trampoline_slot;
    parsed->pre_publish_entry_slot = local.pre_publish_entry_slot;
  }
  const int32_t rc = resolve_backend(override_backend, &parsed->backend);
  if (rc != YUKIIHOOK_C_SUCCESS) {
    set_diag_result(parsed->diagnostics, rc, YUKIIHOOK_C_STAGE_VALIDATE);
  }
  return rc;
}

#if YUKIIHOOK_ARCH_SUPPORTED
void publish_pointer_slot(void** slot, uintptr_t value) noexcept {
  if (slot != nullptr) {
    __atomic_store_n(slot, reinterpret_cast<void*>(value), __ATOMIC_RELEASE);
  }
}
#endif

[[nodiscard]] size_t read_stub_window(uintptr_t raw_addr, uint8_t (&buf)[64]) noexcept {
  const size_t ps = raw_sys::page_size();
  const size_t page_rem = ps != 0U ? (ps - (raw_addr % ps)) : sizeof(buf);
  if (page_rem < sizeof(buf) && page_range_executable(raw_addr, sizeof(buf)) &&
      read_executable_bytes(raw_addr, buf, sizeof(buf))) {
    return sizeof(buf);
  }
  const size_t avail = page_rem < sizeof(buf) ? page_rem : sizeof(buf);
  if (avail == 0U || !read_executable_bytes(raw_addr, buf, avail)) return 0U;
  return avail;
}

[[nodiscard]] void* resolve_target_thunk(void* target, bool penetrate_foreign_stub) noexcept {
  if (target == nullptr) return nullptr;
#if defined(__aarch64__)
  uintptr_t addr = strip_pac_insn_ptr(reinterpret_cast<uintptr_t>(target));
  if ((addr & 3U) != 0 || !page_range_executable(addr, 4U)) return reinterpret_cast<void*>(addr);
  uintptr_t visited[8]{};
  size_t visited_count = 0U;
  for (unsigned hop = 0; hop != 8U; ++hop) {
    if (target_registry_contains_target(addr) || is_yukiihook_internal_code_range(addr, 1U)) break;
    visited[visited_count++] = addr;
    uint8_t thunk_buf[64]{};
    const size_t avail = read_stub_window(addr, thunk_buf);
    if (avail == 0U) break;
    a64::StubInfo stub{};
    if (!a64::classify_stub(thunk_buf, avail, addr, &stub)) break;
    if ((stub.kind == a64::StubKind::LiteralJump || stub.kind == a64::StubKind::ImmBuildJump) &&
        !penetrate_foreign_stub) {
      break;
    }
    uintptr_t next = stub.target;
    if (next == 0U && stub.got_addr != 0U) {
      uintptr_t ptr = 0U;
      if (sig_guard::safe_read_bytes(stub.got_addr, &ptr, sizeof(ptr))) next = ptr;
    }
    next = strip_pac_insn_ptr(next);
    if (next == 0U || (next & 3U) != 0 || next == addr ||
        !bounds_detail::exec_addr_readable(next, 4U)) {
      break;
    }
    bool cycle = false;
    for (size_t v = 0U; v != visited_count; ++v) {
      if (visited[v] == next) {
        cycle = true;
        break;
      }
    }
    if (cycle) break;
    addr = next;
  }
  return reinterpret_cast<void*>(addr);
#elif defined(__arm__)
  uintptr_t callable = reinterpret_cast<uintptr_t>(target);
  const bool init_thumb = (callable & 1U) != 0;
  const uintptr_t init_raw = callable & ~uintptr_t{1};
  if ((!init_thumb && (init_raw & 3U) != 0) ||
      !page_range_executable(init_raw, init_thumb ? 2U : 4U))
    return target;
  uintptr_t visited[8]{};
  size_t visited_count = 0U;
  for (unsigned hop = 0; hop != 8U; ++hop) {
    const bool cur_thumb = (callable & 1U) != 0;
    const uintptr_t raw = callable & ~uintptr_t{1};
    if (target_registry_contains_target(raw) || is_yukiihook_internal_code_range(raw, 1U)) break;
    visited[visited_count++] = callable;
    uint8_t thunk_buf[64]{};
    const size_t avail = read_stub_window(raw, thunk_buf);
    if (avail == 0U) break;
    arm32::StubInfo stub{};
    if (!arm32::classify_stub(thunk_buf, avail, raw, cur_thumb, &stub)) break;
    if (stub.kind == arm32::StubKind::Deflector) break;
    if ((stub.kind == arm32::StubKind::LiteralJump || stub.kind == arm32::StubKind::ImmBuildJump) &&
        !penetrate_foreign_stub) {
      break;
    }
    uintptr_t next = stub.target;
    if (next == 0U && stub.got_addr != 0U) {
      uint32_t ptr32 = 0U;
      if (sig_guard::safe_read_bytes(stub.got_addr, &ptr32, sizeof(ptr32))) next = ptr32;
    }
    const uintptr_t next_raw = next & ~uintptr_t{1};
    const bool next_thumb = (next & 1U) != 0;
    if (next_raw == 0U || next_raw == raw || (!next_thumb && (next_raw & 3U) != 0) ||
        !bounds_detail::exec_addr_readable(next_raw, next_thumb ? 2U : 4U)) {
      break;
    }
    bool cycle = false;
    for (size_t v = 0U; v != visited_count; ++v) {
      if (visited[v] == next) {
        cycle = true;
        break;
      }
    }
    if (cycle) break;
    callable = next;
  }
  return reinterpret_cast<void*>(callable);
#elif YUKIIHOOK_ARCH_X64 || YUKIIHOOK_ARCH_X86
  uintptr_t current = reinterpret_cast<uintptr_t>(target);
  uintptr_t visited[8]{};
  size_t count = 0U;
  while (count != 8U && !target_registry_contains_target(current) &&
         !is_yukiihook_internal_code_range(current, 1U)) {
    visited[count++] = current;
    yukiihook_c_stub_info stub{};
    stub.struct_size = sizeof(stub);
    if (inspect_target_stub(reinterpret_cast<void*>(current), &stub) != YUKIIHOOK_C_SUCCESS) break;
    const bool direct = stub.kind == YUKIIHOOK_C_STUB_DIRECT_BRANCH;
    const bool foreign =
        stub.kind == YUKIIHOOK_C_STUB_LITERAL_JUMP || stub.kind == YUKIIHOOK_C_STUB_IMM_BUILD_JUMP;
    if (!direct && !(penetrate_foreign_stub && foreign)) break;
    const uintptr_t next = reinterpret_cast<uintptr_t>(stub.target_address);
    if (next == 0U || !bounds_detail::exec_addr_readable(next, 1U)) break;
    bool cycle = false;
    for (size_t i = 0U; i != count; ++i) cycle = cycle || visited[i] == next;
    if (cycle) break;
    current = next;
  }
  return reinterpret_cast<void*>(current);
#else
  (void)penetrate_foreign_stub;
  return target;
#endif
}

#if defined(__aarch64__)

void emit_arm64_caller_lr_trampoline(uint8_t* out, uintptr_t code_addr, uint8_t lr_reg,
                                     uintptr_t target_addr, uintptr_t callee_addr) noexcept {
  const uint32_t str_slot_imm = static_cast<uint32_t>(2U + lr_reg) << 10U;
  const uint32_t near_b = a64::branch(code_addr + 156U, callee_addr);
  const uint32_t insns[41] = {
      0xd103c3ffU,                               // sub sp, sp, #240
      0xa9007bfdU,                               // stp x29, x30, [sp, #0]
      0x910003fdU,                               // mov x29, sp
      0xa90107e0U,                               // stp x0, x1, [sp, #16]
      0xa9020fe2U,                               // stp x2, x3, [sp, #32]
      0xa90317e4U,                               // stp x4, x5, [sp, #48]
      0xa9041fe6U,                               // stp x6, x7, [sp, #64]
      0xf9002be8U,                               // str x8, [sp, #80]
      0xd53b4420U,                               // mrs x0, fpsr
      0xd53b4401U,                               // mrs x1, fpcr
      0x290b07e0U,                               // stp w0, w1, [sp, #88]
      0xd53b4200U,                               // mrs x0, nzcv
      0xf90033e0U,                               // str x0, [sp, #96]
      0xad0387e0U,                               // stp q0, q1, [sp, #112]
      0xad048fe2U,                               // stp q2, q3, [sp, #144]
      0xad0597e4U,                               // stp q4, q5, [sp, #176]
      0xad069fe6U,                               // stp q6, q7, [sp, #208]
      0x58000300U,                               // ldr x0, #96 (+164: target_addr)
      0xf94007e1U,                               // ldr x1, [sp, #8]
      0x9103c3e2U,                               // add x2, sp, #240
      0x580002f0U,                               // ldr x16, #92 (+172: helper_addr)
      0xd63f0200U,                               // blr x16
      0xf90003e0U | str_slot_imm,                // str x0, [sp, #16 + lr_reg*8]
      0xad469fe6U,                               // ldp q6, q7, [sp, #208]
      0xad4597e4U,                               // ldp q4, q5, [sp, #176]
      0xad448fe2U,                               // ldp q2, q3, [sp, #144]
      0xad4387e0U,                               // ldp q0, q1, [sp, #112]
      0xf94033e0U,                               // ldr x0, [sp, #96]
      0xd51b4200U,                               // msr nzcv, x0
      0x294b07e0U,                               // ldp w0, w1, [sp, #88]
      0xd51b4420U,                               // msr fpsr, x0
      0xd51b4401U,                               // msr fpcr, x1
      0xf9402be8U,                               // ldr x8, [sp, #80]
      0xa9441fe6U,                               // ldp x6, x7, [sp, #64]
      0xa94317e4U,                               // ldp x4, x5, [sp, #48]
      0xa9420fe2U,                               // ldp x2, x3, [sp, #32]
      0xa94107e0U,                               // ldp x0, x1, [sp, #16]
      0xa9407bfdU,                               // ldp x29, x30, [sp, #0]
      0x9103c3ffU,                               // add sp, sp, #240
      near_b != 0U ? near_b : 0x580000d0U,       // b callee OR ldr x16, #24 (+180: callee_addr)
      near_b != 0U ? 0xd503201fU : 0xd61f0200U,  // nop OR br x16
  };
  memcpy(out, insns, sizeof(insns));
  const uint64_t t64 = static_cast<uint64_t>(target_addr);
  const uint64_t h64 =
      static_cast<uint64_t>(reinterpret_cast<uintptr_t>(&yukiihook_resolve_thunk_caller_lr));
  const uint64_t c64 = static_cast<uint64_t>(callee_addr);
  memcpy(out + 164U, &t64, sizeof(t64));
  memcpy(out + 172U, &h64, sizeof(h64));
  memcpy(out + 180U, &c64, sizeof(c64));
}

void emit_arm64_entry_stub(uint8_t* out, uintptr_t replacement, uint8_t scratch = 16U) noexcept {
  const uint8_t s = scratch < 31U ? scratch : 16U;
  a64::emit_word(out, 0U, 0xd50324dfU);                        // bti jc
  a64::emit_word(out, 4U, 0x58000060U | uint32_t{s});          // ldr xS, #12
  a64::emit_word(out, 8U, 0xd61f0000U | (uint32_t{s} << 5U));  // br xS
  a64::emit_word(out, 12U, 0xd503201fU);                       // nop
  const uint64_t ptr = static_cast<uint64_t>(replacement);
  memcpy(out + 16U, &ptr, sizeof(ptr));
}

#if YUKIIHOOK_ENABLE_INSTRUMENT
void emit_arm64_instrument_stub(uint8_t* out, InstrumentRecord* record) noexcept {
  a64::emit_word(out, 0U, 0xd50324dfU);   // bti jc
  a64::emit_word(out, 4U, 0xd10083ffU);   // sub sp, sp, #32
  a64::emit_word(out, 8U, 0xa90047f0U);   // stp x16, x17, [sp, #0]
  a64::emit_word(out, 12U, 0xf9000bfeU);  // str x30, [sp, #16]
  a64::emit_word(out, 16U, 0xd503249fU);  // bti j
  a64::emit_word(out, 20U, 0x58000131U);  // ldr x17, #36 (+56)
  a64::emit_word(out, 24U, 0x58000150U);  // ldr x16, #40 (+64)
  a64::emit_word(out, 28U, 0x1000005eU);  // adr x30, #8 (+36)
  a64::emit_word(out, 32U, 0xd61f0200U);  // br x16
  a64::emit_word(out, 36U, 0xd50324dfU);  // bti jc
  a64::emit_word(out, 40U, 0xf9400bfeU);  // ldr x30, [sp, #16]
  a64::emit_word(out, 44U, 0xa94047f0U);  // ldp x16, x17, [sp, #0]
  a64::emit_word(out, 48U, 0x910083ffU);  // add sp, sp, #32
  a64::emit_word(out, 52U, 0x14000005U);  // b #20 (+72)
  const uint64_t rec_ptr = static_cast<uint64_t>(reinterpret_cast<uintptr_t>(record));
  const uint64_t disp_ptr =
      static_cast<uint64_t>(reinterpret_cast<uintptr_t>(yukiihook_instrument_dispatch_a64));
  memcpy(out + 56U, &rec_ptr, sizeof(rec_ptr));
  memcpy(out + 64U, &disp_ptr, sizeof(disp_ptr));
}

#endif

[[nodiscard]] int32_t map_a64_error(a64::Error error) noexcept {
  switch (error) {
    case a64::Error::None:
      return YUKIIHOOK_C_SUCCESS;
    case a64::Error::InvalidInput:
      return YUKIIHOOK_C_INVALID_ARGUMENT;
    case a64::Error::Unsupported:
      return YUKIIHOOK_C_UNSUPPORTED_INSTRUCTION;
    case a64::Error::Overlap:
      return YUKIIHOOK_C_OVERLAPPING_LITERAL;
    case a64::Error::Unreachable:
      return YUKIIHOOK_C_UNREACHABLE_BRANCH;
    case a64::Error::Capacity:
      return YUKIIHOOK_C_INSUFFICIENT_CAPACITY;
    case a64::Error::Mapping:
      return YUKIIHOOK_C_NO_TRAMPOLINE_MAPPING;
    case a64::Error::Protect:
      return YUKIIHOOK_C_TRAMPOLINE_PROTECTION;
    case a64::Error::PatchRejected:
      return YUKIIHOOK_C_PATCH_REJECTED;
    case a64::Error::SymbolTooShort:
      return YUKIIHOOK_C_SYMBOL_TOO_SHORT;
    case a64::Error::InteriorBranch:
      return YUKIIHOOK_C_INTERIOR_BRANCH_TARGET;
    case a64::Error::ConcurrentUnsafe:
      return YUKIIHOOK_C_CONCURRENT_UNSAFE;
  }
  return YUKIIHOOK_C_INVALID_ARGUMENT;
}

[[nodiscard]] bool allocate_branch_island(
    uintptr_t target, bool is_call, bool save_scratch, int prot, bool allow_mprotect_reuse,
    bool allow_elf_gaps, bool allow_dead_init_caves, bool allow_dl_iterate, IslandSlot* slot_out,
    bool* indeterminate_out = nullptr, pid_t tx_tid = 0,
    PoolCommitMode commit_mode = PoolCommitMode::kImmediate) noexcept {
  if (indeterminate_out != nullptr) *indeterminate_out = false;
  constexpr uintptr_t reach = 0x7800000;
  const uintptr_t min_addr = target > reach ? target - reach : 4096U;
  const uintptr_t max_addr = target <= UINTPTR_MAX - reach ? target + reach : UINTPTR_MAX;
  const uintptr_t pc_off = (is_call || !save_scratch) ? 4U : 8U;
  IslandSlot slot = island_pool().alloc_near(
      min_addr, max_addr, target, prot,
      [&](uintptr_t hint) -> bool { return a64::branch(hint + pc_off, target) != 0; },
      allow_mprotect_reuse, allow_elf_gaps, allow_dead_init_caves, allow_dl_iterate, tx_tid);
  if (!slot) return false;
  uint8_t buf[16]{};
  const size_t bytes = a64::emit_branch_island(
      buf, sizeof(buf), reinterpret_cast<uintptr_t>(slot.get()), target, is_call, save_scratch);
  bool commit_indeterminate = false;
  if (bytes == 0 ||
      !island_pool().commit_slot(slot, buf, bytes, &commit_indeterminate, commit_mode)) {
    if (commit_indeterminate) {
      (void)slot.release();
      if (indeterminate_out != nullptr) *indeterminate_out = true;
    }
    return false;
  }
  *slot_out = std::move(slot);
  return true;
}

[[nodiscard]] bool populate_branch_islands(
    const a64::Plan& analyzed, uintptr_t tramp_co_base, int prot, bool allow_mprotect_reuse,
    bool allow_elf_gaps, bool allow_dead_init_caves, bool allow_dl_iterate, bool preserve_scratch,
    IslandSlot* owned_slots, uint8_t* owned_count, uint8_t max_slots, a64::RewriteIslands* islands,
    bool* indeterminate_out = nullptr, pid_t tx_tid = 0,
    PoolCommitMode commit_mode = PoolCommitMode::kImmediate) noexcept {
  if (indeterminate_out != nullptr) *indeterminate_out = false;
  for (size_t i = 0; i != analyzed.count; ++i) {
    const auto& insn = analyzed.instructions[i];
    if (!a64::is_direct_branch(insn.kind)) continue;
    int64_t dummy = 0;
    if (a64::immediate(tramp_co_base, insn.target, 26U, &dummy) &&
        a64::immediate(tramp_co_base + 384U, insn.target, 26U, &dummy))
      continue;
    if (*owned_count >= max_slots) return false;
    const bool is_call = insn.kind == a64::Kind::Call;
    const uint8_t scratch = (preserve_scratch && !is_call)
                                ? 31U
                                : a64::detail::select_far_scratch(analyzed, i, is_call);
    if (is_call && scratch == 31U) return false;
    const bool save_scratch = !is_call && scratch == 31U;
    bool branch_indeterminate = false;
    if (!allocate_branch_island(insn.target, is_call, save_scratch, prot, allow_mprotect_reuse,
                                allow_elf_gaps, allow_dead_init_caves, allow_dl_iterate,
                                &owned_slots[*owned_count], &branch_indeterminate, tx_tid,
                                commit_mode)) {
      if (branch_indeterminate) {
        for (uint8_t k = 0; k != *owned_count; ++k) (void)owned_slots[k].release();
        *owned_count = 0;
        if (indeterminate_out != nullptr) *indeterminate_out = true;
      }
      return false;
    }
    islands->branches[i] = reinterpret_cast<uintptr_t>(owned_slots[*owned_count].get());
    islands->branch_save_scratch[i] = save_scratch;
    ++(*owned_count);
  }
  return true;
}

#elif defined(__arm__)

[[nodiscard]] size_t emit_arm32_caller_lr_trampoline(uint8_t* out, uint8_t lr_reg,
                                                     uintptr_t target_addr, uintptr_t callee_addr,
                                                     bool thumb) noexcept {
  size_t off = 0U;
  if (thumb) {
    const uint16_t switch_to_a32[2] = {0x4778U, 0xbf00U};  // bx pc; nop
    memcpy(out, switch_to_a32, sizeof(switch_to_a32));
    off = 4U;
  }
  const bool use_vfp = arm32_vfp_mode() != 0U;
  const uint32_t fp_save0 = use_vfp ? 0xeef1aa10U : 0xe320f000U;    // vmrs r10, fpscr : nop
  const uint32_t fp_save1 = use_vfp ? 0xed2d0b10U : 0xe320f000U;    // vpush {d0-d7} : nop
  const uint32_t str_slot = 0xe5890000U | (uint32_t{lr_reg} * 4U);  // str r0, [r9, #(lr_reg*4)]
  const uint32_t fp_rest0 = use_vfp ? 0xecbd0b10U : 0xe320f000U;    // vpop {d0-d7} : nop
  const uint32_t fp_rest1 = use_vfp ? 0xeee1aa10U : 0xe320f000U;    // vmsr fpscr, r10 : nop
  const uint32_t insns[19] = {
      0xe92d4e0fU,  // push {r0-r3, r9, r10, r11, lr}
      0xe1a0900dU,  // mov r9, sp
      0xe3cdd007U,  // bic sp, sp, #7
      0xe10fb000U,  // mrs r11, apsr
      fp_save0,    fp_save1,
      0xe59f002cU,  // ldr r0, [pc, #44] (+76: target_addr)
      0xe1a0100eU,  // mov r1, lr
      0xe2892020U,  // add r2, r9, #32
      0xe59fc024U,  // ldr r12, [pc, #36] (+80: helper_addr)
      0xe12fff3cU,  // blx r12
      str_slot,    fp_rest0, fp_rest1,
      0xe12cf00bU,  // msr apsr_nzcvqg, r11
      0xe1a0d009U,  // mov sp, r9
      0xe8bd4e0fU,  // pop {r0-r3, r9, r10, r11, lr}
      0xe59fc008U,  // ldr r12, [pc, #8] (+84: callee_addr)
      0xe12fff1cU,  // bx r12
  };
  memcpy(out + off, insns, sizeof(insns));
  const uint32_t t32 = static_cast<uint32_t>(target_addr);
  const uint32_t h32 =
      static_cast<uint32_t>(reinterpret_cast<uintptr_t>(&yukiihook_resolve_thunk_caller_lr));
  const uint32_t c32 = static_cast<uint32_t>(callee_addr);
  memcpy(out + off + 76U, &t32, sizeof(t32));
  memcpy(out + off + 80U, &h32, sizeof(h32));
  memcpy(out + off + 84U, &c32, sizeof(c32));
  return off + 88U;
}

void emit_arm32_entry_stub(uint8_t* out, uintptr_t replacement, bool thumb) noexcept {
  if (!thumb) {
    const uint32_t insns[2] = {0xe59fc000U, 0xe12fff1cU};  // ldr r12, [pc]; bx r12
    memcpy(out, insns, sizeof(insns));
  } else {
    const uint16_t hw[4] = {0xf8dfU, 0xc004U, 0x4760U, 0xbf00U};
    memcpy(out, hw, sizeof(hw));
  }
  const uint32_t addr = static_cast<uint32_t>(replacement);
  memcpy(out + 8U, &addr, sizeof(addr));
}

#if YUKIIHOOK_ENABLE_INSTRUMENT
void emit_arm32_instrument_stub(uint8_t* out, InstrumentRecord* record, bool thumb) noexcept {
  const uint32_t rec_ptr = static_cast<uint32_t>(reinterpret_cast<uintptr_t>(record));
  const uint32_t disp_ptr = static_cast<uint32_t>(
      reinterpret_cast<uintptr_t>(yukiihook_instrument_dispatch_a32) & ~uintptr_t{1});
  if (!thumb) {
    const uint32_t insns[6] = {0xe92d5000U, 0xe59fc00cU, 0xe59fe00cU,
                               0xe12fff3eU, 0xe8bd5000U, 0xea000001U};
    memcpy(out, insns, sizeof(insns));
  } else {
    uint16_t b_hw1 = 0;
    uint16_t b_hw2 = 0;
    (void)arm32::detail::encode_t32_b_t4(18U, 32U, &b_hw1, &b_hw2);
    const uint16_t hw[12] = {0xe92dU, 0x5000U, 0xf8dfU, 0xc010U, 0xf8dfU, 0xe010U,
                             0x47f0U, 0xe8bdU, 0x5000U, b_hw1,   b_hw2,   0xbf00U};
    memcpy(out, hw, sizeof(hw));
  }
  memcpy(out + 24U, &rec_ptr, sizeof(rec_ptr));
  memcpy(out + 28U, &disp_ptr, sizeof(disp_ptr));
}

#endif

[[nodiscard]] int32_t map_arm32_error(arm32::Error error) noexcept {
  switch (error) {
    case arm32::Error::None:
      return YUKIIHOOK_C_SUCCESS;
    case arm32::Error::InvalidInput:
      return YUKIIHOOK_C_INVALID_ARGUMENT;
    case arm32::Error::Unsupported:
      return YUKIIHOOK_C_UNSUPPORTED_INSTRUCTION;
    case arm32::Error::Overlap:
      return YUKIIHOOK_C_OVERLAPPING_LITERAL;
    case arm32::Error::Unreachable:
      return YUKIIHOOK_C_UNREACHABLE_BRANCH;
    case arm32::Error::Capacity:
      return YUKIIHOOK_C_INSUFFICIENT_CAPACITY;
    case arm32::Error::Mapping:
      return YUKIIHOOK_C_NO_TRAMPOLINE_MAPPING;
    case arm32::Error::Protect:
      return YUKIIHOOK_C_TRAMPOLINE_PROTECTION;
    case arm32::Error::PatchRejected:
      return YUKIIHOOK_C_PATCH_REJECTED;
    case arm32::Error::SymbolTooShort:
      return YUKIIHOOK_C_SYMBOL_TOO_SHORT;
    case arm32::Error::InteriorBranch:
      return YUKIIHOOK_C_INTERIOR_BRANCH_TARGET;
    case arm32::Error::ConcurrentUnsafe:
      return YUKIIHOOK_C_CONCURRENT_UNSAFE;
  }
  return YUKIIHOOK_C_INVALID_ARGUMENT;
}

[[nodiscard]] size_t absolute_jump_size(uintptr_t instruction_address, bool thumb) noexcept {
  return thumb && (instruction_address & 2U) != 0 ? 10U : 8U;
}

void emit_relative_jump(uint8_t* where, uintptr_t from, uintptr_t to, bool thumb) noexcept {
  if (!thumb) {
    uint32_t branch = 0;
    (void)arm32::detail::encode_a32_branch(static_cast<uint32_t>(from), static_cast<uint32_t>(to),
                                           0xeU, false, &branch);
    memcpy(where, &branch, sizeof(branch));
    return;
  }
  uint16_t hw1 = 0;
  uint16_t hw2 = 0;
  (void)arm32::detail::encode_t32_b_t4(static_cast<uint32_t>(from), static_cast<uint32_t>(to), &hw1,
                                       &hw2);
  const uint16_t branch[2] = {hw1, hw2};
  memcpy(where, branch, sizeof(branch));
}

size_t emit_absolute_jump(uint8_t* where, uintptr_t instruction_address, uintptr_t destination,
                          bool thumb) noexcept {
  if (thumb) {
    const bool needs_padding = (instruction_address & 2U) != 0;
    size_t offset = 0;
    if (needs_padding) {
      const uint16_t nop = 0xbf00U;
      memcpy(where, &nop, sizeof(nop));
      offset += sizeof(nop);
    }
    const uint16_t jump[2] = {0xf8dfU, 0xf000U};  // ldr.w pc, [pc, #0]
    memcpy(where + offset, jump, sizeof(jump));
    offset += sizeof(jump);
    const uint32_t address = static_cast<uint32_t>(destination);
    memcpy(where + offset, &address, sizeof(address));
    return offset + sizeof(address);
  }
  const uint32_t jump = 0xe51ff004U;  // ldr pc, [pc, #-4]
  memcpy(where, &jump, sizeof(jump));
  const uint32_t address = static_cast<uint32_t>(destination);
  memcpy(where + 4U, &address, sizeof(address));
  return 8U;
}

[[nodiscard]] TrampolineSlot alloc_arm32_near(uintptr_t target_address, const uint8_t* source,
                                              size_t available, size_t original_offset, bool thumb,
                                              arm32::Plan* plan, bool allow_mprotect_reuse,
                                              bool allow_elf_gaps, bool allow_dead_init_caves,
                                              bool allow_dl_iterate, pid_t tx_tid = 0) noexcept {
  const uintptr_t reach = thumb ? 0x00fffff0U : 0x01fffff0U;
  const size_t page_size = raw_sys::page_size();
  const uintptr_t min_addr = target_address > reach ? target_address - reach : page_size;
  const uintptr_t max_addr =
      target_address <= UINT32_MAX - reach ? target_address + reach : UINT32_MAX;
  bool have_winner = false;
  return trampoline_pool().alloc_near(
      min_addr, max_addr, target_address, PROT_READ | PROT_EXEC,
      [&](uintptr_t hint) -> bool {
        if (hint > UINT32_MAX - 512U) return false;
        const bool jump_ok = thumb ? arm32::t32_b_reachable(static_cast<uint32_t>(target_address),
                                                            static_cast<uint32_t>(hint))
                                   : arm32::a32_b_reachable(static_cast<uint32_t>(target_address),
                                                            static_cast<uint32_t>(hint));
        if (!jump_ok) return false;
        arm32::Plan cand{};
        const bool ok = arm32::plan(source, available, target_address, hint + original_offset,
                                    512U - original_offset, 4U, thumb, &cand) == arm32::Error::None;
        if (ok) {
          *plan = cand;
          have_winner = true;
        } else if (!have_winner) {
          *plan = cand;
        }
        return ok;
      },
      allow_mprotect_reuse, allow_elf_gaps, allow_dead_init_caves, allow_dl_iterate, tx_tid);
}

struct Arm32OwnedEntryIsland {
  IslandSlot regular;
  MiniIslandSlot mini;
  [[nodiscard]] explicit operator bool() const noexcept {
    return static_cast<bool>(regular) || static_cast<bool>(mini);
  }
  [[nodiscard]] void* get() const noexcept { return regular ? regular.get() : mini.get(); }
  [[nodiscard]] bool is_elf_gap() const noexcept {
    return regular ? regular.is_elf_gap() : mini.is_elf_gap();
  }
  [[nodiscard]] bool is_mini() const noexcept { return !regular && static_cast<bool>(mini); }
  [[nodiscard]] void* release(bool* pooled_out = nullptr, bool* mini_out = nullptr,
                              uint64_t* gen_out = nullptr) noexcept {
    if (regular) {
      if (mini_out != nullptr) *mini_out = false;
      return regular.release(pooled_out, gen_out);
    }
    if (mini_out != nullptr) *mini_out = static_cast<bool>(mini);
    return mini.release(pooled_out, gen_out);
  }
};

[[nodiscard]] Arm32OwnedEntryIsland alloc_arm32_entry_island(
    uintptr_t target_address, uintptr_t tramp_callable, bool thumb, bool allow_mprotect_reuse,
    bool allow_elf_gaps, bool allow_dead_init_caves, bool allow_dl_iterate,
    bool* indeterminate_out = nullptr, bool allow_mini_island = true, bool only_mini_island = false,
    pid_t tx_tid = 0, PoolCommitMode commit_mode = PoolCommitMode::kImmediate) noexcept {
  if (indeterminate_out != nullptr) *indeterminate_out = false;
  const uintptr_t reach = thumb ? 0x00fffff0U : 0x01fffff0U;
  const size_t page_size = raw_sys::page_size();
  const uintptr_t min_addr = target_address > reach ? target_address - reach : page_size;
  const uintptr_t max_addr =
      target_address <= UINT32_MAX - reach ? target_address + reach : UINT32_MAX;
  auto reach_accept = [&](uintptr_t hint) -> bool {
    if (hint > UINT32_MAX - 16U) return false;
    return thumb ? arm32::t32_b_reachable(static_cast<uint32_t>(target_address),
                                          static_cast<uint32_t>(hint))
                 : arm32::a32_b_reachable(static_cast<uint32_t>(target_address),
                                          static_cast<uint32_t>(hint));
  };
  Arm32OwnedEntryIsland out{};
  if (!only_mini_island) {
    IslandSlot slot = island_pool().alloc_near(
        min_addr, max_addr, target_address, PROT_READ | PROT_EXEC, reach_accept,
        allow_mprotect_reuse, allow_elf_gaps, allow_dead_init_caves, allow_dl_iterate, tx_tid);
    if (slot) {
      uint8_t buf[16]{};
      const size_t bytes = arm32::emit_entry_island(
          buf, sizeof(buf), reinterpret_cast<uintptr_t>(slot.get()), tramp_callable, thumb);
      bool commit_indeterminate = false;
      if (bytes != 0 &&
          island_pool().commit_slot(slot, buf, bytes, &commit_indeterminate, commit_mode)) {
        out.regular = std::move(slot);
        return out;
      }
      if (commit_indeterminate) {
        (void)slot.release();
        if (indeterminate_out != nullptr) *indeterminate_out = true;
        return {};
      }
    }
  }
  if (allow_mini_island && allow_elf_gaps) {
    MiniIslandSlot mslot = mini_island_pool().alloc_near(
        min_addr, max_addr, target_address, PROT_READ | PROT_EXEC,
        [&](uintptr_t hint) -> bool { return (hint & 3U) == 0U && reach_accept(hint); },
        allow_mprotect_reuse, true, allow_dead_init_caves, allow_dl_iterate, tx_tid);
    if (mslot) {
      uint8_t buf[8]{};
      const size_t bytes = arm32::emit_entry_island(
          buf, sizeof(buf), reinterpret_cast<uintptr_t>(mslot.get()), tramp_callable, thumb);
      bool commit_indeterminate = false;
      if (bytes == 0 ||
          !mini_island_pool().commit_slot(mslot, buf, bytes, &commit_indeterminate, commit_mode)) {
        if (commit_indeterminate) {
          (void)mslot.release();
          if (indeterminate_out != nullptr) *indeterminate_out = true;
        }
        return {};
      }
      out.mini = std::move(mslot);
      return out;
    }
  }
  return {};
}

#endif

#if YUKIIHOOK_ARCH_SUPPORTED
[[nodiscard]] size_t build_hook_pc_relocs(const yukiihook_c_hook& h, uintptr_t target_base,
                                          uintptr_t tramp_base,
                                          quiesce_detail::PcRelocEntry* out_relocs,
                                          size_t capacity) noexcept {
  if (out_relocs == nullptr || capacity == 0U || tramp_base == 0U || h.reloc_map_count == 0U) {
    return 0U;
  }
  const uintptr_t code_start = tramp_base + h.tramp_code_off;
#if defined(__arm__)
  const uintptr_t thumb_bit = h.thumb ? uintptr_t{1} : uintptr_t{0};
  const uint32_t rflags = h.thumb ? quiesce_detail::kRelocClearIt : 0U;
#elif defined(__aarch64__)
  const uintptr_t thumb_bit = 0U;
  const uint32_t rflags = quiesce_detail::kRelocClearBtype;
#else
  const uintptr_t thumb_bit = 0U;
  const uint32_t rflags = 0U;
#endif
  if (h.disallow_pc_migration) {
    if (h.reloc_src_off[0] == 0U) {
      out_relocs[0] = {target_base, (code_start + h.reloc_dst_off[0]) | thumb_bit, rflags};
      return 1U;
    }
    return 0U;
  }
  size_t count = 0U;
#if YUKIIHOOK_ARCH_X64 || YUKIIHOOK_ARCH_X86
  // A preserved ENDBR remains executable at the source entry. This self-map
  // still counts as a raw migration in the native publication ledger.
  if (h.reloc_src_off[0] != 0U) out_relocs[count++] = {target_base, target_base, 0U};
#endif
  for (uint8_t k = 0U; k < h.reloc_map_count && count < capacity; ++k) {
    if (h.reloc_src_off[k] < h.min_migratable_src_off) continue;
    out_relocs[count++] = {target_base + h.reloc_src_off[k],
                           (code_start + h.reloc_dst_off[k]) | thumb_bit, rflags};
  }
  return count;
}
#endif

[[nodiscard]] bool is_yukiihook_internal_code_range(uintptr_t addr, size_t len) noexcept {
  if (addr == 0U || len == 0U || addr > UINTPTR_MAX - len) return false;
  const uintptr_t end = addr + len;
  auto overlaps_sym_range = [addr, end](auto begin_fn, auto end_fn) noexcept {
    const uintptr_t b = reinterpret_cast<uintptr_t>(begin_fn);
    const uintptr_t e = reinterpret_cast<uintptr_t>(end_fn);
    return b != 0U && b < e && addr < e && end > b;
  };
  (void)overlaps_sym_range;
#if defined(__aarch64__) || defined(__arm__)
  const uintptr_t asm_begin =
      reinterpret_cast<uintptr_t>(&yukiihook_asm_dispatch_begin) & ~uintptr_t{1};
  const uintptr_t asm_end =
      reinterpret_cast<uintptr_t>(&yukiihook_asm_dispatch_end) & ~uintptr_t{1};
  if (asm_begin < asm_end && addr < asm_end && end > asm_begin) return true;
#elif defined(__linux__) && defined(__x86_64__)
  if (x64_carrier::contains_address_range(addr, len)) return true;
  if (overlaps_sym_range(&yukiihook_x64_entry_slots_base, &yukiihook_x64_entry_slots_end) ||
      overlaps_sym_range(&yukiihook_x64_call_slots_base, &yukiihook_x64_call_slots_end) ||
      overlaps_sym_range(&yukiihook_proxy_dispatch_x64, &yukiihook_proxy_dispatch_x64_end) ||
      overlaps_sym_range(&yukiihook_proxy_exit_x64, &yukiihook_proxy_exit_x64_end) ||
      overlaps_sym_range(&yukiihook_x64_unwind_landingpad, &yukiihook_x64_unwind_landingpad_end)) {
    return true;
  }
#if YUKIIHOOK_ENABLE_LISTENER
  if (overlaps_sym_range(&yukiihook_listener_dispatch_x64, &yukiihook_listener_dispatch_x64_end) ||
      overlaps_sym_range(&yukiihook_listener_exit_x64, &yukiihook_listener_exit_x64_end)) {
    return true;
  }
#endif
#if YUKIIHOOK_ENABLE_INSTRUMENT
  if (overlaps_sym_range(&yukiihook_instrument_dispatch_x64,
                         &yukiihook_instrument_dispatch_x64_end) ||
      overlaps_sym_range(&yukiihook_x64_instrument_transfer_stubs_begin,
                         &yukiihook_x64_instrument_transfer_stubs_end)) {
    return true;
  }
#endif
#elif defined(__linux__) && defined(__i386__)
  if (x64_carrier::contains_address_range(addr, len)) return true;
  if (overlaps_sym_range(&yukiihook_proxy_dispatch_x86, &yukiihook_proxy_dispatch_x86_end) ||
      overlaps_sym_range(&yukiihook_x86_push_thunk_caller, &yukiihook_x86_push_thunk_caller_end) ||
      overlaps_sym_range(&yukiihook_proxy_exit_x86, &yukiihook_proxy_exit_x86_end) ||
      overlaps_sym_range(&yukiihook_x86_unwind_slots_base, &yukiihook_x86_unwind_slots_end) ||
      overlaps_sym_range(&yukiihook_x86_unwind_landingpad, &yukiihook_x86_unwind_landingpad_end)) {
    return true;
  }
#if YUKIIHOOK_ENABLE_LISTENER
  if (overlaps_sym_range(&yukiihook_listener_dispatch_x86, &yukiihook_listener_dispatch_x86_end) ||
      overlaps_sym_range(&yukiihook_listener_exit_x86, &yukiihook_listener_exit_x86_end)) {
    return true;
  }
#endif
#if YUKIIHOOK_ENABLE_INSTRUMENT
  if (overlaps_sym_range(&yukiihook_instrument_dispatch_x86,
                         &yukiihook_instrument_dispatch_x86_end)) {
    return true;
  }
#endif
#endif
  return trampoline_pool().contains_address(addr, len) ||
         island_pool().contains_address(addr, len) ||
         mini_island_pool().contains_address(addr, len);
}

#if defined(__aarch64__) || defined(__arm__)
[[nodiscard]] int32_t stage_hook_in_transaction(
    yukiihook_c_hook* out, ProxyRecord* proxy_rec, void* proxy_stub, uint64_t proxy_stub_gen,
    bool proxy_stub_pooled, InstrumentRecord* inst_rec, uintptr_t orig_callable,
    uintptr_t write_addr, size_t write_off, size_t write_len, uintptr_t guard_start,
    uintptr_t guard_end, uintptr_t ret_guard_start, uintptr_t ret_guard_end,
    bool single_word_atomic, uint32_t selected_path, uintptr_t caller_pc,
    const ParsedOptions& parsed, void* prev_trampoline_slot, void* prev_entry_slot,
    void** out_original) noexcept {
  out->proxy_record = proxy_rec;
  out->proxy_stub = proxy_stub;
  out->proxy_stub_pool_gen = proxy_stub_gen;
  out->proxy_stub_pooled = proxy_stub_pooled;
  out->instrument_record = inst_rec;
  out->original = reinterpret_cast<void*>(orig_callable);
  out->active = false;
  out->restored = false;
  out->phase = HookPhase::Prepared;
  TxQueuedInstall qitem{};
  qitem.hook = out;
  qitem.write_addr = write_addr;
  qitem.write_off = write_off;
  qitem.write_len = write_len;
  qitem.guard_start = guard_start;
  qitem.guard_end = guard_end;
  qitem.ret_guard_start = ret_guard_start;
  qitem.ret_guard_end = ret_guard_end;
  qitem.single_word_atomic = single_word_atomic;
  qitem.selected_path = selected_path;
  qitem.caller_pc = caller_pc;
  append_tx_pre_slot(qitem, parsed.pre_publish_trampoline_slot, prev_trampoline_slot);
  append_tx_pre_slot(qitem, parsed.pre_publish_entry_slot, prev_entry_slot);
  if (!enqueue_tx_install(qitem)) {
    if (parsed.pre_publish_trampoline_slot != nullptr) {
      __atomic_store_n(parsed.pre_publish_trampoline_slot, prev_trampoline_slot, __ATOMIC_RELEASE);
    }
    if (parsed.pre_publish_entry_slot != nullptr) {
      __atomic_store_n(parsed.pre_publish_entry_slot, prev_entry_slot, __ATOMIC_RELEASE);
    }
    out->instrument_record = nullptr;
    detach_unmapped_direct(out);
    set_diag_result(parsed.diagnostics, YUKIIHOOK_C_OUT_OF_MEMORY,
                    YUKIIHOOK_C_STAGE_COMMIT_TRAMPOLINE, selected_path);
    return YUKIIHOOK_C_OUT_OF_MEMORY;
  }
  if (out_original != nullptr) {
    __atomic_store_n(out_original, out->original, __ATOMIC_RELEASE);
  }
  set_diag_result(parsed.diagnostics, YUKIIHOOK_C_SUCCESS, YUKIIHOOK_C_STAGE_NONE, selected_path);
  return YUKIIHOOK_C_SUCCESS;
}

[[nodiscard]] inline int32_t mark_commit_indeterminate(
    yukiihook_c_hook* out, uint32_t* target_ptr, bool thumb, const ParsedOptions& parsed,
    uint32_t selected_path = YUKIIHOOK_C_PATH_NONE) noexcept {
  out->target = target_ptr;
#if defined(__arm__)
  out->thumb = thumb;
#else
  (void)thumb;
#endif
  out->backend = parsed.backend;
  out->phase = HookPhase::Indeterminate;
  set_diag_result(parsed.diagnostics, YUKIIHOOK_C_INDETERMINATE,
                  YUKIIHOOK_C_STAGE_COMMIT_TRAMPOLINE, selected_path);
  return YUKIIHOOK_C_INDETERMINATE;
}

struct EntryProxyHolder {
  ProxyRecord* rec = nullptr;
  void* stub = nullptr;
  uint64_t stub_gen = 0U;
  bool stub_pooled = false;

  void reset() noexcept {
    if (stub != nullptr) {
      release_dispatch_stub_after_quiescence(stub, stub_pooled, stub_gen);
      stub = nullptr;
      stub_gen = 0U;
      stub_pooled = false;
    }
    proxy_release(rec);
    rec = nullptr;
  }

  [[nodiscard]] int32_t init(void* replacement, uintptr_t orig_callable, void* closure_user_data,
                             uintptr_t target_addr, uint64_t instance_token, bool is_variant_pcs,
                             bool has_closure, bool no_reentrant, bool need_exit,
                             bool allow_pool_reuse, PoolCommitMode pool_cmode, uint32_t* target_ptr,
                             bool thumb, const ParsedOptions& parsed, uint32_t selected_path,
                             yukiihook_c_hook* out, void** effective_out) noexcept {
    rec = arena::alloc_obj<ProxyRecord>();
    if (rec == nullptr) {
      set_diag_result(parsed.diagnostics, YUKIIHOOK_C_OUT_OF_MEMORY,
                      YUKIIHOOK_C_STAGE_ALLOC_TRAMPOLINE, selected_path);
      return YUKIIHOOK_C_OUT_OF_MEMORY;
    }
    rec->full_pcs = is_variant_pcs ? 1U : 0U;
    rec->target.store(replacement, std::memory_order_relaxed);
    rec->bypass_target.store(reinterpret_cast<void*>(orig_callable), std::memory_order_relaxed);
    rec->user_data = closure_user_data;
    rec->target_address = target_addr;
    rec->instance_token = instance_token;
    rec->has_closure = has_closure;
    rec->no_reentrant = no_reentrant;
    rec->need_exit = need_exit;
    rec->is_entry_hook = true;
    bool proxy_indeterminate = false;
    if (!alloc_proxy_stub(rec, &stub, &stub_pooled, allow_pool_reuse, &proxy_indeterminate, false,
                          &stub_gen, pool_cmode)) {
      reset();
      if (proxy_indeterminate) {
        return mark_commit_indeterminate(out, target_ptr, thumb, parsed, selected_path);
      }
      set_diag_result(parsed.diagnostics, YUKIIHOOK_C_NO_TRAMPOLINE_MAPPING,
                      YUKIIHOOK_C_STAGE_ALLOC_TRAMPOLINE, selected_path);
      return YUKIIHOOK_C_NO_TRAMPOLINE_MAPPING;
    }
    *effective_out = stub;
    return YUKIIHOOK_C_SUCCESS;
  }
};

template <typename ReleaseSlotsFn>
[[nodiscard]] int32_t commit_and_publish_direct_hook(
    yukiihook_c_hook* out, void* tramp_ptr, EntryProxyHolder& proxy, InstrumentRecord* inst_rec,
    uintptr_t orig_callable, uintptr_t target_addr, uintptr_t tramp_addr, uintptr_t write_addr,
    const uint8_t* exp_bytes, const uint8_t* rep_bytes, size_t write_len, size_t patch_size,
    size_t saved_bytes, size_t guard_span, bool single_word_atomic, bool thumb, uintptr_t trap_pc,
    uintptr_t deflector_key, uint64_t lease_token, uintptr_t ret_guard_start,
    uintptr_t ret_guard_end, uint32_t selected_path, uintptr_t caller_pc,
    const ParsedOptions& parsed, void* prev_trampoline_slot, void* prev_entry_slot,
    void** out_original, ReleaseSlotsFn&& release_slots) noexcept {
  out->trampoline = tramp_ptr;
  out->proxy_record = proxy.rec;
  out->proxy_stub = proxy.stub;
  out->proxy_stub_pool_gen = proxy.stub_gen;
  out->proxy_stub_pooled = proxy.stub_pooled;
  out->instrument_record = inst_rec;
  out->original = reinterpret_cast<void*>(orig_callable);
  std::atomic<bool>* const published_flag = target_registry_prepare_publish_owner(out);
  quiesce_detail::PcRelocEntry pc_relocs[64]{};
  const size_t pc_reloc_count = build_hook_pc_relocs(*out, target_addr, tramp_addr, pc_relocs, 64U);
  bool concurrent_rejected = false;
  bool sync_done = false;
  const bool cmodx_safe = is_cmodx_safe_patch(exp_bytes, rep_bytes, write_len, thumb);
  const uint8_t committed = patch_bytes_checked(
      parsed.backend, write_addr, exp_bytes, rep_bytes, write_len, single_word_atomic, target_addr,
      target_addr + guard_span, &concurrent_rejected, ret_guard_start, ret_guard_end, pc_relocs,
      pc_reloc_count, &out->sync_plan, SyncOperation::Publish, &sync_done, cmodx_safe,
      published_flag);
  scrub_pc_relocs(pc_relocs, 64U);
  if (committed == YUKIIHOOK_C_PATCH_RESULT_REJECTED) {
    out->trampoline = nullptr;
    out->proxy_record = nullptr;
    out->proxy_stub = nullptr;
    out->proxy_stub_pool_gen = 0U;
    out->proxy_stub_pooled = false;
    out->instrument_record = nullptr;
    out->original = nullptr;
    if (out->is_trap) {
      trap_dispatch::unregister_trap(trap_pc, out->trap_gen);
      out->is_trap = false;
      out->trap_gen = 0U;
    }
#if defined(__arm__)
    if (out->is_deflector) {
      arm32_deflector::release_route_immediate(deflector_key, out->deflector_gen);
      out->is_deflector = false;
      out->deflector_gen = 0ULL;
    }
    out->saved_size = 0;
#else
    (void)deflector_key;
#endif
    if (parsed.pre_publish_trampoline_slot != nullptr) {
      __atomic_store_n(parsed.pre_publish_trampoline_slot, prev_trampoline_slot, __ATOMIC_RELEASE);
    }
    if (parsed.pre_publish_entry_slot != nullptr) {
      __atomic_store_n(parsed.pre_publish_entry_slot, prev_entry_slot, __ATOMIC_RELEASE);
    }
    image_provider_detail::release_lease(lease_token);
    out->provider_lease_token = 0U;
    out->provider_instance_token = 0U;
    out->whole_func_guard_size = 0U;
    out->tramp_code_off = 0U;
    out->tramp_code_size = 0U;
    out->copied_size = 0U;
    out->tramp_cont_off = 0U;
    out->reloc_map_count = 0U;
    out->disallow_pc_migration = false;
    proxy.reset();
    target_registry_release_owner(out);
    out->phase = HookPhase::Released;
    out->patched_size = 0;
    out->target = nullptr;
    const int32_t rc =
        concurrent_rejected ? YUKIIHOOK_C_CONCURRENT_UNSAFE : YUKIIHOOK_C_PATCH_REJECTED;
    set_diag_result(parsed.diagnostics, rc, YUKIIHOOK_C_STAGE_PATCH_BYTES, selected_path);
    return rc;
  }

  release_slots();
  out->proxy_record = proxy.rec;
  out->proxy_stub = proxy.stub;
  out->proxy_stub_pool_gen = proxy.stub_gen;
  out->proxy_stub_pooled = proxy.stub_pooled;
  out->instrument_record = inst_rec;
  out->original = reinterpret_cast<void*>(orig_callable);
  out->active = true;
  out->restored = false;
  out->phase = HookPhase::PublishedPendingSync;
  target_registry_publish_owner(out);
  const bool kernel_icache_sync =
      (parsed.backend.capabilities & YUKIIHOOK_C_BACKEND_CAP_KERNEL_ICACHE_SYNC) != 0U &&
      out->sync_plan.backend == sync_detail::Backend::Native;
  if (committed == YUKIIHOOK_C_PATCH_RESULT_INDETERMINATE ||
      (!kernel_icache_sync && !sync_done &&
       synchronize_instruction_view(out->sync_plan, SyncOperation::Publish) !=
           SyncResult::Confirmed)) {
    out->phase = HookPhase::Indeterminate;
    set_diag_result(parsed.diagnostics, YUKIIHOOK_C_INDETERMINATE,
                    committed == YUKIIHOOK_C_PATCH_RESULT_INDETERMINATE
                        ? YUKIIHOOK_C_STAGE_PATCH_BYTES
                        : YUKIIHOOK_C_STAGE_SYNC_ICACHE,
                    selected_path);
    return YUKIIHOOK_C_INDETERMINATE;
  }
  out->phase = HookPhase::Installed;
  if (out->is_trap) {
    trap_dispatch::commit_trap(trap_pc, out->trap_gen);
  }
#if defined(__arm__)
  if (out->is_deflector) {
    arm32_deflector::commit_route(deflector_key, out->deflector_gen);
  }
#endif
  if (out_original != nullptr) {
    __atomic_store_n(out_original, out->original, __ATOMIC_RELEASE);
  }
  set_diag_result(parsed.diagnostics, YUKIIHOOK_C_SUCCESS, YUKIIHOOK_C_STAGE_NONE, selected_path);
  uint32_t orig_w[2] = {};
  memcpy(orig_w, out->saved, saved_bytes < 8U ? saved_bytes : 8U);
  recorder::record_event(inst_rec != nullptr ? YUKIIHOOK_C_REC_INSTRUMENT : YUKIIHOOK_C_REC_INSTALL,
                         YUKIIHOOK_C_SUCCESS, YUKIIHOOK_C_STAGE_NONE, selected_path,
                         static_cast<uint32_t>(patch_size), target_addr, tramp_addr, caller_pc,
                         orig_w, nullptr, nullptr);
  return YUKIIHOOK_C_SUCCESS;
}
#endif

int32_t install_direct_impl(void* target, void* replacement, bool has_closure,
                            void* closure_user_data,
#if YUKIIHOOK_ARCH_SUPPORTED
                            InstrumentRecord* inst_rec,
#else
                            void* inst_rec,
#endif
                            const yukiihook_c_install_options* options, yukiihook_c_hook* out,
                            void** out_original, uintptr_t caller_pc,
                            bool caller_holds_engine_lock) noexcept {
  yukiihook_c_install_options early_opts{};
  const bool preserve_orig_slot = out_original != nullptr &&
                                  copy_install_options_prefix(options, &early_opts) &&
                                  (out_original == early_opts.pre_publish_trampoline_slot ||
                                   out_original == early_opts.pre_publish_entry_slot);
  if (out_original != nullptr && !preserve_orig_slot) *out_original = nullptr;
  if (target == nullptr || (replacement == nullptr && inst_rec == nullptr) || out == nullptr) {
    record_early_diag(options, YUKIIHOOK_C_NULL_POINTER, YUKIIHOOK_C_STAGE_VALIDATE);
    return YUKIIHOOK_C_NULL_POINTER;
  }
  if (out->active || out->phase != HookPhase::Released) {
    record_early_diag(options, YUKIIHOOK_C_ALREADY_HOOKED, YUKIIHOOK_C_STAGE_VALIDATE);
    return YUKIIHOOK_C_ALREADY_HOOKED;
  }
  out->bypassed_on_foreign_overwrite = false;
  out->disallow_pc_migration = false;
  out->is_trap = false;
  out->trap_gen = 0U;
  out->restored = false;
  out->abandoned_in_tx = false;
#if defined(__arm__)
  out->is_deflector = false;
  out->deflector_gen = 0U;
#endif

  ParsedOptions parsed{};
  const int32_t opt_rc = parse_install_options(options, &parsed);
  if (opt_rc != YUKIIHOOK_C_SUCCESS) return opt_rc;
  if (parsed.chain_append || (inst_rec == nullptr && parsed.instrument_no_simd)) {
    set_diag_result(parsed.diagnostics, YUKIIHOOK_C_INVALID_ARGUMENT, YUKIIHOOK_C_STAGE_VALIDATE);
    return YUKIIHOOK_C_INVALID_ARGUMENT;
  }
  target = reinterpret_cast<void*>(strip_pac_insn_ptr(reinterpret_cast<uintptr_t>(target)));
  if (replacement != nullptr) {
    replacement =
        reinterpret_cast<void*>(strip_pac_insn_ptr(reinterpret_cast<uintptr_t>(replacement)));
  }
  const bool trap_allowed =
      parsed.force_trap || parsed.allow_trap || trap_dispatch::get_global_fallback();
#if defined(__arm__)
  // When FOLLOW_THUNK is enabled, defer the 2B vs 4B Thumb check until after resolve_target_thunk
  // because an A32 PLT/veneer stub can resolve to a Thumb target.
  const size_t min_allowed_patch =
      (trap_allowed && (parsed.follow_thunk || (reinterpret_cast<uintptr_t>(target) & 1U) != 0U))
          ? 2U
          : 4U;
#elif YUKIIHOOK_ARCH_X64 || YUKIIHOOK_ARCH_X86
  (void)caller_holds_engine_lock;
  const bool short_allowed =
      inst_rec == nullptr && (parsed.allow_elf_gaps || parsed.allow_dead_init_caves);
  const size_t min_allowed_patch = trap_allowed || short_allowed ? 2U : 5U;
  const uintptr_t raw_target_addr = reinterpret_cast<uintptr_t>(target);
  if (raw_target_addr != 0U && is_yukiihook_internal_code_range(raw_target_addr, 1U)) {
    set_diag_result(parsed.diagnostics, YUKIIHOOK_C_INVALID_ARGUMENT, YUKIIHOOK_C_STAGE_VALIDATE);
    return YUKIIHOOK_C_INVALID_ARGUMENT;
  }
  if (parsed.follow_thunk) target = resolve_target_thunk(target, parsed.penetrate_foreign_stub);
  const uintptr_t resolved_target_addr = reinterpret_cast<uintptr_t>(target);
  if (resolved_target_addr != 0U && is_yukiihook_internal_code_range(resolved_target_addr, 1U)) {
    if (parsed.diagnostics != nullptr) parsed.diagnostics->resolved_target = target;
    set_diag_result(parsed.diagnostics, YUKIIHOOK_C_INVALID_ARGUMENT, YUKIIHOOK_C_STAGE_VALIDATE);
    return YUKIIHOOK_C_INVALID_ARGUMENT;
  }
#else
  (void)trap_allowed;
  (void)caller_holds_engine_lock;
  const size_t min_allowed_patch = 4U;
#endif
  if (parsed.max_patch_size < min_allowed_patch) {
    set_diag_result(parsed.diagnostics, YUKIIHOOK_C_INVALID_ARGUMENT, YUKIIHOOK_C_STAGE_VALIDATE);
    return YUKIIHOOK_C_INVALID_ARGUMENT;
  }

#if defined(__aarch64__)
  ensure_a64_vec_caps_initialized();
  const bool explicit_exit_proxy =
      inst_rec == nullptr && (parsed.safe_reclaim_proxy || parsed.no_reentrant);
  bool need_exit_proxy = explicit_exit_proxy || (inst_rec == nullptr && has_closure);
  bool need_proxy = need_exit_proxy || (inst_rec == nullptr && has_closure);
  uintptr_t target_addr = reinterpret_cast<uintptr_t>(target);
  if ((target_addr & 3U) != 0 || !page_range_executable(target_addr, 4U) ||
      is_yukiihook_internal_code_range(target_addr, 4U)) {
    set_diag_result(parsed.diagnostics, YUKIIHOOK_C_INVALID_ARGUMENT, YUKIIHOOK_C_STAGE_VALIDATE);
    return YUKIIHOOK_C_INVALID_ARGUMENT;
  }

  const size_t page_size = raw_sys::page_size();
  if (parsed.follow_thunk) {
    target = resolve_target_thunk(target, parsed.penetrate_foreign_stub);
    target_addr = reinterpret_cast<uintptr_t>(target);
    if ((target_addr & 3U) != 0 || !page_range_executable(target_addr, 4U) ||
        is_yukiihook_internal_code_range(target_addr, 4U)) {
      set_diag_result(parsed.diagnostics, YUKIIHOOK_C_INVALID_ARGUMENT, YUKIIHOOK_C_STAGE_VALIDATE);
      return YUKIIHOOK_C_INVALID_ARGUMENT;
    }
  }
  if (parsed.diagnostics != nullptr) parsed.diagnostics->resolved_target = target;
  if (inst_rec != nullptr) {
    inst_rec->address = target_addr;
    inst_rec->no_simd = parsed.instrument_no_simd ? 1U : 0U;
    inst_rec->no_reentrant = parsed.no_reentrant;
  }

  auto* t = reinterpret_cast<uint32_t*>(target);
  const size_t co_off = inst_rec != nullptr ? kArm64InstrumentStubSize : kArm64EntryStubSize;

  TargetBounds bounds{};
  query_target_bounds(target_addr, &bounds);
  if (parsed.diagnostics != nullptr)
    parsed.diagnostics->symbol_bound = bounds.have_symbol_size ? bounds.symbol_size : 0U;
  if (inst_rec != nullptr) {
    inst_rec->instance_token = bounds.provider_instance_token;
    inst_rec->is_func_entry =
        (!bounds.have_symbol_start || target_addr <= (bounds.symbol_start & ~uintptr_t{3}));
  }
  if (bounds.is_special_mapping && parsed.backend.kind == YUKIIHOOK_C_BACKEND_USERSPACE) {
    set_diag_result(parsed.diagnostics, YUKIIHOOK_C_PERMISSION_DENIED, YUKIIHOOK_C_STAGE_VALIDATE);
    return YUKIIHOOK_C_PERMISSION_DENIED;
  }

  const size_t page_rem = page_size - (target_addr % page_size);
  const bool two_pages_exec = page_rem < 4096U && page_range_executable(target_addr, 4096U);
  const size_t vma_span =
      bounds.have_vma ? bounds.vma_remaining : (two_pages_exec ? page_rem + page_size : page_rem);
  uint8_t code_buf[4096]{};
  size_t code_avail = vma_span < sizeof(code_buf) ? vma_span : sizeof(code_buf);
  if (code_avail < 4U || !read_executable_bytes(target_addr, code_buf, code_avail)) {
    code_avail = page_rem < sizeof(code_buf) ? page_rem : sizeof(code_buf);
    if (code_avail < 4U || !read_executable_bytes(target_addr, code_buf, code_avail)) {
      set_diag_result(parsed.diagnostics, YUKIIHOOK_C_PERMISSION_DENIED, YUKIIHOOK_C_STAGE_ANALYZE);
      return YUKIIHOOK_C_PERMISSION_DENIED;
    }
  }
  const uint8_t* target_bytes = code_buf;
  size_t scan_bytes = (bounds.have_symbol_size && bounds.symbol_size < code_avail)
                          ? bounds.symbol_size
                          : code_avail;

  uint32_t first_word = 0;
  memcpy(&first_word, target_bytes, sizeof(first_word));
  const bool need_landing = a64::needs_entry_landing(first_word);
  const size_t near_count = need_landing ? 2U : 1U;

  size_t effective_max_patch = parsed.max_patch_size;
  if (bounds.have_vma && bounds.vma_remaining < effective_max_patch)
    effective_max_patch = bounds.vma_remaining;
  if (bounds.have_symbol_size && bounds.symbol_size < effective_max_patch)
    effective_max_patch = bounds.symbol_size;
  if (!bounds.have_exact_symbol_size) {
    const size_t inferred_bound =
        a64::infer_unbounded_code_limit(target_bytes, scan_bytes, target_addr, effective_max_patch);
    if (inferred_bound < effective_max_patch) effective_max_patch = inferred_bound;
    if (inferred_bound < scan_bytes) scan_bytes = inferred_bound;
  }

  if (effective_max_patch < 4U) {
    set_diag_result(parsed.diagnostics, YUKIIHOOK_C_SYMBOL_TOO_SHORT, YUKIIHOOK_C_STAGE_BOUNDS);
    return YUKIIHOOK_C_SYMBOL_TOO_SHORT;
  }

  const bool single_thread = !current_thread_in_transaction() && single_threaded_process();
  const bool allow_dl_iterate =
      !caller_holds_engine_lock && !symbol_monitor_active_on_current_thread();
  const bool allow_dead_init = parsed.allow_dead_init_caves && allow_dl_iterate;
  const int tramp_prot = trampoline_protection();
  const bool bti_guarded = target_page_is_bti_guarded(target_addr);
  const bool gcs_on = process_gcs_enabled();
  const bool cpu_pauth_lr = process_pauth_lr_enabled();
  uint8_t lr_thunk_reg = 0xffU;
  uintptr_t lr_thunk_callee = 0U;
  bool is_caller_lr_thunk = inst_rec == nullptr &&
                            a64::detect_caller_lr_thunk(target_bytes, scan_bytes, &lr_thunk_reg,
                                                        target_addr, &lr_thunk_callee) &&
                            lr_thunk_callee != 0U && lr_thunk_reg < 8U;
  if (is_caller_lr_thunk) {
    need_exit_proxy = true;
    need_proxy = true;
  }
  constexpr uintptr_t kReach = 0x7800000;
  const uintptr_t min_near = target_addr > kReach ? target_addr - kReach : page_size;
  const uintptr_t max_near =
      target_addr <= UINTPTR_MAX - kReach ? target_addr + kReach : UINTPTR_MAX;
  const uintptr_t entry_branch_pc = target_addr + (near_count == 1U ? 0U : 4U);

  a64::Plan plan{};
  a64::WholeFuncPlan whole_plan{};
  bool use_whole_func = false;
  TrampolineSlot tramp_slot;
  MiniIslandSlot compact_entry_island;
  IslandSlot island_slots[a64::kMaxStolen + 1U];
  uint8_t island_count = 0;
  size_t covered_count = near_count;
  uintptr_t entry_branch_target = 0;
  enum class EntryKind : uint8_t {
    kBranch,
    kAdrp12,
    kFarAbs,
    kTrap
  } entry_kind = EntryKind::kBranch;
  uint8_t adrp_scratch = 16U;
  uint32_t selected_path = YUKIIHOOK_C_PATH_NONE;
  a64::Error last_error = a64::Error::Mapping;
  uint32_t last_stage = YUKIIHOOK_C_STAGE_ALLOC_TRAMPOLINE;

  const bool preserve_scratch = inst_rec != nullptr || bounds.is_variant_pcs;
  const bool allow_ret_kill_temps = !bounds.is_variant_pcs && inst_rec == nullptr;
  struct BtiTargetMemo {
    struct Entry {
      uintptr_t addr;
      uint32_t first_insn;
      bool guarded;
      bool readable;
    };
    Entry entries[16]{};
    size_t count = 0U;

    const Entry& lookup(uintptr_t raw_addr) noexcept {
      const uintptr_t aligned = raw_addr & ~uintptr_t{3};
      for (size_t i = 0U; i < count; ++i) {
        if (entries[i].addr == aligned) return entries[i];
      }
      Entry e{aligned, 0U, target_page_is_bti_guarded(aligned), false};
      if (e.guarded) {
        e.readable = read_executable_bytes(aligned, &e.first_insn, sizeof(e.first_insn));
      }
      if (count < 16U) {
        entries[count++] = e;
        return entries[count - 1U];
      }
      entries[15] = e;
      return entries[15];
    }
  } bti_memo{};
  auto a64_far_call_bti_ok = +[](uintptr_t callee, void* raw_memo) noexcept -> bool {
    const auto& e = static_cast<BtiTargetMemo*>(raw_memo)->lookup(callee);
    if (!e.guarded) return true;
    if (!e.readable) return false;
    return e.first_insn == 0xd503245fU || e.first_insn == 0xd50324dfU ||
           a64::is_implicit_bti_pac(e.first_insn);
  };
  auto a64_far_branch_bti_ok =
      +[](uintptr_t br_target, uint8_t scratch, void* raw_memo) noexcept -> bool {
    if (raw_memo == nullptr) return false;
    const auto& e = static_cast<BtiTargetMemo*>(raw_memo)->lookup(br_target);
    if (!e.guarded) return true;
    if (!e.readable) return false;
    if (scratch == 16U || scratch == 17U) {
      return a64::is_bti_landing(e.first_insn) || a64::is_implicit_bti_pac(e.first_insn);
    }
    return e.first_insn == 0xd503249fU || e.first_insn == 0xd50324dfU;
  };

  const bool is_interior_symbol_offset =
      bounds.have_symbol_start && bounds.symbol_start < target_addr;
  auto fallback_veneer_scratch = [&](bool allow_variant_pcs) noexcept -> uint8_t {
    if (is_interior_symbol_offset || (!allow_variant_pcs && bounds.is_variant_pcs)) return 31U;
    if (!a64::may_read_gpr_before_kill(target_bytes, scan_bytes, target_addr, 16U)) return 16U;
    if (!a64::may_read_gpr_before_kill(target_bytes, scan_bytes, target_addr, 17U)) return 17U;
    return 31U;
  };
  auto select_entry_scratch = [&](bool check_bti, uintptr_t bti_target) noexcept -> uint8_t {
    uint8_t s = a64::find_dead_scratch_reg(target_bytes, scan_bytes, target_addr, 0x0000fe00U,
                                           allow_ret_kill_temps);
    if (s < 31U && (!check_bti || a64_far_branch_bti_ok(bti_target, s, &bti_memo))) {
      return s;
    }
    s = a64::find_dead_scratch_reg(target_bytes, scan_bytes, target_addr, 0x00030000U,
                                   allow_ret_kill_temps);
    if (s < 31U) return s;
    return fallback_veneer_scratch(true);
  };
  const uint8_t island_entry_scratch = select_entry_scratch(false, 0U);

  bool can_run_standard = !parsed.force_trap;
  bool can_run_near = can_run_standard;
  const bool try_relative_paths = parsed.prefer_relative || (bti_guarded && gcs_on);
  bool needs_whole_func_pauth_lr = false;
  bool needs_whole_func_exclusive = false;
  if (can_run_standard) {
    if (effective_max_patch < near_count * 4U) {
      last_error = a64::Error::SymbolTooShort;
      last_stage = YUKIIHOOK_C_STAGE_BOUNDS;
      can_run_standard = false;
      can_run_near = false;
    } else if (!page_range_executable(target_addr, near_count * 4U) ||
               code_avail < near_count * 4U) {
      last_error = a64::Error::Capacity;
      last_stage = YUKIIHOOK_C_STAGE_BOUNDS;
      can_run_standard = false;
      can_run_near = false;
    } else {
      const a64::Error analyzed_near =
          a64::analyze(target_bytes, scan_bytes, target_addr, near_count, &plan, cpu_pauth_lr);
      if (analyzed_near != a64::Error::None) {
        if (plan.requires_whole_func_pauth_lr) needs_whole_func_pauth_lr = true;
        if (plan.requires_whole_func_exclusive) needs_whole_func_exclusive = true;
        last_error = analyzed_near;
        last_stage = YUKIIHOOK_C_STAGE_ANALYZE;
        can_run_standard = false;
        can_run_near = false;
      } else if (a64::has_interior_branch(target_bytes, scan_bytes, target_addr, near_count * 4U)) {
        last_error = a64::Error::InteriorBranch;
        last_stage = YUKIIHOOK_C_STAGE_INTERIOR_BRANCH;
        can_run_near = false;
      }
    }
  }

  const bool in_tx = current_thread_in_transaction();
  const pid_t tx_tid = in_tx ? raw_sys::sys_gettid() : 0;
  const PoolCommitMode pool_cmode = in_tx ? PoolCommitMode::kDeferToTx : PoolCommitMode::kImmediate;
  const bool allow_pool_reuse = true;

  // Path A: Near pooled trampoline without islands (only Attempted when prefer_relative is set).
  if (can_run_near && try_relative_paths) {
    const a64::EmitPolicy near_policy{false,   true,    preserve_scratch, false,       nullptr,
                                      nullptr, nullptr, nullptr,          cpu_pauth_lr};
    bool have_winner = false;
    tramp_slot = trampoline_pool().alloc_near(
        min_near, max_near, target_addr, tramp_prot,
        [&](uintptr_t hint) -> bool {
          if (a64::branch(entry_branch_pc, hint) == 0) return false;
          a64::Plan cand{};
          const bool ok =
              a64::plan(target_bytes, scan_bytes, target_addr, hint + co_off + 4U,
                        512U - co_off - 4U, near_count, near_policy, &cand) == a64::Error::None;
          if (ok) {
            plan = cand;
            have_winner = true;
          } else if (!have_winner) {
            plan = cand;
          }
          return ok;
        },
        allow_pool_reuse, parsed.allow_elf_gaps, allow_dead_init, allow_dl_iterate, tx_tid);
    if (tramp_slot) {
      entry_branch_target = reinterpret_cast<uintptr_t>(tramp_slot.get());
      selected_path =
          tramp_slot.is_elf_gap() ? YUKIIHOOK_C_PATH_A64_ELF_GAP : YUKIIHOOK_C_PATH_A64_NEAR;
    }
  }

  // Path B: Near pooled trampoline + per-branch BTI-safe Rewrite Islands.
  if (!tramp_slot && can_run_near && try_relative_paths) {
    const uintptr_t resume_addr = target_addr + (near_count * 4U);
    TrampolineSlot cand = trampoline_pool().alloc_near(
        min_near, max_near, target_addr, tramp_prot,
        [&](uintptr_t hint) -> bool {
          return a64::branch(entry_branch_pc, hint) != 0 &&
                 (!plan.needs_continuation || a64::branch(hint + 480U, resume_addr) != 0);
        },
        allow_pool_reuse, parsed.allow_elf_gaps, allow_dead_init, allow_dl_iterate, tx_tid);
    if (cand) {
      const uintptr_t tramp_base = reinterpret_cast<uintptr_t>(cand.get());
      a64::RewriteIslands islands{};
      IslandSlot branch_slots[a64::kMaxStolen + 1U];
      uint8_t branch_count = 0;
      a64::Plan check_plan = plan;
      check_plan.preserve_scratch = preserve_scratch;
      for (size_t i = 0; i != check_plan.count; ++i) {
        auto& insn = check_plan.instructions[i];
        if (a64::is_direct_branch(insn.kind) && insn.target >= target_addr &&
            insn.target < resume_addr)
          insn.kind = a64::Kind::Copy;
      }
      bool island_indeterminate = false;
      if (populate_branch_islands(check_plan, tramp_base + co_off + 4U, tramp_prot,
                                  allow_pool_reuse, parsed.allow_elf_gaps, allow_dead_init,
                                  allow_dl_iterate, preserve_scratch, branch_slots, &branch_count,
                                  a64::kMaxStolen, &islands, &island_indeterminate, tx_tid,
                                  pool_cmode) &&
          a64::plan(target_bytes, scan_bytes, target_addr, tramp_base + co_off + 4U,
                    512U - co_off - 4U, near_count,
                    a64::EmitPolicy{false, true, preserve_scratch, false, nullptr, nullptr, nullptr,
                                    nullptr, cpu_pauth_lr},
                    islands, &plan) == a64::Error::None) {
        const bool used_gap = cand.is_elf_gap();
        tramp_slot = std::move(cand);
        for (uint8_t k = 0; k != branch_count; ++k) island_slots[k] = std::move(branch_slots[k]);
        island_count = branch_count;
        entry_branch_target = tramp_base;
        selected_path = used_gap ? YUKIIHOOK_C_PATH_A64_ELF_GAP : YUKIIHOOK_C_PATH_A64_NEAR_ISLAND;
      } else if (island_indeterminate) {
        return mark_commit_indeterminate(out, t, false, parsed);
      } else {
        last_error = plan.error != a64::Error::None ? plan.error : a64::Error::Unreachable;
      }
    }
  }

  // Path C: Near 64B Entry+Resume Island + Far Pooled Trampoline (BTI/GCS safe).
  if (!tramp_slot && can_run_near && try_relative_paths) {
    TrampolineSlot far_tramp = trampoline_pool().alloc_any(
        tramp_prot, [](uintptr_t) { return true; }, allow_pool_reuse, tx_tid);
    if (far_tramp) {
      const uintptr_t tramp_base = reinterpret_cast<uintptr_t>(far_tramp.get());
      const uintptr_t resume_addr = target_addr + (near_count * 4U);
      a64::Plan check_plan = plan;
      check_plan.preserve_scratch = preserve_scratch;
      for (size_t i = 0; i != check_plan.count; ++i) {
        auto& insn = check_plan.instructions[i];
        if (a64::is_direct_branch(insn.kind) && insn.target >= target_addr &&
            insn.target < resume_addr)
          insn.kind = a64::Kind::Copy;
      }
      const uint8_t cont_scratch =
          preserve_scratch ? 31U
                           : a64::detail::select_far_scratch(check_plan, check_plan.count, false);
      const bool resume_save = cont_scratch == 31U;
      bool compact_island_ready = false;
      if (!plan.needs_continuation && inst_rec == nullptr && island_entry_scratch < 31U) {
        MiniIslandSlot mini_isl = mini_island_pool().alloc_near(
            min_near, max_near, target_addr, tramp_prot,
            [&](uintptr_t hint) -> bool { return a64::branch(entry_branch_pc, hint) != 0; },
            allow_pool_reuse, parsed.allow_elf_gaps, allow_dead_init, allow_dl_iterate, tx_tid);
        if (mini_isl) {
          const bool used_gap = mini_isl.is_elf_gap();
          const uintptr_t entry_island_addr = reinterpret_cast<uintptr_t>(mini_isl.get());
          uint8_t mbuf[24]{};
          const size_t mbytes = a64::emit_compact_entry_island(mbuf, sizeof(mbuf), tramp_base,
                                                               bti_guarded, island_entry_scratch);
          bool entry_indeterminate = false;
          if (mbytes != 0U && mini_island_pool().commit_slot(mini_isl, mbuf, mbytes,
                                                             &entry_indeterminate, pool_cmode)) {
            a64::RewriteIslands islands{};
            IslandSlot branch_slots[a64::kMaxStolen + 1U];
            uint8_t branch_count = 0;
            bool branch_indeterminate = false;
            if (populate_branch_islands(check_plan, tramp_base + co_off + 4U, tramp_prot,
                                        allow_pool_reuse, parsed.allow_elf_gaps, allow_dead_init,
                                        allow_dl_iterate, preserve_scratch, branch_slots,
                                        &branch_count, a64::kMaxStolen, &islands,
                                        &branch_indeterminate, tx_tid, pool_cmode) &&
                a64::plan(target_bytes, scan_bytes, target_addr, tramp_base + co_off + 4U,
                          512U - co_off - 4U, near_count,
                          a64::EmitPolicy{false, true, preserve_scratch, false, nullptr, nullptr,
                                          nullptr, nullptr, cpu_pauth_lr},
                          islands, &plan) == a64::Error::None) {
              compact_entry_island = std::move(mini_isl);
              for (uint8_t k = 0; k != branch_count; ++k)
                island_slots[k] = std::move(branch_slots[k]);
              island_count = branch_count;
              entry_branch_target = entry_island_addr;
              selected_path =
                  used_gap ? YUKIIHOOK_C_PATH_A64_ELF_GAP : YUKIIHOOK_C_PATH_A64_FAR_ISLAND;
              compact_island_ready = true;
            } else if (branch_indeterminate) {
              return mark_commit_indeterminate(out, t, false, parsed);
            }
          } else if (entry_indeterminate) {
            (void)mini_isl.release();
            return mark_commit_indeterminate(out, t, false, parsed);
          }
        }
      }
      if (!compact_island_ready && (inst_rec != nullptr || island_entry_scratch < 31U)) {
        const size_t entry_isl_size = (inst_rec != nullptr) ? 36U : 24U;
        IslandSlot entry_island = island_pool().alloc_near(
            min_near, max_near, target_addr, tramp_prot,
            [&](uintptr_t hint) -> bool {
              if (a64::branch(entry_branch_pc, hint) == 0) return false;
              return !plan.needs_continuation ||
                     a64::branch(hint + entry_isl_size + (resume_save ? 8U : 4U), resume_addr) != 0;
            },
            allow_pool_reuse, parsed.allow_elf_gaps, allow_dead_init, allow_dl_iterate, tx_tid);
        if (entry_island) {
          const bool used_gap = entry_island.is_elf_gap();
          const uintptr_t entry_island_addr = reinterpret_cast<uintptr_t>(entry_island.get());
          uint8_t ibuf[48]{};
          size_t ibytes =
              (inst_rec != nullptr)
                  ? a64::emit_instrument_entry_island(ibuf, sizeof(ibuf), tramp_base + 16U)
                  : a64::emit_entry_island(ibuf, sizeof(ibuf), tramp_base, island_entry_scratch);
          uintptr_t resume_island_addr = 0;
          if (plan.needs_continuation) {
            const size_t rbytes = a64::emit_branch_island(ibuf + ibytes, sizeof(ibuf) - ibytes,
                                                          entry_island_addr + ibytes, resume_addr,
                                                          false, resume_save);
            if (rbytes != 0) {
              resume_island_addr = entry_island_addr + ibytes;
              ibytes += rbytes;
            } else {
              ibytes = 0;
            }
          }
          bool entry_indeterminate = false;
          if (ibytes != 0 && island_pool().commit_slot(entry_island, ibuf, ibytes,
                                                       &entry_indeterminate, pool_cmode)) {
            a64::RewriteIslands islands{};
            islands.resume = resume_island_addr;
            islands.resume_save_scratch = resume_save;
            IslandSlot branch_slots[a64::kMaxStolen + 1U];
            uint8_t branch_count = 0;
            bool branch_indeterminate = false;
            if (populate_branch_islands(check_plan, tramp_base + co_off + 4U, tramp_prot,
                                        allow_pool_reuse, parsed.allow_elf_gaps, allow_dead_init,
                                        allow_dl_iterate, preserve_scratch, branch_slots,
                                        &branch_count, a64::kMaxStolen, &islands,
                                        &branch_indeterminate, tx_tid, pool_cmode) &&
                a64::plan(target_bytes, scan_bytes, target_addr, tramp_base + co_off + 4U,
                          512U - co_off - 4U, near_count,
                          a64::EmitPolicy{false, true, preserve_scratch, false, nullptr, nullptr,
                                          nullptr, nullptr, cpu_pauth_lr},
                          islands, &plan) == a64::Error::None) {
              island_slots[0] = std::move(entry_island);
              for (uint8_t k = 0; k != branch_count; ++k)
                island_slots[1U + k] = std::move(branch_slots[k]);
              island_count = static_cast<uint8_t>(1U + branch_count);
              entry_branch_target = entry_island_addr;
              selected_path =
                  used_gap ? YUKIIHOOK_C_PATH_A64_ELF_GAP : YUKIIHOOK_C_PATH_A64_FAR_ISLAND;
              compact_island_ready = true;
            } else if (branch_indeterminate) {
              return mark_commit_indeterminate(out, t, false, parsed);
            }
          } else if (entry_indeterminate) {
            (void)entry_island.release();
            return mark_commit_indeterminate(out, t, false, parsed);
          }
        }
      }
      if (compact_island_ready) tramp_slot = std::move(far_tramp);
    }
  }

  // Path C2: 12B/16B ADRP + ADD + BR (+/-4 GiB window, supports BTI via RET continuation when
  // !GCS).
  if (!tramp_slot && can_run_standard && inst_rec == nullptr && (!bti_guarded || !gcs_on)) {
    const size_t adrp_count = need_landing ? 4U : 3U;
    uint8_t scratch = a64::find_dead_scratch_reg(target_bytes, scan_bytes, target_addr, 0x0003fe00U,
                                                 allow_ret_kill_temps);
    if (scratch == 31U) {
      scratch = fallback_veneer_scratch(false);
    }
    if (scratch < 31U) {
      if (adrp_count * 4U > effective_max_patch) {
        last_error = a64::Error::SymbolTooShort;
      } else if (!page_range_executable(target_addr, adrp_count * 4U)) {
        last_error = a64::Error::Capacity;
      } else if (a64::has_interior_branch(target_bytes, scan_bytes, target_addr, adrp_count * 4U)) {
        last_error = a64::Error::InteriorBranch;
      } else {
        const a64::EmitPolicy adrp_policy{
            true,      bti_guarded,           preserve_scratch, !gcs_on,     a64_far_call_bti_ok,
            &bti_memo, a64_far_branch_bti_ok, &bti_memo,        cpu_pauth_lr};
        const a64::Error analyzed_adrp =
            a64::analyze(target_bytes, scan_bytes, target_addr, adrp_count, &plan, cpu_pauth_lr);
        if (analyzed_adrp == a64::Error::None) {
          constexpr uintptr_t kReach4G = 0xf0000000ULL;
          const uintptr_t min_4g = target_addr > kReach4G ? target_addr - kReach4G : page_size;
          const uintptr_t max_4g =
              target_addr <= UINTPTR_MAX - kReach4G ? target_addr + kReach4G : UINTPTR_MAX;
          const uintptr_t adrp_pc = target_addr + (need_landing ? 4U : 0U);
          bool have_winner = false;
          tramp_slot = trampoline_pool().alloc_near(
              min_4g, max_4g, target_addr, tramp_prot,
              [&](uintptr_t hint) -> bool {
                int64_t delta = 0;
                if (!a64::adrp_immediate(adrp_pc, hint, &delta)) return false;
                a64::Plan cand{};
                const bool ok = a64::plan(target_bytes, scan_bytes, target_addr, hint + co_off + 4U,
                                          512U - co_off - 4U, adrp_count, adrp_policy,
                                          &cand) == a64::Error::None;
                if (ok) {
                  plan = cand;
                  have_winner = true;
                } else if (!have_winner) {
                  plan = cand;
                }
                return ok;
              },
              allow_pool_reuse, false, false, allow_dl_iterate, tx_tid);
          if (tramp_slot) {
            covered_count = adrp_count;
            entry_kind = EntryKind::kAdrp12;
            adrp_scratch = scratch;
            entry_branch_target = reinterpret_cast<uintptr_t>(tramp_slot.get());
            selected_path = YUKIIHOOK_C_PATH_A64_ADRP_12;
          }
        } else {
          if (plan.requires_whole_func_pauth_lr) needs_whole_func_pauth_lr = true;
          if (plan.requires_whole_func_exclusive) needs_whole_func_exclusive = true;
          last_error = analyzed_adrp;
        }
      }
    }
  }

  // Path D: 16B/20B absolute entry fallback (supports BTI via RET continuation when !GCS).
  if (!tramp_slot && can_run_standard && inst_rec == nullptr && (!bti_guarded || !gcs_on)) {
    const size_t far_count = need_landing ? 5U : 4U;
    uint8_t far_scratch = a64::find_dead_scratch_reg(target_bytes, scan_bytes, target_addr,
                                                     0x0003fe00U, allow_ret_kill_temps);
    if (far_scratch == 31U) {
      far_scratch = fallback_veneer_scratch(false);
    }
    if (far_scratch >= 31U) {
      last_error = a64::Error::Unreachable;
    } else if (far_count * 4U > effective_max_patch) {
      last_error = a64::Error::SymbolTooShort;
    } else if (!page_range_executable(target_addr, far_count * 4U)) {
      last_error = a64::Error::Capacity;
    } else if (a64::has_interior_branch(target_bytes, scan_bytes, target_addr, far_count * 4U)) {
      last_error = a64::Error::InteriorBranch;
    } else {
      const a64::EmitPolicy far_policy{
          true,      bti_guarded,           preserve_scratch, !gcs_on,     a64_far_call_bti_ok,
          &bti_memo, a64_far_branch_bti_ok, &bti_memo,        cpu_pauth_lr};
      const a64::Error analyzed_far =
          a64::analyze(target_bytes, scan_bytes, target_addr, far_count, &plan, cpu_pauth_lr);
      if (analyzed_far != a64::Error::None) {
        if (plan.requires_whole_func_pauth_lr) needs_whole_func_pauth_lr = true;
        if (plan.requires_whole_func_exclusive) needs_whole_func_exclusive = true;
        last_error = analyzed_far;
      } else {
        bool have_winner = false;
        tramp_slot = trampoline_pool().alloc_any(
            tramp_prot,
            [&](uintptr_t hint) -> bool {
              a64::Plan cand{};
              const bool ok =
                  a64::plan(target_bytes, scan_bytes, target_addr, hint + co_off + 4U,
                            512U - co_off - 4U, far_count, far_policy, &cand) == a64::Error::None;
              if (ok) {
                plan = cand;
                have_winner = true;
              } else if (!have_winner) {
                plan = cand;
              }
              return ok;
            },
            allow_pool_reuse, tx_tid);
        if (tramp_slot) {
          covered_count = far_count;
          entry_kind = EntryKind::kFarAbs;
          adrp_scratch = far_scratch;
          entry_branch_target = reinterpret_cast<uintptr_t>(tramp_slot.get());
          selected_path = YUKIIHOOK_C_PATH_A64_FAR_ABS;
        } else {
          last_error = plan.error != a64::Error::None ? plan.error : a64::Error::Mapping;
        }
      }
    }
  }

  // Path E: Bounded whole-function relocation for interior branches, FEAT_PAuth_LR, or exclusive
  // ops.
  if (!tramp_slot && !parsed.force_trap && inst_rec == nullptr &&
      (last_error == a64::Error::InteriorBranch || needs_whole_func_pauth_lr ||
       needs_whole_func_exclusive) &&
      bounds.have_symbol_size && bounds.symbol_size >= near_count * 4U &&
      bounds.symbol_size <= a64::kMaxWholeFuncInsns * 4U && (bounds.symbol_size & 3U) == 0U &&
      code_avail >= bounds.symbol_size && page_range_executable(target_addr, bounds.symbol_size)) {
    auto a64_wf_concurrent_ok = [&](const a64::WholeFuncPlan& wp, size_t pbytes,
                                    bool multi_word_patch) noexcept -> bool {
      if (wp.has_calls && bounds.has_lsda) return false;
      if (!single_thread && wp.has_calls) {
        if (multi_word_patch) return false;
        for (size_t i = 0U; i < wp.count; ++i) {
          const auto& insn = wp.instructions[i];
          if (a64::is_direct_branch(insn.kind) && insn.kind != a64::Kind::Call &&
              insn.target >= target_addr && insn.target < target_addr + pbytes) {
            return false;
          }
        }
      }
      return true;
    };
    if (try_relative_paths && effective_max_patch >= near_count * 4U) {
      const a64::EmitPolicy wf_near_policy{false,   true,    preserve_scratch, false,       nullptr,
                                           nullptr, nullptr, nullptr,          cpu_pauth_lr};
      const bool multi_word_near = need_landing && entry_landing(first_word) != first_word;
      bool have_wf_near = false;
      tramp_slot = trampoline_pool().alloc_near(
          min_near, max_near, target_addr, tramp_prot,
          [&](uintptr_t hint) -> bool {
            if (a64::branch(entry_branch_pc, hint) == 0U) return false;
            a64::WholeFuncPlan cand{};
            const bool ok = a64::plan_whole_leaf_function(
                                target_bytes, bounds.symbol_size, target_addr, hint + co_off + 4U,
                                512U - co_off - 4U, near_count * 4U, wf_near_policy,
                                &cand) == a64::Error::None &&
                            a64_wf_concurrent_ok(cand, near_count * 4U, multi_word_near);
            if (ok) {
              whole_plan = cand;
              have_wf_near = true;
            } else if (!have_wf_near) {
              whole_plan = cand;
            }
            return ok;
          },
          allow_pool_reuse, parsed.allow_elf_gaps, allow_dead_init, allow_dl_iterate, tx_tid);
      if (tramp_slot) {
        covered_count = near_count;
        entry_kind = EntryKind::kBranch;
        entry_branch_target = reinterpret_cast<uintptr_t>(tramp_slot.get());
        use_whole_func = true;
        selected_path = YUKIIHOOK_C_PATH_A64_WHOLE_FUNC;
      }
    }
    if (!tramp_slot) {
      const size_t adrp_count = need_landing ? 4U : 3U;
      uint8_t scratch = a64::find_dead_scratch_reg(target_bytes, scan_bytes, target_addr,
                                                   0x0003fe00U, allow_ret_kill_temps);
      if (scratch == 31U) {
        scratch = fallback_veneer_scratch(false);
      }
      if (scratch < 31U && effective_max_patch >= adrp_count * 4U &&
          bounds.symbol_size >= adrp_count * 4U) {
        constexpr uintptr_t kReach4G = 0xf0000000ULL;
        const uintptr_t min_4g = target_addr > kReach4G ? target_addr - kReach4G : page_size;
        const uintptr_t max_4g =
            target_addr <= UINTPTR_MAX - kReach4G ? target_addr + kReach4G : UINTPTR_MAX;
        const uintptr_t adrp_pc = target_addr + (need_landing ? 4U : 0U);
        const a64::EmitPolicy wf_far_policy{
            true,      bti_guarded,           preserve_scratch, false,       a64_far_call_bti_ok,
            &bti_memo, a64_far_branch_bti_ok, &bti_memo,        cpu_pauth_lr};
        bool have_wf_adrp = false;
        tramp_slot = trampoline_pool().alloc_near(
            min_4g, max_4g, target_addr, tramp_prot,
            [&](uintptr_t hint) -> bool {
              int64_t delta = 0;
              if (!a64::adrp_immediate(adrp_pc, hint, &delta)) return false;
              a64::WholeFuncPlan cand{};
              const bool ok = a64::plan_whole_leaf_function(
                                  target_bytes, bounds.symbol_size, target_addr, hint + co_off + 4U,
                                  512U - co_off - 4U, adrp_count * 4U, wf_far_policy,
                                  &cand) == a64::Error::None &&
                              a64_wf_concurrent_ok(cand, adrp_count * 4U, true);
              if (ok) {
                whole_plan = cand;
                have_wf_adrp = true;
              } else if (!have_wf_adrp) {
                whole_plan = cand;
              }
              return ok;
            },
            allow_pool_reuse, false, false, allow_dl_iterate, tx_tid);
        if (tramp_slot) {
          covered_count = adrp_count;
          entry_kind = EntryKind::kAdrp12;
          adrp_scratch = scratch;
          entry_branch_target = reinterpret_cast<uintptr_t>(tramp_slot.get());
          use_whole_func = true;
          selected_path = YUKIIHOOK_C_PATH_A64_WHOLE_FUNC;
        }
      }
      const size_t far_count = need_landing ? 5U : 4U;
      if (!tramp_slot && scratch < 31U && effective_max_patch >= far_count * 4U &&
          bounds.symbol_size >= far_count * 4U) {
        const a64::EmitPolicy wf_far_policy{
            true,      bti_guarded,           preserve_scratch, false,       a64_far_call_bti_ok,
            &bti_memo, a64_far_branch_bti_ok, &bti_memo,        cpu_pauth_lr};
        bool have_wf_any = false;
        tramp_slot = trampoline_pool().alloc_any(
            tramp_prot,
            [&](uintptr_t hint) -> bool {
              a64::WholeFuncPlan cand{};
              const bool ok = a64::plan_whole_leaf_function(
                                  target_bytes, bounds.symbol_size, target_addr, hint + co_off + 4U,
                                  512U - co_off - 4U, far_count * 4U, wf_far_policy,
                                  &cand) == a64::Error::None &&
                              a64_wf_concurrent_ok(cand, far_count * 4U, true);
              if (ok) {
                whole_plan = cand;
                have_wf_any = true;
              } else if (!have_wf_any) {
                whole_plan = cand;
              }
              return ok;
            },
            allow_pool_reuse, tx_tid);
        if (tramp_slot) {
          covered_count = far_count;
          entry_kind = EntryKind::kFarAbs;
          adrp_scratch = scratch;
          entry_branch_target = reinterpret_cast<uintptr_t>(tramp_slot.get());
          use_whole_func = true;
          selected_path = YUKIIHOOK_C_PATH_A64_WHOLE_FUNC;
        }
      }
    }
  }

  // Path F: 4B UDF hardware trap + SIGILL rt_sigreturn redirect fallback.
  if (!tramp_slot && trap_allowed && effective_max_patch >= 4U && code_avail >= 4U &&
      page_range_executable(target_addr, 4U)) {
    const size_t trap_count = (effective_max_patch >= 8U && need_landing && code_avail >= 8U &&
                               page_range_executable(target_addr, 8U) &&
                               !a64::has_interior_branch(target_bytes, scan_bytes, target_addr, 8U))
                                  ? 2U
                                  : 1U;
    const a64::Error analyzed_trap =
        a64::analyze(target_bytes, scan_bytes, target_addr, trap_count, &plan, cpu_pauth_lr);
    if (analyzed_trap != a64::Error::None) {
      last_error = analyzed_trap;
      last_stage = YUKIIHOOK_C_STAGE_ANALYZE;
    } else {
      const a64::EmitPolicy trap_near_policy{
          false, true, preserve_scratch, false, nullptr, nullptr, nullptr, nullptr, cpu_pauth_lr};
      bool have_trap_near = false;
      tramp_slot = trampoline_pool().alloc_near(
          min_near, max_near, target_addr, tramp_prot,
          [&](uintptr_t hint) -> bool {
            a64::Plan cand{};
            const bool ok = a64::plan(target_bytes, scan_bytes, target_addr, hint + co_off + 4U,
                                      512U - co_off - 4U, trap_count, trap_near_policy,
                                      &cand) == a64::Error::None;
            if (ok) {
              plan = cand;
              have_trap_near = true;
            } else if (!have_trap_near) {
              plan = cand;
            }
            return ok;
          },
          allow_pool_reuse, parsed.allow_elf_gaps, allow_dead_init, allow_dl_iterate, tx_tid);
      if (!tramp_slot && (!bti_guarded || !gcs_on || !plan.needs_continuation)) {
        const a64::EmitPolicy trap_far_policy{
            true,      bti_guarded,           preserve_scratch, !gcs_on,     a64_far_call_bti_ok,
            &bti_memo, a64_far_branch_bti_ok, &bti_memo,        cpu_pauth_lr};
        bool have_trap_far = false;
        tramp_slot = trampoline_pool().alloc_any(
            tramp_prot,
            [&](uintptr_t hint) -> bool {
              a64::Plan cand{};
              const bool ok = a64::plan(target_bytes, scan_bytes, target_addr, hint + co_off + 4U,
                                        512U - co_off - 4U, trap_count, trap_far_policy,
                                        &cand) == a64::Error::None;
              if (ok) {
                plan = cand;
                have_trap_far = true;
              } else if (!have_trap_far) {
                plan = cand;
              }
              return ok;
            },
            allow_pool_reuse, tx_tid);
      }
      if (tramp_slot) {
        covered_count = trap_count;
        entry_kind = EntryKind::kTrap;
        entry_branch_target = reinterpret_cast<uintptr_t>(tramp_slot.get());
        selected_path = YUKIIHOOK_C_PATH_A64_TRAP;
      } else {
        last_error = plan.error != a64::Error::None ? plan.error : a64::Error::Mapping;
        last_stage = YUKIIHOOK_C_STAGE_ALLOC_TRAMPOLINE;
      }
    }
  }

  if (!tramp_slot) {
    const int32_t rc = map_a64_error(last_error);
    if (parsed.diagnostics != nullptr && plan.error != a64::Error::None) {
      parsed.diagnostics->failing_insn_offset = plan.failing_offset;
      parsed.diagnostics->failing_insn_bits = plan.failing_bits;
    }
    set_diag_result(parsed.diagnostics, rc, last_stage);
    uint32_t orig_w[2] = {first_word, 0U};
    recorder::record_event(
        inst_rec != nullptr ? YUKIIHOOK_C_REC_INSTRUMENT : YUKIIHOOK_C_REC_INSTALL, rc, last_stage,
        0U, 0U, target_addr, 0U, caller_pc, orig_w, nullptr, nullptr);
    return rc;
  }

  const uintptr_t tramp_addr = reinterpret_cast<uintptr_t>(tramp_slot.get());
  if (is_caller_lr_thunk && a64::branch(tramp_addr + co_off + 4U + 156U, lr_thunk_callee) == 0U &&
      !a64_far_branch_bti_ok(lr_thunk_callee, 16U, &bti_memo)) {
    is_caller_lr_thunk = false;
    need_exit_proxy = explicit_exit_proxy || (inst_rec == nullptr && has_closure);
    need_proxy = need_exit_proxy || (inst_rec == nullptr && has_closure);
  }

  const size_t patch_size = covered_count * 4U;
  const size_t planned_code_size = is_caller_lr_thunk
                                       ? kArm64CallerLrTrampSize
                                       : (use_whole_func ? whole_plan.code_size : plan.code_size);
  const size_t diag_copied_size = use_whole_func ? whole_plan.copied_size : patch_size;
  const size_t guard_span =
      use_whole_func ? (bounds.have_exact_symbol_size ? bounds.symbol_size : whole_plan.copied_size)
                     : patch_size;
  if (parsed.diagnostics != nullptr) {
    parsed.diagnostics->selected_path = selected_path;
    parsed.diagnostics->patched_size = patch_size;
    parsed.diagnostics->copied_size = diag_copied_size;
  }
  const uintptr_t orig_callable = tramp_addr + co_off;
  uint8_t staging[512]{};
  if (co_off + 4U + planned_code_size > sizeof(staging)) {
    set_diag_result(parsed.diagnostics, YUKIIHOOK_C_INSUFFICIENT_CAPACITY,
                    YUKIIHOOK_C_STAGE_COMMIT_TRAMPOLINE, selected_path);
    return YUKIIHOOK_C_INSUFFICIENT_CAPACITY;
  }

  EntryProxyHolder proxy{};
  auto cleanup_proxy = [&]() noexcept { proxy.reset(); };
  void* effective_replacement = replacement;
  if (need_proxy) {
    const int32_t prc = proxy.init(
        replacement, orig_callable, closure_user_data, target_addr, bounds.provider_instance_token,
        bounds.is_variant_pcs, has_closure, parsed.no_reentrant, need_exit_proxy, allow_pool_reuse,
        pool_cmode, t, false, parsed, selected_path, out, &effective_replacement);
    if (prc != YUKIIHOOK_C_SUCCESS) return prc;
  }

  if (inst_rec != nullptr) {
#if YUKIIHOOK_ENABLE_INSTRUMENT
    emit_arm64_instrument_stub(staging, inst_rec);
#endif
  } else {
    const uintptr_t eff_addr = reinterpret_cast<uintptr_t>(effective_replacement);
    uint8_t stub_scratch = select_entry_scratch(true, eff_addr);
    if (stub_scratch == 31U) {
      if ((entry_kind == EntryKind::kAdrp12 || entry_kind == EntryKind::kFarAbs) &&
          adrp_scratch < 31U && a64_far_branch_bti_ok(eff_addr, adrp_scratch, &bti_memo)) {
        stub_scratch = adrp_scratch;
      } else {
        stub_scratch =
            !a64::may_read_gpr_before_kill(target_bytes, scan_bytes, target_addr, 17U) ? 17U : 16U;
      }
    }
    emit_arm64_entry_stub(staging, eff_addr, stub_scratch);
  }
  auto* co_stage = reinterpret_cast<uint32_t*>(staging + co_off);
  co_stage[0] = 0xd50324dfU;  // bti jc

  out->phase = HookPhase::Prepared;
  memcpy(out->saved, target_bytes, patch_size);
  a64::Error emitted = a64::Error::None;
  if (is_caller_lr_thunk) {
    emit_arm64_caller_lr_trampoline(staging + co_off + 4U, tramp_addr + co_off + 4U, lr_thunk_reg,
                                    target_addr, lr_thunk_callee);
  } else {
    emitted = use_whole_func ? a64::emit_whole_leaf_function(
                                   whole_plan, target_addr, tramp_addr + co_off + 4U,
                                   staging + co_off + 4U, sizeof(staging) - co_off - 4U)
                             : a64::emit(plan, target_addr, tramp_addr + co_off + 4U,
                                         staging + co_off + 4U, sizeof(staging) - co_off - 4U);
  }
  if (emitted != a64::Error::None) {
    cleanup_proxy();
    out->phase = HookPhase::Released;
    const int32_t rc = map_a64_error(emitted);
    set_diag_result(parsed.diagnostics, rc, YUKIIHOOK_C_STAGE_COMMIT_TRAMPOLINE, selected_path);
    return rc;
  }
  bool commit_indeterminate = false;
  if (!trampoline_pool().commit_slot(tramp_slot, staging, co_off + 4U + planned_code_size,
                                     &commit_indeterminate, pool_cmode)) {
    cleanup_proxy();
    if (commit_indeterminate) {
      (void)tramp_slot.release();
      return mark_commit_indeterminate(out, t, false, parsed, selected_path);
    }
    out->phase = HookPhase::Released;
    set_diag_result(parsed.diagnostics, YUKIIHOOK_C_TRAMPOLINE_PROTECTION,
                    YUKIIHOOK_C_STAGE_COMMIT_TRAMPOLINE, selected_path);
    return YUKIIHOOK_C_TRAMPOLINE_PROTECTION;
  }

  uint32_t patch[a64::kMaxStolen] = {};
  uintptr_t trap_pc = 0U;
  if (entry_kind == EntryKind::kBranch) {
    if (covered_count == 1U) {
      patch[0] = a64::branch(target_addr, entry_branch_target);
    } else {
      patch[0] = entry_landing(out->saved[0]);
      patch[1] = a64::branch(target_addr + 4U, entry_branch_target);
    }
  } else if (entry_kind == EntryKind::kAdrp12) {
    const uint32_t landing = need_landing ? entry_landing(out->saved[0]) : 0U;
    (void)a64::emit_adrp_jump(reinterpret_cast<uint8_t*>(patch), sizeof(patch), target_addr,
                              tramp_addr, adrp_scratch, landing);
  } else if (entry_kind == EntryKind::kTrap) {
    if (covered_count == 1U) {
      patch[0] = trap_dispatch::kA64TrapUdf;
      trap_pc = target_addr;
    } else {
      patch[0] = entry_landing(out->saved[0]);
      patch[1] = trap_dispatch::kA64TrapUdf;
      trap_pc = target_addr + 4U;
    }
  } else {
    size_t idx = 0;
    if (need_landing) patch[idx++] = entry_landing(out->saved[0]);
    patch[idx++] = 0x58000040U | (adrp_scratch & 31U);            // ldr xS, #8
    patch[idx++] = 0xd61f0000U | (uint32_t{adrp_scratch} << 5U);  // br xS
    const uint64_t addr64 = static_cast<uint64_t>(tramp_addr);
    memcpy(&patch[idx], &addr64, sizeof(addr64));
  }

  size_t write_off = 0;
  size_t write_len = patch_size;
  if (patch_size == 8U && patch[0] == out->saved[0]) {
    write_off = 4U;
    write_len = 4U;
  }
  const uintptr_t write_addr = target_addr + write_off;
  const bool single_word_atomic = write_len == 4U && (write_addr & 3U) == 0U;
  uintptr_t ret_guard_start = 0U;
  uintptr_t ret_guard_end = 0U;
  if (write_len > 4U) {
    const size_t insn_count = use_whole_func ? whole_plan.count : plan.count;
    for (size_t i = 0U; i < insn_count; ++i) {
      const uintptr_t ret_pc = target_addr + ((i + 1U) * 4U);
      if (ret_pc <= write_addr || ret_pc >= target_addr + patch_size) continue;
      const auto& insn = use_whole_func ? whole_plan.instructions[i] : plan.instructions[i];
      const uint32_t bits = insn.bits;
      const bool is_blr =
          (bits & 0xfffffc1fU) == 0xd63f0000U || (bits & 0xfefff800U) == 0xd63f0800U;
      if (insn.kind == a64::Kind::Call || is_blr) {
        ret_guard_start = write_addr;
        ret_guard_end = target_addr + patch_size;
        break;
      }
    }
  }
  if (!in_tx && ret_guard_start < ret_guard_end &&
      current_stack_references_range(ret_guard_start, ret_guard_end)) {
    cleanup_proxy();
    out->phase = HookPhase::Released;
    set_diag_result(parsed.diagnostics, YUKIIHOOK_C_CONCURRENT_UNSAFE,
                    YUKIIHOOK_C_STAGE_PATCH_BYTES, selected_path);
    return YUKIIHOOK_C_CONCURRENT_UNSAFE;
  }

  const int32_t reserve_rc = target_registry_reserve(target_addr, guard_span, out);
  if (reserve_rc != YUKIIHOOK_C_SUCCESS) {
    cleanup_proxy();
    out->phase = HookPhase::Released;
    set_diag_result(parsed.diagnostics, reserve_rc, YUKIIHOOK_C_STAGE_RESERVE_TARGET,
                    selected_path);
    return reserve_rc;
  }

  if (!prepare_instruction_sync(write_addr, write_len, &out->sync_plan)) {
    cleanup_proxy();
    target_registry_release_owner(out);
    out->phase = HookPhase::Released;
    set_diag_result(parsed.diagnostics, YUKIIHOOK_C_TRAMPOLINE_PROTECTION,
                    YUKIIHOOK_C_STAGE_PREPARE_SYNC, selected_path);
    return YUKIIHOOK_C_TRAMPOLINE_PROTECTION;
  }

  uint64_t trap_gen = 0U;
  if (entry_kind == EntryKind::kTrap &&
      !trap_dispatch::register_trap(trap_pc, tramp_addr, false, &trap_gen)) {
    cleanup_proxy();
    target_registry_release_owner(out);
    out->phase = HookPhase::Released;
    set_diag_result(parsed.diagnostics, YUKIIHOOK_C_OUT_OF_MEMORY, YUKIIHOOK_C_STAGE_PREPARE_SYNC,
                    selected_path);
    return YUKIIHOOK_C_OUT_OF_MEMORY;
  }

  uint64_t lease_token = 0U;
  if (!out->skip_provider_lease && bounds.provider_instance_token != 0U) {
    if (!image_provider_detail::try_acquire_lease_if_supported(
            bounds.provider_instance_token, bounds.provider_namespace_id, &lease_token)) {
      if (entry_kind == EntryKind::kTrap) trap_dispatch::unregister_trap(trap_pc, trap_gen);
      cleanup_proxy();
      target_registry_release_owner(out);
      out->phase = HookPhase::Released;
      set_diag_result(parsed.diagnostics, YUKIIHOOK_C_CONCURRENT_UNSAFE,
                      YUKIIHOOK_C_STAGE_RESERVE_TARGET, selected_path);
      return YUKIIHOOK_C_CONCURRENT_UNSAFE;
    }
  }

  void* const prev_trampoline_slot =
      parsed.pre_publish_trampoline_slot != nullptr
          ? __atomic_load_n(parsed.pre_publish_trampoline_slot, __ATOMIC_RELAXED)
          : nullptr;
  void* const prev_entry_slot =
      parsed.pre_publish_entry_slot != nullptr
          ? __atomic_load_n(parsed.pre_publish_entry_slot, __ATOMIC_RELAXED)
          : nullptr;
  publish_pointer_slot(parsed.pre_publish_trampoline_slot, orig_callable);
  publish_pointer_slot(parsed.pre_publish_entry_slot, orig_callable);

  out->target = t;
  memcpy(out->patch, patch, patch_size);
  out->patched_size = static_cast<uint8_t>(patch_size);
  out->is_trap = entry_kind == EntryKind::kTrap;
  out->trap_gen = trap_gen;
  out->whole_func_guard_size = use_whole_func ? static_cast<uint16_t>(guard_span) : 0U;
  out->tramp_code_off = static_cast<uint16_t>(co_off + 4U);
  out->tramp_code_size = static_cast<uint16_t>(planned_code_size);
  out->copied_size = static_cast<uint16_t>(diag_copied_size);
  out->tramp_cont_off =
      (!is_caller_lr_thunk && !use_whole_func && plan.needs_continuation && plan.count != 0U)
          ? static_cast<uint16_t>(plan.offsets[plan.count - 1U] + plan.lengths[plan.count - 1U])
          : 0U;
  out->disallow_pc_migration = use_whole_func && whole_plan.has_pauth_lr_signing;
  if (is_caller_lr_thunk) {
    out->reloc_map_count = 1U;
    out->reloc_src_off[0] = 0U;
    out->reloc_dst_off[0] = 0U;
  } else if (use_whole_func) {
    const uint8_t rcount = whole_plan.count < 64U ? whole_plan.count : 64U;
    out->reloc_map_count = rcount;
    for (uint8_t k = 0U; k < rcount; ++k) {
      out->reloc_src_off[k] = static_cast<uint8_t>(k * 4U);
      out->reloc_dst_off[k] = whole_plan.offsets[k];
    }
  } else {
    const uint8_t rcount = plan.count < 64U ? plan.count : 64U;
    out->reloc_map_count = rcount;
    for (uint8_t k = 0U; k < rcount; ++k) {
      out->reloc_src_off[k] = static_cast<uint8_t>(k * 4U);
      out->reloc_dst_off[k] = plan.offsets[k];
    }
  }
  out->backend = parsed.backend;
  out->provider_instance_token = bounds.provider_instance_token;
  out->provider_lease_token = lease_token;

  auto release_a64_islands = [&]() noexcept {
    uint8_t idx = 0U;
    if (compact_entry_island) {
      out->islands[idx] =
          compact_entry_island.release(&out->island_pooled[idx], &out->island_pool_gens[idx]);
      out->island_mini[idx] = true;
      ++idx;
    }
    for (uint8_t k = 0; k != island_count; ++k) {
      out->islands[idx] =
          island_slots[k].release(&out->island_pooled[idx], &out->island_pool_gens[idx]);
      out->island_mini[idx] = false;
      ++idx;
    }
    out->island_count = idx;
  };

  if (current_thread_in_transaction()) {
    out->trampoline = tramp_slot.release(&out->trampoline_pooled, &out->trampoline_pool_gen);
    release_a64_islands();
    return stage_hook_in_transaction(out, proxy.rec, proxy.stub, proxy.stub_gen, proxy.stub_pooled,
                                     inst_rec, orig_callable, write_addr, write_off, write_len,
                                     target_addr, target_addr + guard_span, ret_guard_start,
                                     ret_guard_end, single_word_atomic, selected_path, caller_pc,
                                     parsed, prev_trampoline_slot, prev_entry_slot, out_original);
  }

  const auto* exp_bytes = reinterpret_cast<const uint8_t*>(out->saved) + write_off;
  const auto* rep_bytes = reinterpret_cast<const uint8_t*>(patch) + write_off;
  return commit_and_publish_direct_hook(
      out, tramp_slot.get(), proxy, inst_rec, orig_callable, target_addr, tramp_addr, write_addr,
      exp_bytes, rep_bytes, write_len, patch_size, patch_size, guard_span, single_word_atomic,
      false, trap_pc, 0U, lease_token, ret_guard_start, ret_guard_end, selected_path, caller_pc,
      parsed, prev_trampoline_slot, prev_entry_slot, out_original, [&]() noexcept {
        out->trampoline = tramp_slot.release(&out->trampoline_pooled, &out->trampoline_pool_gen);
        release_a64_islands();
      });

#elif defined(__arm__)
  ensure_a32_vfp_mode_initialized();
  bool need_exit_proxy =
      inst_rec == nullptr && (parsed.safe_reclaim_proxy || parsed.no_reentrant || has_closure);
  bool need_proxy = need_exit_proxy;
  uintptr_t callable = reinterpret_cast<uintptr_t>(target);
  const bool init_thumb = (callable & 1U) != 0;
  const uintptr_t init_raw = callable & ~uintptr_t{1};
  if (!init_thumb && (init_raw & 3U) != 0) {
    set_diag_result(parsed.diagnostics, YUKIIHOOK_C_INVALID_ARGUMENT, YUKIIHOOK_C_STAGE_VALIDATE);
    return YUKIIHOOK_C_INVALID_ARGUMENT;
  }
  if (!page_range_executable(init_raw, init_thumb ? 2U : 4U) ||
      is_yukiihook_internal_code_range(init_raw, init_thumb ? 2U : 4U)) {
    set_diag_result(parsed.diagnostics, YUKIIHOOK_C_INVALID_ARGUMENT, YUKIIHOOK_C_STAGE_VALIDATE);
    return YUKIIHOOK_C_INVALID_ARGUMENT;
  }

  const size_t page_size = raw_sys::page_size();
  if (parsed.follow_thunk) {
    callable =
        reinterpret_cast<uintptr_t>(resolve_target_thunk(target, parsed.penetrate_foreign_stub));
  }
  if (parsed.diagnostics != nullptr)
    parsed.diagnostics->resolved_target = reinterpret_cast<void*>(callable);

  const bool thumb = (callable & 1U) != 0;
  const size_t resolved_min_patch = (trap_allowed && thumb) ? 2U : 4U;
  if (parsed.max_patch_size < resolved_min_patch) {
    set_diag_result(parsed.diagnostics, YUKIIHOOK_C_INVALID_ARGUMENT, YUKIIHOOK_C_STAGE_VALIDATE);
    return YUKIIHOOK_C_INVALID_ARGUMENT;
  }
  const uintptr_t target_address = callable & ~uintptr_t{1};
  if (!thumb && (target_address & 3U) != 0) {
    set_diag_result(parsed.diagnostics, YUKIIHOOK_C_INVALID_ARGUMENT, YUKIIHOOK_C_STAGE_VALIDATE);
    return YUKIIHOOK_C_INVALID_ARGUMENT;
  }
  if (!page_range_executable(target_address, thumb ? 2U : 4U) ||
      is_yukiihook_internal_code_range(target_address, thumb ? 2U : 4U)) {
    set_diag_result(parsed.diagnostics, YUKIIHOOK_C_INVALID_ARGUMENT, YUKIIHOOK_C_STAGE_VALIDATE);
    return YUKIIHOOK_C_INVALID_ARGUMENT;
  }

  TargetBounds bounds{};
  query_target_bounds(target_address, &bounds);
  if (bounds.is_special_mapping && parsed.backend.kind == YUKIIHOOK_C_BACKEND_USERSPACE) {
    set_diag_result(parsed.diagnostics, YUKIIHOOK_C_PERMISSION_DENIED, YUKIIHOOK_C_STAGE_VALIDATE);
    return YUKIIHOOK_C_PERMISSION_DENIED;
  }
  if (thumb && target_address >= 2U) {
    bool inside_it = false;
    if (bounds.have_symbol_start && bounds.symbol_start == target_address) {
      inside_it = false;
    } else if (bounds.have_symbol_start && target_address > bounds.symbol_start &&
               (target_address - bounds.symbol_start) <= 4096U) {
      const size_t fwd_len = static_cast<size_t>(target_address - bounds.symbol_start);
      uint8_t fwd_buf[4096]{};
      if (read_executable_bytes(bounds.symbol_start, fwd_buf, fwd_len)) {
        inside_it = arm32::thumb_inside_it_forward(fwd_buf, fwd_len);
      }
    } else {
      const size_t max_back =
          (target_address < 84U ? static_cast<size_t>(target_address) : 84U) & ~size_t{1U};
      const size_t page_off = static_cast<size_t>(target_address % page_size);
      const size_t pre_len = page_range_executable(target_address - max_back, max_back)
                                 ? max_back
                                 : ((page_off < 84U ? page_off : 84U) & ~size_t{1U});
      uint8_t pre_buf[96]{};
      if (pre_len != 0U && read_executable_bytes(target_address - pre_len, pre_buf, pre_len)) {
        inside_it = arm32::thumb_inside_it_buf(pre_buf, pre_len);
      }
    }
    if (inside_it) {
      set_diag_result(parsed.diagnostics, YUKIIHOOK_C_UNSUPPORTED_INSTRUCTION,
                      YUKIIHOOK_C_STAGE_ANALYZE);
      return YUKIIHOOK_C_UNSUPPORTED_INSTRUCTION;
    }
  }

  if (parsed.diagnostics != nullptr)
    parsed.diagnostics->symbol_bound = bounds.have_symbol_size ? bounds.symbol_size : 0U;
  size_t effective_max_patch = parsed.max_patch_size;
  if (bounds.have_vma && bounds.vma_remaining < effective_max_patch)
    effective_max_patch = bounds.vma_remaining;
  if (bounds.have_symbol_size && bounds.symbol_size < effective_max_patch)
    effective_max_patch = bounds.symbol_size;
  const size_t min_sym_patch = (thumb && trap_allowed) ? 2U : 4U;
  if (effective_max_patch < min_sym_patch) {
    set_diag_result(parsed.diagnostics, YUKIIHOOK_C_SYMBOL_TOO_SHORT, YUKIIHOOK_C_STAGE_BOUNDS);
    return YUKIIHOOK_C_SYMBOL_TOO_SHORT;
  }

  const size_t call_original_offset =
      inst_rec != nullptr ? kArm32InstrumentStubSize : kArm32EntryStubSize;
  if (inst_rec != nullptr) {
    inst_rec->address = callable;
    inst_rec->has_vfpd32 = arm32_has_vfpd32() ? 1U : 0U;
    inst_rec->no_simd = parsed.instrument_no_simd ? 1U : 0U;
    inst_rec->no_reentrant = parsed.no_reentrant;
    inst_rec->instance_token = bounds.provider_instance_token;
    inst_rec->is_func_entry =
        (!bounds.have_symbol_start || target_address <= (bounds.symbol_start & ~uintptr_t{1}));
  }
  const size_t page_remaining = page_size - (target_address % page_size);
  const bool next_page_exec =
      page_remaining < 4096U && page_range_executable(target_address, 4096U);
  const size_t vma_span = bounds.have_vma
                              ? bounds.vma_remaining
                              : (next_page_exec ? page_remaining + page_size : page_remaining);
  uint8_t code_buf[4096]{};
  size_t code_avail = vma_span < sizeof(code_buf) ? vma_span : sizeof(code_buf);
  if (code_avail < min_sym_patch || !read_executable_bytes(target_address, code_buf, code_avail)) {
    code_avail = page_remaining < sizeof(code_buf) ? page_remaining : sizeof(code_buf);
    if (code_avail < min_sym_patch ||
        !read_executable_bytes(target_address, code_buf, code_avail)) {
      set_diag_result(parsed.diagnostics, YUKIIHOOK_C_PERMISSION_DENIED, YUKIIHOOK_C_STAGE_ANALYZE);
      return YUKIIHOOK_C_PERMISSION_DENIED;
    }
  }
  const uint8_t* target_bytes = code_buf;
  const size_t max_readable = code_avail;
  size_t symbol_limit = max_readable;
  if (bounds.have_vma && bounds.vma_remaining < symbol_limit) symbol_limit = bounds.vma_remaining;
  if (bounds.have_symbol_size && bounds.symbol_size < symbol_limit)
    symbol_limit = bounds.symbol_size;
  size_t scan_bytes = symbol_limit;
  if (!bounds.have_exact_symbol_size) {
    const size_t inferred_bound = arm32::infer_unbounded_code_limit(
        target_bytes, scan_bytes, target_address, thumb, effective_max_patch);
    if (inferred_bound < effective_max_patch) effective_max_patch = inferred_bound;
    if (inferred_bound < symbol_limit) symbol_limit = inferred_bound;
    if (inferred_bound < scan_bytes) scan_bytes = inferred_bound;
    if (effective_max_patch < min_sym_patch) {
      set_diag_result(parsed.diagnostics, YUKIIHOOK_C_SYMBOL_TOO_SHORT, YUKIIHOOK_C_STAGE_BOUNDS);
      return YUKIIHOOK_C_SYMBOL_TOO_SHORT;
    }
  }
  const bool single_thread = !current_thread_in_transaction() && single_threaded_process();
  const bool allow_dl_iterate =
      !caller_holds_engine_lock && !symbol_monitor_active_on_current_thread();
  const bool allow_dead_init = parsed.allow_dead_init_caves && allow_dl_iterate;
  uint8_t lr_thunk_reg = 0xffU;
  uintptr_t lr_thunk_callee = 0U;
  const bool is_caller_lr_thunk =
      inst_rec == nullptr &&
      arm32::detect_caller_lr_thunk(target_bytes, scan_bytes, thumb, &lr_thunk_reg, target_address,
                                    &lr_thunk_callee) &&
      lr_thunk_callee != 0U && lr_thunk_reg < 4U;
  if (is_caller_lr_thunk) {
    need_exit_proxy = true;
    need_proxy = true;
  }

  arm32::Plan plan{};
  arm32::WholeFuncPlan whole_plan{};
  bool use_whole_func = false;
  bool is_trap_entry = false;
  bool is_deflector_entry = false;
  struct DeflectorCaveGuard {
    uint32_t id = 0U;
    uintptr_t addr = 0U;
    DeflectorCaveGuard() noexcept = default;
    DeflectorCaveGuard(const DeflectorCaveGuard&) = delete;
    DeflectorCaveGuard& operator=(const DeflectorCaveGuard&) = delete;
    ~DeflectorCaveGuard() {
      if (id != 0U) arm32_deflector::release_cave_ref(id, true);
    }
    [[nodiscard]] uint32_t release() noexcept {
      const uint32_t out_id = id;
      id = 0U;
      return out_id;
    }
  } deflector_cave;
  TrampolineSlot slot;
  Arm32OwnedEntryIsland island_slot;
  size_t patch_size = 0;
  bool relative = false;
  uint32_t selected_path = YUKIIHOOK_C_PATH_NONE;
  arm32::Error last_error = arm32::Error::Mapping;
  uint32_t last_stage = YUKIIHOOK_C_STAGE_ALLOC_TRAMPOLINE;
  bool needs_whole_func_exclusive = false;

  const bool in_tx = current_thread_in_transaction();
  const pid_t tx_tid = in_tx ? raw_sys::sys_gettid() : 0;
  const PoolCommitMode pool_cmode = in_tx ? PoolCommitMode::kDeferToTx : PoolCommitMode::kImmediate;
  const bool allow_pool_reuse = true;

  if (!parsed.force_trap && effective_max_patch < 4U) {
    last_error = arm32::Error::SymbolTooShort;
    last_stage = YUKIIHOOK_C_STAGE_BOUNDS;
  }

  const bool reserve_mini_for_deflector = thumb && effective_max_patch >= 6U;
  if (!parsed.force_trap && effective_max_patch >= 4U && parsed.prefer_relative &&
      page_range_executable(target_address, 4U) && max_readable >= 4U) {
    const arm32::Error analyzed =
        arm32::analyze(target_bytes, max_readable, target_address, 4U, thumb, &plan);
    if (analyzed != arm32::Error::None) {
      if (plan.requires_whole_func_exclusive) needs_whole_func_exclusive = true;
      last_error = analyzed;
      last_stage = YUKIIHOOK_C_STAGE_ANALYZE;
    } else if (plan.copied_size > symbol_limit) {
      last_error = arm32::Error::SymbolTooShort;
      last_stage = YUKIIHOOK_C_STAGE_BOUNDS;
    } else if (arm32::has_interior_branch(target_bytes, scan_bytes, target_address,
                                          plan.copied_size, thumb)) {
      last_error = arm32::Error::InteriorBranch;
      last_stage = YUKIIHOOK_C_STAGE_INTERIOR_BRANCH;
    } else {
      slot = alloc_arm32_near(target_address, target_bytes, max_readable, call_original_offset,
                              thumb, &plan, allow_pool_reuse, parsed.allow_elf_gaps,
                              allow_dead_init, allow_dl_iterate, tx_tid);
      if (slot) {
        patch_size = 4U;
        relative = true;
        selected_path =
            slot.is_elf_gap() ? YUKIIHOOK_C_PATH_A32_ELF_GAP : YUKIIHOOK_C_PATH_A32_NEAR;
      } else {
        bool have_far_winner = false;
        TrampolineSlot far_tramp = trampoline_pool().alloc_any(
            PROT_READ | PROT_EXEC,
            [&](uintptr_t hint) -> bool {
              if (hint > UINT32_MAX - 512U) return false;
              arm32::Plan cand{};
              const bool ok = arm32::plan(target_bytes, max_readable, target_address,
                                          hint + call_original_offset, 512U - call_original_offset,
                                          4U, thumb, &cand) == arm32::Error::None;
              if (ok) {
                plan = cand;
                have_far_winner = true;
              } else if (!have_far_winner) {
                plan = cand;
              }
              return ok;
            },
            allow_pool_reuse, tx_tid);
        if (far_tramp) {
          const uintptr_t far_callable =
              reinterpret_cast<uintptr_t>(far_tramp.get()) + (thumb ? 1U : 0U);
          bool island_indeterminate = false;
          Arm32OwnedEntryIsland entry_isl = alloc_arm32_entry_island(
              target_address, far_callable, thumb, allow_pool_reuse, parsed.allow_elf_gaps,
              allow_dead_init, allow_dl_iterate, &island_indeterminate, !reserve_mini_for_deflector,
              false, tx_tid, pool_cmode);
          if (island_indeterminate) {
            return mark_commit_indeterminate(out, reinterpret_cast<uint32_t*>(target_address),
                                             thumb, parsed);
          }
          if (entry_isl) {
            const bool used_gap = entry_isl.is_elf_gap();
            slot = std::move(far_tramp);
            island_slot = std::move(entry_isl);
            patch_size = 4U;
            relative = true;
            selected_path =
                used_gap ? YUKIIHOOK_C_PATH_A32_ELF_GAP : YUKIIHOOK_C_PATH_A32_FAR_ISLAND;
          }
        }
      }
    }
  }

  // 6B Thumb Shared Deflector (`PUSH {r0, lr}; BLX <shared_a32_cave>`) within +/-16 MiB.
  if (!slot && !parsed.force_trap && thumb && effective_max_patch >= 6U &&
      last_error != arm32::Error::InteriorBranch) {
    if (!page_range_executable(target_address, 6U) || max_readable < 6U) {
      last_error = arm32::Error::Capacity;
      last_stage = YUKIIHOOK_C_STAGE_BOUNDS;
    } else {
      arm32::Plan defl_plan{};
      const arm32::Error analyzed =
          arm32::analyze(target_bytes, max_readable, target_address, 6U, true, &defl_plan);
      if (analyzed != arm32::Error::None) {
        if (defl_plan.requires_whole_func_exclusive) needs_whole_func_exclusive = true;
        last_error = analyzed;
        last_stage = YUKIIHOOK_C_STAGE_ANALYZE;
      } else if (defl_plan.copied_size > symbol_limit) {
        last_error = arm32::Error::SymbolTooShort;
        last_stage = YUKIIHOOK_C_STAGE_BOUNDS;
      } else if (arm32::has_interior_branch(target_bytes, scan_bytes, target_address,
                                            defl_plan.copied_size, true)) {
        last_error = arm32::Error::InteriorBranch;
        last_stage = YUKIIHOOK_C_STAGE_INTERIOR_BRANCH;
      } else {
        bool have_defl_winner = false;
        TrampolineSlot defl_tramp = trampoline_pool().alloc_any(
            PROT_READ | PROT_EXEC,
            [&](uintptr_t hint) -> bool {
              if (hint > UINT32_MAX - 512U) return false;
              arm32::Plan cand{};
              const bool ok = arm32::plan(target_bytes, max_readable, target_address,
                                          hint + call_original_offset, 512U - call_original_offset,
                                          6U, true, &cand) == arm32::Error::None;
              if (ok) {
                defl_plan = cand;
                have_defl_winner = true;
              } else if (!have_defl_winner) {
                defl_plan = cand;
              }
              return ok;
            },
            allow_pool_reuse, tx_tid);
        if (defl_tramp) {
          bool cave_indet = false;
          const arm32_deflector::AcquiredCave acq = arm32_deflector::acquire_or_alloc_cave(
              target_address, reinterpret_cast<uintptr_t>(yukiihook_a32_deflector_dispatch),
              allow_pool_reuse, parsed.allow_elf_gaps, allow_dead_init, allow_dl_iterate,
              &cave_indet);
          if (cave_indet) {
            return mark_commit_indeterminate(out, reinterpret_cast<uint32_t*>(target_address),
                                             thumb, parsed);
          }
          if (acq.cave_id != 0U) {
            plan = defl_plan;
            slot = std::move(defl_tramp);
            deflector_cave.id = acq.cave_id;
            deflector_cave.addr = acq.cave_addr;
            patch_size = 6U;
            relative = false;
            is_deflector_entry = true;
            selected_path = YUKIIHOOK_C_PATH_A32_DEFLECTOR;
          }
        }
      }
    }
  }

  // If 6B Deflector was blocked (e.g., an instruction or interior branch in [4..6)) while 4B was
  // clean, allow dedicated 8B MiniIsland (PF_X tail / Dead-Init cave) to rescue 4B relative
  // patching.
  if (!slot && !parsed.force_trap && reserve_mini_for_deflector && parsed.prefer_relative &&
      parsed.allow_elf_gaps && page_range_executable(target_address, 4U) && max_readable >= 4U) {
    arm32::Plan mini_plan{};
    if (arm32::analyze(target_bytes, max_readable, target_address, 4U, true, &mini_plan) ==
            arm32::Error::None &&
        mini_plan.copied_size <= symbol_limit &&
        !arm32::has_interior_branch(target_bytes, scan_bytes, target_address, mini_plan.copied_size,
                                    true)) {
      bool have_mini_winner = false;
      TrampolineSlot far_tramp = trampoline_pool().alloc_any(
          PROT_READ | PROT_EXEC,
          [&](uintptr_t hint) -> bool {
            if (hint > UINT32_MAX - 512U) return false;
            arm32::Plan cand{};
            const bool ok =
                arm32::plan(target_bytes, max_readable, target_address, hint + call_original_offset,
                            512U - call_original_offset, 4U, true, &cand) == arm32::Error::None;
            if (ok) {
              mini_plan = cand;
              have_mini_winner = true;
            } else if (!have_mini_winner) {
              mini_plan = cand;
            }
            return ok;
          },
          allow_pool_reuse, tx_tid);
      if (far_tramp) {
        const uintptr_t far_callable = reinterpret_cast<uintptr_t>(far_tramp.get()) | 1U;
        bool island_indet = false;
        Arm32OwnedEntryIsland entry_isl = alloc_arm32_entry_island(
            target_address, far_callable, true, allow_pool_reuse, true, allow_dead_init,
            allow_dl_iterate, &island_indet, true, true, tx_tid, pool_cmode);
        if (island_indet) {
          return mark_commit_indeterminate(out, reinterpret_cast<uint32_t*>(target_address), thumb,
                                           parsed);
        }
        if (entry_isl) {
          plan = mini_plan;
          slot = std::move(far_tramp);
          island_slot = std::move(entry_isl);
          patch_size = 4U;
          relative = true;
          selected_path = YUKIIHOOK_C_PATH_A32_ELF_GAP;
        }
      }
    }
  }

  if (!slot && !parsed.force_trap && effective_max_patch >= 4U) {
    const size_t cand_patch_size = absolute_jump_size(target_address, thumb);
    if (cand_patch_size > effective_max_patch) {
      last_error = arm32::Error::SymbolTooShort;
      last_stage = YUKIIHOOK_C_STAGE_BOUNDS;
    } else if (!page_range_executable(target_address, cand_patch_size) ||
               max_readable < cand_patch_size) {
      last_error = arm32::Error::Capacity;
      last_stage = YUKIIHOOK_C_STAGE_BOUNDS;
    } else {
      const arm32::Error analyzed =
          arm32::analyze(target_bytes, max_readable, target_address, cand_patch_size, thumb, &plan);
      if (analyzed != arm32::Error::None) {
        if (plan.requires_whole_func_exclusive) needs_whole_func_exclusive = true;
        last_error = analyzed;
        last_stage = YUKIIHOOK_C_STAGE_ANALYZE;
      } else if (plan.copied_size > symbol_limit) {
        last_error = arm32::Error::SymbolTooShort;
        last_stage = YUKIIHOOK_C_STAGE_BOUNDS;
      } else if (arm32::has_interior_branch(target_bytes, scan_bytes, target_address,
                                            plan.copied_size, thumb)) {
        last_error = arm32::Error::InteriorBranch;
        last_stage = YUKIIHOOK_C_STAGE_INTERIOR_BRANCH;
      } else {
        bool have_abs_winner = false;
        slot = trampoline_pool().alloc_any(
            PROT_READ | PROT_EXEC,
            [&](uintptr_t hint) -> bool {
              arm32::Plan cand{};
              const bool ok = arm32::plan(target_bytes, max_readable, target_address,
                                          hint + call_original_offset, 512U - call_original_offset,
                                          cand_patch_size, thumb, &cand) == arm32::Error::None;
              if (ok) {
                plan = cand;
                have_abs_winner = true;
              } else if (!have_abs_winner) {
                plan = cand;
              }
              return ok;
            },
            allow_pool_reuse, tx_tid);
        if (slot) {
          patch_size = cand_patch_size;
          relative = false;
          selected_path = YUKIIHOOK_C_PATH_A32_FAR_ABS;
        } else {
          last_error = plan.error != arm32::Error::None ? plan.error : arm32::Error::Mapping;
          last_stage = YUKIIHOOK_C_STAGE_ALLOC_TRAMPOLINE;
        }
      }
    }
  }

  // Bounded whole-function relocation when interior branches or exclusive ops block standard jumps.
  if (!slot && !parsed.force_trap && inst_rec == nullptr &&
      (last_error == arm32::Error::InteriorBranch || needs_whole_func_exclusive) &&
      bounds.have_symbol_size && bounds.symbol_size >= 4U &&
      bounds.symbol_size <= arm32::kMaxWholeFuncBytes && code_avail >= bounds.symbol_size &&
      page_range_executable(target_address, bounds.symbol_size)) {
    auto arm32_wf_concurrent_ok = [&](const arm32::WholeFuncPlan& wp, size_t pbytes,
                                      bool multi_insn_patch) noexcept -> bool {
      if (wp.has_calls && bounds.has_lsda) return false;
      if (!single_thread && wp.has_calls) {
        if (multi_insn_patch) return false;
        if (thumb && (wp.count == 0U || wp.instructions[0].width != 4U)) return false;
        for (size_t i = 0U; i < wp.count; ++i) {
          const auto& insn = wp.instructions[i];
          const arm32::Kind k =
              insn.kind == arm32::Kind::ThumbItSingle ? insn.it_single_kind : insn.kind;
          if (arm32::is_direct_branch_kind(k)) {
            const uintptr_t raw_t = static_cast<uintptr_t>(insn.target) & ~uintptr_t{1};
            if (raw_t >= target_address && raw_t < target_address + pbytes) return false;
          }
        }
      }
      return true;
    };
    if (parsed.prefer_relative && effective_max_patch >= 4U) {
      const uintptr_t reach = thumb ? 0x00fffff0U : 0x01fffff0U;
      const uintptr_t min_addr = target_address > reach ? target_address - reach : page_size;
      const uintptr_t max_addr =
          target_address <= UINT32_MAX - reach ? target_address + reach : UINT32_MAX;
      bool have_wf_a32_near = false;
      slot = trampoline_pool().alloc_near(
          min_addr, max_addr, target_address, PROT_READ | PROT_EXEC,
          [&](uintptr_t hint) -> bool {
            if (hint > UINT32_MAX - 512U) return false;
            const bool jump_ok = thumb
                                     ? arm32::t32_b_reachable(static_cast<uint32_t>(target_address),
                                                              static_cast<uint32_t>(hint))
                                     : arm32::a32_b_reachable(static_cast<uint32_t>(target_address),
                                                              static_cast<uint32_t>(hint));
            if (!jump_ok) return false;
            arm32::WholeFuncPlan cand{};
            const bool ok =
                arm32::plan_whole_leaf_function(
                    target_bytes, bounds.symbol_size, target_address, hint + call_original_offset,
                    512U - call_original_offset, 4U, thumb, &cand) == arm32::Error::None &&
                arm32_wf_concurrent_ok(cand, 4U, false);
            if (ok) {
              whole_plan = cand;
              have_wf_a32_near = true;
            } else if (!have_wf_a32_near) {
              whole_plan = cand;
            }
            return ok;
          },
          allow_pool_reuse, parsed.allow_elf_gaps, allow_dead_init, allow_dl_iterate, tx_tid);
      if (slot) {
        patch_size = 4U;
        relative = true;
        use_whole_func = true;
        selected_path = YUKIIHOOK_C_PATH_A32_WHOLE_FUNC;
      }
    }
    if (!slot) {
      const size_t abs_sz = absolute_jump_size(target_address, thumb);
      if (effective_max_patch >= abs_sz && bounds.symbol_size >= abs_sz) {
        bool have_wf_a32_any = false;
        slot = trampoline_pool().alloc_any(
            PROT_READ | PROT_EXEC,
            [&](uintptr_t hint) -> bool {
              if (hint > UINT32_MAX - 512U) return false;
              arm32::WholeFuncPlan cand{};
              const bool ok =
                  arm32::plan_whole_leaf_function(
                      target_bytes, bounds.symbol_size, target_address, hint + call_original_offset,
                      512U - call_original_offset, abs_sz, thumb, &cand) == arm32::Error::None &&
                  arm32_wf_concurrent_ok(cand, abs_sz, true);
              if (ok) {
                whole_plan = cand;
                have_wf_a32_any = true;
              } else if (!have_wf_a32_any) {
                whole_plan = cand;
              }
              return ok;
            },
            allow_pool_reuse, tx_tid);
        if (slot) {
          patch_size = abs_sz;
          relative = false;
          use_whole_func = true;
          selected_path = YUKIIHOOK_C_PATH_A32_WHOLE_FUNC;
        }
      }
    }
  }

  // 2B (Thumb) / 4B (A32) UDF hardware trap + SIGILL rt_sigreturn redirect fallback.
  if (!slot && trap_allowed && effective_max_patch >= (thumb ? 2U : 4U)) {
    const size_t min_steal = thumb ? 2U : 4U;
    if (max_readable >= min_steal && page_range_executable(target_address, min_steal)) {
      const arm32::Error analyzed =
          arm32::analyze(target_bytes, max_readable, target_address, min_steal, thumb, &plan);
      if (analyzed != arm32::Error::None) {
        last_error = analyzed;
        last_stage = YUKIIHOOK_C_STAGE_ANALYZE;
      } else if (plan.copied_size > symbol_limit) {
        last_error = arm32::Error::SymbolTooShort;
        last_stage = YUKIIHOOK_C_STAGE_BOUNDS;
      } else if (arm32::has_interior_branch(target_bytes, scan_bytes, target_address,
                                            plan.copied_size, thumb)) {
        last_error = arm32::Error::InteriorBranch;
        last_stage = YUKIIHOOK_C_STAGE_INTERIOR_BRANCH;
      } else {
        bool have_trap_a32 = false;
        slot = trampoline_pool().alloc_any(
            PROT_READ | PROT_EXEC,
            [&](uintptr_t hint) -> bool {
              if (hint > UINT32_MAX - 512U) return false;
              arm32::Plan cand{};
              const bool ok = arm32::plan(target_bytes, max_readable, target_address,
                                          hint + call_original_offset, 512U - call_original_offset,
                                          min_steal, thumb, &cand) == arm32::Error::None;
              if (ok) {
                plan = cand;
                have_trap_a32 = true;
              } else if (!have_trap_a32) {
                plan = cand;
              }
              return ok;
            },
            allow_pool_reuse, tx_tid);
        if (slot) {
          patch_size = min_steal;
          relative = false;
          is_trap_entry = true;
          selected_path = YUKIIHOOK_C_PATH_A32_TRAP;
        } else {
          last_error = plan.error != arm32::Error::None ? plan.error : arm32::Error::Mapping;
          last_stage = YUKIIHOOK_C_STAGE_ALLOC_TRAMPOLINE;
        }
      }
    }
  }

  if (!slot) {
    const int32_t rc = map_arm32_error(last_error);
    if (parsed.diagnostics != nullptr && plan.error != arm32::Error::None) {
      parsed.diagnostics->failing_insn_offset = plan.failing_offset;
      parsed.diagnostics->failing_insn_bits = plan.failing_bits;
    }
    set_diag_result(parsed.diagnostics, rc, last_stage);
    uint32_t orig_w[2] = {};
    memcpy(orig_w, target_bytes, max_readable < 8U ? max_readable : 8U);
    recorder::record_event(
        inst_rec != nullptr ? YUKIIHOOK_C_REC_INSTRUMENT : YUKIIHOOK_C_REC_INSTALL, rc, last_stage,
        0U, 0U, target_address, 0U, caller_pc, orig_w, nullptr, nullptr);
    return rc;
  }

  const size_t planned_code_size = is_caller_lr_thunk
                                       ? (thumb ? 92U : 88U)
                                       : (use_whole_func ? whole_plan.code_size : plan.code_size);
  const size_t diag_copied_size = use_whole_func ? whole_plan.copied_size : plan.copied_size;
  const size_t saved_bytes = use_whole_func ? patch_size : plan.copied_size;
  const size_t wf_guard_span =
      bounds.have_exact_symbol_size ? bounds.symbol_size : whole_plan.copied_size;
  const size_t guard_span = use_whole_func
                                ? wf_guard_span
                                : (plan.copied_size > patch_size ? plan.copied_size : patch_size);

  if (parsed.diagnostics != nullptr) {
    parsed.diagnostics->selected_path = selected_path;
    parsed.diagnostics->patched_size = patch_size;
    parsed.diagnostics->copied_size = diag_copied_size;
  }

  if (saved_bytes > sizeof(out->saved) || !page_range_executable(target_address, saved_bytes)) {
    set_diag_result(parsed.diagnostics, YUKIIHOOK_C_INSUFFICIENT_CAPACITY, YUKIIHOOK_C_STAGE_BOUNDS,
                    selected_path);
    return YUKIIHOOK_C_INSUFFICIENT_CAPACITY;
  }

  const uintptr_t base_addr = reinterpret_cast<uintptr_t>(slot.get());
  const uintptr_t orig_callable = base_addr + call_original_offset + (thumb ? 1U : 0U);
  const size_t trampoline_size = call_original_offset + planned_code_size;
  uint8_t staging[512]{};
  if (trampoline_size > sizeof(staging)) {
    set_diag_result(parsed.diagnostics, YUKIIHOOK_C_INSUFFICIENT_CAPACITY,
                    YUKIIHOOK_C_STAGE_COMMIT_TRAMPOLINE, selected_path);
    return YUKIIHOOK_C_INSUFFICIENT_CAPACITY;
  }

  EntryProxyHolder proxy{};
  auto cleanup_proxy = [&]() noexcept { proxy.reset(); };
  void* effective_replacement = replacement;
  if (need_proxy) {
    const int32_t prc = proxy.init(replacement, orig_callable, closure_user_data, target_address,
                                   bounds.provider_instance_token, false, has_closure,
                                   parsed.no_reentrant, need_exit_proxy, allow_pool_reuse,
                                   pool_cmode, reinterpret_cast<uint32_t*>(target_address), thumb,
                                   parsed, selected_path, out, &effective_replacement);
    if (prc != YUKIIHOOK_C_SUCCESS) return prc;
  }

  out->phase = HookPhase::Prepared;
  if (inst_rec != nullptr) {
#if YUKIIHOOK_ENABLE_INSTRUMENT
    emit_arm32_instrument_stub(staging, inst_rec, thumb);
#endif
  } else {
    emit_arm32_entry_stub(staging, reinterpret_cast<uintptr_t>(effective_replacement), thumb);
  }

  arm32::Error emitted = arm32::Error::None;
  if (is_caller_lr_thunk) {
    (void)emit_arm32_caller_lr_trampoline(staging + call_original_offset, lr_thunk_reg,
                                          target_address, lr_thunk_callee, thumb);
  } else {
    emitted =
        use_whole_func
            ? arm32::emit_whole_leaf_function(
                  whole_plan, target_address, base_addr + call_original_offset,
                  staging + call_original_offset, sizeof(staging) - call_original_offset)
            : arm32::emit(plan, target_address, base_addr + call_original_offset,
                          staging + call_original_offset, sizeof(staging) - call_original_offset);
  }
  if (emitted != arm32::Error::None) {
    cleanup_proxy();
    out->phase = HookPhase::Released;
    const int32_t rc = map_arm32_error(emitted);
    set_diag_result(parsed.diagnostics, rc, YUKIIHOOK_C_STAGE_COMMIT_TRAMPOLINE, selected_path);
    return rc;
  }
  bool commit_indeterminate = false;
  if (!trampoline_pool().commit_slot(slot, staging, trampoline_size, &commit_indeterminate,
                                     pool_cmode)) {
    cleanup_proxy();
    if (commit_indeterminate) {
      (void)slot.release();
      return mark_commit_indeterminate(out, reinterpret_cast<uint32_t*>(target_address), thumb,
                                       parsed, selected_path);
    }
    out->phase = HookPhase::Released;
    set_diag_result(parsed.diagnostics, YUKIIHOOK_C_TRAMPOLINE_PROTECTION,
                    YUKIIHOOK_C_STAGE_COMMIT_TRAMPOLINE, selected_path);
    return YUKIIHOOK_C_TRAMPOLINE_PROTECTION;
  }

  uint8_t patch[12] = {};
  if (is_trap_entry) {
    if (thumb) {
      const uint16_t udf16 = trap_dispatch::kT16TrapUdf;
      memcpy(patch, &udf16, sizeof(udf16));
    } else {
      const uint32_t udf32 = trap_dispatch::kA32TrapUdf;
      memcpy(patch, &udf32, sizeof(udf32));
    }
  } else if (is_deflector_entry) {
    (void)arm32::emit_thumb_deflector_jump(patch, sizeof(patch), target_address,
                                           deflector_cave.addr);
  } else if (relative) {
    const uintptr_t branch_dst =
        island_slot ? reinterpret_cast<uintptr_t>(island_slot.get()) : base_addr;
    emit_relative_jump(patch, target_address, branch_dst, thumb);
  } else {
    emit_absolute_jump(patch, target_address, base_addr + (thumb ? 1U : 0U), thumb);
  }
  memcpy(out->saved, target_bytes, saved_bytes);

  uintptr_t ret_guard_start = 0U;
  uintptr_t ret_guard_end = 0U;
  if (patch_size > (thumb ? 2U : 4U)) {
    const size_t insn_count = use_whole_func ? whole_plan.count : plan.count;
    for (size_t i = 0U; i < insn_count; ++i) {
      const auto& insn = use_whole_func ? whole_plan.instructions[i] : plan.instructions[i];
      const uintptr_t ret_pc = target_address + insn.offset + insn.width;
      if (ret_pc <= target_address || ret_pc >= target_address + patch_size) continue;
      const arm32::Kind k =
          insn.kind == arm32::Kind::ThumbItSingle ? insn.it_single_kind : insn.kind;
      bool it_group_call = false;
      if (k == arm32::Kind::ThumbItGroup) {
        for (size_t off = 2U; off + 2U <= insn.it_bytes_len;) {
          uint16_t hw = 0U;
          memcpy(&hw, insn.it_bytes + off, 2U);
          if (arm32::thumb_is_32bit(hw)) {
            off += 4U;
          } else {
            if ((hw & 0xff87U) == 0x4780U) {
              it_group_call = true;
              break;
            }
            off += 2U;
          }
        }
      }
      const bool is_call =
          k == arm32::Kind::ArmCall || k == arm32::Kind::ArmBlxImm || k == arm32::Kind::ThumbBl32 ||
          k == arm32::Kind::ThumbBlx32 || it_group_call ||
          (!thumb &&
           ((insn.raw & 0x0ffffff0U) == 0x012fff30U || (insn.raw & 0x0fffffffU) == 0x01a0e00fU)) ||
          (thumb && insn.width == 2U && (insn.raw & 0xff87U) == 0x4780U);
      if (is_call) {
        ret_guard_start = target_address;
        ret_guard_end = target_address + patch_size;
        break;
      }
    }
  }
  if (!in_tx && ret_guard_start < ret_guard_end &&
      current_stack_references_range(ret_guard_start, ret_guard_end)) {
    cleanup_proxy();
    out->phase = HookPhase::Released;
    set_diag_result(parsed.diagnostics, YUKIIHOOK_C_CONCURRENT_UNSAFE,
                    YUKIIHOOK_C_STAGE_PATCH_BYTES, selected_path);
    return YUKIIHOOK_C_CONCURRENT_UNSAFE;
  }

  const size_t reserve_size =
      use_whole_func ? guard_span : (saved_bytes > patch_size ? saved_bytes : patch_size);
  const int32_t reserve_rc = target_registry_reserve(target_address, reserve_size, out);
  if (reserve_rc != YUKIIHOOK_C_SUCCESS) {
    cleanup_proxy();
    out->phase = HookPhase::Released;
    set_diag_result(parsed.diagnostics, reserve_rc, YUKIIHOOK_C_STAGE_RESERVE_TARGET,
                    selected_path);
    return reserve_rc;
  }

  bool sync_concurrent_rejected = false;
  if (!prepare_instruction_sync(target_address, patch_size, &out->sync_plan,
                                parsed.allow_tango_multithread, &sync_concurrent_rejected)) {
    cleanup_proxy();
    target_registry_release_owner(out);
    out->phase = HookPhase::Released;
    const int32_t rc = sync_concurrent_rejected ? YUKIIHOOK_C_CONCURRENT_UNSAFE
                                                : YUKIIHOOK_C_TRAMPOLINE_PROTECTION;
    set_diag_result(parsed.diagnostics, rc, YUKIIHOOK_C_STAGE_PREPARE_SYNC, selected_path);
    return rc;
  }

  uint64_t trap_gen = 0U;
  if (is_trap_entry && !trap_dispatch::register_trap(target_address, base_addr | (thumb ? 1U : 0U),
                                                     true, &trap_gen)) {
    cleanup_proxy();
    target_registry_release_owner(out);
    out->phase = HookPhase::Released;
    set_diag_result(parsed.diagnostics, YUKIIHOOK_C_OUT_OF_MEMORY, YUKIIHOOK_C_STAGE_PREPARE_SYNC,
                    selected_path);
    return YUKIIHOOK_C_OUT_OF_MEMORY;
  }

  const uintptr_t deflector_key = arm32_deflector::make_return_key(target_address);
  uint64_t deflector_gen = 0ULL;
  if (is_deflector_entry) {
    ensure_a32_vfp_mode_initialized();
    const uint32_t cid = deflector_cave.release();
    if (!arm32_deflector::register_route(deflector_key, base_addr | uintptr_t{1}, cid,
                                         &deflector_gen)) {
      arm32_deflector::release_cave_ref(cid, true);
      cleanup_proxy();
      target_registry_release_owner(out);
      out->phase = HookPhase::Released;
      set_diag_result(parsed.diagnostics, YUKIIHOOK_C_OUT_OF_MEMORY, YUKIIHOOK_C_STAGE_PREPARE_SYNC,
                      selected_path);
      return YUKIIHOOK_C_OUT_OF_MEMORY;
    }
  }

  uint64_t lease_token = 0U;
  if (!out->skip_provider_lease && bounds.provider_instance_token != 0U) {
    if (!image_provider_detail::try_acquire_lease_if_supported(
            bounds.provider_instance_token, bounds.provider_namespace_id, &lease_token)) {
      if (is_trap_entry) trap_dispatch::unregister_trap(target_address, trap_gen);
      if (is_deflector_entry)
        arm32_deflector::release_route_immediate(deflector_key, deflector_gen);
      cleanup_proxy();
      target_registry_release_owner(out);
      out->phase = HookPhase::Released;
      set_diag_result(parsed.diagnostics, YUKIIHOOK_C_CONCURRENT_UNSAFE,
                      YUKIIHOOK_C_STAGE_RESERVE_TARGET, selected_path);
      return YUKIIHOOK_C_CONCURRENT_UNSAFE;
    }
  }

  void* const prev_trampoline_slot =
      parsed.pre_publish_trampoline_slot != nullptr
          ? __atomic_load_n(parsed.pre_publish_trampoline_slot, __ATOMIC_RELAXED)
          : nullptr;
  void* const prev_entry_slot =
      parsed.pre_publish_entry_slot != nullptr
          ? __atomic_load_n(parsed.pre_publish_entry_slot, __ATOMIC_RELAXED)
          : nullptr;
  publish_pointer_slot(parsed.pre_publish_trampoline_slot, orig_callable);
  publish_pointer_slot(parsed.pre_publish_entry_slot, orig_callable);

  out->target = reinterpret_cast<uint32_t*>(target_address);
  memcpy(out->patch, patch, patch_size);
  out->patched_size = static_cast<uint8_t>(patch_size);
  out->saved_size = static_cast<uint8_t>(saved_bytes);
  out->thumb = thumb;
  out->is_deflector = is_deflector_entry;
  out->deflector_gen = deflector_gen;
  out->is_trap = is_trap_entry;
  out->trap_gen = trap_gen;
  out->whole_func_guard_size = use_whole_func ? static_cast<uint16_t>(guard_span) : 0U;
  out->tramp_code_off = static_cast<uint16_t>(call_original_offset);
  out->tramp_code_size = static_cast<uint16_t>(planned_code_size);
  out->copied_size = static_cast<uint16_t>(diag_copied_size);
  out->tramp_cont_off =
      (!is_caller_lr_thunk && !use_whole_func && plan.needs_continuation && plan.count != 0U)
          ? static_cast<uint16_t>(plan.offsets[plan.count - 1U] + plan.lengths[plan.count - 1U])
          : 0U;
  if (is_caller_lr_thunk) {
    out->reloc_map_count = 1U;
    out->reloc_src_off[0] = 0U;
    out->reloc_dst_off[0] = 0U;
  } else if (use_whole_func) {
    const uint8_t rcount = whole_plan.count < 64U ? whole_plan.count : 64U;
    out->reloc_map_count = rcount;
    for (uint8_t k = 0U; k < rcount; ++k) {
      out->reloc_src_off[k] = whole_plan.instructions[k].offset;
      out->reloc_dst_off[k] = whole_plan.offsets[k];
    }
  } else {
    const uint8_t rcount = plan.count < 64U ? plan.count : 64U;
    out->reloc_map_count = rcount;
    for (uint8_t k = 0U; k < rcount; ++k) {
      out->reloc_src_off[k] = plan.instructions[k].offset;
      out->reloc_dst_off[k] = plan.offsets[k];
    }
  }
  out->backend = parsed.backend;
  out->provider_instance_token = bounds.provider_instance_token;
  out->provider_lease_token = lease_token;

  const bool single_word_atomic = (!thumb && patch_size == 4U && (target_address & 3U) == 0U) ||
                                  (thumb && patch_size == 2U && (target_address & 1U) == 0U);
  if (current_thread_in_transaction()) {
    out->trampoline = slot.release(&out->trampoline_pooled, &out->trampoline_pool_gen);
    if (island_slot) {
      out->island =
          island_slot.release(&out->island_pooled, &out->island_mini, &out->island_pool_gen);
    }
    return stage_hook_in_transaction(out, proxy.rec, proxy.stub, proxy.stub_gen, proxy.stub_pooled,
                                     inst_rec, orig_callable, target_address, 0U, patch_size,
                                     target_address, target_address + guard_span, ret_guard_start,
                                     ret_guard_end, single_word_atomic, selected_path, caller_pc,
                                     parsed, prev_trampoline_slot, prev_entry_slot, out_original);
  }

  return commit_and_publish_direct_hook(
      out, slot.get(), proxy, inst_rec, orig_callable, target_address, base_addr, target_address,
      reinterpret_cast<const uint8_t*>(out->saved), patch, patch_size, patch_size, saved_bytes,
      guard_span, single_word_atomic, thumb, target_address, deflector_key, lease_token,
      ret_guard_start, ret_guard_end, selected_path, caller_pc, parsed, prev_trampoline_slot,
      prev_entry_slot, out_original, [&]() noexcept {
        out->trampoline = slot.release(&out->trampoline_pooled, &out->trampoline_pool_gen);
        if (island_slot) {
          out->island =
              island_slot.release(&out->island_pooled, &out->island_mini, &out->island_pool_gen);
        }
      });

#elif defined(__linux__) && (YUKIIHOOK_ARCH_X64 || YUKIIHOOK_ARCH_X86)
  yukiihook_c_install_diagnostics local_diag{};
  local_diag.struct_size = sizeof(local_diag);
  yukiihook_c_install_options local_options{};
  const yukiihook_c_install_options* effective_options = options;
  const yukiihook_c_install_diagnostics* effective_diag = parsed.diagnostics;
  if (effective_diag == nullptr) {
    if (options != nullptr) {
      (void)copy_install_options_prefix(options, &local_options);
    } else {
      local_options.flags = YUKIIHOOK_C_INSTALL_PREFER_RELATIVE;
    }
    local_options.struct_size = sizeof(local_options);
    local_options.diagnostics = &local_diag;
    effective_options = &local_options;
    effective_diag = &local_diag;
  }
#if YUKIIHOOK_ARCH_X64
  const int32_t result =
      install_x64_inline(target, replacement, has_closure, closure_user_data, effective_options,
                         out, out_original, 0U, nullptr, inst_rec, caller_holds_engine_lock);
#else
  const int32_t result =
      install_x86_inline(target, replacement, has_closure, closure_user_data, effective_options,
                         out, out_original, 0U, inst_rec, caller_holds_engine_lock);
#endif
  // Prepared hooks become observable only when their transaction commits.
  if (result == YUKIIHOOK_C_SUCCESS && out->phase == HookPhase::Prepared) return result;
  uint32_t original_words[2]{};
  const size_t recorded_size =
      out->copied_size < sizeof(original_words) ? out->copied_size : sizeof(original_words);
  memcpy(original_words, out->saved, recorded_size);
  recorder::record_event(inst_rec != nullptr ? YUKIIHOOK_C_REC_INSTRUMENT : YUKIIHOOK_C_REC_INSTALL,
                         result, effective_diag->stage, effective_diag->selected_path,
                         out->patched_size, reinterpret_cast<uintptr_t>(target),
                         reinterpret_cast<uintptr_t>(out->trampoline), caller_pc, original_words,
                         nullptr, nullptr);
  return result;
#else
  (void)target;
  (void)replacement;
  (void)has_closure;
  (void)closure_user_data;
  (void)inst_rec;
  (void)out;
  set_diag_result(parsed.diagnostics, YUKIIHOOK_C_UNSUPPORTED_ARCHITECTURE,
                  YUKIIHOOK_C_STAGE_VALIDATE);
  recorder::record_event(YUKIIHOOK_C_REC_INSTALL, YUKIIHOOK_C_UNSUPPORTED_ARCHITECTURE,
                         YUKIIHOOK_C_STAGE_VALIDATE, 0U, 0U, reinterpret_cast<uintptr_t>(target),
                         0U, caller_pc, nullptr, nullptr, nullptr);
  return YUKIIHOOK_C_UNSUPPORTED_ARCHITECTURE;
#endif
}

}  // namespace yukiihook::detail::engine_internal

namespace yukiihook::detail {
using namespace engine_internal;

int32_t install_direct(void* target, void* replacement, const yukiihook_c_install_options* options,
                       yukiihook_c_hook* out, void** out_original, uintptr_t caller_pc) noexcept {
  if (caller_pc == 0U) {
    caller_pc = strip_pac_insn_ptr(reinterpret_cast<uintptr_t>(__builtin_return_address(0)));
  }
  return install_direct_impl(target, replacement, false, nullptr, nullptr, options, out,
                             out_original, caller_pc);
}

int32_t install_closure_direct(void* target, void* replacement, void* user_data,
                               const yukiihook_c_install_options* options, yukiihook_c_hook* out,
                               void** out_original, uintptr_t caller_pc) noexcept {
  if (caller_pc == 0U) {
    caller_pc = strip_pac_insn_ptr(reinterpret_cast<uintptr_t>(__builtin_return_address(0)));
  }
  return install_direct_impl(target, replacement, true, user_data, nullptr, options, out,
                             out_original, caller_pc);
}

int32_t install_instrument(void* address, yukiihook_c_instrument_fn callback, void* user_data,
                           const yukiihook_c_install_options* options, yukiihook_c_hook* out,
                           uintptr_t caller_pc) noexcept {
#if !YUKIIHOOK_ENABLE_INSTRUMENT
  (void)address;
  (void)callback;
  (void)user_data;
  (void)out;
  (void)caller_pc;
  record_early_diag(options, YUKIIHOOK_C_FEATURE_DISABLED, YUKIIHOOK_C_STAGE_VALIDATE);
  return YUKIIHOOK_C_FEATURE_DISABLED;
#else
  if (caller_pc == 0U) {
    caller_pc = strip_pac_insn_ptr(reinterpret_cast<uintptr_t>(__builtin_return_address(0)));
  }
  if (address == nullptr || callback == nullptr || out == nullptr) {
    record_early_diag(options, YUKIIHOOK_C_NULL_POINTER, YUKIIHOOK_C_STAGE_VALIDATE);
    return YUKIIHOOK_C_NULL_POINTER;
  }
#if YUKIIHOOK_ARCH_SUPPORTED
  const int32_t prepared = prepare_engine_dispatch();
  if (prepared != YUKIIHOOK_C_SUCCESS) {
    record_early_diag(options, prepared, YUKIIHOOK_C_STAGE_VALIDATE);
    return prepared;
  }
  auto* inst_rec = arena::alloc_obj<InstrumentRecord>();
  if (inst_rec == nullptr) {
    record_early_diag(options, YUKIIHOOK_C_OUT_OF_MEMORY, YUKIIHOOK_C_STAGE_ALLOC_TRAMPOLINE);
    return YUKIIHOOK_C_OUT_OF_MEMORY;
  }
  inst_rec->callback = reinterpret_cast<yukiihook_c_instrument_fn>(
      strip_pac_insn_ptr(reinterpret_cast<uintptr_t>(callback)));
  inst_rec->user_data = user_data;
  const int32_t rc = install_direct_impl(address, nullptr, false, nullptr, inst_rec, options, out,
                                         nullptr, caller_pc);
  if (rc != YUKIIHOOK_C_SUCCESS && out->instrument_record == nullptr) {
    arena::free_obj(inst_rec);
  }
  return rc;
#else
  (void)user_data;
  return install_direct_impl(address, reinterpret_cast<void*>(callback), false, nullptr, nullptr,
                             options, out, nullptr, caller_pc);
#endif
#endif
}

int32_t inspect_target_stub(const void* target, yukiihook_c_stub_info* out_info) noexcept {
  if (target == nullptr || out_info == nullptr) return YUKIIHOOK_C_NULL_POINTER;
  if (out_info->struct_size != sizeof(*out_info)) return YUKIIHOOK_C_INVALID_ARGUMENT;
#if !defined(__aarch64__) && !defined(__arm__) && !YUKIIHOOK_ARCH_X64 && !YUKIIHOOK_ARCH_X86
  return YUKIIHOOK_C_UNSUPPORTED_ARCHITECTURE;
#else
  yukiihook_c_stub_info tmp{};
  tmp.struct_size = out_info->struct_size;
#if defined(__aarch64__)
  tmp.arch = YUKIIHOOK_C_ARCH_ARM64;
  const uintptr_t addr = strip_pac_insn_ptr(reinterpret_cast<uintptr_t>(target));
  if ((addr & 3U) != 0U || !page_range_executable(addr, 4U)) return YUKIIHOOK_C_INVALID_ARGUMENT;
  tmp.is_yukiihook_owned = target_registry_contains_target(addr) ? 1U : 0U;
  uint8_t buf[64]{};
  const size_t avail = read_stub_window(addr, buf);
  if (avail == 0U) return YUKIIHOOK_C_PERMISSION_DENIED;
  a64::StubInfo stub{};
  if (a64::classify_stub(buf, avail, addr, &stub)) {
    tmp.kind = static_cast<uint32_t>(stub.kind);
    tmp.stub_size = stub.stub_size;
    uintptr_t dst = stub.target;
    if (dst == 0U && stub.got_addr != 0U) {
      uintptr_t ptr = 0U;
      if (sig_guard::safe_read_bytes(stub.got_addr, &ptr, sizeof(ptr))) dst = ptr;
    }
    tmp.target_address = reinterpret_cast<void*>(strip_pac_insn_ptr(dst));
  }
#elif defined(__arm__)
  tmp.arch = YUKIIHOOK_C_ARCH_ARM32;
  const uintptr_t callable = reinterpret_cast<uintptr_t>(target);
  const bool thumb = (callable & 1U) != 0U;
  const uintptr_t raw = callable & ~uintptr_t{1};
  if ((!thumb && (raw & 3U) != 0U) || !page_range_executable(raw, thumb ? 2U : 4U)) {
    return YUKIIHOOK_C_INVALID_ARGUMENT;
  }
  tmp.is_yukiihook_owned = target_registry_contains_target(raw) ? 1U : 0U;
  uint8_t buf[64]{};
  const size_t avail = read_stub_window(raw, buf);
  if (avail == 0U) return YUKIIHOOK_C_PERMISSION_DENIED;
  arm32::StubInfo stub{};
  if (arm32::classify_stub(buf, avail, raw, thumb, &stub)) {
    tmp.kind = static_cast<uint32_t>(stub.kind);
    tmp.stub_size = stub.stub_size;
    uintptr_t dst = stub.target;
    if (dst == 0U && stub.got_addr != 0U) {
      uint32_t ptr32 = 0U;
      if (sig_guard::safe_read_bytes(stub.got_addr, &ptr32, sizeof(ptr32))) dst = ptr32;
    }
    tmp.target_address = reinterpret_cast<void*>(dst);
  }
#else
  const uintptr_t addr = reinterpret_cast<uintptr_t>(target);
  if (!page_range_executable(addr, 1U)) return YUKIIHOOK_C_INVALID_ARGUMENT;
  tmp.arch = YUKIIHOOK_ARCH_X64 ? YUKIIHOOK_C_ARCH_X64 : YUKIIHOOK_C_ARCH_X86;
  tmp.is_yukiihook_owned = target_registry_contains_target(addr) ? 1U : 0U;
  uint8_t buf[64]{};
  const size_t avail = read_stub_window(addr, buf);
  if (avail == 0U) return YUKIIHOOK_C_PERMISSION_DENIED;

  size_t off = 0U;
  constexpr uint8_t endbr_last = YUKIIHOOK_ARCH_X64 ? 0xfaU : 0xfbU;
  if (avail >= 4U && buf[0] == 0xf3U && buf[1] == 0x0fU && buf[2] == 0x1eU && buf[3] == endbr_last)
    off = 4U;
  if (off < avail && addr <= UINTPTR_MAX - off) {
    namespace x86 = arch::x86;
    constexpr auto mode = YUKIIHOOK_ARCH_X64 ? x86::Mode::kX64 : x86::Mode::kX86;
    x86::DecodedInsn insn{};
    if (x86::decode_one(mode, buf + off, avail - off, addr + off, &insn) == x86::Error::kNone) {
      const uint8_t opcode = buf[off];
#if YUKIIHOOK_ARCH_X64
      // push imm32; mov dword ptr [rsp+4], imm32; ret builds a full address
      // on the regular stack. This describes the byte shape, not CET safety.
      if (opcode == 0x68U && avail - off >= 14U && insn.length == 5U && buf[off + 5U] == 0xc7U &&
          buf[off + 6U] == 0x44U && buf[off + 7U] == 0x24U && buf[off + 8U] == 0x04U &&
          buf[off + 13U] == 0xc3U) {
        uint32_t low = 0U, high = 0U;
        memcpy(&low, buf + off + 1U, sizeof(low));
        memcpy(&high, buf + off + 9U, sizeof(high));
        tmp.kind = YUKIIHOOK_C_STUB_LITERAL_JUMP;
        tmp.stub_size = static_cast<uint32_t>(off + 14U);
        tmp.target_address = reinterpret_cast<void*>((static_cast<uint64_t>(high) << 32U) | low);
      } else
#endif
          if ((opcode == 0xe9U || opcode == 0xebU) && insn.reference == x86::Reference::kBranch &&
              !insn.is_pointer_load) {
        tmp.kind = YUKIIHOOK_C_STUB_DIRECT_BRANCH;
        tmp.stub_size = static_cast<uint32_t>(off + insn.length);
        tmp.target_address = reinterpret_cast<void*>(static_cast<uintptr_t>(insn.target));
      } else {
        // A fixed pointer-slot jump is not enough evidence to identify a PLT entry.
        const size_t bnd = opcode == 0xf2U ? 1U : 0U;
        if (avail - off >= bnd + 2U && buf[off + bnd] == 0xffU && buf[off + bnd + 1U] == 0x25U &&
            insn.length == bnd + 6U && insn.reference == x86::Reference::kBranch &&
            insn.is_pointer_load) {
          const uintptr_t slot = static_cast<uintptr_t>(insn.target);
          uintptr_t dst = 0U;
          const bool in_window = slot >= addr && slot - addr <= avail &&
                                 avail - static_cast<size_t>(slot - addr) >= sizeof(dst);
          if (in_window) {
            memcpy(&dst, buf + (slot - addr), sizeof(dst));
            tmp.target_address = reinterpret_cast<void*>(dst);
          } else if (read_executable_bytes(slot, &dst, sizeof(dst))) {
            tmp.target_address = reinterpret_cast<void*>(dst);
          }
          tmp.kind = YUKIIHOOK_C_STUB_LITERAL_JUMP;
          tmp.stub_size = static_cast<uint32_t>(off + insn.length);
          if (addr <= UINTPTR_MAX - tmp.stub_size && slot == addr + tmp.stub_size &&
              slot <= UINTPTR_MAX - sizeof(uintptr_t))
            tmp.stub_size += static_cast<uint32_t>(sizeof(uintptr_t));
        } else {
          // Restrict immediate-build recognition to exact MOV imm; JMP reg forms.
          size_t prefix = 0U;
          bool high = false;
          size_t imm_size = 4U;
#if YUKIIHOOK_ARCH_X64
          if (opcode == 0x41U || opcode == 0x48U || opcode == 0x49U) {
            prefix = 1U;
            high = (opcode & 1U) != 0U;
            imm_size = (opcode & 8U) != 0U ? 8U : 4U;
          }
#endif
          if (avail - off > prefix && buf[off + prefix] >= 0xb8U && buf[off + prefix] <= 0xbfU) {
            const size_t move_size = prefix + 1U + imm_size;
            const size_t jmp_size = high ? 3U : 2U;
            const uint8_t reg = buf[off + prefix] - 0xb8U;
            if (insn.length == move_size && avail - off >= move_size + jmp_size &&
                (!high || buf[off + move_size] == 0x41U) &&
                buf[off + move_size + (high ? 1U : 0U)] == 0xffU &&
                buf[off + move_size + (high ? 2U : 1U)] == static_cast<uint8_t>(0xe0U | reg)) {
              uint64_t immediate = 0U;
              memcpy(&immediate, buf + off + prefix + 1U, imm_size);
              tmp.kind = YUKIIHOOK_C_STUB_IMM_BUILD_JUMP;
              tmp.stub_size = static_cast<uint32_t>(off + move_size + jmp_size);
              tmp.target_address = reinterpret_cast<void*>(static_cast<uintptr_t>(immediate));
            }
          }
        }
      }
    }
  }
#endif
  *out_info = tmp;
  return YUKIIHOOK_C_SUCCESS;
#endif
}

}  // namespace yukiihook::detail

#pragma GCC visibility pop
