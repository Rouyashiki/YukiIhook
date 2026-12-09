// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Rouyashiki <https://rouyashiki.org>

#include "internal/backtracer.hpp"

#include "internal/config.hpp"

#if YUKIIHOOK_ENABLE_BACKTRACER || YUKIIHOOK_ENABLE_DWARF_SHADOW_UNWIND

#if defined(__linux__)
#include <elf.h>
#include <link.h>
#include <sys/mman.h>
#endif

#include <cstring>

#if defined(__aarch64__)
#include "arch/arm64.hpp"
#endif
#include "internal/raw_sys.hpp"
#include "internal/sig_guard.hpp"
#include "internal/system_phdr.hpp"

#pragma GCC visibility push(hidden)

namespace yukiihook::backtracer {

namespace detail {

namespace {

#if defined(__aarch64__) || defined(__arm__) || defined(__x86_64__)
[[nodiscard]] int64_t scale_uoff(uint64_t off, int64_t data_align) noexcept {
  return static_cast<int64_t>(off * static_cast<uint64_t>(data_align));
}

[[nodiscard]] int64_t scale_soff(int64_t off, int64_t data_align) noexcept {
  return static_cast<int64_t>(static_cast<uint64_t>(off) * static_cast<uint64_t>(data_align));
}

[[nodiscard]] bool execute_dwarf_cfa(const bounds_detail::VmaRange* vmas, size_t vma_count,
                                     uintptr_t start, uintptr_t end, uintptr_t loc_init,
                                     uintptr_t target_pc, uint64_t code_align, int64_t data_align,
                                     uint8_t fde_enc, uintptr_t hdr_addr, uint64_t ret_reg,
                                     const DwarfState& init_state, DwarfState* state) noexcept {
  uintptr_t cur = start;
  uintptr_t loc = loc_init;
  DwarfState stack[4]{};
  size_t stack_depth = 0U;

  while (cur < end && loc <= target_pc) {
    if (!bounds_detail::ptr_in_vmas(vmas, vma_count, cur, 1U)) return false;
    const uint8_t op = *reinterpret_cast<const uint8_t*>(cur++);
    const uint8_t hi = op & 0xc0U;
    if (hi == 0x40U) {
      loc += static_cast<uintptr_t>((op & 0x3fU) * code_align);
      continue;
    }
    if (hi == 0x80U) {
      const uint8_t reg = op & 0x3fU;
      uint64_t off = 0U;
      if (!bounds_detail::read_uleb128(vmas, vma_count, &cur, &off)) return false;
      if (reg < DwarfState::kMaxRegs) {
        state->rules[reg] = {DwarfState::RuleKind::kOffset, scale_uoff(off, data_align)};
      }
      continue;
    }
    if (hi == 0xc0U) {
      const uint8_t reg = op & 0x3fU;
      if (reg < DwarfState::kMaxRegs) state->rules[reg] = init_state.rules[reg];
      continue;
    }

    switch (op) {
      case 0x00U:  // DW_CFA_nop
        break;
      case 0x01U: {  // DW_CFA_set_loc
        uintptr_t new_loc = 0U;
        if (!bounds_detail::read_eh_encoded(vmas, vma_count, &cur, fde_enc, hdr_addr, &new_loc)) {
          return false;
        }
#if defined(__arm__)
        new_loc &= ~uintptr_t{1};
#endif
        loc = new_loc;
        break;
      }
      case 0x02U: {  // DW_CFA_advance_loc1
        if (!bounds_detail::ptr_in_vmas(vmas, vma_count, cur, 1U)) return false;
        const uint8_t d = *reinterpret_cast<const uint8_t*>(cur++);
        loc += static_cast<uintptr_t>(d * code_align);
        break;
      }
      case 0x03U: {  // DW_CFA_advance_loc2
        if (!bounds_detail::ptr_in_vmas(vmas, vma_count, cur, 2U)) return false;
        uint16_t d = 0U;
        memcpy(&d, reinterpret_cast<const void*>(cur), sizeof(d));
        cur += 2U;
        loc += static_cast<uintptr_t>(d * code_align);
        break;
      }
      case 0x04U: {  // DW_CFA_advance_loc4
        if (!bounds_detail::ptr_in_vmas(vmas, vma_count, cur, 4U)) return false;
        uint32_t d = 0U;
        memcpy(&d, reinterpret_cast<const void*>(cur), sizeof(d));
        cur += 4U;
        loc += static_cast<uintptr_t>(d * code_align);
        break;
      }
      case 0x05U: {  // DW_CFA_offset_extended
        uint64_t reg = 0U, off = 0U;
        if (!bounds_detail::read_uleb128(vmas, vma_count, &cur, &reg) ||
            !bounds_detail::read_uleb128(vmas, vma_count, &cur, &off)) {
          return false;
        }
        if (reg < DwarfState::kMaxRegs) {
          state->rules[reg] = {DwarfState::RuleKind::kOffset, scale_uoff(off, data_align)};
        }
        break;
      }
      case 0x06U: {  // DW_CFA_restore_extended
        uint64_t reg = 0U;
        if (!bounds_detail::read_uleb128(vmas, vma_count, &cur, &reg)) return false;
        if (reg < DwarfState::kMaxRegs) state->rules[reg] = init_state.rules[reg];
        break;
      }
      case 0x07U: {  // DW_CFA_undefined
        uint64_t reg = 0U;
        if (!bounds_detail::read_uleb128(vmas, vma_count, &cur, &reg)) return false;
        if (reg < DwarfState::kMaxRegs) state->rules[reg] = {DwarfState::RuleKind::kUndefined, 0};
        break;
      }
      case 0x08U: {  // DW_CFA_same_value
        uint64_t reg = 0U;
        if (!bounds_detail::read_uleb128(vmas, vma_count, &cur, &reg)) return false;
        if (reg < DwarfState::kMaxRegs) state->rules[reg] = {DwarfState::RuleKind::kSameValue, 0};
        break;
      }
      case 0x09U: {  // DW_CFA_register
        uint64_t reg1 = 0U, reg2 = 0U;
        if (!bounds_detail::read_uleb128(vmas, vma_count, &cur, &reg1) ||
            !bounds_detail::read_uleb128(vmas, vma_count, &cur, &reg2)) {
          return false;
        }
        if (reg1 < DwarfState::kMaxRegs && reg2 < DwarfState::kMaxRegs) {
          state->rules[reg1] = {DwarfState::RuleKind::kRegister, static_cast<int64_t>(reg2)};
        }
        break;
      }
      case 0x0aU:  // DW_CFA_remember_state
        if (stack_depth >= 4U) return false;
        stack[stack_depth++] = *state;
        break;
      case 0x0bU:  // DW_CFA_restore_state
        if (stack_depth == 0U) return false;
        *state = stack[--stack_depth];
        break;
      case 0x0cU: {  // DW_CFA_def_cfa
        uint64_t reg = 0U, off = 0U;
        if (!bounds_detail::read_uleb128(vmas, vma_count, &cur, &reg) ||
            !bounds_detail::read_uleb128(vmas, vma_count, &cur, &off) ||
            reg >= DwarfState::kMaxRegs) {
          return false;
        }
        state->cfa_reg = static_cast<uint8_t>(reg);
        state->cfa_offset = static_cast<int64_t>(off);
        break;
      }
      case 0x0dU: {  // DW_CFA_def_cfa_register
        uint64_t reg = 0U;
        if (!bounds_detail::read_uleb128(vmas, vma_count, &cur, &reg) ||
            reg >= DwarfState::kMaxRegs) {
          return false;
        }
        state->cfa_reg = static_cast<uint8_t>(reg);
        break;
      }
      case 0x0eU: {  // DW_CFA_def_cfa_offset
        uint64_t off = 0U;
        if (!bounds_detail::read_uleb128(vmas, vma_count, &cur, &off)) return false;
        state->cfa_offset = static_cast<int64_t>(off);
        break;
      }
      case 0x0fU:  // DW_CFA_def_cfa_expression
        return false;
      case 0x10U:    // DW_CFA_expression
      case 0x16U: {  // DW_CFA_val_expression
        uint64_t reg = 0U, len = 0U;
        if (!bounds_detail::read_uleb128(vmas, vma_count, &cur, &reg) ||
            !bounds_detail::read_uleb128(vmas, vma_count, &cur, &len) || cur > end ||
            len > end - cur) {
          return false;
        }
        cur += static_cast<uintptr_t>(len);
        if (reg == ret_reg || reg == state->cfa_reg) return false;
        if (reg < DwarfState::kMaxRegs) state->rules[reg] = {DwarfState::RuleKind::kUndefined, 0};
        break;
      }
      case 0x11U: {  // DW_CFA_offset_extended_sf
        uint64_t reg = 0U;
        int64_t off = 0;
        if (!bounds_detail::read_uleb128(vmas, vma_count, &cur, &reg) ||
            !bounds_detail::read_sleb128(vmas, vma_count, &cur, &off)) {
          return false;
        }
        if (reg < DwarfState::kMaxRegs) {
          state->rules[reg] = {DwarfState::RuleKind::kOffset, scale_soff(off, data_align)};
        }
        break;
      }
      case 0x12U: {  // DW_CFA_def_cfa_sf
        uint64_t reg = 0U;
        int64_t off = 0;
        if (!bounds_detail::read_uleb128(vmas, vma_count, &cur, &reg) ||
            !bounds_detail::read_sleb128(vmas, vma_count, &cur, &off) ||
            reg >= DwarfState::kMaxRegs) {
          return false;
        }
        state->cfa_reg = static_cast<uint8_t>(reg);
        state->cfa_offset = scale_soff(off, data_align);
        break;
      }
      case 0x13U: {  // DW_CFA_def_cfa_offset_sf
        int64_t off = 0;
        if (!bounds_detail::read_sleb128(vmas, vma_count, &cur, &off)) return false;
        state->cfa_offset = scale_soff(off, data_align);
        break;
      }
      case 0x14U: {  // DW_CFA_val_offset
        uint64_t reg = 0U, off = 0U;
        if (!bounds_detail::read_uleb128(vmas, vma_count, &cur, &reg) ||
            !bounds_detail::read_uleb128(vmas, vma_count, &cur, &off)) {
          return false;
        }
        if (reg < DwarfState::kMaxRegs) {
          state->rules[reg] = {DwarfState::RuleKind::kValOffset, scale_uoff(off, data_align)};
        }
        break;
      }
      case 0x15U: {  // DW_CFA_val_offset_sf
        uint64_t reg = 0U;
        int64_t off = 0;
        if (!bounds_detail::read_uleb128(vmas, vma_count, &cur, &reg) ||
            !bounds_detail::read_sleb128(vmas, vma_count, &cur, &off)) {
          return false;
        }
        if (reg < DwarfState::kMaxRegs) {
          state->rules[reg] = {DwarfState::RuleKind::kValOffset, scale_soff(off, data_align)};
        }
        break;
      }
      case 0x2cU:  // DW_CFA_AARCH64_negate_ra_state_with_pc
      case 0x2dU:  // DW_CFA_AARCH64_negate_ra_state
        break;
      case 0x2eU: {  // DW_CFA_GNU_args_size
        uint64_t dummy = 0U;
        if (!bounds_detail::read_uleb128(vmas, vma_count, &cur, &dummy)) return false;
        break;
      }
      case 0x2fU: {  // DW_CFA_GNU_negative_offset_extended
        uint64_t reg = 0U, off = 0U;
        if (!bounds_detail::read_uleb128(vmas, vma_count, &cur, &reg) ||
            !bounds_detail::read_uleb128(vmas, vma_count, &cur, &off)) {
          return false;
        }
        if (reg < DwarfState::kMaxRegs) {
          state->rules[reg] = {
              DwarfState::RuleKind::kOffset,
              static_cast<int64_t>(uint64_t{0U} - (off * static_cast<uint64_t>(data_align)))};
        }
        break;
      }
      default:
        return false;
    }
  }
  return true;
}
#endif

#if defined(__arm__)
[[nodiscard]] bool decode_prel31_addr(uintptr_t field_addr, uint32_t raw_word,
                                      uintptr_t* out_addr) noexcept {
  const uint32_t w = raw_word & 0x7fffffffU;
  const int32_t rel = (w & 0x40000000U) != 0U ? -static_cast<int32_t>((~w + 1U) & 0x7fffffffU)
                                              : static_cast<int32_t>(w);
  if (rel >= 0) {
    const uintptr_t mag = static_cast<uintptr_t>(rel);
    if (mag > UINTPTR_MAX - field_addr) return false;
    *out_addr = field_addr + mag;
  } else {
    const uintptr_t mag = static_cast<uintptr_t>(-static_cast<int64_t>(rel));
    if (mag > field_addr) return false;
    *out_addr = field_addr - mag;
  }
  return true;
}
#endif

#if YUKIIHOOK_ENABLE_BACKTRACER
#if defined(__aarch64__)
void restore_gcs_registers(uint64_t* regs, const a64::GcsFrameHeader& header,
                           bool listener) noexcept {
  regs[29] = header.fp;
  regs[30] = header.lr;
  regs[19] = header.x19;
  regs[20] = header.x20;
  if (listener) regs[23] = header.x23;
}
#endif

uintptr_t normalize_and_restore_pc(uintptr_t raw_pc, uintptr_t approx_sp, const UnwindHooks& hooks,
                                   uint32_t* frame_flags_out,
                                   uint64_t* a64_regs = nullptr) noexcept {
  uint32_t fflags = 0U;
  uintptr_t pc = strip_pac_insn_ptr(raw_pc);

  // Restore hijacked proxy/listener return address chain from thread shadow stack.
  for (unsigned hop = 0U; hop < 16U && hooks.shadow_frames != nullptr; ++hop) {
    const uintptr_t pc_untagged = pc & ~uintptr_t{1};
    const bool pc_is_internal =
        hooks.is_internal_pc != nullptr && hooks.is_internal_pc(pc_untagged, hooks.ctx);
#if defined(__aarch64__)
    // At the target's BLR return address the carrier belongs to this invocation,
    // including when the fiber resumes on a different pthread.
    if (a64_regs != nullptr && pc != 0U &&
        (pc == hooks.proxy_gcs_return || pc == hooks.listener_gcs_return)) {
      const bool listener = pc == hooks.listener_gcs_return;
      const uintptr_t carrier = a64_regs[listener ? 23U : 19U];
      a64::GcsFrameHeader header{};
      if (sig_guard::safe_read_bytes(carrier, &header, sizeof(header)) &&
          header.entry_sp == approx_sp && header.lr != 0U) {
        for (size_t i = 0U; i < hooks.shadow_count; ++i) {
          if (hooks.shadow_frames[i].gcs_header == carrier) hooks.shadow_frames[i].consumed = true;
        }
        restore_gcs_registers(a64_regs, header, listener);
        pc = strip_pac_insn_ptr(header.lr);
        fflags |= YUKIIHOOK_C_BT_FRAME_SHADOW_RESTORED;
        continue;
      }
    }
#endif
    size_t best_idx = SIZE_MAX;
    uintptr_t best_dist = UINTPTR_MAX;
    for (size_t i = 0U; i < hooks.shadow_count; ++i) {
      ShadowFrameEntry& sf = hooks.shadow_frames[i];
      if (sf.consumed) continue;
      const bool gcs_fp_entry = (sf.override_lr == 0U && sf.gcs_header != 0U);
      if (gcs_fp_entry) {
        if (!pc_is_internal || approx_sp == 0U) continue;
#if defined(__aarch64__)
        // Stacked proxies and listeners can all forward with the same SP.
        if (a64_regs != nullptr && a64_regs[sf.gcs_register] == sf.gcs_header) {
          best_idx = i;
          break;
        }
#endif
        const bool gcs_sp_match = approx_sp <= sf.entry_sp && sf.entry_sp - approx_sp <= 4096U;
        if (!gcs_sp_match) continue;
      } else if ((sf.override_lr & ~uintptr_t{1}) != pc_untagged) {
        continue;
      }
      uintptr_t dist = 0U;
      if (approx_sp != 0U && sf.entry_sp != 0U) {
        if (approx_sp <= sf.entry_sp) {
          dist = sf.entry_sp - approx_sp;
          if (dist > 65536U) continue;
        } else {
          dist = approx_sp - sf.entry_sp;
          if (dist > 64U) continue;
        }
      }
      if (best_idx == SIZE_MAX || dist < best_dist) {
        best_idx = i;
        best_dist = dist;
        if (dist == 0U && !gcs_fp_entry) break;
      }
    }
    if (best_idx == SIZE_MAX) break;
    ShadowFrameEntry& matched_sf = hooks.shadow_frames[best_idx];
    matched_sf.consumed = true;
#if defined(__aarch64__)
    if (a64_regs != nullptr && matched_sf.override_lr == 0U && matched_sf.gcs_header != 0U) {
      a64::GcsFrameHeader header{};
      if (sig_guard::safe_read_bytes(matched_sf.gcs_header, &header, sizeof(header))) {
        restore_gcs_registers(a64_regs, header, matched_sf.gcs_register == 23U);
      }
      if (matched_sf.entry_sp != 0U) {
        a64_regs[31] = static_cast<uint64_t>(matched_sf.entry_sp);
        approx_sp = matched_sf.entry_sp;
      }
    }
#else
    (void)a64_regs;
#endif
    pc = strip_pac_insn_ptr(matched_sf.caller_lr);
    fflags |= YUKIIHOOK_C_BT_FRAME_SHADOW_RESTORED;
  }

  // Map trampoline PC back to original target function PC.
  if (hooks.translate_trampoline != nullptr) {
    uintptr_t orig_pc = 0U;
    if (hooks.translate_trampoline(pc, &orig_pc, hooks.ctx) && orig_pc != 0U) {
      pc = orig_pc;
      fflags |= YUKIIHOOK_C_BT_FRAME_TRAMPOLINE_MAPPED;
    }
  }

  if (frame_flags_out != nullptr) *frame_flags_out |= fflags;
  return pc;
}
#endif

}  // namespace

#if defined(__aarch64__) || defined(__arm__) || defined(__x86_64__)
bool step_dwarf_eh_frame(const bounds_detail::VmaRange* vmas, size_t vma_count, uintptr_t hdr_addr,
                         uintptr_t lookup_pc, bool is_leaf_frame,
                         uint64_t regs[DwarfState::kMaxRegs], uintptr_t* next_pc_out,
                         bool* reached_end_out, bool* signal_frame_out) noexcept {
  if (reached_end_out != nullptr) *reached_end_out = false;
  if (signal_frame_out != nullptr) *signal_frame_out = false;
  if (!bounds_detail::ptr_in_vmas(vmas, vma_count, hdr_addr, 4U)) return false;
  const auto* hdr = reinterpret_cast<const uint8_t*>(hdr_addr);
  if (hdr[0] != 1U) return false;
  const uint8_t eh_ptr_enc = hdr[1];
  const uint8_t fde_cnt_enc = hdr[2];
  const uint8_t tbl_enc = hdr[3];
  uintptr_t cur = hdr_addr + 4U;
  uintptr_t eh_frame_ptr = 0U;
  uintptr_t fde_count = 0U;
  if (!bounds_detail::read_eh_encoded(vmas, vma_count, &cur, eh_ptr_enc, hdr_addr, &eh_frame_ptr) ||
      !bounds_detail::read_eh_encoded(vmas, vma_count, &cur, fde_cnt_enc, hdr_addr, &fde_count,
                                      false)) {
    return false;
  }
  if (fde_count == 0U || fde_count > 2000000U) return false;
  const uint8_t fmt = tbl_enc & 0x0fU;
  if (fmt != 0x03U && fmt != 0x0bU) return false;
  if (!bounds_detail::ptr_in_vmas(vmas, vma_count, cur, static_cast<size_t>(fde_count) * 8U)) {
    return false;
  }

  auto entry_at = [&](size_t idx, uintptr_t* pc_out, uintptr_t* fde_out) noexcept -> bool {
    uintptr_t e_cur = cur + (idx * 8U);
    if (!bounds_detail::read_eh_encoded(vmas, vma_count, &e_cur, tbl_enc, hdr_addr, pc_out)) {
      return false;
    }
#if defined(__arm__)
    *pc_out &= ~uintptr_t{1};
#endif
    if (fde_out != nullptr &&
        !bounds_detail::read_eh_encoded(vmas, vma_count, &e_cur, tbl_enc, hdr_addr, fde_out)) {
      return false;
    }
    return true;
  };

  size_t lo = 0U;
  size_t hi = static_cast<size_t>(fde_count);
  while (lo < hi) {
    const size_t mid = lo + ((hi - lo) / 2U);
    uintptr_t mid_pc = 0U;
    if (!entry_at(mid, &mid_pc, nullptr)) return false;
    if (mid_pc <= lookup_pc)
      lo = mid + 1U;
    else
      hi = mid;
  }
  if (lo == 0U) return false;
  uintptr_t tbl_pc = 0U;
  uintptr_t fde_addr = 0U;
  if (!entry_at(lo - 1U, &tbl_pc, &fde_addr)) return false;

  if (!bounds_detail::ptr_in_vmas(vmas, vma_count, fde_addr, 8U)) return false;
  uint32_t fde_len = 0U;
  int32_t cie_rel = 0;
  memcpy(&fde_len, reinterpret_cast<const void*>(fde_addr), sizeof(fde_len));
  memcpy(&cie_rel, reinterpret_cast<const void*>(fde_addr + 4U), sizeof(cie_rel));
  if (fde_len < 8U || fde_len == 0xffffffffU || cie_rel == 0) return false;
  uintptr_t cie_addr = 0U;
  if (cie_rel > 0) {
    const uintptr_t mag = static_cast<uintptr_t>(cie_rel);
    if (mag > fde_addr + 4U) return false;
    cie_addr = (fde_addr + 4U) - mag;
  } else {
    const uintptr_t mag = static_cast<uintptr_t>(-static_cast<int64_t>(cie_rel));
    if (mag > UINTPTR_MAX - (fde_addr + 4U)) return false;
    cie_addr = (fde_addr + 4U) + mag;
  }
  const uintptr_t fde_end = fde_addr + 4U + fde_len;
  if (!bounds_detail::ptr_in_vmas(vmas, vma_count, cie_addr, 9U)) return false;
  uint32_t cie_len = 0U, cie_id = 0U;
  memcpy(&cie_len, reinterpret_cast<const void*>(cie_addr), sizeof(cie_len));
  memcpy(&cie_id, reinterpret_cast<const void*>(cie_addr + 4U), sizeof(cie_id));
  if (cie_len < 5U || cie_len == 0xffffffffU || cie_id != 0U) return false;
  const uintptr_t cie_end = cie_addr + 4U + cie_len;
  if (!bounds_detail::ptr_in_vmas(vmas, vma_count, cie_addr,
                                  static_cast<size_t>(cie_end - cie_addr)) ||
      !bounds_detail::ptr_in_vmas(vmas, vma_count, fde_addr,
                                  static_cast<size_t>(fde_end - fde_addr))) {
    return false;
  }

  const uint8_t version = *reinterpret_cast<const uint8_t*>(cie_addr + 8U);
  if (version != 1U && version != 3U && version != 4U) return false;
  uintptr_t cie_cur = cie_addr + 9U;
  char aug[16]{};
  size_t aug_len = 0U;
  for (;;) {
    if (cie_cur >= cie_end) return false;
    const char ch = *reinterpret_cast<const char*>(cie_cur++);
    if (ch == '\0') break;
    if (aug_len + 1U < sizeof(aug)) aug[aug_len++] = ch;
  }
  if (version == 4U) {
    if (cie_cur + 2U > cie_end) return false;
    cie_cur += 2U;
  }
  uint64_t code_align = 0U;
  int64_t data_align = 0;
  uint64_t ret_reg = 0U;
  if (!bounds_detail::read_uleb128(vmas, vma_count, &cie_cur, &code_align) ||
      !bounds_detail::read_sleb128(vmas, vma_count, &cie_cur, &data_align) || code_align == 0U) {
    return false;
  }
  if (version == 1U) {
    if (cie_cur >= cie_end) return false;
    ret_reg = *reinterpret_cast<const uint8_t*>(cie_cur++);
  } else if (!bounds_detail::read_uleb128(vmas, vma_count, &cie_cur, &ret_reg)) {
    return false;
  }
  if (ret_reg >= DwarfState::kMaxRegs) return false;

  uint8_t fde_enc = 0x00U;
  if (aug[0] == 'z') {
    uint64_t aug_data_len = 0U;
    if (!bounds_detail::read_uleb128(vmas, vma_count, &cie_cur, &aug_data_len) ||
        cie_cur > cie_end || aug_data_len > cie_end - cie_cur) {
      return false;
    }
    const uintptr_t aug_end = cie_cur + static_cast<uintptr_t>(aug_data_len);
    uintptr_t a_cur = cie_cur;
    for (size_t i = 1U; i < aug_len; ++i) {
      if (aug[i] == 'R') {
        if (a_cur >= aug_end) return false;
        fde_enc = *reinterpret_cast<const uint8_t*>(a_cur++);
      } else if (aug[i] == 'L') {
        if (a_cur >= aug_end) return false;
        ++a_cur;
      } else if (aug[i] == 'P') {
        if (a_cur >= aug_end) return false;
        const uint8_t penc = *reinterpret_cast<const uint8_t*>(a_cur++);
        uintptr_t dummy = 0U;
        if (!bounds_detail::read_eh_encoded(vmas, vma_count, &a_cur, penc, hdr_addr, &dummy, false,
                                            true)) {
          return false;
        }
      } else if (aug[i] == 'S') {
        if (signal_frame_out != nullptr) *signal_frame_out = true;
      } else if (aug[i] == 'B' || aug[i] == 'G') {
      } else {
        break;
      }
    }
    cie_cur = aug_end;
  }

  uintptr_t fde_cur = fde_addr + 8U;
  uintptr_t pc_begin = 0U, pc_range = 0U;
  if (!bounds_detail::read_eh_encoded(vmas, vma_count, &fde_cur, fde_enc, hdr_addr, &pc_begin,
                                      true) ||
      !bounds_detail::read_eh_encoded(vmas, vma_count, &fde_cur,
                                      static_cast<uint8_t>(fde_enc & 0x0fU), hdr_addr, &pc_range,
                                      false)) {
    return false;
  }
#if defined(__arm__)
  pc_begin &= ~uintptr_t{1};
#endif
  if (pc_range == 0U || pc_begin > UINTPTR_MAX - pc_range || lookup_pc < pc_begin ||
      lookup_pc >= pc_begin + pc_range) {
    return false;
  }

  if (aug[0] == 'z') {
    uint64_t fde_aug_len = 0U;
    if (!bounds_detail::read_uleb128(vmas, vma_count, &fde_cur, &fde_aug_len) ||
        fde_cur > fde_end || fde_aug_len > fde_end - fde_cur) {
      return false;
    }
    fde_cur += static_cast<uintptr_t>(fde_aug_len);
  }

  DwarfState init_state{};
#if defined(__aarch64__)
  init_state.cfa_reg = 31U;
#elif defined(__arm__)
  init_state.cfa_reg = 13U;
#elif defined(__x86_64__)
  init_state.cfa_reg = 7U;
#endif
  if (!execute_dwarf_cfa(vmas, vma_count, cie_cur, cie_end, 0U, 1U, code_align, data_align, fde_enc,
                         hdr_addr, ret_reg, init_state, &init_state)) {
    return false;
  }
  DwarfState state = init_state;
  if (!execute_dwarf_cfa(vmas, vma_count, fde_cur, fde_end, pc_begin, lookup_pc, code_align,
                         data_align, fde_enc, hdr_addr, ret_reg, init_state, &state)) {
    return false;
  }

  if (state.cfa_reg >= DwarfState::kMaxRegs) return false;
  const uintptr_t cfa = static_cast<uintptr_t>(static_cast<uint64_t>(regs[state.cfa_reg]) +
                                               static_cast<uint64_t>(state.cfa_offset));
  if (cfa == 0U) return false;

  const auto& ret_rule = state.rules[ret_reg];
  if (ret_rule.kind == DwarfState::RuleKind::kUndefined) {
    if (reached_end_out != nullptr) *reached_end_out = true;
    return false;
  }
  if (ret_rule.kind == DwarfState::RuleKind::kSameValue && !is_leaf_frame) return false;

  uint64_t next_regs[DwarfState::kMaxRegs]{};
  memcpy(next_regs, regs, sizeof(next_regs));
  for (size_t r = 0U; r != DwarfState::kMaxRegs; ++r) {
    const auto& rule = state.rules[r];
    switch (rule.kind) {
      case DwarfState::RuleKind::kSameValue:
      case DwarfState::RuleKind::kUndefined:
        break;
      case DwarfState::RuleKind::kOffset: {
        const uintptr_t addr =
            static_cast<uintptr_t>(static_cast<uint64_t>(cfa) + static_cast<uint64_t>(rule.value));
        uintptr_t val = 0U;
        if (!sig_guard::safe_read_bytes(addr, &val, sizeof(val))) return false;
        next_regs[r] = static_cast<uint64_t>(val);
        break;
      }
      case DwarfState::RuleKind::kValOffset:
        next_regs[r] = static_cast<uint64_t>(cfa) + static_cast<uint64_t>(rule.value);
        break;
      case DwarfState::RuleKind::kRegister:
        if (rule.value >= 0 && static_cast<size_t>(rule.value) < DwarfState::kMaxRegs) {
          next_regs[r] = regs[rule.value];
        }
        break;
    }
  }
#if defined(__aarch64__)
  if (state.rules[31].kind == DwarfState::RuleKind::kSameValue) {
    next_regs[31] = static_cast<uint64_t>(cfa);
  }
#elif defined(__arm__)
  if (state.rules[13].kind == DwarfState::RuleKind::kSameValue) {
    next_regs[13] = static_cast<uint64_t>(cfa);
  }
#elif defined(__x86_64__)
  if (state.rules[7].kind == DwarfState::RuleKind::kSameValue) {
    next_regs[7] = static_cast<uint64_t>(cfa);
  }
#endif
  const uintptr_t ret_pc = static_cast<uintptr_t>(next_regs[ret_reg]);
  if (ret_pc == 0U) return false;
  if (is_leaf_frame && ret_rule.kind == DwarfState::RuleKind::kSameValue &&
      cfa == static_cast<uintptr_t>(regs[state.cfa_reg]) && ret_pc == lookup_pc + 1U) {
    return false;
  }
  if (ret_rule.kind == DwarfState::RuleKind::kSameValue) {
    next_regs[ret_reg] = 0U;
  }
  memcpy(regs, next_regs, sizeof(next_regs));
  *next_pc_out = ret_pc;
  return true;
}
#endif

#if defined(__arm__)
bool step_arm32_dwarf_eh_frame(const bounds_detail::VmaRange* vmas, size_t vma_count,
                               uintptr_t hdr_addr, uintptr_t lookup_pc, bool is_leaf_frame,
                               uint32_t regs[16], uintptr_t* next_pc_out, bool* reached_end_out,
                               bool* signal_frame_out) noexcept {
  uint64_t dwarf_regs[DwarfState::kMaxRegs]{};
  for (size_t i = 0U; i < 16U; ++i) {
    dwarf_regs[i] = regs[i];
  }
  uintptr_t next_pc = 0U;
  if (!step_dwarf_eh_frame(vmas, vma_count, hdr_addr, lookup_pc, is_leaf_frame, dwarf_regs,
                           &next_pc, reached_end_out, signal_frame_out)) {
    return false;
  }
  for (size_t i = 0U; i < 16U; ++i) {
    regs[i] = static_cast<uint32_t>(dwarf_regs[i]);
  }
  *next_pc_out = next_pc;
  return true;
}

bool step_arm_exidx(const bounds_detail::VmaRange* vmas, size_t vma_count, uintptr_t exidx_addr,
                    size_t exidx_bytes, uintptr_t lookup_pc, bool is_exact_entry_leaf,
                    uint32_t regs[16], uintptr_t* next_pc_out, bool* cantunwind_out) noexcept {
  if (cantunwind_out != nullptr) *cantunwind_out = false;
  const size_t count = exidx_bytes / 8U;
  if (count == 0U || count > 2000000U ||
      !bounds_detail::ptr_in_vmas(vmas, vma_count, exidx_addr, count * 8U)) {
    return false;
  }

  auto entry_at = [&](size_t idx, uintptr_t* pc_out, uint32_t* data_out) noexcept -> bool {
    const uintptr_t eaddr = exidx_addr + (idx * 8U);
    uint32_t words[2]{};
    memcpy(words, reinterpret_cast<const void*>(eaddr), sizeof(words));
    uintptr_t raw = 0U;
    if (!decode_prel31_addr(eaddr, words[0], &raw)) return false;
    *pc_out = raw & ~uintptr_t{1};
    if (data_out != nullptr) *data_out = words[1];
    return true;
  };

  size_t lo = 0U;
  size_t hi = count;
  while (lo < hi) {
    const size_t mid = lo + ((hi - lo) / 2U);
    uintptr_t mid_pc = 0U;
    if (!entry_at(mid, &mid_pc, nullptr)) return false;
    if (mid_pc <= lookup_pc)
      lo = mid + 1U;
    else
      hi = mid;
  }
  if (lo == 0U) return false;
  uintptr_t fn_start = 0U;
  uint32_t data = 0U;
  if (!entry_at(lo - 1U, &fn_start, &data)) return false;
  if (data == 1U) {
    if (cantunwind_out != nullptr) *cantunwind_out = true;
    return false;  // EXIDX_CANTUNWIND
  }

  if (is_exact_entry_leaf && lookup_pc == fn_start) {
    if (regs[14] == 0U) return false;
    *next_pc_out = regs[14];
    regs[14] = 0U;
    return true;
  }

  uint8_t ops[48]{};
  size_t op_len = 0U;
  if ((data & 0x80000000U) != 0U) {
    if (((data >> 24U) & 0x0fU) != 0U) return false;
    ops[op_len++] = static_cast<uint8_t>((data >> 16U) & 0xffU);
    ops[op_len++] = static_cast<uint8_t>((data >> 8U) & 0xffU);
    ops[op_len++] = static_cast<uint8_t>(data & 0xffU);
  } else {
    const uintptr_t field_addr = exidx_addr + ((lo - 1U) * 8U) + 4U;
    uintptr_t extab = 0U;
    if (!decode_prel31_addr(field_addr, data, &extab) ||
        !bounds_detail::ptr_in_vmas(vmas, vma_count, extab, 4U)) {
      return false;
    }
    uint32_t w0 = 0U;
    memcpy(&w0, reinterpret_cast<const void*>(extab), sizeof(w0));
    size_t more_words = 0U;
    uintptr_t words_cursor = extab + 4U;
    if ((w0 & 0x80000000U) != 0U) {
      const uint32_t pers = (w0 >> 24U) & 0x0fU;
      if (pers == 0U) {
        ops[op_len++] = static_cast<uint8_t>((w0 >> 16U) & 0xffU);
        ops[op_len++] = static_cast<uint8_t>((w0 >> 8U) & 0xffU);
        ops[op_len++] = static_cast<uint8_t>(w0 & 0xffU);
      } else if (pers == 1U || pers == 2U) {
        more_words = (w0 >> 16U) & 0xffU;
        ops[op_len++] = static_cast<uint8_t>((w0 >> 8U) & 0xffU);
        ops[op_len++] = static_cast<uint8_t>(w0 & 0xffU);
      } else {
        return false;
      }
    } else {
      if (!bounds_detail::ptr_in_vmas(vmas, vma_count, extab + 4U, 4U)) return false;
      uint32_t w1 = 0U;
      memcpy(&w1, reinterpret_cast<const void*>(extab + 4U), sizeof(w1));
      more_words = (w1 >> 24U) & 0xffU;
      ops[op_len++] = static_cast<uint8_t>((w1 >> 16U) & 0xffU);
      ops[op_len++] = static_cast<uint8_t>((w1 >> 8U) & 0xffU);
      ops[op_len++] = static_cast<uint8_t>(w1 & 0xffU);
      words_cursor = extab + 8U;
    }
    if (more_words > 10U ||
        !bounds_detail::ptr_in_vmas(vmas, vma_count, words_cursor, more_words * 4U)) {
      return false;
    }
    for (size_t w = 0U; w != more_words && op_len + 4U <= sizeof(ops); ++w) {
      uint32_t extra = 0U;
      memcpy(&extra, reinterpret_cast<const void*>(words_cursor + (w * 4U)), sizeof(extra));
      ops[op_len++] = static_cast<uint8_t>((extra >> 24U) & 0xffU);
      ops[op_len++] = static_cast<uint8_t>((extra >> 16U) & 0xffU);
      ops[op_len++] = static_cast<uint8_t>((extra >> 8U) & 0xffU);
      ops[op_len++] = static_cast<uint8_t>(extra & 0xffU);
    }
  }

  uint32_t cur_regs[16]{};
  memcpy(cur_regs, regs, sizeof(cur_regs));
  uint32_t vsp = cur_regs[13];
  bool pc_set = false;
  bool lr_set = false;

  for (size_t idx = 0U; idx < op_len;) {
    const uint8_t b = ops[idx++];
    if ((b & 0xc0U) == 0x00U) {
      vsp += (static_cast<uint32_t>(b & 0x3fU) << 2U) + 4U;
    } else if ((b & 0xc0U) == 0x40U) {
      vsp -= (static_cast<uint32_t>(b & 0x3fU) << 2U) + 4U;
    } else if ((b & 0xf0U) == 0x80U) {
      if (idx >= op_len) return false;
      const uint8_t b2 = ops[idx++];
      if (b == 0x80U && b2 == 0x00U) return false;
      const uint32_t mask = ((uint32_t{b & 0x0fU} << 8U) | b2) << 4U;
      bool sp_popped = false;
      for (unsigned reg = 4U; reg <= 15U; ++reg) {
        if ((mask & (1U << reg)) == 0U) continue;
        uint32_t val = 0U;
        if (!sig_guard::safe_read_bytes(vsp, &val, sizeof(val))) return false;
        vsp += 4U;
        cur_regs[reg] = val;
        if (reg == 13U) sp_popped = true;
        if (reg == 14U) lr_set = true;
        if (reg == 15U) pc_set = true;
      }
      if (sp_popped) vsp = cur_regs[13];
    } else if ((b & 0xf0U) == 0x90U) {
      if (b == 0x9dU || b == 0x9fU) return false;
      vsp = cur_regs[b & 0x0fU];
    } else if ((b & 0xf8U) == 0xa0U) {
      const unsigned end_reg = 4U + (b & 7U);
      for (unsigned reg = 4U; reg <= end_reg; ++reg) {
        uint32_t val = 0U;
        if (!sig_guard::safe_read_bytes(vsp, &val, sizeof(val))) return false;
        vsp += 4U;
        cur_regs[reg] = val;
      }
    } else if ((b & 0xf8U) == 0xa8U) {
      const unsigned end_reg = 4U + (b & 7U);
      for (unsigned reg = 4U; reg <= end_reg; ++reg) {
        uint32_t val = 0U;
        if (!sig_guard::safe_read_bytes(vsp, &val, sizeof(val))) return false;
        vsp += 4U;
        cur_regs[reg] = val;
      }
      uint32_t lr_val = 0U;
      if (!sig_guard::safe_read_bytes(vsp, &lr_val, sizeof(lr_val))) return false;
      vsp += 4U;
      cur_regs[14] = lr_val;
      lr_set = true;
    } else if (b == 0xb0U) {
      break;
    } else if (b == 0xb1U) {
      if (idx >= op_len) return false;
      const uint8_t b2 = ops[idx++];
      if (b2 == 0U || (b2 & 0xf0U) != 0U) return false;
      for (unsigned reg = 0U; reg <= 3U; ++reg) {
        if ((b2 & (1U << reg)) == 0U) continue;
        uint32_t val = 0U;
        if (!sig_guard::safe_read_bytes(vsp, &val, sizeof(val))) return false;
        vsp += 4U;
        cur_regs[reg] = val;
      }
    } else if (b == 0xb2U) {
      uint32_t uleb = 0U;
      unsigned shift = 0U;
      bool done = false;
      while (idx < op_len && shift < 28U) {
        const uint8_t ub = ops[idx++];
        uleb |= static_cast<uint32_t>(ub & 0x7fU) << shift;
        if ((ub & 0x80U) == 0U) {
          done = true;
          break;
        }
        shift += 7U;
      }
      if (!done) return false;
      vsp += 0x204U + (uleb << 2U);
    } else if (b == 0xb3U) {
      if (idx >= op_len) return false;
      const uint8_t b2 = ops[idx++];
      vsp += (static_cast<uint32_t>((b2 & 0x0fU) + 1U) * 8U) + 4U;
    } else if ((b & 0xf8U) == 0xb8U) {
      vsp += (static_cast<uint32_t>((b & 7U) + 1U) * 8U) + 4U;
    } else if (b == 0xc8U || b == 0xc9U) {
      if (idx >= op_len) return false;
      const uint8_t b2 = ops[idx++];
      vsp += static_cast<uint32_t>((b2 & 0x0fU) + 1U) * 8U;
    } else if ((b & 0xf8U) == 0xd0U) {
      vsp += static_cast<uint32_t>((b & 7U) + 1U) * 8U;
    } else {
      return false;
    }
  }

  cur_regs[13] = vsp;
  if (!pc_set) cur_regs[15] = cur_regs[14];
  if (cur_regs[15] == 0U) return false;
  if (!(pc_set && lr_set)) cur_regs[14] = 0U;
  memcpy(regs, cur_regs, sizeof(cur_regs));
  *next_pc_out = cur_regs[15];
  return true;
}
#endif

bool find_unwind_table_for_pc(uintptr_t addr_raw, bool avoid_dl_iterate, bool avoid_blocking_locks,
                              UnwindModuleTable* out) noexcept {
  *out = {};
#if defined(__linux__)
  if (!avoid_dl_iterate && !avoid_blocking_locks) {
    struct DlFindCtx {
      uintptr_t addr_raw;
      UnwindModuleTable* out;
      bool found;
    } dctx{addr_raw, out, false};

    auto scan_cb = [](struct dl_phdr_info* info, size_t, void* raw) -> int {
      auto* c = static_cast<DlFindCtx*>(raw);
      if (info == nullptr || info->dlpi_phdr == nullptr || info->dlpi_phnum == 0U ||
          info->dlpi_phnum > 64U) {
        return 0;
      }
      const uintptr_t bias = static_cast<uintptr_t>(info->dlpi_addr);
      bool hit = false;
      UnwindModuleTable cand{};
      (void)sig_guard::guarded_run([&]() noexcept {
        for (size_t i = 0U; i != info->dlpi_phnum; ++i) {
          const ElfW(Phdr) & ph = info->dlpi_phdr[i];
          if (ph.p_type == PT_LOAD && ph.p_memsz != 0U) {
            const uintptr_t b = bias + static_cast<uintptr_t>(ph.p_vaddr);
            const uintptr_t e = b + static_cast<uintptr_t>(ph.p_memsz);
            if (c->addr_raw >= b && c->addr_raw < e) hit = true;
            if ((ph.p_flags & PF_R) != 0U && b < e && cand.vma_count < 24U) {
              cand.vmas[cand.vma_count++] = {b, e};
            }
          } else if (ph.p_type == PT_GNU_EH_FRAME && ph.p_memsz >= 4U) {
            cand.eh_frame_hdr = bias + static_cast<uintptr_t>(ph.p_vaddr);
          } else if (ph.p_type == PT_ARM_EXIDX && ph.p_memsz >= 8U) {
            cand.arm_exidx = bias + static_cast<uintptr_t>(ph.p_vaddr);
            cand.arm_exidx_bytes = static_cast<size_t>(ph.p_memsz);
          }
        }
      });
      if (!hit) return 0;
      *c->out = cand;
      c->found = cand.eh_frame_hdr != 0U || cand.arm_exidx != 0U;
      return 1;
    };

    (void)system_phdr::iterate(scan_cb, &dctx);
    if (!dctx.found && system_phdr::has_custom_iterator()) {
      (void)::dl_iterate_phdr(scan_cb, &dctx);
    }
    if (dctx.found) return true;
  }
#endif

  if (!avoid_blocking_locks) {
    yukiihook_c_image_view prov_view{};
    if (image_provider_detail::find_by_address(addr_raw, &prov_view) &&
        prov_view.program_headers != nullptr && prov_view.program_header_count > 0U &&
        prov_view.program_header_count <= 64U) {
#if defined(__linux__)
      bool ok = false;
      (void)sig_guard::guarded_run([&]() noexcept {
        const auto* phdrs = static_cast<const ElfW(Phdr)*>(prov_view.program_headers);
        for (size_t i = 0U; i != prov_view.program_header_count; ++i) {
          if (phdrs[i].p_type == PT_LOAD && (phdrs[i].p_flags & PF_R) != 0U &&
              phdrs[i].p_memsz != 0U && out->vma_count < 24U) {
            const uintptr_t b = prov_view.load_bias + static_cast<uintptr_t>(phdrs[i].p_vaddr);
            const uintptr_t e = b + static_cast<uintptr_t>(phdrs[i].p_memsz);
            if (b < e) out->vmas[out->vma_count++] = {b, e};
          } else if (phdrs[i].p_type == PT_GNU_EH_FRAME && phdrs[i].p_memsz >= 4U) {
            out->eh_frame_hdr = prov_view.load_bias + static_cast<uintptr_t>(phdrs[i].p_vaddr);
          } else if (phdrs[i].p_type == PT_ARM_EXIDX && phdrs[i].p_memsz >= 8U) {
            out->arm_exidx = prov_view.load_bias + static_cast<uintptr_t>(phdrs[i].p_vaddr);
            out->arm_exidx_bytes = static_cast<size_t>(phdrs[i].p_memsz);
          }
        }
        ok = out->eh_frame_hdr != 0U || out->arm_exidx != 0U;
      });
      if (ok) return true;
#endif
    }
  }

#if defined(__linux__)
  // Lock-free fallback via /proc/self/maps when inside Bionic linker monitor or unlisted ELF.
  bounds_detail::ParsedVma target_vma{};
  const bool have_target_vma = bounds_detail::query_covering_vma(addr_raw, &target_vma);
  const bool is_vdso_vma =
      have_target_vma && target_vma.inode == 0ULL && strcmp(target_vma.path, "[vdso]") == 0;
  if (have_target_vma && (target_vma.inode != 0ULL || is_vdso_vma)) {
    constexpr uint8_t kWantClass = sizeof(void*) == 8 ? ELFCLASS64 : ELFCLASS32;
    uintptr_t best_base = 0U;
    uintptr_t best_bias = 0U;
    const ElfW(Phdr)* best_phdrs = nullptr;
    uint16_t best_phnum = 0U;

    auto inspect_candidate_vma = [&](const bounds_detail::ParsedVma& cur) noexcept {
      if ((cur.prot & PROT_READ) == 0 || cur.end - cur.begin < sizeof(ElfW(Ehdr))) return;
      (void)sig_guard::guarded_run([&]() noexcept {
        const auto* eh = reinterpret_cast<const ElfW(Ehdr)*>(cur.begin);
        if (memcmp(eh->e_ident, ELFMAG, SELFMAG) != 0 || eh->e_ident[EI_CLASS] != kWantClass ||
            eh->e_phentsize != sizeof(ElfW(Phdr)) || eh->e_phnum == 0U || eh->e_phnum > 64U) {
          return;
        }
        const uint64_t vma_bytes = static_cast<uint64_t>(cur.end - cur.begin);
        if (static_cast<uint64_t>(eh->e_phoff) > vma_bytes ||
            static_cast<uint64_t>(eh->e_phnum) * sizeof(ElfW(Phdr)) >
                vma_bytes - static_cast<uint64_t>(eh->e_phoff)) {
          return;
        }
        const auto* phdrs =
            reinterpret_cast<const ElfW(Phdr)*>(cur.begin + static_cast<uintptr_t>(eh->e_phoff));
        uintptr_t min_v = UINTPTR_MAX;
        for (unsigned i = 0U; i != eh->e_phnum; ++i) {
          if (phdrs[i].p_type == PT_LOAD && phdrs[i].p_vaddr < min_v) {
            min_v = static_cast<uintptr_t>(phdrs[i].p_vaddr);
          }
        }
        if (min_v == UINTPTR_MAX) return;
        const uintptr_t aligned_min = min_v & ~static_cast<uintptr_t>(raw_sys::page_size() - 1U);
        if (cur.begin < aligned_min) return;
        const uintptr_t bias = cur.begin - aligned_min;
        bool covers_target = false;
        for (unsigned i = 0U; i != eh->e_phnum; ++i) {
          if (phdrs[i].p_type != PT_LOAD || phdrs[i].p_memsz == 0U) continue;
          const uintptr_t seg_b = bias + static_cast<uintptr_t>(phdrs[i].p_vaddr);
          const uintptr_t seg_e = seg_b + static_cast<uintptr_t>(phdrs[i].p_memsz);
          if (seg_b < seg_e && addr_raw >= seg_b && addr_raw < seg_e) {
            covers_target = true;
            break;
          }
        }
        if (covers_target && cur.begin >= best_base) {
          best_base = cur.begin;
          best_bias = bias;
          best_phdrs = phdrs;
          best_phnum = eh->e_phnum;
        }
      });
    };

    if (is_vdso_vma) {
      inspect_candidate_vma(target_vma);
    } else {
      bounds_detail::RawProcReader reader("/proc/self/maps");
      if (reader.valid()) {
        char line[1536];
        bounds_detail::ParsedVma cur{};
        while (reader.next_line(line, sizeof(line))) {
          if (!bounds_detail::parse_maps_full_line(line, &cur)) continue;
          if (cur.begin > addr_raw) break;
          if ((cur.prot & PROT_READ) == 0 || cur.offset > target_vma.offset) continue;
          if (cur.inode != target_vma.inode || cur.dev_major != target_vma.dev_major ||
              cur.dev_minor != target_vma.dev_minor) {
            continue;
          }
          inspect_candidate_vma(cur);
        }
      }
    }
    bool ok = false;
    if (best_base != 0U && best_phdrs != nullptr) {
      (void)sig_guard::guarded_run([&]() noexcept {
        for (unsigned i = 0U; i != best_phnum; ++i) {
          const ElfW(Phdr) & ph = best_phdrs[i];
          if (ph.p_type == PT_LOAD && (ph.p_flags & PF_R) != 0U && ph.p_memsz != 0U &&
              out->vma_count < 24U) {
            const uintptr_t b = best_bias + static_cast<uintptr_t>(ph.p_vaddr);
            const uintptr_t e = b + static_cast<uintptr_t>(ph.p_memsz);
            if (b < e) out->vmas[out->vma_count++] = {b, e};
          } else if (ph.p_type == PT_GNU_EH_FRAME && ph.p_memsz >= 4U) {
            out->eh_frame_hdr = best_bias + static_cast<uintptr_t>(ph.p_vaddr);
          } else if (ph.p_type == PT_ARM_EXIDX && ph.p_memsz >= 8U) {
            out->arm_exidx = best_bias + static_cast<uintptr_t>(ph.p_vaddr);
            out->arm_exidx_bytes = static_cast<size_t>(ph.p_memsz);
          }
        }
        ok = out->eh_frame_hdr != 0U || out->arm_exidx != 0U;
      });
    }
    if (ok) return true;
  }
#else
  (void)addr_raw;
  (void)avoid_dl_iterate;
#endif
  return false;
}

}  // namespace detail

#if YUKIIHOOK_ENABLE_BACKTRACER
__attribute__((noinline)) int32_t capture_backtrace(
    const yukiihook_c_register_context* optional_context, uint32_t flags, const UnwindHooks& hooks,
    yukiihook_c_backtrace_frame* out_frames, size_t capacity, size_t* out_total) noexcept {
  const void* fp_pin = __builtin_frame_address(0);
  __asm__ volatile("" : : "r"(fp_pin) : "memory");
  const uintptr_t self_ret_pc =
      strip_pac_insn_ptr(reinterpret_cast<uintptr_t>(__builtin_return_address(0)));

  if (out_total == nullptr) return YUKIIHOOK_C_NULL_POINTER;
  *out_total = 0U;
  if (capacity > 0U && out_frames == nullptr) return YUKIIHOOK_C_NULL_POINTER;
  constexpr uint32_t kKnownFlags = YUKIIHOOK_C_BACKTRACE_FAST_FP | YUKIIHOOK_C_BACKTRACE_ACCURATE |
                                   YUKIIHOOK_C_BACKTRACE_SKIP_INTERNAL;
  if ((flags & ~kKnownFlags) != 0U) return YUKIIHOOK_C_INVALID_ARGUMENT;
  if (flags == 0U) flags = YUKIIHOOK_C_BACKTRACE_DEFAULT;
  if (optional_context != nullptr && optional_context->struct_size != sizeof(*optional_context)) {
    return YUKIIHOOK_C_INVALID_ARGUMENT;
  }

  const bool use_accurate = (flags & YUKIIHOOK_C_BACKTRACE_ACCURATE) != 0U;
  const bool skip_internal = (flags & YUKIIHOOK_C_BACKTRACE_SKIP_INTERNAL) != 0U;
  const uintptr_t bridge_ret_pc =
      (optional_context == nullptr && hooks.skip_exact_pc != 0U) ? self_ret_pc : 0U;

  size_t emitted = 0U;
  constexpr size_t kMaxDepth = 128U;
  const size_t max_steps = bridge_ret_pc != 0U ? (kMaxDepth + 1U) : kMaxDepth;

  auto record_frame = [&](uintptr_t pc, uintptr_t sp, uint32_t fflags) noexcept {
    if (pc == 0U) return;
    const uintptr_t clean_pc = strip_pac_insn_ptr(pc) & ~uintptr_t{1};
    if (bridge_ret_pc != 0U && clean_pc == (bridge_ret_pc & ~uintptr_t{1})) {
      return;
    }
    if (hooks.skip_exact_pc != 0U && clean_pc == (hooks.skip_exact_pc & ~uintptr_t{1})) {
      return;
    }
    if (skip_internal && hooks.is_internal_pc != nullptr && hooks.is_internal_pc(pc, hooks.ctx)) {
      return;
    }
    if (emitted < capacity && out_frames != nullptr) {
      out_frames[emitted].struct_size = sizeof(yukiihook_c_backtrace_frame);
      out_frames[emitted].flags = fflags;
      out_frames[emitted].pc = reinterpret_cast<void*>(pc);
      out_frames[emitted].sp = sp;
    }
    ++emitted;
  };

#if defined(__aarch64__)
  raw_sys::ScopedMteTagCheckOverride mte_tco;
  uint64_t regs[detail::DwarfState::kMaxRegs]{};
  uintptr_t cur_pc = 0U;
  bool from_ctx = false;
  if (optional_context != nullptr) {
    if (optional_context->arch != YUKIIHOOK_C_ARCH_ARM64) return YUKIIHOOK_C_INVALID_ARGUMENT;
    from_ctx = true;
    for (size_t i = 0U; i < 29U; ++i) regs[i] = optional_context->regs.arm64.x[i];
    regs[29] = optional_context->regs.arm64.fp;
    regs[30] = optional_context->regs.arm64.lr;
    regs[31] = optional_context->regs.arm64.sp;
    cur_pc = static_cast<uintptr_t>(optional_context->regs.arm64.pc);
    regs[32] = cur_pc;
  } else {
    uintptr_t fp_val = 0U, sp_val = 0U, pc_val = 0U;
    uint64_t saved_callee[10]{};
    __asm__ volatile(
        "stp x19, x20, [%3, #0]\n\t"
        "stp x21, x22, [%3, #16]\n\t"
        "stp x23, x24, [%3, #32]\n\t"
        "stp x25, x26, [%3, #48]\n\t"
        "stp x27, x28, [%3, #64]\n\t"
        "mov %0, x29\n\t"
        "mov %1, sp\n\t"
        "adr %2, .\n\t"
        : "=&r"(fp_val), "=&r"(sp_val), "=&r"(pc_val)
        : "r"(saved_callee)
        : "memory");
    memcpy(&regs[19], saved_callee, sizeof(saved_callee));
    regs[29] = fp_val;
    regs[30] = reinterpret_cast<uintptr_t>(__builtin_return_address(0));
    regs[31] = sp_val;
    cur_pc = pc_val;
    regs[32] = cur_pc;
  }

  uintptr_t stack_lo = 0U, stack_hi = 0U;
  uintptr_t alt_lo = 0U, alt_hi = 0U;
  bool on_altstack = false;
  if (raw_sys::sys_query_sigaltstack(&alt_lo, &alt_hi, &on_altstack) && on_altstack) {
    const uintptr_t sp0 = static_cast<uintptr_t>(regs[31]);
    on_altstack = (alt_lo < alt_hi && sp0 >= alt_lo && sp0 < alt_hi);
  } else {
    on_altstack = false;
  }
  bool crossed_altstack = false;
  {
    bounds_detail::ParsedVma svma{};
    if (bounds_detail::query_covering_vma(static_cast<uintptr_t>(regs[31]), &svma) &&
        (svma.prot & PROT_READ) != 0) {
      stack_lo = svma.begin;
      stack_hi = svma.end;
    }
  }

  uint32_t cur_flags = 0U;
  cur_pc = detail::normalize_and_restore_pc(cur_pc, static_cast<uintptr_t>(regs[31]), hooks,
                                            &cur_flags, regs);
  if (from_ctx) {
    record_frame(cur_pc, static_cast<uintptr_t>(regs[31]), cur_flags);
  }

  bool next_exact_pc = from_ctx;
  for (size_t step = 0U; step < max_steps && cur_pc != 0U; ++step) {
    const uintptr_t prev_sp = static_cast<uintptr_t>(regs[31]);
    const uintptr_t prev_fp = static_cast<uintptr_t>(regs[29]);
    const uintptr_t aligned_pc = cur_pc & ~uintptr_t{3};
    if (next_exact_pc) {
      if (aligned_pc == 0U) break;
    } else if (aligned_pc < 4U) {
      break;
    }
    const uintptr_t lookup_pc = next_exact_pc ? aligned_pc : (aligned_pc - 1U);

    uintptr_t next_raw_pc = 0U;
    bool stepped = false;
    bool reached_end = false;
    bool sig_frame = false;
    bool just_crossed_alt = false;
    if (use_accurate) {
      detail::UnwindModuleTable tbl{};
      if (detail::find_unwind_table_for_pc(lookup_pc, hooks.avoid_dl_iterate_phdr,
                                           hooks.avoid_blocking_locks, &tbl) &&
          tbl.eh_frame_hdr != 0U) {
        stepped = sig_guard::guarded_run([&]() noexcept {
                    if (!detail::step_dwarf_eh_frame(tbl.vmas, tbl.vma_count, tbl.eh_frame_hdr,
                                                     lookup_pc, next_exact_pc, regs, &next_raw_pc,
                                                     &reached_end, &sig_frame)) {
                      next_raw_pc = 0U;
                    }
                  }) &&
                  next_raw_pc != 0U;
      }
    }
    if (reached_end) break;

    if (!stepped) {
      if (next_exact_pc) {
        uintptr_t fp_saved_lr = 0U;
        const bool fp_valid = prev_fp != 0U && (prev_fp & 7U) == 0U &&
                              sig_guard::safe_read_bytes(prev_fp + 8U, &fp_saved_lr, 8U);
        const uintptr_t live_lr = strip_pac_insn_ptr(static_cast<uintptr_t>(regs[30]));
        if (live_lr != 0U && (!fp_valid || strip_pac_insn_ptr(fp_saved_lr) != live_lr)) {
          next_raw_pc = static_cast<uintptr_t>(regs[30]);
          regs[30] = 0U;
          stepped = true;
        }
      }
      if (!stepped) {
        if (prev_fp == 0U || (prev_fp & 7U) != 0U || prev_fp > UINTPTR_MAX - 16U) break;
        const bool fp_exiting_alt =
            on_altstack && !crossed_altstack && (prev_fp < alt_lo || prev_fp >= alt_hi);
        if (!fp_exiting_alt) {
          if (prev_fp < prev_sp) break;
          if (stack_lo < stack_hi) {
            if (prev_fp + 16U > stack_hi) break;
            if (prev_fp<stack_lo&&(prev_fp - prev_sp)>(1U << 20U)) break;
          }
        }
        uintptr_t pair[2]{};
        if (!sig_guard::safe_read_bytes(prev_fp, pair, sizeof(pair))) break;
        const uintptr_t next_fp = pair[0];
        next_raw_pc = pair[1];
        if (next_raw_pc == 0U) break;
        if (fp_exiting_alt) {
          bounds_detail::ParsedVma nvma{};
          if (bounds_detail::query_covering_vma(prev_fp, &nvma) && (nvma.prot & PROT_READ) != 0) {
            stack_lo = nvma.begin;
            stack_hi = nvma.end;
          }
          crossed_altstack = true;
          just_crossed_alt = true;
        }
        const bool next_fp_exiting_alt = on_altstack && !crossed_altstack && next_fp != 0U &&
                                         (next_fp < alt_lo || next_fp >= alt_hi);
        if (!next_fp_exiting_alt && next_fp != 0U &&
            (next_fp <= prev_fp || next_fp - prev_fp > (1U << 20U))) {
          regs[29] = 0U;
        } else {
          regs[29] = next_fp;
        }
        regs[31] = prev_fp + 16U;
        stepped = true;
      }
    }

    if (!stepped || next_raw_pc == 0U) break;
    const uintptr_t next_sp = static_cast<uintptr_t>(regs[31]);
    if (on_altstack && !crossed_altstack && (next_sp < alt_lo || next_sp > alt_hi)) {
      bounds_detail::ParsedVma nvma{};
      if (bounds_detail::query_covering_vma(next_sp, &nvma) && (nvma.prot & PROT_READ) != 0) {
        stack_lo = nvma.begin;
        stack_hi = nvma.end;
        crossed_altstack = true;
        just_crossed_alt = true;
      }
    }
    uint32_t fflags = 0U;
    const uintptr_t next_pc =
        detail::normalize_and_restore_pc(next_raw_pc, next_sp, hooks, &fflags, regs);
    const uintptr_t post_sp = static_cast<uintptr_t>(regs[31]);
    if (next_pc == cur_pc && post_sp == prev_sp && static_cast<uintptr_t>(regs[29]) == prev_fp) {
      break;
    }
    cur_pc = next_pc;
    next_exact_pc = sig_frame;
    record_frame(cur_pc, post_sp, fflags);
    if (!just_crossed_alt && post_sp < prev_sp) break;
  }

#elif defined(__arm__)
  uint32_t regs[16]{};
  uintptr_t cur_pc = 0U;
  bool from_ctx = false;
  if (optional_context != nullptr) {
    if (optional_context->arch != YUKIIHOOK_C_ARCH_ARM32) return YUKIIHOOK_C_INVALID_ARGUMENT;
    from_ctx = true;
    for (size_t i = 0U; i < 13U; ++i) regs[i] = optional_context->regs.arm32.r[i];
    regs[13] = optional_context->regs.arm32.sp;
    regs[14] = optional_context->regs.arm32.lr;
    regs[15] = optional_context->regs.arm32.pc;
    cur_pc = optional_context->regs.arm32.pc;
  } else {
    uint32_t saved_callee[8]{};
    uint32_t sp_val = 0U, pc_val = 0U;
    __asm__ volatile(
        "str r4, [%2, #0]\n\t"
        "str r5, [%2, #4]\n\t"
        "str r6, [%2, #8]\n\t"
        "str r8, [%2, #12]\n\t"
        "str r9, [%2, #16]\n\t"
        "str r10, [%2, #20]\n\t"
        "str r7, [%2, #24]\n\t"
        "str r11, [%2, #28]\n\t"
        "mov %0, sp\n\t"
        "mov %1, pc\n\t"
        : "=&r"(sp_val), "=&r"(pc_val)
        : "r"(saved_callee)
        : "memory");
#if defined(__thumb__)
    pc_val |= 1U;
#endif
    regs[4] = saved_callee[0];
    regs[5] = saved_callee[1];
    regs[6] = saved_callee[2];
    regs[7] = saved_callee[6];
    regs[8] = saved_callee[3];
    regs[9] = saved_callee[4];
    regs[10] = saved_callee[5];
    regs[11] = saved_callee[7];
    regs[13] = sp_val;
    regs[14] = static_cast<uint32_t>(reinterpret_cast<uintptr_t>(__builtin_return_address(0)));
    regs[15] = pc_val;
    cur_pc = pc_val;
  }

  uintptr_t alt_lo = 0U, alt_hi = 0U;
  bool on_altstack = false;
  if (raw_sys::sys_query_sigaltstack(&alt_lo, &alt_hi, &on_altstack) && on_altstack) {
    on_altstack = (alt_lo < alt_hi && regs[13] >= alt_lo && regs[13] < alt_hi);
  } else {
    on_altstack = false;
  }
  bool crossed_altstack = false;

  uint32_t cur_flags = 0U;
  cur_pc = detail::normalize_and_restore_pc(cur_pc, regs[13], hooks, &cur_flags);
  if (from_ctx) {
    record_frame(cur_pc, regs[13], cur_flags);
  }

  bool next_exact_pc = from_ctx;
  for (size_t step = 0U; step < max_steps && cur_pc != 0U; ++step) {
    const uint32_t prev_sp = regs[13];
    const uintptr_t raw_pc = cur_pc & ~uintptr_t{1};
    const uintptr_t lookup_pc = next_exact_pc ? raw_pc : (raw_pc > 2U ? raw_pc - 2U : raw_pc);

    uintptr_t next_raw_pc = 0U;
    bool stepped = false;
    bool reached_end = false;
    bool sig_frame = false;
    if (hooks.step_custom_arm32 != nullptr &&
        hooks.step_custom_arm32(lookup_pc, regs, hooks, &next_raw_pc) && next_raw_pc != 0U) {
      stepped = true;
    }
    if (!stepped && use_accurate) {
      detail::UnwindModuleTable tbl{};
      if (detail::find_unwind_table_for_pc(lookup_pc, hooks.avoid_dl_iterate_phdr,
                                           hooks.avoid_blocking_locks, &tbl)) {
        if (tbl.eh_frame_hdr != 0U) {
          const uintptr_t dwarf_lookup = next_exact_pc ? raw_pc : (raw_pc > 0U ? raw_pc - 1U : 0U);
          stepped = sig_guard::guarded_run([&]() noexcept {
                      if (!detail::step_arm32_dwarf_eh_frame(
                              tbl.vmas, tbl.vma_count, tbl.eh_frame_hdr, dwarf_lookup,
                              next_exact_pc, regs, &next_raw_pc, &reached_end, &sig_frame)) {
                        next_raw_pc = 0U;
                      }
                    }) &&
                    next_raw_pc != 0U;
        }
        if (!stepped && !reached_end && tbl.arm_exidx != 0U) {
          stepped = sig_guard::guarded_run([&]() noexcept {
                      if (!detail::step_arm_exidx(tbl.vmas, tbl.vma_count, tbl.arm_exidx,
                                                  tbl.arm_exidx_bytes, lookup_pc, next_exact_pc,
                                                  regs, &next_raw_pc)) {
                        next_raw_pc = 0U;
                      }
                    }) &&
                    next_raw_pc != 0U;
        }
      }
    }
    if (reached_end) break;

    if (!stepped) {
      const bool cur_thumb = (cur_pc & 1U) != 0U;
      const uint32_t primary_fp = cur_thumb ? regs[7] : regs[11];
      const uint32_t secondary_fp = cur_thumb ? regs[11] : regs[7];
      uint32_t fp_cand = 0U;
      uint32_t pair[2]{};
      bool matched_r7 = cur_thumb;
      auto try_fp_cand = [&](uint32_t cand, bool is_r7) noexcept -> bool {
        if (cand == 0U || (cand & 3U) != 0U) return false;
        const bool exiting_alt =
            on_altstack && !crossed_altstack && (cand < alt_lo || cand >= alt_hi);
        if (!exiting_alt && (cand < prev_sp || cand - prev_sp > (1U << 20U))) {
          return false;
        }
        if (!sig_guard::safe_read_bytes(cand, pair, sizeof(pair)) || pair[1] == 0U) return false;
        const bool next_exiting_alt = on_altstack && !crossed_altstack && pair[0] != 0U &&
                                      (pair[0] < alt_lo || pair[0] >= alt_hi);
        if (!next_exiting_alt && pair[0] != 0U &&
            (pair[0] <= cand || pair[0] - cand > (1U << 20U))) {
          return false;
        }
        fp_cand = cand;
        matched_r7 = is_r7;
        return true;
      };
      const bool fp_valid =
          try_fp_cand(primary_fp, cur_thumb) || try_fp_cand(secondary_fp, !cur_thumb);
      if (step == 0U && from_ctx && regs[14] != 0U &&
          (!fp_valid || (pair[1] & ~uint32_t{1U}) != (regs[14] & ~uint32_t{1U}))) {
        next_raw_pc = regs[14];
        regs[14] = 0U;
        stepped = true;
      } else if (fp_valid) {
        next_raw_pc = pair[1];
        regs[matched_r7 ? 7 : 11] = pair[0];
        if (matched_r7 != cur_thumb || pair[0] == 0U) {
          regs[matched_r7 ? 11 : 7] = 0U;
        }
        regs[13] = fp_cand + 8U;
        stepped = true;
      } else {
        break;
      }
    }

    if (!stepped || next_raw_pc == 0U) break;
    bool just_crossed_alt = false;
    if (on_altstack && !crossed_altstack && (regs[13] < alt_lo || regs[13] > alt_hi)) {
      bounds_detail::ParsedVma nvma{};
      if (bounds_detail::query_covering_vma(regs[13], &nvma) && (nvma.prot & PROT_READ) != 0) {
        crossed_altstack = true;
        just_crossed_alt = true;
      }
    }
    uint32_t fflags = 0U;
    const uintptr_t next_pc =
        detail::normalize_and_restore_pc(next_raw_pc, regs[13], hooks, &fflags);
    if (next_pc == cur_pc && regs[13] == prev_sp) break;
    cur_pc = next_pc;
    next_exact_pc = sig_frame;
    record_frame(cur_pc, regs[13], fflags);
    if (!just_crossed_alt && !sig_frame && regs[13] < prev_sp) break;
  }

#elif defined(__x86_64__)
  if (optional_context != nullptr) return YUKIIHOOK_C_INVALID_ARGUMENT;
  uint64_t regs[detail::DwarfState::kMaxRegs]{};
  uintptr_t cur_pc = 0U;
  uint64_t saved_callee[5]{};
  uintptr_t rbp_val = 0U, rsp_val = 0U, rip_val = 0U;
  __asm__ volatile(
      "mov %%rbx, 0(%3)\n\t"
      "mov %%r12, 8(%3)\n\t"
      "mov %%r13, 16(%3)\n\t"
      "mov %%r14, 24(%3)\n\t"
      "mov %%r15, 32(%3)\n\t"
      "mov %%rbp, %0\n\t"
      "mov %%rsp, %1\n\t"
      "lea (%%rip), %2\n\t"
      : "=&r"(rbp_val), "=&r"(rsp_val), "=&r"(rip_val)
      : "r"(saved_callee)
      : "memory");
  regs[3] = saved_callee[0];
  regs[6] = rbp_val;
  regs[7] = rsp_val;
  regs[12] = saved_callee[1];
  regs[13] = saved_callee[2];
  regs[14] = saved_callee[3];
  regs[15] = saved_callee[4];
  regs[16] = reinterpret_cast<uintptr_t>(__builtin_return_address(0));
  cur_pc = rip_val;

  bool cur_is_exact_pc = false;
  for (size_t step = 0U; step < max_steps && cur_pc != 0U; ++step) {
    const uintptr_t prev_sp = static_cast<uintptr_t>(regs[7]);
    const uintptr_t prev_fp = static_cast<uintptr_t>(regs[6]);
    const uintptr_t lookup_pc = cur_is_exact_pc ? cur_pc : (cur_pc - 1U);
    uintptr_t next_raw_pc = 0U;
    bool stepped = false;
    bool reached_end = false;
    bool sig_frame = false;
    if (use_accurate) {
      detail::UnwindModuleTable tbl{};
      if (detail::find_unwind_table_for_pc(lookup_pc, hooks.avoid_dl_iterate_phdr,
                                           hooks.avoid_blocking_locks, &tbl) &&
          tbl.eh_frame_hdr != 0U) {
        stepped = sig_guard::guarded_run([&]() noexcept {
                    if (!detail::step_dwarf_eh_frame(tbl.vmas, tbl.vma_count, tbl.eh_frame_hdr,
                                                     lookup_pc, cur_is_exact_pc, regs, &next_raw_pc,
                                                     &reached_end, &sig_frame)) {
                      next_raw_pc = 0U;
                    }
                  }) &&
                  next_raw_pc != 0U;
      }
    }
    if (reached_end) break;
    if (!stepped) {
      if (prev_fp == 0U || (prev_fp & 7U) != 0U || prev_fp < prev_sp ||
          prev_fp - prev_sp > (1U << 20U)) {
        break;
      }
      uintptr_t pair[2]{};
      if (!sig_guard::safe_read_bytes(prev_fp, pair, sizeof(pair)) || pair[1] == 0U) break;
      next_raw_pc = pair[1];
      regs[6] = (pair[0] > prev_fp && pair[0] - prev_fp <= (1U << 20U)) ? pair[0] : 0U;
      regs[7] = prev_fp + 16U;
      stepped = true;
    }
    if (!stepped || next_raw_pc == 0U) break;
    uint32_t fflags = 0U;
    const uintptr_t next_pc = detail::normalize_and_restore_pc(
        next_raw_pc, static_cast<uintptr_t>(regs[7]), hooks, &fflags);
    if (!cur_is_exact_pc && next_pc == cur_pc && static_cast<uintptr_t>(regs[7]) == prev_sp) break;
    cur_pc = next_pc;
    cur_is_exact_pc = sig_frame;
    record_frame(cur_pc, static_cast<uintptr_t>(regs[7]), fflags);
    if (!sig_frame && static_cast<uintptr_t>(regs[7]) < prev_sp) break;
  }
#else
  (void)optional_context;
  (void)use_accurate;
  (void)max_steps;
  (void)record_frame;
  return YUKIIHOOK_C_UNSUPPORTED_ARCHITECTURE;
#endif

  *out_total = emitted;
  return YUKIIHOOK_C_SUCCESS;
}
#endif

}  // namespace yukiihook::backtracer

#pragma GCC visibility pop

#endif  // YUKIIHOOK_ENABLE_BACKTRACER || YUKIIHOOK_ENABLE_DWARF_SHADOW_UNWIND
