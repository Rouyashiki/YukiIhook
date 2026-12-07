// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Rouyashiki <https://rouyashiki.org>

#include <cstring>

#include "arch/arm64.hpp"

namespace yukiihook::a64 {

namespace {

[[nodiscard]] bool reg_is(uint32_t bits, unsigned shift, uint32_t reg) {
  return ((bits >> shift) & 31U) == reg;
}

[[nodiscard]] bool is_pauth_lr(uint32_t bits) {
  return bits == 0xd50324ffU ||                                         // pacm
         bits == 0xdac1a3feU ||                                         // paciasppc
         bits == 0xdac1a7feU ||                                         // pacibsppc
         bits == 0xdac183feU ||                                         // pacnbiasppc
         bits == 0xdac187feU ||                                         // pacnbibsppc
         (bits & 0xffc0001fU) == 0xf380001fU ||                         // autiasppc / autibsppc
         (bits & 0xffc0001fU) == 0x5500001fU ||                         // retaasppc / retabsppc
         (bits & 0xfffffc1fU) == 0xdac1901eU ||                         // autiasppcr
         (bits & 0xfffffc1fU) == 0xdac1941eU ||                         // autibsppcr
         ((bits & 0xfffffbe0U) == 0xd65f0be0U && (bits & 31U) != 31U);  // ret*sppcr
}

[[nodiscard]] bool is_exclusive_mem(uint32_t bits) {
  return (bits & 0x3fa00000U) == 0x08000000U ||  // ldxr / stxr / ldaxr / stlxr
         (bits & 0xbfa00000U) == 0x88200000U;    // ldxp / stxp / ldaxp / stlxp
}

[[nodiscard]] bool is_exclusive_load(uint32_t bits) {
  return is_exclusive_mem(bits) && (bits & (1U << 22U)) != 0U;
}

[[nodiscard]] bool is_supported_dp_imm(uint32_t bits) {
  if ((bits & 0xffc0001fU) == 0xf380001fU)  // autiasppc / autibsppc
    return false;
  const unsigned op1 = (bits >> 23) & 7U;
  if (op1 <= 1U) return false;
  if (op1 == 5U) {
    const unsigned opc = (bits >> 29) & 3U;
    const bool sf = (bits & 0x80000000U) != 0;
    return opc != 1U && (sf || (bits & 0x00400000U) == 0);
  }
  return true;
}

[[nodiscard]] bool is_supported_dp_reg(uint32_t bits) { return !is_pauth_lr(bits); }

[[nodiscard]] bool is_supported_load_store(uint32_t bits) {
  if ((bits & 0x3b000000U) == 0x18000000U) return false;
  if ((bits & 0xfb000c00U) == 0x19000400U)
    return false;  // FEAT_MOPS CPY*/SET* triads cannot be split safely.
  return !is_exclusive_mem(bits);
}

[[nodiscard]] bool is_supported_branch_sys(uint32_t bits, bool* is_terminal) {
  if ((bits & 0xfe000000U) == 0x54000000U ||  // B.cond / BC.cond
      (bits & 0x7c000000U) == 0x14000000U ||  // B / BL
      (bits & 0x7e000000U) == 0x34000000U ||  // CBZ / CBNZ
      (bits & 0x7e000000U) == 0x36000000U ||  // TBZ / TBNZ
      (bits & 0x7e000000U) == 0x74000000U ||  // FEAT_CMPBR
      (bits & 0xffc0001fU) == 0x5500001fU) {  // RETAASPPC / RETABSPPC
    return false;
  }
  if ((bits & 0xff000000U) == 0xd4000000U) {
    return (bits & 0xffe0001fU) == 0xd4000001U;  // SVC only
  }
  if ((bits & 0xffc00000U) == 0xd5000000U) {
    if (bits == 0xd50324ffU) return false;      // PACM
    if ((bits & 0xfffff01fU) == 0xd503201fU ||  // HINT (BTI/PACIxSP/NOP)
        bits == 0xd50330ffU ||                  // SB
        (bits & 0xfff8f01fU) == 0xd500401fU) {  // MSR (immediate)
      return true;
    }
    if ((bits & 0xfffff0ffU) == 0xd503305fU ||  // CLREX
        (bits & 0xfffff0ffU) == 0xd503309fU ||  // DSB
        (bits & 0xfffff3ffU) == 0xd503323fU ||  // DSB nXS
        (bits & 0xfffff0ffU) == 0xd50330bfU ||  // DMB
        (bits & 0xfffff0ffU) == 0xd50330dfU) {  // ISB
      return true;
    }
    return (bits & 0xfff00000U) == 0xd5300000U ||  // MRS
           (bits & 0xfff00000U) == 0xd5100000U ||  // MSR (register)
           (bits & 0xfff80000U) == 0xd5080000U ||  // SYS
           (bits & 0xfff80000U) == 0xd5280000U;    // SYSL
  }
  if ((bits & 0xfe000000U) == 0xd6000000U) {
    if (is_pauth_lr(bits)) return false;
    if ((bits & 0xfffffc1fU) == 0xd61f0000U ||  // BR
        (bits & 0xfffffc1fU) == 0xd65f0000U ||  // RET
        (bits & 0xfefff800U) == 0xd61f0800U ||  // BRAA* / BRAB*
        (bits & 0xfffffbffU) == 0xd65f0bffU) {  // RETAA / RETAB
      *is_terminal = true;
      return true;
    }
    return (bits & 0xfffffc1fU) == 0xd63f0000U ||  // BLR
           (bits & 0xfefff800U) == 0xd63f0800U;    // BLRAA* / BLRAB*
  }
  return false;
}

[[nodiscard]] bool indirect_far_call_allowed(const EmitPolicy& policy, uintptr_t target) {
  if (!policy.allow_indirect_far) return false;
  if (policy.far_call_check != nullptr) {
    return policy.far_call_check(target, policy.far_call_user);
  }
  return !policy.target_bti_guarded;
}

[[nodiscard]] bool indirect_far_branch_allowed(const EmitPolicy& policy, uintptr_t target,
                                               uint8_t scratch_reg, uintptr_t tramp_start,
                                               size_t tramp_cap) {
  if (!policy.allow_indirect_far || scratch_reg >= 31U) return false;
  if (target >= tramp_start && tramp_cap <= UINTPTR_MAX - tramp_start &&
      target < tramp_start + tramp_cap) {
    return !policy.target_bti_guarded;
  }
  if (policy.far_branch_check != nullptr) {
    return policy.far_branch_check(target, scratch_reg, policy.far_branch_user);
  }
  return !policy.target_bti_guarded;
}

[[nodiscard]] uintptr_t mapped_whole_target(const WholeFuncPlan& plan, uintptr_t source,
                                            uintptr_t destination, uintptr_t target) {
  const size_t span = static_cast<size_t>(plan.count) * 4U;
  if (target >= source && target < source + span && ((target - source) & 3U) == 0U) {
    return destination + plan.offsets[(target - source) / 4U];
  }
  return target;
}

}  // namespace

const char* error_name(Error error) {
  switch (error) {
    case Error::None:
      return "none";
    case Error::InvalidInput:
      return "invalid_input";
    case Error::Unsupported:
      return "unsupported_instruction";
    case Error::Overlap:
      return "overlapping_literal";
    case Error::Unreachable:
      return "unreachable_branch";
    case Error::Capacity:
      return "insufficient_capacity";
    case Error::Mapping:
      return "no_trampoline_mapping";
    case Error::Protect:
      return "trampoline_protection";
    case Error::PatchRejected:
      return "patch_rejected";
    case Error::SymbolTooShort:
      return "symbol_too_short";
    case Error::InteriorBranch:
      return "interior_branch_target";
    case Error::ConcurrentUnsafe:
      return "concurrent_unsafe";
  }
  return "unknown";
}

bool is_bti_landing(uint32_t bits) {
  return bits == 0xd503245fU ||  // bti c
         bits == 0xd503249fU ||  // bti j
         bits == 0xd50324dfU;    // bti jc
}

bool is_implicit_bti_pac(uint32_t bits) {
  return bits == 0xd503233fU ||  // paciasp
         bits == 0xd503237fU ||  // pacibsp
         bits == 0xdac1a3feU ||  // paciasppc
         bits == 0xdac1a7feU;    // pacibsppc
}

bool needs_entry_landing(uint32_t bits) {
  return is_bti_landing(bits) || is_implicit_bti_pac(bits);
}

int64_t extend(uint32_t value, unsigned bits) {
  const uint32_t sign = uint32_t{1} << (bits - 1U);
  const uint32_t masked = value & ((uint32_t{1} << bits) - 1U);
  const uint32_t ext = (masked ^ sign) - sign;
  return (ext & 0x80000000U) != 0 ? -static_cast<int64_t>((~ext) + 1U) : static_cast<int64_t>(ext);
}

bool add_signed(uintptr_t base, int64_t delta, uintptr_t* result) {
  if (result == nullptr) return false;
  if (delta >= 0) {
    const uint64_t mag = static_cast<uint64_t>(delta);
    if (static_cast<uint64_t>(base) > UINTPTR_MAX - mag) return false;
    *result = static_cast<uintptr_t>(static_cast<uint64_t>(base) + mag);
  } else {
    const uint64_t mag = static_cast<uint64_t>(-(delta + 1)) + 1ULL;
    if (static_cast<uint64_t>(base) < mag) return false;
    *result = static_cast<uintptr_t>(static_cast<uint64_t>(base) - mag);
  }
  return true;
}

bool immediate(uintptr_t from, uintptr_t to, unsigned bits, int64_t* value) {
  if (value == nullptr || bits == 0 || bits > 26 || ((from | to) & 3U) != 0) return false;
  const uintptr_t limit = uintptr_t{1} << (bits + 1U);
  const bool backward = to < from;
  const uintptr_t distance = backward ? from - to : to - from;
  if (backward ? distance > limit : distance >= limit) return false;
  const int64_t delta = static_cast<int64_t>(distance / 4U);
  *value = backward ? -delta : delta;
  return true;
}

bool adr_immediate(uintptr_t from, uintptr_t to, int64_t* value) {
  if (value == nullptr) return false;
  constexpr uintptr_t limit = uintptr_t{1} << 20;
  const bool backward = to < from;
  const uintptr_t distance = backward ? from - to : to - from;
  if (backward ? distance > limit : distance >= limit) return false;
  *value = backward ? -static_cast<int64_t>(distance) : static_cast<int64_t>(distance);
  return true;
}

bool adrp_immediate(uintptr_t from, uintptr_t to, int64_t* pages) {
  if (pages == nullptr) return false;
  const uintptr_t from_page = from & ~uintptr_t{4095};
  const uintptr_t to_page = to & ~uintptr_t{4095};
  constexpr uint64_t limit = uint64_t{1} << 20;
  const bool backward = to_page < from_page;
  const uint64_t distance_pages =
      static_cast<uint64_t>(backward ? from_page - to_page : to_page - from_page) >> 12;
  if (backward ? distance_pages > limit : distance_pages >= limit) return false;
  *pages = backward ? -static_cast<int64_t>(distance_pages) : static_cast<int64_t>(distance_pages);
  return true;
}

bool pauth_lr_imm16(uintptr_t at, uintptr_t target, uint32_t* imm16_out) {
  if (imm16_out == nullptr || ((at | target) & 3U) != 0U || at < target) return false;
  const uintptr_t diff = at - target;
  if (diff > uintptr_t{0xffffU} * 4U) return false;
  *imm16_out = static_cast<uint32_t>(diff >> 2U);
  return true;
}

namespace detail {

bool writes_gpr(uint32_t bits, uint32_t reg) {
  const unsigned op0 = (bits >> 25) & 0xfU;
  if (op0 == 8U || op0 == 9U) {
    return reg_is(bits, 0, reg);
  }
  if ((op0 & 7U) == 5U) {
    // FEAT_PAuth_LR PACIA171615/PACIB171615/AUTIA171615/AUTIB171615 implicitly modify X17.
    if (bits == 0xdac18bfeU || bits == 0xdac18ffeU || bits == 0xdac1bbfeU || bits == 0xdac1bffeU) {
      return reg == 17U;
    }
    // Flag-only DP-register forms (CCMP/CCMN, RMIF, SETF8/SETF16) have no GPR destination.
    if ((bits & 0x3fe00410U) == 0x3a400000U || (bits & 0xffe07c10U) == 0xba000400U ||
        (bits & 0xfffffc1fU) == 0x3a00080dU || (bits & 0xfffffc1fU) == 0x3a00480dU) {
      return false;
    }
    return reg_is(bits, 0, reg);
  }
  if ((op0 & 5U) == 4U) {
    if ((bits & 0x3b000000U) == 0x18000000U) {
      const bool vr = (bits & 0x04000000U) != 0;
      const unsigned opc = (bits >> 30) & 3U;
      return !vr && opc != 3U && reg_is(bits, 0, reg);
    }
    // FEAT_LS64 LD64B loads Rt..Rt+7.
    if ((bits & 0xfffffc00U) == 0xf83fd000U) {
      const uint32_t rt = bits & 31U;
      if (rt <= 23U && reg >= rt && reg < rt + 8U) return true;
    }
    // FEAT_MOPS CPY* updates Rd, Rn, Rs; SET* updates Rd, Rn (bit 26 overlaps FP/SIMD).
    if ((bits & 0xfb000c00U) == 0x19000400U) {
      const bool is_set = (bits & 0x00c00000U) == 0x00c00000U;
      return reg_is(bits, 0, reg) || reg_is(bits, 5, reg) || (!is_set && reg_is(bits, 16, reg));
    }
    const bool may_write_rn =
        (bits & 0x3b200400U) == 0x38000400U || (bits & 0x3b200c00U) == 0x38200c00U ||
        (bits & 0x3a800000U) == 0x28800000U || (bits & 0xbe800000U) == 0x0c800000U ||
        (bits & 0xff200400U) == 0xd9200400U || (bits & 0xbfa01c00U) == 0x99000800U ||
        (bits & 0xbfbffc00U) == 0x99800800U;
    if (may_write_rn && reg_is(bits, 5, reg)) return true;
    if ((bits & 0x04000000U) != 0) return false;
    if ((bits & 0x3b000000U) == 0x39000000U || (bits & 0x3b200000U) == 0x38000000U) {
      const unsigned sz = (bits >> 30U) & 3U;
      const unsigned opc = (bits >> 22U) & 3U;
      if (opc == 0U || (sz == 3U && opc == 2U)) return false;
      return reg_is(bits, 0, reg);
    }
    if ((bits & 0x3a000000U) == 0x28000000U) {
      const bool is_load = (bits & 0x00400000U) != 0U;
      return is_load && (reg_is(bits, 0, reg) || reg_is(bits, 10, reg));
    }
    if ((bits & 0xbfa0ec00U) == 0x99000800U) {
      const bool is_load = (bits & 0x00400000U) != 0U;
      return is_load && (reg_is(bits, 0, reg) || reg_is(bits, 16, reg));
    }
    if ((bits & 0xbfbffc00U) == 0x99800800U) {
      return (bits & 0x00400000U) != 0U && reg_is(bits, 0, reg);
    }
    if ((bits & 0xbfa00000U) == 0x08200000U || (bits & 0xbf20fc00U) == 0x19200c00U) {
      const uint32_t rs = (bits >> 16U) & 31U;
      if (rs < 30U && reg == rs + 1U) return true;
    }
    return reg_is(bits, 0, reg) || reg_is(bits, 10, reg) || reg_is(bits, 16, reg);
  }
  if ((op0 & 7U) == 7U) {
    bool scalar_gpr = false;
    if ((bits & 0x5f000000U) == 0x1e000000U && (bits & 0x20000000U) == 0U) {
      const unsigned opcode = (bits >> 16U) & 7U;
      if ((bits & 0x00200000U) == 0U) {
        scalar_gpr = (opcode <= 1U);
      } else if ((bits & 0x0000fc00U) == 0U) {
        const unsigned rmode = (bits >> 19U) & 3U;
        const bool top_64_d1 = (bits & 0x80c00000U) == 0x80800000U;
        scalar_gpr = opcode <= 1U || ((opcode == 4U || opcode == 5U) && rmode == 0U) ||
                     (opcode == 6U && (rmode == 0U || (rmode == 1U && top_64_d1))) ||
                     (rmode == 3U && opcode == 6U && (bits & 0x80c00000U) == 0x00400000U);
      }
    }
    const bool simd_mov_to_gpr = (bits & 0xbfe0ec00U) == 0x0e002c00U;
    return (scalar_gpr || simd_mov_to_gpr) && reg_is(bits, 0, reg);
  }
  if (op0 == 10U || op0 == 11U) {
    if ((bits & 0xfff00000U) == 0xd5300000U || (bits & 0xfff80000U) == 0xd5280000U) {
      return reg_is(bits, 0, reg);
    }
    if (bits == 0xd503211fU || bits == 0xd503215fU || bits == 0xd503219fU || bits == 0xd50321dfU)
      return reg == 17U;
    if (bits == 0xd503251fU) return reg == 16U;
  }
  return false;
}

bool reads_gpr(uint32_t bits, uint32_t reg) {
  const unsigned op0 = (bits >> 25U) & 0xfU;
  // SVE (op0==2) and SME (op0==0, bit31==1): conservatively treat all GPRs as read.
  if (op0 == 2U || (op0 == 0U && (bits & 0x80000000U) != 0U)) {
    return true;
  }
  if (op0 == 8U || op0 == 9U) {
    if ((bits & 0xffc0001fU) == 0xf380001fU) return false;
    const unsigned op1 = (bits >> 23U) & 7U;
    if (op1 <= 1U) return false;
    if (op1 == 5U) {
      return ((bits >> 29U) & 3U) == 3U && reg_is(bits, 0, reg);  // MOVK reads Rd in place.
    }
    if (op1 == 6U && ((bits >> 29U) & 3U) == 1U && reg_is(bits, 0, reg)) {
      return true;  // BFM / BFI / BFXIL read Rd in place.
    }
    if (op1 == 7U && reg_is(bits, 16, reg)) return true;
    return reg_is(bits, 5, reg);
  }
  if ((op0 & 7U) == 5U) {
    if (bits == 0xdac18bfeU || bits == 0xdac18ffeU || bits == 0xdac1bbfeU || bits == 0xdac1bffeU) {
      return reg == 15U || reg == 16U || reg == 17U;
    }
    if ((bits & 0x5fe00000U) == 0x5ac00000U) {
      const bool pac_1src = (bits & 0x001f0000U) == 0x00010000U;
      return reg_is(bits, 5, reg) || (pac_1src && reg_is(bits, 0, reg));
    }
    if ((bits & 0x5f000000U) == 0x1b000000U) {
      return reg_is(bits, 5, reg) || reg_is(bits, 16, reg) || reg_is(bits, 10, reg);
    }
    return reg_is(bits, 5, reg) || reg_is(bits, 16, reg);
  }
  if ((op0 & 5U) == 4U) {
    if ((bits & 0x3b000000U) == 0x18000000U) return false;
    if (reg_is(bits, 5, reg)) return true;
    if (((bits & 0x3b200800U) == 0x38200800U || (bits & 0x3f000000U) == 0x08000000U ||
         (bits & 0xbf20fc00U) == 0x19200c00U || (bits & 0xbf20fc00U) == 0x19200800U ||
         (bits & 0xff200c00U) == 0x19200000U || (bits & 0xbfe0ec00U) == 0x99000800U ||
         (bits & 0x3b200c00U) == 0x38200000U || (bits & 0xbe800000U) == 0x0c800000U) &&
        reg_is(bits, 16, reg)) {
      return true;
    }
    // FEAT_LS64 ST64B / ST64BV / ST64BV0 read Rt..Rt+7.
    if ((bits & 0xfffffc00U) == 0xf83f9000U || (bits & 0xffe0fc00U) == 0xf820b000U ||
        (bits & 0xffe0fc00U) == 0xf820a000U) {
      const uint32_t rt = bits & 31U;
      if (rt <= 23U && reg >= rt && reg < rt + 8U) return true;
    }
    if ((bits & 0x04000000U) == 0U) {
      if ((bits & 0xbfa00000U) == 0x08200000U || (bits & 0xbf20fc00U) == 0x19200c00U) {
        const uint32_t rs = (bits >> 16U) & 31U;
        const uint32_t rt = bits & 31U;
        if ((rs < 30U && reg == rs + 1U) || (rt < 30U && reg == rt + 1U)) return true;
      }
      if (reg_is(bits, 0, reg)) return true;
      if (((bits & 0x3a000000U) == 0x28000000U || (bits & 0xbfe00000U) == 0x88200000U) &&
          reg_is(bits, 10, reg)) {
        return true;
      }
    }
    return false;
  }
  if ((op0 & 7U) == 7U) {
    const bool scalar_from_gpr =
        ((bits & 0x5f200000U) == 0x1e200000U && (bits & 0x0000fc00U) == 0U) ||
        (bits & 0x5f3e0000U) == 0x1e020000U;
    const bool simd_from_gpr = (bits & 0xbfe00400U) == 0x0e000400U;
    return (scalar_from_gpr || simd_from_gpr) && reg_is(bits, 5, reg);
  }
  if (op0 == 10U || op0 == 11U) {
    if ((bits & 0x7c000000U) == 0x34000000U) return reg_is(bits, 0, reg);
    if ((bits & 0x7e000000U) == 0x74000000U) {
      const bool has_rm = (bits & 0x01000000U) == 0U;
      return reg_is(bits, 0, reg) || (has_rm && reg_is(bits, 16, reg));
    }
    if ((bits & 0xfff00000U) == 0xd5100000U || (bits & 0xfff80000U) == 0xd5080000U) {
      return reg_is(bits, 0, reg);
    }
    if (bits == 0xd503211fU || bits == 0xd503215fU || bits == 0xd503219fU || bits == 0xd50321dfU) {
      return reg == 15U || reg == 16U || reg == 17U;
    }
    if (bits == 0xd50324ffU) return reg == 15U || reg == 16U;
    if (bits == 0xd503251fU) return reg == 16U;
    if ((bits & 0xfe000000U) == 0xd6000000U) {
      if ((bits & 0xfffffbe0U) == 0xd65f0be0U && (bits & 31U) != 31U) {
        return reg_is(bits, 0, reg);
      }
      if ((bits & 0xfffffc1fU) == 0xd61f0000U || (bits & 0xfffffc1fU) == 0xd63f0000U ||
          (bits & 0xfffffc1fU) == 0xd65f0000U) {
        return reg_is(bits, 5, reg);
      }
      if ((bits & 0xfefff800U) == 0xd61f0800U || (bits & 0xfefff800U) == 0xd63f0800U) {
        const bool has_mod_reg = (bits & 0x01000000U) != 0U;
        return reg_is(bits, 5, reg) || (has_mod_reg && reg_is(bits, 0, reg));
      }
    }
  }
  return false;
}

uint8_t select_far_scratch(const Plan& plan, size_t up_to_index, bool allow_ip_clobber) {
  (void)up_to_index;
  if (plan.preserve_scratch && !allow_ip_clobber) return 31U;
  bool touches_16 = false;
  bool touches_17 = false;
  for (size_t i = 0; i < plan.count; ++i) {
    touches_16 |= plan.instructions[i].writes_x16 || plan.instructions[i].reads_x16;
    touches_17 |= plan.instructions[i].writes_x17 || plan.instructions[i].reads_x17;
  }
  if (!touches_16) return 16U;
  if (!touches_17) return 17U;
  return 31U;
}

RegUse classify_scratch_gpr(uint32_t bits, uint32_t reg, bool allow_ret_kill_temps) {
  if (reg < 9U || reg > 17U) return RegUse::Read;
  // FEAT_PAuth_LR: PACM primes PSTATE.PACM so paired auth/signing ops read X16 (and X15).
  if (bits == 0xd50324ffU) {
    return (reg == 15U || reg == 16U) ? RegUse::Read : RegUse::None;
  }
  if (bits == 0xdac1a3feU || bits == 0xdac1a7feU || bits == 0xdac183feU || bits == 0xdac187feU ||
      (bits & 0xffc0001fU) == 0xf380001fU) {
    return RegUse::None;
  }
  if ((bits & 0xffc0001fU) == 0x5500001fU) {
    return allow_ret_kill_temps ? RegUse::Killed : RegUse::Read;
  }
  if ((bits & 0xfffffc1fU) == 0xdac1901eU || (bits & 0xfffffc1fU) == 0xdac1941eU) {
    return reg_is(bits, 5, reg) ? RegUse::Read : RegUse::None;
  }
  if ((bits & 0xfffffbe0U) == 0xd65f0be0U && (bits & 31U) != 31U) {
    if (reg_is(bits, 0, reg)) return RegUse::Read;
    return allow_ret_kill_temps ? RegUse::Killed : RegUse::Read;
  }
  if ((bits & 0x1f000000U) == 0x10000000U) {
    return reg_is(bits, 0, reg) ? RegUse::Killed : RegUse::None;
  }
  if ((bits & 0x1f800000U) == 0x12800000U) {
    if ((bits & 0x80000000U) == 0U && ((bits >> 21U) & 3U) >= 2U) return RegUse::Read;
    const unsigned opc = (bits >> 29U) & 3U;
    if (opc == 3U) return reg_is(bits, 0, reg) ? RegUse::Read : RegUse::None;
    if (opc == 0U || opc == 2U) return reg_is(bits, 0, reg) ? RegUse::Killed : RegUse::None;
    return RegUse::Read;
  }
  const unsigned op0 = (bits >> 25U) & 0xfU;
  if (op0 == 8U || op0 == 9U) {
    if ((bits & 0xffc0001fU) == 0xf380001fU) return RegUse::None;
    const unsigned op1 = (bits >> 23U) & 7U;
    if (op1 != 2U && op1 != 4U && op1 != 6U && op1 != 7U) return RegUse::Read;
    if ((bits & 0x80400000U) == 0x00400000U && (op1 == 4U || op1 == 6U || op1 == 7U))
      return RegUse::Read;
    if (op1 == 6U && ((bits >> 29U) & 3U) == 3U) return RegUse::Read;
    if (reg_is(bits, 5, reg)) return RegUse::Read;
    if (op1 == 7U && reg_is(bits, 16, reg)) return RegUse::Read;
    if (op1 == 6U && ((bits >> 29U) & 3U) == 1U && reg_is(bits, 0, reg)) return RegUse::Read;
    return reg_is(bits, 0, reg) ? RegUse::Killed : RegUse::None;
  }
  if ((op0 & 7U) == 5U) {
    if (is_pauth_lr(bits)) return RegUse::Read;
    const bool logical_shift = (bits & 0x1f000000U) == 0x0a000000U &&
                               !((bits & 0x80000000U) == 0U && ((bits >> 15U) & 1U) != 0U);
    const bool add_sub_shift = (bits & 0x1f200000U) == 0x0b000000U && ((bits >> 22U) & 3U) != 3U &&
                               !((bits & 0x80000000U) == 0U && ((bits >> 15U) & 1U) != 0U);
    const bool add_sub_ext = (bits & 0x1f200000U) == 0x0b200000U && ((bits >> 22U) & 3U) == 0U &&
                             ((bits >> 10U) & 7U) <= 4U;
    const bool adc_sbc = (bits & 0x1fe0fc00U) == 0x1a000000U;
    const bool csel = (bits & 0x3fe00800U) == 0x1a800000U;
    const bool dp_3src = (bits & 0x1f000000U) == 0x1b000000U;
    const unsigned dp2_opc = (bits >> 10U) & 0x3fU;
    const bool dp_2src = (bits & 0x5fe00000U) == 0x1ac00000U &&
                         (dp2_opc == 2U || dp2_opc == 3U || (dp2_opc >= 8U && dp2_opc <= 11U));
    const bool dp_1src = (bits & 0x5fe00000U) == 0x5ac00000U && ((bits >> 10U) & 0x7ffU) <= 5U;

    if (dp_1src) {
      if (reg_is(bits, 5, reg)) return RegUse::Read;
      return reg_is(bits, 0, reg) ? RegUse::Killed : RegUse::None;
    }
    if (logical_shift || add_sub_shift || add_sub_ext || adc_sbc || csel || dp_3src || dp_2src) {
      if (reg_is(bits, 5, reg) || reg_is(bits, 16, reg)) return RegUse::Read;
      if (dp_3src && reg_is(bits, 10, reg)) return RegUse::Read;
      return reg_is(bits, 0, reg) ? RegUse::Killed : RegUse::None;
    }
    return RegUse::Read;
  }
  if ((bits & 0x3b000000U) == 0x39000000U) {
    if (reg_is(bits, 5, reg)) return RegUse::Read;
    const bool vr = (bits & 0x04000000U) != 0U;
    const unsigned sz = (bits >> 30U) & 3U;
    const unsigned opc = (bits >> 22U) & 3U;
    if (vr) return (sz >= 1U && opc >= 2U) ? RegUse::Read : RegUse::None;
    if (sz == 3U && opc == 2U) return RegUse::None;
    if (sz >= 2U && opc == 3U) return RegUse::Read;
    if (opc == 0U) return reg_is(bits, 0, reg) ? RegUse::Read : RegUse::None;
    return reg_is(bits, 0, reg) ? RegUse::Killed : RegUse::None;
  }
  if ((bits & 0xfffffc1fU) == 0xd65f0000U) {
    const uint32_t rn = (bits >> 5U) & 31U;
    if (rn == reg) return RegUse::Read;
    return allow_ret_kill_temps ? RegUse::Killed : RegUse::Read;
  }
  if ((bits & 0xfffffbffU) == 0xd65f0bffU) {
    return allow_ret_kill_temps ? RegUse::Killed : RegUse::Read;
  }
  if ((bits & 0x7c000000U) == 0x14000000U) {
    return (bits & 0x80000000U) != 0U ? RegUse::Read : RegUse::None;
  }
  if ((bits & 0xff000000U) == 0x54000000U) {
    if ((bits & 0x10U) != 0U && (bits & 0xfU) >= 14U) return RegUse::Read;
    return RegUse::None;
  }
  if ((bits & 0x7e000000U) == 0x34000000U || (bits & 0x7e000000U) == 0x36000000U) {
    return reg_is(bits, 0, reg) ? RegUse::Read : RegUse::None;
  }
  if ((bits & 0x7f00c000U) == 0x74000000U || (bits & 0xff008000U) == 0x74008000U) {
    const unsigned cc = (bits >> 21U) & 7U;
    if (cc == 4U || cc == 5U) return RegUse::Read;
    return (reg_is(bits, 0, reg) || reg_is(bits, 16, reg)) ? RegUse::Read : RegUse::None;
  }
  if ((bits & 0x7f004000U) == 0x75000000U) {
    const unsigned cc = (bits >> 21U) & 7U;
    if (cc == 4U || cc == 5U) return RegUse::Read;
    return reg_is(bits, 0, reg) ? RegUse::Read : RegUse::None;
  }
  if ((bits & 0xfffff01fU) == 0xd503201fU) {
    if (bits == 0xd503211fU || bits == 0xd503215fU || bits == 0xd503219fU || bits == 0xd50321dfU)
      return (reg == 15U || reg == 16U || reg == 17U) ? RegUse::Read : RegUse::None;
    if (bits == 0xd50324ffU) return (reg == 15U || reg == 16U) ? RegUse::Read : RegUse::None;
    if (bits == 0xd503251fU) return reg == 16U ? RegUse::Read : RegUse::None;
    return RegUse::None;
  }
  if ((op0 & 7U) == 7U) {
    if ((bits & 0x10000000U) == 0U) {
      if ((bits & 0xbfe08400U) == 0x0e000400U) {
        const unsigned imm4 = (bits >> 11U) & 0xfU;
        if (imm4 == 1U || imm4 == 3U) return reg_is(bits, 5, reg) ? RegUse::Read : RegUse::None;
        if ((imm4 == 5U || imm4 == 7U) && (bits & 0x001f0000U) != 0U)
          return reg_is(bits, 0, reg) ? RegUse::Killed : RegUse::None;
        return RegUse::Read;
      }
      return RegUse::None;
    }
    if ((bits & 0x5f000000U) == 0x1f000000U) return RegUse::None;
    if ((bits & 0x5f000000U) == 0x1e000000U) {
      if ((bits & 0x20000000U) != 0U) return RegUse::Read;
      if ((bits & 0x00200000U) == 0U) {
        const unsigned opcode = (bits >> 16U) & 7U;
        if (opcode <= 1U) return reg_is(bits, 0, reg) ? RegUse::Killed : RegUse::None;
        if (opcode == 2U || opcode == 3U) return reg_is(bits, 5, reg) ? RegUse::Read : RegUse::None;
        return RegUse::Read;
      }
      if ((bits & 0x0000fc00U) == 0U) {
        const unsigned rmode = (bits >> 19U) & 3U;
        const unsigned opcode = (bits >> 16U) & 7U;
        const bool top_64_d1 = (bits & 0x80c00000U) == 0x80800000U;
        if (opcode <= 1U || ((opcode == 4U || opcode == 5U) && rmode == 0U) ||
            (opcode == 6U && (rmode == 0U || (rmode == 1U && top_64_d1))) ||
            (rmode == 3U && opcode == 6U && (bits & 0x80c00000U) == 0x00400000U)) {
          return reg_is(bits, 0, reg) ? RegUse::Killed : RegUse::None;
        }
        if (((opcode == 2U || opcode == 3U) && rmode == 0U) ||
            (opcode == 7U && (rmode == 0U || (rmode == 1U && top_64_d1)))) {
          return reg_is(bits, 5, reg) ? RegUse::Read : RegUse::None;
        }
        return RegUse::Read;
      }
      return RegUse::None;
    }
    return RegUse::Read;
  }
  return RegUse::Read;
}

uint8_t select_whole_far_scratch(const WholeFuncPlan& plan, size_t /*up_to_index*/,
                                 bool allow_ip_clobber) {
  if (plan.preserve_scratch && !allow_ip_clobber) return 31U;
  bool touches_16 = false;
  bool touches_17 = false;
  for (size_t i = 0U; i < plan.count; ++i) {
    touches_16 |= plan.instructions[i].writes_x16 || plan.instructions[i].reads_x16;
    touches_17 |= plan.instructions[i].writes_x17 || plan.instructions[i].reads_x17;
  }
  if (!touches_16) return 16U;
  if (!touches_17) return 17U;
  return 31U;
}

}  // namespace detail

Error decode(uint32_t bits, uintptr_t address, Instruction* out) {
  if (out == nullptr || (address & 3U) != 0) return Error::InvalidInput;
  *out = {bits,
          Kind::Copy,
          0,
          0,
          detail::writes_gpr(bits, 16),
          detail::writes_gpr(bits, 17),
          detail::reads_gpr(bits, 16),
          detail::reads_gpr(bits, 17),
          false};

  if (bits == 0xd50324ffU) {  // pacm
    out->kind = Kind::Pacm;
    return Error::None;
  }
  if (bits == 0xdac1a3feU || bits == 0xdac1a7feU || bits == 0xdac183feU || bits == 0xdac187feU) {
    out->kind = Kind::PacSpPc;
    out->target = address;
    return Error::None;
  }
  if ((bits & 0xffc0001fU) == 0xf380001fU) {  // autiasppc #imm / autibsppc #imm
    const uint64_t byte_off = static_cast<uint64_t>((bits >> 5U) & 0xffffU) * 4ULL;
    if (static_cast<uint64_t>(address) < byte_off) return Error::InvalidInput;
    out->kind = Kind::AutSpPcImm;
    out->target = static_cast<uintptr_t>(static_cast<uint64_t>(address) - byte_off);
    return Error::None;
  }
  if ((bits & 0xffc0001fU) == 0x5500001fU) {  // retaasppc #imm / retabsppc #imm
    const uint64_t byte_off = static_cast<uint64_t>((bits >> 5U) & 0xffffU) * 4ULL;
    if (static_cast<uint64_t>(address) < byte_off) return Error::InvalidInput;
    out->kind = Kind::RetSpPcImm;
    out->is_terminal = true;
    out->target = static_cast<uintptr_t>(static_cast<uint64_t>(address) - byte_off);
    return Error::None;
  }
  if ((bits & 0xfffffc1fU) == 0xdac1901eU || (bits & 0xfffffc1fU) == 0xdac1941eU) {
    out->kind = Kind::Copy;
    return Error::None;
  }
  if ((bits & 0xfffffbe0U) == 0xd65f0be0U && (bits & 31U) != 31U) {
    out->kind = Kind::Copy;
    out->is_terminal = true;
    return Error::None;
  }

  int64_t delta = 0;
  if ((bits & 0x1f000000U) == 0x10000000U) {
    const bool page = (bits & 0x80000000U) != 0;
    const uint32_t imm = (((bits >> 5) & 0x7ffffU) << 2) | ((bits >> 29) & 3U);
    delta = extend(imm, 21) * (page ? 4096 : 1);
    out->kind = page ? Kind::Adrp : Kind::Adr;
    return add_signed(page ? address & ~uintptr_t{4095} : address, delta, &out->target)
               ? Error::None
               : Error::InvalidInput;
  }

  unsigned imm_bits = 0;
  unsigned shift = 5;
  if ((bits & 0x7c000000U) == 0x14000000U) {
    out->kind = (bits & 0x80000000U) != 0 ? Kind::Call : Kind::Branch;
    out->is_terminal = out->kind == Kind::Branch;
    imm_bits = 26;
    shift = 0;
  } else if ((bits & 0xff000000U) == 0x54000000U) {
    const unsigned cond = bits & 0xfU;
    if ((bits & 0x10U) != 0U && cond >= 14U) return Error::Unsupported;
    out->kind = cond >= 14U ? Kind::BranchUncond19 : Kind::Conditional;
    out->is_terminal = cond >= 14U;
    imm_bits = 19;
  } else if ((bits & 0x7e000000U) == 0x34000000U) {
    out->kind = Kind::Compare;
    imm_bits = 19;
  } else if ((bits & 0x7e000000U) == 0x36000000U) {
    out->kind = Kind::Test;
    imm_bits = 14;
  } else if (((bits & 0x7f00c000U) == 0x74000000U || (bits & 0xff008000U) == 0x74008000U ||
              (bits & 0x7f004000U) == 0x75000000U)) {
    const unsigned cc = (bits >> 21U) & 7U;
    if (cc == 4U || cc == 5U) return Error::Unsupported;
    out->kind = Kind::CompareBranch9;
    imm_bits = 9;
  } else if ((bits & 0x3b000000U) == 0x18000000U) {
    imm_bits = 19;
    switch ((bits >> 26) & 1U) {
      case 0:
        switch ((bits >> 30) & 3U) {
          case 0:
            out->kind = Kind::LiteralW;
            out->width = 4;
            break;
          case 1:
            out->kind = Kind::LiteralX;
            out->width = 8;
            break;
          case 2:
            out->kind = Kind::LiteralSigned;
            out->width = 4;
            break;
          case 3:
            out->kind = Kind::Prefetch;
            break;
          default:
            return Error::Unsupported;
        }
        break;
      case 1:
        switch ((bits >> 30) & 3U) {
          case 0:
            out->kind = Kind::LiteralS;
            out->width = 4;
            break;
          case 1:
            out->kind = Kind::LiteralD;
            out->width = 8;
            break;
          case 2:
            out->kind = Kind::LiteralQ;
            out->width = 16;
            break;
          default:
            return Error::Unsupported;
        }
        break;
      default:
        return Error::Unsupported;
    }
  } else {
    const unsigned op0 = (bits >> 25) & 0xfU;
    bool supported = false;
    if (op0 == 8U || op0 == 9U)
      supported = is_supported_dp_imm(bits);
    else if ((op0 & 7U) == 5U)
      supported = is_supported_dp_reg(bits);
    else if ((op0 & 5U) == 4U)
      supported = is_supported_load_store(bits);
    else if ((op0 & 7U) == 7U)
      supported = true;
    else if (op0 == 2U || (op0 == 0U && (bits & 0x80000000U) != 0U))
      supported = true;
    else if (op0 == 10U || op0 == 11U)
      supported = is_supported_branch_sys(bits, &out->is_terminal);
    return supported ? Error::None : Error::Unsupported;
  }

  const uint32_t mask = (uint32_t{1} << imm_bits) - 1U;
  delta = extend((bits >> shift) & mask, imm_bits) * 4;
  return add_signed(address, delta, &out->target) ? Error::None : Error::InvalidInput;
}

bool overlaps(uintptr_t a, size_t a_size, uintptr_t b, size_t b_size) {
  return a < b + b_size && b < a + a_size;
}

bool is_literal(Kind kind) { return kind >= Kind::LiteralW && kind <= Kind::Prefetch; }

bool is_direct_branch(Kind kind) {
  return kind == Kind::Branch || kind == Kind::Call || kind == Kind::BranchUncond19 ||
         kind == Kind::Conditional || kind == Kind::Compare || kind == Kind::Test ||
         kind == Kind::CompareBranch9;
}

Error analyze(const uint8_t* source, size_t size, uintptr_t address, size_t covered_count,
              Plan* out, bool cpu_has_pauth_lr) {
  if (source == nullptr || out == nullptr || covered_count == 0 || covered_count > kMaxStolen ||
      size < covered_count * 4U || (address & 3U) != 0 ||
      address > UINTPTR_MAX - covered_count * 4U)
    return Error::InvalidInput;
  *out = Plan{};
  const size_t covered_bytes = covered_count * 4U;
  StubInfo stub{};
  if (classify_stub(source, size, address, &stub) &&
      (stub.kind == StubKind::ImmBuildJump ||
       (stub.kind == StubKind::LiteralJump && stub.inline_literal)) &&
      stub.target != 0U && (stub.target & 3U) == 0U && covered_bytes <= stub.stub_size) {
    out->count = 1U;
    out->covered_size = static_cast<uint8_t>(covered_bytes);
    out->copied_size = static_cast<uint8_t>(covered_bytes);
    out->instructions[0].kind = Kind::Branch;
    out->instructions[0].target = stub.target;
    out->instructions[0].is_terminal = true;
    out->needs_continuation = false;
    return Error::None;
  }
  out->count = static_cast<uint8_t>(covered_count);
  out->covered_size = static_cast<uint8_t>(covered_bytes);
  out->copied_size = static_cast<uint8_t>(covered_bytes);
  for (size_t i = 0; i != covered_count; ++i) {
    uint32_t bits = 0;
    memcpy(&bits, source + (i * 4U), sizeof(bits));
    const Error result = decode(bits, address + (i * 4U), &out->instructions[i]);
    if (result != Error::None) {
      if (is_exclusive_mem(bits)) out->requires_whole_func_exclusive = true;
      out->failing_offset = static_cast<uint32_t>(i * 4U);
      out->failing_bits = bits;
      return out->error = result;
    }
    const auto& insn = out->instructions[i];
    if (insn.kind == Kind::PacSpPc || (insn.kind == Kind::Pacm && cpu_has_pauth_lr)) {
      out->requires_whole_func_pauth_lr = true;
      out->failing_offset = static_cast<uint32_t>(i * 4U);
      out->failing_bits = bits;
      return out->error = Error::Unsupported;
    }
    if (is_literal(insn.kind) && insn.width != 0 &&
        (insn.target > UINTPTR_MAX - insn.width ||
         overlaps(insn.target, insn.width, address, covered_bytes))) {
      out->failing_offset = static_cast<uint32_t>(i * 4U);
      out->failing_bits = bits;
      return out->error = Error::Overlap;
    }
    if (insn.kind == Kind::Adr && insn.target >= address && insn.target < address + covered_bytes) {
      out->failing_offset = static_cast<uint32_t>(i * 4U);
      out->failing_bits = bits;
      return out->error = Error::Overlap;
    }
    if (is_direct_branch(insn.kind) && insn.target >= address &&
        insn.target < address + covered_bytes) {
      if (insn.kind == Kind::Call || ((insn.target - address) & 3U) != 0) {
        out->failing_offset = static_cast<uint32_t>(i * 4U);
        out->failing_bits = bits;
        return out->error = Error::Unsupported;
      }
    }
  }
  out->needs_continuation = !out->instructions[covered_count - 1].is_terminal;
  return Error::None;
}

Error analyze(const uint8_t* source, size_t size, uintptr_t address, Plan* out) {
  return analyze(source, size, address, 2, out);
}

uintptr_t mapped_target(const Plan& plan, uintptr_t source, uintptr_t destination,
                        uintptr_t target) {
  for (size_t i = 0; i != plan.count; ++i) {
    if (target == source + i * 4U) return destination + plan.offsets[i];
  }
  return target;
}

uint32_t branch(uintptr_t from, uintptr_t to, bool call) {
  int64_t value = 0;
  if (!immediate(from, to, 26, &value)) return 0;
  return (call ? 0x94000000U : 0x14000000U) | (static_cast<uint32_t>(value) & 0x03ffffffU);
}

void emit_word(uint8_t* out, size_t offset, uint32_t word) {
  memcpy(out + offset, &word, sizeof(word));
}

void emit_address(uint8_t* out, size_t offset, uint8_t rd, uintptr_t target) {
  for (unsigned part = 0; part != 4; ++part) {
    const uint32_t op = part == 0 ? 0xd2800000U : 0xf2800000U;
    emit_word(out, offset + (static_cast<size_t>(part) * 4U),
              op | (part << 21) |
                  (static_cast<uint32_t>((static_cast<uint64_t>(target) >> (part * 16U)) & 0xffffU)
                   << 5) |
                  rd);
  }
}

size_t emit_entry_island(uint8_t* out, size_t capacity, uintptr_t trampoline_addr,
                         uint8_t scratch) {
  if (out == nullptr || capacity < 24U || scratch >= 31U) return 0;
  emit_word(out, 0, 0xd50324dfU);  // bti jc
  emit_address(out, 4, scratch, trampoline_addr);
  emit_word(out, 20, 0xd61f0000U | (uint32_t{scratch} << 5U));  // br xS
  return 24U;
}

size_t emit_compact_entry_island(uint8_t* out, size_t capacity, uintptr_t trampoline_addr, bool bti,
                                 uint8_t scratch) {
  if (out == nullptr || scratch >= 31U) return 0;
  const uint64_t ptr = static_cast<uint64_t>(trampoline_addr);
  if (!bti) {
    if (capacity < 16U) return 0;
    emit_word(out, 0, 0x58000040U | uint32_t{scratch});          // ldr xS, #8
    emit_word(out, 4, 0xd61f0000U | (uint32_t{scratch} << 5U));  // br xS
    memcpy(out + 8U, &ptr, sizeof(ptr));
    return 16U;
  }
  if (capacity < 24U) return 0;
  emit_word(out, 0, 0xd50324dfU);                              // bti jc
  emit_word(out, 4, 0x58000060U | uint32_t{scratch});          // ldr xS, #12
  emit_word(out, 8, 0xd61f0000U | (uint32_t{scratch} << 5U));  // br xS
  emit_word(out, 12, 0xd503201fU);                             // nop (aligns literal)
  memcpy(out + 16U, &ptr, sizeof(ptr));
  return 24U;
}

size_t emit_adrp_jump(uint8_t* out, size_t capacity, uintptr_t from_addr, uintptr_t target_addr,
                      uint8_t scratch, uint32_t landing) {
  if (out == nullptr || (from_addr & 3U) != 0U || (target_addr & 3U) != 0U || scratch >= 31U)
    return 0;
  const size_t prefix = landing != 0U ? 4U : 0U;
  if (capacity < prefix + 12U) return 0;
  int64_t page_delta = 0;
  if (!adrp_immediate(from_addr + prefix, target_addr, &page_delta)) return 0;
  if (landing != 0U) emit_word(out, 0, landing);
  const uint32_t enc = static_cast<uint32_t>(page_delta) & 0x1fffffU;
  const uint32_t adrp_word =
      0x90000000U | ((enc & 3U) << 29U) | ((enc >> 2U) << 5U) | (scratch & 31U);
  const uint32_t page_off = static_cast<uint32_t>(target_addr & 0xfffU);
  const uint32_t add_word =
      0x91000000U | (page_off << 10U) | (uint32_t{scratch & 31U} << 5U) | (scratch & 31U);
  const uint32_t br_word = 0xd61f0000U | (uint32_t{scratch & 31U} << 5U);
  emit_word(out, prefix, adrp_word);
  emit_word(out, prefix + 4U, add_word);
  emit_word(out, prefix + 8U, br_word);
  return prefix + 12U;
}

size_t emit_instrument_entry_island(uint8_t* out, size_t capacity, uintptr_t trampoline_body_addr) {
  if (out == nullptr || capacity < 36U) return 0;
  emit_word(out, 0, 0xd50324dfU);   // bti jc
  emit_word(out, 4, 0xd10083ffU);   // sub sp, sp, #32
  emit_word(out, 8, 0xa90047f0U);   // stp x16, x17, [sp, #0]
  emit_word(out, 12, 0xf9000bfeU);  // str x30, [sp, #16]
  emit_address(out, 16, 16U, trampoline_body_addr);
  emit_word(out, 32, 0xd61f0200U);  // br x16
  return 36U;
}

size_t emit_branch_island(uint8_t* out, size_t capacity, uintptr_t island_addr, uintptr_t target,
                          bool is_call, bool save_scratch) {
  if (out == nullptr || (island_addr & 3U) != 0) return 0;
  if (is_call || !save_scratch) {
    if (capacity < 8U) return 0;
    const uint32_t jmp = branch(island_addr + 4U, target);
    if (jmp == 0) return 0;
    emit_word(out, 0, 0xd50324dfU);  // bti jc
    emit_word(out, 4, jmp);
    return 8U;
  }
  if (capacity < 12U) return 0;
  const uint32_t jmp = branch(island_addr + 8U, target);
  if (jmp == 0) return 0;
  emit_word(out, 0, 0xd50324dfU);  // bti jc
  emit_word(out, 4, 0xa8c147f0U);  // ldp x16, x17, [sp], #16
  emit_word(out, 8, jmp);
  return 12U;
}

bool has_interior_branch(const uint8_t* code, size_t scan_bytes, uintptr_t base_addr,
                         size_t covered_size) {
  if (code == nullptr || covered_size <= 4U || scan_bytes <= covered_size || (base_addr & 3U) != 0)
    return false;
  StubInfo stub{};
  if (classify_stub(code, scan_bytes, base_addr, &stub) &&
      ((stub.kind == StubKind::LiteralJump && stub.inline_literal) ||
       stub.kind == StubKind::ImmBuildJump) &&
      stub.target != 0U && covered_size <= stub.stub_size) {
    return false;
  }
  const size_t limit = (scan_bytes < 4096U ? scan_bytes : 4096U) & ~size_t{3};
  struct LiteralSpan {
    uintptr_t begin = 0;
    uintptr_t end = 0;
  };
  LiteralSpan spans[32]{};
  size_t span_count = 0;
  uintptr_t furthest = base_addr + covered_size;
  bool seen_indirect_br = false;
  for (size_t offset = 0; offset + 4U <= limit; offset += 4U) {
    const uintptr_t pc = base_addr + offset;
    bool in_literal = false;
    for (size_t s = 0; s != span_count; ++s) {
      if (pc >= spans[s].begin && pc < spans[s].end) {
        in_literal = true;
        break;
      }
    }
    if (in_literal) continue;
    uint32_t bits = 0;
    memcpy(&bits, code + offset, sizeof(bits));
    Instruction insn{};
    if (decode(bits, pc, &insn) == Error::None) {
      if (is_literal(insn.kind) && insn.width != 0 && insn.target > pc &&
          insn.target <= base_addr + limit - insn.width && span_count < 32U) {
        spans[span_count++] = {insn.target, insn.target + insn.width};
      }
      if (is_direct_branch(insn.kind)) {
        if (offset >= covered_size && insn.target > base_addr &&
            insn.target < base_addr + covered_size)
          return true;
        if (insn.kind != Kind::Call && insn.target > furthest && insn.target < base_addr + limit)
          furthest = insn.target;
      }
      const bool is_indirect_br =
          (bits & 0xfffffc1fU) == 0xd61f0000U || (bits & 0xfefff800U) == 0xd61f0800U;
      if (is_indirect_br) seen_indirect_br = true;
      if (offset >= covered_size && insn.is_terminal && !is_indirect_br && !seen_indirect_br &&
          pc >= furthest) {
        return false;
      }
    } else if (offset >= covered_size && !seen_indirect_br &&
               (bits == 0x00000000U || (bits & 0xffe0001fU) == 0xd4200000U ||
                (bits & 0xffe0001fU) == 0xd4400000U) &&
               pc >= furthest) {
      return false;
    }
  }
  return false;
}

size_t infer_unbounded_code_limit(const uint8_t* code, size_t available, uintptr_t base_addr,
                                  size_t max_scan) noexcept {
  if (code == nullptr || (base_addr & 3U) != 0U || available < 4U) return available;
  StubInfo stub{};
  if (classify_stub(code, available, base_addr, &stub) &&
      ((stub.kind == StubKind::LiteralJump && stub.inline_literal) ||
       stub.kind == StubKind::ImmBuildJump) &&
      stub.target != 0U && stub.stub_size <= available) {
    return stub.stub_size;
  }
  const size_t limit = (available < max_scan ? available : max_scan) & ~size_t{3U};
  const uintptr_t avail_end = base_addr + available;
  uintptr_t furthest_fwd = base_addr;
  uintptr_t max_lit_end = base_addr;
  auto has_loop_backedge = [&](uintptr_t body_begin, uintptr_t header_pc) noexcept -> bool {
    if (header_pc <= body_begin || header_pc >= avail_end || ((header_pc - base_addr) & 3U) != 0U) {
      return false;
    }
    const size_t start_off = static_cast<size_t>(header_pc - base_addr);
    const size_t end_off =
        (start_off + 64U < available ? start_off + 64U : available) & ~size_t{3U};
    for (size_t off = start_off; off + 4U <= end_off; off += 4U) {
      uint32_t w = 0U;
      memcpy(&w, code + off, sizeof(w));
      Instruction hi{};
      if (decode(w, base_addr + off, &hi) != Error::None) break;
      if (is_direct_branch(hi.kind) && hi.kind != Kind::Call && hi.target >= body_begin &&
          hi.target < header_pc) {
        return true;
      }
      if (hi.is_terminal) break;
    }
    return false;
  };
  for (size_t offset = 0U; offset + 4U <= limit;) {
    const uintptr_t pc = base_addr + offset;
    uint32_t bits = 0U;
    memcpy(&bits, code + offset, sizeof(bits));
    Instruction insn{};
    if (decode(bits, pc, &insn) != Error::None) {
      return available;
    }
    const bool is_indirect_br =
        (bits & 0xfffffc1fU) == 0xd61f0000U || (bits & 0xfefff800U) == 0xd61f0800U;
    if (is_indirect_br) {
      return available;
    }
    const uintptr_t cur_end = pc + 4U;
    if (is_literal(insn.kind) && insn.width != 0U && insn.target >= cur_end &&
        insn.target <= cur_end + 64U && insn.target <= UINTPTR_MAX - insn.width &&
        insn.target + insn.width <= avail_end) {
      if (insn.target + insn.width > max_lit_end) max_lit_end = insn.target + insn.width;
    }
    if (is_direct_branch(insn.kind) && insn.kind != Kind::Call && insn.target > cur_end &&
        insn.target <= avail_end && ((insn.target - base_addr) & 3U) == 0U) {
      const bool skips_inline_lit = insn.is_terminal && max_lit_end > cur_end &&
                                    insn.target >= max_lit_end && (insn.target - cur_end) <= 64U;
      const bool is_loop_hdr = insn.is_terminal && (insn.target - base_addr) <= 256U &&
                               has_loop_backedge(cur_end, insn.target);
      if (!insn.is_terminal || pc < furthest_fwd || skips_inline_lit || is_loop_hdr) {
        if (insn.target > furthest_fwd) furthest_fwd = insn.target;
        if (skips_inline_lit) {
          offset = static_cast<size_t>(insn.target - base_addr);
          continue;
        }
      }
    }
    if (insn.is_terminal && pc >= furthest_fwd) {
      return offset + 4U;
    }
    offset += 4U;
  }
  return available;
}

bool classify_stub(const uint8_t* code, size_t available, uintptr_t address, StubInfo* out) {
  if (out != nullptr) *out = StubInfo{};
  if (code == nullptr || out == nullptr || (address & 3U) != 0 || available < 4U) return false;
  size_t off = 0;
  uint32_t w0 = 0;
  memcpy(&w0, code, sizeof(w0));
  bool has_bti = false;
  uint32_t bti_word = 0;
  if (is_bti_landing(w0)) {
    has_bti = true;
    bti_word = w0;
    off = 4U;
    if (available < 8U) return false;
    memcpy(&w0, code + off, sizeof(w0));
  }
  Instruction insn{};
  if (decode(w0, address + off, &insn) == Error::None) {
    if (insn.kind == Kind::Branch) {
      out->kind = StubKind::DirectBranch;
      out->stub_size = static_cast<uint32_t>(off + 4U);
      out->target = insn.target;
      out->has_bti = has_bti;
      out->bti_word = bti_word;
      return true;
    }
    if (insn.kind == Kind::LiteralX && available >= off + 8U) {
      const uint32_t rd = w0 & 31U;
      if (rd == 16U || rd == 17U) {
        uint32_t w1 = 0;
        memcpy(&w1, code + off + 4U, sizeof(w1));
        const uint32_t br_expected = 0xd61f0000U | (rd << 5U);
        if (w1 == br_expected) {
          out->kind = StubKind::LiteralJump;
          out->scratch_reg = static_cast<uint8_t>(rd);
          out->has_bti = has_bti;
          out->bti_word = bti_word;
          if (insn.target >= address && insn.target <= address + available - 8U) {
            uintptr_t dst = 0;
            memcpy(&dst, code + (insn.target - address), sizeof(dst));
            if (dst != 0 && (dst & 3U) == 0) {
              out->target = dst;
            }
          } else {
            out->got_addr = insn.target;
          }
          const uintptr_t after_br = address + off + 8U;
          if (insn.target == after_br) {
            out->stub_size = static_cast<uint32_t>(off + 16U);
            out->inline_literal = true;
          } else if (insn.target == after_br + 4U && available >= off + 20U) {
            uint32_t pad = 0;
            memcpy(&pad, code + off + 8U, sizeof(pad));
            if (pad == 0xd503201fU) {
              out->stub_size = static_cast<uint32_t>(off + 20U);
              out->inline_literal = true;
            } else {
              out->stub_size = static_cast<uint32_t>(off + 8U);
            }
          } else {
            out->stub_size = static_cast<uint32_t>(off + 8U);
          }
          return true;
        }
      }
    }
    if (insn.kind == Kind::Adrp && available >= off + 12U) {
      const uint32_t rd = w0 & 31U;
      if (rd == 16U || rd == 17U) {
        uint32_t w1 = 0;
        uint32_t w2 = 0;
        memcpy(&w1, code + off + 4U, sizeof(w1));
        memcpy(&w2, code + off + 8U, sizeof(w2));
        const uint32_t add_expected = 0x91000000U | (rd << 5U) | rd;
        const uint32_t br_expected = 0xd61f0000U | (rd << 5U);
        if ((w1 & 0xffc003ffU) == add_expected && w2 == br_expected) {
          const uint32_t imm12 = (w1 >> 10U) & 0xfffU;
          out->kind = StubKind::AdrpAddJump;
          out->stub_size = static_cast<uint32_t>(off + 12U);
          out->target = insn.target + imm12;
          out->scratch_reg = static_cast<uint8_t>(rd);
          out->has_bti = has_bti;
          out->bti_word = bti_word;
          return true;
        }
        if ((w1 & 0xffc003e0U) == (0xf9400000U | (rd << 5U))) {
          const uint32_t rt = w1 & 31U;
          const uint32_t uimm = ((w1 >> 10U) & 0xfffU) * 8U;
          if (rt == rd && w2 == br_expected) {
            out->kind = StubKind::Plt;
            out->stub_size = static_cast<uint32_t>(off + 12U);
            out->got_addr = insn.target + uimm;
            out->scratch_reg = static_cast<uint8_t>(rd);
            out->has_bti = has_bti;
            out->bti_word = bti_word;
            return true;
          }
          if (rd == 16U && rt == 17U && available >= off + 16U) {
            uint32_t w3 = 0;
            memcpy(&w3, code + off + 12U, sizeof(w3));
            const uint32_t add16_expected = 0x91000000U | (16U << 5U) | 16U;
            const uint32_t br17_expected = 0xd61f0000U | (17U << 5U);
            if ((w2 & 0xffc003ffU) == add16_expected && w3 == br17_expected) {
              out->kind = StubKind::Plt;
              out->stub_size = static_cast<uint32_t>(off + 16U);
              out->got_addr = insn.target + uimm;
              out->scratch_reg = 17U;
              out->has_bti = has_bti;
              out->bti_word = bti_word;
              return true;
            }
          }
        }
      }
    }
  }

  if ((w0 & 0xff800000U) == 0xd2800000U) {
    const uint32_t rd = w0 & 31U;
    if (rd == 16U || rd == 17U) {
      const uint32_t hw0 = (w0 >> 21U) & 3U;
      uint64_t val = static_cast<uint64_t>((w0 >> 5U) & 0xffffU) << (hw0 * 16U);
      size_t cur = off + 4U;
      unsigned movk_count = 0U;
      while (cur + 4U <= available && movk_count < 4U) {
        uint32_t wk = 0;
        memcpy(&wk, code + cur, sizeof(wk));
        if ((wk & 0xff80001fU) == (0xf2800000U | rd)) {
          const uint32_t hwk = (wk >> 21U) & 3U;
          const uint64_t imm16 = static_cast<uint64_t>((wk >> 5U) & 0xffffU);
          val = (val & ~(uint64_t{0xffffU} << (hwk * 16U))) | (imm16 << (hwk * 16U));
          cur += 4U;
          ++movk_count;
          continue;
        }
        const uint32_t br_expected = 0xd61f0000U | (rd << 5U);
        if (wk == br_expected && movk_count >= 1U && val != 0ULL && (val & 3ULL) == 0ULL) {
          out->kind = StubKind::ImmBuildJump;
          out->stub_size = static_cast<uint32_t>(cur + 4U);
          out->target = static_cast<uintptr_t>(val);
          out->scratch_reg = static_cast<uint8_t>(rd);
          out->has_bti = has_bti;
          out->bti_word = bti_word;
          return true;
        }
        break;
      }
    }
  }
  return false;
}

bool resolve_thunk(const uint8_t* code, size_t available, uintptr_t address, uintptr_t* resolved) {
  if (resolved == nullptr) return false;
  StubInfo info{};
  if (!classify_stub(code, available, address, &info) || info.target == 0U) return false;
  *resolved = info.target;
  return true;
}

Error plan(const uint8_t* source, size_t size, uintptr_t source_address, uintptr_t destination,
           size_t capacity, size_t covered_count, const EmitPolicy& policy,
           const RewriteIslands& islands, Plan* out) {
  const Error analyzed =
      analyze(source, size, source_address, covered_count, out, policy.cpu_has_pauth_lr);
  if (analyzed != Error::None) return analyzed;
  if (capacity < 4 || destination > UINTPTR_MAX - capacity) return out->error = Error::Capacity;
  out->islands = islands;
  out->preserve_scratch = policy.preserve_scratch;
  for (size_t i = 0; i != out->count; ++i) {
    out->offsets[i] = static_cast<uint16_t>(i * 4U);
    out->lengths[i] = 4;
  }

  for (unsigned pass = 0; pass != 8; ++pass) {
    bool changed = false;
    uint16_t cursor = 0;
    for (size_t i = 0; i != out->count; ++i) {
      out->offsets[i] = cursor;
      cursor = static_cast<uint16_t>(cursor + out->lengths[i]);
    }
    for (size_t i = 0; i != out->count; ++i) {
      const auto& insn = out->instructions[i];
      const uintptr_t at = destination + out->offsets[i];
      const uint8_t rd = insn.bits & 31U;
      int64_t value = 0;
      uint8_t length = 4;
      switch (insn.kind) {
        case Kind::Adr:
          if (rd == 31U)
            length = 4;
          else
            length = adr_immediate(at, insn.target, &value) ? 4 : 16;
          break;
        case Kind::Adrp:
          if (rd == 31U)
            length = 4;
          else
            length = adrp_immediate(at, insn.target, &value) ? 4 : 16;
          break;
        case Kind::Branch:
        case Kind::Call:
        case Kind::BranchUncond19: {
          const uintptr_t target = mapped_target(*out, source_address, destination, insn.target);
          if (!immediate(at, target, 26, &value)) {
            const bool is_call = insn.kind == Kind::Call;
            if (islands.branches[i] != 0) {
              if (is_call) {
                if (detail::select_far_scratch(*out, i, false) == 31U)
                  return out->error = Error::Unreachable;
                length = 20;
              } else {
                if (!islands.branch_save_scratch[i] &&
                    detail::select_far_scratch(*out, i, false) == 31U) {
                  return out->error = Error::Unreachable;
                }
                length = islands.branch_save_scratch[i] ? 24 : 20;
              }
            } else {
              const uint8_t scratch = detail::select_far_scratch(*out, i, false);
              if (scratch == 31U) return out->error = Error::Unreachable;
              const bool bti_ok = is_call ? indirect_far_call_allowed(policy, target)
                                          : indirect_far_branch_allowed(policy, target, scratch,
                                                                        destination, capacity);
              if (!bti_ok) return out->error = Error::Unreachable;
              length = 20;
            }
          }
          break;
        }
        case Kind::Conditional:
        case Kind::Compare:
        case Kind::Test: {
          const unsigned bits = insn.kind == Kind::Test ? 14U : 19U;
          const uintptr_t target = mapped_target(*out, source_address, destination, insn.target);
          if (!immediate(at, target, bits, &value)) {
            if (immediate(at + 4, target, 26, &value)) {
              length = 8;
            } else if (islands.branches[i] != 0) {
              if (!islands.branch_save_scratch[i] &&
                  detail::select_far_scratch(*out, i, false) == 31U) {
                return out->error = Error::Unreachable;
              }
              length = islands.branch_save_scratch[i] ? 28 : 24;
            } else {
              const uint8_t scratch = detail::select_far_scratch(*out, i, false);
              if (!indirect_far_branch_allowed(policy, target, scratch, destination, capacity))
                return out->error = Error::Unreachable;
              length = 24;
            }
          }
          break;
        }
        case Kind::CompareBranch9: {
          const uintptr_t target = mapped_target(*out, source_address, destination, insn.target);
          if (immediate(at, target, 9, &value)) {
            length = 4;
          } else if (immediate(at + 8, target, 26, &value)) {
            length = 12;
          } else if (islands.branches[i] != 0) {
            if (!islands.branch_save_scratch[i] &&
                detail::select_far_scratch(*out, i, false) == 31U) {
              return out->error = Error::Unreachable;
            }
            length = islands.branch_save_scratch[i] ? 32 : 28;
          } else {
            const uint8_t scratch = detail::select_far_scratch(*out, i, false);
            if (!indirect_far_branch_allowed(policy, target, scratch, destination, capacity))
              return out->error = Error::Unreachable;
            length = 28;
          }
          break;
        }
        case Kind::LiteralW:
        case Kind::LiteralX:
        case Kind::LiteralSigned:
        case Kind::LiteralS:
        case Kind::LiteralD:
        case Kind::LiteralQ:
        case Kind::Prefetch:
          if (immediate(at, insn.target, 19, &value)) {
            length = 4;
          } else if (insn.kind <= Kind::LiteralSigned && rd != 31U) {
            length = 20;
          } else {
            length = detail::select_far_scratch(*out, i, false) != 31U ? 20 : 36;
          }
          break;
        case Kind::AutSpPcImm:
        case Kind::RetSpPcImm: {
          const uintptr_t target = mapped_target(*out, source_address, destination, insn.target);
          uint32_t imm16 = 0;
          if (pauth_lr_imm16(at, target, &imm16)) {
            length = 4;
          } else {
            if (detail::select_far_scratch(*out, i, false) == 31U)
              return out->error = Error::Unreachable;
            length = 20;
          }
          break;
        }
        case Kind::Pacm:
        case Kind::PacSpPc:
        case Kind::Copy:
          break;
      }
      if (length > out->lengths[i]) {
        out->lengths[i] = length;
        changed = true;
      }
    }
    if (!changed) {
      size_t continuation_size = 0;
      out->absolute_continuation = false;
      out->ret_continuation = false;
      if (out->needs_continuation) {
        const uintptr_t tail_at = destination + cursor;
        const uintptr_t resume = source_address + out->covered_size;
        int64_t back = 0;
        if (immediate(tail_at, resume, 26, &back)) {
          continuation_size = 4;
        } else if (islands.resume != 0) {
          const uint8_t scratch = detail::select_far_scratch(*out, out->count, false);
          if (!islands.resume_save_scratch && scratch == 31U) {
            return out->error = Error::Unreachable;
          }
          out->absolute_continuation = true;
          out->continuation_scratch = scratch != 31U ? scratch : 16U;
          continuation_size = islands.resume_save_scratch ? 24 : 20;
        } else {
          if (!policy.allow_indirect_far ||
              (policy.target_bti_guarded && !policy.allow_ret_far_continuation))
            return out->error = Error::Unreachable;
          const uint8_t scratch = detail::select_far_scratch(*out, out->count, false);
          if (scratch == 31U) return out->error = Error::Unreachable;
          out->absolute_continuation = true;
          out->ret_continuation = policy.target_bti_guarded && policy.allow_ret_far_continuation;
          out->continuation_scratch = scratch;
          continuation_size = 20;
        }
      }
      const size_t used = static_cast<size_t>(cursor) + continuation_size;
      if (used > capacity || used > UINT16_MAX) return out->error = Error::Capacity;
      out->code_size = static_cast<uint16_t>(used);
      return Error::None;
    }
  }
  return out->error = Error::Unreachable;
}

Error plan(const uint8_t* source, size_t size, uintptr_t source_address, uintptr_t destination,
           size_t capacity, size_t covered_count, const EmitPolicy& policy, Plan* out) {
  return plan(source, size, source_address, destination, capacity, covered_count, policy,
              RewriteIslands{}, out);
}

Error plan(const uint8_t* source, size_t size, uintptr_t source_address, uintptr_t destination,
           size_t capacity, Plan* out) {
  return plan(source, size, source_address, destination, capacity, 2, EmitPolicy{},
              RewriteIslands{}, out);
}

Error emit(const Plan& plan, uintptr_t source, uintptr_t destination, uint8_t* out,
           size_t capacity) {
  if (plan.error != Error::None || out == nullptr || plan.count == 0 || plan.code_size > capacity ||
      plan.code_size < 4)
    return Error::Capacity;
  for (size_t i = 0; i != plan.count; ++i) {
    const auto& insn = plan.instructions[i];
    const size_t offset = plan.offsets[i];
    const uintptr_t at = destination + offset;
    const uint8_t length = plan.lengths[i];
    const uint8_t rd = insn.bits & 31U;
    int64_t imm = 0;
    uint32_t word = insn.bits;
    switch (insn.kind) {
      case Kind::Adr:
      case Kind::Adrp: {
        if (rd == 31U) {
          word = 0xd503201fU;
          break;
        }
        if (length == 16) {
          emit_address(out, offset, rd, insn.target);
          continue;
        }
        const bool page = insn.kind == Kind::Adrp;
        int64_t delta = 0;
        const bool ok =
            page ? adrp_immediate(at, insn.target, &delta) : adr_immediate(at, insn.target, &delta);
        if (!ok) return Error::Unreachable;
        const uint32_t encoded = static_cast<uint32_t>(delta) & 0x1fffffU;
        word = (word & 0x9f00001fU) | ((encoded & 3U) << 29) | ((encoded >> 2) << 5);
        break;
      }
      case Kind::Branch:
      case Kind::Call:
      case Kind::BranchUncond19: {
        const uintptr_t target = mapped_target(plan, source, destination, insn.target);
        if (length == 20) {
          const uint8_t scratch = detail::select_far_scratch(plan, i, false);
          if (scratch == 31U) return Error::Unreachable;
          const uintptr_t dest = plan.islands.branches[i] != 0 ? plan.islands.branches[i] : target;
          emit_address(out, offset, scratch, dest);
          emit_word(
              out, offset + 16U,
              (insn.kind == Kind::Call ? 0xd63f0000U : 0xd61f0000U) | (uint32_t{scratch} << 5));
          continue;
        }
        if (length == 24) {
          if (plan.islands.branches[i] == 0) return Error::Unreachable;
          emit_word(out, offset, 0xa9bf47f0U);  // stp x16, x17, [sp, #-16]!
          emit_address(out, offset + 4U, 16U, plan.islands.branches[i]);
          emit_word(out, offset + 20U, 0xd61f0200U);  // br x16
          continue;
        }
        word = branch(at, target, insn.kind == Kind::Call);
        if (word == 0) return Error::Unreachable;
        break;
      }
      case Kind::Conditional:
      case Kind::Compare:
      case Kind::Test: {
        const unsigned bits = insn.kind == Kind::Test ? 14U : 19U;
        const uint32_t mask = (uint32_t{1} << bits) - 1U;
        const uintptr_t target = mapped_target(plan, source, destination, insn.target);
        if (length == 8 || length == 24 || length == 28) {
          const uint32_t skip_words = length == 8 ? 2U : (length == 24 ? 6U : 7U);
          word ^= insn.kind == Kind::Conditional ? 1U : 0x01000000U;
          word = (word & ~(mask << 5)) | (skip_words << 5);
          emit_word(out, offset, word);
          if (length == 8) {
            const uint32_t jump = branch(at + 4, target);
            if (jump == 0) return Error::Unreachable;
            emit_word(out, offset + 4, jump);
          } else if (length == 28) {
            if (plan.islands.branches[i] == 0) return Error::Unreachable;
            emit_word(out, offset + 4U, 0xa9bf47f0U);  // stp x16, x17, [sp, #-16]!
            emit_address(out, offset + 8U, 16U, plan.islands.branches[i]);
            emit_word(out, offset + 24U, 0xd61f0200U);  // br x16
          } else {
            const uint8_t scratch = detail::select_far_scratch(plan, i, false);
            if (scratch == 31U) return Error::Unreachable;
            const uintptr_t dest =
                plan.islands.branches[i] != 0 ? plan.islands.branches[i] : target;
            emit_address(out, offset + 4U, scratch, dest);
            emit_word(out, offset + 20U, 0xd61f0000U | (uint32_t{scratch} << 5));
          }
          continue;
        }
        if (!immediate(at, target, bits, &imm)) return Error::Unreachable;
        word = (word & ~(mask << 5)) | ((static_cast<uint32_t>(imm) & mask) << 5);
        break;
      }
      case Kind::CompareBranch9: {
        constexpr uint32_t mask = 0x1ffU;
        const uintptr_t target = mapped_target(plan, source, destination, insn.target);
        if (length == 4) {
          if (!immediate(at, target, 9, &imm)) return Error::Unreachable;
          word = (word & ~(mask << 5)) | ((static_cast<uint32_t>(imm) & mask) << 5);
          break;
        }
        word = (word & ~(mask << 5)) | (uint32_t{2U} << 5);
        emit_word(out, offset, word);
        const uint32_t skip = branch(at + 4U, at + length);
        if (skip == 0) return Error::Unreachable;
        emit_word(out, offset + 4U, skip);
        if (length == 12) {
          const uint32_t jump = branch(at + 8U, target);
          if (jump == 0) return Error::Unreachable;
          emit_word(out, offset + 8U, jump);
        } else if (length == 32) {
          if (plan.islands.branches[i] == 0) return Error::Unreachable;
          emit_word(out, offset + 8U, 0xa9bf47f0U);  // stp x16, x17, [sp, #-16]!
          emit_address(out, offset + 12U, 16U, plan.islands.branches[i]);
          emit_word(out, offset + 28U, 0xd61f0200U);  // br x16
        } else {
          const uint8_t scratch = detail::select_far_scratch(plan, i, false);
          if (scratch == 31U) return Error::Unreachable;
          const uintptr_t dest = plan.islands.branches[i] != 0 ? plan.islands.branches[i] : target;
          emit_address(out, offset + 8U, scratch, dest);
          emit_word(out, offset + 24U, 0xd61f0000U | (uint32_t{scratch} << 5));
        }
        continue;
      }
      case Kind::LiteralW:
      case Kind::LiteralX:
      case Kind::LiteralSigned:
      case Kind::LiteralS:
      case Kind::LiteralD:
      case Kind::LiteralQ:
      case Kind::Prefetch: {
        if (length == 4) {
          if (!immediate(at, insn.target, 19, &imm)) return Error::Unreachable;
          word = (word & ~0x00ffffe0U) | ((static_cast<uint32_t>(imm) & 0x7ffffU) << 5);
          break;
        }
        if (length == 20) {
          const uint32_t load = insn.kind == Kind::LiteralS        ? 0xbd400000U
                                : insn.kind == Kind::LiteralD      ? 0xfd400000U
                                : insn.kind == Kind::LiteralQ      ? 0x3dc00000U
                                : insn.kind == Kind::Prefetch      ? 0xf9800000U
                                : insn.kind == Kind::LiteralW      ? 0xb9400000U
                                : insn.kind == Kind::LiteralSigned ? 0xb9800000U
                                                                   : 0xf9400000U;
          if (insn.kind <= Kind::LiteralSigned && rd != 31U) {
            emit_address(out, offset, rd, insn.target);
            emit_word(out, offset + 16U, load | (rd << 5) | rd);
          } else {
            const uint8_t scratch = detail::select_far_scratch(plan, i, false);
            if (scratch == 31U) return Error::Unreachable;
            emit_address(out, offset, scratch, insn.target);
            emit_word(out, offset + 16U, load | (uint32_t{scratch} << 5) | rd);
          }
          continue;
        }
        emit_word(out, offset, 0xd10043ffU);      // sub sp, sp, #16
        emit_word(out, offset + 4, 0xf90003f0U);  // str x16, [sp]
        emit_address(out, offset + 8, 16, insn.target);
        const uint32_t load = insn.kind == Kind::LiteralS        ? 0xbd400000U
                              : insn.kind == Kind::LiteralD      ? 0xfd400000U
                              : insn.kind == Kind::LiteralQ      ? 0x3dc00000U
                              : insn.kind == Kind::Prefetch      ? 0xf9800000U
                              : insn.kind == Kind::LiteralW      ? 0xb9400000U
                              : insn.kind == Kind::LiteralSigned ? 0xb9800000U
                                                                 : 0xf9400000U;
        emit_word(out, offset + 24U, load | (16U << 5) | rd);
        emit_word(out, offset + 28U, 0xf94003f0U);  // ldr x16, [sp]
        emit_word(out, offset + 32U, 0x910043ffU);  // add sp, sp, #16
        continue;
      }
      case Kind::AutSpPcImm:
      case Kind::RetSpPcImm: {
        const uintptr_t target = mapped_target(plan, source, destination, insn.target);
        if (length == 4U) {
          uint32_t imm16 = 0;
          if (!pauth_lr_imm16(at, target, &imm16)) return Error::Unreachable;
          word = (word & 0xffe0001fU) | (imm16 << 5U);
          break;
        }
        const uint8_t scratch = detail::select_far_scratch(plan, i, false);
        if (scratch == 31U) return Error::Unreachable;
        const bool key_b = (insn.bits & 0x00200000U) != 0U;
        emit_address(out, offset, scratch, target);
        if (insn.kind == Kind::AutSpPcImm) {
          const uint32_t op = (key_b ? 0xdac1941eU : 0xdac1901eU) | (uint32_t{scratch} << 5U);
          emit_word(out, offset + 16U, op);
        } else {
          const uint32_t op = (key_b ? 0xd65f0fe0U : 0xd65f0be0U) | uint32_t{scratch};
          emit_word(out, offset + 16U, op);
        }
        continue;
      }
      case Kind::Pacm:
      case Kind::PacSpPc:
      case Kind::Copy:
        break;
    }
    emit_word(out, offset, word);
  }
  if (plan.needs_continuation) {
    const uintptr_t resume = source + plan.covered_size;
    if (plan.absolute_continuation) {
      if (plan.islands.resume != 0 && plan.islands.resume_save_scratch) {
        const size_t tail = static_cast<size_t>(plan.code_size) - 24U;
        emit_word(out, tail, 0xa9bf47f0U);  // stp x16, x17, [sp, #-16]!
        emit_address(out, tail + 4U, 16U, plan.islands.resume);
        emit_word(out, tail + 20U, 0xd61f0200U);  // br x16
      } else {
        const uintptr_t dest = plan.islands.resume != 0 ? plan.islands.resume : resume;
        const size_t tail = static_cast<size_t>(plan.code_size) - 20U;
        emit_address(out, tail, plan.continuation_scratch, dest);
        const uint32_t jump_op =
            (plan.islands.resume == 0 && plan.ret_continuation) ? 0xd65f0000U : 0xd61f0000U;
        emit_word(out, tail + 16U, jump_op | (uint32_t{plan.continuation_scratch} << 5));
      }
    } else {
      const size_t tail = static_cast<size_t>(plan.code_size) - 4U;
      const uint32_t back = branch(destination + tail, resume);
      if (back == 0) return Error::Unreachable;
      emit_word(out, tail, back);
    }
  }
  return Error::None;
}

uint8_t find_dead_scratch_reg(const uint8_t* code, size_t available_bytes, uintptr_t base_pc,
                              uint32_t candidate_mask, bool allow_ret_kill_temps) {
  if (code == nullptr || available_bytes < 4U || (base_pc & 3U) != 0U) return 31U;
  const size_t limit = (available_bytes < 128U ? available_bytes : 128U) & ~size_t{3U};
  constexpr uint8_t kOrder[9] = {16U, 17U, 9U, 10U, 11U, 12U, 13U, 14U, 15U};
  for (uint8_t cand : kOrder) {
    if ((candidate_mask & (uint32_t{1U} << cand)) == 0U) continue;
    size_t queue[8]{0U};
    size_t seen[8]{0U};
    size_t q_head = 0U;
    size_t q_tail = 1U;
    size_t seen_count = 1U;
    bool proven_all_paths = true;

    while (q_head < q_tail && proven_all_paths) {
      size_t off = queue[q_head++];
      bool path_settled = false;
      for (unsigned step = 0U; step != 32U && off + 4U <= limit; ++step) {
        uint32_t bits = 0;
        memcpy(&bits, code + off, sizeof(bits));
        const detail::RegUse use = detail::classify_scratch_gpr(bits, cand, allow_ret_kill_temps);
        if (use == detail::RegUse::Read) {
          proven_all_paths = false;
          break;
        }
        if (use == detail::RegUse::Killed) {
          path_settled = true;
          break;
        }
        Instruction insn{};
        if (decode(bits, base_pc + off, &insn) != Error::None) {
          proven_all_paths = false;
          break;
        }
        if (insn.kind == Kind::Branch || insn.kind == Kind::BranchUncond19) {
          if (insn.target < base_pc || insn.target >= base_pc + limit ||
              ((insn.target - base_pc) & 3U) != 0U) {
            proven_all_paths = false;
            break;
          }
          off = static_cast<size_t>(insn.target - base_pc);
          continue;
        }
        if (insn.kind == Kind::Conditional || insn.kind == Kind::Compare ||
            insn.kind == Kind::Test || insn.kind == Kind::CompareBranch9) {
          if (insn.target < base_pc || insn.target >= base_pc + limit ||
              ((insn.target - base_pc) & 3U) != 0U) {
            proven_all_paths = false;
            break;
          }
          const size_t target_off = static_cast<size_t>(insn.target - base_pc);
          bool already = false;
          for (size_t s = 0U; s != seen_count; ++s) {
            if (seen[s] == target_off) {
              already = true;
              break;
            }
          }
          if (!already) {
            if (q_tail >= 8U || seen_count >= 8U) {
              proven_all_paths = false;
              break;
            }
            seen[seen_count++] = target_off;
            queue[q_tail++] = target_off;
          }
        } else if (insn.is_terminal) {
          proven_all_paths = false;
          break;
        }
        off += 4U;
      }
      if (!path_settled) proven_all_paths = false;
    }
    if (proven_all_paths) return cand;
  }
  return 31U;
}

bool may_read_gpr_before_kill(const uint8_t* code, size_t available_bytes, uintptr_t base_pc,
                              uint32_t reg) {
  if (code == nullptr || available_bytes < 4U || (base_pc & 3U) != 0U || reg > 30U) return true;
  const size_t limit = (available_bytes < 128U ? available_bytes : 128U) & ~size_t{3U};
  size_t queue[8]{0U};
  size_t seen[8]{0U};
  size_t q_head = 0U;
  size_t q_tail = 1U;
  size_t seen_count = 1U;

  while (q_head < q_tail) {
    size_t off = queue[q_head++];
    for (unsigned step = 0U; step != 32U && off + 4U <= limit; ++step) {
      uint32_t bits = 0;
      memcpy(&bits, code + off, sizeof(bits));
      if (reg >= 9U && reg <= 17U) {
        const detail::RegUse use = detail::classify_scratch_gpr(bits, reg, false);
        if (use == detail::RegUse::Killed) break;
        if (use == detail::RegUse::Read && detail::reads_gpr(bits, reg)) {
          const bool is_gpr_ldp = (bits & 0x7fc00000U) == 0x29400000U ||
                                  (bits & 0x7fc00000U) == 0x28c00000U ||
                                  (bits & 0x7fc00000U) == 0x29c00000U;
          if (is_gpr_ldp && !reg_is(bits, 5, reg)) break;
          return true;
        }
      } else if (detail::reads_gpr(bits, reg)) {
        return true;
      }

      Instruction insn{};
      if (decode(bits, base_pc + off, &insn) != Error::None) return true;
      if (insn.kind == Kind::Call) {
        break;
      }
      if (insn.kind == Kind::Branch || insn.kind == Kind::BranchUncond19) {
        if (insn.target < base_pc || insn.target >= base_pc + limit ||
            ((insn.target - base_pc) & 3U) != 0U) {
          break;
        }
        off = static_cast<size_t>(insn.target - base_pc);
        continue;
      }
      if (insn.kind == Kind::Conditional || insn.kind == Kind::Compare || insn.kind == Kind::Test ||
          insn.kind == Kind::CompareBranch9) {
        if (insn.target >= base_pc && insn.target < base_pc + limit &&
            ((insn.target - base_pc) & 3U) == 0U) {
          const size_t target_off = static_cast<size_t>(insn.target - base_pc);
          bool already = false;
          for (size_t s = 0U; s != seen_count; ++s) {
            if (seen[s] == target_off) {
              already = true;
              break;
            }
          }
          if (!already) {
            if (q_tail >= 8U || seen_count >= 8U) return true;
            seen[seen_count++] = target_off;
            queue[q_tail++] = target_off;
          }
        }
      } else if (insn.is_terminal) {
        break;
      }
      off += 4U;
    }
  }
  return false;
}

bool detect_caller_lr_thunk(const uint8_t* code, size_t available, uint8_t* lr_arg_reg_out,
                            uintptr_t address, uintptr_t* tail_callee_out) {
  if (tail_callee_out != nullptr) *tail_callee_out = 0U;
  if (code == nullptr || lr_arg_reg_out == nullptr || available < 8U) return false;
  size_t off = 0U;
  bool frameless_bti_only = true;
  uint32_t pac_prologue = 0U;
  bool has_stp_fp = false;
  auto read_w = [&](size_t byte_off) -> uint32_t {
    uint32_t w = 0;
    memcpy(&w, code + byte_off, sizeof(w));
    return w;
  };
  uint32_t w = read_w(0U);
  if (needs_entry_landing(w)) {
    if (!is_bti_landing(w)) {
      frameless_bti_only = false;
      pac_prologue = w;
    }
    off += 4U;
    if (available < off + 8U) return false;
    w = read_w(off);
  }
  if (w == 0xa9bf7bfdU && available >= off + 16U && read_w(off + 4U) == 0x910003fdU) {
    frameless_bti_only = false;
    has_stp_fp = true;
    off += 8U;
    w = read_w(off);
  }
  if ((w & 0xffffffe0U) == 0xaa1e03e0U) {
    const uint8_t rd = static_cast<uint8_t>(w & 31U);
    if (rd <= 7U && available >= off + 8U) {
      const uint32_t next = read_w(off + 4U);
      if ((next & 0x7c000000U) == 0x14000000U) {
        *lr_arg_reg_out = rd;
        if (tail_callee_out != nullptr && address != 0U) {
          uintptr_t target = 0U;
          const bool decoded =
              add_signed(address + off + 4U, extend(next & 0x03ffffffU, 26U) * 4, &target);
          if (decoded && frameless_bti_only && (next & 0x80000000U) == 0U) {
            *tail_callee_out = target;
          } else if (decoded && (next & 0x80000000U) != 0U) {
            size_t ep_off = off + 8U;
            bool pure_epilogue = true;
            if (has_stp_fp) {
              if (available < ep_off + 4U || read_w(ep_off) != 0xa8c17bfdU) {
                pure_epilogue = false;
              } else {
                ep_off += 4U;
              }
            }
            if (pure_epilogue && available >= ep_off + 4U) {
              const uint32_t e0 = read_w(ep_off);
              bool ret_ok = false;
              if (pac_prologue == 0U) {
                ret_ok = (e0 == 0xd65f03c0U);
              } else if (pac_prologue == 0xd503233fU) {
                ret_ok = (e0 == 0xd65f0bffU) || (e0 == 0xd50323bfU && available >= ep_off + 8U &&
                                                 read_w(ep_off + 4U) == 0xd65f03c0U);
              } else if (pac_prologue == 0xd503237fU) {
                ret_ok = (e0 == 0xd65f0fffU) || (e0 == 0xd50323ffU && available >= ep_off + 8U &&
                                                 read_w(ep_off + 4U) == 0xd65f03c0U);
              }
              if (ret_ok) *tail_callee_out = target;
            }
          }
        }
        return true;
      }
    }
  }
  return false;
}

Error analyze_whole_leaf_function(const uint8_t* source, size_t symbol_size, uintptr_t address,
                                  size_t min_patch_bytes, WholeFuncPlan* out) {
  if (source == nullptr || out == nullptr || (address & 3U) != 0U || (symbol_size & 3U) != 0U ||
      symbol_size < 8U || symbol_size > kMaxWholeFuncInsns * 4U || min_patch_bytes > symbol_size ||
      address > UINTPTR_MAX - symbol_size) {
    return Error::InvalidInput;
  }
  *out = WholeFuncPlan{};
  uintptr_t furthest_internal = 0U;
  bool seen_excl_load = false;
  bool seen_excl_store = false;
  bool seen_clrex = false;
  uint8_t first_excl = 0xffU;
  uint8_t last_excl = 0U;

  for (size_t offset = 0U; offset + 4U <= symbol_size; offset += 4U) {
    if (out->count >= kMaxWholeFuncInsns) return out->error = Error::Capacity;
    uint32_t bits = 0U;
    memcpy(&bits, source + offset, sizeof(bits));
    const uintptr_t pc = address + offset;
    Instruction insn{};
    Error dec = decode(bits, pc, &insn);
    if (dec == Error::Unsupported && is_exclusive_mem(bits)) {
      insn = Instruction{};
      insn.bits = bits;
      insn.kind = Kind::Copy;
      insn.writes_x16 = detail::writes_gpr(bits, 16U);
      insn.writes_x17 = detail::writes_gpr(bits, 17U);
      insn.reads_x16 = detail::reads_gpr(bits, 16U);
      insn.reads_x17 = detail::reads_gpr(bits, 17U);
      const uint8_t idx = out->count;
      if (is_exclusive_load(bits)) {
        seen_excl_load = true;
        if (first_excl == 0xffU) first_excl = idx;
        if (idx > last_excl) last_excl = idx;
      } else {
        if (!seen_excl_load) {
          out->failing_offset = static_cast<uint32_t>(offset);
          out->failing_bits = bits;
          return out->error = Error::Unsupported;
        }
        seen_excl_store = true;
        if (idx > last_excl) last_excl = idx;
      }
      dec = Error::None;
    } else if ((bits & 0xfffff0ffU) == 0xd503305fU) {
      if (seen_excl_load) {
        seen_clrex = true;
        if (out->count > last_excl) last_excl = out->count;
      }
    }
    if (dec != Error::None) {
      out->failing_offset = static_cast<uint32_t>(offset);
      out->failing_bits = bits;
      return out->error = dec;
    }
    const bool is_blr = (bits & 0xfffffc1fU) == 0xd63f0000U || (bits & 0xfefff800U) == 0xd63f0800U;
    const bool is_br = (bits & 0xfffffc1fU) == 0xd61f0000U || (bits & 0xfefff800U) == 0xd61f0800U;
    if (is_br) {
      out->failing_offset = static_cast<uint32_t>(offset);
      out->failing_bits = bits;
      return out->error = Error::Unsupported;
    }
    if (insn.kind == Kind::Call) {
      if (insn.target >= address && insn.target < address + symbol_size) {
        out->failing_offset = static_cast<uint32_t>(offset);
        out->failing_bits = bits;
        return out->error = Error::Unsupported;
      }
      out->has_calls = true;
    } else if (is_blr) {
      out->has_calls = true;
    }
    if (is_direct_branch(insn.kind) && insn.kind != Kind::Call && insn.target >= address &&
        insn.target < address + symbol_size) {
      if (((insn.target - address) & 3U) != 0U) {
        out->failing_offset = static_cast<uint32_t>(offset);
        out->failing_bits = bits;
        return out->error = Error::Unsupported;
      }
      if (insn.target > furthest_internal) furthest_internal = insn.target;
    }
    out->instructions[out->count++] = insn;
    if (offset + 4U >= min_patch_bytes && insn.is_terminal && pc >= furthest_internal) {
      break;
    }
  }

  if (out->count < 2U || !out->instructions[out->count - 1U].is_terminal) {
    return out->error = Error::Unsupported;
  }
  if (seen_excl_load) {
    if (!seen_excl_store && !seen_clrex) {
      return out->error = Error::Unsupported;
    }
    bool excl_branch_escapes = false;
    for (size_t i = first_excl; i <= last_excl && i < out->count; ++i) {
      const auto& ei = out->instructions[i];
      if (is_direct_branch(ei.kind) && ei.kind != Kind::Call && ei.target >= address &&
          ei.target < address + symbol_size) {
        const size_t dst_idx = static_cast<size_t>((ei.target - address) / 4U);
        if (dst_idx < first_excl || dst_idx > last_excl) excl_branch_escapes = true;
      }
    }
    const size_t check_lo = excl_branch_escapes ? 0U : static_cast<size_t>(first_excl);
    const size_t check_hi =
        excl_branch_escapes ? (out->count - 1U) : static_cast<size_t>(last_excl);
    for (size_t i = check_lo; i <= check_hi && i < out->count; ++i) {
      const uint32_t b = out->instructions[i].bits;
      const bool is_blr = (b & 0xfffffc1fU) == 0xd63f0000U || (b & 0xfefff800U) == 0xd63f0800U;
      if (out->instructions[i].kind == Kind::Call || is_blr) {
        out->failing_offset = static_cast<uint32_t>(i * 4U);
        out->failing_bits = b;
        return out->error = Error::Unsupported;
      }
    }
    out->has_exclusive_ops = true;
    out->first_excl_idx = static_cast<uint8_t>(check_lo);
    out->last_excl_idx = static_cast<uint8_t>(check_hi);
  }
  const size_t code_end = static_cast<size_t>(out->count) * 4U;
  for (size_t i = 0U; i != out->count; ++i) {
    const auto& insn = out->instructions[i];
    if (insn.kind == Kind::PacSpPc && !out->has_pauth_lr_signing) {
      out->has_pauth_lr_signing = true;
      out->pauth_lr_sign_src = address + (i * 4U);
    } else if (insn.kind == Kind::Pacm && !out->has_pauth_lr_signing && i + 1U < out->count) {
      const uint32_t next_bits = out->instructions[i + 1U].bits;
      if (next_bits == 0xd503233fU || next_bits == 0xd503237fU) {
        out->has_pauth_lr_signing = true;
        out->pauth_lr_sign_src = address + ((i + 1U) * 4U);
      }
    }
  }
  for (size_t i = 0U; i != out->count; ++i) {
    const auto& insn = out->instructions[i];
    if (is_direct_branch(insn.kind) && insn.target >= address &&
        insn.target < address + symbol_size && insn.target >= address + code_end) {
      out->failing_offset = static_cast<uint32_t>(i * 4U);
      out->failing_bits = insn.bits;
      return out->error = Error::Unsupported;
    }
    if (is_literal(insn.kind) && insn.width != 0U &&
        (insn.target > UINTPTR_MAX - insn.width ||
         overlaps(insn.target, insn.width, address, code_end))) {
      out->failing_offset = static_cast<uint32_t>(i * 4U);
      out->failing_bits = insn.bits;
      return out->error = Error::Overlap;
    }
    if (insn.kind == Kind::Adr && overlaps(insn.target, 1U, address, code_end)) {
      const bool may_keep_entry_ptr = (insn.target == address);
      const bool may_remap_sign =
          (out->has_pauth_lr_signing && insn.target == out->pauth_lr_sign_src);
      if (!may_keep_entry_ptr && !may_remap_sign) {
        out->failing_offset = static_cast<uint32_t>(i * 4U);
        out->failing_bits = insn.bits;
        return out->error = Error::Overlap;
      }
    }
  }
  if (out->has_pauth_lr_signing) {
    uint64_t branch_target_mask = 0ULL;
    for (size_t i = 0U; i != out->count; ++i) {
      const auto& bi = out->instructions[i];
      if (is_direct_branch(bi.kind) && bi.kind != Kind::Call && bi.target >= address &&
          bi.target < address + code_end) {
        const size_t dst_idx = static_cast<size_t>((bi.target - address) / 4U);
        if (dst_idx < 64U) branch_target_mask |= (uint64_t{1} << dst_idx);
      }
    }
    auto may_reference_gpr = [](uint32_t w, uint8_t r) noexcept -> bool {
      return reg_is(w, 0, r) || reg_is(w, 5, r) || reg_is(w, 10, r) || reg_is(w, 16, r);
    };
    // Ensure Xd is exclusively consumed as a PAuth_LR anchor and never escapes as &func.
    auto is_pure_pauth_anchor = [&](size_t def_end_idx, uint8_t rd) noexcept -> bool {
      if (rd >= 31U) return false;
      bool seen_auth = false;
      for (size_t k = def_end_idx + 1U; k < out->count; ++k) {
        const auto& ci = out->instructions[k];
        const uint32_t cb = ci.bits;
        if (ci.kind == Kind::Pacm && k + 1U < out->count) {
          const uint32_t nb = out->instructions[k + 1U].bits;
          if ((nb == 0xd50323bfU || nb == 0xd50323ffU || nb == 0xd65f0bffU || nb == 0xd65f0fffU) &&
              rd == 16U) {
            seen_auth = true;
            if (nb == 0xd65f0bffU || nb == 0xd65f0fffU) return true;
            ++k;
            continue;
          }
        }
        if (((cb & 0xfffffc1fU) == 0xdac1901eU || (cb & 0xfffffc1fU) == 0xdac1941eU) &&
            ((cb >> 5U) & 31U) == rd) {
          seen_auth = true;
          continue;
        }
        if ((cb & 0xfffffbe0U) == 0xd65f0be0U && (cb & 31U) == rd) {
          return rd >= 9U && rd <= 17U;
        }
        const bool is_call_insn = ci.kind == Kind::Call || (cb & 0xfffffc1fU) == 0xd63f0000U ||
                                  (cb & 0xfefff800U) == 0xd63f0800U;
        if (is_call_insn) {
          if (detail::reads_gpr(cb, rd)) return false;
          if (!seen_auth || rd < 9U || rd > 17U) return false;
          return true;
        }
        const bool kills_rd = detail::classify_scratch_gpr(cb, rd, false) == detail::RegUse::Killed;
        if (detail::reads_gpr(cb, rd) || may_reference_gpr(cb, rd)) {
          if (kills_rd && !detail::reads_gpr(cb, rd)) {
            return seen_auth;
          }
          return false;
        }
        if (kills_rd) {
          return seen_auth;
        }
        if (is_direct_branch(ci.kind)) {
          return false;
        }
        if (ci.is_terminal) {
          return seen_auth && rd >= 9U && rd <= 17U;
        }
      }
      return false;
    };
    for (size_t i = 0U; i != out->count; ++i) {
      const auto& insn = out->instructions[i];
      const uint8_t rd = insn.bits & 31U;
      if (insn.kind == Kind::Adr && insn.target == out->pauth_lr_sign_src) {
        if (is_pure_pauth_anchor(i, rd)) {
          out->pauth_lr_adr_remap[i] = true;
        } else if (insn.target != address) {
          out->failing_offset = static_cast<uint32_t>(i * 4U);
          out->failing_bits = insn.bits;
          return out->error = Error::Overlap;
        }
      }
    }
    for (size_t i = 0U; i != out->count; ++i) {
      const auto& insn = out->instructions[i];
      const uint8_t rd = insn.bits & 31U;
      if (insn.kind == Kind::Adrp && rd < 31U &&
          insn.target == (out->pauth_lr_sign_src & ~uintptr_t{0xfffU})) {
        for (size_t j = i + 1U; j != out->count; ++j) {
          if (j < 64U && (branch_target_mask & (uint64_t{1} << j)) != 0ULL) {
            break;
          }
          const auto& next_insn = out->instructions[j];
          const uint32_t nb = next_insn.bits;
          if ((nb & 0xffc00000U) == 0x91000000U && (nb & 31U) == rd && ((nb >> 5U) & 31U) == rd) {
            const uintptr_t imm12 = (nb >> 10U) & 0xfffU;
            if (insn.target + imm12 == out->pauth_lr_sign_src && !out->pauth_lr_adrp_add_skip[j] &&
                is_pure_pauth_anchor(j, rd)) {
              out->pauth_lr_adrp_pair_add[i] = static_cast<uint8_t>(j + 1U);
              out->pauth_lr_adrp_add_skip[j] = true;
            }
            break;
          }
          const bool is_indirect_call =
              (nb & 0xfffffc1fU) == 0xd63f0000U || (nb & 0xfefff800U) == 0xd63f0800U;
          if (is_direct_branch(next_insn.kind) || next_insn.is_terminal || is_indirect_call ||
              detail::reads_gpr(nb, rd) || detail::writes_gpr(nb, rd) ||
              may_reference_gpr(nb, rd)) {
            break;
          }
        }
      }
    }
    auto reg_remapped_before = [&](size_t auth_idx, uint8_t xm) noexcept -> bool {
      if (xm >= 31U) return false;
      for (size_t k = auth_idx; k != 0U; --k) {
        if (k < 64U && (branch_target_mask & (uint64_t{1} << k)) != 0ULL) return false;
        const size_t idx = k - 1U;
        const auto& prev = out->instructions[idx];
        if (prev.kind == Kind::Adr && out->pauth_lr_adr_remap[idx] && (prev.bits & 31U) == xm) {
          return true;
        }
        if (out->pauth_lr_adrp_pair_add[idx] != 0U && (prev.bits & 31U) == xm) {
          return true;
        }
        if (out->pauth_lr_adrp_add_skip[idx] && (prev.bits & 31U) == xm) {
          continue;
        }
        const bool prev_indirect_call =
            (prev.bits & 0xfffffc1fU) == 0xd63f0000U || (prev.bits & 0xfefff800U) == 0xd63f0800U;
        if (detail::writes_gpr(prev.bits, xm) || prev_indirect_call) return false;
        if (is_direct_branch(prev.kind) || prev.is_terminal) return false;
      }
      return false;
    };
    for (size_t i = 0U; i != out->count; ++i) {
      const auto& insn = out->instructions[i];
      if (insn.kind == Kind::Pacm && i + 1U < out->count) {
        const uint32_t nb = out->instructions[i + 1U].bits;
        if (nb == 0xd50323bfU || nb == 0xd50323ffU || nb == 0xd65f0bffU || nb == 0xd65f0fffU) {
          if (!reg_remapped_before(i, 16U)) {
            out->failing_offset = static_cast<uint32_t>(i * 4U);
            out->failing_bits = insn.bits;
            return out->error = Error::Unsupported;
          }
        }
      } else if ((insn.bits & 0xfffffc1fU) == 0xdac1901eU ||
                 (insn.bits & 0xfffffc1fU) == 0xdac1941eU) {
        const uint8_t xm = static_cast<uint8_t>((insn.bits >> 5U) & 31U);
        if (!reg_remapped_before(i, xm)) {
          out->failing_offset = static_cast<uint32_t>(i * 4U);
          out->failing_bits = insn.bits;
          return out->error = Error::Unsupported;
        }
      } else if ((insn.bits & 0xfffffbe0U) == 0xd65f0be0U && (insn.bits & 31U) != 31U) {
        const uint8_t xm = static_cast<uint8_t>(insn.bits & 31U);
        if (!reg_remapped_before(i, xm)) {
          out->failing_offset = static_cast<uint32_t>(i * 4U);
          out->failing_bits = insn.bits;
          return out->error = Error::Unsupported;
        }
      }
    }
  }
  out->copied_size = static_cast<uint16_t>(code_end);
  out->symbol_size = static_cast<uint16_t>(symbol_size);
  return Error::None;
}

Error plan_whole_leaf_function(const uint8_t* source, size_t symbol_size, uintptr_t source_address,
                               uintptr_t destination, size_t capacity, size_t min_patch_bytes,
                               const EmitPolicy& policy, WholeFuncPlan* out) {
  const Error analyzed =
      analyze_whole_leaf_function(source, symbol_size, source_address, min_patch_bytes, out);
  if (analyzed != Error::None) return analyzed;
  if (capacity < 8U || destination > UINTPTR_MAX - capacity || (destination & 3U) != 0U) {
    return out->error = Error::Capacity;
  }
  out->preserve_scratch = policy.preserve_scratch;
  for (size_t i = 0U; i != out->count; ++i) {
    out->offsets[i] = static_cast<uint16_t>(i * 4U);
    out->lengths[i] = 4U;
  }

  for (unsigned pass = 0U; pass != 12U; ++pass) {
    bool changed = false;
    uint16_t cursor = 0U;
    for (size_t i = 0U; i != out->count; ++i) {
      out->offsets[i] = cursor;
      cursor = static_cast<uint16_t>(cursor + out->lengths[i]);
    }
    for (size_t i = 0U; i != out->count; ++i) {
      const auto& insn = out->instructions[i];
      const uintptr_t at = destination + out->offsets[i];
      const uint8_t rd = insn.bits & 31U;
      int64_t value = 0;
      uint8_t length = 4U;
      switch (insn.kind) {
        case Kind::Adr: {
          const uintptr_t adr_target =
              out->pauth_lr_adr_remap[i]
                  ? mapped_whole_target(*out, source_address, destination, insn.target)
                  : insn.target;
          length = (rd == 31U || adr_immediate(at, adr_target, &value)) ? 4U : 16U;
          break;
        }
        case Kind::Adrp: {
          if (out->pauth_lr_adrp_pair_add[i] != 0U) {
            const uintptr_t sign_target =
                mapped_whole_target(*out, source_address, destination, out->pauth_lr_sign_src);
            length = (rd == 31U || adr_immediate(at, sign_target, &value)) ? 4U : 16U;
          } else {
            length = (rd == 31U || adrp_immediate(at, insn.target, &value)) ? 4U : 16U;
          }
          break;
        }
        case Kind::Branch:
        case Kind::BranchUncond19: {
          const uintptr_t target =
              mapped_whole_target(*out, source_address, destination, insn.target);
          if (!immediate(at, target, 26U, &value)) {
            const uint8_t scratch = detail::select_whole_far_scratch(*out, i);
            if (!indirect_far_branch_allowed(policy, target, scratch, destination, capacity)) {
              return out->error = Error::Unreachable;
            }
            length = 20U;
          }
          break;
        }
        case Kind::Conditional:
        case Kind::Compare:
        case Kind::Test: {
          const unsigned bits = insn.kind == Kind::Test ? 14U : 19U;
          const uintptr_t target =
              mapped_whole_target(*out, source_address, destination, insn.target);
          if (!immediate(at, target, bits, &value)) {
            if (immediate(at + 4U, target, 26U, &value)) {
              length = 8U;
            } else {
              const uint8_t scratch = detail::select_whole_far_scratch(*out, i);
              if (indirect_far_branch_allowed(policy, target, scratch, destination, capacity)) {
                length = 24U;
              } else {
                return out->error = Error::Unreachable;
              }
            }
          }
          break;
        }
        case Kind::CompareBranch9: {
          const uintptr_t target =
              mapped_whole_target(*out, source_address, destination, insn.target);
          if (immediate(at, target, 9U, &value)) {
            length = 4U;
          } else if (immediate(at + 8U, target, 26U, &value)) {
            length = 12U;
          } else {
            const uint8_t scratch = detail::select_whole_far_scratch(*out, i);
            if (indirect_far_branch_allowed(policy, target, scratch, destination, capacity)) {
              length = 28U;
            } else {
              return out->error = Error::Unreachable;
            }
          }
          break;
        }
        case Kind::LiteralW:
        case Kind::LiteralX:
        case Kind::LiteralSigned:
        case Kind::LiteralS:
        case Kind::LiteralD:
        case Kind::LiteralQ:
        case Kind::Prefetch:
          if (immediate(at, insn.target, 19U, &value)) {
            length = 4U;
          } else if (insn.kind <= Kind::LiteralSigned && rd != 31U) {
            length = 20U;
          } else {
            length = detail::select_whole_far_scratch(*out, i) != 31U ? 20U : 36U;
          }
          break;
        case Kind::Call: {
          if (!immediate(at, insn.target, 26U, &value)) {
            if (detail::select_whole_far_scratch(*out, i, false) == 31U ||
                !indirect_far_call_allowed(policy, insn.target)) {
              return out->error = Error::Unreachable;
            }
            length = 20U;
          }
          break;
        }
        case Kind::AutSpPcImm:
        case Kind::RetSpPcImm: {
          const uintptr_t target =
              mapped_whole_target(*out, source_address, destination, insn.target);
          uint32_t imm16 = 0;
          if (pauth_lr_imm16(at, target, &imm16)) {
            length = 4U;
          } else {
            if (detail::select_whole_far_scratch(*out, i) == 31U)
              return out->error = Error::Unreachable;
            length = 20U;
          }
          break;
        }
        case Kind::Pacm:
        case Kind::PacSpPc:
        case Kind::Copy:
          break;
      }
      if (length > out->lengths[i]) {
        out->lengths[i] = length;
        changed = true;
      }
    }
    if (!changed) {
      if (cursor > capacity) return out->error = Error::Capacity;
      if (out->has_exclusive_ops) {
        for (size_t i = out->first_excl_idx; i <= out->last_excl_idx && i < out->count; ++i) {
          if (out->lengths[i] != 4U) {
            out->failing_offset = static_cast<uint32_t>(i * 4U);
            out->failing_bits = out->instructions[i].bits;
            return out->error = Error::Unsupported;
          }
        }
      }
      out->code_size = cursor;
      return Error::None;
    }
  }
  return out->error = Error::Unreachable;
}

Error emit_whole_leaf_function(const WholeFuncPlan& plan, uintptr_t source, uintptr_t destination,
                               uint8_t* out, size_t capacity) {
  if (plan.error != Error::None || out == nullptr || plan.count == 0U ||
      plan.code_size > capacity || plan.code_size < 8U) {
    return Error::Capacity;
  }
  for (size_t i = 0U; i != plan.count; ++i) {
    const auto& insn = plan.instructions[i];
    const size_t offset = plan.offsets[i];
    const uintptr_t at = destination + offset;
    const uint8_t length = plan.lengths[i];
    const uint8_t rd = insn.bits & 31U;
    int64_t imm = 0;
    uint32_t word = insn.bits;
    if (plan.pauth_lr_adrp_add_skip[i]) {
      emit_word(out, offset, 0xd503201fU);
      continue;
    }
    switch (insn.kind) {
      case Kind::Adr:
      case Kind::Adrp: {
        if (rd == 31U) {
          word = 0xd503201fU;
          break;
        }
        const bool is_paired_pauth_adrp =
            insn.kind == Kind::Adrp && plan.pauth_lr_adrp_pair_add[i] != 0U;
        const bool page = insn.kind == Kind::Adrp && !is_paired_pauth_adrp;
        const uintptr_t eff_target =
            is_paired_pauth_adrp
                ? mapped_whole_target(plan, source, destination, plan.pauth_lr_sign_src)
                : ((!page && plan.pauth_lr_adr_remap[i])
                       ? mapped_whole_target(plan, source, destination, insn.target)
                       : insn.target);
        if (length == 16U) {
          emit_address(out, offset, rd, eff_target);
          continue;
        }
        int64_t delta = 0;
        const bool ok =
            page ? adrp_immediate(at, eff_target, &delta) : adr_immediate(at, eff_target, &delta);
        if (!ok) return Error::Unreachable;
        const uint32_t encoded = static_cast<uint32_t>(delta) & 0x1fffffU;
        const uint32_t base_op = is_paired_pauth_adrp ? (0x10000000U | rd) : (word & 0x9f00001fU);
        word = base_op | ((encoded & 3U) << 29U) | ((encoded >> 2U) << 5U);
        break;
      }
      case Kind::Branch:
      case Kind::BranchUncond19: {
        const uintptr_t target = mapped_whole_target(plan, source, destination, insn.target);
        if (length == 20U) {
          const uint8_t scratch = detail::select_whole_far_scratch(plan, i);
          if (scratch == 31U) return Error::Unreachable;
          emit_address(out, offset, scratch, target);
          emit_word(out, offset + 16U, 0xd61f0000U | (uint32_t{scratch} << 5U));
          continue;
        }
        word = branch(at, target, false);
        if (word == 0U) return Error::Unreachable;
        break;
      }
      case Kind::Conditional:
      case Kind::Compare:
      case Kind::Test: {
        const unsigned bits = insn.kind == Kind::Test ? 14U : 19U;
        const uint32_t mask = (uint32_t{1} << bits) - 1U;
        const uintptr_t target = mapped_whole_target(plan, source, destination, insn.target);
        if (length == 8U || length == 24U) {
          const uint32_t skip_words = length == 8U ? 2U : 6U;
          word ^= insn.kind == Kind::Conditional ? 1U : 0x01000000U;
          word = (word & ~(mask << 5U)) | (skip_words << 5U);
          emit_word(out, offset, word);
          if (length == 8U) {
            const uint32_t jump = branch(at + 4U, target);
            if (jump == 0U) return Error::Unreachable;
            emit_word(out, offset + 4U, jump);
          } else {
            const uint8_t scratch = detail::select_whole_far_scratch(plan, i);
            if (scratch == 31U) return Error::Unreachable;
            emit_address(out, offset + 4U, scratch, target);
            emit_word(out, offset + 20U, 0xd61f0000U | (uint32_t{scratch} << 5U));
          }
          continue;
        }
        if (!immediate(at, target, bits, &imm)) return Error::Unreachable;
        word = (word & ~(mask << 5U)) | ((static_cast<uint32_t>(imm) & mask) << 5U);
        break;
      }
      case Kind::CompareBranch9: {
        constexpr uint32_t mask = 0x1ffU;
        const uintptr_t target = mapped_whole_target(plan, source, destination, insn.target);
        if (length == 4U) {
          if (!immediate(at, target, 9U, &imm)) return Error::Unreachable;
          word = (word & ~(mask << 5U)) | ((static_cast<uint32_t>(imm) & mask) << 5U);
          break;
        }
        word = (word & ~(mask << 5U)) | (uint32_t{2U} << 5U);
        emit_word(out, offset, word);
        const uint32_t skip = branch(at + 4U, at + length);
        if (skip == 0U) return Error::Unreachable;
        emit_word(out, offset + 4U, skip);
        if (length == 12U) {
          const uint32_t jump = branch(at + 8U, target);
          if (jump == 0U) return Error::Unreachable;
          emit_word(out, offset + 8U, jump);
        } else {
          const uint8_t scratch = detail::select_whole_far_scratch(plan, i);
          if (scratch == 31U) return Error::Unreachable;
          emit_address(out, offset + 8U, scratch, target);
          emit_word(out, offset + 24U, 0xd61f0000U | (uint32_t{scratch} << 5U));
        }
        continue;
      }
      case Kind::LiteralW:
      case Kind::LiteralX:
      case Kind::LiteralSigned:
      case Kind::LiteralS:
      case Kind::LiteralD:
      case Kind::LiteralQ:
      case Kind::Prefetch: {
        if (length == 4U) {
          if (!immediate(at, insn.target, 19U, &imm)) return Error::Unreachable;
          word = (word & ~0x00ffffe0U) | ((static_cast<uint32_t>(imm) & 0x7ffffU) << 5U);
          break;
        }
        const uint32_t load = insn.kind == Kind::LiteralS        ? 0xbd400000U
                              : insn.kind == Kind::LiteralD      ? 0xfd400000U
                              : insn.kind == Kind::LiteralQ      ? 0x3dc00000U
                              : insn.kind == Kind::Prefetch      ? 0xf9800000U
                              : insn.kind == Kind::LiteralW      ? 0xb9400000U
                              : insn.kind == Kind::LiteralSigned ? 0xb9800000U
                                                                 : 0xf9400000U;
        if (length == 20U) {
          if (insn.kind <= Kind::LiteralSigned && rd != 31U) {
            emit_address(out, offset, rd, insn.target);
            emit_word(out, offset + 16U, load | (rd << 5U) | rd);
          } else {
            const uint8_t scratch = detail::select_whole_far_scratch(plan, i);
            if (scratch == 31U) return Error::Unreachable;
            emit_address(out, offset, scratch, insn.target);
            emit_word(out, offset + 16U, load | (uint32_t{scratch} << 5U) | rd);
          }
          continue;
        }
        emit_word(out, offset, 0xd10043ffU);
        emit_word(out, offset + 4U, 0xf90003f0U);
        emit_address(out, offset + 8U, 16U, insn.target);
        emit_word(out, offset + 24U, load | (16U << 5U) | rd);
        emit_word(out, offset + 28U, 0xf94003f0U);
        emit_word(out, offset + 32U, 0x910043ffU);
        continue;
      }
      case Kind::Call: {
        if (length == 20U) {
          const uint8_t scratch = detail::select_whole_far_scratch(plan, i, false);
          if (scratch == 31U) return Error::Unreachable;
          emit_address(out, offset, scratch, insn.target);
          emit_word(out, offset + 16U, 0xd63f0000U | (uint32_t{scratch} << 5U));
          continue;
        }
        word = branch(at, insn.target, true);
        if (word == 0U) return Error::Unreachable;
        break;
      }
      case Kind::AutSpPcImm:
      case Kind::RetSpPcImm: {
        const uintptr_t target = mapped_whole_target(plan, source, destination, insn.target);
        if (length == 4U) {
          uint32_t imm16 = 0;
          if (!pauth_lr_imm16(at, target, &imm16)) return Error::Unreachable;
          word = (word & 0xffe0001fU) | (imm16 << 5U);
          break;
        }
        const uint8_t scratch = detail::select_whole_far_scratch(plan, i);
        if (scratch == 31U) return Error::Unreachable;
        const bool key_b = (insn.bits & 0x00200000U) != 0U;
        emit_address(out, offset, scratch, target);
        if (insn.kind == Kind::AutSpPcImm) {
          const uint32_t op = (key_b ? 0xdac1941eU : 0xdac1901eU) | (uint32_t{scratch} << 5U);
          emit_word(out, offset + 16U, op);
        } else {
          const uint32_t op = (key_b ? 0xd65f0fe0U : 0xd65f0be0U) | uint32_t{scratch};
          emit_word(out, offset + 16U, op);
        }
        continue;
      }
      case Kind::Pacm:
      case Kind::PacSpPc:
      case Kind::Copy:
        break;
    }
    emit_word(out, offset, word);
  }
  return Error::None;
}

}  // namespace yukiihook::a64
