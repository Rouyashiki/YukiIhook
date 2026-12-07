// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Rouyashiki <https://rouyashiki.org>

#include <cstring>

#include "arch/arm32.hpp"

namespace yukiihook::arm32 {

namespace {

void write_u16(uint8_t* out, size_t offset, uint16_t v) { memcpy(out + offset, &v, sizeof(v)); }

void write_u32(uint8_t* out, size_t offset, uint32_t v) { memcpy(out + offset, &v, sizeof(v)); }

void write_t32(uint8_t* out, size_t offset, uint16_t hw1, uint16_t hw2) {
  write_u16(out, offset, hw1);
  write_u16(out, offset + 2U, hw2);
}

[[nodiscard]] bool a32_is_exclusive(uint32_t w) {
  return (w >> 28U) != 0xfU && (w & 0x0f800ef0U) == 0x01800e90U;
}

[[nodiscard]] bool a32_is_exclusive_load(uint32_t w) {
  return a32_is_exclusive(w) && (w & 0x00100000U) != 0U;
}

[[nodiscard]] bool t32_is_exclusive(uint16_t hw1, uint16_t hw2) {
  if ((hw1 & 0xffe0U) == 0xe840U) return true;
  if ((hw1 & 0xffe0U) == 0xe8c0U) {
    const uint32_t op3 = (hw2 >> 4U) & 0xfU;
    return op3 == 4U || op3 == 5U || op3 == 7U || op3 >= 0xcU;
  }
  return false;
}

[[nodiscard]] bool t32_is_exclusive_load(uint16_t hw1, uint16_t hw2) {
  return t32_is_exclusive(hw1, hw2) && (hw1 & 0x0010U) != 0U;
}

[[nodiscard]] bool a32_is_unsupported_sys(uint32_t w) {
  const uint32_t cond = w >> 28U;
  if (cond == 0xfU) {
    if ((w & 0xfe000000U) == 0xfa000000U) return false;  // BLX imm
    if ((w & 0xfffffff0U) == 0xf57ff040U ||              // DSB
        (w & 0xfffffff0U) == 0xf57ff050U ||              // DMB
        (w & 0xfffffff0U) == 0xf57ff060U ||              // ISB
        w == 0xf57ff01fU)                                // CLREX
      return false;
    return true;
  }
  if ((w & 0x0ff000f0U) == 0x01200070U ||  // BKPT
      (w & 0x0ff000f0U) == 0x01400070U ||  // HVC
      (w & 0x0ff000f0U) == 0x01600070U ||  // SMC
      (w & 0x0ff000f0U) == 0x07f000f0U ||  // UDF
      (w & 0x0fb00000U) == 0x03200000U || (w & 0x0f900080U) == 0x01000000U) {
    if ((w & 0x0ffffff0U) == 0x0320f000U && (w & 0xfU) <= 4U)  // NOP / YIELD / WFE / WFI / SEV
      return false;
    if ((w & 0x0ffffff0U) == 0x012fff10U ||  // BX Rm
        (w & 0x0ffffff0U) == 0x012fff30U ||  // BLX Rm
        (w & 0x0fff0ff0U) == 0x016f0f10U)    // CLZ
      return false;
    return true;
  }
  return false;
}

[[nodiscard]] uint8_t a32_pick_scratch(uint32_t w, uint8_t exclude_extra = 16U) {
  const uint8_t rn = (w >> 16U) & 0xfU;
  const uint8_t rd = (w >> 12U) & 0xfU;
  const uint8_t rm = w & 0xfU;
  for (uint8_t r = 3U; r < 4U; --r) {
    if (r != rn && r != rd && r != rm && r != exclude_extra) return r;
  }
  return 0xffU;
}

[[nodiscard]] uint8_t a32_pick_ry(uint32_t w, uint8_t rx) {
  const uint8_t rn = (w >> 16U) & 0xfU;
  const uint8_t rm = w & 0xfU;
  for (uint8_t r = 4U; r < 5U; --r) {
    if (r != rx && r != rn && r != rm) return r;
  }
  return 0xffU;
}

[[nodiscard]] bool tb32_pick_scratches(uint16_t hw1, uint16_t hw2, uint8_t* rx, uint8_t* ry) {
  const uint8_t rn = hw1 & 0xfU;
  const uint8_t rm = hw2 & 0xfU;
  *rx = 0xffU;
  *ry = 0xffU;
  for (uint8_t r = 7U; r < 8U; --r) {
    if (r == rn || r == rm) continue;
    if (*rx == 0xffU) {
      *rx = r;
    } else {
      *ry = r;
      return true;
    }
  }
  return false;
}

[[nodiscard]] uint32_t a32_make_uncond_ldr(uint32_t orig, uint8_t rt, uint8_t rn) {
  if ((orig & 0x0e000000U) == 0x04000000U) {
    return 0xe5900000U | (orig & 0x00400000U) | (uint32_t{rn} << 16U) | (uint32_t{rt} << 12U);
  }
  return 0xe1c00090U | (orig & 0x00100060U) | (uint32_t{rn} << 16U) | (uint32_t{rt} << 12U);
}

[[nodiscard]] uint32_t t32_make_uncond_ldr(uint16_t hw1, uint16_t hw2, uint8_t rt, uint8_t rn) {
  if ((hw1 & 0xff7fU) == 0xe95fU) {
    const uint8_t rt2 = (hw2 >> 8U) & 0xfU;
    return (uint32_t{0xe9d0U | rn} << 16U) | ((uint32_t{rt} << 12U) | (uint32_t{rt2} << 8U));
  }
  return (uint32_t{(hw1 & 0xfff0U) | 0x0080U | rn} << 16U) | (uint32_t{rt} << 12U);
}

[[nodiscard]] bool thumb_sets_flags_in_it(uint16_t hw1, uint16_t hw2, bool is32) {
  if (!is32) {
    return (hw1 & 0xf800U) == 0x2800U ||  // CMP imm8
           (hw1 & 0xffc0U) == 0x4200U ||  // TST reg
           (hw1 & 0xffc0U) == 0x4280U ||  // CMP reg
           (hw1 & 0xffc0U) == 0x42c0U ||  // CMN reg
           (hw1 & 0xff00U) == 0x4500U;    // CMP high reg
  }
  if ((hw1 & 0xffe0U) == 0xf380U) return true;
  if (hw1 == 0xeef1U && (hw2 & 0xf000U) == 0xf000U) return true;
  if ((hw1 & 0xfa00U) == 0xf000U && (hw2 & 0x8000U) == 0U && (hw1 & 0x0010U) != 0U) return true;
  if ((hw1 & 0xfe00U) == 0xea00U && (hw1 & 0x0010U) != 0U) return true;
  if ((hw1 & 0xff90U) == 0xfa10U && (hw2 & 0xf0f0U) == 0xf000U) return true;
  return false;
}

[[nodiscard]] bool thumb_it_pc_rel_supported(const Instruction& sub, bool is_last) {
  switch (sub.kind) {
    case Kind::ThumbBranch16:
    case Kind::ThumbBranch32:
      return is_last;
    case Kind::ThumbAdr16:
    case Kind::ThumbAdr32:
      return true;
    case Kind::ThumbMovPc16:
      return is_last || ((sub.raw & 7U) != 7U || ((sub.raw >> 4U) & 8U) == 0U);
    case Kind::ThumbLdrLit16:
      return true;
    case Kind::ThumbLiteral32: {
      const bool to_pc = (sub.raw & 0xff7fU) != 0xe95fU && ((sub.raw_hi >> 12U) & 0xfU) == 15U;
      return is_last || !to_pc;
    }
    default:
      return false;
  }
}

[[nodiscard]] bool is_thumb_direct_short_body(Kind k, uint8_t body) noexcept {
  return (k == Kind::Copy) || (k == Kind::ThumbItGroup) ||
         (k == Kind::ThumbBranch16Cond && body <= 4U) || (k == Kind::ThumbBranch16 && body <= 4U) ||
         (k == Kind::ThumbCbz && body == 2U) || (k == Kind::ThumbBranch32Cond && body == 4U) ||
         (k == Kind::ThumbBranch32 && body == 4U) || (k == Kind::ThumbBl32 && body == 4U) ||
         (k == Kind::ThumbBlx32 && body == 4U);
}

template <typename PlanT>
[[nodiscard]] uint32_t mapped_target_impl(const PlanT& plan, uint32_t source, uint32_t destination,
                                          uint32_t target) {
  const uint32_t untagged = target & ~uint32_t{1};
  for (size_t i = 0; i != plan.count; ++i) {
    if (untagged == source + plan.instructions[i].offset)
      return (destination + plan.offsets[i]) | (plan.thumb ? 1U : 0U);
  }
  return target;
}

template <typename PlanT>
[[nodiscard]] uint8_t compute_body_length(const PlanT& plan, size_t index, uint32_t source_addr,
                                          uint32_t dest_addr) {
  const auto& insn = plan.instructions[index];
  const uint32_t at = dest_addr + plan.offsets[index];
  const Kind k = insn.kind == Kind::ThumbItSingle ? insn.it_single_kind : insn.kind;
  const uint32_t target = is_direct_branch_kind(k)
                              ? mapped_target_impl(plan, source_addr, dest_addr, insn.target)
                              : insn.target;

  if (!plan.thumb) {
    switch (k) {
      case Kind::Copy:
        return 4U;
      case Kind::ArmBranch: {
        if ((target & 1U) == 0U && a32_b_reachable(at, target)) return 4U;
        const uint8_t cond = static_cast<uint8_t>(insn.raw >> 28U);
        return cond == 0xeU ? 8U : 12U;
      }
      case Kind::ArmCall:
      case Kind::ArmBlxImm: {
        const bool blx = k == Kind::ArmBlxImm;
        if (!blx && a32_b_reachable(at, target)) return 4U;
        if (blx) {
          uint32_t dummy = 0;
          if (detail::encode_a32_blx(at, target & ~uint32_t{1}, &dummy)) return 4U;
        }
        const uint8_t cond = blx ? 0xeU : static_cast<uint8_t>(insn.raw >> 28U);
        return cond == 0xeU ? 12U : 16U;
      }
      case Kind::ArmBxPc: {
        const uint8_t cond = static_cast<uint8_t>(insn.raw >> 28U);
        return cond == 0xeU ? 8U : 12U;
      }
      case Kind::ArmAdr:
        return 12U;
      case Kind::ArmLiteral: {
        const uint8_t cond = static_cast<uint8_t>(insn.raw >> 28U);
        const unsigned rt = (insn.raw >> 12U) & 0xfU;
        if (rt == 15U) return cond == 0xeU ? 28U : 36U;
        if (insn.access_width == 8U) return cond == 0xeU ? 24U : 32U;
        return cond == 0xeU ? 16U : 24U;
      }
      case Kind::ArmVldrLit: {
        const uint8_t cond = static_cast<uint8_t>(insn.raw >> 28U);
        return cond == 0xeU ? 24U : 32U;
      }
      case Kind::ArmAluPc:
      case Kind::ArmLdrRegPc: {
        const uint8_t cond = static_cast<uint8_t>(insn.raw >> 28U);
        return cond == 0xeU ? 24U : 32U;
      }
      default:
        return 4U;
    }
  }

  switch (k) {
    case Kind::Copy:
      return insn.width;
    case Kind::ThumbItGroup:
      return insn.it_bytes_len;
    case Kind::ThumbBranch16Cond:
      if (insn.kind != Kind::ThumbItSingle && t16_b_cond_reachable(at, target & ~uint32_t{1}))
        return 2U;
      if (insn.kind != Kind::ThumbItSingle && t32_b_cond_reachable(at, target & ~uint32_t{1}))
        return 4U;
      return 12U;
    case Kind::ThumbBranch16:
      if (insn.kind != Kind::ThumbItSingle && t16_b_reachable(at, target & ~uint32_t{1})) return 2U;
      if (insn.kind != Kind::ThumbItSingle && t32_b_reachable(at, target & ~uint32_t{1})) return 4U;
      return (insn.kind == Kind::ThumbItSingle && insn.it_cond != 0xeU) ? 12U : 8U;
    case Kind::ThumbCbz:
      if (t16_cbz_reachable(at, target & ~uint32_t{1})) return 2U;
      return 12U;
    case Kind::ThumbBxPc:
      return 8U;
    case Kind::ThumbBranch32Cond:
      if (insn.kind != Kind::ThumbItSingle && t32_b_cond_reachable(at, target & ~uint32_t{1}))
        return 4U;
      return 12U;
    case Kind::ThumbBranch32:
      if ((target & 1U) != 0U && insn.kind != Kind::ThumbItSingle &&
          t32_b_reachable(at, target & ~uint32_t{1}))
        return 4U;
      return (insn.kind == Kind::ThumbItSingle && insn.it_cond != 0xeU) ? 12U : 8U;
    case Kind::ThumbBl32:
      if (t32_b_reachable(at, target & ~uint32_t{1})) return 4U;
      return 12U;
    case Kind::ThumbBlx32:
      if (t32_blx_reachable(at, target & ~uint32_t{1})) return 4U;
      return 12U;
    case Kind::ThumbAdr16:
    case Kind::ThumbAdr32:
    case Kind::ThumbMovPc16:
      if (k == Kind::ThumbMovPc16 && (insn.raw & 7U) == 7U && ((insn.raw >> 4U) & 8U) != 0U) {
        return (insn.kind == Kind::ThumbItSingle && insn.it_cond != 0xeU) ? 12U : 8U;
      }
      return (insn.kind == Kind::ThumbItSingle && insn.it_cond != 0xeU) ? 16U : 12U;
    case Kind::ThumbLdrLit16:
    case Kind::ThumbLiteral32: {
      const bool is_ldrd = k == Kind::ThumbLiteral32 && (insn.raw & 0xff7fU) == 0xe95fU;
      const bool to_pc =
          k == Kind::ThumbLiteral32 && !is_ldrd && ((insn.raw_hi >> 12U) & 0xfU) == 15U;
      if (to_pc || is_ldrd) {
        return (insn.kind == Kind::ThumbItSingle && insn.it_cond != 0xeU) ? 28U : 24U;
      }
      return (insn.kind == Kind::ThumbItSingle && insn.it_cond != 0xeU) ? 20U : 16U;
    }
    case Kind::ThumbAddPc16:
      return 20U;
    case Kind::ThumbPldPliLit32:
    case Kind::ThumbVldrLit32:
      return 22U;
    case Kind::ThumbTb32:
      return 32U;
    default:
      return 4U;
  }
}

template <typename PlanT>
[[nodiscard]] Error emit_impl(const PlanT& plan, uintptr_t source_address, uintptr_t destination,
                              uint8_t* out, size_t capacity) {
  if (plan.error != Error::None || out == nullptr || plan.count == 0 || plan.code_size > capacity)
    return Error::Capacity;
  const uint32_t src = static_cast<uint32_t>(source_address);
  const uint32_t dst = static_cast<uint32_t>(destination);

  for (size_t i = 0; i != plan.count; ++i) {
    const auto& insn = plan.instructions[i];
    const size_t off = plan.offsets[i];
    const uint32_t at = dst + static_cast<uint32_t>(off);
    const uint8_t len = plan.lengths[i];
    const Kind k = insn.kind == Kind::ThumbItSingle ? insn.it_single_kind : insn.kind;
    const uint32_t target =
        is_direct_branch_kind(k) ? mapped_target_impl(plan, src, dst, insn.target) : insn.target;

    if (!plan.thumb) {
      const uint32_t w = insn.raw;
      const uint8_t cond = static_cast<uint8_t>(w >> 28U);
      const uint32_t cfield = uint32_t{cond} << 28U;
      switch (k) {
        case Kind::Copy:
          write_u32(out, off, w);
          break;
        case Kind::ArmBranch: {
          uint32_t enc = 0;
          if (len == 4U) {
            if (!detail::encode_a32_branch(at, target, cond, false, &enc))
              return Error::Unreachable;
            write_u32(out, off, enc);
          } else if (cond == 0xeU) {
            write_u32(out, off, 0xe51ff004U);
            write_u32(out, off + 4U, target);
          } else {
            write_u32(out, off, 0x059ff000U | cfield);
            write_u32(out, off + 4U, 0xea000000U);
            write_u32(out, off + 8U, target);
          }
          break;
        }
        case Kind::ArmCall:
        case Kind::ArmBlxImm: {
          const bool blx = k == Kind::ArmBlxImm;
          uint32_t enc = 0;
          if (len == 4U) {
            const bool ok = blx ? detail::encode_a32_blx(at, target & ~uint32_t{1}, &enc)
                                : detail::encode_a32_branch(at, target, cond, true, &enc);
            if (!ok) return Error::Unreachable;
            write_u32(out, off, enc);
          } else if (blx || cond == 0xeU) {
            write_u32(out, off, 0xe28fe004U);       // add lr, pc, #4
            write_u32(out, off + 4U, 0xe51ff004U);  // ldr pc, [pc, #-4]
            write_u32(out, off + 8U, target);
          } else {
            write_u32(out, off, 0x028fe008U | cfield);
            write_u32(out, off + 4U, 0x059ff000U | cfield);
            write_u32(out, off + 8U, 0xea000000U);
            write_u32(out, off + 12U, target);
          }
          break;
        }
        case Kind::ArmBxPc:
          if (cond == 0xeU) {
            write_u32(out, off, 0xe51ff004U);
            write_u32(out, off + 4U, target);
          } else {
            write_u32(out, off, 0x059ff000U | cfield);
            write_u32(out, off + 4U, 0xea000000U);
            write_u32(out, off + 8U, target);
          }
          break;
        case Kind::ArmAdr: {
          const uint32_t rd = (w >> 12U) & 0xfU;
          write_u32(out, off, 0x059f0000U | cfield | (rd << 12U));
          write_u32(out, off + 4U, 0xea000000U);
          write_u32(out, off + 8U, target);
          break;
        }
        case Kind::ArmLiteral: {
          const uint8_t rt = static_cast<uint8_t>((w >> 12U) & 0xfU);
          const bool is_ldrd = insn.access_width == 8U;
          size_t cur = off;
          if (cond != 0xeU) {
            const uint32_t skip_words = (rt == 15U) ? 6U : (is_ldrd ? 5U : 3U);
            write_u32(out, cur, 0x0a000000U | cfield);
            write_u32(out, cur + 4U, 0xea000000U | skip_words);
            cur += 8U;
          }
          if (rt == 15U) {
            write_u32(out, cur, 0xe92d0003U);       // push {r0, r1}
            write_u32(out, cur + 4U, 0xe59f0000U);  // ldr r0, [pc, #0]
            write_u32(out, cur + 8U, 0xea000000U);  // b #0
            write_u32(out, cur + 12U, target);
            write_u32(out, cur + 16U, 0xe5900000U);  // ldr r0, [r0]
            write_u32(out, cur + 20U, 0xe58d0004U);  // str r0, [sp, #4]
            write_u32(out, cur + 24U, 0xe8bd8001U);  // pop {r0, pc}
          } else if (is_ldrd) {
            // Preserve 8B SP alignment and avoid Rn == Rt in LDRD for abort restartability.
            const uint8_t rx = rt == 0U ? 2U : 0U;
            const uint32_t save_mask = rt == 0U ? 0x000cU : 0x0003U;
            write_u32(out, cur, 0xe92d0000U | save_mask);
            write_u32(out, cur + 4U, 0xe59f0000U | (uint32_t{rx} << 12U));
            write_u32(out, cur + 8U, 0xea000000U);
            write_u32(out, cur + 12U, target);
            write_u32(out, cur + 16U, a32_make_uncond_ldr(w, rt, rx));
            write_u32(out, cur + 20U, 0xe8bd0000U | save_mask);
          } else {
            write_u32(out, cur, 0xe59f0000U | (uint32_t{rt} << 12U));
            write_u32(out, cur + 4U, 0xea000000U);
            write_u32(out, cur + 8U, target);
            write_u32(out, cur + 12U, a32_make_uncond_ldr(w, rt, rt));
          }
          break;
        }
        case Kind::ArmVldrLit: {
          size_t cur = off;
          if (cond != 0xeU) {
            write_u32(out, cur, 0x0a000000U | cfield);
            write_u32(out, cur + 4U, 0xea000005U);
            cur += 8U;
          }
          write_u32(out, cur, 0xe52d0004U);       // push {r0}
          write_u32(out, cur + 4U, 0xe59f0000U);  // ldr r0, [pc, #0]
          write_u32(out, cur + 8U, 0xea000000U);  // b #0
          write_u32(out, cur + 12U, target);
          write_u32(out, cur + 16U, 0xed900000U | (w & 0x0040ff00U));  // vldr h/s/d, [r0]
          write_u32(out, cur + 20U, 0xe49d0004U);                      // pop {r0}
          break;
        }
        case Kind::ArmAluPc:
        case Kind::ArmLdrRegPc: {
          const uint8_t rd = static_cast<uint8_t>((w >> 12U) & 0xfU);
          const uint8_t extra =
              k == Kind::ArmLdrRegPc && (w & 0x0e000000U) == 0U && (w & 0x00100060U) == 0x40U
                  ? static_cast<uint8_t>(rd + 1U)
                  : 16U;
          const uint8_t rx = a32_pick_scratch(w, extra);
          if (rx == 0xffU) return Error::Unsupported;
          size_t cur = off;
          if (cond != 0xeU) {
            write_u32(out, cur, 0x0a000000U | cfield);
            write_u32(out, cur + 4U, 0xea000005U);
            cur += 8U;
          }
          uint32_t rewritten = (w & 0x0fffffffU) | 0xe0000000U;
          if (k == Kind::ArmAluPc) {
            if (((w >> 16U) & 0xfU) == 15U && (w & 0x0fe00000U) != 0x01a00000U)
              rewritten = (rewritten & 0xfff0ffffU) | (uint32_t{rx} << 16U);
            if ((w & 0xfU) == 15U) rewritten = (rewritten & 0xfffffff0U) | rx;
          } else {
            rewritten = (rewritten & 0xfff0ffffU) | (uint32_t{rx} << 16U);
          }
          if (rd == 15U) {
            const uint8_t ry = a32_pick_ry(w, rx);
            if (ry == 0xffU) return Error::Unsupported;
            rewritten = (rewritten & 0xffff0fffU) | (uint32_t{ry} << 12U);
            const uint32_t mask = (uint32_t{1} << rx) | (uint32_t{1} << ry);
            write_u32(out, cur, 0xe92d4000U | mask);                        // push {rx, ry, lr}
            write_u32(out, cur + 4U, 0xe59f0008U | (uint32_t{rx} << 12U));  // ldr rx, [pc, #8]
            write_u32(out, cur + 8U, rewritten);
            write_u32(out, cur + 12U, 0xe58d0008U | (uint32_t{ry} << 12U));  // str ry, [sp, #8]
            write_u32(out, cur + 16U, 0xe8bd8000U | mask);                   // pop {rx, ry, pc}
            write_u32(out, cur + 20U, target);
          } else {
            write_u32(out, cur, 0xe52d0004U | (uint32_t{rx} << 12U));       // push {rx}
            write_u32(out, cur + 4U, 0xe59f0008U | (uint32_t{rx} << 12U));  // ldr rx, [pc, #8]
            write_u32(out, cur + 8U, rewritten);
            write_u32(out, cur + 12U, 0xe49d0004U | (uint32_t{rx} << 12U));  // pop {rx}
            write_u32(out, cur + 16U, 0xea000000U);                          // b #0
            write_u32(out, cur + 20U, target);
          }
          break;
        }
        default:
          return Error::Unsupported;
      }
      continue;
    }

    size_t cur = off;
    const bool direct_short =
        (k == Kind::Copy) || (k == Kind::ThumbItGroup) ||
        (k == Kind::ThumbBranch16Cond && len <= 4U) || (k == Kind::ThumbBranch16 && len <= 4U) ||
        (k == Kind::ThumbCbz && len == 2U) || (k == Kind::ThumbBranch32Cond && len == 4U) ||
        (k == Kind::ThumbBranch32 && len == 4U) || (k == Kind::ThumbBl32 && len == 4U) ||
        (k == Kind::ThumbBlx32 && len == 4U);
    if (!direct_short && (at & 2U) != 0U) {
      write_u16(out, cur, 0xbf00U);
      cur += 2U;
    }

    const uint8_t single_cond = insn.kind == Kind::ThumbItSingle ? insn.it_cond : 0xeU;
    const bool need_guard = insn.kind == Kind::ThumbItSingle && single_cond != 0xeU;

    switch (k) {
      case Kind::Copy:
        if (insn.width == 2U)
          write_u16(out, cur, static_cast<uint16_t>(insn.raw));
        else
          write_t32(out, cur, static_cast<uint16_t>(insn.raw), static_cast<uint16_t>(insn.raw_hi));
        break;
      case Kind::ThumbItGroup:
        memcpy(out + cur, insn.it_bytes, insn.it_bytes_len);
        break;
      case Kind::ThumbBranch16Cond:
      case Kind::ThumbBranch32Cond: {
        const uint8_t cond = k == Kind::ThumbBranch16Cond
                                 ? static_cast<uint8_t>((insn.raw >> 8U) & 0xfU)
                                 : static_cast<uint8_t>((insn.raw >> 6U) & 0xfU);
        if (len == 2U) {
          const uint32_t imm = (target & ~uint32_t{1}) - (at + 4U);
          write_u16(
              out, cur,
              static_cast<uint16_t>(0xd000U | (uint32_t{cond} << 8U) | ((imm >> 1U) & 0xffU)));
        } else if (len == 4U) {
          uint16_t hw1 = 0, hw2 = 0;
          if (!detail::encode_t32_b_t3(at, target & ~uint32_t{1}, cond, &hw1, &hw2))
            return Error::Unreachable;
          write_t32(out, cur, hw1, hw2);
        } else {
          const uint8_t inv = cond ^ 1U;
          write_u16(out, cur, static_cast<uint16_t>(0xd004U | (uint32_t{inv} << 8U)));
          write_u16(out, cur + 2U, 0xbf00U);
          write_t32(out, cur + 4U, 0xf8dfU, 0xf000U);
          write_u32(out, cur + 8U, target);
        }
        break;
      }
      case Kind::ThumbBranch16:
      case Kind::ThumbBranch32: {
        if (len == 2U) {
          const uint32_t imm = (target & ~uint32_t{1}) - (at + 4U);
          write_u16(out, cur, static_cast<uint16_t>(0xe000U | ((imm >> 1U) & 0x7ffU)));
        } else if (len == 4U) {
          uint16_t hw1 = 0, hw2 = 0;
          if (!detail::encode_t32_b_t4(at, target & ~uint32_t{1}, &hw1, &hw2))
            return Error::Unreachable;
          write_t32(out, cur, hw1, hw2);
        } else if (need_guard) {
          write_u16(out, cur, static_cast<uint16_t>(0xd004U | (uint32_t{single_cond ^ 1U} << 8U)));
          write_u16(out, cur + 2U, 0xbf00U);
          write_t32(out, cur + 4U, 0xf8dfU, 0xf000U);
          write_u32(out, cur + 8U, target);
        } else {
          write_t32(out, cur, 0xf8dfU, 0xf000U);
          write_u32(out, cur + 4U, target);
        }
        break;
      }
      case Kind::ThumbCbz: {
        if (len == 2U) {
          const uint32_t imm = (target & ~uint32_t{1}) - (at + 4U);
          const uint16_t i_bit = static_cast<uint16_t>(((imm >> 6U) & 1U) << 9U);
          const uint16_t imm5 = static_cast<uint16_t>(((imm >> 1U) & 0x1fU) << 3U);
          write_u16(out, cur, static_cast<uint16_t>((insn.raw & 0xfd07U) | i_bit | imm5));
        } else {
          write_u16(out, cur, static_cast<uint16_t>(((insn.raw & 0xfd07U) ^ 0x0800U) | (4U << 3U)));
          write_u16(out, cur + 2U, 0xbf00U);
          write_t32(out, cur + 4U, 0xf8dfU, 0xf000U);
          write_u32(out, cur + 8U, target);
        }
        break;
      }
      case Kind::ThumbBxPc:
        write_t32(out, cur, 0xf8dfU, 0xf000U);
        write_u32(out, cur + 4U, target);
        break;
      case Kind::ThumbBl32:
      case Kind::ThumbBlx32: {
        if (len == 4U) {
          uint16_t hw1 = 0, hw2 = 0;
          const bool ok = k == Kind::ThumbBl32
                              ? detail::encode_t32_bl_t1(at, target & ~uint32_t{1}, &hw1, &hw2)
                              : detail::encode_t32_blx_t2(at, target & ~uint32_t{1}, &hw1, &hw2);
          if (!ok) return Error::Unreachable;
          write_t32(out, cur, hw1, hw2);
        } else {
          write_t32(out, cur, 0xf20fU, 0x0e09U);  // addw lr, pc, #9
          write_t32(out, cur + 4U, 0xf8dfU, 0xf000U);
          write_u32(out, cur + 8U, target);
        }
        break;
      }
      case Kind::ThumbAdr16:
      case Kind::ThumbAdr32:
      case Kind::ThumbMovPc16: {
        const uint8_t rd =
            k == Kind::ThumbAdr16
                ? static_cast<uint8_t>((insn.raw >> 8U) & 7U)
                : (k == Kind::ThumbAdr32
                       ? static_cast<uint8_t>((insn.raw_hi >> 8U) & 0xfU)
                       : static_cast<uint8_t>((insn.raw & 7U) | ((insn.raw >> 4U) & 8U)));
        if (rd == 15U) {
          if (need_guard) {
            write_u16(out, cur,
                      static_cast<uint16_t>(0xd004U | (uint32_t{single_cond ^ 1U} << 8U)));
            write_u16(out, cur + 2U, 0xbf00U);
            cur += 4U;
          }
          write_t32(out, cur, 0xf8dfU, 0xf000U);
          write_u32(out, cur + 4U, target);
          break;
        }
        if (need_guard) {
          write_u16(out, cur, static_cast<uint16_t>(0xd006U | (uint32_t{single_cond ^ 1U} << 8U)));
          write_u16(out, cur + 2U, 0xbf00U);
          cur += 4U;
        }
        write_t32(out, cur, 0xf8dfU, static_cast<uint16_t>((uint32_t{rd} << 12U) | 4U));
        write_u16(out, cur + 4U, 0xe002U);
        write_u16(out, cur + 6U, 0xbf00U);
        write_u32(out, cur + 8U, target);
        break;
      }
      case Kind::ThumbLdrLit16:
      case Kind::ThumbLiteral32: {
        const bool is_ldrd = k == Kind::ThumbLiteral32 && (insn.raw & 0xff7fU) == 0xe95fU;
        const uint8_t rt = k == Kind::ThumbLdrLit16
                               ? static_cast<uint8_t>((insn.raw >> 8U) & 7U)
                               : static_cast<uint8_t>((insn.raw_hi >> 12U) & 0xfU);
        if (rt == 15U) {
          if (need_guard) {
            write_u16(out, cur,
                      static_cast<uint16_t>(0xd00cU | (uint32_t{single_cond ^ 1U} << 8U)));
            write_u16(out, cur + 2U, 0xbf00U);
            cur += 4U;
          }
          write_u16(out, cur, 0xb403U);       // push {r0, r1}
          write_u16(out, cur + 2U, 0xbf00U);  // nop
          write_t32(out, cur + 4U, 0xf8dfU, 0x0004U);
          write_u16(out, cur + 8U, 0xe002U);
          write_u16(out, cur + 10U, 0xbf00U);
          write_u32(out, cur + 12U, target);
          write_t32(out, cur + 16U, 0xf8d0U, 0x0000U);  // ldr.w r0, [r0]
          write_u16(out, cur + 20U, 0x9001U);           // str r0, [sp, #4]
          write_u16(out, cur + 22U, 0xbd01U);           // pop {r0, pc}
          break;
        }
        if (is_ldrd) {
          const uint8_t rt2 = static_cast<uint8_t>((insn.raw_hi >> 8U) & 0xfU);
          uint8_t rx = 0xffU;
          uint8_t ry = 0xffU;
          for (uint8_t cand = 0U; cand < 4U; ++cand) {
            if (cand == rt || cand == rt2) continue;
            if (rx == 0xffU)
              rx = cand;
            else if (ry == 0xffU) {
              ry = cand;
              break;
            }
          }
          const uint16_t save_mask =
              static_cast<uint16_t>((uint32_t{1U} << rx) | (uint32_t{1U} << ry));
          if (need_guard) {
            write_u16(out, cur,
                      static_cast<uint16_t>(0xd00cU | (uint32_t{single_cond ^ 1U} << 8U)));
            write_u16(out, cur + 2U, 0xbf00U);
            cur += 4U;
          }
          write_u16(out, cur, static_cast<uint16_t>(0xb400U | save_mask));  // push {rx, ry}
          write_u16(out, cur + 2U, 0xbf00U);
          write_t32(out, cur + 4U, 0xf8dfU, static_cast<uint16_t>((uint32_t{rx} << 12U) | 4U));
          write_u16(out, cur + 8U, 0xe002U);
          write_u16(out, cur + 10U, 0xbf00U);
          write_u32(out, cur + 12U, target);
          const uint32_t ldrd = t32_make_uncond_ldr(static_cast<uint16_t>(insn.raw),
                                                    static_cast<uint16_t>(insn.raw_hi), rt, rx);
          write_t32(out, cur + 16U, static_cast<uint16_t>(ldrd >> 16U),
                    static_cast<uint16_t>(ldrd & 0xffffU));
          write_u16(out, cur + 20U, static_cast<uint16_t>(0xbc00U | save_mask));  // pop {rx, ry}
          write_u16(out, cur + 22U, 0xbf00U);
          break;
        }
        if (need_guard) {
          write_u16(out, cur, static_cast<uint16_t>(0xd008U | (uint32_t{single_cond ^ 1U} << 8U)));
          write_u16(out, cur + 2U, 0xbf00U);
          cur += 4U;
        }
        write_t32(out, cur, 0xf8dfU, static_cast<uint16_t>((uint32_t{rt} << 12U) | 4U));
        write_u16(out, cur + 4U, 0xe002U);
        write_u16(out, cur + 6U, 0xbf00U);
        write_u32(out, cur + 8U, target);
        if (k == Kind::ThumbLdrLit16) {
          write_u16(out, cur + 12U, static_cast<uint16_t>(0x6800U | (uint32_t{rt} << 3U) | rt));
          write_u16(out, cur + 14U, 0xbf00U);
        } else {
          const uint32_t ldr = t32_make_uncond_ldr(static_cast<uint16_t>(insn.raw),
                                                   static_cast<uint16_t>(insn.raw_hi), rt, rt);
          write_t32(out, cur + 12U, static_cast<uint16_t>(ldr >> 16U),
                    static_cast<uint16_t>(ldr & 0xffffU));
        }
        break;
      }
      case Kind::ThumbAddPc16: {
        const uint8_t rd = static_cast<uint8_t>((insn.raw & 7U) | ((insn.raw >> 4U) & 8U));
        const uint8_t rx = rd == 0U ? 1U : 0U;
        write_u16(out, cur, static_cast<uint16_t>(0xb400U | (1U << rx)));
        write_u16(out, cur + 2U, 0xbf00U);
        write_t32(out, cur + 4U, 0xf8dfU, static_cast<uint16_t>((uint32_t{rx} << 12U) | 8U));
        write_u16(
            out, cur + 8U,
            static_cast<uint16_t>(0x4400U | ((rd & 8U) << 4U) | (uint32_t{rx} << 3U) | (rd & 7U)));
        write_u16(out, cur + 10U, static_cast<uint16_t>(0xbc00U | (1U << rx)));
        write_u16(out, cur + 12U, 0xe002U);
        write_u16(out, cur + 14U, 0xbf00U);
        write_u32(out, cur + 16U, target);
        break;
      }
      case Kind::ThumbPldPliLit32:
      case Kind::ThumbVldrLit32: {
        write_u16(out, cur, 0xb401U);       // push {r0}
        write_u16(out, cur + 2U, 0xbf00U);  // nop
        write_t32(out, cur + 4U, 0xf8dfU, 0x0004U);
        write_u16(out, cur + 8U, 0xe002U);
        write_u16(out, cur + 10U, 0xbf00U);
        write_u32(out, cur + 12U, target);
        if (k == Kind::ThumbPldPliLit32) {
          write_t32(out, cur + 16U, static_cast<uint16_t>((insn.raw & 0xfff0U) | 0x0080U), 0xf000U);
        } else {
          write_t32(out, cur + 16U, static_cast<uint16_t>((insn.raw & 0xff70U) | 0x0080U),
                    static_cast<uint16_t>(insn.raw_hi & 0xff00U));
        }
        write_u16(out, cur + 20U, 0xbc01U);  // pop {r0}
        break;
      }
      case Kind::ThumbTb32: {
        const uint16_t hw1 = static_cast<uint16_t>(insn.raw);
        const uint16_t hw2 = static_cast<uint16_t>(insn.raw_hi);
        uint8_t rx = 0, ry = 0;
        if (!tb32_pick_scratches(hw1, hw2, &rx, &ry)) return Error::Unsupported;
        const uint8_t rn = hw1 & 0xfU;
        const uint8_t rm = hw2 & 0xfU;
        const uint8_t h_bit = (hw2 >> 4U) & 1U;
        const uint8_t base = rn == 15U ? rx : rn;
        const uint16_t mask = static_cast<uint16_t>((1U << rx) | (1U << ry));
        write_u16(out, cur, static_cast<uint16_t>(0xb500U | mask));
        write_u16(out, cur + 2U, 0xbf00U);
        write_t32(out, cur + 4U, 0xf8dfU, static_cast<uint16_t>((uint32_t{rx} << 12U) | 20U));
        write_t32(out, cur + 8U, static_cast<uint16_t>(0xeb00U | base),
                  static_cast<uint16_t>((uint32_t{ry} << 8U) | (uint32_t{h_bit} << 6U) | rm));
        write_u16(
            out, cur + 12U,
            static_cast<uint16_t>((h_bit != 0U ? 0x8800U : 0x7800U) | (uint32_t{ry} << 3U) | ry));
        write_u16(out, cur + 14U, 0xbf00U);
        write_t32(out, cur + 16U, static_cast<uint16_t>(0xeb00U | rx),
                  static_cast<uint16_t>((uint32_t{rx} << 8U) | 0x0040U | ry));
        write_t32(out, cur + 20U, static_cast<uint16_t>(0xf040U | rx),
                  static_cast<uint16_t>((uint32_t{rx} << 8U) | 0x0001U));
        write_u16(out, cur + 24U, static_cast<uint16_t>(0x9002U | (uint32_t{rx} << 8U)));
        write_u16(out, cur + 26U, static_cast<uint16_t>(0xbd00U | mask));
        write_u32(out, cur + 28U, target);
        break;
      }
      default:
        return Error::Unsupported;
    }
  }

  if (plan.needs_continuation) {
    const size_t tail_off = plan.offsets[plan.count - 1U] + plan.lengths[plan.count - 1U];
    const uint32_t tail_at = dst + static_cast<uint32_t>(tail_off);
    const uint32_t resume = src + plan.copied_size;
    if (!plan.thumb) {
      uint32_t enc = 0;
      if (detail::encode_a32_branch(tail_at, resume, 0xeU, false, &enc)) {
        write_u32(out, tail_off, enc);
      } else {
        write_u32(out, tail_off, 0xe51ff004U);
        write_u32(out, tail_off + 4U, resume);
      }
    } else {
      uint16_t hw1 = 0, hw2 = 0;
      if (detail::encode_t32_b_t4(tail_at, resume, &hw1, &hw2)) {
        write_t32(out, tail_off, hw1, hw2);
      } else {
        size_t cur = tail_off;
        if ((tail_at & 2U) != 0U) {
          write_u16(out, cur, 0xbf00U);
          cur += 2U;
        }
        write_t32(out, cur, 0xf8dfU, 0xf000U);
        write_u32(out, cur + 4U, resume | 1U);
      }
    }
  }
  return Error::None;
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

int32_t sign_extend32(uint32_t value, unsigned bits) {
  const uint32_t sign = uint32_t{1} << (bits - 1U);
  const uint32_t masked = value & ((uint32_t{1} << bits) - 1U);
  const uint32_t ext = (masked ^ sign) - sign;
  return (ext & 0x80000000U) != 0 ? -static_cast<int32_t>((~ext) + 1U) : static_cast<int32_t>(ext);
}

uint32_t align4_pc(uint32_t insn_addr, uint32_t bias) { return (insn_addr + bias) & ~uint32_t{3}; }

bool overlaps(uint32_t a, size_t a_size, uint32_t b, size_t b_size) {
  return a_size != 0 && b_size != 0 && a <= UINT32_MAX - a_size && b <= UINT32_MAX - b_size &&
         a < b + b_size && b < a + a_size;
}

uint32_t arm_expand_imm(uint32_t imm12) {
  const uint32_t imm = imm12 & 0xffU;
  const unsigned rot = ((imm12 >> 8U) & 0xfU) * 2U;
  return rot == 0 ? imm : ((imm >> rot) | (imm << (32U - rot)));
}

bool a32_b_reachable(uint32_t from, uint32_t to) {
  if (from > 0xfffffff7U || ((from | to) & 3U) != 0) return false;
  const uint32_t pc = from + 8U;
  return to >= pc ? (to - pc <= 33554428U) : (pc - to <= 33554432U);
}

bool t32_b_reachable(uint32_t from, uint32_t to_untagged) {
  if (from > 0xfffffffbU || ((from | to_untagged) & 1U) != 0) return false;
  const uint32_t pc = from + 4U;
  return to_untagged >= pc ? (to_untagged - pc <= 16777214U) : (pc - to_untagged <= 16777216U);
}

bool t32_blx_reachable(uint32_t from, uint32_t to_untagged) {
  if (from > 0xfffffffbU || (from & 1U) != 0 || (to_untagged & 3U) != 0) return false;
  const uint32_t pc = align4_pc(from, 4U);
  return to_untagged >= pc ? (to_untagged - pc <= 16777212U) : (pc - to_untagged <= 16777216U);
}

bool t32_b_cond_reachable(uint32_t from, uint32_t to_untagged) {
  if (from > 0xfffffffbU || ((from | to_untagged) & 1U) != 0) return false;
  const uint32_t pc = from + 4U;
  return to_untagged >= pc ? (to_untagged - pc <= 1048574U) : (pc - to_untagged <= 1048576U);
}

bool t16_b_cond_reachable(uint32_t from, uint32_t to_untagged) {
  if (from > 0xfffffffbU || ((from | to_untagged) & 1U) != 0) return false;
  const uint32_t pc = from + 4U;
  return to_untagged >= pc ? (to_untagged - pc <= 254U) : (pc - to_untagged <= 256U);
}

bool t16_b_reachable(uint32_t from, uint32_t to_untagged) {
  if (from > 0xfffffffbU || ((from | to_untagged) & 1U) != 0) return false;
  const uint32_t pc = from + 4U;
  return to_untagged >= pc ? (to_untagged - pc <= 2046U) : (pc - to_untagged <= 2048U);
}

bool t16_cbz_reachable(uint32_t from, uint32_t to_untagged) {
  if (from > 0xfffffffbU || ((from | to_untagged) & 1U) != 0) return false;
  const uint32_t pc = from + 4U;
  return to_untagged >= pc && (to_untagged - pc <= 126U);
}

bool thumb_is_32bit(uint16_t instruction) {
  const uint16_t prefix = instruction >> 11U;
  return prefix == 0x1dU || prefix == 0x1eU || prefix == 0x1fU;
}

bool thumb_is_it(uint16_t hw) { return (hw & 0xff00U) == 0xbf00U && (hw & 0xfU) != 0U; }

unsigned thumb_it_count(uint16_t hw) {
  const unsigned mask = hw & 0xfU;
  if ((mask & 1U) != 0U) return 4U;
  if ((mask & 2U) != 0U) return 3U;
  if ((mask & 4U) != 0U) return 2U;
  return 1U;
}

bool thumb_inside_it_buf(const uint8_t* before_bytes, size_t before_len) {
  if (before_bytes == nullptr || (before_len & 1U) != 0U) return false;
  if (before_len == 0U) return false;
  const size_t max_back = before_len < 18U ? before_len : 18U;
  for (size_t back = 2U; back <= max_back; back += 2U) {
    uint16_t hw = 0;
    memcpy(&hw, before_bytes + (before_len - back), sizeof(hw));
    if (!thumb_is_it(hw) || (hw & 0x00f0U) == 0x00f0U) continue;
    size_t prefix_run = 0;
    const size_t avail_before = before_len - back;
    for (size_t off = 2U; off <= avail_before && prefix_run < 32U; off += 2U) {
      uint16_t prev = 0;
      memcpy(&prev, before_bytes + (before_len - back - off), sizeof(prev));
      if (!thumb_is_32bit(prev)) break;
      ++prefix_run;
    }
    if ((prefix_run & 1U) != 0U) continue;
    const unsigned count = thumb_it_count(hw);
    size_t cursor = 2U;
    bool valid = true;
    for (unsigned i = 0; i < count; ++i) {
      if (back <= cursor) return true;
      uint16_t next_hw = 0;
      memcpy(&next_hw, before_bytes + (before_len - back + cursor), sizeof(next_hw));
      cursor += thumb_is_32bit(next_hw) ? 4U : 2U;
      if (cursor > 18U) {
        valid = false;
        break;
      }
    }
    if (valid && cursor > back) return true;
  }
  return false;
}

bool thumb_inside_it_forward(const uint8_t* func_bytes, size_t offset_from_start) {
  if (func_bytes == nullptr || (offset_from_start & 1U) != 0U) return false;
  size_t cursor = 0U;
  unsigned it_rem = 0U;
  while (cursor < offset_from_start) {
    uint16_t hw = 0U;
    memcpy(&hw, func_bytes + cursor, sizeof(hw));
    if (it_rem == 0U && thumb_is_it(hw) && (hw & 0x00f0U) != 0x00f0U) {
      it_rem = thumb_it_count(hw);
      cursor += 2U;
      continue;
    }
    const size_t width = thumb_is_32bit(hw) ? 4U : 2U;
    if (cursor + width > offset_from_start) {
      return true;
    }
    cursor += width;
    if (it_rem != 0U) --it_rem;
  }
  return it_rem != 0U;
}

bool thumb_inside_it(uintptr_t address, size_t page_size, bool prev_page_readable) {
  if (page_size == 0 || (address & 1U) != 0) return true;
  const size_t page_offset = static_cast<size_t>(address % page_size);
  const size_t max_back = prev_page_readable ? (address < 84U ? static_cast<size_t>(address) : 84U)
                                             : (page_offset < 84U ? page_offset : 84U);
  const size_t pre_len = max_back & ~size_t{1U};
  if (pre_len == 0U) return false;
  return thumb_inside_it_buf(reinterpret_cast<const uint8_t*>(address - pre_len), pre_len);
}

namespace detail {

bool encode_t32_b_t4(uint32_t from, uint32_t to_untagged, uint16_t* hw1, uint16_t* hw2) {
  if (!t32_b_reachable(from, to_untagged)) return false;
  const uint32_t imm = to_untagged - (from + 4U);
  const uint32_t s = (imm >> 24U) & 1U;
  const uint32_t i1 = (imm >> 23U) & 1U;
  const uint32_t i2 = (imm >> 22U) & 1U;
  const uint32_t j1 = ((~i1) & 1U) ^ s;
  const uint32_t j2 = ((~i2) & 1U) ^ s;
  *hw1 = static_cast<uint16_t>(0xf000U | (s << 10U) | ((imm >> 12U) & 0x3ffU));
  *hw2 = static_cast<uint16_t>(0x9000U | (j1 << 13U) | (j2 << 11U) | ((imm >> 1U) & 0x7ffU));
  return true;
}

bool encode_t32_bl_t1(uint32_t from, uint32_t to_untagged, uint16_t* hw1, uint16_t* hw2) {
  if (!encode_t32_b_t4(from, to_untagged, hw1, hw2)) return false;
  *hw2 |= 0x4000U;
  return true;
}

bool encode_t32_blx_t2(uint32_t from, uint32_t to_untagged, uint16_t* hw1, uint16_t* hw2) {
  if (!t32_blx_reachable(from, to_untagged)) return false;
  const uint32_t imm = to_untagged - align4_pc(from, 4U);
  const uint32_t s = (imm >> 24U) & 1U;
  const uint32_t i1 = (imm >> 23U) & 1U;
  const uint32_t i2 = (imm >> 22U) & 1U;
  const uint32_t j1 = ((~i1) & 1U) ^ s;
  const uint32_t j2 = ((~i2) & 1U) ^ s;
  *hw1 = static_cast<uint16_t>(0xf000U | (s << 10U) | ((imm >> 12U) & 0x3ffU));
  *hw2 = static_cast<uint16_t>(0xc000U | (j1 << 13U) | (j2 << 11U) | ((imm >> 1U) & 0x7feU));
  return true;
}

bool encode_t32_b_t3(uint32_t from, uint32_t to_untagged, uint8_t cond, uint16_t* hw1,
                     uint16_t* hw2) {
  if (cond >= 14U || !t32_b_cond_reachable(from, to_untagged)) return false;
  const uint32_t imm = to_untagged - (from + 4U);
  const uint32_t s = (imm >> 20U) & 1U;
  const uint32_t j2 = (imm >> 19U) & 1U;
  const uint32_t j1 = (imm >> 18U) & 1U;
  *hw1 =
      static_cast<uint16_t>(0xf000U | (s << 10U) | (uint32_t{cond} << 6U) | ((imm >> 12U) & 0x3fU));
  *hw2 = static_cast<uint16_t>(0x8000U | (j1 << 13U) | (j2 << 11U) | ((imm >> 1U) & 0x7ffU));
  return true;
}

bool encode_a32_branch(uint32_t from, uint32_t to, uint8_t cond, bool link, uint32_t* out) {
  if (cond == 15U || !a32_b_reachable(from, to)) return false;
  const uint32_t imm = (to - (from + 8U)) >> 2U;
  *out = (uint32_t{cond} << 28U) | (link ? 0x0b000000U : 0x0a000000U) | (imm & 0x00ffffffU);
  return true;
}

bool encode_a32_blx(uint32_t from, uint32_t to_untagged, uint32_t* out) {
  if (((from & 3U) != 0) || ((to_untagged & 1U) != 0)) return false;
  if (from > 0xfffffff7U) return false;
  const uint32_t pc = from + 8U;
  const bool in_range =
      to_untagged >= pc ? (to_untagged - pc <= 33554430U) : (pc - to_untagged <= 33554432U);
  if (!in_range) return false;
  const uint32_t imm = to_untagged - pc;
  const uint32_t h = (imm >> 1U) & 1U;
  *out = 0xfa000000U | (h << 24U) | ((imm >> 2U) & 0x00ffffffU);
  return true;
}

Error decode_a32(uint32_t w, uint32_t addr, Instruction* out) {
  *out = Instruction{};
  out->width = 4U;
  out->raw = w;
  const uint32_t cond = w >> 28U;
  const uint32_t pc = addr + 8U;

  if (cond == 0xfU) {
    if ((w & 0xfe000000U) == 0xfa000000U) {
      out->kind = Kind::ArmBlxImm;
      const int32_t delta =
          sign_extend32(((w & 0x00ffffffU) << 2U) | (((w >> 24U) & 1U) << 1U), 26U);
      out->target = static_cast<uint32_t>(pc + static_cast<uint32_t>(delta)) | 1U;
      return Error::None;
    }
    if (!a32_is_unsupported_sys(w)) {
      out->kind = Kind::Copy;
      return Error::None;
    }
    return Error::Unsupported;
  }

  if (a32_is_exclusive(w)) return Error::Unsupported;

  if ((w & 0x0ffffff0U) == 0x0320f000U && (w & 0xfU) <= 4U) {
    out->kind = Kind::Copy;
    return Error::None;
  }

  if ((w & 0x0e000000U) == 0x0a000000U) {
    const bool link = (w & 0x01000000U) != 0U;
    out->kind = link ? Kind::ArmCall : Kind::ArmBranch;
    out->is_terminal = !link && cond == 0xeU;
    const int32_t delta = sign_extend32((w & 0x00ffffffU) << 2U, 26U);
    out->target = pc + static_cast<uint32_t>(delta);
    return Error::None;
  }

  if ((w & 0x0ffffff0U) == 0x012fff10U || (w & 0x0ffffff0U) == 0x012fff30U) {
    const unsigned rm = w & 0xfU;
    const bool link = (w & 0x20U) != 0U;
    if (rm == 15U) {
      if (link) return Error::Unsupported;
      out->kind = Kind::ArmBxPc;
      out->target = pc;
      out->is_terminal = cond == 0xeU;
      return Error::None;
    }
    out->kind = Kind::Copy;
    out->is_terminal = !link && cond == 0xeU;
    return Error::None;
  }

  if ((w & 0x0fff0000U) == 0x028f0000U || (w & 0x0fff0000U) == 0x024f0000U) {
    const unsigned rd = (w >> 12U) & 0xfU;
    if ((w & 0x00100000U) != 0U || rd == 15U) return Error::Unsupported;
    const uint32_t imm = arm_expand_imm(w & 0xfffU);
    const bool add = (w & 0x00800000U) != 0U;
    out->kind = Kind::ArmAdr;
    out->target = add ? (pc + imm) : (pc - imm);
    return Error::None;
  }

  if ((w & 0x0f3f0000U) == 0x051f0000U) {
    const bool byte = (w & 0x00400000U) != 0U;
    const bool add = (w & 0x00800000U) != 0U;
    const bool writeback = (w & 0x00200000U) != 0U;
    const unsigned rt = (w >> 12U) & 0xfU;
    if (writeback || rt == 13U || (byte && rt == 15U)) return Error::Unsupported;
    const uint32_t imm = w & 0xfffU;
    out->kind = Kind::ArmLiteral;
    out->target = add ? (pc + imm) : (pc - imm);
    out->access_width = byte ? 1U : 4U;
    out->is_terminal = !byte && rt == 15U && cond == 0xeU;
    return Error::None;
  }

  if ((w & 0x0f6f0090U) == 0x014f0090U) {
    const unsigned op2 = (w >> 5U) & 3U;
    const bool l_bit = (w & 0x00100000U) != 0U;
    const unsigned rt = (w >> 12U) & 0xfU;
    uint8_t width = 0;
    if (!l_bit && op2 == 2U && (rt & 1U) == 0U && rt < 12U)
      width = 8U;
    else if (l_bit && (op2 == 1U || op2 == 3U) && rt != 13U && rt != 15U)
      width = 2U;
    else if (l_bit && op2 == 2U && rt != 13U && rt != 15U)
      width = 1U;
    else
      return Error::Unsupported;
    const bool add = (w & 0x00800000U) != 0U;
    const uint32_t imm = (((w >> 8U) & 0xfU) << 4U) | (w & 0xfU);
    out->kind = Kind::ArmLiteral;
    out->target = add ? (pc + imm) : (pc - imm);
    out->access_width = width;
    return Error::None;
  }

  if ((w & 0x0f3f0c00U) == 0x0d1f0800U) {
    const uint32_t cp = (w >> 8U) & 0xfU;
    if (cp < 9U || cp > 11U) return Error::Unsupported;
    const bool add = (w & 0x00800000U) != 0U;
    const uint32_t imm = (cp == 9U) ? ((w & 0xffU) << 1U) : ((w & 0xffU) << 2U);
    out->kind = Kind::ArmVldrLit;
    out->target = add ? (pc + imm) : (pc - imm);
    out->access_width = (cp == 11U) ? 8U : ((cp == 10U) ? 4U : 2U);
    return Error::None;
  }

  if ((w & 0x0fe00010U) == 0x00800000U ||  // ADD reg
      (w & 0x0fe00010U) == 0x00400000U ||  // SUB reg
      (w & 0x0fef0010U) == 0x01a00000U) {  // MOV reg
    const unsigned rn = (w >> 16U) & 0xfU;
    const unsigned rd = (w >> 12U) & 0xfU;
    const unsigned rm = w & 0xfU;
    const bool s_bit = (w & 0x00100000U) != 0U;
    const bool is_mov = (w & 0x0fe00000U) == 0x01a00000U;
    if ((!is_mov && (rn == 15U || rm == 15U)) || (is_mov && rm == 15U)) {
      if (s_bit && rd == 15U) return Error::Unsupported;
      if (rd == 13U || (!is_mov && rn == 13U) || rm == 13U) return Error::Unsupported;
      out->kind = Kind::ArmAluPc;
      out->target = pc;
      out->is_terminal = rd == 15U && cond == 0xeU;
      return Error::None;
    }
  }

  if (((w & 0x0f3f0010U) == 0x071f0000U) ||  // LDR/LDRB reg
      ((w & 0x0f6f0f90U) == 0x010f0090U)) {  // LDRD/LDRH/LDRSB/LDRSH reg
    const bool writeback = (w & 0x00200000U) != 0U;
    const unsigned rt = (w >> 12U) & 0xfU;
    const unsigned rm = w & 0xfU;
    if (writeback || rt == 13U || rm == 13U || rm == 15U) return Error::Unsupported;
    const bool is_extra = (w & 0x0e000000U) == 0U;
    if (is_extra) {
      const unsigned op2 = (w >> 5U) & 3U;
      const bool l_bit = (w & 0x00100000U) != 0U;
      const bool valid_ldrd = !l_bit && op2 == 2U && (rt & 1U) == 0U && rt < 12U;
      const bool valid_half = l_bit && op2 >= 1U && rt != 15U;
      if (!valid_ldrd && !valid_half) return Error::Unsupported;
    } else if ((w & 0x00400000U) != 0U && rt == 15U) {
      return Error::Unsupported;
    }
    out->kind = Kind::ArmLdrRegPc;
    out->target = pc;
    out->is_terminal = !is_extra && (w & 0x00400000U) == 0U && rt == 15U && cond == 0xeU;
    return Error::None;
  }

  if (a32_is_unsupported_sys(w)) return Error::Unsupported;
  const unsigned group = w & 0x0e000000U;
  if (group == 0x08000000U) {
    if ((w & 0x000f0000U) == 0x000f0000U) return Error::Unsupported;
    if ((w & 0x00108000U) == 0x00108000U) {
      out->is_terminal = cond == 0xeU;
    } else if ((w & 0x00008000U) != 0U) {
      return Error::Unsupported;
    }
    out->kind = Kind::Copy;
    return Error::None;
  }
  if (group == 0x0c000000U || group == 0x0e000000U) {
    if ((w & 0x0f000000U) == 0x0f000000U) {
      out->kind = Kind::Copy;
      return Error::None;
    }
    if ((w & 0x0f000e00U) == 0x0e000a00U ||
        ((w & 0x0e000e00U) == 0x0c000a00U && ((w >> 16U) & 0xfU) != 15U)) {
      out->kind = Kind::Copy;
      return Error::None;
    }
    return Error::Unsupported;
  }
  if (group <= 0x06000000U) {
    const unsigned rn = (w >> 16U) & 0xfU;
    const unsigned rd = (w >> 12U) & 0xfU;
    // Non-PC A32 encodings that place fixed 0xf bits or immediates in Rn/Rd/Rm slots.
    if ((w & 0x0fff0ff0U) == 0x016f0f10U) {  // CLZ
      if (rd == 15U || (w & 0xfU) == 15U) return Error::Unsupported;
      out->kind = Kind::Copy;
      return Error::None;
    }
    if ((w & 0x0fe00070U) == 0x07c00010U) {  // BFI / BFC
      if (rd == 15U) return Error::Unsupported;
      out->kind = Kind::Copy;
      return Error::None;
    }
    if ((w & 0x0fa00070U) == 0x07a00050U) {  // SBFX / UBFX
      if (rd == 15U || (w & 0xfU) == 15U) return Error::Unsupported;
      out->kind = Kind::Copy;
      return Error::None;
    }
    if ((w & 0x0ff0f0d0U) == 0x0750f010U ||  // SMMUL / SMMULR
        (w & 0x0ff0f090U) == 0x0700f010U ||  // SMUAD{X} / SMUSD{X}
        (w & 0x0ff0f0f0U) == 0x0780f010U) {  // USAD8
      if (rn == 15U || ((w >> 8U) & 0xfU) == 15U || (w & 0xfU) == 15U) return Error::Unsupported;
      out->kind = Kind::Copy;
      return Error::None;
    }
    if ((w & 0x0fb00000U) == 0x03000000U) {  // MOVW / MOVT
      if (rd == 15U) return Error::Unsupported;
      out->kind = Kind::Copy;
      return Error::None;
    }
    if (((w & 0x0f8f00f0U) == 0x068f0070U && ((w >> 20U) & 3U) != 1U) ||  // SXT*/UXT*
        (w & 0x0fbf0f70U) == 0x06bf0f30U) {                               // REV/REV16/RBIT/REVSH
      if (rd == 15U || (w & 0xfU) == 15U) return Error::Unsupported;
      out->kind = Kind::Copy;
      return Error::None;
    }
    if ((w & 0x0fd0f0f0U) == 0x0710f010U) {  // SDIV / UDIV
      if (rn == 15U || (w & 0xfU) == 15U || ((w >> 8U) & 0xfU) == 15U) return Error::Unsupported;
      out->kind = Kind::Copy;
      return Error::None;
    }
    if ((w & 0x0f900ff0U) == 0x01900c90U && (w & 0xfU) == 0xfU &&
        ((w >> 21U) & 3U) != 1U) {  // LDA / LDAB / LDAH
      if (rn == 15U || rd == 15U) return Error::Unsupported;
      out->kind = Kind::Copy;
      return Error::None;
    }
    if ((w & 0x0f90fff0U) == 0x0180fc90U && ((w >> 21U) & 3U) != 1U) {  // STL / STLB / STLH
      if (rn == 15U || (w & 0xfU) == 15U) return Error::Unsupported;
      out->kind = Kind::Copy;
      return Error::None;
    }
    if (rn == 15U || rd == 15U) return Error::Unsupported;
    if (group <= 0x02000000U) {
      if ((w & 0x02000000U) == 0U && (w & 0xfU) == 15U) return Error::Unsupported;
      if ((w & 0x02000010U) == 0x10U && ((w >> 8U) & 0xfU) == 15U) return Error::Unsupported;
    } else if ((w & 0x02000000U) != 0U && (w & 0xfU) == 15U) {
      return Error::Unsupported;
    }
    out->kind = Kind::Copy;
    return Error::None;
  }
  return Error::Unsupported;
}

Error decode_t16(uint16_t hw, uint32_t addr, Instruction* out) {
  *out = Instruction{};
  out->width = 2U;
  out->raw = hw;
  const uint32_t pc = addr + 4U;

  if ((hw & 0xff00U) == 0xbe00U ||  // BKPT
      (hw & 0xff00U) == 0xde00U ||  // UDF
      (hw & 0xffc0U) == 0xba80U ||  // HLT
      (hw & 0xffe0U) == 0xb660U ||  // CPS
      (hw & 0xfff7U) == 0xb650U ||  // SETEND
      thumb_is_it(hw)) {
    return Error::Unsupported;
  }

  if ((hw & 0xf000U) == 0xd000U) {
    const unsigned cond = (hw >> 8U) & 0xfU;
    if (cond == 0xeU || cond == 0xfU)
      return cond == 0xfU ? (out->kind = Kind::Copy, Error::None) : Error::Unsupported;
    out->kind = Kind::ThumbBranch16Cond;
    out->target = (pc + static_cast<uint32_t>(sign_extend32((hw & 0xffU) << 1U, 9U))) | 1U;
    return Error::None;
  }

  if ((hw & 0xf800U) == 0xe000U) {
    out->kind = Kind::ThumbBranch16;
    out->target = (pc + static_cast<uint32_t>(sign_extend32((hw & 0x7ffU) << 1U, 12U))) | 1U;
    out->is_terminal = true;
    return Error::None;
  }

  if ((hw & 0xf500U) == 0xb100U) {
    const uint32_t imm = (((hw >> 9U) & 1U) << 6U) | (((hw >> 3U) & 0x1fU) << 1U);
    out->kind = Kind::ThumbCbz;
    out->target = (pc + imm) | 1U;
    return Error::None;
  }

  if ((hw & 0xf800U) == 0xa000U) {
    out->kind = Kind::ThumbAdr16;
    out->target = align4_pc(addr, 4U) + ((hw & 0xffU) << 2U);
    return Error::None;
  }

  if ((hw & 0xf800U) == 0x4800U) {
    out->kind = Kind::ThumbLdrLit16;
    out->target = align4_pc(addr, 4U) + ((hw & 0xffU) << 2U);
    out->access_width = 4U;
    return Error::None;
  }

  if ((hw & 0xfc00U) == 0x4400U) {
    const unsigned op = (hw >> 8U) & 3U;
    const unsigned rm = (hw >> 3U) & 0xfU;
    const unsigned rd = (hw & 7U) | ((hw >> 4U) & 8U);
    if (op == 3U) {
      const bool link = (hw & 0x80U) != 0U;
      if (rm == 15U) {
        if (link) return Error::Unsupported;
        out->kind = Kind::ThumbBxPc;
        out->target = align4_pc(addr, 4U);
        out->is_terminal = true;
        return Error::None;
      }
      out->kind = Kind::Copy;
      out->is_terminal = !link;
      return Error::None;
    }
    if (op == 0U && (rm == 15U || rd == 15U)) {
      if (rm == 15U && rd != 13U && rd != 15U) {
        out->kind = Kind::ThumbAddPc16;
        out->target = pc;
        return Error::None;
      }
      return Error::Unsupported;
    }
    if (op == 1U && (rm == 15U || rd == 15U)) return Error::Unsupported;
    if (op == 2U && (rm == 15U || rd == 15U)) {
      if (rm == 15U && rd != 13U) {
        out->kind = Kind::ThumbMovPc16;
        out->target = pc | (rd == 15U ? 1U : 0U);
        out->is_terminal = rd == 15U;
        return Error::None;
      }
      return Error::Unsupported;
    }
    out->kind = Kind::Copy;
    return Error::None;
  }

  if ((hw & 0xff00U) == 0xbd00U) {
    out->kind = Kind::Copy;
    out->is_terminal = true;
    return Error::None;
  }

  out->kind = Kind::Copy;
  return Error::None;
}

Error decode_t32(uint16_t hw1, uint16_t hw2, uint32_t addr, Instruction* out) {
  *out = Instruction{};
  out->width = 4U;
  out->raw = hw1;
  out->raw_hi = hw2;
  const uint32_t insn = (uint32_t{hw1} << 16U) | hw2;
  const uint32_t pc = addr + 4U;

  if ((hw1 & 0xf800U) == 0xf000U) {
    if ((hw2 & 0x8000U) != 0U) {
      const uint32_t s = (hw1 >> 10U) & 1U;
      const uint32_t j1 = (hw2 >> 13U) & 1U;
      const uint32_t j2 = (hw2 >> 11U) & 1U;
      if ((hw2 & 0x5000U) == 0x0000U) {
        if ((hw1 & 0x0380U) == 0x0380U) {
          if (hw1 == 0xf3bfU && ((hw2 & 0xfff0U) == 0x8f20U ||   // CLREX
                                 (hw2 & 0xfff0U) == 0x8f40U ||   // DSB
                                 (hw2 & 0xfff0U) == 0x8f50U ||   // DMB
                                 (hw2 & 0xfff0U) == 0x8f60U)) {  // ISB
            out->kind = Kind::Copy;
            return Error::None;
          }
          if (hw1 == 0xf3afU && (hw2 & 0xff00U) == 0x8000U && (hw2 & 0xffU) <= 4U) {
            out->kind = Kind::Copy;
            return Error::None;
          }
          if (hw1 == 0xf3efU && (hw2 & 0xf000U) == 0x8000U) {  // MRS
            out->kind = Kind::Copy;
            return Error::None;
          }
          return Error::Unsupported;
        }
        const uint32_t raw = (s << 20U) | (j2 << 19U) | (j1 << 18U) | ((hw1 & 0x3fU) << 12U) |
                             ((hw2 & 0x7ffU) << 1U);
        out->kind = Kind::ThumbBranch32Cond;
        out->target = (pc + static_cast<uint32_t>(sign_extend32(raw, 21U))) | 1U;
        return Error::None;
      }
      const uint32_t i1 = (~(j1 ^ s)) & 1U;
      const uint32_t i2 = (~(j2 ^ s)) & 1U;
      const uint32_t raw =
          (s << 24U) | (i1 << 23U) | (i2 << 22U) | ((hw1 & 0x3ffU) << 12U) | ((hw2 & 0x7ffU) << 1U);
      const int32_t delta = sign_extend32(raw, 25U);
      if ((hw2 & 0xd000U) == 0x9000U) {
        out->kind = Kind::ThumbBranch32;
        out->target = (pc + static_cast<uint32_t>(delta)) | 1U;
        out->is_terminal = true;
        return Error::None;
      }
      if ((hw2 & 0xd000U) == 0xd000U) {
        out->kind = Kind::ThumbBl32;
        out->target = (pc + static_cast<uint32_t>(delta)) | 1U;
        return Error::None;
      }
      if ((hw2 & 0xd000U) == 0xc000U) {
        if ((hw2 & 1U) != 0U) return Error::Unsupported;
        out->kind = Kind::ThumbBlx32;
        out->target =
            align4_pc(addr, 4U) + static_cast<uint32_t>(sign_extend32(raw & ~uint32_t{2}, 25U));
        return Error::None;
      }
      return Error::Unsupported;
    }

    if ((insn & 0xfbff8000U) == 0xf2af0000U || (insn & 0xfbff8000U) == 0xf20f0000U) {
      const unsigned rd = (hw2 >> 8U) & 0xfU;
      if (rd == 13U || rd == 15U) return Error::Unsupported;
      const bool sub = (hw1 & 0x00a0U) == 0x00a0U;
      const uint32_t imm =
          (((hw1 >> 10U) & 1U) << 11U) | (((hw2 >> 12U) & 7U) << 8U) | (hw2 & 0xffU);
      out->kind = Kind::ThumbAdr32;
      out->target = sub ? (align4_pc(addr, 4U) - imm) : (align4_pc(addr, 4U) + imm);
      return Error::None;
    }

    const unsigned rn = hw1 & 0xfU;
    const unsigned rd = (hw2 >> 8U) & 0xfU;
    const bool plain_imm = (hw1 & 0x0200U) != 0U;
    if (!plain_imm) {
      const unsigned op = (hw1 >> 5U) & 0xfU;
      if (rn == 15U && op != 2U && op != 3U) return Error::Unsupported;
      if (rd == 15U && ((hw1 & 0x10U) == 0U || (op != 0U && op != 4U && op != 8U && op != 13U)))
        return Error::Unsupported;
    } else {
      const bool is_movwt = (hw1 & 0xfb70U) == 0xf240U;
      const bool is_bfc = (hw1 & 0xfbf0U) == 0xf360U && (hw2 & 0x8000U) == 0U;
      if (!is_movwt && !is_bfc && rn == 15U) return Error::Unsupported;
      if (rd == 15U) return Error::Unsupported;
    }
    out->kind = Kind::Copy;
    return Error::None;
  }

  if ((insn & 0xfff0fff0U) == 0xe8d0f000U || (insn & 0xfff0fff0U) == 0xe8d0f010U) {
    const unsigned rn = hw1 & 0xfU;
    const unsigned rm = hw2 & 0xfU;
    if (rn == 13U || rm == 13U || rm == 15U) return Error::Unsupported;
    out->kind = Kind::ThumbTb32;
    out->target = pc;
    if (rn == 15U) {
      out->access_width = (hw2 & 0x0010U) != 0U ? 2U : 1U;
    }
    out->is_terminal = true;
    return Error::None;
  }

  if ((hw1 & 0xffe0U) == 0xe8c0U && (hw2 & 0x0fcfU) == 0x0f8fU && ((hw2 >> 4U) & 3U) != 3U) {
    const unsigned rn = hw1 & 0xfU;
    const unsigned rt = (hw2 >> 12U) & 0xfU;
    if (rn == 15U || rt == 15U || rt == 13U) return Error::Unsupported;
    out->kind = Kind::Copy;
    return Error::None;
  }

  if ((hw1 & 0xffe0U) == 0xe840U || (hw1 & 0xffe0U) == 0xe8c0U) return Error::Unsupported;

  if ((hw1 & 0xff7fU) == 0xe95fU) {
    const unsigned rt = (hw2 >> 12U) & 0xfU;
    const unsigned rt2 = (hw2 >> 8U) & 0xfU;
    if (rt == 13U || rt == 15U || rt2 == 13U || rt2 == 15U || rt == rt2) return Error::Unsupported;
    const bool add = (hw1 & 0x0080U) != 0U;
    const uint32_t imm = (hw2 & 0xffU) << 2U;
    out->kind = Kind::ThumbLiteral32;
    out->target = add ? (align4_pc(addr, 4U) + imm) : (align4_pc(addr, 4U) - imm);
    out->access_width = 8U;
    return Error::None;
  }

  if ((hw1 & 0xfe40U) == 0xe840U && (hw1 & 0x0120U) != 0U) {
    const unsigned rn = hw1 & 0xfU;
    const unsigned rt = (hw2 >> 12U) & 0xfU;
    const unsigned rt2 = (hw2 >> 8U) & 0xfU;
    const bool is_load = (hw1 & 0x0010U) != 0U;
    const bool writeback = (hw1 & 0x0020U) != 0U;
    if (rn == 15U || rt == 13U || rt == 15U || rt2 == 13U || rt2 == 15U) return Error::Unsupported;
    if ((is_load && rt == rt2) || (writeback && (rn == rt || rn == rt2))) return Error::Unsupported;
    out->kind = Kind::Copy;
    return Error::None;
  }

  if ((hw1 & 0xfe40U) == 0xe800U) {
    const unsigned pu = (hw1 >> 7U) & 3U;
    if (pu == 0U || pu == 3U) return Error::Unsupported;
    if ((hw1 & 0x000fU) == 0x000fU) return Error::Unsupported;
    if ((hw1 & 0x0010U) == 0U && (hw2 & 0x8000U) != 0U) return Error::Unsupported;
    if ((hw1 & 0x0010U) != 0U && (hw2 & 0x8000U) != 0U) out->is_terminal = true;
    out->kind = Kind::Copy;
    return Error::None;
  }

  if ((hw1 & 0xfe00U) == 0xea00U) {
    const unsigned rn = hw1 & 0xfU;
    const unsigned rd = (hw2 >> 8U) & 0xfU;
    const unsigned rm = hw2 & 0xfU;
    const unsigned op = (hw1 >> 5U) & 0xfU;
    const bool s_bit = (hw1 & 0x0010U) != 0U;
    const bool rd_pc_test = rd == 15U && s_bit && (op == 0U || op == 4U || op == 8U || op == 13U);
    const bool rn_pc_mov = rn == 15U && (op == 2U || op == 3U);
    if ((rn == 15U && !rn_pc_mov) || (rd == 15U && !rd_pc_test) || rm == 15U)
      return Error::Unsupported;
    out->kind = Kind::Copy;
    return Error::None;
  }

  if ((hw1 & 0xec00U) == 0xec00U) {
    if ((hw1 & 0xff3fU) == 0xed1fU && (hw2 & 0x0c00U) == 0x0800U) {
      const uint32_t cp = (hw2 >> 8U) & 0xfU;
      if (cp < 9U || cp > 11U) return Error::Unsupported;
      const bool add = (hw1 & 0x0080U) != 0U;
      const uint32_t imm = (cp == 9U) ? ((hw2 & 0xffU) << 1U) : ((hw2 & 0xffU) << 2U);
      out->kind = Kind::ThumbVldrLit32;
      out->target = add ? (align4_pc(addr, 4U) + imm) : (align4_pc(addr, 4U) - imm);
      out->access_width = (cp == 11U) ? 8U : ((cp == 10U) ? 4U : 2U);
      return Error::None;
    }
    if ((hw1 & 0x0f00U) == 0x0c00U || (hw1 & 0x0f00U) == 0x0d00U) {
      if ((hw1 & 0xfU) == 15U) return Error::Unsupported;
    }
    out->kind = Kind::Copy;
    return Error::None;
  }

  if ((hw1 & 0xfe00U) == 0xf800U) {
    const unsigned rn = hw1 & 0xfU;
    if ((hw1 & 0xff10U) == 0xf900U) {
      if (rn == 15U) return Error::Unsupported;
      out->kind = Kind::Copy;
      return Error::None;
    }
    const unsigned rt = (hw2 >> 12U) & 0xfU;
    if (rn == 15U) {
      const bool add = (hw1 & 0x0080U) != 0U;
      const uint32_t imm = hw2 & 0xfffU;
      const uint32_t target = add ? (align4_pc(addr, 4U) + imm) : (align4_pc(addr, 4U) - imm);
      const unsigned size_bits = (hw1 >> 5U) & 3U;
      const bool is_load = (hw1 & 0x0010U) != 0U;
      const bool is_signed = (hw1 & 0x0100U) != 0U;
      if (!is_load) return Error::Unsupported;
      if (rt == 15U && !is_signed && size_bits == 2U) {
        out->kind = Kind::ThumbLiteral32;
        out->target = target;
        out->access_width = 4U;
        out->is_terminal = true;
        return Error::None;
      }
      if (rt == 15U && size_bits == 0U) {
        out->kind = Kind::ThumbPldPliLit32;
        out->target = target;
        return Error::None;
      }
      if (rt == 15U || rt == 13U) return Error::Unsupported;
      if (size_bits == 3U || (is_signed && size_bits == 2U)) return Error::Unsupported;
      out->kind = Kind::ThumbLiteral32;
      out->target = target;
      out->access_width = size_bits == 0U ? 1U : (size_bits == 1U ? 2U : 4U);
      return Error::None;
    }
    const unsigned size_bits = (hw1 >> 5U) & 3U;
    const bool is_load = (hw1 & 0x0010U) != 0U;
    const bool is_signed = (hw1 & 0x0100U) != 0U;
    if (size_bits == 3U || (is_signed && size_bits == 2U)) return Error::Unsupported;
    if ((hw1 & 0x0080U) == 0U && (hw2 & 0x0800U) == 0U) {
      const unsigned rm = hw2 & 0xfU;
      if (rm == 13U || rm == 15U) return Error::Unsupported;
    }
    if (!is_load && rt == 15U) return Error::Unsupported;
    if (is_load && rt == 15U) {
      if (!is_signed && size_bits == 2U) {
        out->is_terminal = true;
      } else {
        return Error::Unsupported;
      }
    }
    out->kind = Kind::Copy;
    return Error::None;
  }

  if ((hw1 & 0xfe00U) == 0xfa00U) {
    const unsigned rn = hw1 & 0xfU;
    const unsigned rd = (hw2 >> 8U) & 0xfU;
    const unsigned rm = hw2 & 0xfU;
    const bool is_extend_rn15 = (hw1 & 0xff80U) == 0xfa00U && rn == 15U &&
                                (hw1 & 0x0070U) <= 0x0050U && (hw2 & 0xf0c0U) == 0xf080U;
    if ((rn == 15U && !is_extend_rn15) || rd == 15U || rm == 15U) return Error::Unsupported;
    out->kind = Kind::Copy;
    return Error::None;
  }

  return Error::Unsupported;
}

}  // namespace detail

Error analyze(const uint8_t* bytes, size_t available, uintptr_t address, size_t minimum, bool thumb,
              Plan* out) {
  if (out == nullptr || bytes == nullptr || minimum == 0 || minimum > 12 ||
      (!thumb && (address & 3U) != 0) || (thumb && (address & 1U) != 0) ||
      address > UINT32_MAX - kMaxCoveredBytes)
    return Error::InvalidInput;
  *out = Plan{};
  out->covered_size = static_cast<uint8_t>(minimum);
  out->thumb = thumb;

  StubInfo stub{};
  if (classify_stub(bytes, available, address, thumb, &stub) &&
      (stub.kind == StubKind::ImmBuildJump ||
       (stub.kind == StubKind::LiteralJump && stub.inline_literal)) &&
      stub.target != 0U && minimum <= stub.stub_size) {
    out->count = 1U;
    out->copied_size = static_cast<uint8_t>(minimum);
    out->instructions[0].offset = 0U;
    out->instructions[0].width = 4U;
    out->instructions[0].kind = thumb ? Kind::ThumbBranch32 : Kind::ArmBranch;
    out->instructions[0].raw = thumb ? 0xf000U : 0xea000000U;
    out->instructions[0].raw_hi = thumb ? 0xb800U : 0U;
    out->instructions[0].target = static_cast<uint32_t>(stub.target);
    out->instructions[0].is_terminal = true;
    out->needs_continuation = false;
    return Error::None;
  }

  const uint32_t base_addr = static_cast<uint32_t>(address);
  size_t copied = 0;
  while (copied < minimum) {
    if (out->count == kMaxInsns || copied + 2U > available) return out->error = Error::Capacity;
    Instruction insn{};
    insn.offset = static_cast<uint8_t>(copied);
    const uint32_t cur_addr = base_addr + static_cast<uint32_t>(copied);
    if (!thumb) {
      if (copied + 4U > available) return out->error = Error::Capacity;
      uint32_t word = 0;
      memcpy(&word, bytes + copied, sizeof(word));
      const Error err = detail::decode_a32(word, cur_addr, &insn);
      if (err != Error::None) {
        if (a32_is_exclusive(word)) out->requires_whole_func_exclusive = true;
        out->failing_offset = static_cast<uint32_t>(copied);
        out->failing_bits = word;
        return out->error = err;
      }
      if (insn.kind == Kind::ArmLdrRegPc || insn.kind == Kind::ArmAluPc) {
        const uint8_t rx =
            a32_pick_scratch(word, insn.kind == Kind::ArmLdrRegPc && (word & 0x0e000000U) == 0U &&
                                           (word & 0x00100060U) == 0x40U
                                       ? (((word >> 12U) & 0xfU) + 1U)
                                       : 16U);
        if (rx == 0xffU) {
          out->failing_offset = static_cast<uint32_t>(copied);
          out->failing_bits = word;
          return out->error = Error::Unsupported;
        }
        if (((word >> 12U) & 0xfU) == 15U && a32_pick_ry(word, rx) == 0xffU) {
          out->failing_offset = static_cast<uint32_t>(copied);
          out->failing_bits = word;
          return out->error = Error::Unsupported;
        }
      }
    } else {
      uint16_t first = 0;
      memcpy(&first, bytes + copied, sizeof(first));
      if (thumb_is_it(first)) {
        const unsigned firstcond = (first >> 4U) & 0xfU;
        if (firstcond == 0xfU) {
          out->failing_offset = static_cast<uint32_t>(copied);
          out->failing_bits = first;
          return out->error = Error::Unsupported;
        }
        const unsigned it_count = thumb_it_count(first);
        if (firstcond == 0xeU && it_count > 1U) {
          out->failing_offset = static_cast<uint32_t>(copied);
          out->failing_bits = first;
          return out->error = Error::Unsupported;
        }
        size_t span = 2U;
        bool all_copy = true;
        Instruction sub[4]{};
        bool sub_sets_flags[4]{};
        size_t sub_off[4]{};
        for (unsigned k = 0; k < it_count; ++k) {
          if (copied + span + 2U > available) return out->error = Error::Capacity;
          uint16_t hw = 0;
          memcpy(&hw, bytes + copied + span, sizeof(hw));
          const uint32_t inner_addr = base_addr + static_cast<uint32_t>(copied + span);
          sub_off[k] = span;
          if (thumb_is_32bit(hw)) {
            if (copied + span + 4U > available) return out->error = Error::Capacity;
            uint16_t hw2 = 0;
            memcpy(&hw2, bytes + copied + span + 2U, sizeof(hw2));
            const Error err = detail::decode_t32(hw, hw2, inner_addr, &sub[k]);
            if (err != Error::None) {
              out->failing_offset = static_cast<uint32_t>(copied + span);
              out->failing_bits = (uint32_t{hw} << 16U) | hw2;
              return out->error = err;
            }
            sub_sets_flags[k] = thumb_sets_flags_in_it(hw, hw2, true);
            span += 4U;
          } else {
            const Error err = detail::decode_t16(hw, inner_addr, &sub[k]);
            if (err != Error::None) {
              out->failing_offset = static_cast<uint32_t>(copied + span);
              out->failing_bits = hw;
              return out->error = err;
            }
            sub_sets_flags[k] = thumb_sets_flags_in_it(hw, 0, false);
            span += 2U;
          }
          if (sub[k].kind != Kind::Copy) all_copy = false;
        }
        if (span > sizeof(insn.it_bytes) || copied + span > kMaxCoveredBytes)
          return out->error = Error::Capacity;
        if (all_copy) {
          insn.kind = Kind::ThumbItGroup;
          insn.width = static_cast<uint8_t>(span);
          insn.it_cond = static_cast<uint8_t>(firstcond);
          insn.it_count = static_cast<uint8_t>(it_count);
          insn.it_bytes_len = static_cast<uint8_t>(span);
          memcpy(insn.it_bytes, bytes + copied, span);
        } else if (it_count == 1U && thumb_it_pc_rel_supported(sub[0], true)) {
          insn = sub[0];
          insn.offset = static_cast<uint8_t>(copied);
          insn.width = static_cast<uint8_t>(span);
          insn.it_single_kind = sub[0].kind;
          insn.kind = Kind::ThumbItSingle;
          insn.it_cond = static_cast<uint8_t>(firstcond);
          insn.it_count = 1U;
          insn.is_terminal = false;
        } else if (it_count >= 2U && out->count + it_count <= kMaxInsns) {
          for (unsigned k = 0; k < it_count; ++k) {
            const bool is_last = k + 1U == it_count;
            if (!is_last && (sub_sets_flags[k] || sub[k].is_terminal)) {
              out->failing_offset = static_cast<uint32_t>(copied + sub_off[k]);
              out->failing_bits = sub[k].raw;
              return out->error = Error::Unsupported;
            }
            if (sub[k].kind != Kind::Copy && !thumb_it_pc_rel_supported(sub[k], is_last)) {
              out->failing_offset = static_cast<uint32_t>(copied + sub_off[k]);
              out->failing_bits = sub[k].raw;
              return out->error = Error::Unsupported;
            }
            const unsigned cond_k =
                k == 0U ? firstcond : ((firstcond & 0xeU) | ((first >> (4U - k)) & 1U));
            if (cond_k >= 14U) {
              out->failing_offset = static_cast<uint32_t>(copied);
              out->failing_bits = first;
              return out->error = Error::Unsupported;
            }
            Instruction item{};
            if (sub[k].kind == Kind::Copy) {
              const uint16_t it1 = static_cast<uint16_t>(0xbf00U | (cond_k << 4U) | 0x8U);
              item.kind = Kind::ThumbItGroup;
              item.offset = static_cast<uint8_t>(copied + sub_off[k]);
              item.width = sub[k].width;
              item.it_cond = static_cast<uint8_t>(cond_k);
              item.it_count = 1U;
              item.it_bytes_len = static_cast<uint8_t>(2U + sub[k].width);
              write_u16(item.it_bytes, 0, it1);
              memcpy(item.it_bytes + 2U, bytes + copied + sub_off[k], sub[k].width);
            } else {
              item = sub[k];
              item.offset = static_cast<uint8_t>(copied + sub_off[k]);
              item.it_single_kind = sub[k].kind;
              item.kind = Kind::ThumbItSingle;
              item.it_cond = static_cast<uint8_t>(cond_k);
              item.it_count = 1U;
              item.is_terminal = false;
            }
            if (k == 0U) {
              item.offset = static_cast<uint8_t>(copied);
            } else {
              item.it_split_tail = true;
            }
            out->instructions[out->count++] = item;
          }
          copied += span;
          continue;
        } else {
          out->failing_offset = static_cast<uint32_t>(copied);
          out->failing_bits = first;
          return out->error = Error::Unsupported;
        }
      } else if (thumb_is_32bit(first)) {
        if (copied + 4U > available) return out->error = Error::Capacity;
        uint16_t second = 0;
        memcpy(&second, bytes + copied + 2U, sizeof(second));
        const Error err = detail::decode_t32(first, second, cur_addr, &insn);
        if (err != Error::None) {
          if (t32_is_exclusive(first, second)) out->requires_whole_func_exclusive = true;
          out->failing_offset = static_cast<uint32_t>(copied);
          out->failing_bits = (uint32_t{first} << 16U) | second;
          return out->error = err;
        }
        if (insn.kind == Kind::ThumbTb32) {
          uint8_t rx = 0, ry = 0;
          if (!tb32_pick_scratches(first, second, &rx, &ry)) {
            out->failing_offset = static_cast<uint32_t>(copied);
            out->failing_bits = (uint32_t{first} << 16U) | second;
            return out->error = Error::Unsupported;
          }
        }
      } else {
        const Error err = detail::decode_t16(first, cur_addr, &insn);
        if (err != Error::None) {
          out->failing_offset = static_cast<uint32_t>(copied);
          out->failing_bits = first;
          return out->error = err;
        }
      }
    }
    if (copied + insn.width > kMaxCoveredBytes) return out->error = Error::Capacity;
    insn.offset = static_cast<uint8_t>(copied);
    out->instructions[out->count++] = insn;
    copied += insn.width;
    if (insn.kind == Kind::ThumbTb32 && copied < minimum) {
      out->failing_offset = insn.offset;
      out->failing_bits = insn.raw;
      return out->error = Error::Overlap;
    }
  }

  out->copied_size = static_cast<uint8_t>(copied);

  for (size_t i = 0; i != out->count; ++i) {
    const auto& insn = out->instructions[i];
    const Kind k = insn.kind == Kind::ThumbItSingle ? insn.it_single_kind : insn.kind;
    if (insn.access_width != 0 && overlaps(insn.target, insn.access_width, base_addr, copied))
      return out->error = Error::Overlap;
    if (k == Kind::ThumbTb32 && insn.target >= base_addr && insn.target < base_addr + copied)
      return out->error = Error::Overlap;
    if ((k == Kind::ArmAdr || k == Kind::ThumbAdr16 || k == Kind::ThumbAdr32) &&
        overlaps(insn.target, 1U, base_addr, copied))
      return out->error = Error::Overlap;
    if (k == Kind::ArmCall || k == Kind::ArmBlxImm || k == Kind::ThumbBl32 ||
        k == Kind::ThumbBlx32 || k == Kind::ThumbBxPc || k == Kind::ArmBxPc ||
        (k == Kind::ThumbMovPc16 && (insn.raw & 0x87U) == 0x87U)) {
      const uint32_t raw_target = insn.target & ~uint32_t{1};
      if (raw_target >= base_addr && raw_target < base_addr + copied)
        return out->error = Error::Unsupported;
    }
    if (k == Kind::ArmAluPc || k == Kind::ArmLdrRegPc) {
      const uint32_t raw_target = insn.target & ~uint32_t{1};
      const bool alu_writes_pc = (k == Kind::ArmAluPc) && (((insn.raw >> 12U) & 0xfU) == 15U);
      const bool alu_sub = (k == Kind::ArmAluPc) && ((insn.raw & 0x0fe00010U) == 0x00400000U);
      const bool ldr_neg = (k == Kind::ArmLdrRegPc) && ((insn.raw & 0x00800000U) == 0U);
      if (alu_sub || ldr_neg) return out->error = Error::Overlap;
      if ((alu_writes_pc || k == Kind::ArmLdrRegPc) && raw_target >= base_addr &&
          raw_target < base_addr + copied) {
        return out->error = Error::Overlap;
      }
    }
    if (k == Kind::ArmBranch || k == Kind::ThumbBranch16Cond || k == Kind::ThumbBranch16 ||
        k == Kind::ThumbCbz || k == Kind::ThumbBranch32Cond || k == Kind::ThumbBranch32) {
      const uint32_t raw_target = insn.target & ~uint32_t{1};
      if (raw_target >= base_addr && raw_target < base_addr + copied) {
        if ((thumb && (insn.target & 1U) == 0U) || (!thumb && (insn.target & 3U) != 0U))
          return out->error = Error::Unsupported;
        bool lands_on_insn = false;
        for (size_t j = 0; j != out->count; ++j) {
          if (raw_target == base_addr + out->instructions[j].offset &&
              !out->instructions[j].it_split_tail) {
            lands_on_insn = true;
            break;
          }
        }
        if (!lands_on_insn) return out->error = Error::Unsupported;
      }
    }
  }

  out->needs_continuation = !out->instructions[out->count - 1U].is_terminal;
  return Error::None;
}

bool is_direct_branch_kind(Kind k) {
  return k == Kind::ArmBranch || k == Kind::ThumbBranch16Cond || k == Kind::ThumbBranch16 ||
         k == Kind::ThumbCbz || k == Kind::ThumbBranch32Cond || k == Kind::ThumbBranch32;
}

Error plan(const uint8_t* bytes, size_t available, uintptr_t source_address, uintptr_t destination,
           size_t capacity, size_t minimum, bool thumb, Plan* out) {
  const Error analyzed = analyze(bytes, available, source_address, minimum, thumb, out);
  if (analyzed != Error::None) return analyzed;
  const uint32_t src = static_cast<uint32_t>(source_address);
  const uint32_t dst = static_cast<uint32_t>(destination);
  if (capacity < 8 || destination > UINT32_MAX - capacity || (!thumb && (dst & 3U) != 0U) ||
      (thumb && (dst & 1U) != 0U))
    return out->error = Error::Capacity;

  uint8_t min_body[kMaxInsns]{};
  for (size_t i = 0; i != out->count; ++i) {
    min_body[i] = out->instructions[i].width;
    out->lengths[i] = out->instructions[i].width;
  }

  for (unsigned pass = 0; pass != 36U; ++pass) {
    bool changed = false;
    uint16_t cursor = 0;
    for (size_t i = 0; i != out->count; ++i) {
      out->offsets[i] = cursor;
      cursor = static_cast<uint16_t>(cursor + out->lengths[i]);
    }
    uint16_t next_cursor = 0;
    for (size_t i = 0; i != out->count; ++i) {
      const auto& insn = out->instructions[i];
      const Kind k = insn.kind == Kind::ThumbItSingle ? insn.it_single_kind : insn.kind;
      uint8_t body = compute_body_length(*out, i, src, dst);
      if (body < min_body[i]) body = min_body[i];
      if (body != min_body[i]) {
        min_body[i] = body;
        changed = true;
      }
      const uint32_t at = dst + next_cursor;
      const uint8_t pad =
          (thumb && !is_thumb_direct_short_body(k, body) && (at & 2U) != 0U) ? 2U : 0U;
      const uint8_t len = static_cast<uint8_t>(body + pad);
      if (len != out->lengths[i] || next_cursor != out->offsets[i]) {
        out->lengths[i] = len;
        changed = true;
      }
      next_cursor = static_cast<uint16_t>(next_cursor + len);
    }
    if (!changed) {
      size_t tail = 0;
      if (out->needs_continuation) {
        const uint32_t tail_at = dst + cursor;
        const uint32_t resume = src + out->copied_size;
        if (!thumb) {
          tail = a32_b_reachable(tail_at, resume) ? 4U : 8U;
        } else {
          tail = t32_b_reachable(tail_at, resume) ? 4U : ((tail_at & 2U) != 0U ? 10U : 8U);
        }
      }
      const size_t total = static_cast<size_t>(cursor) + tail;
      if (total > capacity || total > UINT16_MAX) return out->error = Error::Capacity;
      out->code_size = static_cast<uint16_t>(total);
      return Error::None;
    }
  }
  return out->error = Error::Unreachable;
}

Error emit(const Plan& plan, uintptr_t source_address, uintptr_t destination, uint8_t* out,
           size_t capacity) {
  return emit_impl(plan, source_address, destination, out, capacity);
}

Error emit(const WholeFuncPlan& plan, uintptr_t source_address, uintptr_t destination, uint8_t* out,
           size_t capacity) {
  return emit_impl(plan, source_address, destination, out, capacity);
}

size_t emit_entry_island(uint8_t* out, size_t capacity, uintptr_t island_addr,
                         uintptr_t target_callable, bool thumb) {
  if (out == nullptr) return 0;
  if (!thumb) {
    if (capacity < 8U || (island_addr & 3U) != 0) return 0;
    write_u32(out, 0U, 0xe51ff004U);  // ldr pc, [pc, #-4]
    write_u32(out, 4U, static_cast<uint32_t>(target_callable));
    return 8U;
  }
  const size_t pad = (island_addr & 2U) != 0 ? 2U : 0U;
  if (capacity < pad + 8U) return 0;
  if (pad != 0) write_u16(out, 0U, 0xbf00U);  // nop
  write_t32(out, pad, 0xf8dfU, 0xf000U);      // ldr.w pc, [pc, #0]
  write_u32(out, pad + 4U, static_cast<uint32_t>(target_callable));
  return pad + 8U;
}

size_t emit_thumb_deflector_jump(uint8_t* out, size_t capacity, uintptr_t target_addr,
                                 uintptr_t cave_a32) {
  if (out == nullptr || capacity < 6U || (target_addr & 1U) != 0U || (cave_a32 & 3U) != 0U) {
    return 0U;
  }
  uint16_t hw1 = 0U;
  uint16_t hw2 = 0U;
  if (!detail::encode_t32_blx_t2(static_cast<uint32_t>(target_addr + 2U),
                                 static_cast<uint32_t>(cave_a32), &hw1, &hw2)) {
    return 0U;
  }
  write_u16(out, 0U, 0xb501U);  // push {r0, lr}
  write_t32(out, 2U, hw1, hw2);
  return 6U;
}

bool classify_stub(const uint8_t* code, size_t available, uintptr_t address, bool thumb,
                   StubInfo* out) {
  if (out != nullptr) *out = StubInfo{};
  if (code == nullptr || out == nullptr) return false;
  out->thumb = thumb;

  if (!thumb) {
    if ((address & 3U) != 0 || available < 4U) return false;
    uint32_t w0 = 0;
    memcpy(&w0, code, sizeof(w0));
    Instruction insn{};
    if (detail::decode_a32(w0, static_cast<uint32_t>(address), &insn) == Error::None) {
      if (insn.kind == Kind::ArmBranch && (w0 >> 28U) == 0xeU) {
        out->kind = StubKind::DirectBranch;
        out->stub_size = 4U;
        out->target = insn.target;
        return true;
      }
    }
    if ((w0 & 0xff7ff000U) == 0xe51ff000U) {
      const bool add = (w0 & (1U << 23U)) != 0U;
      const uint32_t imm12 = w0 & 0xfffU;
      const uintptr_t lit_addr = add ? (address + 8U + imm12) : (address + 8U - imm12);
      const bool inline_lit = (lit_addr == address + 4U);
      const size_t stub_sz = inline_lit ? 8U : 4U;
      if (available < stub_sz) return false;
      out->kind = StubKind::LiteralJump;
      out->inline_literal = inline_lit;
      out->stub_size = static_cast<uint8_t>(stub_sz);
      if (lit_addr >= address && lit_addr <= address + available - 4U) {
        uint32_t dst = 0;
        memcpy(&dst, code + (lit_addr - address), sizeof(dst));
        if (dst != 0U) out->target = dst;
      } else {
        out->got_addr = lit_addr;
      }
      return true;
    }
    if ((w0 & 0xff7ff000U) == 0xe51fc000U && available >= 8U) {
      uint32_t w1 = 0;
      memcpy(&w1, code + 4U, sizeof(w1));
      if (w1 == 0xe12fff1cU) {
        const bool add = (w0 & (1U << 23U)) != 0U;
        const uint32_t imm12 = w0 & 0xfffU;
        const uintptr_t lit_addr = add ? (address + 8U + imm12) : (address + 8U - imm12);
        const bool inline_lit = (lit_addr == address + 8U);
        const size_t stub_sz = inline_lit ? 12U : 8U;
        if (available < stub_sz) return false;
        out->kind = StubKind::LiteralJump;
        out->inline_literal = inline_lit;
        out->stub_size = static_cast<uint8_t>(stub_sz);
        if (lit_addr >= address && lit_addr <= address + available - 4U) {
          uint32_t dst = 0;
          memcpy(&dst, code + (lit_addr - address), sizeof(dst));
          if (dst != 0U) out->target = dst;
        } else {
          out->got_addr = lit_addr;
        }
        return true;
      }
    }
    // A32 standard ELF PLT: ADD IP, PC, #imm1; ADD IP, IP, #imm2; LDR PC, [IP, #imm3]!
    if ((w0 & 0xfffff000U) == 0xe28fc000U && available >= 12U) {
      uint32_t w1 = 0;
      uint32_t w2 = 0;
      memcpy(&w1, code + 4U, sizeof(w1));
      memcpy(&w2, code + 8U, sizeof(w2));
      if ((w1 & 0xfffff000U) == 0xe28cc000U && (w2 & 0xff5ff000U) == 0xe51cf000U) {
        auto decode_arm_imm = [](uint32_t w) noexcept -> uint32_t {
          const uint32_t rot = ((w >> 8U) & 0xfU) * 2U;
          const uint32_t imm8 = w & 0xffU;
          return rot == 0U ? imm8 : ((imm8 >> rot) | (imm8 << (32U - rot)));
        };
        const uint32_t off1 = decode_arm_imm(w0);
        const uint32_t off2 = decode_arm_imm(w1);
        const uint32_t off3 = w2 & 0xfffU;
        const bool add3 = (w2 & (1U << 23U)) != 0U;
        const uintptr_t base = address + 8U + off1 + off2;
        out->kind = StubKind::Plt;
        out->stub_size = 12U;
        out->got_addr = add3 ? (base + off3) : (base - off3);
        return true;
      }
    }
    // A32 MOVW R12, #lo; MOVT R12, #hi; BX R12
    if ((w0 & 0xfff0f000U) == 0xe300c000U && available >= 12U) {
      uint32_t w1 = 0;
      uint32_t w2 = 0;
      memcpy(&w1, code + 4U, sizeof(w1));
      memcpy(&w2, code + 8U, sizeof(w2));
      if ((w1 & 0xfff0f000U) == 0xe340c000U && w2 == 0xe12fff1cU) {
        const uint32_t lo = ((w0 >> 4U) & 0xf000U) | (w0 & 0xfffU);
        const uint32_t hi = ((w1 >> 4U) & 0xf000U) | (w1 & 0xfffU);
        const uint32_t dst = (hi << 16U) | lo;
        if (dst != 0U) {
          out->kind = StubKind::ImmBuildJump;
          out->stub_size = 12U;
          out->target = dst;
          return true;
        }
      }
    }
    return false;
  }

  if (available < 2U) return false;
  uint16_t hw1 = 0;
  memcpy(&hw1, code, sizeof(hw1));

  if ((hw1 & 0xf800U) == 0xe000U) {
    Instruction insn{};
    if (detail::decode_t16(hw1, static_cast<uint32_t>(address), &insn) == Error::None &&
        insn.kind == Kind::ThumbBranch16) {
      out->kind = StubKind::DirectBranch;
      out->stub_size = 2U;
      out->target = insn.target;
      return true;
    }
  }

  // Thumb 6B Deflector stub: PUSH {r0, lr}; BLX <a32_cave>
  if (hw1 == 0xb501U && available >= 6U) {
    uint16_t bh1 = 0;
    uint16_t bh2 = 0;
    memcpy(&bh1, code + 2U, sizeof(bh1));
    memcpy(&bh2, code + 4U, sizeof(bh2));
    if (thumb_is_32bit(bh1)) {
      Instruction insn{};
      if (detail::decode_t32(bh1, bh2, static_cast<uint32_t>(address + 2U), &insn) == Error::None &&
          insn.kind == Kind::ThumbBlx32) {
        out->kind = StubKind::Deflector;
        out->stub_size = 6U;
        out->target = insn.target;
        return true;
      }
    }
  }

  if (available < 4U) return false;
  uint16_t hw2 = 0;
  if (thumb_is_32bit(hw1)) {
    memcpy(&hw2, code + 2U, sizeof(hw2));
    Instruction insn{};
    if (detail::decode_t32(hw1, hw2, static_cast<uint32_t>(address), &insn) == Error::None &&
        insn.kind == Kind::ThumbBranch32) {
      out->kind = StubKind::DirectBranch;
      out->stub_size = 4U;
      out->target = insn.target;
      return true;
    }
    if ((hw1 & 0xfbf0U) == 0xf240U && (hw2 & 0x8f00U) == 0x0c00U && available >= 10U) {
      uint16_t mw1 = 0;
      uint16_t mw2 = 0;
      uint16_t bx = 0;
      memcpy(&mw1, code + 4U, sizeof(mw1));
      memcpy(&mw2, code + 6U, sizeof(mw2));
      memcpy(&bx, code + 8U, sizeof(bx));
      if ((mw1 & 0xfbf0U) == 0xf2c0U && (mw2 & 0x8f00U) == 0x0c00U && bx == 0x4760U) {
        auto decode_t32_mov16 = [](uint16_t h1, uint16_t h2) noexcept -> uint32_t {
          const uint32_t imm4 = h1 & 0xfU;
          const uint32_t i = (h1 >> 10U) & 1U;
          const uint32_t imm3 = (h2 >> 12U) & 7U;
          const uint32_t imm8 = h2 & 0xffU;
          return (imm4 << 12U) | (i << 11U) | (imm3 << 8U) | imm8;
        };
        const uint32_t lo = decode_t32_mov16(hw1, hw2);
        const uint32_t hi = decode_t32_mov16(mw1, mw2);
        const uint32_t dst = (hi << 16U) | lo;
        if (dst != 0U) {
          out->kind = StubKind::ImmBuildJump;
          out->stub_size = 10U;
          out->target = dst;
          return true;
        }
      }
    }
  }

  size_t off = 0U;
  if (hw1 == 0xbf00U) {
    off = 2U;
    if (available < off + 4U) return false;
    memcpy(&hw1, code + off, sizeof(hw1));
  }
  if (available >= off + 4U && (hw1 == 0xf8dfU || hw1 == 0xf85fU)) {
    const bool add = (hw1 == 0xf8dfU);
    memcpy(&hw2, code + off + 2U, sizeof(hw2));
    const uint32_t rt = (hw2 >> 12U) & 0xfU;
    const uint32_t imm12 = hw2 & 0xfffU;
    const uintptr_t pc_align = (address + off + 4U) & ~uintptr_t{3};
    const uintptr_t lit_addr = add ? (pc_align + imm12) : (pc_align - imm12);
    const auto valid_pad_at = [&](size_t pad_off) noexcept -> bool {
      if (available < pad_off + 2U) return false;
      uint16_t pad = 0U;
      memcpy(&pad, code + pad_off, sizeof(pad));
      return pad == 0x0000U || pad == 0xbf00U || pad == 0x46c0U;
    };
    if (rt == 15U) {
      const bool inline_lit = (lit_addr == address + off + 4U) ||
                              (lit_addr == address + off + 6U && valid_pad_at(off + 4U));
      const size_t stub_sz =
          inline_lit ? static_cast<size_t>((lit_addr - address) + 4U) : (off + 4U);
      if (available < stub_sz) return false;
      out->kind = StubKind::LiteralJump;
      out->inline_literal = inline_lit;
      out->stub_size = static_cast<uint32_t>(stub_sz);
      if (lit_addr >= address && lit_addr <= address + available - 4U) {
        uint32_t dst = 0;
        memcpy(&dst, code + (lit_addr - address), sizeof(dst));
        if (dst != 0U) out->target = dst;
      } else {
        out->got_addr = lit_addr;
      }
      return true;
    }
    if (rt == 12U && available >= off + 6U) {
      uint16_t bx = 0;
      memcpy(&bx, code + off + 4U, sizeof(bx));
      if (bx == 0x4760U) {
        const bool inline_lit = (lit_addr == address + off + 6U) ||
                                (lit_addr == address + off + 8U && valid_pad_at(off + 6U));
        const size_t stub_sz =
            inline_lit ? static_cast<size_t>((lit_addr - address) + 4U) : (off + 6U);
        if (available < stub_sz) return false;
        out->kind = StubKind::LiteralJump;
        out->inline_literal = inline_lit;
        out->stub_size = static_cast<uint32_t>(stub_sz);
        if (lit_addr >= address && lit_addr <= address + available - 4U) {
          uint32_t dst = 0;
          memcpy(&dst, code + (lit_addr - address), sizeof(dst));
          if (dst != 0U) out->target = dst;
        } else {
          out->got_addr = lit_addr;
        }
        return true;
      }
    }
  }
  return false;
}

bool resolve_thunk(const uint8_t* code, size_t available, uintptr_t address, bool thumb,
                   uintptr_t* resolved) {
  if (resolved == nullptr) return false;
  StubInfo info{};
  if (!classify_stub(code, available, address, thumb, &info) || info.target == 0U) return false;
  if (info.kind == StubKind::Deflector) return false;
  *resolved = info.target;
  return true;
}

bool has_interior_branch(const uint8_t* code, size_t scan_bytes, uintptr_t base_addr,
                         size_t covered_size, bool thumb) {
  if (code == nullptr || scan_bytes <= covered_size ||
      (!thumb && (covered_size <= 4U || (base_addr & 3U) != 0)) ||
      (thumb && (covered_size <= 2U || (base_addr & 1U) != 0)) ||
      base_addr > UINT32_MAX - scan_bytes)
    return false;
  StubInfo stub{};
  if (classify_stub(code, scan_bytes, base_addr, thumb, &stub) &&
      (stub.kind == StubKind::ImmBuildJump ||
       (stub.kind == StubKind::LiteralJump && stub.inline_literal)) &&
      stub.target != 0U && covered_size <= stub.stub_size) {
    return false;
  }
  const uint32_t base = static_cast<uint32_t>(base_addr);
  const size_t limit = scan_bytes < 4096U ? scan_bytes : 4096U;
  uint32_t furthest = base + static_cast<uint32_t>(covered_size);
  struct LiteralSpan {
    uint32_t begin = 0;
    uint32_t end = 0;
  };
  LiteralSpan spans[32]{};
  size_t span_count = 0;
  const auto record_lit = [&](const Instruction& insn, uint32_t pc) {
    if (insn.access_width == 0 || span_count >= 32U) return;
    const uint32_t untagged = insn.target;
    if (untagged > pc && untagged <= base + static_cast<uint32_t>(limit) - insn.access_width) {
      spans[span_count++] = {untagged, untagged + insn.access_width};
    }
  };
  const auto in_literal = [&](uint32_t pc) -> bool {
    for (size_t s = 0; s != span_count; ++s) {
      if (pc >= spans[s].begin && pc < spans[s].end) return true;
    }
    return false;
  };

  if (!thumb) {
    const size_t aligned = limit & ~size_t{3};
    bool seen_indirect_br = false;
    for (size_t offset = 0; offset + 4U <= aligned; offset += 4U) {
      const uint32_t pc = base + static_cast<uint32_t>(offset);
      if (in_literal(pc)) continue;
      uint32_t w = 0;
      memcpy(&w, code + offset, sizeof(w));
      Instruction insn{};
      if (detail::decode_a32(w, pc, &insn) == Error::None) {
        record_lit(insn, pc);
        const bool is_direct = insn.kind == Kind::ArmBranch || insn.kind == Kind::ArmCall ||
                               insn.kind == Kind::ArmBlxImm;
        if (is_direct) {
          const uint32_t raw_target = insn.target & ~uint32_t{1};
          if (offset >= covered_size && raw_target > base &&
              raw_target < base + static_cast<uint32_t>(covered_size))
            return true;
          if (insn.kind == Kind::ArmBranch && raw_target > furthest &&
              raw_target < base + static_cast<uint32_t>(aligned))
            furthest = raw_target;
        }
        const bool is_non_stack_ldm_pc =
            (w & 0x0e108000U) == 0x08108000U && (((w >> 16U) & 0xfU) != 13U);
        const bool is_indirect_switch =
            ((w & 0x0ffffff0U) == 0x012fff10U && (w & 0xfU) != 14U) || is_non_stack_ldm_pc ||
            ((insn.kind == Kind::ArmAluPc || insn.kind == Kind::ArmLdrRegPc) &&
             ((w >> 12U) & 0xfU) == 15U);
        if (is_indirect_switch) seen_indirect_br = true;
        if (offset >= covered_size && insn.is_terminal && !is_indirect_switch &&
            !seen_indirect_br && pc >= furthest) {
          return false;
        }
      } else {
        const uint32_t cond = w >> 28U;
        const bool writes_pc_unsupported =
            cond != 0xfU &&
            (((w & 0x0c00f000U) == 0x0000f000U && (w & 0x01900000U) != 0x01000000U) ||
             ((w & 0x0c10f000U) == 0x0410f000U));
        if (writes_pc_unsupported) seen_indirect_br = true;
        if (offset >= covered_size && !seen_indirect_br &&
            ((w & 0x0ff000f0U) == 0x01200070U || (w & 0x0ff000f0U) == 0x07f000f0U) &&
            pc >= furthest) {
          return false;
        }
      }
    }
    return false;
  }

  size_t offset = 0;
  bool seen_indirect_br = false;
  while (offset + 2U <= limit) {
    const uint32_t pc = base + static_cast<uint32_t>(offset);
    if (in_literal(pc)) {
      offset += 2U;
      continue;
    }
    auto parse_thumb_tb_table = [&](const Instruction& tb_insn, size_t tb_off) noexcept -> bool {
      const size_t elem_w = tb_insn.access_width;
      const size_t tbl_off = tb_off + 4U;
      const uint32_t tbl_pc = base + static_cast<uint32_t>(tbl_off);
      size_t first_case_off = limit;
      for (size_t idx = 0U; tbl_off + ((idx + 1U) * elem_w) <= first_case_off; ++idx) {
        uint32_t delta_hw = 0U;
        if (elem_w == 1U) {
          delta_hw = code[tbl_off + idx];
        } else {
          uint16_t raw_entry = 0U;
          memcpy(&raw_entry, code + tbl_off + (idx * 2U), sizeof(raw_entry));
          delta_hw = raw_entry;
        }
        const uint32_t case_target = tbl_pc + (delta_hw * 2U);
        if (case_target > base && case_target < base + static_cast<uint32_t>(covered_size)) {
          return true;
        }
        if (case_target > tbl_pc && case_target - base < first_case_off) {
          first_case_off = static_cast<size_t>(case_target - base);
        }
        if (case_target > furthest && case_target < base + static_cast<uint32_t>(limit)) {
          furthest = case_target;
        }
      }
      const uint32_t tbl_end =
          base +
          static_cast<uint32_t>((first_case_off < limit ? first_case_off : tbl_off) & ~size_t{1});
      if (tbl_end > tbl_pc && span_count < 32U) {
        spans[span_count++] = {tbl_pc, tbl_end};
      }
      seen_indirect_br = true;
      return false;
    };
    uint16_t hw1 = 0;
    memcpy(&hw1, code + offset, sizeof(hw1));
    if (thumb_is_it(hw1) && (hw1 & 0x00f0U) != 0x00f0U) {
      const unsigned it_count = thumb_it_count(hw1);
      size_t span = 2U;
      for (unsigned k = 0; k < it_count; ++k) {
        if (offset + span + 2U > limit) return false;
        uint16_t inner_hw1 = 0;
        memcpy(&inner_hw1, code + offset + span, sizeof(inner_hw1));
        const uint32_t inner_pc = base + static_cast<uint32_t>(offset + span);
        Instruction inner{};
        size_t width = 2U;
        if (thumb_is_32bit(inner_hw1)) {
          if (offset + span + 4U > limit) return false;
          uint16_t inner_hw2 = 0;
          memcpy(&inner_hw2, code + offset + span + 2U, sizeof(inner_hw2));
          width = 4U;
          if (detail::decode_t32(inner_hw1, inner_hw2, inner_pc, &inner) == Error::None) {
            if (inner.kind == Kind::ThumbTb32 && inner.access_width != 0U) {
              if (parse_thumb_tb_table(inner, offset + span)) return true;
            } else {
              record_lit(inner, inner_pc);
            }
            const bool inner_indirect_ldr_pc =
                (inner_hw1 & 0xfe00U) == 0xf800U && (inner_hw1 & 0xfU) != 15U &&
                (inner_hw1 & 0x0010U) != 0U && (inner_hw1 & 0x0100U) == 0U &&
                ((inner_hw1 >> 5U) & 3U) == 2U && ((inner_hw2 >> 12U) & 0xfU) == 15U &&
                !(inner_hw1 == 0xf85dU && inner_hw2 == 0xfb04U);
            const bool inner_non_stack_ldm_pc = (inner_hw1 & 0xfe50U) == 0xe810U &&
                                                (inner_hw2 & 0x8000U) != 0U &&
                                                (inner_hw1 & 0xfU) != 13U;
            if (inner_indirect_ldr_pc || inner_non_stack_ldm_pc || inner.kind == Kind::ThumbTb32) {
              seen_indirect_br = true;
            }
            const bool is_direct = inner.kind == Kind::ThumbBranch32Cond ||
                                   inner.kind == Kind::ThumbBranch32 ||
                                   inner.kind == Kind::ThumbBl32 || inner.kind == Kind::ThumbBlx32;
            if (is_direct) {
              const uint32_t raw_target = inner.target & ~uint32_t{1};
              if (offset >= covered_size && raw_target > base &&
                  raw_target < base + static_cast<uint32_t>(covered_size))
                return true;
              if ((inner.kind == Kind::ThumbBranch32Cond || inner.kind == Kind::ThumbBranch32) &&
                  raw_target > furthest && raw_target < base + static_cast<uint32_t>(limit))
                furthest = raw_target;
            }
          }
        } else if (detail::decode_t16(inner_hw1, inner_pc, &inner) == Error::None) {
          record_lit(inner, inner_pc);
          if (((inner_hw1 & 0xff80U) == 0x4700U && ((inner_hw1 >> 3U) & 0xfU) != 14U) ||
              (inner.kind == Kind::ThumbMovPc16 &&
               ((inner_hw1 & 7U) | ((inner_hw1 >> 4U) & 8U)) == 15U)) {
            seen_indirect_br = true;
          }
          const bool is_direct = inner.kind == Kind::ThumbBranch16Cond ||
                                 inner.kind == Kind::ThumbBranch16 || inner.kind == Kind::ThumbCbz;
          if (is_direct) {
            const uint32_t raw_target = inner.target & ~uint32_t{1};
            if (offset >= covered_size && raw_target > base &&
                raw_target < base + static_cast<uint32_t>(covered_size))
              return true;
            if (raw_target > furthest && raw_target < base + static_cast<uint32_t>(limit))
              furthest = raw_target;
          }
        }
        span += width;
      }
      offset += span;
      continue;
    }

    Instruction insn{};
    size_t width = 2U;
    uint16_t hw2 = 0U;
    Error dec = Error::Unsupported;
    if (thumb_is_32bit(hw1)) {
      if (offset + 4U > limit) return false;
      memcpy(&hw2, code + offset + 2U, sizeof(hw2));
      width = 4U;
      dec = detail::decode_t32(hw1, hw2, pc, &insn);
    } else {
      dec = detail::decode_t16(hw1, pc, &insn);
    }
    if (dec == Error::None) {
      if (insn.kind == Kind::ThumbTb32 && insn.access_width != 0U) {
        if (parse_thumb_tb_table(insn, offset)) return true;
      } else {
        record_lit(insn, pc);
      }
      const bool is_direct = insn.kind == Kind::ThumbBranch16Cond ||
                             insn.kind == Kind::ThumbBranch16 || insn.kind == Kind::ThumbCbz ||
                             insn.kind == Kind::ThumbBranch32Cond ||
                             insn.kind == Kind::ThumbBranch32 || insn.kind == Kind::ThumbBl32 ||
                             insn.kind == Kind::ThumbBlx32;
      if (is_direct) {
        const uint32_t raw_target = insn.target & ~uint32_t{1};
        if (offset >= covered_size && raw_target > base &&
            raw_target < base + static_cast<uint32_t>(covered_size))
          return true;
        if (insn.kind != Kind::ThumbBl32 && insn.kind != Kind::ThumbBlx32 &&
            raw_target > furthest && raw_target < base + static_cast<uint32_t>(limit))
          furthest = raw_target;
      }
      const bool indirect_ldr_pc =
          width == 4U && (hw1 & 0xfe00U) == 0xf800U && (hw1 & 0xfU) != 15U &&
          (hw1 & 0x0010U) != 0U && (hw1 & 0x0100U) == 0U && ((hw1 >> 5U) & 3U) == 2U &&
          ((hw2 >> 12U) & 0xfU) == 15U && !(hw1 == 0xf85dU && hw2 == 0xfb04U);
      const bool non_stack_ldm_pc =
          width == 4U && (hw1 & 0xfe50U) == 0xe810U && (hw2 & 0x8000U) != 0U && (hw1 & 0xfU) != 13U;
      const bool is_indirect_switch =
          (width == 2U && (hw1 & 0xff80U) == 0x4700U && ((hw1 >> 3U) & 0xfU) != 14U) ||
          (insn.kind == Kind::ThumbMovPc16 && ((hw1 & 7U) | ((hw1 >> 4U) & 8U)) == 15U) ||
          indirect_ldr_pc || non_stack_ldm_pc || insn.kind == Kind::ThumbTb32;
      if (is_indirect_switch) seen_indirect_br = true;
      if (offset >= covered_size && insn.is_terminal && !is_indirect_switch && !seen_indirect_br &&
          pc >= furthest) {
        return false;
      }
    } else if (offset >= covered_size && !seen_indirect_br &&
               ((hw1 & 0xff00U) == 0xbe00U || (hw1 & 0xff00U) == 0xde00U) && pc >= furthest) {
      return false;
    }
    offset += width;
  }
  return false;
}

size_t infer_unbounded_code_limit(const uint8_t* code, size_t available, uintptr_t base_addr,
                                  bool thumb, size_t max_scan) noexcept {
  if (code == nullptr || available < 2U) return available;
  const uint32_t base = static_cast<uint32_t>(base_addr & ~uintptr_t{1});
  StubInfo stub{};
  if (classify_stub(code, available, base, thumb, &stub) &&
      (stub.kind == StubKind::ImmBuildJump ||
       (stub.kind == StubKind::LiteralJump && stub.inline_literal)) &&
      stub.target != 0U && stub.stub_size <= available) {
    return stub.stub_size;
  }
  const size_t limit = available < max_scan ? available : max_scan;
  const uint64_t avail_end = uint64_t{base} + available;
  uint32_t furthest_fwd = base;
  uint32_t max_lit_end = base;

  if (!thumb) {
    if ((base & 3U) != 0U || available < 4U) return available;
    auto has_a32_loop_backedge = [&](uint32_t body_begin, uint32_t header_pc) noexcept -> bool {
      if (header_pc <= body_begin || uint64_t{header_pc} >= avail_end ||
          ((header_pc - base) & 3U) != 0U) {
        return false;
      }
      const size_t start_off = static_cast<size_t>(header_pc - base);
      const size_t end_off =
          (start_off + 64U < available ? start_off + 64U : available) & ~size_t{3U};
      for (size_t off = start_off; off + 4U <= end_off; off += 4U) {
        uint32_t hw = 0U;
        memcpy(&hw, code + off, sizeof(hw));
        Instruction hi{};
        if (detail::decode_a32(hw, base + static_cast<uint32_t>(off), &hi) != Error::None) break;
        if (hi.kind == Kind::ArmBranch) {
          const uint32_t rt = hi.target & ~uint32_t{1};
          if (rt >= body_begin && rt < header_pc) return true;
        }
        if (hi.is_terminal) break;
      }
      return false;
    };
    const size_t aligned = limit & ~size_t{3U};
    for (size_t offset = 0U; offset + 4U <= aligned;) {
      const uint32_t pc = base + static_cast<uint32_t>(offset);
      uint32_t w = 0U;
      memcpy(&w, code + offset, sizeof(w));
      Instruction insn{};
      if (detail::decode_a32(w, pc, &insn) != Error::None) return available;
      const bool is_non_stack_ldm_pc =
          (w & 0x0e108000U) == 0x08108000U && (((w >> 16U) & 0xfU) != 13U);
      const bool is_indirect_switch =
          ((w & 0x0ffffff0U) == 0x012fff10U && (w & 0xfU) != 14U) || is_non_stack_ldm_pc ||
          ((insn.kind == Kind::ArmAluPc || insn.kind == Kind::ArmLdrRegPc) &&
           ((w >> 12U) & 0xfU) == 15U);
      if (is_indirect_switch) return available;
      const uint32_t cur_end = pc + 4U;
      if (insn.access_width != 0U && insn.target >= cur_end && insn.target <= cur_end + 64U &&
          uint64_t{insn.target} + insn.access_width <= avail_end) {
        const uint32_t lit_end = insn.target + insn.access_width;
        if (lit_end > max_lit_end) max_lit_end = lit_end;
      }
      if (insn.kind == Kind::ArmBranch) {
        const uint32_t raw_target = insn.target & ~uint32_t{1};
        if (raw_target > cur_end && uint64_t{raw_target} <= avail_end &&
            ((raw_target - base) & 3U) == 0U) {
          const bool skips_inline_lit = insn.is_terminal && max_lit_end > cur_end &&
                                        raw_target >= max_lit_end && (raw_target - cur_end) <= 64U;
          const bool is_loop_hdr = insn.is_terminal && (raw_target - base) <= 256U &&
                                   has_a32_loop_backedge(cur_end, raw_target);
          if (!insn.is_terminal || pc < furthest_fwd || skips_inline_lit || is_loop_hdr) {
            if (raw_target > furthest_fwd) furthest_fwd = raw_target;
            if (skips_inline_lit) {
              offset = static_cast<size_t>(raw_target - base);
              continue;
            }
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

  auto has_t32_loop_backedge = [&](uint32_t body_begin, uint32_t header_pc) noexcept -> bool {
    if (header_pc <= body_begin || uint64_t{header_pc} >= avail_end ||
        ((header_pc - base) & 1U) != 0U) {
      return false;
    }
    const size_t start_off = static_cast<size_t>(header_pc - base);
    const size_t end_off = start_off + 64U < available ? start_off + 64U : available;
    for (size_t off = start_off; off + 2U <= end_off;) {
      uint16_t h1 = 0U;
      memcpy(&h1, code + off, sizeof(h1));
      if (thumb_is_it(h1)) break;
      Instruction hi{};
      size_t wlen = 2U;
      if (thumb_is_32bit(h1)) {
        if (off + 4U > end_off) break;
        uint16_t h2 = 0U;
        memcpy(&h2, code + off + 2U, sizeof(h2));
        wlen = 4U;
        if (detail::decode_t32(h1, h2, base + static_cast<uint32_t>(off), &hi) != Error::None) {
          break;
        }
      } else if (detail::decode_t16(h1, base + static_cast<uint32_t>(off), &hi) != Error::None) {
        break;
      }
      if (hi.kind == Kind::ThumbBranch16Cond || hi.kind == Kind::ThumbBranch16 ||
          hi.kind == Kind::ThumbCbz || hi.kind == Kind::ThumbBranch32Cond ||
          hi.kind == Kind::ThumbBranch32) {
        const uint32_t rt = hi.target & ~uint32_t{1};
        if (rt >= body_begin && rt < header_pc) return true;
      }
      if (hi.is_terminal) break;
      off += wlen;
    }
    return false;
  };

  size_t offset = 0U;
  while (offset + 2U <= limit) {
    const uint32_t pc = base + static_cast<uint32_t>(offset);
    uint16_t hw1 = 0U;
    memcpy(&hw1, code + offset, sizeof(hw1));
    if (thumb_is_it(hw1)) {
      const unsigned firstcond = (hw1 >> 4U) & 0xfU;
      if (firstcond == 0xfU) return available;
      const unsigned it_count = thumb_it_count(hw1);
      if (firstcond == 0xeU && it_count > 1U) return available;
      size_t span = 2U;
      for (unsigned k = 0U; k != it_count; ++k) {
        if (offset + span + 2U > available) return available;
        const uint32_t sub_pc = base + static_cast<uint32_t>(offset + span);
        uint16_t ihw1 = 0U;
        memcpy(&ihw1, code + offset + span, sizeof(ihw1));
        Instruction sub{};
        size_t sub_w = 2U;
        uint16_t ihw2 = 0U;
        if (thumb_is_32bit(ihw1)) {
          if (offset + span + 4U > available) return available;
          memcpy(&ihw2, code + offset + span + 2U, sizeof(ihw2));
          sub_w = 4U;
          if (detail::decode_t32(ihw1, ihw2, sub_pc, &sub) != Error::None ||
              sub.kind == Kind::ThumbTb32) {
            return available;
          }
        } else {
          if (detail::decode_t16(ihw1, sub_pc, &sub) != Error::None) {
            return available;
          }
        }
        const bool sub_indirect_ldr_pc =
            sub_w == 4U && (ihw1 & 0xfe00U) == 0xf800U && (ihw1 & 0xfU) != 15U &&
            (ihw1 & 0x0010U) != 0U && (ihw1 & 0x0100U) == 0U && ((ihw1 >> 5U) & 3U) == 2U &&
            ((ihw2 >> 12U) & 0xfU) == 15U && !(ihw1 == 0xf85dU && ihw2 == 0xfb04U);
        const bool sub_non_stack_ldm_pc = sub_w == 4U && (ihw1 & 0xfe50U) == 0xe810U &&
                                          (ihw2 & 0x8000U) != 0U && (ihw1 & 0xfU) != 13U;
        const bool sub_indirect_switch =
            (sub_w == 2U && (ihw1 & 0xff80U) == 0x4700U && ((ihw1 >> 3U) & 0xfU) != 14U) ||
            (sub.kind == Kind::ThumbMovPc16 && ((ihw1 & 7U) | ((ihw1 >> 4U) & 8U)) == 15U) ||
            sub_indirect_ldr_pc || sub_non_stack_ldm_pc;
        if (sub_indirect_switch) return available;
        const uint32_t sub_end = sub_pc + static_cast<uint32_t>(sub_w);
        if (sub.access_width != 0U && sub.target >= sub_end && sub.target <= sub_end + 64U &&
            uint64_t{sub.target} + sub.access_width <= avail_end) {
          const uint32_t lit_end = sub.target + sub.access_width;
          if (lit_end > max_lit_end) max_lit_end = lit_end;
        }
        if (sub.kind == Kind::ThumbBranch16Cond || sub.kind == Kind::ThumbBranch16 ||
            sub.kind == Kind::ThumbBranch32Cond || sub.kind == Kind::ThumbBranch32) {
          const uint32_t raw_target = sub.target & ~uint32_t{1};
          if (raw_target > sub_end && uint64_t{raw_target} <= avail_end &&
              raw_target > furthest_fwd) {
            furthest_fwd = raw_target;
          }
        }
        span += sub_w;
      }
      offset += span;
      continue;
    }

    Instruction insn{};
    size_t width = 2U;
    uint16_t hw2 = 0U;
    if (thumb_is_32bit(hw1)) {
      if (offset + 4U > available) return available;
      memcpy(&hw2, code + offset + 2U, sizeof(hw2));
      width = 4U;
      if (detail::decode_t32(hw1, hw2, pc, &insn) != Error::None) return available;
    } else {
      if (detail::decode_t16(hw1, pc, &insn) != Error::None) return available;
    }

    const bool indirect_ldr_pc = width == 4U && (hw1 & 0xfe00U) == 0xf800U && (hw1 & 0xfU) != 15U &&
                                 (hw1 & 0x0010U) != 0U && (hw1 & 0x0100U) == 0U &&
                                 ((hw1 >> 5U) & 3U) == 2U && ((hw2 >> 12U) & 0xfU) == 15U &&
                                 !(hw1 == 0xf85dU && hw2 == 0xfb04U);
    const bool non_stack_ldm_pc =
        width == 4U && (hw1 & 0xfe50U) == 0xe810U && (hw2 & 0x8000U) != 0U && (hw1 & 0xfU) != 13U;
    const bool is_indirect_switch =
        (width == 2U && (hw1 & 0xff80U) == 0x4700U && ((hw1 >> 3U) & 0xfU) != 14U) ||
        (insn.kind == Kind::ThumbMovPc16 && ((hw1 & 7U) | ((hw1 >> 4U) & 8U)) == 15U) ||
        indirect_ldr_pc || non_stack_ldm_pc || insn.kind == Kind::ThumbTb32;
    if (is_indirect_switch) return available;

    const uint32_t cur_end = pc + static_cast<uint32_t>(width);
    if (insn.access_width != 0U && insn.target >= cur_end && insn.target <= cur_end + 64U &&
        uint64_t{insn.target} + insn.access_width <= avail_end) {
      const uint32_t lit_end = insn.target + insn.access_width;
      if (lit_end > max_lit_end) max_lit_end = lit_end;
    }
    const bool is_noncall_branch =
        insn.kind == Kind::ThumbBranch16Cond || insn.kind == Kind::ThumbBranch16 ||
        insn.kind == Kind::ThumbCbz || insn.kind == Kind::ThumbBranch32Cond ||
        insn.kind == Kind::ThumbBranch32;
    if (is_noncall_branch) {
      const uint32_t raw_target = insn.target & ~uint32_t{1};
      if (raw_target > cur_end && uint64_t{raw_target} <= avail_end &&
          ((raw_target - base) & 1U) == 0U) {
        const bool skips_inline_lit = insn.is_terminal && max_lit_end > cur_end &&
                                      raw_target >= max_lit_end && (raw_target - cur_end) <= 64U;
        const bool is_loop_hdr = insn.is_terminal && (raw_target - base) <= 256U &&
                                 has_t32_loop_backedge(cur_end, raw_target);
        if (!insn.is_terminal || pc < furthest_fwd || skips_inline_lit || is_loop_hdr) {
          if (raw_target > furthest_fwd) furthest_fwd = raw_target;
          if (skips_inline_lit) {
            offset = static_cast<size_t>(raw_target - base);
            continue;
          }
        }
      }
    }
    if (insn.is_terminal && pc >= furthest_fwd) {
      return offset + width;
    }
    offset += width;
  }
  return available;
}

bool detect_caller_lr_thunk(const uint8_t* code, size_t available, bool thumb,
                            uint8_t* lr_arg_reg_out, uintptr_t address,
                            uintptr_t* tail_callee_out) {
  if (tail_callee_out != nullptr) *tail_callee_out = 0U;
  if (code == nullptr || lr_arg_reg_out == nullptr) return false;
  const uint32_t base = static_cast<uint32_t>(address & ~uintptr_t{1});
  if (!thumb) {
    if (available < 8U) return false;
    uint32_t w0 = 0;
    uint32_t w1 = 0;
    memcpy(&w0, code, 4U);
    memcpy(&w1, code + 4U, 4U);
    if ((w0 & 0xffff0fffU) == 0xe1a0000eU && (w1 & 0xff000000U) == 0xea000000U) {
      const uint8_t rd = static_cast<uint8_t>((w0 >> 12U) & 0xfU);
      if (rd <= 3U) {
        *lr_arg_reg_out = rd;
        if (tail_callee_out != nullptr && base != 0U) {
          const int32_t delta = sign_extend32((w1 & 0x00ffffffU) << 2U, 26U);
          const uint32_t callee32 = base + 12U + static_cast<uint32_t>(delta);
          *tail_callee_out = callee32;
        }
        return true;
      }
    }
    return false;
  }
  if (available < 4U) return false;
  uint16_t hw0 = 0;
  uint16_t hw1 = 0;
  memcpy(&hw0, code, 2U);
  memcpy(&hw1, code + 2U, 2U);
  size_t off = 0U;
  bool framed_thumb = false;
  if (hw0 == 0xb580U && hw1 == 0x466fU && available >= 10U) {
    framed_thumb = true;
    off = 4U;
    memcpy(&hw0, code + off, 2U);
    memcpy(&hw1, code + off + 2U, 2U);
  }
  if ((hw0 & 0xfff8U) == 0x4670U) {
    const uint8_t rd = static_cast<uint8_t>(hw0 & 0x7U);
    if (rd <= 3U) {
      if (!framed_thumb && (hw1 & 0xf800U) == 0xe000U) {
        *lr_arg_reg_out = rd;
        if (tail_callee_out != nullptr && base != 0U) {
          const int32_t delta = sign_extend32((hw1 & 0x7ffU) << 1U, 12U);
          const uint32_t callee32 = (base + 6U + static_cast<uint32_t>(delta)) | 1U;
          *tail_callee_out = callee32;
        }
        return true;
      }
      if (available >= off + 6U && (hw1 & 0xf800U) == 0xf000U) {
        uint16_t hw2 = 0;
        memcpy(&hw2, code + off + 4U, 2U);
        if (!framed_thumb && (hw2 & 0xd000U) == 0x9000U) {
          *lr_arg_reg_out = rd;
          if (tail_callee_out != nullptr && base != 0U) {
            Instruction b_insn{};
            if (detail::decode_t32(hw1, hw2, base + 2U, &b_insn) == Error::None) {
              *tail_callee_out = b_insn.target;
            }
          }
          return true;
        }
        if (framed_thumb && ((hw2 & 0xd000U) == 0xd000U || (hw2 & 0xd000U) == 0xc000U) &&
            available >= off + 8U) {
          uint16_t ep = 0;
          memcpy(&ep, code + off + 6U, 2U);
          if (ep == 0xbd80U) {
            *lr_arg_reg_out = rd;
            if (tail_callee_out != nullptr && base != 0U) {
              Instruction bl_insn{};
              if (detail::decode_t32(hw1, hw2, base + static_cast<uint32_t>(off + 2U), &bl_insn) ==
                  Error::None) {
                *tail_callee_out = bl_insn.target;
              }
            }
            return true;
          }
        }
      }
    }
  }
  return false;
}

Error analyze_whole_leaf_function(const uint8_t* bytes, size_t symbol_size, uintptr_t address,
                                  size_t min_patch_bytes, bool thumb, WholeFuncPlan* out) {
  if (bytes == nullptr || out == nullptr || symbol_size < (thumb ? 4U : 8U) ||
      symbol_size > kMaxWholeFuncBytes || min_patch_bytes > symbol_size ||
      (!thumb && ((address & 3U) != 0U || (symbol_size & 3U) != 0U)) ||
      (thumb && ((address & 1U) != 0U || (symbol_size & 1U) != 0U)) ||
      address > UINT32_MAX - symbol_size) {
    return Error::InvalidInput;
  }
  *out = WholeFuncPlan{};
  out->thumb = thumb;
  const uint32_t base_addr = static_cast<uint32_t>(address);
  uint32_t furthest_internal = 0U;
  size_t offset = 0U;
  bool seen_excl_load = false;
  bool seen_excl_store = false;
  bool seen_clrex = false;
  uint8_t first_excl = 0xffU;
  uint8_t last_excl = 0U;

  while (offset < symbol_size) {
    if (out->count >= kMaxWholeFuncInsns) return out->error = Error::Capacity;
    Instruction insn{};
    insn.offset = static_cast<uint8_t>(offset);
    const uint32_t cur_addr = base_addr + static_cast<uint32_t>(offset);
    if (!thumb) {
      if (offset + 4U > symbol_size) return out->error = Error::Capacity;
      uint32_t w = 0U;
      memcpy(&w, bytes + offset, sizeof(w));
      Error err = detail::decode_a32(w, cur_addr, &insn);
      const bool excl_uses_pc = ((w >> 16U) & 0xfU) == 15U || ((w >> 12U) & 0xfU) == 15U ||
                                ((w & 0x00100000U) == 0U && (w & 0xfU) == 15U);
      if (err == Error::Unsupported && a32_is_exclusive(w) && !excl_uses_pc) {
        insn = Instruction{};
        insn.offset = static_cast<uint8_t>(offset);
        insn.width = 4U;
        insn.raw = w;
        insn.kind = Kind::Copy;
        const uint8_t idx = out->count;
        if (a32_is_exclusive_load(w)) {
          seen_excl_load = true;
          if (first_excl == 0xffU) first_excl = idx;
          if (idx > last_excl) last_excl = idx;
        } else {
          if (!seen_excl_load) {
            out->failing_offset = static_cast<uint32_t>(offset);
            out->failing_bits = w;
            return out->error = Error::Unsupported;
          }
          seen_excl_store = true;
          if (idx > last_excl) last_excl = idx;
        }
        err = Error::None;
      } else if (w == 0xf57ff01fU) {
        if (seen_excl_load) {
          seen_clrex = true;
          if (out->count > last_excl) last_excl = out->count;
        }
      }
      if (err != Error::None) {
        out->failing_offset = static_cast<uint32_t>(offset);
        out->failing_bits = w;
        return out->error = err;
      }
      const bool is_blx_reg = (w & 0x0ffffff0U) == 0x012fff30U;
      const bool is_bx_non_lr = (w & 0x0ffffff0U) == 0x012fff10U && (w & 0xfU) != 14U;
      const bool is_non_stack_ldm_pc =
          (w & 0x0e108000U) == 0x08108000U && (((w >> 16U) & 0xfU) != 13U);
      const bool writes_pc_mem_alu =
          (insn.kind == Kind::ArmLiteral || insn.kind == Kind::ArmAluPc ||
           insn.kind == Kind::ArmLdrRegPc) &&
          ((w >> 12U) & 0xfU) == 15U;
      if (insn.kind == Kind::ArmBxPc || is_bx_non_lr || is_non_stack_ldm_pc || writes_pc_mem_alu) {
        out->failing_offset = static_cast<uint32_t>(offset);
        out->failing_bits = w;
        return out->error = Error::Unsupported;
      }
      if (insn.kind == Kind::ArmCall || insn.kind == Kind::ArmBlxImm) {
        const uint32_t raw_target = insn.target & ~uint32_t{1};
        if (raw_target >= base_addr &&
            raw_target < base_addr + static_cast<uint32_t>(symbol_size)) {
          out->failing_offset = static_cast<uint32_t>(offset);
          out->failing_bits = w;
          return out->error = Error::Unsupported;
        }
        out->has_calls = true;
      } else if (is_blx_reg) {
        out->has_calls = true;
      }
      if (insn.kind == Kind::ArmLdrRegPc || insn.kind == Kind::ArmAluPc) {
        const uint8_t rx =
            a32_pick_scratch(w, insn.kind == Kind::ArmLdrRegPc && (w & 0x0e000000U) == 0U &&
                                        (w & 0x00100060U) == 0x40U
                                    ? (((w >> 12U) & 0xfU) + 1U)
                                    : 16U);
        if (rx == 0xffU) {
          out->failing_offset = static_cast<uint32_t>(offset);
          out->failing_bits = w;
          return out->error = Error::Unsupported;
        }
      }
      if (insn.kind == Kind::ArmBranch && insn.target >= base_addr &&
          insn.target < base_addr + static_cast<uint32_t>(symbol_size)) {
        if ((insn.target & 3U) != 0U) {
          out->failing_offset = static_cast<uint32_t>(offset);
          out->failing_bits = w;
          return out->error = Error::Unsupported;
        }
        if (insn.target > furthest_internal) furthest_internal = insn.target;
      }
    } else {
      if (offset + 2U > symbol_size) return out->error = Error::Capacity;
      uint16_t hw1 = 0U;
      memcpy(&hw1, bytes + offset, sizeof(hw1));
      if (thumb_is_it(hw1)) {
        const unsigned firstcond = (hw1 >> 4U) & 0xfU;
        if (firstcond == 0xfU) {
          out->failing_offset = static_cast<uint32_t>(offset);
          out->failing_bits = hw1;
          return out->error = Error::Unsupported;
        }
        const unsigned it_count = thumb_it_count(hw1);
        if (firstcond == 0xeU && it_count > 1U) {
          out->failing_offset = static_cast<uint32_t>(offset);
          out->failing_bits = hw1;
          return out->error = Error::Unsupported;
        }
        size_t span = 2U;
        bool all_copy = true;
        Instruction sub[4]{};
        bool sub_sets_flags[4]{};
        size_t sub_off[4]{};
        for (unsigned k = 0U; k < it_count; ++k) {
          if (offset + span + 2U > symbol_size) return out->error = Error::Capacity;
          uint16_t ihw1 = 0U;
          memcpy(&ihw1, bytes + offset + span, sizeof(ihw1));
          const uint32_t inner_addr = base_addr + static_cast<uint32_t>(offset + span);
          sub_off[k] = span;
          if (thumb_is_32bit(ihw1)) {
            if (offset + span + 4U > symbol_size) return out->error = Error::Capacity;
            uint16_t ihw2 = 0U;
            memcpy(&ihw2, bytes + offset + span + 2U, sizeof(ihw2));
            const Error err = detail::decode_t32(ihw1, ihw2, inner_addr, &sub[k]);
            if (err != Error::None) {
              out->failing_offset = static_cast<uint32_t>(offset + span);
              out->failing_bits = (uint32_t{ihw1} << 16U) | ihw2;
              return out->error = err;
            }
            const bool ldr_pc = sub[k].kind == Kind::ThumbLiteral32 &&
                                (sub[k].raw & 0xff7fU) != 0xe95fU &&
                                ((sub[k].raw_hi >> 12U) & 0xfU) == 15U;
            const bool indirect_ldr_pc =
                (ihw1 & 0xfe00U) == 0xf800U && (ihw1 & 0xfU) != 15U && (ihw1 & 0x0010U) != 0U &&
                (ihw1 & 0x0100U) == 0U && ((ihw1 >> 5U) & 3U) == 2U &&
                ((ihw2 >> 12U) & 0xfU) == 15U && !(ihw1 == 0xf85dU && ihw2 == 0xfb04U);
            const bool non_stack_ldm_pc =
                (ihw1 & 0xfe50U) == 0xe810U && (ihw2 & 0x8000U) != 0U && (ihw1 & 0xfU) != 13U;
            if (sub[k].kind == Kind::ThumbTb32 || ldr_pc || indirect_ldr_pc || non_stack_ldm_pc ||
                sub[k].kind == Kind::ThumbBl32 || sub[k].kind == Kind::ThumbBlx32) {
              out->failing_offset = static_cast<uint32_t>(offset + span);
              out->failing_bits = (uint32_t{ihw1} << 16U) | ihw2;
              return out->error = Error::Unsupported;
            }
            sub_sets_flags[k] = thumb_sets_flags_in_it(ihw1, ihw2, true);
            span += 4U;
          } else {
            const Error err = detail::decode_t16(ihw1, inner_addr, &sub[k]);
            if (err != Error::None) {
              out->failing_offset = static_cast<uint32_t>(offset + span);
              out->failing_bits = ihw1;
              return out->error = err;
            }
            const bool is_blx_reg = (ihw1 & 0xff80U) == 0x4780U;
            const bool is_bx_non_lr = (ihw1 & 0xff80U) == 0x4700U && ((ihw1 >> 3U) & 0xfU) != 14U;
            const bool mov_pc =
                sub[k].kind == Kind::ThumbMovPc16 && ((ihw1 & 7U) | ((ihw1 >> 4U) & 8U)) == 15U;
            if (sub[k].kind == Kind::ThumbBxPc || is_blx_reg || is_bx_non_lr || mov_pc) {
              out->failing_offset = static_cast<uint32_t>(offset + span);
              out->failing_bits = ihw1;
              return out->error = Error::Unsupported;
            }
            sub_sets_flags[k] = thumb_sets_flags_in_it(ihw1, 0U, false);
            span += 2U;
          }
          if (sub[k].kind != Kind::Copy) all_copy = false;
        }
        if (span > sizeof(insn.it_bytes)) return out->error = Error::Capacity;
        for (unsigned k = 0U; k < it_count; ++k) {
          const bool is_last = (k + 1U == it_count);
          if (!is_last && (sub_sets_flags[k] || sub[k].is_terminal)) {
            out->failing_offset = static_cast<uint32_t>(offset + sub_off[k]);
            out->failing_bits = sub[k].raw;
            return out->error = Error::Unsupported;
          }
          if (sub[k].kind != Kind::Copy && !thumb_it_pc_rel_supported(sub[k], is_last)) {
            out->failing_offset = static_cast<uint32_t>(offset + sub_off[k]);
            out->failing_bits = sub[k].raw;
            return out->error = Error::Unsupported;
          }
        }
        auto track_it_branch = [&](const Instruction& item) -> bool {
          const Kind ik = item.kind == Kind::ThumbItSingle ? item.it_single_kind : item.kind;
          if (is_direct_branch_kind(ik)) {
            const uint32_t raw_target = item.target & ~uint32_t{1};
            if (raw_target >= base_addr &&
                raw_target < base_addr + static_cast<uint32_t>(symbol_size)) {
              if ((item.target & 1U) == 0U) return false;
              if (raw_target > furthest_internal) furthest_internal = raw_target;
            }
          }
          return true;
        };
        if (all_copy) {
          insn.kind = Kind::ThumbItGroup;
          insn.offset = static_cast<uint8_t>(offset);
          insn.width = static_cast<uint8_t>(span);
          insn.it_cond = static_cast<uint8_t>(firstcond);
          insn.it_count = static_cast<uint8_t>(it_count);
          insn.it_bytes_len = static_cast<uint8_t>(span);
          memcpy(insn.it_bytes, bytes + offset, span);
          insn.is_terminal = (it_count == 1U && firstcond == 0xeU && sub[0].is_terminal);
          out->instructions[out->count++] = insn;
          offset += span;
          if (offset >= min_patch_bytes && insn.is_terminal && cur_addr >= furthest_internal) {
            break;
          }
          continue;
        }
        if (it_count == 1U) {
          insn = sub[0];
          insn.offset = static_cast<uint8_t>(offset);
          insn.width = static_cast<uint8_t>(span);
          insn.it_single_kind = sub[0].kind;
          insn.kind = Kind::ThumbItSingle;
          insn.it_cond = static_cast<uint8_t>(firstcond);
          insn.it_count = 1U;
          insn.is_terminal = (firstcond == 0xeU && sub[0].is_terminal);
          if (!track_it_branch(insn)) {
            out->failing_offset = static_cast<uint32_t>(offset);
            out->failing_bits = hw1;
            return out->error = Error::Unsupported;
          }
          out->instructions[out->count++] = insn;
          offset += span;
          if (offset >= min_patch_bytes && insn.is_terminal && cur_addr >= furthest_internal) {
            break;
          }
          continue;
        }
        if (out->count + it_count > kMaxWholeFuncInsns) return out->error = Error::Capacity;
        for (unsigned k = 0U; k < it_count; ++k) {
          const unsigned cond_k =
              k == 0U ? firstcond : ((firstcond & 0xeU) | ((hw1 >> (4U - k)) & 1U));
          if (cond_k >= 14U) {
            out->failing_offset = static_cast<uint32_t>(offset);
            out->failing_bits = hw1;
            return out->error = Error::Unsupported;
          }
          Instruction item{};
          if (sub[k].kind == Kind::Copy) {
            const uint16_t it1 = static_cast<uint16_t>(0xbf00U | (cond_k << 4U) | 0x8U);
            item.kind = Kind::ThumbItGroup;
            item.offset = static_cast<uint8_t>(offset + (k == 0U ? 0U : sub_off[k]));
            item.width = sub[k].width;
            item.it_cond = static_cast<uint8_t>(cond_k);
            item.it_count = 1U;
            item.it_bytes_len = static_cast<uint8_t>(2U + sub[k].width);
            write_u16(item.it_bytes, 0U, it1);
            memcpy(item.it_bytes + 2U, bytes + offset + sub_off[k], sub[k].width);
          } else {
            item = sub[k];
            item.offset = static_cast<uint8_t>(offset + (k == 0U ? 0U : sub_off[k]));
            item.it_single_kind = sub[k].kind;
            item.kind = Kind::ThumbItSingle;
            item.it_cond = static_cast<uint8_t>(cond_k);
            item.it_count = 1U;
            item.is_terminal = false;
          }
          if (k > 0U) item.it_split_tail = true;
          if (!track_it_branch(item)) {
            out->failing_offset = static_cast<uint32_t>(offset + sub_off[k]);
            out->failing_bits = sub[k].raw;
            return out->error = Error::Unsupported;
          }
          out->instructions[out->count++] = item;
        }
        offset += span;
        continue;
      }
      if (thumb_is_32bit(hw1)) {
        if (offset + 4U > symbol_size) return out->error = Error::Capacity;
        uint16_t hw2 = 0U;
        memcpy(&hw2, bytes + offset + 2U, sizeof(hw2));
        Error err = detail::decode_t32(hw1, hw2, cur_addr, &insn);
        const bool t32_excl_uses_pc =
            (hw1 & 0xfU) == 15U || ((hw2 >> 12U) & 0xfU) == 15U ||
            ((hw1 & 0x0010U) == 0U &&
             (((hw1 & 0xffe0U) == 0xe840U ? ((hw2 >> 8U) & 0xfU) : (hw2 & 0xfU)) == 15U));
        if (err == Error::Unsupported && t32_is_exclusive(hw1, hw2) && !t32_excl_uses_pc) {
          insn = Instruction{};
          insn.offset = static_cast<uint8_t>(offset);
          insn.width = 4U;
          insn.raw = hw1;
          insn.raw_hi = hw2;
          insn.kind = Kind::Copy;
          const uint8_t idx = out->count;
          if (t32_is_exclusive_load(hw1, hw2)) {
            seen_excl_load = true;
            if (first_excl == 0xffU) first_excl = idx;
            if (idx > last_excl) last_excl = idx;
          } else {
            if (!seen_excl_load) {
              out->failing_offset = static_cast<uint32_t>(offset);
              out->failing_bits = (uint32_t{hw1} << 16U) | hw2;
              return out->error = Error::Unsupported;
            }
            seen_excl_store = true;
            if (idx > last_excl) last_excl = idx;
          }
          err = Error::None;
        } else if (hw1 == 0xf3bfU && hw2 == 0x8f2fU) {
          if (seen_excl_load) {
            seen_clrex = true;
            if (out->count > last_excl) last_excl = out->count;
          }
        }
        if (err != Error::None) {
          out->failing_offset = static_cast<uint32_t>(offset);
          out->failing_bits = (uint32_t{hw1} << 16U) | hw2;
          return out->error = err;
        }
        const bool ldr_pc = insn.kind == Kind::ThumbLiteral32 && (insn.raw & 0xff7fU) != 0xe95fU &&
                            ((insn.raw_hi >> 12U) & 0xfU) == 15U;
        const bool indirect_ldr_pc = (hw1 & 0xfe00U) == 0xf800U && (hw1 & 0xfU) != 15U &&
                                     (hw1 & 0x0010U) != 0U && (hw1 & 0x0100U) == 0U &&
                                     ((hw1 >> 5U) & 3U) == 2U && ((hw2 >> 12U) & 0xfU) == 15U &&
                                     !(hw1 == 0xf85dU && hw2 == 0xfb04U);
        const bool non_stack_ldm_pc =
            (hw1 & 0xfe50U) == 0xe810U && (hw2 & 0x8000U) != 0U && (hw1 & 0xfU) != 13U;
        if (insn.kind == Kind::ThumbTb32 || ldr_pc || indirect_ldr_pc || non_stack_ldm_pc) {
          out->failing_offset = static_cast<uint32_t>(offset);
          out->failing_bits = (uint32_t{hw1} << 16U) | hw2;
          return out->error = Error::Unsupported;
        }
        if (insn.kind == Kind::ThumbBl32 || insn.kind == Kind::ThumbBlx32) {
          const uint32_t raw_target = insn.target & ~uint32_t{1};
          if (raw_target >= base_addr &&
              raw_target < base_addr + static_cast<uint32_t>(symbol_size)) {
            out->failing_offset = static_cast<uint32_t>(offset);
            out->failing_bits = (uint32_t{hw1} << 16U) | hw2;
            return out->error = Error::Unsupported;
          }
          out->has_calls = true;
        }
      } else {
        const Error err = detail::decode_t16(hw1, cur_addr, &insn);
        if (err != Error::None) {
          out->failing_offset = static_cast<uint32_t>(offset);
          out->failing_bits = hw1;
          return out->error = err;
        }
        const bool is_blx_reg = (hw1 & 0xff80U) == 0x4780U;
        const bool is_bx_non_lr = (hw1 & 0xff80U) == 0x4700U && ((hw1 >> 3U) & 0xfU) != 14U;
        const bool mov_pc =
            insn.kind == Kind::ThumbMovPc16 && ((hw1 & 7U) | ((hw1 >> 4U) & 8U)) == 15U;
        if (insn.kind == Kind::ThumbBxPc || is_bx_non_lr || mov_pc) {
          out->failing_offset = static_cast<uint32_t>(offset);
          out->failing_bits = hw1;
          return out->error = Error::Unsupported;
        }
        if (is_blx_reg) out->has_calls = true;
      }
      if (insn.kind == Kind::ThumbBranch16Cond || insn.kind == Kind::ThumbBranch16 ||
          insn.kind == Kind::ThumbCbz || insn.kind == Kind::ThumbBranch32Cond ||
          insn.kind == Kind::ThumbBranch32) {
        const uint32_t raw_target = insn.target & ~uint32_t{1};
        if (raw_target >= base_addr &&
            raw_target < base_addr + static_cast<uint32_t>(symbol_size)) {
          if ((insn.target & 1U) == 0U) {
            out->failing_offset = static_cast<uint32_t>(offset);
            out->failing_bits = insn.raw;
            return out->error = Error::Unsupported;
          }
          if (raw_target > furthest_internal) furthest_internal = raw_target;
        }
      }
    }
    insn.offset = static_cast<uint8_t>(offset);
    out->instructions[out->count++] = insn;
    offset += insn.width;
    if (offset >= min_patch_bytes && insn.is_terminal && cur_addr >= furthest_internal) {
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
    const uint32_t excl_lo = base_addr + out->instructions[first_excl].offset;
    const uint32_t excl_hi =
        base_addr + out->instructions[last_excl].offset + out->instructions[last_excl].width;
    for (size_t i = first_excl; i <= last_excl && i < out->count; ++i) {
      const Instruction& ei = out->instructions[i];
      const Kind k = ei.kind == Kind::ThumbItSingle ? ei.it_single_kind : ei.kind;
      const bool is_blx_reg = (!thumb && (ei.raw & 0x0ffffff0U) == 0x012fff30U) ||
                              (thumb && ei.width == 2U && (ei.raw & 0xff87U) == 0x4780U);
      if (k == Kind::ArmCall || k == Kind::ArmBlxImm || k == Kind::ThumbBl32 ||
          k == Kind::ThumbBlx32 || is_blx_reg) {
        out->failing_offset = ei.offset;
        out->failing_bits = ei.raw;
        return out->error = Error::Unsupported;
      }
      if (is_direct_branch_kind(k)) {
        const uint32_t btarget = ei.target & ~uint32_t{1};
        if (btarget < excl_lo || btarget >= excl_hi) {
          out->failing_offset = ei.offset;
          out->failing_bits = ei.raw;
          return out->error = Error::Unsupported;
        }
      }
    }
    out->has_exclusive_ops = true;
    out->first_excl_idx = first_excl;
    out->last_excl_idx = last_excl;
  }
  const size_t code_end = offset;
  for (size_t i = 0U; i != out->count; ++i) {
    const auto& insn = out->instructions[i];
    const Kind k = insn.kind == Kind::ThumbItSingle ? insn.it_single_kind : insn.kind;
    if (insn.access_width != 0U && overlaps(insn.target, insn.access_width, base_addr, code_end)) {
      return out->error = Error::Overlap;
    }
    if ((k == Kind::ArmAdr || k == Kind::ThumbAdr16 || k == Kind::ThumbAdr32) &&
        overlaps(insn.target, 1U, base_addr, code_end)) {
      return out->error = Error::Overlap;
    }
    if (k == Kind::ArmAluPc || k == Kind::ArmLdrRegPc) {
      const uint32_t raw_target = insn.target & ~uint32_t{1};
      const bool alu_writes_pc = (k == Kind::ArmAluPc) && (((insn.raw >> 12U) & 0xfU) == 15U);
      const bool alu_sub = (k == Kind::ArmAluPc) && ((insn.raw & 0x0fe00010U) == 0x00400000U);
      const bool ldr_neg = (k == Kind::ArmLdrRegPc) && ((insn.raw & 0x00800000U) == 0U);
      if (alu_sub || ldr_neg) {
        out->failing_offset = insn.offset;
        out->failing_bits = insn.raw;
        return out->error = Error::Overlap;
      }
      if ((alu_writes_pc || k == Kind::ArmLdrRegPc) && raw_target >= base_addr &&
          raw_target < base_addr + code_end) {
        out->failing_offset = insn.offset;
        out->failing_bits = insn.raw;
        return out->error = Error::Overlap;
      }
    }
    if (is_direct_branch_kind(k)) {
      const uint32_t raw_target = insn.target & ~uint32_t{1};
      if (raw_target >= base_addr && raw_target < base_addr + static_cast<uint32_t>(symbol_size)) {
        bool lands_on_insn = false;
        for (size_t j = 0U; j != out->count; ++j) {
          if (raw_target == base_addr + out->instructions[j].offset &&
              !out->instructions[j].it_split_tail) {
            lands_on_insn = true;
            break;
          }
        }
        if (!lands_on_insn) {
          out->failing_offset = insn.offset;
          out->failing_bits = insn.raw;
          return out->error = Error::Unsupported;
        }
      }
    }
  }
  out->copied_size = static_cast<uint16_t>(code_end);
  out->symbol_size = static_cast<uint16_t>(symbol_size);
  out->needs_continuation = false;
  return Error::None;
}

Error plan_whole_leaf_function(const uint8_t* bytes, size_t symbol_size, uintptr_t source_address,
                               uintptr_t destination, size_t capacity, size_t min_patch_bytes,
                               bool thumb, WholeFuncPlan* out) {
  const Error analyzed =
      analyze_whole_leaf_function(bytes, symbol_size, source_address, min_patch_bytes, thumb, out);
  if (analyzed != Error::None) return analyzed;
  const uint32_t src = static_cast<uint32_t>(source_address);
  const uint32_t dst = static_cast<uint32_t>(destination);
  if (capacity < 8U || destination > UINT32_MAX - capacity || (!thumb && (dst & 3U) != 0U) ||
      (thumb && (dst & 1U) != 0U)) {
    return out->error = Error::Capacity;
  }
  uint8_t min_body[kMaxWholeFuncInsns]{};
  for (size_t i = 0U; i != out->count; ++i) {
    min_body[i] = out->instructions[i].width;
    out->lengths[i] = out->instructions[i].width;
  }

  for (unsigned pass = 0U; pass != 72U; ++pass) {
    bool changed = false;
    uint16_t cursor = 0U;
    for (size_t i = 0U; i != out->count; ++i) {
      out->offsets[i] = cursor;
      cursor = static_cast<uint16_t>(cursor + out->lengths[i]);
    }
    uint16_t next_cursor = 0U;
    for (size_t i = 0U; i != out->count; ++i) {
      const auto& insn = out->instructions[i];
      const Kind k = insn.kind == Kind::ThumbItSingle ? insn.it_single_kind : insn.kind;
      uint8_t body = compute_body_length(*out, i, src, dst);
      if (body < min_body[i]) body = min_body[i];
      if (body != min_body[i]) {
        min_body[i] = body;
        changed = true;
      }
      const uint32_t at = dst + next_cursor;
      const uint8_t pad =
          (thumb && !is_thumb_direct_short_body(k, body) && (at & 2U) != 0U) ? 2U : 0U;
      const uint8_t len = static_cast<uint8_t>(body + pad);
      if (len != out->lengths[i] || next_cursor != out->offsets[i]) {
        out->lengths[i] = len;
        changed = true;
      }
      next_cursor = static_cast<uint16_t>(next_cursor + len);
    }
    if (!changed) {
      if (cursor > capacity) return out->error = Error::Capacity;
      if (out->has_exclusive_ops) {
        for (size_t i = out->first_excl_idx; i <= out->last_excl_idx && i < out->count; ++i) {
          if (out->lengths[i] != out->instructions[i].width) {
            out->failing_offset = out->instructions[i].offset;
            out->failing_bits = out->instructions[i].raw;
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

Error emit_whole_leaf_function(const WholeFuncPlan& plan, uintptr_t source_address,
                               uintptr_t destination, uint8_t* out, size_t capacity) {
  return emit_impl(plan, source_address, destination, out, capacity);
}

}  // namespace yukiihook::arm32
