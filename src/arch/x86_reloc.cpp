// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Rouyashiki <https://rouyashiki.org>

#include <algorithm>
#include <array>
#include <cstring>

#include "arch/x86.hpp"

namespace yukiihook::arch::x86 {
namespace {

// Intel SDM Vol. 2, Ch. 2 and the individual opcode descriptions.
enum class Form : uint8_t {
  Invalid,
  Plain,
  ModRm,
  MemoryOnly,
  VectorMove,
  PackedCompare,
  MoveMask,
  ModRmImm8,
  ModRmImmZ,
  Imm8,
  Imm16,
  ImmZ,
  MovImm,
  Moffs,
  Enter,
  Rel8,
  RelNear,
  GroupF6,
  GroupF7
};

constexpr std::array<Form, 256> primary_formats() noexcept {
  std::array<Form, 256> forms{};
  auto range = [&](unsigned first, unsigned last, Form form) {
    for (unsigned i = first; i <= last; ++i) forms[i] = form;
  };
  for (unsigned base = 0; base < 0x40; base += 8) {
    range(base, base + 3, Form::ModRm);
    forms[base + 4] = Form::Imm8;
    forms[base + 5] = Form::ImmZ;
  }
  range(0x40, 0x61, Form::Plain);
  forms[0x62] = forms[0x63] = Form::ModRm;
  forms[0x68] = Form::ImmZ;
  forms[0x69] = Form::ModRmImmZ;
  forms[0x6a] = Form::Imm8;
  forms[0x6b] = Form::ModRmImm8;
  range(0x6c, 0x6f, Form::Plain);
  range(0x70, 0x7f, Form::Rel8);
  forms[0x80] = forms[0x82] = forms[0x83] = Form::ModRmImm8;
  forms[0x81] = Form::ModRmImmZ;
  range(0x84, 0x8f, Form::ModRm);
  range(0x90, 0x99, Form::Plain);
  range(0x9b, 0x9f, Form::Plain);
  range(0xa0, 0xa3, Form::Moffs);
  range(0xa4, 0xa7, Form::Plain);
  forms[0xa8] = Form::Imm8;
  forms[0xa9] = Form::ImmZ;
  range(0xaa, 0xaf, Form::Plain);
  range(0xb0, 0xb7, Form::Imm8);
  range(0xb8, 0xbf, Form::MovImm);
  forms[0xc0] = forms[0xc1] = forms[0xc6] = Form::ModRmImm8;
  forms[0xc2] = Form::Imm16;
  forms[0xc3] = forms[0xc9] = forms[0xcc] = Form::Plain;
  forms[0xc4] = forms[0xc5] = Form::ModRm;
  forms[0xc7] = Form::ModRmImmZ;
  forms[0xc8] = Form::Enter;
  forms[0xcd] = Form::Imm8;
  range(0xd0, 0xd3, Form::ModRm);
  forms[0xd7] = Form::Plain;
  range(0xd8, 0xdf, Form::ModRm);
  range(0xe0, 0xe3, Form::Rel8);
  forms[0xe8] = forms[0xe9] = Form::RelNear;
  forms[0xeb] = Form::Rel8;
  forms[0xf5] = Form::Plain;
  forms[0xf6] = Form::GroupF6;
  forms[0xf7] = Form::GroupF7;
  range(0xf8, 0xfd, Form::Plain);
  forms[0xfe] = forms[0xff] = Form::ModRm;
  return forms;
}

constexpr auto kPrimary = primary_formats();

constexpr bool is_packed_simd_int_modrm(uint8_t op) noexcept {
  return (op >= 0x60 && op <= 0x63) || (op >= 0x67 && op <= 0x6b) || op == 0xd4 || op == 0xd5 ||
         (op >= 0xd8 && op <= 0xdf) || op == 0xe0 || (op >= 0xe3 && op <= 0xe5) ||
         (op >= 0xe8 && op <= 0xef) || (op >= 0xf4 && op <= 0xf6) || (op >= 0xf8 && op <= 0xfe);
}

constexpr bool is_simd_var_shift_modrm(uint8_t op) noexcept {
  return (op >= 0xd1 && op <= 0xd3) || op == 0xe1 || op == 0xe2 || (op >= 0xf1 && op <= 0xf3);
}

constexpr bool evex_supports_int_broadcast(uint8_t op, bool wide) noexcept {
  if (op == 0x62 || op == 0x6a || op == 0xfa || op == 0xfe) return !wide;
  if (op == 0xd4 || op == 0xf4 || op == 0xfb) return wide;
  return false;
}

struct Cursor {
  const uint8_t* bytes;
  size_t limit;
  uint8_t pos = 0;

  bool take(uint8_t& byte) noexcept {
    if (pos == limit) return false;
    byte = bytes[pos++];
    return true;
  }
  bool skip(uint8_t size) noexcept {
    if (size > limit - pos) return false;
    pos += size;
    return true;
  }
  [[nodiscard]] Error exhausted() const noexcept {
    return limit == kMaxInsnSize ? Error::kUnsupportedInstruction : Error::kTruncated;
  }
};

struct Prefixes {
  uint8_t rex = 0;
  uint8_t segment = 0;
  uint8_t rep = 0;
  uint8_t pp = 0;                 // None, 66, F3, F2 in vector-prefix order.
  uint8_t vector_operand = 0x78;  // Contains encoded vvvv, L, and W (0 for two-byte VEX).
  uint8_t evex_p2 = 0;
  bool extends_mask_reg = false;
  bool lock = false;
  bool operand_override = false;
  bool address_override = false;
  bool forbids_vector = false;
  bool extended_reg = false;
  bool extended_index = false;
};

bool take_prefix(uint8_t byte, Mode mode, Prefixes& p) noexcept {
  switch (byte) {
    case 0x26:
    case 0x2e:
    case 0x36:
    case 0x3e:
    case 0x64:
    case 0x65:
      p.segment = byte;
      break;
    case 0x67:
      p.address_override = true;
      break;
    case 0x66:
      p.operand_override = p.forbids_vector = true;
      break;
    case 0xf0:
      p.lock = p.forbids_vector = true;
      break;
    case 0xf2:
    case 0xf3:
      p.rep = byte;
      p.forbids_vector = true;
      break;
    default:
      if (mode != Mode::kX64 || byte < 0x40 || byte > 0x4f) return false;
      p.rex = byte;
      p.forbids_vector = true;
      return true;
  }
  p.rex = 0;  // A REX before a legacy prefix has no effect.
  return true;
}

Error read_opcode(Cursor& c, Mode mode, Prefixes& p, DecodedInsn& d) noexcept {
  uint8_t op;
  do {
    if (!c.take(op)) return c.exhausted();
  } while (take_prefix(op, mode, p));
  p.extended_reg = (p.rex & 4U) != 0;
  p.extended_index = (p.rex & 2U) != 0;
  p.pp = p.rep == 0xf3 ? 2 : (p.rep == 0xf2 ? 3 : (p.operand_override ? 1 : 0));

  if (op == 0x0f) {
    d.map = 1;
    if (!c.take(op)) return c.exhausted();
    if (op == 0x38 || op == 0x3a) {
      d.map = op == 0x38 ? 2 : 3;
      if (!c.take(op)) return c.exhausted();
    }
  } else if (op == 0xc4 || op == 0xc5 || op == 0x62 || op == 0x8f) {
    if (c.pos == c.limit) return c.exhausted();
    const uint8_t p0 = c.bytes[c.pos];
    if (op == 0x8f) {
      if ((p0 & 31U) >= 8U) return Error::kUnsupportedInstruction;  // AMD XOP, not POP.
    } else if (mode == Mode::kX64 || (p0 & 0xc0U) == 0xc0U) {
      if (p.forbids_vector) return Error::kUnsupportedInstruction;
      ++c.pos;
      d.encoding = op == 0x62 ? Encoding::kEvex : Encoding::kVex;
      d.map = 1;
      p.extended_reg = mode == Mode::kX64 && (p0 & 0x80U) == 0;
      uint8_t controls = p0 & 0x7fU;
      if (op != 0xc5) {
        d.map = p0 & (op == 0x62 ? 15U : 31U);
        if (d.map < 1 || d.map > 3) return Error::kUnsupportedInstruction;
        if (!c.take(controls)) return c.exhausted();
        p.extended_index = mode == Mode::kX64 && (p0 & 0x40U) == 0;
        if (op == 0x62) {
          if ((controls & 4U) == 0) return Error::kUnsupportedInstruction;
          if (!c.take(p.evex_p2)) return c.exhausted();
          if (mode == Mode::kX86 && (p.evex_p2 & 8U) == 0) return Error::kUnsupportedInstruction;
          p.extends_mask_reg = (p0 & 0x90U) != 0x90U;
        }
      }
      p.vector_operand = controls;
      p.pp = controls & 3U;
      if (!c.take(op)) return c.exhausted();
    }
  }
  d.opcode = op;
  return Error::kNone;
}

constexpr bool is_scalar_vector_move_valid(const DecodedInsn& d, const Prefixes& p) noexcept {
  if (d.encoding == Encoding::kLegacy) return true;
  if ((p.vector_operand & 0x78U) != 0x78U) return false;
  if (d.encoding == Encoding::kVex) return (p.vector_operand & 4U) == 0;
  return p.evex_p2 == 0x08U;
}

Form opcode_format(const DecodedInsn& d, Mode mode, const Prefixes& p) noexcept {
  const uint8_t op = d.opcode;
  if (d.map == 0) {
    if (mode == Mode::kX64 && (op == 0x60 || op == 0x61 || op == 0x82)) return Form::Invalid;
    return kPrimary[op];
  }
  const bool legacy = d.encoding == Encoding::kLegacy;
  if (d.map == 1 && legacy) {
    if (op == 0x05 || op == 0x0b || op == 0x31 || op == 0x34 || op == 0xa2 ||
        (op >= 0xc8 && op <= 0xcf))
      return Form::Plain;
    if (op >= 0x80 && op <= 0x8f) return Form::RelNear;
    if ((op >= 0x40 && op <= 0x4f) || (op >= 0x90 && op <= 0x9f)) return Form::ModRm;
    if (op == 0xb8 && p.rep == 0xf3) return Form::ModRm;
    if ((op == 0xbc || op == 0xbd) && (p.rep == 0 || p.rep == 0xf3)) return Form::ModRm;
    switch (op) {
      case 0x0f:
      case 0xa4:
      case 0xac:
      case 0xba:
        return Form::ModRmImm8;
      case 0x1e:
      case 0x1f:
      case 0xa3:
      case 0xa5:
      case 0xab:
      case 0xad:
      case 0xae:
      case 0xaf:
      case 0xb0:
      case 0xb1:
      case 0xb3:
      case 0xb6:
      case 0xb7:
      case 0xbb:
      case 0xbe:
      case 0xbf:
      case 0xc0:
      case 0xc1:
      case 0xc7:
        return Form::ModRm;
      default:
        break;
    }
  }
  if (legacy && d.map == 2 && (op == 0xf0 || op == 0xf1)) {
    // CRC32 uses F2 and may also use 66 for a word source. MOVBE requires memory.
    if (p.rep == 0xf2) return Form::ModRm;
    return p.rep == 0 ? Form::MemoryOnly : Form::Invalid;
  }
  // Use explicit SIMD families. Other maps and prefix-dependent immediate layouts stay unknown.
  if (legacy && p.operand_override && p.rep != 0) return Form::Invalid;
  const bool not_evex = d.encoding != Encoding::kEvex;
  const bool unused_vvvv = legacy || (p.vector_operand & 0x78U) == 0x78U;
  const bool vex_l0 = legacy || (p.vector_operand & 4U) == 0;
  if (d.map == 1) {
    if (op == 0x10 || op == 0x11 || (p.pp <= 1 && (op == 0x28 || op == 0x29)))
      return Form::VectorMove;
    if (not_evex && (op == 0x13 || op == 0x17) && p.pp <= 1 && unused_vvvv && vex_l0)
      return Form::MemoryOnly;
    if (not_evex && (op == 0x12 || op == 0x16)) {
      if (p.pp == 0 && vex_l0) return Form::ModRm;
      if (p.pp == 1 && vex_l0) return Form::MemoryOnly;
      if ((p.pp == 2 || (op == 0x12 && p.pp == 3)) && unused_vvvv) return Form::ModRm;
    }
    if (not_evex && (op == 0x14 || op == 0x15) && p.pp <= 1) return Form::ModRm;
    if (not_evex && (op == 0x2e || op == 0x2f) && p.pp <= 1 && unused_vvvv && vex_l0)
      return Form::ModRm;
    if (op == 0x2a && ((legacy && p.pp <= 1) || (not_evex && p.pp >= 2 && vex_l0)))
      return Form::ModRm;
    if ((op == 0x2c || op == 0x2d) &&
        ((legacy && p.pp <= 1) || (not_evex && p.pp >= 2 && unused_vvvv && vex_l0)))
      return Form::ModRm;
    if (not_evex && op == 0x51 && (p.pp >= 2 || unused_vvvv) && (p.pp <= 1 || vex_l0))
      return Form::ModRm;
    if (not_evex && (op == 0x52 || op == 0x53) &&
        ((p.pp == 0 && unused_vvvv) || (p.pp == 2 && vex_l0)))
      return Form::ModRm;
    if (op == 0x58 || op == 0x59 || (op >= 0x5c && op <= 0x5f)) return Form::ModRm;
    if (p.pp <= 1 && op >= 0x54 && op <= 0x57) return Form::ModRm;
    if (not_evex && op == 0x5a && ((p.pp <= 1 && unused_vvvv) || (p.pp >= 2 && vex_l0)))
      return Form::ModRm;
    if (not_evex && op == 0x5b && p.pp <= 2 && unused_vvvv) return Form::ModRm;
    const bool mmx_or_66 = (legacy && p.pp == 0) || p.pp == 1;
    if ((op == 0x6f || op == 0x7f) &&
        (mmx_or_66 || p.pp == 2 || (d.encoding == Encoding::kEvex && p.pp == 3)))
      return Form::VectorMove;
    if (((op >= 0x64 && op <= 0x66) || (op >= 0x74 && op <= 0x76)) && mmx_or_66)
      return Form::PackedCompare;
    if (not_evex && op >= 0x71 && op <= 0x73 && mmx_or_66) return Form::ModRmImm8;
    if (op == 0xd7 && mmx_or_66 && not_evex) return Form::MoveMask;
    if ((op == 0x6c || op == 0x6d) && p.pp == 1) return Form::ModRm;
    if (op == 0xd6 && p.pp == 1 && is_scalar_vector_move_valid(d, p) &&
        (not_evex || (p.vector_operand & 0x80U) != 0))
      return Form::ModRm;
    if (op == 0x6e && mmx_or_66 && is_scalar_vector_move_valid(d, p)) return Form::ModRm;
    if (op == 0x7e && (mmx_or_66 || p.pp == 2) && is_scalar_vector_move_valid(d, p) &&
        (p.pp != 2 || not_evex || (p.vector_operand & 0x80U) != 0))
      return Form::ModRm;
    if (is_packed_simd_int_modrm(op) && mmx_or_66) return Form::ModRm;
    if (not_evex && is_simd_var_shift_modrm(op) && mmx_or_66) return Form::ModRm;
    if (not_evex && op == 0xc4 && mmx_or_66 && vex_l0) return Form::ModRmImm8;
    if (not_evex && op == 0xc5 && mmx_or_66 && unused_vvvv && vex_l0) return Form::ModRmImm8;
    if (op == 0xc2 || (op == 0xc6 && p.pp <= 1) || (op == 0x70 && (legacy || p.pp != 0)))
      return Form::ModRmImm8;
    if (op == 0x77 && p.pp == 0 && d.encoding == Encoding::kVex) return Form::Plain;
  }
  if (p.pp == 1) {
    if (d.map == 2 && op == 0x29) return Form::PackedCompare;
    if (d.map == 2 && (op == 0x00 || (op == 0x17 && d.encoding != Encoding::kEvex) || op == 0x40))
      return Form::ModRm;
    if (d.map == 3 && (op == 0x08 || op == 0x09 || op == 0x0a || op == 0x0b || op == 0x0f ||
                       (op >= 0x0c && op <= 0x0e && d.encoding != Encoding::kEvex)))
      return Form::ModRmImm8;
  }
  return Form::Invalid;
}

bool has_modrm(Form form) noexcept {
  return form == Form::ModRm || form == Form::MemoryOnly || form == Form::ModRmImm8 ||
         form == Form::ModRmImmZ || form == Form::VectorMove || form == Form::PackedCompare ||
         form == Form::MoveMask || form == Form::GroupF6 || form == Form::GroupF7;
}

bool valid_modrm(Form form, const DecodedInsn& d, uint8_t modrm, uint8_t group,
                 const Prefixes& p) noexcept {
  const bool register_operand = modrm >= 0xc0;
  if (form == Form::MemoryOnly) return !register_operand;
  const bool unused_vvvv = (p.vector_operand & 0x78U) == 0x78U;
  if (form == Form::MoveMask) return register_operand && unused_vvvv;
  if (d.encoding == Encoding::kEvex) {
    const bool allows_er =
        register_operand && d.map == 1 &&
        (d.opcode == 0x58 || d.opcode == 0x59 || d.opcode == 0x5c || d.opcode == 0x5e);
    const bool allows_sae =
        register_operand &&
        ((d.map == 1 && (d.opcode == 0x5d || d.opcode == 0x5f || d.opcode == 0xc2)) ||
         (d.map == 3 && d.opcode >= 0x08 && d.opcode <= 0x0b));
    const bool evex_b = (p.evex_p2 & 0x10U) != 0;
    if ((p.evex_p2 & 0x60U) == 0x60U && !(allows_er && evex_b)) return false;
    if (form != Form::VectorMove && form != Form::PackedCompare) {
      if (register_operand && evex_b && !allows_er && !allows_sae) return false;
      if (!register_operand && evex_b && d.map == 1 && is_packed_simd_int_modrm(d.opcode) &&
          !evex_supports_int_broadcast(d.opcode, (p.vector_operand & 0x80U) != 0)) {
        return false;
      }
    }
    if (d.map == 1 && d.opcode == 0xc2) {
      const bool zeroing = (p.evex_p2 & 0x80U) != 0;
      const bool wide = (p.vector_operand & 0x80U) != 0;
      const bool double_precision = p.pp == 1 || p.pp == 3;
      if (zeroing || p.extends_mask_reg || wide != double_precision) return false;
      if (p.pp >= 2 && evex_b && !register_operand) return false;
    }
  }
  if (form == Form::VectorMove || form == Form::PackedCompare) {
    // Only the register form of VMOVSS/VMOVSD uses vvvv to supply the upper XMM bits.
    const bool scalar_merge =
        register_operand && (d.opcode == 0x10 || d.opcode == 0x11) && p.pp >= 2;
    if (form == Form::VectorMove && !scalar_merge && !unused_vvvv) return false;
    if (d.encoding != Encoding::kEvex) return true;
    const bool zeroing = (p.evex_p2 & 0x80U) != 0;
    const bool broadcast = (p.evex_p2 & 0x10U) != 0;
    const bool wide = (p.vector_operand & 0x80U) != 0;
    if (form == Form::VectorMove) {
      if (broadcast || (!scalar_merge && (p.evex_p2 & 8U) == 0)) return false;
      const bool integer_move = d.opcode == 0x6f || d.opcode == 0x7f;
      const bool double_precision = p.pp == 1 || p.pp == 3;
      if (!integer_move && wide != double_precision) return false;
      const bool memory_store =
          !register_operand && (d.opcode == 0x11 || d.opcode == 0x29 || d.opcode == 0x7f);
      return !zeroing || (!memory_store && (p.evex_p2 & 7U) != 0);
    }
    // The destination is k0..k7. Only dword and qword memory sources allow broadcast.
    if (zeroing || p.extends_mask_reg) return false;
    if (d.map == 1 && d.opcode != 0x66 && d.opcode != 0x76) return !broadcast;
    return wide == (d.map == 2) && (!broadcast || !register_operand);
  }
  if (d.map == 1 && d.encoding != Encoding::kEvex) {
    if (d.opcode == 0x71 || d.opcode == 0x72) {
      return register_operand && (group == 2 || group == 4 || group == 6);
    }
    if (d.opcode == 0x73) {
      return register_operand &&
             (group == 2 || group == 6 || (p.pp == 1 && (group == 3 || group == 7)));
    }
    if (d.opcode == 0xc5) return register_operand;
  }
  if (d.map == 1 && d.encoding == Encoding::kLegacy) {
    if (d.opcode == 0x1e) return p.rep == 0xf3 && (modrm == 0xfa || modrm == 0xfb);
    if (d.opcode == 0x1f) return group == 0;
    if (d.opcode == 0xae) {
      if (p.rep != 0) return false;
      if (p.operand_override) return !register_operand && (group == 6 || group == 7);
      return register_operand ? (group >= 5) : (group == 2 || group == 3 || group == 7);
    }
    if (d.opcode == 0xba) return group >= 4;
    if (d.opcode == 0xc7) {
      if (p.rep != 0) return false;
      return register_operand ? (group == 6 || group == 7) : (!p.operand_override && group == 1);
    }
  }
  if (d.map != 0) return true;
  switch (d.opcode) {
    case 0x62:
    case 0x8d:
    case 0xc4:
    case 0xc5:
      return modrm < 0xc0;
    case 0x8c:
      return group < 6;
    case 0x8e:
      return group < 6 && group != 1;
    case 0x8f:
    case 0xc6:
    case 0xc7:
      return group == 0;
    case 0xfe:
      return group <= 1;
    case 0xff:
      return group <= 6 && group != 3 && group != 5;
    default:
      return true;
  }
}

Error read_modrm(Cursor& c, Mode mode, Form form, const Prefixes& p, DecodedInsn& d, uint8_t& group,
                 bool& fixed_address) noexcept {
  d.modrm_offset = c.pos;
  uint8_t modrm;
  if (!c.take(modrm)) return c.exhausted();
  const unsigned mod = modrm >> 6U;
  const unsigned rm = modrm & 7U;
  group = (modrm >> 3U) & 7U;
  if (!valid_modrm(form, d, modrm, group, p)) return Error::kUnsupportedInstruction;
  if (mod == 3) return Error::kNone;
  if (d.address_size == 2) {
    fixed_address = mod == 0 && rm == 6;
  } else if (rm == 4) {
    d.sib_offset = c.pos;
    uint8_t sib;
    if (!c.take(sib)) return c.exhausted();
    if (mod == 0 && (sib & 7U) == 5) {
      d.disp_size = 4;
      fixed_address = ((sib >> 3U) & 7U) == 4 && !p.extended_index;
    }
  } else if (rm == 5 && mod == 0) {
    fixed_address = true;
    d.is_rip_relative = mode == Mode::kX64;
  }
  if (mod == 1) d.disp_size = 1;
  if (fixed_address || mod == 2) d.disp_size = d.address_size == 2 ? 2 : 4;
  if (d.disp_size != 0) {
    d.disp_offset = c.pos;
    if (!c.skip(d.disp_size)) return c.exhausted();
  }
  return Error::kNone;
}

bool supported_lock(const DecodedInsn& d, uint8_t group, bool memory) noexcept {
  if (!memory) return false;
  const uint8_t op = d.opcode;
  if (d.map == 0) {
    if (op < 0x38) return (op & 7U) <= 1;
    if (op >= 0x80 && op <= 0x83) return group != 7;
    if (op == 0xf6 || op == 0xf7) return group == 2 || group == 3;
    return op == 0x86 || op == 0x87 || ((op == 0xfe || op == 0xff) && group <= 1);
  }
  return d.map == 1 &&
         (op == 0xb0 || op == 0xb1 || op == 0xab || op == 0xb3 || op == 0xbb || op == 0xc0 ||
          op == 0xc1 || (op == 0xba && group >= 5) || (op == 0xc7 && group == 1));
}

uint8_t immediate_size(Form form, const DecodedInsn& d, uint8_t operand_size,
                       uint8_t group) noexcept {
  const uint8_t z = operand_size == 2 ? 2 : 4;
  switch (form) {
    case Form::Imm8:
    case Form::ModRmImm8:
    case Form::Rel8:
      return 1;
    case Form::Imm16:
      return 2;
    case Form::Enter:
      return 3;
    case Form::ImmZ:
    case Form::ModRmImmZ:
    case Form::RelNear:
      return z;
    case Form::MovImm:
      return operand_size;
    case Form::Moffs:
      return d.address_size;
    case Form::GroupF6:
      return group <= 1 ? 1 : 0;
    case Form::GroupF7:
      return group <= 1 ? z : 0;
    default:
      return 0;
  }
}

uint64_t load_le(const uint8_t* bytes, uint8_t size) noexcept {
  uint64_t value = 0;
  for (unsigned i = 0; i < size; ++i) value |= uint64_t{bytes[i]} << (8U * i);
  return value;
}

uint64_t width_mask(uint8_t size) noexcept {
  switch (size) {
    case 1:
      return UINT8_MAX;
    case 2:
      return UINT16_MAX;
    case 4:
      return UINT32_MAX;
    case 8:
      return UINT64_MAX;
    default:
      return 0;
  }
}

constexpr bool is_wide_scalar_prefix(Mode mode, const DecodedInsn& d, const Prefixes& p) noexcept {
  return mode == Mode::kX64 &&
         (d.encoding == Encoding::kLegacy ? (p.rex & 8U) != 0 : (p.vector_operand & 0x80U) != 0);
}

uint8_t vector_memory_size(const DecodedInsn& d, Mode mode, const Prefixes& p) noexcept {
  uint8_t vec_bytes = 16U;
  if (d.encoding == Encoding::kVex) {
    vec_bytes = (p.vector_operand & 4U) != 0 ? 32U : 16U;
  } else if (d.encoding == Encoding::kEvex) {
    const uint8_t ll = (p.evex_p2 >> 5U) & 3U;
    vec_bytes = ll == 0 ? 16U : (ll == 1 ? 32U : 64U);
  }
  const uint8_t scalar_width = ((p.vector_operand & 0x80U) != 0) ? 8U : 4U;
  const bool evex_broadcast = d.encoding == Encoding::kEvex && (p.evex_p2 & 0x10U) != 0;
  const uint8_t op = d.opcode;
  if (d.map == 1) {
    if (op == 0x10 || op == 0x11) {
      if (p.pp == 2) return 4U;
      if (p.pp == 3) return 8U;
      return vec_bytes;
    }
    if (op == 0x13 || op == 0x17) return 8U;
    if (op == 0x12) {
      if (p.pp <= 1) return 8U;
      if (p.pp == 2) return vec_bytes;
      return (d.encoding == Encoding::kVex && (p.vector_operand & 4U) != 0) ? 32U : 8U;
    }
    if (op == 0x16) return p.pp == 2 ? vec_bytes : 8U;
    if (op == 0x14 || op == 0x15 || op == 0x28 || op == 0x29 || op == 0x5b) return vec_bytes;
    if (op == 0x2a) return p.pp <= 1 ? 8U : (is_wide_scalar_prefix(mode, d, p) ? 8U : 4U);
    if (op == 0x2c || op == 0x2d) {
      return p.pp == 0 ? 8U : (p.pp == 1 ? 16U : (p.pp == 2 ? 4U : 8U));
    }
    if (op == 0x2e || op == 0x2f) return p.pp == 1 ? 8U : 4U;
    if ((op >= 0x51 && op <= 0x59) || (op >= 0x5c && op <= 0x5f) || op == 0xc2) {
      if (p.pp == 2) return 4U;
      if (p.pp == 3) return 8U;
      if (evex_broadcast) return p.pp == 1 ? 8U : 4U;
      return vec_bytes;
    }
    if (op == 0x5a) {
      return p.pp == 0 ? static_cast<uint8_t>(vec_bytes / 2U)
                       : (p.pp == 1 ? vec_bytes : (p.pp == 2 ? 4U : 8U));
    }
    if (op == 0xc4) return 2U;
    if (op == 0xc6) {
      if (evex_broadcast) return p.pp == 1 ? 8U : 4U;
      return vec_bytes;
    }
    if (op == 0x6f || op == 0x7f) {
      if (d.encoding == Encoding::kLegacy && p.pp == 0) return 8U;
      return vec_bytes;
    }
    if (op == 0x70) {
      if (d.encoding == Encoding::kLegacy && p.pp == 0) return 8U;
      if (evex_broadcast && p.pp == 1) return 4U;
      return vec_bytes;
    }
    if (op == 0x64 || op == 0x65 || op == 0x74 || op == 0x75) {
      if (d.encoding == Encoding::kLegacy && p.pp == 0) return 8U;
      return vec_bytes;
    }
    if (op == 0x66 || op == 0x76) {
      if (d.encoding == Encoding::kLegacy && p.pp == 0) return 8U;
      if (evex_broadcast) return 4U;
      return vec_bytes;
    }
    if (op == 0x6e) return is_wide_scalar_prefix(mode, d, p) ? 8U : 4U;
    if (op == 0x7e) return (p.pp == 2 || is_wide_scalar_prefix(mode, d, p)) ? 8U : 4U;
    if (op == 0xd6) return 8U;
    if (is_simd_var_shift_modrm(op)) {
      return (d.encoding == Encoding::kLegacy && p.pp == 0) ? 8U : 16U;
    }
    if (op == 0x6c || op == 0x6d || is_packed_simd_int_modrm(op)) {
      if (d.encoding == Encoding::kLegacy && p.pp == 0) return op <= 0x62U ? 4U : 8U;
      if (evex_broadcast) return scalar_width;
      return vec_bytes;
    }
  } else if (d.map == 2 && p.pp == 1) {
    if (op == 0x29) return evex_broadcast ? 8U : vec_bytes;
    if (op == 0x40) return evex_broadcast ? scalar_width : vec_bytes;
    if (op == 0x00 || op == 0x17) return vec_bytes;
  } else if (d.map == 3 && p.pp == 1) {
    if (op == 0x0a) return 4U;
    if (op == 0x0b) return 8U;
    if (op == 0x08) return evex_broadcast ? 4U : vec_bytes;
    if (op == 0x09) return evex_broadcast ? 8U : vec_bytes;
    if (op >= 0x0c && op <= 0x0f) return vec_bytes;
  }
  return 0U;
}

uint8_t decoded_memory_size(const DecodedInsn& d, Mode mode, const Prefixes& p,
                            uint8_t operand_size, uint8_t group) noexcept {
  const uint8_t native_size = mode == Mode::kX64 ? 8U : 4U;
  const uint8_t op = d.opcode;
  if (d.map == 0) {
    if (op < 0x40U) {
      const uint8_t low = op & 7U;
      if (low == 0U || low == 2U) return 1U;
      if (low == 1U || low == 3U) return operand_size;
      return 0U;
    }
    switch (op) {
      case 0x62:
        return static_cast<uint8_t>(operand_size * 2U);
      case 0x63:
        // AMD can read a dword even when 66 narrows the MOVSXD destination.
        // Keep a conservative access span; IA-32 uses this opcode for ARPL.
        return mode == Mode::kX64 ? 4U : 2U;
      case 0x69:
      case 0x6b:
      case 0x81:
      case 0x83:
      case 0x85:
      case 0x87:
      case 0x89:
      case 0x8b:
      case 0xa1:
      case 0xa3:
      case 0xc1:
      case 0xc7:
      case 0xd1:
      case 0xd3:
      case 0xf7:
        return operand_size;
      case 0x80:
      case 0x82:
      case 0x84:
      case 0x86:
      case 0x88:
      case 0x8a:
      case 0xa0:
      case 0xa2:
      case 0xc0:
      case 0xc6:
      case 0xd0:
      case 0xd2:
      case 0xf6:
      case 0xfe:
        return 1U;
      case 0x8c:
      case 0x8e:
        return 2U;
      case 0x8f:
        return p.operand_override && (p.rex & 8U) == 0 ? 2U : native_size;
      case 0xc4:
      case 0xc5:
        // Legacy LES/LDS load an offset followed by a 16-bit selector.
        return static_cast<uint8_t>(operand_size + 2U);
      case 0xd8:
      case 0xda:
        return 4U;
      case 0xdc:
        return 8U;
      case 0xde:
        return 2U;
      case 0xd9:
        if (group == 0U || group == 2U || group == 3U) return 4U;
        if (group == 5U || group == 7U) return 2U;
        return operand_size == 2U ? 14U : 28U;  // FLDENV/FNSTENV.
      case 0xdb:
        if (group <= 3U) return 4U;
        if (group == 5U || group == 7U) return 10U;
        return 0U;
      case 0xdd:
        if (group <= 3U) return 8U;
        if (group == 7U) return 2U;
        // FRSTOR/FNSAVE include the environment and eight 80-bit registers.
        return operand_size == 2U ? 94U : 108U;
      case 0xdf:
        if (group <= 3U) return 2U;
        if (group == 4U || group == 6U) return 10U;
        return 8U;
      case 0xff:
        if (group == 0U || group == 1U) return operand_size;
        if (group == 2U || group == 4U) return native_size;
        if (group == 6U) return p.operand_override && (p.rex & 8U) == 0 ? 2U : native_size;
        if (group == 3U || group == 5U) return static_cast<uint8_t>(2U + operand_size);
        return 0U;
      default:
        return 0U;
    }
  }
  if (d.encoding == Encoding::kLegacy && d.map == 1) {
    if (op == 0x0f) return 8U;  // 3DNow! uses an MMX register or m64.
    if (op >= 0x90 && op <= 0x9f) return 1U;
    if (op == 0xb0 || op == 0xc0 || op == 0xb6 || op == 0xbe) return 1U;
    if (op == 0xb7 || op == 0xbf) return 2U;
    if (op == 0xa3 || op == 0xab || op == 0xb3 || op == 0xbb) return 0U;
    if (op == 0xae) return (group == 2U || group == 3U) ? 4U : 64U;
    if (op == 0xc7) return (mode == Mode::kX64 && (p.rex & 8U) != 0) ? 16U : 8U;
    if ((op >= 0x40 && op <= 0x4f) || op == 0xa4 || op == 0xa5 || op == 0xac || op == 0xad ||
        op == 0xaf || op == 0xb1 || op == 0xb8 || op == 0xba || op == 0xbc || op == 0xbd ||
        op == 0xc1) {
      return operand_size;
    }
  }
  if (d.encoding == Encoding::kLegacy && d.map == 2 && (op == 0xf0 || op == 0xf1)) {
    if (p.rep == 0xf2 && op == 0xf0) return 1U;
    return operand_size;
  }
  return vector_memory_size(d, mode, p);
}

uint64_t sign_extend(uint64_t value, uint8_t size) noexcept {
  const uint64_t mask = width_mask(size);
  const uint64_t sign = mask ^ (mask >> 1U);
  return (value ^ sign) - sign;
}

}  // namespace

Error decode_one(Mode mode, const uint8_t* bytes, size_t available, uint64_t pc,
                 DecodedInsn* out) noexcept {
  if (bytes == nullptr || out == nullptr || (mode != Mode::kX64 && mode != Mode::kX86))
    return Error::kInvalidArgument;
  Cursor cursor{bytes, std::min(available, kMaxInsnSize)};
  Prefixes p{};
  DecodedInsn d{};
  Error err = read_opcode(cursor, mode, p, d);
  if (err != Error::kNone) return err;
  const bool x64 = mode == Mode::kX64;
  const uint8_t native_size = x64 ? 8 : 4;
  const uint8_t operand_size = (p.rex & 8U) != 0 ? 8 : (p.operand_override ? 2 : 4);
  d.address_size = p.address_override ? native_size / 2 : native_size;
  const Form form = opcode_format(d, mode, p);
  if (form == Form::Invalid) return Error::kUnsupportedInstruction;
  // A 66-prefixed near branch in long mode has vendor-specific behavior.
  if (p.operand_override && (form == Form::Rel8 || (x64 && form == Form::RelNear)))
    return Error::kUnsupportedInstruction;
  uint8_t group = 0;
  bool fixed_address = false;
  if (has_modrm(form)) {
    err = read_modrm(cursor, mode, form, p, d, group, fixed_address);
    if (err != Error::kNone) return err;
  }
  const uint8_t modrm = d.modrm_offset == 0 ? 0 : bytes[d.modrm_offset];
  if (p.lock && !supported_lock(d, group, d.modrm_offset != 0 && modrm < 0xc0))
    return Error::kUnsupportedInstruction;
  const bool primary = d.map == 0;
  if (primary && d.opcode == 0xff && (group == 2 || group == 4) && p.operand_override)
    return Error::kUnsupportedInstruction;
  d.imm_size = immediate_size(form, d, operand_size, group);
  if (d.imm_size != 0) {
    d.imm_offset = cursor.pos;
    if (!cursor.skip(d.imm_size)) return cursor.exhausted();
  }
  d.length = cursor.pos;
  const uint64_t next = pc + d.length;
  d.is_ret = primary && (d.opcode == 0xc2 || d.opcode == 0xc3);
  d.is_endbr = d.length == 4 && d.map == 1 && d.encoding == Encoding::kLegacy && d.opcode == 0x1e &&
               modrm == (x64 ? 0xfa : 0xfb);
  if (form == Form::Rel8 || form == Form::RelNear) {
    d.relative_ip_size = d.imm_size == 2 ? 2 : native_size;
    const uint64_t delta = sign_extend(load_le(bytes + d.imm_offset, d.imm_size), d.imm_size);
    d.target = (next + delta) & width_mask(d.relative_ip_size);
    d.reference = primary && d.opcode == 0xe8 ? Reference::kCall : Reference::kBranch;
  } else if (fixed_address || form == Form::Moffs) {
    if (form == Form::Moffs) {
      d.target = load_le(bytes + d.imm_offset, d.imm_size);
    } else {
      const uint64_t offset = sign_extend(load_le(bytes + d.disp_offset, d.disp_size), d.disp_size);
      d.target = ((d.is_rip_relative ? next : 0) + offset) & width_mask(d.address_size);
      if (d.is_rip_relative) d.relative_ip_size = d.address_size;
    }
    const bool lea = primary && d.opcode == 0x8d;
    const bool segment_base = p.segment != 0 && (!x64 || p.segment == 0x64 || p.segment == 0x65);
    const bool nop = d.map == 1 && d.opcode == 0x1f;
    if (lea) {
      d.reference = Reference::kAddress;
    } else if (!segment_base && !nop) {
      d.reference = Reference::kMemory;
      d.is_pointer_load =
          primary && (d.opcode == 0x8b || d.opcode == 0xa1) && operand_size == native_size;
      if (primary && d.opcode == 0xff && (group == 2 || group == 4)) {
        if (p.operand_override) return Error::kUnsupportedInstruction;
        d.reference = group == 2 ? Reference::kCall : Reference::kBranch;
        d.is_pointer_load = true;
      }
      d.memory_size = decoded_memory_size(d, mode, p, operand_size, group);
    }
  }
  *out = d;
  return Error::kNone;
}

Error rebase_relative_operand(Mode mode, const uint8_t* bytes, size_t available, uint64_t pc,
                              uint64_t new_pc, uint8_t* output, size_t capacity) noexcept {
  if (output == nullptr) return Error::kInvalidArgument;
  DecodedInsn d{};
  const Error err = decode_one(mode, bytes, available, pc, &d);
  if (err != Error::kNone) return err;
  if (d.relative_ip_size == 0) return Error::kUnsupportedInstruction;
  if (d.length > capacity) return Error::kInsufficientCapacity;
  const uint8_t offset = d.is_rip_relative ? d.disp_offset : d.imm_offset;
  const uint8_t width = d.is_rip_relative ? d.disp_size : d.imm_size;
  const uint64_t next = new_pc + d.length;
  const uint64_t delta = (d.target - next) & width_mask(width);
  if (((next + sign_extend(delta, width)) & width_mask(d.relative_ip_size)) != d.target)
    return Error::kUnreachable;
  std::memmove(output, bytes, d.length);
  for (unsigned i = 0; i < width; ++i) output[offset + i] = static_cast<uint8_t>(delta >> (8U * i));
  return Error::kNone;
}

namespace {

bool ranges_overlap(uint64_t a, size_t a_size, uint64_t b, size_t b_size) noexcept {
  return a_size != 0 && b_size != 0 && (a <= b ? b - a < a_size : a - b < b_size);
}

bool hits_interior_window(const DecodedInsn& d, uint64_t pc, uint64_t mask, size_t window_offset,
                          size_t window_size) noexcept {
  if ((d.reference != Reference::kBranch && d.reference != Reference::kCall) || d.is_pointer_load) {
    return false;
  }
  const uint64_t dest = (d.target - pc) & mask;
  const uint64_t lower = window_offset == 0U ? 1U : static_cast<uint64_t>(window_offset);
  return dest >= lower && dest < window_offset + window_size;
}

bool hits_patch_memory(const DecodedInsn& d, uint64_t pc, uint64_t mask, size_t window_offset,
                       size_t window_size) noexcept {
  if (d.reference != Reference::kMemory && !d.is_pointer_load) return false;
  const size_t width = d.memory_size != 0 ? d.memory_size : 128U;
  const uint64_t patch_start = (pc + window_offset) & mask;
  if (d.target > mask - (width - 1U) || patch_start > mask - (window_size - 1U)) return true;
  return ranges_overlap(d.target, width, patch_start, window_size);
}

}  // namespace

Error has_interior_branch(Mode mode, const uint8_t* code, size_t size, uint64_t pc,
                          size_t window_offset, size_t window_size, bool* found) noexcept {
  if (code == nullptr || found == nullptr || window_offset > size || window_size == 0 ||
      window_size > size - window_offset)
    return Error::kInvalidArgument;
  const uint64_t mask = mode == Mode::kX64 ? UINT64_MAX : UINT32_MAX;
  size_t offset = 0;
  while (offset < size) {
    DecodedInsn d{};
    const Error err = decode_one(mode, code + offset, size - offset, pc + offset, &d);
    if (err != Error::kNone) return err;
    if (hits_interior_window(d, pc, mask, window_offset, window_size)) {
      *found = true;
      return Error::kNone;
    }
    offset += d.length;
  }
  *found = false;
  return Error::kNone;
}

Error has_interior_branch(Mode mode, BlockCodeReader read_code, void* read_user, size_t size,
                          uint64_t pc, size_t window_offset, size_t window_size,
                          bool* found) noexcept {
  if (read_code == nullptr || found == nullptr || window_offset > size || window_size == 0 ||
      window_size > size - window_offset)
    return Error::kInvalidArgument;
  const uint64_t mask = mode == Mode::kX64 ? UINT64_MAX : UINT32_MAX;
  uint8_t chunk[kMaxBlockCodeSize]{};
  size_t buf_off = 0;
  size_t buf_len = 0;
  size_t offset = 0;
  while (offset < size) {
    const size_t rem = size - offset;
    size_t avail =
        (offset >= buf_off && offset - buf_off < buf_len) ? (buf_len - (offset - buf_off)) : 0U;
    if (avail < kMaxInsnSize && avail < rem) {
      const size_t to_read = std::min<size_t>(rem, sizeof(chunk));
      if (offset > UINT64_MAX - pc || !read_code(pc + offset, chunk, to_read, read_user)) {
        return Error::kTruncated;
      }
      buf_off = offset;
      buf_len = to_read;
      avail = to_read;
    }
    DecodedInsn d{};
    const Error err = decode_one(mode, chunk + (offset - buf_off), avail, pc + offset, &d);
    if (err != Error::kNone) return err;
    if (hits_interior_window(d, pc, mask, window_offset, window_size)) {
      *found = true;
      return Error::kNone;
    }
    offset += d.length;
  }
  *found = false;
  return Error::kNone;
}

Error scan_patch_hazards(Mode mode, const uint8_t* code, size_t size, uint64_t pc,
                         size_t window_offset, size_t window_size, PatchHazards* out) noexcept {
  if (code == nullptr || out == nullptr || window_offset > size || window_size == 0 ||
      window_size > size - window_offset)
    return Error::kInvalidArgument;
  const uint64_t mask = mode == Mode::kX64 ? UINT64_MAX : UINT32_MAX;
  PatchHazards hazards{};
  size_t offset = 0;
  while (offset < size) {
    DecodedInsn d{};
    const Error err = decode_one(mode, code + offset, size - offset, pc + offset, &d);
    if (err != Error::kNone) {
      if (hazards.interior_branch || hazards.memory_overlap) {
        *out = hazards;
        return Error::kNone;
      }
      return err;
    }
    if (hits_interior_window(d, pc, mask, window_offset, window_size)) {
      hazards.interior_branch = true;
    }
    if (hits_patch_memory(d, pc, mask, window_offset, window_size)) {
      hazards.memory_overlap = true;
    }
    if (hazards.interior_branch && hazards.memory_overlap) break;
    offset += d.length;
  }
  *out = hazards;
  return Error::kNone;
}

Error scan_patch_hazards(Mode mode, BlockCodeReader read_code, void* read_user, size_t size,
                         uint64_t pc, size_t window_offset, size_t window_size,
                         PatchHazards* out) noexcept {
  if (read_code == nullptr || out == nullptr || window_offset > size || window_size == 0 ||
      window_size > size - window_offset)
    return Error::kInvalidArgument;
  const uint64_t mask = mode == Mode::kX64 ? UINT64_MAX : UINT32_MAX;
  PatchHazards hazards{};
  uint8_t chunk[kMaxBlockCodeSize]{};
  size_t buf_off = 0;
  size_t buf_len = 0;
  size_t offset = 0;
  while (offset < size) {
    const size_t rem = size - offset;
    size_t avail =
        (offset >= buf_off && offset - buf_off < buf_len) ? (buf_len - (offset - buf_off)) : 0U;
    if (avail < kMaxInsnSize && avail < rem) {
      const size_t to_read = std::min<size_t>(rem, sizeof(chunk));
      if (offset > UINT64_MAX - pc || !read_code(pc + offset, chunk, to_read, read_user)) {
        if (hazards.interior_branch || hazards.memory_overlap) {
          *out = hazards;
          return Error::kNone;
        }
        return Error::kTruncated;
      }
      buf_off = offset;
      buf_len = to_read;
      avail = to_read;
    }
    DecodedInsn d{};
    const Error err = decode_one(mode, chunk + (offset - buf_off), avail, pc + offset, &d);
    if (err != Error::kNone) {
      if (hazards.interior_branch || hazards.memory_overlap) {
        *out = hazards;
        return Error::kNone;
      }
      return err;
    }
    if (hits_interior_window(d, pc, mask, window_offset, window_size)) {
      hazards.interior_branch = true;
    }
    if (hits_patch_memory(d, pc, mask, window_offset, window_size)) {
      hazards.memory_overlap = true;
    }
    if (hazards.interior_branch && hazards.memory_overlap) break;
    offset += d.length;
  }
  *out = hazards;
  return Error::kNone;
}

namespace {

bool relative_fits(uint64_t target, uint64_t next, uint8_t ip_size, uint8_t width) noexcept {
  const uint64_t delta = (target - next) & width_mask(width);
  return ((next + sign_extend(delta, width)) & width_mask(ip_size)) == target;
}

void put_le(uint8_t* out, uint64_t value, size_t size) noexcept {
  for (size_t i = 0; i < size; ++i) out[i] = static_cast<uint8_t>(value >> (8U * i));
}

void lea_operand(const BlockInstruction& insn, uint8_t& reg, uint8_t& width) noexcept {
  Cursor c{insn.bytes, insn.decoded.length};
  Prefixes p{};
  DecodedInsn d{};
  (void)read_opcode(c, Mode::kX64, p, d);
  reg = ((insn.bytes[insn.decoded.modrm_offset] >> 3U) & 7U) + ((p.rex & 4U) != 0 ? 8 : 0);
  width = (p.rex & 8U) != 0 ? 8 : (p.operand_override ? 2 : 4);
}

bool memory_scratch(const BlockInstruction& insn, const Prefixes& p, uint8_t& scratch) noexcept {
  const auto& d = insn.decoded;
  const uint8_t op = d.opcode;
  const uint8_t field = (insn.bytes[d.modrm_offset] >> 3U) & 7U;
  bool gpr = false;
  bool byte_reg = false;
  uint16_t used = 0;
  if (d.encoding == Encoding::kLegacy) {
    if (d.map == 0) {
      // Stack operations need their own layouts. Segment loads affect interrupt boundaries.
      if (op == 0x8e || op == 0x8f || (op == 0xff && field >= 2)) return false;
      gpr = (op <= 0x3b && (op & 7U) <= 3) || op == 0x63 || op == 0x69 || op == 0x6b ||
            (op >= 0x84 && op <= 0x8b);
      byte_reg = ((op <= 0x3b || (op >= 0x84 && op <= 0x8b)) && (op & 1U) == 0);
      if ((op == 0xf6 || op == 0xf7) && field >= 4) used |= (1U << 0U) | (1U << 2U);
      if (op == 0xd2 || op == 0xd3) used |= 1U << 1U;
    } else if (d.map == 1) {
      gpr = (op >= 0x40 && op <= 0x4f) || ((op == 0x2c || op == 0x2d) && p.pp >= 2) || op == 0xa3 ||
            op == 0xa4 || op == 0xa5 || op == 0xab || op == 0xac || op == 0xad || op == 0xaf ||
            op == 0xb0 || op == 0xb1 || op == 0xb3 || op == 0xb6 || op == 0xb7 || op == 0xb8 ||
            op == 0xbb || op == 0xbc || op == 0xbd || op == 0xbe || op == 0xbf || op == 0xc0 ||
            op == 0xc1;
      byte_reg = op == 0xb0 || op == 0xc0;
      if (op == 0xb0 || op == 0xb1) used |= 1U;
      if (op == 0xa5 || op == 0xad) used |= 1U << 1U;
      if (op == 0xc7) {
        if (field != 1U) return false;
        used |= (1U << 0U) | (1U << 1U) | (1U << 2U) | (1U << 3U);
      }
    } else if (d.map == 2) {
      gpr = op == 0xf0 || op == 0xf1;  // MOVBE and CRC32.
    }
  } else if (d.encoding == Encoding::kVex && d.map == 1 && (op == 0x2c || op == 0x2d) &&
             p.pp >= 2) {
    gpr = true;
  }
  const bool high_byte = gpr && byte_reg && p.rex == 0 && field >= 4;
  if (gpr) {
    const uint8_t reg = high_byte ? field - 4 : field + (p.extended_reg ? 8 : 0);
    used |= uint16_t{1} << reg;
  }
  if ((used & (1U << 4U)) != 0) return false;  // The wrapper adjusts RSP.
  // These bases need neither SIB nor displacement, and use the default data segment.
  for (const uint8_t reg : {10, 11, 6, 7, 3, 0, 1, 2}) {
    if ((!high_byte || reg < 8) && (used & (1U << reg)) == 0) {
      scratch = reg;
      return true;
    }
  }
  return false;
}

bool rewrite_memory_operand(const BlockInstruction& insn, uint8_t scratch,
                            uint8_t out[kMaxInsnSize], uint8_t& length) noexcept {
  const auto& d = insn.decoded;
  if (!d.is_rip_relative || d.address_size != 8 || d.disp_size != 4 || d.modrm_offset == 0 ||
      d.modrm_offset >= d.length || d.disp_offset != d.modrm_offset + 1 ||
      d.disp_offset + 4 > d.length || scratch >= 16 || (scratch & 7U) == 4 || (scratch & 7U) == 5) {
    return false;
  }
  Prefixes p{};
  size_t prefixes = 0;
  while (prefixes < d.modrm_offset && take_prefix(insn.bytes[prefixes], Mode::kX64, p)) ++prefixes;
  std::memcpy(out, insn.bytes, prefixes);
  size_t pos = prefixes;
  if (d.encoding == Encoding::kLegacy) {
    if (p.rex != 0) {
      if (prefixes == 0) return false;
      out[prefixes - 1] = (p.rex & ~1U) | (scratch >> 3U);
    } else if (scratch >= 8) {
      out[pos++] = 0x41;
    }
    const size_t op_size = d.modrm_offset - prefixes;
    std::memcpy(out + pos, insn.bytes + prefixes, op_size);
    pos += op_size;
  } else if (insn.bytes[prefixes] == 0xc5 && scratch >= 8) {
    const uint8_t controls = insn.bytes[prefixes + 1];
    out[pos++] = 0xc4;
    out[pos++] = (controls & 0x80U) | 0x41U;  // Preserve ~R; ~X=1, ~B=0, map 1.
    out[pos++] = controls & 0x7fU;
    out[pos++] = d.opcode;
  } else {
    const size_t op_size = d.modrm_offset - prefixes;
    std::memcpy(out + pos, insn.bytes + prefixes, op_size);
    if (insn.bytes[prefixes] != 0xc5)
      out[pos + 1] = (out[pos + 1] & ~0x20U) | (scratch < 8 ? 0x20U : 0U);
    pos += op_size;
  }
  out[pos++] = (insn.bytes[d.modrm_offset] & 0x38U) | (scratch & 7U);
  const size_t tail = d.length - d.disp_offset - 4;
  if (pos + tail > kMaxInsnSize) return false;
  std::memcpy(out + pos, insn.bytes + d.disp_offset + 4, tail);
  length = static_cast<uint8_t>(pos + tail);
  return true;
}

bool plan_far_memory(BlockInstruction& insn) noexcept {
  Cursor c{insn.bytes, insn.decoded.length};
  Prefixes p{};
  DecodedInsn d{};
  if (read_opcode(c, Mode::kX64, p, d) != Error::kNone) return false;
  const uint8_t group = (insn.bytes[insn.decoded.modrm_offset] >> 3U) & 7U;
  if (d.map == 0 && d.opcode == 0xff && group == 6) {
    if (p.operand_override || p.address_override || insn.decoded.address_size != 8 ||
        !insn.decoded.is_rip_relative)
      return false;
    insn.form = BlockForm::kPushMemory;
    insn.scratch_register = 10;
    insn.output_size = 45 + (p.segment == 0x64 || p.segment == 0x65 ? 1 : 0);
    return true;
  }
  uint8_t scratch = 0;
  uint8_t rewritten[kMaxInsnSize]{};
  uint8_t length = 0;
  if (!memory_scratch(insn, p, scratch) ||
      !rewrite_memory_operand(insn, scratch, rewritten, length)) {
    return false;
  }
  insn.form = BlockForm::kFarMemory;
  insn.scratch_register = scratch;
  insn.output_size = 34 + length;
  return true;
}

void stack_lea(uint8_t* out, int32_t adjustment) noexcept {
  const uint8_t opcode[] = {0x48, 0x8d, 0xa4, 0x24};
  std::memcpy(out, opcode, sizeof(opcode));
  put_le(out + sizeof(opcode), static_cast<uint32_t>(adjustment), 4);
}

void scratch_stack_word(uint8_t* out, uint8_t scratch, bool load) noexcept {
  out[0] = scratch >= 8 ? 0x4c : 0x48;
  out[1] = load ? 0x8b : 0x89;
  out[2] = ((scratch & 7U) << 3U) | 4U;
  out[3] = 0x24;
}

Error emit_far_memory(const BlockInstruction& insn, uint8_t* out) noexcept {
  const uint8_t scratch = insn.scratch_register;
  const bool push = insn.form == BlockForm::kPushMemory;
  Prefixes p{};
  Cursor c{insn.bytes, insn.decoded.length};
  DecodedInsn d{};
  if (read_opcode(c, Mode::kX64, p, d) != Error::kNone) return Error::kInvalidArgument;
  const bool segment = p.segment == 0x64 || p.segment == 0x65;
  uint8_t rewritten[kMaxInsnSize]{};
  uint8_t length = 0;
  if (push) {
    if (insn.decoded.modrm_offset >= insn.decoded.length ||
        ((insn.bytes[insn.decoded.modrm_offset] >> 3U) & 7U) != 6U || d.map != 0 ||
        d.opcode != 0xff || p.operand_override || p.address_override ||
        insn.decoded.address_size != 8 || !insn.decoded.is_rip_relative || scratch != 10 ||
        insn.output_size != 45 + (segment ? 1 : 0)) {
      return Error::kInvalidArgument;
    }
  } else {
    if (!rewrite_memory_operand(insn, scratch, rewritten, length) ||
        insn.output_size != 34 + length) {
      return Error::kInvalidArgument;
    }
  }
  stack_lea(out, push ? -144 : -136);
  scratch_stack_word(out + 8, scratch, false);
  out[12] = scratch >= 8 ? 0x49 : 0x48;
  out[13] = 0xb8 | (scratch & 7U);
  put_le(out + 14, insn.decoded.target, 8);
  size_t pos = 22;
  if (push) {
    if (segment) out[pos++] = p.segment;
    // MOV r10,[r10], then write only the original PUSH destination at old RSP-8.
    out[pos++] = 0x4d;
    out[pos++] = 0x8b;
    out[pos++] = 0x12;
    const uint8_t store[] = {0x4c, 0x89, 0x94, 0x24, 0x88, 0, 0, 0};
    std::memcpy(out + pos, store, sizeof(store));
    pos += sizeof(store);
  } else {
    std::memcpy(out + pos, rewritten, length);
    pos += length;
  }
  scratch_stack_word(out + pos, scratch, true);
  pos += 4;
  stack_lea(out + pos, 136);
  return Error::kNone;
}

Error block_form(Mode mode, BlockInstruction& insn, uint64_t pc) noexcept {
  const auto& d = insn.decoded;
  insn.output_size = d.length;
  if (d.map == 1 && d.opcode == 0x1f) return Error::kNone;
  if (d.is_rip_relative) {
    insn.form = BlockForm::kRelative;
    return Error::kNone;
  }
  if (d.relative_ip_size == 0) return Error::kNone;
  if (d.relative_ip_size != (mode == Mode::kX64 ? 8 : 4)) return Error::kUnsupportedInstruction;
  if (d.map == 0 && d.opcode >= 0xe0 && d.opcode <= 0xe3) {
    if (d.length != 2 && !(d.length == 3 && insn.bytes[0] == 0x67))
      return Error::kUnsupportedInstruction;
    insn.form = BlockForm::kLoop;
    insn.output_size = d.length + 7;
  } else if ((d.map == 0 && d.opcode >= 0x70 && d.opcode <= 0x7f) ||
             (d.map == 1 && d.opcode >= 0x80 && d.opcode <= 0x8f)) {
    if (d.imm_offset != (d.map == 0 ? 1 : 2)) return Error::kUnsupportedInstruction;
    insn.form = BlockForm::kConditional;
    insn.output_size = 6;
  } else if (d.map == 0 && (d.opcode == 0xe8 || d.opcode == 0xe9 || d.opcode == 0xeb)) {
    if (d.imm_offset != 1) return Error::kUnsupportedInstruction;
    insn.form = d.opcode == 0xe8 ? BlockForm::kCall : BlockForm::kJump;
    insn.output_size = 5;
    const uint64_t mask = mode == Mode::kX64 ? UINT64_MAX : UINT32_MAX;
    if (insn.form == BlockForm::kCall && d.target == ((pc + d.length) & mask)) {
      insn.form = BlockForm::kCallNext;
      if (mode == Mode::kX64 && !relative_fits(d.target, 0, 8, 4)) insn.output_size = 20;
    }
  } else {
    return Error::kUnsupportedInstruction;
  }
  return Error::kNone;
}

Error block_target(const BlockPlan& plan, uint64_t original, uint64_t& target) noexcept {
  const uint64_t mask = plan.mode == Mode::kX64 ? UINT64_MAX : UINT32_MAX;
  const uint64_t offset = (original - plan.source) & mask;
  target = original;
  if (offset > plan.copied_size) return Error::kNone;
  if (offset == plan.copied_size) {
    target = (plan.destination + plan.continuation_offset) & mask;
    return Error::kNone;
  }
  for (size_t i = 0; i < plan.count; ++i) {
    if (offset == plan.instructions[i].source_offset) {
      target = (plan.destination + plan.instructions[i].output_offset) & mask;
      return Error::kNone;
    }
  }
  return Error::kInvalidBranchTarget;
}

// Uses an indirect literal only with the caller's explicit CET target approval.
void emit_jump(uint8_t* out, uint64_t from, uint64_t target, uint8_t size,
               bool call = false) noexcept {
  if (size == 5) {
    out[0] = call ? 0xe8 : 0xe9;
    put_le(out + 1, target - (from + 5), 4);
  } else {
    out[0] = 0xff;
    out[1] = call ? 0x15 : 0x25;
    put_le(out + 2, call ? 2 : 0, 4);
    if (call) {
      out[6] = 0xeb;
      out[7] = 8;
    }
    put_le(out + (call ? 8 : 6), target, 8);
  }
}

// Preserve MPX bounds across helper branches. The original instruction retains
// its own prefix, and remains responsible for its original bounds semantics.
void emit_relay_jump(uint8_t* out, uint64_t from, uint64_t target, uint8_t size) noexcept {
  out[0] = 0xf2;
  emit_jump(out + 1, from + 1, target, size - 1);
}

void emit_direct_jump(uint8_t* out, uint64_t from, uint64_t target, uint8_t size, bool call,
                      bool notrack) noexcept {
  if (notrack && size != 5U) {
    *out++ = 0x3e;
    ++from;
    --size;
  }
  emit_jump(out, from, target, size, call);
}

void emit_cell_jump(uint8_t* out, uint64_t cell, bool call, bool notrack) noexcept {
  if (notrack) *out++ = 0x3e;
  out[0] = 0xff;
  out[1] = call ? 0x15 : 0x25;
  put_le(out + 2, cell, 4);
}

bool indirect_memory(const BlockInstruction& insn, bool& call,
                     uint8_t* segment = nullptr) noexcept {
  const auto& d = insn.decoded;
  if (!d.is_rip_relative || d.address_size != 8 || d.encoding != Encoding::kLegacy || d.map != 0 ||
      d.opcode != 0xff || d.modrm_offset == 0 || d.modrm_offset >= d.length ||
      d.length > kMaxInsnSize) {
    return false;
  }
  const uint8_t modrm = insn.bytes[d.modrm_offset];
  const uint8_t group = (modrm >> 3U) & 7U;
  if ((modrm & 0xc7U) != 5 || (group != 2 && group != 4)) return false;
  Prefixes p{};
  Cursor c{insn.bytes, d.length};
  DecodedInsn opcode{};
  if (read_opcode(c, Mode::kX64, p, opcode) != Error::kNone || p.operand_override ||
      p.address_override || p.lock) {
    return false;
  }
  call = group == 2;
  if (segment != nullptr) *segment = p.segment;
  return true;
}

Error plan_indirect_relay(BlockInstruction& insn, uint64_t source, uint64_t relay) noexcept {
  bool call = false;
  if (relay == 0 || !indirect_memory(insn, call)) return Error::kUnsupportedInstruction;
  const size_t size = 4U + insn.decoded.length + (call ? 15U : 0U);
  if (relay > UINT64_MAX - size) return Error::kInvalidArgument;
  uint8_t bytes[kMaxInsnSize]{};
  const Error err = rebase_relative_operand(Mode::kX64, insn.bytes, insn.decoded.length, source,
                                            relay + 4, bytes, sizeof(bytes));
  if (err != Error::kNone) return err;
  insn.form = BlockForm::kIndirectRelay;
  insn.relay_address = relay;
  insn.relay_size = static_cast<uint8_t>(size);
  insn.output_size = call ? 10 : 6;
  return Error::kNone;
}

bool valid_caller_thunk_push_insn(const BlockInstruction& insn,
                                  const BlockPolicy& policy) noexcept {
  if (insn.form != BlockForm::kCopy || policy.caller_thunk_push_target == 0U ||
      policy.caller_thunk_push_target > UINT32_MAX) {
    return false;
  }
  const uint8_t expected_len =
      policy.caller_thunk_push_length != 0U ? policy.caller_thunk_push_length : 3U;
  if (insn.decoded.length != expected_len || (expected_len != 3U && expected_len != 4U)) {
    return false;
  }
  const uint8_t pop_reg = policy.caller_thunk_pop_register;
  if (pop_reg == 0xffU) {
    if (insn.bytes[0] != 0xffU) return false;
    if (expected_len == 3U) {
      return (insn.bytes[1] == 0x75U && insn.bytes[2] == 0x04U) ||
             (policy.caller_thunk_push_length != 0U && insn.bytes[1] == 0x34U &&
              insn.bytes[2] == 0x24U);
    }
    return policy.caller_thunk_push_length != 0U && insn.bytes[1] == 0x74U &&
           insn.bytes[2] == 0x24U && static_cast<int8_t>(insn.bytes[3]) >= 0;
  }
  if (policy.caller_thunk_push_length == 0U || pop_reg >= 8U || pop_reg == 4U ||
      insn.bytes[0] != 0x8bU || ((insn.bytes[1] >> 3U) & 7U) != pop_reg) {
    return false;
  }
  const uint8_t mod_rm = insn.bytes[1] & 0xc7U;
  if (expected_len == 3U) {
    return (mod_rm == 0x45U && insn.bytes[2] == 0x04U) ||
           (mod_rm == 0x04U && insn.bytes[2] == 0x24U);
  }
  return mod_rm == 0x44U && insn.bytes[2] == 0x24U && static_cast<int8_t>(insn.bytes[3]) >= 0;
}

bool cell_address(uint64_t address) noexcept {
  return address != 0 && address <= UINT32_MAX - 3U && (address & 3U) == 0;
}

bool cell_plan_valid(const BlockPlan& plan, const void* storage, size_t size) noexcept {
  if (plan.mode != Mode::kX86 || !plan.policy.position_independent ||
      !plan.policy.allow_indirect_far || plan.resume_relay != 0 ||
      plan.source > UINT32_MAX - plan.copied_size ||
      plan.destination > UINT32_MAX - plan.code_size || !cell_address(plan.continuation_cell))
    return false;
  const auto valid = [&](uint64_t address) {
    return cell_address(address) &&
           !ranges_overlap(address, 4U, plan.source, size_t{plan.copied_size} + 1U) &&
           !ranges_overlap(address, 4U, plan.destination, plan.code_size) &&
           !ranges_overlap(address, 4U, reinterpret_cast<uintptr_t>(&plan), sizeof(plan)) &&
           !ranges_overlap(address, 4U, reinterpret_cast<uintptr_t>(storage), size);
  };
  if (!valid(plan.continuation_cell)) return false;
  for (size_t i = 0; i < plan.count; ++i) {
    const auto& insn = plan.instructions[i];
    const bool direct = insn.form == BlockForm::kCall || insn.form == BlockForm::kJump ||
                        insn.form == BlockForm::kConditional || insn.form == BlockForm::kLoop ||
                        insn.form == BlockForm::kCallerThunkPush;
    const bool internal = insn.form != BlockForm::kCallerThunkPush &&
                          insn.decoded.target >= plan.source &&
                          insn.decoded.target - plan.source <= plan.copied_size;
    if (!direct || internal) {
      if (insn.pointer_cell != 0) return false;
      continue;
    }
    if (!valid(insn.pointer_cell) || insn.pointer_cell == plan.continuation_cell) return false;
    for (size_t j = 0; j < i; ++j)
      if (insn.pointer_cell == plan.instructions[j].pointer_cell) return false;
  }
  return true;
}

bool private_relay(const BlockPlan& plan, uint64_t address, size_t size,
                   size_t available) noexcept {
  if (address == 0 || size == 0 || address > UINT64_MAX - size ||
      plan.source > UINT64_MAX - available ||
      ranges_overlap(address, size, plan.source, available) ||
      ranges_overlap(address, size, plan.source + plan.copied_size, 1) ||
      ranges_overlap(address, size, plan.destination, plan.code_size)) {
    return false;
  }
  for (size_t i = 0; i < plan.count; ++i) {
    const auto& insn = plan.instructions[i];
    if (insn.relay_address != 0 && insn.relay_address != address &&
        ranges_overlap(address, size, insn.relay_address, insn.relay_size)) {
      return false;
    }
    bool call = false;
    uint8_t segment = 0;
    if (indirect_memory(insn, call, &segment) && segment != 0x64 && segment != 0x65 &&
        insn.decoded.target <= UINT64_MAX - 8 &&
        ranges_overlap(address, size, insn.decoded.target, 8)) {
      return false;
    }
  }
  return true;
}

bool relay_output_disjoint(const BlockPlan& plan, uint8_t* output, size_t size,
                           size_t* written) noexcept {
  const auto bytes = reinterpret_cast<uintptr_t>(output);
  const auto count = reinterpret_cast<uintptr_t>(written);
  const auto object = reinterpret_cast<uintptr_t>(&plan);
  return !ranges_overlap(bytes, size, count, sizeof(*written)) &&
         !ranges_overlap(bytes, size, object, sizeof(plan)) &&
         !ranges_overlap(count, sizeof(*written), object, sizeof(plan));
}

}  // namespace

static Error plan_block_impl(Mode mode, const uint8_t* bytes, size_t available, uint64_t source,
                             uint64_t destination, size_t minimum, BlockPolicy policy,
                             const BlockRelays& relays, const BlockPointerCells& cells,
                             BlockPlan* out) noexcept;

Error plan_block(Mode mode, const uint8_t* bytes, size_t available, uint64_t source,
                 uint64_t destination, size_t minimum, BlockPolicy policy,
                 BlockPlan* out) noexcept {
  return plan_block_impl(mode, bytes, available, source, destination, minimum, policy,
                         BlockRelays{}, BlockPointerCells{}, out);
}

Error plan_block(Mode mode, const uint8_t* bytes, size_t available, uint64_t source,
                 uint64_t destination, size_t minimum, BlockPolicy policy,
                 const BlockRelays& relays, BlockPlan* out) noexcept {
  return plan_block_impl(mode, bytes, available, source, destination, minimum, policy, relays,
                         BlockPointerCells{}, out);
}

Error plan_block(Mode mode, const uint8_t* bytes, size_t available, uint64_t source,
                 uint64_t destination, size_t minimum, BlockPolicy policy,
                 const BlockPointerCells& cells, BlockPlan* out) noexcept {
  if (mode != Mode::kX86 || !policy.position_independent) return Error::kInvalidArgument;
  return plan_block_impl(mode, bytes, available, source, destination, minimum, policy,
                         BlockRelays{}, cells, out);
}

static Error plan_block_impl(Mode mode, const uint8_t* bytes, size_t available, uint64_t source,
                             uint64_t destination, size_t minimum, BlockPolicy policy,
                             const BlockRelays& relays, const BlockPointerCells& cells,
                             BlockPlan* out) noexcept {
  if (bytes == nullptr || out == nullptr || minimum == 0 ||
      minimum > kMaxBlockInstructions * kMaxInsnSize ||
      (mode != Mode::kX64 && mode != Mode::kX86) ||
      (mode == Mode::kX86 && (source > UINT32_MAX || destination > UINT32_MAX))) {
    return Error::kInvalidArgument;
  }
  if (policy.position_independent &&
      (!policy.allow_indirect_far ||
       (mode == Mode::kX64 ? !policy.notrack_direct_far : !cell_address(cells.resume))))
    return Error::kInvalidArgument;
  const bool cell_pic = mode == Mode::kX86 && policy.position_independent;
  if (cell_pic && (available > uint64_t{UINT32_MAX} + 1U - source ||
                   available > UINTPTR_MAX - reinterpret_cast<uintptr_t>(bytes)))
    return Error::kInvalidArgument;
  BlockPlan plan{};
  plan.source = source;
  plan.destination = destination;
  plan.mode = mode;
  plan.policy = policy;
  plan.continuation_cell = cell_pic ? cells.resume : 0;
  plan.continuation_size = cell_pic ? (policy.notrack_direct_far ? 7 : 6) : 5;
  if (mode == Mode::kX64 && policy.caller_thunk_push_target != 0U) return Error::kInvalidArgument;
  bool found_caller_thunk_push = false;
  while (plan.copied_size < minimum) {
    if (plan.count == kMaxBlockInstructions) return Error::kInsufficientCapacity;
    if (plan.copied_size >= available) return Error::kTruncated;
    auto& insn = plan.instructions[plan.count];
    insn.source_offset = plan.copied_size;
    const uint64_t pc = source + insn.source_offset;
    Error err = decode_one(mode, bytes + insn.source_offset, available - insn.source_offset, pc,
                           &insn.decoded);
    if (err != Error::kNone) return err;
    if (mode == Mode::kX64 && pc > UINT64_MAX - insn.decoded.length) return Error::kInvalidArgument;
    std::memcpy(insn.bytes, bytes + insn.source_offset, insn.decoded.length);
    err = block_form(mode, insn, pc);
    if (err != Error::kNone) return err;
    if (mode == Mode::kX86 && policy.caller_thunk_push_target != 0U &&
        insn.source_offset == policy.caller_thunk_push_offset) {
      if (!valid_caller_thunk_push_insn(insn, policy)) return Error::kInvalidArgument;
      insn.form = BlockForm::kCallerThunkPush;
      insn.thunk_register = policy.caller_thunk_pop_register;
      insn.decoded.target = policy.caller_thunk_push_target;
      insn.output_size =
          static_cast<uint8_t>(insn.decoded.length + 5U + (insn.thunk_register != 0xffU ? 1U : 0U));
      found_caller_thunk_push = true;
    }
    plan.copied_size += insn.decoded.length;
    ++plan.count;
  }
  if (mode == Mode::kX86 && policy.caller_thunk_push_target != 0U && !found_caller_thunk_push)
    return Error::kInvalidArgument;

  const uint8_t native_size = mode == Mode::kX64 ? 8 : 4;
  const uint64_t mask = width_mask(native_size);
  if (mode == Mode::kX64 && relays.resume != 0) {
    if (relays.resume > UINT64_MAX - 10 ||
        !relative_fits(source + plan.copied_size, relays.resume + 10, 8, 4)) {
      return Error::kUnreachable;
    }
    plan.resume_relay = relays.resume;
    plan.resume_relay_size = 10;
    plan.continuation_size = 6;
  }
  // A compiler thunk observes the original return PC, rather than the relocated one.
  if (mode == Mode::kX86) {
    const auto read_code = [&](uint64_t address, uint8_t* code, size_t size) {
      const uint64_t offset = (address - source) & mask;
      if (offset <= available && size <= available - static_cast<size_t>(offset)) {
        std::memcpy(code, bytes + static_cast<size_t>(offset), size);
        return true;
      }
      return policy.read_code != nullptr &&
             policy.read_code(address, code, size, policy.read_code_user);
    };
    for (size_t i = 0; i < plan.count; ++i) {
      auto& insn = plan.instructions[i];
      const auto& d = insn.decoded;
      if (insn.form != BlockForm::kCall) continue;
      uint64_t target;
      const Error err = block_target(plan, d.target, target);
      if (err != Error::kNone) return err;
      uint64_t callee = d.target;
      const auto read_byte = [&](uint64_t base, size_t offset, uint8_t& value) {
        return read_code((base + offset) & mask, &value, 1U);
      };
      uint8_t byte = 0U;
      if (!read_byte(callee, 0U, byte)) return Error::kUnsupportedInstruction;
      if (byte == 0xf3U) {
        constexpr uint8_t endbr_tail[] = {0x0fU, 0x1eU, 0xfbU};
        bool endbr = true;
        for (size_t j = 0U; j < sizeof(endbr_tail); ++j) {
          if (!read_byte(callee, j + 1U, byte)) return Error::kUnsupportedInstruction;
          if (byte != endbr_tail[j]) {
            endbr = false;
            break;
          }
        }
        if (endbr) {
          callee = (callee + 4U) & mask;
          if (!read_byte(callee, 0U, byte)) return Error::kUnsupportedInstruction;
        } else {
          byte = 0xf3U;
        }
      }
      // Do not silently relocate an unfamiliar prefixed MOV: even when the
      // prefix is ignored or narrows the load, it may observe the return PC.
      const auto legacy_prefix = [](uint8_t value) {
        return value == 0x66U || value == 0x67U || value == 0xf0U || value == 0xf2U ||
               value == 0xf3U || value == 0x2eU || value == 0x36U || value == 0x3eU ||
               value == 0x26U || value == 0x64U || value == 0x65U;
      };
      size_t prefixes = 0U;
      while (legacy_prefix(byte)) {
        ++prefixes;
        if (prefixes >= kMaxInsnSize || !read_byte(callee, prefixes, byte))
          return Error::kUnsupportedInstruction;
      }
      if (prefixes != 0U) {
        if (byte == 0x8bU) return Error::kUnsupportedInstruction;
        continue;
      }
      if (byte != 0x8bU) continue;
      if (!read_byte(callee, 1U, byte)) return Error::kUnsupportedInstruction;
      const uint8_t reg = (byte >> 3U) & 7U;
      const uint8_t mod = byte >> 6U;
      if ((byte & 7U) != 4U || mod == 3U) continue;
      if (!read_byte(callee, 2U, byte)) return Error::kUnsupportedInstruction;
      if ((byte & 0x3fU) != 0x24U) continue;
      const size_t displacement_size = mod == 0U ? 0U : (mod == 1U ? 1U : 4U);
      uint32_t displacement = 0U;
      for (size_t j = 0U; j < displacement_size; ++j) {
        if (!read_byte(callee, 3U + j, byte)) return Error::kUnsupportedInstruction;
        displacement |= static_cast<uint32_t>(byte) << (8U * j);
      }
      if (displacement_size == 1U && (displacement & 0x80U) != 0U) displacement |= 0xffffff00U;
      if (displacement != 0U) {
        // A four-byte load at ESP +/- 1..3 partially overlaps the return PC.
        if (displacement <= 3U || displacement >= 0xfffffffdU)
          return Error::kUnsupportedInstruction;
        continue;
      }
      if (reg == 4U) return Error::kUnsupportedInstruction;
      if (!read_byte(callee, 3U + displacement_size, byte)) return Error::kUnsupportedInstruction;
      if (byte != 0xc3U) return Error::kUnsupportedInstruction;
      insn.form = BlockForm::kPcThunk;
      insn.thunk_register = reg;
    }
  }
  if (cell_pic) {
    for (size_t i = 0; i < plan.count; ++i) {
      auto& insn = plan.instructions[i];
      const bool direct = insn.form == BlockForm::kCall || insn.form == BlockForm::kJump ||
                          insn.form == BlockForm::kConditional || insn.form == BlockForm::kLoop ||
                          insn.form == BlockForm::kCallerThunkPush;
      const bool internal = insn.form != BlockForm::kCallerThunkPush &&
                            insn.decoded.target >= source &&
                            insn.decoded.target - source <= plan.copied_size;
      if (direct && !internal) {
        if (!cell_address(cells.branches[i])) return Error::kInvalidArgument;
        insn.pointer_cell = cells.branches[i];
        const uint8_t jump_size = policy.notrack_direct_far ? 7 : 6;
        insn.output_size = insn.form == BlockForm::kConditional ? jump_size + 2
                           : insn.form == BlockForm::kLoop ? insn.decoded.length + 2 + jump_size
                           : insn.form == BlockForm::kCallerThunkPush
                               ? static_cast<uint8_t>(insn.decoded.length + jump_size +
                                                      (insn.thunk_register != 0xffU ? 1U : 0U))
                               : jump_size;
      } else if (cells.branches[i] != 0) {
        return Error::kInvalidArgument;
      }
    }
    for (size_t i = plan.count; i < kMaxBlockInstructions; ++i)
      if (cells.branches[i] != 0) return Error::kInvalidArgument;
  }
  // Each pass can widen at least one instruction or the continuation, never shrink.
  bool changed;
  do {
    changed = false;
    bool unreachable = false;
    uint16_t offset = 4;  // ENDBR entry.
    for (size_t i = 0; i < plan.count; ++i) {
      auto& insn = plan.instructions[i];
      insn.output_offset = offset;
      offset += insn.output_size;
    }
    plan.continuation_offset = offset;
    plan.code_size = offset + plan.continuation_size;
    if (plan.code_size > kMaxBlockCodeSize ||
        (mode == Mode::kX64 && destination > UINT64_MAX - plan.code_size) ||
        (mode == Mode::kX86 && destination > UINT64_C(0x100000000) - plan.code_size)) {
      return Error::kInsufficientCapacity;
    }
    for (size_t i = 0; i < plan.count; ++i) {
      auto& insn = plan.instructions[i];
      const auto& d = insn.decoded;
      const uint64_t pc = (destination + insn.output_offset) & mask;
      if (insn.pointer_cell != 0) continue;
      if (insn.form == BlockForm::kIndirectRelay) {
        bool call = false;
        if (!indirect_memory(insn, call)) return Error::kInvalidArgument;
        if (insn.output_size == (call ? 10 : 6) &&
            (policy.position_independent || !relative_fits(insn.relay_address, pc + 6, 8, 4))) {
          insn.output_size = call ? 19 : 15;
          changed = true;
        }
        continue;
      }
      if (insn.form == BlockForm::kCopy || insn.form == BlockForm::kCallNext ||
          insn.form == BlockForm::kPcThunk || insn.form == BlockForm::kLeaImmediate ||
          insn.form == BlockForm::kFarMemory || insn.form == BlockForm::kPushMemory ||
          insn.form == BlockForm::kCallerThunkPush) {
        continue;
      }
      if (insn.form == BlockForm::kRelative) {
        if (!policy.position_independent &&
            relative_fits(d.target, pc + d.length, d.relative_ip_size, d.disp_size))
          continue;
        if (d.map != 0 || d.opcode != 0x8d) {
          if (relays.branches[i] != 0 && plan_indirect_relay(insn, source + insn.source_offset,
                                                             relays.branches[i]) == Error::kNone) {
            changed = true;
            continue;
          }
          if (policy.allow_stack_scratch && plan_far_memory(insn)) {
            changed = true;
            continue;
          }
          unreachable = true;
          continue;
        }
        uint8_t reg, width;
        lea_operand(insn, reg, width);
        insn.form = BlockForm::kLeaImmediate;
        const uint8_t mov_size = 1 + width + (width != 4 ? 1 : 0) + (width != 8 && reg >= 8);
        insn.output_size = std::max(insn.output_size, mov_size);
        changed = true;
        continue;
      }
      uint64_t target;
      const Error err = block_target(plan, d.target, target);
      if (err != Error::kNone) return err;
      const uint8_t near_size = insn.form == BlockForm::kConditional ? 6
                                : insn.form == BlockForm::kLoop      ? d.length + 7
                                                                     : 5;
      const bool internal_target = d.target >= source && d.target - source <= plan.copied_size;
      if (insn.output_size > near_size || ((!policy.position_independent || internal_target) &&
                                           relative_fits(target, pc + near_size, native_size, 4))) {
        continue;
      }
      if (!policy.allow_indirect_far) {
        unreachable = true;
        continue;
      }
      insn.output_size = insn.form == BlockForm::kJump   ? 14
                         : insn.form == BlockForm::kLoop ? d.length + 16
                                                         : 16;
      if (policy.notrack_direct_far) ++insn.output_size;
      changed = true;
    }
    const uint64_t continuation = (source + plan.copied_size) & mask;
    if (plan.resume_relay != 0) {
      if (plan.continuation_size == 6 &&
          (policy.position_independent ||
           !relative_fits(plan.resume_relay, destination + plan.continuation_offset + 6, 8, 4))) {
        plan.continuation_size = 15;
        changed = true;
      }
    } else if (plan.continuation_size == 5 &&
               (policy.position_independent ||
                !relative_fits(continuation, destination + plan.continuation_offset + 5,
                               native_size, 4))) {
      if (policy.allow_indirect_far) {
        plan.continuation_size = policy.notrack_direct_far ? 15 : 14;
        changed = true;
      } else {
        unreachable = true;
      }
    }
    if (!changed && unreachable) return Error::kUnreachable;
  } while (changed);
  for (size_t i = 0; i < plan.count; ++i) {
    const auto& insn = plan.instructions[i];
    if (insn.relay_address == 0) continue;
    if (!private_relay(plan, insn.relay_address, insn.relay_size, available) ||
        (plan.resume_relay != 0 && ranges_overlap(insn.relay_address, insn.relay_size,
                                                  plan.resume_relay, plan.resume_relay_size))) {
      return Error::kInvalidArgument;
    }
    for (size_t j = 0; j < i; ++j)
      if (plan.instructions[j].relay_address == insn.relay_address) return Error::kInvalidArgument;
  }
  if (plan.resume_relay != 0 &&
      !private_relay(plan, plan.resume_relay, plan.resume_relay_size, available)) {
    return Error::kInvalidArgument;
  }
  if (cell_pic) {
    if (!cell_plan_valid(plan, out, sizeof(*out)) || !cell_plan_valid(plan, bytes, available) ||
        !cell_plan_valid(plan, &cells, sizeof(cells)))
      return Error::kInvalidArgument;
    const auto aliases_source = [&](uint64_t cell) {
      return cell != 0 && ranges_overlap(cell, 4U, source, available);
    };
    if (aliases_source(plan.continuation_cell)) return Error::kInvalidArgument;
    for (size_t i = 0; i < plan.count; ++i)
      if (aliases_source(plan.instructions[i].pointer_cell)) return Error::kInvalidArgument;
  }
  *out = plan;
  return Error::kNone;
}

Error emit_block(const BlockPlan& plan, uint8_t* output, size_t capacity) noexcept {
  const bool relay_continuation = plan.resume_relay != 0;
  const bool cell_pic = plan.mode == Mode::kX86 && plan.policy.position_independent;
  if (output == nullptr || plan.count == 0 || plan.count > kMaxBlockInstructions ||
      plan.code_size > kMaxBlockCodeSize || plan.continuation_offset < 4 ||
      (plan.mode != Mode::kX64 && plan.mode != Mode::kX86) ||
      (relay_continuation
           ? (plan.mode != Mode::kX64 || plan.resume_relay_size != 10 ||
              (plan.continuation_size != 6 && plan.continuation_size != 15) ||
              (plan.continuation_size == 6 &&
               (plan.policy.position_independent ||
                !relative_fits(plan.resume_relay, plan.destination + plan.continuation_offset + 6,
                               8, 4))))
       : cell_pic ? plan.continuation_size != (plan.policy.notrack_direct_far ? 7 : 6)
                  : (plan.continuation_size != 5 &&
                     !(plan.mode == Mode::kX64 &&
                       plan.continuation_size == (plan.policy.notrack_direct_far ? 15 : 14)))) ||
      plan.code_size != plan.continuation_offset + plan.continuation_size) {
    return Error::kInvalidArgument;
  }
  if (capacity < plan.code_size) return Error::kInsufficientCapacity;
  if (cell_pic && (!cell_plan_valid(plan, output, plan.code_size) ||
                   ranges_overlap(reinterpret_cast<uintptr_t>(&plan), sizeof(plan),
                                  reinterpret_cast<uintptr_t>(output), plan.code_size)))
    return Error::kInvalidArgument;
  if (!cell_pic && plan.continuation_cell != 0) return Error::kInvalidArgument;
  uint8_t bytes[kMaxBlockCodeSize]{0xf3, 0x0f, 0x1e, 0xfa};
  if (plan.mode == Mode::kX86) bytes[3] = 0xfb;
  const uint64_t mask = plan.mode == Mode::kX64 ? UINT64_MAX : UINT32_MAX;
  uint16_t offset = 4;
  for (size_t i = 0; i < plan.count; ++i) {
    const auto& insn = plan.instructions[i];
    const auto& d = insn.decoded;
    if (insn.output_offset != offset || offset > plan.continuation_offset || d.length == 0 ||
        d.length > kMaxInsnSize || insn.output_size == 0 ||
        insn.output_size > plan.continuation_offset - offset) {
      return Error::kInvalidArgument;
    }
    uint8_t* at = bytes + offset;
    const uint64_t pc = (plan.destination + offset) & mask;
    uint64_t target = d.target;
    Error err = Error::kNone;
    if (!cell_pic && insn.pointer_cell != 0) return Error::kInvalidArgument;
    if (insn.form == BlockForm::kCopy) {
      if (insn.output_size != d.length) return Error::kInvalidArgument;
      std::memcpy(at, insn.bytes, d.length);
    } else if (insn.form == BlockForm::kIndirectRelay) {
      bool call = false;
      if (plan.mode != Mode::kX64 || !indirect_memory(insn, call) || insn.relay_address == 0 ||
          insn.relay_size != 4 + d.length + (call ? 15 : 0)) {
        return Error::kInvalidArgument;
      }
      const uint8_t jump_size = insn.output_size - (call ? 4 : 0);
      if (jump_size != 6 && jump_size != 15) return Error::kInvalidArgument;
      if (jump_size == 6 &&
          (plan.policy.position_independent || !relative_fits(insn.relay_address, pc + 6, 8, 4)))
        return Error::kInvalidArgument;
      emit_relay_jump(at, pc, insn.relay_address, jump_size);
      if (call) {
        const uint8_t landing[] = {0xf3, 0x0f, 0x1e, 0xfa};
        std::memcpy(at + jump_size, landing, sizeof(landing));
      }
    } else if (insn.form == BlockForm::kRelative) {
      if (insn.output_size != d.length) return Error::kInvalidArgument;
      err = rebase_relative_operand(plan.mode, insn.bytes, d.length,
                                    plan.source + insn.source_offset, pc, at, insn.output_size);
    } else if (insn.form == BlockForm::kFarMemory || insn.form == BlockForm::kPushMemory) {
      if (plan.mode != Mode::kX64 || !plan.policy.allow_stack_scratch)
        return Error::kInvalidArgument;
      err = emit_far_memory(insn, at);
    } else if (insn.form == BlockForm::kCallNext) {
      const uint64_t return_pc = (plan.source + insn.source_offset + d.length) & mask;
      if (insn.output_size == 5) {
        at[0] = 0x68;
        put_le(at + 1, return_pc, 4);
      } else if (insn.output_size == 20 && plan.mode == Mode::kX64) {
        const uint8_t push64[] = {0x48, 0x8d, 0x64, 0x24, 0xf8, 0xc7, 0x04, 0x24,
                                  0,    0,    0,    0,    0xc7, 0x44, 0x24, 0x04};
        std::memcpy(at, push64, sizeof(push64));
        put_le(at + 8, return_pc, 4);
        put_le(at + 16, return_pc >> 32U, 4);
      } else {
        return Error::kInvalidArgument;
      }
    } else if (insn.form == BlockForm::kPcThunk) {
      if (plan.mode != Mode::kX86 || insn.output_size != 5 || insn.thunk_register >= 8 ||
          insn.thunk_register == 4) {
        return Error::kInvalidArgument;
      }
      at[0] = 0xb8 | insn.thunk_register;
      put_le(at + 1, plan.source + insn.source_offset + d.length, 4);
    } else if (insn.form == BlockForm::kCallerThunkPush) {
      BlockInstruction raw_copy = insn;
      raw_copy.form = BlockForm::kCopy;
      const bool has_pop = insn.thunk_register != 0xffU;
      if (plan.mode != Mode::kX86 || !valid_caller_thunk_push_insn(raw_copy, plan.policy) ||
          insn.decoded.target != plan.policy.caller_thunk_push_target ||
          insn.thunk_register != plan.policy.caller_thunk_pop_register)
        return Error::kInvalidArgument;
      const uint8_t call_size =
          insn.pointer_cell != 0U ? (plan.policy.notrack_direct_far ? 7U : 6U) : 5U;
      if (insn.output_size != d.length + call_size + (has_pop ? 1U : 0U))
        return Error::kInvalidArgument;
      std::memcpy(at, insn.bytes, d.length);
      if (has_pop) {
        at[0] = 0xffU;
        at[1] = static_cast<uint8_t>((insn.bytes[1] & 0xc7U) | 0x30U);
      }
      if (insn.pointer_cell != 0U) {
        emit_cell_jump(at + d.length, insn.pointer_cell, true, plan.policy.notrack_direct_far);
      } else {
        emit_direct_jump(at + d.length, (pc + d.length) & mask, insn.decoded.target, 5U, true,
                         false);
      }
      if (has_pop) at[d.length + call_size] = static_cast<uint8_t>(0x58U | insn.thunk_register);
    } else if (insn.form == BlockForm::kLeaImmediate) {
      if (d.modrm_offset == 0 || d.modrm_offset >= d.length || d.encoding != Encoding::kLegacy ||
          d.map != 0 || d.opcode != 0x8d || plan.mode != Mode::kX64) {
        return Error::kInvalidArgument;
      }
      uint8_t reg, width;
      lea_operand(insn, reg, width);
      size_t pos = 0;
      if (width == 2) at[pos++] = 0x66;
      if (width == 8 || reg >= 8) at[pos++] = (width == 8 ? 0x48 : 0x40) | (reg >= 8);
      at[pos++] = 0xb8 + (reg & 7U);
      if (pos + width > insn.output_size) return Error::kInvalidArgument;
      put_le(at + pos, target, width);
      pos += width;
      std::memset(at + pos, 0x90, insn.output_size - pos);
    } else {
      err = block_target(plan, target, target);
      if (err != Error::kNone) return err;
      switch (insn.form) {
        case BlockForm::kJump:
        case BlockForm::kCall:
          if (insn.pointer_cell != 0) {
            if (insn.output_size != (plan.policy.notrack_direct_far ? 7 : 6))
              return Error::kInvalidArgument;
            emit_cell_jump(at, insn.pointer_cell, insn.form == BlockForm::kCall,
                           plan.policy.notrack_direct_far);
            break;
          }
          if (insn.output_size != 5 &&
              !(plan.mode == Mode::kX64 &&
                insn.output_size == (insn.form == BlockForm::kCall ? 16 : 14) +
                                        (plan.policy.notrack_direct_far ? 1 : 0)))
            return Error::kInvalidArgument;
          emit_direct_jump(at, pc, target, insn.output_size, insn.form == BlockForm::kCall,
                           plan.policy.notrack_direct_far);
          break;
        case BlockForm::kConditional:
          if (insn.pointer_cell != 0) {
            if (insn.output_size != (plan.policy.notrack_direct_far ? 9 : 8))
              return Error::kInvalidArgument;
            at[0] = 0x70 | ((d.opcode & 15U) ^ 1U);
            at[1] = insn.output_size - 2U;
            emit_cell_jump(at + 2, insn.pointer_cell, false, plan.policy.notrack_direct_far);
          } else if (insn.output_size == 6) {
            at[0] = 0x0f;
            at[1] = 0x80 | (d.opcode & 15U);
            put_le(at + 2, target - (pc + 6), 4);
          } else if (plan.mode == Mode::kX64 &&
                     insn.output_size == (plan.policy.notrack_direct_far ? 17 : 16)) {
            at[0] = 0x70 | ((d.opcode & 15U) ^ 1U);
            at[1] = insn.output_size - 2U;
            emit_direct_jump(at + 2, pc + 2, target, at[1], false, plan.policy.notrack_direct_far);
          } else {
            return Error::kInvalidArgument;
          }
          break;
        case BlockForm::kLoop: {
          const uint8_t jump_size = insn.output_size - d.length - 2;
          if (insn.pointer_cell != 0
                  ? jump_size != (plan.policy.notrack_direct_far ? 7 : 6)
                  : jump_size != 5 && !(plan.mode == Mode::kX64 &&
                                        jump_size == (plan.policy.notrack_direct_far ? 15 : 14)))
            return Error::kInvalidArgument;
          std::memcpy(at, insn.bytes, d.length);
          at[d.length - 1] = 2;
          at[d.length] = 0xeb;
          at[d.length + 1] = jump_size;
          if (insn.pointer_cell != 0)
            emit_cell_jump(at + d.length + 2, insn.pointer_cell, false,
                           plan.policy.notrack_direct_far);
          else
            emit_direct_jump(at + d.length + 2, pc + d.length + 2, target, jump_size, false,
                             plan.policy.notrack_direct_far);
          break;
        }
        default:
          return Error::kInvalidArgument;
      }
    }
    if (err != Error::kNone) return err;
    offset += insn.output_size;
  }
  if (offset != plan.continuation_offset) return Error::kInvalidArgument;
  if (relay_continuation) {
    emit_relay_jump(bytes + offset, plan.destination + offset, plan.resume_relay,
                    plan.continuation_size);
  } else if (cell_pic) {
    emit_cell_jump(bytes + offset, plan.continuation_cell, false, plan.policy.notrack_direct_far);
  } else {
    emit_direct_jump(bytes + offset, plan.destination + offset,
                     (plan.source + plan.copied_size) & mask, plan.continuation_size, false,
                     plan.policy.notrack_direct_far);
  }
  std::memmove(output, bytes, plan.code_size);
  return Error::kNone;
}

namespace {

bool same_decoded(const DecodedInsn& a, const DecodedInsn& b) noexcept {
  return a.encoding == b.encoding && a.map == b.map && a.opcode == b.opcode &&
         a.length == b.length && a.address_size == b.address_size &&
         a.modrm_offset == b.modrm_offset && a.sib_offset == b.sib_offset &&
         a.disp_offset == b.disp_offset && a.disp_size == b.disp_size &&
         a.imm_offset == b.imm_offset && a.imm_size == b.imm_size &&
         a.relative_ip_size == b.relative_ip_size && a.is_rip_relative == b.is_rip_relative &&
         a.is_endbr == b.is_endbr && a.is_ret == b.is_ret &&
         a.is_pointer_load == b.is_pointer_load && a.memory_size == b.memory_size &&
         a.reference == b.reference && a.target == b.target;
}

// Preserve exact instruction access widths so adjacent static literals are not over-rejected;
// unknown forms fall back to the conservative 128-byte span covering supported families.
size_t whole_memory_span(const BlockInstruction& insn, Mode mode) noexcept {
  if (insn.decoded.memory_size != 0) return insn.decoded.memory_size;
  if (insn.decoded.is_pointer_load) return mode == Mode::kX64 ? 8U : 4U;
  return 128U;
}

Error whole_summary(const BlockPlan& plan, size_t function_size, bool* has_calls,
                    bool* has_internal_calls) noexcept {
  if ((plan.mode != Mode::kX86 && plan.mode != Mode::kX64) || function_size == 0 ||
      function_size > kMaxWholeFuncBytes || plan.copied_size != function_size || plan.count == 0 ||
      plan.count > kMaxBlockInstructions)
    return Error::kInvalidArgument;
  const uint64_t limit = plan.mode == Mode::kX86 ? UINT32_MAX : UINT64_MAX;
  if (plan.source > limit - function_size) return Error::kInvalidArgument;
  const uint64_t end = plan.source + function_size;
  uint8_t targets[kMaxBlockInstructions]{};
  bool has_target[kMaxBlockInstructions]{};
  bool terminal[kMaxBlockInstructions]{};
  bool calls = false, internal_calls = false;
  size_t offset = 0;
  // Pass one validates the owned decoding, including all unreachable bytes.
  for (size_t i = 0; i < plan.count; ++i) {
    const auto& insn = plan.instructions[i];
    if (insn.source_offset != offset || insn.decoded.length == 0 ||
        insn.decoded.length > kMaxInsnSize || insn.decoded.length > function_size - offset)
      return Error::kInvalidArgument;
    DecodedInsn actual{};
    if (decode_one(plan.mode, insn.bytes, insn.decoded.length, plan.source + offset, &actual) !=
            Error::kNone ||
        !same_decoded(actual, insn.decoded))
      return Error::kInvalidArgument;
    offset += actual.length;
    const bool ff = actual.encoding == Encoding::kLegacy && actual.map == 0 &&
                    actual.opcode == 0xff && actual.modrm_offset != 0;
    const uint8_t group = ff ? (insn.bytes[actual.modrm_offset] >> 3U) & 7U : 0;
    if (ff && (group == 4 || group == 5)) return Error::kUnsupportedInstruction;
    const bool direct =
        !actual.is_rip_relative && actual.relative_ip_size != 0 &&
        (actual.reference == Reference::kBranch || actual.reference == Reference::kCall);
    const bool call = (ff && group == 2) ||
                      (direct && actual.reference == Reference::kCall &&
                       insn.form != BlockForm::kPcThunk && insn.form != BlockForm::kCallNext);
    calls = calls || call;
    if (direct && actual.target >= plan.source && actual.target < end && call)
      internal_calls = true;
    const bool fixed_memory =
        actual.reference == Reference::kMemory || (ff && group == 2 && actual.is_pointer_load);
    if (fixed_memory) {
      const size_t width = whole_memory_span(insn, plan.mode);
      if (actual.target > limit - (width - 1U) ||
          ranges_overlap(actual.target, width, plan.source, function_size))
        return Error::kUnsupportedInstruction;
    }
    const bool jump = direct && actual.reference == Reference::kBranch && actual.map == 0 &&
                      (actual.opcode == 0xe9 || actual.opcode == 0xeb);
    const bool ud2 =
        actual.encoding == Encoding::kLegacy && actual.map == 1 && actual.opcode == 0x0b;
    terminal[i] = actual.is_ret || jump || ud2;
  }
  if (offset != function_size) return Error::kInvalidArgument;
  // Pass two resolves internal targets against the complete instruction map.
  for (size_t i = 0; i < plan.count; ++i) {
    const auto& d = plan.instructions[i].decoded;
    if (d.is_rip_relative || d.relative_ip_size == 0 ||
        (d.reference != Reference::kBranch && d.reference != Reference::kCall) ||
        d.target < plan.source || d.target >= end)
      continue;
    bool found = false;
    for (size_t j = 0; j < plan.count; ++j) {
      if (d.target - plan.source != plan.instructions[j].source_offset) continue;
      targets[i] = static_cast<uint8_t>(j);
      has_target[i] = true;
      found = true;
      break;
    }
    if (!found) return Error::kInvalidBranchTarget;
  }
  uint64_t reachable = 1U;
  bool changed;
  do {
    const uint64_t previous = reachable;
    for (size_t i = 0; i < plan.count; ++i) {
      if ((reachable & (uint64_t{1} << i)) == 0) continue;
      if (has_target[i]) reachable |= uint64_t{1} << targets[i];
      if (!terminal[i]) {
        if (i + 1U == plan.count) return Error::kUnsupportedInstruction;
        reachable |= uint64_t{1} << (i + 1U);
      }
    }
    changed = previous != reachable;
  } while (changed);
  *has_calls = calls;
  *has_internal_calls = internal_calls;
  return Error::kNone;
}

Error plan_whole_impl(Mode mode, const uint8_t* bytes, size_t function_size, uint64_t source,
                      uint64_t destination, BlockPolicy policy, bool has_lsda,
                      const BlockRelays& relays, const BlockPointerCells& cells,
                      WholeFuncPlan* out) noexcept {
  if (bytes == nullptr || out == nullptr || function_size == 0 ||
      function_size > kMaxWholeFuncBytes || (mode != Mode::kX86 && mode != Mode::kX64) ||
      source > (mode == Mode::kX86 ? uint64_t{UINT32_MAX} : UINT64_MAX) - function_size)
    return Error::kInvalidArgument;
  if (has_lsda || policy.caller_thunk_push_target != 0U) return Error::kUnsupportedInstruction;
  WholeFuncPlan candidate{};
  const Error planned = plan_block_impl(mode, bytes, function_size, source, destination,
                                        function_size, policy, relays, cells, &candidate.block);
  if (planned != Error::kNone) return planned;
  const Error checked = whole_summary(candidate.block, function_size, &candidate.has_calls,
                                      &candidate.has_internal_calls);
  if (checked != Error::kNone) return checked;
  if (mode == Mode::kX86 && policy.position_independent &&
      !cell_plan_valid(candidate.block, out, sizeof(*out)))
    return Error::kInvalidArgument;
  candidate.function_size = static_cast<uint16_t>(function_size);
  *out = candidate;
  return Error::kNone;
}

}  // namespace

Error plan_whole_function(Mode mode, const uint8_t* bytes, size_t function_size, uint64_t source,
                          uint64_t destination, BlockPolicy policy, bool has_lsda,
                          WholeFuncPlan* out) noexcept {
  return plan_whole_impl(mode, bytes, function_size, source, destination, policy, has_lsda,
                         BlockRelays{}, BlockPointerCells{}, out);
}

Error plan_whole_function(Mode mode, const uint8_t* bytes, size_t function_size, uint64_t source,
                          uint64_t destination, BlockPolicy policy, bool has_lsda,
                          const BlockRelays& relays, WholeFuncPlan* out) noexcept {
  return plan_whole_impl(mode, bytes, function_size, source, destination, policy, has_lsda, relays,
                         BlockPointerCells{}, out);
}

Error plan_whole_function(Mode mode, const uint8_t* bytes, size_t function_size, uint64_t source,
                          uint64_t destination, BlockPolicy policy, bool has_lsda,
                          const BlockPointerCells& cells, WholeFuncPlan* out) noexcept {
  if (mode != Mode::kX86 || !policy.position_independent) return Error::kInvalidArgument;
  return plan_whole_impl(mode, bytes, function_size, source, destination, policy, has_lsda,
                         BlockRelays{}, cells, out);
}

Error emit_whole_function(const WholeFuncPlan& plan, uint8_t* output, size_t capacity) noexcept {
  if (output == nullptr || ranges_overlap(reinterpret_cast<uintptr_t>(output), plan.block.code_size,
                                          reinterpret_cast<uintptr_t>(&plan), sizeof(plan)))
    return Error::kInvalidArgument;
  bool calls = false, internal_calls = false;
  const Error checked = whole_summary(plan.block, plan.function_size, &calls, &internal_calls);
  if (checked != Error::kNone) return checked;
  if (calls != plan.has_calls || internal_calls != plan.has_internal_calls)
    return Error::kInvalidArgument;
  if (plan.block.mode == Mode::kX86 && plan.block.policy.position_independent &&
      !cell_plan_valid(plan.block, &plan, sizeof(plan)))
    return Error::kInvalidArgument;
  return emit_block(plan.block, output, capacity);
}

Error emit_indirect_relay(const BlockPlan& plan, size_t instruction_index, uint8_t* output,
                          size_t capacity, size_t* written) noexcept {
  if (output == nullptr || written == nullptr || plan.mode != Mode::kX64 || plan.count == 0 ||
      plan.count > kMaxBlockInstructions || instruction_index >= plan.count ||
      plan.code_size > kMaxBlockCodeSize || plan.destination > UINT64_MAX - plan.code_size) {
    return Error::kInvalidArgument;
  }
  const auto& insn = plan.instructions[instruction_index];
  bool call = false;
  if (insn.form != BlockForm::kIndirectRelay || !indirect_memory(insn, call) ||
      insn.relay_address == 0 || insn.relay_size != 4 + insn.decoded.length + (call ? 15 : 0) ||
      insn.relay_address > UINT64_MAX - insn.relay_size ||
      insn.output_offset + insn.output_size > plan.code_size ||
      (call ? (insn.output_size != 10 && insn.output_size != 19)
            : (insn.output_size != 6 && insn.output_size != 15))) {
    return Error::kInvalidArgument;
  }
  if (capacity < insn.relay_size) return Error::kInsufficientCapacity;
  if (!relay_output_disjoint(plan, output, insn.relay_size, written)) {
    return Error::kInvalidArgument;
  }
  uint8_t code[kMaxIndirectRelaySize]{0xf3, 0x0f, 0x1e, 0xfa};
  const Error err = rebase_relative_operand(Mode::kX64, insn.bytes, insn.decoded.length,
                                            plan.source + insn.source_offset,
                                            insn.relay_address + 4, code + 4, sizeof(code) - 4);
  if (err != Error::kNone) return err;
  if (call) {
    const size_t offset = 4U + insn.decoded.length;
    const uint64_t landing = plan.destination + insn.output_offset + insn.output_size - 4;
    emit_relay_jump(code + offset, insn.relay_address + offset, landing, 15);
  }
  std::memmove(output, code, insn.relay_size);
  *written = insn.relay_size;
  return Error::kNone;
}

Error emit_resume_relay(const BlockPlan& plan, uint8_t* output, size_t capacity,
                        size_t* written) noexcept {
  if (output == nullptr || written == nullptr || plan.mode != Mode::kX64 ||
      plan.resume_relay == 0 || plan.resume_relay_size != 10 ||
      plan.resume_relay > UINT64_MAX - 10 || plan.source > UINT64_MAX - plan.copied_size) {
    return Error::kInvalidArgument;
  }
  if (capacity < plan.resume_relay_size) return Error::kInsufficientCapacity;
  if (!relay_output_disjoint(plan, output, plan.resume_relay_size, written)) {
    return Error::kInvalidArgument;
  }
  const uint64_t target = plan.source + plan.copied_size;
  if (!relative_fits(target, plan.resume_relay + 10, 8, 4)) return Error::kUnreachable;
  uint8_t code[10]{0xf3, 0x0f, 0x1e, 0xfa};
  emit_relay_jump(code + 4, plan.resume_relay + 4, target, 6);
  std::memmove(output, code, sizeof(code));
  *written = sizeof(code);
  return Error::kNone;
}

}  // namespace yukiihook::arch::x86
