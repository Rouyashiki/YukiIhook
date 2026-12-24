// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Rouyashiki <https://rouyashiki.org>

#include "internal/x64_reloc_unwind.hpp"

#if defined(__x86_64__)

#include <climits>
#include <cstring>

#pragma GCC visibility push(hidden)

namespace yukiihook::reloc_unwind {
namespace {
namespace intel = arch::x86;
namespace bt = backtracer::detail;
using State = bt::DwarfState;
using Kind = State::RuleKind;
using Range = bounds_detail::VmaRange;
constexpr size_t kMaxExpression = 256U;

bool overlap(uintptr_t a, size_t na, uintptr_t b, size_t nb) noexcept {
  return na != 0U && nb != 0U && (a <= b ? b - a < na : a - b < nb);
}
bool is_unconditional_indirect_jmp(const intel::BlockInstruction& insn) noexcept {
  const auto& d = insn.decoded;
  return d.encoding == intel::Encoding::kLegacy && d.map == 0U && d.opcode == 0xffU &&
         d.modrm_offset != 0U && d.modrm_offset < d.length &&
         ((insn.bytes[d.modrm_offset] >> 3U) & 7U) == 4U;
}
bool is_ud2(const intel::BlockInstruction& insn) noexcept {
  const auto& d = insn.decoded;
  return d.encoding == intel::Encoding::kLegacy && d.map == 1U && d.opcode == 0x0bU;
}
bool is_terminal_no_fallthrough(const intel::BlockInstruction& insn) noexcept {
  return insn.decoded.is_ret ||
         (insn.decoded.reference == intel::Reference::kBranch &&
          (insn.decoded.opcode == 0xe9U || insn.decoded.opcode == 0xebU)) ||
         is_unconditional_indirect_jmp(insn) || is_ud2(insn);
}
bool add(int64_t a, int64_t b, int64_t& out) noexcept {
  if ((b > 0 && a > INT64_MAX - b) || (b < 0 && a < INT64_MIN - b)) return false;
  out = a + b;
  return true;
}

struct Writer {
  uint8_t* bytes;
  size_t position = 0;
  bool valid = true;
  void byte(uint8_t value) noexcept {
    if (bytes != nullptr) bytes[position] = value;
    ++position;
  }
  void le(uint64_t value, size_t size) noexcept {
    for (size_t i = 0; i < size; ++i) byte(static_cast<uint8_t>(value >> (i * 8U)));
  }
  void patch32(size_t at, uint32_t value) noexcept {
    if (bytes != nullptr)
      for (size_t i = 0; i < 4U; ++i) bytes[at + i] = static_cast<uint8_t>(value >> (i * 8U));
  }
  void uleb(uint64_t value) noexcept {
    do {
      const uint8_t part = value & 0x7fU;
      value >>= 7U;
      byte(part | (value != 0U ? 0x80U : 0U));
    } while (value != 0U);
  }
  void sleb(int64_t value) noexcept {
    for (;;) {
      const uint8_t part = static_cast<uint8_t>(value) & 0x7fU;
      value >>= 7U;
      const bool last =
          (value == 0 && (part & 0x40U) == 0U) || (value == -1 && (part & 0x40U) != 0U);
      byte(part | (last ? 0U : 0x80U));
      if (last) break;
    }
  }
};

// A hardware register encoding is not a DWARF integer column number.
uint8_t dwarf_register(uint8_t hardware) noexcept {
  constexpr uint8_t columns[] = {0, 2, 1, 3, 7, 6, 4, 5, 8, 9, 10, 11, 12, 13, 14, 15};
  return hardware < sizeof(columns) ? columns[hardware] : 0xffU;
}

struct Adjustment {
  int64_t sp = 0;
  // The original value of this column is stored at the current RSP.
  uint8_t spilled = 0xffU;
};

void breg(Writer& w, uint64_t reg, int64_t offset, Adjustment change) noexcept {
  if (reg >= State::kMaxRegs || reg == 16U) {
    w.valid = false;
    return;
  }
  if (reg == change.spilled) {
    w.byte(0x77U);  // DW_OP_breg7 0; deref; signed offset; plus.
    w.sleb(0);
    w.byte(0x06U);
    if (offset != 0) {
      // Modulo address arithmetic without increasing expression stack depth.
      w.byte(0x23U);
      w.uleb(static_cast<uint64_t>(offset));
    }
    return;
  }
  if (reg == 7U && !add(offset, change.sp, offset)) {
    w.valid = false;
    return;
  }
  w.byte(static_cast<uint8_t>(0x70U + reg));
  w.sleb(offset);
}

void expression(Writer& w, uintptr_t begin, uint16_t size, Adjustment change) noexcept {
  const Range range{begin, begin + size};
  uintptr_t cursor = begin;
  while (cursor < range.end) {
    const uint8_t op = *reinterpret_cast<const uint8_t*>(cursor++);
    if ((op >= 0x70U && op <= 0x8fU) || op == 0x92U) {
      uint64_t reg = op - 0x70U;
      int64_t offset = 0;
      if ((op == 0x92U && !bounds_detail::read_uleb128(&range, 1U, &cursor, &reg)) ||
          !bounds_detail::read_sleb128(&range, 1U, &cursor, &offset)) {
        w.valid = false;
        return;
      }
      breg(w, reg, offset, change);
    } else {
      w.byte(op);
      // NativeUnwindRow has already validated this straight-line expression.
      if (op == 0x10U || op == 0x23U) {
        uint64_t value = 0;
        if (!bounds_detail::read_uleb128(&range, 1U, &cursor, &value)) {
          w.valid = false;
          return;
        }
        w.uleb(value);
      } else if (op == 0x11U) {
        int64_t value = 0;
        if (!bounds_detail::read_sleb128(&range, 1U, &cursor, &value)) {
          w.valid = false;
          return;
        }
        w.sleb(value);
      } else if ((op >= 0x08U && op <= 0x0fU) || op == 0x15U) {
        const size_t width = op == 0x15U ? 1U : (size_t{1} << ((op - 0x08U) / 2U));
        if (!bounds_detail::ptr_in_vmas(&range, 1U, cursor, width)) {
          w.valid = false;
          return;
        }
        for (size_t i = 0U; i != width; ++i) w.byte(*reinterpret_cast<const uint8_t*>(cursor + i));
        cursor += width;
      }
    }
  }
}

template <typename Emit>
void expression_block(Writer& w, Emit emit) noexcept {
  Writer measure{nullptr};
  emit(measure);
  if (!measure.valid || measure.position == 0U || measure.position > kMaxExpression) {
    w.valid = false;
    return;
  }
  w.uleb(measure.position);
  emit(w);
}

bool source_expression(const bt::NativeUnwindSource& source, uintptr_t begin,
                       uint16_t size) noexcept {
  return size != 0U && size <= kMaxExpression &&
         bounds_detail::ptr_in_vmas(source.ranges, source.range_count, begin, size);
}

void state(Writer& w, const State& value, const bt::NativeUnwindSource& source,
           Adjustment change) noexcept {
  if (!value.cfa_defined) {
    w.valid = false;
    return;
  }
  if (value.cfa_expression_size != 0U) {
    if (!source_expression(source, value.cfa_expression, value.cfa_expression_size)) {
      w.valid = false;
      return;
    }
    w.byte(0x0fU);
    expression_block(w, [&](Writer& e) {
      expression(e, value.cfa_expression, value.cfa_expression_size, change);
    });
  } else {
    int64_t offset = value.cfa_offset;
    if (value.cfa_reg >= State::kMaxRegs || value.cfa_reg == 16U ||
        (value.cfa_reg == 7U && !add(offset, change.sp, offset))) {
      w.valid = false;
      return;
    }
    if (value.cfa_reg == change.spilled || offset < 0 || offset > INT32_MAX) {
      w.byte(0x0fU);
      expression_block(w, [&](Writer& e) { breg(e, value.cfa_reg, value.cfa_offset, change); });
    } else {
      w.byte(0x0cU);
      w.uleb(value.cfa_reg);
      w.uleb(static_cast<uint64_t>(offset));
    }
  }
  for (size_t reg = 0; reg < State::kMaxRegs; ++reg) {
    const auto& rule = value.rules[reg];
    if (reg == 16U && rule.kind == Kind::kSameValue) {
      w.valid = false;  // Relocated RIP is not the original RIP.
      return;
    }
    if (rule.kind == Kind::kSameValue && reg == change.spilled) {
      w.byte(0x10U);
      w.uleb(reg);
      expression_block(w, [](Writer& e) {
        e.byte(0x77U);
        e.sleb(0);
      });
    } else if (rule.kind == Kind::kSameValue && reg == 7U && change.sp != 0) {
      w.byte(0x16U);
      w.uleb(reg);
      expression_block(w, [change](Writer& e) { breg(e, 7U, 0, change); });
    } else if (rule.kind == Kind::kSameValue || rule.kind == Kind::kUndefined) {
      w.byte(rule.kind == Kind::kSameValue ? 0x08U : 0x07U);
      w.uleb(reg);
    } else if (rule.kind == Kind::kOffset || rule.kind == Kind::kValOffset) {
      // LLVM libunwind parses DW_CFA_val_offset but does not implement its
      // kRegisterOffsetFromCFA restore location. An equivalent value expression
      // preserves explicit rules (including caller SP = CFA) on both native
      // unwinders without losing a prior row's SP override.
      if (rule.kind == Kind::kOffset && rule.value % 8 == 0) {
        w.byte(0x11U);
        w.uleb(reg);
        w.sleb(rule.value / -8);
      } else {
        w.byte(rule.kind == Kind::kOffset ? 0x10U : 0x16U);
        w.uleb(reg);
        expression_block(w, [&](Writer& e) {
          e.byte(0x11U);
          e.sleb(rule.value);
          e.byte(0x22U);
        });
      }
    } else if (rule.kind == Kind::kRegister) {
      if (rule.value < 0 || rule.value >= static_cast<int64_t>(State::kMaxRegs) ||
          rule.value == 16) {
        w.valid = false;
        return;
      }
      if (rule.value == change.spilled || (rule.value == 7 && change.sp != 0)) {
        w.byte(0x16U);
        w.uleb(reg);
        expression_block(w,
                         [&](Writer& e) { breg(e, static_cast<uint64_t>(rule.value), 0, change); });
      } else {
        w.byte(0x09U);
        w.uleb(reg);
        w.uleb(static_cast<uint64_t>(rule.value));
      }
    } else if (rule.kind == Kind::kExpression || rule.kind == Kind::kValExpression) {
      if (!source_expression(source, rule.expression, rule.expression_size)) {
        w.valid = false;
        return;
      }
      w.byte(rule.kind == Kind::kExpression ? 0x10U : 0x16U);
      w.uleb(reg);
      expression_block(
          w, [&](Writer& e) { expression(e, rule.expression, rule.expression_size, change); });
    } else {
      w.valid = false;
      return;
    }
  }
  w.byte(0x2eU);
  w.uleb(value.gnu_args_size);
}

bool same_fde(const bt::NativeUnwindDescriptor& a, const bt::NativeUnwindDescriptor& b) noexcept {
  return a.fde_record.begin == b.fde_record.begin && a.fde_record.end == b.fde_record.end &&
         a.lease_identity == b.lease_identity;
}

enum class Part : uint8_t { kBlock, kIndirect, kResume };

// The block/relay emitters validate the encoding before this helper is used.
bool indirect_call(const intel::BlockInstruction& insn) noexcept {
  return ((insn.bytes[insn.decoded.modrm_offset] >> 3U) & 7U) == 2U;
}

Error emit(const Spec& spec, const uint8_t* relocated_code, Part part, size_t instruction_index,
           Writer& w, Result& result) noexcept {
  const auto& plan = *spec.plan;
  bt::NativeUnwindRow first{};
  if (!bt::find_native_unwind_row(spec.source, plan.source, &first) ||
      first.descriptor.return_column != 16U)
    return Error::kInvalidSource;
  const auto& descriptor = first.descriptor;
  bt::NativeUnwindRow initial = first, relay_after{};
  uint32_t code_size = plan.code_size;
  if (part == Part::kIndirect) {
    const auto& insn = plan.instructions[instruction_index];
    const uintptr_t pc = plan.source + insn.source_offset;
    if (!bt::find_native_unwind_row(spec.source, pc, &initial) ||
        !same_fde(descriptor, initial.descriptor) || initial.row_end < pc + insn.decoded.length)
      return Error::kInvalidSource;
    if (indirect_call(insn) &&
        (!bt::find_native_unwind_row(spec.source, pc + insn.decoded.length, &relay_after) ||
         !same_fde(descriptor, relay_after.descriptor)))
      return Error::kInvalidSource;
    code_size = insn.relay_size;
  } else if (part == Part::kResume) {
    const auto& last = plan.instructions[plan.count - 1U];
    if (plan.source + plan.copied_size == descriptor.region_end &&
        is_terminal_no_fallthrough(last)) {
      if (!bt::find_native_unwind_row(spec.source, plan.source + last.source_offset, &initial) ||
          !same_fde(descriptor, initial.descriptor) ||
          initial.row_end < plan.source + plan.copied_size)
        return Error::kInvalidSource;
    } else if (!bt::find_native_unwind_row(spec.source, plan.source + plan.copied_size, &initial) ||
               !same_fde(descriptor, initial.descriptor)) {
      return Error::kInvalidSource;
    }
    code_size = plan.resume_relay_size;
  }
  const bool language = descriptor.lsda.value != 0U;
  const bool personality = descriptor.personality.value != 0U;
  if (language && spec.lsda_rva == 0U) return Error::kLanguageDataRequired;
  if ((!language && spec.lsda_rva != 0U) || (language && !personality))
    return Error::kInvalidArgument;
  w.le(0, 8U);  // CIE length and id.
  w.byte(1U);
  w.byte('z');
  if (personality) w.byte('P');
  if (language) w.byte('L');
  w.byte('R');
  if (descriptor.signal_frame) w.byte('S');
  w.byte(0U);
  w.uleb(1U);
  w.sleb(-8);
  w.byte(16U);
  w.uleb((personality ? 9U : 0U) + (language ? 1U : 0U) + 1U);
  if (personality) {
    w.byte(0U);
    w.le(descriptor.personality.value, 8U);
  }
  if (language) w.byte(0x1bU);
  w.byte(0x1bU);
  state(w, initial.state, spec.source, {});
  while ((w.position & 3U) != 0U) w.byte(0U);
  w.patch32(0U, static_cast<uint32_t>(w.position - 4U));
  const size_t fde = w.position;
  w.le(0, 4U);
  w.le(w.position, 4U);  // Relative offset to CIE zero.
  const int64_t pc_delta =
      int64_t{spec.code_rva} - (int64_t{spec.cfi_rva} + static_cast<int64_t>(w.position));
  if (pc_delta < INT32_MIN || pc_delta > INT32_MAX) return Error::kInvalidArgument;
  w.le(static_cast<uint32_t>(pc_delta), 4U);
  w.le(code_size, 4U);
  w.uleb(language ? 4U : 0U);
  if (language) {
    const int64_t delta =
        int64_t{spec.lsda_rva} - (int64_t{spec.cfi_rva} + static_cast<int64_t>(w.position));
    if (delta < INT32_MIN || delta > INT32_MAX || delta == 0) return Error::kInvalidArgument;
    w.le(static_cast<uint32_t>(delta), 4U);
  }
  uint32_t previous = 0;
  auto row = [&](uint32_t offset, const State& value, Adjustment adjustment = {}) {
    if (offset < previous || offset >= code_size) {
      w.valid = false;
      return;
    }
    const uint32_t delta = offset - previous;
    if (delta != 0U) {
      if (delta < 64U)
        w.byte(static_cast<uint8_t>(0x40U | delta));
      else if (delta <= UINT8_MAX) {
        w.byte(2U);
        w.byte(static_cast<uint8_t>(delta));
      } else {
        w.byte(3U);
        w.le(delta, 2U);
      }
    }
    previous = offset;
    state(w, value, spec.source, adjustment);
  };
  if (part == Part::kIndirect) {
    const auto& insn = plan.instructions[instruction_index];
    if (indirect_call(insn)) row(4U + insn.decoded.length, relay_after.state);
  }
  // ENDBR is before the first source instruction and changes no machine state.
  for (size_t i = 0; part == Part::kBlock && i < plan.count; ++i) {
    const auto& insn = plan.instructions[i];
    const uintptr_t pc = plan.source + insn.source_offset;
    bt::NativeUnwindRow before{}, after{};
    if (!bt::find_native_unwind_row(spec.source, pc, &before) ||
        !same_fde(descriptor, before.descriptor) || before.row_end < pc + insn.decoded.length)
      return Error::kInvalidSource;
    const bool terminal_end = i + 1U == plan.count &&
                              pc + insn.decoded.length == descriptor.region_end &&
                              is_terminal_no_fallthrough(insn);
    if (terminal_end) {
      // A final RET, unconditional jump, or UD2 has no fallthrough in this FDE.
      // The emitter's trailing continuation is unreachable, so no row from
      // the adjacent function is needed or valid for that padding.
      after = before;
    } else if (!bt::find_native_unwind_row(spec.source, pc + insn.decoded.length, &after) ||
               !same_fde(descriptor, after.descriptor)) {
      return Error::kInvalidSource;
    }
    const uint32_t at = insn.output_offset;
    row(at, before.state);
    if (insn.form == intel::BlockForm::kFarMemory || insn.form == intel::BlockForm::kPushMemory) {
      const bool push = insn.form == intel::BlockForm::kPushMemory;
      const int64_t adjustment = push ? 144 : 136;
      const uint8_t scratch = dwarf_register(insn.scratch_register);
      if (scratch == 0xffU || scratch == 7U) return Error::kUnsupported;
      row(at + 8U, before.state, {adjustment});
      row(at + 22U, before.state, {adjustment, scratch});
      const uint32_t restore = at + insn.output_size - 12U;
      row(restore, after.state, {136, scratch});
      row(restore + 4U, after.state, {136});
    } else if (insn.form == intel::BlockForm::kCallNext && insn.output_size == 20U) {
      row(at + 5U, before.state, {8});
    } else if (insn.form == intel::BlockForm::kCall && insn.output_size >= 16U) {
      row(at + (plan.policy.notrack_direct_far ? 7U : 6U), after.state);
    } else if (insn.form == intel::BlockForm::kIndirectRelay && indirect_call(insn)) {
      // The relay's real CALL returns there first, then jumps to this ENDBR.
      // No additional machine return address belongs to the main block.
      row(at + insn.output_size - 4U, after.state);
    } else if (insn.form == intel::BlockForm::kLoop) {
      row(at + insn.decoded.length, after.state);
      bt::NativeUnwindRow taken{};
      if (!bt::find_native_unwind_row(spec.source, insn.decoded.target, &taken) ||
          !same_fde(descriptor, taken.descriptor))
        return Error::kUnsupported;
      // LOOP's taken helper observes the decremented counter, which may have
      // different CFI from its fallthrough path. Use the actual source target.
      row(at + insn.decoded.length + 2U, taken.state);
    } else if (insn.form == intel::BlockForm::kLeaImmediate) {
      intel::DecodedInsn emitted{};
      if (intel::decode_one(intel::Mode::kX64, relocated_code + at, insn.output_size,
                            plan.destination + at, &emitted) != intel::Error::kNone)
        return Error::kInvalidArgument;
      if (emitted.length < insn.output_size) row(at + emitted.length, after.state);
    }
    row(at + insn.output_size, after.state);
    if (!w.valid) return Error::kUnsupported;
  }
  while ((w.position & 3U) != 0U) w.byte(0U);
  w.patch32(fde, static_cast<uint32_t>(w.position - fde - 4U));
  w.le(0, 4U);
  if (!w.valid) return Error::kUnsupported;
  result.size = w.position;
  result.fde = {static_cast<uint32_t>(spec.code_rva - elf_image::kTextOffset), code_size,
                static_cast<uint32_t>(fde)};
  result.personality = descriptor.personality.value;
  result.source_lsda = descriptor.lsda.value;
  return Error::kNone;
}
Error build(const Spec& spec, Part part, size_t instruction_index, uint8_t* output, size_t capacity,
            Result* result) noexcept {
  if (spec.plan == nullptr || output == nullptr || result == nullptr ||
      capacity > UINTPTR_MAX - reinterpret_cast<uintptr_t>(output) ||
      spec.source.ranges == nullptr || spec.source.range_count == 0U ||
      spec.source.lease_identity == nullptr || spec.source.range_count > 256U)
    return Error::kInvalidArgument;
  const uintptr_t out = reinterpret_cast<uintptr_t>(output);
  auto aliases = [&](uintptr_t at, size_t size) {
    return overlap(out, capacity, at, size) ||
           overlap(reinterpret_cast<uintptr_t>(result), sizeof(*result), at, size);
  };
  if (overlap(out, capacity, reinterpret_cast<uintptr_t>(result), sizeof(*result)) ||
      aliases(reinterpret_cast<uintptr_t>(&spec), sizeof(spec)) ||
      aliases(reinterpret_cast<uintptr_t>(spec.plan), sizeof(*spec.plan)) ||
      aliases(reinterpret_cast<uintptr_t>(spec.source.ranges),
              spec.source.range_count * sizeof(Range)))
    return Error::kInvalidArgument;
  for (size_t i = 0; i < spec.source.range_count; ++i) {
    const auto& range = spec.source.ranges[i];
    if (range.begin > range.end || aliases(range.begin, range.end - range.begin))
      return Error::kInvalidArgument;
  }
  const auto& plan = *spec.plan;
  if (plan.mode != intel::Mode::kX64 || plan.count == 0U ||
      plan.count > intel::kMaxBlockInstructions || plan.source > UINTPTR_MAX - plan.copied_size ||
      plan.destination > UINTPTR_MAX - plan.code_size || spec.code_rva < elf_image::kTextOffset ||
      spec.code_rva >= elf_image::kUnwindOffset || spec.cfi_rva < elf_image::kUnwindOffset ||
      spec.cfi_rva >= elf_image::kMappedSize)
    return Error::kInvalidArgument;
  uint8_t check[intel::kMaxBlockCodeSize];
  if (intel::emit_block(plan, check, sizeof(check)) != intel::Error::kNone)
    return Error::kInvalidArgument;
  uint8_t relay[intel::kMaxIndirectRelaySize];
  size_t relay_size = 0U;
  if (part == Part::kIndirect &&
      intel::emit_indirect_relay(plan, instruction_index, relay, sizeof(relay), &relay_size) !=
          intel::Error::kNone)
    return Error::kInvalidArgument;
  if (part == Part::kResume &&
      intel::emit_resume_relay(plan, relay, sizeof(relay), &relay_size) != intel::Error::kNone)
    return Error::kInvalidArgument;
  const size_t code_size = part == Part::kBlock ? plan.code_size : relay_size;
  if (code_size > elf_image::kUnwindOffset - spec.code_rva) return Error::kInvalidArgument;
  uint16_t source_offset = 0;
  for (size_t i = 0; i < plan.count; ++i) {
    const auto& insn = plan.instructions[i];
    if (insn.source_offset != source_offset ||
        insn.decoded.length > plan.copied_size - source_offset)
      return Error::kInvalidArgument;
    source_offset += insn.decoded.length;
    if (insn.form == intel::BlockForm::kIndirectRelay &&
        intel::emit_indirect_relay(plan, i, relay, sizeof(relay), &relay_size) !=
            intel::Error::kNone)
      return Error::kInvalidArgument;
    if (insn.form == intel::BlockForm::kPcThunk) return Error::kUnsupported;
  }
  if (source_offset != plan.copied_size) return Error::kInvalidArgument;
  if (plan.resume_relay != 0U &&
      intel::emit_resume_relay(plan, relay, sizeof(relay), &relay_size) != intel::Error::kNone)
    return Error::kInvalidArgument;
  Writer measure{nullptr};
  Result temporary{};
  const auto error = emit(spec, check, part, instruction_index, measure, temporary);
  if (error != Error::kNone) return error;
  if (measure.position > capacity || measure.position > elf_image::kMappedSize - spec.cfi_rva)
    return Error::kCapacity;
  Writer writer{output};
  // All source addresses and sizes were validated in the first immutable pass.
  (void)emit(spec, check, part, instruction_index, writer, temporary);
  *result = temporary;
  return Error::kNone;
}
Error emit_landing(const bt::NativeUnwindSource& source, const bt::NativeUnwindRow& row,
                   size_t code_size, uint32_t code_rva, uint32_t cfi_rva, Writer& writer,
                   Result& result) noexcept {
  writer.le(0U, 8U);
  writer.byte(1U);
  writer.byte('z');
  writer.byte('R');
  if (row.descriptor.signal_frame) writer.byte('S');
  writer.byte(0U);
  writer.uleb(1U);
  writer.sleb(-8);
  writer.byte(16U);
  writer.uleb(1U);
  writer.byte(0x1bU);
  state(writer, row.state, source, {});
  if (!writer.valid) return Error::kUnsupported;
  while ((writer.position & 3U) != 0U) writer.byte(0U);
  writer.patch32(0U, static_cast<uint32_t>(writer.position - 4U));
  const size_t fde = writer.position;
  writer.le(0U, 4U);
  writer.le(writer.position, 4U);
  const int64_t delta =
      int64_t{code_rva} - (int64_t{cfi_rva} + static_cast<int64_t>(writer.position));
  if (delta < INT32_MIN || delta > INT32_MAX) return Error::kInvalidArgument;
  writer.le(static_cast<uint32_t>(delta), 4U);
  writer.le(code_size, 4U);
  writer.uleb(0U);
  while ((writer.position & 3U) != 0U) writer.byte(0U);
  writer.patch32(fde, static_cast<uint32_t>(writer.position - fde - 4U));
  writer.le(0U, 4U);
  result = {};
  result.size = writer.position;
  result.fde = {code_rva - static_cast<uint32_t>(elf_image::kTextOffset),
                static_cast<uint32_t>(code_size), static_cast<uint32_t>(fde)};
  return Error::kNone;
}
}  // namespace

Error build_x64(const Spec& spec, uint8_t* output, size_t capacity, Result* result) noexcept {
  return build(spec, Part::kBlock, 0U, output, capacity, result);
}

Error build_indirect_relay_x64(const Spec& spec, size_t instruction_index, uint8_t* output,
                               size_t capacity, Result* result) noexcept {
  return build(spec, Part::kIndirect, instruction_index, output, capacity, result);
}

Error build_resume_relay_x64(const Spec& spec, uint8_t* output, size_t capacity,
                             Result* result) noexcept {
  return build(spec, Part::kResume, 0U, output, capacity, result);
}

Error build_x64_landing(const bt::NativeUnwindSource& source, uintptr_t source_pc,
                        const uint8_t* code, size_t code_size, uint32_t code_rva, uint32_t cfi_rva,
                        uint8_t* output, size_t capacity, Result* result) noexcept {
  if (source_pc == 0U || source.lease_identity == nullptr || source.ranges == nullptr ||
      source.range_count == 0U || source.range_count > 256U || code == nullptr ||
      code_size != 19U || output == nullptr || result == nullptr ||
      capacity > UINTPTR_MAX - reinterpret_cast<uintptr_t>(output) ||
      code_rva < elf_image::kTextOffset || code_rva >= elf_image::kUnwindOffset ||
      code_size > elf_image::kUnwindOffset - code_rva || cfi_rva < elf_image::kUnwindOffset ||
      cfi_rva >= elf_image::kMappedSize)
    return Error::kInvalidArgument;
  const uintptr_t begin = reinterpret_cast<uintptr_t>(output);
  const uintptr_t result_address = reinterpret_cast<uintptr_t>(result);
  auto aliases = [&](uintptr_t at, size_t bytes) {
    return at > UINTPTR_MAX - bytes || overlap(begin, capacity, at, bytes) ||
           overlap(result_address, sizeof(*result), at, bytes);
  };
  if (overlap(begin, capacity, result_address, sizeof(*result)) ||
      aliases(reinterpret_cast<uintptr_t>(&source), sizeof(source)) ||
      aliases(reinterpret_cast<uintptr_t>(code), code_size) ||
      aliases(reinterpret_cast<uintptr_t>(source.ranges), source.range_count * sizeof(Range)))
    return Error::kInvalidArgument;
  for (size_t i = 0U; i < source.range_count; ++i) {
    const auto& range = source.ranges[i];
    if (range.begin >= range.end || aliases(range.begin, range.end - range.begin))
      return Error::kInvalidArgument;
  }
  constexpr uint8_t prefix[] = {0xf3, 0x0f, 0x1e, 0xfa, 0x3e, 0xff, 0x25, 0, 0, 0, 0};
  if (std::memcmp(code, prefix, sizeof(prefix)) != 0) return Error::kUnsupported;
  uintptr_t target = 0U;
  std::memcpy(&target, code + sizeof(prefix), sizeof(target));
  if (target == 0U) return Error::kInvalidArgument;
  bt::NativeUnwindRow row{};
  if (!bt::find_native_unwind_row(source, source_pc, &row) || row.descriptor.return_column != 16U)
    return Error::kInvalidSource;
  Writer measure{nullptr};
  Result temporary{};
  const auto error = emit_landing(source, row, code_size, code_rva, cfi_rva, measure, temporary);
  if (error != Error::kNone) return error;
  if (measure.position > capacity || measure.position > elf_image::kMappedSize - cfi_rva)
    return Error::kCapacity;
  Writer writer{output};
  (void)emit_landing(source, row, code_size, code_rva, cfi_rva, writer, temporary);
  *result = temporary;
  return Error::kNone;
}

}  // namespace yukiihook::reloc_unwind

#pragma GCC visibility pop

#endif  // defined(__x86_64__)
