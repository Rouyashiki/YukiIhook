// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Rouyashiki <https://rouyashiki.org>

#ifndef YUKIIHOOK_SRC_INTERNAL_INTEL_CALLER_THUNK_HPP_
#define YUKIIHOOK_SRC_INTERNAL_INTEL_CALLER_THUNK_HPP_

#include "arch/x86.hpp"

namespace yukiihook::arch::x86 {

struct CallerThunk {
  uint16_t source_offset = 0U;
  uint8_t instruction_size = 0U;
  uint8_t caller_register = 0xffU;  // Encoding order: AX..DI; 0xff for pure i386 PUSH.
  bool push = false;
  uint16_t minimum_bytes = 0U;
};

[[nodiscard]] constexpr int32_t sign_extend_u8(uint8_t byte) noexcept {
  return static_cast<int32_t>(byte) - ((byte & 0x80U) != 0U ? 256 : 0);
}

// Recognizes caller-sensitive wrapper prologues (such as Bionic libdl wrappers).
// Entry-register injection is used only when `caller_register` is volatile
// (AX/CX/DX on i386, CX/DX on x86_64) and untouched by earlier prefix
// instructions; i386 `PUSH` and callee-saved/post-prefix `MOV` loads lower to
// `BlockForm::kCallerThunkPush` at the exact source instruction boundary.
[[nodiscard]] inline bool detect_caller_thunk(Mode mode, const uint8_t* code, size_t available,
                                              uint64_t pc, CallerThunk* result,
                                              BlockCodeReader read_code = nullptr,
                                              void* read_code_user = nullptr) noexcept {
  if (code == nullptr || result == nullptr) return false;
  CallerThunk candidate{};
  size_t offset = 0U;
  int32_t stack_depth = 0;
  int32_t alloc_depth = 0;
  bool frame = false;
  bool popped_frame = false;
  bool aligned = false;
  bool got = false;
  bool got_ready = false;
  uint8_t touched_gprs = 0U;
  const bool x64 = mode == Mode::kX64;
  auto is_x86_bx_pc_thunk = [&](uint64_t target) noexcept -> bool {
    if (read_code == nullptr) return false;
    uint8_t bytes[8]{};
    if (!read_code(target, bytes, 4U, read_code_user)) return false;
    if (bytes[0] == 0x8bU && bytes[1] == 0x1cU && bytes[2] == 0x24U && bytes[3] == 0xc3U)
      return true;
    if (bytes[0] == 0xf3U && bytes[1] == 0x0fU && bytes[2] == 0x1eU && bytes[3] == 0xfbU &&
        read_code(target + 4U, bytes + 4U, 4U, read_code_user) && bytes[4] == 0x8bU &&
        bytes[5] == 0x1cU && bytes[6] == 0x24U && bytes[7] == 0xc3U) {
      return true;
    }
    return false;
  };
  auto match_x86_incoming_arg = [&](const uint8_t* p, size_t n, uint8_t opcode,
                                    uint8_t* out_reg) noexcept -> bool {
    if (n < 3U || p[0] != opcode) return false;
    const uint8_t modrm = p[1];
    const uint8_t reg = static_cast<uint8_t>((modrm >> 3U) & 7U);
    if (opcode == 0xffU && reg != 6U) return false;
    if (opcode == 0x8bU && (reg == 4U || reg == 5U || reg == 3U)) return false;
    if (frame && n == 3U && (modrm & 0xc7U) == 0x45U && p[2] >= 8U && p[2] <= 20U &&
        (p[2] & 3U) == 0U) {
      if (out_reg != nullptr) *out_reg = reg;
      return true;
    }
    if (!frame && !aligned && n == 4U && (modrm & 0xc7U) == 0x44U && p[2] == 0x24U) {
      const int32_t disp = sign_extend_u8(p[3]);
      if (disp >= stack_depth + 4 && disp <= stack_depth + 16 && ((disp - stack_depth) & 3) == 0) {
        if (out_reg != nullptr) *out_reg = reg;
        return true;
      }
    }
    return false;
  };
  auto match_x86_outgoing_store = [&](const uint8_t* p, size_t n,
                                      uint8_t* out_src_reg) noexcept -> bool {
    if (n < 3U || p[0] != 0x89U) return false;
    const uint8_t modrm = p[1];
    const uint8_t src_reg = static_cast<uint8_t>((modrm >> 3U) & 7U);
    if (src_reg == 4U) return false;
    int32_t disp = -1;
    if (n == 3U && (modrm & 0xc7U) == 0x04U && p[2] == 0x24U) {
      disp = 0;
    } else if (n == 4U && (modrm & 0xc7U) == 0x44U && p[2] == 0x24U && p[3] <= 16U &&
               (p[3] & 3U) == 0U) {
      disp = static_cast<int32_t>(p[3]);
    }
    if (disp < 0 || disp + 4 > alloc_depth) return false;
    if (out_src_reg != nullptr) *out_src_reg = src_reg;
    return true;
  };
  for (unsigned count = 0U; count != 24U && offset < available && offset < 64U; ++count) {
    DecodedInsn insn{};
    if (decode_one(mode, code + offset, available - offset, pc + offset, &insn) != Error::kNone)
      return false;
    const uint8_t* p = code + offset;
    const size_t n = insn.length;
    if (candidate.instruction_size != 0U) {
      if (!x64 && n == 5U && p[0] == 0xe8U &&
          ((available - offset >= 6U && p[5] == 0x5bU) ||
           (available - offset >= 11U && p[5] == 0x81U && p[6] == 0xc3U))) {
        if (got || got_ready || count + 1U >= 24U || candidate.caller_register == 3U) return false;
        if (insn.target == pc + offset + 5U && available - offset >= 6U && p[5] == 0x5bU) {
          got = true;
          offset += 6U;
          ++count;
          continue;
        }
        if (insn.target != pc + offset + 5U && available - offset >= 11U && p[5] == 0x81U &&
            p[6] == 0xc3U && is_x86_bx_pc_thunk(insn.target)) {
          got_ready = true;
          offset += 11U;
          ++count;
          continue;
        }
        return false;
      }
      if (!x64 && got) {
        if (n == 6U && p[0] == 0x81U && p[1] == 0xc3U) {
          got = false;
          got_ready = true;
          offset += n;
          continue;
        }
        return false;
      }
      if ((insn.opcode == 0xe8U || insn.opcode == 0xe9U || insn.opcode == 0xebU) &&
          (insn.reference == Reference::kCall || insn.reference == Reference::kBranch)) {
        if (popped_frame && (insn.reference != Reference::kBranch ||
                             (insn.opcode != 0xe9U && insn.opcode != 0xebU))) {
          return false;
        }
        if (!x64 && candidate.push && (insn.opcode != 0xe8U || insn.reference != Reference::kCall))
          return false;
        *result = candidate;
        return true;
      }
      // A frame-based x64 tail wrapper restores BP before the tail transfer.
      if (x64 && n == 1U && p[0] == 0x5dU && frame && !popped_frame && stack_depth == 8) {
        frame = false;
        popped_frame = true;
        stack_depth = 0;
        offset += n;
        continue;
      }
      if (!x64) {
        if (n == 3U && p[0] == 0x83U && p[1] == 0xecU && p[2] < 0x80U && (p[2] & 3U) == 0U) {
          const int32_t delta = static_cast<int32_t>(p[2]);
          stack_depth += delta;
          alloc_depth += delta;
          offset += n;
          continue;
        }
        if (n == 4U && p[0] == 0x8dU && p[1] == 0x64U && p[2] == 0x24U &&
            sign_extend_u8(p[3]) <= 0 && ((-sign_extend_u8(p[3])) & 3) == 0) {
          const int32_t delta = -sign_extend_u8(p[3]);
          stack_depth += delta;
          alloc_depth += delta;
          offset += n;
          continue;
        }
        if (match_x86_incoming_arg(p, n, 0xffU, nullptr)) {
          stack_depth += 4;
          if (alloc_depth > 0) alloc_depth += 4;
          offset += n;
          continue;
        }
        uint8_t arg_reg = 0xffU;
        if (match_x86_incoming_arg(p, n, 0x8bU, &arg_reg) && arg_reg != candidate.caller_register) {
          offset += n;
          continue;
        }
        if (n == 1U && p[0] >= 0x50U && p[0] <= 0x57U && p[0] != 0x54U) {
          stack_depth += 4;
          if (alloc_depth > 0) alloc_depth += 4;
          offset += n;
          continue;
        }
        if (match_x86_outgoing_store(p, n, nullptr)) {
          offset += n;
          continue;
        }
      }
      return false;
    }

    if (!x64 && got) {
      if (n == 6U && p[0] == 0x81U && p[1] == 0xc3U) {
        got = false;
        got_ready = true;
        touched_gprs |= uint8_t{1U << 3U};
        offset += n;
        continue;
      }
      return false;
    }

    const size_t head = x64 && p[0] == 0x48U ? 1U : 0U;
    const bool load = n > head + 1U && p[head] == 0x8bU && (!x64 || head == 1U);
    const bool push =
        !x64 && ((frame && n == 3U && p[0] == 0xffU && p[1] == 0x75U && p[2] == 4U) ||
                 (!aligned && stack_depth == 0 && n == 3U && p[0] == 0xffU && p[1] == 0x34U &&
                  p[2] == 0x24U) ||
                 (!aligned && stack_depth > 0 && stack_depth <= 127 && n == 4U && p[0] == 0xffU &&
                  p[1] == 0x74U && p[2] == 0x24U && p[3] == static_cast<uint8_t>(stack_depth)));
    const uint8_t reg =
        push ? 0xffU : (load ? static_cast<uint8_t>((p[head + 1U] >> 3U) & 7U) : 0xffU);
    bool caller_memory = push;
    if (load &&
        (x64 ? (reg == 1U || reg == 2U) : (reg < 8U && reg != 3U && reg != 4U && reg != 5U))) {
      const uint8_t modrm = p[head + 1U];
      if (frame && n == head + 3U && (modrm & 0xc7U) == 0x45U && p[head + 2U] == (x64 ? 8U : 4U))
        caller_memory = true;
      if (!aligned && (modrm & 0xc7U) == 0x04U && n == head + 3U && p[head + 2U] == 0x24U &&
          stack_depth == 0)
        caller_memory = true;
      if (!aligned && (modrm & 0xc7U) == 0x44U && n == head + 4U && p[head + 2U] == 0x24U &&
          sign_extend_u8(p[head + 3U]) == stack_depth)
        caller_memory = true;
    }
    if (caller_memory) {
      const bool use_push_helper =
          push || (!x64 && (reg > 2U || (touched_gprs & static_cast<uint8_t>(1U << reg)) != 0U));
      candidate = {static_cast<uint16_t>(offset), static_cast<uint8_t>(n), reg, use_push_helper,
                   static_cast<uint16_t>(offset + n)};
      if (push) {
        stack_depth += 4;
        if (alloc_depth > 0) alloc_depth += 4;
      }
      offset += n;
      continue;
    }
    if (insn.is_endbr || (n == 1U && p[0] == 0x90U)) {
      offset += n;
      continue;
    }
    if (n == 1U && (p[0] == 0x55U || p[0] == 0x53U || p[0] == 0x56U || p[0] == 0x57U ||
                    (!x64 && p[0] == 0x50U))) {
      // x64 RSI/RDI are arguments, so only BP/BX may be saved in this grammar.
      if (x64 && p[0] >= 0x56U) return false;
      touched_gprs |= static_cast<uint8_t>(1U << (p[0] & 7U));
      const int32_t word = x64 ? 8 : 4;
      stack_depth += word;
      if (alloc_depth > 0) alloc_depth += word;
      offset += n;
      continue;
    }
    if (!frame && stack_depth == (x64 ? 8 : 4) &&
        ((n == (x64 ? 3U : 2U) && head == (x64 ? 1U : 0U) && p[head] == 0x89U &&
          p[head + 1U] == 0xe5U) ||
         (!x64 && n == 4U && p[0] == 0x8dU && p[1] == 0x6cU && p[2] == 0x24U && p[3] == 0x00U))) {
      frame = true;
      offset += n;
      continue;
    }
    if (n == head + 3U && (!x64 || head == 1U) && p[head] == 0x83U && p[head + 1U] == 0xecU &&
        p[head + 2U] < 0x80U && (p[head + 2U] & (x64 ? 7U : 3U)) == 0U) {
      const int32_t delta = static_cast<int32_t>(p[head + 2U]);
      stack_depth += delta;
      alloc_depth += delta;
      offset += n;
      continue;
    }
    if (!x64 && n == 4U && p[0] == 0x8dU && p[1] == 0x64U && p[2] == 0x24U &&
        sign_extend_u8(p[3]) <= 0 && ((-sign_extend_u8(p[3])) & 3) == 0) {
      const int32_t delta = -sign_extend_u8(p[3]);
      stack_depth += delta;
      alloc_depth += delta;
      offset += n;
      continue;
    }
    if (!x64 && frame && !aligned && n == 3U && p[0] == 0x83U && p[1] == 0xe4U && p[2] == 0xf0U) {
      aligned = true;
      alloc_depth = 0;
      offset += n;
      continue;
    }
    if (!x64 && !got && !got_ready && n == 5U && p[0] == 0xe8U) {
      if (insn.target == pc + offset + 5U && available - offset >= 6U && p[5] == 0x5bU) {
        if (count + 1U >= 24U) return false;
        got = true;
        touched_gprs |= uint8_t{1U << 3U};
        offset += 6U;  // The paired CALL-next/POP EBX leaves the caller stack intact.
        ++count;
        continue;
      }
      if (insn.target != pc + offset + 5U && available - offset >= 11U && p[5] == 0x81U &&
          p[6] == 0xc3U && is_x86_bx_pc_thunk(insn.target)) {
        if (count + 1U >= 24U) return false;
        got_ready = true;
        touched_gprs |= uint8_t{1U << 3U};
        offset += 11U;
        ++count;
        continue;
      }
    }
    if (!x64) {
      uint8_t arg_reg = 0xffU;
      if (match_x86_incoming_arg(p, n, 0x8bU, &arg_reg)) {
        touched_gprs |= static_cast<uint8_t>(1U << arg_reg);
        offset += n;
        continue;
      }
      uint8_t src_reg = 0xffU;
      if (match_x86_outgoing_store(p, n, &src_reg)) {
        touched_gprs |= static_cast<uint8_t>(1U << src_reg);
        offset += n;
        continue;
      }
    }
    return false;
  }
  return false;
}

// Apply after ordinary relocation/CFI generation. Keeping the original plan
// preserves source boundaries and migration maps. i386 PUSH/POP-lowered thunks
// are already emitted as register-preserving helper calls during block emission.
[[nodiscard]] inline bool apply_caller_thunk(const BlockPlan& plan, const CallerThunk& thunk,
                                             uint8_t* code, size_t capacity) noexcept {
  if (code == nullptr || thunk.instruction_size == 0U) return false;
  if (!thunk.push) {
    if (plan.mode == Mode::kX64 ? (thunk.caller_register != 1U && thunk.caller_register != 2U)
                                : thunk.caller_register > 2U) {
      return false;
    }
  }
  if (thunk.push &&
      (plan.mode != Mode::kX86 || (thunk.instruction_size != 3U && thunk.instruction_size != 4U) ||
       (thunk.caller_register != 0xffU &&
        (thunk.caller_register >= 8U || thunk.caller_register == 4U))))
    return false;
  for (size_t i = 0U; i != plan.count; ++i) {
    const auto& instruction = plan.instructions[i];
    if (instruction.source_offset < thunk.source_offset) {
      if (!thunk.push &&
          (instruction.form == BlockForm::kCall || instruction.form == BlockForm::kIndirectRelay ||
           (instruction.form == BlockForm::kPcThunk &&
            instruction.thunk_register == thunk.caller_register))) {
        return false;
      }
      continue;
    }
    if (instruction.source_offset != thunk.source_offset) continue;
    if (thunk.push) {
      return instruction.form == BlockForm::kCallerThunkPush &&
             instruction.decoded.length == thunk.instruction_size &&
             instruction.thunk_register == thunk.caller_register &&
             instruction.output_offset <= capacity &&
             instruction.output_size <= capacity - instruction.output_offset;
    }
    if (instruction.form != BlockForm::kCopy || instruction.output_size != thunk.instruction_size ||
        instruction.output_offset > capacity ||
        thunk.instruction_size > capacity - instruction.output_offset)
      return false;
    uint8_t* output = code + instruction.output_offset;
    for (size_t j = 0U; j != thunk.instruction_size; ++j) output[j] = 0x90U;
    return true;
  }
  return false;
}

}  // namespace yukiihook::arch::x86
#endif  // YUKIIHOOK_SRC_INTERNAL_INTEL_CALLER_THUNK_HPP_
