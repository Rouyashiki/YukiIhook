// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Rouyashiki <https://rouyashiki.org>

#include "internal/insn_decode.hpp"

#if YUKIIHOOK_ENABLE_PATTERN_SCAN

#include <algorithm>
#include <cstring>

#include "arch/arm32.hpp"
#include "arch/arm64.hpp"
#include "arch/x86.hpp"
#include "internal/bounds.hpp"
#include "internal/patch_backend.hpp"
#include "internal/raw_sys.hpp"
#include "internal/sig_guard.hpp"

#pragma GCC visibility push(hidden)

namespace yukiihook::insn_decode {

bool decode_arm64_bytes(const uint8_t* code, size_t len, uint64_t pc, uint32_t flags,
                        yukiihook_c_insn_target_info* out, bool* is_ptr_load_out) noexcept {
  if (is_ptr_load_out != nullptr) *is_ptr_load_out = false;
  if (code == nullptr || out == nullptr || len < 4U || (pc & 3ULL) != 0ULL) return false;
  uint32_t w0 = 0U;
  memcpy(&w0, code, sizeof(w0));

  const bool fuse_pair = (flags & YUKIIHOOK_C_DECODE_SINGLE_INSN) == 0U;
  out->arch = YUKIIHOOK_C_ARCH_ARM64;
  out->ref_kind = YUKIIHOOK_C_INSN_REF_NONE;
  out->insn_size = 0U;
  out->target_address = nullptr;

  auto sxt64 = [](uint32_t val, unsigned bits) noexcept -> int64_t {
    return a64::extend(val, bits);
  };

  // Unconditional B / BL (imm26)
  if ((w0 & 0x7c000000U) == 0x14000000U) {
    const bool is_call = (w0 & 0x80000000U) != 0U;
    const int64_t off = sxt64(w0 & 0x03ffffffU, 26U) * 4;
    out->ref_kind = is_call ? YUKIIHOOK_C_INSN_REF_CALL : YUKIIHOOK_C_INSN_REF_BRANCH;
    out->insn_size = 4U;
    out->target_address =
        reinterpret_cast<void*>(static_cast<uintptr_t>(pc + static_cast<uint64_t>(off)));
    return true;
  }

  // B.cond / BC.cond (imm19)
  if ((w0 & 0xff000000U) == 0x54000000U) {
    if ((w0 & 0x10U) != 0U && (w0 & 0xfU) >= 14U) return false;
    const int64_t off = sxt64((w0 >> 5U) & 0x7ffffU, 19U) * 4;
    out->ref_kind = YUKIIHOOK_C_INSN_REF_BRANCH;
    out->insn_size = 4U;
    out->target_address =
        reinterpret_cast<void*>(static_cast<uintptr_t>(pc + static_cast<uint64_t>(off)));
    return true;
  }

  // CBZ / CBNZ (imm19)
  if ((w0 & 0x7e000000U) == 0x34000000U) {
    const int64_t off = sxt64((w0 >> 5U) & 0x7ffffU, 19U) * 4;
    out->ref_kind = YUKIIHOOK_C_INSN_REF_BRANCH;
    out->insn_size = 4U;
    out->target_address =
        reinterpret_cast<void*>(static_cast<uintptr_t>(pc + static_cast<uint64_t>(off)));
    return true;
  }

  // TBZ / TBNZ (imm14)
  if ((w0 & 0x7e000000U) == 0x36000000U) {
    const int64_t off = sxt64((w0 >> 5U) & 0x3fffU, 14U) * 4;
    out->ref_kind = YUKIIHOOK_C_INSN_REF_BRANCH;
    out->insn_size = 4U;
    out->target_address =
        reinterpret_cast<void*>(static_cast<uintptr_t>(pc + static_cast<uint64_t>(off)));
    return true;
  }

  // ARMv9.6 FEAT_CMPBR CB<cc> / CBB<cc> / CBH<cc> (imm9)
  if ((w0 & 0x7f00c000U) == 0x74000000U || (w0 & 0xff008000U) == 0x74008000U ||
      (w0 & 0x7f004000U) == 0x75000000U) {
    const unsigned cc = (w0 >> 21U) & 7U;
    if (cc != 4U && cc != 5U) {
      const int64_t off = sxt64((w0 >> 5U) & 0x1ffU, 9U) * 4;
      out->ref_kind = YUKIIHOOK_C_INSN_REF_BRANCH;
      out->insn_size = 4U;
      out->target_address =
          reinterpret_cast<void*>(static_cast<uintptr_t>(pc + static_cast<uint64_t>(off)));
      return true;
    }
  }

  // ADR / ADRP
  if ((w0 & 0x1f000000U) == 0x10000000U) {
    const bool is_adrp = (w0 & 0x80000000U) != 0U;
    const uint32_t rd = w0 & 31U;
    const uint32_t raw21 = (((w0 >> 5U) & 0x7ffffU) << 2U) | ((w0 >> 29U) & 3U);
    const int64_t imm = sxt64(raw21, 21U);
    const uint64_t base = is_adrp ? (pc & ~uint64_t{0xfffULL}) : pc;
    const uint64_t step = is_adrp ? static_cast<uint64_t>(imm * 4096) : static_cast<uint64_t>(imm);
    const uint64_t addr = base + step;

    if (is_adrp && fuse_pair && len >= 8U && rd != 31U) {
      uint32_t w1 = 0U;
      memcpy(&w1, code + 4U, sizeof(w1));
      // ADD Xm, Xd, #imm12{, LSL #12} (64-bit)
      if ((w1 & 0xff000000U) == 0x91000000U && ((w1 >> 5U) & 31U) == rd) {
        const uint32_t sh = (w1 >> 22U) & 3U;
        if (sh <= 1U) {
          const uint64_t add_off = static_cast<uint64_t>((w1 >> 10U) & 0xfffU)
                                   << (sh == 1U ? 12U : 0U);
          out->ref_kind = YUKIIHOOK_C_INSN_REF_CODE_OR_DATA_ADDR;
          out->insn_size = 8U;
          out->target_address = reinterpret_cast<void*>(static_cast<uintptr_t>(addr + add_off));
          return true;
        }
      }
      // Unsigned-offset LDR/STR [Xd, #pimm]
      if ((w1 & 0x3b000000U) == 0x39000000U && ((w1 >> 5U) & 31U) == rd) {
        const uint32_t sz = (w1 >> 30U) & 3U;
        const bool vr = (w1 & 0x04000000U) != 0U;
        const uint32_t opc = (w1 >> 22U) & 3U;
        const bool unallocated = (!vr && sz >= 2U && opc == 3U) || (vr && sz >= 1U && opc >= 2U);
        if (!unallocated) {
          const unsigned scale = (vr && sz == 0U && (opc & 2U) != 0U) ? 4U : sz;
          const uint64_t mem_off = static_cast<uint64_t>((w1 >> 10U) & 0xfffU) << scale;
          out->ref_kind = YUKIIHOOK_C_INSN_REF_MEM_LOAD_STORE;
          out->insn_size = 8U;
          out->target_address = reinterpret_cast<void*>(static_cast<uintptr_t>(addr + mem_off));
          if (is_ptr_load_out != nullptr) *is_ptr_load_out = (!vr && sz == 3U && opc == 1U);
          return true;
        }
      }
    }

    out->ref_kind = YUKIIHOOK_C_INSN_REF_CODE_OR_DATA_ADDR;
    out->insn_size = 4U;
    out->target_address = reinterpret_cast<void*>(static_cast<uintptr_t>(addr));
    return true;
  }

  // PC-relative literal loads (GPR / FP-SIMD / PRFM)
  if ((w0 & 0x3b000000U) == 0x18000000U) {
    const bool vr = (w0 & 0x04000000U) != 0U;
    const uint32_t opc = (w0 >> 30U) & 3U;
    if (vr && opc == 3U) return false;
    const int64_t off = sxt64((w0 >> 5U) & 0x7ffffU, 19U) * 4;
    out->ref_kind = YUKIIHOOK_C_INSN_REF_MEM_LOAD_STORE;
    out->insn_size = 4U;
    out->target_address =
        reinterpret_cast<void*>(static_cast<uintptr_t>(pc + static_cast<uint64_t>(off)));
    if (is_ptr_load_out != nullptr) *is_ptr_load_out = (!vr && opc == 1U);
    return true;
  }

  return false;
}

bool decode_arm32_bytes(const uint8_t* code, size_t len, uint32_t pc, bool thumb, uint32_t flags,
                        ReadWord32Fn read_lit_fn, void* read_lit_ctx,
                        yukiihook_c_insn_target_info* out, bool* is_ptr_load_out) noexcept {
  if (is_ptr_load_out != nullptr) *is_ptr_load_out = false;
  if (code == nullptr || out == nullptr) return false;
  const bool fuse_pair = (flags & YUKIIHOOK_C_DECODE_SINGLE_INSN) == 0U;
  out->arch = YUKIIHOOK_C_ARCH_ARM32;
  out->ref_kind = YUKIIHOOK_C_INSN_REF_NONE;
  out->insn_size = 0U;
  out->target_address = nullptr;

  if (!thumb) {
    if (len < 4U || (pc & 3U) != 0U) return false;
    uint32_t w0 = 0U;
    memcpy(&w0, code, sizeof(w0));
    arm32::Instruction insn{};
    if (arm32::detail::decode_a32(w0, pc, &insn) != arm32::Error::None) return false;
    switch (insn.kind) {
      case arm32::Kind::ArmBranch:
        out->ref_kind = YUKIIHOOK_C_INSN_REF_BRANCH;
        out->insn_size = 4U;
        out->target_address = reinterpret_cast<void*>(static_cast<uintptr_t>(insn.target));
        return true;
      case arm32::Kind::ArmCall:
      case arm32::Kind::ArmBlxImm:
        out->ref_kind = YUKIIHOOK_C_INSN_REF_CALL;
        out->insn_size = 4U;
        out->target_address = reinterpret_cast<void*>(static_cast<uintptr_t>(insn.target));
        return true;
      case arm32::Kind::ArmAdr:
        out->ref_kind = YUKIIHOOK_C_INSN_REF_CODE_OR_DATA_ADDR;
        out->insn_size = 4U;
        out->target_address = reinterpret_cast<void*>(static_cast<uintptr_t>(insn.target));
        return true;
      case arm32::Kind::ArmLiteral:
      case arm32::Kind::ArmVldrLit: {
        const uint32_t rt = (w0 >> 12U) & 0xfU;
        if ((w0 >> 28U) == 0xeU && insn.kind == arm32::Kind::ArmLiteral &&
            insn.access_width == 4U && fuse_pair && len >= 8U && rt < 15U &&
            read_lit_fn != nullptr) {
          uint32_t w1 = 0U;
          memcpy(&w1, code + 4U, sizeof(w1));
          const uint32_t w1_rd = (w1 >> 12U) & 0xfU;
          const bool add_pc_rt = w1_rd < 15U && ((w1 & 0xffff0fffU) == (0xe08f0000U | rt) ||
                                                 (w1 & 0xffff0fffU) == (0xe080000fU | (rt << 16U)));
          const bool ldr_pc_rt = w1_rd < 15U && ((w1 & 0xffff0fffU) == (0xe79f0000U | rt));
          if (add_pc_rt || ldr_pc_rt) {
            uint32_t delta = 0U;
            if (read_lit_fn(insn.target, &delta, read_lit_ctx)) {
              const uint32_t eff = (pc + 4U + 8U) + delta;
              out->ref_kind = add_pc_rt ? YUKIIHOOK_C_INSN_REF_CODE_OR_DATA_ADDR
                                        : YUKIIHOOK_C_INSN_REF_MEM_LOAD_STORE;
              out->insn_size = 8U;
              out->target_address = reinterpret_cast<void*>(static_cast<uintptr_t>(eff));
              if (is_ptr_load_out != nullptr) *is_ptr_load_out = ldr_pc_rt;
              return true;
            }
          }
        }
        out->ref_kind = YUKIIHOOK_C_INSN_REF_MEM_LOAD_STORE;
        out->insn_size = 4U;
        out->target_address = reinterpret_cast<void*>(static_cast<uintptr_t>(insn.target));
        if (is_ptr_load_out != nullptr) {
          *is_ptr_load_out = (insn.kind == arm32::Kind::ArmLiteral && insn.access_width == 4U);
        }
        return true;
      }
      default:
        return false;
    }
  }

  // Thumb / Thumb-2
  if (len < 2U || (pc & 1U) != 0U) return false;
  uint16_t hw1 = 0U;
  memcpy(&hw1, code, sizeof(hw1));
  if (hw1 == 0xb501U && fuse_pair && len >= 6U) {
    uint16_t bhw1 = 0U;
    uint16_t bhw2 = 0U;
    memcpy(&bhw1, code + 2U, sizeof(bhw1));
    memcpy(&bhw2, code + 4U, sizeof(bhw2));
    arm32::Instruction blx_insn{};
    if (arm32::thumb_is_32bit(bhw1) &&
        arm32::detail::decode_t32(bhw1, bhw2, pc + 2U, &blx_insn) == arm32::Error::None &&
        blx_insn.kind == arm32::Kind::ThumbBlx32) {
      out->ref_kind = YUKIIHOOK_C_INSN_REF_BRANCH;
      out->insn_size = 6U;
      out->target_address = reinterpret_cast<void*>(static_cast<uintptr_t>(blx_insn.target));
      return true;
    }
  }
  arm32::Instruction insn{};
  if (arm32::thumb_is_32bit(hw1)) {
    if (len < 4U) return false;
    uint16_t hw2 = 0U;
    memcpy(&hw2, code + 2U, sizeof(hw2));
    if (arm32::detail::decode_t32(hw1, hw2, pc, &insn) != arm32::Error::None) return false;
  } else {
    if (arm32::detail::decode_t16(hw1, pc, &insn) != arm32::Error::None) return false;
  }

  switch (insn.kind) {
    case arm32::Kind::ThumbBranch16Cond:
    case arm32::Kind::ThumbBranch16:
    case arm32::Kind::ThumbCbz:
    case arm32::Kind::ThumbBranch32Cond:
    case arm32::Kind::ThumbBranch32:
      out->ref_kind = YUKIIHOOK_C_INSN_REF_BRANCH;
      out->insn_size = insn.width;
      out->target_address = reinterpret_cast<void*>(static_cast<uintptr_t>(insn.target));
      return true;
    case arm32::Kind::ThumbBl32:
    case arm32::Kind::ThumbBlx32:
      out->ref_kind = YUKIIHOOK_C_INSN_REF_CALL;
      out->insn_size = 4U;
      out->target_address = reinterpret_cast<void*>(static_cast<uintptr_t>(insn.target));
      return true;
    case arm32::Kind::ThumbAdr16:
    case arm32::Kind::ThumbAdr32:
      out->ref_kind = YUKIIHOOK_C_INSN_REF_CODE_OR_DATA_ADDR;
      out->insn_size = insn.width;
      out->target_address = reinterpret_cast<void*>(static_cast<uintptr_t>(insn.target));
      return true;
    case arm32::Kind::ThumbPldPliLit32:
      out->ref_kind = YUKIIHOOK_C_INSN_REF_MEM_LOAD_STORE;
      out->insn_size = 4U;
      out->target_address = reinterpret_cast<void*>(static_cast<uintptr_t>(insn.target));
      return true;
    case arm32::Kind::ThumbLdrLit16:
    case arm32::Kind::ThumbLiteral32:
    case arm32::Kind::ThumbVldrLit32: {
      const uint32_t rt = insn.kind == arm32::Kind::ThumbLdrLit16 ? ((hw1 >> 8U) & 7U)
                                                                  : ((insn.raw_hi >> 12U) & 0xfU);
      const bool gpr_word_load =
          insn.kind == arm32::Kind::ThumbLdrLit16 ||
          (insn.kind == arm32::Kind::ThumbLiteral32 && insn.access_width == 4U);
      if (gpr_word_load && fuse_pair && len >= static_cast<size_t>(insn.width) + 2U && rt < 13U &&
          read_lit_fn != nullptr) {
        uint16_t next_hw = 0U;
        memcpy(&next_hw, code + insn.width, sizeof(next_hw));
        const uint16_t expected_add_pc =
            static_cast<uint16_t>(0x4478U | (rt & 7U) | ((rt & 8U) << 4U));
        if (next_hw == expected_add_pc) {
          uint32_t delta = 0U;
          if (read_lit_fn(insn.target, &delta, read_lit_ctx)) {
            const uint32_t eff = (pc + insn.width + 4U) + delta;
            out->ref_kind = YUKIIHOOK_C_INSN_REF_CODE_OR_DATA_ADDR;
            out->insn_size = static_cast<uint32_t>(insn.width) + 2U;
            out->target_address = reinterpret_cast<void*>(static_cast<uintptr_t>(eff));
            return true;
          }
        }
      }
      out->ref_kind = YUKIIHOOK_C_INSN_REF_MEM_LOAD_STORE;
      out->insn_size = insn.width;
      out->target_address = reinterpret_cast<void*>(static_cast<uintptr_t>(insn.target));
      if (is_ptr_load_out != nullptr) *is_ptr_load_out = gpr_word_load;
      return true;
    }
    default:
      return false;
  }
}

#if YUKIIHOOK_ARCH_X64 || YUKIIHOOK_ARCH_X86
#if YUKIIHOOK_ARCH_X86
// Recognize a compiler get-PC thunk followed by ADD and a disp32 memory
// reference. An incomplete or different sequence remains an ordinary CALL.
static bool decode_x86_pic_reference(uintptr_t addr, const uint8_t* first,
                                     const arch::x86::DecodedInsn& call,
                                     yukiihook_c_insn_target_info& info,
                                     bool& is_ptr_load) noexcept {
  if (call.length != 5U || first[0] != 0xe8U || call.reference != arch::x86::Reference::kCall ||
      addr > UINTPTR_MAX - 7U)
    return false;
  uintptr_t thunk_addr = static_cast<uintptr_t>(call.target);
  uint8_t thunk[8]{};
  if (!detail::read_executable_bytes(thunk_addr, thunk, 4U)) return false;
  if (thunk[0] == 0xf3U && thunk[1] == 0x0fU && thunk[2] == 0x1eU && thunk[3] == 0xfbU) {
    if (thunk_addr > UINTPTR_MAX - 4U) return false;
    thunk_addr += 4U;
    if (!detail::read_executable_bytes(thunk_addr, thunk, 4U)) return false;
  }
  const uint8_t reg = (thunk[1] >> 3U) & 7U;
  const uint8_t mod = thunk[1] >> 6U;
  if (thunk[0] != 0x8bU || (thunk[1] & 7U) != 4U || mod == 3U || thunk[2] != 0x24U || reg == 4U)
    return false;
  const size_t displacement_size = mod == 0U ? 0U : (mod == 1U ? 1U : 4U);
  if (displacement_size != 0U &&
      (thunk_addr > UINTPTR_MAX - (4U + displacement_size) ||
       !detail::read_executable_bytes(thunk_addr + 4U, thunk + 4U, displacement_size)))
    return false;
  for (size_t i = 0U; i < displacement_size; ++i) {
    if (thunk[3U + i] != 0U) return false;
  }
  if (thunk[3U + displacement_size] != 0xc3U) return false;

  uint8_t add[6]{};
  if (!detail::read_executable_bytes(addr + 5U, add, 2U)) return false;
  const bool eax_imm32 = add[0] == 0x05U && reg == 0U;
  if (!eax_imm32 && ((add[0] != 0x81U && add[0] != 0x83U) || add[1] != (0xc0U | reg))) return false;
  const size_t add_size = eax_imm32 ? 5U : (add[0] == 0x81U ? 6U : 3U);
  if (addr > UINTPTR_MAX - (5U + add_size + 6U) ||
      !detail::read_executable_bytes(addr + 7U, add + 2U, add_size - 2U))
    return false;
  uint32_t adjustment = 0U;
  if (add_size != 3U) {
    std::memcpy(&adjustment, add + (eax_imm32 ? 1U : 2U), sizeof(adjustment));
  } else {
    adjustment = add[2] | ((add[2] & 0x80U) != 0U ? 0xffffff00U : 0U);
  }
  uint8_t memory[6]{};
  if (!detail::read_executable_bytes(addr + 5U + add_size, memory, sizeof(memory)) ||
      (memory[0] != 0x8bU && memory[0] != 0x8dU) ||
      (memory[1] & 0xc7U) != static_cast<uint8_t>(0x80U | reg))
    return false;
  uint32_t displacement = 0U;
  std::memcpy(&displacement, memory + 2U, sizeof(displacement));
  const uint32_t target = static_cast<uint32_t>(addr) + 5U + adjustment + displacement;
  info.arch = YUKIIHOOK_C_ARCH_X86;
  info.ref_kind = memory[0] == 0x8dU ? YUKIIHOOK_C_INSN_REF_CODE_OR_DATA_ADDR
                                     : YUKIIHOOK_C_INSN_REF_MEM_LOAD_STORE;
  info.insn_size = static_cast<uint32_t>(5U + add_size + sizeof(memory));
  info.target_address = reinterpret_cast<void*>(static_cast<uintptr_t>(target));
  is_ptr_load = memory[0] == 0x8bU;
  return true;
}
#endif
#if YUKIIHOOK_ARCH_X64
// Match a complete MOVABS followed by a near indirect CALL/JMP through the
// same register. Any other sequence retains the single-instruction result.
static bool decode_x64_imm_branch(uintptr_t addr, const uint8_t* first,
                                  const arch::x86::DecodedInsn& mov,
                                  yukiihook_c_insn_target_info& info, bool& is_ptr_load) noexcept {
  if (mov.length != 10U || (first[0] != 0x48U && first[0] != 0x49U) || first[1] < 0xb8U ||
      first[1] > 0xbfU || addr > UINTPTR_MAX - 12U)
    return false;
  const uint8_t loaded_reg = static_cast<uint8_t>((first[1] & 7U) | ((first[0] & 1U) << 3U));
  uint8_t branch[3]{};
  if (!detail::read_executable_bytes(addr + 10U, branch, 2U)) return false;
  size_t branch_size = 2U;
  uint8_t rex = 0U;
  size_t offset = 0U;
  if (branch[0] == 0x40U || branch[0] == 0x41U || branch[0] == 0x48U || branch[0] == 0x49U) {
    if (addr > UINTPTR_MAX - 13U || !detail::read_executable_bytes(addr + 12U, branch + 2U, 1U))
      return false;
    rex = branch[0];
    offset = 1U;
    branch_size = 3U;
  }
  const uint8_t modrm = branch[offset + 1U];
  const uint8_t group = (modrm >> 3U) & 7U;
  const uint8_t branch_reg = static_cast<uint8_t>((modrm & 7U) | ((rex & 1U) << 3U));
  if (branch[offset] != 0xffU || (modrm & 0xc0U) != 0xc0U || (group != 2U && group != 4U) ||
      branch_reg != loaded_reg)
    return false;
  uint64_t target = 0U;
  std::memcpy(&target, first + 2U, sizeof(target));
  info.arch = YUKIIHOOK_C_ARCH_X64;
  info.ref_kind = group == 2U ? YUKIIHOOK_C_INSN_REF_CALL : YUKIIHOOK_C_INSN_REF_BRANCH;
  info.insn_size = static_cast<uint32_t>(10U + branch_size);
  info.target_address = reinterpret_cast<void*>(static_cast<uintptr_t>(target));
  is_ptr_load = false;
  return true;
}
#endif
static int32_t decode_x86_target(uintptr_t addr, yukiihook_c_insn_target_info& info,
                                 bool& is_ptr_load, uint32_t flags) noexcept {
  namespace x86 = arch::x86;
  constexpr auto mode = YUKIIHOOK_ARCH_X64 ? x86::Mode::kX64 : x86::Mode::kX86;
  const size_t page_size = raw_sys::page_size();
  if (page_size == 0) return YUKIIHOOK_C_INVALID_ARGUMENT;
  uint8_t bytes[x86::kMaxInsnSize]{};
  const size_t first = std::min(sizeof(bytes), page_size - addr % page_size);
  if (!detail::read_executable_bytes(addr, bytes, first)) return YUKIIHOOK_C_INVALID_ARGUMENT;
  x86::DecodedInsn d{};
  auto err = x86::decode_one(mode, bytes, first, addr, &d);
  if (err == x86::Error::kTruncated && first < sizeof(bytes)) {
    if (addr > UINTPTR_MAX - first ||
        !detail::read_executable_bytes(addr + first, bytes + first, sizeof(bytes) - first))
      return YUKIIHOOK_C_INVALID_ARGUMENT;
    err = x86::decode_one(mode, bytes, sizeof(bytes), addr, &d);
  }
  if (err != x86::Error::kNone) return YUKIIHOOK_C_UNSUPPORTED_INSTRUCTION;
#if YUKIIHOOK_ARCH_X86
  if ((flags & YUKIIHOOK_C_DECODE_SINGLE_INSN) == 0U &&
      decode_x86_pic_reference(addr, bytes, d, info, is_ptr_load))
    return YUKIIHOOK_C_SUCCESS;
#elif YUKIIHOOK_ARCH_X64
  if ((flags & YUKIIHOOK_C_DECODE_SINGLE_INSN) == 0U &&
      decode_x64_imm_branch(addr, bytes, d, info, is_ptr_load))
    return YUKIIHOOK_C_SUCCESS;
#endif
  switch (d.reference) {
    case x86::Reference::kBranch:
      info.ref_kind = YUKIIHOOK_C_INSN_REF_BRANCH;
      break;
    case x86::Reference::kCall:
      info.ref_kind = YUKIIHOOK_C_INSN_REF_CALL;
      break;
    case x86::Reference::kAddress:
      info.ref_kind = YUKIIHOOK_C_INSN_REF_CODE_OR_DATA_ADDR;
      break;
    case x86::Reference::kMemory:
      info.ref_kind = YUKIIHOOK_C_INSN_REF_MEM_LOAD_STORE;
      break;
    case x86::Reference::kNone:
      return YUKIIHOOK_C_UNSUPPORTED_INSTRUCTION;
  }
  info.insn_size = d.length;
  info.arch = YUKIIHOOK_ARCH_X64 ? YUKIIHOOK_C_ARCH_X64 : YUKIIHOOK_C_ARCH_X86;
  info.target_address = reinterpret_cast<void*>(static_cast<uintptr_t>(d.target));
  is_ptr_load = d.is_pointer_load;
  return YUKIIHOOK_C_SUCCESS;
}
#endif

int32_t decode_live_insn_target(const void* insn_address, uint32_t flags,
                                yukiihook_c_insn_target_info* out_info) noexcept {
  if (insn_address == nullptr || out_info == nullptr) return YUKIIHOOK_C_NULL_POINTER;
  if (out_info->struct_size != sizeof(*out_info)) return YUKIIHOOK_C_INVALID_ARGUMENT;
  constexpr uint32_t kKnownFlags = YUKIIHOOK_C_DECODE_FUSE_PAIR | YUKIIHOOK_C_DECODE_SINGLE_INSN |
                                   YUKIIHOOK_C_DECODE_DEREF_GOT | YUKIIHOOK_C_DECODE_THUMB |
                                   YUKIIHOOK_C_DECODE_ARM;
  if ((flags & ~kKnownFlags) != 0U) return YUKIIHOOK_C_INVALID_ARGUMENT;
  if ((flags & (YUKIIHOOK_C_DECODE_THUMB | YUKIIHOOK_C_DECODE_ARM)) ==
      (YUKIIHOOK_C_DECODE_THUMB | YUKIIHOOK_C_DECODE_ARM)) {
    return YUKIIHOOK_C_INVALID_ARGUMENT;
  }

  yukiihook_c_insn_target_info tmp{};
  tmp.struct_size = out_info->struct_size;
  tmp.ref_kind = YUKIIHOOK_C_INSN_REF_NONE;
  tmp.insn_size = 0U;
  tmp.arch = YUKIIHOOK_C_ARCH_UNKNOWN;
  tmp.target_address = nullptr;

  bool is_ptr_load = false;
#if defined(__aarch64__)
  const uintptr_t addr = strip_pac_insn_ptr(reinterpret_cast<uintptr_t>(insn_address));
  if ((addr & 3U) != 0U) return YUKIIHOOK_C_INVALID_ARGUMENT;
  const size_t ps = raw_sys::page_size();
  const size_t page_rem = ps - (addr % ps);
  uint8_t buf[8]{};
  const size_t want = ((flags & YUKIIHOOK_C_DECODE_SINGLE_INSN) == 0U &&
                       (page_rem >= 8U || page_range_executable(addr, 8U)))
                          ? 8U
                          : 4U;
  size_t read_len = want;
  if (!detail::read_executable_bytes(addr, buf, read_len)) {
    if (read_len == 8U && detail::read_executable_bytes(addr, buf, 4U)) {
      read_len = 4U;
    } else {
      return YUKIIHOOK_C_INVALID_ARGUMENT;
    }
  }
  if (!decode_arm64_bytes(buf, read_len, static_cast<uint64_t>(addr), flags, &tmp, &is_ptr_load)) {
    return YUKIIHOOK_C_UNSUPPORTED_INSTRUCTION;
  }
#elif defined(__arm__)
  const uintptr_t raw = reinterpret_cast<uintptr_t>(insn_address);
  const bool thumb = (flags & YUKIIHOOK_C_DECODE_THUMB) != 0U
                         ? true
                         : ((flags & YUKIIHOOK_C_DECODE_ARM) != 0U ? false : ((raw & 1U) != 0U));
  const uintptr_t addr = raw & ~uintptr_t{1};
  if ((!thumb && (addr & 3U) != 0U) || (thumb && (addr & 1U) != 0U)) {
    return YUKIIHOOK_C_INVALID_ARGUMENT;
  }
  uint8_t buf[8]{};
  size_t read_len = 8U;
  while (read_len >= (thumb ? 2U : 4U)) {
    if (detail::read_executable_bytes(addr, buf, read_len)) break;
    read_len -= 2U;
  }
  if (read_len < (thumb ? 2U : 4U)) return YUKIIHOOK_C_INVALID_ARGUMENT;
  auto live_lit_reader = [](uintptr_t lit_addr, uint32_t* out_word, void*) -> bool {
    return detail::read_executable_bytes(lit_addr, out_word, sizeof(*out_word)) ||
           sig_guard::safe_read_bytes(lit_addr, out_word, sizeof(*out_word));
  };
  if (!decode_arm32_bytes(buf, read_len, static_cast<uint32_t>(addr), thumb, flags, live_lit_reader,
                          nullptr, &tmp, &is_ptr_load)) {
    return YUKIIHOOK_C_UNSUPPORTED_INSTRUCTION;
  }
#elif YUKIIHOOK_ARCH_X64 || YUKIIHOOK_ARCH_X86
  if ((flags & (YUKIIHOOK_C_DECODE_ARM | YUKIIHOOK_C_DECODE_THUMB)) != 0)
    return YUKIIHOOK_C_INVALID_ARGUMENT;
  const int32_t rc =
      decode_x86_target(reinterpret_cast<uintptr_t>(insn_address), tmp, is_ptr_load, flags);
  if (rc != YUKIIHOOK_C_SUCCESS) return rc;
#else
  (void)insn_address;
  (void)is_ptr_load;
  return YUKIIHOOK_C_UNSUPPORTED_ARCHITECTURE;
#endif

  if ((flags & YUKIIHOOK_C_DECODE_DEREF_GOT) != 0U && is_ptr_load &&
      (tmp.target_address != nullptr || YUKIIHOOK_ARCH_X64 || YUKIIHOOK_ARCH_X86)) {
    uintptr_t ptr_val = 0U;
    const uintptr_t slot_addr = reinterpret_cast<uintptr_t>(tmp.target_address);
    if (!detail::read_executable_bytes(slot_addr, &ptr_val, sizeof(ptr_val))) {
      return YUKIIHOOK_C_NOT_FOUND;
    }
    tmp.target_address = reinterpret_cast<void*>(strip_pac_insn_ptr(ptr_val));
  }
  *out_info = tmp;
  return YUKIIHOOK_C_SUCCESS;
}

}  // namespace yukiihook::insn_decode

#pragma GCC visibility pop

#endif  // YUKIIHOOK_ENABLE_PATTERN_SCAN
