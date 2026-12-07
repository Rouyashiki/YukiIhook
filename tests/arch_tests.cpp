// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Rouyashiki <https://rouyashiki.org>

#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <initializer_list>

#include "arch/arm32.hpp"
#include "arch/arm64.hpp"

#define TEST_CHECK(cond)                                                              \
  do {                                                                                \
    if (!(cond)) {                                                                    \
      std::fprintf(stderr, "CHECK FAILED at %s:%d: %s\n", __FILE__, __LINE__, #cond); \
      std::abort();                                                                   \
    }                                                                                 \
  } while (false)

namespace {

void test_a64_pcrel_and_islands() {
  using namespace yukiihook::a64;

  // BTI c + STP x29, x30, [sp, #-16]!
  const uint32_t prologue[2] = {0xd503245fU, 0xa9bf7bfdU};
  Plan analyzed{};
  uint8_t out[256]{};
  TEST_CHECK(analyze(reinterpret_cast<const uint8_t*>(prologue), sizeof(prologue), 0x100000ULL, 2U,
                     &analyzed) == Error::None);
  TEST_CHECK(analyzed.count == 2U && analyzed.covered_size == 8U && analyzed.needs_continuation);

  Plan planned{};
  TEST_CHECK(plan(reinterpret_cast<const uint8_t*>(prologue), sizeof(prologue), 0x100000ULL,
                  0x104000ULL, sizeof(out), 2U, EmitPolicy{}, &planned) == Error::None);
  TEST_CHECK(planned.code_size == 12U);
  TEST_CHECK(emit(planned, 0x100000ULL, 0x104000ULL, out, sizeof(out)) == Error::None);

  // PC-relative literal + ADRP + ADR + B.cond + CBZ + TBZ + B + BL.
  const uint32_t pcrel_words[5] = {0x58000200U, 0x90000001U, 0x10000102U, 0x54000200U, 0xb4000200U};
  Plan pcrel_plan{};
  TEST_CHECK(analyze(reinterpret_cast<const uint8_t*>(pcrel_words), sizeof(pcrel_words),
                     0x100000ULL, 5U, &pcrel_plan) == Error::None);
  TEST_CHECK(pcrel_plan.instructions[0].kind == Kind::LiteralX &&
             pcrel_plan.instructions[1].kind == Kind::Adrp &&
             pcrel_plan.instructions[2].kind == Kind::Adr &&
             pcrel_plan.instructions[3].kind == Kind::Conditional &&
             pcrel_plan.instructions[4].kind == Kind::Compare);
  TEST_CHECK(plan(reinterpret_cast<const uint8_t*>(pcrel_words), sizeof(pcrel_words), 0x100000ULL,
                  0x104000ULL, sizeof(out), 5U, EmitPolicy{}, &pcrel_plan) == Error::None);
  TEST_CHECK(emit(pcrel_plan, 0x100000ULL, 0x104000ULL, out, sizeof(out)) == Error::None);

  const uint32_t tbz_and_bl[2] = {0x36000100U, 0x94000020U};  // tbz w0, #0, +0x20; bl +0x80
  TEST_CHECK(analyze(reinterpret_cast<const uint8_t*>(tbz_and_bl), sizeof(tbz_and_bl), 0x100000ULL,
                     2U, &analyzed) == Error::None);
  TEST_CHECK(analyzed.instructions[0].kind == Kind::Test &&
             analyzed.instructions[1].kind == Kind::Call);

  // Unallocated BC.al, FEAT_MOPS CPYFP/SETGP, and UDF #0 must be rejected.
  Instruction insn{};
  for (uint32_t bad : {0x5400003eU, 0x191105f0U, 0x1dd105f0U, 0x00000000U}) {
    TEST_CHECK(decode(bad, 0x100000ULL, &insn) == Error::Unsupported);
  }
  // Valid MSR, SYS, SB, SVE, and SME encodings decode as Copy.
  for (uint32_t ok : {0xd51b4400U, 0xd503411fU, 0xd50b7420U, 0xd50330ffU, 0x2518e3e0U, 0x80800000U,
                      0xd503437fU}) {
    TEST_CHECK(decode(ok, 0x100000ULL, &insn) == Error::None && insn.kind == Kind::Copy);
  }

#if UINTPTR_MAX == UINT64_MAX
  Plan far_planned{};
  TEST_CHECK(plan(reinterpret_cast<const uint8_t*>(prologue), sizeof(prologue), 0x100000ULL,
                  0x800000000ULL, sizeof(out), 2U, EmitPolicy{true, false},
                  &far_planned) == Error::None);
  TEST_CHECK(far_planned.absolute_continuation);
  TEST_CHECK(emit(far_planned, 0x100000ULL, 0x800000000ULL, out, sizeof(out)) == Error::None);

  Plan far_pcrel{};
  TEST_CHECK(plan(reinterpret_cast<const uint8_t*>(pcrel_words), sizeof(pcrel_words), 0x100000ULL,
                  0x800000000ULL, sizeof(out), 5U, EmitPolicy{true, false},
                  &far_pcrel) == Error::None);
  TEST_CHECK(far_pcrel.lengths[0] == 20U && far_pcrel.lengths[1] == 16U &&
             far_pcrel.lengths[2] == 16U);
  TEST_CHECK(emit(far_pcrel, 0x100000ULL, 0x800000000ULL, out, sizeof(out)) == Error::None);

  // Mid-function instrumentation preserve_scratch mode and entry island.
  const uint32_t mid_far_words[2] = {0x9c000200U, 0x14000010U};
  RewriteIslands mid_islands{};
  mid_islands.branches[1] = 0x100200ULL;
  mid_islands.branch_save_scratch[1] = true;
  mid_islands.resume = 0x100300ULL;
  mid_islands.resume_save_scratch = true;
  Plan mid_far_plan{};
  TEST_CHECK(plan(reinterpret_cast<const uint8_t*>(mid_far_words), sizeof(mid_far_words),
                  0x100000ULL, 0x800000000ULL, sizeof(out), 2U, EmitPolicy{false, true, true},
                  mid_islands, &mid_far_plan) == Error::None);
  TEST_CHECK(mid_far_plan.lengths[0] == 36U && mid_far_plan.lengths[1] == 24U);
  TEST_CHECK(emit(mid_far_plan, 0x100000ULL, 0x800000000ULL, out, sizeof(out)) == Error::None);

  uint8_t inst_island[48]{};
  TEST_CHECK(
      emit_instrument_entry_island(inst_island, sizeof(inst_island), 0x123456789abcdef0ULL) == 36U);

  // BTI-guarded far continuation requires ret_continuation (`ret x16`).
  Plan bti_far_plan{};
  TEST_CHECK(plan(reinterpret_cast<const uint8_t*>(prologue), sizeof(prologue), 0x100000ULL,
                  0x800000000ULL, sizeof(out), 2U, EmitPolicy{true, true, false, false},
                  &bti_far_plan) == Error::Unreachable);
  TEST_CHECK(plan(reinterpret_cast<const uint8_t*>(prologue), sizeof(prologue), 0x100000ULL,
                  0x800000000ULL, sizeof(out), 2U, EmitPolicy{true, true, false, true},
                  &bti_far_plan) == Error::None);
  TEST_CHECK(bti_far_plan.absolute_continuation && bti_far_plan.ret_continuation);
  TEST_CHECK(emit(bti_far_plan, 0x100000ULL, 0x800000000ULL, out, sizeof(out)) == Error::None);
  uint32_t last_word = 0U;
  std::memcpy(&last_word, out + bti_far_plan.code_size - 4U, sizeof(last_word));
  TEST_CHECK(last_word == 0xd65f0200U);

  // EmitPolicy::far_branch_check rejects unguarded external BTI branch targets.
  const uint32_t stolen_ext_b[2] = {0xd503201fU, 0x14000020U};
  EmitPolicy strict_bti_pol{};
  strict_bti_pol.allow_indirect_far = true;
  strict_bti_pol.target_bti_guarded = false;
  strict_bti_pol.far_branch_check = +[](uintptr_t, uint8_t, void*) -> bool { return false; };
  TEST_CHECK(plan(reinterpret_cast<const uint8_t*>(stolen_ext_b), sizeof(stolen_ext_b), 0x100000ULL,
                  0x800000000ULL, sizeof(out), 2U, strict_bti_pol,
                  &bti_far_plan) == Error::Unreachable);
#endif

  // Literal overlap and interior branch detection (exact boundary, switch BR, and BR + BRK).
  const uint32_t lit_overlap[2] = {0x58000020U, 0xd503201fU};
  TEST_CHECK(analyze(reinterpret_cast<const uint8_t*>(lit_overlap), sizeof(lit_overlap),
                     0x100000ULL, 2U, &analyzed) == Error::Overlap);

  const uint32_t boundary_fn[4] = {0xb4000060U, 0xd503201fU, 0xd65f03c0U, 0x17fffffeU};
  TEST_CHECK(has_interior_branch(reinterpret_cast<const uint8_t*>(boundary_fn), sizeof(boundary_fn),
                                 0x100000U, 8U));
  const uint32_t switch_ret_fn[8] = {0xd503201fU, 0xd503201fU, 0xd503201fU, 0xd503201fU,
                                     0xd61f0120U, 0xd65f03c0U, 0xd503201fU, 0x17fffffbU};
  TEST_CHECK(has_interior_branch(reinterpret_cast<const uint8_t*>(switch_ret_fn),
                                 sizeof(switch_ret_fn), 0x100000U, 16U));
  const uint32_t switch_brk_fn[8] = {0xd503201fU, 0xd503201fU, 0xd503201fU, 0xd503201fU,
                                     0xd61f0120U, 0xd4200000U, 0xd503201fU, 0x17fffffbU};
  TEST_CHECK(has_interior_branch(reinterpret_cast<const uint8_t*>(switch_brk_fn),
                                 sizeof(switch_brk_fn), 0x100000U, 16U));

  // Entry, compact, branch, and ADRP+ADD+BR islands + thunk resolution.
  uint8_t island[32]{};
  TEST_CHECK(emit_entry_island(island, sizeof(island), 0x400000ULL, 9U) == 24U);
  uint32_t br_word = 0U;
  std::memcpy(&br_word, island + 20U, sizeof(br_word));
  TEST_CHECK(br_word == 0xd61f0120U);
  TEST_CHECK(emit_compact_entry_island(island, sizeof(island), 0x400000ULL, true, 9U) == 24U);
  std::memcpy(&br_word, island + 8U, sizeof(br_word));
  TEST_CHECK(br_word == 0xd61f0120U);
  TEST_CHECK(emit_branch_island(island, sizeof(island), 0x100000ULL, 0x100100ULL, false, false) ==
             8U);

  uint8_t adrp_buf[16]{};
  uintptr_t resolved = 0U;
  TEST_CHECK(emit_adrp_jump(adrp_buf, sizeof(adrp_buf), 0x100000ULL, 0x500124ULL, 16U, 0U) == 12U);
  TEST_CHECK(resolve_thunk(adrp_buf, 12U, 0x100000ULL, &resolved) && resolved == 0x500124ULL);
  TEST_CHECK(emit_adrp_jump(adrp_buf, sizeof(adrp_buf), 0x100000ULL, 0x500124ULL, 17U,
                            0xd503245fU) == 16U);
  TEST_CHECK(resolve_thunk(adrp_buf, 16U, 0x100000ULL, &resolved) && resolved == 0x500124ULL);

  // Caller-LR forwarding thunk detection (simple, framed, and impure).
  const uint32_t lr_simple[3] = {0xd503245fU, 0xaa1e03e1U, 0x14000010U};
  uint8_t lr_reg = 0xffU;
  uintptr_t lr_callee = 0U;
  TEST_CHECK(detect_caller_lr_thunk(reinterpret_cast<const uint8_t*>(lr_simple), sizeof(lr_simple),
                                    &lr_reg, 0x100000ULL, &lr_callee) &&
             lr_reg == 1U && lr_callee == 0x100048ULL);
  const uint32_t lr_framed[8] = {0xd503233fU, 0xa9bf7bfdU, 0x910003fdU, 0xaa1e03e2U,
                                 0x94000010U, 0xa8c17bfdU, 0xd50323bfU, 0xd65f03c0U};
  TEST_CHECK(detect_caller_lr_thunk(reinterpret_cast<const uint8_t*>(lr_framed), sizeof(lr_framed),
                                    &lr_reg, 0x100000ULL, &lr_callee) &&
             lr_reg == 2U && lr_callee == 0x100050ULL);
  const uint32_t lr_impure[9] = {0xd503233fU, 0xa9bf7bfdU, 0x910003fdU, 0xaa1e03e2U, 0x94000010U,
                                 0x91000400U, 0xa8c17bfdU, 0xd50323bfU, 0xd65f03c0U};
  TEST_CHECK(detect_caller_lr_thunk(reinterpret_cast<const uint8_t*>(lr_impure), sizeof(lr_impure),
                                    &lr_reg, 0x100000ULL, &lr_callee) &&
             lr_reg == 2U && lr_callee == 0U);
}

void test_a64_pauth_lr() {
  using namespace yukiihook::a64;

  TEST_CHECK(is_implicit_bti_pac(0xdac1a3feU) && is_implicit_bti_pac(0xdac1a7feU));
  TEST_CHECK(needs_entry_landing(0xdac1a3feU) && !is_implicit_bti_pac(0xdac183feU));
  TEST_CHECK(!is_implicit_bti_pac(0xd50324ffU));

  Instruction insn{};
  TEST_CHECK(decode(0xd50324ffU, 0x100000U, &insn) == Error::None && insn.kind == Kind::Pacm);
  TEST_CHECK(decode(0xdac1a3feU, 0x100004U, &insn) == Error::None && insn.kind == Kind::PacSpPc);

  const uint32_t pacm_seq[2] = {0xd50324ffU, 0xd503233fU};
  Plan p{};
  EmitPolicy pol_off{};
  TEST_CHECK(plan(reinterpret_cast<const uint8_t*>(pacm_seq), sizeof(pacm_seq), 0x100000U,
                  0x101000U, 128U, 2U, pol_off, &p) == Error::None &&
             !p.requires_whole_func_pauth_lr);
  EmitPolicy pol_on{};
  pol_on.cpu_has_pauth_lr = true;
  TEST_CHECK(plan(reinterpret_cast<const uint8_t*>(pacm_seq), sizeof(pacm_seq), 0x100000U,
                  0x101000U, 128U, 2U, pol_on, &p) == Error::Unsupported &&
             p.requires_whole_func_pauth_lr);

  const uint32_t pacsppc_seq[2] = {0xdac1a3feU, 0xa9bf7bfdU};
  TEST_CHECK(plan(reinterpret_cast<const uint8_t*>(pacsppc_seq), sizeof(pacsppc_seq), 0x100000U,
                  0x101000U, 128U, 2U, pol_off, &p) == Error::Unsupported &&
             p.requires_whole_func_pauth_lr);

  // Near vs far RETABSPPC / AUTIASPPC relocation.
  uint8_t out_buf[256]{};
  const uint32_t retsppc_near[1] = {0x552000dfU};
  TEST_CHECK(plan(reinterpret_cast<const uint8_t*>(retsppc_near), sizeof(retsppc_near), 0x100020U,
                  0x100108U, 128U, 1U, pol_on, &p) == Error::None &&
             p.lengths[0] == 4U);
  TEST_CHECK(emit(p, 0x100020U, 0x100108U, out_buf, sizeof(out_buf)) == Error::None);
  uint32_t emitted_w = 0U;
  std::memcpy(&emitted_w, out_buf, 4U);
  TEST_CHECK(decode(emitted_w, 0x100108U, &insn) == Error::None && insn.kind == Kind::RetSpPcImm &&
             insn.target == 0x100008U && (emitted_w & 0x00200000U) != 0U);

  TEST_CHECK(plan(reinterpret_cast<const uint8_t*>(retsppc_near), sizeof(retsppc_near), 0x100020U,
                  0x500000U, 128U, 1U, pol_on, &p) == Error::None &&
             p.lengths[0] == 20U);
  TEST_CHECK(emit(p, 0x100020U, 0x500000U, out_buf, sizeof(out_buf)) == Error::None);
  std::memcpy(&emitted_w, out_buf + 16U, 4U);
  TEST_CHECK(emitted_w == 0xd65f0ff0U);

  const uint32_t aut_after_x16[2] = {0xd2800010U, 0xf380009fU};
  EmitPolicy pol_far{};
  pol_far.allow_indirect_far = true;
  pol_far.target_bti_guarded = false;
  pol_far.cpu_has_pauth_lr = true;
  TEST_CHECK(plan(reinterpret_cast<const uint8_t*>(aut_after_x16), sizeof(aut_after_x16), 0x100020U,
                  0x500000U, 128U, 2U, pol_far, &p) == Error::None &&
             p.lengths[1] == 20U);
  TEST_CHECK(emit(p, 0x100020U, 0x500000U, out_buf, sizeof(out_buf)) == Error::None);
  std::memcpy(&emitted_w, out_buf + 20U, 4U);
  TEST_CHECK(emitted_w == 0xdac1923eU);

  EmitPolicy pol_preserve = pol_far;
  pol_preserve.preserve_scratch = true;
  TEST_CHECK(plan(reinterpret_cast<const uint8_t*>(retsppc_near), sizeof(retsppc_near), 0x100020U,
                  0x500000U, 128U, 1U, pol_preserve, &p) == Error::Unreachable);

  // WHOLE_FUNC PAuth_LR relocation: native, ADR compat, and ADRP+ADD compat.
  constexpr uintptr_t kWfSrc = 0x10000000U;
  constexpr uintptr_t kWfDst = 0x20000000U;
  WholeFuncPlan wf{};

  const uint32_t wf_native[7] = {0xd503245fU, 0xdac1a3feU, 0xa9bf7bfdU, 0x94000100U,
                                 0xa8c17bfdU, 0x11000400U, 0x550000bfU};
  TEST_CHECK(plan_whole_leaf_function(reinterpret_cast<const uint8_t*>(wf_native),
                                      sizeof(wf_native), kWfSrc, kWfDst, sizeof(out_buf), 8U,
                                      pol_far, &wf) == Error::None);
  TEST_CHECK(wf.has_pauth_lr_signing && wf.lengths[3] == 20U && wf.lengths[6] == 4U);
  TEST_CHECK(emit_whole_leaf_function(wf, kWfSrc, kWfDst, out_buf, sizeof(out_buf)) == Error::None);
  std::memcpy(&emitted_w, out_buf + wf.offsets[6], 4U);
  TEST_CHECK(decode(emitted_w, kWfDst + wf.offsets[6], &insn) == Error::None &&
             insn.target == kWfDst + wf.offsets[1]);

  const uint32_t wf_compat[10] = {0xd503245fU, 0xd50324ffU, 0xd503233fU, 0xa9bf7bfdU, 0x94000100U,
                                  0xa8c17bfdU, 0x10ffff90U, 0xd50324ffU, 0xd50323bfU, 0xd65f03c0U};
  TEST_CHECK(plan_whole_leaf_function(reinterpret_cast<const uint8_t*>(wf_compat),
                                      sizeof(wf_compat), kWfSrc, kWfDst, sizeof(out_buf), 8U,
                                      pol_far, &wf) == Error::None);
  TEST_CHECK(emit_whole_leaf_function(wf, kWfSrc, kWfDst, out_buf, sizeof(out_buf)) == Error::None);
  std::memcpy(&emitted_w, out_buf + wf.offsets[6], 4U);
  TEST_CHECK(decode(emitted_w, kWfDst + wf.offsets[6], &insn) == Error::None &&
             insn.kind == Kind::Adr && insn.target == kWfDst + wf.offsets[2]);

  const uint32_t wf_adrp_compat[11] = {0xd503245fU, 0xd50324ffU, 0xd503233fU, 0xa9bf7bfdU,
                                       0x94000100U, 0xa8c17bfdU, 0x90000010U, 0x91002210U,
                                       0xd50324ffU, 0xd50323bfU, 0xd65f03c0U};
  TEST_CHECK(plan_whole_leaf_function(reinterpret_cast<const uint8_t*>(wf_adrp_compat),
                                      sizeof(wf_adrp_compat), kWfSrc, kWfDst, sizeof(out_buf), 8U,
                                      pol_far, &wf) == Error::None);
  TEST_CHECK(emit_whole_leaf_function(wf, kWfSrc, kWfDst, out_buf, sizeof(out_buf)) == Error::None);

  // Rejections: platform X18 anchor, unremapped PACM, merge hazard, and escaping X16 anchor.
  const uint32_t ok_x16_anchor[4] = {0xd503201fU, 0xdac1a3feU, 0x10fffff0U, 0xd65f0bf0U};
  const uint32_t bad_x18_anchor[4] = {0xd503201fU, 0xdac1a3feU, 0x10fffff2U, 0xd65f0bf2U};
  TEST_CHECK(analyze_whole_leaf_function(reinterpret_cast<const uint8_t*>(ok_x16_anchor),
                                         sizeof(ok_x16_anchor), 0x100000U, 16U,
                                         &wf) == Error::None &&
             wf.pauth_lr_adr_remap[2]);
  TEST_CHECK(analyze_whole_leaf_function(reinterpret_cast<const uint8_t*>(bad_x18_anchor),
                                         sizeof(bad_x18_anchor), 0x100000U, 16U,
                                         &wf) != Error::None);

  const uint32_t wf_unremapped[9] = {0xd503245fU, 0xd50324ffU, 0xd503233fU,
                                     0xa9bf7bfdU, 0x94000100U, 0xa8c17bfdU,
                                     0xd50324ffU, 0xd50323bfU, 0xd65f03c0U};
  TEST_CHECK(plan_whole_leaf_function(reinterpret_cast<const uint8_t*>(wf_unremapped),
                                      sizeof(wf_unremapped), kWfSrc, kWfDst, sizeof(out_buf), 8U,
                                      pol_far, &wf) == Error::Unsupported);

  const uint32_t wf_merge_hazard[12] = {0xd503245fU, 0xd50324ffU, 0xd503233fU, 0xb40000c0U,
                                        0xa9bf7bfdU, 0x94000100U, 0xa8c17bfdU, 0xd503201fU,
                                        0x10ffff50U, 0xd50324ffU, 0xd50323bfU, 0xd65f03c0U};
  TEST_CHECK(plan_whole_leaf_function(reinterpret_cast<const uint8_t*>(wf_merge_hazard),
                                      sizeof(wf_merge_hazard), kWfSrc, kWfDst, sizeof(out_buf), 8U,
                                      pol_far, &wf) == Error::Unsupported);

  const uint32_t anchor_ldr_escape[9] = {0xd503245fU, 0xd50324ffU, 0xd503233fU,
                                         0x10ffffd0U, 0xd50324ffU, 0xd50323bfU,
                                         0xf94043e1U, 0xaa1003e0U, 0xd65f03c0U};
  TEST_CHECK(plan_whole_leaf_function(reinterpret_cast<const uint8_t*>(anchor_ldr_escape),
                                      sizeof(anchor_ldr_escape), kWfSrc, kWfDst, sizeof(out_buf),
                                      8U, pol_far, &wf) == Error::Overlap);

  const uint32_t anchor_b_escape[9] = {0xd503245fU, 0xd50324ffU, 0xd503233fU,
                                       0x10ffffd0U, 0xd50324ffU, 0xd50323bfU,
                                       0x14000001U, 0xaa1003e0U, 0xd65f03c0U};
  TEST_CHECK(plan_whole_leaf_function(reinterpret_cast<const uint8_t*>(anchor_b_escape),
                                      sizeof(anchor_b_escape), kWfSrc, kWfDst, sizeof(out_buf), 8U,
                                      pol_far, &wf) == Error::Overlap);
}

void test_a64_liveness_and_scratch() {
  using namespace yukiihook::a64;

  // Precision of detail::reads_gpr and detail::writes_gpr across system, SIMD, atomic, and PAC ops.
  TEST_CHECK(detail::writes_gpr(0x4ddf8420U, 1U) && !detail::writes_gpr(0x4ddf8420U, 2U));    // LD1
  TEST_CHECK(detail::writes_gpr(0xd9200e01U, 16U) && !detail::writes_gpr(0xd9200e01U, 17U));  // STG
  TEST_CHECK(detail::reads_gpr(0x4cd07000U, 16U) && !detail::reads_gpr(0x4cd07000U, 17U));
  TEST_CHECK(detail::reads_gpr(0x48307c40U, 16U) && detail::reads_gpr(0x48307c40U, 17U) &&
             !detail::reads_gpr(0x48307c40U, 18U));                                         // CASP
  TEST_CHECK(detail::reads_gpr(0x9e42fe00U, 16U) && !detail::reads_gpr(0x9e42fe00U, 17U));  // SCVTF
  TEST_CHECK(detail::reads_gpr(0xf83f900aU, 16U) && detail::reads_gpr(0xf83f900aU, 17U) &&
             !detail::reads_gpr(0xf83f900aU, 18U));  // ST64B
  TEST_CHECK(!detail::reads_gpr(0xf380005fU, 16U) && !detail::writes_gpr(0xf380005fU, 16U));  // AUT
  TEST_CHECK(detail::writes_gpr(0x1a810010U, 16U) && detail::writes_gpr(0x9a810010U, 16U));  // CSEL
  TEST_CHECK(detail::reads_gpr(0xb37c1c20U, 0U) && detail::reads_gpr(0xb37c1c20U, 1U));      // BFI
  TEST_CHECK(detail::reads_gpr(0xc82210a3U, 3U) && detail::reads_gpr(0xc82210a3U, 4U) &&
             detail::reads_gpr(0xc82210a3U, 5U));  // STXP
  TEST_CHECK(detail::reads_gpr(0xd50324ffU, 15U) && detail::reads_gpr(0xd50324ffU, 16U) &&
             !detail::reads_gpr(0xd50324ffU, 17U));  // PACM
  TEST_CHECK(detail::reads_gpr(0xd503211fU, 15U) && detail::reads_gpr(0xd503211fU, 16U) &&
             detail::reads_gpr(0xd503211fU, 17U));  // PACIA1716
  TEST_CHECK(detail::reads_gpr(0x2518e3e0U, 16U) && !detail::writes_gpr(0x2518e3e0U, 16U));  // SVE

  for (uint32_t op : {0xd90418a3U, 0xd90408a3U, 0x192480a3U, 0x19e480a3U, 0x192410a3U, 0x192430a3U,
                      0x192308a4U}) {
    TEST_CHECK(detail::reads_gpr(op, 3U) && detail::reads_gpr(op, 4U) && detail::reads_gpr(op, 5U));
  }
  for (uint32_t r : {2U, 3U, 4U, 5U, 6U}) {
    TEST_CHECK(detail::reads_gpr(0x19220cc4U, r));  // RCWCASP
  }
  for (uint32_t w : {0xfa400800U, 0xba400800U, 0xba000400U, 0x3a00080dU, 0x3a00480dU}) {
    for (uint32_t r = 0U; r < 31U; ++r) TEST_CHECK(!detail::writes_gpr(w, r));
  }
  TEST_CHECK(detail::writes_gpr(0xf94043e1U, 1U) && !detail::writes_gpr(0xf94043e1U, 16U));
  TEST_CHECK(!detail::writes_gpr(0xf90003e0U, 0U) && !detail::writes_gpr(0xf9800000U, 0U));
  TEST_CHECK(detail::writes_gpr(0xf8008401U, 0U) && !detail::writes_gpr(0xf8008401U, 1U));
  TEST_CHECK(!detail::writes_gpr(0x9e620000U, 0U) && !detail::writes_gpr(0x9e670000U, 0U));
  TEST_CHECK(detail::writes_gpr(0x9e660000U, 0U) && detail::writes_gpr(0x9e780000U, 0U));
  TEST_CHECK(detail::writes_gpr(0xd9501820U, 0U) && detail::writes_gpr(0xd9501820U, 16U) &&
             !detail::writes_gpr(0xd9501820U, 1U));  // LDIAPP non-wb
  TEST_CHECK(detail::writes_gpr(0xd9500820U, 1U) && detail::writes_gpr(0xd9c00830U, 1U));
  TEST_CHECK(!detail::writes_gpr(0xd9101820U, 1U) && detail::writes_gpr(0xd9100820U, 1U) &&
             !detail::writes_gpr(0xd9100820U, 16U) && !detail::writes_gpr(0xd9800830U, 16U));

  // select_far_scratch full-prologue scan and scratch exhaustion.
  Instruction aut1716{};
  TEST_CHECK(decode(0xd503219fU, 0x100000U, &aut1716) == Error::None && aut1716.reads_x16 &&
             aut1716.reads_x17 && aut1716.writes_x17 && !aut1716.writes_x16);

  EmitPolicy pol{};
  pol.allow_indirect_far = true;
  pol.target_bti_guarded = false;
  Plan p{};
  const uint32_t branch_then_read_x16[2] = {0xb4000100U, 0xaa1003e0U};
  TEST_CHECK(plan(reinterpret_cast<const uint8_t*>(branch_then_read_x16),
                  sizeof(branch_then_read_x16), 0x100000U, 0x50000000U, 128U, 2U, pol,
                  &p) == Error::None &&
             detail::select_far_scratch(p, 0U, true) == 17U);

  const uint32_t branch_then_aut1716[2] = {0xb4000100U, 0xd503219fU};
  TEST_CHECK(plan(reinterpret_cast<const uint8_t*>(branch_then_aut1716),
                  sizeof(branch_then_aut1716), 0x100000U, 0x50000000U, 128U, 2U, pol,
                  &p) == Error::Unreachable);

  const uint32_t clobber_x16_x17[2] = {0xd2800010U, 0xd2800011U};
  RewriteIslands islands{};
  islands.resume = 0x30000000U;
  islands.resume_save_scratch = false;
  TEST_CHECK(plan(reinterpret_cast<const uint8_t*>(clobber_x16_x17), sizeof(clobber_x16_x17),
                  0x10000000U, 0x20000000U, 128U, 2U, pol, islands, &p) == Error::Unreachable);

  EmitPolicy pol_preserve = pol;
  pol_preserve.preserve_scratch = true;
  const uint32_t far_call_seq[2] = {0x94000100U, 0xd65f03c0U};
  TEST_CHECK(plan(reinterpret_cast<const uint8_t*>(far_call_seq), sizeof(far_call_seq), 0x100000U,
                  0x50000000U, 128U, 2U, pol_preserve, &p) == Error::Unreachable);

  // find_dead_scratch_reg CFG analyzer (including VARIANT_PCS and FEAT_CMPBR).
  const uint32_t kill_x16[2] = {0xd2800030U, 0xd65f03c0U};
  TEST_CHECK(find_dead_scratch_reg(reinterpret_cast<const uint8_t*>(kill_x16), sizeof(kill_x16),
                                   0x100000ULL) == 16U);
  const uint32_t read_ips[4] = {0x8b100000U, 0x8b110000U, 0xd28000a9U, 0xd65f03c0U};
  TEST_CHECK(find_dead_scratch_reg(reinterpret_cast<const uint8_t*>(read_ips), sizeof(read_ips),
                                   0x100000ULL) == 9U);
  const uint32_t branch_cfg[3] = {0xb4000040U, 0x8b100021U, 0xd65f03c0U};
  TEST_CHECK(find_dead_scratch_reg(reinterpret_cast<const uint8_t*>(branch_cfg), sizeof(branch_cfg),
                                   0x100000ULL) == 17U);

  for (uint32_t non_kill : {0x1e612810U, 0x1e612010U, 0xf9800010U, 0xfa41080dU, 0x3a00080dU,
                            0xdac10230U, 0xd503251fU}) {
    const uint32_t seq[2] = {non_kill, 0x14000020U};
    TEST_CHECK(find_dead_scratch_reg(reinterpret_cast<const uint8_t*>(seq), sizeof(seq),
                                     0x100000ULL) == 31U);
  }
  const uint32_t fmov_to_gpr[2] = {0x9e660010U, 0x14000020U};
  TEST_CHECK(find_dead_scratch_reg(reinterpret_cast<const uint8_t*>(fmov_to_gpr),
                                   sizeof(fmov_to_gpr), 0x100000ULL) == 16U);

  const uint32_t nop_then_ret[2] = {0xd503201fU, 0xd65f03c0U};
  TEST_CHECK(find_dead_scratch_reg(reinterpret_cast<const uint8_t*>(nop_then_ret),
                                   sizeof(nop_then_ret), 0x100000ULL, 0x0003fe00U, true) == 16U);
  TEST_CHECK(find_dead_scratch_reg(reinterpret_cast<const uint8_t*>(nop_then_ret),
                                   sizeof(nop_then_ret), 0x100000ULL, 0x0003fe00U, false) == 31U);
  TEST_CHECK(find_dead_scratch_reg(reinterpret_cast<const uint8_t*>(kill_x16), sizeof(kill_x16),
                                   0x100000ULL, 0x0003fe00U, false) == 16U);

  const uint32_t cmpbr_rm16[3] = {0xf4100040U, 0xd2800030U, 0xd65f03c0U};
  const uint32_t cmpbr_rt16[3] = {0xf4010050U, 0xd2800030U, 0xd65f03c0U};
  const uint32_t cmpbr_taken[4] = {0xf4010040U, 0xd65f03c0U, 0x8b100000U, 0xd65f03c0U};
  TEST_CHECK(find_dead_scratch_reg(reinterpret_cast<const uint8_t*>(cmpbr_rm16), sizeof(cmpbr_rm16),
                                   0x100000ULL, 1U << 16U) == 31U);
  TEST_CHECK(find_dead_scratch_reg(reinterpret_cast<const uint8_t*>(cmpbr_rt16), sizeof(cmpbr_rt16),
                                   0x100000ULL, 1U << 16U) == 31U);
  TEST_CHECK(find_dead_scratch_reg(reinterpret_cast<const uint8_t*>(cmpbr_taken),
                                   sizeof(cmpbr_taken), 0x100000ULL, 1U << 16U) == 31U);

  // Prefix CFG live-in checker: may_read_gpr_before_kill.
  const uint32_t bti_pac1716[3] = {0xd503245fU, 0xd503211fU, 0xd65f03c0U};
  TEST_CHECK(may_read_gpr_before_kill(reinterpret_cast<const uint8_t*>(bti_pac1716),
                                      sizeof(bti_pac1716), 0x100000ULL, 16U));
  TEST_CHECK(may_read_gpr_before_kill(reinterpret_cast<const uint8_t*>(bti_pac1716),
                                      sizeof(bti_pac1716), 0x100000ULL, 17U));

  const uint32_t bti_mov16_kill17[4] = {0xd503245fU, 0xaa1003e9U, 0xd2800031U, 0xd65f03c0U};
  TEST_CHECK(may_read_gpr_before_kill(reinterpret_cast<const uint8_t*>(bti_mov16_kill17),
                                      sizeof(bti_mov16_kill17), 0x100000ULL, 16U));
  TEST_CHECK(!may_read_gpr_before_kill(reinterpret_cast<const uint8_t*>(bti_mov16_kill17),
                                       sizeof(bti_mov16_kill17), 0x100000ULL, 17U));

  const uint32_t cbz_skip_kill[4] = {0xd503245fU, 0xb4000040U, 0xd2800010U, 0xd61f0200U};
  TEST_CHECK(may_read_gpr_before_kill(reinterpret_cast<const uint8_t*>(cbz_skip_kill),
                                      sizeof(cbz_skip_kill), 0x100000ULL, 16U));
  TEST_CHECK(!may_read_gpr_before_kill(reinterpret_cast<const uint8_t*>(cbz_skip_kill),
                                       sizeof(cbz_skip_kill), 0x100000ULL, 17U));

  const uint32_t bl_kills[3] = {0xd503245fU, 0xa9bf7bfdU, 0x94000010U};
  const uint32_t ldp_kills[3] = {0xd503245fU, 0xa8c147f0U, 0xd65f03c0U};
  TEST_CHECK(!may_read_gpr_before_kill(reinterpret_cast<const uint8_t*>(bl_kills), sizeof(bl_kills),
                                       0x100000ULL, 16U));
  TEST_CHECK(!may_read_gpr_before_kill(reinterpret_cast<const uint8_t*>(ldp_kills),
                                       sizeof(ldp_kills), 0x100000ULL, 16U));
  TEST_CHECK(!may_read_gpr_before_kill(reinterpret_cast<const uint8_t*>(ldp_kills),
                                       sizeof(ldp_kills), 0x100000ULL, 17U));
}

void test_a64_bounds_stubs_and_whole_func() {
  using namespace yukiihook::a64;

  // infer_unbounded_code_limit: 4B ret, forward branch across ret, and loop header across b.
  const uint32_t tiny_and_adj[3] = {0xd65f03c0U, 0x11001c00U, 0xd65f03c0U};
  TEST_CHECK(infer_unbounded_code_limit(reinterpret_cast<const uint8_t*>(tiny_and_adj),
                                        sizeof(tiny_and_adj), 0x100000ULL, 64U) == 4U);
  const uint32_t fwd_over_ret[4] = {0xb4000040U, 0xd65f03c0U, 0x52800020U, 0xd65f03c0U};
  TEST_CHECK(infer_unbounded_code_limit(reinterpret_cast<const uint8_t*>(fwd_over_ret),
                                        sizeof(fwd_over_ret), 0x100000ULL, 64U) == 16U);
  const uint32_t jmp_to_loop_hdr[5] = {0x14000002U, 0x11000400U, 0x35ffffe0U, 0xd65f03c0U,
                                       0xd503201fU};
  TEST_CHECK(infer_unbounded_code_limit(reinterpret_cast<const uint8_t*>(jmp_to_loop_hdr),
                                        sizeof(jmp_to_loop_hdr), 0x100000ULL, 64U) == 16U);

  // Foreign stub classification (16B/20B LiteralJump, non-inline LiteralJump, ImmBuildJump, .plt).
  constexpr uintptr_t kBase = 0x10000000U;
  constexpr uint64_t kDst = 0x20012340ULL;
  uint8_t stub16[16]{};
  emit_word(stub16, 0U, 0x58000051U);
  emit_word(stub16, 4U, 0xd61f0220U);
  std::memcpy(stub16 + 8U, &kDst, sizeof(kDst));
  StubInfo si{};
  TEST_CHECK(classify_stub(stub16, sizeof(stub16), kBase, &si) &&
             si.kind == StubKind::LiteralJump && si.inline_literal && si.stub_size == 16U);
  TEST_CHECK(infer_unbounded_code_limit(stub16, sizeof(stub16), kBase, 64U) == 16U);
  for (size_t cnt : {size_t{1}, size_t{3}, size_t{4}}) {
    Plan sp{};
    TEST_CHECK(analyze(stub16, sizeof(stub16), kBase, cnt, &sp) == Error::None && sp.count == 1U &&
               sp.instructions[0].kind == Kind::Branch && !sp.needs_continuation);
  }

  uint8_t stub_noninline[0x50]{};
  emit_word(stub_noninline, 0U, 0x58000210U);
  emit_word(stub_noninline, 4U, 0xd61f0200U);
  std::memcpy(stub_noninline + 0x40U, &kDst, sizeof(kDst));
  TEST_CHECK(classify_stub(stub_noninline, sizeof(stub_noninline), kBase, &si) &&
             si.kind == StubKind::LiteralJump && !si.inline_literal);
  Plan sp_ni{};
  TEST_CHECK(analyze(stub_noninline, sizeof(stub_noninline), kBase, 2U, &sp_ni) == Error::None &&
             sp_ni.count == 2U && sp_ni.instructions[0].kind == Kind::LiteralX);

  uint8_t stub_imm[24]{};
  emit_word(stub_imm, 0U, 0xd50324dfU);
  emit_address(stub_imm, 4U, 16U, static_cast<uintptr_t>(kDst));
  emit_word(stub_imm, 20U, 0xd61f0200U);
  TEST_CHECK(classify_stub(stub_imm, sizeof(stub_imm), kBase, &si) &&
             si.kind == StubKind::ImmBuildJump && si.stub_size == 24U && si.has_bti);

  uint8_t stub_plt[16]{};
  emit_word(stub_plt, 0U, 0x90000010U);
  emit_word(stub_plt, 4U, 0xf9404211U);
  emit_word(stub_plt, 8U, 0x91020210U);
  emit_word(stub_plt, 12U, 0xd61f0220U);
  TEST_CHECK(classify_stub(stub_plt, sizeof(stub_plt), kBase, &si) && si.kind == StubKind::Plt);

  // WHOLE_FUNC: leaf loop, non-leaf BL/BLR/SVC, live X16 scratch, paired vs unpaired exclusives.
  uint8_t wf_out[256]{};
  WholeFuncPlan wf{};
  const uint32_t leaf_loop[7] = {0x52800001U, 0x34000080U, 0x0b000021U, 0x51000400U,
                                 0x17fffffdU, 0x2a0103e0U, 0xd65f03c0U};
  TEST_CHECK(plan_whole_leaf_function(reinterpret_cast<const uint8_t*>(leaf_loop),
                                      sizeof(leaf_loop), 0x100000ULL, 0x500000ULL, sizeof(wf_out),
                                      12U, EmitPolicy{}, &wf) == Error::None &&
             wf.copied_size == 28U);
  TEST_CHECK(emit_whole_leaf_function(wf, 0x100000ULL, 0x500000ULL, wf_out, sizeof(wf_out)) ==
             Error::None);

  const uint32_t nonleaf[6] = {0xa9bf7bfdU, 0x94000010U, 0xd63f0100U,
                               0xd4000001U, 0xa8c17bfdU, 0xd65f03c0U};
  TEST_CHECK(plan_whole_leaf_function(reinterpret_cast<const uint8_t*>(nonleaf), sizeof(nonleaf),
                                      0x100000ULL, 0x500000ULL, sizeof(wf_out), 12U,
                                      EmitPolicy{false, true, false, false}, &wf) == Error::None &&
             wf.has_calls);

#if UINTPTR_MAX == UINT64_MAX
  const uint32_t bl_live_x16[4] = {0xd28000f0U, 0x94000020U, 0x8b100000U, 0xd65f03c0U};
  TEST_CHECK(plan_whole_leaf_function(reinterpret_cast<const uint8_t*>(bl_live_x16),
                                      sizeof(bl_live_x16), 0x100000ULL, 0x800000000ULL,
                                      sizeof(wf_out), 16U, EmitPolicy{true, false, false, false},
                                      &wf) == Error::None);
  TEST_CHECK(emit_whole_leaf_function(wf, 0x100000ULL, 0x800000000ULL, wf_out, sizeof(wf_out)) ==
             Error::None);
  uint32_t bl_movz = 0U;
  std::memcpy(&bl_movz, wf_out + wf.lengths[0], sizeof(bl_movz));
  TEST_CHECK((bl_movz & 0x1fU) == 17U);

  const uint32_t excl_live_x16[6] = {0xc85f7e00U, 0x91000400U, 0xc8017e00U,
                                     0x35ffffa1U, 0x94000020U, 0xd65f03c0U};
  TEST_CHECK(plan_whole_leaf_function(reinterpret_cast<const uint8_t*>(excl_live_x16),
                                      sizeof(excl_live_x16), 0x100000ULL, 0x800000000ULL,
                                      sizeof(wf_out), 8U, EmitPolicy{true, false, false, false},
                                      &wf) == Error::None &&
             wf.has_exclusive_ops && wf.instructions[0].reads_x16);
  TEST_CHECK(emit_whole_leaf_function(wf, 0x100000ULL, 0x800000000ULL, wf_out, sizeof(wf_out)) ==
             Error::None);
  std::memcpy(&bl_movz, wf_out + wf.offsets[4], sizeof(bl_movz));
  TEST_CHECK((bl_movz & 0x1fU) == 17U);
#endif

  // Partial prologue on LL/SC flags requires_whole_func_exclusive; unpaired LDAXR and internal BL
  // are rejected.
  const uint32_t llsc_inc[6] = {0x885ffc01U, 0x11000422U, 0x8803fc02U,
                                0x35ffffa3U, 0x2a0103e0U, 0xd65f03c0U};
  Plan partial{};
  TEST_CHECK(analyze(reinterpret_cast<const uint8_t*>(llsc_inc), sizeof(llsc_inc), 0x100000ULL, 1U,
                     &partial) == Error::Unsupported &&
             partial.requires_whole_func_exclusive);
  TEST_CHECK(plan_whole_leaf_function(reinterpret_cast<const uint8_t*>(llsc_inc), sizeof(llsc_inc),
                                      0x100000ULL, 0x120000ULL, sizeof(wf_out), 4U,
                                      EmitPolicy{false, true, false, false}, &wf) == Error::None &&
             wf.has_exclusive_ops);

  const uint32_t bad_unpaired[3] = {0x885ffc01U, 0x2a0103e0U, 0xd65f03c0U};
  TEST_CHECK(plan_whole_leaf_function(reinterpret_cast<const uint8_t*>(bad_unpaired),
                                      sizeof(bad_unpaired), 0x100000ULL, 0x120000ULL,
                                      sizeof(wf_out), 4U, EmitPolicy{}, &wf) == Error::Unsupported);
  const uint32_t internal_bl[4] = {0x52800001U, 0x94000001U, 0xd503201fU, 0xd65f03c0U};
  TEST_CHECK(plan_whole_leaf_function(reinterpret_cast<const uint8_t*>(internal_bl),
                                      sizeof(internal_bl), 0x100000ULL, 0x120000ULL, sizeof(wf_out),
                                      12U, EmitPolicy{}, &wf) == Error::Unsupported);
}

void test_arm32_and_thumb_reloc() {
  using namespace yukiihook::arm32;
  uint8_t out[256]{};

  // A32 literal + branch + architectural hints + encode_a32_branch / encode_t32_b_t4 / decode_t16.
  const uint32_t a32_words[2] = {0xe59f0020U, 0xea000006U};
  Plan p{};
  TEST_CHECK(plan(reinterpret_cast<const uint8_t*>(a32_words), sizeof(a32_words), 0x200000U,
                  0x201000U, sizeof(out), 8U, false, &p) == Error::None);
  TEST_CHECK(p.instructions[0].kind == Kind::ArmLiteral &&
             p.instructions[1].kind == Kind::ArmBranch && !p.needs_continuation);
  TEST_CHECK(emit(p, 0x200000U, 0x201000U, out, sizeof(out)) == Error::None);

  uint32_t enc_b = 0U;
  TEST_CHECK(detail::encode_a32_branch(0x200000U, 0x200020U, 14U, false, &enc_b) &&
             enc_b == 0xea000006U);
  uint16_t b_hw1 = 0U, b_hw2 = 0U;
  TEST_CHECK(detail::encode_t32_b_t4(0x300000U, 0x301000U, &b_hw1, &b_hw2));
  Instruction dec_i{};
  TEST_CHECK(detail::decode_t32(b_hw1, b_hw2, 0x300000U, &dec_i) == Error::None &&
             dec_i.kind == Kind::ThumbBranch32 && dec_i.target == 0x301001U);
  TEST_CHECK(detail::decode_t16(0xb120U, 0x300000U, &dec_i) == Error::None &&
             dec_i.kind == Kind::ThumbCbz);

  // Thumb `-fPIC` `add r0, pc` coinciding with `bx lr` address must materialize raw original PC.
  const uint16_t t16_fpic[4] = {0x4802U, 0x4478U, 0x6800U, 0x4770U};
  TEST_CHECK(plan(reinterpret_cast<const uint8_t*>(t16_fpic), sizeof(t16_fpic), 0x300000U,
                  0x310000U, sizeof(out), 8U, true, &p) == Error::None);
  TEST_CHECK(emit(p, 0x300000U, 0x310000U, out, sizeof(out)) == Error::None);
  uint32_t mat_pc = 0U;
  std::memcpy(&mat_pc, out + p.offsets[1] + p.lengths[1] - 4U, sizeof(mat_pc));
  TEST_CHECK(mat_pc == 0x00300006U);

  // IT-predicated PC writes emit inverted conditional branch (`bne.n` 0xd1xx) and keep
  // continuation.
  const uint16_t it_ldr_pc[4] = {0xbf08U, 0xf8dfU, 0xf010U, 0x4770U};
  TEST_CHECK(plan(reinterpret_cast<const uint8_t*>(it_ldr_pc), sizeof(it_ldr_pc), 0x300400U,
                  0x310400U, sizeof(out), 6U, true, &p) == Error::None &&
             p.needs_continuation && p.lengths[0] == 28U);
  TEST_CHECK(emit(p, 0x300400U, 0x310400U, out, sizeof(out)) == Error::None);
  uint16_t first_hw = 0U;
  std::memcpy(&first_hw, out, sizeof(first_hw));
  TEST_CHECK((first_hw & 0xff00U) == 0xd100U);

  const uint16_t it_mov_pc[3] = {0xbf08U, 0x46ffU, 0x4770U};
  TEST_CHECK(plan(reinterpret_cast<const uint8_t*>(it_mov_pc), sizeof(it_mov_pc), 0x300500U,
                  0x310500U, sizeof(out), 4U, true, &p) == Error::None &&
             p.needs_continuation && p.lengths[0] == 12U);

  // Multi-instruction IT block with flag-clobbering CMP.W followed by PC-rel slot must be rejected.
  const uint16_t it_cmpw_copy[5] = {0xbf04U, 0xf5b0U, 0x7f80U, 0x2001U, 0x4770U};
  const uint16_t it_cmpw_pcrel[6] = {0xbf04U, 0xf5b0U, 0x7f80U, 0xf8dfU, 0x0010U, 0x4770U};
  TEST_CHECK(analyze(reinterpret_cast<const uint8_t*>(it_cmpw_copy), sizeof(it_cmpw_copy),
                     0x300180U, 4U, true, &p) == Error::None &&
             p.instructions[0].kind == Kind::ThumbItGroup);
  TEST_CHECK(analyze(reinterpret_cast<const uint8_t*>(it_cmpw_pcrel), sizeof(it_cmpw_pcrel),
                     0x300180U, 4U, true, &p) == Error::Unsupported);

  // Backward and forward IT boundary helpers.
  const uint16_t it_buf_hws[4] = {0xbf00U, 0xbf08U, 0x2001U, 0x4770U};
  TEST_CHECK(!thumb_inside_it_buf(reinterpret_cast<const uint8_t*>(it_buf_hws), 2U) &&
             thumb_inside_it_buf(reinterpret_cast<const uint8_t*>(it_buf_hws), 4U) &&
             !thumb_inside_it_buf(reinterpret_cast<const uint8_t*>(it_buf_hws), 6U));
  const uint16_t it_fwd_hws[6] = {0x2001U, 0xbf06U, 0x3001U, 0x3002U, 0x3801U, 0x4770U};
  const auto* tb = reinterpret_cast<const uint8_t*>(it_fwd_hws);
  TEST_CHECK(!thumb_inside_it_forward(tb, 2U) && thumb_inside_it_forward(tb, 4U) &&
             thumb_inside_it_forward(tb, 8U) && !thumb_inside_it_forward(tb, 10U));

  // B<cond>.N promoted to B<cond>.W at 2 mod 4 offset must not emit a NOP overwriting next insn.
  const uint16_t t16_bcond_promote[4] = {0x270eU, 0xd102U, 0x2145U, 0x4770U};
  TEST_CHECK(plan(reinterpret_cast<const uint8_t*>(t16_bcond_promote), sizeof(t16_bcond_promote),
                  0x300000U, 0x340000U, sizeof(out), 6U, true, &p) == Error::None);
  TEST_CHECK(p.lengths[0] == 2U && p.lengths[1] == 4U && p.lengths[2] == 2U);
  TEST_CHECK(emit(p, 0x300000U, 0x340000U, out, sizeof(out)) == Error::None);
  uint16_t check_hws[4]{};
  std::memcpy(check_hws, out, sizeof(check_hws));
  TEST_CHECK(check_hws[0] == 0x270eU && (check_hws[1] & 0xf800U) == 0xf000U &&
             check_hws[3] == 0x2145U);

  // TBB/TBH: ORR.W flag preservation, inline table overlap, and interior branch continuations.
  const uint16_t tbb_hws[2] = {0xe8d0U, 0xf001U};
  std::memset(out, 0, sizeof(out));
  TEST_CHECK(plan(reinterpret_cast<const uint8_t*>(tbb_hws), sizeof(tbb_hws), 0x300200U, 0x310200U,
                  sizeof(out), 4U, true, &p) == Error::None &&
             !p.needs_continuation);
  TEST_CHECK(emit(p, 0x300200U, 0x310200U, out, sizeof(out)) == Error::None);
  bool saw_orr_w = false;
  for (size_t off = 0U; off + 4U <= p.code_size; off += 2U) {
    uint16_t h1 = 0U, h2 = 0U;
    std::memcpy(&h1, out + off, 2U);
    std::memcpy(&h2, out + off + 2U, 2U);
    if ((h1 & 0xfff0U) == 0xf040U && (h2 & 0xf0ffU) == 0x0001U) saw_orr_w = true;
  }
  TEST_CHECK(saw_orr_w);

  const uint16_t tbb_inline_overlap[4] = {0xe8dfU, 0xf000U, 0x0201U, 0x0403U};
  TEST_CHECK(analyze(reinterpret_cast<const uint8_t*>(tbb_inline_overlap),
                     sizeof(tbb_inline_overlap), 0x300000U, 8U, true, &p) == Error::Overlap);

  const uint32_t a32_boundary[4] = {0x0a000001U, 0xe320f000U, 0xe12fff1eU, 0xeafffffcU};
  TEST_CHECK(has_interior_branch(reinterpret_cast<const uint8_t*>(a32_boundary),
                                 sizeof(a32_boundary), 0x200000U, 8U, false));
  const uint16_t t_tbb_non_pc[8] = {0xbf00U, 0xbf00U, 0xe8d0U, 0xf001U,
                                    0xbf00U, 0xe7faU, 0x4770U, 0xbf00U};
  const uint16_t it_tbb_fn[9] = {0xbf00U, 0xbf00U, 0xbf98U, 0xe8dfU, 0xf000U,
                                 0x0101U, 0xe7f9U, 0x4770U, 0xbf00U};
  const uint16_t ldm_non_sp[8] = {0xbf00U, 0xbf00U, 0xe894U, 0x8001U,
                                  0xbf00U, 0xe7faU, 0x4770U, 0xbf00U};
  TEST_CHECK(has_interior_branch(reinterpret_cast<const uint8_t*>(t_tbb_non_pc),
                                 sizeof(t_tbb_non_pc), 0x200000U, 4U, true));
  TEST_CHECK(has_interior_branch(reinterpret_cast<const uint8_t*>(it_tbb_fn), sizeof(it_tbb_fn),
                                 0x200000U, 4U, true));
  TEST_CHECK(has_interior_branch(reinterpret_cast<const uint8_t*>(ldm_non_sp), sizeof(ldm_non_sp),
                                 0x200000U, 4U, true));

  // Literal loads (including FP16 VLDR.16), non-PC Copy instructions, and unpredictable rejections.
  TEST_CHECK(detail::decode_a32(0xe1df01b0U, 0x200000U, &dec_i) == Error::None &&
             dec_i.kind == Kind::ArmLiteral);
  for (uint32_t copy_w :
       {0xe30f0234U, 0xe7cb021fU, 0xe6bf0071U, 0xe6bf0f31U, 0xe710f211U, 0xe14400f8U}) {
    TEST_CHECK(detail::decode_a32(copy_w, 0x200000U, &dec_i) == Error::None &&
               dec_i.kind == Kind::Copy);
  }
  for (uint32_t bad_a32 : {0xe1cfccd0U, 0xe08f000dU, 0xe08fd001U, 0xe59fd010U, 0xe79f000dU,
                           0xe79f000fU, 0xe11f01b0U}) {
    TEST_CHECK(detail::decode_a32(bad_a32, 0x200000U, &dec_i) == Error::Unsupported);
  }
  TEST_CHECK(detail::decode_t32(0xf924U, 0x070fU, 0x200000U, &dec_i) == Error::None &&
             dec_i.kind == Kind::Copy);
  TEST_CHECK(detail::decode_t32(0xfa0fU, 0xf081U, 0x200000U, &dec_i) == Error::None &&
             dec_i.kind == Kind::Copy);
  for (uint16_t bad_ldrd_hw2 : {uint16_t{0xd008U}, uint16_t{0x0d08U}, uint16_t{0x2208U}}) {
    TEST_CHECK(detail::decode_t32(0xe9dfU, bad_ldrd_hw2, 0x300800U, &dec_i) == Error::Unsupported);
  }
  TEST_CHECK(detail::decode_t32(0xf000U, 0xe801U, 0x200000U, &dec_i) == Error::Unsupported);
  TEST_CHECK(detail::decode_t32(0xf8b0U, 0xf000U, 0x200000U, &dec_i) == Error::Unsupported);
  TEST_CHECK(detail::decode_t32(0xf890U, 0xf000U, 0x200000U, &dec_i) == Error::Unsupported);

  // FP16 VLDR.16 relocation on A32 and T32, plus LDRD Rn != Rt scratch check.
  const uint32_t a32_vldr16[2] = {0xed9f0902U, 0xe12fff1eU};
  TEST_CHECK(plan(reinterpret_cast<const uint8_t*>(a32_vldr16), sizeof(a32_vldr16), 0x200000U,
                  0x400000U, sizeof(out), 8U, false, &p) == Error::None);
  TEST_CHECK(emit(p, 0x200000U, 0x400000U, out, sizeof(out)) == Error::None);
  uint32_t load_w = 0U;
  std::memcpy(&load_w, out + 16U, 4U);
  TEST_CHECK(load_w == 0xed900900U);

  const uint16_t t32_vldr16[4] = {0xed9fU, 0x0902U, 0x4770U, 0xbf00U};
  TEST_CHECK(plan(reinterpret_cast<const uint8_t*>(t32_vldr16), sizeof(t32_vldr16), 0x300000U,
                  0x500000U, sizeof(out), 6U, true, &p) == Error::None);
  TEST_CHECK(emit(p, 0x300000U, 0x500000U, out, sizeof(out)) == Error::None);

  const uint32_t a32_ldrd[2] = {0xe1cf01d0U, 0xe12fff1eU};
  TEST_CHECK(plan(reinterpret_cast<const uint8_t*>(a32_ldrd), sizeof(a32_ldrd), 0x200000U,
                  0x201000U, sizeof(out), 4U, false, &p) == Error::None);
  TEST_CHECK(emit(p, 0x200000U, 0x201000U, out, sizeof(out)) == Error::None);
  std::memcpy(&load_w, out + 16U, sizeof(load_w));
  TEST_CHECK(((load_w >> 16U) & 0xfU) != ((load_w >> 12U) & 0xfU));

  const uint16_t t32_ldrd[3] = {0xe9dfU, 0x0104U, 0x4770U};
  TEST_CHECK(plan(reinterpret_cast<const uint8_t*>(t32_ldrd), sizeof(t32_ldrd), 0x200000U,
                  0x201000U, sizeof(out), 4U, true, &p) == Error::None);
  TEST_CHECK(emit(p, 0x200000U, 0x201000U, out, sizeof(out)) == Error::None);
  uint16_t hw1 = 0U, hw2 = 0U;
  std::memcpy(&hw1, out + 16U, 2U);
  std::memcpy(&hw2, out + 18U, 2U);
  TEST_CHECK((hw1 & 0xfU) != ((hw2 >> 12U) & 0xfU) && (hw1 & 0xfU) != ((hw2 >> 8U) & 0xfU));

  const uint32_t alu_asr_fn[2] = {0xe08f0142U, 0xe12fff1eU};
  TEST_CHECK(plan(reinterpret_cast<const uint8_t*>(alu_asr_fn), sizeof(alu_asr_fn), 0x200000U,
                  0x201000U, sizeof(out), 4U, false, &p) == Error::None);

  // Caller-LR thunks, entry islands, and 6B Thumb shared deflector jump emitter.
  uint8_t lr_reg = 0xffU;
  uintptr_t callee = 0U;
  const uint32_t a32_lr[2] = {0xe1a0100eU, 0xea000006U};
  const uint16_t t32_framed_lr[6] = {0xb580U, 0x466fU, 0x4673U, 0xf000U, 0xf810U, 0xbd80U};
  TEST_CHECK(detect_caller_lr_thunk(reinterpret_cast<const uint8_t*>(a32_lr), sizeof(a32_lr), false,
                                    &lr_reg, 0x200000U, &callee) &&
             lr_reg == 1U && callee == 0x200024U);
  TEST_CHECK(detect_caller_lr_thunk(reinterpret_cast<const uint8_t*>(t32_framed_lr),
                                    sizeof(t32_framed_lr), true, &lr_reg, 0x300001U, &callee) &&
             lr_reg == 3U && callee == 0x30002bU);

  uint8_t isl[16]{};
  TEST_CHECK(emit_entry_island(isl, sizeof(isl), 0x400000U, 0x500001U, true) == 8U);
  TEST_CHECK(emit_entry_island(isl, sizeof(isl), 0x400000U, 0x500000U, false) == 8U);

  for (uintptr_t src : {uintptr_t{0x01001000U}, uintptr_t{0x01001002U}}) {
    uint8_t defl[6]{};
    TEST_CHECK(emit_thumb_deflector_jump(defl, sizeof(defl), src, 0x01000008U) == 6U);
    std::memcpy(&hw1, defl + 2U, 2U);
    std::memcpy(&hw2, defl + 4U, 2U);
    TEST_CHECK(detail::decode_t32(hw1, hw2, static_cast<uint32_t>(src + 2U), &dec_i) ==
                   Error::None &&
               dec_i.kind == Kind::ThumbBlx32 && dec_i.target == 0x01000008U);
  }
  uint8_t bad_defl[6]{};
  TEST_CHECK(emit_thumb_deflector_jump(bad_defl, 6U, 0x01001001U, 0x01000008U) == 0U);
  TEST_CHECK(emit_thumb_deflector_jump(bad_defl, 6U, 0x01001000U, 0x03000000U) == 0U);
}

void test_arm32_bounds_stubs_and_whole_func() {
  using namespace yukiihook::arm32;

  // infer_unbounded_code_limit: 2B Thumb bx lr, 4B A32 bx lr, and Thumb forward branch across bx
  // lr.
  const uint16_t t16_tiny_adj[3] = {0x4770U, 0x3007U, 0x4770U};
  TEST_CHECK(infer_unbounded_code_limit(reinterpret_cast<const uint8_t*>(t16_tiny_adj),
                                        sizeof(t16_tiny_adj), 0x300001U, true, 64U) == 2U);
  const uint32_t a32_tiny_adj[2] = {0xe12fff1eU, 0xe2800001U};
  TEST_CHECK(infer_unbounded_code_limit(reinterpret_cast<const uint8_t*>(a32_tiny_adj),
                                        sizeof(a32_tiny_adj), 0x200000U, false, 64U) == 4U);
  const uint16_t t16_fwd_over_ret[4] = {0xb108U, 0x4770U, 0x2005U, 0x4770U};
  TEST_CHECK(infer_unbounded_code_limit(reinterpret_cast<const uint8_t*>(t16_fwd_over_ret),
                                        sizeof(t16_fwd_over_ret), 0x300000U, true, 64U) == 8U);

  // Stub classification: A32 interworking LiteralJump, Thumb 8B LiteralJump, ImmBuildJump,
  // Deflector.
  constexpr uintptr_t kBase = 0x20000000U;
  constexpr uint32_t kDstThumb = 0x30001001U;
  constexpr uint32_t kDstArm = 0x30002000U;
  StubInfo si{};

  uint8_t a32_lit_stub[8]{};
  const uint32_t ldr_pc = 0xe51ff004U;
  std::memcpy(a32_lit_stub, &ldr_pc, 4U);
  std::memcpy(a32_lit_stub + 4U, &kDstThumb, 4U);
  TEST_CHECK(classify_stub(a32_lit_stub, sizeof(a32_lit_stub), kBase, false, &si) &&
             si.kind == StubKind::LiteralJump && si.stub_size == 8U && si.target == kDstThumb);
  TEST_CHECK(infer_unbounded_code_limit(a32_lit_stub, sizeof(a32_lit_stub), kBase, false, 64U) ==
             8U);
  Plan sp{};
  TEST_CHECK(plan(a32_lit_stub, sizeof(a32_lit_stub), kBase, kBase + 0x100U, 64U, 8U, false, &sp) ==
                 Error::None &&
             sp.lengths[0] == 8U);

  uint8_t t32_lit_stub[8]{};
  const uint16_t t_ldr_h1 = 0xf8dfU, t_ldr_h2 = 0xf000U;
  std::memcpy(t32_lit_stub, &t_ldr_h1, 2U);
  std::memcpy(t32_lit_stub + 2U, &t_ldr_h2, 2U);
  std::memcpy(t32_lit_stub + 4U, &kDstThumb, 4U);
  TEST_CHECK(classify_stub(t32_lit_stub, sizeof(t32_lit_stub), kBase, true, &si) &&
             si.kind == StubKind::LiteralJump && si.inline_literal && si.stub_size == 8U);
  TEST_CHECK(analyze(t32_lit_stub, sizeof(t32_lit_stub), kBase, 6U, true, &sp) == Error::None &&
             sp.count == 1U && sp.instructions[0].kind == Kind::ThumbBranch32);

  uint8_t a32_imm_stub[12]{};
  const uint32_t lo = kDstArm & 0xffffU;
  const uint32_t hi = (kDstArm >> 16U) & 0xffffU;
  const uint32_t movw = 0xe300c000U | ((lo & 0xf000U) << 4U) | (lo & 0xfffU);
  const uint32_t movt = 0xe340c000U | ((hi & 0xf000U) << 4U) | (hi & 0xfffU);
  const uint32_t bx_r12 = 0xe12fff1cU;
  std::memcpy(a32_imm_stub, &movw, 4U);
  std::memcpy(a32_imm_stub + 4U, &movt, 4U);
  std::memcpy(a32_imm_stub + 8U, &bx_r12, 4U);
  TEST_CHECK(classify_stub(a32_imm_stub, sizeof(a32_imm_stub), kBase, false, &si) &&
             si.kind == StubKind::ImmBuildJump && si.stub_size == 12U && si.target == kDstArm);

  uint8_t defl_stub[6]{};
  TEST_CHECK(emit_thumb_deflector_jump(defl_stub, sizeof(defl_stub), kBase, kBase + 0x2000U) == 6U);
  uintptr_t thunk_res = 0U;
  TEST_CHECK(classify_stub(defl_stub, sizeof(defl_stub), kBase, true, &si) &&
             si.kind == StubKind::Deflector);
  TEST_CHECK(!resolve_thunk(defl_stub, sizeof(defl_stub), kBase, true, &thunk_res));

  // WHOLE_FUNC: Thumb-2 leaf loop, non-leaf BL/BLX/SVC, IT early return, IT PC-rel, mid-IT reject.
  uint8_t wf_out[256]{};
  WholeFuncPlan wf{};
  const uint16_t t16_leaf_loop[10] = {0x2100U, 0xb118U, 0x4401U, 0x3801U, 0xe7fbU,
                                      0xbf00U, 0x4608U, 0x4770U, 0xbeefU, 0xdeadU};
  TEST_CHECK(plan_whole_leaf_function(reinterpret_cast<const uint8_t*>(t16_leaf_loop),
                                      sizeof(t16_leaf_loop), 0x300000U, 0x310000U, sizeof(wf_out),
                                      4U, true, &wf) == Error::None &&
             wf.copied_size == 16U);
  TEST_CHECK(emit_whole_leaf_function(wf, 0x300000U, 0x310000U, wf_out, sizeof(wf_out)) ==
             Error::None);

  const uint16_t t16_nonleaf[7] = {0xb510U, 0xf000U, 0xf820U, 0x4798U, 0xdf00U, 0xe7faU, 0xbd10U};
  TEST_CHECK(plan_whole_leaf_function(reinterpret_cast<const uint8_t*>(t16_nonleaf),
                                      sizeof(t16_nonleaf), 0x300000U, 0x310000U, sizeof(wf_out), 4U,
                                      true, &wf) == Error::None &&
             wf.has_calls);

  const uint16_t t16_internal_bl[5] = {0xb510U, 0xf000U, 0xf800U, 0xbf00U, 0xbd10U};
  TEST_CHECK(plan_whole_leaf_function(reinterpret_cast<const uint8_t*>(t16_internal_bl),
                                      sizeof(t16_internal_bl), 0x300000U, 0x310000U, sizeof(wf_out),
                                      4U, true, &wf) == Error::Unsupported);

  const uint16_t t16_it_wf[11] = {0x0001U, 0x2900U, 0xbfccU, 0x3901U, 0x4770U, 0xbf08U,
                                  0x3001U, 0xe7f8U, 0xbf00U, 0xbeefU, 0xdeadU};
  TEST_CHECK(plan_whole_leaf_function(reinterpret_cast<const uint8_t*>(t16_it_wf),
                                      sizeof(t16_it_wf), 0x300000U, 0x310000U, sizeof(wf_out), 4U,
                                      true, &wf) == Error::None);
  TEST_CHECK(emit_whole_leaf_function(wf, 0x300000U, 0x310000U, wf_out, sizeof(wf_out)) ==
             Error::None);

  const uint16_t t16_it_pcrel_wf[14] = {0xb110U, 0xbf18U, 0xf8dfU, 0x2010U, 0xbf0cU,
                                        0x200aU, 0x4610U, 0x4770U, 0xbf00U, 0xbf00U,
                                        0xbf00U, 0xbf00U, 0x3344U, 0x1122U};
  TEST_CHECK(plan_whole_leaf_function(reinterpret_cast<const uint8_t*>(t16_it_pcrel_wf),
                                      sizeof(t16_it_pcrel_wf), 0x300000U, 0x310000U, sizeof(wf_out),
                                      4U, true, &wf) == Error::None);

  const uint16_t t16_mid_it_branch[4] = {0xe000U, 0xbf08U, 0x2001U, 0x4770U};
  TEST_CHECK(plan_whole_leaf_function(reinterpret_cast<const uint8_t*>(t16_mid_it_branch),
                                      sizeof(t16_mid_it_branch), 0x300000U, 0x310000U,
                                      sizeof(wf_out), 4U, true, &wf) == Error::Unsupported);

  // A32 LDREX/STREX paired loop, CLREX-terminated branch escape, and un-cleared branch escape.
  const uint32_t a32_llsc_loop[7] = {0xe1901f9fU, 0xe2812001U, 0xe1803f92U, 0xe3530000U,
                                     0x1afffffaU, 0xe1a00001U, 0xe12fff1eU};
  TEST_CHECK(analyze(reinterpret_cast<const uint8_t*>(a32_llsc_loop), sizeof(a32_llsc_loop),
                     0x200000U, 4U, false, &sp) == Error::Unsupported &&
             sp.requires_whole_func_exclusive);
  TEST_CHECK(plan_whole_leaf_function(reinterpret_cast<const uint8_t*>(a32_llsc_loop),
                                      sizeof(a32_llsc_loop), 0x200000U, 0x210000U, sizeof(wf_out),
                                      4U, false, &wf) == Error::None &&
             wf.has_exclusive_ops);

  const uint32_t llsc_escape_bad[7] = {0xe1902f9fU, 0xe3520000U, 0x0a000001U, 0xe1803f91U,
                                       0xe12fff1eU, 0xe3a00000U, 0xe12fff1eU};
  const uint32_t llsc_escape_clrex[7] = {0xe1902f9fU, 0xe3520000U, 0x0a000001U, 0xe1803f91U,
                                         0xe12fff1eU, 0xf57ff01fU, 0xe12fff1eU};
  TEST_CHECK(analyze_whole_leaf_function(reinterpret_cast<const uint8_t*>(llsc_escape_bad),
                                         sizeof(llsc_escape_bad), 0x200000U, 8U, false,
                                         &wf) == Error::Unsupported);
  TEST_CHECK(analyze_whole_leaf_function(reinterpret_cast<const uint8_t*>(llsc_escape_clrex),
                                         sizeof(llsc_escape_clrex), 0x200000U, 8U, false,
                                         &wf) == Error::None &&
             wf.has_exclusive_ops);
}

}  // namespace

int main() {
  test_a64_pcrel_and_islands();
  test_a64_pauth_lr();
  test_a64_liveness_and_scratch();
  test_a64_bounds_stubs_and_whole_func();
  test_arm32_and_thumb_reloc();
  test_arm32_bounds_stubs_and_whole_func();
  std::puts("PASS arch_tests");
  return 0;
}
