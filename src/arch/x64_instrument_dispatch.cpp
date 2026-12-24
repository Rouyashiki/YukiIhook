// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Rouyashiki <https://rouyashiki.org>

#include "internal/x64_listener.hpp"

#if defined(__linux__) && defined(__x86_64__) && YUKIIHOOK_ENABLE_INSTRUMENT
#include "engine/internal_state.hpp"
#include "internal/x64_saved_context.hpp"

#pragma GCC visibility push(hidden)
using namespace yukiihook::arch::x64_saved;
using yukiihook::detail::engine_internal::InstrumentRecord;
static_assert(offsetof(InstrumentRecord, address) == 24U);

extern "C" __attribute__((used)) X64InstrumentReturn
yukiihook_instrument_capture_x64(void* saved_raw, void* image) noexcept {
  if (saved_raw == nullptr) __builtin_trap();
  const uintptr_t base = reinterpret_cast<uintptr_t>(saved_raw);
  auto* record = yukiihook::raw_sys::raw_load_unaligned<InstrumentRecord*>(
      reinterpret_cast<const void*>(base + 136U));
  if (record == nullptr) __builtin_trap();
  record->active_calls.fetch_add(1U, std::memory_order_seq_cst);
  const uintptr_t continuation = record->intel_continuation;
  const bool preserve_only = record->no_simd != 0U;
  SavedRegisters saved{};
  yukiihook::raw_sys::raw_copy_bytes(&saved, saved_raw, sizeof(saved));
  yukiihook_c_register_context context;
  if (!capture_context(saved, image, base + 272U, record->address, context)) __builtin_trap();
  const uintptr_t redirect = yukiihook_instrument_invoke(record, &context);
  if (preserve_only) {
    const auto& layout = yukiihook_x64_proxy_layout;
    if (yukiihook::arch::x64_state::export_context(layout, image, layout.image_size,
                                                   &context.regs.x64, layout.xfd_mask) !=
        yukiihook::arch::x64_state::Error::kNone)
      __builtin_trap();
  }
  if (!merge_context(context, saved, image)) __builtin_trap();
  yukiihook::raw_sys::raw_copy_bytes(saved_raw, &saved, sizeof(saved));
  const uintptr_t desired_sp = context.regs.x64.rsp;
  const bool changed_sp = desired_sp != base + 272U;
  const auto transfer = yukiihook::detail::engine_internal::get_intel_instrument_transfer(
      record, redirect != 0U ? redirect : continuation, changed_sp, desired_sp);
  if (transfer.address == 0U) __builtin_trap();
  record->active_calls.fetch_sub(1U, std::memory_order_release);
  return {transfer.address, transfer.uses_handoff ? uintptr_t{1U} : uintptr_t{0U}};
}
#pragma GCC visibility pop

// This is an instruction-point signal frame: CFA is the untouched native SP,
// and the saved PC names the original instruction rather than a synthetic CALL.
// Reserve the RIP slot at CFA - 144 (above pushed registers) so that after
// epilogue register restores it stays inside the 128-byte Red Zone (-8(%rsp)).
asm(".pushsection .text.yukiihook_x64_instrument,\"ax\",@progbits\n"
    ".balign 16\n"
    ".hidden yukiihook_x64_proxy_layout\n"
    ".hidden yukiihook_instrument_capture_x64\n"
    ".hidden yukiihook_x64_static_transfer_handoff\n"
    ".hidden yukiihook_instrument_dispatch_x64\n"
    ".globl yukiihook_instrument_dispatch_x64\n"
    ".type yukiihook_instrument_dispatch_x64,@function\n"
    "yukiihook_instrument_dispatch_x64:\n"
    ".cfi_startproc\n"
    ".cfi_signal_frame\n"
    ".cfi_def_cfa %rsp,136\n"
    ".cfi_undefined %rip\n"
    ".byte 0xf3,0x0f,0x1e,0xfa\n"
    "leaq -8(%rsp),%rsp\n"
    ".cfi_def_cfa_offset 144\n"
    "pushfq\n"
    ".cfi_def_cfa_offset 152\n"
    "cld\n"
    "pushq %rax\n"
    ".cfi_def_cfa_offset 160\n"
    ".cfi_offset %rax,-160\n"
    "movq 24(%rsp),%rax\n"
    "movq 24(%rax),%rax\n"
    "movq %rax,16(%rsp)\n"
    ".cfi_offset %rip,-144\n"
    "pushq %rcx\n"
    ".cfi_def_cfa_offset 168\n"
    ".cfi_offset %rcx,-168\n"
    "pushq %rdx\n"
    ".cfi_def_cfa_offset 176\n"
    ".cfi_offset %rdx,-176\n"
    "pushq %rbx\n"
    ".cfi_def_cfa_offset 184\n"
    ".cfi_offset %rbx,-184\n"
    "pushq %rbp\n"
    ".cfi_def_cfa_offset 192\n"
    ".cfi_offset %rbp,-192\n"
    "pushq %rsi\n"
    ".cfi_def_cfa_offset 200\n"
    ".cfi_offset %rsi,-200\n"
    "pushq %rdi\n"
    ".cfi_def_cfa_offset 208\n"
    ".cfi_offset %rdi,-208\n"
    "pushq %r8\n"
    ".cfi_def_cfa_offset 216\n"
    ".cfi_offset %r8,-216\n"
    "pushq %r9\n"
    ".cfi_def_cfa_offset 224\n"
    ".cfi_offset %r9,-224\n"
    "pushq %r10\n"
    ".cfi_def_cfa_offset 232\n"
    ".cfi_offset %r10,-232\n"
    "pushq %r11\n"
    ".cfi_def_cfa_offset 240\n"
    ".cfi_offset %r11,-240\n"
    "pushq %r12\n"
    ".cfi_def_cfa_offset 248\n"
    ".cfi_offset %r12,-248\n"
    "pushq %r13\n"
    ".cfi_def_cfa_offset 256\n"
    ".cfi_offset %r13,-256\n"
    "pushq %r14\n"
    ".cfi_def_cfa_offset 264\n"
    ".cfi_offset %r14,-264\n"
    "pushq %r15\n"
    ".cfi_def_cfa_offset 272\n"
    ".cfi_offset %r15,-272\n"
    "movq %rsp,%rbp\n"
    ".cfi_def_cfa_register %rbp\n"
    "movl yukiihook_x64_proxy_layout+4(%rip),%eax\n"
    "subq %rax,%rsp\n"
    "movl yukiihook_x64_proxy_layout+8(%rip),%r11d\n"
    "negq %r11\n"
    "andq %r11,%rsp\n"
    "cmpl $0,yukiihook_x64_proxy_layout(%rip)\n"
    "je .Lyh_instrument_enter_save_fx\n"
    "movq $0,512(%rsp)\n"
    "movq $0,520(%rsp)\n"
    "movq $0,528(%rsp)\n"
    "movq $0,536(%rsp)\n"
    "movq $0,544(%rsp)\n"
    "movq $0,552(%rsp)\n"
    "movq $0,560(%rsp)\n"
    "movq $0,568(%rsp)\n"
    "movl yukiihook_x64_proxy_layout+16(%rip),%eax\n"
    "movl yukiihook_x64_proxy_layout+20(%rip),%edx\n"
    "xsave64 (%rsp)\n"
    "jmp .Lyh_instrument_enter_saved\n"
    ".Lyh_instrument_enter_save_fx:\n"
    "fxsave64 (%rsp)\n"
    ".Lyh_instrument_enter_saved:\n"
    "fninit\n"
    "movq %rbp,%rdi\n"
    "movq %rsp,%rsi\n"
    "call yukiihook_instrument_capture_x64\n"
    "movq $0,-8(%rsp)\n"
    "movq %rax,136(%rbp)\n"
    "testq %rdx,%rdx\n"
    ".hidden yukiihook_instrument_epilogue_x64\n"
    ".globl yukiihook_instrument_epilogue_x64\n"
    "yukiihook_instrument_epilogue_x64:\n"
    "jz .Lyh_instrument_no_handoff\n"
    "lock decl yukiihook_x64_static_transfer_handoff(%rip)\n"
    ".Lyh_instrument_no_handoff:\n"
    "cmpl $0,yukiihook_x64_proxy_layout(%rip)\n"
    "je .Lyh_instrument_enter_restore_fx\n"
    "movl yukiihook_x64_proxy_layout+16(%rip),%eax\n"
    "movl yukiihook_x64_proxy_layout+20(%rip),%edx\n"
    "xrstor64 (%rsp)\n"
    "jmp .Lyh_instrument_enter_restored\n"
    ".Lyh_instrument_enter_restore_fx:\n"
    "fxrstor64 (%rsp)\n"
    ".Lyh_instrument_enter_restored:\n"
    "movq %rbp,%rsp\n"
    ".cfi_def_cfa %rsp,272\n"
    "popq %r15\n"
    ".cfi_def_cfa_offset 264\n"
    ".cfi_restore %r15\n"
    "popq %r14\n"
    ".cfi_def_cfa_offset 256\n"
    ".cfi_restore %r14\n"
    "popq %r13\n"
    ".cfi_def_cfa_offset 248\n"
    ".cfi_restore %r13\n"
    "popq %r12\n"
    ".cfi_def_cfa_offset 240\n"
    ".cfi_restore %r12\n"
    "popq %r11\n"
    ".cfi_def_cfa_offset 232\n"
    ".cfi_restore %r11\n"
    "popq %r10\n"
    ".cfi_def_cfa_offset 224\n"
    ".cfi_restore %r10\n"
    "popq %r9\n"
    ".cfi_def_cfa_offset 216\n"
    ".cfi_restore %r9\n"
    "popq %r8\n"
    ".cfi_def_cfa_offset 208\n"
    ".cfi_restore %r8\n"
    "popq %rdi\n"
    ".cfi_def_cfa_offset 200\n"
    ".cfi_restore %rdi\n"
    "popq %rsi\n"
    ".cfi_def_cfa_offset 192\n"
    ".cfi_restore %rsi\n"
    "popq %rbp\n"
    ".cfi_def_cfa_offset 184\n"
    ".cfi_restore %rbp\n"
    "popq %rbx\n"
    ".cfi_def_cfa_offset 176\n"
    ".cfi_restore %rbx\n"
    "popq %rdx\n"
    ".cfi_def_cfa_offset 168\n"
    ".cfi_restore %rdx\n"
    "popq %rcx\n"
    ".cfi_def_cfa_offset 160\n"
    ".cfi_restore %rcx\n"
    "popq %rax\n"
    ".cfi_def_cfa_offset 152\n"
    ".cfi_restore %rax\n"
    "popfq\n"
    ".cfi_def_cfa_offset 144\n"
    "leaq 8(%rsp),%rsp\n"
    ".cfi_def_cfa_offset 136\n"
    ".byte 0xf2\n"
    "jmp *(%rsp)\n"
    ".cfi_endproc\n"
    ".hidden yukiihook_instrument_dispatch_x64_end\n"
    ".globl yukiihook_instrument_dispatch_x64_end\n"
    "yukiihook_instrument_dispatch_x64_end:\n"
    ".size yukiihook_instrument_dispatch_x64,.-yukiihook_instrument_dispatch_x64\n"
    ".popsection\n");
#endif
