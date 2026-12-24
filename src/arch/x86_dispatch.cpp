// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Rouyashiki <https://rouyashiki.org>

#include "internal/x86_dispatch.hpp"

#include <cstring>

#if defined(__linux__) && defined(__i386__)

#if defined(__ANDROID__)
// NDK LLVM libunwind does not expose DWARF column 8 through Registers_x86::getRegister.
// Its expression evaluator converts a bregx register to int, and UNW_REG_IP == -1
// reads EIP. Keep this provider-specific encoding confined to Android; GNU libgcc
// on Linux uses the architectural column below. Both forms preserve PIC CFI for
// RET N before the dispatcher has created its local return-address snapshot.
#define YUKIIHOOK_X86_CFI_PC "0x92,0xff,0xff,0xff,0xff,0x0f,0"
#define YUKIIHOOK_X86_CFI_PC_EXTRA "5"
#else
#define YUKIIHOOK_X86_CFI_PC "0x78,0"
#define YUKIIHOOK_X86_CFI_PC_EXTRA "0"
#endif

// PUSHAD layout at EBP is EDI, ESI, EBP, old ESP, EBX, EDX, ECX, EAX,
// EFLAGS, record/index, and the original return address (entry only).
// DW_OP_deref reads a native 32-bit word here and is also supported by our backtracer.
asm(".pushsection .text.yukiihook_x86_proxy,\"ax\",@progbits\n"
    ".macro YUKIIHOOK_X86_RETURN_MEMORY_CFI base,offset\n"
    ".cfi_escape "
    "0x10,8,15+" YUKIIHOOK_X86_CFI_PC_EXTRA "," YUKIIHOOK_X86_CFI_PC
    ",0x0b,0,0xff,0x1a,0x12,0x06,0x22,\\base,\\offset,0x06,0x32,0x24,0x22\n"
    ".endm\n"
    ".hidden yukiihook_proxy_enter_x86\n"
    ".hidden yukiihook_proxy_leave_x86\n"
    ".hidden yukiihook_proxy_cleanup_x86\n"
    ".hidden yukiihook_x86_resolve_pushed_caller\n"
    ".hidden yukiihook_x86_resume_exception\n"
    ".hidden yukiihook_x86_unwind_lr\n"
    ".hidden yukiihook_x86_proxy_personality\n"
    ".balign 16\n"
    ".globl yukiihook_proxy_dispatch_x86\n"
    ".hidden yukiihook_proxy_dispatch_x86\n"
    ".type yukiihook_proxy_dispatch_x86,@function\n"
    "yukiihook_proxy_dispatch_x86:\n"
    ".cfi_startproc\n"
    ".cfi_def_cfa %esp,8\n"
    ".cfi_offset %eip,-4\n"
    "endbr32\n"
    "pushfl\n"
    ".cfi_adjust_cfa_offset 4\n"
    "cld\n"
    "pushal\n"
    ".cfi_adjust_cfa_offset 32\n"
    ".cfi_offset %edi,-44\n"
    ".cfi_offset %esi,-40\n"
    ".cfi_offset %ebp,-36\n"
    ".cfi_offset %ebx,-28\n"
    "movl %esp,%ebp\n"
    ".cfi_def_cfa_register %ebp\n"
    "subl $512,%esp\n"
    "andl $-16,%esp\n"
    "fxsave (%esp)\n"
    "fninit\n"
    "movl %esp,%esi\n"
    "subl $12,%esp\n"
    "pushl %ebp\n"
    "pushl 8(%ebp)\n"
    "leal 40(%ebp),%eax\n"
    "pushl %eax\n"
    "pushl 40(%ebp)\n"
    "pushl 36(%ebp)\n"
    "call yukiihook_proxy_enter_x86\n"
    "testl %eax,%eax\n"
    "jz .Lyh_x86_bad_target\n"
    "movl %eax,36(%ebp)\n"
    "testl %edx,%edx\n"
    "jz .Lyh_x86_entry_restore\n"
    "movl %edx,40(%ebp)\n"
    ".Lyh_x86_entry_restore:\n"
    "fxrstor (%esi)\n"
    ".cfi_remember_state\n"
    "movl %ebp,%esp\n"
    ".cfi_def_cfa_register %esp\n"
    "popal\n"
    ".cfi_adjust_cfa_offset -32\n"
    ".cfi_restore %edi\n"
    ".cfi_restore %esi\n"
    ".cfi_restore %ebp\n"
    ".cfi_restore %ebx\n"
    "popfl\n"
    ".cfi_adjust_cfa_offset -4\n"
    "ret\n"
    ".Lyh_x86_bad_target:\n"
    ".cfi_restore_state\n"
    "ud2\n"
    ".cfi_endproc\n"
    ".globl yukiihook_proxy_dispatch_x86_end\n"
    ".hidden yukiihook_proxy_dispatch_x86_end\n"
    "yukiihook_proxy_dispatch_x86_end:\n"
    ".size yukiihook_proxy_dispatch_x86,.-yukiihook_proxy_dispatch_x86\n"
    ".balign 16\n"
    ".globl yukiihook_x86_push_thunk_caller\n"
    ".hidden yukiihook_x86_push_thunk_caller\n"
    ".type yukiihook_x86_push_thunk_caller,@function\n"
    "yukiihook_x86_push_thunk_caller:\n"
    ".cfi_startproc\n"
    ".cfi_def_cfa %esp,4\n"
    ".cfi_offset %eip,-4\n"
    "endbr32\n"
    "pushfl\n"
    ".cfi_adjust_cfa_offset 4\n"
    "cld\n"
    "pushal\n"
    ".cfi_adjust_cfa_offset 32\n"
    ".cfi_offset %edi,-40\n"
    ".cfi_offset %esi,-36\n"
    ".cfi_offset %ebp,-32\n"
    ".cfi_offset %ebx,-24\n"
    "movl %esp,%ebp\n"
    ".cfi_def_cfa_register %ebp\n"
    "movl 40(%ebp),%eax\n"
    "subl $512,%esp\n"
    "andl $-16,%esp\n"
    "fxsave (%esp)\n"
    "fninit\n"
    "movl %esp,%esi\n"
    "subl $12,%esp\n"
    "pushl %eax\n"
    "call yukiihook_x86_resolve_pushed_caller\n"
    "movl %eax,40(%ebp)\n"
    "fxrstor (%esi)\n"
    "movl %ebp,%esp\n"
    ".cfi_def_cfa_register %esp\n"
    "popal\n"
    ".cfi_adjust_cfa_offset -32\n"
    ".cfi_restore %edi\n"
    ".cfi_restore %esi\n"
    ".cfi_restore %ebp\n"
    ".cfi_restore %ebx\n"
    "popfl\n"
    ".cfi_adjust_cfa_offset -4\n"
    "ret\n"
    ".cfi_endproc\n"
    ".globl yukiihook_x86_push_thunk_caller_end\n"
    ".hidden yukiihook_x86_push_thunk_caller_end\n"
    "yukiihook_x86_push_thunk_caller_end:\n"
    ".size yukiihook_x86_push_thunk_caller,.-yukiihook_x86_push_thunk_caller\n"
    ".balign 256\n"
    ".Lyh_x86_exit_metadata:\n"
    ".long yukiihook_x86_unwind_lr-.\n"
    ".balign 16\n"
    ".globl yukiihook_proxy_exit_x86\n"
    ".hidden yukiihook_proxy_exit_x86\n"
    ".type yukiihook_proxy_exit_x86,@function\n"
    "yukiihook_proxy_exit_x86:\n"
    ".cfi_startproc\n"
    ".cfi_def_cfa %esp,4\n"
    "YUKIIHOOK_X86_RETURN_MEMORY_CFI 0x74,0\n"
    "endbr32\n"
    "pushfl\n"
    ".cfi_adjust_cfa_offset 4\n"
    "YUKIIHOOK_X86_RETURN_MEMORY_CFI 0x74,4\n"
    "cld\n"
    "pushal\n"
    ".cfi_adjust_cfa_offset 32\n"
    "YUKIIHOOK_X86_RETURN_MEMORY_CFI 0x74,36\n"
    ".cfi_offset %edi,-40\n"
    ".cfi_offset %esi,-36\n"
    ".cfi_offset %ebp,-32\n"
    ".cfi_offset %ebx,-24\n"
    "movl %esp,%ebp\n"
    ".cfi_def_cfa_register %ebp\n"
    "YUKIIHOOK_X86_RETURN_MEMORY_CFI 0x75,36\n"
    "subl $512,%esp\n"
    "andl $-16,%esp\n"
    "fxsave (%esp)\n"
    "fninit\n"
    "movl %esp,%esi\n"
    "call .Lyh_x86_exit_pc\n"
    ".Lyh_x86_exit_pc:\n"
    "popl %eax\n"
    "movl 36(%ebp),%ecx\n"
    "leal yukiihook_x86_unwind_lr-.Lyh_x86_exit_pc(%eax),%eax\n"
    "movl (%eax,%ecx,4),%eax\n"
    "movl %eax,12(%ebp)\n"
    ".cfi_escape 0x10,8,2,0x75,12\n"
    "subl $8,%esp\n"
    "leal 40(%ebp),%eax\n"
    "pushl %eax\n"
    "pushl %ecx\n"
    "call yukiihook_proxy_leave_x86\n"
    "testl %eax,%eax\n"
    "jz .Lyh_x86_bad_return\n"
    "movl %eax,36(%ebp)\n"
    "fxrstor (%esi)\n"
    ".cfi_remember_state\n"
    "movl %ebp,%esp\n"
    ".cfi_def_cfa_register %esp\n"
    ".cfi_offset %eip,-4\n"
    "popal\n"
    ".cfi_adjust_cfa_offset -32\n"
    ".cfi_restore %edi\n"
    ".cfi_restore %esi\n"
    ".cfi_restore %ebp\n"
    ".cfi_restore %ebx\n"
    "popfl\n"
    ".cfi_adjust_cfa_offset -4\n"
    "ret\n"
    ".Lyh_x86_bad_return:\n"
    ".cfi_restore_state\n"
    "ud2\n"
    ".cfi_endproc\n"
    ".globl yukiihook_proxy_exit_x86_end\n"
    ".hidden yukiihook_proxy_exit_x86_end\n"
    "yukiihook_proxy_exit_x86_end:\n"
    ".size yukiihook_proxy_exit_x86,.-yukiihook_proxy_exit_x86\n"
    ".org .Lyh_x86_exit_metadata+256,0xcc\n"
    ".balign 32\n"
    ".globl yukiihook_x86_unwind_slots_base\n"
    ".hidden yukiihook_x86_unwind_slots_base\n"
    ".type yukiihook_x86_unwind_slots_base,@function\n"
    "yukiihook_x86_unwind_slots_base:\n"
    ".set .Lyh_x86_return_index,0\n"
    ".macro YUKIIHOOK_X86_RETURN_SLOT target\n"
    ".long yukiihook_x86_unwind_lr+4*.Lyh_x86_return_index-.\n"
    ".cfi_startproc\n"
    ".cfi_personality 0x1b,yukiihook_x86_proxy_personality\n"
    // Force the signed factored CFA forms. Clang's assembler encodes a negative
    // plain def_cfa operand as a 64-bit ULEB, which a 32-bit libgcc cannot read.
    ".cfi_escape 0x12,4,((.Lyh_x86_return_index+1)&0x7f)|0x80,(.Lyh_x86_return_index+1)>>7\n"
    ".cfi_escape 0x16,4,2,0x74,0\n"
    ".cfi_escape 0x10,8,8+" YUKIIHOOK_X86_CFI_PC_EXTRA "," YUKIIHOOK_X86_CFI_PC
    ",0x09,0xe0,0x1a,0x12,0x06,0x22\n"
    ".long 0x90909090\n"
    "endbr32\n"
    "pushl $.Lyh_x86_return_index\n"
    ".cfi_escape 0x13,(.Lyh_x86_return_index&0x7f)|0x80,.Lyh_x86_return_index>>7\n"
    ".cfi_escape 0x16,4,2,0x74,4\n"
    "jmp \\target\n"
    ".balign 32,0xcc\n"
    ".cfi_endproc\n"
    ".set .Lyh_x86_return_index,.Lyh_x86_return_index+1\n"
    ".endm\n"
    ".rept " YUKIIHOOK_INTEL_RETURN_COUNT_ASM
    "\n"
    "YUKIIHOOK_X86_RETURN_SLOT yukiihook_proxy_exit_x86\n"
    ".endr\n"
#if YUKIIHOOK_ENABLE_LISTENER
    ".rept " YUKIIHOOK_INTEL_RETURN_COUNT_ASM
    "\n"
    "YUKIIHOOK_X86_RETURN_SLOT yukiihook_listener_exit_x86\n"
    ".endr\n"
#endif
    ".globl yukiihook_x86_unwind_slots_end\n"
    ".hidden yukiihook_x86_unwind_slots_end\n"
    "yukiihook_x86_unwind_slots_end:\n"
    ".size yukiihook_x86_unwind_slots_base,.-yukiihook_x86_unwind_slots_base\n"
    ".balign 256\n"
    ".Lyh_x86_landing_metadata:\n"
    ".long yukiihook_x86_unwind_lr-.\n"
    ".balign 16\n"
    ".globl yukiihook_x86_unwind_landingpad\n"
    ".hidden yukiihook_x86_unwind_landingpad\n"
    ".type yukiihook_x86_unwind_landingpad,@function\n"
    "yukiihook_x86_unwind_landingpad:\n"
    ".cfi_startproc\n"
    ".cfi_escape 0x0f,9,0x74,0,0x72,0,0x31,0x22,0x32,0x24,0x1c\n"
    ".cfi_escape 0x10,8,14+" YUKIIHOOK_X86_CFI_PC_EXTRA "," YUKIIHOOK_X86_CFI_PC
    ",0x0b,0,0xff,0x1a,0x12,0x06,0x22,0x72,0,0x32,0x24,0x22\n"
    ".cfi_escape 0x16,4,2,0x74,0\n"
    "endbr32\n"
    "pushl %edx\n"
    ".cfi_escape 0x0f,9,0x74,4,0x72,0,0x31,0x22,0x32,0x24,0x1c\n"
    ".cfi_escape 0x16,4,2,0x74,4\n"
    "pushl %ebp\n"
    ".cfi_escape 0x0f,9,0x74,8,0x72,0,0x31,0x22,0x32,0x24,0x1c\n"
    ".cfi_escape 0x16,4,2,0x74,8\n"
    ".cfi_escape 0x10,5,2,0x74,0\n"
    "movl %esp,%ebp\n"
    ".cfi_escape 0x0f,9,0x75,8,0x72,0,0x31,0x22,0x32,0x24,0x1c\n"
    ".cfi_escape 0x16,4,2,0x75,8\n"
    ".cfi_escape 0x10,5,2,0x75,0\n"
    "pushl %eax\n"
    "pushl %edx\n"
    "call .Lyh_x86_landing_pc\n"
    ".Lyh_x86_landing_pc:\n"
    "popl %ecx\n"
    "leal yukiihook_x86_unwind_lr-.Lyh_x86_landing_pc(%ecx),%ecx\n"
    "movl (%ecx,%edx,4),%eax\n"
    "movl %eax,4(%ebp)\n"
    "leal 8(%ebp),%ecx\n"
    "leal 4(,%edx,4),%eax\n"
    "subl %eax,%ecx\n"
    "pushl %ecx\n"
    ".cfi_escape 0x0f,3,0x75,0x74,0x06\n"
    ".cfi_escape 0x10,8,2,0x75,4\n"
    ".cfi_escape 0x10,5,2,0x75,0\n"
    ".cfi_escape 0x16,4,2,0x75,8\n"
    "andl $-16,%esp\n"
    "subl $32,%esp\n"
    "cld\n"
    "movl -8(%ebp),%eax\n"
    "movl %eax,(%esp)\n"
    "call yukiihook_proxy_cleanup_x86\n"
    "movl %eax,4(%esp)\n"
    "movl -4(%ebp),%eax\n"
    "movl %eax,(%esp)\n"
    "call yukiihook_x86_resume_exception\n"
    "ud2\n"
    ".cfi_endproc\n"
    ".globl yukiihook_x86_unwind_landingpad_end\n"
    ".hidden yukiihook_x86_unwind_landingpad_end\n"
    "yukiihook_x86_unwind_landingpad_end:\n"
    ".size yukiihook_x86_unwind_landingpad,.-yukiihook_x86_unwind_landingpad\n"
    ".org .Lyh_x86_landing_metadata+256,0xcc\n"
    ".popsection\n");

#undef YUKIIHOOK_X86_CFI_PC
#undef YUKIIHOOK_X86_CFI_PC_EXTRA

#if YUKIIHOOK_ENABLE_LISTENER
#define YUKIIHOOK_X86_SAVE_CONTEXT                                             \
  "pushfl\n.cfi_adjust_cfa_offset 4\ncld\npushal\n.cfi_adjust_cfa_offset 32\n" \
  ".cfi_offset %edi,-44\n.cfi_offset %esi,-40\n"                               \
  ".cfi_offset %ebp,-36\n.cfi_offset %ebx,-28\n"                               \
  "movl %esp,%ebp\n.cfi_def_cfa_register %ebp\n"                               \
  "subl $512,%esp\nandl $-16,%esp\nfxsave (%esp)\nfninit\nmovl %esp,%esi\n"
#define YUKIIHOOK_X86_RESTORE_FP "fxrstor (%esi)\n"
#define YUKIIHOOK_X86_RESTORE_CONTEXT                                               \
  "movl %ebp,%esp\n.cfi_def_cfa_register %esp\npopal\n.cfi_adjust_cfa_offset -32\n" \
  ".cfi_restore %edi\n.cfi_restore %esi\n.cfi_restore %ebp\n.cfi_restore %ebx\n"    \
  "popfl\n.cfi_adjust_cfa_offset -4\n"

asm(".pushsection .text.yukiihook_x86_listener,\"ax\",@progbits\n"
    ".hidden yukiihook_x86_listener_enter_saved\n"
    ".hidden yukiihook_x86_listener_leave_saved\n"
    ".hidden yukiihook_x86_unwind_lr\n"
    ".balign 16\n"
    ".globl yukiihook_listener_dispatch_x86\n"
    ".hidden yukiihook_listener_dispatch_x86\n"
    ".type yukiihook_listener_dispatch_x86,@function\n"
    "yukiihook_listener_dispatch_x86:\n"
    ".cfi_startproc\n.cfi_def_cfa %esp,8\n.cfi_offset %eip,-4\nendbr32\n" YUKIIHOOK_X86_SAVE_CONTEXT
    "subl $4,%esp\npushl %esi\npushl %ebp\npushl 36(%ebp)\n"
    "call yukiihook_x86_listener_enter_saved\n"
    "testl %eax,%eax\njz .Lyh_x86_listener_return\n"
    "movl %eax,36(%ebp)\n"
    "testl %edx,%edx\njz .Lyh_x86_listener_restore\nmovl %edx,40(%ebp)\n"
    ".Lyh_x86_listener_restore:\n" YUKIIHOOK_X86_RESTORE_FP
    ".cfi_remember_state\n" YUKIIHOOK_X86_RESTORE_CONTEXT
    "ret\n"
    ".Lyh_x86_listener_return:\n.cfi_restore_state\n"
    "movl %edx,36(%ebp)\n" YUKIIHOOK_X86_RESTORE_FP
    "movl 36(%ebp),%ecx\n"
    "movl 40(%ebp),%eax\nmovl %eax,36(%ebp,%ecx)\n"
    "movl 32(%ebp),%eax\nmovl %eax,32(%ebp,%ecx)\n"
    "movl 28(%ebp),%eax\nmovl %eax,28(%ebp,%ecx)\n"
    "movl 24(%ebp),%eax\nmovl %eax,24(%ebp,%ecx)\n"
    "movl 20(%ebp),%eax\nmovl %eax,20(%ebp,%ecx)\n"
    "movl 16(%ebp),%eax\nmovl %eax,16(%ebp,%ecx)\n"
    "movl 12(%ebp),%eax\nmovl %eax,12(%ebp,%ecx)\n"
    "movl 8(%ebp),%eax\nmovl %eax,8(%ebp,%ecx)\n"
    "movl 4(%ebp),%eax\nmovl %eax,4(%ebp,%ecx)\n"
    "movl 0(%ebp),%eax\nmovl %eax,0(%ebp,%ecx)\n"
    "leal (%ebp,%ecx),%esp\n.cfi_def_cfa %esp,40\n.cfi_offset %eip,-4\n"
    ".cfi_offset %edi,-40\n.cfi_offset %esi,-36\n.cfi_offset %ebp,-32\n.cfi_offset %ebx,-24\n"
    "popal\n.cfi_adjust_cfa_offset -32\n"
    ".cfi_restore %edi\n.cfi_restore %esi\n.cfi_restore %ebp\n.cfi_restore %ebx\n"
    "popfl\n.cfi_adjust_cfa_offset -4\n"
    "ret\n"
    ".cfi_endproc\n"
    ".globl yukiihook_listener_dispatch_x86_end\n.hidden yukiihook_listener_dispatch_x86_end\n"
    "yukiihook_listener_dispatch_x86_end:\n"
    ".size yukiihook_listener_dispatch_x86,.-yukiihook_listener_dispatch_x86\n"
    ".balign 256\n.Lyh_x86_listener_metadata:\n.long yukiihook_x86_unwind_lr-.\n.balign 16\n"
    ".globl yukiihook_listener_exit_x86\n.hidden yukiihook_listener_exit_x86\n"
    ".type yukiihook_listener_exit_x86,@function\n"
    "yukiihook_listener_exit_x86:\n"
    ".cfi_startproc\n.cfi_def_cfa %esp,4\nYUKIIHOOK_X86_RETURN_MEMORY_CFI 0x74,0\nendbr32\n"
    "pushfl\n.cfi_adjust_cfa_offset 4\nYUKIIHOOK_X86_RETURN_MEMORY_CFI 0x74,4\n"
    "cld\npushal\n.cfi_adjust_cfa_offset 32\nYUKIIHOOK_X86_RETURN_MEMORY_CFI 0x74,36\n"
    ".cfi_offset %edi,-40\n.cfi_offset %esi,-36\n"
    ".cfi_offset %ebp,-32\n.cfi_offset %ebx,-24\n"
    "movl %esp,%ebp\n.cfi_def_cfa_register %ebp\nYUKIIHOOK_X86_RETURN_MEMORY_CFI 0x75,36\n"
    "subl $512,%esp\nandl $-16,%esp\nfxsave (%esp)\nfninit\nmovl %esp,%esi\n"
    "call .Lyh_x86_listener_exit_pc\n.Lyh_x86_listener_exit_pc:\npopl %eax\n"
    "movl 36(%ebp),%ecx\n"
    "leal yukiihook_x86_unwind_lr-.Lyh_x86_listener_exit_pc(%eax),%eax\n"
    "movl (%eax,%ecx,4),%eax\nmovl %eax,12(%ebp)\n"
    ".cfi_escape 0x10,8,2,0x75,12\n"
    "subl $4,%esp\npushl %esi\npushl %ebp\npushl %ecx\n"
    "call yukiihook_x86_listener_leave_saved\n"
    "testl %eax,%eax\njz .Lyh_x86_listener_bad_return\nmovl "
    "%eax,36(%ebp)\n" YUKIIHOOK_X86_RESTORE_FP
    ".cfi_remember_state\n"
    ".cfi_offset %eip,-4\n" YUKIIHOOK_X86_RESTORE_CONTEXT
    "ret\n"
    ".Lyh_x86_listener_bad_return:\n"
    ".cfi_restore_state\n"
    "ud2\n"
    ".cfi_endproc\n"
    ".globl yukiihook_listener_exit_x86_end\n.hidden yukiihook_listener_exit_x86_end\n"
    "yukiihook_listener_exit_x86_end:\n"
    ".size yukiihook_listener_exit_x86,.-yukiihook_listener_exit_x86\n"
    ".org .Lyh_x86_listener_metadata+256,0xcc\n"
    ".popsection\n");

#undef YUKIIHOOK_X86_SAVE_CONTEXT
#undef YUKIIHOOK_X86_RESTORE_FP
#undef YUKIIHOOK_X86_RESTORE_CONTEXT
#endif

#if YUKIIHOOK_ENABLE_INSTRUMENT
asm(".pushsection .text.yukiihook_x86_instrument,\"ax\",@progbits\n"
    ".hidden yukiihook_x86_instrument_saved\n"
    ".hidden yukiihook_x86_dynamic_transfer_handoff\n"
    ".balign 16\n"
    ".globl yukiihook_instrument_dispatch_x86\n.hidden yukiihook_instrument_dispatch_x86\n"
    ".type yukiihook_instrument_dispatch_x86,@function\n"
    "yukiihook_instrument_dispatch_x86:\n"
    ".cfi_startproc\n.cfi_signal_frame\n.cfi_def_cfa %esp,4\n.cfi_undefined %eip\nendbr32\n"
    "pushfl\n.cfi_adjust_cfa_offset 4\ncld\npushal\n.cfi_adjust_cfa_offset 32\n"
    ".cfi_offset %edi,-40\n.cfi_offset %esi,-36\n"
    ".cfi_offset %ebp,-32\n.cfi_offset %ebx,-24\n"
    "movl %esp,%ebp\n.cfi_def_cfa_register %ebp\n"
    "subl $4,%esp\n"
    "movl 36(%ebp),%eax\nmovl 16(%eax),%eax\nmovl %eax,-4(%ebp)\n.cfi_offset %eip,-44\n"
    "subl $512,%esp\nandl $-16,%esp\nfxsave (%esp)\nfninit\nmovl %esp,%esi\n"
    "subl $4,%esp\npushl %esi\npushl %ebp\npushl 36(%ebp)\n"
    "call yukiihook_x86_instrument_saved\n"
    "testl %eax,%eax\njz .Lyh_x86_instrument_bad_target\nmovl %eax,36(%ebp)\n"
    "testl %edx,%edx\njz .Lyh_x86_instrument_no_handoff\n"
    "call .Lyh_x86_instrument_handoff_pc\n"
    ".Lyh_x86_instrument_handoff_pc:\n"
    "popl %ecx\n"
    ".globl yukiihook_instrument_epilogue_x86\n"
    ".hidden yukiihook_instrument_epilogue_x86\n"
    "yukiihook_instrument_epilogue_x86:\n"
    "lock decl yukiihook_x86_dynamic_transfer_handoff-.Lyh_x86_instrument_handoff_pc(%ecx)\n"
    ".Lyh_x86_instrument_no_handoff:\n"
    "fxrstor (%esi)\n"
    ".cfi_remember_state\n"
    "movl %ebp,%esp\n.cfi_def_cfa_register %esp\n.cfi_undefined "
    "%eip\npopal\n.cfi_adjust_cfa_offset -32\n"
    ".cfi_restore %edi\n.cfi_restore %esi\n.cfi_restore %ebp\n.cfi_restore %ebx\n"
    "popfl\n.cfi_adjust_cfa_offset -4\n"
    "ret\n"
    ".Lyh_x86_instrument_bad_target:\n.cfi_restore_state\nud2\n"
    ".cfi_endproc\n"
    ".globl yukiihook_instrument_dispatch_x86_end\n.hidden yukiihook_instrument_dispatch_x86_end\n"
    "yukiihook_instrument_dispatch_x86_end:\n"
    ".size yukiihook_instrument_dispatch_x86,.-yukiihook_instrument_dispatch_x86\n"
    ".popsection\n");
#endif
#endif

namespace yukiihook::arch::x86 {

bool emit_dispatch_entry(void* output, size_t capacity, uintptr_t executable_address, void* record,
                         void* dispatcher) noexcept {
  if (output == nullptr || capacity < kDispatchEntrySize || record == nullptr ||
      dispatcher == nullptr || executable_address > UINT32_MAX ||
      reinterpret_cast<uintptr_t>(record) > UINT32_MAX ||
      reinterpret_cast<uintptr_t>(dispatcher) > UINT32_MAX)
    return false;
  uint8_t code[kDispatchEntrySize] = {0xf3, 0x0f, 0x1e, 0xfb, 0x68, 0, 0, 0, 0, 0xe9, 0, 0, 0, 0};
  const auto record_address = static_cast<uint32_t>(reinterpret_cast<uintptr_t>(record));
  const auto displacement = static_cast<uint32_t>(reinterpret_cast<uintptr_t>(dispatcher)) -
                            static_cast<uint32_t>(executable_address + kDispatchEntrySize);
  std::memcpy(code + 5U, &record_address, sizeof(record_address));
  std::memcpy(code + 10U, &displacement, sizeof(displacement));
  std::memcpy(output, code, sizeof(code));
  return true;
}

bool return_slot_index(uintptr_t pc, uint32_t* index) noexcept {
#if defined(__linux__) && defined(__i386__)
  const auto base = reinterpret_cast<uintptr_t>(&yukiihook_x86_unwind_slots_base);
  if (index == nullptr || pc < base || pc - base >= kTotalReturnCount * kReturnStride ||
      (pc - base) % kReturnStride != kReturnEntryOffset)
    return false;
  *index = static_cast<uint32_t>((pc - base) / kReturnStride);
  return true;
#else
  (void)pc;
  (void)index;
  return false;
#endif
}

bool classify_return_slot_pc(uintptr_t pc, uint32_t* index, bool* index_pushed) noexcept {
#if defined(__linux__) && defined(__i386__)
  const auto base = reinterpret_cast<uintptr_t>(&yukiihook_x86_unwind_slots_base);
  if (index == nullptr || index_pushed == nullptr || pc < base ||
      pc - base >= kTotalReturnCount * kReturnStride) {
    return false;
  }
  const uint32_t slot = static_cast<uint32_t>((pc - base) / kReturnStride);
  const size_t offset = static_cast<size_t>((pc - base) % kReturnStride);
  if (offset == kReturnEntryOffset || offset == kReturnEntryOffset + 4U) {
    *index = slot;
    *index_pushed = false;
    return true;
  }
  // `pushl $imm` encodes as 2 bytes (6a imm8) for index < 128 and 5 bytes (68 imm32) above.
  const size_t jmp_offset = kReturnEntryOffset + 4U + (slot < 128U ? 2U : 5U);
  if (offset == jmp_offset) {
    *index = slot;
    *index_pushed = true;
    return true;
  }
  return false;
#else
  (void)pc;
  (void)index;
  (void)index_pushed;
  return false;
#endif
}

uintptr_t return_slot_address(uint32_t index) noexcept {
#if defined(__linux__) && defined(__i386__)
  if (index >= kTotalReturnCount) return 0U;
  return reinterpret_cast<uintptr_t>(&yukiihook_x86_unwind_slots_base) + index * kReturnStride +
         kReturnEntryOffset;
#else
  (void)index;
  return 0U;
#endif
}

}  // namespace yukiihook::arch::x86
