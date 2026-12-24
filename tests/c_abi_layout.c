// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Rouyashiki <https://rouyashiki.org>

#include <unwind.h>

#include "yukiihook.h"

#if YUKIIHOOK_ARCH_ARM64 + YUKIIHOOK_ARCH_ARM32 + YUKIIHOOK_ARCH_X64 + YUKIIHOOK_ARCH_X86 > 1
#error "conflicting target architectures"
#endif
#if defined(__aarch64__) || defined(_M_ARM64)
_Static_assert(YUKIIHOOK_ARCH_ARM64, "AArch64 target detection");
#elif defined(__arm__) || defined(_M_ARM)
_Static_assert(YUKIIHOOK_ARCH_ARM32, "ARM32 target detection");
#elif (defined(__x86_64__) || defined(_M_X64)) && !defined(__ILP32__)
_Static_assert(YUKIIHOOK_ARCH_X64, "x86_64 target detection");
#elif defined(__i386__) || defined(_M_IX86)
_Static_assert(YUKIIHOOK_ARCH_X86, "i386 target detection");
#else
_Static_assert(!YUKIIHOOK_ARCH_SUPPORTED, "unsupported ABI must disable native engine");
#endif

// C11 ABI v1 enum and struct layout contracts.
_Static_assert(YUKIIHOOK_C_ABI_VERSION == 1U && YUKIIHOOK_C_IMAGE_PROVIDER_VERSION == 1U &&
                   YUKIIHOOK_ANDROID_NATIVE_LINKER_MIN_API == 31U && YUKIIHOOK_C_SUCCESS == 0 &&
                   YUKIIHOOK_C_UNSUPPORTED_PLATFORM == 24 &&
                   YUKIIHOOK_C_UNHOOK_WAIT_CALLBACKS == (1U << 8) &&
                   YUKIIHOOK_C_UNWIND_PROVIDER_VERSION == 1U,
               "ABI v1 version and flag constants mismatch");

#define YH_ABI_VAL(name, expected) (YUKIIHOOK_C_##name == (expected))
_Static_assert(YH_ABI_VAL(ARCH_UNKNOWN, 0) && YH_ABI_VAL(ARCH_ARM64, 1) &&
                   YH_ABI_VAL(ARCH_ARM32, 2) && YH_ABI_VAL(ARCH_X64, 3) &&
                   YH_ABI_VAL(ARCH_X86, 4) && YH_ABI_VAL(X86_FPU_RET_NONE, 0) &&
                   YH_ABI_VAL(X86_FPU_RET_F32, 1) && YH_ABI_VAL(X86_FPU_RET_F64, 2) &&
                   YH_ABI_VAL(BACKTRACE_FAST_FP, 1U) && YH_ABI_VAL(BACKTRACE_ACCURATE, 2U) &&
                   YH_ABI_VAL(BACKTRACE_SKIP_INTERNAL, 4U) && YH_ABI_VAL(BACKTRACE_DEFAULT, 6U) &&
                   YH_ABI_VAL(BT_FRAME_SHADOW_RESTORED, 1U) &&
                   YH_ABI_VAL(BT_FRAME_TRAMPOLINE_MAPPED, 2U),
               "ARCH/FPU/backtrace ABI v1 values");
_Static_assert(
    YH_ABI_VAL(FEATURE_USERSPACE_BACKEND, 1) && YH_ABI_VAL(FEATURE_KERNEL_BACKEND_INTERFACE, 2) &&
        YH_ABI_VAL(FEATURE_HOOK_CHAIN, 3) && YH_ABI_VAL(FEATURE_THUNK_FOLLOWING, 4) &&
        YH_ABI_VAL(FEATURE_COW_PAGE_DISCARD, 5) && YH_ABI_VAL(FEATURE_ARM64_ENGINE, 6) &&
        YH_ABI_VAL(FEATURE_ARM32_ENGINE, 7) && YH_ABI_VAL(FEATURE_EH_FRAME_BOUNDS, 8) &&
        YH_ABI_VAL(FEATURE_DIAGNOSTICS, 9) && YH_ABI_VAL(FEATURE_RECLAIM_POLICY, 10) &&
        YH_ABI_VAL(FEATURE_BACKEND_CAPABILITIES, 11) &&
        YH_ABI_VAL(FEATURE_SAFE_RECLAIM_PROXY, 12) && YH_ABI_VAL(FEATURE_GCS_DETECTION, 13) &&
        YH_ABI_VAL(FEATURE_CHAIN_SAFE_RECLAIM, 14) && YH_ABI_VAL(FEATURE_INSTRUMENT, 15) &&
        YH_ABI_VAL(FEATURE_SYMBOL_HOOK, 16) && YH_ABI_VAL(FEATURE_SELF_CONTAINED_RUNTIME, 17) &&
        YH_ABI_VAL(FEATURE_SIGNAL_GUARD, 18) && YH_ABI_VAL(FEATURE_GNU_DEBUGDATA, 19) &&
        YH_ABI_VAL(FEATURE_APK_DIRECT_ELF, 20) && YH_ABI_VAL(FEATURE_IFUNC_RESOLUTION, 21) &&
        YH_ABI_VAL(FEATURE_IMAGE_PROVIDER, 22) && YH_ABI_VAL(FEATURE_OWNED_MAPPINGS, 23) &&
        YH_ABI_VAL(FEATURE_INVOCATION_LISTENER, 24) && YH_ABI_VAL(FEATURE_CLOSURE_HOOK, 25) &&
        YH_ABI_VAL(FEATURE_TRANSACTIONS, 26) && YH_ABI_VAL(FEATURE_FLIGHT_RECORDER, 27) &&
        YH_ABI_VAL(FEATURE_SYMBOL_RESOLVER, 28) && YH_ABI_VAL(FEATURE_POOL_POLICY, 29) &&
        YH_ABI_VAL(FEATURE_TRAP_HOOK, 30) && YH_ABI_VAL(FEATURE_WHOLE_FUNC_RELOC, 31) &&
        YH_ABI_VAL(FEATURE_XOM_SUPPORT, 32) && YH_ABI_VAL(FEATURE_PAC_CANONICALIZE, 33) &&
        YH_ABI_VAL(FEATURE_SLOT_INTERCEPTOR, 34) && YH_ABI_VAL(FEATURE_PATTERN_SCAN, 35) &&
        YH_ABI_VAL(FEATURE_SYMBOL_EXTENDED, 36) && YH_ABI_VAL(FEATURE_SYSTEM_PRE_UNMAP, 37) &&
        YH_ABI_VAL(FEATURE_SYMBOL_INTROSPECTION, 38) &&
        YH_ABI_VAL(FEATURE_NONLEAF_WHOLE_FUNC, 39) && YH_ABI_VAL(FEATURE_BACKTRACER, 40) &&
        YH_ABI_VAL(FEATURE_ELF_SYMTAB_CACHE, 41) && YH_ABI_VAL(FEATURE_CLONE_SUFFIX_RESOLVE, 42) &&
        YH_ABI_VAL(FEATURE_CALLER_LR_THUNK_TRANSLATION, 43) &&
        YH_ABI_VAL(FEATURE_SVE_PRESERVATION, 44) && YH_ABI_VAL(FEATURE_CROSS_DSO_ELF_GAPS, 45) &&
        YH_ABI_VAL(FEATURE_DEAD_INIT_CAVES, 46) && YH_ABI_VAL(FEATURE_QUIESCE_PC_MIGRATION, 47) &&
        YH_ABI_VAL(FEATURE_GCS_FULL_SUPPORT, 48) && YH_ABI_VAL(FEATURE_PAUTH_LR, 49) &&
        YH_ABI_VAL(FEATURE_LISTENER_SHORT_CIRCUIT, 50) && YH_ABI_VAL(FEATURE_ARM32_DEFLECTOR, 51) &&
        YH_ABI_VAL(FEATURE_FORK_SAFETY, 52) && YH_ABI_VAL(FEATURE_FOREIGN_STUB_COEXIST, 53) &&
        YH_ABI_VAL(FEATURE_LINKER_API_BASELINE, 54) && YH_ABI_VAL(FEATURE_IDLE_STORAGE, 55) &&
        YH_ABI_VAL(FEATURE_X64_ENGINE, 56) && YH_ABI_VAL(FEATURE_X86_ENGINE, 57) &&
        YH_ABI_VAL(FEATURE_CET_IBT_SUPPORT, 58) && YH_ABI_VAL(FEATURE_CET_SHSTK_SUPPORT, 59) &&
        YH_ABI_VAL(FEATURE_AVX_PRESERVATION, 60),
    "FEATURE ABI v1 values");
_Static_assert(YH_ABI_VAL(PATH_NONE, 0) && YH_ABI_VAL(PATH_A64_NEAR, 1) &&
                   YH_ABI_VAL(PATH_A64_NEAR_ISLAND, 2) && YH_ABI_VAL(PATH_A64_FAR_ISLAND, 3) &&
                   YH_ABI_VAL(PATH_A64_FAR_ABS, 4) && YH_ABI_VAL(PATH_A32_NEAR, 5) &&
                   YH_ABI_VAL(PATH_A32_FAR_ISLAND, 6) && YH_ABI_VAL(PATH_A32_FAR_ABS, 7) &&
                   YH_ABI_VAL(PATH_A64_ADRP_12, 8) && YH_ABI_VAL(PATH_A64_ELF_GAP, 9) &&
                   YH_ABI_VAL(PATH_A32_ELF_GAP, 10) && YH_ABI_VAL(PATH_A64_WHOLE_FUNC, 11) &&
                   YH_ABI_VAL(PATH_A32_WHOLE_FUNC, 12) && YH_ABI_VAL(PATH_A64_TRAP, 13) &&
                   YH_ABI_VAL(PATH_A32_TRAP, 14) && YH_ABI_VAL(PATH_A32_DEFLECTOR, 15) &&
                   YH_ABI_VAL(PATH_X64_NEAR, 16) && YH_ABI_VAL(PATH_X64_NEAR_ISLAND, 17) &&
                   YH_ABI_VAL(PATH_X64_ELF_GAP, 18) && YH_ABI_VAL(PATH_X64_FAR_ABS, 19) &&
                   YH_ABI_VAL(PATH_X64_WHOLE_FUNC, 20) && YH_ABI_VAL(PATH_X64_TRAP, 21) &&
                   YH_ABI_VAL(PATH_X86_NEAR, 22) && YH_ABI_VAL(PATH_X86_WHOLE_FUNC, 23) &&
                   YH_ABI_VAL(PATH_X86_TRAP, 24),
               "PATH ABI v1 values");
#undef YH_ABI_VAL

#define YH_ABI_OFF(type, field, off) (offsetof(yukiihook_c_##type, field) == (off))
#define YH_ABI_UF(ctx, m, off, bits)                    \
  (offsetof(yukiihook_c_##ctx##_context, m) == (off) && \
   _Generic(&((yukiihook_c_##ctx##_context*)0)->m, uint##bits##_t*: 1, default: 0))
#define YH_ABI_CTX(m)                                           \
  (offsetof(yukiihook_c_register_context, regs.m) == 16U &&     \
   _Alignof(yukiihook_c_##m##_context) == _Alignof(uint64_t) && \
   _Generic(&((yukiihook_c_register_context*)0)->regs.m,        \
       yukiihook_c_##m##_context*: 1,                           \
       default: 0))
#define YH_ABI_SZ(type, size) (sizeof(yukiihook_c_##type) == (size))

_Static_assert(YH_ABI_OFF(backtrace_frame, struct_size, 0U) &&
                   YH_ABI_OFF(backtrace_frame, flags, 4U) && YH_ABI_OFF(backtrace_frame, pc, 8U) &&
                   YH_ABI_OFF(backtrace_frame, sp, 8U + sizeof(void*)) &&
                   YH_ABI_SZ(reclaim_policy, 16U) &&
                   YH_ABI_OFF(reclaim_policy, grace_period_ns, 8U) && YH_ABI_SZ(pool_policy, 48U) &&
                   YH_ABI_SZ(fork_status, 24U) && YH_ABI_SZ(linker_monitor_info, 24U),
               "common ABI v1 frame/policy/fork/monitor layout");
_Static_assert(
    YH_ABI_SZ(arm64_context, 784U) && YH_ABI_OFF(arm64_context, x, 0U) &&
        YH_ABI_OFF(arm64_context, fp, 232U) && YH_ABI_OFF(arm64_context, lr, 240U) &&
        YH_ABI_OFF(arm64_context, sp, 248U) && YH_ABI_OFF(arm64_context, pc, 256U) &&
        YH_ABI_OFF(arm64_context, nzcv, 264U) && YH_ABI_OFF(arm64_context, q, 272U) &&
        _Generic(&((yukiihook_c_arm64_context*)0)->x, uint64_t (*)[29]: 1, default: 0) &&
        _Generic(&((yukiihook_c_arm64_context*)0)->q, uint8_t (*)[32][16]: 1, default: 0) &&
        YH_ABI_SZ(arm32_context, 328U) && YH_ABI_OFF(arm32_context, r, 0U) &&
        YH_ABI_OFF(arm32_context, sp, 52U) && YH_ABI_OFF(arm32_context, lr, 56U) &&
        YH_ABI_OFF(arm32_context, pc, 60U) && YH_ABI_OFF(arm32_context, cpsr, 64U) &&
        YH_ABI_OFF(arm32_context, has_d16_d31, 68U) && YH_ABI_OFF(arm32_context, d, 72U) &&
        _Generic(&((yukiihook_c_arm32_context*)0)->r, uint32_t (*)[13]: 1, default: 0) &&
        _Generic(&((yukiihook_c_arm32_context*)0)->d, uint64_t (*)[32]: 1, default: 0),
    "arm64/arm32_context layout");
_Static_assert(YH_ABI_SZ(x64_context, 424U) && YH_ABI_UF(x64, rax, 0U, 64) &&
                   YH_ABI_UF(x64, rcx, 8U, 64) && YH_ABI_UF(x64, rdx, 16U, 64) &&
                   YH_ABI_UF(x64, rbx, 24U, 64) && YH_ABI_UF(x64, rsp, 32U, 64) &&
                   YH_ABI_UF(x64, rbp, 40U, 64) && YH_ABI_UF(x64, rsi, 48U, 64) &&
                   YH_ABI_UF(x64, rdi, 56U, 64) && YH_ABI_UF(x64, r8, 64U, 64) &&
                   YH_ABI_UF(x64, r9, 72U, 64) && YH_ABI_UF(x64, r10, 80U, 64) &&
                   YH_ABI_UF(x64, r11, 88U, 64) && YH_ABI_UF(x64, r12, 96U, 64) &&
                   YH_ABI_UF(x64, r13, 104U, 64) && YH_ABI_UF(x64, r14, 112U, 64) &&
                   YH_ABI_UF(x64, r15, 120U, 64) && YH_ABI_UF(x64, rip, 128U, 64) &&
                   YH_ABI_UF(x64, rflags, 136U, 64) && YH_ABI_UF(x64, mxcsr, 144U, 32) &&
                   YH_ABI_UF(x64, fpu_cw, 148U, 16) && YH_ABI_UF(x64, reserved, 150U, 16) &&
                   YH_ABI_OFF(x64_context, st0, 152U) && YH_ABI_OFF(x64_context, xmm, 168U) &&
                   _Generic(&((yukiihook_c_x64_context*)0)->st0, uint8_t (*)[16]: 1, default: 0) &&
                   _Generic(&((yukiihook_c_x64_context*)0)->xmm,
                       uint8_t (*)[16][16]: 1,
                       default: 0),
               "x64_context layout");
_Static_assert(YH_ABI_SZ(x86_context, 200U) && YH_ABI_UF(x86, eax, 0U, 32) &&
                   YH_ABI_UF(x86, ecx, 4U, 32) && YH_ABI_UF(x86, edx, 8U, 32) &&
                   YH_ABI_UF(x86, ebx, 12U, 32) && YH_ABI_UF(x86, esp, 16U, 32) &&
                   YH_ABI_UF(x86, ebp, 20U, 32) && YH_ABI_UF(x86, esi, 24U, 32) &&
                   YH_ABI_UF(x86, edi, 28U, 32) && YH_ABI_UF(x86, eip, 32U, 32) &&
                   YH_ABI_UF(x86, eflags, 36U, 32) && YH_ABI_UF(x86, mxcsr, 40U, 32) &&
                   YH_ABI_UF(x86, fpu_cw, 44U, 16) && YH_ABI_UF(x86, fpu_ret_mode, 46U, 16) &&
                   YH_ABI_UF(x86, reserved, 48U, 64) && YH_ABI_OFF(x86_context, st0, 56U) &&
                   YH_ABI_OFF(x86_context, xmm, 72U) &&
                   _Generic(&((yukiihook_c_x86_context*)0)->st0, uint8_t (*)[16]: 1, default: 0) &&
                   _Generic(&((yukiihook_c_x86_context*)0)->xmm, uint8_t (*)[8][16]: 1, default: 0),
               "x86_context layout");
_Static_assert(YH_ABI_SZ(register_context, 800U) &&
                   _Alignof(yukiihook_c_register_context) == _Alignof(uint64_t) &&
                   YH_ABI_UF(register, struct_size, 0U, 32) && YH_ABI_UF(register, arch, 4U, 32) &&
                   YH_ABI_UF(register, address, 8U, 64) &&
                   YH_ABI_OFF(register_context, regs, 16U) && YH_ABI_CTX(arm64) &&
                   YH_ABI_CTX(arm32) && YH_ABI_CTX(x64) && YH_ABI_CTX(x86),
               "register_context layout");

#if UINTPTR_MAX == UINT64_MAX
_Static_assert(YH_ABI_SZ(paused_peer_frame, 40U) && YH_ABI_OFF(paused_peer_frame, pc, 8U) &&
                   YH_ABI_OFF(paused_peer_frame, arch_flags, 32U) &&
                   YH_ABI_SZ(patch_backend, 56U) && YH_ABI_OFF(patch_backend, capabilities, 32U) &&
                   YH_ABI_OFF(patch_backend, pause_blocked_peers, 40U) &&
                   YH_ABI_OFF(patch_backend, resume_blocked_peers, 48U) &&
                   YH_ABI_SZ(install_diagnostics, 56U) && YH_ABI_SZ(install_options, 48U) &&
                   YH_ABI_OFF(install_options, diagnostics, 40U) && YH_ABI_SZ(hook_status, 32U) &&
                   YH_ABI_SZ(symbol_hook_options, 48U) && YH_ABI_SZ(symbol_hook_status, 32U) &&
                   YH_ABI_SZ(owned_mapping, 40U) && YH_ABI_SZ(image_view, 72U) &&
                   YH_ABI_SZ(image_provider, 56U) && YH_ABI_SZ(symbol_info, 304U) &&
                   YH_ABI_SZ(invocation_context, 112U) && YH_ABI_SZ(invocation_listener, 40U) &&
                   YH_ABI_SZ(flight_record, 200U) && YH_ABI_SZ(address_info, 584U) &&
                   YH_ABI_SZ(insn_target_info, 24U) && YH_ABI_SZ(backtrace_frame, 24U) &&
                   YH_ABI_SZ(fork_callbacks, 32U) && YH_ABI_SZ(fork_config, 40U) &&
                   YH_ABI_SZ(stub_info, 32U) && YH_ABI_SZ(unwind_provider, 40U) &&
                   YH_ABI_OFF(unwind_provider, struct_size, 0U) &&
                   YH_ABI_OFF(unwind_provider, version, 4U) &&
                   YH_ABI_OFF(unwind_provider, get_ip, 8U) &&
                   YH_ABI_OFF(unwind_provider, set_gr, 16U) &&
                   YH_ABI_OFF(unwind_provider, set_ip, 24U) &&
                   YH_ABI_OFF(unwind_provider, resume, 32U),
               "64b ABI v1 struct sizes and unwind_provider layout");
#elif UINTPTR_MAX == UINT32_MAX && (defined(__ARM_EABI__) || YUKIIHOOK_ARCH_X86)
_Static_assert(YH_ABI_OFF(paused_peer_frame, pc, 8U) && YH_ABI_OFF(paused_peer_frame, sp, 12U) &&
                   YH_ABI_OFF(paused_peer_frame, lr, 16U) && YH_ABI_SZ(patch_backend, 36U) &&
                   YH_ABI_OFF(patch_backend, capabilities, 20U) &&
                   YH_ABI_OFF(patch_backend, pause_blocked_peers, 28U) &&
                   YH_ABI_OFF(patch_backend, resume_blocked_peers, 32U) &&
                   YH_ABI_SZ(install_diagnostics, 40U) && YH_ABI_SZ(install_options, 28U) &&
                   YH_ABI_OFF(install_options, diagnostics, 24U) && YH_ABI_SZ(hook_status, 24U) &&
                   YH_ABI_SZ(symbol_hook_options, 32U) && YH_ABI_SZ(symbol_hook_status, 24U) &&
                   YH_ABI_SZ(owned_mapping, 32U) && YH_ABI_SZ(image_view, 48U) &&
                   YH_ABI_SZ(image_provider, 32U) && YH_ABI_SZ(invocation_context, 96U) &&
                   YH_ABI_SZ(invocation_listener, 28U) && YH_ABI_SZ(insn_target_info, 20U) &&
                   YH_ABI_SZ(backtrace_frame, 16U) && YH_ABI_SZ(fork_callbacks, 16U) &&
                   YH_ABI_SZ(fork_config, 28U) && YH_ABI_SZ(stub_info, 28U) &&
                   YH_ABI_SZ(unwind_provider, 24U) &&
                   YH_ABI_OFF(unwind_provider, struct_size, 0U) &&
                   YH_ABI_OFF(unwind_provider, version, 4U) &&
                   YH_ABI_OFF(unwind_provider, get_ip, 8U) &&
                   YH_ABI_OFF(unwind_provider, set_gr, 12U) &&
                   YH_ABI_OFF(unwind_provider, set_ip, 16U) &&
                   YH_ABI_OFF(unwind_provider, resume, 20U),
               "32b ABI v1 struct sizes and unwind_provider layout");
#if YUKIIHOOK_ARCH_X86
_Static_assert(YH_ABI_SZ(paused_peer_frame, 28U) &&
                   YH_ABI_OFF(paused_peer_frame, arch_flags, 20U) && YH_ABI_SZ(symbol_info, 292U) &&
                   YH_ABI_OFF(symbol_info, instance_token, 20U) && YH_ABI_SZ(address_info, 560U) &&
                   YH_ABI_OFF(address_info, instance_token, 20U) && YH_ABI_SZ(flight_record, 188U),
               "i386 paused_peer_frame/symbol/address/flight_record layout");
#else
_Static_assert(YH_ABI_SZ(paused_peer_frame, 32U) &&
                   YH_ABI_OFF(paused_peer_frame, arch_flags, 24U) && YH_ABI_SZ(symbol_info, 296U) &&
                   YH_ABI_SZ(address_info, 568U) && YH_ABI_SZ(flight_record, 192U),
               "ARM EABI paused_peer_frame/symbol/address/flight_record sizes");
#endif
#endif

#undef YH_ABI_OFF
#undef YH_ABI_UF
#undef YH_ABI_CTX
#undef YH_ABI_SZ

// Verify include-order compatibility between <yukiihook.h> and <unwind.h> across ABIs,
// including ARM32 EHABI where _Unwind_Exception aliases struct _Unwind_Control_Block.
_Static_assert(_Generic(&_Unwind_Resume, void (*)(yukiihook_c_unwind_exception*): 1, default: 0),
               "_Unwind_Resume parameter must match yukiihook_c_unwind_exception*");

#if YUKIIHOOK_ARCH_X64 || YUKIIHOOK_ARCH_X86
#if defined(__GNUC__) || defined(__clang__)
__attribute__((unused))
#endif
static inline yukiihook_c_unwind_provider yh_c_unwind_provider_abi_compat_check(void) {
  yukiihook_c_unwind_provider provider = {sizeof(yukiihook_c_unwind_provider),
                                          YUKIIHOOK_C_UNWIND_PROVIDER_VERSION,
                                          &_Unwind_GetIP,
                                          &_Unwind_SetGR,
                                          &_Unwind_SetIP,
                                          &_Unwind_Resume};
  return provider;
}
#endif
