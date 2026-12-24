// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Rouyashiki <https://rouyashiki.org>

#include "internal/x64_listener.hpp"
#include "internal/x64_proxy.hpp"

#if defined(__linux__) && defined(__x86_64__)

#include <unwind.h>

#include "internal/unwind_provider.hpp"
#include "internal/x64_call.hpp"

#pragma GCC visibility push(hidden)

extern "C" {
extern yukiihook::arch::x64::CallMetadata
    yukiihook_x64_call_metadata[yukiihook::arch::x64::kCallCount];
extern const uintptr_t yukiihook_x64_call_personality;
void yukiihook_x64_unwind_landingpad() noexcept;
}

namespace {
// Phase two owns this sidecar until the landing pad snapshots Resume. It never
// changes immutable CALL metadata. The LP consumes it before releasing the slot,
// so reentrant reuse cannot change the provider kept in its local frame.
uintptr_t resume_routes[yukiihook::arch::x64::kCallCount];
}  // namespace

extern "C" __attribute__((visibility("hidden"), used)) uintptr_t
yukiihook_x64_unwind_take_resume(uint64_t index) noexcept {
  if (index >= yukiihook::arch::x64::kCallCount) return 0U;
  return __atomic_exchange_n(&resume_routes[index], uintptr_t{0U}, __ATOMIC_ACQ_REL);
}

extern "C" __attribute__((visibility("hidden"), used, noinline)) _Unwind_Reason_Code
yukiihook_x64_call_unwind_personality(int version, _Unwind_Action actions, uint64_t,
                                      _Unwind_Exception* exception,
                                      _Unwind_Context* context) noexcept {
  const bool search = (actions & _UA_SEARCH_PHASE) != 0;
  const auto fatal = search ? _URC_FATAL_PHASE1_ERROR : _URC_FATAL_PHASE2_ERROR;
  // Forced unwinding and nonlocal context migration have separate lifetime
  // gates. Reject them before inspecting a cursor or retiring any frame.
  if (version != 1 || exception == nullptr || context == nullptr ||
      (search
           ? actions != _UA_SEARCH_PHASE
           : actions != _UA_CLEANUP_PHASE && actions != (_UA_CLEANUP_PHASE | _UA_HANDLER_FRAME))) {
    return fatal;
  }
  namespace x64 = yukiihook::arch::x64;
  // Select the actual caller's provider before passing it the opaque cursor.
  // This lookup only reads already published descriptors; it never uses libdl.
  const uintptr_t origin =
      reinterpret_cast<uintptr_t>(__builtin_extract_return_addr(__builtin_return_address(0)));
  const auto* provider = yukiihook::detail::find_unwind_provider(origin);
  if (provider == nullptr) return fatal;
  const uintptr_t pc = provider->get_ip(context);
  const uintptr_t base = reinterpret_cast<uintptr_t>(&yukiihook_x64_call_slots_base);
  if (pc < base || pc - base >= x64::kCallCount * x64::kCallStride ||
      (pc - base) % x64::kCallStride != x64::kCallReturnOffset) {
    return fatal;
  }
  if (search) return _URC_CONTINUE_UNWIND;

  const size_t index = (pc - base) / x64::kCallStride;
  __atomic_store_n(&resume_routes[index], reinterpret_cast<uintptr_t>(provider->resume),
                   __ATOMIC_RELEASE);
  // LLVM identifies a handler by cursor SP: this real CALL slot and its caller
  // both expose S+8. It can therefore also set HANDLER_FRAME here. Installing
  // our cleanup LP (never claiming a search handler) works with both supported
  // providers; returning CONTINUE in that LLVM case would abort phase two.
  provider->set_gr(context, __builtin_eh_return_data_regno(0),
                   reinterpret_cast<uintptr_t>(exception));
  provider->set_gr(context, __builtin_eh_return_data_regno(1),
                   reinterpret_cast<uintptr_t>(&yukiihook_x64_call_metadata[index]));
  provider->set_ip(context, reinterpret_cast<uintptr_t>(&yukiihook_x64_unwind_landingpad));
  return _URC_INSTALL_CONTEXT;
}

extern "C" __attribute__((visibility("hidden"), used)) bool yukiihook_x64_unwind_cleanup(
    uint64_t index, uintptr_t entry_sp, uintptr_t caller_rip, uintptr_t metadata_address) noexcept {
  namespace x64 = yukiihook::arch::x64;
  if (index >= x64::kCallCount || entry_sp == 0U || (entry_sp & 7U) != 0U || caller_rip == 0U ||
      metadata_address != reinterpret_cast<uintptr_t>(&yukiihook_x64_call_metadata[index])) {
    return false;
  }
  const volatile auto& metadata = yukiihook_x64_call_metadata[index];
  if (metadata.entry_sp != entry_sp || metadata.caller_rip != caller_rip) return false;
#if YUKIIHOOK_ENABLE_LISTENER
  if (metadata.exit_dispatcher == reinterpret_cast<uintptr_t>(&yukiihook_listener_exit_x64))
    return yukiihook_listener_complete_x64(index, entry_sp, caller_rip, nullptr);
#endif
  if (metadata.exit_dispatcher != reinterpret_cast<uintptr_t>(&yukiihook_proxy_exit_x64)) {
    // Generic/custom exits are assembly continuations, never C++ callbacks.
    // Keep their lease live for the caller's explicit quiescent abandon.
    return true;
  }
  // The shared completion validates the full owner/cookie/frame/identity under
  // the owner lock. It owns the last metadata reads. Do not read metadata here
  // after it has retired the lease and allowed reentrant reuse.
  return yukiihook_proxy_complete_x64(index, entry_sp, caller_rip);
}

namespace yukiihook::detail::engine_internal {
bool x64_proxy_unwind_ready() noexcept {
  return yukiihook_x64_call_personality ==
         reinterpret_cast<uintptr_t>(&yukiihook_x64_call_unwind_personality);
}
void sanitize_x64_unwind_after_fork_child() noexcept {
  for (auto& route : resume_routes) __atomic_store_n(&route, uintptr_t{0U}, __ATOMIC_RELEASE);
}
}  // namespace yukiihook::detail::engine_internal

extern "C" __attribute__((visibility("hidden"), used))
const uintptr_t yukiihook_x64_call_personality =
    reinterpret_cast<uintptr_t>(&yukiihook_x64_call_unwind_personality);

asm(".pushsection .text.yukiihook_x64_unwind,\"ax\",@progbits\n"
    ".p2align 4\n"
    ".hidden yukiihook_x64_unwind_landingpad\n"
    ".globl yukiihook_x64_unwind_landingpad\n"
    ".type yukiihook_x64_unwind_landingpad,@function\n"
    "yukiihook_x64_unwind_landingpad:\n"
    ".cfi_startproc\n"
    // EH RAX=exception, RDX=M, actual RSP=S+8. Preserve GNU's handler CFA
    // identity M+24 independently of the actual SP used by LLVM.
    ".cfi_escape 0x0f,2,0x71,24\n"
    ".cfi_escape 0x16,7,5,0x71,8,0x06,0x23,8\n"
    ".cfi_escape 0x10,16,2,0x71,0\n"
    ".byte 0xf3,0x0f,0x1e,0xfa\n"
    "cld\n"
    "movq (%rdx),%r10\n"
    "movq %rsp,%r11\n"
    "andq $-16,%rsp\n"
    "subq $64,%rsp\n"
    "movq %rdx,0(%rsp)\n"
    // The CFA now reads only the local saved address M, not metadata fields.
    ".cfi_escape 0x0f,5,0x77,0,0x06,0x23,24\n"
    "movq %rax,8(%rsp)\n"
    "leaq -8(%r11),%rax\n"
    "movq %rax,16(%rsp)\n"
    ".cfi_escape 0x16,7,5,0x77,16,0x06,0x23,8\n"
    "movq %r10,24(%rsp)\n"
    ".cfi_escape 0x10,16,2,0x77,24\n"
    "movq %rdx,%rax\n"
    "leaq yukiihook_x64_call_metadata(%rip),%r10\n"
    "subq %r10,%rax\n"
    "shrq $6,%rax\n"
    "movq %rax,32(%rsp)\n"
    "movq %rax,%rdi\n"
    ".byte 0xf2\n"
    "call yukiihook_x64_unwind_take_resume\n"
    "testq %rax,%rax\n"
    "jz .Lyh_x64_unwind_invalid\n"
    "movq %rax,40(%rsp)\n"
    // M/C/S/exception/index/provider and CFI are local before completion. No
    // metadata or sidecar may be read after it permits immediate slot reuse.
    "movq 32(%rsp),%rdi\n"
    "movq 16(%rsp),%rsi\n"
    "movq 24(%rsp),%rdx\n"
    "movq 0(%rsp),%rcx\n"
    ".byte 0xf2\n"
    "call yukiihook_x64_unwind_cleanup\n"
    "testb %al,%al\n"
    "jz .Lyh_x64_unwind_invalid\n"
    "movq 8(%rsp),%rdi\n"
    ".byte 0xf2\n"
    "call *40(%rsp)\n"
    ".Lyh_x64_unwind_invalid:\n"
    "ud2\n"
    ".cfi_endproc\n"
    ".hidden yukiihook_x64_unwind_landingpad_end\n"
    ".globl yukiihook_x64_unwind_landingpad_end\n"
    "yukiihook_x64_unwind_landingpad_end:\n"
    ".size yukiihook_x64_unwind_landingpad,.-yukiihook_x64_unwind_landingpad\n"
    ".hidden yukiihook_x64_call_metadata\n"
    ".hidden yukiihook_x64_call_unwind_personality\n"
    ".hidden yukiihook_x64_unwind_cleanup\n"
    ".hidden yukiihook_x64_unwind_take_resume\n"
    ".popsection\n");

#pragma GCC visibility pop

#else
namespace yukiihook::detail::engine_internal {
bool x64_proxy_unwind_ready() noexcept { return false; }
}  // namespace yukiihook::detail::engine_internal
#endif
