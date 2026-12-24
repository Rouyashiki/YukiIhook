// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Rouyashiki <https://rouyashiki.org>

#include <yukiihook.h>

#if defined(__linux__) && (YUKIIHOOK_ARCH_X64 || YUKIIHOOK_ARCH_X86)
#include <errno.h>
#include <sys/wait.h>
#include <unistd.h>
#endif

#include "trace_fixture.h"

static int probe_diagnostics(void) {
  if (yukiihook_c_get_abi_version() != YUKIIHOOK_C_ABI_VERSION) return __LINE__;
  if (yukiihook_c_register_unwind_provider(NULL) != YUKIIHOOK_C_NULL_POINTER) return __LINE__;
#if YUKIIHOOK_ARCH_ARM64 || YUKIIHOOK_ARCH_ARM32 || YUKIIHOOK_ARCH_X64 || YUKIIHOOK_ARCH_X86
  if (yukiihook_c_has_feature(YUKIIHOOK_C_FEATURE_PATTERN_SCAN) != YH_EXPECT_PATTERN_SCAN ||
      yukiihook_c_has_feature(YUKIIHOOK_C_FEATURE_BACKTRACER) != YH_EXPECT_BACKTRACER)
    return __LINE__;
  _Alignas(4) const uint8_t sample[16] = {0xeb, 0x03};
  yukiihook_c_register_context context = {0};
  uintptr_t stack[2];
  init_trace_context(&context, stack, sample);
  size_t total = 99;
  const int32_t trace =
      yukiihook_c_backtrace(&context, YUKIIHOOK_C_BACKTRACE_FAST_FP, NULL, 0, &total);
  if (YH_EXPECT_BACKTRACER) {
    if (trace != YUKIIHOOK_C_SUCCESS || total != 2) return __LINE__;
    yukiihook_c_backtrace_frame frames[2] = {0};
    total = 0;
    if (yukiihook_c_backtrace(&context, YUKIIHOOK_C_BACKTRACE_FAST_FP, frames, 2, &total) !=
            YUKIIHOOK_C_SUCCESS ||
        total != 2 || frames[0].struct_size != sizeof(frames[0]) || frames[0].pc != sample ||
        frames[0].sp != (uintptr_t)stack || frames[1].struct_size != sizeof(frames[1]) ||
        frames[1].pc != sample + 4 || frames[1].sp != (uintptr_t)(stack + 2))
      return __LINE__;
  } else if (trace != YUKIIHOOK_C_FEATURE_DISABLED || total != 0) {
    return __LINE__;
  }
#endif
#if YUKIIHOOK_ARCH_X64 || YUKIIHOOK_ARCH_X86
  // Read only local data. The instruction and its target both fit in this array.
  yukiihook_c_insn_target_info info = {0};
  info.struct_size = sizeof(info);
  const int32_t rc = yukiihook_c_decode_insn_target(sample, YUKIIHOOK_C_DECODE_SINGLE_INSN, &info);
  if (!YH_EXPECT_PATTERN_SCAN) {
    if (rc != YUKIIHOOK_C_FEATURE_DISABLED) return __LINE__;
  } else {
    if (rc != YUKIIHOOK_C_SUCCESS || info.insn_size != 2U || info.target_address != sample + 5 ||
        info.ref_kind != YUKIIHOOK_C_INSN_REF_BRANCH ||
        info.arch != (YUKIIHOOK_ARCH_X64 ? YUKIIHOOK_C_ARCH_X64 : YUKIIHOOK_C_ARCH_X86))
      return __LINE__;
  }
#endif
  return 0;
}

#if defined(__linux__) && (YUKIIHOOK_ARCH_X64 || YUKIIHOOK_ARCH_X86)
static int check_fork_status(pid_t pid, uint32_t generation, uint32_t phase, uint32_t reason) {
  yukiihook_c_fork_status status = {.struct_size = sizeof(status)};
  return yukiihook_c_get_fork_status(&status) == YUKIIHOOK_C_SUCCESS &&
         status.mode == YUKIIHOOK_C_FORK_NONE && status.pid == (uint32_t)pid &&
         status.generation == generation && status.phase == phase && status.reason == reason;
}

static int probe_child(pid_t parent, uint32_t generation) {
  const pid_t child = getpid();
  // The inherited state belongs to the parent until the child acknowledges the fork.
  if (child == parent || !check_fork_status(child, generation, YUKIIHOOK_C_FORK_REJECTED,
                                            YUKIIHOOK_C_FORK_REASON_PROTOCOL))
    return __LINE__;
  if (yukiihook_c_after_fork_child() != YUKIIHOOK_C_SUCCESS ||
      yukiihook_c_after_fork_child() != YUKIIHOOK_C_INVALID_ARGUMENT ||
      !check_fork_status(child, generation + 1U, YUKIIHOOK_C_FORK_READY,
                         YUKIIHOOK_C_FORK_REASON_NONE))
    return __LINE__;
  return probe_diagnostics();
}

static int probe_fork(void) {
  const pid_t parent = getpid();
  yukiihook_c_fork_status before = {.struct_size = sizeof(before)};
  if (!yukiihook_c_has_feature(YUKIIHOOK_C_FEATURE_FORK_SAFETY) ||
      yukiihook_c_get_fork_status(&before) != YUKIIHOOK_C_SUCCESS ||
      before.mode != YUKIIHOOK_C_FORK_NONE || before.pid != (uint32_t)parent ||
      before.phase != YUKIIHOOK_C_FORK_READY || before.reason != YUKIIHOOK_C_FORK_REASON_NONE)
    return __LINE__;
  // A failed fork still needs the parent completion and must allow another attempt.
  if (yukiihook_c_prepare_fork() != YUKIIHOOK_C_SUCCESS ||
      yukiihook_c_after_fork_parent() != YUKIIHOOK_C_SUCCESS ||
      !check_fork_status(parent, before.generation, YUKIIHOOK_C_FORK_READY,
                         YUKIIHOOK_C_FORK_REASON_NONE))
    return __LINE__;
  if (yukiihook_c_prepare_fork() != YUKIIHOOK_C_SUCCESS) return __LINE__;
  if (!check_fork_status(parent, before.generation, YUKIIHOOK_C_FORK_DRAINING,
                         YUKIIHOOK_C_FORK_REASON_NONE)) {
    (void)yukiihook_c_after_fork_parent();
    return __LINE__;
  }
  const pid_t child = fork();
  if (child == 0) {
    const int failure = probe_child(parent, before.generation);
    // waitpid preserves only the low eight bits. Never truncate a failure to zero.
    _exit(failure > UINT8_MAX ? UINT8_MAX : failure);
  }
  const int32_t resumed = yukiihook_c_after_fork_parent();
  if (child < 0) return __LINE__;
  int status = 0;
  pid_t waited;
  do {
    waited = waitpid(child, &status, 0);
  } while (waited < 0 && errno == EINTR);
  if (waited != child || !WIFEXITED(status)) return __LINE__;
  if (WEXITSTATUS(status) != 0) return WEXITSTATUS(status);
  if (resumed != YUKIIHOOK_C_SUCCESS ||
      yukiihook_c_after_fork_parent() != YUKIIHOOK_C_INVALID_ARGUMENT ||
      !check_fork_status(parent, before.generation, YUKIIHOOK_C_FORK_READY,
                         YUKIIHOOK_C_FORK_REASON_NONE))
    return __LINE__;
  return probe_diagnostics();
}
#endif

int probe_abi(void) {
  const int result = probe_diagnostics();
#if defined(__linux__) && (YUKIIHOOK_ARCH_X64 || YUKIIHOOK_ARCH_X86)
  if (result == 0) return probe_fork();
#endif
  return result;
}
