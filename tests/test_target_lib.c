// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Rouyashiki <https://rouyashiki.org>

#include <stdint.h>

#define TEST_EXPORT __attribute__((visibility("default"), noinline))

__attribute__((visibility("default"))) uint32_t yukiihook_test_exported_data = 73U;
#if defined(__ELF__)
__asm__(
    ".pushsection .yh_metadata,\"\",%progbits\n"
    ".byte 0,0\n"
    ".global yukiihook_test_file_metadata\n"
    ".type yukiihook_test_file_metadata,%object\n"
    "yukiihook_test_file_metadata: .byte 1\n"
    ".size yukiihook_test_file_metadata,1\n"
    ".popsection\n");
#endif

TEST_EXPORT int yukiihook_test_file_backed_add(int a, int b) {
  volatile int x = a;
  volatile int y = b;
  return x + y;
}

// Take the address in this -Bsymbolic DSO so a non-PIE test executable cannot supply its PLT.
TEST_EXPORT uintptr_t yukiihook_test_file_backed_add_address(void) {
  return (uintptr_t)yukiihook_test_file_backed_add;
}

TEST_EXPORT int yukiihook_test_concurrent_fn(int x) {
  volatile int acc = x + 1;
  return acc;
}

// Tango requires hook targets to live outside the instruction synchronizer's executable mapping.
TEST_EXPORT int yukiihook_test_fork_target(int x) {
  volatile int v = x * 3 + 7;
  return v;
}

TEST_EXPORT int yukiihook_test_fork_chain(int x) {
  volatile int v = x + 11;
  return v;
}

TEST_EXPORT int yukiihook_test_fork_isolation(int x) {
  volatile int v = x * 5 + 3;
  return v;
}

static __attribute__((noinline)) int hidden_stripped_fn(int x) {
  volatile int acc = x + 31;
  acc += 2;
  return acc;
}

static void (*g_dlopen_ctor_cb)(void) = 0;
static void (*g_dlopen_dtor_cb)(int, uintptr_t) = 0;

TEST_EXPORT void yukiihook_test_set_dlopen_ctor_cb(void (*cb)(void)) { g_dlopen_ctor_cb = cb; }

TEST_EXPORT void yukiihook_test_run_dlopen_ctor_cb(void) {
  if (g_dlopen_ctor_cb != 0) g_dlopen_ctor_cb();
}

TEST_EXPORT void yukiihook_test_set_dlopen_dtor_cb(void (*cb)(int, uintptr_t)) {
  g_dlopen_dtor_cb = cb;
}

TEST_EXPORT int yukiihook_test_has_dlopen_dtor_cb(void) { return g_dlopen_dtor_cb != 0 ? 1 : 0; }

TEST_EXPORT void yukiihook_test_run_dlopen_dtor_cb(int add_res, uintptr_t strlen_res) {
  if (g_dlopen_dtor_cb != 0) g_dlopen_dtor_cb(add_res, strlen_res);
}

TEST_EXPORT void* yukiihook_test_get_hidden_fn(void) {
  return (void*)(uintptr_t)hidden_stripped_fn;
}

TEST_EXPORT int yukiihook_test_recursive_sum(int n) {
  volatile int cur = n;
  if (cur <= 0) return 0;
  volatile int sub = yukiihook_test_recursive_sum(cur - 1);
  return cur + sub;
}

#define DEFINE_BATCH_FN(idx)                                   \
  static __attribute__((noinline)) int batch_fn_##idx(int x) { \
    volatile int v = x + ((idx) + 1);                          \
    return v * 2;                                              \
  }

DEFINE_BATCH_FN(0)
DEFINE_BATCH_FN(1)
DEFINE_BATCH_FN(2)
DEFINE_BATCH_FN(3)
DEFINE_BATCH_FN(4)
DEFINE_BATCH_FN(5)
DEFINE_BATCH_FN(6)
DEFINE_BATCH_FN(7)

TEST_EXPORT void* yukiihook_test_get_batch_fn(unsigned idx) {
  static int (*const kTable[8])(int) = {batch_fn_0, batch_fn_1, batch_fn_2, batch_fn_3,
                                        batch_fn_4, batch_fn_5, batch_fn_6, batch_fn_7};
  if (idx >= 8U) return 0;
  return (void*)(uintptr_t)kTable[idx];
}

#if defined(__linux__) && \
    (defined(__aarch64__) || defined(__arm__) || defined(__x86_64__) || defined(__i386__))
static __attribute__((noinline)) int ifunc_impl_fn(int x) {
  volatile int v = x * 4 + 9;
  return v;
}

#if defined(__aarch64__)
typedef int (*ifunc_target_t)(int);
static __attribute__((used)) ifunc_target_t resolve_yukiihook_test_ifunc_op(uint64_t hwcap,
                                                                            const void* arg) {
  (void)hwcap;
  (void)arg;
  return ifunc_impl_fn;
}
#elif defined(__arm__)
typedef int (*ifunc_target_t)(int);
static __attribute__((used)) ifunc_target_t resolve_yukiihook_test_ifunc_op(unsigned long hwcap) {
  (void)hwcap;
  return ifunc_impl_fn;
}
#else
typedef int (*ifunc_target_t)(int);
static __attribute__((used)) ifunc_target_t resolve_yukiihook_test_ifunc_op(void) {
  return ifunc_impl_fn;
}
#endif

__attribute__((visibility("default"),
               ifunc("resolve_yukiihook_test_ifunc_op"))) int yukiihook_test_ifunc_op(int x);
#endif

#if defined(__aarch64__)

TEST_EXPORT int yukiihook_test_a64_thunk_dst(int x) {
  volatile int acc = x * 3;
  return acc + 7;
}

__asm__(
    ".text\n"
    ".balign 16\n"
    ".global yukiihook_test_a64_thunk\n"
    ".type yukiihook_test_a64_thunk, %function\n"
    "yukiihook_test_a64_thunk:\n"
    "  hint #34\n"  // bti c
    "  b yukiihook_test_a64_thunk_dst\n"
    ".size yukiihook_test_a64_thunk, .-yukiihook_test_a64_thunk\n"
    "\n"
    ".balign 16\n"
    ".global yukiihook_test_a64_pcrel_fn\n"
    ".type yukiihook_test_a64_pcrel_fn, %function\n"
    "yukiihook_test_a64_pcrel_fn:\n"
    "  hint #34\n"  // bti c
    "  ldr w1, .La64_lit\n"
    "  cbz w0, .La64_zero\n"
    "  add w0, w0, w1\n"
    "  ret\n"
    ".La64_zero:\n"
    "  mov w0, w1\n"
    "  ret\n"
    ".balign 8\n"
    ".La64_lit:\n"
    "  .word 42\n"
    "  .word 0\n"
    ".size yukiihook_test_a64_pcrel_fn, .-yukiihook_test_a64_pcrel_fn\n"
    "\n"
    ".balign 16\n"
    ".global yukiihook_test_a64_instr_fn\n"
    ".type yukiihook_test_a64_instr_fn, %function\n"
    "yukiihook_test_a64_instr_fn:\n"
    "  hint #34\n"  // bti c
    "  fmov d0, x0\n"
    "  ins v0.d[1], x1\n"
    "  mov x16, #0x1616\n"
    "  mov x17, #0x1717\n"
    "  add w0, w0, #1\n"
    "  cmp w0, w1\n"
    ".La64_instr_mid:\n"
    "  nop\n"
    "  nop\n"
    "  nop\n"
    "  nop\n"
    "  b.eq .La64_instr_eq\n"
    "  mov w2, #200\n"
    "  b .La64_instr_join\n"
    ".La64_instr_eq:\n"
    "  mov w2, #100\n"
    ".La64_instr_join:\n"
    "  mov x5, #0x1616\n"
    "  mov x6, #0x1717\n"
    "  eor x16, x16, x5\n"
    "  eor x17, x17, x6\n"
    "  orr x16, x16, x17\n"
    "  cbnz x16, .La64_instr_bad_ip\n"
    "  fmov x3, d0\n"
    "  umov x4, v0.d[1]\n"
    "  add w0, w0, w2\n"
    "  add w0, w0, w3\n"
    "  add w0, w0, w4\n"
    "  ret\n"
    ".La64_instr_bad_ip:\n"
    "  mov w0, #-999\n"
    "  ret\n"
    ".La64_instr_redirect:\n"
    "  mov w0, #777\n"
    "  ret\n"
    ".size yukiihook_test_a64_instr_fn, .-yukiihook_test_a64_instr_fn\n"
    "\n"
    ".balign 16\n"
    ".global yukiihook_test_a64_get_instr_mid\n"
    ".type yukiihook_test_a64_get_instr_mid, %function\n"
    "yukiihook_test_a64_get_instr_mid:\n"
    "  adr x0, .La64_instr_mid\n"
    "  ret\n"
    ".size yukiihook_test_a64_get_instr_mid, .-yukiihook_test_a64_get_instr_mid\n"
    "\n"
    ".balign 16\n"
    ".global yukiihook_test_a64_get_instr_redirect\n"
    ".type yukiihook_test_a64_get_instr_redirect, %function\n"
    "yukiihook_test_a64_get_instr_redirect:\n"
    "  adr x0, .La64_instr_redirect\n"
    "  ret\n"
    ".size yukiihook_test_a64_get_instr_redirect, .-yukiihook_test_a64_get_instr_redirect\n");

__asm__(
    ".text\n"
    ".balign 16\n"
    ".global yukiihook_test_a64_tiny_ret\n"
    ".type yukiihook_test_a64_tiny_ret, %function\n"
    "yukiihook_test_a64_tiny_ret:\n"
    "  .cfi_startproc\n"
    "  ret\n"
    "  .cfi_endproc\n"
    ".size yukiihook_test_a64_tiny_ret, .-yukiihook_test_a64_tiny_ret\n"
    ".global yukiihook_test_a64_adjacent_after_tiny\n"
    ".type yukiihook_test_a64_adjacent_after_tiny, %function\n"
    "yukiihook_test_a64_adjacent_after_tiny:\n"
    "  .cfi_startproc\n"
    "  add w0, w0, #7\n"
    "  ret\n"
    "  .cfi_endproc\n"
    ".size yukiihook_test_a64_adjacent_after_tiny, .-yukiihook_test_a64_adjacent_after_tiny\n"
    "\n"
    ".balign 16\n"
    ".global yukiihook_test_a64_post_bti_fde\n"
    ".type yukiihook_test_a64_post_bti_fde, %function\n"
    "yukiihook_test_a64_post_bti_fde:\n"
    "  hint #34\n"  // bti c emitted before .cfi_startproc (Bionic ENTRY layout)
    "  .cfi_startproc\n"
    "  add w8, w0, #3\n"
    "  cmp w8, #0\n"
    "  b.lt .La64_post_bti_neg\n"
    "  mov w0, w8\n"
    "  ret\n"
    "  .cfi_endproc\n"
    ".size yukiihook_test_a64_post_bti_fde, .-yukiihook_test_a64_post_bti_fde\n"
    ".La64_post_bti_neg:\n"
    "  neg w0, w8\n"
    "  ret\n"
    "\n"
    ".balign 16\n"
    ".type .La64_post_bti_local, %function\n"
    ".La64_post_bti_local:\n"
    "  hint #34\n"
    "  .cfi_startproc\n"
    "  add w8, w0, #5\n"
    "  cmp w8, #0\n"
    "  b.lt .La64_post_bti_neg\n"
    "  mov w0, w8\n"
    "  ret\n"
    "  .cfi_endproc\n"
    ".size .La64_post_bti_local, .-.La64_post_bti_local\n"
    "\n"
    ".balign 16\n"
    ".global yukiihook_test_a64_bti_4b_stub\n"
    ".type yukiihook_test_a64_bti_4b_stub, %function\n"
    "yukiihook_test_a64_bti_4b_stub:\n"
    "  hint #34\n"
    ".size yukiihook_test_a64_bti_4b_stub, .-yukiihook_test_a64_bti_4b_stub\n"
    ".global yukiihook_test_a64_after_bti_4b\n"
    ".type yukiihook_test_a64_after_bti_4b, %function\n"
    "yukiihook_test_a64_after_bti_4b:\n"
    "  .cfi_startproc\n"
    "  add w0, w0, #9\n"
    "  ret\n"
    "  .cfi_endproc\n"
    ".size yukiihook_test_a64_after_bti_4b, .-yukiihook_test_a64_after_bti_4b\n"
    "\n"
    ".balign 16\n"
    ".type .La64_bti_4b_stripped, %function\n"
    ".La64_bti_4b_stripped:\n"
    "  hint #34\n"
    ".size .La64_bti_4b_stripped, .-.La64_bti_4b_stripped\n"
    ".type .La64_after_bti_4b_stripped, %function\n"
    ".La64_after_bti_4b_stripped:\n"
    "  .cfi_startproc\n"
    "  hint #34\n"
    "  add w0, w0, #11\n"
    "  ret\n"
    "  .cfi_endproc\n"
    ".size .La64_after_bti_4b_stripped, .-.La64_after_bti_4b_stripped\n"
    "\n"
    ".balign 16\n"
    ".global yukiihook_test_a64_get_post_bti_local\n"
    ".type yukiihook_test_a64_get_post_bti_local, %function\n"
    "yukiihook_test_a64_get_post_bti_local:\n"
    "  adr x0, .La64_post_bti_local\n"
    "  ret\n"
    ".size yukiihook_test_a64_get_post_bti_local, .-yukiihook_test_a64_get_post_bti_local\n"
    "\n"
    ".balign 16\n"
    ".global yukiihook_test_a64_get_bti_4b_stripped\n"
    ".type yukiihook_test_a64_get_bti_4b_stripped, %function\n"
    "yukiihook_test_a64_get_bti_4b_stripped:\n"
    "  adr x0, .La64_bti_4b_stripped\n"
    "  ret\n"
    ".size yukiihook_test_a64_get_bti_4b_stripped, .-yukiihook_test_a64_get_bti_4b_stripped\n"
    "\n"
    ".balign 16\n"
    ".global yukiihook_test_a64_leaf_loop_sum\n"
    ".type yukiihook_test_a64_leaf_loop_sum, %function\n"
    "yukiihook_test_a64_leaf_loop_sum:\n"
    "  .cfi_startproc\n"
    "  mov w1, #0\n"
    ".La64_leaf_loop_head:\n"
    "  cbz w0, .La64_leaf_loop_done\n"
    "  add w1, w1, w0\n"
    "  sub w0, w0, #1\n"
    "  b .La64_leaf_loop_head\n"
    ".La64_leaf_loop_done:\n"
    "  mov w0, w1\n"
    "  ret\n"
    "  .cfi_endproc\n"
    ".size yukiihook_test_a64_leaf_loop_sum, .-yukiihook_test_a64_leaf_loop_sum\n"
    "\n"
    ".balign 16\n"
    ".global yukiihook_test_a64_nonleaf_loop\n"
    ".type yukiihook_test_a64_nonleaf_loop, %function\n"
    "yukiihook_test_a64_nonleaf_loop:\n"
    "  .cfi_startproc\n"
    "  stp x29, x30, [sp, #-32]!\n"
    "  str wzr, [sp, #20]\n"
    ".La64_nonleaf_head:\n"
    "  cbz w0, .La64_nonleaf_done\n"
    "  str w0, [sp, #16]\n"
    "  bl yukiihook_test_a64_thunk_dst\n"
    "  ldr w1, [sp, #20]\n"
    "  add w1, w1, w0\n"
    "  str w1, [sp, #20]\n"
    "  ldr w0, [sp, #16]\n"
    "  sub w0, w0, #1\n"
    "  b .La64_nonleaf_head\n"
    ".La64_nonleaf_done:\n"
    "  ldr w0, [sp, #20]\n"
    "  ldp x29, x30, [sp], #32\n"
    "  ret\n"
    "  .cfi_endproc\n"
    ".size yukiihook_test_a64_nonleaf_loop, .-yukiihook_test_a64_nonleaf_loop\n"
    "\n"
    ".balign 16\n"
    ".global yukiihook_test_a64_internal_bl_loop\n"
    ".type yukiihook_test_a64_internal_bl_loop, %function\n"
    "yukiihook_test_a64_internal_bl_loop:\n"
    "  .cfi_startproc\n"
    "  stp x29, x30, [sp, #-16]!\n"
    ".La64_ibl_head:\n"
    "  cmp w0, #10\n"
    "  b.ge .La64_ibl_done\n"
    "  bl .La64_ibl_sub\n"
    "  b .La64_ibl_head\n"
    ".La64_ibl_done:\n"
    "  ldp x29, x30, [sp], #16\n"
    "  ret\n"
    ".La64_ibl_sub:\n"
    "  add w0, w0, #5\n"
    "  ret\n"
    "  .cfi_endproc\n"
    ".size yukiihook_test_a64_internal_bl_loop, .-yukiihook_test_a64_internal_bl_loop\n");

#elif defined(__arm__)

TEST_EXPORT __attribute__((target("arm"))) int yukiihook_test_a32_fn(int x) {
  volatile int acc = x + 11;
  acc += 2;
  return acc;
}

TEST_EXPORT __attribute__((target("thumb"))) int yukiihook_test_thumb_fn(int x) {
  volatile int acc = x + 21;
  acc += 3;
  return acc;
}

TEST_EXPORT __attribute__((target("arm"))) int yukiihook_test_arm32_thunk_dst(int x) {
  volatile int acc = x * 5;
  return acc + 1;
}

__asm__(
    ".syntax unified\n"
    ".text\n"
    ".arm\n"
    ".balign 4\n"
    ".global yukiihook_test_arm32_thunk\n"
    ".type yukiihook_test_arm32_thunk, %function\n"
    "yukiihook_test_arm32_thunk:\n"
    "  b yukiihook_test_arm32_thunk_dst\n"
    ".size yukiihook_test_arm32_thunk, .-yukiihook_test_arm32_thunk\n"
    "\n"
    ".fpu neon\n"
    ".arm\n"
    ".balign 4\n"
    ".global yukiihook_test_a32_instr_fn\n"
    ".type yukiihook_test_a32_instr_fn, %function\n"
    "yukiihook_test_a32_instr_fn:\n"
    "  vmov d0, r0, r1\n"
    "  add r0, r0, #1\n"
    "  cmp r0, r1\n"
    ".La32_instr_mid:\n"
    "  nop\n"
    "  nop\n"
    "  nop\n"
    "  nop\n"
    "  moveq r2, #100\n"
    "  movne r2, #200\n"
    "  vmov r3, r12, d0\n"
    "  add r0, r0, r2\n"
    "  add r0, r0, r3\n"
    "  add r0, r0, r12\n"
    "  bx lr\n"
    ".La32_instr_redirect:\n"
    "  movw r0, #777\n"
    "  bx lr\n"
    ".size yukiihook_test_a32_instr_fn, .-yukiihook_test_a32_instr_fn\n"
    "\n"
    ".arm\n"
    ".balign 4\n"
    ".global yukiihook_test_a32_get_instr_mid\n"
    ".type yukiihook_test_a32_get_instr_mid, %function\n"
    "yukiihook_test_a32_get_instr_mid:\n"
    "  adr r0, .La32_instr_mid\n"
    "  bx lr\n"
    ".size yukiihook_test_a32_get_instr_mid, .-yukiihook_test_a32_get_instr_mid\n"
    "\n"
    ".arm\n"
    ".balign 4\n"
    ".global yukiihook_test_a32_get_instr_redirect\n"
    ".type yukiihook_test_a32_get_instr_redirect, %function\n"
    "yukiihook_test_a32_get_instr_redirect:\n"
    "  adr r0, .La32_instr_redirect\n"
    "  bx lr\n"
    ".size yukiihook_test_a32_get_instr_redirect, .-yukiihook_test_a32_get_instr_redirect\n"
    "\n"
    ".thumb\n"
    ".balign 4\n"
    ".global yukiihook_test_t32_instr_fn\n"
    ".type yukiihook_test_t32_instr_fn, %function\n"
    ".thumb_func\n"
    "yukiihook_test_t32_instr_fn:\n"
    "  vmov d0, r0, r1\n"
    "  adds r0, r0, #1\n"
    "  cmp r0, r1\n"
    ".Lt32_instr_mid:\n"
    "  nop.w\n"
    "  nop.w\n"
    "  nop.w\n"
    "  nop.w\n"
    "  ite eq\n"
    "  moveq r2, #100\n"
    "  movne r2, #200\n"
    "  vmov r3, r12, d0\n"
    "  add r0, r0, r2\n"
    "  add r0, r0, r3\n"
    "  add r0, r0, r12\n"
    "  bx lr\n"
    ".Lt32_instr_redirect:\n"
    "  movw r0, #777\n"
    "  bx lr\n"
    ".size yukiihook_test_t32_instr_fn, .-yukiihook_test_t32_instr_fn\n"
    "\n"
    ".arm\n"
    ".balign 4\n"
    ".global yukiihook_test_t32_get_instr_mid\n"
    ".type yukiihook_test_t32_get_instr_mid, %function\n"
    "yukiihook_test_t32_get_instr_mid:\n"
    "  adr r0, .Lt32_instr_mid\n"
    "  orr r0, r0, #1\n"
    "  bx lr\n"
    ".size yukiihook_test_t32_get_instr_mid, .-yukiihook_test_t32_get_instr_mid\n"
    "\n"
    ".arm\n"
    ".balign 4\n"
    ".global yukiihook_test_t32_get_instr_redirect\n"
    ".type yukiihook_test_t32_get_instr_redirect, %function\n"
    "yukiihook_test_t32_get_instr_redirect:\n"
    "  adr r0, .Lt32_instr_redirect\n"
    "  orr r0, r0, #1\n"
    "  bx lr\n"
    ".size yukiihook_test_t32_get_instr_redirect, .-yukiihook_test_t32_get_instr_redirect\n"
    "\n"
    ".arm\n"
    ".balign 4\n"
    ".global yukiihook_test_a32_misaligned_sp_fn\n"
    ".type yukiihook_test_a32_misaligned_sp_fn, %function\n"
    "yukiihook_test_a32_misaligned_sp_fn:\n"
    "  sub sp, sp, #4\n"
    ".La32_misaligned_mid:\n"
    "  nop\n"
    "  nop\n"
    "  nop\n"
    "  nop\n"
    "  add sp, sp, #4\n"
    "  add r0, r0, #1\n"
    "  bx lr\n"
    ".size yukiihook_test_a32_misaligned_sp_fn, .-yukiihook_test_a32_misaligned_sp_fn\n"
    "\n"
    ".arm\n"
    ".balign 4\n"
    ".global yukiihook_test_a32_get_misaligned_mid\n"
    ".type yukiihook_test_a32_get_misaligned_mid, %function\n"
    "yukiihook_test_a32_get_misaligned_mid:\n"
    "  adr r0, .La32_misaligned_mid\n"
    "  bx lr\n"
    ".size yukiihook_test_a32_get_misaligned_mid, .-yukiihook_test_a32_get_misaligned_mid\n");

__asm__(
    ".syntax unified\n"
    ".text\n"
    ".thumb\n"
    ".balign 4\n"
    ".global yukiihook_test_t16_tiny_bx_lr\n"
    ".type yukiihook_test_t16_tiny_bx_lr, %function\n"
    ".thumb_func\n"
    "yukiihook_test_t16_tiny_bx_lr:\n"
    "  .fnstart\n"
    "  bx lr\n"
    "  .fnend\n"
    ".size yukiihook_test_t16_tiny_bx_lr, .-yukiihook_test_t16_tiny_bx_lr\n"
    ".global yukiihook_test_t16_adjacent_fn\n"
    ".type yukiihook_test_t16_adjacent_fn, %function\n"
    ".thumb_func\n"
    "yukiihook_test_t16_adjacent_fn:\n"
    "  .fnstart\n"
    "  adds r0, r0, #7\n"
    "  bx lr\n"
    "  .fnend\n"
    ".size yukiihook_test_t16_adjacent_fn, .-yukiihook_test_t16_adjacent_fn\n"
    "\n"
    ".thumb\n"
    ".balign 4\n"
    ".global yukiihook_test_t16_leaf_loop_sum\n"
    ".type yukiihook_test_t16_leaf_loop_sum, %function\n"
    ".thumb_func\n"
    "yukiihook_test_t16_leaf_loop_sum:\n"
    "  .fnstart\n"
    "  movs r1, #0\n"
    ".Lt16_leaf_loop_head:\n"
    "  cbz r0, .Lt16_leaf_loop_done\n"
    "  add r1, r0\n"
    "  subs r0, r0, #1\n"
    "  b.n .Lt16_leaf_loop_head\n"
    ".Lt16_leaf_loop_done:\n"
    "  mov r0, r1\n"
    "  bx lr\n"
    "  .balign 4\n"
    "  .word 0xdeadbeef\n"
    "  .fnend\n"
    ".size yukiihook_test_t16_leaf_loop_sum, .-yukiihook_test_t16_leaf_loop_sum\n"
    "\n"
    ".thumb\n"
    ".balign 4\n"
    ".global yukiihook_test_t16_nonleaf_loop\n"
    ".type yukiihook_test_t16_nonleaf_loop, %function\n"
    ".thumb_func\n"
    "yukiihook_test_t16_nonleaf_loop:\n"
    "  .fnstart\n"
    "  push {r4, lr}\n"
    ".Lt16_nonleaf_head:\n"
    "  cmp r0, #10\n"
    "  bge.n .Lt16_nonleaf_done\n"
    "  blx yukiihook_test_arm32_thunk_dst\n"
    "  b.n .Lt16_nonleaf_head\n"
    ".Lt16_nonleaf_done:\n"
    "  pop {r4, pc}\n"
    "  .fnend\n"
    ".size yukiihook_test_t16_nonleaf_loop, .-yukiihook_test_t16_nonleaf_loop\n"
    "\n"
    ".arm\n"
    ".balign 4\n"
    ".global yukiihook_test_a32_nonleaf_loop\n"
    ".type yukiihook_test_a32_nonleaf_loop, %function\n"
    "yukiihook_test_a32_nonleaf_loop:\n"
    "  .fnstart\n"
    "  push {r4, lr}\n"
    ".La32_nl_head:\n"
    "  cmp r0, #10\n"
    "  bge .La32_nl_done\n"
    "  bl yukiihook_test_arm32_thunk_dst\n"
    "  b .La32_nl_head\n"
    ".La32_nl_done:\n"
    "  pop {r4, pc}\n"
    "  .fnend\n"
    ".size yukiihook_test_a32_nonleaf_loop, .-yukiihook_test_a32_nonleaf_loop\n"
    "\n"
    ".thumb\n"
    ".balign 4\n"
    ".global yukiihook_test_t16_internal_bl_loop\n"
    ".type yukiihook_test_t16_internal_bl_loop, %function\n"
    ".thumb_func\n"
    "yukiihook_test_t16_internal_bl_loop:\n"
    "  .fnstart\n"
    "  push {r4, lr}\n"
    ".Lt16_ibl_head:\n"
    "  cmp r0, #10\n"
    "  bge.n .Lt16_ibl_done\n"
    "  bl .Lt16_ibl_sub\n"
    "  b.n .Lt16_ibl_head\n"
    ".Lt16_ibl_done:\n"
    "  pop {r4, pc}\n"
    ".Lt16_ibl_sub:\n"
    "  adds r0, r0, #5\n"
    "  bx lr\n"
    "  .fnend\n"
    ".size yukiihook_test_t16_internal_bl_loop, .-yukiihook_test_t16_internal_bl_loop\n");

#endif
