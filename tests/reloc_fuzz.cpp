// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Rouyashiki <https://rouyashiki.org>

#include <sys/mman.h>
#include <unistd.h>

#include <cinttypes>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <initializer_list>

#include "arch/arm32.hpp"
#include "arch/arm64.hpp"

namespace {

struct FuzzRng {
  uint64_t state;
  const uint8_t* ext_data = nullptr;
  size_t ext_len = 0;
  size_t ext_pos = 0;

  explicit FuzzRng(uint64_t seed) noexcept : state(seed) {}
  FuzzRng(const uint8_t* data, size_t len) noexcept
      : state(0x9e3779b97f4a7c15ULL), ext_data(data), ext_len(len), ext_pos(0) {
    for (size_t i = 0; i < len && i < 16U; ++i) {
      state = (state * 1315423911ULL) ^ data[i];
    }
  }

  uint64_t next_u64() noexcept {
    if (ext_data != nullptr && ext_pos + 8U <= ext_len) {
      uint64_t v = 0;
      std::memcpy(&v, ext_data + ext_pos, 8U);
      ext_pos += 8U;
      return v;
    }
    uint64_t z = (state += 0x9e3779b97f4a7c15ULL);
    z = (z ^ (z >> 30U)) * 0xbf58476d1ce4e5b9ULL;
    z = (z ^ (z >> 27U)) * 0x94d049bb133111ebULL;
    return z ^ (z >> 31U);
  }

  uint32_t next_u32() noexcept { return static_cast<uint32_t>(next_u64()); }
  uint32_t uniform(uint32_t bound) noexcept { return bound == 0U ? 0U : (next_u32() % bound); }
  bool chance(uint32_t num, uint32_t den) noexcept { return uniform(den) < num; }
};

[[maybe_unused]] uint64_t mix_seed(uint64_t base, uint64_t iter) noexcept {
  uint64_t x = base ^ (iter * 0x9e3779b97f4a7c15ULL + 0x517cc1b727220a95ULL);
  x = (x ^ (x >> 30U)) * 0xbf58476d1ce4e5b9ULL;
  x = (x ^ (x >> 27U)) * 0x94d049bb133111ebULL;
  return x ^ (x >> 31U);
}

[[maybe_unused]] void flush_icache(void* addr, size_t len) noexcept {
  char* p = static_cast<char*>(addr);
  __builtin___clear_cache(p, p + len);
}

[[maybe_unused]] void* mmap_rwx_near(uintptr_t hint, size_t size) noexcept {
  void* p = ::mmap(reinterpret_cast<void*>(hint), size, PROT_READ | PROT_WRITE | PROT_EXEC,
                   MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  if (p == MAP_FAILED) return nullptr;
  return p;
}

struct FuzzStats {
  uint64_t total = 0;
  uint64_t executed = 0;
  uint64_t prefix_exec = 0;
  uint64_t whole_exec = 0;
  uint64_t near_exec = 0;
  uint64_t mid_exec = 0;
  uint64_t far_exec = 0;
  uint64_t island_exec = 0;
  uint64_t a32_exec = 0;
  uint64_t thumb_exec = 0;
  uint64_t rejected = 0;
};

#if defined(__aarch64__)

struct alignas(16) A64State {
  uint64_t x[18];          // offset 0..143
  uint64_t nzcv;           // offset 144
  uint64_t pad0;           // offset 152
  uint8_t q[4][16];        // offset 160..223
  uint64_t scratch[8];     // offset 224..287
  uint64_t callee_log[8];  // offset 288..351
  uint64_t callee_idx;     // offset 352
  uint64_t pad1;           // offset 360
};

static_assert(offsetof(A64State, nzcv) == 144U);
static_assert(offsetof(A64State, q) == 160U);
static_assert(offsetof(A64State, scratch) == 224U);
static_assert(offsetof(A64State, callee_log) == 288U);
static_assert(offsetof(A64State, callee_idx) == 352U);

extern "C" void yukiihook_fuzz_run_a64(void* entry, A64State* st) noexcept;

__asm__(
    ".text\n"
    ".balign 16\n"
    ".globl yukiihook_fuzz_run_a64\n"
    ".type yukiihook_fuzz_run_a64, %function\n"
    "yukiihook_fuzz_run_a64:\n"
    "  stp x29, x30, [sp, #-144]!\n"
    "  mov x29, sp\n"
    "  stp x19, x20, [sp, #16]\n"
    "  stp x21, x22, [sp, #32]\n"
    "  stp x23, x24, [sp, #48]\n"
    "  stp d8, d9, [sp, #64]\n"
    "  stp d10, d11, [sp, #80]\n"
    "  stp d12, d13, [sp, #96]\n"
    "  stp d14, d15, [sp, #112]\n"
    "  mov x22, x0\n"
    "  mov x23, x1\n"
    "  add x19, x23, #224\n"
    "  add x20, x23, #288\n"
    "  mov x21, xzr\n"
    "  ldr x0, [x23, #144]\n"
    "  msr nzcv, x0\n"
    "  ldp q0, q1, [x23, #160]\n"
    "  ldp q2, q3, [x23, #192]\n"
    "  ldp x16, x17, [x23, #128]\n"
    "  ldp x14, x15, [x23, #112]\n"
    "  ldp x12, x13, [x23, #96]\n"
    "  ldp x10, x11, [x23, #80]\n"
    "  ldp x8, x9, [x23, #64]\n"
    "  ldp x6, x7, [x23, #48]\n"
    "  ldp x4, x5, [x23, #32]\n"
    "  ldp x2, x3, [x23, #16]\n"
    "  ldp x0, x1, [x23, #0]\n"
    "  blr x22\n"
    "  stp x0, x1, [x23, #0]\n"
    "  stp x2, x3, [x23, #16]\n"
    "  stp x4, x5, [x23, #32]\n"
    "  stp x6, x7, [x23, #48]\n"
    "  stp x8, x9, [x23, #64]\n"
    "  stp x10, x11, [x23, #80]\n"
    "  stp x12, x13, [x23, #96]\n"
    "  stp x14, x15, [x23, #112]\n"
    "  stp x16, x17, [x23, #128]\n"
    "  mrs x0, nzcv\n"
    "  str x0, [x23, #144]\n"
    "  stp q0, q1, [x23, #160]\n"
    "  stp q2, q3, [x23, #192]\n"
    "  ldp d14, d15, [sp, #112]\n"
    "  ldp d12, d13, [sp, #96]\n"
    "  ldp d10, d11, [sp, #80]\n"
    "  ldp d8, d9, [sp, #64]\n"
    "  ldp x23, x24, [sp, #48]\n"
    "  ldp x21, x22, [sp, #32]\n"
    "  ldp x19, x20, [sp, #16]\n"
    "  ldp x29, x30, [sp], #144\n"
    "  ret\n"
    ".size yukiihook_fuzz_run_a64, .-yukiihook_fuzz_run_a64\n");

struct A64Arena {
  uint8_t* base = nullptr;      // 4 MB contiguous block: src + near + mid + islands + callees
  uint8_t* far_page = nullptr;  // >128 MB away from base (when OS allows)
  size_t base_size = 4U * 1024U * 1024U;
  size_t far_size = 64U * 1024U;

  uintptr_t lit_before = 0;
  uintptr_t src_addr = 0;
  uintptr_t lit_after = 0;
  uintptr_t near_dst = 0;
  uintptr_t mid_dst = 0;
  uintptr_t far_dst = 0;
  uintptr_t island_base = 0;
  uintptr_t callee0 = 0;
  uintptr_t callee1 = 0;

  bool init() noexcept {
    base = static_cast<uint8_t*>(mmap_rwx_near(0, base_size));
    if (base == nullptr) return false;

    const uintptr_t b = reinterpret_cast<uintptr_t>(base);
    lit_before = b + 0x1000U;
    src_addr = b + 0x2000U;
    lit_after = b + 0x2400U;
    near_dst = b + 0x6000U;      // +16 KB (inside TBZ/CBZ/B.cond/ADR/LDR)
    island_base = b + 0x10000U;  // +56 KB (near rewrite islands)
    callee0 = b + 0x12000U;
    callee1 = b + 0x12100U;
    mid_dst = b + 0x200000U;  // +2 MB (outside +-1MB ADR/B.cond/LDR, inside +-128MB B/BL)

    // Try mapping a far page >160 MB away (exceeds +-128 MB B/BL).
    for (uintptr_t step :
         {uintptr_t{0x12000000ULL}, uintptr_t{0x24000000ULL}, uintptr_t{0x40000000ULL}}) {
      uintptr_t hint = (b > step) ? (b - step) : (b + step);
      hint &= ~uintptr_t{0xffffU};
      void* p = mmap_rwx_near(hint, far_size);
      if (p != nullptr) {
        const uintptr_t pa = reinterpret_cast<uintptr_t>(p);
        const uintptr_t dist = pa > src_addr ? (pa - src_addr) : (src_addr - pa);
        if (dist > 0x09000000ULL) {
          far_page = static_cast<uint8_t*>(p);
          far_dst = pa + 0x1000U;
          break;
        }
        ::munmap(p, far_size);
      }
    }
    if (far_page == nullptr) {
      // Fallback: still exercise indirect far policy on mid_dst + 0x10000.
      far_dst = b + 0x280000U;
    }

    // Fill literal pools with deterministic non-zero patterns.
    uint64_t* lb = reinterpret_cast<uint64_t*>(lit_before);
    uint64_t* la = reinterpret_cast<uint64_t*>(lit_after);
    for (size_t i = 0; i < 64U; ++i) {
      lb[i] = 0x1122334455667700ULL ^ (i * 0x0101010101010101ULL);
      la[i] = 0x8899aabbccddeef0ULL ^ (i * 0x0204081020408001ULL);
    }

    // Emit callee0: x0 = x0 + 0x111; str #1 to [x20]; ret (preserves all other regs except x0/x9)
    // callee0:
    //   bti c              (0xd503245f)
    //   add x0, x0, #0x111 (0x91044400)
    //   ldr x9, [x20, #64] ; callee_idx
    //   and x9, x9, #7
    //   mov x10, #0xA1
    //   str x10, [x20, x9, lsl #3]
    //   add x9, x9, #1
    //   str x9, [x20, #64]
    //   ret
    const uint32_t c0[9] = {
        0xd503245fU,  // bti c
        0x91044400U,  // add x0, x0, #0x111
        0xf9402289U,  // ldr x9, [x20, #64]
        0x92400929U,  // and x9, x9, #7
        0xd280142aU,  // mov x10, #0xa1
        0xf8297a8aU,  // str x10, [x20, x9, lsl #3]
        0x91000529U,  // add x9, x9, #1
        0xf9002289U,  // str x9, [x20, #64]
        0xd65f03c0U,  // ret
    };
    const uint32_t c1[9] = {
        0xd503245fU,  // bti c
        0x91088800U,  // add x0, x0, #0x222
        0xf9402289U,  // ldr x9, [x20, #64]
        0x92400929U,  // and x9, x9, #7
        0xd280164aU,  // mov x10, #0xb2
        0xf8297a8aU,  // str x10, [x20, x9, lsl #3]
        0x91000529U,  // add x9, x9, #1
        0xf9002289U,  // str x9, [x20, #64]
        0xd65f03c0U,  // ret
    };
    std::memcpy(reinterpret_cast<void*>(callee0), c0, sizeof(c0));
    std::memcpy(reinterpret_cast<void*>(callee1), c1, sizeof(c1));
    flush_icache(reinterpret_cast<void*>(callee0), 0x200U);
    return true;
  }

  ~A64Arena() {
    if (base != nullptr) ::munmap(base, base_size);
    if (far_page != nullptr) ::munmap(far_page, far_size);
  }
};

uint32_t encode_a64_adr(uint8_t rd, uintptr_t pc, uintptr_t target, bool page) noexcept {
  int64_t delta = 0;
  if (page) {
    if (!yukiihook::a64::adrp_immediate(pc, target, &delta)) return 0xd503201fU;
  } else {
    if (!yukiihook::a64::adr_immediate(pc, target, &delta)) return 0xd503201fU;
  }
  const uint32_t enc = static_cast<uint32_t>(delta) & 0x1fffffU;
  return (page ? 0x90000000U : 0x10000000U) | ((enc & 3U) << 29U) | ((enc >> 2U) << 5U) |
         (rd & 31U);
}

uint32_t encode_a64_lit_load(uint32_t kind_sel, uint8_t rt, uintptr_t pc,
                             uintptr_t target) noexcept {
  int64_t imm = 0;
  if (!yukiihook::a64::immediate(pc, target, 19U, &imm)) return 0xd503201fU;
  const uint32_t imm19 = (static_cast<uint32_t>(imm) & 0x7ffffU) << 5U;
  switch (kind_sel) {
    case 0:
      return 0x18000000U | imm19 | rt;  // ldr Wt
    case 1:
      return 0x58000000U | imm19 | rt;  // ldr Xt
    case 2:
      return 0x98000000U | imm19 | rt;  // ldrsw Xt
    case 3:
      return 0x1c000000U | imm19 | (rt & 3U);  // ldr St (q0..q3)
    case 4:
      return 0x5c000000U | imm19 | (rt & 3U);  // ldr Dt
    case 5:
      return 0x9c000000U | imm19 | (rt & 3U);  // ldr Qt
    default:
      return 0xd8000000U | imm19 | 0U;  // prfm pldl1keep
  }
}

uint32_t encode_a64_bcond(uint32_t cond, uintptr_t pc, uintptr_t target) noexcept {
  int64_t imm = 0;
  if (!yukiihook::a64::immediate(pc, target, 19U, &imm)) return 0xd503201fU;
  return 0x54000000U | ((static_cast<uint32_t>(imm) & 0x7ffffU) << 5U) | (cond & 0xfU);
}

uint32_t encode_a64_cbz(bool nz, bool is64, uint8_t rt, uintptr_t pc, uintptr_t target) noexcept {
  int64_t imm = 0;
  if (!yukiihook::a64::immediate(pc, target, 19U, &imm)) return 0xd503201fU;
  return (is64 ? 0xb4000000U : 0x34000000U) | (nz ? 0x01000000U : 0U) |
         ((static_cast<uint32_t>(imm) & 0x7ffffU) << 5U) | (rt & 31U);
}

uint32_t encode_a64_tbz(bool nz, uint8_t bit, uint8_t rt, uintptr_t pc, uintptr_t target) noexcept {
  int64_t imm = 0;
  if (!yukiihook::a64::immediate(pc, target, 14U, &imm)) return 0xd503201fU;
  const uint32_t b5 = (bit >> 5U) & 1U;
  const uint32_t b40 = bit & 31U;
  return 0x36000000U | (b5 << 31U) | (nz ? 0x01000000U : 0U) | (b40 << 19U) |
         ((static_cast<uint32_t>(imm) & 0x3fffU) << 5U) | (rt & 31U);
}

uint32_t gen_a64_alu(FuzzRng& rng, bool allow_scratch_write) noexcept {
  uint8_t rd = static_cast<uint8_t>(rng.uniform(16U));
  if (allow_scratch_write && rng.chance(1, 6)) {
    rd = rng.chance(1, 2) ? 16U : 17U;
  }
  const uint8_t rn = static_cast<uint8_t>(rng.uniform(16U));
  const uint8_t rm = static_cast<uint8_t>(rng.uniform(16U));
  const uint32_t imm12 = rng.uniform(0x1000U);
  switch (rng.uniform(6U)) {
    case 0:
      return 0x91000000U | (imm12 << 10U) | (uint32_t{rn} << 5U) | rd;  // add Xd, Xn, #imm
    case 1:
      return 0xd1000000U | (imm12 << 10U) | (uint32_t{rn} << 5U) | rd;  // sub Xd, Xn, #imm
    case 2:
      return 0xb1000000U | (imm12 << 10U) | (uint32_t{rn} << 5U) | rd;  // adds Xd, Xn, #imm
    case 3:
      return 0xf1000000U | (imm12 << 10U) | (uint32_t{rn} << 5U) | rd;  // subs Xd, Xn, #imm
    case 4:
      return 0xca000000U | (uint32_t{rm} << 16U) | (uint32_t{rn} << 5U) | rd;  // eor Xd, Xn, Xm
    default:
      return 0xd2800000U | ((rng.uniform(0x10000U)) << 5U) | rd;  // movz Xd, #imm
  }
}

void init_a64_state(FuzzRng& rng, A64State* st) noexcept {
  std::memset(st, 0, sizeof(*st));
  for (size_t i = 0; i < 18U; ++i) st->x[i] = rng.next_u64();
  // Ensure some registers have small values / zero occasionally so CBZ/TBZ branch both ways.
  if (rng.chance(1, 3)) st->x[0] = 0ULL;
  if (rng.chance(1, 3)) st->x[1] &= 0xffULL;
  st->nzcv = static_cast<uint64_t>(rng.uniform(16U)) << 28U;
  for (size_t i = 0; i < 4U; ++i) {
    uint64_t lo = rng.next_u64();
    uint64_t hi = rng.next_u64();
    std::memcpy(st->q[i], &lo, 8U);
    std::memcpy(st->q[i] + 8U, &hi, 8U);
  }
}

bool states_equal_a64(const A64State& a, const A64State& b, bool check_scratch_regs) noexcept {
  const size_t nregs = check_scratch_regs ? 18U : 16U;
  for (size_t i = 0; i < nregs; ++i) {
    if (a.x[i] != b.x[i]) return false;
  }
  if ((a.nzcv & 0xf0000000ULL) != (b.nzcv & 0xf0000000ULL)) return false;
  if (std::memcmp(a.q, b.q, sizeof(a.q)) != 0) return false;
  if (std::memcmp(a.scratch, b.scratch, sizeof(a.scratch)) != 0) return false;
  if (a.callee_idx != b.callee_idx) return false;
  if (std::memcmp(a.callee_log, b.callee_log, sizeof(a.callee_log)) != 0) return false;
  return true;
}

void dump_a64_failure(uint64_t base_seed, uint64_t iter, bool whole_func, uint32_t dist_sel,
                      bool preserve_scratch, size_t covered, const uint32_t* orig, size_t norig,
                      const uint8_t* reloc, size_t reloc_len, const A64State& ref_st,
                      const A64State& got_st) noexcept {
  std::fprintf(stderr,
               "\n[RELOC_FUZZ ARM64 MISMATCH] seed=0x%" PRIx64 " iter=%" PRIu64
               " mode=%s dist=%u preserve_scratch=%d covered=%zu\n",
               base_seed, iter, whole_func ? "whole_func" : "prefix", dist_sel,
               preserve_scratch ? 1 : 0, covered);
  std::fprintf(stderr, "Reproduce with: ./reloc_fuzz --repro 0x%" PRIx64 ":%" PRIu64 "\n",
               base_seed, iter);
  std::fprintf(stderr, "Original (%zu insns):", norig);
  for (size_t i = 0; i < norig; ++i) std::fprintf(stderr, " %08x", orig[i]);
  std::fprintf(stderr, "\nRelocated (%zu bytes):", reloc_len);
  for (size_t i = 0; i + 4U <= reloc_len; i += 4U) {
    uint32_t w = 0;
    std::memcpy(&w, reloc + i, 4U);
    std::fprintf(stderr, " %08x", w);
  }
  std::fprintf(stderr, "\nDiff:\n");
  for (size_t i = 0; i < (preserve_scratch ? 18U : 16U); ++i) {
    if (ref_st.x[i] != got_st.x[i]) {
      std::fprintf(stderr, "  x%zu: ref=0x%016" PRIx64 " got=0x%016" PRIx64 "\n", i, ref_st.x[i],
                   got_st.x[i]);
    }
  }
  if ((ref_st.nzcv & 0xf0000000ULL) != (got_st.nzcv & 0xf0000000ULL)) {
    std::fprintf(stderr, "  nzcv: ref=0x%" PRIx64 " got=0x%" PRIx64 "\n", ref_st.nzcv, got_st.nzcv);
  }
  if (ref_st.callee_idx != got_st.callee_idx) {
    std::fprintf(stderr, "  callee_idx: ref=%" PRIu64 " got=%" PRIu64 "\n", ref_st.callee_idx,
                 got_st.callee_idx);
  }
  std::abort();
}

void fuzz_one_a64(A64Arena& arena, FuzzRng& rng, uint64_t base_seed, uint64_t iter, int mode_filter,
                  FuzzStats* stats) noexcept {
  using namespace yukiihook::a64;
  stats->total++;

  const bool whole_func = (mode_filter == 2) || (mode_filter == 0 && rng.chance(35, 100));
  const bool preserve_scratch = rng.chance(1, 3);
  const bool has_bl = rng.chance(1, 3);
  const size_t body_len = whole_func ? (4U + rng.uniform(14U)) : (6U + rng.uniform(8U));
  const size_t covered_count = whole_func ? 2U : (1U + rng.uniform(kMaxStolen));

  // Total words: optional `mov x21, x30` (+1) + body_len + optional `mov x30, x21` (+1) + `ret`
  // (+1)
  uint32_t words[32]{};
  size_t n = 0;
  const size_t prefix_start = has_bl ? 1U : 0U;
  if (has_bl) {
    words[n++] = 0xaa1e03f5U;  // mov x21, x30
  }
  const size_t epilogue_idx = prefix_start + body_len;
  const size_t total_n = epilogue_idx + (has_bl ? 2U : 1U);

  for (size_t i = 0; i < body_len; ++i) {
    const size_t idx = prefix_start + i;
    const uintptr_t pc = arena.src_addr + idx * 4U;
    uint32_t w = 0xd503201fU;
    if (idx == 0U && rng.chance(1, 5)) {
      const uint32_t lands[4] = {0xd503245fU, 0xd50324dfU, 0xd503201fU, 0xd50324ffU};
      w = lands[rng.uniform(4U)];
    } else {
      const uint32_t pick = rng.uniform(100U);
      if (pick < 28U) {
        w = gen_a64_alu(rng, !preserve_scratch);
      } else if (pick < 42U) {
        // ADR / ADRP to literal pool
        const uint8_t rd = static_cast<uint8_t>(rng.uniform(16U));
        const bool is_page = rng.chance(1, 2);
        const uintptr_t tgt =
            (rng.chance(1, 2) ? arena.lit_before : arena.lit_after) + (rng.uniform(32U) * 8U);
        w = encode_a64_adr(rd, pc, tgt, is_page);
      } else if (pick < 60U) {
        // Literal load (W/X/SW/S/D/Q/PRFM)
        const uint32_t ksel = rng.uniform(7U);
        const uint8_t rt = static_cast<uint8_t>(rng.uniform(16U));
        const uintptr_t tgt =
            (rng.chance(1, 2) ? arena.lit_before : arena.lit_after) + (rng.uniform(16U) * 16U);
        w = encode_a64_lit_load(ksel, rt, pc, tgt);
      } else if (pick < 88U && idx + 1U < epilogue_idx) {
        // Forward branch (always strictly forward to guarantee termination!)
        const size_t max_fwd = epilogue_idx - idx;
        const size_t fwd = 1U + rng.uniform(static_cast<uint32_t>(max_fwd));
        const uintptr_t tgt = arena.src_addr + (idx + fwd) * 4U;
        switch (rng.uniform(4U)) {
          case 0: {
            static constexpr uint32_t kConds[6] = {0U, 1U, 10U, 11U, 8U, 9U};
            w = encode_a64_bcond(kConds[rng.uniform(6U)], pc, tgt);
            break;
          }
          case 1:
            w = encode_a64_cbz(rng.chance(1, 2), rng.chance(1, 2),
                               static_cast<uint8_t>(rng.uniform(16U)), pc, tgt);
            break;
          case 2:
            w = encode_a64_tbz(rng.chance(1, 2), static_cast<uint8_t>(rng.uniform(64U)),
                               static_cast<uint8_t>(rng.uniform(16U)), pc, tgt);
            break;
          default:
            w = branch(pc, tgt, false);
            break;
        }
      } else if (has_bl) {
        // BL to helper callee
        const uintptr_t callee = rng.chance(1, 2) ? arena.callee0 : arena.callee1;
        w = branch(pc, callee, true);
      } else {
        w = gen_a64_alu(rng, !preserve_scratch);
      }
    }
    words[n++] = w;
  }
  if (has_bl) {
    words[n++] = 0xaa1503feU;  // mov x30, x21
  }
  words[n++] = 0xd65f03c0U;  // ret
  (void)total_n;

  const size_t sym_bytes = n * 4U;
  std::memcpy(reinterpret_cast<void*>(arena.src_addr), words, sym_bytes);
  flush_icache(reinterpret_cast<void*>(arena.src_addr), sym_bytes);

  const uint32_t dist_sel = rng.uniform(whole_func ? 3U : 4U);
  uintptr_t dst_addr = arena.near_dst;
  if (dist_sel == 1U) dst_addr = arena.mid_dst;
  if (dist_sel >= 2U) dst_addr = arena.far_dst;

  EmitPolicy pol{};
  pol.preserve_scratch = preserve_scratch;
  pol.target_bti_guarded = false;
  pol.allow_indirect_far = (dist_sel == 2U);
  pol.cpu_has_pauth_lr = false;

  uint8_t reloc_buf[1024]{};
  size_t reloc_len = 0;

  if (whole_func) {
    WholeFuncPlan wf{};
    if (plan_whole_leaf_function(reinterpret_cast<const uint8_t*>(words), sym_bytes, arena.src_addr,
                                 dst_addr, sizeof(reloc_buf), 8U, pol, &wf) != Error::None) {
      stats->rejected++;
      return;
    }
    if (emit_whole_leaf_function(wf, arena.src_addr, dst_addr, reloc_buf, sizeof(reloc_buf)) !=
        Error::None) {
      std::fprintf(stderr, "FATAL: whole_func emit failed after plan succeeded!\n");
      std::abort();
    }
    reloc_len = wf.code_size;
  } else {
    const size_t cov = covered_count < n ? covered_count : n;
    RewriteIslands islands{};
    if (dist_sel == 3U) {
      // Far destination + near RewriteIslands (BTI-safe island path!).
      Plan pre{};
      if (analyze(reinterpret_cast<const uint8_t*>(words), sym_bytes, arena.src_addr, cov, &pre) !=
          Error::None) {
        stats->rejected++;
        return;
      }
      pre.preserve_scratch = preserve_scratch;
      uintptr_t isl_cur = arena.island_base;
      for (size_t i = 0; i < cov; ++i) {
        const auto& insn = pre.instructions[i];
        if (!is_direct_branch(insn.kind)) continue;
        if (insn.target >= arena.src_addr && insn.target < arena.src_addr + cov * 4U) continue;
        const bool is_call = insn.kind == Kind::Call;
        const bool save_s = !is_call && detail::select_far_scratch(pre, i, false) == 31U;
        uint8_t ibuf[16]{};
        const size_t ib =
            emit_branch_island(ibuf, sizeof(ibuf), isl_cur, insn.target, is_call, save_s);
        if (ib == 0U) {
          stats->rejected++;
          return;
        }
        std::memcpy(reinterpret_cast<void*>(isl_cur), ibuf, ib);
        flush_icache(reinterpret_cast<void*>(isl_cur), ib);
        islands.branches[i] = isl_cur;
        islands.branch_save_scratch[i] = save_s;
        isl_cur += 32U;
      }
      if (pre.needs_continuation) {
        const bool save_s = detail::select_far_scratch(pre, cov, false) == 31U;
        uint8_t ibuf[16]{};
        const size_t ib = emit_branch_island(ibuf, sizeof(ibuf), isl_cur, arena.src_addr + cov * 4U,
                                             false, save_s);
        if (ib == 0U) {
          stats->rejected++;
          return;
        }
        std::memcpy(reinterpret_cast<void*>(isl_cur), ibuf, ib);
        flush_icache(reinterpret_cast<void*>(isl_cur), ib);
        islands.resume = isl_cur;
        islands.resume_save_scratch = save_s;
      }
      pol.allow_indirect_far = false;
      pol.target_bti_guarded = true;
    }

    Plan p{};
    if (plan(reinterpret_cast<const uint8_t*>(words), sym_bytes, arena.src_addr, dst_addr,
             sizeof(reloc_buf), cov, pol, islands, &p) != Error::None) {
      stats->rejected++;
      return;
    }
    if (emit(p, arena.src_addr, dst_addr, reloc_buf, sizeof(reloc_buf)) != Error::None) {
      std::fprintf(stderr, "FATAL: prefix emit failed after plan succeeded!\n");
      std::abort();
    }
    reloc_len = p.code_size;
  }

  std::memcpy(reinterpret_cast<void*>(dst_addr), reloc_buf, reloc_len);
  flush_icache(reinterpret_cast<void*>(dst_addr), reloc_len);

  A64State init_st{};
  init_a64_state(rng, &init_st);
  A64State ref_st = init_st;
  A64State got_st = init_st;

  yukiihook_fuzz_run_a64(reinterpret_cast<void*>(arena.src_addr), &ref_st);
  yukiihook_fuzz_run_a64(reinterpret_cast<void*>(dst_addr), &got_st);

  const bool check_ip_regs = preserve_scratch && !has_bl;
  if (!states_equal_a64(ref_st, got_st, check_ip_regs)) {
    dump_a64_failure(base_seed, iter, whole_func, dist_sel, check_ip_regs, covered_count, words, n,
                     reloc_buf, reloc_len, ref_st, got_st);
  }

  stats->executed++;
  if (whole_func)
    stats->whole_exec++;
  else
    stats->prefix_exec++;
  if (dist_sel == 0U)
    stats->near_exec++;
  else if (dist_sel == 1U)
    stats->mid_exec++;
  else if (dist_sel == 2U)
    stats->far_exec++;
  else
    stats->island_exec++;
}

#elif defined(__arm__)

struct alignas(8) A32State {
  uint32_t r[9];           // offset 0..35 (r0..r8)
  uint32_t r12;            // offset 36
  uint32_t apsr;           // offset 40
  uint32_t pad0;           // offset 44
  uint64_t d[4];           // offset 48..79 (d0..d3)
  uint32_t callee_log[8];  // offset 80..111
  uint32_t callee_idx;     // offset 112
  uint32_t pad1;           // offset 116
};

static_assert(offsetof(A32State, r12) == 36U);
static_assert(offsetof(A32State, apsr) == 40U);
static_assert(offsetof(A32State, d) == 48U);
static_assert(offsetof(A32State, callee_log) == 80U);
static_assert(offsetof(A32State, callee_idx) == 112U);

extern "C" void yukiihook_fuzz_run_a32(void* entry, A32State* st) noexcept;

__asm__(
    ".text\n"
    ".arm\n"
    ".balign 4\n"
    ".globl yukiihook_fuzz_run_a32\n"
    ".type yukiihook_fuzz_run_a32, %function\n"
    "yukiihook_fuzz_run_a32:\n"
    "  push {r4-r11, lr}\n"
    "  vpush {d8-d15}\n"
    "  mov r11, r0\n"
    "  mov r10, r1\n"
    "  add r9, r10, #80\n"
    "  ldr r0, [r10, #40]\n"
    "  msr apsr_nzcvq, r0\n"
    "  add r0, r10, #48\n"
    "  vldmia r0, {d0-d3}\n"
    "  ldr r12, [r10, #36]\n"
    "  ldmia r10, {r0-r8}\n"
    "  blx r11\n"
    "  stmia r10, {r0-r8}\n"
    "  str r12, [r10, #36]\n"
    "  mrs r0, apsr\n"
    "  str r0, [r10, #40]\n"
    "  add r0, r10, #48\n"
    "  vstmia r0, {d0-d3}\n"
    "  vpop {d8-d15}\n"
    "  pop {r4-r11, pc}\n"
    ".size yukiihook_fuzz_run_a32, .-yukiihook_fuzz_run_a32\n");

struct A32Arena {
  uint8_t* base = nullptr;
  uint8_t* far_page = nullptr;
  size_t base_size = 2U * 1024U * 1024U;
  size_t far_size = 64U * 1024U;

  uintptr_t lit_before = 0;
  uintptr_t src_addr = 0;
  uintptr_t lit_after = 0;
  uintptr_t near_dst = 0;
  uintptr_t mid_dst = 0;
  uintptr_t far_dst = 0;
  uintptr_t callee_a32 = 0;
  uintptr_t callee_thumb = 0;

  bool init() noexcept {
    base = static_cast<uint8_t*>(mmap_rwx_near(0, base_size));
    if (base == nullptr) return false;
    const uintptr_t b = reinterpret_cast<uintptr_t>(base);
    lit_before = b + 0x1000U;
    src_addr = b + 0x1400U;
    lit_after = b + 0x1500U;  // +256B after src_addr (within Thumb 1KB LDR.N / ADR.N!)
    near_dst = b + 0x3000U;
    callee_a32 = b + 0x4000U;
    callee_thumb = b + 0x4100U;
    mid_dst = b + 0x100000U;

    for (uintptr_t step : {uintptr_t{0x04000000U}, uintptr_t{0x08000000U}}) {
      uintptr_t hint = (b > step) ? (b - step) : (b + step);
      hint &= ~uintptr_t{0xffffU};
      void* p = mmap_rwx_near(hint, far_size);
      if (p != nullptr) {
        const uintptr_t pa = reinterpret_cast<uintptr_t>(p);
        const uintptr_t dist = pa > src_addr ? (pa - src_addr) : (src_addr - pa);
        if (dist > 0x02200000U) {
          far_page = static_cast<uint8_t*>(p);
          far_dst = pa + 0x1000U;
          break;
        }
        ::munmap(p, far_size);
      }
    }
    if (far_page == nullptr) far_dst = b + 0x180000U;

    uint32_t* lb = reinterpret_cast<uint32_t*>(lit_before);
    uint32_t* la = reinterpret_cast<uint32_t*>(lit_after);
    for (size_t i = 0; i < 64U; ++i) {
      lb[i] = 0x13579b00U ^ static_cast<uint32_t>(i * 0x01030507U);
      la[i] = 0x2468ac00U ^ static_cast<uint32_t>(i * 0x07050301U);
    }

    // A32 callee: r0 += 0x33; log 0xA1 to [r9 + idx*4]; bx lr
    // Preserve flags? Callee does not need to preserve flags in AAPCS, uses r12 scratch!
    const uint32_t ca[6] = {
        0xe2800033U,  // add r0, r0, #0x33
        0xe599c020U,  // ldr r12, [r9, #32]
        0xe20cc007U,  // and r12, r12, #7
        0xe789010cU,  // str r0, [r9, r12, lsl #2]
        0xe28cc001U,  // add r12, r12, #1
        0xe589c020U,  // str r12, [r9, #32]
    };
    const uint32_t ca_ret = 0xe12fff1eU;  // bx lr
    std::memcpy(reinterpret_cast<void*>(callee_a32), ca, sizeof(ca));
    std::memcpy(reinterpret_cast<void*>(callee_a32 + sizeof(ca)), &ca_ret, 4U);

    // Thumb callee: r0 += 0x44; bx lr (simple flag-preserving or AAPCS; keep it simple)
    // T32: add.w r0, r0, #0x44 (0xf100, 0x0044); bx lr (0x4770)
    const uint16_t ct[3] = {0xf100U, 0x0044U, 0x4770U};
    std::memcpy(reinterpret_cast<void*>(callee_thumb), ct, sizeof(ct));
    flush_icache(reinterpret_cast<void*>(callee_a32), 0x200U);
    return true;
  }

  ~A32Arena() {
    if (base != nullptr) ::munmap(base, base_size);
    if (far_page != nullptr) ::munmap(far_page, far_size);
  }
};

void init_a32_state(FuzzRng& rng, A32State* st) noexcept {
  std::memset(st, 0, sizeof(*st));
  for (size_t i = 0; i < 9U; ++i) st->r[i] = rng.next_u32();
  if (rng.chance(1, 3)) st->r[0] = 0U;
  if (rng.chance(1, 3)) st->r[1] &= 0xffU;
  st->r12 = rng.next_u32();
  st->apsr = static_cast<uint32_t>(rng.uniform(16U)) << 28U;
  for (size_t i = 0; i < 4U; ++i) st->d[i] = rng.next_u64();
}

bool states_equal_a32(const A32State& a, const A32State& b) noexcept {
  for (size_t i = 0; i < 9U; ++i) {
    if (a.r[i] != b.r[i]) return false;
  }
  if ((a.apsr & 0xf0000000U) != (b.apsr & 0xf0000000U)) return false;
  if (std::memcmp(a.d, b.d, sizeof(a.d)) != 0) return false;
  if (a.callee_idx != b.callee_idx) return false;
  if (std::memcmp(a.callee_log, b.callee_log, sizeof(a.callee_log)) != 0) return false;
  return true;
}

void dump_a32_failure(uint64_t base_seed, uint64_t iter, bool thumb, bool whole_func,
                      uint32_t dist_sel, const uint8_t* orig, size_t orig_len, const uint8_t* reloc,
                      size_t reloc_len, const A32State& ref_st, const A32State& got_st) noexcept {
  std::fprintf(stderr,
               "\n[RELOC_FUZZ %s MISMATCH] seed=0x%" PRIx64 " iter=%" PRIu64
               " mode=%s dist=%u orig_len=%zu reloc_len=%zu\n",
               thumb ? "THUMB2" : "A32", base_seed, iter, whole_func ? "whole_func" : "prefix",
               dist_sel, orig_len, reloc_len);
  std::fprintf(stderr, "Reproduce with: ./reloc_fuzz --repro 0x%" PRIx64 ":%" PRIu64 "\n",
               base_seed, iter);
  std::fprintf(stderr, "Original:");
  for (size_t i = 0; i < orig_len; i += 2U) {
    uint16_t hw = 0;
    std::memcpy(&hw, orig + i, 2U);
    std::fprintf(stderr, " %04x", hw);
  }
  std::fprintf(stderr, "\nRelocated:");
  for (size_t i = 0; i < reloc_len; i += 2U) {
    uint16_t hw = 0;
    std::memcpy(&hw, reloc + i, 2U);
    std::fprintf(stderr, " %04x", hw);
  }
  std::fprintf(stderr, "\nDiff:\n");
  for (size_t i = 0; i < 9U; ++i) {
    if (ref_st.r[i] != got_st.r[i]) {
      std::fprintf(stderr, "  r%zu: ref=0x%08x got=0x%08x\n", i, ref_st.r[i], got_st.r[i]);
    }
  }
  if ((ref_st.apsr & 0xf0000000U) != (got_st.apsr & 0xf0000000U)) {
    std::fprintf(stderr, "  apsr: ref=0x%08x got=0x%08x\n", ref_st.apsr, got_st.apsr);
  }
  for (size_t i = 0; i < 4U; ++i) {
    if (ref_st.d[i] != got_st.d[i]) {
      std::fprintf(stderr, "  d%zu: ref=0x%016" PRIx64 " got=0x%016" PRIx64 "\n", i, ref_st.d[i],
                   got_st.d[i]);
    }
  }
  std::abort();
}

uint32_t encode_a32_b(uint32_t cond, bool link, uintptr_t pc, uintptr_t target) noexcept {
  const int32_t diff = static_cast<int32_t>(target - (pc + 8U)) >> 2;
  return (cond << 28U) | (link ? 0x0b000000U : 0x0a000000U) |
         (static_cast<uint32_t>(diff) & 0x00ffffffU);
}

void fuzz_one_a32(A32Arena& arena, FuzzRng& rng, uint64_t base_seed, uint64_t iter, int mode_filter,
                  FuzzStats* stats) noexcept {
  using namespace yukiihook::arm32;
  stats->total++;

  const bool whole_func = (mode_filter == 2) || (mode_filter == 0 && rng.chance(35, 100));
  const bool has_bl = rng.chance(1, 3);
  const size_t body_len = whole_func ? (4U + rng.uniform(12U)) : (6U + rng.uniform(6U));
  const size_t min_patch = rng.chance(1, 2) ? 4U : 8U;

  uint32_t words[32]{};
  size_t n = 0;
  const size_t prefix_start = has_bl ? 1U : 0U;
  if (has_bl) words[n++] = 0xe1a0800eU;  // mov r8, lr
  const size_t epilogue_idx = prefix_start + body_len;

  for (size_t i = 0; i < body_len; ++i) {
    const size_t idx = prefix_start + i;
    const uintptr_t pc = arena.src_addr + idx * 4U;
    uint32_t w = 0xe320f000U;  // nop
    const uint32_t pick = rng.uniform(100U);
    if (pick < 30U) {
      const uint32_t rd = rng.uniform(8U);
      const uint32_t rn = rng.uniform(8U);
      const uint32_t imm8 = rng.uniform(256U);
      switch (rng.uniform(4U)) {
        case 0:
          w = 0xe2800000U | (rn << 16U) | (rd << 12U) | imm8;
          break;  // add
        case 1:
          w = 0xe2400000U | (rn << 16U) | (rd << 12U) | imm8;
          break;  // sub
        case 2:
          w = 0xe2900000U | (rn << 16U) | (rd << 12U) | imm8;
          break;  // adds
        default:
          w = 0xe2200000U | (rn << 16U) | (rd << 12U) | imm8;
          break;  // eor
      }
    } else if (pick < 45U) {
      // ADD/SUB Rd, PC, #imm8 (PC-relative ALU)
      const uint32_t rd = rng.uniform(8U);
      const uint32_t imm8 = rng.uniform(64U) * 4U;
      w = (rng.chance(1, 2) ? 0xe28f0000U : 0xe24f0000U) | (rd << 12U) | (imm8 & 0xffU);
    } else if (pick < 65U) {
      // LDR Rt, [PC, #+-imm12]
      const uint32_t rt = rng.uniform(8U);
      const uintptr_t tgt =
          (rng.chance(1, 2) ? arena.lit_before : arena.lit_after) + (rng.uniform(32U) * 4U);
      const uintptr_t pc8 = pc + 8U;
      const bool add = tgt >= pc8;
      const uint32_t off = static_cast<uint32_t>(add ? (tgt - pc8) : (pc8 - tgt));
      if (off < 4096U) {
        w = 0xe51f0000U | (add ? 0x00800000U : 0U) | (rt << 12U) | off;
      }
    } else if (pick < 75U) {
      // VLDR Dd, [PC, #+-imm8*4]
      const uint32_t vd = rng.uniform(4U);
      const uintptr_t tgt =
          (rng.chance(1, 2) ? arena.lit_before : arena.lit_after) + (rng.uniform(16U) * 8U);
      const uintptr_t pc8 = pc + 8U;
      const bool add = tgt >= pc8;
      const uint32_t off = static_cast<uint32_t>(add ? (tgt - pc8) : (pc8 - tgt));
      if (off < 1024U && (off & 3U) == 0U) {
        w = 0xed1f0b00U | (add ? 0x00800000U : 0U) | (vd << 12U) | (off >> 2U);
      }
    } else if (pick < 92U && idx + 1U < epilogue_idx) {
      // Forward B / B<cond>
      const size_t fwd = 1U + rng.uniform(static_cast<uint32_t>(epilogue_idx - idx));
      const uintptr_t tgt = arena.src_addr + (idx + fwd) * 4U;
      static constexpr uint32_t kConds[5] = {0xeU, 0x0U, 0x1U, 0xcU, 0xdU};
      w = encode_a32_b(kConds[rng.uniform(5U)], false, pc, tgt);
    } else if (has_bl) {
      w = encode_a32_b(0xeU, true, pc, arena.callee_a32);
    }
    words[n++] = w;
  }
  if (has_bl) words[n++] = 0xe1a0e008U;  // mov lr, r8
  words[n++] = 0xe12fff1eU;              // bx lr

  const size_t sym_bytes = n * 4U;
  std::memcpy(reinterpret_cast<void*>(arena.src_addr), words, sym_bytes);
  flush_icache(reinterpret_cast<void*>(arena.src_addr), sym_bytes);

  const uint32_t dist_sel = rng.uniform(3U);
  const uintptr_t dst_addr =
      dist_sel == 0U ? arena.near_dst : (dist_sel == 1U ? arena.mid_dst : arena.far_dst);

  uint8_t reloc_buf[1024]{};
  size_t reloc_len = 0;
  if (whole_func) {
    WholeFuncPlan wf{};
    if (plan_whole_leaf_function(reinterpret_cast<const uint8_t*>(words), sym_bytes, arena.src_addr,
                                 dst_addr, sizeof(reloc_buf), min_patch, false,
                                 &wf) != Error::None) {
      stats->rejected++;
      return;
    }
    if (emit_whole_leaf_function(wf, arena.src_addr, dst_addr, reloc_buf, sizeof(reloc_buf)) !=
        Error::None) {
      std::fprintf(stderr, "FATAL: A32 whole_func emit failed after plan succeeded!\n");
      std::abort();
    }
    reloc_len = wf.code_size;
  } else {
    Plan p{};
    if (plan(reinterpret_cast<const uint8_t*>(words), sym_bytes, arena.src_addr, dst_addr,
             sizeof(reloc_buf), min_patch, false, &p) != Error::None) {
      stats->rejected++;
      return;
    }
    if (emit(p, arena.src_addr, dst_addr, reloc_buf, sizeof(reloc_buf)) != Error::None) {
      std::fprintf(stderr, "FATAL: A32 prefix emit failed after plan succeeded!\n");
      std::abort();
    }
    reloc_len = p.code_size;
  }

  std::memcpy(reinterpret_cast<void*>(dst_addr), reloc_buf, reloc_len);
  flush_icache(reinterpret_cast<void*>(dst_addr), reloc_len);

  A32State init_st{};
  init_a32_state(rng, &init_st);
  A32State ref_st = init_st;
  A32State got_st = init_st;

  yukiihook_fuzz_run_a32(reinterpret_cast<void*>(arena.src_addr), &ref_st);
  yukiihook_fuzz_run_a32(reinterpret_cast<void*>(dst_addr), &got_st);

  if (!states_equal_a32(ref_st, got_st)) {
    dump_a32_failure(base_seed, iter, false, whole_func, dist_sel,
                     reinterpret_cast<const uint8_t*>(words), sym_bytes, reloc_buf, reloc_len,
                     ref_st, got_st);
  }
  stats->executed++;
  stats->a32_exec++;
  if (whole_func)
    stats->whole_exec++;
  else
    stats->prefix_exec++;
  if (dist_sel == 0U)
    stats->near_exec++;
  else if (dist_sel == 1U)
    stats->mid_exec++;
  else
    stats->far_exec++;
}

void append_hw(uint16_t* hws, size_t* n, uint16_t hw) noexcept { hws[(*n)++] = hw; }
void append_t32(uint16_t* hws, size_t* n, uint16_t hw1, uint16_t hw2) noexcept {
  hws[(*n)++] = hw1;
  hws[(*n)++] = hw2;
}

void fuzz_one_thumb(A32Arena& arena, FuzzRng& rng, uint64_t base_seed, uint64_t iter,
                    int mode_filter, FuzzStats* stats) noexcept {
  using namespace yukiihook::arm32;
  stats->total++;

  const bool whole_func = (mode_filter == 2) || (mode_filter == 0 && rng.chance(35, 100));
  const size_t min_patch = rng.chance(1, 2) ? 4U : 8U;

  uint16_t hws[64]{};
  size_t n = 0;

  // Special case 15%: Thumb-2 TBB [pc, r0] 4-way jump table (exercises ThumbTb32!).
  if (rng.chance(15, 100)) {
    // 0: ands.w r0, r0, #3 -> T32: 0xf000, 0x0003 (4B) -> offset 0
    // 4: tbb [pc, r0] -> 0xe8df, 0xf000 (4B) -> offset 4 (table starts at offset 8!)
    // 8: table bytes: {2, 4, 6, 8} (halfword offsets * 2 from +8 -> +12, +16, +20, +24)
    // 12: movs r1, #11; bx lr
    // 16: movs r1, #22; bx lr
    // 20: movs r1, #33; bx lr
    // 24: movs r1, #44; bx lr
    const bool use_tbh = rng.chance(1, 2);
    if (!use_tbh) {
      append_t32(hws, &n, 0xf000U, 0x0003U);  // +0: and.w r0, r0, #3
      append_t32(hws, &n, 0xe8dfU, 0xf000U);  // +4: tbb [pc, r0]
      append_hw(hws, &n, 0x0402U);            // +8: entries 0->+12 (2*2=4), 1->+16 (4*2=8)
      append_hw(hws, &n, 0x0806U);            // +10: entries 2->+20 (6*2=12), 3->+24 (8*2=16)
      append_hw(hws, &n, 0x210bU);            // +12: movs r1, #11
      append_hw(hws, &n, 0x4770U);            // +14: bx lr
      append_hw(hws, &n, 0x2116U);            // +16: movs r1, #22
      append_hw(hws, &n, 0x4770U);            // +18: bx lr
      append_hw(hws, &n, 0x2121U);            // +20: movs r1, #33
      append_hw(hws, &n, 0x4770U);            // +22: bx lr
      append_hw(hws, &n, 0x212cU);            // +24: movs r1, #44
      append_hw(hws, &n, 0x4770U);            // +26: bx lr
    } else {
      append_t32(hws, &n, 0xf000U, 0x0003U);  // +0: and.w r0, r0, #3
      append_t32(hws, &n, 0xe8dfU, 0xf010U);  // +4: tbh [pc, r0, lsl #1]
      append_hw(hws, &n, 4U);                 // +8: entry 0 -> +8 + 8 = +16
      append_hw(hws, &n, 6U);                 // +10: entry 1 -> +8 + 12 = +20
      append_hw(hws, &n, 8U);                 // +12: entry 2 -> +8 + 16 = +24
      append_hw(hws, &n, 10U);                // +14: entry 3 -> +8 + 20 = +28
      append_hw(hws, &n, 0x2111U);            // +16: movs r1, #17
      append_hw(hws, &n, 0x4770U);            // +18: bx lr
      append_hw(hws, &n, 0x2122U);            // +20: movs r1, #34
      append_hw(hws, &n, 0x4770U);            // +22: bx lr
      append_hw(hws, &n, 0x2133U);            // +24: movs r1, #51
      append_hw(hws, &n, 0x4770U);            // +26: bx lr
      append_hw(hws, &n, 0x2144U);            // +28: movs r1, #68
      append_hw(hws, &n, 0x4770U);            // +30: bx lr
    }
  } else {
    // General weighted Thumb-2 generator (T16 ALU, LDR.N, ADR.N, ADD Rd,PC, T32 LDR.W, ADR.W,
    // VLDR, CBZ/CBNZ, B.N, B<cond>.N, IT blocks with PC-rel & predicated BX LR).
    const size_t body_ops = 4U + rng.uniform(8U);
    struct PatchSite {
      size_t hw_idx;
      uint8_t kind;  // 0=b.n, 1=bcond.n, 2=cbz/cbnz
      uint8_t extra;
    };
    PatchSite patches[16]{};
    size_t npatches = 0;

    for (size_t op = 0; op < body_ops && n + 8U < 56U; ++op) {
      const uintptr_t pc = arena.src_addr + n * 2U;
      const uint32_t pick = rng.uniform(100U);
      if (pick < 25U) {
        // T16 ALU on r0..r7
        const uint16_t rd = static_cast<uint16_t>(rng.uniform(8U));
        const uint16_t imm8 = static_cast<uint16_t>(rng.uniform(256U));
        switch (rng.uniform(4U)) {
          case 0:
            append_hw(hws, &n, static_cast<uint16_t>(0x3000U | (rd << 8U) | imm8));
            break;
          case 1:
            append_hw(hws, &n, static_cast<uint16_t>(0x3800U | (rd << 8U) | imm8));
            break;
          case 2:
            append_hw(hws, &n, static_cast<uint16_t>(0x2000U | (rd << 8U) | imm8));
            break;
          default:
            append_hw(hws, &n, static_cast<uint16_t>(0x2800U | (rd << 8U) | imm8));
            break;
        }
      } else if (pick < 40U) {
        // T16 LDR.N Rt, [PC, #imm8*4] or ADR.N Rd, #imm8*4 (forward to lit_after)
        const uint16_t rd = static_cast<uint16_t>(rng.uniform(8U));
        const uintptr_t pc4 = (pc + 4U) & ~uintptr_t{3U};
        const uintptr_t tgt = arena.lit_after + (rng.uniform(16U) * 4U);
        if (tgt >= pc4 && ((tgt - pc4) >> 2U) < 256U) {
          const uint16_t imm8 = static_cast<uint16_t>((tgt - pc4) >> 2U);
          const uint16_t base = rng.chance(1, 2) ? 0x4800U : 0xa000U;
          append_hw(hws, &n, static_cast<uint16_t>(base | (rd << 8U) | imm8));
        } else {
          append_hw(hws, &n, 0xbf00U);
        }
      } else if (pick < 52U) {
        // T32 LDR.W Rt, [PC, #+-imm12]
        const uint16_t rt = static_cast<uint16_t>(rng.uniform(8U));
        const uintptr_t pc4 = (pc + 4U) & ~uintptr_t{3U};
        const uintptr_t tgt =
            (rng.chance(1, 2) ? arena.lit_before : arena.lit_after) + (rng.uniform(16U) * 4U);
        const bool add = tgt >= pc4;
        const uint32_t off = static_cast<uint32_t>(add ? (tgt - pc4) : (pc4 - tgt));
        if (off < 4096U) {
          append_t32(hws, &n, add ? 0xf8dfU : 0xf85fU,
                     static_cast<uint16_t>((rt << 12U) | (off & 0xfffU)));
        } else {
          append_hw(hws, &n, 0xbf00U);
        }
      } else if (pick < 62U) {
        // T32 ADR.W Rd, #+-imm12 (ADDW/SUBW Rd, PC, #imm12)
        const uint16_t rd = static_cast<uint16_t>(rng.uniform(8U));
        const uint32_t off = rng.uniform(512U) * 4U;
        const uint16_t i_bit = static_cast<uint16_t>((off >> 11U) & 1U);
        const uint16_t imm3 = static_cast<uint16_t>((off >> 8U) & 7U);
        const uint16_t imm8 = static_cast<uint16_t>(off & 0xffU);
        const uint16_t hw1 =
            static_cast<uint16_t>((rng.chance(1, 2) ? 0xf20fU : 0xf2afU) | (i_bit << 10U));
        const uint16_t hw2 = static_cast<uint16_t>((imm3 << 12U) | (rd << 8U) | imm8);
        append_t32(hws, &n, hw1, hw2);
      } else if (pick < 70U) {
        // T16 ADD Rd, PC (0x4478 | rd)
        const uint16_t rd = static_cast<uint16_t>(rng.uniform(8U));
        append_hw(hws, &n, static_cast<uint16_t>(0x4478U | rd));
      } else if (pick < 86U) {
        // IT block! Mix of pure-copy IT, IT with PC-rel LDR.W, and IT with predicated BX LR!
        const uint32_t it_kind = rng.uniform(3U);
        const uint16_t cond = static_cast<uint16_t>(rng.uniform(2U));  // 0=eq, 1=ne
        if (it_kind == 0U) {
          // ITE <cond>; add<cond> r0, #5; mov<inv> r1, #9
          const uint16_t mask = (cond & 1U) ? 0x04U : 0x0cU;  // ITE
          append_hw(hws, &n, static_cast<uint16_t>(0xbf00U | (cond << 4U) | mask));
          append_hw(hws, &n, 0x3005U);
          append_hw(hws, &n, 0x2109U);
        } else if (it_kind == 1U) {
          // IT <cond>; ldr<cond>.w r2, [pc, #off] (PC-rel inside IT!)
          append_hw(hws, &n, static_cast<uint16_t>(0xbf08U | (cond << 4U)));
          const uintptr_t ipc = arena.src_addr + n * 2U;
          const uintptr_t pc4 = (ipc + 4U) & ~uintptr_t{3U};
          const uintptr_t tgt = arena.lit_after + (rng.uniform(16U) * 4U);
          const uint32_t off = static_cast<uint32_t>(tgt - pc4);
          append_t32(hws, &n, 0xf8dfU, static_cast<uint16_t>((2U << 12U) | (off & 0xfffU)));
        } else {
          // ITE <cond>; sub<cond> r0, #1; bx<inv> lr (conditional return inside IT!)
          const uint16_t mask = (cond & 1U) ? 0x04U : 0x0cU;
          append_hw(hws, &n, static_cast<uint16_t>(0xbf00U | (cond << 4U) | mask));
          append_hw(hws, &n, 0x3801U);
          append_hw(hws, &n, 0x4770U);
        }
      } else if (npatches < 16U) {
        // Forward branch placeholder (patched to point to epilogue `bx lr` so guaranteed valid!)
        const uint8_t bk = static_cast<uint8_t>(rng.uniform(3U));
        uint8_t extra = 0;
        if (bk == 1U) extra = static_cast<uint8_t>(rng.uniform(2U));  // eq / ne
        if (bk == 2U) extra = static_cast<uint8_t>((rng.uniform(2U) << 3U) | rng.uniform(8U));
        patches[npatches++] = {n, bk, extra};
        append_hw(hws, &n, 0xbf00U);
      } else {
        append_hw(hws, &n, 0xbf00U);
      }
    }

    const size_t ep_hw = n;
    append_hw(hws, &n, 0x4770U);  // bx lr

    // Patch forward branches to epilogue (always valid Thumb instruction boundary!).
    for (size_t k = 0; k < npatches; ++k) {
      const size_t idx = patches[k].hw_idx;
      const int32_t byte_diff = static_cast<int32_t>((ep_hw - idx) * 2U) - 4;
      if (byte_diff < 0 || (byte_diff & 1) != 0) continue;
      if (patches[k].kind == 0U && byte_diff <= 2046) {
        hws[idx] =
            static_cast<uint16_t>(0xe000U | ((static_cast<uint32_t>(byte_diff) >> 1U) & 0x7ffU));
      } else if (patches[k].kind == 1U && byte_diff <= 254) {
        hws[idx] = static_cast<uint16_t>(0xd000U | (uint16_t{patches[k].extra} << 8U) |
                                         ((static_cast<uint32_t>(byte_diff) >> 1U) & 0xffU));
      } else if (patches[k].kind == 2U && byte_diff >= 0 && byte_diff <= 126) {
        const uint16_t nz = (patches[k].extra >> 3U) & 1U;
        const uint16_t rn = patches[k].extra & 7U;
        const uint32_t imm6 = static_cast<uint32_t>(byte_diff) >> 1U;
        hws[idx] = static_cast<uint16_t>(0xb100U | (nz << 11U) | ((imm6 & 0x20U) << 4U) |
                                         ((imm6 & 0x1fU) << 3U) | rn);
      }
    }
  }

  const size_t sym_bytes = n * 2U;
  std::memcpy(reinterpret_cast<void*>(arena.src_addr), hws, sym_bytes);
  flush_icache(reinterpret_cast<void*>(arena.src_addr), sym_bytes);

  const uint32_t dist_sel = rng.uniform(3U);
  const uintptr_t dst_addr =
      dist_sel == 0U ? arena.near_dst : (dist_sel == 1U ? arena.mid_dst : arena.far_dst);

  uint8_t reloc_buf[1024]{};
  size_t reloc_len = 0;
  if (whole_func) {
    WholeFuncPlan wf{};
    if (plan_whole_leaf_function(reinterpret_cast<const uint8_t*>(hws), sym_bytes, arena.src_addr,
                                 dst_addr, sizeof(reloc_buf), min_patch, true,
                                 &wf) != Error::None) {
      stats->rejected++;
      return;
    }
    if (emit_whole_leaf_function(wf, arena.src_addr, dst_addr, reloc_buf, sizeof(reloc_buf)) !=
        Error::None) {
      std::fprintf(stderr, "FATAL: Thumb2 whole_func emit failed after plan succeeded!\n");
      std::abort();
    }
    reloc_len = wf.code_size;
  } else {
    Plan p{};
    if (plan(reinterpret_cast<const uint8_t*>(hws), sym_bytes, arena.src_addr, dst_addr,
             sizeof(reloc_buf), min_patch, true, &p) != Error::None) {
      stats->rejected++;
      return;
    }
    if (emit(p, arena.src_addr, dst_addr, reloc_buf, sizeof(reloc_buf)) != Error::None) {
      std::fprintf(stderr, "FATAL: Thumb2 prefix emit failed after plan succeeded!\n");
      std::abort();
    }
    reloc_len = p.code_size;
  }

  std::memcpy(reinterpret_cast<void*>(dst_addr), reloc_buf, reloc_len);
  flush_icache(reinterpret_cast<void*>(dst_addr), reloc_len);

  A32State init_st{};
  init_a32_state(rng, &init_st);
  A32State ref_st = init_st;
  A32State got_st = init_st;

  yukiihook_fuzz_run_a32(reinterpret_cast<void*>(arena.src_addr | 1U), &ref_st);
  yukiihook_fuzz_run_a32(reinterpret_cast<void*>(dst_addr | 1U), &got_st);

  if (!states_equal_a32(ref_st, got_st)) {
    dump_a32_failure(base_seed, iter, true, whole_func, dist_sel,
                     reinterpret_cast<const uint8_t*>(hws), sym_bytes, reloc_buf, reloc_len, ref_st,
                     got_st);
  }
  stats->executed++;
  stats->thumb_exec++;
  if (whole_func)
    stats->whole_exec++;
  else
    stats->prefix_exec++;
  if (dist_sel == 0U)
    stats->near_exec++;
  else if (dist_sel == 1U)
    stats->mid_exec++;
  else
    stats->far_exec++;
}

#endif

}  // namespace

#if defined(YUKIIHOOK_FUZZ_LIBFUZZER)
extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  static FuzzStats stats{};
  FuzzRng rng(data, size);
#if defined(__aarch64__)
  static A64Arena arena{};
  static const bool ok = arena.init();
  if (!ok) return 0;
  fuzz_one_a64(arena, rng, 0ULL, stats.total, 0, &stats);
#elif defined(__arm__)
  static A32Arena arena{};
  static const bool ok = arena.init();
  if (!ok) return 0;
  if (rng.chance(1, 2))
    fuzz_one_a32(arena, rng, 0ULL, stats.total, 0, &stats);
  else
    fuzz_one_thumb(arena, rng, 0ULL, stats.total, 0, &stats);
#endif
  return 0;
}
#else
int main(int argc, char** argv) {
  uint64_t iterations = 5000U;
  uint64_t base_seed = 0x59554b4946555a5aULL;
  int arch_filter = 0;  // 0=auto, 1=a32, 2=thumb
  int mode_filter = 0;  // 0=all, 1=prefix, 2=whole_func
  bool single_repro = false;
  uint64_t repro_iter = 0;

  for (int i = 1; i < argc; ++i) {
    if (std::strcmp(argv[i], "--iterations") == 0 && i + 1 < argc) {
      iterations = std::strtoull(argv[++i], nullptr, 0);
    } else if (std::strcmp(argv[i], "--seed") == 0 && i + 1 < argc) {
      base_seed = std::strtoull(argv[++i], nullptr, 0);
    } else if (std::strcmp(argv[i], "--arch") == 0 && i + 1 < argc) {
      const char* a = argv[++i];
      if (std::strcmp(a, "a32") == 0)
        arch_filter = 1;
      else if (std::strcmp(a, "thumb") == 0)
        arch_filter = 2;
    } else if (std::strcmp(argv[i], "--mode") == 0 && i + 1 < argc) {
      const char* m = argv[++i];
      if (std::strcmp(m, "prefix") == 0)
        mode_filter = 1;
      else if (std::strcmp(m, "whole_func") == 0)
        mode_filter = 2;
    } else if (std::strcmp(argv[i], "--repro") == 0 && i + 1 < argc) {
      const char* spec = argv[++i];
      const char* colon = std::strchr(spec, ':');
      if (colon == nullptr) {
        std::fprintf(stderr, "Invalid --repro format; expected <seed>:<iter>\n");
        return 2;
      }
      base_seed = std::strtoull(spec, nullptr, 0);
      repro_iter = std::strtoull(colon + 1, nullptr, 0);
      single_repro = true;
    }
  }

  FuzzStats stats{};
#if defined(__aarch64__)
  (void)arch_filter;
  A64Arena arena{};
  if (!arena.init()) {
    std::fprintf(stderr, "Failed to initialize A64 executable arena\n");
    return 1;
  }
  if (single_repro) {
    FuzzRng rng(mix_seed(base_seed, repro_iter));
    fuzz_one_a64(arena, rng, base_seed, repro_iter, mode_filter, &stats);
  } else {
    for (uint64_t iter = 0; iter < iterations; ++iter) {
      FuzzRng rng(mix_seed(base_seed, iter));
      fuzz_one_a64(arena, rng, base_seed, iter, mode_filter, &stats);
    }
  }
  std::printf("PASS reloc_fuzz [arm64] total=%" PRIu64 " executed=%" PRIu64 " rejected=%" PRIu64
              " (prefix=%" PRIu64 " whole=%" PRIu64 " | near=%" PRIu64 " mid=%" PRIu64
              " far=%" PRIu64 " island=%" PRIu64 ")\n",
              stats.total, stats.executed, stats.rejected, stats.prefix_exec, stats.whole_exec,
              stats.near_exec, stats.mid_exec, stats.far_exec, stats.island_exec);
#elif defined(__arm__)
  A32Arena arena{};
  if (!arena.init()) {
    std::fprintf(stderr, "Failed to initialize ARM32 executable arena\n");
    return 1;
  }
  auto run_one = [&](uint64_t iter) noexcept {
    FuzzRng rng(mix_seed(base_seed, iter));
    const bool do_thumb = (arch_filter == 2) || (arch_filter == 0 && (iter & 1U) != 0U);
    if (do_thumb)
      fuzz_one_thumb(arena, rng, base_seed, iter, mode_filter, &stats);
    else
      fuzz_one_a32(arena, rng, base_seed, iter, mode_filter, &stats);
  };
  if (single_repro) {
    run_one(repro_iter);
  } else {
    for (uint64_t iter = 0; iter < iterations; ++iter) run_one(iter);
  }
  std::printf("PASS reloc_fuzz [arm32] total=%" PRIu64 " executed=%" PRIu64 " rejected=%" PRIu64
              " (a32=%" PRIu64 " thumb=%" PRIu64 " | prefix=%" PRIu64 " whole=%" PRIu64
              " | near=%" PRIu64 " mid=%" PRIu64 " far=%" PRIu64 ")\n",
              stats.total, stats.executed, stats.rejected, stats.a32_exec, stats.thumb_exec,
              stats.prefix_exec, stats.whole_exec, stats.near_exec, stats.mid_exec, stats.far_exec);
#else
  (void)iterations;
  (void)base_seed;
  (void)arch_filter;
  (void)mode_filter;
  (void)single_repro;
  (void)repro_iter;
  (void)stats;
  std::printf("SKIP reloc_fuzz (non-ARM host)\n");
#endif
  return 0;
}
#endif
