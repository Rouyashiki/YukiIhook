// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Rouyashiki <https://rouyashiki.org>

#include <array>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <initializer_list>

#if defined(__linux__) && (defined(__i386__) || defined(__x86_64__))
#include <cpuid.h>
#include <sys/mman.h>
#include <unistd.h>
#endif

#include "arch/arm32.hpp"
#include "arch/arm64.hpp"
#include "arch/x86.hpp"
#include "internal/intel_caller_thunk.hpp"

#define TEST_CHECK(cond)                                                              \
  do {                                                                                \
    if (!(cond)) {                                                                    \
      std::fprintf(stderr, "CHECK FAILED at %s:%d: %s\n", __FILE__, __LINE__, #cond); \
      std::abort();                                                                   \
    }                                                                                 \
  } while (false)

namespace {

namespace x86 = yukiihook::arch::x86;

std::array<uint8_t, sizeof(x86::BlockPlan)> block_plan_bytes(const x86::BlockPlan& plan) {
  std::array<uint8_t, sizeof(x86::BlockPlan)> bytes{};
  std::memcpy(bytes.data(), &plan, bytes.size());
  return bytes;
}

std::array<uint8_t, sizeof(x86::WholeFuncPlan)> whole_plan_bytes(const x86::WholeFuncPlan& plan) {
  std::array<uint8_t, sizeof(x86::WholeFuncPlan)> bytes{};
  std::memcpy(bytes.data(), &plan, bytes.size());
  return bytes;
}

#if defined(__linux__) && (defined(__i386__) || defined(__x86_64__))
void test_native_whole_function_execution() {
  using namespace x86;
  constexpr Mode mode = sizeof(uintptr_t) == 8U ? Mode::kX64 : Mode::kX86;
  const long size = sysconf(_SC_PAGESIZE);
  TEST_CHECK(size > 0);
  const size_t page = static_cast<size_t>(size);
  auto* memory = static_cast<uint8_t*>(
      mmap(nullptr, page * 2U, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0));
  TEST_CHECK(memory != MAP_FAILED);
  auto* original = memory + 64U;
  auto* moved = memory + page + 64U;
  const uint8_t code[] = {0xf3, 0x0f, 0x1e, mode == Mode::kX64 ? uint8_t{0xfa} : uint8_t{0xfb},
                          0xe8, 0x01, 0x00, 0x00,
                          0x00, 0xc3, 0xb8, 0xa1,
                          0x01, 0x00, 0x00, 0xc3};
  std::memcpy(original, code, sizeof(code));
  WholeFuncPlan plan{};
  TEST_CHECK(
      plan_whole_function(mode, original, sizeof(code), reinterpret_cast<uintptr_t>(original),
                          reinterpret_cast<uintptr_t>(moved), {}, false, &plan) == Error::kNone &&
      plan.has_calls && plan.has_internal_calls);
  TEST_CHECK(emit_whole_function(plan, moved, page - 64U) == Error::kNone);
  TEST_CHECK(mprotect(memory, page * 2U, PROT_READ | PROT_EXEC) == 0);
  using Entry = uint32_t (*)();
  TEST_CHECK(reinterpret_cast<Entry>(original)() == 417U &&
             reinterpret_cast<Entry>(moved)() == 417U);
  TEST_CHECK(munmap(memory, page * 2U) == 0);
}
#endif

#if defined(__linux__) && defined(__i386__)
struct X86ExecSlab {
  struct Reader {
    uintptr_t begin, end;
  } reader{};
  uint8_t* mem = nullptr;
  size_t ps = 0U, pages = 0U;

  void init(size_t total_pages, size_t readable_pages, x86::BlockPolicy& policy) {
    const long sz = sysconf(_SC_PAGESIZE);
    TEST_CHECK(sz > 0);
    ps = static_cast<size_t>(sz);
    pages = total_pages;
    mem = static_cast<uint8_t*>(mmap(nullptr, ps * total_pages, PROT_READ | PROT_WRITE,
                                     MAP_PRIVATE | MAP_ANONYMOUS, -1, 0));
    TEST_CHECK(mem != MAP_FAILED);
    reader = {addr(mem), addr(mem + ps * readable_pages)};
    policy.read_code_user = &reader;
    policy.read_code = [](uint64_t pc, uint8_t* out, size_t n, void* u) {
      const auto& b = *static_cast<Reader*>(u);
      if (pc < b.begin || pc > b.end || n > b.end - pc) return false;
      std::memcpy(out, reinterpret_cast<const void*>(static_cast<uintptr_t>(pc)), n);
      return true;
    };
  }
  static uintptr_t addr(const volatile void* p) { return reinterpret_cast<uintptr_t>(p); }
  void protect(size_t off_pages, size_t count_pages, int prot) const {
    TEST_CHECK(mprotect(mem + off_pages * ps, count_pages * ps, prot) == 0);
  }
  void release() const { TEST_CHECK(munmap(mem, pages * ps) == 0); }
};

void test_i386_pointer_cell_execution() {
  using namespace x86;
  BlockPolicy policy{};
  policy.position_independent = policy.allow_indirect_far = policy.notrack_direct_far = true;
  X86ExecSlab slab;
  slab.init(3U, 1U, policy);
  auto *original = slab.mem + 64U, *wrapper = slab.mem + 128U, *first = slab.mem + 512U,
       *second = slab.mem + 768U, *relocated = slab.mem + slab.ps, *moved = relocated + 128U;
  auto* cells = reinterpret_cast<uint32_t*>(slab.mem + slab.ps * 2U);
  volatile uint32_t observed[10]{};
  constexpr uint8_t endbr[] = {0xf3, 0x0f, 0x1e, 0xfb};
  for (unsigned variant = 0; variant != 2U; ++variant) {
    uint8_t* c = variant == 0U ? first : second;
    auto push = [&](const uint8_t* b, size_t n) { std::memcpy(c, b, n), c += n; };
    auto word = [&](uint32_t v) { push(reinterpret_cast<const uint8_t*>(&v), 4U); };
    push(endbr, sizeof(endbr));
    for (unsigned reg = 0; reg != 8U; ++reg) {
      *c++ = 0x89U, *c++ = static_cast<uint8_t>((reg << 3U) | 5U);
      word(slab.addr(&observed[reg]));
    }
    const uint8_t tail1[] = {0x9c, 0x8f, 0x05}, tail2[] = {0x8b, 0x04, 0x24, 0xa3};
    const uint8_t sum[] = {0x8b, 0x44, 0x24, 0x08, 0x03, 0x44, 0x24, 0x0c, 0x83, 0xc0};
    push(tail1, sizeof(tail1)), word(slab.addr(&observed[8]));
    push(tail2, sizeof(tail2)), word(slab.addr(&observed[9]));
    push(sum, sizeof(sum));
    *c++ = static_cast<uint8_t>(variant * 7U), *c = 0xc3U;
  }
  std::memcpy(original, endbr, sizeof(endbr)), original[4] = 0xe8U, original[9] = 0xc3U;
  const uint32_t delta = slab.addr(first) - slab.addr(original + 9U);
  std::memcpy(original + 5U, &delta, 4U);
  uint8_t* c = wrapper;
  auto push = [&](const uint8_t* b, size_t n) { std::memcpy(c, b, n), c += n; };
  const uint8_t prefix[] = {0x53, 0x56, 0x57, 0x55, 0xff, 0x74, 0x24, 0x18, 0xff, 0x74, 0x24, 0x18};
  push(endbr, sizeof(endbr)), push(prefix, sizeof(prefix));
  uint32_t expected[8]{};
  for (unsigned reg = 0; reg != 8U; ++reg) {
    if (reg == 4U) continue;
    expected[reg] = 0x11223340U + reg;
    *c++ = static_cast<uint8_t>(0xb8U + reg);
    std::memcpy(c, &expected[reg], 4U), c += 4U;
  }
  const uint8_t mid[] = {0x38, 0xc0, 0xf9, 0xff, 0x15};
  const uint8_t suffix[] = {0x83, 0xc4, 0x08, 0x5d, 0x5f, 0x5e, 0x5b, 0xc3};
  const uint32_t entry_cell = slab.addr(cells);
  push(mid, sizeof(mid)), std::memcpy(c, &entry_cell, 4U), c += 4U, push(suffix, sizeof(suffix));
  BlockPointerCells bindings{{slab.addr(cells + 1U)}, slab.addr(cells + 2U)};
  BlockPlan plan{};
  TEST_CHECK(plan_block(Mode::kX86, original + 4U, 5U, slab.addr(original + 4U),
                        slab.addr(relocated), 5U, policy, bindings, &plan) == Error::kNone &&
             emit_block(plan, relocated, 128U) == Error::kNone &&
             emit_block(plan, moved, 128U) == Error::kNone &&
             std::memcmp(relocated, moved, plan.code_size) == 0);
  auto invalid = bindings;
  invalid.resume = slab.addr(original + 4U);
  const auto saved = block_plan_bytes(plan);
  TEST_CHECK(plan_block(Mode::kX86, original + 4U, 5U, slab.addr(original + 4U),
                        slab.addr(relocated), 5U, policy, invalid,
                        &plan) == Error::kInvalidArgument &&
             block_plan_bytes(plan) == saved);
  slab.protect(0U, 2U, PROT_READ | PROT_EXEC);
  using Entry = uint32_t (*)(uint32_t, uint32_t);
  const auto run = [&](uint8_t* entry, uint8_t* target, uint32_t result) {
    slab.protect(2U, 1U, PROT_READ | PROT_WRITE);
    cells[0] = slab.addr(entry), cells[1] = slab.addr(target), cells[2] = slab.addr(original + 9U);
    slab.protect(2U, 1U, PROT_READ);
    TEST_CHECK(reinterpret_cast<Entry>(wrapper)(17U, 29U) == result);
    for (unsigned reg = 0; reg != 8U; ++reg)
      if (reg != 4U) TEST_CHECK(observed[reg] == expected[reg]);
    TEST_CHECK((observed[8] & 0x8d5U) == 0x45U &&
               observed[9] == slab.addr(entry) + (entry == original ? 9U : 11U));
  };
  run(original, first, 46U), run(relocated, first, 46U), run(moved, first, 46U),
      run(relocated, second, 53U);
  slab.release();
}

void test_i386_pc_thunk_execution() {
  using namespace x86;
  BlockPolicy policy{};
  X86ExecSlab slab;
  slab.init(3U, 2U, policy);
  slab.protect(2U, 1U, PROT_NONE);
  uint8_t* const original = slab.mem + 128U;
  uint8_t* const relocated = slab.mem + 512U;
  using Entry = uint32_t (*)();
  for (unsigned mod : {0U, 2U}) {
    slab.protect(0U, 2U, PROT_READ | PROT_WRITE);
    uint8_t* const thunk = slab.mem + slab.ps + 128U;
    const uint8_t entry[] = {0xf3, 0x0f, 0x1e, 0xfb, 0xe8, 0, 0, 0, 0, 0xc3};
    std::memcpy(original, entry, sizeof(entry));
    const uint32_t call_delta = slab.addr(thunk) - slab.addr(original + 9U);
    std::memcpy(original + 5U, &call_delta, sizeof(call_delta));
    size_t n = 0U;
    thunk[n++] = 0x8bU, thunk[n++] = static_cast<uint8_t>((mod << 6U) | 4U), thunk[n++] = 0x24U;
    if (mod == 2U) std::memset(thunk + n, 0, 4U), n += 4U;
    thunk[n] = 0xc3U;
    BlockPlan plan{};
    TEST_CHECK(plan_block(Mode::kX86, original + 4U, 5U, slab.addr(original + 4U),
                          slab.addr(relocated), 5U, policy, &plan) == Error::kNone &&
               plan.instructions[0].form == BlockForm::kPcThunk &&
               emit_block(plan, relocated, slab.ps - 512U) == Error::kNone);
    slab.protect(0U, 2U, PROT_READ | PROT_EXEC);
    unsigned eax, ebx, ecx, edx;
    const uint32_t expected = slab.addr(original + 9U);
    TEST_CHECK(__get_cpuid(0U, &eax, &ebx, &ecx, &edx) != 0 &&
               reinterpret_cast<Entry>(original)() == expected &&
               reinterpret_cast<Entry>(relocated)() == expected);
  }
  slab.protect(0U, 2U, PROT_READ | PROT_WRITE);
  const uint8_t nonpure[] = {0x8b, 0x04, 0x24, 0x90, 0xc3};
  std::memcpy(slab.mem + slab.ps + 128U, nonpure, sizeof(nonpure));
  BlockPlan rejected{};
  rejected.count = 0xffU;
  TEST_CHECK(plan_block(Mode::kX86, original + 4U, 5U, slab.addr(original + 4U),
                        slab.addr(relocated), 5U, policy,
                        &rejected) == Error::kUnsupportedInstruction &&
             rejected.count == 0xffU);
  slab.protect(0U, 2U, PROT_READ | PROT_EXEC);
  TEST_CHECK(reinterpret_cast<Entry>(original)() == slab.addr(original + 9U));
  slab.protect(0U, 2U, PROT_READ | PROT_WRITE);
  uint8_t* const callee = slab.mem + 2U * slab.ps - 3U;
  const uint8_t normal_callee[] = {0x8b, 0xc0, 0xc3};
  const uint8_t normal_entry[] = {0xf3, 0x0f, 0x1e, 0xfb, 0xb8, 42, 0,   0,
                                  0,    0xe8, 0,    0,    0,    0,  0xc3};
  std::memcpy(callee, normal_callee, sizeof(normal_callee));
  std::memcpy(original, normal_entry, sizeof(normal_entry));
  const uint32_t normal_delta = slab.addr(callee) - slab.addr(original + 14U);
  std::memcpy(original + 10U, &normal_delta, sizeof(normal_delta));
  BlockPlan normal{};
  TEST_CHECK(plan_block(Mode::kX86, original + 4U, 10U, slab.addr(original + 4U),
                        slab.addr(relocated), 10U, policy, &normal) == Error::kNone &&
             normal.instructions[1].form == BlockForm::kCall &&
             emit_block(normal, relocated, slab.ps - 512U) == Error::kNone);
  slab.protect(0U, 2U, PROT_READ | PROT_EXEC);
  TEST_CHECK(reinterpret_cast<Entry>(original)() == 42U &&
             reinterpret_cast<Entry>(relocated)() == 42U);
  slab.release();
}
#endif

x86::DecodedInsn decode_x86(x86::Mode mode, std::initializer_list<uint8_t> bytes,
                            uint64_t pc = 0x1000U) {
  x86::DecodedInsn d{};
  d.length = 0xff;
  for (size_t n = 0; n < bytes.size(); ++n) {
    TEST_CHECK(x86::decode_one(mode, bytes.begin(), n, pc, &d) == x86::Error::kTruncated);
    TEST_CHECK(d.length == 0xff);
  }
  TEST_CHECK(x86::decode_one(mode, bytes.begin(), bytes.size(), pc, &d) == x86::Error::kNone);
  TEST_CHECK(d.length == bytes.size());
  return d;
}

void test_x86_instruction_widths() {
  using namespace x86;
  constexpr Mode i386 = Mode::kX86, x64 = Mode::kX64;
  for (uint8_t byte : {uint8_t{0x40}, uint8_t{0x4f}})
    TEST_CHECK(decode_x86(i386, {byte}).opcode == byte &&
               decode_x86(x64, {byte, 0x90}).opcode == 0x90);
  for (uint8_t op : {uint8_t{0xb8}, uint8_t{0xbf}})
    TEST_CHECK(decode_x86(i386, {op, 0, 0, 0, 0}).imm_size == 4 &&
               decode_x86(x64, {0x48, op, 0, 0, 0, 0, 0, 0, 0, 0}).imm_size == 8);
  for (uint8_t op : {uint8_t{0xa0}, uint8_t{0xa3}})
    TEST_CHECK(decode_x86(i386, {op, 0, 0, 0, 0}).imm_size == 4 &&
               decode_x86(i386, {0x67, op, 0x12, 0x34}).imm_size == 2 &&
               decode_x86(x64, {op, 0, 0, 0, 0, 0, 0, 0, 0}).imm_size == 8 &&
               decode_x86(x64, {0x67, op, 0, 0, 0, 0}).imm_size == 4);
  for (Mode mode : {i386, x64}) {
    TEST_CHECK(decode_x86(mode, {0xf6, 0xc0, 0x12}).imm_size == 1 &&
               decode_x86(mode, {0x66, 0xf7, 0xc8, 0, 0}).imm_size == 2 &&
               decode_x86(mode, {0xf7, 0xd0}).imm_size == 0);
    for (auto bad :
         {std::initializer_list<uint8_t>{0x66, 0xff, 0x15, 0, 0, 0, 0}, {0x66, 0xff, 0xd0}}) {
      DecodedInsn d{};
      TEST_CHECK(decode_one(mode, bad.begin(), bad.size(), 0x1000, &d) ==
                 Error::kUnsupportedInstruction);
    }
  }
}

void test_x86_layout_and_references() {
  using namespace x86;
  constexpr Mode i386 = Mode::kX86, x64 = Mode::kX64;
  TEST_CHECK(decode_x86(x64, {0x48, 0x66, 0xb8, 0, 0}).imm_size == 2 &&
             decode_x86(x64, {0x66, 0x48, 0x68, 0, 0, 0, 0}).imm_size == 4 &&
             decode_x86(x64, {0x48, 0x66, 0x68, 0, 0}).imm_size == 2 &&
             decode_x86(i386, {0xc4, 0x01}).encoding == Encoding::kLegacy &&
             decode_x86(i386, {0xc5, 0x01}).encoding == Encoding::kLegacy &&
             decode_x86(i386, {0x62, 0x01}).encoding == Encoding::kLegacy &&
             decode_x86(i386, {0x67, 0x8b, 0x06, 0x34, 0x12}).target == 0x1234 &&
             decode_x86(i386, {0xa1, 0x12, 0x34, 0, 0}).is_pointer_load &&
             decode_x86(x64, {0xa1, 0, 0, 0, 0, 0, 0, 0, 1}).target == (uint64_t{1} << 56));
  for (Mode mode : {i386, x64}) {
    auto v = decode_x86(mode, {0xc4, 0xe3, 0x79, 0x08, 0x05, 8, 0, 0, 0, 2});
    TEST_CHECK(decode_x86(mode, {0xc5, 0xf8, 0x77}).encoding == Encoding::kVex && v.map == 3 &&
               v.disp_offset == 5 && v.imm_offset == 9 && v.target == (mode == x64 ? 0x1012U : 8U));
    v = decode_x86(mode, {0x62, 0xf1, 0x7c, 0x48, 0x58, 0x05, 8, 0, 0, 0});
    TEST_CHECK(v.encoding == Encoding::kEvex && v.disp_offset == 6 &&
               v.is_rip_relative == (mode == x64) &&
               decode_x86(mode, {0xf3, 0x0f, 0x1e, 0xfb}).is_endbr == (mode == i386) &&
               decode_x86(mode, {0xf3, 0x0f, 0x1e, 0xfa}).is_endbr == (mode == x64));
  }
  auto call = decode_x86(x64, {0xff, 0x15, 0x10, 0, 0, 0});
  TEST_CHECK(decode_x86(x64, {0x81, 0x3d, 0xfc, 0xff, 0xff, 0xff, 1, 2, 3, 4}).target == 0x1006 &&
             decode_x86(x64, {0x67, 0x48, 0x8d, 0x05, 1, 0, 0, 0}, UINT32_MAX - 3U).target == 5 &&
             decode_x86(x64, {0x8b, 0x04, 0x25, 0xf0, 0xff, 0xff, 0xff}).target ==
                 UINT64_MAX - 15 &&
             decode_x86(x64, {0x64, 0x48, 0x8b, 0x05, 0, 0, 0, 0}).reference == Reference::kNone &&
             decode_x86(i386, {0x66, 0xe9, 2, 0}, 0xfffffffcu).target == 2 &&
             call.is_pointer_load && call.reference == Reference::kCall && call.target == 0x1016);
  DecodedInsn d{};
  for (auto bytes : {std::initializer_list<uint8_t>{0xf3, 0xc5, 0xf8, 0x77},
                     {0x66, 0xe9, 0, 0},
                     {0xff, 0x18},
                     {0xf0, 0x89, 0x00},
                     {0x60}}) {
    TEST_CHECK(decode_one(x64, bytes.begin(), bytes.size(), 0, &d) ==
               Error::kUnsupportedInstruction);
  }
  uint8_t prefixes[16];
  std::memset(prefixes, 0x66, sizeof(prefixes));
  prefixes[14] = 0x90;
  TEST_CHECK(decode_one(x64, prefixes, sizeof(prefixes), 0, &d) == Error::kNone && d.length == 15);
  prefixes[14] = 0x66, prefixes[15] = 0x90;
  TEST_CHECK(decode_one(x64, prefixes, sizeof(prefixes), 0, &d) == Error::kUnsupportedInstruction);
}

void test_x86_movbe_and_crc32() {
  using namespace x86;
  for (const auto mode : {Mode::kX86, Mode::kX64}) {
    for (auto bytes : {std::initializer_list<uint8_t>{0x66, 0x0f, 0x38, 0xf0, 0x15, 37, 0, 0, 0},
                       {0xf2, 0x66, 0x0f, 0x38, 0xf1, 0x0d, 37, 0, 0, 0}}) {
      const auto d = decode_x86(mode, bytes);
      TEST_CHECK(d.reference == Reference::kMemory && !d.is_pointer_load &&
                 d.target == (mode == Mode::kX64 ? 0x1000 + bytes.size() + 37 : 37));
    }
    DecodedInsn out{};
    out.length = 0xff;
    TEST_CHECK(decode_one(mode, std::initializer_list<uint8_t>{0x0f, 0x38, 0xf0, 0xc6}.begin(), 4U,
                          0, &out) == Error::kUnsupportedInstruction);
  }
  TEST_CHECK(decode_x86(Mode::kX64, {0xf2, 0x48, 0x0f, 0x38, 0xf1, 5, 37, 0, 0, 0}).target ==
             0x102f);
}

void test_x86_packed_integer_operands() {
  using namespace x86;
  DecodedInsn result{};
  for (const Mode mode : {Mode::kX86, Mode::kX64}) {
    auto evex = decode_x86(mode, {0x62, 0xf1, 0x7f, 0xcb, 0x6f, 0x0d, 0x25, 0, 0, 0});
    TEST_CHECK(evex.encoding == Encoding::kEvex && evex.reference == Reference::kMemory &&
               evex.target == (mode == Mode::kX64 ? 0x102fU : 0x25U));
    for (auto bad : {std::initializer_list<uint8_t>{0x66, 0x0f, 0xd7, 0x00},
                     {0xc5, 0xe2, 0x6f, 0x00},
                     {0x62, 0xf1, 0x7e, 0xc8, 0x6f, 0x00},
                     {0x62, 0xf1, 0x6d, 0x58, 0x74, 0x00}})
      TEST_CHECK(decode_one(mode, bad.begin(), bad.size(), 0, &result) ==
                 Error::kUnsupportedInstruction);
  }
  const uint8_t high_source[] = {0x62, 0xf1, 0x6d, 0x40, 0x76, 0xc0};
  TEST_CHECK(decode_one(Mode::kX64, high_source, sizeof(high_source), 0, &result) == Error::kNone &&
             decode_one(Mode::kX86, high_source, sizeof(high_source), 0, &result) ==
                 Error::kUnsupportedInstruction);
}

void test_x86_floating_moves() {
  using namespace x86;
  DecodedInsn result{};
  const uint8_t evex_er[] = {0x62, 0xf1, 0x74, 0x78, 0x58, 0xc2};
  for (Mode mode : {Mode::kX86, Mode::kX64}) {
    for (auto bytes : {std::initializer_list<uint8_t>{0x62, 0xf1, 0xfd, 0xcb, 0x28, 5, 7, 0, 0, 0},
                       {0x62, 0xf1, 0xff, 0x29, 0x11, 5, 7, 0, 0, 0}})
      TEST_CHECK(decode_x86(mode, bytes).target == (mode == Mode::kX64 ? 0x1011U : 7U));
    for (auto bad : {std::initializer_list<uint8_t>{0xc5, 0xea, 0x11, 0x00},
                     {0x62, 0xf1, 0x7c, 0x58, 0x10, 0x00},
                     {0x62, 0xf1, 0x7c, 0xca, 0x29, 0x00},
                     {0x62, 0xf2, 0x7d, 0x48, 0x17, 0x00}})
      TEST_CHECK(decode_one(mode, bad.begin(), bad.size(), 0, &result) ==
                 Error::kUnsupportedInstruction);
    TEST_CHECK(decode_one(mode, evex_er, sizeof(evex_er), 0, &result) == Error::kNone &&
               result.encoding == Encoding::kEvex &&
               decode_x86(mode, {0x0f, 0x28, 0x05, 7, 0, 0, 0}).memory_size == 16U &&
               decode_x86(mode, {0x0f, 0x6f, 0x05, 7, 0, 0, 0}).memory_size == 8U);
  }
}

void test_x86_relative_operands() {
  using namespace x86;
  constexpr uint8_t cmp[] = {0x81, 0x3d, 0x80, 0, 0, 0, 0x78, 0x56, 0x34, 0x12};
  const uint8_t expected[] = {0x81, 0x3d, 0x80, 0xff, 0xff, 0xff, 0x78, 0x56, 0x34, 0x12};
  uint8_t out[sizeof(cmp)]{}, overlap[] = {0x67, 0xe3, 0xfd, 0xcc};
  TEST_CHECK(rebase_relative_operand(Mode::kX64, cmp, sizeof(cmp), 0x1000, 0x1100, out,
                                     sizeof(out)) == Error::kNone &&
             std::memcmp(out, expected, sizeof(out)) == 0 &&
             rebase_relative_operand(Mode::kX64, cmp, sizeof(cmp), 0x1000, 0x400001000ULL, out,
                                     sizeof(out)) == Error::kUnreachable &&
             rebase_relative_operand(Mode::kX64, cmp, sizeof(cmp), 0, 0, out, sizeof(out) - 1) ==
                 Error::kInsufficientCapacity &&
             rebase_relative_operand(Mode::kX64, overlap, 3, 0x1000, 0xff0, overlap + 1, 3) ==
                 Error::kNone &&
             overlap[3] == 13);
  const uint8_t branch[] = {0xe9, 0, 0, 0, 0};
  constexpr uint64_t pc = 0x200000000ULL;
  for (uint64_t new_pc : {pc - INT32_MAX, pc + uint64_t{0x80000000}}) {
    DecodedInsn d{};
    TEST_CHECK(rebase_relative_operand(Mode::kX64, branch, sizeof(branch), pc, new_pc, out,
                                       sizeof(out)) == Error::kNone &&
               decode_one(Mode::kX64, out, sizeof(branch), new_pc, &d) == Error::kNone &&
               d.target == pc + sizeof(branch));
  }
  TEST_CHECK(rebase_relative_operand(Mode::kX64, branch, sizeof(branch), pc, pc + 0x80000001ULL,
                                     out, sizeof(out)) == Error::kUnreachable);

  uint8_t block[] = {0x90, 0x90, 0xb8, 0xeb, 0xfc, 0, 0, 0xeb, 0xf7};
  bool found = true;
  for (Mode mode : {Mode::kX64, Mode::kX86}) {
    block[8] = 0xf7;
    TEST_CHECK(has_interior_branch(mode, block, sizeof(block), 0xfffffffeU, 0, 2, &found) ==
                   Error::kNone &&
               !found);
    block[8] = 0xf8;
    const uint8_t endbr_modrm = mode == Mode::kX64 ? 0xfa : 0xfb;
    const uint8_t endbr_entry_jmp[] = {0xf3, 0x0f, 0x1e, endbr_modrm, 0xeb, 0xfa},
                  endbr_head_loop[] = {0xf3, 0x0f, 0x1e, endbr_modrm, 0xeb, 0xfe};
    PatchHazards hazards{};
    TEST_CHECK(has_interior_branch(mode, block, sizeof(block), 0xfffffffeU, 0, 2, &found) ==
                   Error::kNone &&
               found &&
               scan_patch_hazards(mode, endbr_entry_jmp, sizeof(endbr_entry_jmp), 0x1000, 4, 2,
                                  &hazards) == Error::kNone &&
               !hazards.interior_branch && !hazards.memory_overlap &&
               scan_patch_hazards(mode, endbr_head_loop, sizeof(endbr_head_loop), 0x1000, 4, 2,
                                  &hazards) == Error::kNone &&
               hazards.interior_branch);
  }
}

void test_x86_scan_patch_hazards() {
  using namespace x86;
  auto put32_le = [](uint8_t* p, uint32_t v) {
    for (unsigned i = 0; i < 4U; ++i) p[i] = static_cast<uint8_t>(v >> (8U * i));
  };
  struct Span {
    uint64_t pc;
    const uint8_t* data;
    size_t size;
  };
  auto check_reader = [](uint64_t addr, uint8_t* out, size_t n, void* user) {
    const auto* s = static_cast<const Span*>(user);
    if (addr < s->pc || addr - s->pc > s->size || n > s->size - (addr - s->pc)) return false;
    return std::memcpy(out, s->data + (addr - s->pc), n), true;
  };
  struct WidthCase {
    Mode mode;
    uint8_t bytes[10];
    uint8_t len;
    Error err;
    Reference ref;
    uint8_t mem_sz;
    bool ptr_load;
  };
  const WidthCase width_cases[] = {
      {Mode::kX64, {0x0f, 0xb6, 0x05, 0, 0, 0, 0}, 7, Error::kNone, Reference::kMemory, 1, false},
      {Mode::kX64, {0x0f, 0xb7, 0x05, 0, 0, 0, 0}, 7, Error::kNone, Reference::kMemory, 2, false},
      {Mode::kX64, {0x8b, 0x05, 0, 0, 0, 0}, 6, Error::kNone, Reference::kMemory, 4, false},
      {Mode::kX64, {0x48, 0x8b, 0x05, 0, 0, 0, 0}, 7, Error::kNone, Reference::kMemory, 8, true},
      {Mode::kX64, {0x66, 0x63, 0x05, 0, 0, 0, 0}, 7, Error::kNone, Reference::kMemory, 4, false},
      {Mode::kX86, {0x66, 0x63, 0x05, 0, 0, 0, 0}, 7, Error::kNone, Reference::kMemory, 2, false},
      {Mode::kX64,
       {0xc5, 0xfe, 0x6f, 0x05, 0, 0, 0, 0},
       8,
       Error::kNone,
       Reference::kMemory,
       32,
       false},
      {Mode::kX64, {0x48, 0x8d, 0x05, 0, 0, 0, 0}, 7, Error::kNone, Reference::kAddress, 0, false},
      {Mode::kX86, {0xa0, 0x78, 0x56, 0x34, 0x12}, 5, Error::kNone, Reference::kMemory, 1, false},
      {Mode::kX86, {0xa1, 0x78, 0x56, 0x34, 0x12}, 5, Error::kNone, Reference::kMemory, 4, true},
      {Mode::kX86,
       {0x66, 0x0f, 0x6e, 0x05, 0x78, 0x56, 0x34, 0x12},
       8,
       Error::kNone,
       Reference::kMemory,
       4,
       false},
      {Mode::kX64,
       {0xc4, 0xe1, 0xf9, 0x6e, 0x05, 0x10, 0, 0, 0},
       9,
       Error::kNone,
       Reference::kMemory,
       8,
       false},
      {Mode::kX86,
       {0xf3, 0x0f, 0x7e, 0x05, 0x78, 0x56, 0x34, 0x12},
       8,
       Error::kNone,
       Reference::kMemory,
       8,
       false},
      {Mode::kX86,
       {0x66, 0x0f, 0xfe, 0x05, 0x78, 0x56, 0x34, 0x12},
       8,
       Error::kNone,
       Reference::kMemory,
       16,
       false},
      {Mode::kX86,
       {0x0f, 0x60, 0x05, 0x78, 0x56, 0x34, 0x12},
       7,
       Error::kNone,
       Reference::kMemory,
       4,
       false},
      {Mode::kX86,
       {0x66, 0x0f, 0x60, 0x05, 0x78, 0x56, 0x34, 0x12},
       8,
       Error::kNone,
       Reference::kMemory,
       16,
       false},
      {Mode::kX86,
       {0xf3, 0x0f, 0x6e, 0xc0},
       4,
       Error::kUnsupportedInstruction,
       Reference::kNone,
       0,
       false},
      {Mode::kX64,
       {0xc5, 0xfd, 0x6e, 0xc0},
       4,
       Error::kUnsupportedInstruction,
       Reference::kNone,
       0,
       false},
  };
  for (const auto& c : width_cases) {
    DecodedInsn d{};
    TEST_CHECK(decode_one(c.mode, c.bytes, c.len, 0x1000, &d) == c.err &&
               (c.err != Error::kNone || (d.reference == c.ref && d.memory_size == c.mem_sz &&
                                          d.is_pointer_load == c.ptr_load && d.length == c.len)));
  }
  constexpr uint64_t kPc = 0x100000ULL;
  // An operand ending at the start of the patch must not alias the first byte.
  auto check_span = [&](Mode mode, const uint8_t* start, size_t size, uint8_t* disp,
                        uint8_t width) {
    for (bool overlap : {false, true}) {
      const uint64_t target = kPc - width + (overlap ? 1U : 0U);
      const uint64_t base = mode == Mode::kX64 ? kPc + size - 1U : 0U;
      put32_le(disp, static_cast<uint32_t>(target - base));
      DecodedInsn decoded{};
      PatchHazards direct{}, reader{};
      Span span{kPc, start, size};
      WholeFuncPlan plan{};
      TEST_CHECK(decode_one(mode, start, size, kPc, &decoded) == Error::kNone &&
                 decoded.memory_size == width && decoded.target == target &&
                 scan_patch_hazards(mode, start, size, kPc, 0U, 5U, &direct) == Error::kNone &&
                 direct.memory_overlap == overlap &&
                 scan_patch_hazards(mode, check_reader, &span, size, kPc, 0U, 5U, &reader) ==
                     Error::kNone &&
                 reader.memory_overlap == overlap &&
                 plan_whole_function(mode, start, size, kPc, kPc + 4096U, {}, false, &plan) ==
                     (overlap ? Error::kUnsupportedInstruction : Error::kNone));
    }
  };
  struct LegacySpan {
    Mode mode;
    uint8_t opcode;
    uint8_t modrm;
    uint8_t narrow;
    uint8_t normal;
  };
  const LegacySpan legacy_spans[]{
      {Mode::kX86, 0xc4, 0x05, 4, 6},    {Mode::kX86, 0xc5, 0x05, 4, 6},
      {Mode::kX86, 0xd9, 0x25, 14, 28},  {Mode::kX64, 0xd9, 0x35, 14, 28},
      {Mode::kX86, 0xdd, 0x35, 94, 108}, {Mode::kX64, 0xdd, 0x25, 94, 108},
  };
  for (const auto& c : legacy_spans) {
    uint8_t code[]{0x66, c.opcode, c.modrm, 0, 0, 0, 0, 0xc3};
    for (bool narrow : {false, true}) {
      const uint8_t width = narrow ? c.narrow : c.normal;
      const auto* start = code + (narrow ? 0 : 1);
      const size_t size = sizeof(code) - (narrow ? 0U : 1U);
      check_span(c.mode, start, size, code + 3U, width);
    }
  }
  for (Mode mode : {Mode::kX86, Mode::kX64}) {
    uint8_t pfadd[]{0x0f, 0x0f, 0x05, 0, 0, 0, 0, 0x9e, 0xc3};
    check_span(mode, pfadd, sizeof(pfadd), pfadd + 3U, 8U);
  }
  // AMD MOVSXD with a 16-bit destination still accesses a dword in memory.
  const uint8_t movsxd16[]{0x66U, 0x63U, 0x05U, 0xf7U, 0xffU, 0xffU, 0xffU};
  PatchHazards movsxd_direct{}, movsxd_reader{};
  Span movsxd_span{kPc, movsxd16, sizeof(movsxd16)};
  TEST_CHECK(scan_patch_hazards(Mode::kX64, movsxd16, sizeof(movsxd16), kPc, 0U, 5U,
                                &movsxd_direct) == Error::kNone &&
             movsxd_direct.memory_overlap &&
             scan_patch_hazards(Mode::kX64, check_reader, &movsxd_span, sizeof(movsxd16), kPc, 0U,
                                5U, &movsxd_reader) == Error::kNone &&
             movsxd_reader.memory_overlap);
  for (bool broadcast : {false, true}) {
    for (bool qword : {false, true}) {
      uint8_t code[]{0x62U,
                     0xf2U,
                     static_cast<uint8_t>(qword ? 0xf5U : 0x75U),
                     static_cast<uint8_t>(broadcast ? 0x58U : 0x48U),
                     0x40U,
                     0x05U,
                     0xf2U,
                     0xffU,
                     0xffU,
                     0xffU};
      DecodedInsn decoded{};
      PatchHazards direct{}, reader{};
      Span span{kPc, code, sizeof(code)};
      const uint8_t width = broadcast ? (qword ? 8U : 4U) : 64U;
      TEST_CHECK(decode_one(Mode::kX64, code, sizeof(code), kPc, &decoded) == Error::kNone &&
                 decoded.memory_size == width && decoded.target == kPc - 4U &&
                 scan_patch_hazards(Mode::kX64, code, sizeof(code), kPc, 0U, 5U, &direct) ==
                     Error::kNone &&
                 direct.memory_overlap == (width > 4U) &&
                 scan_patch_hazards(Mode::kX64, check_reader, &span, sizeof(code), kPc, 0U, 5U,
                                    &reader) == Error::kNone &&
                 reader.memory_overlap == (width > 4U));
    }
  }
  // PUSH/POP default to a native stack word. A final REX.W overrides 66,
  // whereas a legacy prefix after REX makes that REX ineffective.
  for (uint8_t opcode : {0xffU, 0x8fU}) {
    for (bool wide : {false, true}) {
      uint8_t code[]{static_cast<uint8_t>(wide ? 0x66U : 0x48U),
                     static_cast<uint8_t>(wide ? 0x48U : 0x66U),
                     opcode,
                     static_cast<uint8_t>(opcode == 0xffU ? 0x35U : 0x05U),
                     0xf4U,
                     0xffU,
                     0xffU,
                     0xffU};
      DecodedInsn decoded{};
      PatchHazards direct{}, reader{};
      Span span{kPc, code, sizeof(code)};
      TEST_CHECK(decode_one(Mode::kX64, code, sizeof(code), kPc, &decoded) == Error::kNone &&
                 decoded.memory_size == (wide ? 8U : 2U) && decoded.target == kPc - 4U &&
                 scan_patch_hazards(Mode::kX64, code, sizeof(code), kPc, 0U, 5U, &direct) ==
                     Error::kNone &&
                 direct.memory_overlap == wide &&
                 scan_patch_hazards(Mode::kX64, check_reader, &span, sizeof(code), kPc, 0U, 5U,
                                    &reader) == Error::kNone &&
                 reader.memory_overlap == wide);
    }
  }
  for (const auto& c :
       {std::pair<int32_t, bool>{0, true}, {-2, true}, {4, true}, {-4, false}, {5, false}}) {
    uint8_t x64_code[11]{0xf3, 0x0f, 0x1e, 0xfa, 0x8b, 0x05, 0, 0, 0, 0, 0xc3};
    put32_le(x64_code + 6U, static_cast<uint32_t>(static_cast<int64_t>(kPc + 4U) + c.first -
                                                  static_cast<int64_t>(kPc + 10U)));
    PatchHazards hb{}, hr{};
    Span s64{kPc, x64_code, sizeof(x64_code)};
    uint8_t x86_code[10]{0xf3, 0x0f, 0x1e, 0xfb, 0xa1, 0, 0, 0, 0, 0xc3};
    put32_le(x86_code + 5U, static_cast<uint32_t>(kPc + 4U + c.first));
    TEST_CHECK(scan_patch_hazards(Mode::kX64, x64_code, sizeof(x64_code), kPc, 4U, 5U, &hb) ==
                   Error::kNone &&
               hb.memory_overlap == c.second && !hb.interior_branch &&
               scan_patch_hazards(Mode::kX64, check_reader, &s64, sizeof(x64_code), kPc, 4U, 5U,
                                  &hr) == Error::kNone &&
               hr.memory_overlap == c.second &&
               scan_patch_hazards(Mode::kX86, x86_code, sizeof(x86_code), kPc, 4U, 5U, &hb) ==
                   Error::kNone &&
               hb.memory_overlap == c.second);
  }
  const uint8_t x64_lea_nop[] = {0x48, 0x8d, 0x05, 0xf9, 0xff, 0xff, 0xff, 0x0f,
                                 0x1f, 0x05, 0xf2, 0xff, 0xff, 0xff, 0xc3};
  PatchHazards h{};
  uint8_t bad_tail[12]{0xf3, 0x0f, 0x1e, 0xfa, 0x8b, 0x05, 0, 0, 0, 0, 0x62, 0x00};
  uint8_t sse1_code[12]{0xf3, 0x0f, 0x1e, 0xfa, 0x0f, 0x28, 0x05, 0, 0, 0, 0, 0xc3};
  put32_le(bad_tail + 6U, static_cast<uint32_t>(-6));
  put32_le(sse1_code + 7U, static_cast<uint32_t>(-15));
  TEST_CHECK(scan_patch_hazards(Mode::kX64, x64_lea_nop, sizeof(x64_lea_nop), kPc, 0U, 5U, &h) ==
                 Error::kNone &&
             !h.interior_branch && !h.memory_overlap &&
             scan_patch_hazards(Mode::kX64, bad_tail, sizeof(bad_tail), kPc, 4U, 5U, &h) ==
                 Error::kNone &&
             h.memory_overlap &&
             scan_patch_hazards(Mode::kX64, sse1_code, sizeof(sse1_code), kPc, 4U, 5U, &h) ==
                 Error::kNone &&
             h.memory_overlap);
}

void test_x86_block_relocation() {
  using namespace x86;
  constexpr uint8_t code[] = {0x90, 0x75, 1, 0x90, 0x90};
  uint8_t output[2048]{};
  BlockPlan plan{};
  for (const Mode mode : {Mode::kX86, Mode::kX64}) {
    DecodedInsn relocated{};
    TEST_CHECK(plan_block(mode, code, sizeof(code), 0x1000, 0x8000, sizeof(code), {}, &plan) ==
                   Error::kNone &&
               plan.count == 4 && emit_block(plan, output, sizeof(output)) == Error::kNone &&
               output[3] == (mode == Mode::kX64 ? 0xfa : 0xfb));
    const size_t cond = plan.instructions[1].output_offset;
    TEST_CHECK(decode_one(mode, output + cond, plan.code_size - cond, 0x8000 + cond, &relocated) ==
                   Error::kNone &&
               relocated.target == 0x8000U + plan.instructions[3].output_offset &&
               decode_one(mode, output + plan.continuation_offset, plan.continuation_size,
                          0x8000 + plan.continuation_offset, &relocated) == Error::kNone &&
               relocated.target == 0x1000 + sizeof(code));
    const uint8_t interior[] = {0xeb, 0xff};
    plan.count = 0xff;
    TEST_CHECK(plan_block(mode, interior, sizeof(interior), 0x1000, 0x8000, 2, {}, &plan) ==
                   Error::kInvalidBranchTarget &&
               plan.count == 0xff &&
               plan_block(mode, code, sizeof(code), 0x1000, 0x8000, sizeof(code), {}, &plan) ==
                   Error::kNone &&
               emit_block(plan, output, plan.code_size - 1) == Error::kInsufficientCapacity);
    std::memcpy(output, code, sizeof(code));
    TEST_CHECK(plan_block(mode, output, sizeof(code), 0x1000, 0x8000, sizeof(code), {}, &plan) ==
               Error::kNone);
    std::memset(output, 0xcc, sizeof(code));
    TEST_CHECK(emit_block(plan, output, sizeof(output)) == Error::kNone &&
               output[plan.instructions[0].output_offset] == 0x90);
    for (uint8_t opcode : {0xe0, 0xe1, 0xe2, 0xe3}) {
      const uint8_t loop[] = {0x67, opcode, 0};
      TEST_CHECK(plan_block(mode, loop, sizeof(loop), 0x1000, 0x8000, sizeof(loop), {}, &plan) ==
                     Error::kNone &&
                 emit_block(plan, output, sizeof(output)) == Error::kNone &&
                 output[plan.instructions[0].output_offset + 1] == opcode);
    }
  }
  const uint8_t call_next[] = {0xe8, 0, 0, 0, 0, 0x58};
  uint32_t saved_pc = 0;
  TEST_CHECK(plan_block(Mode::kX86, call_next, sizeof(call_next), 0x1000, 0x8000, sizeof(call_next),
                        {}, &plan) == Error::kNone &&
             emit_block(plan, output, sizeof(output)) == Error::kNone);
  std::memcpy(&saved_pc, output + plan.instructions[0].output_offset + 1, sizeof(saved_pc));
  TEST_CHECK(output[plan.instructions[0].output_offset] == 0x68 && saved_pc == 0x1005);

  struct ThunkBytes {
    uint8_t bytes[16]{};
    size_t size = 0U;
  } thunk_data;
  BlockPolicy pic{};
  pic.read_code_user = &thunk_data;
  pic.read_code = [](uint64_t address, uint8_t* buffer, size_t size, void* user) {
    auto& t = *static_cast<ThunkBytes*>(user);
    if (address < 0x2000U || address - 0x2000U > t.size ||
        size > t.size - static_cast<size_t>(address - 0x2000U))
      return false;
    return std::memcpy(buffer, t.bytes + static_cast<size_t>(address - 0x2000U), size), true;
  };
  const uint8_t pic_call[] = {0xe8, 0xfb, 0x0f, 0, 0};
  for (unsigned prefix : {0U, 4U}) {
    for (unsigned mod : {0U, 2U}) {
      for (unsigned reg : {0U, 3U, 7U}) {
        std::memset(thunk_data.bytes, 0U, sizeof(thunk_data.bytes));
        if (prefix != 0U) {
          const uint8_t endbr32[] = {0xf3, 0x0f, 0x1e, 0xfb};
          std::memcpy(thunk_data.bytes, endbr32, sizeof(endbr32));
        }
        size_t n = prefix;
        thunk_data.bytes[n++] = 0x8b;
        thunk_data.bytes[n++] = static_cast<uint8_t>((mod << 6U) | (reg << 3U) | 4U);
        thunk_data.bytes[n++] = 0x24;
        n += mod == 0U ? 0U : 4U;
        thunk_data.bytes[n++] = 0xc3;
        thunk_data.size = n;
        TEST_CHECK(plan_block(Mode::kX86, pic_call, sizeof(pic_call), 0x1000, 0x8000,
                              sizeof(pic_call), pic, &plan) == Error::kNone &&
                   plan.instructions[0].form == BlockForm::kPcThunk &&
                   plan.instructions[0].thunk_register == reg &&
                   emit_block(plan, output, sizeof(output)) == Error::kNone);
        std::memcpy(&saved_pc, output + plan.instructions[0].output_offset + 1U, sizeof(saved_pc));
        TEST_CHECK(output[plan.instructions[0].output_offset] == (0xb8U | reg) &&
                   saved_pc == 0x1005U);
      }
    }
  }
  for (auto bad : {std::initializer_list<uint8_t>{0x8b, 0x24, 0x24, 0xc3},
                   {0x8b, 0x04, 0x24, 0x90, 0xc3},
                   {0xf3, 0x8b, 0x04, 0x24, 0xc3},
                   {0x66, 0x8b, 0x04, 0x24, 0xc3}}) {
    thunk_data.size = bad.size();
    std::memcpy(thunk_data.bytes, bad.begin(), bad.size());
    TEST_CHECK(plan_block(Mode::kX86, pic_call, sizeof(pic_call), 0x1000, 0x8000, sizeof(pic_call),
                          pic, &plan) == Error::kUnsupportedInstruction);
  }
  BlockPolicy far{};
  far.allow_indirect_far = true;
  TEST_CHECK(plan_block(Mode::kX64, call_next, sizeof(call_next), 0x100001000ULL, 0x200001000ULL,
                        sizeof(call_next), far, &plan) == Error::kNone &&
             plan.instructions[0].form == BlockForm::kCallNext &&
             emit_block(plan, output, sizeof(output)) == Error::kNone &&
             plan.instructions[0].output_size == 20);
  const uint8_t external[] = {0xe9, 0x3b, 0, 0, 0}, far_call[] = {0xe8, 0x3b, 0, 0, 0},
                far_cond[] = {0x75, 0x3e}, far_loop[] = {0xe2, 0x3e};
  far.notrack_direct_far = true;
  for (const auto* bytes : {external, far_call, far_cond, far_loop}) {
    const size_t len = bytes == external || bytes == far_call ? 5U : 2U;
    TEST_CHECK(plan_block(Mode::kX64, bytes, len, 0x1000, 0x100001000ULL, len, far, &plan) ==
                   Error::kNone &&
               emit_block(plan, output, sizeof(output)) == Error::kNone &&
               plan.continuation_size == 15U);
  }
  for (const auto& c : {std::pair<uint8_t, uint8_t>{2, 0}, {4, 9}, {8, 0}, {8, 12}}) {
    uint8_t lea[8]{};
    size_t len = 0;
    if (c.first == 2) lea[len++] = 0x66;
    if (c.first == 8 || c.second >= 8)
      lea[len++] = static_cast<uint8_t>((c.first == 8 ? 0x48U : 0x40U) | (c.second >= 8 ? 4U : 0U));
    lea[len++] = 0x8d, lea[len++] = static_cast<uint8_t>(5U | ((c.second & 7U) << 3U));
    lea[len] = 0x34, len += 4;
    TEST_CHECK(plan_block(Mode::kX64, lea, len, 0x100001000ULL, 0x300001000ULL, len, far, &plan) ==
                   Error::kNone &&
               emit_block(plan, output, sizeof(output)) == Error::kNone);
  }
  const uint8_t lea_then_call[] = {0x48, 0x8d, 0x05, 0, 1, 0, 0, 0xe8, 4, 0, 0, 0};
  TEST_CHECK(plan_block(Mode::kX64, lea_then_call, sizeof(lea_then_call), 0x280000000ULL,
                        0x200000000ULL, sizeof(lea_then_call), {}, &plan) == Error::kNone &&
             emit_block(plan, output, sizeof(output)) == Error::kNone);
}

void test_x86_whole_function() {
  using namespace x86;
  constexpr uint8_t branches[] = {0x75, 0x03, 0x90, 0xc3, 0x90, 0x31, 0xc0, 0xc3};
  constexpr uint8_t internal_call[] = {0xe8, 0x01, 0x00, 0x00, 0x00, 0xc3,
                                       0xb8, 0x07, 0x00, 0x00, 0x00, 0xc3};
  constexpr uint8_t external_call[] = {0xe8, 0xfb, 0x2f, 0x00, 0x00, 0xc3};
  for (Mode mode : {Mode::kX86, Mode::kX64}) {
    BlockPolicy policy{};
    policy.read_code = [](uint64_t, uint8_t* b, size_t n, void*) {
      return std::memset(b, 0x90, n), true;
    };
    WholeFuncPlan plan{};
    std::array<uint8_t, 1024> output{};
    TEST_CHECK(plan_whole_function(mode, branches, sizeof(branches), 0x1000, 0x8000, policy, false,
                                   &plan) == Error::kNone &&
               !plan.has_calls &&
               emit_whole_function(plan, output.data(), output.size()) == Error::kNone &&
               plan_whole_function(mode, internal_call, sizeof(internal_call), 0x1000, 0x8000,
                                   policy, false, &plan) == Error::kNone &&
               plan.has_calls && plan.has_internal_calls &&
               emit_whole_function(plan, output.data(), output.size()) == Error::kNone &&
               plan_whole_function(mode, external_call, sizeof(external_call), 0x1000, 0x8000,
                                   policy, false, &plan) == Error::kNone &&
               plan.has_calls && !plan.has_internal_calls);
    const auto unchanged = whole_plan_bytes(plan);
    TEST_CHECK(plan_whole_function(mode, branches, sizeof(branches), 0x1000, 0x8000, policy, true,
                                   &plan) == Error::kUnsupportedInstruction &&
               whole_plan_bytes(plan) == unchanged);
    for (auto bad :
         {std::initializer_list<uint8_t>{0xff, 0xe0}, {0xc3, 0xff, 0xe0}, {0x90}, {0x75, 0xfc}})
      TEST_CHECK(plan_whole_function(mode, bad.begin(), bad.size(), 0x1000, 0x8000, policy, false,
                                     &plan) == Error::kUnsupportedInstruction);
    const uint8_t interior[] = {0xeb, 0xff, 0xc3};
    std::array<uint8_t, 65> too_many{};
    too_many.fill(0x90), too_many.back() = 0xc3;
    TEST_CHECK(plan_whole_function(mode, interior, sizeof(interior), 0x1000, 0x8000, policy, false,
                                   &plan) == Error::kInvalidBranchTarget &&
               plan_whole_function(mode, too_many.data(), too_many.size(), 0x1000, 0x8000, policy,
                                   false, &plan) == Error::kInsufficientCapacity);
    for (auto term : {std::initializer_list<uint8_t>{0xeb, 0xfe}, {0x0f, 0x0b}, {0xc3, 0x90}})
      TEST_CHECK(plan_whole_function(mode, term.begin(), term.size(), 0x1000, 0x8000, policy, false,
                                     &plan) == Error::kNone);
  }
  WholeFuncPlan plan{};
  const uint8_t self_mem[] = {0x48, 0x8b, 0x05, 0xf7, 0xff, 0xff, 0xff, 0xc3};
  BlockPolicy pic{};
  pic.position_independent = pic.allow_indirect_far = pic.notrack_direct_far = true;
  pic.read_code = [](uint64_t, uint8_t* b, size_t n, void*) {
    return std::memset(b, 0x90, n), true;
  };
  BlockPointerCells cells{};
  cells.resume = 0x5000;
  std::array<uint8_t, 128> first{}, moved{};
  TEST_CHECK(plan_whole_function(Mode::kX64, self_mem, sizeof(self_mem), 0x1000, 0x8000, {}, false,
                                 &plan) == Error::kUnsupportedInstruction &&
             plan_whole_function(Mode::kX86, internal_call, sizeof(internal_call), 0x1000, 0x8000,
                                 pic, false, cells, &plan) == Error::kNone &&
             emit_whole_function(plan, first.data(), first.size()) == Error::kNone);
  plan.block.destination = 0xa000;
  const uint8_t relay_call[] = {0xff, 0x15, 0x00, 0x01, 0x00, 0x00, 0xc3};
  BlockRelays relays{};
  relays.branches[0] = 0x2000;
  TEST_CHECK(
      emit_whole_function(plan, moved.data(), moved.size()) == Error::kNone && first == moved &&
      plan_whole_function(Mode::kX64, relay_call, sizeof(relay_call), 0x1000, UINT64_C(0x900000000),
                          pic, false, relays, &plan) == Error::kNone &&
      emit_whole_function(plan, first.data(), first.size()) == Error::kNone);
}

void test_i386_pointer_cells() {
  using namespace x86;
  const uint8_t input[] = {0xe8, 0xfb, 0x0f, 0,    0,    0xe9, 0xf6, 0x0f, 0,
                           0,    0x75, 0x70, 0xe2, 0x6e, 0xeb, 0xfe, 0x90};
  BlockPolicy policy{};
  policy.position_independent = policy.allow_indirect_far = true;
  policy.read_code = [](uint64_t, uint8_t* out, size_t n, void*) {
    return std::memset(out, 0x90, n), true;
  };
  BlockPointerCells cells{{0x4000U, 0x4004U, 0x4008U, 0x400cU}, 0x4010};
  for (bool notrack : {false, true}) {
    policy.notrack_direct_far = notrack;
    BlockPlan plan{}, moved{};
    TEST_CHECK(plan_block(Mode::kX86, input, sizeof(input), 0x1000, 0x8000, sizeof(input), policy,
                          cells, &plan) == Error::kNone &&
               plan_block(Mode::kX86, input, sizeof(input), 0x1000, 0xa000, sizeof(input), policy,
                          cells, &moved) == Error::kNone);
    std::array<uint8_t, 128> code{}, other{};
    TEST_CHECK(emit_block(plan, code.data(), code.size()) == Error::kNone &&
               emit_block(moved, other.data(), other.size()) == Error::kNone && code == other);
    for (size_t i = 0; i < 4U; ++i) {
      const size_t at = plan.instructions[i].output_offset + (i == 2U ? 2U : i == 3U ? 4U : 0U);
      DecodedInsn d{};
      TEST_CHECK(decode_one(Mode::kX86, code.data() + at, code.size() - at, 0x8000 + at, &d) ==
                     Error::kNone &&
                 d.target == cells.branches[i] && d.length == (notrack ? 7U : 6U));
    }
    const auto unchanged = block_plan_bytes(plan);
    for (uint64_t bad : {uint64_t{0}, uint64_t{0x4001}, uint64_t{0x1000}, cells.resume}) {
      auto invalid = cells;
      invalid.branches[0] = bad;
      TEST_CHECK(plan_block(Mode::kX86, input, sizeof(input), 0x1000, 0x8000, sizeof(input), policy,
                            invalid, &plan) == Error::kInvalidArgument &&
                 block_plan_bytes(plan) == unchanged);
    }
    auto broken = plan;
    broken.instructions[0].pointer_cell = broken.continuation_cell;
    TEST_CHECK(emit_block(broken, other.data(), other.size()) == Error::kInvalidArgument);
  }
  uint8_t page_code[32]{0xe8, 11U};
  BlockPolicy tp{};
  tp.read_code_user = page_code;
  tp.read_code = [](uint64_t a, uint8_t* out, size_t n, void* u) {
    if (a < 0x1000U || a > 0x1020U || n > 0x1020U - a) return false;
    return std::memcpy(out, static_cast<const uint8_t*>(u) + (a - 0x1000U), n), true;
  };
  for (uint8_t sib : {0x24U, 0x64U, 0xe4U, 0x04U}) {
    page_code[16] = 0x8b, page_code[17] = 0x04, page_code[18] = sib, page_code[19] = 0xc3;
    BlockPlan p{};
    TEST_CHECK(plan_block(Mode::kX86, page_code, 5U, 0x1000U, 0x8000U, 5U, tp, &p) ==
                   Error::kNone &&
               p.instructions[0].form == (sib == 0x04U ? BlockForm::kCall : BlockForm::kPcThunk));
  }
}

void test_x86_far_memory() {
  using namespace x86;
  constexpr uint64_t source = 0x100001000ULL, destination = 0x300001000ULL;
  uint8_t output[kMaxBlockCodeSize];
  for (const auto& sample : {std::initializer_list<uint8_t>{0x48, 0x8b, 0x05, 0, 0, 0, 0},
                             {0x8a, 0x25, 0, 0, 0, 0},
                             {0xf0, 0x48, 0x83, 0x05, 0, 0, 0, 0, 0x21},
                             {0xf0, 0x4c, 0x0f, 0xb1, 0x1d, 0, 0, 0, 0},
                             {0xff, 0x35, 0, 0, 0, 0},
                             {0xdd, 0x05, 0, 0, 0, 0},
                             {0x0f, 0x10, 0x25, 0, 0, 0, 0},
                             {0xc5, 0xfe, 0x6f, 0x05, 0, 0, 0, 0},
                             {0x62, 0xf1, 0x7c, 0x48, 0x58, 0x05, 0, 0, 0, 0}}) {
    uint8_t code[kMaxInsnSize]{};
    std::memcpy(code, sample.begin(), sample.size());
    DecodedInsn orig{};
    TEST_CHECK(decode_one(Mode::kX64, code, sample.size(), source, &orig) == Error::kNone);
    code[orig.disp_offset] = 0x34;
    BlockPolicy policy{};
    policy.allow_indirect_far = true;
    BlockPlan plan{};
    TEST_CHECK(plan_block(Mode::kX64, code, sample.size(), source, destination, sample.size(),
                          policy, &plan) == Error::kUnreachable);
    policy.allow_stack_scratch = true;
    TEST_CHECK(plan_block(Mode::kX64, code, sample.size(), source, destination, sample.size(),
                          policy, &plan) == Error::kNone &&
               emit_block(plan, output, sizeof(output)) == Error::kNone);
    size_t off = plan.instructions[0].output_offset;
    const size_t end = off + plan.instructions[0].output_size;
    TEST_CHECK(end > sample.size() && plan.instructions[0].scratch_register != 4);
    while (off < end) {
      DecodedInsn expanded{};
      TEST_CHECK(decode_one(Mode::kX64, output + off, end - off, destination + off, &expanded) ==
                     Error::kNone &&
                 !expanded.is_rip_relative);
      off += expanded.length;
    }
  }
  for (auto reject : {std::initializer_list<uint8_t>{0x48, 0x8b, 0x25, 0, 0, 0, 0},
                      {0xff, 0x15, 0, 0, 0, 0},
                      {0x66, 0xff, 0x35, 0, 0, 0, 0},
                      {0x8e, 0x05, 0, 0, 0, 0}}) {
    BlockPolicy policy{};
    policy.allow_indirect_far = policy.allow_stack_scratch = true;
    BlockPlan plan{};
    TEST_CHECK(plan_block(Mode::kX64, reject.begin(), reject.size(), source, destination,
                          reject.size(), policy, &plan) == Error::kUnreachable);
  }
  const uint8_t push_eip[] = {0x67, 0xff, 0x35, 0, 0, 0, 0};
  BlockPolicy pic_pol{};
  pic_pol.position_independent = pic_pol.allow_indirect_far = pic_pol.notrack_direct_far =
      pic_pol.allow_stack_scratch = true;
  BlockPlan pic_plan{};
  TEST_CHECK(plan_block(Mode::kX64, push_eip, sizeof(push_eip), source, destination,
                        sizeof(push_eip), pic_pol, &pic_plan) == Error::kUnreachable);
}

void test_x86_indirect_and_pic_relays() {
  using namespace x86;
  constexpr uint64_t source = 0x1000, far = 0x900000000ULL;
  uint8_t output[128], resume[16], relay[64];
  for (bool call : {false, true}) {
    const uint8_t code[] = {0xf2, 0x65, 0xff, static_cast<uint8_t>(call ? 0x15 : 0x25), 0, 0, 0, 0};
    for (uint64_t dst : {uint64_t{0x80002000}, far}) {
      BlockRelays relays{{0x4000}, 0x5000};
      BlockPlan plan{};
      TEST_CHECK(plan_block(Mode::kX64, code, sizeof(code), source, dst, sizeof(code), {}, relays,
                            &plan) == Error::kNone &&
                 plan.instructions[0].form == BlockForm::kIndirectRelay &&
                 emit_block(plan, output, sizeof(output)) == Error::kNone);
      size_t written = 0U;
      TEST_CHECK(emit_indirect_relay(plan, 0, relay, sizeof(relay), &written) == Error::kNone &&
                 written == plan.instructions[0].relay_size &&
                 emit_indirect_relay(plan, 0, relay, sizeof(relay),
                                     reinterpret_cast<size_t*>(relay + 8)) ==
                     Error::kInvalidArgument &&
                 emit_resume_relay(plan, resume, sizeof(resume), &written) == Error::kNone &&
                 written == 10U);
      DecodedInsn d{};
      TEST_CHECK(decode_one(Mode::kX64, resume + 4, 6, 0x5004, &d) == Error::kNone &&
                 d.target == source + sizeof(code));
    }
    const uint8_t pcode[] = {0xff, static_cast<uint8_t>(call ? 0x15 : 0x25), 0x7a, 0, 0, 0};
    BlockRelays pr{{0x200000U}, 0x210000U};
    BlockPolicy ppol{};
    ppol.allow_indirect_far = ppol.notrack_direct_far = ppol.position_independent = true;
    BlockPlan near{}, pfar{};
    TEST_CHECK(plan_block(Mode::kX64, pcode, sizeof(pcode), 0x100000U, 0x300000U, sizeof(pcode),
                          ppol, pr, &near) == Error::kNone &&
               plan_block(Mode::kX64, pcode, sizeof(pcode), 0x100000U, far, sizeof(pcode), ppol, pr,
                          &pfar) == Error::kNone);
    uint8_t first[128]{}, second[128]{};
    TEST_CHECK(near.code_size == pfar.code_size &&
               emit_block(near, first, sizeof(first)) == Error::kNone &&
               emit_block(pfar, second, sizeof(second)) == Error::kNone &&
               std::memcmp(first, second, near.code_size) == 0);
    auto invalid = near;
    invalid.continuation_size = 6U;
    invalid.code_size = invalid.continuation_offset + invalid.continuation_size;
    TEST_CHECK(emit_block(invalid, second, sizeof(second)) == Error::kInvalidArgument);
  }
  const uint8_t two[] = {0xff, 0x15, 0, 1, 0, 0, 0xff, 0x25, 0, 2, 0, 0};
  BlockPlan plan{};
  auto rej = [&](const BlockRelays& r, Error e) {
    TEST_CHECK(plan_block(Mode::kX64, two, sizeof(two), source, far, sizeof(two), {}, r, &plan) ==
               e);
  };
  BlockRelays r{};
  rej(r, Error::kUnreachable);
  r.branches[0] = 0x4000, r.branches[1] = 0x4008, r.resume = 0x5000;
  rej(r, Error::kInvalidArgument);
  r.branches[1] = 0x4100, r.resume = source + sizeof(two);
  rej(r, Error::kInvalidArgument);
}

template <typename T, size_t N>
const uint8_t* raw_bytes(const T (&arr)[N]) {
  return reinterpret_cast<const uint8_t*>(arr);
}

template <typename T>
T read_unaligned(const void* p, size_t off = 0U) {
  T v{};
  std::memcpy(&v, static_cast<const uint8_t*>(p) + off, sizeof(v));
  return v;
}

void test_a64_pcrel_and_islands() {
  using namespace yukiihook::a64;

  const uint32_t prologue[2] = {0xd503245fU, 0xa9bf7bfdU};
  Plan analyzed{}, planned{};
  uint8_t out[256]{};
  TEST_CHECK(analyze(raw_bytes(prologue), sizeof(prologue), 0x100000ULL, 2U, &analyzed) ==
                 Error::None &&
             analyzed.count == 2U && analyzed.covered_size == 8U && analyzed.needs_continuation);
  TEST_CHECK(plan(raw_bytes(prologue), sizeof(prologue), 0x100000ULL, 0x104000ULL, sizeof(out), 2U,
                  EmitPolicy{}, &planned) == Error::None &&
             planned.code_size == 12U &&
             emit(planned, 0x100000ULL, 0x104000ULL, out, sizeof(out)) == Error::None);

  const uint32_t pcrel_words[5] = {0x58000200U, 0x90000001U, 0x10000102U, 0x54000200U, 0xb4000200U};
  Plan pcrel_plan{};
  TEST_CHECK(analyze(raw_bytes(pcrel_words), sizeof(pcrel_words), 0x100000ULL, 5U, &pcrel_plan) ==
                 Error::None &&
             pcrel_plan.instructions[0].kind == Kind::LiteralX &&
             pcrel_plan.instructions[1].kind == Kind::Adrp &&
             pcrel_plan.instructions[2].kind == Kind::Adr &&
             pcrel_plan.instructions[3].kind == Kind::Conditional &&
             pcrel_plan.instructions[4].kind == Kind::Compare &&
             plan(raw_bytes(pcrel_words), sizeof(pcrel_words), 0x100000ULL, 0x104000ULL,
                  sizeof(out), 5U, EmitPolicy{}, &pcrel_plan) == Error::None &&
             emit(pcrel_plan, 0x100000ULL, 0x104000ULL, out, sizeof(out)) == Error::None);

  const uint32_t tbz_and_bl[2] = {0x36000100U, 0x94000020U};
  TEST_CHECK(analyze(raw_bytes(tbz_and_bl), sizeof(tbz_and_bl), 0x100000ULL, 2U, &analyzed) ==
                 Error::None &&
             analyzed.instructions[0].kind == Kind::Test &&
             analyzed.instructions[1].kind == Kind::Call);

  Instruction insn{};
  for (uint32_t bad : {0x5400003eU, 0x191105f0U, 0x1dd105f0U, 0x00000000U}) {
    TEST_CHECK(decode(bad, 0x100000ULL, &insn) == Error::Unsupported);
  }
  for (uint32_t ok : {0xd51b4400U, 0xd503411fU, 0xd50b7420U, 0xd50330ffU, 0x2518e3e0U, 0x80800000U,
                      0xd503437fU}) {
    TEST_CHECK(decode(ok, 0x100000ULL, &insn) == Error::None && insn.kind == Kind::Copy);
  }

#if UINTPTR_MAX == UINT64_MAX
  Plan far_planned{}, far_pcrel{};
  TEST_CHECK(plan(raw_bytes(prologue), sizeof(prologue), 0x100000ULL, 0x800000000ULL, sizeof(out),
                  2U, EmitPolicy{true, false}, &far_planned) == Error::None &&
             far_planned.absolute_continuation &&
             emit(far_planned, 0x100000ULL, 0x800000000ULL, out, sizeof(out)) == Error::None);
  TEST_CHECK(plan(raw_bytes(pcrel_words), sizeof(pcrel_words), 0x100000ULL, 0x800000000ULL,
                  sizeof(out), 5U, EmitPolicy{true, false}, &far_pcrel) == Error::None &&
             far_pcrel.lengths[0] == 20U && far_pcrel.lengths[1] == 16U &&
             far_pcrel.lengths[2] == 16U &&
             emit(far_pcrel, 0x100000ULL, 0x800000000ULL, out, sizeof(out)) == Error::None);

  const uint32_t mid_far_words[2] = {0x9c000200U, 0x14000010U};
  RewriteIslands mid_islands{};
  mid_islands.branches[1] = 0x100200ULL, mid_islands.branch_save_scratch[1] = true;
  mid_islands.resume = 0x100300ULL, mid_islands.resume_save_scratch = true;
  Plan mid_far_plan{};
  TEST_CHECK(plan(raw_bytes(mid_far_words), sizeof(mid_far_words), 0x100000ULL, 0x800000000ULL,
                  sizeof(out), 2U, EmitPolicy{false, true, true}, mid_islands,
                  &mid_far_plan) == Error::None &&
             mid_far_plan.lengths[0] == 36U && mid_far_plan.lengths[1] == 24U &&
             emit(mid_far_plan, 0x100000ULL, 0x800000000ULL, out, sizeof(out)) == Error::None);

  uint8_t inst_island[48]{};
  TEST_CHECK(
      emit_instrument_entry_island(inst_island, sizeof(inst_island), 0x123456789abcdef0ULL) == 36U);

  Plan bti_far_plan{};
  TEST_CHECK(plan(raw_bytes(prologue), sizeof(prologue), 0x100000ULL, 0x800000000ULL, sizeof(out),
                  2U, EmitPolicy{true, true, false, false}, &bti_far_plan) == Error::Unreachable &&
             plan(raw_bytes(prologue), sizeof(prologue), 0x100000ULL, 0x800000000ULL, sizeof(out),
                  2U, EmitPolicy{true, true, false, true}, &bti_far_plan) == Error::None &&
             bti_far_plan.absolute_continuation && bti_far_plan.ret_continuation &&
             emit(bti_far_plan, 0x100000ULL, 0x800000000ULL, out, sizeof(out)) == Error::None &&
             read_unaligned<uint32_t>(out, bti_far_plan.code_size - 4U) == 0xd65f0200U);

  const uint32_t stolen_ext_b[2] = {0xd503201fU, 0x14000020U};
  EmitPolicy strict_bti_pol{};
  strict_bti_pol.allow_indirect_far = true;
  strict_bti_pol.target_bti_guarded = false;
  strict_bti_pol.far_branch_check = +[](uintptr_t, uint8_t, void*) -> bool { return false; };
  TEST_CHECK(plan(raw_bytes(stolen_ext_b), sizeof(stolen_ext_b), 0x100000ULL, 0x800000000ULL,
                  sizeof(out), 2U, strict_bti_pol, &bti_far_plan) == Error::Unreachable);
#endif

  const uint32_t lit_overlap[2] = {0x58000020U, 0xd503201fU};
  TEST_CHECK(analyze(raw_bytes(lit_overlap), sizeof(lit_overlap), 0x100000ULL, 2U, &analyzed) ==
             Error::Overlap);

  const uint32_t boundary_fn[4] = {0xb4000060U, 0xd503201fU, 0xd65f03c0U, 0x17fffffeU};
  const uint32_t switch_ret_fn[8] = {0xd503201fU, 0xd503201fU, 0xd503201fU, 0xd503201fU,
                                     0xd61f0120U, 0xd65f03c0U, 0xd503201fU, 0x17fffffbU};
  const uint32_t switch_brk_fn[8] = {0xd503201fU, 0xd503201fU, 0xd503201fU, 0xd503201fU,
                                     0xd61f0120U, 0xd4200000U, 0xd503201fU, 0x17fffffbU};
  TEST_CHECK(has_interior_branch(raw_bytes(boundary_fn), sizeof(boundary_fn), 0x100000U, 8U) &&
             has_interior_branch(raw_bytes(switch_ret_fn), sizeof(switch_ret_fn), 0x100000U, 16U) &&
             has_interior_branch(raw_bytes(switch_brk_fn), sizeof(switch_brk_fn), 0x100000U, 16U));

  uint8_t island[32]{}, adrp_buf[16]{};
  uintptr_t resolved = 0U;
  TEST_CHECK(emit_entry_island(island, sizeof(island), 0x400000ULL, 9U) == 24U &&
             read_unaligned<uint32_t>(island, 20U) == 0xd61f0120U &&
             emit_compact_entry_island(island, sizeof(island), 0x400000ULL, true, 9U) == 24U &&
             read_unaligned<uint32_t>(island, 8U) == 0xd61f0120U &&
             emit_branch_island(island, sizeof(island), 0x100000ULL, 0x100100ULL, false, false) ==
                 8U);
  TEST_CHECK(emit_adrp_jump(adrp_buf, sizeof(adrp_buf), 0x100000ULL, 0x500124ULL, 16U, 0U) == 12U &&
             resolve_thunk(adrp_buf, 12U, 0x100000ULL, &resolved) && resolved == 0x500124ULL &&
             emit_adrp_jump(adrp_buf, sizeof(adrp_buf), 0x100000ULL, 0x500124ULL, 17U,
                            0xd503245fU) == 16U &&
             resolve_thunk(adrp_buf, 16U, 0x100000ULL, &resolved) && resolved == 0x500124ULL);

  const uint32_t lr_simple[3] = {0xd503245fU, 0xaa1e03e1U, 0x14000010U};
  const uint32_t lr_framed[8] = {0xd503233fU, 0xa9bf7bfdU, 0x910003fdU, 0xaa1e03e2U,
                                 0x94000010U, 0xa8c17bfdU, 0xd50323bfU, 0xd65f03c0U};
  const uint32_t lr_impure[9] = {0xd503233fU, 0xa9bf7bfdU, 0x910003fdU, 0xaa1e03e2U, 0x94000010U,
                                 0x91000400U, 0xa8c17bfdU, 0xd50323bfU, 0xd65f03c0U};
  uint8_t lr_reg = 0xffU;
  uintptr_t lr_callee = 0U;
  TEST_CHECK(detect_caller_lr_thunk(raw_bytes(lr_simple), sizeof(lr_simple), &lr_reg, 0x100000ULL,
                                    &lr_callee) &&
             lr_reg == 1U && lr_callee == 0x100048ULL &&
             detect_caller_lr_thunk(raw_bytes(lr_framed), sizeof(lr_framed), &lr_reg, 0x100000ULL,
                                    &lr_callee) &&
             lr_reg == 2U && lr_callee == 0x100050ULL &&
             detect_caller_lr_thunk(raw_bytes(lr_impure), sizeof(lr_impure), &lr_reg, 0x100000ULL,
                                    &lr_callee) &&
             lr_reg == 2U && lr_callee == 0U);
}

void test_a64_pauth_lr() {
  using namespace yukiihook::a64;

  Instruction insn{};
  TEST_CHECK(is_implicit_bti_pac(0xdac1a3feU) && is_implicit_bti_pac(0xdac1a7feU) &&
             needs_entry_landing(0xdac1a3feU) && !is_implicit_bti_pac(0xdac183feU) &&
             !is_implicit_bti_pac(0xd50324ffU));
  TEST_CHECK(decode(0xd50324ffU, 0x100000U, &insn) == Error::None && insn.kind == Kind::Pacm &&
             decode(0xdac1a3feU, 0x100004U, &insn) == Error::None && insn.kind == Kind::PacSpPc);

  const uint32_t pacm_seq[2] = {0xd50324ffU, 0xd503233fU};
  const uint32_t pacsppc_seq[2] = {0xdac1a3feU, 0xa9bf7bfdU};
  Plan p{};
  EmitPolicy pol_off{}, pol_on{};
  pol_on.cpu_has_pauth_lr = true;
  TEST_CHECK(plan(raw_bytes(pacm_seq), sizeof(pacm_seq), 0x100000U, 0x101000U, 128U, 2U, pol_off,
                  &p) == Error::None &&
             !p.requires_whole_func_pauth_lr &&
             plan(raw_bytes(pacm_seq), sizeof(pacm_seq), 0x100000U, 0x101000U, 128U, 2U, pol_on,
                  &p) == Error::Unsupported &&
             p.requires_whole_func_pauth_lr &&
             plan(raw_bytes(pacsppc_seq), sizeof(pacsppc_seq), 0x100000U, 0x101000U, 128U, 2U,
                  pol_off, &p) == Error::Unsupported &&
             p.requires_whole_func_pauth_lr);

  uint8_t out_buf[256]{};
  const uint32_t retsppc_near[1] = {0x552000dfU};
  TEST_CHECK(plan(raw_bytes(retsppc_near), sizeof(retsppc_near), 0x100020U, 0x100108U, 128U, 1U,
                  pol_on, &p) == Error::None &&
             p.lengths[0] == 4U &&
             emit(p, 0x100020U, 0x100108U, out_buf, sizeof(out_buf)) == Error::None);
  uint32_t emitted_w = read_unaligned<uint32_t>(out_buf);
  TEST_CHECK(decode(emitted_w, 0x100108U, &insn) == Error::None && insn.kind == Kind::RetSpPcImm &&
             insn.target == 0x100008U && (emitted_w & 0x00200000U) != 0U);
  TEST_CHECK(plan(raw_bytes(retsppc_near), sizeof(retsppc_near), 0x100020U, 0x500000U, 128U, 1U,
                  pol_on, &p) == Error::None &&
             p.lengths[0] == 20U &&
             emit(p, 0x100020U, 0x500000U, out_buf, sizeof(out_buf)) == Error::None &&
             read_unaligned<uint32_t>(out_buf, 16U) == 0xd65f0ff0U);

  const uint32_t aut_after_x16[2] = {0xd2800010U, 0xf380009fU};
  EmitPolicy pol_far{};
  pol_far.allow_indirect_far = true, pol_far.target_bti_guarded = false,
  pol_far.cpu_has_pauth_lr = true;
  TEST_CHECK(plan(raw_bytes(aut_after_x16), sizeof(aut_after_x16), 0x100020U, 0x500000U, 128U, 2U,
                  pol_far, &p) == Error::None &&
             p.lengths[1] == 20U &&
             emit(p, 0x100020U, 0x500000U, out_buf, sizeof(out_buf)) == Error::None &&
             read_unaligned<uint32_t>(out_buf, 20U) == 0xdac1923eU);

  EmitPolicy pol_preserve = pol_far;
  pol_preserve.preserve_scratch = true;
  TEST_CHECK(plan(raw_bytes(retsppc_near), sizeof(retsppc_near), 0x100020U, 0x500000U, 128U, 1U,
                  pol_preserve, &p) == Error::Unreachable);

  constexpr uintptr_t kWfSrc = 0x10000000U, kWfDst = 0x20000000U;
  WholeFuncPlan wf{};
  const uint32_t wf_native[7] = {0xd503245fU, 0xdac1a3feU, 0xa9bf7bfdU, 0x94000100U,
                                 0xa8c17bfdU, 0x11000400U, 0x550000bfU};
  TEST_CHECK(plan_whole_leaf_function(raw_bytes(wf_native), sizeof(wf_native), kWfSrc, kWfDst,
                                      sizeof(out_buf), 8U, pol_far, &wf) == Error::None &&
             wf.has_pauth_lr_signing && wf.lengths[3] == 20U && wf.lengths[6] == 4U &&
             emit_whole_leaf_function(wf, kWfSrc, kWfDst, out_buf, sizeof(out_buf)) == Error::None);
  emitted_w = read_unaligned<uint32_t>(out_buf, wf.offsets[6]);
  TEST_CHECK(decode(emitted_w, kWfDst + wf.offsets[6], &insn) == Error::None &&
             insn.target == kWfDst + wf.offsets[1]);

  const uint32_t wf_compat[10] = {0xd503245fU, 0xd50324ffU, 0xd503233fU, 0xa9bf7bfdU, 0x94000100U,
                                  0xa8c17bfdU, 0x10ffff90U, 0xd50324ffU, 0xd50323bfU, 0xd65f03c0U};
  TEST_CHECK(plan_whole_leaf_function(raw_bytes(wf_compat), sizeof(wf_compat), kWfSrc, kWfDst,
                                      sizeof(out_buf), 8U, pol_far, &wf) == Error::None &&
             emit_whole_leaf_function(wf, kWfSrc, kWfDst, out_buf, sizeof(out_buf)) == Error::None);
  emitted_w = read_unaligned<uint32_t>(out_buf, wf.offsets[6]);
  TEST_CHECK(decode(emitted_w, kWfDst + wf.offsets[6], &insn) == Error::None &&
             insn.kind == Kind::Adr && insn.target == kWfDst + wf.offsets[2]);

  const uint32_t wf_adrp_compat[11] = {0xd503245fU, 0xd50324ffU, 0xd503233fU, 0xa9bf7bfdU,
                                       0x94000100U, 0xa8c17bfdU, 0x90000010U, 0x91002210U,
                                       0xd50324ffU, 0xd50323bfU, 0xd65f03c0U};
  TEST_CHECK(plan_whole_leaf_function(raw_bytes(wf_adrp_compat), sizeof(wf_adrp_compat), kWfSrc,
                                      kWfDst, sizeof(out_buf), 8U, pol_far, &wf) == Error::None &&
             emit_whole_leaf_function(wf, kWfSrc, kWfDst, out_buf, sizeof(out_buf)) == Error::None);

  const uint32_t ok_x16_anchor[4] = {0xd503201fU, 0xdac1a3feU, 0x10fffff0U, 0xd65f0bf0U};
  const uint32_t bad_x18_anchor[4] = {0xd503201fU, 0xdac1a3feU, 0x10fffff2U, 0xd65f0bf2U};
  TEST_CHECK(analyze_whole_leaf_function(raw_bytes(ok_x16_anchor), sizeof(ok_x16_anchor), 0x100000U,
                                         16U, &wf) == Error::None &&
             wf.pauth_lr_adr_remap[2] &&
             analyze_whole_leaf_function(raw_bytes(bad_x18_anchor), sizeof(bad_x18_anchor),
                                         0x100000U, 16U, &wf) != Error::None);

  const uint32_t wf_unremapped[9] = {0xd503245fU, 0xd50324ffU, 0xd503233fU,
                                     0xa9bf7bfdU, 0x94000100U, 0xa8c17bfdU,
                                     0xd50324ffU, 0xd50323bfU, 0xd65f03c0U};
  const uint32_t wf_merge_hazard[12] = {0xd503245fU, 0xd50324ffU, 0xd503233fU, 0xb40000c0U,
                                        0xa9bf7bfdU, 0x94000100U, 0xa8c17bfdU, 0xd503201fU,
                                        0x10ffff50U, 0xd50324ffU, 0xd50323bfU, 0xd65f03c0U};
  const uint32_t anchor_ldr_escape[9] = {0xd503245fU, 0xd50324ffU, 0xd503233fU,
                                         0x10ffffd0U, 0xd50324ffU, 0xd50323bfU,
                                         0xf94043e1U, 0xaa1003e0U, 0xd65f03c0U};
  const uint32_t anchor_b_escape[9] = {0xd503245fU, 0xd50324ffU, 0xd503233fU,
                                       0x10ffffd0U, 0xd50324ffU, 0xd50323bfU,
                                       0x14000001U, 0xaa1003e0U, 0xd65f03c0U};
  TEST_CHECK(
      plan_whole_leaf_function(raw_bytes(wf_unremapped), sizeof(wf_unremapped), kWfSrc, kWfDst,
                               sizeof(out_buf), 8U, pol_far, &wf) == Error::Unsupported &&
      plan_whole_leaf_function(raw_bytes(wf_merge_hazard), sizeof(wf_merge_hazard), kWfSrc, kWfDst,
                               sizeof(out_buf), 8U, pol_far, &wf) == Error::Unsupported &&
      plan_whole_leaf_function(raw_bytes(anchor_ldr_escape), sizeof(anchor_ldr_escape), kWfSrc,
                               kWfDst, sizeof(out_buf), 8U, pol_far, &wf) == Error::Overlap &&
      plan_whole_leaf_function(raw_bytes(anchor_b_escape), sizeof(anchor_b_escape), kWfSrc, kWfDst,
                               sizeof(out_buf), 8U, pol_far, &wf) == Error::Overlap);
}

void test_a64_liveness_and_scratch() {
  using namespace yukiihook::a64;

  TEST_CHECK(detail::writes_gpr(0x4ddf8420U, 1U) && !detail::writes_gpr(0x4ddf8420U, 2U) &&
             detail::writes_gpr(0xd9200e01U, 16U) && !detail::writes_gpr(0xd9200e01U, 17U) &&
             detail::reads_gpr(0x4cd07000U, 16U) && !detail::reads_gpr(0x4cd07000U, 17U) &&
             detail::reads_gpr(0x48307c40U, 16U) && detail::reads_gpr(0x48307c40U, 17U) &&
             !detail::reads_gpr(0x48307c40U, 18U) && detail::reads_gpr(0x9e42fe00U, 16U) &&
             !detail::reads_gpr(0x9e42fe00U, 17U) && detail::reads_gpr(0xf83f900aU, 16U) &&
             detail::reads_gpr(0xf83f900aU, 17U) && !detail::reads_gpr(0xf83f900aU, 18U) &&
             !detail::reads_gpr(0xf380005fU, 16U) && !detail::writes_gpr(0xf380005fU, 16U) &&
             detail::writes_gpr(0x1a810010U, 16U) && detail::writes_gpr(0x9a810010U, 16U) &&
             detail::reads_gpr(0xb37c1c20U, 0U) && detail::reads_gpr(0xb37c1c20U, 1U) &&
             detail::reads_gpr(0xc82210a3U, 3U) && detail::reads_gpr(0xc82210a3U, 4U) &&
             detail::reads_gpr(0xc82210a3U, 5U) && detail::reads_gpr(0xd50324ffU, 15U) &&
             detail::reads_gpr(0xd50324ffU, 16U) && !detail::reads_gpr(0xd50324ffU, 17U) &&
             detail::reads_gpr(0xd503211fU, 15U) && detail::reads_gpr(0xd503211fU, 16U) &&
             detail::reads_gpr(0xd503211fU, 17U) && detail::reads_gpr(0x2518e3e0U, 16U) &&
             !detail::writes_gpr(0x2518e3e0U, 16U));

  for (uint32_t op : {0xd90418a3U, 0xd90408a3U, 0x192480a3U, 0x19e480a3U, 0x192410a3U, 0x192430a3U,
                      0x192308a4U}) {
    TEST_CHECK(detail::reads_gpr(op, 3U) && detail::reads_gpr(op, 4U) && detail::reads_gpr(op, 5U));
  }
  for (uint32_t r : {2U, 3U, 4U, 5U, 6U}) TEST_CHECK(detail::reads_gpr(0x19220cc4U, r));
  for (uint32_t w : {0xfa400800U, 0xba400800U, 0xba000400U, 0x3a00080dU, 0x3a00480dU}) {
    for (uint32_t r = 0U; r < 31U; ++r) TEST_CHECK(!detail::writes_gpr(w, r));
  }
  TEST_CHECK(detail::writes_gpr(0xf94043e1U, 1U) && !detail::writes_gpr(0xf94043e1U, 16U) &&
             !detail::writes_gpr(0xf90003e0U, 0U) && !detail::writes_gpr(0xf9800000U, 0U) &&
             detail::writes_gpr(0xf8008401U, 0U) && !detail::writes_gpr(0xf8008401U, 1U) &&
             !detail::writes_gpr(0x9e620000U, 0U) && !detail::writes_gpr(0x9e670000U, 0U) &&
             detail::writes_gpr(0x9e660000U, 0U) && detail::writes_gpr(0x9e780000U, 0U) &&
             detail::writes_gpr(0xd9501820U, 0U) && detail::writes_gpr(0xd9501820U, 16U) &&
             !detail::writes_gpr(0xd9501820U, 1U) && detail::writes_gpr(0xd9500820U, 1U) &&
             detail::writes_gpr(0xd9c00830U, 1U) && !detail::writes_gpr(0xd9101820U, 1U) &&
             detail::writes_gpr(0xd9100820U, 1U) && !detail::writes_gpr(0xd9100820U, 16U) &&
             !detail::writes_gpr(0xd9800830U, 16U));

  Instruction aut1716{};
  TEST_CHECK(decode(0xd503219fU, 0x100000U, &aut1716) == Error::None && aut1716.reads_x16 &&
             aut1716.reads_x17 && aut1716.writes_x17 && !aut1716.writes_x16);

  EmitPolicy pol{};
  pol.allow_indirect_far = true, pol.target_bti_guarded = false;
  Plan p{};
  const uint32_t branch_then_read_x16[2] = {0xb4000100U, 0xaa1003e0U};
  const uint32_t branch_then_aut1716[2] = {0xb4000100U, 0xd503219fU};
  const uint32_t clobber_x16_x17[2] = {0xd2800010U, 0xd2800011U};
  const uint32_t far_call_seq[2] = {0x94000100U, 0xd65f03c0U};
  RewriteIslands islands{};
  islands.resume = 0x30000000U;
  EmitPolicy pol_preserve = pol;
  pol_preserve.preserve_scratch = true;
  TEST_CHECK(plan(raw_bytes(branch_then_read_x16), sizeof(branch_then_read_x16), 0x100000U,
                  0x50000000U, 128U, 2U, pol, &p) == Error::None &&
             detail::select_far_scratch(p, 0U, true) == 17U &&
             plan(raw_bytes(branch_then_aut1716), sizeof(branch_then_aut1716), 0x100000U,
                  0x50000000U, 128U, 2U, pol, &p) == Error::Unreachable &&
             plan(raw_bytes(clobber_x16_x17), sizeof(clobber_x16_x17), 0x10000000U, 0x20000000U,
                  128U, 2U, pol, islands, &p) == Error::Unreachable &&
             plan(raw_bytes(far_call_seq), sizeof(far_call_seq), 0x100000U, 0x50000000U, 128U, 2U,
                  pol_preserve, &p) == Error::Unreachable);

  const uint32_t kill_x16[2] = {0xd2800030U, 0xd65f03c0U};
  const uint32_t read_ips[4] = {0x8b100000U, 0x8b110000U, 0xd28000a9U, 0xd65f03c0U};
  const uint32_t branch_cfg[3] = {0xb4000040U, 0x8b100021U, 0xd65f03c0U};
  const uint32_t fmov_to_gpr[2] = {0x9e660010U, 0x14000020U};
  const uint32_t nop_then_ret[2] = {0xd503201fU, 0xd65f03c0U};
  const uint32_t cmpbr_rm16[3] = {0xf4100040U, 0xd2800030U, 0xd65f03c0U};
  const uint32_t cmpbr_rt16[3] = {0xf4010050U, 0xd2800030U, 0xd65f03c0U};
  const uint32_t cmpbr_taken[4] = {0xf4010040U, 0xd65f03c0U, 0x8b100000U, 0xd65f03c0U};
  TEST_CHECK(find_dead_scratch_reg(raw_bytes(kill_x16), sizeof(kill_x16), 0x100000ULL) == 16U &&
             find_dead_scratch_reg(raw_bytes(read_ips), sizeof(read_ips), 0x100000ULL) == 9U &&
             find_dead_scratch_reg(raw_bytes(branch_cfg), sizeof(branch_cfg), 0x100000ULL) == 17U &&
             find_dead_scratch_reg(raw_bytes(fmov_to_gpr), sizeof(fmov_to_gpr), 0x100000ULL) ==
                 16U);
  for (uint32_t non_kill : {0x1e612810U, 0x1e612010U, 0xf9800010U, 0xfa41080dU, 0x3a00080dU,
                            0xdac10230U, 0xd503251fU}) {
    const uint32_t seq[2] = {non_kill, 0x14000020U};
    TEST_CHECK(find_dead_scratch_reg(raw_bytes(seq), sizeof(seq), 0x100000ULL) == 31U);
  }
  TEST_CHECK(find_dead_scratch_reg(raw_bytes(nop_then_ret), sizeof(nop_then_ret), 0x100000ULL,
                                   0x0003fe00U, true) == 16U &&
             find_dead_scratch_reg(raw_bytes(nop_then_ret), sizeof(nop_then_ret), 0x100000ULL,
                                   0x0003fe00U, false) == 31U &&
             find_dead_scratch_reg(raw_bytes(kill_x16), sizeof(kill_x16), 0x100000ULL, 0x0003fe00U,
                                   false) == 16U &&
             find_dead_scratch_reg(raw_bytes(cmpbr_rm16), sizeof(cmpbr_rm16), 0x100000ULL,
                                   1U << 16U) == 31U &&
             find_dead_scratch_reg(raw_bytes(cmpbr_rt16), sizeof(cmpbr_rt16), 0x100000ULL,
                                   1U << 16U) == 31U &&
             find_dead_scratch_reg(raw_bytes(cmpbr_taken), sizeof(cmpbr_taken), 0x100000ULL,
                                   1U << 16U) == 31U);

  const uint32_t bti_pac1716[3] = {0xd503245fU, 0xd503211fU, 0xd65f03c0U};
  const uint32_t bti_mov16_kill17[4] = {0xd503245fU, 0xaa1003e9U, 0xd2800031U, 0xd65f03c0U};
  const uint32_t cbz_skip_kill[4] = {0xd503245fU, 0xb4000040U, 0xd2800010U, 0xd61f0200U};
  const uint32_t bl_kills[3] = {0xd503245fU, 0xa9bf7bfdU, 0x94000010U};
  const uint32_t ldp_kills[3] = {0xd503245fU, 0xa8c147f0U, 0xd65f03c0U};
  TEST_CHECK(
      may_read_gpr_before_kill(raw_bytes(bti_pac1716), sizeof(bti_pac1716), 0x100000ULL, 16U) &&
      may_read_gpr_before_kill(raw_bytes(bti_pac1716), sizeof(bti_pac1716), 0x100000ULL, 17U) &&
      may_read_gpr_before_kill(raw_bytes(bti_mov16_kill17), sizeof(bti_mov16_kill17), 0x100000ULL,
                               16U) &&
      !may_read_gpr_before_kill(raw_bytes(bti_mov16_kill17), sizeof(bti_mov16_kill17), 0x100000ULL,
                                17U) &&
      may_read_gpr_before_kill(raw_bytes(cbz_skip_kill), sizeof(cbz_skip_kill), 0x100000ULL, 16U) &&
      !may_read_gpr_before_kill(raw_bytes(cbz_skip_kill), sizeof(cbz_skip_kill), 0x100000ULL,
                                17U) &&
      !may_read_gpr_before_kill(raw_bytes(bl_kills), sizeof(bl_kills), 0x100000ULL, 16U) &&
      !may_read_gpr_before_kill(raw_bytes(ldp_kills), sizeof(ldp_kills), 0x100000ULL, 16U) &&
      !may_read_gpr_before_kill(raw_bytes(ldp_kills), sizeof(ldp_kills), 0x100000ULL, 17U));
}

void test_a64_bounds_stubs_and_whole_func() {
  using namespace yukiihook::a64;

  const uint32_t tiny_and_adj[3] = {0xd65f03c0U, 0x11001c00U, 0xd65f03c0U};
  const uint32_t fwd_over_ret[4] = {0xb4000040U, 0xd65f03c0U, 0x52800020U, 0xd65f03c0U};
  const uint32_t jmp_to_loop_hdr[5] = {0x14000002U, 0x11000400U, 0x35ffffe0U, 0xd65f03c0U,
                                       0xd503201fU};
  TEST_CHECK(infer_unbounded_code_limit(raw_bytes(tiny_and_adj), sizeof(tiny_and_adj), 0x100000ULL,
                                        64U) == 4U &&
             infer_unbounded_code_limit(raw_bytes(fwd_over_ret), sizeof(fwd_over_ret), 0x100000ULL,
                                        64U) == 16U &&
             infer_unbounded_code_limit(raw_bytes(jmp_to_loop_hdr), sizeof(jmp_to_loop_hdr),
                                        0x100000ULL, 64U) == 16U);

  constexpr uintptr_t kBase = 0x10000000U;
  constexpr uint64_t kDst = 0x20012340ULL;
  uint8_t stub16[16]{};
  emit_word(stub16, 0U, 0x58000051U), emit_word(stub16, 4U, 0xd61f0220U);
  std::memcpy(stub16 + 8U, &kDst, sizeof(kDst));
  StubInfo si{};
  TEST_CHECK(classify_stub(stub16, sizeof(stub16), kBase, &si) &&
             si.kind == StubKind::LiteralJump && si.inline_literal && si.stub_size == 16U &&
             infer_unbounded_code_limit(stub16, sizeof(stub16), kBase, 64U) == 16U);
  for (size_t cnt : {size_t{1}, size_t{3}, size_t{4}}) {
    Plan sp{};
    TEST_CHECK(analyze(stub16, sizeof(stub16), kBase, cnt, &sp) == Error::None && sp.count == 1U &&
               sp.instructions[0].kind == Kind::Branch && !sp.needs_continuation);
  }

  uint8_t stub_noninline[0x50]{};
  emit_word(stub_noninline, 0U, 0x58000210U), emit_word(stub_noninline, 4U, 0xd61f0200U);
  std::memcpy(stub_noninline + 0x40U, &kDst, sizeof(kDst));
  Plan sp_ni{};
  TEST_CHECK(classify_stub(stub_noninline, sizeof(stub_noninline), kBase, &si) &&
             si.kind == StubKind::LiteralJump && !si.inline_literal &&
             analyze(stub_noninline, sizeof(stub_noninline), kBase, 2U, &sp_ni) == Error::None &&
             sp_ni.count == 2U && sp_ni.instructions[0].kind == Kind::LiteralX);

  uint8_t stub_imm[24]{}, stub_plt[16]{};
  emit_word(stub_imm, 0U, 0xd50324dfU),
      emit_address(stub_imm, 4U, 16U, static_cast<uintptr_t>(kDst));
  emit_word(stub_imm, 20U, 0xd61f0200U);
  emit_word(stub_plt, 0U, 0x90000010U), emit_word(stub_plt, 4U, 0xf9404211U);
  emit_word(stub_plt, 8U, 0x91020210U), emit_word(stub_plt, 12U, 0xd61f0220U);
  TEST_CHECK(classify_stub(stub_imm, sizeof(stub_imm), kBase, &si) &&
             si.kind == StubKind::ImmBuildJump && si.stub_size == 24U && si.has_bti &&
             classify_stub(stub_plt, sizeof(stub_plt), kBase, &si) && si.kind == StubKind::Plt);

  uint8_t wf_out[256]{};
  WholeFuncPlan wf{};
  const uint32_t leaf_loop[7] = {0x52800001U, 0x34000080U, 0x0b000021U, 0x51000400U,
                                 0x17fffffdU, 0x2a0103e0U, 0xd65f03c0U};
  const uint32_t nonleaf[6] = {0xa9bf7bfdU, 0x94000010U, 0xd63f0100U,
                               0xd4000001U, 0xa8c17bfdU, 0xd65f03c0U};
  TEST_CHECK(plan_whole_leaf_function(raw_bytes(leaf_loop), sizeof(leaf_loop), 0x100000ULL,
                                      0x500000ULL, sizeof(wf_out), 12U, EmitPolicy{},
                                      &wf) == Error::None &&
             wf.copied_size == 28U &&
             emit_whole_leaf_function(wf, 0x100000ULL, 0x500000ULL, wf_out, sizeof(wf_out)) ==
                 Error::None &&
             plan_whole_leaf_function(raw_bytes(nonleaf), sizeof(nonleaf), 0x100000ULL, 0x500000ULL,
                                      sizeof(wf_out), 12U, EmitPolicy{false, true, false, false},
                                      &wf) == Error::None &&
             wf.has_calls);

#if UINTPTR_MAX == UINT64_MAX
  const uint32_t bl_live_x16[4] = {0xd28000f0U, 0x94000020U, 0x8b100000U, 0xd65f03c0U};
  const uint32_t excl_live_x16[6] = {0xc85f7e00U, 0x91000400U, 0xc8017e00U,
                                     0x35ffffa1U, 0x94000020U, 0xd65f03c0U};
  TEST_CHECK(plan_whole_leaf_function(raw_bytes(bl_live_x16), sizeof(bl_live_x16), 0x100000ULL,
                                      0x800000000ULL, sizeof(wf_out), 16U,
                                      EmitPolicy{true, false, false, false}, &wf) == Error::None &&
             emit_whole_leaf_function(wf, 0x100000ULL, 0x800000000ULL, wf_out, sizeof(wf_out)) ==
                 Error::None &&
             (read_unaligned<uint32_t>(wf_out, wf.lengths[0]) & 0x1fU) == 17U);
  TEST_CHECK(plan_whole_leaf_function(raw_bytes(excl_live_x16), sizeof(excl_live_x16), 0x100000ULL,
                                      0x800000000ULL, sizeof(wf_out), 8U,
                                      EmitPolicy{true, false, false, false}, &wf) == Error::None &&
             wf.has_exclusive_ops && wf.instructions[0].reads_x16 &&
             emit_whole_leaf_function(wf, 0x100000ULL, 0x800000000ULL, wf_out, sizeof(wf_out)) ==
                 Error::None &&
             (read_unaligned<uint32_t>(wf_out, wf.offsets[4]) & 0x1fU) == 17U);
#endif

  const uint32_t llsc_inc[6] = {0x885ffc01U, 0x11000422U, 0x8803fc02U,
                                0x35ffffa3U, 0x2a0103e0U, 0xd65f03c0U};
  const uint32_t bad_unpaired[3] = {0x885ffc01U, 0x2a0103e0U, 0xd65f03c0U};
  const uint32_t internal_bl[4] = {0x52800001U, 0x94000001U, 0xd503201fU, 0xd65f03c0U};
  Plan partial{};
  TEST_CHECK(analyze(raw_bytes(llsc_inc), sizeof(llsc_inc), 0x100000ULL, 1U, &partial) ==
                 Error::Unsupported &&
             partial.requires_whole_func_exclusive &&
             plan_whole_leaf_function(raw_bytes(llsc_inc), sizeof(llsc_inc), 0x100000ULL,
                                      0x120000ULL, sizeof(wf_out), 4U,
                                      EmitPolicy{false, true, false, false}, &wf) == Error::None &&
             wf.has_exclusive_ops &&
             plan_whole_leaf_function(raw_bytes(bad_unpaired), sizeof(bad_unpaired), 0x100000ULL,
                                      0x120000ULL, sizeof(wf_out), 4U, EmitPolicy{},
                                      &wf) == Error::Unsupported &&
             plan_whole_leaf_function(raw_bytes(internal_bl), sizeof(internal_bl), 0x100000ULL,
                                      0x120000ULL, sizeof(wf_out), 12U, EmitPolicy{},
                                      &wf) == Error::Unsupported);
}

void test_arm32_and_thumb_reloc() {
  using namespace yukiihook::arm32;
  uint8_t out[256]{};
  Plan p{};

  const uint32_t a32_words[2] = {0xe59f0020U, 0xea000006U};
  uint32_t enc_b = 0U;
  uint16_t b_hw1 = 0U, b_hw2 = 0U;
  Instruction dec_i{};
  TEST_CHECK(
      plan(raw_bytes(a32_words), sizeof(a32_words), 0x200000U, 0x201000U, sizeof(out), 8U, false,
           &p) == Error::None &&
      p.instructions[0].kind == Kind::ArmLiteral && p.instructions[1].kind == Kind::ArmBranch &&
      !p.needs_continuation && emit(p, 0x200000U, 0x201000U, out, sizeof(out)) == Error::None &&
      detail::encode_a32_branch(0x200000U, 0x200020U, 14U, false, &enc_b) && enc_b == 0xea000006U &&
      detail::encode_t32_b_t4(0x300000U, 0x301000U, &b_hw1, &b_hw2) &&
      detail::decode_t32(b_hw1, b_hw2, 0x300000U, &dec_i) == Error::None &&
      dec_i.kind == Kind::ThumbBranch32 && dec_i.target == 0x301001U &&
      detail::decode_t16(0xb120U, 0x300000U, &dec_i) == Error::None &&
      dec_i.kind == Kind::ThumbCbz);

  const uint16_t t16_fpic[4] = {0x4802U, 0x4478U, 0x6800U, 0x4770U};
  TEST_CHECK(plan(raw_bytes(t16_fpic), sizeof(t16_fpic), 0x300000U, 0x310000U, sizeof(out), 8U,
                  true, &p) == Error::None &&
             emit(p, 0x300000U, 0x310000U, out, sizeof(out)) == Error::None &&
             read_unaligned<uint32_t>(out, p.offsets[1] + p.lengths[1] - 4U) == 0x00300006U);

  const uint16_t it_ldr_pc[4] = {0xbf08U, 0xf8dfU, 0xf010U, 0x4770U};
  const uint16_t it_mov_pc[3] = {0xbf08U, 0x46ffU, 0x4770U};
  TEST_CHECK(plan(raw_bytes(it_ldr_pc), sizeof(it_ldr_pc), 0x300400U, 0x310400U, sizeof(out), 6U,
                  true, &p) == Error::None &&
             p.needs_continuation && p.lengths[0] == 28U &&
             emit(p, 0x300400U, 0x310400U, out, sizeof(out)) == Error::None &&
             (read_unaligned<uint16_t>(out) & 0xff00U) == 0xd100U &&
             plan(raw_bytes(it_mov_pc), sizeof(it_mov_pc), 0x300500U, 0x310500U, sizeof(out), 4U,
                  true, &p) == Error::None &&
             p.needs_continuation && p.lengths[0] == 12U);

  const uint16_t it_cmpw_copy[5] = {0xbf04U, 0xf5b0U, 0x7f80U, 0x2001U, 0x4770U};
  const uint16_t it_cmpw_pcrel[6] = {0xbf04U, 0xf5b0U, 0x7f80U, 0xf8dfU, 0x0010U, 0x4770U};
  const uint16_t it_buf_hws[4] = {0xbf00U, 0xbf08U, 0x2001U, 0x4770U};
  const uint16_t it_fwd_hws[6] = {0x2001U, 0xbf06U, 0x3001U, 0x3002U, 0x3801U, 0x4770U};
  const uint8_t* tb = raw_bytes(it_fwd_hws);
  TEST_CHECK(analyze(raw_bytes(it_cmpw_copy), sizeof(it_cmpw_copy), 0x300180U, 4U, true, &p) ==
                 Error::None &&
             p.instructions[0].kind == Kind::ThumbItGroup &&
             analyze(raw_bytes(it_cmpw_pcrel), sizeof(it_cmpw_pcrel), 0x300180U, 4U, true, &p) ==
                 Error::Unsupported &&
             !thumb_inside_it_buf(raw_bytes(it_buf_hws), 2U) &&
             thumb_inside_it_buf(raw_bytes(it_buf_hws), 4U) &&
             !thumb_inside_it_buf(raw_bytes(it_buf_hws), 6U) && !thumb_inside_it_forward(tb, 2U) &&
             thumb_inside_it_forward(tb, 4U) && thumb_inside_it_forward(tb, 8U) &&
             !thumb_inside_it_forward(tb, 10U));

  const uint16_t t16_bcond_promote[4] = {0x270eU, 0xd102U, 0x2145U, 0x4770U};
  TEST_CHECK(plan(raw_bytes(t16_bcond_promote), sizeof(t16_bcond_promote), 0x300000U, 0x340000U,
                  sizeof(out), 6U, true, &p) == Error::None &&
             p.lengths[0] == 2U && p.lengths[1] == 4U && p.lengths[2] == 2U &&
             emit(p, 0x300000U, 0x340000U, out, sizeof(out)) == Error::None &&
             read_unaligned<uint16_t>(out, 0U) == 0x270eU &&
             (read_unaligned<uint16_t>(out, 2U) & 0xf800U) == 0xf000U &&
             read_unaligned<uint16_t>(out, 6U) == 0x2145U);

  const uint16_t tbb_hws[2] = {0xe8d0U, 0xf001U};
  std::memset(out, 0, sizeof(out));
  TEST_CHECK(plan(raw_bytes(tbb_hws), sizeof(tbb_hws), 0x300200U, 0x310200U, sizeof(out), 4U, true,
                  &p) == Error::None &&
             !p.needs_continuation &&
             emit(p, 0x300200U, 0x310200U, out, sizeof(out)) == Error::None);
  bool saw_orr_w = false;
  for (size_t off = 0U; off + 4U <= p.code_size; off += 2U) {
    if ((read_unaligned<uint16_t>(out, off) & 0xfff0U) == 0xf040U &&
        (read_unaligned<uint16_t>(out, off + 2U) & 0xf0ffU) == 0x0001U) {
      saw_orr_w = true;
    }
  }
  const uint16_t tbb_inline_overlap[4] = {0xe8dfU, 0xf000U, 0x0201U, 0x0403U};
  const uint32_t a32_boundary[4] = {0x0a000001U, 0xe320f000U, 0xe12fff1eU, 0xeafffffcU};
  const uint16_t t_tbb_non_pc[8] = {0xbf00U, 0xbf00U, 0xe8d0U, 0xf001U,
                                    0xbf00U, 0xe7faU, 0x4770U, 0xbf00U};
  const uint16_t it_tbb_fn[9] = {0xbf00U, 0xbf00U, 0xbf98U, 0xe8dfU, 0xf000U,
                                 0x0101U, 0xe7f9U, 0x4770U, 0xbf00U};
  const uint16_t ldm_non_sp[8] = {0xbf00U, 0xbf00U, 0xe894U, 0x8001U,
                                  0xbf00U, 0xe7faU, 0x4770U, 0xbf00U};
  TEST_CHECK(
      saw_orr_w &&
      analyze(raw_bytes(tbb_inline_overlap), sizeof(tbb_inline_overlap), 0x300000U, 8U, true, &p) ==
          Error::Overlap &&
      has_interior_branch(raw_bytes(a32_boundary), sizeof(a32_boundary), 0x200000U, 8U, false) &&
      has_interior_branch(raw_bytes(t_tbb_non_pc), sizeof(t_tbb_non_pc), 0x200000U, 4U, true) &&
      has_interior_branch(raw_bytes(it_tbb_fn), sizeof(it_tbb_fn), 0x200000U, 4U, true) &&
      has_interior_branch(raw_bytes(ldm_non_sp), sizeof(ldm_non_sp), 0x200000U, 4U, true));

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
             dec_i.kind == Kind::Copy &&
             detail::decode_t32(0xfa0fU, 0xf081U, 0x200000U, &dec_i) == Error::None &&
             dec_i.kind == Kind::Copy);
  for (uint16_t bad_ldrd_hw2 : {uint16_t{0xd008U}, uint16_t{0x0d08U}, uint16_t{0x2208U}}) {
    TEST_CHECK(detail::decode_t32(0xe9dfU, bad_ldrd_hw2, 0x300800U, &dec_i) == Error::Unsupported);
  }
  TEST_CHECK(detail::decode_t32(0xf000U, 0xe801U, 0x200000U, &dec_i) == Error::Unsupported &&
             detail::decode_t32(0xf8b0U, 0xf000U, 0x200000U, &dec_i) == Error::Unsupported &&
             detail::decode_t32(0xf890U, 0xf000U, 0x200000U, &dec_i) == Error::Unsupported);

  const uint32_t a32_vldr16[2] = {0xed9f0902U, 0xe12fff1eU};
  const uint16_t t32_vldr16[4] = {0xed9fU, 0x0902U, 0x4770U, 0xbf00U};
  const uint32_t a32_ldrd[2] = {0xe1cf01d0U, 0xe12fff1eU};
  const uint16_t t32_ldrd[3] = {0xe9dfU, 0x0104U, 0x4770U};
  const uint32_t alu_asr_fn[2] = {0xe08f0142U, 0xe12fff1eU};
  TEST_CHECK(plan(raw_bytes(a32_vldr16), sizeof(a32_vldr16), 0x200000U, 0x400000U, sizeof(out), 8U,
                  false, &p) == Error::None &&
             emit(p, 0x200000U, 0x400000U, out, sizeof(out)) == Error::None &&
             read_unaligned<uint32_t>(out, 16U) == 0xed900900U &&
             plan(raw_bytes(t32_vldr16), sizeof(t32_vldr16), 0x300000U, 0x500000U, sizeof(out), 6U,
                  true, &p) == Error::None &&
             emit(p, 0x300000U, 0x500000U, out, sizeof(out)) == Error::None);
  TEST_CHECK(plan(raw_bytes(a32_ldrd), sizeof(a32_ldrd), 0x200000U, 0x201000U, sizeof(out), 4U,
                  false, &p) == Error::None &&
             emit(p, 0x200000U, 0x201000U, out, sizeof(out)) == Error::None);
  const uint32_t load_w = read_unaligned<uint32_t>(out, 16U);
  TEST_CHECK(((load_w >> 16U) & 0xfU) != ((load_w >> 12U) & 0xfU) &&
             plan(raw_bytes(t32_ldrd), sizeof(t32_ldrd), 0x200000U, 0x201000U, sizeof(out), 4U,
                  true, &p) == Error::None &&
             emit(p, 0x200000U, 0x201000U, out, sizeof(out)) == Error::None);
  const uint16_t hw1 = read_unaligned<uint16_t>(out, 16U), hw2 = read_unaligned<uint16_t>(out, 18U);
  TEST_CHECK((hw1 & 0xfU) != ((hw2 >> 12U) & 0xfU) && (hw1 & 0xfU) != ((hw2 >> 8U) & 0xfU) &&
             plan(raw_bytes(alu_asr_fn), sizeof(alu_asr_fn), 0x200000U, 0x201000U, sizeof(out), 4U,
                  false, &p) == Error::None);

  uint8_t lr_reg = 0xffU, isl[16]{};
  uintptr_t callee = 0U;
  const uint32_t a32_lr[2] = {0xe1a0100eU, 0xea000006U};
  const uint16_t t32_framed_lr[6] = {0xb580U, 0x466fU, 0x4673U, 0xf000U, 0xf810U, 0xbd80U};
  TEST_CHECK(detect_caller_lr_thunk(raw_bytes(a32_lr), sizeof(a32_lr), false, &lr_reg, 0x200000U,
                                    &callee) &&
             lr_reg == 1U && callee == 0x200024U &&
             detect_caller_lr_thunk(raw_bytes(t32_framed_lr), sizeof(t32_framed_lr), true, &lr_reg,
                                    0x300001U, &callee) &&
             lr_reg == 3U && callee == 0x30002bU &&
             emit_entry_island(isl, sizeof(isl), 0x400000U, 0x500001U, true) == 8U &&
             emit_entry_island(isl, sizeof(isl), 0x400000U, 0x500000U, false) == 8U);

  for (uintptr_t src : {uintptr_t{0x01001000U}, uintptr_t{0x01001002U}}) {
    uint8_t defl[6]{};
    TEST_CHECK(emit_thumb_deflector_jump(defl, sizeof(defl), src, 0x01000008U) == 6U &&
               detail::decode_t32(read_unaligned<uint16_t>(defl, 2U),
                                  read_unaligned<uint16_t>(defl, 4U),
                                  static_cast<uint32_t>(src + 2U), &dec_i) == Error::None &&
               dec_i.kind == Kind::ThumbBlx32 && dec_i.target == 0x01000008U);
  }
  uint8_t bad_defl[6]{};
  TEST_CHECK(emit_thumb_deflector_jump(bad_defl, 6U, 0x01001001U, 0x01000008U) == 0U &&
             emit_thumb_deflector_jump(bad_defl, 6U, 0x01001000U, 0x03000000U) == 0U);
}

void test_arm32_bounds_stubs_and_whole_func() {
  using namespace yukiihook::arm32;

  const uint16_t t16_tiny_adj[3] = {0x4770U, 0x3007U, 0x4770U};
  const uint32_t a32_tiny_adj[2] = {0xe12fff1eU, 0xe2800001U};
  const uint16_t t16_fwd_over_ret[4] = {0xb108U, 0x4770U, 0x2005U, 0x4770U};
  TEST_CHECK(infer_unbounded_code_limit(raw_bytes(t16_tiny_adj), sizeof(t16_tiny_adj), 0x300001U,
                                        true, 64U) == 2U &&
             infer_unbounded_code_limit(raw_bytes(a32_tiny_adj), sizeof(a32_tiny_adj), 0x200000U,
                                        false, 64U) == 4U &&
             infer_unbounded_code_limit(raw_bytes(t16_fwd_over_ret), sizeof(t16_fwd_over_ret),
                                        0x300000U, true, 64U) == 8U);

  constexpr uintptr_t kBase = 0x20000000U;
  constexpr uint32_t kDstThumb = 0x30001001U, kDstArm = 0x30002000U;
  StubInfo si{};
  Plan sp{};
  uint8_t a32_lit_stub[8]{}, t32_lit_stub[8]{}, a32_imm_stub[12]{}, defl_stub[6]{};
  const uint32_t ldr_pc = 0xe51ff004U, bx_r12 = 0xe12fff1cU;
  const uint16_t t_ldr_h1 = 0xf8dfU, t_ldr_h2 = 0xf000U;
  const uint32_t lo = kDstArm & 0xffffU, hi = (kDstArm >> 16U) & 0xffffU;
  const uint32_t movw = 0xe300c000U | ((lo & 0xf000U) << 4U) | (lo & 0xfffU);
  const uint32_t movt = 0xe340c000U | ((hi & 0xf000U) << 4U) | (hi & 0xfffU);
  std::memcpy(a32_lit_stub, &ldr_pc, 4U), std::memcpy(a32_lit_stub + 4U, &kDstThumb, 4U);
  std::memcpy(t32_lit_stub, &t_ldr_h1, 2U), std::memcpy(t32_lit_stub + 2U, &t_ldr_h2, 2U);
  std::memcpy(t32_lit_stub + 4U, &kDstThumb, 4U);
  std::memcpy(a32_imm_stub, &movw, 4U), std::memcpy(a32_imm_stub + 4U, &movt, 4U);
  std::memcpy(a32_imm_stub + 8U, &bx_r12, 4U);
  uintptr_t thunk_res = 0U;
  TEST_CHECK(classify_stub(a32_lit_stub, sizeof(a32_lit_stub), kBase, false, &si) &&
             si.kind == StubKind::LiteralJump && si.stub_size == 8U && si.target == kDstThumb &&
             infer_unbounded_code_limit(a32_lit_stub, sizeof(a32_lit_stub), kBase, false, 64U) ==
                 8U &&
             plan(a32_lit_stub, sizeof(a32_lit_stub), kBase, kBase + 0x100U, 64U, 8U, false, &sp) ==
                 Error::None &&
             sp.lengths[0] == 8U);
  TEST_CHECK(classify_stub(t32_lit_stub, sizeof(t32_lit_stub), kBase, true, &si) &&
             si.kind == StubKind::LiteralJump && si.inline_literal && si.stub_size == 8U &&
             analyze(t32_lit_stub, sizeof(t32_lit_stub), kBase, 6U, true, &sp) == Error::None &&
             sp.count == 1U && sp.instructions[0].kind == Kind::ThumbBranch32 &&
             classify_stub(a32_imm_stub, sizeof(a32_imm_stub), kBase, false, &si) &&
             si.kind == StubKind::ImmBuildJump && si.stub_size == 12U && si.target == kDstArm &&
             emit_thumb_deflector_jump(defl_stub, sizeof(defl_stub), kBase, kBase + 0x2000U) ==
                 6U &&
             classify_stub(defl_stub, sizeof(defl_stub), kBase, true, &si) &&
             si.kind == StubKind::Deflector &&
             !resolve_thunk(defl_stub, sizeof(defl_stub), kBase, true, &thunk_res));

  uint8_t wf_out[256]{};
  WholeFuncPlan wf{};
  const uint16_t t16_leaf_loop[10] = {0x2100U, 0xb118U, 0x4401U, 0x3801U, 0xe7fbU,
                                      0xbf00U, 0x4608U, 0x4770U, 0xbeefU, 0xdeadU};
  const uint16_t t16_nonleaf[7] = {0xb510U, 0xf000U, 0xf820U, 0x4798U, 0xdf00U, 0xe7faU, 0xbd10U};
  const uint16_t t16_internal_bl[5] = {0xb510U, 0xf000U, 0xf800U, 0xbf00U, 0xbd10U};
  const uint16_t t16_it_wf[11] = {0x0001U, 0x2900U, 0xbfccU, 0x3901U, 0x4770U, 0xbf08U,
                                  0x3001U, 0xe7f8U, 0xbf00U, 0xbeefU, 0xdeadU};
  const uint16_t t16_it_pcrel_wf[14] = {0xb110U, 0xbf18U, 0xf8dfU, 0x2010U, 0xbf0cU,
                                        0x200aU, 0x4610U, 0x4770U, 0xbf00U, 0xbf00U,
                                        0xbf00U, 0xbf00U, 0x3344U, 0x1122U};
  const uint16_t t16_mid_it_branch[4] = {0xe000U, 0xbf08U, 0x2001U, 0x4770U};
  TEST_CHECK(
      plan_whole_leaf_function(raw_bytes(t16_leaf_loop), sizeof(t16_leaf_loop), 0x300000U,
                               0x310000U, sizeof(wf_out), 4U, true, &wf) == Error::None &&
      wf.copied_size == 16U &&
      emit_whole_leaf_function(wf, 0x300000U, 0x310000U, wf_out, sizeof(wf_out)) == Error::None &&
      plan_whole_leaf_function(raw_bytes(t16_nonleaf), sizeof(t16_nonleaf), 0x300000U, 0x310000U,
                               sizeof(wf_out), 4U, true, &wf) == Error::None &&
      wf.has_calls &&
      plan_whole_leaf_function(raw_bytes(t16_internal_bl), sizeof(t16_internal_bl), 0x300000U,
                               0x310000U, sizeof(wf_out), 4U, true, &wf) == Error::Unsupported &&
      plan_whole_leaf_function(raw_bytes(t16_it_wf), sizeof(t16_it_wf), 0x300000U, 0x310000U,
                               sizeof(wf_out), 4U, true, &wf) == Error::None &&
      emit_whole_leaf_function(wf, 0x300000U, 0x310000U, wf_out, sizeof(wf_out)) == Error::None &&
      plan_whole_leaf_function(raw_bytes(t16_it_pcrel_wf), sizeof(t16_it_pcrel_wf), 0x300000U,
                               0x310000U, sizeof(wf_out), 4U, true, &wf) == Error::None &&
      plan_whole_leaf_function(raw_bytes(t16_mid_it_branch), sizeof(t16_mid_it_branch), 0x300000U,
                               0x310000U, sizeof(wf_out), 4U, true, &wf) == Error::Unsupported);

  const uint32_t a32_llsc_loop[7] = {0xe1901f9fU, 0xe2812001U, 0xe1803f92U, 0xe3530000U,
                                     0x1afffffaU, 0xe1a00001U, 0xe12fff1eU};
  const uint32_t llsc_escape_bad[7] = {0xe1902f9fU, 0xe3520000U, 0x0a000001U, 0xe1803f91U,
                                       0xe12fff1eU, 0xe3a00000U, 0xe12fff1eU};
  const uint32_t llsc_escape_clrex[7] = {0xe1902f9fU, 0xe3520000U, 0x0a000001U, 0xe1803f91U,
                                         0xe12fff1eU, 0xf57ff01fU, 0xe12fff1eU};
  TEST_CHECK(analyze(raw_bytes(a32_llsc_loop), sizeof(a32_llsc_loop), 0x200000U, 4U, false, &sp) ==
                 Error::Unsupported &&
             sp.requires_whole_func_exclusive &&
             plan_whole_leaf_function(raw_bytes(a32_llsc_loop), sizeof(a32_llsc_loop), 0x200000U,
                                      0x210000U, sizeof(wf_out), 4U, false, &wf) == Error::None &&
             wf.has_exclusive_ops &&
             analyze_whole_leaf_function(raw_bytes(llsc_escape_bad), sizeof(llsc_escape_bad),
                                         0x200000U, 8U, false, &wf) == Error::Unsupported &&
             analyze_whole_leaf_function(raw_bytes(llsc_escape_clrex), sizeof(llsc_escape_clrex),
                                         0x200000U, 8U, false, &wf) == Error::None &&
             wf.has_exclusive_ops);
}

void test_x86_expanded_opcodes_and_caller_thunks() {
  using namespace x86;
  DecodedInsn d{};
  // System / misc / bit-count / fence / rdrand / cmpxchg8b/16b encodings.
  const uint8_t xlatb[] = {0xd7};
  const uint8_t syscall_i[] = {0x0f, 0x05};
  const uint8_t rdtsc_i[] = {0x0f, 0x31};
  const uint8_t sysenter_i[] = {0x0f, 0x34};
  const uint8_t popcnt_r[] = {0xf3, 0x48, 0x0f, 0xb8, 0xc1};
  const uint8_t tzcnt_r[] = {0xf3, 0x0f, 0xbc, 0xd1};
  const uint8_t lzcnt_m[] = {0xf3, 0x0f, 0xbd, 0x05, 0x20, 0x00, 0x00, 0x00};
  const uint8_t lfence_i[] = {0x0f, 0xae, 0xe8};
  const uint8_t mfence_i[] = {0x0f, 0xae, 0xf0};
  const uint8_t sfence_i[] = {0x0f, 0xae, 0xf8};
  const uint8_t ldmxcsr_m[] = {0x0f, 0xae, 0x15, 0x10, 0x00, 0x00, 0x00};
  const uint8_t stmxcsr_reg_bad[] = {0x0f, 0xae, 0xd8};
  const uint8_t clflushopt_m[] = {0x66, 0x0f, 0xae, 0x3d, 0x40, 0x00, 0x00, 0x00};
  const uint8_t clwb_m[] = {0x66, 0x0f, 0xae, 0x35, 0x40, 0x00, 0x00, 0x00};
  const uint8_t rdrand_r[] = {0x48, 0x0f, 0xc7, 0xf0};
  const uint8_t rdseed_r[] = {0x0f, 0xc7, 0xf9};
  const uint8_t rdrand_mem_bad[] = {0x0f, 0xc7, 0x35, 0x00, 0x00, 0x00, 0x00};
  const uint8_t lock_rdrand_bad[] = {0xf0, 0x0f, 0xc7, 0xf0};
  const uint8_t lock_cmpxchg16b[] = {0xf0, 0x48, 0x0f, 0xc7, 0x0d, 0x80, 0x00, 0x00, 0x00};
  TEST_CHECK(decode_one(Mode::kX64, xlatb, sizeof(xlatb), 0x1000U, &d) == Error::kNone &&
             d.length == 1U);
  TEST_CHECK(decode_one(Mode::kX64, syscall_i, sizeof(syscall_i), 0x1000U, &d) == Error::kNone &&
             d.length == 2U);
  TEST_CHECK(decode_one(Mode::kX64, rdtsc_i, sizeof(rdtsc_i), 0x1000U, &d) == Error::kNone &&
             d.length == 2U);
  TEST_CHECK(decode_one(Mode::kX86, sysenter_i, sizeof(sysenter_i), 0x1000U, &d) == Error::kNone &&
             d.length == 2U);
  TEST_CHECK(decode_one(Mode::kX64, popcnt_r, sizeof(popcnt_r), 0x1000U, &d) == Error::kNone &&
             d.length == 5U);
  TEST_CHECK(decode_one(Mode::kX64, tzcnt_r, sizeof(tzcnt_r), 0x1000U, &d) == Error::kNone &&
             d.length == 4U);
  TEST_CHECK(decode_one(Mode::kX64, lzcnt_m, sizeof(lzcnt_m), 0x1000U, &d) == Error::kNone &&
             d.length == 8U && d.is_rip_relative && d.memory_size == 4U);
  TEST_CHECK(decode_one(Mode::kX64, lfence_i, sizeof(lfence_i), 0x1000U, &d) == Error::kNone &&
             d.length == 3U &&
             decode_one(Mode::kX64, mfence_i, sizeof(mfence_i), 0x1000U, &d) == Error::kNone &&
             decode_one(Mode::kX64, sfence_i, sizeof(sfence_i), 0x1000U, &d) == Error::kNone);
  TEST_CHECK(decode_one(Mode::kX64, ldmxcsr_m, sizeof(ldmxcsr_m), 0x1000U, &d) == Error::kNone &&
             d.memory_size == 4U);
  TEST_CHECK(decode_one(Mode::kX64, stmxcsr_reg_bad, sizeof(stmxcsr_reg_bad), 0x1000U, &d) ==
             Error::kUnsupportedInstruction);
  TEST_CHECK(decode_one(Mode::kX64, clflushopt_m, sizeof(clflushopt_m), 0x1000U, &d) ==
                 Error::kNone &&
             d.memory_size == 64U &&
             decode_one(Mode::kX64, clwb_m, sizeof(clwb_m), 0x1000U, &d) == Error::kNone &&
             d.memory_size == 64U);
  TEST_CHECK(decode_one(Mode::kX64, rdrand_r, sizeof(rdrand_r), 0x1000U, &d) == Error::kNone &&
             decode_one(Mode::kX86, rdseed_r, sizeof(rdseed_r), 0x1000U, &d) == Error::kNone);
  TEST_CHECK(decode_one(Mode::kX64, rdrand_mem_bad, sizeof(rdrand_mem_bad), 0x1000U, &d) ==
                 Error::kUnsupportedInstruction &&
             decode_one(Mode::kX64, lock_rdrand_bad, sizeof(lock_rdrand_bad), 0x1000U, &d) ==
                 Error::kUnsupportedInstruction);
  TEST_CHECK(decode_one(Mode::kX64, lock_cmpxchg16b, sizeof(lock_cmpxchg16b), 0x1000U, &d) ==
                 Error::kNone &&
             d.memory_size == 16U);

  // Scalar/packed SSE/AVX/EVEX opcodes & EVEX #UD validation.
  const uint8_t ucomisd_m[] = {0x66, 0x0f, 0x2e, 0x05, 0x18, 0x00, 0x00, 0x00};
  const uint8_t cvtsi2sd_m[] = {0xf2, 0x48, 0x0f, 0x2a, 0x05, 0x18, 0x00, 0x00, 0x00};
  const uint8_t cvttsd2si_r10[] = {0xf2, 0x4c, 0x0f, 0x2c, 0x15, 0x30, 0x00, 0x00, 0x00, 0xc3};
  const uint8_t sqrtsd_m[] = {0xf2, 0x0f, 0x51, 0x05, 0x10, 0x00, 0x00, 0x00};
  const uint8_t pcmpgtd_m[] = {0x66, 0x0f, 0x66, 0x05, 0x20, 0x00, 0x00, 0x00};
  const uint8_t psrld_imm[] = {0x66, 0x0f, 0x72, 0xd0, 0x04};
  const uint8_t psrld_bad_grp[] = {0x66, 0x0f, 0x72, 0xc0, 0x04};
  const uint8_t psrlq_var[] = {0x66, 0x0f, 0xd3, 0xc1};
  const uint8_t pinsrw_m[] = {0x66, 0x0f, 0xc4, 0x05, 0x10, 0x00, 0x00, 0x00, 0x01};
  const uint8_t pextrw_r[] = {0x66, 0x0f, 0xc5, 0xc1, 0x03};
  const uint8_t pextrw_mem_bad[] = {0x66, 0x0f, 0xc5, 0x05, 0x10, 0x00, 0x00, 0x00, 0x03};
  // EVEX vpcmpgtd k1, xmm0, xmm1 (valid) vs EVEX vpunpckldq with B=1 broadcast (invalid #UD).
  const uint8_t evex_vpcmpgtd_k1[] = {0x62, 0xf1, 0x7d, 0x08, 0x66, 0xc9};
  const uint8_t evex_punpcklbw_bcast_bad[] = {0x62, 0xf1, 0x7d, 0x18, 0x60, 0x01};
  const uint8_t evex_vcmpps_rprime_bad[] = {0x62, 0xe1, 0x7c, 0x08, 0xc2, 0xc9, 0x00};
  TEST_CHECK(decode_one(Mode::kX64, ucomisd_m, sizeof(ucomisd_m), 0x1000U, &d) == Error::kNone &&
             d.memory_size == 8U);
  TEST_CHECK(decode_one(Mode::kX64, cvtsi2sd_m, sizeof(cvtsi2sd_m), 0x1000U, &d) == Error::kNone &&
             d.memory_size == 8U);
  TEST_CHECK(decode_one(Mode::kX64, sqrtsd_m, sizeof(sqrtsd_m), 0x1000U, &d) == Error::kNone &&
             d.memory_size == 8U);
  TEST_CHECK(decode_one(Mode::kX64, pcmpgtd_m, sizeof(pcmpgtd_m), 0x1000U, &d) == Error::kNone &&
             d.memory_size == 16U);
  TEST_CHECK(decode_one(Mode::kX64, psrld_imm, sizeof(psrld_imm), 0x1000U, &d) == Error::kNone &&
             d.length == 5U &&
             decode_one(Mode::kX64, psrld_bad_grp, sizeof(psrld_bad_grp), 0x1000U, &d) ==
                 Error::kUnsupportedInstruction);
  TEST_CHECK(decode_one(Mode::kX64, psrlq_var, sizeof(psrlq_var), 0x1000U, &d) == Error::kNone &&
             d.length == 4U);
  TEST_CHECK(decode_one(Mode::kX64, pinsrw_m, sizeof(pinsrw_m), 0x1000U, &d) == Error::kNone &&
             d.memory_size == 2U &&
             decode_one(Mode::kX64, pextrw_r, sizeof(pextrw_r), 0x1000U, &d) == Error::kNone &&
             decode_one(Mode::kX64, pextrw_mem_bad, sizeof(pextrw_mem_bad), 0x1000U, &d) ==
                 Error::kUnsupportedInstruction);
  TEST_CHECK(decode_one(Mode::kX64, evex_vpcmpgtd_k1, sizeof(evex_vpcmpgtd_k1), 0x1000U, &d) ==
             Error::kNone);
  TEST_CHECK(decode_one(Mode::kX64, evex_punpcklbw_bcast_bad, sizeof(evex_punpcklbw_bcast_bad),
                        0x1000U, &d) == Error::kUnsupportedInstruction);
  TEST_CHECK(decode_one(Mode::kX64, evex_vcmpps_rprime_bad, sizeof(evex_vcmpps_rprime_bad), 0x1000U,
                        &d) == Error::kUnsupportedInstruction);

  // Far RIP-relative scratch-register avoidance for REX.R GPR dest (cvttsd2si %r10) & cmpxchg16b.
  BlockPolicy far_pol{};
  far_pol.allow_indirect_far = true;
  far_pol.notrack_direct_far = true;
  far_pol.allow_stack_scratch = true;
  BlockPlan far_plan{};
  uint8_t far_out[256]{};
  TEST_CHECK(plan_block(Mode::kX64, cvttsd2si_r10, sizeof(cvttsd2si_r10), 0x100000ULL,
                        0x500000000ULL, 5U, far_pol, &far_plan) == Error::kNone &&
             far_plan.instructions[0].form == BlockForm::kFarMemory &&
             far_plan.instructions[0].scratch_register != 10U &&
             emit_block(far_plan, far_out, sizeof(far_out)) == Error::kNone);
  const uint8_t cmpxchg16b_block[] = {0xf0, 0x48, 0x0f, 0xc7, 0x0d, 0x80, 0x00, 0x00, 0x00, 0xc3};
  TEST_CHECK(plan_block(Mode::kX64, cmpxchg16b_block, sizeof(cmpxchg16b_block), 0x100000ULL,
                        0x500000000ULL, 5U, far_pol, &far_plan) == Error::kNone &&
             far_plan.instructions[0].form == BlockForm::kFarMemory &&
             far_plan.instructions[0].scratch_register >= 6U &&
             emit_block(far_plan, far_out, sizeof(far_out)) == Error::kNone);

  // i386 Bionic libdl caller-thunk variants:
  // 1) Silvermont 2-arg: push ebp; mov ebp,esp; push ebx; sub esp,20; mov eax,[ebp+12];
  //    mov ecx,[ebp+8]; mov edx,[ebp+4]; call thunk.bx; add ebx,GOT; mov [esp+8],edx;
  //    mov [esp+4],eax; mov [esp],ecx; call __loader_dlopen
  const uint8_t slm_dlopen[] = {0x55, 0x89, 0xe5, 0x53, 0x83, 0xec, 0x14, 0x8b, 0x45, 0x0c, 0x8b,
                                0x4d, 0x08, 0x8b, 0x55, 0x04, 0xe8, 0x40, 0x00, 0x00, 0x00, 0x81,
                                0xc3, 0x00, 0x20, 0x00, 0x00, 0x89, 0x54, 0x24, 0x08, 0x89, 0x44,
                                0x24, 0x04, 0x89, 0x0c, 0x24, 0xe8, 0x80, 0x01, 0x00, 0x00};
  auto slm_thunk_reader = +[](uint64_t address, uint8_t* bytes, size_t size, void* user) -> bool {
    const auto* stub = static_cast<const uint8_t*>(user);
    if (address < 0x10055U || address - 0x10055U > 8U || size > 8U - (address - 0x10055U))
      return false;
    std::memcpy(bytes, stub + (address - 0x10055U), size);
    return true;
  };
  const uint8_t bx_thunk_plain[8] = {0x8b, 0x1c, 0x24, 0xc3, 0x90, 0x90, 0x90, 0x90};
  const uint8_t bx_thunk_cet[8] = {0xf3, 0x0f, 0x1e, 0xfb, 0x8b, 0x1c, 0x24, 0xc3};
  const uint8_t bx_non_thunk[8] = {0x31, 0xc0, 0xc3, 0x90, 0x90, 0x90, 0x90, 0x90};
  CallerThunk thunk{};
  TEST_CHECK(!detect_caller_thunk(Mode::kX86, slm_dlopen, sizeof(slm_dlopen), 0x10000U, &thunk));
  TEST_CHECK(!detect_caller_thunk(Mode::kX86, slm_dlopen, sizeof(slm_dlopen), 0x10000U, &thunk,
                                  slm_thunk_reader, const_cast<uint8_t*>(bx_non_thunk)));
  TEST_CHECK(detect_caller_thunk(Mode::kX86, slm_dlopen, sizeof(slm_dlopen), 0x10000U, &thunk,
                                 slm_thunk_reader, const_cast<uint8_t*>(bx_thunk_plain)) &&
             !thunk.push && thunk.caller_register == 2U && thunk.source_offset == 13U &&
             thunk.instruction_size == 3U);
  TEST_CHECK(detect_caller_thunk(Mode::kX86, slm_dlopen, sizeof(slm_dlopen), 0x10000U, &thunk,
                                 slm_thunk_reader, const_cast<uint8_t*>(bx_thunk_cet)) &&
             !thunk.push && thunk.caller_register == 2U && thunk.source_offset == 13U &&
             thunk.instruction_size == 3U);

  // Outgoing [esp+disp] store right after `and $-16, %esp` without `sub` could overwrite `[ebp+4]`.
  const uint8_t bad_aligned_store[] = {0x55, 0x89, 0xe5, 0x83, 0xe4, 0xf0, 0x89, 0x44, 0x24,
                                       0x04, 0x8b, 0x4d, 0x04, 0xe8, 0x40, 0x00, 0x00, 0x00};
  const uint8_t good_aligned_store[] = {0x55, 0x89, 0xe5, 0x83, 0xe4, 0xf0, 0x83,
                                        0xec, 0x10, 0x89, 0x44, 0x24, 0x04, 0x8b,
                                        0x4d, 0x04, 0xe8, 0x40, 0x00, 0x00, 0x00};
  const uint8_t bad_misaligned_sub[] = {0x83, 0xec, 0x02, 0x8b, 0x4c, 0x24,
                                        0x02, 0xe8, 0x40, 0x00, 0x00, 0x00};
  TEST_CHECK(!detect_caller_thunk(Mode::kX86, bad_aligned_store, sizeof(bad_aligned_store),
                                  0x12000U, &thunk));
  TEST_CHECK(detect_caller_thunk(Mode::kX86, good_aligned_store, sizeof(good_aligned_store),
                                 0x12000U, &thunk) &&
             !thunk.push && thunk.caller_register == 1U);
  TEST_CHECK(!detect_caller_thunk(Mode::kX86, bad_misaligned_sub, sizeof(bad_misaligned_sub),
                                  0x13000U, &thunk));

  // x64 frame-based tail wrapper: single `pop %rbp; jmp` is valid, double `pop %rbp` or
  // `pop %rbp; call` must be rejected; `apply_caller_thunk` must reject x64 RAX and clobbering
  // prefix CALL/PcThunk forms.
  const uint8_t x64_tail_ok[] = {0x55, 0x48, 0x89, 0xe5, 0x48, 0x8b, 0x4d,
                                 0x08, 0x5d, 0xe9, 0x20, 0x00, 0x00, 0x00};
  const uint8_t x64_tail_2pop[] = {0x55, 0x48, 0x89, 0xe5, 0x48, 0x8b, 0x4d, 0x08,
                                   0x5d, 0x5d, 0xe9, 0x20, 0x00, 0x00, 0x00};
  const uint8_t x64_tail_call[] = {0x55, 0x48, 0x89, 0xe5, 0x48, 0x8b, 0x4d,
                                   0x08, 0x5d, 0xe8, 0x20, 0x00, 0x00, 0x00};
  TEST_CHECK(detect_caller_thunk(Mode::kX64, x64_tail_ok, sizeof(x64_tail_ok), 0x14000U, &thunk) &&
             !thunk.push && thunk.caller_register == 1U);
  TEST_CHECK(
      !detect_caller_thunk(Mode::kX64, x64_tail_2pop, sizeof(x64_tail_2pop), 0x14000U, &thunk));
  TEST_CHECK(
      !detect_caller_thunk(Mode::kX64, x64_tail_call, sizeof(x64_tail_call), 0x14000U, &thunk));
  {
    BlockPlan x64_plan{};
    uint8_t x64_out[64]{};
    TEST_CHECK(plan_block(Mode::kX64, x64_tail_ok, sizeof(x64_tail_ok), 0x14000U, 0x18000U,
                          thunk.minimum_bytes, {}, &x64_plan) == Error::kNone &&
               emit_block(x64_plan, x64_out, sizeof(x64_out)) == Error::kNone);
    CallerThunk bad_rax = thunk;
    bad_rax.caller_register = 0U;
    TEST_CHECK(!apply_caller_thunk(x64_plan, bad_rax, x64_out, sizeof(x64_out)));
    BlockPlan clobber_plan = x64_plan;
    clobber_plan.instructions[0].form = BlockForm::kCall;
    TEST_CHECK(!apply_caller_thunk(clobber_plan, thunk, x64_out, sizeof(x64_out)));
    TEST_CHECK(apply_caller_thunk(x64_plan, thunk, x64_out, sizeof(x64_out)));
  }

  // 2) Silvermont 3-arg android_dlopen_ext: push ebp; leal (%esp),%ebp; push edi; push esi;
  //    push ebx; leal -28(%esp),%esp; mov eax,[ebp+8]; mov ecx,[ebp+12]; mov edx,[ebp+16];
  //    mov esi,[ebp+4]; call +0; pop ebx; add ebx,GOT; mov [esp+12],esi; call target
  const uint8_t slm_dlopen_ext[] = {
      0x55, 0x8d, 0x6c, 0x24, 0x00, 0x57, 0x56, 0x53, 0x8d, 0x64, 0x24, 0xe4, 0x8b, 0x45, 0x08,
      0x8b, 0x4d, 0x0c, 0x8b, 0x55, 0x10, 0x8b, 0x75, 0x04, 0xe8, 0x00, 0x00, 0x00, 0x00, 0x5b,
      0x81, 0xc3, 0x00, 0x20, 0x00, 0x00, 0x89, 0x74, 0x24, 0x0c, 0xe8, 0x80, 0x01, 0x00, 0x00};
  TEST_CHECK(
      detect_caller_thunk(Mode::kX86, slm_dlopen_ext, sizeof(slm_dlopen_ext), 0x20000U, &thunk) &&
      thunk.push && thunk.caller_register == 6U && thunk.source_offset == 21U &&
      thunk.instruction_size == 3U);
  BlockPolicy tpol{};
  tpol.caller_thunk_push_offset = thunk.source_offset;
  tpol.caller_thunk_push_length = thunk.instruction_size;
  tpol.caller_thunk_pop_register = thunk.caller_register;
  tpol.caller_thunk_push_target = 0x30000U;
  BlockPlan tplan{};
  uint8_t tout[128]{};
  TEST_CHECK(plan_block(Mode::kX86, slm_dlopen_ext, sizeof(slm_dlopen_ext), 0x20000U, 0x28000U,
                        thunk.minimum_bytes, tpol, &tplan) == Error::kNone &&
             emit_block(tplan, tout, sizeof(tout)) == Error::kNone &&
             apply_caller_thunk(tplan, thunk, tout, sizeof(tout)));

  // 3) pushl %eax pad + movl 4(%ebp), %eax (must lower via push+pop rather than entry EAX) and
  //    frameless pushl 8(%esp).
  const uint8_t pad_eax_thunk[] = {0x55, 0x89, 0xe5, 0x53, 0x50, 0x8b, 0x45, 0x04, 0x50, 0xff,
                                   0x75, 0x0c, 0xff, 0x75, 0x08, 0xe8, 0x40, 0,    0,    0};
  TEST_CHECK(
      detect_caller_thunk(Mode::kX86, pad_eax_thunk, sizeof(pad_eax_thunk), 0x40000U, &thunk) &&
      thunk.push && thunk.caller_register == 0U && thunk.source_offset == 5U);
  const uint8_t frameless_push[] = {0x53, 0x83, 0xec, 0x04, 0xff, 0x74, 0x24,
                                    0x08, 0xff, 0x74, 0x24, 0x14, 0xff, 0x74,
                                    0x24, 0x14, 0xe8, 0x40, 0x00, 0x00, 0x00};
  TEST_CHECK(
      detect_caller_thunk(Mode::kX86, frameless_push, sizeof(frameless_push), 0x50000U, &thunk) &&
      thunk.push && thunk.caller_register == 0xffU && thunk.source_offset == 4U &&
      thunk.instruction_size == 4U);
}

}  // namespace

int main() {
  test_x86_instruction_widths();
  test_x86_expanded_opcodes_and_caller_thunks();
  test_x86_layout_and_references();
  test_x86_movbe_and_crc32();
  test_x86_packed_integer_operands();
  test_x86_floating_moves();
  test_x86_relative_operands();
  test_x86_scan_patch_hazards();
  test_x86_block_relocation();
  test_x86_whole_function();
#if defined(__linux__) && (defined(__i386__) || defined(__x86_64__))
  test_native_whole_function_execution();
#endif
  test_i386_pointer_cells();
#if defined(__linux__) && defined(__i386__)
  test_i386_pc_thunk_execution();
  test_i386_pointer_cell_execution();
#endif
  test_x86_far_memory();
  test_x86_indirect_and_pic_relays();
  test_a64_pcrel_and_islands();
  test_a64_pauth_lr();
  test_a64_liveness_and_scratch();
  test_a64_bounds_stubs_and_whole_func();
  test_arm32_and_thumb_reloc();
  test_arm32_bounds_stubs_and_whole_func();
  std::puts("PASS arch_tests");
  return 0;
}
