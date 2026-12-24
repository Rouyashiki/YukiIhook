// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Rouyashiki <https://rouyashiki.org>

#include <atomic>
#include <stdexcept>
#include <type_traits>
#include <typeinfo>
#include <yukiihook.hpp>

#include "trace_fixture.h"

namespace {
struct RttiBase {
  virtual ~RttiBase() = default;
  virtual int tag() const = 0;
};
struct RttiDerived final : RttiBase {
  int tag() const override { return 42; }
};
struct StaticCounter {
  int value = 0;
  StaticCounter() {
    static std::atomic<int> init_calls{0};
    value = init_calls.fetch_add(1, std::memory_order_relaxed) + 77;
  }
};
const StaticCounter& host_local_static() {
  static const StaticCounter instance;
  return instance;
}
}  // namespace

namespace yh = yukiihook;
static_assert(std::is_same_v<yh::RegisterContext, yukiihook_c_register_context>);
static_assert(sizeof(yh::RegisterContext) == 800U && offsetof(yh::RegisterContext, regs) == 16U);
static_assert(sizeof(yh::RegisterContext::regs.arm64) == 784U);
static_assert(sizeof(yh::RegisterContext::regs.arm32) == 328U);
static_assert(static_cast<uint32_t>(yh::Arch::kArm64) == 1U);
static_assert(static_cast<uint32_t>(yh::Arch::kArm32) == 2U);
#if YUKIIHOOK_ARCH_X64 || YUKIIHOOK_ARCH_X86
static_assert(sizeof(yh::RegisterContext::regs.x64) == 424U);
static_assert(sizeof(yh::RegisterContext::regs.x86) == 200U);
static_assert(static_cast<uint32_t>(yh::Arch::kX64) == 3U);
static_assert(static_cast<uint32_t>(yh::Arch::kX86) == 4U);
#endif

extern "C" int probe_abi() {
  if (yh::abi_version() != YUKIIHOOK_C_ABI_VERSION) return __LINE__;
  if (yukiihook_c_register_unwind_provider(nullptr) != YUKIIHOOK_C_NULL_POINTER) return __LINE__;
#if YUKIIHOOK_ARCH_ARM64 || YUKIIHOOK_ARCH_ARM32 || YUKIIHOOK_ARCH_X64 || YUKIIHOOK_ARCH_X86
  if (yh::has_feature(yh::Feature::kPatternScan) != bool{YH_EXPECT_PATTERN_SCAN} ||
      yh::has_feature(yh::Feature::kBacktracer) != bool{YH_EXPECT_BACKTRACER})
    return __LINE__;
  alignas(4) const uint8_t sample[16] = {0xeb, 0x03};
  yh::RegisterContext context{};
  uintptr_t stack[2];
  init_trace_context(&context, stack, sample);
  yh::BacktraceFrame frames[2]{};
  size_t total = 99;
  const auto trace = yh::backtrace(frames, 1, &total, yh::BacktraceFlags::kFastFp, &context);
  if (YH_EXPECT_BACKTRACER) {
    if (trace != yh::Error::kSuccess || total != 2 || frames[0].struct_size != sizeof(frames[0]) ||
        frames[0].pc != sample || frames[0].sp != reinterpret_cast<uintptr_t>(stack) ||
        frames[1].struct_size != 0)
      return __LINE__;
  } else if (trace != yh::Error::kFeatureDisabled || total != 0) {
    return __LINE__;
  }
#endif
#if YUKIIHOOK_ARCH_X64 || YUKIIHOOK_ARCH_X86
  const auto result = yh::decode_insn_target(sample);
  if (!YH_EXPECT_PATTERN_SCAN) {
    if (result.error != yh::Error::kFeatureDisabled) return __LINE__;
  } else {
    constexpr auto arch = YUKIIHOOK_ARCH_X64 ? yh::Arch::kX64 : yh::Arch::kX86;
    if (!result.ok() || result.value.insn_size != 2U || result.value.target_address != sample + 5 ||
        result.value.ref_kind != static_cast<uint32_t>(yh::InsnRefKind::kBranch) ||
        result.value.arch != static_cast<uint32_t>(arch))
      return __LINE__;
  }
#endif
  try {
    throw std::runtime_error("host exceptions preserved");
  } catch (const std::runtime_error& err) {
    if (err.what()[0] != 'h') return __LINE__;
  }
  RttiDerived derived;
  RttiBase* base = &derived;
  if (typeid(*base) != typeid(RttiDerived)) return __LINE__;
  auto* cast = dynamic_cast<RttiDerived*>(base);
  if (cast == nullptr || cast->tag() != 42) return __LINE__;
  if (host_local_static().value != 77 || host_local_static().value != 77) return __LINE__;
  return 0;
}
