// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Rouyashiki <https://rouyashiki.org>

#ifndef YUKIIHOOK_SRC_INTERNAL_X64_STATE_HPP_
#define YUKIIHOOK_SRC_INTERNAL_X64_STATE_HPP_

#include <cstddef>
#include <cstdint>

#include "yukiihook.h"

// Literal offsets shared with dispatcher assembly. Publish a const Layout before
// the first entry; neither probing nor ordinary C++ calls transparently save FP.
#define YUKIIHOOK_X64_STATE_MODE_OFFSET 0
#define YUKIIHOOK_X64_STATE_SIZE_OFFSET 4
#define YUKIIHOOK_X64_STATE_ALIGNMENT_OFFSET 8
#define YUKIIHOOK_X64_STATE_STACK_BYTES_OFFSET 12
#define YUKIIHOOK_X64_STATE_MASK_OFFSET 16
#define YUKIIHOOK_X64_STATE_XFD_MASK_OFFSET 24
#define YUKIIHOOK_X64_STATE_MXCSR_MASK_OFFSET 32
#define YUKIIHOOK_X64_STATE_FXSAVE_MODE 0
#define YUKIIHOOK_X64_STATE_XSAVE_MODE 1

#pragma GCC visibility push(hidden)

namespace yukiihook::arch::x64_state {

inline constexpr uint32_t kFxsaveSize = 512;
inline constexpr uint32_t kXsaveHeaderOffset = 512;
inline constexpr uint32_t kXsaveHeaderSize = 64;
inline constexpr uint32_t kXstateBvOffset = 512;
inline constexpr uint32_t kXcompBvOffset = 520;
inline constexpr uint32_t kMxcsrOffset = 24;
inline constexpr uint32_t kMxcsrMaskOffset = 28;
inline constexpr uint32_t kSt0Offset = 32;
inline constexpr uint32_t kXmmOffset = 160;
inline constexpr uint16_t kInitialControlWord = 0x037f;
inline constexpr uint32_t kInitialMxcsr = 0x1f80;
inline constexpr uint32_t kDefaultMxcsrMask = 0xffbf;

enum class Error : uint8_t {
  kNone,
  kInvalidArgument,
  kUnavailable,
  kInvalidCapabilities,
  kResourceLimit,
  kInsufficientCapacity,
  kInvalidImage,
  kPermissionRequired
};

enum class SaveMode : uint32_t {
  kFxsave64 = YUKIIHOOK_X64_STATE_FXSAVE_MODE,
  kXsave64 = YUKIIHOOK_X64_STATE_XSAVE_MODE
};

enum class ImportFlags : uint32_t { kNone = 0, kWriteSt0 = 1, kKeepSt0 = 2 };

struct Component {
  uint32_t offset = 0;
  uint32_t size = 0;
};

struct Capabilities {
  uint32_t max_basic_leaf = 0;
  uint32_t leaf1_ecx = 0;
  uint32_t leaf1_edx = 0;
  uint32_t mxcsr_mask = 0;
  uint64_t supported_mask = 0;
  uint64_t enabled_mask = 0;
  uint32_t image_size = 0;
  uint32_t reserved = 0;
  uint64_t xfd_mask = 0;
  Component components[64] = {};
};

struct alignas(8) Layout {
  SaveMode mode = SaveMode::kFxsave64;
  uint32_t image_size = 0;
  uint32_t alignment = 0;
  uint32_t stack_bytes = 0;
  uint64_t mask = 0;
  uint64_t xfd_mask = 0;
  uint32_t mxcsr_mask = 0;
  uint32_t reserved = 0;
};

static_assert(sizeof(Layout) == 40 && alignof(Layout) == 8);
static_assert(offsetof(Layout, mode) == YUKIIHOOK_X64_STATE_MODE_OFFSET);
static_assert(offsetof(Layout, image_size) == YUKIIHOOK_X64_STATE_SIZE_OFFSET);
static_assert(offsetof(Layout, alignment) == YUKIIHOOK_X64_STATE_ALIGNMENT_OFFSET);
static_assert(offsetof(Layout, stack_bytes) == YUKIIHOOK_X64_STATE_STACK_BYTES_OFFSET);
static_assert(offsetof(Layout, mask) == YUKIIHOOK_X64_STATE_MASK_OFFSET);
static_assert(offsetof(Layout, xfd_mask) == YUKIIHOOK_X64_STATE_XFD_MASK_OFFSET);
static_assert(offsetof(Layout, mxcsr_mask) == YUKIIHOOK_X64_STATE_MXCSR_MASK_OFFSET);
static_assert(sizeof(yukiihook_c_x64_context) == 424);
static_assert(offsetof(yukiihook_c_x64_context, rax) == 0 &&
              offsetof(yukiihook_c_x64_context, rcx) == 8 &&
              offsetof(yukiihook_c_x64_context, rdx) == 16 &&
              offsetof(yukiihook_c_x64_context, rbx) == 24);
static_assert(offsetof(yukiihook_c_x64_context, rsp) == 32 &&
              offsetof(yukiihook_c_x64_context, rbp) == 40 &&
              offsetof(yukiihook_c_x64_context, rsi) == 48 &&
              offsetof(yukiihook_c_x64_context, rdi) == 56);
static_assert(offsetof(yukiihook_c_x64_context, r8) == 64 &&
              offsetof(yukiihook_c_x64_context, r9) == 72 &&
              offsetof(yukiihook_c_x64_context, r10) == 80 &&
              offsetof(yukiihook_c_x64_context, r11) == 88);
static_assert(offsetof(yukiihook_c_x64_context, r12) == 96 &&
              offsetof(yukiihook_c_x64_context, r13) == 104 &&
              offsetof(yukiihook_c_x64_context, r14) == 112 &&
              offsetof(yukiihook_c_x64_context, r15) == 120);
static_assert(offsetof(yukiihook_c_x64_context, rip) == 128 &&
              offsetof(yukiihook_c_x64_context, rflags) == 136);
static_assert(offsetof(yukiihook_c_x64_context, mxcsr) == 144);
static_assert(offsetof(yukiihook_c_x64_context, fpu_cw) == 148);
static_assert(offsetof(yukiihook_c_x64_context, reserved) == 150);
static_assert(offsetof(yukiihook_c_x64_context, st0) == 152);
static_assert(offsetof(yukiihook_c_x64_context, xmm) == 168);
static_assert(sizeof(yukiihook_c_x86_context) == 200);
static_assert(offsetof(yukiihook_c_x86_context, mxcsr) == 40);
static_assert(offsetof(yukiihook_c_x86_context, fpu_cw) == 44);
static_assert(offsetof(yukiihook_c_x86_context, fpu_ret_mode) == 46);
static_assert(offsetof(yukiihook_c_x86_context, st0) == 56);
static_assert(offsetof(yukiihook_c_x86_context, xmm) == 72);
static_assert(sizeof(yukiihook_c_register_context) == 800);
static_assert(offsetof(yukiihook_c_register_context, regs) == 16);

[[nodiscard]] constexpr bool xgetbv_allowed(uint32_t leaf1_ecx) noexcept {
  return (leaf1_ecx & ((uint32_t{1} << 26U) | (uint32_t{1} << 27U))) ==
         ((uint32_t{1} << 26U) | (uint32_t{1} << 27U));
}

// Initialization only. FXSAVE used to determine MXCSR_MASK may observe C++'s
// current registers; this is not a transparent register capture operation.
[[nodiscard]] Error probe_capabilities(Capabilities* out) noexcept;

// Preserve every enabled XCR0 component; never truncate or silently downgrade.
// stack_bytes includes worst-case alignment padding, but not dispatcher frames.
// Subtract image_size, align RSP down, and retain a stable original CFA. The
// total subtraction is then at most stack_bytes; do not subtract padding twice.
// Exceeding the caller's stack budget leaves *out unchanged.
[[nodiscard]] Error make_layout(const Capabilities& caps, size_t max_stack_bytes,
                                Layout* out) noexcept;

// These functions operate after assembly has captured the image. The dispatcher
// must zero the whole 64-byte XSAVE header with GPR stores before its first XSAVE,
// then use XSAVE64/XRSTOR64 (or FXSAVE64/FXRSTOR64) with this immutable layout.
// No C++ helper, SIMD memset or capability probe may precede the initial save.
// The image must originate from a trusted hardware capture; header validation
// does not certify opaque component payloads for arbitrary untrusted XRSTOR.
// Non-init XFD components require explicit current-thread permission confirmation.
[[nodiscard]] Error validate_image(const Layout& layout, const void* image, size_t capacity,
                                   uint64_t permitted_xfd_mask = 0) noexcept;

// Export changes only mxcsr/fpu_cw/reserved/st0/xmm; all GPRs/RIP/flags survive.
// ST0 exposes ten meaningful bytes and six zero padding bytes. Empty ST0 and
// init x87/XMM components are materialized logically without exporting stale data.
// MXCSR is always read from the image, even if XSTATE_BV[1] is clear.
[[nodiscard]] Error export_context(const Layout& layout, const void* image, size_t capacity,
                                   yukiihook_c_x64_context* out,
                                   uint64_t permitted_xfd_mask = 0) noexcept;

// Import ignores GPRs/RIP/flags/reserved and ST0 padding. Only changed legacy
// components are written; a new ST0 value makes its TOP-relative tag nonempty.
// kWriteSt0 explicitly creates a nonempty ST0 even for unchanged zero bytes,
// which are otherwise indistinguishable from the exported empty-register value.
// It materializes complete init components and updates XSTATE_BV, preserving all
// opaque extension bytes and bits. Errors leave the image/output unchanged.
[[nodiscard]] Error import_context(const Layout& layout, const yukiihook_c_x64_context* context,
                                   void* image, size_t capacity, uint64_t permitted_xfd_mask = 0,
                                   ImportFlags flags = ImportFlags::kNone) noexcept;

// A trusted IA-32 FXSAVE image contains eight XMM registers. Export clears
// fpu_ret_mode. A scalar return uses st0 for binary32/64 payload bytes, so
// import leaves the extended register and tag intact in either scalar mode.
// Use kKeepSt0 for IA-32 integer returns that may supersede a scalar payload.
[[nodiscard]] Error export_fxsave32(const void* image, size_t capacity,
                                    yukiihook_c_x86_context* out) noexcept;
[[nodiscard]] Error import_fxsave32(const yukiihook_c_x86_context* context, void* image,
                                    size_t capacity,
                                    ImportFlags flags = ImportFlags::kNone) noexcept;

}  // namespace yukiihook::arch::x64_state

#pragma GCC visibility pop

#endif  // YUKIIHOOK_SRC_INTERNAL_X64_STATE_HPP_
