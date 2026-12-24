// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Rouyashiki <https://rouyashiki.org>

#include "internal/x64_state.hpp"

#include <type_traits>

namespace yukiihook::arch::x64_state {
namespace {

// Byte accesses avoid both type-punning and calls through hookable libc symbols.
// The barriers also prevent loop-idiom/vectorization passes from synthesizing
// memcpy/memset/bcmp after this translation unit has been optimized.
void copy_bytes(void* destination, const void* source, size_t size) noexcept {
  auto* out = static_cast<uint8_t*>(destination);
  const auto* in = static_cast<const uint8_t*>(source);
  for (size_t i = 0; i != size; ++i) {
    out[i] = in[i];
    asm volatile("" : "+r"(out), "+r"(in) : : "memory");
  }
}

void zero_bytes(void* destination, size_t size) noexcept {
  auto* out = static_cast<uint8_t*>(destination);
  for (size_t i = 0; i != size; ++i) {
    out[i] = 0;
    asm volatile("" : "+r"(out) : : "memory");
  }
}

bool equal_bytes(const void* first, const void* second, size_t size) noexcept {
  const auto* left = static_cast<const uint8_t*>(first);
  const auto* right = static_cast<const uint8_t*>(second);
  for (size_t i = 0; i != size; ++i) {
    uint8_t a = left[i], b = right[i];
    asm volatile("" : "+r"(a), "+r"(b));
    if (a != b) return false;
  }
  return true;
}

template <typename Caps>
Error build_layout(const Caps& caps, size_t max_stack_bytes, Layout* out) noexcept;

template <typename T>
T load(const uint8_t* image, size_t offset) noexcept {
  T value;
  copy_bytes(&value, image + offset, sizeof(value));
  return value;
}

template <typename T>
void store(uint8_t* image, size_t offset, T value) noexcept {
  copy_bytes(image + offset, &value, sizeof(value));
}

bool overlaps(uintptr_t first, size_t first_size, uintptr_t second, size_t second_size) noexcept {
  return first <= second ? second - first < first_size : first - second < second_size;
}

Error check_image_range(const void* image, size_t capacity, size_t size,
                        size_t alignment) noexcept {
  if (image == nullptr) return Error::kInvalidArgument;
  if (capacity < size) return Error::kInsufficientCapacity;
  const uintptr_t address = reinterpret_cast<uintptr_t>(image);
  if ((address & (alignment - 1U)) != 0 || address > UINTPTR_MAX - size)
    return Error::kInvalidArgument;
  return Error::kNone;
}

Error validate_fxsave32(const void* image, size_t capacity, const yukiihook_c_x86_context* context,
                        uint32_t& mask) noexcept {
  if (context == nullptr) return Error::kInvalidArgument;
  const Error error = check_image_range(image, capacity, kFxsaveSize, 16);
  if (error != Error::kNone) return error;
  if (overlaps(reinterpret_cast<uintptr_t>(image), kFxsaveSize,
               reinterpret_cast<uintptr_t>(context), sizeof(*context)))
    return Error::kInvalidArgument;
  const auto* bytes = static_cast<const uint8_t*>(image);
  mask = load<uint32_t>(bytes, kMxcsrMaskOffset);
  if (mask == 0) mask = kDefaultMxcsrMask;
  // A hardware mask can describe extension bits above the original low 16.
  if ((kInitialMxcsr & ~mask) != 0 || (load<uint32_t>(bytes, kMxcsrOffset) & ~mask) != 0)
    return Error::kInvalidImage;
  return Error::kNone;
}

bool valid_layout(const Layout& layout) noexcept {
  if (layout.reserved != 0 || (kInitialMxcsr & ~layout.mxcsr_mask) != 0) return false;
  if (layout.mode == SaveMode::kFxsave64) {
    return layout.image_size == kFxsaveSize && layout.alignment == 16 && layout.mask == 3 &&
           layout.xfd_mask == 0 && layout.stack_bytes == kFxsaveSize + 15;
  }
  return layout.mode == SaveMode::kXsave64 && layout.alignment == 64 &&
         layout.image_size >= kXsaveHeaderOffset + kXsaveHeaderSize &&
         layout.image_size <= UINT32_MAX - 63 && layout.stack_bytes == layout.image_size + 63 &&
         (layout.mask & 3) == 3 && (layout.mask >> 63U) == 0 &&
         (layout.xfd_mask & ~layout.mask) == 0 && (layout.xfd_mask & 3) == 0;
}

uint64_t state_bits(const Layout& layout, const uint8_t* image) noexcept {
  return layout.mode == SaveMode::kXsave64 ? load<uint64_t>(image, kXstateBvOffset) : 3;
}

template <typename Context>
void read_context(uint64_t bits, const uint8_t* image, Context& context) noexcept {
  context.mxcsr = load<uint32_t>(image, kMxcsrOffset);
  context.fpu_cw = (bits & 1) != 0 ? load<uint16_t>(image, 0) : kInitialControlWord;
  context.reserved = 0;
  if constexpr (std::is_same_v<Context, yukiihook_c_x86_context>)
    context.fpu_ret_mode = YUKIIHOOK_C_X86_FPU_RET_NONE;
  zero_bytes(context.st0, sizeof(context.st0));
  if ((bits & 1) != 0) {
    const unsigned top = (load<uint16_t>(image, 2) >> 11U) & 7U;
    if ((image[4] & (1U << top)) != 0) copy_bytes(context.st0, image + kSt0Offset, 10);
  }
  if ((bits & 2) != 0) {
    copy_bytes(context.xmm, image + kXmmOffset, sizeof(context.xmm));
  } else {
    zero_bytes(context.xmm, sizeof(context.xmm));
  }
}

#if defined(__x86_64__)
// Public Capabilities keeps its constexpr default initialization. A private
// trivial scratch representation avoids implicit aggregate memset in this TU.
struct ProbeComponent {
  uint32_t offset, size;
};
struct ProbeValues {
  uint32_t max_basic_leaf, leaf1_ecx, leaf1_edx, mxcsr_mask;
  uint64_t supported_mask, enabled_mask;
  uint32_t image_size, reserved;
  uint64_t xfd_mask;
  ProbeComponent components[64];
};
static_assert(std::is_trivial_v<ProbeValues> && std::is_trivially_copyable_v<Capabilities>);
static_assert(sizeof(ProbeValues) == sizeof(Capabilities) &&
              alignof(ProbeValues) == alignof(Capabilities));
#define YH_CHECK_PROBE_FIELD(field) \
  static_assert(offsetof(ProbeValues, field) == offsetof(Capabilities, field))
YH_CHECK_PROBE_FIELD(max_basic_leaf);
YH_CHECK_PROBE_FIELD(leaf1_ecx);
YH_CHECK_PROBE_FIELD(leaf1_edx);
YH_CHECK_PROBE_FIELD(mxcsr_mask);
YH_CHECK_PROBE_FIELD(supported_mask);
YH_CHECK_PROBE_FIELD(enabled_mask);
YH_CHECK_PROBE_FIELD(image_size);
YH_CHECK_PROBE_FIELD(reserved);
YH_CHECK_PROBE_FIELD(xfd_mask);
YH_CHECK_PROBE_FIELD(components);
#undef YH_CHECK_PROBE_FIELD
static_assert(sizeof(ProbeComponent) == sizeof(Component) &&
              offsetof(ProbeComponent, offset) == offsetof(Component, offset) &&
              offsetof(ProbeComponent, size) == offsetof(Component, size));

struct Cpuid {
  uint32_t eax, ebx, ecx, edx;
};

Cpuid cpuid(uint32_t leaf, uint32_t subleaf = 0) noexcept {
  Cpuid result;
  asm volatile("cpuid"
               : "=a"(result.eax), "=b"(result.ebx), "=c"(result.ecx), "=d"(result.edx)
               : "0"(leaf), "2"(subleaf)
               : "memory");
  return result;
}
#endif

}  // namespace

Error probe_capabilities(Capabilities* out) noexcept {
  if (out == nullptr) return Error::kInvalidArgument;
#if defined(__x86_64__)
  ProbeValues caps;
  zero_bytes(&caps, sizeof(caps));
  caps.max_basic_leaf = cpuid(0).eax;
  if (caps.max_basic_leaf < 1) return Error::kUnavailable;
  const Cpuid features = cpuid(1);
  caps.leaf1_ecx = features.ecx;
  caps.leaf1_edx = features.edx;
  constexpr uint32_t kFxsrSseSse2 = (1U << 24U) | (1U << 25U) | (1U << 26U);
  if ((features.edx & kFxsrSseSse2) != kFxsrSseSse2) return Error::kUnavailable;
  alignas(16) uint8_t legacy[kFxsaveSize];
  zero_bytes(legacy, sizeof(legacy));
  asm volatile("fxsave64 %0" : "=m"(legacy) : : "memory");
  caps.mxcsr_mask = load<uint32_t>(legacy, kMxcsrMaskOffset);
  if (caps.mxcsr_mask == 0) caps.mxcsr_mask = kDefaultMxcsrMask;
  if (xgetbv_allowed(features.ecx)) {
    if (caps.max_basic_leaf < 0x0d) return Error::kInvalidCapabilities;
    uint32_t low = 0, high = 0;
    asm volatile("xgetbv" : "=a"(low), "=d"(high) : "c"(0U));
    caps.enabled_mask = low | (static_cast<uint64_t>(high) << 32U);
    const Cpuid sizes = cpuid(0x0d);
    caps.supported_mask = sizes.eax | (static_cast<uint64_t>(sizes.edx) << 32U);
    caps.image_size = sizes.ebx;
    const bool xfd = (cpuid(0x0d, 1).eax & (1U << 4U)) != 0;
    for (unsigned i = 2; i < 63; ++i) {
      const uint64_t bit = uint64_t{1} << i;
      if ((caps.enabled_mask & bit) == 0) continue;
      const Cpuid component = cpuid(0x0d, i);
      if ((component.ecx & 1U) != 0) return Error::kInvalidCapabilities;
      caps.components[i] = {component.ebx, component.eax};
      if (xfd && (component.ecx & (1U << 2U)) != 0) caps.xfd_mask |= bit;
    }
  }
  const Error error = build_layout(caps, SIZE_MAX, nullptr);
  if (error != Error::kNone) return error;
  copy_bytes(out, &caps, sizeof(caps));
  return Error::kNone;
#else
  return Error::kUnavailable;
#endif
}

namespace {

template <typename Caps>
Error build_layout(const Caps& caps, size_t max_stack_bytes, Layout* out) noexcept {
  constexpr uint32_t kFxsrSseSse2 = (1U << 24U) | (1U << 25U) | (1U << 26U);
  if ((caps.leaf1_edx & kFxsrSseSse2) != kFxsrSseSse2) return Error::kUnavailable;
  Layout layout{SaveMode::kFxsave64,
                kFxsaveSize,
                16,
                0,
                3,
                0,
                caps.mxcsr_mask == 0 ? kDefaultMxcsrMask : caps.mxcsr_mask,
                0};
  if (caps.reserved != 0 || (kInitialMxcsr & ~layout.mxcsr_mask) != 0)
    return Error::kInvalidCapabilities;
  if ((caps.leaf1_ecx & (1U << 27U)) != 0 && (caps.leaf1_ecx & (1U << 26U)) == 0)
    return Error::kInvalidCapabilities;
  if (xgetbv_allowed(caps.leaf1_ecx)) {
    if (caps.max_basic_leaf < 0x0d || (caps.enabled_mask & 3) != 3 ||
        (caps.enabled_mask >> 63U) != 0 || (caps.enabled_mask & ~caps.supported_mask) != 0 ||
        (caps.xfd_mask & ~caps.enabled_mask) != 0 || (caps.xfd_mask & 3) != 0 ||
        caps.image_size < kXsaveHeaderOffset + kXsaveHeaderSize)
      return Error::kInvalidCapabilities;
    const uint64_t avx512 = caps.enabled_mask & 0xe0;
    const uint64_t mpx = caps.enabled_mask & 0x18;
    if (((caps.enabled_mask & 4) != 0 && (caps.leaf1_ecx & (1U << 28U)) == 0) ||
        (avx512 != 0 && (avx512 != 0xe0 || (caps.enabled_mask & 4) == 0)) ||
        (mpx != 0 && mpx != 0x18) ||
        ((caps.enabled_mask & (uint64_t{1} << 18U)) != 0 &&
         (caps.enabled_mask & (uint64_t{1} << 17U)) == 0))
      return Error::kInvalidCapabilities;
    for (unsigned i = 2; i < 63; ++i) {
      if ((caps.enabled_mask & (uint64_t{1} << i)) == 0) continue;
      const auto& component = caps.components[i];
      const uint64_t end = static_cast<uint64_t>(component.offset) + component.size;
      if (component.offset < kXsaveHeaderOffset + kXsaveHeaderSize || component.size == 0 ||
          end > caps.image_size)
        return Error::kInvalidCapabilities;
      for (unsigned j = 2; j < i; ++j) {
        if ((caps.enabled_mask & (uint64_t{1} << j)) == 0) continue;
        const auto& other = caps.components[j];
        if (static_cast<uint64_t>(component.offset) <
                static_cast<uint64_t>(other.offset) + other.size &&
            static_cast<uint64_t>(other.offset) < end)
          return Error::kInvalidCapabilities;
      }
    }
    layout.mode = SaveMode::kXsave64;
    layout.image_size = caps.image_size;
    layout.alignment = 64;
    layout.mask = caps.enabled_mask;
    layout.xfd_mask = caps.xfd_mask;
  } else if (caps.enabled_mask != 0 || caps.supported_mask != 0 || caps.image_size != 0 ||
             caps.xfd_mask != 0) {
    return Error::kInvalidCapabilities;
  }
  const uint64_t allocation = static_cast<uint64_t>(layout.image_size) + layout.alignment - 1;
  if (allocation > UINT32_MAX || allocation > max_stack_bytes) return Error::kResourceLimit;
  layout.stack_bytes = static_cast<uint32_t>(allocation);
  if (out != nullptr) copy_bytes(out, &layout, sizeof(layout));
  return Error::kNone;
}

}  // namespace

Error make_layout(const Capabilities& caps, size_t max_stack_bytes, Layout* out) noexcept {
  if (out == nullptr) return Error::kInvalidArgument;
  return build_layout(caps, max_stack_bytes, out);
}

Error validate_image(const Layout& layout, const void* image, size_t capacity,
                     uint64_t permitted_xfd_mask) noexcept {
  if (!valid_layout(layout)) return Error::kInvalidArgument;
  const Error error = check_image_range(image, capacity, layout.image_size, layout.alignment);
  if (error != Error::kNone) return error;
  const auto* bytes = static_cast<const uint8_t*>(image);
  if ((load<uint32_t>(bytes, kMxcsrOffset) & ~layout.mxcsr_mask) != 0) return Error::kInvalidImage;
  if (layout.mode == SaveMode::kXsave64) {
    const uint64_t bits = load<uint64_t>(bytes, kXstateBvOffset);
    if ((bits & ~layout.mask) != 0 || load<uint64_t>(bytes, kXcompBvOffset) != 0)
      return Error::kInvalidImage;
    for (size_t i = kXcompBvOffset + sizeof(uint64_t); i != 576; ++i) {
      if (bytes[i] != 0) return Error::kInvalidImage;
    }
    if ((bits & layout.xfd_mask & ~permitted_xfd_mask) != 0) return Error::kPermissionRequired;
  }
  return Error::kNone;
}

Error export_context(const Layout& layout, const void* image, size_t capacity,
                     yukiihook_c_x64_context* out, uint64_t permitted_xfd_mask) noexcept {
  if (out == nullptr) return Error::kInvalidArgument;
  const Error error = validate_image(layout, image, capacity, permitted_xfd_mask);
  if (error != Error::kNone) return error;
  if (overlaps(reinterpret_cast<uintptr_t>(image), layout.image_size,
               reinterpret_cast<uintptr_t>(out), sizeof(*out)))
    return Error::kInvalidArgument;
  const auto* bytes = static_cast<const uint8_t*>(image);
  read_context(state_bits(layout, bytes), bytes, *out);
  return Error::kNone;
}

namespace {
template <typename Context>
Error merge_context(uint64_t& bits, const Context* context, uint8_t* bytes,
                    ImportFlags flags) noexcept {
  Context previous;
  read_context(bits, bytes, previous);
  // Compare against the effective control word, including the XSAVE initial state.
  constexpr uint16_t kReservedControlBits = 0xe0c0;
  if (((previous.fpu_cw ^ context->fpu_cw) & kReservedControlBits) != 0)
    return Error::kInvalidImage;
  bool extended = flags != ImportFlags::kKeepSt0;
  if constexpr (std::is_same_v<Context, yukiihook_c_x86_context>)
    extended = extended && context->fpu_ret_mode == YUKIIHOOK_C_X86_FPU_RET_NONE;
  const bool st0_changed =
      extended && (flags == ImportFlags::kWriteSt0 || !equal_bytes(previous.st0, context->st0, 10));
  const bool x87_changed = st0_changed || previous.fpu_cw != context->fpu_cw;
  const bool sse_changed = previous.mxcsr != context->mxcsr ||
                           !equal_bytes(previous.xmm, context->xmm, sizeof(previous.xmm));
  if (x87_changed) {
    if ((bits & 1) == 0) {
      zero_bytes(bytes, 24);
      zero_bytes(bytes + kSt0Offset, 128);
    }
    store(bytes, 0, context->fpu_cw);
    if (st0_changed) {
      copy_bytes(bytes + kSt0Offset, context->st0, 10);
      const unsigned top = (load<uint16_t>(bytes, 2) >> 11U) & 7U;
      bytes[4] = static_cast<uint8_t>(bytes[4] | (1U << top));
    }
    bits |= 1;
  }
  if (sse_changed) {
    // The entire XMM component is defined by the public context, even if its
    // capture was init-state and XSAVE left stale image bytes untouched.
    copy_bytes(bytes + kXmmOffset, context->xmm, sizeof(context->xmm));
    store(bytes, kMxcsrOffset, context->mxcsr);
    bits |= 2;
  }
  return Error::kNone;
}
}  // namespace

Error import_context(const Layout& layout, const yukiihook_c_x64_context* context, void* image,
                     size_t capacity, uint64_t permitted_xfd_mask, ImportFlags flags) noexcept {
  if (context == nullptr || (static_cast<uint32_t>(flags) & ~uint32_t{1}) != 0)
    return Error::kInvalidArgument;
  const Error error = validate_image(layout, image, capacity, permitted_xfd_mask);
  if (error != Error::kNone) return error;
  if (overlaps(reinterpret_cast<uintptr_t>(image), layout.image_size,
               reinterpret_cast<uintptr_t>(context), sizeof(*context)))
    return Error::kInvalidArgument;
  if ((context->mxcsr & ~layout.mxcsr_mask) != 0) return Error::kInvalidImage;
  auto* bytes = static_cast<uint8_t*>(image);
  const uint64_t bits = state_bits(layout, bytes);
  uint64_t updated = bits;
  const Error result = merge_context(updated, context, bytes, flags);
  if (result != Error::kNone) return result;
  if (layout.mode == SaveMode::kXsave64 && updated != bits) store(bytes, kXstateBvOffset, updated);
  return Error::kNone;
}

Error export_fxsave32(const void* image, size_t capacity, yukiihook_c_x86_context* out) noexcept {
  uint32_t mask = 0;
  const Error error = validate_fxsave32(image, capacity, out, mask);
  if (error != Error::kNone) return error;
  read_context(3U, static_cast<const uint8_t*>(image), *out);
  return Error::kNone;
}

Error import_fxsave32(const yukiihook_c_x86_context* context, void* image, size_t capacity,
                      ImportFlags flags) noexcept {
  uint32_t mask = 0;
  const Error error = validate_fxsave32(image, capacity, context, mask);
  if (error != Error::kNone) return error;
  if ((flags != ImportFlags::kNone && flags != ImportFlags::kWriteSt0 &&
       flags != ImportFlags::kKeepSt0) ||
      context->fpu_ret_mode > YUKIIHOOK_C_X86_FPU_RET_F64 ||
      (context->fpu_ret_mode != YUKIIHOOK_C_X86_FPU_RET_NONE && flags == ImportFlags::kWriteSt0))
    return Error::kInvalidArgument;
  if ((context->mxcsr & ~mask) != 0) return Error::kInvalidImage;
  uint64_t bits = 3U;
  return merge_context(bits, context, static_cast<uint8_t*>(image), flags);
}

}  // namespace yukiihook::arch::x64_state
