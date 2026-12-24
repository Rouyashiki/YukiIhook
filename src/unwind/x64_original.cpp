// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Rouyashiki <https://rouyashiki.org>

#include "internal/x64_original.hpp"

#if defined(__linux__) && (defined(__x86_64__) || defined(__i386__))

#include <sys/mman.h>
#include <unistd.h>

#include <cstring>

#include "internal/raw_sys.hpp"
#include "internal/x64_lsda.hpp"
#include "internal/x86_reloc_unwind.hpp"

#pragma GCC visibility push(hidden)

namespace yukiihook::x64_original {
namespace {
namespace image = elf_image;
#if defined(__i386__)
constexpr auto build_cfi = &reloc_unwind::build_x86;
constexpr auto rewrite_language = &lsda::rewrite_x86;
constexpr auto kNativeMode = arch::x86::Mode::kX86;
#else
constexpr auto build_cfi = &reloc_unwind::build_x64;
constexpr auto rewrite_language = &lsda::rewrite_x64;
constexpr auto kNativeMode = arch::x86::Mode::kX64;
#endif
constexpr size_t kCfiCapacity = image::kSegmentSize;
constexpr size_t kWorkspaceSize = image::kSegmentSize + kCfiCapacity + lsda::kMaxOutputBytes;
struct Fd {
  int value;
  ~Fd() {
    if (value >= 0) (void)close(value);
  }
};
struct Workspace {
  void* data = MAP_FAILED;
  ~Workspace() {
    if (data != MAP_FAILED) (void)munmap(data, kWorkspaceSize);
  }
};
Error load_error(x64_carrier::Error error) noexcept {
  switch (error) {
    case x64_carrier::Error::kNone:
      return Error::kNone;
    case x64_carrier::Error::kInvalidArgument:
      return Error::kInvalidArgument;
    case x64_carrier::Error::kUnsupported:
      return Error::kUnsupported;
    case x64_carrier::Error::kBackingUnavailable:
      return Error::kBackingUnavailable;
    case x64_carrier::Error::kAddressMismatch:
      return Error::kAddressMismatch;
    case x64_carrier::Error::kOwnershipIndeterminate:
      return Error::kOwnershipIndeterminate;
    case x64_carrier::Error::kInvalidImage:
      return Error::kInvalidCfi;
    default:
      return Error::kLoadFailed;
  }
}
bool empty(const x64_carrier::Lease& lease) noexcept {
  return lease.module == nullptr && lease.backing_fd == -1 && lease.address == 0U &&
         lease.entry == nullptr && !lease.reservation_may_remain && !lease.loader_owned &&
         lease.caller_span == 0U;
}

Error prepare_impl(const backtracer::detail::NativeUnwindSource& source,
                   const arch::x86::BlockPlan& plan, Language language,
                   x64_carrier::Reservation* reservation, x64_carrier::Lease* output,
                   bool loader_owned, uintptr_t* observed_base, int owned_backing_fd,
                   const arch::x86::CallerThunk* caller_thunk, const X86PicExtras* extras = nullptr,
                   const X64PicExtras* x64_extras = nullptr) noexcept {
  Fd fd{owned_backing_fd};
  if (output == nullptr || owned_backing_fd < -1 || !empty(*output) ||
      (language != Language::kUnknown && language != Language::kGccLlvmItanium))
    return Error::kInvalidArgument;
#if !defined(__i386__)
  if (extras != nullptr) return Error::kInvalidArgument;
#else
  if (x64_extras != nullptr) return Error::kInvalidArgument;
#endif
  const auto* landing_map = extras != nullptr       ? &extras->landings
                            : x64_extras != nullptr ? &x64_extras->landings
                                                    : nullptr;
  const size_t landing_count = landing_map != nullptr ? landing_map->count : 0U;
  const size_t text_size = landing_map != nullptr ? landing_map->code_size : plan.code_size;
  if (landing_count >= image::kMaxFdes || text_size < plan.code_size ||
      text_size > image::kSegmentSize ||
      (landing_map != nullptr &&
       (!loader_owned || !plan.policy.position_independent || plan.mode != kNativeMode)) ||
      (landing_count != 0U && (landing_map->bindings == nullptr ||
                               (extras != nullptr && extras->pointer_cells == nullptr))))
    return Error::kInvalidArgument;
  if (loader_owned) {
    if (observed_base == nullptr || plan.destination <= image::kTextOffset)
      return Error::kInvalidArgument;
  } else if (reservation == nullptr ||
             reservation->state != x64_carrier::ReservationState::kReserved ||
             reservation->address > UINTPTR_MAX - x64_carrier::kReservationSize ||
             plan.destination != reservation->address + image::kTextOffset) {
    return Error::kInvalidArgument;
  }
  backtracer::detail::NativeUnwindRow original{};
  if (!backtracer::detail::find_native_unwind_row(source, plan.source, &original))
    return Error::kInvalidCfi;
  const bool has_language = original.descriptor.lsda.value != 0U;
  if (!has_language && landing_count != 0U) return Error::kInvalidArgument;
  if ((has_language || original.descriptor.personality.value != 0U) &&
      language != Language::kGccLlvmItanium)
    return Error::kUnsupported;
  Workspace workspace;
  workspace.data =
      mmap(nullptr, kWorkspaceSize, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  if (workspace.data == MAP_FAILED) return Error::kNoMemory;
  auto* code = static_cast<uint8_t*>(workspace.data);
  auto* cfi = code + image::kSegmentSize;
  auto* language_data = cfi + kCfiCapacity;
  if (arch::x86::emit_block(plan, code, arch::x86::kMaxBlockCodeSize) != arch::x86::Error::kNone)
    return Error::kInvalidArgument;
  if (caller_thunk != nullptr &&
      !arch::x86::apply_caller_thunk(plan, *caller_thunk, code, arch::x86::kMaxBlockCodeSize))
    return Error::kInvalidArgument;
#if defined(__i386__)
  for (size_t i = 0U; i < landing_count; ++i) {
    const auto& landing = extras->landings.bindings[i];
    if (landing.code_offset < plan.code_size || landing.code_offset > text_size ||
        landing.code_size != 11U || landing.code_size > text_size - landing.code_offset ||
        extras->pointer_cells[i] == 0U || (extras->pointer_cells[i] & 3U) != 0U ||
        extras->pointer_cells[i] > UINT32_MAX - 3U)
      return Error::kInvalidArgument;
    uint8_t* stub = code + landing.code_offset;
    const uint8_t prefix[] = {0xf3, 0x0f, 0x1e, 0xfb, 0x3e, 0xff, 0x25};
    for (size_t n = 0U; n < sizeof(prefix); ++n) stub[n] = prefix[n];
    for (unsigned n = 0U; n < 4U; ++n)
      stub[sizeof(prefix) + n] = static_cast<uint8_t>(extras->pointer_cells[i] >> (8U * n));
  }
#else
  for (size_t i = 0U; i < landing_count; ++i) {
    const auto& landing = landing_map->bindings[i];
    if (landing.code_offset < plan.code_size || landing.code_offset > text_size ||
        landing.code_size != 19U || landing.code_size > text_size - landing.code_offset ||
        landing.source_pc == 0U)
      return Error::kInvalidArgument;
    uint8_t* stub = code + landing.code_offset;
    const uint8_t prefix[] = {0xf3, 0x0f, 0x1e, 0xfa, 0x3e, 0xff, 0x25, 0, 0, 0, 0};
    for (size_t n = 0U; n < sizeof(prefix); ++n) stub[n] = prefix[n];
    for (unsigned n = 0U; n < 8U; ++n)
      stub[sizeof(prefix) + n] = static_cast<uint8_t>(landing.source_pc >> (8U * n));
  }
#endif
  reloc_unwind::Spec cfi_spec;
  cfi_spec.plan = &plan;
  cfi_spec.source = source;
  const size_t fde_count = landing_count + 1U;
  cfi_spec.cfi_rva = static_cast<uint32_t>(image::eh_frame_offset(fde_count));
  // L has fixed width: measure before choosing the owned language-data RVA.
  // This placeholder is never loaded or published.
  if (has_language) cfi_spec.lsda_rva = image::kMappedSize - 8U;
  image::FdeIndex fdes[image::kMaxFdes]{};
  size_t cfi_size = 0U;
  auto build_bundle = [&]() noexcept {
    reloc_unwind::Result main{};
    auto error = build_cfi(cfi_spec, cfi, kCfiCapacity, &main);
    if (error != reloc_unwind::Error::kNone) return error;
    fdes[0] = main.fde;
    cfi_size = main.size;
#if defined(__i386__)
    for (size_t i = 0U; i < landing_count; ++i) {
      if (cfi_size < 4U || cfi_size > kCfiCapacity) return reloc_unwind::Error::kCapacity;
      const size_t offset = cfi_size - 4U;
      const auto& landing = extras->landings.bindings[i];
      reloc_unwind::Result stub{};
      error = reloc_unwind::build_x86_landing(
          source, landing.source_pc, code + landing.code_offset, landing.code_size,
          static_cast<uint32_t>(image::kTextOffset + landing.code_offset),
          static_cast<uint32_t>(cfi_spec.cfi_rva + offset), cfi + offset, kCfiCapacity - offset,
          &stub);
      if (error != reloc_unwind::Error::kNone) return error;
      fdes[i + 1U] = stub.fde;
      fdes[i + 1U].fde_offset += static_cast<uint32_t>(offset);
      cfi_size = offset + stub.size;
    }
#else
    for (size_t i = 0U; i < landing_count; ++i) {
      if (cfi_size < 4U || cfi_size > kCfiCapacity) return reloc_unwind::Error::kCapacity;
      const size_t offset = cfi_size - 4U;
      const auto& landing = landing_map->bindings[i];
      reloc_unwind::Result stub{};
      error = reloc_unwind::build_x64_landing(
          source, landing.source_pc, code + landing.code_offset, landing.code_size,
          static_cast<uint32_t>(image::kTextOffset + landing.code_offset),
          static_cast<uint32_t>(cfi_spec.cfi_rva + offset), cfi + offset, kCfiCapacity - offset,
          &stub);
      if (error != reloc_unwind::Error::kNone) return error;
      fdes[i + 1U] = stub.fde;
      fdes[i + 1U].fde_offset += static_cast<uint32_t>(offset);
      cfi_size = offset + stub.size;
    }
#endif
    return reloc_unwind::Error::kNone;
  };
  auto cfi_error = build_bundle();
  if (cfi_error != reloc_unwind::Error::kNone)
    return cfi_error == reloc_unwind::Error::kCapacity ? Error::kCapacity : Error::kInvalidCfi;
  if (cfi_size > image::kMappedSize - cfi_spec.cfi_rva) return Error::kCapacity;
  size_t language_size = 0;
  if (has_language) {
    lsda::Error language_error;
#if defined(__i386__)
    if (extras != nullptr)
      language_error = lsda::rewrite_x86_pic(source, original.descriptor, plan, extras->landings,
                                             language_data, lsda::kMaxOutputBytes, &language_size);
    else
#else
    if (x64_extras != nullptr)
      language_error = lsda::rewrite_x64_pic(source, original.descriptor, plan, *landing_map,
                                             language_data, lsda::kMaxOutputBytes, &language_size);
    else
#endif
      language_error = rewrite_language(source, original.descriptor, plan, language_data,
                                        lsda::kMaxOutputBytes, &language_size);
    if (language_error != lsda::Error::kNone)
      return language_error == lsda::Error::kCapacity ? Error::kCapacity
                                                      : Error::kInvalidLanguageData;
    const size_t language_offset = image::language_data_offset(fde_count, cfi_size);
    if (language_offset > image::kMappedSize ||
        language_size > image::kMappedSize - language_offset)
      return Error::kCapacity;
    cfi_spec.lsda_rva = static_cast<uint32_t>(language_offset);
    const size_t measured_size = cfi_size;
    cfi_error = build_bundle();
    if (cfi_error != reloc_unwind::Error::kNone || cfi_size != measured_size)
      return Error::kInvalidCfi;
  }
  image::Spec spec;
  spec.code = code;
  spec.code_size = text_size;
  spec.eh_frame = cfi;
  spec.eh_frame_size = cfi_size;
  spec.fdes = fdes;
  spec.fde_count = fde_count;
  spec.language_data = language_data;
  spec.language_data_size = language_size;
#if defined(__CET__)
  spec.cet_features = __CET__ & 3U;
#endif
  const int transferred = fd.value;
  fd.value = -1;
  if (!loader_owned) return load_error(x64_carrier::load(reservation, spec, output, transferred));
  const auto loaded = x64_carrier::load_owned(spec, output, transferred);
  if (loaded != x64_carrier::Error::kNone) {
    // Native validation may have failed after taking module ownership. Its
    // failed close leaves a non-callable ledger that forbids a placement retry.
    if (!empty(*output)) return Error::kOwnershipIndeterminate;
    return load_error(loaded);
  }
  *observed_base = output->address;
  if (plan.policy.position_independent ||
      reinterpret_cast<uintptr_t>(output->entry) == plan.destination)
    return Error::kNone;
  // Encoded addresses belong to the planned destination. Keep even a fully
  // validated image non-callable until its exact placement has been confirmed.
  output->entry = nullptr;
  const auto retired = x64_carrier::retire_after_quiescence(output);
  if (retired != x64_carrier::Error::kNone || !empty(*output))
    return Error::kOwnershipIndeterminate;
  return Error::kRetryPlacement;
}

#if defined(__x86_64__)
Error build_relay(const backtracer::detail::NativeUnwindSource& source,
                  const arch::x86::BlockPlan& plan, size_t instruction_index, bool resume,
                  Language language, const lsda::X64PicLandingMap* landings, Workspace& workspace,
                  image::Spec& spec, image::FdeIndex (&fdes)[image::kMaxFdes]) noexcept {
  if ((language != Language::kUnknown && language != Language::kGccLlvmItanium) ||
      plan.mode != arch::x86::Mode::kX64 || plan.count == 0U ||
      plan.count > arch::x86::kMaxBlockInstructions ||
      (!resume && instruction_index >= plan.count) ||
      (landings != nullptr &&
       (landings->count >= image::kMaxFdes || landings->code_size > image::kSegmentSize ||
        (landings->count != 0U && landings->bindings == nullptr))))
    return Error::kInvalidArgument;
  backtracer::detail::NativeUnwindRow original{};
  if (!backtracer::detail::find_native_unwind_row(source, plan.source, &original))
    return Error::kInvalidCfi;
  const bool has_language = original.descriptor.lsda.value != 0U;
  if ((has_language || original.descriptor.personality.value != 0U) &&
      language != Language::kGccLlvmItanium)
    return Error::kUnsupported;
  workspace.data =
      mmap(nullptr, kWorkspaceSize, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  if (workspace.data == MAP_FAILED) return Error::kNoMemory;
  auto* code = static_cast<uint8_t*>(workspace.data);
  auto* cfi = code + image::kSegmentSize;
  auto* language_data = cfi + kCfiCapacity;
  size_t code_size = 0U;
  const auto emitted =
      resume ? arch::x86::emit_resume_relay(plan, code, image::kSegmentSize, &code_size)
             : arch::x86::emit_indirect_relay(plan, instruction_index, code, image::kSegmentSize,
                                              &code_size);
  if (emitted != arch::x86::Error::kNone) return Error::kInvalidArgument;
  const size_t landing_count = landings != nullptr ? landings->count : 0U;
  if (landings != nullptr && landings->code_size < code_size) return Error::kInvalidArgument;
  if (!has_language && landing_count != 0U) return Error::kInvalidArgument;
  for (size_t i = 0U; i < landing_count; ++i) {
    const auto& landing = landings->bindings[i];
    if (landing.code_offset < code_size || landing.code_offset > landings->code_size ||
        landing.code_size != 19U || landing.code_size > landings->code_size - landing.code_offset)
      return Error::kInvalidArgument;
    uintptr_t target = landing.source_pc;
    if (target >= plan.source && target <= plan.source + plan.copied_size) {
      bool found = target == plan.source + plan.copied_size;
      uintptr_t mapped = plan.destination + plan.continuation_offset;
      for (size_t n = 0U; n < plan.count; ++n) {
        if (target != plan.source + plan.instructions[n].source_offset) continue;
        mapped = plan.destination + plan.instructions[n].output_offset;
        found = true;
        break;
      }
      if (!found) return Error::kInvalidArgument;
      target = mapped;
    }
    uint8_t* stub = code + landing.code_offset;
    constexpr uint8_t prefix[] = {0xf3, 0x0f, 0x1e, 0xfa, 0x3e, 0xff, 0x25, 0, 0, 0, 0};
    std::memcpy(stub, prefix, sizeof(prefix));
    for (unsigned n = 0U; n < 8U; ++n)
      stub[sizeof(prefix) + n] = static_cast<uint8_t>(target >> (8U * n));
  }
  reloc_unwind::Spec cfi_spec;
  cfi_spec.plan = &plan;
  cfi_spec.source = source;
  cfi_spec.cfi_rva = static_cast<uint32_t>(image::eh_frame_offset(landing_count + 1U));
  if (has_language) cfi_spec.lsda_rva = image::kMappedSize - 8U;
  reloc_unwind::Result cfi_result{};
  size_t cfi_size = 0U;
  const auto build = [&]() noexcept {
    auto error =
        resume ? reloc_unwind::build_resume_relay_x64(cfi_spec, cfi, kCfiCapacity, &cfi_result)
               : reloc_unwind::build_indirect_relay_x64(cfi_spec, instruction_index, cfi,
                                                        kCfiCapacity, &cfi_result);
    if (error != reloc_unwind::Error::kNone) return error;
    fdes[0] = cfi_result.fde;
    cfi_size = cfi_result.size;
    for (size_t i = 0U; i < landing_count; ++i) {
      if (cfi_size < 4U || cfi_size > kCfiCapacity) return reloc_unwind::Error::kCapacity;
      const size_t offset = cfi_size - 4U;
      const auto& landing = landings->bindings[i];
      reloc_unwind::Result stub{};
      error = reloc_unwind::build_x64_landing(
          source, landing.source_pc, code + landing.code_offset, landing.code_size,
          static_cast<uint32_t>(image::kTextOffset + landing.code_offset),
          static_cast<uint32_t>(cfi_spec.cfi_rva + offset), cfi + offset, kCfiCapacity - offset,
          &stub);
      if (error != reloc_unwind::Error::kNone) return error;
      fdes[i + 1U] = stub.fde;
      fdes[i + 1U].fde_offset += static_cast<uint32_t>(offset);
      cfi_size = offset + stub.size;
    }
    return reloc_unwind::Error::kNone;
  };
  const auto built = build();
  if (built != reloc_unwind::Error::kNone)
    return built == reloc_unwind::Error::kCapacity ? Error::kCapacity : Error::kInvalidCfi;
  size_t language_size = 0U;
  if (has_language) {
    const auto rewritten =
        landings != nullptr
            ? (resume ? lsda::rewrite_resume_relay_x64_pic(source, original.descriptor, plan,
                                                           *landings, language_data,
                                                           lsda::kMaxOutputBytes, &language_size)
                      : lsda::rewrite_indirect_relay_x64_pic(
                            source, original.descriptor, plan, instruction_index, *landings,
                            language_data, lsda::kMaxOutputBytes, &language_size))
            : (resume ? lsda::rewrite_resume_relay_x64(source, original.descriptor, plan,
                                                       language_data, lsda::kMaxOutputBytes,
                                                       &language_size)
                      : lsda::rewrite_indirect_relay_x64(source, original.descriptor, plan,
                                                         instruction_index, language_data,
                                                         lsda::kMaxOutputBytes, &language_size));
    if (rewritten != lsda::Error::kNone)
      return rewritten == lsda::Error::kCapacity ? Error::kCapacity : Error::kInvalidLanguageData;
    const size_t language_offset = image::language_data_offset(landing_count + 1U, cfi_size);
    if (language_offset > image::kMappedSize ||
        language_size > image::kMappedSize - language_offset)
      return Error::kCapacity;
    cfi_spec.lsda_rva = static_cast<uint32_t>(language_offset);
    const size_t measured_size = cfi_size;
    if (build() != reloc_unwind::Error::kNone || cfi_size != measured_size)
      return Error::kInvalidCfi;
  }
  spec.code = code;
  spec.code_size = landings != nullptr ? landings->code_size : code_size;
  spec.eh_frame = cfi;
  spec.eh_frame_size = cfi_size;
  spec.fdes = fdes;
  spec.fde_count = landing_count + 1U;
  spec.language_data = language_data;
  spec.language_data_size = language_size;
#if defined(__CET__)
  spec.cet_features = __CET__ & 3U;
#endif
  return Error::kNone;
}

Error prepare_relay(const backtracer::detail::NativeUnwindSource& source,
                    const arch::x86::BlockPlan& plan, size_t instruction_index, bool resume,
                    Language language, x64_carrier::Reservation* reservation,
                    x64_carrier::Lease* output, int owned_backing_fd) noexcept {
  Fd fd{owned_backing_fd};
  if (output == nullptr || !empty(*output) || owned_backing_fd < -1 ||
      plan.count > arch::x86::kMaxBlockInstructions ||
      (!resume && instruction_index >= plan.count) || reservation == nullptr ||
      reservation->state != x64_carrier::ReservationState::kReserved ||
      reservation->address > UINTPTR_MAX - x64_carrier::kReservationSize)
    return Error::kInvalidArgument;
  const uintptr_t address =
      resume ? plan.resume_relay : plan.instructions[instruction_index].relay_address;
  if (address == 0U || address != reservation->address + image::kTextOffset)
    return Error::kInvalidArgument;
  Workspace workspace;
  image::Spec spec;
  image::FdeIndex fdes[image::kMaxFdes]{};
  const auto built = build_relay(source, plan, instruction_index, resume, language, nullptr,
                                 workspace, spec, fdes);
  if (built != Error::kNone) return built;
  const int transferred = fd.value;
  fd.value = -1;
  return load_error(x64_carrier::load(reservation, spec, output, transferred));
}

Error stage_relay(const backtracer::detail::NativeUnwindSource& source,
                  const arch::x86::BlockPlan& plan, size_t instruction_index, bool resume,
                  Language language, StagedRelay* output, int owned_backing_fd) noexcept {
  Fd fd{owned_backing_fd};
  if (output == nullptr || !empty(output->text.lease) || output->text.code_size != 0U ||
      owned_backing_fd < -1)
    return Error::kInvalidArgument;
  uint8_t emitted[arch::x86::kMaxIndirectRelaySize]{};
  size_t relay_size = 0U;
  const auto emitted_error =
      resume ? arch::x86::emit_resume_relay(plan, emitted, sizeof(emitted), &relay_size)
             : arch::x86::emit_indirect_relay(plan, instruction_index, emitted, sizeof(emitted),
                                              &relay_size);
  if (emitted_error != arch::x86::Error::kNone) return Error::kInvalidArgument;
  backtracer::detail::NativeUnwindRow row{};
  if (!backtracer::detail::find_native_unwind_row(source, plan.source, &row))
    return Error::kInvalidCfi;
  lsda::X64LandingBinding bindings[image::kMaxFdes - 1U]{};
  lsda::X64PicLandingMap map{bindings, 0U, static_cast<uint32_t>(relay_size)};
  if (row.descriptor.lsda.value != 0U) {
    if (language != Language::kGccLlvmItanium) return Error::kUnsupported;
    constexpr size_t kRefBytes = lsda::kMaxReferences * sizeof(lsda::Reference);
    struct ReferenceBuffer {
      lsda::Reference* data = nullptr;
      ReferenceBuffer() noexcept {
        void* mem = raw_sys::sys_mmap(nullptr, kRefBytes, PROT_READ | PROT_WRITE,
                                      MAP_PRIVATE | MAP_ANONYMOUS, -1, 0U);
        if (mem != MAP_FAILED) data = static_cast<lsda::Reference*>(mem);
      }
      ~ReferenceBuffer() noexcept {
        if (data != nullptr) (void)raw_sys::sys_munmap(data, kRefBytes);
      }
      ReferenceBuffer(const ReferenceBuffer&) = delete;
      ReferenceBuffer& operator=(const ReferenceBuffer&) = delete;
    } references;
    if (references.data == nullptr) return Error::kNoMemory;
    size_t count = 0U;
    const auto collected =
        resume ? lsda::collect_resume_relay_x64_pic_references(
                     source, row.descriptor, plan, references.data, lsda::kMaxReferences, &count)
               : lsda::collect_indirect_relay_x64_pic_references(source, row.descriptor, plan,
                                                                 instruction_index, references.data,
                                                                 lsda::kMaxReferences, &count);
    if (collected != lsda::Error::kNone)
      return collected == lsda::Error::kCapacity ? Error::kCapacity : Error::kInvalidLanguageData;
    for (size_t i = 0U; i < count; ++i) {
      if (!references.data[i].executable) continue;
      if (map.count == image::kMaxFdes - 1U) return Error::kCapacity;
      const uint32_t offset = (map.code_size + 15U) & ~uint32_t{15U};
      bindings[map.count++] = {references.data[i].address, offset, 19U};
      map.code_size = offset + 19U;
    }
  }
  Workspace workspace;
  image::Spec spec;
  image::FdeIndex fdes[image::kMaxFdes]{};
  const auto built =
      build_relay(source, plan, instruction_index, resume, language, &map, workspace, spec, fdes);
  if (built != Error::kNone) return built;
  auto* staging = static_cast<uint8_t*>(workspace.data);
  std::memset(staging, 0, spec.code_size);
  constexpr uint8_t trap[] = {0xf3, 0x0f, 0x1e, 0xfa, 0x0f, 0x0b};
  for (size_t i = 0U; i < spec.fde_count; ++i)
    std::memcpy(staging + fdes[i].code_offset, trap, sizeof(trap));
  const int transferred = fd.value;
  fd.value = -1;
  const uintptr_t target =
      resume ? plan.source + plan.copied_size : plan.instructions[instruction_index].decoded.target;
  const uintptr_t reach = uintptr_t{INT32_MAX} - x64_carrier::kReservationSize;
  const uintptr_t low = target > reach ? target - reach : image::kSegmentSize;
  const uintptr_t high = target <= UINTPTR_MAX - reach ? target + reach : UINTPTR_MAX;
  const auto staged = x64_carrier::stage_near(spec, low, high, target, &output->text, transferred);
  if (staged != x64_carrier::Error::kNone) return load_error(staged);
  for (size_t i = 0U; i < map.count; ++i) output->landings[i] = bindings[i];
  output->landing_count = map.count;
  output->instruction_index = instruction_index;
  output->resume = resume;
  output->cfi_size = spec.eh_frame_size;
  output->language_size = spec.language_data_size;
  return Error::kNone;
}
#endif
}  // namespace

Error prepare(const backtracer::detail::NativeUnwindSource& source,
              const arch::x86::BlockPlan& plan, Language language,
              x64_carrier::Reservation* reservation, x64_carrier::Lease* output,
              int owned_backing_fd, const arch::x86::CallerThunk* caller_thunk) noexcept {
  return prepare_impl(source, plan, language, reservation, output, false, nullptr, owned_backing_fd,
                      caller_thunk);
}

Error prepare_owned(const backtracer::detail::NativeUnwindSource& source,
                    const arch::x86::BlockPlan& plan, Language language, x64_carrier::Lease* output,
                    uintptr_t* observed_base, int owned_backing_fd,
                    const arch::x86::CallerThunk* caller_thunk, const X86PicExtras* extras,
                    const X64PicExtras* x64_extras) noexcept {
  return prepare_impl(source, plan, language, nullptr, output, true, observed_base,
                      owned_backing_fd, caller_thunk, extras, x64_extras);
}

#if defined(__x86_64__)
Error stage_indirect_relay(const backtracer::detail::NativeUnwindSource& source,
                           const arch::x86::BlockPlan& plan, size_t instruction_index,
                           Language language, StagedRelay* output, int owned_backing_fd) noexcept {
  return stage_relay(source, plan, instruction_index, false, language, output, owned_backing_fd);
}

Error stage_resume_relay(const backtracer::detail::NativeUnwindSource& source,
                         const arch::x86::BlockPlan& plan, Language language, StagedRelay* output,
                         int owned_backing_fd) noexcept {
  return stage_relay(source, plan, 0U, true, language, output, owned_backing_fd);
}

Error finalize_relay(const backtracer::detail::NativeUnwindSource& source,
                     const arch::x86::BlockPlan& plan, Language language,
                     StagedRelay* relay) noexcept {
  if (relay == nullptr || relay->landing_count >= image::kMaxFdes ||
      relay->text.code_size > image::kSegmentSize || relay->text.code_size == 0U ||
      relay->text.lease.module == nullptr || !relay->text.lease.loader_owned ||
      relay->text.lease.reservation_may_remain || relay->text.lease.entry != nullptr ||
      relay->text.lease.address == 0U ||
      relay->text.lease.address > UINTPTR_MAX - image::kMappedSize ||
      plan.count > arch::x86::kMaxBlockInstructions ||
      (!relay->resume && relay->instruction_index >= plan.count))
    return Error::kInvalidArgument;
  const uintptr_t address =
      relay->resume ? plan.resume_relay : plan.instructions[relay->instruction_index].relay_address;
  if (address != relay->text.lease.address + image::kTextOffset) return Error::kAddressMismatch;
  const lsda::X64PicLandingMap map{relay->landings, relay->landing_count,
                                   static_cast<uint32_t>(relay->text.code_size)};
  Workspace workspace;
  image::Spec spec;
  image::FdeIndex fdes[image::kMaxFdes]{};
  const auto built = build_relay(source, plan, relay->instruction_index, relay->resume, language,
                                 &map, workspace, spec, fdes);
  if (built != Error::kNone) return built;
  const uintptr_t cfi = relay->text.lease.address + image::eh_frame_offset(spec.fde_count);
  const uintptr_t language_data =
      relay->text.lease.address + image::language_data_offset(spec.fde_count, spec.eh_frame_size);
  if (spec.eh_frame_size != relay->cfi_size || spec.language_data_size != relay->language_size ||
      std::memcmp(reinterpret_cast<const void*>(cfi), spec.eh_frame, spec.eh_frame_size) != 0 ||
      std::memcmp(reinterpret_cast<const void*>(language_data), spec.language_data,
                  spec.language_data_size) != 0)
    return Error::kInvalidCfi;
  return load_error(x64_carrier::finalize_text(&relay->text, spec.code, spec.code_size));
}

Error prepare_indirect_relay(const backtracer::detail::NativeUnwindSource& source,
                             const arch::x86::BlockPlan& plan, size_t instruction_index,
                             Language language, x64_carrier::Reservation* reservation,
                             x64_carrier::Lease* output, int owned_backing_fd) noexcept {
  return prepare_relay(source, plan, instruction_index, false, language, reservation, output,
                       owned_backing_fd);
}

Error prepare_resume_relay(const backtracer::detail::NativeUnwindSource& source,
                           const arch::x86::BlockPlan& plan, Language language,
                           x64_carrier::Reservation* reservation, x64_carrier::Lease* output,
                           int owned_backing_fd) noexcept {
  return prepare_relay(source, plan, 0U, true, language, reservation, output, owned_backing_fd);
}
#endif

}  // namespace yukiihook::x64_original

#pragma GCC visibility pop

#endif  // defined(__linux__) && defined(__x86_64__)
