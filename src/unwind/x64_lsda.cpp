// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Rouyashiki <https://rouyashiki.org>

#include "internal/x64_lsda.hpp"

#include <cstring>

#if defined(__x86_64__) || defined(__i386__)
#include <sys/mman.h>

#include "internal/raw_sys.hpp"
#endif

#include "internal/x64_elf_image.hpp"

namespace yukiihook::lsda {
namespace {
enum class CodeView : uint8_t { kBlock, kIndirectRelay, kResumeRelay };
}
#if defined(__x86_64__) || defined(__i386__)
namespace {
namespace intel = arch::x86;
namespace bounds = bounds_detail;
using Source = backtracer::detail::NativeUnwindSource;
using Descriptor = backtracer::detail::NativeUnwindDescriptor;
using Range = bounds::VmaRange;
#if defined(__i386__)
constexpr intel::Mode kNativeMode = intel::Mode::kX86;
#else
constexpr intel::Mode kNativeMode = intel::Mode::kX64;
#endif

struct Site {
  uintptr_t source_begin = 0U;
  uintptr_t source_end = 0U;
  uintptr_t landing = 0U;
  uint64_t action = 0U;
  uint32_t begin = 0U;
  uint32_t end = 0U;
  bool found = false;
  bool external_landing = false;
  uintptr_t original_landing = 0U;
};

struct Action {
  uintptr_t begin = 0U;
  uintptr_t end = 0U;
};

struct References {
  Reference entries[kMaxReferences]{};
  size_t count = 0U;
  bool add(uintptr_t address, bool executable) noexcept {
    if (address == 0U) return true;
    for (size_t i = 0U; i < count; ++i) {
      if (entries[i].address == address) {
        entries[i].executable = entries[i].executable || executable;
        return true;
      }
    }
    if (count == kMaxReferences) return false;
    entries[count++] = {address, executable};
    return true;
  }
};

struct Writer {
  uint8_t* bytes = nullptr;
  size_t capacity = 0U;
  size_t size = 0U;
  bool byte(uint8_t value) noexcept {
    if (size == capacity) return false;
    if (bytes != nullptr) bytes[size] = value;
    ++size;
    return true;
  }
  bool uleb(uint64_t value) noexcept {
    do {
      const uint8_t next = static_cast<uint8_t>(value & 0x7fU);
      value >>= 7U;
      if (!byte(next | (value != 0U ? 0x80U : 0U))) return false;
    } while (value != 0U);
    return true;
  }
  bool pointer(uintptr_t value) noexcept {
    for (unsigned i = 0U; i < sizeof(value); ++i)
      if (!byte(static_cast<uint8_t>(value >> (i * 8U)))) return false;
    return true;
  }
  bool copy(uintptr_t address, size_t count) noexcept {
    if (count > capacity - size) return false;
    if (bytes != nullptr && count != 0U)
      std::memcpy(bytes + size, reinterpret_cast<const void*>(address), count);
    size += count;
    return true;
  }
};

size_t uleb_size(uint64_t value) noexcept {
  size_t size = 1U;
  while (value >= 0x80U) {
    value >>= 7U;
    ++size;
  }
  return size;
}

struct Scratch {
  uint8_t code[intel::kMaxBlockCodeSize];
  Site sites[intel::kMaxBlockInstructions + 2U];
  Action actions[kMaxActions];
  uintptr_t chain[kMaxActions];
  bool used_bindings[intel::kMaxBlockInstructions + 2U];
  backtracer::detail::NativeUnwindRow row;
  References references;
  uint8_t staging[kMaxOutputBytes];
};

struct ScratchGuard {
  Scratch* ptr = nullptr;
  ScratchGuard() noexcept {
    void* mem = raw_sys::sys_mmap(nullptr, sizeof(Scratch), PROT_READ | PROT_WRITE,
                                  MAP_PRIVATE | MAP_ANONYMOUS, -1, 0U);
    if (mem != MAP_FAILED) ptr = static_cast<Scratch*>(mem);
  }
  ~ScratchGuard() noexcept {
    if (ptr != nullptr) (void)raw_sys::sys_munmap(ptr, sizeof(Scratch));
  }
  ScratchGuard(const ScratchGuard&) = delete;
  ScratchGuard& operator=(const ScratchGuard&) = delete;
};

bool overlap(uintptr_t first, size_t first_size, uintptr_t second, size_t second_size) noexcept {
  if (first_size == 0U || second_size == 0U) return false;
  if (first > UINTPTR_MAX - first_size || second > UINTPTR_MAX - second_size) return true;
  return first < second + second_size && second < first + first_size;
}

bool byte(const Range& range, uintptr_t* cursor, uint8_t* out) noexcept {
  if (!bounds::ptr_in_vmas(&range, 1U, *cursor, 1U)) return false;
  *out = *reinterpret_cast<const uint8_t*>(*cursor);
  ++*cursor;
  return true;
}

size_t fixed_width(uint8_t encoding) noexcept {
  switch (encoding & 0x0fU) {
    case 0U:
      return sizeof(uintptr_t);
    case 4U:
    case 12U:
      return 8U;
    case 2U:
    case 10U:
      return 2U;
    case 3U:
    case 11U:
      return 4U;
    default:
      return 0U;
  }
}

bool pointer_encoding(uint8_t encoding) noexcept {
  const uint8_t application = encoding & 0x70U;
  const uint8_t format = encoding & 0x0fU;
  return (application == 0U || application == 0x10U) &&
         (fixed_width(encoding) != 0U || format == 1U || format == 9U);
}

bool pointer(const Source& source, const Range& record, uintptr_t* cursor, uint8_t encoding,
             uintptr_t* out) noexcept {
  if (!pointer_encoding(encoding)) return false;
  uintptr_t value = 0U;
  if (!bounds::read_eh_encoded(&record, 1U, cursor, encoding & 0x7fU, 0U, &value,
                               bounds::EhField::kNullableAddress))
    return false;
  if ((encoding & 0x80U) != 0U && value != 0U) {
    if (!bounds::ptr_in_vmas(source.ranges, source.range_count, value, sizeof(value))) return false;
    std::memcpy(&value, reinterpret_cast<const void*>(value), sizeof(value));
  }
  *out = value;
  return true;
}

bool add_signed(uintptr_t base, int64_t displacement, uintptr_t* out) noexcept {
  if (displacement >= 0) {
    if (static_cast<uint64_t>(displacement) > UINTPTR_MAX - base) return false;
    *out = base + static_cast<uintptr_t>(displacement);
  } else {
    const uint64_t magnitude = uint64_t{0U} - static_cast<uint64_t>(displacement);
    if (magnitude > base) return false;
    *out = base - static_cast<uintptr_t>(magnitude);
  }
  return true;
}

bool map_landing(const intel::BlockPlan& plan, uintptr_t old, uintptr_t* mapped) noexcept {
  if (old >= plan.source && old < plan.source + plan.copied_size) {
    for (size_t i = 0U; i < plan.count; ++i) {
      if (old == plan.source + plan.instructions[i].source_offset) {
        *mapped = plan.destination + plan.instructions[i].output_offset;
        return true;
      }
    }
    return false;
  }
  if (old == plan.source + plan.copied_size) {
    *mapped = plan.destination + plan.continuation_offset;
  } else {
    *mapped = old;
  }
  return true;
}

bool valid_landing_row(const Source& source, uintptr_t pc,
                       backtracer::detail::NativeUnwindRow* row) noexcept {
  return backtracer::detail::find_native_unwind_row(source, pc, row) &&
         row->descriptor.return_column == (kNativeMode == intel::Mode::kX86 ? 8U : 16U) &&
         row->state.cfa_defined;
}

bool valid_pic_map(const Source& source, const intel::BlockPlan& plan, const X86PicLandingMap& map,
                   size_t main_size, bool relay,
                   backtracer::detail::NativeUnwindRow* row) noexcept {
  if (map.count > intel::kMaxBlockInstructions + 2U ||
      (map.count != 0U && map.bindings == nullptr) || map.code_size < main_size ||
      map.code_size > elf_image::kSegmentSize)
    return false;
  for (size_t i = 0U; i < map.count; ++i) {
    const auto& binding = map.bindings[i];
    if (binding.source_pc == 0U ||
        (!relay && binding.source_pc >= plan.source &&
         binding.source_pc <= plan.source + plan.copied_size) ||
        binding.code_offset < main_size || binding.code_size == 0U ||
        binding.code_offset > map.code_size ||
        binding.code_size > map.code_size - binding.code_offset ||
        !valid_landing_row(source, binding.source_pc, row))
      return false;
    for (size_t j = 0U; j < i; ++j) {
      const auto& previous = map.bindings[j];
      if (previous.source_pc == binding.source_pc ||
          overlap(previous.code_offset, previous.code_size, binding.code_offset, binding.code_size))
        return false;
    }
  }
  return true;
}

Error rewrite(const Source& source, const Descriptor& descriptor, const intel::BlockPlan& plan,
              Scratch& scratch, Writer* result, References* references, bool pic = false,
              const X86PicLandingMap* landings = nullptr, CodeView view = CodeView::kBlock,
              size_t instruction_index = 0U) noexcept {
  uint8_t* const code = scratch.code;
  if (plan.mode != kNativeMode || plan.source > UINTPTR_MAX - plan.copied_size ||
      plan.destination > UINTPTR_MAX - plan.code_size || plan.source < descriptor.region_begin ||
      plan.source >= descriptor.region_end ||
      plan.source + plan.copied_size > descriptor.region_end ||
      intel::emit_block(plan, code, sizeof(scratch.code)) != intel::Error::kNone)
    return Error::kInvalidArgument;
  size_t source_offset = 0U;
  for (size_t i = 0U; i < plan.count; ++i) {
    const auto& insn = plan.instructions[i];
    if (insn.source_offset != source_offset || source_offset > plan.copied_size ||
        insn.decoded.length > plan.copied_size - source_offset)
      return Error::kInvalidArgument;
    source_offset += insn.decoded.length;
    if (insn.form == intel::BlockForm::kIndirectRelay) {
      size_t relay_size = 0U;
      if (intel::emit_indirect_relay(plan, i, code, sizeof(scratch.code), &relay_size) !=
          intel::Error::kNone)
        return Error::kInvalidArgument;
    }
  }
  if (source_offset != plan.copied_size) return Error::kInvalidArgument;
  if (pic && landings == nullptr && references == nullptr) return Error::kInvalidArgument;
  if (landings != nullptr && !pic) return Error::kInvalidArgument;
  bool* const used_bindings = scratch.used_bindings;

  const uintptr_t address = descriptor.lsda.value;
  const size_t tail = bounds::vma_tail_from(source.ranges, source.range_count, address);
  if (tail == 0U) return Error::kMalformed;
  const size_t limit = tail < kMaxSourceBytes ? tail : kMaxSourceBytes;
  if (address > UINTPTR_MAX - limit) return Error::kMalformed;
  const Range record{address, address + limit};
  uintptr_t cursor = address;
  uintptr_t lpstart = descriptor.region_begin;
  uint8_t encoding = 0U;
  if (!byte(record, &cursor, &encoding)) return Error::kMalformed;
  if (encoding != 0xffU) {
    if (!pointer_encoding(encoding)) return Error::kUnsupported;
    if (!pointer(source, record, &cursor, encoding, &lpstart)) return Error::kMalformed;
  }
  uint8_t type_encoding = 0U;
  if (!byte(record, &cursor, &type_encoding)) return Error::kMalformed;
  uintptr_t type_base = 0U;
  size_t type_width = 0U;
  if (type_encoding != 0xffU) {
    type_width = fixed_width(type_encoding);
    if (type_width == 0U || !pointer_encoding(type_encoding)) return Error::kUnsupported;
    uint64_t type_offset = 0U;
    if (!bounds::read_uleb128(&record, 1U, &cursor, &type_offset) ||
        type_offset > record.end - cursor)
      return Error::kMalformed;
    type_base = cursor + static_cast<uintptr_t>(type_offset);
  }
  uint8_t site_encoding = 0U;
  if (!byte(record, &cursor, &site_encoding)) return Error::kMalformed;
  if ((site_encoding & 0xf0U) != 0U || !pointer_encoding(site_encoding)) return Error::kUnsupported;
  uint64_t table_size = 0U;
  if (!bounds::read_uleb128(&record, 1U, &cursor, &table_size) || table_size > record.end - cursor)
    return Error::kMalformed;
  const Range table{cursor, cursor + static_cast<uintptr_t>(table_size)};
  const uintptr_t action_base = table.end;
  if (type_base != 0U && type_base < action_base) return Error::kMalformed;

  if (plan.source + plan.copied_size == UINTPTR_MAX) return Error::kInvalidArgument;
  const uintptr_t source_pc = static_cast<uintptr_t>(plan.source);
  Site* const sites = scratch.sites;
  sites[0] = {source_pc, source_pc + 1U, 0U, 0U, 0U, 4U, false, false};
  for (size_t i = 0U; i < plan.count; ++i) {
    const auto& insn = plan.instructions[i];
    sites[i + 1U] = {source_pc + insn.source_offset,
                     source_pc + insn.source_offset + insn.decoded.length,
                     0U,
                     0U,
                     insn.output_offset,
                     uint32_t{insn.output_offset} + insn.output_size,
                     false,
                     false};
  }
  sites[plan.count + 1U] = {source_pc + plan.copied_size,
                            source_pc + plan.copied_size + 1U,
                            0U,
                            0U,
                            plan.continuation_offset,
                            plan.code_size,
                            false,
                            false};
  size_t site_count = size_t{plan.count} + 2U;
  size_t view_size = plan.code_size;
  if (view != CodeView::kBlock) {
    if (plan.mode != intel::Mode::kX64) return Error::kInvalidArgument;
    size_t relay_size = 0U;
    if (view == CodeView::kIndirectRelay) {
      if (instruction_index >= plan.count ||
          intel::emit_indirect_relay(plan, instruction_index, code, sizeof(scratch.code),
                                     &relay_size) != intel::Error::kNone)
        return Error::kInvalidArgument;
      const auto& insn = plan.instructions[instruction_index];
      const uintptr_t begin = source_pc + insn.source_offset;
      const uintptr_t end = begin + insn.decoded.length;
      const uint32_t return_offset = 4U + uint32_t{insn.decoded.length};
      sites[0] = {begin, end, 0U, 0U, 0U, return_offset, false, false};
      site_count = 1U;
      if (relay_size > return_offset) {
        if (end >= descriptor.region_end) return Error::kInvalidArgument;
        sites[1] = {end,   end + 1U, 0U, 0U, return_offset, static_cast<uint32_t>(relay_size),
                    false, false};
        site_count = 2U;
      }
    } else {
      const uintptr_t continuation = source_pc + plan.copied_size;
      if (continuation >= descriptor.region_end ||
          intel::emit_resume_relay(plan, code, sizeof(scratch.code), &relay_size) !=
              intel::Error::kNone)
        return Error::kInvalidArgument;
      sites[0] = {
          continuation, continuation + 1U, 0U, 0U, 0U, static_cast<uint32_t>(relay_size), false,
          false};
      site_count = 1U;
    }
    view_size = relay_size;
  }
  if (landings != nullptr &&
      !valid_pic_map(source, plan, *landings, view_size, view != CodeView::kBlock, &scratch.row))
    return Error::kInvalidArgument;
  uintptr_t previous_end = descriptor.region_begin;
  while (cursor < table.end) {
    uintptr_t start = 0U, length = 0U, landing = 0U;
    uint64_t action = 0U;
    if (!bounds::read_eh_encoded(&table, 1U, &cursor, site_encoding, 0U, &start,
                                 bounds::EhField::kCountOrSize) ||
        !bounds::read_eh_encoded(&table, 1U, &cursor, site_encoding, 0U, &length,
                                 bounds::EhField::kCountOrSize) ||
        !bounds::read_eh_encoded(&table, 1U, &cursor, site_encoding, 0U, &landing,
                                 bounds::EhField::kCountOrSize) ||
        !bounds::read_uleb128(&table, 1U, &cursor, &action) ||
        start > descriptor.region_end - descriptor.region_begin ||
        length > descriptor.region_end - descriptor.region_begin - start ||
        start + descriptor.region_begin < previous_end || landing > UINTPTR_MAX - lpstart)
      return Error::kMalformed;
    start += descriptor.region_begin;
    const uintptr_t end = start + length;
    previous_end = end;
    uintptr_t mapped = 0U;
    if (landing != 0U && !map_landing(plan, landing + lpstart, &mapped)) return Error::kUnsupported;
    const uintptr_t original_landing = landing == 0U ? 0U : landing + lpstart;
    const bool external =
        original_landing != 0U && (view != CodeView::kBlock || original_landing < plan.source ||
                                   original_landing > plan.source + plan.copied_size);
    for (size_t i = 0U; i < site_count; ++i) {
      auto& site = sites[i];
      if (site.source_begin >= end || site.source_end <= start) continue;
      if (site.source_begin < start || site.source_end > end) return Error::kUnsupported;
      // This LSDA uses an absolute LPStart so external original landing pads
      // remain valid. A moved PIC carrier cannot encode an internal landing
      // address until the loader has selected its base.
      if (view == CodeView::kBlock && !pic && plan.policy.position_independent && mapped != 0U &&
          !external)
        return Error::kUnsupported;
      uintptr_t selected = mapped;
      if (pic && original_landing != 0U) {
        if (!external) {
          selected = static_cast<uintptr_t>(mapped - plan.destination);
          if (selected == 0U || selected >= plan.code_size) return Error::kUnsupported;
        } else {
          if (!valid_landing_row(source, original_landing, &scratch.row))
            return Error::kUnsupported;
          if (landings != nullptr) {
            bool found = false;
            for (size_t j = 0U; j < landings->count; ++j) {
              if (landings->bindings[j].source_pc != original_landing) continue;
              selected = landings->bindings[j].code_offset;
              used_bindings[j] = true;
              found = true;
              break;
            }
            if (!found) return Error::kUnsupported;
          } else {
            // Reference discovery returns addresses only. This unused writer
            // is never exposed as executable language data or a guessed map.
            selected = 1U;
          }
        }
      }
      site.landing = selected;
      site.original_landing = original_landing;
      site.action = action;
      site.found = true;
      site.external_landing = external;
    }
  }
  if (cursor != table.end) return Error::kMalformed;
  if (landings != nullptr)
    for (size_t i = 0U; i < landings->count; ++i)
      if (!used_bindings[i]) return Error::kInvalidArgument;

  Action* const actions = scratch.actions;
  uintptr_t* const chain = scratch.chain;
  size_t action_count = 0U, action_size = 0U, spec_size = 0U, max_type = 0U;
  for (size_t i = 0U; i < site_count; ++i) {
    if (!sites[i].found || sites[i].action == 0U) continue;
    if (sites[i].action > kMaxActionBytes) return Error::kCapacity;
    uintptr_t next = action_base + static_cast<uintptr_t>(sites[i].action) - 1U;
    size_t chain_count = 0U;
    for (;;) {
      for (size_t j = 0U; j < chain_count; ++j)
        if (chain[j] == next) return Error::kMalformed;
      if (chain_count == kMaxActions) return Error::kCapacity;
      chain[chain_count++] = next;
      uintptr_t at = next;
      int64_t filter = 0, displacement = 0;
      if (at < action_base || !bounds::read_sleb128(&record, 1U, &at, &filter))
        return Error::kMalformed;
      const uintptr_t displacement_base = at;
      if (!bounds::read_sleb128(&record, 1U, &at, &displacement)) return Error::kMalformed;
      if (at - action_base > kMaxActionBytes) return Error::kCapacity;
      bool known = false;
      for (size_t j = 0U; j < action_count; ++j) {
        if (actions[j].begin == next) {
          known = true;
        } else if (next < actions[j].end && actions[j].begin < at) {
          return Error::kMalformed;
        }
      }
      if (!known) {
        if (action_count == kMaxActions) return Error::kCapacity;
        actions[action_count++] = {next, at};
      }
      const size_t consumed = static_cast<size_t>(at - action_base);
      if (consumed > action_size) action_size = consumed;
      if (filter > 0) {
        if (static_cast<uint64_t>(filter) > kMaxTypes) return Error::kCapacity;
        if (static_cast<size_t>(filter) > max_type) max_type = static_cast<size_t>(filter);
      } else if (filter < 0) {
        const uint64_t offset = (uint64_t{0U} - static_cast<uint64_t>(filter)) - 1U;
        if (type_base == 0U) return Error::kMalformed;
        if (offset >= kMaxSpecBytes) return Error::kCapacity;
        if (offset > record.end - type_base) return Error::kMalformed;
        uintptr_t spec = type_base + static_cast<uintptr_t>(offset);
        for (;;) {
          uint64_t index = 0U;
          if (!bounds::read_uleb128(&record, 1U, &spec, &index)) return Error::kMalformed;
          if (spec - type_base > kMaxSpecBytes || index > kMaxTypes) return Error::kCapacity;
          if (static_cast<size_t>(index) > max_type) max_type = static_cast<size_t>(index);
          if (index == 0U) break;
        }
        const size_t consumed_spec = static_cast<size_t>(spec - type_base);
        if (consumed_spec > spec_size) spec_size = consumed_spec;
      }
      if (displacement == 0) break;
      if (!add_signed(displacement_base, displacement, &next)) return Error::kMalformed;
    }
  }
  if (max_type != 0U && type_base == 0U) return Error::kMalformed;
  const size_t type_bytes = max_type * type_width;
  if (type_base != 0U &&
      (type_bytes > type_base - action_base || action_size > type_base - action_base - type_bytes))
    return Error::kMalformed;
  if (action_size > record.end - action_base) return Error::kMalformed;

  // Call-site entry/action offsets stay numerically identical after the action
  // prefix is copied. Type indices/selectors and exception-spec byte offsets are
  // retained while each resolved type pointer is normalized to a native-width
  // absolute address. The action/filter encoding is shared by both Intel ABIs.
  size_t callsites_size = 0U;
  for (size_t i = 0U; i < site_count; ++i) {
    const auto& site = sites[i];
    if (!site.found) continue;
    if (!pic && site.landing == 1U) return Error::kUnsupported;
    if (references != nullptr && site.external_landing &&
        !references->add(site.original_landing, true))
      return Error::kCapacity;
    const uintptr_t landing_offset = pic                  ? site.landing
                                     : site.landing == 0U ? 0U
                                                          : site.landing - 1U;
    const size_t entry_size = uleb_size(site.begin) + uleb_size(site.end - site.begin) +
                              uleb_size(landing_offset) + uleb_size(site.action);
    if (entry_size > kMaxOutputBytes - callsites_size) return Error::kCapacity;
    callsites_size += entry_size;
  }
  const bool typed = type_base != 0U;
  // LLVM personalities before the zero-LPStart correction substitute the FDE
  // region start for zero. A nonzero canonical base keeps both interpretations
  // equivalent, while offset zero continues to mean no landing pad.
  if (!(pic ? result->byte(0xffU) : result->byte(0U) && result->pointer(1U)) ||
      !result->byte(typed ? 0U : 0xffU))
    return Error::kCapacity;
  if (typed) {
    const size_t length_size = uleb_size(callsites_size);
    const size_t type_offset =
        1U + length_size + callsites_size + action_size + max_type * sizeof(uintptr_t);
    if (!result->uleb(type_offset)) return Error::kCapacity;
  }
  if (!result->byte(1U) || !result->uleb(callsites_size)) return Error::kCapacity;
  for (size_t i = 0U; i < site_count; ++i) {
    const auto& site = sites[i];
    if (!site.found) continue;
    const uintptr_t landing_offset = pic                  ? site.landing
                                     : site.landing == 0U ? 0U
                                                          : site.landing - 1U;
    if (!result->uleb(site.begin) || !result->uleb(site.end - site.begin) ||
        !result->uleb(landing_offset) || !result->uleb(site.action))
      return Error::kCapacity;
  }
  if (!result->copy(action_base, action_size)) return Error::kCapacity;
  for (size_t i = max_type; i != 0U; --i) {
    uintptr_t at = type_base - i * type_width;
    uintptr_t value = 0U;
    if (!pointer(source, record, &at, type_encoding, &value)) return Error::kMalformed;
    if (references != nullptr && !references->add(value, false)) return Error::kCapacity;
    if (!result->pointer(value)) return Error::kCapacity;
  }
  if (!result->copy(type_base, spec_size)) return Error::kCapacity;
  return Error::kNone;
}

bool valid_output(const Source& source, const Descriptor& descriptor, const intel::BlockPlan& plan,
                  uintptr_t output, size_t bytes, const size_t* written) noexcept {
  if (source.ranges == nullptr || source.range_count == 0U || source.range_count > 512U ||
      source.lease_identity == nullptr || source.lease_identity != descriptor.lease_identity ||
      descriptor.lsda.value == 0U || descriptor.region_begin >= descriptor.region_end)
    return false;
  const uintptr_t size_out = reinterpret_cast<uintptr_t>(written);
  if (output > UINTPTR_MAX - bytes || size_out > UINTPTR_MAX - sizeof(*written) ||
      overlap(output, bytes, size_out, sizeof(*written)))
    return false;
  const auto aliases = [&](uintptr_t begin, size_t size) noexcept {
    return overlap(output, bytes, begin, size) || overlap(size_out, sizeof(*written), begin, size);
  };
  if (aliases(reinterpret_cast<uintptr_t>(&source), sizeof(source)) ||
      aliases(reinterpret_cast<uintptr_t>(&descriptor), sizeof(descriptor)) ||
      aliases(reinterpret_cast<uintptr_t>(&plan), sizeof(plan)) ||
      aliases(reinterpret_cast<uintptr_t>(source.ranges),
              source.range_count * sizeof(*source.ranges)))
    return false;
  for (size_t i = 0U; i < source.range_count; ++i) {
    const auto& range = source.ranges[i];
    if (range.begin >= range.end || aliases(range.begin, range.end - range.begin)) return false;
  }
  return true;
}
}  // namespace
#endif

namespace {
Error rewrite_native(const backtracer::detail::NativeUnwindSource& source,
                     const backtracer::detail::NativeUnwindDescriptor& descriptor,
                     const arch::x86::BlockPlan& plan, uint8_t* output, size_t capacity,
                     size_t* written, CodeView view = CodeView::kBlock,
                     size_t instruction_index = 0U) noexcept {
#if defined(__x86_64__) || defined(__i386__)
  if (output == nullptr || written == nullptr ||
      !valid_output(source, descriptor, plan, reinterpret_cast<uintptr_t>(output), capacity,
                    written))
    return Error::kInvalidArgument;
  ScratchGuard scratch;
  if (scratch.ptr == nullptr) return Error::kCapacity;
  Writer result{scratch.ptr->staging, kMaxOutputBytes, 0U};
  const Error error = rewrite(source, descriptor, plan, *scratch.ptr, &result, nullptr, false,
                              nullptr, view, instruction_index);
  if (error != Error::kNone) return error;
  if (result.size > capacity) return Error::kCapacity;
  std::memcpy(output, result.bytes, result.size);
  *written = result.size;
  return Error::kNone;
#else
  (void)source;
  (void)descriptor;
  (void)plan;
  (void)output;
  (void)capacity;
  (void)written;
  (void)view;
  (void)instruction_index;
  return Error::kUnsupported;
#endif
}

Error collect_native_references(const backtracer::detail::NativeUnwindSource& source,
                                const backtracer::detail::NativeUnwindDescriptor& descriptor,
                                const arch::x86::BlockPlan& plan, Reference* output,
                                size_t capacity, size_t* written, bool pic = false,
                                CodeView view = CodeView::kBlock,
                                size_t instruction_index = 0U) noexcept {
#if defined(__x86_64__) || defined(__i386__)
  if (output == nullptr || written == nullptr || capacity > SIZE_MAX / sizeof(Reference) ||
      !valid_output(source, descriptor, plan, reinterpret_cast<uintptr_t>(output),
                    capacity * sizeof(Reference), written))
    return Error::kInvalidArgument;
  ScratchGuard scratch;
  if (scratch.ptr == nullptr) return Error::kCapacity;
  Writer normalized{nullptr, kMaxOutputBytes, 0U};
  const Error error = rewrite(source, descriptor, plan, *scratch.ptr, &normalized,
                              &scratch.ptr->references, pic, nullptr, view, instruction_index);
  if (error != Error::kNone) return error;
  if (scratch.ptr->references.count > capacity) return Error::kCapacity;
  for (size_t i = 0U; i < scratch.ptr->references.count; ++i)
    output[i] = scratch.ptr->references.entries[i];
  *written = scratch.ptr->references.count;
  return Error::kNone;
#else
  (void)source;
  (void)descriptor;
  (void)plan;
  (void)output;
  (void)capacity;
  (void)written;
  (void)pic;
  (void)view;
  (void)instruction_index;
  return Error::kUnsupported;
#endif
}
}  // namespace

Error rewrite_x64(const backtracer::detail::NativeUnwindSource& source,
                  const backtracer::detail::NativeUnwindDescriptor& descriptor,
                  const arch::x86::BlockPlan& plan, uint8_t* output, size_t capacity,
                  size_t* written) noexcept {
  if (sizeof(uintptr_t) != 8U) return Error::kUnsupported;
  return rewrite_native(source, descriptor, plan, output, capacity, written);
}

Error rewrite_indirect_relay_x64(const backtracer::detail::NativeUnwindSource& source,
                                 const backtracer::detail::NativeUnwindDescriptor& descriptor,
                                 const arch::x86::BlockPlan& plan, size_t instruction_index,
                                 uint8_t* output, size_t capacity, size_t* written) noexcept {
  if (sizeof(uintptr_t) != 8U) return Error::kUnsupported;
  return rewrite_native(source, descriptor, plan, output, capacity, written,
                        CodeView::kIndirectRelay, instruction_index);
}

Error rewrite_resume_relay_x64(const backtracer::detail::NativeUnwindSource& source,
                               const backtracer::detail::NativeUnwindDescriptor& descriptor,
                               const arch::x86::BlockPlan& plan, uint8_t* output, size_t capacity,
                               size_t* written) noexcept {
  if (sizeof(uintptr_t) != 8U) return Error::kUnsupported;
  return rewrite_native(source, descriptor, plan, output, capacity, written,
                        CodeView::kResumeRelay);
}

Error rewrite_x86(const backtracer::detail::NativeUnwindSource& source,
                  const backtracer::detail::NativeUnwindDescriptor& descriptor,
                  const arch::x86::BlockPlan& plan, uint8_t* output, size_t capacity,
                  size_t* written) noexcept {
  if (sizeof(uintptr_t) != 4U) return Error::kUnsupported;
  return rewrite_native(source, descriptor, plan, output, capacity, written);
}

namespace {
Error rewrite_pic_native(const backtracer::detail::NativeUnwindSource& source,
                         const backtracer::detail::NativeUnwindDescriptor& descriptor,
                         const arch::x86::BlockPlan& plan, const X86PicLandingMap& landings,
                         uint8_t* output, size_t capacity, size_t* written,
                         CodeView view = CodeView::kBlock, size_t instruction_index = 0U) noexcept {
#if defined(__i386__) || defined(__x86_64__)
  if (output == nullptr || written == nullptr ||
      !valid_output(source, descriptor, plan, reinterpret_cast<uintptr_t>(output), capacity,
                    written) ||
      landings.count > arch::x86::kMaxBlockInstructions + 2U)
    return Error::kInvalidArgument;
  const uintptr_t begin = reinterpret_cast<uintptr_t>(output);
  const uintptr_t size_output = reinterpret_cast<uintptr_t>(written);
  const uintptr_t map_address = reinterpret_cast<uintptr_t>(&landings);
  const uintptr_t bindings = reinterpret_cast<uintptr_t>(landings.bindings);
  const size_t binding_size = landings.count * sizeof(X86LandingBinding);
  if (overlap(begin, capacity, map_address, sizeof(landings)) ||
      overlap(size_output, sizeof(*written), map_address, sizeof(landings)) ||
      overlap(begin, capacity, bindings, binding_size) ||
      overlap(size_output, sizeof(*written), bindings, binding_size))
    return Error::kInvalidArgument;
  ScratchGuard scratch;
  if (scratch.ptr == nullptr) return Error::kCapacity;
  Writer result{scratch.ptr->staging, kMaxOutputBytes, 0U};
  const auto error = rewrite(source, descriptor, plan, *scratch.ptr, &result, nullptr, true,
                             &landings, view, instruction_index);
  if (error != Error::kNone) return error;
  if (result.size > capacity) return Error::kCapacity;
  std::memcpy(output, result.bytes, result.size);
  *written = result.size;
  return Error::kNone;
#else
  (void)source;
  (void)descriptor;
  (void)plan;
  (void)landings;
  (void)view;
  (void)instruction_index;
  (void)output;
  (void)capacity;
  (void)written;
  return Error::kUnsupported;
#endif
}
}  // namespace

Error rewrite_x86_pic(const backtracer::detail::NativeUnwindSource& source,
                      const backtracer::detail::NativeUnwindDescriptor& descriptor,
                      const arch::x86::BlockPlan& plan, const X86PicLandingMap& landings,
                      uint8_t* output, size_t capacity, size_t* written) noexcept {
  if (sizeof(uintptr_t) != 4U) return Error::kUnsupported;
  return rewrite_pic_native(source, descriptor, plan, landings, output, capacity, written);
}

Error rewrite_x64_pic(const backtracer::detail::NativeUnwindSource& source,
                      const backtracer::detail::NativeUnwindDescriptor& descriptor,
                      const arch::x86::BlockPlan& plan, const X64PicLandingMap& landings,
                      uint8_t* output, size_t capacity, size_t* written) noexcept {
  if (sizeof(uintptr_t) != 8U) return Error::kUnsupported;
  return rewrite_pic_native(source, descriptor, plan, landings, output, capacity, written);
}

Error collect_x64_references(const backtracer::detail::NativeUnwindSource& source,
                             const backtracer::detail::NativeUnwindDescriptor& descriptor,
                             const arch::x86::BlockPlan& plan, Reference* output, size_t capacity,
                             size_t* written) noexcept {
  if (sizeof(uintptr_t) != 8U) return Error::kUnsupported;
  return collect_native_references(source, descriptor, plan, output, capacity, written);
}

Error rewrite_indirect_relay_x64_pic(const backtracer::detail::NativeUnwindSource& source,
                                     const backtracer::detail::NativeUnwindDescriptor& descriptor,
                                     const arch::x86::BlockPlan& plan, size_t instruction_index,
                                     const X64PicLandingMap& landings, uint8_t* output,
                                     size_t capacity, size_t* written) noexcept {
  if (sizeof(uintptr_t) != 8U) return Error::kUnsupported;
  return rewrite_pic_native(source, descriptor, plan, landings, output, capacity, written,
                            CodeView::kIndirectRelay, instruction_index);
}

Error rewrite_resume_relay_x64_pic(const backtracer::detail::NativeUnwindSource& source,
                                   const backtracer::detail::NativeUnwindDescriptor& descriptor,
                                   const arch::x86::BlockPlan& plan,
                                   const X64PicLandingMap& landings, uint8_t* output,
                                   size_t capacity, size_t* written) noexcept {
  if (sizeof(uintptr_t) != 8U) return Error::kUnsupported;
  return rewrite_pic_native(source, descriptor, plan, landings, output, capacity, written,
                            CodeView::kResumeRelay);
}

Error collect_indirect_relay_x64_pic_references(
    const backtracer::detail::NativeUnwindSource& source,
    const backtracer::detail::NativeUnwindDescriptor& descriptor, const arch::x86::BlockPlan& plan,
    size_t instruction_index, Reference* output, size_t capacity, size_t* written) noexcept {
  if (sizeof(uintptr_t) != 8U) return Error::kUnsupported;
  return collect_native_references(source, descriptor, plan, output, capacity, written, true,
                                   CodeView::kIndirectRelay, instruction_index);
}

Error collect_resume_relay_x64_pic_references(
    const backtracer::detail::NativeUnwindSource& source,
    const backtracer::detail::NativeUnwindDescriptor& descriptor, const arch::x86::BlockPlan& plan,
    Reference* output, size_t capacity, size_t* written) noexcept {
  if (sizeof(uintptr_t) != 8U) return Error::kUnsupported;
  return collect_native_references(source, descriptor, plan, output, capacity, written, true,
                                   CodeView::kResumeRelay);
}

Error collect_x86_references(const backtracer::detail::NativeUnwindSource& source,
                             const backtracer::detail::NativeUnwindDescriptor& descriptor,
                             const arch::x86::BlockPlan& plan, Reference* output, size_t capacity,
                             size_t* written) noexcept {
  if (sizeof(uintptr_t) != 4U) return Error::kUnsupported;
  return collect_native_references(source, descriptor, plan, output, capacity, written);
}

Error collect_x86_pic_references(const backtracer::detail::NativeUnwindSource& source,
                                 const backtracer::detail::NativeUnwindDescriptor& descriptor,
                                 const arch::x86::BlockPlan& plan, Reference* output,
                                 size_t capacity, size_t* written) noexcept {
  if (sizeof(uintptr_t) != 4U) return Error::kUnsupported;
  return collect_native_references(source, descriptor, plan, output, capacity, written, true);
}

Error collect_x64_pic_references(const backtracer::detail::NativeUnwindSource& source,
                                 const backtracer::detail::NativeUnwindDescriptor& descriptor,
                                 const arch::x86::BlockPlan& plan, Reference* output,
                                 size_t capacity, size_t* written) noexcept {
  if (sizeof(uintptr_t) != 8U) return Error::kUnsupported;
  return collect_native_references(source, descriptor, plan, output, capacity, written, true);
}

}  // namespace yukiihook::lsda
