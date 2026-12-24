// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Rouyashiki <https://rouyashiki.org>

#include "internal/x64_activation.hpp"

#if defined(__linux__) && defined(__x86_64__)

#include <sys/mman.h>
#include <ucontext.h>

#include "internal/raw_sys.hpp"

#pragma GCC visibility push(hidden)

namespace yukiihook::x64_activation {
namespace {
namespace bt = backtracer::detail;
constexpr size_t kRbp = 6U;
constexpr size_t kRsp = 7U;
constexpr size_t kRip = 16U;

bool span_inside(uintptr_t begin, uintptr_t end, uintptr_t address, size_t bytes) noexcept {
  return begin < end && address >= begin && address < end && bytes <= end - address;
}

bool inside_ranges(const bounds_detail::VmaRange* ranges, size_t count, uintptr_t address,
                   size_t bytes) noexcept {
  for (size_t i = 0U; i != count; ++i)
    if (span_inside(ranges[i].begin, ranges[i].end, address, bytes)) return true;
  return false;
}

bool add_signed(uintptr_t base, int64_t delta, uintptr_t* output) noexcept {
  if (delta >= 0) {
    const auto positive = static_cast<uint64_t>(delta);
    if (positive > UINTPTR_MAX - base) return false;
    *output = base + static_cast<uintptr_t>(positive);
    return true;
  }
  // Avoid negating INT64_MIN.
  const auto magnitude = static_cast<uint64_t>(-(delta + 1)) + 1U;
  if (magnitude > base) return false;
  *output = base - static_cast<uintptr_t>(magnitude);
  return true;
}

bool same_peer(const quiesce_detail::PausedPeerIdentity& a,
               const quiesce_detail::PausedPeerIdentity& b) noexcept {
  return a.guard_generation == b.guard_generation && a.process_id == b.process_id &&
         a.guard_tid == b.guard_tid && a.epoch == b.epoch && a.peer_index == b.peer_index &&
         a.tid == b.tid && a.source_pc == b.source_pc && a.source_sp == b.source_sp &&
         a.native_context == b.native_context && a.arch_flags == b.arch_flags;
}

bool source_valid(const x64_source::Lease& source) noexcept {
  return source.ready() && source.source.lease_identity == &source &&
         source.source.ranges == source.ranges && source.range_count != 0U &&
         source.range_count <= x64_source::kRangeCapacity &&
         source.source.range_count == source.range_count;
}

Error row_supported(const bt::NativeUnwindRow& row) noexcept {
  const auto& state = row.state;
  if (row.descriptor.signal_frame || row.descriptor.return_column != kRip)
    return Error::kUnsupportedReturn;
  if (!state.cfa_defined || state.cfa_expression_size != 0U ||
      (state.cfa_reg != kRsp && state.cfa_reg != kRbp))
    return Error::kUnsupportedCfa;
  // Only caller RSP = CFA establishes the entry S=CFA-8 contract.
  // Explicit same_value preserves the input RSP, which can differ from CFA.
  const auto& rsp = state.rules[kRsp];
  if (rsp.kind != bt::DwarfState::RuleKind::kValOffset || rsp.value != 0)
    return Error::kUnsupportedStackPointer;
  if (state.rules[kRip].kind != bt::DwarfState::RuleKind::kOffset || state.rules[kRip].value != -8)
    return Error::kUnsupportedReturn;
  if (state.rules[kRbp].kind != bt::DwarfState::RuleKind::kSameValue &&
      state.rules[kRbp].kind != bt::DwarfState::RuleKind::kOffset)
    return Error::kUnsupportedRbp;
  return Error::kNone;
}
}  // namespace

struct RowAccess {
  static const x64_source::Lease* source(const PreparedRow& row) noexcept { return row.source_; }
  static const bt::NativeUnwindRow& row(const PreparedRow& row) noexcept { return row.row_; }
  static pid_t pid(const PreparedRow& row) noexcept { return row.pid_; }
  static bounds_detail::VmaRange executable_source(const PreparedRow& row) noexcept {
    return row.executable_source_;
  }
};

Error PreparedRow::prepare(const x64_source::Lease& source, uintptr_t exact_pc) noexcept {
  if (source_ != nullptr) return Error::kAlreadyPrepared;
  if (!source_valid(source)) return Error::kSourceUnavailable;
  bt::NativeUnwindRow row;
  if (!bt::find_native_unwind_row(source.source, exact_pc, &row) ||
      row.descriptor.lease_identity != &source || row.row_begin > exact_pc ||
      exact_pc >= row.row_end || row.descriptor.region_begin > row.row_begin ||
      row.row_end > row.descriptor.region_end ||
      !inside_ranges(source.ranges, source.range_count, exact_pc, 1U))
    return Error::kInvalidRow;
  const Error supported = row_supported(row);
  if (supported != Error::kNone) return supported;
  bounds_detail::ParsedVma executable;
  if (!bounds_detail::query_covering_vma(exact_pc, &executable) ||
      (executable.prot & (PROT_READ | PROT_EXEC)) != (PROT_READ | PROT_EXEC) ||
      !span_inside(executable.begin, executable.end, exact_pc, 1U))
    return Error::kInvalidRow;
  const pid_t pid = raw_sys::sys_getpid();
  if (pid <= 0) return Error::kSourceUnavailable;
  row_ = row;
  executable_source_ = {executable.begin > row.row_begin ? executable.begin : row.row_begin,
                        executable.end < row.row_end ? executable.end : row.row_end};
  pid_ = pid;
  source_ = &source;
  return Error::kNone;
}

Error recover(const QuiesceGuard& guard, const quiesce_detail::PausedPeerIdentity& peer,
              const PreparedRow& prepared, const BorrowedMemory& memory,
              Activation* output) noexcept {
  if (output == nullptr || memory.stack_begin >= memory.stack_end ||
      memory.caller_ranges == nullptr || memory.caller_range_count == 0U ||
      memory.caller_range_count > x64_source::kRangeCapacity ||
      memory.caller_lease_identity == nullptr)
    return Error::kInvalidArgument;
  const auto* source = RowAccess::source(prepared);
  if (source == nullptr || RowAccess::pid(prepared) != raw_sys::sys_getpid() ||
      !source_valid(*source))
    return Error::kSourceUnavailable;
  bool authenticated = false;
  guard.for_each_prepared_peer([&](const quiesce_detail::PausedPeerIdentity& current) noexcept {
    if (same_peer(current, peer)) authenticated = true;
  });
  // No field of a supplied native-context pointer is read before authentication.
  if (!authenticated) return Error::kStalePeer;
  const auto& context = *static_cast<const ucontext_t*>(peer.native_context);
  const uintptr_t pc = static_cast<uintptr_t>(context.uc_mcontext.gregs[REG_RIP]);
  const uintptr_t sp = static_cast<uintptr_t>(context.uc_mcontext.gregs[REG_RSP]);
  const uintptr_t rbp = static_cast<uintptr_t>(context.uc_mcontext.gregs[REG_RBP]);
  if (pc != peer.source_pc || sp != peer.source_sp) return Error::kContextMismatch;
  const auto& row = RowAccess::row(prepared);
  const auto executable = RowAccess::executable_source(prepared);
  if (row.descriptor.lease_identity != source || pc < row.row_begin || pc >= row.row_end ||
      pc < row.descriptor.region_begin || pc >= row.descriptor.region_end ||
      !span_inside(executable.begin, executable.end, pc, 1U) ||
      !inside_ranges(source->ranges, source->range_count, pc, 1U))
    return Error::kOutsideRow;
  const Error supported = row_supported(row);
  if (supported != Error::kNone) return supported;
  if (!span_inside(memory.stack_begin, memory.stack_end, sp, 1U)) return Error::kOutsideStack;
  uintptr_t cfa = 0U, entry_sp = 0U;
  if (!add_signed(row.state.cfa_reg == kRsp ? sp : rbp, row.state.cfa_offset, &cfa) ||
      !add_signed(cfa, -8, &entry_sp))
    return Error::kAddressOverflow;
  if (entry_sp < sp || (entry_sp & 7U) != 0U ||
      !span_inside(memory.stack_begin, memory.stack_end, entry_sp, sizeof(uintptr_t)))
    return Error::kOutsideStack;
  uintptr_t caller = 0U;
  raw_sys::raw_copy_bytes(&caller, reinterpret_cast<const void*>(entry_sp), sizeof(caller));
  if (caller == 0U || !inside_ranges(memory.caller_ranges, memory.caller_range_count, caller, 1U))
    return Error::kCallerUnavailable;
  uintptr_t caller_rbp = rbp;
  if (row.state.rules[kRbp].kind == bt::DwarfState::RuleKind::kOffset) {
    uintptr_t saved_rbp = 0U;
    if (!add_signed(cfa, row.state.rules[kRbp].value, &saved_rbp)) return Error::kAddressOverflow;
    if (!span_inside(memory.stack_begin, memory.stack_end, saved_rbp, sizeof(uintptr_t)))
      return Error::kOutsideStack;
    raw_sys::raw_copy_bytes(&caller_rbp, reinterpret_cast<const void*>(saved_rbp),
                            sizeof(caller_rbp));
  }
  Activation result;
  result.peer = peer;
  result.source_lease_identity = source;
  result.caller_lease_identity = memory.caller_lease_identity;
  result.cfa = cfa;
  result.entry_sp = entry_sp;
  result.caller_rip = caller;
  result.caller_rbp = caller_rbp;
  *output = result;
  return Error::kNone;
}

}  // namespace yukiihook::x64_activation

#pragma GCC visibility pop

#endif
