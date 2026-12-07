// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Rouyashiki <https://rouyashiki.org>

#ifndef YUKIIHOOK_SRC_INTERNAL_SYNC_HPP_
#define YUKIIHOOK_SRC_INTERNAL_SYNC_HPP_

#include <sys/types.h>

#include <atomic>
#include <cstddef>
#include <cstdint>

#include "internal/config.hpp"
#include "internal/lifecycle.hpp"

#pragma GCC visibility push(hidden)

namespace yukiihook {

namespace sync_detail {

enum class Backend : uint8_t { Native, Tango, Unknown };

}  // namespace sync_detail

struct InstructionSyncPlan {
  sync_detail::Backend backend = sync_detail::Backend::Unknown;
  uintptr_t address = 0;
  size_t size = 0;
  uintptr_t page_begin = 0;
  uintptr_t page_size = 0;
  int protection = 0;
  bool allow_multithread = false;
  bool valid = false;
};

[[nodiscard]] bool instruction_sync_still_supported(const InstructionSyncPlan& plan);

[[nodiscard]] bool prepare_instruction_sync(uintptr_t address, size_t size,
                                            InstructionSyncPlan* plan,
                                            bool allow_tango_multithread = false,
                                            bool* concurrent_rejected_out = nullptr);

[[nodiscard]] SyncResult synchronize_instruction_view(const InstructionSyncPlan& plan,
                                                      SyncOperation operation,
                                                      bool already_quiesced = false);

[[nodiscard]] SyncResult synchronize_instruction_view(uintptr_t address, size_t size,
                                                      SyncOperation operation);

}  // namespace yukiihook

#pragma GCC visibility pop

#endif  // YUKIIHOOK_SRC_INTERNAL_SYNC_HPP_
