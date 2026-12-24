// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Rouyashiki <https://rouyashiki.org>

#ifndef YUKIIHOOK_SRC_INTERNAL_UNWIND_PROVIDER_HPP_
#define YUKIIHOOK_SRC_INTERNAL_UNWIND_PROVIDER_HPP_

#if defined(__linux__) && (defined(__x86_64__) || defined(__i386__))
#include <unwind.h>

#include <cstdint>

#pragma GCC visibility push(hidden)

namespace yukiihook::detail {

struct UnwindProviderApi {
  _Unwind_Ptr (*get_ip)(_Unwind_Context*);
  void (*set_gr)(_Unwind_Context*, int, _Unwind_Word);
  void (*set_ip)(_Unwind_Context*, _Unwind_Ptr);
  void (*resume)(_Unwind_Exception*);
};

enum class UnwindProviderError : uint8_t {
  kNone,
  kBusy,
  kInvalidApi,
  kModuleUnavailable,
  kConflictingProvider,
  kCapacity,
  kInvalidImage,
  kLoaderFailure,
  kOutOfMemory,
};

[[nodiscard]] int32_t unwind_preflight_error(UnwindProviderError error) noexcept;

// Management path only, before publishing an entry. Uses the loader to discover
// complete public API groups and permanently retains external provider modules.
// The SDK image's own unwinder shares its lifetime and never self-pins the SDK.
// Repeated calls can discover newly loaded providers. A competing initializer
// causes a transient failure; this operation never waits for another writer.
// The fixed table retains at most 32 modules, with at most 8 executable PT_LOAD
// ranges each. Exhaustion rejects preflight; it never evicts a live descriptor.
[[nodiscard]] bool prepare_unwind_providers(UnwindProviderError* error = nullptr) noexcept;
// Loader-free readiness for paths that can hold engine/slot/chain locks. It is
// valid in a forked child when preparation was fully published in its parent.
[[nodiscard]] bool unwind_providers_ready() noexcept;
[[nodiscard]] bool prepare_unwind_providers_if_needed(
    UnwindProviderError* error = nullptr) noexcept;

// Integration for a known hidden provider, also used by the versioned public C
// registration API. All four functions
// must belong to one loaded module and be the matching API for that instance.
// Registration permanently pins external modules. Conflicting groups in one
// module are rejected; the SDK's own image does not acquire a self reference.
[[nodiscard]] bool register_unwind_provider(const UnwindProviderApi& api,
                                            UnwindProviderError* error = nullptr) noexcept;

// The real personality return PC identifies the module that called it. This
// lookup only reads immutable, already published descriptors: no loader calls,
// allocation, lock or wait. A null result forbids every opaque Context API.
// Direct personality calls and unrecognized callback trampolines are rejected.
// One provider implementation per recognized module is required; return PCs do
// not identify multiple incompatible hidden implementations in the same image.
// Descriptors live for the SDK lifetime; external module pins are permanent.
[[nodiscard]] const UnwindProviderApi* find_unwind_provider(uintptr_t origin_pc) noexcept;

}  // namespace yukiihook::detail

#pragma GCC visibility pop
#endif

#endif  // YUKIIHOOK_SRC_INTERNAL_UNWIND_PROVIDER_HPP_
