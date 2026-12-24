// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Rouyashiki <https://rouyashiki.org>

#ifndef YUKIIHOOK_HPP_
#define YUKIIHOOK_HPP_

#if __cplusplus < 201703L
#error "YukiIhook requires C++17"
#endif

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <memory>
#include <new>
#include <type_traits>
#include <utility>

#if defined(__linux__) || defined(__ANDROID__)
#include <sched.h>
#endif

#include "yukiihook.h"

#if defined(__linux__) && (YUKIIHOOK_ARCH_X64 || YUKIIHOOK_ARCH_X86)
#include <unwind.h>
#endif

#if defined(__GNUC__) || defined(__clang__)
#pragma GCC visibility push(hidden)
#endif

namespace yukiihook {

enum class Error : int32_t {
  kSuccess = YUKIIHOOK_C_SUCCESS,
  kInvalidArgument = YUKIIHOOK_C_INVALID_ARGUMENT,
  kNullPointer = YUKIIHOOK_C_NULL_POINTER,
  kUnsupportedArchitecture = YUKIIHOOK_C_UNSUPPORTED_ARCHITECTURE,
  kUnsupportedInstruction = YUKIIHOOK_C_UNSUPPORTED_INSTRUCTION,
  kOverlappingLiteral = YUKIIHOOK_C_OVERLAPPING_LITERAL,
  kUnreachableBranch = YUKIIHOOK_C_UNREACHABLE_BRANCH,
  kInsufficientCapacity = YUKIIHOOK_C_INSUFFICIENT_CAPACITY,
  kNoTrampolineMapping = YUKIIHOOK_C_NO_TRAMPOLINE_MAPPING,
  kTrampolineProtection = YUKIIHOOK_C_TRAMPOLINE_PROTECTION,
  kPatchRejected = YUKIIHOOK_C_PATCH_REJECTED,
  kSymbolTooShort = YUKIIHOOK_C_SYMBOL_TOO_SHORT,
  kInteriorBranchTarget = YUKIIHOOK_C_INTERIOR_BRANCH_TARGET,
  kConcurrentUnsafe = YUKIIHOOK_C_CONCURRENT_UNSAFE,
  kOverlappingTarget = YUKIIHOOK_C_OVERLAPPING_TARGET,
  kAlreadyHooked = YUKIIHOOK_C_ALREADY_HOOKED,
  kNotFound = YUKIIHOOK_C_NOT_FOUND,
  kIndeterminate = YUKIIHOOK_C_INDETERMINATE,
  kOutOfMemory = YUKIIHOOK_C_OUT_OF_MEMORY,
  kPermissionDenied = YUKIIHOOK_C_PERMISSION_DENIED,
  kGcsIncompatible = YUKIIHOOK_C_GCS_INCOMPATIBLE,
  kFeatureDisabled = YUKIIHOOK_C_FEATURE_DISABLED,
  kForkInProgress = YUKIIHOOK_C_FORK_IN_PROGRESS,
  kForkChildUnavailable = YUKIIHOOK_C_FORK_CHILD_UNAVAILABLE,
  kUnsupportedPlatform = YUKIIHOOK_C_UNSUPPORTED_PLATFORM,
};

enum class PatchResult : uint8_t {
  kRejected = YUKIIHOOK_C_PATCH_RESULT_REJECTED,
  kApplied = YUKIIHOOK_C_PATCH_RESULT_APPLIED,
  kIndeterminate = YUKIIHOOK_C_PATCH_RESULT_INDETERMINATE,
};

enum class BackendKind : uint32_t {
  kUserspace = YUKIIHOOK_C_BACKEND_USERSPACE,
  kKernel = YUKIIHOOK_C_BACKEND_KERNEL,
  kCustom = YUKIIHOOK_C_BACKEND_CUSTOM,
  kAuto = YUKIIHOOK_C_BACKEND_AUTO,
};

enum class UnhookMode : uint32_t {
  kRestoreBytes = YUKIIHOOK_C_UNHOOK_RESTORE_BYTES,
  kDiscardCowPages = YUKIIHOOK_C_UNHOOK_DISCARD_COW_PAGES,
  kBypassOnForeignOverwrite = YUKIIHOOK_C_UNHOOK_BYPASS_ON_FOREIGN_OVERWRITE,
  kWaitCallbacks = YUKIIHOOK_C_UNHOOK_WAIT_CALLBACKS,
};

[[nodiscard]] constexpr UnhookMode operator|(UnhookMode lhs, UnhookMode rhs) noexcept {
  return static_cast<UnhookMode>(static_cast<uint32_t>(lhs) | static_cast<uint32_t>(rhs));
}

[[nodiscard]] constexpr UnhookMode operator&(UnhookMode lhs, UnhookMode rhs) noexcept {
  return static_cast<UnhookMode>(static_cast<uint32_t>(lhs) & static_cast<uint32_t>(rhs));
}

[[nodiscard]] constexpr UnhookMode operator~(UnhookMode v) noexcept {
  return static_cast<UnhookMode>(~static_cast<uint32_t>(v));
}

constexpr UnhookMode& operator|=(UnhookMode& lhs, UnhookMode rhs) noexcept {
  lhs = lhs | rhs;
  return lhs;
}

constexpr UnhookMode& operator&=(UnhookMode& lhs, UnhookMode rhs) noexcept {
  lhs = lhs & rhs;
  return lhs;
}

enum class HookPhase : uint32_t {
  kPrepared = YUKIIHOOK_C_PHASE_PREPARED,
  kPublishedPendingSync = YUKIIHOOK_C_PHASE_PUBLISHED_PENDING_SYNC,
  kInstalled = YUKIIHOOK_C_PHASE_INSTALLED,
  kRestoredPendingSync = YUKIIHOOK_C_PHASE_RESTORED_PENDING_SYNC,
  kRestoredPendingReclaim = YUKIIHOOK_C_PHASE_RESTORED_PENDING_RECLAIM,
  kReleased = YUKIIHOOK_C_PHASE_RELEASED,
  kIndeterminate = YUKIIHOOK_C_PHASE_INDETERMINATE,
};

enum class Feature : uint32_t {
  kUserspaceBackend = YUKIIHOOK_C_FEATURE_USERSPACE_BACKEND,
  kKernelBackendInterface = YUKIIHOOK_C_FEATURE_KERNEL_BACKEND_INTERFACE,
  kHookChain = YUKIIHOOK_C_FEATURE_HOOK_CHAIN,
  kThunkFollowing = YUKIIHOOK_C_FEATURE_THUNK_FOLLOWING,
  kCowPageDiscard = YUKIIHOOK_C_FEATURE_COW_PAGE_DISCARD,
  kArm64Engine = YUKIIHOOK_C_FEATURE_ARM64_ENGINE,
  kArm32Engine = YUKIIHOOK_C_FEATURE_ARM32_ENGINE,
  kEhFrameBounds = YUKIIHOOK_C_FEATURE_EH_FRAME_BOUNDS,
  kDiagnostics = YUKIIHOOK_C_FEATURE_DIAGNOSTICS,
  kReclaimPolicy = YUKIIHOOK_C_FEATURE_RECLAIM_POLICY,
  kBackendCapabilities = YUKIIHOOK_C_FEATURE_BACKEND_CAPABILITIES,
  kSafeReclaimProxy = YUKIIHOOK_C_FEATURE_SAFE_RECLAIM_PROXY,
  kGcsDetection = YUKIIHOOK_C_FEATURE_GCS_DETECTION,
  kChainSafeReclaim = YUKIIHOOK_C_FEATURE_CHAIN_SAFE_RECLAIM,
  kInstrument = YUKIIHOOK_C_FEATURE_INSTRUMENT,
  kSymbolHook = YUKIIHOOK_C_FEATURE_SYMBOL_HOOK,
  kSelfContainedRuntime = YUKIIHOOK_C_FEATURE_SELF_CONTAINED_RUNTIME,
  kSignalGuard = YUKIIHOOK_C_FEATURE_SIGNAL_GUARD,
  kGnuDebugdata = YUKIIHOOK_C_FEATURE_GNU_DEBUGDATA,
  kApkDirectElf = YUKIIHOOK_C_FEATURE_APK_DIRECT_ELF,
  kIfuncResolution = YUKIIHOOK_C_FEATURE_IFUNC_RESOLUTION,
  kImageProvider = YUKIIHOOK_C_FEATURE_IMAGE_PROVIDER,
  kOwnedMappings = YUKIIHOOK_C_FEATURE_OWNED_MAPPINGS,
  kInvocationListener = YUKIIHOOK_C_FEATURE_INVOCATION_LISTENER,
  kClosureHook = YUKIIHOOK_C_FEATURE_CLOSURE_HOOK,
  kTransactions = YUKIIHOOK_C_FEATURE_TRANSACTIONS,
  kFlightRecorder = YUKIIHOOK_C_FEATURE_FLIGHT_RECORDER,
  kSymbolResolver = YUKIIHOOK_C_FEATURE_SYMBOL_RESOLVER,
  kPoolPolicy = YUKIIHOOK_C_FEATURE_POOL_POLICY,
  kTrapHook = YUKIIHOOK_C_FEATURE_TRAP_HOOK,
  kWholeFuncReloc = YUKIIHOOK_C_FEATURE_WHOLE_FUNC_RELOC,
  kXomSupport = YUKIIHOOK_C_FEATURE_XOM_SUPPORT,
  kPacCanonicalize = YUKIIHOOK_C_FEATURE_PAC_CANONICALIZE,
  kSlotInterceptor = YUKIIHOOK_C_FEATURE_SLOT_INTERCEPTOR,
  kPatternScan = YUKIIHOOK_C_FEATURE_PATTERN_SCAN,
  kSymbolExtended = YUKIIHOOK_C_FEATURE_SYMBOL_EXTENDED,
  kSystemPreUnmap = YUKIIHOOK_C_FEATURE_SYSTEM_PRE_UNMAP,
  kSymbolIntrospection = YUKIIHOOK_C_FEATURE_SYMBOL_INTROSPECTION,
  kNonLeafWholeFunc = YUKIIHOOK_C_FEATURE_NONLEAF_WHOLE_FUNC,
  kBacktracer = YUKIIHOOK_C_FEATURE_BACKTRACER,
  kElfSymtabCache = YUKIIHOOK_C_FEATURE_ELF_SYMTAB_CACHE,
  kCloneSuffixResolve = YUKIIHOOK_C_FEATURE_CLONE_SUFFIX_RESOLVE,
  kCallerLrThunkTranslation = YUKIIHOOK_C_FEATURE_CALLER_LR_THUNK_TRANSLATION,
  kSvePreservation = YUKIIHOOK_C_FEATURE_SVE_PRESERVATION,
  kCrossDsoElfGaps = YUKIIHOOK_C_FEATURE_CROSS_DSO_ELF_GAPS,
  kDeadInitCaves = YUKIIHOOK_C_FEATURE_DEAD_INIT_CAVES,
  kQuiescePcMigration = YUKIIHOOK_C_FEATURE_QUIESCE_PC_MIGRATION,
  kGcsFullSupport = YUKIIHOOK_C_FEATURE_GCS_FULL_SUPPORT,
  kPauthLr = YUKIIHOOK_C_FEATURE_PAUTH_LR,
  kListenerShortCircuit = YUKIIHOOK_C_FEATURE_LISTENER_SHORT_CIRCUIT,
  kArm32Deflector = YUKIIHOOK_C_FEATURE_ARM32_DEFLECTOR,
  kForkSafety = YUKIIHOOK_C_FEATURE_FORK_SAFETY,
  kForeignStubCoexist = YUKIIHOOK_C_FEATURE_FOREIGN_STUB_COEXIST,
  kLinkerApiBaseline = YUKIIHOOK_C_FEATURE_LINKER_API_BASELINE,
  kIdleStorage = YUKIIHOOK_C_FEATURE_IDLE_STORAGE,
  kX64Engine = YUKIIHOOK_C_FEATURE_X64_ENGINE,
  kX86Engine = YUKIIHOOK_C_FEATURE_X86_ENGINE,
  kCetIbtSupport = YUKIIHOOK_C_FEATURE_CET_IBT_SUPPORT,
  kCetShstkSupport = YUKIIHOOK_C_FEATURE_CET_SHSTK_SUPPORT,
  kAvxPreservation = YUKIIHOOK_C_FEATURE_AVX_PRESERVATION,
};

enum class Arch : uint32_t {
  kUnknown = YUKIIHOOK_C_ARCH_UNKNOWN,
  kArm64 = YUKIIHOOK_C_ARCH_ARM64,
  kArm32 = YUKIIHOOK_C_ARCH_ARM32,
  kX64 = YUKIIHOOK_C_ARCH_X64,
  kX86 = YUKIIHOOK_C_ARCH_X86,
};

enum class SymbolHookState : uint32_t {
  kPending = YUKIIHOOK_C_SYM_STATE_PENDING,
  kInstalled = YUKIIHOOK_C_SYM_STATE_INSTALLED,
  kFailed = YUKIIHOOK_C_SYM_STATE_FAILED,
  kCancelled = YUKIIHOOK_C_SYM_STATE_CANCELLED,
};

enum class SymbolHookEvent : uint32_t {
  kInstalled = YUKIIHOOK_C_SYM_EVENT_INSTALLED,
  kInstallFailed = YUKIIHOOK_C_SYM_EVENT_INSTALL_FAILED,
  kUnloaded = YUKIIHOOK_C_SYM_EVENT_UNLOADED,
};

enum class InstallStage : uint32_t {
  kNone = YUKIIHOOK_C_STAGE_NONE,
  kValidate = YUKIIHOOK_C_STAGE_VALIDATE,
  kBounds = YUKIIHOOK_C_STAGE_BOUNDS,
  kAnalyze = YUKIIHOOK_C_STAGE_ANALYZE,
  kInteriorBranch = YUKIIHOOK_C_STAGE_INTERIOR_BRANCH,
  kAllocTrampoline = YUKIIHOOK_C_STAGE_ALLOC_TRAMPOLINE,
  kCommitTrampoline = YUKIIHOOK_C_STAGE_COMMIT_TRAMPOLINE,
  kReserveTarget = YUKIIHOOK_C_STAGE_RESERVE_TARGET,
  kPrepareSync = YUKIIHOOK_C_STAGE_PREPARE_SYNC,
  kPatchBytes = YUKIIHOOK_C_STAGE_PATCH_BYTES,
  kSyncIcache = YUKIIHOOK_C_STAGE_SYNC_ICACHE,
};

enum class SelectedPath : uint32_t {
  kNone = YUKIIHOOK_C_PATH_NONE,
  kA64Near = YUKIIHOOK_C_PATH_A64_NEAR,
  kA64NearIsland = YUKIIHOOK_C_PATH_A64_NEAR_ISLAND,
  kA64FarIsland = YUKIIHOOK_C_PATH_A64_FAR_ISLAND,
  kA64FarAbs = YUKIIHOOK_C_PATH_A64_FAR_ABS,
  kA32Near = YUKIIHOOK_C_PATH_A32_NEAR,
  kA32FarIsland = YUKIIHOOK_C_PATH_A32_FAR_ISLAND,
  kA32FarAbs = YUKIIHOOK_C_PATH_A32_FAR_ABS,
  kA64Adrp12 = YUKIIHOOK_C_PATH_A64_ADRP_12,
  kA64ElfGap = YUKIIHOOK_C_PATH_A64_ELF_GAP,
  kA32ElfGap = YUKIIHOOK_C_PATH_A32_ELF_GAP,
  kA64WholeFunc = YUKIIHOOK_C_PATH_A64_WHOLE_FUNC,
  kA32WholeFunc = YUKIIHOOK_C_PATH_A32_WHOLE_FUNC,
  kA64Trap = YUKIIHOOK_C_PATH_A64_TRAP,
  kA32Trap = YUKIIHOOK_C_PATH_A32_TRAP,
  kA32Deflector = YUKIIHOOK_C_PATH_A32_DEFLECTOR,
  kX64Near = YUKIIHOOK_C_PATH_X64_NEAR,
  kX64NearIsland = YUKIIHOOK_C_PATH_X64_NEAR_ISLAND,
  kX64ElfGap = YUKIIHOOK_C_PATH_X64_ELF_GAP,
  kX64FarAbs = YUKIIHOOK_C_PATH_X64_FAR_ABS,
  kX64WholeFunc = YUKIIHOOK_C_PATH_X64_WHOLE_FUNC,
  kX64Trap = YUKIIHOOK_C_PATH_X64_TRAP,
  kX86Near = YUKIIHOOK_C_PATH_X86_NEAR,
  kX86WholeFunc = YUKIIHOOK_C_PATH_X86_WHOLE_FUNC,
  kX86Trap = YUKIIHOOK_C_PATH_X86_TRAP,
};

enum class ReclaimMode : uint32_t {
  kGracePeriod = YUKIIHOOK_C_RECLAIM_GRACE_PERIOD,
  kManualOnly = YUKIIHOOK_C_RECLAIM_MANUAL_ONLY,
  kNever = YUKIIHOOK_C_RECLAIM_NEVER,
};

enum class PoolMappingMode : uint32_t {
  kAuto = YUKIIHOOK_C_POOL_MAP_AUTO,
  kAnonymousOnly = YUKIIHOOK_C_POOL_MAP_ANONYMOUS_ONLY,
  kMemfdStealth = YUKIIHOOK_C_POOL_MAP_MEMFD_STEALTH,
};

enum class OwnedMappingKind : uint32_t {
  kTrampolineRx = YUKIIHOOK_C_MAPPING_TRAMPOLINE_RX,
  kTrampolineRw = YUKIIHOOK_C_MAPPING_TRAMPOLINE_RW,
  kIslandRx = YUKIIHOOK_C_MAPPING_ISLAND_RX,
  kIslandRw = YUKIIHOOK_C_MAPPING_ISLAND_RW,
  kArenaRw = YUKIIHOOK_C_MAPPING_ARENA_RW,
};

enum class ImageEvent : uint32_t {
  kPreInit = YUKIIHOOK_C_IMAGE_EVENT_PRE_INIT,
  kPreUnmap = YUKIIHOOK_C_IMAGE_EVENT_PRE_UNMAP,
  kUnmapped = YUKIIHOOK_C_IMAGE_EVENT_UNMAPPED,
  kPreUnmapCheck = YUKIIHOOK_C_IMAGE_EVENT_PRE_UNMAP_CHECK,
};

enum class RecordOp : uint32_t {
  kInstall = YUKIIHOOK_C_REC_INSTALL,
  kUninstall = YUKIIHOOK_C_REC_UNINSTALL,
  kChainHook = YUKIIHOOK_C_REC_CHAIN_HOOK,
  kChainUnhook = YUKIIHOOK_C_REC_CHAIN_UNHOOK,
  kInstrument = YUKIIHOOK_C_REC_INSTRUMENT,
  kAttach = YUKIIHOOK_C_REC_ATTACH,
  kDetach = YUKIIHOOK_C_REC_DETACH,
  kSymInstall = YUKIIHOOK_C_REC_SYM_INSTALL,
  kSymUninstall = YUKIIHOOK_C_REC_SYM_UNINSTALL,
  kTransaction = YUKIIHOOK_C_REC_TRANSACTION,
};

struct BackendCapabilities {
  static constexpr uint32_t kNone = YUKIIHOOK_C_BACKEND_CAP_NONE;
  static constexpr uint32_t kCrossPage = YUKIIHOOK_C_BACKEND_CAP_CROSS_PAGE;
  static constexpr uint32_t kNoUserspaceQuiesce = YUKIIHOOK_C_BACKEND_CAP_NO_USERSPACE_QUIESCE;
  static constexpr uint32_t kKernelIcacheSync = YUKIIHOOK_C_BACKEND_CAP_KERNEL_ICACHE_SYNC;
  static constexpr uint32_t kNoCow = YUKIIHOOK_C_BACKEND_CAP_NO_COW;
};

struct PatchFlags {
  static constexpr uint32_t kSingleWordAtomic = YUKIIHOOK_C_PATCH_FLAG_SINGLE_WORD_ATOMIC;
  static constexpr uint32_t kQuiesced = YUKIIHOOK_C_PATCH_FLAG_QUIESCED;
  static constexpr uint32_t kCrossPageSplit = YUKIIHOOK_C_PATCH_FLAG_CROSS_PAGE_SPLIT;
};

struct InstallFlags {
  static constexpr uint32_t kPreferRelative = YUKIIHOOK_C_INSTALL_PREFER_RELATIVE;
  static constexpr uint32_t kFollowThunk = YUKIIHOOK_C_INSTALL_FOLLOW_THUNK;
  static constexpr uint32_t kSafeReclaimProxy = YUKIIHOOK_C_INSTALL_SAFE_RECLAIM_PROXY;
  static constexpr uint32_t kAllowElfGaps = YUKIIHOOK_C_INSTALL_ALLOW_ELF_GAPS;
  static constexpr uint32_t kNoReentrant = YUKIIHOOK_C_INSTALL_NO_REENTRANT;
  static constexpr uint32_t kInstrumentNoSimd = YUKIIHOOK_C_INSTALL_INSTRUMENT_NO_SIMD;
  static constexpr uint32_t kAllowTrap = YUKIIHOOK_C_INSTALL_ALLOW_TRAP;
  static constexpr uint32_t kForceTrap = YUKIIHOOK_C_INSTALL_FORCE_TRAP;
  static constexpr uint32_t kChainAppend = YUKIIHOOK_C_INSTALL_CHAIN_APPEND;
  static constexpr uint32_t kAllowDeadInitCaves = YUKIIHOOK_C_INSTALL_ALLOW_DEAD_INIT_CAVES;
  static constexpr uint32_t kAllowTangoMultithread = YUKIIHOOK_C_INSTALL_ALLOW_TANGO_MULTITHREAD;
  static constexpr uint32_t kPenetrateForeignStub = YUKIIHOOK_C_INSTALL_PENETRATE_FOREIGN_STUB;
};

struct SymbolHookFlags {
  static constexpr uint32_t kChain = YUKIIHOOK_C_SYM_HOOK_CHAIN;
  static constexpr uint32_t kAutoRehook = YUKIIHOOK_C_SYM_HOOK_AUTO_REHOOK;
};

struct ImageFlags {
  static constexpr uint32_t kPrivate = YUKIIHOOK_C_IMAGE_FLAG_PRIVATE;
  static constexpr uint32_t kFileBacked = YUKIIHOOK_C_IMAGE_FLAG_FILE_BACKED;
  static constexpr uint32_t kSystem = YUKIIHOOK_C_IMAGE_FLAG_SYSTEM;
  static constexpr uint32_t kClosing = YUKIIHOOK_C_IMAGE_FLAG_CLOSING;
};

struct ResolveFlags {
  static constexpr uint32_t kDynsym = YUKIIHOOK_C_RESOLVE_DYNSYM;
  static constexpr uint32_t kSymtab = YUKIIHOOK_C_RESOLVE_SYMTAB;
  static constexpr uint32_t kDebugdata = YUKIIHOOK_C_RESOLVE_DEBUGDATA;
  static constexpr uint32_t kEvalIfunc = YUKIIHOOK_C_RESOLVE_EVAL_IFUNC;
  static constexpr uint32_t kProvider = YUKIIHOOK_C_RESOLVE_PROVIDER;
  static constexpr uint32_t kDefault = YUKIIHOOK_C_RESOLVE_DEFAULT;
  static constexpr uint32_t kAllowCloneSuffix = YUKIIHOOK_C_RESOLVE_ALLOW_CLONE_SUFFIX;
  static constexpr uint32_t kNoCache = YUKIIHOOK_C_RESOLVE_NO_CACHE;
};

struct ListenerFlags {
  static constexpr uint32_t kNoSimd = YUKIIHOOK_C_LISTENER_NO_SIMD;
  static constexpr uint32_t kUnignorable = YUKIIHOOK_C_LISTENER_UNIGNORABLE;
  static constexpr uint32_t kFilterTid = YUKIIHOOK_C_LISTENER_FILTER_TID;
};

struct SlotFlags {
  static constexpr uint32_t kSafeReclaim = YUKIIHOOK_C_SLOT_SAFE_RECLAIM;
  static constexpr uint32_t kNoReentrant = YUKIIHOOK_C_SLOT_NO_REENTRANT;
  static constexpr uint32_t kThumbCallable = YUKIIHOOK_C_SLOT_THUMB_CALLABLE;
  static constexpr uint32_t kChainAppend = YUKIIHOOK_C_SLOT_CHAIN_APPEND;
};

template <typename T>
struct Result {
  T value{};
  Error error = Error::kSuccess;
  [[nodiscard]] explicit operator bool() const noexcept { return error == Error::kSuccess; }
  [[nodiscard]] bool ok() const noexcept { return error == Error::kSuccess; }
};

template <>
struct Result<void> {
  Error error = Error::kSuccess;
  [[nodiscard]] explicit operator bool() const noexcept { return error == Error::kSuccess; }
  [[nodiscard]] bool ok() const noexcept { return error == Error::kSuccess; }
};

struct PatchBackend {
  BackendKind kind = BackendKind::kUserspace;
  yukiihook_c_patch_checked_fn patch_checked = nullptr;
  yukiihook_c_discard_cow_fn discard_cow = nullptr;
  void* user_data = nullptr;
  uint32_t capabilities = BackendCapabilities::kNone;
  yukiihook_c_pause_peers_fn pause_blocked_peers = nullptr;
  yukiihook_c_resume_peers_fn resume_blocked_peers = nullptr;

  [[nodiscard]] yukiihook_c_patch_backend to_c() const noexcept {
    yukiihook_c_patch_backend out{};
    out.struct_size = sizeof(out);
    out.kind = static_cast<uint32_t>(kind);
    out.patch_checked = patch_checked;
    out.discard_cow = discard_cow;
    out.user_data = user_data;
    out.capabilities = capabilities;
    out.reserved = 0U;
    out.pause_blocked_peers = pause_blocked_peers;
    out.resume_blocked_peers = resume_blocked_peers;
    return out;
  }

  [[nodiscard]] static PatchBackend from_c(const yukiihook_c_patch_backend* native) noexcept {
    PatchBackend out;
    if (native == nullptr) return out;
    uint32_t struct_size = 0U;
    std::memcpy(&struct_size, static_cast<const void*>(native), sizeof(struct_size));
    constexpr size_t kV1Size = offsetof(yukiihook_c_patch_backend, capabilities);
    constexpr size_t kV2Size = offsetof(yukiihook_c_patch_backend, pause_blocked_peers);
    if (struct_size < kV1Size) return out;
    const size_t copy_size = struct_size >= sizeof(yukiihook_c_patch_backend)
                                 ? sizeof(yukiihook_c_patch_backend)
                                 : (struct_size >= kV2Size ? kV2Size : kV1Size);
    yukiihook_c_patch_backend copy{};
    std::memcpy(&copy, static_cast<const void*>(native), copy_size);
    out.kind = static_cast<BackendKind>(copy.kind);
    out.patch_checked = copy.patch_checked;
    out.discard_cow = copy.discard_cow;
    out.user_data = copy.user_data;
    if (copy_size >= kV2Size) {
      out.capabilities = copy.capabilities;
    }
    if (copy_size >= sizeof(yukiihook_c_patch_backend)) {
      out.pause_blocked_peers = copy.pause_blocked_peers;
      out.resume_blocked_peers = copy.resume_blocked_peers;
    }
    return out;
  }

  [[nodiscard]] static PatchBackend from_c(const yukiihook_c_patch_backend& native) noexcept {
    return from_c(std::addressof(native));
  }
};

struct InstallDiagnostics {
  Error error = Error::kSuccess;
  InstallStage stage = InstallStage::kNone;
  SelectedPath selected_path = SelectedPath::kNone;
  void* resolved_target = nullptr;
  size_t symbol_bound = 0;
  size_t patched_size = 0;
  size_t copied_size = 0;
  uint32_t failing_insn_offset = 0;
  uint32_t failing_insn_bits = 0;

  [[nodiscard]] static InstallDiagnostics from_c(
      const yukiihook_c_install_diagnostics& native) noexcept {
    InstallDiagnostics out;
    out.error = static_cast<Error>(native.error);
    out.stage = static_cast<InstallStage>(native.stage);
    out.selected_path = static_cast<SelectedPath>(native.selected_path);
    out.resolved_target = native.resolved_target;
    out.symbol_bound = native.symbol_bound;
    out.patched_size = native.patched_size;
    out.copied_size = native.copied_size;
    out.failing_insn_offset = native.failing_insn_offset;
    out.failing_insn_bits = native.failing_insn_bits;
    return out;
  }
};

struct ReclaimPolicy {
  ReclaimMode mode = ReclaimMode::kGracePeriod;
  uint64_t grace_period_ns = 0;

  [[nodiscard]] yukiihook_c_reclaim_policy to_c() const noexcept {
    yukiihook_c_reclaim_policy out{};
    out.struct_size = sizeof(out);
    out.mode = static_cast<uint32_t>(mode);
    out.grace_period_ns = grace_period_ns;
    return out;
  }

  [[nodiscard]] static ReclaimPolicy from_c(const yukiihook_c_reclaim_policy& native) noexcept {
    ReclaimPolicy out;
    out.mode = static_cast<ReclaimMode>(native.mode);
    out.grace_period_ns = native.grace_period_ns;
    return out;
  }
};

struct PoolPolicy {
  PoolMappingMode mapping_mode = PoolMappingMode::kAuto;
  bool name_vmas = true;
  char vma_name[32]{"yukiihook"};

  [[nodiscard]] yukiihook_c_pool_policy to_c() const noexcept {
    yukiihook_c_pool_policy out{};
    out.struct_size = sizeof(out);
    out.mapping_mode = static_cast<uint32_t>(mapping_mode);
    out.name_vmas = name_vmas ? 1U : 0U;
    out.reserved = 0U;
    std::memcpy(out.vma_name, vma_name, sizeof(out.vma_name));
    out.vma_name[sizeof(out.vma_name) - 1U] = '\0';
    return out;
  }

  [[nodiscard]] static PoolPolicy from_c(const yukiihook_c_pool_policy& native) noexcept {
    PoolPolicy out{};
    out.mapping_mode = static_cast<PoolMappingMode>(native.mapping_mode);
    out.name_vmas = native.name_vmas != 0U;
    std::memcpy(out.vma_name, native.vma_name, sizeof(out.vma_name));
    out.vma_name[sizeof(out.vma_name) - 1U] = '\0';
    return out;
  }
};

struct InstallOptions {
  bool prefer_relative = true;
  bool follow_thunk = false;
  bool safe_reclaim_proxy = false;
  bool allow_elf_gaps = false;
  bool no_reentrant = false;
  bool instrument_no_simd = false;
  bool allow_trap = false;
  bool force_trap = false;
  bool chain_append = false;
  bool allow_dead_init_caves = false;
  bool allow_tango_multithread = false;
  bool penetrate_foreign_stub = false;
  size_t max_patch_size = 0;
  const PatchBackend* backend_override = nullptr;
  void** pre_publish_trampoline_slot = nullptr;
  void** pre_publish_entry_slot = nullptr;
  InstallDiagnostics* diagnostics = nullptr;
};

struct HookStatus {
  HookPhase phase = HookPhase::kReleased;
  BackendKind backend_kind = BackendKind::kUserspace;
  bool active = false;
  bool restored = false;
  uint8_t patched_size = 0;
  void* target = nullptr;
  void* original = nullptr;
};

namespace detail {

inline void yield_cpu() noexcept {
#if defined(__linux__) || defined(__ANDROID__)
  (void)sched_yield();
#endif
}

template <typename Op>
[[nodiscard]] inline Error retry_transient_teardown(Op&& op) noexcept {
  Error rc = Error::kConcurrentUnsafe;
  for (unsigned attempt = 0U; attempt != 256U; ++attempt) {
    rc = op();
    if (rc != Error::kConcurrentUnsafe && rc != Error::kForkInProgress) break;
    yield_cpu();
  }
  return rc;
}

template <typename T>
using IsFnPtr = std::conjunction<std::is_pointer<T>, std::is_function<std::remove_pointer_t<T>>>;

// C++17 permits dropping an outer noexcept without changing the calling convention
// or the types of nested callbacks. Either argument can be the noexcept one.
template <typename A, typename B>
using SameFnSignatureIgnoreNoexcept =
    std::conjunction<IsFnPtr<A>, IsFnPtr<B>,
                     std::disjunction<std::is_convertible<A, B>, std::is_convertible<B, A>>>;

}  // namespace detail

template <typename Fn>
class OriginalSlot {
  static_assert(detail::IsFnPtr<Fn>::value, "OriginalSlot<Fn> requires a function pointer type");

 public:
  OriginalSlot() noexcept = default;
  OriginalSlot(const OriginalSlot&) = delete;
  OriginalSlot& operator=(const OriginalSlot&) = delete;

  [[nodiscard]] Fn load() const noexcept {
    __atomic_thread_fence(__ATOMIC_ACQUIRE);
    return reinterpret_cast<Fn>(
        reinterpret_cast<uintptr_t>(__atomic_load_n(&slot_, __ATOMIC_ACQUIRE)));
  }

  void store(Fn fn) noexcept {
    __atomic_store_n(&slot_, reinterpret_cast<void*>(reinterpret_cast<uintptr_t>(fn)),
                     __ATOMIC_RELEASE);
  }

  void clear() noexcept { __atomic_store_n(&slot_, nullptr, __ATOMIC_RELEASE); }

  [[nodiscard]] void** output_address() noexcept { return &slot_; }
  [[nodiscard]] void* const* address() const noexcept { return &slot_; }

 private:
  void* slot_ = nullptr;
};

class Hook {
 public:
  Hook() noexcept = default;
  static Hook adopt(yukiihook_c_hook* handle, void* original = nullptr) noexcept {
    Hook out;
    out.handle_ = handle;
    out.original_ = original;
    return out;
  }

  Hook(const Hook&) = delete;
  Hook& operator=(const Hook&) = delete;

  Hook(Hook&& other) noexcept : handle_(other.handle_), original_(other.original_) {
    other.handle_ = nullptr;
    other.original_ = nullptr;
  }

  Hook& operator=(Hook&& other) noexcept {
    if (this != &other) {
      reset_with_retry_();
      handle_ = other.handle_;
      original_ = other.original_;
      other.handle_ = nullptr;
      other.original_ = nullptr;
    }
    return *this;
  }

  ~Hook() { reset_with_retry_(); }

  [[nodiscard]] explicit operator bool() const noexcept { return handle_ != nullptr; }
  [[nodiscard]] bool valid() const noexcept { return handle_ != nullptr; }
  [[nodiscard]] void* original() const noexcept { return original_; }
  [[nodiscard]] yukiihook_c_hook* native_handle() const noexcept { return handle_; }

  [[nodiscard]] yukiihook_c_hook* release() noexcept {
    yukiihook_c_hook* out = handle_;
    handle_ = nullptr;
    original_ = nullptr;
    return out;
  }

  [[nodiscard]] Error uninstall(UnhookMode mode = UnhookMode::kRestoreBytes) noexcept {
    if (handle_ == nullptr) return Error::kInvalidArgument;
    const auto rc =
        static_cast<Error>(yukiihook_c_hook_uninstall(handle_, static_cast<uint32_t>(mode)));
    if (rc == Error::kSuccess) {
      handle_ = nullptr;
      original_ = nullptr;
    } else if (rc == Error::kIndeterminate) {
      yukiihook_c_hook_abandon(handle_);
      handle_ = nullptr;
      original_ = nullptr;
    }
    return rc;
  }

  void abandon() noexcept {
    if (handle_ != nullptr) {
      yukiihook_c_hook_abandon(handle_);
      handle_ = nullptr;
      original_ = nullptr;
    }
  }

  [[nodiscard]] Result<HookStatus> status() const noexcept {
    Result<HookStatus> out;
    if (handle_ == nullptr) {
      out.error = Error::kInvalidArgument;
      return out;
    }
    yukiihook_c_hook_status c_status{};
    c_status.struct_size = sizeof(c_status);
    const auto rc = static_cast<Error>(yukiihook_c_hook_status_query(handle_, &c_status));
    out.error = rc;
    if (rc == Error::kSuccess) {
      out.value.phase = static_cast<HookPhase>(c_status.phase);
      out.value.backend_kind = static_cast<BackendKind>(c_status.backend_kind);
      out.value.active = c_status.active != 0;
      out.value.restored = c_status.restored != 0;
      out.value.patched_size = c_status.patched_size;
      out.value.target = c_status.target;
      out.value.original = c_status.original;
    }
    return out;
  }

 private:
  void reset_with_retry_() noexcept {
    if (handle_ == nullptr) return;
    const Error rc = detail::retry_transient_teardown(
        [this]() noexcept { return uninstall(UnhookMode::kRestoreBytes); });
    if (rc == Error::kPatchRejected && handle_ != nullptr) {
      (void)detail::retry_transient_teardown(
          [this]() noexcept { return uninstall(UnhookMode::kBypassOnForeignOverwrite); });
    }
    if (handle_ != nullptr) {
      abandon();
    }
  }

  yukiihook_c_hook* handle_ = nullptr;
  void* original_ = nullptr;
};

[[nodiscard]] inline uint32_t abi_version() noexcept { return yukiihook_c_get_abi_version(); }

// Call from each module that links a hidden static unwinder, before installing
// hooks through which its C++ exceptions may propagate. This takes the addresses
// visible to the calling module; it does not substitute the SDK's own unwinder.
[[nodiscard]] inline Error register_unwind_provider() noexcept {
#if defined(__linux__) && (YUKIIHOOK_ARCH_X64 || YUKIIHOOK_ARCH_X86)
  const yukiihook_c_unwind_provider provider{sizeof(yukiihook_c_unwind_provider),
                                             YUKIIHOOK_C_UNWIND_PROVIDER_VERSION,
                                             &_Unwind_GetIP,
                                             &_Unwind_SetGR,
                                             &_Unwind_SetIP,
                                             &_Unwind_Resume};
  return static_cast<Error>(yukiihook_c_register_unwind_provider(&provider));
#else
  return Error::kUnsupportedArchitecture;
#endif
}

[[nodiscard]] inline bool has_feature(Feature feature) noexcept {
  return yukiihook_c_has_feature(static_cast<uint32_t>(feature)) != 0;
}

[[nodiscard]] inline const char* error_name(Error error) noexcept {
  return yukiihook_c_error_name(static_cast<int32_t>(error));
}

[[nodiscard]] inline Error set_backend(const PatchBackend& backend) noexcept {
  const yukiihook_c_patch_backend c_backend = backend.to_c();
  return static_cast<Error>(yukiihook_c_set_backend(&c_backend));
}

[[nodiscard]] inline Error reset_backend() noexcept {
  return static_cast<Error>(yukiihook_c_set_backend(nullptr));
}

[[nodiscard]] inline Result<PatchBackend> get_backend() noexcept {
  Result<PatchBackend> out;
  yukiihook_c_patch_backend native{};
  native.struct_size = sizeof(native);
  out.error = static_cast<Error>(yukiihook_c_get_backend(&native));
  if (out.ok()) out.value = PatchBackend::from_c(native);
  return out;
}

namespace detail {

template <typename T>
struct TypeIdentity {
  using type = T;
};

template <typename T>
using TypeIdentityT = typename TypeIdentity<T>::type;

inline void fill_c_options(const InstallOptions& options, yukiihook_c_install_options* c_options,
                           yukiihook_c_patch_backend* c_override,
                           yukiihook_c_install_diagnostics* c_diag) noexcept {
  yukiihook_c_install_options_init(c_options);
  c_options->flags = (options.prefer_relative ? InstallFlags::kPreferRelative : 0U) |
                     (options.follow_thunk ? InstallFlags::kFollowThunk : 0U) |
                     (options.safe_reclaim_proxy ? InstallFlags::kSafeReclaimProxy : 0U) |
                     (options.allow_elf_gaps ? InstallFlags::kAllowElfGaps : 0U) |
                     (options.no_reentrant ? InstallFlags::kNoReentrant : 0U) |
                     (options.instrument_no_simd ? InstallFlags::kInstrumentNoSimd : 0U) |
                     (options.allow_trap ? InstallFlags::kAllowTrap : 0U) |
                     (options.force_trap ? InstallFlags::kForceTrap : 0U) |
                     (options.chain_append ? InstallFlags::kChainAppend : 0U) |
                     (options.allow_dead_init_caves ? InstallFlags::kAllowDeadInitCaves : 0U) |
                     (options.allow_tango_multithread ? InstallFlags::kAllowTangoMultithread : 0U) |
                     (options.penetrate_foreign_stub ? InstallFlags::kPenetrateForeignStub : 0U);
  c_options->max_patch_size = options.max_patch_size;
  if (options.backend_override != nullptr) {
    *c_override = options.backend_override->to_c();
    c_options->backend_override = c_override;
  }
  c_options->pre_publish_trampoline_slot = options.pre_publish_trampoline_slot;
  c_options->pre_publish_entry_slot = options.pre_publish_entry_slot;
  if (options.diagnostics != nullptr && c_diag != nullptr) {
    *c_diag = {};
    c_diag->struct_size = sizeof(*c_diag);
    c_options->diagnostics = c_diag;
  }
}

}  // namespace detail

[[nodiscard]] inline Result<Hook> install(void* target, void* replacement,
                                          const InstallOptions& options = {}) noexcept {
  Result<Hook> out;
  yukiihook_c_install_options c_options{};
  yukiihook_c_patch_backend c_override{};
  yukiihook_c_install_diagnostics c_diag{};
  detail::fill_c_options(options, &c_options, &c_override, &c_diag);
  void* orig = nullptr;
  yukiihook_c_hook* handle = nullptr;
  out.error =
      static_cast<Error>(yukiihook_c_hook_install(target, replacement, &c_options, &orig, &handle));
  if (options.diagnostics != nullptr) *options.diagnostics = InstallDiagnostics::from_c(c_diag);
  if (handle != nullptr) out.value = Hook::adopt(handle, orig);
  return out;
}

template <typename TargetFn, typename ReplFn, typename SlotFn,
          std::enable_if_t<detail::SameFnSignatureIgnoreNoexcept<TargetFn, ReplFn>::value &&
                               detail::SameFnSignatureIgnoreNoexcept<TargetFn, SlotFn>::value,
                           int> = 0>
[[nodiscard]] inline Result<Hook> install(TargetFn target, ReplFn replacement,
                                          OriginalSlot<SlotFn>* original_slot,
                                          const InstallOptions& options = {}) noexcept {
  if (original_slot == nullptr) {
    if (options.diagnostics != nullptr) {
      *options.diagnostics = InstallDiagnostics{};
      options.diagnostics->error = Error::kNullPointer;
      options.diagnostics->stage = InstallStage::kValidate;
    }
    return {Hook{}, Error::kNullPointer};
  }
  InstallOptions resolved = options;
  if (resolved.pre_publish_trampoline_slot == nullptr)
    resolved.pre_publish_trampoline_slot = original_slot->output_address();
  auto res = install(reinterpret_cast<void*>(reinterpret_cast<uintptr_t>(target)),
                     reinterpret_cast<void*>(reinterpret_cast<uintptr_t>(replacement)), resolved);
  if (res.value.original() != nullptr &&
      (res.ok() || (original_slot->output_address() != resolved.pre_publish_trampoline_slot &&
                    original_slot->output_address() != resolved.pre_publish_entry_slot)))
    original_slot->store(
        reinterpret_cast<SlotFn>(reinterpret_cast<uintptr_t>(res.value.original())));
  return res;
}

[[nodiscard]] inline Result<Hook> install_closure(void* target, void* replacement,
                                                  void* user_data = nullptr,
                                                  const InstallOptions& options = {}) noexcept {
  Result<Hook> out;
  yukiihook_c_install_options c_options{};
  yukiihook_c_patch_backend c_override{};
  yukiihook_c_install_diagnostics c_diag{};
  detail::fill_c_options(options, &c_options, &c_override, &c_diag);
  void* orig = nullptr;
  yukiihook_c_hook* handle = nullptr;
  out.error = static_cast<Error>(
      yukiihook_c_hook_install_closure(target, replacement, user_data, &c_options, &orig, &handle));
  if (options.diagnostics != nullptr) *options.diagnostics = InstallDiagnostics::from_c(c_diag);
  if (handle != nullptr) out.value = Hook::adopt(handle, orig);
  return out;
}

template <typename TargetFn, typename ReplFn,
          std::enable_if_t<detail::SameFnSignatureIgnoreNoexcept<TargetFn, ReplFn>::value, int> = 0>
[[nodiscard]] inline Result<Hook> install_closure(TargetFn target, ReplFn replacement,
                                                  void* user_data = nullptr,
                                                  const InstallOptions& options = {}) noexcept {
  return install_closure(reinterpret_cast<void*>(reinterpret_cast<uintptr_t>(target)),
                         reinterpret_cast<void*>(reinterpret_cast<uintptr_t>(replacement)),
                         user_data, options);
}

[[nodiscard]] inline Result<void*> chain_hook(void* target, void* replacement,
                                              const InstallOptions& options = {}) noexcept {
  Result<void*> out;
  yukiihook_c_install_options c_options{};
  yukiihook_c_patch_backend c_override{};
  yukiihook_c_install_diagnostics c_diag{};
  detail::fill_c_options(options, &c_options, &c_override, &c_diag);
  void* orig = nullptr;
  out.error = static_cast<Error>(yukiihook_c_chain_hook(target, replacement, &c_options, &orig));
  if (options.diagnostics != nullptr) *options.diagnostics = InstallDiagnostics::from_c(c_diag);
  if (out.ok()) out.value = orig;
  return out;
}

template <typename TargetFn, typename ReplFn, typename SlotFn,
          std::enable_if_t<detail::SameFnSignatureIgnoreNoexcept<TargetFn, ReplFn>::value &&
                               detail::SameFnSignatureIgnoreNoexcept<TargetFn, SlotFn>::value,
                           int> = 0>
[[nodiscard]] inline Error chain_hook(TargetFn target, ReplFn replacement,
                                      OriginalSlot<SlotFn>* original_slot,
                                      const InstallOptions& options = {}) noexcept {
  if (original_slot == nullptr) {
    if (options.diagnostics != nullptr) {
      *options.diagnostics = InstallDiagnostics{};
      options.diagnostics->error = Error::kNullPointer;
      options.diagnostics->stage = InstallStage::kValidate;
    }
    return Error::kNullPointer;
  }
  yukiihook_c_install_options c_options{};
  yukiihook_c_patch_backend c_override{};
  yukiihook_c_install_diagnostics c_diag{};
  detail::fill_c_options(options, &c_options, &c_override, &c_diag);
  if (c_options.pre_publish_trampoline_slot == nullptr) {
    c_options.pre_publish_trampoline_slot = original_slot->output_address();
  }
  void* orig = nullptr;
  const auto rc = static_cast<Error>(yukiihook_c_chain_hook(
      reinterpret_cast<void*>(reinterpret_cast<uintptr_t>(target)),
      reinterpret_cast<void*>(reinterpret_cast<uintptr_t>(replacement)), &c_options, &orig));
  if (options.diagnostics != nullptr) *options.diagnostics = InstallDiagnostics::from_c(c_diag);
  if (rc == Error::kSuccess && orig != nullptr) {
    original_slot->store(reinterpret_cast<SlotFn>(reinterpret_cast<uintptr_t>(orig)));
  }
  return rc;
}

[[nodiscard]] inline Error chain_unhook(void* target, void* replacement = nullptr,
                                        UnhookMode mode = UnhookMode::kRestoreBytes) noexcept {
  return static_cast<Error>(
      yukiihook_c_chain_unhook(target, replacement, static_cast<uint32_t>(mode)));
}

template <typename TargetFn, typename ReplFn,
          std::enable_if_t<detail::SameFnSignatureIgnoreNoexcept<TargetFn, ReplFn>::value, int> = 0>
[[nodiscard]] inline Error chain_unhook(TargetFn target, ReplFn replacement,
                                        UnhookMode mode = UnhookMode::kRestoreBytes) noexcept {
  return chain_unhook(reinterpret_cast<void*>(reinterpret_cast<uintptr_t>(target)),
                      reinterpret_cast<void*>(reinterpret_cast<uintptr_t>(replacement)), mode);
}

template <typename TargetFn, std::enable_if_t<detail::IsFnPtr<TargetFn>::value, int> = 0>
[[nodiscard]] inline Error chain_unhook(TargetFn target, std::nullptr_t = nullptr,
                                        UnhookMode mode = UnhookMode::kRestoreBytes) noexcept {
  return chain_unhook(reinterpret_cast<void*>(reinterpret_cast<uintptr_t>(target)),
                      static_cast<void*>(nullptr), mode);
}

class ChainNode {
 public:
  ChainNode() noexcept = default;
  static ChainNode adopt(yukiihook_c_chain_node* node, void* original = nullptr) noexcept {
    ChainNode out;
    out.node_ = node;
    out.original_ = original;
    return out;
  }

  ChainNode(const ChainNode&) = delete;
  ChainNode& operator=(const ChainNode&) = delete;

  ChainNode(ChainNode&& other) noexcept : node_(other.node_), original_(other.original_) {
    other.node_ = nullptr;
    other.original_ = nullptr;
  }

  ChainNode& operator=(ChainNode&& other) noexcept {
    if (this != &other) {
      reset_with_retry_();
      node_ = other.node_;
      original_ = other.original_;
      other.node_ = nullptr;
      other.original_ = nullptr;
    }
    return *this;
  }

  ~ChainNode() { reset_with_retry_(); }

  [[nodiscard]] explicit operator bool() const noexcept { return node_ != nullptr; }
  [[nodiscard]] bool valid() const noexcept { return node_ != nullptr; }
  [[nodiscard]] void* original() const noexcept { return original_; }
  [[nodiscard]] yukiihook_c_chain_node* native_handle() const noexcept { return node_; }

  [[nodiscard]] yukiihook_c_chain_node* release() noexcept {
    yukiihook_c_chain_node* out = node_;
    node_ = nullptr;
    original_ = nullptr;
    return out;
  }

  [[nodiscard]] Error unhook(UnhookMode mode = UnhookMode::kRestoreBytes) noexcept {
    if (node_ == nullptr) return Error::kInvalidArgument;
    const auto rc =
        static_cast<Error>(yukiihook_c_chain_unhook_node(node_, static_cast<uint32_t>(mode)));
    if (rc == Error::kSuccess || rc == Error::kIndeterminate || rc == Error::kNotFound) {
      node_ = nullptr;
      original_ = nullptr;
    }
    return rc;
  }

  [[nodiscard]] Error uninstall(UnhookMode mode = UnhookMode::kRestoreBytes) noexcept {
    return unhook(mode);
  }

  void abandon() noexcept {
    if (node_ != nullptr) {
      yukiihook_c_chain_abandon_node(node_);
      node_ = nullptr;
      original_ = nullptr;
    }
  }

 private:
  void reset_with_retry_() noexcept {
    if (node_ == nullptr) return;
    const Error rc = detail::retry_transient_teardown(
        [this]() noexcept { return unhook(UnhookMode::kRestoreBytes); });
    if (rc == Error::kPatchRejected && node_ != nullptr) {
      (void)detail::retry_transient_teardown(
          [this]() noexcept { return unhook(UnhookMode::kBypassOnForeignOverwrite); });
    }
    if (node_ != nullptr) {
      abandon();
    }
  }

  yukiihook_c_chain_node* node_ = nullptr;
  void* original_ = nullptr;
};

[[nodiscard]] inline Result<ChainNode> chain_hook_closure(
    void* target, void* replacement, void* user_data = nullptr,
    const InstallOptions& options = {}) noexcept {
  Result<ChainNode> out;
  yukiihook_c_install_options c_options{};
  yukiihook_c_patch_backend c_override{};
  yukiihook_c_install_diagnostics c_diag{};
  detail::fill_c_options(options, &c_options, &c_override, &c_diag);
  void* orig = nullptr;
  yukiihook_c_chain_node* node = nullptr;
  out.error = static_cast<Error>(
      yukiihook_c_chain_hook_closure(target, replacement, user_data, &c_options, &orig, &node));
  if (options.diagnostics != nullptr) *options.diagnostics = InstallDiagnostics::from_c(c_diag);
  if (node != nullptr) out.value = ChainNode::adopt(node, orig);
  return out;
}

template <typename TargetFn, typename ReplFn,
          std::enable_if_t<detail::SameFnSignatureIgnoreNoexcept<TargetFn, ReplFn>::value, int> = 0>
[[nodiscard]] inline Result<ChainNode> chain_hook_closure(
    TargetFn target, ReplFn replacement, void* user_data = nullptr,
    const InstallOptions& options = {}) noexcept {
  return chain_hook_closure(reinterpret_cast<void*>(reinterpret_cast<uintptr_t>(target)),
                            reinterpret_cast<void*>(reinterpret_cast<uintptr_t>(replacement)),
                            user_data, options);
}

template <typename T = void>
[[nodiscard]] inline T* current_hook_data() noexcept {
  return static_cast<T*>(yukiihook_c_get_current_hook_data());
}

template <typename Fn = void*>
[[nodiscard]] inline Fn current_original() noexcept {
  if constexpr (detail::IsFnPtr<Fn>::value) {
    return reinterpret_cast<Fn>(reinterpret_cast<uintptr_t>(yukiihook_c_get_current_original()));
  } else {
    return reinterpret_cast<Fn>(yukiihook_c_get_current_original());
  }
}

[[nodiscard]] inline void* current_caller_address() noexcept {
  return yukiihook_c_get_current_caller_address();
}

inline void drain_retired(bool force = false) noexcept { yukiihook_c_drain_retired(force ? 1 : 0); }

[[nodiscard]] inline bool is_idle() noexcept { return yukiihook_c_is_idle() != 0; }

[[nodiscard]] inline Error trim_idle_storage() noexcept {
  return static_cast<Error>(yukiihook_c_trim_idle_storage());
}

[[nodiscard]] inline Error set_reclaim_policy(const ReclaimPolicy& policy) noexcept {
  const yukiihook_c_reclaim_policy c_policy = policy.to_c();
  return static_cast<Error>(yukiihook_c_set_reclaim_policy(&c_policy));
}

[[nodiscard]] inline Error reset_reclaim_policy() noexcept {
  return static_cast<Error>(yukiihook_c_set_reclaim_policy(nullptr));
}

[[nodiscard]] inline Result<ReclaimPolicy> get_reclaim_policy() noexcept {
  Result<ReclaimPolicy> out;
  yukiihook_c_reclaim_policy native{};
  native.struct_size = sizeof(native);
  out.error = static_cast<Error>(yukiihook_c_get_reclaim_policy(&native));
  if (out.ok()) out.value = ReclaimPolicy::from_c(native);
  return out;
}

[[nodiscard]] inline Error set_pool_policy(const PoolPolicy& policy) noexcept {
  const yukiihook_c_pool_policy c_policy = policy.to_c();
  return static_cast<Error>(yukiihook_c_set_pool_policy(&c_policy));
}

[[nodiscard]] inline Error reset_pool_policy() noexcept {
  return static_cast<Error>(yukiihook_c_set_pool_policy(nullptr));
}

[[nodiscard]] inline Result<PoolPolicy> get_pool_policy() noexcept {
  Result<PoolPolicy> out;
  yukiihook_c_pool_policy native{};
  native.struct_size = sizeof(native);
  out.error = static_cast<Error>(yukiihook_c_get_pool_policy(&native));
  if (out.ok()) out.value = PoolPolicy::from_c(native);
  return out;
}

using OwnedMapping = yukiihook_c_owned_mapping;
using ImageView = yukiihook_c_image_view;
using ImageProvider = yukiihook_c_image_provider;
using SymbolInfo = yukiihook_c_symbol_info;
using InvocationContext = yukiihook_c_invocation_context;
using FlightRecord = yukiihook_c_flight_record;

[[nodiscard]] inline Error enumerate_owned_mappings(OwnedMapping* out_records, size_t capacity,
                                                    size_t* out_total) noexcept {
  return static_cast<Error>(yukiihook_c_enumerate_owned_mappings(out_records, capacity, out_total));
}

[[nodiscard]] inline Error set_image_provider(const ImageProvider* provider) noexcept {
  return static_cast<Error>(yukiihook_c_set_image_provider(provider));
}

[[nodiscard]] inline Error notify_image_event(ImageEvent event, const ImageView& view) noexcept {
  return static_cast<Error>(yukiihook_c_notify_image_event(static_cast<uint32_t>(event), &view));
}

[[nodiscard]] inline Result<SymbolInfo> resolve_symbol(
    const char* lib_name, const char* sym_name, const char* sym_version = nullptr,
    uint32_t flags = YUKIIHOOK_C_RESOLVE_DEFAULT) noexcept {
  Result<SymbolInfo> out;
  out.value.struct_size = sizeof(out.value);
  out.error = static_cast<Error>(
      yukiihook_c_resolve_symbol(lib_name, sym_name, sym_version, flags, &out.value));
  return out;
}

[[nodiscard]] inline Result<SymbolInfo> resolve_image_symbol(
    const ImageView& view, const char* sym_name, const char* sym_version = nullptr,
    uint32_t flags = YUKIIHOOK_C_RESOLVE_DYNSYM) noexcept {
  Result<SymbolInfo> out;
  out.value.struct_size = sizeof(out.value);
  out.error = static_cast<Error>(
      yukiihook_c_resolve_image_symbol(&view, sym_name, sym_version, flags, &out.value));
  return out;
}

using RegisterContext = yukiihook_c_register_context;
using InstrumentCallback = yukiihook_c_instrument_fn;
using SymbolHookCallback = yukiihook_c_symbol_hook_callback_fn;

[[nodiscard]] inline Result<Hook> instrument(void* address, InstrumentCallback callback,
                                             void* user_data = nullptr,
                                             const InstallOptions& options = {}) noexcept {
  Result<Hook> out;
  yukiihook_c_install_options c_options{};
  yukiihook_c_patch_backend c_override{};
  yukiihook_c_install_diagnostics c_diag{};
  detail::fill_c_options(options, &c_options, &c_override, &c_diag);
  yukiihook_c_hook* handle = nullptr;
  out.error = static_cast<Error>(
      yukiihook_c_instrument_install(address, callback, user_data, &c_options, &handle));
  if (options.diagnostics != nullptr) *options.diagnostics = InstallDiagnostics::from_c(c_diag);
  if (handle != nullptr) out.value = Hook::adopt(handle, nullptr);
  return out;
}

template <typename Fn, std::enable_if_t<detail::IsFnPtr<Fn>::value, int> = 0>
[[nodiscard]] inline Result<Hook> instrument(Fn address, InstrumentCallback callback,
                                             void* user_data = nullptr,
                                             const InstallOptions& options = {}) noexcept {
  return instrument(reinterpret_cast<void*>(reinterpret_cast<uintptr_t>(address)), callback,
                    user_data, options);
}

struct InvocationListener {
  yukiihook_c_on_enter_fn on_enter = nullptr;
  yukiihook_c_on_leave_fn on_leave = nullptr;
  void* user_data = nullptr;
  uint32_t flags = 0U;
  int32_t target_tid = 0;
};

class Listener {
 public:
  Listener() noexcept = default;
  static Listener adopt(yukiihook_c_listener* handle) noexcept {
    Listener out;
    out.handle_ = handle;
    return out;
  }

  Listener(const Listener&) = delete;
  Listener& operator=(const Listener&) = delete;

  Listener(Listener&& other) noexcept : handle_(other.handle_) { other.handle_ = nullptr; }

  Listener& operator=(Listener&& other) noexcept {
    if (this != &other) {
      reset_with_retry_();
      handle_ = other.handle_;
      other.handle_ = nullptr;
    }
    return *this;
  }

  ~Listener() { reset_with_retry_(); }

  [[nodiscard]] explicit operator bool() const noexcept { return handle_ != nullptr; }
  [[nodiscard]] bool valid() const noexcept { return handle_ != nullptr; }
  [[nodiscard]] yukiihook_c_listener* native_handle() const noexcept { return handle_; }

  [[nodiscard]] yukiihook_c_listener* release() noexcept {
    yukiihook_c_listener* out = handle_;
    handle_ = nullptr;
    return out;
  }

  [[nodiscard]] Error detach(UnhookMode mode = UnhookMode::kRestoreBytes) noexcept {
    if (handle_ == nullptr) return Error::kInvalidArgument;
    const auto rc = static_cast<Error>(yukiihook_c_detach(handle_, static_cast<uint32_t>(mode)));
    if (rc == Error::kSuccess || rc == Error::kIndeterminate || rc == Error::kNotFound) {
      handle_ = nullptr;
    }
    return rc;
  }

  void abandon() noexcept {
    if (handle_ != nullptr) {
      yukiihook_c_listener_abandon(handle_);
      handle_ = nullptr;
    }
  }

 private:
  void reset_with_retry_() noexcept {
    if (handle_ == nullptr) return;
    const Error rc = detail::retry_transient_teardown(
        [this]() noexcept { return detach(UnhookMode::kRestoreBytes); });
    if (rc == Error::kPatchRejected && handle_ != nullptr) {
      (void)detail::retry_transient_teardown(
          [this]() noexcept { return detach(UnhookMode::kBypassOnForeignOverwrite); });
    }
    if (handle_ != nullptr) {
      abandon();
    }
  }

  yukiihook_c_listener* handle_ = nullptr;
};

[[nodiscard]] inline Result<Listener> attach(void* target, const InvocationListener& listener,
                                             const InstallOptions& options = {}) noexcept {
  Result<Listener> out;
  yukiihook_c_install_options c_options{};
  yukiihook_c_patch_backend c_override{};
  yukiihook_c_install_diagnostics c_diag{};
  detail::fill_c_options(options, &c_options, &c_override, &c_diag);

  yukiihook_c_invocation_listener c_listener{};
  c_listener.struct_size = sizeof(c_listener);
  c_listener.flags = listener.flags;
  c_listener.on_enter = listener.on_enter;
  c_listener.on_leave = listener.on_leave;
  c_listener.user_data = listener.user_data;
  c_listener.target_tid = listener.target_tid;
  c_listener.reserved = 0U;

  yukiihook_c_listener* handle = nullptr;
  out.error = static_cast<Error>(yukiihook_c_attach(target, &c_listener, &c_options, &handle));
  if (options.diagnostics != nullptr) *options.diagnostics = InstallDiagnostics::from_c(c_diag);
  if (handle != nullptr) out.value = Listener::adopt(handle);
  return out;
}

template <typename Fn, std::enable_if_t<detail::IsFnPtr<Fn>::value, int> = 0>
[[nodiscard]] inline Result<Listener> attach(Fn target, const InvocationListener& listener,
                                             const InstallOptions& options = {}) noexcept {
  return attach(reinterpret_cast<void*>(reinterpret_cast<uintptr_t>(target)), listener, options);
}

inline Error skip_original(InvocationContext* ctx) noexcept {
  return static_cast<Error>(yukiihook_c_invocation_skip_original(ctx));
}

[[nodiscard]] inline bool is_original_skipped(const InvocationContext* ctx) noexcept {
  return yukiihook_c_invocation_is_original_skipped(ctx) != 0;
}

inline Error return_early(InvocationContext* ctx) noexcept {
  return static_cast<Error>(yukiihook_c_invocation_skip_original(ctx));
}

template <typename T, std::enable_if_t<std::is_integral_v<T> || std::is_enum_v<T> ||
                                           std::is_pointer_v<T> || std::is_null_pointer_v<T>,
                                       int> = 0>
inline Error return_early(InvocationContext* ctx, T value) noexcept {
  uint64_t raw = 0ULL;
  if constexpr (std::is_null_pointer_v<T>) {
    raw = 0ULL;
  } else if constexpr (std::is_pointer_v<T>) {
    raw = static_cast<uint64_t>(reinterpret_cast<uintptr_t>(value));
  } else if constexpr (std::is_enum_v<T>) {
    using U = std::underlying_type_t<T>;
    if constexpr (std::is_signed_v<U>) {
      raw = static_cast<uint64_t>(static_cast<int64_t>(static_cast<U>(value)));
    } else {
      raw = static_cast<uint64_t>(static_cast<U>(value));
    }
  } else if constexpr (std::is_same_v<std::remove_cv_t<T>, bool>) {
    raw = value ? 1ULL : 0ULL;
  } else if constexpr (std::is_signed_v<T>) {
    raw = static_cast<uint64_t>(static_cast<int64_t>(value));
  } else {
    raw = static_cast<uint64_t>(value);
  }
  return static_cast<Error>(yukiihook_c_invocation_return_u64(ctx, raw));
}

inline Error return_early(InvocationContext* ctx, float value) noexcept {
  return static_cast<Error>(yukiihook_c_invocation_return_f32(ctx, value));
}

inline Error return_early(InvocationContext* ctx, double value) noexcept {
  return static_cast<Error>(yukiihook_c_invocation_return_f64(ctx, value));
}

inline void ignore_current_thread() noexcept { yukiihook_c_ignore_current_thread(); }

inline void unignore_current_thread() noexcept { yukiihook_c_unignore_current_thread(); }

[[nodiscard]] inline bool is_current_thread_ignored() noexcept {
  return yukiihook_c_is_current_thread_ignored() != 0;
}

class ThreadIgnoreGuard {
 public:
  ThreadIgnoreGuard() noexcept { yukiihook_c_ignore_current_thread(); }
  ThreadIgnoreGuard(const ThreadIgnoreGuard&) = delete;
  ThreadIgnoreGuard& operator=(const ThreadIgnoreGuard&) = delete;
  ~ThreadIgnoreGuard() { yukiihook_c_unignore_current_thread(); }
};

class Transaction {
 public:
  Transaction() noexcept : active_(yukiihook_c_begin_transaction() == YUKIIHOOK_C_SUCCESS) {}
  Transaction(const Transaction&) = delete;
  Transaction& operator=(const Transaction&) = delete;
  ~Transaction() {
    if (active_) {
      (void)detail::retry_transient_teardown([this]() noexcept { return abort(); });
    }
  }

  [[nodiscard]] bool active() const noexcept { return active_; }

  [[nodiscard]] Error commit() noexcept {
    if (!active_) return Error::kInvalidArgument;
    const auto rc = static_cast<Error>(yukiihook_c_end_transaction());
    if (rc != Error::kForkInProgress && rc != Error::kOutOfMemory &&
        rc != Error::kForkChildUnavailable) {
      active_ = false;
    }
    return rc;
  }

  [[nodiscard]] Error abort() noexcept {
    if (!active_) return Error::kInvalidArgument;
    const auto rc = static_cast<Error>(yukiihook_c_abort_transaction());
    if (rc != Error::kForkInProgress && rc != Error::kOutOfMemory &&
        rc != Error::kForkChildUnavailable) {
      active_ = false;
    }
    return rc;
  }

 private:
  bool active_ = false;
};

[[nodiscard]] inline Error set_record_capacity(size_t capacity) noexcept {
  return static_cast<Error>(yukiihook_c_set_record_capacity(capacity));
}

inline void clear_records() noexcept { yukiihook_c_clear_records(); }

[[nodiscard]] inline Error get_records(FlightRecord* out_records, size_t capacity,
                                       size_t* out_written) noexcept {
  return static_cast<Error>(yukiihook_c_get_records(out_records, capacity, out_written));
}

[[nodiscard]] inline Error dump_records_fd(int fd) noexcept {
  return static_cast<Error>(yukiihook_c_dump_records_fd(fd));
}

struct SymbolHookOptions {
  bool use_chain = false;
  bool auto_rehook = true;
  InstallOptions install_options{};
  SymbolHookCallback callback = nullptr;
  void* user_data = nullptr;
  const char* sym_version = nullptr;
  uint32_t resolve_flags = 0U;
};

struct SymbolHookStatus {
  SymbolHookState state = SymbolHookState::kPending;
  Error last_error = Error::kSuccess;
  void* resolved_addr = nullptr;
  void* original = nullptr;
};

namespace detail {

struct SymCallbackRelay {
  std::atomic<bool> armed{true};
  std::atomic<bool> released_handle{false};
  std::atomic<bool> terminal_seen{false};
  std::atomic<bool> owner_ref_held{true};
  std::atomic<uint32_t> refs{1U};
  bool auto_rehook = false;
  SymbolHookCallback callback = nullptr;
  void* user_data = nullptr;

  [[nodiscard]] static SymCallbackRelay* create(SymbolHookCallback cb, void* ud,
                                                bool auto_rehook_flag = false) noexcept {
    if (cb == nullptr) return nullptr;
    void* mem = std::calloc(1U, sizeof(SymCallbackRelay));
    if (mem == nullptr) return nullptr;
    auto* r = new (mem) SymCallbackRelay();
    r->auto_rehook = auto_rehook_flag;
    r->callback = cb;
    r->user_data = ud;
    return r;
  }

  static void release_ref(SymCallbackRelay* r) noexcept {
    if (r != nullptr && r->refs.fetch_sub(1U, std::memory_order_acq_rel) == 1U) {
      r->~SymCallbackRelay();
      std::free(r);
    }
  }

  static void disarm_and_release(SymCallbackRelay* r) noexcept {
    if (r == nullptr) return;
    r->armed.store(false, std::memory_order_release);
    if (r->owner_ref_held.exchange(false, std::memory_order_acq_rel)) {
      release_ref(r);
    }
  }

  static void disarm_and_leak(SymCallbackRelay* r) noexcept {
    if (r != nullptr) r->armed.store(false, std::memory_order_release);
  }

  static void mark_handle_released(SymCallbackRelay* r) noexcept {
    if (r == nullptr) return;
    r->refs.fetch_add(1U, std::memory_order_relaxed);
    r->released_handle.store(true, std::memory_order_seq_cst);
    if (r->terminal_seen.load(std::memory_order_seq_cst) &&
        r->owner_ref_held.exchange(false, std::memory_order_acq_rel)) {
      r->armed.store(false, std::memory_order_release);
      release_ref(r);
    }
    release_ref(r);
  }

  static void thunk(yukiihook_c_symbol_hook* handle, uint32_t event, int32_t error,
                    void* resolved_addr, void* original, void* raw) noexcept {
    auto* r = static_cast<SymCallbackRelay*>(raw);
    if (r == nullptr) return;
    r->refs.fetch_add(1U, std::memory_order_relaxed);
    if (r->armed.load(std::memory_order_acquire) && r->callback != nullptr) {
      r->callback(handle, event, error, resolved_addr, original, r->user_data);
    }
    const bool terminal_event = (event == YUKIIHOOK_C_SYM_EVENT_INSTALL_FAILED) ||
                                (event == YUKIIHOOK_C_SYM_EVENT_UNLOADED && !r->auto_rehook);
    if (terminal_event) {
      r->terminal_seen.store(true, std::memory_order_seq_cst);
      if (r->released_handle.load(std::memory_order_seq_cst) &&
          r->owner_ref_held.exchange(false, std::memory_order_acq_rel)) {
        r->armed.store(false, std::memory_order_release);
        release_ref(r);
      }
    }
    release_ref(r);
  }
};

struct ObsCallbackRelay {
  std::atomic<bool> armed{true};
  std::atomic<uint32_t> refs{1U};
  yukiihook_c_image_event_fn callback = nullptr;
  void* user_data = nullptr;

  [[nodiscard]] static ObsCallbackRelay* create(yukiihook_c_image_event_fn cb, void* ud) noexcept {
    if (cb == nullptr) return nullptr;
    void* mem = std::calloc(1U, sizeof(ObsCallbackRelay));
    if (mem == nullptr) return nullptr;
    auto* r = new (mem) ObsCallbackRelay();
    r->callback = cb;
    r->user_data = ud;
    return r;
  }

  static void release_ref(ObsCallbackRelay* r) noexcept {
    if (r != nullptr && r->refs.fetch_sub(1U, std::memory_order_acq_rel) == 1U) {
      r->~ObsCallbackRelay();
      std::free(r);
    }
  }

  static void disarm_and_release(ObsCallbackRelay* r) noexcept {
    if (r == nullptr) return;
    r->armed.store(false, std::memory_order_release);
    release_ref(r);
  }

  static void disarm_and_leak(ObsCallbackRelay* r) noexcept {
    if (r != nullptr) r->armed.store(false, std::memory_order_release);
  }

  static int32_t thunk(uint32_t event, const yukiihook_c_image_view* view, void* raw) noexcept {
    auto* r = static_cast<ObsCallbackRelay*>(raw);
    if (r == nullptr) return YUKIIHOOK_C_SUCCESS;
    r->refs.fetch_add(1U, std::memory_order_relaxed);
    int32_t rc = YUKIIHOOK_C_SUCCESS;
    if (r->armed.load(std::memory_order_acquire) && r->callback != nullptr) {
      rc = r->callback(event, view, r->user_data);
    }
    release_ref(r);
    return rc;
  }
};

}  // namespace detail

class SymbolHook {
 public:
  SymbolHook() noexcept = default;
  static SymbolHook adopt(yukiihook_c_symbol_hook* handle, void* original = nullptr,
                          detail::SymCallbackRelay* relay = nullptr) noexcept {
    SymbolHook out;
    out.handle_ = handle;
    out.original_ = original;
    out.relay_ = relay;
    return out;
  }

  SymbolHook(const SymbolHook&) = delete;
  SymbolHook& operator=(const SymbolHook&) = delete;

  SymbolHook(SymbolHook&& other) noexcept
      : handle_(other.handle_), original_(other.original_), relay_(other.relay_) {
    other.handle_ = nullptr;
    other.original_ = nullptr;
    other.relay_ = nullptr;
  }

  SymbolHook& operator=(SymbolHook&& other) noexcept {
    if (this != &other) {
      reset_with_retry_();
      handle_ = other.handle_;
      original_ = other.original_;
      relay_ = other.relay_;
      other.handle_ = nullptr;
      other.original_ = nullptr;
      other.relay_ = nullptr;
    }
    return *this;
  }

  ~SymbolHook() { reset_with_retry_(); }

  [[nodiscard]] explicit operator bool() const noexcept { return handle_ != nullptr; }
  [[nodiscard]] bool valid() const noexcept { return handle_ != nullptr; }
  [[nodiscard]] void* original() const noexcept { return original_; }
  [[nodiscard]] yukiihook_c_symbol_hook* native_handle() const noexcept { return handle_; }

  // Releases ownership of the raw C handle. If a callback relay was attached,
  // it stays armed for C-managed callbacks and self-reclaims on terminal
  // non-rehook events (INSTALL_FAILED or UNLOADED without auto_rehook).
  [[nodiscard]] yukiihook_c_symbol_hook* release() noexcept {
    yukiihook_c_symbol_hook* out = handle_;
    detail::SymCallbackRelay::mark_handle_released(relay_);
    handle_ = nullptr;
    original_ = nullptr;
    relay_ = nullptr;
    return out;
  }

  [[nodiscard]] Error uninstall(UnhookMode mode = UnhookMode::kRestoreBytes) noexcept {
    if (handle_ == nullptr) return Error::kInvalidArgument;
    const auto rc =
        static_cast<Error>(yukiihook_c_symbol_hook_uninstall(handle_, static_cast<uint32_t>(mode)));
    if (rc != Error::kConcurrentUnsafe && rc != Error::kPatchRejected &&
        rc != Error::kForkInProgress && rc != Error::kInvalidArgument &&
        rc != Error::kNullPointer && rc != Error::kForkChildUnavailable &&
        rc != Error::kFeatureDisabled && rc != Error::kOutOfMemory) {
      handle_ = nullptr;
      original_ = nullptr;
      detail::SymCallbackRelay::disarm_and_release(relay_);
      relay_ = nullptr;
    }
    return rc;
  }

  void abandon() noexcept {
    if (handle_ != nullptr) {
      detail::SymCallbackRelay::disarm_and_leak(relay_);
      yukiihook_c_symbol_hook_abandon(handle_);
      handle_ = nullptr;
      original_ = nullptr;
      relay_ = nullptr;
    }
  }

  [[nodiscard]] Result<SymbolHookStatus> status() const noexcept {
    Result<SymbolHookStatus> out;
    if (handle_ == nullptr) {
      out.error = Error::kInvalidArgument;
      return out;
    }
    yukiihook_c_symbol_hook_status c_status{};
    c_status.struct_size = sizeof(c_status);
    const auto rc = static_cast<Error>(yukiihook_c_symbol_hook_status_query(handle_, &c_status));
    out.error = rc;
    if (rc == Error::kSuccess) {
      out.value.state = static_cast<SymbolHookState>(c_status.state);
      out.value.last_error = static_cast<Error>(c_status.last_error);
      out.value.resolved_addr = c_status.resolved_addr;
      out.value.original = c_status.original;
    }
    return out;
  }

 private:
  void reset_with_retry_() noexcept {
    if (handle_ == nullptr) return;
    const Error rc = detail::retry_transient_teardown(
        [this]() noexcept { return uninstall(UnhookMode::kRestoreBytes); });
    if (rc == Error::kPatchRejected && handle_ != nullptr) {
      (void)detail::retry_transient_teardown(
          [this]() noexcept { return uninstall(UnhookMode::kBypassOnForeignOverwrite); });
    }
    if (handle_ != nullptr) {
      abandon();
    }
  }

  yukiihook_c_symbol_hook* handle_ = nullptr;
  void* original_ = nullptr;
  detail::SymCallbackRelay* relay_ = nullptr;
};

[[nodiscard]] inline Result<SymbolHook> hook_symbol(
    const char* lib_name, const char* sym_name, void* replacement,
    const SymbolHookOptions& options = {}) noexcept {
  Result<SymbolHook> out;
  detail::SymCallbackRelay* relay = nullptr;
  if (options.callback != nullptr) {
    relay =
        detail::SymCallbackRelay::create(options.callback, options.user_data, options.auto_rehook);
    if (relay == nullptr) {
      out.error = Error::kOutOfMemory;
      return out;
    }
  }
  yukiihook_c_install_options c_install{};
  yukiihook_c_patch_backend c_override{};
  yukiihook_c_install_diagnostics c_diag{};
  detail::fill_c_options(options.install_options, &c_install, &c_override, &c_diag);

  yukiihook_c_symbol_hook_options c_sym{};
  yukiihook_c_symbol_hook_options_init(&c_sym);
  c_sym.flags = (options.use_chain ? SymbolHookFlags::kChain : 0U) |
                (options.auto_rehook ? SymbolHookFlags::kAutoRehook : 0U);
  c_sym.install_options = &c_install;
  c_sym.callback = relay != nullptr ? &detail::SymCallbackRelay::thunk : nullptr;
  c_sym.user_data = relay;
  c_sym.sym_version = options.sym_version;
  c_sym.resolve_flags = options.resolve_flags;

  void* orig = nullptr;
  yukiihook_c_symbol_hook* handle = nullptr;
  out.error = static_cast<Error>(
      yukiihook_c_symbol_hook_install(lib_name, sym_name, replacement, &c_sym, &orig, &handle));
  if (options.install_options.diagnostics != nullptr) {
    *options.install_options.diagnostics = InstallDiagnostics::from_c(c_diag);
  }
  if (handle != nullptr) {
    out.value = SymbolHook::adopt(handle, orig, relay);
  } else {
    detail::SymCallbackRelay::disarm_and_release(relay);
  }
  return out;
}

[[nodiscard]] inline Result<SymbolHook> hook_symbol_closure(
    const char* lib_name, const char* sym_name, void* replacement, void* hook_user_data = nullptr,
    const SymbolHookOptions& options = {}) noexcept {
  Result<SymbolHook> out;
  detail::SymCallbackRelay* relay = nullptr;
  if (options.callback != nullptr) {
    relay =
        detail::SymCallbackRelay::create(options.callback, options.user_data, options.auto_rehook);
    if (relay == nullptr) {
      out.error = Error::kOutOfMemory;
      return out;
    }
  }
  yukiihook_c_install_options c_install{};
  yukiihook_c_patch_backend c_override{};
  yukiihook_c_install_diagnostics c_diag{};
  detail::fill_c_options(options.install_options, &c_install, &c_override, &c_diag);

  yukiihook_c_symbol_hook_options c_sym{};
  yukiihook_c_symbol_hook_options_init(&c_sym);
  c_sym.flags = (options.use_chain ? SymbolHookFlags::kChain : 0U) |
                (options.auto_rehook ? SymbolHookFlags::kAutoRehook : 0U);
  c_sym.install_options = &c_install;
  c_sym.callback = relay != nullptr ? &detail::SymCallbackRelay::thunk : nullptr;
  c_sym.user_data = relay;
  c_sym.sym_version = options.sym_version;
  c_sym.resolve_flags = options.resolve_flags;

  void* orig = nullptr;
  yukiihook_c_symbol_hook* handle = nullptr;
  out.error = static_cast<Error>(yukiihook_c_symbol_hook_install_closure(
      lib_name, sym_name, replacement, hook_user_data, &c_sym, &orig, &handle));
  if (options.install_options.diagnostics != nullptr) {
    *options.install_options.diagnostics = InstallDiagnostics::from_c(c_diag);
  }
  if (handle != nullptr) {
    out.value = SymbolHook::adopt(handle, orig, relay);
  } else {
    detail::SymCallbackRelay::disarm_and_release(relay);
  }
  return out;
}

[[nodiscard]] inline Result<SymbolHook> attach_symbol(
    const char* lib_name, const char* sym_name, const InvocationListener& listener,
    const SymbolHookOptions& options = {}) noexcept {
  Result<SymbolHook> out;
  detail::SymCallbackRelay* relay = nullptr;
  if (options.callback != nullptr) {
    relay =
        detail::SymCallbackRelay::create(options.callback, options.user_data, options.auto_rehook);
    if (relay == nullptr) {
      out.error = Error::kOutOfMemory;
      return out;
    }
  }
  yukiihook_c_install_options c_install{};
  yukiihook_c_patch_backend c_override{};
  yukiihook_c_install_diagnostics c_diag{};
  detail::fill_c_options(options.install_options, &c_install, &c_override, &c_diag);

  yukiihook_c_symbol_hook_options c_sym{};
  yukiihook_c_symbol_hook_options_init(&c_sym);
  c_sym.flags = options.auto_rehook ? SymbolHookFlags::kAutoRehook : 0U;
  c_sym.install_options = &c_install;
  c_sym.callback = relay != nullptr ? &detail::SymCallbackRelay::thunk : nullptr;
  c_sym.user_data = relay;
  c_sym.sym_version = options.sym_version;
  c_sym.resolve_flags = options.resolve_flags;

  yukiihook_c_invocation_listener c_listener{};
  c_listener.struct_size = sizeof(c_listener);
  c_listener.flags = listener.flags;
  c_listener.on_enter = listener.on_enter;
  c_listener.on_leave = listener.on_leave;
  c_listener.user_data = listener.user_data;
  c_listener.target_tid = listener.target_tid;
  c_listener.reserved = 0U;

  yukiihook_c_symbol_hook* handle = nullptr;
  out.error = static_cast<Error>(
      yukiihook_c_symbol_attach(lib_name, sym_name, &c_listener, &c_sym, &handle));
  if (options.install_options.diagnostics != nullptr) {
    *options.install_options.diagnostics = InstallDiagnostics::from_c(c_diag);
  }
  if (handle != nullptr) {
    out.value = SymbolHook::adopt(handle, nullptr, relay);
  } else {
    detail::SymCallbackRelay::disarm_and_release(relay);
  }
  return out;
}

[[nodiscard]] inline Result<SymbolHook> instrument_symbol(
    const char* lib_name, const char* sym_name, size_t offset_bytes, InstrumentCallback callback,
    void* instrument_user_data = nullptr, const SymbolHookOptions& options = {}) noexcept {
  Result<SymbolHook> out;
  detail::SymCallbackRelay* relay = nullptr;
  if (options.callback != nullptr) {
    relay =
        detail::SymCallbackRelay::create(options.callback, options.user_data, options.auto_rehook);
    if (relay == nullptr) {
      out.error = Error::kOutOfMemory;
      return out;
    }
  }
  yukiihook_c_install_options c_install{};
  yukiihook_c_patch_backend c_override{};
  yukiihook_c_install_diagnostics c_diag{};
  detail::fill_c_options(options.install_options, &c_install, &c_override, &c_diag);

  yukiihook_c_symbol_hook_options c_sym{};
  yukiihook_c_symbol_hook_options_init(&c_sym);
  c_sym.flags = options.auto_rehook ? SymbolHookFlags::kAutoRehook : 0U;
  c_sym.install_options = &c_install;
  c_sym.callback = relay != nullptr ? &detail::SymCallbackRelay::thunk : nullptr;
  c_sym.user_data = relay;
  c_sym.sym_version = options.sym_version;
  c_sym.resolve_flags = options.resolve_flags;

  yukiihook_c_symbol_hook* handle = nullptr;
  out.error = static_cast<Error>(yukiihook_c_symbol_instrument(
      lib_name, sym_name, offset_bytes, callback, instrument_user_data, &c_sym, &handle));
  if (options.install_options.diagnostics != nullptr) {
    *options.install_options.diagnostics = InstallDiagnostics::from_c(c_diag);
  }
  if (handle != nullptr) {
    out.value = SymbolHook::adopt(handle, nullptr, relay);
  } else {
    detail::SymCallbackRelay::disarm_and_release(relay);
  }
  return out;
}

template <typename Fn, std::enable_if_t<detail::IsFnPtr<Fn>::value, int> = 0>
[[nodiscard]] inline Result<SymbolHook> hook_symbol(
    const char* lib_name, const char* sym_name, Fn replacement,
    const SymbolHookOptions& options = {}) noexcept {
  return hook_symbol(lib_name, sym_name,
                     reinterpret_cast<void*>(reinterpret_cast<uintptr_t>(replacement)), options);
}

template <typename Fn, std::enable_if_t<detail::IsFnPtr<Fn>::value, int> = 0>
[[nodiscard]] inline Result<SymbolHook> hook_symbol_closure(
    const char* lib_name, const char* sym_name, Fn replacement, void* hook_user_data = nullptr,
    const SymbolHookOptions& options = {}) noexcept {
  return hook_symbol_closure(lib_name, sym_name,
                             reinterpret_cast<void*>(reinterpret_cast<uintptr_t>(replacement)),
                             hook_user_data, options);
}

template <typename ReplFn, typename SlotFn,
          std::enable_if_t<detail::SameFnSignatureIgnoreNoexcept<ReplFn, SlotFn>::value, int> = 0>
[[nodiscard]] inline Result<SymbolHook> hook_symbol(
    const char* lib_name, const char* sym_name, ReplFn replacement,
    OriginalSlot<SlotFn>* original_slot, const SymbolHookOptions& options = {}) noexcept {
  if (original_slot == nullptr) {
    if (options.install_options.diagnostics != nullptr) {
      *options.install_options.diagnostics = InstallDiagnostics{};
      options.install_options.diagnostics->error = Error::kNullPointer;
      options.install_options.diagnostics->stage = InstallStage::kValidate;
    }
    return {SymbolHook{}, Error::kNullPointer};
  }
  SymbolHookOptions resolved = options;
  if (resolved.install_options.pre_publish_trampoline_slot == nullptr) {
    resolved.install_options.pre_publish_trampoline_slot = original_slot->output_address();
  }
  auto res =
      hook_symbol(lib_name, sym_name,
                  reinterpret_cast<void*>(reinterpret_cast<uintptr_t>(replacement)), resolved);
  if (res.value.original() != nullptr) {
    original_slot->store(
        reinterpret_cast<SlotFn>(reinterpret_cast<uintptr_t>(res.value.original())));
  }
  return res;
}

inline void linker_monitor_shutdown() noexcept { yukiihook_c_linker_monitor_shutdown(); }

inline void set_trap_fallback(bool enabled) noexcept {
  yukiihook_c_set_trap_fallback(enabled ? 1 : 0);
}

[[nodiscard]] inline bool get_trap_fallback() noexcept {
  return yukiihook_c_get_trap_fallback() != 0;
}

template <typename Ptr = void*>
[[nodiscard]] inline Ptr strip_pac(Ptr ptr) noexcept {
  void* const stripped =
      yukiihook_c_strip_pac(reinterpret_cast<void*>(reinterpret_cast<uintptr_t>(ptr)));
  if constexpr (detail::IsFnPtr<Ptr>::value) {
    return reinterpret_cast<Ptr>(reinterpret_cast<uintptr_t>(stripped));
  } else {
    return reinterpret_cast<Ptr>(stripped);
  }
}

template <typename Fn = void*>
[[nodiscard]] inline Fn load_original_slot(void* const* storage) noexcept {
  if constexpr (detail::IsFnPtr<Fn>::value) {
    return reinterpret_cast<Fn>(
        reinterpret_cast<uintptr_t>(yukiihook_c_load_original_slot(storage)));
  } else {
    return reinterpret_cast<Fn>(yukiihook_c_load_original_slot(storage));
  }
}

class ImageObserver {
 public:
  ImageObserver() noexcept = default;
  static ImageObserver adopt(yukiihook_c_image_observer* handle,
                             detail::ObsCallbackRelay* relay = nullptr) noexcept {
    ImageObserver out;
    out.handle_ = handle;
    out.relay_ = relay;
    return out;
  }

  ImageObserver(const ImageObserver&) = delete;
  ImageObserver& operator=(const ImageObserver&) = delete;

  ImageObserver(ImageObserver&& other) noexcept : handle_(other.handle_), relay_(other.relay_) {
    other.handle_ = nullptr;
    other.relay_ = nullptr;
  }

  ImageObserver& operator=(ImageObserver&& other) noexcept {
    if (this != &other) {
      reset_with_retry_();
      handle_ = other.handle_;
      relay_ = other.relay_;
      other.handle_ = nullptr;
      other.relay_ = nullptr;
    }
    return *this;
  }

  ~ImageObserver() { reset_with_retry_(); }

  [[nodiscard]] explicit operator bool() const noexcept { return handle_ != nullptr; }
  [[nodiscard]] bool valid() const noexcept { return handle_ != nullptr; }
  [[nodiscard]] yukiihook_c_image_observer* native_handle() const noexcept { return handle_; }

  // Releases ownership of the raw C handle. Any attached callback relay
  // intentionally remains allocated so C-managed callbacks stay valid; use the
  // C API directly if you need zero-allocation raw handle ownership.
  [[nodiscard]] yukiihook_c_image_observer* release() noexcept {
    yukiihook_c_image_observer* out = handle_;
    handle_ = nullptr;
    relay_ = nullptr;
    return out;
  }

  [[nodiscard]] Error unregister() noexcept {
    if (handle_ == nullptr) return Error::kInvalidArgument;
    const auto rc = static_cast<Error>(yukiihook_c_unregister_image_observer(handle_));
    if (rc == Error::kSuccess || rc == Error::kNotFound) {
      handle_ = nullptr;
      detail::ObsCallbackRelay::disarm_and_release(relay_);
      relay_ = nullptr;
    }
    return rc;
  }

 private:
  void reset_with_retry_() noexcept {
    if (handle_ == nullptr) return;
    (void)detail::retry_transient_teardown([this]() noexcept { return unregister(); });
    if (handle_ != nullptr) {
      detail::ObsCallbackRelay::disarm_and_leak(relay_);
      relay_ = nullptr;
      handle_ = nullptr;
    }
  }

  yukiihook_c_image_observer* handle_ = nullptr;
  detail::ObsCallbackRelay* relay_ = nullptr;
};

[[nodiscard]] inline Result<ImageObserver> register_image_observer(
    yukiihook_c_image_event_fn callback, void* user_data = nullptr) noexcept {
  Result<ImageObserver> out;
  yukiihook_c_image_observer* handle = nullptr;
  if (callback == nullptr) {
    out.error =
        static_cast<Error>(yukiihook_c_register_image_observer(nullptr, user_data, &handle));
    return out;
  }
  detail::ObsCallbackRelay* relay = detail::ObsCallbackRelay::create(callback, user_data);
  if (relay == nullptr) {
    out.error = Error::kOutOfMemory;
    return out;
  }
  out.error = static_cast<Error>(
      yukiihook_c_register_image_observer(&detail::ObsCallbackRelay::thunk, relay, &handle));
  if (handle != nullptr) {
    out.value = ImageObserver::adopt(handle, relay);
  } else {
    detail::ObsCallbackRelay::disarm_and_release(relay);
  }
  return out;
}

class SlotInterceptor {
 public:
  SlotInterceptor() noexcept = default;
  static SlotInterceptor adopt(yukiihook_c_slot_interceptor* handle, void* stub_entry,
                               void** original_slot) noexcept {
    SlotInterceptor out;
    out.handle_ = handle;
    out.stub_entry_ = stub_entry;
    out.original_slot_ = original_slot;
    return out;
  }

  SlotInterceptor(const SlotInterceptor&) = delete;
  SlotInterceptor& operator=(const SlotInterceptor&) = delete;

  SlotInterceptor(SlotInterceptor&& other) noexcept
      : handle_(other.handle_),
        stub_entry_(other.stub_entry_),
        original_slot_(other.original_slot_) {
    other.handle_ = nullptr;
    other.stub_entry_ = nullptr;
    other.original_slot_ = nullptr;
  }

  SlotInterceptor& operator=(SlotInterceptor&& other) noexcept {
    if (this != &other) {
      reset_with_retry_();
      handle_ = other.handle_;
      stub_entry_ = other.stub_entry_;
      original_slot_ = other.original_slot_;
      other.handle_ = nullptr;
      other.stub_entry_ = nullptr;
      other.original_slot_ = nullptr;
    }
    return *this;
  }

  ~SlotInterceptor() { reset_with_retry_(); }

  [[nodiscard]] explicit operator bool() const noexcept { return handle_ != nullptr; }
  [[nodiscard]] bool valid() const noexcept { return handle_ != nullptr; }
  [[nodiscard]] void* stub_entry() const noexcept { return stub_entry_; }
  [[nodiscard]] void** original_slot() const noexcept { return original_slot_; }
  [[nodiscard]] yukiihook_c_slot_interceptor* native_handle() const noexcept { return handle_; }

  [[nodiscard]] yukiihook_c_slot_interceptor* release_ownership() noexcept {
    yukiihook_c_slot_interceptor* out = handle_;
    handle_ = nullptr;
    stub_entry_ = nullptr;
    original_slot_ = nullptr;
    return out;
  }

  [[nodiscard]] Result<uint32_t> active_calls() const noexcept {
    Result<uint32_t> out;
    if (handle_ == nullptr) {
      out.error = Error::kInvalidArgument;
      return out;
    }
    out.error = static_cast<Error>(yukiihook_c_slot_interceptor_active_calls(handle_, &out.value));
    return out;
  }

  [[nodiscard]] Error destroy() noexcept {
    if (handle_ == nullptr) return Error::kInvalidArgument;
    const auto rc = static_cast<Error>(yukiihook_c_slot_interceptor_release(handle_));
    if (rc == Error::kSuccess || rc == Error::kNotFound) {
      handle_ = nullptr;
      stub_entry_ = nullptr;
      original_slot_ = nullptr;
    }
    return rc;
  }

  [[nodiscard]] Error release() noexcept { return destroy(); }

  [[nodiscard]] Result<yukiihook_c_chain_node*> add_chain_node(void* replacement,
                                                               void* user_data = nullptr,
                                                               uint32_t flags = 0U,
                                                               void** out_next = nullptr) noexcept {
    Result<yukiihook_c_chain_node*> out;
    if (handle_ == nullptr) {
      out.error = Error::kInvalidArgument;
      return out;
    }
    out.error = static_cast<Error>(
        yukiihook_c_slot_chain_add(handle_, replacement, user_data, flags, out_next, &out.value));
    return out;
  }

  [[nodiscard]] Error remove_chain_node(yukiihook_c_chain_node* node) noexcept {
    if (handle_ == nullptr) return Error::kInvalidArgument;
    return static_cast<Error>(yukiihook_c_slot_chain_remove(handle_, node));
  }

  [[nodiscard]] Result<yukiihook_c_listener*> add_listener(
      const InvocationListener& listener) noexcept {
    Result<yukiihook_c_listener*> out;
    if (handle_ == nullptr) {
      out.error = Error::kInvalidArgument;
      return out;
    }
    yukiihook_c_invocation_listener c_spec{};
    c_spec.struct_size = sizeof(c_spec);
    c_spec.flags = listener.flags;
    c_spec.on_enter = listener.on_enter;
    c_spec.on_leave = listener.on_leave;
    c_spec.user_data = listener.user_data;
    c_spec.target_tid = listener.target_tid;
    c_spec.reserved = 0U;
    out.error = static_cast<Error>(yukiihook_c_slot_listener_add(handle_, &c_spec, &out.value));
    return out;
  }

  [[nodiscard]] Error remove_listener(yukiihook_c_listener* listener) noexcept {
    if (handle_ == nullptr) return Error::kInvalidArgument;
    return static_cast<Error>(yukiihook_c_slot_listener_remove(handle_, listener));
  }

 private:
  void reset_with_retry_() noexcept {
    if (handle_ == nullptr) return;
    (void)detail::retry_transient_teardown([this]() noexcept { return destroy(); });
    handle_ = nullptr;
    stub_entry_ = nullptr;
    original_slot_ = nullptr;
  }

  yukiihook_c_slot_interceptor* handle_ = nullptr;
  void* stub_entry_ = nullptr;
  void** original_slot_ = nullptr;
};

[[nodiscard]] inline Result<SlotInterceptor> create_slot_closure(
    void* replacement, void* user_data = nullptr,
    uint32_t flags = YUKIIHOOK_C_SLOT_SAFE_RECLAIM) noexcept {
  Result<SlotInterceptor> out;
  void* stub = nullptr;
  void** orig_slot = nullptr;
  yukiihook_c_slot_interceptor* handle = nullptr;
  out.error = static_cast<Error>(yukiihook_c_slot_interceptor_create_closure(
      replacement, user_data, flags, &stub, &orig_slot, &handle));
  if (handle != nullptr) out.value = SlotInterceptor::adopt(handle, stub, orig_slot);
  return out;
}

template <typename Fn, std::enable_if_t<detail::IsFnPtr<Fn>::value, int> = 0>
[[nodiscard]] inline Result<SlotInterceptor> create_slot_closure(
    Fn replacement, void* user_data = nullptr,
    uint32_t flags = YUKIIHOOK_C_SLOT_SAFE_RECLAIM) noexcept {
  return create_slot_closure(reinterpret_cast<void*>(reinterpret_cast<uintptr_t>(replacement)),
                             user_data, flags);
}

[[nodiscard]] inline Result<SlotInterceptor> create_slot_chain(
    uint32_t flags = YUKIIHOOK_C_SLOT_SAFE_RECLAIM) noexcept {
  Result<SlotInterceptor> out;
  void* stub = nullptr;
  void** orig_slot = nullptr;
  yukiihook_c_slot_interceptor* handle = nullptr;
  out.error = static_cast<Error>(
      yukiihook_c_slot_interceptor_create_chain(flags, &stub, &orig_slot, &handle));
  if (handle != nullptr) out.value = SlotInterceptor::adopt(handle, stub, orig_slot);
  return out;
}

[[nodiscard]] inline Result<SlotInterceptor> create_slot_listener(uint32_t flags = 0U) noexcept {
  Result<SlotInterceptor> out;
  void* stub = nullptr;
  void** orig_slot = nullptr;
  yukiihook_c_slot_interceptor* handle = nullptr;
  out.error = static_cast<Error>(
      yukiihook_c_slot_interceptor_create_listener(flags, &stub, &orig_slot, &handle));
  if (handle != nullptr) out.value = SlotInterceptor::adopt(handle, stub, orig_slot);
  return out;
}

struct ScanFlags {
  static constexpr uint32_t kExecOnly = YUKIIHOOK_C_SCAN_EXEC_ONLY;
  static constexpr uint32_t kReadableData = YUKIIHOOK_C_SCAN_READABLE_DATA;
  static constexpr uint32_t kAlign2 = YUKIIHOOK_C_SCAN_ALIGN_2;
  static constexpr uint32_t kAlign4 = YUKIIHOOK_C_SCAN_ALIGN_4;
  static constexpr uint32_t kAllowXom = YUKIIHOOK_C_SCAN_ALLOW_XOM;
  static constexpr uint32_t kThumbBit = YUKIIHOOK_C_SCAN_THUMB_BIT;
  static constexpr uint32_t kProvider = YUKIIHOOK_C_SCAN_PROVIDER;
  static constexpr uint32_t kDefaultCode = YUKIIHOOK_C_SCAN_DEFAULT_CODE;
};

[[nodiscard]] inline Error scan_pattern(const void* base, size_t size, const char* pattern,
                                        void** out_matches, size_t capacity, size_t* out_total,
                                        uint32_t flags = 0U) noexcept {
  return static_cast<Error>(
      yukiihook_c_scan_pattern(base, size, pattern, flags, out_matches, capacity, out_total));
}

[[nodiscard]] inline Error scan_masked(const void* base, size_t size, const uint8_t* bytes,
                                       const uint8_t* masks, size_t pattern_len, void** out_matches,
                                       size_t capacity, size_t* out_total,
                                       uint32_t flags = 0U) noexcept {
  return static_cast<Error>(yukiihook_c_scan_masked(base, size, bytes, masks, pattern_len, flags,
                                                    out_matches, capacity, out_total));
}

[[nodiscard]] inline Error scan_image_pattern(const char* lib_name, const char* pattern,
                                              void** out_matches, size_t capacity,
                                              size_t* out_total,
                                              uint32_t flags = ScanFlags::kDefaultCode) noexcept {
  return static_cast<Error>(
      yukiihook_c_scan_image_pattern(lib_name, pattern, flags, out_matches, capacity, out_total));
}

using AddressInfo = yukiihook_c_address_info;
using InsnTargetInfo = yukiihook_c_insn_target_info;
using BacktraceFrame = yukiihook_c_backtrace_frame;

enum class InsnRefKind : uint32_t {
  kNone = YUKIIHOOK_C_INSN_REF_NONE,
  kBranch = YUKIIHOOK_C_INSN_REF_BRANCH,
  kCall = YUKIIHOOK_C_INSN_REF_CALL,
  kCodeOrDataAddr = YUKIIHOOK_C_INSN_REF_CODE_OR_DATA_ADDR,
  kMemLoadStore = YUKIIHOOK_C_INSN_REF_MEM_LOAD_STORE,
};

struct DecodeFlags {
  static constexpr uint32_t kFusePair = YUKIIHOOK_C_DECODE_FUSE_PAIR;
  static constexpr uint32_t kSingleInsn = YUKIIHOOK_C_DECODE_SINGLE_INSN;
  static constexpr uint32_t kDerefGot = YUKIIHOOK_C_DECODE_DEREF_GOT;
  static constexpr uint32_t kThumb = YUKIIHOOK_C_DECODE_THUMB;
  static constexpr uint32_t kArm = YUKIIHOOK_C_DECODE_ARM;
  static constexpr uint32_t kDefault = YUKIIHOOK_C_DECODE_DEFAULT;
};

struct BacktraceFlags {
  static constexpr uint32_t kFastFp = YUKIIHOOK_C_BACKTRACE_FAST_FP;
  static constexpr uint32_t kAccurate = YUKIIHOOK_C_BACKTRACE_ACCURATE;
  static constexpr uint32_t kSkipInternal = YUKIIHOOK_C_BACKTRACE_SKIP_INTERNAL;
  static constexpr uint32_t kDefault = YUKIIHOOK_C_BACKTRACE_DEFAULT;
};

struct BacktraceFrameFlags {
  static constexpr uint32_t kShadowRestored = YUKIIHOOK_C_BT_FRAME_SHADOW_RESTORED;
  static constexpr uint32_t kTrampolineMapped = YUKIIHOOK_C_BT_FRAME_TRAMPOLINE_MAPPED;
};

namespace detail {
template <typename Fn>
struct SymbolVisitor {
  static_assert(std::is_nothrow_invocable_r_v<bool, Fn&, const yukiihook_c_symbol_info&,
                                              const char*, const char*>,
                "symbol visitor must be noexcept including conversion to bool");
  std::remove_reference_t<Fn>* fn;

  static int visit(const yukiihook_c_symbol_info* info, const char* name, const char* ver,
                   void* raw) noexcept {
    auto* ctx = static_cast<SymbolVisitor*>(raw);
    // Match the implicit conversion checked by is_nothrow_invocable_r.
    const bool visit_next =
        (*ctx->fn)(*info, name != nullptr ? name : "", ver != nullptr ? ver : "");
    return visit_next ? 0 : 1;
  }
};
}  // namespace detail

[[nodiscard]] inline Error enumerate_symbols(
    const char* lib_name, yukiihook_c_symbol_visit_fn visitor, void* user_data = nullptr,
    uint32_t resolve_flags = YUKIIHOOK_C_RESOLVE_DEFAULT) noexcept {
  return static_cast<Error>(
      yukiihook_c_enumerate_symbols(lib_name, resolve_flags, visitor, user_data));
}

template <typename Fn,
          std::enable_if_t<!std::is_convertible_v<std::decay_t<Fn>, yukiihook_c_symbol_visit_fn>,
                           int> = 0>
[[nodiscard]] inline Error enumerate_symbols(
    const char* lib_name, Fn&& visitor,
    uint32_t resolve_flags = YUKIIHOOK_C_RESOLVE_DEFAULT) noexcept {
  detail::SymbolVisitor<Fn> ctx{std::addressof(visitor)};
  return static_cast<Error>(yukiihook_c_enumerate_symbols(
      lib_name, resolve_flags, decltype(ctx)::visit, std::addressof(ctx)));
}

[[nodiscard]] inline Error enumerate_image_symbols(
    const ImageView& view, yukiihook_c_symbol_visit_fn visitor, void* user_data = nullptr,
    uint32_t resolve_flags = YUKIIHOOK_C_RESOLVE_DYNSYM) noexcept {
  return static_cast<Error>(
      yukiihook_c_enumerate_image_symbols(&view, resolve_flags, visitor, user_data));
}

template <typename Fn,
          std::enable_if_t<!std::is_convertible_v<std::decay_t<Fn>, yukiihook_c_symbol_visit_fn>,
                           int> = 0>
[[nodiscard]] inline Error enumerate_image_symbols(
    const ImageView& view, Fn&& visitor,
    uint32_t resolve_flags = YUKIIHOOK_C_RESOLVE_DYNSYM) noexcept {
  detail::SymbolVisitor<Fn> ctx{std::addressof(visitor)};
  return static_cast<Error>(yukiihook_c_enumerate_image_symbols(
      &view, resolve_flags, decltype(ctx)::visit, std::addressof(ctx)));
}

[[nodiscard]] inline Result<AddressInfo> resolve_address(
    const void* address, uint32_t resolve_flags = YUKIIHOOK_C_RESOLVE_DEFAULT) noexcept {
  Result<AddressInfo> out;
  out.value.struct_size = sizeof(out.value);
  out.error = static_cast<Error>(yukiihook_c_resolve_address(address, resolve_flags, &out.value));
  return out;
}

template <typename Fn, std::enable_if_t<detail::IsFnPtr<Fn>::value, int> = 0>
[[nodiscard]] inline Result<AddressInfo> resolve_address(
    Fn address, uint32_t resolve_flags = YUKIIHOOK_C_RESOLVE_DEFAULT) noexcept {
  return resolve_address(reinterpret_cast<const void*>(reinterpret_cast<uintptr_t>(address)),
                         resolve_flags);
}

[[nodiscard]] inline Result<InsnTargetInfo> decode_insn_target(
    const void* insn_address, uint32_t flags = DecodeFlags::kDefault) noexcept {
  Result<InsnTargetInfo> out;
  out.value.struct_size = sizeof(out.value);
  out.error = static_cast<Error>(yukiihook_c_decode_insn_target(insn_address, flags, &out.value));
  return out;
}

template <typename Fn, std::enable_if_t<detail::IsFnPtr<Fn>::value, int> = 0>
[[nodiscard]] inline Result<InsnTargetInfo> decode_insn_target(
    Fn insn_address, uint32_t flags = DecodeFlags::kDefault) noexcept {
  return decode_insn_target(
      reinterpret_cast<const void*>(reinterpret_cast<uintptr_t>(insn_address)), flags);
}

[[nodiscard]] inline Error backtrace(BacktraceFrame* out_frames, size_t capacity, size_t* out_total,
                                     uint32_t flags = BacktraceFlags::kDefault,
                                     const RegisterContext* optional_context = nullptr) noexcept {
  return static_cast<Error>(
      yukiihook_c_backtrace(optional_context, flags, out_frames, capacity, out_total));
}

enum class ForkMode : uint32_t {
  kNone = YUKIIHOOK_C_FORK_NONE,
  kNative = YUKIIHOOK_C_FORK_NATIVE,
  kHostDispatcher = YUKIIHOOK_C_FORK_HOST_DISPATCHER,
};

enum class ForkPhase : uint32_t {
  kReady = YUKIIHOOK_C_FORK_READY,
  kDraining = YUKIIHOOK_C_FORK_DRAINING,
  kRejected = YUKIIHOOK_C_FORK_REJECTED,
};

enum class ForkReason : uint32_t {
  kNone = YUKIIHOOK_C_FORK_REASON_NONE,
  kTimeout = YUKIIHOOK_C_FORK_REASON_TIMEOUT,
  kReentry = YUKIIHOOK_C_FORK_REASON_REENTRY,
  kProtocol = YUKIIHOOK_C_FORK_REASON_PROTOCOL,
  kRecovery = YUKIIHOOK_C_FORK_REASON_RECOVERY,
};

using ForkCallbacks = yukiihook_c_fork_callbacks;
using ForkConfig = yukiihook_c_fork_config;
using ForkStatus = yukiihook_c_fork_status;

[[nodiscard]] inline Error enable_atfork(const ForkConfig& config) noexcept {
  return static_cast<Error>(yukiihook_c_enable_atfork(&config));
}

[[nodiscard]] inline Error enable_native_atfork(uint32_t timeout_ms = 5000U) noexcept {
  ForkConfig cfg{};
  cfg.struct_size = sizeof(cfg);
  cfg.mode = YUKIIHOOK_C_FORK_NATIVE;
  cfg.timeout_ms = timeout_ms;
  return enable_atfork(cfg);
}

[[nodiscard]] inline Error disable_atfork() noexcept {
  return static_cast<Error>(yukiihook_c_disable_atfork());
}

[[nodiscard]] inline Result<ForkStatus> get_fork_status() noexcept {
  Result<ForkStatus> out;
  out.value.struct_size = sizeof(out.value);
  out.error = static_cast<Error>(yukiihook_c_get_fork_status(&out.value));
  return out;
}

[[nodiscard]] inline Error prepare_fork() noexcept {
  return static_cast<Error>(yukiihook_c_prepare_fork());
}

[[nodiscard]] inline Error after_fork_parent() noexcept {
  return static_cast<Error>(yukiihook_c_after_fork_parent());
}

[[nodiscard]] inline Error after_fork_child() noexcept {
  return static_cast<Error>(yukiihook_c_after_fork_child());
}

enum class StubKind : uint32_t {
  kNone = YUKIIHOOK_C_STUB_NONE,
  kPlt = YUKIIHOOK_C_STUB_PLT,
  kDirectBranch = YUKIIHOOK_C_STUB_DIRECT_BRANCH,
  kLiteralJump = YUKIIHOOK_C_STUB_LITERAL_JUMP,
  kImmBuildJump = YUKIIHOOK_C_STUB_IMM_BUILD_JUMP,
  kAdrpAddJump = YUKIIHOOK_C_STUB_ADRP_ADD_JUMP,
  kDeflector = YUKIIHOOK_C_STUB_DEFLECTOR,
};

using StubInfo = yukiihook_c_stub_info;

[[nodiscard]] inline Result<StubInfo> inspect_target_stub(const void* target) noexcept {
  Result<StubInfo> out;
  out.value.struct_size = sizeof(out.value);
  out.error = static_cast<Error>(yukiihook_c_inspect_target_stub(target, &out.value));
  return out;
}

template <typename Fn, std::enable_if_t<detail::IsFnPtr<Fn>::value, int> = 0>
[[nodiscard]] inline Result<StubInfo> inspect_target_stub(Fn target) noexcept {
  return inspect_target_stub(reinterpret_cast<const void*>(reinterpret_cast<uintptr_t>(target)));
}

enum class LinkerMonitorMode : uint32_t {
  kUninitialized = YUKIIHOOK_C_LINKER_MONITOR_UNINITIALIZED,
  kNativeActive = YUKIIHOOK_C_LINKER_MONITOR_NATIVE_ACTIVE,
  kProviderOnly = YUKIIHOOK_C_LINKER_MONITOR_PROVIDER_ONLY,
  kUnsupportedApi = YUKIIHOOK_C_LINKER_MONITOR_UNSUPPORTED_API,
  kUnavailable = YUKIIHOOK_C_LINKER_MONITOR_UNAVAILABLE,
};

using LinkerMonitorInfo = yukiihook_c_linker_monitor_info;

[[nodiscard]] inline Result<LinkerMonitorInfo> get_linker_monitor_info() noexcept {
  Result<LinkerMonitorInfo> out;
  out.value.struct_size = sizeof(out.value);
  out.error = static_cast<Error>(yukiihook_c_get_linker_monitor_info(&out.value));
  return out;
}

}  // namespace yukiihook

#if defined(__GNUC__) || defined(__clang__)
#pragma GCC visibility pop
#endif

#endif  // YUKIIHOOK_HPP_
