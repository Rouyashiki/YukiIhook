// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Rouyashiki <https://rouyashiki.org>

#include <atomic>
#include <cstring>

#include "internal/bounds.hpp"
#include "internal/config.hpp"
#include "internal/elf_sym.hpp"
#include "internal/engine.hpp"
#include "internal/fork_guard.hpp"
#if YUKIIHOOK_ENABLE_PATTERN_SCAN
#include "internal/insn_decode.hpp"
#include "internal/pattern_scan.hpp"
#endif
#include "internal/lifecycle.hpp"
#include "internal/patch_backend.hpp"
#include "internal/pool.hpp"
#include "internal/raw_sys.hpp"
#include "internal/recorder.hpp"
#include "internal/sig_guard.hpp"
#include "internal/symbol_hook.hpp"
#include "internal/unwind_provider.hpp"
#include "yukiihook.h"
#include "yukiihook.hpp"

namespace {

using namespace yukiihook;

static_assert(static_cast<int32_t>(Error::kSuccess) == YUKIIHOOK_C_SUCCESS);
static_assert(static_cast<int32_t>(Error::kInvalidArgument) == YUKIIHOOK_C_INVALID_ARGUMENT);
static_assert(static_cast<int32_t>(Error::kNullPointer) == YUKIIHOOK_C_NULL_POINTER);
static_assert(static_cast<int32_t>(Error::kUnsupportedArchitecture) ==
              YUKIIHOOK_C_UNSUPPORTED_ARCHITECTURE);
static_assert(static_cast<int32_t>(Error::kUnsupportedInstruction) ==
              YUKIIHOOK_C_UNSUPPORTED_INSTRUCTION);
static_assert(static_cast<int32_t>(Error::kOverlappingLiteral) == YUKIIHOOK_C_OVERLAPPING_LITERAL);
static_assert(static_cast<int32_t>(Error::kUnreachableBranch) == YUKIIHOOK_C_UNREACHABLE_BRANCH);
static_assert(static_cast<int32_t>(Error::kInsufficientCapacity) ==
              YUKIIHOOK_C_INSUFFICIENT_CAPACITY);
static_assert(static_cast<int32_t>(Error::kNoTrampolineMapping) ==
              YUKIIHOOK_C_NO_TRAMPOLINE_MAPPING);
static_assert(static_cast<int32_t>(Error::kTrampolineProtection) ==
              YUKIIHOOK_C_TRAMPOLINE_PROTECTION);
static_assert(static_cast<int32_t>(Error::kPatchRejected) == YUKIIHOOK_C_PATCH_REJECTED);
static_assert(static_cast<int32_t>(Error::kSymbolTooShort) == YUKIIHOOK_C_SYMBOL_TOO_SHORT);
static_assert(static_cast<int32_t>(Error::kInteriorBranchTarget) ==
              YUKIIHOOK_C_INTERIOR_BRANCH_TARGET);
static_assert(static_cast<int32_t>(Error::kConcurrentUnsafe) == YUKIIHOOK_C_CONCURRENT_UNSAFE);
static_assert(static_cast<int32_t>(Error::kOverlappingTarget) == YUKIIHOOK_C_OVERLAPPING_TARGET);
static_assert(static_cast<int32_t>(Error::kAlreadyHooked) == YUKIIHOOK_C_ALREADY_HOOKED);
static_assert(static_cast<int32_t>(Error::kNotFound) == YUKIIHOOK_C_NOT_FOUND);
static_assert(static_cast<int32_t>(Error::kIndeterminate) == YUKIIHOOK_C_INDETERMINATE);
static_assert(static_cast<int32_t>(Error::kOutOfMemory) == YUKIIHOOK_C_OUT_OF_MEMORY);
static_assert(static_cast<int32_t>(Error::kPermissionDenied) == YUKIIHOOK_C_PERMISSION_DENIED);
static_assert(static_cast<int32_t>(Error::kGcsIncompatible) == YUKIIHOOK_C_GCS_INCOMPATIBLE);
static_assert(static_cast<int32_t>(Error::kFeatureDisabled) == YUKIIHOOK_C_FEATURE_DISABLED);
static_assert(static_cast<int32_t>(Error::kForkInProgress) == YUKIIHOOK_C_FORK_IN_PROGRESS);
static_assert(static_cast<int32_t>(Error::kForkChildUnavailable) ==
              YUKIIHOOK_C_FORK_CHILD_UNAVAILABLE);
static_assert(static_cast<int32_t>(Error::kUnsupportedPlatform) ==
              YUKIIHOOK_C_UNSUPPORTED_PLATFORM);

static_assert(static_cast<uint8_t>(PatchResult::kRejected) == YUKIIHOOK_C_PATCH_RESULT_REJECTED);
static_assert(static_cast<uint8_t>(PatchResult::kApplied) == YUKIIHOOK_C_PATCH_RESULT_APPLIED);
static_assert(static_cast<uint8_t>(PatchResult::kIndeterminate) ==
              YUKIIHOOK_C_PATCH_RESULT_INDETERMINATE);

static_assert(static_cast<uint32_t>(BackendKind::kUserspace) == YUKIIHOOK_C_BACKEND_USERSPACE);
static_assert(static_cast<uint32_t>(BackendKind::kKernel) == YUKIIHOOK_C_BACKEND_KERNEL);
static_assert(static_cast<uint32_t>(BackendKind::kCustom) == YUKIIHOOK_C_BACKEND_CUSTOM);
static_assert(static_cast<uint32_t>(BackendKind::kAuto) == YUKIIHOOK_C_BACKEND_AUTO);

static_assert(static_cast<uint32_t>(UnhookMode::kRestoreBytes) == YUKIIHOOK_C_UNHOOK_RESTORE_BYTES);
static_assert(static_cast<uint32_t>(UnhookMode::kDiscardCowPages) ==
              YUKIIHOOK_C_UNHOOK_DISCARD_COW_PAGES);
static_assert(static_cast<uint32_t>(UnhookMode::kBypassOnForeignOverwrite) ==
              YUKIIHOOK_C_UNHOOK_BYPASS_ON_FOREIGN_OVERWRITE);
static_assert(static_cast<uint32_t>(UnhookMode::kWaitCallbacks) ==
              YUKIIHOOK_C_UNHOOK_WAIT_CALLBACKS);

static_assert(static_cast<uint32_t>(detail::HookPhase::Prepared) == YUKIIHOOK_C_PHASE_PREPARED);
static_assert(static_cast<uint32_t>(detail::HookPhase::PublishedPendingSync) ==
              YUKIIHOOK_C_PHASE_PUBLISHED_PENDING_SYNC);
static_assert(static_cast<uint32_t>(detail::HookPhase::Installed) == YUKIIHOOK_C_PHASE_INSTALLED);
static_assert(static_cast<uint32_t>(detail::HookPhase::RestoredPendingSync) ==
              YUKIIHOOK_C_PHASE_RESTORED_PENDING_SYNC);
static_assert(static_cast<uint32_t>(detail::HookPhase::RestoredPendingReclaim) ==
              YUKIIHOOK_C_PHASE_RESTORED_PENDING_RECLAIM);
static_assert(static_cast<uint32_t>(detail::HookPhase::Released) == YUKIIHOOK_C_PHASE_RELEASED);
static_assert(static_cast<uint32_t>(detail::HookPhase::Indeterminate) ==
              YUKIIHOOK_C_PHASE_INDETERMINATE);

static_assert(static_cast<uint32_t>(yukiihook::HookPhase::kPrepared) == YUKIIHOOK_C_PHASE_PREPARED);
static_assert(static_cast<uint32_t>(yukiihook::HookPhase::kPublishedPendingSync) ==
              YUKIIHOOK_C_PHASE_PUBLISHED_PENDING_SYNC);
static_assert(static_cast<uint32_t>(yukiihook::HookPhase::kInstalled) ==
              YUKIIHOOK_C_PHASE_INSTALLED);
static_assert(static_cast<uint32_t>(yukiihook::HookPhase::kRestoredPendingSync) ==
              YUKIIHOOK_C_PHASE_RESTORED_PENDING_SYNC);
static_assert(static_cast<uint32_t>(yukiihook::HookPhase::kRestoredPendingReclaim) ==
              YUKIIHOOK_C_PHASE_RESTORED_PENDING_RECLAIM);
static_assert(static_cast<uint32_t>(yukiihook::HookPhase::kReleased) == YUKIIHOOK_C_PHASE_RELEASED);
static_assert(static_cast<uint32_t>(yukiihook::HookPhase::kIndeterminate) ==
              YUKIIHOOK_C_PHASE_INDETERMINATE);

static_assert(static_cast<uint32_t>(Feature::kUserspaceBackend) ==
              YUKIIHOOK_C_FEATURE_USERSPACE_BACKEND);
static_assert(static_cast<uint32_t>(Feature::kKernelBackendInterface) ==
              YUKIIHOOK_C_FEATURE_KERNEL_BACKEND_INTERFACE);
static_assert(static_cast<uint32_t>(Feature::kHookChain) == YUKIIHOOK_C_FEATURE_HOOK_CHAIN);
static_assert(static_cast<uint32_t>(Feature::kThunkFollowing) ==
              YUKIIHOOK_C_FEATURE_THUNK_FOLLOWING);
static_assert(static_cast<uint32_t>(Feature::kCowPageDiscard) ==
              YUKIIHOOK_C_FEATURE_COW_PAGE_DISCARD);
static_assert(static_cast<uint32_t>(Feature::kArm64Engine) == YUKIIHOOK_C_FEATURE_ARM64_ENGINE);
static_assert(static_cast<uint32_t>(Feature::kArm32Engine) == YUKIIHOOK_C_FEATURE_ARM32_ENGINE);
static_assert(static_cast<uint32_t>(Feature::kEhFrameBounds) ==
              YUKIIHOOK_C_FEATURE_EH_FRAME_BOUNDS);
static_assert(static_cast<uint32_t>(Feature::kDiagnostics) == YUKIIHOOK_C_FEATURE_DIAGNOSTICS);
static_assert(static_cast<uint32_t>(Feature::kReclaimPolicy) == YUKIIHOOK_C_FEATURE_RECLAIM_POLICY);
static_assert(static_cast<uint32_t>(Feature::kBackendCapabilities) ==
              YUKIIHOOK_C_FEATURE_BACKEND_CAPABILITIES);
static_assert(static_cast<uint32_t>(Feature::kSafeReclaimProxy) ==
              YUKIIHOOK_C_FEATURE_SAFE_RECLAIM_PROXY);
static_assert(static_cast<uint32_t>(Feature::kGcsDetection) == YUKIIHOOK_C_FEATURE_GCS_DETECTION);
static_assert(static_cast<uint32_t>(Feature::kChainSafeReclaim) ==
              YUKIIHOOK_C_FEATURE_CHAIN_SAFE_RECLAIM);
static_assert(static_cast<uint32_t>(Feature::kInstrument) == YUKIIHOOK_C_FEATURE_INSTRUMENT);
static_assert(static_cast<uint32_t>(Feature::kSymbolHook) == YUKIIHOOK_C_FEATURE_SYMBOL_HOOK);
static_assert(static_cast<uint32_t>(Feature::kSelfContainedRuntime) ==
              YUKIIHOOK_C_FEATURE_SELF_CONTAINED_RUNTIME);
static_assert(static_cast<uint32_t>(Feature::kSignalGuard) == YUKIIHOOK_C_FEATURE_SIGNAL_GUARD);
static_assert(static_cast<uint32_t>(Feature::kGnuDebugdata) == YUKIIHOOK_C_FEATURE_GNU_DEBUGDATA);
static_assert(static_cast<uint32_t>(Feature::kApkDirectElf) == YUKIIHOOK_C_FEATURE_APK_DIRECT_ELF);
static_assert(static_cast<uint32_t>(Feature::kIfuncResolution) ==
              YUKIIHOOK_C_FEATURE_IFUNC_RESOLUTION);
static_assert(static_cast<uint32_t>(Feature::kImageProvider) == YUKIIHOOK_C_FEATURE_IMAGE_PROVIDER);
static_assert(static_cast<uint32_t>(Feature::kOwnedMappings) == YUKIIHOOK_C_FEATURE_OWNED_MAPPINGS);
static_assert(static_cast<uint32_t>(Feature::kInvocationListener) ==
              YUKIIHOOK_C_FEATURE_INVOCATION_LISTENER);
static_assert(static_cast<uint32_t>(Feature::kClosureHook) == YUKIIHOOK_C_FEATURE_CLOSURE_HOOK);
static_assert(static_cast<uint32_t>(Feature::kTransactions) == YUKIIHOOK_C_FEATURE_TRANSACTIONS);
static_assert(static_cast<uint32_t>(Feature::kFlightRecorder) ==
              YUKIIHOOK_C_FEATURE_FLIGHT_RECORDER);
static_assert(static_cast<uint32_t>(Feature::kSymbolResolver) ==
              YUKIIHOOK_C_FEATURE_SYMBOL_RESOLVER);
static_assert(static_cast<uint32_t>(Feature::kPoolPolicy) == YUKIIHOOK_C_FEATURE_POOL_POLICY);
static_assert(static_cast<uint32_t>(Feature::kTrapHook) == YUKIIHOOK_C_FEATURE_TRAP_HOOK);
static_assert(static_cast<uint32_t>(Feature::kWholeFuncReloc) ==
              YUKIIHOOK_C_FEATURE_WHOLE_FUNC_RELOC);
static_assert(static_cast<uint32_t>(Feature::kXomSupport) == YUKIIHOOK_C_FEATURE_XOM_SUPPORT);
static_assert(static_cast<uint32_t>(Feature::kPacCanonicalize) ==
              YUKIIHOOK_C_FEATURE_PAC_CANONICALIZE);
static_assert(static_cast<uint32_t>(Feature::kSlotInterceptor) ==
              YUKIIHOOK_C_FEATURE_SLOT_INTERCEPTOR);
static_assert(static_cast<uint32_t>(Feature::kPatternScan) == YUKIIHOOK_C_FEATURE_PATTERN_SCAN);
static_assert(static_cast<uint32_t>(Feature::kSymbolExtended) ==
              YUKIIHOOK_C_FEATURE_SYMBOL_EXTENDED);
static_assert(static_cast<uint32_t>(Feature::kSystemPreUnmap) ==
              YUKIIHOOK_C_FEATURE_SYSTEM_PRE_UNMAP);
static_assert(static_cast<uint32_t>(Feature::kSymbolIntrospection) ==
              YUKIIHOOK_C_FEATURE_SYMBOL_INTROSPECTION);
static_assert(static_cast<uint32_t>(Feature::kNonLeafWholeFunc) ==
              YUKIIHOOK_C_FEATURE_NONLEAF_WHOLE_FUNC);
static_assert(static_cast<uint32_t>(Feature::kBacktracer) == YUKIIHOOK_C_FEATURE_BACKTRACER);
static_assert(static_cast<uint32_t>(Feature::kElfSymtabCache) ==
              YUKIIHOOK_C_FEATURE_ELF_SYMTAB_CACHE);
static_assert(static_cast<uint32_t>(Feature::kCloneSuffixResolve) ==
              YUKIIHOOK_C_FEATURE_CLONE_SUFFIX_RESOLVE);
static_assert(static_cast<uint32_t>(Feature::kCallerLrThunkTranslation) ==
              YUKIIHOOK_C_FEATURE_CALLER_LR_THUNK_TRANSLATION);
static_assert(static_cast<uint32_t>(Feature::kSvePreservation) ==
              YUKIIHOOK_C_FEATURE_SVE_PRESERVATION);
static_assert(static_cast<uint32_t>(Feature::kCrossDsoElfGaps) ==
              YUKIIHOOK_C_FEATURE_CROSS_DSO_ELF_GAPS);
static_assert(static_cast<uint32_t>(Feature::kDeadInitCaves) ==
              YUKIIHOOK_C_FEATURE_DEAD_INIT_CAVES);
static_assert(static_cast<uint32_t>(Feature::kQuiescePcMigration) ==
              YUKIIHOOK_C_FEATURE_QUIESCE_PC_MIGRATION);
static_assert(static_cast<uint32_t>(Feature::kGcsFullSupport) ==
              YUKIIHOOK_C_FEATURE_GCS_FULL_SUPPORT);
static_assert(static_cast<uint32_t>(Feature::kPauthLr) == YUKIIHOOK_C_FEATURE_PAUTH_LR);
static_assert(static_cast<uint32_t>(Feature::kListenerShortCircuit) ==
              YUKIIHOOK_C_FEATURE_LISTENER_SHORT_CIRCUIT);
static_assert(static_cast<uint32_t>(Feature::kArm32Deflector) ==
              YUKIIHOOK_C_FEATURE_ARM32_DEFLECTOR);
static_assert(static_cast<uint32_t>(Feature::kForkSafety) == YUKIIHOOK_C_FEATURE_FORK_SAFETY);
static_assert(static_cast<uint32_t>(Feature::kForeignStubCoexist) ==
              YUKIIHOOK_C_FEATURE_FOREIGN_STUB_COEXIST);
static_assert(static_cast<uint32_t>(Feature::kLinkerApiBaseline) ==
              YUKIIHOOK_C_FEATURE_LINKER_API_BASELINE);
static_assert(static_cast<uint32_t>(Feature::kIdleStorage) == YUKIIHOOK_C_FEATURE_IDLE_STORAGE);
static_assert(static_cast<uint32_t>(Feature::kX64Engine) == YUKIIHOOK_C_FEATURE_X64_ENGINE);
static_assert(static_cast<uint32_t>(Feature::kX86Engine) == YUKIIHOOK_C_FEATURE_X86_ENGINE);
static_assert(static_cast<uint32_t>(Feature::kCetIbtSupport) ==
              YUKIIHOOK_C_FEATURE_CET_IBT_SUPPORT);
static_assert(static_cast<uint32_t>(Feature::kCetShstkSupport) ==
              YUKIIHOOK_C_FEATURE_CET_SHSTK_SUPPORT);
static_assert(static_cast<uint32_t>(Feature::kAvxPreservation) ==
              YUKIIHOOK_C_FEATURE_AVX_PRESERVATION);
static_assert(static_cast<uint32_t>(LinkerMonitorMode::kUninitialized) ==
              YUKIIHOOK_C_LINKER_MONITOR_UNINITIALIZED);
static_assert(static_cast<uint32_t>(LinkerMonitorMode::kNativeActive) ==
              YUKIIHOOK_C_LINKER_MONITOR_NATIVE_ACTIVE);
static_assert(static_cast<uint32_t>(LinkerMonitorMode::kProviderOnly) ==
              YUKIIHOOK_C_LINKER_MONITOR_PROVIDER_ONLY);
static_assert(static_cast<uint32_t>(LinkerMonitorMode::kUnsupportedApi) ==
              YUKIIHOOK_C_LINKER_MONITOR_UNSUPPORTED_API);
static_assert(static_cast<uint32_t>(LinkerMonitorMode::kUnavailable) ==
              YUKIIHOOK_C_LINKER_MONITOR_UNAVAILABLE);
static_assert(static_cast<uint32_t>(StubKind::kNone) == YUKIIHOOK_C_STUB_NONE);
static_assert(static_cast<uint32_t>(StubKind::kPlt) == YUKIIHOOK_C_STUB_PLT);
static_assert(static_cast<uint32_t>(StubKind::kDirectBranch) == YUKIIHOOK_C_STUB_DIRECT_BRANCH);
static_assert(static_cast<uint32_t>(StubKind::kLiteralJump) == YUKIIHOOK_C_STUB_LITERAL_JUMP);
static_assert(static_cast<uint32_t>(StubKind::kImmBuildJump) == YUKIIHOOK_C_STUB_IMM_BUILD_JUMP);
static_assert(static_cast<uint32_t>(StubKind::kAdrpAddJump) == YUKIIHOOK_C_STUB_ADRP_ADD_JUMP);
static_assert(static_cast<uint32_t>(StubKind::kDeflector) == YUKIIHOOK_C_STUB_DEFLECTOR);
static_assert(static_cast<uint32_t>(ForkMode::kNone) == YUKIIHOOK_C_FORK_NONE);
static_assert(static_cast<uint32_t>(ForkMode::kNative) == YUKIIHOOK_C_FORK_NATIVE);
static_assert(static_cast<uint32_t>(ForkMode::kHostDispatcher) == YUKIIHOOK_C_FORK_HOST_DISPATCHER);
static_assert(static_cast<uint32_t>(ForkPhase::kReady) == YUKIIHOOK_C_FORK_READY);
static_assert(static_cast<uint32_t>(ForkPhase::kDraining) == YUKIIHOOK_C_FORK_DRAINING);
static_assert(static_cast<uint32_t>(ForkPhase::kRejected) == YUKIIHOOK_C_FORK_REJECTED);
static_assert(static_cast<uint32_t>(ForkReason::kNone) == YUKIIHOOK_C_FORK_REASON_NONE);
static_assert(static_cast<uint32_t>(ForkReason::kTimeout) == YUKIIHOOK_C_FORK_REASON_TIMEOUT);
static_assert(static_cast<uint32_t>(ForkReason::kReentry) == YUKIIHOOK_C_FORK_REASON_REENTRY);
static_assert(static_cast<uint32_t>(ForkReason::kProtocol) == YUKIIHOOK_C_FORK_REASON_PROTOCOL);
static_assert(static_cast<uint32_t>(ForkReason::kRecovery) == YUKIIHOOK_C_FORK_REASON_RECOVERY);
static_assert(static_cast<uint32_t>(InsnRefKind::kNone) == YUKIIHOOK_C_INSN_REF_NONE);
static_assert(static_cast<uint32_t>(InsnRefKind::kBranch) == YUKIIHOOK_C_INSN_REF_BRANCH);
static_assert(static_cast<uint32_t>(InsnRefKind::kCall) == YUKIIHOOK_C_INSN_REF_CALL);
static_assert(static_cast<uint32_t>(InsnRefKind::kCodeOrDataAddr) ==
              YUKIIHOOK_C_INSN_REF_CODE_OR_DATA_ADDR);
static_assert(static_cast<uint32_t>(InsnRefKind::kMemLoadStore) ==
              YUKIIHOOK_C_INSN_REF_MEM_LOAD_STORE);

static_assert(static_cast<uint32_t>(Arch::kUnknown) == YUKIIHOOK_C_ARCH_UNKNOWN);
static_assert(static_cast<uint32_t>(Arch::kArm64) == YUKIIHOOK_C_ARCH_ARM64);
static_assert(static_cast<uint32_t>(Arch::kArm32) == YUKIIHOOK_C_ARCH_ARM32);
static_assert(static_cast<uint32_t>(Arch::kX64) == YUKIIHOOK_C_ARCH_X64);
static_assert(static_cast<uint32_t>(Arch::kX86) == YUKIIHOOK_C_ARCH_X86);
static_assert(sizeof(yukiihook_c_x64_context) == 424U);
static_assert(sizeof(yukiihook_c_x86_context) == 200U);
static_assert(sizeof(yukiihook_c_register_context) == 800U);
static_assert(offsetof(yukiihook_c_register_context, regs) == 16U);

static_assert(static_cast<uint32_t>(SymbolHookState::kPending) == YUKIIHOOK_C_SYM_STATE_PENDING);
static_assert(static_cast<uint32_t>(SymbolHookState::kInstalled) ==
              YUKIIHOOK_C_SYM_STATE_INSTALLED);
static_assert(static_cast<uint32_t>(SymbolHookState::kFailed) == YUKIIHOOK_C_SYM_STATE_FAILED);
static_assert(static_cast<uint32_t>(SymbolHookState::kCancelled) ==
              YUKIIHOOK_C_SYM_STATE_CANCELLED);

static_assert(static_cast<uint32_t>(SymbolHookEvent::kInstalled) ==
              YUKIIHOOK_C_SYM_EVENT_INSTALLED);
static_assert(static_cast<uint32_t>(SymbolHookEvent::kInstallFailed) ==
              YUKIIHOOK_C_SYM_EVENT_INSTALL_FAILED);
static_assert(static_cast<uint32_t>(SymbolHookEvent::kUnloaded) == YUKIIHOOK_C_SYM_EVENT_UNLOADED);

static_assert(static_cast<uint32_t>(InstallStage::kNone) == YUKIIHOOK_C_STAGE_NONE);
static_assert(static_cast<uint32_t>(InstallStage::kValidate) == YUKIIHOOK_C_STAGE_VALIDATE);
static_assert(static_cast<uint32_t>(InstallStage::kBounds) == YUKIIHOOK_C_STAGE_BOUNDS);
static_assert(static_cast<uint32_t>(InstallStage::kAnalyze) == YUKIIHOOK_C_STAGE_ANALYZE);
static_assert(static_cast<uint32_t>(InstallStage::kInteriorBranch) ==
              YUKIIHOOK_C_STAGE_INTERIOR_BRANCH);
static_assert(static_cast<uint32_t>(InstallStage::kAllocTrampoline) ==
              YUKIIHOOK_C_STAGE_ALLOC_TRAMPOLINE);
static_assert(static_cast<uint32_t>(InstallStage::kCommitTrampoline) ==
              YUKIIHOOK_C_STAGE_COMMIT_TRAMPOLINE);
static_assert(static_cast<uint32_t>(InstallStage::kReserveTarget) ==
              YUKIIHOOK_C_STAGE_RESERVE_TARGET);
static_assert(static_cast<uint32_t>(InstallStage::kPrepareSync) == YUKIIHOOK_C_STAGE_PREPARE_SYNC);
static_assert(static_cast<uint32_t>(InstallStage::kPatchBytes) == YUKIIHOOK_C_STAGE_PATCH_BYTES);
static_assert(static_cast<uint32_t>(InstallStage::kSyncIcache) == YUKIIHOOK_C_STAGE_SYNC_ICACHE);

static_assert(static_cast<uint32_t>(SelectedPath::kNone) == YUKIIHOOK_C_PATH_NONE);
static_assert(static_cast<uint32_t>(SelectedPath::kA64Near) == YUKIIHOOK_C_PATH_A64_NEAR);
static_assert(static_cast<uint32_t>(SelectedPath::kA64NearIsland) ==
              YUKIIHOOK_C_PATH_A64_NEAR_ISLAND);
static_assert(static_cast<uint32_t>(SelectedPath::kA64FarIsland) ==
              YUKIIHOOK_C_PATH_A64_FAR_ISLAND);
static_assert(static_cast<uint32_t>(SelectedPath::kA64FarAbs) == YUKIIHOOK_C_PATH_A64_FAR_ABS);
static_assert(static_cast<uint32_t>(SelectedPath::kA32Near) == YUKIIHOOK_C_PATH_A32_NEAR);
static_assert(static_cast<uint32_t>(SelectedPath::kA32FarIsland) ==
              YUKIIHOOK_C_PATH_A32_FAR_ISLAND);
static_assert(static_cast<uint32_t>(SelectedPath::kA32FarAbs) == YUKIIHOOK_C_PATH_A32_FAR_ABS);
static_assert(static_cast<uint32_t>(SelectedPath::kA64Adrp12) == YUKIIHOOK_C_PATH_A64_ADRP_12);
static_assert(static_cast<uint32_t>(SelectedPath::kA64ElfGap) == YUKIIHOOK_C_PATH_A64_ELF_GAP);
static_assert(static_cast<uint32_t>(SelectedPath::kA32ElfGap) == YUKIIHOOK_C_PATH_A32_ELF_GAP);
static_assert(static_cast<uint32_t>(SelectedPath::kA64WholeFunc) ==
              YUKIIHOOK_C_PATH_A64_WHOLE_FUNC);
static_assert(static_cast<uint32_t>(SelectedPath::kA32WholeFunc) ==
              YUKIIHOOK_C_PATH_A32_WHOLE_FUNC);
static_assert(static_cast<uint32_t>(SelectedPath::kA64Trap) == YUKIIHOOK_C_PATH_A64_TRAP);
static_assert(static_cast<uint32_t>(SelectedPath::kA32Trap) == YUKIIHOOK_C_PATH_A32_TRAP);
static_assert(static_cast<uint32_t>(SelectedPath::kA32Deflector) == YUKIIHOOK_C_PATH_A32_DEFLECTOR);
static_assert(static_cast<uint32_t>(SelectedPath::kX64Near) == YUKIIHOOK_C_PATH_X64_NEAR);
static_assert(static_cast<uint32_t>(SelectedPath::kX64NearIsland) ==
              YUKIIHOOK_C_PATH_X64_NEAR_ISLAND);
static_assert(static_cast<uint32_t>(SelectedPath::kX64ElfGap) == YUKIIHOOK_C_PATH_X64_ELF_GAP);
static_assert(static_cast<uint32_t>(SelectedPath::kX64FarAbs) == YUKIIHOOK_C_PATH_X64_FAR_ABS);
static_assert(static_cast<uint32_t>(SelectedPath::kX64WholeFunc) ==
              YUKIIHOOK_C_PATH_X64_WHOLE_FUNC);
static_assert(static_cast<uint32_t>(SelectedPath::kX64Trap) == YUKIIHOOK_C_PATH_X64_TRAP);
static_assert(static_cast<uint32_t>(SelectedPath::kX86Near) == YUKIIHOOK_C_PATH_X86_NEAR);
static_assert(static_cast<uint32_t>(SelectedPath::kX86WholeFunc) ==
              YUKIIHOOK_C_PATH_X86_WHOLE_FUNC);
static_assert(static_cast<uint32_t>(SelectedPath::kX86Trap) == YUKIIHOOK_C_PATH_X86_TRAP);

static_assert(static_cast<uint32_t>(ReclaimMode::kGracePeriod) == YUKIIHOOK_C_RECLAIM_GRACE_PERIOD);
static_assert(static_cast<uint32_t>(ReclaimMode::kManualOnly) == YUKIIHOOK_C_RECLAIM_MANUAL_ONLY);
static_assert(static_cast<uint32_t>(ReclaimMode::kNever) == YUKIIHOOK_C_RECLAIM_NEVER);

static_assert(static_cast<uint32_t>(PoolMappingMode::kAuto) == YUKIIHOOK_C_POOL_MAP_AUTO);
static_assert(static_cast<uint32_t>(PoolMappingMode::kAnonymousOnly) ==
              YUKIIHOOK_C_POOL_MAP_ANONYMOUS_ONLY);
static_assert(static_cast<uint32_t>(PoolMappingMode::kMemfdStealth) ==
              YUKIIHOOK_C_POOL_MAP_MEMFD_STEALTH);

static_assert(static_cast<uint32_t>(OwnedMappingKind::kTrampolineRx) ==
              YUKIIHOOK_C_MAPPING_TRAMPOLINE_RX);
static_assert(static_cast<uint32_t>(OwnedMappingKind::kTrampolineRw) ==
              YUKIIHOOK_C_MAPPING_TRAMPOLINE_RW);
static_assert(static_cast<uint32_t>(OwnedMappingKind::kIslandRx) == YUKIIHOOK_C_MAPPING_ISLAND_RX);
static_assert(static_cast<uint32_t>(OwnedMappingKind::kIslandRw) == YUKIIHOOK_C_MAPPING_ISLAND_RW);
static_assert(static_cast<uint32_t>(OwnedMappingKind::kArenaRw) == YUKIIHOOK_C_MAPPING_ARENA_RW);

static_assert(static_cast<uint32_t>(ImageEvent::kPreInit) == YUKIIHOOK_C_IMAGE_EVENT_PRE_INIT);
static_assert(static_cast<uint32_t>(ImageEvent::kPreUnmap) == YUKIIHOOK_C_IMAGE_EVENT_PRE_UNMAP);
static_assert(static_cast<uint32_t>(ImageEvent::kUnmapped) == YUKIIHOOK_C_IMAGE_EVENT_UNMAPPED);
static_assert(static_cast<uint32_t>(ImageEvent::kPreUnmapCheck) ==
              YUKIIHOOK_C_IMAGE_EVENT_PRE_UNMAP_CHECK);

static_assert(static_cast<uint32_t>(RecordOp::kInstall) == YUKIIHOOK_C_REC_INSTALL);
static_assert(static_cast<uint32_t>(RecordOp::kUninstall) == YUKIIHOOK_C_REC_UNINSTALL);
static_assert(static_cast<uint32_t>(RecordOp::kChainHook) == YUKIIHOOK_C_REC_CHAIN_HOOK);
static_assert(static_cast<uint32_t>(RecordOp::kChainUnhook) == YUKIIHOOK_C_REC_CHAIN_UNHOOK);
static_assert(static_cast<uint32_t>(RecordOp::kInstrument) == YUKIIHOOK_C_REC_INSTRUMENT);
static_assert(static_cast<uint32_t>(RecordOp::kAttach) == YUKIIHOOK_C_REC_ATTACH);
static_assert(static_cast<uint32_t>(RecordOp::kDetach) == YUKIIHOOK_C_REC_DETACH);
static_assert(static_cast<uint32_t>(RecordOp::kSymInstall) == YUKIIHOOK_C_REC_SYM_INSTALL);
static_assert(static_cast<uint32_t>(RecordOp::kSymUninstall) == YUKIIHOOK_C_REC_SYM_UNINSTALL);
static_assert(static_cast<uint32_t>(RecordOp::kTransaction) == YUKIIHOOK_C_REC_TRANSACTION);

static_assert(PatchFlags::kSingleWordAtomic == YUKIIHOOK_C_PATCH_FLAG_SINGLE_WORD_ATOMIC);
static_assert(PatchFlags::kQuiesced == YUKIIHOOK_C_PATCH_FLAG_QUIESCED);
static_assert(PatchFlags::kCrossPageSplit == YUKIIHOOK_C_PATCH_FLAG_CROSS_PAGE_SPLIT);
static_assert(ResolveFlags::kDefault == YUKIIHOOK_C_RESOLVE_DEFAULT);
static_assert(ResolveFlags::kAllowCloneSuffix == YUKIIHOOK_C_RESOLVE_ALLOW_CLONE_SUFFIX);
static_assert(ResolveFlags::kNoCache == YUKIIHOOK_C_RESOLVE_NO_CACHE);
static_assert(InstallFlags::kChainAppend == YUKIIHOOK_C_INSTALL_CHAIN_APPEND);
static_assert(InstallFlags::kAllowDeadInitCaves == YUKIIHOOK_C_INSTALL_ALLOW_DEAD_INIT_CAVES);
static_assert(InstallFlags::kAllowTangoMultithread == YUKIIHOOK_C_INSTALL_ALLOW_TANGO_MULTITHREAD);
static_assert(InstallFlags::kPenetrateForeignStub == YUKIIHOOK_C_INSTALL_PENETRATE_FOREIGN_STUB);
static_assert(ListenerFlags::kNoSimd == YUKIIHOOK_C_LISTENER_NO_SIMD);
static_assert(ListenerFlags::kUnignorable == YUKIIHOOK_C_LISTENER_UNIGNORABLE);
static_assert(ListenerFlags::kFilterTid == YUKIIHOOK_C_LISTENER_FILTER_TID);
static_assert(SlotFlags::kSafeReclaim == YUKIIHOOK_C_SLOT_SAFE_RECLAIM);
static_assert(SlotFlags::kNoReentrant == YUKIIHOOK_C_SLOT_NO_REENTRANT);
static_assert(SlotFlags::kThumbCallable == YUKIIHOOK_C_SLOT_THUMB_CALLABLE);
static_assert(SlotFlags::kChainAppend == YUKIIHOOK_C_SLOT_CHAIN_APPEND);
static_assert(ScanFlags::kDefaultCode == YUKIIHOOK_C_SCAN_DEFAULT_CODE);
static_assert(DecodeFlags::kDefault == YUKIIHOOK_C_DECODE_DEFAULT);
static_assert(BacktraceFlags::kDefault == YUKIIHOOK_C_BACKTRACE_DEFAULT);

template <typename HandleT>
void abandon_with_fork_defer(HandleT* handle, void (*abandon_fn)(HandleT*) noexcept,
                             void (*defer_fn)(HandleT*) noexcept) noexcept {
  if (handle == nullptr) return;
  detail::ForkOpGuard fork_guard(true);
  if (!fork_guard.ok()) {
    if (fork_guard.error() == YUKIIHOOK_C_FORK_IN_PROGRESS) {
      defer_fn(handle);
    }
    return;
  }
  abandon_fn(handle);
}

}  // namespace

extern "C" {

YUKIIHOOK_API uint32_t yukiihook_c_get_abi_version(void) YUKIIHOOK_C_NOEXCEPT {
  return YUKIIHOOK_C_ABI_VERSION;
}

YUKIIHOOK_API int32_t yukiihook_c_register_unwind_provider(
    const yukiihook_c_unwind_provider* provider) YUKIIHOOK_C_NOEXCEPT {
  if (provider == nullptr) return YUKIIHOOK_C_NULL_POINTER;
  if (provider->struct_size != sizeof(*provider) ||
      provider->version != YUKIIHOOK_C_UNWIND_PROVIDER_VERSION || provider->get_ip == nullptr ||
      provider->set_gr == nullptr || provider->set_ip == nullptr || provider->resume == nullptr)
    return YUKIIHOOK_C_INVALID_ARGUMENT;
#if defined(__linux__) && (YUKIIHOOK_ARCH_X64 || YUKIIHOOK_ARCH_X86)
  if (yukiihook::detail::symbol_monitor_active_on_current_thread() &&
      !yukiihook::detail::symbol_native_operation_allowed_on_current_thread()) {
    return YUKIIHOOK_C_CONCURRENT_UNSAFE;
  }
  yukiihook::detail::ForkOpGuard guard;
  if (!guard.ok()) return guard.error();
  const yukiihook::detail::UnwindProviderApi api{provider->get_ip, provider->set_gr,
                                                 provider->set_ip, provider->resume};
  yukiihook::detail::UnwindProviderError error{};
  if (yukiihook::detail::register_unwind_provider(api, &error)) return YUKIIHOOK_C_SUCCESS;
  switch (error) {
    case yukiihook::detail::UnwindProviderError::kBusy:
    case yukiihook::detail::UnwindProviderError::kCapacity:
    case yukiihook::detail::UnwindProviderError::kOutOfMemory:
      return yukiihook::detail::unwind_preflight_error(error);
    case yukiihook::detail::UnwindProviderError::kModuleUnavailable:
    case yukiihook::detail::UnwindProviderError::kLoaderFailure:
      return YUKIIHOOK_C_NOT_FOUND;
    default:
      return YUKIIHOOK_C_INVALID_ARGUMENT;
  }
#else
  return YUKIIHOOK_C_UNSUPPORTED_ARCHITECTURE;
#endif
}

YUKIIHOOK_API int yukiihook_c_has_feature(uint32_t feature) YUKIIHOOK_C_NOEXCEPT {
  if (feature == YUKIIHOOK_C_FEATURE_X64_ENGINE) {
    return YUKIIHOOK_ARCH_X64;
  }
  if (feature == YUKIIHOOK_C_FEATURE_X86_ENGINE) {
    return YUKIIHOOK_ARCH_X86;
  }
  // These describe engine protocols, not the current CPU or thread enablement.
  if (feature == YUKIIHOOK_C_FEATURE_CET_IBT_SUPPORT) {
    return YUKIIHOOK_ARCH_X64 || YUKIIHOOK_ARCH_X86;
  }
  if (feature == YUKIIHOOK_C_FEATURE_CET_SHSTK_SUPPORT ||
      feature == YUKIIHOOK_C_FEATURE_AVX_PRESERVATION) {
    // Intel dispatch always preserves the complete enabled XCR0 image. The SVE
    // option controls ARM state and does not disable Intel vector preservation.
    return YUKIIHOOK_ARCH_X64;
  }
  if (feature == YUKIIHOOK_C_FEATURE_ARM64_ENGINE || feature == YUKIIHOOK_C_FEATURE_PAUTH_LR ||
      feature == YUKIIHOOK_C_FEATURE_GCS_FULL_SUPPORT) {
    return YUKIIHOOK_ARCH_ARM64;
  }
  if (feature == YUKIIHOOK_C_FEATURE_SVE_PRESERVATION) {
    return (YUKIIHOOK_ARCH_ARM64 && YUKIIHOOK_ENABLE_SVE_PRESERVE) ? 1 : 0;
  }
  if (feature == YUKIIHOOK_C_FEATURE_ARM32_ENGINE ||
      feature == YUKIIHOOK_C_FEATURE_ARM32_DEFLECTOR) {
    return YUKIIHOOK_ARCH_ARM32;
  }
  if (feature == YUKIIHOOK_C_FEATURE_SAFE_RECLAIM_PROXY ||
      feature == YUKIIHOOK_C_FEATURE_CHAIN_SAFE_RECLAIM ||
      feature == YUKIIHOOK_C_FEATURE_FOREIGN_STUB_COEXIST ||
      feature == YUKIIHOOK_C_FEATURE_CALLER_LR_THUNK_TRANSLATION) {
    return YUKIIHOOK_ARCH_SUPPORTED;
  }
  if (feature == YUKIIHOOK_C_FEATURE_INSTRUMENT) {
    return (YUKIIHOOK_ARCH_SUPPORTED && YUKIIHOOK_ENABLE_INSTRUMENT) ? 1 : 0;
  }
  if (feature == YUKIIHOOK_C_FEATURE_INVOCATION_LISTENER ||
      feature == YUKIIHOOK_C_FEATURE_LISTENER_SHORT_CIRCUIT) {
    return (YUKIIHOOK_ARCH_SUPPORTED && YUKIIHOOK_ENABLE_LISTENER) ? 1 : 0;
  }
  if (feature == YUKIIHOOK_C_FEATURE_TRAP_HOOK) {
    return (YUKIIHOOK_ARCH_SUPPORTED && YUKIIHOOK_ENABLE_TRAP_FALLBACK) ? 1 : 0;
  }
  if (feature == YUKIIHOOK_C_FEATURE_SLOT_INTERCEPTOR) {
    return (YUKIIHOOK_ARCH_SUPPORTED && YUKIIHOOK_ENABLE_SLOT_INTERCEPTOR) ? 1 : 0;
  }
  if (feature == YUKIIHOOK_C_FEATURE_SYMBOL_EXTENDED) {
    return (YUKIIHOOK_ARCH_SUPPORTED && YUKIIHOOK_ENABLE_SYMBOL_HOOK && YUKIIHOOK_ENABLE_LISTENER &&
            YUKIIHOOK_ENABLE_INSTRUMENT)
               ? 1
               : 0;
  }
  if (feature == YUKIIHOOK_C_FEATURE_LINKER_API_BASELINE) {
    return YUKIIHOOK_ENABLE_SYMBOL_HOOK ? 1 : 0;
  }
  if (feature == YUKIIHOOK_C_FEATURE_DEAD_INIT_CAVES) {
    return (YUKIIHOOK_ARCH_SUPPORTED && YUKIIHOOK_ENABLE_SYMBOL_HOOK) ? 1 : 0;
  }
  if (feature == YUKIIHOOK_C_FEATURE_HOOK_CHAIN || feature == YUKIIHOOK_C_FEATURE_THUNK_FOLLOWING ||
      feature == YUKIIHOOK_C_FEATURE_CLOSURE_HOOK ||
      feature == YUKIIHOOK_C_FEATURE_WHOLE_FUNC_RELOC ||
      feature == YUKIIHOOK_C_FEATURE_NONLEAF_WHOLE_FUNC ||
      feature == YUKIIHOOK_C_FEATURE_CROSS_DSO_ELF_GAPS ||
      feature == YUKIIHOOK_C_FEATURE_QUIESCE_PC_MIGRATION) {
    return YUKIIHOOK_ARCH_SUPPORTED;
  }
  if (feature == YUKIIHOOK_C_FEATURE_SYSTEM_PRE_UNMAP) {
#if defined(__ANDROID__)
    return (YUKIIHOOK_ARCH_SUPPORTED && YUKIIHOOK_ENABLE_SYMBOL_HOOK) ? 1 : 0;
#else
    return 0;
#endif
  }
  if (feature == YUKIIHOOK_C_FEATURE_BACKTRACER) {
#if (YUKIIHOOK_ARCH_SUPPORTED || YUKIIHOOK_ARCH_X64 || YUKIIHOOK_ARCH_X86) && \
    YUKIIHOOK_ENABLE_BACKTRACER
    return 1;
#else
    return 0;
#endif
  }
  if (feature == YUKIIHOOK_C_FEATURE_GNU_DEBUGDATA) {
    return (YUKIIHOOK_ENABLE_SYMBOL_RESOLVER && YUKIIHOOK_ENABLE_DEBUGDATA_XZ) ? 1 : 0;
  }
  if (feature == YUKIIHOOK_C_FEATURE_FLIGHT_RECORDER) return YUKIIHOOK_ENABLE_RECORDER ? 1 : 0;
  if (feature == YUKIIHOOK_C_FEATURE_SIGNAL_GUARD) return YUKIIHOOK_ENABLE_SIG_GUARD ? 1 : 0;
  if (feature == YUKIIHOOK_C_FEATURE_PATTERN_SCAN) return YUKIIHOOK_ENABLE_PATTERN_SCAN ? 1 : 0;
  if (feature == YUKIIHOOK_C_FEATURE_SYMBOL_HOOK) {
    return YUKIIHOOK_ENABLE_SYMBOL_HOOK ? 1 : 0;
  }
  if (feature == YUKIIHOOK_C_FEATURE_SYMBOL_RESOLVER ||
      feature == YUKIIHOOK_C_FEATURE_SYMBOL_INTROSPECTION ||
      feature == YUKIIHOOK_C_FEATURE_IFUNC_RESOLUTION ||
      feature == YUKIIHOOK_C_FEATURE_CLONE_SUFFIX_RESOLVE ||
      feature == YUKIIHOOK_C_FEATURE_APK_DIRECT_ELF ||
      feature == YUKIIHOOK_C_FEATURE_ELF_SYMTAB_CACHE) {
    return YUKIIHOOK_ENABLE_SYMBOL_RESOLVER ? 1 : 0;
  }
  switch (feature) {
    case YUKIIHOOK_C_FEATURE_USERSPACE_BACKEND:
    case YUKIIHOOK_C_FEATURE_KERNEL_BACKEND_INTERFACE:
    case YUKIIHOOK_C_FEATURE_COW_PAGE_DISCARD:
    case YUKIIHOOK_C_FEATURE_EH_FRAME_BOUNDS:
    case YUKIIHOOK_C_FEATURE_DIAGNOSTICS:
    case YUKIIHOOK_C_FEATURE_RECLAIM_POLICY:
    case YUKIIHOOK_C_FEATURE_BACKEND_CAPABILITIES:
    case YUKIIHOOK_C_FEATURE_IMAGE_PROVIDER:
    case YUKIIHOOK_C_FEATURE_OWNED_MAPPINGS:
    case YUKIIHOOK_C_FEATURE_TRANSACTIONS:
    case YUKIIHOOK_C_FEATURE_POOL_POLICY:
    case YUKIIHOOK_C_FEATURE_XOM_SUPPORT:
    case YUKIIHOOK_C_FEATURE_FORK_SAFETY:
    case YUKIIHOOK_C_FEATURE_IDLE_STORAGE:
      return 1;
    case YUKIIHOOK_C_FEATURE_SELF_CONTAINED_RUNTIME:
      return yukiihook::raw_sys::kHasRawSyscalls && !yukiihook::sig_guard::recovery_uses_libc();
    case YUKIIHOOK_C_FEATURE_GCS_DETECTION:
    case YUKIIHOOK_C_FEATURE_PAC_CANONICALIZE:
      return YUKIIHOOK_ARCH_ARM64 || YUKIIHOOK_ARCH_ARM32;
    default:
      return 0;
  }
}

YUKIIHOOK_API const char* yukiihook_c_error_name(int32_t error) YUKIIHOOK_C_NOEXCEPT {
  switch (error) {
    case YUKIIHOOK_C_SUCCESS:
      return "success";
    case YUKIIHOOK_C_INVALID_ARGUMENT:
      return "invalid_argument";
    case YUKIIHOOK_C_NULL_POINTER:
      return "null_pointer";
    case YUKIIHOOK_C_UNSUPPORTED_ARCHITECTURE:
      return "unsupported_architecture";
    case YUKIIHOOK_C_UNSUPPORTED_INSTRUCTION:
      return "unsupported_instruction";
    case YUKIIHOOK_C_OVERLAPPING_LITERAL:
      return "overlapping_literal";
    case YUKIIHOOK_C_UNREACHABLE_BRANCH:
      return "unreachable_branch";
    case YUKIIHOOK_C_INSUFFICIENT_CAPACITY:
      return "insufficient_capacity";
    case YUKIIHOOK_C_NO_TRAMPOLINE_MAPPING:
      return "no_trampoline_mapping";
    case YUKIIHOOK_C_TRAMPOLINE_PROTECTION:
      return "trampoline_protection";
    case YUKIIHOOK_C_PATCH_REJECTED:
      return "patch_rejected";
    case YUKIIHOOK_C_SYMBOL_TOO_SHORT:
      return "symbol_too_short";
    case YUKIIHOOK_C_INTERIOR_BRANCH_TARGET:
      return "interior_branch_target";
    case YUKIIHOOK_C_CONCURRENT_UNSAFE:
      return "concurrent_unsafe";
    case YUKIIHOOK_C_OVERLAPPING_TARGET:
      return "overlapping_target";
    case YUKIIHOOK_C_ALREADY_HOOKED:
      return "already_hooked";
    case YUKIIHOOK_C_NOT_FOUND:
      return "not_found";
    case YUKIIHOOK_C_INDETERMINATE:
      return "indeterminate";
    case YUKIIHOOK_C_OUT_OF_MEMORY:
      return "out_of_memory";
    case YUKIIHOOK_C_PERMISSION_DENIED:
      return "permission_denied";
    case YUKIIHOOK_C_GCS_INCOMPATIBLE:
      return "gcs_incompatible";
    case YUKIIHOOK_C_FEATURE_DISABLED:
      return "feature_disabled";
    case YUKIIHOOK_C_FORK_IN_PROGRESS:
      return "fork_in_progress";
    case YUKIIHOOK_C_FORK_CHILD_UNAVAILABLE:
      return "fork_child_unavailable";
    case YUKIIHOOK_C_UNSUPPORTED_PLATFORM:
      return "unsupported_platform";
    default:
      return "unknown";
  }
}

YUKIIHOOK_API void yukiihook_c_install_options_init_sized(yukiihook_c_install_options* options,
                                                          size_t size) YUKIIHOOK_C_NOEXCEPT {
  constexpr size_t prefix = offsetof(yukiihook_c_install_options, diagnostics);
  if (options == nullptr || (size != prefix && size != sizeof(*options))) return;
  yukiihook_c_install_options defaults{};
  defaults.struct_size = static_cast<uint32_t>(size);
  defaults.flags = YUKIIHOOK_C_INSTALL_PREFER_RELATIVE;
  std::memcpy(options, &defaults, size);
}

// The unsized symbol is bound to the layout in the first published header.
#undef yukiihook_c_install_options_init
YUKIIHOOK_API void yukiihook_c_install_options_init(yukiihook_c_install_options* options) noexcept {
  constexpr size_t v1_size = offsetof(yukiihook_c_install_options, diagnostics) +
                             sizeof(decltype(yukiihook_c_install_options::diagnostics));
  yukiihook_c_install_options_init_sized(options, v1_size);
}

static inline void ensure_public_userspace_patch_registered() noexcept {
  yukiihook::detail::register_public_userspace_patch_fn(&yukiihook_c_userspace_patch_checked);
}

struct PublicUserspacePatchRegistrar {
  PublicUserspacePatchRegistrar() noexcept { ensure_public_userspace_patch_registered(); }
};
const PublicUserspacePatchRegistrar g_public_userspace_patch_registrar{};

YUKIIHOOK_API int32_t yukiihook_c_set_backend(const yukiihook_c_patch_backend* backend)
    YUKIIHOOK_C_NOEXCEPT {
  ensure_public_userspace_patch_registered();
  yukiihook::detail::ForkOpGuard fork_guard;
  if (!fork_guard.ok()) return fork_guard.error();
  return yukiihook::detail::set_active_backend(backend);
}

YUKIIHOOK_API int32_t yukiihook_c_get_backend(yukiihook_c_patch_backend* out_backend)
    YUKIIHOOK_C_NOEXCEPT {
  ensure_public_userspace_patch_registered();
  yukiihook::detail::ForkOpGuard fork_guard;
  if (!fork_guard.ok()) return fork_guard.error();
  return yukiihook::detail::get_active_backend(out_backend);
}

YUKIIHOOK_API uint8_t yukiihook_c_userspace_patch_checked(uintptr_t addr, const void* expected,
                                                          const void* replacement, size_t len,
                                                          uint32_t flags,
                                                          void* user_data) YUKIIHOOK_C_NOEXCEPT {
  yukiihook::detail::ForkOpGuard fork_guard(true);
  if (!fork_guard.ok()) return YUKIIHOOK_C_PATCH_RESULT_REJECTED;
  return yukiihook::detail::userspace_patch_checked(addr, expected, replacement, len, flags,
                                                    user_data);
}

YUKIIHOOK_API uint8_t yukiihook_c_userspace_discard_cow(uintptr_t addr, const void* patched,
                                                        const void* saved, size_t len,
                                                        void* user_data) YUKIIHOOK_C_NOEXCEPT {
  yukiihook::detail::ForkOpGuard fork_guard(true);
  if (!fork_guard.ok()) return YUKIIHOOK_C_PATCH_RESULT_REJECTED;
  return yukiihook::detail::userspace_discard_cow(addr, patched, saved, len, user_data);
}

static bool is_valid_install_options_size(uint32_t opt_size) noexcept {
  return opt_size == offsetof(yukiihook_c_install_options, diagnostics) ||
         opt_size == sizeof(yukiihook_c_install_options);
}

static bool copy_valid_install_options(const yukiihook_c_install_options* options,
                                       yukiihook_c_install_options* out,
                                       uint32_t* size_out = nullptr) noexcept {
  if (options == nullptr || out == nullptr) return false;
  uint32_t opt_size = 0U;
  std::memcpy(&opt_size, static_cast<const void*>(options), sizeof(opt_size));
  if (!is_valid_install_options_size(opt_size)) return false;
  *out = {};
  std::memcpy(out, static_cast<const void*>(options), opt_size);
  if (size_out != nullptr) *size_out = opt_size;
  return true;
}

static void write_early_install_diag(const yukiihook_c_install_options* options, int32_t error,
                                     uint32_t stage) noexcept {
  yukiihook_c_install_options local{};
  uint32_t opt_size = 0U;
  if (!copy_valid_install_options(options, &local, &opt_size) ||
      opt_size != sizeof(yukiihook_c_install_options) || local.diagnostics == nullptr) {
    return;
  }
  uint32_t diag_size = 0U;
  std::memcpy(&diag_size, static_cast<const void*>(local.diagnostics), sizeof(diag_size));
  if (diag_size != sizeof(yukiihook_c_install_diagnostics)) return;
  *local.diagnostics = {};
  local.diagnostics->struct_size = diag_size;
  local.diagnostics->error = error;
  local.diagnostics->stage = stage;
}

static bool should_preserve_out_original(const yukiihook_c_install_options* options,
                                         void** out_original) noexcept {
  yukiihook_c_install_options local{};
  if (out_original == nullptr || !copy_valid_install_options(options, &local)) return false;
  return out_original == local.pre_publish_trampoline_slot ||
         out_original == local.pre_publish_entry_slot;
}

static int32_t install_direct_common(void* target, void* replacement, bool is_closure,
                                     void* user_data, const yukiihook_c_install_options* options,
                                     void** out_original, yukiihook_c_hook** out_hook,
                                     uintptr_t caller_pc) noexcept {
  ensure_public_userspace_patch_registered();
  const bool preserve_orig_slot = should_preserve_out_original(options, out_original);
  if (out_original != nullptr && !preserve_orig_slot) *out_original = nullptr;
  if (out_hook != nullptr) *out_hook = nullptr;
  if (out_hook == nullptr || target == nullptr || replacement == nullptr) {
    write_early_install_diag(options, YUKIIHOOK_C_NULL_POINTER, YUKIIHOOK_C_STAGE_VALIDATE);
    return YUKIIHOOK_C_NULL_POINTER;
  }
  yukiihook::detail::ForkOpGuard fork_guard;
  if (!fork_guard.ok()) {
    write_early_install_diag(options, fork_guard.error(), YUKIIHOOK_C_STAGE_VALIDATE);
    return fork_guard.error();
  }

#if defined(__linux__) && (YUKIIHOOK_ARCH_X64 || YUKIIHOOK_ARCH_X86)
  if (!yukiihook::detail::unwind_providers_ready() &&
      yukiihook::detail::symbol_monitor_active_on_current_thread() &&
      !yukiihook::detail::symbol_native_operation_allowed_on_current_thread()) {
    write_early_install_diag(options, YUKIIHOOK_C_CONCURRENT_UNSAFE, YUKIIHOOK_C_STAGE_VALIDATE);
    return YUKIIHOOK_C_CONCURRENT_UNSAFE;
  }
  yukiihook::detail::UnwindProviderError provider_error{};
  if (!yukiihook::detail::prepare_unwind_providers_if_needed(&provider_error)) {
    const int32_t rc = yukiihook::detail::unwind_preflight_error(provider_error);
    write_early_install_diag(options, rc, YUKIIHOOK_C_STAGE_VALIDATE);
    return rc;
  }
#endif

  yukiihook_c_hook* record = yukiihook::detail::alloc_hook_handle();
  if (record == nullptr) {
    write_early_install_diag(options, YUKIIHOOK_C_OUT_OF_MEMORY,
                             YUKIIHOOK_C_STAGE_ALLOC_TRAMPOLINE);
    return YUKIIHOOK_C_OUT_OF_MEMORY;
  }

  const int32_t rc =
      is_closure ? yukiihook::detail::install_closure_direct(
                       target, replacement, user_data, options, record, out_original, caller_pc)
                 : yukiihook::detail::install_direct(target, replacement, options, record,
                                                     out_original, caller_pc);
  if (rc != YUKIIHOOK_C_SUCCESS) {
    bool retained = record->phase == yukiihook::detail::HookPhase::Indeterminate;
#if defined(__linux__) && (YUKIIHOOK_ARCH_X64 || YUKIIHOOK_ARCH_X86)
    // Failed publication can retain an original callable pending retirement.
    retained = retained || record->intel_state != nullptr;
#endif
    if (retained) {
      *out_hook = record;
      if (out_original != nullptr && !preserve_orig_slot) {
        __atomic_store_n(out_original, record->original, __ATOMIC_RELEASE);
      }
    } else {
      yukiihook::detail::free_hook_handle(record);
    }
    return rc;
  }
  *out_hook = record;
  return YUKIIHOOK_C_SUCCESS;
}

YUKIIHOOK_API int32_t yukiihook_c_hook_install(void* target, void* replacement,
                                               const yukiihook_c_install_options* options,
                                               void** out_original,
                                               yukiihook_c_hook** out_hook) YUKIIHOOK_C_NOEXCEPT {
  const uintptr_t caller_pc =
      yukiihook::strip_pac_insn_ptr(reinterpret_cast<uintptr_t>(__builtin_return_address(0)));
  return install_direct_common(target, replacement, false, nullptr, options, out_original, out_hook,
                               caller_pc);
}

YUKIIHOOK_API int32_t yukiihook_c_hook_uninstall(yukiihook_c_hook* hook,
                                                 uint32_t unhook_mode) YUKIIHOOK_C_NOEXCEPT {
  if (hook == nullptr) return YUKIIHOOK_C_NULL_POINTER;
  yukiihook::detail::ForkOpGuard fork_guard;
  if (!fork_guard.ok()) return fork_guard.error();
  const uintptr_t caller_pc =
      yukiihook::strip_pac_insn_ptr(reinterpret_cast<uintptr_t>(__builtin_return_address(0)));
  const int32_t rc = yukiihook::detail::uninstall_direct(hook, unhook_mode, caller_pc);
  if (rc == YUKIIHOOK_C_SUCCESS) yukiihook::detail::free_hook_handle(hook);
  return rc;
}

YUKIIHOOK_API void yukiihook_c_hook_abandon(yukiihook_c_hook* hook) YUKIIHOOK_C_NOEXCEPT {
  abandon_with_fork_defer(hook, &yukiihook::detail::abandon_direct,
                          &yukiihook::detail::enqueue_deferred_abandon_hook);
}

YUKIIHOOK_API int32_t yukiihook_c_hook_status_query(
    const yukiihook_c_hook* hook, yukiihook_c_hook_status* out_status) YUKIIHOOK_C_NOEXCEPT {
  return yukiihook::detail::query_hook_status(hook, out_status);
}

YUKIIHOOK_API int32_t yukiihook_c_chain_hook(void* target, void* replacement,
                                             const yukiihook_c_install_options* options,
                                             void** out_original) YUKIIHOOK_C_NOEXCEPT {
  ensure_public_userspace_patch_registered();
  yukiihook::detail::ForkOpGuard fork_guard;
  if (!fork_guard.ok()) {
    if (out_original != nullptr && !should_preserve_out_original(options, out_original)) {
      *out_original = nullptr;
    }
    write_early_install_diag(options, fork_guard.error(), YUKIIHOOK_C_STAGE_VALIDATE);
    return fork_guard.error();
  }
  const uintptr_t caller_pc =
      yukiihook::strip_pac_insn_ptr(reinterpret_cast<uintptr_t>(__builtin_return_address(0)));
  return yukiihook::detail::chain_hook_install(target, replacement, options, out_original, false,
                                               caller_pc);
}

YUKIIHOOK_API int32_t yukiihook_c_chain_unhook(void* target, void* replacement,
                                               uint32_t unhook_mode) YUKIIHOOK_C_NOEXCEPT {
  yukiihook::detail::ForkOpGuard fork_guard;
  if (!fork_guard.ok()) return fork_guard.error();
  const uintptr_t caller_pc =
      yukiihook::strip_pac_insn_ptr(reinterpret_cast<uintptr_t>(__builtin_return_address(0)));
  return yukiihook::detail::chain_hook_uninstall(target, replacement, unhook_mode, caller_pc);
}

YUKIIHOOK_API void yukiihook_c_drain_retired(int force) YUKIIHOOK_C_NOEXCEPT {
  yukiihook::detail::ForkOpGuard fork_guard;
  if (!fork_guard.ok()) return;
  yukiihook::detail::drain_retired_state(force != 0);
}

YUKIIHOOK_API int yukiihook_c_is_idle(void) YUKIIHOOK_C_NOEXCEPT {
  yukiihook::detail::ForkOpGuard fork_guard;
  if (!fork_guard.ok()) return 0;
  return yukiihook::detail::engine_is_idle() ? 1 : 0;
}

YUKIIHOOK_API int32_t yukiihook_c_trim_idle_storage(void) YUKIIHOOK_C_NOEXCEPT {
  return yukiihook::detail::engine_trim_idle_storage();
}

YUKIIHOOK_API int32_t yukiihook_c_set_reclaim_policy(const yukiihook_c_reclaim_policy* policy)
    YUKIIHOOK_C_NOEXCEPT {
  yukiihook::detail::ForkOpGuard fork_guard;
  if (!fork_guard.ok()) return fork_guard.error();
  return yukiihook::detail::set_reclaim_policy(policy);
}

YUKIIHOOK_API int32_t yukiihook_c_get_reclaim_policy(yukiihook_c_reclaim_policy* out_policy)
    YUKIIHOOK_C_NOEXCEPT {
  return yukiihook::detail::get_reclaim_policy(out_policy);
}

YUKIIHOOK_API int32_t yukiihook_c_instrument_install(
    void* address, yukiihook_c_instrument_fn callback, void* user_data,
    const yukiihook_c_install_options* options, yukiihook_c_hook** out_hook) YUKIIHOOK_C_NOEXCEPT {
#if !YUKIIHOOK_ENABLE_INSTRUMENT
  (void)address;
  (void)callback;
  (void)user_data;
  if (out_hook != nullptr) *out_hook = nullptr;
  write_early_install_diag(options, YUKIIHOOK_C_FEATURE_DISABLED, YUKIIHOOK_C_STAGE_VALIDATE);
  return YUKIIHOOK_C_FEATURE_DISABLED;
#else
  ensure_public_userspace_patch_registered();
  const uintptr_t caller_pc =
      yukiihook::strip_pac_insn_ptr(reinterpret_cast<uintptr_t>(__builtin_return_address(0)));
  if (out_hook != nullptr) *out_hook = nullptr;
  if (out_hook == nullptr || address == nullptr || callback == nullptr) {
    write_early_install_diag(options, YUKIIHOOK_C_NULL_POINTER, YUKIIHOOK_C_STAGE_VALIDATE);
    return YUKIIHOOK_C_NULL_POINTER;
  }
  yukiihook::detail::ForkOpGuard fork_guard;
  if (!fork_guard.ok()) {
    write_early_install_diag(options, fork_guard.error(), YUKIIHOOK_C_STAGE_VALIDATE);
    return fork_guard.error();
  }

  yukiihook_c_hook* record = yukiihook::detail::alloc_hook_handle();
  if (record == nullptr) {
    write_early_install_diag(options, YUKIIHOOK_C_OUT_OF_MEMORY,
                             YUKIIHOOK_C_STAGE_ALLOC_TRAMPOLINE);
    return YUKIIHOOK_C_OUT_OF_MEMORY;
  }

  const int32_t rc = yukiihook::detail::install_instrument(address, callback, user_data, options,
                                                           record, caller_pc);
  if (rc != YUKIIHOOK_C_SUCCESS) {
    bool retained = record->phase == yukiihook::detail::HookPhase::Indeterminate;
#if defined(__linux__) && (YUKIIHOOK_ARCH_X64 || YUKIIHOOK_ARCH_X86)
    retained = retained || record->intel_state != nullptr;
#endif
    if (retained) {
      *out_hook = record;
    } else {
      yukiihook::detail::free_hook_handle(record);
    }
    return rc;
  }
  *out_hook = record;
  return YUKIIHOOK_C_SUCCESS;
#endif
}

YUKIIHOOK_API void yukiihook_c_symbol_hook_options_init_sized(
    yukiihook_c_symbol_hook_options* options, size_t size) YUKIIHOOK_C_NOEXCEPT {
  constexpr size_t prefix = offsetof(yukiihook_c_symbol_hook_options, sym_version);
  if (options == nullptr || (size != prefix && size != sizeof(*options))) return;
  yukiihook_c_symbol_hook_options defaults{};
  defaults.struct_size = static_cast<uint32_t>(size);
  defaults.flags = YUKIIHOOK_C_SYM_HOOK_AUTO_REHOOK;
  std::memcpy(options, &defaults, size);
}

// The unsized symbol is bound to the layout in the first published header.
#undef yukiihook_c_symbol_hook_options_init
YUKIIHOOK_API void yukiihook_c_symbol_hook_options_init(
    yukiihook_c_symbol_hook_options* options) noexcept {
  constexpr size_t v1_size = offsetof(yukiihook_c_symbol_hook_options, reserved) +
                             sizeof(yukiihook_c_symbol_hook_options::reserved);
  yukiihook_c_symbol_hook_options_init_sized(options, v1_size);
}

static bool copy_valid_symbol_options(const yukiihook_c_symbol_hook_options* options,
                                      yukiihook_c_symbol_hook_options* out) noexcept {
  if (options == nullptr || out == nullptr) return false;
  uint32_t sym_size = 0U;
  std::memcpy(&sym_size, static_cast<const void*>(options), sizeof(sym_size));
  constexpr size_t kV1BaseSymOpts = offsetof(yukiihook_c_symbol_hook_options, sym_version);
  if (sym_size != kV1BaseSymOpts && sym_size != sizeof(yukiihook_c_symbol_hook_options))
    return false;
  *out = {};
  std::memcpy(out, static_cast<const void*>(options), sym_size);
  return true;
}

static int32_t fail_symbol_install_early(const yukiihook_c_symbol_hook_options* options,
                                         void** out_original, yukiihook_c_symbol_hook** out_handle,
                                         int32_t error) noexcept {
  yukiihook_c_symbol_hook_options local_sym{};
  const bool valid_sym = copy_valid_symbol_options(options, &local_sym);
  const bool preserve_orig =
      valid_sym && should_preserve_out_original(local_sym.install_options, out_original);
  if (out_original != nullptr && !preserve_orig) *out_original = nullptr;
  if (out_handle != nullptr) *out_handle = nullptr;
  if (valid_sym) {
    write_early_install_diag(local_sym.install_options, error, YUKIIHOOK_C_STAGE_VALIDATE);
  }
  return error;
}

YUKIIHOOK_API int32_t
yukiihook_c_symbol_hook_install(const char* lib_name, const char* sym_name, void* replacement,
                                const yukiihook_c_symbol_hook_options* options, void** out_original,
                                yukiihook_c_symbol_hook** out_handle) YUKIIHOOK_C_NOEXCEPT {
#if !YUKIIHOOK_ENABLE_SYMBOL_HOOK
  (void)lib_name;
  (void)sym_name;
  (void)replacement;
  return fail_symbol_install_early(options, out_original, out_handle, YUKIIHOOK_C_FEATURE_DISABLED);
#else
  ensure_public_userspace_patch_registered();
  yukiihook::detail::ForkOpGuard fork_guard;
  if (!fork_guard.ok()) {
    return fail_symbol_install_early(options, out_original, out_handle, fork_guard.error());
  }
  const uintptr_t caller_pc =
      yukiihook::strip_pac_insn_ptr(reinterpret_cast<uintptr_t>(__builtin_return_address(0)));
  return yukiihook::detail::symbol_hook_install(lib_name, sym_name, replacement, options,
                                                out_original, out_handle, caller_pc);
#endif
}

YUKIIHOOK_API int32_t yukiihook_c_symbol_hook_install_closure(
    const char* lib_name, const char* sym_name, void* replacement, void* hook_user_data,
    const yukiihook_c_symbol_hook_options* options, void** out_original,
    yukiihook_c_symbol_hook** out_handle) YUKIIHOOK_C_NOEXCEPT {
#if !YUKIIHOOK_ENABLE_SYMBOL_HOOK
  (void)lib_name;
  (void)sym_name;
  (void)replacement;
  (void)hook_user_data;
  return fail_symbol_install_early(options, out_original, out_handle, YUKIIHOOK_C_FEATURE_DISABLED);
#else
  ensure_public_userspace_patch_registered();
  yukiihook::detail::ForkOpGuard fork_guard;
  if (!fork_guard.ok()) {
    return fail_symbol_install_early(options, out_original, out_handle, fork_guard.error());
  }
  const uintptr_t caller_pc =
      yukiihook::strip_pac_insn_ptr(reinterpret_cast<uintptr_t>(__builtin_return_address(0)));
  return yukiihook::detail::symbol_hook_install_closure(lib_name, sym_name, replacement,
                                                        hook_user_data, options, out_original,
                                                        out_handle, caller_pc);
#endif
}

YUKIIHOOK_API int32_t yukiihook_c_symbol_attach(
    const char* lib_name, const char* sym_name, const yukiihook_c_invocation_listener* listener,
    const yukiihook_c_symbol_hook_options* options,
    yukiihook_c_symbol_hook** out_handle) YUKIIHOOK_C_NOEXCEPT {
#if !YUKIIHOOK_ENABLE_SYMBOL_HOOK || !YUKIIHOOK_ENABLE_LISTENER
  (void)lib_name;
  (void)sym_name;
  (void)listener;
  return fail_symbol_install_early(options, nullptr, out_handle, YUKIIHOOK_C_FEATURE_DISABLED);
#else
  ensure_public_userspace_patch_registered();
  yukiihook::detail::ForkOpGuard fork_guard;
  if (!fork_guard.ok()) {
    return fail_symbol_install_early(options, nullptr, out_handle, fork_guard.error());
  }
  const uintptr_t caller_pc =
      yukiihook::strip_pac_insn_ptr(reinterpret_cast<uintptr_t>(__builtin_return_address(0)));
  return yukiihook::detail::symbol_attach(lib_name, sym_name, listener, options, out_handle,
                                          caller_pc);
#endif
}

YUKIIHOOK_API int32_t
yukiihook_c_symbol_instrument(const char* lib_name, const char* sym_name, size_t offset_bytes,
                              yukiihook_c_instrument_fn callback, void* instrument_user_data,
                              const yukiihook_c_symbol_hook_options* options,
                              yukiihook_c_symbol_hook** out_handle) YUKIIHOOK_C_NOEXCEPT {
#if !YUKIIHOOK_ENABLE_SYMBOL_HOOK || !YUKIIHOOK_ENABLE_INSTRUMENT
  (void)lib_name;
  (void)sym_name;
  (void)offset_bytes;
  (void)callback;
  (void)instrument_user_data;
  return fail_symbol_install_early(options, nullptr, out_handle, YUKIIHOOK_C_FEATURE_DISABLED);
#else
  ensure_public_userspace_patch_registered();
  yukiihook::detail::ForkOpGuard fork_guard;
  if (!fork_guard.ok()) {
    return fail_symbol_install_early(options, nullptr, out_handle, fork_guard.error());
  }
  const uintptr_t caller_pc =
      yukiihook::strip_pac_insn_ptr(reinterpret_cast<uintptr_t>(__builtin_return_address(0)));
  return yukiihook::detail::symbol_instrument(lib_name, sym_name, offset_bytes, callback,
                                              instrument_user_data, options, out_handle, caller_pc);
#endif
}

YUKIIHOOK_API int32_t yukiihook_c_symbol_hook_uninstall(yukiihook_c_symbol_hook* handle,
                                                        uint32_t unhook_mode) YUKIIHOOK_C_NOEXCEPT {
  yukiihook::detail::ForkOpGuard fork_guard;
  if (!fork_guard.ok()) return fork_guard.error();
  const uintptr_t caller_pc =
      yukiihook::strip_pac_insn_ptr(reinterpret_cast<uintptr_t>(__builtin_return_address(0)));
  return yukiihook::detail::symbol_hook_uninstall(handle, unhook_mode, caller_pc);
}

YUKIIHOOK_API int32_t yukiihook_c_symbol_hook_status_query(
    const yukiihook_c_symbol_hook* handle,
    yukiihook_c_symbol_hook_status* out_status) YUKIIHOOK_C_NOEXCEPT {
  yukiihook::detail::ForkOpGuard fork_guard;
  if (!fork_guard.ok()) return fork_guard.error();
  return yukiihook::detail::symbol_hook_status_query(handle, out_status);
}

YUKIIHOOK_API void yukiihook_c_linker_monitor_shutdown(void) YUKIIHOOK_C_NOEXCEPT {
  yukiihook::detail::ForkOpGuard fork_guard;
  if (!fork_guard.ok()) return;
  yukiihook::detail::linker_monitor_shutdown();
}

YUKIIHOOK_API int32_t yukiihook_c_set_pool_policy(const yukiihook_c_pool_policy* policy)
    YUKIIHOOK_C_NOEXCEPT {
  yukiihook::detail::ForkOpGuard fork_guard;
  if (!fork_guard.ok()) return fork_guard.error();
  return yukiihook::set_pool_policy_internal(policy);
}

YUKIIHOOK_API int32_t yukiihook_c_get_pool_policy(yukiihook_c_pool_policy* out_policy)
    YUKIIHOOK_C_NOEXCEPT {
  yukiihook::detail::ForkOpGuard fork_guard;
  if (!fork_guard.ok()) return fork_guard.error();
  return yukiihook::get_pool_policy_internal(out_policy);
}

YUKIIHOOK_API int32_t yukiihook_c_enumerate_owned_mappings(yukiihook_c_owned_mapping* out_records,
                                                           size_t capacity,
                                                           size_t* out_total) YUKIIHOOK_C_NOEXCEPT {
  yukiihook::detail::ForkOpGuard fork_guard;
  if (!fork_guard.ok()) {
    if (out_total != nullptr) *out_total = 0U;
    return fork_guard.error();
  }
  return yukiihook::enumerate_owned_mappings_internal(out_records, capacity, out_total);
}

YUKIIHOOK_API int32_t yukiihook_c_set_image_provider(const yukiihook_c_image_provider* provider)
    YUKIIHOOK_C_NOEXCEPT {
  yukiihook::detail::ForkOpGuard fork_guard;
  if (!fork_guard.ok()) return fork_guard.error();
  return yukiihook::image_provider_detail::set_provider(provider);
}

YUKIIHOOK_API int32_t yukiihook_c_notify_image_event(
    uint32_t event, const yukiihook_c_image_view* view) YUKIIHOOK_C_NOEXCEPT {
  yukiihook::detail::ForkOpGuard fork_guard;
  if (!fork_guard.ok()) return fork_guard.error();
  return yukiihook::detail::symbol_notify_image_event(event, view);
}

static void fill_c_symbol_info(const yukiihook::elf_sym::ResolvedSymbol& sym,
                               yukiihook_c_symbol_info* out_info) noexcept {
  const uint32_t sz = out_info->struct_size;
  memset(out_info, 0, sizeof(*out_info));
  out_info->struct_size = sz;
  out_info->sym_type = sym.sym_type;
  out_info->address = sym.address;
  out_info->symbol_size = sym.symbol_size;
  out_info->load_bias = sym.load_bias;
  out_info->instance_token = sym.instance_token;
  out_info->is_ifunc = sym.is_ifunc ? 1U : 0U;
  out_info->is_variant_pcs = sym.is_variant_pcs ? 1U : 0U;
  memcpy(out_info->resolved_object, sym.resolved_object, sizeof(out_info->resolved_object));
}

YUKIIHOOK_API int32_t
yukiihook_c_resolve_symbol(const char* lib_name, const char* sym_name, const char* sym_version,
                           uint32_t flags, yukiihook_c_symbol_info* out_info) YUKIIHOOK_C_NOEXCEPT {
#if !YUKIIHOOK_ENABLE_SYMBOL_RESOLVER
  (void)lib_name;
  (void)sym_name;
  (void)sym_version;
  (void)flags;
  (void)out_info;
  return YUKIIHOOK_C_FEATURE_DISABLED;
#else
  if (sym_name == nullptr || out_info == nullptr) return YUKIIHOOK_C_NULL_POINTER;
  if (out_info->struct_size != sizeof(*out_info)) return YUKIIHOOK_C_INVALID_ARGUMENT;
  yukiihook::detail::ForkOpGuard fork_guard;
  if (!fork_guard.ok()) return fork_guard.error();
  yukiihook::elf_sym::ResolvedSymbol sym{};
  const int32_t rc =
      yukiihook::elf_sym::resolve_symbol_global(lib_name, sym_name, sym_version, flags, &sym, true);
  if (rc != YUKIIHOOK_C_SUCCESS) return rc;
  fill_c_symbol_info(sym, out_info);
  return YUKIIHOOK_C_SUCCESS;
#endif
}

YUKIIHOOK_API int32_t yukiihook_c_resolve_image_symbol(
    const yukiihook_c_image_view* view, const char* sym_name, const char* sym_version,
    uint32_t flags, yukiihook_c_symbol_info* out_info) YUKIIHOOK_C_NOEXCEPT {
  if (view == nullptr || sym_name == nullptr || out_info == nullptr) {
    return YUKIIHOOK_C_NULL_POINTER;
  }
  if (view->struct_size != sizeof(*view) || out_info->struct_size != sizeof(*out_info) ||
      sym_name[0] == '\0' || view->program_headers == nullptr || view->program_header_count == 0U ||
      view->program_header_count > 64U) {
    return YUKIIHOOK_C_INVALID_ARGUMENT;
  }
  if ((flags & (~yukiihook::elf_sym::kAllKnownResolveFlags | YUKIIHOOK_C_RESOLVE_PROVIDER)) != 0U) {
    return YUKIIHOOK_C_INVALID_ARGUMENT;
  }
  if ((flags & yukiihook::elf_sym::kElfTableResolveFlags) == 0U) {
    flags |= YUKIIHOOK_C_RESOLVE_DYNSYM;
  }
  const bool dynsym_only = (flags & ~(YUKIIHOOK_C_RESOLVE_DYNSYM | YUKIIHOOK_C_RESOLVE_EVAL_IFUNC |
                                      YUKIIHOOK_C_RESOLVE_NO_CACHE)) == 0U;
#if !YUKIIHOOK_ENABLE_SYMBOL_RESOLVER
  if (!dynsym_only) return YUKIIHOOK_C_FEATURE_DISABLED;
#endif
  yukiihook::detail::ForkOpGuard fork_guard;
  if (!fork_guard.ok()) return fork_guard.error();
  if ((view->flags & YUKIIHOOK_C_IMAGE_FLAG_CLOSING) != 0U) {
    return YUKIIHOOK_C_NOT_FOUND;
  }
  ElfW(Phdr) phdrs[64]{};
  const size_t phdr_bytes = view->program_header_count * sizeof(ElfW(Phdr));
  if (!yukiihook::sig_guard::safe_read_bytes(reinterpret_cast<uintptr_t>(view->program_headers),
                                             phdrs, phdr_bytes)) {
    return YUKIIHOOK_C_INVALID_ARGUMENT;
  }
  yukiihook::elf_sym::ResolvedSymbol sym{};
  bool found = false;
  if (dynsym_only) {
    found = yukiihook::elf_sym::resolve_dynsym_in_image(view->load_bias, phdrs,
                                                        view->program_header_count, view->name,
                                                        sym_name, sym_version, flags, &sym, true);
  }
#if YUKIIHOOK_ENABLE_SYMBOL_RESOLVER
  else {
    found = yukiihook::elf_sym::resolve_in_loaded_image(view->load_bias, phdrs,
                                                        view->program_header_count, view->name,
                                                        sym_name, sym_version, flags, &sym, true);
  }
#endif
  if (!found) return YUKIIHOOK_C_NOT_FOUND;
  sym.instance_token = view->instance_token;
  fill_c_symbol_info(sym, out_info);
  return YUKIIHOOK_C_SUCCESS;
}

YUKIIHOOK_API int32_t yukiihook_c_attach(void* target,
                                         const yukiihook_c_invocation_listener* listener,
                                         const yukiihook_c_install_options* options,
                                         yukiihook_c_listener** out_handle) YUKIIHOOK_C_NOEXCEPT {
  ensure_public_userspace_patch_registered();
  yukiihook::detail::ForkOpGuard fork_guard;
  if (!fork_guard.ok()) {
    if (out_handle != nullptr) *out_handle = nullptr;
    write_early_install_diag(options, fork_guard.error(), YUKIIHOOK_C_STAGE_VALIDATE);
    return fork_guard.error();
  }
  const uintptr_t caller_pc =
      yukiihook::strip_pac_insn_ptr(reinterpret_cast<uintptr_t>(__builtin_return_address(0)));
  return yukiihook::detail::attach_listener(target, listener, options, out_handle, false,
                                            caller_pc);
}

YUKIIHOOK_API int32_t yukiihook_c_detach(yukiihook_c_listener* handle,
                                         uint32_t unhook_mode) YUKIIHOOK_C_NOEXCEPT {
  yukiihook::detail::ForkOpGuard fork_guard;
  if (!fork_guard.ok()) return fork_guard.error();
  const uintptr_t caller_pc =
      yukiihook::strip_pac_insn_ptr(reinterpret_cast<uintptr_t>(__builtin_return_address(0)));
  return yukiihook::detail::detach_listener(handle, unhook_mode, caller_pc);
}

YUKIIHOOK_API int32_t yukiihook_c_hook_install_closure(
    void* target, void* replacement, void* user_data, const yukiihook_c_install_options* options,
    void** out_original, yukiihook_c_hook** out_hook) YUKIIHOOK_C_NOEXCEPT {
  const uintptr_t caller_pc =
      yukiihook::strip_pac_insn_ptr(reinterpret_cast<uintptr_t>(__builtin_return_address(0)));
  return install_direct_common(target, replacement, true, user_data, options, out_original,
                               out_hook, caller_pc);
}

YUKIIHOOK_API int32_t yukiihook_c_chain_hook_closure(
    void* target, void* replacement, void* user_data, const yukiihook_c_install_options* options,
    void** out_original, yukiihook_c_chain_node** out_node) YUKIIHOOK_C_NOEXCEPT {
  ensure_public_userspace_patch_registered();
  yukiihook::detail::ForkOpGuard fork_guard;
  if (!fork_guard.ok()) {
    if (out_original != nullptr && !should_preserve_out_original(options, out_original)) {
      *out_original = nullptr;
    }
    if (out_node != nullptr) *out_node = nullptr;
    write_early_install_diag(options, fork_guard.error(), YUKIIHOOK_C_STAGE_VALIDATE);
    return fork_guard.error();
  }
  const uintptr_t caller_pc =
      yukiihook::strip_pac_insn_ptr(reinterpret_cast<uintptr_t>(__builtin_return_address(0)));
  return yukiihook::detail::chain_hook_closure_install(target, replacement, user_data, options,
                                                       out_original, out_node, false, caller_pc);
}

YUKIIHOOK_API int32_t yukiihook_c_chain_unhook_node(yukiihook_c_chain_node* node,
                                                    uint32_t unhook_mode) YUKIIHOOK_C_NOEXCEPT {
  yukiihook::detail::ForkOpGuard fork_guard;
  if (!fork_guard.ok()) return fork_guard.error();
  const uintptr_t caller_pc =
      yukiihook::strip_pac_insn_ptr(reinterpret_cast<uintptr_t>(__builtin_return_address(0)));
  return yukiihook::detail::chain_hook_uninstall_node(node, unhook_mode, caller_pc);
}

YUKIIHOOK_API void* yukiihook_c_get_current_hook_data(void) YUKIIHOOK_C_NOEXCEPT {
  return yukiihook::detail::get_current_hook_data();
}

YUKIIHOOK_API void* yukiihook_c_get_current_original(void) YUKIIHOOK_C_NOEXCEPT {
  return yukiihook::detail::get_current_original();
}

YUKIIHOOK_API void* yukiihook_c_get_current_caller_address(void) YUKIIHOOK_C_NOEXCEPT {
  return yukiihook::detail::get_current_caller_address();
}

YUKIIHOOK_API void yukiihook_c_ignore_current_thread(void) YUKIIHOOK_C_NOEXCEPT {
  yukiihook::detail::ignore_current_thread();
}

YUKIIHOOK_API void yukiihook_c_unignore_current_thread(void) YUKIIHOOK_C_NOEXCEPT {
  yukiihook::detail::unignore_current_thread();
}

YUKIIHOOK_API int yukiihook_c_is_current_thread_ignored(void) YUKIIHOOK_C_NOEXCEPT {
  return yukiihook::detail::is_current_thread_ignored() ? 1 : 0;
}

YUKIIHOOK_API int32_t yukiihook_c_begin_transaction(void) YUKIIHOOK_C_NOEXCEPT {
  yukiihook::detail::ForkOpGuard fork_guard;
  if (!fork_guard.ok()) return fork_guard.error();
  return yukiihook::detail::begin_transaction();
}

YUKIIHOOK_API int32_t yukiihook_c_end_transaction(void) YUKIIHOOK_C_NOEXCEPT {
  yukiihook::detail::ForkOpGuard fork_guard;
  if (!fork_guard.ok()) return fork_guard.error();
  const uintptr_t caller_pc =
      yukiihook::strip_pac_insn_ptr(reinterpret_cast<uintptr_t>(__builtin_return_address(0)));
  return yukiihook::detail::end_transaction(caller_pc);
}

YUKIIHOOK_API int32_t yukiihook_c_abort_transaction(void) YUKIIHOOK_C_NOEXCEPT {
  yukiihook::detail::ForkOpGuard fork_guard;
  if (!fork_guard.ok()) return fork_guard.error();
  const uintptr_t caller_pc =
      yukiihook::strip_pac_insn_ptr(reinterpret_cast<uintptr_t>(__builtin_return_address(0)));
  return yukiihook::detail::abort_transaction(caller_pc);
}

YUKIIHOOK_API int32_t yukiihook_c_set_record_capacity(size_t capacity) YUKIIHOOK_C_NOEXCEPT {
  yukiihook::detail::ForkOpGuard fork_guard;
  if (!fork_guard.ok()) return fork_guard.error();
  return yukiihook::recorder::set_capacity(capacity);
}

YUKIIHOOK_API void yukiihook_c_clear_records(void) YUKIIHOOK_C_NOEXCEPT {
  yukiihook::detail::ForkOpGuard fork_guard;
  if (!fork_guard.ok()) return;
  yukiihook::recorder::clear();
}

YUKIIHOOK_API int32_t yukiihook_c_get_records(yukiihook_c_flight_record* out_records,
                                              size_t capacity,
                                              size_t* out_written) YUKIIHOOK_C_NOEXCEPT {
  yukiihook::detail::ForkOpGuard fork_guard;
  if (!fork_guard.ok()) {
    if (out_written != nullptr) *out_written = 0U;
    return fork_guard.error();
  }
  return yukiihook::recorder::get_records(out_records, capacity, out_written);
}

YUKIIHOOK_API int32_t yukiihook_c_dump_records_fd(int fd) YUKIIHOOK_C_NOEXCEPT {
  // Intentionally bypasses ForkOpGuard to remain strictly async-signal-safe in crash handlers.
  return yukiihook::recorder::dump_records_fd(fd);
}

YUKIIHOOK_API void yukiihook_c_set_trap_fallback(int enabled) YUKIIHOOK_C_NOEXCEPT {
  yukiihook::detail::ForkOpGuard fork_guard;
  if (!fork_guard.ok()) return;
  yukiihook::detail::set_trap_fallback(enabled != 0);
}

YUKIIHOOK_API int yukiihook_c_get_trap_fallback(void) YUKIIHOOK_C_NOEXCEPT {
  return yukiihook::detail::get_trap_fallback() ? 1 : 0;
}

YUKIIHOOK_API void* yukiihook_c_strip_pac(void* ptr) YUKIIHOOK_C_NOEXCEPT {
  return reinterpret_cast<void*>(yukiihook::strip_pac_insn_ptr(reinterpret_cast<uintptr_t>(ptr)));
}

YUKIIHOOK_API void* yukiihook_c_load_original_slot(void* const* storage) YUKIIHOOK_C_NOEXCEPT {
  if (storage == nullptr) return nullptr;
  __atomic_thread_fence(__ATOMIC_ACQUIRE);
  return __atomic_load_n(storage, __ATOMIC_ACQUIRE);
}

YUKIIHOOK_API int32_t
yukiihook_c_register_image_observer(yukiihook_c_image_event_fn callback, void* user_data,
                                    yukiihook_c_image_observer** out_handle) YUKIIHOOK_C_NOEXCEPT {
  yukiihook::detail::ForkOpGuard fork_guard;
  if (!fork_guard.ok()) {
    if (out_handle != nullptr) *out_handle = nullptr;
    return fork_guard.error();
  }
  return yukiihook::detail::register_image_observer(callback, user_data, out_handle);
}

YUKIIHOOK_API int32_t yukiihook_c_unregister_image_observer(yukiihook_c_image_observer* handle)
    YUKIIHOOK_C_NOEXCEPT {
  yukiihook::detail::ForkOpGuard fork_guard;
  if (!fork_guard.ok()) return fork_guard.error();
  return yukiihook::detail::unregister_image_observer(handle);
}

YUKIIHOOK_API int32_t yukiihook_c_slot_interceptor_create_closure(
    void* replacement, void* user_data, uint32_t flags, void** out_stub_entry,
    void*** out_original_slot, yukiihook_c_slot_interceptor** out_handle) YUKIIHOOK_C_NOEXCEPT {
  yukiihook::detail::ForkOpGuard fork_guard;
  if (!fork_guard.ok()) {
    if (out_stub_entry != nullptr) *out_stub_entry = nullptr;
    if (out_original_slot != nullptr) *out_original_slot = nullptr;
    if (out_handle != nullptr) *out_handle = nullptr;
    return fork_guard.error();
  }
  return yukiihook::detail::slot_interceptor_create_closure(
      replacement, user_data, flags, out_stub_entry, out_original_slot, out_handle);
}

YUKIIHOOK_API int32_t yukiihook_c_slot_interceptor_create_chain(
    uint32_t flags, void** out_stub_entry, void*** out_original_slot,
    yukiihook_c_slot_interceptor** out_handle) YUKIIHOOK_C_NOEXCEPT {
  yukiihook::detail::ForkOpGuard fork_guard;
  if (!fork_guard.ok()) {
    if (out_stub_entry != nullptr) *out_stub_entry = nullptr;
    if (out_original_slot != nullptr) *out_original_slot = nullptr;
    if (out_handle != nullptr) *out_handle = nullptr;
    return fork_guard.error();
  }
  return yukiihook::detail::slot_interceptor_create_chain(flags, out_stub_entry, out_original_slot,
                                                          out_handle);
}

YUKIIHOOK_API int32_t yukiihook_c_slot_chain_add(
    yukiihook_c_slot_interceptor* interceptor, void* replacement, void* user_data, uint32_t flags,
    void** out_next_callable, yukiihook_c_chain_node** out_node) YUKIIHOOK_C_NOEXCEPT {
  yukiihook::detail::ForkOpGuard fork_guard;
  if (!fork_guard.ok()) {
    if (out_next_callable != nullptr) *out_next_callable = nullptr;
    if (out_node != nullptr) *out_node = nullptr;
    return fork_guard.error();
  }
  return yukiihook::detail::slot_chain_add(interceptor, replacement, user_data, flags,
                                           out_next_callable, out_node);
}

YUKIIHOOK_API int32_t yukiihook_c_slot_chain_remove(
    yukiihook_c_slot_interceptor* interceptor, yukiihook_c_chain_node* node) YUKIIHOOK_C_NOEXCEPT {
  yukiihook::detail::ForkOpGuard fork_guard;
  if (!fork_guard.ok()) return fork_guard.error();
  return yukiihook::detail::slot_chain_remove(interceptor, node);
}

YUKIIHOOK_API int32_t yukiihook_c_slot_interceptor_create_listener(
    uint32_t flags, void** out_stub_entry, void*** out_original_slot,
    yukiihook_c_slot_interceptor** out_handle) YUKIIHOOK_C_NOEXCEPT {
  yukiihook::detail::ForkOpGuard fork_guard;
  if (!fork_guard.ok()) {
    if (out_stub_entry != nullptr) *out_stub_entry = nullptr;
    if (out_original_slot != nullptr) *out_original_slot = nullptr;
    if (out_handle != nullptr) *out_handle = nullptr;
    return fork_guard.error();
  }
  return yukiihook::detail::slot_interceptor_create_listener(flags, out_stub_entry,
                                                             out_original_slot, out_handle);
}

YUKIIHOOK_API int32_t yukiihook_c_slot_listener_add(
    yukiihook_c_slot_interceptor* interceptor, const yukiihook_c_invocation_listener* listener,
    yukiihook_c_listener** out_listener) YUKIIHOOK_C_NOEXCEPT {
  yukiihook::detail::ForkOpGuard fork_guard;
  if (!fork_guard.ok()) {
    if (out_listener != nullptr) *out_listener = nullptr;
    return fork_guard.error();
  }
  return yukiihook::detail::slot_listener_add(interceptor, listener, out_listener);
}

YUKIIHOOK_API int32_t yukiihook_c_slot_listener_remove(yukiihook_c_slot_interceptor* interceptor,
                                                       yukiihook_c_listener* listener)
    YUKIIHOOK_C_NOEXCEPT {
  yukiihook::detail::ForkOpGuard fork_guard;
  if (!fork_guard.ok()) return fork_guard.error();
  return yukiihook::detail::slot_listener_remove(interceptor, listener);
}

YUKIIHOOK_API int32_t
yukiihook_c_slot_interceptor_active_calls(const yukiihook_c_slot_interceptor* interceptor,
                                          uint32_t* out_active_calls) YUKIIHOOK_C_NOEXCEPT {
  yukiihook::detail::ForkOpGuard fork_guard;
  if (!fork_guard.ok()) {
    if (out_active_calls != nullptr) *out_active_calls = 0U;
    return fork_guard.error();
  }
  return yukiihook::detail::slot_interceptor_active_calls(interceptor, out_active_calls);
}

YUKIIHOOK_API int32_t yukiihook_c_slot_interceptor_release(
    yukiihook_c_slot_interceptor* interceptor) YUKIIHOOK_C_NOEXCEPT {
  yukiihook::detail::ForkOpGuard fork_guard;
  if (!fork_guard.ok()) return fork_guard.error();
  return yukiihook::detail::slot_interceptor_release(interceptor);
}

YUKIIHOOK_API int32_t yukiihook_c_scan_pattern(const void* base, size_t size, const char* pattern,
                                               uint32_t flags, void** out_matches, size_t capacity,
                                               size_t* out_total) YUKIIHOOK_C_NOEXCEPT {
#if !YUKIIHOOK_ENABLE_PATTERN_SCAN
  (void)base;
  (void)size;
  (void)pattern;
  (void)flags;
  (void)out_matches;
  (void)capacity;
  if (out_total != nullptr) *out_total = 0U;
  return YUKIIHOOK_C_FEATURE_DISABLED;
#else
  yukiihook::detail::ForkOpGuard fork_guard;
  if (!fork_guard.ok()) {
    if (out_total != nullptr) *out_total = 0U;
    return fork_guard.error();
  }
  return yukiihook::pattern_scan::scan_pattern_range(base, size, pattern, flags, out_matches,
                                                     capacity, out_total);
#endif
}

YUKIIHOOK_API int32_t yukiihook_c_scan_masked(const void* base, size_t size, const uint8_t* bytes,
                                              const uint8_t* masks, size_t pattern_len,
                                              uint32_t flags, void** out_matches, size_t capacity,
                                              size_t* out_total) YUKIIHOOK_C_NOEXCEPT {
#if !YUKIIHOOK_ENABLE_PATTERN_SCAN
  (void)base;
  (void)size;
  (void)bytes;
  (void)masks;
  (void)pattern_len;
  (void)flags;
  (void)out_matches;
  (void)capacity;
  if (out_total != nullptr) *out_total = 0U;
  return YUKIIHOOK_C_FEATURE_DISABLED;
#else
  yukiihook::detail::ForkOpGuard fork_guard;
  if (!fork_guard.ok()) {
    if (out_total != nullptr) *out_total = 0U;
    return fork_guard.error();
  }
  return yukiihook::pattern_scan::scan_masked_range(base, size, bytes, masks, pattern_len, flags,
                                                    out_matches, capacity, out_total);
#endif
}

YUKIIHOOK_API int32_t yukiihook_c_scan_image_pattern(const char* lib_name, const char* pattern,
                                                     uint32_t flags, void** out_matches,
                                                     size_t capacity,
                                                     size_t* out_total) YUKIIHOOK_C_NOEXCEPT {
#if !YUKIIHOOK_ENABLE_PATTERN_SCAN
  (void)lib_name;
  (void)pattern;
  (void)flags;
  (void)out_matches;
  (void)capacity;
  if (out_total != nullptr) *out_total = 0U;
  return YUKIIHOOK_C_FEATURE_DISABLED;
#else
  yukiihook::detail::ForkOpGuard fork_guard;
  if (!fork_guard.ok()) {
    if (out_total != nullptr) *out_total = 0U;
    return fork_guard.error();
  }
  return yukiihook::pattern_scan::scan_image(lib_name, pattern, flags, out_matches, capacity,
                                             out_total);
#endif
}

YUKIIHOOK_API int32_t yukiihook_c_enumerate_symbols(const char* lib_name, uint32_t resolve_flags,
                                                    yukiihook_c_symbol_visit_fn visitor,
                                                    void* user_data) YUKIIHOOK_C_NOEXCEPT {
#if !YUKIIHOOK_ENABLE_SYMBOL_RESOLVER
  (void)lib_name;
  (void)resolve_flags;
  (void)visitor;
  (void)user_data;
  return YUKIIHOOK_C_FEATURE_DISABLED;
#else
  yukiihook::detail::ForkOpGuard fork_guard;
  if (!fork_guard.ok()) return fork_guard.error();
  return yukiihook::elf_sym::enumerate_symbols_global(lib_name, resolve_flags, visitor, user_data);
#endif
}

YUKIIHOOK_API int32_t yukiihook_c_enumerate_image_symbols(const yukiihook_c_image_view* view,
                                                          uint32_t resolve_flags,
                                                          yukiihook_c_symbol_visit_fn visitor,
                                                          void* user_data) YUKIIHOOK_C_NOEXCEPT {
  if (view == nullptr || visitor == nullptr) {
    return YUKIIHOOK_C_NULL_POINTER;
  }
  if (view->struct_size != sizeof(*view) || view->program_headers == nullptr ||
      view->program_header_count == 0U || view->program_header_count > 64U) {
    return YUKIIHOOK_C_INVALID_ARGUMENT;
  }
  if ((resolve_flags & (~yukiihook::elf_sym::kAllKnownResolveFlags | YUKIIHOOK_C_RESOLVE_PROVIDER |
                        YUKIIHOOK_C_RESOLVE_ALLOW_CLONE_SUFFIX)) != 0U) {
    return YUKIIHOOK_C_INVALID_ARGUMENT;
  }
  if ((resolve_flags & yukiihook::elf_sym::kElfTableResolveFlags) == 0U) {
    resolve_flags |= YUKIIHOOK_C_RESOLVE_DYNSYM;
  }
  const bool dynsym_only =
      (resolve_flags & ~(YUKIIHOOK_C_RESOLVE_DYNSYM | YUKIIHOOK_C_RESOLVE_EVAL_IFUNC |
                         YUKIIHOOK_C_RESOLVE_NO_CACHE)) == 0U;
#if !YUKIIHOOK_ENABLE_SYMBOL_RESOLVER
  if (!dynsym_only) return YUKIIHOOK_C_FEATURE_DISABLED;
#endif
  yukiihook::detail::ForkOpGuard fork_guard;
  if (!fork_guard.ok()) return fork_guard.error();
  if ((view->flags & YUKIIHOOK_C_IMAGE_FLAG_CLOSING) != 0U) {
    return YUKIIHOOK_C_NOT_FOUND;
  }
  ElfW(Phdr) phdrs[64]{};
  const size_t phdr_bytes = view->program_header_count * sizeof(ElfW(Phdr));
  if (!yukiihook::sig_guard::safe_read_bytes(reinterpret_cast<uintptr_t>(view->program_headers),
                                             phdrs, phdr_bytes)) {
    return YUKIIHOOK_C_INVALID_ARGUMENT;
  }
  using yukiihook::elf_sym::EnumerationResult;
  EnumerationResult result = EnumerationResult::kComplete;
  if (dynsym_only) {
    result = yukiihook::elf_sym::enumerate_dynsym_in_image(
        view->load_bias, phdrs, view->program_header_count, view->instance_token, view->name,
        resolve_flags, visitor, user_data);
  }
#if YUKIIHOOK_ENABLE_SYMBOL_RESOLVER
  else {
    result = yukiihook::elf_sym::enumerate_in_loaded_image(
        view->load_bias, phdrs, view->program_header_count, view->instance_token, view->name,
        resolve_flags, visitor, user_data);
  }
#endif
  return yukiihook::elf_sym::enumeration_status(result);
}

YUKIIHOOK_API int32_t yukiihook_c_resolve_address(const void* address, uint32_t resolve_flags,
                                                  yukiihook_c_address_info* out_info)
    YUKIIHOOK_C_NOEXCEPT {
#if !YUKIIHOOK_ENABLE_SYMBOL_RESOLVER
  (void)address;
  (void)resolve_flags;
  (void)out_info;
  return YUKIIHOOK_C_FEATURE_DISABLED;
#else
  yukiihook::detail::ForkOpGuard fork_guard;
  if (!fork_guard.ok()) return fork_guard.error();
  return yukiihook::elf_sym::resolve_address_global(address, resolve_flags, out_info);
#endif
}

YUKIIHOOK_API int32_t yukiihook_c_decode_insn_target(const void* insn_address, uint32_t flags,
                                                     yukiihook_c_insn_target_info* out_info)
    YUKIIHOOK_C_NOEXCEPT {
#if !YUKIIHOOK_ENABLE_PATTERN_SCAN
  (void)insn_address;
  (void)flags;
  (void)out_info;
  return YUKIIHOOK_C_FEATURE_DISABLED;
#else
  yukiihook::detail::ForkOpGuard fork_guard;
  if (!fork_guard.ok()) return fork_guard.error();
  return yukiihook::insn_decode::decode_live_insn_target(insn_address, flags, out_info);
#endif
}

__attribute__((noinline)) YUKIIHOOK_API int32_t
yukiihook_c_backtrace(const yukiihook_c_register_context* optional_context, uint32_t flags,
                      yukiihook_c_backtrace_frame* out_frames, size_t capacity,
                      size_t* out_total) YUKIIHOOK_C_NOEXCEPT {
#if !(YUKIIHOOK_ARCH_SUPPORTED || YUKIIHOOK_ARCH_X64 || YUKIIHOOK_ARCH_X86) || \
    !YUKIIHOOK_ENABLE_BACKTRACER
  (void)optional_context;
  (void)flags;
  (void)out_frames;
  (void)capacity;
  if (out_total != nullptr) *out_total = 0U;
  return YUKIIHOOK_C_FEATURE_DISABLED;
#else
  yukiihook::detail::ForkOpGuard fork_guard(true);
  if (!fork_guard.ok()) {
    if (out_total != nullptr) *out_total = 0U;
    return fork_guard.error();
  }
  const void* fp_pin = __builtin_frame_address(0);
  __asm__ volatile("" : : "r"(fp_pin) : "memory");
  const int32_t rc = yukiihook::detail::capture_engine_backtrace(optional_context, flags,
                                                                 out_frames, capacity, out_total);
  __asm__ volatile("" : : : "memory");
  return rc;
#endif
}

YUKIIHOOK_API void yukiihook_c_chain_abandon_node(yukiihook_c_chain_node* node)
    YUKIIHOOK_C_NOEXCEPT {
  abandon_with_fork_defer(node, &yukiihook::detail::abandon_chain_node,
                          &yukiihook::detail::enqueue_deferred_abandon_chain_node);
}

YUKIIHOOK_API void yukiihook_c_listener_abandon(yukiihook_c_listener* handle) YUKIIHOOK_C_NOEXCEPT {
  abandon_with_fork_defer(handle, &yukiihook::detail::abandon_listener,
                          &yukiihook::detail::enqueue_deferred_abandon_listener);
}

YUKIIHOOK_API void yukiihook_c_symbol_hook_abandon(yukiihook_c_symbol_hook* handle)
    YUKIIHOOK_C_NOEXCEPT {
#if !YUKIIHOOK_ENABLE_SYMBOL_HOOK
  (void)handle;
#else
  abandon_with_fork_defer(handle, &yukiihook::detail::symbol_hook_abandon,
                          &yukiihook::detail::enqueue_deferred_abandon_symbol_hook);
#endif
}

YUKIIHOOK_API int32_t yukiihook_c_invocation_skip_original(yukiihook_c_invocation_context* ctx)
    YUKIIHOOK_C_NOEXCEPT {
  return yukiihook::detail::invocation_skip_original(ctx);
}

YUKIIHOOK_API int32_t yukiihook_c_invocation_is_original_skipped(
    const yukiihook_c_invocation_context* ctx) YUKIIHOOK_C_NOEXCEPT {
  return yukiihook::detail::invocation_is_original_skipped(ctx);
}

YUKIIHOOK_API int32_t yukiihook_c_invocation_return_u64(yukiihook_c_invocation_context* ctx,
                                                        uint64_t value) YUKIIHOOK_C_NOEXCEPT {
  return yukiihook::detail::invocation_return_u64(ctx, value);
}

YUKIIHOOK_API int32_t yukiihook_c_invocation_return_f32(yukiihook_c_invocation_context* ctx,
                                                        float value) YUKIIHOOK_C_NOEXCEPT {
  return yukiihook::detail::invocation_return_f32(ctx, value);
}

YUKIIHOOK_API int32_t yukiihook_c_invocation_return_f64(yukiihook_c_invocation_context* ctx,
                                                        double value) YUKIIHOOK_C_NOEXCEPT {
  return yukiihook::detail::invocation_return_f64(ctx, value);
}

YUKIIHOOK_API int32_t yukiihook_c_enable_atfork(const yukiihook_c_fork_config* config)
    YUKIIHOOK_C_NOEXCEPT {
  return yukiihook::detail::fork_enable_atfork(config);
}

YUKIIHOOK_API int32_t yukiihook_c_disable_atfork(void) YUKIIHOOK_C_NOEXCEPT {
  return yukiihook::detail::fork_disable_atfork();
}

YUKIIHOOK_API int32_t yukiihook_c_get_fork_status(yukiihook_c_fork_status* out_status)
    YUKIIHOOK_C_NOEXCEPT {
  return yukiihook::detail::fork_get_status(out_status);
}

YUKIIHOOK_API int32_t yukiihook_c_prepare_fork(void) YUKIIHOOK_C_NOEXCEPT {
  return yukiihook::detail::fork_prepare_manual();
}

YUKIIHOOK_API int32_t yukiihook_c_after_fork_parent(void) YUKIIHOOK_C_NOEXCEPT {
  return yukiihook::detail::fork_after_parent_manual();
}

YUKIIHOOK_API int32_t yukiihook_c_after_fork_child(void) YUKIIHOOK_C_NOEXCEPT {
  return yukiihook::detail::fork_after_child_manual();
}

YUKIIHOOK_API int32_t yukiihook_c_inspect_target_stub(
    const void* target, yukiihook_c_stub_info* out_info) YUKIIHOOK_C_NOEXCEPT {
  yukiihook::detail::ForkOpGuard fork_guard;
  if (!fork_guard.ok()) return fork_guard.error();
  return yukiihook::detail::inspect_target_stub(target, out_info);
}

YUKIIHOOK_API int32_t yukiihook_c_get_linker_monitor_info(yukiihook_c_linker_monitor_info* out_info)
    YUKIIHOOK_C_NOEXCEPT {
#if !YUKIIHOOK_ENABLE_SYMBOL_HOOK
  (void)out_info;
  return YUKIIHOOK_C_FEATURE_DISABLED;
#else
  yukiihook::detail::ForkOpGuard fork_guard;
  if (!fork_guard.ok()) return fork_guard.error();
  return yukiihook::detail::get_linker_monitor_info(out_info);
#endif
}

}  // extern "C"
