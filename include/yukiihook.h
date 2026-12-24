// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Rouyashiki <https://rouyashiki.org>

#ifndef YUKIIHOOK_H_
#define YUKIIHOOK_H_

#include <stddef.h>
#include <stdint.h>

#define YUKIIHOOK_VERSION_MAJOR 0
#define YUKIIHOOK_VERSION_MINOR 1
#define YUKIIHOOK_VERSION_PATCH 0
#define YUKIIHOOK_VERSION_STRING "0.1.0"
#define YUKIIHOOK_C_ABI_VERSION 1U

#if defined(__iamcu__)
#error "Intel MCU (-miamcu) is incompatible with the YukiIhook i386 System V ABI"
#endif

#if defined(__aarch64__) || defined(_M_ARM64)
#define YUKIIHOOK_ARCH_ARM64 1
#define YUKIIHOOK_ARCH_ARM32 0
#elif defined(__arm__) || defined(_M_ARM)
#define YUKIIHOOK_ARCH_ARM64 0
#define YUKIIHOOK_ARCH_ARM32 1
#else
#define YUKIIHOOK_ARCH_ARM64 0
#define YUKIIHOOK_ARCH_ARM32 0
#endif

#if !YUKIIHOOK_ARCH_ARM64 && !YUKIIHOOK_ARCH_ARM32 && (defined(__x86_64__) || defined(_M_X64)) && \
    !defined(__ILP32__)
#define YUKIIHOOK_ARCH_X64 1
#else
#define YUKIIHOOK_ARCH_X64 0
#endif

#if !YUKIIHOOK_ARCH_ARM64 && !YUKIIHOOK_ARCH_ARM32 && !YUKIIHOOK_ARCH_X64 && \
    (defined(__i386__) || defined(_M_IX86))
#define YUKIIHOOK_ARCH_X86 1
#else
#define YUKIIHOOK_ARCH_X86 0
#endif

/* Availability of the native hook engine on the target CPU. */
#define YUKIIHOOK_ARCH_SUPPORTED \
  (YUKIIHOOK_ARCH_ARM64 || YUKIIHOOK_ARCH_ARM32 || YUKIIHOOK_ARCH_X64 || YUKIIHOOK_ARCH_X86)

#if defined(YUKIIHOOK_STATIC) && ((1 - YUKIIHOOK_STATIC - 1) != 0) && defined(__ELF__)
#define YUKIIHOOK_API __attribute__((visibility("hidden")))
#elif defined(__GNUC__) || defined(__clang__)
#define YUKIIHOOK_API __attribute__((visibility("default")))
#else
#define YUKIIHOOK_API
#endif

#ifdef __cplusplus
extern "C" {
#define YUKIIHOOK_C_NOEXCEPT noexcept
#if defined(__GNUC__) || defined(__clang__)
#define YUKIIHOOK_C_HEADER_INLINE inline __attribute__((visibility("hidden")))
#else
#define YUKIIHOOK_C_HEADER_INLINE inline
#endif
#else
#define YUKIIHOOK_C_NOEXCEPT
#define YUKIIHOOK_C_HEADER_INLINE static inline
#endif

// NOLINTBEGIN(modernize-use-using, modernize-redundant-void-arg)

enum yukiihook_c_error {
  YUKIIHOOK_C_SUCCESS = 0,
  YUKIIHOOK_C_INVALID_ARGUMENT = 1,
  YUKIIHOOK_C_NULL_POINTER = 2,
  YUKIIHOOK_C_UNSUPPORTED_ARCHITECTURE = 3,
  YUKIIHOOK_C_UNSUPPORTED_INSTRUCTION = 4,
  YUKIIHOOK_C_OVERLAPPING_LITERAL = 5,
  YUKIIHOOK_C_UNREACHABLE_BRANCH = 6,
  YUKIIHOOK_C_INSUFFICIENT_CAPACITY = 7,
  YUKIIHOOK_C_NO_TRAMPOLINE_MAPPING = 8,
  YUKIIHOOK_C_TRAMPOLINE_PROTECTION = 9,
  YUKIIHOOK_C_PATCH_REJECTED = 10,
  YUKIIHOOK_C_SYMBOL_TOO_SHORT = 11,
  YUKIIHOOK_C_INTERIOR_BRANCH_TARGET = 12,
  YUKIIHOOK_C_CONCURRENT_UNSAFE = 13,
  YUKIIHOOK_C_OVERLAPPING_TARGET = 14,
  YUKIIHOOK_C_ALREADY_HOOKED = 15,
  YUKIIHOOK_C_NOT_FOUND = 16,
  YUKIIHOOK_C_INDETERMINATE = 17,
  YUKIIHOOK_C_OUT_OF_MEMORY = 18,
  YUKIIHOOK_C_PERMISSION_DENIED = 19,
  YUKIIHOOK_C_GCS_INCOMPATIBLE = 20,
  YUKIIHOOK_C_FEATURE_DISABLED = 21,
  YUKIIHOOK_C_FORK_IN_PROGRESS = 22,
  YUKIIHOOK_C_FORK_CHILD_UNAVAILABLE = 23,
  YUKIIHOOK_C_UNSUPPORTED_PLATFORM = 24
};

enum yukiihook_c_patch_result {
  YUKIIHOOK_C_PATCH_RESULT_REJECTED = 0,
  YUKIIHOOK_C_PATCH_RESULT_APPLIED = 1,
  YUKIIHOOK_C_PATCH_RESULT_INDETERMINATE = 2
};

enum yukiihook_c_patch_flags {
  YUKIIHOOK_C_PATCH_FLAG_SINGLE_WORD_ATOMIC = 1U << 0,
  YUKIIHOOK_C_PATCH_FLAG_QUIESCED = 1U << 1,
  YUKIIHOOK_C_PATCH_FLAG_CROSS_PAGE_SPLIT = 1U << 2
};

enum yukiihook_c_backend_kind {
  YUKIIHOOK_C_BACKEND_USERSPACE = 0,
  YUKIIHOOK_C_BACKEND_KERNEL = 1,
  YUKIIHOOK_C_BACKEND_CUSTOM = 2,
  YUKIIHOOK_C_BACKEND_AUTO = 3
};

enum yukiihook_c_unhook_mode {
  YUKIIHOOK_C_UNHOOK_RESTORE_BYTES = 0,
  YUKIIHOOK_C_UNHOOK_DISCARD_COW_PAGES = 1,
  YUKIIHOOK_C_UNHOOK_BYPASS_ON_FOREIGN_OVERWRITE = 2,
  YUKIIHOOK_C_UNHOOK_WAIT_CALLBACKS = 1U << 8
};

enum yukiihook_c_hook_phase {
  YUKIIHOOK_C_PHASE_PREPARED = 0,
  YUKIIHOOK_C_PHASE_PUBLISHED_PENDING_SYNC = 1,
  YUKIIHOOK_C_PHASE_INSTALLED = 2,
  YUKIIHOOK_C_PHASE_RESTORED_PENDING_SYNC = 3,
  YUKIIHOOK_C_PHASE_RESTORED_PENDING_RECLAIM = 4,
  YUKIIHOOK_C_PHASE_RELEASED = 5,
  YUKIIHOOK_C_PHASE_INDETERMINATE = 6
};

enum yukiihook_c_install_flags {
  YUKIIHOOK_C_INSTALL_PREFER_RELATIVE = 1U << 0,
  YUKIIHOOK_C_INSTALL_FOLLOW_THUNK = 1U << 1,
  YUKIIHOOK_C_INSTALL_SAFE_RECLAIM_PROXY = 1U << 2,
  YUKIIHOOK_C_INSTALL_ALLOW_ELF_GAPS = 1U << 3,
  YUKIIHOOK_C_INSTALL_NO_REENTRANT = 1U << 4,
  YUKIIHOOK_C_INSTALL_INSTRUMENT_NO_SIMD = 1U << 5,
  YUKIIHOOK_C_INSTALL_ALLOW_TRAP = 1U << 6,
  YUKIIHOOK_C_INSTALL_FORCE_TRAP = 1U << 7,
  YUKIIHOOK_C_INSTALL_CHAIN_APPEND = 1U << 8,
  YUKIIHOOK_C_INSTALL_ALLOW_DEAD_INIT_CAVES = 1U << 9,
  YUKIIHOOK_C_INSTALL_ALLOW_TANGO_MULTITHREAD = 1U << 10,
  YUKIIHOOK_C_INSTALL_PENETRATE_FOREIGN_STUB = 1U << 11
};

enum yukiihook_c_backend_caps {
  YUKIIHOOK_C_BACKEND_CAP_NONE = 0U,
  YUKIIHOOK_C_BACKEND_CAP_CROSS_PAGE = 1U << 0,
  YUKIIHOOK_C_BACKEND_CAP_NO_USERSPACE_QUIESCE = 1U << 1,
  YUKIIHOOK_C_BACKEND_CAP_KERNEL_ICACHE_SYNC = 1U << 2,
  YUKIIHOOK_C_BACKEND_CAP_NO_COW = 1U << 3
};

enum yukiihook_c_install_stage {
  YUKIIHOOK_C_STAGE_NONE = 0,
  YUKIIHOOK_C_STAGE_VALIDATE = 1,
  YUKIIHOOK_C_STAGE_BOUNDS = 2,
  YUKIIHOOK_C_STAGE_ANALYZE = 3,
  YUKIIHOOK_C_STAGE_INTERIOR_BRANCH = 4,
  YUKIIHOOK_C_STAGE_ALLOC_TRAMPOLINE = 5,
  YUKIIHOOK_C_STAGE_COMMIT_TRAMPOLINE = 6,
  YUKIIHOOK_C_STAGE_RESERVE_TARGET = 7,
  YUKIIHOOK_C_STAGE_PREPARE_SYNC = 8,
  YUKIIHOOK_C_STAGE_PATCH_BYTES = 9,
  YUKIIHOOK_C_STAGE_SYNC_ICACHE = 10
};

enum yukiihook_c_selected_path {
  YUKIIHOOK_C_PATH_NONE = 0,
  YUKIIHOOK_C_PATH_A64_NEAR = 1,
  YUKIIHOOK_C_PATH_A64_NEAR_ISLAND = 2,
  YUKIIHOOK_C_PATH_A64_FAR_ISLAND = 3,
  YUKIIHOOK_C_PATH_A64_FAR_ABS = 4,
  YUKIIHOOK_C_PATH_A32_NEAR = 5,
  YUKIIHOOK_C_PATH_A32_FAR_ISLAND = 6,
  YUKIIHOOK_C_PATH_A32_FAR_ABS = 7,
  YUKIIHOOK_C_PATH_A64_ADRP_12 = 8,
  YUKIIHOOK_C_PATH_A64_ELF_GAP = 9,
  YUKIIHOOK_C_PATH_A32_ELF_GAP = 10,
  YUKIIHOOK_C_PATH_A64_WHOLE_FUNC = 11,
  YUKIIHOOK_C_PATH_A32_WHOLE_FUNC = 12,
  YUKIIHOOK_C_PATH_A64_TRAP = 13,
  YUKIIHOOK_C_PATH_A32_TRAP = 14,
  YUKIIHOOK_C_PATH_A32_DEFLECTOR = 15,
  YUKIIHOOK_C_PATH_X64_NEAR = 16,
  YUKIIHOOK_C_PATH_X64_NEAR_ISLAND = 17,
  YUKIIHOOK_C_PATH_X64_ELF_GAP = 18,
  YUKIIHOOK_C_PATH_X64_FAR_ABS = 19,
  YUKIIHOOK_C_PATH_X64_WHOLE_FUNC = 20,
  YUKIIHOOK_C_PATH_X64_TRAP = 21,
  YUKIIHOOK_C_PATH_X86_NEAR = 22,
  YUKIIHOOK_C_PATH_X86_WHOLE_FUNC = 23,
  YUKIIHOOK_C_PATH_X86_TRAP = 24
};

enum yukiihook_c_reclaim_mode {
  YUKIIHOOK_C_RECLAIM_GRACE_PERIOD = 0,
  YUKIIHOOK_C_RECLAIM_MANUAL_ONLY = 1,
  YUKIIHOOK_C_RECLAIM_NEVER = 2
};

enum yukiihook_c_feature {
  YUKIIHOOK_C_FEATURE_USERSPACE_BACKEND = 1,
  YUKIIHOOK_C_FEATURE_KERNEL_BACKEND_INTERFACE = 2,
  YUKIIHOOK_C_FEATURE_HOOK_CHAIN = 3,
  YUKIIHOOK_C_FEATURE_THUNK_FOLLOWING = 4,
  YUKIIHOOK_C_FEATURE_COW_PAGE_DISCARD = 5,
  YUKIIHOOK_C_FEATURE_ARM64_ENGINE = 6,
  YUKIIHOOK_C_FEATURE_ARM32_ENGINE = 7,
  YUKIIHOOK_C_FEATURE_EH_FRAME_BOUNDS = 8,
  YUKIIHOOK_C_FEATURE_DIAGNOSTICS = 9,
  YUKIIHOOK_C_FEATURE_RECLAIM_POLICY = 10,
  YUKIIHOOK_C_FEATURE_BACKEND_CAPABILITIES = 11,
  YUKIIHOOK_C_FEATURE_SAFE_RECLAIM_PROXY = 12,
  YUKIIHOOK_C_FEATURE_GCS_DETECTION = 13,
  YUKIIHOOK_C_FEATURE_CHAIN_SAFE_RECLAIM = 14,
  YUKIIHOOK_C_FEATURE_INSTRUMENT = 15,
  YUKIIHOOK_C_FEATURE_SYMBOL_HOOK = 16,
  YUKIIHOOK_C_FEATURE_SELF_CONTAINED_RUNTIME = 17,
  YUKIIHOOK_C_FEATURE_SIGNAL_GUARD = 18,
  YUKIIHOOK_C_FEATURE_GNU_DEBUGDATA = 19,
  YUKIIHOOK_C_FEATURE_APK_DIRECT_ELF = 20,
  YUKIIHOOK_C_FEATURE_IFUNC_RESOLUTION = 21,
  YUKIIHOOK_C_FEATURE_IMAGE_PROVIDER = 22,
  YUKIIHOOK_C_FEATURE_OWNED_MAPPINGS = 23,
  YUKIIHOOK_C_FEATURE_INVOCATION_LISTENER = 24,
  YUKIIHOOK_C_FEATURE_CLOSURE_HOOK = 25,
  YUKIIHOOK_C_FEATURE_TRANSACTIONS = 26,
  YUKIIHOOK_C_FEATURE_FLIGHT_RECORDER = 27,
  YUKIIHOOK_C_FEATURE_SYMBOL_RESOLVER = 28,
  YUKIIHOOK_C_FEATURE_POOL_POLICY = 29,
  YUKIIHOOK_C_FEATURE_TRAP_HOOK = 30,
  YUKIIHOOK_C_FEATURE_WHOLE_FUNC_RELOC = 31,
  YUKIIHOOK_C_FEATURE_XOM_SUPPORT = 32,
  YUKIIHOOK_C_FEATURE_PAC_CANONICALIZE = 33,
  YUKIIHOOK_C_FEATURE_SLOT_INTERCEPTOR = 34,
  YUKIIHOOK_C_FEATURE_PATTERN_SCAN = 35,
  YUKIIHOOK_C_FEATURE_SYMBOL_EXTENDED = 36,
  YUKIIHOOK_C_FEATURE_SYSTEM_PRE_UNMAP = 37,
  YUKIIHOOK_C_FEATURE_SYMBOL_INTROSPECTION = 38,
  YUKIIHOOK_C_FEATURE_NONLEAF_WHOLE_FUNC = 39,
  YUKIIHOOK_C_FEATURE_BACKTRACER = 40,
  YUKIIHOOK_C_FEATURE_ELF_SYMTAB_CACHE = 41,
  YUKIIHOOK_C_FEATURE_CLONE_SUFFIX_RESOLVE = 42,
  YUKIIHOOK_C_FEATURE_CALLER_LR_THUNK_TRANSLATION = 43,
  YUKIIHOOK_C_FEATURE_SVE_PRESERVATION = 44,
  YUKIIHOOK_C_FEATURE_CROSS_DSO_ELF_GAPS = 45,
  YUKIIHOOK_C_FEATURE_DEAD_INIT_CAVES = 46,
  YUKIIHOOK_C_FEATURE_QUIESCE_PC_MIGRATION = 47,
  YUKIIHOOK_C_FEATURE_GCS_FULL_SUPPORT = 48,
  YUKIIHOOK_C_FEATURE_PAUTH_LR = 49,
  YUKIIHOOK_C_FEATURE_LISTENER_SHORT_CIRCUIT = 50,
  YUKIIHOOK_C_FEATURE_ARM32_DEFLECTOR = 51,
  YUKIIHOOK_C_FEATURE_FORK_SAFETY = 52,
  YUKIIHOOK_C_FEATURE_FOREIGN_STUB_COEXIST = 53,
  YUKIIHOOK_C_FEATURE_LINKER_API_BASELINE = 54,
  YUKIIHOOK_C_FEATURE_IDLE_STORAGE = 55,
  YUKIIHOOK_C_FEATURE_X64_ENGINE = 56,
  YUKIIHOOK_C_FEATURE_X86_ENGINE = 57,
  YUKIIHOOK_C_FEATURE_CET_IBT_SUPPORT = 58,
  YUKIIHOOK_C_FEATURE_CET_SHSTK_SUPPORT = 59,
  YUKIIHOOK_C_FEATURE_AVX_PRESERVATION = 60
};

enum yukiihook_c_arch {
  YUKIIHOOK_C_ARCH_UNKNOWN = 0,
  YUKIIHOOK_C_ARCH_ARM64 = 1,
  YUKIIHOOK_C_ARCH_ARM32 = 2,
  YUKIIHOOK_C_ARCH_X64 = 3,
  YUKIIHOOK_C_ARCH_X86 = 4
};

enum yukiihook_c_symbol_hook_state {
  YUKIIHOOK_C_SYM_STATE_PENDING = 0,
  YUKIIHOOK_C_SYM_STATE_INSTALLED = 1,
  YUKIIHOOK_C_SYM_STATE_FAILED = 2,
  YUKIIHOOK_C_SYM_STATE_CANCELLED = 3
};

enum yukiihook_c_symbol_hook_event {
  YUKIIHOOK_C_SYM_EVENT_INSTALLED = 1,
  YUKIIHOOK_C_SYM_EVENT_INSTALL_FAILED = 2,
  YUKIIHOOK_C_SYM_EVENT_UNLOADED = 3
};

enum yukiihook_c_symbol_hook_flags {
  YUKIIHOOK_C_SYM_HOOK_CHAIN = 1U << 0,
  YUKIIHOOK_C_SYM_HOOK_AUTO_REHOOK = 1U << 1
};

typedef struct yukiihook_c_hook yukiihook_c_hook;
typedef struct yukiihook_c_symbol_hook yukiihook_c_symbol_hook;
typedef struct yukiihook_c_invocation_listener yukiihook_c_invocation_listener;

typedef uint8_t (*yukiihook_c_patch_checked_fn)(uintptr_t addr, const void* expected,
                                                const void* replacement, size_t len, uint32_t flags,
                                                void* user_data);

typedef uint8_t (*yukiihook_c_discard_cow_fn)(uintptr_t addr, const void* patched,
                                              const void* saved, size_t len, void* user_data);

enum yukiihook_c_paused_peer_flags {
  YUKIIHOOK_C_PAUSED_PEER_FLAG_NONE = 0U,
  YUKIIHOOK_C_PAUSED_PEER_FLAG_EXITED = 1U << 0,
  YUKIIHOOK_C_PAUSED_PEER_FLAG_ON_ALTSTACK = 1U << 1
};

typedef struct yukiihook_c_paused_peer_frame {
  int32_t tid;
  uint32_t flags;
  uintptr_t pc;
  uintptr_t sp;
  uintptr_t lr;
  uint64_t arch_flags;
} yukiihook_c_paused_peer_frame;

typedef int (*yukiihook_c_pause_peers_fn)(const int32_t* tids, size_t count,
                                          yukiihook_c_paused_peer_frame* out_frames,
                                          uint64_t* out_session, void* user_data);

typedef void (*yukiihook_c_resume_peers_fn)(uint64_t session, void* user_data);

typedef struct yukiihook_c_patch_backend {
  uint32_t struct_size;
  uint32_t kind;
  yukiihook_c_patch_checked_fn patch_checked;
  yukiihook_c_discard_cow_fn discard_cow;
  void* user_data;
  uint32_t capabilities;
  uint32_t reserved;
  yukiihook_c_pause_peers_fn pause_blocked_peers;
  yukiihook_c_resume_peers_fn resume_blocked_peers;
} yukiihook_c_patch_backend;

typedef struct yukiihook_c_install_diagnostics {
  uint32_t struct_size;
  int32_t error;
  uint32_t stage;
  uint32_t selected_path;
  void* resolved_target;
  size_t symbol_bound;
  size_t patched_size;
  size_t copied_size;
  uint32_t failing_insn_offset;
  uint32_t failing_insn_bits;
} yukiihook_c_install_diagnostics;

typedef struct yukiihook_c_install_options {
  uint32_t struct_size;
  uint32_t flags;
  size_t max_patch_size;
  const yukiihook_c_patch_backend* backend_override;
  void** pre_publish_trampoline_slot;
  void** pre_publish_entry_slot;
  yukiihook_c_install_diagnostics* diagnostics;
} yukiihook_c_install_options;

typedef struct yukiihook_c_reclaim_policy {
  uint32_t struct_size;
  uint32_t mode;
  uint64_t grace_period_ns;
} yukiihook_c_reclaim_policy;

typedef struct yukiihook_c_hook_status {
  uint32_t struct_size;
  uint32_t phase;
  uint32_t backend_kind;
  uint8_t active;
  uint8_t restored;
  uint8_t patched_size;
  uint8_t reserved;
  void* target;
  void* original;
} yukiihook_c_hook_status;

typedef struct yukiihook_c_arm64_context {
  uint64_t x[29];
  uint64_t fp;
  uint64_t lr;
  uint64_t sp;
  uint64_t pc;
  uint64_t nzcv;
  uint8_t q[32][16];
} yukiihook_c_arm64_context;

typedef struct yukiihook_c_arm32_context {
  uint32_t r[13];
  uint32_t sp;
  uint32_t lr;
  uint32_t pc;
  uint32_t cpsr;
  uint32_t has_d16_d31;
  uint64_t d[32];
} yukiihook_c_arm32_context;

typedef struct yukiihook_c_x64_context {
  uint64_t rax, rcx, rdx, rbx;
  uint64_t rsp, rbp, rsi, rdi;
  uint64_t r8, r9, r10, r11;
  uint64_t r12, r13, r14, r15;
  uint64_t rip, rflags;
  uint32_t mxcsr;
  uint16_t fpu_cw;
  uint16_t reserved;
  uint8_t st0[16];
  uint8_t xmm[16][16];
} yukiihook_c_x64_context;

enum yukiihook_c_x86_fpu_ret_mode {
  YUKIIHOOK_C_X86_FPU_RET_NONE = 0,
  YUKIIHOOK_C_X86_FPU_RET_F32 = 1,
  YUKIIHOOK_C_X86_FPU_RET_F64 = 2
};

typedef struct yukiihook_c_x86_context {
  uint32_t eax, ecx, edx, ebx;
  uint32_t esp, ebp, esi, edi;
  uint32_t eip, eflags;
  uint32_t mxcsr;
  uint16_t fpu_cw;
  uint16_t fpu_ret_mode;
  uint64_t reserved;
  uint8_t st0[16];
  uint8_t xmm[8][16];
} yukiihook_c_x86_context;

typedef struct yukiihook_c_register_context {
  uint32_t struct_size;
  uint32_t arch;
  uint64_t address;
  union {
    yukiihook_c_arm64_context arm64;
    yukiihook_c_arm32_context arm32;
    yukiihook_c_x64_context x64;
    yukiihook_c_x86_context x86;
  } regs;
} yukiihook_c_register_context;

typedef void (*yukiihook_c_instrument_fn)(yukiihook_c_register_context* ctx, void* user_data);

typedef void (*yukiihook_c_symbol_hook_callback_fn)(yukiihook_c_symbol_hook* handle, uint32_t event,
                                                    int32_t error, void* resolved_addr,
                                                    void* original, void* user_data);

typedef struct yukiihook_c_symbol_hook_options {
  uint32_t struct_size;
  uint32_t flags;
  const yukiihook_c_install_options* install_options;
  yukiihook_c_symbol_hook_callback_fn callback;
  void* user_data;
  const char* sym_version;
  uint32_t resolve_flags;
  uint32_t reserved;
} yukiihook_c_symbol_hook_options;

typedef struct yukiihook_c_symbol_hook_status {
  uint32_t struct_size;
  uint32_t state;
  int32_t last_error;
  uint32_t reserved;
  void* resolved_addr;
  void* original;
} yukiihook_c_symbol_hook_status;

/* Optional Intel exception-unwinder integration for a module with a hidden
 * static unwinder. All four functions must belong to the same loaded image.
 * Register before publishing hooks; a successful registration pins that image
 * for the lifetime of the SDK instance. Its own unwinder shares the SDK image's
 * lifetime without a self-reference. No unregister operation is provided. */
/* These platform ABI tags must match <unwind.h>. */
struct _Unwind_Context; /* NOLINT(bugprone-reserved-identifier) */
#if defined(__arm__) && \
    !(defined(__USING_SJLJ_EXCEPTIONS__) || defined(__ARM_DWARF_EH__) || defined(__SEH__))
struct _Unwind_Control_Block; /* NOLINT(bugprone-reserved-identifier) */
typedef struct _Unwind_Control_Block yukiihook_c_unwind_exception;
#else
struct _Unwind_Exception; /* NOLINT(bugprone-reserved-identifier) */
typedef struct _Unwind_Exception yukiihook_c_unwind_exception;
#endif
#define YUKIIHOOK_C_UNWIND_PROVIDER_VERSION 1U
typedef struct yukiihook_c_unwind_provider {
  uint32_t struct_size;
  uint32_t version;
  uintptr_t (*get_ip)(struct _Unwind_Context* context);
  void (*set_gr)(struct _Unwind_Context* context, int reg, uintptr_t value);
  void (*set_ip)(struct _Unwind_Context* context, uintptr_t value);
  void (*resume)(yukiihook_c_unwind_exception* exception);
} yukiihook_c_unwind_provider;

YUKIIHOOK_API uint32_t yukiihook_c_get_abi_version(void) YUKIIHOOK_C_NOEXCEPT;
YUKIIHOOK_API int yukiihook_c_has_feature(uint32_t feature) YUKIIHOOK_C_NOEXCEPT;
YUKIIHOOK_API const char* yukiihook_c_error_name(int32_t error) YUKIIHOOK_C_NOEXCEPT;
YUKIIHOOK_API int32_t yukiihook_c_register_unwind_provider(
    const yukiihook_c_unwind_provider* provider) YUKIIHOOK_C_NOEXCEPT;

YUKIIHOOK_API void yukiihook_c_install_options_init_sized(yukiihook_c_install_options* options,
                                                          size_t size) YUKIIHOOK_C_NOEXCEPT;
#define yukiihook_c_install_options_init yukiihook_c_install_options_init_current
YUKIIHOOK_C_HEADER_INLINE void yukiihook_c_install_options_init_current(
    yukiihook_c_install_options* options) YUKIIHOOK_C_NOEXCEPT {
  yukiihook_c_install_options_init_sized(options, sizeof(*options));
}

YUKIIHOOK_API int32_t yukiihook_c_set_backend(const yukiihook_c_patch_backend* backend)
    YUKIIHOOK_C_NOEXCEPT;
YUKIIHOOK_API int32_t yukiihook_c_get_backend(yukiihook_c_patch_backend* out_backend)
    YUKIIHOOK_C_NOEXCEPT;
YUKIIHOOK_API uint8_t yukiihook_c_userspace_patch_checked(uintptr_t addr, const void* expected,
                                                          const void* replacement, size_t len,
                                                          uint32_t flags,
                                                          void* user_data) YUKIIHOOK_C_NOEXCEPT;

YUKIIHOOK_API uint8_t yukiihook_c_userspace_discard_cow(uintptr_t addr, const void* patched,
                                                        const void* saved, size_t len,
                                                        void* user_data) YUKIIHOOK_C_NOEXCEPT;

YUKIIHOOK_API int32_t yukiihook_c_hook_install(void* target, void* replacement,
                                               const yukiihook_c_install_options* options,
                                               void** out_original,
                                               yukiihook_c_hook** out_hook) YUKIIHOOK_C_NOEXCEPT;
YUKIIHOOK_API int32_t yukiihook_c_hook_uninstall(yukiihook_c_hook* hook,
                                                 uint32_t unhook_mode) YUKIIHOOK_C_NOEXCEPT;
YUKIIHOOK_API void yukiihook_c_hook_abandon(yukiihook_c_hook* hook) YUKIIHOOK_C_NOEXCEPT;
YUKIIHOOK_API int32_t yukiihook_c_hook_status_query(
    const yukiihook_c_hook* hook, yukiihook_c_hook_status* out_status) YUKIIHOOK_C_NOEXCEPT;

YUKIIHOOK_API int32_t yukiihook_c_chain_hook(void* target, void* replacement,
                                             const yukiihook_c_install_options* options,
                                             void** out_original) YUKIIHOOK_C_NOEXCEPT;
YUKIIHOOK_API int32_t yukiihook_c_chain_unhook(void* target, void* replacement,
                                               uint32_t unhook_mode) YUKIIHOOK_C_NOEXCEPT;

YUKIIHOOK_API void yukiihook_c_drain_retired(int force) YUKIIHOOK_C_NOEXCEPT;
YUKIIHOOK_API int yukiihook_c_is_idle(void) YUKIIHOOK_C_NOEXCEPT;

YUKIIHOOK_API int32_t yukiihook_c_set_reclaim_policy(const yukiihook_c_reclaim_policy* policy)
    YUKIIHOOK_C_NOEXCEPT;
YUKIIHOOK_API int32_t yukiihook_c_get_reclaim_policy(yukiihook_c_reclaim_policy* out_policy)
    YUKIIHOOK_C_NOEXCEPT;

YUKIIHOOK_API int32_t yukiihook_c_instrument_install(
    void* address, yukiihook_c_instrument_fn callback, void* user_data,
    const yukiihook_c_install_options* options, yukiihook_c_hook** out_hook) YUKIIHOOK_C_NOEXCEPT;

YUKIIHOOK_API void yukiihook_c_symbol_hook_options_init_sized(
    yukiihook_c_symbol_hook_options* options, size_t size) YUKIIHOOK_C_NOEXCEPT;
#define yukiihook_c_symbol_hook_options_init yukiihook_c_symbol_hook_options_init_current
YUKIIHOOK_C_HEADER_INLINE void yukiihook_c_symbol_hook_options_init_current(
    yukiihook_c_symbol_hook_options* options) YUKIIHOOK_C_NOEXCEPT {
  yukiihook_c_symbol_hook_options_init_sized(options, sizeof(*options));
}
YUKIIHOOK_API int32_t
yukiihook_c_symbol_hook_install(const char* lib_name, const char* sym_name, void* replacement,
                                const yukiihook_c_symbol_hook_options* options, void** out_original,
                                yukiihook_c_symbol_hook** out_handle) YUKIIHOOK_C_NOEXCEPT;
YUKIIHOOK_API int32_t yukiihook_c_symbol_hook_install_closure(
    const char* lib_name, const char* sym_name, void* replacement, void* hook_user_data,
    const yukiihook_c_symbol_hook_options* options, void** out_original,
    yukiihook_c_symbol_hook** out_handle) YUKIIHOOK_C_NOEXCEPT;
YUKIIHOOK_API int32_t yukiihook_c_symbol_attach(
    const char* lib_name, const char* sym_name, const yukiihook_c_invocation_listener* listener,
    const yukiihook_c_symbol_hook_options* options,
    yukiihook_c_symbol_hook** out_handle) YUKIIHOOK_C_NOEXCEPT;
YUKIIHOOK_API int32_t
yukiihook_c_symbol_instrument(const char* lib_name, const char* sym_name, size_t offset_bytes,
                              yukiihook_c_instrument_fn callback, void* instrument_user_data,
                              const yukiihook_c_symbol_hook_options* options,
                              yukiihook_c_symbol_hook** out_handle) YUKIIHOOK_C_NOEXCEPT;
YUKIIHOOK_API int32_t yukiihook_c_symbol_hook_uninstall(yukiihook_c_symbol_hook* handle,
                                                        uint32_t unhook_mode) YUKIIHOOK_C_NOEXCEPT;
YUKIIHOOK_API int32_t yukiihook_c_symbol_hook_status_query(
    const yukiihook_c_symbol_hook* handle,
    yukiihook_c_symbol_hook_status* out_status) YUKIIHOOK_C_NOEXCEPT;
YUKIIHOOK_API void yukiihook_c_linker_monitor_shutdown(void) YUKIIHOOK_C_NOEXCEPT;

enum yukiihook_c_pool_mapping_mode {
  YUKIIHOOK_C_POOL_MAP_AUTO = 0,
  YUKIIHOOK_C_POOL_MAP_ANONYMOUS_ONLY = 1,
  YUKIIHOOK_C_POOL_MAP_MEMFD_STEALTH = 2
};

typedef struct yukiihook_c_pool_policy {
  uint32_t struct_size;
  uint32_t mapping_mode;
  uint32_t name_vmas;
  uint32_t reserved;
  char vma_name[32];
} yukiihook_c_pool_policy;

enum yukiihook_c_owned_mapping_kind {
  YUKIIHOOK_C_MAPPING_TRAMPOLINE_RX = 1,
  YUKIIHOOK_C_MAPPING_TRAMPOLINE_RW = 2,
  YUKIIHOOK_C_MAPPING_ISLAND_RX = 3,
  YUKIIHOOK_C_MAPPING_ISLAND_RW = 4,
  YUKIIHOOK_C_MAPPING_ARENA_RW = 5
};

typedef struct yukiihook_c_owned_mapping {
  uint32_t struct_size;
  uint32_t kind;
  uint32_t prot;
  uint32_t reserved;
  uint64_t generation;
  uintptr_t base;
  size_t size;
} yukiihook_c_owned_mapping;

#define YUKIIHOOK_C_IMAGE_PROVIDER_VERSION 1U

enum yukiihook_c_image_flags {
  YUKIIHOOK_C_IMAGE_FLAG_PRIVATE = 1U << 0,
  YUKIIHOOK_C_IMAGE_FLAG_FILE_BACKED = 1U << 1,
  YUKIIHOOK_C_IMAGE_FLAG_SYSTEM = 1U << 2,
  YUKIIHOOK_C_IMAGE_FLAG_CLOSING = 1U << 3
};

enum yukiihook_c_image_event {
  YUKIIHOOK_C_IMAGE_EVENT_PRE_INIT = 1,
  YUKIIHOOK_C_IMAGE_EVENT_PRE_UNMAP = 2,
  YUKIIHOOK_C_IMAGE_EVENT_UNMAPPED = 3,
  YUKIIHOOK_C_IMAGE_EVENT_PRE_UNMAP_CHECK = 4
};

typedef struct yukiihook_c_image_view {
  uint32_t struct_size;
  uint32_t flags;
  uint64_t instance_token;
  uint64_t namespace_id;
  uintptr_t load_bias;
  uintptr_t mapping_start;
  size_t mapping_size;
  const void* program_headers;
  size_t program_header_count;
  const char* name;
} yukiihook_c_image_view;

typedef int (*yukiihook_c_image_visit_fn)(const yukiihook_c_image_view* view, void* user_data);

typedef struct yukiihook_c_image_provider {
  uint32_t struct_size;
  uint32_t version;
  void* context;
  int (*iterate_images)(void* context, yukiihook_c_image_visit_fn visitor, void* visitor_data);
  int (*find_by_address)(void* context, uintptr_t address, yukiihook_c_image_view* out_view);
  int (*lookup_symbol)(void* context, uint64_t instance_token, uint64_t namespace_id,
                       const char* sym_name, const char* sym_version, void** out_addr,
                       size_t* out_size);
  int (*acquire_lease)(void* context, uint64_t instance_token, uint64_t namespace_id,
                       uint64_t* out_lease_token);
  void (*release_lease)(void* context, uint64_t lease_token);
} yukiihook_c_image_provider;

enum yukiihook_c_resolve_flags {
  YUKIIHOOK_C_RESOLVE_DYNSYM = 1U << 0,
  YUKIIHOOK_C_RESOLVE_SYMTAB = 1U << 1,
  YUKIIHOOK_C_RESOLVE_DEBUGDATA = 1U << 2,
  YUKIIHOOK_C_RESOLVE_EVAL_IFUNC = 1U << 3,
  YUKIIHOOK_C_RESOLVE_PROVIDER = 1U << 4,
  YUKIIHOOK_C_RESOLVE_DEFAULT = 0x1fU,
  YUKIIHOOK_C_RESOLVE_ALLOW_CLONE_SUFFIX = 1U << 5,
  YUKIIHOOK_C_RESOLVE_NO_CACHE = 1U << 6
};

typedef struct yukiihook_c_symbol_info {
  uint32_t struct_size;
  uint32_t sym_type;
  void* address;
  size_t symbol_size;
  uintptr_t load_bias;
  uint64_t instance_token;
  uint32_t is_ifunc;
  uint32_t is_variant_pcs;
  char resolved_object[256];
} yukiihook_c_symbol_info;

typedef struct yukiihook_c_listener yukiihook_c_listener;
typedef struct yukiihook_c_chain_node yukiihook_c_chain_node;

typedef struct yukiihook_c_invocation_context {
  uint32_t struct_size;
  uint32_t arch;
  void* target_address;
  void* caller_lr;
  int32_t thread_id;
  int32_t saved_errno;
  void* listener_user_data;
  yukiihook_c_register_context* cpu_context;
  uint64_t invocation_data[8];
} yukiihook_c_invocation_context;

typedef void (*yukiihook_c_on_enter_fn)(yukiihook_c_invocation_context* ctx);
typedef void (*yukiihook_c_on_leave_fn)(yukiihook_c_invocation_context* ctx);

enum yukiihook_c_listener_flags {
  YUKIIHOOK_C_LISTENER_NO_SIMD = 1U << 0,
  YUKIIHOOK_C_LISTENER_UNIGNORABLE = 1U << 1,
  YUKIIHOOK_C_LISTENER_FILTER_TID = 1U << 2
};

struct yukiihook_c_invocation_listener {
  uint32_t struct_size;
  uint32_t flags;
  yukiihook_c_on_enter_fn on_enter;
  yukiihook_c_on_leave_fn on_leave;
  void* user_data;
  int32_t target_tid;
  uint32_t reserved;
};

enum yukiihook_c_record_op {
  YUKIIHOOK_C_REC_INSTALL = 1,
  YUKIIHOOK_C_REC_UNINSTALL = 2,
  YUKIIHOOK_C_REC_CHAIN_HOOK = 3,
  YUKIIHOOK_C_REC_CHAIN_UNHOOK = 4,
  YUKIIHOOK_C_REC_INSTRUMENT = 5,
  YUKIIHOOK_C_REC_ATTACH = 6,
  YUKIIHOOK_C_REC_DETACH = 7,
  YUKIIHOOK_C_REC_SYM_INSTALL = 8,
  YUKIIHOOK_C_REC_SYM_UNINSTALL = 9,
  YUKIIHOOK_C_REC_TRANSACTION = 10
};

typedef struct yukiihook_c_flight_record {
  uint32_t struct_size;
  uint32_t operation;
  uint64_t sequence;
  uint64_t timestamp_ns;
  int32_t error;
  uint32_t stage;
  uint32_t selected_path;
  uint32_t patched_size;
  uintptr_t target_addr;
  uintptr_t trampoline_addr;
  uintptr_t caller_addr;
  uint32_t orig_insn_words[2];
  char lib_name[64];
  char sym_name[64];
} yukiihook_c_flight_record;

YUKIIHOOK_API int32_t yukiihook_c_set_pool_policy(const yukiihook_c_pool_policy* policy)
    YUKIIHOOK_C_NOEXCEPT;
YUKIIHOOK_API int32_t yukiihook_c_get_pool_policy(yukiihook_c_pool_policy* out_policy)
    YUKIIHOOK_C_NOEXCEPT;
YUKIIHOOK_API int32_t yukiihook_c_enumerate_owned_mappings(yukiihook_c_owned_mapping* out_records,
                                                           size_t capacity,
                                                           size_t* out_total) YUKIIHOOK_C_NOEXCEPT;

YUKIIHOOK_API int32_t yukiihook_c_set_image_provider(const yukiihook_c_image_provider* provider)
    YUKIIHOOK_C_NOEXCEPT;
YUKIIHOOK_API int32_t yukiihook_c_notify_image_event(
    uint32_t event, const yukiihook_c_image_view* view) YUKIIHOOK_C_NOEXCEPT;

// On AArch64 without signal guards, an object is omitted if its allocation tag
// cannot be determined safely. Software tags already present in the ELF are preserved.
YUKIIHOOK_API int32_t
yukiihook_c_resolve_symbol(const char* lib_name, const char* sym_name, const char* sym_version,
                           uint32_t flags, yukiihook_c_symbol_info* out_info) YUKIIHOOK_C_NOEXCEPT;

// Resolves an exported symbol from a caller-supplied image view.
// Pure .dynsym lookups (flags == 0 or YUKIIHOOK_C_RESOLVE_DYNSYM [|
// YUKIIHOOK_C_RESOLVE_EVAL_IFUNC | YUKIIHOOK_C_RESOLVE_NO_CACHE]) operate strictly in-memory with
// zero disk I/O and are available in all profiles including LITE. Extended flags (SYMTAB,
// DEBUGDATA, ALLOW_CLONE_SUFFIX) require YUKIIHOOK_ENABLE_SYMBOL_RESOLVER.
YUKIIHOOK_API int32_t yukiihook_c_resolve_image_symbol(
    const yukiihook_c_image_view* view, const char* sym_name, const char* sym_version,
    uint32_t flags, yukiihook_c_symbol_info* out_info) YUKIIHOOK_C_NOEXCEPT;

YUKIIHOOK_API int32_t yukiihook_c_attach(void* target,
                                         const yukiihook_c_invocation_listener* listener,
                                         const yukiihook_c_install_options* options,
                                         yukiihook_c_listener** out_handle) YUKIIHOOK_C_NOEXCEPT;
YUKIIHOOK_API int32_t yukiihook_c_detach(yukiihook_c_listener* handle,
                                         uint32_t unhook_mode) YUKIIHOOK_C_NOEXCEPT;

YUKIIHOOK_API int32_t yukiihook_c_hook_install_closure(
    void* target, void* replacement, void* user_data, const yukiihook_c_install_options* options,
    void** out_original, yukiihook_c_hook** out_hook) YUKIIHOOK_C_NOEXCEPT;
YUKIIHOOK_API int32_t yukiihook_c_chain_hook_closure(
    void* target, void* replacement, void* user_data, const yukiihook_c_install_options* options,
    void** out_original, yukiihook_c_chain_node** out_node) YUKIIHOOK_C_NOEXCEPT;
YUKIIHOOK_API int32_t yukiihook_c_chain_unhook_node(yukiihook_c_chain_node* node,
                                                    uint32_t unhook_mode) YUKIIHOOK_C_NOEXCEPT;
YUKIIHOOK_API void* yukiihook_c_get_current_hook_data(void) YUKIIHOOK_C_NOEXCEPT;
YUKIIHOOK_API void* yukiihook_c_get_current_original(void) YUKIIHOOK_C_NOEXCEPT;
YUKIIHOOK_API void* yukiihook_c_get_current_caller_address(void) YUKIIHOOK_C_NOEXCEPT;

YUKIIHOOK_API void yukiihook_c_ignore_current_thread(void) YUKIIHOOK_C_NOEXCEPT;
YUKIIHOOK_API void yukiihook_c_unignore_current_thread(void) YUKIIHOOK_C_NOEXCEPT;
YUKIIHOOK_API int yukiihook_c_is_current_thread_ignored(void) YUKIIHOOK_C_NOEXCEPT;

YUKIIHOOK_API int32_t yukiihook_c_begin_transaction(void) YUKIIHOOK_C_NOEXCEPT;
YUKIIHOOK_API int32_t yukiihook_c_end_transaction(void) YUKIIHOOK_C_NOEXCEPT;
YUKIIHOOK_API int32_t yukiihook_c_abort_transaction(void) YUKIIHOOK_C_NOEXCEPT;

YUKIIHOOK_API int32_t yukiihook_c_set_record_capacity(size_t capacity) YUKIIHOOK_C_NOEXCEPT;
YUKIIHOOK_API void yukiihook_c_clear_records(void) YUKIIHOOK_C_NOEXCEPT;
YUKIIHOOK_API int32_t yukiihook_c_get_records(yukiihook_c_flight_record* out_records,
                                              size_t capacity,
                                              size_t* out_written) YUKIIHOOK_C_NOEXCEPT;
YUKIIHOOK_API int32_t yukiihook_c_dump_records_fd(int fd) YUKIIHOOK_C_NOEXCEPT;

YUKIIHOOK_API void yukiihook_c_set_trap_fallback(int enabled) YUKIIHOOK_C_NOEXCEPT;
YUKIIHOOK_API int yukiihook_c_get_trap_fallback(void) YUKIIHOOK_C_NOEXCEPT;
YUKIIHOOK_API void* yukiihook_c_strip_pac(void* ptr) YUKIIHOOK_C_NOEXCEPT;
YUKIIHOOK_API void* yukiihook_c_load_original_slot(void* const* storage) YUKIIHOOK_C_NOEXCEPT;

typedef struct yukiihook_c_image_observer yukiihook_c_image_observer;
typedef int32_t (*yukiihook_c_image_event_fn)(uint32_t event, const yukiihook_c_image_view* view,
                                              void* user_data);

YUKIIHOOK_API int32_t
yukiihook_c_register_image_observer(yukiihook_c_image_event_fn callback, void* user_data,
                                    yukiihook_c_image_observer** out_handle) YUKIIHOOK_C_NOEXCEPT;
YUKIIHOOK_API int32_t yukiihook_c_unregister_image_observer(yukiihook_c_image_observer* handle)
    YUKIIHOOK_C_NOEXCEPT;

typedef struct yukiihook_c_slot_interceptor yukiihook_c_slot_interceptor;

enum yukiihook_c_slot_flags {
  YUKIIHOOK_C_SLOT_SAFE_RECLAIM = 1U << 0,
  YUKIIHOOK_C_SLOT_NO_REENTRANT = 1U << 1,
  YUKIIHOOK_C_SLOT_THUMB_CALLABLE = 1U << 2,
  YUKIIHOOK_C_SLOT_CHAIN_APPEND = 1U << 3
};

YUKIIHOOK_API int32_t yukiihook_c_slot_interceptor_create_closure(
    void* replacement, void* user_data, uint32_t flags, void** out_stub_entry,
    void*** out_original_slot, yukiihook_c_slot_interceptor** out_handle) YUKIIHOOK_C_NOEXCEPT;
YUKIIHOOK_API int32_t yukiihook_c_slot_interceptor_create_chain(
    uint32_t flags, void** out_stub_entry, void*** out_original_slot,
    yukiihook_c_slot_interceptor** out_handle) YUKIIHOOK_C_NOEXCEPT;
YUKIIHOOK_API int32_t yukiihook_c_slot_chain_add(
    yukiihook_c_slot_interceptor* interceptor, void* replacement, void* user_data, uint32_t flags,
    void** out_next_callable, yukiihook_c_chain_node** out_node) YUKIIHOOK_C_NOEXCEPT;
YUKIIHOOK_API int32_t yukiihook_c_slot_chain_remove(
    yukiihook_c_slot_interceptor* interceptor, yukiihook_c_chain_node* node) YUKIIHOOK_C_NOEXCEPT;
YUKIIHOOK_API int32_t yukiihook_c_slot_interceptor_create_listener(
    uint32_t flags, void** out_stub_entry, void*** out_original_slot,
    yukiihook_c_slot_interceptor** out_handle) YUKIIHOOK_C_NOEXCEPT;
YUKIIHOOK_API int32_t yukiihook_c_slot_listener_add(
    yukiihook_c_slot_interceptor* interceptor, const yukiihook_c_invocation_listener* listener,
    yukiihook_c_listener** out_listener) YUKIIHOOK_C_NOEXCEPT;
YUKIIHOOK_API int32_t yukiihook_c_slot_listener_remove(
    yukiihook_c_slot_interceptor* interceptor, yukiihook_c_listener* listener) YUKIIHOOK_C_NOEXCEPT;
YUKIIHOOK_API int32_t
yukiihook_c_slot_interceptor_active_calls(const yukiihook_c_slot_interceptor* interceptor,
                                          uint32_t* out_active_calls) YUKIIHOOK_C_NOEXCEPT;
YUKIIHOOK_API int32_t yukiihook_c_slot_interceptor_release(
    yukiihook_c_slot_interceptor* interceptor) YUKIIHOOK_C_NOEXCEPT;

enum yukiihook_c_scan_flags {
  YUKIIHOOK_C_SCAN_EXEC_ONLY = 1U << 0,
  YUKIIHOOK_C_SCAN_READABLE_DATA = 1U << 1,
  YUKIIHOOK_C_SCAN_ALIGN_2 = 1U << 2,
  YUKIIHOOK_C_SCAN_ALIGN_4 = 1U << 3,
  YUKIIHOOK_C_SCAN_ALLOW_XOM = 1U << 4,
  YUKIIHOOK_C_SCAN_THUMB_BIT = 1U << 5,
  YUKIIHOOK_C_SCAN_PROVIDER = 1U << 6,
  YUKIIHOOK_C_SCAN_DEFAULT_CODE = YUKIIHOOK_C_SCAN_EXEC_ONLY | YUKIIHOOK_C_SCAN_PROVIDER
};

YUKIIHOOK_API int32_t yukiihook_c_scan_pattern(const void* base, size_t size, const char* pattern,
                                               uint32_t flags, void** out_matches, size_t capacity,
                                               size_t* out_total) YUKIIHOOK_C_NOEXCEPT;
YUKIIHOOK_API int32_t yukiihook_c_scan_masked(const void* base, size_t size, const uint8_t* bytes,
                                              const uint8_t* masks, size_t pattern_len,
                                              uint32_t flags, void** out_matches, size_t capacity,
                                              size_t* out_total) YUKIIHOOK_C_NOEXCEPT;
YUKIIHOOK_API int32_t yukiihook_c_scan_image_pattern(const char* lib_name, const char* pattern,
                                                     uint32_t flags, void** out_matches,
                                                     size_t capacity,
                                                     size_t* out_total) YUKIIHOOK_C_NOEXCEPT;

// Arguments are borrowed for this call. The visitor must not throw. Return zero
// to continue, or nonzero to stop successfully. Both enumeration APIs can
// return YUKIIHOOK_C_OUT_OF_MEMORY after earlier visits. Discard partial
// results if a complete list is required. NO_CACHE bypasses the shared ELF
// cache but still permits temporary name, deduplication and XZ storage.
typedef int (*yukiihook_c_symbol_visit_fn)(const yukiihook_c_symbol_info* info,
                                           const char* sym_name, const char* sym_version,
                                           void* user_data);

YUKIIHOOK_API int32_t yukiihook_c_enumerate_symbols(const char* lib_name, uint32_t resolve_flags,
                                                    yukiihook_c_symbol_visit_fn visitor,
                                                    void* user_data) YUKIIHOOK_C_NOEXCEPT;

// Enumerates symbols from a caller-supplied image view.
// Pure .dynsym enumeration (resolve_flags == 0 or YUKIIHOOK_C_RESOLVE_DYNSYM [|
// YUKIIHOOK_C_RESOLVE_EVAL_IFUNC | YUKIIHOOK_C_RESOLVE_NO_CACHE]) operates strictly in-memory with
// zero disk I/O and is available in all profiles including LITE. Extended flags (SYMTAB,
// DEBUGDATA) require YUKIIHOOK_ENABLE_SYMBOL_RESOLVER. Symbols are deduplicated across the
// enabled sources. YUKIIHOOK_C_RESOLVE_PROVIDER and YUKIIHOOK_C_RESOLVE_ALLOW_CLONE_SUFFIX are
// rejected with YUKIIHOOK_C_INVALID_ARGUMENT.
YUKIIHOOK_API int32_t yukiihook_c_enumerate_image_symbols(const yukiihook_c_image_view* view,
                                                          uint32_t resolve_flags,
                                                          yukiihook_c_symbol_visit_fn visitor,
                                                          void* user_data) YUKIIHOOK_C_NOEXCEPT;

typedef struct yukiihook_c_address_info {
  uint32_t struct_size;
  uint32_t flags;
  void* queried_address;
  uintptr_t image_base;
  uintptr_t load_bias;
  uint64_t instance_token;
  void* symbol_address;
  size_t symbol_size;
  size_t symbol_offset;
  uint32_t sym_type;
  uint32_t reserved;
  char object_path[256];
  char symbol_name[256];
} yukiihook_c_address_info;

#if (YUKIIHOOK_ARCH_X86 || YUKIIHOOK_ARCH_X64) && defined(__linux__) && \
    (defined(__cplusplus) || (defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L))
// Packing can change an array's stride or reduce alignment without changing size.
#ifdef __cplusplus
#define YUKIIHOOK_ABI_ASSERT static_assert
#define YUKIIHOOK_ABI_ALIGNOF alignof
#else
#define YUKIIHOOK_ABI_ASSERT _Static_assert
#define YUKIIHOOK_ABI_ALIGNOF _Alignof
#endif
#if YUKIIHOOK_ARCH_X86
YUKIIHOOK_ABI_ASSERT(YUKIIHOOK_ABI_ALIGNOF(yukiihook_c_register_context) == 4U &&
                         sizeof(yukiihook_c_symbol_info) == 292U &&
                         offsetof(yukiihook_c_symbol_info, instance_token) == 20U &&
                         sizeof(yukiihook_c_address_info) == 560U &&
                         offsetof(yukiihook_c_address_info, instance_token) == 20U &&
                         sizeof(yukiihook_c_flight_record) == 188U,
                     "YukiIhook i386 ABI requires the default 4-byte struct alignment. "
                     "Check -malign-double, -fpack-struct and #pragma pack.");
#else
YUKIIHOOK_ABI_ASSERT(YUKIIHOOK_ABI_ALIGNOF(yukiihook_c_register_context) == 8U &&
                         sizeof(yukiihook_c_symbol_info) == 304U &&
                         offsetof(yukiihook_c_symbol_info, instance_token) == 32U &&
                         sizeof(yukiihook_c_address_info) == 584U &&
                         offsetof(yukiihook_c_address_info, instance_token) == 32U &&
                         sizeof(yukiihook_c_flight_record) == 200U,
                     "YukiIhook x86_64 ABI requires the default 8-byte struct alignment. "
                     "Check -fpack-struct and #pragma pack.");
#endif
#undef YUKIIHOOK_ABI_ALIGNOF
#undef YUKIIHOOK_ABI_ASSERT
#endif

YUKIIHOOK_API int32_t yukiihook_c_resolve_address(const void* address, uint32_t resolve_flags,
                                                  yukiihook_c_address_info* out_info)
    YUKIIHOOK_C_NOEXCEPT;

enum yukiihook_c_insn_ref_kind {
  YUKIIHOOK_C_INSN_REF_NONE = 0,
  YUKIIHOOK_C_INSN_REF_BRANCH = 1,
  YUKIIHOOK_C_INSN_REF_CALL = 2,
  YUKIIHOOK_C_INSN_REF_CODE_OR_DATA_ADDR = 3,
  YUKIIHOOK_C_INSN_REF_MEM_LOAD_STORE = 4
};

enum yukiihook_c_decode_flags {
  YUKIIHOOK_C_DECODE_FUSE_PAIR = 1U << 0,
  YUKIIHOOK_C_DECODE_SINGLE_INSN = 1U << 1,
  YUKIIHOOK_C_DECODE_DEREF_GOT = 1U << 2,
  YUKIIHOOK_C_DECODE_THUMB = 1U << 3,
  YUKIIHOOK_C_DECODE_ARM = 1U << 4,
  YUKIIHOOK_C_DECODE_DEFAULT = YUKIIHOOK_C_DECODE_FUSE_PAIR
};

typedef struct yukiihook_c_insn_target_info {
  uint32_t struct_size;
  uint32_t ref_kind;
  uint32_t insn_size;
  uint32_t arch;
  void* target_address;
} yukiihook_c_insn_target_info;

YUKIIHOOK_API int32_t yukiihook_c_decode_insn_target(const void* insn_address, uint32_t flags,
                                                     yukiihook_c_insn_target_info* out_info)
    YUKIIHOOK_C_NOEXCEPT;

enum yukiihook_c_backtrace_flags {
  YUKIIHOOK_C_BACKTRACE_FAST_FP = 1U << 0,
  YUKIIHOOK_C_BACKTRACE_ACCURATE = 1U << 1,
  YUKIIHOOK_C_BACKTRACE_SKIP_INTERNAL = 1U << 2,
  YUKIIHOOK_C_BACKTRACE_DEFAULT =
      YUKIIHOOK_C_BACKTRACE_ACCURATE | YUKIIHOOK_C_BACKTRACE_SKIP_INTERNAL
};

enum yukiihook_c_backtrace_frame_flags {
  YUKIIHOOK_C_BT_FRAME_SHADOW_RESTORED = 1U << 0,
  YUKIIHOOK_C_BT_FRAME_TRAMPOLINE_MAPPED = 1U << 1
};

typedef struct yukiihook_c_backtrace_frame {
  uint32_t struct_size;
  uint32_t flags;
  void* pc;
  uintptr_t sp;
} yukiihook_c_backtrace_frame;

YUKIIHOOK_API int32_t yukiihook_c_backtrace(const yukiihook_c_register_context* optional_context,
                                            uint32_t flags, yukiihook_c_backtrace_frame* out_frames,
                                            size_t capacity,
                                            size_t* out_total) YUKIIHOOK_C_NOEXCEPT;

YUKIIHOOK_API void yukiihook_c_chain_abandon_node(yukiihook_c_chain_node* node)
    YUKIIHOOK_C_NOEXCEPT;
YUKIIHOOK_API void yukiihook_c_listener_abandon(yukiihook_c_listener* handle) YUKIIHOOK_C_NOEXCEPT;
YUKIIHOOK_API void yukiihook_c_symbol_hook_abandon(yukiihook_c_symbol_hook* handle)
    YUKIIHOOK_C_NOEXCEPT;
YUKIIHOOK_API int32_t yukiihook_c_invocation_skip_original(yukiihook_c_invocation_context* ctx)
    YUKIIHOOK_C_NOEXCEPT;
YUKIIHOOK_API int32_t yukiihook_c_invocation_is_original_skipped(
    const yukiihook_c_invocation_context* ctx) YUKIIHOOK_C_NOEXCEPT;
YUKIIHOOK_API int32_t yukiihook_c_invocation_return_u64(yukiihook_c_invocation_context* ctx,
                                                        uint64_t value) YUKIIHOOK_C_NOEXCEPT;
YUKIIHOOK_API int32_t yukiihook_c_invocation_return_f32(yukiihook_c_invocation_context* ctx,
                                                        float value) YUKIIHOOK_C_NOEXCEPT;
YUKIIHOOK_API int32_t yukiihook_c_invocation_return_f64(yukiihook_c_invocation_context* ctx,
                                                        double value) YUKIIHOOK_C_NOEXCEPT;

enum yukiihook_c_fork_mode {
  YUKIIHOOK_C_FORK_NONE = 0,
  YUKIIHOOK_C_FORK_NATIVE = 1,
  YUKIIHOOK_C_FORK_HOST_DISPATCHER = 2
};

enum yukiihook_c_fork_phase {
  YUKIIHOOK_C_FORK_READY = 0,
  YUKIIHOOK_C_FORK_DRAINING = 1,
  YUKIIHOOK_C_FORK_REJECTED = 2
};

enum yukiihook_c_fork_reason {
  YUKIIHOOK_C_FORK_REASON_NONE = 0,
  YUKIIHOOK_C_FORK_REASON_TIMEOUT = 1,
  YUKIIHOOK_C_FORK_REASON_REENTRY = 2,
  YUKIIHOOK_C_FORK_REASON_PROTOCOL = 3,
  YUKIIHOOK_C_FORK_REASON_RECOVERY = 4
};

typedef void (*yukiihook_c_fork_callback_fn)(void* context);

typedef struct yukiihook_c_fork_callbacks {
  yukiihook_c_fork_callback_fn prepare;
  yukiihook_c_fork_callback_fn parent;
  yukiihook_c_fork_callback_fn child;
  void* context;
} yukiihook_c_fork_callbacks;

typedef int (*yukiihook_c_fork_subscribe_fn)(void* host_context,
                                             const yukiihook_c_fork_callbacks* callbacks,
                                             uint64_t* out_subscription);
typedef int (*yukiihook_c_fork_unsubscribe_fn)(void* host_context, uint64_t subscription);

typedef struct yukiihook_c_fork_config {
  uint32_t struct_size;
  uint32_t mode;
  uint32_t timeout_ms;
  uint32_t reserved;
  void* context;
  yukiihook_c_fork_subscribe_fn subscribe;
  yukiihook_c_fork_unsubscribe_fn unsubscribe_and_drain;
} yukiihook_c_fork_config;

typedef struct yukiihook_c_fork_status {
  uint32_t struct_size;
  uint32_t mode;
  uint32_t phase;
  uint32_t reason;
  uint32_t pid;
  uint32_t generation;
} yukiihook_c_fork_status;

YUKIIHOOK_API int32_t yukiihook_c_enable_atfork(const yukiihook_c_fork_config* config)
    YUKIIHOOK_C_NOEXCEPT;
YUKIIHOOK_API int32_t yukiihook_c_disable_atfork(void) YUKIIHOOK_C_NOEXCEPT;
YUKIIHOOK_API int32_t yukiihook_c_get_fork_status(yukiihook_c_fork_status* out_status)
    YUKIIHOOK_C_NOEXCEPT;
YUKIIHOOK_API int32_t yukiihook_c_prepare_fork(void) YUKIIHOOK_C_NOEXCEPT;
YUKIIHOOK_API int32_t yukiihook_c_after_fork_parent(void) YUKIIHOOK_C_NOEXCEPT;
YUKIIHOOK_API int32_t yukiihook_c_after_fork_child(void) YUKIIHOOK_C_NOEXCEPT;

enum yukiihook_c_stub_kind {
  YUKIIHOOK_C_STUB_NONE = 0,
  YUKIIHOOK_C_STUB_PLT = 1,
  YUKIIHOOK_C_STUB_DIRECT_BRANCH = 2,
  YUKIIHOOK_C_STUB_LITERAL_JUMP = 3,
  YUKIIHOOK_C_STUB_IMM_BUILD_JUMP = 4,
  YUKIIHOOK_C_STUB_ADRP_ADD_JUMP = 5,
  YUKIIHOOK_C_STUB_DEFLECTOR = 6
};

typedef struct yukiihook_c_stub_info {
  uint32_t struct_size;
  uint32_t kind;
  uint32_t stub_size;
  uint32_t arch;
  uint32_t is_yukiihook_owned;
  uint32_t reserved;
  void* target_address;
} yukiihook_c_stub_info;

YUKIIHOOK_API int32_t yukiihook_c_inspect_target_stub(
    const void* target, yukiihook_c_stub_info* out_info) YUKIIHOOK_C_NOEXCEPT;

#define YUKIIHOOK_ANDROID_NATIVE_LINKER_MIN_API 31U

enum yukiihook_c_linker_monitor_mode {
  YUKIIHOOK_C_LINKER_MONITOR_UNINITIALIZED = 0,
  YUKIIHOOK_C_LINKER_MONITOR_NATIVE_ACTIVE = 1,
  YUKIIHOOK_C_LINKER_MONITOR_PROVIDER_ONLY = 2,
  YUKIIHOOK_C_LINKER_MONITOR_UNSUPPORTED_API = 3,
  YUKIIHOOK_C_LINKER_MONITOR_UNAVAILABLE = 4
};

enum yukiihook_c_linker_hook_bits {
  YUKIIHOOK_C_LINKER_HOOK_CTOR = 1U << 0,
  YUKIIHOOK_C_LINKER_HOOK_DTOR = 1U << 1,
  YUKIIHOOK_C_LINKER_HOOK_DLOPEN = 1U << 2,
  YUKIIHOOK_C_LINKER_HOOK_DLOPEN_EXT = 1U << 3,
  YUKIIHOOK_C_LINKER_HOOK_DLCLOSE = 1U << 4
};

typedef struct yukiihook_c_linker_monitor_info {
  uint32_t struct_size;
  uint32_t min_native_api;
  uint32_t detected_api;
  uint32_t mode;
  uint32_t has_image_provider;
  uint32_t native_hooks_mask;
} yukiihook_c_linker_monitor_info;

YUKIIHOOK_API int32_t yukiihook_c_get_linker_monitor_info(yukiihook_c_linker_monitor_info* out_info)
    YUKIIHOOK_C_NOEXCEPT;

YUKIIHOOK_API int32_t yukiihook_c_trim_idle_storage(void) YUKIIHOOK_C_NOEXCEPT;

// NOLINTEND(modernize-use-using, modernize-redundant-void-arg)

#ifdef __cplusplus
}  // extern "C"
#endif

#undef YUKIIHOOK_C_HEADER_INLINE

#endif  // YUKIIHOOK_H_
