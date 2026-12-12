# YukiIhook C and C++ APIs

Public entry points are declared in `include/yukiihook.h` (C11 ABI v1, binary
backward-compatible) and wrapped in `include/yukiihook.hpp` (header-only C++17
under `namespace yukiihook`).

The C option initializers in the current header pass the caller's structure size.
The original binary entry points initialize the complete published v1 layouts,
including `diagnostics`, `sym_version` and `resolve_flags`. Callers that allocate only
the shorter supported prefixes can pass their byte counts to the `_init_sized` functions.

## Patch Backends & Batch Transactions

YukiIhook separates instruction relocation from target code-page writes through
`yukiihook_c_patch_backend` (`USERSPACE`, `KERNEL`, `CUSTOM`, `AUTO`) and
backend capability flags (`CROSS_PAGE`, `NO_USERSPACE_QUIESCE`,
`KERNEL_ICACHE_SYNC`, `NO_COW`).

When installing many hooks at startup, wrap them in
`yukiihook_c_begin_transaction()` / `yukiihook_c_end_transaction()` (or RAII
`yukiihook::Transaction`) to pack trampoline and stub allocations onto per-thread
deferred `RW` pool pages, seal them to `RX` in one batch, and commit all target
patches under a single `QuiesceGuard` and coalesced `membarrier`. Calling
`yukiihook_c_abort_transaction()` (`Transaction::abort()`) or leaving a
`yukiihook::Transaction` scope without `commit()` cancels staged patches,
releases uncommitted pool slots, and restores pre-published `OriginalSlot`
values.

In C++17 (`namespace yukiihook`), `yukiihook::Hook` follows the same RAII
ownership model as `ChainNode`, `Listener`, `SymbolHook`, and `ImageObserver`:
destroying or move-assigning a live handle automatically runs bounded-retry
teardown (falling back to `UnhookMode::kBypassOnForeignOverwrite` on
`Error::kPatchRejected` before `abandon()`). By default, `uninstall` / `unhook` /
`detach` is non-blocking with respect to callbacks already executing on other
threads; combine `YUKIIHOOK_C_UNHOOK_WAIT_CALLBACKS` (`UnhookMode::kWaitCallbacks`)
with the unhook mode when synchronous draining of peer-thread tracked callbacks
(`SAFE_RECLAIM_PROXY`, closures, `NO_REENTRANT`, `InvocationListener`, or
`instrument`) is required before freeing callback code or context; plain
zero-frame `hook_install` / `chain_hook` stubs synchronize relay transition
windows via `QuiesceGuard` without tracking full callback body duration
(reentrant calls on the current thread are skipped to avoid self-deadlock). Call
`hook.abandon()` (`yukiihook_c_hook_abandon`), `node.abandon()`
(`yukiihook_c_chain_abandon_node`), `listener.abandon()`
(`yukiihook_c_listener_abandon`), or `sym_hook.abandon()`
(`yukiihook_c_symbol_hook_abandon`) when a registration is intentionally
permanent for the life of the process; orphaned active-target metadata remains
registered for `PRE_UNMAP` busy checks and `backtrace` trampoline PC restoration.

## Install Flags & Diagnostics

`yukiihook_c_install_options::flags` (`yukiihook::InstallOptions`) supports:

- `YUKIIHOOK_C_INSTALL_PREFER_RELATIVE`: Prefer 4B/8B relative branches (enabled
  by default when `options == NULL` or initialized via
  `yukiihook_c_install_options_init` / `yukiihook::InstallOptions`).
- `YUKIIHOOK_C_INSTALL_FOLLOW_THUNK`: Resolve multi-hop `B` / `ADRP+ADD+BR` /
  PLT thunks to the underlying implementation before patching.
- `YUKIIHOOK_C_INSTALL_PENETRATE_FOREIGN_STUB`: When combined with
  `FOLLOW_THUNK`, also penetrate foreign literal-jump and immediate-build inline
  detour stubs (`yukiihook_c_inspect_target_stub` / `yukiihook::inspect_target_stub`
  classifies stub ownership and target addresses). When uninstalling a hook
  overwritten by a foreign hook, pass
  `YUKIIHOOK_C_UNHOOK_BYPASS_ON_FOREIGN_OVERWRITE`
  (`UnhookMode::kBypassOnForeignOverwrite`) to switch YukiIhook's entry/proxy
  stub into passthrough mode without clobbering the foreign patch.
- `YUKIIHOOK_C_INSTALL_ALLOW_TANGO_MULTITHREAD`: Allow multi-word userspace
  quiesce patching when running under a Tango binary translator.
- `YUKIIHOOK_C_INSTALL_SAFE_RECLAIM_PROXY`: Route calls through a refcounted
  entry/exit dispatcher that withholds reclamation while calls are in flight.
- `YUKIIHOOK_C_INSTALL_ALLOW_ELF_GAPS`: Borrow verified zero-filled tail padding
  in same-image and immortal system DSO (`libc.so`, `libdl.so`, `DF_1_NODELETE`)
  `PF_X` ELF segments when `±128 MiB` / `±16 MiB` VMA space is congested.
- `YUKIIHOOK_C_INSTALL_ALLOW_DEAD_INIT_CAVES`: Opt-in fallback borrowing
  exact-matched post-startup one-shot initialization symbol bodies (such as
  `__linker_init_post_relocation` and `art::Runtime::Init`, rejecting compiler
  `.cold`/`.part` split suffixes) only after proving initialization completion
  (stack-frame absence or `JNI_GetCreatedJavaVMs`), verifying no thread PC or
  stack frame references the range, and scanning the segment for intra-module
  PC-relative references.
- `YUKIIHOOK_C_INSTALL_NO_REENTRANT`: Automatically bypass the replacement to
  `original` on same-thread recursive reentry.
- `YUKIIHOOK_C_INSTALL_CHAIN_APPEND`: Append new `chain_hook` /
  `chain_hook_closure` nodes at the FIFO tail instead of prepending at the LIFO
  head.
- `YUKIIHOOK_C_INSTALL_INSTRUMENT_NO_SIMD`: Skip `Q0..Q31` / `D0..D31` (and
  ARMv9 SVE/SME) vector saves in `instrument` callbacks for low-overhead
  GPR-only tracing. When omitted, AArch64 proxy, listener, and instrumentation
  dispatchers automatically preserve live SVE / Streaming SME `Z0..Z31`,
  `P0..P15`, and `FFR` state whenever hardware SVE/SME is active.
- `YUKIIHOOK_C_INSTALL_ALLOW_TRAP` / `YUKIIHOOK_C_INSTALL_FORCE_TRAP` (or
  process-wide `yukiihook_c_set_trap_fallback(1)`): Permit or force 2-byte Thumb
  (`0xde59`) / 4-byte A32 (`0xe7f594f9`) / 4-byte ARM64 (`0x00005949`) `UDF`
  trap patching when a function is 2 bytes or has non-leaf interior branches.

`yukiihook_c_install_diagnostics::selected_path` reports `A64_NEAR`,
`A64_NEAR_ISLAND`, `A64_FAR_ISLAND`, `A64_ADRP_12` (`12B`/`16B` `±4 GiB`),
`A64_FAR_ABS`, `A64_ELF_GAP`, `A64_WHOLE_FUNC`, `A64_TRAP`, `A32_NEAR`,
`A32_FAR_ISLAND`, `A32_DEFLECTOR` (`6B` Thumb `PUSH {r0, lr}; BLX <shared_cave>`
multiplexing a single 8-byte cave across `±16 MiB`), `A32_FAR_ABS`,
`A32_ELF_GAP`, `A32_WHOLE_FUNC`, or `A32_TRAP`.

## XOM, PAC, Slot Interceptors, Image Observers & Pattern Scanner

- **XOM (`--xp`) & PAC**: Execute-only pages (`PROT_EXEC` without `PROT_READ`)
  are supported transparently during hook install/uninstall. Call
  `yukiihook_c_strip_pac` (`yukiihook::strip_pac`) to canonicalize signed ARM64
  function pointers; all hook/attach/instrument entry points also strip PAC
  automatically.
- **Targetless Slot Interceptors**:
  `yukiihook_c_slot_interceptor_create_closure` / `_create_chain` /
  `_create_listener` (`yukiihook::create_slot_closure` / `create_slot_chain` /
  `create_slot_listener`) allocate standalone dispatch + acquire-fenced relay
  stubs for GOT/vtable/callback slots (including `YUKIIHOOK_C_SLOT_CHAIN_APPEND`
  for FIFO slot chains).
- **Image Lifecycle Observers**: `yukiihook_c_register_image_observer` /
  `yukiihook_c_unregister_image_observer` (`yukiihook::register_image_observer`)
  broadcast `PRE_INIT`, `PRE_UNMAP_CHECK` (`YUKIIHOOK_C_IMAGE_EVENT_PRE_UNMAP_CHECK`
  / `ImageEvent::kPreUnmapCheck`, a side-effect-free busy check phase emitted
  for `ImageProvider`-managed private modules prior to `PRE_UNMAP`),
  `PRE_UNMAP` (before `.fini_array` on Android Bionic via
  `soinfo::call_destructors` with valid `program_headers`, and with two-phase
  `CONCURRENT_UNSAFE` veto on `ImageProvider` modules), and `UNMAPPED`.
- **Binary Pattern Scanner & Instruction Target Decoder**:
  `yukiihook_c_scan_pattern`, `yukiihook_c_scan_masked`, and
  `yukiihook_c_scan_image_pattern` (`yukiihook::scan_pattern` / `scan_masked` /
  `scan_image_pattern`) scan memory ranges or loaded images using byte/nibble
  wildcards (`"FD 7B ?? A9"`, `"?0"`). Pass matched instruction addresses to
  `yukiihook_c_decode_insn_target` (`yukiihook::decode_insn_target`) to decode
  ARM64/ARM32/Thumb branches, calls, `ADRP+ADD`, `ADRP+LDR`, PIC `LDR+ADD PC`,
  and optional `DECODE_DEREF_GOT` targets safely across XOM pages.

## Closures, Invocation Listeners & Anti-Recursion

- **Closures & Caller-LR Thunk Translation**: `yukiihook_c_hook_install_closure`
  (`yukiihook::install_closure`) and `yukiihook_c_chain_hook_closure`
  (`yukiihook::chain_hook_closure`) bind an arbitrary `void* user_data` to a
  shared replacement function without changing argument registers or stack
  layout. Inside replacements, query `yukiihook_c_get_current_hook_data()`,
  `yukiihook_c_get_current_original()`, and
  `yukiihook_c_get_current_caller_address()`. When hooking caller-LR forwarding
  thunks directly (`dlopen`, `dlsym`, `android_dlopen_ext`), `hook_install`,
  `install_closure`, `chain_hook`, and `attach` automatically synthesize a
  caller-LR trampoline so the underlying implementation still receives the
  genuine external caller address.
- **Invocation Listeners**: `yukiihook_c_attach` / `yukiihook_c_detach`
  (`yukiihook::attach`) attach signature-agnostic `on_enter` and `on_leave`
  callbacks receiving `yukiihook_c_invocation_context*` (live read/write
  `cpu_context`, preserved `saved_errno`, unwrapped `caller_lr`, `thread_id`,
  and 64-byte per-call `invocation_data[8]`). `yukiihook_c_invocation_listener::flags`
  (`yukiihook::ListenerFlags`) supports `YUKIIHOOK_C_LISTENER_NO_SIMD` (retaining
  `Q0..Q7` / `D0..D7` argument/return lanes while skipping `Q8..Q31` / `D8..D31`
  and SVE expansion when all attached listeners opt in),
  `YUKIIHOOK_C_LISTENER_UNIGNORABLE` (firing even inside `ThreadIgnoreGuard`),
  and `YUKIIHOOK_C_LISTENER_FILTER_TID` (filtering to `target_tid`). Inside
  `on_enter`, call `yukiihook_c_invocation_skip_original`,
  `yukiihook_c_invocation_return_u64`, `yukiihook_c_invocation_return_f32`, or
  `yukiihook_c_invocation_return_f64` (`yukiihook::skip_original` /
  `yukiihook::return_early`) to short-circuit the underlying function while
  preserving reverse-order `on_leave` delivery (queryable via
  `yukiihook_c_invocation_is_original_skipped` /
  `yukiihook::is_original_skipped`) and ARM64 GCS / SVE / ARM32 VFP invariants.
  Attaching `on_enter` without `on_leave` never rewrites `LR` and remains
  compatible with ARM64 hardware GCS. In strict GCS mode, a listener with an
  active `on_leave` keeps the native `x29` frame chain and passes the `x20` value selected
  by `on_enter` to the target. It uses `x23` for its return record while the target
  runs and restores the selected `x23` in the context passed to `on_leave`.
- **Thread Ignore**: `yukiihook_c_ignore_current_thread()` /
  `yukiihook_c_unignore_current_thread()` (`yukiihook::ThreadIgnoreGuard`)
  suppresses proxy, closure, non-`UNIGNORABLE` listener, and instrumentation
  callbacks on the calling thread.

## Symbol Introspection, Extended Deferred Symbol Hooks & Backtracer

- **Symbol Resolution, Offline Cache, Enumeration & Reverse Lookup**:
  - `yukiihook_c_resolve_symbol` (`yukiihook::resolve_symbol`): Forward lookup
    across `ImageProvider`, `dl_iterate_phdr`, `.dynsym`, LRU-cached file/APK
    `.symtab` + `.gnu_debugdata` (`sym_cache`), and `STT_GNU_IFUNC`. Pass
    `YUKIIHOOK_C_RESOLVE_ALLOW_CLONE_SUFFIX` (`ResolveFlags::kAllowCloneSuffix`)
    to match ABI-preserving compiler clone suffixes (`.__uniq.<digits>`,
    `.llvm.<digits>`, `.cfi`) while rejecting ABI-altering `.constprop.*`,
    `.isra.*`, `.part.*`, `.cold`, and `.cfi_jt` clones. Pass
    `YUKIIHOOK_C_RESOLVE_NO_CACHE` (`ResolveFlags::kNoCache`) to inspect offline
    file/APK `.symtab` or `.gnu_debugdata` via a transient slice without
    populating `sym_cache`. Available whenever
    `YUKIIHOOK_C_FEATURE_SYMBOL_RESOLVER` is enabled (`FULL`/`CORE`, or
    `YUKIIHOOK_ENABLE_SYMBOL_RESOLVER=ON` in `LITE`).
  - `yukiihook_c_enumerate_symbols` (`yukiihook::enumerate_symbols`): Deduplicated
    symbol iteration filtering ARM mapping symbols (`$a`/`$t`/`$d`/`$x`/`$v`).
  - `yukiihook_c_enumerate_image_symbols` (`yukiihook::enumerate_image_symbols`):
    Single-image symbol iteration on a caller-supplied
    `yukiihook_c_image_view`, deduplicated across `.dynsym`, `.symtab` and
    `.gnu_debugdata`. In-memory `.dynsym` iteration accepts
    `YUKIIHOOK_C_RESOLVE_NO_CACHE` in all profiles, including `LITE`.
    File-backed `.symtab` and `.gnu_debugdata` require
    `YUKIIHOOK_C_FEATURE_SYMBOL_RESOLVER`. Decoding compressed data also needs
    `YUKIIHOOK_ENABLE_DEBUGDATA_XZ`. With `NO_CACHE`, temporary file data lasts
    only for this call and does not populate the persistent cache.
    `YUKIIHOOK_C_RESOLVE_PROVIDER` and
    `YUKIIHOOK_C_RESOLVE_ALLOW_CLONE_SUFFIX` are rejected with
    `YUKIIHOOK_C_INVALID_ARGUMENT`.
  - Both enumeration templates require a `noexcept` visitor accepting
    `(const SymbolInfo&, const char*, const char*)`. Its result must convert
    implicitly to `bool` without throwing. Return `true` to continue or `false`
    to stop. This also applies when the host enables exceptions. Visitors
    that previously relied on `enumerate_symbols` rethrowing must handle any
    exceptions internally and declare the callback `noexcept`.
    The C function pointer overloads use zero to continue and nonzero to stop.
    Callers must keep exceptions inside those callbacks. Copy any strings
    needed beyond the callback. Symbol and version names are copied through
    their terminators within the ELF string table. If temporary storage runs
    out, enumeration returns `YUKIIHOOK_C_OUT_OF_MEMORY` and previously
    delivered entries remain partial results.
  - `yukiihook_c_resolve_address` (`yukiihook::resolve_address`): Enhanced
    `dladdr` replacement with PAC stripping, private-module support, and exact
    `[sym, sym + size)` > exact-start > bounded-preceding symbol scoring.
- **Extended Deferred Symbol Hooks**: `yukiihook_c_symbol_hook_install`,
  `yukiihook_c_symbol_hook_install_closure`, `yukiihook_c_symbol_attach`, and
  `yukiihook_c_symbol_instrument` (`yukiihook::hook_symbol`,
  `hook_symbol_closure`, `attach_symbol`, `instrument_symbol`) support `sym_version`
  and `resolve_flags`, incrementally activate each newly loaded `soinfo` before
  `.init_array` (`soinfo::call_constructors`) without full-process `dl_iterate_phdr`
  rescans, and cleanly unhook before `.fini_array` (`soinfo::call_destructors`) on Android.
- **Shadow-Stack & Trampoline-Aware Backtracer**: `yukiihook_c_backtrace`
  (`yukiihook::backtrace`) unwinds either the calling thread or an explicit
  `yukiihook_c_register_context*` (`BACKTRACE_FAST_FP` / `BACKTRACE_ACCURATE` /
  `BACKTRACE_SKIP_INTERNAL`), reporting `BT_FRAME_SHADOW_RESTORED` and
  `BT_FRAME_TRAMPOLINE_MAPPED` frame flags.

## Pool Policy, Owned Mappings & Flight Recorder

- `yukiihook_c_set_pool_policy` / `yukiihook_c_enumerate_owned_mappings`:
  Configure anonymous vs. stealth `memfd` pool mappings, VMA naming, and
  enumerate all RX/RW pages and internal arena slabs owned by YukiIhook.
- `yukiihook_c_get_records` / `yukiihook_c_dump_records_fd`: Inspect structured
  flight records in memory or dump them from a crash signal handler using raw
  stack-formatted `write()` syscalls.
- `yukiihook_c_enable_atfork` / `yukiihook_c_prepare_fork` /
  `yukiihook_c_after_fork_parent` / `yukiihook_c_after_fork_child`
  (`yukiihook::enable_native_atfork` / `yukiihook::get_fork_status`): Drain
  in-flight control-plane operations before `fork()` and sanitize internal
  locks, thread tables, and deferred transactions in the child process.
- `yukiihook_c_get_linker_monitor_info` (`yukiihook::get_linker_monitor_info`):
  Query active Android native linker monitoring state (native Bionic linker
  hooks require API >= `YUKIIHOOK_ANDROID_NATIVE_LINKER_MIN_API`, i.e., API 31;
  lower API levels operate via a host-supplied `ImageProvider`).
- `yukiihook_c_trim_idle_storage` (`yukiihook::trim_idle_storage`): Reclaim all
  quiesced dynamic pools, arena slabs, flight-recorder rings, `pthread_key_t`
  keys, and top-of-chain signal handlers when zero hooks or fork subscriptions
  remain active, verifying `owned_mappings == 0` for safe host DSO unload/unmap.
