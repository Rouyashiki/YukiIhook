# YukiIhook C and C++ APIs

Public entry points are declared in `include/yukiihook.h` (C11 ABI v1, binary
backward-compatible) and wrapped in `include/yukiihook.hpp` (header-only C++17
under `namespace yukiihook`).

The C++ signature checks ignore an outer `noexcept` on a function pointer.
They still distinguish parameter and return types, variadic signatures and
the exception specifications of nested callbacks. On x86 this also preserves
the distinction between `cdecl`, `stdcall`, `fastcall`, `thiscall` and
`regparm` signatures. On x86_64, `sysv_abi` and `ms_abi` remain distinct.
These checks run at compile time and do not indicate runtime engine support.

The C option initializers in the current header pass the caller's structure size.
The original binary entry points initialize the complete published v1 layouts,
including `diagnostics`, `sym_version` and `resolve_flags`. Callers that allocate only
the shorter supported prefixes can pass their byte counts to the `_init_sized` functions.

## Patch Backends & Batch Transactions

YukiIhook separates instruction relocation from target code-page writes through
`yukiihook_c_patch_backend` (`USERSPACE`, `KERNEL`, `CUSTOM`, `AUTO`), backend
capability flags (`CROSS_PAGE`, `NO_USERSPACE_QUIESCE`, `KERNEL_ICACHE_SYNC`,
`NO_COW`), and optional `pause_blocked_peers` / `resume_blocked_peers` external
peer-quiescer callbacks (`yukiihook_c_paused_peer_frame` is 40 bytes on 64-bit
ABIs, 32 bytes on ARM EABI, and 28 bytes on IA-32). `PatchBackend::from_c`
reads only fields covered by `struct_size` across v1/v2/v3 descriptors; pass a
`const yukiihook_c_patch_backend*` pointer directly when converting an
exact-sized v1 or v2 prefix allocation without forming a full-struct C++
reference.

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

## Intel C++ exception providers

Intel installation preserves whole instruction boundaries and an existing ENDBR
entry. Both engines support displaced CALL instructions through a native ELF
original with translated source unwind metadata. IA-32 also accepts folded
get-PC thunks and call-next sequences without creating a CALL frame. Its native
original uses immutable pointer cells and carrier-local exception landing stubs,
allowing ordinary loader placement without text relocations. Unsupported source
CFI or language data is rejected before publication. On `x86_64`, displaced far
indirect `CALL`/`JMP` instructions allocate a `memfd`-backed native ELF relay
carrier, while anonymous targets or environments without writable `memfd`
backing fail before publication.

On Linux and Android x86/x86_64, C++ exceptions can cross managed original,
replacement and listener frames. The SDK discovers unwind providers whose
`_Unwind_GetIP`, `_Unwind_SetGR`, `_Unwind_SetIP` and `_Unwind_Resume` symbols
are available from their owning ELF image. A module linked with a hidden static
unwinder, including Android NDK `c++_static`, must explicitly register its own
provider before installing hooks through which its exceptions can propagate:

```cpp
#include <yukiihook.hpp>

const auto result = yukiihook::register_unwind_provider();
if (result != yukiihook::Error::kSuccess) {
  // Report the initialization failure before publishing hooks.
}
```

Call this header-only helper from each module that owns a private unwinder.
It captures that module's four unwind function addresses. Applications using
the C API can initialize `yukiihook_c_unwind_provider` with `struct_size`,
`YUKIIHOOK_C_UNWIND_PROVIDER_VERSION`, and those same four function pointers,
then call `yukiihook_c_register_unwind_provider`. The `resume` callback takes
`yukiihook_c_unwind_exception*`, which resolves to `struct _Unwind_Control_Block`
on ARM32 EHABI targets and `struct _Unwind_Exception` on Itanium/DWARF targets
so `<yukiihook.h>` and `<unwind.h>` can be included in either order. The
descriptor is copied; it need not remain alive after the call. Public C ABI
version 1 is unchanged.

Registration verifies that all four entry points belong to one loaded
executable image and that the retained loader reference keeps that instance
alive. Repeated identical registrations succeed. A conflicting provider for the
same image, pointers from mixed images, an incomplete descriptor or an
unsupported descriptor version returns
`INVALID_ARGUMENT`. Writer contention returns `CONCURRENT_UNSAFE`, an unavailable
module or unverified instance returns `NOT_FOUND`, and table exhaustion returns
`INSUFFICIENT_CAPACITY`. On Android, the SDK checks an exported symbol of the
provider image against the retained handle. The unwind functions themselves
can stay hidden. Failure to allocate verification storage returns `OUT_OF_MEMORY`.
There is no unregister operation: the retained image and provider descriptor
remain valid for the SDK lifetime. Other architectures return
`UNSUPPORTED_ARCHITECTURE` for this optional Intel API.

The SDK's own private unwinder shares the SDK image's lifetime and does not
acquire an extra reference to that same image. External provider images remain
pinned; this distinction lets an otherwise idle embedded SDK unload normally.

An unknown provider's opaque unwind context is rejected instead of being passed
to the SDK's private unwinder. Registering the real provider is therefore
required for exceptions from hidden static unwinders; substituting similarly
named SDK functions does not satisfy the contract.

Intel managed originals require a lifetime pin. If return resources are
exhausted, a recursive original can use a verified active ancestor's pin for
the same record. Otherwise it rejects execution with `UD2`. IA-32 PUSH
caller thunks require their own return slot.

`siglongjmp` and other uncoordinated nonlocal exits can bypass an Intel managed
CALL frame's cleanup. Such an exit retains the exact return lease, active pin
and original-function resources. Draining does not infer that these resources
are dead from the current stack pointer, so idle checks and trimming can remain
unavailable. A custom patch backend with unknown program-counter migration also
retains original resources until the caller provides the required external
quiescence proof.

## Intel target stub inspection

Intel managed originals preserve the real caller address for recognized Bionic
`dlopen`, `dlsym`, `dlvsym` and `android_dlopen_ext` wrappers. The detector accepts
the narrow stack-return-address load/PUSH and prologue forms used by those
wrappers. The dispatcher authenticates the matching outer entry through native
CFI and its return lease before supplying the caller argument; it leaves the
actual return slot intact. Unrecognized wrapper layouts receive ordinary
instruction relocation without this caller-argument translation.

On x86 and x86_64, `yukiihook_c_inspect_target_stub` recognizes an optional
architecture-matching ENDBR followed by a direct `E9`/`EB` jump or a fixed-slot
`FF 25` indirect jump, with an optional `F2` prefix on the indirect jump.
It also recognizes a `B8+rd` immediate `MOV` followed immediately by a
register `JMP` through the same register, reporting it as an immediate-build
jump. The `C7 /0` encoding of `MOV` is outside this pattern.
In long mode, 32-bit register writes zero-extend the target. This identifies
an instruction pattern; it does not guarantee that execution is safe or that
the sequence preserves registers, the stack pointer, or CET state.
On x86_64 only, the exact `push imm32; mov dword [rsp+4], imm32; ret` form
is reported as a literal jump. The second immediate replaces the upper half
of the eight-byte regular-stack return address. This classification does not
execute the sequence: it writes the regular stack and its return can fail
when CET shadow-stack enforcement does not find a matching return address.
Fixed-slot jumps are reported as literal jumps; this instruction shape alone
does not identify a PLT entry. Other encodings are reported as `STUB_NONE`.
If an indirect slot cannot be read, the kind and size are reported with a null
target. For a slot immediately following the jump, `stub_size` includes the
pointer-width inline literal even when that slot is unreadable; it describes
the logical span and does not guarantee that the entire span can be read.
The returned bytes, slot value and ownership flag are observations,
not an atomic snapshot: callers must coordinate concurrent patching, slot
updates and mapping lifetime when they require a consistent result. The target
and any dereferenced slot must remain mapped for the duration of the call; a
slot read without the signal guard also requires it to remain readable.

## Install Flags & Diagnostics

`yukiihook_c_install_options::flags` (`yukiihook::InstallOptions`) supports:

- `YUKIIHOOK_C_INSTALL_PREFER_RELATIVE`: Prefer relative branches (enabled by
  default when `options == NULL` or initialized via
  `yukiihook_c_install_options_init` / `yukiihook::InstallOptions`). The normal
  Intel relative branch is five bytes. On x86_64, clearing this flag selects a
  14-byte minimum when the patch budget permits it and trap mode is inactive.
- `YUKIIHOOK_C_INSTALL_FOLLOW_THUNK`: Resolve multi-hop `B` / `ADRP+ADD+BR` /
  PLT thunks to the underlying implementation before patching. On Intel, follow
  recognized direct jumps.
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
- `YUKIIHOOK_C_INSTALL_ALLOW_ELF_GAPS`: Borrow verified tail padding
  in same-image and immortal system DSO (`libc.so`, `libdl.so`, `DF_1_NODELETE`)
  `PF_X` ELF segments when nearby VMA space is congested. ARM requires zero
  padding; Intel accepts mixed `00`/`90`/`CC` padding at byte-aligned addresses.
  Borrowed ranges have independent ownership receipts, including when they
  share a page.
- `YUKIIHOOK_C_INSTALL_ALLOW_DEAD_INIT_CAVES`: Opt-in fallback borrowing
  exact-matched post-startup one-shot initialization symbol bodies (such as
  `__linker_init_post_relocation` and `art::Runtime::Init`, rejecting compiler
  `.cold`/`.part` split suffixes) only after proving initialization completion
  (stack-frame absence or `JNI_GetCreatedJavaVMs`), verifying no thread PC or
  stack frame references the range, and scanning the segment for intra-module
  PC-relative references. Intel requires complete, sorted function extents for
  every executable segment. Unknown memory operands or indirect control flow,
  inconsistent boundaries and uncovered non-padding bytes reject the candidate.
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
  On Intel, this flag instead makes the callback's SIMD fields unavailable
  and ignores its FP/SIMD edits. The dispatcher still saves and restores the
  hardware image so callback code cannot corrupt live vector or x87 state.
  x86_64 preserves the enabled XSAVE components independently of the ARM
  `YUKIIHOOK_ENABLE_SVE_PRESERVE` option.
- `YUKIIHOOK_C_INSTALL_ALLOW_TRAP` / `YUKIIHOOK_C_INSTALL_FORCE_TRAP` (or
  process-wide `yukiihook_c_set_trap_fallback(1)`): Permit or force 2-byte Thumb
  (`0xde59`) / 4-byte A32 (`0xe7f594f9`) / 4-byte ARM64 (`0x00005949`) `UDF`
  trap patching when a function is 2 bytes or has non-leaf interior branches.
  Intel uses two-byte `UD2`. An allowed fallback can retry a clean, unpublished
  relocation failure with the smaller patch; it does not retry uncertain writes
  or synchronization failures.

`yukiihook_c_install_diagnostics::selected_path` reports `A64_NEAR`,
`A64_NEAR_ISLAND`, `A64_FAR_ISLAND`, `A64_ADRP_12` (`12B`/`16B` `±4 GiB`),
`A64_FAR_ABS`, `A64_ELF_GAP`, `A64_WHOLE_FUNC`, `A64_TRAP`, `A32_NEAR`,
`A32_FAR_ISLAND`, `A32_DEFLECTOR` (`6B` Thumb `PUSH {r0, lr}; BLX <shared_cave>`
multiplexing a single 8-byte cave across `±16 MiB`), `A32_FAR_ABS`,
`A32_ELF_GAP`, `A32_WHOLE_FUNC`, or `A32_TRAP`. Intel reports
`X64_NEAR`, `X64_NEAR_ISLAND`, `X64_ELF_GAP`, `X64_FAR_ABS`, `X64_WHOLE_FUNC`, `X64_TRAP`,
`X86_NEAR`, `X86_WHOLE_FUNC` or `X86_TRAP`.

Intel whole-function relocation handles branches into the entry patch when an
exact function extent is available (at most 256 bytes and 64 instructions).
It maps internal edges to instruction boundaries, rejects LSDA-bearing functions
and unproven indirect jumps, and guards the complete source function while
writing only the entry patch. Both leaf and supported nonleaf functions use this
path; nonleaf originals also require usable native unwind metadata.
With either code-cave option enabled, a function too short for a five-byte jump
can instead use a two-byte rel8 entry and a verified cave within its signed-byte
reach. This also accepts `max_patch_size = 2` (`6` when preserving a 4-byte
`ENDBR` landing pad at function entry). It requires the same complete
function proof; the cave is guarded through retirement and scrubbed on release.
Instrumentation retains its existing entry requirements.

`X64_NEAR` branches directly to the reserved dispatch entry when it is within
rel32 reach. A native original needs no extra entry island for this path, a
14-byte absolute entry, or a trap entry.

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
  On x86 and x86_64 the SDK decoder reports statically addressed branch, call,
  address or memory operands. For indirect branches and calls through a known
  slot, the default result is the slot address.
  `DECODE_DEREF_GOT` reads the slot or a pointer-width MOV load. Narrow loads,
  stores and address calculations return the operand address. Byte-swapping
  `MOVBE`, `CRC32` and packed operations such as `PCMPEQB` and `VMOVDQU8`
  also return the address of a statically known memory operand. A floating-point
  move with invalid VEX or EVEX operand fields returns
  `YUKIIHOOK_C_UNSUPPORTED_INSTRUCTION` and preserves the caller's output
  structure.
  On x86, flags `0` and `DECODE_DEFAULT` also recognize a direct `CALL` to a
  matching get-PC thunk, followed by `ADD` immediate and a disp32 `MOV` or
  `LEA` using the same register. The thunk may begin with `ENDBR32`; the
  supported ADD forms use an imm8 or imm32, including the EAX accumulator
  encoding. ESP-based thunks, instruction prefixes, SIB addressing and other
  sequences are not fused. A match reports the entire sequence length and its
  computed 32-bit address; `DECODE_DEREF_GOT` reads the slot only for `MOV`.
  If the remaining sequence or thunk cannot be recognized or read, the decoder
  falls back to the original CALL result. `DECODE_SINGLE_INSN` takes precedence
  over `DECODE_FUSE_PAIR`.
  On x86_64, flags `0` and `DECODE_DEFAULT` also fuse `MOVABS reg, imm64`
  with a following near `CALL reg` or `JMP reg` using the same register. The
  MOV must use a `48` or `49` REX prefix; the branch may use `40`, `41`, `48`
  or `49` REX, or no prefix for a low register. The result is a CALL or BRANCH
  target with the full sequence length and immediate value; `DECODE_DEREF_GOT`
  does not dereference that value. `DECODE_SINGLE_INSN` takes precedence over
  `DECODE_FUSE_PAIR`. If a complete MOVABS has no recognized following branch,
  including when that branch cannot be read, single-instruction decoding returns
  `YUKIIHOOK_C_UNSUPPORTED_INSTRUCTION` and leaves the output unchanged.
  The caller must keep the source, thunk and any dereferenced slot mapped for
  the operation. Decoding and slot reads are observations, not an atomic
  snapshot, so concurrent modification or unmapping can change the result.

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

  On Intel, the `current_*` accessors select context only from an authenticated
  native call chain. Frames left by a nonlocal exit or a suspended fiber do not
  expose stale context. If native CFI cannot establish the active ancestor, these
  accessors return an empty value while retaining its resources; stack position
  and a shared mapping alone are not proof of an active frame.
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
  On IA-32 (`i386`), early return statically verifies consistent callee-cleanup
  stack bytes (`ret` vs `ret imm16`, e.g., `stdcall`, `thiscall`, `fastcall`,
  or SysV `sret`) so returning pops the caller-expected stack bytes; targets whose
  cleanup cannot be statically proven reject early return with
  `YUKIIHOOK_C_UNSUPPORTED_INSTRUCTION`.
  Attaching `on_enter` without `on_leave` never rewrites `LR` and remains
  compatible with ARM64 hardware GCS. In strict GCS mode, a listener with an
  active `on_leave` keeps the native `x29` frame chain and passes the `x20` value selected
  by `on_enter` to the target. It uses `x23` for its return record while the target
  runs and restores the selected `x23` in the context passed to `on_leave`.
  `on_enter`, `on_leave`, and instrumentation callbacks
  (`yukiihook_c_instrument_fn`) are `noexcept` C11 callback boundaries and must
  not unwind out of the callback frame via C++ exceptions or `longjmp`.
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
  The required `out_total` receives the frame count after filtering, even
  when the output buffer is too small. To query the count alone, pass a
  null frame buffer and zero capacity. Set `struct_size` to `sizeof(*context)`
  when supplying a register context.
  On x86 and x86_64, use the matching architecture tag. The supplied `eip`
  or `rip` is the first frame. Accurate mode uses DWARF unwind
  information and falls back to the frame-pointer chain when needed. If a
  DWARF rule recovers a zero return address, the trace ends there even when
  the caller SP is unavailable and the frame pointer points to a readable
  record. Accurate mode handles integer-register expressions for signal
  returns and stack realignment, including `DW_OP_mul` for a saved stack
  pointer at a scaled index. It reads signed and unsigned constants in
  LEB128 or fixed-width form (1, 2, 4 or 8 bytes). A signal frame reports
  the interrupted PC and SP.
  The unwinder uses that exact PC to select the next row. An implicit caller
  SP follows the canonical frame address. An explicit `DW_CFA_same_value`
  on ESP or RSP keeps the current stack pointer. The trace can continue at
  the same SP if the PC changes. If an ordinary step decreases SP, the
  unwinder stops before reporting or counting that frame. A signal return
  can switch stacks and resume at a lower SP.
  Across frames, accurate mode tracks which registers it recovered. If
  `DW_CFA_register` locates a saved integer register in an XMM register,
  the integer unwinder treats that value as unavailable for the active row.
  It can still recover the caller from independent PC and SP rules. Traversing
  a frame-pointer pair recovers the caller PC, SP and saved EBP or RBP.
  A frameless caller can use that register as an integer. DWARF rules can
  read its value even when the frame-pointer walk cannot follow it as a
  stack address. If the next frame depends on an unavailable register and
  has no usable frame pointer, the trace ends at the last recovered frame.
  For frame-pointer steps larger than 1 MiB, the unwinder checks that the
  frame record lies in the same readable mapping as the stack address it
  is advancing from. If the mapping cannot be verified, the frame-pointer
  walk stops at that step.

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
  In manual mode (`YUKIIHOOK_C_FORK_NONE`), a successful prepare changes
  `READY` to `DRAINING`. Call `yukiihook_c_after_fork_parent` once in the
  parent even if `fork()` fails. The parent returns to `READY` with the
  same generation. Before the child calls `yukiihook_c_after_fork_child`,
  `yukiihook_c_get_fork_status` reports the child's PID, the inherited
  generation and `REJECTED` with reason `PROTOCOL`. Successful child
  completion advances its generation by one and restores `READY`.
  Repeating either completion without a new prepare returns
  `YUKIIHOOK_C_INVALID_ARGUMENT`.
- `yukiihook_c_get_linker_monitor_info` (`yukiihook::get_linker_monitor_info`):
  Query active Android native linker monitoring state (native Bionic linker
  hooks require API >= `YUKIIHOOK_ANDROID_NATIVE_LINKER_MIN_API`, i.e., API 31;
  lower API levels operate via a host-supplied `ImageProvider`).
- `yukiihook_c_trim_idle_storage` (`yukiihook::trim_idle_storage`): Reclaim all
  quiesced dynamic pools, arena slabs, flight-recorder rings, `pthread_key_t`
  keys, and top-of-chain signal handlers when zero hooks or fork subscriptions
  remain active, verifying `owned_mappings == 0` for safe host DSO unload/unmap.
