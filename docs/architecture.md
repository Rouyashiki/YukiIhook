# Engine and Backend Architecture

YukiIhook is organized into isolated, libc-decoupled subsystems under `src/`,
with thin hidden-visibility interface headers in `src/internal/`:

- **Runtime Primitives & Executable Pools (`src/runtime/`, `src/internal/`)**:
  - `raw_sys.hpp` & `zero_tls.hpp`: Direct `svc #0` / `syscall` / IA-32 `int 0x80` wrappers,
    zero-PLT byte primitives, `PSTATE.TCO` MTE guards, and hardware TP-indexed
    lock-free thread tables. The IA-32 entry preserves PIC registers and describes
    its saved registers with CFI. Intel code publication uses CPUID; paused peers
    also serialize on their executing core before resuming. Per-thread x86_64
    SHSTK status queries preserve output on failure and report negative errno.
    The query uses `ARCH_SHSTK_STATUS` (`0x5005`); `0x5001` enables SHSTK, as defined
    by the [Linux UAPI](https://github.com/torvalds/linux/blob/v6.6/arch/x86/include/uapi/asm/prctl.h).
  - `arena.cpp`: Private-futex `InternalMutex` / `InternalRecursiveMutex` and
    `sys_mmap` slab/large-block `InternalArena` that unmaps empty slabs when
    drained.
  - `sig_guard.cpp`: Lock-free TID-indexed `SIGSEGV`/`SIGBUS`/`SIGILL` ucontext
    recovery guard preserving Android ART `libsigchain` ordering, MTE stack
    granule retagging, `SA_ONSTACK` downstream handler stack switching, top-of-chain
    handler restoration during idle retirement, and signal-free `process_vm_readv`
    passive probing (`YUKIIHOOK_ENABLE_SIG_GUARD=0`). Forwarded handlers retain
    the host's `SA_RESTART` choice for interruptible pipe reads. IA-32 preserves the host's
    `SA_ONSTACK` choice per signal when installing its forwarding handler.
  - `sync.cpp`, `quiesce.cpp`, `patch_backend.cpp`, & `fork.cpp`: I-cache and
    `membarrier` / Tango instruction synchronization, zero-PLT dynamic peer
    quiescence (up to 32,768 threads) with PC migration, pluggable
    `USERSPACE`/`KERNEL`/`CUSTOM` checked patcher, and async-signal-safe `fork`
    admission/sanitization. Intel PC migration preserves odd instruction addresses,
    SP and EFLAGS. Its ordinary patch API requires quiescence for multithreaded
    writes unless a backend explicitly supplies that safety capability; an atomic
    word hint alone does not establish CISC instruction boundaries.
  - `pool.cpp`, `arm32_deflector.cpp`, `trap_dispatch.cpp`, & `recorder.cpp`:
    Segmented `SlotPool` (`TrampolinePool`, `IslandPool`, `MiniIslandPool`) with
    strict Android W^X protection, same-image and immortal DSO `PF_X` gap
    borrowing, opt-in Dead-Init caves, ARM32 Thumb `6B` shared-cave deflector
    routing, ARM `UDF` and Intel `UD2` `SIGILL` trap dispatch, and lock-free flight
    recording. Intel installation supports the two-byte `UD2` trap path,
    including fallback for functions too short for a near jump. Intel tail-gap
    borrowing accepts byte-aligned `00`/`90`/`CC` runs. Dead-init analysis walks
    declared function boundaries across every executable segment and rejects
    unknown references, including segmented absolute memory operands. It does
    not replace the initialization-phase, active-thread or image-lifetime gates.
- **ELF, VMA Bounds & Binary Scanning (`src/elf/`)**:
  - `bounds.cpp`: Linux 6.11+ `PROCMAP_QUERY` ioctl fast path and streaming
    `/proc/self/maps` fallback, `ImageProvider` private module views, XOM
    (`--xp`) probes, `.eh_frame_hdr` / `.ARM.exidx` unwind/LSDA bounds, and
    `XPACLRI` + TBI pointer canonicalization. Android reads `/proc/self/maps`
    directly. On IA-32 both query paths use native-width addresses and retain
    64-bit file offsets and inode numbers.
  - `xz_minidec.cpp`, `sym_cache.cpp`, & `elf_sym.cpp`: Bounded `sys_mmap`
    XZ + LZMA2 + BCJ (`.gnu_debugdata`) decoder, refcounted LRU `.symtab` +
    `.gnu_debugdata` symbol/bounds/clone cache, APK STORED `!/` ELF slicer, and
    `DT_GNU_HASH` / `DT_HASH` versioned symbol lookup.
  - `pattern_scan.cpp` & `insn_decode.cpp`: NEON/SSE2 16-byte anchor wildcard
    scanner (skipping synthetic Intel carrier images across both system PHDR
    walks and registered `ImageProvider` views), and XOM-safe ARM64/ARM32/Thumb
    plus file-backed x86/x86_64 instruction target decoding (including inline
    pointer-slot dereference, IA-32 get-PC thunk PIC sequences, and x86_64
    `MOVABS + CALL/JMP` fusion).
- **Stack Unwinder (`src/unwind/`)**:
  - `backtracer.cpp` & `backtrace_bridge.cpp`: Zero-malloc `FAST_FP`, DWARF
    `.eh_frame`, and ARM EHABI `.ARM.exidx` unwinder restoring hijacked `LR`s
    from shadow stacks and mapping trampoline PCs back to original functions.
    On IA-32 and x86_64, the unwinder follows native frame pointers and
    `.eh_frame` rules from the current thread or a supplied register context.
    CFI expressions use a 16-entry stack of native words. They can reuse a
    stack pointer with `DW_OP_dup` to compute a realigned frame address.
    The evaluator also supports `drop`, `over`, `pick`, `swap` and `rot`.
    It rejects truncated operands, invalid indices and stack underflow or overflow.
    The native row reader and the backtracer both default the caller's stack
    pointer to the canonical frame address (CFA). An explicit `DW_CFA_same_value`
    preserves the current SP. Both forms of `DW_CFA_restore` reinstate the rule
    from the common information entry (CIE), which can name another register.
    A signal frame resumes at the exact interrupted PC, even after a stack switch.
- **Architecture Relocators & Dispatchers (`src/arch/`)**:
  - `x64_dispatch.cpp` provides static 32-byte entry slots with an FDE for every
    stack adjustment. Entries preserve GPRs, arithmetic flags, DF and the original
    Red Zone while passing a record to an assembly dispatcher. Generation-checked
    leases keep code permanently mapped and metadata immutable until the caller
    completes retirement and quiescence. Cross-thread publication requires a
    release/acquire channel. FULL and CORE have 512 slots and LITE has 64; exhaustion fails
    before publishing an entry.
  - `x64_call.cpp` provides static CALL slots with matching hardware CALL/RET
    structure and standard DWARF rules. A private metadata address supplies a
    unique CFA identity while an explicit RSP rule preserves stack arguments.
    LITE has 256 return slots and FULL and CORE have 512. These are separate
    from the entry slots. IA-32 uses the same capacities for proxy returns and,
    when listeners are enabled, a separate table for listener returns.
    After the target returns, each slot copies the original caller RIP onto the
    real stack before transferring to a trusted assembly exit. Generation and
    owner identities govern cancellation, return snapshots and reuse. The caller
    must save return payloads before C++ helpers and retire every execution and
    unwind reader before abandoning an exceptional or nonlocal exit.
  - `x64_state.cpp` prepares caller-owned FXSAVE64 or full-XCR0 XSAVE64 images,
    validates the processor's enumerated layout and merges the visible FP fields
    of the 424-byte x64 context without changing opaque extension components.
    Init-state components are materialized before edits, and explicit ST0 writes
    can distinguish zero from an empty x87 register. Image storage follows CPUID
    and a checked stack budget. Assembly must save registers and the image before
    entering C++, and restore the complete image after callbacks.
    IA-32 dispatcher setup requires CPUID support for both FXSR and SSE.
    The IA-32 helpers use the same conversion code for a 512-byte FXSAVE image
    and the 200-byte x86 context. They copy eight XMM registers and check MXCSR
    against the mask in the capture. Both Intel import paths reject edits to
    reserved x87 control word bits before changing the image. When XSAVE marks
    the x87 state as initial, the comparison uses the initial control word.
    The x87 tag at TOP determines whether ST0
    contains a value. In scalar return mode, the first four or eight ST0 bytes
    hold a float or double mirrored in XMM0. Import preserves the original x87
    register and tag. An integer result that replaces a staged scalar uses
    `kKeepSt0` to discard the stale payload. These conversions operate on local
    snapshots consumed by the Intel listener and instrument dispatchers.
  - `x64_proxy_dispatch.cpp` connects those components to the real `ProxyRecord`
    and thread shadow frames through `engine/x64_proxy.cpp`. Entry and exit save
    flags, clear DF for C++, and capture the full hardware image before helpers.
    The function-boundary CALL path uses volatile R11 for the target while
    retaining AL, R10 and original stack arguments. Normal return validates the
    frame's owner, cookie, sequence, stack position and CALL generation before
    restoring the previous hook context and releasing record and chain pins.
    Frame addresses remain stable even when another frame returns out of order.
    Native installation, chains, listeners and slot interception share these
    identities for normal and exceptional returns, fork handling and retirement.
    Instrumentation preserves the live red zone and transfers through immutable
    tails so edits to RIP/RSP remain valid across asynchronous signals.
    IA-32 dispatchers use indexed return slots for `ret N`, preserve the FXSAVE
    image, and support cdecl, regparm, fastcall and hidden sret arguments.
  - `x86.hpp` and `x86_reloc.cpp` decode IA-32 and x86_64 instructions in
    bounded buffers. Block plans snapshot complete instructions, map direct edges
    to relocated instruction boundaries, widen short branches and preserve
    LOOP/JCXZ counter and flag semantics. They include an ENDBR entry and a
    continuation jump. RIP-relative operands keep their original data target,
    and bounded whole-function plans remap internal branches when a patch would
    overwrite their destinations. They reject LSDA and unproven indirect jumps.
    Installation guards the complete function while retaining the short entry
    write span for publication, transactions and restoration.
    Distant LEA operands can use an immediate move. Distant integer, x87
    and SIMD memory operands can use a saved scratch register below the Red Zone.
    The caller must enable `allow_stack_scratch` and guarantee writable private
    spill storage at RSP-136, or RSP-144 for PUSH, without aliasing the operand.
    PUSH writes its result at the original RSP-8 and preserves the rest of the
    original Red Zone. Converting a distant
    direct branch to an indirect literal requires an IBT-compatible target or
    the immutable-direct-edge NOTRACK form. Android native originals use position-
    independent blocks with absolute external targets so loader address randomization
    does not require retries or text relocations. IA-32 keeps external direct
    targets in a separate immutable pointer page retained with the native ELF
    carrier. Both Intel PIC originals use local ENDBR stubs for external exception
    landing pads, with their own source-derived FDEs; live and retired stubs
    translate back to the source landing PC. The x64 stubs carry absolute jump
    targets in their text; IA-32 stubs use the separate pointer page. Internal
    exception landing pads use carrier-relative LSDA offsets. Retirement closes
    the carrier, releases its source image leases, then frees any pointer page.
    Distant x86_64 indirect CALL/JMP can use caller-owned
    near relays that execute the original memory instruction and read the current
    pointer slot. The main block jumps to a CALL relay before any push; the
    original CALL then returns through the relay to an ENDBR landing in the block.
    A separate ENDBR resume relay can jump directly to the original continuation.
    PIC blocks use absolute jumps to both kinds of relay even when their provisional
    planning addresses happen to be nearby. Native relay carriers have independent
    source-derived FDEs and rewritten LSDAs. CALL-site offsets distinguish the real
    call's return PC from the relay's return jump; landing pads still map through
    the finalized main plan. Typed catches and cleanup/resume propagation use the
    native personality without adding an artificial CALL frame.
    Helper jumps preserve MPX bounds. Relay storage must remain disjoint from
    live code and data; planning checks the complete input span, resume PC,
    emitted ranges and known unsegmented pointer slots. Segment bases remain the
    caller's responsibility. The x64 engine stages native-loader relay carriers
    for its PIC path and checks actual placement against every live memory operand.
    Android API24-36 reserves a complete carrier near the operand before loading
    it with `ANDROID_DLEXT_RESERVED_ADDRESS`. These audited Bionic versions retain
    the caller's span on failure and after `dlclose`; the lease explicitly unmaps
    it after closing the loader and confirming the image is no longer registered.
    A foreign loader reference keeps the mapping and PC translations alive;
    failed close/unmap operations retain their exact remaining owner for retry.
    API23 and unknown later versions retain ordinary loader placement and reject
    an unreachable relay before publication. No ownership decision uses a stale
    `/proc/self/maps` snapshot after unloading.
    Immutable native metadata is loaded first. Android fills unpublished text
    through its exclusive backing FD, seals or closes its last writable handle,
    verifies the RX view, and serializes instructions. Its executable mapping
    never becomes writable. Linux uses RX/RW/RX transitions.
    Relay-local landing stubs resolve internal pads after main placement without
    rewriting loaded CFI or LSDA. A rejected placement, file write or protection transition
    retains loader ownership until checked retirement succeeds. All relays must
    finalize before target publication. Retirement guards their PCs and return
    addresses, closes relays before the main carrier and source leases, and keeps
    partial-close owners for retry. Active and retired relay instructions and
    return tails translate to their corresponding source PCs. Linux uses this
    same ordinary-loader path when its near-carrier reservation search fails.
    IA-32 get-PC thunks use bounded source bytes
    or a caller-provided code reader. A call to its own next instruction
    materializes the original return PC. Sixteen-bit near branches,
    POP, segment loads and memory operations that explicitly
    use RSP currently return an error when they need expansion.
  - `arm64.hpp`, `arm64_reloc.cpp`, & `arm64_dispatch.cpp`: Portable AArch64
    decoder/planner/emitter (`find_dead_scratch_reg`, `may_read_gpr_before_kill`
    prefix live-in CFG, `±4 GiB` `ADRP` jumps, leaf/non-leaf `WHOLE_FUNC` with
    LSDA & `PROT_BTI` gates, `PAuth_LR`, Caller-LR thunks) and DWARF CFI
    assembly dispatchers with Strict GCS and ARMv9 SVE / Streaming SME register
    preservation.
  - `arm32.hpp`, `arm32_reloc.cpp`, & `arm32_dispatch.cpp`: Portable A32 and
    Thumb-2 (`IT` blocks, literal pools, `TBB`/`TBH`, `WHOLE_FUNC`, Caller-LR
    thunks) relocator and EHABI assembly dispatchers.
- **Hook Engine, Deferred Symbol Hooks & C ABI (`src/engine/`, `src/symbol/`, `src/api/`)**:
  - `thread_table.cpp` & `proxy_dispatch.cpp`: Compact per-thread state slots,
    non-recursive `errno` guards, coroutine-aware 3-tier `exit_sp` shadow-stack
    matching, and MTE-safe unwound shadow-frame pruning.
  - `hook_install.cpp`, `hook_lifecycle.cpp`, `chain_hook.cpp`, `listener.cpp`,
    & `slot_interceptor.cpp`: Multi-tier patch installation, rollback-capable
    batch transactions, `LIFO`/`FIFO` hook chains, `InvocationListener`s,
    instruction `instrument` callbacks, and targetless `SlotInterceptor` stubs.
  - `linker_monitor.cpp`, `symbol_hook.cpp`, & `c_api.cpp`: Single-module
    incremental Bionic `PRE_INIT` / `PRE_UNMAP` linker monitoring, deferred
    `SymbolHook` lifecycle management, `ImageObserver` bus, and C11 ABI v1 entry
    points. Intel native installation and teardown release the manager lock
    around callback-capable backend and loader operations while retaining an
    explicit pending-operation owner. During a matched Android `PRE_INIT`, an
    internal source pin defers only recursive constructor entry for that same
    image. Before closing a referenced image, the monitor restores its symbol
    hooks and drains proven retired originals; a surviving external handle
    causes the hooks to be reactivated. Image identity comes from loader metadata
    or verified exported witnesses, including for hidden and versioned targets.
    If bounded metadata or an unresolved dependency path prevents an exact
    decision, the close is refused while the hook remains active. Oversized
    dependency names, unsupported loader tokens, and removed path aliases do
    not establish that the closing handle is unrelated to the hooked image.
    A bare dependency alias can also load an image with a different `SONAME`;
    a later same-name image does not prove which image was originally bound.
    Even a root without `DT_NEEDED` can retain another image through lazy
    symbol bindings. A public root identity therefore does not make an
    unmatched dependency graph proof that the handle is unrelated.
    On loaders without a public root-handle identity query, missing exported
    witnesses also leave the relationship uncertain: a parent can have no
    exports, or another dependency can shadow its symbols.
