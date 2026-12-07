# Engine and Backend Architecture

YukiIhook is organized into isolated, libc-decoupled subsystems under `src/`,
with thin hidden-visibility interface headers in `src/internal/`:

- **Runtime Primitives & Executable Pools (`src/runtime/`, `src/internal/`)**:
  - `raw_sys.hpp` & `zero_tls.hpp`: Direct `svc #0` / `syscall` wrappers,
    zero-PLT byte primitives, `PSTATE.TCO` MTE guards, and hardware TP-indexed
    lock-free thread tables.
  - `arena.cpp`: Private-futex `InternalMutex` / `InternalRecursiveMutex` and
    `sys_mmap` slab/large-block `InternalArena` that unmaps empty slabs when
    drained.
  - `sig_guard.cpp`: Lock-free TID-indexed `SIGSEGV`/`SIGBUS`/`SIGILL` ucontext
    recovery guard preserving Android ART `libsigchain` ordering, MTE stack
    granule retagging, `SA_ONSTACK` downstream handler stack switching, top-of-chain
    handler restoration during idle retirement, and signal-free `process_vm_readv`
    passive probing (`YUKIIHOOK_ENABLE_SIG_GUARD=0`).
  - `sync.cpp`, `quiesce.cpp`, `patch_backend.cpp`, & `fork.cpp`: I-cache and
    `membarrier` / Tango instruction synchronization, zero-PLT dynamic peer
    quiescence (up to 32,768 threads) with PC migration, pluggable
    `USERSPACE`/`KERNEL`/`CUSTOM` checked patcher, and async-signal-safe `fork`
    admission/sanitization.
  - `pool.cpp`, `arm32_deflector.cpp`, `trap_dispatch.cpp`, & `recorder.cpp`:
    Segmented `SlotPool` (`TrampolinePool`, `IslandPool`, `MiniIslandPool`) with
    strict Android W^X protection, same-image and immortal DSO `PF_X` gap
    borrowing, opt-in Dead-Init caves, ARM32 Thumb `6B` shared-cave deflector
    routing, `UDF` `SIGILL` trap dispatch, and lock-free flight recording.
- **ELF, VMA Bounds & Binary Scanning (`src/elf/`)**:
  - `bounds.cpp`: Linux 6.11+ `PROCMAP_QUERY` ioctl fast path and streaming
    `/proc/self/maps` fallback, `ImageProvider` private module views, XOM
    (`--xp`) probes, `.eh_frame_hdr` / `.ARM.exidx` unwind/LSDA bounds, and
    `XPACLRI` + TBI pointer canonicalization.
  - `xz_minidec.cpp`, `sym_cache.cpp`, & `elf_sym.cpp`: Bounded `sys_mmap`
    XZ + LZMA2 + BCJ (`.gnu_debugdata`) decoder, refcounted LRU `.symtab` +
    `.gnu_debugdata` symbol/bounds/clone cache, APK STORED `!/` ELF slicer, and
    `DT_GNU_HASH` / `DT_HASH` versioned symbol lookup.
  - `pattern_scan.cpp` & `insn_decode.cpp`: NEON/SSE2 16-byte anchor wildcard
    scanner and XOM-safe ARM64/ARM32/Thumb target decoder.
- **Stack Unwinder (`src/unwind/`)**:
  - `backtracer.cpp` & `backtrace_bridge.cpp`: Zero-malloc `FAST_FP`, DWARF
    `.eh_frame`, and ARM EHABI `.ARM.exidx` unwinder restoring hijacked `LR`s
    from shadow stacks and mapping trampoline PCs back to original functions.
- **Architecture Relocators & Dispatchers (`src/arch/`)**:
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
    points.
