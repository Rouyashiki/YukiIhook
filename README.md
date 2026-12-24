# YukiIhook

A standalone, self-contained C++17 inline hook and dynamic binary interception
library for Android and Linux with both a built-in userspace text-patching
backend and a pluggable kernel/custom patch interface, plus zero-dependency
`ImageProvider` and targetless `SlotInterceptor` extension points for private
loaders and GOT/vtable interception.

| ABI / Target | Support | Minimum API | Notes |
| --- | --- | --- | --- |
| `arm64-v8a` | Supported | 23 | BTI/PAC/GCS/XOM-aware rewrite, ARMv9 SVE/SME preservation, Caller-LR thunk translation, `±4 GiB` `ADRP` 12B jumps, `WHOLE_FUNC`, cross-DSO/Dead-Init caves, `UDF` trap |
| `armeabi-v7a` | Supported | 23 | A32 & Thumb-2 (`IT`, literal/PC-rel) rewrite, Caller-LR thunk translation, leaf/non-leaf/`IT` `WHOLE_FUNC`, cross-DSO/Dead-Init caves, 6B shared deflector, 2B `UDF` trap, XOM, Tango sync |
| `x86_64` | Supported | 23 | Near/far patches, native originals, chains, listeners, instrumentation, slot interception, DWARF backtraces and `UD2` trap |
| `x86` | Supported | 23 | IA-32 patches, chains, listeners, instrumentation, slot interception, `ret N`/x87 preservation, DWARF backtraces and `UD2` trap |

Intel native originals require kernel support for sealed `memfd` files with
the default backing. Some API 23 emulator kernels lack this support. IA-32
dispatchers also require FXSR and SSE. See the [runtime requirements](docs/building.md#android-ndk-cross-compilation).

Shared artifacts use 16 KiB LOAD alignment (`-Wl,-z,max-page-size=16384`) and
`-Wl,-z,nodelete`. Static builds define `YUKIIHOOK_STATIC=1` and hide internal
symbols inside the consuming DSO.

## Features

- **Self-contained, hook-immune runtime**: Internal `sys_mmap` arena allocator,
  private-futex locks, raw `/proc` & Linux 6.11+ `PROCMAP_QUERY` VMA queries, and
  lock-free `SIGSEGV`/`SIGBUS` memory probing (`SigGuard`) let callers safely
  hook `malloc`, `free`, `open`, `mmap`, and `pthread_mutex_lock` without
  self-deadlock.
- **Dual patch backend & batch transactions**: Built-in userspace checked
  patcher plus `yukiihook_c_patch_backend` (`KERNEL` / `CUSTOM`) and thread-local
  `Transaction` scopes (`begin_transaction` / `end_transaction` /
  `abort_transaction`) that coalesce multi-hook installations into a single
  peer-thread quiescence and instruction barrier, automatically rolling back
  uncommitted scopes on early exit.
- **Tiny functions, interior branches, XOM (`--xp`) & ARM64 PAC**:
  - Bounded **whole-function relocation** (`WHOLE_FUNC`) relocates compact leaf,
    non-leaf (`BL`/`BLX`/`BLR`/`SVC`), and Thumb-2 `IT`-predicated functions
    (`<= 256B` / `64` insns) with backward interior branches at zero signal
    overhead, gated by `.eh_frame` / `.ARM.exidx` LSDA and ARM64 `PROT_BTI`
    landing-pad checks.
  - High-coverage near-jump allocation borrows same-image and immortal system DSO
    (`libc.so` / `libdl.so` / `DF_1_NODELETE`) `PF_X` tail padding and opt-in
    post-startup Dead-Init symbol caves (`ALLOW_DEAD_INIT_CAVES`).
  - Opt-in **2-byte Thumb / 4-byte A32 & ARM64 `UDF` trap fallback** (`ALLOW_TRAP`
    / `FORCE_TRAP`) redirects `SIGILL` `ucontext_t` PC via `rt_sigreturn` while
    preserving full DWARF/EHABI C++ exception unwinding.
  - Full **Execute-Only Memory (`PROT_EXEC` without `PROT_READ`, `--xp`)**
    support across bounds, decoding, patching, I-cache sync, and pattern scanning,
    plus hardware `XPACLRI` + top-byte **ARM64 PAC pointer canonicalization**.
- **Direct, chained, closure, listener & targetless slot interception**:
  - Single-target RAII `Hook` handles (scope-exit auto-`uninstall()` or explicit
    `.abandon()` for permanent process-lifetime hooks) and atomic multi-hook
    chains (`chain_hook`, supporting both LIFO prepend and `CHAIN_APPEND` FIFO
    ordering), with automatic **Caller-LR thunk translation** (`dlopen`, `dlsym`,
    `android_dlopen_ext`) across all interception modes.
  - `user_data` closures (`install_closure` / `chain_hook_closure` /
    `current_hook_data` / `current_original` / `current_caller_address`).
  - Frida-style signature-agnostic `on_enter` + `on_leave` `InvocationListener`s
    (`attach` / `detach`) with `errno` preservation, per-call storage, GCS-safe
    `on_enter`-only mode, and `NO_SIMD` / `UNIGNORABLE` / `FILTER_TID` listener
    controls.
  - Targetless `SlotInterceptor` stubs (`Closure`, `Chain` with
    `SLOT_CHAIN_APPEND`, `Listener`) for **zero-`.text`-patch** GOT, vtable, and
    function-pointer slot interception.
  - Per-hook `NO_REENTRANT` and thread-scoped `ThreadIgnoreGuard` anti-recursion.
- **SIMD binary pattern scanner & instruction target decoder**: IDA/Frida byte &
  nibble wildcard scanner (`scan_pattern`, `scan_masked`, `scan_image_pattern`)
  with 16-byte anchor scans using ARM NEON or x86/x86_64 SSE2, paired with XOM-safe
  `decode_insn_target` (`B`/`BL`/`CBZ`/`ADR`/`ADRP+ADD`/`ADRP+LDR`, ARM32/Thumb
  `B`/`BL`/`BLX`/PIC `LDR+ADD PC`, x86/x86_64 static branches/calls/operands,
  IA-32 get-PC thunk PIC fusion, x86_64 `MOVABS + CALL/JMP` fusion, and optional
  GOT dereference).
- **Instruction-level instrumentation & wide register safety**: Entry or
  mid-function `instrument` callbacks preserving GPRs, `NZCV`/`APSR`/`EFLAGS`,
  `FPSR`/`FPCR`/`FPSCR`/x87 state, SIMD registers (or GPR-only
  `INSTRUMENT_NO_SIMD`), Intel `XSAVE64`/`FXSAVE`, and dynamic **ARMv9 SVE /
  Streaming SME** wide vectors (`Z0..Z31`), predicates (`P0..P15`), and `FFR`,
  with full DWARF CFI / ARM EHABI unwind tables.
- **Rich ELF symbol introspection & full deferred lifecycle**: `DT_GNU_HASH` /
  `DT_HASH` O(1) lookup, LRU-cached offline `.symtab` + XZ `.gnu_debugdata`
  index (`sym_cache`), Clang ThinLTO / CFI clone suffix matching
  (`ALLOW_CLONE_SUFFIX`), symbol version matching, APK STORED `!/` direct-mapped
  ELFs, `STT_GNU_IFUNC` evaluation, `enumerate_symbols`, enhanced `resolve_address`
  (`dladdr` replacement), deferred `hook_symbol` / `hook_symbol_closure` /
  `attach_symbol` / `instrument_symbol`, and single-module incremental Bionic
  `soinfo::call_constructors` (`PRE_INIT`) + `soinfo::call_destructors`
  (`PRE_UNMAP` before `.fini_array`).
- **Built-in shadow-stack & trampoline-aware `Backtracer`**: Zero-malloc stack
  unwinder (`FAST_FP` + `ACCURATE` DWARF `.eh_frame_hdr` / ARM EHABI `.ARM.exidx`)
  that transparently restores hijacked `LR`s from proxy/listener shadow stacks,
  maps trampoline PCs back to original functions, and unwinds `ImageProvider`
  anonymous private modules.
- **Pluggable private-loader & image lifecycle hooks**: `yukiihook_c_image_provider`
  and `ImageObserver` (`PRE_INIT`, two-phase `PRE_UNMAP_CHECK` / `PRE_UNMAP` busy
  retention, `UNMAPPED`) support anonymous private modules, synchronous
  pre-constructor symbol hooking, execution leases, and owned mapping enumeration
  (`enumerate_owned_mappings`).
- **Async-signal-safe flight recorder**: Lock-free ring buffer recording install,
  uninstall, symbol, listener, and transaction events with crash-safe raw
  descriptor output (`dump_records_fd`).

## CMake Integration

```cmake
find_package(YukiIhook CONFIG REQUIRED)
add_library(host SHARED host.cpp)
target_link_libraries(host PRIVATE YukiIhook::yukiihook)
```

- [Build and package](docs/building.md)
- [C and C++ API reference](docs/api.md)
- [Kernel patch backend guide](docs/kernel_backend.md)
- [Engine and backend architecture](docs/architecture.md)

Licensed under [Apache-2.0](LICENSE).
