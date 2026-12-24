# Building and Integrating YukiIhook

YukiIhook uses CMake 3.22+ and targets C++17 (`CXX_EXTENSIONS OFF`).

## Build Options

| Option | Default | Description |
| --- | --- | --- |
| `YUKIIHOOK_LIBRARY_TYPE` | `SHARED` | `SHARED` or `STATIC` library artifact |
| `YUKIIHOOK_PROFILE` | `FULL` | Feature profile: `FULL`, `CORE`, or `LITE` |
| `YUKIIHOOK_RELEASE_OPTIMIZATION` | `Oz` | Release optimization (`Oz`, `O2`, `O3`; GCC falls back from `Oz` to `Os`) |
| `YUKIIHOOK_LTO` | `OFF` | Enable Full LTO for YukiIhook Release builds |
| `YUKIIHOOK_WERROR` | `TOP_LEVEL` | Treat compiler warnings as errors (defaults to `PROJECT_IS_TOP_LEVEL`) |
| `YUKIIHOOK_ENABLE_SYMBOL_HOOK` | profile | ELF symbol resolution and deferred linker monitoring (`FULL`/`CORE`: `ON`, `LITE`: `OFF`) |
| `YUKIIHOOK_ENABLE_SYMBOL_RESOLVER` | profile | Read-only symbol resolver/enumeration (`FULL`/`CORE`: `ON`, `LITE`: `OFF`; forced `ON` when `YUKIIHOOK_ENABLE_SYMBOL_HOOK=ON`) |
| `YUKIIHOOK_ENABLE_DEBUGDATA_XZ` | profile | `.gnu_debugdata` XZ/LZMA2 decompression (`FULL`: `ON`, `CORE`/`LITE`: `OFF`; requires `YUKIIHOOK_ENABLE_SYMBOL_RESOLVER=ON`) |
| `YUKIIHOOK_ENABLE_BACKTRACER` | profile | Shadow-stack and trampoline-aware backtracer (`FULL`: `ON`) |
| `YUKIIHOOK_ENABLE_PATTERN_SCAN` | profile | SIMD pattern scanner and instruction target decoder (`FULL`: `ON`) |
| `YUKIIHOOK_ENABLE_LISTENER` | profile | `InvocationListener` `attach`/`detach` (`FULL`/`CORE`: `ON`) |
| `YUKIIHOOK_ENABLE_INSTRUMENT` | profile | Instruction-level `instrument` callbacks (`FULL`: `ON`) |
| `YUKIIHOOK_ENABLE_SLOT_INTERCEPTOR` | profile | Targetless `SlotInterceptor` stubs (`FULL`: `ON`) |
| `YUKIIHOOK_ENABLE_TRAP_FALLBACK` | profile | `UDF`/`UD2` `SIGILL` trap fallback (`FULL`/`CORE`: `ON`) |
| `YUKIIHOOK_ENABLE_SVE_PRESERVE` | profile | ARMv9 SVE/SME vector register preservation (`FULL`/`CORE`: `ON`) |
| `YUKIIHOOK_ENABLE_RECORDER` | profile | Lock-free flight recorder ring buffer (`FULL`: `ON`) |
| `YUKIIHOOK_ENABLE_DWARF_SHADOW_UNWIND` | profile | DWARF/EHABI interpreter for shadow-stack unwind pruning (`FULL`/`CORE`: `ON`) |
| `YUKIIHOOK_ENABLE_SIG_GUARD` | `ON` | Enable `SIGSEGV`/`SIGBUS`/`SIGILL` handlers (`OFF` uses passive `process_vm_readv` probes) |
| `YUKIIHOOK_ENABLE_PTHREAD_TSD` | `ON` | Enable `pthread_key_t` secondary fast-slot validation (`OFF` relies solely on hardware TP + `starttime`) |
| `YUKIIHOOK_ENABLE_RAW_ATFORK` | `ON` | Allow libc `pthread_atfork` registration in native fork mode |
| `YUKIIHOOK_ENABLE_VMA_NAMING` | `ON` | Enable default anonymous VMA, memfd, and carrier naming (`OFF` omits default `"yukiihook"` names in stealth builds) |
| `YUKIIHOOK_SYSTEM_PHDR_ITERATOR` | `""` | Custom `dl_iterate_phdr`-compatible symbol for hosts wrapping `dl_iterate_phdr` |
| `YUKIIHOOK_CET_RUNTIME_DIR` | `""` | Prebuilt Intel CET Android runtime overlay directory (contains `yukiihook-cet-runtime.json`) |

## Linux x86 and x86_64 SDK

On an x86_64 Linux host with 32-bit development libraries, select i386 for
both C and C++ when configuring the SDK and its consumers. Use a separate
build directory and installation prefix for each word size.

```sh
CC=clang CXX=clang++ CFLAGS=-m32 CXXFLAGS=-m32 \
  cmake -S . -B out/linux-i386 -G Ninja -DCMAKE_BUILD_TYPE=Release
cmake --build out/linux-i386
cmake --install out/linux-i386 --prefix "$PWD/out/install-i386" --component production
```

For x86_64, use `-m64` and the corresponding build and installation paths.
Point the consumer's `CMAKE_PREFIX_PATH` at the installation prefix and link
`YukiIhook::yukiihook`. The package checks the consumer's architecture and
pointer size during `find_package`. Keep `host-arch.txt` next to the installed
CMake configuration. A missing or malformed file makes that host package
ineligible, so CMake can continue searching other prefixes.

Linux Intel installs record the compiler target as `i386` or `x86_64`.
Linux packages require a Linux target. C and C++ must target the same
architecture and pointer width. The Intel SDK, source-embedded builds and
installed packages check each enabled compiler against the build directory's
ABI on every configure. These compile-only checks include the flags for each
configuration in a multi-config build. For example, if only Release switches
from `-m64` to `-m32`, `find_package` rejects the incompatible SDK during
configuration. Use a separate build directory for each ABI.

A configuration-specific `--target` can override the triple that CMake
detected during compiler identification. `find_package` checks the
effective target for each configuration.
For multilib consumers, `find_package` uses the target pointer width to
select the Intel ABI even when the processor name stays `i686` under
`-m64` or `x86_64` under `-m32`. When a cross toolchain leaves
`CMAKE_SYSTEM_PROCESSOR` empty, package selection uses the library
architecture or the compiler target triple. If both are also absent,
a compile-only check identifies Intel and ARM targets from the compiler's predefined
macros. If the target remains unknown, set `CMAKE_SYSTEM_PROCESSOR` in the
toolchain file. The SDK does not support the x32 ABI (`-mx32`) or the
Intel MCU calling convention (`-miamcu`). When a toolchain omits
the compiler ABI, a compile-only check distinguishes x32 from i386 even
though both use four-byte pointers. An explicit `-m32` can still select i386
when the default compiler target ends in `gnux32`.

On Linux and Android the register context requires four-byte alignment on
i386 and eight-byte alignment on x86_64. The C11 and C++ headers check the
layout when included. Keep the default alignment when compiling the SDK
and its callers. On i386, `-malign-double` moves the instance token in
symbol and address records and changes the stride of flight record arrays.
On x86_64, `-fpack-struct=4` reduces alignment even if record sizes stay the
same. End any local `#pragma pack` scope before including the SDK headers.

For accurate backtraces in fully static Linux executables on i386, x86_64
and AArch64, compile callers with unwind tables (`-fasynchronous-unwind-tables`).
The static CMake target passes `--eh-frame-hdr` to the final link on Linux
i386 and x86_64 even when the backtracer is disabled. On Linux AArch64 it
does so when the backtracer or DWARF shadow unwinding is enabled. If you link the
archive manually with `-static`, add `-Wl,--eh-frame-hdr` so the unwinder can
locate the tables even when the compiler omits frame pointers.

To run the public C11 and C++17 consumers against the installed i386 SDK:

```sh
for lang in C CXX; do
  CC=clang CXX=clang++ CFLAGS=-m32 CXXFLAGS=-m32 \
    cmake -S tests/cmake/consumer -B "out/consumer-i386-$lang" -G Ninja \
      -DCMAKE_PREFIX_PATH="$PWD/out/install-i386" -DYH_LANG="$lang" \
      -DYH_LIB_TYPE=SHARED -DYUKIIHOOK_PROFILE=FULL
  cmake --build "out/consumer-i386-$lang" --target consumer
  "out/consumer-i386-$lang/consumer"
done
```

Set `YH_LIB_TYPE` and `YUKIIHOOK_PROFILE` to match the installed SDK. For
source embedding use a fresh build directory and `-DYH_FORM=sources`.
The C and C++ probes check backtracing and pattern scanning independently.
Both default to enabled in FULL and disabled in CORE and LITE. If the SDK
overrides either option, pass the same override to the consumer. For example,
use `-DYUKIIHOOK_PROFILE=CORE -DYUKIIHOOK_ENABLE_BACKTRACER=ON` on both
configure commands to test backtracing with the decoder disabled.

With backtracing enabled, the C probe checks two frames and the count-only
query. The C++ probe checks that a one-frame buffer still yields a total of
two. A disabled backtracer must return `YUKIIHOOK_C_FEATURE_DISABLED` and a
zero count. The Intel probes also decode a local byte array and check the
instruction length, architecture and target or the disabled-feature result.
The Linux `static_backtrace` target is available for any static profile with
backtracing enabled.

## Android NDK Cross-Compilation

```powershell
$cmake = 'cmake'
$ninja = 'ninja'
$toolchain = "$env:ANDROID_NDK_HOME/build/cmake/android.toolchain.cmake"

& $cmake -S . -B out/build-arm64 -G Ninja "-DCMAKE_MAKE_PROGRAM=$ninja" `
  "-DCMAKE_TOOLCHAIN_FILE=$toolchain" -DANDROID_ABI=arm64-v8a `
  -DANDROID_PLATFORM=android-23 -DCMAKE_BUILD_TYPE=Release
& $cmake --build out/build-arm64 --parallel 4
& $cmake --install out/build-arm64 --prefix out/install
```

Replace `arm64-v8a` with `armeabi-v7a` for 32-bit ARM builds.
When using a multi-ABI installation, `find_package` checks the selected
Android ABI against the consumer's pointer width and the NDK library
architecture reported for C and C++. This distinguishes x86 from ARMv7
and x86_64 from ARM64 even when their pointer widths match. Toolchains
without a recognized NDK library architecture still use the width check.
Use `x86` or `x86_64` for Intel builds. IA-32 dispatchers require a CPU with
FXSR and SSE support. Both targets provide native hook,
chain, listener, instrument and slot APIs. Instruction target decoding and
stack unwinding are enabled in the FULL profile. Both Intel native-original
paths that need a native original load an immutable ELF containing relocated
code and its unwind tables;
their default backing requires a kernel and SELinux policy that permit
`memfd_create` and file sealing. The Android API level alone does not guarantee
this support. For example, the API 23 x86_64 emulator with a 3.10 kernel can
return `ENOSYS` from `memfd_create`. Native-original installation then fails
before publication, including in the live C, runtime and engine tests. IA-32
can still install hooks whose displaced instructions do not require a native
original.
On Linux and Android, IA-32 uses the `pread64` system call for reads at
64-bit offsets. With the default signal guard enabled, all four supported
Linux/Android architectures (`aarch64`, `arm`, `x86_64`, and `i386`) use
direct signal-context recovery without calling libc `sigsetjmp`/`siglongjmp`
PLT thunks, so `YUKIIHOOK_C_FEATURE_SELF_CONTAINED_RUNTIME` returns `1`. On
Android API 28 and later it preserves a host signal handler's full 64-bit mask
through Bionic's `sigaction64`. On API 23–27 it uses the legacy Bionic signal
interface, which represents signals 1–32.

On both Intel ABIs the file size helper checks for a readable regular file
without changing the offset shared by duplicated descriptors.

CMake probes `-fcf-protection=full` (falling back to `branch`) for x86_64 and
`-fcf-protection=branch` for IA-32, overriding toolchain default return
protection on IA-32 because unmanaged IA-32 return slots do not enforce a
hardware shadow stack. Set directory options with `add_compile_options()` before
including `YukiIhookSources.cmake`. The probe evaluates language and
configuration conditions separately for C and C++ in each configuration. On
x86_64 with hardware SHSTK active, fault recovery unwinds the shadow stack using
`rdsspq`/`incsspq` before resuming the guarded caller frame. The Android package check verifies the `ENDBR` instruction at every exported
C API entry. Stock NDK r30 startup objects, static libunwind and IA-32 compiler
builtins do not preserve the final image's GNU CET properties. For Intel Android
shared SDK releases, prepare the isolated runtime used by CI:

```sh
python3 tools/build_android_cet_runtime.py --ndk "$NDK_ROOT" \
  --llvm-source out/cet-llvm --fetch --abi x86_64 --api 23 \
  --output out/cet-x86_64
# Add this argument to the SDK's normal CMake configure command:
# -DYUKIIHOOK_CET_RUNTIME_DIR="$PWD/out/cet-x86_64"
```

Use `--abi x86` and a separate output directory for IA-32. The helper requires
Python 3.9+, Git, CMake and Ninja; `--cmake` and `--ninja` accept explicit paths.
It pins NDK `30.0.16248370` and LLVM revision
`2d287f51eff2a5fbf84458a33f7fb2493cf67965`, matching that NDK's recorded LLVM base.
It builds upstream libunwind with CET, rebuilds IA-32 compiler builtins, and
compiles the repository's DSO startup objects. The NDK installation is unchanged.
The startup objects preserve DSO identity, C++/atexit finalization, atfork
registration and late emulated-TLS cleanup. The SDK checks the overlay's ABI,
API and toolchain identity, installs the runtime licenses, and rejects a final
ELF missing IBT (both widths) or SHSTK (x86_64). It does not force GNU properties
onto incompatible objects. The custom startup object emits `.note.android.ident`
with the target API, NDK version and build number. The runtime manifest also
records the LLVM revision and the startup source hashes.

Without this option the stock NDK build still works, but does not declare CET
compatibility for the complete ELF. The option applies to the shared SDK only.
STATIC and source consumers control their final CRT/runtime link and must use
compatible inputs throughout before declaring their final image CET compatible.
ELF properties and host lifecycle tests do not establish Android or hardware-CET
runtime validation.

To query the calling thread's shadow stack status on Linux, use
`arch_prctl(ARCH_SHSTK_STATUS, &status)`. The UAPI assigns `0x5005` to that
query and `0x5001` to `ARCH_SHSTK_ENABLE`. [Linux x86 UAPI](https://github.com/torvalds/linux/blob/master/arch/x86/include/uapi/asm/prctl.h)

### Offline architecture tests

The standalone test build exercises the x86 and x86_64 instruction modes on
either host word size. The same CMake configuration accepts the Android NDK
toolchain and `-DANDROID_ABI=x86` to cross-build the IA-32 test binaries.
On glibc i386, CI runs the suite with the default time ABI and with
`-D_FILE_OFFSET_BITS=64 -D_TIME_BITS=64` in both the C and C++ flags.
On Linux i386 with 64-bit `time_t`, file identity queries use `statx` when
available to preserve modification times beyond 2038. The legacy `fstat64`
fallback retains 64-bit file sizes and signed 32-bit timestamps. Android
x86 continues to use the legacy layout.

```sh
cmake -S tests -B out/arch -DYUKIIHOOK_ARCH_TESTS_ONLY=ON -DCMAKE_BUILD_TYPE=Release
cmake --build out/arch --parallel
ctest --test-dir out/arch --output-on-failure
out/arch/reloc_fuzz --iterations 100000
```

### Intel runtime, backtrace, and engine tests

Use a separate build for each word size. The following Linux example selects
IA-32. For x86_64, omit `-m32` (or pass `-m64`) and use a separate build
directory.

```sh
CFLAGS=-m32 CXXFLAGS=-m32 cmake -S tests -B out/state32 -DCMAKE_BUILD_TYPE=Release \
  -DYUKIIHOOK_LIBRARY_TYPE=STATIC -DYUKIIHOOK_PROFILE=FULL
cmake --build out/state32 --parallel
ctest --test-dir out/state32 --output-on-failure -V
```

The suite exercises the core runtime and engine contracts with these executables:
- `c_host`: pure C host lifecycle, custom backend, signal backtracing, and ABI
  compatibility.
- `arch_tests` and `reloc_fuzz`: x86/x64/ARM64/ARM32 instruction analysis,
  relocation planning, IA-32 pointer cells and PC thunks, and runtime fuzzing.
- `runtime_tests` (plus registered `intel_backtrace` and
  `intel_concurrent_backtrace` CTests): FXSAVE64/XSAVE64 state handling, EH-frame
  evaluation, stack realignment, saved registers, signal frames, concurrent
  self-unwinding, IA-32 return-slot recovery, CET/shadow-stack status checks,
  quiesce, trampoline pool allocation, ELF/`.gnu_debugdata` resolution,
  at-fork safety, and signal-guard chaining.
- `engine_tests`: public direct/closure/chain hooks, invocation listeners,
  AVX/AVX-512 register-preserving instrumentation, transactions, fibers, C++
  exception and nonlocal unwind reclamation, native linker lifecycle hooks, and
  embedded host DSO retirement.
- `intel_cet_crt_tests` (paired with `intel_cet_crt_property_check`): shared
  CRT/CF-protection behavior under direct CMake builds.

On Intel Android, near-relay ownership policy is bounded to Android API24-36. The
[API24 loader](https://android.googlesource.com/platform/bionic/+/android-7.0.0_r36/linker/linker.cpp)
and [API36 loader](https://android.googlesource.com/platform/bionic/+/android-16.0.0_r1/linker/linker.cpp),
including the intervening API release tags, preserve caller reservations and
replace them with `PROT_NONE` mappings on unload. API23 and later unreviewed API
levels use ordinary placement and can reject far indirect operands. Extending
the bounded policy requires auditing both failed-load and unload ownership;
successful placement alone does not establish that contract.

Generated entries have no compiler-provided function-type prefix. When using
Clang's UBSan function check, call those entries through `call_generated_entry`
(`no_sanitize("function")`) so UBSan does not read before an executable mapping,
keeping address checks and the remaining undefined-behavior checks active.
Fixtures that inspect physical stack words also exclude ASan's fake-stack
transformation locally while keeping the SDK instrumented.

ThreadSanitizer starts helper threads and wraps signal handlers. When that
wrapper prevents verification of a peer's kernel signal context, native patch
publication and restoration return `ConcurrentUnsafe`. Under TSan, `engine_tests`
runs single-thread native groups in isolated child processes and skips
multi-thread peer-patching groups, and `runtime_tests` checks `ConcurrentUnsafe`
rejection and cleanup before reporting a skip on live signal recovery.

Clang ASan and TSan can expose `dlopen` through a five-byte interceptor trampoline
that cannot fit an ENDBR-preserving patch. In that case, the native loader test in
`engine_tests` verifies `SymbolTooShort`, restores its independent `dlsym` hook,
and reports a skip; use unsanitized native runs to cover that loader hook path.

Intel Release builds retain unwind tables for lifecycle management. IA-32
retirement can encounter consumed dispatcher return addresses in reused stack
storage; it disregards them only after a complete native CFI walk proves that
the corresponding bridge has returned. Missing caller unwind metadata keeps
retirement pending and can make a loader close fail until cleanup is requested
from a verifiable call chain.

### Multi-ABI Prefix Install & Consumer Integration

All four Android ABIs can share an installation prefix. Build each ABI in its
own directory, then install the packages together. Keep each ABI's
`android-api.txt`, `YukiIhookTargets.cmake` and configuration exports
(`YukiIhookTargets-*.cmake`) together. CMake checks every exported configuration
for the requested ABI, including Debug when the consumer builds Release.
If any referenced library is missing or empty, `find_package` tries the next
prefix. It also skips prefixes with no configuration export, missing or
invalid API metadata, or a minimum API above the consumer's target.

```powershell
& $cmake --install out/build-arm64 --prefix out/install-multi
& $cmake --install out/build-arm32 --prefix out/install-multi
& $cmake --install out/build-x86_64 --prefix out/install-multi
& $cmake --install out/build-x86 --prefix out/install-multi
```

The Linux and Android C consumer builds compile `tests/c_abi_layout.c` against
the selected SDK header. This checks v1 enum values, the 800-byte register
context, the unsigned types and offsets of Intel register fields, and the
dimensions of the x87 and XMM arrays.

CI runs the Linux probes and links C11 and C++17 Android consumers targeting
API 23 and 31 against the same API 23 package. The C consumer of the shared
package enables only C in CMake.
CI checks the ELF class and machine, rejects text relocations, and verifies
that only shared-package consumers depend on `libyukiihook.so`. The Android
package check compares the complete C export list against `src/yukiihook.map`
before publishing artifacts.

When cross-compiling a downstream Android CMake project with `android.toolchain.cmake`, allow package lookup from host prefixes alongside `CMAKE_FIND_ROOT_PATH`:

```cmake
find_package(YukiIhook CONFIG REQUIRED)
target_link_libraries(consumer PRIVATE YukiIhook::yukiihook)
```

```powershell
& $cmake -S consumer -B consumer/build-arm64 -G Ninja `
  "-DCMAKE_TOOLCHAIN_FILE=$toolchain" -DANDROID_ABI=arm64-v8a `
  -DANDROID_PLATFORM=android-23 -DCMAKE_FIND_ROOT_PATH_MODE_PACKAGE=BOTH `
  -DCMAKE_PREFIX_PATH="$PWD/out/install-multi"
```

## Source-Embedding Integration

Include `cmake/YukiIhookSources.cmake` to compile `YUKIIHOOK_SOURCES` directly
into a static or shared target. Forward the include paths, the static embedding
and profile definitions, and the detected hardware/ABI compiler and linker
options. Include the manifest in the directory that defines the consuming target
so SDK-only source-file properties (`-fno-exceptions`, `-fno-rtti`,
`-fno-threadsafe-statics`, `-funwind-tables`, and GCC `-fvisibility=hidden`)
apply only to `YUKIIHOOK_SOURCES` while preserving the host target's own C++
exceptions, RTTI, and static initialization semantics; `YUKIIHOOK_EMBED_COMPILE_OPTIONS`
only adds target-wide ABI protection flags such as `-fcf-protection` or
`-mbranch-protection=standard`.

```cmake
include(path/to/YukiIhook/cmake/YukiIhookSources.cmake)
target_sources(your_target PRIVATE ${YUKIIHOOK_SOURCES})
target_include_directories(your_target PRIVATE ${YUKIIHOOK_INCLUDE_DIRS})
target_compile_definitions(your_target PRIVATE ${YUKIIHOOK_EMBED_DEFINITIONS})
target_compile_options(your_target PRIVATE ${YUKIIHOOK_EMBED_COMPILE_OPTIONS})
target_link_options(your_target PUBLIC ${YUKIIHOOK_EMBED_LINK_OPTIONS})
```

Include this manifest in the directory that creates the target. It applies
`-fno-exceptions` only to the YukiIhook source files (alongside force-including
`src/no_exceptions.hpp` on C++ units). Host files keep their own compiler options.

### Self-Unmapping / Anonymous Host Retirement

Hosts that unload or `munmap` their own image (for example, anonymous loaders
wrapping `dl_iterate_phdr` and `pthread_key_create`) should:

1. Configure `YUKIIHOOK_SYSTEM_PHDR_ITERATOR=<host_system_phdr_fn>`,
   `YUKIIHOOK_ENABLE_SIG_GUARD=OFF`, `YUKIIHOOK_ENABLE_PTHREAD_TSD=OFF`, and
   `YUKIIHOOK_ENABLE_RAW_ATFORK=OFF` before including `YukiIhookSources.cmake`,
   and route fork notifications through `YUKIIHOOK_C_FORK_HOST_DISPATCHER`.
2. Before unmapping the host image, uninstall all hooks/observers, unsubscribe
   any host fork/backend/provider callbacks as appropriate, and verify
   `yukiihook_c_trim_idle_storage() == YUKIIHOOK_C_SUCCESS` (which guarantees
   zero residual signal handlers, zero live `pthread_key_t` keys, and zero owned
   dynamic VMAs).

## Tests

The standalone test project lives under `tests/`:

```bash
cmake -S tests -B out/build-tests -DCMAKE_C_COMPILER=clang -DCMAKE_CXX_COMPILER=clang++
cmake --build out/build-tests --parallel
ctest --test-dir out/build-tests --output-on-failure
```

### Linux x64 CET emulation

`tools/run_linux_cet_tests.py` runs selected native test executables under Intel
SDE, including those launched by the ELF fixture generator. Compiler syntax
checks and CMake ELF property checks run directly on the host. The runner
records each command, binary hash, exit status and raw log. Simple test names
identify their output directories. Repeated or parameterized names such as
`cases/one` use a directory named `@<index>` with the zero-based index in
the filtered test list. Each result retains the original CTest name.
The runner skips disabled CTest entries without launching them. It applies
CTest's skip and diagnostic expressions, skip return code and expected-failure
setting to normal exits. A log line about a skipped subtest alone does not skip
the whole test. Launch errors, signals, timeouts and SDE errors remain failures.
SDE exit code 127 is treated as a failure because SDE 10.13.1 can report an
abnormal termination with that code. A failed launch is recorded as
`LAUNCH_ERROR` in the test report.

```bash
python3 tools/run_linux_cet_tests.py \
  --sde /path/to/sde64 --build out/build-tests \
  --runtime /path/to/isolated-glibc-root --output out/cet-run
```

The tested compatibility runtime for SDE 10.13.1 is Ubuntu's glibc
`2.38-1ubuntu6.3` with GCC 12.3 libgcc/libstdc++ runtime packages. Extract verified
packages into a separate directory; do not replace the system libc. The runner
invokes that directory's loader directly and keeps the test build as the working
directory so relative fixture paths resolve. Modern glibc 2.39's CET syscalls are
not handled by this SDE configuration: even a standalone thread/longjmp probe
fails with the system runtime.

The runner enables Pin's strict SMC checks for all translated regions and
disables call cloning. Without those settings, `MADV_DONTNEED` can restore the
right bytes while Pin continues executing stale translated code.

The glibc x64 fiber fixture uses `makecontext`/`swapcontext` to switch both the
ordinary and shadow stacks. It releases only the extra shadow mapping owned by
`makecontext`; scheduler contexts borrow the thread's mapping. The other host
and Android fiber fixtures retain their architecture-specific switching code.

SDE 10.13.1 still has independently reproducible limits: its legacy syscall
`0x3004` handling conflicts with glibc's shadow-stack allocation, TF signal
delivery fails even without the SDK (`-emu-trap -raise-int3` also fails the signal
context checks), and `-cet-linux-mode old` reports an emulated shadow-stack mismatch
on nested `SA_NODEFER` signal delivery (`raise(SIGUSR1)` inside a `SIGUSR1` handler)
even without the SDK. Keep the fiber and signal-tail failures visible. Anonymous
dynamic-code IBT and 32-bit CET also need separate validation. A zero exit code
alone is insufficient: verify negative controls for each checked code class and
thread. SDE results are software-emulation evidence, not hardware CET acceptance.
