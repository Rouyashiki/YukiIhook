# Building and Integrating YukiIhook

YukiIhook uses CMake 3.22+ and targets C++17 (`CXX_EXTENSIONS OFF`).

## Build Options

| Option | Default | Description |
| --- | --- | --- |
| `YUKIIHOOK_LIBRARY_TYPE` | `SHARED` | `SHARED` or `STATIC` library artifact |
| `YUKIIHOOK_PROFILE` | `FULL` | Feature profile preset (`FULL`, `CORE`, or `LITE`) |
| `YUKIIHOOK_ENABLE_SYMBOL_RESOLVER` | Profile-dependent | Read-only symbol resolver/enumeration (`FULL`/`CORE`: `ON`, `LITE`: `OFF`; forced `ON` when `YUKIIHOOK_ENABLE_SYMBOL_HOOK=ON`) |
| `YUKIIHOOK_ENABLE_DEBUGDATA_XZ` | Profile-dependent | Built-in XZ decompressor for `.gnu_debugdata` (`FULL`: `ON`, `CORE`/`LITE`: `OFF`; requires `YUKIIHOOK_ENABLE_SYMBOL_RESOLVER=ON`) |
| `YUKIIHOOK_RELEASE_OPTIMIZATION` | `Oz` | Release optimization (`Oz`, `O2`, `O3`; GCC falls back from `Oz` to `Os`) |
| `YUKIIHOOK_ENABLE_SIG_GUARD` | `ON` | Enable `SIGSEGV`/`SIGBUS`/`SIGILL` handlers (`OFF` uses passive `process_vm_readv` probes) |
| `YUKIIHOOK_ENABLE_PTHREAD_TSD` | `ON` | Enable `pthread_key_t` secondary fast-slot validation (`OFF` relies solely on hardware TP + `starttime`) |
| `YUKIIHOOK_ENABLE_RAW_ATFORK` | `ON` | Allow libc `pthread_atfork` registration in native fork mode |
| `YUKIIHOOK_SYSTEM_PHDR_ITERATOR` | `""` | Custom `dl_iterate_phdr`-compatible symbol for hosts wrapping `dl_iterate_phdr` |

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

### Multi-ABI Prefix Install & Consumer Integration

Both `arm64-v8a` and `armeabi-v7a` can be installed into the same prefix:

```powershell
& $cmake --install out/build-arm64 --prefix out/install-multi
& $cmake --install out/build-arm32 --prefix out/install-multi
```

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
into a static or shared target, forwarding both `YUKIIHOOK_INCLUDE_DIRS` and
`YUKIIHOOK_EMBED_DEFINITIONS` (`YUKIIHOOK_STATIC=1`, `YUKIIHOOK_BUILDING=1`, and
resolved profile feature macros):

```cmake
include(path/to/YukiIhook/cmake/YukiIhookSources.cmake)
target_sources(your_target PRIVATE ${YUKIIHOOK_SOURCES})
target_include_directories(your_target PRIVATE ${YUKIIHOOK_INCLUDE_DIRS})
target_compile_definitions(your_target PRIVATE ${YUKIIHOOK_EMBED_DEFINITIONS})
```

Include this manifest in the directory that creates the target. It applies
`-fno-exceptions` only to the YukiIhook source files. Host files keep their
own compiler options.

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
