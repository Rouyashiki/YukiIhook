// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Rouyashiki <https://rouyashiki.org>

// DSO startup contract for the optional Intel Android CET runtime overlay.
// Keep this object before user objects, and retain both fini-array entries.
#if defined(__ANDROID__)
#include <android/api-level.h>
#include <android/ndk-version.h>

#define YUKIIHOOK_CRT_STR_HELPER(x) #x
#define YUKIIHOOK_CRT_STR(x) YUKIIHOOK_CRT_STR_HELPER(x)

#if defined(__NDK_MINOR__) && (__NDK_MINOR__ > 0)
#if __NDK_MINOR__ == 1
#define YUKIIHOOK_CRT_NDK_MINOR_SUFFIX "b"
#elif __NDK_MINOR__ == 2
#define YUKIIHOOK_CRT_NDK_MINOR_SUFFIX "c"
#elif __NDK_MINOR__ == 3
#define YUKIIHOOK_CRT_NDK_MINOR_SUFFIX "d"
#elif __NDK_MINOR__ == 4
#define YUKIIHOOK_CRT_NDK_MINOR_SUFFIX "e"
#elif __NDK_MINOR__ == 5
#define YUKIIHOOK_CRT_NDK_MINOR_SUFFIX "f"
#else
#define YUKIIHOOK_CRT_NDK_MINOR_SUFFIX ""
#endif
#else
#define YUKIIHOOK_CRT_NDK_MINOR_SUFFIX ""
#endif

#if defined(__NDK_BETA__) && (__NDK_BETA__ > 0)
#define YUKIIHOOK_CRT_NDK_BETA_SUFFIX "-beta" YUKIIHOOK_CRT_STR(__NDK_BETA__)
#elif defined(__NDK_CANARY__) && (__NDK_CANARY__ != 0)
#define YUKIIHOOK_CRT_NDK_BETA_SUFFIX "-canary"
#else
#define YUKIIHOOK_CRT_NDK_BETA_SUFFIX ""
#endif

#define YUKIIHOOK_CRT_NDK_VERSION_STR \
  "r" YUKIIHOOK_CRT_STR(__NDK_MAJOR__) YUKIIHOOK_CRT_NDK_MINOR_SUFFIX YUKIIHOOK_CRT_NDK_BETA_SUFFIX
#define YUKIIHOOK_CRT_NDK_BUILD_STR YUKIIHOOK_CRT_STR(__NDK_BUILD__)

__asm__(
    ".pushsection .note.android.ident,\"a\",@note\n"
    ".balign 4\n"
    ".long 2f - 1f\n"
    ".long 6f - 3f\n"
    ".long 1\n"
    "1:\n"
    ".asciz \"Android\"\n"
    "2:\n"
    ".balign 4\n"
    "3:\n"
    ".long " YUKIIHOOK_CRT_STR(__ANDROID_API__) "\n"
    "4:\n"
    ".ascii \"" YUKIIHOOK_CRT_NDK_VERSION_STR "\"\n"
    ".space 64 - (. - 4b), 0\n"
    "5:\n"
    ".ascii \"" YUKIIHOOK_CRT_NDK_BUILD_STR "\"\n"
    ".space 64 - (. - 5b), 0\n"
    "6:\n"
    ".popsection\n");

#undef YUKIIHOOK_CRT_NDK_BUILD_STR
#undef YUKIIHOOK_CRT_NDK_VERSION_STR
#undef YUKIIHOOK_CRT_NDK_BETA_SUFFIX
#undef YUKIIHOOK_CRT_NDK_MINOR_SUFFIX
#undef YUKIIHOOK_CRT_STR
#undef YUKIIHOOK_CRT_STR_HELPER
#endif

extern "C" {
// These names are fixed by the compiler and libc DSO interfaces.
// NOLINTBEGIN(bugprone-reserved-identifier, bugprone-multi-level-implicit-pointer-conversion)
extern __attribute__((visibility("hidden"))) void* const __dso_handle =
    const_cast<void*>(static_cast<const void*>(&__dso_handle));
int __cxa_atexit(void (*)(void*), void*, void*);
void __cxa_finalize(void*);
int __register_atfork(void (*)(), void (*)(), void (*)(), void*);
__attribute__((weak, visibility("hidden"))) void __emutls_unregister_key() {}
// NOLINTEND(bugprone-reserved-identifier, bugprone-multi-level-implicit-pointer-conversion)

__attribute__((visibility("hidden"))) void yukiihook_crt_atexit(void* callback) {
  if (callback != nullptr) reinterpret_cast<void (*)()>(callback)();
}
__attribute__((visibility("hidden"))) int atexit(void (*callback)()) {
  return __cxa_atexit(yukiihook_crt_atexit, reinterpret_cast<void*>(callback), __dso_handle);
}
__attribute__((visibility("hidden"))) int pthread_atfork(void (*prepare)(), void (*parent)(),
                                                         void (*child)()) {
  return __register_atfork(prepare, parent, child, __dso_handle);
}
}

namespace {
void finalize_dso() { __cxa_finalize(__dso_handle); }
void finalize_tls() { __emutls_unregister_key(); }
// Reverse fini-array execution finalizes C++ objects before releasing the
// emulated-TLS key. Priority zero follows even explicitly prioritized user fini.
__attribute__((section(".fini_array"), used)) void (*const fini)() = finalize_dso;
__attribute__((section(".fini_array.0"), used)) void (*const late)() = finalize_tls;
}  // namespace
