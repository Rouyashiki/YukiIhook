# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Rouyashiki <https://rouyashiki.org>

cmake_minimum_required(VERSION 3.22)
project(YukiIhookTests LANGUAGES C CXX)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)
enable_testing()
find_package(Threads REQUIRED)

set(YUKIIHOOK_ROOT "${CMAKE_CURRENT_LIST_DIR}/..")
add_subdirectory("${YUKIIHOOK_ROOT}" sdk)

set(_yh_is_arm64 "${YUKIIHOOK_TARGET_IS_ARM64}")
set(_yh_has_bti "${YUKIIHOOK_HAS_BRANCH_PROTECTION}")
set(_yh_test_cxx_flags -Wall -Wextra -Wpedantic -Werror -UNDEBUG -funwind-tables
    "$<$<CXX_COMPILER_ID:GNU>:-fno-ipa-ra;-fno-ipa-cp-clone>")

# Shared fixture DSOs.
add_library(yukiihook_test_target SHARED test_target_lib.c)
set_target_properties(yukiihook_test_target PROPERTIES
    C_STANDARD 11
    C_STANDARD_REQUIRED ON
    C_EXTENSIONS OFF
    POSITION_INDEPENDENT_CODE ON)
target_compile_options(yukiihook_test_target PRIVATE -Wall -Wextra -Wpedantic -Werror -funwind-tables)
target_link_options(yukiihook_test_target PRIVATE -Wl,-Bsymbolic -Wl,--strip-all)

add_library(yukiihook_dlopen_target SHARED test_dlopen_lib.c)
set_target_properties(yukiihook_dlopen_target PROPERTIES
    C_STANDARD 11
    C_STANDARD_REQUIRED ON
    C_EXTENSIONS OFF
    POSITION_INDEPENDENT_CODE ON)
target_compile_options(yukiihook_dlopen_target PRIVATE -Wall -Wextra -Wpedantic -Werror -funwind-tables)
target_link_libraries(yukiihook_dlopen_target PRIVATE ${CMAKE_DL_LIBS})
target_link_options(yukiihook_dlopen_target PRIVATE -Wl,-Bsymbolic)
if(_yh_is_arm64 AND ANDROID_SANITIZE MATCHES "memtag")
    target_compile_options(yukiihook_dlopen_target PRIVATE -fsanitize=memtag-globals)
    target_link_options(yukiihook_dlopen_target PRIVATE -fsanitize=memtag-globals)
endif()

# Single static internal library for white-box unit and fuzz targets.
include("${YUKIIHOOK_ROOT}/cmake/YukiIhookSources.cmake")
add_library(yukiihook_internal STATIC EXCLUDE_FROM_ALL ${YUKIIHOOK_SOURCES})
set_target_properties(yukiihook_internal PROPERTIES
    CXX_STANDARD 17
    CXX_STANDARD_REQUIRED ON
    CXX_EXTENSIONS OFF
    POSITION_INDEPENDENT_CODE ON
    CXX_VISIBILITY_PRESET hidden
    VISIBILITY_INLINES_HIDDEN ON)
target_include_directories(yukiihook_internal PUBLIC "${YUKIIHOOK_ROOT}/include" "${YUKIIHOOK_ROOT}/src")
target_compile_definitions(yukiihook_internal
    PUBLIC YUKIIHOOK_STATIC=1 ${YUKIIHOOK_COMPILE_DEFINITIONS}
    PRIVATE YUKIIHOOK_BUILDING=1)
target_compile_options(yukiihook_internal PRIVATE
    -Wall -Wextra -Wpedantic -Werror -fno-exceptions -fno-rtti -fno-threadsafe-statics -funwind-tables
    "$<$<CXX_COMPILER_ID:GNU>:-fno-ipa-ra;-fno-ipa-cp-clone>")
if(_yh_is_arm64 AND _yh_has_bti)
    target_compile_options(yukiihook_internal PUBLIC -mbranch-protection=standard)
endif()
target_link_libraries(yukiihook_internal PUBLIC Threads::Threads ${CMAKE_DL_LIBS})

# Unloadable embedded-host DSO fixtures (no -z nodelete) for self-unmap retirement tests.
set(_yh_embed_base_defs ${YUKIIHOOK_COMPILE_DEFINITIONS})
list(FILTER _yh_embed_base_defs EXCLUDE REGEX
    "^YUKIIHOOK_(ENABLE_(SIG_GUARD|PTHREAD_TSD|RAW_ATFORK|VMA_NAMING|TRAP_FALLBACK)|SYSTEM_PHDR_ITERATOR)=")

function(yukiihook_add_embed_unmap_dso target_name)
    add_library(${target_name} SHARED embed_unmap_host_lib.cpp ${YUKIIHOOK_SOURCES})
    set_target_properties(${target_name} PROPERTIES
        CXX_STANDARD 17
        CXX_STANDARD_REQUIRED ON
        CXX_EXTENSIONS OFF
        POSITION_INDEPENDENT_CODE ON
        CXX_VISIBILITY_PRESET hidden
        VISIBILITY_INLINES_HIDDEN ON)
    target_include_directories(${target_name} PRIVATE
        "${YUKIIHOOK_ROOT}/include" "${YUKIIHOOK_ROOT}/src")
    target_compile_definitions(${target_name} PRIVATE
        YUKIIHOOK_STATIC=1
        YUKIIHOOK_BUILDING=1
        ${_yh_embed_base_defs}
        ${ARGN}
        YUKIIHOOK_SYSTEM_PHDR_ITERATOR=yh_test_host_system_iterate_phdr)
    target_compile_options(${target_name} PRIVATE
        -Wall -Wextra -Wpedantic -Werror -fno-exceptions -fno-rtti -fno-threadsafe-statics
        -funwind-tables
        "$<$<CXX_COMPILER_ID:GNU>:-fno-gnu-unique;-fno-ipa-ra;-fno-ipa-cp-clone>")
    if(_yh_is_arm64 AND _yh_has_bti)
        target_compile_options(${target_name} PRIVATE -mbranch-protection=standard)
    endif()
    target_link_libraries(${target_name} PRIVATE Threads::Threads ${CMAKE_DL_LIBS})
    target_link_options(${target_name} PRIVATE
        -Wl,--exclude-libs,ALL
        -Wl,--wrap=dl_iterate_phdr
        -Wl,--wrap=pthread_key_create
        -Wl,--wrap=pthread_key_delete)
endfunction()

yukiihook_add_embed_unmap_dso(yukiihook_embed_host_default
    YUKIIHOOK_ENABLE_SIG_GUARD=1
    YUKIIHOOK_ENABLE_PTHREAD_TSD=1
    YUKIIHOOK_ENABLE_RAW_ATFORK=1
    YUKIIHOOK_ENABLE_VMA_NAMING=1
    YUKIIHOOK_ENABLE_TRAP_FALLBACK=$<BOOL:${YUKIIHOOK_ENABLE_TRAP_FALLBACK}>)

yukiihook_add_embed_unmap_dso(yukiihook_embed_host_stealth
    YUKIIHOOK_ENABLE_SIG_GUARD=0
    YUKIIHOOK_ENABLE_PTHREAD_TSD=0
    YUKIIHOOK_ENABLE_RAW_ATFORK=0
    YUKIIHOOK_ENABLE_VMA_NAMING=0
    YUKIIHOOK_ENABLE_TRAP_FALLBACK=0)

# 1. Pure C11 ABI & core API lifecycle suite.
add_executable(c_host c_host.c)
set_target_properties(c_host PROPERTIES
    LINKER_LANGUAGE CXX
    C_STANDARD 11
    C_STANDARD_REQUIRED ON
    C_EXTENSIONS OFF)
target_link_libraries(c_host PRIVATE YukiIhook::yukiihook Threads::Threads ${CMAKE_DL_LIBS})
target_compile_options(c_host PRIVATE -Wall -Wextra -Wpedantic -Werror -UNDEBUG
    "$<$<C_COMPILER_ID:GNU>:-fno-ipa-ra>")
add_test(NAME c_host COMMAND c_host)

# 2. Portable offline ARM64 & ARM32/Thumb-2 architecture unit suite.
add_executable(arch_tests arch_tests.cpp)
set_target_properties(arch_tests PROPERTIES
    CXX_STANDARD 17
    CXX_STANDARD_REQUIRED ON
    CXX_EXTENSIONS OFF)
target_link_libraries(arch_tests PRIVATE yukiihook_internal)
target_compile_options(arch_tests PRIVATE ${_yh_test_cxx_flags})
add_test(NAME arch_tests COMMAND arch_tests)

# 3. Differential ARM64 & ARM32/Thumb-2 relocation fuzzer.
option(YUKIIHOOK_ENABLE_LIBFUZZER "Build reloc_fuzz with libFuzzer instrumentation" OFF)
add_executable(reloc_fuzz reloc_fuzz.cpp)
set_target_properties(reloc_fuzz PROPERTIES
    CXX_STANDARD 17
    CXX_STANDARD_REQUIRED ON
    CXX_EXTENSIONS OFF)
target_link_libraries(reloc_fuzz PRIVATE yukiihook_internal)
target_compile_options(reloc_fuzz PRIVATE ${_yh_test_cxx_flags})
if(YUKIIHOOK_ENABLE_LIBFUZZER)
    target_compile_definitions(reloc_fuzz PRIVATE YUKIIHOOK_FUZZ_LIBFUZZER=1)
    target_compile_options(reloc_fuzz PRIVATE -fsanitize=fuzzer)
    target_link_options(reloc_fuzz PRIVATE -fsanitize=fuzzer)
endif()
add_test(NAME reloc_fuzz COMMAND reloc_fuzz --iterations 2000)

# 4. Internal runtime, ELF, signal-guard, quiesce, pool, and fork-safety suite.
add_executable(runtime_tests runtime_tests.cpp)
set_target_properties(runtime_tests PROPERTIES
    CXX_STANDARD 17
    CXX_STANDARD_REQUIRED ON
    CXX_EXTENSIONS OFF)
target_link_libraries(runtime_tests PRIVATE yukiihook_internal yukiihook_test_target)
target_compile_options(runtime_tests PRIVATE ${_yh_test_cxx_flags} -fexceptions)
add_test(NAME runtime_tests COMMAND runtime_tests)

# 5. Live C++17 engine & high-risk concurrency/architecture edge-case suite.
add_executable(engine_tests engine_tests.cpp)
set_target_properties(engine_tests PROPERTIES
    CXX_STANDARD 17
    CXX_STANDARD_REQUIRED ON
    CXX_EXTENSIONS OFF)
target_link_libraries(engine_tests PRIVATE
    YukiIhook::yukiihook yukiihook_test_target Threads::Threads ${CMAKE_DL_LIBS})
target_compile_options(engine_tests PRIVATE ${_yh_test_cxx_flags} -fexceptions)
if(_yh_is_arm64 AND _yh_has_bti)
    target_compile_options(engine_tests PRIVATE -mbranch-protection=standard)
endif()
add_dependencies(engine_tests
    yukiihook_dlopen_target yukiihook_embed_host_default yukiihook_embed_host_stealth)
add_test(NAME engine_tests COMMAND engine_tests)

# Exercise the same fiber scheduling cases with the test-only strict GCS override.
if(_yh_is_arm64)
    add_executable(gcs_fiber_tests engine_tests.cpp)
    set_target_properties(gcs_fiber_tests PROPERTIES CXX_STANDARD 17 CXX_STANDARD_REQUIRED ON
        CXX_EXTENSIONS OFF)
    target_link_libraries(gcs_fiber_tests PRIVATE yukiihook_internal yukiihook_test_target
        Threads::Threads ${CMAKE_DL_LIBS})
    target_compile_definitions(gcs_fiber_tests PRIVATE YUKIIHOOK_TEST_STRICT_GCS_FIBERS=1)
    target_compile_options(gcs_fiber_tests PRIVATE ${_yh_test_cxx_flags} -fexceptions)
    add_test(NAME gcs_fiber_tests COMMAND gcs_fiber_tests)
endif()
