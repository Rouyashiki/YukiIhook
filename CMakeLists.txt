# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Rouyashiki <https://rouyashiki.org>

cmake_minimum_required(VERSION 3.22)

# Capture the requested API before project() loads the NDK toolchain.
set(_yukiihook_requested_api "${ANDROID_PLATFORM}")
if(_yukiihook_requested_api STREQUAL "")
    foreach(_yukiihook_var IN ITEMS ANDROID_NATIVE_API_LEVEL CMAKE_ANDROID_API CMAKE_SYSTEM_VERSION)
        set(_yukiihook_requested_api "${${_yukiihook_var}}")
        if(NOT _yukiihook_requested_api STREQUAL "")
            break()
        endif()
    endforeach()
endif()

project(YukiIhook VERSION 0.1.0 LANGUAGES C CXX)

if(NOT CMAKE_SYSTEM_NAME MATCHES "^(Linux|Android)$")
    message(FATAL_ERROR "YukiIhook targets Linux and Android only")
endif()

include(CheckCXXSourceCompiles)
include(CheckCXXCompilerFlag)

if(NOT DEFINED YUKIIHOOK_TARGET_IS_ARM64)
    set(_yh_saved_try_compile_type "${CMAKE_TRY_COMPILE_TARGET_TYPE}")
    set(CMAKE_TRY_COMPILE_TARGET_TYPE STATIC_LIBRARY)
    check_cxx_source_compiles("
#if !defined(__aarch64__)
#error not arm64
#endif
int yukiihook_arm64_probe(void) { return 0; }
" YUKIIHOOK_TARGET_IS_ARM64)
    set(CMAKE_TRY_COMPILE_TARGET_TYPE "${_yh_saved_try_compile_type}")
    unset(_yh_saved_try_compile_type)
endif()
if(YUKIIHOOK_TARGET_IS_ARM64 AND NOT DEFINED YUKIIHOOK_HAS_BRANCH_PROTECTION)
    set(_yh_saved_try_compile_type "${CMAKE_TRY_COMPILE_TARGET_TYPE}")
    set(CMAKE_TRY_COMPILE_TARGET_TYPE STATIC_LIBRARY)
    check_cxx_compiler_flag("-mbranch-protection=standard" YUKIIHOOK_HAS_BRANCH_PROTECTION)
    set(CMAKE_TRY_COMPILE_TARGET_TYPE "${_yh_saved_try_compile_type}")
    unset(_yh_saved_try_compile_type)
endif()

set(CMAKE_EXPORT_COMPILE_COMMANDS ON)
option(YUKIIHOOK_WERROR "Treat compiler warnings as errors" ${PROJECT_IS_TOP_LEVEL})
set(YUKIIHOOK_COMPILE_OPTIONS -Wall -Wextra -Wpedantic)
if(YUKIIHOOK_WERROR)
    list(APPEND YUKIIHOOK_COMPILE_OPTIONS -Werror)
endif()
set(YUKIIHOOK_RELEASE_OPTIMIZATION "Oz" CACHE STRING "Release optimization: Oz, O2 or O3")
set_property(CACHE YUKIIHOOK_RELEASE_OPTIMIZATION PROPERTY STRINGS Oz O2 O3)
if(NOT YUKIIHOOK_RELEASE_OPTIMIZATION MATCHES "^(Oz|O2|O3)$")
    message(FATAL_ERROR "YUKIIHOOK_RELEASE_OPTIMIZATION must be Oz, O2 or O3")
endif()
option(YUKIIHOOK_LTO "Enable Full LTO for YukiIhook Release builds" OFF)

if(ANDROID)
    set(_yukiihook_abis arm64-v8a armeabi-v7a)
    set(_yukiihook_abi "${ANDROID_ABI}")
    if(_yukiihook_abi STREQUAL "" AND DEFINED CMAKE_ANDROID_ARCH_ABI)
        set(_yukiihook_abi "${CMAKE_ANDROID_ARCH_ABI}")
    endif()
    if(NOT _yukiihook_abi IN_LIST _yukiihook_abis)
        message(FATAL_ERROR "Unsupported Android ABI for YukiIhook: ${_yukiihook_abi}")
    endif()
    if(DEFINED ANDROID_PLATFORM_LEVEL AND NOT "${ANDROID_PLATFORM_LEVEL}" STREQUAL "")
        set(_yukiihook_api "${ANDROID_PLATFORM_LEVEL}")
    elseif(DEFINED CMAKE_ANDROID_API AND NOT "${CMAKE_ANDROID_API}" STREQUAL "")
        set(_yukiihook_api "${CMAKE_ANDROID_API}")
    else()
        set(_yukiihook_api "${CMAKE_SYSTEM_VERSION}")
    endif()
    set(_yukiihook_min_api 23)
    if(NOT _yukiihook_api MATCHES "^[0-9]+$" OR _yukiihook_api LESS _yukiihook_min_api)
        message(FATAL_ERROR
            "YukiIhook (${_yukiihook_abi}) requires Android API ${_yukiihook_min_api} or newer")
    endif()
    if(DEFINED ANDROID_NDK_REVISION AND
       (_yukiihook_api STREQUAL "${NDK_ABI_${_yukiihook_abi}_MIN_OS_VERSION}" OR
        _yukiihook_api STREQUAL "${NDK_MIN_PLATFORM_LEVEL}") AND
       NOT _yukiihook_requested_api STREQUAL "" AND NOT _yukiihook_requested_api STREQUAL "latest")
        string(REGEX REPLACE "^android-" "" _yukiihook_requested_api "${_yukiihook_requested_api}")
        if(DEFINED NDK_PLATFORM_ALIAS_${_yukiihook_requested_api})
            string(REGEX REPLACE "^android-" "" _yukiihook_requested_api
                "${NDK_PLATFORM_ALIAS_${_yukiihook_requested_api}}")
        endif()
        if(NOT _yukiihook_requested_api MATCHES "^[0-9]+$" OR _yukiihook_requested_api LESS _yukiihook_min_api)
            message(FATAL_ERROR
                "YukiIhook (${_yukiihook_abi}) requires Android API ${_yukiihook_min_api} or newer, requested ${_yukiihook_requested_api}")
        endif()
    endif()
    if("hwaddress" IN_LIST ANDROID_SANITIZE AND
       (NOT _yukiihook_abi STREQUAL "arm64-v8a" OR _yukiihook_api LESS 34))
        message(FATAL_ERROR "HWASan requires arm64-v8a and Android API 34 or newer")
    endif()
endif()

set(YUKIIHOOK_LIBRARY_TYPE SHARED CACHE STRING "YukiIhook library type: STATIC or SHARED")
set_property(CACHE YUKIIHOOK_LIBRARY_TYPE PROPERTY STRINGS STATIC SHARED)
if(NOT YUKIIHOOK_LIBRARY_TYPE MATCHES "^(STATIC|SHARED)$")
    message(FATAL_ERROR "YUKIIHOOK_LIBRARY_TYPE must be STATIC or SHARED")
endif()

set(YUKIIHOOK_PROFILE "FULL" CACHE STRING "YukiIhook feature profile: FULL, CORE or LITE")
set_property(CACHE YUKIIHOOK_PROFILE PROPERTY STRINGS FULL CORE LITE)
if(NOT YUKIIHOOK_PROFILE MATCHES "^(FULL|CORE|LITE)$")
    message(FATAL_ERROR "YUKIIHOOK_PROFILE must be FULL, CORE or LITE")
endif()

function(_yukiihook_profile_defaults _profile _prefix)
    if(_profile STREQUAL "FULL")
        set(${_prefix}_symbol_hook ON PARENT_SCOPE)
        set(${_prefix}_symbol_resolver ON PARENT_SCOPE)
        set(${_prefix}_debugdata_xz ON PARENT_SCOPE)
        set(${_prefix}_backtracer ON PARENT_SCOPE)
        set(${_prefix}_pattern_scan ON PARENT_SCOPE)
        set(${_prefix}_listener ON PARENT_SCOPE)
        set(${_prefix}_instrument ON PARENT_SCOPE)
        set(${_prefix}_slot_interceptor ON PARENT_SCOPE)
        set(${_prefix}_trap_fallback ON PARENT_SCOPE)
        set(${_prefix}_sve_preserve ON PARENT_SCOPE)
        set(${_prefix}_recorder ON PARENT_SCOPE)
        set(${_prefix}_dwarf_shadow_unwind ON PARENT_SCOPE)
    elseif(_profile STREQUAL "CORE")
        set(${_prefix}_symbol_hook ON PARENT_SCOPE)
        set(${_prefix}_symbol_resolver ON PARENT_SCOPE)
        set(${_prefix}_debugdata_xz OFF PARENT_SCOPE)
        set(${_prefix}_backtracer OFF PARENT_SCOPE)
        set(${_prefix}_pattern_scan OFF PARENT_SCOPE)
        set(${_prefix}_listener ON PARENT_SCOPE)
        set(${_prefix}_instrument OFF PARENT_SCOPE)
        set(${_prefix}_slot_interceptor OFF PARENT_SCOPE)
        set(${_prefix}_trap_fallback ON PARENT_SCOPE)
        set(${_prefix}_sve_preserve ON PARENT_SCOPE)
        set(${_prefix}_recorder OFF PARENT_SCOPE)
        set(${_prefix}_dwarf_shadow_unwind ON PARENT_SCOPE)
    else()
        set(${_prefix}_symbol_hook OFF PARENT_SCOPE)
        set(${_prefix}_symbol_resolver OFF PARENT_SCOPE)
        set(${_prefix}_debugdata_xz OFF PARENT_SCOPE)
        set(${_prefix}_backtracer OFF PARENT_SCOPE)
        set(${_prefix}_pattern_scan OFF PARENT_SCOPE)
        set(${_prefix}_listener OFF PARENT_SCOPE)
        set(${_prefix}_instrument OFF PARENT_SCOPE)
        set(${_prefix}_slot_interceptor OFF PARENT_SCOPE)
        set(${_prefix}_trap_fallback OFF PARENT_SCOPE)
        set(${_prefix}_sve_preserve OFF PARENT_SCOPE)
        set(${_prefix}_recorder OFF PARENT_SCOPE)
        set(${_prefix}_dwarf_shadow_unwind OFF PARENT_SCOPE)
    endif()
endfunction()

_yukiihook_profile_defaults("${YUKIIHOOK_PROFILE}" _yh_def)

set(_yh_feature_specs
    "YUKIIHOOK_ENABLE_SYMBOL_HOOK:symbol_hook:Enable deferred linker monitoring and symbol hooks"
    "YUKIIHOOK_ENABLE_SYMBOL_RESOLVER:symbol_resolver:Enable read-only ELF symbol resolution, enumeration, and address introspection"
    "YUKIIHOOK_ENABLE_DEBUGDATA_XZ:debugdata_xz:Enable .gnu_debugdata XZ/LZMA2 decompression"
    "YUKIIHOOK_ENABLE_BACKTRACER:backtracer:Enable shadow-stack and trampoline-aware backtracer"
    "YUKIIHOOK_ENABLE_PATTERN_SCAN:pattern_scan:Enable SIMD binary pattern scanner and instruction target decoder"
    "YUKIIHOOK_ENABLE_LISTENER:listener:Enable Frida-style InvocationListener attach/detach"
    "YUKIIHOOK_ENABLE_INSTRUMENT:instrument:Enable instruction-level instrumentation callbacks"
    "YUKIIHOOK_ENABLE_SLOT_INTERCEPTOR:slot_interceptor:Enable targetless SlotInterceptor stubs"
    "YUKIIHOOK_ENABLE_TRAP_FALLBACK:trap_fallback:Enable UDF SIGILL trap fallback"
    "YUKIIHOOK_ENABLE_SVE_PRESERVE:sve_preserve:Enable ARMv9 SVE/SME vector register preservation"
    "YUKIIHOOK_ENABLE_RECORDER:recorder:Enable lock-free flight recorder ring buffer"
    "YUKIIHOOK_ENABLE_DWARF_SHADOW_UNWIND:dwarf_shadow_unwind:Enable DWARF/EHABI interpreter during shadow-stack unwind pruning")

foreach(_yh_pair IN LISTS _yh_feature_specs)
    string(REPLACE ":" ";" _yh_parts "${_yh_pair}")
    list(GET _yh_parts 0 _yh_opt)
    list(GET _yh_parts 1 _yh_key)
    list(GET _yh_parts 2 _yh_doc)
    if(NOT DEFINED CACHE{${_yh_opt}})
        # Removing just this option with -U also restores profile tracking.
        set(_YUKIIHOOK_USER_SET_${_yh_opt} OFF CACHE INTERNAL "User explicitly configured ${_yh_opt}")
    elseif(NOT DEFINED _YUKIIHOOK_LAST_PROFILE)
        set(_YUKIIHOOK_USER_SET_${_yh_opt} ON CACHE INTERNAL "User explicitly configured ${_yh_opt}")
    else()
        get_property(_yh_opt_type CACHE ${_yh_opt} PROPERTY TYPE)
        # A typed -D can repeat the old default while switching profiles.
        # Only the command-line marker counts. Option descriptions can change on upgrade.
        get_property(_yh_opt_help CACHE ${_yh_opt} PROPERTY HELPSTRING)
        if(${_yh_opt})
            set(_yh_cur_norm ON)
        else()
            set(_yh_cur_norm OFF)
        endif()
        if("${_yh_opt_type}" STREQUAL "UNINITIALIZED" OR
           "${_yh_opt_help}" STREQUAL "No help, variable specified on the command line." OR
           (DEFINED _YUKIIHOOK_LAST_VAL_${_yh_opt} AND NOT "${_yh_cur_norm}" STREQUAL "${_YUKIIHOOK_LAST_VAL_${_yh_opt}}"))
            set(_YUKIIHOOK_USER_SET_${_yh_opt} ON CACHE INTERNAL "User explicitly configured ${_yh_opt}")
        endif()
    endif()
    if(DEFINED _YUKIIHOOK_LAST_PROFILE AND NOT "${_YUKIIHOOK_LAST_PROFILE}" STREQUAL "${YUKIIHOOK_PROFILE}")
        if(DEFINED CACHE{${_yh_opt}} AND NOT _YUKIIHOOK_USER_SET_${_yh_opt})
            set(${_yh_opt} "${_yh_def_${_yh_key}}" CACHE BOOL "${_yh_doc}" FORCE)
        endif()
    endif()
endforeach()
set(_YUKIIHOOK_LAST_PROFILE "${YUKIIHOOK_PROFILE}" CACHE INTERNAL "Last configured YukiIhook profile")

option(YUKIIHOOK_ENABLE_SYMBOL_HOOK "Enable deferred linker monitoring and symbol hooks" ${_yh_def_symbol_hook})
option(YUKIIHOOK_ENABLE_SYMBOL_RESOLVER "Enable read-only ELF symbol resolution, enumeration, and address introspection" ${_yh_def_symbol_resolver})
option(YUKIIHOOK_ENABLE_DEBUGDATA_XZ "Enable .gnu_debugdata XZ/LZMA2 decompression" ${_yh_def_debugdata_xz})
option(YUKIIHOOK_ENABLE_BACKTRACER "Enable shadow-stack and trampoline-aware backtracer" ${_yh_def_backtracer})
option(YUKIIHOOK_ENABLE_PATTERN_SCAN "Enable SIMD binary pattern scanner and instruction target decoder" ${_yh_def_pattern_scan})
option(YUKIIHOOK_ENABLE_LISTENER "Enable Frida-style InvocationListener attach/detach" ${_yh_def_listener})
option(YUKIIHOOK_ENABLE_INSTRUMENT "Enable instruction-level instrumentation callbacks" ${_yh_def_instrument})
option(YUKIIHOOK_ENABLE_SLOT_INTERCEPTOR "Enable targetless SlotInterceptor stubs" ${_yh_def_slot_interceptor})
option(YUKIIHOOK_ENABLE_TRAP_FALLBACK "Enable UDF SIGILL trap fallback" ${_yh_def_trap_fallback})
option(YUKIIHOOK_ENABLE_SVE_PRESERVE "Enable ARMv9 SVE/SME vector register preservation" ${_yh_def_sve_preserve})
option(YUKIIHOOK_ENABLE_RECORDER "Enable lock-free flight recorder ring buffer" ${_yh_def_recorder})
option(YUKIIHOOK_ENABLE_DWARF_SHADOW_UNWIND "Enable DWARF/EHABI interpreter during shadow-stack unwind pruning" ${_yh_def_dwarf_shadow_unwind})
option(YUKIIHOOK_ENABLE_SIG_GUARD "Enable SIGSEGV/SIGBUS/SIGILL fault guard handlers" ON)
option(YUKIIHOOK_ENABLE_PTHREAD_TSD "Enable pthread_key_t secondary fast-slot validation" ON)
option(YUKIIHOOK_ENABLE_RAW_ATFORK "Allow libc pthread_atfork registration in native fork mode" ON)
option(YUKIIHOOK_ENABLE_VMA_NAMING "Enable default anonymous VMA naming for pools and arenas" ON)
set(YUKIIHOOK_SYSTEM_PHDR_ITERATOR "" CACHE STRING
    "Optional custom dl_iterate_phdr-compatible symbol for system ELF enumeration")

foreach(_yh_pair IN LISTS _yh_feature_specs)
    string(REPLACE ":" ";" _yh_parts "${_yh_pair}")
    list(GET _yh_parts 0 _yh_opt)
    if(${_yh_opt})
        set(_YUKIIHOOK_LAST_VAL_${_yh_opt} ON CACHE INTERNAL "Last effective value of ${_yh_opt}")
    else()
        set(_YUKIIHOOK_LAST_VAL_${_yh_opt} OFF CACHE INTERNAL "Last effective value of ${_yh_opt}")
    endif()
endforeach()

# Apply parent overrides only after recording the user's options and profile defaults.
# Keep them local to this directory so a later configure can inherit those values again.
if(NOT PROJECT_IS_TOP_LEVEL)
    set(_yh_parent_features SYMBOL_RESOLVER DEBUGDATA_XZ)
    set_property(DIRECTORY PROPERTY YUKIIHOOK_PARENT_OVERRIDES ${_yh_parent_features})
    foreach(_yh_feature IN LISTS _yh_parent_features)
        if(DEFINED _YUKIIHOOK_PARENT_ENABLE_${_yh_feature})
            set(YUKIIHOOK_ENABLE_${_yh_feature} "${_YUKIIHOOK_PARENT_ENABLE_${_yh_feature}}")
        endif()
    endforeach()
endif()

include(cmake/YukiIhookSources.cmake)
add_subdirectory(src)
