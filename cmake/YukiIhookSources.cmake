# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Rouyashiki <https://rouyashiki.org>

# This manifest is also usable by source-embedding hosts.
function(_yukiihook_directory_probe_options result)
    if(CMAKE_SCRIPT_MODE_FILE)
        set(${result} "" PARENT_SCOPE)
        return()
    endif()
    get_directory_property(_options COMPILE_OPTIONS)
    set(_selected "")
    # Keep intact generator-expression groups while forwarding only CET and target/ABI
    # switches so unrelated host flags never leak into try_compile probes.
    set(_match_re "(^|[; :,\"'])(-fcf-protection(=[^;>, \"']*)?|-m32|-m64|-mx32|-miamcu|-march=[^;>, \"']*|--target=[^;>, \"']*|-target|--sysroot=[^;>, \"']*|--sysroot|--gcc-toolchain=[^;>, \"']*)($|[;>, \"'])")
    set(_pair_re "^(-target|--sysroot|-B)$")
    if(_options MATCHES "-fcf-protection|-m32|-m64|-mx32|-miamcu|-march=|--target=|-target|--sysroot|--gcc-toolchain=")
        set(_depth 0)
        set(_group "")
        set(_take_next FALSE)
        foreach(_part IN LISTS _options)
            list(APPEND _group "${_part}")
            string(REGEX MATCHALL "\\$<|>" _tokens "${_part}")
            foreach(_token IN LISTS _tokens)
                if(_token STREQUAL "$<")
                    math(EXPR _depth "${_depth} + 1")
                elseif(_depth GREATER 0)
                    math(EXPR _depth "${_depth} - 1")
                endif()
            endforeach()
            if(_depth EQUAL 0)
                if(_take_next OR _group MATCHES "${_match_re}")
                    list(APPEND _selected "${_group}")
                    if(_group MATCHES "${_pair_re}")
                        set(_take_next TRUE)
                    else()
                        set(_take_next FALSE)
                    endif()
                else()
                    set(_take_next FALSE)
                endif()
                set(_group "")
            endif()
        endforeach()
    endif()
    set(${result} "${_selected}" PARENT_SCOPE)
endfunction()

function(_yukiihook_detect_x86_protection lang config result)
    include(CheckSourceCompiles)
    include(CMakePushCheckState)
    cmake_reset_check_state()
    set(CMAKE_TRY_COMPILE_TARGET_TYPE STATIC_LIBRARY)
    set(CMAKE_TRY_COMPILE_CONFIGURATION "${config}")
    list(APPEND CMAKE_TRY_COMPILE_PLATFORM_VARIABLES CMAKE_CONFIGURATION_TYPES)
    set(${result} "" PARENT_SCOPE)

    string(TOUPPER "${config}" _upper)
    set(_base "CMAKE_${lang}_FLAGS")
    if(config STREQUAL "")
        set(_last_flags "${_base}")
    else()
        set(_last_flags "${_base}_${_upper}")
    endif()
    # check_source_compiles caches by result name, including across reconfiguration.
    set(_inputs "${CMAKE_${lang}_COMPILER}" "${CMAKE_${lang}_COMPILER_VERSION}"
        "${CMAKE_${lang}_COMPILER_ARG1}" "${CMAKE_${lang}_COMPILER_TARGET}" "${CMAKE_SYSROOT}"
        "${CMAKE_SYSTEM_PROCESSOR}" "${ANDROID_ABI}" "${CMAKE_CONFIGURATION_TYPES}"
        "${config}" "${${_base}}" "${${_last_flags}}" "${_directory_cet}")
    string(SHA256 _key "${_inputs}")
    string(SUBSTRING "${_key}" 0 16 _key)
    set(_probe "YUKIIHOOK_${lang}_${_key}")
    if(_directory_cet)
        # Let CMake evaluate language and configuration expressions for each probe.
        set(_target "_yukiihook_cet_${lang}_${_key}")
        if(NOT TARGET ${_target})
            add_library(${_target} INTERFACE IMPORTED)
        endif()
        set_property(TARGET ${_target} PROPERTY INTERFACE_COMPILE_OPTIONS "${_directory_cet}")
        set(CMAKE_REQUIRED_LIBRARIES ${_target})
    endif()
    check_source_compiles(${lang} "
        #if !defined(__i386__) && !defined(__x86_64__)
        #error not an x86 target
        #endif
        int yh_probe(void);" ${_probe}_X86)
    if(NOT ${_probe}_X86)
        return()
    endif()
    check_source_compiles(${lang} "
        #ifndef __x86_64__
        #error not an x86_64 target
        #endif
        int yh_probe(void);" ${_probe}_X64)
    if(NOT ${_probe}_X64)
        # IA-32 includes non-paired ret dispatchers; never allow SHSTK even if
        # a multilib toolchain predefines it.
        set(_modes branch)
    else()
        check_source_compiles(${lang} "
            #if !defined(__CET__) || !(__CET__ & 2)
            #error no return protection
            #endif
            int yh_probe(void);" ${_probe}_RET)
        if(${_probe}_RET)
            set(_modes full)
        else()
            set(_modes full branch)
        endif()
    endif()

    set(_original "${${_last_flags}}")
    foreach(_mode IN LISTS _modes)
        if(NOT ${_probe}_X64)
            # GCC 14+ treats -fcf-protection=branch as additive over an earlier
            # -fcf-protection=return unless reset with -fcf-protection=none first.
            set(_probe_flags_str "-fcf-protection=none -fcf-protection=${_mode}")
            set(_probe_option "SHELL:-fcf-protection=none -fcf-protection=${_mode}")
            set(_cet_check "(__CET__ & 3) != 1")
            set(_probe_suffix "ia32_${_mode}")
        else()
            set(_mask 1)
            if(_mode STREQUAL "full")
                set(_mask 3)
            endif()
            set(_probe_flags_str "-fcf-protection=${_mode}")
            set(_probe_option "-fcf-protection=${_mode}")
            set(_cet_check "(__CET__ & ${_mask}) != ${_mask}")
            set(_probe_suffix "${_mode}")
        endif()
        # Target compile options follow both the language and configuration flags.
        if(_directory_cet)
            set_property(TARGET ${_target} PROPERTY INTERFACE_COMPILE_OPTIONS
                "${_directory_cet}" "${_probe_option}")
        else()
            set(${_last_flags} "${_original} ${_probe_flags_str}")
        endif()
        check_source_compiles(${lang} "
            #if !defined(__CET__) || ${_cet_check}
            #error missing CET protection
            #endif
            int yh_probe(void);" ${_probe}_${_probe_suffix})
        if(${_probe}_${_probe_suffix})
            set(${result} "${_probe_option}" PARENT_SCOPE)
            return()
        endif()
    endforeach()
endfunction()

function(_yukiihook_x86_compile_options)
    if(CMAKE_SCRIPT_MODE_FILE)
        set(YUKIIHOOK_FCF_PROTECTION_FLAG "" PARENT_SCOPE)
        return()
    endif()
    get_property(_type CACHE YUKIIHOOK_FCF_PROTECTION_FLAG PROPERTY TYPE)
    if(DEFINED YUKIIHOOK_FCF_PROTECTION_FLAG AND NOT _type STREQUAL "INTERNAL")
        return()
    endif()
    set(_flags "")
    _yukiihook_directory_probe_options(_directory_cet)
    get_property(_multi_config GLOBAL PROPERTY GENERATOR_IS_MULTI_CONFIG)
    foreach(_lang IN ITEMS C CXX)
        if(NOT CMAKE_${_lang}_COMPILER_LOADED)
            continue()
        endif()
        if(_multi_config)
            foreach(_config IN LISTS CMAKE_CONFIGURATION_TYPES)
                _yukiihook_detect_x86_protection(${_lang} "${_config}" _flag)
                if(_flag)
                    list(APPEND _flags "$<$<AND:$<COMPILE_LANGUAGE:${_lang}>,$<CONFIG:${_config}>>:${_flag}>")
                endif()
            endforeach()
        else()
            _yukiihook_detect_x86_protection(${_lang} "${CMAKE_BUILD_TYPE}" _flag)
            if(_flag)
                list(APPEND _flags "$<$<COMPILE_LANGUAGE:${_lang}>:${_flag}>")
            endif()
        endif()
    endforeach()
    set(YUKIIHOOK_FCF_PROTECTION_FLAG "${_flags}" CACHE INTERNAL "x86 control-flow protection compile options")
    set(YUKIIHOOK_FCF_PROTECTION_FLAG "${_flags}" PARENT_SCOPE)
endfunction()
_yukiihook_x86_compile_options()

function(_yukiihook_check_target_abi config family probe)
    set(CMAKE_TRY_COMPILE_CONFIGURATION "${config}")
    list(APPEND CMAKE_TRY_COMPILE_PLATFORM_VARIABLES CMAKE_CONFIGURATION_TYPES)
    unset(YUKIIHOOK_CXX_MATCHES_TARGET_ABI CACHE)
    check_cxx_source_compiles("${probe}" YUKIIHOOK_CXX_MATCHES_TARGET_ABI)
    if(family STREQUAL "Intel" AND (NOT YUKIIHOOK_CXX_MATCHES_TARGET_ABI OR
       (NOT _has_dir_abi_override AND CMAKE_CXX_COMPILER_ABI STREQUAL "ELF X32")))
        message(FATAL_ERROR
            "YukiIhook requires i386 (-m32) or x86_64 (-m64) on Intel Linux. "
            "The C++ target must match the ABI configured for this build directory.")
    elseif(NOT YUKIIHOOK_CXX_MATCHES_TARGET_ABI)
        message(FATAL_ERROR "YukiIhook requires the same ${family} ABI in all configurations")
    endif()

    if(CMAKE_C_COMPILER_LOADED)
        include(CheckCSourceCompiles)
        unset(YUKIIHOOK_C_MATCHES_TARGET_ABI CACHE)
        check_c_source_compiles("${probe}" YUKIIHOOK_C_MATCHES_TARGET_ABI)
        if(NOT YUKIIHOOK_C_MATCHES_TARGET_ABI)
            message(FATAL_ERROR "YukiIhook requires the same ${family} ABI for C and C++")
        endif()
    endif()
endfunction()

# CMake retains the original pointer width when compiler flags change. Check
# both compilers for every configuration, including equal-width CPU changes.
function(_yukiihook_check_target_configs family cpu width)
    set(_abi_probe "
#if !defined(${cpu}) || defined(__iamcu__)
#error unexpected target CPU or ABI
#endif
typedef char yh_pointer_width[sizeof(void *) == ${width} ? 1 : -1];")
    if(_multi_config)
        foreach(_config IN LISTS CMAKE_CONFIGURATION_TYPES)
            _yukiihook_check_target_abi("${_config}" "${family}" "${_abi_probe}")
        endforeach()
    else()
        _yukiihook_check_target_abi("${CMAKE_BUILD_TYPE}" "${family}" "${_abi_probe}")
    endif()
endfunction()

function(_yukiihook_detect_intel_target)
    include(CheckCXXSourceCompiles)
    include(CMakePushCheckState)
    cmake_reset_check_state()
    set(CMAKE_TRY_COMPILE_TARGET_TYPE STATIC_LIBRARY)
    get_property(_multi_config GLOBAL PROPERTY GENERATOR_IS_MULTI_CONFIG)
    if(_multi_config)
        list(GET CMAKE_CONFIGURATION_TYPES 0 _first_cfg)
    else()
        set(_first_cfg "${CMAKE_BUILD_TYPE}")
    endif()
    set(CMAKE_TRY_COMPILE_CONFIGURATION "${_first_cfg}")
    list(APPEND CMAKE_TRY_COMPILE_PLATFORM_VARIABLES CMAKE_CONFIGURATION_TYPES)

    _yukiihook_directory_probe_options(_directory_opts)
    set(_has_dir_abi_override FALSE)
    if(_directory_opts MATCHES "(^|[; :,\"'])(-m32|-m64|-mx32|-miamcu|--target=[^;>, \"']*|-target)($|[;>, \"'])")
        set(_has_dir_abi_override TRUE)
    endif()
    if(_directory_opts)
        string(SHA256 _dir_key "${_directory_opts}")
        string(SUBSTRING "${_dir_key}" 0 16 _dir_key)
        set(_abi_target "_yukiihook_intel_abi_${_dir_key}")
        if(NOT TARGET ${_abi_target})
            add_library(${_abi_target} INTERFACE IMPORTED)
        endif()
        set_property(TARGET ${_abi_target} PROPERTY INTERFACE_COMPILE_OPTIONS "${_directory_opts}")
        set(CMAKE_REQUIRED_LIBRARIES ${_abi_target})
    endif()

    unset(YUKIIHOOK_TARGET_IS_INTEL CACHE)
    check_cxx_source_compiles("
#if !defined(__i386__) && !defined(__x86_64__)
#error not an Intel target
#endif
int yh_processor_probe(void);" YUKIIHOOK_TARGET_IS_INTEL)
    if(NOT YUKIIHOOK_TARGET_IS_INTEL)
        return()
    endif()

    get_filename_component(_yh_repo_root "${CMAKE_CURRENT_LIST_DIR}/.." REALPATH)
    get_filename_component(_yh_top_src "${CMAKE_SOURCE_DIR}" REALPATH)
    set(_yh_top_level_package FALSE)
    if(_yh_top_src STREQUAL "${_yh_repo_root}")
        set(_yh_top_level_package TRUE)
    endif()

    if(DEFINED CACHE{_YUKIIHOOK_CONFIGURED_INTEL_WIDTH})
        set(_width "${_YUKIIHOOK_CONFIGURED_INTEL_WIDTH}")
    elseif(NOT _has_dir_abi_override OR _yh_top_level_package)
        # CMAKE_SIZEOF_VOID_P belongs to the last language enabled by the host.
        set(_width "${CMAKE_CXX_SIZEOF_DATA_PTR}")
        if(NOT _width)
            set(_width "${CMAKE_SIZEOF_VOID_P}")
        endif()
    else()
        string(SHA256 _width_key "${CMAKE_CXX_COMPILER};${CMAKE_CXX_FLAGS};${_first_cfg};${_directory_opts}")
        string(SUBSTRING "${_width_key}" 0 16 _width_key)
        unset(YUKIIHOOK_PROBE_I386_${_width_key} CACHE)
        check_cxx_source_compiles("
#if !defined(__i386__) || defined(__x86_64__)
#error not i386
#endif
typedef char yh_pointer_width[sizeof(void *) == 4 ? 1 : -1];" YUKIIHOOK_PROBE_I386_${_width_key})
        if(YUKIIHOOK_PROBE_I386_${_width_key})
            set(_width 4)
        else()
            unset(YUKIIHOOK_PROBE_X64_${_width_key} CACHE)
            check_cxx_source_compiles("
#if !defined(__x86_64__)
#error not x86_64
#endif
typedef char yh_pointer_width[sizeof(void *) == 8 ? 1 : -1];" YUKIIHOOK_PROBE_X64_${_width_key})
            if(YUKIIHOOK_PROBE_X64_${_width_key})
                set(_width 8)
            else()
                message(FATAL_ERROR
                    "YukiIhook requires i386 (-m32) or x86_64 (-m64) on Intel Linux. "
                    "The C++ target must match a supported Intel ABI.")
            endif()
        endif()
    endif()
    if(_width EQUAL 4)
        set(_cpu __i386__)
    elseif(_width EQUAL 8)
        set(_cpu __x86_64__)
    else()
        return()
    endif()

    _yukiihook_check_target_configs(Intel "${_cpu}" "${_width}")
    set(_YUKIIHOOK_CONFIGURED_INTEL_WIDTH "${_width}" CACHE INTERNAL
        "Configured Intel pointer width for YukiIhook")
endfunction()
if(CMAKE_SYSTEM_NAME MATCHES "^(Linux|Android)$" AND CMAKE_CXX_COMPILER_LOADED)
    _yukiihook_detect_intel_target()
endif()

function(_yukiihook_detect_arm_target)
    if(NOT CMAKE_CXX_COMPILER_LOADED)
        return()
    endif()
    include(CheckCXXSourceCompiles)
    include(CheckCXXCompilerFlag)
    include(CMakePushCheckState)
    cmake_reset_check_state()
    set(CMAKE_TRY_COMPILE_TARGET_TYPE STATIC_LIBRARY)
    get_property(_multi_config GLOBAL PROPERTY GENERATOR_IS_MULTI_CONFIG)
    if(_multi_config)
        list(GET CMAKE_CONFIGURATION_TYPES 0 _first_cfg)
    else()
        set(_first_cfg "${CMAKE_BUILD_TYPE}")
    endif()
    set(CMAKE_TRY_COMPILE_CONFIGURATION "${_first_cfg}")
    list(APPEND CMAKE_TRY_COMPILE_PLATFORM_VARIABLES CMAKE_CONFIGURATION_TYPES)

    _yukiihook_directory_probe_options(_directory_opts)
    if(_directory_opts)
        string(SHA256 _dir_key "${_directory_opts}")
        string(SUBSTRING "${_dir_key}" 0 16 _dir_key)
        set(_abi_target "_yukiihook_arm_abi_${_dir_key}")
        if(NOT TARGET ${_abi_target})
            add_library(${_abi_target} INTERFACE IMPORTED)
        endif()
        set_property(TARGET ${_abi_target} PROPERTY INTERFACE_COMPILE_OPTIONS "${_directory_opts}")
        set(CMAKE_REQUIRED_LIBRARIES ${_abi_target})
    endif()

    unset(YUKIIHOOK_TARGET_IS_ARM64 CACHE)
    unset(YUKIIHOOK_TARGET_IS_ARM32 CACHE)
    if(YUKIIHOOK_TARGET_IS_INTEL)
        set(YUKIIHOOK_TARGET_IS_ARM64 FALSE CACHE INTERNAL "Target is AArch64" FORCE)
        set(YUKIIHOOK_TARGET_IS_ARM32 FALSE CACHE INTERNAL "Target is 32-bit ARM" FORCE)
        return()
    endif()

    check_cxx_source_compiles("
#if !defined(__aarch64__)
#error not arm64
#endif
int yukiihook_arm64_probe(void) { return 0; }
" YUKIIHOOK_TARGET_IS_ARM64)
    if(YUKIIHOOK_TARGET_IS_ARM64)
        set(YUKIIHOOK_TARGET_IS_ARM32 FALSE CACHE INTERNAL "Target is 32-bit ARM" FORCE)
        _yukiihook_check_target_configs(ARM __aarch64__ 8)
        unset(YUKIIHOOK_HAS_BRANCH_PROTECTION CACHE)
        check_cxx_compiler_flag("-mbranch-protection=standard" YUKIIHOOK_HAS_BRANCH_PROTECTION)
    else()
        check_cxx_source_compiles("
#if !defined(__arm__)
#error not arm32
#endif
int yukiihook_arm32_probe(void) { return 0; }
" YUKIIHOOK_TARGET_IS_ARM32)
        if(YUKIIHOOK_TARGET_IS_ARM32)
            _yukiihook_check_target_configs(ARM __arm__ 4)
        endif()
    endif()
endfunction()
_yukiihook_detect_arm_target()

set(YUKIIHOOK_TARGET_POINTER_SIZE "${CMAKE_SIZEOF_VOID_P}")
if(YUKIIHOOK_TARGET_IS_INTEL AND DEFINED CACHE{_YUKIIHOOK_CONFIGURED_INTEL_WIDTH})
    set(YUKIIHOOK_TARGET_POINTER_SIZE "${_YUKIIHOOK_CONFIGURED_INTEL_WIDTH}")
elseif(YUKIIHOOK_TARGET_IS_ARM64)
    set(YUKIIHOOK_TARGET_POINTER_SIZE 8)
elseif(YUKIIHOOK_TARGET_IS_ARM32)
    set(YUKIIHOOK_TARGET_POINTER_SIZE 4)
endif()

set(YUKIIHOOK_INCLUDE_DIRS
    "${CMAKE_CURRENT_LIST_DIR}/../include"
    "${CMAKE_CURRENT_LIST_DIR}/../src"
)

set(YUKIIHOOK_ARCH_SOURCES
    "${CMAKE_CURRENT_LIST_DIR}/../src/arch/arm64_reloc.cpp"
    "${CMAKE_CURRENT_LIST_DIR}/../src/arch/arm32_reloc.cpp"
    "${CMAKE_CURRENT_LIST_DIR}/../src/arch/x86_reloc.cpp"
)

set(YUKIIHOOK_SOURCES
    "${CMAKE_CURRENT_LIST_DIR}/../src/runtime/arena.cpp"
    "${CMAKE_CURRENT_LIST_DIR}/../src/runtime/sig_guard.cpp"
    "${CMAKE_CURRENT_LIST_DIR}/../src/runtime/sync.cpp"
    "${CMAKE_CURRENT_LIST_DIR}/../src/runtime/quiesce.cpp"
    "${CMAKE_CURRENT_LIST_DIR}/../src/runtime/patch_backend.cpp"
    "${CMAKE_CURRENT_LIST_DIR}/../src/runtime/fork.cpp"
    "${CMAKE_CURRENT_LIST_DIR}/../src/runtime/pool.cpp"
    "${CMAKE_CURRENT_LIST_DIR}/../src/runtime/arm32_deflector.cpp"
    "${CMAKE_CURRENT_LIST_DIR}/../src/runtime/trap_dispatch.cpp"
    "${CMAKE_CURRENT_LIST_DIR}/../src/runtime/recorder.cpp"
    "${CMAKE_CURRENT_LIST_DIR}/../src/elf/bounds.cpp"
    "${CMAKE_CURRENT_LIST_DIR}/../src/elf/xz_minidec.cpp"
    "${CMAKE_CURRENT_LIST_DIR}/../src/elf/sym_cache.cpp"
    "${CMAKE_CURRENT_LIST_DIR}/../src/elf/elf_sym.cpp"
    "${CMAKE_CURRENT_LIST_DIR}/../src/elf/insn_decode.cpp"
    "${CMAKE_CURRENT_LIST_DIR}/../src/elf/pattern_scan.cpp"
    "${CMAKE_CURRENT_LIST_DIR}/../src/unwind/backtracer.cpp"
    "${CMAKE_CURRENT_LIST_DIR}/../src/unwind/backtrace_bridge.cpp"
    "${CMAKE_CURRENT_LIST_DIR}/../src/unwind/x64_elf_image.cpp"
    "${CMAKE_CURRENT_LIST_DIR}/../src/unwind/x64_reloc_unwind.cpp"
    "${CMAKE_CURRENT_LIST_DIR}/../src/unwind/x86_reloc_unwind.cpp"
    "${CMAKE_CURRENT_LIST_DIR}/../src/unwind/x64_carrier.cpp"
    "${CMAKE_CURRENT_LIST_DIR}/../src/unwind/x64_lsda.cpp"
    "${CMAKE_CURRENT_LIST_DIR}/../src/unwind/x64_original.cpp"
    "${CMAKE_CURRENT_LIST_DIR}/../src/unwind/x64_source.cpp"
    "${CMAKE_CURRENT_LIST_DIR}/../src/unwind/x64_activation.cpp"
    "${CMAKE_CURRENT_LIST_DIR}/../src/unwind/unwind_provider.cpp"
    ${YUKIIHOOK_ARCH_SOURCES}
    "${CMAKE_CURRENT_LIST_DIR}/../src/arch/arm64_dispatch.cpp"
    "${CMAKE_CURRENT_LIST_DIR}/../src/arch/arm32_dispatch.cpp"
    "${CMAKE_CURRENT_LIST_DIR}/../src/arch/x64_dispatch.cpp"
    "${CMAKE_CURRENT_LIST_DIR}/../src/arch/x64_state.cpp"
    "${CMAKE_CURRENT_LIST_DIR}/../src/arch/x64_call.cpp"
    "${CMAKE_CURRENT_LIST_DIR}/../src/arch/x64_proxy_dispatch.cpp"
    "${CMAKE_CURRENT_LIST_DIR}/../src/arch/x64_listener_dispatch.cpp"
    "${CMAKE_CURRENT_LIST_DIR}/../src/arch/x64_instrument_dispatch.cpp"
    "${CMAKE_CURRENT_LIST_DIR}/../src/arch/x86_dispatch.cpp"
    "${CMAKE_CURRENT_LIST_DIR}/../src/engine/x86_proxy.cpp"
    "${CMAKE_CURRENT_LIST_DIR}/../src/engine/x86_inline.cpp"
    "${CMAKE_CURRENT_LIST_DIR}/../src/engine/intel_instrument_transfer.cpp"
    "${CMAKE_CURRENT_LIST_DIR}/../src/arch/x64_unwind.cpp"
    "${CMAKE_CURRENT_LIST_DIR}/../src/engine/x64_proxy.cpp"
    "${CMAKE_CURRENT_LIST_DIR}/../src/engine/x64_inline.cpp"
    "${CMAKE_CURRENT_LIST_DIR}/../src/engine/thread_table.cpp"
    "${CMAKE_CURRENT_LIST_DIR}/../src/engine/proxy_dispatch.cpp"
    "${CMAKE_CURRENT_LIST_DIR}/../src/engine/hook_install.cpp"
    "${CMAKE_CURRENT_LIST_DIR}/../src/engine/hook_lifecycle.cpp"
    "${CMAKE_CURRENT_LIST_DIR}/../src/engine/chain_hook.cpp"
    "${CMAKE_CURRENT_LIST_DIR}/../src/engine/listener.cpp"
    "${CMAKE_CURRENT_LIST_DIR}/../src/engine/slot_interceptor.cpp"
    "${CMAKE_CURRENT_LIST_DIR}/../src/api/c_api.cpp"
)

if(NOT DEFINED YUKIIHOOK_PROFILE OR "${YUKIIHOOK_PROFILE}" STREQUAL "")
    set(_yh_src_profile "FULL")
else()
    set(_yh_src_profile "${YUKIIHOOK_PROFILE}")
endif()

if(_yh_src_profile STREQUAL "LITE")
    set(_yh_src_def_symbol_hook 0)
    set(_yh_src_def_symbol_resolver 0)
    set(_yh_src_def_debugdata_xz 0)
    set(_yh_src_def_backtracer 0)
    set(_yh_src_def_pattern_scan 0)
    set(_yh_src_def_listener 0)
    set(_yh_src_def_instrument 0)
    set(_yh_src_def_slot_interceptor 0)
    set(_yh_src_def_trap_fallback 0)
    set(_yh_src_def_sve_preserve 0)
    set(_yh_src_def_recorder 0)
    set(_yh_src_def_dwarf_shadow_unwind 0)
elseif(_yh_src_profile STREQUAL "CORE")
    set(_yh_src_def_symbol_hook 1)
    set(_yh_src_def_symbol_resolver 1)
    set(_yh_src_def_debugdata_xz 0)
    set(_yh_src_def_backtracer 0)
    set(_yh_src_def_pattern_scan 0)
    set(_yh_src_def_listener 1)
    set(_yh_src_def_instrument 0)
    set(_yh_src_def_slot_interceptor 0)
    set(_yh_src_def_trap_fallback 1)
    set(_yh_src_def_sve_preserve 1)
    set(_yh_src_def_recorder 0)
    set(_yh_src_def_dwarf_shadow_unwind 1)
else()
    set(_yh_src_def_symbol_hook 1)
    set(_yh_src_def_symbol_resolver 1)
    set(_yh_src_def_debugdata_xz 1)
    set(_yh_src_def_backtracer 1)
    set(_yh_src_def_pattern_scan 1)
    set(_yh_src_def_listener 1)
    set(_yh_src_def_instrument 1)
    set(_yh_src_def_slot_interceptor 1)
    set(_yh_src_def_trap_fallback 1)
    set(_yh_src_def_sve_preserve 1)
    set(_yh_src_def_recorder 1)
    set(_yh_src_def_dwarf_shadow_unwind 1)
endif()
set(_yh_src_def_sig_guard 1)
set(_yh_src_def_pthread_tsd 1)
set(_yh_src_def_raw_atfork 1)
set(_yh_src_def_vma_naming 1)

if(DEFINED YUKIIHOOK_ENABLE_SYMBOL_HOOK)
    set(_yh_src_eff_symbol_hook ${YUKIIHOOK_ENABLE_SYMBOL_HOOK})
else()
    set(_yh_src_eff_symbol_hook ${_yh_src_def_symbol_hook})
endif()

if(_yh_src_eff_symbol_hook)
    set(_yh_src_eff_symbol_resolver 1)
elseif(DEFINED YUKIIHOOK_ENABLE_SYMBOL_RESOLVER)
    set(_yh_src_eff_symbol_resolver ${YUKIIHOOK_ENABLE_SYMBOL_RESOLVER})
else()
    set(_yh_src_eff_symbol_resolver ${_yh_src_def_symbol_resolver})
endif()

if(_yh_src_eff_symbol_hook)
    list(APPEND YUKIIHOOK_SOURCES
        "${CMAKE_CURRENT_LIST_DIR}/../src/symbol/linker_monitor.cpp"
        "${CMAKE_CURRENT_LIST_DIR}/../src/symbol/symbol_hook.cpp"
    )
endif()

set(_yh_no_exceptions_options -fno-exceptions
    "$<$<COMPILE_LANGUAGE:CXX>:-include${CMAKE_CURRENT_LIST_DIR}/../src/no_exceptions.hpp>")

# These translation units expose top-level assembly dispatcher symbols that
# GCC's slim LTO archive index omits unless retained as native objects.
set(YUKIIHOOK_ASM_ONLY_SOURCES
    "${CMAKE_CURRENT_LIST_DIR}/../src/arch/arm64_dispatch.cpp"
    "${CMAKE_CURRENT_LIST_DIR}/../src/arch/arm32_dispatch.cpp"
    "${CMAKE_CURRENT_LIST_DIR}/../src/arch/x64_proxy_dispatch.cpp"
    "${CMAKE_CURRENT_LIST_DIR}/../src/arch/x64_listener_dispatch.cpp"
    "${CMAKE_CURRENT_LIST_DIR}/../src/arch/x64_instrument_dispatch.cpp")

function(yukiihook_apply_embedded_source_options target)
    if(TARGET "${target}" AND DEFINED YUKIIHOOK_SOURCES)
        set_property(SOURCE ${YUKIIHOOK_ASM_ONLY_SOURCES} TARGET_DIRECTORY "${target}" APPEND PROPERTY
            COMPILE_OPTIONS -fno-lto)
        set_property(SOURCE ${YUKIIHOOK_SOURCES} TARGET_DIRECTORY "${target}" APPEND PROPERTY
            COMPILE_OPTIONS
            -fno-exceptions
            "$<$<COMPILE_LANGUAGE:CXX>:-include${CMAKE_CURRENT_FUNCTION_LIST_DIR}/../src/no_exceptions.hpp>"
            "$<$<COMPILE_LANGUAGE:CXX>:-fno-rtti;-fno-threadsafe-statics>"
            "$<$<COMPILE_LANGUAGE:C,CXX>:-funwind-tables>")
        if(CMAKE_CXX_COMPILER_ID STREQUAL "GNU")
            set_property(SOURCE ${YUKIIHOOK_SOURCES} TARGET_DIRECTORY "${target}" APPEND PROPERTY
                COMPILE_OPTIONS -fvisibility=hidden)
        endif()
        if(YUKIIHOOK_NO_UNWIND_SOURCES)
            set_property(SOURCE ${YUKIIHOOK_NO_UNWIND_SOURCES} TARGET_DIRECTORY "${target}" APPEND PROPERTY
                COMPILE_OPTIONS "$<$<NOT:$<CONFIG:Debug>>:-fno-unwind-tables>"
                                "$<$<NOT:$<CONFIG:Debug>>:-fno-asynchronous-unwind-tables>")
        endif()
    endif()
endfunction()
set(YUKIIHOOK_COMPILE_DEFINITIONS)
foreach(_yh_pair IN ITEMS
    "YUKIIHOOK_ENABLE_SYMBOL_HOOK:symbol_hook"
    "YUKIIHOOK_ENABLE_SYMBOL_RESOLVER:symbol_resolver"
    "YUKIIHOOK_ENABLE_DEBUGDATA_XZ:debugdata_xz"
    "YUKIIHOOK_ENABLE_BACKTRACER:backtracer"
    "YUKIIHOOK_ENABLE_PATTERN_SCAN:pattern_scan"
    "YUKIIHOOK_ENABLE_LISTENER:listener"
    "YUKIIHOOK_ENABLE_INSTRUMENT:instrument"
    "YUKIIHOOK_ENABLE_SLOT_INTERCEPTOR:slot_interceptor"
    "YUKIIHOOK_ENABLE_TRAP_FALLBACK:trap_fallback"
    "YUKIIHOOK_ENABLE_SVE_PRESERVE:sve_preserve"
    "YUKIIHOOK_ENABLE_RECORDER:recorder"
    "YUKIIHOOK_ENABLE_DWARF_SHADOW_UNWIND:dwarf_shadow_unwind"
    "YUKIIHOOK_ENABLE_SIG_GUARD:sig_guard"
    "YUKIIHOOK_ENABLE_PTHREAD_TSD:pthread_tsd"
    "YUKIIHOOK_ENABLE_RAW_ATFORK:raw_atfork"
    "YUKIIHOOK_ENABLE_VMA_NAMING:vma_naming")
    string(REPLACE ":" ";" _yh_parts "${_yh_pair}")
    list(GET _yh_parts 0 _yh_opt)
    list(GET _yh_parts 1 _yh_key)
    if(_yh_opt STREQUAL "YUKIIHOOK_ENABLE_SYMBOL_RESOLVER" AND _yh_src_eff_symbol_hook)
        list(APPEND YUKIIHOOK_COMPILE_DEFINITIONS "YUKIIHOOK_ENABLE_SYMBOL_RESOLVER=1")
    elseif(_yh_opt STREQUAL "YUKIIHOOK_ENABLE_DEBUGDATA_XZ" AND NOT _yh_src_eff_symbol_resolver)
        list(APPEND YUKIIHOOK_COMPILE_DEFINITIONS "YUKIIHOOK_ENABLE_DEBUGDATA_XZ=0")
    elseif(_yh_opt STREQUAL "YUKIIHOOK_ENABLE_TRAP_FALLBACK" AND
           DEFINED YUKIIHOOK_ENABLE_SIG_GUARD AND NOT YUKIIHOOK_ENABLE_SIG_GUARD)
        list(APPEND YUKIIHOOK_COMPILE_DEFINITIONS "YUKIIHOOK_ENABLE_TRAP_FALLBACK=0")
    elseif(DEFINED ${_yh_opt})
        list(APPEND YUKIIHOOK_COMPILE_DEFINITIONS "${_yh_opt}=$<BOOL:${${_yh_opt}}>")
    else()
        list(APPEND YUKIIHOOK_COMPILE_DEFINITIONS "${_yh_opt}=${_yh_src_def_${_yh_key}}")
    endif()
endforeach()

if(_yh_src_profile STREQUAL "LITE")
    list(APPEND YUKIIHOOK_COMPILE_DEFINITIONS "YUKIIHOOK_PROFILE_LITE=1")
else()
    list(APPEND YUKIIHOOK_COMPILE_DEFINITIONS "YUKIIHOOK_PROFILE_LITE=0")
endif()

set(YUKIIHOOK_NO_UNWIND_SOURCES
    "${CMAKE_CURRENT_LIST_DIR}/../src/runtime/arena.cpp"
    "${CMAKE_CURRENT_LIST_DIR}/../src/runtime/sig_guard.cpp"
    "${CMAKE_CURRENT_LIST_DIR}/../src/runtime/sync.cpp"
    "${CMAKE_CURRENT_LIST_DIR}/../src/runtime/quiesce.cpp"
    "${CMAKE_CURRENT_LIST_DIR}/../src/runtime/patch_backend.cpp"
    "${CMAKE_CURRENT_LIST_DIR}/../src/runtime/fork.cpp"
    "${CMAKE_CURRENT_LIST_DIR}/../src/runtime/pool.cpp"
    "${CMAKE_CURRENT_LIST_DIR}/../src/runtime/trap_dispatch.cpp"
    "${CMAKE_CURRENT_LIST_DIR}/../src/runtime/recorder.cpp"
    "${CMAKE_CURRENT_LIST_DIR}/../src/elf/bounds.cpp"
    "${CMAKE_CURRENT_LIST_DIR}/../src/elf/xz_minidec.cpp"
    "${CMAKE_CURRENT_LIST_DIR}/../src/elf/sym_cache.cpp"
    "${CMAKE_CURRENT_LIST_DIR}/../src/elf/elf_sym.cpp"
    "${CMAKE_CURRENT_LIST_DIR}/../src/elf/insn_decode.cpp"
    "${CMAKE_CURRENT_LIST_DIR}/../src/elf/pattern_scan.cpp"
    "${CMAKE_CURRENT_LIST_DIR}/../src/arch/arm64_reloc.cpp"
    "${CMAKE_CURRENT_LIST_DIR}/../src/arch/arm32_reloc.cpp"
    "${CMAKE_CURRENT_LIST_DIR}/../src/arch/x86_reloc.cpp"
    "${CMAKE_CURRENT_LIST_DIR}/../src/engine/hook_install.cpp"
    "${CMAKE_CURRENT_LIST_DIR}/../src/engine/hook_lifecycle.cpp"
    "${CMAKE_CURRENT_LIST_DIR}/../src/engine/chain_hook.cpp"
)
if(YUKIIHOOK_TARGET_IS_INTEL)
    list(REMOVE_ITEM YUKIIHOOK_NO_UNWIND_SOURCES
        "${CMAKE_CURRENT_LIST_DIR}/../src/engine/hook_lifecycle.cpp"
        "${CMAKE_CURRENT_LIST_DIR}/../src/engine/chain_hook.cpp")
endif()
set(_yh_src_eff_dwarf_shadow_unwind ${_yh_src_def_dwarf_shadow_unwind})
if(DEFINED YUKIIHOOK_ENABLE_DWARF_SHADOW_UNWIND)
    set(_yh_src_eff_dwarf_shadow_unwind ${YUKIIHOOK_ENABLE_DWARF_SHADOW_UNWIND})
endif()
set(_yh_src_eff_backtracer ${_yh_src_def_backtracer})
if(DEFINED YUKIIHOOK_ENABLE_BACKTRACER)
    set(_yh_src_eff_backtracer ${YUKIIHOOK_ENABLE_BACKTRACER})
endif()
if(NOT YUKIIHOOK_TARGET_IS_INTEL AND NOT _yh_src_eff_dwarf_shadow_unwind AND
   NOT _yh_src_eff_backtracer)
    list(APPEND YUKIIHOOK_NO_UNWIND_SOURCES
        "${CMAKE_CURRENT_LIST_DIR}/../src/engine/thread_table.cpp")
endif()
# Apply core SDK C/C++ semantics per source file before NO_UNWIND strips unwind tables.
if(NOT CMAKE_SCRIPT_MODE_FILE)
    set_property(SOURCE ${YUKIIHOOK_ASM_ONLY_SOURCES} APPEND PROPERTY COMPILE_OPTIONS -fno-lto)
    set_property(SOURCE ${YUKIIHOOK_SOURCES} APPEND PROPERTY COMPILE_OPTIONS
        ${_yh_no_exceptions_options}
        "$<$<COMPILE_LANGUAGE:CXX>:-fno-rtti;-fno-threadsafe-statics>"
        "$<$<COMPILE_LANGUAGE:C,CXX>:-funwind-tables>")
    if(CMAKE_CXX_COMPILER_ID STREQUAL "GNU")
        # GCC uses the first declaration's visibility for opaque C++ types.
        # Match the SDK target without changing the host's own translation units.
        set_property(SOURCE ${YUKIIHOOK_SOURCES} APPEND PROPERTY COMPILE_OPTIONS -fvisibility=hidden)
    endif()
    set_property(SOURCE ${YUKIIHOOK_NO_UNWIND_SOURCES} APPEND PROPERTY
        COMPILE_OPTIONS "$<$<NOT:$<CONFIG:Debug>>:-fno-unwind-tables>"
                        "$<$<NOT:$<CONFIG:Debug>>:-fno-asynchronous-unwind-tables>")
endif()

set(YUKIIHOOK_EMBED_COMPILE_OPTIONS "")
if(YUKIIHOOK_FCF_PROTECTION_FLAG)
    list(APPEND YUKIIHOOK_EMBED_COMPILE_OPTIONS ${YUKIIHOOK_FCF_PROTECTION_FLAG})
endif()
if(YUKIIHOOK_TARGET_IS_ARM64 AND YUKIIHOOK_HAS_BRANCH_PROTECTION)
    list(APPEND YUKIIHOOK_EMBED_COMPILE_OPTIONS -mbranch-protection=standard)
endif()

set(YUKIIHOOK_EMBED_LINK_OPTIONS "")
if(CMAKE_SYSTEM_NAME STREQUAL "Linux" AND
   (YUKIIHOOK_TARGET_IS_INTEL OR
    (YUKIIHOOK_TARGET_IS_ARM64 AND (_yh_src_eff_backtracer OR _yh_src_eff_dwarf_shadow_unwind))))
    # Fully static GCC links can omit the index used to locate DWARF unwind rows.
    list(APPEND YUKIIHOOK_EMBED_LINK_OPTIONS "LINKER:--eh-frame-hdr")
endif()

unset(_yh_src_eff_dwarf_shadow_unwind)
unset(_yh_src_eff_backtracer)
unset(_yh_src_profile)
unset(_yh_src_eff_symbol_hook)
unset(_yh_src_eff_symbol_resolver)
foreach(_yh_key IN ITEMS
    symbol_hook symbol_resolver debugdata_xz backtracer pattern_scan listener instrument
    slot_interceptor trap_fallback sve_preserve recorder dwarf_shadow_unwind sig_guard
    pthread_tsd raw_atfork vma_naming)
    unset(_yh_src_def_${_yh_key})
endforeach()

if(DEFINED YUKIIHOOK_SYSTEM_PHDR_ITERATOR AND NOT "${YUKIIHOOK_SYSTEM_PHDR_ITERATOR}" STREQUAL "")
    list(APPEND YUKIIHOOK_COMPILE_DEFINITIONS
        "YUKIIHOOK_SYSTEM_PHDR_ITERATOR=${YUKIIHOOK_SYSTEM_PHDR_ITERATOR}")
endif()

set(YUKIIHOOK_EMBED_DEFINITIONS
    ${YUKIIHOOK_COMPILE_DEFINITIONS}
    "YUKIIHOOK_STATIC=1"
    "YUKIIHOOK_BUILDING=1")
