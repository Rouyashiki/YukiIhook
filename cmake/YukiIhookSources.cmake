# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Rouyashiki <https://rouyashiki.org>

# This manifest is also usable by source-embedding hosts.
set(YUKIIHOOK_INCLUDE_DIRS
    "${CMAKE_CURRENT_LIST_DIR}/../include"
    "${CMAKE_CURRENT_LIST_DIR}/../src"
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
    "${CMAKE_CURRENT_LIST_DIR}/../src/arch/arm64_reloc.cpp"
    "${CMAKE_CURRENT_LIST_DIR}/../src/arch/arm32_reloc.cpp"
    "${CMAKE_CURRENT_LIST_DIR}/../src/arch/arm64_dispatch.cpp"
    "${CMAKE_CURRENT_LIST_DIR}/../src/arch/arm32_dispatch.cpp"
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

# Keep host translation units independent when sources share a target.
if(NOT CMAKE_SCRIPT_MODE_FILE)
    set(_yh_no_exceptions_options -fno-exceptions
        "$<$<COMPILE_LANGUAGE:CXX>:-include${CMAKE_CURRENT_LIST_DIR}/../src/no_exceptions.hpp>")
    set_property(SOURCE ${YUKIIHOOK_SOURCES} APPEND PROPERTY COMPILE_OPTIONS
        ${_yh_no_exceptions_options})
endif()

function(yukiihook_apply_embedded_source_options target)
    if(TARGET "${target}" AND DEFINED YUKIIHOOK_SOURCES)
        set_property(SOURCE ${YUKIIHOOK_SOURCES} TARGET_DIRECTORY "${target}" APPEND PROPERTY
            COMPILE_OPTIONS
            -fno-exceptions
            "$<$<COMPILE_LANGUAGE:CXX>:-include${CMAKE_CURRENT_FUNCTION_LIST_DIR}/../src/no_exceptions.hpp>")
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
